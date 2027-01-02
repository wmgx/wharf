use std::{
  collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration,
};

use axum::{
  Extension, Json,
  extract::{ConnectInfo, Path, Query, State},
  http::HeaderMap,
};
use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  validate_name,
  view::{JoinInfo, JoinRequest, JoinResponse, Perm, ServerView},
};

use crate::{
  auth::{self, Auth},
  db::{self, now_ms, sql_err},
  snapshot,
  state::AppState,
  views,
  world::{KIND_SERVER, server_not_found},
};

use super::ApiResult;

// SERVERS

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct ServerListQuery {
  online: bool,
  offline: bool,
  outdated: bool,
}

pub(super) async fn list_servers(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ServerListQuery>,
) -> ApiResult<Vec<ServerView>> {
  auth.require(Perm::Read)?;
  if q.online && q.offline {
    return Err(
      ApiError::invalid("--online 和 --offline 不能同时指定").into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  Ok(Json(
    snap
      .world
      .servers
      .keys()
      .filter_map(|n| views::server_view(&s, &snap, n))
      .map(|mut view| {
        wharf_api_types::filter_note(
          &mut view.note,
          &mut view.has_sealed_note,
          auth.human,
        );
        view
      })
      .filter(|v| {
        (!q.online || v.online)
          && (!q.offline || !v.online)
          && (!q.outdated || v.agent_outdated)
      })
      .collect(),
  ))
}

pub(super) async fn show_server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<ServerView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let mut view = views::server_view(&s, &snap, &name)
    .ok_or_else(|| server_not_found(&name))?;
  wharf_api_types::filter_note(
    &mut view.note,
    &mut view.has_sealed_note,
    auth.human,
  );
  Ok(Json(view))
}

/// 宿主机的系统版本、待装更新、docker 和日志占用，现查。
pub(super) async fn host_info(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<wharf_api_types::agent::HostInfo> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(server_not_found(&name).into());
  }
  if !s.hub.is_online(&name) {
    return Err(crate::hub::offline(&name).into());
  }
  Ok(Json(
    s.hub
      .call(
        &name,
        AgentOp::HostInfo,
        Duration::from_secs(120),
        None,
        &tokio_util::sync::CancellationToken::new(),
      )
      .await?,
  ))
}

#[derive(Deserialize)]
pub(super) struct AddServer {
  name: String,
  #[serde(default)]
  rejoin: bool,
  /// agent 连接控制面用的地址，不给时用启动配置或请求的 Host。
  #[serde(default)]
  core_url: Option<String>,
  /// agent 镜像，不给时用控制面的默认镜像。国内机器可以换成镜像站地址。
  #[serde(default)]
  agent_image: Option<String>,
}

const JOIN_TTL_HOURS: i64 = 24;

pub(crate) async fn register_join(
  s: &AppState,
  name: String,
  hash: String,
  expires_ms: i64,
  rejoin: bool,
  only_new: bool,
) -> Result<(), ApiError> {
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      if crate::server_lifecycle::reserved(&tx, &name)? {
        return Err(ApiError::new(ErrorCode::Conflict, "服务器名称已因改名或退役保留"));
      }
      let joined: Option<Option<String>> = tx
        .query_row(
          "SELECT public_key FROM agents WHERE server = ?1",
          params![name],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      if matches!(joined, Some(Some(_))) && !rejoin {
        return Err(
          ApiError::new(ErrorCode::AlreadyExists, format!("服务器 {name} 已经加入"))
            .with_hint("换机器或重装 agent 时用 --rejoin 生成新的加入命令，旧密钥会失效")
            .suggest(format!("wharf server add {name} --rejoin")),
        );
      }
      let exists: bool = tx
        .query_row(
          "SELECT 1 FROM resources WHERE kind = ?1 AND name = ?2",
          params![KIND_SERVER, name],
          |_| Ok(()),
        )
        .optional()
        .map_err(sql_err)?
        .is_some();
      if only_new && (exists || joined.is_some()) {
        return Err(ApiError::new(ErrorCode::AlreadyExists,"服务器名称已被使用，未覆盖原有加入凭据"));
      }
      if !exists {
        db::apply_write(
          &tx,
          &db::Write::Upsert {
            kind: KIND_SERVER.into(),
            name: name.clone(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
      }
      tx.execute(
        "INSERT INTO agents (server, join_token_hash, join_expires_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (server) DO UPDATE SET join_token_hash = excluded.join_token_hash,
           join_expires_at = excluded.join_expires_at",
        params![name, hash, expires_ms],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)
    })
    .await
}

pub(super) async fn add_server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: HeaderMap,
  Json(req): Json<AddServer>,
) -> ApiResult<JoinInfo> {
  auth.require(Perm::Admin)?;
  validate_name("服务器", &req.name)?;
  let image = match req.agent_image.as_deref().map(str::trim) {
    Some(i) if !i.is_empty() && i != s.agent_image => {
      Some(crate::join::check_image(i)?)
    }
    _ => None,
  };
  let core_url =
    match req.core_url.as_deref().filter(|u| !u.trim().is_empty()) {
      Some(u) => Some(crate::join::check_core_url(u)?),
      None => None,
    };
  let token = auth::new_token().replacen("wh_", "wj_", 1);
  let hash = auth::hash_token(&token);
  let expires = Utc::now() + chrono::Duration::hours(JOIN_TTL_HOURS);
  register_join(
    &s,
    req.name.clone(),
    hash,
    expires.timestamp_millis(),
    req.rejoin,
    false,
  )
  .await?;

  let core_url = match core_url {
    Some(u) => Some(u),
    None => crate::join::default_url(&s).await,
  };
  let core_url = core_url.unwrap_or_else(|| {
    let host = headers
      .get(axum::http::header::HOST)
      .and_then(|h| h.to_str().ok())
      .unwrap_or("127.0.0.1:7700");
    format!("http://{host}")
  });
  let core_key = s.core_keys().public_key();
  let mut commands = BTreeMap::from([
    (
      "docker".to_string(),
      format!(
        "docker run -d --label wharf.system=agent --name wharf-agent --restart unless-stopped --network host \
         -v /var/run/docker.sock:/var/run/docker.sock -v /var/lib/wharf:/var/lib/wharf -v /srv:/srv \
         -e WHARF_CORE_URL={core_url} -e WHARF_JOIN_TOKEN={token} -e WHARF_CORE_KEY={core_key} {}",
        image.as_deref().unwrap_or(&s.agent_image)
      ),
    ),
    (
      "binary".to_string(),
      format!(
        "wharf-agent join {core_url} {token} --core-key {core_key} && wharf-agent run"
      ),
    ),
  ]);
  if crate::join::allows_script_install(&core_url) {
    commands.insert(
      "script".into(),
      crate::join::script_command(
        &core_url,
        &token,
        &core_key,
        image.as_deref(),
      ),
    );
  }
  Ok(Json(JoinInfo {
    server: req.name,
    join_token: token,
    expires_at: expires,
    commands,
    core_url,
  }))
}

static JOIN_LIMIT: std::sync::LazyLock<
  std::sync::Mutex<crate::notify_keys::RequestLimit>,
> = std::sync::LazyLock::new(Default::default);
pub(super) const JOIN_PER_MINUTE: usize = 10;

pub(super) async fn agent_join(
  State(s): State<Arc<AppState>>,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<JoinRequest>,
) -> ApiResult<JoinResponse> {
  let client = crate::login::client_key(peer.ip(), &headers);
  if !JOIN_LIMIT
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .record(&client, JOIN_PER_MINUTE)
  {
    return Err(
      ApiError::new(ErrorCode::Busy, "加入请求过于频繁，请稍后再试")
        .into(),
    );
  }
  if sealed.is_none()
    && !crate::source_trust::is_direct_local(peer.ip(), &headers)
  {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        "控制面已拒绝明文提交加入凭据",
      )
      .with_hint(
        "先拉取最新的 wharf-agent 镜像，再用最新的加入命令重试",
      )
      .into(),
    );
  }
  let hash = auth::hash_token(req.join_token.trim());
  let key = req.public_key.clone();
  if hex::decode(&key).map(|b| b.len()).unwrap_or(0) != 32 {
    return Err(ApiError::invalid("公钥格式不对").into());
  }
  let _rotation = s.key.operation.try_lock().map_err(|_| {
    ApiError::new(
      ErrorCode::Conflict,
      "通信密钥正在切换，稍后可用原加入命令重试",
    )
  })?;
  let hub = s.clone();
  let server = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let found: Option<(String, i64)> = tx
        .query_row(
          "SELECT server, join_expires_at FROM agents WHERE join_token_hash = ?1",
          params![hash],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
      let Some((server, expires)) = found else {
        return Err(
          ApiError::new(ErrorCode::Unauthorized, "加入凭据无效或已经用过")
            .with_hint("在控制面重新执行 wharf server add <name> --rejoin"),
        );
      };
      if expires < now_ms() {
        return Err(
          ApiError::new(ErrorCode::Unauthorized, "加入凭据已过期")
            .suggest(format!("wharf server add {server} --rejoin")),
        );
      }
      tx.execute(
        "UPDATE agents SET public_key = ?1, join_token_hash = NULL, join_expires_at = NULL,
           report = NULL, last_seen = NULL, next_public_key = NULL, next_key_expires_at = NULL, key_rotation = 0
         WHERE server = ?2",
        params![key, server],
      )
      .map_err(sql_err)?;
      crate::core_node::clear_if_server(&tx, &server)?;
      tx.commit().map_err(sql_err)?;
      hub.hub.disconnect(&server);
      Ok(server)
    })
    .await?;
  tracing::info!("服务器 {server} 完成加入");
  let keys = s.core_keys();
  Ok(Json(JoinResponse {
    server,
    core_public_key: keys.public_key(),
    previous_core_public_key: keys.previous_public_key(),
  }))
}

#[derive(Default, Deserialize)]
pub(super) struct RemoveServerQuery {
  #[serde(default)]
  force: bool,
  #[serde(default)]
  confirm: Option<String>,
}

pub(super) async fn remove_server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<RemoveServerQuery>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  if query.force {
    if auth.services.is_some() {
      return Err(
        ApiError::new(
          ErrorCode::Forbidden,
          "强制退役需要全局 Admin 权限",
        )
        .into(),
      );
    }
    if query
      .confirm
      .as_deref()
      .is_some_and(|confirm| confirm != name)
    {
      return Err(
        ApiError::invalid("退役确认须与服务器名一致").into(),
      );
    }
    return Ok(Json(
      crate::server_lifecycle::retire(
        &s,
        &name,
        query.confirm.is_some(),
      )
      .await?,
    ));
  }
  let _guard = s
    .locks
    .acquire(crate::locks::LockSpec::Global, "删除服务器")?;
  let state = s.clone();
  let db_name = name.clone();
  s.db
    .call(move |c| {
      let name = db_name;
      let tx = c.transaction().map_err(sql_err)?;
      let world =
        crate::world::World::from_rows(db::all_resources(&tx)?)?;
      if !world.servers.contains_key(&name) {
        return Err(server_not_found(&name));
      }
      let used = server_references(&tx, &world, &name)?;
      if !used.is_empty() {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("服务器 {name} 仍被引用：{}", used.join("、")),
          )
          .with_hint("先删除、迁移或解除这些引用后再删除服务器"),
        );
      }
      tx.execute(
        "DELETE FROM resources WHERE kind = ?1 AND name = ?2",
        params![KIND_SERVER, name],
      )
      .map_err(sql_err)?;
      clear_server(&tx, &name)?;
      tx.commit().map_err(sql_err)?;
      state.hub.disconnect(&name);
      Ok(())
    })
    .await?;
  crate::rules::lifecycle::forget_server(&name);
  crate::rules::lifecycle::clear_matching(
    &s,
    move |rule, subject| {
      crate::rules::lifecycle::server_alert(rule, subject, &name)
    },
  )
  .await;
  let _ = snapshot::sync_runtime(&s.db).await;
  Ok(Json(json!({ "removed": true })))
}

pub(crate) fn clear_server(
  tx: &rusqlite::Connection,
  name: &str,
) -> Result<(), ApiError> {
  tx.execute("DELETE FROM agents WHERE server = ?1", params![name])
    .map_err(sql_err)?;
  tx.execute("DELETE FROM cleanups WHERE server = ?1", params![name])
    .map_err(sql_err)?;
  tx.execute(
    "DELETE FROM reach WHERE from_server = ?1 OR to_server = ?1",
    params![name],
  )
  .map_err(sql_err)?;
  crate::task_runtimes::update_server(tx, name, None)?;
  crate::core_node::clear_if_server(tx, name)?;
  db::set_setting(tx, &format!("host_units.{name}"), None)?;
  Ok(())
}

pub(crate) fn server_references(
  c: &rusqlite::Connection,
  world: &crate::world::World,
  name: &str,
) -> Result<Vec<String>, ApiError> {
  let mut used = server_config_references(c, world, name)?;
  for (task_name, spec, _) in crate::tasks::load_rows(c)? {
    if spec.how.service().is_none() && spec.server == name {
      used.push(format!("定时任务 {task_name}"));
    }
  }
  Ok(used)
}

pub(crate) fn server_config_references(
  c: &rusqlite::Connection,
  world: &crate::world::World,
  name: &str,
) -> Result<Vec<String>, ApiError> {
  let mut used: Vec<String> = world
    .services
    .iter()
    .filter(|(_, r)| r.spec.server == name)
    .map(|(n, _)| format!("服务 {n}"))
    .chain(
      world
        .gateways
        .iter()
        .filter(|(_, r)| r.spec.server == name)
        .map(|(n, _)| format!("网关 {n}")),
    )
    .chain(
      world
        .services
        .iter()
        .filter(|(_, r)| {
          r.spec.backup.as_ref().is_some_and(|b| b.to == name)
        })
        .map(|(n, _)| format!("服务 {n} 的备份目标")),
    )
    .chain(
      world
        .edge_apps
        .iter()
        .filter(|(_, r)| r.spec.builder.as_deref() == Some(name))
        .map(|(n, _)| format!("边缘应用 {n} 的构建机")),
    )
    .chain(
      world
        .servers
        .iter()
        .filter(|(other, r)| {
          other.as_str() != name
            && crate::egress::via_candidates(&r.settings)
              .any(|exit| exit == name)
        })
        .map(|(other, _)| format!("服务器 {other} 的外网出口")),
    )
    .chain(
      world
        .dns_records
        .iter()
        .filter(|(_, r)| r.spec.server_ref() == Some(name))
        .map(|(host, _)| format!("DNS 记录 {host}")),
    )
    .chain(
      crate::ip_acl::gateways_referencing_server(world, name)
        .into_iter()
        .map(|gw| format!("入口 {gw} 的来源白名单")),
    )
    .collect();
  if db::setting(c, crate::egress::API_VIA)?.as_deref() == Some(name)
  {
    used.push("控制面外网出口".into());
  }
  if crate::core_backup::target(c)?.as_deref() == Some(name) {
    used.push("控制面备份目标".into());
  }
  for (task_name, _, backup) in
    crate::tasks::data_backup::load_script_backup_tasks_in(c)?
  {
    if backup.to == name {
      used.push(format!("定时任务 {task_name} 的备份目标"));
    }
  }
  Ok(used)
}
