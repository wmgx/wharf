use std::{net::SocketAddr, sync::Arc};

use axum::{
  Json,
  extract::{ConnectInfo, Path, Query, State},
  http::HeaderMap,
  response::{IntoResponse, Response},
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{Perm, RotateSecretResponse, SecretView},
};

use crate::{
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  secret_policy::{
    is_managed_secret as managed_secret, refuse_managed,
    system_label as system_secret,
  },
  snapshot,
  state::AppState,
};

use super::{ApiResult, AppError};

// SECRETS

#[derive(Default, Deserialize)]
pub(super) struct SecretListQuery {
  pub(super) prefix: Option<String>,
  pub(super) unused: Option<String>,
  pub(super) include_system: Option<String>,
}

pub(super) async fn list_secrets(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<SecretListQuery>,
) -> ApiResult<Vec<SecretView>> {
  auth.require(Perm::Read)?;
  let yes = |flag| matches!(flag, Some("1" | "true"));
  let unused = yes(q.unused.as_deref());
  if unused && auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "按孤儿密钥筛选需要全局视野",
      )
      .with_hint("请改用不限服务的令牌执行 wharf secret unused")
      .into(),
    );
  }
  let mut list = read_secret_views(&s).await?;
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_secrets(allowed, &mut list);
  }
  let include_system = yes(q.include_system.as_deref());
  list.retain(|row| {
    q.prefix
      .as_ref()
      .is_none_or(|prefix| row.name.starts_with(prefix))
      && (!unused
        || (include_system || !row.managed && row.system.is_none())
          && row.used_by.is_empty()
          && row.other_refs.is_empty())
  });
  Ok(Json(list))
}

pub(super) async fn read_secret_views(
  s: &AppState,
) -> Result<Vec<SecretView>, ApiError> {
  s.db.call_credentials(|c, key| {
    let world = crate::world::World::from_rows(db::all_resources(c)?)?;
    let tasks = crate::tasks::load_rows(c)?;
    let previous = db::previous_secrets(c, key, now_ms())?;
    let values = db::secrets(c, key)?;
    let restrictions = crate::secret_restrictions::load(c)?;
    let hook_refs = crate::deploy_hook::all_secret_refs(c)?;
    let registry_refs = crate::registry_creds::all_secret_refs(c)?;
    let pubsvc_refs = crate::public_services::all_secret_refs(c)?;
    let mut stmt = c.prepare("SELECT name, updated_at, prev_expires_at FROM secrets ORDER BY name")
      .map_err(sql_err)?;
    let rows = stmt.query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<i64>>(2)?))
    }).map_err(sql_err)?;
    rows.map(|row| {
      let (name, updated_at, prev_expires_at) = row.map_err(sql_err)?;
      let old = previous.get(&name);
      let mut other_refs = crate::secret_policy::other_secret_refs(
        &world,
        tasks.iter().map(|(name, spec, _)| (name.as_str(), &spec.how)),
        &name,
      );
      if let Some(services) = hook_refs.get(&name) {
        other_refs.extend(
          services.iter().map(|svc| format!("deploy_hook:{svc}")),
        );
      }
      if let Some(hosts) = registry_refs.get(&name) {
        other_refs.extend(
          hosts.iter().map(|host| format!("registry:{host}")),
        );
      }
      if let Some(providers) = pubsvc_refs.get(&name) {
        other_refs.extend(
          providers.iter().map(|p| format!("pubsvc:{p}")),
        );
      }
      if hook_refs.contains_key(&name)
        || registry_refs.contains_key(&name)
        || pubsvc_refs.contains_key(&name)
      {
        other_refs.sort();
      }
      Ok(SecretView {
        allowed_services: restrictions.get(&name)
          .map(|allowed| allowed.iter().cloned().collect()),
        fingerprint: values.get(&name).map(|value| db::secret_fingerprint(value)),
        has_previous: old.is_some(),
        prev_expires_at: old.and(prev_expires_at).map(to_time),
        prev_fingerprint: old.map(|value| db::secret_fingerprint(value)),
        other_refs,
        used_by: secret_users(&world, &name),
        managed: managed_secret(&name),
        system: system_secret(&name).map(str::to_string),
        name,
        updated_at: to_time(updated_at),
      })
    }).collect::<Result<Vec<_>, ApiError>>()
  }).await
}

pub(super) fn secret_users(
  world: &crate::world::World,
  name: &str,
) -> Vec<String> {
  world
    .services
    .iter()
    .filter(|(_, row)| {
      crate::secret_policy::service_uses_secret(&row.spec, name)
    })
    .map(|(service, _)| service.clone())
    .collect()
}

#[derive(Deserialize)]
pub(super) struct SetSecret {
  pub(super) value: String,
  pub(super) keep_days: Option<u16>,
}

pub(crate) fn check_secret_name(name: &str) -> Result<(), ApiError> {
  let ok = !name.is_empty()
    && name.len() <= 64
    && name
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
  if ok {
    Ok(())
  } else {
    Err(ApiError::invalid(format!(
      "密钥名 {name} 不合法，只能用字母、数字、_ 和 -"
    )))
  }
}

pub(super) async fn set_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<SetSecret>,
) -> ApiResult<SecretView> {
  auth.require(Perm::Admin)?;
  let response = write_secret(&s, name, req, true).await?;
  Ok(Json(response.secret))
}

pub(super) async fn rotate_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<SetSecret>,
) -> ApiResult<RotateSecretResponse> {
  auth.require(Perm::Admin)?;
  Ok(Json(write_secret(&s, name, req, false).await?))
}

async fn write_secret(
  s: &AppState,
  name: String,
  req: SetSecret,
  create: bool,
) -> Result<RotateSecretResponse, AppError> {
  check_secret_name(&name)?;
  refuse_managed(&name)?;
  if name == crate::protection::ACL_SECRET
    && !req.value.split_once(':').is_some_and(|(id, secret)| {
      !id.trim().is_empty()
        && !secret.trim().is_empty()
        && !req.value.contains(char::is_whitespace)
    })
  {
    return Err(
      ApiError::invalid(
        "ACL 写入凭据格式应为 client_id:client_secret",
      )
      .into(),
    );
  }
  if req.keep_days.is_some_and(|days| days > 30) {
    return Err(
      ApiError::invalid("保留天数须在 0 到 30 之间")
        .with_hint("0 表示不保留旧值，默认保留 7 天")
        .into(),
    );
  }
  if name.starts_with(crate::tailscale::HEADSCALE_PREFIX) {
    crate::tailscale::parse_headscale(&req.value)?;
  }
  let value = if crate::render::is_auth_secret(&name) {
    crate::login::hash_basic_auth(req.value).await?
  } else {
    req.value
  };
  let n = name.clone();
  s.db
    .call_credentials(move |c, key| {
      crate::protection::guard_acl_secret_change(c, &n)?;
      let now = now_ms();
      let keep_days = match req.keep_days {
        Some(days) => days,
        None => {
          crate::config_api::number(c, "retention.secret_keep_days")?
        }
      };
      let until = (keep_days > 0)
        .then(|| now + i64::from(keep_days) * 86_400_000);
      key.rotate_secret(c, &n, &value, now, until, create)
    })
    .await?;
  let _ = snapshot::sync_runtime(&s.db).await;
  secret_rotation_response(s, name).await
}

pub(super) async fn rollback_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<RotateSecretResponse> {
  auth.require(Perm::Admin)?;
  refuse_managed(&name)?;
  let n = name.clone();
  let result = s
    .db
    .call_credentials(move |c, key| {
      crate::protection::guard_acl_secret_change(c, &n)?;
      key.rollback_secret(c, &n, now_ms())
    })
    .await;
  let _ = snapshot::sync_runtime(&s.db).await;
  result?;
  Ok(Json(secret_rotation_response(&s, name).await?))
}

pub(super) async fn clear_secret_previous(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  refuse_managed(&name)?;
  let cleared =
    s.db.call(move |c| db::clear_secret_prev(c, &name)).await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(json!({ "cleared": cleared })))
}

async fn secret_rotation_response(
  s: &AppState,
  name: String,
) -> Result<RotateSecretResponse, AppError> {
  let secret = read_secret_view(s, &name).await?;
  let snap = snapshot::load(&s.db).await?;
  let (affected_services, affected_gateways) =
    crate::secret_import::affected(&snap.world, |secret| {
      secret == name
    });
  let affected_edge_apps =
    crate::secret_import::affected_edge_apps(&snap.world, |secret| {
      secret == name
    });
  let needs_plan = !affected_services.is_empty()
    || !affected_gateways.is_empty()
    || !affected_edge_apps.is_empty()
    || secret
      .other_refs
      .iter()
      .any(|r| r.starts_with("egress_proxy:"));
  Ok(RotateSecretResponse {
    other_refs: secret.other_refs.clone(),
    secret,
    needs_plan,
    affected_services,
    affected_gateways,
    affected_edge_apps,
    suggest: needs_plan
      .then(|| "wharf plan".into())
      .into_iter()
      .collect(),
  })
}

async fn read_secret_view(
  s: &AppState,
  name: &str,
) -> Result<SecretView, ApiError> {
  read_secret_views(s)
    .await?
    .into_iter()
    .find(|v| v.name == name)
    .ok_or_else(|| ApiError::not_found(format!("密钥 {name} 不存在")))
}

pub(super) async fn generate_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<SecretView> {
  auth.require(Perm::Admin)?;
  if name.starts_with(crate::tailscale::HEADSCALE_PREFIX) {
    return Err(
      ApiError::invalid("Headscale 须同时提供登录地址和预授权密钥")
        .into(),
    );
  }
  check_secret_name(&name)?;
  refuse_managed(&name)?;
  crate::secret_policy::reject_system_secret(&name, "随机生成")?;
  let now = now_ms();
  let n = name.clone();
  s.db
    .call_credentials(move |c, key| {
      store_generated_secret(c, key, &n, now)
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(read_secret_view(&s, &name).await?))
}

pub(super) fn store_generated_secret(
  c: &mut rusqlite::Connection,
  key: &db::CredentialsKey,
  name: &str,
  now: i64,
) -> Result<(), ApiError> {
  let tx = c.transaction().map_err(sql_err)?;
  let exists: bool = tx
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
      [name],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if exists {
    return Err(ApiError::invalid(format!("密钥 {name} 已存在")));
  }
  let mut bytes = [0; 32];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("无法生成随机密钥"))?;
  key.put_secret(&tx, name, &hex::encode(bytes), now, false)?;
  tx.commit().map_err(sql_err)
}

pub(super) async fn remove_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  refuse_managed(&name)?;
  let db_name = name.clone();
  let removed = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      crate::protection::guard_acl_secret_change(&tx, &db_name)?;
      let world =
        crate::world::World::from_rows(db::all_resources(&tx)?)?;
      let tasks = crate::tasks::load_rows(&tx)?;
      let mut used: Vec<String> = secret_users(&world, &db_name)
        .into_iter()
        .map(|svc| format!("服务 {svc}"))
        .collect();
      used.extend(crate::secret_policy::other_secret_refs(
        &world,
        tasks.iter().map(|(n, spec, _)| (n.as_str(), &spec.how)),
        &db_name,
      ));
      for svc in crate::deploy_hook::secret_refs(&tx, &db_name)? {
        used.push(format!("deploy_hook:{svc}"));
      }
      for host in crate::registry_creds::secret_refs(&tx, &db_name)? {
        used.push(format!("registry:{host}"));
      }
      let pubsvc =
        crate::public_services::secret_refs(&tx, &db_name)?;
      for p in pubsvc.providers {
        used.push(format!("pubsvc:{p}"));
      }
      for (p, svc) in pubsvc.bindings {
        used.push(format!("pubsvc:{p}/{svc}"));
      }
      if !used.is_empty() {
        used.sort();
        used.dedup();
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("密钥 {db_name} 仍被使用：{}", used.join("、")),
          )
          .with_hint(
            "先从相关服务、任务或配置中移除该密钥引用后再删除",
          ),
        );
      }
      let removed = tx
        .execute(
          "DELETE FROM secrets WHERE name = ?1",
          params![db_name],
        )
        .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(removed)
    })
    .await?;
  if removed > 0 && name == "TAILSCALE_OAUTH" {
    crate::vendor_checks::forget_oauth(&s).await;
  }
  let _ = snapshot::sync_runtime(&s.db).await;
  Ok(Json(json!({ "removed": removed > 0 })))
}

#[derive(Deserialize)]
pub(super) struct RevokeAllRequest {
  pub(super) confirm: Option<String>,
}

pub(super) async fn revoke_all_credentials(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<RevokeAllRequest>,
) -> Result<Response, AppError> {
  auth.require(Perm::Admin)?;
  if req.confirm.as_deref() != Some("revoke-all") {
    return Err(
      ApiError::invalid(
        r#"必须传入 confirm = "revoke-all" 以确认作废全部登录凭证"#,
      )
      .with_hint(
        "该操作会退出所有网页会话并作废全部 API 令牌和门禁凭证",
      )
      .into(),
    );
  }
  let revoked = s.db.call_credentials(revoke_credentials).await?;
  let source = crate::login::source(peer.ip(), &headers);
  crate::audit::login_event(
    &s,
    "credentials_revoke_all",
    &auth.name,
    source.clone(),
  )
  .await;
  crate::security_receipt::send(
    &s,
    &auth.name,
    &source,
    "已作废全部登录凭证（会话、令牌、门禁密钥）".into(),
  )
  .await;
  Ok((
    [(axum::http::header::SET_COOKIE, crate::login::expired_session_cookie(peer.ip(), &headers))],
    Json(json!({
      "revoked": revoked,
      "next": "网页请用管理员密码重新登录；CLI 请在页面重新生成令牌后执行 wharf login",
    })),
  ).into_response())
}

fn revoke_credentials(
  c: &mut rusqlite::Connection,
  key: &db::CredentialsKey,
) -> Result<Value, ApiError> {
  let tx = c.transaction().map_err(sql_err)?;
  let sessions =
    tx.execute("DELETE FROM sessions", []).map_err(sql_err)?
      + tx
        .execute("DELETE FROM sso_user_sessions", [])
        .map_err(sql_err)?;
  let api_tokens =
    tx.execute("DELETE FROM api_tokens", []).map_err(sql_err)?;
  let gate_keys =
    tx.execute("DELETE FROM gate_keys", []).map_err(sql_err)?;
  let join_tokens = tx.execute(
    "UPDATE agents SET join_token_hash = NULL, join_expires_at = NULL WHERE join_token_hash IS NOT NULL",
    [],
  ).map_err(sql_err)?;
  crate::gate::passes::revoke_all(&tx, crate::db::now_ms())?;
  crate::gate::revocations::record_all(&tx)?;
  {
    let mut stmt = tx
      .prepare("SELECT username FROM sso_users")
      .map_err(sql_err)?;
    let sso_names: Vec<String> = stmt
      .query_map([], |r| r.get(0))
      .map_err(sql_err)?
      .collect::<Result<_, _>>()
      .map_err(sql_err)?;
    drop(stmt);
    for name in sso_names {
      crate::gate::revocations::record_subject(&tx, name)?;
    }
  }
  crate::gate::revocations::rotate_refresh_seed(&tx, key)?;
  crate::oidc::rotate_refresh_seed(&tx, key)?;
  crate::oidc::revoke_all_tokens(&tx, crate::db::now_ms())?;
  tx.commit().map_err(sql_err)?;
  crate::gate::clear_tickets();
  crate::oidc::clear_codes();
  crate::device_auth::clear_pending();
  crate::passkey::clear_all_challenges();
  Ok(
    json!({ "sessions": sessions, "api_tokens": api_tokens, "gate_keys": gate_keys, "join_tokens": join_tokens }),
  )
}
