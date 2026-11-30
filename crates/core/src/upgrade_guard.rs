//! 控制面升级前健康体检（`GET /api/upgrade/preflight`）与控制面自身回滚
//!（`GET/POST /api/upgrade/rollback`）。

use std::sync::Arc;

use axum::{
  Extension, Json,
  extract::{Query, State},
};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, BUILD, ErrorCode, VERSION,
  agent::{AgentOp, UpgradeResult},
  exec_guard::{
    CoreRollbackPreview, CoreRollbackRequest, CoreRollbackResult,
    CoreRollbackTarget, UpgradePreflightView, UpgradeServerCheck,
  },
  view::Perm,
};

use crate::{
  agent_upgrade::{
    CORE_PULL_TIMEOUT, build_core_upgrade_job, core_image_for_tag,
    latest_known_build, outdated, reported_build,
  },
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{self, json_err},
  snapshot,
  state::AppState,
};

pub const CORE_ROLLBACK_KEY: &str = "core.rollback.prev";
pub const CORE_ROLLBACK_TAG: &str = "wharf-core-rollback:prev";

/// 磁盘空间阈值：控制面机 < 1 GiB / 普通机 < 512 MiB 硬拦截；< 2 GiB 提醒。
const CORE_MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;
const NODE_MIN_FREE_BYTES: u64 = 512 * 1024 * 1024;
const WARN_FREE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
pub struct RollbackPreviewQuery {
  #[serde(default)]
  pub to_tag: Option<String>,
  #[serde(default)]
  pub snapshot_id: Option<String>,
  #[serde(default)]
  pub restore_db: bool,
}

pub(crate) async fn load_rollback_target(
  db: &db::Db,
) -> Result<Option<CoreRollbackTarget>, ApiError> {
  db.call(|c| {
    let Some(raw) = db::setting(c, CORE_ROLLBACK_KEY)? else {
      return Ok(None);
    };
    Ok(serde_json::from_str(&raw).ok())
  })
  .await
}

pub(crate) async fn record_rollback_target(
  state: &AppState,
  target: CoreRollbackTarget,
) -> Result<(), ApiError> {
  let raw = serde_json::to_string(&target).map_err(json_err)?;
  state
    .db
    .call(move |c| db::set_setting(c, CORE_ROLLBACK_KEY, Some(&raw)))
    .await
}

/// 评估升级前健康体检（纯只读：不写库、不改盘、不发远端 RPC）。
pub(crate) async fn evaluate_preflight(
  state: &AppState,
) -> Result<UpgradePreflightView, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let core_server = crate::core_node::server_of(&snap);
  let persisted = state
    .db
    .call(|c| crate::core_node::load_persisted(c))
    .await?;
  let core_verified = persisted.as_ref().is_some_and(|(srv, pk)| {
    core_server.as_deref() == Some(srv.as_str())
      && state
        .hub
        .connected_identity(srv)
        .is_some_and(|(_, key)| key == *pk)
  });

  let safe_mode = state.is_safe_mode();
  let core_move_frozen = state.core_move.frozen();
  let active_locks = state.locks.snapshot().active;
  let mut blockers = Vec::new();
  let mut warnings = Vec::new();

  if core_move_frozen {
    blockers.push("控制面正在搬迁或已冻结，禁止升级".into());
  }
  if safe_mode {
    warnings.push("控制面处于安全接管模式（safe_mode）".into());
  }
  if !active_locks.is_empty() {
    blockers.push(format!(
      "当前有 {} 个正在执行的操作，请等待完成后升级",
      active_locks.len()
    ));
  }
  match core_server.as_deref() {
    None => blockers.push("尚未识别到控制面所在服务器".into()),
    Some(srv) if !state.hub.is_online(srv) => {
      blockers.push(format!("控制面所在服务器 {srv} 当前离线"));
    }
    Some(srv) if !core_verified => {
      warnings.push(format!(
        "控制面所在服务器 {srv} 尚未完成同机校验（升级时将自动校验）"
      ));
    }
    _ => {}
  }

  if !state.data_dir.as_os_str().is_empty()
    && let Ok((free, required)) =
      crate::db_snapshot::check_space_readonly(&state.data_dir)
    && free < required
  {
    blockers.push(format!(
      "控制面数据盘剩余 {} MiB，低于升级前热快照所需 {} MiB",
      free / (1024 * 1024),
      required.div_ceil(1024 * 1024)
    ));
  }

  let mut servers = Vec::with_capacity(snap.world.servers.len());
  for name in snap.world.servers.keys() {
    let agent = snap.agent(name);
    let joined = agent.is_some_and(|a| a.public_key.is_some());
    let online = state.hub.is_online(name);
    let is_core = core_server.as_deref() == Some(name.as_str());
    let report = agent.and_then(|a| a.report.as_ref());
    let agent_build =
      report.map(|r| r.build.clone()).filter(|b| !b.is_empty());
    let needs_upgrade = online && outdated(agent_build.as_deref());
    let disk_free_bytes = report.and_then(|r| r.disk.map(|d| d.free));
    let docker_disk_free_bytes =
      report.and_then(|r| r.docker_disk.map(|d| d.free));

    let mut s_blockers = Vec::new();
    let mut s_warnings = Vec::new();

    if joined && !online {
      if is_core {
        s_blockers.push("控制面所在服务器离线".into());
      } else {
        s_warnings.push("服务器离线，升级后需上线补升 agent".into());
      }
    }
    if is_core && needs_upgrade {
      s_blockers.push(
        "控制面所在机器的 agent 版本落后，请先运行 wharf server upgrade"
          .into(),
      );
    }
    if let Some(min_free) = [disk_free_bytes, docker_disk_free_bytes]
      .into_iter()
      .flatten()
      .min()
    {
      let threshold = if is_core {
        CORE_MIN_FREE_BYTES
      } else {
        NODE_MIN_FREE_BYTES
      };
      if min_free < threshold {
        s_blockers.push(format!(
          "磁盘剩余 {} MiB，低于 {} MiB 硬阈值",
          min_free / (1024 * 1024),
          threshold / (1024 * 1024)
        ));
      } else if min_free < WARN_FREE_BYTES {
        s_warnings.push(format!(
          "磁盘剩余 {} MiB，建议预留 2 GiB 以上",
          min_free / (1024 * 1024)
        ));
      }
    }

    for b in &s_blockers {
      blockers.push(format!("{name}：{b}"));
    }
    for w in &s_warnings {
      warnings.push(format!("{name}：{w}"));
    }
    let status = if !s_blockers.is_empty() {
      "blocked"
    } else if !s_warnings.is_empty() {
      "warn"
    } else {
      "ok"
    }
    .to_string();

    servers.push(UpgradeServerCheck {
      server: name.clone(),
      online,
      joined,
      is_core,
      agent_build,
      needs_upgrade,
      disk_free_bytes,
      docker_disk_free_bytes,
      status,
      warnings: s_warnings,
      blockers: s_blockers,
    });
  }

  let latest_upgrade_snapshot =
    if state.data_dir.as_os_str().is_empty() {
      None
    } else {
      crate::db_snapshot::latest_upgrade_id(&state.data_dir)
        .ok()
        .flatten()
    };
  let rollback_target = load_rollback_target(&state.db).await?;
  let ready = blockers.is_empty();

  Ok(UpgradePreflightView {
    ready,
    current_version: VERSION.to_string(),
    current_build: BUILD.to_string(),
    latest_build: latest_known_build(),
    core_server,
    core_verified,
    safe_mode,
    core_move_frozen,
    blockers,
    warnings,
    active_locks,
    servers,
    latest_upgrade_snapshot,
    rollback_target,
  })
}

/// 在 `POST /api/upgrade` 派发前执行健康门禁；`force = true` 仅放行非冻结项。
pub(crate) async fn check_before_upgrade(
  state: &AppState,
  force: bool,
) -> Result<(), ApiError> {
  if state.core_move.frozen() {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "控制面正在搬迁或已冻结，禁止升级",
    ));
  }
  if force {
    return Ok(());
  }
  let view = evaluate_preflight(state).await?;
  if !view.ready {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("升级前健康体检未通过：{}", view.blockers.join("；")),
      )
      .with_hint("修复阻塞项后重试，或确认风险后加 --force 强制升级")
      .with_details(serde_json::to_value(&view).unwrap_or_default())
      .suggest("wharf upgrade --dry-run"),
    );
  }
  Ok(())
}

/// `GET /api/upgrade/preflight`：纯只读返回升级体检报告。
pub async fn preflight(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<UpgradePreflightView> {
  auth.require(Perm::Read)?;
  Ok(Json(evaluate_preflight(&s).await?))
}

fn validate_tag(tag: &str) -> Result<(), ApiError> {
  if tag.is_empty()
    || tag.len() > 128
    || !tag.bytes().all(|b| {
      b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
    })
  {
    return Err(ApiError::invalid(format!(
      "镜像标签格式不对：{tag}"
    )));
  }
  Ok(())
}

async fn resolve_rollback_plan(
  state: &AppState,
  to_tag: Option<&str>,
  snapshot_id: Option<&str>,
  restore_db: bool,
) -> Result<CoreRollbackPreview, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let core_server = crate::core_node::server_of(&snap);
  let recorded = load_rollback_target(&state.db).await?;
  let mut blockers = Vec::new();
  let mut warnings = Vec::new();

  if state.core_move.frozen() {
    blockers.push("控制面处于搬迁冻结状态，禁止回滚".into());
  }
  let Some(core_srv) = core_server.as_deref() else {
    blockers.push("尚未识别到控制面所在服务器".into());
    return Ok(CoreRollbackPreview {
      current_version: VERSION.to_string(),
      current_build: BUILD.to_string(),
      core_server,
      can_rollback: false,
      target_image: None,
      target_build: None,
      snapshot_id: None,
      restore_db,
      blockers,
      warnings,
      recorded,
    });
  };
  if !state.hub.is_online(core_srv) {
    blockers.push(format!("控制面所在服务器 {core_srv} 当前离线"));
  } else if let Err(err) = state.hub.exec_guard_v1_conn_id(core_srv) {
    blockers.push(err.message);
  }

  let (target_image, target_build) = if let Some(tag) = to_tag {
    validate_tag(tag)?;
    (
      Some(core_image_for_tag(tag)),
      Some(tag.strip_prefix("sha-").unwrap_or(tag).to_string()),
    )
  } else if let Some(rec) = &recorded {
    let image = if rec.previous_image_id.is_some() {
      CORE_ROLLBACK_TAG.to_string()
    } else {
      rec.previous_image.clone()
    };
    (Some(image), Some(rec.previous_build.clone()))
  } else {
    blockers.push(
      "未找到上次升级记录的上一版镜像，请显式传 --to <tag> 指定回滚版本"
        .into(),
    );
    (None, None)
  };

  let chosen_snapshot = if let Some(id) = snapshot_id {
    Some(id.to_string())
  } else if let Some(rec) = &recorded
    && rec.snapshot_id.is_some()
  {
    rec.snapshot_id.clone()
  } else if !state.data_dir.as_os_str().is_empty() {
    crate::db_snapshot::latest_upgrade_id(&state.data_dir)
      .ok()
      .flatten()
  } else {
    None
  };

  if restore_db {
    match chosen_snapshot.as_deref() {
      None => blockers.push(
        "开启了 --restore-db 但没有可用的升级前热快照，请通过 --snapshot 指定"
          .into(),
      ),
      Some(id) => {
        if !state.data_dir.as_os_str().is_empty()
          && !crate::db_snapshot::exists(&state.data_dir, id)?
        {
          blockers.push(format!("指定的数据库热快照 {id} 不存在"));
        }
      }
    }
    warnings.push(
      "已开启 --restore-db：切回镜像前会先自动恢复该热快照，升级后的配置改动将丢失"
        .into(),
    );
  } else if chosen_snapshot.is_some() {
    warnings.push(
      "默认保留当前数据库不回退；如旧版本因数据库 schema 变更无法启动，请加 --restore-db 恢复升级前热快照"
        .into(),
    );
  }

  let can_rollback = blockers.is_empty() && target_image.is_some();
  Ok(CoreRollbackPreview {
    current_version: VERSION.to_string(),
    current_build: BUILD.to_string(),
    core_server,
    can_rollback,
    target_image,
    target_build,
    snapshot_id: chosen_snapshot,
    restore_db,
    blockers,
    warnings,
    recorded,
  })
}

/// `GET /api/upgrade/rollback`：纯只读预览控制面回滚方案。
pub async fn rollback_preview(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RollbackPreviewQuery>,
) -> ApiResult<CoreRollbackPreview> {
  auth.require(Perm::Read)?;
  let preview = resolve_rollback_plan(
    &s,
    q.to_tag.as_deref(),
    q.snapshot_id.as_deref(),
    q.restore_db,
  )
  .await?;
  Ok(Json(preview))
}

/// `POST /api/upgrade/rollback`：将控制面容器切回上一版或指定标签，可选自动恢复热快照。
pub async fn rollback(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  peer: Option<
    axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
  >,
  headers: axum::http::HeaderMap,
  Extension(audit): Extension<AuditSlot>,
  body: Option<Json<CoreRollbackRequest>>,
) -> ApiResult<CoreRollbackResult> {
  auth.require(Perm::Admin)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let preview = resolve_rollback_plan(
    &s,
    req.to_tag.as_deref(),
    req.snapshot_id.as_deref(),
    req.restore_db,
  )
  .await?;
  if !preview.can_rollback {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "无法回滚控制面：{}",
          preview.blockers.join("；")
        ),
      )
      .with_hint("先修复阻塞项或运行 wharf ops core rollback --dry-run 查看详情")
      .into(),
    );
  }
  let _guard = s
    .locks
    .acquire(crate::locks::LockSpec::Global, "回滚控制面")?;
  let cancel = CancellationToken::new();
  let core = crate::core_node::require_verified(&s, &cancel).await?;
  s.hub.exec_guard_v1_conn_id(&core.server)?;
  let container_id = core.container_id.clone().ok_or_else(|| {
    ApiError::invalid("控制面不在容器里运行，不能自动回滚")
  })?;
  if outdated(reported_build(&s, &core.server).await?.as_deref()) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "控制面所在机器的 agent 版本落后，请先升级 agent",
      )
      .suggest(format!("wharf server upgrade {}", core.server))
      .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .servers
    .get(&core.server)
    .ok_or_else(|| ApiError::not_found("控制面所在服务器已删除"))?;

  let skip = req
    .skip_snapshot
    .then(|| crate::db_snapshot::api_actor(&auth, peer, &headers));
  let pre_snapshot = crate::db_snapshot::before(
    &s,
    crate::db_snapshot::Trigger::PreRestore,
    "控制面回滚前".into(),
    None,
    skip.as_ref(),
  )
  .await?
  .map(|info| info.id);

  let target_image = preview
    .target_image
    .clone()
    .ok_or_else(|| ApiError::internal("缺少回滚目标镜像"))?;
  let restore_snapshot = req
    .restore_db
    .then_some(preview.snapshot_id.clone())
    .flatten();
  let mut job = build_core_upgrade_job(
    &s,
    &core.server,
    snapshot::pull_policy(row),
    container_id,
  );
  job.tag = req.to_tag.clone();
  job.rollback_image = Some(target_image);
  job.restore_snapshot = restore_snapshot.clone();
  audit.set_detail(format!(
    "回滚控制面到 {}{}",
    job.rollback_image.as_deref().unwrap_or_default(),
    restore_snapshot
      .as_deref()
      .map(|id| format!("（恢复快照 {id}）"))
      .unwrap_or_default()
  ));
  let result: UpgradeResult = core
    .call(&s, AgentOp::Upgrade(job), CORE_PULL_TIMEOUT, None, &cancel)
    .await?;
  Ok(Json(CoreRollbackResult {
    image: result.image,
    started: result.started,
    snapshot_restored: restore_snapshot,
    pre_rollback_snapshot: pre_snapshot,
  }))
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;
  use crate::{
    db::Write, security_receipt::tests::auth, world::KIND_SERVER,
  };

  #[tokio::test]
  async fn upgrade_preflight_flags_low_disk_offline_and_busy_locks() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        for srv in ["s1", "s2"] {
          db::apply_write(
            c,
            &Write::Upsert {
              kind: KIND_SERVER.into(),
              name: srv.into(),
              spec: json!({}),
              meta: json!({}),
            },
          )?;
        }
        c.execute(
          "INSERT INTO agents (server, public_key, report) VALUES (?1, ?2, ?3)",
          rusqlite::params![
            "s1",
            "pk-s1",
            json!({
              "version": "0.1.0",
              "hostname": "s1",
              "os": "linux",
              "arch": "amd64",
              "data_dir": "/srv",
              "build": BUILD,
              "disk": {"total": 10_u64 << 30, "free": 200_u64 << 20}
            })
            .to_string()
          ],
        )
        .map_err(db::sql_err)?;
        c.execute(
          "INSERT INTO agents (server, public_key) VALUES ('s2', 'pk-s2')",
          [],
        )
        .map_err(db::sql_err)?;
        db::set_setting(c, crate::core_node::SERVER_KEY, Some("s1"))?;
        db::set_setting(
          c,
          crate::core_node::PUBKEY_KEY,
          Some("pk-s1"),
        )
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |_| Ok(json!({})));
    let _busy = state
      .locks
      .acquire(
        crate::locks::LockSpec::apply(["app".into()]),
        "部署中",
      )
      .unwrap();

    let view = evaluate_preflight(&state).await.unwrap();
    assert!(!view.ready);
    assert!(view.blockers.iter().any(|b| b.contains("正在执行")));
    assert!(view.blockers.iter().any(|b| b.contains("磁盘剩余")));
    assert!(view.warnings.iter().any(|w| w.contains("离线")));
    assert_eq!(view.active_locks.len(), 1);
  }

  #[tokio::test]
  async fn upgrade_rollback_validates_target_and_blocks_old_agent() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: KIND_SERVER.into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        c.execute(
          "INSERT INTO agents (server, public_key) VALUES ('s1', 'pk-s1')",
          [],
        )
        .map_err(db::sql_err)?;
        db::set_setting(c, crate::core_node::SERVER_KEY, Some("s1"))?;
        db::set_setting(
          c,
          crate::core_node::PUBKEY_KEY,
          Some("pk-s1"),
        )
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |_| Ok(json!({})));

    // 1. 旧 agent 且无历史升级记录 -> 不可回滚。
    let p1 = rollback_preview(
      State(state.clone()),
      auth(true),
      Query(RollbackPreviewQuery::default()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap()
    .0;
    assert!(!p1.can_rollback);
    assert!(p1.blockers.iter().any(|b| b.contains("版本较旧")));
    assert!(p1.blockers.iter().any(|b| b.contains("未找到上次升级")));

    // 2. 开启 exec_guard_v1 并写入上一版记录 -> 可预览回滚。
    state.hub.enable_mock_exec_guard_v1("s1");
    record_rollback_target(
      &state,
      CoreRollbackTarget {
        previous_version: "0.1.0".into(),
        previous_build: "abc1234".into(),
        previous_image: "ghcr.io/example/wharf-core:sha-abc1234"
          .into(),
        previous_image_id: Some("sha256:old".into()),
        snapshot_id: Some("20261130-000000Z-upgrade-0001".into()),
        upgraded_at_ms: 1000,
      },
    )
    .await
    .unwrap();
    let p2 = rollback_preview(
      State(state.clone()),
      auth(true),
      Query(RollbackPreviewQuery::default()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap()
    .0;
    assert!(p2.can_rollback);
    assert_eq!(p2.target_image.as_deref(), Some(CORE_ROLLBACK_TAG));
    assert_eq!(
      p2.snapshot_id.as_deref(),
      Some("20261130-000000Z-upgrade-0001")
    );
  }
}
