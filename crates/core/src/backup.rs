//! 备份和恢复：服务的 `/srv/<service>/` 用 restic 备份到另一台服务器。
//!
//! - 备份服务器上跑 rest-server（只听内网地址、要账号、只能追加），
//!   第一次备份时自动部署，之后配置不变就不动它；
//! - 流程是"停止、备份、启动"（参考 offen/docker-volume-backup），数据库类服务也能得到一致的快照；
//!   备份失败也会把服务启动回来；
//! - 旧快照在备份服务器本机清理：保留最近 7 天、4 周、6 个月各一份；
//! - 仓库口令和 rest-server 账号由控制面生成，存在密钥里，不经过对话、不打印。

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, BackupSummary, OneTimeSecret, ProjectUp,
    ProjectUpResult, REST_SERVER_PORT, ResticAction, ResticJob,
    ResticKeyInfo, ResticPreflight, ResticPreflightMode,
    ResticPreflightResult, ResticRepo, Snapshot, StoppedContainers,
  },
  backup::{BackupRetention, BackupRunRequest, KEEP_TAG},
  plan::ApplyResponse,
  view::{
    BackupRecord, BackupUnlockResult, BackupsView, Perm,
    RestoreRequest,
  },
};

use crate::{
  api::{ApiResult, service_not_found},
  apply,
  auth::Auth,
  db::{self, json_err, now_ms, sql_err, to_time},
  hub::ProgressFn,
  planner::Step,
  render::{self, BACKUP_PROJECT},
  snapshot::{self, Snapshot as Snap},
  state::AppState,
};

const LEGACY_KEY_SECRET: &str = "WHARF_BACKUP_KEY";
const LEGACY_HTTP_SECRET: &str = "WHARF_BACKUP_HTTP";
const LEGACY_HTTP_HASH_SECRET: &str = "WHARF_BACKUP_HTTP_HASH";
pub(crate) mod browse;
mod maint;
mod repo;
mod restore;
mod run;

pub use maint::{
  check_all, cleanup_legacy, maintenance, migrate_all, unlock,
};
pub(crate) use maint::{
  ensure_repo_has_service_key, guard_kept, prune_action,
};
#[cfg(test)]
use repo::target_htpasswd;
use repo::{
  check_location, local_call, location, missing_target,
  resolve_target, service_http_pair,
};
pub(crate) use repo::{
  deploy_server, ensure_http_pair, ensure_server, ensure_server_for,
  ensure_service_creds, job, limit_job, old_agent, random_hex,
  repository_secrets, require_isolation, require_safe_backup,
  rest_repo, restic_call_timeout, restore_target, service_target,
};
pub use restore::{restore, restore_now};
#[cfg(test)]
use run::backup;
pub use run::{backup_with_options, records, run_now};
pub(crate) use run::{evaluate_backup_spike, record, spike_issues};

pub const SECRET_PREFIX: &str = "WHARF_BACKUP_";
pub(crate) const KEY_PREFIX: &str = "WHARF_BACKUP_KEY_";
pub const HTTP_PREFIX: &str = "WHARF_BACKUP_HTTP_";
pub const HTTP_HASH_PREFIX: &str = "WHARF_BACKUP_HTTP_HASH_";

const STOP_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub(crate) const RESTIC_TIMEOUT: Duration =
  Duration::from_secs(6 * 3600);
const SERVER_TIMEOUT: Duration = Duration::from_secs(20 * 60);
pub(crate) const LIST_TIMEOUT: Duration = Duration::from_secs(3 * 60);

pub(crate) struct ServiceCreds {
  pub(crate) key: String,
  http: String,
}

/// 一次备份或恢复要用到的位置信息。
pub(crate) struct Where {
  /// 数据所在的服务器（最近一次部署的位置）。
  pub(crate) server: String,
  /// 备份服务器。
  pub(crate) target: String,
  pub(crate) target_ip: String,
}

/// 停服后只启动本次停掉的容器。
async fn stop(
  state: &AppState,
  w: &Where,
  service: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<StoppedContainers, ApiError> {
  if cancel.is_cancelled() {
    return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
  }
  progress(format!("停止 {} 上的 {service}", w.server));
  crate::apply::call_with_stop_timeout(
    state,
    (&w.server, service),
    AgentOp::ServiceStopForData {
      project: service.to_string(),
    },
    STOP_TIMEOUT,
    progress,
    cancel,
  )
  .await
}

async fn start(
  state: &AppState,
  w: &Where,
  service: &str,
  stopped: StoppedContainers,
  should_start: bool,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  if !should_start || stopped.containers.is_empty() {
    return Ok(());
  }
  progress(format!("启动 {} 上的 {service}", w.server));
  state
    .hub
    .call::<bool>(
      &w.server,
      AgentOp::ProjectStart {
        project: service.to_string(),
        containers: stopped.containers,
      },
      STOP_TIMEOUT,
      Some(progress.clone()),
      &CancellationToken::new(),
    )
    .await?;
  Ok(())
}

async fn call_source<T: serde::de::DeserializeOwned>(
  state: &AppState,
  (server, conn): (&str, Option<u64>),
  op: AgentOp,
  timeout: Duration,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<T, ApiError> {
  let progress = Some(progress.clone());
  if let Some(conn) = conn {
    state
      .hub
      .call_bound((server, conn), op, timeout, progress, cancel)
      .await
  } else {
    state.hub.call(server, op, timeout, progress, cancel).await
  }
}

#[allow(clippy::too_many_arguments)]
async fn preflight(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  service: &str,
  creds: &ServiceCreds,
  mode: ResticPreflightMode,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(ResticPreflightResult, Option<u64>), ApiError> {
  let backup = matches!(&mode, ResticPreflightMode::Backup);
  let conn = crate::shared_volumes::consumers_on(
    &snap.world,
    service,
    &w.server,
  )
  .next()
  .map(|_| state.hub.shared_volumes_conn_id(&w.server))
  .transpose()?;
  let managed_mounts =
    crate::data::mounts(service, &snap.world.services[service].spec)
      .into_iter()
      .filter(|m| m.kind == wharf_api_types::view::DataKind::Managed)
      .map(|m| m.source)
      .collect();
  let op = job(
    snap,
    &w.server,
    service,
    rest_repo(&w.target_ip, REST_SERVER_PORT, service, &creds.http),
    &creds.key,
    ResticAction::Preflight(ResticPreflight {
      mode,
      managed_mounts,
    }),
  );
  let result: ResticPreflightResult = call_source(
    state,
    (&w.server, conn),
    op,
    SERVER_TIMEOUT,
    progress,
    cancel,
  )
  .await?;
  if result.is_mountpoint && !backup {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("/srv/{service} 本身是独立挂载点"),
      )
      .with_hint(format!(
        "如将数据盘改挂到 /srv/{service}/data，恢复期间仍须卸载服务目录及其子目录的所有挂载"
      )),
    );
  }
  if !result.conflicting_users.is_empty() {
    let users = result
      .conflicting_users
      .iter()
      .map(|u| {
        format!(
          "{}（容器 {}，挂载 {}）",
          u.project.as_deref().unwrap_or(&u.container),
          u.container,
          u.source
        )
      })
      .collect::<Vec<_>>()
      .join("、");
    let hint = if backup {
      "先用 wharf service stop 停止共用该目录的服务，或将对方挂载改为只读（:ro）"
    } else {
      "先用 wharf service stop 停止共用该目录的服务，并停止其他挂载该目录的容器，再恢复"
    };
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("无法安全操作 /srv/{service}，其他活动挂载：{users}"),
      )
      .with_hint(hint),
    );
  }
  if backup {
    for m in &result.escaped_mounts {
      progress(format!(
        "不在备份范围：{} -> {}",
        m.source, m.resolved
      ));
    }
  }
  Ok((result, conn))
}

pub(crate) fn old_backup_v2(server: &str) -> ApiError {
  ApiError::new(ErrorCode::Conflict, format!("服务器 {server} 的 agent 版本旧，不支持备份浏览、差异预览、留底、排除与自定义保留策略"))
    .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
    .suggest("wharf ops upgrade")
}

fn combine_restart(
  result: Result<(), ApiError>,
  started: Result<(), ApiError>,
  service: &str,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  match (result, started) {
    (Ok(()), Ok(())) => Ok(()),
    (Err(e), Ok(())) => Err(e),
    (result, Err(restart)) => {
      let msg = format!(
        "重启失败：{restart}。请手动拉起服务：wharf service deploy {service}"
      );
      progress(msg.clone());
      Err(result.err().unwrap_or(restart).with_hint(msg))
    }
  }
}

// ---- 接口 ----

#[derive(Default, Deserialize)]
pub struct ListQuery {
  #[serde(default)]
  pub from: Option<String>,
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<ListQuery>,
) -> ApiResult<BackupsView> {
  auth.require(Perm::Read)?;
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load(&s.db).await?;
  let repo_target =
    resolve_target(&s, &snap, &name, query.from.as_deref()).await?;
  let target = snap.world.services[&name]
    .spec
    .backup
    .as_ref()
    .map(|backup| backup.to.clone());
  let records = records(&s, &name, 20).await?;
  let mut snapshots = vec![];
  let mut snapshots_error = None;
  if let Some(target) = repo_target.as_ref() {
    let (key, legacy) = repository_secrets(&s, &name).await?;
    let cancel = CancellationToken::new();
    let _cancel = cancel.clone().drop_guard();
    let has_key = key.is_some();
    let mut listed: Result<Vec<Snapshot>, ApiError> = Ok(vec![]);
    if let Some(key) = key {
      listed = local_call(
        &s,
        &snap,
        (target, &name),
        &key,
        ResticAction::Snapshots,
        &cancel,
      )
      .await;
    }
    if let Some(legacy) = legacy
      && (!has_key
        || matches!(&listed, Err(e) if e.code == ErrorCode::Forbidden
        || (e.code == ErrorCode::AgentFailed && !s.hub.supports_backup_isolation(target))))
    {
      listed = local_call(
        &s,
        &snap,
        (target, &name),
        &legacy,
        ResticAction::Snapshots,
        &cancel,
      )
      .await;
    }
    match listed {
      Ok(list) => snapshots = list,
      Err(e) => {
        snapshots_error =
          Some(crate::log_redact::redact_text(&e.to_string()));
      }
    }
  }
  let policy = snap.world.services[&name].spec.backup.as_ref();
  Ok(Json(BackupsView {
    exclude: policy.map(|p| p.exclude.clone()).unwrap_or_default(),
    retention: policy.and_then(|p| p.retention),
    pending_move: snap
      .pending
      .backup_moves
      .get(&name)
      .map(|p| p.status.clone()),
    service: name,
    target,
    snapshot_target: repo_target,
    records,
    snapshots,
    snapshots_error,
  }))
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MigrationStatus {
  Verified,
  Legacy,
  Migrated,
  AlreadyOk,
  NoRepo,
  SkippedOffline,
  Failed,
}

#[derive(Serialize)]
pub struct MigrateReport {
  repositories: Vec<MigrationResult>,
}

#[derive(Serialize)]
struct MigrationResult {
  target: String,
  service: String,
  status: MigrationStatus,
  #[serde(skip_serializing_if = "Option::is_none")]
  error: Option<ApiError>,
}

#[derive(Deserialize, Serialize)]
pub struct CleanupRequest {
  #[serde(default)]
  confirm: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  skip_snapshot: bool,
}

#[derive(Serialize)]
pub struct CleanupReport {
  removed_keys: usize,
  deleted_secrets: usize,
}

#[derive(Deserialize, Default)]
pub struct UnlockRequest {
  #[serde(default)]
  pub target: Option<String>,
  #[serde(default)]
  pub stale_only: bool,
}

#[cfg(test)]
#[path = "backup_isolation_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
mod bandwidth_tests;
