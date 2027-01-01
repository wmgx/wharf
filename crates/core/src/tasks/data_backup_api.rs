//! 脚本任务 `/data` 备份浏览、手动触发、留底与解锁 HTTP 接口（全部拒绝 `--services` 作用域令牌）。

use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, State},
  response::Response,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{REST_SERVER_PORT, ResticAction, ResticTarget},
  backup::{
    BackupDiffView, BackupExtractMeta, BackupKeepResult,
    BackupLsView, BackupRunRequest, EXTRACT_LIMIT,
    normalize_snapshot_rel, validate_snapshot_id,
  },
  plan::ApplyResponse,
  view::{BackupUnlockResult, BackupsView, Perm},
};

use crate::{
  api::{ApiResult, AppError},
  apply,
  auth::Auth,
  backup::{
    self, ListQuery, UnlockRequest,
    browse::{BrowseQuery, KeepRequest, stream_extract},
  },
  hub::ProgressFn,
  locks::LockSpec,
  planner::Step,
  snapshot,
  state::AppState,
};

use super::{
  check_task_location, local_call, missing_target, repo_name,
  require_script, resolve_task_target, script_backup, task_http_pair,
  task_job, task_key_secret, task_location,
};

fn require_unscoped(auth: &Auth, perm: Perm) -> Result<(), AppError> {
  auth.require(perm)?;
  if let Some(allowed) = &auth.services {
    return Err(
      crate::token_scope::forbidden(&auth.name, allowed, "").into(),
    );
  }
  Ok(())
}

/// `GET /api/tasks/{name}/backups?from=`
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<ListQuery>,
) -> ApiResult<BackupsView> {
  require_unscoped(&auth, Perm::Read)?;
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let repo_target = resolve_task_target(
    &s,
    &snap,
    &name,
    &spec,
    query.from.as_deref(),
  )
  .await?;
  let policy = script_backup(&spec);
  let target = policy.map(|b| b.to.clone());
  let records = backup::records(&s, &repo_name(&name), 20).await?;
  let mut snapshots = vec![];
  let mut snapshots_error = None;
  if let Some(target) = repo_target.as_ref() {
    let key = task_key_secret(&s, &name).await?;
    let cancel = CancellationToken::new();
    let _cancel = cancel.clone().drop_guard();
    if let Some(key) = key {
      match local_call(
        &s,
        &snap,
        (target, &name),
        &key,
        ResticAction::Snapshots,
        &cancel,
      )
      .await
      {
        Ok(list) => snapshots = list,
        Err(e) => {
          snapshots_error =
            Some(crate::log_redact::redact_text(&e.to_string()));
        }
      }
    }
  }
  Ok(Json(BackupsView {
    exclude: policy.map(|p| p.exclude.clone()).unwrap_or_default(),
    retention: policy.and_then(|p| p.retention),
    pending_move: None,
    service: name,
    target,
    snapshot_target: repo_target,
    records,
    snapshots,
    snapshots_error,
  }))
}

/// `POST /api/tasks/{name}/backups`
pub async fn run_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  body: Option<Json<BackupRunRequest>>,
) -> ApiResult<ApplyResponse> {
  require_unscoped(&auth, Perm::Apply)?;
  let options = body.map(|Json(body)| body).unwrap_or_default();
  options.validate()?;
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  if script_backup(&spec).is_none() {
    return Err(
      ApiError::invalid(format!("任务 {name} 没有开启备份"))
        .suggest(format!(
          "wharf ops task backup enable {name} --to <server>"
        ))
        .into(),
    );
  }
  Ok(Json(
    apply::start_task_by(
      s.clone(),
      format!("备份定时任务 {name}"),
      Step::TaskBackup {
        task: name,
        options,
        scheduled: false,
      },
      Some(apply::format_actor(&auth)),
    )
    .await?,
  ))
}

/// `GET /api/tasks/{name}/backups/ls`
pub async fn ls(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<BrowseQuery>,
) -> ApiResult<BackupLsView> {
  require_unscoped(&auth, Perm::Read)?;
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let target =
    resolve_task_target(&s, &snap, &name, &spec, q.from.as_deref())
      .await?
      .ok_or_else(|| missing_target(&name))?;
  let key = task_key_secret(&s, &name)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let mut result: BackupLsView = local_call(
    &s,
    &snap,
    (&target, &name),
    &key,
    ResticAction::Ls {
      snapshot: q.snapshot,
      path: q.path,
      recursive: q.recursive,
      limit: q.limit,
    },
    &cancel,
  )
  .await?;
  result.target = target;
  Ok(Json(result))
}

/// `GET /api/tasks/{name}/backups/extract`
pub async fn extract(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<BrowseQuery>,
) -> Result<Response, AppError> {
  require_unscoped(&auth, Perm::Read)?;
  let path = normalize_snapshot_rel(&q.path)?;
  if path.is_empty() {
    return Err(ApiError::invalid("请指定快照中的普通文件").into());
  }
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let target =
    resolve_task_target(&s, &snap, &name, &spec, q.from.as_deref())
      .await?
      .ok_or_else(|| missing_target(&name))?;
  let key = task_key_secret(&s, &name)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let meta: BackupExtractMeta = local_call(
    &s,
    &snap,
    (&target, &name),
    &key,
    ResticAction::ExtractPrepare {
      snapshot: q.snapshot,
      path: path.to_owned(),
      max_bytes: EXTRACT_LIMIT,
    },
    &cancel,
  )
  .await?;
  stream_extract(s, target, name, ResticTarget::TaskData, meta)
}

/// `GET /api/tasks/{name}/backups/diff`
pub async fn diff(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<BrowseQuery>,
) -> ApiResult<BackupDiffView> {
  require_unscoped(&auth, Perm::Read)?;
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let target =
    resolve_task_target(&s, &snap, &name, &spec, q.from.as_deref())
      .await?
      .ok_or_else(|| missing_target(&name))?;
  let key = task_key_secret(&s, &name)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  if let Some(base) = q.base {
    return Ok(Json(
      local_call(
        &s,
        &snap,
        (&target, &name),
        &key,
        ResticAction::DiffSnapshots {
          base,
          target: q.snapshot,
          limit: q.limit,
        },
        &cancel,
      )
      .await?,
    ));
  }
  let repo = repo_name(&name);
  let guard = s
    .locks
    .acquire(LockSpec::Backup(repo.clone()), "预览任务备份差异")?;
  // 锁内重读任务所在服务器。
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let target =
    resolve_task_target(&s, &snap, &name, &spec, q.from.as_deref())
      .await?
      .ok_or_else(|| missing_target(&name))?;
  guard.reserve_backup_target(target.clone())?;
  let w = task_location(&snap, &spec.server, target);
  check_task_location(
    &s,
    &snap,
    &w,
    &name,
    crate::link::ProbeMode::Plan,
  )
  .await?;
  let progress: ProgressFn = Arc::new(|_| {});
  backup::ensure_server_for(
    &s,
    &snap,
    &w,
    None,
    Some(&name),
    &progress,
    &cancel,
  )
  .await?;
  let (http, _) = task_http_pair(&s, &name).await?;
  let action = ResticAction::DiffLocal {
    snapshot: q.snapshot,
    excludes: script_backup(&spec)
      .map(|p| p.exclude.clone())
      .unwrap_or_default(),
    limit: q.limit,
  };
  let timeout = backup::restic_call_timeout(&action);
  let result: BackupDiffView = s
    .hub
    .call(
      &w.server,
      task_job(
        &snap,
        &w.server,
        &name,
        backup::rest_repo(
          &w.target_ip,
          REST_SERVER_PORT,
          &repo,
          &http,
        ),
        &key,
        action,
      ),
      timeout,
      None,
      &cancel,
    )
    .await?;
  Ok(Json(result))
}

/// `POST /api/tasks/{name}/backups/keep`
pub async fn keep(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<KeepRequest>,
) -> ApiResult<BackupKeepResult> {
  require_unscoped(&auth, Perm::Apply)?;
  validate_snapshot_id(&req.snapshot)?;
  if let Some(note) = &req.note {
    wharf_api_types::backup::validate_note(note)?;
    if req.clear_note {
      return Err(
        ApiError::invalid("设置备注和清除备注不能同时使用").into(),
      );
    }
  }
  let repo = repo_name(&name);
  let guard = s
    .locks
    .acquire(LockSpec::Backup(repo.clone()), "修改任务快照留底")?;
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let target = resolve_task_target(
    &s,
    &snap,
    &name,
    &spec,
    req.target.as_deref(),
  )
  .await?
  .ok_or_else(|| missing_target(&name))?;
  guard.reserve_backup_target(target.clone())?;
  let key = task_key_secret(&s, &name)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  if req.keep {
    backup::guard_kept(&s, &repo).await?;
  }
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let (old_snapshot, snapshot) = local_call(
    &s,
    &snap,
    (&target, &name),
    &key,
    ResticAction::Tag {
      snapshot: req.snapshot,
      keep: req.keep,
      note: req.note,
      clear_note: req.clear_note,
    },
    &cancel,
  )
  .await?;
  Ok(Json(BackupKeepResult {
    service: name,
    target,
    old_snapshot,
    snapshot,
  }))
}

/// `POST /api/tasks/{name}/backups/unlock`
pub async fn unlock(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  body: Option<Json<UnlockRequest>>,
) -> ApiResult<BackupUnlockResult> {
  require_unscoped(&auth, Perm::Apply)?;
  let req = body.map(|Json(req)| req).unwrap_or_default();
  let repo = repo_name(&name);
  let guard = s
    .locks
    .acquire(LockSpec::Backup(repo), "解锁任务备份仓库")?;
  let spec = crate::tasks::load_one(&s, &name).await?;
  require_script(&spec)?;
  let snap = snapshot::load(&s.db).await?;
  let target = resolve_task_target(
    &s,
    &snap,
    &name,
    &spec,
    req.target.as_deref(),
  )
  .await?
  .ok_or_else(|| missing_target(&name))?;
  guard.reserve_backup_target(target.clone())?;
  let key = task_key_secret(&s, &name)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  local_call::<serde_json::Value>(
    &s,
    &snap,
    (&target, &name),
    &key,
    ResticAction::Unlock {
      remove_all: !req.stale_only,
    },
    &cancel,
  )
  .await?;
  Ok(Json(BackupUnlockResult {
    target,
    stale_only: req.stale_only,
    unlocked: true,
  }))
}
