//! 脚本任务 `/data` 恢复（走 plan/apply，默认先给当前 `/data` 留底快照）。

use rusqlite::params;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    BackupSummary, REST_SERVER_PORT, ResticAction,
    ResticPreflightMode, Snapshot,
  },
  backup::validate_snapshot_id,
  plan::{Action, Impact, Layer, TaskRestorePlan},
  validate_name,
  view::TaskKind,
};

use crate::{
  auth::Auth,
  backup::{self, RESTIC_TIMEOUT},
  db::sql_err,
  hub::ProgressFn,
  planner::{self, Builder, Planned, Step},
  snapshot,
  state::AppState,
};

use super::{
  check_task_location, local_call, missing_target, repo_name,
  require_script, resolve_task_target, task_http_pair, task_job,
  task_key_secret, task_location, task_preflight,
};

fn task_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("没有定时任务 {name}"))
    .with_hint("wharf ops task ls")
}

fn task_stale(name: &str) -> ApiError {
  ApiError::new(
    ErrorCode::PlanStale,
    format!("plan 之后定时任务 {name} 已被修改或删除"),
  )
  .with_hint("重新生成恢复计划后再执行")
}

/// 生成脚本任务 `/data` 恢复计划（`PlanInput::TaskRestore`）。
pub(crate) async fn plan_restore(
  state: &AppState,
  auth: &Auth,
  req: TaskRestorePlan,
) -> Result<Planned, ApiError> {
  validate_name("task", &req.task)?;
  validate_snapshot_id(&req.snapshot)?;
  let task_name = req.task.clone();
  let (current_spec, version, created_at) = state
    .db
    .call(move |c| {
      crate::tasks::load_one_with_version_in(c, &task_name)?
        .ok_or_else(|| task_not_found(&task_name))
    })
    .await?;
  require_script(&current_spec)?;
  let snap = snapshot::load(&state.db).await?;
  let core_server = crate::join::core_server_of(&snap);
  crate::tasks::need_change_perm(
    auth,
    &current_spec,
    &snap.world,
    core_server.as_deref(),
  )
  .map_err(|e| e.0)?;
  let target = resolve_task_target(
    state,
    &snap,
    &req.task,
    &current_spec,
    req.from.as_deref(),
  )
  .await?
  .ok_or_else(|| missing_target(&req.task))?;
  let w = task_location(&snap, &current_spec.server, target.clone());
  check_task_location(
    state,
    &snap,
    &w,
    &req.task,
    crate::link::ProbeMode::Plan,
  )
  .await?;
  let key = task_key_secret(state, &req.task)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let snapshots: Vec<Snapshot> = local_call(
    state,
    &snap,
    (&target, &req.task),
    &key,
    ResticAction::Snapshots,
    &cancel,
  )
  .await?;
  let chosen = if req.snapshot == "latest" {
    snapshots
      .into_iter()
      .next()
      .ok_or_else(|| ApiError::not_found("没有找到可恢复的快照"))?
  } else {
    let mut matches = snapshots
      .into_iter()
      .filter(|s| s.id.starts_with(&req.snapshot));
    let first = matches.next().ok_or_else(|| {
      ApiError::not_found(format!("没有找到快照 {}", req.snapshot))
    })?;
    if matches.next().is_some() {
      return Err(ApiError::invalid("快照 id 不唯一，请使用完整 id"));
    }
    first
  };
  let mut b = Builder::default();
  if crate::tasks::is_running(&req.task) {
    b.warnings.push(format!(
      "任务 {} 当前正在运行，执行恢复时将拒绝；请等待结束或取消后再执行",
      req.task
    ));
  }
  let address = format!("task/{}", req.task);
  let data_dir = format!("/srv/{}/data", repo_name(&req.task));
  if req.pre_snapshot {
    b.warnings.push(format!(
      "恢复前将先为 {} 上当前的 {data_dir} 创建一份留底快照（若目录不存在则跳过），且旧目录也会改名保留在 /srv/.wharf-restore/ 下",
      w.server
    ));
  } else {
    b.warnings.push(format!(
      "已跳过恢复前快照；{} 上原 {data_dir} 仍会改名保留在 /srv/.wharf-restore/ 下",
      w.server
    ));
  }
  let item_id = b.item(
    address,
    Layer::Volume,
    Action::Update,
    Some(json!({ "server": w.server, "dir": data_dir })),
    Some(json!({
      "server": w.server,
      "dir": data_dir,
      "from": target,
      "snapshot": chosen.id,
      "pre_snapshot": req.pre_snapshot,
    })),
    vec![Impact::DataLoss],
    format!(
      "将任务 {} 的 /data 恢复到快照 {}（来自 {}）",
      req.task, chosen.short_id, target
    ),
  );
  b.step(
    vec![item_id],
    format!(
      "恢复任务 {} 的 /data 到快照 {}",
      req.task, chosen.short_id
    ),
    Step::TaskRestore {
      task: req.task.clone(),
      server: w.server,
      target,
      snapshot: chosen.id,
      pre_snapshot: req.pre_snapshot,
      expected_version: version,
      expected_created_at: created_at,
    },
  );
  let mut base_versions = snap.world.versions();
  base_versions.insert(format!("task/{}", req.task), version);
  let mut planned = planner::finish_plan(
    b,
    base_versions,
    vec![],
    req.note,
    false,
    None,
  );
  crate::plan_baseline::attach(
    &snap,
    &snap.world,
    &mut planned.plan,
    &planned.steps,
    &planned.writes,
    &planned.route_effects,
    &mut planned.baseline_scope,
  );
  Ok(planned)
}

pub(crate) fn check_restore_apply_in_tx(
  state: &AppState,
  c: &rusqlite::Connection,
  task: &str,
  expected_server: &str,
  target: &str,
  expected_version: u64,
  expected_created_at: i64,
) -> Result<(), ApiError> {
  let Some((spec, version, created_at)) =
    crate::tasks::load_one_with_version_in(c, task)?
  else {
    return Err(task_stale(task));
  };
  if !matches!(spec.how, TaskKind::Script { .. })
    || spec.server != expected_server
    || version != expected_version
    || (expected_created_at != 0 && created_at != expected_created_at)
  {
    return Err(task_stale(task));
  }
  let target_exists: bool = c
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = ?1 AND name = ?2)",
      params![crate::world::KIND_SERVER, target],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if !target_exists {
    return Err(crate::world::server_not_found(target));
  }
  if expected_server == target {
    return Err(ApiError::invalid(format!(
      "任务 {task} 现在就在备份服务器 {target} 上，无法恢复"
    )));
  }
  state.hub.require_task_data_backup(expected_server)?;
  state.hub.require_task_data_backup(target)?;
  Ok(())
}

/// 执行 `Step::TaskRestore`：控制面已持 `LockSpec::apply(["wharf-task-<task>"])`、`reserve_backup_target` 与 `RunGuard`。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_restore(
  state: &AppState,
  task: &str,
  expected_server: &str,
  target: &str,
  snapshot_id: &str,
  pre_snapshot: bool,
  (expected_version, expected_created_at): (u64, i64),
  progress: ProgressFn,
  cancel: &CancellationToken,
  already_guarded: bool,
) -> Result<(), ApiError> {
  let _run_guard = if already_guarded {
    None
  } else {
    Some(
      crate::tasks::RunGuard::acquire_for(task, "任务正在恢复数据中")
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::Busy,
            format!("任务 {task} 正在运行，请等待结束或取消后再恢复"),
          )
        })?,
    )
  };
  let task_owned = task.to_string();
  let (spec, version, created_at) = state
    .db
    .call(move |c| {
      crate::tasks::load_one_with_version_in(c, &task_owned)?
        .ok_or_else(|| task_stale(&task_owned))
    })
    .await?;
  if !matches!(spec.how, TaskKind::Script { .. })
    || spec.server != expected_server
    || version != expected_version
    || (expected_created_at != 0 && created_at != expected_created_at)
  {
    return Err(task_stale(task));
  }
  let snap = snapshot::load(&state.db).await?;
  let w = task_location(&snap, &spec.server, target.to_string());
  let repo = repo_name(task);
  check_task_location(
    state,
    &snap,
    &w,
    task,
    crate::link::ProbeMode::Persist,
  )
  .await?;
  let key = task_key_secret(state, task)
    .await?
    .ok_or_else(|| ApiError::not_found("没有任务备份仓库口令"))?;
  let (http, _) = task_http_pair(state, task).await?;
  backup::ensure_server_for(
    state,
    &snap,
    &w,
    None,
    Some(task),
    &progress,
    cancel,
  )
  .await?;
  task_preflight(
    state,
    &snap,
    &w,
    task,
    (&key, &http),
    ResticPreflightMode::Restore {
      snapshot: snapshot_id.to_string(),
    },
    &progress,
    cancel,
  )
  .await?;
  if pre_snapshot {
    progress("恢复前先为当前 /data 创建留底快照".into());
    let short = &snapshot_id[..8.min(snapshot_id.len())];
    let pre = state
      .hub
      .call::<BackupSummary>(
        &w.server,
        backup::limit_job(
          task_job(
            &snap,
            &w.server,
            task,
            backup::rest_repo(
              &w.target_ip,
              REST_SERVER_PORT,
              &repo,
              &http,
            ),
            &key,
            ResticAction::Backup {
              host: w.server.clone(),
              excludes: Vec::new(),
              keep: false,
              note: Some(format!("恢复 {short} 前留底")),
            },
          ),
          state,
          &snap,
          (&w.server, &w.target),
          &progress,
        ),
        RESTIC_TIMEOUT,
        Some(progress.clone()),
        cancel,
      )
      .await;
    match pre {
      Ok(summary) => {
        let id =
          &summary.snapshot_id[..8.min(summary.snapshot_id.len())];
        progress(format!("已为当前 /data 创建恢复前留底快照 {id}"));
      }
      Err(e) if e.code == ErrorCode::NotFound => {
        progress(
          "当前服务器尚无 /data 目录，跳过恢复前留底快照".into(),
        );
      }
      Err(e) => return Err(e),
    }
  }
  state
    .hub
    .call::<serde_json::Value>(
      &w.server,
      backup::limit_job(
        task_job(
          &snap,
          &w.server,
          task,
          backup::rest_repo(
            &w.target_ip,
            REST_SERVER_PORT,
            &repo,
            &http,
          ),
          &key,
          ResticAction::Restore {
            snapshot: snapshot_id.to_string(),
          },
        ),
        state,
        &snap,
        (&w.server, &w.target),
        &progress,
      ),
      RESTIC_TIMEOUT,
      Some(progress.clone()),
      cancel,
    )
    .await?;
  Ok(())
}
