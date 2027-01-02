//! 部署钩子后台防抖调度与标准重建执行（遵守 M4 写闸门）。

use std::{
  collections::{BTreeSet, HashMap},
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use rusqlite::params;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{ApplyRequest, Plan, PlanRequest, RunStatus},
  spec::Change,
  view::Perm,
};

use super::{git_of, load_by_service};
use crate::{
  apply, db::sql_err, notify::Event, planner, snapshot,
  state::AppState,
};

static DEBOUNCE: LazyLock<Mutex<HashMap<String, u64>>> =
  LazyLock::new(Default::default);

pub(crate) fn clear_debounce(service: &str) {
  DEBOUNCE
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(service);
}

pub(super) fn bump_debounce(service: &str) -> u64 {
  let mut map = DEBOUNCE.lock().unwrap_or_else(|e| e.into_inner());
  let next = map.get(service).copied().unwrap_or(0).wrapping_add(1);
  map.insert(service.to_string(), next);
  next
}

pub(super) fn is_current_generation(
  service: &str,
  generation: u64,
) -> bool {
  DEBOUNCE
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(service)
    .copied()
    == Some(generation)
}

fn safe_plan(plan: &Plan, service: &str) -> Result<(), String> {
  if plan.items.is_empty() {
    return Err("已是最新 commit，无需重建".into());
  }
  if plan.has_preflight_blockers() {
    let summary = plan
      .preflight
      .iter()
      .filter(|item| {
        item.level == wharf_api_types::plan::PreflightLevel::WillFail
      })
      .take(3)
      .map(|item| item.message.as_str())
      .collect::<Vec<_>>()
      .join("；");
    return Err(if summary.is_empty() {
      "计划空跑校验发现确定会失败的问题，已跳过自动部署".into()
    } else {
      format!("计划空跑校验阻断自动部署：{summary}")
    });
  }
  let address = format!("service/{service}");
  let other: BTreeSet<&str> = plan
    .items
    .iter()
    .filter(|i| i.address != address)
    .map(|i| i.address.as_str())
    .collect();
  if !other.is_empty() {
    return Err(format!(
      "还有其他待执行变更：{}",
      other.into_iter().collect::<Vec<_>>().join("、")
    ));
  }
  if !plan.needs_host.is_empty() {
    return Err("计划包含宿主机操作，需手动确认执行".into());
  }
  if !plan.needs_confirm.is_empty() {
    return Err("计划包含高风险确认项，需手动确认执行".into());
  }
  Ok(())
}

pub(super) async fn record_outcome(
  state: &AppState,
  service: &str,
  run_id: Option<&str>,
  commit: Option<&str>,
  status: &str,
  error: Option<String>,
) -> Result<(), ApiError> {
  let service = service.to_string();
  let run_id = run_id.map(str::to_string);
  let commit = commit.map(str::to_string);
  let status = status.to_string();
  state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE deploy_hooks
         SET last_run_id = COALESCE(?2, last_run_id),
             last_commit = COALESCE(?3, last_commit),
             last_status = ?4,
             last_error = ?5
         WHERE service = ?1",
        params![service, run_id, commit, status, error],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
}

pub(super) async fn run_debounced(
  state: Arc<AppState>,
  service: String,
  generation: u64,
  delay: Duration,
) {
  if !delay.is_zero() {
    tokio::time::sleep(delay).await;
  }
  if !is_current_generation(&service, generation) {
    return;
  }
  if state.is_safe_mode() {
    if let Some(_write) =
      state.core_move.background_write("记录部署钩子结果")
    {
      let _ = record_outcome(
        &state,
        &service,
        None,
        None,
        "skipped",
        Some("控制面处于安全接管模式，已跳过自动重建".into()),
      )
      .await;
    }
    return;
  }
  // 阶段 1：短持 M4 写闸门完成规划落库与派发，等待构建前释放，避免阻塞排水。
  let run_id = match dispatch_rebuild(&state, &service).await {
    DispatchOutcome::Skipped => return,
    DispatchOutcome::Started(run_id) => run_id,
  };
  let deadline =
    tokio::time::Instant::now() + Duration::from_secs(80 * 60);
  let (ok, reason) = loop {
    match apply::load_run(&state, &run_id).await {
      Ok(run) if run.status == RunStatus::Succeeded => {
        break (true, None);
      }
      Ok(run) if run.status != RunStatus::Running => {
        let reason = run
          .steps
          .iter()
          .find_map(|step| {
            step.error.as_ref().map(|e| e.message.clone())
          })
          .unwrap_or_else(|| "执行被取消".into());
        break (false, Some(reason));
      }
      Ok(_) => {}
      Err(e) => break (false, Some(e.message)),
    }
    if tokio::time::Instant::now() >= deadline {
      break (false, Some("执行超过 80 分钟没有结束".into()));
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
  };
  // 阶段 2：重新短持写闸门记录最终状态并推送通知。
  let Some(_write) =
    state.core_move.background_write("记录部署钩子结果")
  else {
    tracing::info!(
      service,
      run_id,
      "控制面冻结/排水中，跳过写回部署钩子结果"
    );
    return;
  };
  let commit =
    snapshot::load(&state.db).await.ok().and_then(|snap| {
      snap
        .world
        .services
        .get(&service)
        .and_then(|r| r.commit.clone())
    });
  let status = if ok { "succeeded" } else { "failed" };
  let _ = record_outcome(
    &state,
    &service,
    Some(&run_id),
    commit.as_deref(),
    status,
    reason.clone(),
  )
  .await;
  let short = commit
    .as_deref()
    .map_or("最新提交", |c| &c[..c.len().min(12)]);
  let event = if ok {
    Event {
      title: format!("服务 {service} 已响应推送完成重建"),
      body: format!(
        "已部署 {short}（run {run_id}）。查看记录：wharf service history {service}"
      ),
    }
  } else {
    Event {
      title: format!("服务 {service} 推送自动重建失败"),
      body: format!(
        "{}（run {run_id}）。旧版本继续运行，排查后可手动执行 wharf service update {service}",
        reason.as_deref().unwrap_or_default()
      ),
    }
  };
  crate::rules::notice(
    &state,
    "auto_update",
    Some(&service),
    None,
    ok,
    event,
  )
  .await;
}

enum DispatchOutcome {
  Skipped,
  Started(String),
}

async fn dispatch_rebuild(
  state: &Arc<AppState>,
  service: &str,
) -> DispatchOutcome {
  for attempt in 0..4 {
    let Some(write_guard) =
      state.core_move.background_write("部署钩子重建")
    else {
      tracing::info!(service, "控制面冻结/排水中，跳过部署钩子重建");
      return DispatchOutcome::Skipped;
    };
    let svc_check = service.to_string();
    let enabled = state
      .db
      .call(move |c| load_by_service(c, &svc_check))
      .await
      .ok()
      .flatten()
      .is_some_and(|h| h.enabled);
    if !enabled {
      return DispatchOutcome::Skipped;
    }
    let snap = match snapshot::load(&state.db).await {
      Ok(snap) => snap,
      Err(e) => {
        let _ = record_outcome(
          state,
          service,
          None,
          None,
          "failed",
          Some(e.message),
        )
        .await;
        return DispatchOutcome::Skipped;
      }
    };
    let Some(row) = snap.world.services.get(service) else {
      return DispatchOutcome::Skipped;
    };
    if row.spec.stopped {
      let _ = record_outcome(
        state,
        service,
        None,
        None,
        "skipped",
        Some("服务已停止，跳过自动重建".into()),
      )
      .await;
      return DispatchOutcome::Skipped;
    }
    if let Err(e) =
      crate::build::require_not_migrating(&snap, service)
    {
      let _ = record_outcome(
        state,
        service,
        None,
        None,
        "skipped",
        Some(e.message),
      )
      .await;
      return DispatchOutcome::Skipped;
    }
    if git_of(&snap, service).is_err() {
      return DispatchOutcome::Skipped;
    }
    let planned = match planner::make_plan(
      state,
      PlanRequest {
        changes: vec![Change::RefreshImages {
          name: service.into(),
          image: None,
        }],
        ..Default::default()
      },
    )
    .await
    {
      Ok(p) => p,
      Err(e) => {
        let _ = record_outcome(
          state,
          service,
          None,
          None,
          "failed",
          Some(e.message),
        )
        .await;
        return DispatchOutcome::Skipped;
      }
    };
    if planned.plan.items.is_empty() {
      let _ = record_outcome(
        state,
        service,
        None,
        row.commit.as_deref(),
        "noop",
        None,
      )
      .await;
      return DispatchOutcome::Skipped;
    }
    if let Err(reason) = safe_plan(&planned.plan, service) {
      let _ = record_outcome(
        state,
        service,
        None,
        None,
        "skipped",
        Some(reason),
      )
      .await;
      return DispatchOutcome::Skipped;
    }
    if let Err(e) = planner::save(state, &planned).await {
      let _ = record_outcome(
        state,
        service,
        None,
        None,
        "failed",
        Some(e.message),
      )
      .await;
      return DispatchOutcome::Skipped;
    }
    match apply::start_with_actor(
      state.clone(),
      ApplyRequest {
        plan_id: planned.plan.plan_id.clone(),
        confirm: vec![],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Read, Perm::Plan, Perm::Apply]),
      None,
      "部署钩子",
    )
    .await
    {
      Ok(run) => {
        let _ = record_outcome(
          state,
          service,
          Some(&run.run_id),
          None,
          "running",
          None,
        )
        .await;
        return DispatchOutcome::Started(run.run_id);
      }
      Err(e) if e.code == ErrorCode::Busy && attempt < 3 => {
        drop(write_guard);
        tokio::time::sleep(Duration::from_secs(15)).await;
      }
      Err(e) => {
        let _ = record_outcome(
          state,
          service,
          None,
          None,
          "failed",
          Some(e.message),
        )
        .await;
        return DispatchOutcome::Skipped;
      }
    }
  }
  DispatchOutcome::Skipped
}
