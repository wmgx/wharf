//! 带保险执行的看门狗循环与自动回滚执行器。

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  exec_guard::ArmedStatus,
  plan::{ApplyRequest, RunStatus},
  view::Perm,
};

use super::{
  AUTO_ROLLBACK_ACTOR, ArmedRecord, load_from_conn, save_in_tx,
};
use crate::{
  db::{self, now_ms},
  state::AppState,
};

/// 主执行结束后触发：成功则开始确认倒计时并拉起看门狗；失败或取消则立即自动回滚。
pub(crate) fn on_run_finished(
  state: Arc<AppState>,
  run_id: String,
  status: RunStatus,
) {
  tokio::spawn(async move {
    let record = match state.db.call(|c| load_from_conn(c)).await {
      Ok(Some(r))
        if r.run_id == run_id && r.status == ArmedStatus::Running =>
      {
        r
      }
      _ => return,
    };
    if status == RunStatus::Succeeded {
      enter_pending_confirm(state, record).await;
    } else {
      execute_rollback(
        state,
        run_id,
        "run_failed",
        Vec::new(),
        false,
      )
      .await;
    }
  });
}

async fn enter_pending_confirm(
  state: Arc<AppState>,
  mut record: ArmedRecord,
) {
  let _write = wait_for_write(&state, "进入带保险确认窗口").await;
  let now = now_ms();
  let window_ms =
    state.armed.confirm_window_ms(record.confirm_within_secs);
  record.status = ArmedStatus::PendingConfirm;
  record.confirm_started_at_ms = Some(now);
  record.deadline_at_ms = Some(now + window_ms);
  let run_id = record.run_id.clone();
  let saved = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(db::sql_err)?;
      let current = load_from_conn(&tx)?;
      if !current.as_ref().is_some_and(|r| {
        r.run_id == record.run_id && r.status == ArmedStatus::Running
      }) {
        return Ok(false);
      }
      save_in_tx(&tx, &record)?;
      tx.commit().map_err(db::sql_err)?;
      Ok(true)
    })
    .await;
  drop(_write);
  if matches!(saved, Ok(true)) {
    let cancel = state.armed.register_watchdog(&run_id);
    tokio::spawn(watchdog_loop(state, run_id, cancel));
  }
}

async fn watchdog_loop(
  state: Arc<AppState>,
  run_id: String,
  cancel: CancellationToken,
) {
  let poll = state.armed.poll_interval();
  let grace = state.armed.disconnect_grace();
  let mut offline_since: BTreeMap<String, tokio::time::Instant> =
    BTreeMap::new();
  loop {
    tokio::select! {
      _ = cancel.cancelled() => return,
      _ = tokio::time::sleep(poll) => {}
    }
    let record = match state.db.call(|c| load_from_conn(c)).await {
      Ok(Some(r))
        if r.run_id == run_id
          && r.status == ArmedStatus::PendingConfirm =>
      {
        r
      }
      _ => return,
    };
    let mut disconnected = Vec::new();
    for server in &record.watch_servers {
      if state.hub.is_online(server) {
        offline_since.remove(server);
      } else {
        let first = *offline_since
          .entry(server.clone())
          .or_insert_with(tokio::time::Instant::now);
        if first.elapsed() >= grace {
          disconnected.push(server.clone());
        }
      }
    }
    if !disconnected.is_empty() {
      tracing::warn!(
        run_id = %run_id,
        servers = ?disconnected,
        "带保险执行确认前目标机断线超时，触发自动回滚"
      );
      execute_rollback(
        state,
        run_id,
        "agent_disconnected",
        disconnected,
        false,
      )
      .await;
      return;
    }
    if record.deadline_at_ms.is_some_and(|d| now_ms() >= d) {
      tracing::warn!(
        run_id = %run_id,
        "带保险执行确认超时，触发自动回滚"
      );
      execute_rollback(
        state,
        run_id,
        "confirm_timeout",
        Vec::new(),
        false,
      )
      .await;
      return;
    }
  }
}

async fn wait_for_write(
  state: &AppState,
  task: &str,
) -> crate::core_move::ActiveWrite {
  loop {
    if let Some(write) = state.core_move.background_write(task) {
      return write;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
  }
}

pub(crate) async fn execute_rollback(
  state: Arc<AppState>,
  run_id: String,
  trigger: &str,
  disconnected: Vec<String>,
  from_http: bool,
) {
  let _write = if from_http {
    None
  } else {
    Some(wait_for_write(&state, "带保险执行自动回滚").await)
  };

  let _completion = state.armed.completion.lock().await;
  let claimed = {
    let run_id = run_id.clone();
    let trigger = trigger.to_string();
    state
      .db
      .call(move |c| {
        let tx = c.transaction().map_err(db::sql_err)?;
        let Some(mut record) = load_from_conn(&tx)? else {
          return Ok(None);
        };
        if record.run_id != run_id
          || !matches!(
            record.status,
            ArmedStatus::Running | ArmedStatus::PendingConfirm
          )
        {
          return Ok(None);
        }
        record.status = ArmedStatus::RollingBack;
        record.rollback_trigger = Some(trigger);
        record.disconnected_servers = disconnected;
        save_in_tx(&tx, &record)?;
        tx.commit().map_err(db::sql_err)?;
        Ok(Some(record))
      })
      .await
  };
  let Ok(Some(record)) = claimed else {
    return;
  };
  finish_rollback(&state, record).await;
}

async fn finish_rollback(
  state: &Arc<AppState>,
  mut record: ArmedRecord,
) {
  state.armed.cancel_watchdog(&record.run_id);

  let hooks =
    crate::protection::complete_hooks(state, &record, false).await;
  let outcome = run_reverse_apply(state, &record).await;
  let outcome = outcome.and_then(|run| match hooks {
    Ok(()) => Ok(run),
    Err(err) => Err((run, err)),
  });
  match outcome {
    Ok(rollback_run_id) => {
      record.status = ArmedStatus::RolledBack;
      record.rollback_run_id = rollback_run_id;
      record.rollback_error = None;
    }
    Err((rollback_run_id, err)) => {
      record.status = ArmedStatus::RollbackFailed;
      record.rollback_run_id = rollback_run_id;
      record.rollback_error = Some(err.message);
    }
  }
  let final_record = record;
  let _ = state.db.call(move |c| save_in_tx(c, &final_record)).await;
}

async fn run_reverse_apply(
  state: &Arc<AppState>,
  record: &ArmedRecord,
) -> Result<Option<String>, (Option<String>, ApiError)> {
  if record.undo_changes.is_empty() {
    return Ok(None);
  }
  let planned = crate::undo::build_reverse_plan(
    state,
    record.undo_changes.clone(),
    format!("带保险自动回滚 {}", record.run_id),
    true,
  )
  .await
  .map_err(|e| (None, e))?;
  if planned.writes.is_empty() && planned.steps.is_empty() {
    return Ok(None);
  }
  crate::planner::save(state, &planned)
    .await
    .map_err(|e| (None, e))?;
  let resp = crate::apply::start_with_actor(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id.clone(),
      confirm: planned.plan.needs_confirm.clone(),
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: Some(30),
    },
    &Perm::ALL.into_iter().collect(),
    None,
    AUTO_ROLLBACK_ACTOR,
  )
  .await
  .map_err(|e| (None, e))?;

  let poll_wait =
    state.armed.poll_interval().min(Duration::from_millis(200));
  let deadline =
    tokio::time::Instant::now() + Duration::from_secs(300);
  loop {
    let run = crate::apply::load_run(state, &resp.run_id)
      .await
      .map_err(|e| (Some(resp.run_id.clone()), e))?;
    if run.status != RunStatus::Running {
      if run.status == RunStatus::Succeeded {
        return Ok(Some(resp.run_id));
      }
      let msg = run
        .steps
        .iter()
        .find_map(|s| s.error.as_ref().map(|e| e.message.clone()))
        .unwrap_or_else(|| {
          format!("回滚执行结束状态：{:?}", run.status)
        });
      return Err((
        Some(resp.run_id),
        ApiError::new(ErrorCode::AgentFailed, msg),
      ));
    }
    if tokio::time::Instant::now() >= deadline {
      return Err((
        Some(resp.run_id),
        ApiError::new(ErrorCode::Timeout, "等待回滚执行超时"),
      ));
    }
    tokio::time::sleep(poll_wait).await;
  }
}

/// 控制面启动恢复：重新拉起未结束的确认倒计时看门狗。
pub fn spawn_recovery(state: Arc<AppState>) {
  tokio::spawn(async move {
    let Ok(Some(record)) = state.db.call(|c| load_from_conn(c)).await
    else {
      return;
    };
    match record.status {
      ArmedStatus::PendingConfirm => {
        let cancel = state.armed.register_watchdog(&record.run_id);
        watchdog_loop(state, record.run_id, cancel).await;
      }
      ArmedStatus::RollingBack
        if !record.rollback_hooks.is_empty() =>
      {
        let _write = wait_for_write(&state, "恢复带保险回滚").await;
        let _completion = state.armed.completion.lock().await;
        finish_rollback(&state, record).await;
      }
      ArmedStatus::Running => {
        let status = crate::apply::load_run(&state, &record.run_id)
          .await
          .map_or(RunStatus::Failed, |r| r.status);
        on_run_finished(state, record.run_id, status);
      }
      _ => {}
    }
  });
}
