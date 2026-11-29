//! 外部报到（Healthchecks 那种心跳）：cron、systemd timer 这类 Wharf 不执行的任务，
//! 跑完请求 `/ping/<口令>`（失败时 `/ping/<口令>/fail`）。到了预期时间加宽限还没报到，
//! 记一条"没有按时报到"的失败并通知。报到地址不用登录，口令就是凭证。

use std::{
  net::SocketAddr,
  sync::{Arc, LazyLock, Mutex},
};

use axum::{
  extract::{ConnectInfo, Path, State},
  http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{OptionalExtension, params};
use wharf_api_types::view::{TaskKind, TaskSpec, TaskStatus};

use crate::{
  cron::Cron, db::sql_err, notify_keys::RequestLimit,
  service_monitor::heartbeat, state::AppState, tasks,
};

/// 报到时带的输出最多留这么多。
const MAX_OUTPUT: usize = 10_000;
const PER_MINUTE: usize = 30;
static INVALID: LazyLock<Mutex<RequestLimit>> =
  LazyLock::new(Default::default);
static VALID: LazyLock<Mutex<RequestLimit>> =
  LazyLock::new(Default::default);
const LIMITED: (StatusCode, &str) =
  (StatusCode::TOO_MANY_REQUESTS, "请求过于频繁\n");

/// 每轮过了宽限仍没有匹配的报到时，记失败。
pub async fn check_due(
  state: &Arc<AppState>,
  name: &str,
  spec: &TaskSpec,
  cron: &Cron,
  grace_mins: u32,
  after: DateTime<Utc>,
  until: DateTime<Utc>,
) {
  let TaskKind::Ping { token, .. } = &spec.how else {
    return;
  };
  check_running_timeouts(
    state,
    name,
    spec.timeout_secs,
    until.timestamp_millis(),
  )
  .await;
  for due in dues_in(cron, grace_mins, after, until) {
    let task = name.to_string();
    let (since, before) = ping_window(cron, due);
    let seen = state
      .db
      .call(move |c| {
        c.query_row(
          "SELECT 1 FROM task_runs WHERE task = ?1 AND trigger = 'ping' AND started_at >= ?2 AND (?3 IS NULL OR started_at < ?3) LIMIT 1",
          params![task, since, before],
          |_| Ok(()),
        )
        .optional()
        .map_err(sql_err)
      })
      .await;
    if !matches!(seen, Ok(None)) {
      continue;
    }
    let output = format!(
      "预期 {} 前后运行，过了 {grace_mins} 分钟还没有报到：脚本可能没启动、卡住，或者没请求报到地址",
      due
        .with_timezone(
          &chrono::FixedOffset::east_opt(8 * 3600).expect("东八区")
        )
        .format("%m-%d %H:%M")
    );
    if let Err(e) =
      record(state, name, token, TaskStatus::Failed, "late", &output)
        .await
    {
      tracing::warn!("记录 {name} 的报到失败：{e}");
    }
  }
}

fn dues_in(
  cron: &Cron,
  grace_mins: u32,
  after: DateTime<Utc>,
  until: DateTime<Utc>,
) -> impl Iterator<Item = DateTime<Utc>> + '_ {
  let grace = Duration::minutes(i64::from(grace_mins));
  std::iter::successors(cron.next_after(after - grace), move |due| {
    cron.next_after(*due)
  })
  .take_while(move |due| *due + grace <= until)
}

fn ping_window(
  cron: &Cron,
  due: DateTime<Utc>,
) -> (i64, Option<i64>) {
  let lower = |at| {
    let early = cron
      .prev_before(at)
      .map_or(60, |prev| ((at - prev).num_seconds() / 2).min(60));
    (at - Duration::seconds(early)).timestamp_millis()
  };
  (lower(due), cron.next_after(due).map(lower))
}

async fn record(
  state: &AppState,
  name: &str,
  token: &str,
  status: TaskStatus,
  trigger: &str,
  output: &str,
) -> Result<bool, wharf_api_types::ApiError> {
  let recorded =
    tasks::record_ping(state, name, token, status, trigger, output)
      .await?;
  if let Some(id) = recorded {
    tasks::notify_result(state, name, id, status, output, None).await;
  }
  Ok(recorded.is_some())
}

async fn check_running_timeouts(
  state: &AppState,
  name: &str,
  timeout_secs: u64,
  now_ms: i64,
) {
  let limit_ms = i64::try_from(timeout_secs)
    .unwrap_or(i64::MAX)
    .saturating_mul(1000);
  let task = name.to_string();
  let timed_out = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let mut stmt = tx
        .prepare(
          "SELECT id, started_at FROM task_runs
           WHERE task = ?1 AND status = 'running' AND trigger = 'ping'
             AND started_at + ?2 <= ?3",
        )
        .map_err(sql_err)?;
      let rows: Vec<(i64, i64)> = stmt
        .query_map(params![task, limit_ms, now_ms], |r| {
          Ok((r.get(0)?, r.get(1)?))
        })
        .and_then(Iterator::collect)
        .map_err(sql_err)?;
      drop(stmt);
      let mut expired = Vec::with_capacity(rows.len());
      let offset = crate::config_api::offset(&tx)
        .unwrap_or_else(|_| chrono::FixedOffset::east_opt(8 * 3600).expect("东八区"));
      for (id, started_at) in rows {
        let start_str = crate::db::to_time(started_at)
          .with_timezone(&offset)
          .format("%m-%d %H:%M");
        let msg = format!(
          "外部脚本已于 {start_str} 开始运行，超过 {timeout_secs} 秒仍未报到完成，可能已卡死"
        );
        let updated = tx
          .execute(
            "UPDATE task_runs SET status = 'timed_out', ended_at = ?2, output = ?3
             WHERE id = ?1 AND status = 'running'",
            params![id, now_ms, msg],
          )
          .map_err(sql_err)?;
        if updated > 0 {
          expired.push((id, msg));
        }
      }
      tx.commit().map_err(sql_err)?;
      Ok(expired)
    })
    .await;
  if let Ok(expired) = timed_out {
    for (id, msg) in expired {
      tasks::notify_result(
        state,
        name,
        id,
        TaskStatus::TimedOut,
        &msg,
        None,
      )
      .await;
    }
  }
}

/// `GET/POST /ping/{token}/start`：记录外部脚本开始运行时间，用于耗时统计与超时预警。
pub async fn start(
  State(s): State<Arc<AppState>>,
  Path(token): Path<String>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  body: String,
) -> (StatusCode, &'static str) {
  handle_start(
    &s,
    &token,
    body,
    &crate::login::client_key(peer.ip(), &headers),
    crate::db::now_ms(),
  )
  .await
}

async fn handle_start(
  s: &AppState,
  token: &str,
  body: String,
  source: &str,
  now_ms: i64,
) -> (StatusCode, &'static str) {
  if INVALID
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .blocked(source, PER_MINUTE)
  {
    return LIMITED;
  }
  let Ok(all) = tasks::load(s).await else {
    return (StatusCode::SERVICE_UNAVAILABLE, "稍后再试\n");
  };
  let found = all.into_iter().find(|(_, spec, _)| {
    matches!(&spec.how, TaskKind::Ping { token: t, .. } if !t.is_empty() && tasks::constant_time_eq(t, token))
  });
  let Some((name, spec, _)) = found else {
    if !INVALID
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .record(source, PER_MINUTE)
    {
      return LIMITED;
    }
    return (StatusCode::NOT_FOUND, "没有这个报到地址\n");
  };
  if !accept_token(token) {
    return LIMITED;
  }
  if !spec.enabled {
    return (StatusCode::FORBIDDEN, "任务已停用\n");
  }
  let output = clean_output(body, token);
  match tasks::start_ping(s, &name, token, &output, now_ms).await {
    Ok(Some(_)) => (StatusCode::OK, "ok\n"),
    Ok(None) => {
      (StatusCode::FORBIDDEN, "任务已停用或报到地址已变更\n")
    }
    Err(e) => {
      tracing::warn!("记录 {name} 的开始报到失败：{e}");
      (StatusCode::SERVICE_UNAVAILABLE, "稍后再试\n")
    }
  }
}

fn clean_output(body: String, token: &str) -> String {
  let mut output = body.replace(token, "…");
  if output.len() > MAX_OUTPUT {
    let mut cut = MAX_OUTPUT;
    while !output.is_char_boundary(cut) {
      cut -= 1;
    }
    output.truncate(cut);
  }
  output
}

/// `GET/POST /ping/{token}`：报到成功。请求体（可选）记为输出。
pub async fn ok(
  State(s): State<Arc<AppState>>,
  Path(token): Path<String>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  body: String,
) -> (StatusCode, &'static str) {
  handle(
    &s,
    &token,
    TaskStatus::Succeeded,
    body,
    &crate::login::client_key(peer.ip(), &headers),
  )
  .await
}

/// `GET/POST /ping/{token}/fail`：报到失败。
pub async fn fail(
  State(s): State<Arc<AppState>>,
  Path(token): Path<String>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  body: String,
) -> (StatusCode, &'static str) {
  handle(
    &s,
    &token,
    TaskStatus::Failed,
    body,
    &crate::login::client_key(peer.ip(), &headers),
  )
  .await
}

async fn handle(
  s: &AppState,
  token: &str,
  status: TaskStatus,
  body: String,
  source: &str,
) -> (StatusCode, &'static str) {
  if INVALID
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .blocked(source, PER_MINUTE)
  {
    return LIMITED;
  }
  let Ok(all) = tasks::load(s).await else {
    return (StatusCode::SERVICE_UNAVAILABLE, "稍后再试\n");
  };
  let found = all.into_iter().find(|(_, spec, _)| {
    matches!(&spec.how, TaskKind::Ping { token: t, .. } if !t.is_empty() && tasks::constant_time_eq(t, token))
  });
  let Some((name, spec, _)) = found else {
    match heartbeat::service_for_token(s, token).await {
      Ok(Some(name)) if accept_token(token) => {
        return heartbeat::ping(
          s,
          &name,
          token,
          status == TaskStatus::Succeeded,
          &body,
        )
        .await;
      }
      Ok(Some(_)) => return LIMITED,
      Ok(None) => {
        if !INVALID
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .record(source, PER_MINUTE)
        {
          return LIMITED;
        }
        return (StatusCode::NOT_FOUND, "没有这个报到地址\n");
      }
      Err(_) => {
        return (StatusCode::SERVICE_UNAVAILABLE, "稍后再试\n");
      }
    }
  };
  if !accept_token(token) {
    return LIMITED;
  }
  if !spec.enabled {
    return (StatusCode::FORBIDDEN, "任务已停用\n");
  }
  let mut output = clean_output(body, token);
  let mut status = status;
  if status == TaskStatus::Succeeded
    && let Some(reason) =
      tasks::check_output_expectation(&spec, &output)
  {
    status = TaskStatus::Failed;
    if !output.is_empty() && !output.ends_with('\n') {
      output.push('\n');
    }
    output.push_str(&reason);
  }
  match tasks::finish_ping_at(
    s,
    &name,
    token,
    status,
    "ping",
    &output,
    crate::db::now_ms(),
  )
  .await
  {
    Ok(Some((id, started_at, ended_at))) => {
      tasks::notify_result(s, &name, id, status, &output, None).await;
      if status == TaskStatus::Succeeded {
        tasks::check_duration_spike(
          s,
          &name,
          id,
          &spec,
          (ended_at - started_at).max(0),
          None,
        )
        .await;
        tasks::check_output_change(
          s, &name, id, &spec, &output, None,
        )
        .await;
      }
      (StatusCode::OK, "ok\n")
    }
    Ok(None) => {
      (StatusCode::FORBIDDEN, "任务已停用或报到地址已变更\n")
    }
    Err(e) => {
      tracing::warn!("记录 {name} 的报到失败：{e}");
      (StatusCode::SERVICE_UNAVAILABLE, "稍后再试\n")
    }
  }
}

fn accept_token(token: &str) -> bool {
  VALID
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .record(&crate::auth::hash_token(token), PER_MINUTE)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn disabled_task_ping_keeps_runs_and_notifications_untouched()
  {
    let state = crate::rules::tests::test_state();
    let token = crate::auth::new_token();
    let fixture = serde_json::json!({
      "server": "s1", "kind": "ping", "enabled": false,
      "schedule": "0 4 * * *", "token": token
    })
    .to_string();
    state.db.call(move |c| {
      c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('daily', ?1, 0, 0)", [fixture]).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    assert_eq!(
      handle(
        &state,
        &token,
        TaskStatus::Failed,
        String::new(),
        "disabled-task"
      )
      .await
      .0,
      StatusCode::FORBIDDEN
    );
    assert!(
      tasks::record_ping(
        &state,
        "daily",
        &token,
        TaskStatus::Failed,
        "ping",
        ""
      )
      .await
      .unwrap()
      .is_none()
    );
    state
      .db
      .call(|c| {
        assert_eq!(
          c.query_row("SELECT count(*) FROM task_runs", [], |r| r
            .get::<_, i64>(0))
            .map_err(sql_err)?,
          0
        );
        assert!(
          crate::db::setting(c, "notify.state.task.daily")?.is_none()
        );
        Ok(())
      })
      .await
      .unwrap();
  }
  #[test]
  fn high_freq_ping_miss_not_masked_by_next_round() {
    let cron = Cron::parse("*/5 * * * *").unwrap();
    let due = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let next = due + Duration::minutes(5);
    let (start, end) = ping_window(&cron, due);
    assert_eq!(start, due.timestamp_millis() - 60_000);
    assert_eq!(end, Some(next.timestamp_millis() - 60_000));
    assert_eq!(end, Some(ping_window(&cron, next).0));
    assert_eq!(
      dues_in(&cron, 10, due, next + Duration::minutes(10))
        .collect::<Vec<_>>(),
      [due - Duration::minutes(5), due, next]
    );
  }

  #[tokio::test]
  async fn ping_invalid_token_rate_limit() {
    let state = crate::rules::tests::test_state();
    let token = crate::auth::new_token();
    for _ in 0..30 {
      assert_eq!(
        handle(
          &state,
          &token,
          TaskStatus::Succeeded,
          String::new(),
          "ping-limit-test"
        )
        .await
        .0,
        StatusCode::NOT_FOUND
      );
    }
    assert_eq!(
      handle(
        &state,
        &token,
        TaskStatus::Succeeded,
        String::new(),
        "ping-limit-test"
      )
      .await
      .0,
      StatusCode::TOO_MANY_REQUESTS
    );
  }

  #[tokio::test]
  async fn ping_db_error_returns_503_without_notify() {
    let state = crate::rules::tests::test_state();
    let token = crate::auth::new_token();
    let spec = serde_json::json!({"server":"s1", "kind":"ping", "enabled":true, "schedule":"0 4 * * *", "token":token}).to_string();
    state.db.call(move |c| {
      c.execute("INSERT INTO tasks (name,spec,created_at,updated_at) VALUES ('daily',?1,0,0)", [spec]).map_err(sql_err)?;
      c.execute_batch("CREATE TRIGGER reject_run BEFORE INSERT ON task_runs BEGIN SELECT RAISE(ABORT, 'test'); END;").map_err(sql_err)
    }).await.unwrap();
    assert_eq!(
      handle(
        &state,
        &token,
        TaskStatus::Failed,
        String::new(),
        "ping-db-error"
      )
      .await
      .0,
      StatusCode::SERVICE_UNAVAILABLE
    );
  }

  #[test]
  fn late_only_once_after_grace() {
    // 北京时间每天 4 点 = UTC 20 点，宽限 30 分钟。
    let cron = Cron::parse("0 4 * * *").unwrap();
    let at = |h, m| {
      chrono::NaiveDate::from_ymd_opt(2026, 1, 1)
        .unwrap()
        .and_hms_opt(h, m, 0)
        .unwrap()
        .and_utc()
    };
    assert!(
      dues_in(&cron, 30, at(20, 0), at(20, 29)).next().is_none()
    );
    assert_eq!(
      dues_in(&cron, 30, at(20, 29), at(20, 30)).next(),
      Some(at(20, 0))
    );
    assert!(
      dues_in(&cron, 30, at(20, 30), at(20, 31)).next().is_none()
    );
  }

  #[tokio::test]
  async fn ping_start_tracks_duration_and_times_out_stalled_run() {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let state = crate::rules::tests::test_state();
    let token = "ping-start-fixture-token";
    let spec = serde_json::json!({
      "server": "s1",
      "schedule": "0 * * * *",
      "kind": "ping",
      "token": token,
      "grace_mins": 10,
      "timeout_secs": 300
    })
    .to_string();
    state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO tasks (name, spec, created_at, updated_at)
           VALUES ('ext-job', ?1, 0, 0)",
          [spec],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 1. /start 建 running 行，控制面重启 recover 不误杀
    let t0 = 1_700_000_000_000_i64;
    let (code, _) =
      handle_start(&state, token, "starting".into(), "peer-1", t0)
        .await;
    assert_eq!(code, StatusCode::OK);
    tasks::recover(&state).await.unwrap();
    let status_after_recover: String = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT status FROM task_runs WHERE task = 'ext-job' ORDER BY id DESC LIMIT 1",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(status_after_recover, "running");

    // 2. 完成报到原地更新，保留真实耗时
    let (_, started, ended) = tasks::finish_ping_at(
      &state,
      "ext-job",
      token,
      TaskStatus::Succeeded,
      "ping",
      "done",
      t0 + 45_000,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ended - started, 45_000);

    // 3. 新一轮 /start 后卡住超时（> 300s），由 check_running_timeouts 标 timed_out
    let t1 = t0 + 100_000;
    let (code, _) =
      handle_start(&state, token, String::new(), "peer-1", t1).await;
    assert_eq!(code, StatusCode::OK);
    check_running_timeouts(&state, "ext-job", 300, t1 + 301_000)
      .await;
    let final_status: String = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT status FROM task_runs WHERE task = 'ext-job' ORDER BY id DESC LIMIT 1",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(final_status, "timed_out");
  }
}
