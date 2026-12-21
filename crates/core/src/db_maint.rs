//! 控制面 SQLite 定期维护：增量空闲页回收（`incremental_vacuum`）、WAL 检查点与坏页巡检（`quick_check`）。

use std::{
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use wharf_api_types::{
  ApiError,
  view::{DbMaintStatus, Issue, IssueLevel, IssueSubject},
};

use crate::{
  db::{now_ms, sql_err},
  notify::Event,
  state::AppState,
};

const FIRST_TICK: Duration = Duration::from_secs(5 * 60);
const POLL_EVERY: Duration = Duration::from_secs(60 * 60);
const VACUUM_EVERY_MS: i64 = 6 * 3_600_000;
const CHECK_EVERY_MS: i64 = 24 * 3_600_000;
const VACUUM_MAX_PAGES: u64 = 200;

static STATUS: LazyLock<Mutex<DbMaintStatus>> =
  LazyLock::new(Default::default);

pub(crate) fn status() -> DbMaintStatus {
  STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub(crate) fn issues() -> Vec<Issue> {
  let snap = status();
  if snap.last_quick_check_ok != Some(false) {
    return Vec::new();
  }
  vec![Issue {
    code: "db_corrupt".into(),
    level: IssueLevel::Fault,
    subject: Some(IssueSubject {
      kind: "core".into(),
      name: "wharf.db".into(),
    }),
    title: format!(
      "控制面数据库巡检异常：{}",
      snap.last_quick_check_detail.as_deref().unwrap_or("未知错误")
    ),
    hint: Some(
      "尽快核对本机热快照（wharf ops core snapshot list）并准备恢复，避免继续写入扩大损坏".into(),
    ),
    ack: None,
    alert: None,
  }]
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(FIRST_TICK).await;
    loop {
      let now = now_ms();
      let snap = status();
      let do_vacuum = snap
        .last_vacuum_at
        .is_none_or(|at| now - at >= VACUUM_EVERY_MS);
      let do_check = snap
        .last_quick_check_at
        .is_none_or(|at| now - at >= CHECK_EVERY_MS);
      if do_vacuum || do_check {
        run_tick(&state, now, do_vacuum, do_check).await;
      }
      tokio::time::sleep(POLL_EVERY).await;
    }
  });
}

async fn run_tick(
  state: &AppState,
  now: i64,
  do_vacuum: bool,
  do_check: bool,
) {
  let Some(_write) =
    state.core_move.background_write("数据库巡检与回收")
  else {
    return;
  };
  let mut loop_err: Option<String> = None;
  if do_vacuum {
    match run_vacuum(state).await {
      Ok(freed) => {
        let mut guard =
          STATUS.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_vacuum_at = Some(now);
        guard.last_vacuum_freed_pages = freed;
        guard.last_vacuum_error = None;
      }
      Err(e) => {
        tracing::warn!("数据库增量回收失败：{}", e.message);
        let mut guard =
          STATUS.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_vacuum_at = Some(now);
        guard.last_vacuum_error = Some(e.message.clone());
        loop_err = Some(e.message);
      }
    }
  }
  if do_check {
    match run_quick_check(state).await {
      Ok(None) => {
        let was_bad = {
          let mut guard =
            STATUS.lock().unwrap_or_else(|e| e.into_inner());
          let prev = guard.last_quick_check_ok == Some(false);
          guard.last_quick_check_at = Some(now);
          guard.last_quick_check_ok = Some(true);
          guard.last_quick_check_detail = None;
          prev
        };
        if was_bad {
          crate::rules::notice(
            state,
            "db_corrupt",
            Some("wharf.db"),
            Some("db.quick_check"),
            true,
            Event {
              title: "控制面数据库巡检已恢复正常".into(),
              body: "PRAGMA quick_check(1) 返回 ok。".into(),
            },
          )
          .await;
        }
      }
      Ok(Some(detail)) => {
        tracing::error!("控制面数据库 quick_check 异常：{detail}");
        {
          let mut guard =
            STATUS.lock().unwrap_or_else(|e| e.into_inner());
          guard.last_quick_check_at = Some(now);
          guard.last_quick_check_ok = Some(false);
          guard.last_quick_check_detail = Some(detail.clone());
        }
        loop_err = Some(detail.clone());
        crate::rules::notice(
          state,
          "db_corrupt",
          Some("wharf.db"),
          Some("db.quick_check"),
          false,
          Event {
            title: "控制面数据库巡检发现异常".into(),
            body: format!(
              "PRAGMA quick_check(1) 报告：{detail}\n请尽快执行 wharf ops core snapshot list 检查可用热快照并准备恢复。"
            ),
          },
        )
        .await;
      }
      Err(e) => {
        tracing::error!("执行数据库 quick_check 失败：{}", e.message);
        {
          let mut guard =
            STATUS.lock().unwrap_or_else(|e| e.into_inner());
          guard.last_quick_check_at = Some(now);
          guard.last_quick_check_ok = Some(false);
          guard.last_quick_check_detail = Some(e.message.clone());
        }
        loop_err = Some(e.message.clone());
        crate::rules::notice(
          state,
          "db_corrupt",
          Some("wharf.db"),
          Some("db.quick_check"),
          false,
          Event {
            title: "控制面数据库巡检执行失败".into(),
            body: format!(
              "错误：{}\n请尽快检查控制面磁盘和数据库完整性。",
              e.message
            ),
          },
        )
        .await;
      }
    }
  }
  crate::core_status::record_loop(
    "db_maint",
    loop_err.is_none(),
    loop_err,
  );
}

async fn run_vacuum(state: &AppState) -> Result<u64, ApiError> {
  state
    .db
    .call(|c| {
      let mode: i64 = c
        .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
        .map_err(sql_err)?;
      let before: u64 = c
        .pragma_query_value(None, "freelist_count", |r| r.get(0))
        .map_err(sql_err)?;
      let mut freed = 0u64;
      if mode == 2 && before > 0 {
        c.execute_batch(&format!(
          "PRAGMA incremental_vacuum({VACUUM_MAX_PAGES});"
        ))
        .map_err(sql_err)?;
        let after: u64 = c
          .pragma_query_value(None, "freelist_count", |r| r.get(0))
          .map_err(sql_err)?;
        freed = before.saturating_sub(after);
      }
      let _ = c.execute_batch(
        "PRAGMA wal_checkpoint(PASSIVE); PRAGMA optimize;",
      );
      Ok(freed)
    })
    .await
}

async fn run_quick_check(
  state: &AppState,
) -> Result<Option<String>, ApiError> {
  state
    .db
    .call(|c| {
      let result: String = c
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(sql_err)?;
      if result.eq_ignore_ascii_case("ok") {
        Ok(None)
      } else {
        Ok(Some(result))
      }
    })
    .await
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::db;

  #[tokio::test]
  async fn db_maint_new_db_enables_incremental_vacuum_runs_quick_check_and_respects_freeze()
   {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wharf.db");
    let database = db::Db::open(&path).unwrap();
    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().db = database;

    let mode: i64 = state
      .db
      .call(|c| {
        c.pragma_query_value(None, "auto_vacuum", |r| r.get(0))
          .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(mode, 2, "新库应默认开启 auto_vacuum = INCREMENTAL");

    // 写入并删除足够数据以产生空闲页
    let payload = "x".repeat(4096);
    state
      .db
      .call(move |c| {
        for i in 0..40_i64 {
          c.execute(
            "INSERT INTO audit_log (at, kind, actor, method, path, detail)
             VALUES (?1, 'api', 'test', 'POST', '/api/test', ?2)",
            rusqlite::params![i, payload],
          )
          .map_err(sql_err)?;
        }
        c.execute("DELETE FROM audit_log", []).map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    run_tick(&state, 10_000, true, true).await;
    let snap = status();
    assert_eq!(snap.last_quick_check_ok, Some(true));
    assert!(snap.last_vacuum_error.is_none());
    assert!(snap.last_vacuum_freed_pages > 0);
    assert!(issues().is_empty());

    // 冻结搬迁期间跳过维护写操作
    let dir2 = tempfile::tempdir().unwrap();
    let path2 = dir2.path().join("frozen.db");
    let db2 = db::Db::open(&path2).unwrap();
    db2
      .call(|c| db::set_setting(c, "core_move.fence", Some("move")))
      .await
      .unwrap();
    drop(db2);
    let mut frozen = crate::rules::tests::test_state();
    let s = Arc::get_mut(&mut frozen).unwrap();
    s.db = db::Db::open(&path2).unwrap();
    s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
      &s.db, &s.locks, None, None, None,
    )
    .await
    .unwrap();
    assert!(frozen.core_move.frozen());
    let before_at = status().last_quick_check_at;
    run_tick(&frozen, 99_999, true, true).await;
    assert_eq!(status().last_quick_check_at, before_at);
  }
}
