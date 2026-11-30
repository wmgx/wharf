//! 控制面自身健康与后台循环自省（`GET /api/core/status`）。
//!
//! 严格只读：统计进程开销、DB/WAL/uploads/snapshots 体积、在线连接/锁/在途写，
//! 以及各后台循环最近一次运行时间和报错。

use std::{
  collections::BTreeMap,
  fs,
  path::Path,
  sync::{Arc, LazyLock, Mutex, OnceLock},
};

use axum::{Json, extract::State};
use chrono::{DateTime, Utc};
use wharf_api_types::view::{
  CoreConnectionsStats, CoreLoopStatus, CoreProcessStats,
  CoreStatusView, CoreStorageStats, Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{now_ms, sql_err},
  state::AppState,
};

static STARTED_AT: OnceLock<DateTime<Utc>> = OnceLock::new();
static LOOPS: LazyLock<Mutex<BTreeMap<String, CoreLoopStatus>>> =
  LazyLock::new(Default::default);

pub fn mark_started() {
  let _ = STARTED_AT.set(Utc::now());
}

fn started_at() -> DateTime<Utc> {
  *STARTED_AT.get_or_init(Utc::now)
}

pub(crate) fn uptime_seconds() -> f64 {
  Utc::now()
    .signed_duration_since(started_at())
    .num_milliseconds()
    .max(0) as f64
    / 1000.0
}

/// 记录某条后台循环一次执行的结果（纯内存，不写库）。
pub(crate) fn record_loop(
  name: &str,
  ok: bool,
  error: Option<String>,
) {
  let now = now_ms();
  let mut guard = LOOPS.lock().unwrap_or_else(|e| e.into_inner());
  let entry =
    guard
      .entry(name.to_string())
      .or_insert_with(|| CoreLoopStatus {
        name: name.to_string(),
        last_run_at: None,
        last_ok_at: None,
        last_error: None,
        last_error_at: None,
        run_count: 0,
        error_count: 0,
      });
  entry.last_run_at = Some(now);
  entry.run_count = entry.run_count.saturating_add(1);
  if ok {
    entry.last_ok_at = Some(now);
    entry.last_error = None;
  } else {
    entry.error_count = entry.error_count.saturating_add(1);
    entry.last_error_at = Some(now);
    entry.last_error = error
      .map(|e| crate::log_redact::redact_text(e.trim()))
      .filter(|e| !e.is_empty());
  }
}

fn loop_snapshot() -> Vec<CoreLoopStatus> {
  LOOPS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .values()
    .cloned()
    .collect()
}

fn process_stats() -> CoreProcessStats {
  CoreProcessStats {
    cpu_secs: read_proc_cpu_secs(),
    rss_bytes: read_proc_rss_bytes(),
    open_fds: read_proc_open_fds(),
  }
}

fn read_proc_cpu_secs() -> Option<f64> {
  let stat = fs::read_to_string("/proc/self/stat").ok()?;
  parse_proc_stat_cpu_secs(&stat)
}

fn parse_proc_stat_cpu_secs(stat: &str) -> Option<f64> {
  let after_comm = stat.rsplit_once(')')?.1;
  let mut fields = after_comm.split_whitespace();
  let utime: u64 = fields.nth(11)?.parse().ok()?;
  let stime: u64 = fields.next()?.parse().ok()?;
  // Linux 常规 USER_HZ = 100
  Some(utime.saturating_add(stime) as f64 / 100.0)
}

fn read_proc_rss_bytes() -> Option<u64> {
  let status = fs::read_to_string("/proc/self/status").ok()?;
  parse_proc_status_rss_bytes(&status)
}

fn parse_proc_status_rss_bytes(status: &str) -> Option<u64> {
  for line in status.lines() {
    if let Some(rest) = line.strip_prefix("VmRSS:") {
      let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
      return Some(kb.saturating_mul(1024));
    }
  }
  None
}

fn read_proc_open_fds() -> Option<u64> {
  let entries = fs::read_dir("/proc/self/fd").ok()?;
  Some(entries.flatten().count() as u64)
}

fn file_size(path: &Path) -> u64 {
  fs::metadata(path).map_or(0, |m| m.len())
}

fn dir_stats(dir: &Path) -> (u64, usize) {
  let mut bytes = 0u64;
  let mut count = 0usize;
  let Ok(entries) = fs::read_dir(dir) else {
    return (0, 0);
  };
  for entry in entries.flatten() {
    let path = entry.path();
    if let Ok(meta) = fs::symlink_metadata(&path) {
      if meta.is_dir() {
        let (sub_b, sub_c) = dir_stats(&path);
        bytes = bytes.saturating_add(sub_b);
        count = count.saturating_add(sub_c);
      } else if meta.is_file() {
        bytes = bytes.saturating_add(meta.len());
        count = count.saturating_add(1);
      }
    }
  }
  (bytes, count)
}

fn auto_vacuum_label(mode: i64) -> &'static str {
  match mode {
    1 => "full",
    2 => "incremental",
    _ => "none",
  }
}

/// `GET /api/core/status`：控制面自省信息（只读，不向受限令牌开放）。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<CoreStatusView> {
  auth.require(Perm::Read)?;
  if let Some(allowed) = &auth.services {
    return Err(
      crate::token_scope::forbidden(
        &auth.name,
        allowed,
        "；不能查看控制面内部状态",
      )
      .into(),
    );
  }
  Ok(Json(collect(&s).await?))
}

pub(crate) async fn collect(
  s: &AppState,
) -> Result<CoreStatusView, wharf_api_types::ApiError> {
  let data_dir = s.data_dir.clone();
  let (
    db_bytes,
    wal_bytes,
    shm_bytes,
    uploads_bytes,
    snapshots_bytes,
    snapshots_count,
  ) = tokio::task::spawn_blocking(move || {
    let db_path = data_dir.join("wharf.db");
    let wal_path = data_dir.join("wharf.db-wal");
    let shm_path = data_dir.join("wharf.db-shm");
    let (uploads_bytes, _) = dir_stats(&data_dir.join("uploads"));
    let (snapshots_bytes, snapshots_count) =
      dir_stats(&data_dir.join("snapshots"));
    (
      file_size(&db_path),
      file_size(&wal_path),
      file_size(&shm_path),
      uploads_bytes,
      snapshots_bytes,
      snapshots_count,
    )
  })
  .await
  .unwrap_or_default();

  let (
    page_size,
    page_count,
    freelist_count,
    auto_vacuum,
    agents_total,
  ) = s
    .db
    .call(|c| {
      let page_size: u64 = c
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .map_err(sql_err)?;
      let page_count: u64 = c
        .pragma_query_value(None, "page_count", |r| r.get(0))
        .map_err(sql_err)?;
      let freelist_count: u64 = c
        .pragma_query_value(None, "freelist_count", |r| r.get(0))
        .map_err(sql_err)?;
      let auto_vacuum: i64 = c
        .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
        .map_err(sql_err)?;
      let agents_total: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM agents WHERE public_key IS NOT NULL",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      Ok((
        page_size,
        page_count,
        freelist_count,
        auto_vacuum,
        agents_total as usize,
      ))
    })
    .await?;

  let started = started_at();
  let uptime_secs =
    (Utc::now() - started).num_seconds().max(0) as u64;
  let online_servers = s.hub.online_servers();
  let deadman = crate::deadman::status(&s.db).await;

  Ok(CoreStatusView {
    version: wharf_api_types::VERSION.to_string(),
    pid: std::process::id(),
    started_at: started,
    uptime_secs,
    safe_mode: s.is_safe_mode(),
    core_move_frozen: s.core_move.frozen(),
    process: process_stats(),
    storage: CoreStorageStats {
      db_bytes,
      wal_bytes,
      shm_bytes,
      uploads_bytes,
      snapshots_bytes,
      snapshots_count,
      page_size,
      page_count,
      freelist_count,
      auto_vacuum: auto_vacuum_label(auto_vacuum).into(),
    },
    connections: CoreConnectionsStats {
      agents_online: online_servers.len(),
      agents_total,
      online_servers,
      active_runs: s.runs.active_count(),
      active_locks: s.locks.active(),
      active_writes: s.core_move.active_write_names(),
    },
    db_maint: crate::db_maint::status(),
    deadman,
    loops: loop_snapshot(),
  })
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeSet;

  use super::*;

  #[test]
  fn proc_parsers_extract_cpu_and_rss() {
    let stat =
      "42 (wharf core) S 1 2 3 4 5 6 7 8 9 10 150 50 0 0 20 0 4";
    assert_eq!(parse_proc_stat_cpu_secs(stat), Some(2.0));
    let status =
      "Name:\twharf-core\nVmPeak:\t100000 kB\nVmRSS:\t24576 kB\n";
    assert_eq!(
      parse_proc_status_rss_bytes(status),
      Some(24576 * 1024)
    );
  }

  #[tokio::test]
  async fn core_status_reports_storage_loops_locks_and_blocks_scoped_tokens()
   {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("uploads")).unwrap();
    fs::create_dir_all(dir.path().join("snapshots")).unwrap();
    fs::write(dir.path().join("wharf.db"), vec![0u8; 4096]).unwrap();
    fs::write(dir.path().join("uploads/pkg.tar"), vec![0u8; 1024])
      .unwrap();
    fs::write(dir.path().join("snapshots/s1.db"), vec![0u8; 2048])
      .unwrap();

    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().data_dir =
      dir.path().to_path_buf();
    let _lock = state
      .locks
      .acquire(crate::locks::LockSpec::CoreMaintenance, "测试维护锁")
      .unwrap();
    let _write = state.core_move.background_write("测试在途写");
    record_loop("test_loop", true, None);
    record_loop("test_loop_err", false, Some("超时".into()));

    let admin = Auth {
      name: "admin".into(),
      perms: BTreeSet::from([Perm::Read]),
      expires_at: None,
      allowed_from: Vec::new(),
      services: None,
      human: true,
    };
    let Json(view) = show(State(state.clone()), admin)
      .await
      .map_err(|e| e.0)
      .unwrap();
    assert_eq!(view.storage.db_bytes, 4096);
    assert_eq!(view.storage.uploads_bytes, 1024);
    assert_eq!(view.storage.snapshots_bytes, 2048);
    assert_eq!(view.storage.snapshots_count, 1);
    assert!(view.storage.page_size > 0);
    assert!(
      view
        .connections
        .active_locks
        .iter()
        .any(|l| l == "测试维护锁")
    );
    assert!(
      view
        .connections
        .active_writes
        .iter()
        .any(|w| w == "测试在途写")
    );
    assert!(view.loops.iter().any(|l| l.name == "test_loop_err"
      && l.last_error.as_deref() == Some("超时")));

    let scoped = Auth {
      name: "scoped".into(),
      perms: BTreeSet::from([Perm::Read]),
      expires_at: None,
      allowed_from: Vec::new(),
      services: Some(BTreeSet::from(["web".into()])),
      human: false,
    };
    assert!(show(State(state), scoped).await.is_err());
  }
}
