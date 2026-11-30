//! 磁盘占用增长：每天测一次每个服务的 `/srv/<服务>`、容器日志、挂载的命名卷，
//! 存成打点（`disk.data` / `disk.logs` / `disk.vols`，对象是服务；几个服务共用的卷记 `disk.shared`，
//! 对象是 `<服务器>/<卷>`），保留 90 天。页面按服务看 1 天、7 天的增长。
//!
//! 测量要遍历文件，放在低优先级的辅助容器里跑，一天一次。

use std::{
  collections::{BTreeMap, BTreeSet, HashMap},
  sync::{Arc, Mutex},
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, DeletedFileEntry, ServiceDisk},
  view::{DiskRow, DiskView, Perm},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms, sql_err},
  snapshot,
  state::AppState,
  world::server_not_found,
};

const EVERY_MS: i64 = 24 * 3600 * 1000;
const LEGACY_SETTING: &str = "disk.measured_at";
const FAIL_COOLDOWN: Duration = Duration::from_secs(30 * 60);
const DAY_MS: i64 = 24 * 3600 * 1000;
const WRITABLE_WARN_BYTES: u64 = 512 * 1024 * 1024;
const WRITABLE_DAY_WARN_BYTES: i64 = 200 * 1024 * 1024;
const WRITABLE_TOP_NOTE_BYTES: u64 = 256 * 1024 * 1024;
const GHOST_MIN_BYTES: u64 = 10 * 1024 * 1024;
const GHOST_WARN_BYTES: u64 = 100 * 1024 * 1024;

static MEASURING: Mutex<Option<BTreeSet<String>>> = Mutex::new(None);
static FAILED_AT: Mutex<Option<HashMap<String, Instant>>> =
  Mutex::new(None);

struct MeasureGuard(String);

impl Drop for MeasureGuard {
  fn drop(&mut self) {
    if let Ok(mut g) = MEASURING.lock()
      && let Some(set) = g.as_mut()
    {
      set.remove(&self.0);
    }
  }
}

fn try_lock_server(server: &str) -> Option<MeasureGuard> {
  let mut g = MEASURING.lock().unwrap_or_else(|e| e.into_inner());
  let set = g.get_or_insert_with(BTreeSet::new);
  set
    .insert(server.to_string())
    .then(|| MeasureGuard(server.to_string()))
}

fn in_fail_cooldown(server: &str) -> bool {
  let g = FAILED_AT.lock().unwrap_or_else(|e| e.into_inner());
  g.as_ref()
    .and_then(|m| m.get(server))
    .is_some_and(|at| at.elapsed() < FAIL_COOLDOWN)
}

fn mark_failed(server: &str) {
  let mut g = FAILED_AT.lock().unwrap_or_else(|e| e.into_inner());
  g.get_or_insert_with(HashMap::new)
    .insert(server.to_string(), Instant::now());
}

fn clear_failed(server: &str) {
  let mut g = FAILED_AT.lock().unwrap_or_else(|e| e.into_inner());
  if let Some(m) = g.as_mut() {
    m.remove(server);
  }
}

#[derive(Serialize, Deserialize)]
struct GhostCache {
  at: i64,
  files: Vec<DeletedFileEntry>,
}

fn ghost_setting_key(server: &str) -> String {
  format!("disk.ghost.{server}")
}

pub(crate) fn measured_setting_key(server: &str) -> String {
  format!("disk.measured_at.{server}")
}

pub(crate) fn last_measured_at_sync(
  c: &rusqlite::Connection,
  server: &str,
) -> Result<i64, ApiError> {
  if let Some(v) = db::setting(c, &measured_setting_key(server))?
    .and_then(|s| s.parse::<i64>().ok())
  {
    return Ok(v);
  }
  Ok(
    db::setting(c, LEGACY_SETTING)?
      .and_then(|s| s.parse::<i64>().ok())
      .unwrap_or(0),
  )
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(600)).await;
    loop {
      if !state.core_move.frozen()
        && let Ok(snap) = snapshot::load(&state.db).await
      {
        let now = now_ms();
        for server in snap.world.servers.keys() {
          if state.core_move.frozen() {
            break;
          }
          if !state.hub.is_online(server) || in_fail_cooldown(server)
          {
            continue;
          }
          let srv = server.clone();
          let last = state
            .db
            .call(move |c| last_measured_at_sync(c, &srv))
            .await
            .unwrap_or(0);
          if now - last < EVERY_MS {
            continue;
          }
          let Some(_guard) = try_lock_server(server) else {
            continue;
          };
          match measure_locked(&state, server, true).await {
            Ok(()) => clear_failed(server),
            Err(e) => {
              mark_failed(server);
              tracing::warn!(
                "测量 {server} 的磁盘占用失败：{}",
                e.message
              );
            }
          }
        }
      }
      tokio::time::sleep(Duration::from_secs(600)).await;
    }
  });
}

/// 测一台机器并记打点（调用方须已持有该机 MeasureGuard）。
async fn measure_locked(
  state: &AppState,
  server: &str,
  background: bool,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  if !snap.world.servers.contains_key(server) {
    return Err(server_not_found(server));
  }
  let services: Vec<String> = snap
    .world
    .services
    .iter()
    .filter(|(_, r)| r.spec.server == server)
    .map(|(n, _)| n.clone())
    .collect();
  let found: Vec<ServiceDisk> = state
    .hub
    .call(
      server,
      AgentOp::DiskUsage { services },
      Duration::from_secs(1900),
      None,
      &CancellationToken::new(),
    )
    .await?;
  let rows = points(server, &found);
  let at = now_ms();
  let ghost_files = if state.hub.can_obs(server) {
    match state
      .hub
      .call::<Vec<DeletedFileEntry>>(
        server,
        AgentOp::DiskGhostFiles {
          min_bytes: GHOST_MIN_BYTES,
          limit: 20,
        },
        Duration::from_secs(30),
        None,
        &CancellationToken::new(),
      )
      .await
    {
      Ok(files) => Some(files),
      Err(e) => {
        tracing::warn!(
          "扫描 {server} 未释放已删除文件失败：{}",
          e.message
        );
        None
      }
    }
  } else {
    None
  };
  let _bg = if background {
    match state.core_move.background_write("采集磁盘使用") {
      Some(w) => Some(w),
      None => return Ok(()),
    }
  } else {
    None
  };
  let ghost_key = ghost_setting_key(server);
  let measured_key = measured_setting_key(server);
  let at_str = at.to_string();
  state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare_cached(
          "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES (?1, ?2, ?3, ?4)",
        )
        .map_err(sql_err)?;
      for (name, subject, value) in &rows {
        stmt
          .execute(params![name, subject, at, *value as f64])
          .map_err(sql_err)?;
      }
      if let Some(files) = ghost_files {
        if files.is_empty() {
          db::set_setting(c, &ghost_key, None)?;
        } else if let Ok(raw) =
          serde_json::to_string(&GhostCache { at, files })
        {
          db::set_setting(c, &ghost_key, Some(&raw))?;
        }
      }
      db::set_setting(c, &measured_key, Some(&at_str))?;
      Ok(())
    })
    .await
}

/// 几个服务都挂着的卷单列，不算进任何一个服务。
fn points(
  server: &str,
  found: &[ServiceDisk],
) -> Vec<(&'static str, String, u64)> {
  let mut users: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
  for d in found {
    for v in d.volumes.keys() {
      users.entry(v).or_default().insert(&d.service);
    }
  }
  let mut out = Vec::new();
  let mut shared: BTreeMap<&str, u64> = BTreeMap::new();
  for d in found {
    if d.service == ".wharf-restore" {
      out.push((
        "disk.data",
        format!("{server}/.wharf-restore"),
        d.data,
      ));
      continue;
    }
    let mut own = 0;
    for (v, bytes) in &d.volumes {
      if users[v.as_str()].len() > 1 {
        shared.insert(v, *bytes);
      } else {
        own += bytes;
      }
    }
    out.push(("disk.data", d.service.clone(), d.data));
    out.push(("disk.logs", d.service.clone(), d.logs));
    out.push(("disk.vols", d.service.clone(), own));
    out.push(("disk.rw", d.service.clone(), d.writable));
  }
  for (v, bytes) in shared {
    out.push(("disk.shared", format!("{server}/{v}"), bytes));
  }
  out
}

/// `GET /api/servers/{name}/disk`
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(server): Path<String>,
) -> ApiResult<DiskView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  let services: Vec<String> = snap
    .world
    .services
    .iter()
    .filter(|(_, r)| r.spec.server == server)
    .map(|(n, _)| n.clone())
    .collect();
  Ok(Json(view(&s, &server, services).await?))
}

/// `POST /api/servers/{name}/disk/measure`：立即测一次，可能要几分钟。
pub async fn measure_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(server): Path<String>,
) -> ApiResult<DiskView> {
  auth.require(Perm::Plan)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  let _guard = try_lock_server(&server).ok_or_else(|| {
    ApiError::new(
      ErrorCode::Busy,
      format!("服务器 {server} 正在测量磁盘占用，请稍后再试"),
    )
  })?;
  measure_locked(&s, &server, false).await?;
  clear_failed(&server);
  show(State(s), auth, Path(server)).await
}

/// 这台服务器上占磁盘最多的几个服务或共用卷（按最近一次测量），用在磁盘告警里。
/// 返回 `(名称, 总字节, 容器可写层字节)`。
pub async fn top(
  s: &AppState,
  server: &str,
  n: usize,
) -> Vec<(String, u64, u64)> {
  let Ok(snap) = snapshot::load(&s.db).await else {
    return vec![];
  };
  let services: Vec<String> = snap
    .world
    .services
    .iter()
    .filter(|(_, r)| r.spec.server == server)
    .map(|(n, _)| n.clone())
    .collect();
  let Ok(v) = view(s, server, services).await else {
    return vec![];
  };
  let mut rows: Vec<(String, u64, u64)> = v
    .rows
    .into_iter()
    .map(|r| (r.name, r.total, r.writable))
    .collect();
  rows.sort_by_key(|r| std::cmp::Reverse(r.1));
  rows.truncate(n);
  rows
}

/// `halo 3.2 GB（含可写层 600 MB）、blog 512 MB`。
pub fn top_text(rows: &[(String, u64, u64)]) -> String {
  rows
    .iter()
    .map(|(name, bytes, rw)| {
      if *rw >= WRITABLE_TOP_NOTE_BYTES {
        format!("{name} {}（含可写层 {}）", human(*bytes), human(*rw))
      } else {
        format!("{name} {}", human(*bytes))
      }
    })
    .collect::<Vec<_>>()
    .join("、")
}

/// 若该机存在 ≥100 MB 的未释放已删除文件，返回可供磁盘告警/总览附带的摘要。
pub async fn ghost_summary(
  s: &AppState,
  server: &str,
) -> Option<String> {
  let key = ghost_setting_key(server);
  let files = s
    .db
    .call(move |c| {
      let raw = db::setting(c, &key)?;
      Ok(
        raw
          .and_then(|v| serde_json::from_str::<GhostCache>(&v).ok())
          .map(|cache| cache.files)
          .unwrap_or_default(),
      )
    })
    .await
    .ok()?;
  format_ghost_summary(&files)
}

fn format_ghost_summary(
  files: &[DeletedFileEntry],
) -> Option<String> {
  let total: u64 =
    files.iter().map(|f| f.bytes).fold(0, u64::saturating_add);
  if total < GHOST_WARN_BYTES {
    return None;
  }
  let top = files.first()?;
  let owner = top
    .service
    .as_deref()
    .or(top.container_name.as_deref())
    .unwrap_or(&top.process);
  Some(format!(
    "发现未释放的已删除文件共 {}（最大：{owner} {} {}），重启对应容器或进程可立即释放空间",
    human(total),
    top.path,
    human(top.bytes)
  ))
}

fn human(bytes: u64) -> String {
  const GB: f64 = 1024.0 * 1024.0 * 1024.0;
  const MB: f64 = 1024.0 * 1024.0;
  let b = bytes as f64;
  if b >= GB {
    format!("{:.1} GB", b / GB)
  } else {
    format!("{:.0} MB", b / MB)
  }
}

async fn view(
  s: &AppState,
  server: &str,
  services: Vec<String>,
) -> Result<DiskView, ApiError> {
  let server = server.to_string();
  s.db
    .call(move |c| {
      // 某个对象某项在某时刻前最近的一个值。
      let value = |name: &str, subject: &str, before: i64| -> Result<Option<(i64, f64)>, ApiError> {
        c.query_row(
          "SELECT at, value FROM points WHERE name = ?1 AND subject = ?2 AND at <= ?3 ORDER BY at DESC LIMIT 1",
          params![name, subject, before],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)
      };
      let now = now_ms();
      let mut rows = Vec::new();
      let make_row = |name: String, subject: &str, kinds: &[&str], shared: bool| -> Result<Option<DiskRow>, ApiError> {
        let mut parts = [0u64; 4];
        let mut at = None;
        for (i, k) in kinds.iter().enumerate() {
          if let Some((t, v)) = value(k, subject, now)? {
            parts[i] = v as u64;
            at = Some(at.map_or(t, |a: i64| a.max(t)));
          }
        }
        let Some(at) = at else { return Ok(None) };
        let total: u64 = parts.iter().sum();
        let ago = |ms: i64| -> Result<Option<i64>, ApiError> {
          let mut sum = 0f64;
          let mut any = false;
          for k in kinds {
            if let Some((_, v)) = value(k, subject, at - ms + 3600 * 1000)? {
              sum += v;
              any = true;
            }
          }
          Ok(any.then(|| total as i64 - sum as i64))
        };
        let (data, logs, vols, writable) = if shared {
          (0, 0, parts[0], 0)
        } else {
          (parts[0], parts[1], parts[2], parts[3])
        };
        let writable_day = if !shared && kinds.contains(&"disk.rw") {
          value("disk.rw", subject, at - DAY_MS + 3600 * 1000)?
            .map(|(_, prev)| writable as i64 - prev as i64)
        } else {
          None
        };
        let writable_hint = (!shared
          && (writable >= WRITABLE_WARN_BYTES
            || writable_day
              .is_some_and(|d| d >= WRITABLE_DAY_WARN_BYTES)))
        .then(|| {
          "容器可写层过大，检查是否忘挂卷或应将临时目录改用 tmpfs"
            .into()
        });
        Ok(Some(DiskRow {
          name,
          shared,
          data,
          logs,
          vols,
          writable,
          total,
          day: ago(DAY_MS)?,
          week: ago(7 * DAY_MS)?,
          writable_day,
          writable_hint,
          at,
        }))
      };
      for svc in &services {
        if let Some(r) = make_row(
          svc.clone(),
          svc,
          &["disk.data", "disk.logs", "disk.vols", "disk.rw"],
          false,
        )? {
          rows.push(r);
        }
      }
      let service_count = rows.len();
      let restore = format!("{server}/.wharf-restore");
      if let Some(r) = make_row("恢复保留（.wharf-restore）".into(), &restore, &["disk.data"], false)? {
        rows.push(r);
      }
      let prefix = format!("{server}/");
      let mut stmt = c
        .prepare("SELECT DISTINCT subject FROM points WHERE name = 'disk.shared' AND subject LIKE ?1")
        .map_err(sql_err)?;
      let shared: Vec<String> = stmt
        .query_map(params![format!("{prefix}%")], |r| r.get(0))
        .map_err(sql_err)?
        .collect::<Result<_, _>>()
        .map_err(sql_err)?;
      for subject in shared {
        let name = subject.trim_start_matches(&prefix).to_string();
        if let Some(r) = make_row(name, &subject, &["disk.shared"], true)? {
          rows.push(r);
        }
      }
      // 当前属于本机的服务行永不因其他服务刚迁入或有更新时间戳而被 1 小时窗口抹空；
      // 仅对本机扫描产生的共用卷与 .wharf-restore 按最近一次扫描时间裁剪已消失项。
      let mut aux_rows = rows.split_off(service_count);
      let server_measured =
        db::setting(c, &measured_setting_key(&server))?
          .and_then(|s| s.parse::<i64>().ok());
      let aux_latest = aux_rows
        .iter()
        .map(|r| r.at)
        .chain(server_measured)
        .max()
        .or_else(|| rows.iter().map(|r| r.at).max());
      if let Some(ref_at) = aux_latest {
        aux_rows.retain(|r| ref_at.saturating_sub(r.at) < 3600 * 1000);
      }
      aux_rows.retain(|r| r.name != "恢复保留（.wharf-restore）" || r.total > 0);
      rows.extend(aux_rows);
      let latest = rows.iter().map(|r| r.at).chain(server_measured).max();
      rows.sort_by(|a, b| b.week.unwrap_or(0).cmp(&a.week.unwrap_or(0)).then(b.total.cmp(&a.total)));
      let ghost_cache = db::setting(c, &ghost_setting_key(&server))?
        .and_then(|raw| serde_json::from_str::<GhostCache>(&raw).ok());
      let measured_at = latest
        .into_iter()
        .chain(ghost_cache.as_ref().map(|cache| cache.at))
        .max();
      let ghost_files =
        ghost_cache.map(|cache| cache.files).unwrap_or_default();
      let ghost_bytes = ghost_files
        .iter()
        .map(|f| f.bytes)
        .fold(0u64, u64::saturating_add);
      Ok(DiskView {
        measured_at,
        rows,
        ghost_files,
        ghost_bytes,
      })
    })
    .await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn top_text_reads_well() {
    let rows = vec![
      (
        "halo".to_string(),
        3 * 1024 * 1024 * 1024 + 300 * 1024 * 1024,
        600 * 1024 * 1024,
      ),
      ("blog".to_string(), 512 * 1024 * 1024, 10 * 1024 * 1024),
    ];
    assert_eq!(
      top_text(&rows),
      "halo 3.3 GB（含可写层 600 MB）、blog 512 MB"
    );
  }

  #[test]
  fn shared_volume_counted_once() {
    let d = |svc: &str, vols: &[(&str, u64)]| ServiceDisk {
      service: svc.into(),
      data: 10,
      logs: 1,
      volumes: vols
        .iter()
        .map(|(v, b)| (v.to_string(), *b))
        .collect(),
      writable: 0,
    };
    let p = points(
      "home",
      &[
        d("a", &[("own", 5), ("both", 100)]),
        d("b", &[("both", 100)]),
      ],
    );
    assert!(p.contains(&("disk.vols", "a".into(), 5)));
    assert!(p.contains(&("disk.vols", "b".into(), 0)));
    assert!(p.contains(&("disk.shared", "home/both".into(), 100)));
  }

  #[tokio::test]
  async fn disk_view_includes_writable_hint_and_ghost_summary() {
    let state = crate::rules::tests::test_state();
    let now = now_ms();
    let rw_big = 600 * 1024 * 1024_u64;
    let ghost = GhostCache {
      at: now,
      files: vec![DeletedFileEntry {
        pid: 42,
        process: "nginx".into(),
        path: "/var/log/nginx/access.log".into(),
        bytes: 300 * 1024 * 1024,
        container_id: Some("aaaaaaaaaaaa".into()),
        service: Some("blog".into()),
        container_name: Some("blog-web-1".into()),
      }],
    };
    let ghost_raw = serde_json::to_string(&ghost).unwrap();
    state
      .db
      .call(move |c| {
        for (name, val) in [
          ("disk.data", 10.0),
          ("disk.logs", 20.0),
          ("disk.vols", 0.0),
          ("disk.rw", rw_big as f64),
        ] {
          c.execute(
            "INSERT INTO points (name, subject, at, value) VALUES (?1, 'blog', ?2, ?3)",
            params![name, now, val],
          )
          .map_err(sql_err)?;
        }
        db::set_setting(
          c,
          &ghost_setting_key("s1"),
          Some(&ghost_raw),
        )?;
        Ok(())
      })
      .await
      .unwrap();

    let v = view(&state, "s1", vec!["blog".into()]).await.unwrap();
    assert_eq!(v.rows.len(), 1);
    assert_eq!(v.rows[0].writable, rw_big);
    assert_eq!(v.rows[0].total, rw_big + 30);
    assert!(
      v.rows[0]
        .writable_hint
        .as_deref()
        .is_some_and(|h| h.contains("忘挂卷"))
    );
    assert_eq!(v.ghost_files.len(), 1);
    assert_eq!(v.ghost_bytes, 300 * 1024 * 1024);

    let summary = ghost_summary(&state, "s1").await.unwrap();
    assert!(summary.contains("300 MB"));
    assert!(summary.contains("blog"));
  }

  #[tokio::test]
  async fn disk_per_server_timestamp_view_keeps_services_and_locks_measure()
   {
    let state = crate::rules::tests::test_state();
    let now = now_ms();
    let old = now - 6 * 3600 * 1000;
    state
      .db
      .call(move |c| {
        db::set_setting(c, LEGACY_SETTING, Some(&old.to_string()))?;
        db::set_setting(
          c,
          &measured_setting_key("s1"),
          Some(&now.to_string()),
        )?;
        // 服务 old_svc 6 小时前测过，migrated_svc 刚刚迁入并在别机测过；
        // 旧版 1 小时窗口会把 old_svc 抹空，修后必须保留两行。
        c.execute(
          "INSERT INTO points (name, subject, at, value) VALUES ('disk.data', 'old_svc', ?1, 500)",
          params![old],
        )
        .map_err(sql_err)?;
        c.execute(
          "INSERT INTO points (name, subject, at, value) VALUES ('disk.data', 'migrated_svc', ?1, 100)",
          params![now],
        )
        .map_err(sql_err)?;
        // 过期共用卷（6 小时前，而 s1 刚测过）应被裁掉。
        c.execute(
          "INSERT INTO points (name, subject, at, value) VALUES ('disk.shared', 's1/stale_vol', ?1, 999)",
          params![old],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 按机读取时间戳：s1 读独立值，s2 回退旧键。
    let (t1, t2) = state
      .db
      .call(|c| {
        Ok((
          last_measured_at_sync(c, "s1")?,
          last_measured_at_sync(c, "s2")?,
        ))
      })
      .await
      .unwrap();
    assert_eq!(t1, now);
    assert_eq!(t2, old);

    let v = view(
      &state,
      "s1",
      vec!["old_svc".into(), "migrated_svc".into()],
    )
    .await
    .unwrap();
    let names: Vec<_> =
      v.rows.iter().map(|r| r.name.as_str()).collect();
    assert!(names.contains(&"old_svc"));
    assert!(names.contains(&"migrated_svc"));
    assert!(!names.contains(&"stale_vol"));

    // 按机互斥锁。
    let g1 = try_lock_server("lock-test-srv").unwrap();
    assert!(try_lock_server("lock-test-srv").is_none());
    drop(g1);
    assert!(try_lock_server("lock-test-srv").is_some());
  }
}
