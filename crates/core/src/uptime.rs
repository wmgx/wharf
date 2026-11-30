//! 全集群历史可用率账本与高频噪音告警排行（R21.1）。
//!
//! 零新增探针、零高频写盘：直接挂钩 `rules::store::set_firing` / `set_firing_suppressed` /
//! `rules::lifecycle::clear_rows`，只在“正常↔故障”状态切换与对象清理时写入 `uptime_intervals`，
//! 保留 90 天；查询时对同对象重叠故障区间做并集合并，避免重复扣减可用率。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
};

use axum::{
  Json,
  extract::{Query, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  view::{
    NoisyRuleRow, Perm, UptimeNoisyView, UptimeOutage,
    UptimeTargetRow, UptimeView,
  },
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms, sql_err},
  snapshot,
  state::AppState,
};

pub const MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS uptime_intervals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  rule TEXT NOT NULL,
  subject TEXT NOT NULL,
  is_downtime INTEGER NOT NULL DEFAULT 0,
  suppressed INTEGER NOT NULL DEFAULT 0,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS uptime_intervals_target_start
  ON uptime_intervals (kind, target, started_at);
CREATE INDEX IF NOT EXISTS uptime_intervals_open
  ON uptime_intervals (rule, subject) WHERE ended_at IS NULL;
INSERT OR IGNORE INTO settings (key, value)
  VALUES ('uptime.since', CAST(strftime('%s', 'now') AS INTEGER) * 1000);
"#;

const DAY_MS: i64 = 86_400_000;
const KEEP_MS: i64 = 90 * DAY_MS;
const MAX_RECENT_OUTAGES: usize = 5;
const MAX_SAMPLE_SUBJECTS: usize = 5;

static RECONCILED: AtomicBool = AtomicBool::new(false);

/// 将规则和对象归类到可用率账本维度，并标明是否计入停机时间。
pub(crate) fn classify(
  rule: &str,
  subject: &str,
) -> (&'static str, String, bool) {
  match rule {
    "server_offline" => ("server", subject.to_string(), true),
    "domain_down" => ("route", subject.to_string(), true),
    "container_restarting" | "monitor_failed" | "heartbeat_late" => {
      ("service", subject.to_string(), true)
    }
    "port_down" => {
      let svc = subject.split_once(':').map_or(subject, |(s, _)| s);
      ("service", svc.to_string(), true)
    }
    _ => {
      if let Some((kind, target)) =
        crate::rules::subject_resources(rule, subject, false)
          .into_iter()
          .find(|(k, _)| matches!(*k, "server" | "route" | "service"))
      {
        (kind, target.to_string(), false)
      } else {
        ("other", subject.to_string(), false)
      }
    }
  }
}

/// 正常 → 触发：打开一条未关闭区间（已存在未关闭区间则幂等跳过）。
pub(crate) fn open_interval(
  c: &Connection,
  rule: &str,
  subject: &str,
  started_at: i64,
  reason: &str,
) -> Result<(), ApiError> {
  let exists: Option<i64> = c
    .query_row(
      "SELECT id FROM uptime_intervals WHERE rule = ?1 AND subject = ?2 AND ended_at IS NULL LIMIT 1",
      params![rule, subject],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  if exists.is_some() {
    return Ok(());
  }
  let (kind, target, is_downtime) = classify(rule, subject);
  c.execute(
    "INSERT INTO uptime_intervals (kind, target, rule, subject, is_downtime, suppressed, started_at, ended_at, reason)
     VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, NULL, ?7)",
    params![
      kind,
      target,
      rule,
      subject,
      i64::from(is_downtime),
      started_at,
      reason,
    ],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// 触发 → 恢复或清理：关闭未关闭区间，并顺带清理 90 天前的已关闭记录。
pub(crate) fn close_interval(
  c: &Connection,
  rule: &str,
  subject: &str,
  ended_at: i64,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE uptime_intervals SET ended_at = MAX(started_at, ?3)
     WHERE rule = ?1 AND subject = ?2 AND ended_at IS NULL",
    params![rule, subject, ended_at],
  )
  .map_err(sql_err)?;
  c.execute(
    "DELETE FROM uptime_intervals WHERE ended_at IS NOT NULL AND ended_at < ?1",
    params![ended_at - KEEP_MS],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// 标记当前未关闭区间在触发期间被抑制过。
pub(crate) fn mark_suppressed(
  c: &Connection,
  rule: &str,
  subject: &str,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE uptime_intervals SET suppressed = 1
     WHERE rule = ?1 AND subject = ?2 AND ended_at IS NULL",
    params![rule, subject],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// 启动后首次后台巡检时对账：对齐 `alert_firing` 与 `uptime_intervals` 的未关闭区间。
pub(crate) async fn reconcile_open_once(state: &AppState) {
  if RECONCILED.swap(true, Ordering::AcqRel) {
    return;
  }
  let now = now_ms();
  if let Err(e) =
    state.db.call(move |c| reconcile_open_db(c, now)).await
  {
    RECONCILED.store(false, Ordering::Release);
    tracing::warn!("可用率账本启动对账失败：{}", e.message);
  }
}

fn reconcile_open_db(
  c: &mut Connection,
  now: i64,
) -> Result<(), ApiError> {
  let tx = c.transaction().map_err(sql_err)?;
  {
    tx.execute(
      "UPDATE uptime_intervals SET ended_at = MAX(started_at, ?1)
       WHERE ended_at IS NULL
         AND NOT EXISTS (
           SELECT 1 FROM alert_firing f
           WHERE f.rule = uptime_intervals.rule AND f.subject = uptime_intervals.subject
         )",
      params![now],
    )
    .map_err(sql_err)?;

    let mut stmt = tx
      .prepare(
        "SELECT rule, subject, since, title, suppressed FROM alert_firing",
      )
      .map_err(sql_err)?;
    let firing: Vec<(String, String, i64, String, i64)> = stmt
      .query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
      })
      .and_then(Iterator::collect)
      .map_err(sql_err)?;
    drop(stmt);

    for (rule, subject, since, title, suppressed) in firing {
      open_interval(&tx, &rule, &subject, since, &title)?;
      if suppressed != 0 {
        mark_suppressed(&tx, &rule, &subject)?;
      }
    }
    tx.execute(
      "DELETE FROM uptime_intervals WHERE ended_at IS NOT NULL AND ended_at < ?1",
      params![now - KEEP_MS],
    )
    .map_err(sql_err)?;
  }
  tx.commit().map_err(sql_err)
}

fn merge_spans(mut spans: Vec<(i64, i64)>) -> Vec<(i64, i64)> {
  spans.retain(|(s, e)| e > s);
  if spans.is_empty() {
    return spans;
  }
  spans.sort_unstable_by_key(|&(s, _)| s);
  let mut merged = vec![spans[0]];
  for (s, e) in spans.into_iter().skip(1) {
    let last = merged.last_mut().expect("非空");
    if s <= last.1 {
      last.1 = last.1.max(e);
    } else {
      merged.push((s, e));
    }
  }
  merged
}

#[derive(Deserialize)]
pub struct UptimeQuery {
  target: Option<String>,
  kind: Option<String>,
  range: Option<String>,
  #[serde(default)]
  noisy: bool,
}

fn parse_range(
  raw: Option<&str>,
) -> Result<(&'static str, i64), ApiError> {
  match raw.unwrap_or("30d") {
    "7d" => Ok(("7d", 7 * DAY_MS)),
    "30d" => Ok(("30d", 30 * DAY_MS)),
    "90d" => Ok(("90d", 90 * DAY_MS)),
    _ => Err(ApiError::invalid("range 仅支持 7d、30d、90d")),
  }
}

pub async fn show(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<UptimeQuery>,
) -> ApiResult<serde_json::Value> {
  auth.require(Perm::Read)?;
  let now = now_ms();
  if q.noisy {
    let view = query_noisy(&state, &auth, &q, now).await?;
    Ok(Json(
      serde_json::to_value(view)
        .map_err(|_| ApiError::internal("序列化噪音告警排行失败"))?,
    ))
  } else {
    let view = query_uptime(&state, &auth, &q, now).await?;
    Ok(Json(
      serde_json::to_value(view)
        .map_err(|_| ApiError::internal("序列化可用率账本失败"))?,
    ))
  }
}

async fn query_uptime(
  state: &AppState,
  auth: &Auth,
  q: &UptimeQuery,
  now: i64,
) -> Result<UptimeView, ApiError> {
  let (range_label, span_ms) = parse_range(q.range.as_deref())?;
  let kind_filter = match q.kind.as_deref() {
    None => None,
    Some(k @ ("server" | "route" | "service")) => Some(k),
    Some(_) => {
      return Err(ApiError::invalid(
        "kind 仅支持 server、route、service",
      ));
    }
  };
  let snap = snapshot::load(&state.db).await?;
  if let Some(allowed) = &auth.services {
    if kind_filter == Some("server") {
      return Err(crate::token_scope::forbidden(
        &auth.name,
        allowed,
        "；受限令牌不能查看服务器可用率",
      ));
    }
    if let Some(target) = q.target.as_deref() {
      let in_svc = allowed.contains(target);
      let in_route = crate::scope_filter::route_in_scope(
        allowed,
        &snap.world,
        target,
      );
      let exists_elsewhere = snap.world.servers.contains_key(target)
        || snap.world.services.contains_key(target)
        || snap.world.routes.contains_key(target);
      if !in_svc && !in_route && exists_elsewhere {
        return Err(crate::token_scope::forbidden(
          &auth.name,
          allowed,
          "；不能查看授权范围外对象的可用率",
        ));
      }
    }
  }

  let window_start = now - span_ms;
  let window_end = now;
  let (tracking_since, intervals) = state
    .db
    .call(move |c| {
      let since = db::setting(c, "uptime.since")?
        .and_then(|s| s.parse::<i64>().ok());
      let mut stmt = c
        .prepare(
          "SELECT kind, target, rule, started_at, ended_at, reason
           FROM uptime_intervals
           WHERE is_downtime = 1
             AND started_at < ?2
             AND (ended_at IS NULL OR ended_at > ?1)
           ORDER BY started_at DESC",
        )
        .map_err(sql_err)?;
      let rows: Vec<RawInterval> = stmt
        .query_map(params![window_start, window_end], |r| {
          Ok(RawInterval {
            kind: r.get(0)?,
            target: r.get(1)?,
            rule: r.get(2)?,
            started_at: r.get(3)?,
            ended_at: r.get(4)?,
            reason: r.get(5)?,
          })
        })
        .and_then(Iterator::collect)
        .map_err(sql_err)?;
      Ok((since, rows))
    })
    .await?;

  let mut targets: BTreeSet<(String, String)> = BTreeSet::new();
  if auth.services.is_none()
    && kind_filter.is_none_or(|k| k == "server")
  {
    for name in snap.world.servers.keys() {
      if q.target.as_deref().is_none_or(|t| t == name) {
        targets.insert(("server".into(), name.clone()));
      }
    }
  }
  if kind_filter.is_none_or(|k| k == "route") {
    for host in snap.world.routes.keys() {
      if let Some(allowed) = &auth.services
        && !crate::scope_filter::route_in_scope(
          allowed,
          &snap.world,
          host,
        )
      {
        continue;
      }
      if q.target.as_deref().is_none_or(|t| t == host) {
        targets.insert(("route".into(), host.clone()));
      }
    }
  }
  if kind_filter.is_none_or(|k| k == "service") {
    for name in snap.world.services.keys() {
      if let Some(allowed) = &auth.services
        && !allowed.contains(name)
      {
        continue;
      }
      if q.target.as_deref().is_none_or(|t| t == name) {
        targets.insert(("service".into(), name.clone()));
      }
    }
  }

  let mut by_target: BTreeMap<(String, String), Vec<RawInterval>> =
    BTreeMap::new();
  for iv in intervals {
    if kind_filter.is_some_and(|k| k != iv.kind) {
      continue;
    }
    if q.target.as_deref().is_some_and(|t| t != iv.target) {
      continue;
    }
    if let Some(allowed) = &auth.services {
      let ok = match iv.kind.as_str() {
        "service" => allowed.contains(&iv.target),
        "route" => crate::scope_filter::route_in_scope(
          allowed,
          &snap.world,
          &iv.target,
        ),
        _ => false,
      };
      if !ok {
        continue;
      }
    }
    let key = (iv.kind.clone(), iv.target.clone());
    targets.insert(key.clone());
    by_target.entry(key).or_default().push(iv);
  }

  let mut rows = Vec::with_capacity(targets.len());
  for (kind, target) in targets {
    let list = by_target
      .remove(&(kind.clone(), target.clone()))
      .unwrap_or_default();
    let ongoing = list.iter().any(|iv| iv.ended_at.is_none());
    let spans: Vec<(i64, i64)> = list
      .iter()
      .map(|iv| {
        let s = iv.started_at.max(window_start);
        let e = iv.ended_at.unwrap_or(window_end).min(window_end);
        (s, e)
      })
      .collect();
    let merged = merge_spans(spans);
    let downtime_ms: i64 = merged.iter().map(|(s, e)| e - s).sum();
    let longest_ms: i64 =
      merged.iter().map(|(s, e)| e - s).max().unwrap_or(0);
    let uptime_pct = if span_ms > 0 {
      ((span_ms - downtime_ms).max(0) as f64 / span_ms as f64 * 100.0)
        .clamp(0.0, 100.0)
    } else {
      100.0
    };
    let recent: Vec<UptimeOutage> = list
      .into_iter()
      .take(MAX_RECENT_OUTAGES)
      .map(|iv| {
        let s = iv.started_at.max(window_start);
        let e = iv.ended_at.unwrap_or(window_end).min(window_end);
        UptimeOutage {
          started_at: iv.started_at,
          ended_at: iv.ended_at,
          duration_secs: ((e - s).max(0) / 1000) as u64,
          rule: iv.rule,
          reason: iv.reason,
        }
      })
      .collect();
    rows.push(UptimeTargetRow {
      kind,
      target,
      uptime_pct,
      incidents: merged.len() as u64,
      downtime_secs: (downtime_ms.max(0) / 1000) as u64,
      longest_secs: (longest_ms.max(0) / 1000) as u64,
      ongoing,
      recent,
    });
  }
  rows.sort_by(|a, b| {
    a.uptime_pct
      .total_cmp(&b.uptime_pct)
      .then_with(|| b.downtime_secs.cmp(&a.downtime_secs))
      .then_with(|| a.kind.cmp(&b.kind))
      .then_with(|| a.target.cmp(&b.target))
  });

  Ok(UptimeView {
    range: range_label.into(),
    window_start,
    window_end,
    tracking_since,
    rows,
  })
}

struct RawInterval {
  kind: String,
  target: String,
  rule: String,
  started_at: i64,
  ended_at: Option<i64>,
  reason: String,
}

async fn query_noisy(
  state: &AppState,
  auth: &Auth,
  q: &UptimeQuery,
  now: i64,
) -> Result<UptimeNoisyView, ApiError> {
  if let Some(allowed) = &auth.services {
    return Err(crate::token_scope::forbidden(
      &auth.name,
      allowed,
      "；受限令牌不能查看全集群噪音告警排行",
    ));
  }
  let (range_label, span_ms) = parse_range(q.range.as_deref())?;
  let window_start = now - span_ms;
  let window_end = now;
  let target_filter = q.target.clone();
  let (tracking_since, rows) = state
    .db
    .call(move |c| {
      let since = db::setting(c, "uptime.since")?
        .and_then(|s| s.parse::<i64>().ok());
      let mut stmt = c
        .prepare(
          "SELECT rule, subject, target, started_at, ended_at, suppressed
           FROM uptime_intervals
           WHERE started_at >= ?1 AND started_at < ?2",
        )
        .map_err(sql_err)?;
      #[derive(Default)]
      struct Acc {
        fires: u64,
        resolved: u64,
        recovery_ms_sum: i64,
        suppressed: u64,
        subjects: BTreeSet<String>,
      }
      let mut by_rule: BTreeMap<String, Acc> = BTreeMap::new();
      let iter = stmt
        .query_map(params![window_start, window_end], |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, i64>(5)?,
          ))
        })
        .map_err(sql_err)?;
      for item in iter {
        let (rule, subject, target, started_at, ended_at, sup) =
          item.map_err(sql_err)?;
        if target_filter
          .as_deref()
          .is_some_and(|t| t != target && t != subject && t != rule)
        {
          continue;
        }
        let acc = by_rule.entry(rule).or_default();
        acc.fires += 1;
        if let Some(end) = ended_at {
          acc.resolved += 1;
          acc.recovery_ms_sum += (end - started_at).max(0);
        }
        if sup != 0 {
          acc.suppressed += 1;
        }
        if acc.subjects.len() < MAX_SAMPLE_SUBJECTS {
          acc.subjects.insert(subject);
        }
      }
      let mut out: Vec<NoisyRuleRow> = by_rule
        .into_iter()
        .map(|(rule, acc)| {
          let avg_recovery_secs = (acc.resolved > 0).then(|| {
            (acc.recovery_ms_sum / acc.resolved as i64 / 1000).max(0)
              as u64
          });
          let suppressed_pct = if acc.fires > 0 {
            100.0 * acc.suppressed as f64 / acc.fires as f64
          } else {
            0.0
          };
          NoisyRuleRow {
            name: crate::rules::rule_display_name(&rule),
            rule,
            fires: acc.fires,
            resolved: acc.resolved,
            avg_recovery_secs,
            suppressed: acc.suppressed,
            suppressed_pct,
            subjects: acc.subjects.into_iter().collect(),
          }
        })
        .collect();
      out.sort_by(|a, b| {
        b.fires
          .cmp(&a.fires)
          .then_with(|| b.suppressed.cmp(&a.suppressed))
          .then_with(|| a.rule.cmp(&b.rule))
      });
      Ok((since, out))
    })
    .await?;

  Ok(UptimeNoisyView {
    range: range_label.into(),
    window_start,
    window_end,
    tracking_since,
    rows,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn read_auth(services: Option<&[&str]>) -> Auth {
    Auth {
      name: "test".into(),
      perms: BTreeSet::from([Perm::Read]),
      expires_at: None,
      allowed_from: Vec::new(),
      services: services
        .map(|s| s.iter().map(|v| (*v).to_string()).collect()),
      human: false,
    }
  }

  #[tokio::test]
  async fn merges_overlapping_outages_and_ranks_noisy_rules() {
    let state = crate::rules::tests::test_state();
    let now = 1_800_000_000_000_i64;
    state
      .db
      .call(move |c| {
        for w in [
          db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "service".into(),
            name: "web".into(),
            spec: serde_json::json!({
              "server": "s1",
              "source": {"image": "nginx:alpine"}
            }),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "service".into(),
            name: "ok-svc".into(),
            spec: serde_json::json!({
              "server": "s1",
              "source": {"image": "nginx:alpine"}
            }),
            meta: serde_json::json!({}),
          },
        ] {
          db::apply_write(c, &w)?;
        }
        // web 同时发生 container_restarting (0..10m) 和 port_down (5m..15m)，合并后停机 15 分钟 = 900s。
        let t0 = now - 3_600_000;
        open_interval(
          c,
          "container_restarting",
          "web",
          t0,
          "容器重启",
        )?;
        close_interval(
          c,
          "container_restarting",
          "web",
          t0 + 600_000,
        )?;
        open_interval(
          c,
          "port_down",
          "web:http",
          t0 + 300_000,
          "端口不通",
        )?;
        close_interval(c, "port_down", "web:http", t0 + 900_000)?;

        // 噪音规则 host_cpu_high 触发 3 次（其中 1 次被抑制），每次 2 分钟恢复。
        for i in 0..3_i64 {
          let s = t0 + i * 300_000;
          open_interval(c, "host_cpu_high", "s1", s, "CPU 高")?;
          if i == 0 {
            mark_suppressed(c, "host_cpu_high", "s1")?;
          }
          close_interval(c, "host_cpu_high", "s1", s + 120_000)?;
        }
        Ok(())
      })
      .await
      .unwrap();

    let view = query_uptime(
      &state,
      &read_auth(None),
      &UptimeQuery {
        target: None,
        kind: Some("service".into()),
        range: Some("7d".into()),
        noisy: false,
      },
      now,
    )
    .await
    .unwrap();
    assert_eq!(view.rows.len(), 2);
    // 最差的排第一：web 合并后 1 次中断、900 秒停机；ok-svc 为 100%。
    assert_eq!(view.rows[0].target, "web");
    assert_eq!(view.rows[0].incidents, 1);
    assert_eq!(view.rows[0].downtime_secs, 900);
    assert_eq!(view.rows[0].longest_secs, 900);
    assert!(view.rows[0].uptime_pct < 100.0);
    assert_eq!(view.rows[1].target, "ok-svc");
    assert!((view.rows[1].uptime_pct - 100.0).abs() < 1e-6);

    // 噪音排行：host_cpu_high 3 次触发、MTTR 120s、抑制比 33.3%。
    let noisy = query_noisy(
      &state,
      &read_auth(None),
      &UptimeQuery {
        target: None,
        kind: None,
        range: Some("30d".into()),
        noisy: true,
      },
      now,
    )
    .await
    .unwrap();
    assert_eq!(noisy.rows[0].rule, "host_cpu_high");
    assert_eq!(noisy.rows[0].fires, 3);
    assert_eq!(noisy.rows[0].resolved, 3);
    assert_eq!(noisy.rows[0].avg_recovery_secs, Some(120));
    assert_eq!(noisy.rows[0].suppressed, 1);
    assert!((noisy.rows[0].suppressed_pct - 33.3333).abs() < 0.1);

    // 受限 Token 只能看授权服务，且禁止 --noisy 和 kind=server。
    let scoped = query_uptime(
      &state,
      &read_auth(Some(&["web"])),
      &UptimeQuery {
        target: None,
        kind: None,
        range: Some("7d".into()),
        noisy: false,
      },
      now,
    )
    .await
    .unwrap();
    assert_eq!(scoped.rows.len(), 1);
    assert_eq!(scoped.rows[0].target, "web");
    assert!(
      query_noisy(
        &state,
        &read_auth(Some(&["web"])),
        &UptimeQuery {
          target: None,
          kind: None,
          range: Some("7d".into()),
          noisy: true,
        },
        now,
      )
      .await
      .is_err()
    );
  }
}
