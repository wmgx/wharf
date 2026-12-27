//! 本月流量：agent 上报的是网速（字节每秒，按两次采样的间隔平均），
//! 乘上离上一次上报的时间就是这段时间的流量，按北京时间的天累加成 `traffic.rx` / `traffic.tx` 事件点
//! （保留 90 天）。查询时从这个周期的重置日加到今天。agent 重启后的第一次采样只记基准，那一段不计。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::Duration,
};

use axum::{
  Json,
  extract::{Path, State},
};
use chrono::{Datelike, FixedOffset, NaiveDate, TimeZone, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use wharf_api_types::{
  ApiError,
  agent::HostTraffic,
  view::{Issue, IssueLevel, IssueSubject, Perm},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{Db, sql_err},
  rules, snapshot,
  state::AppState,
};

/// 两次上报隔得太久（控制面停过）时不按间隔乘，免得一个旧速率算出一大笔。
const MAX_GAP_MS: i64 = 10 * 60 * 1000;

fn beijing() -> FixedOffset {
  FixedOffset::east_opt(8 * 3600).expect("固定时区")
}

/// 北京时间当天 0 点的毫秒时间戳。
fn day_start(at_ms: i64) -> i64 {
  let t = beijing()
    .timestamp_millis_opt(at_ms)
    .single()
    .unwrap_or_default();
  let d = t.date_naive();
  midnight(d)
}

fn midnight(d: NaiveDate) -> i64 {
  beijing()
    .from_local_datetime(&d.and_hms_opt(0, 0, 0).expect("0 点"))
    .single()
    .map(|t| t.timestamp_millis())
    .unwrap_or_default()
}

/// 在上一次 `host.net_rx` 点和这次之间累加流量，要在写入这次的点之前调用。
pub fn add(
  c: &Connection,
  server: &str,
  at: i64,
  rates: (u64, u64),
  exact: Option<(u64, u64)>,
) -> Result<(), ApiError> {
  let (rx, tx) = if let Some((rx, tx)) = exact {
    const MAX_SAMPLE_BYTES: u64 = 100 << 30;
    if rx.max(tx) > MAX_SAMPLE_BYTES {
      tracing::warn!(server, "单轮流量采样超过上限，已忽略");
      return Ok(());
    }
    (rx as f64, tx as f64)
  } else {
    let last: Option<i64> = c
    .query_row(
      "SELECT MAX(at) FROM points WHERE subject = ?1 AND name = 'host.net_rx'",
      params![server],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?
    .flatten();
    let Some(last) = last else { return Ok(()) };
    let gap = at - last;
    if gap <= 0 || gap > MAX_GAP_MS {
      return Ok(());
    }
    let seconds = gap as f64 / 1000.0;
    (rates.0 as f64 * seconds, rates.1 as f64 * seconds)
  };
  let day = day_start(at);
  let mut stmt = c
    .prepare_cached(
      "INSERT INTO points (name, subject, at, value) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT (subject, name, at) DO UPDATE SET value = value + excluded.value",
    )
    .map_err(sql_err)?;
  for (name, bytes) in [("traffic.rx", rx), ("traffic.tx", tx)] {
    stmt
      .execute(params![name, server, day, bytes])
      .map_err(sql_err)?;
  }
  Ok(())
}

/// 按天原地累加某台网关服务器上各域名的请求状态码分布与出入字节（保留 90 天）。
pub(crate) async fn record_hosts(
  state: &AppState,
  server: &str,
  at: i64,
  hosts: Vec<(String, HostTraffic)>,
) {
  if hosts.is_empty() {
    return;
  }
  let server = server.to_string();
  let day = day_start(at);
  let result = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      {
        let mut stmt = tx
          .prepare_cached(
            "INSERT INTO points (name, subject, at, value) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (subject, name, at) DO UPDATE SET value = value + excluded.value",
          )
          .map_err(sql_err)?;
        for (host, t) in hosts {
          let subject = format!("{server}\t{host}");
          let items = [
            ("traffic.host_reqs", t.reqs),
            ("traffic.host_2xx", t.c2xx.unwrap_or(0)),
            ("traffic.host_4xx", t.c4xx.unwrap_or(0)),
            ("traffic.host_5xx", t.errors),
            ("traffic.host_429", t.c429.unwrap_or(0)),
            ("traffic.host_401_403", t.c401_403.unwrap_or(0)),
            ("traffic.host_rx", t.bytes_in.unwrap_or(0)),
            ("traffic.host_tx", t.bytes_out.unwrap_or(0)),
          ];
          for (name, v) in items {
            if v > 0 {
              stmt
                .execute(params![name, subject, day, v as f64])
                .map_err(sql_err)?;
            }
          }
        }
      }
      tx.commit().map_err(sql_err)
    })
    .await;
  if let Err(e) = result {
    tracing::warn!("写入域名流量累计失败：{}", e.message);
  }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct HostRollup {
  pub servers: BTreeSet<String>,
  pub reqs: u64,
  pub c2xx: u64,
  pub c4xx: u64,
  pub c5xx: u64,
  pub c429: u64,
  pub c401_403: u64,
  pub bytes_in: u64,
  pub bytes_out: u64,
}

pub(crate) fn current_day_start(at_ms: i64) -> i64 {
  day_start(at_ms)
}

pub(crate) fn billing_since_ms(reset_day: u32) -> i64 {
  let today = Utc::now().with_timezone(&beijing()).date_naive();
  midnight(period_start(today, reset_day))
}

/// 汇总 `at >= from` 的按域名持久化计数，按 host 合并多网关。
pub(crate) async fn host_rollup(
  db: &Db,
  from: i64,
  server: Option<&str>,
) -> Result<BTreeMap<String, HostRollup>, ApiError> {
  let server = server.map(str::to_string);
  db.call(move |c| {
    let mut map: BTreeMap<String, HostRollup> = BTreeMap::new();
    let mut handle = |subject: String, name: String, val: f64| {
      let Some((srv, host)) = subject.split_once('\t') else {
        return;
      };
      let v = if val.is_finite() && val > 0.0 {
        val as u64
      } else {
        0
      };
      let entry = map.entry(host.to_string()).or_default();
      entry.servers.insert(srv.to_string());
      match name.as_str() {
        "traffic.host_reqs" => {
          entry.reqs = entry.reqs.saturating_add(v);
        }
        "traffic.host_2xx" => {
          entry.c2xx = entry.c2xx.saturating_add(v);
        }
        "traffic.host_4xx" => {
          entry.c4xx = entry.c4xx.saturating_add(v);
        }
        "traffic.host_5xx" => {
          entry.c5xx = entry.c5xx.saturating_add(v);
        }
        "traffic.host_429" => {
          entry.c429 = entry.c429.saturating_add(v);
        }
        "traffic.host_401_403" => {
          entry.c401_403 = entry.c401_403.saturating_add(v);
        }
        "traffic.host_rx" => {
          entry.bytes_in = entry.bytes_in.saturating_add(v);
        }
        "traffic.host_tx" => {
          entry.bytes_out = entry.bytes_out.saturating_add(v);
        }
        _ => {}
      }
    };
    if let Some(srv) = server {
      let lo = format!("{srv}\t");
      let hi = format!("{srv}\n");
      let mut stmt = c
        .prepare(
          "SELECT subject, name, COALESCE(SUM(value), 0)
           FROM points
           WHERE subject >= ?1 AND subject < ?2 AND at >= ?3
             AND name LIKE 'traffic.host_%'
           GROUP BY subject, name",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![lo, hi, from], |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, f64>(2)?,
          ))
        })
        .map_err(sql_err)?;
      for row in rows {
        let (s, n, v) = row.map_err(sql_err)?;
        handle(s, n, v);
      }
    } else {
      let mut stmt = c
        .prepare(
          "SELECT subject, name, COALESCE(SUM(value), 0)
           FROM points
           WHERE at >= ?1 AND name LIKE 'traffic.host_%'
           GROUP BY subject, name",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![from], |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, f64>(2)?,
          ))
        })
        .map_err(sql_err)?;
      for row in rows {
        let (s, n, v) = row.map_err(sql_err)?;
        handle(s, n, v);
      }
    }
    Ok(map)
  })
  .await
}

/// 本计费周期内某台服务器流量最大的前 N 个域名（按出入字节合计）。
pub(crate) async fn top_hosts(
  db: &Db,
  reset_day: u32,
  server: &str,
  limit: usize,
) -> Result<Vec<(String, u64)>, ApiError> {
  let from = billing_since_ms(reset_day);
  let prefix = format!("{server}\t");
  let lo = prefix.clone();
  let hi = format!("{server}\n");
  db.call(move |c| {
    let mut stmt = c
      .prepare(
        "SELECT subject, COALESCE(SUM(value), 0)
         FROM points
         WHERE subject >= ?1 AND subject < ?2 AND at >= ?3
           AND name IN ('traffic.host_rx', 'traffic.host_tx')
         GROUP BY subject
         ORDER BY 2 DESC
         LIMIT ?4",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map(params![lo, hi, from, limit as i64], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
      })
      .map_err(sql_err)?;
    let mut out = Vec::new();
    for row in rows {
      let (subject, bytes) = row.map_err(sql_err)?;
      let bytes = if bytes.is_finite() && bytes > 0.0 {
        bytes as u64
      } else {
        0
      };
      if bytes == 0 {
        continue;
      }
      if let Some(host) = subject.strip_prefix(&prefix) {
        out.push((host.to_string(), bytes));
      }
    }
    Ok(out)
  })
  .await
}

pub(crate) fn format_top_hosts(rows: &[(String, u64)]) -> String {
  const GB: f64 = (1_u64 << 30) as f64;
  const MB: f64 = (1_u64 << 20) as f64;
  rows
    .iter()
    .map(|(host, bytes)| {
      let b = *bytes as f64;
      if b >= GB {
        format!("{host} {:.1} GB", b / GB)
      } else {
        format!("{host} {:.0} MB", (b / MB).max(1.0))
      }
    })
    .collect::<Vec<_>>()
    .join("、")
}

/// 当前周期的开始日：今天的日子到了重置日就是本月的重置日，否则是上个月的。
fn period_start(today: NaiveDate, reset_day: u32) -> NaiveDate {
  let reset_day = reset_day.clamp(1, 28);
  let this = today.with_day(reset_day).unwrap_or(today);
  if today.day() >= reset_day {
    return this;
  }
  let (y, m) = if today.month() == 1 {
    (today.year() - 1, 12)
  } else {
    (today.year(), today.month() - 1)
  };
  NaiveDate::from_ymd_opt(y, m, reset_day).unwrap_or(this)
}

#[derive(Serialize)]
pub struct TrafficView {
  /// 这个周期从哪天开始（北京时间）。
  pub since: NaiveDate,
  pub rx: u64,
  pub tx: u64,
  /// 出站额度，字节；没设置时没有。
  #[serde(skip_serializing_if = "Option::is_none")]
  pub quota: Option<u64>,
}

/// `GET /api/servers/{name}/traffic`：这个周期收发了多少。
pub async fn traffic(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<TrafficView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .servers
    .get(&name)
    .ok_or_else(|| crate::world::server_not_found(&name))?;
  let reset = row.settings.traffic_reset_day.unwrap_or(1) as u32;
  let quota = row
    .settings
    .traffic_quota_gb
    .filter(|&g| g > 0)
    .map(|g| g as u64 * (1 << 30));
  let (since, rx, tx) = period_usage(&s.db, reset, &name).await?;
  Ok(Json(TrafficView {
    since,
    rx,
    tx,
    quota,
  }))
}

/// 额度只算出站：云厂商按出站计费，代理机器进出几乎相等，合计会翻倍。
fn quota_pct(tx: u64, quota_gb: u32) -> f64 {
  tx as f64 / (1_u64 << 30) as f64 / quota_gb as f64 * 100.0
}

/// 所有配置了月流量额度的服务器中最高的已用百分比（不含任何服务器名，供 `/api/summary` 使用）。
pub(crate) async fn max_quota_pct(
  db: &Db,
  world: &crate::world::World,
) -> Option<f64> {
  let mut max_pct: Option<f64> = None;
  for (name, row) in &world.servers {
    let Some(quota) =
      row.settings.traffic_quota_gb.filter(|&g| g > 0)
    else {
      continue;
    };
    let reset = row.settings.traffic_reset_day.unwrap_or(1) as u32;
    let Ok((_, _, tx)) = period_usage(db, reset, name).await else {
      continue;
    };
    let pct = (quota_pct(tx, quota) * 10.0).round() / 10.0;
    max_pct = Some(max_pct.map_or(pct, |cur| cur.max(pct)));
  }
  max_pct
}

/// 这台服务器本期收发的字节数 `(since, rx, tx)`。
async fn period_usage(
  db: &Db,
  reset_day: u32,
  server: &str,
) -> Result<(NaiveDate, u64, u64), ApiError> {
  let name = server.to_string();
  let today = Utc::now().with_timezone(&beijing()).date_naive();
  let since = period_start(today, reset_day);
  let from = midnight(since);
  let (rx, tx) = db
    .call(move |c| {
      c.query_row(
        "SELECT
           COALESCE(SUM(CASE WHEN name = 'traffic.rx' THEN value END), 0),
           COALESCE(SUM(CASE WHEN name = 'traffic.tx' THEN value END), 0)
         FROM points WHERE subject = ?1 AND at >= ?2
           AND name IN ('traffic.rx', 'traffic.tx')",
        params![name, from],
        |r| Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?)),
      )
      .map_err(sql_err)
    })
    .await?;
  Ok((since, rx as u64, tx as u64))
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
      if let Some(_write) =
        state.core_move.background_write("汇总流量")
      {
        match snapshot::load(&state.db).await {
          Ok(snap) => {
            let keep = snap
              .world
              .servers
              .iter()
              .filter(|(_, row)| {
                row.settings.traffic_quota_gb.is_some_and(|g| g > 0)
              })
              .map(|(name, _)| name.clone())
              .collect();
            rules::retain_subjects(&state, "traffic_quota", &keep)
              .await;
            for (name, row) in &snap.world.servers {
              let Some(quota) =
                row.settings.traffic_quota_gb.filter(|&g| g > 0)
              else {
                continue;
              };
              let reset =
                row.settings.traffic_reset_day.unwrap_or(1) as u32;
              let (_, _, tx) =
                match period_usage(&state.db, reset, name).await {
                  Ok(usage) => usage,
                  Err(e) => {
                    tracing::warn!(
                      "服务器 {name} 的流量查询失败：{}",
                      e.message
                    );
                    continue;
                  }
                };
              let used_gb = tx as f64 / (1_u64 << 30) as f64;
              let top = top_hosts(&state.db, reset, name, 3)
                .await
                .unwrap_or_default();
              let mut detail = format!(
                "本期出站 {used_gb:.1} GB（额度 {:.1} GB）",
                quota as f64,
              );
              if !top.is_empty() {
                detail.push_str(&format!(
                  "；大户域名：{}",
                  format_top_hosts(&top)
                ));
              }
              rules::observe(
                &state,
                "traffic.used_pct",
                name,
                quota_pct(tx, quota),
                &detail,
              )
              .await;
            }
          }
          Err(e) => {
            tracing::warn!("流量检查读取配置失败：{}", e.message)
          }
        }
      }
      tokio::time::sleep(Duration::from_secs(300)).await;
    }
  });
}

/// 正在触发的流量提醒，给“待处理”用。
pub fn issues(world: &crate::world::World) -> Vec<Issue> {
  rules::firing_subjects("traffic_quota")
    .into_iter()
    .filter(|(name, _)| {
      world.servers.get(name).is_some_and(|row| {
        row.settings.traffic_quota_gb.is_some_and(|g| g > 0)
      })
    })
    .map(|(name, title)| {
      let (alert, ack) = rules::issue_alert("traffic_quota", &name);
      Issue {
        code: "traffic_quota".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "server".into(),
          name,
        }),
        title,
        hint: None,
        ack,
        alert,
      }
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn period_usage_excludes_previous_period() {
    let db = Db::memory();
    let since = period_start(
      Utc::now().with_timezone(&beijing()).date_naive(),
      1,
    );
    let from = midnight(since);
    db.call(move |c| {
      for (name, at, value) in [
        ("traffic.rx", from - 1, 999.0),
        ("traffic.rx", from, 100.0),
        ("traffic.tx", from + 1, 40.0),
      ] {
        c.execute(
          "INSERT INTO points VALUES (?1, 's1', ?2, ?3)",
          params![name, at, value],
        )
        .map_err(sql_err)?;
      }
      Ok(())
    })
    .await
    .unwrap();
    assert_eq!(
      period_usage(&db, 1, "s1").await.unwrap(),
      (since, 100, 40)
    );
  }

  #[tokio::test]
  async fn quota_counts_egress_only() {
    let db = Db::memory();
    let from = billing_since_ms(1);
    db.call(move |c| {
      for (name, gb) in [("traffic.rx", 120_u64), ("traffic.tx", 119)]
      {
        c.execute(
          "INSERT INTO points VALUES (?1, 's1', ?2, ?3)",
          params![name, from, (gb << 30) as f64],
        )
        .map_err(sql_err)?;
      }
      Ok(())
    })
    .await
    .unwrap();
    let world =
      crate::world::World::from_rows(vec![crate::db::ResourceRow {
        kind: "server".into(),
        name: "s1".into(),
        spec: serde_json::json!({ "traffic_quota_gb": 200 }),
        meta: serde_json::json!({}),
        version: 1,
      }])
      .unwrap();
    assert_eq!(max_quota_pct(&db, &world).await, Some(59.5));
  }

  #[test]
  fn period_start_wraps_month() {
    let d = |y, m, d| NaiveDate::from_ymd_opt(y, m, d).unwrap();
    assert_eq!(period_start(d(2026, 11, 6), 1), d(2026, 11, 1));
    assert_eq!(period_start(d(2026, 11, 6), 10), d(2026, 10, 10));
    assert_eq!(period_start(d(2026, 1, 3), 15), d(2025, 12, 15));
  }

  #[tokio::test]
  async fn traffic_uses_exact_bytes() {
    let db = Db::memory();
    db.call(|c| {
      add(c, "s1", 1_800_000_000_000, (100, 10), Some((1000, 400)))?;
      let total: f64 = c
        .query_row(
          "SELECT value FROM points WHERE name = 'traffic.rx'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(total, 1000.0);
      Ok(())
    })
    .await
    .unwrap();
  }

  #[tokio::test]
  async fn adds_rate_times_gap() {
    let db = crate::db::Db::memory();
    let total = db
      .call(|c| {
        let t0 = day_start(crate::db::now_ms()) + 3_600_000;
        c.execute(
          "INSERT INTO points VALUES ('host.net_rx', 'a', ?1, 0)",
          params![t0],
        )
        .map_err(sql_err)?;
        add(c, "a", t0 + 60_000, (100, 10), None)?;
        add(c, "a", t0 + 60_000 + MAX_GAP_MS + 1, (100, 10), None)?;
        c.query_row(
          "SELECT value FROM points WHERE name = 'traffic.rx'",
          [],
          |r| r.get::<_, f64>(0),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(total, 6000.0);
  }

  #[tokio::test]
  async fn top_hosts_ranks_billing_period_domains() {
    let db = Db::memory();
    let from = billing_since_ms(1);
    db.call(move |c| {
      for (name, subject, at, val) in [
        ("traffic.host_tx", "s1\told.example.com", from - 1, 9e9),
        (
          "traffic.host_rx",
          "s1\ta.example.com",
          from,
          (2_u64 << 30) as f64,
        ),
        (
          "traffic.host_tx",
          "s1\ta.example.com",
          from,
          (1_u64 << 30) as f64,
        ),
        (
          "traffic.host_tx",
          "s1\tb.example.com",
          from + 1,
          (500_u64 << 20) as f64,
        ),
        (
          "traffic.host_tx",
          "s2\tother.example.com",
          from,
          (9_u64 << 30) as f64,
        ),
      ] {
        c.execute(
          "INSERT INTO points (name, subject, at, value) VALUES (?1, ?2, ?3, ?4)",
          params![name, subject, at, val],
        )
        .map_err(sql_err)?;
      }
      Ok(())
    })
    .await
    .unwrap();
    let top = top_hosts(&db, 1, "s1", 3).await.unwrap();
    assert_eq!(top.len(), 2);
    assert_eq!(top[0].0, "a.example.com");
    assert_eq!(top[0].1, 3_u64 << 30);
    assert_eq!(top[1].0, "b.example.com");
    assert_eq!(
      format_top_hosts(&top),
      "a.example.com 3.0 GB、b.example.com 500 MB"
    );
  }

  #[test]
  fn traffic_rejects_zero_quota_and_guards_reset_day() {
    // period_start 对异常重置日 0/31 夹紧到 1..=28，避免退化为 today。
    let d = NaiveDate::from_ymd_opt(2026, 3, 15).unwrap();
    assert_eq!(
      period_start(d, 0),
      NaiveDate::from_ymd_opt(2026, 3, 1).unwrap()
    );
    assert_eq!(
      period_start(d, 31),
      NaiveDate::from_ymd_opt(2026, 2, 28).unwrap()
    );

    // world::apply_changes 拒绝 traffic_quota_gb = Some(0)。
    let mut world =
      crate::world::World::from_rows(vec![crate::db::ResourceRow {
        kind: "server".into(),
        name: "s1".into(),
        spec: serde_json::json!({}),
        meta: serde_json::json!({}),
        version: 1,
      }])
      .unwrap();
    let err = world
      .apply_changes(&[wharf_api_types::spec::Change::UpdateServer {
        name: "s1".into(),
        settings: wharf_api_types::spec::ServerSettings {
          traffic_quota_gb: Some(0),
          ..Default::default()
        },
      }])
      .unwrap_err();
    assert!(err.message.contains("大于 0"));
  }
}
