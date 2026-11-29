//! 集群容量余量、整机疏散沙盘推演与新建服务放置建议（R20.1 + P12 任务 30，纯只读）。

mod evacuate;
#[cfg(test)]
mod tests;

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Query, RawQuery, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  host_ops::{
    AddWorkloadSimulation, CapacityView, PlacementRecommendation,
    ServerCapacity, parse_workload_spec,
  },
  spec::Region,
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{now_ms, sql_err},
  metrics::HOUR_MS,
  snapshot::{self, Snapshot},
  state::AppState,
  world::server_not_found,
};

const DAY_MS: i64 = 24 * HOUR_MS;
const SAFETY_THRESHOLD_PCT: u8 = 80;
const SAFETY_RATIO: f64 = 0.80;
const MAX_POINTS: usize = 200_000;
const MIN_SAMPLE_HOURS: usize = 12;

#[derive(Default)]
struct CapacityParams {
  days: i64,
  evacuate: Option<String>,
  add: Vec<String>,
}

fn parse_capacity_query(
  raw: Option<&str>,
) -> Result<CapacityParams, ApiError> {
  let mut out = CapacityParams {
    days: 7,
    evacuate: None,
    add: Vec::new(),
  };
  let Some(raw) = raw else {
    return Ok(out);
  };
  for pair in raw.split('&').filter(|s| !s.is_empty()) {
    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
    let key = urlencoding::decode(k)
      .map_err(|_| ApiError::invalid("查询参数编码无效"))?;
    let val = urlencoding::decode(v)
      .map_err(|_| ApiError::invalid("查询参数编码无效"))?;
    match key.as_ref() {
      "days" => {
        let d: i64 = val.parse().map_err(|_| {
          ApiError::invalid("days 必须是 1 到 14 的整数")
        })?;
        if !(1..=14).contains(&d) {
          return Err(ApiError::invalid("days 须为 1 到 14"));
        }
        out.days = d;
      }
      "evacuate" => {
        if !val.trim().is_empty() {
          out.evacuate = Some(val.trim().to_string());
        }
      }
      "add" => {
        for part in
          val.split(';').map(str::trim).filter(|s| !s.is_empty())
        {
          out.add.push(part.to_string());
        }
      }
      _ => {}
    }
  }
  Ok(out)
}

#[derive(Deserialize, Default)]
pub struct RecommendQuery {
  memory_mb: Option<u64>,
  disk_mb: Option<u64>,
  region: Option<Region>,
}

#[derive(Default)]
struct ServerSamples {
  mem_values: Vec<f64>,
  mem_hours: BTreeSet<i64>,
  latest_mem: Option<u64>,
  latest_mem_total: Option<u64>,
  latest_disk_used: Option<u64>,
  latest_disk_total: Option<u64>,
}

#[derive(Default)]
struct ServiceHistory {
  mem_values: Vec<f64>,
  disk_bytes: Option<u64>,
}

#[derive(Default)]
struct CapacityHistory {
  servers: BTreeMap<String, ServerSamples>,
  services: BTreeMap<String, ServiceHistory>,
  core_backup_to: Option<String>,
  truncated: bool,
}

fn percentile_p95(values: &[f64]) -> Option<u64> {
  if values.is_empty() {
    return None;
  }
  let mut sorted: Vec<f64> = values
    .iter()
    .copied()
    .filter(|v| v.is_finite() && *v >= 0.0)
    .collect();
  if sorted.is_empty() {
    return None;
  }
  sorted.sort_by(|a, b| {
    a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal)
  });
  let idx = ((sorted.len() as f64) * 0.95).ceil() as usize;
  let pos = idx.saturating_sub(1).min(sorted.len() - 1);
  Some(sorted[pos].round() as u64)
}

fn load_history(
  c: &Connection,
  servers: &[String],
  evac_services: &[String],
  start_ms: i64,
  end_ms: i64,
) -> Result<CapacityHistory, ApiError> {
  let mut hist = CapacityHistory {
    core_backup_to: crate::core_backup::target(c)?,
    ..Default::default()
  };
  let mut scanned = 0usize;
  let mut host_stmt = c
    .prepare_cached(
      "SELECT name, at, value FROM points
       WHERE subject = ?1 AND at >= ?2 AND at <= ?3
         AND name IN ('host.mem', 'host.mem_total', 'host.disk', 'host.disk_total')
       ORDER BY at",
    )
    .map_err(sql_err)?;
  for server in servers {
    let entry = hist.servers.entry(server.clone()).or_default();
    let mut rows = host_stmt
      .query(params![server, start_ms, end_ms])
      .map_err(sql_err)?;
    while let Some(row) = rows.next().map_err(sql_err)? {
      scanned += 1;
      if scanned > MAX_POINTS {
        hist.truncated = true;
        break;
      }
      let name: String = row.get(0).map_err(sql_err)?;
      let at: i64 = row.get(1).map_err(sql_err)?;
      let value: f64 = row.get(2).map_err(sql_err)?;
      if !value.is_finite() || value < 0.0 {
        continue;
      }
      match name.as_str() {
        "host.mem" => {
          entry.mem_values.push(value);
          entry.mem_hours.insert(at.div_euclid(HOUR_MS));
          entry.latest_mem = Some(value as u64);
        }
        "host.mem_total" => {
          entry.latest_mem_total = Some(value as u64);
        }
        "host.disk" => {
          entry.latest_disk_used = Some(value as u64);
        }
        "host.disk_total" => {
          entry.latest_disk_total = Some(value as u64);
        }
        _ => {}
      }
    }
    if hist.truncated {
      break;
    }
  }

  let mut svc_stmt = c
    .prepare_cached(
      "SELECT value FROM points
       WHERE subject = ?1 AND at >= ?2 AND at <= ?3
         AND name IN ('svc.mem', 'svc.mem.max')
       ORDER BY at",
    )
    .map_err(sql_err)?;
  let mut disk_stmt = c
    .prepare_cached(
      "SELECT value FROM points
       WHERE name = ?1 AND subject = ?2
       ORDER BY at DESC LIMIT 1",
    )
    .map_err(sql_err)?;
  for svc in evac_services {
    let entry = hist.services.entry(svc.clone()).or_default();
    if !hist.truncated {
      let mut rows = svc_stmt
        .query(params![svc, start_ms, end_ms])
        .map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        scanned += 1;
        if scanned > MAX_POINTS {
          hist.truncated = true;
          break;
        }
        let value: f64 = row.get(0).map_err(sql_err)?;
        if value.is_finite() && value >= 0.0 {
          entry.mem_values.push(value);
        }
      }
    }
    let mut sum = 0u64;
    let mut any = false;
    for metric in ["disk.data", "disk.logs", "disk.vols"] {
      if let Some(val) = disk_stmt
        .query_row(params![metric, svc], |r| r.get::<_, f64>(0))
        .optional()
        .map_err(sql_err)?
        && val.is_finite()
        && val >= 0.0
      {
        sum = sum.saturating_add(val as u64);
        any = true;
      }
    }
    if any {
      entry.disk_bytes = Some(sum);
    }
  }
  Ok(hist)
}

fn headroom(total: u64, used: u64) -> u64 {
  let limit = ((total as f64) * SAFETY_RATIO).floor() as u64;
  limit.saturating_sub(used)
}

fn pct(used: u64, total: u64) -> Option<f64> {
  (total > 0)
    .then(|| (used as f64 / total as f64 * 1000.0).round() / 10.0)
}

fn format_gib(bytes: u64) -> String {
  const GIB: f64 = (1_u64 << 30) as f64;
  const MIB: f64 = (1_u64 << 20) as f64;
  let b = bytes as f64;
  if b >= GIB {
    format!("{:.1} GiB", b / GIB)
  } else {
    format!("{:.0} MiB", b / MIB)
  }
}

fn build_server_capacities(
  snap: &Snapshot,
  online: &BTreeSet<String>,
  hist: &CapacityHistory,
) -> Vec<ServerCapacity> {
  let mut out = Vec::new();
  for (name, row) in &snap.world.servers {
    let agent = snap.agent(name);
    let report = agent.and_then(|a| a.report.as_ref());
    let metrics = report.and_then(|r| r.metrics.as_deref());
    let sample = hist.servers.get(name);
    let joined = agent.is_some_and(|a| a.public_key.is_some());
    let is_online = online.contains(name);

    let mem_total = metrics
      .map(|m| m.mem_total)
      .filter(|&v| v > 0)
      .or_else(|| sample.and_then(|s| s.latest_mem_total))
      .unwrap_or(0);
    let mem_current = metrics
      .map(|m| m.mem_used)
      .or_else(|| sample.and_then(|s| s.latest_mem))
      .unwrap_or(0);
    let mem_p95 = sample
      .and_then(|s| percentile_p95(&s.mem_values))
      .unwrap_or(mem_current);
    let mem_baseline = mem_p95.max(mem_current);

    let (disk_total, disk_free, disk_used) =
      if let Some(d) = report.and_then(|r| r.disk) {
        (d.total, d.free, d.total.saturating_sub(d.free))
      } else {
        let total = metrics
          .map(|m| m.disk_total)
          .filter(|&v| v > 0)
          .or_else(|| sample.and_then(|s| s.latest_disk_total))
          .unwrap_or(0);
        let used = metrics
          .map(|m| m.disk_used)
          .or_else(|| sample.and_then(|s| s.latest_disk_used))
          .unwrap_or(0);
        (total, total.saturating_sub(used), used)
      };

    let mut mem_limits_sum = 0u64;
    let mut service_count = 0usize;
    for (svc, srow) in &snap.world.services {
      if snapshot::service_runtime_server(snap, svc)
        != Some(name.as_str())
      {
        continue;
      }
      service_count += 1;
      if !srow.spec.stopped
        && let Some(limit) =
          crate::rules::resources::service_limit(&srow.spec)
      {
        mem_limits_sum = mem_limits_sum.saturating_add(limit);
      }
    }
    let gateway_count = snap
      .world
      .gateways
      .values()
      .filter(|g| g.spec.server == *name)
      .count();

    let sample_hours = sample.map_or(0, |s| s.mem_hours.len());
    let mut warnings = Vec::new();
    if !joined {
      warnings.push("服务器尚未加入".into());
    } else if !is_online {
      warnings.push("服务器离线，按历史最新采样估算".into());
    }
    if sample_hours < MIN_SAMPLE_HOURS {
      warnings.push(format!(
        "历史样本仅 {sample_hours} 小时（不足 {MIN_SAMPLE_HOURS} 小时），内存余量以当前采样的下界估算"
      ));
    }
    if mem_total == 0 {
      warnings.push("缺少内存总量上报".into());
    }
    if disk_total == 0 {
      warnings.push("缺少磁盘总量上报".into());
    }
    let mem_overcommitted =
      mem_total > 0 && mem_limits_sum > mem_total;
    if mem_overcommitted {
      warnings.push(format!(
        "运行中服务内存上限之和（{}）超过机器总内存（{}）",
        format_gib(mem_limits_sum),
        format_gib(mem_total)
      ));
    }
    out.push(ServerCapacity {
      server: name.clone(),
      region: row.settings.region,
      online: is_online,
      joined,
      mem_total_bytes: mem_total,
      mem_current_bytes: mem_current,
      mem_p95_bytes: mem_p95,
      mem_limits_sum_bytes: mem_limits_sum,
      mem_headroom_bytes: headroom(mem_total, mem_baseline),
      mem_overcommitted,
      disk_total_bytes: disk_total,
      disk_used_bytes: disk_used,
      disk_free_bytes: disk_free,
      disk_headroom_bytes: headroom(disk_total, disk_used),
      service_count,
      gateway_count,
      sample_hours,
      warnings,
    });
  }
  out
}

pub(crate) fn recommend_placement(
  servers: &[ServerCapacity],
  mem_need: u64,
  disk_need: u64,
  preferred_region: Option<Region>,
) -> Vec<PlacementRecommendation> {
  let mut recs: Vec<PlacementRecommendation> = servers
    .iter()
    .map(|s| {
      let mem_base = s.mem_p95_bytes.max(s.mem_current_bytes);
      let proj_mem = mem_base.saturating_add(mem_need);
      let proj_disk = s.disk_used_bytes.saturating_add(disk_need);
      let proj_mem_pct = pct(proj_mem, s.mem_total_bytes);
      let proj_disk_pct = pct(proj_disk, s.disk_total_bytes);
      let fits_total = s.joined
        && s.online
        && s.mem_total_bytes > 0
        && s.disk_total_bytes > 0
        && proj_mem <= s.mem_total_bytes
        && proj_disk <= s.disk_total_bytes;
      let within_safe = fits_total
        && mem_need <= s.mem_headroom_bytes
        && disk_need <= s.disk_headroom_bytes;

      let mem_free_ratio = if s.mem_total_bytes > 0 {
        s.mem_headroom_bytes.saturating_sub(mem_need) as f64
          / s.mem_total_bytes as f64
      } else {
        0.0
      };
      let disk_free_ratio = if s.disk_total_bytes > 0 {
        s.disk_headroom_bytes.saturating_sub(disk_need) as f64
          / s.disk_total_bytes as f64
      } else {
        0.0
      };
      let mut score = if !fits_total {
        0.0
      } else {
        let base =
          (mem_free_ratio * 0.7 + disk_free_ratio * 0.3) * 100.0;
        let safe_bonus = if within_safe { 100.0 } else { 0.0 };
        let region_bonus = match (preferred_region, s.region) {
          (Some(want), Some(have)) if want == have => 50.0,
          _ => 0.0,
        };
        ((base + safe_bonus + region_bonus) * 10.0).round() / 10.0
      };
      if !score.is_finite() {
        score = 0.0;
      }

      let reason = if !s.joined {
        "尚未加入集群".into()
      } else if !s.online {
        "服务器离线".into()
      } else if s.mem_total_bytes == 0 || s.disk_total_bytes == 0 {
        "缺少容量上报".into()
      } else if !fits_total {
        "总内存或磁盘容量不足".into()
      } else if !within_safe {
        format!(
          "放入后将超过 {SAFETY_THRESHOLD_PCT}% 安全水位（内存 {}%，磁盘 {}%）",
          proj_mem_pct.unwrap_or(0.0),
          proj_disk_pct.unwrap_or(0.0)
        )
      } else {
        format!(
          "剩余安全内存 {}（预计 {}%），安全磁盘余量 {}",
          format_gib(s.mem_headroom_bytes.saturating_sub(mem_need)),
          proj_mem_pct.unwrap_or(0.0),
          format_gib(s.disk_headroom_bytes.saturating_sub(disk_need))
        )
      };

      PlacementRecommendation {
        server: s.server.clone(),
        region: s.region,
        online: s.online,
        eligible: fits_total,
        score,
        mem_headroom_bytes: s.mem_headroom_bytes,
        disk_headroom_bytes: s.disk_headroom_bytes,
        projected_mem_pct: proj_mem_pct,
        projected_disk_pct: proj_disk_pct,
        reason,
      }
    })
    .collect();
  recs.sort_by(|a, b| {
    b.eligible
      .cmp(&a.eligible)
      .then_with(|| {
        b.score
          .partial_cmp(&a.score)
          .unwrap_or(std::cmp::Ordering::Equal)
      })
      .then_with(|| a.server.cmp(&b.server))
  });
  recs
}

fn simulate_additions(
  servers: &[ServerCapacity],
  specs: &[String],
) -> Result<Vec<AddWorkloadSimulation>, ApiError> {
  let mut working = servers.to_vec();
  let mut out = Vec::new();
  for raw in specs {
    let (mem_need, disk_need) = parse_workload_spec(raw)?;
    let recs =
      recommend_placement(&working, mem_need, disk_need, None);
    let top = recs.first();
    let (recommended_server, fits, reason) = match top {
      Some(rec) if rec.eligible => {
        let within_safe = mem_need <= rec.mem_headroom_bytes
          && disk_need <= rec.disk_headroom_bytes;
        if let Some(slot) =
          working.iter_mut().find(|s| s.server == rec.server)
        {
          slot.mem_current_bytes =
            slot.mem_current_bytes.saturating_add(mem_need);
          slot.mem_p95_bytes =
            slot.mem_p95_bytes.saturating_add(mem_need);
          slot.mem_headroom_bytes =
            slot.mem_headroom_bytes.saturating_sub(mem_need);
          slot.disk_used_bytes =
            slot.disk_used_bytes.saturating_add(disk_need);
          slot.disk_free_bytes =
            slot.disk_free_bytes.saturating_sub(disk_need);
          slot.disk_headroom_bytes =
            slot.disk_headroom_bytes.saturating_sub(disk_need);
        }
        (Some(rec.server.clone()), within_safe, rec.reason.clone())
      }
      _ => (None, false, "没有在线服务器可容纳该新增负载".into()),
    };
    out.push(AddWorkloadSimulation {
      spec: raw.clone(),
      mem_need_bytes: mem_need,
      disk_need_bytes: disk_need,
      recommended_server,
      fits,
      reason,
    });
  }
  Ok(out)
}

/// `GET /api/capacity`：集群容量余量与整机疏散沙盘推演（纯只读）。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  RawQuery(raw): RawQuery,
) -> ApiResult<CapacityView> {
  auth.require(Perm::Read)?;
  let params = parse_capacity_query(raw.as_deref())?;
  for spec in &params.add {
    parse_workload_spec(spec)?;
  }
  let snap = snapshot::load(&s.db).await?;
  if let Some(evac) = params.evacuate.as_deref()
    && !snap.world.servers.contains_key(evac)
  {
    return Err(server_not_found(evac).into());
  }
  let server_names: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  let evac_services: Vec<String> = params
    .evacuate
    .as_deref()
    .map(|evac| {
      snap
        .world
        .services
        .keys()
        .filter(|svc| {
          snapshot::service_runtime_server(&snap, svc) == Some(evac)
        })
        .cloned()
        .collect()
    })
    .unwrap_or_default();
  let end = now_ms();
  let start = end - params.days * DAY_MS;
  let hist = s
    .db
    .call(move |c| {
      load_history(c, &server_names, &evac_services, start, end)
    })
    .await?;
  let online: BTreeSet<String> = snap
    .world
    .servers
    .keys()
    .filter(|name| s.hub.is_online(name))
    .cloned()
    .collect();
  let servers = build_server_capacities(&snap, &online, &hist);
  let evacuate = match params.evacuate.as_deref() {
    Some(evac) => Some(evacuate::simulate_evacuation(
      &snap, &servers, &online, &hist, evac,
    )?),
    None => None,
  };
  let additions = simulate_additions(&servers, &params.add)?;
  let recommended = recommend_placement(&servers, 0, 0, None);
  let mut warnings = Vec::new();
  if hist.truncated {
    warnings.push("历史采样点数触及查询上限，P95 可能不完整".into());
  }
  Ok(Json(CapacityView {
    days: params.days,
    safety_threshold_pct: SAFETY_THRESHOLD_PCT,
    servers,
    evacuate,
    additions,
    recommended,
    warnings,
  }))
}

/// `GET /api/servers/recommend`：新建服务默认服务器放置建议（纯只读）。
pub async fn recommend(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RecommendQuery>,
) -> ApiResult<Vec<PlacementRecommendation>> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let server_names: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  let end = now_ms();
  let start = end - 7 * DAY_MS;
  let hist = s
    .db
    .call(move |c| load_history(c, &server_names, &[], start, end))
    .await?;
  let online: BTreeSet<String> = snap
    .world
    .servers
    .keys()
    .filter(|name| s.hub.is_online(name))
    .cloned()
    .collect();
  let servers = build_server_capacities(&snap, &online, &hist);
  let mem_need = q.memory_mb.unwrap_or(0).saturating_mul(1 << 20);
  let disk_need = q.disk_mb.unwrap_or(0).saturating_mul(1 << 20);
  Ok(Json(recommend_placement(
    &servers, mem_need, disk_need, q.region,
  )))
}
