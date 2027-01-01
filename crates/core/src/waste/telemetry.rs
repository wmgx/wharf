//! 盘点所需的数据库指标加载、服务角色识别与通用格式化工具。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use wharf_api_types::{
  ApiError,
  references::{parse_service_ref, placeholders},
  spec::ServiceSpec,
};

use crate::{db::sql_err, world::World};

pub(super) const DEFAULT_DAYS: u32 = 30;
pub(super) const MIN_OBSERVE_DAYS: u32 = 7;
pub(super) const MAX_DAYS: u32 = 90;
pub(super) const DAY_MS: i64 = 86_400_000;
const MAX_METRIC_POINTS: usize = 300_000;

#[derive(Default)]
pub(super) struct ServerCoverage {
  pub(super) days: BTreeSet<i64>,
}

#[derive(Default)]
pub(super) struct ServiceStats {
  pub(super) days: BTreeSet<i64>,
  pub(super) cpu_sum: f64,
  pub(super) cpu_count: usize,
  pub(super) cpu_peak: f64,
  pub(super) mem_sum: f64,
  pub(super) mem_count: usize,
  pub(super) mem_peak: f64,
  pub(super) net_rx_sum: f64,
  pub(super) net_rx_count: usize,
  pub(super) net_tx_sum: f64,
  pub(super) net_tx_count: usize,
}

impl ServiceStats {
  pub(super) fn cpu_mean(&self) -> Option<f64> {
    (self.cpu_count > 0).then(|| self.cpu_sum / self.cpu_count as f64)
  }

  pub(super) fn mem_mean(&self) -> Option<f64> {
    (self.mem_count > 0).then(|| self.mem_sum / self.mem_count as f64)
  }

  pub(super) fn net_mean_bps(&self) -> f64 {
    let rx = if self.net_rx_count > 0 {
      self.net_rx_sum / self.net_rx_count as f64
    } else {
      0.0
    };
    let tx = if self.net_tx_count > 0 {
      self.net_tx_sum / self.net_tx_count as f64
    } else {
      0.0
    };
    rx + tx
  }
}

#[derive(Default)]
pub(super) struct Telemetry {
  pub(super) metrics_retention_days: u32,
  pub(super) route_created_at: BTreeMap<String, i64>,
  pub(super) service_created_at: BTreeMap<String, i64>,
  pub(super) servers: BTreeMap<String, ServerCoverage>,
  pub(super) services: BTreeMap<String, ServiceStats>,
  pub(super) task_services: BTreeSet<String>,
  pub(super) truncated: bool,
}

pub(super) fn load_telemetry(
  c: &Connection,
  servers: &[String],
  services: &[String],
  start_ms: i64,
  end_ms: i64,
) -> Result<Telemetry, ApiError> {
  let mut out = Telemetry {
    metrics_retention_days: u32::from(crate::config_api::number(
      c,
      "retention.metrics_days",
    )?),
    ..Default::default()
  };

  {
    let mut stmt = c
      .prepare(
        "SELECT kind, name, created_at FROM resources WHERE kind IN ('route', 'service')",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([], |r| {
        Ok((
          r.get::<_, String>(0)?,
          r.get::<_, String>(1)?,
          r.get::<_, i64>(2)?,
        ))
      })
      .map_err(sql_err)?;
    for row in rows {
      let (kind, name, created_at) = row.map_err(sql_err)?;
      match kind.as_str() {
        "route" => {
          out.route_created_at.insert(name, created_at);
        }
        "service" => {
          out.service_created_at.insert(name, created_at);
        }
        _ => {}
      }
    }
  }

  for (_, spec, _) in crate::tasks::load_rows(c)? {
    if let Some(svc) = spec.how.service() {
      out.task_services.insert(svc.to_string());
    }
    for (_, text) in crate::missing_refs::task_texts(&spec.how) {
      for placeholder in placeholders(text) {
        if let Some(reference) = parse_service_ref(placeholder) {
          out.task_services.insert(reference.service.to_string());
        }
      }
    }
  }

  if !servers.is_empty() {
    let mut host_days = c
      .prepare_cached(
        "SELECT DISTINCT (at / 86400000) FROM points
         WHERE subject = ?1 AND at >= ?2 AND at <= ?3
           AND name IN ('traffic.rx', 'traffic.tx', 'host.cpu', 'host.mem')",
      )
      .map_err(sql_err)?;
    let mut route_days = c
      .prepare_cached(
        "SELECT DISTINCT (at / 86400000) FROM points
         WHERE subject >= ?1 AND subject < ?2 AND at >= ?3 AND at <= ?4
           AND name = 'traffic.host_reqs'",
      )
      .map_err(sql_err)?;
    for server in servers {
      let cov = out.servers.entry(server.clone()).or_default();
      let mut rows = host_days
        .query(params![server, start_ms, end_ms])
        .map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        cov.days.insert(row.get::<_, i64>(0).map_err(sql_err)?);
      }
      let lo = format!("{server}\t");
      let hi = format!("{server}\n");
      let mut rows = route_days
        .query(params![lo, hi, start_ms, end_ms])
        .map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        cov.days.insert(row.get::<_, i64>(0).map_err(sql_err)?);
      }
    }
  }

  if !services.is_empty() {
    let mut svc_stmt = c
      .prepare_cached(
        "SELECT name, at, value FROM points
         WHERE subject = ?1 AND at >= ?2 AND at <= ?3
           AND name IN ('svc.cpu', 'svc.mem', 'svc.mem.max', 'svc.net_rx', 'svc.net_tx')
         ORDER BY at",
      )
      .map_err(sql_err)?;
    let mut scanned = 0usize;
    for svc in services {
      if out.truncated {
        break;
      }
      let stats = out.services.entry(svc.clone()).or_default();
      let mut rows = svc_stmt
        .query(params![svc, start_ms, end_ms])
        .map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        scanned += 1;
        if scanned > MAX_METRIC_POINTS {
          out.truncated = true;
          break;
        }
        let metric: String = row.get(0).map_err(sql_err)?;
        let at: i64 = row.get(1).map_err(sql_err)?;
        let value: f64 = row.get(2).map_err(sql_err)?;
        if !value.is_finite() || value < 0.0 {
          continue;
        }
        match metric.as_str() {
          "svc.cpu" => {
            stats.days.insert(at.div_euclid(DAY_MS));
            stats.cpu_sum += value;
            stats.cpu_count += 1;
            stats.cpu_peak = stats.cpu_peak.max(value);
          }
          "svc.mem" => {
            stats.days.insert(at.div_euclid(DAY_MS));
            stats.mem_sum += value;
            stats.mem_count += 1;
            stats.mem_peak = stats.mem_peak.max(value);
          }
          "svc.mem.max" => {
            stats.mem_peak = stats.mem_peak.max(value);
          }
          "svc.net_rx" => {
            stats.net_rx_sum += value;
            stats.net_rx_count += 1;
          }
          "svc.net_tx" => {
            stats.net_tx_sum += value;
            stats.net_tx_count += 1;
          }
          _ => {}
        }
      }
    }
  }

  Ok(out)
}

pub(super) struct ServiceRoles {
  pub(super) public_http_services: BTreeSet<String>,
  pub(super) layer4_services: BTreeSet<String>,
  pub(super) depended_services: BTreeSet<String>,
}

impl ServiceRoles {
  pub(super) fn from_world(world: &World, now: i64) -> Self {
    let mut public_http_services = BTreeSet::new();
    for route in world.routes.values() {
      if route.spec.disabled
        || route.spec.offline
        || route.spec.internal
        || route.spec.expires_at.is_some_and(|at| at < now)
      {
        continue;
      }
      if !route.spec.service.is_empty() {
        public_http_services.insert(route.spec.service.clone());
      }
      for path in &route.spec.paths {
        if let Some(svc) = &path.service {
          public_http_services.insert(svc.clone());
        }
      }
    }
    let mut layer4_services = BTreeSet::new();
    for gw in world.gateways.values() {
      for fwd in &gw.spec.layer4 {
        if let Some(svc) = &fwd.service {
          layer4_services.insert(svc.clone());
        }
      }
    }
    let mut depended_services = BTreeSet::new();
    for (name, row) in &world.services {
      for dep in crate::shared_volumes::uses(&row.spec) {
        if dep != *name {
          depended_services.insert(dep);
        }
      }
      for wait in row.spec.wait_for.values() {
        if let Some(dep) = wait.service()
          && dep != name
        {
          depended_services.insert(dep.to_string());
        }
      }
    }
    Self {
      public_http_services,
      layer4_services,
      depended_services,
    }
  }
}

pub(super) fn is_tcp_or_udp_service(
  spec: &ServiceSpec,
  is_layer4: bool,
  has_public_http: bool,
) -> bool {
  is_layer4 || (!has_public_http && spec.ports.iter().any(|p| p.udp))
}

pub(super) fn is_scheduled_service(
  name: &str,
  spec: &ServiceSpec,
  task_services: &BTreeSet<String>,
) -> bool {
  task_services.contains(name)
    || spec.restart_schedule.is_some()
    || spec.heartbeat.is_some()
}

pub(super) fn fmt_bytes(bytes: u64) -> String {
  const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
  let mut val = bytes as f64;
  let mut idx = 0;
  while val >= 1024.0 && idx + 1 < UNITS.len() {
    val /= 1024.0;
    idx += 1;
  }
  if idx == 0 {
    format!("{bytes} B")
  } else {
    format!("{val:.1} {}", UNITS[idx])
  }
}

pub(super) fn parse_docker_time(raw: &str) -> Option<DateTime<Utc>> {
  let s = raw.trim();
  if s.is_empty() {
    return None;
  }
  if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
    return Some(dt.with_timezone(&Utc));
  }
  let parts: Vec<&str> = s.split_whitespace().collect();
  if parts.len() >= 3 {
    let joined = format!("{} {} {}", parts[0], parts[1], parts[2]);
    if let Ok(dt) =
      DateTime::parse_from_str(&joined, "%Y-%m-%d %H:%M:%S %z")
    {
      return Some(dt.with_timezone(&Utc));
    }
  }
  None
}
