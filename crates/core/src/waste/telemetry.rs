//! 盘点所需的数据库指标加载、覆盖度校验、保护集合与服务角色识别。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
};

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use rusqlite::{Connection, params};
use wharf_api_types::{
  ApiError,
  references::{parse_service_ref, placeholders},
  spec::{RouteSpec, ServiceSpec, Source},
};

use crate::{
  db::sql_err, render::Net, snapshot::Snapshot, world::World,
};

pub(super) const DEFAULT_DAYS: u32 = 30;
pub(super) const MIN_OBSERVE_DAYS: u32 = 7;
pub(super) const MAX_DAYS: u32 = 90;
pub(super) const DAY_MS: i64 = 86_400_000;
const BEIJING_OFFSET_MS: i64 = 8 * 3_600_000;
const MAX_METRIC_POINTS: usize = 300_000;

/// 按北京时间（与 `traffic::current_day_start` 一致）归桶的整数天序号。
pub(super) fn day_index(at_ms: i64) -> i64 {
  (at_ms + BEIJING_OFFSET_MS).div_euclid(DAY_MS)
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CoverageCheck {
  pub(super) requested_days: u32,
  pub(super) age_days: Option<u32>,
  pub(super) sampled_days: u32,
  pub(super) latest_sample_ms: Option<i64>,
  pub(super) truncated: bool,
  pub(super) now_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CoverageError {
  Truncated,
  WindowTooShort {
    days: u32,
  },
  EntityTooNew {
    age_days: u32,
  },
  TooFewDays {
    sampled_days: u32,
  },
  LowRatio {
    sampled_days: u32,
    effective_days: u32,
  },
  Stale,
}

/// 域名与服务共用的纯监控覆盖度判定：
/// 未截断、观察窗口与对象存在时长均 >= 7 天、有采样天数 >= 7 且占有效窗口 80% 以上、
/// 最近 24 小时内有采样；任一不满足即记为数据不足。
pub(super) fn check_observation_coverage(
  check: CoverageCheck,
) -> Result<u32, CoverageError> {
  if check.truncated {
    return Err(CoverageError::Truncated);
  }
  if check.requested_days < MIN_OBSERVE_DAYS {
    return Err(CoverageError::WindowTooShort {
      days: check.requested_days,
    });
  }
  if let Some(age_days) = check.age_days
    && age_days < MIN_OBSERVE_DAYS
  {
    return Err(CoverageError::EntityTooNew { age_days });
  }
  let effective_days =
    check.age_days.map_or(check.requested_days, |age| {
      check.requested_days.min(age)
    });
  if check.sampled_days < MIN_OBSERVE_DAYS {
    return Err(CoverageError::TooFewDays {
      sampled_days: check.sampled_days,
    });
  }
  if u64::from(check.sampled_days) * 5 < u64::from(effective_days) * 4
  {
    return Err(CoverageError::LowRatio {
      sampled_days: check.sampled_days,
      effective_days,
    });
  }
  let fresh = check.latest_sample_ms.is_some_and(|at| {
    at <= check.now_ms && check.now_ms - at <= DAY_MS
  });
  if !fresh {
    return Err(CoverageError::Stale);
  }
  Ok(check.sampled_days.min(effective_days))
}

pub(super) fn coverage_gap_detail(
  subject_desc: &str,
  empty_hint: &str,
  err: CoverageError,
) -> (Option<u32>, String) {
  match err {
    CoverageError::Truncated => (
      None,
      format!(
        "{subject_desc}监控指标采样点数触及查询上限，数据不足，不判为闲置"
      ),
    ),
    CoverageError::WindowTooShort { days } => (
      Some(days),
      format!(
        "观察窗口仅 {days} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置"
      ),
    ),
    CoverageError::EntityTooNew { age_days } => (
      Some(age_days),
      format!(
        "{subject_desc}当前观察期仅 {age_days} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置"
      ),
    ),
    CoverageError::TooFewDays { sampled_days: 0 } => (
      Some(0),
      format!("{subject_desc}{empty_hint}，数据不足，不判为闲置"),
    ),
    CoverageError::TooFewDays { sampled_days } => (
      Some(sampled_days),
      format!(
        "{subject_desc}监控采样仅覆盖 {sampled_days} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置"
      ),
    ),
    CoverageError::LowRatio {
      sampled_days,
      effective_days,
    } => (
      Some(sampled_days),
      format!(
        "{subject_desc}监控采样仅覆盖 {sampled_days}/{effective_days} 天（不足 80%），存在断档，数据不足，不判为闲置"
      ),
    ),
    CoverageError::Stale => (
      None,
      format!(
        "{subject_desc}最近 24 小时无有效监控采样，数据不足，不判为闲置"
      ),
    ),
  }
}

#[derive(Default)]
pub(super) struct ServerCoverage {
  pub(super) days: BTreeSet<i64>,
  pub(super) latest_ms: Option<i64>,
}

pub(super) struct ServiceTelemetryTarget {
  pub(super) name: String,
  pub(super) instance_id: String,
  pub(super) applied_at: i64,
}

#[derive(Default)]
pub(super) struct ServiceStats {
  pub(super) attributable: bool,
  pub(super) since_ms: Option<i64>,
  pub(super) truncated: bool,
  pub(super) days: BTreeSet<i64>,
  pub(super) latest_ms: Option<i64>,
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
  pub(super) servers: BTreeMap<String, ServerCoverage>,
  pub(super) services: BTreeMap<String, ServiceStats>,
  pub(super) task_services: BTreeSet<String>,
  pub(super) truncated: bool,
}

pub(super) fn load_telemetry(
  c: &Connection,
  servers: &[String],
  services: &[ServiceTelemetryTarget],
  days: u32,
  end_ms: i64,
) -> Result<Telemetry, ApiError> {
  let retention = u32::from(crate::config_api::number(
    c,
    "retention.metrics_days",
  )?);
  let mut out = Telemetry {
    metrics_retention_days: retention,
    ..Default::default()
  };

  {
    let mut stmt = c
      .prepare(
        "SELECT name, created_at FROM resources WHERE kind = 'route'",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
      })
      .map_err(sql_err)?;
    for row in rows {
      let (name, created_at) = row.map_err(sql_err)?;
      out.route_created_at.insert(name, created_at);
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

  let domain_from = crate::traffic::current_day_start(
    end_ms - i64::from(days.saturating_sub(1)) * DAY_MS,
  );
  if !servers.is_empty() {
    // 域名覆盖仅认该网关自身的 HTTP 流量指标，不用 host.cpu / traffic.rx 替代。
    let mut route_days = c
      .prepare_cached(
        "SELECT DISTINCT at FROM points
         WHERE subject >= ?1 AND subject < ?2 AND at >= ?3 AND at <= ?4
           AND name = 'traffic.host_reqs' AND value > 0",
      )
      .map_err(sql_err)?;
    for server in servers {
      let cov = out.servers.entry(server.clone()).or_default();
      let lo = format!("{server}\t");
      let hi = format!("{server}\n");
      let mut rows = route_days
        .query(params![lo, hi, domain_from, end_ms])
        .map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        let at: i64 = row.get(0).map_err(sql_err)?;
        cov.days.insert(day_index(at));
        cov.latest_ms =
          Some(cov.latest_ms.map_or(at, |cur| cur.max(at)));
      }
    }
  }

  if !services.is_empty() {
    let svc_window_days = if retention > 0 {
      days.min(retention)
    } else {
      days
    };
    let svc_from = end_ms - i64::from(svc_window_days) * DAY_MS;
    let mut deploy_stmt = c
      .prepare_cached(
        "SELECT MAX(created_at) FROM deployments WHERE service = ?1 AND instance_id = ?2",
      )
      .map_err(sql_err)?;
    let mut svc_stmt = c
      .prepare_cached(
        "SELECT name, at, value FROM points
         WHERE subject = ?1 AND at >= ?2 AND at <= ?3
           AND name IN ('svc.cpu', 'svc.mem', 'svc.mem.max', 'svc.net_rx', 'svc.net_tx')
         ORDER BY at",
      )
      .map_err(sql_err)?;
    let mut scanned = 0usize;
    for target in services {
      let stats =
        out.services.entry(target.name.clone()).or_default();
      if out.truncated {
        stats.truncated = true;
        continue;
      }
      // 按 limits.rs 做法：仅认当前服务名与 instance_id 对应的最近部署起点。
      let max_deploy_at: Option<i64> = deploy_stmt
        .query_row(params![target.name, target.instance_id], |row| {
          row.get(0)
        })
        .map_err(sql_err)?;
      let attributable = target.applied_at > 0
        && max_deploy_at == Some(target.applied_at);
      stats.attributable = attributable;
      if !attributable {
        continue;
      }
      stats.since_ms = Some(target.applied_at);
      let start_ms = svc_from.max(target.applied_at);
      let mut rows = svc_stmt
        .query(params![target.name, start_ms, end_ms])
        .map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        scanned += 1;
        if scanned > MAX_METRIC_POINTS {
          out.truncated = true;
          stats.truncated = true;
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
            stats.days.insert(day_index(at));
            stats.latest_ms =
              Some(stats.latest_ms.map_or(at, |cur| cur.max(at)));
            stats.cpu_sum += value;
            stats.cpu_count += 1;
            stats.cpu_peak = stats.cpu_peak.max(value);
          }
          "svc.mem" => {
            stats.days.insert(day_index(at));
            stats.latest_ms =
              Some(stats.latest_ms.map_or(at, |cur| cur.max(at)));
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

fn is_private_or_mesh_net(net: IpNet) -> bool {
  match net {
    IpNet::V4(v4) => {
      let first = v4.network();
      let last = v4.broadcast();
      (first.is_loopback() && last.is_loopback())
        || (first.is_private()
          && last.is_private()
          && first.octets()[0] == last.octets()[0])
        || (crate::source_trust::is_cgnat_v4(first)
          && crate::source_trust::is_cgnat_v4(last))
    }
    IpNet::V6(v6) => {
      let first = v6.network();
      let last = v6.broadcast();
      (first.is_loopback() && last.is_loopback())
        || (first.is_unique_local() && last.is_unique_local())
    }
  }
}

fn is_private_or_mesh_allow_ips(
  allow_ips: &[String],
  net: &Net,
) -> bool {
  let mut any = false;
  for raw in allow_ips {
    let entry = raw.trim();
    if entry.is_empty() {
      continue;
    }
    any = true;
    if let Some(server) = crate::ip_acl::parse_server_ref(entry) {
      let non_public = match net.public_ip.get(server) {
        Some(ip_str) => ip_str
          .parse::<IpAddr>()
          .is_ok_and(crate::source_trust::is_private_or_mesh),
        None => true,
      };
      if !non_public {
        return false;
      }
      continue;
    }
    let Ok(cidr) =
      wharf_api_types::trusted_proxies::parse_cidr(entry)
    else {
      return false;
    };
    if !is_private_or_mesh_net(cidr) {
      return false;
    }
  }
  any
}

/// 域名盘点与服务公网路由判定共用的跳过规则。
pub(super) fn should_skip_route(
  world: &World,
  net: &Net,
  listen_port: u16,
  route: &RouteSpec,
) -> bool {
  if route.disabled
    || route.offline
    || route.internal
    || route.core_mesh_only
    || route.expires_at.is_some()
    || route.redirect.is_some()
    || crate::join::is_core_route(world, net, route, listen_port)
    || is_private_or_mesh_allow_ips(&route.allow_ips, net)
  {
    return true;
  }
  (!route.service.is_empty()
    && world
      .services
      .get(&route.service)
      .is_some_and(|s| s.spec.stopped))
    || route.paths.iter().any(|p| {
      p.service.as_deref().is_some_and(|svc| {
        world.services.get(svc).is_some_and(|s| s.spec.stopped)
      })
    })
}

pub(super) struct ServiceRoles {
  pub(super) public_http_services: BTreeSet<String>,
  pub(super) non_http_port_services: BTreeSet<String>,
  pub(super) layer4_services: BTreeSet<String>,
  pub(super) depended_services: BTreeSet<String>,
}

impl ServiceRoles {
  pub(super) fn from_snapshot(
    snap: &Snapshot,
    net: &Net,
    listen_port: u16,
  ) -> Self {
    let world = &snap.world;
    let mut public_http_services = BTreeSet::new();
    let mut http_claimed_ports: BTreeMap<String, BTreeSet<String>> =
      BTreeMap::new();
    for route in world.routes.values() {
      if route.spec.disabled || route.spec.offline {
        continue;
      }
      if !route.spec.service.is_empty()
        && let Some(port) = world.route_port(&route.spec)
      {
        http_claimed_ports
          .entry(route.spec.service.clone())
          .or_default()
          .insert(port.to_string());
      }
      for path in &route.spec.paths {
        if let Some(svc) = &path.service
          && let Some(port) =
            world.service_port(svc, path.port.as_deref())
        {
          http_claimed_ports
            .entry(svc.clone())
            .or_default()
            .insert(port.to_string());
        }
      }
      if should_skip_route(world, net, listen_port, &route.spec) {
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

    let mut non_http_port_services = BTreeSet::new();
    for (name, row) in &world.services {
      let claimed = http_claimed_ports.get(name);
      let is_claimed = |port_name: &str| {
        claimed.is_some_and(|set| set.contains(port_name))
      };
      let mut http_host_ports = BTreeSet::new();
      for port in &row.spec.ports {
        if is_claimed(&port.name) {
          if let Some(h) = port.host {
            http_host_ports.insert(h);
          }
          if let Some(&h) = row.host_ports.get(&port.name) {
            http_host_ports.insert(h);
          }
        }
      }
      let has_unclaimed_declared = row.spec.ports.iter().any(|p| {
        p.udp
          || (!is_claimed(&p.name)
            && (p.host.is_some()
              || row.host_ports.contains_key(&p.name)
              || p.container.is_some()))
      });
      let has_unclaimed_allocated = row
        .host_ports
        .keys()
        .any(|port_name| !is_claimed(port_name));
      let has_unclaimed_compose = match &row.spec.source {
        Source::Compose {
          content: Some(content),
          ..
        } => {
          // host 网络的端口不写在 Compose 里，无法判断是否有非 HTTP 入口。
          crate::host_access::compose_has_host_network(content)
            || match crate::host_access::compose_published_ports(
              content,
            ) {
              Ok(ports) => ports.iter().any(|p| {
                p.udp || !http_host_ports.contains(&p.host_port)
              }),
              Err(_) => true,
            }
        }
        _ => false,
      };
      if has_unclaimed_declared
        || has_unclaimed_allocated
        || has_unclaimed_compose
      {
        non_http_port_services.insert(name.clone());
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
    for name in world.services.keys() {
      let deps = crate::catalog::direct_dependents_with_pubsvc(
        world,
        &snap.public_services,
        &snap.public_service_bindings,
        name,
      );
      if deps
        .iter()
        .any(|d| d.kind != "route_target" && d.kind != "layer4")
      {
        depended_services.insert(name.clone());
      }
    }

    Self {
      public_http_services,
      non_http_port_services,
      layer4_services,
      depended_services,
    }
  }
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
