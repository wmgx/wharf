use std::{
  collections::{BTreeMap, BTreeSet, HashMap},
  net::{IpAddr, Ipv4Addr},
  sync::Mutex,
  time::{Duration, Instant},
};

use ipnet::Ipv4Net;
use wharf_api_types::{
  agent::{AgentReport, Metrics},
  spec::{GatewayKind, RouteSpec},
};

use crate::{
  db::AgentRow,
  pending::{MigratePhase, PendingState},
  source_trust::{is_cgnat_v4, is_global_unicast, private_ipv4s},
  world::{ServerRow, World, gateway_project},
};

pub const MAX_WS_MESSAGE_BYTES: usize = 16 << 20;
const METADATA: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

#[derive(PartialEq, Eq, Debug)]
pub enum RateDecision {
  DropAll,
  AcceptNoMetrics,
  AcceptAll,
}

#[derive(Default)]
pub struct RateGate(Mutex<HashMap<String, ServerRate>>);

struct ServerRate {
  conn_id: u64,
  report: Instant,
  metrics: Option<Instant>,
}

impl RateGate {
  pub fn check(
    &self,
    server: &str,
    conn_id: u64,
    has_metrics: bool,
    now: Instant,
  ) -> RateDecision {
    use RateDecision::*;
    let mut rates = self.0.lock().unwrap_or_else(|e| e.into_inner());
    // 一个 agent 名即使被删除，也至多占一个采样间隔的空间。
    rates.retain(|_, rate| {
      now.saturating_duration_since(rate.report)
        < Duration::from_secs(25)
    });
    let previous = rates.get(server);
    if previous.is_some_and(|r| {
      let min = if r.conn_id == conn_id { 10 } else { 2 };
      now.saturating_duration_since(r.report)
        < Duration::from_secs(min)
    }) {
      return DropAll;
    }
    let metrics = previous.and_then(|r| r.metrics);
    let throttled = has_metrics
      && metrics.is_some_and(|m| {
        now.saturating_duration_since(m) < Duration::from_secs(25)
      });
    rates.insert(
      server.to_owned(),
      ServerRate {
        conn_id,
        report: now,
        metrics: if has_metrics && !throttled {
          Some(now)
        } else {
          metrics
        },
      },
    );
    if throttled {
      AcceptNoMetrics
    } else {
      AcceptAll
    }
  }
}

fn ip(raw: &str) -> Option<IpAddr> {
  Some(raw.parse::<IpAddr>().ok()?.to_canonical())
}

pub fn is_valid_private_ip(raw: &str) -> Option<String> {
  let ip = ip(raw)?;
  let valid = match ip {
    IpAddr::V4(v4) => {
      v4 != METADATA && (v4.is_private() || is_cgnat_v4(v4))
    }
    IpAddr::V6(v6) => {
      v6.is_unique_local()
        && v6.segments() != [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254]
    }
  };
  valid.then(|| ip.to_string())
}

pub fn is_valid_public_ip(raw: &str) -> Option<String> {
  let ip = ip(raw)?;
  is_global_unicast(ip).then(|| ip.to_string())
}

pub fn is_valid_private_subnet(raw: &str) -> Option<String> {
  let net = raw.parse::<Ipv4Net>().ok()?.trunc();
  (net.prefix_len() >= 8
    && [net.network(), net.broadcast()]
      .into_iter()
      .all(|ip| ip.is_private() || is_cgnat_v4(ip))
    && !net.contains(&METADATA))
  .then(|| net.to_string())
}

fn clean(s: &mut String, max: usize) {
  *s = s.chars().filter(|c| !c.is_control()).take(max).collect();
}

pub(crate) fn sanitize_log_hits(
  hits: &mut Vec<wharf_api_types::service_checks::LogHit>,
) {
  hits.truncate(64);
  for hit in hits.iter_mut() {
    hit.lines.truncate(3);
    for line in &mut hit.lines {
      clean(line, 300);
    }
  }
}

pub fn sanitize_report(r: &mut AgentReport) {
  r.aliyun = r.aliyun.take().filter(|id| id.valid());
  r.gcp = r.gcp.take().filter(|g| {
    g.id.len() <= 20
      && g.id.parse::<u64>().is_ok()
      && wharf_providers::gcp::valid_name(&g.zone)
      && wharf_providers::gcp::valid_name(&g.project)
  });
  r.gcp_project_number =
    r.gcp_project_number.take().filter(|number| {
      r.gcp.as_ref().is_some_and(|g| {
        wharf_providers::gcp::valid_project(&g.project, number)
      })
    });
  r.gcp_machine_type = r.gcp_machine_type.take().filter(|name| {
    r.gcp.is_some() && wharf_providers::gcp::valid_name(name)
  });
  if let Some(repos) = &mut r.backup_repos {
    repos.retain(|name, _| {
      wharf_api_types::validate_name("备份仓库", name).is_ok()
    });
    if repos.len() > 256 {
      r.backup_repos = None;
    }
  }
  r.private_addr = r.private_addr.take().and_then(|mut addr| {
    addr.ip = is_valid_private_ip(&addr.ip)?;
    Some(addr)
  });
  r.public_ip = r.public_ip.as_deref().and_then(is_valid_public_ip);
  r.lan_ips =
    private_ipv4s(&r.lan_ips).into_iter().take(32).collect();
  r.host_subnets = r
    .host_subnets
    .iter()
    .filter_map(|s| is_valid_private_subnet(s))
    .take(64)
    .collect();
  r.docker_subnets = std::mem::take(&mut r.docker_subnets)
    .into_iter()
    .filter_map(|mut d| {
      d.subnet = is_valid_private_subnet(&d.subnet)?;
      clean(&mut d.name, 64);
      Some(d)
    })
    .take(64)
    .collect();
  for s in [&mut r.version, &mut r.hostname, &mut r.os]
    .into_iter()
    .chain(r.docker_version.iter_mut())
    .chain(r.compose_version.iter_mut())
  {
    clean(s, 128);
  }
  clean(&mut r.data_dir, 256);
  r.build.retain(|c| {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
  });
  r.build.truncate(r.build.len().min(64));
  r.arch
    .retain(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
  r.arch.truncate(r.arch.len().min(32));
  if let Some(e) = &mut r.egress_info {
    e.ipv4 = e
      .ipv4
      .as_deref()
      .filter(|s| ip(s).is_some_and(|ip| ip.is_ipv4()))
      .and_then(is_valid_public_ip);
    e.ipv6 = e
      .ipv6
      .as_deref()
      .filter(|s| ip(s).is_some_and(|ip| ip.is_ipv6()))
      .and_then(is_valid_public_ip);
    for s in
      [&mut e.asn, &mut e.operator, &mut e.country, &mut e.city]
        .into_iter()
        .flatten()
    {
      clean(s, 128);
    }
  }
  if let Some(rt) = &mut r.egress_runtime {
    if let Some(bind) = &mut rt.serve_bind {
      clean(bind, 64);
    }
    rt.exits.truncate(16);
    for exit in &mut rt.exits {
      clean(exit, 128);
    }
    rt.domains.truncate(256);
    for d in &mut rt.domains {
      clean(d, 256);
    }
  }
  sanitize_log_hits(&mut r.log_hits);
  if let Some(m) = &mut r.metrics {
    sanitize_metrics(m);
  }
}

pub(crate) fn sanitize_metrics(m: &mut Metrics) {
  m.cpu = nonnegative(m.cpu).min(100.0);
  m.cpu_cores = m.cpu_cores.filter(|n| (1..=65536).contains(n));
  m.agent_cpu = m.agent_cpu.map(|n| nonnegative(n).min(100.0));
  for project in m.projects.values_mut() {
    project.cpu = nonnegative(project.cpu).min(100.0);
    project.components.retain(|name, metrics| {
      metrics.cpu = nonnegative(metrics.cpu).min(100.0);
      !name.is_empty()
        && name.len() <= 128
        && name
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    });
    trim_map(&mut project.components, 128);
  }
  const MAX_HOST_SAMPLE_BYTES: u64 = 100 << 30;
  for traffic in m.hosts.values_mut() {
    traffic.secs = nonnegative(traffic.secs).clamp(1.0, 3600.0);
    traffic.p50_ms = nonnegative(traffic.p50_ms);
    traffic.p95_ms = nonnegative(traffic.p95_ms);
    traffic.errors = traffic.errors.min(traffic.reqs);
    traffic.c2xx = traffic.c2xx.map(|n| n.min(traffic.reqs));
    traffic.c4xx = traffic.c4xx.map(|n| n.min(traffic.reqs));
    let max_4xx = traffic.c4xx.unwrap_or(traffic.reqs);
    traffic.c429 = traffic.c429.map(|n| n.min(max_4xx));
    traffic.c401_403 = traffic.c401_403.map(|n| n.min(max_4xx));
    traffic.bytes_in =
      traffic.bytes_in.map(|n| n.min(MAX_HOST_SAMPLE_BYTES));
    traffic.bytes_out =
      traffic.bytes_out.map(|n| n.min(MAX_HOST_SAMPLE_BYTES));
  }
  if let (Some(used), Some(total)) = (&mut m.swap_used, m.swap_total)
  {
    *used = (*used).min(total);
  }
  m.swap_in_ps = m.swap_in_ps.map(nonnegative_f64);
  m.swap_out_ps = m.swap_out_ps.map(nonnegative_f64);
  m.pgmajfault_ps = m.pgmajfault_ps.map(nonnegative_f64);
  m.oom_events.truncate(64);
  for ev in &mut m.oom_events {
    clean(&mut ev.container, 128);
    for field in [&mut ev.project, &mut ev.service, &mut ev.task]
      .into_iter()
      .flatten()
    {
      clean(field, 128);
    }
  }
}

fn nonnegative(n: f32) -> f32 {
  if n.is_finite() { n.max(0.0) } else { 0.0 }
}

fn nonnegative_f64(n: f64) -> f64 {
  if n.is_finite() { n.max(0.0) } else { 0.0 }
}

fn configured(row: &ServerRow) -> impl Iterator<Item = IpAddr> + '_ {
  let settings = &row.settings;
  settings
    .private_addr
    .iter()
    .map(|a| &a.ip)
    .chain(settings.public_ip.iter())
    .chain(&settings.lan_addrs)
    .filter_map(|s| ip(s))
}

pub fn strip_conflicting_ips(
  server: &str,
  report: &mut AgentReport,
  servers: &BTreeMap<String, ServerRow>,
  agents: &[AgentRow],
) {
  let mut occupied = servers
    .iter()
    .filter(|(name, _)| *name != server)
    .flat_map(|(_, row)| configured(row))
    .collect::<BTreeSet<_>>();
  for other in agents
    .iter()
    .filter(|a| a.server != server && servers.contains_key(&a.server))
  {
    if let Some(r) = &other.report {
      occupied.extend(
        r.private_addr
          .as_ref()
          .and_then(|a| is_valid_private_ip(&a.ip))
          .as_deref()
          .and_then(ip),
      );
      occupied.extend(
        r.public_ip
          .as_deref()
          .and_then(is_valid_public_ip)
          .as_deref()
          .and_then(ip),
      );
    }
  }
  if report
    .private_addr
    .as_ref()
    .and_then(|a| ip(&a.ip))
    .is_some_and(|a| occupied.contains(&a))
  {
    report.private_addr = None;
  }
  if report
    .public_ip
    .as_deref()
    .and_then(ip)
    .is_some_and(|a| occupied.contains(&a))
  {
    report.public_ip = None;
  }
}

/// 对旧报告采用相同校验，两个同时声称持有同一地址时都不采用。
pub fn safe_reports(
  servers: &BTreeMap<String, ServerRow>,
  agents: &[AgentRow],
) -> BTreeMap<String, AgentReport> {
  agents
    .iter()
    .filter_map(|agent| {
      if !servers.contains_key(&agent.server) {
        return None;
      }
      let report = agent.report.as_ref()?;
      let mut report = AgentReport {
        private_addr: report.private_addr.clone(),
        public_ip: report.public_ip.clone(),
        lan_ips: report.lan_ips.clone(),
        docker_subnets: report.docker_subnets.clone(),
        ..Default::default()
      };
      sanitize_report(&mut report);
      strip_conflicting_ips(
        &agent.server,
        &mut report,
        servers,
        agents,
      );
      Some((agent.server.clone(), report))
    })
    .collect()
}

pub(crate) fn metric_owner_server<'a>(
  name: &str,
  deployed: &'a BTreeMap<String, String>,
  pending: &'a PendingState,
) -> Option<&'a str> {
  if let Some(migration) = pending.migrations.get(name) {
    return Some(if migration.phase == MigratePhase::UpDone {
      &migration.payload.to
    } else {
      &migration.payload.from
    });
  }
  deployed.get(name).map(String::as_str)
}

pub fn filter_owned_metrics(
  server: &str,
  m: &mut Metrics,
  world: &World,
  deployed: &BTreeMap<String, String>,
  pending: &PendingState,
) {
  let services = world
    .services
    .iter()
    .filter(|(name, row)| {
      !row.spec.stopped
        && metric_owner_server(name, deployed, pending)
          == Some(server)
    })
    .map(|(name, _)| name.as_str())
    .collect::<BTreeSet<_>>();
  let gateways = world
    .gateways
    .iter()
    .filter(|(_, g)| g.spec.server == server)
    .map(|(name, _)| gateway_project(name))
    .collect::<BTreeSet<_>>();
  m.projects.retain(|p, _| {
    services.contains(p.as_str()) || gateways.contains(p)
  });
  trim_map(&mut m.projects, 256);
  m.hosts
    .retain(|h, _| route_on_caddy_server(world, server, h));
  trim_map(&mut m.hosts, 256);
  if let Some(oom) = &mut m.oom {
    oom.retain(|p| services.contains(p.as_str()));
    oom.truncate(64);
  }
  m.oom_events.retain(|ev| {
    if let Some(project) = ev.project.as_deref() {
      services.contains(project)
        || gateways.contains(project)
        || is_owned_infra_project(project)
    } else if ev.task.as_deref().is_some_and(|t| !t.is_empty()) {
      true
    } else {
      ev.container == "wharf-agent"
        || ev.container == "wharf-core"
        || ev.container.starts_with("wharf-agent-")
        || ev.container.starts_with("wharf-core-")
    }
  });
  m.oom_events.truncate(64);
}

fn is_owned_infra_project(project: &str) -> bool {
  matches!(
    project,
    "wharf-link"
      | "wharf-tailscale"
      | "wharf-backup"
      | "wharf-backup-core"
  ) || project.starts_with("wharf-link-")
}

fn trim_map<V>(map: &mut BTreeMap<String, V>, max: usize) {
  if let Some(key) = map.keys().nth(max).cloned() {
    map.split_off(&key);
  }
}

pub(crate) fn route_on_caddy_server(
  world: &World,
  server: &str,
  hostname: &str,
) -> bool {
  world.routes.get(hostname).is_some_and(|route| {
    caddy_servers(world, &route.spec).any(|s| s == server)
  })
}

pub(crate) fn caddy_servers<'a>(
  world: &'a World,
  route: &'a RouteSpec,
) -> impl Iterator<Item = &'a str> {
  world
    .route_gateways(route)
    .into_iter()
    .filter_map(move |name| {
      let gateway = &world.gateways.get(name)?.spec;
      (gateway.kind == GatewayKind::Caddy)
        .then_some(gateway.server.as_str())
    })
}

pub(crate) fn single_service(route: &RouteSpec) -> Option<&str> {
  (!route.service.is_empty()
    && route.upstream.is_none()
    && route.redirect.is_none()
    && route.paths.iter().all(|path| {
      path.upstream.is_none()
        && path.service.as_deref() == Some(&route.service)
    }))
  .then_some(route.service.as_str())
}

pub(crate) fn route_single_service(
  world: &World,
  server: &str,
  hostname: &str,
) -> Option<String> {
  let route = &world.routes.get(hostname)?.spec;
  let service = single_service(route)?;
  caddy_servers(world, route)
    .any(|s| s == server)
    .then(|| service.to_owned())
}

pub async fn record_report(
  db: &crate::db::Db,
  server: &str,
  public_key: &str,
  report: AgentReport,
) -> Result<(AgentReport, Option<IpAddr>), wharf_api_types::ApiError>
{
  record_report_if(db, server, public_key, report, |_| true).await
}

pub(crate) async fn record_report_if(
  db: &crate::db::Db,
  server: &str,
  public_key: &str,
  report: AgentReport,
  current: impl FnOnce(&str) -> bool + Send + 'static,
) -> Result<(AgentReport, Option<IpAddr>), wharf_api_types::ApiError>
{
  let server = server.to_string();
  let public_key = public_key.to_string();
  db.call(move |c| {
    let mut report = report;
    let world = World::from_rows(crate::db::all_resources(c)?)?;
    let agents = crate::db::agents(c)?;
    let registered = agents.iter().find(|a| a.server == server);
    if registered.is_none_or(|a| a.public_key.as_ref() != Some(&public_key)) {
      return Err(wharf_api_types::ApiError::not_found("agent 已取消注册"));
    }
    let before =
      (report.private_addr.clone(), report.public_ip.clone());
    sanitize_report(&mut report);
    strip_conflicting_ips(
      &server,
      &mut report,
      &world.servers,
      &agents,
    );
    if (before.0.is_some() && report.private_addr.is_none())
      || (before.1.is_some() && report.public_ip.is_none())
    {
      tracing::warn!("已忽略服务器 {server} 上报的无效或冲突地址");
    }
    let deployed = crate::db::deployed_servers(c)?;
    let pending = crate::pending::load(c)?;
    if let Some(m) = &mut report.metrics {
      filter_owned_metrics(&server, m, &world, &deployed, &pending);
    }
    let mut stored = report.clone();
    let previous = registered.and_then(|a| a.report.as_ref());
    if stored.metrics.is_none() {
      stored.metrics = previous.filter(|r| r.build == stored.build)
        .and_then(|r| r.metrics.clone());
      if let Some(m) = &mut stored.metrics {
        filter_owned_metrics(&server, m, &world, &deployed, &pending);
      }
    }
    if let Some(m) = &mut stored.metrics {
      m.oom = None;
      m.oom_events.clear();
      m.hosts.clear();
      m.net_rx_bytes = None;
      m.net_tx_bytes = None;
    }
    if stored.agent_memory.is_none() && stored.time_ms.is_none() {
      stored.agent_memory = previous.and_then(|r| r.agent_memory.clone());
    }
    stored.log_hits.clear();
    let encoded = serde_json::to_string(&stored).map_err(crate::db::json_err)?;
    // 取消 worker 不会撤销已排队的数据库任务。连接注册也持有同一把数据库锁。
    if !current(&server) {
      return Err(crate::hub::offline(&server));
    }
    c.execute("UPDATE agents SET last_seen = ?1, report = ?2 WHERE server = ?3",
      rusqlite::params![crate::db::now_ms(), encoded, server]).map_err(crate::db::sql_err)?;
    Ok((report, previous.and_then(|r| ip(r.public_ip.as_deref()?))))
  })
  .await
}

#[cfg(test)]
mod tests;
