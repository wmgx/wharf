//! Prometheus 文本格式指标导出（P13 阶段 6，`GET /api/metrics/prometheus`）。
//!
//! 严格只读：零 agent RPC、零 SQLite 写入，全部来自内存态与只读快照。

use std::{
  collections::{BTreeMap, BTreeSet},
  fmt::Write,
  sync::Arc,
};

use axum::{
  extract::State,
  http::header,
  response::{IntoResponse, Response},
};
use wharf_api_types::view::{Actual, Perm};

use crate::{
  api::AppError, auth::Auth, db, http_stats, report_guard,
  state::AppState, world::World,
};

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Default)]
struct PrometheusInput {
  safe_mode: bool,
  uptime_seconds: f64,
  servers_total: usize,
  servers_online: usize,
  services_total: usize,
  routes_total: usize,
  alerts_firing: usize,
  servers: Vec<ServerSample>,
  services: Vec<ServiceSample>,
  routes: Vec<RouteSample>,
}

struct ServerSample {
  name: String,
  online: bool,
  rtt_ms: Option<u32>,
  cpu_pct: Option<f64>,
  mem_used: Option<u64>,
  mem_total: Option<u64>,
  swap_used: Option<u64>,
  swap_total: Option<u64>,
  disk_used: Option<u64>,
  disk_total: Option<u64>,
  net_rx_bps: Option<u64>,
  net_tx_bps: Option<u64>,
  agent_cpu_pct: Option<f64>,
  agent_mem_bytes: Option<u64>,
}

struct ServiceSample {
  name: String,
  server: String,
  desired_up: bool,
  up: bool,
  healthy: bool,
  containers: u64,
  restarts: u64,
  cpu_pct: Option<f64>,
  mem_bytes: Option<u64>,
  net_rx_bps: Option<u64>,
  net_tx_bps: Option<u64>,
}

struct RouteSample {
  host: String,
  totals: Option<http_stats::RouteTotal>,
  qps_5m: Option<f64>,
  p95_ms_5m: Option<f64>,
}

/// `GET /api/metrics/prometheus`：导出集群、服务器、服务与路由的 Prometheus 指标。
pub async fn export(
  State(state): State<Arc<AppState>>,
  auth: Auth,
) -> Result<Response, AppError> {
  auth.require(Perm::Read)?;
  let (world, agents, deployed, pending) = state
    .db
    .call(|c| {
      Ok((
        World::from_rows(db::all_resources(c)?)?,
        db::agents(c)?,
        db::deployed_servers(c)?,
        crate::pending::load(c)?,
      ))
    })
    .await?;

  let live = crate::views::peek_live();
  let agent_map: BTreeMap<&str, &db::AgentRow> =
    agents.iter().map(|a| (a.server.as_str(), a)).collect();

  let mut servers = Vec::with_capacity(world.servers.len());
  let mut servers_online = 0usize;
  for name in world.servers.keys() {
    let online = state.hub.is_online(name);
    if online {
      servers_online += 1;
    }
    let m = agent_map
      .get(name.as_str())
      .and_then(|a| a.report.as_ref())
      .and_then(|r| r.metrics.as_deref());
    servers.push(ServerSample {
      name: name.clone(),
      online,
      rtt_ms: state.hub.rtt_ms(name),
      cpu_pct: m.map(|x| f64::from(x.cpu)),
      mem_used: m.map(|x| x.mem_used),
      mem_total: m.map(|x| x.mem_total),
      swap_used: m.and_then(|x| x.swap_used),
      swap_total: m.and_then(|x| x.swap_total),
      disk_used: m.map(|x| x.disk_used),
      disk_total: m.map(|x| x.disk_total),
      net_rx_bps: m.map(|x| x.net_rx),
      net_tx_bps: m.map(|x| x.net_tx),
      agent_cpu_pct: m.and_then(|x| x.agent_cpu).map(f64::from),
      agent_mem_bytes: m.and_then(|x| x.agent_mem),
    });
  }

  let mut services = Vec::with_capacity(world.services.len());
  for (name, row) in &world.services {
    let server =
      report_guard::metric_owner_server(name, &deployed, &pending)
        .unwrap_or(row.spec.server.as_str());
    let live_proj = live
      .get(server)
      .and_then(|r| r.as_ref().ok())
      .and_then(|states| states.get(name));
    let owned: Vec<_> = live_proj
      .map(|p| p.containers.iter().filter(|c| !c.foreign).collect())
      .unwrap_or_default();
    let up = live_proj.is_some_and(|p| {
      crate::status::actual_of(&p.containers) == Actual::Running
    });
    let healthy = up
      && !owned
        .iter()
        .any(|c| c.health.as_deref() == Some("unhealthy"));
    let restarts: u64 = owned
      .iter()
      .map(|c| u64::from(c.restart_count.unwrap_or(0)))
      .sum();
    let pm = agent_map
      .get(server)
      .and_then(|a| a.report.as_ref())
      .and_then(|r| r.metrics.as_deref())
      .and_then(|m| m.projects.get(name));
    let containers = if live_proj.is_some() {
      owned.len() as u64
    } else {
      u64::from(pm.and_then(|p| p.containers).unwrap_or(0))
    };
    services.push(ServiceSample {
      name: name.clone(),
      server: server.to_string(),
      desired_up: !row.spec.stopped,
      up,
      healthy,
      containers,
      restarts,
      cpu_pct: pm.map(|p| f64::from(p.cpu)),
      mem_bytes: pm.map(|p| p.mem),
      net_rx_bps: pm.map(|p| p.net_rx),
      net_tx_bps: pm.map(|p| p.net_tx),
    });
  }

  let totals_map = http_stats::route_totals_snapshot();
  let window_map =
    http_stats::route_window_snapshot(db::now_ms(), 5 * 60_000, None);
  let hosts: BTreeSet<String> = world
    .routes
    .keys()
    .chain(totals_map.keys())
    .chain(window_map.keys())
    .cloned()
    .collect();
  let routes = hosts
    .into_iter()
    .map(|host| {
      let win = window_map.get(&host);
      RouteSample {
        totals: totals_map.get(&host).cloned(),
        qps_5m: win.map(|w| w.qps),
        p95_ms_5m: win.and_then(|w| w.p95_ms),
        host,
      }
    })
    .collect();

  let input = PrometheusInput {
    safe_mode: state.is_safe_mode(),
    uptime_seconds: crate::core_status::uptime_seconds(),
    servers_total: world.servers.len(),
    servers_online,
    services_total: world.services.len(),
    routes_total: world.routes.len(),
    alerts_firing: crate::rules::firing_count(),
    servers,
    services,
    routes,
  };
  let body = render(&input);
  Ok(([(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response())
}

fn escape_label(s: &str) -> String {
  let mut out = String::with_capacity(s.len());
  for ch in s.chars() {
    match ch {
      '\\' => out.push_str("\\\\"),
      '"' => out.push_str("\\\""),
      '\n' => out.push_str("\\n"),
      '\r' => out.push(' '),
      c => out.push(c),
    }
  }
  out
}

fn write_header(
  out: &mut String,
  name: &str,
  kind: &str,
  help: &str,
) {
  let _ = writeln!(out, "# HELP {name} {help}");
  let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn write_labels(out: &mut String, labels: &[(&str, &str)]) {
  if labels.is_empty() {
    return;
  }
  out.push('{');
  for (i, (k, v)) in labels.iter().enumerate() {
    if i > 0 {
      out.push(',');
    }
    let _ = write!(out, "{k}=\"{}\"", escape_label(v));
  }
  out.push('}');
}

fn write_u64(
  out: &mut String,
  name: &str,
  labels: &[(&str, &str)],
  val: u64,
) {
  let _ = write!(out, "{name}");
  write_labels(out, labels);
  let _ = writeln!(out, " {val}");
}

fn write_f64(
  out: &mut String,
  name: &str,
  labels: &[(&str, &str)],
  val: f64,
) {
  if !val.is_finite() {
    return;
  }
  let _ = write!(out, "{name}");
  write_labels(out, labels);
  let _ = writeln!(out, " {val}");
}

type Labels<'a> = Vec<(&'a str, &'a str)>;
type MetricSpec<T, V> = (&'static str, &'static str, fn(&T) -> V);

fn write_opt_u64<T>(
  out: &mut String,
  name: &str,
  kind: &str,
  help: &str,
  items: &[T],
  mut f: impl for<'a> FnMut(&'a T) -> Option<(Labels<'a>, u64)>,
) {
  let mut wrote = false;
  for item in items {
    if let Some((labels, val)) = f(item) {
      if !wrote {
        write_header(out, name, kind, help);
        wrote = true;
      }
      write_u64(out, name, &labels, val);
    }
  }
}

fn write_opt_f64<T>(
  out: &mut String,
  name: &str,
  kind: &str,
  help: &str,
  items: &[T],
  mut f: impl for<'a> FnMut(&'a T) -> Option<(Labels<'a>, f64)>,
) {
  let mut wrote = false;
  for item in items {
    if let Some((labels, val)) = f(item)
      && val.is_finite()
    {
      if !wrote {
        write_header(out, name, kind, help);
        wrote = true;
      }
      write_f64(out, name, &labels, val);
    }
  }
}

fn render(input: &PrometheusInput) -> String {
  let mut out = String::with_capacity(4096);
  for (name, help, val) in [
    ("wharf_core_up", "Control plane liveness.", 1_u64),
    (
      "wharf_core_safe_mode",
      "Control plane safe-mode flag (1=paused).",
      u64::from(input.safe_mode),
    ),
    (
      "wharf_core_servers_total",
      "Configured servers.",
      input.servers_total as u64,
    ),
    (
      "wharf_core_servers_online",
      "Connected online servers.",
      input.servers_online as u64,
    ),
    (
      "wharf_core_services_total",
      "Configured services.",
      input.services_total as u64,
    ),
    (
      "wharf_core_routes_total",
      "Configured routes.",
      input.routes_total as u64,
    ),
    (
      "wharf_core_alerts_firing",
      "Currently firing alerts.",
      input.alerts_firing as u64,
    ),
  ] {
    write_header(&mut out, name, "gauge", help);
    write_u64(&mut out, name, &[], val);
  }
  write_header(
    &mut out,
    "wharf_core_uptime_seconds",
    "gauge",
    "Control plane process uptime in seconds.",
  );
  write_f64(
    &mut out,
    "wharf_core_uptime_seconds",
    &[],
    input.uptime_seconds.max(0.0),
  );

  render_servers(&mut out, &input.servers);
  render_services(&mut out, &input.services);
  render_routes(&mut out, &input.routes);
  out
}

fn render_servers(out: &mut String, servers: &[ServerSample]) {
  let u64_specs: &[MetricSpec<ServerSample, Option<u64>>] = &[
    (
      "wharf_server_online",
      "Server online state (1=online).",
      |s| Some(u64::from(s.online)),
    ),
    ("wharf_server_rtt_ms", "Server websocket RTT in ms.", |s| {
      s.rtt_ms.map(u64::from)
    }),
    (
      "wharf_server_memory_used_bytes",
      "Host used memory in bytes.",
      |s| s.mem_used,
    ),
    (
      "wharf_server_memory_total_bytes",
      "Host total memory in bytes.",
      |s| s.mem_total,
    ),
    (
      "wharf_server_swap_used_bytes",
      "Host used swap in bytes.",
      |s| s.swap_used,
    ),
    (
      "wharf_server_swap_total_bytes",
      "Host total swap in bytes.",
      |s| s.swap_total,
    ),
    (
      "wharf_server_disk_used_bytes",
      "Host used disk in bytes.",
      |s| s.disk_used,
    ),
    (
      "wharf_server_disk_total_bytes",
      "Host total disk in bytes.",
      |s| s.disk_total,
    ),
    (
      "wharf_server_net_rx_bytes_per_second",
      "Host net RX bytes/sec.",
      |s| s.net_rx_bps,
    ),
    (
      "wharf_server_net_tx_bytes_per_second",
      "Host net TX bytes/sec.",
      |s| s.net_tx_bps,
    ),
    (
      "wharf_server_agent_memory_bytes",
      "Agent resident memory in bytes.",
      |s| s.agent_mem_bytes,
    ),
  ];
  for &(name, help, get) in u64_specs {
    write_opt_u64(out, name, "gauge", help, servers, |s| {
      get(s).map(|v| (vec![("server", s.name.as_str())], v))
    });
  }
  let f64_specs: &[MetricSpec<ServerSample, Option<f64>>] = &[
    ("wharf_server_cpu_percent", "Host CPU usage percent.", |s| {
      s.cpu_pct
    }),
    (
      "wharf_server_agent_cpu_percent",
      "Agent CPU usage percent.",
      |s| s.agent_cpu_pct,
    ),
  ];
  for &(name, help, get) in f64_specs {
    write_opt_f64(out, name, "gauge", help, servers, |s| {
      get(s).map(|v| (vec![("server", s.name.as_str())], v))
    });
  }
}

fn service_labels(s: &ServiceSample) -> Labels<'_> {
  vec![("service", s.name.as_str()), ("server", s.server.as_str())]
}

fn render_services(out: &mut String, services: &[ServiceSample]) {
  let u64_specs: &[MetricSpec<ServiceSample, Option<u64>>] = &[
    (
      "wharf_service_desired_up",
      "Desired running state (1=up).",
      |s| Some(u64::from(s.desired_up)),
    ),
    (
      "wharf_service_up",
      "Observed running state from live cache.",
      |s| Some(u64::from(s.up)),
    ),
    (
      "wharf_service_healthy",
      "Observed health (1=healthy).",
      |s| Some(u64::from(s.healthy)),
    ),
    (
      "wharf_service_containers",
      "Managed containers count.",
      |s| Some(s.containers),
    ),
    (
      "wharf_service_restarts",
      "Sum of container restart counts.",
      |s| Some(s.restarts),
    ),
    (
      "wharf_service_memory_bytes",
      "Service memory usage in bytes.",
      |s| s.mem_bytes,
    ),
    (
      "wharf_service_net_rx_bytes_per_second",
      "Service net RX bytes/sec.",
      |s| s.net_rx_bps,
    ),
    (
      "wharf_service_net_tx_bytes_per_second",
      "Service net TX bytes/sec.",
      |s| s.net_tx_bps,
    ),
  ];
  for &(name, help, get) in u64_specs {
    write_opt_u64(out, name, "gauge", help, services, |s| {
      get(s).map(|v| (service_labels(s), v))
    });
  }
  write_opt_f64(
    out,
    "wharf_service_cpu_percent",
    "gauge",
    "Service CPU usage percent.",
    services,
    |s| s.cpu_pct.map(|v| (service_labels(s), v)),
  );
}

fn render_routes(out: &mut String, routes: &[RouteSample]) {
  let mut wrote = false;
  for r in routes {
    if let Some(t) = &r.totals {
      if !wrote {
        write_header(
          out,
          "wharf_route_requests_total",
          "counter",
          "Monotonic gateway HTTP requests by host and status class.",
        );
        wrote = true;
      }
      for (class, val) in [
        ("2xx", t.c2xx),
        ("4xx", t.c4xx),
        ("5xx", t.c5xx),
        ("other", t.other),
      ] {
        write_u64(
          out,
          "wharf_route_requests_total",
          &[("host", r.host.as_str()), ("class", class)],
          val,
        );
      }
    }
  }
  let counter_specs: &[MetricSpec<http_stats::RouteTotal, u64>] = &[
    (
      "wharf_route_bytes_in_total",
      "Monotonic inbound HTTP bytes.",
      |t| t.bytes_in,
    ),
    (
      "wharf_route_bytes_out_total",
      "Monotonic outbound HTTP bytes.",
      |t| t.bytes_out,
    ),
  ];
  for &(name, help, get) in counter_specs {
    write_opt_u64(out, name, "counter", help, routes, |r| {
      r.totals
        .as_ref()
        .map(|t| (vec![("host", r.host.as_str())], get(t)))
    });
  }
  let f64_specs: &[MetricSpec<RouteSample, Option<f64>>] = &[
    ("wharf_route_qps_5m", "Route 5m QPS.", |r| r.qps_5m),
    (
      "wharf_route_p95_ms_5m",
      "Route 5m p95 latency in ms.",
      |r| r.p95_ms_5m,
    ),
  ];
  for &(name, help, get) in f64_specs {
    write_opt_f64(out, name, "gauge", help, routes, |r| {
      get(r).map(|v| (vec![("host", r.host.as_str())], v))
    });
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn renders_valid_prometheus_text_with_escaped_labels() {
    let input = PrometheusInput {
      safe_mode: false,
      uptime_seconds: 123.5,
      servers_total: 1,
      servers_online: 1,
      services_total: 1,
      routes_total: 1,
      alerts_firing: 2,
      servers: vec![ServerSample {
        name: "hk\"1\\a\nb".into(),
        online: true,
        rtt_ms: Some(18),
        cpu_pct: Some(27.5),
        mem_used: Some(512),
        mem_total: Some(1024),
        swap_used: None,
        swap_total: None,
        disk_used: Some(4096),
        disk_total: Some(8192),
        net_rx_bps: Some(100),
        net_tx_bps: Some(200),
        agent_cpu_pct: Some(f64::NAN),
        agent_mem_bytes: Some(32_000_000),
      }],
      services: vec![ServiceSample {
        name: "web".into(),
        server: "hk\"1\\a\nb".into(),
        desired_up: true,
        up: true,
        healthy: true,
        containers: 2,
        restarts: 3,
        cpu_pct: Some(12.25),
        mem_bytes: Some(64_000_000),
        net_rx_bps: Some(50),
        net_tx_bps: Some(75),
      }],
      routes: vec![RouteSample {
        host: "app.example.test".into(),
        totals: Some(http_stats::RouteTotal {
          c2xx: 120,
          c4xx: 5,
          c5xx: 1,
          other: 2,
          bytes_in: 1000,
          bytes_out: 20000,
        }),
        qps_5m: Some(1.5),
        p95_ms_5m: Some(42.0),
      }],
    };
    let text = render(&input);
    assert!(
      text.contains("# TYPE wharf_core_up gauge\nwharf_core_up 1\n")
    );
    assert!(text.contains("wharf_core_alerts_firing 2\n"));
    assert!(text.contains(
      "wharf_server_online{server=\"hk\\\"1\\\\a\\nb\"} 1\n"
    ));
    assert!(text.contains("wharf_service_restarts{service=\"web\",server=\"hk\\\"1\\\\a\\nb\"} 3\n"));
    assert!(text.contains("wharf_route_requests_total{host=\"app.example.test\",class=\"5xx\"} 1\n"));
    assert!(text.contains(
      "wharf_route_qps_5m{host=\"app.example.test\"} 1.5\n"
    ));
    assert!(!text.contains("NaN"));
    assert!(!text.contains("wharf_server_agent_cpu_percent"));
  }
}
