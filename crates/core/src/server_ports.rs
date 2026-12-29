//! 宿主机与全容器实时监听端口归属全景表（R17.2，纯只读）。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
  sync::Arc,
  time::Duration,
};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, AgentReport, Listen},
  host_ops::{
    PortScope, PortStatus, ServerPortRow, ServerPortsSummary,
    ServerPortsView,
  },
  spec::GatewayKind,
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::now_ms,
  link::{FRPC_ADMIN_PORTS, FRPS_PORT, is_link_project},
  snapshot::{self, Snapshot},
  state::AppState,
  world::{gateway_project, server_not_found},
};

const PORTS_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Deserialize, Default)]
pub struct PortsQuery {
  scope: Option<String>,
  proto: Option<String>,
  port: Option<u16>,
}

fn parse_scope_filter(
  raw: Option<&str>,
) -> Result<Option<PortScope>, ApiError> {
  match raw.map(str::trim) {
    None | Some("") | Some("all") => Ok(None),
    Some("public") => Ok(Some(PortScope::Public)),
    Some("private") => Ok(Some(PortScope::Private)),
    Some("loopback") => Ok(Some(PortScope::Loopback)),
    Some(other) => Err(
      ApiError::invalid(format!("不支持的 scope：{other}"))
        .with_hint("可选：all、public、private、loopback"),
    ),
  }
}

fn parse_proto_filter(
  raw: Option<&str>,
) -> Result<Option<String>, ApiError> {
  match raw.map(str::trim) {
    None | Some("") => Ok(None),
    Some("tcp") => Ok(Some("tcp".into())),
    Some("udp") => Ok(Some("udp".into())),
    Some(other) => Err(
      ApiError::invalid(format!("不支持的协议：{other}"))
        .with_hint("可选：tcp 或 udp"),
    ),
  }
}

fn addr_family(addr: &str) -> Option<String> {
  match addr {
    "*" => Some("dual".into()),
    a if a.contains(':') => Some("ipv6".into()),
    a if a.parse::<std::net::Ipv4Addr>().is_ok() => {
      Some("ipv4".into())
    }
    _ => None,
  }
}

fn classify_scope(
  addr: &str,
  report: &AgentReport,
  lan_addrs: &[String],
) -> (PortScope, bool) {
  if matches!(addr, "0.0.0.0" | "::" | "*") {
    return (PortScope::Public, true);
  }
  if let Ok(ip) = addr.parse::<IpAddr>() {
    if ip.is_loopback() {
      return (PortScope::Loopback, false);
    }
    if report.private_addr.as_ref().is_some_and(|a| a.ip == addr)
      || report.lan_ips.iter().any(|ip| ip == addr)
      || lan_addrs.iter().any(|ip| ip == addr)
      || !crate::source_trust::is_global_unicast(ip.to_canonical())
    {
      return (PortScope::Private, false);
    }
    return (PortScope::Public, false);
  }
  (PortScope::Private, false)
}

fn expected_public_host_process(l: &Listen) -> bool {
  matches!(l.process.as_str(), "sshd" | "tailscaled")
    || (l.proto == "udp"
      && ((l.port == 68 && l.process == "dhclient")
        || (l.port == 123
          && matches!(
            l.process.as_str(),
            "ntpd"
              | "chronyd"
              | "systemd-timesyncd"
              | "systemd-timesyn"
          ))))
}

struct ExpectedPort {
  owner_kind: &'static str,
  owner_name: String,
  expected_public: bool,
  expected_addr: String,
}

pub(crate) fn reconcile_ports(
  snap: &Snapshot,
  server: &str,
  listens: &[Listen],
  collected_at_ms: i64,
) -> ServerPortsView {
  let report = snap
    .agent(server)
    .and_then(|a| a.report.as_ref())
    .cloned()
    .unwrap_or_default();
  let settings = snap.world.servers.get(server).map(|r| &r.settings);
  let lan_addrs =
    settings.map_or(&[][..], |s| s.lan_addrs.as_slice());

  let mut expected: BTreeMap<(String, u16), ExpectedPort> =
    BTreeMap::new();
  let mut service_ports: BTreeMap<String, Vec<(String, u16)>> =
    BTreeMap::new();
  for (name, row) in &snap.world.services {
    if snapshot::service_runtime_server(snap, name) != Some(server) {
      continue;
    }
    let mut ports = Vec::new();
    for p in &row.spec.ports {
      if let Some(host_port) =
        p.host.or_else(|| row.host_ports.get(&p.name).copied())
      {
        let proto = if p.udp { "udp" } else { "tcp" }.to_string();
        ports.push((proto.clone(), host_port));
        if !row.spec.stopped && snap.applied.contains_key(name) {
          expected.entry((proto, host_port)).or_insert(
            ExpectedPort {
              owner_kind: "service",
              owner_name: name.clone(),
              expected_public: false,
              expected_addr: "127.0.0.1".into(),
            },
          );
        }
      }
    }
    service_ports.insert(name.clone(), ports);
  }

  let mut gateway_ports: Vec<(String, String, u16)> = Vec::new();
  for (name, g) in &snap.world.gateways {
    if g.spec.server != server {
      continue;
    }
    if g.spec.kind != GatewayKind::Caddy {
      gateway_ports.push((name.clone(), String::new(), 0));
      continue;
    }
    for (port, udp) in crate::world::gateway_ports(&g.spec) {
      let proto = if udp { "udp" } else { "tcp" };
      gateway_ports.push((name.clone(), proto.into(), port));
      expected
        .entry((proto.into(), port))
        .or_insert(ExpectedPort {
          owner_kind: "gateway",
          owner_name: name.clone(),
          expected_public: true,
          expected_addr: "0.0.0.0".into(),
        });
    }
    for f in &g.spec.layer4 {
      let proto = if f.udp { "udp" } else { "tcp" };
      gateway_ports.push((name.clone(), proto.into(), f.listen));
      expected.entry((proto.into(), f.listen)).or_insert(
        ExpectedPort {
          owner_kind: "gateway",
          owner_name: name.clone(),
          expected_public: true,
          expected_addr: "0.0.0.0".into(),
        },
      );
    }
  }

  let mut observed_keys: BTreeSet<(String, u16)> = BTreeSet::new();
  let firewall = crate::cloud_firewall::cached(snap, server);
  let mut rows: Vec<ServerPortRow> = Vec::new();
  for l in listens {
    observed_keys.insert((l.proto.clone(), l.port));
    let (scope, wildcard) =
      classify_scope(&l.addr, &report, lan_addrs);
    let project = l.project.as_deref().unwrap_or("");
    let gw_hit = gateway_ports.iter().find(|(name, proto, port)| {
      if proto.is_empty() {
        project == gateway_project(name)
      } else {
        *port == l.port
          && *proto == l.proto
          && (project == gateway_project(name)
            || l.process == "caddy")
      }
    });
    let is_link = is_link_project(project)
      || l
        .container
        .as_deref()
        .is_some_and(|c| c.starts_with("wharf-link"))
      || ((l.process == "frps" && l.port == FRPS_PORT)
        || (l.process == "frpc"
          && FRPC_ADMIN_PORTS.contains(&l.port)));
    let is_agent = l.process == "wharf-agent"
      || l.container.as_deref() == Some("wharf-agent");
    let is_wharf = is_agent
      || l.process == "wharf-core"
      || project.starts_with("wharf-")
      || l
        .container
        .as_deref()
        .is_some_and(|c| c.starts_with("wharf-"));

    let (owner_kind, owner_name) = if let Some((name, _, _)) = gw_hit
    {
      ("gateway", name.clone())
    } else if is_link {
      (
        "link",
        if !project.is_empty() {
          project.to_string()
        } else {
          l.container.clone().unwrap_or_else(|| l.process.clone())
        },
      )
    } else if is_wharf {
      (
        "wharf",
        l.container.clone().unwrap_or_else(|| l.process.clone()),
      )
    } else if let Some((name, _)) =
      service_ports.get_key_value(project).or_else(|| {
        if l.container.is_none() && l.process == "docker-proxy" {
          service_ports.iter().find(|(_, ports)| {
            ports.iter().any(|(proto, port)| {
              proto == &l.proto && *port == l.port
            })
          })
        } else {
          None
        }
      })
    {
      ("service", name.clone())
    } else if let Some(container) = &l.container {
      ("container", container.clone())
    } else if !l.process.is_empty() {
      ("host", l.process.clone())
    } else {
      ("unknown", "未知".into())
    };

    let exp = expected.get(&(l.proto.clone(), l.port));
    let (expected_owner, status) = if let Some(exp) = exp {
      let label = format!("{}/{}", exp.owner_kind, exp.owner_name);
      let same_owner =
        exp.owner_kind == owner_kind && exp.owner_name == owner_name;
      if !same_owner {
        (Some(label), PortStatus::Conflict)
      } else if scope == PortScope::Public && !exp.expected_public {
        (Some(label), PortStatus::UnexpectedPublic)
      } else {
        (Some(label), PortStatus::Ok)
      }
    } else if scope == PortScope::Public
      && matches!(owner_kind, "service" | "container" | "unknown")
    {
      (None, PortStatus::UnexpectedPublic)
    } else if matches!(
      owner_kind,
      "gateway" | "link" | "wharf" | "service"
    ) || (owner_kind == "host"
      && (scope != PortScope::Public
        || expected_public_host_process(l)))
    {
      (
        None,
        if owner_kind == "host" && !expected_public_host_process(l) {
          PortStatus::Unmanaged
        } else {
          PortStatus::Ok
        },
      )
    } else if scope == PortScope::Public {
      (None, PortStatus::UnexpectedPublic)
    } else {
      (None, PortStatus::Unmanaged)
    };

    let family = addr_family(&l.addr);
    let status = if status == PortStatus::UnexpectedPublic
      && firewall.as_ref().is_some_and(|f| {
        f.reach(&l.proto, l.port, family.as_deref())
          == crate::cloud_firewall::Reach::Closed
      }) {
      PortStatus::Unmanaged
    } else {
      status
    };
    rows.push(ServerPortRow {
      proto: l.proto.clone(),
      port: l.port,
      addr: l.addr.clone(),
      family,
      scope,
      wildcard,
      listening: true,
      owner_kind: owner_kind.into(),
      owner_name,
      expected_owner,
      status,
      process: (!l.process.is_empty()).then(|| l.process.clone()),
      unit: l.unit.clone(),
      container: l.container.clone(),
      project: l.project.clone(),
    });
  }

  for ((proto, port), exp) in &expected {
    if observed_keys.contains(&(proto.clone(), *port)) {
      continue;
    }
    let (scope, wildcard) = if exp.expected_public {
      (PortScope::Public, true)
    } else {
      (PortScope::Loopback, false)
    };
    rows.push(ServerPortRow {
      proto: proto.clone(),
      port: *port,
      addr: exp.expected_addr.clone(),
      family: addr_family(&exp.expected_addr),
      scope,
      wildcard,
      listening: false,
      owner_kind: exp.owner_kind.into(),
      owner_name: exp.owner_name.clone(),
      expected_owner: Some(format!(
        "{}/{}",
        exp.owner_kind, exp.owner_name
      )),
      status: PortStatus::NotListening,
      process: None,
      unit: None,
      container: None,
      project: None,
    });
  }

  rows.sort_by(|a, b| {
    a.port
      .cmp(&b.port)
      .then_with(|| a.proto.cmp(&b.proto))
      .then_with(|| a.addr.cmp(&b.addr))
      .then_with(|| a.owner_name.cmp(&b.owner_name))
  });
  let summary = summarize(&rows);
  ServerPortsView {
    server: server.to_string(),
    collected_at_ms,
    summary,
    ports: rows,
  }
}

fn summarize(rows: &[ServerPortRow]) -> ServerPortsSummary {
  let mut s = ServerPortsSummary {
    total: rows.len(),
    ..Default::default()
  };
  for row in rows {
    if row.listening {
      s.listening += 1;
    }
    match row.status {
      PortStatus::Ok => s.ok += 1,
      PortStatus::NotListening => s.not_listening += 1,
      PortStatus::Conflict => s.conflict += 1,
      PortStatus::UnexpectedPublic => s.unexpected_public += 1,
      PortStatus::Unmanaged => s.unmanaged += 1,
    }
  }
  s
}

fn filter_ports(
  mut view: ServerPortsView,
  scope: Option<PortScope>,
  proto: Option<&str>,
  port: Option<u16>,
) -> ServerPortsView {
  view.ports.retain(|row| {
    scope.is_none_or(|want| row.scope == want)
      && proto.is_none_or(|want| row.proto == want)
      && port.is_none_or(|want| row.port == want)
  });
  view.summary = summarize(&view.ports);
  view
}

/// `GET /api/servers/{name}/ports`：全机实时监听端口归属全景表（纯只读）。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<PortsQuery>,
) -> ApiResult<ServerPortsView> {
  auth.require(Perm::Read)?;
  let scope = parse_scope_filter(q.scope.as_deref())?;
  let proto = parse_proto_filter(q.proto.as_deref())?;
  if q.port == Some(0) {
    return Err(ApiError::invalid("端口号须为 1 到 65535").into());
  }
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(server_not_found(&name).into());
  }
  let conn = s.hub.host_ops_v1_conn_id(&name)?;
  let cancel = CancellationToken::new();
  let listens: Vec<Listen> = s
    .hub
    .call_bound(
      (&name, conn),
      AgentOp::HostPorts,
      PORTS_TIMEOUT,
      None,
      &cancel,
    )
    .await?;
  let view = reconcile_ports(&snap, &name, &listens, now_ms());
  Ok(Json(filter_ports(view, scope, proto.as_deref(), q.port)))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::world::{ServerRow, ServiceRow};
  use chrono::Utc;
  use wharf_api_types::{
    spec::{ServerSettings, ServiceSpec},
    view::Applied,
  };

  fn service_row(name: &str, host_port: u16) -> ServiceRow {
    let spec: ServiceSpec = serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": { "image": "nginx" },
      "ports": [{ "name": "http", "container": 80, "host": host_port }]
    }))
    .unwrap();
    ServiceRow {
      instance_id: format!("i-{name}"),
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      spec,
      host_ports: BTreeMap::from([("http".into(), host_port)]),
      import: None,
      pins: Default::default(),
      commit: None,
      version: 1,
    }
  }

  fn applied_now() -> Applied {
    Applied {
      hash: "h".into(),
      at: Utc::now(),
      digest: None,
      image: None,
      image_id: None,
      digests: Default::default(),
      image_ids: Default::default(),
      commit: None,
      git: None,
      spec: None,
      compose: None,
    }
  }

  #[test]
  fn server_ports_reconciles_loopback_private_conflict_unexpected_and_missing()
   {
    let mut snap = Snapshot::default();
    snap.world.servers.insert(
      "s1".into(),
      ServerRow {
        settings: ServerSettings::default(),
        version: 1,
      },
    );
    snap
      .world
      .services
      .insert("db".into(), service_row("db", 5432));
    snap
      .world
      .services
      .insert("app".into(), service_row("app", 8080));
    snap
      .world
      .services
      .insert("web".into(), service_row("web", 3000));
    snap.applied.insert("db".into(), applied_now());
    snap.applied.insert("app".into(), applied_now());
    snap.applied.insert("web".into(), applied_now());

    let listens = vec![
      Listen {
        proto: "tcp".into(),
        addr: "127.0.0.1".into(),
        port: 5432,
        process: "docker-proxy".into(),
        container: Some("db-1".into()),
        project: Some("db".into()),
        unit: None,
      },
      Listen {
        proto: "tcp".into(),
        addr: "100.64.0.1".into(),
        port: 8080,
        process: "rogue".into(),
        container: Some("foreign-1".into()),
        project: None,
        unit: None,
      },
      Listen {
        proto: "tcp".into(),
        addr: "0.0.0.0".into(),
        port: 9090,
        process: "node".into(),
        container: Some("rogue-c".into()),
        project: None,
        unit: None,
      },
    ];

    let view =
      reconcile_ports(&snap, "s1", &listens, 1_700_000_000_000);
    assert_eq!(view.ports.len(), 4);
    let by_port: BTreeMap<u16, &ServerPortRow> =
      view.ports.iter().map(|r| (r.port, r)).collect();
    assert_eq!(by_port[&5432].status, PortStatus::Ok);
    assert_eq!(by_port[&5432].scope, PortScope::Loopback);
    assert_eq!(by_port[&8080].status, PortStatus::Conflict);
    assert_eq!(
      by_port[&8080].expected_owner.as_deref(),
      Some("service/app")
    );
    assert_eq!(by_port[&9090].status, PortStatus::UnexpectedPublic);
    assert_eq!(by_port[&3000].status, PortStatus::NotListening);
    assert!(!by_port[&3000].listening);

    let loopback =
      filter_ports(view, Some(PortScope::Loopback), None, None);
    assert_eq!(loopback.ports.len(), 2);
    assert!(loopback.ports.iter().any(|r| r.port == 5432));
  }
}
