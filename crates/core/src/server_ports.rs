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
  agent::{AgentOp, Listen},
  host_ops::{
    PortScope, PortStatus, ServerPortRow, ServerPortsSummary,
    ServerPortsView,
  },
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::now_ms,
  exposure,
  link::{FRPC_ADMIN_PORTS, FRPS_PORT, is_link_project},
  snapshot::{self, Snapshot},
  state::AppState,
  world::server_not_found,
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
  ack: Option<&BTreeSet<String>>,
) -> ServerPortsView {
  let (report, gateways, services) = exposure::bindings(snap, server);
  let public = exposure::has_public_reach(snap, server);
  let mut expected = BTreeMap::new();
  for (name, ports) in &services {
    if snap.world.services[name].spec.stopped
      || !snap.applied.contains_key(name)
    {
      continue;
    }
    for key in ports {
      expected.entry(key.clone()).or_insert(ExpectedPort {
        owner_kind: "service",
        owner_name: name.clone(),
        expected_public: false,
        expected_addr: "127.0.0.1".into(),
      });
    }
  }
  for (name, proto, port) in &gateways {
    if !proto.is_empty() {
      expected.entry((proto.clone(), *port)).or_insert(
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
    let wildcard = matches!(l.addr.as_str(), "0.0.0.0" | "::" | "*");
    let scope = if exposure::public_bind(l, &report) {
      PortScope::Public
    } else if l
      .addr
      .parse::<IpAddr>()
      .is_ok_and(|ip| ip.to_canonical().is_loopback())
    {
      PortScope::Loopback
    } else {
      PortScope::Private
    };
    let mut p = exposure::classify(l, &report, &gateways, &services);
    exposure::check_port(&mut p, firewall.as_ref(), ack, public);
    let project = l.project.as_deref().unwrap_or("");
    let is_link = is_link_project(project)
      || l
        .container
        .as_deref()
        .is_some_and(|c| c.starts_with("wharf-link"))
      || ((l.process == "frps" && l.port == FRPS_PORT)
        || (l.process == "frpc"
          && FRPC_ADMIN_PORTS.contains(&l.port)));
    let (owner_kind, owner_name) = if is_link {
      (
        "link",
        if project.is_empty() {
          p.name.clone()
        } else {
          project.into()
        },
      )
    } else {
      (p.owner.as_str(), p.name.clone())
    };
    let exp = expected.get(&(l.proto.clone(), l.port));
    let expected_owner =
      exp.map(|e| format!("{}/{}", e.owner_kind, e.owner_name));
    let status =
      if scope == PortScope::Public && exposure::unexpected(&p) {
        PortStatus::UnexpectedPublic
      } else if exp.is_some_and(|e| {
        e.owner_kind != owner_kind || e.owner_name != owner_name
      }) {
        PortStatus::Conflict
      } else if exp.is_some()
        || p.expected
        || (scope == PortScope::Public && p.acked)
        || (scope != PortScope::Public
          && matches!(owner_kind, "link" | "service"))
      {
        PortStatus::Ok
      } else {
        PortStatus::Unmanaged
      };
    rows.push(ServerPortRow {
      proto: l.proto.clone(),
      port: l.port,
      addr: l.addr.clone(),
      family: p.family,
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
  let ack = exposure::setting(&s, "exposure.ack").await?;
  let view =
    reconcile_ports(&snap, &name, &listens, now_ms(), ack.get(&name));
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
        settings: ServerSettings {
          public_ip: Some("203.0.113.1".into()),
          ..Default::default()
        },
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
      reconcile_ports(&snap, "s1", &listens, 1_700_000_000_000, None);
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
