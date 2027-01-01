//! 暴露面只读缓存；确认和通知去重持久保存。
use crate::{
  api::ApiResult,
  auth::Auth,
  cloud_firewall, db,
  snapshot::{self, Snapshot},
  state::AppState,
};
use axum::{
  Extension, Json,
  extract::{Path, State},
};
use serde::Deserialize;
use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex},
  time::Duration,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, AgentReport, ExposureReport, Listen},
  view::{
    ExposureView, Issue, IssueLevel, IssueSubject, Perm, PortRow,
    RiskRow,
  },
};

static LAST: Mutex<BTreeMap<String, (i64, ExposureReport)>> =
  Mutex::new(BTreeMap::new());
// 串行化刷新、通知与确认，避免并发读改写丢失设置。
static WRITE: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());
static ABSENT: Mutex<BTreeMap<(String, String), u8>> =
  Mutex::new(BTreeMap::new());
pub(crate) type Ports = BTreeMap<String, BTreeSet<String>>;

fn outdated(snap: &Snapshot, server: &str) -> bool {
  crate::agent_upgrade::outdated(
    snap
      .agent(server)
      .and_then(|a| a.report.as_ref())
      .map(|r| r.build.as_str()),
  )
}

fn is_wharf_system_project(project: &str) -> bool {
  matches!(
    project,
    "wharf-link"
      | "wharf-tailscale"
      | "wharf-backup"
      | "wharf-backup-core"
  ) || project.starts_with("wharf-gw-")
    || project.starts_with("wharf-link-")
    || project.starts_with("wharf-try-")
    || project.starts_with("wharf-task-")
}

fn is_wharf_system_container(name: &str) -> bool {
  matches!(name, "wharf-agent" | "wharf-core")
    || name.starts_with("wharf-agent-")
    || name.starts_with("wharf-core-")
    || name.starts_with("wharf-task-")
}

fn public_ip<'a>(
  snap: &'a Snapshot,
  server: &str,
) -> Option<&'a str> {
  snap
    .world
    .servers
    .get(server)
    .and_then(|s| s.settings.public_ip.as_deref())
    .or_else(|| {
      snap
        .agent(server)
        .and_then(|a| a.report.as_ref())
        .filter(|r| !r.behind_nat)
        .and_then(|r| r.public_ip.as_deref())
    })
}

fn agent_ipv6(report: &AgentReport) -> Option<&str> {
  report.egress_info.as_ref()?.ipv6.as_deref().filter(|raw| {
    raw.parse::<std::net::Ipv6Addr>().is_ok_and(|addr| {
      crate::source_trust::is_global_unicast(addr.into())
    })
  })
}

pub(crate) fn has_public_reach(
  snap: &Snapshot,
  server: &str,
) -> bool {
  public_ip(snap, server).is_some()
    || snap
      .agent(server)
      .and_then(|a| a.report.as_ref())
      .and_then(agent_ipv6)
      .is_some()
    || cloud_firewall::configured(snap, server)
}

/// 从最近一次暴露面缓存里挑出可用于公网 TCP 测速的端口（排除 SSH、Wharf 内部端口和局域网广播端口）。
pub(crate) fn public_tcp_ports(
  snap: &Snapshot,
  server: &str,
) -> Vec<u16> {
  let listens = LAST
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(server)
    .map(|(_, report)| report.listens.clone())
    .unwrap_or_default();
  if listens.is_empty() {
    return vec![];
  }
  let report = snap.agent(server).and_then(|a| a.report.as_ref());
  let pub_ip = public_ip(snap, server);
  let priv_ip = snap
    .world
    .servers
    .get(server)
    .and_then(|s| s.settings.private_addr.as_ref())
    .or_else(|| report.and_then(|r| r.private_addr.as_ref()))
    .map(|a| a.ip.as_str());
  select_public_tcp_ports(&listens, pub_ip, priv_ip)
}

fn select_public_tcp_ports(
  listens: &[Listen],
  pub_ip: Option<&str>,
  priv_ip: Option<&str>,
) -> Vec<u16> {
  const SKIP_PORTS: &[u16] = &[
    22, 137, 138, 139, 445, 5353, 5355, 7700, 7701, 7710, 7711, 8118,
    8119,
  ];
  let mut ports: Vec<u16> = listens
    .iter()
    .filter(|l| l.proto == "tcp" && l.port > 0)
    .filter(|l| !SKIP_PORTS.contains(&l.port) && l.process != "sshd")
    .filter(|l| {
      let project = l.project.as_deref().unwrap_or("");
      let wharf = l.process == "wharf-agent"
        || l.process == "wharf-core"
        || is_wharf_system_project(project)
        || l
          .container
          .as_deref()
          .is_some_and(is_wharf_system_container);
      !wharf
    })
    .filter(|l| {
      let wildcard =
        matches!(l.addr.as_str(), "0.0.0.0" | "::" | "*");
      if wildcard {
        return true;
      }
      if priv_ip == Some(l.addr.as_str()) {
        return false;
      }
      if pub_ip == Some(l.addr.as_str()) {
        return true;
      }
      l.addr.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        crate::source_trust::is_global_unicast(ip.to_canonical())
      })
    })
    .map(|l| l.port)
    .collect();
  let rank = |p: u16| match p {
    443 => (0, p),
    80 => (1, p),
    8443 => (2, p),
    8080 => (3, p),
    _ => (4, p),
  };
  ports.sort_by_key(|&p| rank(p));
  ports.dedup();
  ports.truncate(3);
  ports
}

const SENSITIVE_PORTS: &[u16] =
  &[2375, 2376, 3306, 33060, 5432, 6379, 9200, 11211, 27017];

type Services = BTreeMap<String, Vec<(String, u16)>>;
type Gateways = Vec<(String, String, u16)>;

pub(crate) fn public_bind(l: &Listen, report: &AgentReport) -> bool {
  let wildcard = matches!(l.addr.as_str(), "0.0.0.0" | "::" | "*");
  let is_public_bind =
    [report.public_ip.as_deref(), agent_ipv6(report)]
      .into_iter()
      .any(|addr| addr == Some(l.addr.as_str()));
  wildcard
    || is_public_bind
    || (report.private_addr.as_ref().is_none_or(|a| a.ip != l.addr)
      && l.addr.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        crate::source_trust::is_global_unicast(ip.to_canonical())
      }))
}

pub(crate) fn classify(
  l: &Listen,
  report: &AgentReport,
  gateways: &[(String, String, u16)],
  services: &Services,
) -> PortRow {
  let has_public =
    report.public_ip.is_some() || agent_ipv6(report).is_some();
  let project = l.project.as_deref().unwrap_or("");
  let gateway = gateways.iter().find(|(name, proto, port)| {
    if proto.is_empty() {
      return project == format!("wharf-gw-{name}") && !has_public;
    }
    *port == l.port
      && *proto == l.proto
      && (project == format!("wharf-gw-{name}")
        || (project.is_empty() && l.process == "caddy"))
  });
  let wharf =
    matches!(l.process.as_str(), "wharf-agent" | "wharf-core")
      || is_wharf_system_project(project)
      || l
        .container
        .as_deref()
        .is_some_and(is_wharf_system_container);
  let (owner, name, expected) = if let Some((name, _, _)) = gateway {
    ("gateway", name.clone(), true)
  } else if wharf {
    (
      "wharf",
      l.container.clone().unwrap_or_else(|| l.process.clone()),
      true,
    )
  } else if let Some(ports) = services.get(project) {
    let declared = ports
      .iter()
      .any(|(proto, port)| proto == &l.proto && *port == l.port);
    (
      "service",
      project.into(),
      declared && !SENSITIVE_PORTS.contains(&l.port),
    )
  } else if let Some(c) = &l.container {
    ("container", c.clone(), false)
  } else if !l.process.is_empty() {
    (
      "host",
      l.process.clone(),
      matches!(l.process.as_str(), "sshd" | "tailscaled")
        || matches!(
          (l.process.as_str(), l.port),
          ("systemd-resolve" | "systemd-resolved", 5355)
            | ("avahi-daemon", 5353)
        )
        || (l.proto == "udp"
          && ((l.port == 68 && l.process == "dhclient")
            || (l.port == 123
              && matches!(
                l.process.as_str(),
                "ntpd"
                  | "chronyd"
                  | "systemd-timesyncd"
                  | "systemd-timesyn"
              )))),
    )
  } else {
    ("unknown", "未知".into(), false)
  };
  PortRow {
    process: l.process.clone(),
    proto: l.proto.clone(),
    port: l.port,
    addr: l.addr.clone(),
    owner: owner.into(),
    name,
    expected,
    acked: false,
    reach: None,
    family: match l.addr.as_str() {
      "*" => Some("dual".into()),
      addr if addr.contains(':') => Some("ipv6".into()),
      addr if addr.parse::<std::net::Ipv4Addr>().is_ok() => {
        Some("ipv4".into())
      }
      _ => None,
    },
  }
}

fn port_key(p: &PortRow) -> String {
  format!("{}/{}", p.proto, p.port)
}

pub(crate) fn bindings(
  snap: &Snapshot,
  server: &str,
) -> (AgentReport, Gateways, Services) {
  let mut agent = snap
    .agent(server)
    .and_then(|a| a.report.clone())
    .unwrap_or_default();
  agent.public_ip = public_ip(snap, server).map(str::to_string);
  if let Some(row) = snap.world.servers.get(server)
    && let Some(addr) = &row.settings.private_addr
  {
    agent.private_addr = Some(addr.clone());
  }
  let mut services = Services::new();
  for (name, row) in &snap.world.services {
    if snapshot::service_runtime_server(snap, name) != Some(server) {
      continue;
    }
    let (_, spec, hosts) =
      snapshot::service_runtime_ports(snap, name, row);
    let ports = spec.ports.iter().filter_map(|p| {
      let port = *hosts.get(&p.name)?;
      Some((if p.udp { "udp" } else { "tcp" }.into(), port))
    });
    services.insert(name.clone(), ports.collect());
  }
  let mut gateways = vec![];
  for (name, g) in &snap.world.gateways {
    if g.spec.server != server {
      continue;
    }
    if g.spec.kind != wharf_api_types::spec::GatewayKind::Caddy {
      gateways.push((name.clone(), String::new(), 0));
      continue;
    }
    for (port, udp) in crate::world::gateway_ports(&g.spec)
      .into_iter()
      .chain(g.spec.layer4.iter().map(|f| (f.listen, f.udp)))
    {
      gateways.push((
        name.clone(),
        if udp { "udp" } else { "tcp" }.into(),
        port,
      ));
    }
  }
  (agent, gateways, services)
}

fn rows(
  snap: &Snapshot,
  server: &str,
  report: &ExposureReport,
) -> (Vec<PortRow>, Vec<RiskRow>) {
  let (agent, gateways, services) = bindings(snap, server);
  let mut ports: Vec<PortRow> = vec![];
  for l in &report.listens {
    if public_bind(l, &agent) {
      let p = classify(l, &agent, &gateways, &services);
      if let Some(prev) = ports.iter_mut().find(|r| {
        r.proto == p.proto
          && r.port == p.port
          && r.owner == p.owner
          && r.name == p.name
          && r.process == p.process
          && r.expected == p.expected
          && matches!(r.addr.as_str(), "0.0.0.0" | "::" | "*")
          && matches!(p.addr.as_str(), "0.0.0.0" | "::" | "*")
      }) {
        if prev.family != p.family {
          prev.family = Some("dual".into());
        }
      } else {
        ports.push(p);
      }
    }
  }
  ports.sort_by_key(|p| (p.port, p.proto.clone(), p.addr.clone()));
  let risks = report
    .containers
    .iter()
    .map(|c| {
      let own =
        c.project.as_deref().is_some_and(is_wharf_system_project)
          || is_wharf_system_container(&c.name);
      RiskRow {
        container: c.name.clone(),
        project: c.project.clone(),
        service: c
          .project
          .as_ref()
          .filter(|p| services.contains_key(*p) && !own)
          .cloned(),
        risks: c.risks.clone(),
        own,
      }
    })
    .collect();
  (ports, risks)
}

pub(crate) async fn setting(
  state: &AppState,
  key: &'static str,
) -> Result<Ports, ApiError> {
  state.db.call(move |c| read(c, key)).await
}

fn read(
  c: &rusqlite::Connection,
  key: &str,
) -> Result<Ports, ApiError> {
  db::setting(c, key)?
    .map(|s| {
      serde_json::from_str(&s)
        .map_err(|_| ApiError::internal("暴露面设置解析失败"))
    })
    .transpose()
    .map(Option::unwrap_or_default)
}

pub(crate) fn check_port(
  p: &mut PortRow,
  cloud: Option<&cloud_firewall::Cached>,
  ack: Option<&BTreeSet<String>>,
  public: bool,
) {
  p.reach = if public {
    cloud.map(|f| {
      f.reach(&p.proto, p.port, p.family.as_deref())
        .label()
        .into()
    })
  } else {
    Some("closed".into())
  };
  p.acked = ack.is_some_and(|a| a.contains(&port_key(p)));
}

pub(crate) fn unexpected(p: &PortRow) -> bool {
  !p.expected && !p.acked && p.reach.as_deref() != Some("closed")
}

fn new_ports<'a>(
  ports: &'a [PortRow],
  seen: Option<&BTreeSet<String>>,
  has_public_ip: bool,
) -> Vec<&'a PortRow> {
  if !has_public_ip {
    return vec![];
  }
  let Some(seen) = seen else { return vec![] };
  ports
    .iter()
    .filter(|p| {
      unexpected(p)
        && p.reach.as_deref() != Some("unknown")
        && !seen.contains(&port_key(p))
    })
    .collect()
}

fn sync_seen(
  server: &str,
  seen: &mut BTreeSet<String>,
  ports: &[PortRow],
  absent: &mut BTreeMap<(String, String), u8>,
  fresh: bool,
) {
  let mut current = BTreeSet::new();
  let mut unknown = BTreeSet::new();
  let mut closed = BTreeSet::new();
  for p in ports {
    match p.reach.as_deref() {
      Some("closed") => &mut closed,
      Some("unknown") => &mut unknown,
      _ => &mut current,
    }
    .insert(port_key(p));
  }
  seen.retain(|port| {
    let key = (server.to_owned(), port.clone());
    if current.contains(port) {
      absent.remove(&key);
      true
    } else if unknown.contains(port) {
      true
    } else if closed.contains(port) {
      absent.remove(&key);
      false
    } else if !fresh {
      // 云端重查复用上次监听，不算第二次消失。
      true
    } else if let std::collections::btree_map::Entry::Vacant(entry) =
      absent.entry(key.clone())
    {
      entry.insert(1);
      true
    } else {
      absent.remove(&key);
      false
    }
  });
  seen.extend(current);
}

pub async fn refresh(
  state: &AppState,
  server: &str,
) -> Result<(), ApiError> {
  refresh_inner(state, server, false).await
}

async fn refresh_inner(
  state: &AppState,
  server: &str,
  background: bool,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  if !snap.world.servers.contains_key(server) {
    return Err(crate::world::server_not_found(server));
  }
  if outdated(&snap, server) {
    return Err(
      ApiError::invalid("agent 版本太旧，没有数据")
        .with_hint("先升级这台服务器的 agent"),
    );
  }
  // 先无锁执行最长达 40s 的 Agent RPC，避免阻塞 ack() 与控制面换机写排空。
  let cancel = CancellationToken::new();
  let collect = state.hub.call(
    server,
    AgentOp::Exposure,
    Duration::from_secs(40),
    None,
    &cancel,
  );
  let report = if background {
    collect.await?
  } else {
    let (report, ()) = tokio::join!(
      collect,
      cloud_firewall::refresh(state, &snap, Some(server))
    );
    if report.is_err() && cloud_firewall::configured(&snap, server) {
      recheck(state, server).await?;
    }
    report?
  };
  record(state, server, Some(report), background).await
}

pub(crate) async fn recheck(
  state: &AppState,
  server: &str,
) -> Result<(), ApiError> {
  record(state, server, None, true).await
}

async fn record(
  state: &AppState,
  server: &str,
  sample: Option<ExposureReport>,
  background: bool,
) -> Result<(), ApiError> {
  let _bg = if background {
    match state.core_move.background_write("检查端口暴露") {
      Some(w) => Some(w),
      None => return Ok(()),
    }
  } else {
    None
  };
  let body = {
    let _guard = WRITE.lock().await;
    let fresh = sample.is_some();
    let report = match sample {
      Some(r) => r,
      None => {
        let last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        let Some((_, r)) = last.get(server) else {
          return Ok(());
        };
        r.clone()
      }
    };
    let snap = snapshot::load(&state.db).await?;
    if !snap.world.servers.contains_key(server) {
      return Err(crate::world::server_not_found(server));
    }
    if !fresh && !cloud_firewall::configured(&snap, server) {
      return Ok(());
    }
    let ports = checked(state, &snap, server, &report).await?.ports;
    let mut seen = setting(state, "exposure.seen").await?;
    let new = new_ports(
      &ports,
      seen.get(server),
      has_public_reach(&snap, server),
    );
    let body = new
      .iter()
      .map(|p| format!("{} · {}", port_key(p), p.name))
      .collect::<Vec<_>>()
      .join("\n");
    let mut absent =
      ABSENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let previous = seen.get(server).cloned();
    if previous.is_some()
      || ports.is_empty()
      || ports.iter().any(|p| p.reach.as_deref() != Some("unknown"))
    {
      sync_seen(
        server,
        seen.entry(server.into()).or_default(),
        &ports,
        &mut absent,
        fresh,
      );
    }
    if previous.as_ref() != seen.get(server) {
      let value = serde_json::to_string(&seen)
        .map_err(|e| ApiError::internal(e.to_string()))?;
      state
        .db
        .call(move |c| {
          db::set_setting(c, "exposure.seen", Some(&value))
        })
        .await?;
    }
    *ABSENT.lock().unwrap_or_else(|e| e.into_inner()) = absent;
    if fresh {
      LAST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(server.into(), (db::now_ms(), report));
    }
    body
  };
  if !body.is_empty() {
    crate::rules::notice(
      state,
      "exposure",
      Some(server),
      None,
      false,
      crate::notify::Event {
        title: format!("{server} 新开了对公网的端口"),
        body,
      },
    )
    .await;
  }
  Ok(())
}

fn should_refresh(
  online: bool,
  outdated: bool,
  checked_at: Option<i64>,
  now: i64,
) -> bool {
  online
    && !outdated
    && checked_at.is_none_or(|at| now.saturating_sub(at) > 3_600_000)
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(180)).await;
    loop {
      if !state.core_move.frozen()
        && let Ok(snap) = snapshot::load(&state.db).await
      {
        LAST.lock().unwrap_or_else(|e| e.into_inner()).retain(
          |s, _| {
            snap.world.servers.contains_key(s) && !outdated(&snap, s)
          },
        );
        cloud_firewall::refresh(&state, &snap, None).await;
        for server in snap.world.servers.keys() {
          if state.core_move.frozen() {
            break;
          }
          let checked_at = LAST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(server)
            .map(|(at, _)| *at);
          if should_refresh(
            state.hub.is_online(server),
            outdated(&snap, server),
            checked_at,
            db::now_ms(),
          ) && let Err(e) =
            refresh_inner(&state, server, true).await
          {
            tracing::warn!("检查 {server} 暴露面失败：{e}");
          }
        }
      }
      tokio::time::sleep(Duration::from_secs(300)).await;
    }
  });
}

pub async fn view(
  state: &AppState,
  server: &str,
) -> Result<ExposureView, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  if !snap.world.servers.contains_key(server) {
    return Err(crate::world::server_not_found(server));
  }
  if outdated(&snap, server) {
    return Ok(ExposureView {
      outdated: true,
      ..Default::default()
    });
  }
  let last = LAST
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(server)
    .cloned();
  let Some((at, report)) = last else {
    return Ok(ExposureView {
      cloud: cloud_firewall::cached(&snap, server)
        .map(|f| f.view(None)),
      ..Default::default()
    });
  };
  let mut view = checked(state, &snap, server, &report).await?;
  view.checked_at = Some(at);
  Ok(view)
}

async fn checked(
  state: &AppState,
  snap: &Snapshot,
  server: &str,
  report: &ExposureReport,
) -> Result<ExposureView, ApiError> {
  let (mut ports, risks) = rows(snap, server, report);
  let cloud = cloud_firewall::cached(snap, server);
  let ack = setting(state, "exposure.ack").await?;
  let public = has_public_reach(snap, server);
  for p in &mut ports {
    check_port(p, cloud.as_ref(), ack.get(server), public);
  }
  Ok(ExposureView {
    cloud: cloud.map(|f| f.view(Some(&report.listens))),
    ports,
    risks,
    ..Default::default()
  })
}

pub async fn issues(
  state: &AppState,
) -> Result<Vec<Issue>, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let mut issues = vec![];
  for server in snap.world.servers.keys() {
    if !has_public_reach(&snap, server) {
      continue;
    }
    let view = view(state, server).await?;
    let warning =
      |code: &str, title: String, hint: Option<String>| Issue {
        code: code.into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "server".into(),
          name: server.clone(),
        }),
        title,
        hint,
        ack: None,
        alert: None,
      };
    for p in &view.ports {
      if p.expected
        && !p.acked
        && p.owner == "gateway"
        && p.proto == "tcp"
        && p.reach.as_deref() == Some("closed")
        && snap.world.gateways.get(&p.name).is_some_and(|g| {
          g.spec.kind == wharf_api_types::spec::GatewayKind::Caddy
        })
      {
        issues.push(warning(
          "port_blocked",
          format!(
            "入口 {} 的 {} 被云防火墙拦住",
            p.name,
            port_key(p)
          ),
          None,
        ));
      }
    }
    let open: Vec<_> =
      view.ports.into_iter().filter(unexpected).collect();
    if let Some(title) = exposed_title(server, &open) {
      let hint =
        if open.iter().any(|p| p.reach.as_deref() == Some("unknown"))
        {
          "读不到云防火墙，暂时按对外开放处理"
        } else {
          "确认没问题后可标为正常"
        };
      issues.push(warning("exposed_port", title, Some(hint.into())));
    }
  }
  Ok(issues)
}

/// 一台服务器的未确认端口合成一条待处理，只列前 3 个。
fn exposed_title(server: &str, open: &[PortRow]) -> Option<String> {
  match open {
    [] => None,
    [p] => Some(format!(
      "{server} 有未确认的公网端口 {}（{}）",
      port_key(p),
      p.name
    )),
    _ => {
      let names: Vec<_> = open.iter().take(3).map(port_key).collect();
      let more = if open.len() > 3 { " 等" } else { "" };
      Some(format!(
        "{server} 有 {} 个未确认的公网端口：{}{more}",
        open.len(),
        names.join("、")
      ))
    }
  }
}

pub fn service_risks(server: &str, service: &str) -> Vec<String> {
  LAST
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(server)
    .map(|(_, r)| {
      r.containers
        .iter()
        .filter(|c| {
          c.project.as_deref() == Some(service)
            && !is_wharf_system_project(service)
        })
        .flat_map(|c| c.risks.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
    })
    .unwrap_or_default()
}

pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<ExposureView> {
  auth.require(Perm::Read)?;
  Ok(Json(view(&s, &name).await?))
}

pub async fn refresh_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<ExposureView> {
  auth.require(Perm::Plan)?;
  refresh(&s, &name).await?;
  Ok(Json(view(&s, &name).await?))
}

#[derive(Deserialize)]
pub struct Ack {
  #[serde(default)]
  port: Option<String>,
  #[serde(default)]
  ports: Vec<String>,
  acked: bool,
}

fn validate_ack_port(raw: &str) -> Result<(), ApiError> {
  let Some((proto, port)) = raw.split_once('/') else {
    return Err(ApiError::invalid(
      "端口格式应为 tcp/8080 或 udp/8080",
    ));
  };
  let Ok(num) = port.parse::<u16>() else {
    return Err(ApiError::invalid(
      "端口格式应为 tcp/8080 或 udp/8080",
    ));
  };
  if !matches!(proto, "tcp" | "udp")
    || num == 0
    || port != num.to_string()
  {
    return Err(ApiError::invalid(
      "端口格式应为 tcp/8080 或 udp/8080",
    ));
  }
  Ok(())
}

impl Ack {
  fn apply(
    self,
    ports: &mut BTreeSet<String>,
  ) -> Result<Vec<String>, ApiError> {
    let mut batch = self.ports;
    batch.extend(self.port);
    if batch.is_empty() {
      return Err(ApiError::invalid("请选择端口"));
    }
    for port in &batch {
      validate_ack_port(port)?;
    }
    batch.retain(|p| {
      if self.acked {
        ports.insert(p.clone())
      } else {
        ports.remove(p)
      }
    });
    Ok(batch)
  }
}

pub async fn ack(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Extension(audit): Extension<crate::audit::AuditSlot>,
  Json(body): Json<Ack>,
) -> ApiResult<ExposureView> {
  auth.require(Perm::Apply)?;
  let _guard = WRITE.lock().await;
  let mut view = view(&s, &name).await?;
  let mut a = setting(&s, "exposure.ack").await?;
  let ports = a.entry(name).or_default();
  let action = if body.acked { "确认" } else { "取消确认" };
  view.changed_ports = body.apply(ports)?;
  audit.set_detail(format!(
    "{action} {}",
    view.changed_ports.join(", ")
  ));
  if !view.changed_ports.is_empty() {
    for p in &mut view.ports {
      p.acked = ports.contains(&port_key(p));
    }
    let value = serde_json::to_string(&a)
      .map_err(|e| ApiError::internal(e.to_string()))?;
    s.db
      .call(move |c| db::set_setting(c, "exposure.ack", Some(&value)))
      .await?;
  }
  Ok(Json(view))
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn exposed_title_groups_per_server() {
    let row = |port: u16| PortRow {
      process: String::new(),
      proto: "tcp".into(),
      port,
      name: "x".into(),
      addr: "*".into(),
      owner: "host".into(),
      expected: false,
      acked: false,
      reach: None,
      family: None,
    };
    assert_eq!(exposed_title("s", &[]), None);
    assert_eq!(
      exposed_title("s", &[row(1)]).unwrap(),
      "s 有未确认的公网端口 tcp/1（x）"
    );
    assert_eq!(
      exposed_title("s", &[row(1), row(2), row(3), row(4)]).unwrap(),
      "s 有 4 个未确认的公网端口：tcp/1、tcp/2、tcp/3 等"
    );
  }

  #[test]
  fn public_bind_is_detected_with_legacy_lan_report() {
    let report = AgentReport {
      public_ip: Some("203.0.113.7".into()),
      lan_ips: vec!["203.0.113.7".into(), "10.20.0.5".into()],
      ..Default::default()
    };
    for (addr, public) in [
      ("203.0.113.7", true),
      ("198.51.100.7", true),
      ("10.20.0.5", false),
    ] {
      let listen = Listen {
        addr: addr.into(),
        port: 5432,
        ..Default::default()
      };
      assert_eq!(public_bind(&listen, &report), public);
    }
  }

  #[test]
  fn declared_service_and_discovery_ports() {
    let services = Services::from([(
      "app".into(),
      vec![("tcp".into(), 8090), ("tcp".into(), 5432)],
    )]);
    for (project, process, proto, port, expected) in [
      (Some("app"), "java", "tcp", 8090, true),
      (Some("app"), "java", "udp", 8090, false),
      (Some("app"), "java", "tcp", 8091, false),
      (Some("app"), "java", "tcp", 5432, false),
      (None, "java", "tcp", 8090, false),
      (None, "systemd-resolved", "tcp", 5355, true),
      (None, "systemd-resolve", "udp", 5355, true),
      (None, "avahi-daemon", "udp", 5353, true),
      (None, "avahi-daemon", "udp", 5355, false),
      (None, "other", "udp", 5353, false),
    ] {
      let l = Listen {
        project: project.map(String::from),
        process: process.into(),
        proto: proto.into(),
        port,
        addr: "*".into(),
        ..Default::default()
      };
      let p = classify(&l, &AgentReport::default(), &[], &services);
      assert_eq!(p.expected, expected, "{process} {proto}/{port}");
    }
  }

  #[test]
  fn batch_ack_undo_keeps_prior_confirmation() {
    let mut ports = BTreeSet::new();
    let mut apply = |body| {
      serde_json::from_value::<Ack>(body)
        .unwrap()
        .apply(&mut ports)
    };
    apply(serde_json::json!({"port":"tcp/80","acked":true})).unwrap();
    assert!(
      apply(
        serde_json::json!({"ports":["tcp/443","udp/0"],"acked":true})
      )
      .is_err()
    );
    let changed = apply(serde_json::json!({
      "ports":["tcp/80","tcp/443","udp/443"], "acked":true
    }))
    .unwrap();
    assert_eq!(changed, ["tcp/443", "udp/443"]);
    apply(serde_json::json!({"ports":changed,"acked":false}))
      .unwrap();
    assert_eq!(ports, BTreeSet::from(["tcp/80".into()]));
  }

  #[test]
  fn core_and_local_tunnel_are_expected() {
    let l = Listen {
      addr: "0.0.0.0".into(),
      process: "wharf-core".into(),
      ..Default::default()
    };
    assert!(
      classify(&l, &AgentReport::default(), &[], &BTreeMap::new())
        .expected
    );
    let l = Listen {
      process: "cloudflared".into(),
      project: Some("wharf-gw-edge".into()),
      ..l
    };
    let p = classify(
      &l,
      &AgentReport::default(),
      &[("edge".into(), String::new(), 0)],
      &BTreeMap::new(),
    );
    assert_eq!(
      (p.owner.as_str(), p.name.as_str(), p.expected),
      ("gateway", "edge", true)
    );
  }
  #[test]
  fn system_udp_clients_are_expected() {
    let l = Listen {
      proto: "udp".into(),
      addr: "0.0.0.0".into(),
      port: 68,
      process: "dhclient".into(),
      ..Default::default()
    };
    assert!(
      classify(&l, &AgentReport::default(), &[], &BTreeMap::new())
        .expected
    );
    let l = Listen {
      port: 123,
      process: "ntpd".into(),
      ..l
    };
    assert!(
      classify(&l, &AgentReport::default(), &[], &BTreeMap::new())
        .expected
    );
  }
  #[test]
  fn no_public_address_does_not_notify() {
    let ports = vec![PortRow {
      process: String::new(),
      proto: "tcp".into(),
      port: 8090,
      addr: "0.0.0.0".into(),
      owner: "service".into(),
      name: "app".into(),
      expected: false,
      acked: false,
      reach: None,
      family: None,
    }];
    assert!(
      new_ports(&ports, Some(&BTreeSet::new()), false).is_empty()
    );
    assert_eq!(
      new_ports(&ports, Some(&BTreeSet::new()), true).len(),
      1
    );
  }
  #[test]
  fn refresh_only_online_current_and_missing_or_expired() {
    let now = 7_200_000;
    assert!(should_refresh(true, false, None, now));
    assert!(should_refresh(true, false, Some(now - 3_600_001), now));
    assert!(!should_refresh(true, false, Some(now - 3_600_000), now));
    assert!(!should_refresh(true, false, Some(now), now));
    assert!(!should_refresh(true, false, Some(now + 1), now));
    assert!(!should_refresh(false, false, None, now));
    assert!(!should_refresh(true, true, None, now));
  }

  #[test]
  fn gateway_expected_container_not_expected() {
    let l = Listen {
      proto: "tcp".into(),
      addr: "0.0.0.0".into(),
      port: 443,
      project: Some("wharf-gw-edge".into()),
      ..Default::default()
    };
    let g = vec![("edge".into(), "tcp".into(), 443)];
    let p =
      classify(&l, &AgentReport::default(), &g, &BTreeMap::new());
    assert!(p.expected);
    assert_eq!(p.owner, "gateway");
    let l = Listen {
      project: None,
      container: Some("s1".into()),
      ..l
    };
    let p =
      classify(&l, &AgentReport::default(), &g, &BTreeMap::new());
    assert!(!p.expected);
    assert_eq!(p.owner, "container");
  }
  #[test]
  fn tailscaled_is_expected() {
    let l = Listen {
      proto: "udp".into(),
      addr: "0.0.0.0".into(),
      port: 41641,
      process: "tailscaled".into(),
      ..Default::default()
    };
    let p =
      classify(&l, &AgentReport::default(), &[], &BTreeMap::new());
    assert!(p.expected);
    assert_eq!(p.owner, "host");
    assert!(new_ports(&[p], Some(&BTreeSet::new()), true).is_empty());
  }
  #[test]
  fn private_listeners_excluded() {
    let l = Listen {
      addr: "100.64.0.1".into(),
      ..Default::default()
    };
    assert!(!public_bind(&l, &AgentReport::default()));
  }
  #[test]
  fn closed_then_open_notifies_once_and_unknown_preserves_seen() {
    let mut p = classify(
      &Listen {
        proto: "tcp".into(),
        port: 8080,
        addr: "*".into(),
        ..Default::default()
      },
      &AgentReport::default(),
      &[],
      &BTreeMap::new(),
    );
    let mut seen = BTreeSet::new();
    let mut absent = BTreeMap::new();
    for (reach, issue, notify, remember) in [
      ("closed", false, false, false),
      ("unknown", true, false, false),
      ("open", true, true, true),
      ("unknown", true, false, true),
      ("open", true, false, true),
      ("closed", false, false, false),
      ("limited", true, true, true),
    ] {
      p.reach = Some(reach.into());
      let ports = std::slice::from_ref(&p);
      assert_eq!(unexpected(&p), issue);
      assert_eq!(
        !new_ports(ports, Some(&seen), true).is_empty(),
        notify
      );
      sync_seen("s1", &mut seen, ports, &mut absent, false);
      assert_eq!(seen.contains("tcp/8080"), remember);
    }
    p.acked = true;
    assert!(!unexpected(&p));
    assert!(new_ports(&[p], Some(&BTreeSet::new()), true).is_empty());
  }

  #[test]
  fn first_check_silent_then_only_new() {
    let p = PortRow {
      process: String::new(),
      proto: "tcp".into(),
      port: 8080,
      addr: "0.0.0.0".into(),
      owner: "container".into(),
      name: "s1".into(),
      expected: false,
      acked: false,
      reach: None,
      family: None,
    };
    let ports = vec![p];
    assert!(new_ports(&ports, None, true).is_empty());
    assert_eq!(
      new_ports(&ports, Some(&BTreeSet::new()), true).len(),
      1
    );
    assert!(
      new_ports(
        &ports,
        Some(&BTreeSet::from(["tcp/8080".into()])),
        true
      )
      .is_empty()
    );
  }
}

#[test]
fn wharf_public_expected_and_seen_expires_after_two_rounds() {
  let mut snap = Snapshot::default();
  let report = AgentReport {
    egress_info: Some(
      serde_json::from_value(
        serde_json::json!({"ipv6":"2001:db8::2"}),
      )
      .unwrap(),
    ),
    ..Default::default()
  };
  snap.agents.push(crate::db::AgentRow {
    server: "s1".into(),
    report: Some(report),
    public_key: None,
    last_seen: None,
  });
  for (name, port, expected) in [
    ("wharf-core", 7700, true),
    ("wharf-agent", 8118, true),
    ("wharf-foo", 8080, false),
    ("wharf-agent", 7701, true),
  ] {
    let report = ExposureReport {
      listens: vec![Listen {
        port,
        addr: "::".into(),
        container: Some(name.into()),
        proto: "tcp".into(),
        ..Default::default()
      }],
      ..Default::default()
    };
    let (ports, _) = rows(&snap, "s1", &report);
    assert_eq!(ports[0].expected, expected);
    assert_eq!(ports[0].family.as_deref(), Some("ipv6"));
  }
  assert!(has_public_reach(&snap, "s1"));
  let report = snap.agents[0].report.as_mut().unwrap();
  report.egress_info = None;
  report.public_ip = Some("203.0.113.1".into());
  assert!(has_public_reach(&snap, "s1"));
  snap.agents[0].report.as_mut().unwrap().behind_nat = true;
  assert!(!has_public_reach(&snap, "s1"));
  let mut seen = BTreeSet::from(["tcp/8080".into()]);
  let mut absent = BTreeMap::new();
  sync_seen("s1", &mut seen, &[], &mut absent, true);
  assert!(seen.contains("tcp/8080"));
  sync_seen("s1", &mut seen, &[], &mut absent, true);
  assert!(seen.is_empty());
}

#[test]
fn exposure_ack_canonical_port_system_prefix_and_http_only_gw() {
  for bad in [
    "tcp/0", "tcp/00", "tcp/+0", "tcp/+80", "tcp/0080", "icmp/80",
  ] {
    assert!(validate_ack_port(bad).is_err(), "{bad} 应被拒");
  }
  assert!(validate_ack_port("tcp/80").is_ok());
  assert!(validate_ack_port("udp/443").is_ok());

  let world = crate::world::World::from_rows(vec![
    crate::db::ResourceRow {
      kind: "server".into(),
      name: "s1".into(),
      spec: serde_json::json!({}),
      meta: serde_json::json!({}),
      version: 1,
    },
    crate::db::ResourceRow {
      kind: "gateway".into(),
      name: "http-only".into(),
      spec: serde_json::json!({
        "server": "s1",
        "kind": "caddy",
        "tls": "off"
      }),
      meta: serde_json::json!({}),
      version: 1,
    },
    crate::db::ResourceRow {
      kind: "service".into(),
      name: "wharf-lab".into(),
      spec: serde_json::json!({
        "server": "s1",
        "source": {"image": "nginx:1"},
        "ports": [{"name": "web", "container": 80, "host": 8080}]
      }),
      meta: serde_json::json!({}),
      version: 1,
    },
  ])
  .unwrap();
  let mut snap = Snapshot {
    world,
    ..Default::default()
  };
  snap.agents.push(crate::db::AgentRow {
    server: "s1".into(),
    report: Some(AgentReport {
      public_ip: Some("203.0.113.10".into()),
      ..Default::default()
    }),
    public_key: None,
    last_seen: None,
  });
  let report = ExposureReport {
    listens: vec![
      Listen {
        port: 8080,
        addr: "::".into(),
        proto: "tcp".into(),
        process: "other".into(),
        ..Default::default()
      },
      Listen {
        port: 443,
        addr: "0.0.0.0".into(),
        proto: "tcp".into(),
        process: "caddy".into(),
        project: Some("wharf-gw-http-only".into()),
        ..Default::default()
      },
      Listen {
        port: 8080,
        addr: "0.0.0.0".into(),
        proto: "tcp".into(),
        container: Some("wharf-lab-app-1".into()),
        project: Some("wharf-lab".into()),
        ..Default::default()
      },
    ],
    containers: vec![wharf_api_types::agent::ContainerRisk {
      name: "wharf-lab-app-1".into(),
      project: Some("wharf-lab".into()),
      risks: vec!["privileged".into()],
    }],
  };
  let (ports, risks) = rows(&snap, "s1", &report);
  // 纯 HTTP 网关（tls=off）的 443 不算预期网关端口。
  let p443 = ports.iter().find(|p| p.port == 443).unwrap();
  assert_eq!(p443.owner, "wharf");
  assert!(p443.expected);
  // 用户自建服务 wharf-lab 不被当成 Wharf 底座隐藏。
  let p8080 = ports.iter().find(|p| p.port == 8080).unwrap();
  assert_eq!(p8080.owner, "service");
  assert_eq!(p8080.name, "wharf-lab");
  assert!(p8080.expected);
  // 同端口的另一地址由不同程序监听，不能用已声明的服务覆盖它。
  assert_eq!(ports.iter().filter(|p| unexpected(p)).count(), 1);
  let live = crate::server_ports::reconcile_ports(
    &snap,
    "s1",
    &report.listens,
    0,
    None,
  );
  for (p, row) in
    ports.iter().zip(live.ports.iter().filter(|r| r.listening))
  {
    assert_eq!((p.port, &p.addr), (row.port, &row.addr));
    assert_eq!(
      unexpected(p),
      row.status
        == wharf_api_types::host_ops::PortStatus::UnexpectedPublic
    );
  }
  assert!(!risks[0].own);
  assert_eq!(risks[0].service.as_deref(), Some("wharf-lab"));
}

#[test]
fn select_public_tcp_ports_prefers_443_and_skips_sshd_and_private() {
  let listen =
    |proto: &str, addr: &str, port: u16, process: &str| Listen {
      proto: proto.into(),
      addr: addr.into(),
      port,
      process: process.into(),
      ..Default::default()
    };
  let listens = vec![
    listen("tcp", "0.0.0.0", 22, "sshd"),
    listen("tcp", "0.0.0.0", 5355, "systemd-resolve"),
    listen("tcp", "0.0.0.0", 7701, "wharf-agent"),
    listen("tcp", "127.0.0.1", 8080, "app"),
    listen("tcp", "100.64.0.2", 9000, "app"),
    listen("udp", "0.0.0.0", 443, "xray"),
    listen("tcp", "0.0.0.0", 8443, "app"),
    listen("tcp", "0.0.0.0", 443, "xray"),
    listen("tcp", "203.0.113.10", 80, "nginx"),
  ];
  assert_eq!(
    select_public_tcp_ports(
      &listens,
      Some("203.0.113.10"),
      Some("100.64.0.2")
    ),
    vec![443, 80, 8443]
  );
}
