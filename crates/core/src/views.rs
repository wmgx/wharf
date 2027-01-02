//! 组装 API 视图，必要时向 agent 查实时状态。

use chrono::{DateTime, Utc};
use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use wharf_api_types::{
  ApiError,
  agent::ProjectState,
  spec::{Fleet, GatewayKind},
  view::{
    BookmarkView, EdgeAppView, EdgeLive, EdgeProjectView,
    GatewayView, ImportRecord, Issue, IssueLevel, IssueSubject,
    LiveState, NewerTag, RouteView, ServerView, ServiceView, Status,
    TaskSpec, Tone, VersionCheck,
  },
};

use crate::{
  db::to_time,
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
  world::{World, gateway_project},
};

/// 服务器 → project → 现状；查不到时是错误信息。
pub type LiveMap =
  BTreeMap<String, Result<BTreeMap<String, ProjectState>, ApiError>>;

/// 查实时状态的超时，status 要快。
const LIVE_TIMEOUT: Duration = Duration::from_secs(6);

pub fn server_view(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
) -> Option<ServerView> {
  let row = snap.world.servers.get(name)?;
  let agent = snap.agent(name);
  let mut report = agent.and_then(|a| a.report.clone());
  let agent_usage =
    crate::resource_top::agent_usage(&row.settings, report.as_ref());
  if let Some(report) = &mut report {
    report.metrics = None;
    report.agent_memory = None;
    report.time_ms = None;
  }
  Some(ServerView {
    omitted: Default::default(),
    key_rotation: state
      .hub
      .key_connection(name)
      .is_some_and(|(_, capable)| capable),
    key_fingerprint: agent
      .and_then(|a| a.public_key.as_deref())
      .map(crate::key_rotation::fingerprint),
    note: snap.server_notes.get(name).cloned(),
    has_sealed_note: false,
    name: name.to_string(),
    settings: row.settings.clone(),
    agent: agent_usage,
    joined: agent.is_some_and(|a| a.public_key.is_some()),
    online: state.hub.is_online(name),
    retired: snap.retired_servers.contains(name),
    host_shell: state.hub.supports_host_shell(name),
    rtt_ms: state.hub.rtt_ms(name),
    last_seen: agent.and_then(|a| a.last_seen).map(to_time),
    public_ip: row
      .settings
      .public_ip
      .clone()
      .or_else(|| report.as_ref().and_then(|r| r.public_ip.clone())),
    private_addr: row.settings.private_addr.clone().or_else(|| {
      report.as_ref().and_then(|r| r.private_addr.clone())
    }),
    agent_outdated: state.hub.is_online(name)
      && crate::agent_upgrade::outdated(
        report.as_ref().map(|r| r.build.as_str()),
      ),
    tailnet_key: crate::vendor_checks::key(
      name,
      crate::tailnet_probe::address(snap, name),
    ),
    report,
    version: row.version,
    baseline_drift: crate::baseline::drift(name),
    disk_days_left: crate::disk_forecast::days_left(name),
    clock_offset_ms: if state.hub.is_online(name) {
      crate::clock::offset_of(name)
    } else {
      None
    },
  })
}

/// 每台在线服务器查一次全部 project 的现状。
pub async fn live_states(state: &AppState, world: &World) -> LiveMap {
  let mut projects: BTreeMap<String, Vec<String>> = BTreeMap::new();
  for (name, s) in &world.services {
    projects
      .entry(s.spec.server.clone())
      .or_default()
      .push(name.clone());
  }
  for (name, g) in &world.gateways {
    projects
      .entry(g.spec.server.clone())
      .or_default()
      .push(gateway_project(name));
  }
  let futures =
    projects.into_iter().map(|(server, projects)| async move {
      let result = snapshot::project_status(
        &state.hub,
        &server,
        projects,
        LIVE_TIMEOUT,
      )
      .await;
      (server, result)
    });
  let live: LiveMap = futures_util::future::join_all(futures)
    .await
    .into_iter()
    .collect();
  if let Ok(mut seen) = OBSERVED.lock() {
    let now = Utc::now();
    for (server, r) in &live {
      if r.is_ok() {
        seen.insert(server.clone(), now);
      }
    }
  }
  live
}

/// 每台服务器最后一次查到现状的时间，只在内存里（控制面重启后清空）。
static OBSERVED: Mutex<BTreeMap<String, DateTime<Utc>>> =
  Mutex::new(BTreeMap::new());

fn observed_at(server: &str) -> Option<DateTime<Utc>> {
  OBSERVED.lock().ok()?.get(server).copied()
}

/// 后台每隔 [LIVE_EVERY] 查一次各服务器现状，`status` 读这份缓存，不用等最慢的那台。
static LIVE_GEN: AtomicU64 = AtomicU64::new(1);
static LIVE_CACHE: Mutex<Option<(u64, Instant, LiveMap)>> =
  Mutex::new(None);
const LIVE_EVERY: Duration = Duration::from_secs(5);
/// 缓存比这更旧（后台卡住）时 `status` 自己现查。
const LIVE_STALE: Duration = Duration::from_secs(30);

fn commit_live(epoch: u64, live: LiveMap) -> bool {
  if let Ok(mut c) = LIVE_CACHE.lock()
    && c.as_ref().is_none_or(|(cur, _, _)| epoch > *cur)
  {
    *c = Some((epoch, Instant::now(), live));
    return true;
  }
  false
}

async fn refresh_live_with_gen(
  state: &AppState,
  epoch: u64,
) -> Result<LiveMap, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let live = live_states(state, &snap.world).await;
  commit_live(epoch, live.clone());
  Ok(live)
}

async fn refresh_live(state: &AppState) -> Result<LiveMap, ApiError> {
  let epoch = LIVE_GEN.fetch_add(1, Ordering::SeqCst);
  refresh_live_with_gen(state, epoch).await
}

/// 有改动执行完一步时调用：马上刷新一次，页面不用等下一轮。
pub fn refresh_live_soon(state: Arc<AppState>) {
  // 在 spawn 前同步分配版本号，保证已经发起的旧刷新完成时不会覆盖本次刷新。
  let epoch = LIVE_GEN.fetch_add(1, Ordering::SeqCst);
  tokio::spawn(async move {
    let _ = refresh_live_with_gen(&state, epoch).await;
  });
}

pub fn spawn_live(state: Arc<AppState>) {
  tokio::spawn(async move {
    loop {
      if let Err(e) = refresh_live(&state).await {
        tracing::warn!("刷新服务器现状失败：{e}");
      }
      tokio::time::sleep(LIVE_EVERY).await;
    }
  });
}

/// 缓存里的现状；没有或太旧时现查。
pub async fn cached_live(state: &AppState, world: &World) -> LiveMap {
  let cached = LIVE_CACHE
    .lock()
    .ok()
    .and_then(|c| c.clone())
    .filter(|(_, at, _)| at.elapsed() < LIVE_STALE);
  match cached {
    Some((_, _, live)) => live,
    None => {
      let epoch = LIVE_GEN.fetch_add(1, Ordering::SeqCst);
      let live = live_states(state, world).await;
      commit_live(epoch, live.clone());
      live
    }
  }
}

/// 仅读内存里的服务器现状缓存，绝不触发 agent RPC（用于 Prometheus 等只读抓取端点）。
pub(crate) fn peek_live() -> LiveMap {
  LIVE_CACHE
    .lock()
    .ok()
    .and_then(|c| c.as_ref().map(|(_, _, live)| live.clone()))
    .unwrap_or_default()
}

/// `stopped`：配置要求停止，这时容器停着才算和配置一致。
pub(crate) fn live_of(
  live: &LiveMap,
  server: &str,
  project: &str,
  expected_hash: Option<&str>,
  stopped: bool,
) -> LiveState {
  match live.get(server) {
    None => LiveState {
      state: "unknown".into(),
      containers: vec![],
      in_sync: None,
      error: None,
    },
    Some(Err(e)) => LiveState {
      state: "unknown".into(),
      containers: vec![],
      in_sync: None,
      error: Some(e.message.clone()),
    },
    Some(Ok(states)) => {
      let s = states.get(project);
      let containers =
        s.map(|s| s.containers.clone()).unwrap_or_default();
      use wharf_api_types::view::Actual;
      let state = match crate::status::actual_of(&containers) {
        Actual::Missing => "missing",
        Actual::Running => "running",
        Actual::Restarting => "restarting",
        Actual::Stopped => "stopped",
        _ => "partial",
      };
      LiveState {
        state: state.into(),
        in_sync: expected_hash.map(|h| {
          s.and_then(|s| s.hash.as_deref()) == Some(h)
            && state == if stopped { "stopped" } else { "running" }
        }),
        containers,
        error: None,
      }
    }
  }
}

/// 还没部署的导入在服务的 meta 里，部署过的在导入记录表里。
fn import_record(
  snap: &Snapshot,
  name: &str,
) -> Option<ImportRecord> {
  let row = &snap.world.services[name];
  match &row.import {
    Some(a) => Some(ImportRecord {
      server: row.spec.server.clone(),
      project: a.project.clone(),
      containers: a.containers.clone(),
      retired: Vec::new(),
      done_at: None,
    }),
    None => snap.imports.get(name).cloned(),
  }
}

/// 服务器上没有这个服务的容器。
fn empty_project(name: &str) -> ProjectState {
  ProjectState {
    project: name.to_string(),
    hash: None,
    config_hash: None,
    acme_dns_url_hash: None,
    frpc_admin_port: None,
    containers: Vec::new(),
  }
}

/// 批量构建服务视图时预计算共享卷依赖表，避免逐服 O(N^2) 扫描。
pub(crate) struct ServiceDeps {
  uses: BTreeMap<String, Vec<String>>,
  used_by: BTreeMap<String, Vec<String>>,
}

impl ServiceDeps {
  pub(crate) fn build(world: &World) -> Self {
    let mut uses = BTreeMap::new();
    let mut used_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, row) in &world.services {
      let deps = crate::service_links::uses(&row.spec);
      for target in &deps {
        used_by
          .entry(target.clone())
          .or_default()
          .push(name.clone());
      }
      uses.insert(name.clone(), deps);
    }
    Self { uses, used_by }
  }
}

pub fn service_view(
  state: &AppState,
  snap: &Snapshot,
  net: &Net,
  name: &str,
  live: Option<&LiveMap>,
  history: &crate::data::History,
) -> Option<ServiceView> {
  service_view_with_deps(state, snap, net, name, live, history, None)
}

pub(crate) fn service_view_with_deps(
  state: &AppState,
  snap: &Snapshot,
  net: &Net,
  name: &str,
  live: Option<&LiveMap>,
  history: &crate::data::History,
  deps: Option<&ServiceDeps>,
) -> Option<ServiceView> {
  let row = snap.world.services.get(name)?;
  let addresses = row
    .host_ports
    .iter()
    .map(|(port, host)| {
      let ip = net
        .private
        .get(&row.spec.server)
        .map(|a| a.ip.clone())
        .unwrap_or_else(|| "127.0.0.1".into());
      let suffix =
        if row.spec.find_port(Some(port)).is_some_and(|p| p.udp) {
          "/udp"
        } else {
          ""
        };
      (
        port.clone(),
        format!("{}{suffix}", crate::render::host_port(&ip, *host)),
      )
    })
    .collect();
  let lan_ips = net.lan_bind_ips(&row.spec);
  let published = match &row.spec.source {
    wharf_api_types::spec::Source::Compose { content, .. } => Some(
      crate::host_access::compose_published_ports(
        content.as_deref().unwrap_or_default(),
      )
      .unwrap_or_default(),
    ),
    _ => None,
  };
  let lan_addresses = Some(lan_ips)
    .filter(|ips| !ips.is_empty())
    .map(|ips| {
      row
        .host_ports
        .iter()
        .map(|(port, host)| {
          let suffix = if row
            .spec
            .find_port(Some(port))
            .is_some_and(|p| p.udp)
          {
            "/udp"
          } else {
            ""
          };
          (
            port.clone(),
            ips
              .iter()
              .filter(|ip| {
                published.as_ref().is_none_or(|ports| {
                  ports.iter().any(|p| {
                    p.host_port == *host
                      && p.udp == (suffix == "/udp")
                      && match p.host_ip.as_deref() {
                        None => true,
                        Some("0.0.0.0") => !ip.contains(':'),
                        Some("::") => ip.contains(':'),
                        Some(addr) => addr == ip.as_str(),
                      }
                  })
                })
              })
              .map(|ip| {
                format!(
                  "{}{suffix}",
                  crate::render::host_port(ip, *host)
                )
              })
              .collect::<Vec<_>>(),
          )
        })
        .filter(|(_, bindings)| !bindings.is_empty())
        .collect()
    })
    .unwrap_or_default();
  let (hash, hash_error) = match live {
    Some(live) => {
      let observed = live
        .get(&row.spec.server)
        .and_then(|r| r.as_ref().ok())
        .and_then(|states| states.get(name))
        .and_then(|p| p.hash.as_deref());
      match snapshot::service_hash(
        &snap.world,
        net,
        name,
        &snap.render_values(&snap.world, name),
        observed,
      ) {
        Ok(h) => (Some(h), None),
        Err(e) => (None, Some(e.message)),
      }
    }
    None => (None, None),
  };
  let status =
    live.map(|live| {
      let project = live
        .get(&row.spec.server)
        .map(|r| r.as_ref().map(|states| states.get(name)));
      let missing = empty_project(name);
      let project = project.map(|r| r.map(|p| p.unwrap_or(&missing)));
      let mut status =
        crate::status::service_status(crate::status::Inputs {
          want_running: !row.spec.stopped,
          expected_components:
            &crate::render::service_expected_components(
              name, &row.spec,
            ),
          desired_hash: hash.clone(),
          desired_error: hash_error.clone(),
          applied: snap.applied.get(name),
          live: project.as_ref(),
          last_op: snap.ops.get(name),
          observed_at: observed_at(&row.spec.server),
        });
      if let Some(recovery) = snap.recovery.get(name) {
        status.recovery = Some(recovery.phase.clone());
        if let Some(summary) =
          crate::crash_guard::summary(&recovery.phase)
        {
          status.summary = summary.into();
        }
      }
      status
    });
  let containers = live
    .and_then(|l| l.get(&row.spec.server))
    .and_then(|r| r.as_ref().ok())
    .and_then(|states| states.get(name))
    .map(|p| p.containers.clone())
    .unwrap_or_default();
  let silenced = crate::rules::op_silence::service_busy(state, name);
  let uses = deps
    .and_then(|d| d.uses.get(name).cloned())
    .unwrap_or_else(|| crate::service_links::uses(&row.spec));
  let used_by = deps
    .map(|d| d.used_by.get(name).cloned().unwrap_or_default())
    .unwrap_or_else(|| {
      snap
        .world
        .services
        .iter()
        .filter(|(_, r)| {
          crate::service_links::uses(&r.spec)
            .iter()
            .any(|u| u == name)
        })
        .map(|(n, _)| n.clone())
        .collect()
    });
  Some(ServiceView {
    has_update: false,
    omitted: Default::default(),
    migration: snap.pending.migrations.get(name).map(|m| {
      wharf_api_types::view::MigrationView {
        from: m.payload.from.clone(),
        to: m.payload.to.clone(),
        phase: m.phase_name().into(),
      }
    }),
    risks: if crate::agent_upgrade::outdated(
      snap
        .agent(&row.spec.server)
        .and_then(|a| a.report.as_ref())
        .map(|r| r.build.as_str()),
    ) {
      vec![]
    } else {
      crate::exposure::service_risks(&row.spec.server, name)
    },
    name: name.to_string(),
    spec: crate::service_monitor::heartbeat::redact(&row.spec),
    host_ports: row.host_ports.clone(),
    addresses,
    lan_addresses,
    note: snap.notes.get(name).cloned(),
    has_sealed_note: false,
    version: row.version,
    containers,
    data: crate::data::observed_mounts(name, &row.spec, history),
    import: import_record(snap, name),
    status,
    monitor: if silenced {
      None
    } else {
      crate::monitor::last_for(state, snap, name, row)
    },
    log_alerts: crate::service_monitor::log_views(name, &row.spec),
    port_checks_supported: crate::snapshot::service_runtime_server(
      snap, name,
    )
    .and_then(|server| state.hub.service_checks_support(server)),
    port_checks: if silenced {
      Default::default()
    } else {
      crate::service_monitor::port_views(state, snap, name, row)
    },
    heartbeat: crate::service_monitor::heartbeat::view(
      snap,
      name,
      net.heartbeat_url.as_deref(),
      false,
    ),
    uses,
    used_by,
  })
}

pub fn gateway_view(
  snap: &Snapshot,
  net: &Net,
  name: &str,
  live: Option<&LiveMap>,
) -> Option<GatewayView> {
  let world = &snap.world;
  let row = world.gateways.get(name)?;
  let routes: Vec<String> = world
    .routes
    .iter()
    .filter(|(_, r)| world.route_gateways(&r.spec).contains(&name))
    .map(|(h, _)| h.clone())
    .collect();
  let live = live.map(|live| {
    let mut l = live_of(
      live,
      &row.spec.server,
      &gateway_project(name),
      None,
      false,
    );
    if let (Ok(r), Some(Ok(states))) = (
      snapshot::gateway_render(world, net, name),
      live.get(&row.spec.server),
    ) {
      l.in_sync = states.get(&gateway_project(name)).map(|s| {
        let applied = match row.spec.kind {
          GatewayKind::Caddy => s.config_hash.as_deref(),
          GatewayKind::CloudflareTunnel => snap
            .tunnels
            .get(name)
            .filter(|t| {
              Some(t.account.as_str()) == row.spec.account.as_deref()
            })
            .map(|t| t.config_hash.as_str()),
        };
        s.hash.as_deref() == Some(r.compose_hash.as_str())
          && snapshot::gateway_config_matches(
            world,
            net,
            name,
            &r,
            applied,
            s.acme_dns_url_hash.as_deref(),
          )
          && s.all_running()
      });
    }
    l
  });
  let gate_core = if routes.iter().any(|host| {
    let spec = &world.routes[host].spec;
    spec.uses_gate() || spec.uses_inject_auth()
  }) {
    snapshot::gateway_render(world, net, name)
      .ok()
      .and_then(|r| {
        r.sites.into_iter().find_map(|s| {
          if let Some(gate) = s.gate {
            let network = if gate.core == gate.login {
              "公网"
            } else {
              "内网"
            };
            Some(format!("{network} ({})", gate.core))
          } else if let Some(core) =
            s.inject.filter(|i| i.auth_only).and_then(|i| i.core)
          {
            let network =
              if net.gate_login.as_deref() == Some(core.as_str()) {
                "公网"
              } else {
                "内网"
              };
            Some(format!("{network} ({core})"))
          } else {
            None
          }
        })
      })
  } else {
    None
  };
  Some(GatewayView {
    omitted: Default::default(),
    gate_core,
    name: name.to_string(),
    spec: row.spec.clone(),
    routes,
    version: row.version,
    image: None,
    live,
  })
}

pub(crate) fn route_url(
  hostname: &str,
  gw_spec: Option<&wharf_api_types::spec::GatewaySpec>,
) -> String {
  wharf_api_types::spec::route_url(hostname, gw_spec)
}

pub fn route_view(
  snap: &Snapshot,
  net: &Net,
  hostname: &str,
) -> Option<RouteView> {
  route_view_with_upstream_error(snap, net, hostname)
    .map(|(view, _)| view)
}

pub(crate) fn route_view_with_upstream_error(
  snap: &Snapshot,
  net: &Net,
  hostname: &str,
) -> Option<(RouteView, Option<ApiError>)> {
  let world = &snap.world;
  let row = world.routes.get(hostname)?;
  let gateway = world.route_gateway(&row.spec).map(str::to_string);
  let live_gateway =
    world.live_gateway(hostname, &row.spec).map(str::to_string);
  let on_backup = row.spec.backup_gateway.is_some()
    && crate::failover::active(hostname);
  let gw_spec = live_gateway
    .as_ref()
    .or(gateway.as_ref())
    .and_then(|g| world.gateways.get(g));
  let (upstream, upstream_error) =
    if row.spec.offline || row.spec.redirect.is_some() {
      (None, None)
    } else {
      match gw_spec.map(|g| {
        world.route_upstream(net, &g.spec, hostname, &row.spec)
      }) {
        Some(Ok(upstream)) => (Some(upstream), None),
        Some(Err(error)) => (None, Some(error)),
        None => (None, None),
      }
    };
  let url = route_url(hostname, gw_spec.map(|g| &g.spec));
  let primary = !row.spec.service.is_empty()
    && row.spec.expires_at.is_none()
    && world.services.get(&row.spec.service).is_some_and(|svc| {
      svc.spec.primary_domain.as_deref() == Some(hostname)
    });
  Some((
    RouteView {
      omitted: Default::default(),
      failover_pending: crate::failover::pending_view(hostname),
      failover_pinned: crate::failover::pinned(hostname),
      core: crate::gate::is_core_host(world, net, hostname),
      note: snap.route_notes.get(hostname).cloned(),
      has_sealed_note: false,
      sso_login: row
        .spec
        .sso
        .as_ref()
        .filter(|s| s.mode == wharf_api_types::spec::SsoMode::Login)
        .and_then(|_| snap.sso_login.get(hostname))
        .cloned(),
      id: row.id.clone(),
      spec: row.spec.clone(),
      gateway,
      live_gateway,
      upstream,
      probe: crate::probe::last(hostname),
      url,
      version: row.version,
      on_backup,
      primary,
    },
    upstream_error,
  ))
}

pub(crate) fn problems_text(issues: &[Issue]) -> Vec<String> {
  issues
    .iter()
    .filter(|i| i.level != IssueLevel::Info)
    .map(|i| {
      format!("{}{}", i.title, i.hint.as_deref().unwrap_or(""))
    })
    .collect()
}

pub async fn status(
  state: &AppState,
  allowed: Option<&std::collections::BTreeSet<String>>,
) -> Result<Status, wharf_api_types::ApiError> {
  crate::rules::ensure_loaded(state).await;
  let snap = snapshot::load(&state.db).await?;
  let net = snap.net(&snap.world);
  let live = cached_live(state, &snap.world).await;
  let mut issues = Vec::new();
  let servers: Vec<ServerView> = snap
    .world
    .servers
    .keys()
    .filter_map(|n| server_view(state, &snap, n))
    .collect();
  if allowed.is_none() {
    let pending = snap
      .pending
      .service_deletes
      .iter()
      .map(|p| &p.server)
      .chain(snap.pending.gateway_downs.iter().map(|p| &p.server))
      .filter(|name| !snap.world.servers.contains_key(*name))
      .collect::<std::collections::BTreeSet<_>>();
    for name in pending {
      issues.push(Issue {
        code: "pending_server_removal".into(),
        level: IssueLevel::Info,
        subject: Some(IssueSubject {
          kind: "server".into(),
          name: name.clone(),
        }),
        title: format!("已移除的服务器 {name} 仍有待清理记录"),
        hint: Some(format!("wharf ops forget server {name}")),
        ack: None,
        alert: None,
      });
    }
  }
  for s in &servers {
    if !s.joined {
      issues.push(Issue {
        code: "server_not_joined".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "server".into(),
          name: s.name.clone(),
        }),
        title: format!("服务器 {} 还没有完成 agent 加入", s.name),
        hint: None,
        ack: None,
        alert: None,
      });
    } else if !(s.online
      || crate::rules::op_silence::enabled()
        && state.locks.powering(&s.name))
    {
      let (alert, ack) =
        crate::rules::issue_alert("server_offline", &s.name);
      issues.push(Issue {
        code: "server_offline".into(),
        level: IssueLevel::Fault,
        subject: Some(IssueSubject {
          kind: "server".into(),
          name: s.name.clone(),
        }),
        title: format!("服务器 {} 离线", s.name),
        hint: None,
        ack,
        alert,
      });
    }
    let disks = s
      .report
      .as_ref()
      .map(|r| [("磁盘", r.disk), ("Docker 所在磁盘", r.docker_disk)])
      .unwrap_or_default();
    for (label, d) in disks {
      if let Some(d) = d
        && low_disk(d)
      {
        let top = crate::disk::top(state, &s.name, 3).await;
        let ghost = crate::disk::ghost_summary(state, &s.name).await;
        let mut parts = Vec::new();
        if !top.is_empty() {
          parts.push(format!(
            "占得最多的服务：{}",
            crate::disk::top_text(&top)
          ));
        }
        if let Some(ghost) = ghost {
          parts.push(ghost);
        }
        parts.push(format!(
          "完整排行：wharf server disk {0}；镜像、构建缓存和日志：wharf server host {0}",
          s.name
        ));
        let hint = parts.join("。");
        issues.push(Issue {
          code: "disk_low".into(),
          level: IssueLevel::Warn,
          subject: Some(IssueSubject {
            kind: "server".into(),
            name: s.name.clone(),
          }),
          title: format!(
            "服务器 {} {label}只剩 {:.1} GB",
            s.name,
            d.free as f64 / GB
          ),
          hint: Some(hint),
          ack: None,
          alert: None,
        });
      }
    }
  }
  let history = crate::data::history(&state.db).await?;
  let deps = ServiceDeps::build(&snap.world);
  let services: Vec<ServiceView> = snap
    .world
    .services
    .keys()
    .filter_map(|n| {
      service_view_with_deps(
        state,
        &snap,
        &net,
        n,
        Some(&live),
        &history,
        Some(&deps),
      )
    })
    .collect();
  let gateways: Vec<GatewayView> = snap
    .world
    .gateways
    .keys()
    .filter_map(|n| gateway_view(&snap, &net, n, Some(&live)))
    .collect();
  for s in &services {
    if let Some(st) = &s.status
      && matches!(st.tone, Tone::Warn | Tone::Bad)
    {
      issues.push(Issue {
        code: "service_unhealthy".into(),
        level: if st.tone == Tone::Bad {
          IssueLevel::Fault
        } else {
          IssueLevel::Warn
        },
        subject: Some(IssueSubject {
          kind: "service".into(),
          name: s.name.clone(),
        }),
        title: format!("服务 {}：{}", s.name, st.summary),
        hint: crate::status::containers_failure_hint(&s.containers)
          .map(|h| format!("（{h}）")),
        ack: None,
        alert: None,
      });
    }
  }
  for (kind, name, live) in
    gateways.iter().map(|g| ("网关", &g.name, &g.live))
  {
    let Some(live) = live else { continue };
    if live.state != "running" && live.state != "unknown" {
      issues.push(Issue {
        code: "gateway_state".into(),
        level: IssueLevel::Fault,
        subject: Some(IssueSubject {
          kind: "gateway".into(),
          name: name.clone(),
        }),
        title: format!("{kind} {name} 状态是 {}", live.state),
        hint: None,
        ack: None,
        alert: None,
      });
    } else if live.in_sync == Some(false) {
      issues.push(Issue {
        code: "gateway_drift".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "gateway".into(),
          name: name.clone(),
        }),
        title: format!("{kind} {name} 和配置不一致"),
        hint: Some("，执行 wharf plan 查看".into()),
        ack: None,
        alert: None,
      });
    }
  }
  let edge_apps: Vec<EdgeAppView> = snap
    .world
    .edge_apps
    .keys()
    .filter_map(|n| edge_view(&snap, n))
    .collect();
  for app in &edge_apps {
    if let Some(d) = &app.drift {
      issues.push(Issue {
        code: "edge_drift".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "edge".into(),
          name: app.name.clone(),
        }),
        title: format!("边缘应用 {}：{d}", app.name),
        hint: None,
        ack: None,
        alert: None,
      });
    } else if let Some(EdgeLive { error: Some(e), .. }) = &app.live {
      issues.push(Issue {
        code: "edge_sync".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "edge".into(),
          name: app.name.clone(),
        }),
        title: format!("边缘应用 {} 同步失败：{e}", app.name),
        hint: None,
        ack: None,
        alert: None,
      });
    }
  }
  issues.extend(crate::link_cert::issues(&snap, &net));
  issues.extend(crate::cert_board::issues(&snap));
  issues.extend(crate::totp::issues(&state.db).await?);
  issues.extend(crate::tokens::expiring_issues(&state.db).await?);
  issues.extend(crate::core_backup::issues(&state.db).await?);
  issues.extend(crate::db_maint::issues());
  issues.extend(crate::data_cleanup::issues(state, &snap).await?);
  issues.extend(crate::backup::spike_issues(&snap.world));
  issues.extend(crate::tasks::issues(state).await);
  issues.extend(crate::probe::issues(&snap.world));
  issues.extend(crate::exposure::issues(state).await?);
  issues.extend(crate::sso_login::issues(&snap));
  issues.extend(crate::alerts::issues(&snap.world));
  issues.extend(crate::heal::issues());
  issues.extend(crate::agent_upgrade::issues(state, &snap).await);
  issues.extend(crate::rules::custom_issues(&snap.world));
  issues.extend(crate::external_checks::issues(&servers, &snap));
  issues.extend(crate::monitor::issues(&snap.world));
  issues.extend(crate::service_monitor::issues(&snap.world));
  issues
    .extend(crate::service_monitor::unmanaged::issues(state).await?);
  issues.extend(services.iter().filter_map(|s| {
    crate::service_monitor::stopped_issue(
      &s.name,
      &s.containers,
      crate::db::now_ms(),
    )
  }));
  issues.extend(crate::rdap::issues(&snap));
  issues.extend(crate::disk_forecast::issues(&snap.world));
  issues.extend(crate::mem_forecast::issues(&snap.world));
  issues.extend(crate::clock::issues(&snap.world));
  issues.extend(crate::oom::issues(&snap.world));
  issues.extend(crate::crash_guard::issues(&snap));
  issues.extend(crate::traffic::issues(&snap.world));
  issues.extend(crate::edge_quota::issues(&snap.world));
  issues.extend(crate::baseline::issues());
  issues.extend(crate::host_units::issues(&snap.world));
  issues.extend(crate::net_conflict::issues(&snap));
  let updates = crate::updates::current(&snap);
  if let Some(updates) = &updates {
    for (name, check) in &updates.services {
      if !services.iter().any(|s| &s.name == name) {
        continue;
      }
      let containers = snap
        .world
        .services
        .get(name)
        .map(|row| crate::pins::image_containers(&row.spec.source))
        .unwrap_or_default();
      if check.newer {
        issues.push(Issue {
          code: "update_available".into(),
          level: IssueLevel::Info,
          subject: Some(IssueSubject {
            kind: "service".into(),
            name: name.clone(),
          }),
          title: update_issue_title(name, check, &containers),
          hint: None,
          ack: None,
          alert: None,
        });
      }
      if let Some((title, hint)) =
        tag_issue_content(name, check, &containers)
      {
        issues.push(Issue {
          code: "tag_available".into(),
          level: IssueLevel::Info,
          subject: Some(IssueSubject {
            kind: "service".into(),
            name: name.clone(),
          }),
          title,
          hint: Some(hint),
          ack: None,
          alert: None,
        });
      }
    }
    if let Some(pending) = &updates.pending
      && !pending.items.is_empty()
    {
      let items = &pending.items;
      issues.push(Issue {
        code: "pending_changes".into(),
        level: IssueLevel::Info,
        subject: None,
        title: format!(
          "有 {} 项改动还没执行：{}{}",
          items.len(),
          items
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("、"),
          if items.len() > 3 { " 等" } else { "" }
        ),
        hint: None,
        ack: None,
        alert: None,
      });
    }
  }
  issues.extend(crate::auto_update::issues(&snap));
  issues.extend(crate::armed_apply::issues(state).await);
  issues.extend(crate::share::issues(
    &snap.world,
    Utc::now().timestamp_millis(),
  ));
  let problems = problems_text(&issues);
  issues.sort_by_key(|i| {
    let rank = match i.level {
      IssueLevel::Fault => 0,
      IssueLevel::Warn => 1,
      IssueLevel::Info => 2,
    };
    (rank, i.ack.is_some())
  });
  let mut edge_unmanaged: Vec<EdgeProjectView> =
    snap.edge_accounts.values().flatten().cloned().collect();
  crate::edge_sync::mark_managed(&snap, &mut edge_unmanaged);
  edge_unmanaged.retain(|p| p.managed_as.is_none());
  let routes = snap
    .world
    .routes
    .keys()
    .filter_map(|h| route_view(&snap, &net, h))
    .collect();
  let mut bookmarks: Vec<_> = snap
    .world
    .bookmarks
    .iter()
    .map(|(id, r)| BookmarkView {
      id: id.clone(),
      spec: r.spec.clone(),
      version: r.version,
    })
    .collect();
  bookmarks.sort_by(|a, b| {
    a.spec
      .order
      .cmp(&b.spec.order)
      .then_with(|| a.spec.title.cmp(&b.spec.title))
  });
  let mut status = Status {
    safe_mode: state.is_safe_mode(),
    bookmarks,
    servers,
    services,
    edge_apps,
    edge_unmanaged,
    gateways,
    routes,
    problems,
    issues,
    health: crate::doctor::last(),
    updates,
  };
  if let Some(allowed) = allowed {
    crate::scope_filter::filter_status(
      allowed,
      &snap.world,
      &mut status,
    );
  }
  if status.safe_mode {
    status.issues.insert(
      0,
      Issue {
        code: "core_safe_mode".into(),
        level: IssueLevel::Warn,
        subject: None,
        title: "控制面处于安全接管模式（后台自动操作已暂停）".into(),
        hint: Some(
          "核对节点和备份目标后执行：wharf ops core resume".into(),
        ),
        ack: None,
        alert: None,
      },
    );
  }
  Ok(status)
}

pub fn edge_view(snap: &Snapshot, name: &str) -> Option<EdgeAppView> {
  let row = snap.world.edge_apps.get(name)?;
  let target = crate::edge_sync::target(name, &row.spec);
  let cache =
    snap.edge_cache.get(name).filter(|c| c.target == target);
  Some(EdgeAppView {
    name: name.to_string(),
    spec: row.spec.clone(),
    version: row.version,
    live: cache.map(|c| c.live.clone()),
    drift: crate::edge_sync::combined_drift(
      &target,
      cache,
      snap.edge_expected.get(name),
      &row.spec.domains,
    ),
  })
}

pub fn export(world: &World) -> Fleet {
  export_with_tasks(world, &[])
}

pub fn export_with_tasks(
  world: &World,
  tasks: &[(String, TaskSpec, i64)],
) -> Fleet {
  Fleet {
    action_sets: world
      .action_sets
      .iter()
      .map(|(n, r)| (n.clone(), r.spec.clone()))
      .collect(),
    egress_proxies: world
      .egress_proxies
      .iter()
      .map(|(n, r)| (n.clone(), r.spec.clone()))
      .collect(),
    vars: world
      .vars
      .iter()
      .map(|(name, row)| (name.clone(), row.value.clone()))
      .collect(),
    bookmarks: world
      .bookmarks
      .iter()
      .map(|(id, r)| (id.clone(), r.spec.clone()))
      .collect(),
    servers: world
      .servers
      .iter()
      .map(|(n, r)| (n.clone(), r.settings.clone()))
      .collect(),
    services: world
      .services
      .iter()
      .map(|(n, r)| {
        (
          n.clone(),
          crate::service_monitor::heartbeat::redact(&r.spec),
        )
      })
      .collect(),
    gateways: world
      .gateways
      .iter()
      .map(|(n, r)| (n.clone(), r.spec.clone()))
      .collect(),
    edge_apps: world
      .edge_apps
      .iter()
      .map(|(n, r)| (n.clone(), r.spec.clone()))
      .collect(),
    routes: world.routes.values().map(|r| r.spec.clone()).collect(),
    tasks: tasks
      .iter()
      .map(|(name, spec, _)| {
        (name.clone(), crate::redact::redact_task_spec(spec))
      })
      .collect(),
    dns_records: world
      .dns_records
      .iter()
      .map(|(id, r)| (id.clone(), r.spec.clone()))
      .collect(),
  }
}

const GB: f64 = (1u64 << 30) as f64;

/// 剩余不到 10% 或不到 5 GB。
/// 剩余不到总量的 10%，或者不到 5 GB 且不到总量的 25%（小盘不会因为总量本来就小而一直告警）。
fn low_disk(d: wharf_api_types::agent::Disk) -> bool {
  d.free < d.total / 10
    || ((d.free as f64) < 5.0 * GB && d.free < d.total / 4)
}

pub fn compact_service(view: &mut ServiceView) {
  use wharf_api_types::spec::Source;
  let source = match &mut view.spec.source {
    Source::Compose { content, .. } => {
      Some(("spec.source.compose.content", content))
    }
    Source::Build(build) => Some((
      "spec.source.build.dockerfile_content",
      &mut build.dockerfile_content,
    )),
    Source::Image(_) => None,
  };
  if let Some((path, Some(text))) = source {
    view.omitted.insert(path.into(), text.len());
    *text = format!("<omitted {} bytes>", text.len());
  }
  for file in &mut view.spec.files {
    view.omitted.insert(
      format!("spec.files[{}]", file.path),
      file.content.len(),
    );
    file.content.clear();
  }
  if view.data.len() > 10 {
    view.omitted.insert("data".into(), view.data.len() - 10);
    view.data.truncate(10);
  }
}

pub fn compact_status(status: &mut Status) {
  status.services.iter_mut().for_each(compact_service);
  for view in &mut status.gateways {
    if let Some(page) = view.spec.error_page.take() {
      view.omitted.insert("spec.error_page".into(), page.len());
    }
  }
  for view in &mut status.routes {
    if let Some(caddy) = view.spec.caddy.take() {
      view.omitted.insert("spec.caddy".into(), caddy.len());
    }
    if let Some(page) = view.spec.error_page.take() {
      view.omitted.insert("spec.error_page".into(), page.len());
    }
    if let Some(page) = view.spec.error_page_404.take() {
      view
        .omitted
        .insert("spec.error_page_404".into(), page.len());
    }
    if let Some(inject) = view.spec.inject.as_mut() {
      view
        .omitted
        .insert("spec.inject.js".into(), inject.js.len());
      inject.js.clear();
    }
    if let Some(script) = view
      .spec
      .sso
      .as_mut()
      .and_then(|sso| sso.login.as_mut())
      .and_then(|login| login.script.as_mut())
    {
      view.omitted.insert(
        "spec.sso.login.script.code".into(),
        script.code.len(),
      );
      script.code.clear();
    }
  }
  status.problems.clear();
  status.health = None;
}

fn update_issue_title(
  name: &str,
  check: &VersionCheck,
  containers: &BTreeMap<String, Vec<String>>,
) -> String {
  let multi = containers.values().map(Vec::len).sum::<usize>() > 1;
  if !multi || check.newer_images.is_empty() {
    return format!("{name} 有新版本");
  }
  let mut targets = Vec::new();
  for image in &check.newer_images {
    if let Some(names) = containers.get(image) {
      for container in names {
        if !targets.contains(container) {
          targets.push(container.clone());
        }
      }
    } else if !targets.contains(image) {
      targets.push(image.clone());
    }
  }
  if targets.is_empty() {
    format!("{name} 有新版本")
  } else {
    format!("{name} 有新版本（{}）", targets.join("、"))
  }
}

fn tag_issue_content(
  name: &str,
  check: &VersionCheck,
  containers: &BTreeMap<String, Vec<String>>,
) -> Option<(String, String)> {
  let ordered: Vec<&NewerTag> = check
    .tags
    .iter()
    .filter(|t| !t.major)
    .chain(check.tags.iter().filter(|t| t.major))
    .collect();
  let first = ordered.first().copied()?;
  let distinct_images: BTreeSet<&str> =
    ordered.iter().map(|t| t.image.as_str()).collect();
  let multi = containers.values().map(Vec::len).sum::<usize>() > 1
    || distinct_images.len() > 1;
  let all = if multi {
    let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
    for t in &ordered {
      let label = if t.major {
        format!("{}（大版本）", t.tag)
      } else {
        t.tag.clone()
      };
      if let Some((_, list)) =
        groups.iter_mut().find(|(img, _)| *img == t.image.as_str())
      {
        list.push(label);
      } else {
        groups.push((t.image.as_str(), vec![label]));
      }
    }
    groups
      .into_iter()
      .map(|(image, tags)| {
        let who = containers
          .get(image)
          .filter(|names| !names.is_empty())
          .map(|names| names.join("/"))
          .unwrap_or_else(|| image.to_string());
        format!("{who} → {}", tags.join(" / "))
      })
      .collect::<Vec<_>>()
      .join("、")
  } else {
    ordered
      .iter()
      .map(|t| {
        let major = if t.major { "（大版本）" } else { "" };
        format!("{}{major}", t.tag)
      })
      .collect::<Vec<_>>()
      .join("、")
  };
  let title = format!("{name} 有更高版本的镜像：{all}");
  let hint = format!(
    "换标签要改配置：wharf service retag {name} {} {}",
    first.image, first.tag
  );
  Some((title, hint))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn update_and_tag_issue_titles_name_affected_containers() {
    let containers = BTreeMap::from([
      ("demo/app:0.2.28".into(), vec!["app".into()]),
      ("postgres:18-alpine".into(), vec!["postgres".into()]),
      ("redis:8-alpine".into(), vec!["redis".into()]),
    ]);
    let check = VersionCheck {
      at: Utc::now(),
      newer: true,
      latest: Some("sha256:1".into()),
      error: None,
      tags: vec![
        NewerTag {
          image: "postgres:18-alpine".into(),
          tag: "19-alpine".into(),
          major: true,
        },
        NewerTag {
          image: "demo/app:0.2.28".into(),
          tag: "0.2.31".into(),
          major: false,
        },
      ],
      images: BTreeMap::new(),
      newer_images: vec!["redis:8-alpine".into()],
    };
    assert_eq!(
      update_issue_title("demo", &check, &containers),
      "demo 有新版本（redis）"
    );
    let (title, hint) =
      tag_issue_content("demo", &check, &containers).unwrap();
    assert_eq!(
      title,
      "demo 有更高版本的镜像：app → 0.2.31、postgres → 19-alpine（大版本）"
    );
    assert!(hint.contains("demo/app:0.2.28 0.2.31"));

    // 单镜像服务不额外拼接容器名。
    let single = VersionCheck {
      tags: vec![NewerTag {
        image: "demo/app:0.2.28".into(),
        tag: "0.2.31".into(),
        major: false,
      }],
      newer_images: vec!["demo/app:0.2.28".into()],
      ..check
    };
    assert_eq!(
      update_issue_title("single", &single, &BTreeMap::new()),
      "single 有新版本"
    );
    assert_eq!(
      tag_issue_content("single", &single, &BTreeMap::new())
        .unwrap()
        .0,
      "single 有更高版本的镜像：0.2.31"
    );
  }

  #[test]
  fn problems_text_keeps_hint_and_omits_info() {
    let issues = vec![
      Issue {
        code: "gateway_drift".into(),
        level: IssueLevel::Warn,
        subject: None,
        title: "网关 s1 和配置不一致".into(),
        hint: Some("，执行 wharf plan 查看".into()),
        ack: None,
        alert: None,
      },
      Issue {
        code: "update_available".into(),
        level: IssueLevel::Info,
        subject: None,
        title: "s1 有新版本".into(),
        hint: None,
        ack: None,
        alert: None,
      },
    ];
    assert_eq!(
      problems_text(&issues),
      vec!["网关 s1 和配置不一致，执行 wharf plan 查看"]
    );
  }
  #[test]
  fn compact_service_preserves_status_and_file_paths() {
    let mut view: ServiceView = serde_json::from_value(serde_json::json!({
      "name":"app", "spec":{"server":"s1","source":{"compose":{"content":"services: {}"}},
        "files":[{"path":"/etc/app.conf", "content":"text"}]},
      "host_ports":{}, "addresses":{}, "version":1,
      "status":{"want_running":true,"desired_hash":"h1","actual":"running","health":"none","tone":"ok","summary":"运行中"}
    })).unwrap();
    compact_service(&mut view);
    assert_eq!(view.omitted["spec.source.compose.content"], 12);
    assert_eq!(view.omitted["spec.files[/etc/app.conf]"], 4);
    assert_eq!(view.spec.files[0].content, "");
    assert_eq!(view.status.unwrap().summary, "运行中");
  }

  #[test]
  fn compact_status_omits_route_error_pages() {
    let mut status: Status =
      serde_json::from_value(serde_json::json!({
        "servers": [],
        "services": [],
        "gateways": [],
        "routes": [{
          "id": "r1",
          "spec": {
            "hostname": "a.example.test",
            "service": "app",
            "error_page": "<p>502</p>",
            "error_page_404": "<p>404</p>"
          },
          "url": "https://a.example.test",
          "version": 1
        }]
      }))
      .unwrap();
    compact_status(&mut status);
    let route = &status.routes[0];
    assert!(route.spec.error_page.is_none());
    assert!(route.spec.error_page_404.is_none());
    assert_eq!(route.omitted["spec.error_page"], 10);
    assert_eq!(route.omitted["spec.error_page_404"], 10);
  }

  #[test]
  fn export_includes_redacted_tasks_and_scopes_to_allowed_services() {
    use std::collections::BTreeSet;
    use wharf_api_types::view::{ScriptRuntime, TaskKind};

    let tasks = [
      (
        "app-clean".into(),
        TaskSpec {
          limits: None,
          inherit_server_limits: false,
          server: "s1".into(),
          schedule: "0 3 * * *".into(),
          how: TaskKind::Exec {
            service: "app".into(),
            container: None,
            command: "echo ok".into(),
          },
          timeout_secs: 600,
          enabled: true,
          notify: true,
          notify_after: None,
          skip_if_stopped: false,
          catch_up_mins: None,
          artifacts_max_mb: None,
          artifacts_keep: None,
          use_egress: false,
          expect_output: None,
          expect_regex: false,
          warn_if_empty: false,
          notify_on_change: false,
        },
        0,
      ),
      (
        "other-clean".into(),
        TaskSpec {
          limits: None,
          inherit_server_limits: false,
          server: "s1".into(),
          schedule: "0 3 * * *".into(),
          how: TaskKind::Exec {
            service: "other".into(),
            container: None,
            command: "echo other".into(),
          },
          timeout_secs: 600,
          enabled: true,
          notify: true,
          notify_after: None,
          skip_if_stopped: false,
          catch_up_mins: None,
          artifacts_max_mb: None,
          artifacts_keep: None,
          use_egress: false,
          expect_output: None,
          expect_regex: false,
          warn_if_empty: false,
          notify_on_change: false,
        },
        0,
      ),
      (
        "hook-job".into(),
        TaskSpec {
          limits: None,
          inherit_server_limits: false,
          server: "s1".into(),
          schedule: "0 4 * * *".into(),
          how: TaskKind::Script {
            runtime_env: None,
            runtime: ScriptRuntime::Shell,
            code: "echo hi".into(),
            deps: String::new(),
            image: None,
            env: BTreeMap::new(),
            hook: Some("secret_hook_token_1234567890".into()),
            backup: None,
          },
          timeout_secs: 600,
          enabled: true,
          notify: true,
          notify_after: None,
          skip_if_stopped: false,
          catch_up_mins: None,
          artifacts_max_mb: None,
          artifacts_keep: None,
          use_egress: false,
          expect_output: None,
          expect_regex: false,
          warn_if_empty: false,
          notify_on_change: false,
        },
        0,
      ),
      (
        "ping-job".into(),
        TaskSpec {
          limits: None,
          inherit_server_limits: false,
          server: "s1".into(),
          schedule: "0 5 * * *".into(),
          how: TaskKind::Ping {
            token: "secret_ping_token_1234567890".into(),
            grace_mins: 60,
          },
          timeout_secs: 600,
          enabled: true,
          notify: true,
          notify_after: None,
          skip_if_stopped: false,
          catch_up_mins: None,
          artifacts_max_mb: None,
          artifacts_keep: None,
          use_egress: false,
          expect_output: None,
          expect_regex: false,
          warn_if_empty: false,
          notify_on_change: false,
        },
        0,
      ),
    ];
    let mut fleet = export_with_tasks(&World::default(), &tasks);
    assert_eq!(fleet.tasks.len(), 4);
    assert!(matches!(
      &fleet.tasks["hook-job"].how,
      TaskKind::Script { hook: Some(h), .. } if h.is_empty()
    ));
    assert!(matches!(
      &fleet.tasks["ping-job"].how,
      TaskKind::Ping { token, .. } if token.is_empty()
    ));
    let allowed = BTreeSet::from(["app".to_string()]);
    crate::scope_filter::filter_export(&allowed, &mut fleet);
    assert_eq!(
      fleet.tasks.keys().cloned().collect::<Vec<_>>(),
      ["app-clean"]
    );
  }

  #[test]
  fn live_cache_rejects_stale_generation() {
    let newer = LIVE_GEN.fetch_add(10, Ordering::SeqCst) + 5;
    let older = newer - 1;
    let mut fresh_map = LiveMap::new();
    fresh_map.insert("fresh".into(), Ok(BTreeMap::new()));
    let mut stale_map = LiveMap::new();
    stale_map.insert("stale".into(), Ok(BTreeMap::new()));
    assert!(commit_live(newer, fresh_map));
    assert!(!commit_live(older, stale_map));
    let peek = peek_live();
    assert!(peek.contains_key("fresh"));
    assert!(!peek.contains_key("stale"));
  }

  #[test]
  fn route_view_separates_desired_and_live_gateway() {
    let host = "p30-8-failover.example.test";
    let world = World::from_rows(vec![
      crate::db::ResourceRow {
        kind: "server".into(),
        name: "s1".into(),
        spec: serde_json::json!({}),
        meta: serde_json::json!({}),
        version: 1,
      },
      crate::db::ResourceRow {
        kind: "gateway".into(),
        name: "gw-main".into(),
        spec: serde_json::json!({"server": "s1", "kind": "caddy"}),
        meta: serde_json::json!({}),
        version: 1,
      },
      crate::db::ResourceRow {
        kind: "gateway".into(),
        name: "gw-bak".into(),
        spec: serde_json::json!({"server": "s1", "kind": "caddy"}),
        meta: serde_json::json!({}),
        version: 1,
      },
      crate::db::ResourceRow {
        kind: "route".into(),
        name: host.into(),
        spec: serde_json::json!({
          "hostname": host,
          "gateway": "gw-main",
          "backup_gateway": "gw-bak",
          "upstream": "127.0.0.1:8080"
        }),
        meta: serde_json::json!({}),
        version: 1,
      },
    ])
    .unwrap();
    let snap = Snapshot {
      world,
      ..Default::default()
    };
    let net = snap.net(&snap.world);
    crate::failover::set_active_for_test(host, true);
    let view = route_view(&snap, &net, host).unwrap();
    crate::failover::set_active_for_test(host, false);
    assert!(view.on_backup);
    // gateway 保持期望主入口 gw-main，live_gateway 标示当前备入口 gw-bak。
    assert_eq!(view.gateway.as_deref(), Some("gw-main"));
    assert_eq!(view.live_gateway.as_deref(), Some("gw-bak"));
  }

  #[test]
  fn import_managed_checks_server_and_service_view_surfaces_hash_error()
   {
    let state = crate::rules::tests::test_state();
    let world = World::from_rows(vec![
      crate::db::ResourceRow {
        kind: "server".into(),
        name: "s1".into(),
        spec: serde_json::json!({}),
        meta: serde_json::json!({}),
        version: 1,
      },
      crate::db::ResourceRow {
        kind: "server".into(),
        name: "s2".into(),
        spec: serde_json::json!({}),
        meta: serde_json::json!({}),
        version: 1,
      },
      crate::db::ResourceRow {
        kind: "service".into(),
        name: "redis".into(),
        spec: serde_json::json!({
          "server": "s1",
          "source": {"image": "redis:7"},
          "env": {"PASS": "[[MISSING_SECRET]]"}
        }),
        meta: serde_json::json!({}),
        version: 1,
      },
    ])
    .unwrap();
    // 同名项目只在所在机器 s1 算已纳管，在 s2 上不算已纳管。
    assert!(crate::import_api::managed(&world, "s1", "redis"));
    assert!(!crate::import_api::managed(&world, "s2", "redis"));

    // service_hash 缺密钥报错时不得伪装绿色“运行中”。
    let snap = Snapshot {
      world,
      ..Default::default()
    };
    let net = snap.net(&snap.world);
    let mut live = LiveMap::new();
    live.insert(
      "s1".into(),
      Ok(BTreeMap::from([(
        "redis".into(),
        ProjectState {
          project: "redis".into(),
          hash: Some("old".into()),
          config_hash: None,
          acme_dns_url_hash: None,
          frpc_admin_port: None,
          containers: vec![
            serde_json::from_value(serde_json::json!({
              "name": "redis-redis-1",
              "service": "redis",
              "image": "redis:7",
              "state": "running",
              "status": "Up",
              "exit_code": 0,
            }))
            .unwrap(),
          ],
        },
      )])),
    );
    let view = service_view(
      &state,
      &snap,
      &net,
      "redis",
      Some(&live),
      &crate::data::History::new(),
    )
    .unwrap();
    let st = view.status.unwrap();
    assert_eq!(st.tone, Tone::Warn);
    assert_eq!(st.summary, "配置渲染失败");
    assert!(
      st.error
        .as_deref()
        .is_some_and(|e| e.contains("MISSING_SECRET"))
    );
  }
}
