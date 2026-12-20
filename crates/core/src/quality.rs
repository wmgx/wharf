//! 链路质量：每 [EVERY] 让每台在线机器对其余在线机器连 [COUNT] 次，
//! 记延迟和丢包（打点 `link.ms`、`link.loss`，对象是 `<from>><to>`，和资源点一样保留 14 天）。
//!
//! - 两端都在组网/内网时：测目标的内网探测端口（`7701`），并将丢包率交给 [crate::rules]（规则 `link_loss`），
//!   同时计算内网中转建议；
//! - 至少一端未接入组网时：优先测目标已开放的公网 TCP 端口（Caddy 网关或暴露面端口），无可用端口时回退 ICMP，
//!   用于展示节点间真实公网延迟，不影响路由直连/隧道决策，也不触发内网丢包告警。
//!
//! 最近一轮结果只在内存里，控制面重启后等下一轮。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex},
  time::Duration,
};

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, LinkSample, PROBE_PORT, ProbeTarget},
  spec::{GatewayKind, GatewayTls},
  view::{LinkPath, LinkView, RelayHint},
};

use crate::{render::Net, state::AppState, world::World};

const EVERY: Duration = Duration::from_secs(300);
const MAX_AGE: chrono::TimeDelta = chrono::TimeDelta::seconds(900);
const COUNT: u8 = 10;
const BAD_LOSS: f64 = 20.0;
/// 中转两段各自都要好于这个丢包率，合计还要比直连少一半以上。
const GOOD_LOSS: f64 = 5.0;
const TIMEOUT: Duration = Duration::from_secs(60);

type Pair = (String, String);

#[derive(Default)]
struct Memory {
  latest: BTreeMap<Pair, LinkView>,
  /// 至少有一次经公网被其他机器连上过的服务器（用于区分真断网和 NAT 后无公网入站）。
  public_reachable: BTreeSet<String>,
}

static MEMORY: Mutex<Option<Memory>> = Mutex::new(None);

pub(crate) fn forget_server(server: &str) {
  if let Ok(mut memory) = MEMORY.lock()
    && let Some(m) = memory.as_mut()
  {
    m.latest
      .retain(|(from, to), _| from != server && to != server);
    m.public_reachable.remove(server);
  }
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(120)).await;
    loop {
      if let Err(e) = round(&state).await {
        tracing::warn!("链路质量检查失败：{}", e.message);
      }
      tokio::time::sleep(EVERY).await;
    }
  });
}

/// 立即执行一轮链路质量测速（供手动重新检查调用）。
pub async fn refresh(state: &AppState) -> Result<(), ApiError> {
  round(state).await
}

fn is_fresh(
  at: chrono::DateTime<chrono::Utc>,
  now: chrono::DateTime<chrono::Utc>,
) -> bool {
  now - at <= MAX_AGE
}

/// 最近一轮的结果和中转建议，只保留 `known` 里的机器且未超过陈旧阈值。
pub fn view(known: &[String]) -> (Vec<LinkView>, Vec<RelayHint>) {
  let guard = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
  let Some(m) = guard.as_ref() else {
    return (vec![], vec![]);
  };
  let now = chrono::Utc::now();
  let links: Vec<LinkView> = m
    .latest
    .values()
    .filter(|l| {
      known.contains(&l.from)
        && known.contains(&l.to)
        && is_fresh(l.at, now)
    })
    .cloned()
    .collect();
  let relays = relays(&links);
  (links, relays)
}

fn relays(links: &[LinkView]) -> Vec<RelayHint> {
  let private: Vec<&LinkView> = links
    .iter()
    .filter(|l| l.path == LinkPath::Private)
    .collect();
  let loss = |a: &str, b: &str| {
    private
      .iter()
      .find(|l| l.from == a && l.to == b)
      .map(|l| l.loss)
  };
  let mut out = Vec::new();
  for direct in private.iter().filter(|l| l.loss >= BAD_LOSS) {
    let best = private
      .iter()
      .filter(|l| l.from == direct.from && l.to != direct.to)
      .filter_map(|first| {
        let second = loss(&first.to, &direct.to)?;
        (first.loss < GOOD_LOSS && second < GOOD_LOSS).then(|| {
          let total =
            100.0 - (100.0 - first.loss) * (100.0 - second) / 100.0;
          (first.to.clone(), total)
        })
      })
      .filter(|(_, total)| *total < direct.loss / 2.0)
      .min_by(|a, b| a.1.total_cmp(&b.1));
    if let Some((via, via_loss)) = best {
      out.push(RelayHint {
        from: direct.from.clone(),
        to: direct.to.clone(),
        via,
        direct_loss: direct.loss,
        via_loss,
      });
    }
  }
  out
}

fn format_host_port(ip: &str, port: u16) -> String {
  if ip.contains(':') {
    format!("[{ip}]:{port}")
  } else {
    format!("{ip}:{port}")
  }
}

/// 收集目标机器上 Caddy 网关声明的对公网 TCP 端口（HTTPS 优先）。
fn gateway_public_tcp_ports(world: &World, server: &str) -> Vec<u16> {
  let mut ports = Vec::new();
  for g in world.gateways.values() {
    if g.spec.server != server || g.spec.kind != GatewayKind::Caddy {
      continue;
    }
    if g.spec.tls != GatewayTls::Off {
      ports.push(g.spec.https_port.unwrap_or(443));
    }
    ports.push(g.spec.http_port.unwrap_or(80));
    for f in &g.spec.layer4 {
      if !f.udp && f.listen > 0 {
        ports.push(f.listen);
      }
    }
  }
  let mut out = Vec::new();
  for p in ports {
    if p > 0 && !out.contains(&p) {
      out.push(p);
    }
  }
  out
}

fn merge_public_ports(
  gateway: Vec<u16>,
  exposed: Vec<u16>,
) -> Vec<u16> {
  let mut out = Vec::new();
  for p in gateway.into_iter().chain(exposed) {
    if p > 0 && !out.contains(&p) {
      out.push(p);
      if out.len() >= 3 {
        break;
      }
    }
  }
  out
}

fn plan_targets(
  from: &str,
  names: &[String],
  net: &Net,
  world: &World,
  is_online: impl Fn(&str) -> bool,
  exposed_ports: impl Fn(&str) -> Vec<u16>,
) -> Vec<(String, LinkPath, ProbeTarget)> {
  let from_private = net.private.contains_key(from);
  let mut planned = Vec::new();
  for to in names {
    if to == from || !is_online(to) {
      continue;
    }
    if from_private && let Some(priv_addr) = net.private.get(to) {
      planned.push((
        to.clone(),
        LinkPath::Private,
        ProbeTarget {
          server: to.clone(),
          addr: format_host_port(&priv_addr.ip, PROBE_PORT),
          plain: false,
          fallbacks: vec![],
          icmp_ip: None,
        },
      ));
      continue;
    }
    if let Some(pub_ip) = net.public_ip.get(to) {
      let ports = merge_public_ports(
        gateway_public_tcp_ports(world, to),
        exposed_ports(to),
      );
      let mut addrs =
        ports.into_iter().map(|port| format_host_port(pub_ip, port));
      let addr = addrs.next().unwrap_or_default();
      let fallbacks: Vec<String> = addrs.collect();
      planned.push((
        to.clone(),
        LinkPath::Public,
        ProbeTarget {
          server: to.clone(),
          addr,
          plain: true,
          fallbacks,
          icmp_ip: Some(pub_ip.clone()),
        },
      ));
    }
  }
  planned
}

/// 过滤掉公网根本不可入站（如家宽 NAT 后、无 Caddy 网关且从未公网连通）的 100% 丢包假故障。
fn filter_public_views(
  views: Vec<LinkView>,
  gateway_servers: &BTreeSet<String>,
  ever_reachable: &mut BTreeSet<String>,
) -> Vec<LinkView> {
  for v in &views {
    if v.path == LinkPath::Public && v.loss < 100.0 {
      ever_reachable.insert(v.to.clone());
    }
  }
  views
    .into_iter()
    .filter(|v| {
      v.path == LinkPath::Private
        || gateway_servers.contains(&v.to)
        || ever_reachable.contains(&v.to)
    })
    .collect()
}

fn prune_latest(
  latest: &mut BTreeMap<Pair, LinkView>,
  known: &BTreeSet<String>,
  is_online: impl Fn(&str) -> bool,
  now: chrono::DateTime<chrono::Utc>,
) {
  latest.retain(|(f, t), v| {
    known.contains(f)
      && known.contains(t)
      && is_online(f)
      && is_online(t)
      && is_fresh(v.at, now)
  });
}

async fn round(state: &AppState) -> Result<(), ApiError> {
  if state.core_move.frozen() {
    return Ok(());
  }
  let snap = crate::snapshot::load(&state.db).await?;
  let net = snap.net(&snap.world);
  let names: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  // `link_loss` 告警只针对双端均接入组网的内网链路。
  let private = &net.private;
  let keep = names
    .iter()
    .filter(|from| private.contains_key(from.as_str()))
    .flat_map(|from| {
      names
        .iter()
        .filter(move |to| {
          *to != from && private.contains_key(to.as_str())
        })
        .map(move |to| format!("{from}>{to}"))
    })
    .collect();
  let exposed_by_server: BTreeMap<String, Vec<u16>> = names
    .iter()
    .map(|name| {
      (name.clone(), crate::exposure::public_tcp_ports(&snap, name))
    })
    .collect();

  let calls = names
    .iter()
    .filter(|from| state.hub.is_online(from))
    .map(|from| {
      let planned = plan_targets(
        from,
        &names,
        &net,
        &snap.world,
        |t| state.hub.is_online(t),
        |t| exposed_by_server.get(t).cloned().unwrap_or_default(),
      );
      let targets: Vec<ProbeTarget> = planned
        .iter()
        .map(|(_, _, target)| target.clone())
        .collect();
      let meta: Vec<(String, LinkPath)> = planned
        .into_iter()
        .map(|(to, path, _)| (to, path))
        .collect();
      async move {
        if targets.is_empty() {
          return vec![];
        }
        let result: Result<Vec<LinkSample>, ApiError> = state
          .hub
          .call(
            from,
            AgentOp::Quality {
              targets,
              count: COUNT,
            },
            TIMEOUT,
            None,
            &CancellationToken::new(),
          )
          .await;
        match result {
          Ok(samples) if samples.len() == meta.len() => meta
            .into_iter()
            .zip(samples)
            .map(|((to, path), sample)| {
              ((from.clone(), to), path, sample)
            })
            .collect(),
          // 旧 agent 不认这个指令，跳过。
          _ => vec![],
        }
      }
    });
  let results: Vec<(Pair, LinkPath, LinkSample)> =
    futures_util::future::join_all(calls)
      .await
      .into_iter()
      .flatten()
      .collect();

  let current = crate::snapshot::load(&state.db).await?;
  let current_net = current.net(&current.world);
  let known = current
    .world
    .servers
    .keys()
    .cloned()
    .collect::<BTreeSet<_>>();
  let gateway_servers: BTreeSet<String> = current
    .world
    .gateways
    .values()
    .filter(|g| g.spec.kind == GatewayKind::Caddy)
    .map(|g| g.spec.server.clone())
    .collect();
  let at = chrono::Utc::now();
  let raw_views: Vec<LinkView> = results
    .iter()
    .filter(|((from, to), _, _)| {
      known.contains(from)
        && known.contains(to)
        && state.hub.is_online(from)
        && state.hub.is_online(to)
    })
    .map(|((from, to), path, s)| LinkView {
      from: from.clone(),
      to: to.clone(),
      ms: s.avg_ms,
      loss: loss(s),
      at,
      path: *path,
      via: if *path == LinkPath::Public {
        s.via.clone()
      } else {
        None
      },
    })
    .collect();

  let views = {
    let mut guard = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    let m = guard.get_or_insert_with(Memory::default);
    m.public_reachable.retain(|s| known.contains(s));
    let views = filter_public_views(
      raw_views,
      &gateway_servers,
      &mut m.public_reachable,
    );
    prune_latest(
      &mut m.latest,
      &known,
      |s| state.hub.is_online(s),
      at,
    );
    // 若节点切换过组网状态，清掉不再匹配当前路径语义的旧缓存。
    m.latest.retain(|(f, t), v| match v.path {
      LinkPath::Private => {
        current_net.private.contains_key(f)
          && current_net.private.contains_key(t)
      }
      LinkPath::Public => {
        !(current_net.private.contains_key(f)
          && current_net.private.contains_key(t))
          && (gateway_servers.contains(t)
            || m.public_reachable.contains(t))
      }
    });
    for v in &views {
      m.latest.insert((v.from.clone(), v.to.clone()), v.clone());
    }
    views
  };
  let Some(_write) = state.core_move.background_write("探测链路质量")
  else {
    return Ok(());
  };
  crate::rules::retain_subjects(state, "link_loss", &keep).await;
  if !views.is_empty() {
    crate::metrics::record_links(state, &views).await;
    for v in views.iter().filter(|v| v.path == LinkPath::Private) {
      crate::rules::observe(
        state,
        "link.loss",
        &format!("{}>{}", v.from, v.to),
        v.loss,
        "",
      )
      .await;
    }
  }
  Ok(())
}

fn loss(s: &LinkSample) -> f64 {
  if s.sent == 0 {
    return 0.0;
  }
  100.0 * f64::from(s.sent - s.ok.min(s.sent)) / f64::from(s.sent)
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::spec::{
    GatewaySpec, PrivateAddr, PrivateNetwork,
  };

  fn link(from: &str, to: &str, loss: f64) -> LinkView {
    LinkView {
      from: from.into(),
      to: to.into(),
      ms: Some(10.0),
      loss,
      at: chrono::Utc::now(),
      path: LinkPath::Private,
      via: None,
    }
  }

  #[test]
  fn suggests_relay_when_both_hops_are_good() {
    let links = vec![
      link("home", "edge", 40.0),
      link("home", "relay", 0.0),
      link("relay", "edge", 0.0),
      link("edge", "home", 10.0),
    ];
    let hints = relays(&links);
    assert_eq!(hints.len(), 1);
    assert_eq!(hints[0].via, "relay");
    assert_eq!(hints[0].from, "home");
  }

  #[test]
  fn no_relay_when_a_hop_is_bad_or_public() {
    let mut pub_link = link("home", "edge", 40.0);
    pub_link.path = LinkPath::Public;
    let links = vec![
      pub_link,
      link("home", "relay", 0.0),
      link("relay", "edge", 0.0),
    ];
    assert!(relays(&links).is_empty());

    let bad = vec![
      link("home", "edge", 40.0),
      link("home", "relay", 0.0),
      link("relay", "edge", 10.0),
    ];
    assert!(relays(&bad).is_empty());
  }

  #[test]
  fn plan_targets_uses_private_between_mesh_and_public_ports_with_icmp_fallback()
   {
    let mut net = Net::default();
    net.private.insert(
      "s1".into(),
      PrivateAddr {
        ip: "100.64.0.1".into(),
        network: PrivateNetwork::Tailscale,
      },
    );
    net.private.insert(
      "s2".into(),
      PrivateAddr {
        ip: "100.64.0.2".into(),
        network: PrivateNetwork::Tailscale,
      },
    );
    net.public_ip.insert("s1".into(), "203.0.113.1".into());
    net.public_ip.insert("s3".into(), "203.0.113.3".into());
    net.public_ip.insert("s4".into(), "203.0.113.4".into());

    let mut world = World::default();
    let gw_spec: GatewaySpec = serde_json::from_value(
      serde_json::json!({"server": "s1", "kind": "caddy"}),
    )
    .unwrap();
    world.gateways.insert(
      "gw1".into(),
      crate::world::GatewayRow {
        spec: gw_spec,
        version: 1,
      },
    );
    let names = vec![
      "s1".into(),
      "s2".into(),
      "s3".into(),
      "s4".into(),
      "offline".into(),
    ];

    // 从内网机 s1 出发：到 s2 走内网 7701；到公网机 s3 走暴露端口 + ICMP；到无开放端口的 s4 直接 ICMP。
    let from_s1 = plan_targets(
      "s1",
      &names,
      &net,
      &world,
      |s| s != "offline",
      |s| if s == "s3" { vec![443, 8080] } else { vec![] },
    );
    assert_eq!(from_s1.len(), 3);
    assert_eq!(from_s1[0].0, "s2");
    assert_eq!(from_s1[0].1, LinkPath::Private);
    assert_eq!(from_s1[0].2.addr, format!("100.64.0.2:{PROBE_PORT}"));
    assert!(!from_s1[0].2.plain);
    assert!(from_s1[0].2.icmp_ip.is_none());

    assert_eq!(from_s1[1].0, "s3");
    assert_eq!(from_s1[1].1, LinkPath::Public);
    assert_eq!(from_s1[1].2.addr, "203.0.113.3:443");
    assert_eq!(from_s1[1].2.fallbacks, vec!["203.0.113.3:8080"]);
    assert_eq!(from_s1[1].2.icmp_ip.as_deref(), Some("203.0.113.3"));

    assert_eq!(from_s1[2].0, "s4");
    assert_eq!(from_s1[2].1, LinkPath::Public);
    assert_eq!(from_s1[2].2.addr, "");
    assert!(from_s1[2].2.fallbacks.is_empty());
    assert_eq!(from_s1[2].2.icmp_ip.as_deref(), Some("203.0.113.4"));

    // 从公网机 s3 出发：不会去连 s1 的内网地址，而是优先连 s1 的 Caddy 网关 443/80 + ICMP。
    let from_s3 = plan_targets(
      "s3",
      &names,
      &net,
      &world,
      |s| s != "offline",
      |_| vec![],
    );
    assert_eq!(from_s3[0].0, "s1");
    assert_eq!(from_s3[0].1, LinkPath::Public);
    assert_eq!(from_s3[0].2.addr, "203.0.113.1:443");
    assert_eq!(from_s3[0].2.fallbacks, vec!["203.0.113.1:80"]);
  }

  #[test]
  fn filter_public_views_drops_nat_unreachable_but_keeps_gateway_and_known_public()
   {
    let now = chrono::Utc::now();
    let gw = BTreeSet::from(["edge".to_string()]);
    let mut ever = BTreeSet::new();
    let views = vec![
      LinkView {
        from: "s1".into(),
        to: "nat-home".into(),
        ms: None,
        loss: 100.0,
        at: now,
        path: LinkPath::Public,
        via: None,
      },
      LinkView {
        from: "s1".into(),
        to: "edge".into(),
        ms: None,
        loss: 100.0,
        at: now,
        path: LinkPath::Public,
        via: None,
      },
      LinkView {
        from: "s1".into(),
        to: "pub-ok".into(),
        ms: Some(42.0),
        loss: 0.0,
        at: now,
        path: LinkPath::Public,
        via: Some("tcp:443".into()),
      },
    ];
    let kept = filter_public_views(views, &gw, &mut ever);
    let targets: Vec<&str> =
      kept.iter().map(|v| v.to.as_str()).collect();
    assert_eq!(targets, vec!["edge", "pub-ok"]);
    assert!(ever.contains("pub-ok"));
    assert!(!ever.contains("nat-home"));
  }

  #[test]
  fn quality_prunes_stale_and_offline_entries() {
    let now = chrono::Utc::now();
    let known = BTreeSet::from([
      "a".to_string(),
      "b".to_string(),
      "c".to_string(),
    ]);
    let mut latest = BTreeMap::from([
      (
        ("a".into(), "b".into()),
        LinkView {
          from: "a".into(),
          to: "b".into(),
          ms: Some(12.0),
          loss: 0.0,
          at: now - chrono::TimeDelta::seconds(60),
          path: LinkPath::Private,
          via: None,
        },
      ),
      (
        ("b".into(), "a".into()),
        LinkView {
          from: "b".into(),
          to: "a".into(),
          ms: Some(12.0),
          loss: 0.0,
          at: now - MAX_AGE - chrono::TimeDelta::seconds(1),
          path: LinkPath::Private,
          via: None,
        },
      ),
      (
        ("a".into(), "c".into()),
        LinkView {
          from: "a".into(),
          to: "c".into(),
          ms: Some(12.0),
          loss: 0.0,
          at: now,
          path: LinkPath::Private,
          via: None,
        },
      ),
    ]);
    prune_latest(&mut latest, &known, |s| s != "c", now);
    assert_eq!(latest.len(), 1);
    assert!(latest.contains_key(&("a".into(), "b".into())));
  }
}
