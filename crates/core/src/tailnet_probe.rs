//! 读取已有组网连接状态；普通内网地址和组网地址不同时，单独保存探测结果。
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{collections::BTreeMap, sync::RwLock, time::Duration};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  agent::{
    AgentOp, HostExecJob, HostExecOutcome, PROBE_PORT, ProbeTarget,
  },
  external::TailnetRelay,
  spec::PrivateNetwork,
  view::ReachView,
};

use crate::{
  db, rules,
  snapshot::{self, Snapshot},
  state::AppState,
};

type AdditionalReach =
  BTreeMap<(String, String), (String, ReachView)>;
static REACH: RwLock<AdditionalReach> = RwLock::new(BTreeMap::new());
static RELAYS: RwLock<Vec<TailnetRelay>> = RwLock::new(Vec::new());

pub(crate) fn forget_server(server: &str) {
  if let Ok(mut relays) = RELAYS.write() {
    relays.retain(|r| r.from != server && r.to != server);
  }
}
const TIMEOUT: Duration = Duration::from_secs(35);
const HOST_EXEC_TIMEOUT_SECS: u64 = 25;

pub fn addresses(snap: &Snapshot) -> BTreeMap<String, String> {
  snap
    .world
    .servers
    .keys()
    .filter_map(|name| {
      Some((name.clone(), address(snap, name)?.to_string()))
    })
    .collect()
}

pub fn address<'a>(
  snap: &'a Snapshot,
  name: &str,
) -> Option<&'a str> {
  let settings = &snap.world.servers.get(name)?.settings;
  if settings.network_mode
    == Some(wharf_api_types::spec::NetworkMode::Public)
  {
    return None;
  }
  let configured = settings.private_addr.as_ref();
  let reported = snap
    .agent(name)
    .and_then(|a| a.report.as_ref())
    .and_then(|r| r.private_addr.as_ref());
  configured
    .or(reported)
    .filter(|a| a.network == PrivateNetwork::Tailscale)
    .map(|a| a.ip.as_str())
}

pub async fn probe_extra(
  s: &AppState,
  snap: &Snapshot,
  net: &crate::render::Net,
) {
  let addresses = addresses(snap);
  let targets = addresses
    .iter()
    .filter(|(name, ip)| {
      net.private.get(*name).is_none_or(|a| a.ip != **ip)
    })
    .collect::<Vec<_>>();
  let calls = addresses
    .keys()
    .filter(|from| s.hub.is_online(from))
    .map(|from| {
      let targets = &targets;
      async move {
        let peers: Vec<_> = targets
          .iter()
          .copied()
          .filter(|(to, _)| *to != from)
          .collect();
        if peers.is_empty() {
          return vec![];
        }
        let targets = peers
          .iter()
          .map(|(to, ip)| ProbeTarget {
            server: (*to).clone(),
            addr: if ip.contains(':') {
              format!("[{ip}]:{PROBE_PORT}")
            } else {
              format!("{ip}:{PROBE_PORT}")
            },
            plain: false,
            ..Default::default()
          })
          .collect();
        let result: Result<Vec<bool>, _> = s
          .hub
          .call(
            from,
            AgentOp::Probe { targets },
            TIMEOUT,
            None,
            &CancellationToken::new(),
          )
          .await;
        match result {
          Ok(oks) if oks.len() == peers.len() => peers
            .into_iter()
            .zip(oks)
            .map(|((to, ip), ok)| {
              let view = ReachView {
                from: from.clone(),
                to: to.clone(),
                ok,
                checked_at: Utc::now(),
                stale: false,
              };
              ((from.clone(), to.clone()), (ip.clone(), view))
            })
            .collect(),
          _ => vec![],
        }
      }
    });
  let results = futures_util::future::join_all(calls).await;
  if let Ok(mut saved) = REACH.write() {
    saved.retain(|(from, to), (ip, _)| {
      addresses.contains_key(from) && addresses.get(to) == Some(ip)
    });
    saved.extend(results.into_iter().flatten());
  }
}

pub fn reach(snap: &Snapshot, reach: &[ReachView]) -> Vec<ReachView> {
  let addresses = addresses(snap);
  let net = snap.net(&snap.world);
  let mut out: Vec<_> = reach
    .iter()
    .filter(|r| {
      addresses.contains_key(&r.from)
        && addresses.get(&r.to).is_some_and(|ip| {
          net.private.get(&r.to).is_some_and(|a| &a.ip == ip)
        })
    })
    .cloned()
    .collect();
  if let Ok(extra) = REACH.read() {
    out.extend(extra.values().filter_map(|(ip, r)| {
      if !addresses.contains_key(&r.from)
        || addresses.get(&r.to) != Some(ip)
        || net.private.get(&r.to).is_some_and(|a| &a.ip == ip)
      {
        return None;
      }
      let mut row = r.clone();
      row.stale = row.checked_at.timestamp_millis()
        < db::now_ms() - db::REACH_TTL_MS;
      Some(row)
    }));
  }
  out
}

pub fn relays(snap: &Snapshot) -> Vec<TailnetRelay> {
  RELAYS
    .read()
    .map(|rows| {
      rows
        .iter()
        .filter(|r| {
          snap.world.servers.contains_key(&r.from)
            && snap.world.servers.contains_key(&r.to)
        })
        .cloned()
        .collect()
    })
    .unwrap_or_default()
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Status {
  peer: BTreeMap<String, Peer>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Peer {
  #[serde(rename = "TailscaleIPs")]
  ips: Option<Vec<String>>,
  cur_addr: String,
  relay: String,
  peer_relay: String,
  active: bool,
  last_write: Option<DateTime<Utc>>,
}

#[derive(Debug, PartialEq, Eq)]
enum Connection<'a> {
  Direct,
  Derp(&'a str),
  Idle,
}

fn connection(peer: &Peer, now: DateTime<Utc>) -> Connection<'_> {
  let recent = peer.active
    && peer.last_write.is_some_and(|at| {
      (0..=300).contains(&(now - at).num_seconds())
    });
  if !recent {
    return Connection::Idle;
  }
  if !peer.cur_addr.is_empty() {
    Connection::Direct
  } else if !peer.relay.is_empty() && peer.peer_relay.is_empty() {
    Connection::Derp(&peer.relay)
  } else {
    Connection::Idle
  }
}

fn tailscale_container_discovery() -> &'static str {
  "TS_C=$(docker ps -q --filter label=com.docker.compose.project=wharf-tailscale --filter label=com.docker.compose.service=tailscale 2>/dev/null | head -n1); [ -n \"$TS_C\" ] || TS_C=wharf-tailscale-tailscale-1"
}

fn status_command(peer_ips: &[String]) -> String {
  let valid_ips: Vec<String> = peer_ips
    .iter()
    .filter_map(|ip| {
      ip.parse::<std::net::IpAddr>().ok().map(|a| a.to_string())
    })
    .collect();
  let ips = valid_ips.join(",");
  let discover = tailscale_container_discovery();
  // 限时放在容器外：容器里的 timeout 每次都会留下一个没人回收的进程。
  format!(
    "{discover}; run_ts() {{ if command -v tailscale >/dev/null 2>&1; then if timeout 8 tailscale status --json 2>/dev/null; then return 0; fi; fi; timeout 8 docker exec \"$TS_C\" tailscale status --json 2>/dev/null; }}; IPS='{ips}'; export IPS; if [ -n \"$IPS\" ] && command -v jq >/dev/null 2>&1; then run_ts | jq -c --arg ips \"$IPS\" '($ips|split(\",\")) as $w | {{Peer: ((.Peer // {{}}) | with_entries(select((.value.TailscaleIPs // []) | any(. as $i | $w | index($i)))) | map_values({{TailscaleIPs, CurAddr, Relay, PeerRelay, Active, LastWrite}}))}}'; elif [ -n \"$IPS\" ] && command -v python3 >/dev/null 2>&1; then run_ts | python3 -c 'import json,os,sys; w=set(os.environ[\"IPS\"].split(\",\")); d=json.load(sys.stdin); p={{k:{{f:v.get(f) for f in (\"TailscaleIPs\",\"CurAddr\",\"Relay\",\"PeerRelay\",\"Active\",\"LastWrite\") if f in v}} for k,v in (d.get(\"Peer\") or {{}}).items() if any(i in w for i in (v.get(\"TailscaleIPs\") or []))}}; json.dump({{\"Peer\":p}},sys.stdout,separators=(\",\",\":\"))'; else run_ts; fi"
  )
}

fn filter_status_peers(
  raw: &str,
  peer_ips: &[String],
) -> Option<Status> {
  let mut status: Status = serde_json::from_str(raw).ok()?;
  if !peer_ips.is_empty() {
    status.peer.retain(|_, peer| {
      peer
        .ips
        .as_ref()
        .is_some_and(|ips| ips.iter().any(|ip| peer_ips.contains(ip)))
    });
  }
  Some(status)
}

async fn status(
  s: &AppState,
  server: &str,
  peer_ips: &[String],
) -> Option<Status> {
  if !s.hub.supports_host_shell(server) {
    return None;
  }
  let command = status_command(peer_ips);
  let result = s
    .hub
    .call::<HostExecOutcome>(
      server,
      AgentOp::HostExec(HostExecJob {
        workload_no_proxy: None,
        stream: false,
        command,
        timeout_secs: HOST_EXEC_TIMEOUT_SECS,
        cwd: "/".into(),
      }),
      TIMEOUT,
      None,
      &CancellationToken::new(),
    )
    .await
    .ok()?;
  match result {
    HostExecOutcome::Finished(r)
      if r.exit_code == 0 && !r.truncated =>
    {
      filter_status_peers(&r.stdout, peer_ips)
    }
    _ => None,
  }
}

pub(crate) async fn punch(
  s: &AppState,
  from: &str,
  ip: std::net::IpAddr,
) -> Result<bool, wharf_api_types::ApiError> {
  use wharf_api_types::ApiError;

  if !s.hub.supports_host_shell(from) {
    return Err(ApiError::invalid(
      "源机 agent 不支持 Tailscale 探测",
    ));
  }
  let discover = tailscale_container_discovery();
  let command = format!(
    "{discover}; if command -v tailscale >/dev/null 2>&1; then if timeout 10 tailscale ping --c 3 --timeout 2s {ip}; then exit 0; fi; fi; timeout 10 docker exec \"$TS_C\" tailscale ping --c 3 --timeout 2s {ip}"
  );
  let result: HostExecOutcome = s
    .hub
    .call(
      from,
      AgentOp::HostExec(HostExecJob {
        workload_no_proxy: None,
        stream: false,
        command,
        timeout_secs: HOST_EXEC_TIMEOUT_SECS,
        cwd: "/".into(),
      }),
      TIMEOUT,
      None,
      &CancellationToken::new(),
    )
    .await?;
  match result {
    HostExecOutcome::Finished(r) if r.exit_code == 0 => {
      let target = [ip.to_string()];
      let Some(status) = status(s, from, &target).await else {
        return Ok(false);
      };
      Ok(status.peer.values().any(|peer| {
        peer.ips.as_ref().is_some_and(|ips| {
          ips.iter().any(|value| {
            value.parse::<std::net::IpAddr>().ok() == Some(ip)
          })
        }) && connection(peer, Utc::now()) == Connection::Direct
      }))
    }
    HostExecOutcome::Finished(_) => Ok(false),
    HostExecOutcome::Failed(failure) => Err(failure.error),
  }
}

fn preserved_relay(
  prev: &[TailnetRelay],
  from: &str,
  to: &str,
) -> Option<TailnetRelay> {
  prev
    .iter()
    .find(|r| {
      (r.from == from && r.to == to) || (r.from == to && r.to == from)
    })
    .cloned()
}

pub async fn refresh(
  s: &AppState,
) -> Result<(), wharf_api_types::ApiError> {
  if s.core_move.frozen() {
    return Ok(());
  }
  let snap = snapshot::load(&s.db).await?;
  let addresses = addresses(&snap);
  if addresses.len() < 2 {
    if let Some(_write) = s.core_move.background_write("检查组网中继")
    {
      rules::retain_subjects(s, "tailnet_relay", &Default::default())
        .await;
    }
    if let Ok(mut relays) = RELAYS.write() {
      relays.clear();
    }
    return Ok(());
  }
  let all_ips: Vec<String> = addresses.values().cloned().collect();
  let statuses =
    futures_util::future::join_all(addresses.keys().map(|server| {
      let peer_ips: Vec<String> = all_ips
        .iter()
        .filter(|ip| {
          Some(ip.as_str())
            != addresses.get(server).map(String::as_str)
        })
        .cloned()
        .collect();
      async move { (server, status(s, server, &peer_ips).await) }
    }))
    .await;
  let latest = snapshot::load(&s.db).await?;
  let names: Vec<_> = addresses
    .iter()
    .filter(|(name, ip)| address(&latest, name) == Some(ip.as_str()))
    .map(|(name, _)| name)
    .collect();
  let keep = names
    .iter()
    .enumerate()
    .flat_map(|(i, from)| {
      names[i + 1..].iter().map(move |to| format!("{from}>{to}"))
    })
    .collect();
  let prev_relays =
    RELAYS.read().map(|r| r.clone()).unwrap_or_default();
  let now = Utc::now();
  let mut current = Vec::new();
  let mut observations: Vec<(String, f64, String)> = Vec::new();
  for (i, from) in names.iter().enumerate() {
    for to in &names[i + 1..] {
      let get =
        |from: &String, to: &String| -> Option<Connection<'_>> {
          let status = statuses
            .iter()
            .find(|(server, _)| *server == from)
            .and_then(|(_, status)| status.as_ref())?;
          let conn = status
            .peer
            .values()
            .find(|peer| {
              peer
                .ips
                .as_ref()
                .is_some_and(|ips| ips.contains(&addresses[to]))
            })
            .map_or(Connection::Idle, |peer| connection(peer, now));
          Some(conn)
        };
      let conn = (get(from, to), get(to, from));
      if matches!(conn, (None, None)) {
        if let Some(prev) = preserved_relay(&prev_relays, from, to) {
          current.push(prev);
        }
        continue;
      }
      let retry = match conn {
        (Some(Connection::Direct), _)
        | (_, Some(Connection::Direct)) => None,
        (Some(Connection::Derp(_)), _) => Some((from, to)),
        (_, Some(Connection::Derp(_))) => Some((to, from)),
        _ => None,
      };
      let recovered = if let Some((source, target)) = retry
        && let Ok(ip) = addresses[*target].parse()
      {
        punch(s, source, ip).await.unwrap_or(false)
      } else {
        false
      };
      let (value, detail) = match conn {
        (Some(Connection::Direct), _)
        | (_, Some(Connection::Direct)) => {
          (0.0, format!("{from} 和 {to} 已恢复直连"))
        }
        _ if recovered => {
          (0.0, format!("{from} 和 {to} 打洞后已恢复直连"))
        }
        (Some(Connection::Derp(relay)), _)
        | (_, Some(Connection::Derp(relay))) => {
          current.push(TailnetRelay {
            from: (*from).clone(),
            to: (*to).clone(),
            relay: relay.into(),
          });
          (
            1.0,
            format!(
              "{from} 和 {to} 经 {relay} 中继。直连失败通常是 UDP 被拦，检查两边防火墙和 NAT"
            ),
          )
        }
        _ => (0.5, String::new()),
      };
      observations.push((format!("{from}>{to}"), value, detail));
    }
  }
  if let Ok(mut relays) = RELAYS.write() {
    *relays = current;
  }
  if let Some(_write) = s.core_move.background_write("检查组网中继")
  {
    rules::retain_subjects(s, "tailnet_relay", &keep).await;
    for (subject, value, detail) in observations {
      rules::observe(s, "tailnet.relay", &subject, value, &detail)
        .await;
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[test]
  fn tailscale_status_peer_connection() {
    let now = Utc::now();
    for (addr, active, last_write, expected) in [
      ("203.0.113.5:41641", true, now, Connection::Direct),
      ("", true, now, Connection::Derp("sin")),
      (
        "",
        false,
        now - chrono::TimeDelta::hours(1),
        Connection::Idle,
      ),
    ] {
      let status: Status = serde_json::from_value(json!({
        "Peer": {"nodekey:sample": {
          "TailscaleIPs": ["100.64.0.2"], "CurAddr": addr, "Relay": "sin",
          "Active": active, "LastWrite": last_write
        }}
      })).unwrap();
      assert_eq!(
        connection(&status.peer["nodekey:sample"], now),
        expected
      );
    }
  }

  #[test]
  fn tailnet_probe_filters_large_json_and_preserves_cache_on_failure()
  {
    let cmd =
      status_command(&["100.64.0.2".into(), "bad;rm -rf /".into()]);
    assert!(cmd.contains("100.64.0.2"));
    assert!(!cmd.contains("rm -rf"));
    assert!(
      cmd.contains("com.docker.compose.project=wharf-tailscale")
    );

    // 超过 64 KiB 的 Peer JSON，裁剪后只保留目标 Wharf 节点。
    let mut peers = serde_json::Map::new();
    for i in 0..300 {
      peers.insert(
        format!("nodekey:extra-{i}"),
        json!({
          "TailscaleIPs": [format!("100.64.1.{}", i % 250)],
          "CurAddr": "198.51.100.1:41641",
          "Relay": "sin",
          "Active": true,
          "Padding": "x".repeat(256)
        }),
      );
    }
    peers.insert(
      "nodekey:target".into(),
      json!({
        "TailscaleIPs": ["100.64.0.9"],
        "CurAddr": "",
        "Relay": "hkg",
        "Active": true,
        "LastWrite": Utc::now()
      }),
    );
    let raw =
      serde_json::to_string(&json!({ "Peer": peers })).unwrap();
    assert!(raw.len() > 65536);
    let filtered =
      filter_status_peers(&raw, &["100.64.0.9".into()]).unwrap();
    assert_eq!(filtered.peer.len(), 1);
    assert_eq!(
      connection(&filtered.peer["nodekey:target"], Utc::now()),
      Connection::Derp("hkg")
    );

    // 探针瞬态双端失败时保留已有中继记录。
    let prev = vec![TailnetRelay {
      from: "s1".into(),
      to: "s2".into(),
      relay: "hkg".into(),
    }];
    assert_eq!(
      preserved_relay(&prev, "s1", "s2").unwrap().relay,
      "hkg"
    );
    assert_eq!(
      preserved_relay(&prev, "s2", "s1").unwrap().relay,
      "hkg"
    );
    assert!(preserved_relay(&prev, "s1", "s3").is_none());
  }
}
