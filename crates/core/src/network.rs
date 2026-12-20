//! 组网（design 2.10）：各机器怎么接入、谁能连谁。

use std::sync::Arc;

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::TimeZone;
use wharf_api_types::{
  spec::NetworkMode,
  view::{NetworkServer, NetworkView, Perm, ReachView},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db,
  link::{self, Pairs},
  snapshot::{self, Snapshot},
  state::AppState,
};

/// `GET /api/network`
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<NetworkView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  Ok(Json(view(&s, &snap).await?))
}

#[derive(serde::Deserialize)]
pub struct PunchQuery {
  from: Option<String>,
  to: Option<String>,
}

/// `POST /api/network/probe`：每台在线机器探测其余每台机器的内网地址。会让 agent 去连别的机器，需要 plan 权限。
pub async fn probe(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<PunchQuery>,
) -> ApiResult<NetworkView> {
  use wharf_api_types::ApiError;
  auth.require(Perm::Plan)?;
  if q.from.is_some() || q.to.is_some() {
    let (Some(from), Some(to)) = (q.from.as_deref(), q.to.as_deref())
    else {
      return Err(
        ApiError::invalid("打洞必须同时指定源机和目标机").into(),
      );
    };
    let snap = snapshot::load(&s.db).await?;
    let addresses = crate::tailnet_probe::addresses(&snap);
    let target = addresses
      .get(to)
      .and_then(|ip| ip.parse().ok())
      .filter(|_| from != to && addresses.contains_key(from))
      .ok_or_else(|| {
        ApiError::invalid("打洞需要两台不同的 Tailscale 机器")
      })?;
    if !crate::tailnet_probe::punch(&s, from, target).await? {
      return Err(
        ApiError::invalid("Tailscale 打洞后尚未恢复直连").into(),
      );
    }
  }
  let (snap, quality) =
    tokio::join!(probe_all(&s), crate::quality::refresh(&s));
  let snap = snap?;
  if let Err(e) = quality {
    tracing::warn!("刷新链路质量失败：{}", e.message);
  }
  Ok(Json(view(&s, &snap).await?))
}

/// 每台接入内网/组网的在线机器探测其余内网机器的内网地址。后台定时跑，也可以在组网页手动触发。
pub async fn probe_all(
  s: &AppState,
) -> Result<Snapshot, wharf_api_types::ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let names: Vec<&String> = snap.world.servers.keys().collect();
  let pairs: Pairs = names
    .iter()
    .filter(|from| {
      s.hub.is_online(from) && net.private.contains_key(from.as_str())
    })
    .map(|from| {
      let to = names
        .iter()
        .filter(|to| {
          *to != from && net.private.contains_key(to.as_str())
        })
        .map(|to| to.to_string())
        .collect();
      (from.to_string(), to)
    })
    .collect();
  let (_, _, relays) = tokio::join!(
    link::probe_pairs(s, &net, pairs, link::ProbeMode::Persist),
    crate::tailnet_probe::probe_extra(s, &snap, &net),
    crate::tailnet_probe::refresh(s)
  );
  relays?;
  Ok(snap)
}

async fn view(
  state: &AppState,
  snap: &Snapshot,
) -> Result<NetworkView, wharf_api_types::ApiError> {
  let servers = snap
    .world
    .servers
    .keys()
    .filter_map(|n| crate::views::server_view(state, snap, n))
    .map(|v| NetworkServer {
      mode: v
        .settings
        .network_mode
        .unwrap_or_else(|| NetworkMode::of(v.private_addr.as_ref())),
      configured: v.settings.network_mode.is_some(),
      private_ip: v.private_addr.map(|a| a.ip),
      tailnet_ip: crate::tailnet_probe::address(snap, &v.name)
        .map(str::to_string),
      public_ip: v.public_ip,
      online: v.online,
      name: v.name,
    })
    .collect();
  let known = snap.world.servers.clone();
  let net = snap.net(&snap.world);
  let reach: Vec<_> = state
    .db
    .call(|c| db::reach_rows(c))
    .await?
    .into_iter()
    .filter(|(from, to, ..)| {
      known.contains_key(from)
        && known.contains_key(to)
        && net.private.contains_key(from)
        && net.private.contains_key(to)
    })
    .map(|(from, to, ok, at)| ReachView {
      from,
      to,
      ok,
      stale: at < db::now_ms() - db::REACH_TTL_MS,
      checked_at: chrono::Utc
        .timestamp_millis_opt(at)
        .single()
        .unwrap_or_default(),
    })
    .collect();
  let names: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  let (links, relays) = crate::quality::view(&names);
  Ok(NetworkView {
    servers,
    tailnet_reach: crate::tailnet_probe::reach(snap, &reach),
    tailnet_relays: crate::tailnet_probe::relays(snap),
    reach,
    links,
    relays,
  })
}

#[tokio::test]
async fn network_probe_punches_derp_before_reporting_relay() {
  use serde_json::json;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use wharf_api_types::agent::AgentOp;

  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    for (name, ip) in [("s1", "100.64.0.2"), ("s2", "100.64.0.3")] {
      db::apply_write(c, &db::Write::Upsert {
        kind:"server".into(), name:name.into(),
        spec:json!({"private_addr":{"ip":ip,"network":"tailscale"}}),
        meta:json!({}),
      })?;
    }
    Ok(())
  }).await.unwrap();
  let requests = Arc::new(AtomicUsize::new(0));
  let punches = Arc::new(AtomicUsize::new(0));
  for name in ["s1", "s2"] {
    let requests = requests.clone();
    let punches = punches.clone();
    state.hub.mock_agent(name, false, move |op| match op {
      AgentOp::HostExec(job) => {
        requests.fetch_add(1, Ordering::Relaxed);
        let stdout = if job.command.contains("tailscale ping") {
          punches.fetch_add(1, Ordering::Relaxed);
          String::new()
        } else if name == "s1" {
          let addr = if punches.load(Ordering::Relaxed) == 0 {
            ""
          } else {
            "203.0.113.5:41641"
          };
          json!({"Peer": {"test": {
            "TailscaleIPs": ["100.64.0.3"], "CurAddr": addr,
            "Active": true, "LastWrite": chrono::Utc::now(), "Relay": "test"
          }}}).to_string()
        } else {
          "{}".into()
        };
        Ok(json!({"status": "finished", "exit_code": 0, "stdout": stdout,
          "stderr": "", "truncated": false, "duration_ms": 0, "output_bytes": 0}))
      }
      AgentOp::Probe { targets } => {
        Ok(json!(vec![true; targets.len()]))
      }
      _ => panic!("意外的 agent 请求"),
    });
    state.hub.enable_mock_host_shell(name);
  }
  let snap = probe_all(&state).await.unwrap();
  assert_eq!(requests.load(Ordering::Relaxed), 4);
  assert_eq!(punches.load(Ordering::Relaxed), 1);
  assert!(crate::tailnet_probe::relays(&snap).is_empty());
}

#[tokio::test]
async fn probe_all_skips_public_servers_for_private_reach() {
  use serde_json::json;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use wharf_api_types::agent::AgentOp;

  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({"private_addr":{"ip":"100.64.0.2","network":"tailscale"}}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s2".into(),
          spec: json!({"network_mode":"public","public_ip":"203.0.113.9"}),
          meta: json!({}),
        },
      )?;
      // 模拟历史残留的 public -> private 失败记录。
      db::set_reach(c, &[("s2".into(), "s1".into(), false)], db::now_ms())?;
      Ok(())
    })
    .await
    .unwrap();
  let public_probes = Arc::new(AtomicUsize::new(0));
  state.hub.mock_agent("s1", false, |_| Ok(json!([])));
  let cnt = public_probes.clone();
  state.hub.mock_agent("s2", false, move |op| {
    if matches!(op, AgentOp::Probe { .. }) {
      cnt.fetch_add(1, Ordering::Relaxed);
    }
    Ok(json!([]))
  });
  let snap = probe_all(&state).await.unwrap();
  assert_eq!(public_probes.load(Ordering::Relaxed), 0);
  let net_view = view(&state, &snap).await.unwrap();
  assert!(net_view.reach.is_empty());
}
