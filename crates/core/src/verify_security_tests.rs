//! 发布验收安全边界、Cloudflare 门禁、切备与单项超时的回归测试。

use std::{
  collections::BTreeMap,
  net::IpAddr,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
};

use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  verify::{VerifyItemStatus, VerifyPathCheck, VerifyRequest},
};

use super::{
  dns::can_direct_probe_gateway,
  run_verify,
  tests::{
    build_fixture, local_dns_options, mock_healthy_agent, read_auth,
    seed_gate_key, spawn_http_server,
  },
};
use crate::{
  snapshot::Snapshot,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow},
};

struct FailoverGuard(&'static str);

impl Drop for FailoverGuard {
  fn drop(&mut self) {
    crate::failover::set_active_for_test(self.0, false);
  }
}

#[test]
fn can_direct_probe_gateway_predicate_guards_cookie() {
  let gw_ip: IpAddr = "198.51.101.1".parse().unwrap();
  let gw_v6: IpAddr = "2001:db9::1".parse().unwrap();
  let ext_ip: IpAddr = "198.51.101.2".parse().unwrap();
  let meta_ip: IpAddr = "169.254.169.254".parse().unwrap();
  let allowed = [gw_ip, gw_v6];

  // 全部命中且直连、非 Cloudflare、非自签时才允许发送 probe_cookie。
  assert!(can_direct_probe_gateway(
    false,
    &[gw_ip],
    &allowed,
    false,
    false
  ));
  assert!(can_direct_probe_gateway(
    false,
    &[gw_ip, gw_v6],
    &allowed,
    false,
    false
  ));
  // wrong_ip 拒发。
  assert!(!can_direct_probe_gateway(
    false,
    &[ext_ip],
    &allowed,
    false,
    false
  ));
  // 混入外部 IP 拒发。
  assert!(!can_direct_probe_gateway(
    false,
    &[gw_ip, ext_ip],
    &allowed,
    false,
    false
  ));
  // Cloudflare 代理拒发。
  assert!(!can_direct_probe_gateway(
    false,
    &[gw_ip],
    &allowed,
    true,
    false
  ));
  // 走出口代理（egress）拒发。
  assert!(!can_direct_probe_gateway(
    true,
    &[gw_ip],
    &allowed,
    false,
    false
  ));
  // 自签证书拒发。
  assert!(!can_direct_probe_gateway(
    false,
    &[gw_ip],
    &allowed,
    false,
    true
  ));
  // 空解析或受保护元数据地址拒发。
  assert!(!can_direct_probe_gateway(
    false,
    &[],
    &allowed,
    false,
    false
  ));
  assert!(!can_direct_probe_gateway(
    false,
    &[meta_ip],
    &[meta_ip],
    false,
    false
  ));
}

#[tokio::test]
async fn verify_wrong_ip_does_not_send_http() {
  let state = crate::rules::tests::test_state();
  seed_gate_key(&state).await;
  mock_healthy_agent(&state);

  let hit = Arc::new(AtomicBool::new(false));
  let hit_srv = hit.clone();
  let port = spawn_http_server(move |_, _| {
    hit_srv.store(true, Ordering::SeqCst);
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()
  })
  .await;

  let mut snap = build_fixture(port, true);
  // 期望网关公网 IP 为 198.51.101.1，但 DNS 混入外部地址（wrong_ip）。
  snap.world.servers.get_mut("s1").unwrap().settings =
    serde_json::from_value(json!({
      "public_ip": "198.51.101.1",
      "private_addr": { "ip": "100.64.0.1", "network": "tailscale" }
    }))
    .unwrap();

  let mut opts = local_dns_options(true);
  opts.dns_override = Some(Arc::new(|_| {
    Some(vec![
      "127.0.0.1".parse().unwrap(),
      "198.51.101.2".parse().unwrap(),
    ])
  }));
  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![VerifyPathCheck {
        path: "/health".into(),
        status: Some(200),
        keyword: Some("ok".into()),
        port: None,
      }],
      timeout_secs: Some(15),
    },
    opts,
  )
  .await
  .unwrap();

  assert!(!report.ok);
  assert!(!hit.load(Ordering::SeqCst), "wrong_ip 时绝不应发出 HTTP");
  for layer in ["dns", "http", "gate", "path"] {
    assert!(
      report.items.iter().any(|i| {
        i.layer == layer && i.status == VerifyItemStatus::Fail
      }),
      "layer {layer} should fail in {:#?}",
      report.items
    );
  }
  assert!(report.rollback_hint.as_deref().is_some_and(|h| {
    h.contains("等待生效后重跑 wharf verify demo-api")
  }));
}

#[tokio::test]
async fn verify_unregistered_ipv6_only_probes_known_ipv4() {
  let state = crate::rules::tests::test_state();
  mock_healthy_agent(&state);
  let hit = Arc::new(AtomicBool::new(false));
  let hit_srv = hit.clone();
  let port = spawn_http_server(move |_, _| {
    hit_srv.store(true, Ordering::SeqCst);
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()
  })
  .await;
  let mut snap = build_fixture(port, false);
  snap.world.servers.get_mut("s1").unwrap().settings =
    serde_json::from_value(json!({ "public_ip": "127.0.0.1" }))
      .unwrap();
  let mut opts = local_dns_options(false);
  opts.dns_override = Some(Arc::new(|_| {
    Some(vec![
      "127.0.0.1".parse().unwrap(),
      "2606:4700:4700::1111".parse().unwrap(),
    ])
  }));
  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![],
      timeout_secs: Some(15),
    },
    opts,
  )
  .await
  .unwrap();
  assert!(
    report.items.iter().any(|i| {
      i.layer == "dns"
        && i.status == VerifyItemStatus::Pass
        && i.detail.contains("IPv6 未登记")
    }),
    "{:#?}",
    report.items
  );
  assert!(hit.load(Ordering::SeqCst));
}

#[tokio::test]
async fn verify_cf_origin_only_with_gate_passes() {
  let state = crate::rules::tests::test_state();
  seed_gate_key(&state).await;
  mock_healthy_agent(&state);

  let cookie_seen = Arc::new(AtomicBool::new(false));
  let cookie_srv = cookie_seen.clone();
  let port = spawn_http_server(move |_, has_cookie| {
    if has_cookie {
      cookie_srv.store(true, Ordering::SeqCst);
    }
    "HTTP/1.1 302 Found\r\nLocation: https://wharf.example.test/gate/login?rd=%2F\r\nContent-Length: 0\r\n\r\n"
      .into()
  })
  .await;

  let mut snap = build_fixture(port, true);
  snap
    .world
    .routes
    .get_mut("app.example.test")
    .unwrap()
    .spec
    .cf_origin_only = true;

  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![VerifyPathCheck {
        path: "/health".into(),
        status: Some(200),
        keyword: Some("ok".into()),
        port: None,
      }],
      timeout_secs: Some(15),
    },
    local_dns_options(true),
  )
  .await
  .unwrap();

  assert!(report.ok, "unexpected report: {report:#?}");
  assert!(
    !cookie_seen.load(Ordering::SeqCst),
    "cf_origin_only 不得经公网外发 probe_cookie"
  );
  for layer in ["dns", "gate", "http", "path"] {
    assert!(
      report.items.iter().any(|i| {
        i.layer == layer && i.status == VerifyItemStatus::Pass
      }),
      "layer {layer} should pass in {:#?}",
      report.items
    );
  }
}

#[tokio::test]
async fn verify_uses_backup_gateway_during_failover() {
  const HOST: &str = "failover-verify.example.test";
  crate::failover::set_active_for_test(HOST, true);
  let _guard = FailoverGuard(HOST);

  let state = crate::rules::tests::test_state();
  // 仅模拟备网关所在机器 s2 在线；主网关机器 s1 离线。
  state.hub.mock_agent("s2", false, |op| {
    Ok(match op {
      AgentOp::ProjectStatus { .. } => json!([
        {
          "project": "demo-api",
          "containers": [{
            "name": "demo-api-1",
            "service": "demo-api",
            "state": "running",
            "status": "Up 2 minutes (healthy)",
            "health": "healthy"
          }]
        },
        {
          "project": "wharf-gw-gw-backup",
          "containers": [{
            "name": "gw-backup-1",
            "service": "caddy",
            "state": "running",
            "status": "Up 1 hour"
          }]
        }
      ]),
      AgentOp::PortChecks { checks } => {
        json!(vec![true; checks.len()])
      }
      AgentOp::HttpCheck(job) => {
        let found = job.keyword.as_ref().map(|_| true);
        json!({ "status": 200, "ms": 3, "found": found })
      }
      AgentOp::Probe { targets } => {
        json!(vec![true; targets.len()])
      }
      _ => return Err(ApiError::internal("unexpected")),
    })
  });
  state.hub.enable_mock_service_checks("s2");

  let port = spawn_http_server(|_, _| {
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()
  })
  .await;

  let mut snap = Snapshot {
    core_server: Some("s2".into()),
    ..Default::default()
  };
  snap.world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: serde_json::from_value(json!({
        "public_ip": "198.51.101.10",
        "private_addr": { "ip": "100.64.0.1", "network": "tailscale" }
      }))
      .unwrap(),
      version: 1,
    },
  );
  snap.world.servers.insert(
    "s2".into(),
    ServerRow {
      settings: serde_json::from_value(json!({
        "public_ip": "127.0.0.1",
        "private_addr": { "ip": "100.64.0.2", "network": "tailscale" }
      }))
      .unwrap(),
      version: 1,
    },
  );
  snap.world.services.insert(
    "demo-api".into(),
    ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_demo".into(),
      spec: serde_json::from_value(json!({
        "server": "s2",
        "source": { "image": "nginx:1" },
        "ports": [{ "name": "http", "container": 8080 }]
      }))
      .unwrap(),
      host_ports: BTreeMap::from([("http".into(), 21080)]),
      import: None,
      pins: BTreeMap::new(),
      commit: None,
      version: 1,
    },
  );
  snap.world.gateways.insert(
    "gw-primary".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "tls": "off",
        "http_port": 8081
      }))
      .unwrap(),
      version: 1,
    },
  );
  snap.world.gateways.insert(
    "gw-backup".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s2",
        "tls": "off",
        "http_port": port
      }))
      .unwrap(),
      version: 1,
    },
  );
  snap.world.routes.insert(
    HOST.into(),
    RouteRow {
      id: "rt_failover".into(),
      spec: serde_json::from_value(json!({
        "hostname": HOST,
        "service": "demo-api",
        "gateway": "gw-primary",
        "backup_gateway": "gw-backup"
      }))
      .unwrap(),
      version: 1,
    },
  );

  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: HOST.into(),
      checks: vec![],
      timeout_secs: Some(15),
    },
    local_dns_options(false),
  )
  .await
  .unwrap();

  assert!(report.ok, "unexpected report: {report:#?}");
  assert!(report.items.iter().any(|i| {
    i.layer == "gateway"
      && i.status == VerifyItemStatus::Pass
      && i.subject.contains("gw-backup")
  }));
  assert!(report.items.iter().any(|i| {
    i.layer == "link"
      && i.status == VerifyItemStatus::Pass
      && i.subject.starts_with("s2 ")
  }));
}

#[tokio::test]
async fn verify_single_step_timeout_does_not_abort_remaining_checks()
{
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |op| {
    Ok(match op {
      AgentOp::ProjectStatus { .. } => json!([
        {
          "project": "demo-api",
          "containers": [{
            "name": "demo-api-1",
            "service": "demo-api",
            "state": "running",
            "status": "Up 2 minutes (healthy)",
            "health": "healthy"
          }]
        },
        {
          "project": "wharf-gw-entry",
          "containers": [{
            "name": "gw-entry-1",
            "service": "caddy",
            "state": "running",
            "status": "Up 1 hour"
          }]
        }
      ]),
      AgentOp::PortChecks { .. } => {
        return Err(ApiError::new(
          ErrorCode::Timeout,
          "端口探测子调用超时",
        ));
      }
      AgentOp::HttpCheck(job) => {
        let found = job.keyword.as_ref().map(|_| true);
        json!({ "status": 200, "ms": 4, "found": found })
      }
      AgentOp::Probe { targets } => {
        json!(vec![true; targets.len()])
      }
      _ => return Err(ApiError::internal("unexpected")),
    })
  });
  state.hub.enable_mock_service_checks("s1");

  let port = spawn_http_server(|_, _| {
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into()
  })
  .await;
  let snap = build_fixture(port, false);

  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "demo-api".into(),
      checks: vec![VerifyPathCheck {
        path: "/health".into(),
        status: Some(200),
        keyword: Some("ok".into()),
        port: None,
      }],
      timeout_secs: Some(30),
    },
    local_dns_options(false),
  )
  .await
  .unwrap();

  assert!(!report.ok);
  assert!(!report.timed_out, "单项超时不应算作总超时");
  assert!(!report.items.iter().any(|i| i.layer == "timeout"));
  assert!(report.items.iter().any(|i| {
    i.layer == "port" && i.status == VerifyItemStatus::Fail
  }));
  for layer in [
    "container",
    "monitor",
    "gateway",
    "link",
    "dns",
    "http",
    "path",
  ] {
    assert!(
      report.items.iter().any(|i| {
        i.layer == layer && i.status == VerifyItemStatus::Pass
      }),
      "单项超时后其余检查 {layer} 应继续执行并通过：{:#?}",
      report.items
    );
  }
}
