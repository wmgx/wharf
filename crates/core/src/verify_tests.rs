use std::{
  collections::{BTreeMap, BTreeSet},
  net::{IpAddr, Ipv4Addr},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use serde_json::json;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::TcpListener,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  verify::{VerifyItemStatus, VerifyPathCheck, VerifyRequest},
  view::Perm,
};

use super::{
  dns::validate_probe_ips,
  http::{VerifyOptions, external_redirect_host, path_in_skip_paths},
  run_verify,
};
use crate::{
  auth::Auth,
  snapshot::Snapshot,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow},
};

pub(super) fn read_auth(services: Option<BTreeSet<String>>) -> Auth {
  Auth {
    name: "verify-tester".into(),
    perms: BTreeSet::from([Perm::Read]),
    expires_at: None,
    allowed_from: vec![],
    services,
    human: false,
  }
}

pub(super) fn build_fixture(http_port: u16, gated: bool) -> Snapshot {
  let mut snap = Snapshot {
    core_server: Some("s1".into()),
    ..Default::default()
  };
  snap.world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: serde_json::from_value(json!({
        "public_ip": "127.0.0.1",
        "private_addr": { "ip": "100.64.0.1", "network": "tailscale" }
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
        "server": "s1",
        "source": { "image": "nginx:1" },
        "ports": [{ "name": "http", "container": 8080 }],
        "monitor": { "path": "/live", "expect": 200, "keyword": "alive" }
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
    "entry".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "tls": "off",
        "http_port": http_port
      }))
      .unwrap(),
      version: 1,
    },
  );
  let route_json = if gated {
    json!({
      "hostname": "app.example.test",
      "service": "demo-api",
      "gateway": "entry",
      "sso": { "mode": "gate", "skip_paths": ["/public"] }
    })
  } else {
    json!({
      "hostname": "app.example.test",
      "service": "demo-api",
      "gateway": "entry"
    })
  };
  snap.world.routes.insert(
    "app.example.test".into(),
    RouteRow {
      id: "rt_demo".into(),
      spec: serde_json::from_value(route_json).unwrap(),
      version: 1,
    },
  );
  snap
}

pub(super) async fn seed_gate_key(state: &crate::state::AppState) {
  state
    .db
    .call_credentials(|c, key| {
      crate::gate::rotate_seed(c, key, "gate.key")
    })
    .await
    .unwrap();
}

async fn insert_rollback_history(state: &crate::state::AppState) {
  let old_spec = serde_json::to_string(&json!({
    "server": "s1",
    "source": { "image": "nginx:1" },
    "ports": [{ "name": "http", "container": 8080 }]
  }))
  .unwrap();
  let new_spec = serde_json::to_string(&json!({
    "server": "s1",
    "source": { "image": "nginx:2" },
    "ports": [{ "name": "http", "container": 8080 }]
  }))
  .unwrap();
  let old_imgs = serde_json::to_string(&json!([{
    "image": "nginx:1",
    "digest": format!("nginx@sha256:{}", "a".repeat(64))
  }]))
  .unwrap();
  let new_imgs = serde_json::to_string(&json!([{
    "image": "nginx:2",
    "digest": format!("nginx@sha256:{}", "b".repeat(64))
  }]))
  .unwrap();
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO deployments (id, service, server, run_id, compose, images, created_at, spec, hash, started, instance_id)
         VALUES (11, 'demo-api', 's1', 'r1', 'services:{}', ?1, 1000, ?2, 'h1', 1, 'svc_demo')",
        rusqlite::params![old_imgs, old_spec],
      )
      .unwrap();
      c.execute(
        "INSERT INTO deployments (id, service, server, run_id, compose, images, created_at, spec, hash, started, instance_id)
         VALUES (12, 'demo-api', 's1', 'r2', 'services:{}', ?1, 2000, ?2, 'h2', 1, 'svc_demo')",
        rusqlite::params![new_imgs, new_spec],
      )
      .unwrap();
      Ok(())
    })
    .await
    .unwrap();
}

pub(super) fn mock_healthy_agent(state: &crate::state::AppState) {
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
      AgentOp::PortChecks { checks } => {
        json!(vec![true; checks.len()])
      }
      AgentOp::HttpCheck(job) => {
        let found = job.keyword.as_ref().map(|_| true);
        json!({ "status": 200, "ms": 4, "found": found })
      }
      AgentOp::Probe { targets } => {
        json!(vec![true; targets.len()])
      }
      _ => return Err(ApiError::internal("测试不处理此操作")),
    })
  });
  state.hub.enable_mock_service_checks("s1");
}

pub(super) fn local_dns_options(
  allow_gate_http: bool,
) -> VerifyOptions {
  VerifyOptions {
    dns_override: Some(Arc::new(|_| {
      Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    })),
    timeout_override: None,
    allow_loopback_gate_http: allow_gate_http,
    external_cancel: None,
  }
}

async fn read_http_request(
  stream: &mut tokio::net::TcpStream,
) -> (String, bool) {
  let mut buf = Vec::new();
  while !buf.ends_with(b"\r\n\r\n") && buf.len() < 16 * 1024 {
    let mut byte = [0u8; 1];
    if stream.read_exact(&mut byte).await.is_err() {
      break;
    }
    buf.push(byte[0]);
  }
  let raw = String::from_utf8_lossy(&buf);
  let path = raw
    .lines()
    .next()
    .and_then(|line| line.split_whitespace().nth(1))
    .unwrap_or("/")
    .to_string();
  let has_cookie = raw.lines().any(|line| {
    let lower = line.to_ascii_lowercase();
    lower.starts_with("cookie:") && line.contains("wharf_gate=")
  });
  (path, has_cookie)
}

pub(super) async fn spawn_http_server(
  handler: impl Fn(String, bool) -> String + Send + Sync + 'static,
) -> u16 {
  let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let handler = Arc::new(handler);
  tokio::spawn(async move {
    loop {
      let Ok((mut stream, _)) = listener.accept().await else {
        break;
      };
      let handler = handler.clone();
      tokio::spawn(async move {
        let (path, has_cookie) = read_http_request(&mut stream).await;
        let resp = handler(path, has_cookie);
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
      });
    }
  });
  port
}

#[tokio::test]
async fn verify_all_pass_with_gate_penetration_and_path_keyword() {
  let state = crate::rules::tests::test_state();
  seed_gate_key(&state).await;
  mock_healthy_agent(&state);

  let port = spawn_http_server(|path, has_cookie| match path.as_str() {
    "/public" => {
      if has_cookie {
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
          .into()
      } else {
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npublic-ok".into()
      }
    }
    "/" if !has_cookie => {
      "HTTP/1.1 302 Found\r\nLocation: https://wharf.example.test/gate/login?rd=%2F\r\nContent-Length: 0\r\n\r\n"
        .into()
    }
    "/" => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhome".into(),
    "/health" if has_cookie => {
      "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nstatus=ok".into()
    }
    _ => "HTTP/1.1 302 Found\r\nLocation: https://wharf.example.test/gate/login\r\nContent-Length: 0\r\n\r\n"
      .into(),
  })
  .await;

  let snap = build_fixture(port, true);
  let req = VerifyRequest {
    target: "demo-api".into(),
    checks: vec![
      VerifyPathCheck {
        path: "/health".into(),
        status: Some(200),
        keyword: Some("ok".into()),
        port: None,
      },
      VerifyPathCheck {
        path: "/public".into(),
        status: Some(200),
        keyword: Some("public-ok".into()),
        port: None,
      },
    ],
    timeout_secs: Some(15),
  };

  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    req,
    local_dns_options(true),
  )
  .await
  .unwrap();

  assert!(report.ok, "unexpected report: {report:#?}");
  assert!(!report.timed_out);
  assert_eq!(report.summary.failed, 0);
  assert!(report.rollback_command.is_none());
  for layer in [
    "container",
    "port",
    "monitor",
    "gateway",
    "link",
    "dns",
    "gate",
    "http",
    "path",
  ] {
    assert!(
      report.items.iter().any(
        |i| i.layer == layer && i.status == VerifyItemStatus::Pass
      ),
      "missing pass for layer {layer} in {:#?}",
      report.items
    );
  }
}

#[tokio::test]
async fn verify_catches_gate_redirect_masking_backend_failure() {
  let state = crate::rules::tests::test_state();
  seed_gate_key(&state).await;
  insert_rollback_history(&state).await;
  mock_healthy_agent(&state);

  // 场景 A：未登录被门禁 302 拦截，但穿透门禁后后端返回 502。
  let port_a = spawn_http_server(|_, has_cookie| {
    if !has_cookie {
      "HTTP/1.1 302 Found\r\nLocation: https://wharf.example.test/gate/login?rd=%2F\r\nContent-Length: 0\r\n\r\n"
        .into()
    } else {
      "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".into()
    }
  })
  .await;
  let snap_a = build_fixture(port_a, true);
  let report_a = run_verify(
    &state,
    &snap_a,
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
  assert!(!report_a.ok);
  assert!(
    report_a.items.iter().any(
      |i| i.layer == "gate" && i.status == VerifyItemStatus::Pass
    )
  );
  assert!(report_a.items.iter().any(|i| i.layer == "http"
    && i.status == VerifyItemStatus::Fail
    && i.detail.contains("502")));
  assert!(report_a.items.iter().any(|i| i.layer == "path"
    && i.status == VerifyItemStatus::Fail
    && i.detail.contains("502")));
  assert_eq!(
    report_a.rollback_command.as_deref(),
    Some("wharf service rollback demo-api --to 11 --apply")
  );

  // 场景 B：即使带上探测凭证门禁仍返回 302 /gate/login（即便未指定 --status 也不得按 3xx 算通过）。
  let port_b = spawn_http_server(|_, _| {
    "HTTP/1.1 302 Found\r\nLocation: https://wharf.example.test/gate/login?rd=%2F\r\nContent-Length: 0\r\n\r\n"
      .into()
  })
  .await;
  let snap_b = build_fixture(port_b, true);
  let report_b = run_verify(
    &state,
    &snap_b,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![VerifyPathCheck {
        path: "/health".into(),
        status: None,
        keyword: None,
        port: None,
      }],
      timeout_secs: Some(15),
    },
    local_dns_options(true),
  )
  .await
  .unwrap();
  assert!(!report_b.ok);
  assert!(report_b.items.iter().any(|i| i.layer == "http"
    && i.status == VerifyItemStatus::Fail
    && i.detail.contains("门禁")));
  assert!(report_b.items.iter().any(|i| i.layer == "path"
    && i.status == VerifyItemStatus::Fail
    && i.detail.contains("门禁")));
}

#[tokio::test]
async fn verify_fails_on_keyword_mismatch_caps_body_no_leak_and_no_external_redirect()
 {
  let state = crate::rules::tests::test_state();
  mock_healthy_agent(&state);

  // 外部陷阱服务：重定向目标绝不能被跟随访问。
  let trap_hit = Arc::new(AtomicBool::new(false));
  let trap_hit_srv = trap_hit.clone();
  let trap_listener =
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
  let trap_port = trap_listener.local_addr().unwrap().port();
  tokio::spawn(async move {
    if let Ok((mut stream, _)) = trap_listener.accept().await {
      trap_hit_srv.store(true, Ordering::SeqCst);
      let _ = stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await;
    }
  });

  let big_body = format!("{}late-ok", "a".repeat(70 * 1024));
  let port = spawn_http_server(move |path, _| match path.as_str() {
    "/" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
    "/bad-kw" => {
      let body = "TOP_SECRET_CRED_XYZ wrong body";
      format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
      )
    }
    "/big-body" => format!(
      "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big_body}",
      big_body.len()
    ),
    "/ext-redir" => format!(
      "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{trap_port}/steal?token=LEAK_ME_999\r\nContent-Length: 0\r\n\r\n"
    ),
    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
  })
  .await;

  let snap = build_fixture(port, false);
  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![
        VerifyPathCheck {
          path: "/bad-kw".into(),
          status: Some(200),
          keyword: Some("ok".into()),
          port: None,
        },
        VerifyPathCheck {
          path: "/big-body".into(),
          status: Some(200),
          keyword: Some("late-ok".into()),
          port: None,
        },
        VerifyPathCheck {
          path: "/ext-redir".into(),
          status: None,
          keyword: None,
          port: None,
        },
      ],
      timeout_secs: Some(15),
    },
    local_dns_options(false),
  )
  .await
  .unwrap();

  assert!(!report.ok);
  assert!(!trap_hit.load(Ordering::SeqCst));
  let paths: Vec<_> =
    report.items.iter().filter(|i| i.layer == "path").collect();
  assert_eq!(paths.len(), 3);
  assert_eq!(paths[0].status, VerifyItemStatus::Fail);
  assert!(paths[0].detail.contains("ok"));
  assert_eq!(paths[1].status, VerifyItemStatus::Fail);
  assert!(paths[1].detail.contains("64 KiB"));
  assert_eq!(paths[2].status, VerifyItemStatus::Fail);
  assert!(paths[2].detail.contains("127.0.0.1"));

  let serialized = serde_json::to_string(&report).unwrap();
  assert!(!serialized.contains("TOP_SECRET_CRED_XYZ"));
  assert!(!serialized.contains("wrong body"));
  assert!(!serialized.contains("LEAK_ME_999"));
}

#[tokio::test]
async fn verify_enforces_timeout_and_cancellation() {
  let state = crate::rules::tests::test_state();
  mock_healthy_agent(&state);

  // 慢响应服务：永远不回复响应头，触发总时长超时和取消。
  let slow_listener =
    TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
  let slow_port = slow_listener.local_addr().unwrap().port();
  tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = slow_listener.accept().await else {
        break;
      };
      tokio::spawn(async move {
        let _hold = stream;
        tokio::time::sleep(Duration::from_secs(30)).await;
      });
    }
  });

  let snap = build_fixture(slow_port, false);
  let mut opts = local_dns_options(false);
  opts.timeout_override = Some(Duration::from_millis(250));
  let report = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![],
      timeout_secs: Some(1),
    },
    opts,
  )
  .await
  .unwrap();
  assert!(!report.ok);
  assert!(report.timed_out);
  assert!(report.items.iter().any(
    |i| i.layer == "timeout" && i.status == VerifyItemStatus::Fail
  ));

  // 外部取消立即中断并返回 Cancelled。
  let cancel = CancellationToken::new();
  let trigger = cancel.clone();
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_millis(80)).await;
    trigger.cancel();
  });
  let mut cancel_opts = local_dns_options(false);
  cancel_opts.external_cancel = Some(cancel);
  let err = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "app.example.test".into(),
      checks: vec![],
      timeout_secs: Some(10),
    },
    cancel_opts,
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Cancelled);
}

#[tokio::test]
async fn verify_ssrf_scoped_token_and_indeterminate_never_passes() {
  // 1. SSRF 规则：云元数据、链路本地、公网解析到私网/回环一律拒绝。
  for blocked in [
    "169.254.169.254",
    "100.100.100.200",
    "0.0.0.0",
    "127.0.0.1",
    "10.0.0.8",
  ] {
    let ip: IpAddr = blocked.parse().unwrap();
    assert!(
      validate_probe_ips(&[ip], false, &[]).is_err(),
      "{blocked} should be blocked"
    );
  }
  assert!(
    validate_probe_ips(
      &["198.51.101.10".parse().unwrap()],
      false,
      &[]
    )
    .is_ok()
  );
  // 内网和自签路由只允许 allowed_gateway_ips，不再放行整段私网。
  assert!(
    validate_probe_ips(&["100.64.0.9".parse().unwrap()], true, &[])
      .is_err()
  );
  assert!(
    validate_probe_ips(
      &["100.64.0.9".parse().unwrap()],
      true,
      &["100.64.0.9".parse().unwrap()],
    )
    .is_ok()
  );
  assert!(
    validate_probe_ips(&["127.0.0.1".parse().unwrap()], true, &[])
      .is_err()
  );
  assert!(path_in_skip_paths("/health", &["/health".into()]));
  assert!(path_in_skip_paths("/health/live", &["/health".into()]));
  assert!(!path_in_skip_paths("/healthz", &["/health".into()]));
  assert!(!path_in_skip_paths("/", &["/".into()]));
  assert_eq!(
    external_redirect_host(
      "app.example.test",
      "https://evil.example.test/x?secret=1"
    )
    .as_deref(),
    Some("evil.example.test")
  );
  assert_eq!(
    external_redirect_host("app.example.test", "/login"),
    None
  );

  // 2. 未登记域名拒绝（NotFound），受限令牌隔离（Forbidden）。
  let state = crate::rules::tests::test_state();
  let snap = build_fixture(8080, false);
  let not_found = run_verify(
    &state,
    &snap,
    &read_auth(None),
    VerifyRequest {
      target: "unregistered.example.test".into(),
      ..Default::default()
    },
    local_dns_options(false),
  )
  .await
  .unwrap_err();
  assert_eq!(not_found.code, ErrorCode::NotFound);

  let scoped = read_auth(Some(BTreeSet::from(["other-svc".into()])));
  for target in
    ["demo-api", "app.example.test", "unknown.example.test"]
  {
    let err = run_verify(
      &state,
      &snap,
      &scoped,
      VerifyRequest {
        target: target.into(),
        ..Default::default()
      },
      local_dns_options(false),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden, "{target}");
  }

  // 3. 无法判断不能算通过：容器健康检查 starting + agent 未开启 service_checks。
  state.hub.mock_agent("s1", false, |op| {
    Ok(match op {
      AgentOp::ProjectStatus { .. } => json!([
        {
          "project": "demo-api",
          "containers": [{
            "name": "demo-api-1",
            "service": "demo-api",
            "state": "running",
            "status": "Up 5 seconds (health: starting)",
            "health": "starting"
          }]
        },
        {
          "project": "wharf-gw-entry",
          "containers": [{
            "name": "gw-entry-1",
            "service": "caddy",
            "state": "running"
          }]
        }
      ]),
      AgentOp::HttpCheck(_) => {
        json!({ "status": 200, "ms": 3, "found": true })
      }
      AgentOp::Probe { targets } => json!(vec![true; targets.len()]),
      _ => return Err(ApiError::internal("unexpected")),
    })
  });
  let mut snap_no_route = build_fixture(8080, false);
  snap_no_route.world.routes.clear();
  let report = run_verify(
    &state,
    &snap_no_route,
    &read_auth(None),
    VerifyRequest {
      target: "demo-api".into(),
      ..Default::default()
    },
    local_dns_options(false),
  )
  .await
  .unwrap();
  assert!(!report.ok);
  assert!(report.items.iter().any(|i| i.layer == "container"
    && i.status == VerifyItemStatus::Fail
    && i.detail.contains("尚未就绪")));
  assert!(report.items.iter().any(|i| i.layer == "port"
    && i.status == VerifyItemStatus::Fail
    && i.detail.contains("agent 版本旧")));
}
