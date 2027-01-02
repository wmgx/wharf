use super::*;
use crate::{
  cloud::{
    connect,
    gcp_test_support::{EndpointGuard, serve_fake},
  },
  world::{GatewayRow, RouteRow, ServerRow, World},
};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use wharf_api_types::agent::AgentReport;
use wharf_providers::{
  BoxFut, DnsProvider, DnsRecordSpec, Owner, ProviderError,
  RemoteRecord, dns_canonical,
};

#[derive(Clone)]
struct ReadOnlyDns;

impl DnsProvider for ReadOnlyDns {
  fn capabilities(&self) -> wharf_providers::DnsCapabilities {
    wharf_providers::DnsCapabilities::CLOUDFLARE
  }

  fn validate(
    &self,
    _: &str,
    _: &DnsRecordSpec,
  ) -> Result<(), ProviderError> {
    Ok(())
  }

  fn list<'a>(
    &'a self,
    host: &'a str,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      if host == "app.example.test" {
        return Ok(vec![RemoteRecord {
          remote_id: "r1".into(),
          scope: "z1".into(),
          canonical: dns_canonical("A", "203.0.113.10", 1, false),
          marker: Some("wharf:rt_app".into()),
        }]);
      }
      if host == "l4.example.test" {
        return Ok(vec![RemoteRecord {
          remote_id: "r2".into(),
          scope: "z1".into(),
          canonical: dns_canonical("A", "203.0.113.10", 1, false),
          marker: Some("wharf:l4:l4.example.test".into()),
        }]);
      }
      if host == "app-public.example.test" {
        return Ok(vec![RemoteRecord {
          remote_id: "r3".into(),
          scope: "z1".into(),
          canonical: dns_canonical("A", "93.184.216.1", 1, false),
          marker: Some("wharf:rt_pub".into()),
        }]);
      }
      Ok(vec![])
    })
  }

  fn upsert<'a>(
    &'a self,
    _: &'a str,
    _: &'a DnsRecordSpec,
    _: &'a Owner,
    _: Option<&'a RemoteRecord>,
  ) -> BoxFut<'a, RemoteRecord> {
    panic!("开机后 IP 变化不得自动执行 DNS 修改");
  }

  fn delete<'a>(
    &'a self,
    _: &'a str,
    _: &'a str,
    _: Option<&'a Owner>,
  ) -> BoxFut<'a, ()> {
    panic!("开机后 IP 变化不得自动删除 DNS");
  }
}

fn gcp_agent_report(public_ip: &str) -> AgentReport {
  AgentReport {
    gcp: Some(GcpIdentity {
      project: "proj-a".into(),
      zone: "us-west1-a".into(),
      id: "1001".into(),
    }),
    gcp_project_number: Some("123456789012".into()),
    version: "1.0.0".into(),
    hostname: "vm-s1".into(),
    os: "linux".into(),
    arch: "amd64".into(),
    public_ip: Some(public_ip.into()),
    data_dir: "/var/lib/wharf".into(),
    ..Default::default()
  }
}

async fn setup_gcp_server(
  state: &AppState,
  core_server: &str,
  public_ip: &str,
) {
  setup_gcp_server_route(
    state,
    core_server,
    public_ip,
    "app.example.test",
    "rt_app",
    "cf-gcp-pwr",
    "r1",
  )
  .await;
}

async fn setup_gcp_server_route(
  state: &AppState,
  core_server: &str,
  public_ip: &str,
  host: &str,
  route_id: &str,
  dns_account: &str,
  remote_id: &str,
) {
  let mut world = World::default();
  for name in ["s1", "core-node"] {
    world.servers.insert(
      name.into(),
      ServerRow {
        settings: serde_json::from_value(json!({})).unwrap(),
        version: 1,
      },
    );
  }
  world.gateways.insert(
    "gw".into(),
    GatewayRow {
      spec: serde_json::from_value(
        json!({"server":"s1","kind":"caddy"}),
      )
      .unwrap(),
      version: 1,
    },
  );
  world.routes.insert(
    host.into(),
    RouteRow {
      id: route_id.into(),
      spec: serde_json::from_value(json!({
        "hostname": host, "gateway": "gw", "upstream": "127.0.0.1:8080"
      }))
      .unwrap(),
      version: 1,
    },
  );
  let writes = world.writes_from(&World::default());
  let core_name = core_server.to_owned();
  let core_key = if core_server == "s1" {
    "pk1"
  } else {
    "pk-core"
  };
  let report =
    serde_json::to_string(&gcp_agent_report(public_ip)).unwrap();
  let host_owned = host.to_owned();
  let route_owned = route_id.to_owned();
  let acct_owned = dns_account.to_owned();
  let remote_owned = remote_id.to_owned();
  state
    .db
    .call(move |c| {
      for w in writes {
        db::apply_write(c, &w)?;
      }
      c.execute(
        "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('s1', 'pk1', ?1, 100)",
        [report],
      )
      .map_err(db::sql_err)?;
      c.execute(
        "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('core-node', 'pk-core', NULL, 100)",
        [],
      )
      .map_err(db::sql_err)?;
      db::set_setting(c, crate::core_node::SERVER_KEY, Some(&core_name))?;
      db::set_setting(c, crate::core_node::PUBKEY_KEY, Some(core_key))?;
      c.execute(
        r#"INSERT INTO accounts (name,kind,token,zones,warnings,updated_at) VALUES (?1,'cloudflare','','["example.test"]','[]',0)"#,
        [&acct_owned],
      )
      .map_err(db::sql_err)?;
      db::add_owned(
        c,
        &db::OwnedRecord {
          route_id: route_owned,
          hostname: host_owned,
          account: acct_owned,
          scope: "z1".into(),
          remote_id: remote_owned,
        },
      )
    })
    .await
    .unwrap();
  let token = json!({
    "type": "wharf_federation",
    "project_id": "proj-a",
    "project_number": "123456789012"
  })
  .to_string();
  state
    .db
    .call_credentials(move |c, key| {
      key.put_account(
        c,
        db::AccountRow {
          display_name: None,
          name: "gcp-proj-a".into(),
          kind: "gcp".into(),
          token,
          zones: vec![],
          warnings: vec![],
          updated_at: 10,
        },
      )
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn gcp_power_stop_warns_ephemeral_and_start_generates_dns_plan_only()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let _dns = crate::snapshot::test_dns::register(
    "cloudflare",
    "cf-gcp-pwr",
    "",
    ReadOnlyDns,
  );
  let state = crate::rules::tests::test_state();
  setup_gcp_server(&state, "core-node", "203.0.113.10").await;

  let vm_status = Arc::new(Mutex::new((
    "RUNNING".to_string(),
    Some("203.0.113.10".to_string()),
  )));
  let vm_srv = vm_status.clone();
  let start_posts = Arc::new(AtomicUsize::new(0));
  let start_srv = start_posts.clone();
  type SeenReport = Option<(Option<IpAddr>, bool)>;
  let report_seen: Arc<Mutex<SeenReport>> =
    Arc::new(Mutex::new(None));
  let report_cb = report_seen.clone();
  let (base, handle) = serve_fake(move |method, path, _| {
    if path.contains(":testIamPermissions") {
      return (
        200,
        json!({"permissions": CloudPoint::Power.gcp_check_permissions()}),
      );
    }
    if method == "GET" && path.contains("/regions/us-west1/addresses")
    {
      return (200, json!({"items": []}));
    }
    if method == "GET"
      && path.contains("/zones/us-west1-a/instances/1001")
    {
      let (st, ip) = vm_srv.lock().unwrap().clone();
      let ac = match ip {
        Some(addr) => json!([{"name":"External NAT","type":"ONE_TO_ONE_NAT","natIP":addr,"networkTier":"PREMIUM"}]),
        None => json!([{"name":"External NAT","type":"ONE_TO_ONE_NAT","networkTier":"PREMIUM"}]),
      };
      return (
        200,
        json!({
          "id": "1001",
          "name": "vm-s1",
          "zone": "zones/us-west1-a",
          "status": st,
          "lastStartTimestamp": "2027-01-01T00:00:00.000Z",
          "networkInterfaces": [{"name":"nic0","network":"projects/proj-a/global/networks/default","accessConfigs":ac}]
        }),
      );
    }
    if method == "POST"
      && path.contains("/zones/us-west1-a/instances/vm-s1/start")
    {
      start_srv.fetch_add(1, Ordering::SeqCst);
      *vm_srv.lock().unwrap() =
        ("RUNNING".into(), Some("203.0.113.99".into()));
      return (
        200,
        json!({"name": "op-start-1", "status": "RUNNING"}),
      );
    }
    if method == "GET"
      && path.ends_with("/zones/us-west1-a/operations/op-start-1")
    {
      return (200, json!({"name": "op-start-1", "status": "DONE"}));
    }
    (404, json!({}))
  })
  .await;
  let _ep = EndpointGuard::set(base);

  // 1. 临时公网 IP 关机时必须预警。
  let stop_plan =
    super::super::plan(&state, "s1".into(), PowerAction::Stop, None)
      .await
      .unwrap();
  assert!(
    stop_plan
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("临时地址") && w.contains("DNS 修正计划"))
  );

  // 2. 开机后 Agent 上报真实 Report（含新公网 IP）：不触发 public_ip_follow，只生成待确认 DNS 修正计划。
  *vm_status.lock().unwrap() = ("TERMINATED".into(), None);
  let start_plan =
    super::super::plan(&state, "s1".into(), PowerAction::Start, None)
      .await
      .unwrap();
  let Step::Cloud { operation } = &start_plan.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Power(power) = &operation.change else {
    panic!("应生成 Power 动作");
  };
  let snap = snapshot::load(&state.db).await.unwrap();
  let logs = Arc::new(Mutex::new(Vec::<String>::new()));
  let logs_cb = logs.clone();
  let state_agent = state.clone();
  let logs_watch = logs.clone();
  let agent_task = tokio::spawn(async move {
    // 等到 wait_gcp 进入等待 Agent 重连阶段后，按 hub.rs 真实路径上报含新 IP 的 Report。
    loop {
      let waiting = logs_watch
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.contains("等待 Agent 重新连接"));
      if waiting {
        break;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let locked_during_power =
      state_agent.locks.key_locked("power", "s1");
    let (_, prev_ip) = crate::report_guard::record_report_if(
      &state_agent.db,
      "s1",
      "pk1",
      gcp_agent_report("203.0.113.99"),
      |_| true,
    )
    .await
    .unwrap();
    if let Some(old) = prev_ip {
      crate::public_ip_follow::changed(
        state_agent.clone(),
        "s1".into(),
        old,
        "203.0.113.99".parse().unwrap(),
      );
    }
    // 再模拟极端抢跑：即便 old != new，电源锁期间也必须抑制 public_ip_follow。
    crate::public_ip_follow::changed(
      state_agent.clone(),
      "s1".into(),
      "203.0.113.10".parse().unwrap(),
      "203.0.113.99".parse().unwrap(),
    );
    *report_cb.lock().unwrap() = Some((prev_ip, locked_during_power));
    state_agent.hub.mock_agent("s1", false, |_| Ok(json!(null)));
  });

  super::super::run(
    &state,
    &snap,
    "run_start",
    operation,
    power,
    Arc::new(move |line| logs_cb.lock().unwrap().push(line)),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  agent_task.await.unwrap();
  tokio::time::sleep(Duration::from_millis(80)).await;
  assert_eq!(start_posts.load(Ordering::SeqCst), 1);
  // 旧代码在等待 Agent 重连之后才更新 report，会看到 old == 203.0.113.10 且未抑制 public_ip_follow。
  let (prev_ip, locked_during_power) =
    report_seen.lock().unwrap().unwrap();
  assert_eq!(prev_ip, Some("203.0.113.99".parse().unwrap()));
  assert!(locked_during_power);
  // 电源操作结束后锁已释放，不影响后续正常的 public_ip_follow。
  assert!(!state.locks.key_locked("power", "s1"));

  // 核对已生成待确认 DNS 修正计划，且没有任何执行记录。
  let (plans, runs): (Vec<(String, String)>, usize) = state
    .db
    .call(|c| {
      let mut st = c
        .prepare("SELECT status, body FROM plans")
        .map_err(db::sql_err)?;
      let rows = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(db::sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db::sql_err)?;
      let runs: i64 = c
        .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
        .map_err(db::sql_err)?;
      Ok((rows, runs as usize))
    })
    .await
    .unwrap();
  assert_eq!(runs, 0);
  assert_eq!(plans.len(), 1);
  assert_eq!(plans[0].0, "pending");
  assert!(plans[0].1.contains("203.0.113.99"));
  assert!(
    logs
      .lock()
      .unwrap()
      .iter()
      .any(|l| l.contains("已生成 DNS 修正计划")
        && l.contains("未自动执行"))
  );

  // 3. 中断恢复只轮询已记录的 Operation 并回读实例，不重复提交 POST。
  let saved = Pending {
    power: (**power).clone(),
    deadline_ms: db::now_ms() + LIMIT_MS,
    boot: None,
    operation: Some("op-start-1".into()),
  };
  save_pending(&state, "run_resume", &saved).await.unwrap();
  super::super::resume(
    &state,
    "run_resume",
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert_eq!(start_posts.load(Ordering::SeqCst), 1);

  handle.abort();
}

#[tokio::test]
async fn gcp_power_dns_plan_includes_layer4_tls_host() {
  let _dns = crate::snapshot::test_dns::register(
    "cloudflare",
    "cf-gcp-l4",
    "",
    ReadOnlyDns,
  );
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: serde_json::from_value(json!({})).unwrap(),
      version: 1,
    },
  );
  world.gateways.insert(
    "gw".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "server": "s1",
        "kind": "caddy",
        "layer4": [{"listen": 8443, "upstream": "127.0.0.1:9443", "tls_host": "l4.example.test"}]
      }))
      .unwrap(),
      version: 1,
    },
  );
  let writes = world.writes_from(&World::default());
  let report =
    serde_json::to_string(&gcp_agent_report("203.0.113.99")).unwrap();
  state
    .db
    .call(move |c| {
      for w in writes {
        db::apply_write(c, &w)?;
      }
      c.execute(
        "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('s1', 'pk1', ?1, 100)",
        [report],
      )
      .map_err(db::sql_err)?;
      c.execute(
        r#"INSERT INTO accounts (name,kind,token,zones,warnings,updated_at) VALUES ('cf-gcp-l4','cloudflare','','["example.test"]','[]',0)"#,
        [],
      )
      .map_err(db::sql_err)?;
      db::add_owned(
        c,
        &db::OwnedRecord {
          route_id: "l4:l4.example.test".into(),
          hostname: "l4.example.test".into(),
          account: "cf-gcp-l4".into(),
          scope: "z1".into(),
          remote_id: "r2".into(),
        },
      )
    })
    .await
    .unwrap();

  let planned =
    planner::plan_server_dns(&state, "s1", "layer4 dns check")
      .await
      .unwrap()
      .expect("应为 layer4 tls_host 生成 DNS 修正计划");
  assert!(
    planned
      .plan
      .items
      .iter()
      .any(|item| item.address.contains("l4.example.test"))
  );
}

#[tokio::test]
async fn gcp_power_forbids_core_stop_and_insufficient_permission() {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let (base, handle) = serve_fake(|_, path, _| {
    if path.contains(":testIamPermissions") {
      return (
        200,
        json!({"permissions": CloudPoint::Firewall.gcp_check_permissions()}),
      );
    }
    (200, json!({}))
  })
  .await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_gcp_server(&state, "s1", "203.0.113.10").await;

  // 控制面所在机器禁止关机。
  let stop_err =
    super::super::plan(&state, "s1".into(), PowerAction::Stop, None)
      .await
      .err()
      .unwrap();
  assert_eq!(stop_err.code, ErrorCode::Forbidden);
  assert!(stop_err.message.contains("Google Cloud 控制台"));

  // 缺开关机点位时报错，并在 hint 中保留已有的 firewall 点位。
  let reboot_err = super::super::plan(
    &state,
    "s1".into(),
    PowerAction::Reboot,
    None,
  )
  .await
  .err()
  .unwrap();
  assert_eq!(reboot_err.code, ErrorCode::Forbidden);
  assert!(reboot_err.message.contains("开关机"));
  assert!(reboot_err.hint.as_deref().is_some_and(|h| h.contains(
    "wharf ops account connect gcp --server s1 --allow power,firewall --wait"
  )));
  assert_eq!(
    reboot_err.details.as_ref().unwrap()["missing_points"],
    json!(["power"])
  );

  handle.abort();
}

#[path = "gcp_hold_tests.rs"]
mod hold_tests;
