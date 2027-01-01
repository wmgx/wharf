use super::*;
use crate::cloud::power;
use wharf_api_types::view::Perm;

#[tokio::test]
async fn gcp_power_cancel_timeout_and_startup_hold_generate_dns_plan_without_auto_apply()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let _dns = crate::snapshot::test_dns::register(
    "cloudflare",
    "cf-gcp-hold",
    "",
    ReadOnlyDns,
  );
  let old_ip: IpAddr = "93.184.216.1".parse().unwrap();
  let new_ip: IpAddr = "93.184.216.2".parse().unwrap();
  assert!(
    wharf_api_types::net_probe::is_public(old_ip)
      && wharf_api_types::net_probe::is_public(new_ip)
  );

  let state = crate::rules::tests::test_state();
  setup_gcp_server_route(
    &state,
    "core-node",
    "93.184.216.1",
    "app-public.example.test",
    "rt_pub",
    "cf-gcp-hold",
    "r3",
  )
  .await;

  let post_notify = Arc::new(tokio::sync::Notify::new());
  let notify_srv = post_notify.clone();
  let (base, handle) = serve_fake(move |method, path, _| {
    if path.contains(":testIamPermissions") {
      return (
        200,
        json!({"permissions": connect::GCP_POWER_PERMS}),
      );
    }
    if method == "GET" && path.contains("/aggregated/instances") {
      return (
        200,
        json!({"items": {"zones/us-west1-a": {"instances": [{
          "id": "1001",
          "name": "vm-s1",
          "zone": "zones/us-west1-a",
          "status": "TERMINATED",
          "lastStartTimestamp": "2027-01-01T00:00:00.000Z",
          "networkInterfaces": [{"name":"nic0","network":"projects/proj-a/global/networks/default","accessConfigs":[]}]
        }]}}}),
      );
    }
    if method == "GET"
      && path.contains("/zones/us-west1-a/instances/1001")
    {
      return (
        200,
        json!({
          "id": "1001",
          "name": "vm-s1",
          "zone": "zones/us-west1-a",
          "status": "TERMINATED",
          "lastStartTimestamp": "2027-01-01T00:00:00.000Z",
          "networkInterfaces": [{"name":"nic0","network":"projects/proj-a/global/networks/default","accessConfigs":[]}]
        }),
      );
    }
    if method == "POST"
      && path.contains("/zones/us-west1-a/instances/vm-s1/start")
    {
      notify_srv.notify_one();
      return (
        200,
        json!({"name": "op-hold-1", "status": "RUNNING"}),
      );
    }
    if method == "GET"
      && path.ends_with("/zones/us-west1-a/operations/op-hold-1")
    {
      return (
        200,
        json!({"name": "op-hold-1", "status": "RUNNING"}),
      );
    }
    (404, json!({}))
  })
  .await;
  let _ep = EndpointGuard::set(base);

  // 1. 经真实 apply::start 提交开机后取消：锁与 cloud.power.* 清理后，持久化 dns_hold 仍须保留。
  let start_plan =
    power::plan(&state, "s1".into(), PowerAction::Start, None)
      .await
      .unwrap();
  let Step::Cloud { operation } = &start_plan.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Power(p) = &operation.change else {
    panic!("应生成 Power 动作");
  };
  let saved_power = (**p).clone();
  crate::planner::save(&state, &start_plan).await.unwrap();
  let auth = crate::auth::Auth {
    name: "admin-test".into(),
    perms: BTreeSet::from([Perm::Admin, Perm::Apply, Perm::Read]),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  };
  let resp = crate::apply::start(
    state.clone(),
    wharf_api_types::plan::ApplyRequest {
      plan_id: start_plan.plan.plan_id.clone(),
      confirm: start_plan.plan.needs_confirm.clone(),
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &auth.perms,
    Some((&auth, "127.0.0.1".into())),
  )
  .await
  .unwrap();
  post_notify.notified().await;
  assert!(state.runs.cancel(&resp.run_id));
  for _ in 0..300 {
    if !state.runs.is_active(&resp.run_id)
      && let Ok(r) =
        crate::apply::load_run(&state, &resp.run_id).await
      && r.status.finished()
    {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  tokio::time::sleep(Duration::from_millis(20)).await;
  assert!(!state.locks.key_locked("power", "s1"));
  assert!(
    state
      .db
      .call(|c| power::load_dns_hold_in(c, "s1"))
      .await
      .unwrap()
      .is_some(),
    "电源操作取消后必须保留持久化 DNS 抑制标记"
  );

  // 2. 随后 VM 启动完成，Agent 上报新公网 IP（93.184.216.2）：
  // 须拦截 public_ip_follow（否则 ReadOnlyDns::upsert 会 panic），改为生成待确认 DNS 计划并清除标记。
  let (_, prev) = crate::report_guard::record_report_if(
    &state.db,
    "s1",
    "pk1",
    gcp_agent_report("93.184.216.2"),
    |_| true,
  )
  .await
  .unwrap();
  assert_eq!(prev, Some(old_ip));
  let runs_before: i64 = state
    .db
    .call(|c| {
      c.query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
        .map_err(db::sql_err)
    })
    .await
    .unwrap();
  crate::public_ip_follow::handle(&state, "s1", old_ip, new_ip)
    .await
    .unwrap();
  let (pending_plans, runs_after): (Vec<String>, i64) = state
    .db
    .call(|c| {
      let mut st = c
        .prepare("SELECT body FROM plans WHERE status = 'pending'")
        .map_err(db::sql_err)?;
      let rows = st
        .query_map([], |r| r.get(0))
        .map_err(db::sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db::sql_err)?;
      let runs: i64 = c
        .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
        .map_err(db::sql_err)?;
      Ok((rows, runs))
    })
    .await
    .unwrap();
  assert_eq!(runs_after, runs_before);
  assert_eq!(pending_plans.len(), 1);
  assert!(pending_plans[0].contains("93.184.216.2"));
  assert!(
    state
      .db
      .call(|c| power::load_dns_hold_in(c, "s1"))
      .await
      .unwrap()
      .is_none(),
    "生成待确认 DNS 计划后应清除抑制标记"
  );

  // 3. 控制面启动初期未完结 cloud.power.* 记录存在时：未持锁且无 dns_hold 也拦住自动改 DNS，只生成待确认计划。
  let pending_startup = Pending {
    power: saved_power,
    deadline_ms: db::now_ms() + LIMIT_MS,
    boot: None,
    operation: Some("op-hold-1".into()),
  };
  save_pending(&state, "run_startup_hold", &pending_startup)
    .await
    .unwrap();
  crate::public_ip_follow::handle(&state, "s1", old_ip, new_ip)
    .await
    .unwrap();
  let (pending_after_startup, runs_after_startup): (i64, i64) = state
    .db
    .call(|c| {
      let plans: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM plans WHERE status = 'pending'",
          [],
          |r| r.get(0),
        )
        .map_err(db::sql_err)?;
      let runs: i64 = c
        .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
        .map_err(db::sql_err)?;
      Ok((plans, runs))
    })
    .await
    .unwrap();
  assert_eq!(runs_after_startup, runs_before);
  assert_eq!(pending_after_startup, 2);

  state
    .db
    .call(|c| power::set_dns_hold_in(c, "s1", db::now_ms()))
    .await
    .unwrap();
  power::clear_dns_hold_if_idle(&state, "s1").await;
  assert!(
    state
      .db
      .call(|c| power::load_dns_hold_in(c, "s1"))
      .await
      .unwrap()
      .is_some(),
    "有未完结 cloud.power.* 记录时不得清除抑制标记"
  );

  // 未变 IP 且已无未完结电源记录时，Agent 重连清理抑制标记。
  state
    .db
    .call(|c| {
      db::set_setting(c, "cloud.power.run_startup_hold", None)
    })
    .await
    .unwrap();
  power::clear_dns_hold_if_idle(&state, "s1").await;
  assert!(
    state
      .db
      .call(|c| power::load_dns_hold_in(c, "s1"))
      .await
      .unwrap()
      .is_none(),
    "无未完结电源记录且 IP 未变重连后应清除抑制标记"
  );

  handle.abort();
}
