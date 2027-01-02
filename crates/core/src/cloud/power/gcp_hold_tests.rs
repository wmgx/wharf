use super::*;
use crate::cloud::power;
use std::sync::atomic::AtomicBool;
use wharf_api_types::view::Perm;

#[tokio::test]
async fn gcp_power_stop_cancel_keeps_hold_on_old_ip_and_reject_clears_hold()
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
  let reject_op = Arc::new(AtomicBool::new(false));
  let reject_srv = reject_op.clone();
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
      return (
        200,
        json!({
          "id": "1001",
          "name": "vm-s1",
          "zone": "zones/us-west1-a",
          "status": "RUNNING",
          "lastStartTimestamp": "2027-01-01T00:00:00.000Z",
          "networkInterfaces": [{
            "name": "nic0",
            "network": "projects/proj-a/global/networks/default",
            "accessConfigs": [{"name":"External NAT","type":"ONE_TO_ONE_NAT","natIP":"93.184.216.1","networkTier":"PREMIUM"}]
          }]
        }),
      );
    }
    if method == "POST"
      && path.contains("/zones/us-west1-a/instances/vm-s1/stop")
    {
      notify_srv.notify_one();
      return (200, json!({"name": "op-stop-1", "status": "RUNNING"}));
    }
    if method == "GET"
      && path.ends_with("/zones/us-west1-a/operations/op-stop-1")
    {
      if reject_srv.load(Ordering::SeqCst) {
        return (
          200,
          json!({
            "name": "op-stop-1",
            "status": "DONE",
            "error": {"errors": [{"code": "OPERATION_FAILED", "message": "rejected"}]}
          }),
        );
      }
      return (200, json!({"name": "op-stop-1", "status": "RUNNING"}));
    }
    (404, json!({}))
  })
  .await;
  let _ep = EndpointGuard::set(base);

  let auth = crate::auth::Auth {
    name: "admin-test".into(),
    perms: BTreeSet::from([Perm::Admin, Perm::Apply, Perm::Read]),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  };

  // 1. 临时 IP 关机提交后取消：锁与 cloud.power.* 清理后，持久化 dns_hold 必须保留。
  let stop_plan =
    power::plan(&state, "s1".into(), PowerAction::Stop, None)
      .await
      .unwrap();
  let Step::Cloud { operation } = &stop_plan.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Power(p) = &operation.change else {
    panic!("应生成 Power 动作");
  };
  let saved_power = (**p).clone();
  crate::planner::save(&state, &stop_plan).await.unwrap();
  let resp = crate::apply::start(
    state.clone(),
    wharf_api_types::plan::ApplyRequest {
      plan_id: stop_plan.plan.plan_id.clone(),
      confirm: stop_plan.plan.needs_confirm.clone(),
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
    "关机取消后必须保留持久化 DNS 抑制标记"
  );

  // 2. 关机前 Agent 短线重连仍上报旧 IP（93.184.216.1）：不得清除抑制标记。
  let (_, prev_same) = crate::report_guard::record_report_if(
    &state.db,
    "s1",
    "pk1",
    gcp_agent_report("93.184.216.1"),
    |_| true,
  )
  .await
  .unwrap();
  assert_eq!(prev_same, Some(old_ip));
  crate::public_ip_follow::handle(&state, "s1", old_ip, old_ip)
    .await
    .unwrap();
  assert!(
    state
      .db
      .call(|c| power::load_dns_hold_in(c, "s1"))
      .await
      .unwrap()
      .is_some(),
    "旧 IP 重连不得提前清除抑制标记"
  );

  // 3. 随后实例停机再开机换到新 IP（93.184.216.2）：
  // 须拦截 public_ip_follow（否则 ReadOnlyDns::upsert 会 panic），只生成待确认 DNS 计划并清除标记。
  let (_, prev_new) = crate::report_guard::record_report_if(
    &state.db,
    "s1",
    "pk1",
    gcp_agent_report("93.184.216.2"),
    |_| true,
  )
  .await
  .unwrap();
  assert_eq!(prev_new, Some(old_ip));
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

  // 4. wait_operation 明确返回 PROVIDER_REJECTED 时立即清除抑制标记。
  reject_op.store(true, Ordering::SeqCst);
  let snap = snapshot::load(&state.db).await.unwrap();
  let err = power::run(
    &state,
    &snap,
    "run_stop_reject",
    operation,
    &saved_power,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.code, ErrorCode::Provider);
  assert!(
    state
      .db
      .call(|c| power::load_dns_hold_in(c, "s1"))
      .await
      .unwrap()
      .is_none(),
    "wait_operation 明确拒绝（PROVIDER_REJECTED）时应清除抑制标记"
  );
  state
    .db
    .call(|c| db::set_setting(c, "cloud.power.run_stop_reject", None))
    .await
    .unwrap();

  // 5. 控制面启动初期存在未完结 cloud.power.* 记录时：未持锁且无 dns_hold 仍只生成待确认计划。
  let pending_startup = Pending {
    power: saved_power,
    deadline_ms: db::now_ms() + LIMIT_MS,
    boot: None,
    operation: Some("op-stop-1".into()),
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

  handle.abort();
}
