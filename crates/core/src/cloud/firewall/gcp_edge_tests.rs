use super::*;
use crate::cloud::firewall::{gcp_exec, plan as fw_plan};

#[tokio::test]
async fn gcp_firewall_partial_deny_intended_close_and_source_range_rollback()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let legacy_rule = gce_defaults(json!({
    "name": "allow-legacy",
    "network": "projects/proj-a/global/networks/default",
    "direction": "INGRESS",
    "priority": 1000,
    "description": "legacy-no-source",
    "disabled": false,
    "allowed": [{"IPProtocol": "tcp", "ports": ["8080"]}],
    "targetTags": ["web"]
  }));
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Firewall
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([
      ("allow-http".into(), base_http_rule()),
      ("allow-legacy".into(), legacy_rule.clone()),
    ]),
    vec![],
  )));
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base.clone());
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;

  // s2（203.0.113.20）探测 s1:80 时按预期被拒，其余端口正常。
  state.hub.mock_agent("s2", false, |op| {
    let AgentOp::Probe { targets } = op else {
      return Ok(json!(null));
    };
    let res: Vec<bool> =
      targets.iter().map(|t| !t.addr.ends_with(":80")).collect();
    Ok(json!(res))
  });

  // 1. 添加只拒绝 s2（203.0.113.20/32）访问 80 的规则：intended_close 须为 true，观察期不得误回滚。
  let planned = fw_plan(
    &state,
    CloudPlan {
      cloud: CloudAction::Firewall {
        server: "s1".into(),
        group: None,
        rule: None,
        value: Some(FirewallRule {
          proto: "tcp".into(),
          ports: "80".into(),
          source: "203.0.113.20/32".into(),
          policy: "deny".into(),
          description: "block-s2".into(),
          priority: 900,
        }),
      },
      note: None,
    },
  )
  .await
  .unwrap();
  assert!(
    planned
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("ipv4 tcp/80 开放 → 部分开放"))
  );
  let Step::Cloud { operation } = &planned.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Firewall(update) = &operation.change else {
    panic!("应生成 Firewall 动作");
  };
  let snap = snapshot::load(&state.db).await.unwrap();
  let client =
    Session::loopback_for_test("proj-a", &base, "tok").unwrap();
  let id = GcpIdentity {
    project: "proj-a".into(),
    zone: "us-west1-a".into(),
    id: "1001".into(),
  };
  let (_, nic_fws) = client.instance_firewalls(&id).await.unwrap();
  let (analysis, _, _) =
    analyze(&state, &snap, &client, update, &nic_fws)
      .await
      .unwrap();
  let p80 = analysis
    .probes
    .iter()
    .find(|p| p.peer == "s2" && p.addr == "203.0.113.10:80")
    .expect("应包含 s2→s1:80 探测");
  assert!(p80.intended_close);
  let p22 = analysis
    .probes
    .iter()
    .find(|p| p.peer == "s2" && p.addr == "203.0.113.10:22")
    .expect("应包含 s2→s1:22 探测");
  assert!(!p22.intended_close);

  let watching = json!({
    "run": "run_partial_deny",
    "seed": "seed_pd",
    "stage": "Watching",
    "deadline": 0,
    "online": ["s2"],
    "original": [],
    "probes": analysis.probes,
    "update": update,
  })
  .to_string();
  state
    .db
    .call(move |c| {
      db::set_setting(
        c,
        "cloud.firewall.run_partial_deny",
        Some(&watching),
      )
    })
    .await
    .unwrap();
  watch::resume(
    &state,
    "run_partial_deny",
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();

  // 2. 原规则省略 sourceRanges（默认 0.0.0.0/0）：修改后回滚须显式写回 ["0.0.0.0/0"] 并回读确认。
  let m = gcp_rules::prepare(
    std::slice::from_ref(&legacy_rule),
    "projects/proj-a/global/networks/default",
    "proj-a",
    "seed_legacy",
    Some(&legacy_rule),
    Some(&FirewallRule {
      proto: "tcp".into(),
      ports: "8080".into(),
      source: "203.0.113.0/24".into(),
      policy: "allow".into(),
      description: "legacy-no-source".into(),
      priority: 1000,
    }),
  )
  .unwrap()
  .unwrap();
  store.lock().unwrap().rules.insert(
    "allow-legacy".into(),
    gce_defaults(m.after.clone().unwrap()),
  );
  let progress: crate::hub::ProgressFn = Arc::new(|_| {});
  gcp_exec::rollback_mutation(
    &client,
    "s1",
    &m,
    "seed_legacy",
    &progress,
  )
  .await
  .unwrap();
  {
    let g = store.lock().unwrap();
    let (_, patch) = g
      .patch_bodies
      .iter()
      .find(|(name, _)| name == "allow-legacy")
      .expect("应发送回滚 PATCH");
    assert_eq!(patch["sourceRanges"], json!(["0.0.0.0/0"]));
    assert_eq!(
      g.rules["allow-legacy"]["sourceRanges"],
      json!(["0.0.0.0/0"])
    );
  }

  handle.abort();
}

#[tokio::test]
async fn gcp_firewall_uncertain_write_and_unconfirmed_op_never_report_rolled_back()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Firewall
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([("allow-http".into(), base_http_rule())]),
    vec![],
  )));
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;

  let planned = fw_plan(
    &state,
    CloudPlan {
      cloud: CloudAction::Firewall {
        server: "s1".into(),
        group: None,
        rule: None,
        value: Some(FirewallRule {
          proto: "tcp".into(),
          ports: "8080".into(),
          source: "203.0.113.0/24".into(),
          policy: "allow".into(),
          description: "delayed".into(),
          priority: 1000,
        }),
      },
      note: None,
    },
  )
  .await
  .unwrap();
  let Step::Cloud { operation } = &planned.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Firewall(update) = &operation.change else {
    panic!("应生成 Firewall 动作");
  };
  let snap = snapshot::load(&state.db).await.unwrap();

  // 1. POST 返回 503 且云端 60ms 后异步落盘：不得误判“已回滚”，须报“云端状态未确认”并给只读核对命令。
  store.lock().unwrap().post_503_delayed = true;
  let err = watch::run(
    &state,
    &snap,
    "run_503_delayed",
    operation,
    update,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.code, ErrorCode::Provider);
  assert!(err.message.contains("云端状态未确认"));
  assert!(!err.message.contains("已回滚"));
  assert!(
    err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("wharf server firewall s1 list"))
  );
  assert!(
    !store
      .lock()
      .unwrap()
      .writes
      .iter()
      .any(|(m, _)| m == "DELETE")
  );
  for _ in 0..25 {
    if store.lock().unwrap().rules.len() == 2 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert_eq!(store.lock().unwrap().rules.len(), 2);

  // 2. resume 时 pending_op 无法确认终态（404）：保留 pending_op、报“云端状态未确认”、不得误报“已回滚”。
  {
    let mut g = store.lock().unwrap();
    g.post_503_delayed = false;
    g.op_404 = Some("op-stuck".into());
    g.rules.retain(|k, _| k == "allow-http");
  }
  let record_json = json!({
    "run": "run_unconfirmed",
    "seed": "seed_unc",
    "stage": "Writing",
    "deadline": 0,
    "online": [],
    "original": [],
    "probes": [],
    "pending_op": "op-stuck",
    "update": update,
  })
  .to_string();
  state
    .db
    .call(move |c| {
      db::set_setting(
        c,
        "cloud.firewall.run_unconfirmed",
        Some(&record_json),
      )
    })
    .await
    .unwrap();
  let err = watch::resume(
    &state,
    "run_unconfirmed",
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.code, ErrorCode::Provider);
  assert!(err.message.contains("云端状态未确认"));
  assert!(!err.message.contains("已回滚"));
  assert!(err.message.contains(
    "gcloud compute operations describe op-stuck --global --project=proj-a"
  ));
  let saved_raw = state
    .db
    .call(|c| db::setting(c, "cloud.firewall.run_unconfirmed"))
    .await
    .unwrap()
    .expect("应保留未确认记录");
  let saved: Value = serde_json::from_str(&saved_raw).unwrap();
  assert_eq!(saved["pending_op"], "op-stuck");

  handle.abort();
}

fn admin_auth() -> crate::auth::Auth {
  crate::auth::Auth {
    name: "admin-test".into(),
    perms: std::collections::BTreeSet::from([
      wharf_api_types::view::Perm::Admin,
      wharf_api_types::view::Perm::Apply,
      wharf_api_types::view::Perm::Confirm,
      wharf_api_types::view::Perm::Read,
    ]),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  }
}

async fn wait_run_done(
  state: &AppState,
  run_id: &str,
) -> wharf_api_types::plan::Run {
  for _ in 0..300 {
    if !state.runs.is_active(run_id)
      && let Ok(run) = crate::apply::load_run(state, run_id).await
      && run.status.finished()
    {
      tokio::time::sleep(Duration::from_millis(20)).await;
      return run;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  panic!("等待 apply 执行 {run_id} 结束超时");
}

async fn fw_record(state: &AppState, run_id: &str) -> Option<String> {
  let key = format!("cloud.firewall.{run_id}");
  state.db.call(move |c| db::setting(c, &key)).await.unwrap()
}

async fn decide_s1(
  state: &AppState,
  run_id: &str,
  rollback: bool,
) -> Result<Value, ApiError> {
  watch::decide_inner(
    state,
    run_id,
    watch::Decision {
      server: "s1".into(),
      rollback,
    },
  )
  .await
}

async fn start_add_rule(
  state: &Arc<AppState>,
  auth: &crate::auth::Auth,
  ports: &str,
  description: &str,
) -> String {
  let planned = fw_plan(
    state,
    CloudPlan {
      cloud: CloudAction::Firewall {
        server: "s1".into(),
        group: None,
        rule: None,
        value: Some(FirewallRule {
          proto: "tcp".into(),
          ports: ports.into(),
          source: "203.0.113.0/24".into(),
          policy: "allow".into(),
          description: description.into(),
          priority: 1000,
        }),
      },
      note: None,
    },
  )
  .await
  .unwrap();
  crate::planner::save(state, &planned).await.unwrap();
  crate::apply::start(
    state.clone(),
    wharf_api_types::plan::ApplyRequest {
      plan_id: planned.plan.plan_id.clone(),
      confirm: planned.plan.needs_confirm.clone(),
      // 内存库没有数据目录，无法生成热快照。
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &auth.perms,
    Some((auth, "127.0.0.1".into())),
  )
  .await
  .unwrap()
  .run_id
}

#[tokio::test]
async fn gcp_firewall_unconfirmed_lifecycle_through_real_apply_and_decide()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Firewall
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([("allow-http".into(), base_http_rule())]),
    vec![],
  )));
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;
  let auth = admin_auth();

  // 1. 经真实 apply::start 触发 POST 503 延迟落盘：apply 收尾和 recover_cloud 都不得清理记录。
  store.lock().unwrap().post_503_delayed = true;
  let run_id =
    start_add_rule(&state, &auth, "8080", "delayed-real-apply").await;
  let run = wait_run_done(&state, &run_id).await;
  assert_eq!(run.status, wharf_api_types::plan::RunStatus::Failed);

  let raw = fw_record(&state, &run_id)
    .await
    .expect("apply 收尾不得清理 Unconfirmed 记录");
  assert!(raw.contains("\"Unconfirmed\""));

  // 重启恢复也不得清理 Unconfirmed 记录。
  crate::apply::recover_cloud(&state).await.unwrap();
  assert!(
    fw_record(&state, &run_id).await.is_some(),
    "recover_cloud 不得清理 Unconfirmed 记录"
  );

  // inventory/observations 暴露 unconfirmed 状态，且新预览被拒绝并给出 confirm/rollback 提示。
  let inv = crate::cloud::firewall::inventory(&state, "s1")
    .await
    .unwrap();
  let obs = inv["observations"].as_array().unwrap();
  assert_eq!(obs.len(), 1);
  assert_eq!(obs[0]["run_id"], run_id);
  assert_eq!(obs[0]["unconfirmed"], true);
  assert_eq!(obs[0]["watching"], false);

  let busy = fw_plan(
    &state,
    CloudPlan {
      cloud: CloudAction::Firewall {
        server: "s1".into(),
        group: None,
        rule: None,
        value: Some(FirewallRule {
          proto: "tcp".into(),
          ports: "8081".into(),
          source: "203.0.113.0/24".into(),
          policy: "allow".into(),
          description: "blocked-while-unconfirmed".into(),
          priority: 1000,
        }),
      },
      note: None,
    },
  )
  .await
  .err()
  .unwrap();
  assert_eq!(busy.code, ErrorCode::Busy);
  assert!(busy.hint.as_deref().is_some_and(|h| {
    h.contains("confirm")
      && h.contains("rollback")
      && h.contains(&run_id)
  }));

  // 等延迟落盘完成后，调用 confirm 确认已生效并清理记录，不再永久锁死。
  for _ in 0..25 {
    if store.lock().unwrap().rules.len() == 2 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  assert_eq!(store.lock().unwrap().rules.len(), 2);

  let confirmed = decide_s1(&state, &run_id, false).await.unwrap();
  assert_eq!(confirmed["state"], "after");
  assert_eq!(confirmed["unconfirmed"], false);
  assert!(
    fw_record(&state, &run_id).await.is_none(),
    "confirm 结束后应清理记录"
  );

  // 2. 云端被人工改成第三种内容：rollback 拒绝覆盖并提示 confirm；confirm 明确提示后按现状结束。
  let run_id2 =
    start_add_rule(&state, &auth, "8082", "manual-third-state").await;
  let run2 = wait_run_done(&state, &run_id2).await;
  assert_eq!(run2.status, wharf_api_types::plan::RunStatus::Failed);
  for _ in 0..25 {
    if store.lock().unwrap().rules.len() == 3 {
      break;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  {
    let mut g = store.lock().unwrap();
    let added = g
      .writes
      .last()
      .map(|(_, name)| name.clone())
      .expect("应有第二次 POST");
    g.rules.get_mut(&added).unwrap()["sourceRanges"] =
      json!(["198.51.100.0/24"]);
  }
  let rb_err = decide_s1(&state, &run_id2, true).await.err().unwrap();
  assert_eq!(rb_err.code, ErrorCode::Conflict);
  assert!(
    rb_err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("confirm"))
  );

  let manual = decide_s1(&state, &run_id2, false).await.unwrap();
  assert_eq!(manual["state"], "manual");
  assert!(
    manual["message"]
      .as_str()
      .is_some_and(|m| m.contains("人工"))
  );
  assert!(fw_record(&state, &run_id2).await.is_none());

  handle.abort();
}

#[tokio::test]
async fn gcp_firewall_cancel_after_submit_reverts_or_marks_unconfirmed()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let notify = Arc::new(tokio::sync::Notify::new());
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Firewall
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([("allow-http".into(), base_http_rule())]),
    vec![],
  )));
  {
    let mut g = store.lock().unwrap();
    g.post_notify = Some(notify.clone());
    g.post_delay_polls = 3;
  }
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;
  let auth = admin_auth();

  // 1. 写入已拿到 op_name 后取消：转 Revert，在不受外层 cancel 影响的等待里等终态后自动撤回。
  let run_id =
    start_add_rule(&state, &auth, "8085", "cancel-then-revert").await;
  notify.notified().await;
  assert!(state.runs.cancel(&run_id));
  let run = wait_run_done(&state, &run_id).await;
  assert_eq!(run.status, wharf_api_types::plan::RunStatus::Cancelled);
  {
    let g = store.lock().unwrap();
    assert_eq!(g.rules.len(), 1);
    assert!(g.rules.contains_key("allow-http"));
    assert!(g.writes.iter().any(|(m, _)| m == "POST"));
    assert!(g.writes.iter().any(|(m, _)| m == "DELETE"));
  }
  assert!(
    fw_record(&state, &run_id).await.is_none(),
    "已安全回滚后应清理恢复记录"
  );

  // 2. 取消后 rollback 等待 op 终态仍 404：进入 Unconfirmed 且不被 clear_cloud 清理；
  // op 持续 404 时 rollback 拒绝并提示 confirm，confirm 走独立 404 分支跳过等待回读结束。
  {
    let mut g = store.lock().unwrap();
    g.post_delay_polls = 2;
    g.post_op_404 = true;
  }
  let run_id2 =
    start_add_rule(&state, &auth, "8086", "cancel-then-unconfirmed")
      .await;
  notify.notified().await;
  assert!(state.runs.cancel(&run_id2));
  let run2 = wait_run_done(&state, &run_id2).await;
  assert_eq!(
    run2.status,
    wharf_api_types::plan::RunStatus::Cancelled
  );
  let raw2 = fw_record(&state, &run_id2)
    .await
    .expect("取消后终态不明时必须保留 Unconfirmed 记录");
  let saved2: Value = serde_json::from_str(&raw2).unwrap();
  assert!(saved2["pending_op"].as_str().is_some());

  let rb_404 = decide_s1(&state, &run_id2, true).await.err().unwrap();
  assert!(
    rb_404
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("confirm"))
  );
  assert!(
    fw_record(&state, &run_id2).await.is_some(),
    "op 404 时 rollback 不得清理记录"
  );

  // 不关闭 op_404：confirm 真实走 NotFound 分支，跳过等待转 inspect_state 回读后结束。
  let confirmed = decide_s1(&state, &run_id2, false).await.unwrap();
  assert_eq!(confirmed["state"], "after");
  assert_eq!(confirmed["unconfirmed"], false);
  assert!(fw_record(&state, &run_id2).await.is_none());

  handle.abort();
}

#[tokio::test]
async fn gcp_firewall_confirm_unverified_when_denied_without_writes()
{
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Firewall
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([("allow-http".into(), base_http_rule())]),
    vec![],
  )));
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;
  let auth = admin_auth();

  store.lock().unwrap().post_503_delayed = true;
  let run_id =
    start_add_rule(&state, &auth, "8087", "denied-unverified").await;
  let run = wait_run_done(&state, &run_id).await;
  assert_eq!(run.status, wharf_api_types::plan::RunStatus::Failed);
  let writes_before = store.lock().unwrap().writes.len();

  // 短暂 503 网络/服务错误不得解除占用，保持 Unconfirmed。
  store.lock().unwrap().force_503 = true;
  let err_503 =
    decide_s1(&state, &run_id, false).await.err().unwrap();
  assert!(err_503.message.contains("云端状态未确认"));
  assert!(fw_record(&state, &run_id).await.is_some());

  // 云端明确返回 403 无权限：rollback 仍报错并提示 confirm；confirm 结束为 unverified 且零写请求。
  {
    let mut g = store.lock().unwrap();
    g.force_503 = false;
    g.force_403 = true;
  }
  let rb_err = decide_s1(&state, &run_id, true).await.err().unwrap();
  assert!(
    rb_err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("confirm"))
  );
  assert_eq!(store.lock().unwrap().writes.len(), writes_before);

  let unverified = decide_s1(&state, &run_id, false).await.unwrap();
  assert_eq!(unverified["state"], "unverified");
  assert_eq!(
    unverified["message"],
    "无法读取云端，已解除占用，请自行核对云端规则"
  );
  assert_eq!(store.lock().unwrap().writes.len(), writes_before);
  assert!(fw_record(&state, &run_id).await.is_none());

  handle.abort();
}
