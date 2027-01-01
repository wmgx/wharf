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
    connect::GCP_FIREWALL_WRITE_PERMS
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
    &[legacy_rule.clone()],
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
  gcp_exec::rollback_mutation(
    &client,
    &m,
    "seed_legacy",
    &Arc::new(|_| {}),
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
    connect::GCP_FIREWALL_WRITE_PERMS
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
