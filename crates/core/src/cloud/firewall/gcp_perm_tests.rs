use super::*;
use crate::cloud::firewall::plan as fw_plan;

#[tokio::test]
async fn gcp_firewall_apply_403_keeps_forbidden_and_rollback_skips_precheck()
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
          ports: "8088".into(),
          source: "203.0.113.0/24".into(),
          policy: "allow".into(),
          description: "apply-403".into(),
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

  // 1. 写操作 403 且回滚也失败：必须保留原来的 Forbidden 报错，不得被“回滚失败”覆盖。
  {
    let mut g = store.lock().unwrap();
    g.force_write_403 = true;
    g.force_403 = true;
  }
  let err = watch::run(
    &state,
    &snap,
    "run_apply_403",
    operation,
    update,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.code, ErrorCode::Forbidden);
  assert!(err.message.contains("改防火墙"));
  assert!(!err.message.contains("回滚失败"));

  // 2. 回滚不预查点位：permissions 为空且云端未落盘时直接回滚成功；真实 DELETE 403 才报 Forbidden。
  {
    let mut g = store.lock().unwrap();
    g.force_403 = false;
    g.permissions.clear();
  }
  let save_unc = |run: &str| {
    let key = format!("cloud.firewall.{run}");
    let rec = json!({
      "run": run, "seed": format!("seed_{run}"),
      "stage": {"Unconfirmed": "timeout"}, "deadline": 0,
      "online": [], "original": [], "probes": [], "update": update,
    })
    .to_string();
    (key, rec)
  };
  let (k1, v1) = save_unc("run_rb_nopre");
  state
    .db
    .call(move |c| db::set_setting(c, &k1, Some(&v1)))
    .await
    .unwrap();
  let ok = watch::decide_inner(
    &state,
    "run_rb_nopre",
    watch::Decision {
      server: "s1".into(),
      rollback: true,
    },
  )
  .await
  .unwrap();
  assert_eq!(ok["state"], "rolled_back");

  let added = update.mutation.after.clone().unwrap();
  let added_name = added["name"].as_str().unwrap().to_owned();
  store
    .lock()
    .unwrap()
    .rules
    .insert(added_name, gce_defaults(added));
  let (k2, v2) = save_unc("run_rb_403");
  state
    .db
    .call(move |c| db::set_setting(c, &k2, Some(&v2)))
    .await
    .unwrap();
  let rb_403 = watch::decide_inner(
    &state,
    "run_rb_403",
    watch::Decision {
      server: "s1".into(),
      rollback: true,
    },
  )
  .await
  .err()
  .unwrap();
  assert_eq!(rb_403.code, ErrorCode::Forbidden);
  assert!(rb_403.message.contains("改防火墙"));
  assert!(
    rb_403
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("confirm"))
  );

  handle.abort();
}
