use super::*;

#[tokio::test]
async fn stale_delete_plan_rejected_after_recreate_same_version() {
  use wharf_api_types::{plan::PlanRequest, spec::Change};
  let state = crate::rules::tests::test_state();
  let seed = |c: &rusqlite::Connection| {
    db::apply_write(
      c,
      &Write::Upsert {
        kind: "service".into(),
        name: "blog".into(),
        spec: serde_json::json!({"server":"s1","source":{"image":"fixture:1"}}),
        meta: serde_json::json!({}),
      },
    )
  };
  state
    .db
    .call(move |c| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: serde_json::json!({}),
          meta: serde_json::json!({}),
        },
      )?;
      seed(c)
    })
    .await
    .unwrap();
  let plan = crate::planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveService {
        name: "blog".into(),
        purge_data: true,
        routes: None,
        purge_public_data: false,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  crate::planner::save(&state, &plan).await.unwrap();
  state
    .db
    .call(move |c| {
      db::apply_write(
        c,
        &Write::Delete {
          kind: "service".into(),
          name: "blog".into(),
        },
      )?;
      seed(c)
    })
    .await
    .unwrap();
  let result = start(
    state.clone(),
    ApplyRequest {
      plan_id: plan.plan.plan_id,
      confirm: vec!["service/blog".into()],
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from([Perm::Admin, Perm::Confirm]),
    None,
  )
  .await;
  let error = result.err().unwrap();
  assert_eq!(error.code, ErrorCode::PlanStale);
  assert!(error.message.contains("已被删除并重建"));
  assert_eq!(
    snapshot::load(&state.db).await.unwrap().world.services["blog"]
      .version,
    1
  );
}

#[tokio::test]
async fn scoped_plan_applies_after_unrelated_changes() {
  use serde_json::json;

  let state = crate::rules::tests::test_state();
  let app = json!({"server":"s1", "source":{"image":"fixture:1"},
      "ports":[{"name":"http", "container":8080, "host":20000}]});
  let seeded_app = app.clone();
  state
    .db
    .call(move |c| {
      for write in [
        baseline_fixture("server", "s1", json!({}), json!({})),
        baseline_fixture(
          "server",
          "s2",
          json!({"public_ip":"203.0.113.2"}),
          json!({}),
        ),
        baseline_fixture(
          "service",
          "app",
          seeded_app,
          json!({"host_ports":{"http":20000}}),
        ),
        baseline_fixture(
          "service",
          "other",
          json!({"server":"s2", "source":{"image":"other:1"}}),
          json!({}),
        ),
      ] {
        db::apply_write(c, &write)?;
      }
      Ok(())
    })
    .await
    .unwrap();
  state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([])),
      AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
      AgentOp::ProjectUp(up) => Ok(json!({"containers":[{"service":up.project,"name":"app-1","state":"running"}],"images":[],"warnings":[],"retired":[]})),
      _ => panic!("额外的 agent 操作"),
    });

  let mut new_app = app;
  new_app["env"] = json!({"SETTING":"new"});
  let request = serde_json::from_value(json!({"changes":[
    {"op":"upsert_service", "name":"app", "spec":new_app}
  ]}))
  .unwrap();
  let plan =
    crate::planner::make_plan(&state, request).await.unwrap();
  assert!(plan.baseline_scope.is_some());
  for key in ["service/app", "server/s1"] {
    assert!(plan.plan.base_versions.contains_key(key));
  }
  for key in ["service/other", "server/s2"] {
    assert!(!plan.plan.base_versions.contains_key(key));
    assert!(!plan.base_instances.contains_key(key));
  }

  crate::planner::save(&state, &plan).await.unwrap();
  state
    .db
    .call_credentials(|c, key| {
      let before = db::service_instances(c)?["service/other"].clone();
      db::apply_write(
        c,
        &Write::Delete {
          kind: "service".into(),
          name: "other".into(),
        },
      )?;
      db::apply_write(
        c,
        &baseline_fixture(
          "service",
          "other",
          json!({"server":"s2", "source":{"image":"other:2"}}),
          json!({}),
        ),
      )?;
      let after = db::service_instances(c)?["service/other"].clone();
      assert_ne!(before, after);
      key.put_secret(
        c,
        "UNRELATED_SECRET",
        "fixture-value",
        db::now_ms(),
        true,
      )?;
      db::set_reach(
        c,
        &[("s2".into(), "s1".into(), false)],
        db::now_ms(),
      )?;
      db::apply_write(
        c,
        &baseline_fixture(
          "server",
          "s2",
          json!({"public_ip":"203.0.113.3"}),
          json!({}),
        ),
      )?;
      Ok(())
    })
    .await
    .unwrap();

  let response = apply_baseline_fixture(&state, &plan).await.unwrap();
  let run = tokio::time::timeout(Duration::from_secs(8), async {
    loop {
      let run = load_run(&state, &response.run_id).await.unwrap();
      if run.status != RunStatus::Running {
        break run;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap();
  assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
  let snap = snapshot::load_inner(&state.db).await.unwrap();
  assert_eq!(snap.world.services["app"].spec.env["SETTING"], "new");
  assert_eq!(
    serde_json::to_value(&snap.world.services["other"].spec.source)
      .unwrap()["image"],
    "other:2",
  );
}

#[tokio::test]
async fn scoped_plan_rejects_dependency_and_phantom_conflicts() {
  use serde_json::json;

  let db = |image: &str| {
    baseline_fixture(
      "service",
      "db",
      json!({"server":"s2", "source":{"image":image},
        "ports":[{"name":"db","container":5432,"host":20001}]}),
      json!({"host_ports":{"db":20001}}),
    )
  };
  let route = |host: &str| json!({"hostname":host, "gateway":"gw1", "dns":"manual", "upstream":"127.0.0.1:8080"});
  for (label, seed, change, concurrent, conflict) in [
    (
      "显式依赖",
      vec![
        baseline_fixture(
          "server",
          "s2",
          json!({"private_addr":{"ip":"100.64.0.2","network":"tailscale"}}),
          json!({}),
        ),
        db("db:1"),
      ],
      json!({"op":"upsert_service","name":"app","spec":{"server":"s1","source":{"image":"fixture:1"},"env":{"DB":"[[@db]]"}}}),
      db("db:2"),
      "service/db",
    ),
    (
      "同网关路由",
      vec![
        baseline_fixture(
          "gateway",
          "gw1",
          json!({"kind":"caddy","server":"s1","tls":"off"}),
          json!({}),
        ),
        baseline_fixture(
          "route",
          "a.example.test",
          route("a.example.test"),
          json!({}),
        ),
      ],
      json!({"op":"upsert_route","spec":{"hostname":"a.example.test","gateway":"gw1","dns":"manual","upstream":"127.0.0.1:8081"}}),
      baseline_fixture(
        "route",
        "b.example.test",
        route("b.example.test"),
        json!({}),
      ),
      "route/b.example.test",
    ),
    (
      "同机端口",
      vec![],
      json!({"op":"upsert_service","name":"new-a","spec":{"server":"s1","source":{"image":"fixture:1"},"ports":[{"name":"http","container":8080}]}}),
      baseline_fixture(
        "service",
        "new-b",
        json!({"server":"s1","source":{"image":"fixture:1"},"ports":[{"name":"http","container":8080,"host":20000}]}),
        json!({"host_ports":{"http":20000}}),
      ),
      "service/new-b",
    ),
  ] {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s1", false, |op| match op {
        AgentOp::ProjectStatus { .. } => Ok(json!([])),
        AgentOp::Probe { targets } => Ok(json!(vec![true; targets.len()])),
        AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
        op => panic!("额外的 agent 操作 {op:?}"),
      });
    state.db.call(move |c| {
        db::apply_write(c, &baseline_fixture("server", "s1",
          json!({"private_addr":{"ip":"100.64.0.1","network":"tailscale"}}), json!({})))?;
        for write in seed {
          db::apply_write(c, &write)?;
        }
        Ok(())
      }).await.unwrap();
    let request =
      serde_json::from_value(json!({"changes":[change]})).unwrap();
    let plan = crate::planner::make_plan(&state, request)
      .await
      .unwrap_or_else(|e| panic!("{label}: {e:?}"));
    assert!(plan.baseline_scope.is_some(), "{label}");
    assert_eq!(plan.writes.len(), 1, "{label}");
    assert!(
      plan
        .plan
        .items
        .iter()
        .all(|item| item.address != "service/db")
    );
    assert_eq!(
      plan.plan.base_versions.contains_key(conflict),
      label == "显式依赖"
    );
    if label == "同机端口" {
      let [Write::Upsert { meta, .. }] = &plan.writes[..] else {
        panic!("应生成新增服务写入");
      };
      assert_eq!(meta["host_ports"]["http"], 20000);
    }
    crate::planner::save(&state, &plan).await.unwrap();
    let before = state
      .db
      .call(move |c| {
        db::apply_write(c, &concurrent)?;
        db::versions(c)
      })
      .await
      .unwrap();
    let error =
      apply_baseline_fixture(&state, &plan).await.unwrap_err();
    assert_eq!(
      error.code,
      ErrorCode::PlanStale,
      "{label}: {error:?}"
    );
    assert!(error.message.contains(conflict), "{label}: {error:?}");
    let after = state.db.call(|c| db::versions(c)).await.unwrap();
    assert_eq!(before, after, "{label} 应有零笔资源落库");
  }

  let state = crate::rules::tests::test_state();
  for request in [
    json!({"fleet":{}}),
    json!({"changes":[{"op":"remove_var","name":"FIXTURE"}]}),
  ] {
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &baseline_fixture(
            "var",
            "FIXTURE",
            json!({"value":"old"}),
            json!({}),
          ),
        )
      })
      .await
      .unwrap();
    let plan = crate::planner::make_plan(
      &state,
      serde_json::from_value(request).unwrap(),
    )
    .await
    .unwrap();
    assert!(plan.baseline_scope.is_none());
    assert!(plan.plan.base_versions.contains_key("var/FIXTURE"));
  }
}

#[test]
fn old_plan_without_fingerprint_still_runs() {
  let step: Step =
    serde_json::from_str(r#"{"kind":"service_up","service":"web"}"#)
      .unwrap();
  assert_eq!(
    step,
    Step::ServiceUp {
      images: Default::default(),
      instance_id: None,
      service: "web".into(),
      expect: None,
      refresh_files_from: None,
    }
  );
  let with = serde_json::to_string(&Step::ServiceUp {
    images: Default::default(),
    instance_id: None,
    service: "web".into(),
    expect: Some("h".into()),
    refresh_files_from: None,
  })
  .unwrap();
  assert!(with.contains(r#""expect":"h""#));
  let gateway: Step =
    serde_json::from_str(r#"{"kind":"gateway_sync","gateway":"gw"}"#)
      .unwrap();
  assert_eq!(
    gateway,
    Step::GatewaySync {
      gateway: "gw".into(),
      after_dns: false,
      expect: None,
      stale_acme_domains: vec![],
    }
  );
}

#[test]
fn fingerprint_mismatch_asks_for_a_new_plan() {
  assert!(check_expect(None, "x", "服务 web").is_ok());
  assert!(check_expect(Some("x"), "x", "服务 web").is_ok());
  let e = check_expect(Some("x"), "y", "服务 web").unwrap_err();
  assert_eq!(e.code, ErrorCode::PlanStale);
  assert_eq!(e.suggest, ["wharf plan"]);
}

#[test]
fn api_token_cannot_apply_opening_host_exec() {
  let now = Utc::now();
  let plan = Plan {
    plan_id: "p1".into(),
    status: PlanStatus::Pending,
    created_at: now,
    expires_at: now,
    base_versions: Default::default(),
    service_action: None,
    inputs: None,
    items: vec![wharf_api_types::plan::PlanItem {
      id: 1,
      address: "server/s1".into(),
      layer: wharf_api_types::plan::Layer::Config,
      action: wharf_api_types::plan::Action::Update,
      before: Some(serde_json::json!({})),
      after: Some(serde_json::json!({"host_exec": true})),
      impacts: vec![],
      reason: "修改配置".into(),
      changes: vec![],
      host_access: vec![],
      dependents: vec![],
      hidden_dependents: 0,
      stopping_service: false,
      auto_included_reason: None,
      hint: None,
    }],
    warnings: vec![],
    needs_host: vec![],
    needs_confirm: vec![],
    suggest: vec![],
    note: None,
    notes: vec![],
    can_arm: false,
    require_armed: false,
    targets: vec![],
    impact_scope: None,
    preflight: vec![],
    preflight_exempt: false,
    preflight_timed_out: false,
  };
  assert_eq!(
    crate::host_access::require_plan_host(
      &plan,
      &[],
      Some(&[]),
      &Perm::ALL.into_iter().collect(),
      false,
      &Default::default(),
      Some("core"),
    )
    .unwrap_err()
    .code,
    ErrorCode::Forbidden
  );
}
