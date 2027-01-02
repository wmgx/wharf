use super::*;

#[tokio::test]
async fn partial_apply_starts_consumer_after_silenced_dependency_probes_pass()
 {
  use serde_json::json;
  let state = crate::rules::tests::test_state();
  let weak = Arc::downgrade(&state);
  let mut projects = std::collections::BTreeMap::new();
  let mut port_ok = false;
  let mut http_ok = false;
  state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { projects: names, .. } => Ok(json!(
        names.iter().filter_map(|name| projects.get(name)).collect::<Vec<_>>()
      )),
      AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
      AgentOp::ProjectUp(up) => {
        if up.project == "a-wait-client" {
          assert!(port_ok && http_ok);
        } else {
          assert_eq!(up.project, "z-wait-store");
        }
        let containers = json!([{"service":up.project,"name":format!("{}-1",up.project),
          "state":"running","health":"healthy"}]);
        projects.insert(up.project.clone(), json!({"project":up.project,"hash":up.hash,"containers":containers}));
        Ok(json!({"containers":containers,"images":[],"warnings":[],"retired":[]}))
      }
      AgentOp::PortChecks { checks } => {
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].port, 22000);
        assert!(projects.contains_key("z-wait-store"));
        assert!(crate::rules::op_silence::service_busy(&weak.upgrade().unwrap(), "z-wait-store"));
        port_ok = true;
        Ok(json!([true]))
      }
      AgentOp::HttpCheck(_) => {
        assert!(projects.contains_key("z-wait-store"));
        assert!(crate::rules::op_silence::service_busy(&weak.upgrade().unwrap(), "z-wait-store"));
        http_ok = true;
        Ok(json!({"status":200,"ms":1}))
      }
      _ => panic!("额外的 agent 操作"),
    });
  state.hub.enable_mock_service_checks("s1");
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  let request = serde_json::from_value(json!({"partial":{"services":{
      "a-wait-client":{"server":"s1","source":{"image":"fixture:1"},"wait_for_timeout_secs":2,
        "wait_for":{"ready":{"kind":"service","service":"z-wait-store"}}},
      "z-wait-store":{"server":"s1","source":{"image":"fixture:1"},
        "ports":[{"name":"http","container":8080,"host":22000}],"monitor":{"path":"/health"}}
    }}})).unwrap();
  let planned =
    crate::planner::make_plan(&state, request).await.unwrap();
  crate::planner::save(&state, &planned).await.unwrap();
  let response = start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id,
      confirm: vec![],
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from([Perm::Admin]),
    None,
  )
  .await
  .unwrap();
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
}

#[tokio::test]
async fn apply_keeps_stopped_intent_when_wait_probe_agent_is_replaced()
 {
  use serde_json::json;
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
      for (kind, name, spec) in [
        ("server", "s1", json!({})),
        ("service", "paused-app", json!({"server":"s1","source":{"image":"fixture:1"},
          "stopped":true,"wait_for":{"dns":{"kind":"dns","host":"check.example.test"}}})),
      ] {
        db::apply_write(c, &Write::Upsert {
          kind: kind.into(), name: name.into(), spec, meta: json!({}),
        })?;
      }
      Ok(())
    }).await.unwrap();
  state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([])),
      AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
      _ => panic!("计划期发了意外请求"),
    });
  state.hub.enable_mock_net_probe("s1");
  let request = serde_json::from_value(json!({"changes":[{
    "op":"upsert_service","name":"paused-app",
    "spec":{"server":"s1","source":{"image":"fixture:1"},
      "wait_for":{"dns":{"kind":"dns","host":"check.example.test"}}}
  }]}))
  .unwrap();
  let planned =
    crate::planner::make_plan(&state, request).await.unwrap();
  assert!(planned.steps.iter().any(|step| matches!(
      &step.step, Step::ServiceUp { service, .. } if service == "paused-app"
    )));
  crate::planner::save(&state, &planned).await.unwrap();
  state.hub.mock_agent("s1", false, |_| {
    panic!("能力不足时不应发送 agent 请求")
  });
  let plan_id = planned.plan.plan_id;
  let error = start(
    state.clone(),
    ApplyRequest {
      plan_id: plan_id.clone(),
      confirm: vec![],
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from([Perm::Admin]),
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(error.code, ErrorCode::Conflict);
  assert!(error.hint.unwrap().contains("wharf ops upgrade"));
  assert_eq!(
    stored_plan(&state, &plan_id)
      .await
      .unwrap()
      .body
      .plan
      .status,
    PlanStatus::Pending
  );
  assert!(snapshot::load(&state.db).await.unwrap().world.services["paused-app"].spec.stopped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_runs_independent_cross_server_steps_concurrently() {
  use std::sync::Condvar;
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      for srv in ["s1", "s2"] {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: crate::world::KIND_SERVER.into(),
            name: srv.into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let gate = Arc::new((Mutex::new(0usize), Condvar::new()));
  for srv in ["s1", "s2"] {
    let gate = gate.clone();
    state.hub.mock_agent(srv, false, move |op| match op {
      AgentOp::EnsureDirs { .. } => {
        let (lock_count, cvar) = &*gate;
        let mut count = lock_count.lock().unwrap();
        *count += 1;
        cvar.notify_all();
        let (_guard, wait) = cvar
          .wait_timeout_while(count, Duration::from_secs(3), |c| {
            *c < 2
          })
          .unwrap();
        assert!(
          !wait.timed_out(),
          "不同服务器的独立步骤必须并发执行"
        );
        Ok(serde_json::json!({}))
      }
      _ => Ok(serde_json::json!({})),
    });
  }
  let steps = vec![
    StepPlan {
      items: vec![1],
      title: "在 s1 建目录".into(),
      step: Step::EnsureDirs {
        server: "s1".into(),
        dirs: vec!["/srv/a".into()],
        after_sync: false,
      },
    },
    StepPlan {
      items: vec![2],
      title: "在 s2 建目录".into(),
      step: Step::EnsureDirs {
        server: "s2".into(),
        dirs: vec!["/srv/b".into()],
        after_sync: false,
      },
    },
  ];
  let run_id = "r_parallel_test".to_string();
  let run = Run {
    run_id: run_id.clone(),
    actor: Some("测试".into()),
    retry_of: None,
    plan_id: "p_parallel".into(),
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  };
  let body = serde_json::to_string(&run).unwrap();
  let rid = run_id.clone();
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, actor) VALUES (?1, 'p_parallel', 'running', ?2, ?3, '测试')",
        params![rid, body, now_ms()],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let guard = state
    .locks
    .acquire(LockSpec::apply([]), "并发测试")
    .unwrap();
  let shared = Arc::new(Mutex::new(run));
  let cancel = CancellationToken::new();
  execute(
    state.clone(),
    shared.clone(),
    steps,
    (0, false, None, None),
    None,
    cancel,
    (guard, vec![]),
  )
  .await;
  let final_run = lock(&shared).clone();
  assert_eq!(final_run.status, RunStatus::Succeeded);
  assert_eq!(final_run.steps[0].status, StepStatus::Done);
  assert_eq!(final_run.steps[1].status, StepStatus::Done);
}
