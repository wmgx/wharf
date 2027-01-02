use super::*;

#[cfg(test)]
#[test]
fn volumeless_compose_enables_rollback_without_trial() {
  for (service, rollback) in [
    ("{image: 'app:1'}", true),
    ("{image: 'app:1', volumes: ['store:/data']}", false),
  ] {
    let spec: ServiceSpec = serde_json::from_value(serde_json::json!({
      "server":"s1", "source":{"compose":{"content":format!("services: {{app: {service}}}")}},
      "ports":[{"name":"http","host":8080}]
    })).unwrap();
    assert_eq!(can_rollback_service(&spec), rollback);
    assert!(!should_trial(&spec, rollback, true, false));
  }
}

#[test]
fn crash_progress_redacts_inline_service_value() {
  let spec = serde_json::from_value::<ServiceSpec>(serde_json::json!({
      "server": "s1", "source": {"image": "fixture:1"}, "env": {"PASSWORD": "fixture-inline-value"},
    })).unwrap();
  let lines = Arc::new(Mutex::new(Vec::new()));
  let capture = lines.clone();
  let progress = service_progress(
    crate::log_redact::service_values(&spec),
    Arc::new(move |line| lock(&capture).push(line)),
  );
  progress("app 启动失败 fixture-inline-value".into());
  assert_eq!(&*lock(&lines), &["app 启动失败 ***"]);
}

#[test]
fn no_port_service_skips_trial() {
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "source": {"image": "fixture:1"},
  }))
  .unwrap();
  assert!(!should_trial(&spec, true, true, false));
}

#[tokio::test]
async fn old_agent_cannot_delete_relative_bind() {
  let state = crate::rules::tests::test_state();
  state
    .hub
    .mock_agent("s1", false, |_| panic!("不应发送删除请求"));
  let err = run_step(
    &state,
    "r1",
    &Step::ServiceDown {
      server: "s1".into(),
      service: "app".into(),
      purge_data: false,
      instance_id: None,
      has_relative_mounts: true,
    },
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn resumed_purge_clears_deleted_service_alerts() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      crate::pending::put_delete(
        c,
        ("r1", "p1"),
        &crate::pending::ServiceDeletePayload {
          service: "photos".into(),
          server: "s1".into(),
          instance_id: "svc_old".into(),
          purge_data: true,
          has_relative_mounts: false,
        },
      )?;
      c.execute(
        "INSERT INTO alert_acks (rule, subject, by_actor, at) VALUES
            ('port_down', 'photos:80', 'fixture', 1),
            ('server_offline', 'photos', 'fixture', 1)",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::ProjectDown { project, purge: true } if project == "photos"));
      Ok(serde_json::Value::Null)
    });
  state.hub.mock_shared_volumes_agent("s1");
  run_step(
    &state,
    "r2",
    &Step::ServiceDown {
      server: "s1".into(),
      service: "photos".into(),
      purge_data: true,
      instance_id: Some("svc_old".into()),
      has_relative_mounts: false,
    },
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  let remaining: String = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT group_concat(rule) FROM alert_acks",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(remaining, "server_offline");
}

#[tokio::test]
async fn offline_agent_is_reported_offline_for_relative_bind_delete()
{
  let state = crate::rules::tests::test_state();
  let err = service_down(
    &state,
    &snapshot::Snapshot::default(),
    ("s1", "s1"),
    (false, None, true),
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentOffline);
}

#[tokio::test]
async fn disabling_project_env_rejects_reconnected_old_agent() {
  let state = crate::migrate::tests::seed_service(false).await;
  state.db.call(|c| {
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id)
         SELECT name, 's2', 'test', 'old', '', '[]', 0,
         json_set(spec, '$.compose_env', json('true')), json_extract(meta, '$.instance_id')
         FROM resources WHERE kind = 'service' AND name = 'notes'", [],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
  state.hub.mock_agent("s2", false, |_| {
    panic!("关闭项目变量不能派发给旧 agent")
  });
  let step = Step::ServiceUp {
    images: Default::default(),

    service: "notes".into(),
    expect: None,
    instance_id: None,
    refresh_files_from: None,
  };
  let error = run_step(
    &state,
    "r1",
    &step,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(error.code, ErrorCode::Conflict);
  assert!(error.message.contains("项目变量"));
}

#[tokio::test]
async fn starting_precreated_service_marks_its_deployment_started() {
  let state = crate::migrate::tests::seed_service(true).await;
  let step = Step::ServiceUp {
    images: Default::default(),
    service: "notes".into(),
    instance_id: None,
    expect: None,
    refresh_files_from: None,
  };
  state.hub.mock_agent("s2", false, |_| {
    panic!("不能对旧 agent 部署停机服务")
  });
  let cancel = CancellationToken::new();
  let result =
    run_step(&state, "r1", &step, Arc::new(|_| {}), &cancel).await;
  assert_eq!(result.unwrap_err().code, ErrorCode::Conflict);
  state.hub.mock_safe_migrate_agent("s2", |op, _| {
      assert!(matches!(op, AgentOp::ProjectUp(up) if up.no_start && !up.rollback && up.trial.is_none()));
      Some(Ok(serde_json::json!({"containers": [
        {"service": "notes", "name": "notes-1", "state": "created"}
      ], "images": []})))
    });
  run_step(&state, "r2", &step, Arc::new(|_| {}), &cancel)
    .await
    .unwrap();
  state
    .db
    .call(|c| {
      assert!(
        !c.query_row("SELECT started FROM deployments", [], |r| {
          r.get::<_, bool>(0)
        })
        .unwrap()
      );
      Ok(())
    })
    .await
    .unwrap();
  state.db.call(|c| {
      c.execute(
        "UPDATE resources SET spec = json_set(json_remove(spec, '$.stopped'), '$.wait_for', json(?1)) WHERE kind = 'service' AND name = 'notes'",
        [r#"{"dns":{"kind":"dns","host":"check.example.test"}}"#],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  let mut dns_ok = false;
  state.hub.mock_agent("s2", false, move |op| match op {
      AgentOp::NetProbe(job) => {
        assert_eq!(job.kind, wharf_api_types::net_probe::NetProbeKind::Dns);
        assert_eq!(job.target, "check.example.test");
        dns_ok = true;
        Ok(serde_json::json!({"elapsed_ms":0,"dns":{"ips":["203.0.113.1"],
          "elapsed_ms":0,"nameservers":[],"search":[]}}))
      }
      AgentOp::ProjectStart { project, containers } => {
        assert!(dns_ok && project == "notes" && containers.is_empty());
        Ok(serde_json::json!(true))
      }
      _ => panic!("额外的 agent 操作"),
    });
  state.hub.enable_mock_net_probe("s2");
  let start = Step::ServiceStart {
    service: "notes".into(),
    instance_id: snap.world.services["notes"].instance_id.clone(),
    expect: snap.applied["notes"].hash.clone(),
  };
  run_step(&state, "r3", &start, Arc::new(|_| {}), &cancel)
    .await
    .unwrap();
  state
    .db
    .call(|c| {
      assert!(
        c.query_row("SELECT started FROM deployments", [], |r| {
          r.get::<_, bool>(0)
        })
        .map_err(sql_err)?
      );
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn live_limit_deployment_preserves_history_image_digest() {
  let state = crate::migrate::tests::seed_service(false).await;
  let digest = format!("sha256:{}", "a".repeat(64));
  let snap = snapshot::load(&state.db).await.unwrap();
  let row = &snap.world.services["notes"];
  let image = "fixture:1";
  record_deployment(
    &state,
    Deployed {
      service: "notes",
      server: "s2",
      run_id: "old-run",
      hash: "before",
      template: "",
      instance_id: &row.instance_id,
      spec: &row.spec,
      commit: None,
    },
    &ProjectUpResult {
      containers: vec![],
      images: vec![wharf_api_types::agent::ImageInfo {
        id: "sha256:local".into(),
        image: image.into(),
        digest: Some(format!("fixture@{digest}")),
      }],
      warnings: vec![],
      retired: vec![],
    },
  )
  .await
  .unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  let (_, hash) = snapshot::service_resolved(
    &snap.world,
    &snap.net(&snap.world),
    "notes",
    &snap.render_values(&snap.world, "notes"),
  )
  .unwrap();
  state.hub.mock_agent("s2", false, |op| {
    assert!(matches!(op, AgentOp::ProjectUpdateLimits(_)));
    Ok(serde_json::json!(null))
  });
  let job = wharf_api_types::agent::ProjectLimitsJob {
    project: "notes".into(),
    before_hash: "before".into(),
    hash,
    compose: String::new(),
    changes: Default::default(),
    images: Default::default(),
  };
  service_limits_update(
    &state,
    &snap,
    "new-run",
    "s2",
    &job,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  let after = snapshot::load(&state.db).await.unwrap();
  assert_eq!(after.applied["notes"].digests[image], digest);
}

#[tokio::test]
async fn rebuild_rejected_while_migration_pending() {
  let state = crate::migrate::tests::seed_service(false).await;
  crate::migrate::tests::seed_migration(&state, "pending", false)
    .await;
  let step = Step::Rebuild {
    service: "notes".into(),
    no_cache: false,
  };
  let error = run_step(
    &state,
    "r1",
    &step,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(error.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn capable_agent_restarts_in_one_operation_and_checks_running()
{
  let state = crate::rules::tests::test_state();
  state.hub.mock_safe_gateway_agent("s1", |op| {
      assert!(matches!(op, AgentOp::ProjectRestart { project, container: None } if project == "notes"));
      Ok(serde_json::json!({"containers":[{"name":"notes-1","service":"notes","state":"exited"}],"images":[]}))
    });
  let progress: ProgressFn = Arc::new(|_| {});
  let err = service_restart(
    &state,
    "s1",
    "notes",
    None,
    false,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::AgentFailed);
}

#[tokio::test]
async fn restart_one_container_never_falls_back_to_project_restart() {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::ProjectRestart { container: Some(c), .. } if c == "db"));
      Ok(serde_json::json!({"containers":[
        {"name":"stack-db-1","service":"db","state":"running"},
        {"name":"stack-web-1","service":"web","state":"exited","exit_code":1}
      ],"images":[]}))
    });
  let progress: ProgressFn = Arc::new(|_| {});
  let cancel = CancellationToken::new();
  let restart = || {
    service_restart(
      &state,
      "s1",
      "stack",
      Some("db"),
      false,
      &progress,
      &cancel,
    )
  };
  assert_eq!(restart().await.unwrap_err().code, ErrorCode::Conflict);
  state.hub.enable_mock_exec_v2("s1");
  restart().await.unwrap();
}

#[tokio::test]
async fn legacy_restart_starts_even_if_stop_cancels() {
  let state = crate::rules::tests::test_state();
  let cancel = CancellationToken::new();
  state.hub.mock_agent("s1", false, |op| {
      Ok(match op {
        AgentOp::ProjectStop { .. } => serde_json::json!(true),
        AgentOp::ProjectStart { .. } => serde_json::json!(true),
        AgentOp::ProjectStatus { .. } => serde_json::json!([{
          "project": "notes", "containers": [{"name": "notes-1", "service": "notes", "state": "running"}]
        }]),
        _ => panic!("意外请求"),
      })
    });
  let during_stop = cancel.clone();
  let progress: ProgressFn = Arc::new(move |line| {
    if line == "已停止，正在重新启动" {
      during_stop.cancel();
    }
  });
  service_restart(
    &state, "s1", "notes", None, false, &progress, &cancel,
  )
  .await
  .unwrap();
  assert!(cancel.is_cancelled());
}

#[tokio::test]
async fn purge_delete_rejects_old_agent_without_shared_volumes() {
  let state = crate::rules::tests::test_state();
  state
    .hub
    .mock_safe_delete_agent("s1", |_| panic!("不能发送删数请求"));
  let e = project_down(
    &state,
    ("s1", "photos"),
    true,
    false,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(e.code, ErrorCode::Conflict);
  assert_eq!(e.suggest, ["wharf ops upgrade"]);
}
