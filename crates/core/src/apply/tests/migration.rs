use super::*;

#[tokio::test]
async fn migration_stop_uses_source_server_grace() {
  let state = crate::migrate::tests::seed_service(false).await;
  state.db.call(|c| {
      c.execute(
        "UPDATE resources SET spec = json_set(spec, '$.stop_grace_secs', 300) WHERE kind = 'service' AND name = 'notes'", [],
      ).map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at) VALUES ('notes', 's1', 'r1', 'old', 'services: {notes: {image: fixture}}', '{}', 0)", [],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
  assert_eq!(
    project_grace(&state, "s1", "notes").await.unwrap(),
    Some(10)
  );
  assert_eq!(
    project_grace(&state, "s2", "notes").await.unwrap(),
    Some(300)
  );
  state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::ProjectStop { project } if project == "notes"));
      Ok(serde_json::json!(true))
    });
  let progress: ProgressFn = Arc::new(|_| {});
  let stopped: bool = call_with_stop_timeout(
    &state,
    ("s1", "notes"),
    AgentOp::ProjectStop {
      project: "notes".into(),
    },
    STOP_START_TIMEOUT,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert!(stopped);
}

#[tokio::test]
async fn takeover_rollback_does_not_send_project_down_to_old_agent() {
  let state = crate::rules::tests::test_state();
  let (sent, received) = tokio::sync::oneshot::channel();
  let mut sent = Some(sent);
  state.hub.mock_agent("s1", false, move |op| {
    assert!(
      matches!(op, AgentOp::Unretire { items } if items.len() == 1)
    );
    sent.take().unwrap().send(()).unwrap();
    Ok(serde_json::Value::Null)
  });
  let progress: ProgressFn = Arc::new(|_| {});
  restore(
    &state,
    "s1",
    "s1",
    vec![Retired {
      id: "s1".into(),
      name: "s1".into(),
      renamed: None,
      restart: "no".into(),
      was_running: true,
    }],
    &progress,
  )
  .await;
  received.await.unwrap();
}

#[tokio::test]
async fn migration_service_up_failure_restarts_source_and_resets_phase()
 {
  use crate::migrate::tests::{seed_migration, seed_service};
  let state = seed_service(false).await;
  seed_migration(&state, "synced", true).await;
  state.hub.mock_agent("s2", false, |op| {
      assert!(matches!(op, AgentOp::ProjectUp(up) if !up.no_start));
      Ok(serde_json::json!({"containers": [{"service": "notes", "name": "notes-1", "state": "exited"}],
        "images": [{"image": "fixture:1", "id": "i1", "digest": "fixture@sha256:abcd"}]}))
    });
  let (started, mut observed) = tokio::sync::oneshot::channel();
  let mut started = Some(started);
  state.hub.mock_agent("s1", false, move |op| {
    assert!(matches!(op, AgentOp::ProjectStart { .. }));
    started.take().unwrap().send(()).unwrap();
    Ok(serde_json::json!(true))
  });
  let step = Step::ServiceUp {
    images: Default::default(),
    service: "notes".into(),
    instance_id: None,
    expect: None,
    refresh_files_from: None,
  };
  assert!(
    run_step(
      &state,
      "r1",
      &step,
      Arc::new(|_| {}),
      &CancellationToken::new()
    )
    .await
    .is_err()
  );
  observed.try_recv().unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  assert_eq!(
    snap.pending.migrations["notes"].phase,
    crate::pending::MigratePhase::Pending
  );
  assert!(!snap.pending.migrations["notes"].payload.source_stopped);
  assert!(
    snap.deployed.is_empty()
      && snap.world.services["notes"].pins.is_empty()
  );
  state
    .db
    .call(|c| {
      assert_eq!(
        c.query_row("SELECT count(*) FROM cleanups", [], |r| r
          .get::<_, i64>(0))
          .unwrap(),
        0
      );
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_post_sync_step_restarts_source_of_skipped_deploy() {
  use crate::migrate::tests::{seed_migration, seed_service};
  let state = seed_service(false).await;
  seed_migration(&state, "synced", true).await;
  state.hub.mock_agent("s2", false, |op| {
    assert!(matches!(op, AgentOp::EnsureDirs { .. }));
    Err(ApiError::internal("创建目标目录失败"))
  });
  let (started, mut observed) = tokio::sync::oneshot::channel();
  let mut started = Some(started);
  state.hub.mock_agent("s1", false, move |op| {
      assert!(matches!(op, AgentOp::ProjectStart { project, .. } if project == "notes"));
      started.take().unwrap().send(()).unwrap();
      Ok(serde_json::json!(true))
    });
  let steps: Vec<_> = [
    Step::EnsureDirs {
      server: "s2".into(),
      dirs: vec!["/srv/notes/data".into()],
      after_sync: true,
    },
    Step::ServiceUp {
      images: Default::default(),
      service: "notes".into(),
      expect: None,
      refresh_files_from: None,
      instance_id: None,
    },
  ]
  .into_iter()
  .map(|step| StepPlan {
    title: "迁移".into(),
    items: vec![],
    step,
  })
  .collect();
  let run = Arc::new(Mutex::new(Run {
    run_id: "r1".into(),
    plan_id: String::new(),
    actor: None,
    retry_of: None,
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  }));
  let guard = state
    .locks
    .acquire(LockSpec::apply(["notes".into()]), "测试迁移")
    .unwrap();
  execute(
    state.clone(),
    run.clone(),
    steps,
    (0, false, None, None),
    None,
    CancellationToken::new(),
    (guard, vec![]),
  )
  .await;
  observed.try_recv().unwrap();
  assert_eq!(lock(&run).steps[1].status, StepStatus::Skipped);
  let snap = snapshot::load(&state.db).await.unwrap();
  let migration = &snap.pending.migrations["notes"];
  assert_eq!(migration.phase, crate::pending::MigratePhase::Pending);
  assert!(!migration.payload.source_stopped);
}

#[tokio::test]
async fn failed_source_recovery_suggests_restart_on_source() {
  use crate::migrate::tests::{seed_migration, seed_service};
  let state = seed_service(false).await;
  seed_migration(&state, "synced", true).await;
  let mut starts = 0;
  state.hub.mock_agent("s1", false, move |op| {
      match op {
        AgentOp::ProjectStart { project, .. }
          if project == "notes" =>
        {
          starts += 1;
          if starts == 1 {
            return Err(ApiError::internal("启动失败"));
          }
        }
        AgentOp::ProjectStop { project } if project == "notes" => {
          assert_eq!(starts, 1)
        }
        AgentOp::ProjectStatus { .. } => return Ok(serde_json::json!([{
          "project": "notes", "containers": [{"name": "notes-1", "service": "notes", "state": "running"}]
        }])),
        _ => panic!("意外请求"),
      }
      Ok(serde_json::json!(true))
    });
  let cancel = CancellationToken::new();
  let progress: ProgressFn = Arc::new(|_| {});
  let up = Step::ServiceUp {
    images: Default::default(),
    service: "notes".into(),
    instance_id: None,
    expect: None,
    refresh_files_from: None,
  };
  let error = run_step(&state, "r1", &up, progress.clone(), &cancel)
    .await
    .unwrap_err();
  assert!(
    error.hint.unwrap().contains("wharf service restart notes")
  );
  let restart = Step::ServiceRestart {
    service: "notes".into(),
    scheduled: None,
    container: None,
  };
  run_step(&state, "r2", &restart, progress, &cancel)
    .await
    .unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  assert!(!snap.pending.migrations["notes"].payload.source_stopped);
}
