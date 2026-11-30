use super::*;
use tower::ServiceExt;
use wharf_api_types::agent::{CoreMoveAction, CoreMoveControlJob};

async fn restarted_fence(
  with_pending: bool,
) -> (tempfile::TempDir, Arc<AppState>) {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let database = db::Db::open(&path).unwrap();
  database
    .call(move |c| {
      db::set_setting(c, FENCE, Some("move"))?;
      if !with_pending {
        return Ok(());
      }
      crate::pending::put_core_move(
        c,
        "move",
        &PendingCoreMove {
          status: CoreMoveStatus {
            move_id: "move".into(),
            to: "s2".into(),
            ..Default::default()
          },
          fence_hash: hash("fixture"),
          plan: Default::default(),
          image_id: String::new(),
          image: String::new(),
          old_container_id: String::new(),
          bundle_sha256: None,
          bundle_size: None,
          previously_safe: false,
          staged_container: None,
          cutover_gateways_queued: false,
          cutover_target_url_started: false,
          previous_routes: Default::default(),
          participants: vec![],
          cutover_timeout_secs: None,
          source_url: None,
          force_fenced: false,
          normal_recreated: false,
        },
      )
    })
    .await
    .unwrap();
  drop(database);
  let mut state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut state).unwrap();
  s.db = db::Db::open(&path).unwrap();
  s.core_move =
    CoreMove::load_fence_on_boot(&s.db, &s.locks, None, None, None)
      .await
      .unwrap();
  s.safe_mode.store(true, Ordering::Release);
  (dir, state)
}

#[tokio::test]
async fn persisted_fence_reopens_frozen_and_blocks_writes() {
  let (_dir, state) = restarted_fence(true).await;
  assert!(state.core_move.frozen());
  assert!(state.core_move.background_write("测试任务").is_none());
  assert!(
    state
      .db
      .call(|c| db::set_setting(c, "probe", Some("bad")))
      .await
      .is_err()
  );
  let mut request = FenceRequest {
    move_id: "move".into(),
    confirm: "core-move/s2".into(),
    fence_token: OneTimeSecret(String::new()),
  };
  assert!(source_fence(&state, &request).await.is_err());
  request.fence_token = OneTimeSecret("fixture".into());
  assert!(source_fence(&state, &request).await.is_ok());

  let router = axum::Router::new()
    .route(
      "/api/read",
      axum::routing::get(|| async { StatusCode::UNAUTHORIZED }),
    )
    .fallback(|| async { StatusCode::OK })
    .layer(axum::middleware::from_fn_with_state(
      state.clone(),
      crate::audit::layer,
    ))
    .layer(axum::middleware::from_fn_with_state(
      state.clone(),
      freeze_guard,
    ));
  for (method, path, status) in [
    (Method::GET, "/probe", StatusCode::OK),
    (Method::GET, "/agent/ws", StatusCode::OK),
    (Method::GET, "/api/read", StatusCode::UNAUTHORIZED),
    (Method::GET, "/api/export", StatusCode::CONFLICT),
    (
      Method::GET,
      "/api/services/app/terminal",
      StatusCode::CONFLICT,
    ),
    (Method::GET, "/gate/login", StatusCode::CONFLICT),
    (Method::GET, "/oidc/authorize", StatusCode::CONFLICT),
    (Method::POST, "/probe", StatusCode::CONFLICT),
    (Method::PUT, "/probe", StatusCode::CONFLICT),
    (Method::DELETE, "/probe", StatusCode::CONFLICT),
    (Method::POST, "/api/core/move/unfreeze", StatusCode::OK),
    (Method::POST, "/api/core/move/export", StatusCode::OK),
    (Method::POST, "/api/core/move/stage", StatusCode::OK),
  ] {
    let request = Request::builder()
      .method(method)
      .uri(path)
      .body(Body::empty())
      .unwrap();
    assert_eq!(
      router.clone().oneshot(request).await.unwrap().status(),
      status
    );
  }
  assert_eq!(audit_actors(&state).await, Vec::<String>::new());
}

async fn audit_actors(s: &AppState) -> Vec<String> {
  s.db
    .call(|c| {
      let mut stmt = c
        .prepare("SELECT actor FROM audit_log ORDER BY id")
        .map_err(db::sql_err)?;
      stmt
        .query_map([], |r| r.get(0))
        .map_err(db::sql_err)?
        .collect::<Result<_, _>>()
        .map_err(db::sql_err)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn emergency_and_timeout_thaw_after_restart() {
  let (_dir, state) = restarted_fence(false).await;
  let make_request = |confirm: &str, sealed| {
    unfreeze(
      State(state.clone()),
      Auth {
        name: "administrator".into(),
        perms: [Perm::Admin, Perm::Host, Perm::Confirm]
          .into_iter()
          .collect(),
        expires_at: None,
        allowed_from: vec![],
        services: None,
        human: false,
      },
      ConnectInfo("127.0.0.1:7700".parse().unwrap()),
      HeaderMap::new(),
      sealed,
      Json(UnfreezeRequest {
        move_id: "move".into(),
        fence_token: None,
        confirm: confirm.into(),
      }),
    )
  };
  let sealed = Some(Extension(crate::cli_tunnel::Sealed));
  let plain = make_request("core-move/unfreeze/move", None)
    .await
    .err()
    .unwrap();
  assert_eq!(plain.0.code, ErrorCode::Forbidden);
  let unconfirmed = make_request("move", sealed).await.err().unwrap();
  assert_eq!(unconfirmed.0.code, ErrorCode::ConfirmRequired);
  assert!(state.core_move.frozen());
  let status = make_request("core-move/unfreeze/move", sealed)
    .await
    .map_err(|e| e.0)
    .unwrap();
  assert_eq!(status.0.phase, "unfrozen");
  assert_eq!(audit_actors(&state).await, ["administrator"]);
  state
    .db
    .call(|c| db::set_setting(c, "probe", Some("ok")))
    .await
    .unwrap();

  let (_dir, state) = restarted_fence(true).await;
  expire_fence(&state, FENCE_TTL_MS - 1).await.unwrap();
  assert!(state.core_move.frozen());
  expire_fence(&state, FENCE_TTL_MS).await.unwrap();
  assert!(!state.core_move.frozen());
  assert!(!state.is_safe_mode());
  assert_eq!(audit_actors(&state).await, ["system"]);
}

#[tokio::test]
async fn staged_target_restores_bundle_metadata_and_stays_frozen() {
  let (dir, old) = restarted_fence(true).await;
  drop(old);

  let db = db::Db::open(&dir.path().join("core.db")).unwrap();
  let locks = crate::locks::OpLocks::default();
  let sha = "a".repeat(64);
  let core_move = CoreMove::load_fence_on_boot(
    &db,
    &locks,
    Some("move"),
    Some(&format!("{sha}:1024")),
    None,
  )
  .await
  .unwrap();
  assert!(core_move.frozen() && core_move.takeover);
  let pending = db
    .call(|c| Ok(crate::pending::load(c)?.core_move.unwrap()))
    .await
    .unwrap();
  assert_eq!(pending.status.phase, "staged");
  assert_eq!(pending.bundle_sha256.as_deref(), Some(sha.as_str()));
  assert_eq!(pending.bundle_size, Some(1024));
}

#[tokio::test]
async fn source_cannot_thaw_after_cutover_without_rollback() {
  let (_dir, state) = restarted_fence(true).await;
  let mut pending = state
    .db
    .call(|c| Ok(crate::pending::load(c)?.core_move.unwrap()))
    .await
    .unwrap();
  pending.status.phase = "cutting_over".into();
  persist_phase(&state, &pending).await.unwrap();

  let failure = recovery::thaw(
    &state,
    "move".into(),
    "administrator".into(),
    None,
    "测试",
  )
  .await
  .unwrap_err();
  assert_eq!(failure.code, ErrorCode::Conflict);
  assert!(state.core_move.frozen());
}

#[tokio::test]
async fn done_rollback_rejects_offline_source_without_freezing_target()
 {
  let (_dir, state) = restarted_fence(true).await;
  let mut pending = state
    .db
    .call(|c| Ok(crate::pending::load(c)?.core_move.unwrap()))
    .await
    .unwrap();
  pending.status.from = "s1".into();
  pending.status.phase = "done".into();
  pending.old_container_id = "old-id".into();
  state
    .db
    .call(move |c| {
      with_fence_write(c, |c| {
        db::set_setting(c, FENCE, None)?;
        crate::pending::clear(c, KIND, TARGET)?;
        db::set_setting(
          c,
          cutover::COMPLETED,
          Some(&serde_json::to_string(&pending).unwrap()),
        )?;
        db::set_setting(
          c,
          "core_move.retired.s1",
          Some(
            &serde_json::to_string(&RetiredCore {
              move_id: "move".into(),
              container_id: "old-id".into(),
              committed_at: db::now_ms(),
              expires_at: db::now_ms() + 60_000,
            })
            .unwrap(),
          ),
        )
      })?;
      query_only(c, false)
    })
    .await
    .unwrap();
  state.core_move.frozen.store(false, Ordering::Release);
  let err = cutover::rollback_inner(
    &state,
    Auth {
      name: "administrator".into(),
      perms: Default::default(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: false,
    },
    FenceRequest {
      move_id: "move".into(),
      confirm: "core-move/rollback".into(),
      fence_token: OneTimeSecret("fixture".into()),
    },
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert_eq!(err.message, "旧机 agent 离线，回退已拒绝");
  assert!(!state.core_move.frozen());
  state
    .db
    .call(|c| {
      assert!(db::setting(c, FENCE)?.is_none());
      assert_eq!(cutover::load(c)?.unwrap().status.phase, "done");
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cutover_without_sso_does_not_initialize_gate_seeds() {
  let (_dir, state) = restarted_fence(true).await;
  let mut pending = state
    .db
    .call(|c| Ok(crate::pending::load(c)?.core_move.unwrap()))
    .await
    .unwrap();
  pending.plan.listen = "127.0.0.1:7700".into();
  assert!(
    cutover::gateways(&state, &pending)
      .await
      .unwrap()
      .is_empty()
  );
  assert!(
    state
      .db
      .call(|c| db::setting(c, "gate.rt_key"))
      .await
      .unwrap()
      .is_none()
  );
}

async fn cutover_fixture(
  phase: &str,
) -> (tempfile::TempDir, Arc<AppState>, FenceRequest) {
  let (dir, state) = restarted_fence(true).await;
  let mut p = state
    .db
    .call(|c| Ok(cutover::load(c)?.unwrap()))
    .await
    .unwrap();
  p.status.phase = phase.into();
  p.status.from = "s1".into();
  p.plan.listen = "127.0.0.1:7700".into();
  p.plan.core_url = "https://core.example.test".into();
  persist_phase(&state, &p).await.unwrap();
  let fence = FenceRequest {
    move_id: p.status.move_id,
    confirm: "core-move/s2".into(),
    fence_token: OneTimeSecret("fixture".into()),
  };
  (dir, state, fence)
}

fn disconnect_on_set_core_url(state: &Arc<AppState>) {
  let weak = Arc::downgrade(state);
  state.hub.mock_core_move_agent("s2", move |op| match op {
    AgentOp::CoreMoveControl(CoreMoveControlJob {
      action: CoreMoveAction::CheckStaged { .. },
      ..
    }) => Some(Ok(serde_json::json!({"container_id": "target"}))),
    AgentOp::SetCoreUrl(_) => {
      weak.upgrade().unwrap().hub.disconnect("s2");
      None
    }
    _ => panic!("unexpected RPC: {op:?}"),
  });
}

#[tokio::test]
async fn cutover_queues_old_stop_when_target_disconnects_before_url_reply()
 {
  let (_dir, state, fence) = cutover_fixture("staged").await;
  disconnect_on_set_core_url(&state);
  state.hub.mock_core_move_agent("s1", |op| {
    assert!(matches!(
      op,
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::StopOld { .. },
        ..
      })
    ));
    Some(Ok(serde_json::json!({})))
  });
  let status = cutover::cutover_inner(&state, &fence).await.unwrap();
  assert_eq!(status.phase, "cutting_over");
  assert!(!state.hub.is_online("s2"));
}

#[tokio::test]
async fn cutover_replays_old_stop_after_target_has_left_source() {
  let (_dir, state, fence) = cutover_fixture("staged").await;
  disconnect_on_set_core_url(&state);
  let mut failed = false;
  state.hub.mock_core_move_agent("s1", move |op| {
    assert!(matches!(
      op,
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::StopOld { .. },
        ..
      })
    ));
    Some(if std::mem::replace(&mut failed, true) {
      Ok(serde_json::json!({}))
    } else {
      Err(crate::hub::offline("s1"))
    })
  });
  let error =
    cutover::cutover_inner(&state, &fence).await.unwrap_err();
  assert_eq!(error.code, ErrorCode::AgentOffline);
  let pending = state
    .db
    .call(|c| Ok(cutover::load(c)?.unwrap()))
    .await
    .unwrap();
  assert_eq!(pending.status.phase, "cutting_over");
  assert!(pending.cutover_gateways_queued);
  assert!(pending.cutover_target_url_started);
  assert!(!state.hub.is_online("s2"));
  cutover::cutover_inner(&state, &fence).await.unwrap();
}

#[tokio::test]
async fn source_commit_bounds_check_old_on_a_stale_connection() {
  let (_dir, state, fence) = cutover_fixture("cutting_over").await;
  state.hub.mock_core_move_agent("s1", |op| {
    assert!(matches!(
      op,
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::CheckOld { .. },
        ..
      })
    ));
    None
  });
  let error = tokio::time::timeout(
    Duration::from_secs(5),
    cutover::commit_inner(
      &state,
      Auth {
        name: "administrator".into(),
        perms: Default::default(),
        expires_at: None,
        allowed_from: vec![],
        services: None,
        human: false,
      },
      cutover::CommitRequest {
        fence,
        force_fence: false,
      },
    ),
  )
  .await
  .unwrap()
  .unwrap_err();
  assert_eq!(error.0.code, ErrorCode::AgentOffline);
}

#[tokio::test]
async fn force_fence_commit_evicts_stale_source_and_advances() {
  use std::sync::atomic::AtomicUsize;

  let (_dir, mut state, fence) = cutover_fixture("staged").await;
  Arc::get_mut(&mut state).unwrap().core_move.takeover = true;
  let mut p = state
    .db
    .call(|c| Ok(cutover::load(c)?.unwrap()))
    .await
    .unwrap();
  p.participants = vec!["s1".into(), "s2".into()];
  p.old_container_id = "old-id".into();
  persist_phase(&state, &p).await.unwrap();

  let checks = Arc::new(AtomicUsize::new(0));
  let seen_checks = checks.clone();
  state.hub.mock_core_move_agent("s1", move |op| {
    assert!(matches!(
      op,
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::CheckOld { .. },
        ..
      })
    ));
    seen_checks.fetch_add(1, Ordering::Relaxed);
    None
  });
  let target_url = Arc::new(AtomicBool::new(false));
  let seen_url = target_url.clone();
  state.hub.mock_core_move_agent("s2", move |op| match op {
    AgentOp::SetCoreUrl(_) => {
      seen_url.store(true, Ordering::Relaxed);
      Some(Ok(serde_json::Value::Null))
    }
    _ => panic!("unexpected RPC: {op:?}"),
  });
  let make_auth = || Auth {
    name: "administrator".into(),
    perms: Default::default(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: false,
  };
  let make_fence = || FenceRequest {
    move_id: fence.move_id.clone(),
    confirm: fence.confirm.clone(),
    fence_token: fence.fence_token.clone(),
  };

  tokio::time::pause();
  let started = tokio::time::Instant::now();
  let first = cutover::commit_inner(
    &state,
    make_auth(),
    cutover::CommitRequest {
      fence: make_fence(),
      force_fence: true,
    },
  )
  .await
  .unwrap_err();
  let elapsed = started.elapsed();
  tokio::time::resume();

  assert_eq!(first.0.code, ErrorCode::AgentOffline);
  assert!(elapsed < Duration::from_secs(35));
  assert!(!state.hub.is_online("s1"));
  assert_eq!(checks.load(Ordering::Relaxed), 1);

  let second = cutover::commit_inner(
    &state,
    make_auth(),
    cutover::CommitRequest {
      fence: make_fence(),
      force_fence: true,
    },
  )
  .await
  .unwrap_err();
  assert_eq!(second.0.code, ErrorCode::NotFound);
  assert_eq!(checks.load(Ordering::Relaxed), 1);
  assert!(target_url.load(Ordering::Relaxed));
}

#[tokio::test]
async fn thaw_times_out_instead_of_hanging_when_write_guard_is_held()
{
  let (_dir, state) = restarted_fence(true).await;
  let held = state.core_move.writes.clone().read_owned().await;
  tokio::time::pause();
  let error = tokio::time::timeout(
    Duration::from_secs(90),
    recovery::thaw(
      &state,
      "move".into(),
      "administrator".into(),
      None,
      "测试",
    ),
  )
  .await
  .unwrap()
  .unwrap_err();
  tokio::time::resume();
  assert_eq!(error.code, ErrorCode::Busy);
  assert!(state.core_move.frozen());

  drop(held);
  let status = recovery::thaw(
    &state,
    "move".into(),
    "administrator".into(),
    None,
    "测试",
  )
  .await
  .unwrap();
  assert_eq!(status.phase, "unfrozen");
  assert!(!state.core_move.frozen());
}

#[tokio::test(start_paused = true)]
async fn freeze_drains_writes_without_delaying_reads() {
  use axum::routing::{get, post};
  use tokio::{
    sync::Notify,
    time::{Instant, sleep, timeout},
  };

  for seconds in [5, 70] {
    let state = crate::rules::tests::test_state();
    let writing = Arc::new(Notify::new());
    let entered = writing.clone();
    let router = axum::Router::new()
      .route(
        "/api/slow-write",
        post(move || async move {
          entered.notify_one();
          sleep(Duration::from_secs(seconds)).await;
          StatusCode::OK
        }),
      )
      .route("/api/probe", get(|| async { StatusCode::OK }))
      .layer(axum::middleware::from_fn_with_state(
        state.clone(),
        freeze_guard,
      ));
    let request = |method, path| {
      Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap()
    };
    let writer = tokio::spawn(
      router
        .clone()
        .oneshot(request(Method::POST, "/api/slow-write")),
    );
    writing.notified().await;
    let draining = Arc::new(Notify::new());
    let started = draining.clone();
    let start = Instant::now();
    let freeze = tokio::spawn(async move {
      let _draining = state.core_move.start_drain();
      started.notify_one();
      let _writes = state.core_move.drain_writes().await?;
      state.core_move.frozen.store(true, Ordering::Release);
      Ok::<_, ApiError>(())
    });
    draining.notified().await;
    assert_eq!(
      timeout(
        Duration::from_secs(1),
        router.clone().oneshot(request(Method::GET, "/api/probe"))
      )
      .await
      .unwrap()
      .unwrap()
      .status(),
      StatusCode::OK,
    );
    assert_eq!(
      router
        .oneshot(request(Method::POST, "/api/slow-write"))
        .await
        .unwrap()
        .status(),
      StatusCode::CONFLICT,
    );
    let outcome = freeze.await.unwrap();
    if seconds == 5 {
      outcome.unwrap();
      assert!(
        (Duration::from_secs(5)..Duration::from_secs(6))
          .contains(&start.elapsed())
      );
    } else {
      let error = outcome.unwrap_err();
      assert_eq!(error.code, ErrorCode::Busy);
      assert!(error.hint.unwrap().contains("POST /api/slow-write"));
      assert!(
        (Duration::from_secs(55)..=Duration::from_secs(65))
          .contains(&start.elapsed())
      );
    }
    assert_eq!(
      writer.await.unwrap().unwrap().status(),
      StatusCode::OK
    );
  }
}

const READ_TOKEN: &str = "test-core-move-read";

async fn doctor_edge_fixture(state: &AppState) {
  state.db.call(|c| {
    c.execute(
      "INSERT INTO api_tokens (name, hash, scope, created_at) VALUES ('fixture', ?1, 'read', 0)",
      [crate::auth::hash_token(READ_TOKEN)],
    ).map_err(db::sql_err)?;
    db::apply_write(c, &db::Write::Upsert {
      kind: crate::world::KIND_EDGE.into(),
      name: "app".into(),
      spec: serde_json::json!({"kind": "worker", "account": "example"}),
      meta: serde_json::json!({}),
    })
  }).await.unwrap();
}

fn read_request(path: &str) -> Request {
  let mut request = Request::builder()
    .uri(path)
    .header(header::AUTHORIZATION, format!("Bearer {READ_TOKEN}"))
    .body(Body::empty())
    .unwrap();
  request.extensions_mut().insert(crate::cli_tunnel::Sealed);
  request
}

#[tokio::test]
async fn frozen_doctor_and_edge_gets_do_not_attempt_database_writes()
{
  use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

  let state = crate::rules::tests::test_state();
  doctor_edge_fixture(&state).await;
  let writes = Arc::new(AtomicU64::new(0));
  let seen = writes.clone();
  state
    .db
    .call(move |c| {
      query_only(c, true)?;
      c.authorizer(Some(move |event: AuthContext<'_>| {
        if matches!(
          event.action,
          AuthAction::Insert { .. }
            | AuthAction::Update { .. }
            | AuthAction::Delete { .. }
        ) {
          seen.fetch_add(1, Ordering::Relaxed);
        }
        Authorization::Allow
      }));
      Ok(())
    })
    .await
    .unwrap();
  state.core_move.frozen.store(true, Ordering::Release);

  let router = crate::api::router(state);
  for path in ["/api/doctor", "/api/edge/app?sync=1"] {
    let response =
      router.clone().oneshot(read_request(path)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path}");
  }
  assert_eq!(writes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn drain_waits_for_an_admitted_doctor_request() {
  use tokio::{sync::Notify, time::timeout};

  let state = crate::rules::tests::test_state();
  doctor_edge_fixture(&state).await;
  let locked = Arc::new(Notify::new());
  let entered = locked.clone();
  let (release, blocked) = std::sync::mpsc::channel::<()>();
  let db = state.db.clone();
  let hold = tokio::spawn(async move {
    db.call(move |c| {
      // 放过鉴权查询，只暂停 doctor 读取配置。
      c.authorizer(Some(
        move |event: rusqlite::hooks::AuthContext<'_>| {
          if matches!(
            event.action,
            rusqlite::hooks::AuthAction::Read {
              table_name: "resources",
              ..
            }
          ) {
            entered.notify_one();
            let _ = blocked.recv();
          }
          rusqlite::hooks::Authorization::Allow
        },
      ));
      Ok(())
    })
    .await
    .unwrap();
  });
  hold.await.unwrap();
  let doctor = tokio::spawn(
    crate::api::router(state.clone())
      .oneshot(read_request("/api/doctor")),
  );
  timeout(Duration::from_secs(5), locked.notified())
    .await
    .unwrap();
  let _draining = state.core_move.start_drain();
  let drain = state.core_move.drain_writes();
  tokio::pin!(drain);
  assert!(
    timeout(Duration::from_millis(25), &mut drain)
      .await
      .is_err()
  );
  drop(release);
  assert_eq!(doctor.await.unwrap().unwrap().status(), StatusCode::OK);
  timeout(Duration::from_secs(5), drain)
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn shutdown_wal_checkpoint_skips_when_frozen() {
  let (_dir, state) = restarted_fence(true).await;
  assert!(state.core_move.frozen());
  assert!(
    state.core_move.background_write("停机 WAL 落盘").is_none()
  );
}

#[tokio::test]
async fn finish_in_committed_state_skips_recreate_on_resume() {
  use std::sync::atomic::AtomicUsize;

  let (dir, mut state) = restarted_fence(true).await;
  Arc::get_mut(&mut state).unwrap().data_dir =
    dir.path().to_path_buf();
  let token = cutover::proof(&state, "move").unwrap();
  let mut p = state
    .db
    .call(|c| Ok(cutover::load(c)?.unwrap()))
    .await
    .unwrap();
  p.status.from = "s1".into();
  p.status.to = "s2".into();
  p.status.phase = "committed".into();
  p.plan.listen = "127.0.0.1:7700".into();
  p.plan.backup_to = Some("s1".into());
  p.staged_container = Some("staged-id".into());
  p.fence_hash = hash(&token.0);
  state
    .db
    .call(move |c| {
      with_fence_write(c, |c| {
        db::set_setting(c, FENCE, None)?;
        db::set_setting(c, cutover::LOCAL_TAKEOVER, Some("move"))?;
        crate::pending::put_core_move(c, "move", &p)
      })?;
      query_only(c, false)
    })
    .await
    .unwrap();
  state.core_move.frozen.store(false, Ordering::Release);

  let recreate_calls = Arc::new(AtomicUsize::new(0));
  let cleanup_calls = Arc::new(AtomicUsize::new(0));
  {
    let r = recreate_calls.clone();
    let c = cleanup_calls.clone();
    state.hub.mock_core_move_agent("s2", move |op| match op {
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::RecreateNormal { .. },
        ..
      }) => {
        r.fetch_add(1, Ordering::Relaxed);
        Some(Ok(serde_json::json!({})))
      }
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::CleanupStage,
        ..
      }) => {
        c.fetch_add(1, Ordering::Relaxed);
        Some(Ok(serde_json::json!({})))
      }
      _ => panic!("unexpected s2 RPC: {op:?}"),
    });
  }
  {
    let c = cleanup_calls.clone();
    state.hub.mock_core_move_agent("s1", move |op| match op {
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        action: CoreMoveAction::CleanupStage,
        ..
      }) => {
        c.fetch_add(1, Ordering::Relaxed);
        Some(Ok(serde_json::json!({})))
      }
      _ => panic!("unexpected s1 RPC: {op:?}"),
    });
  }

  let make_auth = || Auth {
    name: "administrator".into(),
    perms: [Perm::Admin, Perm::Host, Perm::Confirm]
      .into_iter()
      .collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: false,
  };
  let make_fence = || FenceRequest {
    move_id: "move".into(),
    confirm: "core-move/s2".into(),
    fence_token: token.clone(),
  };
  let sealed = Some(Extension(crate::cli_tunnel::Sealed));

  let first = cutover::finish(
    State(state.clone()),
    make_auth(),
    ConnectInfo("127.0.0.1:7700".parse().unwrap()),
    HeaderMap::new(),
    sealed,
    Json(cutover::FinishRequest {
      fence: make_fence(),
      complete: false,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap()
  .0;
  assert_eq!(first.phase, "committed");
  assert_eq!(recreate_calls.load(Ordering::Relaxed), 1);
  assert_eq!(cleanup_calls.load(Ordering::Relaxed), 2);

  let session = cutover::session(
    State(state.clone()),
    make_auth(),
    sealed,
    Json(cutover::SessionRequest {
      confirm: "core-move/s2".into(),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap()
  .0;
  assert!(session.normal_recreated);

  let done = cutover::finish(
    State(state.clone()),
    make_auth(),
    ConnectInfo("127.0.0.1:7700".parse().unwrap()),
    HeaderMap::new(),
    sealed,
    Json(cutover::FinishRequest {
      fence: make_fence(),
      complete: true,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap()
  .0;
  assert_eq!(done.phase, "done");
  assert_eq!(recreate_calls.load(Ordering::Relaxed), 1);
  assert_eq!(cleanup_calls.load(Ordering::Relaxed), 2);
}
