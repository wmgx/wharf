use super::*;
use axum::{
  body::Body,
  http::{Method, Request, StatusCode},
};
use serde_json::json;
use tower::ServiceExt;
use wharf_api_types::{
  ErrorCode,
  plan::{Action, Layer, PlanRequest, PlanStatus},
  spec::{Change, Fleet},
};

fn auth(services: Option<&[&str]>) -> Auth {
  Auth {
    name: "tester".into(),
    perms: [Perm::Read, Perm::Plan, Perm::Apply].into(),
    services: services
      .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  }
}

fn item(address: &str, action: Action) -> PlanItem {
  PlanItem {
    id: 1,
    address: address.into(),
    layer: Layer::Config,
    action,
    before: None,
    after: None,
    impacts: vec![],
    reason: String::new(),
    changes: vec![],
    host_access: vec![],
    dependents: vec![],
    hidden_dependents: 0,
    stopping_service: false,
    auto_included_reason: None,
    hint: None,
  }
}

#[test]
fn plan_attaches_involved_notes_and_redacts() {
  let mut world = World::default();
  for name in ["s1", "s2"] {
    world.servers.insert(
      name.into(),
      crate::world::ServerRow {
        settings: Default::default(),
        version: 0,
      },
    );
  }
  let fleet: Fleet = serde_json::from_value(json!({
    "services": {
      "blog": {"server": "s1", "source": {"image": "nginx:1"}},
      "other": {"server": "s2", "source": {"image": "nginx:1"}}
    },
    "gateways": {
      "gw": {"kind": "caddy", "server": "s1", "default": true}
    },
    "routes": [
      {"hostname": "blog.example.test", "service": "blog"}
    ]
  }))
  .unwrap();
  world.merge_with(&fleet).unwrap();
  let mut snap = Snapshot {
    world: world.clone(),
    ..Default::default()
  };
  snap.notes.insert(
    "blog".into(),
    "升级前先停 worker\nwharf-enc:v1:SECRET_LINE".into(),
  );
  snap.notes.insert("other".into(), "无关服务备注".into());
  // 模拟已删服务残留的孤儿 service_notes。
  snap.notes.insert("ghost".into(), "已删旧服务残留".into());
  snap.server_notes.insert("s1".into(), "s1 内存小".into());
  snap.server_notes.insert("s2".into(), "s2 无关机".into());
  snap
    .route_notes
    .insert("blog.example.test".into(), "公开博客入口".into());

  let (attached, omitted) = collect_plan_notes(
    &snap,
    &world,
    &[
      item("service/blog", Action::Update),
      item("route/blog.example.test", Action::Update),
      item("service/ghost", Action::Create),
    ],
    &[],
  );
  assert_eq!(omitted, 0);
  assert_eq!(
    attached,
    vec![
      PlanNote {
        address: "service/blog".into(),
        note: "升级前先停 worker".into(),
      },
      PlanNote {
        address: "route/blog.example.test".into(),
        note: "公开博客入口".into(),
      },
      PlanNote {
        address: "server/s1".into(),
        note: "s1 内存小".into(),
      },
    ]
  );
  assert!(collect_plan_notes(&snap, &world, &[], &[]).0.is_empty());
}

#[test]
fn plan_notes_respect_scope_and_compact() {
  let mut plan = Plan {
    plan_id: "p1".into(),
    status: PlanStatus::Pending,
    created_at: Utc::now(),
    expires_at: Utc::now(),
    base_versions: Default::default(),
    service_action: None,
    inputs: None,
    items: vec![],
    warnings: vec![],
    needs_host: vec![],
    needs_confirm: vec![],
    suggest: vec![],
    note: None,
    notes: vec![
      PlanNote {
        address: "service/blog".into(),
        note: "a".repeat(500),
      },
      PlanNote {
        address: "service/other".into(),
        note: "不该看到".into(),
      },
      PlanNote {
        address: "route/blog.example.test".into(),
        note: "允许路由".into(),
      },
      PlanNote {
        address: "server/s1".into(),
        note: "服务器备注".into(),
      },
    ],
    can_arm: false,
    require_armed: false,
    targets: vec![],
    impact_scope: None,
    preflight: vec![],
    preflight_exempt: false,
    preflight_timed_out: false,
  };
  let scope: BTreeSet<String> = ["blog".into()].into();
  let visible_routes: BTreeSet<String> =
    ["blog.example.test".into()].into();
  project_plan_notes(&mut plan, Some(&scope), &visible_routes);
  assert_eq!(
    plan
      .notes
      .iter()
      .map(|n| n.address.as_str())
      .collect::<Vec<_>>(),
    ["service/blog", "route/blog.example.test"]
  );
  compact_plan_notes(&mut plan.notes);
  assert!(plan.notes[0].note.ends_with("…（已截断）"));
  assert!(plan.notes[0].note.chars().count() < 420);
}

#[tokio::test]
async fn legacy_plan_deserialize_and_zero_drift() {
  let legacy: Plan = serde_json::from_value(json!({
    "plan_id": "p_old",
    "status": "pending",
    "created_at": "2026-01-01T00:00:00Z",
    "expires_at": "2026-01-01T01:00:00Z",
    "base_versions": {},
    "items": []
  }))
  .unwrap();
  assert!(legacy.notes.is_empty());

  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "app".into(),
          spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  let before_snap =
    crate::snapshot::load_inner(&state.db).await.unwrap();
  let before_hash = crate::snapshot::service_hash(
    &before_snap.world,
    &before_snap.net(&before_snap.world),
    "app",
    &before_snap.render_values(&before_snap.world, "app"),
    None,
  )
  .unwrap();

  state
    .db
    .call(|c| {
      db::set_setting(c, notes::GLOBAL_NOTE_KEY, Some("全局经验"))?;
      db::set_service_note(c, "app", "单服备忘")?;
      c.execute(
        "INSERT INTO resource_notes (kind, name, note, updated_at) VALUES ('server', 's1', '主节点备忘', 1)",
        [],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let mut after_snap =
    crate::snapshot::load_inner(&state.db).await.unwrap();
  let after_hash = crate::snapshot::service_hash(
    &after_snap.world,
    &after_snap.net(&after_snap.world),
    "app",
    &after_snap.render_values(&after_snap.world, "app"),
    None,
  )
  .unwrap();
  assert_eq!(before_hash, after_hash);

  let hash_for_mock = after_hash.clone();
  state.hub.mock_agent("s1", false, move |op| match op {
    wharf_api_types::agent::AgentOp::ProjectStatus { .. } => {
      Ok(json!([{
        "project": "app",
        "hash": hash_for_mock,
        "containers": [{"service":"app","name":"app-app-1","state":"running"}]
      }]))
    }
    wharf_api_types::agent::AgentOp::ResolveImages(job) => Ok(json!(
      job
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": format!("sha256:{}", "a".repeat(64)),
          "config": "new-image",
        }))
        .collect::<Vec<_>>()
    )),
    other => panic!("计划期发了意外请求: {other:?}"),
  });
  let applied_row: wharf_api_types::view::Applied =
    serde_json::from_value(json!({
      "hash": after_hash,
      "at": "2026-01-01T00:00:00Z",
      "image": "nginx:1",
      "image_id": "old-image",
    }))
    .unwrap();
  after_snap.applied.insert("app".into(), applied_row.clone());

  let planned = crate::planner::make_plan_inner(
    &state,
    PlanRequest::default(),
    after_snap,
    false,
    true,
  )
  .await
  .unwrap();
  assert!(planned.plan.items.is_empty(), "{:?}", planned.plan.items);
  assert!(planned.plan.notes.is_empty());

  let mut change_snap =
    crate::snapshot::load_inner(&state.db).await.unwrap();
  change_snap.applied.insert("app".into(), applied_row);
  let changed = crate::planner::make_plan_inner(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        name: "app".into(),
        spec: serde_json::from_value(
          json!({"server":"s1","source":{"image":"nginx:2"}}),
        )
        .unwrap(),
        no_defaults: false,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      ..Default::default()
    },
    change_snap,
    false,
    true,
  )
  .await
  .unwrap();
  assert!(!changed.plan.items.is_empty());
  let addrs: Vec<&str> = changed
    .plan
    .notes
    .iter()
    .map(|n| n.address.as_str())
    .collect();
  assert_eq!(addrs, vec!["service/app", "server/s1"]);
}

#[tokio::test]
async fn brief_aggregates_and_filters_scoped_token() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "svc-a".into(),
          spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "svc-b".into(),
          spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
          meta: json!({}),
        },
      )?;
      db::set_setting(
        c,
        notes::GLOBAL_NOTE_KEY,
        Some("集群约定\nwharf-enc:v1:CIPHER"),
      )?;
      let run = Run {
        run_id: "r_1".into(),
        plan_id: "p_1".into(),
        status: wharf_api_types::plan::RunStatus::Succeeded,
        actor: Some("令牌 ops".into()),
        retry_of: None,
        started_at: Utc::now(),
        finished_at: None,
        steps: vec![],
      };
      c.execute(
        "INSERT INTO plans (id,status,body,steps,writes,created_at,expires_at)
         VALUES ('p_1','applied',?1,'[]','[]',1,2)",
        [json!({"note": "升级 svc-a"}).to_string()],
      )
      .map_err(db::sql_err)?;
      c.execute(
        "INSERT INTO runs (id,plan_id,status,body,started_at)
         VALUES ('r_1','p_1','succeeded',?1,1)",
        [serde_json::to_string(&run).unwrap()],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let err = show(
    State(state.clone()),
    auth(None),
    Query(BriefApiQuery {
      runs: Some(0),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(err.code, ErrorCode::InvalidInput);

  let Json(full) = show(
    State(state.clone()),
    auth(None),
    Query(BriefApiQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(!full.core.scoped);
  assert_eq!(full.servers.len(), 1);
  assert_eq!(full.counts.services_total, 2);
  assert_eq!(full.global_note.as_deref(), Some("集群约定"));
  assert!(full.has_sealed_global_note);
  assert_eq!(full.recent_runs.len(), 1);
  assert_eq!(
    full.recent_runs[0].plan_note.as_deref(),
    Some("升级 svc-a")
  );

  let Json(scoped) = show(
    State(state.clone()),
    auth(Some(&["svc-a"])),
    Query(BriefApiQuery {
      all_services: true,
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(scoped.core.scoped);
  assert!(scoped.servers.is_empty());
  assert!(scoped.global_note.is_none());
  assert!(!scoped.has_sealed_global_note);
  assert_eq!(scoped.counts.services_total, 1);
  assert_eq!(scoped.services.len(), 1);
  assert_eq!(scoped.services[0].name, "svc-a");
}

#[tokio::test]
async fn brief_and_global_note_read_only_when_frozen() {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let database = db::Db::open(&path).unwrap();
  database
    .call(|c| {
      db::set_setting(c, "core_move.fence", Some("move"))?;
      db::set_setting(c, notes::GLOBAL_NOTE_KEY, Some("冻结前备忘"))
    })
    .await
    .unwrap();
  drop(database);

  let mut state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut state).unwrap();
  s.db = db::Db::open(&path).unwrap();
  s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
    &s.db, &s.locks, None, None, None,
  )
  .await
  .unwrap();
  assert!(state.core_move.frozen());

  let Json(note) =
    notes::global_get(State(state.clone()), auth(None))
      .await
      .map_err(|e| e.0)
      .unwrap();
  assert_eq!(note.note.as_deref(), Some("冻结前备忘"));

  let Json(brief) = show(
    State(state.clone()),
    auth(None),
    Query(BriefApiQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(brief.core.frozen);
  assert_eq!(brief.global_note.as_deref(), Some("冻结前备忘"));

  let router = axum::Router::new()
    .route(
      "/api/note",
      axum::routing::get(|| async { StatusCode::OK })
        .put(|| async { StatusCode::OK }),
    )
    .layer(axum::middleware::from_fn_with_state(
      state.clone(),
      crate::core_move::freeze_guard,
    ));
  let get_resp = router
    .clone()
    .oneshot(
      Request::builder()
        .method(Method::GET)
        .uri("/api/note")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(get_resp.status(), StatusCode::OK);
  let put_resp = router
    .oneshot(
      Request::builder()
        .method(Method::PUT)
        .uri("/api/note")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(put_resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn plan_attaches_active_decisions_and_keeps_zero_drift() {
  use wharf_api_types::knowledge::{
    CreateDecisionRequest, DecisionStatus, UpdateDecisionRequest,
  };

  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "blog".into(),
          spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  let before = crate::snapshot::load_inner(&state.db).await.unwrap();
  let before_hash = crate::snapshot::service_hash(
    &before.world,
    &before.net(&before.world),
    "blog",
    &before.render_values(&before.world, "blog"),
    None,
  )
  .unwrap();

  let Json(active_dec) = crate::knowledge::decisions::create(
    State(state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    Json(CreateDecisionRequest {
      target: Some("service/blog".into()),
      title: "坚持单实例".into(),
      reason: "SQLite 不支持多容器写锁".into(),
      alternatives: String::new(),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let Json(old_dec) = crate::knowledge::decisions::create(
    State(state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    Json(CreateDecisionRequest {
      target: Some("service/blog".into()),
      title: "历史过期方案".into(),
      reason: "已废弃".into(),
      alternatives: String::new(),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let _ = crate::knowledge::decisions::update(
    State(state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    axum::extract::Path(old_dec.id),
    Json(UpdateDecisionRequest {
      status: Some(DecisionStatus::Archived),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();

  let snap = crate::snapshot::load_inner(&state.db).await.unwrap();
  let after_hash = crate::snapshot::service_hash(
    &snap.world,
    &snap.net(&snap.world),
    "blog",
    &snap.render_values(&snap.world, "blog"),
    None,
  )
  .unwrap();
  assert_eq!(before_hash, after_hash);

  let (attached, _) = collect_plan_notes(
    &snap,
    &snap.world,
    &[item("service/blog", Action::Update)],
    &[],
  );
  assert_eq!(attached.len(), 1);
  assert_eq!(attached[0].address, "service/blog");
  assert!(attached[0].note.contains(&active_dec.id));
  assert!(attached[0].note.contains("坚持单实例"));
  assert!(!attached[0].note.contains("历史过期方案"));
}

#[tokio::test]
async fn brief_includes_open_handoffs_and_kb_stays_read_only_when_frozen()
 {
  use wharf_api_types::knowledge::{
    CreateHandoffRequest, HandoffStatus, UpdateHandoffRequest,
  };

  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let seed_state = {
    let mut s = crate::rules::tests::test_state();
    Arc::get_mut(&mut s).unwrap().db = db::Db::open(&path).unwrap();
    s
  };
  let Json(global_hof) = crate::knowledge::handoffs::create(
    State(seed_state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    Json(CreateHandoffRequest {
      target: None,
      summary: "全局交接事项".into(),
      remaining: "观察重启".into(),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let Json(done_hof) = crate::knowledge::handoffs::create(
    State(seed_state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    Json(CreateHandoffRequest {
      target: None,
      summary: "已完结交接".into(),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let _ = crate::knowledge::handoffs::update(
    State(seed_state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    axum::extract::Path(done_hof.id),
    Json(UpdateHandoffRequest {
      status: Some(HandoffStatus::Done),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let _ = crate::knowledge::handoffs::create(
    State(seed_state.clone()),
    auth(None),
    axum::Extension(crate::audit::AuditSlot::default()),
    Json(CreateHandoffRequest {
      target: Some("service/svc-a".into()),
      summary: "svc-a 专属交接".into(),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  seed_state
    .db
    .call(|c| db::set_setting(c, "core_move.fence", Some("move")))
    .await
    .unwrap();
  drop(seed_state);

  let mut state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut state).unwrap();
  s.db = db::Db::open(&path).unwrap();
  s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
    &s.db, &s.locks, None, None, None,
  )
  .await
  .unwrap();
  assert!(state.core_move.frozen());

  let Json(full) = show(
    State(state.clone()),
    auth(None),
    Query(BriefApiQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(full.handoffs.len(), 2);
  assert!(full.handoffs.iter().any(|h| h.id == global_hof.id));
  assert!(!full.handoffs.iter().any(|h| h.summary == "已完结交接"));

  let Json(scoped) = show(
    State(state.clone()),
    auth(Some(&["svc-a"])),
    Query(BriefApiQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(scoped.handoffs.len(), 1);
  assert_eq!(scoped.handoffs[0].summary, "svc-a 专属交接");

  // 冻结态下全部 KB GET 正常只读返回
  assert!(
    crate::knowledge::incidents::list(
      State(state.clone()),
      auth(None),
      Query(Default::default()),
    )
    .await
    .is_ok()
  );
  assert!(
    crate::error_hints::list(
      State(state.clone()),
      auth(None),
      Query(Default::default()),
    )
    .await
    .is_ok()
  );
}
