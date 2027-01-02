use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  view::{Perm, RouteView, ServiceView},
};

use crate::{auth::Auth, db};

use super::super::{
  BriefQuery,
  gateways::{RouteListQuery, matches_route},
  services::{
    ServiceListQuery, ServiceQuery, list_services, matches_service,
    show_service,
  },
  vault::{VaultRequest, set_vault, show_vault},
};

#[tokio::test]
async fn service_list_and_show_filter_shared_volume_links() {
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    for (kind, name, spec) in [
      ("server", "s1", json!({})),
      ("service", "photos", json!({
        "server":"s1", "source":{"image":"nginx:1"}, "tags":["试验"],
        "volumes":[{"name":"data","target":"/data"}]
      })),
      ("service", "secret-indexer", json!({
        "server":"s1", "source":{"image":"nginx:1"}, "tags":["试验"],
        "volumes":[{"name":"data","target":"/data","from_service":"photos:data"}]
      })),
    ] {
      db::apply_write(c, &db::Write::Upsert {
        kind: kind.into(), name: name.into(), spec, meta: json!({}),
      })?;
    }
    Ok(())
  }).await.unwrap();
  let scoped = |name: &str| Auth {
    name: "reader".into(),
    perms: [Perm::Read].into(),
    services: Some([name.into()].into()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  };
  for name in ["photos", "secret-indexer"] {
    let Json(list) = list_services(
      State(state.clone()),
      scoped(name),
      Query(ServiceListQuery {
        tag: Some(" 试验 ".into()),
        brief: BriefQuery {
          brief: Some("1".into()),
          ..Default::default()
        },
        ..Default::default()
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].spec.tags.contains("试验"));
    let Json(show) = show_service(
      State(state.clone()),
      scoped(name),
      Path(name.into()),
      Query(ServiceQuery { reveal: false }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    for view in [&list[0], &show] {
      assert_eq!(view.name, name);
      assert!(view.uses.is_empty());
      assert!(view.used_by.is_empty());
    }
  }
}

#[tokio::test]
async fn cli_note_preserves_sealed_and_strips_on_read() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "app".into(),
          spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
          meta: json!({}),
        },
      )?;
      db::set_service_note(c, "app", "公开\nwharf-enc:v1:AAAA")
    })
    .await
    .unwrap();
  let auth = |human| Auth {
    name: "fixture".into(),
    perms: [Perm::Read, Perm::Apply].into(),
    services: None,
    allowed_from: vec![],
    expires_at: None,
    human,
  };
  let request = serde_json::from_value(
    json!({"note": "新备注\nwharf-enc:v1:假的"}),
  )
  .unwrap();
  let _ = crate::notes::service(
    State(state.clone()),
    auth(false),
    Path("app".into()),
    Json(request),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  for (human, expected) in
    [(false, "新备注"), (true, "新备注\nwharf-enc:v1:AAAA")]
  {
    let Json(view) = show_service(
      State(state.clone()),
      auth(human),
      Path("app".into()),
      Query(ServiceQuery::default()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(view.note.as_deref(), Some(expected));
    assert!(view.has_sealed_note);
  }
}

#[test]
fn list_filters_combine_status_update_and_path_routes() {
  let mut service: ServiceView = serde_json::from_value(json!({
    "name":"app","spec":{"server":"s1","source":{"image":"fixture:1"}}, "host_ports":{}, "addresses":{}, "version":1,
    "status":{"want_running":true,"actual":"running","health":"unhealthy","tone":"warn","summary":"测试"}
  })).unwrap();
  let uri = "/api/services?server=s1&status=abnormal&no_backup=true&has_update=true&brief=1".parse().unwrap();
  let Query(filters) =
    Query::<ServiceListQuery>::try_from_uri(&uri).unwrap();
  assert!(filters.brief.brief());
  assert!(!matches_service(&filters, &service));
  service.has_update = true;
  assert!(matches_service(&filters, &service));
  let mut route: RouteView = serde_json::from_value(json!({
    "id":"uuid-1","spec":{"hostname":"a.example.test","service":"app","paths":[{"path":"/api/*","service":"api"}]},
    "gateway":"g1","url":"https://a.example.test","version":1
  })).unwrap();
  let filters = RouteListQuery {
    service: Some("api".into()),
    gateway: Some("g1".into()),
    public: true,
    unprotected: true,
    ..Default::default()
  };
  assert!(matches_route(&filters, &route));
  route.spec.auth = true;
  assert!(!matches_route(&filters, &route));
}

#[tokio::test]
async fn vault_requires_human_validates_schema_and_cas() {
  use base64::{Engine, engine::general_purpose::STANDARD};

  let s = crate::rules::tests::test_state();
  let auth = |human: bool| Auth {
    name: "admin".into(),
    perms: [Perm::Read, Perm::Admin].into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human,
  };
  let valid = serde_json::to_string(&json!({
    "v": 1,
    "salt": STANDARD.encode([1u8; 16]),
    "iv": STANDARD.encode([2u8; 12]),
    "key": STANDARD.encode([3u8; 48]),
  }))
  .unwrap();

  // 非 human（API token）不得读写 vault
  assert_eq!(
    show_vault(State(s.clone()), auth(false))
      .await
      .unwrap_err()
      .0
      .code,
    ErrorCode::Forbidden
  );
  assert_eq!(
    set_vault(
      State(s.clone()),
      auth(false),
      Json(VaultRequest {
        vault: valid.clone(),
        expected_version: None,
        password: None,
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  // 非法结构被拒
  for bad in [
    r#"{"v":2,"salt":"AA==","iv":"AA==","key":"AA=="}"#,
    r#"{"v":1,"salt":"bad","iv":"bad","key":"bad"}"#,
    r#"{"v":1,"salt":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"AAAAAAAAAAAAAAAA","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","extra":1}"#,
  ] {
    assert_eq!(
      set_vault(
        State(s.clone()),
        auth(true),
        Json(VaultRequest {
          vault: bad.into(),
          expected_version: None,
          password: None,
        }),
      )
      .await
      .unwrap_err()
      .0
      .code,
      ErrorCode::InvalidInput,
      "{bad}"
    );
  }

  let hash = crate::login::hash_password("correct-pass").unwrap();
  s.db
    .call(move |c| crate::login::set_admin(c, "admin", &hash))
    .await
    .unwrap();

  // 空库带错误登录密码时拒绝建库，不写入 vault
  assert_eq!(
    set_vault(
      State(s.clone()),
      auth(true),
      Json(VaultRequest {
        vault: valid.clone(),
        expected_version: Some(0),
        password: Some("wrong-pass".into()),
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  let Json(initial) =
    show_vault(State(s.clone()), auth(true)).await.ok().unwrap();
  assert_eq!(initial["version"], 0);

  let Json(v1) = set_vault(
    State(s.clone()),
    auth(true),
    Json(VaultRequest {
      vault: valid.clone(),
      expected_version: Some(0),
      password: Some("correct-pass".into()),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(v1["version"], 1);

  // 过期 expected_version 报 409 Conflict
  assert_eq!(
    set_vault(
      State(s.clone()),
      auth(true),
      Json(VaultRequest {
        vault: valid.clone(),
        expected_version: Some(0),
        password: None,
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Conflict
  );

  let Json(v2) = set_vault(
    State(s),
    auth(true),
    Json(VaultRequest {
      vault: valid,
      expected_version: Some(1),
      password: None,
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(v2["version"], 2);
}

#[tokio::test]
async fn scoped_token_hides_and_preserves_out_of_scope_service_links()
{
  use std::collections::BTreeMap;

  use axum::http::HeaderMap;
  use wharf_api_types::{
    agent::AgentOp,
    plan::{ApplyRequest, Layer, PlanRequest},
    spec::{Change, Fleet},
  };

  let state = crate::rules::tests::test_state();
  let digest = format!("sha256:{}", "a".repeat(64));
  let app_spec = json!({
    "server": "s1",
    "source": { "image": "fixture:1" },
    "links": {
      "peer": "范围内部备注",
      "secret": "范围外机密备注"
    }
  });
  let dep_images = json!([{
    "image": "fixture:1",
    "digest": format!("fixture@{digest}")
  }])
  .to_string();
  let dep_spec = app_spec.to_string();
  state
    .db
    .call(move |c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      for (name, spec) in [
        (
          "peer",
          json!({"server":"s1","source":{"image":"fixture:1"}}),
        ),
        (
          "secret",
          json!({"server":"s1","source":{"image":"fixture:1"}}),
        ),
        ("app", app_spec),
      ] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: name.into(),
            spec,
            meta: json!({
              "instance_id": format!("svc_{name}"),
              "pins": { "fixture:1": &digest }
            }),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();

  let snap = crate::snapshot::load(&state.db).await.unwrap();
  let net = snap.net(&snap.world);
  let hash = |svc: &str| {
    crate::snapshot::service_hash(
      &snap.world,
      &net,
      svc,
      &snap.render_values(&snap.world, svc),
      None,
    )
    .unwrap()
  };
  let app_hash = hash("app");
  let peer_hash = hash("peer");
  let secret_hash = hash("secret");
  let current_hash = app_hash.clone();
  state
    .db
    .call(move |c| {
      for (id, hash, created_at) in [
        (1_i64, "h1", 1_i64),
        (2_i64, current_hash.as_str(), 2_i64),
      ] {
        c.execute(
          "INSERT INTO deployments (id, service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
           VALUES (?1, 'app', 's1', 'r1', ?2, '', ?3, ?4, ?5, 'svc_app', 1)",
          rusqlite::params![
            id,
            hash,
            &dep_images,
            created_at,
            &dep_spec
          ],
        )
        .map_err(db::sql_err)?;
      }
      Ok(())
    })
    .await
    .unwrap();
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([
      {
        "project": "app",
        "hash": app_hash,
        "containers": [{
          "service": "app",
          "name": "app-app-1",
          "state": "running",
          "status": "Up",
          "image": "fixture:1",
        }]
      },
      {
        "project": "peer",
        "hash": peer_hash,
        "containers": [{
          "service": "peer",
          "name": "peer-peer-1",
          "state": "running",
          "status": "Up",
          "image": "fixture:1",
        }]
      },
      {
        "project": "secret",
        "hash": secret_hash,
        "containers": [{
          "service": "secret",
          "name": "secret-secret-1",
          "state": "running",
          "status": "Up",
          "image": "fixture:1",
        }]
      }
    ])),
    other => panic!("意外的 agent 请求：{other:?}"),
  });

  let scoped = || Auth {
    name: "scoped".into(),
    perms: [Perm::Read, Perm::Plan, Perm::Apply, Perm::Confirm]
      .into(),
    services: Some(["app".into(), "peer".into()].into()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  };
  let admin = || Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    services: None,
    allowed_from: vec![],
    expires_at: None,
    human: true,
  };
  let assert_hidden = |payload: &str| {
    assert!(!payload.contains("secret"), "{payload}");
    assert!(!payload.contains("范围外机密备注"), "{payload}");
  };

  // 1) 受限令牌在 show / list / status / export / deployments / rollback / refs 都读不到范围外关联名与备注。
  let Json(shown) = show_service(
    State(state.clone()),
    scoped(),
    Path("app".into()),
    Query(ServiceQuery { reveal: false }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(shown.spec.links.len(), 1);
  assert_eq!(
    shown.spec.links.get("peer").map(String::as_str),
    Some("范围内部备注")
  );
  assert_eq!(shown.uses, vec!["peer"]);
  assert_hidden(&serde_json::to_string(&shown).unwrap());

  let Json(listed) = list_services(
    State(state.clone()),
    scoped(),
    Query(ServiceListQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_hidden(&serde_json::to_string(&listed).unwrap());

  let Json(st) = super::super::overview::status(
    State(state.clone()),
    scoped(),
    Query(BriefQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_hidden(&serde_json::to_string(&st).unwrap());

  let Json(exported) = super::super::overview::export(
    State(state.clone()),
    scoped(),
    HeaderMap::new(),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(exported.services["app"].links.len(), 1);
  assert_hidden(&serde_json::to_string(&exported).unwrap());

  let Json(history) = super::super::services::deployments(
    State(state.clone()),
    scoped(),
    Path("app".into()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(history.len(), 2);
  assert_hidden(&serde_json::to_string(&history).unwrap());

  let Json(rollback) = crate::rollback::target(
    State(state.clone()),
    scoped(),
    Path("app".into()),
    Query(serde_json::from_value(json!({})).unwrap()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(rollback.spec.links.len(), 1);
  assert_hidden(&serde_json::to_string(&rollback).unwrap());

  let Json(ref_report) = crate::catalog::refs(
    State(state.clone()),
    scoped(),
    Query(
      serde_json::from_value(json!({"target": "service/secret"}))
        .unwrap(),
    ),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(ref_report.refs.is_empty());
  assert!(
    !serde_json::to_string(&ref_report)
      .unwrap()
      .contains("范围外机密备注")
  );

  // 2) 受限令牌读出后原样写回（UpsertService 与 partial）：计划为零变化，管理员看到的关联不变。
  let Json(noop_plan) = crate::api::standard_plan(
    state.clone(),
    scoped(),
    BriefQuery::default(),
    crate::audit::AuditSlot::default(),
    None,
    PlanRequest {
      changes: vec![Change::UpsertService {
        no_defaults: false,
        name: "app".into(),
        spec: shown.spec.clone(),
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      ..Default::default()
    },
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(noop_plan.items.is_empty());

  let Json(partial_noop) = crate::api::standard_plan(
    state.clone(),
    scoped(),
    BriefQuery::default(),
    crate::audit::AuditSlot::default(),
    None,
    PlanRequest {
      partial: Some(Fleet {
        services: BTreeMap::from([(
          "app".into(),
          shown.spec.clone(),
        )]),
        ..Default::default()
      }),
      ..Default::default()
    },
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(partial_noop.items.is_empty());

  // 修改范围内字段并执行后：plan / show_plan 不出现范围外键，管理员看到的原关联完好且空计划为零变化。
  let mut edited = shown.spec.clone();
  edited.links.insert("peer".into(), "更新内部备注".into());
  let Json(edit_plan) = crate::api::standard_plan(
    state.clone(),
    scoped(),
    BriefQuery::default(),
    crate::audit::AuditSlot::default(),
    None,
    PlanRequest {
      changes: vec![Change::UpsertService {
        no_defaults: false,
        name: "app".into(),
        spec: edited,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      ..Default::default()
    },
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(edit_plan.items.len(), 1);
  assert_eq!(edit_plan.items[0].layer, Layer::Config);
  assert_hidden(&serde_json::to_string(&edit_plan).unwrap());
  let loaded_plan = crate::apply::load_plan_for(
    &state,
    &scoped(),
    &edit_plan.plan_id,
  )
  .await
  .unwrap();
  assert_hidden(&serde_json::to_string(&loaded_plan).unwrap());

  let caller = scoped();
  crate::apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: edit_plan.plan_id,
      confirm: vec![],
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &caller.perms,
    Some((&caller, "fixture".into())),
  )
  .await
  .unwrap();

  let Json(admin_view) = show_service(
    State(state.clone()),
    admin(),
    Path("app".into()),
    Query(ServiceQuery { reveal: false }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(
    admin_view.spec.links.get("peer").map(String::as_str),
    Some("更新内部备注")
  );
  assert_eq!(
    admin_view.spec.links.get("secret").map(String::as_str),
    Some("范围外机密备注")
  );

  let Json(admin_noop) = crate::api::standard_plan(
    state.clone(),
    admin(),
    BriefQuery::default(),
    crate::audit::AuditSlot::default(),
    None,
    PlanRequest::default(),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(admin_noop.items.is_empty());

  // 3) 受限令牌不能新增、修改或探测范围外关联，报错也不带出范围外名称。
  for (target, note) in [
    ("secret", "篡改备注"),
    ("secret", "范围外机密备注"),
    ("other", "新增范围外"),
  ] {
    let mut bad = shown.spec.clone();
    bad.links.insert(target.into(), note.into());
    let err = crate::api::standard_plan(
      state.clone(),
      scoped(),
      BriefQuery::default(),
      crate::audit::AuditSlot::default(),
      None,
      PlanRequest {
        changes: vec![Change::UpsertService {
          no_defaults: false,
          name: "app".into(),
          spec: bad,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        ..Default::default()
      },
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Forbidden);
    let err_json = serde_json::to_string(&err).unwrap();
    assert_hidden(&err_json);
    assert!(!err_json.contains("other"), "{err_json}");
  }

  // 4) 管理员改范围外关联的计划，受限令牌读取计划详情时也不得泄露范围外键或备注。
  let mut admin_edit = admin_view.spec;
  admin_edit
    .links
    .insert("secret".into(), "管理员修改后的机密备注".into());
  let Json(admin_plan) = crate::api::standard_plan(
    state.clone(),
    admin(),
    BriefQuery::default(),
    crate::audit::AuditSlot::default(),
    None,
    PlanRequest {
      changes: vec![Change::UpsertService {
        no_defaults: false,
        name: "app".into(),
        spec: admin_edit,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      ..Default::default()
    },
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let scoped_detail = crate::apply::load_plan_for(
    &state,
    &scoped(),
    &admin_plan.plan_id,
  )
  .await
  .unwrap();
  let detail_json = serde_json::to_string(&scoped_detail).unwrap();
  assert_hidden(&detail_json);
  assert!(
    !detail_json.contains("管理员修改后的机密备注"),
    "{detail_json}"
  );
}
