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
