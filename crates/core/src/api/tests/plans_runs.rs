use axum::{
  Json,
  extract::{Path, Query, RawQuery, State},
  http::{HeaderMap, StatusCode},
};
use serde_json::json;
use wharf_api_types::{ErrorCode, plan::PlanRequest, view::Perm};

use crate::{
  apply,
  auth::Auth,
  db::{self, sql_err},
  planner, snapshot,
};

use super::super::{
  BriefQuery,
  plans::{PlanInput, make_plan},
  router,
  runs::run_logs,
};

#[tokio::test]
async fn scoped_plan_hides_services_in_wait_cycle() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      for (name, next) in [
        ("cycle-app", None),
        ("cycle-db", Some("hidden-x")),
        ("hidden-x", Some("hidden-y")),
        ("hidden-y", Some("cycle-app")),
      ] {
        let mut spec =
          json!({"server":"s1","source":{"image":"fixture:1"}});
        if let Some(next) = next {
          spec["wait_for"] =
            json!({"upstream":{"kind":"service","service":next}});
        }
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "service".into(),
            name: name.into(),
            spec,
            meta: json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let request: PlanRequest = serde_json::from_value(json!({"changes":[{
    "op":"upsert_service","name":"cycle-app","spec":{"server":"s1","source":{"image":"fixture:1"},
      "wait_for":{"db":{"kind":"service","service":"cycle-db"}}}
  }]})).unwrap();
  for services in
    [None, Some(["cycle-app".into(), "cycle-db".into()].into())]
  {
    let scoped = services.is_some();
    let error = make_plan(
      State(state.clone()),
      Auth {
        name: "fixture".into(),
        perms: [Perm::Plan].into(),
        services,
        expires_at: None,
        allowed_from: vec![],
        human: false,
      },
      Query(BriefQuery::default()),
      axum::Extension(crate::audit::AuditSlot::default()),
      HeaderMap::new(),
      Json(PlanInput::Standard(Box::new(request.clone()))),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(error.code, ErrorCode::InvalidInput);
    if scoped {
      let payload = serde_json::to_string(&error).unwrap();
      assert!(
        !payload.contains("hidden-x")
          && !payload.contains("hidden-y")
      );
      assert!(payload.contains("成环"));
    } else {
      assert!(error.message.contains(
        "cycle-app → cycle-db → hidden-x → hidden-y → cycle-app"
      ));
    }
  }
}

#[tokio::test]
async fn partial_plan_reports_missing_gateway_for_scoped_route() {
  let state = crate::rules::tests::test_state();
  let request = serde_json::from_value(json!({
    "partial": {"routes": [{"hostname":"A.example.test.","service":"app","gateway":"missing"}]}
  })).unwrap();
  let auth = Auth {
    name: "fixture".into(),
    perms: [Perm::Plan].into(),
    services: Some(["app".into()].into()),
    expires_at: None,
    allowed_from: vec![],
    human: false,
  };
  let error = make_plan(
    State(state),
    auth,
    Query(BriefQuery::default()),
    axum::Extension(crate::audit::AuditSlot::default()),
    Default::default(),
    Json(request),
  )
  .await
  .unwrap_err()
  .0;
  let details = error.details.unwrap();
  assert!(
    details["missing"].as_array().unwrap().iter().any(|r| {
      r["target"] == "missing"
        && r["source"] == "route/a.example.test"
    }),
    "{details}"
  );
}

#[tokio::test]
async fn env_secret_preflight_uses_names_without_persisting_plan_or_secrets()
 {
  let state = crate::rules::tests::test_state();
  let auth = Auth {
    name: "fixture".into(),
    perms: [Perm::Admin, Perm::Plan].into(),
    services: None,
    expires_at: None,
    allowed_from: vec![],
    human: false,
  };
  let Json(plan) = make_plan(
    State(state.clone()),
    auth,
    Query(BriefQuery {
      preview_secrets: Some("FIXTURE_API_KEY".into()),
      ..Default::default()
    }),
    axum::Extension(crate::audit::AuditSlot::default()),
    Default::default(),
    Json(PlanInput::Standard(Box::default())),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  state.db.call(move |c| {
    let plan_count: i64 = c.query_row("SELECT count(*) FROM plans WHERE id = ?1", [&plan.plan_id], |r| r.get(0)).map_err(sql_err)?;
    let secret_count: i64 = c.query_row("SELECT count(*) FROM secrets WHERE name = 'FIXTURE_API_KEY'", [], |r| r.get(0)).map_err(sql_err)?;
    assert_eq!((plan_count, secret_count), (0, 0));
    Ok(())
  }).await.unwrap();
}

#[tokio::test]
async fn run_logs_respects_token_scope() {
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    let body = json!({
      "run_id": "r_b", "plan_id": "", "status": "succeeded",
      "started_at": chrono::Utc::now(), "steps": [], "scope_services": ["b"]
    });
    c.execute("INSERT INTO runs (id, plan_id, status, body, started_at) VALUES ('r_b', '', 'succeeded', ?1, 0)", [body.to_string()]).map_err(crate::db::sql_err)?;
    Ok(())
  }).await.unwrap();
  let auth = Auth {
    name: "reader".into(),
    perms: [Perm::Read].into(),
    services: Some(["a".into()].into()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  };
  let result = run_logs(
    State(state),
    auth,
    Path("r_b".into()),
    Query(serde_json::from_value(json!({})).unwrap()),
    RawQuery(None),
  )
  .await;
  let Err(error) = result else {
    panic!("令牌不能读取其他服务的执行日志")
  };
  assert_eq!(
    axum::response::IntoResponse::into_response(error).status(),
    StatusCode::FORBIDDEN
  );
}

#[tokio::test]
async fn security_headers_and_atomic_route_basic_auth_plan() {
  use axum::{body::Body, http::Request};
  use tower::ServiceExt;

  let s = crate::rules::tests::test_state();
  let app = router(s.clone());
  let resp = app
    .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.headers()["x-frame-options"], "DENY");
  assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
  assert_eq!(
    resp.headers()["referrer-policy"],
    "strict-origin-when-cross-origin"
  );

  s.db
    .call(|c| {
      for (kind, name, spec) in [
        ("server", "s1", json!({"public_ip": "203.0.113.10"})),
        (
          "gateway",
          "edge",
          json!({"kind": "caddy", "server": "s1", "default": true}),
        ),
      ] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: kind.into(),
            name: name.into(),
            spec,
            meta: json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let spec: wharf_api_types::spec::RouteSpec =
    serde_json::from_value(json!({
      "hostname": "protected.example.test",
      "upstream": "127.0.0.1:8080",
      "auth": true,
      "dns": "manual"
    }))
    .unwrap();
  let req = PlanRequest {
    changes: vec![wharf_api_types::spec::Change::UpsertRoute {
      spec,
      basic_auth: Some("admin:long-secret-pass".into()),
      sso_account: None,
    }],
    ..Default::default()
  };
  let snap = snapshot::load(&s.db).await.unwrap();
  // 非 admin 不可随路由写入 Basic Auth 凭据
  assert_eq!(
    planner::make_plan_inner(&s, req.clone(), snap, true, false)
      .await
      .err()
      .unwrap()
      .code,
    ErrorCode::Forbidden
  );
  let snap = snapshot::load(&s.db).await.unwrap();
  let planned = planner::make_plan_inner(&s, req, snap, true, true)
    .await
    .unwrap();
  let secret_name =
    crate::render::route_auth_secret("protected.example.test");
  assert!(planned.writes.iter().any(|w| matches!(
    w,
    db::Write::UpsertSecret { name, value }
      if name == &secret_name && value.starts_with("admin $2")
  )));
  let plan_copy = planned.plan.clone();
  let writes_copy = planned.writes.clone();
  let secret_check = secret_name.clone();
  s.db
    .call_credentials(move |c, key| {
      let tx = c.transaction().map_err(sql_err)?;
      apply::apply_writes_with_key(
        &tx,
        Some(key),
        &plan_copy,
        &writes_copy,
        true,
        None,
      )?;
      tx.commit().map_err(sql_err)?;
      assert!(key.secret(c, &secret_check)?.is_some());
      db::apply_write(
        c,
        &db::Write::Delete {
          kind: "route".into(),
          name: "protected.example.test".into(),
        },
      )?;
      assert!(key.secret(c, &secret_check)?.is_none());
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plan_and_apply_route_sso_account_atomically() {
  crate::gate::with_test_render_context(
    "test-gate-public-key",
    "https://core.example.test",
    async {
      let s = crate::rules::tests::test_state();
      s.db
        .call_credentials(|c, key| {
          for (kind, name, spec) in [
            ("server", "s1", json!({"public_ip": "203.0.113.10"})),
            (
              "gateway",
              "edge",
              json!({"kind": "caddy", "server": "s1", "default": true}),
            ),
          ] {
            db::apply_write(
              c,
              &db::Write::Upsert {
                kind: kind.into(),
                name: name.into(),
                spec,
                meta: json!({}),
              },
            )?;
          }
          key.put_app_account(
            c,
            "app-admin",
            "admin",
            "secret-pass",
            None,
            db::now_ms(),
          )?;
          Ok(())
        })
        .await
        .unwrap();
      let spec: wharf_api_types::spec::RouteSpec =
        serde_json::from_value(json!({
          "hostname": "sso-app.example.test",
          "upstream": "127.0.0.1:8080",
          "dns": "manual",
          "sso": {
            "mode": "login",
            "login": {
              "use_account": true,
              "steps": [{
                "name": "登录",
                "method": "POST",
                "path": "/login",
                "form": {"u": "{{account.username}}", "p": "{{account.password}}"},
                "extract": [{"from": "cookie", "name": "sid", "cookie": "sid"}]
              }],
              "write": [{"cookie": {"name": "sid", "value": "{{sid}}"}}]
            }
          }
        }))
        .unwrap();
      let req = PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertRoute {
          spec: spec.clone(),
          basic_auth: None,
          sso_account: Some("app-admin".into()),
        }],
        ..Default::default()
      };
      // 非 admin 不可绑定默认应用账号
      let snap = snapshot::load(&s.db).await.unwrap();
      assert_eq!(
        planner::make_plan_inner(&s, req.clone(), snap, true, false)
          .await
          .err()
          .unwrap()
          .code,
        ErrorCode::Forbidden
      );
      // 不存在的应用账号应报 NotFound
      let missing_req = PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertRoute {
          spec: spec.clone(),
          basic_auth: None,
          sso_account: Some("no-such-account".into()),
        }],
        ..Default::default()
      };
      let snap = snapshot::load(&s.db).await.unwrap();
      assert_eq!(
        planner::make_plan_inner(&s, missing_req, snap, true, true)
          .await
          .err()
          .unwrap()
          .code,
        ErrorCode::NotFound
      );
      // 合法账号随路由计划原子生成写入且消除缺账号告警
      let snap = snapshot::load(&s.db).await.unwrap();
      let planned =
        planner::make_plan_inner(&s, req.clone(), snap, true, true)
          .await
          .unwrap();
      assert!(planned.writes.iter().any(|w| matches!(
        w,
        db::Write::SetRouteSsoAccount { hostname, account }
          if hostname == "sso-app.example.test" && account == "app-admin"
      )));
      assert!(planned.plan.items.iter().any(|item| {
        item.address == "sso_account/sso-app.example.test"
      }));
      assert!(
        !planned
          .plan
          .warnings
          .iter()
          .any(|w| w.contains("没有默认应用账号"))
      );
      let plan_copy = planned.plan.clone();
      let writes_copy = planned.writes.clone();
      s.db
        .call_credentials(move |c, key| {
          let tx = c.transaction().map_err(sql_err)?;
          apply::apply_writes_with_key(
            &tx,
            Some(key),
            &plan_copy,
            &writes_copy,
            true,
            None,
          )?;
          tx.commit().map_err(sql_err)?;
          let defaults = crate::app_accounts::defaults(c)?;
          assert_eq!(
            defaults.get("sso-app.example.test").map(String::as_str),
            Some("app-admin")
          );
          Ok(())
        })
        .await
        .unwrap();
      // 再次提交相同默认账号不应重复产生 SetRouteSsoAccount 写入
      let snap = snapshot::load(&s.db).await.unwrap();
      let replay =
        planner::make_plan_inner(&s, req, snap, true, true)
          .await
          .unwrap();
      assert!(
        !replay
          .writes
          .iter()
          .any(|w| matches!(w, db::Write::SetRouteSsoAccount { .. }))
      );
    },
  )
  .await;
}

#[tokio::test]
async fn combined_service_and_route_plan_is_single_plan_and_idempotent()
 {
  crate::gate::with_test_render_context(
    "test-gate-public-key",
    "https://core.example.test",
    async {
      let s = crate::rules::tests::test_state();
      s.db
        .call(|c| {
          for (kind, name, spec) in [
            ("server", "s1", json!({"public_ip": "203.0.113.10"})),
            (
              "gateway",
              "edge",
              json!({"kind": "caddy", "server": "s1", "default": true}),
            ),
          ] {
            db::apply_write(
              c,
              &db::Write::Upsert {
                kind: kind.into(),
                name: name.into(),
                spec,
                meta: json!({}),
              },
            )?;
          }
          Ok(())
        })
        .await
        .unwrap();
      let sha = "a".repeat(64);
      let service_spec: wharf_api_types::spec::ServiceSpec =
        serde_json::from_value(json!({
          "server": "s1",
          "source": { "build": { "upload": sha } },
          "ports": [{ "name": "http", "container": 8000 }]
        }))
        .unwrap();
      let route_spec: wharf_api_types::spec::RouteSpec =
        serde_json::from_value(json!({
          "hostname": "demo.example.test",
          "service": "demo",
          "port": "http",
          "dns": "manual",
          "sso": { "mode": "gate" }
        }))
        .unwrap();
      let req = PlanRequest {
        changes: vec![
          wharf_api_types::spec::Change::UpsertService {
            name: "demo".into(),
            spec: service_spec,
            no_defaults: true,
            adopt: None,
            pins: None,
            commit: None,
            migrate: None,
          },
          wharf_api_types::spec::Change::UpsertRoute {
            spec: route_spec,
            basic_auth: None,
            sso_account: None,
          },
        ],
        ..Default::default()
      };
      // 新建服务 + 路由合在一份计划里
      let snap = snapshot::load(&s.db).await.unwrap();
      let planned =
        planner::make_plan_inner(&s, req.clone(), snap, true, true)
          .await
          .unwrap();
      assert!(
        planned
          .plan
          .items
          .iter()
          .any(|item| item.address == "service/demo")
      );
      assert!(
        planned
          .plan
          .items
          .iter()
          .any(|item| item.address == "route/demo.example.test")
      );
      // 落库后再提交同一请求应为零变化
      let plan_copy = planned.plan;
      let writes_copy = planned.writes;
      s.db
        .call_credentials(move |c, key| {
          let tx = c.transaction().map_err(sql_err)?;
          apply::apply_writes_with_key(
            &tx,
            Some(key),
            &plan_copy,
            &writes_copy,
            true,
            None,
          )?;
          tx.commit().map_err(sql_err)?;
          Ok(())
        })
        .await
        .unwrap();
      let snap = snapshot::load(&s.db).await.unwrap();
      let replay =
        planner::make_plan_inner(&s, req, snap, true, true)
          .await
          .unwrap();
      assert!(
        replay.plan.items.is_empty(),
        "repeat plan items: {:?}",
        replay.plan.items
      );
    },
  )
  .await;
}

#[tokio::test]
async fn plan_aggregates_missing_server_accounts_secrets_and_gateway_together()
 {
  let s = crate::rules::tests::test_state();
  let req = PlanRequest {
    changes: vec![
      wharf_api_types::spec::Change::UpsertService {
        name: "broken".into(),
        spec: serde_json::from_value(json!({
          "server": "no-server",
          "source": {
            "build": {
              "upload": "b".repeat(64),
              "build_secrets": { "npm": "NO_BUILD_SECRET" }
            }
          },
          "ports": [{ "name": "http", "container": 8080 }],
          "env": {
            "API_KEY": "[[NO_SECRET]]",
            "APP_PASS": "[[account.no-env-acc.password]]"
          }
        }))
        .unwrap(),
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      },
      wharf_api_types::spec::Change::UpsertRoute {
        spec: serde_json::from_value(json!({
          "hostname": "broken.example.test",
          "service": "broken",
          "port": "http",
          "gateway": "no-gw",
          "dns": "manual",
          "sso": {
            "mode": "login",
            "login": {
              "use_account": true,
              "steps": [{
                "method": "POST",
                "path": "/login",
                "form": {"u": "{{account.username}}", "p": "{{account.password}}"},
                "extract": [{"from": "cookie", "name": "sid", "cookie": "sid"}]
              }],
              "write": [{"cookie": {"name": "sid", "value": "{{sid}}"}}]
            }
          }
        }))
        .unwrap(),
        basic_auth: None,
        sso_account: Some("no-sso-acc".into()),
      },
    ],
    ..Default::default()
  };
  let snap = snapshot::load(&s.db).await.unwrap();
  let error = planner::make_plan_inner(&s, req, snap, true, true)
    .await
    .err()
    .unwrap();
  assert_eq!(error.code, ErrorCode::InvalidInput);
  let missing = error
    .details
    .as_ref()
    .and_then(|d| d["missing"].as_array())
    .unwrap();
  let has = |kind: &str, target: &str| {
    missing
      .iter()
      .any(|row| row["kind"] == kind && row["target"] == target)
  };
  assert!(has("server", "no-server"), "{missing:?}");
  assert!(has("gateway", "no-gw"), "{missing:?}");
  assert!(has("secret", "NO_SECRET"), "{missing:?}");
  assert!(has("secret", "NO_BUILD_SECRET"), "{missing:?}");
  assert!(has("account", "no-env-acc"), "{missing:?}");
  assert!(has("account", "no-sso-acc"), "{missing:?}");
}
