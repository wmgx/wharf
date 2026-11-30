use std::sync::{Arc, Mutex};

use axum::{
  Router,
  body::Body,
  extract::{Path as AxPath, Query as AxQuery, State as AxState},
  http::{HeaderMap, Method, Request, StatusCode},
  routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use wharf_api_types::{
  ErrorCode,
  public_service::{
    BindPublicServiceRequest, PublicServiceConfig,
    PublicServiceSource, SavePublicServiceRequest,
    SmtpProviderConfig, SmtpRelayMode, pubsvc_secret_name,
  },
  view::Perm,
};

use super::*;
use crate::db;

pub(super) fn auth(services: Option<&[&str]>) -> Auth {
  Auth {
    name: "tester".into(),
    perms: [Perm::Read, Perm::Plan, Perm::Apply, Perm::Admin].into(),
    services: services
      .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  }
}

fn mock_agent(state: &Arc<AppState>, server: &str) {
  state.hub.mock_agent(server, false, move |op| match op {
    wharf_api_types::agent::AgentOp::ProjectStatus { .. } => {
      Ok(json!([]))
    }
    wharf_api_types::agent::AgentOp::ResolveImages(job) => Ok(json!(
      job
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": format!("sha256:{}", "a".repeat(64)),
          "config": "cfg-1",
        }))
        .collect::<Vec<_>>()
    )),
    other => {
      panic!("公共服务测试计划期出现意外 agent 请求: {other:?}")
    }
  });
}

pub(super) async fn seed_cluster(state: &Arc<AppState>) {
  state
    .db
    .call_credentials(|c, key| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({
            "public_ip": "198.51.100.10",
            "private_addr": {"ip": "100.64.0.10", "network": "tailscale"}
          }),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "mail-relay".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "boky/postfix:4.3"},
            "ports": [{"name": "smtp", "container": 587}]
          }),
          meta: json!({"host_ports": {"smtp": 20587}}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "minio".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "minio/minio:latest"},
            "ports": [{"name": "api", "container": 9000}]
          }),
          meta: json!({"host_ports": {"api": 20900}}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "blog".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "ghost:5.90"},
            "ports": [{"name": "http", "container": 2368}]
          }),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "other".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "nginx:1.27"},
            "ports": [{"name": "http", "container": 80}]
          }),
          meta: json!({}),
        },
      )?;
      let now = db::now_ms();
      key.put_secret(c, "SMTP_ADMIN_PASS", "smtp-secret-value-999", now, true)?;
      key.put_secret(c, "S3_ADMIN_AK", "AKIAADMINKEY01", now, true)?;
      key.put_secret(c, "S3_ADMIN_SK", "s3-super-secret-key-01", now, true)?;
      key.put_secret(c, "GARAGE_ADMIN_TOK", "garage-bearer-token-01", now, true)?;
      Ok(())
    })
    .await
    .unwrap();
  mock_agent(state, "s1");
}

#[derive(Default)]
pub(super) struct MockS3State {
  pub(super) buckets: BTreeMap<String, Vec<String>>,
  pub(super) deleted_buckets: Vec<String>,
  pub(super) deleted_objects: Vec<String>,
  pub(super) saw_sigv4: bool,
  pub(super) garage_keys: BTreeMap<String, String>,
  pub(super) revoked_garage_keys: Vec<String>,
  pub(super) garage_allows: Vec<(String, String)>,
}

pub(super) async fn start_mock_s3()
-> (String, Arc<Mutex<MockS3State>>) {
  let shared = Arc::new(Mutex::new(MockS3State::default()));
  let app = Router::new()
    .route(
      "/v1/key",
      post(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         headers: HeaderMap,
         Json(body): Json<Value>| async move {
          let ok = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            == Some("Bearer garage-bearer-token-01");
          if !ok {
            return (StatusCode::UNAUTHORIZED, Json(json!({})));
          }
          let name = body["name"].as_str().unwrap_or_default().to_string();
          let key_id = "GK_TEST_01".to_string();
          st.lock().unwrap().garage_keys.insert(key_id.clone(), name);
          (
            StatusCode::OK,
            Json(json!({
              "accessKeyId": key_id,
              "secretAccessKey": "garage-app-secret-01"
            })),
          )
        },
      )
      .delete(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         AxQuery(q): AxQuery<BTreeMap<String, String>>| async move {
          if let Some(id) = q.get("id") {
            let mut g = st.lock().unwrap();
            g.garage_keys.remove(id);
            g.revoked_garage_keys.push(id.clone());
          }
          (StatusCode::OK, Json(json!({})))
        },
      ),
    )
    .route(
      "/v1/bucket",
      get(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         AxQuery(q): AxQuery<BTreeMap<String, String>>| async move {
          let alias = q.get("globalAlias").cloned().unwrap_or_default();
          let g = st.lock().unwrap();
          if g.buckets.contains_key(&alias) {
            (StatusCode::OK, Json(json!({"id": format!("bid_{alias}")})))
          } else {
            (StatusCode::NOT_FOUND, Json(json!({})))
          }
        },
      )
      .post(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         Json(body): Json<Value>| async move {
          let alias =
            body["globalAlias"].as_str().unwrap_or_default().to_string();
          st.lock()
            .unwrap()
            .buckets
            .entry(alias.clone())
            .or_default();
          (StatusCode::OK, Json(json!({"id": format!("bid_{alias}")})))
        },
      )
      .delete(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         AxQuery(q): AxQuery<BTreeMap<String, String>>| async move {
          if let Some(id) = q.get("id") {
            let bucket = id.trim_start_matches("bid_").to_string();
            let mut g = st.lock().unwrap();
            g.buckets.remove(&bucket);
            g.deleted_buckets.push(bucket);
          }
          (StatusCode::OK, Json(json!({})))
        },
      ),
    )
    .route(
      "/v1/bucket/allow",
      post(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         Json(body): Json<Value>| async move {
          let bid = body["bucketId"].as_str().unwrap_or_default().to_string();
          let kid =
            body["accessKeyId"].as_str().unwrap_or_default().to_string();
          st.lock().unwrap().garage_allows.push((bid, kid));
          (StatusCode::OK, Json(json!({})))
        },
      ),
    )
    .route(
      "/{bucket}",
      get(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         headers: HeaderMap,
         AxPath(bucket): AxPath<String>| async move {
          let mut g = st.lock().unwrap();
          if headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h.starts_with("AWS4-HMAC-SHA256 "))
          {
            g.saw_sigv4 = true;
          }
          let Some(objs) = g.buckets.get(&bucket) else {
            return (StatusCode::NOT_FOUND, String::new());
          };
          let items: String = objs
            .iter()
            .map(|k| {
              format!("<Contents><Key>{k}</Key><Size>512</Size></Contents>")
            })
            .collect();
          (
            StatusCode::OK,
            format!(
              "<ListBucketResult><IsTruncated>false</IsTruncated>{items}</ListBucketResult>"
            ),
          )
        },
      )
      .head(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         headers: HeaderMap,
         AxPath(bucket): AxPath<String>| async move {
          let mut g = st.lock().unwrap();
          if headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h.starts_with("AWS4-HMAC-SHA256 "))
          {
            g.saw_sigv4 = true;
          }
          if g.buckets.contains_key(&bucket) {
            StatusCode::OK
          } else {
            StatusCode::NOT_FOUND
          }
        },
      )
      .put(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         headers: HeaderMap,
         AxPath(bucket): AxPath<String>| async move {
          let mut g = st.lock().unwrap();
          if headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|h| h.starts_with("AWS4-HMAC-SHA256 "))
          {
            g.saw_sigv4 = true;
          }
          g.buckets
            .entry(bucket)
            .or_insert_with(|| vec!["hello.txt".into()]);
          StatusCode::OK
        },
      )
      .delete(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         AxPath(bucket): AxPath<String>| async move {
          let mut g = st.lock().unwrap();
          g.buckets.remove(&bucket);
          g.deleted_buckets.push(bucket);
          StatusCode::NO_CONTENT
        },
      ),
    )
    .route(
      "/{bucket}/{*key}",
      axum::routing::delete(
        |AxState(st): AxState<Arc<Mutex<MockS3State>>>,
         AxPath((bucket, key)): AxPath<(String, String)>| async move {
          let mut g = st.lock().unwrap();
          if let Some(objs) = g.buckets.get_mut(&bucket) {
            objs.retain(|o| o != &key);
          }
          g.deleted_objects.push(format!("{bucket}/{key}"));
          StatusCode::NO_CONTENT
        },
      ),
    )
    .with_state(shared.clone());

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  tokio::spawn(async move {
    let _ = axum::serve(listener, app).await;
  });
  (format!("http://{addr}"), shared)
}

#[tokio::test]
async fn public_service_crud_and_binding_guard() {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;

  let before_spec = snapshot::load_inner(&state.db)
    .await
    .unwrap()
    .world
    .services["mail-relay"]
    .spec
    .clone();

  // dry_run 不落库
  let Json(preview) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "mail".into(),
      source: PublicServiceSource::Service {
        service: "mail-relay".into(),
        port: Some("smtp".into()),
      },
      config: PublicServiceConfig::Smtp(SmtpProviderConfig {
        from_domain: Some("example.test".into()),
        username: Some("relay".into()),
        password_secret: Some("SMTP_ADMIN_PASS".into()),
        ..Default::default()
      }),
      note: "集群共享发信中继".into(),
      dry_run: true,
    }),
  )
  .await
  .unwrap();
  assert!(preview.dry_run);
  assert!(
    snapshot::load_inner(&state.db)
      .await
      .unwrap()
      .public_services
      .is_empty()
  );

  // 正式登记，不改 ServiceSpec（零漂移）
  let Json(created) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "mail".into(),
      source: PublicServiceSource::Service {
        service: "mail-relay".into(),
        port: Some("smtp".into()),
      },
      config: PublicServiceConfig::Smtp(SmtpProviderConfig {
        from_domain: Some("example.test".into()),
        username: Some("relay".into()),
        password_secret: Some("SMTP_ADMIN_PASS".into()),
        ..Default::default()
      }),
      note: "集群共享发信中继".into(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();
  assert_eq!(created.name, "mail");
  let after_spec = snapshot::load_inner(&state.db)
    .await
    .unwrap()
    .world
    .services["mail-relay"]
    .spec
    .clone();
  assert_eq!(before_spec, after_spec);

  // 管理员密钥出现在 all_secret_refs，不被误判为孤儿密钥
  let refs = state.db.call(|c| all_secret_refs(c)).await.unwrap();
  assert_eq!(
    refs.get("SMTP_ADMIN_PASS"),
    Some(&vec!["mail".to_string()])
  );

  // 绑定后删除提供方须返回 Conflict
  let Json(_) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("mail".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();

  let err = delete(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("mail".into()),
    Query(DryRunQuery::default()),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Conflict);
  assert!(err.0.message.contains("blog"));
}

#[tokio::test]
async fn smtp_bind_creates_restricted_secret_and_injects_plan() {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "mail".into(),
      source: PublicServiceSource::Service {
        service: "mail-relay".into(),
        port: Some("smtp".into()),
      },
      config: PublicServiceConfig::Smtp(SmtpProviderConfig {
        from_domain: Some("example.test".into()),
        username: Some("relay".into()),
        password_secret: Some("SMTP_ADMIN_PASS".into()),
        relay_mode: SmtpRelayMode::Shared,
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();

  // dry_run 仅预览不写库不写密钥
  let Json(dry) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("mail".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      dry_run: true,
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert!(dry.dry_run);
  assert!(dry.plan.is_none());
  let sec_name = pubsvc_secret_name("mail", "blog", "SMTP_PASS");
  assert_eq!(dry.binding.secrets, vec![sec_name.clone()]);
  assert!(
    !snapshot::load_inner(&state.db)
      .await
      .unwrap()
      .secrets
      .contains_key(&sec_name)
  );

  // 正式绑定
  let Json(res) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("mail".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert!(!res.dry_run);
  assert!(res.plan.is_some());
  assert_eq!(
    res.binding.env_vars.get("SMTP_HOST").map(String::as_str),
    Some("[[@mail-relay.smtp:host]]")
  );
  assert_eq!(
    res.binding.env_vars.get("SMTP_PORT").map(String::as_str),
    Some("[[@mail-relay.smtp:port]]")
  );
  assert_eq!(
    res.binding.env_vars.get("SMTP_FROM").map(String::as_str),
    Some("blog@example.test")
  );
  assert_eq!(
    res.binding.env_vars.get("SMTP_PASS").map(String::as_str),
    Some(format!("[[{sec_name}]]").as_str())
  );

  // 受控密钥禁止手工修改，且仅允许 blog 引用、禁止 other 借用
  assert_eq!(
    secret_policy::refuse_managed(&sec_name).unwrap_err().code,
    ErrorCode::Forbidden
  );
  assert!(!secret_policy::is_system_secret(&sec_name));
  assert!(secret_policy::is_managed_secret(&sec_name));

  let mut snap = snapshot::load_inner(&state.db).await.unwrap();
  assert_eq!(
    snap.secret_restrictions.get(&sec_name),
    Some(&std::collections::BTreeSet::from(["blog".to_string()]))
  );
  snap
    .world
    .services
    .get_mut("other")
    .unwrap()
    .spec
    .env
    .insert("STOLEN".into(), format!("[[{sec_name}]]"));
  assert!(
    secret_policy::validate_restrictions(
      &snap.world,
      &snap.secret_restrictions
    )
    .is_err()
  );
}

#[tokio::test]
async fn scoped_token_rejected_and_core_move_freeze_blocks_writes() {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;

  let err = list(
    State(state.clone()),
    auth(Some(&["blog"])),
    Query(ListQuery::default()),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Forbidden);

  // 冻结控制面后，写路由被 M4 写闸门拦截（409 Conflict），GET 仍放行
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let database = db::Db::open(&path).unwrap();
  database
    .call(|c| db::set_setting(c, "core_move.fence", Some("move")))
    .await
    .unwrap();
  drop(database);

  let mut frozen = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut frozen).unwrap();
  s.db = db::Db::open(&path).unwrap();
  s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
    &s.db, &s.locks, None, None, None,
  )
  .await
  .unwrap();
  assert!(frozen.core_move.frozen());

  let router = Router::new()
    .route(
      "/api/public-services",
      get(|| async { StatusCode::OK })
        .post(|| async { StatusCode::OK }),
    )
    .layer(axum::middleware::from_fn_with_state(
      frozen.clone(),
      crate::core_move::freeze_guard,
    ));

  let post_res = router
    .clone()
    .oneshot(
      Request::builder()
        .method(Method::POST)
        .uri("/api/public-services")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(post_res.status(), StatusCode::CONFLICT);

  let get_res = router
    .oneshot(
      Request::builder()
        .method(Method::GET)
        .uri("/api/public-services")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(get_res.status(), StatusCode::OK);
}
