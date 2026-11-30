use std::{
  collections::BTreeMap,
  sync::{Arc, Mutex},
};

use axum::{
  Json, Router,
  extract::{Extension, Path, Query, State},
  http::StatusCode,
  routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use wharf_api_types::public_service::{
  BindPublicServiceRequest, LlmAdminMode, LlmProviderConfig,
  PostgresProviderConfig, PublicServiceConfig, PublicServiceKind,
  PublicServiceSource, RedisProviderConfig, S3AdminMode,
  S3ProviderConfig, SavePublicServiceRequest, pubsvc_secret_name,
};

use super::{
  BriefQuery, bind, create, revoke_binding_step,
  tests::{auth, start_mock_s3},
  tests_p29_5::{install_exec_mock, seed_db_services},
  usage::{UsageQuery, get_usage},
};
use crate::{audit::AuditSlot, db, snapshot};

#[derive(Default)]
struct MockLlmState {
  litellm_deleted: Vec<String>,
  oneapi_tokens: BTreeMap<i64, (String, String)>,
  oneapi_deleted: Vec<String>,
}

async fn start_mock_llm() -> (String, Arc<Mutex<MockLlmState>>) {
  let shared = Arc::new(Mutex::new(MockLlmState::default()));
  let app = Router::new()
    .route(
      "/key/generate",
      post(
        |State(_st): State<Arc<Mutex<MockLlmState>>>,
         Json(body): Json<Value>| async move {
          let alias = body["key_alias"].as_str().unwrap_or("app");
          Json(json!({
            "key": format!("sk-virt-{alias}"),
            "token": format!("tok-{alias}")
          }))
        },
      ),
    )
    .route(
      "/key/delete",
      post(
        |State(st): State<Arc<Mutex<MockLlmState>>>,
         Json(body): Json<Value>| async move {
          if let Some(arr) = body["keys"].as_array() {
            for k in arr.iter().filter_map(Value::as_str) {
              st.lock().unwrap().litellm_deleted.push(k.to_string());
            }
          }
          Json(json!({ "deleted_keys": body["keys"] }))
        },
      ),
    )
    .route(
      "/key/info",
      get(
        |State(_st): State<Arc<Mutex<MockLlmState>>>,
         Query(_q): Query<BTreeMap<String, String>>| async move {
          Json(json!({
            "info": {
              "spend": 1.25,
              "max_budget": 5.0,
              "request_count": 42
            }
          }))
        },
      ),
    )
    .route(
      "/api/token/",
      post(
        |State(st): State<Arc<Mutex<MockLlmState>>>,
         Json(body): Json<Value>| async move {
          let name =
            body["name"].as_str().unwrap_or("app").to_string();
          st.lock()
            .unwrap()
            .oneapi_tokens
            .insert(7, (name, "rawkey777".into()));
          Json(json!({ "success": true, "message": "" }))
        },
      ),
    )
    .route(
      "/api/token/search",
      get(
        |State(st): State<Arc<Mutex<MockLlmState>>>,
         Query(_q): Query<BTreeMap<String, String>>| async move {
          let items: Vec<Value> = st
            .lock()
            .unwrap()
            .oneapi_tokens
            .iter()
            .map(|(id, (name, key))| {
              json!({ "id": id, "name": name, "key": key })
            })
            .collect();
          Json(json!({ "success": true, "data": items }))
        },
      ),
    )
    .route(
      "/api/token/{id}",
      get(
        |State(_st): State<Arc<Mutex<MockLlmState>>>,
         Path(_id): Path<String>| async move {
          Json(json!({
            "success": true,
            "data": {
              "used_quota": 750_000,
              "remain_quota": 1_750_000,
              "unlimited_quota": false,
              "request_count": 15
            }
          }))
        },
      )
      .delete(
        |State(st): State<Arc<Mutex<MockLlmState>>>,
         Path(id): Path<String>| async move {
          st.lock().unwrap().oneapi_deleted.push(id);
          (StatusCode::OK, Json(json!({ "success": true })))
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
async fn llm_litellm_and_oneapi_bind_revoke_and_usage() {
  let state = crate::rules::tests::test_state();
  seed_db_services(&state).await;
  let _cmds = install_exec_mock(&state, true);
  let (llm_ep, mock) = start_mock_llm().await;

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "llm".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::Llm(LlmProviderConfig {
        endpoint: Some(llm_ep.clone()),
        admin_mode: LlmAdminMode::Litellm,
        admin_token_secret: "LITELLM_MASTER_KEY".into(),
        default_max_budget: Some(5.0),
        default_models: vec!["gpt-4o-mini".into()],
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();

  let Json(b_lite) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("llm".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      model: Some("gpt-4o-mini".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert_eq!(
    b_lite
      .binding
      .env_vars
      .get("OPENAI_BASE_URL")
      .map(String::as_str),
    Some(format!("{llm_ep}/v1").as_str())
  );
  assert_eq!(
    b_lite
      .binding
      .env_vars
      .get("OPENAI_MODEL")
      .map(String::as_str),
    Some("gpt-4o-mini")
  );

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "oneapi".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::Llm(LlmProviderConfig {
        endpoint: Some(llm_ep.clone()),
        admin_mode: LlmAdminMode::OneApi,
        admin_token_secret: "ONEAPI_ADMIN_TOKEN".into(),
        admin_user_id: Some(1),
        default_max_budget: Some(5.0),
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();

  let Json(b_one) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("oneapi".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "other".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  let one_sec = pubsvc_secret_name("oneapi", "other", "LLM_KEY");
  let snap = snapshot::load_inner(&state.db).await.unwrap();
  assert_eq!(
    snap.secrets.get(&one_sec).map(String::as_str),
    Some("sk-rawkey777")
  );

  let Json(usage) = get_usage(
    State(state.clone()),
    auth(None),
    Query(UsageQuery::default()),
  )
  .await
  .unwrap();
  let lite_u =
    usage.items.iter().find(|i| i.provider == "llm").unwrap();
  assert_eq!(lite_u.spend_usd, Some(1.25));
  assert_eq!(lite_u.budget_usd, Some(5.0));
  assert_eq!(lite_u.requests, Some(42));
  let one_u =
    usage.items.iter().find(|i| i.provider == "oneapi").unwrap();
  assert_eq!(one_u.spend_usd, Some(1.5));
  assert_eq!(one_u.budget_usd, Some(5.0));

  let progress: crate::hub::ProgressFn = Arc::new(|_| {});
  revoke_binding_step(
    &state,
    &snap,
    &b_lite.binding.id,
    false,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  revoke_binding_step(
    &state,
    &snap,
    &b_one.binding.id,
    false,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert_eq!(
    mock.lock().unwrap().litellm_deleted,
    vec!["tok-llm-blog".to_string()]
  );
  assert_eq!(
    mock.lock().unwrap().oneapi_deleted,
    vec!["7".to_string()]
  );
}

#[tokio::test]
async fn usage_collects_pg_redis_s3_llm_and_respects_core_move_freeze()
 {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let mut state = crate::rules::tests::test_state();
  Arc::get_mut(&mut state).unwrap().db = db::Db::open(&path).unwrap();
  seed_db_services(&state).await;
  let _cmds = install_exec_mock(&state, true);
  let (s3_ep, _s3_mock) = start_mock_s3().await;
  let (llm_ep, _llm_mock) = start_mock_llm().await;

  for (prov_name, req) in [
    (
      "pg",
      SavePublicServiceRequest {
        name: "pg".into(),
        source: PublicServiceSource::Service {
          service: "pg-main".into(),
          port: Some("pg".into()),
        },
        config: PublicServiceConfig::Postgres(
          PostgresProviderConfig::default(),
        ),
        note: String::new(),
        dry_run: false,
      },
    ),
    (
      "cache",
      SavePublicServiceRequest {
        name: "cache".into(),
        source: PublicServiceSource::Service {
          service: "redis-main".into(),
          port: Some("redis".into()),
        },
        config: PublicServiceConfig::Redis(
          RedisProviderConfig::default(),
        ),
        note: String::new(),
        dry_run: false,
      },
    ),
    (
      "s3",
      SavePublicServiceRequest {
        name: "s3".into(),
        source: PublicServiceSource::External,
        config: PublicServiceConfig::S3(S3ProviderConfig {
          endpoint: Some(s3_ep),
          access_key_secret: Some("S3_ADMIN_AK".into()),
          secret_key_secret: Some("S3_ADMIN_SK".into()),
          admin_mode: S3AdminMode::Sigv4,
          ..Default::default()
        }),
        note: String::new(),
        dry_run: false,
      },
    ),
    (
      "llm",
      SavePublicServiceRequest {
        name: "llm".into(),
        source: PublicServiceSource::External,
        config: PublicServiceConfig::Llm(LlmProviderConfig {
          endpoint: Some(llm_ep),
          admin_token_secret: "LITELLM_MASTER_KEY".into(),
          ..Default::default()
        }),
        note: String::new(),
        dry_run: false,
      },
    ),
  ] {
    let Json(_) = create(
      State(state.clone()),
      auth(None),
      Extension(AuditSlot::default()),
      Json(req),
    )
    .await
    .unwrap();
    let Json(_) = bind(
      State(state.clone()),
      auth(None),
      Extension(AuditSlot::default()),
      Path(prov_name.into()),
      Query(BriefQuery::default()),
      Json(BindPublicServiceRequest {
        service: "blog".into(),
        ..Default::default()
      }),
    )
    .await
    .unwrap();
  }

  let Json(live) = get_usage(
    State(state.clone()),
    auth(None),
    Query(UsageQuery::default()),
  )
  .await
  .unwrap();
  assert!(live.cache_updated);
  assert_eq!(live.items.len(), 4);
  let by_kind = |k: PublicServiceKind| {
    live.items.iter().find(|i| i.kind == k).unwrap()
  };
  assert_eq!(
    by_kind(PublicServiceKind::Postgres).bytes,
    Some(1048576)
  );
  assert_eq!(by_kind(PublicServiceKind::Postgres).objects, Some(12));
  assert_eq!(by_kind(PublicServiceKind::Redis).bytes, Some(2097152));
  assert_eq!(by_kind(PublicServiceKind::Redis).objects, Some(37));
  assert_eq!(by_kind(PublicServiceKind::S3).bytes, Some(512));
  assert_eq!(by_kind(PublicServiceKind::S3).objects, Some(1));
  assert_eq!(by_kind(PublicServiceKind::Llm).spend_usd, Some(1.25));

  // --cached 纯只读命中缓存
  let Json(cached) = get_usage(
    State(state.clone()),
    auth(None),
    Query(UsageQuery {
      cached: true,
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert!(!cached.cache_updated);
  assert!(cached.items.iter().all(|i| i.cached));
  assert_eq!(cached.items.len(), 4);

  // 控制面冻结后，GET /api/public-services/usage 拿不到 background_write，仍只读返回且不写库
  state
    .db
    .call(|c| db::set_setting(c, "core_move.fence", Some("move")))
    .await
    .unwrap();
  let mut frozen = crate::rules::tests::test_state();
  {
    let s = Arc::get_mut(&mut frozen).unwrap();
    s.db = db::Db::open(&path).unwrap();
    s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
      &s.db, &s.locks, None, None, None,
    )
    .await
    .unwrap();
  }
  assert!(frozen.core_move.frozen());
  let _cmds2 = install_exec_mock(&frozen, true);
  let Json(frozen_report) = get_usage(
    State(frozen),
    auth(None),
    Query(UsageQuery::default()),
  )
  .await
  .unwrap();
  assert!(!frozen_report.cache_updated);
  assert_eq!(frozen_report.items.len(), 4);
}

#[test]
fn usage_migration_unlocks_extended_kinds_and_preserves_bindings() {
  let mut conn = rusqlite::Connection::open_in_memory().unwrap();
  conn.pragma_update(None, "foreign_keys", "ON").unwrap();
  conn.execute_batch(super::MIGRATION).unwrap();
  conn
    .execute_batch(
      "INSERT INTO public_services
         (name, kind, source_kind, service_name, port, config, note, created_at, updated_at)
       VALUES ('mail', 'smtp', 'service', 'mail-relay', 'smtp', '{}', '', 1, 1);
       INSERT INTO public_service_bindings
         (id, provider, service, kind, config, secrets, created_at, updated_at)
       VALUES ('b1', 'mail', 'blog', 'smtp', '{}', '[]', 1, 1);",
    )
    .unwrap();
  // 迁移前插入 postgres 应被旧 CHECK 约束拒绝
  assert!(
    conn
      .execute(
        "INSERT INTO public_services
           (name, kind, source_kind, service_name, port, config, note, created_at, updated_at)
         VALUES ('pg', 'postgres', 'service', 'pg-main', 'pg', '{}', '', 1, 1)",
        [],
      )
      .is_err()
  );

  let tx = conn.transaction().unwrap();
  tx.execute_batch(super::usage::USAGE_MIGRATION).unwrap();
  tx.commit().unwrap();

  // 旧绑定原样保留，外键约束仍生效，且新类型可写入
  let kept: i64 = conn
    .query_row(
      "SELECT COUNT(*) FROM public_service_bindings WHERE id = 'b1' AND provider = 'mail'",
      [],
      |r| r.get(0),
    )
    .unwrap();
  assert_eq!(kept, 1);
  assert!(
    conn
      .execute("DELETE FROM public_services WHERE name = 'mail'", [])
      .is_err()
  );
  conn
    .execute(
      "INSERT INTO public_services
         (name, kind, source_kind, service_name, port, config, note, created_at, updated_at)
       VALUES ('pg', 'postgres', 'service', 'pg-main', 'pg', '{}', '', 2, 2)",
      [],
    )
    .unwrap();
}
