use std::sync::Arc;

use axum::{
  Json,
  extract::{Extension, Path, Query, State},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  plan::{Impact, PlanRequest},
  public_service::{
    BindPublicServiceRequest, PublicServiceConfig,
    PublicServiceSource, S3AdminMode, S3ProviderConfig,
    SavePublicServiceRequest, UnbindPublicServiceRequest,
  },
  spec::Change,
};

use super::{
  BriefQuery, bind, create, revoke_binding_step,
  tests::{auth, seed_cluster, start_mock_s3},
  unbind,
};
use crate::{audit::AuditSlot, planner, snapshot};

#[tokio::test]
async fn s3_sigv4_provision_and_revoke_respects_purge_flag() {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;
  let (endpoint, mock) = start_mock_s3().await;

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "s3".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::S3(S3ProviderConfig {
        endpoint: Some(endpoint.clone()),
        region: "us-east-1".into(),
        bucket_prefix: "wharf-".into(),
        access_key_secret: Some("S3_ADMIN_AK".into()),
        secret_key_secret: Some("S3_ADMIN_SK".into()),
        admin_mode: S3AdminMode::Sigv4,
        ..Default::default()
      }),
      note: "对象存储".into(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();

  let Json(bound) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("s3".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert!(mock.lock().unwrap().saw_sigv4);
  assert!(mock.lock().unwrap().buckets.contains_key("wharf-blog"));
  assert_eq!(bound.binding.credential_mode, "shared_copy");
  assert_eq!(bound.binding.secrets.len(), 2);

  // 1) 默认删服务（purge_public_data = false）：回收受控密钥与绑定，但保留 S3 桶
  let rm_default = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveService {
        name: "blog".into(),
        purge_data: false,
        routes: None,
        purge_public_data: false,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let revoke_item = rm_default
    .plan
    .items
    .iter()
    .find(|i| i.address == "pubsvc/s3/blog")
    .expect("删服计划须包含公共服务回收项");
  assert!(!revoke_item.impacts.contains(&Impact::DataLoss));
  assert!(
    rm_default
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("wharf-blog") && w.contains("默认保留"))
  );

  let snap = snapshot::load_inner(&state.db).await.unwrap();
  let progress: crate::hub::ProgressFn = Arc::new(|_| {});
  revoke_binding_step(
    &state,
    &snap,
    &bound.binding.id,
    false,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert!(mock.lock().unwrap().buckets.contains_key("wharf-blog"));
  assert!(mock.lock().unwrap().deleted_buckets.is_empty());
  let after_default = snapshot::load_inner(&state.db).await.unwrap();
  assert!(after_default.public_service_bindings.is_empty());
  for sec in &bound.binding.secrets {
    assert!(!after_default.secrets.contains_key(sec));
  }

  // 2) 重新绑定后带 purge_public_data = true 删除：触发 DataLoss 强确认并清空删桶
  let Json(rebound) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("s3".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  let rm_purge = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveService {
        name: "blog".into(),
        purge_data: false,
        routes: None,
        purge_public_data: true,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let purge_item = rm_purge
    .plan
    .items
    .iter()
    .find(|i| i.address == "pubsvc/s3/blog")
    .unwrap();
  assert!(purge_item.impacts.contains(&Impact::DataLoss));
  assert!(
    rm_purge
      .plan
      .needs_confirm
      .contains(&"pubsvc/s3/blog".to_string())
  );

  let snap2 = snapshot::load_inner(&state.db).await.unwrap();
  revoke_binding_step(
    &state,
    &snap2,
    &rebound.binding.id,
    true,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert!(!mock.lock().unwrap().buckets.contains_key("wharf-blog"));
  assert_eq!(
    mock.lock().unwrap().deleted_objects,
    vec!["wharf-blog/hello.txt".to_string()]
  );
  assert_eq!(
    mock.lock().unwrap().deleted_buckets,
    vec!["wharf-blog".to_string()]
  );
}

#[tokio::test]
async fn s3_garage_provision_creates_and_revokes_key() {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;
  let (endpoint, mock) = start_mock_s3().await;

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "garage".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::S3(S3ProviderConfig {
        endpoint: Some(endpoint.clone()),
        region: "garage".into(),
        bucket_prefix: "wharf-".into(),
        admin_mode: S3AdminMode::Garage,
        admin_endpoint: Some(endpoint.clone()),
        admin_token_secret: Some("GARAGE_ADMIN_TOK".into()),
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();

  let Json(bound) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("garage".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert_eq!(bound.binding.credential_mode, "provisioned_key");
  assert!(
    mock.lock().unwrap().garage_keys.contains_key("GK_TEST_01")
  );
  assert_eq!(mock.lock().unwrap().garage_allows.len(), 1);

  // 通过 unbind 生成标准计划并执行回收步骤
  let Json(unbind_plan) = unbind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("garage".into()),
    Query(BriefQuery::default()),
    Json(UnbindPublicServiceRequest {
      service: "blog".into(),
      purge_public_data: false,
      note: None,
    }),
  )
  .await
  .unwrap();
  assert!(
    unbind_plan
      .items
      .iter()
      .any(|i| i.address == "pubsvc/garage/blog")
  );

  let snap = snapshot::load_inner(&state.db).await.unwrap();
  let progress: crate::hub::ProgressFn = Arc::new(|_| {});
  revoke_binding_step(
    &state,
    &snap,
    &bound.binding.id,
    false,
    &progress,
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert_eq!(
    mock.lock().unwrap().revoked_garage_keys,
    vec!["GK_TEST_01".to_string()]
  );
  assert!(mock.lock().unwrap().buckets.contains_key("wharf-blog"));
}

#[tokio::test]
async fn provider_stop_and_delete_require_dependent_confirm_and_refs()
{
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;
  let (endpoint, _mock) = start_mock_s3().await;

  // 服务型提供方使用外部域名 endpoint（消费服务 env 不含 [[@minio]]），依然能触发停删依赖保护
  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "s3".into(),
      source: PublicServiceSource::Service {
        service: "minio".into(),
        port: Some("api".into()),
      },
      config: PublicServiceConfig::S3(S3ProviderConfig {
        endpoint: Some(endpoint),
        region: "us-east-1".into(),
        access_key_secret: Some("S3_ADMIN_AK".into()),
        secret_key_secret: Some("S3_ADMIN_SK".into()),
        ..Default::default()
      }),
      note: "共享对象存储".into(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();
  let Json(_) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("s3".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();

  // 停提供方服务 minio -> 必须列出 blog 依赖并进入 needs_confirm
  let mut stop_spec = snapshot::load_inner(&state.db)
    .await
    .unwrap()
    .world
    .services["minio"]
    .spec
    .clone();
  stop_spec.stopped = true;
  let stop_plan = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        name: "minio".into(),
        spec: stop_spec,
        adopt: None,
        commit: None,
        pins: None,
        migrate: None,
        no_defaults: true,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(
    stop_plan
      .plan
      .needs_confirm
      .contains(&"service/minio".to_string()),
    "停公共服务提供方须强制确认：{:?}",
    stop_plan.plan.needs_confirm
  );
  assert!(stop_plan.plan.items.iter().any(|item| {
    item.address == "service/minio"
      && item.dependents.iter().any(|d| {
        d.address == "service/blog" && d.kind == "public_service"
      })
  }));

  // 删提供方服务 minio -> 同样带依赖与提醒
  let rm_plan = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveService {
        name: "minio".into(),
        purge_data: false,
        routes: None,
        purge_public_data: false,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(
    rm_plan
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("公共服务 s3"))
  );

  // catalog::refs 与 catalog::search 均能查到公共服务关联
  let rq: crate::catalog::RefQuery =
    serde_json::from_value(json!({"target": "pubsvc/s3"})).unwrap();
  let Json(ref_report) =
    crate::catalog::refs(State(state.clone()), auth(None), Query(rq))
      .await
      .unwrap();
  assert!(
    ref_report
      .refs
      .iter()
      .any(|r| r.kind == "service" && r.name == "blog")
  );
  assert!(
    ref_report
      .refs
      .iter()
      .any(|r| r.kind == "service" && r.name == "minio")
  );

  let sq: crate::catalog::SearchQuery =
    serde_json::from_value(json!({"q": "共享对象存储"})).unwrap();
  let Json(found) =
    crate::catalog::search(State(state), auth(None), Query(sq))
      .await
      .unwrap();
  assert!(
    found
      .hits
      .iter()
      .any(|h| h.kind == "public_service" && h.name == "s3")
  );
}
