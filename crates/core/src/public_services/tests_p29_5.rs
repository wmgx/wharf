use std::sync::{Arc, Mutex};

use axum::{
  Json,
  extract::{Extension, Path, Query, State},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ErrorCode,
  agent::{AgentOp, HostExecResult, ServiceExecOutcome},
  plan::{Impact, PlanRequest},
  public_service::{
    BindPublicServiceRequest, PostgresProviderConfig,
    PublicServiceConfig, PublicServiceSource, RedisProviderConfig,
    SavePublicServiceRequest, UnbindPublicServiceRequest,
    pubsvc_secret_name,
  },
  spec::Change,
};

use super::{
  BriefQuery, bind, create, revoke_binding_step,
  tests::{auth, seed_cluster},
  unbind,
};
use crate::{
  audit::AuditSlot, db, planner, snapshot, state::AppState,
};

pub(super) async fn seed_db_services(state: &Arc<AppState>) {
  seed_cluster(state).await;
  state
    .db
    .call_credentials(|c, key| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "pg-main".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "postgres:16"},
            "ports": [{"name": "pg", "container": 5432}]
          }),
          meta: json!({"host_ports": {"pg": 20543}}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "redis-main".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "redis:7"},
            "ports": [{"name": "redis", "container": 6379}]
          }),
          meta: json!({"host_ports": {"redis": 20637}}),
        },
      )?;
      let now = db::now_ms();
      key.put_secret(
        c,
        "PG_ADMIN_PASS",
        "pg-root-secret-01",
        now,
        true,
      )?;
      key.put_secret(
        c,
        "REDIS_ADMIN_PASS",
        "redis-root-secret-01",
        now,
        true,
      )?;
      key.put_secret(
        c,
        "LITELLM_MASTER_KEY",
        "sk-master-litellm-01",
        now,
        true,
      )?;
      key.put_secret(
        c,
        "ONEAPI_ADMIN_TOKEN",
        "oneapi-root-tok-01",
        now,
        true,
      )?;
      Ok(())
    })
    .await
    .unwrap();
}

pub(super) fn install_exec_mock(
  state: &Arc<AppState>,
  enable_v2: bool,
) -> Arc<Mutex<Vec<String>>> {
  let cmds: Arc<Mutex<Vec<String>>> =
    Arc::new(Mutex::new(Vec::new()));
  let log = cmds.clone();
  let db_created = Arc::new(Mutex::new(false));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(job) => Ok(json!(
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
    AgentOp::ServiceExec(job) => {
      log.lock().unwrap().push(job.command.clone());
      let cmd = job.command;
      let stdout = if cmd.contains("pg_database WHERE datname") {
        let mut created = db_created.lock().unwrap();
        if *created {
          "1\n".into()
        } else {
          *created = true;
          String::new()
        }
      } else if cmd.contains("pg_database_size") {
        "1048576|3\n".into()
      } else if cmd.contains("information_schema.tables") {
        "12\n".into()
      } else if cmd.contains("ACL SAVE") {
        return Ok(
          serde_json::to_value(ServiceExecOutcome::Finished {
            container: "redis".into(),
            result: HostExecResult {
              exit_code: 1,
              stdout: String::new(),
              stderr: "ERR This Redis instance is not configured to use an ACL file".into(),
              truncated: false,
              duration_ms: 2,
              output_bytes: 64,
            },
          })
          .unwrap(),
        );
      } else if cmd.contains("INFO memory") {
        "used_memory:2097152\r\nconnected_clients:4\r\nWHARF_KEYS:37\n"
          .into()
      } else {
        "OK\n".into()
      };
      Ok(
        serde_json::to_value(ServiceExecOutcome::Finished {
          container: job.project,
          result: HostExecResult {
            exit_code: 0,
            stdout,
            stderr: String::new(),
            truncated: false,
            duration_ms: 5,
            output_bytes: 32,
          },
        })
        .unwrap(),
      )
    }
    other => panic!("unexpected agent op: {other:?}"),
  });
  if enable_v2 {
    state.hub.enable_mock_exec_v2("s1");
  }
  cmds
}

#[tokio::test]
async fn postgres_bind_requires_exec_v2_and_provisions_and_revokes_safely()
 {
  let state = crate::rules::tests::test_state();
  seed_db_services(&state).await;
  let cmds = install_exec_mock(&state, false);

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "pg".into(),
      source: PublicServiceSource::Service {
        service: "pg-main".into(),
        port: Some("pg".into()),
      },
      config: PublicServiceConfig::Postgres(PostgresProviderConfig {
        admin_password_secret: Some("PG_ADMIN_PASS".into()),
        ssl_mode: Some("prefer".into()),
        ..Default::default()
      }),
      note: "共享 Postgres".into(),
      dry_run: false,
    }),
  )
  .await
  .unwrap();

  // dry_run 正确提取内联 [[url:PUBSVC_...]] 密钥且不触发容器执行
  let Json(dry) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("pg".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      dry_run: true,
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  let sec = pubsvc_secret_name("pg", "blog", "PG_PASS");
  assert_eq!(dry.binding.secrets, vec![sec.clone()]);
  assert!(cmds.lock().unwrap().is_empty());

  // 旧 agent 未开 exec_v2 能力位时明确拒绝（不升 PROTOCOL）
  let old_err = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("pg".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err();
  assert_ne!(old_err.0.code, ErrorCode::Internal);

  // 开启 exec_v2 后正常开通
  state.hub.enable_mock_exec_v2("s1");
  let Json(bound) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("pg".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert_eq!(bound.binding.resource.as_deref(), Some("wharf_blog"));
  assert_eq!(
    bound
      .binding
      .env_vars
      .get("DATABASE_URL")
      .map(String::as_str),
    Some(
      format!(
        "postgres://wharf_blog:[[url:{sec}]]@[[@pg-main.pg]]/wharf_blog?sslmode=prefer"
      )
      .as_str()
    )
  );
  assert!(
    cmds
      .lock()
      .unwrap()
      .iter()
      .any(|c| c.contains("CREATE DATABASE \"wharf_blog\""))
  );

  // 默认删服：保留库、不标 DataLoss、不执行 DROP DATABASE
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
  let item = rm_default
    .plan
    .items
    .iter()
    .find(|i| i.address == "pubsvc/pg/blog")
    .unwrap();
  assert!(!item.impacts.contains(&Impact::DataLoss));

  cmds.lock().unwrap().clear();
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
  let default_cmds = cmds.lock().unwrap().clone();
  assert!(default_cmds.iter().any(|c| c.contains("REASSIGN OWNED")));
  assert!(default_cmds.iter().any(|c| c.contains("DROP ROLE")));
  assert!(!default_cmds.iter().any(|c| c.contains("DROP DATABASE")));

  // 重新绑定后带 --purge-public-data：标 DataLoss 进入 needs_confirm 且执行 DROP DATABASE
  let Json(rebound) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("pg".into()),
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
  assert!(
    rm_purge
      .plan
      .needs_confirm
      .contains(&"pubsvc/pg/blog".to_string())
  );

  cmds.lock().unwrap().clear();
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
  assert!(
    cmds
      .lock()
      .unwrap()
      .iter()
      .any(|c| c.contains("DROP DATABASE IF EXISTS \"wharf_blog\""))
  );
}

#[tokio::test]
async fn redis_bind_provisions_acl_and_revokes_with_optional_purge() {
  let state = crate::rules::tests::test_state();
  seed_db_services(&state).await;
  let cmds = install_exec_mock(&state, true);

  let Json(_) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SavePublicServiceRequest {
      name: "cache".into(),
      source: PublicServiceSource::Service {
        service: "redis-main".into(),
        port: Some("redis".into()),
      },
      config: PublicServiceConfig::Redis(RedisProviderConfig {
        admin_password_secret: Some("REDIS_ADMIN_PASS".into()),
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
    Path("cache".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  assert_eq!(bound.binding.resource.as_deref(), Some("blog:"));
  assert!(bound.warnings.iter().any(|w| w.contains("aclfile")));
  assert!(
    cmds
      .lock()
      .unwrap()
      .iter()
      .any(|c| c.contains("ACL SETUSER") && c.contains("~blog:*"))
  );

  // 默认解绑仅删 ACL 用户，不清键
  cmds.lock().unwrap().clear();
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
  let kept_cmds = cmds.lock().unwrap().clone();
  assert!(kept_cmds.iter().any(|c| c.contains("ACL DELUSER")));
  assert!(!kept_cmds.iter().any(|c| c.contains("UNLINK")));

  // 重新绑定并带 --purge-public-data 解绑：强确认 + SCAN UNLINK 清键
  let Json(rebound) = bind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("cache".into()),
    Query(BriefQuery::default()),
    Json(BindPublicServiceRequest {
      service: "blog".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  let Json(unbind_plan) = unbind(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path("cache".into()),
    Query(BriefQuery::default()),
    Json(UnbindPublicServiceRequest {
      service: "blog".into(),
      purge_public_data: true,
      note: None,
    }),
  )
  .await
  .unwrap();
  assert!(
    unbind_plan
      .needs_confirm
      .contains(&"pubsvc/cache/blog".to_string())
  );

  cmds.lock().unwrap().clear();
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
  let purged_cmds = cmds.lock().unwrap().clone();
  assert!(
    purged_cmds
      .iter()
      .any(|c| c.contains("--scan --pattern") && c.contains("UNLINK"))
  );
  assert!(purged_cmds.iter().any(|c| c.contains("ACL DELUSER")));
}
