//! C4 返工反例测试（下）：
//! 覆盖自动回滚与紧急关门豁免、未固定版本硬阻断、受限令牌脱敏、
//! `Source::Image` 仓库超时沿用 main 失败行为。

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  agent::{AgentOp, Disk, Listen, PlanPreflightResult},
  plan::{
    ApplyRequest, PlanRequest, PreflightCheck, PreflightFinding,
    PreflightLevel, RunStatus,
  },
  protection::{Protection, ProtectionPlan},
  spec::Change,
  view::Perm,
};

use super::{
  block_apply_error_for,
  eval::redact_port_message,
  project_scoped,
  tests::{
    all_perms, image_service, seed_server, upsert_service, wait_run,
  },
  visible_servers_for_scope,
};
use crate::{auth::Auth, db, planner, snapshot};

/// 6. 自动回滚和紧急关门不受一般性空跑阻断影响；未固定镜像版本仍阻止执行。
#[tokio::test]
async fn auto_rollback_and_emergency_close_public_bypass_preflight_blocker()
 {
  let digest = format!("sha256:{}", "d".repeat(64));

  // A) 带保险自动回滚：即使磁盘 < 100 MiB 且端口冲突，也不被阻断
  let rb_state = crate::rules::tests::test_state();
  seed_server(&rb_state, "s1").await;
  rb_state
    .db
    .call({
      let digest = digest.clone();
      move |c| {
        c.execute(
          "INSERT INTO resources VALUES ('service','app',?1,?2,1,0,0)",
          rusqlite::params![
            json!({
              "server": "s1",
              "source": { "image": "nginx:1" },
              "ports": [{ "name": "http", "container": 80, "host": 20086 }],
              "env": { "VER": "broken" }
            })
            .to_string(),
            json!({
              "instance_id": "svc_app",
              "host_ports": { "http": 20086 },
              "pins": { "nginx:1": digest },
            })
            .to_string(),
          ],
        )
        .map_err(db::sql_err)?;
        Ok(())
      }
    })
    .await
    .unwrap();
  rb_state.hub.mock_agent("s1", false, |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([{
      "project": "app",
      "hash": "broken-hash",
      "containers": [{"service": "app", "name": "app-1", "state": "running"}]
    }])),
    AgentOp::PlanPreflight(_) => Ok(
      serde_json::to_value(PlanPreflightResult {
        listens: Some(vec![Listen {
          proto: "tcp".into(),
          addr: "0.0.0.0".into(),
          port: 20086,
          process: "other".into(),
          container: None,
          project: None,
          unit: None,
        }]),
        ports_error: None,
        disk: Some(Disk {
          total: 20 << 30,
          free: 30 << 20,
        }),
        docker_disk: None,
        mounts: vec![],
        compose: vec![],
      })
      .unwrap(),
    ),
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{"service": "app", "name": "app-1", "state": "running"}],
      "images": []
    })),
    // 部署成功后的后台新版本检查会带 tags；计划侧的远端镜像检查仍不允许。
    AgentOp::ResolveImages(req) if req.tags => Ok(json!([])),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  rb_state.hub.enable_mock_plan_preflight("s1");

  let mut good_spec = image_service("s1", "nginx:1", Some(20086));
  good_spec.env.insert("VER".into(), "good".into());
  let rollback = crate::undo::build_armed_rollback(
    &rb_state,
    vec![Change::UpsertService {
      name: "app".into(),
      spec: good_spec,
      adopt: None,
      pins: Some(BTreeMap::from([(
        "nginx:1".into(),
        digest.clone(),
      )])),
      commit: None,
      migrate: None,
      no_defaults: true,
    }],
    "r_orig",
  )
  .await
  .unwrap();
  assert!(rollback.plan.preflight_exempt);
  assert!(!rollback.plan.has_preflight_blockers());
  assert!(
    rollback
      .plan
      .preflight
      .iter()
      .any(|f| f.level == PreflightLevel::WillFail)
  );
  planner::save(&rb_state, &rollback).await.unwrap();
  let rb_resp = crate::apply::start_with_actor(
    rb_state.clone(),
    ApplyRequest {
      plan_id: rollback.plan.plan_id.clone(),
      confirm: rollback.plan.needs_confirm.clone(),
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &all_perms(),
    None,
    crate::armed_apply::AUTO_ROLLBACK_ACTOR,
  )
  .await
  .unwrap();
  assert_eq!(
    wait_run(&rb_state, &rb_resp.run_id).await,
    RunStatus::Succeeded
  );

  // 撤销计划（undo_of）同样跳过空跑远端镜像检查（不触发 ResolveImages），仅保留本地提示且不阻断。
  let undo_snap = snapshot::load(&rb_state.db).await.unwrap();
  let mut undo_spec = image_service("s1", "nginx:1", Some(20086));
  undo_spec.env.insert("VER".into(), "broken".into());
  let undo_plan = planner::make_plan_inner(
    &rb_state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        name: "app".into(),
        spec: undo_spec,
        adopt: None,
        pins: Some(BTreeMap::from([(
          "nginx:1".into(),
          digest.clone(),
        )])),
        commit: None,
        migrate: None,
        no_defaults: true,
      }],
      undo_of: Some("r_undo".into()),
      ..Default::default()
    },
    undo_snap,
    true,
    true,
  )
  .await
  .unwrap();
  assert!(undo_plan.plan.preflight_exempt);
  assert!(!undo_plan.plan.has_preflight_blockers());
  assert!(
    undo_plan
      .plan
      .preflight
      .iter()
      .any(|f| f.level == PreflightLevel::WillFail)
  );

  // 若含第 1 条未固定版本阻断，即便带 undo_of 也绝不放行
  let mut unpinned = rollback.clone();
  unpinned.plan.plan_id = crate::world::new_id("p");
  unpinned.unpinned_image_blocker = true;
  unpinned.plan.preflight_exempt = false;
  planner::save(&rb_state, &unpinned).await.unwrap();
  let err = crate::apply::start_with_actor(
    rb_state.clone(),
    ApplyRequest {
      plan_id: unpinned.plan.plan_id.clone(),
      confirm: unpinned.plan.needs_confirm.clone(),
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &all_perms(),
    None,
    crate::armed_apply::AUTO_ROLLBACK_ACTOR,
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert!(err.message.contains("阻止执行"));

  // B) 紧急关门：独立环境，即使网关 80 端口被占且磁盘仅 30 MiB，也放行并执行成功
  let em_state = crate::rules::tests::test_state();
  seed_server(&em_state, "s1").await;
  let core_upstream = format!("127.0.0.1:{}", em_state.listen_port);
  em_state
    .db
    .call({
      let digest = digest.clone();
      move |c| {
        db::set_setting(c, "core.server", Some("s1"))?;
        c.execute(
          "INSERT INTO resources VALUES ('gateway','gw',?1,'{}',1,0,0)",
          [json!({
            "kind": "caddy",
            "server": "s1",
            "default": true,
            "tls": "off"
          })
          .to_string()],
        )
        .map_err(db::sql_err)?;
        c.execute(
          "INSERT INTO resources VALUES ('service','app',?1,?2,1,0,0)",
          rusqlite::params![
            json!({
              "server": "s1",
              "source": { "image": "nginx:1" },
              "ports": [{ "name": "http", "container": 80, "host": 20086 }]
            })
            .to_string(),
            json!({
              "instance_id": "svc_app",
              "host_ports": { "http": 20086 },
              "pins": { "nginx:1": digest },
            })
            .to_string(),
          ],
        )
        .map_err(db::sql_err)?;
        c.execute(
          "INSERT INTO deployments (service,server,run_id,hash,compose,images,created_at,instance_id) VALUES ('app','s1','r0','h0','','[]',1,'svc_app')",
          [],
        )
        .map_err(db::sql_err)?;
        c.execute(
          "INSERT INTO resources VALUES ('route','core.example.test',?1,'{}',1,0,0)",
          [json!({
            "hostname": "core.example.test",
            "dns": "manual",
            "gateway": "gw",
            "upstream": core_upstream
          })
          .to_string()],
        )
        .map_err(db::sql_err)?;
        c.execute(
          "INSERT INTO resources VALUES ('route','pub.example.test',?1,'{}',1,0,0)",
          [json!({
            "hostname": "pub.example.test",
            "dns": "manual",
            "gateway": "gw",
            "service": "app",
            "port": "http"
          })
          .to_string()],
        )
        .map_err(db::sql_err)?;
        Ok(())
      }
    })
    .await
    .unwrap();
  let em_snap = snapshot::load(&em_state.db).await.unwrap();
  let app_hash = snapshot::service_hash(
    &em_snap.world,
    &em_snap.net(&em_snap.world),
    "app",
    &BTreeMap::new(),
    None,
  )
  .unwrap();
  em_state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([{
      "project": "app",
      "hash": app_hash,
      "containers": [{"service": "app", "name": "app-1", "state": "running"}]
    }])),
    AgentOp::PlanPreflight(_) => Ok(
      serde_json::to_value(PlanPreflightResult {
        listens: Some(vec![Listen {
          proto: "tcp".into(),
          addr: "0.0.0.0".into(),
          port: 80,
          process: "other".into(),
          container: None,
          project: None,
          unit: None,
        }]),
        ports_error: None,
        disk: Some(Disk {
          total: 20 << 30,
          free: 30 << 20,
        }),
        docker_disk: None,
        mounts: vec![],
        compose: vec![],
      })
      .unwrap(),
    ),
    AgentOp::GatewayApply(_) => Ok(json!({
      "containers": [{"service": "caddy", "name": "wharf-gw-gw-1", "state": "running"}],
      "images": []
    })),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  em_state.hub.enable_mock_plan_preflight("s1");

  let admin = Auth {
    name: "admin".into(),
    perms: all_perms(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  };
  let close = crate::protection::plan(
    &em_state,
    &admin,
    ProtectionPlan {
      protection: Protection::ClosePublic,
      note: None,
    },
  )
  .await
  .unwrap();
  assert!(close.plan.preflight_exempt);
  assert!(!close.plan.has_preflight_blockers());
  assert!(
    close
      .plan
      .preflight
      .iter()
      .any(|f| f.level == PreflightLevel::WillFail)
  );
  assert!(!close.plan.suggest.is_empty());
  planner::save(&em_state, &close).await.unwrap();
  let close_resp = crate::apply::start(
    em_state.clone(),
    ApplyRequest {
      plan_id: close.plan.plan_id.clone(),
      confirm: close.plan.needs_confirm.clone(),
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: Some(180),
      wait_lock_secs: None,
    },
    &admin.perms,
    Some((&admin, "test".into())),
  )
  .await
  .unwrap();
  assert_eq!(
    wait_run(&em_state, &close_resp.run_id).await,
    RunStatus::Succeeded
  );
}

/// 7. 受限令牌看不到范围外项目名、容器名和范围外 `server/*`，且 apply 被拦时的 details 同样脱敏。
#[tokio::test]
async fn scoped_token_redacts_foreign_port_owner_and_filters_servers()
{
  let allowed = BTreeSet::from(["blog".to_string()]);
  assert_eq!(
    redact_port_message(
      "服务 blog 需要绑定服务器 s1 的 TCP 端口 20080（127.0.0.1），但已被 项目 secret-erp（容器 secret-erp-1） 在 0.0.0.0:20080 占用",
      &allowed,
    ),
    "服务 blog 需要绑定服务器 s1 的 TCP 端口 20080（127.0.0.1），但被其他程序占用"
  );
  assert_eq!(
    redact_port_message(
      "服务 blog 需要绑定服务器 s1 的 TCP 端口 20080（127.0.0.1），但已被 项目 blog（容器 blog-1） 在 0.0.0.0:20080 占用",
      &allowed,
    ),
    "服务 blog 需要绑定服务器 s1 的 TCP 端口 20080（127.0.0.1），但已被 项目 blog（容器 blog-1） 在 0.0.0.0:20080 占用"
  );

  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  seed_server(&state, "s2").await;
  let digest = format!("sha256:{}", "e".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(req) => Ok(json!(
      req
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": &digest,
          "platforms": ["linux/amd64"],
          "host_platform": "linux/amd64"
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::PlanPreflight(_) => Ok(
      serde_json::to_value(PlanPreflightResult {
        listens: Some(vec![Listen {
          proto: "tcp".into(),
          addr: "0.0.0.0".into(),
          port: 20087,
          process: String::new(),
          container: Some("secret-erp-1".into()),
          project: Some("secret-erp".into()),
          unit: None,
        }]),
        ports_error: None,
        disk: Some(Disk {
          total: 40 << 30,
          free: 20 << 30,
        }),
        docker_disk: None,
        mounts: vec![],
        compose: vec![],
      })
      .unwrap(),
    ),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let mut planned = planner::make_plan(
    &state,
    upsert_service(
      "blog",
      image_service("s1", "nginx:1", Some(20087)),
    ),
  )
  .await
  .unwrap();
  planned.plan.preflight.push(PreflightFinding {
    address: "server/s2".into(),
    server: Some("s2".into()),
    check: PreflightCheck::Disk,
    level: PreflightLevel::WillFail,
    message: "服务器 s2 数据盘仅剩 10 MiB，低于安全下限 100 MiB"
      .into(),
    hint: None,
  });

  let snap = snapshot::load(&state.db).await.unwrap();
  let visible_servers =
    visible_servers_for_scope(&snap.world, &planned.plan, &allowed);
  assert!(visible_servers.contains("s1"));
  assert!(!visible_servers.contains("s2"));

  let mut projected = planned.plan.clone();
  project_scoped(
    &mut projected,
    Some(&allowed),
    Some(&visible_servers),
  );
  assert!(
    !projected.preflight.iter().any(|f| f.address == "server/s2")
  );
  let port_f = projected
    .preflight
    .iter()
    .find(|f| f.check == PreflightCheck::Port)
    .unwrap();
  assert!(port_f.message.contains("被其他程序占用"));
  assert!(!port_f.message.contains("secret-erp"));

  let block_err = block_apply_error_for(
    &planned.plan,
    Some(&allowed),
    Some(&visible_servers),
  );
  let block_json = serde_json::to_string(&block_err).unwrap();
  assert!(!block_json.contains("secret-erp"));
  assert!(!block_json.contains("server/s2"));

  planner::save(&state, &planned).await.unwrap();
  let scoped_auth = Auth {
    name: "scoped".into(),
    perms: BTreeSet::from([Perm::Read, Perm::Plan, Perm::Apply]),
    expires_at: None,
    allowed_from: vec![],
    services: Some(allowed),
    human: false,
  };
  let apply_err = crate::apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id.clone(),
      confirm: vec![],
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &scoped_auth.perms,
    Some((&scoped_auth, "scoped".into())),
  )
  .await
  .unwrap_err();
  assert_eq!(apply_err.code, ErrorCode::Conflict);
  let apply_json = serde_json::to_string(&apply_err).unwrap();
  assert!(!apply_json.contains("secret-erp"));
  assert!(!apply_json.contains("server/s2"));
  assert!(apply_err.message.contains("被其他程序占用"));
}

/// 8. `Source::Image` 需要新固定版本且仓库超时时，照旧像 main 一样出计划失败；
///    `pending_plan` 与 main 一致，不触发 `PlanPreflight`。
#[tokio::test]
async fn source_image_registry_timeout_still_fails_plan_like_main() {
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  state.hub.mock_agent("s1", false, |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(req) => Ok(json!(
      req
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "host_platform": "linux/amd64",
          "error": "registry-1.docker.io：operation timed out"
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::PlanPreflight(_) => {
      panic!("Source::Image 定版本失败后不应继续调用 PlanPreflight")
    }
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let err = planner::make_plan(
    &state,
    upsert_service("app", image_service("s1", "nginx:1", None)),
  )
  .await
  .err()
  .expect("Source::Image 仓库超时必须像 main 一样让出计划失败");
  assert_eq!(err.code, ErrorCode::InvalidInput);
  assert!(
    err
      .message
      .contains("查不到服务 app 的镜像 nginx:1 现在的版本：")
  );

  // pending_plan 与 main 一致，不触发 PlanPreflight
  let pending = planner::pending_plan(&state).await.unwrap();
  assert!(pending.plan.preflight.is_empty());
}
