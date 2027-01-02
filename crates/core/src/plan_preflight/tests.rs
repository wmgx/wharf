use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  agent::{
    AgentOp, Disk, Listen, PlanPreflightResult,
    PreflightComposeResult, PullPolicy,
  },
  plan::{
    ApplyRequest, PlanRequest, PreflightCheck, PreflightLevel,
    RunStatus,
  },
  spec::{Change, ServiceSpec},
  view::Perm,
};

use super::eval::classify_image_error;
use crate::{db, planner, snapshot, state::AppState};

pub(super) async fn seed_server(state: &AppState, name: &str) {
  let server = name.to_string();
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO resources VALUES ('server',?1,'{}','{}',1,0,0)",
        [server],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
}

pub(super) fn image_service(
  server: &str,
  image: &str,
  host_port: Option<u16>,
) -> ServiceSpec {
  let mut spec = json!({
    "server": server,
    "source": { "image": image },
  });
  if let Some(port) = host_port {
    spec["ports"] =
      json!([{ "name": "http", "container": 80, "host": port }]);
  }
  serde_json::from_value(spec).unwrap()
}

pub(super) fn upsert_service(
  name: &str,
  spec: ServiceSpec,
) -> PlanRequest {
  PlanRequest {
    changes: vec![Change::UpsertService {
      name: name.into(),
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
      no_defaults: true,
    }],
    ..Default::default()
  }
}

pub(super) fn ok_preflight() -> serde_json::Value {
  serde_json::to_value(PlanPreflightResult {
    listens: Some(vec![]),
    ports_error: None,
    disk: Some(Disk {
      total: 40 << 30,
      free: 20 << 30,
    }),
    docker_disk: None,
    mounts: vec![],
    compose: vec![],
  })
  .unwrap()
}

pub(super) fn all_perms() -> BTreeSet<Perm> {
  Perm::ALL.into_iter().collect()
}

pub(super) async fn try_apply(
  state: &Arc<AppState>,
  planned: &planner::Planned,
) -> Result<
  wharf_api_types::plan::ApplyResponse,
  wharf_api_types::ApiError,
> {
  planner::save(state, planned).await.unwrap();
  crate::apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id.clone(),
      confirm: planned.plan.needs_confirm.clone(),
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &all_perms(),
    None,
  )
  .await
}

pub(super) async fn wait_run(
  state: &AppState,
  run_id: &str,
) -> RunStatus {
  tokio::time::timeout(Duration::from_secs(5), async {
    while state.runs.is_active(run_id) {
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap();
  let run = crate::apply::load_run(state, run_id).await.unwrap();
  if run.status != RunStatus::Succeeded {
    println!(
      "run {run_id} 未成功（status={:?}），steps={:#?}",
      run.status, run.steps
    );
  }
  run.status
}

/// 验收 1：镜像标签不存在（HTTP 404）-> 会失败，阻止执行。
#[tokio::test]
async fn tag_not_found_marks_will_fail_and_blocks_apply() {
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
          "error": "registry-1.docker.io：HTTP 404 Not Found (manifest unknown)"
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::PlanPreflight(_) => Ok(ok_preflight()),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let planned = planner::make_plan(
    &state,
    upsert_service(
      "app",
      image_service("s1", "nginx:does-not-exist", None),
    ),
  )
  .await
  .unwrap();

  assert!(planned.unpinned_image_blocker);
  assert!(planned.plan.has_preflight_blockers());
  assert!(planned.plan.suggest.is_empty());
  assert!(planned.plan.preflight.iter().any(|f| {
    f.address == "service/app"
      && f.check == PreflightCheck::Image
      && f.level == PreflightLevel::WillFail
      && f.message.contains("manifest unknown")
  }));

  let err = try_apply(&state, &planned).await.unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert!(err.message.contains("阻止执行"));
}

/// 验收 2：镜像架构不符 -> 会失败，阻止执行。
#[tokio::test]
async fn arch_mismatch_marks_will_fail_and_blocks_apply() {
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  let digest = format!("sha256:{}", "a".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(req) => Ok(json!(
      req
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": &digest,
          "platforms": ["linux/arm64"],
          "host_platform": "linux/amd64"
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::PlanPreflight(_) => Ok(ok_preflight()),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let planned = planner::make_plan(
    &state,
    upsert_service(
      "app",
      image_service("s1", "demo/arm-only:1", None),
    ),
  )
  .await
  .unwrap();

  assert!(planned.plan.has_preflight_blockers());
  assert!(planned.plan.preflight.iter().any(|f| {
    f.address == "service/app"
      && f.check == PreflightCheck::Image
      && f.level == PreflightLevel::WillFail
      && f.message.contains("linux/arm64")
      && f.message.contains("linux/amd64")
  }));

  let err = try_apply(&state, &planned).await.unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
}

/// 验收 3：宿主机端口被其他进程占用 -> 会失败，阻止执行；自身项目占用不误报。
#[tokio::test]
async fn host_port_occupied_marks_will_fail_and_ignores_self_project()
{
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  let digest = format!("sha256:{}", "b".repeat(64));
  state.hub.mock_agent("s1", false, {
    let digest = digest.clone();
    move |op| match op {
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
          listens: Some(vec![
            Listen {
              proto: "tcp".into(),
              addr: "0.0.0.0".into(),
              port: 20080,
              process: "nginx".into(),
              container: None,
              project: None,
              unit: None,
            },
            Listen {
              proto: "tcp".into(),
              addr: "127.0.0.1".into(),
              port: 20081,
              process: String::new(),
              container: Some("self-svc-1".into()),
              project: Some("self-svc".into()),
              unit: None,
            },
          ]),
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
    }
  });
  state.hub.enable_mock_plan_preflight("s1");

  let conflict = planner::make_plan(
    &state,
    upsert_service(
      "web",
      image_service("s1", "nginx:1", Some(20080)),
    ),
  )
  .await
  .unwrap();
  assert!(conflict.plan.has_preflight_blockers());
  assert!(conflict.plan.preflight.iter().any(|f| {
    f.address == "service/web"
      && f.check == PreflightCheck::Port
      && f.level == PreflightLevel::WillFail
      && f.message.contains("20080")
  }));
  let err = try_apply(&state, &conflict).await.unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);

  let own = planner::make_plan(
    &state,
    upsert_service(
      "self-svc",
      image_service("s1", "nginx:1", Some(20081)),
    ),
  )
  .await
  .unwrap();
  assert!(!own.plan.has_preflight_blockers());
  assert!(
    !own
      .plan
      .preflight
      .iter()
      .any(|f| f.check == PreflightCheck::Port)
  );
}

/// 验收 4：Compose 镜像仓库超时（与 429 限流）-> 仅可能失败警告，不阻断 plan 和 apply。
#[tokio::test]
async fn registry_timeout_and_rate_limit_warn_without_blocking_apply()
{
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
    AgentOp::PlanPreflight(_) => Ok(ok_preflight()),
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{"service": "web", "name": "app-web-1", "state": "running"}],
      "images": []
    })),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let compose_spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {
      "compose": { "content": "services:\n  web:\n    image: nginx:1\n" }
    }
  }))
  .unwrap();
  let planned =
    planner::make_plan(&state, upsert_service("app", compose_spec))
      .await
      .unwrap();

  assert!(!planned.plan.has_preflight_blockers());
  assert!(!planned.plan.suggest.is_empty());
  assert!(planned.plan.preflight.iter().any(|f| {
    f.address == "service/app"
      && f.check == PreflightCheck::Image
      && f.level == PreflightLevel::MayFail
      && f.message.contains("超时")
  }));

  let resp = try_apply(&state, &planned).await.unwrap();
  assert_eq!(
    wait_run(&state, &resp.run_id).await,
    RunStatus::Succeeded
  );

  // 429 限流同样归类为可能失败，绝不阻断。
  let (level, _, _) = classify_image_error(
    "nginx:1",
    "mirror.example：连接失败；registry-1.docker.io：HTTP 429 Too Many Requests",
    Some(&empty_pull_policy()),
  );
  assert_eq!(level, PreflightLevel::MayFail);
}

/// 验收 5：旧 agent（无 plan_preflight_v1 能力位）-> 不发新 RPC，显示未检查，不阻断执行。
#[tokio::test]
async fn legacy_agent_marks_unchecked_without_calling_plan_preflight()
{
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  let digest = format!("sha256:{}", "c".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(req) => Ok(json!(
      req
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": &digest
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{"service": "web", "name": "app-web-1", "state": "running"}],
      "images": [{
        "image": "nginx:1",
        "id": "sha256:legacy_img",
        "digest": format!("nginx@{digest}"),
      }]
    })),
    AgentOp::PlanPreflight(_) => {
      panic!("旧 agent 不得收到 PlanPreflight 请求")
    }
    other => panic!("意外的 agent 请求：{other:?}"),
  });

  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {
      "compose": {
        "content": "services:\n  web:\n    image: nginx:1\n    ports:\n      - '127.0.0.1:20090:80'\n"
      }
    }
  }))
  .unwrap();

  let planned =
    planner::make_plan(&state, upsert_service("app", spec))
      .await
      .unwrap();

  assert!(!planned.plan.has_preflight_blockers());
  assert!(planned.plan.preflight.iter().any(|f| {
    f.check == PreflightCheck::Port
      && f.level == PreflightLevel::Unchecked
      && f.message.contains("版本旧")
  }));
  assert!(planned.plan.preflight.iter().any(|f| {
    f.check == PreflightCheck::Compose
      && f.level == PreflightLevel::Unchecked
      && f.message.contains("版本旧")
  }));
  assert!(planned.plan.preflight.iter().any(|f| {
    f.check == PreflightCheck::Disk
      && f.level == PreflightLevel::Unchecked
  }));

  let resp = try_apply(&state, &planned).await.unwrap();
  assert_eq!(
    wait_run(&state, &resp.run_id).await,
    RunStatus::Succeeded
  );
}

/// 零变化计划不得发送任何空跑外部请求（ResolveImages / PlanPreflight）。
#[tokio::test]
async fn zero_change_plan_sends_no_external_preflight_requests() {
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  let digest = format!("sha256:{}", "d".repeat(64));
  let spec = image_service("s1", "nginx:1", Some(20091));
  let meta = json!({
    "instance_id": "svc_app",
    "host_ports": { "http": 20091 },
    "pins": { "nginx:1": digest },
  });
  state
    .db
    .call({
      let spec = spec.clone();
      let meta = meta.clone();
      move |c| {
        c.execute(
          "INSERT INTO resources VALUES ('service','app',?1,?2,1,0,0)",
          rusqlite::params![
            serde_json::to_string(&spec).unwrap(),
            meta.to_string(),
          ],
        )
        .map_err(db::sql_err)?;
        c.execute(
          "INSERT INTO deployments (service,server,run_id,hash,compose,images,created_at,instance_id) VALUES ('app','s1','r0','h0','','[]',1,'svc_app')",
          [],
        )
        .map_err(db::sql_err)?;
        Ok(())
      }
    })
    .await
    .unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  let hash = snapshot::service_hash(
    &snap.world,
    &snap.net(&snap.world),
    "app",
    &BTreeMap::new(),
    None,
  )
  .unwrap();

  let preflight_calls = Arc::new(AtomicUsize::new(0));
  let calls_clone = preflight_calls.clone();
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([{
      "project": "app",
      "hash": hash,
      "containers": [{"service": "app", "name": "app-1", "state": "running"}]
    }])),
    AgentOp::PlanPreflight(_) | AgentOp::ResolveImages(_) => {
      calls_clone.fetch_add(1, Ordering::Relaxed);
      panic!("零变化计划不得发送外部预检请求")
    }
    other => panic!("意外请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let planned = planner::make_plan(&state, PlanRequest::default())
    .await
    .unwrap();
  assert!(planned.plan.is_empty());
  assert!(planned.plan.preflight.is_empty());
  assert_eq!(preflight_calls.load(Ordering::Relaxed), 0);
}

/// 总超时提前返回已完成服务器的结果，并把超时服务器标为未检查；敏感密钥值不泄露。
#[tokio::test]
async fn overall_timeout_returns_completed_servers_and_redacts_secrets()
 {
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  seed_server(&state, "s2").await;
  let secret_val = "super-secret-registry-pass-999";
  state
    .db
    .call_credentials(move |c, key| {
      key.put_secret(c, "REG_PASS", secret_val, 1, false)
    })
    .await
    .unwrap();

  let digest = format!("sha256:{}", "e".repeat(64));
  // s1 立刻完成并上报 Compose 语法错误（错误里故意夹带密钥，核验脱敏）
  state.hub.mock_agent("s1", false, {
    let digest = digest.clone();
    move |op| match op {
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
          listens: Some(vec![]),
          ports_error: None,
          disk: Some(Disk {
            total: 40 << 30,
            free: 20 << 30,
          }),
          docker_disk: None,
          mounts: vec![],
          compose: vec![PreflightComposeResult {
            address: "service/fast".into(),
            ok: false,
            error: Some(format!(
              "services.web Additional property bad_key near {secret_val}"
            )),
          }],
        })
        .unwrap(),
      ),
      other => panic!("意外请求：{other:?}"),
    }
  });
  state.hub.enable_mock_plan_preflight("s1");

  // s2 使用 mock_agent_channel：ProjectStatus / ResolveImages 立刻回复，PlanPreflight 挂起触发总超时
  let (mut s2_rx, _s2_cancel) = state.hub.mock_agent_channel("s2");
  state.hub.enable_mock_plan_preflight("s2");
  let digest_s2 = digest.clone();
  let responder = tokio::spawn(async move {
    while let Some(req) = s2_rx.recv().await {
      let reply = match &req.op {
        AgentOp::ProjectStatus { .. } => Some(Ok(json!([]))),
        AgentOp::ResolveImages(job) => Some(Ok(json!(
          job
            .images
            .iter()
            .map(|image| json!({
              "image": image,
              "digest": &digest_s2,
              "platforms": ["linux/amd64"],
              "host_platform": "linux/amd64"
            }))
            .collect::<Vec<_>>()
        ))),
        AgentOp::PlanPreflight(_) => None,
        _ => None,
      };
      if let Some(res) = reply {
        req.reply(res);
      }
    }
  });

  let fast_spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": { "compose": { "content": "services:\n  web:\n    image: nginx:1\n" } }
  }))
  .unwrap();
  let slow_spec = image_service("s2", "nginx:1", Some(20095));
  let req = PlanRequest {
    changes: vec![
      Change::UpsertService {
        name: "fast".into(),
        spec: fast_spec,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
        no_defaults: true,
      },
      Change::UpsertService {
        name: "slow".into(),
        spec: slow_spec,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
        no_defaults: true,
      },
    ],
    ..Default::default()
  };

  let snap = snapshot::load(&state.db).await.unwrap();
  let planned = planner::make_plan_with_preflight_timeout(
    &state,
    req,
    snap,
    Duration::from_millis(150),
  )
  .await
  .unwrap();
  responder.abort();

  assert!(planned.plan.preflight_timed_out);
  // s1 的结果已返回且密钥已脱敏
  let fast_finding = planned
    .plan
    .preflight
    .iter()
    .find(|f| {
      f.address == "service/fast"
        && f.check == PreflightCheck::Compose
    })
    .expect("应保留已完成服务器 s1 的校验结果");
  assert_eq!(fast_finding.level, PreflightLevel::WillFail);
  assert!(!fast_finding.message.contains(secret_val));
  // s2 的未完成端口检查标记为未检查
  assert!(planned.plan.preflight.iter().any(|f| {
    f.address == "service/slow"
      && f.check == PreflightCheck::Port
      && f.level == PreflightLevel::Unchecked
      && f.message.contains("超时")
  }));
}

fn empty_pull_policy() -> PullPolicy {
  PullPolicy {
    mirrors: Default::default(),
    mirrors_only: false,
    attempt_timeout_secs: 60,
    git_proxy: None,
    github_mirror: None,
    registry_proxy: None,
    creds: Default::default(),
  }
}
