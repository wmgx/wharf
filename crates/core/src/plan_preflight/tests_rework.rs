//! C4 返工反例测试（上）：
//! 覆盖 if_missing 本地镜像、无凭据私有仓 404、含 env_file/占位符 Compose、
//! 同计划先停后启端口交接、容器归属查询失败。

use std::collections::BTreeSet;

use serde_json::json;
use wharf_api_types::{
  agent::{
    AgentOp, Disk, Listen, OneTimeSecret, PlanPreflightResult,
    PullPolicy, RegistryCred,
  },
  plan::{PlanRequest, PreflightCheck, PreflightLevel, RunStatus},
  spec::{Change, ServiceSpec, Source},
};

use super::{
  eval::{
    evaluate_ports, is_definitive_image_not_found, split_image_ref,
  },
  eval_host::classify_compose_error,
  targets::{ExpectedBind, PortTarget, compose_skip_reason},
  tests::{
    image_service, ok_preflight, seed_server, try_apply,
    upsert_service, wait_run,
  },
};
use crate::{db, planner};

/// 1. `pull_policy=if_missing` 且本机已有镜像 -> 不查远端、不拦截；
///    Compose 容器级 `pull_policy: never` 也不进远端检查。
#[tokio::test]
async fn if_missing_local_image_and_compose_never_skip_remote_check()
{
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  state.hub.mock_agent("s1", false, |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::InspectLocalImages { images } => Ok(json!(
      images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "id": "sha256:local_image_id_1234",
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::ResolveImages(_) => {
      panic!("if_missing 本机已有镜像不得查询远端仓库")
    }
    AgentOp::PlanPreflight(_) => Ok(ok_preflight()),
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{"service": "local-app", "name": "local-app-1", "state": "running"}],
      "images": []
    })),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "pull_policy": "if_missing",
    "source": { "image": "private.example.test/team/app:1" }
  }))
  .unwrap();
  let planned =
    planner::make_plan(&state, upsert_service("local-app", spec))
      .await
      .unwrap();

  assert!(!planned.plan.has_preflight_blockers());
  assert!(
    !planned
      .plan
      .preflight
      .iter()
      .any(|f| f.check == PreflightCheck::Image)
  );
  let resp = try_apply(&state, &planned).await.unwrap();
  assert_eq!(
    wait_run(&state, &resp.run_id).await,
    RunStatus::Succeeded
  );

  // Compose 单容器级 pull_policy: never 不查远端。
  let compose_never = Source::Compose {
    content: Some(
      "services:\n  local:\n    image: local/offline:1\n    pull_policy: never\n"
        .into(),
    ),
    file: None,
  };
  assert!(crate::pins::images(&compose_never).is_empty());
  assert!(
    crate::pins::digest_images(&compose_never, Some("amd64"))
      .is_empty()
  );
}

/// `镜像:标签@摘要` 的标签不能混进仓库名。
#[test]
fn tagged_digest_reference_keeps_plain_repository() {
  assert_eq!(
    split_image_ref("localhost:5000/team/app:1.2@sha256:abc"),
    ("localhost:5000".into(), "team/app".into())
  );
  assert_eq!(
    split_image_ref("nginx:1.27@sha256:abc"),
    ("docker.io".into(), "library/nginx".into())
  );
}

/// 2. 无凭据私有仓库 404（及 name unknown / 仅查镜像源）只警告，不阻断。
#[tokio::test]
async fn unauthenticated_private_registry_404_warns_without_blocking()
{
  let empty = empty_pull_policy();
  assert!(
    !is_definitive_image_not_found(
      "registry.example.test/team/app:bad",
      "registry.example.test：HTTP 404 Not Found (manifest unknown)",
      &empty,
    ),
    "无凭据且未确认可匿名访问的私有仓 404 不得判 will_fail"
  );
  assert!(
    is_definitive_image_not_found(
      "registry.example.test/team/app:bad",
      "registry.example.test：HTTP 404 Not Found (manifest unknown; 仓库可匿名访问)",
      &empty,
    ),
    "确认仓库可匿名访问且 manifest unknown 才判 will_fail"
  );
  assert!(is_definitive_image_not_found(
    "nginx:does-not-exist",
    "registry-1.docker.io：HTTP 404 Not Found (manifest unknown)",
    &empty,
  ));
  let mut authed = empty_pull_policy();
  authed.creds.insert(
    "registry.example.test".into(),
    RegistryCred {
      username: "bot".into(),
      password: OneTimeSecret("tok".into()),
    },
  );
  assert!(is_definitive_image_not_found(
    "registry.example.test/team/app:bad",
    "registry.example.test：HTTP 404 Not Found (manifest unknown)",
    &authed,
  ));
  assert!(!is_definitive_image_not_found(
    "registry.example.test/team/app:bad",
    "registry.example.test：HTTP 404 Not Found (name unknown)",
    &authed,
  ));
  let mut mirror_only = PullPolicy {
    mirrors_only: true,
    ..empty_pull_policy()
  };
  mirror_only
    .mirrors
    .insert("docker.io".into(), vec!["mirror.example.test".into()]);
  assert!(!is_definitive_image_not_found(
    "nginx:does-not-exist",
    "mirror.example.test：HTTP 404 Not Found (manifest unknown)",
    &mirror_only,
  ));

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
          "error": "registry.example.test：HTTP 404 Not Found (manifest unknown)"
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

  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {
      "compose": {
        "content": "services:\n  web:\n    image: registry.example.test/team/app:1\n"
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
    f.check == PreflightCheck::Image
      && f.level == PreflightLevel::MayFail
  }));
  let resp = try_apply(&state, &planned).await.unwrap();
  assert_eq!(
    wait_run(&state, &resp.run_id).await,
    RunStatus::Succeeded
  );
}

/// 3. 含 `env_file` / `include` / `profiles` / `${VAR:?}` / 非字符串占位符的 Compose 不送检，标 `unchecked`。
#[tokio::test]
async fn compose_with_env_file_marks_unchecked_without_blocking() {
  assert!(
    compose_skip_reason(
      "services:\n  web:\n    image: nginx:1\n    env_file: .env\n",
      "services:\n  web:\n    image: nginx:1\n    env_file: .env\n",
    )
    .is_some()
  );
  assert!(
    compose_skip_reason(
      "include:\n  - base.yaml\nservices:\n  web:\n    image: nginx:1\n",
      "include:\n  - base.yaml\nservices:\n  web:\n    image: nginx:1\n",
    )
    .is_some()
  );
  assert!(
    compose_skip_reason(
      "services:\n  web:\n    image: nginx:1\n    profiles: [debug]\n",
      "services:\n  web:\n    image: nginx:1\n    profiles: [debug]\n",
    )
    .is_some()
  );
  assert!(
    compose_skip_reason(
      "services:\n  web:\n    image: nginx:1\n    environment:\n      KEY: ${REQ_VAR:?missing}\n",
      "services:\n  web:\n    image: nginx:1\n    environment:\n      KEY: ${REQ_VAR:?missing}\n",
    )
    .is_some()
  );
  assert!(
    compose_skip_reason(
      "services:\n  web:\n    image: nginx:1\n    ports:\n      - '[[PORT]]:80'\n",
      "services:\n  web:\n    image: nginx:1\n    ports:\n      - '[[PORT]]:80'\n",
    )
    .is_some()
  );
  assert!(
    compose_skip_reason(
      "services:\n  web:\n    image: nginx:1\n    environment:\n      PASS: '[[DB_PASS]]'\n",
      "services:\n  web:\n    image: nginx:1\n    environment:\n      PASS: '[[DB_PASS]]'\n",
    )
    .is_none()
  );
  assert_eq!(
    classify_compose_error(
      "services.web Additional property BAD is not allowed"
    ),
    PreflightLevel::WillFail
  );
  assert_eq!(
    classify_compose_error("open .env: no such file or directory"),
    PreflightLevel::MayFail
  );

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
          "platforms": ["linux/amd64"],
          "host_platform": "linux/amd64"
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::PlanPreflight(job) => {
      assert!(
        job.compose_checks.is_empty(),
        "含 env_file 的 Compose 不得送检"
      );
      Ok(ok_preflight())
    }
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{"service": "web", "name": "app-web-1", "state": "running"}],
      "images": []
    })),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {
      "compose": {
        "content": "services:\n  web:\n    image: nginx:1\n    env_file: .env\n"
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
    f.check == PreflightCheck::Compose
      && f.level == PreflightLevel::Unchecked
      && f.message.contains("env_file")
  }));
  let resp = try_apply(&state, &planned).await.unwrap();
  assert_eq!(
    wait_run(&state, &resp.run_id).await,
    RunStatus::Succeeded
  );
}

/// 4. 合法端口交接（同计划删除旧服务，或旧服务改用别的端口）不拦；`::` 对 IPv4 降为 `may_fail`。
#[tokio::test]
async fn same_plan_port_handoff_not_blocked() {
  let state = crate::rules::tests::test_state();
  seed_server(&state, "s1").await;
  let digest = format!("sha256:{}", "b".repeat(64));
  let old_spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {
      "compose": {
        "content": "services:\n  web:\n    image: nginx:1\n    ports:\n      - '127.0.0.1:20088:80'\n"
      }
    }
  }))
  .unwrap();
  let old_meta = json!({
    "instance_id": "svc_old",
    "pins": { "nginx:1": &digest },
  });
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO resources VALUES ('service','old-web',?1,?2,1,0,0)",
        rusqlite::params![
          serde_json::to_string(&old_spec).unwrap(),
          old_meta.to_string(),
        ],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let new_spec = image_service("s1", "nginx:1", Some(20088));

  state.hub.mock_agent("s1", false, {
    let digest = digest.clone();
    move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([{
        "project": "old-web",
        "hash": "old-hash",
        "containers": [{"service": "web", "name": "old-web-1", "state": "running"}]
      }])),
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
            addr: "127.0.0.1".into(),
            port: 20088,
            process: String::new(),
            container: Some("old-web-1".into()),
            project: Some("old-web".into()),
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
    }
  });
  state.hub.enable_mock_plan_preflight("s1");

  // 场景 A：同一计划删除旧服务并由新服务接管 20088 端口。
  let remove_handoff = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![
        Change::RemoveService {
          name: "old-web".into(),
          purge_data: false,
          routes: None,
          purge_public_data: false,
        },
        Change::UpsertService {
          name: "new-web".into(),
          spec: new_spec.clone(),
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
          no_defaults: true,
        },
      ],
      ..Default::default()
    },
  )
  .await
  .unwrap();

  assert!(!remove_handoff.plan.has_preflight_blockers());
  assert!(
    !remove_handoff
      .plan
      .preflight
      .iter()
      .any(|f| f.check == PreflightCheck::Port)
  );

  // 场景 B：同一计划把旧服务改用 20099 端口，同时新服务接管 20088 端口。
  let moved_old: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {
      "compose": {
        "content": "services:\n  web:\n    image: nginx:1\n    ports:\n      - '127.0.0.1:20099:80'\n"
      }
    }
  }))
  .unwrap();
  let rebind_handoff = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![
        Change::UpsertService {
          name: "old-web".into(),
          spec: moved_old,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
          no_defaults: true,
        },
        Change::UpsertService {
          name: "new-web".into(),
          spec: new_spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
          no_defaults: true,
        },
      ],
      ..Default::default()
    },
  )
  .await
  .unwrap();

  assert!(!rebind_handoff.plan.has_preflight_blockers());
  assert!(
    !rebind_handoff
      .plan
      .preflight
      .iter()
      .any(|f| f.check == PreflightCheck::Port)
  );

  // `::` 监听与 IPv4 绑定仅标 may_fail，不阻断。
  let v6_findings = evaluate_ports(
    "s1",
    &[PortTarget {
      address: "service/web".into(),
      label: "服务 web".into(),
      ports: vec![ExpectedBind {
        proto: "tcp".into(),
        addr: "127.0.0.1".into(),
        port: 20088,
      }],
      allow_projects: BTreeSet::from(["web".into()]),
      allow_project_ports: BTreeSet::new(),
      allow_containers: BTreeSet::new(),
      ignore_unlabeled: BTreeSet::new(),
    }],
    Some(&[Listen {
      proto: "tcp".into(),
      addr: "::".into(),
      port: 20088,
      process: "sshd".into(),
      container: None,
      project: None,
      unit: None,
    }]),
    None,
  );
  assert_eq!(v6_findings.len(), 1);
  assert_eq!(v6_findings[0].level, PreflightLevel::MayFail);
}

/// 5. 容器归属查询失败时端口整项标 `unchecked`，不误报宿主机进程占用、不阻断。
#[tokio::test]
async fn container_port_attribution_failure_marks_port_unchecked() {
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
          "digest": &digest,
          "platforms": ["linux/amd64"],
          "host_platform": "linux/amd64"
        }))
        .collect::<Vec<_>>()
    )),
    AgentOp::PlanPreflight(_) => Ok(
      serde_json::to_value(PlanPreflightResult {
        listens: None,
        ports_error: Some("查询容器端口归属失败：docker ps 超时".into()),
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
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{"service": "web", "name": "web-1", "state": "running"}],
      "images": []
    })),
    other => panic!("意外的 agent 请求：{other:?}"),
  });
  state.hub.enable_mock_plan_preflight("s1");

  let planned = planner::make_plan(
    &state,
    upsert_service(
      "web",
      image_service("s1", "nginx:1", Some(20085)),
    ),
  )
  .await
  .unwrap();

  assert!(!planned.plan.has_preflight_blockers());
  assert!(planned.plan.preflight.iter().any(|f| {
    f.address == "service/web"
      && f.check == PreflightCheck::Port
      && f.level == PreflightLevel::Unchecked
      && f.message.contains("归属")
  }));
  let resp = try_apply(&state, &planned).await.unwrap();
  assert_eq!(
    wait_run(&state, &resp.run_id).await,
    RunStatus::Succeeded
  );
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
