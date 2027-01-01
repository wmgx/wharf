use super::*;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::{agent::AgentOp, plan::RunStatus};

fn deployed(image: &str, digest: &str) -> serde_json::Value {
  json!({
    "containers":[{"name":"app-1","service":"app","state":"running"}],
    "images":[{"image":image,"id":"local","digest":format!("nginx@sha256:{}",digest.repeat(64))}]
  })
}

// 只模拟 agent。配置提交、部署记录和续跑都走实际执行路径。
async fn setup(mut fail_once: bool) -> Arc<AppState> {
  let state = test_state();
  crate::backup::tests::seed_servers(&state).await;
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ResolveImages(_) | AgentOp::ProjectStatus { .. } => {
      Ok(json!([]))
    }
    AgentOp::ProjectUp(up) => {
      if std::mem::take(&mut fail_once) {
        return Err(ApiError::internal("首次启动失败"));
      }
      if up.compose.contains("nginx:2") {
        Ok(deployed("nginx:2", "b"))
      } else {
        Ok(deployed("nginx:1", "a"))
      }
    }
    _ => panic!("意外的 agent 请求"),
  });
  state
}

async fn wait(state: &AppState, id: &str, expected: RunStatus) {
  tokio::time::timeout(Duration::from_secs(10), async {
    while state.runs.is_active(id) {
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap();
  let run = crate::apply::load_run(state, id).await.unwrap();
  assert_eq!(run.status, expected, "{:?}", run.steps);
}

async fn deploy(state: &Arc<AppState>, image: &str) -> String {
  let content = format!("services: {{app: {{image: '{image}'}}}}");
  let spec = serde_json::from_value(json!({
    "server":"s1","source":{"compose":{"content":content}}
  }))
  .unwrap();
  let mut planned = planner::make_plan(
    state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        name: "app".into(),
        spec,
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let [Write::Upsert { meta, .. }] = planned.writes.as_mut_slice()
  else {
    panic!("应只写入服务");
  };
  assert!(meta.get("pins").is_none());
  if image == "nginx:2" {
    // 模拟提交时同时带有新旧 tag 的计划，部署后实际只剩新 tag。
    meta["pins"] = json!({
      "nginx:1":format!("sha256:{}", "a".repeat(64)),
      "nginx:2":format!("sha256:{}", "b".repeat(64)),
    });
  }
  planner::save(state, &planned).await.unwrap();
  apply(state, planned.plan, &auth(true)).await.unwrap()
}

async fn preview(
  state: &Arc<AppState>,
  id: &str,
) -> Result<Plan, ApiError> {
  reverse(
    state,
    auth(true),
    UndoRequest {
      run_id: Some(id.into()),
      ..Default::default()
    },
  )
  .await
}

#[tokio::test]
async fn first_deployment_fills_empty_pins() {
  let state = setup(false).await;
  let id = deploy(&state, "nginx:1").await;
  wait(&state, &id, RunStatus::Succeeded).await;
  let snap = snapshot::load(&state.db).await.unwrap();
  assert_eq!(
    snap.world.services["app"].pins["nginx:1"],
    format!("sha256:{}", "a".repeat(64))
  );
  preview(&state, &id).await.unwrap();
}

#[tokio::test]
async fn retag_drops_old_pin_and_undo_keeps_earlier_run_reversible() {
  let state = setup(false).await;
  let a = deploy(&state, "nginx:1").await;
  wait(&state, &a, RunStatus::Succeeded).await;
  let b = deploy(&state, "nginx:2").await;
  wait(&state, &b, RunStatus::Succeeded).await;
  let snap = snapshot::load(&state.db).await.unwrap();
  let pins = &snap.world.services["app"].pins;
  assert!(pins.len() == 1 && pins.contains_key("nginx:2"));
  let back = undo(&state, Some(&b)).await.unwrap();
  wait(&state, &back, RunStatus::Succeeded).await;
  preview(&state, &a).await.unwrap();
}

#[tokio::test]
async fn retry_fills_original_plan_pins() {
  let state = setup(true).await;
  let id = deploy(&state, "nginx:1").await;
  wait(&state, &id, RunStatus::Failed).await;
  let retry = crate::apply::retry_run(
    state.clone(),
    &auth(true),
    &id,
    "测试".into(),
  )
  .await
  .unwrap();
  assert_ne!(retry.run_id, id);
  wait(&state, &retry.run_id, RunStatus::Succeeded).await;
  preview(&state, &id).await.unwrap();
}

#[tokio::test]
async fn independent_deployment_still_blocks_undo() {
  let state = setup(false).await;
  let a = deploy(&state, "nginx:1").await;
  wait(&state, &a, RunStatus::Succeeded).await;
  // 上一次执行结束后的状态刷新在后台进行，可能落到这里。
  state.hub.mock_agent("s1", false, |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ProjectUp(_) => Ok(deployed("nginx:1", "c")),
    _ => panic!("意外的 agent 请求"),
  });
  let task = crate::apply::start_task_by(
    state.clone(),
    "独立部署".into(),
    Step::ServiceUp {
      service: "app".into(),
      instance_id: None,
      expect: None,
      refresh_files_from: None,
      images: Default::default(),
    },
    None,
  )
  .await
  .unwrap();
  wait(&state, &task.run_id, RunStatus::Succeeded).await;
  let error = preview(&state, &a).await.unwrap_err();
  assert_eq!(error.code, ErrorCode::Conflict);
  assert!(error.message.contains("执行之外的改动"));
}
