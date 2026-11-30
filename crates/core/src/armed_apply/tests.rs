use std::time::Duration;

use axum::{Extension, Json, extract::State};
use wharf_api_types::{
  exec_guard::{ArmedConfirmRequest, ArmedStatus},
  plan::{ApplyRequest, PlanRequest},
  spec::{Change, ServerSettings},
  view::Perm,
};

use super::*;
use crate::{
  audit::AuditSlot,
  db::{self, Write},
  planner,
  security_receipt::tests::auth,
  snapshot,
  world::KIND_SERVER,
};

async fn seed_server(
  state: &Arc<AppState>,
  name: &str,
  reset_day: Option<u8>,
) {
  let settings = ServerSettings {
    host_system: true,
    traffic_reset_day: reset_day,
    ..Default::default()
  };
  let spec = serde_json::to_value(&settings).unwrap();
  let name = name.to_string();
  state
    .db
    .call(move |c| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: KIND_SERVER.into(),
          name,
          spec,
          meta: serde_json::json!({}),
        },
      )
    })
    .await
    .unwrap();
}

async fn apply_server_update_armed(
  state: &Arc<AppState>,
  server: &str,
  new_reset_day: u8,
) -> String {
  let planned = planner::make_plan(
    state,
    PlanRequest {
      changes: vec![Change::UpdateServer {
        name: server.into(),
        settings: ServerSettings {
          host_system: true,
          traffic_reset_day: Some(new_reset_day),
          ..Default::default()
        },
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  planner::save(state, &planned).await.unwrap();
  let resp = crate::apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id,
      confirm: planned.plan.needs_confirm,
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: Some(30),
      wait_lock_secs: None,
    },
    &Perm::ALL.into_iter().collect(),
    None,
  )
  .await
  .unwrap();
  resp.run_id
}

async fn wait_for_armed_status(
  state: &Arc<AppState>,
  want: impl Fn(ArmedStatus) -> bool,
) -> ArmedApplyView {
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let view = show(State(state.clone()), auth(true))
        .await
        .map_err(|e| e.0)
        .unwrap()
        .0;
      if let Some(v) = view
        && want(v.status)
      {
        return v;
      }
      tokio::time::sleep(Duration::from_millis(15)).await;
    }
  })
  .await
  .expect("等待带保险执行状态切换超时")
}

#[tokio::test]
async fn armed_apply_confirm_success_disarms_auto_rollback() {
  let state = crate::rules::tests::test_state();
  state.armed.set_test_timings(
    Duration::from_millis(15),
    Duration::from_millis(60),
    Duration::from_millis(300),
  );
  seed_server(&state, "s1", Some(1)).await;
  state
    .hub
    .mock_agent("s1", false, |_| Ok(serde_json::json!({})));

  let run_id = apply_server_update_armed(&state, "s1", 15).await;
  let pending = wait_for_armed_status(&state, |s| {
    s == ArmedStatus::PendingConfirm
  })
  .await;
  assert_eq!(pending.run_id, run_id);
  assert_eq!(pending.watch_servers, vec!["s1"]);

  // 窗口内确认成功 -> 解除看门狗，即使等过原本超时也不回滚。
  let confirmed = confirm(
    State(state.clone()),
    auth(true),
    Extension(AuditSlot::default()),
    Some(Json(ArmedConfirmRequest {
      run_id: Some(run_id.clone()),
    })),
  )
  .await
  .map_err(|e| e.0)
  .unwrap()
  .0;
  assert_eq!(confirmed.status, ArmedStatus::Confirmed);
  assert!(confirmed.confirmed_at_ms.is_some());

  tokio::time::sleep(Duration::from_millis(400)).await;
  let after = show(State(state.clone()), auth(true))
    .await
    .map_err(|e| e.0)
    .unwrap()
    .0
    .unwrap();
  assert_eq!(after.status, ArmedStatus::Confirmed);
  assert!(after.rollback_run_id.is_none());
  let world = snapshot::load(&state.db).await.unwrap().world;
  assert_eq!(
    world.servers["s1"].settings.traffic_reset_day,
    Some(15)
  );
}

#[tokio::test]
async fn armed_apply_confirm_timeout_triggers_auto_rollback() {
  let state = crate::rules::tests::test_state();
  state.armed.set_test_timings(
    Duration::from_millis(15),
    Duration::from_secs(5),
    Duration::from_millis(80),
  );
  seed_server(&state, "s1", Some(1)).await;
  state
    .hub
    .mock_agent("s1", false, |_| Ok(serde_json::json!({})));

  let run_id = apply_server_update_armed(&state, "s1", 20).await;
  // 等待确认超时自动回滚完成。
  let rolled =
    wait_for_armed_status(&state, |s| s == ArmedStatus::RolledBack)
      .await;
  assert_eq!(rolled.run_id, run_id);
  assert_eq!(
    rolled.rollback_trigger.as_deref(),
    Some("confirm_timeout")
  );
  assert!(rolled.rollback_run_id.is_some());
  assert!(rolled.rollback_error.is_none());

  let world = snapshot::load(&state.db).await.unwrap().world;
  assert_eq!(world.servers["s1"].settings.traffic_reset_day, Some(1));
}

#[tokio::test]
async fn armed_apply_disconnect_before_confirm_triggers_auto_rollback()
 {
  let state = crate::rules::tests::test_state();
  state.armed.set_test_timings(
    Duration::from_millis(15),
    Duration::from_millis(50),
    Duration::from_secs(30),
  );
  seed_server(&state, "s1", Some(3)).await;
  state
    .hub
    .mock_agent("s1", false, |_| Ok(serde_json::json!({})));

  let run_id = apply_server_update_armed(&state, "s1", 25).await;
  let pending = wait_for_armed_status(&state, |s| {
    s == ArmedStatus::PendingConfirm
  })
  .await;
  assert_eq!(pending.watch_servers, vec!["s1"]);

  // 确认前目标机断线 -> 超过宽限期立即触发自动回滚，无需等确认窗口到期。
  state.hub.disconnect("s1");
  let rolled =
    wait_for_armed_status(&state, |s| s == ArmedStatus::RolledBack)
      .await;
  assert_eq!(rolled.run_id, run_id);
  assert_eq!(
    rolled.rollback_trigger.as_deref(),
    Some("agent_disconnected")
  );
  assert_eq!(rolled.disconnected_servers, vec!["s1"]);
  assert!(rolled.rollback_run_id.is_some());

  let world = snapshot::load(&state.db).await.unwrap().world;
  assert_eq!(world.servers["s1"].settings.traffic_reset_day, Some(3));
}
