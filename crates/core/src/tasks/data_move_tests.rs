use std::{
  collections::BTreeSet,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use rusqlite::params;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, SYNC_BACKUP, SYNC_READY, SyncKind, SyncPass,
    TASK_DATA_PREFIX,
  },
  plan::{ApplyRequest, Impact, Layer, RunStatus, TaskMovePlan},
  view::{Perm, TaskSpec},
};

use super::plan;
use crate::{
  apply,
  auth::Auth,
  db,
  locks::LockSpec,
  planner,
  rules::tests::test_state,
  state::AppState,
  tasks::{RunGuard, load_one_with_version_in},
};

fn admin_auth() -> Auth {
  Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  }
}

async fn seed_servers_and_script_task(
  state: &AppState,
  task: &str,
  server: &str,
) {
  let task = task.to_string();
  let server = server.to_string();
  state
    .db
    .call(move |c| {
      for (srv, ip) in [("s1", "100.64.0.1"), ("s2", "100.64.0.2")] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: srv.into(),
            spec: json!({
              "private_addr": { "ip": ip, "network": "tailscale" }
            }),
            meta: json!({}),
          },
        )?;
      }
      let now = db::now_ms();
      for (from, to) in [("s1", "s2"), ("s2", "s1")] {
        c.execute(
          "INSERT OR REPLACE INTO reach (from_server, to_server, ok, checked_at) VALUES (?1, ?2, 1, ?3)",
          params![from, to, now],
        )
        .map_err(db::sql_err)?;
      }
      let spec = json!({
        "server": server,
        "schedule": "0 * * * *",
        "kind": "script",
        "runtime": "shell",
        "code": "echo ok"
      });
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES (?1, ?2, 1, 1)",
        params![task, spec.to_string()],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
}

async fn wait_run(
  state: &AppState,
  run_id: &str,
) -> wharf_api_types::plan::Run {
  tokio::time::timeout(Duration::from_secs(8), async {
    loop {
      let run = apply::load_run(state, run_id).await.unwrap();
      // 结果先落库、锁后释放，等锁放开再返回，避免紧接着的操作撞上 Busy。
      if run.status != RunStatus::Running
        && state.locks.active().is_empty()
      {
        break run;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap()
}

fn mock_sync_pair(
  state: &AppState,
  from: &str,
  to: &str,
  fail_push: Arc<AtomicBool>,
  synced_flag: Arc<AtomicBool>,
) {
  let push_fail = fail_push;
  let push_ok = synced_flag;
  state.hub.mock_safe_migrate_agent(from, move |op, _| {
    Some(match op {
      AgentOp::Probe { .. } => Ok(json!([true])),
      AgentOp::DirSpace { kind, .. } => {
        assert_eq!(kind, SyncKind::TaskData);
        Ok(json!({
          "fs_avail_bytes": 10_000_000_000_u64,
          "fs_total_bytes": 20_000_000_000_u64,
          "data_bytes": 4096_u64,
          "existing_bytes": 0_u64
        }))
      }
      AgentOp::SyncPush(job) => {
        assert_eq!(job.kind, SyncKind::TaskData);
        assert_eq!(job.pass, SyncPass::Final);
        if push_fail.load(Ordering::Relaxed) {
          Err(ApiError::new(
            ErrorCode::AgentFailed,
            "模拟 rsync 断线",
          ))
        } else {
          push_ok.store(true, Ordering::Relaxed);
          Ok(json!({ "synced": true }))
        }
      }
      AgentOp::RemoveData { .. } => {
        Ok(json!({ "removed": true, "blocked_by": [] }))
      }
      other => panic!("源机收到意外操作：{other:?}"),
    })
  });
  state.hub.enable_mock_task_data_sync(from);

  state.hub.mock_safe_migrate_agent(to, move |op, progress| {
    Some(match op {
      AgentOp::Probe { .. } => Ok(json!([true])),
      AgentOp::DirSpace { kind, .. } => {
        assert_eq!(kind, SyncKind::TaskData);
        Ok(json!({
          "fs_avail_bytes": 10_000_000_000_u64,
          "fs_total_bytes": 20_000_000_000_u64,
          "data_bytes": null,
          "existing_bytes": 0_u64
        }))
      }
      AgentOp::SyncServe(job) => {
        assert_eq!(job.kind, SyncKind::TaskData);
        assert!(job.preserve_existing);
        let progress = progress.unwrap();
        progress(format!(
          "{SYNC_BACKUP}/srv/.wharf-migrate/{TASK_DATA_PREFIX}{}-before-20261101-120000",
          job.service
        ));
        progress(format!("{SYNC_READY}23456"));
        return None;
      }
      AgentOp::RemoveData { .. } => {
        panic!("不应向当前服务器发送 RemoveData")
      }
      other => panic!("目标机收到意外操作：{other:?}"),
    })
  });
  state.hub.enable_mock_task_data_sync(to);
}

#[tokio::test]
async fn task_move_main_path_syncs_switches_server_schedules_cleanup_and_cancels_on_move_back()
 {
  let state = test_state();
  seed_servers_and_script_task(&state, "move-main", "s1").await;
  let fail_push = Arc::new(AtomicBool::new(false));
  let synced = Arc::new(AtomicBool::new(false));
  mock_sync_pair(
    &state,
    "s1",
    "s2",
    fail_push.clone(),
    synced.clone(),
  );

  let auth = admin_auth();
  let planned = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-main".into(),
      to: "s2".into(),
      migrate_data: true,
      bwlimit: None,
      spec: None,
      note: Some("迁到 s2".into()),
    },
  )
  .await
  .unwrap();
  assert_eq!(planned.plan.items.len(), 2);
  assert_eq!(planned.plan.items[0].layer, Layer::Volume);
  assert_eq!(planned.plan.items[0].impacts, vec![Impact::Downtime]);
  assert_eq!(planned.plan.items[1].layer, Layer::Config);
  assert!(planned.plan.needs_confirm.is_empty());
  assert_eq!(
    planned.plan.base_versions.get("task/move-main"),
    Some(&1)
  );
  planner::save(&state, &planned).await.unwrap();

  let resp = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id,
      confirm: vec![],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap();
  let run = wait_run(&state, &resp.run_id).await;
  assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
  assert!(synced.load(Ordering::Relaxed));

  // 验证 tasks.server 切换为 s2、version 递增到 2，且 s1 写入 7 天 cleanups 记录。
  let (spec, version, cleanups): (
    TaskSpec,
    u64,
    Vec<(String, String)>,
  ) = state
    .db
    .call(|c| {
      let (spec, ver, _) =
        load_one_with_version_in(c, "move-main")?.unwrap();
      let mut stmt = c
        .prepare(
          "SELECT service, server FROM cleanups ORDER BY server",
        )
        .map_err(db::sql_err)?;
      let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .and_then(Iterator::collect)
        .map_err(db::sql_err)?;
      Ok((spec, ver, rows))
    })
    .await
    .unwrap();
  assert_eq!(spec.server, "s2");
  assert_eq!(version, 2);
  assert_eq!(
    cleanups,
    vec![(format!("{TASK_DATA_PREFIX}move-main"), "s1".into())]
  );

  // 若错误地为当前服务器 s2 写入到期清理，cleanup_data 必须先核对并取消清理，不发 RemoveData。
  let prefixed = format!("{TASK_DATA_PREFIX}move-main");
  let prefixed_insert = prefixed.clone();
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO cleanups (service, server, due_at, created_at) VALUES (?1, 's2', 1, 1)",
        [prefixed_insert],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let guard = state
    .locks
    .acquire(LockSpec::apply([prefixed.clone()]), "测试清理")
    .unwrap();
  crate::jobs::cleanup_data(
    &state,
    (&prefixed, "s2", None),
    Arc::new(|_| {}),
    &CancellationToken::new(),
    guard,
  )
  .await
  .unwrap();
  let s2_remaining: i64 = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT count(*) FROM cleanups WHERE server = 's2'",
        [],
        |r| r.get(0),
      )
      .map_err(db::sql_err)
    })
    .await
    .unwrap();
  assert_eq!(s2_remaining, 0);

  // 迁回 s1 时自动取消 s1 的待删记录，并为 s2 写入新清理记录。
  let synced_back = Arc::new(AtomicBool::new(false));
  mock_sync_pair(&state, "s2", "s1", fail_push, synced_back.clone());
  let back_plan = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-main".into(),
      to: "s1".into(),
      migrate_data: true,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .unwrap();
  planner::save(&state, &back_plan).await.unwrap();
  let back_resp = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: back_plan.plan.plan_id,
      confirm: vec![],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap();
  let back_run = wait_run(&state, &back_resp.run_id).await;
  assert_eq!(back_run.status, RunStatus::Succeeded);
  assert!(synced_back.load(Ordering::Relaxed));

  let (server_after, ver_after, cleanups_after): (
    String,
    u64,
    Vec<(String, String)>,
  ) = state
    .db
    .call(|c| {
      let (spec, ver, _) =
        load_one_with_version_in(c, "move-main")?.unwrap();
      let mut stmt = c
        .prepare(
          "SELECT service, server FROM cleanups ORDER BY server",
        )
        .map_err(db::sql_err)?;
      let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .and_then(Iterator::collect)
        .map_err(db::sql_err)?;
      Ok((spec.server, ver, rows))
    })
    .await
    .unwrap();
  assert_eq!(server_after, "s1");
  assert_eq!(ver_after, 3);
  assert_eq!(cleanups_after, vec![(prefixed, "s2".into())]);
}

#[tokio::test]
async fn task_move_failure_paths_old_agent_confirm_busy_rsync_fail_and_stale()
 {
  let state = test_state();
  seed_servers_and_script_task(&state, "move-fail", "s1").await;
  let auth = admin_auth();

  // 1. 旧 Agent 缺 task_data_sync：plan 阶段直接拒绝并提示升级。
  state.hub.mock_agent("s1", false, |_| panic!("不应下发"));
  state.hub.mock_agent("s2", false, |_| panic!("不应下发"));
  let old_err = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-fail".into(),
      to: "s2".into(),
      migrate_data: true,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .err()
  .expect("旧 agent 应被 plan 拒绝");
  assert_eq!(old_err.code, ErrorCode::Conflict);
  assert!(
    old_err.suggest.iter().any(|cmd| cmd == "wharf ops upgrade")
  );

  // 2. --no-migrate-data 不依赖 task_data_sync，但必须 data_loss 二次确认。
  let skip_plan = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-fail".into(),
      to: "s2".into(),
      migrate_data: false,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(skip_plan.plan.needs_confirm, vec!["task/move-fail"]);
  assert_eq!(skip_plan.plan.items[0].impacts, vec![Impact::DataLoss]);
  planner::save(&state, &skip_plan).await.unwrap();
  let confirm_err = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: skip_plan.plan.plan_id.clone(),
      confirm: vec![],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap_err();
  assert_eq!(confirm_err.code, ErrorCode::ConfirmRequired);

  // 3. 运行中任务（RunGuard 占用）apply 返回 Busy，不强杀、不改 server。
  let running =
    RunGuard::acquire_for("move-fail", "运行中测试").unwrap();
  let busy_err = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: skip_plan.plan.plan_id.clone(),
      confirm: vec!["task/move-fail".into()],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap_err();
  assert_eq!(busy_err.code, ErrorCode::Busy);
  drop(running);

  // 4. 乐观锁：plan 后任务 version 递增，旧计划 apply 返回 PlanStale。
  state
    .db
    .call(|c| {
      c.execute(
        "UPDATE tasks SET version = version + 1 WHERE name = 'move-fail'",
        [],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let stale_err = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: skip_plan.plan.plan_id,
      confirm: vec!["task/move-fail".into()],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap_err();
  assert_eq!(stale_err.code, ErrorCode::PlanStale);

  // 5. rsync 失败时：tasks.server 保持 s1、version 不变、不写 cleanups。
  let fail_push = Arc::new(AtomicBool::new(true));
  let synced = Arc::new(AtomicBool::new(false));
  mock_sync_pair(&state, "s1", "s2", fail_push, synced);
  let fail_plan = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-fail".into(),
      to: "s2".into(),
      migrate_data: true,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .unwrap();
  planner::save(&state, &fail_plan).await.unwrap();
  let fail_resp = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: fail_plan.plan.plan_id,
      confirm: vec![],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap();
  let fail_run = wait_run(&state, &fail_resp.run_id).await;
  assert_eq!(fail_run.status, RunStatus::Failed);
  let (server, ver, cleanup_count): (String, u64, i64) = state
    .db
    .call(|c| {
      let (spec, ver, _) =
        load_one_with_version_in(c, "move-fail")?.unwrap();
      let cnt: i64 = c
        .query_row("SELECT count(*) FROM cleanups", [], |r| r.get(0))
        .map_err(db::sql_err)?;
      Ok((spec.server, ver, cnt))
    })
    .await
    .unwrap();
  assert_eq!(server, "s1");
  assert_eq!(ver, 2);
  assert_eq!(cleanup_count, 0);
}

#[tokio::test]
async fn task_move_plan_redacts_hook_token() {
  let state = test_state();
  let auth = admin_auth();
  seed_servers_and_script_task(&state, "move-hook", "s1").await;
  let secret = "secret-hook-token-0123456789abcdef";
  state
    .db
    .call(move |c| {
      let spec = json!({
        "server": "s1",
        "schedule": "0 * * * *",
        "kind": "script",
        "runtime": "shell",
        "code": "echo ok",
        "hook": secret
      });
      c.execute(
        "UPDATE tasks SET spec = ?1 WHERE name = 'move-hook'",
        [spec.to_string()],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  mock_sync_pair(
    &state,
    "s1",
    "s2",
    Arc::new(AtomicBool::new(false)),
    Arc::new(AtomicBool::new(false)),
  );
  let current: TaskSpec = state
    .db
    .call(|c| {
      Ok(load_one_with_version_in(c, "move-hook")?.unwrap().0)
    })
    .await
    .unwrap();

  let planned = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-hook".into(),
      to: "s2".into(),
      migrate_data: true,
      bwlimit: None,
      spec: Some(current),
      note: None,
    },
  )
  .await
  .unwrap();
  let plan_json = serde_json::to_string(&planned.plan).unwrap();
  assert!(!plan_json.contains(secret));
  let steps_json = serde_json::to_string(&planned.steps).unwrap();
  assert!(!steps_json.contains(secret));
  let cfg_item = planned
    .plan
    .items
    .iter()
    .find(|i| i.layer == Layer::Config)
    .unwrap();
  assert_eq!(cfg_item.before.as_ref().unwrap()["hook"], "");
  assert_eq!(cfg_item.after.as_ref().unwrap()["hook"], "");

  let skip_planned = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-hook".into(),
      to: "s2".into(),
      migrate_data: false,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .unwrap();
  let skip_json = serde_json::to_string(&skip_planned.plan).unwrap();
  assert!(!skip_json.contains(secret));
}

#[tokio::test]
async fn stale_spec_trigger_after_move_runs_on_new_server() {
  let state = test_state();
  let auth = admin_auth();
  seed_servers_and_script_task(&state, "move-race", "s1").await;
  let stale_spec: TaskSpec = state
    .db
    .call(|c| {
      Ok(load_one_with_version_in(c, "move-race")?.unwrap().0)
    })
    .await
    .unwrap();
  assert_eq!(stale_spec.server, "s1");

  mock_sync_pair(
    &state,
    "s1",
    "s2",
    Arc::new(AtomicBool::new(false)),
    Arc::new(AtomicBool::new(false)),
  );
  let planned = plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "move-race".into(),
      to: "s2".into(),
      migrate_data: true,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .unwrap();
  planner::save(&state, &planned).await.unwrap();
  let resp = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id,
      confirm: vec![],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from_iter(Perm::ALL),
    Some((&auth, "test".into())),
  )
  .await
  .unwrap();
  let run = wait_run(&state, &resp.run_id).await;
  assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);

  let ran_on_s2 = Arc::new(AtomicBool::new(false));
  let ran_flag = ran_on_s2.clone();
  state.hub.mock_agent("s1", false, |op| {
    panic!("换机完成后旧服务器 s1 不应收到执行请求：{op:?}")
  });
  state.hub.mock_agent("s2", false, move |op| match op {
    AgentOp::TaskRun(_) => {
      ran_flag.store(true, Ordering::Relaxed);
      Ok(json!({
        "output": "ok-from-s2",
        "exit_code": 0,
        "timed_out": false,
        "duration_ms": 1
      }))
    }
    other => panic!("新服务器 s2 收到意外操作：{other:?}"),
  });

  // 拿着换机前读出的旧 spec（server == "s1"）触发，必须在新服务器 s2 上执行。
  let (run_id, busy) = super::super::start_with_guard(
    &state,
    "move-race",
    stale_spec.clone(),
    "schedule",
    None,
    RunGuard::acquire("move-race"),
    super::super::RunTaskRequest::default(),
  )
  .await
  .unwrap();
  assert!(!busy);
  let status = tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let status: String = state
        .db
        .call(move |c| {
          c.query_row(
            "SELECT status FROM task_runs WHERE id = ?1",
            [run_id],
            |r| r.get(0),
          )
          .map_err(db::sql_err)
        })
        .await
        .unwrap();
      if status != "running" && !super::super::is_running("move-race")
      {
        break status;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap();
  assert_eq!(status, "succeeded");
  assert!(ran_on_s2.load(Ordering::Relaxed));

  // 手动触发时若除 server 外有实质变更，必须返回 Conflict 而不是静默执行新内容。
  let mut stale_changed = stale_spec;
  stale_changed.timeout_secs = 999;
  let err = super::super::start_with_guard(
    &state,
    "move-race",
    stale_changed,
    "manual",
    None,
    RunGuard::acquire("move-race"),
    super::super::RunTaskRequest::default(),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
}
