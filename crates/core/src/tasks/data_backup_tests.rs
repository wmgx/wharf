use std::{
  collections::BTreeSet,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use axum::{
  Json,
  extract::{Path, Query, State},
  http::HeaderMap,
};
use rusqlite::params;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ErrorCode,
  agent::{AgentOp, ResticAction, ResticRepo, ResticTarget},
  backup::BackupRunRequest,
  plan::{
    ApplyRequest, Impact, Layer, RunStatus, TaskMovePlan,
    TaskRestorePlan,
  },
  view::{Perm, TaskKind},
};

use super::*;
use crate::{
  apply,
  auth::Auth,
  backup, db, planner,
  rules::tests::test_state,
  state::AppState,
  tasks::{self, RunGuard},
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

async fn seed_servers_service_and_task(
  state: &AppState,
  name: &str,
  backup_to: &str,
) {
  let name = name.to_string();
  let backup_to = backup_to.to_string();
  state
    .db
    .call(move |c| {
      for (srv, ip) in [
        ("s1", "100.64.0.1"),
        ("s2", "100.64.0.2"),
        ("s3", "100.64.0.3"),
      ] {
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
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: name.clone(),
          spec: json!({
            "server": "s1",
            "source": { "image": "alpine:3.22" },
            "backup": { "to": backup_to }
          }),
          meta: json!({}),
        },
      )?;
      let now = db::now_ms();
      for (from, to) in [
        ("s1", "s2"),
        ("s2", "s1"),
        ("s1", "s3"),
        ("s3", "s1"),
        ("s2", "s3"),
        ("s3", "s2"),
      ] {
        c.execute(
          "INSERT OR REPLACE INTO reach (from_server, to_server, ok, checked_at) VALUES (?1, ?2, 1, ?3)",
          params![from, to, now],
        )
        .map_err(db::sql_err)?;
      }
      let spec = json!({
        "server": "s1",
        "schedule": "0 4 * * *",
        "kind": "script",
        "runtime": "shell",
        "code": "echo ok",
        "backup": { "to": backup_to }
      });
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES (?1, ?2, 1, 1)",
        params![name, spec.to_string()],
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
      if run.status != RunStatus::Running {
        break run;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap()
}

#[tokio::test]
async fn task_backup_isolation_and_restore_plan_apply_main_path() {
  let state = test_state();
  seed_servers_service_and_task(&state, "app", "s2").await;

  let svc_creds =
    backup::ensure_service_creds(&state, "app").await.unwrap();
  let (task_key, task_http) =
    ensure_task_creds(&state, "app").await.unwrap();
  assert_ne!(task_key, svc_creds.key);
  assert!(!task_http.is_empty());

  let pre_backups = Arc::new(AtomicUsize::new(0));
  let restores = Arc::new(AtomicUsize::new(0));
  let pre_backups_s1 = pre_backups.clone();
  let restores_s1 = restores.clone();
  let expected_key = task_key.clone();
  let snap_id = "1111111111111111111111111111111111111111111111111111111111111111";

  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::Probe { .. } => Ok(json!([true])),
    AgentOp::Restic(job) => {
      assert_eq!(job.target, ResticTarget::TaskData);
      assert_eq!(job.service, "app");
      assert_eq!(job.password.0, expected_key);
      if let ResticRepo::Rest { user, .. } = &job.repo {
        assert_eq!(user, "wharf-task-app");
      } else {
        panic!("源机应走 rest 仓库");
      }
      match &job.action {
        ResticAction::Preflight(_) => Ok(json!({
          "escaped_mounts": [],
          "conflicting_users": [],
          "is_mountpoint": false
        })),
        ResticAction::Backup { .. } => {
          pre_backups_s1.fetch_add(1, Ordering::Relaxed);
          Ok(json!({
            "snapshot_id": snap_id,
            "files": 2,
            "bytes": 128,
            "added_bytes": 64
          }))
        }
        ResticAction::Restore { snapshot } => {
          assert_eq!(snapshot, snap_id);
          restores_s1.fetch_add(1, Ordering::Relaxed);
          Ok(json!(
            "/srv/.wharf-restore/wharf-task-app-before-20260101-000000-12345678"
          ))
        }
        other => panic!("未预期的 s1 restic 操作：{other:?}"),
      }
    }
    other => panic!("未预期的 s1 操作：{other:?}"),
  });
  state.hub.enable_mock_task_data_backup("s1");

  let expected_key_s2 = task_key.clone();
  state.hub.mock_agent("s2", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{
        "service": "rest",
        "name": "wharf-backup-rest-1",
        "state": "running"
      }],
      "images": []
    })),
    AgentOp::Restic(job) => {
      assert_eq!(job.target, ResticTarget::TaskData);
      assert_eq!(job.service, "app");
      assert_eq!(job.password.0, expected_key_s2);
      match &job.action {
        ResticAction::Snapshots => Ok(json!([{
          "id": snap_id,
          "short_id": "11111111",
          "time": "2026-01-01T00:00:00Z",
          "hostname": "s1",
          "paths": ["/srv/wharf-task-app/data"],
          "tags": ["wharf", "wharf-task", "task:app"]
        }])),
        ResticAction::PruneV2 { .. } | ResticAction::Prune => {
          Ok(serde_json::Value::Null)
        }
        other => panic!("未预期的 s2 restic 操作：{other:?}"),
      }
    }
    other => panic!("未预期的 s2 操作：{other:?}"),
  });
  state.hub.enable_mock_task_data_backup("s2");

  // 1) 执行一次任务备份，确认写入 backups 表时使用 wharf-task-app 键。
  backup_with_options(
    &state,
    "run-task-bak",
    "app",
    &BackupRunRequest::default(),
    false,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert_eq!(pre_backups.load(Ordering::Relaxed), 1);
  let rec =
    backup::records(&state, "wharf-task-app", 5).await.unwrap();
  assert_eq!(rec.len(), 1);
  assert!(rec[0].ok);
  assert!(
    backup::records(&state, "app", 5).await.unwrap().is_empty()
  );

  // 2) 生成恢复计划（默认 pre_snapshot = true），确认需要 task/app 确认且不含口令。
  let auth = admin_auth();
  let planned = plan_restore(
    &state,
    &auth,
    TaskRestorePlan {
      task: "app".into(),
      snapshot: "latest".into(),
      from: None,
      pre_snapshot: true,
      note: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(planned.plan.items.len(), 1);
  assert_eq!(planned.plan.items[0].layer, Layer::Volume);
  assert_eq!(planned.plan.items[0].impacts, vec![Impact::DataLoss]);
  assert_eq!(planned.plan.needs_confirm, vec!["task/app"]);
  let plan_json = serde_json::to_string(&planned.plan).unwrap();
  assert!(!plan_json.contains(&task_key));
  assert!(!plan_json.contains(&task_http));
  planner::save(&state, &planned).await.unwrap();

  // 3) 走 apply 执行恢复：应先拍一份恢复前留底快照，再执行 Restore。
  let resp = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id,
      confirm: vec!["task/app".into()],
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
  assert_eq!(pre_backups.load(Ordering::Relaxed), 2);
  assert_eq!(restores.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn task_backup_failure_paths_busy_move_collision_delete_keeps_key_and_old_agent()
 {
  let state = test_state();
  seed_servers_service_and_task(&state, "job", "s2").await;
  let auth = admin_auth();

  // 1) 40 字符长任务名凭据与仓库名校验通过。
  let long_task = "a".repeat(40);
  let (long_key, _) =
    ensure_task_creds(&state, &long_task).await.unwrap();
  assert!(!long_key.is_empty());
  assert!(
    wharf_api_types::validate_backup_repo_name(&repo_name(
      &long_task
    ))
    .is_ok()
  );

  // 2) 旧 Agent 缺少 task_data_backup 能力位时前置拒绝。
  state.hub.mock_agent("s1", false, |_| {
    Err(ApiError::invalid("unexpected"))
  });
  state.hub.mock_agent("s2", false, |_| {
    Err(ApiError::invalid("unexpected"))
  });
  let old_err = plan_restore(
    &state,
    &auth,
    TaskRestorePlan {
      task: "job".into(),
      snapshot: "latest".into(),
      from: None,
      pre_snapshot: true,
      note: None,
    },
  )
  .await
  .err()
  .unwrap();
  assert_eq!(old_err.code, ErrorCode::Conflict);
  assert_eq!(old_err.suggest, ["wharf ops upgrade"]);

  // 3) 换机目标等于 backup.to 时拒绝。
  let move_err = crate::tasks::data_move::plan(
    &state,
    &auth,
    TaskMovePlan {
      task: "job".into(),
      to: "s2".into(),
      migrate_data: false,
      bwlimit: None,
      spec: None,
      note: None,
    },
  )
  .await
  .err()
  .unwrap();
  assert_eq!(move_err.code, ErrorCode::InvalidInput);

  // 4) 运行中任务：手动备份返 Busy，定时备份静默跳过不落失败记录。
  let running = RunGuard::acquire_for("job", "测试运行中").unwrap();
  let busy = backup_with_options(
    &state,
    "r-manual",
    "job",
    &BackupRunRequest::default(),
    false,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(busy.code, ErrorCode::Busy);
  backup_with_options(
    &state,
    "r-sched",
    "job",
    &BackupRunRequest::default(),
    true,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert!(
    backup::records(&state, "wharf-task-job", 5)
      .await
      .unwrap()
      .is_empty()
  );
  drop(running);

  // 5) 旧客户端 PUT 不带 backup 字段保留原值；显式传 backup: null 清除。
  let put_without_backup = json!({
    "server": "s1",
    "schedule": "0 5 * * *",
    "kind": "script",
    "runtime": "shell",
    "code": "echo v2"
  });
  let Json(res1) = tasks::put(
    State(state.clone()),
    admin_auth(),
    Path("job".into()),
    Query(serde_json::from_value(json!({})).unwrap()),
    HeaderMap::new(),
    Json(put_without_backup),
  )
  .await
  .unwrap();
  assert!(matches!(
    res1.spec.how,
    TaskKind::Script { backup: Some(ref b), .. } if b.to == "s2"
  ));

  let put_clear_backup = json!({
    "server": "s1",
    "schedule": "0 5 * * *",
    "kind": "script",
    "runtime": "shell",
    "code": "echo v2",
    "backup": null
  });
  let Json(res2) = tasks::put(
    State(state.clone()),
    admin_auth(),
    Path("job".into()),
    Query(serde_json::from_value(json!({})).unwrap()),
    HeaderMap::new(),
    Json(put_clear_backup),
  )
  .await
  .unwrap();
  assert!(matches!(
    res2.spec.how,
    TaskKind::Script { backup: None, .. }
  ));

  // 6) 删除任务后仅清除 HTTP 凭据，保留 KEY 密钥。
  let (saved_key, _) =
    ensure_task_creds(&state, "job").await.unwrap();
  let _ = tasks::remove(
    State(state.clone()),
    auth,
    Path("job".into()),
    Query(serde_json::from_value(json!({"data": false})).unwrap()),
  )
  .await
  .unwrap();
  assert_eq!(
    task_key_secret(&state, "job").await.unwrap().as_deref(),
    Some(saved_key.as_str())
  );
  let http_name = db::scoped_secret_name(HTTP_PREFIX, "job").unwrap();
  let hash_name =
    db::scoped_secret_name(HTTP_HASH_PREFIX, "job").unwrap();
  let http_exists: bool = state
    .db
    .call_credentials(move |c, key| {
      Ok(
        key.secret(c, &http_name)?.is_some()
          || key.secret(c, &hash_name)?.is_some(),
      )
    })
    .await
    .unwrap();
  assert!(!http_exists);
}
