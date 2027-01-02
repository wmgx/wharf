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
            "volumes": [{ "name": "data", "target": "/data" }],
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
        ResticAction::Backup { keep, note, .. } => {
          let seq = pre_backups_s1.fetch_add(1, Ordering::Relaxed);
          if seq == 0 {
            assert!(!*keep);
          } else {
            assert!(*keep, "恢复前留底必须带 keep 标签保护");
            assert!(
              note.as_deref().is_some_and(|n| n.contains("留底")),
              "恢复前留底备注应写明用途：{note:?}"
            );
          }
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
  let has_kept = state
    .db
    .call(|c| db::setting(c, "backup.has_kept.wharf-task-app"))
    .await
    .unwrap();
  assert_eq!(has_kept.as_deref(), Some("1"));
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

/// 等待超时时带出运行记录，便于从 CI 日志直接看出停在哪一步。
async fn run_bodies(state: &AppState) -> String {
  state
    .db
    .call(|c| {
      c.query_row(
        "SELECT COALESCE(group_concat(status || ' ' || body, char(10)), '') FROM runs",
        [],
        |r| r.get(0),
      )
      .map_err(db::sql_err)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn scheduled_backup_empty_task_does_not_starve_services() {
  let state = test_state();
  seed_servers_service_and_task(&state, "empty-job", "s2").await;
  let now = db::now_ms();
  let stale_at = now - 25 * 3600 * 1000;
  let fresh_at = now - 3600 * 1000;
  state
    .db
    .call(move |c| {
      for svc in ["svc-a", "svc-b"] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: svc.into(),
            spec: json!({
              "server": "s1",
              "source": { "image": "alpine:3.22" },
              "volumes": [{ "name": "data", "target": "/data" }],
              "backup": { "to": "s2" }
            }),
            meta: json!({}),
          },
        )?;
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, instance_id)
           SELECT name, 's1', 'r_seed', 'h', '', '[]', 0, json_extract(meta, '$.instance_id')
           FROM resources WHERE kind = 'service' AND name = ?1",
          [svc],
        )
        .map_err(db::sql_err)?;
      }
      // 清除 seed 默认的同名服务，仅保留 svc-a（已到期）与 svc-b（暂未到期）。
      c.execute(
        "DELETE FROM resources WHERE kind = 'service' AND name = 'empty-job'",
        [],
      )
      .map_err(db::sql_err)?;
      c.execute(
        "INSERT INTO backups (service, server, target, run_id, ok, body, created_at)
         VALUES ('svc-a', 's1', 's2', 'r_old_a', 1, '{}', ?1),
                ('svc-b', 's1', 's2', 'r_old_b', 1, '{}', ?2)",
        params![stale_at, fresh_at],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let empty_hits = Arc::new(AtomicUsize::new(0));
  let svc_hits = Arc::new(AtomicUsize::new(0));
  let empty_hits_s1 = empty_hits.clone();
  let svc_hits_s1 = svc_hits.clone();
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::Probe { .. } => Ok(json!([true])),
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ServiceStopForData { .. } => {
      Ok(json!({ "containers": [] }))
    }
    AgentOp::Restic(job) if job.target.is_task_data() => {
      match &job.action {
        ResticAction::Preflight(_) => {
          empty_hits_s1.fetch_add(1, Ordering::Relaxed);
          Err(ApiError::not_found(
            "/srv/wharf-task-empty-job/data 不存在",
          ))
        }
        other => panic!("空任务不应继续执行：{other:?}"),
      }
    }
    AgentOp::Restic(job) => match &job.action {
      ResticAction::Preflight(_) => Ok(json!({
        "escaped_mounts": [],
        "conflicting_users": [],
        "is_mountpoint": false
      })),
      ResticAction::Backup { .. } => {
        svc_hits_s1.fetch_add(1, Ordering::Relaxed);
        Ok(json!({
          "snapshot_id": "2222222222222222222222222222222222222222222222222222222222222222",
          "files": 1,
          "bytes": 64,
          "added_bytes": 32
        }))
      }
      other => panic!("未预期的 s1 服务 restic 操作：{other:?}"),
    },
    other => panic!("未预期的 s1 操作：{other:?}"),
  });
  state.hub.enable_mock_task_data_backup("s1");

  state.hub.mock_agent("s2", false, |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ProjectUp(_) => Ok(json!({
      "containers": [{
        "service": "rest",
        "name": "wharf-backup-rest-1",
        "state": "running"
      }],
      "images": []
    })),
    AgentOp::Restic(job) => match &job.action {
      ResticAction::ListKeys => Ok(json!([])),
      ResticAction::RepoNonempty => Ok(json!(false)),
      ResticAction::PruneV2 { .. } | ResticAction::Prune => {
        Ok(serde_json::Value::Null)
      }
      other => panic!("未预期的 s2 restic 操作：{other:?}"),
    },
    other => panic!("未预期的 s2 操作：{other:?}"),
  });
  state.hub.enable_mock_task_data_backup("s2");

  // 第 1 轮：已有到期服务 svc-a 优先于从未成功过的空任务 empty-job 执行。
  crate::jobs::backups(&state).await.unwrap();
  let waited = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      if svc_hits.load(Ordering::Relaxed) >= 1
        && state
          .locks
          .acquire(
            crate::locks::LockSpec::Backup("svc-a".into()),
            "测试等待",
          )
          .is_ok()
      {
        break;
      }
      tokio::time::sleep(Duration::from_millis(15)).await;
    }
  })
  .await;
  assert!(waited.is_ok(), "等待超时：{}", run_bodies(&state).await);
  assert_eq!(empty_hits.load(Ordering::Relaxed), 0);

  // 第 2 轮：只剩 empty-job 到期，跳过无 /data 后进入冷却。
  crate::jobs::backups(&state).await.unwrap();
  let waited = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      if is_scheduled_cooling("empty-job", "s2", db::now_ms())
        && state
          .locks
          .acquire(
            crate::locks::LockSpec::Backup(repo_name("empty-job")),
            "测试等待",
          )
          .is_ok()
      {
        break;
      }
      tokio::time::sleep(Duration::from_millis(15)).await;
    }
  })
  .await;
  assert!(waited.is_ok(), "等待超时：{}", run_bodies(&state).await);
  assert_eq!(empty_hits.load(Ordering::Relaxed), 1);

  // 第 3 轮：svc-b 到期后立即轮到 svc-b，处于冷却中的 empty-job 不再占槽。
  state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE backups SET created_at = ?1 WHERE service = 'svc-b'",
        [stale_at],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  crate::jobs::backups(&state).await.unwrap();
  let waited = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      if svc_hits.load(Ordering::Relaxed) >= 2
        && state
          .locks
          .acquire(
            crate::locks::LockSpec::Backup("svc-b".into()),
            "测试等待",
          )
          .is_ok()
      {
        break;
      }
      tokio::time::sleep(Duration::from_millis(15)).await;
    }
  })
  .await;
  assert!(waited.is_ok(), "等待超时：{}", run_bodies(&state).await);
  assert_eq!(empty_hits.load(Ordering::Relaxed), 1);
  clear_scheduled_cooldown_task("empty-job");
}

async fn put_script_backup(
  state: &Arc<AppState>,
  name: &str,
  backup: serde_json::Value,
) -> Result<wharf_api_types::view::TaskPutResult, ApiError> {
  tasks::put(
    State(state.clone()),
    admin_auth(),
    Path(name.into()),
    Query(serde_json::from_value(json!({})).unwrap()),
    HeaderMap::new(),
    Json(json!({
      "server": "s1",
      "schedule": "0 4 * * *",
      "kind": "script",
      "runtime": "shell",
      "code": "echo ok",
      "backup": backup
    })),
  )
  .await
  .map(|Json(res)| res)
  .map_err(|e| e.0)
}

#[tokio::test]
async fn backup_in_progress_blocks_backup_target_change_and_checks_reservation()
 {
  let state = test_state();
  seed_servers_service_and_task(&state, "lock-bak", "s2").await;

  let step = crate::planner::Step::TaskBackup {
    task: "lock-bak".into(),
    options: BackupRunRequest::default(),
    scheduled: false,
  };
  let guard = match apply::lock_task(&state, &step, "测试备份进行中")
    .await
  {
    Ok(g) => g,
    Err(e) => panic!("lock_task 失败：{e}"),
  };

  // 1) 备份持锁期间修改 backup.to 或关闭备份均返回 Busy。
  assert_eq!(
    put_script_backup(&state, "lock-bak", json!({ "to": "s3" }))
      .await
      .err()
      .unwrap()
      .code,
    ErrorCode::Busy
  );
  assert_eq!(
    put_script_backup(&state, "lock-bak", serde_json::Value::Null)
      .await
      .err()
      .unwrap()
      .code,
    ErrorCode::Busy
  );

  // 2) 仅修改 exclude / retention 不改 backup.to，不需要任务锁，直接成功。
  assert!(
    put_script_backup(
      &state,
      "lock-bak",
      json!({
        "to": "s2",
        "exclude": ["cache/"],
        "retention": { "daily": 3, "weekly": 2, "monthly": 1 }
      }),
    )
    .await
    .is_ok()
  );

  // 3) backup_with_options 锁内重读后若目标机与已预约（s2）不一致，直接返回 Busy。
  state
    .db
    .call(|c| {
      c.execute(
        "UPDATE tasks SET spec = json_set(spec, '$.backup.to', 's3') WHERE name = 'lock-bak'",
        [],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let mismatch = backup_with_options(
    &state,
    "r-mismatch",
    "lock-bak",
    &BackupRunRequest::default(),
    false,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(mismatch.code, ErrorCode::Busy);

  // 4) 释放备份锁后可以正常修改 backup.to。
  drop(guard);
  assert!(
    put_script_backup(&state, "lock-bak", json!({ "to": "s3" }))
      .await
      .is_ok()
  );
}
