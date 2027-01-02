use super::schedule::{MAX_RETRY_WINDOW_MINS, next_checked, tick};
use super::*;

#[tokio::test]
async fn tick_error_keeps_checked_remove_runs_remote_before_db_and_put_warns_server_change()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();

  // 1. tick 失败时不推进 checked，并限制最多回看 15 分钟
  let t0: DateTime<Utc> = "2026-11-30T10:00:00Z".parse().unwrap();
  let t1: DateTime<Utc> = "2026-11-30T10:01:00Z".parse().unwrap();
  let t30: DateTime<Utc> = "2026-11-30T10:30:00Z".parse().unwrap();
  assert_eq!(next_checked(t0, t1, true), t1);
  assert_eq!(next_checked(t0, t1, false), t0);
  assert_eq!(
    next_checked(t0, t30, false),
    t30 - chrono::Duration::minutes(MAX_RETRY_WINDOW_MINS)
  );

  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      use crate::db::{Write, apply_write};
      for srv in ["s1", "s2"] {
        apply_write(
          c,
          &Write::Upsert {
            kind: "server".into(),
            name: srv.into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let admin = || Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  };
  let script_spec = |server: &str| {
    serde_json::json!({
      "server": server,
      "schedule": "0 * * * *",
      "kind": "script",
      "runtime": "shell",
      "code": "echo hi"
    })
  };

  // 2. 新建脚本任务无告警；直接 PUT 更换脚本任务服务器应返回 400 并给出可照抄命令
  let Json(created) = put(
    State(state.clone()),
    admin(),
    Path("job".into()),
    Query(PutTaskQuery {
      rotate_token: false,
    }),
    axum::http::HeaderMap::new(),
    Json(script_spec("s1")),
  )
  .await
  .unwrap();
  assert!(created.warnings.is_empty());
  let compat: TaskSpec =
    serde_json::from_value(serde_json::to_value(&created).unwrap())
      .unwrap();
  assert_eq!(compat.server, "s1");

  let move_err = put(
    State(state.clone()),
    admin(),
    Path("job".into()),
    Query(PutTaskQuery {
      rotate_token: false,
    }),
    axum::http::HeaderMap::new(),
    Json(script_spec("s2")),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(move_err.code, ErrorCode::InvalidInput);
  assert!(
    move_err
      .suggest
      .iter()
      .any(|cmd| cmd == "wharf ops task set job --server s2")
  );

  // 3. remove --data 先删远端再删库：远端被占用或失败时保留数据库记录，可重试成功
  state.hub.mock_safe_delete_agent("s1", |op| match op {
    AgentOp::RemoveData { service } => {
      assert_eq!(service, format!("{TASK_DATA_PREFIX}job"));
      Ok(serde_json::json!({
        "removed": false,
        "blocked_by": ["busy-container"]
      }))
    }
    _ => panic!("意外的 agent 请求"),
  });
  let err = remove(
    State(state.clone()),
    admin(),
    Path("job".into()),
    Query(RemoveQuery { data: true }),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Conflict);
  assert!(
    err.0.message.contains("busy-container"),
    "{}",
    err.0.message
  );
  assert!(load_one(&state, "job").await.is_ok());

  state.hub.mock_safe_delete_agent("s1", |op| match op {
    AgentOp::RemoveData { .. } => Ok(serde_json::json!({
      "removed": true,
      "blocked_by": []
    })),
    _ => panic!("意外的 agent 请求"),
  });
  let _ = remove(
    State(state.clone()),
    admin(),
    Path("job".into()),
    Query(RemoveQuery { data: true }),
  )
  .await
  .unwrap();
  assert!(load_one(&state, "job").await.is_err());
}

#[tokio::test]
async fn task_file_write_lock_blocks_remove_and_server_switch_not_ordinary_edit()
 {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      for srv in ["s1", "s2"] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: srv.into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let admin = || Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  };
  let script_spec = |server: &str, code: &str| {
    serde_json::json!({
      "server": server,
      "schedule": "0 * * * *",
      "kind": "script",
      "runtime": "shell",
      "code": code
    })
  };
  let _ = put(
    State(state.clone()),
    admin(),
    Path("lock-job".into()),
    Query(PutTaskQuery {
      rotate_token: false,
    }),
    axum::http::HeaderMap::new(),
    Json(script_spec("s1", "echo v1")),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();

  let (started_tx, started_rx) = tokio::sync::oneshot::channel();
  let mut started_tx = Some(started_tx);
  state.hub.mock_agent("s1", false, move |op| {
    let AgentOp::TaskFiles {
      task,
      file_op: wharf_api_types::agent::TaskFilesOp::Write { .. },
    } = op
    else {
      panic!("意外请求：{op:?}");
    };
    assert_eq!(task, "lock-job");
    if let Some(tx) = started_tx.take() {
      let _ = tx.send(());
    }
    Ok(serde_json::Value::Null)
  });
  state.hub.enable_mock_task_data_files("s1");

  let (body_tx, body_rx) = tokio::sync::mpsc::channel::<
    Result<axum::body::Bytes, std::io::Error>,
  >(2);
  let stream =
    futures_util::stream::unfold(body_rx, |mut rx| async move {
      rx.recv().await.map(|item| (item, rx))
    });
  let upload_task = tokio::spawn(data_files::upload(
    State(state.clone()),
    admin(),
    Path("lock-job".into()),
    Query(crate::files_api::FileQuery {
      path: "seed.bin".into(),
    }),
    axum::Extension(crate::audit::AuditSlot::default()),
    Body::from_stream(stream),
  ));
  body_tx
    .send(Ok(axum::body::Bytes::from(vec![
      b'a';
      wharf_api_types::agent::FILE_CHUNK
        as usize
        + 1
    ])))
    .await
    .unwrap();
  started_rx.await.unwrap();

  // 文件写入持锁期间，删除任务与切换服务器均返回 Busy。
  let rm_err = remove(
    State(state.clone()),
    admin(),
    Path("lock-job".into()),
    Query(RemoveQuery { data: true }),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(rm_err.code, ErrorCode::Busy);

  let kind_err = put(
    State(state.clone()),
    admin(),
    Path("lock-job".into()),
    Query(PutTaskQuery {
      rotate_token: false,
    }),
    axum::http::HeaderMap::new(),
    Json(serde_json::json!({
      "server": "s1",
      "schedule": "0 * * * *",
      "kind": "host",
      "command": "true"
    })),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(kind_err.code, ErrorCode::Busy);

  // 普通编辑（同服务器脚本代码修改）不加锁，不受影响。
  let Json(edited) = put(
    State(state.clone()),
    admin(),
    Path("lock-job".into()),
    Query(PutTaskQuery {
      rotate_token: false,
    }),
    axum::http::HeaderMap::new(),
    Json(script_spec("s1", "echo v2")),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(matches!(
    edited.spec.how,
    TaskKind::Script { ref code, .. } if code == "echo v2"
  ));

  drop(body_tx);
  let Json(done) =
    upload_task.await.unwrap().map_err(|e| e.0).unwrap();
  assert_eq!(
    done["size"],
    wharf_api_types::agent::FILE_CHUNK as usize + 1
  );
}

#[tokio::test]
async fn interrupted_write_is_unknown_and_not_replayed() {
  let state = crate::rules::tests::test_state();
  let due = minute_floor(Utc::now());
  // 重启时即使服务已经解绑，也按发出时的读写性质结算。
  state
    .db
    .call(|c| {
      let spec = serde_json::json!({
        "kind":"action","service":"app","action":"sync","server":"s1",
        "schedule":"* * * * *","notify":false,"timeout_secs":30
      });
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('sync-fixture',?1,0,0)",
        [spec.to_string()],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let (id, _) = insert_run_at(
    &state,
    "sync-fixture",
    (TaskStatus::Running, WRITING),
    "schedule",
    due.timestamp_millis(),
    Some(("app", None)),
    None,
  )
  .await
  .unwrap();
  recover(&state).await.unwrap();
  tick(&state, due - chrono::Duration::minutes(1), due)
    .await
    .unwrap();
  state.db.call(move |c| {
    let (last, status, output): (i64,String,String) = c.query_row(
      "SELECT id,status,output FROM task_runs WHERE task='sync-fixture' ORDER BY id DESC LIMIT 1",
      [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).map_err(sql_err)?;
    assert_eq!(last,id);
    assert_eq!(status,"timed_out");
    assert_eq!(output,"控制面重启，结果未知，未自动重跑");
    Ok(())
  }).await.unwrap();
}
