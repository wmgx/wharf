use super::schedule::{should_skip_stopped, tick};
use super::*;

#[tokio::test]
async fn host_task_keeps_command_template_in_shell_log() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: serde_json::json!({}),
          meta: serde_json::json!({}),
        },
      )
    })
    .await
    .unwrap();
  let job = HostExecJob {
    workload_no_proxy: None,
    stream: false,
    command: "curl https://api.example.test/fixture-secret".into(),
    timeout_secs: 1,
    cwd: "/".into(),
  };
  let template = "curl https://api.example.test/[[API_KEY]]";
  assert!(
    crate::shell::run_host_with_audit(
      state.clone(),
      "task:t1",
      "s1".into(),
      job,
      Some(template)
    )
    .await
    .is_err()
  );
  let command = state
    .db
    .call(|c| {
      c.query_row("SELECT command FROM shell_log", [], |row| {
        row.get::<_, String>(0)
      })
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(command, template);
}

#[tokio::test]
async fn task_skips_when_service_stopped_and_catches_up_once_after_offline()
 {
  let state = crate::rules::tests::test_state();
  let now = minute_floor(Utc::now());
  let before = now - chrono::Duration::minutes(1);
  state.db.call(move |c| {
    for (kind, name, spec) in [
      ("server", "s1", serde_json::json!({})),
      ("server", "s2", serde_json::json!({})),
      ("service", "app", serde_json::json!({"server":"s1","source":{"image":"app:1"},"stopped":true})),
    ] {
      crate::db::apply_write(c, &crate::db::Write::Upsert { kind: kind.into(), name: name.into(), spec, meta: serde_json::json!({}) })?;
    }
    c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
      params!["skipped", serde_json::json!({
        "server":"s1","schedule":"* * * * *","kind":"exec","service":"app","command":"true","skip_if_stopped":true,
      }).to_string(), before.timestamp_millis()]).map_err(sql_err)?;
    c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
      params!["catchup", serde_json::json!({
        "server":"s1","schedule":"* * * * *","kind":"host","command":"true","catch_up_mins":120,"notify":false,
      }).to_string(), before.timestamp_millis()]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let expired = now - chrono::Duration::minutes(120);
  let (_, mut spec, _) = load(&state)
    .await
    .unwrap()
    .into_iter()
    .find(|(name, ..)| name == "skipped")
    .unwrap();
  let world = snapshot::load(&state.db).await.unwrap().world;
  assert_eq!(should_skip_stopped(&spec, &world), Some("app"));
  spec.skip_if_stopped = false;
  assert!(should_skip_stopped(&spec, &world).is_none());
  let local = expired
    .with_timezone(&chrono::FixedOffset::east_opt(8 * 3600).unwrap());
  let expired_spec = serde_json::json!({
    "server":"s2","schedule":local.format("%M %H * * *").to_string(),
    "kind":"host","command":"true","catch_up_mins":120,"notify":false,
  })
  .to_string();
  state.db.call(move |c| {
    c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('expired', ?1, ?2, ?2)",
      params![expired_spec, expired.timestamp_millis()]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  tick(&state, before, now).await.unwrap();
  assert!(scheduled_since(&state, "skipped", now).await.unwrap());
  assert!(!scheduled_since(&state, "catchup", now).await.unwrap());
  state.hub.mock_agent("s1", false, |_| Ok(serde_json::json!({"output":"","exit_code":0,"timed_out":false})));
  tick(&state, now, now).await.unwrap();
  tick(&state, now, now).await.unwrap();
  state.db.call(|c| {
    let (count, trigger): (i64, String) = c.query_row(
      "SELECT COUNT(*), trigger FROM task_runs WHERE task = 'catchup'", [],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(sql_err)?;
    assert_eq!((count, trigger.as_str()), (1, "catch_up"));
    let status: String = c.query_row("SELECT status FROM task_runs WHERE task = 'skipped'", [], |r| r.get(0)).map_err(sql_err)?;
    assert_eq!(status, "skipped");
    let expired: (i64, String) = c.query_row(
      "SELECT COUNT(*), status FROM task_runs WHERE task = 'expired'", [],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(sql_err)?;
    assert_eq!(expired, (1, "failed".into()));
    Ok(())
  }).await.unwrap();
}

#[tokio::test]
async fn resume_skips_paused_due_times_without_skipping_future_runs()
{
  let state = crate::rules::tests::test_state();
  let resume =
    DateTime::parse_from_rfc3339("2026-11-20T10:20:00+08:00")
      .unwrap()
      .with_timezone(&Utc);
  state.resumed_at.set(resume).unwrap();
  state.db.call(|c| {
    c.execute_batch(
      "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES
       ('online', '{\"server\":\"s1\",\"kind\":\"host\",\"command\":\"true\",\"schedule\":\"0 * * * *\",\"catch_up_mins\":60,\"notify\":false}', 0, 0),
       ('offline', '{\"server\":\"s2\",\"kind\":\"host\",\"command\":\"true\",\"schedule\":\"0 10 * * *\",\"catch_up_mins\":60,\"notify\":false}', 0, 0)",
    ).map_err(sql_err)
  }).await.unwrap();
  state.hub.mock_agent("s1", false, |_| Ok(serde_json::json!({"output":"","exit_code":0,"timed_out":false})));
  let minute = chrono::Duration::minutes(1);
  tick(&state, resume, resume + minute).await.unwrap();
  assert!(
    !scheduled_since(&state, "online", resume - minute * 20)
      .await
      .unwrap()
  );

  let next = resume + minute * 40;
  tick(&state, next - minute, next).await.unwrap();
  assert!(
    !scheduled_since(&state, "offline", resume - minute * 20)
      .await
      .unwrap()
  );
  assert!(scheduled_since(&state, "online", next).await.unwrap());
}

#[tokio::test]
async fn expired_exec_catch_up_skips_an_undeployed_service() {
  let state = crate::rules::tests::test_state();
  let at = DateTime::parse_from_rfc3339("2026-11-20T10:30:00+08:00")
    .unwrap()
    .with_timezone(&Utc);
  let due = at - chrono::Duration::minutes(30);
  state.db.call(|c| {
    db::apply_write(c, &db::Write::Upsert {
      kind: "service".into(), name: "web".into(),
      spec: serde_json::json!({"server":"s2","source":{"image":"app:1"}}),
      meta: serde_json::json!({}),
    })?;
    c.execute_batch(
      "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES
       ('dump', '{\"server\":\"s1\",\"kind\":\"exec\",\"service\":\"web\",\"command\":\"true\",\"schedule\":\"0 10 * * *\",\"catch_up_mins\":30}', 0, 0)",
    ).map_err(sql_err)
  }).await.unwrap();
  let before = at - chrono::Duration::minutes(1);
  tick(&state, before, at).await.unwrap();
  tick(&state, before, at).await.unwrap();
  state.db.call(move |c| {
    let row: (i64, String, String, i64) = c.query_row(
      "SELECT COUNT(*), status, output, started_at FROM task_runs WHERE task = 'dump' AND trigger = 'catch_up'",
      [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).map_err(sql_err)?;
    assert_eq!(row, (
      1, "skipped".into(), "服务 web 尚未部署，跳过本次执行".into(),
      due.timestamp_millis(),
    ));
    Ok(())
  }).await.unwrap();
}

#[tokio::test]
async fn expired_schedule_does_not_hide_next_catch_up() {
  let state = crate::rules::tests::test_state();
  let next = minute_floor(Utc::now());
  let missed = next - chrono::Duration::minutes(1);
  state.db.call(move |c| {
    c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('overlap', ?1, ?2, ?2)",
      params![serde_json::json!({
        "server":"s1","schedule":"* * * * *","kind":"host","command":"true","catch_up_mins":1,"notify":false,
      }).to_string(), missed.timestamp_millis()]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();

  tick(&state, missed, next).await.unwrap();
  assert!(scheduled_since(&state, "overlap", missed).await.unwrap());
  assert!(!scheduled_since(&state, "overlap", next).await.unwrap());

  state.hub.mock_agent("s1", false, |_| Ok(serde_json::json!({"output":"","exit_code":0,"timed_out":false})));
  tick(&state, next, next).await.unwrap();
  tick(&state, next, next).await.unwrap();
  state.db.call(move |c| {
    let count: i64 = c.query_row(
      "SELECT count(*) FROM task_runs WHERE task = 'overlap' AND trigger = 'catch_up' AND started_at >= ?1",
      [next.timestamp_millis()], |r| r.get(0),
    ).map_err(sql_err)?;
    assert_eq!(count, 1);
    Ok(())
  }).await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn task_is_cancellable_as_soon_as_run_record_is_visible() {
  use crate::host_access::tests::auth;
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    c.execute("INSERT INTO tasks(name,spec,created_at,updated_at) VALUES ('cancel-fixture',?1,0,0)",
      [serde_json::json!({"server":"s1", "kind":"exec", "service":"app", "command":"true", "schedule":"0 4 * * *"}).to_string()]
    ).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let failed = insert_run(
    &state,
    "cancel-fixture",
    TaskStatus::Failed,
    "schedule",
    None,
  )
  .await
  .unwrap();
  finish(
    &state,
    failed,
    TaskStatus::Failed,
    Some(1),
    "上次失败",
    None,
    None,
  )
  .await;
  let guard = RunGuard::acquire("cancel-fixture").unwrap();
  let token = guard.cancel.clone();
  let (id, _guard) = insert_run_at(
    &state,
    "cancel-fixture",
    (TaskStatus::Running, ""),
    "manual",
    now_ms(),
    None,
    Some(guard),
  )
  .await
  .unwrap();
  let permissions =
    || auth([Perm::Read, Perm::Apply, Perm::Exec], false);
  let Json(receipt) =
    cancel_run(State(state.clone()), permissions(), Path(id))
      .await
      .map_err(|error| error.0)
      .unwrap();
  assert_eq!(receipt["cancelled"], true);
  assert!(token.is_cancelled());
  finish(
    &state,
    id,
    TaskStatus::Cancelled,
    None,
    "已手动取消",
    None,
    None,
  )
  .await;
  assert_eq!(
    cancel_run(State(state.clone()), permissions(), Path(id))
      .await
      .unwrap_err()
      .0
      .code,
    ErrorCode::Conflict
  );
  assert_eq!(
    run_detail(
      State(state.clone()),
      permissions(),
      Path(("cancel-fixture".into(), failed))
    )
    .await
    .map_err(|error| error.0)
    .unwrap()
    .0
    .output,
    "上次失败"
  );
  assert!(
    issues(&state)
      .await
      .iter()
      .any(|issue| issue.title.contains("cancel-fixture"))
  );
}

#[cfg(test)]
#[test]
fn temporary_env_rejects_reserved_names_and_restricted_values() {
  assert!(
    validate_run_env(&BTreeMap::from([(
      "WHARF_METHOD".into(),
      "GET".into()
    )]))
    .is_err()
  );
  let restrictions = BTreeMap::from([(
    "PRIVATE_KEY".into(),
    ["svc".into()].into_iter().collect(),
  )]);
  for value in ["[[PRIVATE_KEY]]", "[[WHARF_INTERNAL]]"] {
    assert!(
      crate::secret_policy::validate_task_env(
        "fixture",
        [value].into_iter(),
        &restrictions
      )
      .is_err()
    );
  }
}

#[cfg(test)]
#[tokio::test]
async fn temporary_env_masks_only_long_values_without_persisting_settings()
 {
  use crate::host_access::tests::auth;
  use serde_json::json;
  let state = crate::rules::tests::test_state();
  let spec = json!({"server":"s1","schedule":"0 4 * * *","kind":"exec","service":"app","command":"echo ok","notify":false});
  let saved = spec.to_string();
  state.db.call(move |c| {
    db::apply_write(c, &db::Write::Upsert {
      kind: "server".into(), name: "s2".into(), spec: json!({}), meta: json!({}),
    })?;
    db::apply_write(c, &db::Write::Upsert {
      kind: "service".into(), name: "app".into(),
      spec: json!({"server":"s2","source":{"image":"alpine"}}),
      meta: json!({"instance_id":"fixture"}),
    })?;
    c.execute("INSERT INTO deployments(service,server,run_id,hash,compose,images,created_at,instance_id)
       SELECT 'app','s2','r1','h','{}','[]',0,json_extract(meta,'$.instance_id')
       FROM resources WHERE kind='service' AND name='app'", []).map_err(sql_err)?;
    c.execute("INSERT INTO tasks(name,spec,created_at,updated_at) VALUES ('env-fixture',?1,0,0)", [saved]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let (sent, received) = tokio::sync::oneshot::channel();
  let mut sent = Some(sent);
  state.hub.mock_agent("s2", false, move |op| {
    let AgentOp::TaskRun(TaskRunJob { how: TaskHow::Exec { env, .. }, .. }) = op else {
      panic!("意外请求");
    };
    assert_eq!(env.get("AUTH_MODE").map(String::as_str), Some("1"));
    assert_eq!(env.get("AUTH_TOKEN").map(String::as_str), Some("fixture-long"));
    let _ = sent.take().unwrap().send(());
    Ok(json!({"output":"mode 1 fixture-long","exit_code":0,"timed_out":false,"duration_ms":0}))
  });
  let start = || {
    run_now(
      State(state.clone()),
      auth([Perm::Apply, Perm::Exec], false),
      Path("env-fixture".into()),
      Query(RunQuery::default()),
      Some(Json(RunTaskRequest {
        read_only: false,
        env: BTreeMap::from([
          ("AUTH_MODE".into(), "1".into()),
          ("AUTH_TOKEN".into(), "fixture-long".into()),
        ]),
        conn: None,
      })),
    )
  };
  assert_eq!(start().await.unwrap_err().0.code, ErrorCode::Conflict);
  state.hub.enable_mock_exec_v2("s2");
  let Json(receipt) = start().await.map_err(|error| error.0).unwrap();
  assert_eq!(receipt["status"], "running");
  tokio::time::timeout(Duration::from_secs(2), received)
    .await
    .unwrap()
    .unwrap();
  let id = receipt["id"].as_i64().unwrap();
  let output = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      let Json(run) = run_detail(
        State(state.clone()),
        auth([Perm::Read], false),
        Path(("env-fixture".into(), id)),
      )
      .await
      .map_err(|error| error.0)
      .unwrap();
      if run.status != TaskStatus::Running {
        break run.output;
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .unwrap();
  assert_eq!(output, "mode 1 ***");
  let after = load_one(&state, "env-fixture").await.unwrap();
  assert_eq!(
    serde_json::to_value(after).unwrap(),
    serde_json::to_value(
      serde_json::from_value::<TaskSpec>(spec).unwrap()
    )
    .unwrap()
  );
}

#[tokio::test]
async fn task_expect_output_warn_empty_and_duration_spike_trigger_correctly()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let state = crate::rules::tests::test_state();

  let mut spec: TaskSpec =
    serde_json::from_value(serde_json::json!({
      "server": "s1",
      "schedule": "0 * * * *",
      "kind": "host",
      "command": "echo ok",
      "warn_if_empty": true,
      "expect_output": "rows=[1-9][0-9]*",
      "expect_regex": true
    }))
    .unwrap();
  assert!(check_output_expectation(&spec, "   \n").is_some());
  assert!(check_output_expectation(&spec, "rows=0").is_some());
  assert!(check_output_expectation(&spec, "rows=42").is_none());

  spec.expect_regex = false;
  spec.expect_output = Some("DONE".into());
  assert!(check_output_expectation(&spec, "all DONE").is_none());
  assert!(check_output_expectation(&spec, "failed").is_some());

  // 写入 3 条 10 秒基线记录，再触发一次 90 秒运行（> 60s 且 > 3x）
  let run_id = state
    .db
    .call(|c| {
      for i in 1..=3_i64 {
        let start = i * 100_000;
        c.execute(
          "INSERT INTO task_runs (task, status, trigger, started_at, ended_at, output)
           VALUES ('slow-job', 'succeeded', 'schedule', ?1, ?2, 'ok')",
          params![start, start + 10_000],
        )
        .map_err(sql_err)?;
      }
      c.execute(
        "INSERT INTO task_runs (task, status, trigger, started_at, ended_at, output)
         VALUES ('slow-job', 'succeeded', 'schedule', 500000, 590000, 'ok')",
        [],
      )
      .map_err(sql_err)?;
      Ok(c.last_insert_rowid())
    })
    .await
    .unwrap();

  check_duration_spike(
    &state,
    "slow-job",
    run_id,
    &spec,
    90_000,
    Some("s1"),
  )
  .await;
  let digest_count: i64 = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT COUNT(*) FROM alert_digest WHERE source = 'task_slow' AND subject = 'slow-job'",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(digest_count, 1);
}

#[tokio::test]
async fn task_notify_on_change_baselines_first_run_and_alerts_on_diff()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let state = crate::rules::tests::test_state();
  let spec: TaskSpec = serde_json::from_value(serde_json::json!({
    "server": "s1",
    "schedule": "0 * * * *",
    "kind": "host",
    "command": "check",
    "notify_on_change": true
  }))
  .unwrap();

  let (id1, id2, id3) = state
    .db
    .call(|c| {
      let mut ids = Vec::new();
      for (i, out) in ["price=100", "price=100\n", "price=88"]
        .into_iter()
        .enumerate()
      {
        c.execute(
          "INSERT INTO task_runs (task, status, trigger, started_at, ended_at, output)
           VALUES ('watch', 'succeeded', 'schedule', ?1, ?1, ?2)",
          params![(i as i64 + 1) * 1000, out],
        )
        .map_err(sql_err)?;
        ids.push(c.last_insert_rowid());
      }
      Ok((ids[0], ids[1], ids[2]))
    })
    .await
    .unwrap();

  // 首次成功仅落基线，不发通知
  check_output_change(
    &state,
    "watch",
    id1,
    &spec,
    "price=100",
    Some("s1"),
  )
  .await;
  // 输出无变化（仅换行符差异），不发通知
  check_output_change(
    &state,
    "watch",
    id2,
    &spec,
    "price=100\n",
    Some("s1"),
  )
  .await;
  let before: i64 = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT COUNT(*) FROM alert_history WHERE source = 'task_output_changed'",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(before, 0);

  // 输出变化，触发 task_output_changed
  check_output_change(
    &state,
    "watch",
    id3,
    &spec,
    "price=88",
    Some("s1"),
  )
  .await;
  let after: i64 = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT COUNT(*) FROM alert_history WHERE source = 'task_output_changed' AND subject = 'watch'",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(after, 1);
}
