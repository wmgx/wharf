use super::validation::validate_schedule;
use super::write::{require_confirm_task_data, rotate_task_token};
use super::*;

#[test]
fn exec_task_follows_migrated_service_and_skips_in_flight() {
  let world = crate::world::World::from_rows(vec![db::ResourceRow {
    kind: "service".into(), name: "web".into(),
    spec: serde_json::json!({"server":"s2","source":{"image":"nginx"}}),
    meta: serde_json::json!({}), version: 1,
  }]).unwrap();
  let mut snap = snapshot::Snapshot {
    world,
    ..Default::default()
  };
  snap.pending.migrations.insert(
    "web".into(),
    crate::pending::Migration {
      phase: crate::pending::MigratePhase::Synced,
      payload: serde_json::from_value(
        serde_json::json!({"service":"web","from":"s1","to":"s2"}),
      )
      .unwrap(),
    },
  );
  assert!(exec_target(&snap, "web").is_err());
  snap.pending.migrations.get_mut("web").unwrap().phase =
    crate::pending::MigratePhase::UpDone;
  assert_eq!(exec_target(&snap, "web"), Ok("s2"));
}

#[test]
fn saving_exec_egress_uses_live_deployment_server() {
  let row = |kind: &str, name: &str, spec| db::ResourceRow {
    kind: kind.into(),
    name: name.into(),
    spec,
    meta: serde_json::json!({}),
    version: 1,
  };
  let snap = snapshot::Snapshot {
    world: crate::world::World::from_rows(vec![
      row("server", "s1", serde_json::json!({})),
      row("server", "s2", serde_json::json!({"via":"exit"})),
      row("server", "exit", serde_json::json!({"private_addr":{"ip":"100.64.0.2","network":"tailscale"},"egress":{"all":true}})),
      row("service", "web", serde_json::json!({"server":"s2","source":{"image":"nginx"}})),
    ]).unwrap(),
    deployed: BTreeMap::from([("web".into(), "s2".into())]),
    ..Default::default()
  };
  let spec = serde_json::from_value(serde_json::json!({
    "kind":"exec","server":"s1","schedule":"","service":"web","command":"true","use_egress":true
  })).unwrap();
  validate("report", &spec, &snap).unwrap();
}

#[tokio::test]
async fn rebind_exec_task_preserves_run_token_scope() {
  let state = crate::rules::tests::test_state();
  let task = serde_json::json!({"server":"s1","kind":"exec","service":"notes","command":"true","schedule":"0 4 * * *"}).to_string();
  state.db.call(move |c| {
    c.execute("INSERT INTO tasks (name,spec,created_at,updated_at) VALUES ('dump',?1,0,0)", [task]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  insert_run(
    &state,
    "dump",
    TaskStatus::Failed,
    "manual",
    Some(("web", Some("old"))),
  )
  .await
  .unwrap();
  insert_run(
    &state,
    "dump",
    TaskStatus::Succeeded,
    "manual",
    Some(("notes", Some("new"))),
  )
  .await
  .unwrap();
  let mut auth = crate::host_access::tests::auth([Perm::Read], false);
  auth.services = Some(["notes".into()].into_iter().collect());
  let Json(rows) = runs(
    State(state.clone()),
    auth,
    Path("dump".into()),
    Query(RunsQuery { limit: 10 }),
  )
  .await
  .map_err(|error| error.0)
  .unwrap();
  assert_eq!(rows.len(), 1);
  assert_eq!(rows[0].service.as_deref(), Some("notes"));
  let mut auth = crate::host_access::tests::auth([Perm::Read], false);
  auth.services = Some(["notes".into()].into_iter().collect());
  let denied = run_detail(
    State(state),
    auth,
    Path(("dump".into(), rows[0].id - 1)),
  )
  .await
  .unwrap_err();
  assert_eq!(denied.0.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn frequent_task_notifies_after_three_failures() {
  use crate::rules::tests::{
    TEST_LOCK, notice_titles, reset_memory, test_state,
  };
  use TaskStatus::{Failed, Succeeded};
  let _guard = TEST_LOCK.lock().await;
  reset_memory();
  let state = test_state();
  state.db.call(|c| {
    let spec = serde_json::json!({"server":"s1","kind":"host","command":"true","schedule":"*/5 * * * *"});
    c.execute("INSERT INTO tasks(name,spec,created_at,updated_at) VALUES ('job',?1,0,0)", [spec.to_string()]).map_err(sql_err)?;
    db::set_setting(c, "alerts.config", Some(r#"{"task":{"level":"digest"}}"#))
  }).await.unwrap();
  for (trigger, status, count, issue) in [
    ("schedule", Failed, 0, false),
    ("schedule", Succeeded, 0, false),
    ("schedule", Failed, 0, false),
    ("manual", Succeeded, 0, false),
    ("schedule", Failed, 0, false),
    ("schedule", Failed, 1, true),
    ("schedule", Succeeded, 2, false),
  ] {
    let id = insert_run(&state, "job", status, trigger, None)
      .await
      .unwrap();
    notify_result(&state, "job", id, status, "", None).await;
    assert_eq!(notice_titles(&state, "task").await.len(), count);
    assert_eq!(!issues(&state).await.is_empty(), issue);
  }
  reset_memory();
}

#[tokio::test]
async fn suppressed_task_retries_once_after_server_recovers() {
  use crate::rules::tests::{
    TEST_LOCK, history_rows, reset_memory, test_state,
  };
  let _guard = TEST_LOCK.lock().await;
  reset_memory();
  let state = test_state();
  state.db.call(|c| {
    let spec = serde_json::json!({"server":"s1","kind":"host","command":"true","schedule":"0 * * * *"});
    c.execute("INSERT INTO tasks(name,spec,created_at,updated_at) VALUES ('job',?1,0,0)", [spec.to_string()]).map_err(sql_err)?;
    db::set_setting(c, "alerts.config", Some(r#"{"task":{"level":"digest"}}"#))
  }).await.unwrap();
  for _ in 0..3 {
    crate::rules::observe(&state, "server.online", "s1", 0.0, "")
      .await;
  }
  for i in 0..4 {
    if i == 2 {
      crate::rules::observe(&state, "server.online", "s1", 1.0, "")
        .await;
    }
    let failed = TaskStatus::Failed;
    let id = insert_run(&state, "job", failed, "schedule", None)
      .await
      .unwrap();
    notify_result(&state, "job", id, failed, "", None).await;
  }
  let rows = history_rows(&state)
    .await
    .into_iter()
    .filter(|row| row.0 == "task")
    .collect::<Vec<_>>();
  assert_eq!(rows.len(), 2);
  assert_eq!(rows[0].3.as_deref(), Some("被抑制：服务器 s1 离线"));
  assert_eq!(rows[1].3.as_deref(), Some("并入每日汇总"));
  reset_memory();
}

#[tokio::test]
async fn quiet_task_clears_legacy_dedup_and_disabled_task_is_hidden()
{
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    let spec = serde_json::json!({"server":"s1","kind":"ping","notify":false}).to_string();
    c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('daily', ?1, 0, 0)", [spec]).map_err(sql_err)?;
    c.execute("INSERT INTO task_runs (id, task, status, trigger, started_at) VALUES (1,'daily','succeeded','ping',0)", []).map_err(sql_err)?;
    db::set_setting(c, &task_notice_key("daily"), Some("fail"))
  }).await.unwrap();
  notify_result(&state, "daily", 1, TaskStatus::Succeeded, "", None)
    .await;
  state.db.call(|c| {
    assert!(db::setting(c, &task_notice_key("daily"))?.is_none());
    c.execute("UPDATE tasks SET spec = json_set(spec, '$.enabled', json('false'))", []).map_err(sql_err)?;
    c.execute("UPDATE task_runs SET status = 'failed'", []).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  assert!(issues(&state).await.is_empty());
}

#[test]
fn empty_schedule_requires_cron_for_ping_only() {
  let mut spec: TaskSpec = serde_json::from_value(serde_json::json!({
    "server": "s1", "schedule": "", "kind": "script", "runtime": "shell", "code": "echo ok"
  })).unwrap();
  assert!(validate_schedule(&spec).is_ok());
  spec.how = TaskKind::Host {
    command: "echo ok".into(),
  };
  assert!(validate_schedule(&spec).is_ok());
  spec.how = TaskKind::Ping {
    token: String::new(),
    grace_mins: 5,
  };
  assert!(validate_schedule(&spec).is_err());
}

#[test]
fn empty_hook_generates_and_preserves_token() {
  let token = next_hook(None, Some(String::new())).unwrap();
  assert!(!token.is_empty());
  assert_eq!(
    next_hook(Some(token.clone()), Some(String::new())),
    Some(token)
  );
  assert_eq!(next_hook(Some("old".into()), None), None);
}
#[test]
fn inherited_limits_are_per_dimension_and_require_a_task_container() {
  let defaults = wharf_api_types::spec::Limits {
    memory_mb: Some(128),
    cpu_milli: Some(250),
    pids: Some(100),
  };
  let fields = serde_json::json!({"kind": "container", "image":"alpine",
    "limits":{"cpu_milli":500}, "inherit_server_limits":true});
  let mut spec = task(fields);
  assert_eq!(
    effective_task_limits(&spec, Some(&defaults)).unwrap(),
    Some(wharf_api_types::spec::Limits {
      memory_mb: Some(128),
      cpu_milli: Some(500),
      pids: Some(100)
    })
  );
  spec.inherit_server_limits = false;
  assert_eq!(
    effective_task_limits(&spec, Some(&defaults))
      .unwrap()
      .unwrap()
      .memory_mb,
    None
  );
  spec.how = TaskKind::Host {
    command: "true".into(),
  };
  assert!(effective_task_limits(&spec, Some(&defaults)).is_err());
}

fn task(fields: serde_json::Value) -> TaskSpec {
  let mut spec =
    serde_json::json!({"server":"s1","schedule":"* * * * *"});
  spec
    .as_object_mut()
    .unwrap()
    .extend(fields.as_object().unwrap().clone());
  serde_json::from_value(spec).unwrap()
}

#[test]
fn host_and_mount_tasks_require_host_and_their_switch() {
  use crate::host_access::tests::auth;
  let host = auth([Perm::Host], false);
  for (fields, field, other) in [
    (
      serde_json::json!({"kind":"host","command":"true"}),
      "host_exec",
      "host_docker",
    ),
    (
      serde_json::json!({"kind":"container","image":"alpine","mounts":["/:/host"]}),
      "host_docker",
      "host_exec",
    ),
  ] {
    let spec = task(fields);
    let mut world = crate::world::World::default();
    let settings = |key: &str| {
      serde_json::from_value(serde_json::json!({(key): true}))
        .unwrap()
    };
    world.servers.insert(
      "s1".into(),
      crate::world::ServerRow {
        settings: settings(other),
        version: 1,
      },
    );
    let err =
      need_perm(&host, &spec, &world, Some("core")).unwrap_err().0;
    assert_eq!(err.code, ErrorCode::Forbidden);
    assert!(err.message.contains(field));
    world.servers.get_mut("s1").unwrap().settings = settings(field);
    assert!(need_perm(&host, &spec, &world, Some("core")).is_ok());
  }
}

#[test]
fn script_exec_and_plain_container_tasks_require_exec() {
  use crate::host_access::tests::auth;
  let apply = auth([Perm::Read, Perm::Apply], false);
  let exec = auth([Perm::Read, Perm::Apply, Perm::Exec], false);
  for fields in [
    serde_json::json!({"kind":"script","runtime":"shell","code":"true"}),
    serde_json::json!({"kind":"exec","service":"app","command":"true"}),
    serde_json::json!({"kind":"container","image":"alpine"}),
  ] {
    let spec = task(fields);
    assert_eq!(
      need_perm(&apply, &spec, &Default::default(), None)
        .unwrap_err()
        .0
        .code,
      ErrorCode::Forbidden
    );
    assert!(
      need_perm(&exec, &spec, &Default::default(), None).is_ok()
    );
  }
  assert!(
    need_perm(
      &apply,
      &task(serde_json::json!({"kind":"ping"})),
      &Default::default(),
      None
    )
    .is_ok()
  );
}

#[test]
fn delete_task_with_data_requires_confirm() {
  use crate::host_access::tests::auth;
  let apply = auth([Perm::Apply, Perm::Exec], false);
  let confirm = auth([Perm::Apply, Perm::Exec, Perm::Confirm], false);
  let spec = task(
    serde_json::json!({"kind":"script","runtime":"shell","code":"true"}),
  );
  let check = |auth, data| {
    need_perm(auth, &spec, &Default::default(), None).and_then(|()| {
      require_confirm_task_data(auth, "script", &spec, data)
    })
  };
  assert_eq!(
    check(&apply, true).unwrap_err().0.code,
    ErrorCode::Forbidden
  );
  assert!(check(&confirm, true).is_ok());
  assert!(check(&apply, false).is_ok());
}

#[test]
fn task_disable_hook_and_rotate_token() {
  assert_eq!(next_hook(Some("fixture".into()), None), None);
  let mut kind = TaskKind::Ping {
    token: "fixture".into(),
    grace_mins: 5,
  };
  rotate_task_token(&mut kind).unwrap();
  assert!(
    matches!(kind, TaskKind::Ping { token, .. } if !token.is_empty() && token != "fixture")
  );
}

#[test]
fn rejects_weak_and_reused_task_tokens() {
  assert!(validate_task_token("abc", None, false).is_err());
  assert!(validate_task_token("abc", Some("abc"), false).is_ok());
  assert!(validate_task_token(&"a".repeat(24), None, true).is_err());
  assert!(validate_task_token(&"a".repeat(24), None, false).is_ok());
  let mut limit = crate::notify_keys::RequestLimit::default();
  for _ in 0..30 {
    assert!(limit.record("203.0.113.1", 30));
  }
  assert!(limit.blocked("203.0.113.1", 30));
}

#[tokio::test]
async fn hook_rejects_unknown_tokens_before_reading_body() {
  let state = crate::rules::tests::test_state();
  let peer = ConnectInfo("203.0.113.15:12345".parse().unwrap());
  for index in 0..35 {
    let result = hook(
      State(state.clone()),
      Path("fixture-unknown".into()),
      peer,
      Request::new(Body::empty()),
    )
    .await;
    assert_eq!(
      result.ok().unwrap().status(),
      if index < 30 {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::TOO_MANY_REQUESTS
      }
    );
  }
}
