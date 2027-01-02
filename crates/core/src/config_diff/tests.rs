use std::time::Duration;

use super::*;
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  agent::AgentOp,
  plan::{ApplyRequest, PlanRequest},
  spec::{Change, GatewayKind, GatewaySpec, RouteSpec, ServiceSpec},
};

use crate::{planner, rules::tests::test_state};

pub(super) fn full_auth(name: &str) -> Auth {
  Auth {
    name: name.into(),
    perms: BTreeSet::from([
      Perm::Read,
      Perm::Plan,
      Perm::Apply,
      Perm::Confirm,
      Perm::Admin,
    ]),
    expires_at: None,
    allowed_from: Vec::new(),
    services: None,
    human: false,
  }
}

pub(super) fn scoped_read_auth(
  name: &str,
  services: &[&str],
) -> Auth {
  Auth {
    name: name.into(),
    perms: BTreeSet::from([Perm::Read]),
    expires_at: None,
    allowed_from: Vec::new(),
    services: Some(
      services.iter().map(|s| (*s).to_string()).collect(),
    ),
    human: false,
  }
}

pub(super) async fn seed_server(state: &Arc<AppState>, name: &str) {
  let name = name.to_string();
  state
    .db
    .call(move |c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: KIND_SERVER.into(),
          name,
          spec: json!({}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
}

pub(super) fn stopped_service(
  server: &str,
  image: &str,
  env: BTreeMap<String, String>,
) -> ServiceSpec {
  serde_json::from_value(json!({
    "server": server,
    "source": { "image": image },
    "stopped": true,
    "env": env,
  }))
  .unwrap()
}

pub(super) async fn apply_changes(
  state: &Arc<AppState>,
  caller: &Auth,
  changes: Vec<Change>,
  note: Option<&str>,
) -> String {
  let planned = planner::make_plan(
    state,
    PlanRequest {
      changes,
      note: note.map(str::to_string),
      ..Default::default()
    },
  )
  .await
  .unwrap();
  planner::save(state, &planned).await.unwrap();
  let run_id = crate::apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id,
      confirm: planned.plan.needs_confirm,
      verify_before_dns: None,
      // 内存库没有数据目录，删除类变更无法生成热快照。
      skip_snapshot: true,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &caller.perms,
    Some((caller, "fixture".into())),
  )
  .await
  .unwrap()
  .run_id;
  // 等后台执行结束并释放执行锁后再继续，避免后续 apply 撞锁或与落库竞态。
  tokio::time::timeout(Duration::from_secs(10), async {
    while state.runs.is_active(&run_id)
      || !state.locks.active().is_empty()
    {
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .expect("等待 apply 执行结束并释放锁超时");
  run_id
}

#[tokio::test]
async fn diff_reports_field_changes_added_removed_and_associated_runs()
 {
  let state = test_state();
  seed_server(&state, "s1").await;
  state.hub.mock_agent("s1", false, |op| match op {
    AgentOp::ResolveImages(_) | AgentOp::ProjectStatus { .. } => {
      Ok(json!([]))
    }
    _ => Ok(json!({})),
  });
  let admin = full_auth("ops-bot");

  let r1 = apply_changes(
    &state,
    &admin,
    vec![
      Change::UpsertService {
        name: "alpha".into(),
        spec: stopped_service(
          "s1",
          "fixture:1",
          BTreeMap::from([("TZ".into(), "UTC".into())]),
        ),
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      },
      Change::UpsertService {
        name: "beta".into(),
        spec: stopped_service("s1", "fixture:1", BTreeMap::new()),
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      },
    ],
    Some("初始部署"),
  )
  .await;

  let r2 = apply_changes(
    &state,
    &admin,
    vec![
      Change::UpsertService {
        name: "alpha".into(),
        spec: stopped_service(
          "s1",
          "fixture:2",
          BTreeMap::from([
            ("TZ".into(), "Asia/Shanghai".into()),
            ("LOG_LEVEL".into(), "debug".into()),
          ]),
        ),
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      },
      Change::RemoveService {
        name: "beta".into(),
        purge_data: false,
        routes: None,
        purge_public_data: false,
      },
      Change::UpsertVar {
        name: "ZETA".into(),
        value: "hello".into(),
      },
    ],
    Some("升级 alpha 并下线 beta"),
  )
  .await;

  let view = config_diff(
    State(state.clone()),
    full_auth("reader"),
    Query(DiffQuery {
      from: Some(r1.clone()),
      to: None,
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;

  assert_eq!(view.added, 1);
  assert_eq!(view.modified, 1);
  assert_eq!(view.removed, 1);
  assert_eq!(view.no_history, 0);

  let addrs: Vec<&str> =
    view.items.iter().map(|i| i.address.as_str()).collect();
  assert_eq!(addrs, ["service/alpha", "service/beta", "var/ZETA"]);

  let alpha = &view.items[0];
  assert_eq!(alpha.status, DiffStatus::Modified);
  let field_paths: Vec<&str> =
    alpha.fields.iter().map(|f| f.path.as_str()).collect();
  assert_eq!(
    field_paths,
    ["env.LOG_LEVEL", "env.TZ", "source.image"]
  );
  // env 走默认隐藏：debug 属于固定安全词表可展示；TZ 非安全字面量默认隐藏。
  assert_eq!(alpha.fields[0].after, Some(json!("debug")));
  assert!(!alpha.fields[0].redacted);
  assert_eq!(alpha.fields[1].before, Some(json!("***")));
  assert_eq!(alpha.fields[1].after, Some(json!("***")));
  assert!(alpha.fields[1].redacted);
  assert!(alpha.fields[1].hidden_change);
  assert_eq!(alpha.fields[2].before, Some(json!("fixture:1")));
  assert_eq!(alpha.fields[2].after, Some(json!("fixture:2")));

  assert_eq!(view.items[1].status, DiffStatus::Removed);
  assert!(view.items[1].before.is_some());
  assert_eq!(view.items[2].status, DiffStatus::Added);
  assert_eq!(view.items[2].after, Some(json!({ "value": "***" })));

  assert_eq!(view.runs.len(), 1);
  assert_eq!(view.runs[0].run_id, r2);
  assert_eq!(view.runs[0].actor.as_deref(), Some("令牌 ops-bot"));
  assert_eq!(
    view.runs[0].note.as_deref(),
    Some("升级 alpha 并下线 beta")
  );

  let narrowed = config_diff(
    State(state),
    full_auth("reader"),
    Query(DiffQuery {
      from: Some(r1),
      service: Some("alpha".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;
  assert_eq!(narrowed.items.len(), 1);
  assert_eq!(narrowed.items[0].address, "service/alpha");
  assert_eq!(narrowed.runs.len(), 1);
}

#[tokio::test]
async fn diff_marks_missing_history_and_uses_deployment_fallback() {
  let state = test_state();
  let t0 = now_ms() - 3_600_000;
  let t_before = t0 - 600_000;
  let t_after = t0 + 600_000;

  state
    .db
    .call(move |c| {
      let route = serde_json::to_string(&RouteSpec {
        hostname: "direct.example.test".into(),
        service: "legacy".into(),
        ..serde_json::from_value(
          json!({"hostname": "direct.example.test"}),
        )
        .unwrap()
      })
      .unwrap();
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('route', 'direct.example.test', ?1, '{}', 2, ?2, ?3)",
        params![route, t_before, t_after],
      )
      .map_err(sql_err)?;

      let task_spec = json!({
        "server": "s1",
        "schedule": "0 3 * * *",
        "kind": "exec",
        "service": "legacy",
        "command": "echo hi"
      })
      .to_string();
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at)
         VALUES ('nightly', ?1, ?2, ?3)",
        params![task_spec, t_before, t_after],
      )
      .map_err(sql_err)?;

      let old_spec = serde_json::to_string(&stopped_service(
        "s1",
        "fixture:1",
        BTreeMap::new(),
      ))
      .unwrap();
      let new_spec = serde_json::to_string(&stopped_service(
        "s1",
        "fixture:2",
        BTreeMap::new(),
      ))
      .unwrap();
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'legacy', ?1, '{\"instance_id\":\"inst_1\"}', 2, ?2, ?3)",
        params![new_spec, t_before, t_after],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
         VALUES ('legacy', 's1', 'r_old', 'h1', '', '[]', ?1, ?2, 'inst_1', 1)",
        params![t_before, old_spec],
      )
      .map_err(sql_err)?;

      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'ancient', ?1, '{\"instance_id\":\"inst_2\"}', 2, ?2, ?3)",
        params![new_spec, t_before, t_after],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
         VALUES ('ancient', 's1', 'r_anc', 'h0', '', '[]', ?1, NULL, 'inst_2', 1)",
        params![t_before],
      )
      .map_err(sql_err)?;

      let gw = serde_json::to_string(&GatewaySpec {
        kind: GatewayKind::Caddy,
        server: "s1".into(),
        ..serde_json::from_value(
          json!({"kind": "caddy", "server": "s1"}),
        )
        .unwrap()
      })
      .unwrap();
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('gateway', 'edge', ?1, '{}', 1, ?2, ?2)",
        params![gw, t_before],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let view = config_diff(
    State(state),
    full_auth("reader"),
    Query(DiffQuery {
      from: Some(t0.to_string()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;

  let by_addr: BTreeMap<&str, &DiffItem> =
    view.items.iter().map(|i| (i.address.as_str(), i)).collect();

  assert!(!by_addr.contains_key("gateway/edge"));
  assert_eq!(
    by_addr["route/direct.example.test"].status,
    DiffStatus::NoHistory
  );
  assert_eq!(by_addr["task/nightly"].status, DiffStatus::NoHistory);
  assert_eq!(
    by_addr["service/ancient"].status,
    DiffStatus::NoHistory
  );

  let legacy = by_addr["service/legacy"];
  assert_eq!(legacy.status, DiffStatus::Modified);
  assert_eq!(legacy.history_source.as_deref(), Some("deployment"));
  assert_eq!(legacy.fields[0].path, "source.image");
  assert_eq!(legacy.fields[0].before, Some(json!("fixture:1")));
  assert_eq!(legacy.fields[0].after, Some(json!("fixture:2")));
}

#[tokio::test]
async fn scoped_token_diff_hides_out_of_scope_links() {
  let state = test_state();
  seed_server(&state, "s1").await;
  let admin = full_auth("admin");
  for name in ["secret-svc", "app"] {
    let mut spec =
      stopped_service("s1", "fixture:1", BTreeMap::new());
    if name == "app" {
      spec.links.insert("secret-svc".into(), "内部备注".into());
    }
    apply_changes(
      &state,
      &admin,
      vec![Change::UpsertService {
        name: name.into(),
        spec,
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      None,
    )
    .await;
  }
  let view = |auth| {
    config_diff(
      State(state.clone()),
      auth,
      Query(DiffQuery {
        from: Some("1h".into()),
        ..Default::default()
      }),
    )
  };
  let scoped = view(scoped_read_auth("scoped-tok", &["app"]))
    .await
    .unwrap()
    .0;
  assert_eq!(scoped.items.len(), 1);
  let text = serde_json::to_string(&scoped.items).unwrap();
  assert!(!text.contains("secret-svc"), "{text}");
  assert!(!text.contains("内部备注"), "{text}");
  let full = view(admin.clone()).await.unwrap().0;
  let text = serde_json::to_string(&full.items).unwrap();
  assert!(text.contains("links"), "{text}");
}

#[tokio::test]
async fn scoped_token_isolates_diff_and_prevents_name_enumeration() {
  let state = test_state();
  seed_server(&state, "s1").await;
  let admin = full_auth("admin");

  let r_app = apply_changes(
    &state,
    &admin,
    vec![Change::UpsertService {
      name: "app".into(),
      spec: stopped_service("s1", "fixture:1", BTreeMap::new()),
      no_defaults: true,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    }],
    Some("创建 app"),
  )
  .await;

  let r_secret = apply_changes(
    &state,
    &admin,
    vec![Change::UpsertService {
      name: "secret-svc".into(),
      spec: stopped_service("s1", "fixture:1", BTreeMap::new()),
      no_defaults: true,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    }],
    Some("创建 secret-svc"),
  )
  .await;

  let now = now_ms();
  state
    .db
    .call(move |c| {
      let route = serde_json::to_string(&RouteSpec {
        hostname: "secret.example.test".into(),
        service: "secret-svc".into(),
        ..serde_json::from_value(
          json!({"hostname": "secret.example.test"}),
        )
        .unwrap()
      })
      .unwrap();
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('route', 'secret.example.test', ?1, '{}', 1, ?2, ?2)",
        params![route, now],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let scoped = || scoped_read_auth("scoped-tok", &["app"]);

  let summary_only = Auth {
    perms: BTreeSet::from([Perm::Summary]),
    ..full_auth("summary-tok")
  };
  let err = config_diff(
    State(state.clone()),
    summary_only,
    Query(DiffQuery::default()),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(err.code, ErrorCode::Forbidden);

  let view = config_diff(
    State(state.clone()),
    scoped(),
    Query(DiffQuery {
      from: Some("1h".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;
  let addrs: Vec<&str> =
    view.items.iter().map(|i| i.address.as_str()).collect();
  assert_eq!(addrs, ["service/app"]);
  assert_eq!(view.runs.len(), 1);
  assert_eq!(view.runs[0].run_id, r_app);

  // 越权与不存在统一返回相同 Forbidden。
  let check_same_forbidden = |a: ApiError, b: ApiError| {
    assert_eq!(a.code, ErrorCode::Forbidden);
    assert_eq!(a.code, b.code);
    assert_eq!(a.message, b.message);
  };
  check_same_forbidden(
    config_diff(
      State(state.clone()),
      scoped(),
      Query(DiffQuery {
        service: Some("secret-svc".into()),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0,
    config_diff(
      State(state.clone()),
      scoped(),
      Query(DiffQuery {
        service: Some("no-such-svc".into()),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0,
  );
  check_same_forbidden(
    config_diff(
      State(state.clone()),
      scoped(),
      Query(DiffQuery {
        route: Some("secret.example.test".into()),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0,
    config_diff(
      State(state.clone()),
      scoped(),
      Query(DiffQuery {
        route: Some("no-such.example.test".into()),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0,
  );
  check_same_forbidden(
    config_diff(
      State(state.clone()),
      scoped(),
      Query(DiffQuery {
        from: Some(r_secret),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0,
    config_diff(
      State(state.clone()),
      scoped(),
      Query(DiffQuery {
        from: Some("r_nonexistent_999".into()),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0,
  );
  let s_err = config_diff(
    State(state),
    scoped(),
    Query(DiffQuery {
      server: Some("s1".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(s_err.code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn long_undo_history_triggers_truncation_warning() {
  let state = test_state();
  let now = now_ms();
  let start = now - 3_600_000;
  let count = MAX_UNDO_SCAN + 5;

  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      for i in 1..=count {
        let at = start + i as i64;
        let run_id = format!("r_bulk_{i}");
        let record = json!({
          "run_id": run_id,
          "plan_id": format!("p_bulk_{i}"),
          "at_ms": at,
          "inverse_changes": [],
          "after": {},
          "summary": [],
          "non_reversible_reasons": []
        })
        .to_string();
        tx.execute(
          "INSERT INTO undo_records (run_id, plan_id, actor, at_ms, seq, record)
           VALUES (?1, ?2, 'bot', ?3, ?4, ?5)",
          params![run_id, format!("p_bulk_{i}"), at, i as i64, record],
        )
        .map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)
    })
    .await
    .unwrap();

  let view = config_diff(
    State(state),
    full_auth("reader"),
    Query(DiffQuery {
      from: Some(start.to_string()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(view.truncated);
  assert!(view.truncated_reason.is_some());
  assert!(!view.warnings.is_empty());
}
