//! C1 返工回归测试：截断还原、部署兜底边界、路由迁出/空计划隔离与晚于窗口结束的任务过滤。

use super::*;
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  spec::{Change, RouteSpec, ServiceSpec},
};

use crate::{rules::tests::test_state, undo::Content};

use super::tests::{
  apply_changes, full_auth, scoped_read_auth, seed_server,
  stopped_service,
};

fn service_content(spec: ServiceSpec) -> Content {
  Content::Service {
    spec: Box::new(spec),
    pins: BTreeMap::new(),
    commit: None,
  }
}

fn undo_record_json(
  run_id: &str,
  plan_id: &str,
  at_ms: i64,
  inverse_changes: Vec<Change>,
  after: BTreeMap<String, Option<Content>>,
  scope_services: Option<Vec<&str>>,
) -> String {
  json!({
    "run_id": run_id,
    "plan_id": plan_id,
    "actor": "bot",
    "at_ms": at_ms,
    "inverse_changes": inverse_changes,
    "after": after,
    "scope_services": scope_services,
    "summary": [],
    "non_reversible_reasons": []
  })
  .to_string()
}

#[tokio::test]
async fn truncated_undo_history_marks_dropped_gap_as_no_history() {
  let state = test_state();
  let now = now_ms();
  let start = now - 3_600_000;
  let count = MAX_UNDO_SCAN + 5;

  let v0 = stopped_service("s1", "fixture:0", BTreeMap::new());
  let v1 = stopped_service("s1", "fixture:1", BTreeMap::new());
  let v2 = stopped_service("s1", "fixture:2", BTreeMap::new());

  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let spec_v0 = serde_json::to_string(&v0).unwrap();
      let spec_v2 = serde_json::to_string(&v2).unwrap();
      tx.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'app', ?1, '{\"instance_id\":\"inst_t\"}', 3, ?2, ?3)",
        params![spec_v2, start - 10_000, start + count as i64],
      )
      .map_err(sql_err)?;
      // 长期未改对象：updated_at <= start，截断时仍应判为未变，不得误报 no_history。
      tx.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'stable', ?1, '{\"instance_id\":\"inst_s\"}', 1, ?2, ?2)",
        params![spec_v0, start - 86_400_000],
      )
      .map_err(sql_err)?;
      // 仅在截断丢弃区内改过的对象：updated_at > start，仍须标 no_history。
      tx.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'dropped_only', ?1, '{\"instance_id\":\"inst_d\"}', 2, ?2, ?3)",
        params![spec_v2, start - 10_000, start + 2],
      )
      .map_err(sql_err)?;

      for i in 1..=count {
        let at = start + i as i64;
        let run_id = format!("r_tr_{i}");
        let plan_id = format!("p_tr_{i}");
        // seq=1（落入截断丢弃区）把 app 从 v0 改到 v1；seq=count（不在 floor）从 v1 改到 v2。
        let record = if i == 1 {
          undo_record_json(
            &run_id,
            &plan_id,
            at,
            vec![Change::UpsertService {
              name: "app".into(),
              spec: v0.clone(),
              no_defaults: true,
              adopt: None,
              pins: None,
              commit: None,
              migrate: None,
            }],
            BTreeMap::from([(
              "service/app".into(),
              Some(service_content(v1.clone())),
            )]),
            Some(vec!["app"]),
          )
        } else if i == count {
          undo_record_json(
            &run_id,
            &plan_id,
            at,
            vec![Change::UpsertService {
              name: "app".into(),
              spec: v1.clone(),
              no_defaults: true,
              adopt: None,
              pins: None,
              commit: None,
              migrate: None,
            }],
            BTreeMap::from([(
              "service/app".into(),
              Some(service_content(v2.clone())),
            )]),
            Some(vec!["app"]),
          )
        } else {
          undo_record_json(
            &run_id,
            &plan_id,
            at,
            Vec::new(),
            BTreeMap::new(),
            None,
          )
        };
        tx.execute(
          "INSERT INTO undo_records (run_id, plan_id, actor, at_ms, seq, record)
           VALUES (?1, ?2, 'bot', ?3, ?4, ?5)",
          params![run_id, plan_id, at, i as i64, record],
        )
        .map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)
    })
    .await
    .unwrap();

  // from -> now：app 与 dropped_only 标 no_history，长期未改的 stable 判为未变（不出现）。
  let to_now = config_diff(
    State(state.clone()),
    full_auth("reader"),
    Query(DiffQuery {
      from: Some(start.to_string()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(to_now.truncated);
  let by_addr: BTreeMap<&str, &DiffItem> = to_now
    .items
    .iter()
    .map(|i| (i.address.as_str(), i))
    .collect();
  assert!(!by_addr.contains_key("service/stable"));
  assert_eq!(by_addr["service/app"].status, DiffStatus::NoHistory);
  assert_eq!(
    by_addr["service/dropped_only"].status,
    DiffStatus::NoHistory
  );

  // from -> 截断区内的 to：同样必须标 no_history，绝不误判“无变化”。
  let in_gap = config_diff(
    State(state),
    full_auth("reader"),
    Query(DiffQuery {
      from: Some(start.to_string()),
      to: Some((start + 3).to_string()),
      service: Some("app".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(in_gap.truncated);
  assert_eq!(in_gap.items.len(), 1);
  assert_eq!(in_gap.items[0].status, DiffStatus::NoHistory);
}

#[tokio::test]
async fn deployment_fallback_rejects_null_instance_newer_undo_and_older_dep()
 {
  let state = test_state();
  let t0 = now_ms() - 3_600_000;
  let t_old = t0 - 900_000;
  let t_mid = t0 - 300_000;
  let t_after = t0 + 300_000;

  let v1 = stopped_service("s1", "fixture:1", BTreeMap::new());
  let v2 = stopped_service("s1", "fixture:2", BTreeMap::new());
  let v3 = stopped_service("s1", "fixture:3", BTreeMap::new());

  state
    .db
    .call(move |c| {
      let s1 = serde_json::to_string(&v1).unwrap();
      let s3 = serde_json::to_string(&v3).unwrap();

      // 1) 同名重建遗留的 instance_id IS NULL 部署，不能混入当前实例。
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'null_inst', ?1, '{\"instance_id\":\"inst_new\"}', 2, ?2, ?3)",
        params![s3, t_mid, t_after],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
         VALUES ('null_inst', 's1', 'r_old_del', 'h', '', '[]', ?1, ?2, NULL, 1)",
        params![t_mid, s1],
      )
      .map_err(sql_err)?;

      // 2) 部署 #1 后又有 apply 写入 undo #2(v2)，锚点后直接改库为 v3：不得回退到更旧的部署 #1(v1)。
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'newer_undo', ?1, '{\"instance_id\":\"inst_u\"}', 3, ?2, ?3)",
        params![s3, t_old, t_after],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
         VALUES ('newer_undo', 's1', 'r_dep1', 'h', '', '[]', ?1, ?2, 'inst_u', 1)",
        params![t_old, s1],
      )
      .map_err(sql_err)?;
      let undo_rec = undo_record_json(
        "r_u2",
        "p_u2",
        t_mid,
        vec![Change::UpsertService {
          name: "newer_undo".into(),
          spec: v1.clone(),
          no_defaults: true,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        BTreeMap::from([(
          "service/newer_undo".into(),
          Some(service_content(v2.clone())),
        )]),
        Some(vec!["newer_undo"]),
      );
      c.execute(
        "INSERT INTO undo_records (run_id, plan_id, actor, at_ms, seq, record)
         VALUES ('r_u2', 'p_u2', 'bot', ?1, 1, ?2)",
        params![t_mid, undo_rec],
      )
      .map_err(sql_err)?;

      // 3) 部署快照早于当前服务实例 created_at：必须标 no_history。
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'older_dep', ?1, '{\"instance_id\":\"inst_o\"}', 2, ?2, ?3)",
        params![s3, t_mid, t_after],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
         VALUES ('older_dep', 's1', 'r_dep_old', 'h', '', '[]', ?1, ?2, 'inst_o', 1)",
        params![t_old, s1],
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
  for addr in [
    "service/null_inst",
    "service/newer_undo",
    "service/older_dep",
  ] {
    assert_eq!(
      by_addr[addr].status,
      DiffStatus::NoHistory,
      "expected no_history for {addr}"
    );
  }
}

#[tokio::test]
async fn scoped_token_hides_moved_route_from_runs_and_rejects_empty_plan_runs()
 {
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

  let now = now_ms();
  let t0 = now - 40_000;
  let t1 = now - 30_000;
  let t2 = now - 20_000;
  let t3 = now - 10_000;
  let route_app: RouteSpec = serde_json::from_value(json!({
    "hostname": "shared.example.test",
    "service": "app"
  }))
  .unwrap();
  let route_secret: RouteSpec = serde_json::from_value(json!({
    "hostname": "shared.example.test",
    "service": "secret-svc"
  }))
  .unwrap();
  let app_v2 = stopped_service("s1", "fixture:2", BTreeMap::new());

  state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE undo_records SET at_ms = ?1, record = json_set(record, '$.at_ms', ?1) WHERE run_id = ?2",
        params![t0, r_app],
      )
      .map_err(sql_err)?;
      c.execute(
        "UPDATE runs SET started_at = ?1 WHERE id = ?2",
        params![t0, r_app],
      )
      .map_err(sql_err)?;
      let cur_route_spec = serde_json::to_string(&route_secret).unwrap();
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('route', 'shared.example.test', ?1, '{}', 2, ?2, ?3)",
        params![cur_route_spec, t1, t3],
      )
      .map_err(sql_err)?;

      // r_route_only：仅修改了当时指向 app 的路由；后来该路由被改指 secret-svc。
      let u1 = undo_record_json(
        "r_route_only",
        "p_route_only",
        t1,
        vec![Change::RemoveRoute {
          hostname: "shared.example.test".into(),
        }],
        BTreeMap::from([(
          "route/shared.example.test".into(),
          Some(Content::Route(Box::new(route_app.clone()))),
        )]),
        Some(vec!["app"]),
      );
      c.execute(
        "INSERT INTO undo_records (run_id, plan_id, actor, at_ms, seq, record)
         VALUES ('r_route_only', 'p_route_only', 'ops', ?1, 100, ?2)",
        params![t1, u1],
      )
      .map_err(sql_err)?;
      let run_body = |rid: &str, pid: &str, at: i64| {
        let body = json!({
          "run_id": rid,
          "plan_id": pid,
          "status": "succeeded",
          "started_at": to_time(at),
          "steps": [],
          "actor": "ops"
        })
        .to_string();
        assert!(serde_json::from_str::<StoredRunBody>(&body).is_ok());
        body
      };
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, actor)
         VALUES ('r_route_only', 'p_route_only', 'succeeded', ?1, ?2, 'ops')",
        params![run_body("r_route_only", "p_route_only", t1), t1],
      )
      .map_err(sql_err)?;

      // r_mixed：同时改了 service/app 与 route/shared.example.test；返回时应只留 service/app。
      let u_mixed = undo_record_json(
        "r_mixed",
        "p_mixed",
        t2,
        vec![],
        BTreeMap::from([
          (
            "service/app".into(),
            Some(service_content(app_v2.clone())),
          ),
          (
            "route/shared.example.test".into(),
            Some(Content::Route(Box::new(route_app.clone()))),
          ),
        ]),
        Some(vec!["app"]),
      );
      c.execute(
        "INSERT INTO undo_records (run_id, plan_id, actor, at_ms, seq, record)
         VALUES ('r_mixed', 'p_mixed', 'ops', ?1, 101, ?2)",
        params![t2, u_mixed],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, actor)
         VALUES ('r_mixed', 'p_mixed', 'succeeded', ?1, ?2, 'ops')",
        params![run_body("r_mixed", "p_mixed", t2), t2],
      )
      .map_err(sql_err)?;

      // r_move：把路由改指 secret-svc。
      let u2 = undo_record_json(
        "r_move",
        "p_move",
        t3,
        vec![Change::UpsertRoute {
          spec: route_app,
          basic_auth: None,
          sso_account: None,
        }],
        BTreeMap::from([(
          "route/shared.example.test".into(),
          Some(Content::Route(Box::new(route_secret))),
        )]),
        Some(vec!["app", "secret-svc"]),
      );
      c.execute(
        "INSERT INTO undo_records (run_id, plan_id, actor, at_ms, seq, record)
         VALUES ('r_move', 'p_move', 'admin', ?1, 102, ?2)",
        params![t3, u2],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, actor)
         VALUES ('r_move', 'p_move', 'succeeded', ?1, ?2, 'admin')",
        params![run_body("r_move", "p_move", t3), t3],
      )
      .map_err(sql_err)?;

      // r_empty：空计划执行记录（items 为空且无 service_action），对受限令牌必须不可见。
      let empty_plan_body = json!({
        "plan_id": "p_empty",
        "status": "applied",
        "created_at": to_time(t2),
        "expires_at": to_time(t2),
        "base_versions": {},
        "items": [],
        "needs_confirm": [],
        "note": "内部空计划敏感备注"
      })
      .to_string();
      assert!(
        serde_json::from_str::<StoredPlanLite>(&empty_plan_body)
          .is_ok()
      );
      c.execute(
        "INSERT INTO plans (id, status, body, steps, writes, created_at, expires_at)
         VALUES ('p_empty', 'applied', ?1, '[]', '[]', ?2, ?2)",
        params![empty_plan_body, t2],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, actor)
         VALUES ('r_empty', 'p_empty', 'succeeded', ?1, ?2, 'admin')",
        params![run_body("r_empty", "p_empty", t2), t2],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let scoped = || scoped_read_auth("scoped-tok", &["app"]);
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

  let serialized = serde_json::to_string(&view).unwrap();
  assert!(
    !serialized.contains("shared.example.test"),
    "leaked moved route: {serialized}"
  );
  assert!(
    !serialized.contains("r_route_only"),
    "leaked moved-route-only run: {serialized}"
  );
  assert!(
    !serialized.contains("r_move"),
    "leaked out-of-scope move run: {serialized}"
  );
  assert!(
    !serialized.contains("r_empty"),
    "leaked empty-plan run: {serialized}"
  );
  assert!(
    !serialized.contains("内部空计划敏感备注"),
    "leaked empty-plan note: {serialized}"
  );
  let mixed_run = view
    .runs
    .iter()
    .find(|r| r.run_id == "r_mixed")
    .expect("r_mixed should remain visible for service/app");
  assert_eq!(mixed_run.addresses, ["service/app"]);

  // 空计划执行编号作为锚点时，返回与不存在编号一致的 Forbidden。
  let err_empty = config_diff(
    State(state.clone()),
    scoped(),
    Query(DiffQuery {
      from: Some("r_empty".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err()
  .0;
  let err_missing = config_diff(
    State(state),
    scoped(),
    Query(DiffQuery {
      from: Some("r_does_not_exist".into()),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(err_empty.code, ErrorCode::Forbidden);
  assert_eq!(err_empty.message, err_missing.message);
}

#[tokio::test]
async fn task_created_after_window_end_not_reported_as_no_history() {
  let state = test_state();
  let now = now_ms();
  let t_from = now - 48 * 3_600_000;
  let t_to = now - 24 * 3_600_000;
  let t_new_task = now - 3_600_000;

  state
    .db
    .call(move |c| {
      let task_spec = json!({
        "server": "s1",
        "schedule": "0 3 * * *",
        "kind": "exec",
        "service": "app",
        "command": "echo hi"
      })
      .to_string();
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at)
         VALUES ('recent_task', ?1, ?2, ?2)",
        params![task_spec, t_new_task],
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
      from: Some(t_from.to_string()),
      to: Some(t_to.to_string()),
      ..Default::default()
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(
    !view.items.iter().any(|i| i.address == "task/recent_task"),
    "task created after to.at_ms should not produce no_history"
  );
}
