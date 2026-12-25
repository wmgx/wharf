use serde_json::json;
use wharf_api_types::{
  plan::{Layer, PlanRequest},
  spec::Change,
};

use super::*;

pub(super) fn state() -> Arc<AppState> {
  Arc::new(AppState {
    db: crate::db::Db::memory(),
    hub: Default::default(),
    key: ed25519_dalek::SigningKey::from_bytes(&[0; 32]).into(),
    runs: Default::default(),
    locks: Default::default(),
    public_url: Some("https://wharf.example.test".into()),
    agent_image: String::new(),
    listen_port: 7700,
    data_dir: Default::default(),
    downloads: Default::default(),
    safe_mode: Default::default(),
    resumed_at: Default::default(),
    edge_syncing: Default::default(),
    cleanup_cache: Default::default(),
    core_move: Default::default(),
    armed: Default::default(),
  })
}

fn watch() -> LogWatch {
  LogWatch {
    id: "app:test:0".into(),
    project: "app".into(),
    spec: serde_json::from_value(
      json!({ "pattern": "ERROR", "min_count": 3 }),
    )
    .unwrap(),
  }
}

#[test]
fn log_window_counts_and_recovers() {
  let w = watch();
  let mut hits = Hits::default();
  let add = |hits: &mut Hits, at| {
    hits.add(
      LogHit {
        id: w.id.clone(),
        count: 1,
        at,
        lines: vec![],
      },
      at,
    )
  };
  add(&mut hits, MINUTE);
  add(&mut hits, 2 * MINUTE);
  assert_eq!(hits.value(&w, 2 * MINUTE), (-1.0, 2));
  add(&mut hits, 3 * MINUTE);
  assert_eq!(hits.value(&w, 3 * MINUTE), (0.0, 3));
  assert_eq!(hits.value(&w, 7 * MINUTE).1, 1);
  assert_eq!(hits.value(&w, 8 * MINUTE), (-f64::MAX, 0));
}

#[test]
fn invalid_regex_returns_validation_hint() {
  let mut spec: ServiceSpec = serde_json::from_value(json!({
    "source": { "image": "nginx" }, "server": "s1"
  }))
  .unwrap();
  let mut w = watch();
  w.spec.pattern = "(".into();
  w.spec.regex = true;
  spec.log_alerts.push(w.spec);
  assert!(validate(&spec, None).unwrap_err().hint.is_some());
}

#[test]
fn stopped_uses_last_finished_at_and_requires_it() {
  let now = 20 * DAY;
  let container = |days: Option<i64>| -> ContainerInfo {
    serde_json::from_value(json!({
      "service": "web", "name": "web-1", "state": "exited",
      "finished_at": days.and_then(|d| chrono::DateTime::from_timestamp_millis(now - d * DAY)),
    })).unwrap()
  };
  assert_eq!(
    stopped_issue("web", &[container(Some(8))], now)
      .unwrap()
      .level,
    IssueLevel::Info
  );
  assert!(
    stopped_issue(
      "web",
      &[container(Some(8)), container(Some(6))],
      now
    )
    .is_none()
  );
  assert!(
    stopped_issue("web", &[container(Some(8)), container(None)], now)
      .is_none()
  );
  assert!(stopped_issue("web", &[], now).is_none());
}

#[tokio::test]
async fn monitoring_only_plan_skips_deploy_but_heartbeat_changes_compose()
 {
  let state = state();
  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1", "source": { "image": "nginx:latest" },
    "ports": [{ "name": "web", "container": 80, "host": 8080 }]
  }))
  .unwrap();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    crate::world::ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.services.insert(
    "app".into(),
    ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_fixture".into(),
      spec: spec.clone(),
      host_ports: BTreeMap::from([("web".into(), 8080)]),
      import: None,
      pins: BTreeMap::from([(
        "nginx:latest".into(),
        format!("sha256:{}", "a".repeat(64)),
      )]),
      commit: None,
      version: 1,
    },
  );
  let writes = world.writes_from(&World::default());
  state
    .db
    .call(move |c| {
      for write in &writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let plan = |spec| {
    crate::planner::make_plan(
      &state,
      PlanRequest {
        changes: vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name: "app".into(),
          spec,
          adopt: None,
        }],
        ..PlanRequest::default()
      },
    )
  };
  for changed in [
    ServiceSpec {
      log_alerts: vec![watch().spec],
      ..spec.clone()
    },
    ServiceSpec {
      port_checks: BTreeMap::from([(
        "web".into(),
        PortCheckSpec::Off,
      )]),
      ..spec.clone()
    },
  ] {
    let result = plan(changed).await.unwrap();
    assert_eq!(result.plan.items.len(), 1);
    assert_eq!(result.plan.items[0].layer, Layer::Config);
    assert!(result.steps.is_empty());
  }
  let tags = |add: Vec<String>| {
    crate::planner::make_plan(
      &state,
      PlanRequest {
        changes: vec![Change::EditServiceTags {
          name: "app".into(),
          add,
          remove: vec!["unused".into()],
        }],
        ..Default::default()
      },
    )
  };
  let before = crate::snapshot::load(&state.db).await.unwrap();
  let tagged = tags(vec![" 试验 ".into()]).await.unwrap();
  assert_eq!(tagged.plan.items.len(), 1);
  assert_eq!(tagged.plan.items[0].layer, Layer::Config);
  assert!(tagged.steps.is_empty());
  let writes = tagged.writes;
  assert_eq!(writes.len(), 1);
  state
    .db
    .call(move |c| crate::db::apply_write(c, &writes[0]))
    .await
    .unwrap();
  let after = crate::snapshot::load(&state.db).await.unwrap();
  let hash = |snap: &crate::snapshot::Snapshot| {
    crate::snapshot::service_hash(
      &snap.world,
      &snap.net(&snap.world),
      "app",
      &snap.render_values(&snap.world, "app"),
      None,
    )
    .unwrap()
  };
  assert_eq!(hash(&before), hash(&after));
  assert_eq!(
    after.world.services["app"].spec.tags.iter().next().unwrap(),
    "试验"
  );
  let unchanged = tags(vec!["试验".into()]).await.unwrap();
  assert!(unchanged.plan.items.is_empty());
  assert!(unchanged.steps.is_empty());
  assert!(unchanged.writes.is_empty());
  let result = plan(ServiceSpec {
    tags: after.world.services["app"].spec.tags.clone(),
    heartbeat: Some(
      serde_json::from_value(json!({"every_mins": 10})).unwrap(),
    ),
    ..spec.clone()
  })
  .await
  .unwrap();
  assert!(result.steps.iter().any(|s| matches!(
    s.step,
    crate::planner::Step::ServiceUp { .. }
  )));
  let view = serde_json::to_string(&result.plan).unwrap();
  assert!(view.contains("WHARF_HEARTBEAT_URL"));
  assert!(!view.contains("/ping/wh_"));
  assert!(!view.contains("wharf.heartbeat"));
  let writes = result.writes;
  state
    .db
    .call(move |c| {
      for write in &writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();

  let snap = crate::snapshot::load(&state.db).await.unwrap();
  let enabled = &snap.world.services["app"].spec;
  let previous = enabled.heartbeat.as_ref().unwrap();
  let compose = |spec: &ServiceSpec| {
    heartbeat::compose(
      "services:\n  app: {image: nginx}",
      spec,
      state.public_url.as_deref(),
      true,
    )
    .unwrap()
  };
  for (every_mins, grace_mins) in [(15, 5), (10, 7)] {
    let changed = ServiceSpec {
      heartbeat: Some(
        wharf_api_types::service_checks::HeartbeatSpec {
          targeted: false,
          rotate: false,
          every_mins,
          grace_mins,
          token: String::new(),
        },
      ),
      ..enabled.clone()
    };
    let result = plan(changed).await.unwrap();
    assert_eq!(result.plan.items.len(), 1);
    assert_eq!(result.plan.items[0].layer, Layer::Config);
    assert!(result.steps.is_empty());
    let [crate::db::Write::Upsert { spec, .. }] =
      result.writes.as_slice()
    else {
      panic!("expected a service config write")
    };
    let updated: ServiceSpec =
      serde_json::from_value(spec.clone()).unwrap();
    assert_eq!(
      updated.heartbeat.as_ref().unwrap().token,
      previous.token
    );
    assert_eq!(compose(enabled), compose(&updated));
  }

  state.db.call(|c| {
    c.execute("INSERT INTO service_heartbeat_reports(service, at, ok, output) VALUES ('app', 1, 1, '')", [])
      .map_err(crate::db::sql_err)?;
    Ok(())
  }).await.unwrap();
  let mut rotate = enabled.clone();
  rotate.heartbeat.as_mut().unwrap().rotate = true;
  let rotation = plan(rotate).await.unwrap();
  assert!(
    rotation
      .plan
      .items
      .iter()
      .any(|item| item.reason.contains("轮换心跳口令"))
  );
  let writes = rotation.writes;
  let new_token: String = state
    .db
    .call(move |c| {
      for write in &writes {
        crate::db::apply_write(c, write)?;
      }
      assert_eq!(heartbeat::reports(c, "app", 5)?[0].at, 1);
      c.query_row(
        "SELECT token FROM service_heartbeats WHERE service = 'app'",
        [],
        |row| row.get(0),
      )
      .map_err(crate::db::sql_err)
    })
    .await
    .unwrap();
  assert_ne!(new_token, previous.token);
  assert!(
    !serde_json::to_string(&rotation.plan)
      .unwrap()
      .contains(&new_token)
  );

  let disabled = plan(spec).await.unwrap();
  assert!(disabled.steps.iter().any(|s| matches!(
    s.step,
    crate::planner::Step::ServiceUp { .. }
  )));
  assert!(
    !serde_json::to_string(&disabled.plan)
      .unwrap()
      .contains("WHARF_HEARTBEAT_URL")
  );
}

#[test]
fn previous_agent_report_and_service_spec_still_deserialize() {
  let report: wharf_api_types::agent::AgentReport = serde_json::from_value(json!({
    "version":"0.1.0", "hostname":"s1", "os":"linux", "arch":"arm", "data_dir":"/wharf"
  })).unwrap();
  assert!(report.log_hits.is_empty());
  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1", "source": { "image": "nginx" }
  }))
  .unwrap();
  assert!(
    spec.log_alerts.is_empty()
      && spec.port_checks.is_empty()
      && spec.heartbeat.is_none()
  );
}

#[test]
fn backfilled_log_hits_keep_the_sample_time_and_reject_other_servers()
{
  let mut memory = Memory::default();
  let w = watch();
  let hit = LogHit {
    id: w.id.clone(),
    count: 1,
    at: 20 * MINUTE,
    lines: vec![],
  };
  memory.watches.insert("s1".into(), vec![w]);
  let at = 19 * MINUTE;
  add_log_hits(&mut memory, "s2", at, vec![hit.clone()]);
  add_log_hits(&mut memory, "s1", at, vec![hit.clone()]);
  let hits = &memory.hits[&hit.id];
  assert_eq!(hits.last, Some(at));
  assert_eq!(hits.batches.len(), 1);
}

#[test]
fn unchanged_legacy_check_survives_plan_validation() {
  let mut spec: ServiceSpec = serde_json::from_value(json!({
    "source":{"image":"nginx:1"},"server":"s1",
    "log_alerts":[{"pattern":"fixture","window_mins":1441}],
  }))
  .unwrap();
  let installed = spec.clone();
  assert!(validate(&installed, Some(&installed)).is_ok());
  spec.log_alerts[0].window_mins += 1;
  assert!(validate(&spec, Some(&installed)).is_err());
}

#[tokio::test]
async fn port_deployment_grace_stays_active_with_operation_silence_off()
 {
  let _guard = rules::tests::TEST_LOCK.lock().await;
  rules::tests::reset_memory();
  let state = state();
  let now = now_ms();
  let mut snap = Snapshot::default();
  snap.applied.insert(
    "web".into(),
    serde_json::from_value(json!({
      "hash": "fixture",
      "at": chrono::DateTime::from_timestamp_millis(now).unwrap(),
    }))
    .unwrap(),
  );
  state
    .db
    .call(|c| {
      crate::db::set_setting(
        c,
        "alerts.config",
        Some(r#"{"suppress_ops":{"enabled":false}}"#),
      )
    })
    .await
    .unwrap();
  rules::ensure_loaded(&state).await;
  let guard = state
    .locks
    .acquire(crate::locks::LockSpec::apply(["web".into()]), "部署")
    .unwrap();
  guard.silence_alerts(
    [rules::op_silence::Target::Service("web".into())].into(),
    "部署".into(),
  );
  assert!(!rules::op_silence::service_busy(&state, "web"));
  assert!(deploying(&snap, "web", now + MINUTE));
  assert!(!deploying(&snap, "web", now + 2 * MINUTE));
}

#[test]
fn port_target_changes_with_server_connection_and_check() {
  let row = crate::world::World::from_rows(vec![crate::db::ResourceRow {
    kind: "service".into(), name: "web".into(),
    spec: serde_json::json!({"server":"s1", "source":{"image":"nginx"}}),
    meta: serde_json::json!({}), version: 1,
  }]).unwrap().services.remove("web").unwrap();
  let target = |server, conn, port| {
    super::port_target(
      &row,
      PortCheck {
        port,
        host: None,
        udp: None,
      },
      server,
      conn,
    )
  };
  let before = target("s1", 1, 8080);
  assert!(before != target("s2", 2, 8080));
  assert!(before != target("s1", 2, 8080));
  assert!(before != target("s1", 1, 9090));
}

#[test]
fn stopped_issue_handles_empty_timestamps_without_overflow() {
  assert!(super::stopped_issue("web", &[], 1_000).is_none());
  assert!(super::stopped_issue("web", &[], -5).is_none());
  // Compose 绑定非 127.0.0.1 内网地址时提取 host。
  let row = crate::world::World::from_rows(vec![crate::db::ResourceRow {
    kind: "service".into(),
    name: "dns".into(),
    spec: serde_json::json!({
      "server": "s1",
      "source": {
        "compose": {
          "content": "services:\n  app:\n    image: coredns\n    ports:\n      - \"10.0.0.5:5353:53/udp\"\n      - \"[::]:8080:80/tcp\"\n"
        }
      },
      "ports": [
        {"name": "dns", "container": 53, "host": 5353, "udp": true},
        {"name": "http", "container": 80, "host": 8080}
      ],
      "port_checks": {
        "dns": {"kind": "dns", "domain": "example.test"}
      }
    }),
    meta: serde_json::json!({}),
    version: 1,
  }])
  .unwrap()
  .services
  .remove("dns")
  .unwrap();
  let got: BTreeMap<_, _> = super::ports(&row).collect();
  assert_eq!(got["dns"].host.as_deref(), Some("10.0.0.5"));
  assert_eq!(got["http"].host.as_deref(), Some("::1"));
}

#[tokio::test]
async fn display_metadata_edit_is_config_only_and_keeps_deploy_hash()
{
  let state = state();
  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": { "image": "nginx:latest" },
    "ports": [{ "name": "web", "container": 80, "host": 8080 }],
    "monitor": { "path": "/health", "headers": { "X-Probe": "1" } }
  }))
  .unwrap();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    crate::world::ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.services.insert(
    "app".into(),
    ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_display".into(),
      spec: spec.clone(),
      host_ports: BTreeMap::from([("web".into(), 8080)]),
      import: None,
      pins: BTreeMap::from([(
        "nginx:latest".into(),
        format!("sha256:{}", "a".repeat(64)),
      )]),
      commit: None,
      version: 1,
    },
  );
  let writes = world.writes_from(&World::default());
  state
    .db
    .call(move |c| {
      for write in &writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();

  let before = crate::snapshot::load(&state.db).await.unwrap();
  let updated = ServiceSpec {
    display_name: Some("  主站点  ".into()),
    group: Some("  门户 ".into()),
    hidden: true,
    ..spec.clone()
  };
  // 离线状态（未连接 agent）也能命中配置快路，步骤数为 0。
  let planned = crate::planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: "app".into(),
        spec: updated,
        adopt: None,
      }],
      ..PlanRequest::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(planned.plan.items.len(), 1);
  assert_eq!(planned.plan.items[0].layer, Layer::Config);
  assert!(planned.steps.is_empty());
  let writes = planned.writes;
  assert_eq!(writes.len(), 1);
  state
    .db
    .call(move |c| crate::db::apply_write(c, &writes[0]))
    .await
    .unwrap();

  let after = crate::snapshot::load(&state.db).await.unwrap();
  let hash = |snap: &crate::snapshot::Snapshot| {
    crate::snapshot::service_hash(
      &snap.world,
      &snap.net(&snap.world),
      "app",
      &snap.render_values(&snap.world, "app"),
      None,
    )
    .unwrap()
  };
  assert_eq!(hash(&before), hash(&after));
  let before_row = &before.world.services["app"];
  let after_row = &after.world.services["app"];
  assert_eq!(after_row.spec.display_name.as_deref(), Some("主站点"));
  assert_eq!(after_row.spec.group.as_deref(), Some("门户"));
  assert!(after_row.spec.hidden);
  // config_only 在写库前（同 version）比较 current 与 desired。
  let desired_row = ServiceRow {
    version: before_row.version,
    ..after_row.clone()
  };
  assert!(config_only(before_row, &desired_row));
  assert!(!config_only(
    before_row,
    &ServiceRow {
      spec: ServiceSpec {
        stopped: true,
        ..desired_row.spec.clone()
      },
      ..desired_row.clone()
    },
  ));
  assert!(crate::crash_guard::metadata_only(
    &before_row.spec,
    &after_row.spec
  ));
  let mut warnings = Vec::new();
  let merged = crate::rollback::merge_settings(
    spec.clone(),
    &after_row.spec,
    &mut warnings,
  );
  assert_eq!(merged.display_name.as_deref(), Some("主站点"));
  assert_eq!(merged.group.as_deref(), Some("门户"));
  assert!(merged.hidden);
}

#[tokio::test]
async fn primary_domain_config_only_validation_and_route_cleanup() {
  let state = state();
  let spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": { "image": "nginx:latest" },
    "ports": [{ "name": "web", "container": 80, "host": 8080 }]
  }))
  .unwrap();
  let other_spec: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": { "image": "nginx:latest" },
    "ports": [{ "name": "web", "container": 80, "host": 8081 }]
  }))
  .unwrap();
  let gw: wharf_api_types::spec::GatewaySpec =
    serde_json::from_value(json!({
      "kind": "caddy",
      "server": "s1",
      "default": true
    }))
    .unwrap();
  let route_a: wharf_api_types::spec::RouteSpec =
    serde_json::from_value(json!({
      "hostname": "a.example.test",
      "service": "app",
      "port": "web"
    }))
    .unwrap();
  let route_z: wharf_api_types::spec::RouteSpec =
    serde_json::from_value(json!({
      "hostname": "z.example.test",
      "service": "app",
      "port": "web"
    }))
    .unwrap();

  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    crate::world::ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.gateways.insert(
    "edge".into(),
    crate::world::GatewayRow {
      spec: gw,
      version: 1,
    },
  );
  world.services.insert(
    "app".into(),
    ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_primary".into(),
      spec: spec.clone(),
      host_ports: BTreeMap::from([("web".into(), 8080)]),
      import: None,
      pins: BTreeMap::from([(
        "nginx:latest".into(),
        format!("sha256:{}", "b".repeat(64)),
      )]),
      commit: None,
      version: 1,
    },
  );
  world.services.insert(
    "other".into(),
    ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_other".into(),
      spec: other_spec,
      host_ports: BTreeMap::from([("web".into(), 8081)]),
      import: None,
      pins: Default::default(),
      commit: None,
      version: 1,
    },
  );
  world.routes.insert(
    "a.example.test".into(),
    crate::world::RouteRow {
      id: "rt_a".into(),
      spec: route_a,
      version: 1,
    },
  );
  world.routes.insert(
    "z.example.test".into(),
    crate::world::RouteRow {
      id: "rt_z".into(),
      spec: route_z.clone(),
      version: 1,
    },
  );

  let writes = world.writes_from(&World::default());
  state
    .db
    .call(move |c| {
      for write in &writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();

  // 1. 设置主域名走配置快路（0 步骤、不改部署哈希）并规范化大小写。
  let planned = crate::planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: "app".into(),
        spec: ServiceSpec {
          primary_domain: Some(" Z.Example.Test ".into()),
          ..spec.clone()
        },
        adopt: None,
      }],
      ..PlanRequest::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(planned.plan.items.len(), 1);
  assert_eq!(planned.plan.items[0].layer, Layer::Config);
  assert!(planned.steps.is_empty());
  let writes = planned.writes;
  state
    .db
    .call(move |c| {
      for write in &writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();

  let snap = crate::snapshot::load(&state.db).await.unwrap();
  let net = snap.net(&snap.world);
  assert_eq!(
    snap.world.services["app"].spec.primary_domain.as_deref(),
    Some("z.example.test")
  );
  assert!(
    crate::views::route_view(&snap, &net, "z.example.test")
      .unwrap()
      .primary
  );
  assert!(
    !crate::views::route_view(&snap, &net, "a.example.test")
      .unwrap()
      .primary
  );

  // 2. 回滚保留主域名；非法主域名（不存在或指向别的服务）被拒绝。
  let merged = crate::rollback::merge_settings(
    spec.clone(),
    &snap.world.services["app"].spec,
    &mut Vec::new(),
  );
  assert_eq!(
    merged.primary_domain.as_deref(),
    Some("z.example.test")
  );

  let mut invalid = snap.world.clone();
  invalid
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "other".into(),
      spec: ServiceSpec {
        primary_domain: Some("z.example.test".into()),
        ..invalid.services["other"].spec.clone()
      },
      adopt: None,
    }])
    .unwrap();
  assert!(invalid.validate().is_err());

  // 3. 删除主域名路由或把主域名改指别的服务时，自动清空原服务的 primary_domain。
  let mut removed = snap.world.clone();
  removed
    .apply_changes(&[Change::RemoveRoute {
      hostname: "z.example.test".into(),
    }])
    .unwrap();
  removed.validate().unwrap();
  assert_eq!(removed.services["app"].spec.primary_domain, None);

  let mut retargeted = snap.world.clone();
  retargeted
    .apply_changes(&[Change::UpsertRoute {
      spec: wharf_api_types::spec::RouteSpec {
        service: "other".into(),
        ..route_z
      },
      basic_auth: None,
      sso_account: None,
    }])
    .unwrap();
  retargeted.validate().unwrap();
  assert_eq!(retargeted.services["app"].spec.primary_domain, None);

  // 4. 多域名服务引用 SELF_DOMAIN 时优先解析到主域名，且改主域名不走 config_only。
  let mut self_ref_world = snap.world.clone();
  let app_row = self_ref_world.services.get_mut("app").unwrap();
  app_row.spec.self_refs = true;
  app_row
    .spec
    .env
    .insert("PUBLIC_HOST".into(), "[[SELF_DOMAIN]]".into());
  let (yaml, _) = crate::snapshot::service_resolved(
    &self_ref_world,
    &net,
    "app",
    &BTreeMap::new(),
  )
  .unwrap();
  assert!(yaml.contains("z.example.test"));
  let before_self = self_ref_world.services["app"].clone();
  let mut after_self = before_self.clone();
  after_self.spec.primary_domain = Some("a.example.test".into());
  assert!(!config_only(&before_self, &after_self));
}
