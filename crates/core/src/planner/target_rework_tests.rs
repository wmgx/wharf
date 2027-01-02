use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  agent::AgentOp,
  plan::{ApplyRequest, PlanRequest, RunStatus},
  spec::{Change, Fleet, ServiceDefaults},
};

use crate::{
  apply,
  db::{self, Write},
  planner::{
    self, Builder,
    target::{TargetAddr, TargetContext, TargetKind},
    target_closure::compute_closure,
    target_guard::RuntimeAllowed,
    target_tests::{
      admin_auth, expect_err, running_project, seed_world,
      server_row, service_hash, service_row, wait_run,
    },
  },
  snapshot,
  state::AppState,
  world::{GatewayRow, RouteRow, World},
};

fn caddy_gw(server: &str, default: bool) -> GatewayRow {
  GatewayRow {
    spec: serde_json::from_value(json!({
      "kind": "caddy", "server": server, "default": default
    }))
    .unwrap(),
    version: 1,
  }
}

async fn read_service_row(
  state: &AppState,
  name: &str,
) -> (String, String, u64) {
  let name = name.to_string();
  state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT spec, meta, version FROM resources WHERE kind='service' AND name=?1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
      )
      .map_err(db::sql_err)
    })
    .await
    .unwrap()
}

fn mock_basic_agent(state: &AppState, srv: &str) {
  let digest = format!("sha256:{}", "a".repeat(64));
  let name = srv.to_string();
  state.hub.mock_agent(srv, false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::Probe { targets } => {
      Ok(json!(vec![true; targets.len()]))
    }
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    other => panic!("{name} 意外请求：{other:?}"),
  });
}

fn mock_s1_s2(state: &AppState) {
  mock_basic_agent(state, "s1");
  mock_basic_agent(state, "s2");
}

#[tokio::test]
async fn target_closure_by_service_ref_without_links() {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  world.gateways.insert("gw".into(), caddy_gw("s1", true));
  seed_world(&state, &world).await;

  mock_basic_agent(&state, "s1");

  // 不写 links，仅靠 [[@db.pg]] 端口引用触发闭包。
  let fleet: Fleet = serde_json::from_value(json!({
    "servers": { "s1": { "private_addr": { "ip": "100.64.0.1", "network": "tailscale" }, "public_ip": "203.0.113.10" } },
    "gateways": { "gw": { "kind": "caddy", "server": "s1", "default": true } },
    "services": {
      "db": { "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "pg", "container": 5432, "host": 20101 }] },
      "app": { "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20102 }], "env": { "DB_ADDR": "[[@db.pg]]" } },
      "unrelated": { "server": "s1", "source": { "image": "fixture:1" } }
    },
    "routes": [{ "hostname": "app.example.test", "service": "app", "port": "http", "gateway": "gw", "dns": "manual" }]
  }))
  .unwrap();

  let planned = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(fleet),
      no_defaults: true,
      targets: vec!["route/app.example.test".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();

  let db_item = planned
    .plan
    .items
    .iter()
    .find(|i| i.address == "service/db")
    .expect("仅靠 [[@db.pg]] 应自动带入 service/db");
  assert!(
    db_item
      .auto_included_reason
      .as_deref()
      .is_some_and(|r| r.contains("引用")),
    "原因应说明引用关系：{:?}",
    db_item.auto_included_reason
  );
  assert!(
    !planned
      .plan
      .items
      .iter()
      .any(|i| i.address == "service/unrelated")
  );
}

#[tokio::test]
async fn no_defaults_with_target_leaves_unselected_service_untouched_in_db()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1"), None));
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  let mut other = service_row(
    "other",
    json!({
      "server": "s1", "source": { "image": "fixture:1" },
      "timezone": "Asia/Shanghai", "limits": { "memory_mb": 256 }
    }),
    &[],
  );
  other.frozen_defaults = serde_json::from_value::<ServiceDefaults>(
    json!({ "timezone": "Asia/Shanghai", "limits": { "memory_mb": 256 } }),
  )
  .unwrap();
  world.services.insert("other".into(), other);
  seed_world(&state, &world).await;

  let before = read_service_row(&state, "other").await;
  assert!(before.1.contains("frozen_defaults"));

  let digest = format!("sha256:{}", "a".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    AgentOp::ProjectUp(up) => Ok(json!({
      "containers": [{ "service": up.project, "name": format!("{}-1", up.project), "state": "running" }],
      "images": [], "warnings": [], "retired": []
    })),
    other => panic!("意外请求：{other:?}"),
  });

  let fleet: Fleet = serde_json::from_value(json!({
    "servers": { "s1": { "private_addr": { "ip": "100.64.0.1", "network": "tailscale" } } },
    "services": {
      "app": { "server": "s1", "source": { "image": "fixture:1" }, "env": { "UPDATED": "1" } },
      "other": { "server": "s1", "source": { "image": "fixture:1" }, "timezone": "Asia/Shanghai", "limits": { "memory_mb": 256 } }
    }
  }))
  .unwrap();

  let planned = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(fleet),
      no_defaults: true,
      targets: vec!["service/app".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(!planned.writes.iter().any(|w| matches!(
    w,
    Write::Upsert { name, .. } | Write::Delete { name, .. } if name == "other"
  )));

  planner::save(&state, &planned).await.unwrap();
  let auth = admin_auth();
  let resp = apply::start(
    state.clone(),
    ApplyRequest {
      plan_id: planned.plan.plan_id.clone(),
      confirm: vec![],
      skip_snapshot: true,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &auth.perms,
    Some((&auth, "127.0.0.1".into())),
  )
  .await
  .unwrap();
  let run = wait_run(&state, &resp.run_id).await;
  assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);

  let after = read_service_row(&state, "other").await;
  assert_eq!(after.0, before.0, "未选中服务 spec 应完全不变");
  assert_eq!(after.1, before.1, "未选中服务 meta 应完全不变");
  assert_eq!(after.2, before.2, "未选中服务 version 应完全不变");

  // 验证 finalize 总检查会拒绝闭包外的异常写库。
  let snap = snapshot::load(&state.db).await.unwrap();
  let mut desired = snap.world.clone();
  let mut req = PlanRequest {
    targets: vec!["service/app".into()],
    ..Default::default()
  };
  let (mut sec, mut sso) = (BTreeMap::new(), BTreeMap::new());
  let ctx = TargetContext::prepare(
    &snap,
    &snap.world,
    &mut desired,
    &mut req,
    &mut sec,
    &mut sso,
  )
  .unwrap()
  .unwrap();
  let stray_write = vec![Write::Upsert {
    kind: "service".into(),
    name: "other".into(),
    spec: json!({}),
    meta: json!({}),
  }];
  let err = ctx
    .verify_pruned_invariants(
      &snap,
      (&snap.world, &desired),
      &stray_write,
      &Builder::default(),
      &RuntimeAllowed::default(),
    )
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::Internal);
}

#[tokio::test]
async fn target_migration_auto_includes_hash_changed_downstream_and_impact_scope()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  world
    .servers
    .insert("s2".into(), server_row(Some("100.64.0.2"), None));
  world.gateways.insert("gw".into(), caddy_gw("s1", true));
  world.services.insert(
    "db".into(),
    service_row(
      "db",
      json!({ "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "pg", "container": 5432, "host": 20201 }] }),
      &[("pg", 20201)],
    ),
  );
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({
        "server": "s1", "source": { "image": "fixture:1" },
        "ports": [{ "name": "http", "container": 8080, "host": 20202 }],
        "env": { "DB_URL": "[[@db.pg]]" }
      }),
      &[("http", 20202)],
    ),
  );
  world.services.insert(
    "drifted".into(),
    service_row(
      "drifted",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  world.routes.insert(
    "app.example.test".into(),
    RouteRow {
      id: "rt_app".into(),
      spec: serde_json::from_value(json!({
        "hostname": "app.example.test", "service": "app", "port": "http", "gateway": "gw", "dns": "manual"
      }))
      .unwrap(),
      version: 1,
    },
  );
  seed_world(&state, &world).await;

  let snap = snapshot::load(&state.db).await.unwrap();
  let db_hash = service_hash(&snap, "db");
  let app_hash = service_hash(&snap, "app");
  let gw_render = snapshot::gateway_render(
    &snap.world,
    &snap.net(&snap.world),
    "gw",
  )
  .unwrap();
  let digest = format!("sha256:{}", "a".repeat(64));
  let digest_s2 = digest.clone();

  // s1 故意不返回 drifted，制造无关服务的运行态漂移。
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([
      running_project("db", &db_hash),
      running_project("app", &app_hash),
      {
        "project": "wharf-gw-gw", "hash": gw_render.compose_hash, "config_hash": gw_render.config_hash,
        "containers": [{ "service": "caddy", "name": "gw-1", "state": "running", "status": "Up", "image": "caddy:2" }]
      }
    ])),
    AgentOp::Probe { targets } => {
      Ok(json!(vec![true; targets.len()]))
    }
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    other => panic!("s1 意外请求：{other:?}"),
  });
  state.hub.mock_agent("s2", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::Probe { targets } => {
      Ok(json!(vec![true; targets.len()]))
    }
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest_s2}]))
    }
    other => panic!("s2 意外请求：{other:?}"),
  });

  let mut moved = snap.world.services["db"].spec.clone();
  moved.server = "s2".into();
  let planned = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        name: "db".into(),
        spec: moved,
        no_defaults: true,
        adopt: None,
        pins: None,
        commit: None,
        migrate: None,
      }],
      targets: vec!["service/db".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();

  let app_item = planned
    .plan
    .items
    .iter()
    .find(|i| i.address == "service/app")
    .expect("引用 [[@db.pg]] 的 app 应因哈希变化被自动带入");
  assert_eq!(
    app_item.auto_included_reason.as_deref(),
    Some("引用了 service/db，配置随之变化")
  );
  assert!(
    !planned
      .plan
      .items
      .iter()
      .any(|i| i.address == "service/drifted")
  );
  assert!(!planned.writes.iter().any(|w| matches!(
    w,
    Write::Upsert { name, .. } | Write::Delete { name, .. } if name == "app" || name == "drifted"
  )));

  let scope =
    planned.plan.impact_scope.as_ref().expect("应包含影响范围");
  assert_eq!(scope.disrupted_services, vec!["app", "db"]);
  assert!(
    scope
      .affected_domains
      .contains(&"app.example.test".to_string())
  );
  assert!(scope.downstream_services.contains(&"app".to_string()));
}

#[tokio::test]
async fn target_default_gateway_switch_and_frpc_delete_closure() {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  world.servers.insert(
    "s2".into(),
    server_row(Some("100.64.0.2"), Some("203.0.113.20")),
  );
  world.gateways.insert("gw1".into(), caddy_gw("s1", true));
  world.gateways.insert("gw2".into(), caddy_gw("s2", false));
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({ "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20301 }] }),
      &[("http", 20301)],
    ),
  );
  seed_world(&state, &world).await;

  mock_s1_s2(&state);

  let fleet: Fleet = serde_json::from_value(json!({
    "servers": {
      "s1": { "private_addr": { "ip": "100.64.0.1", "network": "tailscale" }, "public_ip": "203.0.113.10" },
      "s2": { "private_addr": { "ip": "100.64.0.2", "network": "tailscale" }, "public_ip": "203.0.113.20" }
    },
    "gateways": {
      "gw1": { "kind": "caddy", "server": "s1", "default": false },
      "gw2": { "kind": "caddy", "server": "s2", "default": true }
    },
    "services": {
      "app": { "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20301 }] }
    },
    "routes": [{ "hostname": "app.example.test", "service": "app", "port": "http", "dns": "manual" }]
  }))
  .unwrap();

  let gw_plan = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(fleet.clone()),
      no_defaults: true,
      targets: vec!["gateway/gw2".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let gw1_item = gw_plan
    .plan
    .items
    .iter()
    .find(|i| i.address == "gateway/gw1")
    .expect("切换默认网关时应自动带入原默认网关 gw1");
  assert!(
    gw1_item
      .auto_included_reason
      .as_deref()
      .is_some_and(|r| r.contains("默认网关"))
  );

  let route_plan = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(fleet),
      no_defaults: true,
      targets: vec!["route/app.example.test".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let addrs: BTreeSet<&str> = route_plan
    .plan
    .items
    .iter()
    .map(|i| i.address.as_str())
    .collect();
  assert!(
    addrs.contains("gateway/gw2") && addrs.contains("gateway/gw1")
  );

  // 验证删服务时同步解绑 gateway.frpc.udp_ports 也被纳入闭包。
  let mut cur = World::default();
  cur.services.insert(
    "udp_svc".into(),
    service_row(
      "udp_svc",
      json!({ "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "wg", "container": 51820, "host": 20500, "udp": true }] }),
      &[("wg", 20500)],
    ),
  );
  cur.gateways.insert(
    "gw1".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy", "server": "s1", "default": true,
        "frpc": { "udp_ports": { "udp_svc": ["wg"] } }
      }))
      .unwrap(),
      version: 1,
    },
  );
  let mut desired_full = cur.clone();
  desired_full.services.remove("udp_svc");
  desired_full.gateways.get_mut("gw1").unwrap().spec.frpc = None;
  let closure = compute_closure(
    &cur,
    &desired_full,
    &[TargetAddr::new(TargetKind::Service, "udp_svc")],
  );
  assert!(
    closure
      .contains_key(&TargetAddr::new(TargetKind::Gateway, "gw1"))
  );
}

#[tokio::test]
async fn target_cannot_run_alone_returns_clear_error_and_companion_target_hint()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1"), None));
  world
    .servers
    .insert("s2".into(), server_row(Some("100.64.0.2"), None));
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({ "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20401 }] }),
      &[("http", 20401)],
    ),
  );
  world.services.insert(
    "occupant".into(),
    service_row(
      "occupant",
      json!({ "server": "s2", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20401 }] }),
      &[("http", 20401)],
    ),
  );
  world.services.insert(
    "owner".into(),
    service_row(
      "owner",
      json!({ "server": "s1", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/data" }] }),
      &[],
    ),
  );
  world.services.insert(
    "consumer".into(),
    service_row(
      "consumer",
      json!({ "server": "s1", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/mnt/data", "from_service": "owner:data" }] }),
      &[],
    ),
  );
  seed_world(&state, &world).await;

  mock_s1_s2(&state);

  // 1. 端口冲突：只选 service/app 会与未选中的 occupant 冲突，兜底给出 --target service/occupant。
  let conflict_fleet: Fleet = serde_json::from_value(json!({
    "servers": {
      "s1": { "private_addr": { "ip": "100.64.0.1", "network": "tailscale" } },
      "s2": { "private_addr": { "ip": "100.64.0.2", "network": "tailscale" } }
    },
    "services": {
      "app": { "server": "s2", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20401 }] },
      "owner": { "server": "s1", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/data" }] },
      "consumer": { "server": "s1", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/mnt/data", "from_service": "owner:data" }] }
    }
  }))
  .unwrap();
  let err = expect_err(
    planner::make_plan(
      &state,
      PlanRequest {
        fleet: Some(conflict_fleet),
        no_defaults: true,
        targets: vec!["service/app".into()],
        ..Default::default()
      },
    )
    .await,
  );
  assert_eq!(err.code, ErrorCode::InvalidInput);
  assert!(err.message.contains("不能单独执行"), "{}", err.message);
  assert!(
    !err.message.contains("同时占用")
      && !err.message.contains("被多个服务使用"),
    "不应透出原始校验错误：{}",
    err.message
  );
  assert!(
    err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("--target service/occupant")),
    "hint 应给出 --target service/occupant：{:?}",
    err.hint
  );

  // 2. 仅迁移共享卷拥有者但未同步迁移 consumer：兜底提示加上 --target service/consumer。
  let mut moved_owner = world.services["owner"].spec.clone();
  moved_owner.server = "s2".into();
  let vol_err = expect_err(
    planner::make_plan(
      &state,
      PlanRequest {
        changes: vec![Change::UpsertService {
          name: "owner".into(),
          spec: moved_owner,
          no_defaults: true,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        targets: vec!["service/owner".into()],
        ..Default::default()
      },
    )
    .await,
  );
  assert_eq!(vol_err.code, ErrorCode::InvalidInput);
  assert!(vol_err.message.contains("不能单独执行"));
  assert!(!vol_err.message.contains("不在同一台机器"));
  assert!(
    vol_err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("--target service/consumer")),
    "hint={:?}",
    vol_err.hint
  );

  // 3. 完整意图中 owner 与 consumer 同步迁往 s2：--target service/owner 自动带入 consumer 并成功出计划。
  let co_move_fleet: Fleet = serde_json::from_value(json!({
    "servers": {
      "s1": { "private_addr": { "ip": "100.64.0.1", "network": "tailscale" } },
      "s2": { "private_addr": { "ip": "100.64.0.2", "network": "tailscale" } }
    },
    "services": {
      "app": { "server": "s1", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20401 }] },
      "occupant": { "server": "s2", "source": { "image": "fixture:1" }, "ports": [{ "name": "http", "container": 8080, "host": 20401 }] },
      "owner": { "server": "s2", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/data" }] },
      "consumer": { "server": "s2", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/mnt/data", "from_service": "owner:data" }] }
    }
  }))
  .unwrap();
  let ok_plan = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(co_move_fleet),
      no_defaults: true,
      targets: vec!["service/owner".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let consumer_item = ok_plan
    .plan
    .items
    .iter()
    .find(|i| i.address == "service/consumer")
    .expect("同步迁机的共享卷消费者应自动带入");
  assert!(
    consumer_item
      .auto_included_reason
      .as_deref()
      .is_some_and(|r| r.contains("共享卷"))
  );
}

#[tokio::test]
async fn unrelated_pending_migration_on_offline_server_does_not_block_target_plan()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1"), None));
  world
    .servers
    .insert("s_off".into(), server_row(Some("100.64.0.9"), None));
  world
    .servers
    .insert("s_dst".into(), server_row(Some("100.64.0.10"), None));
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  world.services.insert(
    "migrating".into(),
    service_row(
      "migrating",
      json!({ "server": "s_dst", "source": { "image": "fixture:1" }, "volumes": [{ "name": "data", "target": "/data" }] }),
      &[],
    ),
  );
  seed_world(&state, &world).await;

  // 给无关服务 migrating 注入未完成迁移记录，且源机 s_off 与目标机 s_dst 均离线（无 mock agent）。
  state
    .db
    .call(|c| {
      let payload = serde_json::to_string(&json!({
        "service": "migrating", "from": "s_off", "to": "s_dst", "has_managed_data": true
      }))
      .map_err(db::json_err)?;
      c.execute(
        "INSERT INTO pending_steps (kind,target_key,run_id,plan_id,instance_id,phase,payload,updated_at)
         VALUES ('migrate','migrating','r_old','p_old','svc_migrating','pending',?1,?2)",
        rusqlite::params![payload, db::now_ms()],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  mock_basic_agent(&state, "s1");

  let planned = planner::make_plan(
    &state,
    PlanRequest {
      targets: vec!["service/app".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(
    planned
      .plan
      .items
      .iter()
      .all(|i| i.address == "service/app"),
    "无关未完成迁移与离线机器不得阻塞或混入目标计划：{:?}",
    planned.plan.items
  );
}
