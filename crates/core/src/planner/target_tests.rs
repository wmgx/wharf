use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex},
  time::Duration,
};

use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  plan::{ApplyRequest, PlanRequest, RunStatus},
  spec::{Change, Fleet, PrivateAddr, PrivateNetwork, ServiceSpec},
  view::Perm,
};

use crate::{
  apply,
  auth::Auth,
  db::{self, Write},
  planner::{self, impact_scope},
  snapshot::{self, Snapshot},
  state::AppState,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow, World},
};

pub(super) fn expect_err<T>(res: Result<T, ApiError>) -> ApiError {
  match res {
    Ok(_) => panic!("预期返回错误，实际返回了 Ok"),
    Err(err) => err,
  }
}

pub(super) fn admin_auth() -> Auth {
  Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    services: None,
    expires_at: None,
    allowed_from: vec![],
    human: true,
  }
}

fn apply_req(plan_id: &str, confirm: &[&str]) -> ApplyRequest {
  ApplyRequest {
    plan_id: plan_id.into(),
    confirm: confirm.iter().map(|s| (*s).to_string()).collect(),
    skip_snapshot: true,
    verify_before_dns: None,
    confirm_within_secs: None,
    wait_lock_secs: None,
  }
}

pub(super) fn server_row(
  private_ip: Option<&str>,
  public_ip: Option<&str>,
) -> ServerRow {
  let mut settings = wharf_api_types::spec::ServerSettings::default();
  if let Some(ip) = private_ip {
    settings.private_addr = Some(PrivateAddr {
      ip: ip.into(),
      network: PrivateNetwork::Tailscale,
    });
  }
  settings.public_ip = public_ip.map(str::to_string);
  ServerRow {
    settings,
    version: 1,
  }
}

fn caddy_gw(server: &str) -> GatewayRow {
  GatewayRow {
    spec: serde_json::from_value(json!({
      "kind": "caddy",
      "server": server,
      "default": true
    }))
    .unwrap(),
    version: 1,
  }
}

pub(super) fn service_row(
  name: &str,
  spec: serde_json::Value,
  host_ports: &[(&str, u16)],
) -> ServiceRow {
  let spec: ServiceSpec = serde_json::from_value(spec).unwrap();
  ServiceRow {
    instance_id: format!("svc_{name}"),
    frozen_defaults: Default::default(),
    host_groups: BTreeMap::new(),
    spec,
    host_ports: host_ports
      .iter()
      .map(|(k, v)| ((*k).to_string(), *v))
      .collect(),
    import: None,
    pins: BTreeMap::from([(
      "fixture:1".into(),
      format!("sha256:{}", "a".repeat(64)),
    )]),
    commit: None,
    version: 1,
  }
}

pub(super) fn running_project(
  name: &str,
  hash: &str,
) -> serde_json::Value {
  json!({
    "project": name, "hash": hash,
    "containers": [{ "service": name, "name": format!("{name}-1"), "state": "running", "status": "Up", "image": "fixture:1" }]
  })
}

pub(super) async fn seed_world(state: &AppState, world: &World) {
  let writes = world.writes_from(&World::default());
  state
    .db
    .call(move |c| {
      for write in &writes {
        db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();
}

async fn bump_service_env(
  state: &AppState,
  name: &str,
  key: &str,
  val: &str,
) {
  let name = name.to_string();
  let key = key.to_string();
  let val = val.to_string();
  state
    .db
    .call(move |c| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "service".into(),
          name: name.clone(),
          spec: json!({
            "server": "s1",
            "source": { "image": "fixture:1" },
            "env": { key: val }
          }),
          meta: json!({ "instance_id": format!("svc_{name}") }),
        },
      )
    })
    .await
    .unwrap();
}

pub(super) async fn wait_run(
  state: &Arc<AppState>,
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

pub(super) fn service_hash(snap: &Snapshot, svc: &str) -> String {
  snapshot::service_hash(
    &snap.world,
    &snap.net(&snap.world),
    svc,
    &snap.render_values(&snap.world, svc),
    None,
  )
  .unwrap()
}

#[tokio::test]
async fn target_dependency_closure_marks_reasons_and_prunes_unrelated_fleet()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  world.gateways.insert("gw".into(), caddy_gw("s1"));
  world.services.insert(
    "keep".into(),
    service_row(
      "keep",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  seed_world(&state, &world).await;

  let digest = format!("sha256:{}", "a".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    AgentOp::Probe { targets } => {
      Ok(json!(vec![true; targets.len()]))
    }
    other => panic!("计划阶段出现意外 agent 请求：{other:?}"),
  });

  // 完整意图含目标链路（route -> app -> db + var）、互相声明关联防环、无关对象及省略的 keep。
  let fleet: Fleet = serde_json::from_value(json!({
    "servers": { "s1": { "private_addr": { "ip": "100.64.0.1", "network": "tailscale" }, "public_ip": "203.0.113.10" } },
    "vars": { "APP_ENV": "prod", "OTHER_VAR": "unused" },
    "gateways": { "gw": { "kind": "caddy", "server": "s1", "default": true } },
    "services": {
      "db": {
        "server": "s1", "source": { "image": "fixture:1" },
        "ports": [{ "name": "pg", "container": 5432, "host": 20101 }],
        "links": { "app": "互相声明关联防成环" }
      },
      "app": {
        "server": "s1", "source": { "image": "fixture:1" },
        "ports": [{ "name": "http", "container": 8080, "host": 20102 }],
        "env": { "DB_ADDR": "[[@db.pg]]", "MODE": "[[var:APP_ENV]]" },
        "links": { "db": "声明关联" }
      },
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

  assert_eq!(planned.plan.targets, vec!["route/app.example.test"]);
  assert!(planned.baseline_scope.is_some());
  // 公开路由未开 auth，裁剪后高危确认项绝不遗漏。
  assert_eq!(
    planned.plan.needs_confirm,
    vec!["route/app.example.test"]
  );

  let addresses: BTreeSet<&str> = planned
    .plan
    .items
    .iter()
    .map(|i| i.address.as_str())
    .collect();
  for required in [
    "route/app.example.test",
    "service/app",
    "service/db",
    "var/APP_ENV",
    "gateway/gw",
  ] {
    assert!(
      addresses.contains(required),
      "依赖闭包应包含 {required}，实际：{addresses:?}"
    );
  }
  for excluded in
    ["service/unrelated", "service/keep", "var/OTHER_VAR"]
  {
    assert!(
      !addresses.contains(excluded),
      "裁剪后不应包含无关对象 {excluded}，实际：{addresses:?}"
    );
  }
  for item in &planned.plan.items {
    if item.address == "route/app.example.test" {
      assert!(item.auto_included_reason.is_none());
    } else {
      assert!(
        item
          .auto_included_reason
          .as_deref()
          .is_some_and(|r| !r.is_empty()),
        "自动带入项 {} 应标明原因",
        item.address
      );
    }
  }
  assert!(!planned.writes.iter().any(|w| match w {
    Write::Upsert { name, .. } | Write::Delete { name, .. } =>
      name == "unrelated" || name == "keep" || name == "OTHER_VAR",
    _ => false,
  }));
}

#[tokio::test]
async fn target_not_found_not_in_plan_and_scope_errors_return_hints()
{
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1"), None));
  world.services.insert(
    "idle".into(),
    service_row(
      "idle",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  seed_world(&state, &world).await;

  let snap = snapshot::load(&state.db).await.unwrap();
  let idle_hash = service_hash(&snap, "idle");
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => {
      Ok(json!([running_project("idle", &idle_hash)]))
    }
    AgentOp::ResolveImages(_) => Ok(json!([{
      "image": "fixture:1",
      "digest": format!("sha256:{}", "a".repeat(64))
    }])),
    other => panic!("意外的 agent 请求：{other:?}"),
  });

  for (target, code, needle) in [
    ("service/ghost", ErrorCode::NotFound, ""),
    ("Service/idle", ErrorCode::InvalidInput, "不在本次计划"),
    ("just-a-name", ErrorCode::InvalidInput, ""),
    (
      "route/app.example.test:443",
      ErrorCode::InvalidInput,
      "端口",
    ),
  ] {
    let err = expect_err(
      planner::make_plan(
        &state,
        PlanRequest {
          targets: vec![target.into()],
          ..Default::default()
        },
      )
      .await,
    );
    assert_eq!(err.code, code, "target={target}");
    assert!(err.hint.is_some(), "target={target} 应带 hint");
    if !needle.is_empty() {
      assert!(err.message.contains(needle));
    }
  }

  let scoped = Auth {
    name: "scoped".into(),
    perms: BTreeSet::from([Perm::Read, Perm::Plan]),
    services: Some(BTreeSet::from(["idle".into()])),
    expires_at: None,
    allowed_from: vec![],
    human: false,
  };
  let forbidden = crate::token_scope::require_plan_request(
    &scoped,
    &snap.world,
    &PlanRequest {
      targets: vec!["service/secret-other".into()],
      ..Default::default()
    },
  )
  .unwrap_err();
  assert_eq!(forbidden.code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn pruned_plan_keeps_high_risk_confirm_permissions_and_optimistic_lock()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  for name in ["old", "other"] {
    world.services.insert(
      name.into(),
      service_row(
        name,
        json!({ "server": "s1", "source": { "image": "fixture:1" } }),
        &[],
      ),
    );
  }
  seed_world(&state, &world).await;

  let down_calls = Arc::new(Mutex::new(Vec::<String>::new()));
  let down_seen = down_calls.clone();
  let digest = format!("sha256:{}", "a".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    AgentOp::ProjectDown { project, .. } => {
      down_seen.lock().unwrap().push(project);
      Ok(serde_json::Value::Null)
    }
    other => panic!("意外的 agent 请求：{other:?}"),
  });

  // 完整意图删 old 与 other；--target service/old 只保留删除 old（仍需确认）。
  let fleet: Fleet = serde_json::from_value(json!({
    "servers": {
      "s1": {
        "private_addr": { "ip": "100.64.0.1", "network": "tailscale" },
        "public_ip": "203.0.113.10"
      }
    }
  }))
  .unwrap();

  let planned1 = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(fleet.clone()),
      targets: vec!["service/old".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(planned1.plan.needs_confirm, vec!["service/old"]);
  assert!(
    planned1
      .plan
      .items
      .iter()
      .all(|i| i.address == "service/old")
  );
  planner::save(&state, &planned1).await.unwrap();

  let auth = admin_auth();
  let caller = Some((&auth, "127.0.0.1".to_string()));
  // 1. 缺 --confirm 被拒。
  let need_confirm = apply::start(
    state.clone(),
    apply_req(&planned1.plan.plan_id, &[]),
    &auth.perms,
    caller.clone(),
  )
  .await
  .unwrap_err();
  assert_eq!(need_confirm.code, ErrorCode::ConfirmRequired);

  // 2. 无 Perm::Confirm 被拒。
  let no_confirm: BTreeSet<Perm> =
    [Perm::Read, Perm::Plan, Perm::Apply, Perm::Admin].into();
  let denied = apply::start(
    state.clone(),
    apply_req(&planned1.plan.plan_id, &["service/old"]),
    &no_confirm,
    caller.clone(),
  )
  .await
  .unwrap_err();
  assert_eq!(denied.code, ErrorCode::Forbidden);

  // 3. 修改目标自身触发乐观锁 PlanStale。
  bump_service_env(&state, "old", "BUMP", "1").await;
  let stale = apply::start(
    state.clone(),
    apply_req(&planned1.plan.plan_id, &["service/old"]),
    &auth.perms,
    caller.clone(),
  )
  .await
  .unwrap_err();
  assert_eq!(stale.code, ErrorCode::PlanStale);

  // 4. 重建并落库新计划；并发修改无关对象 other 不阻断，执行端只删 old。
  let planned2 = planner::make_plan(
    &state,
    PlanRequest {
      fleet: Some(fleet),
      targets: vec!["service/old".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_ne!(planned2.plan.plan_id, planned1.plan.plan_id);
  planner::save(&state, &planned2).await.unwrap();

  bump_service_env(&state, "other", "UNRELATED", "2").await;
  let resp = apply::start(
    state.clone(),
    apply_req(&planned2.plan.plan_id, &["service/old"]),
    &auth.perms,
    caller,
  )
  .await
  .unwrap();
  let run = wait_run(&state, &resp.run_id).await;
  assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);

  let after = snapshot::load_inner(&state.db).await.unwrap();
  assert!(!after.world.services.contains_key("old"));
  assert!(after.world.services.contains_key("other"));
  assert_eq!(*down_calls.lock().unwrap(), vec!["old".to_string()]);
}

#[tokio::test]
async fn unrelated_drift_is_pruned_and_never_executed() {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1"), None));
  for name in ["app", "other"] {
    world.services.insert(
      name.into(),
      service_row(
        name,
        json!({ "server": "s1", "source": { "image": "fixture:1" } }),
        &[],
      ),
    );
  }
  seed_world(&state, &world).await;

  let up_calls = Arc::new(Mutex::new(Vec::<String>::new()));
  let up_seen = up_calls.clone();
  let digest = format!("sha256:{}", "a".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    AgentOp::ProjectUp(up) => {
      up_seen.lock().unwrap().push(up.project.clone());
      Ok(json!({
        "containers": [{ "service": up.project, "name": format!("{}-1", up.project), "state": "running" }],
        "images": [],
        "warnings": [],
        "retired": []
      }))
    }
    other => panic!("意外的 agent 请求：{other:?}"),
  });

  let planned = planner::make_plan(
    &state,
    PlanRequest {
      targets: vec!["service/app".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(planned.plan.targets, vec!["service/app"]);
  assert!(
    planned
      .plan
      .items
      .iter()
      .all(|item| item.address == "service/app"),
    "无关漂移不应出现在裁剪计划中：{:?}",
    planned.plan.items
  );
  planner::save(&state, &planned).await.unwrap();

  let auth = admin_auth();
  let resp = apply::start(
    state.clone(),
    apply_req(&planned.plan.plan_id, &[]),
    &auth.perms,
    Some((&auth, "127.0.0.1".into())),
  )
  .await
  .unwrap();
  let run = wait_run(&state, &resp.run_id).await;
  assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
  assert_eq!(*up_calls.lock().unwrap(), vec!["app".to_string()]);
}

#[tokio::test]
async fn impact_scope_deduplicates_reuses_a3_links_and_keeps_compat()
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
  world.gateways.insert("gw".into(), caddy_gw("s1"));
  world.services.insert(
    "db".into(),
    service_row(
      "db",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "ports": [{ "name": "pg", "container": 5432, "host": 20201 }]
      }),
      &[("pg", 20201)],
    ),
  );
  // app 同时通过声明关联、[[@db.pg]] 自动引用、硬编码源机内网 IP 三种途径关联 db，测试去重。
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "env": {
          "DB_URL": "[[@db.pg]]",
          "LEGACY": "http://100.64.0.1:20201"
        },
        "links": { "db": "主业务库" }
      }),
      &[],
    ),
  );
  world.services.insert(
    "hidden-worker".into(),
    service_row(
      "hidden-worker",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "links": { "db": "后台任务" }
      }),
      &[],
    ),
  );
  world.routes.insert(
    "db.example.test".into(),
    RouteRow {
      id: "rt_db".into(),
      spec: serde_json::from_value(json!({
        "hostname": "db.example.test",
        "service": "db",
        "port": "pg",
        "gateway": "gw",
        "dns": "manual"
      }))
      .unwrap(),
      version: 1,
    },
  );
  seed_world(&state, &world).await;

  let snap = snapshot::load(&state.db).await.unwrap();
  let db_hash = service_hash(&snap, "db");
  let app_hash = service_hash(&snap, "app");
  let worker_hash = service_hash(&snap, "hidden-worker");
  let gw_render = snapshot::gateway_render(
    &snap.world,
    &snap.net(&snap.world),
    "gw",
  )
  .unwrap();
  let digest = format!("sha256:{}", "a".repeat(64));
  let digest_s2 = digest.clone();

  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([
      running_project("db", &db_hash),
      running_project("app", &app_hash),
      running_project("hidden-worker", &worker_hash),
      {
        "project": "wharf-gw-gw",
        "hash": gw_render.compose_hash,
        "config_hash": gw_render.config_hash,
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

  // 1. 不带 --target 的零变化计划输出完全兼容（不含 targets 和 impact_scope）。
  let noop = planner::make_plan(&state, PlanRequest::default())
    .await
    .unwrap();
  assert!(noop.plan.items.is_empty());
  assert!(noop.plan.targets.is_empty());
  assert!(noop.plan.impact_scope.is_none());
  let noop_json = serde_json::to_value(&noop.plan).unwrap();
  assert!(noop_json.get("targets").is_none());
  assert!(noop_json.get("impact_scope").is_none());

  // 2. 迁移 db（s1 -> s2）：db 迁机且 app 因 [[@db.pg]] 地址变化需重建，影响范围统一去重。
  let mut moved = snap.world.services["db"].spec.clone();
  moved.server = "s2".into();
  let mut plan = planner::make_plan(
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
      ..Default::default()
    },
  )
  .await
  .unwrap()
  .plan;

  assert!(plan.targets.is_empty());
  assert!(
    plan
      .items
      .iter()
      .all(|item| item.auto_included_reason.is_none())
  );
  let scope = plan.impact_scope.as_ref().expect("应包含影响范围");
  assert_eq!(scope.disrupted_services, vec!["app", "db"]);
  assert_eq!(scope.affected_domains, vec!["db.example.test"]);
  assert_eq!(scope.downstream_services, vec!["app", "hidden-worker"]);
  assert_eq!(scope.hidden_downstream_services, 0);
  assert!(scope.summary.is_none());

  // 3. 受限令牌投影不泄露范围外下游服务名，--brief 下一行汇总。
  let allowed: BTreeSet<String> = ["db".into(), "app".into()].into();
  let visible_routes: BTreeSet<String> =
    ["db.example.test".into()].into();
  impact_scope::project(&mut plan, Some(&allowed), &visible_routes);
  planner::compact_plan(&mut plan);
  let projected = plan.impact_scope.as_ref().unwrap();
  assert_eq!(projected.downstream_services, vec!["app"]);
  assert_eq!(projected.hidden_downstream_services, 1);
  let line = projected
    .summary
    .as_deref()
    .expect("--brief 应生成一行汇总");
  assert!(!line.contains('\n'));
  assert!(line.contains("app、db"));
  assert!(line.contains("db.example.test"));
  assert!(line.contains("另有 1 个不可见"));
  assert!(!line.contains("hidden-worker"));
}
