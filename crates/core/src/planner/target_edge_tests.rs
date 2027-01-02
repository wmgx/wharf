use std::collections::BTreeMap;

use serde_json::json;
use wharf_api_types::{
  agent::AgentOp,
  plan::{Action, Layer, PlanRequest},
  spec::Change,
  view::EdgeLive,
};

use crate::{
  db::{EdgeDomainRow, OwnedRecord},
  edge_sync::AppCache,
  planner::{
    self, Builder, DnsSpec, Step,
    target::TargetContext,
    target_tests::{
      running_project, seed_world, server_row, service_hash,
      service_row,
    },
  },
  snapshot::{self, Snapshot},
  world::{EdgeRow, EgressProxyRow, GatewayRow, RouteRow, World},
};

#[tokio::test]
async fn target_pruning_preserves_edge_egress_layer4_and_ignores_stale_reach()
 {
  // 1. edge 自定义域名漂移时，--target route/<域名> 能出计划并通过总检查。
  let state = crate::rules::tests::test_state();
  let mut edge_world = World::default();
  edge_world.edge_apps.insert(
    "site".into(),
    EdgeRow {
      spec: serde_json::from_value(json!({
        "account": "cf",
        "kind": "pages",
        "project": "docs",
        "domains": ["docs.example.test"]
      }))
      .unwrap(),
      version: 1,
    },
  );
  let edge_snap = Snapshot {
    world: edge_world,
    edge_domains: vec![EdgeDomainRow {
      hostname: "docs.example.test".into(),
      app: "site".into(),
      account: "cf".into(),
      kind: "pages".into(),
      project: "docs".into(),
    }],
    edge_cache: BTreeMap::from([(
      "site".into(),
      AppCache {
        target: "cf/pages/docs".into(),
        live: EdgeLive {
          exists: true,
          url: None,
          deployed_at: None,
          deployed_by: None,
          error: None,
          checked_at: chrono::Utc::now(),
        },
        versions: vec![],
        domains: Some(vec![]),
        account_id: None,
      },
    )]),
    ..Default::default()
  };
  let edge_plan = planner::make_plan_inner(
    &state,
    PlanRequest {
      targets: vec!["route/docs.example.test".into()],
      ..Default::default()
    },
    edge_snap,
    true,
    true,
  )
  .await
  .expect("edge 自定义域名漂移应能经 --target route/<域名> 出计划");
  assert!(edge_plan.steps.iter().any(|s| matches!(
    &s.step,
    Step::EdgeAttach { hostname, app, .. }
      if hostname == "docs.example.test" && app == "site"
  )));

  // 2. 改 egress_proxy 时，下游服务器的 egress 条目与 Step::Egress 保留并标明引用原因。
  let state = crate::rules::tests::test_state();
  let mut egress_world = World::default();
  let mut s2 = server_row(Some("100.64.0.2"), None);
  s2.settings.via = Some("proxy:corp".into());
  egress_world.servers.insert("s2".into(), s2);
  egress_world
    .servers
    .insert("s3".into(), server_row(Some("100.64.0.3"), None));
  egress_world.egress_proxies.insert(
    "corp".into(),
    EgressProxyRow {
      spec: serde_json::from_value(json!({
        "address": "http://proxy.example.test:8080",
        "rules": { "all": true }
      }))
      .unwrap(),
      version: 1,
    },
  );
  seed_world(&state, &egress_world).await;
  let egress_plan = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertEgressProxy {
        name: "corp".into(),
        spec: serde_json::from_value(json!({
          "address": "http://proxy2.example.test:8080",
          "rules": { "all": true }
        }))
        .unwrap(),
      }],
      targets: vec!["egress_proxy/corp".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let s2_egress = egress_plan
    .plan
    .items
    .iter()
    .find(|i| i.address == "egress/s2")
    .expect("修改 egress_proxy 应保留下游服务器 egress/s2 条目");
  assert_eq!(
    s2_egress.auto_included_reason.as_deref(),
    Some("出口配置引用了 egress_proxy/corp")
  );
  assert!(egress_plan.steps.iter().any(
    |s| matches!(&s.step, Step::Egress { server } if server == "s2")
  ));
  assert!(
    !egress_plan
      .plan
      .items
      .iter()
      .any(|i| i.address == "egress/s3")
  );

  // 3. layer4 TLS 域名：删转发、删网关、仅 DNS 漂移均保留该域名 DNS 条目。
  let state = crate::rules::tests::test_state();
  let mut l4_world = World::default();
  l4_world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  l4_world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({
        "server": "s1", "source": { "image": "fixture:1" },
        "ports": [{ "name": "http", "container": 8080, "host": 20601 }]
      }),
      &[("http", 20601)],
    ),
  );
  l4_world.gateways.insert(
    "gw".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy", "server": "s1", "default": true,
        "layer4": [{
          "listen": 8443, "service": "app", "port": "http",
          "tls_host": "tcp.example.test"
        }]
      }))
      .unwrap(),
      version: 1,
    },
  );
  let make_l4_snap = || Snapshot {
    world: l4_world.clone(),
    owned: vec![OwnedRecord {
      route_id: "l4:tcp.example.test".into(),
      hostname: "tcp.example.test".into(),
      account: "cf".into(),
      scope: "z1".into(),
      remote_id: "rec_l4".into(),
    }],
    ..Default::default()
  };
  let l4_snap = make_l4_snap();
  let app_hash = service_hash(&l4_snap, "app");
  let digest = format!("sha256:{}", "a".repeat(64));
  state.hub.mock_agent("s1", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => {
      Ok(json!([running_project("app", &app_hash)]))
    }
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest}]))
    }
    other => panic!("意外请求：{other:?}"),
  });

  // 3a. 删除 layer4 转发：保留 DnsDelete。
  let mut gw_no_l4 = l4_world.gateways["gw"].spec.clone();
  gw_no_l4.layer4.clear();
  let l4_del_plan = planner::make_plan_inner(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertGateway {
        name: "gw".into(),
        spec: gw_no_l4,
      }],
      targets: vec!["gateway/gw".into()],
      ..Default::default()
    },
    make_l4_snap(),
    true,
    true,
  )
  .await
  .unwrap();
  assert!(l4_del_plan.steps.iter().any(|s| matches!(
    &s.step,
    Step::DnsDelete { hostname, .. } if hostname == "tcp.example.test"
  )));

  // 3b. 删除网关：保留 DnsDelete。
  let gw_del_plan = planner::make_plan_inner(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveGateway { name: "gw".into() }],
      targets: vec!["gateway/gw".into()],
      ..Default::default()
    },
    make_l4_snap(),
    true,
    true,
  )
  .await
  .unwrap();
  assert!(gw_del_plan.steps.iter().any(|s| matches!(
    &s.step,
    Step::DnsDelete { hostname, .. } if hostname == "tcp.example.test"
  )));

  // 3c. 仅 DNS 漂移：finalize 保留该域名 DNS 条目且通过显式目标与总一致性检查。
  let mut desired_drift = l4_world.clone();
  let mut req_drift = PlanRequest {
    targets: vec!["gateway/gw".into()],
    ..Default::default()
  };
  let (mut sec, mut sso) = (BTreeMap::new(), BTreeMap::new());
  let ctx = TargetContext::prepare(
    &l4_snap,
    &l4_world,
    &mut desired_drift,
    &mut req_drift,
    &mut sec,
    &mut sso,
  )
  .unwrap()
  .unwrap();
  let mut b = Builder::default();
  let id = b.item(
    "route/tcp.example.test".into(),
    Layer::Dns,
    Action::Create,
    None,
    None,
    vec![],
    "补建四层 TLS DNS 记录",
  );
  b.step(
    vec![id],
    "写 tcp.example.test DNS",
    Step::DnsUpsert {
      hostname: "tcp.example.test".into(),
      account: "cf".into(),
      spec: DnsSpec {
        record_type: "A".into(),
        content: "203.0.113.10".into(),
        proxied: false,
        ttl: 60,
        tunnel: None,
      },
      existing: None,
      extra: vec![],
      expected_gateway: None,
      verify_target: false,
    },
  );
  let net = l4_snap.net(&l4_world);
  ctx
    .finalize(
      &l4_snap,
      (&l4_world, &desired_drift),
      (&net, &net),
      &[],
      &mut b,
    )
    .expect(
      "仅 layer4 DNS 漂移时 --target gateway/gw 应通过 finalize",
    );
  assert_eq!(b.items.len(), 1);
  assert_eq!(b.items[0].address, "route/tcp.example.test");

  // 4. 旧 reach 为空时，对齐 net.reach 后无关跨机网关（含运行态漂移）不被带入。
  let state = crate::rules::tests::test_state();
  let mut reach_world = World::default();
  reach_world.servers.insert(
    "s1".into(),
    server_row(Some("100.64.0.1"), Some("203.0.113.10")),
  );
  reach_world
    .servers
    .insert("s2".into(), server_row(Some("100.64.0.2"), None));
  reach_world.gateways.insert(
    "gw".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy", "server": "s1", "default": true
      }))
      .unwrap(),
      version: 1,
    },
  );
  reach_world.services.insert(
    "target-app".into(),
    service_row(
      "target-app",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  reach_world.services.insert(
    "remote-app".into(),
    service_row(
      "remote-app",
      json!({
        "server": "s2", "source": { "image": "fixture:1" },
        "ports": [{ "name": "http", "container": 8080, "host": 20602 }]
      }),
      &[("http", 20602)],
    ),
  );
  reach_world.routes.insert(
    "remote.example.test".into(),
    RouteRow {
      id: "rt_remote".into(),
      spec: serde_json::from_value(json!({
        "hostname": "remote.example.test",
        "service": "remote-app",
        "port": "http",
        "gateway": "gw",
        "dns": "manual"
      }))
      .unwrap(),
      version: 1,
    },
  );
  seed_world(&state, &reach_world).await;
  let reach_snap = snapshot::load(&state.db).await.unwrap();
  assert!(reach_snap.reach.is_empty());
  let remote_hash = service_hash(&reach_snap, "remote-app");
  let digest1 = format!("sha256:{}", "a".repeat(64));
  let digest2 = digest1.clone();
  // s1 不返回 wharf-gw-gw（模拟无关网关存在运行态漂移），且探测 s1->s2 直连失败（切换为反向隧道）；
  // 旧 reach 为空默认直连，若未对齐 net.reach 会误判 gw 配置变化并带入无关网关和链路。
  state.hub.mock_agent("s1", true, move |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::Probe { targets } => {
      Ok(json!(vec![false; targets.len()]))
    }
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest1}]))
    }
    other => panic!("s1 意外请求：{other:?}"),
  });
  state.hub.mock_agent("s2", false, move |op| match op {
    AgentOp::ProjectStatus { .. } => {
      Ok(json!([running_project("remote-app", &remote_hash)]))
    }
    AgentOp::Probe { targets } => {
      Ok(json!(vec![false; targets.len()]))
    }
    AgentOp::ResolveImages(_) => {
      Ok(json!([{"image":"fixture:1","digest":digest2}]))
    }
    other => panic!("s2 意外请求：{other:?}"),
  });

  let reach_plan = planner::make_plan(
    &state,
    PlanRequest {
      targets: vec!["service/target-app".into()],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(!reach_plan.plan.items.is_empty());
  assert!(
    reach_plan
      .plan
      .items
      .iter()
      .all(|i| i.address == "service/target-app"),
    "旧 reach 为空时无关网关和链路不应被带入：{:?}",
    reach_plan.plan.items
  );
}
