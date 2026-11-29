use super::*;
use crate::{
  db::AgentRow,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow},
};
use wharf_api_types::{
  agent::{AgentReport, Disk, Metrics},
  spec::{GatewaySpec, RouteSpec, ServerSettings, ServiceSpec},
};

fn add_server(
  snap: &mut Snapshot,
  name: &str,
  mem_gb: u64,
  mem_used_gb: u64,
  disk_gb: u64,
  disk_used_gb: u64,
  region: Region,
) {
  snap.world.servers.insert(
    name.into(),
    ServerRow {
      settings: ServerSettings {
        region: Some(region),
        ..Default::default()
      },
      version: 1,
    },
  );
  let report = AgentReport {
    disk: Some(Disk {
      total: disk_gb << 30,
      free: (disk_gb - disk_used_gb) << 30,
    }),
    metrics: Some(Box::new(Metrics {
      mem_total: mem_gb << 30,
      mem_used: mem_used_gb << 30,
      disk_total: disk_gb << 30,
      disk_used: disk_used_gb << 30,
      ..Default::default()
    })),
    ..Default::default()
  };
  snap.agents.push(AgentRow {
    server: name.into(),
    public_key: Some("pk".into()),
    report: Some(report),
    last_seen: None,
  });
}

fn insert_service(
  snap: &mut Snapshot,
  name: &str,
  spec: ServiceSpec,
) {
  snap.world.services.insert(
    name.into(),
    ServiceRow {
      instance_id: format!("i-{name}"),
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      spec,
      host_ports: Default::default(),
      import: None,
      pins: Default::default(),
      commit: None,
      version: 1,
    },
  );
}

#[test]
fn capacity_evacuation_and_placement_detect_blockers_backup_collision_and_route_risk()
 {
  let mut snap = Snapshot::default();
  add_server(&mut snap, "s1", 16, 4, 200, 50, Region::Cn);
  add_server(&mut snap, "s2", 2, 1, 40, 10, Region::Cn);
  add_server(&mut snap, "s3", 8, 2, 100, 20, Region::Overseas);

  let svc_a: ServiceSpec = serde_json::from_value(serde_json::json!({
    "server": "s1",
    "source": { "image": "nginx" },
    "volumes": [
      { "name": "ext", "host_path": "/mnt/photos", "target": "/data" },
      { "name": "shared", "target": "/shared" }
    ]
  }))
  .unwrap();
  let svc_b: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": { "image": "redis" },
      "backup": { "to": "s2" }
    }))
    .unwrap();
  let svc_c: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": { "image": "worker" },
      "volumes": [{ "target": "/shared", "from_service": "a:shared" }]
    }))
    .unwrap();
  insert_service(&mut snap, "a", svc_a);
  insert_service(&mut snap, "b", svc_b);
  insert_service(&mut snap, "c", svc_c);

  let gw: GatewaySpec = serde_json::from_value(serde_json::json!({
    "kind": "caddy",
    "server": "s1"
  }))
  .unwrap();
  snap.world.gateways.insert(
    "gw1".into(),
    GatewayRow {
      spec: gw,
      version: 1,
    },
  );
  let route: RouteSpec = serde_json::from_value(serde_json::json!({
    "hostname": "a.example.com",
    "gateway": "gw1",
    "service": "a"
  }))
  .unwrap();
  snap.world.routes.insert(
    "a.example.com".into(),
    RouteRow {
      id: "r1".into(),
      spec: route,
      version: 1,
    },
  );

  let mut hist = CapacityHistory::default();
  hist.services.insert(
    "b".into(),
    ServiceHistory {
      mem_values: vec![(512_u64 << 20) as f64],
      disk_bytes: Some(2 << 30),
    },
  );
  let online =
    BTreeSet::from(["s1".into(), "s2".into(), "s3".into()]);
  let caps = build_server_capacities(&snap, &online, &hist);
  let evac =
    evacuate::simulate_evacuation(&snap, &caps, &online, &hist, "s1")
      .unwrap();
  assert!(!evac.feasible);
  let plan_a =
    evac.services.iter().find(|s| s.service == "a").unwrap();
  assert!(
    plan_a
      .manual_data_blockers
      .iter()
      .any(|b| b.contains("外部目录"))
  );
  assert!(
    plan_a
      .manual_data_blockers
      .iter()
      .any(|b| b.contains("同机服务 c 共享引用"))
  );
  let plan_b =
    evac.services.iter().find(|s| s.service == "b").unwrap();
  // s2 是 b 的备份目标且内存小，应优先放到 s3 不丢异地备份。
  assert_eq!(plan_b.target_server.as_deref(), Some("s3"));
  assert!(!plan_b.loses_offsite_backup);
  assert_eq!(evac.route_impacts.len(), 1);
  assert_eq!(evac.route_impacts[0].status, "downtime_risk");

  let recs = recommend_placement(&caps, 512 << 20, 1 << 30, None);
  assert_eq!(recs[0].server, "s1");
  assert_eq!(recs[1].server, "s3");
  assert_eq!(recs[2].server, "s2");
}

#[test]
fn capacity_query_parses_repeated_add_and_bounds_days() {
  let params = parse_capacity_query(Some(
    "days=14&evacuate=s1&add=512m%2C2g&add=1g",
  ))
  .unwrap();
  assert_eq!(params.days, 14);
  assert_eq!(params.evacuate.as_deref(), Some("s1"));
  assert_eq!(params.add, vec!["512m,2g", "1g"]);
  for spec in &params.add {
    assert!(parse_workload_spec(spec).is_ok());
  }
  assert!(parse_capacity_query(Some("days=0")).is_err());
  assert!(parse_capacity_query(Some("days=15")).is_err());
}

#[tokio::test]
async fn capacity_and_recommend_are_strictly_read_only_under_query_only_db()
 {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      c.execute_batch("PRAGMA query_only = ON").map_err(sql_err)
    })
    .await
    .unwrap();
  let read_auth = || Auth {
    name: "reader".into(),
    perms: [Perm::Read].into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: false,
  };
  let Json(cap) = show(
    State(state.clone()),
    read_auth(),
    RawQuery(Some("days=7".into())),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(cap.days, 7);
  assert_eq!(cap.safety_threshold_pct, SAFETY_THRESHOLD_PCT);

  let Json(recs) = recommend(
    State(state),
    read_auth(),
    Query(RecommendQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(recs.is_empty());
}
