use super::*;
use crate::{
  cloud::{
    connect,
    gcp_test_support::{EndpointGuard, serve_fake},
  },
  db, snapshot,
  world::{ServerRow, World},
};
use std::{
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ErrorCode,
  agent::{AgentOp, AgentReport},
  cloud::{CloudAction, CloudPlan, FirewallRule, PowerAction},
  plan::Impact,
};

struct FakeGcpState {
  permissions: Vec<String>,
  rules: BTreeMap<String, Value>,
  policies: Vec<Value>,
  writes: Vec<(String, String)>,
  patch_bodies: Vec<(String, Value)>,
  post_503_delayed: bool,
  op_404: Option<String>,
  delayed_ops: BTreeMap<String, (usize, Option<(String, Value)>)>,
  post_notify: Option<Arc<tokio::sync::Notify>>,
  post_delay_polls: usize,
  post_op_404: bool,
  force_403: bool,
  force_write_403: bool,
  force_503: bool,
}

impl FakeGcpState {
  fn new(
    permissions: Vec<String>,
    rules: BTreeMap<String, Value>,
    policies: Vec<Value>,
  ) -> Self {
    Self {
      permissions,
      rules,
      policies,
      writes: vec![],
      patch_bodies: vec![],
      post_503_delayed: false,
      op_404: None,
      delayed_ops: BTreeMap::new(),
      post_notify: None,
      post_delay_polls: 0,
      post_op_404: false,
      force_403: false,
      force_write_403: false,
      force_503: false,
    }
  }
}

fn gce_defaults(mut rule: Value) -> Value {
  if let Some(obj) = rule.as_object_mut() {
    obj
      .entry("kind")
      .or_insert_with(|| json!("compute#firewall"));
    obj.entry("id").or_insert_with(|| json!("9001"));
    if let Some(name) =
      obj.get("name").and_then(Value::as_str).map(str::to_owned)
    {
      obj.entry("selfLink").or_insert_with(|| {
        json!(format!(
          "https://www.googleapis.com/compute/v1/projects/proj-a/global/firewalls/{name}"
        ))
      });
    }
    obj
      .entry("logConfig")
      .or_insert_with(|| json!({"enable": false}));
  }
  rule
}

fn vm_json(id: &str, name: &str, ip: &str, tags: &[&str]) -> Value {
  json!({
    "id": id,
    "name": name,
    "zone": "zones/us-west1-a",
    "status": "RUNNING",
    "tags": {"items": tags},
    "serviceAccounts": [{"email": "vm@proj-a.iam.gserviceaccount.com"}],
    "networkInterfaces": [{
      "name": "nic0",
      "network": "projects/proj-a/global/networks/default",
      "accessConfigs": [{"name": "External NAT", "type": "ONE_TO_ONE_NAT", "natIP": ip, "networkTier": "PREMIUM"}]
    }]
  })
}

async fn setup_two_gcp_servers(state: &AppState) {
  let mut world = World::default();
  for name in ["s1", "s2"] {
    world.servers.insert(
      name.into(),
      ServerRow {
        settings: serde_json::from_value(json!({})).unwrap(),
        version: 1,
      },
    );
  }
  let writes = world.writes_from(&World::default());
  let make_report = |host: &str, ip: &str, id: &str| {
    serde_json::to_string(&AgentReport {
      gcp: Some(GcpIdentity {
        project: "proj-a".into(),
        zone: "us-west1-a".into(),
        id: id.into(),
      }),
      gcp_project_number: Some("123456789012".into()),
      version: "1.0.0".into(),
      hostname: host.into(),
      os: "linux".into(),
      arch: "amd64".into(),
      public_ip: Some(ip.into()),
      data_dir: "/var/lib/wharf".into(),
      ..Default::default()
    })
    .unwrap()
  };
  let r1 = make_report("vm-s1", "203.0.113.10", "1001");
  let r2 = make_report("vm-s2", "203.0.113.20", "1002");
  state
    .db
    .call(move |c| {
      for w in writes {
        db::apply_write(c, &w)?;
      }
      c.execute(
        "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('s1', 'pk1', ?1, 100)",
        [r1],
      )
      .map_err(db::sql_err)?;
      c.execute(
        "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('s2', 'pk2', ?1, 100)",
        [r2],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let token = json!({
    "type": "wharf_federation",
    "project_id": "proj-a",
    "project_number": "123456789012"
  })
  .to_string();
  state
    .db
    .call_credentials(move |c, key| {
      key.put_account(
        c,
        db::AccountRow {
          display_name: None,
          name: "gcp-proj-a".into(),
          kind: "gcp".into(),
          token,
          zones: vec![],
          warnings: vec![],
          updated_at: 10,
        },
      )
    })
    .await
    .unwrap();
}

async fn start_fake_gcp(
  store: Arc<Mutex<FakeGcpState>>,
) -> (String, tokio::task::JoinHandle<()>) {
  let store_delay = store.clone();
  serve_fake(move |method, path, body| {
    let mut g = store.lock().unwrap();
    if path.contains(":testIamPermissions") {
      return (200, json!({"permissions": g.permissions}));
    }
    let vm1 = vm_json("1001", "vm-s1", "203.0.113.10", &["web"]);
    let vm2 = vm_json("1002", "vm-s2", "203.0.113.20", &["web"]);
    if method == "GET" && path.contains("/regions/us-west1/addresses")
    {
      return (200, json!({"items": []}));
    }
    if method == "GET" && path.contains("/aggregated/instances") {
      return (
        200,
        json!({"items": {"zones/us-west1-a": {"instances": [vm1, vm2]}}}),
      );
    }
    if method == "GET"
      && path.contains("/zones/us-west1-a/instances/1001")
    {
      return (200, vm1);
    }
    if method == "GET"
      && path.contains("/zones/us-west1-a/instances/1002")
    {
      return (200, vm2);
    }
    if method == "GET" && path.contains("/getEffectiveFirewalls") {
      let target = if path.contains("/vm-s1/") { &vm1 } else { &vm2 };
      let fws: Vec<Value> = g
        .rules
        .values()
        .filter(|r| {
          gcp_rules::rule_applies_to_instance(
            r,
            "projects/proj-a/global/networks/default",
            "proj-a",
            target,
          )
        })
        .cloned()
        .collect();
      return (
        200,
        json!({"firewalls": fws, "firewallPolicys": g.policies}),
      );
    }
    if method == "GET" && path.contains("/global/operations/") {
      if g.force_403 {
        return (
          403,
          json!({"error": {"message": "permission denied"}}),
        );
      }
      if g.force_503 {
        return (
          503,
          json!({"error": {"message": "temporary unavailable"}}),
        );
      }
      let op = path.rsplit('/').next().unwrap_or("op");
      let op_finished = if let Some((remaining, pending_rule)) =
        g.delayed_ops.get_mut(op)
      {
        if *remaining > 0 {
          *remaining -= 1;
          return (200, json!({"name": op, "status": "RUNNING"}));
        }
        Some(pending_rule.take())
      } else {
        None
      };
      if let Some(rule_opt) = op_finished {
        g.delayed_ops.remove(op);
        if let Some((name, rule)) = rule_opt {
          g.rules.insert(name, rule);
        }
      }
      if g.op_404.as_deref() == Some(op) {
        return (404, json!({}));
      }
      return (200, json!({"name": op, "status": "DONE"}));
    }
    if let Some(after) = path.split("/global/firewalls").nth(1) {
      let clean = after.split('?').next().unwrap_or_default();
      let rule_name = clean.strip_prefix('/');
      match (method, rule_name) {
        ("GET", Some(name)) => {
          if g.force_403 {
            return (
              403,
              json!({"error": {"message": "permission denied"}}),
            );
          }
          if g.force_503 {
            return (
              503,
              json!({"error": {"message": "temporary unavailable"}}),
            );
          }
          return match g.rules.get(name) {
            Some(v) => (200, v.clone()),
            None => (404, json!({})),
          };
        }
        ("POST", None) => {
          if g.force_write_403 {
            return (
              403,
              json!({"error": {"message": "permission denied"}}),
            );
          }
          let name = body["name"].as_str().unwrap().to_owned();
          let stored = gce_defaults(body);
          g.writes.push(("POST".into(), name.clone()));
          let notify = g.post_notify.clone();
          if g.post_503_delayed {
            let st = store_delay.clone();
            let delayed_name = name.clone();
            tokio::spawn(async move {
              tokio::time::sleep(Duration::from_millis(30)).await;
              st.lock().unwrap().rules.insert(delayed_name, stored);
            });
            if let Some(n) = notify {
              n.notify_one();
            }
            return (
              503,
              json!({"error": {"message": "backend timeout"}}),
            );
          }
          let op_name = format!("op-add-{name}");
          if g.post_op_404 {
            g.op_404 = Some(op_name.clone());
          }
          if g.post_delay_polls > 0 {
            let polls = g.post_delay_polls;
            g.delayed_ops
              .insert(op_name.clone(), (polls, Some((name, stored))));
          } else {
            g.rules.insert(name, stored);
          }
          if let Some(n) = notify {
            n.notify_one();
          }
          return (
            200,
            json!({"name": op_name, "status": "RUNNING"}),
          );
        }
        ("PATCH", Some(name)) => {
          if g.force_write_403 {
            return (
              403,
              json!({"error": {"message": "permission denied"}}),
            );
          }
          g.writes.push(("PATCH".into(), name.into()));
          g.patch_bodies.push((name.into(), body.clone()));
          if let Some(existing) = g.rules.get_mut(name)
            && let (Some(dst), Some(src)) =
              (existing.as_object_mut(), body.as_object())
          {
            for (k, v) in src {
              dst.insert(k.clone(), v.clone());
            }
          }
          return (
            200,
            json!({"name": format!("op-patch-{name}"), "status": "DONE"}),
          );
        }
        ("DELETE", Some(name)) => {
          if g.force_write_403 {
            return (
              403,
              json!({"error": {"message": "permission denied"}}),
            );
          }
          g.writes.push(("DELETE".into(), name.into()));
          g.rules.remove(name);
          return (
            200,
            json!({"name": format!("op-del-{name}"), "status": "DONE"}),
          );
        }
        _ => {}
      }
    }
    (404, json!({}))
  })
  .await
}

fn base_http_rule() -> Value {
  gce_defaults(json!({
    "name": "allow-http",
    "network": "projects/proj-a/global/networks/default",
    "direction": "INGRESS",
    "priority": 1000,
    "description": "web",
    "disabled": false,
    "sourceRanges": ["0.0.0.0/0"],
    "allowed": [{"IPProtocol": "tcp", "ports": ["80"]}],
    "targetTags": ["web"]
  }))
}

#[tokio::test]
async fn gcp_firewall_policy_readonly_and_permission_denied() {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Power
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([("allow-http".into(), base_http_rule())]),
    vec![json!({
      "name": "organizations/1/firewallPolicies/org-pol",
      "shortName": "org-pol",
      "type": "HIERARCHY",
      "rules": [{
        "priority": 100,
        "direction": "INGRESS",
        "action": "allow",
        "description": "org rule",
        "match": {"srcIpRanges": ["203.0.113.0/24"], "layer4Configs": [{"ipProtocol": "tcp", "ports": ["443"]}]}
      }]
    })],
  )));
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;

  // 1. 只读列表返回已有点位（含 power、不含 firewall），并展示只读组织策略。
  let listed = super::super::inventory(&state, "s1").await.unwrap();
  assert_eq!(listed["granted"], json!(["power"]));
  assert!(listed.get("level").is_none());
  assert!(listed.get("write_blocked").is_none());
  let groups = listed["groups"].as_array().unwrap();
  assert_eq!(groups.len(), 2);
  assert_eq!(groups[1]["readonly"], true);
  let policy_choice =
    groups[1]["rules"][0]["choice"].as_str().unwrap().to_owned();
  assert!(
    groups[1]["rules"][0]["edit_error"]
      .as_str()
      .is_some_and(|s| s.contains("只读"))
  );

  // 2. 有 power 没 firewall 时：开关机可用、改防火墙被拒，且 hint 保留已有的 power 点位。
  assert!(
    crate::cloud::power::plan(
      &state,
      "s1".into(),
      PowerAction::Reboot,
      None,
    )
    .await
    .is_ok()
  );
  let err = super::super::plan(
    &state,
    CloudPlan {
      cloud: CloudAction::Firewall {
        server: "s1".into(),
        group: None,
        rule: None,
        value: Some(FirewallRule {
          proto: "tcp".into(),
          ports: "8080".into(),
          source: "203.0.113.0/24".into(),
          policy: "allow".into(),
          description: "test".into(),
          priority: 1000,
        }),
      },
      note: None,
    },
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.code, ErrorCode::Forbidden);
  assert!(err.message.contains("改防火墙"));
  assert!(err.hint.as_deref().is_some_and(|h| {
    h.contains(
      "wharf ops account connect gcp --server s1 --allow power,firewall --wait",
    )
  }));
  assert_eq!(
    err.details.as_ref().unwrap()["missing_points"],
    json!(["firewall"])
  );

  // 3. 即使有防火墙写权限，也不允许修改组织/文件夹策略。
  store.lock().unwrap().permissions = CloudPoint::Firewall
    .gcp_check_permissions()
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
  let policy_err = super::super::plan(
    &state,
    CloudPlan {
      cloud: CloudAction::Firewall {
        server: "s1".into(),
        group: None,
        rule: Some(policy_choice),
        value: None,
      },
      note: None,
    },
  )
  .await
  .err()
  .unwrap();
  assert_eq!(policy_err.code, ErrorCode::InvalidInput);
  assert!(policy_err.message.contains("只读"));

  handle.abort();
}

#[tokio::test]
async fn gcp_firewall_fingerprint_conflict_multi_instance_and_lockout_rollback()
 {
  let _lock = connect::TEST_GCP_LOCK.lock().await;
  let store = Arc::new(Mutex::new(FakeGcpState::new(
    CloudPoint::Firewall
      .gcp_check_permissions()
      .iter()
      .map(|s| (*s).to_owned())
      .collect(),
    BTreeMap::from([("allow-http".into(), base_http_rule())]),
    vec![],
  )));
  let (base, handle) = start_fake_gcp(store.clone()).await;
  let _ep = EndpointGuard::set(base);
  let state = crate::rules::tests::test_state();
  setup_two_gcp_servers(&state).await;

  let probe_calls = Arc::new(AtomicUsize::new(0));
  let probe_cb = probe_calls.clone();
  state.hub.mock_agent("s2", false, move |op| {
    let AgentOp::Probe { targets } = op else {
      return Ok(json!(null));
    };
    let n = probe_cb.fetch_add(1, Ordering::SeqCst);
    // 改前基线成功，改后新连接连续失败，触发自动回滚。
    Ok(json!(vec![n == 0; targets.len()]))
  });

  // 1. 规则影响多台实例：列出已知服务器、标 lockout，且非 /0 deny 能正确反映“开放 → 部分开放”。
  let plan_req = || CloudPlan {
    cloud: CloudAction::Firewall {
      server: "s1".into(),
      group: None,
      rule: None,
      value: Some(FirewallRule {
        proto: "tcp".into(),
        ports: "80".into(),
        source: "203.0.113.50/32".into(),
        policy: "deny".into(),
        description: "block-one".into(),
        priority: 900,
      }),
    },
    note: None,
  };
  let stale_plan =
    super::super::plan(&state, plan_req()).await.unwrap();
  assert!(!stale_plan.plan.needs_confirm.is_empty());
  assert!(
    stale_plan.plan.items[0].impacts.contains(&Impact::Lockout)
  );
  assert!(
    stale_plan
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("s1") && w.contains("s2"))
  );
  assert!(
    stale_plan
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("ipv4 tcp/80 开放 → 部分开放"))
  );

  // 2. 并发指纹冲突：云端规则变化后拒绝写入。
  store.lock().unwrap().rules.get_mut("allow-http").unwrap()["priority"] =
    json!(999);
  let Step::Cloud { operation } = &stale_plan.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Firewall(update) = &operation.change else {
    panic!("应生成 Firewall 动作");
  };
  let snap = snapshot::load(&state.db).await.unwrap();
  let conflict = watch::run(
    &state,
    &snap,
    "run_stale",
    operation,
    update,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(conflict.code, ErrorCode::PlanStale);
  assert!(store.lock().unwrap().writes.is_empty());

  // 3. 重新预览并执行：假服务端返回默认 logConfig:{"enable":false}，仍须比对成功并在失联后完整回滚。
  let fresh_plan =
    super::super::plan(&state, plan_req()).await.unwrap();
  let Step::Cloud { operation } = &fresh_plan.steps[0].step else {
    panic!("应生成 Cloud 步骤");
  };
  let Change::Firewall(update) = &operation.change else {
    panic!("应生成 Firewall 动作");
  };
  let err = watch::run(
    &state,
    &snap,
    "run_rollback",
    operation,
    update,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .err()
  .unwrap();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert!(err.message.contains("已回滚"));
  {
    let g = store.lock().unwrap();
    assert_eq!(g.rules.len(), 1);
    assert!(g.rules.contains_key("allow-http"));
    assert!(g.writes.iter().any(|(m, _)| m == "POST"));
    assert!(g.writes.iter().any(|(m, _)| m == "DELETE"));
  }

  // 4. 中断恢复以云端回读为准，不重复提交写请求。
  let writes_before = store.lock().unwrap().writes.len();
  let mut resumed = update.as_ref().clone();
  resumed.lockout = false;
  resumed.mutation.before =
    Some(store.lock().unwrap().rules["allow-http"].clone());
  let mut edited = store.lock().unwrap().rules["allow-http"].clone();
  edited["description"] = json!("resumed-ok");
  resumed.mutation.after = Some(edited.clone());
  resumed.mutation.replace = false;
  resumed.mutation.new_id = None;
  store
    .lock()
    .unwrap()
    .rules
    .insert("allow-http".into(), edited);
  let record_json = json!({
    "run": "run_fw_resume",
    "seed": "seed_resume",
    "stage": "Writing",
    "deadline": 0,
    "online": [],
    "original": [],
    "probes": [],
    "pending_op": "op-patch-allow-http",
    "update": resumed,
  })
  .to_string();
  state
    .db
    .call(move |c| {
      db::set_setting(
        c,
        "cloud.firewall.run_fw_resume",
        Some(&record_json),
      )
    })
    .await
    .unwrap();
  watch::resume(
    &state,
    "run_fw_resume",
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap();
  assert_eq!(store.lock().unwrap().writes.len(), writes_before);

  handle.abort();
}

#[path = "gcp_edge_tests.rs"]
mod edge_tests;

#[path = "gcp_perm_tests.rs"]
mod perm_tests;
