use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  agent::AgentOp,
  plan::{Layer, PlanRequest},
  spec::{Change, PrivateAddr, PrivateNetwork, ServiceSpec},
  view::Perm,
};

use super::*;
use crate::{
  auth::Auth,
  planner::{Step, StepPlan},
  snapshot::Snapshot,
  world::{ServerRow, ServiceRow, World},
};

fn server_row(private_ip: Option<&str>) -> ServerRow {
  let mut settings = wharf_api_types::spec::ServerSettings::default();
  if let Some(ip) = private_ip {
    settings.private_addr = Some(PrivateAddr {
      ip: ip.into(),
      network: PrivateNetwork::Tailscale,
    });
  }
  ServerRow {
    settings,
    version: 1,
  }
}

fn service_row(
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

#[test]
fn contains_ip_respects_ipv4_and_ipv6_boundaries() {
  assert!(contains_ip("http://100.64.0.1:8317/v1", "100.64.0.1"));
  assert!(contains_ip("100.64.0.1", "100.64.0.1"));
  assert!(contains_ip("地址100.64.0.1端口", "100.64.0.1"));
  assert!(!contains_ip("http://100.64.0.10:8317", "100.64.0.1"));
  assert!(!contains_ip("1100.64.0.1", "100.64.0.1"));
  assert!(!contains_ip("100.64.0.1.2", "100.64.0.1"));

  assert!(contains_ip("http://[2001:db8::1]:8317", "2001:db8::1"));
  assert!(contains_ip("HOST=2001:DB8::1", "2001:db8::1"));
  assert!(!contains_ip("http://[2001:db8::10]:8317", "2001:db8::1"));
  assert!(!contains_ip("fe80::2001:db8::1", "2001:db8::1"));
  assert!(!contains_ip("2001:db8::1:2", "2001:db8::1"));
}

#[test]
fn host_only_ref_without_ports_and_spec_files_scanning() {
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1")));
  world.services.insert(
    "proxy".into(),
    service_row(
      "proxy",
      json!({
        "server": "s1",
        "source": { "compose": { "content": "services:\n  proxy:\n    image: fixture:1\n    network_mode: host\n" } }
      }),
      &[],
    ),
  );
  world.services.insert(
    "app".into(),
    service_row(
      "app",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "files": [{ "path": "/etc/app.conf", "content": "upstream=http://[[@proxy:host]]:8317" }]
      }),
      &[],
    ),
  );
  let snap = Snapshot {
    world: world.clone(),
    ..Default::default()
  };
  let net = snap.net(&world);

  // [[@proxy:host]] 不要求目标声明 ports；引用扫描覆盖 spec.files。
  assert!(
    crate::missing_refs::collect_plan_missing(&world, &snap)
      .is_empty()
  );
  assert_eq!(
    crate::refs::uses(&world.services["app"].spec),
    vec!["proxy".to_string()]
  );
  assert_eq!(
    crate::refs::resolve(
      "http://[[@proxy:host]]:8317",
      "app",
      &world,
      &net
    )
    .unwrap(),
    "http://100.64.0.1:8317"
  );
  // 未写 :host 时仍然要求目标声明端口。
  let err = crate::refs::resolve("[[@proxy]]", "app", &world, &net)
    .unwrap_err();
  assert!(err.message.contains("没有端口"));

  let host_ref =
    wharf_api_types::references::parse_service_ref("@proxy:host")
      .unwrap();
  crate::refs::validate_task_ref("sync", &world, &host_ref).unwrap();
  let both_ref =
    wharf_api_types::references::parse_service_ref("@proxy").unwrap();
  assert!(
    crate::refs::validate_task_ref("sync", &world, &both_ref)
      .is_err()
  );
}

#[test]
fn links_enter_uses_used_by_and_cycles_do_not_change_step_order() {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1")));
  world.services.insert(
    "a".into(),
    service_row(
      "a",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "files": [{ "path": "/etc/a.conf", "content": "host=[[@b:host]]" }],
        "links": { "b": "A 的管理面板上游" }
      }),
      &[],
    ),
  );
  world.services.insert(
    "b".into(),
    service_row(
      "b",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "links": { "a": "B 回调通知 A" }
      }),
      &[],
    ),
  );
  // 允许循环，校验通过且不死循环。
  world.validate_against(&World::default()).unwrap();

  let snap = Snapshot {
    world: world.clone(),
    ..Default::default()
  };
  let net = snap.net(&world);
  let view_a = crate::views::service_view(
    &state,
    &snap,
    &net,
    "a",
    None,
    &Default::default(),
  )
  .unwrap();
  let view_b = crate::views::service_view(
    &state,
    &snap,
    &net,
    "b",
    None,
    &Default::default(),
  )
  .unwrap();
  // a 同时有 [[@b:host]] 和 links.b，uses/used_by 去重为单一 b / a。
  assert_eq!(view_a.uses, vec!["b"]);
  assert_eq!(view_a.used_by, vec!["b"]);
  assert_eq!(view_b.uses, vec!["a"]);
  assert_eq!(view_b.used_by, vec!["a"]);

  // 关联不改变启停顺序，循环也不造成排序死循环。
  let mut steps = vec![
    StepPlan {
      items: vec![1],
      title: "起 a".into(),
      step: Step::ServiceUp {
        service: "a".into(),
        instance_id: None,
        expect: None,
        refresh_files_from: None,
        images: Default::default(),
      },
    },
    StepPlan {
      items: vec![2],
      title: "起 b".into(),
      step: Step::ServiceUp {
        service: "b".into(),
        instance_id: None,
        expect: None,
        refresh_files_from: None,
        images: Default::default(),
      },
    },
  ];
  crate::shared_volumes::sort_steps(&mut steps, &world, &world);
  assert_eq!(steps[0].title, "起 a");
  assert_eq!(steps[1].title, "起 b");

  // 新增指向不存在服务的关联会被拒绝。
  let mut bad = world.clone();
  bad
    .services
    .get_mut("a")
    .unwrap()
    .spec
    .links
    .insert("ghost".into(), "不存在".into());
  assert_eq!(
    bad.validate_against(&world).unwrap_err().code,
    ErrorCode::InvalidInput
  );
}

#[tokio::test]
async fn changing_links_has_zero_rebuild_and_legacy_data_plan_zero_diff()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1")));
  world.services.insert(
    "upstream".into(),
    service_row(
      "upstream",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
  );
  world.services.insert(
    "panel".into(),
    service_row(
      "panel",
      json!({ "server": "s1", "source": { "image": "fixture:1" } }),
      &[],
    ),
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
  let hash = |snap: &Snapshot, svc: &str| {
    crate::snapshot::service_hash(
      &snap.world,
      &snap.net(&snap.world),
      svc,
      &snap.render_values(&snap.world, svc),
      None,
    )
    .unwrap()
  };
  let upstream_hash = hash(&before, "upstream");
  let panel_hash = hash(&before, "panel");
  {
    let h_cp = panel_hash.clone();
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([
        {
          "project": "upstream",
          "hash": upstream_hash,
          "containers": [{
            "service": "upstream",
            "name": "upstream-upstream-1",
            "state": "running",
            "status": "Up",
            "image": "fixture:1",
          }]
        },
        {
          "project": "panel",
          "hash": h_cp,
          "containers": [{
            "service": "panel",
            "name": "panel-panel-1",
            "state": "running",
            "status": "Up",
            "image": "fixture:1",
          }]
        }
      ])),
      other => panic!("意外的 agent 请求：{other:?}"),
    });
  }
  // 旧数据无 links 时空计划零变化、零警告。
  let noop = crate::planner::make_plan_inner(
    &state,
    PlanRequest::default(),
    crate::snapshot::load(&state.db).await.unwrap(),
    false,
    true,
  )
  .await
  .unwrap();
  assert!(noop.plan.items.is_empty());
  assert!(noop.plan.warnings.is_empty());
  assert!(noop.steps.is_empty());

  // 修改 links 走配置快路：只有 Config 变更项，steps 为空（零容器重建）。
  let mut updated = before.world.services["panel"].spec.clone();
  updated.links.insert(
    "upstream".into(),
    "  管理面板 SQLite 里填的上游地址  ".into(),
  );
  let req = PlanRequest {
    changes: vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "panel".into(),
      spec: updated,
      adopt: None,
    }],
    ..Default::default()
  };

  // 受限令牌不允许新增指向范围外服务的关联。
  let scoped_auth = Auth {
    name: "scoped".into(),
    perms: BTreeSet::from([Perm::Read, Perm::Plan]),
    expires_at: None,
    allowed_from: vec![],
    services: Some(BTreeSet::from(["panel".into()])),
    human: false,
  };
  let forbidden = crate::token_scope::require_plan_request(
    &scoped_auth,
    &before.world,
    &req,
  )
  .unwrap_err();
  assert_eq!(forbidden.code, ErrorCode::Forbidden);

  let planned = crate::planner::make_plan(&state, req).await.unwrap();
  assert_eq!(planned.plan.items.len(), 1);
  assert_eq!(planned.plan.items[0].layer, Layer::Config);
  assert!(planned.steps.is_empty());

  let apply_writes = planned.writes;
  state
    .db
    .call(move |c| {
      for write in &apply_writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();

  let after = crate::snapshot::load(&state.db).await.unwrap();
  assert_eq!(
    after.world.services["panel"].spec.links["upstream"],
    "管理面板 SQLite 里填的上游地址"
  );
  assert_eq!(panel_hash, hash(&after, "panel"));

  // 写入 links 后再次跑空计划仍零变化、零重建。
  let after_noop = crate::planner::make_plan_inner(
    &state,
    PlanRequest::default(),
    crate::snapshot::load(&state.db).await.unwrap(),
    false,
    true,
  )
  .await
  .unwrap();
  assert!(after_noop.plan.items.is_empty());
  assert!(after_noop.plan.warnings.is_empty());
  assert!(after_noop.steps.is_empty());

  // 回滚设置合并保留当前 links。
  let historical: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": { "image": "fixture:0" }
  }))
  .unwrap();
  let merged = crate::rollback::merge_settings(
    historical,
    &after.world.services["panel"].spec,
    &mut Vec::new(),
  );
  assert_eq!(merged.links, after.world.services["panel"].spec.links);
}

#[tokio::test]
async fn move_and_rm_warn_all_three_sources_deduped_without_leaking_lines()
 {
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world
    .servers
    .insert("s1".into(), server_row(Some("100.64.0.1")));
  world
    .servers
    .insert("s2".into(), server_row(Some("100.64.0.2")));
  world.services.insert(
    "upstream".into(),
    service_row(
      "upstream",
      json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "ports": [{ "name": "http", "container": 8317, "host": 20001 }]
      }),
      &[("http", 20001)],
    ),
  );
  world.services.insert(
    "panel".into(),
    service_row(
      "panel",
      json!({
        "server": "s2",
        "source": { "image": "fixture:1" },
        "env": {
          "LEGACY_URL": "http://admin:SUPER_SECRET_PASS@100.64.0.1:20001/v1"
        },
        "files": [{
          "path": "/etc/panel.conf",
          "content": "a=[[@upstream:host]]\nb=[[@upstream:host]]"
        }],
        "links": { "upstream": "管理面板 SQLite 里填的上游地址" }
      }),
      &[],
    ),
  );
  world.services.insert(
    "legacy".into(),
    service_row(
      "legacy",
      json!({
        "server": "s2",
        "source": {
          "compose": {
            "content": "services:\n  legacy:\n    image: fixture:1\n    environment:\n      A: \"100.64.0.1:20001\"\n      B: \"100.64.0.1:20001\"\n"
          }
        },
        "env": { "OTHER": "http://100.64.0.10:20001" },
        "files": [{
          "path": "/etc/legacy.toml",
          "content": "token = \"SECRET_TOKEN_XYZ\"\naddr = \"100.64.0.1:20001\""
        }]
      }),
      &[],
    ),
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

  let snap = crate::snapshot::load(&state.db).await.unwrap();

  // 1) service move: 声明关联、自动引用、硬编码源机内网 IP 三种来源全提示且去重，且不泄露行内容。
  let mut moved_spec = snap.world.services["upstream"].spec.clone();
  moved_spec.server = "s2".into();
  let move_plan = crate::planner::make_plan_inner(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: "upstream".into(),
        spec: moved_spec,
        adopt: None,
      }],
      ..Default::default()
    },
    crate::snapshot::load(&state.db).await.unwrap(),
    false,
    true,
  )
  .await
  .unwrap();

  let move_item = move_plan
    .plan
    .items
    .iter()
    .find(|i| {
      i.address == "service/upstream" && i.layer == Layer::Config
    })
    .unwrap();
  assert!(move_item.dependents.iter().any(|d| {
    d.address == "service/panel"
      && d.kind == "service_link"
      && d.note.as_deref() == Some("管理面板 SQLite 里填的上游地址")
  }));
  assert!(move_item.dependents.iter().any(|d| {
    d.address == "service/panel"
      && d.kind == "service_ref"
      && d.field == "file:/etc/panel.conf"
  }));

  let panel_warnings: Vec<_> = move_plan
    .plan
    .warnings
    .iter()
    .filter(|w| impact_warning_service(w) == Some("panel"))
    .collect();
  assert_eq!(
    panel_warnings.len(),
    1,
    "{:?}",
    move_plan.plan.warnings
  );
  let cw = panel_warnings[0];
  assert!(
    cw.contains("声明关联（管理面板 SQLite 里填的上游地址）"),
    "{cw}"
  );
  assert!(cw.contains("自动引用（file:/etc/panel.conf）"), "{cw}");
  assert!(
    cw.contains("疑似硬编码源机 s1 内网 IP（env.LEGACY_URL）"),
    "{cw}"
  );

  let legacy_warnings: Vec<_> = move_plan
    .plan
    .warnings
    .iter()
    .filter(|w| impact_warning_service(w) == Some("legacy"))
    .collect();
  assert_eq!(
    legacy_warnings.len(),
    1,
    "{:?}",
    move_plan.plan.warnings
  );
  let lw = legacy_warnings[0];
  assert!(lw.contains("compose.content"), "{lw}");
  assert!(lw.contains("file:/etc/legacy.toml"), "{lw}");
  assert!(!lw.contains("env.OTHER"), "{lw}");

  // 绝不泄露写死 IP 所在行的密钥或内容。
  let warnings_text = move_plan.plan.warnings.join("\n");
  assert!(!warnings_text.contains("SUPER_SECRET_PASS"));
  assert!(!warnings_text.contains("SECRET_TOKEN_XYZ"));

  // check_apply 在无变更时通过。
  crate::dependent_confirm::check_apply(
    &state,
    &move_plan.plan,
    &move_plan.steps,
    &move_plan.writes,
  )
  .await
  .unwrap();

  // 受限令牌投影隐藏范围外下游服务名、备注与字段。
  let mut projected = move_plan.plan.clone();
  let scope = BTreeSet::from(["upstream".into()]);
  crate::dependent_confirm::project(
    &mut projected,
    Some(&scope),
    &BTreeSet::new(),
  );
  project_warnings(&mut projected, Some(&scope));
  // 计划里含范围外变更项时，接口会整份拒绝；这里只验证提醒和依赖列表的裁剪。
  let dependents: Vec<_> =
    projected.items.iter().map(|i| &i.dependents).collect();
  let proj_text =
    serde_json::to_string(&(&projected.warnings, dependents))
      .unwrap();
  assert!(!proj_text.contains("panel"));
  assert!(!proj_text.contains("legacy"));
  assert!(!proj_text.contains("管理面板 SQLite"));
  assert!(
    projected
      .warnings
      .iter()
      .any(|w| w.contains("另有 2 个超出令牌范围"))
  );

  // 2) service rm: 即使存在声明关联也能正常生成计划并列出下游与备注。
  // 先去掉 panel 的 [[@upstream:host]]（已有服务删除会先被 missing_refs 拦截 [[@...]]），保留 links 和硬编码 IP。
  let mut snap_rm = snap;
  snap_rm
    .world
    .services
    .get_mut("panel")
    .unwrap()
    .spec
    .files
    .clear();
  let rm_writes = snap_rm.world.writes_from(&World::default());
  state
    .db
    .call(move |c| {
      for write in &rm_writes {
        crate::db::apply_write(c, write)?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let snap_rm = crate::snapshot::load(&state.db).await.unwrap();
  let rm_plan = crate::planner::make_plan_inner(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveService {
        name: "upstream".into(),
        purge_data: false,
        routes: None,
        purge_public_data: false,
      }],
      ..Default::default()
    },
    snap_rm,
    false,
    true,
  )
  .await
  .unwrap();
  assert!(
    rm_plan
      .plan
      .needs_confirm
      .contains(&"service/upstream".to_string())
  );
  assert!(rm_plan.plan.items.iter().any(|item| {
    item.address == "service/upstream"
      && item.dependents.iter().any(|d| {
        d.address == "service/panel"
          && d.kind == "service_link"
          && d.note.as_deref()
            == Some("管理面板 SQLite 里填的上游地址")
      })
  }));
  assert!(
    rm_plan
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("删除 upstream 可能影响下游服务 panel：声明关联（管理面板 SQLite 里填的上游地址）")
        && w.contains("env.LEGACY_URL"))
  );
  assert!(rm_plan.plan.warnings.iter().any(
    |w| impact_warning_service(w) == Some("legacy")
      && w.contains("compose.content")
      && w.contains("file:/etc/legacy.toml")
  ));
  crate::dependent_confirm::check_apply(
    &state,
    &rm_plan.plan,
    &rm_plan.steps,
    &rm_plan.writes,
  )
  .await
  .unwrap();
}
