use super::dns::{
  DnsRemovals, classify_dns_records, dns_endpoint_changed,
  prefer_dns_record,
};
use super::gateway::{
  RemoteTunnelState, gateway_cleanup_items, gateway_items,
};
use super::infra::move_items;
use super::service::{changed_components, leftovers};
use super::*;

mod planning {
  use super::*;
  use crate::world::{RouteRow, ServerRow, ServiceRow};
  use wharf_api_types::{agent::ContainerInfo, spec::Limits};

  #[test]
  fn plaintext_hop_respects_tunnel_and_checks_paths() {
    use wharf_api_types::spec::{
      LinkMode, PrivateAddr, PrivateNetwork,
    };
    let mut world = world();
    let mut backend = world.services["app"].clone();
    backend.spec.server = "s2".into();
    world.services.insert("api".into(), backend);
    world.gateways.insert(
      "entry".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy","server":"s1"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    let mut net = Net::default();
    net.private.insert(
      "s2".into(),
      PrivateAddr {
        ip: "203.0.113.2".into(),
        network: PrivateNetwork::Lan,
      },
    );
    let mut route = serde_json::from_value::<RouteSpec>(json!({
      "hostname":"app.example.test", "service":"app", "gateway":"entry",
      "paths":[{"path":"/api/*","service":"api"}], "link":"tunnel"
    })).unwrap();
    assert!(plaintext_hop(&world, &net, &route).is_empty());
    route.link = LinkMode::Auto;
    let warnings = plaintext_hop(&world, &net, &route);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("/api/*"));
  }

  #[tokio::test]
  async fn upgrade_keeps_baseline_services_and_legacy_wire_data_without_drift()
   {
    use wharf_api_types::agent::AgentOp;

    // 按 6a088466 的持久化和渲染格式构造，指纹不从当前渲染器生成。
    const RAW: &str = "# 上游原文\nservices:\n  web:\n    image: alpine:3.20 # 保留注释\n";
    const OVERLAY: &str = "# 上游原文\nservices:\n  web:\n    mem_limit: 512m\n    cpus: \"0.5\"\n    image: alpine:3.20 # 保留注释\n";
    const IMAGE: &str = "# 由 Wharf 生成，不要手改。\nname: image-app\nservices:\n  image-app:\n    image: alpine:3.20\n    restart: unless-stopped\n    labels:\n      wharf.service: image-app\n";
    const BUILD: &str = "# 由 Wharf 生成，不要手改。\nname: build-app\nservices:\n  build-app:\n    image: wharf-build/build-app:bd4b6f94fd24\n    restart: unless-stopped\n    labels:\n      wharf.service: build-app\n";
    const TASK: &str = r#"{"server":"s1","schedule":"0 1 * * *","kind":"container","image":"alpine:3.20","command":"true","timeout_secs":600,"enabled":true,"notify":true}"#;
    const OLD_PLAN: &str = r#"{"plan_id":"p_old","status":"pending","created_at":"2026-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","base_versions":{"service/image-app":1},"items":[{"id":1,"address":"service/image-app","layer":"container","action":"update","impacts":["restart"],"reason":"配置变化"}],"host_access_checked":true,"host_requirements":[]}"#;
    const OLD_STEPS: &str = r#"[{"items":[1],"title":"部署 image-app","step":{"kind":"service_up","service":"image-app","instance_id":"svc_image-app","expect":"71796d3306dfd07176f3f1e3f58dff9708035f80daf4ecda6ead006441de7dfc"}}]"#;
    let rows = [
      (
        "image-app",
        "image-app",
        IMAGE,
        "71796d3306dfd07176f3f1e3f58dff9708035f80daf4ecda6ead006441de7dfc",
        json!({"server":"s1", "source":{"image":"alpine:3.20"}}),
      ),
      (
        "build-app",
        "build-app",
        BUILD,
        "65500a4f8d593f7e28f98f5172b237fbbef6597e0dc88622846afadf18cbb1cc",
        json!({"server":"s1", "source":{"build":{"git":{"repo":"https://example.test/build.git","ref":"main"}}}}),
      ),
      (
        "raw-app",
        "web",
        RAW,
        "d7ed9c6260581507af0be260f25c8cb5fc5bc539aef93cd6c427c7d2472b0748",
        json!({"server":"s1", "source":{"compose":{"content":RAW}}}),
      ),
      (
        "overlay-app",
        "web",
        OVERLAY,
        "47ea1fe3386e523a567d6a2026cb88ce34abb0f51d785e9bc6b6bc611ebb1523",
        json!({"server":"s1", "source":{"compose":{"content":RAW}}, "container":"web",
          "limits":{"memory_mb":512,"cpu_milli":500}}),
      ),
    ];
    let state = crate::rules::tests::test_state();
    let statuses: Vec<_> = rows.iter().map(|(service, component, _, hash, _)| json!({
      "project": service, "hash": hash,
      "containers": [{ "service": component, "name": format!("{service}-{component}-1"),
        "state": "running", "status": "Up", "image":"alpine:3.20" }],
    })).collect();
    state.db.call({
      let rows = rows.clone();
      move |c| {
        use rusqlite::params;
        c.execute("INSERT INTO resources VALUES ('server','s1','{}','{}',1,0,0)", []).map_err(db::sql_err)?;
        db::set_setting(c, crate::service_defaults::KEY, Some(r#"{"timezone":"UTC","limits":{"memory_mb":256}}"#))?;
        for (service, _, compose, hash, spec) in rows {
          let instance = format!("svc_{service}");
          let mut meta = json!({"instance_id": instance});
          let commit = if service == "build-app" {
            let commit = "b".repeat(40);
            meta["commit"] = json!(commit);
            Some(commit)
          } else {
            meta["pins"] = json!({"alpine:3.20": format!("sha256:{}", "a".repeat(64))});
            None
          };
          let images = if let Some(digest) = meta["pins"]["alpine:3.20"].as_str() {
            json!([{"image":"alpine:3.20", "id":"sha256:local", "digest":format!("alpine@{digest}")}])
          } else {
            json!([])
          };
          c.execute("INSERT INTO resources VALUES ('service',?1,?2,?3,1,0,0)",
            params![service, spec.to_string(), meta.to_string()]).map_err(db::sql_err)?;
          c.execute(
            "INSERT INTO deployments (service,server,run_id,hash,compose,images,created_at,spec,instance_id,commit_sha,started)
             VALUES (?1,'s1','old-run',?2,?3,?4,1,?5,?6,?7,1)",
            params![service, hash, compose, images.to_string(), spec.to_string(), instance, commit],
          ).map_err(db::sql_err)?;
        }
        c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('old-task',?1,0,0)", [TASK]).map_err(db::sql_err)?;
        c.execute("INSERT INTO plans VALUES ('p_old','pending',?1,?2,'[]',0,0)", [OLD_PLAN, OLD_STEPS]).map_err(db::sql_err)?;
        Ok(())
      }
    }).await.unwrap();
    let legacy_statuses = statuses.clone();
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!(legacy_statuses)),
      _ => panic!("存量服务的空计划只需要旧 agent 的状态接口"),
    });
    state.hub.disable_mock_runtime_options("s1");
    let snap = snapshot::load(&state.db).await.unwrap();
    for (service, _, compose, hash, _) in rows {
      let rendered = snapshot::service_resolved(
        &snap.world,
        &snap.net(&snap.world),
        service,
        &BTreeMap::new(),
      )
      .unwrap();
      assert_eq!(
        rendered,
        (compose.into(), hash.into()),
        "{service}"
      );
    }
    let planned =
      make_plan(&state, PlanRequest::default()).await.unwrap();
    assert!(
      planned.plan.items.is_empty(),
      "{:?}",
      planned.plan.items
    );
    assert!(planned.steps.is_empty() && planned.writes.is_empty());

    let mut upgraded = statuses;
    upgraded.iter_mut().find(|p| p["project"] == "raw-app").unwrap()["containers"]
      .as_array_mut().unwrap().push(json!({
        "service":"init", "name":"raw-app-init-1", "state":"exited", "exit_code":0, "restart_policy":"no"
      }));
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!(upgraded)),
      _ => panic!("升级后健康项目不应进入部署"),
    });
    let planned =
      make_plan(&state, PlanRequest::default()).await.unwrap();
    assert!(
      planned.plan.items.is_empty(),
      "{:?}",
      planned.plan.items
    );
    assert!(planned.steps.is_empty() && planned.writes.is_empty());

    let tasks = crate::tasks::load(&state).await.unwrap();
    assert_eq!(
      serde_json::to_value(&tasks[0].1).unwrap(),
      serde_json::from_str::<Value>(TASK).unwrap()
    );
    let old = crate::apply::load_plan(&state, "p_old").await.unwrap();
    assert_eq!(old.items[0].address, "service/image-app");
    assert_eq!(old.items[0].impacts, [Impact::Restart]);
    state
      .db
      .call_credentials(move |c, key| {
        let err =
          crate::apply::require_fresh(c, key, &old, None, None, None)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PlanStale);
        assert!(err.message.contains("service/raw-app"));
        Ok(())
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn clone_plan_reserves_copy_confirmation_and_requires_both_scopes()
   {
    use wharf_api_types::{agent::AgentOp, plan::ServiceAction};
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let row = world.services.get_mut("app").unwrap();
    row.spec.stopped = true;
    row.spec.volumes = serde_json::from_value(
      json!([{"name":"data","target":"/data"}]),
    )
    .unwrap();
    let snap = || Snapshot {
      world: world.clone(),
      ..Default::default()
    };
    let request = || PlanRequest {
      service_action: Some(ServiceAction::Clone {
        source: "app".into(),
        target: "copy".into(),
        server: None,
        copy_data: true,
      }),
      ..Default::default()
    };
    let err = make_service_action_plan(
      &state,
      request(),
      snap(),
      Some(&["app".into()].into()),
      false,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, ErrorCode::Forbidden);
    state.hub.mock_agent("s1", false, |_| {
      panic!("旧 agent 不应收到克隆操作")
    });
    let err = make_plan_inner(&state, request(), snap(), false, true)
      .await
      .err()
      .unwrap();
    assert_eq!(err.code, ErrorCode::AgentFailed);
    state.hub.mock_safe_migrate_agent("s1",|op,_| Some(Ok(match op {
      AgentOp::ProjectStatus{..}=> json!([{"project":"app","hash":"fixture","containers":[]}]),
      AgentOp::ProjectMounts{..}=>json!({}),
      AgentOp::BindMountUsers(_)=>json!([]),
      AgentOp::ServiceCopy(wharf_api_types::agent::ServiceCopy::Check{..})=>json!({"committed":false}),
      AgentOp::DirSpace{..}=>json!({"data_bytes":1024,"fs_avail_bytes":1073741824_u64,"fs_total_bytes":2147483648_u64}),
      _=>panic!("克隆预览不得创建项目、目录或执行搬运"),
    })));
    state.hub.enable_mock_service_copy("s1");
    let planned =
      make_plan_inner(&state, request(), snap(), false, true)
        .await
        .unwrap();
    assert_eq!(planned.plan.needs_confirm, ["service/copy"]);
    assert!(planned.writes.is_empty());
    assert!(matches!(planned.steps[0].step, Step::CloneData { .. }));
    assert!(
      planned
        .steps
        .iter()
        .any(|step| matches!(step.step, Step::ServiceUp { .. }))
    );
    assert!(planned.plan.items.iter().any(|item| {
      item.after.as_ref().is_some_and(|v| v["stopped"] == true)
    }));
  }

  #[tokio::test]
  async fn clone_strips_dangling_and_out_of_scope_links() {
    use wharf_api_types::{agent::AgentOp, plan::ServiceAction};

    let state = crate::rules::tests::test_state();
    let mut world = world();
    let mut extra = world.services["app"].clone();
    extra.spec.ports.clear();
    extra.host_ports.clear();
    let mut peer = extra.clone();
    peer.instance_id = "svc_peer".into();
    world.services.insert("peer".into(), peer);
    let mut secret = extra;
    secret.instance_id = "svc_secret".into();
    world.services.insert("secret".into(), secret);

    let row = world.services.get_mut("app").unwrap();
    row.spec.stopped = true;
    row.spec.links.insert("peer".into(), "范围内部".into());
    row.spec.links.insert("secret".into(), "范围外".into());
    row.spec.links.insert("ghost".into(), "目标已删".into());

    state.hub.mock_safe_migrate_agent("s1", |op, _| {
      Some(Ok(match op {
        AgentOp::ProjectStatus { .. } => {
          json!([{"project":"app","hash":"fixture","containers":[]}])
        }
        AgentOp::ProjectMounts { .. } => json!({}),
        AgentOp::BindMountUsers(_) => json!([]),
        AgentOp::ServiceCopy(
          wharf_api_types::agent::ServiceCopy::Check { .. },
        ) => json!({"committed":false}),
        _ => panic!("克隆预览不应执行写操作"),
      }))
    });
    state.hub.enable_mock_service_copy("s1");

    let scoped = BTreeSet::from([
      "app".into(),
      "copy-scoped".into(),
      "peer".into(),
    ]);
    let scoped_plan = make_service_action_plan(
      &state,
      PlanRequest {
        service_action: Some(ServiceAction::Clone {
          source: "app".into(),
          target: "copy-scoped".into(),
          server: None,
          copy_data: false,
        }),
        ..Default::default()
      },
      Snapshot {
        world: world.clone(),
        ..Default::default()
      },
      Some(&scoped),
      false,
    )
    .await
    .unwrap();
    let scoped_cfg = scoped_plan
      .plan
      .items
      .iter()
      .find(|item| {
        item.address == "service/copy-scoped"
          && item.layer == Layer::Config
      })
      .unwrap();
    assert_eq!(
      scoped_cfg.after.as_ref().unwrap()["links"],
      json!({"peer": "范围内部"})
    );

    let admin_plan = make_service_action_plan(
      &state,
      PlanRequest {
        service_action: Some(ServiceAction::Clone {
          source: "app".into(),
          target: "copy-admin".into(),
          server: None,
          copy_data: false,
        }),
        ..Default::default()
      },
      Snapshot {
        world,
        ..Default::default()
      },
      None,
      true,
    )
    .await
    .unwrap();
    let admin_cfg = admin_plan
      .plan
      .items
      .iter()
      .find(|item| {
        item.address == "service/copy-admin"
          && item.layer == Layer::Config
      })
      .unwrap();
    assert_eq!(
      admin_cfg.after.as_ref().unwrap()["links"],
      json!({"peer": "范围内部", "secret": "范围外"})
    );
  }

  #[tokio::test]
  async fn copy_apply_rechecks_capability_before_plan_and_run_writes()
  {
    use wharf_api_types::{
      agent::{AgentOp, ServiceCopy},
      plan::{ApplyRequest, ServiceAction},
      view::Perm,
    };
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let row = world.services.get_mut("app").unwrap();
    row.spec.stopped = true;
    row.spec.volumes = serde_json::from_value(
      json!([{"name":"data","target":"/data"}]),
    )
    .unwrap();
    state
      .db
      .call(move |c| {
        for write in world.writes_from(&World::default()) {
          db::apply_write(c, &write)?;
        }
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_safe_migrate_agent("s1", |op, _| Some(Ok(match op {
      AgentOp::ProjectStatus { .. } => json!([{"project":"app","hash":"fixture","containers":[]}]),
      AgentOp::ProjectMounts { .. } => json!({}),
      AgentOp::BindMountUsers(_) => json!([]),
      AgentOp::ServiceCopy(ServiceCopy::Check { .. }) => json!({"committed":false}),
      AgentOp::DirSpace { .. } => json!({"data_bytes":1024,"fs_avail_bytes":1073741824_u64,"fs_total_bytes":2147483648_u64}),
      _ => panic!("计划中只能读"),
    })));
    state.hub.enable_mock_service_copy("s1");
    let request = PlanRequest {
      service_action: Some(ServiceAction::Clone {
        source: "app".into(),
        target: "copy".into(),
        server: None,
        copy_data: true,
      }),
      ..Default::default()
    };
    let snap = snapshot::load(&state.db).await.unwrap();
    let planned = make_plan_inner(&state, request, snap, false, true)
      .await
      .unwrap();
    save(&state, &planned).await.unwrap();
    state.hub.mock_safe_migrate_agent("s1", |_, _| {
      panic!("旧 agent 不得收到请求")
    });
    let result = crate::apply::start(
      state.clone(),
      ApplyRequest {
        plan_id: planned.plan.plan_id.clone(),
        confirm: vec!["service/copy".into()],
        skip_snapshot: false,
        verify_before_dns: None,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin, Perm::Apply, Perm::Confirm]),
      None,
    )
    .await;
    assert_eq!(result.err().unwrap().code, ErrorCode::AgentFailed);
    assert_eq!(
      crate::apply::load_plan(&state, &planned.plan.plan_id)
        .await
        .unwrap()
        .status,
      PlanStatus::Pending
    );
    state
      .db
      .call(|c| {
        let runs: u64 = c
          .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
          .map_err(db::sql_err)?;
        assert_eq!(runs, 0);
        assert!(crate::pending::load(c)?.clones.is_empty());
        Ok(())
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn batch_update_refreshes_stopped_project_when_only_pin_changed()
   {
    use wharf_api_types::{agent::AgentOp, plan::ServiceAction};
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let before = format!("sha256:{}", "a".repeat(64));
    let after = format!("sha256:{}", "b".repeat(64));
    let row = world.services.get_mut("app").unwrap();
    row.spec.stopped = true;
    row.spec.tags.insert("test".into());
    row.spec.source = Source::Image("alpine:3.20".into());
    row.pins.insert("alpine:3.20".into(), before.clone());
    let mut snap = Snapshot {
      world,
      ..Default::default()
    };
    let hash = snapshot::service_hash(
      &snap.world,
      &snap.net(&snap.world),
      "app",
      &BTreeMap::new(),
      None,
    )
    .unwrap();
    snap.applied.insert("app".into(), serde_json::from_value(json!({
      "hash":hash,"at":"2026-01-01T00:00:00Z","digests":{"alpine:3.20":before},
    })).unwrap());
    state.hub.mock_agent("s1", false, {
      let after = after.clone();
      move |op| Ok(match op {
        AgentOp::ProjectStatus { .. } => json!([{
          "project":"app","hash":hash,"containers":[{"service":"app","name":"app-1","state":"exited"}]
        }]),
        AgentOp::ResolveImages(_) => json!([{"image":"alpine:3.20","digest":after}]),
        _ => panic!("批量预览不得部署"),
      })
    });
    let request = PlanRequest {
      service_action: Some(ServiceAction::Update {
        tag: "test".into(),
      }),
      ..Default::default()
    };
    let planned = make_plan_inner(&state, request, snap, false, true)
      .await
      .unwrap();
    assert!(planned.steps.iter().any(|s| matches!(&s.step, Step::ServiceUp { service, .. } if service == "app")));
    assert!(planned.writes.iter().any(|write| matches!(write, Write::Upsert { name, spec, meta, .. }
      if name == "app" && spec["stopped"] == true && meta["pins"]["alpine:3.20"].as_str() == Some(after.as_str()))));
  }

  #[tokio::test]
  async fn config_clone_uses_legacy_rpcs_and_keeps_runtime_options() {
    use wharf_api_types::{agent::AgentOp, plan::ServiceAction};
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let row = world.services.get_mut("app").unwrap();
    row.spec.command = Some(vec!["serve".into()]);
    row.spec.shm_size = Some(64 << 20);
    row.spec.volumes.clear();
    let request = PlanRequest {
      service_action: Some(ServiceAction::Clone {
        source: "app".into(),
        target: "copy".into(),
        server: None,
        copy_data: false,
      }),
      ..Default::default()
    };
    state.hub.mock_safe_migrate_agent("s1", |op, _| {
      Some(Ok(match op {
        AgentOp::ProjectStatus { projects, .. } => json!(
          projects
            .into_iter()
            .map(|p| json!({"project":p,"containers":[]}))
            .collect::<Vec<_>>()
        ),
        AgentOp::ProjectMounts { .. } => json!({}),
        _ => panic!("配置克隆应只用旧 RPC 做预检"),
      }))
    });
    let planned = make_plan_inner(
      &state,
      request,
      Snapshot {
        world,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(planned.plan.items.iter().any(|item| {
      item.after.as_ref().is_some_and(|spec| {
        spec["stopped"] == true
          && spec["command"] == json!(["serve"])
          && spec["shm_size"].as_u64() == Some(64 << 20)
      })
    }));
  }

  #[test]
  fn cross_machine_clone_rejects_unverified_external_network() {
    let mut world = world();
    let row = world.services.get_mut("app").unwrap();
    row.spec.volumes.clear();
    row.spec.source = serde_json::from_value(json!({
      "compose":{"content":"services: {web: {image: alpine, networks: [shared]}}\nnetworks: {shared: {external: true}}"}
    })).unwrap();
    let snap = Snapshot {
      world,
      ..Default::default()
    };
    let error =
      service_clone::validate_source(&snap, "app", "s2", false)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(error.message.contains("外部 Compose 网络"));
  }

  #[tokio::test]
  async fn rename_plan_rejects_a_service_with_backup_before_agent_calls()
   {
    use wharf_api_types::plan::ServiceAction;
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let row = world.services.get_mut("app").unwrap();
    row.spec.stopped = true;
    row.spec.backup =
      Some(serde_json::from_value(json!({"to":"s1"})).unwrap());
    state.hub.mock_agent("s1", false, |_| {
      panic!("有备份的服务不应访问 agent")
    });
    let snap = Snapshot {
      world,
      applied: [(
        "app".into(),
        serde_json::from_value(json!({
          "hash":"fixture","at":"2025-01-01T00:00:00Z"
        }))
        .unwrap(),
      )]
      .into(),
      ..Default::default()
    };
    let request = PlanRequest {
      service_action: Some(ServiceAction::Rename {
        source: "app".into(),
        target: "new".into(),
      }),
      ..Default::default()
    };
    let err = make_plan_inner(&state, request, snap, false, true)
      .await
      .err()
      .unwrap();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(err.message.contains("备份"));
    assert!(err.hint.unwrap().contains("克隆"));
  }

  #[tokio::test]
  async fn monitor_headers_require_upgraded_agent_during_plan() {
    let state = crate::rules::tests::test_state();
    let world = world();
    let mut spec = world.services["app"].spec.clone();
    spec.monitor = Some(wharf_api_types::spec::MonitorSpec {
      headers: BTreeMap::from([(
        "Host".into(),
        "app.example.test".into(),
      )]),
      ..Default::default()
    });
    state.hub.mock_agent("s1", false, |_| {
      panic!("能力不足时不应访问 agent")
    });
    let result = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name: "app".into(),
          spec,
          adopt: None,
        }],
        ..Default::default()
      },
      Snapshot {
        world,
        ..Default::default()
      },
      false,
      true,
    )
    .await;
    let Some(error) = result.err() else {
      panic!("旧 agent 应被拦下");
    };
    assert_eq!(error.code, wharf_api_types::ErrorCode::Conflict);
    assert!(error.hint.unwrap().contains("wharf ops upgrade"));
  }

  #[tokio::test]
  async fn replan_after_failed_privileged_deploy_requires_item_confirmation()
   {
    use wharf_api_types::{
      ErrorCode,
      agent::AgentOp,
      plan::ApplyRequest,
      view::{Applied, Perm},
    };
    let state = crate::rules::tests::test_state();
    let mut current = world();
    current
      .servers
      .insert("s2".into(), current.servers["s1"].clone());
    current.servers.get_mut("s1").unwrap().settings.host_docker =
      true;
    let app = current.services.get_mut("app").unwrap();
    app.host_ports.clear();
    let spec = &mut app.spec;
    spec.ports.clear();
    spec.source = Source::Compose {
      content: Some("services: {app: {image: 'nginx:1'}}".into()),
      file: None,
    };
    let previous_spec = spec.clone();
    let previous_hash = hash_of(&current);
    let app = current.services.get_mut("app").unwrap();
    app.spec.source = Source::Compose {
      content: Some(
        "services: {app: {image: 'nginx:1', cap_add: [CHOWN]}}"
          .into(),
      ),
      file: None,
    };
    app
      .pins
      .insert("nginx:1".into(), format!("sha256:{}", "a".repeat(64)));
    let mut previous: Applied = serde_json::from_value(json!({
      "hash": previous_hash, "at": "2026-11-28T00:00:00Z", "digests": app.pins
    })).unwrap();
    previous.spec = Some(previous_spec);
    let writes = current.writes_from(&World::default());
    state.db.call(move |c| {
      for write in &writes {
        db::apply_write(c, write)?;
      }
      c.execute("INSERT INTO agents (server, public_key) VALUES ('s2', 'fixture-key')", [])
        .map_err(db::sql_err)?;
      db::set_setting(c, crate::core_node::SERVER_KEY, Some("s2"))?;
      db::set_setting(c, crate::core_node::PUBKEY_KEY, Some("fixture-key"))
    }).await.unwrap();
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([
        {"project":"app", "hash":previous_hash, "containers":[container("running")]}
      ])),
      _ => panic!("意外的 agent 请求"),
    });

    let planned = make_plan_inner(
      &state,
      PlanRequest::default(),
      Snapshot {
        world: current,
        deployed: BTreeMap::from([("app".into(), "s1".into())]),
        applied: BTreeMap::from([("app".into(), previous)]),
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(planned.writes.is_empty());
    assert_eq!(planned.plan.needs_confirm, ["service/app"]);
    assert!(planned.steps.iter().any(|entry| {
      matches!(&entry.step, Step::ServiceUp { service, .. } if service == "app")
        && planned.plan.items.iter().any(|item| {
          entry.items.contains(&item.id) && item.impacts.contains(&Impact::Privilege)
        })
    }));
    save(&state, &planned).await.unwrap();
    let perms = BTreeSet::from([Perm::Apply, Perm::Host]);
    let apply = |confirm| {
      crate::apply::start(
        state.clone(),
        ApplyRequest {
          plan_id: planned.plan.plan_id.clone(),
          confirm,
          verify_before_dns: None,
          skip_snapshot: false,
          confirm_within_secs: None,
          wait_lock_secs: None,
        },
        &perms,
        None,
      )
    };
    let error = apply(vec![]).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::ConfirmRequired);
    let error =
      apply(vec!["service/app".into()]).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Forbidden);
    assert!(error.hint.unwrap().contains("confirm"));

    state.db.call(|c| {
      c.execute(
        "UPDATE plans SET body = json_set(json_remove(body, '$.deployment_privilege_reviewed', '$.needs_confirm', '$.needs_host', '$.items[0].host_access', '$.items[0].impacts'), '$.host_requirements', json('[]'))",
        [],
      ).map_err(db::sql_err)?;
      Ok(())
    }).await.unwrap();
    let error = apply(vec![]).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::PlanStale);
  }

  #[tokio::test]
  async fn container_agent_group_conflict_suggests_numeric_gid_during_plan()
   {
    use wharf_api_types::{ErrorCode, agent::AgentOp, spec::Change};
    let state = crate::rules::tests::test_state();
    let world = world();
    let mut spec = world.services["app"].spec.clone();
    spec.group_add.push("host:video".into());
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ReadHostGroups { groups } => {
        assert_eq!(groups, ["video"]);
        Err(ApiError::new(
          ErrorCode::Conflict,
          "容器化 agent 没有宿主机组的只读通道",
        ))
      }
      _ => panic!("意外的 agent 请求"),
    });
    let error = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![Change::UpsertService {
          no_defaults: false,
          name: "app".into(),
          spec,
          pins: None,
          commit: None,
          migrate: None,
          adopt: None,
        }],
        ..Default::default()
      },
      Snapshot {
        world,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(error.code, ErrorCode::Conflict);
    let hint = error.hint.unwrap();
    assert!(
      hint.contains("getent group video")
        && hint.contains("--add-group")
    );
  }

  #[tokio::test]
  async fn never_unpin_selects_local_image_without_registry_lookup() {
    use wharf_api_types::{
      agent::AgentOp,
      spec::{Change, ImagePullMode},
    };
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let app = world.services.get_mut("app").unwrap();
    app.spec.pull_policy = Some(ImagePullMode::Never);
    app
      .pins
      .insert("nginx:1".into(), format!("sha256:{}", "a".repeat(64)));
    let spec = app.spec.clone();
    let hash = hash_of(&world);
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([
        {"project":"app", "hash":hash, "containers":[container("running")]}
      ])),
      AgentOp::InspectLocalImages { images } => {
        assert_eq!(images, ["nginx:1"]);
        Ok(json!([{"image":"nginx:1", "id":"sha256:local"}]))
      }
      _ => panic!("never 不应访问镜像仓库"),
    });
    let planned = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![Change::UpsertService {
          no_defaults: false,
          name: "app".into(),
          spec,
          pins: Some(BTreeMap::new()),
          commit: None,
          migrate: None,
          adopt: None,
        }],
        ..Default::default()
      },
      Snapshot {
        world,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(planned.steps.iter().any(|entry| matches!(
      &entry.step, Step::ServiceUp { images, .. }
        if images.pins.is_empty() && images.local["nginx:1"] == "sha256:local"
    )));
  }

  #[tokio::test]
  async fn live_limit_precheck_drift_keeps_rebuild_step() {
    use wharf_api_types::{
      ErrorCode, agent::AgentOp, spec::Limits, view::Applied,
    };
    let state = crate::rules::tests::test_state();
    let mut current = world();
    current.services.get_mut("app").unwrap().spec.limits =
      Some(Limits {
        cpu_milli: Some(500),
        ..Default::default()
      });
    let old_hash = hash_of(&current);
    let mut desired = current.clone();
    desired
      .services
      .get_mut("app")
      .unwrap()
      .spec
      .limits
      .as_mut()
      .unwrap()
      .cpu_milli = Some(750);
    let mut previous: Applied = serde_json::from_value(json!({
      "hash":old_hash, "at":"2026-11-28T00:00:00Z", "image_ids":{"nginx:1":"sha256:id"}
    })).unwrap();
    previous.spec = Some(current.services["app"].spec.clone());
    let snap = Snapshot {
      world: current.clone(),
      deployed: BTreeMap::from([("app".into(), "s1".into())]),
      applied: BTreeMap::from([("app".into(), previous)]),
      ..Default::default()
    };
    let live = live(Some(old_hash), vec![container("running")]);
    let mut b = plan(&current, &desired, &live);
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ProjectCheckLimits(job) => {
        assert_eq!(job.changes["app"].before.cpu_milli, Some(500));
        Err(ApiError::new(ErrorCode::PlanStale, "容器配置已变"))
      }
      _ => panic!("意外的 agent 请求"),
    });
    choose_live_limits(
      &state,
      (&snap, &current, &desired),
      &Net::default(),
      &live,
      &mut b,
    )
    .await
    .unwrap();
    assert!(matches!(&b.steps[0].step, Step::ServiceUp { .. }));
    assert!(b.items[0].impacts.contains(&Impact::Restart));
    assert!(b.items[0].reason.contains("实际配置"));
  }

  #[test]
  fn different_resolved_gid_requires_deployment_confirmation() {
    use wharf_api_types::view::Applied;
    let mut current = world();
    let app = current.services.get_mut("app").unwrap();
    app.spec.group_add.push("host:video".into());
    app.host_groups.insert("video".into(), 44);
    let hash = hash_of(&current);
    let mut previous: Applied = serde_json::from_value(json!({
      "hash":hash, "at":"2026-11-28T00:00:00Z"
    }))
    .unwrap();
    previous.spec = Some(current.services["app"].spec.clone());
    previous.compose = Some(
      snapshot::service_template(&current, &Net::default(), "app")
        .unwrap(),
    );
    let snap = Snapshot {
      world: current.clone(),
      deployed: BTreeMap::from([("app".into(), "s1".into())]),
      applied: BTreeMap::from([("app".into(), previous)]),
      ..Default::default()
    };
    let status = live(Some(hash), vec![container("running")]);
    for gid in [44, 104] {
      let mut desired = current.clone();
      let row = desired.services.get_mut("app").unwrap();
      row.spec.env.insert("MODE".into(), "new".into());
      row.host_groups.insert("video".into(), gid);
      let writes = desired.writes_from(&current);
      let mut b = Builder::default();
      service_items(
        &mut b,
        &snap,
        &current,
        &desired,
        &Net::default(),
        &status,
        &writes,
      )
      .unwrap();
      let planned = finish_plan(
        &snap,
        &desired,
        b,
        writes,
        BTreeSet::new(),
        None,
      );
      assert_eq!(
        planned.plan.needs_confirm.contains(&"service/app".into()),
        gid != 44
      );
    }
  }

  #[tokio::test]
  async fn rollback_warning_skips_offline_server_and_new_gateway() {
    use wharf_api_types::spec::Change;

    let state = crate::rules::tests::test_state();
    let mut world = world();
    let gateway = Change::UpsertGateway {
      name: "edge".into(),
      spec: serde_json::from_value(
        json!({"kind":"caddy","server":"s1","tls":"off"}),
      )
      .unwrap(),
    };
    let spec = serde_json::from_value(json!({
      "server": "s1",
      "source": {"compose": {"content": format!(
        "services: {{app: {{image: 'app@sha256:{}'}}}}", "a".repeat(64)
      )}}
    }))
    .unwrap();
    let service = Change::UpsertService {
      no_defaults: false,
      name: "app".into(),
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    };
    let warning = crate::apply::safe_rollback_warning("s1");
    let planned = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![service, gateway.clone()],
        ..Default::default()
      },
      Snapshot {
        world: world.clone(),
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(
      planned
        .steps
        .iter()
        .any(|s| matches!(s.step, Step::ServiceUp { .. }))
    );
    assert!(
      planned
        .steps
        .iter()
        .any(|s| matches!(s.step, Step::GatewaySync { .. }))
    );
    assert!(!planned.plan.warnings.contains(&warning));

    world.services.clear();
    state.hub.mock_agent("s1", false, |op| match op {
      wharf_api_types::agent::AgentOp::ProjectStatus { .. } => {
        Ok(json!([]))
      }
      _ => panic!("意外的 agent 请求"),
    });
    let planned = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![gateway],
        ..Default::default()
      },
      Snapshot {
        world,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(planned.plan.items.iter().any(|i| i.layer
      == Layer::Gateway
      && i.action == Action::Create));
    assert!(!planned.plan.warnings.contains(&warning));
  }

  #[test]
  fn explicit_rollback_from_empty_pins_reports_version_switch() {
    let current = world();
    let mut desired = current.clone();
    desired
      .services
      .get_mut("app")
      .unwrap()
      .pins
      .insert("nginx:1".into(), format!("sha256:{}", "a".repeat(64)));
    let writes = desired.writes_from(&current);
    let hash = hash_of(&current);
    let mut b = Builder {
      explicit_pins: BTreeSet::from(["app".into()]),
      ..Default::default()
    };
    config_items(&mut b, &current, &desired, &writes);
    service_items(
      &mut b,
      &Snapshot {
        world: current.clone(),
        applied: BTreeMap::from([(
          "app".into(),
          serde_json::from_value(json!({
            "hash": hash, "at": "2026-11-28T00:00:00Z",
            "image": "nginx:1", "image_id": "old-image"
          }))
          .unwrap(),
        )]),
        ..Default::default()
      },
      &current,
      &desired,
      &Net::default(),
      &live(Some(hash), vec![container("running")]),
      &writes,
    )
    .unwrap();
    assert!(
      b.steps
        .iter()
        .any(|s| matches!(s.step, Step::ServiceUp { .. }))
    );
    let config =
      b.items.iter().find(|i| i.layer == Layer::Config).unwrap();
    assert_eq!(config.reason, "切换固定镜像版本");
  }

  #[test]
  fn p23_2_legacy_spec_hash_and_plan_keep_their_bytes() {
    let mut world = world();
    let input = json!({
      "server": "s1",
      "source": {"image": "nginx:1"},
      "ports": [{"name": "http", "container": 80}],
      "volumes": [{"name": "data", "target": "/data", "read_only": true}]
    });
    let row = world.services.get_mut("app").unwrap();
    row.spec = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(&row.spec).unwrap(), input);
    let legacy_yaml = concat!(
      "# 由 Wharf 生成，不要手改。\n",
      "name: app\nservices:\n  app:\n    image: nginx:1\n",
      "    restart: unless-stopped\n    ports:\n    - 127.0.0.1:21000:80\n",
      "    volumes:\n    - /srv/app/data:/data:ro\n",
      "    labels:\n      wharf.service: app\n"
    );
    let fingerprint = crate::render::hash(legacy_yaml);
    assert_eq!(hash_of(&world), fingerprint);
    let planned = plan(
      &world,
      &world,
      &live(Some(fingerprint), vec![container("running")]),
    );
    assert!(planned.steps.is_empty() && planned.items.is_empty());

    let raw = r#"{"kind":"service_up","service":"app"}"#;
    let step: Step = serde_json::from_str(raw).unwrap();
    assert!(matches!(
      &step,
      Step::ServiceUp {
        refresh_files_from: None,
        ..
      }
    ));
    assert_eq!(
      serde_json::to_value(&step).unwrap(),
      serde_json::from_str::<Value>(raw).unwrap()
    );
  }

  #[test]
  fn rendered_variable_change_plans_hot_reload_without_restart() {
    let mut current = world();
    current.services.get_mut("app").unwrap().spec.files = serde_json::from_value(json!([
      {"path":"/app/config/theme.txt", "content":"[[var:THEME]]", "on_change":"sighup"}
    ])).unwrap();
    current
      .apply_changes(&[wharf_api_types::spec::Change::UpsertVar {
        name: "THEME".into(),
        value: "A".into(),
      }])
      .unwrap();
    let previous = hash_of(&current);
    let mut desired = current.clone();
    desired.vars.get_mut("THEME").unwrap().value = "B".into();
    let planned = plan(
      &current,
      &desired,
      &live(Some(previous.clone()), vec![container("running")]),
    );
    assert_eq!(planned.steps.len(), 1);
    assert!(
      matches!(&planned.steps[0].step, Step::ServiceUp { refresh_files_from: Some(hash), .. } if hash == &previous)
    );
    assert!(planned.items[0].impacts.is_empty());
  }

  #[test]
  fn legacy_variable_like_file_text_keeps_empty_plan() {
    let mut legacy = world();
    legacy.services.get_mut("app").unwrap().spec.files = serde_json::from_value(json!([
      {"path":"/app/theme.txt", "content":"[[var:theme.color]]", "raw":true}
    ])).unwrap();
    let unexpanded = hash_of(&legacy);
    legacy.services.get_mut("app").unwrap().spec.files[0].raw = false;
    assert!(
      crate::missing_refs::collect_plan_missing(
        &legacy,
        &Snapshot::default()
      )
      .is_empty()
    );
    let (rendered, fingerprint) = snapshot::service_resolved(
      &legacy,
      &Net::default(),
      "app",
      &BTreeMap::new(),
    )
    .unwrap();
    assert!(rendered.contains("[[var:theme.color]]"));
    assert_eq!(unexpanded, fingerprint);
    let planned = plan(
      &legacy,
      &legacy,
      &live(Some(fingerprint), vec![container("running")]),
    );
    assert!(planned.steps.is_empty() && planned.items.is_empty());
  }

  #[test]
  fn backup_exclude_is_config_only_and_legacy_spec_has_zero_drift() {
    let mut current = world();
    let old = current.services.get_mut("app").unwrap();
    old.spec.backup =
      Some(serde_json::from_value(json!({"to":"s2"})).unwrap());
    old.spec.volumes = serde_json::from_value(
      json!([{"name":"data","target":"/data"}]),
    )
    .unwrap();
    let mut desired = current.clone();
    let policy = desired
      .services
      .get_mut("app")
      .unwrap()
      .spec
      .backup
      .as_mut()
      .unwrap();
    assert_eq!(
      serde_json::to_value(&policy).unwrap(),
      json!({"to":"s2"})
    );
    let status =
      live(Some(hash_of(&current)), vec![container("running")]);
    let unchanged = plan(&current, &current, &status);
    assert!(unchanged.items.is_empty() && unchanged.steps.is_empty());
    policy.exclude.push("data/cache/**".into());
    let mut b = plan(&current, &desired, &status);
    config_items(
      &mut b,
      &current,
      &desired,
      &desired.writes_from(&current),
    );
    assert!(b.steps.is_empty());
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].layer, Layer::Config);
  }

  #[tokio::test]
  async fn offline_wait_settings_plan_only_writes_config() {
    let state = crate::rules::tests::test_state();
    let mut world = world();
    world
      .services
      .get_mut("app")
      .unwrap()
      .pins
      .insert("nginx:1".into(), format!("sha256:{}", "a".repeat(64)));
    let mut provider = world.services["app"].clone();
    provider.spec.ports.clear();
    provider.host_ports.clear();
    world.services.insert("db".into(), provider);
    let mut spec = world.services["app"].spec.clone();
    spec.wait_for.insert(
      "db".into(),
      wharf_api_types::spec::WaitCondition::Service {
        service: "db".into(),
      },
    );
    let planned = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertService {
          no_defaults: false,
          name: "app".into(),
          spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        ..Default::default()
      },
      Snapshot {
        world,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(planned.steps.is_empty());
    assert_eq!(planned.writes.len(), 1);
    assert_eq!(planned.plan.items.len(), 1);
    assert_eq!(planned.plan.items[0].layer, Layer::Config);
  }

  #[tokio::test]
  async fn legacy_running_services_have_no_plan_drift() {
    let state = crate::rules::tests::test_state();
    let raw = "services: {legacy-compose: {image: alpine:3}}\n";
    let world = World::from_rows(vec![
      crate::db::ResourceRow { kind: "server".into(), name: "s1".into(),
        version: 1, spec: json!({}), meta: json!({}) },
      crate::db::ResourceRow { kind: "service".into(), name: "app".into(),
        version: 1, spec: json!({"server":"s1","source":{"image":"nginx:1"},
          "ports":[{"name":"http","container":80,"host":21000}]}),
        meta: json!({"host_ports":{"http":21000}}) },
      crate::db::ResourceRow { kind: "service".into(), name: "legacy-compose".into(),
        version: 1, spec: json!({"server":"s1","source":{"compose":{"content":raw}}}),
        meta: json!({}) },
    ]).unwrap();
    let legacy_image = concat!(
      "# 由 Wharf 生成，不要手改。\n",
      "name: app\nservices:\n  app:\n    image: nginx:1\n    restart: unless-stopped\n",
      "    ports:\n    - 127.0.0.1:21000:80\n    labels:\n      wharf.service: app\n",
    );
    use wharf_api_types::agent::AgentOp;
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([
        {"project":"app","hash":crate::render::hash(legacy_image),"containers":[container("running")]},
        {"project":"legacy-compose","hash":crate::render::hash(raw),"containers":[
          {"name":"legacy-compose-1","service":"legacy-compose","state":"running"}]}
      ])),
      AgentOp::ResolveImages(job) => Ok(json!(job.images.into_iter().map(|image| json!({
        "image":image, "digest":format!("sha256:{}", "a".repeat(64)), "config":"new-image",
      })).collect::<Vec<_>>())),
      _ => panic!("计划期发了意外请求"),
    });
    let applied = [("app", "nginx:1", legacy_image), ("legacy-compose", "alpine:3", raw)]
      .map(|(name, image, compose)| (name.into(), serde_json::from_value(json!({
        "hash":crate::render::hash(compose), "at":"2026-01-01T00:00:00Z",
        "image":image, "image_id":"old-image",
      })).unwrap()))
      .into_iter().collect();
    let planned = make_plan_inner(
      &state,
      PlanRequest::default(),
      Snapshot {
        world,
        applied,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(planned.writes.is_empty());
    assert!(planned.steps.is_empty());
    assert!(
      planned.plan.items.is_empty(),
      "{:?}",
      planned.plan.items
    );
  }

  #[tokio::test]
  async fn plan_stops_and_updates_monitoring_with_legacy_jsonc() {
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let app = world.services.get_mut("app").unwrap();
    app.pins.insert("nginx:1".into(), "sha256:fixture".into());
    app.spec.files = serde_json::from_value(json!([
      {"path":"/etc/app/config.json", "content":"{ // legacy\n\"value\": 1}"}
    ])).unwrap();
    let hash = hash_of(&world);
    state.hub.mock_agent("s1", false, move |op| match op {
      wharf_api_types::agent::AgentOp::ProjectStatus { .. } => Ok(json!([
        {"project":"app", "hash":hash, "containers":[container("running")]}
      ])),
      _ => panic!("意外的 agent 请求"),
    });
    let current = world.services["app"].spec.clone();
    let mut monitored = current.clone();
    monitored.log_alerts =
      serde_json::from_value(json!([{"pattern": "fixture-error"}]))
        .unwrap();
    for (spec, stop) in [
      (monitored, false),
      (
        wharf_api_types::spec::ServiceSpec {
          stopped: true,
          ..current
        },
        true,
      ),
    ] {
      let planned = make_plan_inner(
        &state,
        PlanRequest {
          changes: vec![
            wharf_api_types::spec::Change::UpsertService {
              no_defaults: false,
              pins: None,
              commit: None,
              migrate: None,
              name: "app".into(),
              spec,
              adopt: None,
            },
          ],
          ..Default::default()
        },
        Snapshot {
          world: world.clone(),
          ..Default::default()
        },
        false,
        true,
      )
      .await
      .unwrap();
      if stop {
        assert!(planned.steps.iter().any(|entry| matches!(
          entry.step,
          Step::ServiceStop { .. }
        )));
      } else {
        assert!(planned.steps.is_empty());
        assert_eq!(planned.plan.items[0].layer, Layer::Config);
      }
    }
  }

  #[tokio::test]
  async fn plan_rejects_broken_config_file_with_zero_side_effects() {
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let app = world.services.get_mut("app").unwrap();
    app.pins.insert("nginx:1".into(), "sha256:fixture".into());
    app.spec.files = serde_json::from_value(json!([
      {"path":"/etc/app/config.json", "content":"{\"value\":\"[[S]]\"}"}
    ])).unwrap();
    let mut other = app.clone();
    other.instance_id = "svc_other".into();
    other.spec.files.clear();
    other.host_ports.insert("http".into(), 21001);
    world.services.insert("other".into(), other);
    let snap = |secret: &str| Snapshot {
      world: world.clone(),
      secrets: BTreeMap::from([("S".into(), secret.into())]),
      ..Default::default()
    };
    let hash = snapshot::service_resolved(
      &world,
      &Net::default(),
      "app",
      &snap("fixture\"value").render_values(&world, "app"),
    )
    .unwrap()
    .1;
    state.hub.mock_agent("s1", false, move |op| match op {
      wharf_api_types::agent::AgentOp::ProjectStatus { .. } => Ok(json!([
        {"project":"app", "hash":hash, "containers":[container("running")]}
      ])),
      _ => panic!("意外的 agent 请求"),
    });
    let spec = |name: &str, item| PlanRequest {
      changes: vec![wharf_api_types::spec::Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: name.into(),
        spec: item,
        adopt: None,
      }],
      ..Default::default()
    };
    let mut changed = world.services["app"].spec.clone();
    changed.env.insert("MODE".into(), "changed".into());
    let err = make_plan_inner(
      &state,
      spec("app", changed.clone()),
      snap("fixture\"value"),
      false,
      true,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, wharf_api_types::ErrorCode::InvalidInput);
    assert!(err.message.contains("/etc/app/config.json"));
    assert!(!err.message.contains("fixture"));
    let mut other = world.services["other"].spec.clone();
    other.env.insert("MODE".into(), "changed".into());
    let unrelated = make_plan_inner(
      &state,
      spec("other", other),
      snap("fixture\"value"),
      false,
      true,
    )
    .await
    .unwrap();
    assert!(
      unrelated
        .plan
        .items
        .iter()
        .all(|item| item.address != "service/app")
    );
    let drift = make_plan_inner(
      &state,
      PlanRequest::default(),
      snap("rotated\"value"),
      false,
      true,
    )
    .await
    .err()
    .unwrap();
    assert!(drift.message.contains("/etc/app/config.json"));
    changed.files[0].raw = true;
    assert!(
      make_plan_inner(
        &state,
        spec("app", changed),
        snap("fixture\"value"),
        false,
        true
      )
      .await
      .is_ok()
    );
    let count = state
      .db
      .call(|c| {
        c.query_row("SELECT COUNT(*) FROM plans", [], |r| {
          r.get::<_, i64>(0)
        })
        .map_err(db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(count, 0);
  }

  #[tokio::test]
  async fn edge_plan_pins_commit_without_changing_configured_ref() {
    let state = crate::rules::tests::test_state();
    let sha = "0123456789012345678901234567890123456789";
    state.hub.mock_agent("s1", false, move |op| {
      let wharf_api_types::agent::AgentOp::ResolveCommit(job) = op else {
        panic!("只应查询 commit");
      };
      assert!(matches!(job.fetch, wharf_api_types::agent::BuildFetch::Git { reference, .. } if reference == "prod"));
      Ok(json!(sha))
    });
    state.hub.enable_mock_build_v2("s1");
    let mut current = world();
    let edge: EdgeAppSpec = serde_json::from_value(json!({
      "account":"edge", "kind":"pages", "builder":"s1",
      "source":{"git":{"repo":"https://example.test/site", "ref":"prod"}}
    })).unwrap();
    current.edge_apps.insert(
      "site".into(),
      crate::world::EdgeRow {
        spec: edge,
        version: 1,
      },
    );
    let mut desired = current.clone();
    desired
      .edge_apps
      .get_mut("site")
      .unwrap()
      .spec
      .source
      .as_mut()
      .unwrap()
      .build = Some("npm run build".into());
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let mut b = Builder::default();
    crate::edge_plan::edge_items(
      &state, &mut b, &snap, &current, &desired,
    )
    .await
    .unwrap();
    assert_eq!(
      b.items[0].after.as_ref().unwrap()["commit"],
      &sha[..12]
    );
    assert!(
      matches!(&b.steps[0].step, Step::EdgeDeploy { commit: Some(commit), .. } if commit == sha)
    );
    let git = desired.edge_apps["site"]
      .spec
      .source
      .as_ref()
      .unwrap()
      .git
      .as_ref()
      .unwrap();
    assert_eq!(git.reference, "prod");
    let fetch = crate::build::code_fetch(
      &state,
      &BTreeMap::new(),
      "边缘应用 site",
      None,
      Some(git),
      Some(sha.into()),
    )
    .unwrap();
    assert!(
      matches!(fetch, wharf_api_types::agent::BuildFetch::Git { reference, fallback_ref: Some(fallback), .. } if reference == sha && fallback == "prod")
    );
    let old: Step = serde_json::from_value(
      json!({"kind":"edge_deploy", "app":"site"}),
    )
    .unwrap();
    assert!(matches!(old, Step::EdgeDeploy { commit: None, .. }));
  }

  #[test]
  fn same_name_compose_import_has_no_config_restart_impact() {
    let current = world();
    let mut desired = current.clone();
    desired.services.get_mut("app").unwrap().import =
      crate::import::from_compose(
        "services: {web: {image: nginx:1}}",
        &[wharf_api_types::agent::ProjectContainerRaw {
          inspect: json!({
            "Config": {"Labels": {"com.docker.compose.service": "web"}},
            "State": {"Running": true}
          }),
          image_inspect: None,
          tag_image_id: None,
        }],
        "app",
        "app",
      )
      .unwrap()
      .adopt;
    let mut before = current;
    before.services.clear();
    let mut b = Builder::default();
    config_items(
      &mut b,
      &before,
      &desired,
      &desired.writes_from(&before),
    );
    let [item] = b.items.as_slice() else {
      panic!("expected one config item");
    };
    assert!(item.impacts.is_empty());
    assert!(item.reason.contains("沿用同名 compose 项目"));
  }

  fn gateway_fixture(
    kind: &str,
    server: &str,
  ) -> crate::world::GatewayRow {
    crate::world::GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": kind, "server": server, "account": "cf1"
      }))
      .unwrap(),
      version: 1,
    }
  }

  fn route_fixture() -> RouteRow {
    RouteRow {
      id: "rt_fixture".into(),
      spec: serde_json::from_value(json!({
        "hostname": "a.example.com", "service": "app", "gateway": "edge"
      })).unwrap(),
      version: 1,
    }
  }

  #[test]
  fn ttl_only_keeps_default_dns_verification_off() {
    let existing =
      wharf_providers::dns_canonical("A", "203.0.113.1", 60, false);
    let ttl =
      wharf_providers::dns_canonical("A", "203.0.113.1", 120, false);
    let ip =
      wharf_providers::dns_canonical("A", "203.0.113.2", 120, false);
    assert!(!dns_endpoint_changed(&existing, &ttl));
    assert!(dns_endpoint_changed(&existing, &ip));
  }

  #[test]
  fn server_ip_change_affects_dns_and_respects_ttl() {
    let mut current = world();
    current
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    current
      .routes
      .insert("a.example.com".into(), route_fixture());
    current.servers.get_mut("s1").unwrap().settings.public_ip =
      Some("203.0.113.10".into());
    let mut desired = current.clone();
    desired.servers.get_mut("s1").unwrap().settings.public_ip =
      Some("203.0.113.20".into());
    let snap = Snapshot::default();
    let before = snap.net(&current);
    let after = snap.net(&desired);
    let host = "a.example.com";
    assert!(
      affected_hosts(&snap, &current, &before, &desired, &after)
        .contains(host)
    );
    let dns = |w: &World| {
      desired_record(&snap, w, &after, host)
        .unwrap()
        .to_provider()
    };
    assert_eq!(dns(&desired).content, "203.0.113.20");
    assert_eq!(dns(&desired).ttl, 1);
    desired.routes.get_mut(host).unwrap().spec.backup_gateway =
      Some("backup".into());
    assert_eq!(dns(&desired).ttl, 60);
    desired.routes.get_mut(host).unwrap().spec.dns_ttl = Some(120);
    assert_eq!(dns(&desired).canonical()["ttl"], 120);
    desired.routes.get_mut(host).unwrap().spec.dns_ttl = Some(1);
    assert_eq!(dns(&desired).ttl, 1);
  }

  #[test]
  fn ownership_handover_consumes_old_dns_deletion_in_both_directions()
  {
    for (old, new) in [
      ("rt_fixture", "edge:a.example.com"),
      ("edge:a.example.com", "rt_fixture"),
    ] {
      let key =
        ("cf".to_string(), "zone".to_string(), "R1".to_string());
      let owned = db::OwnedRecord {
        route_id: old.into(),
        hostname: "a.example.com".into(),
        account: key.0.clone(),
        scope: key.1.clone(),
        remote_id: key.2.clone(),
      };
      let records = [RemoteRecord {
        remote_id: key.2.clone(),
        scope: key.1.clone(),
        canonical: json!({"type":"A"}),
        marker: Some(format!("wharf:{old}")),
      }];
      let mut deleting = DnsRemovals::from([(key, &owned)]);
      let (ours, foreign, handover) =
        classify_dns_records(&records, "cf", new, &mut deleting);
      assert_eq!(ours[0].remote_id, "R1");
      assert!(handover && deleting.is_empty() && foreign.is_empty());
    }
  }

  #[test]
  fn old_gateway_site_is_removed_after_dns() {
    let host = "a.example.com";
    let mut current = world();
    current
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    current
      .gateways
      .insert("edge2".into(), gateway_fixture("caddy", "s1"));
    current.gateways.get_mut("edge2").unwrap().spec.http_port =
      Some(8080);
    current.routes.insert(host.into(), route_fixture());
    let mut desired = current.clone();
    desired.routes.get_mut(host).unwrap().spec.gateway =
      Some("edge2".into());
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let net = snap.net(&current);
    let before =
      snapshot::gateway_render(&current, &net, "edge").unwrap();
    let running: ProjectState = serde_json::from_value(json!({
      "project": "wharf-gw-edge",
      "hash": before.compose_hash,
      "config_hash": before.config_hash,
      "containers": [{"service":"caddy","name":"edge-1","state":"running"}]
    })).unwrap();
    let status = StatusMap::from([(
      "s1".into(),
      Some(BTreeMap::from([(running.project.clone(), running)])),
    )]);
    let mut b = Builder::default();
    gateway_items(
      &mut b,
      &snap,
      (&current, &net),
      (&desired, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::GatewaySync { gateway, after_dns: true, .. } if gateway == "edge")));
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::GatewaySync { gateway, after_dns: false, .. } if gateway == "edge2")));
  }

  #[tokio::test]
  async fn replanning_after_failed_dns_keeps_old_gateway_and_frpc_after_dns()
   {
    let state = crate::rules::tests::test_state();
    let host = "a.example.com";
    let mut current = world();
    current.servers.insert(
      "s2".into(),
      ServerRow {
        settings: serde_json::from_value(
          json!({"public_ip":"203.0.113.2"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    current
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s2"));
    current
      .gateways
      .insert("edge2".into(), gateway_fixture("caddy", "s1"));
    let mut moved = route_fixture();
    moved.spec.link = wharf_api_types::spec::LinkMode::Tunnel;
    current.routes.insert(host.into(), moved.clone());
    let mut app2 = current.services["app"].clone();
    app2.instance_id = "svc_fixture2".into();
    app2.host_ports.insert("http".into(), 21001);
    current.services.insert("app2".into(), app2);
    let mut retained = moved.clone();
    retained.spec.hostname = "b.example.com".into();
    retained.spec.service = "app2".into();
    retained.id = "rt_retained".into();
    current
      .routes
      .insert(retained.spec.hostname.clone(), retained);
    let mut desired = current.clone();
    let route = &mut desired.routes.get_mut(host).unwrap().spec;
    route.gateway = Some("edge2".into());
    route.link = wharf_api_types::spec::LinkMode::Auto;

    let state_for =
      |project: &str, hash: String, config_hash: Option<String>| {
        ProjectState {
          project: project.into(),
          hash: Some(hash),
          config_hash,
          acme_dns_url_hash: None,
          frpc_admin_port: None,
          containers: vec![container("running")],
        }
      };
    let mut snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let net = snap.net(&current);
    let old_gateway =
      snapshot::gateway_render(&current, &net, "edge").unwrap();
    let link = crate::link::projects(&current, &net)
      .unwrap()
      .into_iter()
      .find(|p| p.project == "wharf-link-s2")
      .unwrap();
    let status = StatusMap::from([
      (
        "s1".into(),
        Some(BTreeMap::from([(
          link.project.clone(),
          state_for(&link.project, link.hash, None),
        )])),
      ),
      (
        "s2".into(),
        Some(BTreeMap::from([(
          "wharf-gw-edge".into(),
          state_for(
            "wharf-gw-edge",
            old_gateway.compose_hash,
            Some(old_gateway.config_hash),
          ),
        )])),
      ),
    ]);
    let plan = |snap: &Snapshot| {
      let mut b = Builder::default();
      link_items(
        &mut b,
        snap,
        &desired,
        (&net, &net),
        &status,
        &state.hub,
      )
      .unwrap();
      gateway_items(
        &mut b,
        snap,
        (&snap.world, &net),
        (&desired, &net),
        &status,
        &state.hub,
      )
      .unwrap();
      b
    };
    let assert_cleanup = |b: &Builder| {
      assert_eq!(b.steps.iter().find(|s| matches!(&s.step, Step::GatewaySync { gateway, .. } if gateway == "edge")).unwrap().step.order(), 7);
      assert_eq!(b.steps.iter().find(|s| matches!(&s.step, Step::LinkUp { project, .. } if project == "wharf-link-s2")).unwrap().step.order(), 7);
    };
    let mut first = plan(&snap);
    assert_cleanup(&first);
    first.step(vec![], "写 DNS", serde_json::from_value(json!({
      "kind": "dns_upsert", "hostname": host, "account": "cf1",
      "spec": {"record_type":"A","content":"203.0.113.1","proxied":false},
      "existing": null, "extra": [], "expected_gateway": "edge2", "verify_target": true
    })).unwrap());

    let writes = desired.writes_from(&current);
    let planned = finish_plan(
      &snap,
      &desired,
      first,
      writes,
      BTreeSet::new(),
      None,
    );
    let base_writes = current.writes_from(&World::default());
    snap.pending = state
      .db
      .call(move |c| {
        for w in base_writes.iter().chain(&planned.writes) {
          db::apply_write(c, w)?;
        }
        crate::pending::stage(
          c,
          "run-first",
          &planned.plan,
          &planned.writes,
          &planned.steps,
        )?;
        crate::pending::load(c)
      })
      .await
      .unwrap();
    // DNS 未写入，模拟配置已提交而撤旧步骤被跳过。
    snap.world = desired.clone();
    assert!(snap.pending.dns_cutovers.contains(host));
    assert_cleanup(&plan(&snap));
  }

  #[test]
  fn layer4_tls_names_are_scoped_and_use_gateway_ip_family() {
    let before = world();
    let mut desired = before.clone();
    let host = "stream.example.test";
    let mut gateway = gateway_fixture("caddy", "s1");
    gateway.spec.layer4 = serde_json::from_value(json!([{
      "listen":9443,"upstream":"127.0.0.1:20000","tls_host":host
    }]))
    .unwrap();
    desired.gateways.insert("edge".into(), gateway);
    desired.validate().unwrap();
    let snap = Snapshot::default();
    let mut net = Net::default();
    net.public_ip.insert("s1".into(), "203.0.113.7".into());
    assert!(
      affected_hosts(&snap, &before, &net, &desired, &net)
        .contains(host)
    );
    assert_eq!(
      desired.dns_owner(host).as_deref(),
      Some("l4:stream.example.test")
    );
    assert_eq!(
      desired_record(&snap, &desired, &net, host)
        .unwrap()
        .record_type,
      "A"
    );
    net.public_ip.insert("s1".into(), "2001:db8::7".into());
    assert_eq!(
      desired_record(&snap, &desired, &net, host)
        .unwrap()
        .record_type,
      "AAAA"
    );
    let rendered =
      snapshot::gateway_render(&desired, &net, "edge").unwrap();
    assert!(
      rendered
        .config
        .contains("stream.example.test {\n\tabort\n}")
    );
    desired.gateways.get_mut("edge").unwrap().spec.layer4[0].udp =
      true;
    assert!(
      desired
        .validate()
        .unwrap_err()
        .message
        .contains("只支持 TCP")
    );
  }

  #[test]
  fn layer4_frp_uses_link_steps_and_keeps_public_confirmation() {
    let current = world();
    let mut desired = current.clone();
    desired
      .servers
      .insert("s2".into(), current.servers["s1"].clone());
    let spec = serde_json::from_value(json!({
      "kind":"caddy", "server":"s2",
      "layer4":[{"listen":9443,"service":"app","port":"http"}]
    }))
    .unwrap();
    desired
      .apply_changes(&[
        wharf_api_types::spec::Change::UpsertGateway {
          name: "edge".into(),
          spec,
        },
      ])
      .unwrap();
    desired.allocate_ports().unwrap();
    desired.validate().unwrap();
    let writes = desired.writes_from(&current);
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let mut net = Net::default();
    net.public_ip.insert("s2".into(), "203.0.113.10".into());
    let status = StatusMap::from([
      ("s1".into(), Some(BTreeMap::new())),
      ("s2".into(), Some(BTreeMap::new())),
    ]);
    let mut b = Builder::default();
    config_items(&mut b, &current, &desired, &writes);
    link_items(
      &mut b,
      &snap,
      &desired,
      (&net, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    crate::host_access::mark_plan(
      &current,
      &desired,
      &mut b.items,
      &b.steps,
    );
    assert!(b.items.iter().any(|item| item.address
      == "gateway/edge"
      && item.needs_confirm()));
    assert!(b.steps.iter().any(|step| matches!(
      &step.step, Step::LinkUp { server, project, .. }
        if server == "s2" && project == crate::link::SERVER_PROJECT
    )));
    assert!(b.steps.iter().any(|step| matches!(
      &step.step, Step::LinkUp { server, project, hot_reload: false, .. }
        if server == "s1" && project == "wharf-link-s2"
    )));
  }

  #[test]
  fn changed_layer4_upstream_is_synced_before_dns() {
    let host = "a.example.com";
    let mut current = world();
    let mut old = gateway_fixture("caddy", "s1");
    old.spec.layer4 = serde_json::from_value(json!([
      {"listen": 9000, "service": "tcp", "port": "http"}
    ]))
    .unwrap();
    current.gateways.insert("edge".into(), old);
    let mut new = gateway_fixture("caddy", "s1");
    new.spec.http_port = Some(8080);
    current.gateways.insert("edge2".into(), new);
    let mut layer4_service = current.services["app"].clone();
    layer4_service.host_ports.insert("http".into(), 21001);
    current.services.insert("tcp".into(), layer4_service);
    current.routes.insert(host.into(), route_fixture());
    let mut desired = current.clone();
    desired.routes.get_mut(host).unwrap().spec.gateway =
      Some("edge2".into());
    desired
      .services
      .get_mut("tcp")
      .unwrap()
      .host_ports
      .insert("http".into(), 21002);
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let net = snap.net(&current);
    let running = applied_gateway(
      snapshot::gateway_render(&current, &net, "edge").unwrap(),
    );
    let status = StatusMap::from([(
      "s1".into(),
      Some(BTreeMap::from([(running.project.clone(), running)])),
    )]);
    let mut b = Builder::default();
    gateway_items(
      &mut b,
      &snap,
      (&current, &net),
      (&desired, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert_eq!(b.steps.iter().find(|s| matches!(&s.step, Step::GatewaySync { gateway, .. } if gateway == "edge")).unwrap().step.order(), 4);
  }

  #[test]
  fn gateway_move_and_account_change_cleanup_is_resumable() {
    let mut current = world();
    current.gateways.insert(
      "edge".into(),
      gateway_fixture("cloudflare_tunnel", "s1"),
    );
    current
      .gateways
      .insert("http".into(), gateway_fixture("caddy", "s1"));
    current
      .routes
      .insert("a.example.com".into(), route_fixture());
    let mut desired = current.clone();
    for row in desired.gateways.values_mut() {
      row.spec.server = "s2".into();
    }
    desired.services.get_mut("app").unwrap().spec.server =
      "s2".into();
    desired.gateways.get_mut("edge").unwrap().spec.account =
      Some("cf2".into());
    let mut snap = Snapshot::default();
    snap.accounts.push(db::AccountRow {
      display_name: None,
      name: "cf1".into(),
      kind: "cloudflare".into(),
      token: String::new(),
      zones: vec!["example.com".into()],
      warnings: vec![],
      updated_at: 0,
    });
    snap.tunnels.insert(
      "edge".into(),
      db::TunnelRow {
        account: "cf1".into(),
        scope: "scope".into(),
        tunnel_id: "old".into(),
        config_hash: "old".into(),
      },
    );
    let net = Net::default();
    let before =
      desired_record(&snap, &current, &net, "a.example.com").unwrap();
    let after =
      desired_record(&snap, &desired, &net, "a.example.com").unwrap();
    assert_eq!(before.content, "old.cfargotunnel.com");
    assert_eq!(after.content, TUNNEL_PENDING);
    let status =
      StatusMap::from([("s1".into(), Some(BTreeMap::new()))]);
    let mut b = Builder::default();
    gateway_items(
      &mut b,
      &snap,
      (&current, &net),
      (&desired, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    for name in ["edge", "http"] {
      assert!(b.steps.iter().any(|s| matches!(&s.step,
        Step::GatewayDown { server, gateway, keep_tunnel: true, .. } if server == "s1" && gateway == name
      ) && s.step.order() == 7));
    }
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::GatewaySync { gateway, .. } if gateway == "edge") && s.step.order() == 4));
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::TunnelDelete { account, tunnel_id, .. } if account == "cf1" && tunnel_id == "old")));
    snap.pending.gateway_downs.push(
      crate::pending::GatewayDownPayload {
        gateway: "edge".into(),
        server: "s1".into(),
        keep_tunnel: true,
      },
    );
    snap.pending.tunnel_deletes.push(
      crate::pending::TunnelDeletePayload {
        gateway: "edge".into(),
        account: "cf1".into(),
        scope: "scope".into(),
        tunnel_id: "old".into(),
      },
    );
    let tunnel = snap.tunnels.get_mut("edge").unwrap();
    tunnel.account = "cf2".into();
    tunnel.tunnel_id = "new".into();
    tunnel.config_hash.clear();
    let mut b = Builder::default();
    gateway_items(
      &mut b,
      &snap,
      (&desired, &net),
      (&desired, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert!(b.steps.iter().any(|s| matches!(
      s.step,
      Step::GatewayDown {
        keep_tunnel: true,
        ..
      }
    )));
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::GatewaySync { gateway, .. } if gateway == "edge")));
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::TunnelDelete { tunnel_id, .. } if tunnel_id == "old")));
  }

  fn applied_gateway(
    rendered: snapshot::GatewayRender,
  ) -> ProjectState {
    ProjectState {
      project: gateway_project("edge"),
      hash: Some(rendered.compose_hash),
      config_hash: Some(rendered.config_hash),
      acme_dns_url_hash: None,
      frpc_admin_port: None,
      containers: vec![container("running")],
    }
  }

  #[test]
  fn restored_gate_core_reach_plans_reload_and_marks_drift() {
    let mut snap = Snapshot {
      world: world(),
      ..Default::default()
    };
    snap
      .world
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    let mut route = route_fixture();
    route.spec.sso =
      Some(serde_json::from_value(json!({"mode":"gate"})).unwrap());
    snap.world.routes.insert("a.example.com".into(), route);
    let world = &snap.world;
    let mut net = Net {
      core_server: Some("s2".into()),
      core_listener: Some((7700, false)),
      gate_login: Some("https://core.example.net".into()),
      gate_public: Some("public".into()),
      ..Default::default()
    };
    net.private.insert(
      "s2".into(),
      serde_json::from_value(json!({
        "ip":"100.64.0.2", "network":"tailscale"
      }))
      .unwrap(),
    );
    let project = gateway_project("edge");
    let applied = applied_gateway(
      snapshot::gateway_render(world, &net, "edge").unwrap(),
    );
    let states = BTreeMap::from([(project, applied)]);
    let status =
      StatusMap::from([("s1".into(), Some(states.clone()))]);
    let live = BTreeMap::from([("s1".into(), Ok(states))]);
    let before = net.clone();
    for reachable in [false, true] {
      net.reach.insert(("s1".into(), "s2".into()), reachable);
      let mut b = Builder::default();
      gateway_items(
        &mut b,
        &snap,
        (world, &before),
        (world, &net),
        &status,
        &crate::hub::Hub::default(),
      )
      .unwrap();
      assert_eq!(b.steps.len(), usize::from(reachable));
      let view =
        crate::views::gateway_view(&snap, &net, "edge", Some(&live))
          .unwrap();
      assert_eq!(view.live.unwrap().in_sync, Some(!reachable));
    }
  }

  #[test]
  fn dns_prefers_existing_target_address_over_provider_order() {
    let canonical =
      json!({"type":"A", "content":"203.0.113.10", "ttl":60});
    let records = [
      RemoteRecord {
        remote_id: "R1".into(),
        scope: "zone".into(),
        canonical: json!({"type":"AAAA", "content":"2001:db8::1"}),
        marker: None,
      },
      RemoteRecord {
        remote_id: "R2".into(),
        scope: "zone".into(),
        canonical: json!({"type":"A", "content":"203.0.113.10", "ttl":1}),
        marker: None,
      },
    ];
    let mut targets: Vec<_> = records.iter().collect();
    prefer_dns_record(&mut targets, &canonical);
    assert_eq!(targets[0].remote_id, "R2");
    assert_eq!(targets[1].remote_id, "R1");
  }

  #[tokio::test]
  async fn unready_tunnel_is_rescheduled_and_cannot_receive_dns() {
    let mut snap = Snapshot {
      world: world(),
      ..Default::default()
    };
    snap.world.gateways.insert(
      "edge".into(),
      gateway_fixture("cloudflare_tunnel", "s1"),
    );
    let host = "a.example.com";
    snap.world.routes.insert(host.into(), route_fixture());
    snap.accounts.push(db::AccountRow {
      display_name: None,
      name: "cf1".into(),
      kind: "cloudflare".into(),
      token: String::new(),
      zones: vec!["example.com".into()],
      warnings: vec![],
      updated_at: 0,
    });
    snap.tunnels.insert(
      "edge".into(),
      db::TunnelRow {
        account: "cf1".into(),
        scope: "zone".into(),
        tunnel_id: "new".into(),
        config_hash: String::new(),
      },
    );
    let world = &snap.world;
    let net = Net::default();
    let mut b = Builder::default();
    gateway_items(
      &mut b,
      &snap,
      (world, &net),
      (world, &net),
      &StatusMap::new(),
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert!(
      matches!(&b.steps[0].step, Step::GatewaySync { gateway, .. } if gateway == "edge")
    );
    let dns = desired_record(&snap, world, &net, host).unwrap();
    assert_eq!(dns.content, TUNNEL_PENDING);
    assert_eq!(
      crate::apply::resolve_dns_tunnel(&snap, &dns)
        .unwrap_err()
        .code,
      ErrorCode::PlanStale
    );
    let plans =
      plan_dns_for_hosts(&snap, &BTreeSet::from([host.into()]), None)
        .await;
    assert_eq!(
      plans[0].1.as_ref().unwrap_err().code,
      ErrorCode::PlanStale
    );
    snap.tunnels.get_mut("edge").unwrap().config_hash =
      "ready".into();
    assert_eq!(
      crate::apply::resolve_dns_tunnel(&snap, &dns)
        .unwrap()
        .content,
      "new.cfargotunnel.com"
    );
  }

  #[test]
  fn own_route_change_can_reload_legacy_dns_gateway() {
    let mut current = world();
    let mut edge = gateway_fixture("caddy", "s1");
    edge.spec.wildcard.push("example.com".into());
    current.gateways.insert("edge".into(), edge);
    let host = "a.example.com";
    current.routes.insert(host.into(), route_fixture());
    let applied = applied_gateway(
      snapshot::gateway_render(&current, &Net::default(), "edge")
        .unwrap(),
    );
    let mut desired = current.clone();
    desired.routes.remove(host);
    let net = Net {
      acme_dns_url: Some("https://core.example.net".into()),
      ..Default::default()
    };
    let mut b = Builder::default();
    config_items(
      &mut b,
      &current,
      &desired,
      &[Write::Delete {
        kind: KIND_ROUTE.into(),
        name: host.into(),
      }],
    );
    let status = StatusMap::from([(
      "s1".into(),
      Some(BTreeMap::from([(applied.project.clone(), applied)])),
    )]);
    let snap = Snapshot {
      accounts: vec![db::AccountRow {
        display_name: None,
        name: "cf1".into(),
        kind: "cloudflare".into(),
        token: crate::world::new_id("mem"),
        zones: vec!["example.com".into()],
        warnings: vec![],
        updated_at: 0,
      }],
      ..Default::default()
    };
    gateway_items(
      &mut b,
      &snap,
      (&current, &net),
      (&desired, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    let item = b
      .items
      .iter()
      .find(|item| item.layer == Layer::Gateway)
      .unwrap();
    assert_eq!(b.route_effects[&item.id], [format!("route/{host}")]);
  }

  #[test]
  fn external_dns_keeps_old_tunnel_on_account_change() {
    let mut current = world();
    current.gateways.insert(
      "edge".into(),
      gateway_fixture("cloudflare_tunnel", "s1"),
    );
    current
      .gateways
      .insert("backup".into(), gateway_fixture("caddy", "s2"));
    let mut route = route_fixture();
    route.spec.gateway = Some("backup".into());
    route.spec.backup_gateway = Some("edge".into());
    current.routes.insert("external.example.net".into(), route);
    let mut desired = current.clone();
    desired.gateways.get_mut("edge").unwrap().spec.account =
      Some("cf2".into());
    let mut snap = Snapshot::default();
    snap.tunnels.insert(
      "edge".into(),
      db::TunnelRow {
        account: "cf1".into(),
        scope: "zone".into(),
        tunnel_id: "old".into(),
        config_hash: "ready".into(),
      },
    );
    let mut b = Builder::default();
    gateway_cleanup_items(
      &mut b,
      &snap,
      &current,
      &desired,
      &StatusMap::new(),
    );
    assert!(b.steps.is_empty());
    assert!(b.warnings[0].contains("外部管理"));
  }

  #[test]
  fn deleted_server_does_not_block_pending_tunnel_cleanup() {
    let mut snap = Snapshot::default();
    snap.pending.gateway_downs.push(
      crate::pending::GatewayDownPayload {
        gateway: "edge".into(),
        server: "s1".into(),
        keep_tunnel: false,
      },
    );
    snap.tunnels.insert(
      "edge".into(),
      db::TunnelRow {
        account: "cf1".into(),
        scope: "zone".into(),
        tunnel_id: "old".into(),
        config_hash: "ready".into(),
      },
    );
    let world = &snap.world;
    let mut b = Builder::default();
    gateway_cleanup_items(
      &mut b,
      &snap,
      world,
      world,
      &StatusMap::new(),
    );
    assert!(
      matches!(&b.steps[0].step, Step::GatewayDown { gateway, server, keep_tunnel: false, .. } if gateway == "edge" && server == "s1")
    );
  }

  #[tokio::test]
  async fn old_agent_callback_probe_keeps_unchanged_gateway_and_detects_url_change()
   {
    use wharf_api_types::agent::{AgentOp, TaskHow};
    let state = crate::rules::tests::test_state();
    let mut world = world();
    let mut edge = gateway_fixture("caddy", "s1");
    edge.spec.wildcard.push("example.com".into());
    world.gateways.insert("edge".into(), edge);
    let snap = Snapshot::default();
    let mut net = Net::default();
    let applied = applied_gateway(
      snapshot::gateway_render(&world, &net, "edge").unwrap(),
    );
    let url = "https://old.example.net";
    state.hub.mock_agent("s1", false, move |op| {
      Ok(match op {
        AgentOp::ProjectStatus { .. } => json!([applied]),
        AgentOp::TaskRun(task) => {
          assert!(matches!(task.how, TaskHow::Exec { project, service: Some(service), .. } if project == "wharf-gw-edge" && service == "caddy"));
          json!({"output":format!("{}  -", crate::render::hash(&format!("{url}/agent/acme-dns"))), "exit_code":0, "timed_out":false, "duration_ms":0})
        }
        _ => panic!("计划期发了意外请求"),
      })
    });
    for (url, changes) in [(url, 0), ("https://new.example.net", 1)] {
      net.acme_dns_url = Some(url.into());
      let mut b = Builder::default();
      let status = gather_status(
        &state,
        &snap,
        (&world, &net),
        (&world, &net),
        &mut b,
      )
      .await;
      gateway_items(
        &mut b,
        &snap,
        (&world, &net),
        (&world, &net),
        &status,
        &state.hub,
      )
      .unwrap();
      assert_eq!(b.steps.len(), changes);
    }
  }

  #[test]
  fn stateless_migration_up_done_still_cleans_source_after_gateway() {
    let mut snap = Snapshot {
      world: world(),
      ..Snapshot::default()
    };
    snap.world.services.get_mut("app").unwrap().spec.server =
      "s2".into();
    snap.deployed.insert("app".into(), "s2".into());
    snap.pending.migrations.insert(
      "app".into(),
      crate::pending::Migration {
        phase: crate::pending::MigratePhase::UpDone,
        payload: serde_json::from_value(
          json!({"service":"app","from":"s1","to":"s2"}),
        )
        .unwrap(),
      },
    );
    let mut b = Builder::default();
    service_items(
      &mut b,
      &snap,
      &snap.world,
      &snap.world,
      &Net::default(),
      &StatusMap::new(),
      &[],
    )
    .unwrap();
    let down = b.steps.iter().find(|s| matches!(&s.step,
      Step::ServiceDown { server, purge_data: false, .. } if server == "s1"
    )).unwrap();
    assert!(
      down.step.order()
        > Step::GatewaySync {
          gateway: "edge".into(),
          after_dns: false,
          expect: None,
          stale_acme_domains: vec![],
        }
        .order()
    );
  }

  #[tokio::test]
  async fn existing_frpc_migrates_only_with_an_actual_change() {
    let mut current = world();
    current.servers.insert(
      "s2".into(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    current
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s2"));
    let mut route = route_fixture();
    route.spec.link = wharf_api_types::spec::LinkMode::Tunnel;
    current.routes.insert("a.example.com".into(), route.clone());
    let net = Net {
      public_ip: BTreeMap::from([(
        "s2".into(),
        "203.0.113.2".into(),
      )]),
      ..Default::default()
    };
    let project = "wharf-link-s2";
    let running = |hot| {
      let rendered = crate::link::projects_for_servers(
        &current,
        &net,
        &BTreeMap::new(),
        &BTreeMap::new(),
        |_| hot,
      )
      .unwrap()
      .into_iter()
      .find(|p| p.project == project)
      .unwrap();
      StatusMap::from([(
        "s1".into(),
        Some(BTreeMap::from([(
          project.into(),
          ProjectState {
            project: project.into(),
            hash: Some(rendered.hash),
            frpc_admin_port: rendered
              .reload
              .as_ref()
              .map(|r| r.admin_port),
            config_hash: rendered.reload.map(|r| r.config_hash),
            acme_dns_url_hash: None,
            containers: vec![container("running")],
          },
        )])),
      )])
    };
    let hub = crate::hub::Hub::default();
    hub.mock_agent("s1", false, |_| panic!("计划不可下发操作"));
    hub.enable_mock_failover_features("s1");
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let mut b = Builder::default();
    link_items(
      &mut b,
      &snap,
      &current,
      (&net, &net),
      &running(false),
      &hub,
    )
    .unwrap();
    assert!(b.steps.is_empty());

    let mut desired = current.clone();
    let mut service = desired.services["app"].clone();
    service.host_ports.insert("http".into(), 21001);
    desired.services.insert("app2".into(), service);
    route.spec.hostname = "b.example.com".into();
    route.spec.service = "app2".into();
    desired.routes.insert(route.spec.hostname.clone(), route);
    for already_migrated in [false, true] {
      let mut b = Builder::default();
      link_items(
        &mut b,
        &snap,
        &desired,
        (&net, &net),
        &running(already_migrated),
        &hub,
      )
      .unwrap();
      assert!(matches!(
        b.steps[0].step,
        Step::LinkUp {
          hot_reload: true,
          ..
        }
      ));
      assert_eq!(
        b.items[0].impacts.contains(&Impact::Restart),
        !already_migrated
      );
      assert!(
        !b.items[0]
          .after
          .as_ref()
          .unwrap()
          .to_string()
          .contains("webServer")
      );
    }
    let legacy = crate::hub::Hub::default();
    legacy.mock_agent("s1", false, |_| panic!("计划不可下发操作"));
    let mut b = Builder::default();
    link_items(
      &mut b,
      &snap,
      &desired,
      (&net, &net),
      &running(false),
      &legacy,
    )
    .unwrap();
    assert!(matches!(
      b.steps[0].step,
      Step::LinkUp {
        hot_reload: false,
        ..
      }
    ));
    assert!(
      b.warnings
        .iter()
        .any(|w| w.contains("wharf server upgrade s1"))
    );
  }

  #[test]
  fn frpc_admin_ports_stay_stable_when_other_gateways_collide() {
    let mut current = world();
    for server in ["s2", "s3", "s1135"] {
      current.servers.insert(
        server.into(),
        ServerRow {
          settings: Default::default(),
          version: 1,
        },
      );
    }
    current
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s2"));
    let mut route = route_fixture();
    route.spec.link = wharf_api_types::spec::LinkMode::Tunnel;
    current
      .routes
      .insert(route.spec.hostname.clone(), route.clone());
    let net = Net {
      public_ip: BTreeMap::from([
        ("s2".into(), "203.0.113.2".into()),
        ("s1135".into(), "203.0.113.3".into()),
      ]),
      ..Default::default()
    };
    let render = |world: &World, ports: &BTreeMap<_, _>| {
      crate::link::projects_for_servers(
        world,
        &net,
        &BTreeMap::new(),
        ports,
        |_| true,
      )
      .unwrap()
    };
    let first = render(&current, &BTreeMap::new())
      .into_iter()
      .find(|p| p.project == "wharf-link-s2")
      .unwrap();
    let port = first.reload.as_ref().unwrap().admin_port;
    let ports = BTreeMap::from([(("s1", "wharf-link-s2"), port)]);
    let mut separate = gateway_fixture("caddy", "s3");
    separate.spec.http_port = Some(port);
    current.gateways.insert("separate".into(), separate);
    current
      .gateways
      .insert("collision".into(), gateway_fixture("caddy", "s1135"));
    route.spec.hostname = "b.example.com".into();
    route.spec.gateway = Some("collision".into());
    current.routes.insert(route.spec.hostname.clone(), route);
    let after = render(&current, &ports);
    let existing =
      after.iter().find(|p| p.project == "wharf-link-s2").unwrap();
    let new = after
      .iter()
      .find(|p| p.project == "wharf-link-s1135")
      .unwrap();
    assert_eq!(existing.hash, first.hash);
    assert_eq!(existing.reload.as_ref().unwrap().admin_port, port);
    assert_ne!(new.reload.as_ref().unwrap().admin_port, port);
  }

  #[test]
  fn live_status_finds_unused_link_projects() {
    let world = world();
    let old = |project: &str| ProjectState {
      project: project.into(),
      hash: Some("existing".into()),
      config_hash: None,
      acme_dns_url_hash: None,
      frpc_admin_port: None,
      containers: vec![],
    };
    let status = StatusMap::from([
      (
        "s1".into(),
        Some(BTreeMap::from([(
          "wharf-link".into(),
          old("wharf-link"),
        )])),
      ),
      (
        "s2".into(),
        Some(BTreeMap::from([(
          "wharf-link-s1".into(),
          old("wharf-link-s1"),
        )])),
      ),
    ]);
    let mut b = Builder::default();
    link_items(
      &mut b,
      &Snapshot::default(),
      &world,
      (&Net::default(), &Net::default()),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert_eq!(
      b.steps
        .into_iter()
        .map(|s| match s.step {
          Step::LinkDown { server, project } => (server, project),
          _ => panic!("应当清理旧隧道"),
        })
        .collect::<Vec<_>>(),
      [
        ("s1".into(), "wharf-link".into()),
        ("s2".into(), "wharf-link-s1".into())
      ]
    );
  }

  #[test]
  fn replacing_service_reserves_ports_until_the_old_one_stops() {
    let snap = Snapshot::default();
    let mut old = world();
    old
      .services
      .get_mut("app")
      .unwrap()
      .host_ports
      .insert("http".into(), 20000);
    let mut new = old.clone();
    let mut row = new.services.remove("app").unwrap();
    row.host_ports.clear();
    new.services.insert("next".into(), row);
    let reserved = retiring_ports(&snap, &old, &new);
    new.allocate_ports_with(&reserved).unwrap();
    assert_eq!(new.services["next"].host_ports["http"], 20001);
    new.services.get_mut("next").unwrap().spec.ports[0].host =
      Some(20000);
    assert!(
      new
        .allocate_ports_with(&reserved)
        .unwrap_err()
        .message
        .contains("仍被")
    );
  }

  #[tokio::test]
  async fn stale_dns_after_failover_rolls_back_apply_transaction() {
    let state = crate::rules::tests::test_state();
    let mut w = world();
    w.servers.insert("s2".into(), w.servers["s1"].clone());
    w.gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    w.gateways
      .insert("backup".into(), gateway_fixture("caddy", "s2"));
    let host = "dns-stale.example.test";
    let mut route = route_fixture();
    route.spec.hostname = host.into();
    route.spec.backup_gateway = Some("backup".into());
    w.routes.insert(host.into(), route);
    let seed = w.writes_from(&World::default());
    state
      .db
      .call(move |c| {
        for write in seed {
          db::apply_write(c, &write)?;
        }
        Ok(())
      })
      .await
      .unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let mut desired = snap.world.clone();
    desired.routes.get_mut(host).unwrap().spec.dns_ttl = Some(120);
    let mut b = Builder::default();
    b.step(
      vec![],
      "更新 DNS",
      Step::DnsUpsert {
        hostname: host.into(),
        account: "cf".into(),
        spec: DnsSpec {
          record_type: "A".into(),
          content: "203.0.113.1".into(),
          proxied: false,
          ttl: 120,
          tunnel: None,
        },
        existing: None,
        extra: vec![],
        expected_gateway: Some("edge".into()),
        verify_target: false,
      },
    );
    let p = finish_plan(
      &snap,
      &desired,
      b,
      desired.writes_from(&snap.world),
      BTreeSet::new(),
      None,
    );
    save(&state, &p).await.unwrap();
    state
      .db
      .call(move |c| {
        db::set_setting(
          c,
          "failover.active",
          Some(&json!([host]).to_string()),
        )
      })
      .await
      .unwrap();
    let err = crate::apply::start(
      state.clone(),
      wharf_api_types::plan::ApplyRequest {
        plan_id: p.plan.plan_id,
        confirm: vec![],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &wharf_api_types::view::Perm::ALL.into_iter().collect(),
      None,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, wharf_api_types::ErrorCode::PlanStale);
    assert!(
      snapshot::load(&state.db).await.unwrap().world.routes[host]
        .spec
        .dns_ttl
        .is_none()
    );
    let err = crate::apply::run_step(
      &state,
      "r1",
      &p.steps[0].step,
      std::sync::Arc::new(|_| {}),
      &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, wharf_api_types::ErrorCode::PlanStale);
  }

  #[test]
  fn lan_warning_checks_backup_gateway() {
    let mut w = world();
    w.gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    w.gateways
      .insert("backup".into(), gateway_fixture("caddy", "s2"));
    let mut route = route_fixture();
    route.spec.backup_gateway = Some("backup".into());
    let mut net = Net::default();
    net.private.insert(
      "s1".into(),
      wharf_api_types::spec::PrivateAddr {
        ip: "100.64.0.1".into(),
        network: wharf_api_types::spec::PrivateNetwork::Lan,
      },
    );
    net.reach.insert(("s2".into(), "s1".into()), true);
    let warnings = plaintext_hop(&w, &net, &route.spec);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("s2"));
  }

  #[test]
  fn backup_gateway_validates_paths_and_ttl() {
    let mut w = world();
    w.servers.insert("s2".into(), w.servers["s1"].clone());
    w.gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    w.gateways.insert(
      "backup".into(),
      gateway_fixture("cloudflare_tunnel", "s2"),
    );
    let mut route = route_fixture();
    route.spec.backup_gateway = Some("backup".into());
    route.spec.paths = serde_json::from_value(
      json!([{"path":"/api","upstream":"127.0.0.1:7701"}]),
    )
    .unwrap();
    w.routes.insert("a.example.com".into(), route);
    w.validate().unwrap();
    let spec = &mut w.routes.get_mut("a.example.com").unwrap().spec;
    spec.paths.clear();
    spec.dns_ttl = Some(30);
    assert!(w.validate().unwrap_err().message.contains("dns_ttl"));
    let spec = &mut w.routes.get_mut("a.example.com").unwrap().spec;
    spec.dns_ttl = Some(120);
    spec.backup_gateway = None;
    spec.gateway = Some("backup".into());
    assert!(w.validate().unwrap_err().message.contains("TTL 固定"));
  }

  #[test]
  fn internal_route_points_to_private_ip() {
    let snap = Snapshot::default();
    let mut w = world();
    w.gateways.insert(
      "edge".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy", "server":"s1"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    w.routes.insert("i.example.com".into(), crate::world::RouteRow {
      id:"r1".into(), spec:serde_json::from_value(json!({"hostname":"i.example.com", "service":"app", "gateway":"edge"})).unwrap(), version:1,
    });
    let mut net = Net::default();
    net.public_ip.insert("s1".into(), "203.0.113.1".into());
    net.private.insert(
      "s1".into(),
      wharf_api_types::spec::PrivateAddr {
        ip: "100.64.0.1".into(),
        network: wharf_api_types::spec::PrivateNetwork::Tailscale,
      },
    );
    assert_eq!(
      desired_record(&snap, &w, &net, "i.example.com")
        .unwrap()
        .content,
      "203.0.113.1"
    );
    w.routes.get_mut("i.example.com").unwrap().spec.internal = true;
    assert_eq!(
      desired_record(&snap, &w, &net, "i.example.com")
        .unwrap()
        .content,
      "100.64.0.1"
    );
    net.private.clear();
    assert_eq!(
      desired_record(&snap, &w, &net, "i.example.com")
        .unwrap_err()
        .message,
      "路由 i.example.com 只在内网访问，但入口 edge 所在的 s1 没有内网地址"
    );
  }

  #[test]
  fn names_only_changed_components() {
    let old = "services:\n  web:\n    image: a\n  worker:\n    image: w:1\n  db:\n    image: pg\n";
    let new = "services:\n  web:\n    image: a\n  worker:\n    image: w:2\n  db:\n    image: pg\n";
    let (redo, keep) = changed_components(old, new).unwrap();
    assert_eq!(redo, vec!["worker"]);
    assert_eq!(keep, vec!["db", "web"]);
    assert!(changed_components(new, new).is_none());
  }

  #[test]
  fn cleans_up_unfinished_deletes() {
    let deployed = BTreeMap::from([
      ("half".to_string(), "s1".to_string()),
      ("done".to_string(), "s1".to_string()),
      ("gone".to_string(), "s2".to_string()),
    ]);
    let state = |hash: Option<&str>| ProjectState {
      project: String::new(),
      hash: hash.map(str::to_string),
      config_hash: None,
      acme_dns_url_hash: None,
      frpc_admin_port: None,
      containers: vec![],
    };
    let status = StatusMap::from([(
      "s1".to_string(),
      Some(BTreeMap::from([
        ("half".to_string(), state(Some("h"))),
        // 删干净了，或者是别人同名的项目：没有 Wharf 的指纹。
        ("done".to_string(), state(None)),
      ])),
    )]);
    let world = world();
    assert!(
      !leftovers(&deployed, &world, &world).any(|(_, s)| s == "s2")
    );
    let mut b = Builder::default();
    let snap = Snapshot {
      deployed,
      ..Default::default()
    };
    leftover_items(&mut b, &snap, &world, &world, &status);
    let found: Vec<&str> =
      b.items.iter().map(|i| i.address.as_str()).collect();
    assert_eq!(found, ["service/half"]);
    assert!(b.items[0].needs_confirm());
  }

  #[tokio::test]
  async fn migration_reach_uses_same_managed_predicate_as_move_items()
  {
    let state = crate::migrate::tests::seed_service(false).await;
    let mut snap = snapshot::load(&state.db).await.unwrap();
    let applied = snap.world.services["notes"].spec.clone();
    snap
      .world
      .services
      .get_mut("notes")
      .unwrap()
      .spec
      .volumes
      .clear();
    assert!(!needs_volume_sync(&snap, &snap.world, "notes", "s2"));
    let mut row: wharf_api_types::view::Applied =
      serde_json::from_value(
        json!({"hash":"fixture","at":"2026-01-01T00:00:00Z"}),
      )
      .unwrap();
    row.spec = Some(applied);
    snap.applied.insert("notes".into(), row);
    assert!(needs_volume_sync(&snap, &snap.world, "notes", "s2"));
    let mut builder = Builder::default();
    move_items(
      &mut builder,
      &snap,
      &snap.world,
      "notes",
      "s2",
      "s1",
      &Net::default(),
    );
    assert!(
      builder
        .steps
        .iter()
        .any(|s| matches!(s.step, Step::VolumeSync { .. }))
    );
  }

  #[tokio::test]
  async fn move_plan_warns_and_requires_confirm_for_image_anonymous_volume()
   {
    let state = crate::migrate::tests::seed_service(false).await;
    let mut snap = snapshot::load(&state.db).await.unwrap();
    snap
      .world
      .services
      .get_mut("notes")
      .unwrap()
      .spec
      .volumes
      .clear();
    use wharf_api_types::{agent::AgentOp, spec::Change};
    state.hub.mock_agent("s1", false, |op| {
      Ok(match op {
        AgentOp::ResolveImages(_) => json!([{"image": "fixture:1", "digest": format!("sha256:{}", "a".repeat(64))}]),
        AgentOp::ProjectStatus { .. } => json!([]),
        _ => panic!("计划期发了意外请求"),
      })
    });
    state.hub.mock_safe_migrate_agent("s2", |op, _| {
      Some(Ok(match op {
        AgentOp::ProjectStatus { .. } => json!([]),
        AgentOp::ProjectMounts { projects } => {
          assert_eq!(projects, ["notes"]);
          json!({"notes": [{"container": "notes-db-1", "service": "db",
            "kind": "volume", "source": "a".repeat(64), "target": "/var/lib/db"}]})
        }
        _ => panic!("计划期发了意外请求"),
      }))
    });
    let mut spec = snap.world.services["notes"].spec.clone();
    spec.server = "s1".into();
    let before = state
      .db
      .call(|c| {
        c.query_row("SELECT total_changes()", [], |r| {
          r.get::<_, i64>(0)
        })
        .map_err(db::sql_err)
      })
      .await
      .unwrap();
    let p = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name: "notes".into(),
          spec,
          adopt: None,
        }],
        ..PlanRequest::default()
      },
      snap,
      false,
      true,
    )
    .await
    .unwrap();
    assert_eq!(p.plan.needs_confirm, ["service/notes"]);
    assert!(
      p.plan
        .items
        .iter()
        .any(|item| item.impacts.contains(&Impact::DataLoss)
          && item.reason.contains("/var/lib/db"))
    );
    let after = state
      .db
      .call(|c| {
        c.query_row("SELECT total_changes()", [], |r| {
          r.get::<_, i64>(0)
        })
        .map_err(db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(before, after);
  }

  #[tokio::test]
  async fn failed_docker_proxy_egress_baseline_and_dirs_replanned() {
    let state = crate::migrate::tests::seed_service(false).await;
    let mut snap = snapshot::load(&state.db).await.unwrap();
    snap
      .world
      .servers
      .get_mut("s2")
      .unwrap()
      .settings
      .baseline
      .timezone = Some("Etc/UTC".into());
    for pending in [
      &mut snap.pending.docker_proxies,
      &mut snap.pending.egresses,
      &mut snap.pending.baselines,
    ] {
      pending.insert("s2".into());
    }
    snap.pending.ensure_dirs.insert(
      "notes@s2".into(),
      crate::pending::EnsureDirsPayload {
        service: "notes".into(),
        server: "s2".into(),
        dirs: vec!["/srv/notes/data".into()],
        instance_id: None,
      },
    );
    let world = &snap.world;
    let mut b = Builder::default();
    let empty_net = Net::default();
    egress_items(
      &mut b,
      &snap,
      world,
      world,
      (&empty_net, &empty_net),
    );
    baseline_items(&mut b, &snap, world, world);
    docker_proxy_items(&mut b, &snap, world, world);
    service_items(
      &mut b,
      &snap,
      world,
      world,
      &Net::default(),
      &StatusMap::new(),
      &[],
    )
    .unwrap();
    assert!(
      b.steps
        .iter()
        .any(|s| matches!(s.step, Step::Egress { .. }))
    );
    assert!(
      b.steps
        .iter()
        .any(|s| matches!(s.step, Step::DockerProxy { .. }))
    );
    assert!(
      b.steps
        .iter()
        .any(|s| matches!(s.step, Step::Baseline { .. }))
    );
    assert!(
      b.steps
        .iter()
        .any(|s| matches!(s.step, Step::EnsureDirs { .. }))
    );
  }

  #[tokio::test]
  async fn abort_migration_skips_reverse_sync_and_cleans_target() {
    let state = crate::migrate::tests::seed_service(false).await;
    crate::migrate::tests::seed_migration(&state, "synced", true)
      .await;
    let snap = snapshot::load(&state.db).await.unwrap();
    let mut desired = snap.world.clone();
    desired.services.get_mut("notes").unwrap().spec.server =
      "s1".into();
    let status = StatusMap::from([(
      "s2".into(),
      Some(BTreeMap::from([(
        "notes".into(),
        ProjectState {
          project: "notes".into(),
          hash: Some("partial".into()),
          config_hash: None,
          acme_dns_url_hash: None,
          frpc_admin_port: None,
          containers: vec![],
        },
      )])),
    )]);
    let mut b = Builder::default();
    service_items(
      &mut b,
      &snap,
      &snap.world,
      &desired,
      &Net::default(),
      &status,
      &[],
    )
    .unwrap();
    assert!(
      !b.steps
        .iter()
        .any(|s| matches!(s.step, Step::VolumeSync { .. }))
    );
    assert!(b.steps.iter().any(|s| matches!(&s.step, Step::ServiceDown { server, purge_data: false, .. } if server == "s2")));
    assert!(
      b.steps
        .iter()
        .any(|s| matches!(s.step, Step::ServiceUp { .. }))
    );
  }

  #[tokio::test]
  async fn interrupted_purge_resumes_in_original_order() {
    let state = crate::rules::tests::test_state();
    state.db.call(|c| {
      let steps = ["reader", "photos"].map(|service| StepPlan {
        title: String::new(),
        items: vec![],
        step: Step::ServiceDown {
          service: service.into(),
          server: "s1".into(),
          instance_id: Some(format!("svc_{service}")),
          purge_data: true,
          has_relative_mounts: false,
        },
      });
      let plan = finish_plan(
        &Snapshot::default(),
        &World::default(),
        Builder::default(),
        vec![],
        BTreeSet::new(),
        None,
      ).plan;
      crate::pending::stage(c, "r_delete", &plan, &[], &steps)?;
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, retry_meta)
         VALUES ('r_delete', ?1, 'failed', '{}', 0, ?2)",
        rusqlite::params![plan.plan_id, json!({"steps":steps}).to_string()],
      ).map_err(crate::db::sql_err)?;
      Ok(())
    }).await.unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      wharf_api_types::agent::AgentOp::ProjectStatus {
        projects,
        ..
      } => {
        assert_eq!(projects, ["photos", "reader"]);
        Ok(json!([]))
      }
      _ => panic!("plan 只应查询现状"),
    });
    let planned =
      make_plan(&state, PlanRequest::default()).await.unwrap();
    let deletes: Vec<_> = planned
      .steps
      .iter()
      .filter_map(|p| match &p.step {
        Step::ServiceDown {
          service,
          purge_data: true,
          ..
        } => Some(service.as_str()),
        _ => None,
      })
      .collect();
    assert_eq!(deletes, ["reader", "photos"]);
    assert!(planned.writes.is_empty());
  }

  #[tokio::test]
  async fn plan_keeps_confirmed_non_purge_delete() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        crate::pending::put_delete(
          c,
          ("", ""),
          &crate::pending::ServiceDeletePayload {
            service: "s1".into(),
            server: "s1".into(),
            instance_id: "svc_old".into(),
            purge_data: false,
            has_relative_mounts: true,
          },
        )
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      wharf_api_types::agent::AgentOp::ProjectStatus {
        projects,
        ..
      } => {
        assert_eq!(projects, ["s1"]);
        Ok(json!([{"project": "s1", "containers": []}]))
      }
      _ => panic!("意外的 agent 请求"),
    });
    let planned =
      make_plan(&state, PlanRequest::default()).await.unwrap();
    assert!(planned.plan.items.is_empty());
    assert!(planned.plan.warnings.is_empty());
    assert_eq!(
      state
        .db
        .call(|c| Ok(crate::pending::load(c)?.service_deletes.len()))
        .await
        .unwrap(),
      1
    );
  }

  #[test]
  fn delete_after_failed_move_targets_running_server() {
    let mut current = world();
    current.services.get_mut("app").unwrap().spec.server =
      "s2".into();
    let mut desired = current.clone();
    desired.services.clear();
    let snap = Snapshot {
      deployed: BTreeMap::from([("app".into(), "s1".into())]),
      ..Default::default()
    };
    let mut b = Builder {
      purge_data: BTreeSet::from(["app".into()]),
      ..Default::default()
    };
    service_items(
      &mut b,
      &snap,
      &current,
      &desired,
      &Net::default(),
      &StatusMap::new(),
      &desired.writes_from(&current),
    )
    .unwrap();
    let targets: Vec<_> = b
      .steps
      .iter()
      .filter_map(|step| match &step.step {
        Step::ServiceDown {
          server,
          purge_data: true,
          ..
        } => Some(server.as_str()),
        _ => None,
      })
      .collect();
    assert_eq!(targets, ["s1", "s2"]);
  }

  #[test]
  fn leftover_plan_preserves_purge_data_and_drops_on_recreate() {
    let snap = Snapshot {
      pending: crate::pending::PendingState {
        service_deletes: vec![crate::pending::ServiceDeletePayload {
          service: "app".into(),
          server: "s1".into(),
          instance_id: "svc_aaa".into(),
          purge_data: true,
          has_relative_mounts: true,
        }],
        ..Default::default()
      },
      ..Default::default()
    };
    let current = World::default();
    let status =
      StatusMap::from([("s1".into(), Some(BTreeMap::new()))]);
    let mut b = Builder::default();
    leftover_items(&mut b, &snap, &current, &current, &status);
    let planned =
      finish_plan(&snap, &current, b, vec![], BTreeSet::new(), None);
    assert_eq!(planned.plan.needs_confirm, ["service/app"]);
    assert!(matches!(&planned.steps[0].step, Step::ServiceDown {
      instance_id: Some(id), purge_data: true, has_relative_mounts: true, ..
    } if id == "svc_aaa"));
    let mut recreated = Builder::default();
    leftover_items(
      &mut recreated,
      &snap,
      &current,
      &world(),
      &status,
    );
    assert!(recreated.steps.is_empty());
    assert!(recreated.warnings[0].contains("新建同名服务"));
  }

  /// 一台 s1，一个 image 服务 app（nginx:1，端口 80）。
  fn world() -> World {
    let spec = serde_json::from_value(json!({
      "server": "s1",
      "source": {"image": "nginx:1"},
      "ports": [{"name": "http", "container": 80}],
    }))
    .unwrap();
    let mut world = World::default();
    world.servers.insert(
      "s1".to_string(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    world.services.insert(
      "app".to_string(),
      ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        instance_id: "svc_fixture".into(),
        spec,
        host_ports: BTreeMap::from([("http".to_string(), 21000)]),
        import: None,
        pins: BTreeMap::new(),
        commit: None,
        version: 1,
      },
    );
    world
  }

  fn container(state: &str) -> ContainerInfo {
    ContainerInfo {
      service: "app".into(),
      name: "app-app-1".into(),
      state: state.into(),
      status: String::new(),
      health: None,
      health_log: Vec::new(),
      image: String::new(),
      foreign: false,
      working_dir: None,
      finished_at: None,
      exit_code: None,
      restart_policy: None,
      container_id: None,
      restart_count: None,
      restart_observed_at: None,
    }
  }

  /// s1 上 app 的现状。`hash` 为 None 表示不是 Wharf 部署的。
  fn live(
    hash: Option<String>,
    containers: Vec<ContainerInfo>,
  ) -> StatusMap {
    StatusMap::from([(
      "s1".to_string(),
      Some(BTreeMap::from([(
        "app".to_string(),
        ProjectState {
          project: "app".into(),
          hash,
          config_hash: None,
          acme_dns_url_hash: None,
          frpc_admin_port: None,
          containers,
        },
      )])),
    )])
  }

  #[test]
  fn implicit_srv_mount_warns_to_use_from_service() {
    let mut world = world();
    let owner = world.services["app"].clone();
    let app = world.services.get_mut("app").unwrap();
    app.spec.source = Source::Compose {
      content: Some("x-a: &a {volumes: ['/srv/photos/originals:/photos:ro']}\nservices: {app: {<<: *a, image: 'fixture:1'}}".into()),
      file: None,
    };
    app.spec.ports.clear();
    app.host_ports.clear();
    world.services.insert("photos".into(), owner);
    let mut status =
      live(Some(hash_of(&world)), vec![container("running")]);
    let projects = status.get_mut("s1").unwrap().as_mut().unwrap();
    let mut owner = projects["app"].clone();
    owner.project = "photos".into();
    owner.containers[0].service = "photos".into();
    owner.containers[0].name = "photos-photos-1".into();
    owner.hash = Some(
      snapshot::service_resolved(
        &world,
        &Net::default(),
        "photos",
        &Default::default(),
      )
      .unwrap()
      .1,
    );
    projects.insert("photos".into(), owner);
    let b = plan(&world, &world, &status);
    assert!(b.items.is_empty());
    let snap = Snapshot {
      world,
      ..Snapshot::default()
    };
    let has_warning = |warnings: Vec<(String, String)>| {
      warnings
        .iter()
        .any(|(_, message)| message.contains("photos:originals"))
    };
    assert!(has_warning(crate::lint::scoped_warnings(
      &snap,
      &BTreeSet::from(["app".into()]),
      &BTreeSet::new(),
    )));
    let step = StepPlan {
      items: vec![],
      title: String::new(),
      step: Step::ServiceUp {
        images: Default::default(),
        service: "app".into(),
        instance_id: None,
        expect: None,
        refresh_files_from: None,
      },
    };
    assert!(
      crate::lint::plan_warnings(&snap, &snap.world, &[], &[step])
        .iter()
        .any(|warning| warning.contains("photos:originals"))
    );
  }

  fn hash_of(w: &World) -> String {
    snapshot::service_resolved(
      w,
      &Net::default(),
      "app",
      &BTreeMap::new(),
    )
    .unwrap()
    .1
  }

  /// 跑一次 service_items，返回生成的计划项。
  fn plan(
    current: &World,
    desired: &World,
    status: &StatusMap,
  ) -> Builder {
    let mut b = Builder::default();
    let writes = desired.writes_from(current);
    service_items(
      &mut b,
      &Snapshot {
        world: current.clone(),
        ..Snapshot::default()
      },
      current,
      desired,
      &Net::default(),
      status,
      &writes,
    )
    .unwrap();
    b
  }

  #[test]
  fn stop_plans_for_restarting_container() {
    let mut world = world();
    world.services.get_mut("app").unwrap().spec.stopped = true;
    let b = plan(
      &world,
      &world,
      &live(Some(hash_of(&world)), vec![container("restarting")]),
    );
    assert!(matches!(b.steps[0].step, Step::ServiceStop { .. }));
    assert!(b.items[0].reason.contains("反复重启"));
  }

  #[test]
  fn missing_component_plans_up() {
    let mut world = world();
    let spec = &mut world.services.get_mut("app").unwrap().spec;
    spec.ports.clear();
    spec.source = Source::Compose {
      content: Some("services:\n  app: {image: fixture:1}\n  worker: {image: fixture:1}\n  init: {image: fixture:1, restart: \"no\"}\n".into()),
      file: None,
    };
    let b = plan(
      &world,
      &world,
      &live(Some(hash_of(&world)), vec![container("running")]),
    );
    assert!(matches!(b.steps[0].step, Step::ServiceUp { .. }));
    assert!(b.items[0].reason.contains("缺少组件 worker"));
    let worker = ContainerInfo {
      service: "worker".into(),
      ..container("running")
    };
    let complete =
      live(Some(hash_of(&world)), vec![container("running"), worker]);
    assert!(plan(&world, &world, &complete).items.is_empty());
  }

  #[test]
  fn no_change_no_item() {
    let w = world();
    let b = plan(
      &w,
      &w,
      &live(Some(hash_of(&w)), vec![container("running")]),
    );
    assert!(b.items.is_empty());
  }

  #[test]
  fn new_service_creates() {
    let desired = world();
    let mut current = desired.clone();
    current.services.clear();
    let status =
      StatusMap::from([("s1".into(), Some(BTreeMap::new()))]);
    let b = plan(&current, &desired, &status);
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Create);
    assert!(b.items[0].impacts.is_empty());
    assert!(b.items[0].reason.contains("部署新服务"));
  }

  #[tokio::test]
  async fn rotating_file_and_encoded_secret_only_restarts_its_service()
   {
    let db = crate::db::Db::memory();
    let (old, new) = db
      .call_credentials(|c, key| {
        key.put_secret(c, "K1", "fixture-initial", 1, false)?;
        let old = crate::db::secrets(c, key)?;
        key.rotate_secret(
          c,
          "K1",
          "fixture-changed",
          2,
          Some(3),
          false,
        )?;
        Ok((old, crate::db::secrets(c, key)?))
      })
      .await
      .unwrap();
    let mut w = world();
    let idle = w.services["app"].clone();
    w.services.insert("idle".into(), idle);
    w.services.get_mut("app").unwrap().spec.env.extend([
      ("TOKEN".into(), "[[url:K1]]".into()),
      ("TOKEN_FILE".into(), "[[FILE:K1]]".into()),
    ]);
    let net = Net::default();
    let hash = |name| {
      snapshot::service_resolved(&w, &net, name, &old).unwrap().1
    };
    let mut status =
      live(Some(hash("app")), vec![container("running")]);
    status.get_mut("s1").unwrap().as_mut().unwrap().insert(
      "idle".into(),
      ProjectState {
        project: "idle".into(),
        hash: Some(hash("idle")),
        config_hash: None,
        acme_dns_url_hash: None,
        frpc_admin_port: None,
        containers: vec![ContainerInfo {
          service: "idle".into(),
          ..container("running")
        }],
      },
    );
    for (secrets, expected) in
      [(old, vec![]), (new, vec!["service/app"])]
    {
      let mut builder = Builder::default();
      service_items(
        &mut builder,
        &Snapshot {
          world: w.clone(),
          secrets,
          ..Snapshot::default()
        },
        &w,
        &w,
        &net,
        &status,
        &[],
      )
      .unwrap();
      assert_eq!(
        builder
          .items
          .iter()
          .map(|item| item.address.as_str())
          .collect::<Vec<_>>(),
        expected
      );
    }
  }

  #[tokio::test]
  async fn basic_auth_rotation_and_rollback_restore_gateway_fingerprint()
   {
    let mut w = world();
    w.gateways.insert(
      "edge".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy","server":"s1","tls":"off"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    w.routes.insert("a.example.test".into(), RouteRow {
      id: "r1".into(),
      spec: serde_json::from_value(json!({"hostname":"a.example.test","service":"app","gateway":"edge","auth":true})).unwrap(),
      version: 1,
    });
    let name = crate::render::route_auth_secret("a.example.test");
    let db = crate::db::Db::memory();
    let values = db
      .call_credentials(move |c, key| {
        let old = crate::render::BasicAuth::hash_input(
          "u1:fixture-original",
        )?;
        let new =
          crate::render::BasicAuth::hash_input("u1:fixture-changed")?;
        key.put_secret(c, &name, &old, 1, false)?;
        key.rotate_secret(c, &name, &new, 2, Some(10), false)?;
        key.rollback_secret(c, &name, 3)?;
        let actual = key.secret(c, &name)?.unwrap();
        assert!(actual == old);
        assert!(crate::db::previous_secrets(c, key, 3)?.is_empty());
        Ok((name, old, new, actual))
      })
      .await
      .unwrap();
    let net = |value: &str| {
      let mut net = Net::default();
      net.public_ip.insert("s1".into(), "203.0.113.1".into());
      net.basic_auth.insert(
        values.0.clone(),
        crate::render::BasicAuth::parse(value).unwrap(),
      );
      net
    };
    let before =
      snapshot::gateway_render(&w, &net(&values.1), "edge").unwrap();
    let project = gateway_project("edge");
    let status = StatusMap::from([(
      "s1".into(),
      Some(BTreeMap::from([(
        project.clone(),
        ProjectState {
          project,
          hash: Some(before.compose_hash),
          config_hash: Some(before.config_hash),
          acme_dns_url_hash: None,
          frpc_admin_port: None,
          containers: vec![container("running")],
        },
      )])),
    )]);
    for (value, expected_steps) in [(&values.2, 1), (&values.3, 0)] {
      let mut builder = Builder::default();
      gateway_items(
        &mut builder,
        &Snapshot::default(),
        (&w, &net(&values.1)),
        (&w, &net(value)),
        &status,
        &crate::hub::Hub::default(),
      )
      .unwrap();
      assert_eq!(builder.steps.len(), expected_steps);
      for step in &builder.steps {
        assert!(
          matches!(&step.step, Step::GatewaySync { gateway, .. } if gateway == "edge")
        );
        assert!(builder.items[0].impacts.is_empty());
      }
    }
  }

  #[test]
  fn config_change_restarts() {
    let current = world();
    let mut desired = current.clone();
    desired
      .services
      .get_mut("app")
      .unwrap()
      .spec
      .env
      .insert("MODE".into(), "new".into());
    let b = plan(
      &current,
      &desired,
      &live(Some(hash_of(&current)), vec![container("running")]),
    );
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert_eq!(b.items[0].impacts, vec![Impact::Restart]);
    assert!(b.items[0].reason.contains("配置变化"));
  }

  #[test]
  fn plan_warns_only_for_service_being_redeployed() {
    let mut current = world();
    let changed_password = concat!("fixture", "-changed");
    let idle_password = concat!("fixture", "-idle");
    let app = current.services.get_mut("app").unwrap();
    app
      .spec
      .env
      .insert("DB_PASSWORD".into(), changed_password.into());
    let mut idle = app.clone();
    idle.host_ports.insert("http".into(), 21001);
    idle
      .spec
      .env
      .insert("DB_PASSWORD".into(), idle_password.into());
    current.services.insert("idle".into(), idle);

    let mut desired = current.clone();
    desired
      .services
      .get_mut("app")
      .unwrap()
      .spec
      .env
      .insert("MODE".into(), "new".into());
    let mut status =
      live(Some(hash_of(&current)), vec![container("running")]);
    let (_, idle_hash) = snapshot::service_resolved(
      &current,
      &Net::default(),
      "idle",
      &BTreeMap::new(),
    )
    .unwrap();
    status.get_mut("s1").unwrap().as_mut().unwrap().insert(
      "idle".into(),
      ProjectState {
        project: "idle".into(),
        hash: Some(idle_hash),
        config_hash: None,
        acme_dns_url_hash: None,
        frpc_admin_port: None,
        containers: vec![ContainerInfo {
          service: "idle".into(),
          ..container("running")
        }],
      },
    );
    let b = plan(&current, &desired, &status);
    let snap = Snapshot {
      world: current,
      ..Snapshot::default()
    };
    let planned =
      finish_plan(&snap, &desired, b, vec![], BTreeSet::new(), None);
    assert_eq!(planned.plan.items.len(), 1);
    assert_eq!(planned.plan.warnings.len(), 1);
    let warning = &planned.plan.warnings[0];
    assert!(warning.contains("服务 app 的 env 变量 DB_PASSWORD"));
    assert!(!warning.contains("服务 idle"));
    assert!(
      !warning.contains(changed_password)
        && !warning.contains(idle_password)
    );
  }

  #[test]
  fn drift_redeploys() {
    let w = world();
    let b = plan(
      &w,
      &w,
      &live(Some("old".into()), vec![container("running")]),
    );
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert_eq!(b.items[0].impacts, vec![Impact::Restart]);
    assert!(b.items[0].reason.contains("漂移"));
  }

  #[test]
  fn changing_start_timeout_retries_failed_service_without_rebuilding_healthy_one()
   {
    let current = world();
    let mut desired = current.clone();
    let row = desired.services.get_mut("app").unwrap();
    row.spec.start_timeout_secs = Some(300);
    assert!(!crate::service_monitor::config_only(
      &current.services["app"],
      row
    ));

    let hash = hash_of(&current);
    assert_eq!(hash, hash_of(&desired));
    let failed = live(Some(hash.clone()), vec![container("exited")]);
    assert!(plan(&current, &desired, &failed).steps.iter()
      .any(|entry| matches!(&entry.step, Step::ServiceUp { service, .. } if service == "app")));
    let healthy = live(Some(hash), vec![container("running")]);
    assert!(plan(&current, &desired, &healthy).steps.is_empty());
  }

  #[test]
  fn stopped_container_is_drift() {
    let w = world();
    let b = plan(
      &w,
      &w,
      &live(Some(hash_of(&w)), vec![container("exited")]),
    );
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert_eq!(b.items[0].impacts, vec![Impact::Restart]);
    assert!(b.items[0].reason.contains("容器没在运行"));
  }

  #[test]
  fn stop_keeps_containers() {
    let current = world();
    let mut desired = current.clone();
    desired.services.get_mut("app").unwrap().spec.stopped = true;
    let b = plan(
      &current,
      &desired,
      &live(Some(hash_of(&desired)), vec![container("running")]),
    );
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert_eq!(b.items[0].impacts, vec![Impact::Downtime]);
    assert!(b.items[0].reason.contains("停止服务"));
    assert!(matches!(b.steps[0].step, Step::ServiceStop { .. }));
    let start = plan(
      &desired,
      &current,
      &live(Some(hash_of(&desired)), vec![container("exited")]),
    );
    assert!(matches!(start.steps[0].step, Step::ServiceStart { .. }));
    assert!(!start.items[0].impacts.contains(&Impact::Restart));
  }

  #[test]
  fn unreachable_server() {
    let current = world();
    let mut desired = current.clone();
    desired
      .services
      .get_mut("app")
      .unwrap()
      .spec
      .env
      .insert("MODE".into(), "new".into());
    let status = StatusMap::from([("s1".into(), None)]);
    let b = plan(&current, &desired, &status);
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert_eq!(b.items[0].impacts, vec![Impact::Restart]);
    assert!(b.items[0].reason.contains("无法读取现状"));
    assert!(plan(&current, &current, &status).items.is_empty());
  }

  #[test]
  fn foreign_project_overwrites() {
    let desired = world();
    let mut current = desired.clone();
    current.services.clear();
    let b = plan(
      &current,
      &desired,
      &live(None, vec![container("running")]),
    );
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert!(b.items[0].impacts.contains(&Impact::Overwrite));
    assert!(b.items[0].needs_confirm());
  }

  #[test]
  fn foreign_container_warns() {
    let w = world();
    let mut c = container("running");
    c.foreign = true;
    let b = plan(&w, &w, &live(Some("old".into()), vec![c]));
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert!(b.items[0].impacts.contains(&Impact::Overwrite));
    assert!(b.items[0].reason.contains("会删除它们"));
  }

  #[test]
  fn remove_keeps_data() {
    let current = world();
    let mut desired = current.clone();
    desired.services.clear();
    let b = plan(&current, &desired, &StatusMap::new());
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Delete);
    assert_eq!(b.items[0].impacts, vec![Impact::Remove]);
    assert!(b.items[0].needs_confirm());
    assert!(matches!(
      b.steps[0].step,
      Step::ServiceDown {
        purge_data: false,
        ..
      }
    ));
  }

  #[test]
  fn limits_change_restarts() {
    let current = world();
    let mut desired = current.clone();
    desired.services.get_mut("app").unwrap().spec.limits =
      Some(Limits {
        memory_mb: Some(256),
        cpu_milli: None,
        pids: None,
      });
    let b = plan(
      &current,
      &desired,
      &live(Some(hash_of(&current)), vec![container("running")]),
    );
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].action, Action::Update);
    assert_eq!(b.items[0].impacts, vec![Impact::Restart]);
    assert!(hash_of(&current) != hash_of(&desired));
  }

  #[test]
  fn route_impacts() {
    let current = world();
    let mut desired = current.clone();
    desired.routes.insert(
      "a.example.com".into(),
      RouteRow {
        id: "a".into(),
        spec: serde_json::from_value(json!({
          "hostname": "a.example.com",
          "service": "app"
        }))
        .unwrap(),
        version: 1,
      },
    );
    desired.routes.insert(
      "b.example.com".into(),
      RouteRow {
        id: "b".into(),
        spec: serde_json::from_value(json!({
          "hostname": "b.example.com",
          "redirect": "https://a.example.com"
        }))
        .unwrap(),
        version: 1,
      },
    );
    let mut b = Builder::default();
    config_items(
      &mut b,
      &current,
      &desired,
      &desired.writes_from(&current),
    );
    let a = b
      .items
      .iter()
      .find(|i| i.address == "route/a.example.com")
      .unwrap();
    let redirect = b
      .items
      .iter()
      .find(|i| i.address == "route/b.example.com")
      .unwrap();
    assert!(a.impacts.contains(&Impact::Public));
    assert!(redirect.impacts.is_empty());
    assert!(redirect.reason.contains("新增跳转"));
  }
  #[test]
  fn removing_gate_requires_public_confirmation() {
    let mut current = world();
    current.routes.insert("a.example.com".into(),RouteRow{id:"a".into(),version:1,spec:serde_json::from_value(json!({"hostname":"a.example.com","service":"app","sso":{"mode":"gate"}})).unwrap()});
    let mut desired = current.clone();
    desired.routes.get_mut("a.example.com").unwrap().spec.sso = None;
    let mut b = Builder::default();
    config_items(
      &mut b,
      &current,
      &desired,
      &desired.writes_from(&current),
    );
    assert_eq!(b.items[0].impacts, vec![Impact::Public]);
    assert_eq!(b.items[0].reason, "去掉门禁后这个域名对公网开放");
  }

  #[tokio::test]
  async fn legacy_agent_warns_on_24_1_route_rules() {
    let mut current = world();
    current.gateways.insert(
      "edge".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(json!({
          "kind": "caddy",
          "server": "s1",
          "default": true
        }))
        .unwrap(),
        version: 1,
      },
    );
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let net = Net::default();
    let legacy = crate::hub::Hub::default();
    legacy.mock_agent("s1", false, |_| panic!("计划不可下发操作"));
    let modern = crate::hub::Hub::default();
    modern
      .mock_safe_gateway_agent("s1", |_| panic!("计划不可下发操作"));

    let run = |spec: serde_json::Value, hub: &crate::hub::Hub| {
      let mut desired = current.clone();
      desired.routes.insert(
        "app.example.test".into(),
        RouteRow {
          id: "r1".into(),
          spec: serde_json::from_value(spec).unwrap(),
          version: 1,
        },
      );
      let mut b = Builder::default();
      gateway_items(
        &mut b,
        &snap,
        (&current, &net),
        (&desired, &net),
        &StatusMap::new(),
        hub,
      )
      .unwrap();
      b.warnings
    };

    // 存量普通路由不触发 24-1 升级提醒
    let w = run(
      json!({"hostname": "app.example.test", "service": "app"}),
      &legacy,
    );
    assert!(!w.iter().any(|msg| msg.contains("预检与自动回滚")));

    // 开启 24-1 路由规则或临时停用时，旧 agent 触发明确升级提醒
    for spec in [
      json!({"hostname": "app.example.test", "service": "app", "security_headers": true}),
      json!({"hostname": "app.example.test", "service": "app", "disabled": true}),
    ] {
      let w = run(spec.clone(), &legacy);
      assert!(
        w.iter().any(|msg| msg.contains("wharf server upgrade s1"))
      );
      let w_new = run(spec, &modern);
      assert!(
        !w_new.iter().any(|msg| msg.contains("预检与自动回滚"))
      );
    }
  }

  #[test]
  fn tunnel_rules_parse_and_detect_remote_drift_or_missing() {
    let mut w = world();
    let mut gw = gateway_fixture("cloudflare_tunnel", "s1");
    gw.spec.account = Some("cf".into());
    w.gateways.insert("tun".into(), gw);
    let mut route = route_fixture();
    route.spec.hostname = "app.example.test".into();
    route.spec.gateway = Some("tun".into());
    w.routes.insert("app.example.test".into(), route);

    let net = Snapshot::default().net(&w);
    let rendered = snapshot::gateway_render(&w, &net, "tun").unwrap();
    assert_eq!(rendered.config, serde_json::to_string_pretty(&json!([{
      "hostname": "app.example.test", "service": format!("http://{}", rendered.sites[0].upstream)
    }])).unwrap());
    let snap = Snapshot {
      world: w.clone(),
      tunnels: BTreeMap::from([(
        "tun".into(),
        crate::db::TunnelRow {
          account: "cf".into(),
          scope: "acc1".into(),
          tunnel_id: "t1".into(),
          config_hash: rendered.config_hash.clone(),
        },
      )]),
      ..Default::default()
    };
    let running: ProjectState = serde_json::from_value(json!({
      "project": "wharf-gw-tun",
      "hash": rendered.compose_hash,
      "config_hash": rendered.config_hash,
      "containers": [{"service":"cloudflared","name":"tun-1","state":"running"}]
    }))
    .unwrap();
    let status = StatusMap::from([(
      "s1".into(),
      Some(BTreeMap::from([(running.project.clone(), running)])),
    )]);
    let hub = crate::hub::Hub::default();

    // 1. 远端规则与本地一致（忽略大小写）→ 零漂移。
    let mut upper_rules = rendered.tunnel_rules.clone();
    for rule in &mut upper_rules {
      if let Some(host) = &mut rule.hostname {
        host.make_ascii_uppercase();
      }
    }
    let matching = BTreeMap::from([(
      "tun".into(),
      RemoteTunnelState::Rules(upper_rules),
    )]);
    let mut b = Builder::default();
    gateway_items_with_remote(
      &mut b,
      &snap,
      (&w, &net),
      (&w, &net),
      &status,
      &hub,
      &matching,
    )
    .unwrap();
    assert!(b.steps.is_empty(), "{:?}", b.steps);

    // 2. 远端未查到（空 map，如瞬态失败降级）→ 零误漂移。
    let mut b = Builder::default();
    gateway_items_with_remote(
      &mut b,
      &snap,
      (&w, &net),
      (&w, &net),
      &status,
      &hub,
      &BTreeMap::new(),
    )
    .unwrap();
    assert!(b.steps.is_empty());

    // 3. 远端规则被手工改过 → 检出漂移并计划更新。
    let mut drifted = rendered.tunnel_rules.clone();
    drifted[0]
      .origin_request
      .insert("connectTimeout".into(), json!(12));
    let drifted = BTreeMap::from([(
      "tun".into(),
      RemoteTunnelState::Rules(drifted),
    )]);
    let mut b = Builder::default();
    gateway_items_with_remote(
      &mut b,
      &snap,
      (&w, &net),
      (&w, &net),
      &status,
      &hub,
      &drifted,
    )
    .unwrap();
    assert_eq!(b.steps.len(), 1);
    assert!(b.items[0].reason.contains("漂移"));

    // 4. 远端返回 404（隧道被删）→ 检出缺失并触发重建与 DNS 提醒。
    let missing =
      BTreeMap::from([("tun".into(), RemoteTunnelState::Missing)]);
    let mut b = Builder::default();
    gateway_items_with_remote(
      &mut b,
      &snap,
      (&w, &net),
      (&w, &net),
      &status,
      &hub,
      &missing,
    )
    .unwrap();
    assert_eq!(b.steps.len(), 1);
    assert!(b.items[0].reason.contains("找不到这条隧道"));
    assert!(b.warnings.iter().any(|w| w.contains("DNS")));

    w.gateways.get_mut("tun").unwrap().spec.tunnel_origin = Some(
      serde_json::from_value(json!({
        "https": true,
        "http_host_header": "default.origin.test",
        "no_tls_verify": true,
        "connect_timeout_secs": 15
      }))
      .unwrap(),
    );
    let route =
      &mut w.routes.get_mut("app.example.test").unwrap().spec;
    route.tunnel_origin = Some(
      serde_json::from_value(json!({
        "no_tls_verify": false,
        "http2_origin": true
      }))
      .unwrap(),
    );
    route.paths = serde_json::from_value(json!([
      {"path": "/api/*", "upstream": "127.0.0.1:8443"},
      {"path": "/api/v1", "upstream": "127.0.0.1:9443", "upstream_host": "api.origin.test"}
    ])).unwrap();
    w.validate().unwrap();
    let rendered = snapshot::gateway_render(&w, &net, "tun").unwrap();
    let rules = &rendered.tunnel_rules;
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].path.as_deref(), Some("(?i)^/api/v1$"));
    assert_eq!(rules[1].path.as_deref(), Some("(?i)^/api/.*$"));
    assert_eq!(rules[2].path, None);
    assert_eq!(rules[0].service, "https://127.0.0.1:9443");
    assert_eq!(
      rules[0].origin_request["httpHostHeader"],
      "api.origin.test"
    );
    assert_eq!(
      rules[2].origin_request["httpHostHeader"],
      "default.origin.test"
    );
    assert_eq!(rules[2].origin_request["noTLSVerify"], false);
    assert_eq!(rules[2].origin_request["http2Origin"], true);
    assert_eq!(rules[2].origin_request["connectTimeout"], 15);

    w.routes.get_mut("app.example.test").unwrap().spec.paths[0]
      .strip_prefix = true;
    let err = w.validate().unwrap_err();
    assert!(err.message.contains("只支持 caddy 网关"), "{err:?}");
  }

  #[tokio::test]
  async fn missing_upload_is_noop_when_image_present_and_marks_only_rebuild_needed()
   {
    use wharf_api_types::{
      agent::AgentOp,
      spec::{BuildSource, ServiceSpec},
    };

    let temp = tempfile::tempdir().unwrap();
    let mut state = crate::rules::tests::test_state();
    std::sync::Arc::get_mut(&mut state).unwrap().data_dir =
      temp.path().to_path_buf();

    let sha_app1 = "a".repeat(64);
    let sha_app2 = "b".repeat(64);
    let build_row = |name: &str, sha: &str| {
      let spec: ServiceSpec = serde_json::from_value(json!({
        "server": "s1",
        "source": { "build": { "upload": sha } }
      }))
      .unwrap();
      crate::world::ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        instance_id: format!("svc_{name}"),
        spec,
        host_ports: Default::default(),
        import: None,
        pins: Default::default(),
        commit: None,
        version: 1,
      }
    };
    let build_image_for = |name: &str, sha: &str| {
      let build: BuildSource =
        serde_json::from_value(json!({ "upload": sha })).unwrap();
      crate::render::build_image(name, &build, &[])
    };

    // 1. 仅存在代码包缺失但运行中且已有同 hash 构建镜像的服务 -> plan 视为无变化。
    let mut only_app1 = World::default();
    only_app1.servers.insert(
      "s1".into(),
      crate::world::ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    only_app1
      .services
      .insert("app1".into(), build_row("app1", &sha_app1));
    let app1_hash = snapshot::service_resolved(
      &only_app1,
      &Net::default(),
      "app1",
      &BTreeMap::new(),
    )
    .unwrap()
    .1;
    let app1_image = build_image_for("app1", &sha_app1);
    {
      let hash = app1_hash.clone();
      let image = app1_image.clone();
      state.hub.mock_agent("s1", false, move |op| match op {
        AgentOp::ProjectStatus { .. } => Ok(json!([
          {
            "project": "app1",
            "hash": hash,
            "containers": [{
              "service": "app1",
              "name": "app1-app1-1",
              "state": "running",
              "status": "Up",
              "image": image,
            }]
          }
        ])),
        other => panic!("意外的 agent 请求：{other:?}"),
      });
    }
    let noop = make_plan_inner(
      &state,
      PlanRequest::default(),
      Snapshot {
        world: only_app1.clone(),
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(noop.plan.items.is_empty());
    assert!(noop.plan.warnings.is_empty());

    // 2. 混合场景：app1 无需重建（无变化）、web 正常部署、app2 缺镜像需重建 ->
    // 整个 plan 不失败，仅将 app2 单独标成需要重新上传（带 hint）。
    let mut mixed = only_app1;
    mixed
      .services
      .insert("app2".into(), build_row("app2", &sha_app2));
    let web_spec: ServiceSpec = serde_json::from_value(json!({
      "server": "s1",
      "source": { "image": "nginx:1" }
    }))
    .unwrap();
    let mut web_pins = BTreeMap::new();
    web_pins
      .insert("nginx:1".into(), format!("sha256:{}", "f".repeat(64)));
    mixed.services.insert(
      "web".into(),
      crate::world::ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        instance_id: "svc_web".into(),
        spec: web_spec,
        host_ports: Default::default(),
        import: None,
        pins: web_pins,
        commit: None,
        version: 1,
      },
    );
    let app2_image = build_image_for("app2", &sha_app2);
    {
      let hash = app1_hash.clone();
      let image = app1_image.clone();
      let expected_app2 = app2_image.clone();
      state.hub.mock_agent("s1", false, move |op| match op {
        AgentOp::ProjectStatus { .. } => Ok(json!([
          {
            "project": "app1",
            "hash": hash,
            "containers": [{
              "service": "app1",
              "name": "app1-app1-1",
              "state": "running",
              "status": "Up",
              "image": image,
            }]
          }
        ])),
        AgentOp::InspectLocalImages { images } => {
          assert_eq!(images, vec![expected_app2.clone()]);
          Ok(json!([{ "image": expected_app2, "id": "" }]))
        }
        other => panic!("意外的 agent 请求：{other:?}"),
      });
    }
    let planned = make_plan_inner(
      &state,
      PlanRequest::default(),
      Snapshot {
        world: mixed.clone(),
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(
      !planned
        .plan
        .items
        .iter()
        .any(|i| i.address == "service/app1")
    );
    let web_item = planned
      .plan
      .items
      .iter()
      .find(|i| i.address == "service/web")
      .unwrap();
    assert!(web_item.hint.is_none());
    let app2_item = planned
      .plan
      .items
      .iter()
      .find(|i| i.address == "service/app2")
      .unwrap();
    assert!(app2_item.reason.contains("需要重新上传代码包"));
    assert!(
      app2_item
        .hint
        .as_deref()
        .is_some_and(|h| h.contains("wharf deploy"))
    );
    assert!(
      planned
        .plan
        .warnings
        .iter()
        .any(|w| w.contains("app2") && w.contains("wharf deploy"))
    );

    // 3. 若目标机本地已有同 hash 构建镜像，即使需要重新部署也不标成需要重新上传。
    {
      let hash = app1_hash;
      let image = app1_image;
      let expected_app2 = app2_image;
      state.hub.mock_agent("s1", false, move |op| match op {
        AgentOp::ProjectStatus { .. } => Ok(json!([
          {
            "project": "app1",
            "hash": hash,
            "containers": [{
              "service": "app1",
              "name": "app1-app1-1",
              "state": "running",
              "status": "Up",
              "image": image,
            }]
          }
        ])),
        AgentOp::InspectLocalImages { images } => {
          assert_eq!(images, vec![expected_app2.clone()]);
          Ok(
            json!([{ "image": expected_app2, "id": "sha256:local" }]),
          )
        }
        other => panic!("意外的 agent 请求：{other:?}"),
      });
    }
    let reused = make_plan_inner(
      &state,
      PlanRequest::default(),
      Snapshot {
        world: mixed,
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    let app2_item = reused
      .plan
      .items
      .iter()
      .find(|i| i.address == "service/app2")
      .unwrap();
    assert!(app2_item.hint.is_none());
    assert!(!app2_item.reason.contains("需要重新上传代码包"));
    assert!(!reused.plan.warnings.iter().any(|w| w.contains("app2")));
  }

  #[tokio::test]
  async fn scoped_plan_skips_stopped_and_unrelated_services_and_resolves_commits_concurrently()
   {
    let state = crate::rules::tests::test_state();
    let d1 = format!("sha256:{}", "a".repeat(64));
    let sha1 = "1111111111111111111111111111111111111111";
    let sha2 = "2222222222222222222222222222222222222222";

    let base = World::from_rows(vec![
      db::ResourceRow {
        kind: "server".into(),
        name: "s1".into(),
        version: 1,
        spec: json!({}),
        meta: json!({}),
      },
      db::ResourceRow {
        kind: "server".into(),
        name: "s2".into(),
        version: 1,
        spec: json!({}),
        meta: json!({}),
      },
      db::ResourceRow {
        kind: "server".into(),
        name: "s_off".into(),
        version: 1,
        spec: json!({}),
        meta: json!({}),
      },
      db::ResourceRow {
        kind: "service".into(),
        name: "stopped-img".into(),
        version: 1,
        spec: json!({"server": "s_off", "source": {"image": "nginx:1"}, "stopped": true}),
        meta: json!({"instance_id": "svc_stopped_img"}),
      },
      db::ResourceRow {
        kind: "service".into(),
        name: "stopped-git".into(),
        version: 1,
        spec: json!({
          "server": "s_off",
          "stopped": true,
          "source": {"build": {"git": {"repo": "https://example.test/stopped", "ref": "main"}}}
        }),
        meta: json!({"instance_id": "svc_stopped_git"}),
      },
      db::ResourceRow {
        kind: "service".into(),
        name: "unrelated-off".into(),
        version: 1,
        spec: json!({"server": "s_off", "source": {"image": "redis:7"}}),
        meta: json!({"instance_id": "svc_unrelated"}),
      },
      db::ResourceRow {
        kind: "service".into(),
        name: "app".into(),
        version: 1,
        spec: json!({"server": "s1", "source": {"image": "nginx:1"}}),
        meta: json!({"pins": {"nginx:1": d1}, "instance_id": "svc_app"}),
      },
    ])
    .unwrap();

    // 1. 停止的服务在全局 pins::resolve / resolve_commits 中跳过，不触达离线服务器 s_off
    let mut stopped_only = base.clone();
    stopped_only.services.remove("unrelated-off");
    let snap_stopped = Snapshot {
      world: stopped_only.clone(),
      ..Default::default()
    };
    let mut warnings = Vec::new();
    crate::pins::resolve(
      &state,
      &snap_stopped,
      &mut stopped_only,
      &BTreeSet::new(),
      false,
      None,
    )
    .await
    .unwrap();
    crate::pins::resolve_commits(
      &state,
      &snap_stopped,
      &mut stopped_only,
      &BTreeSet::new(),
      &mut warnings,
      None,
    )
    .await
    .unwrap();
    assert!(stopped_only.services["stopped-img"].pins.is_empty());
    assert!(stopped_only.services["stopped-git"].commit.is_none());

    // 2. 局部 plan 修改 app 时，不会对无关离线服务 unrelated-off 解析镜像而阻塞
    let d1_mock = d1.clone();
    state.hub.mock_agent("s1", false, move |op| match op {
      wharf_api_types::agent::AgentOp::ResolveImages(req) => {
        Ok(json!(
          req
            .images
            .iter()
            .map(|img| json!({"image": img, "digest": d1_mock}))
            .collect::<Vec<_>>()
        ))
      }
      wharf_api_types::agent::AgentOp::ProjectStatus { .. } => {
        Ok(json!([]))
      }
      other => panic!("意外请求：{other:?}"),
    });
    let mut new_spec = base.services["app"].spec.clone();
    new_spec.env.insert("K".into(), "V".into());
    let planned = make_plan_inner(
      &state,
      PlanRequest {
        changes: vec![wharf_api_types::spec::Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name: "app".into(),
          spec: new_spec,
          adopt: None,
        }],
        ..Default::default()
      },
      Snapshot {
        world: base.clone(),
        ..Default::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(
      planned
        .plan
        .items
        .iter()
        .any(|i| i.address == "service/app")
    );

    // 3. 并发解析多个 git 构建服务的 commit，并在任一失败时返回真实错误
    let mut git_world = World::from_rows(vec![
      db::ResourceRow {
        kind: "server".into(),
        name: "s1".into(),
        version: 1,
        spec: json!({}),
        meta: json!({}),
      },
      db::ResourceRow {
        kind: "server".into(),
        name: "s2".into(),
        version: 1,
        spec: json!({}),
        meta: json!({}),
      },
      db::ResourceRow {
        kind: "service".into(),
        name: "git-a".into(),
        version: 1,
        spec: json!({
          "server": "s1",
          "source": {"build": {"git": {"repo": "https://example.test/a", "ref": "main"}}}
        }),
        meta: json!({"instance_id": "svc_git_a"}),
      },
      db::ResourceRow {
        kind: "service".into(),
        name: "git-b".into(),
        version: 1,
        spec: json!({
          "server": "s2",
          "source": {"build": {"git": {"repo": "https://example.test/b", "ref": "main"}}}
        }),
        meta: json!({"instance_id": "svc_git_b"}),
      },
    ])
    .unwrap();
    state.hub.mock_agent("s1", false, move |op| match op {
      wharf_api_types::agent::AgentOp::ResolveCommit(_) => {
        Ok(json!(sha1))
      }
      other => panic!("意外请求：{other:?}"),
    });
    state.hub.enable_mock_build_v2("s1");
    state.hub.mock_agent("s2", false, move |op| match op {
      wharf_api_types::agent::AgentOp::ResolveCommit(_) => {
        Ok(json!(sha2))
      }
      other => panic!("意外请求：{other:?}"),
    });
    state.hub.enable_mock_build_v2("s2");
    let snap_git = Snapshot {
      world: git_world.clone(),
      ..Default::default()
    };
    crate::pins::resolve_commits(
      &state,
      &snap_git,
      &mut git_world,
      &BTreeSet::new(),
      &mut warnings,
      None,
    )
    .await
    .unwrap();
    assert_eq!(
      git_world.services["git-a"].commit.as_deref(),
      Some(sha1)
    );
    assert_eq!(
      git_world.services["git-b"].commit.as_deref(),
      Some(sha2)
    );

    // 失败场景：s2 返回真实错误，整体返回该错误而非 Cancelled
    git_world.services.get_mut("git-a").unwrap().commit = None;
    git_world.services.get_mut("git-b").unwrap().commit = None;
    state.hub.mock_agent("s2", false, |_| {
      Err(ApiError::invalid("分支不存在"))
    });
    state.hub.enable_mock_build_v2("s2");
    let err = crate::pins::resolve_commits(
      &state,
      &snap_git,
      &mut git_world,
      &BTreeSet::new(),
      &mut warnings,
      None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.message.contains("git-b"));
  }

  #[test]
  fn inject_version_gate_and_zero_plan_drift() {
    let host = "a.example.com";
    let mut current = world();
    current
      .gateways
      .insert("edge".into(), gateway_fixture("caddy", "s1"));
    current.routes.insert(host.into(), route_fixture());
    let snap = Snapshot {
      world: current.clone(),
      ..Default::default()
    };
    let net = snap.net(&current);
    let before =
      snapshot::gateway_render(&current, &net, "edge").unwrap();
    let running: ProjectState = serde_json::from_value(json!({
      "project": "wharf-gw-edge",
      "hash": before.compose_hash,
      "config_hash": before.config_hash,
      "containers": [{"service":"caddy","name":"edge-1","state":"running"}]
    }))
    .unwrap();
    let status = StatusMap::from([(
      "s1".into(),
      Some(BTreeMap::from([(running.project.clone(), running)])),
    )]);

    // 未开启 inject 时升级后计划零变化。
    let mut b_zero = Builder::default();
    gateway_items(
      &mut b_zero,
      &snap,
      (&current, &net),
      (&current, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert!(b_zero.items.is_empty());

    // 在旧默认镜像和 2.11.9-13 上配置 inject，计划阶段直接报清楚的错误。
    let mut desired = current.clone();
    desired.routes.get_mut(host).unwrap().spec.inject =
      Some(wharf_api_types::spec::RouteInjectSpec {
        js: "console.log('ok');".into(),
        paths: vec!["/login".into()],
        auth_only: false,
      });
    for old_img in
      [None, Some("ghcr.io/wmgx/wharf-caddy:2.11.9-13".to_string())]
    {
      desired.gateways.get_mut("edge").unwrap().spec.image = old_img;
      let mut b_err = Builder::default();
      let err = gateway_items(
        &mut b_err,
        &snap,
        (&current, &net),
        (&desired, &net),
        &status,
        &crate::hub::Hub::default(),
      )
      .unwrap_err();
      assert_eq!(err.code, ErrorCode::InvalidInput);
      assert!(err.message.contains("2.11.9-14"));
      assert!(err.suggest.iter().any(|s| {
        s.contains("wharf gateway update edge --tag 2.11.9-14")
      }));
    }

    // 升级到 2.11.9-14 后计划正常通过。
    desired.gateways.get_mut("edge").unwrap().spec.image =
      Some("ghcr.io/wmgx/wharf-caddy:2.11.9-14".into());
    let mut b_ok = Builder::default();
    gateway_items(
      &mut b_ok,
      &snap,
      (&current, &net),
      (&desired, &net),
      &status,
      &crate::hub::Hub::default(),
    )
    .unwrap();
    assert!(b_ok.items.iter().any(|i| i.address == "gateway/edge"));
  }
}

#[test]
fn status_and_plan_brief_mode() {
  let now = chrono::Utc::now();
  let mut plan: Plan = serde_json::from_value(json!({
    "plan_id": "fixture", "status": "pending", "created_at": now, "expires_at": now,
    "base_versions": {}, "items": [
      {"id":1, "address":"route/a.test", "layer":"config", "action":"create", "reason":"fixture",
       "after":{"config":"a.test {}", "sites":["a.test"], "error_page":"<p>502</p>", "error_page_404":"<p>404</p>"}},
      {"id":2, "address":"service/app", "layer":"config", "action":"update", "reason":"fixture",
       "before":{"port":80}, "after":{"port":81}, "changes":[{"path":"port","before":80,"after":81}]}
    ]
  })).unwrap();
  compact_plan(&mut plan);
  let created = plan.items[0].after.as_ref().unwrap();
  assert_eq!(created["sites"], json!(["a.test"]));
  assert_eq!(created["config"], "<omitted 9 bytes>");
  assert_eq!(created["error_page"], "<omitted 10 bytes>");
  assert_eq!(created["error_page_404"], "<omitted 10 bytes>");
  assert!(plan.items[1].after.is_none());
  assert_eq!(plan.items[1].changes.len(), 1);
}
