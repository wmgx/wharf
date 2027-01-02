use super::*;

#[test]
fn init_only_data_can_be_backed_up_with_external_binds() {
  let mut world = sample();
  world
    .servers
    .insert("node2".into(), world.servers["node1"].clone());
  let spec = serde_json::from_value(json!({
      "server":"node1", "source":{"image":"nginx"}, "backup":{"to":"node2"},
      "volumes":[{"target":"/data", "host_path":"/mnt/shared"}],
      "files":[{"path":"/app/seed/settings.json","init_only":true,"content":"{}"}],
    })).unwrap();
  world
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      name: "app".into(),
      spec,
      pins: None,
      commit: None,
      migrate: None,
      adopt: None,
    }])
    .unwrap();
  world.validate().unwrap();
}

#[test]
fn compose_env_and_shared_tcp_udp_binding() {
  let mut w = sample();
  let mut spec = image_service("node1");
  spec.env.insert("TZ".into(), "UTC".into());
  let content = "services:\n  app:\n    image: alpine\n    ports:\n      - 11553:53/tcp\n      - 11553:53/udp";
  spec.ports.clear();
  spec.source = Source::Compose {
    content: Some(content.into()),
    file: None,
  };
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    name: "app".into(),
    spec,
    adopt: None,
    pins: None,
    commit: None,
    migrate: None,
  }])
  .unwrap();
  w.allocate_ports().unwrap();
  w.validate().unwrap();
  let spec = &w.services["app"].spec;
  assert_eq!(
    spec.ports.iter().map(|p| p.udp).collect::<Vec<_>>(),
    [false, true]
  );
  assert!(
    crate::render::compose_with_settings("app", content, spec)
      .unwrap()
      .contains("TZ")
  );
}

#[test]
fn shared_volume_validation_blocks_cross_server_delete_chain_and_backup()
 {
  let mut w = sample();
  w.servers.insert(
    "s2".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  let mut owner = image_service("node1");
  let mut reader = owner.clone();
  owner.volumes = serde_json::from_value(
    serde_json::json!([{"name":"data","target":"/data"}]),
  )
  .unwrap();
  reader.volumes = serde_json::from_value(serde_json::json!([{"from_service":"photos:data","target":"/data"}])).unwrap();
  w.apply_changes(&[
    Change::UpsertService {
      no_defaults: false,
      name: "photos".into(),
      spec: owner,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    },
    Change::UpsertService {
      no_defaults: false,
      name: "reader".into(),
      spec: reader,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    },
  ])
  .unwrap();
  w.validate().unwrap();
  assert_eq!(w.services["reader"].spec.volumes[0].name, "data");
  for (service, server, reference, backup) in [
    ("photos", "s2", None, false),
    ("reader", "s2", None, false),
    ("photos", "node1", Some("reader:data"), false),
    ("reader", "node1", Some("photos:missing"), false),
    ("reader", "node1", None, true),
  ] {
    let mut changed = w.clone();
    let spec = &mut changed.services.get_mut(service).unwrap().spec;
    spec.server = server.into();
    if let Some(reference) = reference {
      spec.volumes[0].from_service = Some(reference.into());
    }
    if backup {
      spec.backup = Some(wharf_api_types::spec::BackupSpec {
        to: "s2".into(),
        exclude: vec![],
        retention: None,
      });
    }
    let err = changed.validate().unwrap_err();
    assert_eq!(err.code, wharf_api_types::ErrorCode::InvalidInput);
    assert!(err.hint.is_some());
  }
  let mut cycle = w.clone();
  cycle.services.get_mut("reader").unwrap().spec.volumes.push(
    serde_json::from_value(
      serde_json::json!({"name":"local","target":"/local"}),
    )
    .unwrap(),
  );
  cycle.services.get_mut("photos").unwrap().spec.volumes.push(
      serde_json::from_value(serde_json::json!({"name":"other","from_service":"reader:local","target":"/other"})).unwrap(),
    );
  assert!(cycle.validate().unwrap_err().message.contains("成环"));
  for service in w.services.values_mut() {
    service.spec.server = "s2".into();
  }
  w.validate().unwrap();
  w.services.remove("photos");
  assert!(w.validate().is_err());
  w.services.remove("reader");
  w.validate().unwrap();
}

#[test]
fn validates_start_timeout() {
  let mut spec = image_service("node1");
  spec.start_timeout_secs = Some(300);
  validate_service(&sample(), "app", &spec).unwrap();
  spec.start_timeout_secs = Some(5);
  assert_eq!(
    validate_service(&sample(), "app", &spec).unwrap_err().code,
    wharf_api_types::ErrorCode::InvalidInput
  );
}

#[test]
fn compose_ports_must_match_published_and_reject_reserved() {
  use wharf_api_types::ErrorCode;
  let mut w = sample();
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "app".into(),
    spec: image_service("node1"),
    adopt: None,
  }])
  .unwrap();
  let set_ports = |w: &mut World, host, udp, source| {
    let spec = &mut w.services.get_mut("app").unwrap().spec;
    spec.ports[0].host = Some(host);
    spec.ports[0].container =
      matches!(source, Source::Image(_)).then_some(80);
    spec.ports[0].udp = udp;
    spec.source = source;
  };
  let compose = |content: &str| Source::Compose {
    content: Some(content.into()),
    file: None,
  };
  for (host, message) in
    [(7700, "保留端口"), (18080, "没有在 compose")]
  {
    set_ports(
      &mut w,
      host,
      false,
      compose("services: {app: {image: nginx}}"),
    );
    let err = w.validate().unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.message.contains(message));
  }
  set_ports(&mut w, 8119, false, Source::Image("nginx".into()));
  assert_eq!(w.validate().unwrap_err().code, ErrorCode::InvalidInput);
  let local =
    "services: {app: {image: nginx, ports: ['127.0.0.1:8080:80']}}";
  set_ports(&mut w, 8080, false, compose(local));
  assert!(w.validate().is_ok());
  set_ports(&mut w, 8080, true, compose(local));
  assert_eq!(w.validate().unwrap_err().code, ErrorCode::InvalidInput);
  let public = local.replace("127.0.0.1", "0.0.0.0");
  let binds = crate::host_access::compose_public_binds(&public);
  assert_eq!(binds.len(), 1);
  assert_eq!(binds[0].host_port, 8080);
  let ranges = r#"
x-ports: &ports
  ports:
    - '[::1]:8080-8082:80-82/udp'
    - {host_ip: '0.0.0.0', published: 8083, target: 83}
services:
  app:
    <<: *ports
    image: nginx
"#;
  set_ports(&mut w, 8082, true, compose(ranges));
  assert!(w.validate().is_ok());
  assert_eq!(
    crate::host_access::compose_public_binds(ranges).len(),
    1
  );
  set_ports(
    &mut w,
    8082,
    true,
    compose(&ranges.replace("[::1]", "[invalid]")),
  );
  assert_eq!(w.validate().unwrap_err().code, ErrorCode::InvalidInput);
}

#[test]
fn auto_update_requires_no_volumes() {
  let mut w = sample();
  let mut spec = image_service("node1");
  spec.auto_update = true;
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "app".into(),
    spec: spec.clone(),
    adopt: None,
  }])
  .unwrap();
  spec.volumes.push(wharf_api_types::spec::VolumeSpec {
    from_service: None,
    owner: None,
    host_path: None,
    read_only: false,
    name: "data".into(),
    target: "/data".into(),
  });
  let err = w
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "app".into(),
      spec,
      adopt: None,
    }])
    .unwrap_err();
  assert!(err.message.contains("数据卷"));
}

#[test]
fn auto_update_stateful_policy_and_backup_validation() {
  use wharf_api_types::spec::{
    AutoUpdatePolicy, BackupSpec, VolumeSpec,
  };

  let mut w = sample();
  w.servers.insert(
    "node2".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  let mut spec = image_service("node1");
  spec.auto_update = true;
  spec.auto_update_policy = Some(AutoUpdatePolicy::Patch);
  spec.volumes.push(VolumeSpec {
    from_service: None,
    owner: None,
    host_path: None,
    read_only: false,
    name: "data".into(),
    target: "/data".into(),
  });
  // 未放开 allow_stateful 仍拒绝
  assert!(
    w.apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "app".into(),
      spec: spec.clone(),
      adopt: None,
    }])
    .is_err()
  );

  // 未配置 backup 时拒绝 auto_update_backup
  let mut bad_backup = spec.clone();
  bad_backup.auto_update_allow_stateful = true;
  bad_backup.auto_update_backup = true;
  let mut w_bad = w.clone();
  w_bad
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "app".into(),
      spec: bad_backup,
      adopt: None,
    }])
    .unwrap();
  assert!(w_bad.validate().is_err());

  // 放开 allow_stateful 并配齐 backup 后通过
  spec.auto_update_allow_stateful = true;
  spec.auto_update_backup = true;
  spec.backup = Some(BackupSpec {
    to: "node2".into(),
    exclude: vec![],
    retention: None,
  });
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "app".into(),
    spec: spec.clone(),
    adopt: None,
  }])
  .unwrap();
  w.validate().unwrap();

  // 修改自动更新策略属于 config_only，不触发容器重建
  let old_row = w.services["app"].clone();
  let mut next_row = old_row.clone();
  next_row.spec.auto_update_policy = Some(AutoUpdatePolicy::Minor);
  assert!(crate::service_monitor::config_only(&old_row, &next_row));

  // Git 构建来源拒绝 patch / minor 策略
  let mut build_spec = image_service("node1");
  build_spec.source = Source::Build(
    serde_json::from_value(json!({
      "git": {"repo": "https://example.test/team/app", "ref": "main"}
    }))
    .unwrap(),
  );
  build_spec.auto_update = true;
  build_spec.auto_update_policy = Some(AutoUpdatePolicy::Minor);
  let mut w_build = sample();
  w_build
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "git-app".into(),
      spec: build_spec,
      adopt: None,
    }])
    .unwrap();
  assert!(w_build.validate().is_err());
}

#[test]
fn trial_service_name_is_rejected() {
  let err = sample()
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "wharf-try-s1".into(),
      spec: image_service("s1"),
      adopt: None,
    }])
    .unwrap_err();
  assert!(err.message.contains("不能以 wharf-try- 开头"));
}

#[test]
fn task_service_name_is_rejected() {
  let err = sample()
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "wharf-task-x".into(),
      spec: image_service("s1"),
      adopt: None,
    }])
    .unwrap_err();
  assert!(err.message.contains("不能以 wharf-task- 开头"));
}

#[test]
fn compose_service_needs_container_for_limits() {
  let mut w = sample();
  let mut spec = image_service("s1");
  spec.source = Source::Compose {
      content: Some("services:\n  web:\n    image: nginx\n  worker:\n    image: nginx\n".into()),
      file: None,
    };
  spec.limits = Some(wharf_api_types::spec::Limits {
    memory_mb: Some(512),
    cpu_milli: None,
    pids: None,
  });
  let err = w
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "s1".into(),
      spec,
      adopt: None,
    }])
    .unwrap_err();
  assert!(
    err.message.contains("要选环境变量和资源上限加在哪个容器上")
  );
}

#[test]
fn ports_are_stable_and_unique() {
  let mut w = sample();
  w.apply_changes(&[
    Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "a".into(),
      spec: image_service("node1"),
      adopt: None,
    },
    Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "b".into(),
      spec: image_service("node1"),
      adopt: None,
    },
  ])
  .unwrap();
  w.allocate_ports().unwrap();
  assert_eq!(w.services["a"].host_ports["http"], 20000);
  assert_eq!(w.services["b"].host_ports["http"], 20001);
  let mut duplicate = w.clone();
  duplicate
    .services
    .get_mut("b")
    .unwrap()
    .host_ports
    .insert("http".into(), 20000);
  assert!(duplicate.validate_against(&w).is_err());
  assert!(duplicate.validate_against(&duplicate).is_ok());
  // 删除 a 之后 b 的端口不变。
  w.apply_changes(&[Change::RemoveService {
    name: "a".into(),
    purge_data: false,
    routes: None,
    purge_public_data: false,
  }])
  .unwrap();
  w.allocate_ports().unwrap();
  assert_eq!(w.services["b"].host_ports["http"], 20001);
}
