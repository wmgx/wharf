use super::*;

#[test]
fn expected_components_skips_profiles_and_explicit_no_restart() {
  let yaml = "services:\n  web: {}\n  worker: {}\n  tools: {profiles: [debug]}\n  init: {restart: \"no\"}\n";
  assert_eq!(
    super::expected_components(yaml, &[]),
    ["web", "worker"]
  );
  assert_eq!(
    super::expected_components(yaml, &["debug".into()]),
    ["tools", "web", "worker"]
  );
}

#[test]
fn stored_compose_keeps_bytes_and_hash() {
  let spec = serde_json::from_value(serde_json::json!({
      "server": "s1", "limits": {"memory_mb": 64}, "source": {"compose": {
        "content": "# 保留注释\nservices:\n  app:\n    image: nginx:1\n    environment:\n      PASS: \"[[K]]\"\n"
      }}
    })).unwrap();
  let (out, _) = service_compose(
    "app",
    &spec,
    &BTreeMap::new(),
    &[],
    Some(&BTreeMap::from([("K".into(), "a$b".into())])),
  )
  .unwrap();
  assert_eq!(
    out,
    "# 保留注释\nservices:\n  app:\n    mem_limit: 64m\n    image: nginx:1\n    environment:\n      PASS: \"a$$b\"\n"
  );
  assert_eq!(
    hash(&out),
    "137c8cb13222fd17ff61583ca9dbfdc0fcadaa19ed587605145d6880ec7b3ff5"
  );
}

#[test]
fn compose_settings_preserve_literal_backslashes_in_resolved_env() {
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "env": {"PASS":"[[K]]"}, "source":{"compose":{
      "content":"services:\n  app:\n    image: nginx\n"
    }}
  }))
  .unwrap();
  let (out, _) = service_compose(
    "app",
    &spec,
    &BTreeMap::new(),
    &[],
    Some(&BTreeMap::from([("K".into(), r"a\nb".into())])),
  )
  .unwrap();
  assert_eq!(
    parse_compose(&out).unwrap()["services"]["app"]["environment"]["PASS"],
    r"a\nb"
  );
}

#[test]
fn compose_settings_detect_inherited_conflicts() {
  let text = concat!(
    "x-a: &a {mem_limit: 128m, environment: {FOO: '1'}}\n",
    "x-b: &b {<<: *a}\n",
    "services:\n  app:\n    <<: *b\n    image: nginx\n",
  );
  for (settings, error) in [
    (
      serde_json::json!({"limits": {"memory_mb": 64}}),
      "已经写了 mem_limit",
    ),
    (
      serde_json::json!({"env": {"FOO": "2"}}),
      "环境变量 FOO 在 compose 里已经写了",
    ),
  ] {
    let mut input = serde_json::json!({"server": "s1", "source": {"compose": {"content": text}}});
    input
      .as_object_mut()
      .unwrap()
      .extend(settings.as_object().unwrap().clone());
    let spec = serde_json::from_value(input).unwrap();
    assert!(
      compose_with_settings("app", text, &spec)
        .unwrap_err()
        .message
        .contains(error)
    );
  }
  let stored = serde_json::from_value(serde_json::json!({
    "server": "s1", "limits": {"memory_mb": 64},
    "source": {"compose": {"content": text}},
  }))
  .unwrap();
  let (rendered, _) =
    service_compose("app", &stored, &BTreeMap::new(), &[], None)
      .unwrap();
  assert_eq!(
    rendered,
    text.replacen("  app:\n", "  app:\n    mem_limit: 64m\n", 1)
  );
}

#[test]
fn network_options_preserve_loopback_and_isolate_component() {
  let mut spec: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server": "s1", "source": {"image": "alpine"},
      "ports": [{"name": "http", "container": 80}],
    }))
    .unwrap();
  let mut net = Net::default();
  net.private.insert(
    "s1".into(),
    PrivateAddr {
      ip: "100.64.0.1".into(),
      network: wharf_api_types::spec::PrivateNetwork::Tailscale,
    },
  );
  net.lan_addrs.insert(
    "s1".into(),
    vec!["203.0.113.1".into(), "100.64.0.1".into()],
  );
  let render = |spec: &ServiceSpec| {
    service_compose(
      "a",
      spec,
      &BTreeMap::from([("http".into(), 8080)]),
      &net.bind_ips(spec),
      None,
    )
    .unwrap()
    .0
  };
  let inherited = render(&spec);
  assert!(inherited.contains("203.0.113.1:8080:80"));
  spec.lan = Some(false);
  let disabled = render(&spec);
  assert!(!disabled.contains("203.0.113.1:8080:80"));
  for binding in ["127.0.0.1:8080:80", "100.64.0.1:8080:80"] {
    assert!(disabled.contains(binding));
  }
  spec.lan = None;
  assert_eq!(render(&spec), inherited);
  spec.source = Source::Compose { file: None, content: Some(
      "services:\n  web: {image: alpine}\n  other: {image: alpine, extra_hosts: {peer.lab.test: 203.0.113.8}}\n".into()
    ) };
  spec.container = Some("web".into());
  spec
    .extra_hosts
    .insert("peer.lab.test".into(), "2001:db8::8".parse().unwrap());
  let doc = parse_compose(&render(&spec)).unwrap();
  assert_eq!(
    doc["services"]["web"]["extra_hosts"][0].as_str(),
    Some("peer.lab.test=2001:db8::8")
  );
  assert_eq!(
    doc["services"]["other"]["extra_hosts"]["peer.lab.test"].as_str(),
    Some("203.0.113.8")
  );
}

#[test]
fn compose_target_finds_inherited_services() {
  let text = "x-base: &b {services: {app: {image: nginx}}}\n<<: *b\n";
  assert_eq!(compose_target("app", text, None).unwrap(), "app");
}

#[test]
fn compose_settings_escape_resolved_env_with_quotes_and_newlines() {
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "env": {"PASS":"[[K]]"}, "source":{"compose":{
      "content":"services:\n  app:\n    image: nginx\n"
    }}
  }))
  .unwrap();
  let (out, _) = service_compose(
    "app",
    &spec,
    &BTreeMap::new(),
    &[],
    Some(&BTreeMap::from([("K".into(), "p$\"\\\nline".into())])),
  )
  .unwrap();
  assert_eq!(
    parse_compose(&out).unwrap()["services"]["app"]["environment"]["PASS"],
    "p$$\"\\\nline"
  );
}

#[test]
fn compose_rejects_conflicting_direct_and_deploy_memory() {
  let yaml = "services: {app: {image: alpine, mem_limit: 128m, deploy: {resources: {limits: {memory: 134217728}}}}}";
  check_compose("app", yaml).unwrap();
  let invalid = yaml.replace("134217728", "256m");
  assert!(
    check_compose("app", &invalid)
      .unwrap_err()
      .message
      .contains("mem_limit")
  );
}

#[test]
fn check_compose_blocks_build_in_anchor() {
  let err = check_compose(
    "app",
    "x-base: &b {build: .}\nservices: {app: {<<: *b, image: nginx}}",
  )
  .unwrap_err();
  assert!(err.message.contains("用了 build"));
}

#[test]
fn component_limits_preserve_other_services_and_reject_conflicts() {
  let raw = "# 保留注释\nservices:\n  web:\n    image: alpine\n    mem_limit: 256m\n  db:\n    image: alpine\n    deploy:\n      replicas: 2\n";
  let mut spec: ServiceSpec = serde_json::from_value(serde_json::json!({
      "server":"s1", "source":{"compose":{"content":raw}}, "container":"web",
      "container_limits":{"db":{"memory_mb":512,"pids":128}}
    })).unwrap();
  let yaml = compose_with_settings("app", raw, &spec).unwrap();
  assert!(yaml.starts_with("# 保留注释\nservices:\n  web:\n    image: alpine\n    mem_limit: 256m\n"));
  assert_eq!(
    parse_compose(&yaml).unwrap()["services"]["db"]["pids_limit"]
      .as_u64(),
    Some(128)
  );
  assert_eq!(
    crate::lint::compose_memory_limits(&spec),
    Some((768 << 20, true))
  );
  spec.container_limits.get_mut("db").unwrap().memory_mb = None;
  assert_eq!(
    crate::lint::compose_memory_limits(&spec),
    Some((256 << 20, false))
  );
  spec.container_limits.insert(
    "web".into(),
    wharf_api_types::spec::Limits {
      memory_mb: Some(256),
      ..Default::default()
    },
  );
  assert!(
    compose_with_settings("app", raw, &spec)
      .unwrap_err()
      .message
      .contains("已在 Compose 原文设置")
  );
}

#[test]
fn compose_limits_keep_original_text() {
  let source = "# 原样保留\nservices: # 服务\n  # 注释\n  web: # 容器\n    image: nginx\n    environment:\n      KEY: [[SECRET]]\n    ports:\n      - \"127.0.0.1:8080:80\"\n";
  let expected = "# 原样保留\nservices: # 服务\n  # 注释\n  web: # 容器\n    mem_limit: 512m\n    cpus: \"0.5\"\n    image: nginx\n    environment:\n      KEY: [[SECRET]]\n    ports:\n      - \"127.0.0.1:8080:80\"\n";
  let with = |cpu| {
    compose_with_settings(
      "s1",
      source,
      &compose_spec(source, Some(512), cpu, &[], None),
    )
    .unwrap()
  };
  assert_eq!(with(Some(500)), expected);
  assert_eq!(with(None), expected.replace("    cpus: \"0.5\"\n", ""));
}

#[test]
fn compose_env_goes_to_chosen_container() {
  let source = "services:\n  db:\n    image: mysql\n    environment:\n      - A=1\n  app:\n    image: halo # 主容器\n    environment:\n      KEY: [[SECRET]]\n  side:\n    image: x\n";
  // 多个容器：没选容器时报错，提示可选的容器。
  let error = compose_with_settings(
    "s1",
    source,
    &compose_spec(source, None, None, &[("B", "2")], None),
  )
  .unwrap_err();
  assert!(error.message.contains("3 个容器"));
  // mapping 写法的 environment 里追加，`$` 转义。
  let out = compose_with_settings(
    "s1",
    source,
    &compose_spec(
      source,
      Some(256),
      None,
      &[("B", "a$b")],
      Some("app"),
    ),
  )
  .unwrap();
  assert_eq!(
    out,
    "services:\n  db:\n    image: mysql\n    environment:\n      - A=1\n  app:\n    mem_limit: 256m\n    image: halo # 主容器\n    environment:\n      B: \"a$$b\"\n      KEY: [[SECRET]]\n  side:\n    image: x\n"
  );
  // 列表写法。
  let out = compose_with_settings(
    "s1",
    source,
    &compose_spec(source, None, None, &[("B", "2")], Some("db")),
  )
  .unwrap();
  assert!(
    out.contains("    environment:\n      - \"B=2\"\n      - A=1\n")
  );
  // 没有 environment 的容器新加一段。
  let out = compose_with_settings(
    "s1",
    source,
    &compose_spec(source, None, None, &[("B", "2")], Some("side")),
  )
  .unwrap();
  assert!(out.ends_with(
    "  side:\n    environment:\n      B: \"2\"\n    image: x\n"
  ));
  // 和 compose 里重复的变量。
  let error = compose_with_settings(
    "s1",
    source,
    &compose_spec(source, None, None, &[("A", "2")], Some("db")),
  )
  .unwrap_err();
  assert!(error.message.contains("已经写了"));
  let error = compose_with_settings(
    "s1",
    source,
    &compose_spec(source, None, None, &[("B", "2")], Some("nope")),
  )
  .unwrap_err();
  assert!(error.message.contains("没有容器 nope"));
}

#[test]
fn compose_limits_reject_unsupported_forms() {
  let check = |source: &str| {
    compose_with_settings(
      "s1",
      source,
      &compose_spec(source, Some(512), None, &[], None),
    )
    .unwrap_err()
    .message
  };
  assert!(check("services:\n  web:\n    image: nginx\n  worker:\n    image: nginx\n").contains("2 个容器"));
  assert!(
    check(
      "services:\n  web:\n    image: nginx\n    mem_limit: 64m\n"
    )
    .contains("已经写了 mem_limit")
  );
  assert!(
    check("services: {web: {image: nginx}}")
      .contains("写法没法自动加上")
  );
}

#[test]
fn compose_checks() {
  assert!(
    check_compose("x", "services:\n  web:\n    image: nginx\n")
      .is_ok()
  );
  assert!(check_compose("x", "services: {}\n").is_err());
  assert!(
    check_compose("x", "services:\n  web:\n    build: .\n").is_err()
  );
  assert!(check_compose("x", "::: nope").is_err());
}
