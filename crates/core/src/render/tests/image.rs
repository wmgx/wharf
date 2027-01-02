use super::*;

#[test]
fn runtime_defaults_preserve_image_render_and_all_options_can_be_removed()
 {
  let mut spec: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server":"s1", "source":{"image":"alpine"}
    }))
    .unwrap();
  let baseline = "# 由 Wharf 生成，不要手改。\nname: app\nservices:\n  app:\n    image: alpine\n    restart: unless-stopped\n    labels:\n      wharf.service: app\n";
  let (rendered, _) =
    service_compose("app", &spec, &BTreeMap::new(), &[], None)
      .unwrap();
  assert_eq!(rendered, baseline);
  assert_eq!(
    serde_json::to_value(&spec).unwrap(),
    serde_json::json!({"server":"s1", "source":{"image":"alpine"}})
  );
  spec.command = Some(vec!["echo".into(), "$HOME".into()]);
  spec.shm_size = Some(128 << 20);
  spec.cap_add = vec!["NET_BIND_SERVICE".into()];
  spec.ulimits.insert(
    "nofile".into(),
    wharf_api_types::spec::Ulimit {
      soft: 1024,
      hard: 2048,
    },
  );
  spec.init = Some(true);
  spec.init_cmd = Some("prepare".into());
  spec.group_add = vec!["44".into(), "render".into()];
  spec.hostname = Some("worker-a".into());
  spec.tmpfs.insert("/tmp".into(), 64 << 20);
  spec.timezone = Some("+08:00".into());
  spec.log_max = Some(wharf_api_types::spec::LogMax {
    max_bytes: 5 << 20,
    max_files: 1,
  });
  spec.limits = Some(wharf_api_types::spec::Limits {
    pids: Some(128),
    ..Default::default()
  });
  for yaml in [
    service_compose("app", &spec, &BTreeMap::new(), &[], None)
      .unwrap()
      .0,
    trial_compose("app", &spec, None).unwrap().0,
  ] {
    let doc = parse_compose(&yaml).unwrap();
    let app = &doc["services"]["app"];
    assert_eq!(app["command"][1].as_str(), Some("$$HOME"));
    assert!(app.get("entrypoint").is_none());
    assert_eq!(app["shm_size"].as_u64(), Some(128 << 20));
    assert_eq!(app["cap_add"][0].as_str(), Some("NET_BIND_SERVICE"));
    assert_eq!(app["ulimits"]["nofile"]["hard"].as_i64(), Some(2048));
    assert_eq!(app["init"].as_bool(), Some(true));
    assert_eq!(app["group_add"][0].as_str(), Some("44"));
    assert_eq!(app["hostname"].as_str(), Some("worker-a"));
    assert_eq!(
      app["volumes"][0]["tmpfs"]["size"].as_u64(),
      Some(64 << 20)
    );
    assert_eq!(app["environment"]["TZ"].as_str(), Some("UTC-08:00"));
    assert_eq!(
      app["logging"]["options"]["max-file"].as_str(),
      Some("1")
    );
    assert_eq!(app["pids_limit"].as_u64(), Some(128));
  }
}

#[test]
fn stop_grace_zero_drift_and_renders_when_set() {
  let legacy = serde_json::json!({"server": "s1", "source": {"image": "alpine"}});
  let mut spec: ServiceSpec =
    serde_json::from_value(legacy.clone()).unwrap();
  assert_eq!(serde_json::to_value(&spec).unwrap(), legacy);
  let render = |spec: &ServiceSpec| {
    service_compose("a", spec, &BTreeMap::new(), &[], None)
      .unwrap()
      .0
  };
  let expected = "# 由 Wharf 生成，不要手改。\nname: a\nservices:\n  a:\n    image: alpine\n    restart: unless-stopped\n    labels:\n      wharf.service: a\n";
  assert_eq!(hash(&render(&spec)), hash(expected));
  spec.stop_grace_secs = Some(300);
  spec.stop_signal = Some("SIGINT".into());
  let yaml = render(&spec);
  assert!(yaml.contains("stop_grace_period: 300s"));
  assert!(yaml.contains("stop_signal: SIGINT"));
  assert!(
    !trial_compose("a", &spec, None)
      .unwrap()
      .0
      .contains("stop_grace_period")
  );
}

#[test]
fn image_compose_binds_loopback_and_private_only() {
  let ports = BTreeMap::from([("http".to_string(), 20000)]);
  let secrets = BTreeMap::from([(
    "WHO_TOKEN".to_string(),
    "s3$cret".to_string(),
  )]);
  let out = service_compose(
    "whoami",
    &spec(),
    &ports,
    &["100.1.2.3".to_string(), "192.168.1.5".to_string()],
    Some(&secrets),
  )
  .unwrap()
  .0;
  let yaml: serde_yaml_ng::Value =
    serde_yaml_ng::from_str(&out).unwrap();
  let svc = &yaml["services"]["whoami"];
  assert_eq!(svc["ports"][0], "127.0.0.1:20000:80");
  assert_eq!(svc["ports"][1], "100.1.2.3:20000:80");
  assert_eq!(svc["ports"][2], "192.168.1.5:20000:80");
  assert_eq!(svc["environment"]["A"], "x$$y");
  assert_eq!(svc["environment"]["TOKEN"], "s3$$cret");
  assert_eq!(svc["volumes"][0], "/srv/whoami/data:/data");
  assert!(!out.contains("0.0.0.0"));
  // 不带密钥渲染时保留占位符，用于展示。
  let template =
    service_compose("whoami", &spec(), &ports, &[], None)
      .unwrap()
      .0;
  assert!(template.contains("[[WHO_TOKEN]]"));
  assert!(!template.contains("s3"));
}

#[test]
fn trial_compose_does_not_publish_ports() {
  let mut spec = spec();
  spec.volumes.clear();
  let out = trial_compose("s1", &spec, None).unwrap().0;
  let yaml: serde_yaml_ng::Value =
    serde_yaml_ng::from_str(&out).unwrap();
  let service = &yaml["services"]["s1"];
  assert_eq!(yaml["name"], "wharf-try-s1");
  assert_eq!(service["restart"], "no");
  assert_eq!(service["environment"]["A"], "x$$y");
  assert_eq!(service["labels"]["wharf.trial"], "s1");
  assert!(service.get("ports").is_none());
  assert!(!out.contains("wharf.service"));
}

#[test]
fn service_limits_are_optional() {
  let mut spec = spec();
  let out = service_compose("s1", &spec, &BTreeMap::new(), &[], None)
    .unwrap()
    .0;
  assert!(!out.contains("mem_limit"));
  assert!(!out.contains("cpus"));
  spec.limits = Some(wharf_api_types::spec::Limits {
    memory_mb: Some(512),
    cpu_milli: Some(500),
    pids: None,
  });
  let out = service_compose("s1", &spec, &BTreeMap::new(), &[], None)
    .unwrap()
    .0;
  let yaml: serde_yaml_ng::Value =
    serde_yaml_ng::from_str(&out).unwrap();
  let svc = &yaml["services"]["s1"];
  assert_eq!(svc["mem_limit"], "512m");
  assert_eq!(svc["cpus"], "0.5");
  assert_eq!(cpus_text(1000), "1");
  assert_eq!(cpus_text(1250), "1.25");
}

#[test]
fn legacy_build_source_hash_unchanged() {
  let legacy_json = serde_json::json!({
    "upload": "a".repeat(64),
    "template": "python"
  });
  let build: BuildSource =
    serde_json::from_value(legacy_json.clone()).unwrap();
  let roundtrip = serde_json::to_value(&build).unwrap();
  assert_eq!(roundtrip, legacy_json);
  assert!(roundtrip.get("build_args").is_none());
  assert!(roundtrip.get("target").is_none());
  assert!(roundtrip.get("build_secrets").is_none());
  let expected_input =
    serde_json::json!({ "build": legacy_json, "port": 8000 });
  let expected = format!(
    "wharf-build/app:{}",
    &hash(&expected_input.to_string())[..12]
  );
  let ports = [PortSpec {
    name: "http".into(),
    container: Some(8000),
    host: None,
    udp: false,
  }];
  assert_eq!(build_image("app", &build, &ports), expected);
}
