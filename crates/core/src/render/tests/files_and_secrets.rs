use super::*;

#[test]
fn triple_brackets_replace_inner_secret() {
  let secrets = BTreeMap::from([("K".into(), "v".into())]);
  assert_eq!(substitute("[[[K]]]", Some(&secrets)).unwrap(), "[v]");
}

#[test]
fn add_files_preserves_inherited_configs() {
  let text = concat!(
    "x-base: &b {configs: [{source: base, target: /etc/base.conf}]}\n",
    "services: {app: {<<: *b, image: nginx}}\n",
    "configs: {base: {content: base}}\n",
  );
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "source": {"compose": {"content": text}}
  }))
  .unwrap();
  let out = add_files(
    "app",
    &spec,
    text,
    &[("/etc/app.conf".into(), "ok".into())],
    BTreeSet::new(),
    BTreeMap::new(),
    None,
  )
  .unwrap();
  let after = parse_compose(&out).unwrap();
  let mounts = &after["services"]["app"]["configs"];
  assert_eq!(mounts[0]["source"], "base");
  assert_eq!(mounts[0]["target"], "/etc/base.conf");
  assert_eq!(mounts[1]["target"], "/etc/app.conf");
}

#[test]
fn add_files_accepts_null_configs() {
  let text =
    "services:\n  app:\n    image: nginx\n    configs:\nconfigs:\n";
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "source": {"compose":{"content":text}}
  }))
  .unwrap();
  let out = add_files(
    "app",
    &spec,
    text,
    &[("/etc/app.conf".into(), "ok".into())],
    BTreeSet::new(),
    BTreeMap::new(),
    None,
  )
  .unwrap();
  let doc = parse_compose(&out).unwrap();
  let mount = &doc["services"]["app"]["configs"][0];
  assert_eq!(mount["target"], "/etc/app.conf");
  assert_eq!(
    doc["configs"][mount["source"].as_str().unwrap()]["content"],
    "ok"
  );
  assert_eq!(
    host_port("fd7a:115c:a1e0::1", 8080),
    "[fd7a:115c:a1e0::1]:8080"
  );
}

#[test]
fn files_become_configs_named_by_content() {
  let base =
    service_compose("whoami", &spec(), &BTreeMap::new(), &[], None)
      .unwrap()
      .0;
  let secrets =
    BTreeMap::from([("PASS".to_string(), "p$w".to_string())]);
  let content = file_content(
    "[[servers]]\npass = \"[[PASS]]\"\n",
    Some(&secrets),
    &mut BTreeSet::new(),
  )
  .unwrap();
  assert_eq!(content, "[[servers]]\npass = \"p$w\"\n");
  let files = vec![("/etc/app.toml".to_string(), content)];
  let out = add_files(
    "whoami",
    &spec(),
    &base,
    &files,
    BTreeSet::new(),
    BTreeMap::new(),
    None,
  )
  .unwrap();
  let v: serde_yaml_ng::Value =
    serde_yaml_ng::from_str(&out).unwrap();
  let r = &v["services"]["whoami"]["configs"][0];
  assert_eq!(r["target"].as_str(), Some("/etc/app.toml"));
  let id = r["source"].as_str().unwrap();
  assert_eq!(
    v["configs"][id]["content"].as_str(),
    Some("[[servers]]\npass = \"p$$w\"\n")
  );
  let changed = vec![("/etc/app.toml".to_string(), "x".to_string())];
  let out2 = add_files(
    "whoami",
    &spec(),
    &base,
    &changed,
    BTreeSet::new(),
    BTreeMap::new(),
    None,
  )
  .unwrap();
  assert!(!out2.contains(id));
  assert_eq!(
    add_files(
      "whoami",
      &spec(),
      &base,
      &[],
      BTreeSet::new(),
      BTreeMap::new(),
      None
    )
    .unwrap(),
    base
  );
}

#[test]
fn shared_volume_renders_owner_path_and_ro_without_legacy_drift() {
  let mut spec = spec();
  let render = |spec: &ServiceSpec| {
    service_compose("app", spec, &BTreeMap::new(), &[], None)
      .unwrap()
      .0
  };
  let volume = &spec.volumes[0];
  let before = render(&spec);
  assert!(before.contains(&format!(
    "/srv/app/{}:{}",
    volume.name, volume.target
  )));
  let volume = &mut spec.volumes[0];
  volume.from_service = Some("photos:originals".into());
  volume.read_only = true;
  let target = volume.target.clone();
  assert!(
    render(&spec)
      .contains(&format!("/srv/photos/originals:{target}:ro"))
  );
  assert_eq!(service_dirs("app", &spec), ["/srv/photos/originals"]);
}

#[test]
fn modifiers_encode_environment_compose_and_configuration_files() {
  let value = "p@s#1\n\"\\";
  let secrets = BTreeMap::from([("K".into(), value.into())]);
  let name = "app";
  let source = "services:\n  app:\n    image: nginx:1\n    environment:\n      RAW: \"[[json:K]]\"\n";
  let env = [
    ("URL", "[[url:K]]"),
    ("B64", "[[b64:K]]"),
    ("JSON", "[[json:K]]"),
  ];
  let rendered = |spec: &ServiceSpec| {
    let (yaml, _) = service_compose(
      name,
      spec,
      &BTreeMap::new(),
      &[],
      Some(&secrets),
    )
    .unwrap();
    serde_yaml_ng::from_str::<Value>(&yaml).unwrap()
  };
  let mut compose = compose_spec(source, None, None, &env[..2], None);
  let doc = rendered(&compose);
  let env_yaml = &doc["services"][name]["environment"];
  assert_eq!(env_yaml["RAW"], value);
  assert_eq!(env_yaml["URL"], "p%40s%231%0A%22%5C");
  assert_eq!(env_yaml["B64"], "cEBzIzEKIlw=");
  compose.source = Source::Image("nginx:1".into());
  compose.env.extend(env.map(|(k, v)| (k.into(), v.into())));
  let doc = rendered(&compose);
  let env_yaml = &doc["services"][name]["environment"];
  for (key, reference, expected) in [
    ("URL", "[[url:K]]", "p%40s%231%0A%22%5C"),
    ("B64", "[[b64:K]]", "cEBzIzEKIlw="),
    ("JSON", "[[json:K]]", r#"p@s#1\n\"\\"#),
  ] {
    assert_eq!(env_yaml[key], expected);
    assert_eq!(
      substitute(reference, Some(&secrets)).unwrap(),
      expected
    );
    assert_eq!(
      file_content(reference, Some(&secrets), &mut BTreeSet::new())
        .unwrap(),
      expected
    );
  }
  let json = file_content(
    r#""[[json:K]]""#,
    Some(&secrets),
    &mut BTreeSet::new(),
  )
  .unwrap();
  assert_eq!(serde_json::from_str::<String>(&json).unwrap(), value);
}

#[test]
fn malformed_modifiers_and_unclosed_brackets() {
  let secrets =
    BTreeMap::from([("X".into(), "fixture-value".into())]);
  for text in [
    "[[file:X]]",
    "[[URL:X]]",
    "[[hex:X]]",
    "[[b64:]]",
    "[[FILE:b64:X]]",
  ] {
    assert!(
      substitute(text, Some(&secrets)).unwrap_err().hint.is_some()
    );
  }
  assert_eq!(
    substitute("a [[oops [[X]] b", Some(&secrets)).unwrap(),
    "a [[oops fixture-value b"
  );
  let mut files = BTreeSet::new();
  let raw = "[[a b]]\n[[servers]]";
  assert_eq!(
    file_content(raw, Some(&secrets), &mut files).unwrap(),
    raw
  );
  assert!(
    file_content("[[url:NOPE]]", Some(&secrets), &mut files)
      .unwrap_err()
      .message
      .contains("密钥不存在")
  );
}

#[test]
fn compose_doubles_secret_dollars_and_rejects_yaml_damage() {
  let raw = "services:\n  app:\n    image: nginx:1\n    environment:\n      KEY: \"[[KEY]]\"\n";
  let fill = |raw: &str, value: &str| {
    substitute_compose(
      "app",
      raw,
      Some(&BTreeMap::from([("KEY".into(), value.into())])),
    )
  };
  let (out, _) = fill(raw, "a$b").unwrap();
  assert_eq!(out, raw.replace("[[KEY]]", "a$$b"));
  let damaged = "fixture\"quote";
  let error = fill(raw, damaged).unwrap_err();
  assert!(error.message.contains("填入密钥 KEY"));
  assert!(!error.message.contains(damaged));
  assert!(error.hint.unwrap().contains("[[json:KEY]]"));
  let unquoted = raw.replace("\"[[KEY]]\"", "[[KEY]]");
  let error =
    fill(&unquoted, "ok\n      INJECTED: fixture").unwrap_err();
  assert!(!error.message.contains("INJECTED"));
}

#[test]
fn compose_rejects_list_injection_without_echoing_secret() {
  for (field, template, injected) in [
    (
      "environment",
      "FOO=[[KEY]]",
      "ok\n      - BAR=fixture-injected",
    ),
    (
      "volumes",
      "fixture/[[KEY]]:/data",
      "ok:/data\n      - fixture-injected",
    ),
    ("command", "[[KEY]]", "ok\n      - fixture-injected"),
    ("command", "[[KEY]]", "[fixture-injected]"),
  ] {
    let raw = format!(
      "services:\n  app:\n    image: nginx:1\n    {field}:\n      - {template}\n"
    );
    let substituted = raw.replace("[[KEY]]", injected);
    assert!(serde_yaml_ng::from_str::<Value>(&substituted).is_ok());
    let fill = |value: &str| {
      substitute_compose(
        "app",
        &raw,
        Some(&BTreeMap::from([("KEY".into(), value.into())])),
      )
    };
    assert_eq!(
      fill("fixture").unwrap().0,
      raw.replace("[[KEY]]", "fixture")
    );
    let error = fill(injected).unwrap_err();
    assert!(error.message.contains("填入密钥 KEY"));
    assert!(
      !serde_json::to_string(&error)
        .unwrap()
        .contains("fixture-injected")
    );
  }
}

#[test]
fn compose_rejects_normalized_secret_volume_targets() {
  for volume in [
    "./fixture:/run/wharf-secrets//PG_PASS:ro",
    "/run/./wharf-secrets",
    "'${SOURCE:-./fixture}:/run/wharf-secrets/PG_PASS'",
    "{type: volume, source: fixture, target: /run/other/../wharf-secrets/PG_PASS}",
  ] {
    let raw = format!(
      "x-base: &base\n  volumes:\n    - {volume}\nx-derived: &derived\n  <<: *base\nservices:\n  app:\n    <<: *derived\n    image: nginx:1\n"
    );
    let error = check_compose("app", &raw).unwrap_err();
    assert!(error.message.contains(SECRET_FILE_DIR));
  }
  let raw = "services:\n  app:\n    image: nginx:1\n    volumes:\n      - ./fixture:/run/[[KEY]]/PG_PASS\n";
  check_compose("app", raw).unwrap();
  let secrets =
    BTreeMap::from([("KEY".into(), "other/../wharf-secrets".into())]);
  let error =
    substitute_compose("app", raw, Some(&secrets)).unwrap_err();
  assert!(error.message.contains(SECRET_FILE_DIR));
  assert!(!error.message.contains("other/.."));
}

#[test]
fn missing_secret_suggests_command() {
  let err =
    substitute("a [[NOPE]] b", Some(&BTreeMap::new())).unwrap_err();
  assert_eq!(
    err.suggest,
    ["wharf secret set NOPE --generate", "wharf secret set NOPE"]
  );
  // 不像名字的 [[...]] 原样保留。
  assert_eq!(
    substitute("[[a b]] [x]", Some(&BTreeMap::new())).unwrap(),
    "[[a b]] [x]"
  );
}

#[test]
fn renders_account_password() {
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "source": {"image": "example/app"},
    "env": {"APP_PASSWORD": "[[account.x.password]]"}
  }))
  .unwrap();
  let credentials = BTreeMap::from([(
    "account.x.password".into(),
    "fixture-value".into(),
  )]);
  let render = |values| {
    service_compose("app", &spec, &BTreeMap::new(), &[], values)
      .unwrap()
      .0
  };
  assert!(
    render(Some(&credentials))
      .contains("APP_PASSWORD: fixture-value")
  );
  assert!(render(None).contains("[[account.x.password]]"));
}
