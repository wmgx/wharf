use super::*;

#[test]
fn route_login_checks() {
  let mut sso: wharf_api_types::spec::SsoSpec = serde_json::from_value(json!({"mode":"login","login":{"steps":[{"path":"/login","extract":[{"from":"body","name":"csrf","between":["a=",";"]}]},{"method":"POST","path":"/login","form":{"csrf":"{{csrf}}","password":"{{secret.PASS}}"}}],"write":[{"cookies":"all"}],"check":{"path":"/me"}}})).unwrap();
  assert!(crate::sso_login::validate("a.example.com", &sso).is_ok());
  sso.login.as_mut().unwrap().steps[0].path = "/{{missing}}".into();
  assert!(
    crate::sso_login::validate("a.example.com", &sso)
      .unwrap_err()
      .message
      .contains("前面没有取过")
  );
}

#[test]
fn route_sso_checks() {
  let mut w = World::default();
  w.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  w.apply_changes(&[Change::UpsertGateway{name:"edge".into(),spec:serde_json::from_value(json!({"kind":"caddy","server":"s1","default":true})).unwrap()},Change::UpsertRoute{spec:serde_json::from_value(json!({"hostname":"a.example.com","upstream":"127.0.0.1:8080","sso":{"mode":"gate","skip_paths":["/api"]}})).unwrap(),basic_auth:None,sso_account:None}]).unwrap();
  w.validate().unwrap();
  w.routes.get_mut("a.example.com").unwrap().spec.auth = true;
  assert!(w.validate().unwrap_err().message.contains("只能开一个"));
  w.routes.get_mut("a.example.com").unwrap().spec.auth = false;
  for path in [
    "/api*", "/", "//", "/.", "/./", "/a/..", "/api/../", "/api//v1",
    "/_wharf",
  ] {
    w.routes
      .get_mut("a.example.com")
      .unwrap()
      .spec
      .sso
      .as_mut()
      .unwrap()
      .skip_paths = vec![path.into()];
    assert!(
      w.validate().unwrap_err().message.contains("写得不对"),
      "{path}"
    );
  }
}
#[test]
fn custom_caddy_stays_in_site() {
  assert!(
      check_custom_caddy_boundaries("@admin path /admin/*\nrespond @admin 403\nheader {\n\tX-A \"{host}\"\n}").is_ok()
    );
  assert!(
    check_custom_caddy_boundaries("}\nevil.example.com {\n").is_err()
  );
}
#[test]
fn route_header_checks() {
  let mut w = World::default();
  w.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  w.apply_changes(&[Change::UpsertGateway{name:"edge".into(),spec:serde_json::from_value(json!({"kind":"caddy","server":"s1","default":true})).unwrap()},Change::UpsertRoute{spec:serde_json::from_value(json!({"hostname":"a.example.com","upstream":"127.0.0.1:8080","sso":{"mode":"header"}})).unwrap(),basic_auth:None,sso_account:None}]).unwrap();
  w.validate().unwrap();
  let sso = w
    .routes
    .get_mut("a.example.com")
    .unwrap()
    .spec
    .sso
    .as_mut()
    .unwrap();
  sso.header = Some("Remote-Name".into());
  w.validate().unwrap();
  for (header, message) in [
    ("", "写得不对"),
    ("1User", "写得不对"),
    ("Remote_User", "写得不对"),
    ("cookie", "不能用"),
    ("HOST", "不能用"),
    ("Authorization", "不能用"),
    ("X-Wharf-Key", "不能用"),
    ("x-forwarded-User", "不能用"),
  ] {
    w.routes
      .get_mut("a.example.com")
      .unwrap()
      .spec
      .sso
      .as_mut()
      .unwrap()
      .header = Some(header.into());
    assert!(w.validate().unwrap_err().message.contains(message));
  }
  let sso = w
    .routes
    .get_mut("a.example.com")
    .unwrap()
    .spec
    .sso
    .as_mut()
    .unwrap();
  sso.header = Some("Remote-User".into());
  sso.mode = wharf_api_types::spec::SsoMode::Gate;
  assert!(w.validate().unwrap_err().message.contains("只有 header"));
}

#[test]
fn route_advanced_validation() {
  let mut w = sample();
  w.servers.insert(
    "home".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  w.apply_changes(&[
      Change::UpsertGateway {
        name: "edge".into(),
        spec: serde_json::from_value(json!({
          "kind": "caddy",
          "server": "node1",
          "default": true,
          "layer4": [{
            "listen": 5432,
            "upstream": "127.0.0.1:5432",
            "allow_ips": ["@server:home", "203.0.113.5"]
          }]
        }))
        .unwrap(),
      },
      Change::UpsertRoute {
        spec: serde_json::from_value(json!({
          "hostname": "*.s3.example.test",
          "upstream": "10.0.0.1:9000",
          "allow_ips": ["@server:home"],
          "upstream_protocol": "https",
          "upstream_tls_insecure": true,
          "upstream_backups": ["10.0.0.2:9000"],
          "max_in_flight": 16,
          "max_body_mb": 256,
          "upstream_timeout_secs": 120,
          "well_known": {"atproto-did": "did:plc:123"},
          "cors": {"origins": ["https://app.example.test"], "credentials": true}
        }))
        .unwrap(),
        basic_auth: None,
        sso_account: None,
      },
    ])
    .unwrap();
  w.validate().unwrap();
  assert_eq!(
    w.gateways["edge"].spec.layer4[0].allow_ips,
    vec!["203.0.113.5/32", "@server:home"]
  );

  // 1. tls_insecure 不能配 http
  let mut bad = w.clone();
  bad
    .routes
    .get_mut("*.s3.example.test")
    .unwrap()
    .spec
    .upstream_protocol =
    Some(wharf_api_types::spec::UpstreamProtocol::Http);
  assert!(bad.validate().is_err());

  // 2. upstream_backups 禁止云厂商元数据地址
  let mut bad = w.clone();
  bad
    .routes
    .get_mut("*.s3.example.test")
    .unwrap()
    .spec
    .upstream_backups = vec!["169.254.169.254:80".into()];
  assert!(bad.validate().is_err());

  // 3. CORS credentials 不能配 `*`
  let mut bad = w.clone();
  bad
    .routes
    .get_mut("*.s3.example.test")
    .unwrap()
    .spec
    .cors
    .as_mut()
    .unwrap()
    .origins = vec!["*".into()];
  assert!(bad.validate().is_err());

  // 4. @server:<不存在的机器> 在路由与四层均报错
  let mut bad = w.clone();
  bad
    .routes
    .get_mut("*.s3.example.test")
    .unwrap()
    .spec
    .allow_ips = vec!["@server:missing".into()];
  assert!(bad.validate().is_err());

  let mut bad = w.clone();
  bad.gateways.get_mut("edge").unwrap().spec.layer4[0].allow_ips =
    vec!["@server:missing".into()];
  assert!(bad.validate().is_err());

  // 5. offline 不能同时指定 service 或 upstream，也不能和 redirect 混用
  let mut bad = w.clone();
  bad
    .routes
    .get_mut("*.s3.example.test")
    .unwrap()
    .spec
    .offline = true;
  assert!(bad.validate().is_err());

  // 6. 泛子域名禁止单段通配 `*.com`
  let mut bad = w.clone();
  assert!(
    bad
      .apply_changes(&[Change::UpsertRoute {
        spec: serde_json::from_value(json!({
          "hostname": "*.com",
          "upstream": "127.0.0.1:80"
        }))
        .unwrap(),
        basic_auth: None,
        sso_account: None,
      }])
      .is_err()
  );
}
