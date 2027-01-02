use super::*;

#[test]
fn caddyfile_share_expires() {
  let gw: GatewaySpec =
    serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
      .unwrap();
  let mut site = Site {
    hostname: "a.example.com".into(),
    expires_at: Some(1_800_000_000_000),
    ..Default::default()
  };
  let out = caddyfile("edge", &gw, &[site.clone()], &[], false, None);
  assert_eq!(out.matches("order abort before basic_auth").count(), 1);
  assert!(out.contains(
    "@wharf_expired expression `int({time.now.unix}) >= 1800000000`"
  ));
  assert!(out.contains("abort @wharf_expired"));
  assert!(
    out.find("import wharf_errors").unwrap()
      < out.find("@wharf_expired").unwrap()
  );
  site.expires_at = None;
  assert!(
    !caddyfile("edge", &gw, &[site], &[], false, None)
      .contains("wharf_expired")
  );
}

#[test]
fn caddyfile_share_mode_pin_and_count_snapshot() {
  let gw: GatewaySpec =
    serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
      .unwrap();
  for (mode, expected_line) in [
    (ShareGateMode::Pin, "\t\tshare_mode pin\n"),
    (ShareGateMode::Count, "\t\tshare_mode count\n"),
  ] {
    let site = Site {
      hostname: "s1.example.test".into(),
      upstream: "127.0.0.1:8080".into(),
      expires_at: Some(1_800_000_000_000),
      gate: Some(Gate {
        public: false,
        site_endpoints: true,
        app_login: false,
        user_header: None,
        trusted: vec![],
        login: "http://127.0.0.1:7700".into(),
        core: "http://127.0.0.1:7700".into(),
        skip_paths: vec![],
        takeover: None,
        share_mode: Some(mode),
      }),
      ..Default::default()
    };
    let out =
      caddyfile("edge", &gw, &[site], &[], false, Some("public"));
    assert!(out.contains("order wharf_sso before basic_auth\n"));
    assert!(out.contains("\t@wharf_site path /_wharf/*\n\thandle @wharf_site {\n\t\turi replace /_wharf/ /gate/site/\n\t\treverse_proxy http://127.0.0.1:7700 {\n\t\t}\n\t}\n"));
    assert!(out.contains(expected_line));
  }
  assert!(!caddy_image_supports_24_3(None));
  assert!(!caddy_image_supports_24_3(Some(
    "ghcr.io/wmgx/wharf-caddy:2.11.9-10"
  )));
  assert!(caddy_image_supports_24_3(Some(
    "ghcr.io/wmgx/wharf-caddy:2.11.9-11"
  )));
  assert!(caddy_image_supports_24_3(Some("custom/caddy:latest")));
}

#[test]
fn legacy_routes_render_identical_without_24_3_fields() {
  let gw: GatewaySpec =
    serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
      .unwrap();
  let plain = Site {
    hostname: "plain.example.test".into(),
    upstream: "127.0.0.1:8080".into(),
    ..Default::default()
  };
  let gated = gate_site();
  let out = caddyfile(
    "edge",
    &gw,
    &[plain, gated],
    &[],
    false,
    Some("public"),
  );
  assert!(!out.contains("share_mode"));
  // RouteSpec 新字段默认反序列化不引入任何多余序列化键，保持零漂移。
  let raw = r#"{"hostname":"a.example.test","service":"app"}"#;
  let spec: wharf_api_types::spec::RouteSpec =
    serde_json::from_str(raw).unwrap();
  assert_eq!(serde_json::to_string(&spec).unwrap(), raw);
  assert!(!spec.uses_share_gate());
  assert!(!spec.uses_gate());
}

#[test]
fn auth_is_per_route() {
  let mut net = Net::default();
  net.basic_auth.insert(
    route_auth_secret("a.example.com"),
    BasicAuth::parse("mine $2b$12$x").unwrap(),
  );
  assert_eq!(net.auth_for("a.example.com").unwrap().user, "mine");
  assert!(net.auth_for("b.example.com").is_none());
  assert_eq!(
    route_auth_secret("a.example.com"),
    "BASIC_AUTH_a_example_com"
  );
}

#[test]
fn basic_auth_input_is_checked() {
  assert!(BasicAuth::hash_input("no-colon").is_err());
  assert!(BasicAuth::hash_input("ad min:longenough").is_err());
  assert!(BasicAuth::hash_input("admin:short").is_err());
  assert!(BasicAuth::parse("admin plaintext").is_none());
}

#[test]
fn long_route_auth_secret_is_bounded_and_collision_free() {
  let a =
    "very-long-subdomain-alpha-1234567890-1234567890.a.example.com";
  let b =
    "very-long-subdomain-alpha-1234567890-1234567890.b.example.com";
  let sa = route_auth_secret(a);
  let sb = route_auth_secret(b);
  assert!(sa.len() <= 64, "{sa}");
  assert!(sb.len() <= 64, "{sb}");
  assert!(is_auth_secret(&sa));
  assert!(is_auth_secret(&sb));
  assert_ne!(sa, sb);
  crate::api::check_secret_name(&sa).unwrap();
  crate::api::check_secret_name(&sb).unwrap();
}

#[test]
fn caddyfile_app_login() {
  let gw = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let mut site = gate_site();
  site.gate.as_mut().unwrap().app_login = true;
  assert!(
    caddyfile("edge", &gw, &[site], &[], false, Some("public"))
      .contains("\t\tapp_login on\n")
  );
}
#[test]
fn caddyfile_gate_without_app_login() {
  let gw = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  assert!(
    !caddyfile(
      "edge",
      &gw,
      &[gate_site()],
      &[],
      false,
      Some("public")
    )
    .contains("app_login")
  );
}
#[test]
fn caddyfile_public_login_entry_only() {
  let gw = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let mut site = gate_site();
  for app_login in [true, false] {
    let gate = site.gate.as_mut().unwrap();
    gate.public = true;
    gate.site_endpoints = app_login;
    gate.app_login = app_login;
    let out = caddyfile(
      "edge",
      &gw,
      std::slice::from_ref(&site),
      &[],
      false,
      Some("public"),
    );
    assert_eq!(out.contains("@wharf_site"), app_login);
    assert!(out.contains("\twharf_sso {"));
    assert!(out.contains("\t\tpublic\n"));
  }
}

#[test]
fn caddyfile_gate() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let out = caddyfile(
    "edge",
    &gw,
    &[gate_site()],
    &[],
    false,
    Some("public"),
  );
  assert!(out.contains("order wharf_sso before basic_auth"));
  assert!(out.contains("handle @wharf_site"));
  assert!(out.contains("uri replace /_wharf/ /gate/site/"));
  assert!(out.contains("public_key public"));
  assert!(out.contains("core http://127.0.0.1:7700"));
  assert!(!out.contains("skip "));
}
#[test]
fn caddyfile_gate_trust() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let mut site = gate_site();
  let before = caddyfile(
    "edge",
    &gw,
    std::slice::from_ref(&site),
    &[],
    false,
    Some("public"),
  );
  site.gate.as_mut().unwrap().trusted = vec![
    "100.64.0.0/10".into(),
    "127.0.0.0/8".into(),
    "::1/128".into(),
    "fd7a:115c:a1e0::/48".into(),
  ];
  let after =
    caddyfile("edge", &gw, &[site], &[], false, Some("public"));
  assert_eq!(
      after.replace("\t\ttrust 100.64.0.0/10 127.0.0.0/8 ::1/128 fd7a:115c:a1e0::/48\n", ""),
      before
    );
  assert!(after.contains("\t\ttrust 100.64.0.0/10 127.0.0.0/8 ::1/128 fd7a:115c:a1e0::/48\n"));
}
#[test]
fn caddyfile_gate_without_trust_unchanged() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let out = caddyfile(
    "edge",
    &gw,
    &[gate_site()],
    &[],
    false,
    Some("public"),
  );
  assert!(out.contains("\t\tlogin https://core.example.test\n\t}\n"));
  assert!(!out.contains("\t\ttrust "));
}
#[test]
fn caddyfile_gate_header() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let mut site = gate_site();
  let before = caddyfile(
    "edge",
    &gw,
    std::slice::from_ref(&site),
    &[],
    false,
    Some("public"),
  );
  site.gate.as_mut().unwrap().user_header =
    Some("Remote-User".into());
  let after =
    caddyfile("edge", &gw, &[site], &[], false, Some("public"));
  assert!(after.contains("\t\tuser_header Remote-User\n"));
  assert_eq!(
    after.replace("\t\tuser_header Remote-User\n", ""),
    before
  );
}
#[test]
fn caddyfile_gate_without_header() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let out = caddyfile(
    "edge",
    &gw,
    &[gate_site()],
    &[],
    false,
    Some("public"),
  );
  assert!(!out.contains("user_header"));
}
#[test]
fn caddyfile_gate_skip() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let mut site = gate_site();
  let gate = site.gate.as_mut().unwrap();
  gate.skip_paths = vec!["/api".into(), "/hooks".into()];
  gate.core = gate.login.clone();
  let out =
    caddyfile("edge", &gw, &[site], &[], false, Some("public"));
  assert!(out.contains("skip /api /hooks"));
  assert!(out.contains("header_up Host {upstream_hostport}"));
}
#[test]
fn caddyfile_without_gate() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let mut site = gate_site();
  site.gate = None;
  let out = caddyfile("edge", &gw, &[site], &[], false, None);
  assert!(!out.contains("wharf_sso"));
  assert!(!out.contains("wharf_bearer"));
  assert!(!out.contains("/_wharf/"));
  assert!(out.contains(
    "reverse_proxy 127.0.0.1:8080 {\n\t\timport wharf_upstream\n\t}"
  ));
}

#[test]
fn caddyfile_wharf_bearer_and_image_gate() {
  assert!(!caddy_image_supports_bearer(None));
  assert!(!caddy_image_supports_bearer(Some(
    "ghcr.io/wmgx/wharf-caddy:2.11.9-12"
  )));
  assert!(caddy_image_supports_bearer(Some(
    "ghcr.io/wmgx/wharf-caddy:2.11.9-13"
  )));
  assert!(caddy_image_supports_bearer(Some("custom/caddy:latest")));

  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let site = Site {
    hostname: "ai.example.test".into(),
    upstream: "100.64.0.1:8080".into(),
    bearer: Some(BearerGate {
      issuer: "https://core.example.test".into(),
      resource: "https://ai.example.test".into(),
      jwks_file: "/etc/caddy/bearer/jwks.json".into(),
      keys_file: "/etc/caddy/bearer/ai.example.test.json".into(),
      passthrough: true,
    }),
    ..Default::default()
  };
  let out = caddyfile("edge", &gw, &[site], &[], false, None);
  assert!(out.contains("\torder wharf_bearer before basic_auth\n"));
  assert!(out.contains(
      "\twharf_bearer {\n\t\tissuer https://core.example.test\n\t\tresource https://ai.example.test\n\t\tjwks_file /etc/caddy/bearer/jwks.json\n\t\tkeys_file /etc/caddy/bearer/ai.example.test.json\n\t\tpassthrough on\n\t}\n"
    ));
}
