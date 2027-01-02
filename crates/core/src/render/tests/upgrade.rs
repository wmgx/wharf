use super::*;

#[test]
fn upgrade_existing_routes_zero_drift() {
  use crate::world::{GatewayRow, RouteRow, ServerRow, ServiceRow};
  use serde_json::json;
  use wharf_api_types::spec::RouteSpec;

  let legacy_specs = [
    json!({
      "hostname": "a-basic.example.test",
      "service": "app",
      "paths": [{"path": "/ws", "upstream": "127.0.0.1:17891"}]
    }),
    json!({
      "hostname": "b-auth.example.test",
      "service": "app",
      "auth": true,
      "rate_limit": 600,
      "block_scanners": true
    }),
    json!({
      "hostname": "c-redirect.example.test",
      "redirect": "https://a-basic.example.test"
    }),
    json!({
      "hostname": "d-internal.example.test",
      "upstream": "127.0.0.1:8080",
      "internal": true
    }),
    json!({
      "hostname": "e-share.example.test",
      "service": "app",
      "expires_at": 1_800_000_000_000_i64
    }),
    json!({
      "hostname": "f-gate.example.test",
      "service": "app",
      "sso": {"mode": "gate"}
    }),
    json!({
      "hostname": "g-custom.example.test",
      "service": "app",
      "caddy": "@old path /old/*\nrespond @old 410"
    }),
    json!({
      "hostname": "h-cf.example.test",
      "service": "app",
      "cf_origin_only": true
    }),
    json!({
      "hostname": "t.example.test",
      "service": "app",
      "gateway": "cf"
    }),
  ];
  const NEW_KEYS: &[&str] = &[
    "redirect_status",
    "default_path",
    "path_redirects",
    "deny_paths",
    "deny_status",
    "headers",
    "allow_ips",
    "internal_paths",
    "allow_methods",
    "allow_referers",
    "security_headers",
    "noindex",
    "error_page",
    "error_page_404",
    "disabled",
    "upstream_protocol",
    "upstream_tls_insecure",
    "upstream_backups",
    "upstream_retry",
    "max_in_flight",
    "profile",
    "max_body_mb",
    "upstream_timeout_secs",
    "compress",
    "cache_static",
    "mask_5xx",
    "well_known",
    "cors",
    "inject",
    "offline",
    "offline_page",
  ];
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.services.insert(
    "app".into(),
    ServiceRow {
      instance_id: "svc_app".into(),
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      spec: serde_json::from_value(json!({
        "server": "s1",
        "source": {"image": "nginx:1"},
        "ports": [{"name": "http", "container": 80}]
      }))
      .unwrap(),
      host_ports: BTreeMap::from([("http".into(), 20001)]),
      import: None,
      pins: Default::default(),
      commit: None,
      version: 1,
    },
  );
  world.gateways.insert(
    "edge".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "default": true,
        "error_page": "fixture",
        "wildcard": ["example.test"]
      }))
      .unwrap(),
      version: 1,
    },
  );
  world.gateways.insert(
    "cf".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "cloudflare_tunnel",
        "server": "s1",
        "account": "acc"
      }))
      .unwrap(),
      version: 1,
    },
  );
  for (i, raw) in legacy_specs.into_iter().enumerate() {
    let spec: RouteSpec = serde_json::from_value(raw).unwrap();
    assert!(!spec.has_caddy_route_rules());
    let serialized = serde_json::to_value(&spec).unwrap();
    let obj = serialized.as_object().unwrap();
    for key in NEW_KEYS {
      assert!(!obj.contains_key(*key), "不应序列化新字段 {key}");
    }
    if let Some(paths) = obj.get("paths").and_then(|v| v.as_array()) {
      for p in paths {
        assert!(p.get("strip_prefix").is_none());
        assert!(p.get("rewrite").is_none());
      }
    }
    if let Some(sso) = obj.get("sso").and_then(|v| v.as_object()) {
      for key in
        ["session_max_age_secs", "step_up", "step_up_max_age_secs"]
      {
        assert!(
          !sso.contains_key(key),
          "不应序列化 SSO 新字段 {key}"
        );
      }
    }
    world.routes.insert(
      spec.hostname.clone(),
      RouteRow {
        id: format!("r{i}"),
        spec,
        version: 1,
      },
    );
  }
  let mut net = Net {
    core_server: Some("s1".into()),
    core_listener: Some((7700, false)),
    gate_public: Some("pub".into()),
    gate_login: Some("https://core.example.test".into()),
    cloudflare_ips: vec!["173.245.48.0/20".into()],
    ..Default::default()
  };
  net.basic_auth.insert(
    route_auth_secret("b-auth.example.test"),
    BasicAuth::parse("admin $2b$12$abc").unwrap(),
  );

  let edge =
    crate::snapshot::gateway_render(&world, &net, "edge").unwrap();
  crate::caddy_validate::check_caddyfile(&edge.config).unwrap();
  let expected_head = format!(
    concat!(
      "# 由 Wharf 生成，不要手改。网关：edge\n",
      "# 手写的站点放到 conf/extra.d/*.caddy\n",
      "{{\n",
      "\tadmin {admin}\n",
      "\tmetrics {{\n",
      "\t\tper_host\n",
      "\t}}\n",
      "\torder abort first\n",
      "\torder respond before basic_auth\n",
      "\torder rate_limit before basic_auth\n",
      "\torder wharf_sso before basic_auth\n",
      "\tgrace_period 10s\n",
      "\tservers {{\n",
      "\t\ttimeouts {{\n",
      "\t\t\tread_header 10s\n",
      "\t\t\tidle 2m\n",
      "\t\t}}\n",
      "\t}}\n",
      "}}\n",
    ),
    admin = CADDY_ADMIN,
  );
  assert!(edge.config.starts_with(&expected_head));

  let sites_part = edge
    .config
    .split_once("\nimport /etc/caddy/extra.d/*.caddy\n")
    .unwrap()
    .1;
  let expected_sites = format!(
    concat!(
      "\n*.example.test {{\n",
      "\ttls {{\n",
      "\t\tdns acmedns {{\n",
      "\t\t\tusername edge\n",
      "\t\t\tpassword {key}\n",
      "\t\t\tsubdomain example.test\n",
      "\t\t\tserver_url {url}\n",
      "\t\t}}\n",
      "\t}}\n",
      "\tabort\n",
      "}}\n",
      "\na-basic.example.test {{\n",
      "\timport wharf_access\n",
      "\timport wharf_errors\n",
      "\treverse_proxy /ws 127.0.0.1:17891 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "\treverse_proxy 127.0.0.1:20001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\nb-auth.example.test {{\n",
      "\timport wharf_access\n",
      "\timport wharf_errors\n",
      "\timport wharf_scanners\n",
      "\trate_limit {{\n",
      "\t\tzone wharf_b-auth_example_test {{\n",
      "\t\t\tkey {{remote_host}}\n",
      "\t\t\tevents 600\n",
      "\t\t\twindow 1m\n",
      "\t\t}}\n",
      "\t}}\n",
      "\tbasic_auth {{\n",
      "\t\tadmin $2b$12$abc\n",
      "\t}}\n",
      "\treverse_proxy 127.0.0.1:20001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\nc-redirect.example.test {{\n",
      "\timport wharf_access\n",
      "\tredir https://a-basic.example.test{{uri}} permanent\n",
      "}}\n",
      "\nd-internal.example.test {{\n",
      "\timport wharf_errors\n",
      "\t@wharf_outside not remote_ip 127.0.0.0/8 ::1/128\n",
      "\tabort @wharf_outside\n",
      "\treverse_proxy 127.0.0.1:8080 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\ne-share.example.test {{\n",
      "\timport wharf_access\n",
      "\timport wharf_errors\n",
      "\t@wharf_expired expression `int({{time.now.unix}}) >= 1800000000`\n",
      "\tabort @wharf_expired\n",
      "\treverse_proxy 127.0.0.1:20001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\nf-gate.example.test {{\n",
      "\timport wharf_access\n",
      "\timport wharf_errors\n",
      "\t@wharf_site path /_wharf/*\n",
      "\thandle @wharf_site {{\n",
      "\t\turi replace /_wharf/ /gate/site/\n",
      "\t\treverse_proxy http://127.0.0.1:7700 {{\n",
      "\t\t}}\n",
      "\t}}\n",
      "\twharf_sso {{\n",
      "\t\tpublic_key pub\n",
      "\t\tcore http://127.0.0.1:7700\n",
      "\t\tlogin https://core.example.test\n",
      "\t}}\n",
      "\treverse_proxy 127.0.0.1:20001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\ng-custom.example.test {{\n",
      "\timport wharf_access\n",
      "\timport wharf_errors\n",
      "\t@old path /old/*\n",
      "\trespond @old 410\n",
      "\treverse_proxy 127.0.0.1:20001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\nhttp://h-cf.example.test {{\n",
      "\t@wharf_non_cf not remote_ip 173.245.48.0/20\n",
      "\tabort @wharf_non_cf\n",
      "\tredir https://h-cf.example.test{{uri}} 308\n",
      "}}\n",
      "\nh-cf.example.test {{\n",
      "\t@wharf_non_cf not remote_ip 173.245.48.0/20\n",
      "\tabort @wharf_non_cf\n",
      "\timport wharf_access\n",
      "\timport wharf_errors\n",
      "\treverse_proxy 127.0.0.1:20001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t}}\n",
      "}}\n",
      "\nhttp://:80 {{\n",
      "\tabort\n",
      "}}\n",
    ),
    key = ACME_DNS_KEY,
    url = ACME_DNS_URL,
  );
  assert_eq!(sites_part, expected_sites);

  let cf =
    crate::snapshot::gateway_render(&world, &net, "cf").unwrap();
  assert_eq!(
    cf.tunnel_rules,
    vec![wharf_providers::TunnelRule {
      hostname: Some("t.example.test".into()),
      service: "http://127.0.0.1:20001".into(),
      ..Default::default()
    }]
  );
}
