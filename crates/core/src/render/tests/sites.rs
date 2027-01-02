use super::*;

#[test]
fn caddyfile_internal_site() {
  let gw: GatewaySpec =
    serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
      .unwrap();
  let mut site = Site {
    hostname: "i.example.com".into(),
    upstream: "127.0.0.1:21000".into(),
    internal: true,
    dns: Some("i.example.com".into()),
    ..Default::default()
  };
  let out = caddyfile("edge", &gw, &[site.clone()], &[], false, None);
  assert!(out.contains("dns acmedns {"));
  assert!(!out.contains("import wharf_access"));
  assert!(out.contains("@wharf_outside not remote_ip 127.0.0.0/8 ::1/128\n\tabort @wharf_outside"));
  for broad in
    ["private_ranges", "100.64.0.0/10", "fd7a:115c:a1e0::/48"]
  {
    assert!(!out.contains(broad));
  }
  assert!(
    out.find("import wharf_errors").unwrap()
      < out.find("\ttls {").unwrap()
  );
  assert!(
    out.find("\ttls {").unwrap()
      < out.find("@wharf_outside").unwrap()
  );
  assert_eq!(out.matches("order abort before basic_auth").count(), 1);
  site.dns = None;
  site.internal_ranges =
    ["10.20.0.0/24", "100.64.0.7/32", "127.0.0.0/8", "::1/128"]
      .map(str::to_string)
      .to_vec();
  let out = caddyfile("edge", &gw, &[site.clone()], &[], false, None);
  assert!(out.contains("@wharf_outside not remote_ip 10.20.0.0/24 100.64.0.7/32 127.0.0.0/8 ::1/128"));
  assert!(!out.contains("dns acmedns"));
  site.internal = false;
  let out = caddyfile("edge", &gw, &[site], &[], false, None);
  assert!(!out.contains("wharf_outside"));
  assert!(!out.contains("dns acmedns"));
  assert!(!out.contains("order abort"));
}

#[test]
fn caddyfile_trusted_proxies_controls_headers_and_rate_limit() {
  let mut spec: GatewaySpec = serde_json::from_value(serde_json::json!({
      "kind": "caddy", "server": "s1", "error_page": "fixture",
      "trusted_proxies": {"cloudflare": true, "cluster": true, "cidrs": ["203.0.113.0/24"]}
    })).unwrap();
  let net = Net::default();
  let ranges = crate::source_trust::gateway_trusted_proxies(
    &crate::world::World::default(),
    &net,
    &spec,
    &["173.245.48.0/20".into()],
  );
  let sites = [Site {
    hostname: "example.com".into(),
    upstream: "127.0.0.1:20005".into(),
    rate_limit: Some(42),
    ..Default::default()
  }];
  let out = caddyfile_with_fill(
    "edge",
    &spec,
    &sites,
    &[],
    false,
    None,
    &ranges,
    CaddyFill::default(),
  );
  assert!(out.contains("trusted_proxies static 127.0.0.1/32 173.245.48.0/20 203.0.113.0/24 ::1/128\n\t\ttrusted_proxies_strict"));
  assert!(out.contains("(wharf_strip_forwarded)"));
  assert!(out.contains("import wharf_strip_forwarded"));
  assert!(out.contains(
    "request_header @wharf_untrusted_proxy -CF-Connecting-IP"
  ));
  assert!(out.contains("request_header X-Real-IP {client_ip}"));
  assert!(out.contains("key {client_ip}"));
  spec.trusted_proxies = None;
  let legacy = caddyfile("edge", &spec, &sites, &[], false, None);
  assert!(!legacy.contains("trusted_proxies"));
  assert!(!legacy.contains("wharf_strip_forwarded"));
  assert!(legacy.contains("key {remote_host}"));
  assert_eq!(out.matches("\n\tservers {").count(), 1);
  assert!(out.contains("\tgrace_period 10s\n\tservers {"));
  assert!(out.contains("\t\t\tread_header 10s\n\t\t\tidle 2m"));
  assert_eq!(legacy.matches("\n\tservers {").count(), 1);
  let before_edge_protection = legacy
      .replace("\tgrace_period 10s\n\tservers {\n\t\ttimeouts {\n\t\t\tread_header 10s\n\t\t\tidle 2m\n\t\t}\n\t}\n", "")
      .replace("\nhttp://:80 {\n\tabort\n}\n", "");
  assert_eq!(
    hash(&before_edge_protection),
    "3304837aead9414fe3d3192bbabc2f263fc2817e5ee805cabeac7885c01b2cdf"
  );
}

#[test]
fn caddyfile_layer4_only_when_used() {
  let gw: GatewaySpec = serde_json::from_value(
    serde_json::json!({"kind":"caddy","server":"s1"}),
  )
  .unwrap();
  let sites = vec![Site {
    hostname: "example.com".into(),
    upstream: "127.0.0.1:20005".into(),
    ..Default::default()
  }];
  let empty = caddyfile("edge", &gw, &sites, &[], false, None);
  assert!(!empty.contains("layer4"));
  let out = caddyfile(
    "edge",
    &gw,
    &sites,
    &[
      (false, 15432, "127.0.0.1:20005".into()),
      (false, 2222, "127.0.0.1:20007".into()),
      (true, 27015, "127.0.0.1:20006".into()),
    ],
    false,
    None,
  );
  assert_eq!(out.matches("layer4 {").count(), 1);
  assert!(
    out.find(":2222 {").unwrap() < out.find(":15432 {").unwrap()
  );
  assert!(out.contains(
    ":15432 {\n\t\t\troute {\n\t\t\t\tproxy 127.0.0.1:20005"
  ));
  assert!(out.contains("udp/:27015 {"));
  assert!(out.contains("proxy udp/127.0.0.1:20006"));
  assert_eq!(
    &out[out.find("\nexample.com {").unwrap()..],
    &empty[empty.find("\nexample.com {").unwrap()..]
  );
  let mut svc = spec();
  svc.env.clear();
  svc.ports.push(PortSpec {
    name: "game".into(),
    container: Some(27015),
    host: None,
    udp: true,
  });
  let compose = service_compose(
    "app",
    &svc,
    &BTreeMap::from([("http".into(), 20005), ("game".into(), 20006)]),
    &["100.64.0.1".into()],
    None,
  )
  .unwrap()
  .0;
  assert!(compose.contains("127.0.0.1:20006:27015/udp"));
  assert!(compose.contains("100.64.0.1:20006:27015/udp"));
  assert!(compose.contains("127.0.0.1:20005:80"));
  assert!(!compose.contains("20005:80/"));
}

#[test]
fn caddyfile_access_logs_skip_wildcard() {
  let gw = serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
    .unwrap();
  let sites = [
    Site {
      hostname: "a.example.com".into(),
      upstream: "127.0.0.1:21000".into(),
      ..Default::default()
    },
    Site {
      hostname: "*.example.com".into(),
      wildcard: true,
      ..Default::default()
    },
  ];
  let out = caddyfile("edge", &gw, &sites, &[], false, None);
  assert_eq!(out.matches("(wharf_access) {").count(), 1);
  assert!(out.contains("output file /data/access.log {"));
  assert!(out.contains("a.example.com {\n\timport wharf_access\n"));
  assert!(out.contains("*.example.com {\n\tabort\n}"));
  assert_eq!(out.matches("import wharf_access").count(), 1);
}

#[test]
fn caddyfile_wildcard_site() {
  let mut gw: GatewaySpec =
    serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
      .unwrap();
  let mut site = Site {
    hostname: "*.example.com".into(),
    wildcard: true,
    dns: Some("example.com".into()),
    ..Default::default()
  };
  let empty = caddyfile("edge", &gw, &[], &[], false, None);
  let auto = caddyfile(
    "edge",
    &gw,
    std::slice::from_ref(&site),
    &[],
    false,
    None,
  );
  for text in [
    "*.example.com {",
    "dns acmedns {",
    "username edge",
    "password [[WHARF_ACME_DNS_KEY]]",
    "subdomain example.com",
    "server_url [[WHARF_ACME_DNS_URL]]",
    "\tabort\n}",
  ] {
    assert!(auto.contains(text), "{text}");
  }
  assert!(auto.ends_with("\tabort\n}\n"));
  gw.tls = GatewayTls::Internal;
  site.dns = None;
  let internal = caddyfile("edge", &gw, &[site], &[], false, None);
  assert!(!internal.contains("acmedns"));
  let global =
    |s: &str| s.split("\n(wharf_errors)").next().unwrap().to_string();
  assert_eq!(global(&auto), global(&empty));
  assert_eq!(
    global(&internal),
    global(&caddyfile("edge", &gw, &[], &[], false, None))
  );
  for out in [&empty, &auto, &internal] {
    assert!(!out.contains("prefer_wildcard"));
  }
}

#[test]
fn caddyfile_lists_sites_sorted() {
  let gw = GatewaySpec {
    kind: GatewayKind::Caddy,
    server: "edge1".into(),
    default: true,
    http_port: Some(8080),
    https_port: None,
    email: None,
    image: None,
    tls: GatewayTls::Auto,
    account: None,
    error_page: None,
    wildcard: vec![],
    layer4: vec![],
    trusted_proxies: None,
    read_header_timeout: None,
    idle_timeout: None,
    grace_period: None,
    limits: None,
    http3: Default::default(),
    acme_challenge: Default::default(),
    acme_ca: None,
    tls_cert: None,
    tls_key: None,
    snippets: Default::default(),
    extra_d: Default::default(),
    scanner: None,
    frpc: None,
    tunnel_protocol: Default::default(),
    tunnel_origin: None,
  };
  let out = caddyfile(
    "edge",
    &gw,
    &[
      Site {
        hostname: "z.example.com".into(),
        upstream: "127.0.0.1:1".into(),
        auth: BasicAuth::parse("admin $2b$12$abc"),
        paths: vec![],
        redirect: None,
        ..Default::default()
      },
      Site {
        hostname: "a.example.com".into(),
        upstream: "100.1.1.1:2".into(),
        auth: None,
        paths: vec![SitePath::simple("/ws", "127.0.0.1:17891")],
        redirect: None,
        ..Default::default()
      },
    ],
    &[],
    true,
    None,
  );
  assert!(out.contains(
      "link.wharf.internal {\n\ttls /etc/caddy/link.crt /etc/caddy/link.key\n\treverse_proxy /~!frp 127.0.0.1:7000\n}"
    ));
  // 只有开了 auth 的站点带 basic_auth。
  let z = &out[out.find("z.example.com").unwrap()..];
  assert!(z.contains("basic_auth {\n\t\tadmin $2b$12$abc\n\t}"));
  assert_eq!(out.matches("basic_auth").count(), 1);
  assert!(out.contains(
      "a.example.com {\n\timport wharf_access\n\timport wharf_errors\n\treverse_proxy /ws 127.0.0.1:17891 {\n\t\timport wharf_upstream\n\t}\n\treverse_proxy 100.1.1.1:2 {\n\t\timport wharf_upstream\n\t}\n}"
    ));
  assert!(out.contains("http_port 8080"));
  assert!(!out.contains("https_port"));
  assert!(!out.contains("auto_https"));
  assert!(
    out.find("a.example.com").unwrap()
      < out.find("z.example.com").unwrap()
  );
  let compose = gateway_compose("edge", &gw);
  assert!(compose.contains("network_mode: host"));
  assert!(compose.contains("name: wharf-gw-edge"));
  let off = GatewaySpec {
    tls: GatewayTls::Off,
    ..gw
  };
  let out = caddyfile(
    "edge",
    &off,
    &[Site {
      hostname: "a.example.com".into(),
      upstream: "127.0.0.1:1".into(),
      auth: None,
      paths: vec![],
      redirect: None,
      ..Default::default()
    }],
    &[],
    false,
    None,
  );
  assert!(out.contains("auto_https off"));
  assert!(out.contains("\nhttp://a.example.com {"));
}

#[test]
fn caddyfile_custom_in_site() {
  let spec = serde_json::from_value(serde_json::json!({
    "kind": "caddy", "server": "s1"
  }))
  .unwrap();
  let out = caddyfile(
    "edge",
    &spec,
    &[Site {
      hostname: "a.example.com".into(),
      upstream: "127.0.0.1:1".into(),
      custom: Some(
        "@admin path /admin/*\n\nrespond @admin 403  ".into(),
      ),
      ..Default::default()
    }],
    &[],
    false,
    None,
  );
  assert!(out.contains("\timport wharf_errors\n\t@admin path /admin/*\n\n\trespond @admin 403\n\treverse_proxy 127.0.0.1:1 {"));
}

#[test]
fn caddyfile_guard_per_site() {
  let spec = serde_json::from_value(serde_json::json!({
    "kind": "caddy", "server": "s1"
  }))
  .unwrap();
  let out = caddyfile(
    "edge",
    &spec,
    &[
      Site {
        hostname: "a.example.com".into(),
        upstream: "127.0.0.1:1".into(),
        rate_limit: Some(600),
        block_scanners: true,
        ..Default::default()
      },
      Site {
        hostname: "b.example.com".into(),
        upstream: "127.0.0.1:2".into(),
        ..Default::default()
      },
    ],
    &[],
    false,
    None,
  );
  assert_eq!(
    out.matches("order rate_limit before basic_auth").count(),
    1
  );
  assert_eq!(out.matches("(wharf_scanners) {").count(), 1);
  assert_eq!(out.matches("import wharf_scanners").count(), 1);
  let a = out
    .split("\na.example.com {\n")
    .nth(1)
    .unwrap()
    .split("\nb.example.com {\n")
    .next()
    .unwrap();
  assert!(a.contains("import wharf_scanners"));
  assert!(a.contains("zone wharf_a_example_com {"));
  assert!(a.contains("events 600"));
  assert!(a.contains("window 1m"));
  assert!(out.contains("b.example.com {\n\timport wharf_access\n\timport wharf_errors\n\treverse_proxy 127.0.0.1:2 {\n\t\timport wharf_upstream\n\t}\n}"));
  assert!(!SCANNER_PATHS.contains(" / "));
  assert!(!SCANNER_UA.contains("curl"));
  assert!(!SCANNER_UA.contains("reqwest"));
}

#[test]
fn caddyfile_retries_only_service_upstreams() {
  let spec = serde_json::from_value(serde_json::json!({
    "kind": "caddy", "server": "s1"
  }))
  .unwrap();
  let site = Site {
    hostname: "a.example.com".into(),
    upstream: "127.0.0.1:20000".into(),
    auth: None,
    paths: vec![SitePath::simple("/api", "100.64.0.1:20001")],
    redirect: None,
    ..Default::default()
  };
  let redirect = Site {
    hostname: "b.example.com".into(),
    redirect: Some("https://a.example.com".into()),
    paths: vec![],
    ..site.clone()
  };
  let out =
    caddyfile("edge", &spec, &[site, redirect], &[], true, None);
  assert_eq!(out.matches("import wharf_upstream").count(), 2);
  assert_eq!(out.matches("(wharf_upstream) {").count(), 1);
  assert!(out.contains("lb_try_duration 8s"));
  assert!(out.contains("lb_try_interval 250ms"));
  let excluded = &out[out.find("\nb.example.com {").unwrap()..];
  assert!(excluded.contains("link.wharf.internal {"));
  assert!(!excluded.contains("import wharf_upstream"));
}

#[test]
fn caddyfile_has_default_error_page() {
  let spec = serde_json::from_value(serde_json::json!({
    "kind": "caddy", "server": "s1"
  }))
  .unwrap();
  let out = caddyfile(
    "edge",
    &spec,
    &[
      Site {
        hostname: "a.example.com".into(),
        upstream: "127.0.0.1:21000".into(),
        auth: None,
        paths: vec![],
        redirect: None,
        ..Default::default()
      },
      Site {
        hostname: "b.example.com".into(),
        upstream: String::new(),
        auth: None,
        paths: vec![],
        redirect: Some("https://a.example.com".into()),
        ..Default::default()
      },
    ],
    &[],
    false,
    None,
  );
  assert!(out.contains("(wharf_errors) {"));
  assert!(out.contains("handle_errors 502 503 504"));
  assert!(out.contains("服务暂时不可用"));
  assert_eq!(out.matches("import wharf_errors").count(), 1);
}

#[test]
fn caddyfile_has_custom_error_page() {
  let spec = serde_json::from_value(serde_json::json!({
    "kind": "caddy", "server": "s1",
    "error_page": "<p>x</p>\n\n<p>y</p>"
  }))
  .unwrap();
  let out = caddyfile("edge", &spec, &[], &[], false, None);
  assert!(out.contains(
      "\t\t<p>x</p>\n\n\t\t<p>y</p>\n\t\tWHARF_ERROR_PAGE {err.status_code}\n"
    ));
  assert!(!out.contains("服务暂时不可用"));
}

#[test]
fn caddyfile_redirect_keeps_uri() {
  let gw = GatewaySpec {
    kind: GatewayKind::Caddy,
    server: "s1".into(),
    default: true,
    http_port: None,
    https_port: None,
    email: None,
    image: None,
    tls: GatewayTls::Auto,
    account: None,
    error_page: None,
    wildcard: vec![],
    layer4: vec![],
    trusted_proxies: None,
    read_header_timeout: None,
    idle_timeout: None,
    grace_period: None,
    limits: None,
    http3: Default::default(),
    acme_challenge: Default::default(),
    acme_ca: None,
    tls_cert: None,
    tls_key: None,
    snippets: Default::default(),
    extra_d: Default::default(),
    scanner: None,
    frpc: None,
    tunnel_protocol: Default::default(),
    tunnel_origin: None,
  };
  let out = caddyfile(
    "edge",
    &gw,
    &[Site {
      hostname: "www.a.com".into(),
      upstream: String::new(),
      auth: None,
      paths: vec![],
      redirect: Some("https://a.com".into()),
      ..Default::default()
    }],
    &[],
    false,
    None,
  );
  assert!(out.contains("www.a.com {\n\timport wharf_access\n\tredir https://a.com{uri} permanent\n"));
  assert!(!out.contains("reverse_proxy"));
}
