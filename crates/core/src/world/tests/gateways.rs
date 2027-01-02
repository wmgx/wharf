use super::*;

#[test]
fn gateway_snippets_render_with_imports_and_scanner_markers() {
  let mut world = sample();
  let spec = serde_json::from_value(serde_json::json!({
      "kind":"caddy", "server":"node1", "default":true,
      "snippets":{"headers":"header X-Demo demo"},
      "extra_d":{"site":"extra.example.test {\nrespond 200\n}"},
      "scanner":{"paths":["/private/*"], "user_agents":["test.agent"], "stats":true}
    })).unwrap();
  world.gateways.insert(
    "edge".into(),
    crate::world::GatewayRow { spec, version: 1 },
  );
  let spec = serde_json::from_value(serde_json::json!({
    "hostname":"app.example.test", "upstream":"127.0.0.1:8123",
    "block_scanners":true, "snippets":["headers"]
  }))
  .unwrap();
  world.routes.insert(
    "app.example.test".into(),
    crate::world::RouteRow {
      spec,
      id: "r1".into(),
      version: 1,
    },
  );
  world.validate().unwrap();
  let rendered = crate::snapshot::gateway_render(
    &world,
    &crate::render::Net::default(),
    "edge",
  )
  .unwrap();
  assert!(rendered.config.contains("(wharf_user_headers) {"));
  assert!(rendered.config.contains("import wharf_user_headers"));
  assert!(
    rendered
      .config
      .contains("import /etc/caddy/extra.d/wharf-managed/site.caddy")
  );
  assert!(rendered.config.contains("/private/*\n"));
  assert!(rendered.config.contains("(?i)test\\.agent"));
  assert!(
    rendered.config.contains(
      "log_append @wharf_scanner_path wharf_scanner_path 1"
    )
  );
  assert_eq!(rendered.extra_files.len(), 1);
  crate::caddy_validate::check_caddyfile(&rendered.config).unwrap();
  world
    .gateways
    .get_mut("edge")
    .unwrap()
    .spec
    .snippets
    .clear();
  assert!(world.validate().unwrap_err().message.contains("headers"));
}

#[test]
fn tunnel_gateway_rejects_trusted_proxies() {
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  let spec = serde_json::from_value(json!({
    "kind": "cloudflare_tunnel", "server": "s1", "account": "cf",
    "trusted_proxies": {"cloudflare": true},
  }))
  .unwrap();
  world
    .gateways
    .insert("edge".into(), GatewayRow { spec, version: 1 });
  assert!(
    world
      .validate()
      .unwrap_err()
      .message
      .contains("可信代理只适用于 caddy 网关")
  );
}

#[test]
fn layer4_checks() {
  let mut w = sample();
  let server = w.servers.remove("node1").unwrap();
  w.servers.insert("s1".into(), server);
  let gw: GatewaySpec = serde_json::from_value(
    json!({"kind":"caddy","server":"s1","default":true}),
  )
  .unwrap();
  w.apply_changes(&[
    Change::UpsertGateway {
      name: "edge".into(),
      spec: gw,
    },
    Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "app".into(),
      spec: image_service("s1"),
      adopt: None,
    },
  ])
  .unwrap();
  w.allocate_ports().unwrap();
  let forward = |listen, udp| {
    serde_json::from_value(
      json!({"listen":listen,"udp":udp,"upstream":"127.0.0.1:9999"}),
    )
    .unwrap()
  };
  w.gateways.get_mut("edge").unwrap().spec.layer4 =
    vec![forward(443, false)];
  assert!(
    w.validate()
      .unwrap_err()
      .message
      .contains("被 Wharf 占用或保留")
  );
  w.gateways.get_mut("edge").unwrap().spec.layer4 =
    vec![forward(15432, false), forward(15432, false)];
  assert!(
    w.validate()
      .unwrap_err()
      .message
      .contains("被多个四层转发使用")
  );
  w.gateways.get_mut("edge").unwrap().spec.layer4 =
    vec![forward(20000, false)];
  assert!(
    w.validate()
      .unwrap_err()
      .message
      .contains("已经给了服务 app")
  );
  w.gateways.get_mut("edge").unwrap().spec.layer4 = vec![
    serde_json::from_value(
      json!({"listen":15432,"udp":true,"service":"app"}),
    )
    .unwrap(),
  ];
  assert!(
    w.validate()
      .unwrap_err()
      .message
      .contains("协议和服务 app 的端口 http 不一致")
  );
  w.gateways.get_mut("edge").unwrap().spec.layer4 =
    vec![forward(15432, false), forward(15432, true)];
  w.validate().unwrap();
  w.services.get_mut("app").unwrap().spec.ports[0].udp = true;
  let route: RouteSpec = serde_json::from_value(
    json!({"hostname":"example.com","service":"app"}),
  )
  .unwrap();
  w.apply_changes(&[Change::UpsertRoute {
    spec: route,
    basic_auth: None,
    sso_account: None,
  }])
  .unwrap();
  assert!(
    w.validate()
      .unwrap_err()
      .message
      .contains("是 UDP，不能给域名用")
  );
  w.routes.clear();
  w.services.clear();
  w.gateways.get_mut("edge").unwrap().spec.layer4 =
    vec![forward(20000, false)];
  w.validate().unwrap();
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "new".into(),
    spec: image_service("s1"),
    adopt: None,
  }])
  .unwrap();
  w.allocate_ports().unwrap();
  assert_eq!(w.services["new"].host_ports["http"], 20001);
  w.validate().unwrap();
}

#[test]
fn error_page_checks_content() {
  assert!(
    check_error_page(
      "edge",
      "<style>body{margin:0}</style><p>{err.status_code}</p>"
    )
    .is_ok()
  );
  assert!(
    check_error_page("edge", &"x".repeat(64 * 1024 + 1)).is_err()
  );
  assert!(check_error_page("edge", "x WHARF_ERROR_PAGE y").is_err());
  assert!(check_error_page("edge", "{$HOME}").is_err());
}

#[test]
fn backup_gateway_must_be_on_another_server() {
  let mut w = sample();
  w.servers.insert(
    "node2".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  let gw = |server: &str, default: bool| GatewaySpec {
    kind: GatewayKind::Caddy,
    server: server.into(),
    default,
    http_port: None,
    https_port: None,
    tls: Default::default(),
    email: None,
    image: None,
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
  let route = |backup: &str| RouteSpec {
    hostname: "who.example.com".into(),
    service: "who".into(),
    backup_gateway: Some(backup.into()),
    ..Default::default()
  };
  w.apply_changes(&[
    Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "who".into(),
      spec: image_service("node1"),
      adopt: None,
    },
    Change::UpsertGateway {
      name: "main".into(),
      spec: gw("node1", true),
    },
    Change::UpsertGateway {
      name: "same".into(),
      spec: GatewaySpec {
        http_port: Some(8080),
        https_port: Some(8443),
        ..gw("node1", false)
      },
    },
    Change::UpsertGateway {
      name: "spare".into(),
      spec: gw("node2", false),
    },
    Change::UpsertRoute {
      spec: route("same"),
      basic_auth: None,
      sso_account: None,
    },
  ])
  .unwrap();
  let err = w.validate().unwrap_err();
  assert!(err.message.contains("同一台机器"), "{}", err.message);
  w.apply_changes(&[Change::UpsertRoute {
    spec: route("spare"),
    basic_auth: None,
    sso_account: None,
  }])
  .unwrap();
  w.validate().unwrap();
  let spec = &w.routes["who.example.com"].spec;
  assert_eq!(w.route_gateways(spec), vec!["main", "spare"]);
}

#[test]
fn gateway_and_service_port_conflicts_respect_tls_off_and_protocol() {
  let mut w = sample();
  let srv = w.servers.remove("node1").unwrap();
  w.servers.insert("s1".into(), srv);
  // 1. 同机双 Caddy 网关冲突拦截
  let gw1: GatewaySpec = serde_json::from_value(
      json!({"kind":"caddy","server":"s1","http_port":80,"https_port":443}),
    )
    .unwrap();
  let gw2: GatewaySpec = serde_json::from_value(
      json!({"kind":"caddy","server":"s1","http_port":8080,"https_port":443}),
    )
    .unwrap();
  w.apply_changes(&[
    Change::UpsertGateway {
      name: "gw1".into(),
      spec: gw1,
    },
    Change::UpsertGateway {
      name: "gw2".into(),
      spec: gw2,
    },
  ])
  .unwrap();
  assert!(w.validate().unwrap_err().message.contains("冲突"));

  let spec = &mut w.gateways.get_mut("gw1").unwrap().spec;
  spec.http3 = wharf_api_types::spec::GatewayHttp3::Off;
  assert_eq!(gateway_ports(spec), vec![(80, false), (443, false)]);

  // 2. GatewayTls::Off 不虚占 443：同机另一网关或服务可以绑定 443
  spec.http3 = Default::default();
  spec.tls = GatewayTls::Off;
  w.validate().unwrap();
  w.gateways.remove("gw2");
  let mut svc_443 = image_service("s1");
  svc_443.ports[0].host = Some(443);
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "tls-app".into(),
    spec: svc_443,
    adopt: None,
  }])
  .unwrap();
  w.allocate_ports().unwrap();
  w.validate().unwrap();

  // 3. allocate_ports 避开同机 Caddy 网关 http_port (20000)，且 TCP/UDP 同号共存不误斥
  w.services.clear();
  w.gateways.get_mut("gw1").unwrap().spec.http_port = Some(20000);
  let tcp_svc: ServiceSpec = serde_json::from_value(json!({
    "server": "s1",
    "source": {"image": "coredns:1"},
    "ports": [
      {"name": "dns-tcp", "container": 53, "host": 5353},
      {"name": "dns-udp", "container": 53, "host": 5353, "udp": true}
    ]
  }))
  .unwrap();
  let auto_svc = image_service("s1");
  w.apply_changes(&[
    Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "dns".into(),
      spec: tcp_svc,
      adopt: None,
    },
    Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "auto-app".into(),
      spec: auto_svc,
      adopt: None,
    },
  ])
  .unwrap();
  w.allocate_ports().unwrap();
  w.validate().unwrap();
  assert_eq!(w.services["dns"].host_ports["dns-tcp"], 5353);
  assert_eq!(w.services["dns"].host_ports["dns-udp"], 5353);
  assert_eq!(w.services["auto-app"].host_ports["http"], 20001);
}
