use super::*;

#[test]
fn share_route_checks() {
  let mut w = sample();
  let server = w.servers.remove("node1").unwrap();
  w.servers.insert("s1".into(), server);
  w.apply_changes(&[
      Change::UpsertGateway { name: "edge".into(), spec: serde_json::from_value(json!({"kind":"caddy","server":"s1","default":true,"wildcard":["example.com"]})).unwrap() },
      Change::UpsertService { no_defaults: false, pins: None, commit: None, migrate: None, name: "app".into(), spec: image_service("s1"), adopt: None },
    ]).unwrap();
  w.allocate_ports().unwrap();
  let now = chrono::Utc::now().timestamp_millis();
  let spec: RouteSpec = serde_json::from_value(json!({"hostname":"a.example.com","service":"app","expires_at":now + 60000})).unwrap();
  let upsert = |spec| Change::UpsertRoute {
    spec,
    basic_auth: None,
    sso_account: None,
  };
  assert!(
    w.apply_changes(&[upsert(RouteSpec {
      expires_at: Some(now - 1),
      ..spec.clone()
    })])
    .unwrap_err()
    .message
    .contains("到期时间已经过了")
  );
  assert_eq!(
    w.apply_changes(&[upsert(RouteSpec {
      expires_at: Some(now + 8 * 86400000),
      ..spec.clone()
    })])
    .unwrap_err()
    .message,
    "临时分享最长 7 天"
  );
  w.apply_changes(&[upsert(spec.clone())]).unwrap();
  w.validate().unwrap();
  w.routes
    .get_mut("a.example.com")
    .unwrap()
    .spec
    .service
    .clear();
  w.routes.get_mut("a.example.com").unwrap().spec.upstream =
    Some("127.0.0.1:80".into());
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 a.example.com：临时分享只能指向服务"
  );
  w.routes.get_mut("a.example.com").unwrap().spec = spec.clone();
  w.gateways.get_mut("edge").unwrap().spec.wildcard.clear();
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 a.example.com：临时分享的域名要在入口 edge 的泛域名证书下"
  );
  w.gateways.get_mut("edge").unwrap().spec.wildcard =
    vec!["example.com".into()];
  let expired = RouteSpec {
    expires_at: Some(now - 1),
    ..spec.clone()
  };
  w.routes.get_mut("a.example.com").unwrap().spec = expired.clone();
  w.validate().unwrap();
  w.apply_changes(&[
    upsert(expired),
    upsert(RouteSpec {
      hostname: "b.example.com".into(),
      ..spec.clone()
    }),
    upsert(RouteSpec {
      hostname: "c.example.com".into(),
      expires_at: None,
      ..spec
    }),
  ])
  .unwrap();
  assert_eq!(crate::share::expired(&w, now), vec!["a.example.com"]);

  // 24-3: 分享新字段校验（仅限临时分享、PIN 哈希格式、次数范围、与 sso/auth 互斥）。
  let mut bad = w.clone();
  bad.routes.get_mut("c.example.com").unwrap().spec.share_keep = true;
  assert!(
    bad
      .validate()
      .unwrap_err()
      .message
      .contains("只能用于临时分享")
  );
  let mut bad_hash = w.clone();
  bad_hash
    .routes
    .get_mut("b.example.com")
    .unwrap()
    .spec
    .share_pin_hash = Some("plain".into());
  assert!(
    bad_hash
      .validate()
      .unwrap_err()
      .message
      .contains("哈希格式无效")
  );
  let mut bad_uses = w.clone();
  bad_uses
    .routes
    .get_mut("b.example.com")
    .unwrap()
    .spec
    .share_max_uses = Some(0);
  assert!(
    bad_uses
      .validate()
      .unwrap_err()
      .message
      .contains("访问次数上限")
  );
  let pin_hash =
    wharf_api_types::share_pin::hash_pin("123456").unwrap();
  let mut conflict = w.clone();
  let b = &mut conflict.routes.get_mut("b.example.com").unwrap().spec;
  b.share_pin_hash = Some(pin_hash.clone());
  b.auth = true;
  assert!(
    conflict
      .validate()
      .unwrap_err()
      .message
      .contains("不能与门禁或基础认证同时开启")
  );
  let mut ok_pin = w.clone();
  let b = &mut ok_pin.routes.get_mut("b.example.com").unwrap().spec;
  b.share_pin_hash = Some(pin_hash);
  b.share_max_uses = Some(5);
  b.share_keep = true;
  ok_pin.validate().unwrap();
}

#[test]
fn failover_minutes_requires_backup_and_a_valid_range() {
  let mut world = World::default();
  for server in ["s1", "s2"] {
    world.servers.insert(
      server.into(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
  }
  for (name, server) in [("primary", "s1"), ("backup", "s2")] {
    world.gateways.insert(
      name.into(),
      GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy","server":server}),
        )
        .unwrap(),
        version: 1,
      },
    );
  }
  let host = "minutes.example.test";
  for (backup, minutes, valid) in [
    (Some("backup"), 0, false),
    (Some("backup"), 61, false),
    (None, 3, false),
    (Some("backup"), 2, true),
  ] {
    let spec = serde_json::from_value(json!({
        "hostname":host, "upstream":"127.0.0.1:8080", "gateway":"primary",
        "backup_gateway":backup, "failover_minutes":minutes
      })).unwrap();
    world.routes.insert(
      host.into(),
      RouteRow {
        spec,
        id: "rt_fixture".into(),
        version: 1,
      },
    );
    assert_eq!(
      world.validate().is_ok(),
      valid,
      "{backup:?} {minutes}"
    );
  }
}

#[test]
fn internal_route_checks() {
  let mut w = World::default();
  for server in ["s1", "s2"] {
    w.servers.insert(
      server.into(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
  }
  for (name, server) in [("edge", "s1"), ("backup", "s2")] {
    w.gateways.insert(
      name.into(),
      GatewayRow {
        spec: serde_json::from_value(
          serde_json::json!({"kind":"caddy", "server":server}),
        )
        .unwrap(),
        version: 1,
      },
    );
  }
  let valid: RouteSpec = serde_json::from_value(serde_json::json!({
      "hostname":"i.example.com", "gateway":"edge", "upstream":"127.0.0.1:8080", "internal":true
    })).unwrap();
  w.routes.insert(
    "i.example.com".into(),
    RouteRow {
      id: "r1".into(),
      spec: valid.clone(),
      version: 1,
    },
  );
  w.validate().unwrap();
  w.routes.get_mut("i.example.com").unwrap().spec.redirect =
    Some("https://example.com".into());
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 i.example.com：跳转不能设成只在内网访问"
  );
  w.routes.get_mut("i.example.com").unwrap().spec = valid.clone();
  w.gateways.get_mut("edge").unwrap().spec.kind =
    GatewayKind::CloudflareTunnel;
  w.gateways.get_mut("edge").unwrap().spec.account =
    Some("cf".into());
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 i.example.com：只在内网访问只支持 caddy 网关"
  );
  w.gateways.get_mut("edge").unwrap().spec.kind = GatewayKind::Caddy;
  w.gateways.get_mut("edge").unwrap().spec.account = None;
  w.routes
    .get_mut("i.example.com")
    .unwrap()
    .spec
    .backup_gateway = Some("backup".into());
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 i.example.com：只在内网访问的域名不能设备用入口"
  );
  w.routes.get_mut("i.example.com").unwrap().spec = valid;
  w.gateways.get_mut("edge").unwrap().spec.wildcard =
    vec!["i.example.com".into()];
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 i.example.com：它是入口 edge 泛域名证书的 zone 本身，不能设成只在内网访问"
  );
}

#[test]
fn wildcard_checks() {
  let mut w = sample();
  let spec: GatewaySpec = serde_json::from_value(
            serde_json::json!({"kind":"caddy", "server":"node1", "wildcard":["example.com"]}),
        )
        .unwrap();
  w.gateways
    .insert("edge".into(), GatewayRow { spec, version: 1 });
  w.validate().unwrap();
  let valid = w.gateways["edge"].spec.clone();
  {
    let spec = &mut w.gateways.get_mut("edge").unwrap().spec;
    spec.kind = GatewayKind::CloudflareTunnel;
    spec.account = Some("cf".into());
  }
  assert_eq!(
    w.validate().unwrap_err().message,
    "网关 edge：泛域名证书只适用于 caddy 网关"
  );
  w.gateways.get_mut("edge").unwrap().spec = GatewaySpec {
    tls: GatewayTls::Off,
    ..valid.clone()
  };
  assert_eq!(
    w.validate().unwrap_err().message,
    "入口 edge 只走 HTTP，不能开泛域名证书"
  );
  w.gateways.get_mut("edge").unwrap().spec = GatewaySpec {
    wildcard: vec!["*.example.com".into()],
    ..valid.clone()
  };
  assert_eq!(
    w.validate().unwrap_err().message,
    "入口 edge 的泛域名证书写 zone 本身，例如 example.com"
  );
  w.gateways.get_mut("edge").unwrap().spec = GatewaySpec {
    wildcard: vec!["example.com".into(), "example.com".into()],
    ..valid
  };
  assert_eq!(
    w.validate().unwrap_err().message,
    "入口 edge 的泛域名证书 example.com 写了两次"
  );
}

#[test]
fn redirect_target_uses_safe_characters() {
  assert_eq!(redirect_host("https://a.com"), Some("a.com"));
  assert_eq!(redirect_host("http://a.com:8080/blog"), Some("a.com"));
  for target in [
    "a.com",
    "https://a.com/",
    "https://a.com/?x=1",
    "https://a.com/#top",
    "https://a.com/{uri}",
    "https://a.com/a b",
    "https://a.com/\"x",
  ] {
    assert_eq!(redirect_host(target), None, "{target}");
  }
}

#[test]
fn route_guard_checks() {
  let mut w = sample();
  w.apply_changes(&[
    Change::UpsertGateway {
      name: "edge".into(),
      spec: serde_json::from_value(json!({
        "kind": "caddy", "server": "node1", "default": true
      }))
      .unwrap(),
    },
    Change::UpsertRoute {
      spec: serde_json::from_value(json!({
        "hostname": "a.example.com", "upstream": "127.0.0.1:80",
        "rate_limit": 10
      }))
      .unwrap(),
      basic_auth: None,
      sso_account: None,
    },
  ])
  .unwrap();
  w.validate().unwrap();
  w.routes.get_mut("a.example.com").unwrap().spec.redirect =
    Some("https://b.example.com".into());
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 a.example.com：跳转不能设置限速和拦截扫描"
  );
  w.routes.get_mut("a.example.com").unwrap().spec.redirect = None;
  w.gateways.get_mut("edge").unwrap().spec.kind =
    GatewayKind::CloudflareTunnel;
  w.gateways.get_mut("edge").unwrap().spec.account =
    Some("cf".into());
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 a.example.com：限速和拦截扫描只支持 caddy 网关"
  );
  w.gateways.get_mut("edge").unwrap().spec.kind = GatewayKind::Caddy;
  w.routes.get_mut("a.example.com").unwrap().spec.rate_limit =
    Some(9);
  assert_eq!(
    w.validate().unwrap_err().message,
    "路由 a.example.com 的限速要在每分钟 10 到 100000 次之间"
  );
}

#[test]
fn route_needs_gateway_and_port() {
  let mut w = sample();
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
    Change::UpsertRoute {
      spec: RouteSpec {
        hostname: "Who.EXAMPLE.com".into(),
        service: "who".into(),
        ..Default::default()
      },
      basic_auth: None,
      sso_account: None,
    },
  ])
  .unwrap();
  assert!(w.routes.contains_key("who.example.com"));
  let err = w.validate().unwrap_err();
  assert!(err.message.contains("默认网关"), "{}", err.message);
  w.apply_changes(&[Change::UpsertGateway {
    name: "edge".into(),
    spec: GatewaySpec {
      kind: GatewayKind::Caddy,
      server: "node1".into(),
      default: true,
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
    },
  }])
  .unwrap();
  w.validate().unwrap();
  // 直接指向地址：不需要服务，和服务二选一。
  let mut up = w.routes["who.example.com"].spec.clone();
  up.hostname = "core.example.com".into();
  up.service = String::new();
  up.upstream = Some("127.0.0.1:7700".into());
  w.apply_changes(&[Change::UpsertRoute {
    spec: up.clone(),
    basic_auth: None,
    sso_account: None,
  }])
  .unwrap();
  w.validate().unwrap();
  up.service = "who".into();
  w.apply_changes(&[Change::UpsertRoute {
    spec: up,
    basic_auth: None,
    sso_account: None,
  }])
  .unwrap();
  let err = w.validate().unwrap_err();
  assert!(err.message.contains("二选一"), "{}", err.message);
}
