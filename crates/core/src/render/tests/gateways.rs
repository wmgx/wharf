use super::*;

#[test]
fn gateway_limits_cover_connectors_and_frp_without_default_drift() {
  let mut spec: GatewaySpec =
    serde_json::from_str(r#"{"kind":"caddy","server":"s1"}"#)
      .unwrap();
  let yaml = gateway_compose("edge", &spec);
  assert!(!yaml.contains("mem_limit"));
  assert!(!yaml.contains("pids_limit"));
  assert!(
    !serde_json::to_value(&spec)
      .unwrap()
      .as_object()
      .unwrap()
      .contains_key("limits")
  );
  spec.limits = Some(wharf_api_types::spec::Limits {
    memory_mb: Some(96),
    cpu_milli: Some(250),
    pids: Some(64),
  });
  let limits = spec.limits.as_ref();
  for (service, yaml) in [
    ("caddy", gateway_compose("edge", &spec)),
    (
      "cloudflared",
      tunnel_compose(
        "edge",
        &GatewaySpec {
          kind: GatewayKind::CloudflareTunnel,
          ..spec.clone()
        },
        None,
      ),
    ),
    ("frps", frps_compose("wharf-link", "fixture-token", limits)),
    (
      "frpc",
      frpc_compose(
        "wharf-link-s1",
        ("203.0.113.1", 443),
        &[],
        ("fixture-token", "fixture-ca"),
        None,
        limits,
      ),
    ),
    (
      "frpc",
      frpc_render(
        "wharf-link-s1",
        ("203.0.113.1", 443),
        47401,
        &[],
        ("fixture-token", "fixture-ca"),
        None,
        limits,
      )
      .compose,
    ),
  ] {
    let doc: Value = serde_yaml_ng::from_str(&yaml).unwrap();
    let fields = &doc["services"][service];
    assert_eq!(fields["mem_limit"].as_str(), Some("96m"));
    assert_eq!(fields["cpus"].as_str(), Some("0.25"));
    assert_eq!(fields["pids_limit"].as_u64(), Some(64));
  }
}

#[test]
fn gateway_uses_fixed_default_image() {
  let spec = serde_json::from_value(serde_json::json!({
    "server": "s1", "kind": "caddy"
  }))
  .unwrap();
  assert!(
    gateway_compose("edge", &spec).contains(DEFAULT_CADDY_IMAGE)
  );
  assert!(!DEFAULT_CADDY_IMAGE.contains("latest"));
  assert!(!DEFAULT_CADDY_IMAGE.contains("sha-"));
}

#[test]
fn tunnel_compose_holds_only_a_token_placeholder() {
  let spec = GatewaySpec {
    kind: GatewayKind::CloudflareTunnel,
    server: "edge1".into(),
    default: false,
    http_port: None,
    https_port: None,
    email: None,
    image: None,
    tls: GatewayTls::Auto,
    account: Some("cf".into()),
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
  let out = tunnel_compose("cf", &spec, None);
  assert!(
    out.contains("TUNNEL_TOKEN: '[[WHARF_TUNNEL_TOKEN]]'"),
    "{out}"
  );
  assert!(out.contains("network_mode: host"));
  assert!(out.contains(DEFAULT_CLOUDFLARED_IMAGE));
  assert!(!out.contains("--protocol"));
  for (protocol, name) in [
    (wharf_api_types::spec::TunnelProtocol::Http2, "http2"),
    (wharf_api_types::spec::TunnelProtocol::Quic, "quic"),
  ] {
    let configured = GatewaySpec {
      tunnel_protocol: protocol,
      ..spec.clone()
    };
    let out = tunnel_compose("cf", &configured, None);
    let compose: Value = serde_yaml_ng::from_str(&out).unwrap();
    let command = compose["services"]["cloudflared"]["command"]
      .as_sequence()
      .unwrap();
    let args: Vec<_> =
      command.iter().filter_map(Value::as_str).collect();
    assert_eq!(
      args,
      ["tunnel", "--no-autoupdate", "--protocol", name, "run"]
    );
  }
}

#[test]
fn inputs_include_addresses_not_usage() {
  use wharf_api_types::agent::{AgentReport, Disk};
  use wharf_api_types::spec::{PrivateNetwork, ServerSettings};

  let addr = |ip: &str| PrivateAddr {
    ip: ip.into(),
    network: PrivateNetwork::Tailscale,
  };
  let fingerprint = |settings: ServerSettings,
                     report: AgentReport| {
    let servers = BTreeMap::from([(
      "home".to_string(),
      ServerRow {
        settings,
        version: 1,
      },
    )]);
    let agents = vec![crate::db::AgentRow {
      server: "home".into(),
      public_key: None,
      report: Some(report),
      last_seen: None,
    }];
    crate::db::inputs_fingerprint(
      &BTreeMap::new(),
      &BTreeMap::new(),
      &Net::derive(&servers, &agents).addresses(),
    )
  };

  let base = fingerprint(
    ServerSettings::default(),
    AgentReport {
      private_addr: Some(addr("100.64.0.1")),
      ..Default::default()
    },
  );
  // 磁盘用量这类高频上报值变了，指纹不变
  let usage = fingerprint(
    ServerSettings::default(),
    AgentReport {
      private_addr: Some(addr("100.64.0.1")),
      disk: Some(Disk {
        total: 100,
        free: 1,
      }),
      ..Default::default()
    },
  );
  assert_eq!(base, usage);
  // agent 上报的地址变了，指纹要变
  let moved = fingerprint(
    ServerSettings::default(),
    AgentReport {
      private_addr: Some(addr("100.64.0.2")),
      ..Default::default()
    },
  );
  assert_ne!(base, moved);
  // 服务器设置里的地址覆盖变了，指纹也要变
  let overridden = fingerprint(
    ServerSettings {
      private_addr: Some(addr("100.64.0.3")),
      ..Default::default()
    },
    AgentReport::default(),
  );
  assert_ne!(base, overridden);
}
