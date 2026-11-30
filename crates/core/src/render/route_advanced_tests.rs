use std::collections::BTreeMap;

use serde_json::json;
use wharf_api_types::{
  spec::{
    GatewaySpec, RouteCorsSpec, RouteProfile, UpstreamProtocol,
    UpstreamRetrySpec,
  },
  view::{AllowLeaseTargetKind, IpBanScopeKind},
};

use crate::{
  caddy_validate::check_caddyfile,
  ip_acl::{AllowLeaseRule, IpAclSnapshot, IpBanRule},
  render::{
    CaddyFill, Layer4Render, Net, Site, caddy_image_supports_24_2,
    caddyfile_with_fill, caddyfile_with_layer4,
  },
  snapshot::gateway_render,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow, World},
};

fn caddy_gw() -> GatewaySpec {
  serde_json::from_value(json!({"kind": "caddy", "server": "s1"}))
    .unwrap()
}

fn site_block<'a>(caddyfile: &'a str, header: &str) -> &'a str {
  let needle = format!("\n{header} {{\n");
  let start = caddyfile
    .find(&needle)
    .unwrap_or_else(|| panic!("找不到站点块 {header}"))
    + 1;
  let rest = &caddyfile[start..];
  let end = rest.find("\n}\n").map(|i| i + 3).unwrap_or(rest.len());
  &rest[..end]
}

fn render_sites(
  sites: &[Site],
  trusted_proxies: &[String],
) -> String {
  let out = caddyfile_with_fill(
    "edge",
    &caddy_gw(),
    sites,
    &[],
    false,
    None,
    trusted_proxies,
    CaddyFill::default(),
  );
  check_caddyfile(&out).unwrap();
  out
}

#[test]
fn upstream_protocol_and_tls_insecure_render() {
  let sites = vec![
    Site {
      hostname: "tls.example.test".into(),
      upstream: "10.0.0.10:8443".into(),
      upstream_protocol: Some(UpstreamProtocol::Https),
      upstream_tls_insecure: true,
      ..Default::default()
    },
    Site {
      hostname: "h2c.example.test".into(),
      upstream: "10.0.0.11:8080".into(),
      upstream_protocol: Some(UpstreamProtocol::H2c),
      ..Default::default()
    },
    Site {
      hostname: "grpc.example.test".into(),
      upstream: "10.0.0.12:50051".into(),
      upstream_protocol: Some(UpstreamProtocol::Grpc),
      ..Default::default()
    },
    Site {
      hostname: "grpcs.example.test".into(),
      upstream: "10.0.0.13:50052".into(),
      upstream_protocol: Some(UpstreamProtocol::Grpcs),
      upstream_tls_insecure: true,
      ..Default::default()
    },
  ];
  let out = render_sites(&sites, &[]);

  let tls_blk = site_block(&out, "tls.example.test");
  assert!(tls_blk.contains("\t\ttransport http {\n\t\t\ttls\n\t\t\ttls_insecure_skip_verify\n\t\t}\n"));
  assert!(!tls_blk.contains("flush_interval -1"));

  let h2c_blk = site_block(&out, "h2c.example.test");
  assert!(
    h2c_blk.contains(
      "\t\ttransport http {\n\t\t\tversions h2c 2\n\t\t}\n"
    )
  );

  let grpc_blk = site_block(&out, "grpc.example.test");
  assert!(grpc_blk.contains("\t\tflush_interval -1\n"));
  assert!(
    grpc_blk.contains(
      "\t\ttransport http {\n\t\t\tversions h2c 2\n\t\t}\n"
    )
  );

  let grpcs_blk = site_block(&out, "grpcs.example.test");
  assert!(grpcs_blk.contains("\t\tflush_interval -1\n"));
  assert!(grpcs_blk.contains(
    "\t\ttransport http {\n\t\t\tversions 2\n\t\t\ttls\n\t\t\ttls_insecure_skip_verify\n\t\t}\n"
  ));
}

#[test]
fn upstream_backups_failover_render() {
  let site = Site {
    hostname: "ha.example.test".into(),
    upstream: "10.0.0.1:8080".into(),
    upstream_backups: vec![
      "10.0.0.2:8080".into(),
      "10.0.0.3:8080".into(),
    ],
    ..Default::default()
  };
  let out = render_sites(&[site], &[]);
  let blk = site_block(&out, "ha.example.test");
  assert!(blk.contains(
    "\treverse_proxy 10.0.0.1:8080 10.0.0.2:8080 10.0.0.3:8080 {\n"
  ));
  assert!(blk.contains("\t\timport wharf_upstream\n"));
  assert!(
    blk.contains("\t\tlb_retry_match method GET HEAD OPTIONS\n")
  );
  assert!(blk.contains("\t\tlb_policy first\n"));
  assert!(blk.contains("\t\tfail_duration 30s\n"));
  assert!(blk.contains("\t\tmax_fails 2\n"));
  assert!(blk.contains("\t\tunhealthy_status 502 503 504\n"));
}

#[test]
fn upstream_retry_and_idempotency_render() {
  let sites = vec![
    Site {
      hostname: "off.example.test".into(),
      upstream: "127.0.0.1:8001".into(),
      upstream_retry: Some(UpstreamRetrySpec {
        duration_secs: Some(0),
        ..Default::default()
      }),
      ..Default::default()
    },
    Site {
      hostname: "safe.example.test".into(),
      upstream: "127.0.0.1:8002".into(),
      upstream_retry: Some(UpstreamRetrySpec {
        duration_secs: Some(12),
        interval_ms: Some(500),
        retries: Some(3),
        non_idempotent: false,
      }),
      ..Default::default()
    },
    Site {
      hostname: "all.example.test".into(),
      upstream: "127.0.0.1:8003".into(),
      upstream_retry: Some(UpstreamRetrySpec {
        duration_secs: Some(6),
        interval_ms: None,
        retries: None,
        non_idempotent: true,
      }),
      ..Default::default()
    },
  ];
  let out = render_sites(&sites, &[]);

  let off_blk = site_block(&out, "off.example.test");
  assert!(!off_blk.contains("import wharf_upstream"));
  assert!(!off_blk.contains("lb_try_duration"));

  let safe_blk = site_block(&out, "safe.example.test");
  assert!(!safe_blk.contains("import wharf_upstream"));
  assert!(safe_blk.contains("\t\tlb_try_duration 12s\n"));
  assert!(safe_blk.contains("\t\tlb_try_interval 500ms\n"));
  assert!(safe_blk.contains("\t\tlb_retries 3\n"));
  assert!(
    safe_blk.contains("\t\tlb_retry_match method GET HEAD OPTIONS\n")
  );

  let all_blk = site_block(&out, "all.example.test");
  assert!(all_blk.contains(
    "\t\tlb_retry_match method GET HEAD OPTIONS PUT DELETE POST PATCH\n"
  ));
}

#[test]
fn max_in_flight_render_and_image_guard() {
  let site = Site {
    hostname: "busy.example.test".into(),
    upstream: "127.0.0.1:8000".into(),
    max_in_flight: Some(16),
    ..Default::default()
  };
  let out = render_sites(&[site], &[]);
  assert!(
    out.contains("\torder wharf_inflight before reverse_proxy\n")
  );
  let blk = site_block(&out, "busy.example.test");
  assert!(blk.contains("\twharf_inflight 16 2s\n"));

  assert!(!caddy_image_supports_24_2(None));
  assert!(caddy_image_supports_24_2(Some("custom/caddy:latest")));
  assert!(caddy_image_supports_24_2(Some(
    "ghcr.io/lht-dev/wharf-caddy:2.11.9-12"
  )));
  assert!(caddy_image_supports_24_2(Some(
    "ghcr.io/lht-dev/wharf-caddy:2.12.0-1"
  )));
  assert!(!caddy_image_supports_24_2(Some(
    "ghcr.io/lht-dev/wharf-caddy:2.11.9-11"
  )));
  assert!(!caddy_image_supports_24_2(Some(
    "ghcr.io/lht-dev/wharf-caddy:2.10.2-9"
  )));
}

#[test]
fn profiles_and_body_timeout_render() {
  let sites = vec![
    Site {
      hostname: "stream.example.test".into(),
      upstream: "127.0.0.1:8001".into(),
      profile: Some(RouteProfile::Stream),
      ..Default::default()
    },
    Site {
      hostname: "ws.example.test".into(),
      upstream: "127.0.0.1:8002".into(),
      profile: Some(RouteProfile::LongConn),
      ..Default::default()
    },
    Site {
      hostname: "upload.example.test".into(),
      upstream: "127.0.0.1:8003".into(),
      profile: Some(RouteProfile::LargeUpload),
      ..Default::default()
    },
    Site {
      hostname: "override.example.test".into(),
      upstream: "127.0.0.1:8004".into(),
      upstream_protocol: Some(UpstreamProtocol::Https),
      profile: Some(RouteProfile::LargeUpload),
      max_body_mb: Some(500),
      upstream_timeout_secs: Some(90),
      ..Default::default()
    },
  ];
  let out = render_sites(&sites, &[]);

  let s_blk = site_block(&out, "stream.example.test");
  assert!(s_blk.contains("\t\tflush_interval -1\n"));
  assert!(s_blk.contains("\t\t\tresponse_header_timeout 600s\n"));
  assert!(s_blk.contains("\t\t\tread_timeout 600s\n"));
  assert!(s_blk.contains("\t\t\twrite_timeout 600s\n"));

  let ws_blk = site_block(&out, "ws.example.test");
  assert!(ws_blk.contains("\t\tflush_interval -1\n"));
  assert!(ws_blk.contains("\t\t\tread_timeout 1800s\n"));
  assert!(ws_blk.contains("\t\t\twrite_timeout 1800s\n"));

  let up_blk = site_block(&out, "upload.example.test");
  assert!(
    up_blk.contains("\trequest_body {\n\t\tmax_size 2048MB\n\t}\n")
  );
  assert!(up_blk.contains("\t\t\tread_timeout 1800s\n"));

  let ov_blk = site_block(&out, "override.example.test");
  assert!(
    ov_blk.contains("\trequest_body {\n\t\tmax_size 500MB\n\t}\n")
  );
  // 协议与超时必须合并在单个 transport http 块中。
  assert_eq!(ov_blk.matches("transport http {").count(), 1);
  assert!(ov_blk.contains(
    "\t\ttransport http {\n\t\t\ttls\n\t\t\tresponse_header_timeout 90s\n\t\t\tread_timeout 90s\n\t\t\twrite_timeout 90s\n\t\t}\n"
  ));
}

#[test]
fn compress_skips_stream_and_grpc() {
  let sites = vec![
    Site {
      hostname: "web.example.test".into(),
      upstream: "127.0.0.1:8001".into(),
      compress: true,
      ..Default::default()
    },
    Site {
      hostname: "ai.example.test".into(),
      upstream: "127.0.0.1:8002".into(),
      compress: true,
      profile: Some(RouteProfile::Stream),
      ..Default::default()
    },
    Site {
      hostname: "rpc.example.test".into(),
      upstream: "127.0.0.1:8003".into(),
      compress: true,
      upstream_protocol: Some(UpstreamProtocol::Grpc),
      ..Default::default()
    },
  ];
  let out = render_sites(&sites, &[]);
  assert!(
    site_block(&out, "web.example.test")
      .contains("\tencode zstd gzip\n")
  );
  assert!(
    !site_block(&out, "ai.example.test").contains("encode zstd gzip")
  );
  assert!(
    !site_block(&out, "rpc.example.test")
      .contains("encode zstd gzip")
  );
}

#[test]
fn cache_static_render() {
  let site = Site {
    hostname: "assets.example.test".into(),
    upstream: "127.0.0.1:8000".into(),
    cache_static: true,
    ..Default::default()
  };
  let out = render_sites(&[site], &[]);
  let blk = site_block(&out, "assets.example.test");
  assert!(blk.contains("\t@wharf_static {\n"));
  assert!(blk.contains("*.js *.css"));
  assert!(blk.contains(
    "\theader @wharf_static ?Cache-Control \"public, max-age=604800\"\n"
  ));
}

#[test]
fn mask_5xx_preserves_internal_render() {
  let site = Site {
    hostname: "api.example.test".into(),
    upstream: "127.0.0.1:8000".into(),
    mask_5xx: true,
    internal_ranges: vec![
      "10.66.0.0/16".into(),
      "127.0.0.0/8".into(),
    ],
    ..Default::default()
  };
  let out = render_sites(std::slice::from_ref(&site), &[]);
  assert!(out.contains("\n(wharf_mask_5xx) {\n"));
  let blk = site_block(&out, "api.example.test");
  assert!(blk.contains("\t\t@wharf_5xx status 5xx\n"));
  assert!(blk.contains(
    "\t\t\t@wharf_mask_internal remote_ip 10.66.0.0/16 127.0.0.0/8\n"
  ));
  assert!(blk.contains("\t\t\thandle @wharf_mask_internal {\n\t\t\t\tcopy_response\n\t\t\t}\n"));
  assert!(blk.contains(
    "\t\t\thandle {\n\t\t\t\timport wharf_mask_5xx\n\t\t\t}\n"
  ));

  let proxied = render_sites(&[site], &["10.0.0.0/8".into()]);
  assert!(site_block(&proxied, "api.example.test").contains(
    "@wharf_mask_internal client_ip 10.66.0.0/16 127.0.0.0/8"
  ));
}

#[test]
fn well_known_and_cors_render() {
  let mut wk = BTreeMap::new();
  wk.insert("atproto-did".into(), "did:plc:example123".into());
  wk.insert(
    "apple-app-site-association".into(),
    r#"{"applinks":{"details":[]}}"#.into(),
  );
  let sites = vec![
    Site {
      hostname: "open.example.test".into(),
      upstream: "127.0.0.1:8001".into(),
      well_known: wk,
      cors: Some(RouteCorsSpec {
        origins: vec!["*".into()],
        ..Default::default()
      }),
      ..Default::default()
    },
    Site {
      hostname: "cred.example.test".into(),
      upstream: "127.0.0.1:8002".into(),
      cors: Some(RouteCorsSpec {
        origins: vec![
          "https://app.example.test".into(),
          "https://admin.example.test".into(),
        ],
        methods: vec!["GET".into(), "POST".into()],
        headers: vec!["Authorization".into(), "X-Custom".into()],
        credentials: true,
        max_age: Some(1200),
      }),
      ..Default::default()
    },
  ];
  let out = render_sites(&sites, &[]);
  assert!(out.contains("\torder respond before basic_auth\n"));

  let open_blk = site_block(&out, "open.example.test");
  assert!(
    open_blk.contains("path /.well-known/apple-app-site-association")
  );
  assert!(
    open_blk
      .contains("Content-Type \"application/json; charset=utf-8\"")
  );
  assert!(open_blk.contains("path /.well-known/atproto-did"));
  assert!(
    open_blk.contains("Content-Type \"text/plain; charset=utf-8\"")
  );
  assert!(open_blk.contains("Access-Control-Allow-Origin \"*\""));
  assert!(open_blk.contains("respond @wharf_cors_preflight 204"));

  let cred_blk = site_block(&out, "cred.example.test");
  assert!(cred_blk.contains(
    "header_regexp Origin `^(?:https://app\\.example\\.test|https://admin\\.example\\.test)$`"
  ));
  assert!(
    cred_blk.contains("Access-Control-Allow-Credentials \"true\"")
  );
  assert!(cred_blk.contains("+Vary \"Origin\""));
  assert!(cred_blk.contains("Access-Control-Max-Age \"1200\""));
}

#[test]
fn offline_route_caddy_and_tunnel_render() {
  let sites = vec![
    Site {
      hostname: "gone.example.test".into(),
      offline: true,
      ..Default::default()
    },
    Site {
      hostname: "custom-gone.example.test".into(),
      offline: true,
      offline_page: Some("<h1>已迁移</h1>".into()),
      ..Default::default()
    },
  ];
  let out = render_sites(&sites, &[]);
  assert!(out.contains("\n(wharf_offline) {\n"));
  assert!(out.contains("WHARF_ERROR_PAGE 410"));
  let gone_blk = site_block(&out, "gone.example.test");
  assert!(gone_blk.contains("\timport wharf_offline\n"));
  assert!(!gone_blk.contains("reverse_proxy"));
  let custom_blk = site_block(&out, "custom-gone.example.test");
  assert!(custom_blk.contains("\t<h1>已迁移</h1>\n"));
  assert!(custom_blk.contains("\tWHARF_ERROR_PAGE 410\n"));

  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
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
  world.routes.insert(
    "gone.example.test".into(),
    RouteRow {
      id: "r1".into(),
      spec: serde_json::from_value(json!({
        "hostname": "gone.example.test",
        "gateway": "cf",
        "offline": true
      }))
      .unwrap(),
      version: 1,
    },
  );
  let rendered =
    gateway_render(&world, &Net::default(), "cf").unwrap();
  assert_eq!(
    rendered.tunnel_rules,
    vec![wharf_providers::TunnelRule {
      hostname: Some("gone.example.test".into()),
      service: "http_status:410".into(),
      ..Default::default()
    }]
  );
}

#[test]
fn wildcard_route_dns_and_caddy_render() {
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.services.insert(
    "minio".into(),
    ServiceRow {
      instance_id: "svc_minio".into(),
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      spec: serde_json::from_value(json!({
        "server": "s1",
        "source": {"image": "minio/minio:latest"},
        "ports": [{"name": "http", "container": 9000}]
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
        "wildcard": ["s3.example.test"]
      }))
      .unwrap(),
      version: 1,
    },
  );
  world.routes.insert(
    "*.s3.example.test".into(),
    RouteRow {
      id: "r_wild".into(),
      spec: serde_json::from_value(json!({
        "hostname": "*.s3.example.test",
        "service": "minio",
        "rate_limit": 120
      }))
      .unwrap(),
      version: 1,
    },
  );
  let rendered =
    gateway_render(&world, &Net::default(), "edge").unwrap();
  check_caddyfile(&rendered.config).unwrap();
  assert!(rendered.needs_acme_dns);
  // 与 gateway.wildcard 同名时不得输出重复的 `*.s3.example.test` 占位块。
  assert_eq!(
    rendered.config.matches("\n*.s3.example.test {\n").count(),
    1
  );
  let blk = site_block(&rendered.config, "*.s3.example.test");
  assert!(blk.contains("dns acmedns"));
  assert!(blk.contains("zone wharf___s3_example_test"));
  assert!(blk.contains("reverse_proxy 127.0.0.1:20001"));
  assert!(!blk.contains("\tabort\n"));
}

#[test]
fn dynamic_ip_acl_http_and_layer4_render() {
  let mut world = World::default();
  for srv in ["s1", "home", "ghost"] {
    world.servers.insert(
      srv.into(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
  }
  world.gateways.insert(
    "edge".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "default": true,
        "layer4": [
          {
            "listen": 5432,
            "upstream": "127.0.0.1:5432",
            "allow_ips": ["@server:home"]
          },
          {
            "listen": 6379,
            "upstream": "127.0.0.1:6379",
            "allow_ips": ["@server:ghost"]
          }
        ]
      }))
      .unwrap(),
      version: 1,
    },
  );
  world.routes.insert(
    "admin.example.test".into(),
    RouteRow {
      id: "r1".into(),
      spec: serde_json::from_value(json!({
        "hostname": "admin.example.test",
        "upstream": "127.0.0.1:8080",
        "allow_ips": ["@server:home"]
      }))
      .unwrap(),
      version: 1,
    },
  );
  world.routes.insert(
    "closed.example.test".into(),
    RouteRow {
      id: "r2".into(),
      spec: serde_json::from_value(json!({
        "hostname": "closed.example.test",
        "upstream": "127.0.0.1:8081",
        "allow_ips": ["@server:ghost"]
      }))
      .unwrap(),
      version: 1,
    },
  );

  let mut net = Net::default();
  net.public_ip.insert("home".into(), "198.51.100.10".into());
  net.ip_acl = IpAclSnapshot {
    bans: vec![
      IpBanRule {
        cidr: "192.0.2.5/32".into(),
        scope_kind: IpBanScopeKind::Global,
        scope_target: String::new(),
        expires_at: None,
      },
      IpBanRule {
        cidr: "198.51.100.20/32".into(),
        scope_kind: IpBanScopeKind::Route,
        scope_target: "admin.example.test".into(),
        expires_at: None,
      },
    ],
    leases: vec![
      AllowLeaseRule {
        cidr: "203.0.113.9/32".into(),
        target_kind: AllowLeaseTargetKind::Route,
        target_key: "admin.example.test".into(),
        expires_at: 9_999_999_999_000,
      },
      AllowLeaseRule {
        cidr: "203.0.113.10/32".into(),
        target_kind: AllowLeaseTargetKind::Layer4,
        target_key: "edge:5432".into(),
        expires_at: 9_999_999_999_000,
      },
    ],
  };

  let rendered = gateway_render(&world, &net, "edge").unwrap();
  check_caddyfile(&rendered.config).unwrap();
  assert!(rendered.config.contains("\torder abort first\n"));

  let admin_blk = site_block(&rendered.config, "admin.example.test");
  assert!(
    admin_blk
      .contains("@wharf_ban remote_ip 192.0.2.5/32 198.51.100.20/32")
  );
  assert!(admin_blk.contains("\tabort @wharf_ban\n"));
  assert!(admin_blk.contains(
    "@wharf_allow_ips not remote_ip 198.51.100.10/32 203.0.113.9/32"
  ));

  // 未解析出公网 IP 的 `@server:ghost` 必须 fail-closed（直接拒绝全部）。
  let closed_blk =
    site_block(&rendered.config, "closed.example.test");
  assert!(closed_blk.contains("\trespond 403\n"));

  // Layer4：5432 含封禁 + 解析后的白名单与租约；6379 解析为空 fail-closed。
  assert!(rendered.config.contains(
    "\t\t:5432 {\n\t\t\t@wharf_ban remote_ip 192.0.2.5/32\n\t\t\troute @wharf_ban {\n\t\t\t\tclose\n\t\t\t}\n\t\t\t@wharf_allow remote_ip 198.51.100.10/32 203.0.113.10/32\n\t\t\troute @wharf_allow {\n\t\t\t\tproxy 127.0.0.1:5432\n\t\t\t}\n\t\t\troute {\n\t\t\t\tclose\n\t\t\t}\n\t\t}\n"
  ));
  assert!(rendered.config.contains(
    "\t\t:6379 {\n\t\t\t@wharf_ban remote_ip 192.0.2.5/32\n\t\t\troute @wharf_ban {\n\t\t\t\tclose\n\t\t\t}\n\t\t\troute {\n\t\t\t\tclose\n\t\t\t}\n\t\t}\n"
  ));

  // 直接用 caddyfile_with_layer4 校验纯 L4 无 ACL 时零漂移。
  let plain = caddyfile_with_layer4(
    "edge",
    &caddy_gw(),
    &[],
    &[Layer4Render {
      udp: false,
      listen: 5432,
      upstream: "127.0.0.1:5432".into(),
      ..Default::default()
    }],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  check_caddyfile(&plain).unwrap();
  assert!(plain.contains(
    "\t\t:5432 {\n\t\t\troute {\n\t\t\t\tproxy 127.0.0.1:5432\n\t\t\t}\n\t\t}\n"
  ));
}

#[test]
fn layer4_tls_and_proxy_protocol_preserve_source_checks() {
  use wharf_api_types::spec::ProxyProtocol;
  let rendered = caddyfile_with_layer4(
    "edge",
    &caddy_gw(),
    &[],
    &[Layer4Render {
      listen: 853,
      tls_host: Some("dns.example.test".into()),
      proxy_protocol: Some(ProxyProtocol::V2),
      upstream: "127.0.0.1:20000".into(),
      allow_ips_configured: true,
      allow_ips: vec!["203.0.113.1/32".into()],
      banned_ips: vec!["203.0.113.2/32".into()],
      ..Default::default()
    }],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  check_caddyfile(&rendered).unwrap();
  assert!(rendered.contains("@wharf_allow {\n\t\t\t\tremote_ip 203.0.113.1/32\n\t\t\t\ttls sni dns.example.test"));
  assert!(rendered.contains("route @wharf_allow {\n\t\t\t\ttls\n\t\t\t\tproxy 127.0.0.1:20000 {\n\t\t\t\t\tproxy_protocol v2"));
  assert!(
    rendered.find("route @wharf_ban").unwrap()
      < rendered.find("route @wharf_allow").unwrap()
  );
  assert_eq!(rendered.matches("proxy 127.0.0.1:20000").count(), 1);
}
