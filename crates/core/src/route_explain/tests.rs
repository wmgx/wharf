use std::collections::{BTreeMap, BTreeSet};

use axum::http::Method;
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  route_explain::{
    RouteExplainHeader, RouteExplainOutcomeKind, RouteExplainRequest,
    RouteExplainStatus,
  },
  spec::{GatewaySpec, PrivateAddr, PrivateNetwork, RouteSpec},
  view::{IpBanScopeKind, Perm},
};

use super::*;
use crate::{
  auth::Auth,
  ip_acl::{IpAclSnapshot, IpBanRule},
  render::Net,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow, World},
};

struct FailoverReset(&'static str);

impl Drop for FailoverReset {
  fn drop(&mut self) {
    crate::failover::set_active_for_test(self.0, false);
  }
}

pub(super) fn base_world() -> (World, Net) {
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.servers.insert(
    "s2".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  for (name, server, port) in [
    ("app", "s1", 20001u16),
    ("api", "s1", 20002u16),
    ("other", "s2", 20003u16),
  ] {
    world.services.insert(
      name.into(),
      ServiceRow {
        instance_id: format!("svc_{name}"),
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        spec: serde_json::from_value(json!({
          "server": server,
          "source": { "image": "nginx:stable" },
          "ports": [{ "name": "http", "container": 8080 }]
        }))
        .unwrap(),
        host_ports: BTreeMap::from([("http".into(), port)]),
        import: None,
        pins: Default::default(),
        commit: None,
        version: 1,
      },
    );
  }
  world.gateways.insert(
    "gw1".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "default": true
      }))
      .unwrap(),
      version: 1,
    },
  );
  world.gateways.insert(
    "gw2".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s2"
      }))
      .unwrap(),
      version: 1,
    },
  );
  let mut net = Net {
    gate_login: Some("https://core.example.test".into()),
    cloudflare_ips: vec!["173.245.48.0/20".into()],
    ..Default::default()
  };
  net.private.insert(
    "s1".into(),
    PrivateAddr {
      ip: "100.64.0.1".into(),
      network: PrivateNetwork::Tailscale,
    },
  );
  net.private.insert(
    "s2".into(),
    PrivateAddr {
      ip: "100.64.0.2".into(),
      network: PrivateNetwork::Tailscale,
    },
  );
  (world, net)
}

pub(super) fn add_route(world: &mut World, spec: RouteSpec) {
  let host = spec.hostname.clone();
  world.routes.insert(
    host.clone(),
    RouteRow {
      id: format!("r_{host}"),
      spec,
      version: 1,
    },
  );
}

pub(super) fn explain(
  world: &World,
  net: &Net,
  req: RouteExplainRequest,
) -> RouteExplainView {
  let parsed = parse_request(&req).unwrap();
  let key = find_route_key(world, &parsed.hostname).unwrap();
  explain_route(world, net, &key, &parsed, 1_700_000_000_000).unwrap()
}

pub(super) fn step_rules(view: &RouteExplainView) -> Vec<&str> {
  view.steps.iter().map(|s| s.rule.as_str()).collect()
}

#[test]
fn disabled_and_ban_precedence() {
  let (mut world, mut net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "paused.example.test",
      "service": "app",
      "disabled": true
    }))
    .unwrap(),
  );
  net.ip_acl = IpAclSnapshot {
    bans: vec![IpBanRule {
      cidr: "203.0.113.9/32".into(),
      scope_kind: IpBanScopeKind::Route,
      scope_target: "paused.example.test".into(),
      expires_at: None,
    }],
    leases: vec![],
  };

  let normal = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://paused.example.test/hello".into(),
      ip: Some("203.0.113.10".into()),
      ..Default::default()
    },
  );
  assert_eq!(
    normal.destination.kind,
    RouteExplainOutcomeKind::Respond
  );
  assert_eq!(normal.destination.http_status, Some(503));
  assert_eq!(
    step_rules(&normal),
    ["gateway_failover", "ip_ban", "disabled"]
  );

  let banned = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://paused.example.test/hello".into(),
      ip: Some("203.0.113.9".into()),
      ..Default::default()
    },
  );
  assert_eq!(banned.destination.kind, RouteExplainOutcomeKind::Abort);
  assert_eq!(step_rules(&banned), ["gateway_failover", "ip_ban"]);
}

#[test]
fn redirects_and_subpath_rewrites() {
  let (mut world, net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "go.example.test",
      "redirect": "https://target.example.test",
      "redirect_status": 308
    }))
    .unwrap(),
  );
  let redir = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://go.example.test/docs?secret=topsecret".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    redir.destination.kind,
    RouteExplainOutcomeKind::Redirect
  );
  assert_eq!(redir.destination.http_status, Some(308));
  assert_eq!(
    redir.destination.target.as_deref(),
    Some("https://target.example.test/docs")
  );
  assert!(redir.destination.preserves_query);
  assert!(
    !serde_json::to_string(&redir).unwrap().contains("topsecret")
  );

  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "app.example.test",
      "service": "app",
      "default_path": "/ui/",
      "path_redirects": [
        { "from": "/blog/*", "to": "/posts/*", "status": 302 }
      ],
      "paths": [
        { "path": "/api/*", "service": "api", "strip_prefix": true, "upstream_host": "api.internal.test" },
        { "path": "/v1/*", "service": "api", "rewrite": "/openai/v1/*" }
      ]
    }))
    .unwrap(),
  );

  let root = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://app.example.test/".into(),
      ..Default::default()
    },
  );
  assert_eq!(root.destination.http_status, Some(302));
  assert_eq!(root.destination.target.as_deref(), Some("/ui/"));

  let path_redir = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://app.example.test/blog/intro".into(),
      ..Default::default()
    },
  );
  assert_eq!(path_redir.destination.http_status, Some(302));
  assert_eq!(
    path_redir.destination.target.as_deref(),
    Some("/posts/intro")
  );

  let stripped = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://app.example.test/api/users".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    stripped.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );
  assert_eq!(stripped.destination.service.as_deref(), Some("api"));
  assert_eq!(
    stripped.destination.upstream_path.as_deref(),
    Some("/users")
  );
  assert_eq!(
    stripped.destination.upstream_host.as_deref(),
    Some("api.internal.test")
  );

  let rewritten = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://app.example.test/v1/chat".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    rewritten.destination.upstream_path.as_deref(),
    Some("/openai/v1/chat")
  );
}

#[test]
fn sso_gate_skip_trust_and_redacts_sensitive_headers() {
  let (mut world, net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "sso.example.test",
      "service": "app",
      "sso": {
        "mode": "gate",
        "trust_internal": true,
        "skip_paths": ["/health"]
      }
    }))
    .unwrap(),
  );

  let blocked_html = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://sso.example.test/dashboard".into(),
      ip: Some("203.0.113.5".into()),
      headers: vec![RouteExplainHeader {
        name: "Accept".into(),
        value: "text/html".into(),
      }],
      ..Default::default()
    },
  );
  assert_eq!(
    blocked_html.destination.kind,
    RouteExplainOutcomeKind::AuthRequired
  );
  assert_eq!(blocked_html.destination.http_status, Some(302));

  let skipped = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://sso.example.test/health".into(),
      ip: Some("203.0.113.5".into()),
      ..Default::default()
    },
  );
  assert_eq!(
    skipped.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );
  assert_eq!(skipped.steps[1].status, RouteExplainStatus::Miss);

  let trusted = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://sso.example.test/dashboard".into(),
      ip: Some("100.64.0.1".into()),
      ..Default::default()
    },
  );
  assert_eq!(
    trusted.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );

  let with_cookie = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://sso.example.test/dashboard?token=super_secret_q"
        .into(),
      ip: Some("203.0.113.5".into()),
      headers: vec![
        RouteExplainHeader {
          name: "Cookie".into(),
          value: "wharf_gate=super_secret_cookie".into(),
        },
        RouteExplainHeader {
          name: "Authorization".into(),
          value: "Bearer super_secret_bearer".into(),
        },
      ],
      ..Default::default()
    },
  );
  assert!(with_cookie.has_unknown);
  assert_eq!(
    with_cookie.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );
  let raw_json = serde_json::to_string(&with_cookie).unwrap();
  for secret in [
    "super_secret_q",
    "super_secret_cookie",
    "super_secret_bearer",
  ] {
    assert!(!raw_json.contains(secret), "响应泄露敏感值 {secret}");
  }
  assert!(with_cookie.request.has_query);
  assert!(
    with_cookie
      .request
      .header_names
      .iter()
      .any(|h| h.eq_ignore_ascii_case("cookie"))
  );
}

#[test]
fn gateway_failover_and_upstream_backups() {
  let host = "failover-explain.example.test";
  let _guard = FailoverReset(host);
  let (mut world, net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": host,
      "upstream": "127.0.0.1:8001",
      "upstream_backups": ["127.0.0.1:8002"],
      "gateway": "gw1",
      "backup_gateway": "gw2",
      "failover_minutes": 3
    }))
    .unwrap(),
  );

  let on_primary = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{host}/"),
      ..Default::default()
    },
  );
  assert_eq!(on_primary.gateway.as_deref(), Some("gw1"));
  assert!(!on_primary.failover.as_ref().unwrap().on_backup);
  assert_eq!(
    on_primary.destination.backup_upstreams,
    vec!["127.0.0.1:8002"]
  );

  crate::failover::set_active_for_test(host, true);
  let on_backup = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{host}/"),
      ..Default::default()
    },
  );
  assert_eq!(on_backup.gateway.as_deref(), Some("gw2"));
  assert!(on_backup.failover.as_ref().unwrap().on_backup);
  assert!(on_backup.conclusion.contains("备用入口 gw2"));
}

#[test]
fn rate_limit_and_custom_caddy_mark_unknown() {
  let (mut world, net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "custom.example.test",
      "service": "app",
      "rate_limit": 60,
      "caddy": "@blk path /x\nrespond @blk 403"
    }))
    .unwrap(),
  );
  let view = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://custom.example.test/ok".into(),
      ..Default::default()
    },
  );
  assert!(view.has_unknown);
  assert!(view.steps.iter().any(|s| {
    s.rule == "rate_limit" && s.status == RouteExplainStatus::Unknown
  }));
  assert!(view.steps.iter().any(|s| {
    s.rule == "custom_caddy"
      && s.status == RouteExplainStatus::Unknown
      && s.fields.contains(&"caddy".to_string())
  }));
}

#[test]
fn scope_audit_and_tunnel_boundaries() {
  let (mut world, _net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "app.example.test",
      "service": "app"
    }))
    .unwrap(),
  );
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "other.example.test",
      "service": "other"
    }))
    .unwrap(),
  );
  let scoped = Auth {
    name: "scoped".into(),
    perms: BTreeSet::from([Perm::Read]),
    expires_at: None,
    allowed_from: vec![],
    services: Some(BTreeSet::from(["app".into()])),
    human: false,
  };
  assert!(crate::token_scope::check_service_scope(
    scoped.services.as_ref().unwrap(),
    &Method::POST,
    "/api/routes/explain",
  ));
  assert!(
    crate::token_scope::require_route_by_host(
      &scoped,
      &world,
      "app.example.test"
    )
    .is_ok()
  );
  assert_eq!(
    crate::token_scope::require_route_by_host(
      &scoped,
      &world,
      "other.example.test"
    )
    .unwrap_err()
    .code,
    ErrorCode::Forbidden
  );
  assert!(!crate::audit::should_record(
    &Method::POST,
    "/api/routes/explain"
  ));

  let gw: GatewaySpec = serde_json::from_value(json!({
    "kind": "cloudflare_tunnel",
    "server": "s1"
  }))
  .unwrap();
  world.gateways.insert(
    "cf".into(),
    GatewayRow {
      spec: gw,
      version: 1,
    },
  );
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "cf.example.test",
      "gateway": "cf",
      "service": "app",
      "paths": [{ "path": "/api/*", "service": "api" }]
    }))
    .unwrap(),
  );
  let cf_view = explain(
    &world,
    &Net::default(),
    RouteExplainRequest {
      url: "https://cf.example.test/api/v1".into(),
      ..Default::default()
    },
  );
  assert_eq!(cf_view.gateway_kind, "cloudflare_tunnel");
  assert_eq!(cf_view.destination.service.as_deref(), Some("api"));
  assert_eq!(
    step_rules(&cf_view),
    ["gateway_failover", "path_routes"]
  );
}
