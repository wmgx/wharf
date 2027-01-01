//! 把 `route explain` 推演顺序与 `render.rs` 真实渲染出的 Caddyfile 指令执行顺序绑定。

use std::{cmp::Reverse, collections::BTreeMap};

use serde_json::json;
use wharf_api_types::{
  route_explain::{
    RouteExplainHeader, RouteExplainOutcomeKind, RouteExplainRequest,
  },
  view::IpBanScopeKind,
};

use super::{
  routing::caddy_sort_key,
  tests::{add_route, base_world, explain},
};
use crate::{
  ip_acl::{IpAclSnapshot, IpBanRule},
  render::BasicAuth,
  snapshot::gateway_render,
};

fn parse_rendered_caddy_order(
  caddyfile: &str,
  host: &str,
) -> Vec<&'static str> {
  let mut order = vec![
    "header",
    "request_body",
    "redir",
    "rewrite",
    "uri",
    "basic_auth",
    "encode",
    "handle",
    "route",
    "respond",
    "reverse_proxy",
    "abort",
    "log_append",
  ];
  let lines: Vec<&str> = caddyfile.lines().collect();
  let mut idx = 0;
  let mut in_global = false;
  let mut depth = 0usize;
  while idx < lines.len() {
    let trimmed = lines[idx].trim();
    if !in_global && trimmed == "{" {
      in_global = true;
      depth = 1;
      idx += 1;
      continue;
    }
    if in_global {
      if depth == 1
        && let Some(rest) = trimmed.strip_prefix("order ")
      {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if let [name, "first"] = parts.as_slice() {
          order.retain(|&d| d != *name);
          order.insert(0, *name);
        } else if let [name, "before", target] = parts.as_slice() {
          order.retain(|&d| d != *name);
          if let Some(pos) = order.iter().position(|&d| d == *target)
          {
            order.insert(pos, *name);
          }
        }
      }
      if trimmed.ends_with('{') {
        depth += 1;
      } else if trimmed == "}" {
        depth -= 1;
        if depth == 0 {
          break;
        }
      }
    }
    idx += 1;
  }

  let site_header = format!("{host} {{");
  let start = lines
    .iter()
    .position(|l| l.trim() == site_header)
    .unwrap_or_else(|| panic!("找不到站点块 {host}"));
  let mut named_single_paths: BTreeMap<&str, &str> = BTreeMap::new();
  let mut found: Vec<(&str, &'static str, Option<&str>, usize)> =
    Vec::new();
  let mut site_depth = 1usize;
  let mut heredoc_end: Option<&str> = None;
  let mut i = start + 1;
  while i < lines.len() && site_depth > 0 {
    let trimmed = lines[i].trim();
    if let Some(marker) = heredoc_end {
      if trimmed.starts_with(marker) {
        heredoc_end = None;
      }
      i += 1;
      continue;
    }
    if trimmed.contains("<<WHARF_ERROR_PAGE") {
      heredoc_end = Some("WHARF_ERROR_PAGE");
      if site_depth == 1
        && trimmed.starts_with("respond <<WHARF_ERROR_PAGE")
      {
        found.push(("respond", "offline", None, i));
      }
      i += 1;
      continue;
    }
    if trimmed.contains("<<WHARF_WELL_KNOWN") {
      heredoc_end = Some("WHARF_WELL_KNOWN");
      if site_depth == 1 && trimmed.starts_with("respond @wharf_wk_")
      {
        found.push(("respond", "well_known", None, i));
      }
      i += 1;
      continue;
    }
    if site_depth == 1 {
      if trimmed.starts_with('@') {
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if let [name, "path", single] = parts.as_slice() {
          named_single_paths.insert(*name, *single);
        }
      }
      let item = match trimmed {
        "abort" | "abort @wharf_non_cf" => {
          Some(("abort", "cf_origin_only", None))
        }
        "abort @wharf_core_outside" => {
          Some(("abort", "core_mesh_only", None))
        }
        "abort @wharf_ban" => Some(("abort", "ip_ban", None)),
        "abort @wharf_expired" => {
          Some(("abort", "share_expired", None))
        }
        "abort @wharf_outside" => {
          Some(("abort", "internal_only", None))
        }
        "import wharf_disabled" => {
          Some(("respond", "disabled", None))
        }
        "import wharf_offline" => Some(("respond", "offline", None)),
        "respond 403" | "respond @wharf_allow_ips 403" => {
          Some(("respond", "allow_ips", None))
        }
        "respond @wharf_internal_paths 403" => {
          Some(("respond", "internal_paths", None))
        }
        "respond @wharf_disallow_method 405" => {
          Some(("respond", "allow_methods", None))
        }
        "respond @wharf_bad_referer 403" => {
          Some(("respond", "allow_referers", None))
        }
        "respond @wharf_cors_preflight 204" => {
          Some(("respond", "cors", None))
        }
        "import wharf_scanners" => {
          Some(("respond", "block_scanners", None))
        }
        "rate_limit {" => Some(("rate_limit", "rate_limit", None)),
        "wharf_sso {" => Some(("wharf_sso", "sso_gate", None)),
        "wharf_bearer {" => {
          Some(("wharf_bearer", "oidc_bearer", None))
        }
        "basic_auth {" => Some(("basic_auth", "basic_auth", None)),
        "handle @wharf_site {" => Some((
          "handle",
          "gate_site_endpoints",
          named_single_paths.get("@wharf_site").copied(),
        )),
        "handle / {" => Some(("handle", "default_path", Some("/"))),
        s if s.starts_with("redir ") => {
          Some(("redir", "site_redirect", None))
        }
        s if s.starts_with("respond @wharf_deny_path ") => {
          Some(("respond", "deny_paths", None))
        }
        s if s.starts_with("wharf_inflight ") => {
          Some(("wharf_inflight", "max_in_flight", None))
        }
        s if s.starts_with("reverse_proxy /") => {
          let single = s.split_whitespace().nth(1);
          Some(("reverse_proxy", "path_routes", single))
        }
        s if s.starts_with("reverse_proxy ") => {
          Some(("reverse_proxy", "primary_upstream", None))
        }
        s if s.starts_with("handle ") && s.ends_with('{') => {
          let matcher = s
            .strip_prefix("handle ")
            .and_then(|rest| rest.strip_suffix('{'))
            .map(str::trim);
          let single = matcher.and_then(|m| {
            if m.starts_with('/') {
              Some(m)
            } else {
              named_single_paths.get(m).copied()
            }
          });
          let mut sub_depth = 1usize;
          let mut j = i + 1;
          let mut kind = None;
          while j < lines.len() && sub_depth > 0 {
            let sub = lines[j].trim();
            if sub.starts_with("redir ") {
              kind = Some(("handle", "path_redirects", single));
            } else if sub.starts_with("reverse_proxy ")
              && kind.is_none()
            {
              kind = Some(("handle", "path_routes", single));
            }
            if sub.ends_with('{') {
              sub_depth += 1;
            } else if sub == "}" {
              sub_depth -= 1;
            }
            j += 1;
          }
          kind
        }
        _ => None,
      };
      if let Some((dir, rule, single_path)) = item {
        found.push((dir, rule, single_path, i));
      }
    }
    if trimmed.ends_with('{') {
      site_depth += 1;
    } else if trimmed == "}" {
      site_depth -= 1;
    }
    i += 1;
  }

  found.sort_by_key(|(dir, _, single_path, line)| {
    let rank =
      order.iter().position(|&d| d == *dir).unwrap_or(order.len());
    let path_rank = match single_path {
      Some(p) => (0u8, caddy_sort_key(p)),
      None => (1u8, (Reverse(0usize), false)),
    };
    (rank, path_rank, *line)
  });
  let mut rules = Vec::new();
  for (_, rule, _, _) in found {
    if rules.last() != Some(&rule) {
      rules.push(rule);
    }
  }
  rules
}

#[test]
fn explain_order_matches_rendered_caddyfile_order() {
  let (mut world, mut net) = base_world();
  let host = "full.example.test";
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": host,
      "service": "app",
      "cf_origin_only": true,
      "expires_at": 1_900_000_000_000i64,
      "allow_ips": ["173.245.48.0/20"],
      "internal_paths": ["/internal/*"],
      "deny_paths": ["/secret/*"],
      "allow_methods": ["GET", "POST"],
      "allow_referers": ["ok.example.test"],
      "well_known": { "probe": "ok" },
      "cors": { "origins": ["https://ok.example.test"] },
      "block_scanners": true,
      "rate_limit": 120,
      "sso": { "mode": "login", "skip_paths": ["/public"] },
      "oidc_bearer": { "clients": { "cli": "API_KEY" }, "passthrough": true },
      "auth": true,
      "default_path": "/ui/",
      "path_redirects": [{ "from": "/old/*", "to": "/new/*" }],
      "paths": [{ "path": "/api/*", "service": "api", "strip_prefix": true }],
      "max_in_flight": 16
    }))
    .unwrap(),
  );
  net.basic_auth.insert(
    crate::render::route_auth_secret(host),
    BasicAuth {
      user: "u".into(),
      hash:
        "$2a$14$xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
          .into(),
    },
  );
  net.ip_acl = IpAclSnapshot {
    bans: vec![IpBanRule {
      cidr: "198.51.100.7/32".into(),
      scope_kind: IpBanScopeKind::Route,
      scope_target: host.into(),
      expires_at: None,
    }],
    leases: vec![],
  };

  let rendered = gateway_render(&world, &net, "gw1").unwrap();
  let rendered_order =
    parse_rendered_caddy_order(&rendered.config, host);

  let view = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{host}/public/page"),
      method: Some("GET".into()),
      ip: Some("173.245.48.10".into()),
      headers: vec![
        RouteExplainHeader {
          name: "Authorization".into(),
          value: "Basic dTpw".into(),
        },
        RouteExplainHeader {
          name: "x-api-key".into(),
          value: "sk-opaque".into(),
        },
      ],
    },
  );
  let explained_order: Vec<&str> = view
    .steps
    .iter()
    .filter(|s| s.rule != "gateway_failover")
    .map(|s| s.rule.as_str())
    .collect();
  assert_eq!(explained_order, rendered_order);

  // 非 handle 模式：wharf_inflight 位于裸 reverse_proxy 之前。
  let plain_host = "plain.example.test";
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": plain_host,
      "service": "app",
      "paths": [{ "path": "/api/*", "service": "api" }],
      "max_in_flight": 8
    }))
    .unwrap(),
  );
  let rendered2 = gateway_render(&world, &net, "gw1").unwrap();
  let rendered_plain =
    parse_rendered_caddy_order(&rendered2.config, plain_host);
  let view_plain = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{plain_host}/home"),
      ..Default::default()
    },
  );
  let explained_plain: Vec<&str> = view_plain
    .steps
    .iter()
    .filter(|s| s.rule != "gateway_failover")
    .map(|s| s.rule.as_str())
    .collect();
  assert_eq!(explained_plain, rendered_plain);
  assert_eq!(
    explained_plain,
    ["max_in_flight", "path_routes", "primary_upstream"]
  );

  // 停用态顺序绑定（cf_origin_only -> ip_ban -> internal_only -> disabled）。
  let dis_host = "dis.example.test";
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": dis_host,
      "service": "app",
      "cf_origin_only": true,
      "internal": true,
      "disabled": true
    }))
    .unwrap(),
  );
  net.ip_acl.bans.push(IpBanRule {
    cidr: "198.51.100.8/32".into(),
    scope_kind: IpBanScopeKind::Route,
    scope_target: dis_host.into(),
    expires_at: None,
  });
  let rendered3 = gateway_render(&world, &net, "gw1").unwrap();
  let rendered_dis =
    parse_rendered_caddy_order(&rendered3.config, dis_host);
  let view_dis_no_ip = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{dis_host}/"),
      ..Default::default()
    },
  );
  let explained_dis: Vec<&str> = view_dis_no_ip
    .steps
    .iter()
    .filter(|s| s.rule != "gateway_failover")
    .map(|s| s.rule.as_str())
    .collect();
  assert_eq!(explained_dis, rendered_dis);
}

#[test]
fn cross_length_handles_match_caddy_sort_routes() {
  let (mut world, net) = base_world();
  let cross_host = "cross.example.test";
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": cross_host,
      "service": "app",
      "default_path": "/ui/",
      "path_redirects": [
        { "from": "/api/*", "to": "/v2/*" }
      ],
      "paths": [
        { "path": "/api/v1/*", "service": "api", "strip_prefix": true }
      ]
    }))
    .unwrap(),
  );
  let catchall_host = "catchall.example.test";
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": catchall_host,
      "service": "app",
      "default_path": "/ui/",
      "paths": [
        { "path": "/*", "service": "api" }
      ]
    }))
    .unwrap(),
  );

  let rendered = gateway_render(&world, &net, "gw1").unwrap();
  let rendered_cross =
    parse_rendered_caddy_order(&rendered.config, cross_host);
  assert_eq!(
    rendered_cross,
    [
      "path_routes",
      "path_redirects",
      "default_path",
      "primary_upstream"
    ]
  );

  // 未命中任何 handle 时，步骤顺序与 Caddy sortRoutes 完全一致。
  let miss_view = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{cross_host}/home"),
      ..Default::default()
    },
  );
  let miss_order: Vec<&str> = miss_view
    .steps
    .iter()
    .filter(|s| s.rule != "gateway_failover")
    .map(|s| s.rule.as_str())
    .collect();
  assert_eq!(miss_order, rendered_cross);

  // /api/v1/*（长 9）排在 /api/*（长 6）前，实际转发上游而非 301 跳转。
  let api_v1 = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{cross_host}/api/v1/users"),
      ..Default::default()
    },
  );
  assert_eq!(
    api_v1.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );
  assert_eq!(api_v1.destination.service.as_deref(), Some("api"));
  assert_eq!(
    api_v1.destination.upstream_path.as_deref(),
    Some("/users")
  );
  assert_eq!(
    api_v1
      .steps
      .iter()
      .filter(|s| s.rule != "gateway_failover")
      .map(|s| s.rule.as_str())
      .collect::<Vec<_>>(),
    ["path_routes"]
  );

  // /api/v2/users 跳过 /api/v1/* 后命中 /api/* 跳转。
  let api_v2 = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{cross_host}/api/v2/users"),
      ..Default::default()
    },
  );
  assert_eq!(
    api_v2.destination.kind,
    RouteExplainOutcomeKind::Redirect
  );
  assert_eq!(api_v2.destination.http_status, Some(301));
  assert_eq!(
    api_v2.destination.target.as_deref(),
    Some("/v2/v2/users")
  );

  // 前缀相同时精确路径 / 排在 /* 前，访问根路径应 302 跳转。
  let rendered_catchall =
    parse_rendered_caddy_order(&rendered.config, catchall_host);
  assert_eq!(
    rendered_catchall,
    ["default_path", "path_routes", "primary_upstream"]
  );
  let root = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: format!("https://{catchall_host}/"),
      ..Default::default()
    },
  );
  assert_eq!(
    root.destination.kind,
    RouteExplainOutcomeKind::Redirect
  );
  assert_eq!(root.destination.target.as_deref(), Some("/ui/"));
}
