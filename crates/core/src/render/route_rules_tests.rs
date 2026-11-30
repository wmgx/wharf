use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use wharf_api_types::spec::{
  GatewaySpec, GatewayTls, PathRedirect, RouteHeadersSpec,
};

use super::*;
use crate::{
  caddy_validate::check_caddyfile,
  render::{
    CaddyFill, Gate, Net, Site, SitePath, caddyfile_with_fill,
  },
  snapshot::gateway_render,
  world::{GatewayRow, RouteRow, ServerRow, ServiceRow, World},
};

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

#[test]
fn snapshot_path_strip_rewrite_redirects_and_default() {
  let gw: GatewaySpec =
    serde_json::from_value(json!({"kind": "caddy", "server": "s1"}))
      .unwrap();
  let site = Site {
    hostname: "app.example.test".into(),
    upstream: "127.0.0.1:8000".into(),
    default_path: Some("/ui/".into()),
    path_redirects: vec![
      PathRedirect {
        from: "/blog/*".into(),
        to: "/posts/*".into(),
        status: Some(302),
      },
      PathRedirect {
        from: "/.well-known/caldav".into(),
        to: "/remote.php/dav".into(),
        status: None,
      },
      PathRedirect {
        from: "/blog/keep".into(),
        to: "/keep".into(),
        status: Some(308),
      },
    ],
    paths: vec![
      SitePath {
        path: "/api/*".into(),
        upstream: "127.0.0.1:8001".into(),
        upstream_host: Some("api.origin.test:8080".into()),
        strip_prefix: true,
        rewrite: None,
      },
      SitePath {
        path: "/v1/*".into(),
        upstream: "127.0.0.1:8002".into(),
        upstream_host: None,
        strip_prefix: false,
        rewrite: Some("/openai/v1/*".into()),
      },
      SitePath {
        path: "/old".into(),
        upstream: "127.0.0.1:8003".into(),
        upstream_host: None,
        strip_prefix: false,
        rewrite: Some("/new".into()),
      },
      SitePath::simple("/api/v2/*", "127.0.0.1:8004"),
    ],
    ..Default::default()
  };
  let out = caddyfile_with_fill(
    "edge",
    &gw,
    &[site],
    &[],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  check_caddyfile(&out).unwrap();
  let expected = concat!(
    "app.example.test {\n",
    "\timport wharf_access\n",
    "\timport wharf_errors\n",
    "\thandle / {\n",
    "\t\tredir * /ui/ 302\n",
    "\t}\n",
    "\thandle /.well-known/caldav {\n",
    "\t\tredir * /remote.php/dav 301\n",
    "\t}\n",
    "\thandle /blog/keep {\n",
    "\t\tredir * /keep 308\n",
    "\t}\n",
    "\thandle /blog/* {\n",
    "\t\troute {\n",
    "\t\t\turi strip_prefix /blog\n",
    "\t\t\tredir * /posts{uri} 302\n",
    "\t\t}\n",
    "\t}\n",
    "\thandle /old {\n",
    "\t\trewrite * /new\n",
    "\t\treverse_proxy 127.0.0.1:8003 {\n",
    "\t\t\timport wharf_upstream\n",
    "\t\t}\n",
    "\t}\n",
    "\thandle /api/v2/* {\n",
    "\t\treverse_proxy 127.0.0.1:8004 {\n",
    "\t\t\timport wharf_upstream\n",
    "\t\t}\n",
    "\t}\n",
    "\thandle /api/* {\n",
    "\t\turi strip_prefix /api\n",
    "\t\treverse_proxy 127.0.0.1:8001 {\n",
    "\t\t\timport wharf_upstream\n",
    "\t\t\theader_up Host api.origin.test:8080\n",
    "\t\t}\n",
    "\t}\n",
    "\thandle /v1/* {\n",
    "\t\turi replace /v1/ /openai/v1/ 1\n",
    "\t\treverse_proxy 127.0.0.1:8002 {\n",
    "\t\t\timport wharf_upstream\n",
    "\t\t}\n",
    "\t}\n",
    "\treverse_proxy 127.0.0.1:8000 {\n",
    "\t\timport wharf_upstream\n",
    "\t}\n",
    "}\n",
  );
  assert_eq!(site_block(&out, "app.example.test"), expected);

  // 整域名跳转状态码：None / 301 保持 permanent，302/307/308 输出对应数字。
  for (status, token) in [
    (None, "permanent"),
    (Some(301), "permanent"),
    (Some(302), "302"),
    (Some(307), "307"),
    (Some(308), "308"),
  ] {
    let redir = Site {
      hostname: "go.example.test".into(),
      redirect: Some("https://new.example.test".into()),
      redirect_status: status,
      ..Default::default()
    };
    let out = caddyfile_with_fill(
      "edge",
      &gw,
      &[redir],
      &[],
      false,
      None,
      &[],
      CaddyFill::default(),
    );
    check_caddyfile(&out).unwrap();
    assert_eq!(
      site_block(&out, "go.example.test"),
      format!(
        "go.example.test {{\n\timport wharf_access\n\tredir https://new.example.test{{uri}} {token}\n}}\n"
      )
    );
  }
}

#[test]
fn snapshot_access_control_and_headers() {
  let gw: GatewaySpec =
    serde_json::from_value(json!({"kind": "caddy", "server": "s1"}))
      .unwrap();
  let site = Site {
    hostname: "app.example.test".into(),
    upstream: "127.0.0.1:8000".into(),
    allow_ips: vec!["100.64.0.0/10".into(), "203.0.113.5/32".into()],
    internal_paths: vec!["/admin/*".into()],
    internal_ranges: vec![
      "100.64.0.1/32".into(),
      "127.0.0.0/8".into(),
      "::1/128".into(),
    ],
    deny_paths: vec!["/v0/management/*".into()],
    deny_status: Some(403),
    allow_methods: vec![
      "GET".into(),
      "HEAD".into(),
      "OPTIONS".into(),
    ],
    allow_referers: vec![
      "blog.example.test".into(),
      "*.cdn.example.test".into(),
    ],
    security_headers: true,
    noindex: true,
    headers: RouteHeadersSpec {
      request_set: BTreeMap::from([("X-Env".into(), "prod".into())]),
      request_remove: BTreeSet::from(["X-Drop".into()]),
      response_set: BTreeMap::from([(
        "X-Custom".into(),
        "hi \"a\"".into(),
      )]),
      response_remove: BTreeSet::from(["Server".into()]),
    },
    gate: Some(Gate {
      public: false,
      site_endpoints: true,
      app_login: false,
      user_header: None,
      trusted: vec![],
      login: "https://core.example.test".into(),
      core: "http://127.0.0.1:7700".into(),
      skip_paths: vec![],
      takeover: None,
      share_mode: None,
    }),
    ..Default::default()
  };
  let out = caddyfile_with_fill(
    "edge",
    &gw,
    std::slice::from_ref(&site),
    &[],
    false,
    Some("pubkey"),
    &["203.0.113.0/24".into()],
    CaddyFill::default(),
  );
  check_caddyfile(&out).unwrap();
  assert!(out.contains("\torder respond before basic_auth\n"));
  let expected = concat!(
    "app.example.test {\n",
    "\timport wharf_access\n",
    "\timport wharf_errors\n",
    "\timport wharf_strip_forwarded\n",
    "\t@wharf_allow_ips not client_ip 100.64.0.0/10 203.0.113.5/32\n",
    "\trespond @wharf_allow_ips 403\n",
    "\t@wharf_internal_paths {\n",
    "\t\tpath /admin /admin/*\n",
    "\t\tnot client_ip 100.64.0.1/32 127.0.0.0/8 ::1/128\n",
    "\t}\n",
    "\trespond @wharf_internal_paths 403\n",
    "\t@wharf_deny_path path /v0/management /v0/management/*\n",
    "\trespond @wharf_deny_path 403\n",
    "\t@wharf_disallow_method {\n",
    "\t\tnot method GET HEAD OPTIONS\n",
    "\t\tnot path /_wharf/*\n",
    "\t}\n",
    "\theader @wharf_disallow_method Allow \"GET, HEAD, OPTIONS\"\n",
    "\trespond @wharf_disallow_method 405\n",
    "\t@wharf_bad_referer {\n",
    "\t\tnot path /_wharf/*\n",
    "\t\theader_regexp Referer \".+\"\n",
    "\t\tnot header_regexp Referer `^(?i)https?://(?:(?:[a-z0-9-]+\\.)+cdn\\.example\\.test|app\\.example\\.test|blog\\.example\\.test|core\\.example\\.test)(?::[0-9]+)?(?:/|$)`\n",
    "\t}\n",
    "\trespond @wharf_bad_referer 403\n",
    "\theader {\n",
    "\t\tStrict-Transport-Security \"max-age=31536000\"\n",
    "\t\tX-Frame-Options \"SAMEORIGIN\"\n",
    "\t\tX-Content-Type-Options \"nosniff\"\n",
    "\t\tReferrer-Policy \"strict-origin-when-cross-origin\"\n",
    "\t}\n",
    "\theader X-Robots-Tag \"noindex, nofollow\"\n",
    "\theader {\n",
    "\t\tX-Custom \"hi \\\"a\\\"\"\n",
    "\t\t-Server\n",
    "\t}\n",
    "\t@wharf_site path /_wharf/*\n",
    "\thandle @wharf_site {\n",
    "\t\turi replace /_wharf/ /gate/site/\n",
    "\t\treverse_proxy http://127.0.0.1:7700 {\n",
    "\t\t}\n",
    "\t}\n",
    "\twharf_sso {\n",
    "\t\tpublic_key pubkey\n",
    "\t\tcore http://127.0.0.1:7700\n",
    "\t\tlogin https://core.example.test\n",
    "\t}\n",
    "\treverse_proxy 127.0.0.1:8000 {\n",
    "\t\timport wharf_upstream\n",
    "\t\theader_up X-Env \"prod\"\n",
    "\t\theader_up -X-Drop\n",
    "\t}\n",
    "}\n",
  );
  assert_eq!(site_block(&out, "app.example.test"), expected);

  // 无 trusted_proxies、无 gate、关闭 TLS：改用 remote_ip、不输出 HSTS、不排除 /_wharf/*。
  let mut plain_gw = gw;
  plain_gw.tls = GatewayTls::Off;
  let mut plain_site = site;
  plain_site.gate = None;
  plain_site.allow_referers = vec!["blog.example.test".into()];
  plain_site.deny_status = None;
  plain_site.headers = RouteHeadersSpec::default();
  let out = caddyfile_with_fill(
    "edge",
    &plain_gw,
    &[plain_site],
    &[],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  check_caddyfile(&out).unwrap();
  let block = site_block(&out, "http://app.example.test");
  assert!(block.contains("not remote_ip 100.64.0.0/10"));
  assert!(block.contains("respond @wharf_deny_path 404"));
  assert!(block.contains(
    "\t@wharf_disallow_method not method GET HEAD OPTIONS\n"
  ));
  assert!(block.contains(
    "`^(?i)https?://(?:app\\.example\\.test|blog\\.example\\.test)(?::[0-9]+)?(?:/|$)`"
  ));
  assert!(!block.contains("Strict-Transport-Security"));
  assert!(!block.contains("/_wharf/*"));
}

#[test]
fn snapshot_error_pages_and_disabled() {
  let gw: GatewaySpec =
    serde_json::from_value(json!({"kind": "caddy", "server": "s1"}))
      .unwrap();
  let custom = Site {
    hostname: "app.example.test".into(),
    upstream: "127.0.0.1:8000".into(),
    paths: vec![SitePath::simple("/api/*", "127.0.0.1:8001")],
    error_page: Some("<p>down {err.status_code}</p>".into()),
    error_page_404: Some("<p>missing</p>".into()),
    ..Default::default()
  };
  let paused = Site {
    hostname: "paused.example.test".into(),
    upstream: "127.0.0.1:9000".into(),
    disabled: true,
    block_scanners: true,
    rate_limit: Some(60),
    error_page_404: Some("<p>ignored</p>".into()),
    ..Default::default()
  };
  let int_paused = Site {
    hostname: "int-paused.example.test".into(),
    upstream: "127.0.0.1:9001".into(),
    disabled: true,
    internal: true,
    internal_ranges: vec![
      "100.64.0.1/32".into(),
      "127.0.0.0/8".into(),
      "::1/128".into(),
    ],
    ..Default::default()
  };
  let out = caddyfile_with_fill(
    "edge",
    &gw,
    &[custom, paused, int_paused],
    &[],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  check_caddyfile(&out).unwrap();
  let snippet = err404_snippet_name("app.example.test");
  assert_ne!(snippet, err404_snippet_name("app-example.test"));
  assert!(out.contains(&format!(
    "\n({snippet}) {{\n\theader Content-Type \"text/html; charset=utf-8\"\n\trespond <<WHARF_ERROR_PAGE\n\t<p>missing</p>\n\tWHARF_ERROR_PAGE 404\n}}\n"
  )));
  assert!(out.contains(
    "\n(wharf_disabled) {\n\theader Cache-Control \"no-store\"\n"
  ));
  assert!(out.contains("域名已临时停用"));
  assert!(!out.contains("<p>ignored</p>"));
  assert!(!out.contains("order respond"));
  assert!(!out.contains("order rate_limit"));
  assert!(!out.contains("(wharf_scanners)"));

  let expected_custom = format!(
    concat!(
      "app.example.test {{\n",
      "\timport wharf_access\n",
      "\thandle_errors 502 503 504 {{\n",
      "\t\theader Content-Type \"text/html; charset=utf-8\"\n",
      "\t\trespond <<WHARF_ERROR_PAGE\n",
      "\t\t<p>down {{err.status_code}}</p>\n",
      "\t\tWHARF_ERROR_PAGE {{err.status_code}}\n",
      "\t}}\n",
      "\treverse_proxy /api/* 127.0.0.1:8001 {{\n",
      "\t\timport wharf_upstream\n",
      "\t\t@wharf_404 status 404\n",
      "\t\thandle_response @wharf_404 {{\n",
      "\t\t\timport {snippet}\n",
      "\t\t}}\n",
      "\t}}\n",
      "\treverse_proxy 127.0.0.1:8000 {{\n",
      "\t\timport wharf_upstream\n",
      "\t\t@wharf_404 status 404\n",
      "\t\thandle_response @wharf_404 {{\n",
      "\t\t\timport {snippet}\n",
      "\t\t}}\n",
      "\t}}\n",
      "}}\n",
    ),
    snippet = snippet
  );
  assert_eq!(site_block(&out, "app.example.test"), expected_custom);
  assert_eq!(
    site_block(&out, "paused.example.test"),
    "paused.example.test {\n\timport wharf_access\n\timport wharf_disabled\n}\n"
  );
  assert_eq!(
    site_block(&out, "int-paused.example.test"),
    "int-paused.example.test {\n\t@wharf_outside not remote_ip 100.64.0.1/32 127.0.0.0/8 ::1/128\n\tabort @wharf_outside\n\timport wharf_disabled\n}\n"
  );

  // Cloudflare 隧道停用渲染为 http_status:503。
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
    "paused.example.test".into(),
    RouteRow {
      id: "r1".into(),
      spec: serde_json::from_value(json!({
        "hostname": "paused.example.test",
        "service": "app",
        "gateway": "cf",
        "disabled": true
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
      hostname: Some("paused.example.test".into()),
      service: "http_status:503".into(),
      ..Default::default()
    }]
  );
  assert!(rendered.config.contains("\"http_status:503\""));
}
