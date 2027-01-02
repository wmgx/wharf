//! 审查返工回归测试：逐条覆盖必须修 1～4 与建议修 1～2。

use serde_json::json;
use wharf_api_types::{
  route_explain::{
    RouteExplainHeader, RouteExplainOutcomeKind, RouteExplainRequest,
    RouteExplainStatus,
  },
  spec::GatewaySpec,
};

use super::{
  parse_request,
  tests::{add_route, base_world, explain},
};
use crate::{snapshot::gateway_render, world::GatewayRow};

/// 必须修 1：`Render` 模式下 `gate_login` 以 `https://` 开头但 `Url::parse` 失败时，
/// 错误对象不得额外附带 `hint`（保持重构前逐字段等价）。
#[test]
fn render_invalid_gate_login_url_keeps_no_hint() {
  let (mut world, mut net) = base_world();
  net.gate_login = Some("https://bad host".into());

  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "sso-bad.example.test",
      "service": "app",
      "sso": { "mode": "gate" }
    }))
    .unwrap(),
  );
  let sso_err = gateway_render(&world, &net, "gw1").err().unwrap();
  assert_eq!(sso_err.message, "控制面还没有公网域名，开不了门禁");
  assert!(
    sso_err.hint.is_none(),
    "Url::parse 失败的 sso Render 报错不应附带 hint"
  );

  // 对比：Explain 模式仍可正常降级推演，不中断。
  let view = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://sso-bad.example.test/dashboard".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    view.destination.kind,
    RouteExplainOutcomeKind::AuthRequired
  );

  // oidc_bearer 同样在 Url::parse 失败时保持无 hint，缺失时保留 hint。
  world.routes.remove("sso-bad.example.test");
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "bearer-bad.example.test",
      "service": "app",
      "oidc_bearer": { "clients": { "cli": "API_KEY" } }
    }))
    .unwrap(),
  );
  let bearer_err = gateway_render(&world, &net, "gw1").err().unwrap();
  assert_eq!(
    bearer_err.message,
    "控制面还没有公网 HTTPS 域名，开不了 API 令牌代换"
  );
  assert!(
    bearer_err.hint.is_none(),
    "Url::parse 失败的 oidc_bearer Render 报错不应附带 hint"
  );

  net.gate_login = None;
  let missing_err =
    gateway_render(&world, &net, "gw1").err().unwrap();
  assert!(missing_err.hint.is_some());
}

/// 必须修 2：Caddy `MatchPath` 大小写不敏感/双斜杠/非 `%2F` 解码、
/// `core_mesh_only` 原始 `{http.request.uri}` 匹配，以及畸形编码标 `unknown`。
#[test]
fn caddy_path_semantics_raw_uri_and_malformed_encoding() {
  let (mut world, mut net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "path.example.test",
      "service": "app",
      "deny_paths": ["/admin/*"],
      "block_scanners": true,
      "well_known": { "probe": "ok" },
      "default_path": "/ui/"
    }))
    .unwrap(),
  );

  // 大小写不同、双斜杠、非 %2F 百分号编码均应命中 deny_paths 404。
  for url in [
    "https://path.example.test/ADMIN/x",
    "https://path.example.test//admin/x",
    "https://path.example.test/%61dmin/x",
  ] {
    let v = explain(
      &world,
      &net,
      RouteExplainRequest {
        url: url.into(),
        ..Default::default()
      },
    );
    assert_eq!(
      v.destination.kind,
      RouteExplainOutcomeKind::Respond,
      "{url}"
    );
    assert_eq!(v.destination.http_status, Some(404), "{url}");
    assert_eq!(
      v.steps.last().map(|s| s.rule.as_str()),
      Some("deny_paths"),
      "{url}"
    );
  }

  // %2F 不被当作真实路径分隔符，不误判命中 /admin/*。
  let encoded_slash = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://path.example.test/%2Fadmin/x".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    encoded_slash.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );

  // 扫描拦截与 well_known / default_path 同样大小写不敏感与清洗 //。
  let scanner = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://path.example.test/WP-LOGIN.PHP".into(),
      ..Default::default()
    },
  );
  assert_eq!(scanner.destination.http_status, Some(404));
  assert_eq!(
    scanner.steps.last().map(|s| s.rule.as_str()),
    Some("block_scanners")
  );

  let wk = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://path.example.test/.WELL-KNOWN/PROBE".into(),
      ..Default::default()
    },
  );
  assert_eq!(wk.destination.http_status, Some(200));
  assert_eq!(
    wk.steps.last().map(|s| s.rule.as_str()),
    Some("well_known")
  );

  let root_double_slash = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://path.example.test//".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    root_double_slash.destination.kind,
    RouteExplainOutcomeKind::Redirect
  );
  assert_eq!(root_double_slash.destination.http_status, Some(302));

  // 畸形百分号编码必须标 unknown，不能误判放行。
  let malformed = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://path.example.test/%ZZ/admin".into(),
      ..Default::default()
    },
  );
  assert!(malformed.has_unknown);
  assert!(malformed.steps.iter().any(|s| {
    s.rule == "deny_paths" && s.status == RouteExplainStatus::Unknown
  }));

  // core_mesh_only 匹配原始 {http.request.uri}，/a/../healthz 不会被折叠放行。
  net.core_server = Some("s1".into());
  net.core_listener = Some((7700, false));
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "core.example.test",
      "upstream": "127.0.0.1:7700",
      "core_mesh_only": true
    }))
    .unwrap(),
  );
  let raw_ok = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://core.example.test/healthz".into(),
      ip: Some("203.0.113.10".into()),
      ..Default::default()
    },
  );
  assert_eq!(
    raw_ok.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );

  let dotdot = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://core.example.test/a/../healthz".into(),
      ip: Some("203.0.113.10".into()),
      ..Default::default()
    },
  );
  assert_eq!(dotdot.destination.kind, RouteExplainOutcomeKind::Abort);
  assert_eq!(
    dotdot.steps.last().map(|s| s.rule.as_str()),
    Some("core_mesh_only")
  );
}

/// 必须修 4：`wharf_takeover` Cookie 名、`public + takeover` 下 `/_wharf/native` 直接响应、
/// 以及 `public + takeover` 命中时仍放行 `skip_paths` 与 `trust_internal`。
#[test]
fn sso_takeover_cookie_and_public_branches() {
  let (mut world, net) = base_world();
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "tk.example.test",
      "service": "app",
      "sso": {
        "mode": "login",
        "public": true,
        "trust_internal": true,
        "skip_paths": ["/login/bypass"],
        "login": {
          "entry": "/app",
          "takeover": {
            "paths": ["/login"]
          }
        }
      }
    }))
    .unwrap(),
  );

  // (a) 携带真实插件写入的 wharf_takeover=1 时不触发 302 接管跳转。
  let with_takeover_cookie = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://tk.example.test/login".into(),
      ip: Some("203.0.113.5".into()),
      headers: vec![
        RouteExplainHeader {
          name: "Accept".into(),
          value: "text/html".into(),
        },
        RouteExplainHeader {
          name: "Cookie".into(),
          value: "wharf_takeover=1".into(),
        },
      ],
      ..Default::default()
    },
  );
  assert_eq!(
    with_takeover_cookie.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );

  // (b1) public + takeover 的 /_wharf/native 合法 GET 由 wharf_sso 直接 302（不转 /gate/site/native，且不回显查询参数）。
  let native_ok = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://tk.example.test/_wharf/native?rd=/login?secret=keepout"
        .into(),
      ip: Some("203.0.113.5".into()),
      ..Default::default()
    },
  );
  assert_eq!(
    native_ok.destination.kind,
    RouteExplainOutcomeKind::Redirect
  );
  assert_eq!(native_ok.destination.http_status, Some(302));
  assert_eq!(native_ok.destination.target.as_deref(), Some("/login"));
  assert!(native_ok.destination.preserves_query);
  assert_eq!(
    native_ok.steps.last().map(|s| s.rule.as_str()),
    Some("sso_gate")
  );
  assert!(
    !serde_json::to_string(&native_ok)
      .unwrap()
      .contains("keepout")
  );

  // (b2) /_wharf/native 的 rd 越界或非 GET 直接返回 400。
  let native_bad_rd = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://tk.example.test/_wharf/native?rd=/other".into(),
      ip: Some("203.0.113.5".into()),
      ..Default::default()
    },
  );
  assert_eq!(
    native_bad_rd.destination.kind,
    RouteExplainOutcomeKind::Respond
  );
  assert_eq!(native_bad_rd.destination.http_status, Some(400));

  let native_post = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://tk.example.test/_wharf/native?rd=/login".into(),
      method: Some("POST".into()),
      ip: Some("203.0.113.5".into()),
      ..Default::default()
    },
  );
  assert_eq!(native_post.destination.http_status, Some(400));

  // (b3) public + takeover 同时命中 skip_paths 时放行。
  let skip_hit = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://tk.example.test/login/bypass".into(),
      ip: Some("203.0.113.5".into()),
      headers: vec![RouteExplainHeader {
        name: "Accept".into(),
        value: "text/html".into(),
      }],
      ..Default::default()
    },
  );
  assert_eq!(
    skip_hit.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );

  // (b4) public + takeover 同时命中 trust_internal 时放行。
  let trust_hit = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://tk.example.test/login".into(),
      ip: Some("100.64.0.1".into()),
      headers: vec![RouteExplainHeader {
        name: "Accept".into(),
        value: "text/html".into(),
      }],
      ..Default::default()
    },
  );
  assert_eq!(
    trust_hit.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );
}

/// 建议修 1 与 2：非法 URL 脱敏 userinfo；`tls=off` 拒绝显式 `https://`；提前终止不展示 `compress`。
#[test]
fn userinfo_redaction_tls_off_and_early_return_compress() {
  let err = parse_request(&RouteExplainRequest {
    url: "https://alice:topsecret@bad host/x?token=hidden".into(),
    ..Default::default()
  })
  .unwrap_err();
  for secret in ["alice", "topsecret", "hidden"] {
    assert!(
      !err.message.contains(secret),
      "非法 URL 报错泄露 {secret}: {}",
      err.message
    );
  }

  let (mut world, net) = base_world();
  let http_gw: GatewaySpec = serde_json::from_value(json!({
    "kind": "caddy",
    "server": "s1",
    "tls": "off"
  }))
  .unwrap();
  world.gateways.insert(
    "gw_http".into(),
    GatewayRow {
      spec: http_gw,
      version: 1,
    },
  );
  add_route(
    &mut world,
    serde_json::from_value(json!({
      "hostname": "http-only.example.test",
      "gateway": "gw_http",
      "service": "app",
      "deny_paths": ["/blocked"],
      "compress": true
    }))
    .unwrap(),
  );

  let https_req = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "https://http-only.example.test/ok".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    https_req.destination.kind,
    RouteExplainOutcomeKind::Abort
  );
  assert_eq!(
    https_req.steps.last().map(|s| s.rule.as_str()),
    Some("tls_disabled")
  );

  let blocked = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "http://http-only.example.test/blocked".into(),
      ..Default::default()
    },
  );
  assert_eq!(blocked.destination.http_status, Some(404));
  assert!(
    !blocked.modifiers.iter().any(|m| m.rule == "compress"),
    "respond 提前返回时不应展示 encode 压缩修饰项"
  );

  let proxied = explain(
    &world,
    &net,
    RouteExplainRequest {
      url: "http://http-only.example.test/ok".into(),
      ..Default::default()
    },
  );
  assert_eq!(
    proxied.destination.kind,
    RouteExplainOutcomeKind::Upstream
  );
  assert!(proxied.modifiers.iter().any(|m| m.rule == "compress"));
}
