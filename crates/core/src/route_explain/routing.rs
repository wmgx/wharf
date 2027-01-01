//! 子路径跳转与重写、并发上限、主备上游与 Cloudflare 隧道推演。

use std::cmp::Reverse;

use regex::Regex;
use wharf_api_types::{
  route_explain::{
    RouteExplainDestination, RouteExplainFailover,
    RouteExplainModifier, RouteExplainOutcomeKind,
    RouteExplainStatus, RouteExplainStep, RouteExplainView,
  },
  spec::{
    PathRedirect, PathRoute, RouteSpec, TunnelOriginSpec,
    UpstreamProtocol,
  },
};

use crate::{
  link::Choice,
  render::{SitePath, route_rules},
};

use super::{
  EvalCtx, finalize_view, redirect_dest, respond_dest, step_hit,
  step_miss, step_unknown,
};

enum HandleRule<'a> {
  GateSiteEndpoints {
    fields: Vec<&'static str>,
    core: &'a str,
  },
  DefaultPath(&'a str),
  PathRedirect(&'a PathRedirect),
  PathRoute(&'a SitePath),
}

/// Caddy `sortRoutes` 的单路径顺序：去掉末尾 `*` 后长的在前，同长时精确路径先于通配。
pub(super) fn caddy_sort_key(path: &str) -> (Reverse<usize>, bool) {
  let trimmed = path.strip_suffix('*').unwrap_or(path);
  (Reverse(trimmed.len()), trimmed.len() != path.len())
}

struct HandleCandidate<'a> {
  match_path: &'a str,
  rule: HandleRule<'a>,
}

fn push_handle_non_hit(
  steps: &mut Vec<RouteExplainStep>,
  step: RouteExplainStep,
) {
  if steps.last().is_some_and(|prev| {
    prev.rule == step.rule && prev.status == step.status
  }) {
    return;
  }
  steps.push(step);
}

fn push_handle_hit(
  steps: &mut Vec<RouteExplainStep>,
  step: RouteExplainStep,
) {
  if steps.last().is_some_and(|prev| {
    prev.rule == step.rule && prev.status == RouteExplainStatus::Miss
  }) {
    steps.pop();
  }
  steps.push(step);
}

pub(super) fn eval_routing_phase(
  ctx: &EvalCtx<'_>,
  steps: &mut Vec<RouteExplainStep>,
) -> RouteExplainDestination {
  let site = &ctx.built.site;
  let req = ctx.req;
  let uses_handle = route_rules::uses_handle_paths(site);

  // 12.1 顶层 handle 阶段：按 Caddy `sortRoutes`（去掉末尾 * 的路径长度降序、同长保 Caddyfile 源码序）互斥求首个命中。
  let mut handles: Vec<HandleCandidate<'_>> = Vec::new();
  if let Some(gate) = &site.gate
    && gate.site_endpoints
  {
    let fields: Vec<&'static str> = if gate.share_mode.is_some() {
      let mut f = Vec::new();
      if ctx.route.share_pin_hash.is_some() {
        f.push("share_pin_hash");
      }
      if ctx.route.share_max_uses.is_some() {
        f.push("share_max_uses");
      }
      f
    } else {
      vec!["sso"]
    };
    handles.push(HandleCandidate {
      match_path: "/_wharf/*",
      rule: HandleRule::GateSiteEndpoints {
        fields,
        core: &gate.core,
      },
    });
  }
  if let Some(target) = &site.default_path {
    handles.push(HandleCandidate {
      match_path: "/",
      rule: HandleRule::DefaultPath(target),
    });
  }
  for rule in route_rules::sorted_path_redirects(site) {
    handles.push(HandleCandidate {
      match_path: &rule.from,
      rule: HandleRule::PathRedirect(rule),
    });
  }
  if uses_handle {
    for p in route_rules::sorted_site_paths(site) {
      handles.push(HandleCandidate {
        match_path: &p.path,
        rule: HandleRule::PathRoute(p),
      });
    }
  }
  handles.sort_by_key(|h| caddy_sort_key(h.match_path));

  for cand in handles {
    if let Some(caddy_path) = req.caddy_path.as_deref() {
      if route_rules::caddy_path_matches(cand.match_path, caddy_path)
      {
        match cand.rule {
          HandleRule::GateSiteEndpoints { fields, core } => {
            let rewritten =
              caddy_path.replacen("/_wharf/", "/gate/site/", 1);
            let core_label =
              if core.is_empty() { "<控制面>" } else { core };
            push_handle_hit(
              steps,
              step_hit(
                "gate_site_endpoints",
                "门禁站点内部路径",
                &fields,
                format!(
                  "命中 /_wharf/*，路径重写为 {rewritten} 并转发至控制面 {core_label}"
                ),
                None,
                Some(rewritten.clone()),
                true,
              ),
            );
            return RouteExplainDestination {
              kind: RouteExplainOutcomeKind::Upstream,
              http_status: None,
              target: Some(core_label.to_string()),
              service: None,
              port: None,
              link: None,
              upstream_path: Some(rewritten),
              upstream_host: None,
              backup_upstreams: vec![],
              upstream_protocol: None,
              preserves_query: false,
            };
          }
          HandleRule::DefaultPath(target) => {
            push_handle_hit(
              steps,
              step_hit(
                "default_path",
                "根路径默认跳转",
                &["default_path"],
                format!(
                  "根路径 / 命中默认跳转，返回 302 跳转到 {target}"
                ),
                Some(302),
                Some(target.to_string()),
                true,
              ),
            );
            return redirect_dest(302, target.to_string(), false);
          }
          HandleRule::PathRedirect(rule) => {
            let (code, target, preserves_query) =
              route_rules::apply_path_redirect(rule, caddy_path)
                .expect("已由 caddy_path_matches 匹配");
            let q_note = if preserves_query && req.has_query {
              "（保留原始查询参数）"
            } else {
              ""
            };
            push_handle_hit(
              steps,
              step_hit(
                "path_redirects",
                "子路径跳转",
                &["path_redirects"],
                format!(
                  "命中子路径跳转 {} → {target}（{code}）{q_note}",
                  rule.from
                ),
                Some(code),
                Some(target.clone()),
                true,
              ),
            );
            return redirect_dest(
              code,
              target,
              preserves_query && req.has_query,
            );
          }
          HandleRule::PathRoute(p) => {
            let (step, dest) =
              build_path_route_hit(ctx, p, caddy_path);
            push_handle_hit(steps, step);
            return dest;
          }
        }
      }
      let miss = match cand.rule {
        HandleRule::GateSiteEndpoints { fields, .. } => step_miss(
          "gate_site_endpoints",
          "门禁站点内部路径",
          &fields,
          format!("路径 {} 未命中 /_wharf/*", req.raw_path),
        ),
        HandleRule::DefaultPath(_) => step_miss(
          "default_path",
          "根路径默认跳转",
          &["default_path"],
          format!("路径 {} 不是根路径 /", req.raw_path),
        ),
        HandleRule::PathRedirect(_) => step_miss(
          "path_redirects",
          "子路径跳转",
          &["path_redirects"],
          format!("路径 {} 未命中子路径跳转规则", req.raw_path),
        ),
        HandleRule::PathRoute(_) => step_miss(
          "path_routes",
          "子路径转发与重写",
          &["paths"],
          format!("路径 {} 未命中任何子路径规则", req.raw_path),
        ),
      };
      push_handle_non_hit(steps, miss);
    } else {
      let issue = req.caddy_path_issue_text();
      let unknown = match cand.rule {
        HandleRule::GateSiteEndpoints { fields, .. } => step_unknown(
          "gate_site_endpoints",
          "门禁站点内部路径",
          &fields,
          format!("{issue}，无法静态判断是否命中 /_wharf/*"),
          None,
        ),
        HandleRule::DefaultPath(_) => step_unknown(
          "default_path",
          "根路径默认跳转",
          &["default_path"],
          format!("{issue}，无法静态判断是否命中根路径 / 默认跳转"),
          Some(302),
        ),
        HandleRule::PathRedirect(_) => step_unknown(
          "path_redirects",
          "子路径跳转",
          &["path_redirects"],
          format!("{issue}，无法静态判断是否命中子路径跳转规则"),
          None,
        ),
        HandleRule::PathRoute(_) => step_unknown(
          "path_routes",
          "子路径转发与重写",
          &["paths"],
          format!("{issue}，无法静态判断是否命中子路径转发规则"),
          None,
        ),
      };
      push_handle_non_hit(steps, unknown);
    }
  }

  // 12.2 并发在途上限（order wharf_inflight before reverse_proxy）
  if let Some(max) = site.max_in_flight {
    steps.push(step_unknown(
      "max_in_flight",
      "并发在途上限",
      &["max_in_flight"],
      format!(
        "单路由并发在途上限 {max}（超限排队 2s 后返回 503），运行时并发数无法静态判断"
      ),
      Some(503),
    ));
  }

  // 12.3 非 handle 模式下的裸 reverse_proxy 子路径（同按 Caddy `sortRoutes` 去掉末尾 * 的路径长度降序）。
  if !uses_handle
    && let Some(dest) = eval_plain_path_routes(ctx, steps)
  {
    return dest;
  }

  // 12.4 主上游（含外部备用上游）
  eval_primary_upstream(ctx, steps)
}

fn resolve_service_link(
  ctx: &EvalCtx<'_>,
  service: &str,
  port: &str,
) -> Option<&'static str> {
  crate::link::choose(
    ctx.world,
    ctx.net,
    ctx.gw_spec,
    service,
    port,
    ctx.route.link,
  )
  .ok()
  .map(|choice| match choice {
    Choice::Local => "local",
    Choice::Direct(_) => "direct",
    Choice::Tunnel => "tunnel",
  })
}

fn find_path_spec<'a>(
  route: &'a RouteSpec,
  path: &str,
) -> Option<&'a PathRoute> {
  route.paths.iter().find(|p| p.path == path)
}

fn build_path_route_hit(
  ctx: &EvalCtx<'_>,
  p: &SitePath,
  caddy_path: &str,
) -> (RouteExplainStep, RouteExplainDestination) {
  let rewritten = route_rules::rewrite_site_path(p, caddy_path);
  let spec_path = find_path_spec(ctx.route, &p.path);
  let service = spec_path.and_then(|sp| sp.service.clone());
  let port = service.as_deref().and_then(|svc| {
    ctx
      .world
      .service_port(svc, spec_path.and_then(|sp| sp.port.as_deref()))
      .map(str::to_string)
  });
  let link = match (service.as_deref(), port.as_deref()) {
    (Some(svc), Some(pt)) => resolve_service_link(ctx, svc, pt),
    _ => Some("external"),
  };
  let rewrite_note = if p.strip_prefix {
    format!("，剥离前缀后路径为 {rewritten}")
  } else if p.rewrite.is_some() {
    format!("，重写后路径为 {rewritten}")
  } else {
    String::new()
  };
  let host_note = p
    .upstream_host
    .as_deref()
    .map_or_else(String::new, |h| format!("，回源 Host={h}"));
  let target_desc = match (&service, &port) {
    (Some(svc), Some(pt)) => {
      format!("服务 {svc}:{pt}（{}）", p.upstream)
    }
    (Some(svc), None) => format!("服务 {svc}（{}）", p.upstream),
    _ => format!("上游 {}", p.upstream),
  };
  let step = step_hit(
    "path_routes",
    "子路径转发与重写",
    &["paths"],
    format!(
      "命中子路径 {}{rewrite_note}{host_note}，转发至 {target_desc}",
      p.path
    ),
    None,
    Some(p.upstream.clone()),
    true,
  );
  let dest = RouteExplainDestination {
    kind: RouteExplainOutcomeKind::Upstream,
    http_status: None,
    target: Some(p.upstream.clone()),
    service,
    port,
    link: link.map(str::to_string),
    upstream_path: Some(rewritten),
    upstream_host: p.upstream_host.clone(),
    backup_upstreams: vec![],
    upstream_protocol: None,
    preserves_query: false,
  };
  (step, dest)
}

fn eval_plain_path_routes(
  ctx: &EvalCtx<'_>,
  steps: &mut Vec<RouteExplainStep>,
) -> Option<RouteExplainDestination> {
  let site = &ctx.built.site;
  if site.paths.is_empty() {
    return None;
  }
  let Some(caddy_path) = ctx.req.caddy_path.as_deref() else {
    steps.push(step_unknown(
      "path_routes",
      "子路径转发与重写",
      &["paths"],
      format!(
        "{}，无法静态判断是否命中子路径转发规则",
        ctx.req.caddy_path_issue_text()
      ),
      None,
    ));
    return None;
  };
  let mut sorted: Vec<&SitePath> = site.paths.iter().collect();
  sorted.sort_by_key(|p| caddy_sort_key(&p.path));
  let matched = sorted
    .into_iter()
    .find(|p| route_rules::caddy_path_matches(&p.path, caddy_path));
  let Some(p) = matched else {
    steps.push(step_miss(
      "path_routes",
      "子路径转发与重写",
      &["paths"],
      format!("路径 {} 未命中任何子路径规则", ctx.req.raw_path),
    ));
    return None;
  };
  let (step, dest) = build_path_route_hit(ctx, p, caddy_path);
  steps.push(step);
  Some(dest)
}

fn eval_primary_upstream(
  ctx: &EvalCtx<'_>,
  steps: &mut Vec<RouteExplainStep>,
) -> RouteExplainDestination {
  let site = &ctx.built.site;
  let (service, port, link) = if ctx.route.upstream.is_some() {
    (None, None, Some("external"))
  } else {
    let svc = (!ctx.route.service.is_empty())
      .then(|| ctx.route.service.clone());
    let pt = ctx.world.route_port(ctx.route).map(str::to_string);
    let lk = match (svc.as_deref(), pt.as_deref()) {
      (Some(s), Some(p)) => resolve_service_link(ctx, s, p),
      _ => None,
    };
    (svc, pt, lk)
  };
  let mut fields = Vec::new();
  if ctx.route.upstream.is_some() {
    fields.push("upstream");
  } else {
    fields.push("service");
    if ctx.route.port.is_some() {
      fields.push("port");
    }
    if !ctx.route.link.is_auto() {
      fields.push("link");
    }
  }
  if !site.upstream_backups.is_empty() {
    fields.push("upstream_backups");
  }
  let proto = site.upstream_protocol.map(|p| match p {
    UpstreamProtocol::Http => "http",
    UpstreamProtocol::Https => "https",
    UpstreamProtocol::H2c => "h2c",
    UpstreamProtocol::Grpc => "grpc",
    UpstreamProtocol::Grpcs => "grpcs",
  });
  let link_text = match link {
    Some("local") => "同机直连",
    Some("direct") => "内网直连",
    Some("tunnel") => "反向隧道",
    Some("external") => "外部上游",
    _ => "上游",
  };
  let target_desc = match (&service, &port) {
    (Some(s), Some(p)) => {
      format!("服务 {s}:{p}（{}）", site.upstream)
    }
    (Some(s), None) => format!("服务 {s}（{}）", site.upstream),
    _ => site.upstream.clone(),
  };
  let backup_note = if site.upstream_backups.is_empty() {
    String::new()
  } else {
    format!(
      "；外部备用上游 [{}]（lb_policy first，502/503/504 连续失败 2 次摘除 30s）",
      site.upstream_backups.join(", ")
    )
  };
  let proto_note = proto.map_or_else(String::new, |p| {
    if site.upstream_tls_insecure {
      format!("，协议 {p}（跳过证书校验）")
    } else {
      format!("，协议 {p}")
    }
  });
  steps.push(step_hit(
    "primary_upstream",
    "主上游转发",
    &fields,
    format!(
      "经 {link_text} 转发至 {target_desc}，路径 {}{proto_note}{backup_note}",
      ctx.req.raw_path
    ),
    None,
    Some(site.upstream.clone()),
    true,
  ));
  RouteExplainDestination {
    kind: RouteExplainOutcomeKind::Upstream,
    http_status: None,
    target: Some(site.upstream.clone()),
    service,
    port,
    link: link.map(str::to_string),
    upstream_path: Some(ctx.req.raw_path.clone()),
    upstream_host: None,
    backup_upstreams: site.upstream_backups.clone(),
    upstream_protocol: proto.map(str::to_string),
    preserves_query: false,
  }
}

pub(super) fn explain_tunnel(
  ctx: &EvalCtx<'_>,
  failover: RouteExplainFailover,
  failover_step: RouteExplainStep,
) -> RouteExplainView {
  let site = &ctx.built.site;
  let effective_scheme = if ctx.req.explicit_scheme {
    ctx.req.scheme.as_str()
  } else {
    "https"
  };
  let mut steps = vec![failover_step];
  if site.disabled {
    steps.push(step_hit(
      "disabled",
      "域名临时停用",
      &["disabled"],
      "Cloudflare 隧道规则设为 http_status:503，不再转发上游",
      Some(503),
      None,
      true,
    ));
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      respond_dest(503),
    );
  }
  if site.offline {
    steps.push(step_hit(
      "offline",
      "服务已下线",
      &["offline"],
      "Cloudflare 隧道规则设为 http_status:410，不再转发上游",
      Some(410),
      None,
      true,
    ));
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      respond_dest(410),
    );
  }
  let default_origin = TunnelOriginSpec::default();
  let base = ctx
    .gw_spec
    .tunnel_origin
    .as_ref()
    .unwrap_or(&default_origin);
  let route_origin =
    ctx.route.tunnel_origin.as_ref().unwrap_or(&default_origin);
  let https = route_origin.https.or(base.https).unwrap_or(false);
  let scheme = if https { "https" } else { "http" };

  let mut modifiers = Vec::new();
  if ctx.route.tunnel_origin.is_some()
    || ctx.gw_spec.tunnel_origin.is_some()
  {
    let mut parts = vec![format!("回源协议 {scheme}")];
    if let Some(h) = route_origin
      .http_host_header
      .as_ref()
      .or(base.http_host_header.as_ref())
    {
      parts.push(format!("Host={h}"));
    }
    if route_origin.no_tls_verify.or(base.no_tls_verify) == Some(true)
    {
      parts.push("跳过回源 TLS 校验".into());
    }
    if route_origin.http2_origin.or(base.http2_origin) == Some(true) {
      parts.push("启用 HTTP/2 回源".into());
    }
    modifiers.push(RouteExplainModifier {
      rule: "tunnel_origin".into(),
      fields: vec!["tunnel_origin".into()],
      detail: parts.join("，"),
    });
  }

  if !site.paths.is_empty() {
    let sorted = route_rules::sorted_site_paths(site);
    let matched = sorted.into_iter().find(|p| {
      let pat = crate::tunnel::path_regex_pattern(&p.path);
      Regex::new(&pat).is_ok_and(|re| re.is_match(&ctx.req.path))
    });
    if let Some(p) = matched {
      let spec_path = find_path_spec(ctx.route, &p.path);
      let service = spec_path.and_then(|sp| sp.service.clone());
      let port = service.as_deref().and_then(|svc| {
        ctx
          .world
          .service_port(
            svc,
            spec_path.and_then(|sp| sp.port.as_deref()),
          )
          .map(str::to_string)
      });
      let link = match (service.as_deref(), port.as_deref()) {
        (Some(svc), Some(pt)) => resolve_service_link(ctx, svc, pt),
        _ => Some("external"),
      };
      let target = format!("{scheme}://{}", p.upstream);
      steps.push(step_hit(
        "path_routes",
        "隧道子路径转发",
        &["paths"],
        format!("命中隧道子路径 {}，转发至 {target}", p.path),
        None,
        Some(target.clone()),
        true,
      ));
      let dest = RouteExplainDestination {
        kind: RouteExplainOutcomeKind::Upstream,
        http_status: None,
        target: Some(target),
        service,
        port,
        link: link.map(str::to_string),
        upstream_path: Some(ctx.req.path.clone()),
        upstream_host: p.upstream_host.clone(),
        backup_upstreams: vec![],
        upstream_protocol: Some(scheme.into()),
        preserves_query: false,
      };
      return finalize_view(
        ctx,
        effective_scheme,
        failover,
        steps,
        modifiers,
        dest,
      );
    }
    steps.push(step_miss(
      "path_routes",
      "隧道子路径转发",
      &["paths"],
      format!("路径 {} 未命中隧道子路径规则", ctx.req.path),
    ));
  }

  let mut dest = eval_primary_upstream(ctx, &mut steps);
  dest.target = Some(format!("{scheme}://{}", site.upstream));
  dest.upstream_protocol = Some(scheme.into());
  if let Some(last) = steps.last_mut() {
    last.target = dest.target.clone();
  }
  finalize_view(
    ctx,
    effective_scheme,
    failover,
    steps,
    modifiers,
    dest,
  )
}
