//! Caddy 网关主流程、入口防护、IP 封禁、停用/下线/整站跳转推演。

use regex::Regex;
use wharf_api_types::{
  route_explain::{
    RouteExplainDestination, RouteExplainFailover,
    RouteExplainOutcomeKind, RouteExplainStep, RouteExplainView,
  },
  spec::GatewayTls,
};

use crate::render::{Site, route_rules};

use super::{
  EvalCtx, ParsedRequest, abort_dest, auth,
  effective_internal_ranges, finalize_view, ip_matcher_label,
  ip_matches_any, modifiers, redirect_dest, respond, respond_dest,
  routing, step_hit, step_miss, step_unknown,
};

pub(super) fn explain_caddy(
  ctx: &EvalCtx<'_>,
  failover: RouteExplainFailover,
  failover_step: RouteExplainStep,
) -> RouteExplainView {
  let site = &ctx.built.site;
  let effective_scheme = if ctx.req.explicit_scheme {
    ctx.req.scheme.as_str()
  } else if ctx.gw_spec.tls == GatewayTls::Off {
    "http"
  } else {
    "https"
  };
  let mut steps = vec![failover_step];
  let trusted_proxies = crate::source_trust::gateway_trusted_proxies(
    ctx.world,
    ctx.net,
    ctx.gw_spec,
    &ctx.net.cloudflare_ips,
  );
  let use_client_ip = !trusted_proxies.is_empty();

  // 显式以 https:// 请求关闭了 TLS 的 Caddy 网关：该网关仅监听 HTTP（auto_https off）。
  if ctx.req.explicit_scheme
    && ctx.req.scheme == "https"
    && ctx.gw_spec.tls == GatewayTls::Off
  {
    steps.push(step_hit(
      "tls_disabled",
      "网关未启用 HTTPS",
      &["gateway.tls"],
      format!(
        "网关 {} 配置了 tls=off（auto_https off），仅监听 HTTP（http://{}），不接受 HTTPS 请求（改用 http:// 可继续推演后续规则）",
        ctx.gateway_name, ctx.req.hostname
      ),
      None,
      None,
      true,
    ));
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      abort_dest(),
    );
  }

  // 显式以 http:// 请求开启了 TLS 的 Caddy 网关：先执行 SiteProtection（若开启），随后 308 跳 HTTPS。
  if ctx.req.explicit_scheme
    && ctx.req.scheme == "http"
    && ctx.gw_spec.tls != GatewayTls::Off
  {
    if site.protection.enabled()
      && let Some(dest) = eval_protection(site, ctx.req, &mut steps)
    {
      return finalize_view(
        ctx,
        effective_scheme,
        failover,
        steps,
        vec![],
        dest,
      );
    }
    let port = ctx
      .gw_spec
      .https_port
      .filter(|p| *p != 443)
      .map_or_else(String::new, |p| format!(":{p}"));
    let target = format!(
      "https://{}{port}{}",
      ctx.req.hostname, ctx.req.raw_path
    );
    steps.push(step_hit(
      "http_to_https",
      "HTTP 跳转 HTTPS",
      &["gateway.tls"],
      format!(
        "网关已启用 TLS，HTTP 请求将 308 跳转到 {target}（改用 https:// 可继续推演后续规则）"
      ),
      Some(308),
      Some(target.clone()),
      true,
    ));
    let dest = redirect_dest(308, target, ctx.req.has_query);
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      dest,
    );
  }

  // 1. 入口防护（order abort first）
  if let Some(dest) = eval_protection(site, ctx.req, &mut steps) {
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      dest,
    );
  }

  // 2. IP 封禁（order abort first）
  if let Some(dest) =
    eval_ip_ban(site, use_client_ip, ctx.req, &mut steps)
  {
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      dest,
    );
  }

  // 3. 临时停用（503，停用态仍执行 internal 拦截）
  if site.disabled {
    if let Some(dest) = eval_internal_only(site, ctx.req, &mut steps)
    {
      return finalize_view(
        ctx,
        effective_scheme,
        failover,
        steps,
        vec![],
        dest,
      );
    }
    steps.push(step_hit(
      "disabled",
      "域名临时停用",
      &["disabled"],
      "路由已停用，返回 503 停用页，不再转发上游",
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

  // 4. 服务已下线（410，下线态仍执行 internal 拦截）
  if site.offline {
    if let Some(dest) = eval_internal_only(site, ctx.req, &mut steps)
    {
      return finalize_view(
        ctx,
        effective_scheme,
        failover,
        steps,
        vec![],
        dest,
      );
    }
    let mut fields = vec!["offline"];
    let page_note = if site.offline_page.is_some() {
      fields.push("offline_page");
      "自定义 410 已下线页"
    } else {
      "内置 410 已下线页"
    };
    steps.push(step_hit(
      "offline",
      "服务已下线",
      &fields,
      format!("路由已标记下线，返回 {page_note}"),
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

  // 5. 整域名跳转（redirect）
  if let Some(redirect) = &site.redirect {
    let status =
      route_rules::effective_redirect_status(site.redirect_status);
    let mut fields = vec!["redirect"];
    if site.redirect_status.is_some() {
      fields.push("redirect_status");
    }
    let target = format!("{redirect}{}", ctx.req.raw_path);
    let q_note = if ctx.req.has_query {
      "（保留原始查询参数）"
    } else {
      ""
    };
    steps.push(step_hit(
      "site_redirect",
      "整域名跳转",
      &fields,
      format!("整域名 {status} 跳转到 {target}{q_note}"),
      Some(status),
      Some(target.clone()),
      true,
    ));
    let dest = redirect_dest(status, target, ctx.req.has_query);
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      dest,
    );
  }

  // 6. 临时分享到期中断（abort）
  if let Some(ms) = site.expires_at {
    let expired = (ctx.now_ms / 1000) >= (ms / 1000);
    if expired {
      steps.push(step_hit(
        "share_expired",
        "临时分享到期",
        &["expires_at"],
        "临时分享已到期，直接断开连接（abort）",
        None,
        None,
        true,
      ));
      return finalize_view(
        ctx,
        effective_scheme,
        failover,
        steps,
        vec![],
        abort_dest(),
      );
    }
    steps.push(step_miss(
      "share_expired",
      "临时分享到期",
      &["expires_at"],
      "临时分享尚未到期",
    ));
  }

  // 7. 整站仅内网访问（abort）
  if let Some(dest) = eval_internal_only(site, ctx.req, &mut steps) {
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      vec![],
      dest,
    );
  }

  // 8. 访问控制与静态响应（order respond before basic_auth）
  if let Some(dest) =
    respond::eval_respond_phase(ctx, use_client_ip, &mut steps)
  {
    let mods =
      modifiers::collect_modifiers(ctx, false, use_client_ip);
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      mods,
      dest,
    );
  }

  // 9. 限速（order rate_limit before basic_auth）
  if let Some(n) = site.rate_limit {
    let key = if use_client_ip {
      "client_ip"
    } else {
      "remote_host"
    };
    steps.push(step_unknown(
      "rate_limit",
      "来源限速",
      &["rate_limit"],
      format!(
        "每分钟上限 {n} 次（按 {key} 计数），静态推演无法判断当前计数，超限返回 429"
      ),
      Some(429),
    ));
  }

  // 10. 自定义 Caddy 片段与配置（运行时顺序随指令类型而定，无法静态判断）
  if site.custom.is_some() {
    let mut fields = Vec::new();
    if !ctx.route.snippets.is_empty() {
      fields.push("snippets");
    }
    if ctx
      .route
      .caddy
      .as_deref()
      .is_some_and(|c| !c.trim().is_empty())
    {
      fields.push("caddy");
    }
    if ctx.route.caddy_file.is_some() {
      fields.push("caddy_file");
    }
    let detail = if ctx.route.snippets.is_empty() {
      "配置了自定义 Caddy 片段，无法静态判断其执行顺序与是否拦截"
        .to_string()
    } else {
      format!(
        "引用了网关片段 {}，自定义 Caddy 指令无法静态判断其执行顺序与是否拦截",
        ctx.route.snippets.join("、")
      )
    };
    steps.push(step_unknown(
      "custom_caddy",
      "自定义 Caddy 片段",
      &fields,
      detail,
      None,
    ));
  }

  // 11. 门禁与认证阶段（wharf_sso -> wharf_bearer -> basic_auth）
  if let Some(dest) = auth::eval_auth_phase(ctx, &mut steps) {
    let mods =
      modifiers::collect_modifiers(ctx, false, use_client_ip);
    return finalize_view(
      ctx,
      effective_scheme,
      failover,
      steps,
      mods,
      dest,
    );
  }

  // 12. 路径分发、子路径重写、并发保护与主备上游
  let dest = routing::eval_routing_phase(ctx, &mut steps);
  let proxied = dest.kind == RouteExplainOutcomeKind::Upstream;
  let mods =
    modifiers::collect_modifiers(ctx, proxied, use_client_ip);
  finalize_view(ctx, effective_scheme, failover, steps, mods, dest)
}

fn eval_protection(
  site: &Site,
  req: &ParsedRequest,
  steps: &mut Vec<RouteExplainStep>,
) -> Option<RouteExplainDestination> {
  if let Some(cf_ranges) = site.protection.cf_ranges() {
    if cf_ranges.is_empty() {
      steps.push(step_hit(
        "cf_origin_only",
        "仅 Cloudflare 回源",
        &["cf_origin_only"],
        "Cloudflare 网段列表为空，按 fail-closed 直接断开连接（abort）",
        None,
        None,
        true,
      ));
      return Some(abort_dest());
    }
    match req.ip {
      Some(ip) if ip_matches_any(ip, cf_ranges) => {
        steps.push(step_miss(
          "cf_origin_only",
          "仅 Cloudflare 回源",
          &["cf_origin_only"],
          format!(
            "来源 IP {ip} 属于 Cloudflare 网段（remote_ip），放行"
          ),
        ));
      }
      Some(ip) => {
        steps.push(step_hit(
          "cf_origin_only",
          "仅 Cloudflare 回源",
          &["cf_origin_only"],
          format!(
            "来源 IP {ip} 不在 Cloudflare 网段内（remote_ip），直接断开（abort）"
          ),
          None,
          None,
          true,
        ));
        return Some(abort_dest());
      }
      None => {
        steps.push(step_unknown(
          "cf_origin_only",
          "仅 Cloudflare 回源",
          &["cf_origin_only"],
          "未提供 --ip，无法判断来源是否属于 Cloudflare 网段（非网段将 abort）",
          None,
        ));
      }
    }
  }

  let core_ranges = site.protection.core_ranges();
  if !core_ranges.is_empty() {
    let re =
      Regex::new(&crate::entry_protection::core_public_paths_regex())
        .expect("内置控制面公开路径正则合法");
    if re.is_match(&req.raw_path) {
      steps.push(step_miss(
        "core_mesh_only",
        "控制面组网来源限制",
        &["core_mesh_only"],
        format!(
          "原始路径 {} 命中控制面允许公网访问的内置路径，不受组网来源限制",
          req.raw_path
        ),
      ));
    } else {
      let matcher = ip_matcher_label(site.protection.use_client_ip());
      match req.ip {
        Some(ip) if ip_matches_any(ip, core_ranges) => {
          steps.push(step_miss(
            "core_mesh_only",
            "控制面组网来源限制",
            &["core_mesh_only"],
            format!(
              "来源 IP {ip} 在组网/内网范围（{matcher}），放行"
            ),
          ));
        }
        Some(ip) => {
          steps.push(step_hit(
            "core_mesh_only",
            "控制面组网来源限制",
            &["core_mesh_only"],
            format!(
              "来源 IP {ip} 不在组网/内网范围（{matcher}），直接断开（abort）"
            ),
            None,
            None,
            true,
          ));
          return Some(abort_dest());
        }
        None => {
          steps.push(step_unknown(
            "core_mesh_only",
            "控制面组网来源限制",
            &["core_mesh_only"],
            format!(
              "未提供 --ip，无法判断来源是否在组网范围（{matcher}；否则 abort）"
            ),
            None,
          ));
        }
      }
    }
  }
  None
}

fn eval_ip_ban(
  site: &Site,
  use_client_ip: bool,
  req: &ParsedRequest,
  steps: &mut Vec<RouteExplainStep>,
) -> Option<RouteExplainDestination> {
  if site.banned_ips.is_empty() {
    return None;
  }
  let matcher = ip_matcher_label(use_client_ip);
  match req.ip {
    Some(ip) if ip_matches_any(ip, &site.banned_ips) => {
      steps.push(step_hit(
        "ip_ban",
        "IP 封禁",
        &["ip_acl.bans"],
        format!(
          "来源 IP {ip} 命中生效封禁列表（{matcher}），直接断开（abort）"
        ),
        None,
        None,
        true,
      ));
      Some(abort_dest())
    }
    Some(ip) => {
      steps.push(step_miss(
        "ip_ban",
        "IP 封禁",
        &["ip_acl.bans"],
        format!(
          "来源 IP {ip} 未命中 {} 条封禁规则（{matcher}）",
          site.banned_ips.len()
        ),
      ));
      None
    }
    None => {
      steps.push(step_unknown(
        "ip_ban",
        "IP 封禁",
        &["ip_acl.bans"],
        format!(
          "当前有 {} 条生效封禁规则（{matcher}），未提供 --ip 无法判断是否被封禁",
          site.banned_ips.len()
        ),
        None,
      ));
      None
    }
  }
}

fn eval_internal_only(
  site: &Site,
  req: &ParsedRequest,
  steps: &mut Vec<RouteExplainStep>,
) -> Option<RouteExplainDestination> {
  if !site.internal {
    return None;
  }
  let ranges = effective_internal_ranges(site);
  match req.ip {
    Some(ip) if ip_matches_any(ip, &ranges) => {
      steps.push(step_miss(
        "internal_only",
        "仅内网访问",
        &["internal"],
        format!("来源 IP {ip} 属于内网/组网范围（remote_ip），放行"),
      ));
      None
    }
    Some(ip) => {
      steps.push(step_hit(
        "internal_only",
        "仅内网访问",
        &["internal"],
        format!(
          "来源 IP {ip} 不在内网/组网范围（remote_ip），直接断开（abort）"
        ),
        None,
        None,
        true,
      ));
      Some(abort_dest())
    }
    None => {
      steps.push(step_unknown(
        "internal_only",
        "仅内网访问",
        &["internal"],
        "未提供 --ip，无法判断来源是否属于内网/组网范围（公网来源将 abort）",
        None,
      ));
      None
    }
  }
}
