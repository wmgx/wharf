//! Caddy `order respond before basic_auth` 阶段访问控制与静态响应推演。

use regex::Regex;
use wharf_api_types::route_explain::{
  RouteExplainDestination, RouteExplainStep,
};

use crate::render::{SCANNER_PATHS, SCANNER_UA, route_rules};

use super::{
  EvalCtx, effective_internal_ranges, ip_matcher_label,
  ip_matches_any, respond_dest, sanitize_referer_origin, step_hit,
  step_miss, step_unknown,
};

pub(super) fn eval_respond_phase(
  ctx: &EvalCtx<'_>,
  use_client_ip: bool,
  steps: &mut Vec<RouteExplainStep>,
) -> Option<RouteExplainDestination> {
  let site = &ctx.built.site;
  let req = ctx.req;
  let matcher = ip_matcher_label(use_client_ip);

  // 8.1 来源 IP 白名单
  if site.allow_ips_configured {
    if site.allow_ips.is_empty() {
      steps.push(step_hit(
        "allow_ips",
        "IP 白名单",
        &["allow_ips"],
        "IP 白名单解析结果为空，按 fail-closed 返回 403",
        Some(403),
        None,
        true,
      ));
      return Some(respond_dest(403));
    }
    match req.ip {
      Some(ip) if ip_matches_any(ip, &site.allow_ips) => {
        steps.push(step_miss(
          "allow_ips",
          "IP 白名单",
          &["allow_ips"],
          format!("来源 IP {ip} 在白名单内（{matcher}），放行"),
        ));
      }
      Some(ip) => {
        steps.push(step_hit(
          "allow_ips",
          "IP 白名单",
          &["allow_ips"],
          format!("来源 IP {ip} 不在白名单内（{matcher}），返回 403"),
          Some(403),
          None,
          true,
        ));
        return Some(respond_dest(403));
      }
      None => {
        steps.push(step_unknown(
          "allow_ips",
          "IP 白名单",
          &["allow_ips"],
          format!(
            "已配置 {} 条生效 IP 白名单（{matcher}），未提供 --ip 无法判断（未命中将返回 403）",
            site.allow_ips.len()
          ),
          Some(403),
        ));
      }
    }
  }

  // 8.2 仅内网可访问路径
  if !site.internal && !site.internal_paths.is_empty() {
    let expanded =
      route_rules::expand_guard_paths(&site.internal_paths);
    if let Some(caddy_path) = req.caddy_path.as_deref() {
      let path_hit = expanded
        .iter()
        .any(|p| route_rules::caddy_path_matches(p, caddy_path));
      if !path_hit {
        steps.push(step_miss(
          "internal_paths",
          "内网限定路径",
          &["internal_paths"],
          format!("路径 {} 未命中内网限定路径", req.raw_path),
        ));
      } else {
        let ranges = effective_internal_ranges(site);
        match req.ip {
          Some(ip) if ip_matches_any(ip, &ranges) => {
            steps.push(step_miss(
              "internal_paths",
              "内网限定路径",
              &["internal_paths"],
              format!(
                "路径 {} 命中内网限定，来源 IP {ip} 在内网范围（{matcher}），放行",
                req.raw_path
              ),
            ));
          }
          Some(ip) => {
            steps.push(step_hit(
              "internal_paths",
              "内网限定路径",
              &["internal_paths"],
              format!(
                "路径 {} 仅允许内网访问，来源 IP {ip} 不在内网范围（{matcher}），返回 403",
                req.raw_path
              ),
              Some(403),
              None,
              true,
            ));
            return Some(respond_dest(403));
          }
          None => {
            steps.push(step_unknown(
              "internal_paths",
              "内网限定路径",
              &["internal_paths"],
              format!(
                "路径 {} 仅允许内网访问（{matcher}），未提供 --ip 无法判断（公网将返回 403）",
                req.raw_path
              ),
              Some(403),
            ));
          }
        }
      }
    } else {
      steps.push(step_unknown(
        "internal_paths",
        "内网限定路径",
        &["internal_paths"],
        format!(
          "{}，无法静态判断是否命中内网限定路径（命中且公网来源将返回 403）",
          req.caddy_path_issue_text()
        ),
        Some(403),
      ));
    }
  }

  // 8.3 显式屏蔽路径
  if !site.deny_paths.is_empty() {
    let expanded = route_rules::expand_guard_paths(&site.deny_paths);
    let mut fields = vec!["deny_paths"];
    if site.deny_status.is_some() {
      fields.push("deny_status");
    }
    let status = site.deny_status.unwrap_or(404);
    if let Some(caddy_path) = req.caddy_path.as_deref() {
      if let Some(matched) = expanded
        .iter()
        .find(|p| route_rules::caddy_path_matches(p, caddy_path))
      {
        steps.push(step_hit(
          "deny_paths",
          "屏蔽路径",
          &fields,
          format!("路径命中屏蔽规则 {matched}，返回 {status}"),
          Some(status),
          None,
          true,
        ));
        return Some(respond_dest(status));
      }
      steps.push(step_miss(
        "deny_paths",
        "屏蔽路径",
        &fields,
        format!("路径 {} 未命中屏蔽规则", req.raw_path),
      ));
    } else {
      steps.push(step_unknown(
        "deny_paths",
        "屏蔽路径",
        &fields,
        format!(
          "{}，无法静态判断是否命中屏蔽规则（命中将返回 {status}）",
          req.caddy_path_issue_text()
        ),
        Some(status),
      ));
    }
  }

  // 8.4 HTTP 方法白名单
  if !site.allow_methods.is_empty() {
    let allowed = site
      .allow_methods
      .iter()
      .any(|m| m.eq_ignore_ascii_case(&req.method));
    if allowed {
      steps.push(step_miss(
        "allow_methods",
        "HTTP 方法限制",
        &["allow_methods"],
        format!(
          "方法 {} 在允许列表 [{}] 内",
          req.method,
          site.allow_methods.join(", ")
        ),
      ));
    } else if site.gate.is_some() && req.caddy_path.is_none() {
      steps.push(step_unknown(
        "allow_methods",
        "HTTP 方法限制",
        &["allow_methods"],
        format!(
          "{}，无法静态判断是否命中 /_wharf/* 门禁免限路径（其余路径返回 405）",
          req.caddy_path_issue_text()
        ),
        Some(405),
      ));
    } else if site.gate.is_some()
      && req.caddy_path.as_deref().is_some_and(|cp| {
        route_rules::caddy_path_matches("/_wharf/*", cp)
      })
    {
      steps.push(step_miss(
        "allow_methods",
        "HTTP 方法限制",
        &["allow_methods"],
        "路径属于 /_wharf/* 门禁内部入口，跳过方法白名单",
      ));
    } else {
      steps.push(step_hit(
        "allow_methods",
        "HTTP 方法限制",
        &["allow_methods"],
        format!(
          "方法 {} 不在允许列表 [{}] 内，返回 405",
          req.method,
          site.allow_methods.join(", ")
        ),
        Some(405),
        None,
        true,
      ));
      return Some(respond_dest(405));
    }
  }

  // 8.5 防盗链 Referer 白名单
  if !site.allow_referers.is_empty() {
    let bypass_wharf = site.gate.is_some()
      && req.caddy_path.as_deref().is_some_and(|cp| {
        route_rules::caddy_path_matches("/_wharf/*", cp)
      });
    let referer = req
      .header_first("referer")
      .map(str::trim)
      .filter(|r| !r.is_empty());
    if bypass_wharf {
      steps.push(step_miss(
        "allow_referers",
        "防盗链 Referer 限制",
        &["allow_referers"],
        "路径属于 /_wharf/* 门禁内部入口，跳过 Referer 校验",
      ));
    } else if let Some(referer_val) = referer {
      let re = Regex::new(&route_rules::allowed_referer_regex(site))
        .expect("内置 Referer 白名单正则合法");
      let safe_origin = sanitize_referer_origin(referer_val);
      if re.is_match(referer_val) {
        steps.push(step_miss(
          "allow_referers",
          "防盗链 Referer 限制",
          &["allow_referers"],
          format!("Referer 来源 {safe_origin} 命中白名单"),
        ));
      } else if site.gate.is_some() && req.caddy_path.is_none() {
        steps.push(step_unknown(
          "allow_referers",
          "防盗链 Referer 限制",
          &["allow_referers"],
          format!(
            "{}，无法静态判断是否命中 /_wharf/* 门禁免限路径（其余路径因 Referer 返回 403）",
            req.caddy_path_issue_text()
          ),
          Some(403),
        ));
      } else {
        steps.push(step_hit(
          "allow_referers",
          "防盗链 Referer 限制",
          &["allow_referers"],
          format!(
            "Referer 来源 {safe_origin} 不在白名单内，返回 403"
          ),
          Some(403),
          None,
          true,
        ));
        return Some(respond_dest(403));
      }
    } else {
      steps.push(step_miss(
        "allow_referers",
        "防盗链 Referer 限制",
        &["allow_referers"],
        "未携带 Referer 请求头（空 Referer 默认放行）",
      ));
    }
  }

  // 8.6 /.well-known/ 静态响应
  if !site.well_known.is_empty() {
    let method_ok = matches!(req.method.as_str(), "GET" | "HEAD");
    if !method_ok {
      steps.push(step_miss(
        "well_known",
        "Well-Known 静态验证",
        &["well_known"],
        format!(
          "{} {} 非 GET/HEAD，未命中 /.well-known/ 静态条目",
          req.method, req.raw_path
        ),
      ));
    } else if let Some(caddy_path) = req.caddy_path.as_deref() {
      let matched = site.well_known.iter().find(|(rel, _)| {
        route_rules::caddy_path_matches(
          &format!("/.well-known/{rel}"),
          caddy_path,
        )
      });
      if let Some((rel, body)) = matched {
        let ct = route_rules::well_known_content_type(body);
        steps.push(step_hit(
          "well_known",
          "Well-Known 静态验证",
          &["well_known"],
          format!("命中 /.well-known/{rel}，直接返回 200（{ct}）"),
          Some(200),
          Some(format!("/.well-known/{rel}")),
          true,
        ));
        return Some(respond_dest(200));
      }
      steps.push(step_miss(
        "well_known",
        "Well-Known 静态验证",
        &["well_known"],
        format!(
          "{} {} 未命中已配置的 /.well-known/ 静态条目",
          req.method, req.raw_path
        ),
      ));
    } else {
      steps.push(step_unknown(
        "well_known",
        "Well-Known 静态验证",
        &["well_known"],
        format!(
          "{}，无法静态判断是否命中 /.well-known/ 静态条目",
          req.caddy_path_issue_text()
        ),
        None,
      ));
    }
  }

  // 8.7 CORS 跨域与预检
  if let Some(cors) = &site.cors {
    let origin = req
      .header_first("origin")
      .map(str::trim)
      .filter(|o| !o.is_empty());
    let wildcard = cors.origins.iter().any(|o| o == "*");
    let origin_ok = match origin {
      Some(_) if wildcard => true,
      Some(val) => {
        let re = Regex::new(&route_rules::cors_allowed_origin_regex(
          &cors.origins,
        ))
        .expect("CORS 来源正则合法");
        re.is_match(val)
      }
      None => false,
    };
    let is_preflight = req.method == "OPTIONS"
      && origin_ok
      && req.has_header("access-control-request-method");
    if is_preflight {
      let (_, _, max_age) = route_rules::cors_defaults(cors);
      steps.push(step_hit(
        "cors",
        "CORS 跨域策略",
        &["cors"],
        format!(
          "命中 CORS 预检请求（OPTIONS + Origin + Access-Control-Request-Method），直接返回 204（max_age={max_age}s）"
        ),
        Some(204),
        None,
        true,
      ));
      return Some(respond_dest(204));
    }
    if origin_ok || wildcard {
      let note = if let Some(orig) = origin {
        format!(
          "Origin {} 命中 CORS 白名单，附加跨域响应头并继续转发",
          sanitize_referer_origin(orig)
        )
      } else {
        "配置了 CORS 通配来源 *，响应附带跨域头并继续执行".to_string()
      };
      steps.push(step_hit(
        "cors",
        "CORS 跨域策略",
        &["cors"],
        note,
        None,
        None,
        false,
      ));
    } else {
      steps.push(step_miss(
        "cors",
        "CORS 跨域策略",
        &["cors"],
        if origin.is_some() {
          "Origin 不在 CORS 白名单内，不附加跨域响应头"
        } else {
          "未携带 Origin 请求头，未触发 CORS 预检或跨域头"
        },
      ));
    }
  }

  // 8.8 扫描拦截
  if site.block_scanners {
    let mut fields = vec!["block_scanners"];
    if ctx.gw_spec.scanner.is_some() {
      fields.push("gateway.scanner");
    }
    let extra_paths = ctx
      .gw_spec
      .scanner
      .as_ref()
      .map_or(&[][..], |s| s.paths.as_slice());
    if let Some(caddy_path) = req.caddy_path.as_deref() {
      let path_matched = SCANNER_PATHS
        .split_whitespace()
        .chain(extra_paths.iter().map(String::as_str))
        .find(|pat| route_rules::caddy_path_matches(pat, caddy_path));
      if let Some(pat) = path_matched {
        steps.push(step_hit(
          "block_scanners",
          "扫描器拦截",
          &fields,
          format!("路径命中扫描拦截规则 {pat}，返回 404"),
          Some(404),
          None,
          true,
        ));
        return Some(respond_dest(404));
      }
    }
    let ua = req.header_first("user-agent").unwrap_or("");
    let ua_re =
      Regex::new(SCANNER_UA).expect("内置扫描器 UA 正则合法");
    let ua_hit = if !ua.is_empty() && ua_re.is_match(ua) {
      Some("内置扫描器 UA 规则".to_string())
    } else if !ua.is_empty() {
      ctx.gw_spec.scanner.as_ref().and_then(|s| {
        s.user_agents.iter().find_map(|pat| {
          let re = Regex::new(&format!("(?i){}", regex::escape(pat)))
            .ok()?;
          re.is_match(ua)
            .then(|| format!("网关自定义扫描器 UA `{pat}`"))
        })
      })
    } else {
      None
    };
    if let Some(matched) = ua_hit {
      steps.push(step_hit(
        "block_scanners",
        "扫描器拦截",
        &fields,
        format!("User-Agent 命中 {matched}，返回 404"),
        Some(404),
        None,
        true,
      ));
      return Some(respond_dest(404));
    }
    if req.caddy_path.is_none() {
      steps.push(step_unknown(
        "block_scanners",
        "扫描器拦截",
        &fields,
        format!(
          "{}，无法静态判断路径是否命中扫描器拦截规则（命中将返回 404）",
          req.caddy_path_issue_text()
        ),
        Some(404),
      ));
    } else {
      steps.push(step_miss(
        "block_scanners",
        "扫描器拦截",
        &fields,
        "路径与 User-Agent 均未命中扫描器拦截规则",
      ));
    }
  }

  None
}
