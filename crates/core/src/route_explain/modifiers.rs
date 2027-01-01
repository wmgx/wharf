//! 转发与响应阶段的非终止改写规则说明（不改变路由去向，但影响请求体、头、压缩、缓存与错误页）。

use wharf_api_types::{
  route_explain::RouteExplainModifier,
  spec::{GatewayTls, RouteProfile},
};

use crate::render::route_rules;

use super::{
  EvalCtx, effective_internal_ranges, ip_matcher_label,
  ip_matches_any,
};

pub(super) fn collect_modifiers(
  ctx: &EvalCtx<'_>,
  proxied: bool,
  use_client_ip: bool,
) -> Vec<RouteExplainModifier> {
  let site = &ctx.built.site;
  let mut mods = Vec::new();
  if proxied
    && let Some(mb) = route_rules::effective_max_body_mb(site)
  {
    let fields = if site.max_body_mb.is_some() {
      vec!["max_body_mb".into()]
    } else {
      vec!["profile".into()]
    };
    mods.push(RouteExplainModifier {
      rule: "max_body".into(),
      fields,
      detail: format!(
        "请求体大小上限 {mb} MB（超限返回 413，静态推演未检查请求体大小）"
      ),
    });
  }
  if site.security_headers {
    let hsts = if ctx.gw_spec.tls != GatewayTls::Off {
      "含 HSTS、"
    } else {
      ""
    };
    mods.push(RouteExplainModifier {
      rule: "security_headers".into(),
      fields: vec!["security_headers".into()],
      detail: format!(
        "附加安全响应头（{hsts}X-Frame-Options/nosniff/Referrer-Policy）"
      ),
    });
  }
  if site.noindex {
    mods.push(RouteExplainModifier {
      rule: "noindex".into(),
      fields: vec!["noindex".into()],
      detail: "附加响应头 X-Robots-Tag: noindex, nofollow".into(),
    });
  }
  if !site.headers.response_set.is_empty()
    || !site.headers.response_remove.is_empty()
  {
    let mut parts = Vec::new();
    if !site.headers.response_set.is_empty() {
      let keys: Vec<&str> = site
        .headers
        .response_set
        .keys()
        .map(String::as_str)
        .collect();
      parts.push(format!("设置响应头 [{}]", keys.join(", ")));
    }
    if !site.headers.response_remove.is_empty() {
      let keys: Vec<&str> = site
        .headers
        .response_remove
        .iter()
        .map(String::as_str)
        .collect();
      parts.push(format!("删除响应头 [{}]", keys.join(", ")));
    }
    mods.push(RouteExplainModifier {
      rule: "response_headers".into(),
      fields: vec!["headers".into()],
      detail: parts.join("；"),
    });
  }
  if proxied
    && (!site.headers.request_set.is_empty()
      || !site.headers.request_remove.is_empty())
  {
    let mut parts = Vec::new();
    if !site.headers.request_set.is_empty() {
      let keys: Vec<&str> = site
        .headers
        .request_set
        .keys()
        .map(String::as_str)
        .collect();
      parts.push(format!("发往上游设置请求头 [{}]", keys.join(", ")));
    }
    if !site.headers.request_remove.is_empty() {
      let keys: Vec<&str> = site
        .headers
        .request_remove
        .iter()
        .map(String::as_str)
        .collect();
      parts.push(format!("发往上游删除请求头 [{}]", keys.join(", ")));
    }
    mods.push(RouteExplainModifier {
      rule: "request_headers".into(),
      fields: vec!["headers".into()],
      detail: parts.join("；"),
    });
  }
  if proxied && site.compress {
    let detail = if route_rules::effective_compress(site) {
      "启用响应实时压缩（encode zstd gzip）".to_string()
    } else {
      "配置了 compress，但当前流式/gRPC 路由自动跳过实时压缩"
        .to_string()
    };
    mods.push(RouteExplainModifier {
      rule: "compress".into(),
      fields: vec!["compress".into()],
      detail,
    });
  }
  if site.cache_static {
    let detail = if !matches!(ctx.req.method.as_str(), "GET" | "HEAD")
    {
      "开启了静态资源缓存预设，本次请求非 GET/HEAD 未命中".into()
    } else if let Some(caddy_path) = ctx.req.caddy_path.as_deref() {
      let hit = route_rules::STATIC_CACHE_PATTERNS
        .iter()
        .any(|pat| route_rules::caddy_path_matches(pat, caddy_path));
      if hit {
        "命中静态资源缓存预设（缺失时补 Cache-Control: public, max-age=604800）".into()
      } else {
        "开启了静态资源缓存预设，本次请求未命中静态扩展名".into()
      }
    } else {
      format!(
        "开启了静态资源缓存预设，{}，无法静态判断是否命中",
        ctx.req.caddy_path_issue_text()
      )
    };
    mods.push(RouteExplainModifier {
      rule: "cache_static".into(),
      fields: vec!["cache_static".into()],
      detail,
    });
  }
  if proxied {
    if let Some(retry) = &site.upstream_retry {
      if retry.duration_secs == Some(0) {
        mods.push(RouteExplainModifier {
          rule: "upstream_retry".into(),
          fields: vec!["upstream_retry".into()],
          detail: "上游失败重试已关闭（duration_secs=0）".into(),
        });
      } else {
        let dur = retry.duration_secs.unwrap_or(8);
        let retryable = if retry.non_idempotent {
          matches!(
            ctx.req.method.as_str(),
            "GET"
              | "HEAD"
              | "OPTIONS"
              | "PUT"
              | "DELETE"
              | "POST"
              | "PATCH"
          )
        } else {
          matches!(
            ctx.req.method.as_str(),
            "GET" | "HEAD" | "OPTIONS"
          )
        };
        mods.push(RouteExplainModifier {
          rule: "upstream_retry".into(),
          fields: vec!["upstream_retry".into()],
          detail: format!(
            "上游失败重试窗口 {dur}s；当前方法 {} {}",
            ctx.req.method,
            if retryable {
              "允许重试"
            } else {
              "不参与重试（非幂等）"
            }
          ),
        });
      }
    }
    if let Some((resp_s, rw_s)) =
      route_rules::effective_upstream_timeout(site)
    {
      let fields = if site.upstream_timeout_secs.is_some() {
        vec!["upstream_timeout_secs".into()]
      } else {
        vec!["profile".into()]
      };
      mods.push(RouteExplainModifier {
        rule: "upstream_timeout".into(),
        fields,
        detail: format!("上游响应头超时 {resp_s}s，读写超时 {rw_s}s"),
      });
    }
    if let Some(profile) = site.profile {
      let name = match profile {
        RouteProfile::Stream => "stream（禁用缓冲、跳过压缩）",
        RouteProfile::LongConn => "long_conn（禁用缓冲、长读写超时）",
        RouteProfile::LargeUpload => {
          "large_upload（放宽请求体与长超时）"
        }
      };
      mods.push(RouteExplainModifier {
        rule: "profile".into(),
        fields: vec!["profile".into()],
        detail: format!("流量预设：{name}"),
      });
    }
    if site.error_page.is_some() {
      mods.push(RouteExplainModifier {
        rule: "error_page".into(),
        fields: vec!["error_page".into()],
        detail: "上游返回 502/503/504 时使用按域名自定义错误页"
          .into(),
      });
    }
    if site.error_page_404.is_some() {
      mods.push(RouteExplainModifier {
        rule: "error_page_404".into(),
        fields: vec!["error_page_404".into()],
        detail: "上游返回 404 时替换为按域名自定义 404 页".into(),
      });
    }
    if site.mask_5xx {
      let ranges = effective_internal_ranges(site);
      let detail = match ctx.req.ip {
        Some(ip) if ip_matches_any(ip, &ranges) => {
          format!(
            "来源 IP {ip} 在内网范围（{}），上游 5xx 保留原始响应",
            ip_matcher_label(use_client_ip)
          )
        }
        Some(ip) => {
          format!(
            "来源 IP {ip} 为公网来源（{}），上游 5xx 将替换为脱敏错误页",
            ip_matcher_label(use_client_ip)
          )
        }
        None => {
          "已开启 5xx 脱敏：未提供 --ip（公网替换脱敏页，内网保留原始 5xx）"
            .into()
        }
      };
      mods.push(RouteExplainModifier {
        rule: "mask_5xx".into(),
        fields: vec!["mask_5xx".into()],
        detail,
      });
    }
  }
  mods
}
