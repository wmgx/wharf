//! 24-1 路由静态规则、路径增强、错误页与临时停用的 Caddyfile 渲染纯函数。

use std::{collections::BTreeSet, fmt::Write};

use wharf_api_types::spec::{
  GatewaySpec, GatewayTls, PathRedirect, RouteCorsSpec, RouteProfile,
  UpstreamProtocol,
};

use super::{ERROR_PAGE_END, Site, SitePath, hash};

const WELL_KNOWN_END: &str = "WHARF_WELL_KNOWN";
const DEFAULT_LARGE_UPLOAD_MB: u32 = 2048;

pub(crate) const DEFAULT_INTERNAL_RANGES: &[&str] =
  &["127.0.0.0/8", "::1/128"];

pub(crate) const STATIC_CACHE_PATTERNS: &[&str] = &[
  "*.js", "*.css", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.webp",
  "*.avif", "*.svg", "*.ico", "*.woff", "*.woff2", "*.ttf", "*.eot",
  "*.otf",
];

/// 内置的服务已下线页（410）。
const DEFAULT_OFFLINE_PAGE: &str = concat!(
  "<!doctype html>\n",
  "<html lang=\"zh-CN\">\n",
  "<head>\n",
  "  <meta charset=\"utf-8\">\n",
  "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
  "  <title>服务已下线</title>\n",
  "  <style>\n",
  "    :root{color-scheme:light dark}\n",
  "    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f7f7f8;color:#202124;font-family:system-ui,sans-serif}\n",
  "    main{padding:24px;text-align:center}\n",
  "    h1{font-size:clamp(22px,5vw,32px);font-weight:600}\n",
  "    p{font-size:14px;color:#686b70}\n",
  "    @media(prefers-color-scheme:dark){body{background:#18191b;color:#e8eaed}p{color:#a5a8af}}\n",
  "  </style>\n",
  "</head>\n",
  "<body>\n",
  "  <main>\n",
  "    <h1>服务已下线</h1>\n",
  "    <p>该域名对应的服务已停止提供</p>\n",
  "  </main>\n",
  "</body>\n",
  "</html>\n",
);

/// 公网隐藏后端 5xx 堆栈时的默认错误页。
const DEFAULT_MASK_5XX_PAGE: &str = concat!(
  "<!doctype html>\n",
  "<html lang=\"zh-CN\">\n",
  "<head>\n",
  "  <meta charset=\"utf-8\">\n",
  "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
  "  <title>服务暂时不可用</title>\n",
  "  <style>\n",
  "    :root{color-scheme:light dark}\n",
  "    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f7f7f8;color:#202124;font-family:system-ui,sans-serif}\n",
  "    main{padding:24px;text-align:center}\n",
  "    h1{font-size:clamp(22px,5vw,32px);font-weight:600}\n",
  "    p{font-size:14px;color:#686b70}\n",
  "    @media(prefers-color-scheme:dark){body{background:#18191b;color:#e8eaed}p{color:#a5a8af}}\n",
  "  </style>\n",
  "</head>\n",
  "<body>\n",
  "  <main>\n",
  "    <h1>服务暂时不可用</h1>\n",
  "    <p>服务器处理请求时出现内部错误，请稍后再试</p>\n",
  "  </main>\n",
  "</body>\n",
  "</html>\n",
);

/// 内置的域名临时停用页（503）。
const DEFAULT_DISABLED_PAGE: &str = concat!(
  "<!doctype html>\n",
  "<html lang=\"zh-CN\">\n",
  "<head>\n",
  "  <meta charset=\"utf-8\">\n",
  "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n",
  "  <title>域名已临时停用</title>\n",
  "  <style>\n",
  "    :root{color-scheme:light dark}\n",
  "    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f7f7f8;color:#202124;font-family:system-ui,sans-serif}\n",
  "    main{padding:24px;text-align:center}\n",
  "    h1{font-size:clamp(22px,5vw,32px);font-weight:600}\n",
  "    p{font-size:14px;color:#686b70}\n",
  "    @media(prefers-color-scheme:dark){body{background:#18191b;color:#e8eaed}p{color:#a5a8af}}\n",
  "  </style>\n",
  "</head>\n",
  "<body>\n",
  "  <main>\n",
  "    <h1>域名已临时停用</h1>\n",
  "    <p>当前入口已暂停转发，请稍后再试</p>\n",
  "  </main>\n",
  "</body>\n",
  "</html>\n",
);

pub(super) fn needs_respond_order(site: &Site) -> bool {
  !site.disabled
    && !site.offline
    && site.redirect.is_none()
    && (site.block_scanners
      || !site.deny_paths.is_empty()
      || site.allow_ips_configured
      || !site.allow_ips.is_empty()
      || (!site.internal && !site.internal_paths.is_empty())
      || !site.allow_methods.is_empty()
      || !site.allow_referers.is_empty()
      || !site.well_known.is_empty()
      || site.cors.is_some()
      || (site.bearer.is_some() && site.custom.is_some()))
}

pub(super) fn err404_snippet_name(hostname: &str) -> String {
  format!("wharf_err404_{}", &hash(hostname)[..12])
}

pub(super) fn render_global_snippets(
  out: &mut String,
  sites: &[Site],
) {
  if sites.iter().any(|s| s.disabled) {
    out.push_str(
      "\n(wharf_disabled) {\n\theader Cache-Control \"no-store\"\n\theader Content-Type \"text/html; charset=utf-8\"\n\trespond <<",
    );
    out.push_str(ERROR_PAGE_END);
    out.push('\n');
    for line in DEFAULT_DISABLED_PAGE.lines() {
      if !line.is_empty() {
        out.push('\t');
        out.push_str(line);
      }
      out.push('\n');
    }
    writeln!(out, "\t{ERROR_PAGE_END} 503\n}}").unwrap();
  }
  if sites.iter().any(|s| s.offline && s.offline_page.is_none()) {
    out.push_str(
      "\n(wharf_offline) {\n\theader Cache-Control \"no-store\"\n\theader Content-Type \"text/html; charset=utf-8\"\n\trespond <<",
    );
    out.push_str(ERROR_PAGE_END);
    out.push('\n');
    for line in DEFAULT_OFFLINE_PAGE.lines() {
      if !line.is_empty() {
        out.push('\t');
        out.push_str(line);
      }
      out.push('\n');
    }
    writeln!(out, "\t{ERROR_PAGE_END} 410\n}}").unwrap();
  }
  if sites.iter().any(|s| {
    !s.disabled && !s.offline && s.redirect.is_none() && s.mask_5xx
  }) {
    out.push_str(
      "\n(wharf_mask_5xx) {\n\theader Cache-Control \"no-store\"\n\theader Content-Type \"text/html; charset=utf-8\"\n\trespond <<",
    );
    out.push_str(ERROR_PAGE_END);
    out.push('\n');
    for line in DEFAULT_MASK_5XX_PAGE.lines() {
      if !line.is_empty() {
        out.push('\t');
        out.push_str(line);
      }
      out.push('\n');
    }
    writeln!(out, "\t{ERROR_PAGE_END} {{rp.status_code}}\n}}")
      .unwrap();
  }
  let mut err404_sites: Vec<&Site> = sites
    .iter()
    .filter(|s| {
      !s.disabled
        && !s.offline
        && s.redirect.is_none()
        && s.error_page_404.is_some()
    })
    .collect();
  err404_sites.sort_by(|a, b| a.hostname.cmp(&b.hostname));
  for site in err404_sites {
    let Some(page) = site.error_page_404.as_deref() else {
      continue;
    };
    let name = err404_snippet_name(&site.hostname);
    writeln!(
      out,
      "\n({name}) {{\n\theader Content-Type \"text/html; charset=utf-8\"\n\trespond <<{ERROR_PAGE_END}"
    )
    .unwrap();
    for line in page.lines() {
      if !line.is_empty() {
        out.push('\t');
        out.push_str(line);
      }
      out.push('\n');
    }
    writeln!(out, "\t{ERROR_PAGE_END} 404\n}}").unwrap();
  }
}

pub(super) fn render_site_offline_page(
  out: &mut String,
  page: Option<&str>,
) {
  let Some(page) = page else {
    out.push_str("\timport wharf_offline\n");
    return;
  };
  writeln!(
    out,
    "\theader Cache-Control \"no-store\"\n\theader Content-Type \"text/html; charset=utf-8\"\n\trespond <<{ERROR_PAGE_END}"
  )
  .unwrap();
  for line in page.lines() {
    if !line.is_empty() {
      out.push('\t');
      out.push_str(line);
    }
    out.push('\n');
  }
  writeln!(out, "\t{ERROR_PAGE_END} 410").unwrap();
}

pub(super) fn render_bans(
  out: &mut String,
  site: &Site,
  trusted_proxies: &[String],
) {
  if site.banned_ips.is_empty() {
    return;
  }
  let ip_matcher = if trusted_proxies.is_empty() {
    "remote_ip"
  } else {
    "client_ip"
  };
  writeln!(
    out,
    "\t@wharf_ban {ip_matcher} {}\n\tabort @wharf_ban",
    site.banned_ips.join(" ")
  )
  .unwrap();
}

pub(super) fn render_site_error_page(
  out: &mut String,
  page: Option<&str>,
) {
  let Some(page) = page else {
    out.push_str("\timport wharf_errors\n");
    return;
  };
  writeln!(
    out,
    "\thandle_errors 502 503 504 {{\n\t\theader Content-Type \"text/html; charset=utf-8\"\n\t\trespond <<{ERROR_PAGE_END}"
  )
  .unwrap();
  for line in page.lines() {
    if !line.is_empty() {
      out.push_str("\t\t");
      out.push_str(line);
    }
    out.push('\n');
  }
  writeln!(out, "\t\t{ERROR_PAGE_END} {{err.status_code}}\n\t}}")
    .unwrap();
}

pub(crate) fn effective_redirect_status(status: Option<u16>) -> u16 {
  status.unwrap_or(301)
}

pub(super) fn redirect_code_token(status: Option<u16>) -> String {
  match effective_redirect_status(status) {
    301 => "permanent".into(),
    code => code.to_string(),
  }
}

pub(crate) fn expand_guard_paths(paths: &[String]) -> Vec<String> {
  let mut out = Vec::new();
  for path in paths {
    if let Some(root) = path.strip_suffix("/*")
      && !root.is_empty()
      && !out.iter().any(|p| p == root)
    {
      out.push(root.to_string());
    }
    if !out.contains(path) {
      out.push(path.clone());
    }
  }
  out
}

/// 与 Caddy `path` 匹配器一致的 ASCII 大小写不敏感路径匹配（仅用于 `route explain`）。
/// 调用方应先将请求路径按 Caddy `MatchPath` 规则完成非 `%2F` 解码与 `//` 清洗。
pub(crate) fn caddy_path_matches(
  pattern: &str,
  req_path: &str,
) -> bool {
  let pat = pattern.to_ascii_lowercase();
  let path = req_path.to_ascii_lowercase();
  if !pat.contains('*') {
    return path == pat;
  }
  let mut parts = pat.split('*');
  let first = parts.next().unwrap_or("");
  if !path.starts_with(first) {
    return false;
  }
  let mut rest = &path[first.len()..];
  let Some(last) = parts.next_back() else {
    return true;
  };
  for mid in parts {
    let Some(pos) = rest.find(mid) else {
      return false;
    };
    rest = &rest[pos + mid.len()..];
  }
  rest.ends_with(last)
}

fn caddy_quote(value: &str) -> String {
  let mut out = String::with_capacity(value.len() + 2);
  out.push('"');
  for ch in value.chars() {
    match ch {
      '\\' => out.push_str("\\\\"),
      '"' => out.push_str("\\\""),
      _ => out.push(ch),
    }
  }
  out.push('"');
  out
}

fn referer_host_regex(pattern: &str) -> String {
  let escape = |s: &str| s.replace('.', "\\.");
  if let Some(domain) = pattern.strip_prefix("*.") {
    format!("(?:[a-z0-9-]+\\.)+{}", escape(domain))
  } else {
    escape(pattern)
  }
}

pub(crate) fn allowed_referer_regex(site: &Site) -> String {
  let mut hosts = BTreeSet::new();
  hosts.insert(site.hostname.clone());
  if let Some(gate) = &site.gate
    && let Ok(url) = reqwest::Url::parse(&gate.login)
    && let Some(host) = url.host_str()
  {
    hosts.insert(host.to_ascii_lowercase());
  }
  for r in &site.allow_referers {
    hosts.insert(r.clone());
  }
  let alts: Vec<String> =
    hosts.iter().map(|h| referer_host_regex(h)).collect();
  format!("^(?i)https?://(?:{})(?::[0-9]+)?(?:/|$)", alts.join("|"))
}

pub(super) fn render_access_controls(
  out: &mut String,
  site: &Site,
  trusted_proxies: &[String],
) {
  let ip_matcher = if trusted_proxies.is_empty() {
    "remote_ip"
  } else {
    "client_ip"
  };
  if site.allow_ips_configured && site.allow_ips.is_empty() {
    out.push_str("\trespond 403\n");
  } else if !site.allow_ips.is_empty() {
    writeln!(
      out,
      "\t@wharf_allow_ips not {ip_matcher} {}\n\trespond @wharf_allow_ips 403",
      site.allow_ips.join(" ")
    )
    .unwrap();
  }
  if !site.internal && !site.internal_paths.is_empty() {
    let ranges = if site.internal_ranges.is_empty() {
      "127.0.0.0/8 ::1/128".to_string()
    } else {
      site.internal_ranges.join(" ")
    };
    let paths = expand_guard_paths(&site.internal_paths);
    writeln!(
      out,
      "\t@wharf_internal_paths {{\n\t\tpath {}\n\t\tnot {ip_matcher} {ranges}\n\t}}\n\trespond @wharf_internal_paths 403",
      paths.join(" ")
    )
    .unwrap();
  }
  if !site.deny_paths.is_empty() {
    let paths = expand_guard_paths(&site.deny_paths);
    let status = site.deny_status.unwrap_or(404);
    writeln!(
      out,
      "\t@wharf_deny_path path {}\n\trespond @wharf_deny_path {status}",
      paths.join(" ")
    )
    .unwrap();
  }
  if !site.allow_methods.is_empty() {
    let methods = site.allow_methods.join(" ");
    let allow_header = site.allow_methods.join(", ");
    if site.gate.is_some() {
      writeln!(
        out,
        "\t@wharf_disallow_method {{\n\t\tnot method {methods}\n\t\tnot path /_wharf/*\n\t}}"
      )
      .unwrap();
    } else {
      writeln!(out, "\t@wharf_disallow_method not method {methods}")
        .unwrap();
    }
    writeln!(
      out,
      "\theader @wharf_disallow_method Allow \"{allow_header}\"\n\trespond @wharf_disallow_method 405"
    )
    .unwrap();
  }
  if !site.allow_referers.is_empty() {
    let regex = allowed_referer_regex(site);
    out.push_str("\t@wharf_bad_referer {\n");
    if site.gate.is_some() {
      out.push_str("\t\tnot path /_wharf/*\n");
    }
    writeln!(
      out,
      "\t\theader_regexp Referer \".+\"\n\t\tnot header_regexp Referer `{regex}`\n\t}}\n\trespond @wharf_bad_referer 403"
    )
    .unwrap();
  }
}

pub(super) fn render_response_headers(
  out: &mut String,
  spec: &GatewaySpec,
  site: &Site,
) {
  if site.security_headers {
    out.push_str("\theader {\n");
    if spec.tls != GatewayTls::Off {
      out.push_str(
        "\t\tStrict-Transport-Security \"max-age=31536000\"\n",
      );
    }
    out.push_str("\t\tX-Frame-Options \"SAMEORIGIN\"\n");
    out.push_str("\t\tX-Content-Type-Options \"nosniff\"\n");
    out.push_str(
      "\t\tReferrer-Policy \"strict-origin-when-cross-origin\"\n",
    );
    out.push_str("\t}\n");
  }
  if site.noindex {
    out.push_str("\theader X-Robots-Tag \"noindex, nofollow\"\n");
  }
  if !site.headers.response_set.is_empty()
    || !site.headers.response_remove.is_empty()
  {
    out.push_str("\theader {\n");
    for (name, value) in &site.headers.response_set {
      writeln!(out, "\t\t{name} {}", caddy_quote(value)).unwrap();
    }
    for name in &site.headers.response_remove {
      writeln!(out, "\t\t-{name}").unwrap();
    }
    out.push_str("\t}\n");
  }
}

pub(crate) fn path_specificity_key(
  path: &str,
) -> (bool, std::cmp::Reverse<usize>, &str) {
  (
    path.ends_with("/*"),
    std::cmp::Reverse(path.strip_suffix("/*").unwrap_or(path).len()),
    path,
  )
}

pub(crate) fn uses_handle_paths(site: &Site) -> bool {
  site.default_path.is_some()
    || !site.path_redirects.is_empty()
    || site
      .paths
      .iter()
      .any(|p| p.strip_prefix || p.rewrite.is_some())
}

pub(crate) fn well_known_content_type(body: &str) -> &'static str {
  let trimmed = body.trim();
  if (trimmed.starts_with('{') || trimmed.starts_with('['))
    && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
  {
    "application/json; charset=utf-8"
  } else {
    "text/plain; charset=utf-8"
  }
}

pub(super) fn render_well_known(out: &mut String, site: &Site) {
  for (idx, (rel, body)) in site.well_known.iter().enumerate() {
    let content_type = well_known_content_type(body);
    writeln!(
      out,
      "\t@wharf_wk_{idx} {{\n\t\tmethod GET HEAD\n\t\tpath /.well-known/{rel}\n\t}}\n\theader @wharf_wk_{idx} Content-Type \"{content_type}\"\n\trespond @wharf_wk_{idx} <<{WELL_KNOWN_END}"
    )
    .unwrap();
    for line in body.lines() {
      if !line.is_empty() {
        out.push('\t');
        out.push_str(line);
      }
      out.push('\n');
    }
    writeln!(out, "\t{WELL_KNOWN_END} 200").unwrap();
  }
}

pub(crate) fn cors_defaults(
  cors: &RouteCorsSpec,
) -> (String, String, u32) {
  let methods = if cors.methods.is_empty() {
    "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string()
  } else {
    cors.methods.join(", ")
  };
  let headers = if cors.headers.is_empty() {
    "Authorization, Content-Type".to_string()
  } else {
    cors.headers.join(", ")
  };
  let max_age = cors.max_age.unwrap_or(600);
  (methods, headers, max_age)
}

pub(crate) fn cors_allowed_origin_regex(
  origins: &[String],
) -> String {
  let escaped: Vec<String> =
    origins.iter().map(|o| o.replace('.', "\\.")).collect();
  format!("^(?:{})$", escaped.join("|"))
}

pub(super) fn render_cors(out: &mut String, site: &Site) {
  let Some(cors) = &site.cors else {
    return;
  };
  let (methods, headers, max_age) = cors_defaults(cors);
  if cors.origins.iter().any(|o| o == "*") {
    writeln!(
      out,
      "\t@wharf_cors_preflight {{\n\t\tmethod OPTIONS\n\t\theader Origin *\n\t\theader Access-Control-Request-Method *\n\t}}\n\theader {{\n\t\tAccess-Control-Allow-Origin \"*\"\n\t\tAccess-Control-Allow-Methods \"{methods}\"\n\t\tAccess-Control-Allow-Headers \"{headers}\"\n\t}}\n\theader @wharf_cors_preflight Access-Control-Max-Age \"{max_age}\"\n\trespond @wharf_cors_preflight 204"
    )
    .unwrap();
    return;
  }
  let regex = cors_allowed_origin_regex(&cors.origins);
  writeln!(
    out,
    "\t@wharf_cors_origin header_regexp Origin `{regex}`\n\t@wharf_cors_preflight {{\n\t\tmethod OPTIONS\n\t\theader_regexp Origin `{regex}`\n\t\theader Access-Control-Request-Method *\n\t}}"
  )
  .unwrap();
  out.push_str("\theader @wharf_cors_origin {\n");
  out.push_str(
    "\t\tAccess-Control-Allow-Origin \"{http.request.header.Origin}\"\n",
  );
  writeln!(out, "\t\tAccess-Control-Allow-Methods \"{methods}\"")
    .unwrap();
  writeln!(out, "\t\tAccess-Control-Allow-Headers \"{headers}\"")
    .unwrap();
  if cors.credentials {
    out.push_str("\t\tAccess-Control-Allow-Credentials \"true\"\n");
  }
  out.push_str("\t\t+Vary \"Origin\"\n\t}\n");
  writeln!(
    out,
    "\theader @wharf_cors_preflight Access-Control-Max-Age \"{max_age}\"\n\trespond @wharf_cors_preflight 204"
  )
  .unwrap();
}

pub(crate) fn effective_max_body_mb(site: &Site) -> Option<u32> {
  site.max_body_mb.or_else(|| {
    (site.profile == Some(RouteProfile::LargeUpload))
      .then_some(DEFAULT_LARGE_UPLOAD_MB)
  })
}

pub(crate) fn effective_compress(site: &Site) -> bool {
  let skip_compress = site.profile == Some(RouteProfile::Stream)
    || matches!(
      site.upstream_protocol,
      Some(UpstreamProtocol::Grpc | UpstreamProtocol::Grpcs)
    );
  site.compress && !skip_compress
}

pub(crate) fn effective_upstream_timeout(
  site: &Site,
) -> Option<(u32, u32)> {
  if let Some(secs) = site.upstream_timeout_secs {
    return Some((secs, secs));
  }
  match site.profile {
    Some(RouteProfile::Stream) => Some((600, 600)),
    Some(RouteProfile::LongConn | RouteProfile::LargeUpload) => {
      Some((600, 1800))
    }
    None => None,
  }
}

pub(crate) fn apply_path_redirect(
  rule: &PathRedirect,
  req_path: &str,
) -> Option<(u16, String, bool)> {
  if !caddy_path_matches(&rule.from, req_path) {
    return None;
  }
  let code = rule.status.unwrap_or(301);
  if let Some(prefix) = rule.to.strip_suffix("/*") {
    let strip = rule.from.strip_suffix("/*").unwrap_or(&rule.from);
    let suffix = req_path.strip_prefix(strip).unwrap_or(req_path);
    Some((code, format!("{prefix}{suffix}"), true))
  } else {
    Some((code, rule.to.clone(), false))
  }
}

pub(crate) fn rewrite_site_path(
  p: &SitePath,
  req_path: &str,
) -> String {
  if p.strip_prefix {
    let strip = p.path.strip_suffix("/*").unwrap_or(&p.path);
    let stripped = req_path.strip_prefix(strip).unwrap_or(req_path);
    if stripped.is_empty() {
      "/".to_string()
    } else {
      stripped.to_string()
    }
  } else if let Some(rewrite) = &p.rewrite {
    if let (Some(from_prefix), Some(to_prefix)) =
      (p.path.strip_suffix('*'), rewrite.strip_suffix('*'))
    {
      req_path.replacen(from_prefix, to_prefix, 1)
    } else {
      rewrite.clone()
    }
  } else {
    req_path.to_string()
  }
}

pub(crate) fn sorted_path_redirects(
  site: &Site,
) -> Vec<&PathRedirect> {
  let mut redirects: Vec<_> = site.path_redirects.iter().collect();
  redirects.sort_by_key(|r| path_specificity_key(&r.from));
  redirects
}

pub(crate) fn sorted_site_paths(site: &Site) -> Vec<&SitePath> {
  let mut paths: Vec<&SitePath> = site.paths.iter().collect();
  paths.sort_by_key(|p| path_specificity_key(&p.path));
  paths
}

pub(super) fn render_traffic_controls(out: &mut String, site: &Site) {
  if let Some(mb) = effective_max_body_mb(site) {
    writeln!(out, "\trequest_body {{\n\t\tmax_size {mb}MB\n\t}}")
      .unwrap();
  }
  if effective_compress(site) {
    out.push_str("\tencode zstd gzip\n");
  }
  if site.cache_static {
    writeln!(
      out,
      "\t@wharf_static {{\n\t\tmethod GET HEAD\n\t\tpath {}\n\t}}\n\theader @wharf_static ?Cache-Control \"public, max-age=604800\"",
      STATIC_CACHE_PATTERNS.join(" ")
    )
    .unwrap();
  }
  if let Some(max) = site.max_in_flight {
    writeln!(out, "\twharf_inflight {max} 2s").unwrap();
  }
}

fn render_reverse_proxy_body(
  out: &mut String,
  site: &Site,
  indent: &str,
  trusted_proxies: &[String],
  primary: bool,
  upstream_host: Option<&str>,
) {
  // CLI 经本站的 WebSocket 重载入口时，给在途请求留出返回结果的时间。
  // 换机回退也靠重载断开旧连接，留太久 agent 会一直挂在旧控制面上。
  if primary && site.core_route {
    writeln!(out, "{indent}stream_close_delay 10s").unwrap();
  }
  if let Some(retry) = &site.upstream_retry {
    if retry.duration_secs != Some(0) {
      let dur = retry.duration_secs.unwrap_or(8);
      let interval = retry.interval_ms.unwrap_or(250);
      writeln!(out, "{indent}lb_try_duration {dur}s").unwrap();
      writeln!(out, "{indent}lb_try_interval {interval}ms").unwrap();
      if let Some(r) = retry.retries.filter(|n| *n > 0) {
        writeln!(out, "{indent}lb_retries {r}").unwrap();
      }
      if retry.non_idempotent {
        writeln!(
          out,
          "{indent}lb_retry_match method GET HEAD OPTIONS PUT DELETE POST PATCH"
        )
        .unwrap();
      } else {
        writeln!(
          out,
          "{indent}lb_retry_match method GET HEAD OPTIONS"
        )
        .unwrap();
      }
    }
  } else {
    writeln!(out, "{indent}import wharf_upstream").unwrap();
    if primary && !site.upstream_backups.is_empty() {
      writeln!(out, "{indent}lb_retry_match method GET HEAD OPTIONS")
        .unwrap();
    }
  }
  if primary && !site.upstream_backups.is_empty() {
    writeln!(out, "{indent}lb_policy first").unwrap();
    writeln!(out, "{indent}fail_duration 30s").unwrap();
    writeln!(out, "{indent}max_fails 2").unwrap();
    writeln!(out, "{indent}unhealthy_status 502 503 504").unwrap();
  }
  if matches!(
    site.profile,
    Some(RouteProfile::Stream | RouteProfile::LongConn)
  ) || matches!(
    site.upstream_protocol,
    Some(UpstreamProtocol::Grpc | UpstreamProtocol::Grpcs)
  ) {
    writeln!(out, "{indent}flush_interval -1").unwrap();
  }
  let mut transport = Vec::new();
  if primary {
    match site.upstream_protocol {
      Some(UpstreamProtocol::Https) => {
        transport.push("tls".to_string());
        if site.upstream_tls_insecure {
          transport.push("tls_insecure_skip_verify".to_string());
        }
      }
      Some(UpstreamProtocol::H2c | UpstreamProtocol::Grpc) => {
        transport.push("versions h2c 2".to_string());
      }
      Some(UpstreamProtocol::Grpcs) => {
        transport.push("versions 2".to_string());
        transport.push("tls".to_string());
        if site.upstream_tls_insecure {
          transport.push("tls_insecure_skip_verify".to_string());
        }
      }
      None | Some(UpstreamProtocol::Http) => {}
    }
  }
  if let Some((resp_secs, rw_secs)) = effective_upstream_timeout(site)
  {
    transport.push(format!("response_header_timeout {resp_secs}s"));
    transport.push(format!("read_timeout {rw_secs}s"));
    transport.push(format!("write_timeout {rw_secs}s"));
  }
  if !transport.is_empty() {
    writeln!(out, "{indent}transport http {{").unwrap();
    for line in transport {
      writeln!(out, "{indent}\t{line}").unwrap();
    }
    writeln!(out, "{indent}}}").unwrap();
  }
  if let Some(host) = upstream_host {
    writeln!(out, "{indent}header_up Host {host}").unwrap();
  }
  for (name, value) in &site.headers.request_set {
    if upstream_host.is_none() || !name.eq_ignore_ascii_case("host") {
      writeln!(
        out,
        "{indent}header_up {name} {}",
        caddy_quote(value)
      )
      .unwrap();
    }
  }
  for name in &site.headers.request_remove {
    if upstream_host.is_none() || !name.eq_ignore_ascii_case("host") {
      writeln!(out, "{indent}header_up -{name}").unwrap();
    }
  }
  if site.error_page_404.is_some() {
    let snippet = err404_snippet_name(&site.hostname);
    writeln!(
      out,
      "{indent}@wharf_404 status 404\n{indent}handle_response @wharf_404 {{\n{indent}\timport {snippet}\n{indent}}}"
    )
    .unwrap();
  }
  if site.mask_5xx {
    let ip_matcher = if trusted_proxies.is_empty() {
      "remote_ip"
    } else {
      "client_ip"
    };
    let ranges = if site.internal_ranges.is_empty() {
      "127.0.0.0/8 ::1/128".to_string()
    } else {
      site.internal_ranges.join(" ")
    };
    writeln!(
      out,
      "{indent}@wharf_5xx status 5xx\n{indent}handle_response @wharf_5xx {{\n{indent}\t@wharf_mask_internal {ip_matcher} {ranges}\n{indent}\thandle @wharf_mask_internal {{\n{indent}\t\tcopy_response\n{indent}\t}}\n{indent}\thandle {{\n{indent}\t\timport wharf_mask_5xx\n{indent}\t}}\n{indent}}}"
    )
    .unwrap();
  }
}

pub(super) fn render_paths_and_upstreams(
  out: &mut String,
  site: &Site,
  trusted_proxies: &[String],
) {
  if let Some(target) = &site.default_path {
    writeln!(out, "\thandle / {{\n\t\tredir * {target} 302\n\t}}")
      .unwrap();
  }
  if !site.path_redirects.is_empty() {
    for rule in sorted_path_redirects(site) {
      let code = rule.status.unwrap_or(301);
      if let Some(prefix) = rule.to.strip_suffix("/*") {
        let strip =
          rule.from.strip_suffix("/*").unwrap_or(&rule.from);
        writeln!(
          out,
          "\thandle {} {{\n\t\troute {{\n\t\t\turi strip_prefix {strip}\n\t\t\tredir * {prefix}{{uri}} {code}\n\t\t}}\n\t}}",
          rule.from
        )
        .unwrap();
      } else {
        writeln!(
          out,
          "\thandle {} {{\n\t\tredir * {} {code}\n\t}}",
          rule.from, rule.to
        )
        .unwrap();
      }
    }
  }
  if uses_handle_paths(site) {
    for p in sorted_site_paths(site) {
      if p.strip_prefix {
        let strip = p.path.strip_suffix("/*").unwrap_or(&p.path);
        writeln!(
          out,
          "\thandle {} {{\n\t\turi strip_prefix {strip}\n\t\treverse_proxy {} {{",
          p.path, p.upstream
        )
        .unwrap();
        render_reverse_proxy_body(
          out,
          site,
          "\t\t\t",
          trusted_proxies,
          false,
          p.upstream_host.as_deref(),
        );
        out.push_str("\t\t}\n\t}\n");
      } else if let Some(rewrite) = &p.rewrite {
        writeln!(out, "\thandle {} {{", p.path).unwrap();
        if let (Some(from_prefix), Some(to_prefix)) =
          (p.path.strip_suffix('*'), rewrite.strip_suffix('*'))
        {
          writeln!(
            out,
            "\t\turi replace {from_prefix} {to_prefix} 1"
          )
          .unwrap();
        } else {
          writeln!(out, "\t\trewrite * {rewrite}").unwrap();
        }
        writeln!(out, "\t\treverse_proxy {} {{", p.upstream).unwrap();
        render_reverse_proxy_body(
          out,
          site,
          "\t\t\t",
          trusted_proxies,
          false,
          p.upstream_host.as_deref(),
        );
        out.push_str("\t\t}\n\t}\n");
      } else {
        writeln!(
          out,
          "\thandle {} {{\n\t\treverse_proxy {} {{",
          p.path, p.upstream
        )
        .unwrap();
        render_reverse_proxy_body(
          out,
          site,
          "\t\t\t",
          trusted_proxies,
          false,
          p.upstream_host.as_deref(),
        );
        out.push_str("\t\t}\n\t}\n");
      }
    }
  } else {
    // 存量无路径增强时保持原有裸 reverse_proxy 渲染，确保升级零漂移。
    for p in &site.paths {
      writeln!(out, "\treverse_proxy {} {} {{", p.path, p.upstream)
        .unwrap();
      render_reverse_proxy_body(
        out,
        site,
        "\t\t",
        trusted_proxies,
        false,
        p.upstream_host.as_deref(),
      );
      out.push_str("\t}\n");
    }
  }
  let upstreams = if site.upstream_backups.is_empty() {
    site.upstream.clone()
  } else {
    format!("{} {}", site.upstream, site.upstream_backups.join(" "))
  };
  writeln!(out, "\treverse_proxy {upstreams} {{").unwrap();
  render_reverse_proxy_body(
    out,
    site,
    "\t\t",
    trusted_proxies,
    true,
    None,
  );
  out.push_str("\t}\n}\n");
}

#[cfg(test)]
#[path = "route_rules_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "route_advanced_tests.rs"]
mod advanced_tests;
