//! 校验插入 Caddyfile 的配置值，以及自定义片段的修改权限。

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, Layer, Plan},
  spec::{
    GatewaySpec, PathRedirect, RouteCorsSpec, RouteHeadersSpec,
    RouteInjectSpec, RouteSpec, SsoMode, UpstreamRetrySpec,
  },
};

pub(crate) fn normalized_caddy(raw: Option<&str>) -> Option<&str> {
  raw.filter(|s| !s.trim().is_empty())
}

pub(crate) fn route_caddy_changed(
  before: Option<&RouteSpec>,
  after: Option<&RouteSpec>,
) -> bool {
  normalized_caddy(before.and_then(|r| r.caddy.as_deref()))
    != normalized_caddy(after.and_then(|r| r.caddy.as_deref()))
    || before.map_or(&[][..], |r| r.snippets.as_slice())
      != after.map_or(&[][..], |r| r.snippets.as_slice())
    || before.is_some_and(|r| r.core_mesh_only)
      != after.is_some_and(|r| r.core_mesh_only)
    || before.and_then(|r| r.tls_cert.as_deref())
      != after.and_then(|r| r.tls_cert.as_deref())
    || before.and_then(|r| r.tls_key.as_deref())
      != after.and_then(|r| r.tls_key.as_deref())
    || before.and_then(|r| r.inject.as_ref())
      != after.and_then(|r| r.inject.as_ref())
}

fn caddy_field(spec: Option<&Value>) -> Option<&str> {
  normalized_caddy(spec?.get("caddy")?.as_str())
}

fn core_mesh_field(spec: Option<&Value>) -> bool {
  spec
    .and_then(|spec| spec.get("core_mesh_only"))
    .and_then(Value::as_bool)
    == Some(true)
}

fn tls_secret_field<'a>(
  spec: Option<&'a Value>,
  key: &str,
) -> Option<&'a str> {
  spec?.get(key)?.as_str()
}

pub(crate) fn require_route_caddy(
  plan: &Plan,
  admin: bool,
) -> Result<(), ApiError> {
  if !admin
    && plan.items.iter().any(|item| {
      if item.layer != Layer::Config {
        return false;
      }
      let before = item.before.as_ref();
      let after = item.after.as_ref();
      let changed = |key: &str| {
        before.and_then(|v| v.get(key))
          != after.and_then(|v| v.get(key))
      };
      if item.address.starts_with("gateway/") {
        return ["snippets", "extra_d", "scanner"]
          .into_iter()
          .any(changed)
          || (before.and_then(|v| v.get("extra_d")).is_some()
            && changed("server"));
      }
      item.action != Action::Delete
        && item.address.starts_with("route/")
        && (changed("snippets")
          || changed("inject")
          || caddy_field(before) != caddy_field(after)
          || core_mesh_field(before) != core_mesh_field(after)
          || tls_secret_field(before, "tls_cert")
            != tls_secret_field(after, "tls_cert")
          || tls_secret_field(before, "tls_key")
            != tls_secret_field(after, "tls_key"))
    })
  {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "修改自定义 Caddy 配置、网页注入脚本、控制面组网限制或自带证书需要 admin 权限",
    ));
  }
  Ok(())
}

fn has_control_chars(text: &str) -> bool {
  text.bytes().enumerate().any(|(i, b)| match b {
    b'\n' | b'\t' => false,
    b'\r' => text.as_bytes().get(i + 1) != Some(&b'\n'),
    _ => b.is_ascii_control(),
  })
}

fn has_env_placeholder(text: &str) -> bool {
  text.contains("{$")
    || text
      .as_bytes()
      .windows(5)
      .any(|s| s.eq_ignore_ascii_case(b"{env."))
}

fn has_route_caddy_placeholder(text: &str) -> bool {
  has_env_placeholder(text)
    || text
      .as_bytes()
      .windows(6)
      .any(|s| s.eq_ignore_ascii_case(b"{file."))
    || text
      .as_bytes()
      .windows(8)
      .any(|s| s.eq_ignore_ascii_case(b"{system."))
}

pub(crate) fn check_custom_caddy_boundaries(
  text: &str,
) -> Result<(), &'static str> {
  if text.len() > 8000 {
    return Err("太长，最多 8000 个字符");
  }
  if has_control_chars(text) {
    return Err("里不能使用控制字符或孤立的回车");
  }
  if has_env_placeholder(text) {
    return Err("里不能使用 {$ 或 {env. 环境变量占位符");
  }

  let mut rest = text;
  let mut depth = 0;
  loop {
    rest = rest.trim_start_matches(char::is_whitespace);
    let Some(first) = rest.chars().next() else {
      break;
    };
    if first == '#' {
      let end = rest.find('\n').unwrap_or(rest.len());
      // Caddy 在忽略注释前处理反斜杠，可能延续逻辑行。
      if rest[..end].contains('\\') {
        return Err("的注释里不能使用反斜杠");
      }
      rest = &rest[end..];
      continue;
    }
    if matches!(first, '"' | '`') {
      rest = after_quoted_token(rest, first)?;
      if !rest.is_empty()
        && !rest.starts_with([' ', '\t', '\n', '\r'])
      {
        return Err("的引号参数后需要空白");
      }
      continue;
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let (token, tail) = rest.split_at(end);
    rest = tail;
    // 渲染前会去掉行尾空白；独立的反斜杠还会跨过空白影响下一个 token。
    if token == "\\"
      || (token.ends_with('\\')
        && rest
          .split('\n')
          .next()
          .is_some_and(|s| s.trim().is_empty()))
    {
      return Err("里不能使用反斜杠续行");
    }
    if token.starts_with("<<") {
      return Err("里不能使用 heredoc");
    }
    if token.contains(['"', '`', '#']) {
      return Err("的参数含引号或 #，请用双引号包裹");
    }
    match token {
      "{" => depth += 1,
      "}" if depth == 0 => {
        return Err("里的 } 多了，不能跳出这个域名的站点块");
      }
      "}" => depth -= 1,
      _ if !balanced_token(token) => {
        return Err("里的参数括号没有配对");
      }
      _ => {}
    }
  }
  if depth != 0 {
    return Err("里的括号没有配对");
  }
  Ok(())
}

pub(crate) fn check_custom_caddy(text: &str) -> Result<(), String> {
  check_custom_caddy_boundaries(text).map_err(str::to_owned)?;
  check_caddy_lines(text, true)
}

pub(crate) fn validate_gateway_snippets(
  name: &str,
  spec: &GatewaySpec,
) -> Result<(), ApiError> {
  if spec.snippets.is_empty()
    && spec.extra_d.is_empty()
    && spec.scanner.is_none()
  {
    return Ok(());
  }
  let bad =
    |msg: &str| ApiError::invalid(format!("网关 {name}：{msg}"));
  if spec.kind != wharf_api_types::spec::GatewayKind::Caddy {
    return Err(bad("Caddy 片段和扫描规则仅支持 Caddy 网关"));
  }
  if spec.snippets.len() > 32 || spec.extra_d.len() > 32 {
    return Err(bad("命名片段和托管文件各最多 32 个"));
  }
  for (key, text) in spec.snippets.iter().chain(&spec.extra_d) {
    wharf_api_types::validate_name("片段", key)?;
    if text.trim().is_empty() || has_route_caddy_placeholder(text) {
      return Err(bad(
        "片段不能为空，也不能包含环境、文件或系统占位符",
      ));
    }
    // 独立片段必须能够在没有宿主机依赖的情况下搬家。
    if text
      .split_whitespace()
      .any(|token| token.trim_matches(['"', '`']) == "import")
    {
      return Err(bad("托管片段不支持嵌套 import"));
    }
  }
  for (key, text) in &spec.snippets {
    check_custom_caddy(text)
      .map_err(|err| bad(&format!("片段 {key}：{err}")))?;
  }
  for (key, text) in &spec.extra_d {
    check_custom_caddy_boundaries(text)
      .map_err(|err| bad(&format!("托管文件 {key}：{err}")))?;
    check_caddyfile(text)
      .map_err(|err| bad(&format!("托管文件 {key}：{err}")))?;
    if text.trim_start().starts_with('{') {
      return Err(bad("托管文件不支持全局选项块"));
    }
  }
  if let Some(scanner) = &spec.scanner {
    if scanner.paths.len() > 64 || scanner.user_agents.len() > 64 {
      return Err(bad("扫描路径和 UA 各最多 64 条"));
    }
    for path in &scanner.paths {
      validate_route_path(path).map_err(bad)?;
    }
    if scanner.user_agents.iter().any(|ua| {
      ua.is_empty()
        || ua.len() > 128
        || ua.chars().any(|c| {
          c.is_control() || matches!(c, '{' | '}' | '"' | '`' | '\\')
        })
    }) {
      return Err(bad("扫描 UA 需要 1～128 字节的普通文本"));
    }
  }
  Ok(())
}

pub(crate) fn check_caddyfile(text: &str) -> Result<(), String> {
  if has_control_chars(text) {
    return Err("不能使用控制字符或孤立的回车".into());
  }
  check_caddy_lines(text, false)
}

fn check_caddy_lines(text: &str, route: bool) -> Result<(), String> {
  let mut rest = text.trim_start_matches('\u{feff}');
  let mut depth = 0;
  let mut line = 1;
  let mut first_file_line = true;
  while !rest.is_empty() {
    let start_line = line;
    let bad = |reason: &str| format!("第 {start_line} 行：{reason}");
    let mut tokens = Vec::new();
    loop {
      rest = rest
        .trim_start_matches(|c: char| c != '\n' && c.is_whitespace());
      if rest.starts_with('#') {
        rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
      }
      if let Some(tail) = rest.strip_prefix('\n') {
        rest = tail;
        line += 1;
        break;
      }
      let Some(first) = rest.chars().next() else {
        break;
      };
      if matches!(first, '"' | '`') {
        let tail = after_quoted_token(rest, first).map_err(bad)?;
        line += rest[..rest.len() - tail.len()]
          .bytes()
          .filter(|&b| b == b'\n')
          .count();
        rest = tail;
        tokens.push("");
        continue;
      }
      let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
      let (token, tail) = rest.split_at(end);
      rest = tail;
      let next_line = tail.starts_with(['\n', '\r']);
      if !route
        && let Some(marker) = token.strip_prefix("<<")
        && next_line
      {
        if marker.is_empty() || !ascii_with(marker, b"_-") {
          return Err(bad("heredoc 标记不合法"));
        }
        let (tail, skipped) = after_heredoc(tail, marker)
          .ok_or_else(|| bad("heredoc 没有结束标记或缩进不一致"))?;
        rest = tail;
        line += skipped;
        tokens.push("");
      } else if !route && next_line && token.ends_with('\\') {
        if token.len() > 1 {
          tokens.push(&token[..token.len() - 1]);
        }
        rest = tail
          .trim_start_matches('\r')
          .strip_prefix('\n')
          .unwrap_or(tail);
        line += 1;
      } else {
        tokens.push(token);
      }
    }
    let Some(&first) = tokens.first() else {
      continue;
    };
    if tokens.contains(&"}") {
      if tokens.len() != 1 || depth == 0 {
        return Err(bad("} 必须单独成行并与 { 配对"));
      }
      depth -= 1;
    } else {
      let site_level = depth == 0;
      if let Some(open) = tokens.iter().position(|&t| t == "{") {
        if open + 1 != tokens.len()
          || (open == 0 && (route || !first_file_line))
        {
          return Err(bad(
            "{ 必须在行尾；只有文件开头的全局选项块可单独写 {",
          ));
        }
        depth += 1;
      }
      if let Some(matcher) = first.strip_prefix('@')
        && (matcher.is_empty()
          || !ascii_with(matcher, b"_.-")
          || tokens.len() == 1)
      {
        return Err(bad("命名匹配器需要名称和参数或配置块"));
      }
      if route
        && site_level
        && matches!(
          first,
          "auto_https"
            | "admin"
            | "local_certs"
            | "order"
            | "http_port"
            | "https_port"
            | "layer4"
            | "servers"
            | "email"
        )
      {
        return Err(bad(&format!(
          "不能把全局指令 `{first}` 写在单路由片段里"
        )));
      }
      if route
        && tokens.len() == 1
        && matches!(
          first,
          "respond"
            | "redir"
            | "header"
            | "reverse_proxy"
            | "rewrite"
            | "uri"
            | "import"
            | "root"
            | "handle"
            | "handle_path"
            | "route"
            | "encode"
            | "basic_auth"
            | "rate_limit"
        )
      {
        return Err(bad(&format!("指令 `{first}` 缺少参数或配置块")));
      }
    }
    first_file_line = false;
  }
  if depth != 0 {
    return Err(format!("第 {line} 行：块括号没有配对"));
  }
  Ok(())
}

fn after_heredoc<'a>(
  text: &'a str,
  marker: &str,
) -> Option<(&'a str, usize)> {
  let mut lines = text.split_inclusive('\n');
  lines.next()?;
  let body = &text[text.find('\n')? + 1..];
  let mut offset = 0;
  for (i, raw) in lines.enumerate() {
    let trimmed = raw.trim_start_matches([' ', '\t']);
    if let Some(tail) = trimmed.strip_prefix(marker)
      && (tail.is_empty() || tail.starts_with(char::is_whitespace))
    {
      let indent = &raw[..raw.len() - trimmed.len()];
      if body[..offset]
        .lines()
        .all(|line| line.is_empty() || line.starts_with(indent))
      {
        return Some((
          &body[offset + indent.len() + marker.len()..],
          i + 1,
        ));
      }
      return None;
    }
    offset += raw.len();
  }
  None
}

fn after_quoted_token(
  text: &str,
  quote: char,
) -> Result<&str, &'static str> {
  let mut chars = text.char_indices().skip(1);
  while let Some((i, c)) = chars.next() {
    if c == quote {
      return Ok(&text[i + 1..]);
    }
    if quote == '"' && c == '\\' {
      chars.next();
    }
  }
  Err("里的引号或转义未闭合")
}

fn balanced_token(token: &str) -> bool {
  let mut depth = 0;
  for b in token.bytes() {
    match b {
      b'{' => depth += 1,
      b'}' if depth == 0 => return false,
      b'}' => depth -= 1,
      _ => {}
    }
  }
  depth == 0
}

fn ascii_with(text: &str, extra: &[u8]) -> bool {
  text
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn valid_port(port: &str) -> bool {
  (1..=5).contains(&port.len())
    && !port.starts_with('0')
    && port.bytes().all(|b| b.is_ascii_digit())
    && port.parse::<u16>().is_ok()
}

pub(crate) fn valid_host(host: &str) -> bool {
  if let Some(ip) =
    host.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
  {
    return ip.parse::<Ipv6Addr>().is_ok();
  }
  host.parse::<Ipv4Addr>().is_ok()
    || (host.len() <= 253
      && host.bytes().any(|b| b.is_ascii_alphabetic() || b == b'-')
      && host.split('.').all(|label| {
        (1..=63).contains(&label.len())
          && !label.starts_with('-')
          && !label.ends_with('-')
          && ascii_with(label, b"-")
      }))
}

pub(crate) fn valid_upstream(up: &str) -> bool {
  up.len() <= 265
    && up.rsplit_once(':').is_some_and(|(host, port)| {
      valid_host(host) && valid_port(port)
    })
}

pub(crate) fn valid_http_host(host: &str) -> bool {
  valid_host(host) || valid_upstream(host)
}

fn unambiguous_path(path: &str) -> bool {
  !path.contains("//")
    && !path.split('/').any(|p| matches!(p, "." | ".."))
}

pub(crate) fn validate_route_path(
  path: &str,
) -> Result<(), &'static str> {
  if path.len() > 200
    || !path.starts_with('/')
    || !ascii_with(path, b"/_-.*")
  {
    return Err(
      "要以 / 开头，最多 200 字节，只能用字母、数字和 / _ - . *",
    );
  }
  if !unambiguous_path(path) {
    return Err("不能包含 //、. 或 .. 路径段");
  }
  let base = path.strip_suffix("/*").unwrap_or(path);
  if base.contains('*') {
    return Err("通配符只能放在末尾的 /*");
  }
  let norm = base.trim_end_matches('/');
  if norm.is_empty()
    || norm
      .split('/')
      .nth(1)
      .is_some_and(|segment| segment.eq_ignore_ascii_case("_wharf"))
  {
    return Err("不能覆盖根路径或 /_wharf");
  }
  Ok(())
}

fn http_target(target: &str) -> Option<(&str, &str)> {
  if target.len() > 2048 {
    return None;
  }
  let rest = target
    .strip_prefix("https://")
    .or_else(|| target.strip_prefix("http://"))?;
  let (authority, path) =
    rest.split_at(rest.find('/').unwrap_or(rest.len()));
  let (host, port) = if authority.starts_with('[') {
    let (host, suffix) = authority.split_at(authority.find(']')? + 1);
    (
      host,
      if suffix.is_empty() {
        None
      } else {
        Some(suffix.strip_prefix(':')?)
      },
    )
  } else {
    authority
      .split_once(':')
      .map_or((authority, None), |(host, port)| (host, Some(port)))
  };
  (valid_host(host)
    && port.is_none_or(valid_port)
    && unambiguous_path(path))
  .then_some((host, path))
}

pub(crate) fn redirect_host(target: &str) -> Option<&str> {
  let (host, path) = http_target(target)?;
  (!path.ends_with('/') && ascii_with(path, b"/._~-")).then_some(host)
}

pub(crate) fn valid_public_url(url: &str) -> bool {
  http_target(url).is_some_and(|(_, path)| ascii_with(path, b"/._-"))
}

pub(crate) fn validate_public_url(
  url: Option<&str>,
) -> anyhow::Result<()> {
  anyhow::ensure!(
    url.is_none_or(valid_public_url),
    "--public-url / WHARF_PUBLIC_URL 不合法，须为 http(s)://主机[:端口][/路径]"
  );
  Ok(())
}

pub(crate) fn validate_route_hostname(
  host: &str,
  hostname: &str,
) -> Result<(), ApiError> {
  if crate::world::normalize_route_hostname(host)? != host
    || hostname != host
  {
    return Err(ApiError::invalid(format!(
      "路由 {host} 的域名未规范化或与资源名不一致"
    )));
  }
  Ok(())
}

pub(crate) fn validate_gateway(
  name: &str,
  spec: &GatewaySpec,
  old: Option<&GatewaySpec>,
) -> Result<(), ApiError> {
  wharf_api_types::validate_name("网关", name)?;
  if old.is_none_or(|old| old.image != spec.image)
    && spec.image.as_deref().is_some_and(|s| {
      s.is_empty() || s.contains(char::is_whitespace)
    })
  {
    return Err(ApiError::invalid(format!(
      "网关 {name} 的镜像名不能为空或含空白"
    )));
  }
  if old.is_none_or(|old| old.account != spec.account)
    && spec.account.as_deref().is_some_and(|s| s.trim().is_empty())
  {
    return Err(ApiError::invalid(format!(
      "网关 {name} 的账号名不能为空"
    )));
  }
  if spec.http_port == Some(0)
    && old.is_none_or(|old| old.http_port != spec.http_port)
    || spec.https_port == Some(0)
      && old.is_none_or(|old| old.https_port != spec.https_port)
  {
    return Err(ApiError::invalid(format!(
      "网关 {name} 的端口不能为 0"
    )));
  }
  if let Some(email) = &spec.email {
    validate_email(email).map_err(|msg| {
      ApiError::invalid(format!("网关 {name} 的邮箱{msg}"))
    })?;
  }
  Ok(())
}

pub(crate) fn validate_email(
  email: &str,
) -> Result<(), &'static str> {
  let invalid = "格式不合法，例如 ops@example.com";
  let (local, domain) = email.split_once('@').ok_or(invalid)?;
  if !(3..=254).contains(&email.len())
    || !(1..=64).contains(&local.len())
    || local.starts_with('.')
    || local.ends_with('.')
    || local.contains("..")
    || !ascii_with(local, b"._+-")
    || !ascii_with(domain, b".-")
    || domain.ends_with('.')
    || crate::world::normalize_hostname(domain).is_err()
  {
    return Err(invalid);
  }
  Ok(())
}

pub(crate) fn check_error_page(
  name: &str,
  page: &str,
) -> Result<(), ApiError> {
  if page.len() > 64 * 1024 {
    return Err(
      ApiError::invalid(format!("网关 {name} 的错误页超过 64 KB"))
        .with_hint("图片用外链，或压缩后再放"),
    );
  }
  if page.contains(crate::render::ERROR_PAGE_END) {
    return Err(ApiError::invalid(format!(
      "网关 {name} 的错误页里不能出现 {}",
      crate::render::ERROR_PAGE_END
    )));
  }
  if has_env_placeholder(page) {
    return Err(
      ApiError::invalid(format!(
        "网关 {name} 的错误页里不能使用环境变量占位符"
      ))
      .with_hint("改写 {$名字} 或 {env.名字}"),
    );
  }
  if has_control_chars(page) {
    return Err(ApiError::invalid(format!(
      "网关 {name} 的错误页里不能使用控制字符或孤立的回车"
    )));
  }
  Ok(())
}

pub(crate) fn check_route_error_page(
  host: &str,
  label: &str,
  page: &str,
) -> Result<(), ApiError> {
  if page.len() > 64 * 1024 {
    return Err(
      ApiError::invalid(format!("路由 {host} 的{label}超过 64 KB"))
        .with_hint("图片用外链，或压缩后再放"),
    );
  }
  if page.contains(crate::render::ERROR_PAGE_END) {
    return Err(ApiError::invalid(format!(
      "路由 {host} 的{label}里不能出现 {}",
      crate::render::ERROR_PAGE_END
    )));
  }
  if has_route_caddy_placeholder(page) {
    return Err(
      ApiError::invalid(format!(
        "路由 {host} 的{label}里不能使用敏感占位符"
      ))
      .with_hint(
        "避免使用 {$...}、{env....}、{file....}、{system....}",
      ),
    );
  }
  if has_control_chars(page) {
    return Err(ApiError::invalid(format!(
      "路由 {host} 的{label}里不能使用控制字符或孤立的回车"
    )));
  }
  Ok(())
}

pub(crate) fn valid_redirect_status(code: u16) -> bool {
  matches!(code, 301 | 302 | 307 | 308)
}

pub(crate) fn validate_rewrite_target(
  path: &str,
  rewrite: &str,
) -> Result<(), &'static str> {
  if rewrite.len() > 200
    || !rewrite.starts_with('/')
    || !ascii_with(rewrite, b"/_-.*")
  {
    return Err(
      "要以 / 开头，最多 200 字节，只能用字母、数字和 / _ - . *",
    );
  }
  if !unambiguous_path(rewrite) {
    return Err("不能包含 //、. 或 .. 路径段");
  }
  let base = rewrite.strip_suffix("/*").unwrap_or(rewrite);
  if base.contains('*') {
    return Err("通配符只能放在末尾的 /*");
  }
  let norm = base.trim_end_matches('/');
  if norm
    .split('/')
    .nth(1)
    .is_some_and(|segment| segment.eq_ignore_ascii_case("_wharf"))
  {
    return Err("不能重写到 /_wharf");
  }
  if rewrite.ends_with("/*") {
    if !path.ends_with("/*") {
      return Err("非前缀路径的 rewrite 不能以 /* 结尾");
    }
    if rewrite == path {
      return Err("rewrite 目标不能与原路径完全相同");
    }
  }
  Ok(())
}

fn safe_redirect_chars(text: &str) -> bool {
  !text.is_empty()
    && !text.bytes().any(|b| {
      b.is_ascii_control()
        || b.is_ascii_whitespace()
        || matches!(b, b'{' | b'}' | b'"' | b'`' | b'#' | b'\\')
    })
}

pub(crate) fn validate_default_path(
  target: &str,
) -> Result<(), &'static str> {
  if target.len() > 512 || !safe_redirect_chars(target) {
    return Err(
      "最多 512 字节，不能包含空白、控制字符或 { } \" ` # \\",
    );
  }
  if !target.starts_with('/') || target.starts_with("//") {
    return Err("要以单个 / 开头，不能是 // 开头的协议相对地址");
  }
  let path_part = target.split('?').next().unwrap_or(target);
  if path_part == "/" {
    return Err("不能设为 /（会导致无限跳转）");
  }
  if !unambiguous_path(path_part) {
    return Err("不能包含 //、. 或 .. 路径段");
  }
  if path_part
    .split('/')
    .nth(1)
    .is_some_and(|segment| segment.eq_ignore_ascii_case("_wharf"))
  {
    return Err("不能跳转到 /_wharf");
  }
  Ok(())
}

pub(crate) fn validate_path_redirect(
  rule: &PathRedirect,
) -> Result<(), &'static str> {
  validate_route_path(&rule.from)?;
  if rule.status.is_some_and(|c| !valid_redirect_status(c)) {
    return Err("跳转状态码只支持 301、302、307、308");
  }
  if rule.to.len() > 2048 || !safe_redirect_chars(&rule.to) {
    return Err(
      "目标最多 2048 字节，不能包含空白、控制字符或 { } \" ` # \\",
    );
  }
  if rule.to.ends_with("/*") && !rule.from.ends_with("/*") {
    return Err("非前缀路径的跳转目标不能以 /* 结尾");
  }
  if rule.to == rule.from {
    return Err("不能跳转到自身");
  }
  let stripped = rule.to.strip_suffix("/*").unwrap_or(&rule.to);
  if rule.to == "/*" {
    return Ok(());
  }
  if let Some(rest) = stripped.strip_prefix('/') {
    if rest.starts_with('/') {
      return Err("站内目标不能以 // 开头");
    }
    let path_part = stripped.split('?').next().unwrap_or(stripped);
    if !unambiguous_path(path_part) {
      return Err("目标路径不能包含 //、. 或 .. 路径段");
    }
    if rule.to.ends_with("/*") && stripped.contains('?') {
      return Err("保留后缀的 /* 跳转目标不能包含查询参数 ?");
    }
  } else {
    let check = stripped.split('?').next().unwrap_or(stripped);
    if http_target(check).is_none() {
      return Err("目标要以 / 开头，或写成合法的 http(s):// 地址");
    }
    if rule.to.ends_with("/*") && stripped.contains('?') {
      return Err("保留后缀的 /* 跳转目标不能包含查询参数 ?");
    }
  }
  Ok(())
}

pub(crate) fn validate_route_headers(
  host: &str,
  headers: &RouteHeadersSpec,
  sso_header: Option<&str>,
) -> Result<(), ApiError> {
  let bad = |msg: String| {
    Err(ApiError::invalid(format!("路由 {host}：{msg}")))
  };
  let total = headers.request_set.len()
    + headers.request_remove.len()
    + headers.response_set.len()
    + headers.response_remove.len();
  if total > 32 {
    return bad("请求/响应头改写规则最多 32 条".into());
  }
  let valid_name = |name: &str| {
    (1..=64).contains(&name.len())
      && name.as_bytes()[0].is_ascii_alphabetic()
      && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
  };
  let valid_value = |value: &str| {
    value.len() <= 1024
      && !value
        .bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b'{' | b'}'))
  };
  let forbidden_req = |lower: &str| {
    lower.starts_with("x-wharf-")
      || lower.starts_with("x-forwarded-")
      || matches!(
        lower,
        "x-real-ip"
          | "forwarded"
          | "cf-connecting-ip"
          | "true-client-ip"
          | "proxy-authorization"
          | "connection"
          | "keep-alive"
          | "te"
          | "trailer"
          | "transfer-encoding"
          | "upgrade"
          | "content-length"
      )
      || sso_header.is_some_and(|h| lower.eq_ignore_ascii_case(h))
  };
  let forbidden_resp = |lower: &str| {
    matches!(
      lower,
      "set-cookie"
        | "content-length"
        | "transfer-encoding"
        | "connection"
        | "keep-alive"
        | "proxy-authenticate"
        | "proxy-authorization"
        | "te"
        | "trailer"
        | "upgrade"
        | "host"
    )
  };
  let mut req_seen = BTreeSet::new();
  for (name, value) in &headers.request_set {
    if !valid_name(name) {
      return bad(format!("请求头名 {name} 不合法"));
    }
    let lower = name.to_ascii_lowercase();
    if forbidden_req(&lower) {
      return bad(format!("不允许改写受保护的请求头 {name}"));
    }
    if !req_seen.insert(lower) {
      return bad(format!("请求头 {name} 重复"));
    }
    if !valid_value(value) {
      return bad(format!(
        "请求头 {name} 的值不能超过 1024 字节，且不能包含控制字符或 {{ }}"
      ));
    }
  }
  for name in &headers.request_remove {
    if !valid_name(name) {
      return bad(format!("请求头名 {name} 不合法"));
    }
    let lower = name.to_ascii_lowercase();
    if forbidden_req(&lower) {
      return bad(format!("不允许删除受保护的请求头 {name}"));
    }
    if !req_seen.insert(lower) {
      return bad(format!("请求头 {name} 不能同时设置和删除"));
    }
  }
  let mut resp_seen = BTreeSet::new();
  for (name, value) in &headers.response_set {
    if !valid_name(name) {
      return bad(format!("响应头名 {name} 不合法"));
    }
    let lower = name.to_ascii_lowercase();
    if forbidden_resp(&lower) {
      return bad(format!("不允许改写受保护的响应头 {name}"));
    }
    if !resp_seen.insert(lower) {
      return bad(format!("响应头 {name} 重复"));
    }
    if !valid_value(value) {
      return bad(format!(
        "响应头 {name} 的值不能超过 1024 字节，且不能包含控制字符或 {{ }}"
      ));
    }
  }
  for name in &headers.response_remove {
    if !valid_name(name) {
      return bad(format!("响应头名 {name} 不合法"));
    }
    let lower = name.to_ascii_lowercase();
    if forbidden_resp(&lower) {
      return bad(format!("不允许删除受保护的响应头 {name}"));
    }
    if !resp_seen.insert(lower) {
      return bad(format!("响应头 {name} 不能同时设置和删除"));
    }
  }
  Ok(())
}

pub(crate) fn valid_http_method(method: &str) -> bool {
  matches!(
    method,
    "GET"
      | "HEAD"
      | "OPTIONS"
      | "POST"
      | "PUT"
      | "PATCH"
      | "DELETE"
      | "PROPFIND"
      | "PROPPATCH"
      | "MKCOL"
      | "COPY"
      | "MOVE"
      | "LOCK"
      | "UNLOCK"
      | "REPORT"
  )
}

pub(crate) fn validate_referer_pattern(
  raw: &str,
) -> Result<(), &'static str> {
  if let Some(domain) = raw.strip_prefix("*.") {
    if !domain.contains('.') {
      return Err("通配 Referer 不能是顶级域，例如 *.example.com");
    }
    crate::world::normalize_hostname(domain)
      .ok()
      .filter(|n| n == domain)
      .ok_or("通配 Referer 域名不合法，例如 *.example.com")?;
    Ok(())
  } else {
    crate::world::normalize_hostname(raw)
      .ok()
      .filter(|n| n == raw)
      .ok_or("Referer 域名不合法，例如 blog.example.com")?;
    Ok(())
  }
}

pub(crate) fn sso_header_name(route: &RouteSpec) -> Option<&str> {
  route
    .sso
    .as_ref()
    .filter(|s| s.mode == SsoMode::Header)
    .map(|s| s.header.as_deref().unwrap_or("Remote-User"))
}

pub(crate) fn valid_basic_auth_user(user: &str) -> bool {
  (1..=64).contains(&user.len()) && ascii_with(user, b"._-")
}

pub(crate) fn valid_basic_auth(user: &str, hash: &str) -> bool {
  valid_basic_auth_user(user)
    && hash.len() <= 128
    && hash.starts_with("$2")
    && ascii_with(hash, b"./$")
}

pub(crate) fn valid_acme_dns_key(key: &str) -> bool {
  (1..=128).contains(&key.len()) && ascii_with(key, b"_-")
}

pub(crate) fn validate_acme_dns_fill(
  key: &str,
  url: &str,
) -> Result<(), ApiError> {
  if !valid_acme_dns_key(key) || !valid_public_url(url) {
    return Err(ApiError::internal(
      "不能生成 DNS 验证配置，密钥或控制面地址格式不合法",
    ));
  }
  Ok(())
}

pub(crate) fn validate_allow_ip_entry(
  raw: &str,
) -> Result<String, ApiError> {
  let trimmed = raw.trim();
  if let Some(server) = crate::ip_acl::parse_server_ref(trimmed) {
    wharf_api_types::validate_name("服务器", server)?;
    return Ok(format!(
      "{}{server}",
      crate::ip_acl::SERVER_REF_PREFIX
    ));
  }
  Ok(
    wharf_api_types::trusted_proxies::parse_cidr(trimmed)?
      .to_string(),
  )
}

pub(crate) fn validate_upstream_retry(
  host: &str,
  retry: &UpstreamRetrySpec,
) -> Result<(), ApiError> {
  let bad = |msg: String| {
    Err(ApiError::invalid(format!("路由 {host}：{msg}")))
  };
  if let Some(secs) = retry.duration_secs
    && secs > 60
  {
    return bad("上游重试总时长须在 0 到 60 秒之间".into());
  }
  if let Some(ms) = retry.interval_ms
    && !(50..=5000).contains(&ms)
  {
    return bad("上游重试间隔须在 50 到 5000 毫秒之间".into());
  }
  if let Some(n) = retry.retries
    && n > 10
  {
    return bad("上游重试次数须在 0 到 10 次之间".into());
  }
  Ok(())
}

pub(crate) fn normalize_well_known_key(raw: &str) -> String {
  let trimmed = raw.trim();
  let stripped = trimmed
    .strip_prefix("/.well-known/")
    .or_else(|| trimmed.strip_prefix(".well-known/"))
    .unwrap_or(trimmed);
  stripped.trim_start_matches('/').to_string()
}

pub(crate) fn validate_well_known(
  host: &str,
  entries: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
  let bad = |msg: String| {
    Err(ApiError::invalid(format!("路由 {host}：{msg}")))
  };
  if entries.len() > 32 {
    return bad("well_known 验证文件最多 32 条".into());
  }
  for (key, value) in entries {
    if key.is_empty()
      || key.len() > 128
      || key.starts_with('/')
      || key.ends_with('/')
      || !ascii_with(key, b"._/-")
      || !unambiguous_path(&format!("/{key}"))
    {
      return bad(format!(
        "well_known 路径 {key} 不合法（仅允许字母、数字和 . _ / -，不能含 .. 或首尾 /）"
      ));
    }
    let first = key.split('/').next().unwrap_or("");
    if first.eq_ignore_ascii_case("acme-challenge") {
      return bad(
        "well_known 不能覆盖 acme-challenge（保留给自动签发证书）"
          .into(),
      );
    }
    if value.len() > 16 * 1024 {
      return bad(format!("well_known/{key} 内容不能超过 16 KiB"));
    }
    if value.bytes().any(|b| {
      b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
    }) {
      return bad(format!("well_known/{key} 内容包含非法控制字符"));
    }
    if value.contains("WHARF_WELL_KNOWN") {
      return bad(format!(
        "well_known/{key} 内容不能包含保留标记 WHARF_WELL_KNOWN"
      ));
    }
  }
  Ok(())
}

fn valid_cors_origin(raw: &str) -> bool {
  if raw == "*" {
    return true;
  }
  http_target(raw).is_some_and(|(_, path)| path.is_empty())
}

pub(crate) fn validate_route_cors(
  host: &str,
  cors: &RouteCorsSpec,
) -> Result<(), ApiError> {
  let bad = |msg: String| {
    Err(ApiError::invalid(format!("路由 {host}：{msg}")))
  };
  if cors.origins.is_empty() || cors.origins.len() > 32 {
    return bad("CORS origins 数量须在 1 到 32 条之间".into());
  }
  let mut seen_origins = BTreeSet::new();
  for origin in &cors.origins {
    if !valid_cors_origin(origin) {
      return bad(format!(
        "CORS 来源 {origin} 不合法（写成 * 或 https://主机[:端口]，不带路径）"
      ));
    }
    if !seen_origins.insert(origin.as_str()) {
      return bad(format!("CORS 来源 {origin} 重复"));
    }
  }
  if cors.credentials && cors.origins.iter().any(|o| o == "*") {
    return bad("CORS 开启 credentials 时不能使用通配符 *".into());
  }
  if cors.methods.len() > 16 {
    return bad("CORS 允许的方法最多 16 个".into());
  }
  let mut seen_methods = BTreeSet::new();
  for m in &cors.methods {
    if !valid_http_method(m) {
      return bad(format!("CORS 不支持的 HTTP 方法 {m}"));
    }
    if !seen_methods.insert(m.as_str()) {
      return bad(format!("CORS 方法 {m} 重复"));
    }
  }
  if cors.headers.len() > 32 {
    return bad("CORS 允许的请求头最多 32 个".into());
  }
  let mut seen_headers = BTreeSet::new();
  for h in &cors.headers {
    let valid_h = (1..=64).contains(&h.len())
      && h.as_bytes()[0].is_ascii_alphabetic()
      && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid_h {
      return bad(format!("CORS 请求头名 {h} 不合法"));
    }
    if !seen_headers.insert(h.to_ascii_lowercase()) {
      return bad(format!("CORS 请求头 {h} 重复"));
    }
  }
  if cors.max_age.is_some_and(|s| s > 86400) {
    return bad("CORS max_age 不能超过 86400 秒".into());
  }
  Ok(())
}

pub(crate) fn valid_acme_eab_value(value: &str) -> bool {
  (1..=256).contains(&value.len())
    && value.bytes().all(|b| {
      (0x21..=0x7e).contains(&b)
        && !matches!(
          b,
          b'{' | b'}' | b'"' | b'\'' | b'#' | b'`' | b'\\'
        )
    })
}

pub(crate) fn validate_acme_eab_fill(
  kid: &str,
  hmac: &str,
) -> Result<(), ApiError> {
  if !valid_acme_eab_value(kid) || !valid_acme_eab_value(hmac) {
    return Err(ApiError::invalid(
      "ACME EAB 凭据格式不合法，不能包含空白、引号、花括号或控制字符",
    ));
  }
  Ok(())
}

pub(crate) fn validate_acme_directory(
  url: &str,
) -> Result<(), ApiError> {
  if url.len() > 512
    || url.contains(char::is_whitespace)
    || url.bytes().any(|b| {
      !(0x21..=0x7e).contains(&b)
        || matches!(
          b,
          b'{' | b'}' | b'"' | b'\'' | b'#' | b'`' | b'\\'
        )
    })
  {
    return Err(ApiError::invalid(
      "自定义 ACME directory 地址格式不合法",
    ));
  }
  let parsed = reqwest::Url::parse(url).map_err(|_| {
    ApiError::invalid("自定义 ACME directory 地址格式不合法")
  })?;
  if parsed.scheme() != "https"
    || parsed.host_str().is_none()
    || !parsed.username().is_empty()
    || parsed.password().is_some()
  {
    return Err(ApiError::invalid(
      "自定义 ACME directory 必须是 https:// 地址且不能包含凭据",
    ));
  }
  Ok(())
}

pub(crate) fn validate_route_inject(
  host: &str,
  inject: &RouteInjectSpec,
) -> Result<(), ApiError> {
  if inject.js.trim().is_empty() {
    return Err(
      ApiError::invalid(format!("路由 {host}：网页注入脚本不能为空"))
        .with_hint("去掉脚本请使用 --off 或删除配置"),
    );
  }
  if inject.js.len() > 64 * 1024 {
    return Err(
      ApiError::invalid(format!(
        "路由 {host}：网页注入脚本超过 64 KB"
      ))
      .with_hint("精简脚本体积或拆分按需加载逻辑"),
    );
  }
  if inject.js.contains('\0') {
    return Err(ApiError::invalid(format!(
      "路由 {host}：网页注入脚本不能包含空字节"
    )));
  }
  if inject.paths.len() > 32 {
    return Err(ApiError::invalid(format!(
      "路由 {host}：网页注入脚本的生效路径前缀最多 32 条"
    )));
  }
  let mut seen = BTreeSet::new();
  for raw in &inject.paths {
    if raw.len() > 200
      || !raw.starts_with('/')
      || raw.contains("//")
      || raw.contains('*')
      || raw.contains('?')
      || raw.chars().any(|c| {
        c.is_whitespace()
          || c.is_control()
          || matches!(c, '{' | '}' | '"' | '#' | '`' | '\\')
      })
      || raw.split('/').any(|seg| matches!(seg, "." | ".."))
    {
      return Err(
        ApiError::invalid(format!(
          "路由 {host}：网页注入路径前缀 {raw} 不合法"
        ))
        .with_hint("以 / 开头，不能含空白、*、?、.. 或 {}\"#`\\"),
      );
    }
    let norm = if raw == "/" {
      "/"
    } else {
      raw.trim_end_matches('/')
    };
    if norm == "/_wharf" || norm.starts_with("/_wharf/") {
      return Err(ApiError::invalid(format!(
        "路由 {host}：网页注入路径前缀不能指向 /_wharf 保留路径：{raw}"
      )));
    }
    if !seen.insert(norm) {
      return Err(ApiError::invalid(format!(
        "路由 {host}：网页注入路径前缀 {raw} 重复"
      )));
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests;

#[test]
fn gateway_add_unset_and_validate() {
  let old: GatewaySpec = serde_json::from_value(
    serde_json::json!({"server": "s1", "kind": "caddy"}),
  )
  .unwrap();
  let bad = GatewaySpec {
    image: Some(String::new()),
    http_port: Some(0),
    ..old.clone()
  };
  assert!(validate_gateway("edge", &bad, Some(&old)).is_err());
  assert!(validate_gateway("edge", &bad, Some(&bad)).is_ok());
}
