//! `route explain` 请求输入解析与脱敏辅助。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
};

use axum::http::{Method, header::HeaderName};
use wharf_api_types::{
  ApiError,
  route_explain::{RouteExplainInput, RouteExplainRequest},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BearerCredKind {
  None,
  JwtLike,
  Opaque,
}

#[derive(Debug, Default)]
pub(super) struct CookieFlags {
  pub has_access: bool,
  pub has_refresh: bool,
  pub marker_fail: bool,
  pub native: bool,
  pub recent_takeover: bool,
}

#[derive(Debug, Clone)]
pub(super) struct NativeRd {
  pub clean_path: String,
  pub has_query: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SsoPathEval {
  Valid {
    clean: String,
    encoded_path: Option<String>,
  },
  Invalid(&'static str),
  Unknown(&'static str),
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedRequest {
  pub scheme: String,
  pub explicit_scheme: bool,
  pub hostname: String,
  /// 剥离查询串与片段前的原始请求路径（给 `{http.request.uri}` 等按原始 URI 匹配的规则使用）。
  pub raw_path: String,
  /// `Url::parse` 解析后的路径（供隧道等常规路径匹配使用）。
  pub path: String,
  /// 按 Caddy `MatchPath` 规则完成非 `%2F` 解码与 `//`/`.`/`..` 清洗后的路径；
  /// 遇到畸形百分号编码、反斜杠或控制字符时为 `None`，由路径规则标 `unknown`。
  pub caddy_path: Option<String>,
  pub caddy_path_issue: Option<&'static str>,
  pub has_query: bool,
  pub query_keys: BTreeSet<String>,
  pub query_key_cred: BearerCredKind,
  native_rd: Option<NativeRd>,
  pub method: String,
  pub ip: Option<IpAddr>,
  pub header_names: Vec<String>,
  headers: BTreeMap<String, Vec<String>>,
}

impl ParsedRequest {
  pub(super) fn to_input(
    &self,
    effective_scheme: &str,
  ) -> RouteExplainInput {
    RouteExplainInput {
      scheme: effective_scheme.to_string(),
      hostname: self.hostname.clone(),
      path: self.raw_path.clone(),
      has_query: self.has_query,
      method: self.method.clone(),
      ip: self.ip.map(|ip| ip.to_string()),
      header_names: self.header_names.clone(),
    }
  }

  pub(super) fn caddy_path_issue_text(&self) -> &'static str {
    self
      .caddy_path_issue
      .unwrap_or("路径包含畸形编码或特殊转义")
  }

  pub(super) fn native_rd(&self) -> Option<&NativeRd> {
    self.native_rd.as_ref()
  }

  pub(super) fn sso_path(&self) -> SsoPathEval {
    sso_normalize_path(&self.raw_path)
  }

  pub(super) fn go_url_path(&self) -> Option<String> {
    decode_percent_path(&self.raw_path, true).ok()
  }

  pub(super) fn header_first(&self, lower: &str) -> Option<&str> {
    self
      .headers
      .get(lower)
      .and_then(|vals| vals.first())
      .map(String::as_str)
  }

  pub(super) fn header_values(&self, lower: &str) -> &[String] {
    self.headers.get(lower).map_or(&[], Vec::as_slice)
  }

  pub(super) fn has_header(&self, lower: &str) -> bool {
    self
      .headers
      .get(lower)
      .is_some_and(|vals| vals.iter().any(|v| !v.trim().is_empty()))
  }

  pub(super) fn accept_html(&self) -> bool {
    self.method == "GET"
      && self
        .header_values("accept")
        .iter()
        .any(|v| v.contains("text/html"))
  }

  pub(super) fn has_basic_auth(&self) -> bool {
    self.header_values("authorization").iter().any(|raw| {
      let trimmed = raw.trim();
      trimmed.len() > 6
        && trimmed[..6].eq_ignore_ascii_case("basic ")
        && !trimmed[6..].trim().is_empty()
    })
  }

  pub(super) fn bearer_cred(&self) -> BearerCredKind {
    for raw in self.header_values("authorization") {
      let trimmed = raw.trim();
      if trimmed.len() > 7
        && trimmed[..7].eq_ignore_ascii_case("bearer ")
      {
        let token = trimmed[7..].trim();
        if !token.is_empty() {
          return if looks_like_bearer_jwt(token) {
            BearerCredKind::JwtLike
          } else {
            BearerCredKind::Opaque
          };
        }
      }
    }
    for name in ["x-api-key", "x-goog-api-key"] {
      if let Some(val) = self
        .header_first(name)
        .map(str::trim)
        .filter(|v| !v.is_empty())
      {
        return if looks_like_bearer_jwt(val) {
          BearerCredKind::JwtLike
        } else {
          BearerCredKind::Opaque
        };
      }
    }
    self.query_key_cred
  }

  pub(super) fn cookie_flags(&self) -> CookieFlags {
    let mut flags = CookieFlags::default();
    for raw in self.header_values("cookie") {
      for part in raw.split(';') {
        let Some((name, value)) = part.split_once('=') else {
          continue;
        };
        let name = name.trim();
        let value = value.trim();
        match name {
          "wharf_gate" if !value.is_empty() => {
            flags.has_access = true
          }
          "wharf_gate_rt" if !value.is_empty() => {
            flags.has_refresh = true
          }
          "wharf_sso" if value == "fail" => {
            flags.marker_fail = true;
          }
          "wharf_native" if value == "1" => flags.native = true,
          "wharf_takeover" if value == "1" => {
            flags.recent_takeover = true
          }
          _ => {}
        }
      }
    }
    flags
  }
}

fn looks_like_bearer_jwt(token: &str) -> bool {
  let parts: Vec<&str> = token.split('.').collect();
  parts.len() == 3
    && parts.iter().all(|p| {
      p.len() >= 4
        && p.bytes().all(|b| {
          b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
        })
    })
}

fn sanitize_url_for_error(raw: &str) -> String {
  let no_query = raw.split_once('?').map_or(raw, |(head, _)| head);
  let head =
    no_query.split_once('#').map_or(no_query, |(head, _)| head);
  let (prefix, rest) = if let Some(idx) = head.find("://") {
    (&head[..idx + 3], &head[idx + 3..])
  } else {
    ("", head)
  };
  let auth_end = rest.find(['/', '\\']).unwrap_or(rest.len());
  let (authority, path_part) = rest.split_at(auth_end);
  let clean_auth = authority
    .rsplit_once('@')
    .map_or(authority, |(_, host)| host);
  format!("{prefix}{clean_auth}{path_part}")
}

fn extract_raw_path(candidate: &str) -> String {
  let after_scheme = candidate
    .find("://")
    .map_or(candidate, |idx| &candidate[idx + 3..]);
  let path_start = after_scheme
    .find(['/', '\\', '?', '#'])
    .unwrap_or(after_scheme.len());
  let rest = &after_scheme[path_start..];
  if rest.is_empty() || rest.starts_with('?') || rest.starts_with('#')
  {
    return "/".to_string();
  }
  let no_query = rest.split_once('?').map_or(rest, |(head, _)| head);
  let raw =
    no_query.split_once('#').map_or(no_query, |(head, _)| head);
  if raw.is_empty() {
    "/".to_string()
  } else {
    raw.to_string()
  }
}

fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

fn decode_percent_path(
  raw: &str,
  decode_slash: bool,
) -> Result<String, &'static str> {
  let bytes = raw.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' {
      if i + 2 >= bytes.len() {
        return Err("路径包含不完整的百分号编码");
      }
      let (Some(hi), Some(lo)) =
        (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
      else {
        return Err("路径包含畸形百分号编码");
      };
      let decoded = (hi << 4) | lo;
      if !decode_slash && decoded == b'/' {
        out.extend_from_slice(b"%2f");
      } else {
        out.push(decoded);
      }
      i += 3;
    } else {
      out.push(bytes[i]);
      i += 1;
    }
  }
  String::from_utf8(out).map_err(|_| "路径包含非 UTF-8 百分号编码")
}

fn clean_caddy_path(decoded: &str) -> String {
  let trailing = decoded.ends_with('/')
    || decoded.ends_with("/.")
    || decoded.ends_with("/..");
  let mut segs: Vec<&str> = Vec::new();
  for seg in decoded.split('/') {
    match seg {
      "" | "." => {}
      ".." => {
        segs.pop();
      }
      s => segs.push(s),
    }
  }
  let mut out = if segs.is_empty() {
    "/".to_string()
  } else {
    format!("/{}", segs.join("/"))
  };
  if trailing && out != "/" {
    out.push('/');
  }
  out
}

pub(super) fn go_path_clean(input: &str) -> String {
  let mut segs: Vec<&str> = Vec::new();
  for seg in input.split('/') {
    match seg {
      "" | "." => {}
      ".." => {
        segs.pop();
      }
      s => segs.push(s),
    }
  }
  if segs.is_empty() {
    "/".to_string()
  } else {
    format!("/{}", segs.join("/"))
  }
}

fn parse_caddy_path(raw_path: &str) -> Result<String, &'static str> {
  if !raw_path.starts_with('/') {
    return Err("路径未以 / 开头或包含反斜杠");
  }
  let decoded = decode_percent_path(raw_path, false)?;
  if decoded.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f) {
    return Err("路径包含反斜杠或控制字符");
  }
  Ok(clean_caddy_path(&decoded))
}

fn has_dot_segment(path: &str) -> bool {
  path.split('/').any(|seg| seg == "." || seg == "..")
}

fn is_wharf_path(clean: &str) -> bool {
  clean == "/_wharf" || clean.starts_with("/_wharf/")
}

fn sso_normalize_path(raw_path: &str) -> SsoPathEval {
  let decoded = match decode_percent_path(raw_path, true) {
    Ok(d) => d,
    Err(issue) => return SsoPathEval::Unknown(issue),
  };
  if !decoded.starts_with('/')
    || decoded.bytes().any(|b| b == b'\\' || b < 0x20 || b == 0x7f)
    || has_dot_segment(&decoded)
  {
    return SsoPathEval::Invalid("包含非法字符或点段路径");
  }
  let raw_lower = raw_path.to_ascii_lowercase();
  if raw_lower.contains("%5c") {
    return SsoPathEval::Invalid("包含编码反斜杠");
  }
  let has_percent = raw_path.contains('%');
  if has_percent {
    let sep_decoded =
      raw_lower.replace("%2e", ".").replace("%2f", "/");
    if has_dot_segment(&sep_decoded) {
      return SsoPathEval::Invalid("包含编码点段路径");
    }
  }
  let clean = go_path_clean(&decoded);
  if is_wharf_path(&clean) && (decoded != clean || has_percent) {
    return SsoPathEval::Invalid("门禁内部路径含非规范形式或编码");
  }
  let encoded_path =
    raw_lower.contains("%2f").then(|| raw_path.to_string());
  SsoPathEval::Valid {
    clean,
    encoded_path,
  }
}

fn parse_native_rd(raw: &str) -> Option<NativeRd> {
  if !raw.starts_with('/')
    || raw.starts_with("//")
    || raw.contains(['\\', '\r', '\n', '\t'])
  {
    return None;
  }
  reqwest::Url::parse(&format!("https://placeholder.invalid{raw}"))
    .ok()?;
  let no_frag = raw.split_once('#').map_or(raw, |(head, _)| head);
  let (rd_raw_path, has_query) = match no_frag.split_once('?') {
    Some((head, _)) => (head, true),
    None => (no_frag, false),
  };
  let decoded = decode_percent_path(rd_raw_path, true).ok()?;
  if decoded.starts_with("//") {
    return None;
  }
  match sso_normalize_path(rd_raw_path) {
    SsoPathEval::Valid { clean, .. } if !is_wharf_path(&clean) => {
      Some(NativeRd {
        clean_path: clean,
        has_query,
      })
    }
    _ => None,
  }
}

pub(super) fn sanitize_referer_origin(raw: &str) -> String {
  if let Ok(parsed) = reqwest::Url::parse(raw.trim())
    && let Some(host) = parsed.host_str()
  {
    let port =
      parsed.port().map_or_else(String::new, |p| format!(":{p}"));
    return format!("{}://{host}{port}", parsed.scheme());
  }
  "<无法解析的来源>".into()
}

pub(crate) fn parse_request(
  req: &RouteExplainRequest,
) -> Result<ParsedRequest, ApiError> {
  let raw_url = req.url.trim();
  if raw_url.is_empty() {
    return Err(ApiError::invalid("URL 不能为空").with_hint(
      "例如：wharf route explain https://app.example.test/api",
    ));
  }
  let (explicit_scheme, candidate) = if raw_url.contains("://") {
    (true, raw_url.to_string())
  } else {
    (false, format!("https://{raw_url}"))
  };
  let parsed = reqwest::Url::parse(&candidate).map_err(|_| {
    let safe = sanitize_url_for_error(raw_url);
    ApiError::invalid(format!("URL 格式不对：{safe}")).with_hint(
      "传入完整 URL 或 域名/路径，例如 https://app.example.test/api",
    )
  })?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  if !matches!(scheme.as_str(), "http" | "https") {
    return Err(
      ApiError::invalid(format!("不支持的 URL 协议：{scheme}"))
        .with_hint("仅支持 http:// 或 https://"),
    );
  }
  let raw_host = parsed.host_str().ok_or_else(|| {
    ApiError::invalid("URL 缺少域名")
      .with_hint("例如：https://app.example.test/api")
  })?;
  let hostname = crate::world::normalize_hostname(raw_host)?;
  let raw_path = extract_raw_path(&candidate);
  let (caddy_path, caddy_path_issue) =
    match parse_caddy_path(&raw_path) {
      Ok(cp) => (Some(cp), None),
      Err(issue) => (None, Some(issue)),
    };
  let path = if parsed.path().is_empty() {
    "/".to_string()
  } else {
    parsed.path().to_string()
  };
  let has_query = parsed.query().is_some();
  let mut query_keys = BTreeSet::new();
  let mut query_key_cred = BearerCredKind::None;
  let mut native_rd_seen = false;
  let mut native_rd = None;
  for (k, v) in parsed.query_pairs() {
    query_keys.insert(k.to_string());
    if k == "key" && !v.trim().is_empty() {
      query_key_cred = if looks_like_bearer_jwt(v.trim()) {
        BearerCredKind::JwtLike
      } else {
        BearerCredKind::Opaque
      };
    }
    if k == "rd" && !native_rd_seen {
      native_rd_seen = true;
      native_rd = parse_native_rd(v.as_ref());
    }
  }
  let method = match req.method.as_deref().map(str::trim) {
    None | Some("") => "GET".to_string(),
    Some(raw) => {
      let upper = raw.to_ascii_uppercase();
      Method::from_bytes(upper.as_bytes()).map_err(|_| {
        ApiError::invalid(format!("HTTP 方法不合法：{raw}"))
          .with_hint("例如 GET、POST、PUT、DELETE、OPTIONS")
      })?;
      upper
    }
  };
  let ip = req
    .ip
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|raw| {
      raw.parse::<IpAddr>().map(|ip| ip.to_canonical()).map_err(
        |_| {
          ApiError::invalid(format!("来源 IP 格式不对：{raw}"))
            .with_hint(
              "传入合法的 IPv4 或 IPv6 地址，例如 203.0.113.10",
            )
        },
      )
    })
    .transpose()?;

  let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
  let mut seen_names: BTreeMap<String, String> = BTreeMap::new();
  for h in &req.headers {
    let name = h.name.trim();
    if name.is_empty()
      || HeaderName::from_bytes(name.as_bytes()).is_err()
    {
      return Err(ApiError::invalid("请求头名称不合法").with_hint(
        "使用 --header 名:值，例如 --header Origin:https://app.example.test",
      ));
    }
    if h.value.contains('\r') || h.value.contains('\n') {
      return Err(ApiError::invalid(format!(
        "请求头 {name} 的值不能包含换行符"
      )));
    }
    let lower = name.to_ascii_lowercase();
    seen_names
      .entry(lower.clone())
      .or_insert_with(|| name.to_string());
    headers
      .entry(lower)
      .or_default()
      .push(h.value.trim().to_string());
  }
  let header_names: Vec<String> = seen_names.into_values().collect();
  Ok(ParsedRequest {
    scheme,
    explicit_scheme,
    hostname,
    raw_path,
    path,
    caddy_path,
    caddy_path_issue,
    has_query,
    query_keys,
    query_key_cred,
    native_rd,
    method,
    ip,
    header_names,
    headers,
  })
}
