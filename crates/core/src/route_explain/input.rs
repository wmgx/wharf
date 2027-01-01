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
pub(super) enum BearerCredKind {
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
pub(crate) struct ParsedRequest {
  pub scheme: String,
  pub explicit_scheme: bool,
  pub hostname: String,
  pub path: String,
  pub has_query: bool,
  pub query_keys: BTreeSet<String>,
  pub query_key_cred: BearerCredKind,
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
      path: self.path.clone(),
      has_query: self.has_query,
      method: self.method.clone(),
      ip: self.ip.map(|ip| ip.to_string()),
      header_names: self.header_names.clone(),
    }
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
          "wharf_gate_tk" if value == "1" => {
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

fn sanitize_url_for_error(raw: &str) -> &str {
  let no_query = raw.split_once('?').map_or(raw, |(head, _)| head);
  no_query.split_once('#').map_or(no_query, |(head, _)| head)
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
  let path = if parsed.path().is_empty() {
    "/".to_string()
  } else {
    parsed.path().to_string()
  };
  let has_query = parsed.query().is_some();
  let mut query_keys = BTreeSet::new();
  let mut query_key_cred = BearerCredKind::None;
  for (k, v) in parsed.query_pairs() {
    query_keys.insert(k.to_string());
    if k == "key" && !v.trim().is_empty() {
      query_key_cred = if looks_like_bearer_jwt(v.trim()) {
        BearerCredKind::JwtLike
      } else {
        BearerCredKind::Opaque
      };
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
      raw
        .parse::<IpAddr>()
        .map(IpAddr::to_canonical)
        .map_err(|_| {
          ApiError::invalid(format!("来源 IP 格式不对：{raw}"))
            .with_hint(
              "传入合法的 IPv4 或 IPv6 地址，例如 203.0.113.10",
            )
        })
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
    path,
    has_query,
    query_keys,
    query_key_cred,
    method,
    ip,
    header_names,
    headers,
  })
}
