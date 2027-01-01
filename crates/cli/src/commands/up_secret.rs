//! `wharf up` 专用的严格明文密钥识别。
//!
//! 仅用于 `wharf up` 校验与 `wharf up --init --from` 反向生成，不修改共享的
//! `wharf_api_types::secret_detect` 行为。重点拦截以下绕过手法：
//! - 敏感变量名配合 `${...}` 或混合字面量+`[[...]]`（如 `realpass-${1}`、`raw-secret-[[APP_ENV]]`）
//! - 任意变量名中带前缀或内嵌的已知密钥/认证头（如 `Bearer sk-...`、`Authorization: Bearer ...`）
//! - URL 密码段混入字面量或 `${...}`（如 `postgres://user:raw-[[PASS]]@db/x`）
//!
//! 同时继续放行纯 Wharf 引用（如 `[[A]]`、`Bearer [[TOKEN]]`、`postgres://[[USER]]:[[PASS]]@db/x`）。

use base64::{
  Engine,
  engine::general_purpose::{
    STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
  },
};
use wharf_api_types::{
  references::{
    next_placeholder, parse_placeholder, parse_public_ref,
    parse_service_ref,
  },
  secret_detect::{is_sensitive_env_key, known_format},
};

/// 识别 `wharf.toml`（`env` 或 `build.build_args`）中疑似明文密钥的值。
/// 返回 `Some(原因)` 表示应拦截或跳过，绝不返回原值本身。
pub(crate) fn detect_plaintext_secret(
  key: &str,
  value: &str,
) -> Option<&'static str> {
  let trimmed = value.trim();
  if trimmed.is_empty() {
    return None;
  }
  if has_non_ref_url_password(trimmed) {
    return Some("URL 内嵌密码");
  }
  if let Some(reason) = scan_embedded_known_format(trimmed) {
    return Some(reason);
  }
  if let Some(reason) = check_auth_header(key, trimmed) {
    return Some(reason);
  }
  if is_sensitive_key(key) && !is_allowed_sensitive_value(trimmed) {
    return Some("敏感变量名");
  }
  None
}

fn is_valid_wharf_inner(inner: &str) -> bool {
  parse_service_ref(inner).is_some()
    || parse_public_ref(inner, true).is_some()
    || parse_placeholder(inner, true).is_ok_and(|p| p.is_some())
}

/// 整个片段（去除首尾空白）完全由至少一个合法 `[[...]]` 引用构成，不含任何额外明文字面量。
fn is_pure_wharf_ref(value: &str) -> bool {
  let mut rest = value.trim();
  if rest.is_empty() {
    return false;
  }
  while !rest.is_empty() {
    let Some((start, inner)) = next_placeholder(rest) else {
      return false;
    };
    if !rest[..start].trim().is_empty()
      || !is_valid_wharf_inner(inner)
    {
      return false;
    }
    rest = &rest[start + inner.len() + 4..];
  }
  true
}

/// 支持 `[[USER]]:[[PASS]]` 这种纯引用凭据对，不允许任意一侧混入明文字面量。
fn is_pure_wharf_ref_pair(value: &str) -> bool {
  split_userinfo_colon(value.trim()).is_some_and(|(lhs, rhs)| {
    is_pure_wharf_ref(lhs) && is_pure_wharf_ref(rhs)
  })
}

fn is_safe_placeholder(trimmed: &str) -> bool {
  let lower = trimmed.to_ascii_lowercase();
  trimmed.is_empty()
    || trimmed.starts_with('/')
    || matches!(
      lower.as_str(),
      "true"
        | "false"
        | "yes"
        | "no"
        | "on"
        | "off"
        | "changeme"
        | "example"
        | "placeholder"
        | "xxx"
        | "none"
        | "null"
        | "disabled"
    )
    || lower.starts_with("your_")
}

/// 在 URL userinfo 中查找首个位于合法 `[[...]]` 之外的 `:`，避免 `[[url:USER]]:[[url:PASS]]` 被误拆。
fn split_userinfo_colon(userinfo: &str) -> Option<(&str, &str)> {
  let bytes = userinfo.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    if i + 1 < bytes.len()
      && bytes[i] == b'['
      && bytes[i + 1] == b'['
      && let Some(end_rel) = userinfo[i + 2..].find("]]")
      && is_valid_wharf_inner(&userinfo[i + 2..i + 2 + end_rel])
    {
      i += 2 + end_rel + 2;
      continue;
    }
    if bytes[i] == b':' {
      return Some((&userinfo[..i], &userinfo[i + 1..]));
    }
    i += 1;
  }
  None
}

/// 在 URL authority 中查找最后一个位于合法 `[[...]]` 之外的 `@`，返回其左侧 `userinfo`。
/// 避免 `postgres://user:[[PASS]]@[[@postgres]]/app` 中 `[[@postgres]]` 内的 `@` 被误切。
fn split_authority_userinfo(authority: &str) -> Option<&str> {
  let bytes = authority.as_bytes();
  let mut i = 0;
  let mut last_at = None;
  while i < bytes.len() {
    if i + 1 < bytes.len()
      && bytes[i] == b'['
      && bytes[i + 1] == b'['
      && let Some(end_rel) = authority[i + 2..].find("]]")
      && is_valid_wharf_inner(&authority[i + 2..i + 2 + end_rel])
    {
      i += 2 + end_rel + 2;
      continue;
    }
    if bytes[i] == b'@' {
      last_at = Some(i);
    }
    i += 1;
  }
  last_at.map(|pos| &authority[..pos])
}

fn url_userinfos(value: &str) -> impl Iterator<Item = &str> + '_ {
  value.match_indices("://").filter_map(|(index, _)| {
    let start = index + 3;
    let authority = value[start..]
      .split(|c: char| {
        c.is_whitespace()
          || matches!(c, '/' | '?' | '#' | '\'' | '"' | '<' | '>')
      })
      .next()?;
    split_authority_userinfo(authority)
  })
}

fn has_non_ref_url_password(value: &str) -> bool {
  url_userinfos(value).any(|userinfo| {
    split_userinfo_colon(userinfo).is_some_and(|(_, pass)| {
      !pass.is_empty() && !is_pure_wharf_ref(pass)
    })
  })
}

fn has_pure_ref_url_password(value: &str) -> bool {
  url_userinfos(value).any(|userinfo| {
    split_userinfo_colon(userinfo)
      .is_some_and(|(_, pass)| is_pure_wharf_ref(pass))
  })
}

fn scan_embedded_known_format(value: &str) -> Option<&'static str> {
  if value.contains("-----BEGIN ")
    && value.contains("PRIVATE KEY-----")
  {
    return Some("PEM 私钥格式");
  }
  let mut rest = value;
  while !rest.is_empty() {
    let (seg, next) = match next_placeholder(rest) {
      Some((start, inner)) if is_valid_wharf_inner(inner) => {
        (&rest[..start], &rest[start + inner.len() + 4..])
      }
      Some((start, _)) => (&rest[..start + 2], &rest[start + 2..]),
      None => (rest, ""),
    };
    if let Some(reason) = scan_tokens_for_known_format(seg) {
      return Some(reason);
    }
    rest = next;
  }
  None
}

fn scan_tokens_for_known_format(seg: &str) -> Option<&'static str> {
  for token in seg.split(|c: char| {
    c.is_whitespace()
      || matches!(
        c,
        '='
          | ':'
          | ','
          | ';'
          | '"'
          | '\''
          | '['
          | ']'
          | '('
          | ')'
          | '<'
          | '>'
          | '?'
          | '&'
      )
  }) {
    if !token.is_empty()
      && let Some(reason) = known_format(token)
    {
      return Some(reason);
    }
  }
  None
}

fn strip_auth_header_prefix(s: &str) -> &str {
  let prefix = b"authorization:";
  let bytes = s.as_bytes();
  if bytes.len() >= prefix.len()
    && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
  {
    s[prefix.len()..].trim_start()
  } else {
    s
  }
}

fn split_auth_scheme(trimmed: &str) -> Option<(&str, &str)> {
  let body = strip_auth_header_prefix(trimmed);
  let split = body.find(char::is_whitespace)?;
  let scheme = &body[..split];
  let rest = body[split..].trim();
  if rest.is_empty() || rest.contains(char::is_whitespace) {
    return None;
  }
  Some((scheme, rest))
}

fn check_auth_header(
  key: &str,
  trimmed: &str,
) -> Option<&'static str> {
  let (scheme, rest) = split_auth_scheme(trimmed)?;
  if is_pure_wharf_ref(rest) || is_pure_wharf_ref_pair(rest) {
    return None;
  }
  match scheme.to_ascii_lowercase().as_str() {
    "bearer" => Some("Bearer 认证令牌格式"),
    "basic"
      if is_sensitive_key(key)
        || key_looks_like_auth(key)
        || looks_like_basic_cred(rest) =>
    {
      Some("Basic 认证凭据格式")
    }
    "token" | "apikey" | "api-key"
      if is_sensitive_key(key) || key_looks_like_auth(key) =>
    {
      Some("认证令牌格式")
    }
    _ => None,
  }
}

fn is_auth_header_with_pure_ref(trimmed: &str) -> bool {
  split_auth_scheme(trimmed).is_some_and(|(scheme, rest)| {
    matches!(
      scheme.to_ascii_lowercase().as_str(),
      "bearer" | "basic" | "token" | "apikey" | "api-key"
    ) && (is_pure_wharf_ref(rest) || is_pure_wharf_ref_pair(rest))
  })
}

fn looks_like_basic_cred(rest: &str) -> bool {
  if rest.contains(':') {
    return true;
  }
  decode_basic_base64(rest).is_some_and(|decoded| {
    std::str::from_utf8(&decoded).is_ok_and(|text| {
      text.split_once(':').is_some_and(|(user, pass)| {
        !pass.is_empty()
          && !user.chars().any(char::is_control)
          && !pass.chars().any(char::is_control)
      })
    })
  })
}

fn decode_basic_base64(raw: &str) -> Option<Vec<u8>> {
  if raw.len() < 4 {
    return None;
  }
  STANDARD
    .decode(raw)
    .or_else(|_| STANDARD_NO_PAD.decode(raw))
    .or_else(|_| URL_SAFE.decode(raw))
    .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
    .ok()
}

fn is_sensitive_key(key: &str) -> bool {
  if is_sensitive_env_key(key) {
    return true;
  }
  let upper = key.to_ascii_uppercase().replace('-', "_");
  upper == "AUTHORIZATION" || upper.ends_with("_AUTHORIZATION")
}

fn key_looks_like_auth(key: &str) -> bool {
  let upper = key.to_ascii_uppercase().replace('-', "_");
  upper
    .split('_')
    .any(|w| matches!(w, "AUTH" | "AUTHORIZATION"))
}

fn is_allowed_sensitive_value(trimmed: &str) -> bool {
  is_safe_placeholder(trimmed)
    || is_pure_wharf_ref(trimmed)
    || is_pure_wharf_ref_pair(trimmed)
    || is_auth_header_with_pure_ref(trimmed)
    || has_pure_ref_url_password(trimmed)
}
