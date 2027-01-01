//! 期望配置与配置文件的密钥脱敏与字段级对比纯函数。

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use wharf_api_types::{
  ApiError, diff::DiffFieldChange, secret_detect, spec::FileSpec,
};

use crate::{db::json_err, undo::Content, world::KIND_VAR};

use super::file_diff::multiline_field_diff;

pub(crate) const HIDDEN_CHANGE_NOTE: &str = "已变更（值已隐藏）";

/// 单对象最多展开的字段差异条数。
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 100;

/// 把历史或当前 [Content] 规范化为可逐字段比较的 JSON 值。
/// 服务的 `files` 列表按 `path` 展开为有序对象，避免顺序变动造成噪声。
pub(crate) fn content_to_value(
  content: &Content,
) -> Result<Value, ApiError> {
  match content {
    Content::Server(s) => serde_json::to_value(s).map_err(json_err),
    Content::Service { spec, pins, commit } => {
      let mut value = serde_json::to_value(spec).map_err(json_err)?;
      if let Some(obj) = value.as_object_mut() {
        if !spec.files.is_empty() {
          let mut files_map = Map::new();
          let mut sorted: Vec<&FileSpec> =
            spec.files.iter().collect();
          sorted.sort_by(|a, b| a.path.cmp(&b.path));
          for file in sorted {
            let mut f =
              serde_json::to_value(file).map_err(json_err)?;
            if let Some(fobj) = f.as_object_mut() {
              fobj.remove("path");
            }
            files_map.insert(file.path.clone(), f);
          }
          obj.insert("files".into(), Value::Object(files_map));
        }
        if !pins.is_empty() {
          obj.insert(
            "pins".into(),
            serde_json::to_value(pins).map_err(json_err)?,
          );
        }
        if let Some(sha) = commit {
          obj.insert("commit".into(), Value::String(sha.clone()));
        }
      }
      Ok(value)
    }
    Content::Gateway(g) => serde_json::to_value(g).map_err(json_err),
    Content::Route(r) => serde_json::to_value(r).map_err(json_err),
    Content::Edge(e) => serde_json::to_value(e).map_err(json_err),
    Content::Bookmark(b) => serde_json::to_value(b).map_err(json_err),
    Content::ActionSet(a) => {
      serde_json::to_value(a).map_err(json_err)
    }
    Content::EgressProxy(p) => {
      serde_json::to_value(p).map_err(json_err)
    }
    Content::Var(v) => Ok(json!({ "value": v })),
    Content::Dns(d) => serde_json::to_value(d).map_err(json_err),
  }
}

/// 仅存放 Wharf 密钥引用名的已知结构字段，不按字段名打码。
fn is_secret_ref_path(path: &str) -> bool {
  let leaf = path.rsplit('.').next().unwrap_or(path);
  matches!(
    leaf,
    "token_secret"
      | "auth_secret"
      | "eab_kid_secret"
      | "eab_hmac_secret"
      | "tls_cert"
      | "tls_key"
  ) || path.contains(".build_secrets.")
    || path.starts_with("build_secrets.")
}

/// 始终保存真实凭据的结构字段。
fn is_always_secret_path(path: &str) -> bool {
  path == "heartbeat.token" || path.ends_with(".heartbeat.token")
}

/// 按键名判敏的上下文路径。
fn sensitive_key_for_path<'a>(
  kind: &str,
  name: &'a str,
  path: &'a str,
) -> Option<&'a str> {
  if kind == KIND_VAR && path == "value" {
    return Some(name);
  }
  if let Some(key) = path.strip_prefix("env.") {
    return Some(key);
  }
  if let Some(key) = path.strip_prefix("source.build.build_args.") {
    return Some(key);
  }
  if path == "auth.value" {
    return Some("AUTH_TOKEN");
  }
  None
}

/// 替换文本中不含 Wharf 密钥引用的 URL 内嵌凭据。
fn mask_url_credentials_preserving_refs(
  text: &str,
) -> (String, bool) {
  let spans: Vec<(usize, usize)> =
    secret_detect::url_credentials(text)
      .filter(|(start, end)| {
        let userinfo = &text[*start..*end];
        userinfo.split_once(':').is_some_and(|(_, pass)| {
          !pass.is_empty() && !secret_detect::has_wharf_ref(pass)
        })
      })
      .collect();
  if spans.is_empty() {
    return (text.to_string(), false);
  }
  let mut out = text.to_string();
  for (start, end) in spans.into_iter().rev() {
    out.replace_range(start..end, "***:***");
  }
  (out, true)
}

/// 脱敏 `Authorization:` 头中的明文凭据，保留 Wharf 密钥引用。
fn mask_authorization_preserving_refs(text: &str) -> (String, bool) {
  let lower = text.to_ascii_lowercase();
  let mut out = text.to_string();
  let mut changed = false;
  let mut next = text.len();
  for (index, key) in lower
    .match_indices("authorization:")
    .collect::<Vec<_>>()
    .into_iter()
    .rev()
  {
    let after = &text[index + key.len()..];
    let trimmed = after.trim_start();
    let delimiter = |c: char| {
      c.is_whitespace()
        || matches!(c, '\'' | '"' | ';' | '|' | ',' | '}')
    };
    let scheme_end = trimmed.find(delimiter).unwrap_or(trimmed.len());
    let known_scheme = matches!(
      trimmed[..scheme_end].to_ascii_lowercase().as_str(),
      "bearer" | "basic" | "token"
    );
    let cred = if known_scheme {
      trimmed[scheme_end..].trim_start()
    } else {
      trimmed
    };
    let cred_len = cred.find(delimiter).unwrap_or(cred.len());
    let cred_val = &cred[..cred_len];
    if cred_val.is_empty()
      || cred_val == "***"
      || secret_detect::has_wharf_ref(cred_val)
      || secret_detect::is_placeholder_value(cred_val)
    {
      continue;
    }
    let start = text.len() - cred.len();
    let end = (start + cred_len).min(next);
    if start < end {
      out.replace_range(start..end, "***");
      next = start;
      changed = true;
    }
  }
  (out, changed)
}

/// 替换文本中已知格式的明文密钥 token。
fn mask_known_tokens(text: &str) -> (String, bool) {
  let mut out = String::with_capacity(text.len());
  let mut changed = false;
  let mut pos = 0;
  let bytes = text.as_bytes();
  let is_delim = |b: u8| {
    b.is_ascii_whitespace()
      || matches!(
        b,
        b'"'
          | b'\''
          | b','
          | b';'
          | b'('
          | b')'
          | b'['
          | b']'
          | b'{'
          | b'}'
          | b'='
          | b':'
          | b'<'
          | b'>'
      )
  };
  while pos < bytes.len() {
    if is_delim(bytes[pos]) {
      let start = pos;
      while pos < bytes.len() && is_delim(bytes[pos]) {
        pos += 1;
      }
      out.push_str(&text[start..pos]);
    } else {
      let start = pos;
      while pos < bytes.len() && !is_delim(bytes[pos]) {
        pos += 1;
      }
      let token = &text[start..pos];
      if !secret_detect::has_wharf_ref(token)
        && secret_detect::known_format(token).is_some()
      {
        out.push_str("***");
        changed = true;
      } else {
        out.push_str(token);
      }
    }
  }
  (out, changed)
}

fn is_sensitive_config_key(key: &str) -> bool {
  let key = key.trim().trim_matches(['"', '\'']);
  if key.is_empty() {
    return false;
  }
  if secret_detect::is_sensitive_env_key(key) {
    return true;
  }
  let upper = key.to_ascii_uppercase().replace('-', "_");
  if upper.rsplit_once('_').is_some_and(|(_, suffix)| {
    matches!(
      suffix,
      "FILE"
        | "PATH"
        | "DIR"
        | "ENABLED"
        | "ENABLE"
        | "MODE"
        | "TYPE"
        | "HEADER"
        | "NAME"
        | "USER"
        | "USERNAME"
        | "EMAIL"
        | "HOST"
        | "PORT"
        | "URL"
        | "TTL"
        | "TIMEOUT"
        | "EXPIRY"
        | "EXPIRES"
        | "LENGTH"
        | "ALGO"
        | "ALGORITHM"
        | "METHOD"
    )
  }) {
    return false;
  }
  upper
    .split('_')
    .any(|word| matches!(word, "AUTH" | "COOKIE" | "DSN" | "WEBHOOK"))
}

/// 对 `KEY=value`、`key: value`、`"key": "value"` 这类配置行按敏感键脱敏值部分。
fn mask_kv_secret_line(line: &str) -> (String, bool) {
  let trimmed = line.trim_start();
  if trimmed.is_empty()
    || trimmed.starts_with('#')
    || trimmed.starts_with("//")
  {
    return (line.to_string(), false);
  }
  let leading = line.len() - trimmed.len();
  let (item_prefix_len, body) = match trimmed.strip_prefix("- ") {
    Some(rest) => (leading + 2, rest),
    None => (leading, trimmed),
  };
  let (body_offset, body) = match body.strip_prefix("export ") {
    Some(rest) => (item_prefix_len + 7, rest),
    None => (item_prefix_len, body),
  };
  let eq_pos = body.find('=');
  let colon_pos = body.find(':').filter(|&idx| {
    !body[idx..].starts_with("://")
      && body[idx + 1..]
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace())
  });
  let sep_idx = match (eq_pos, colon_pos) {
    (Some(e), Some(c)) => e.min(c),
    (Some(e), None) => e,
    (None, Some(c)) => c,
    (None, None) => return (line.to_string(), false),
  };
  let raw_key = &body[..sep_idx];
  if raw_key.contains(char::is_whitespace)
    && !raw_key.trim().starts_with(['"', '\''])
  {
    return (line.to_string(), false);
  }
  let clean_key = raw_key.trim().trim_matches(['"', '\'']);
  if !is_sensitive_config_key(clean_key) {
    return (line.to_string(), false);
  }
  let val_start = sep_idx + 1;
  let after_sep = &body[val_start..];
  let ws_len = after_sep.len() - after_sep.trim_start().len();
  let val_trim_end = after_sep[ws_len..].trim_end();
  let (val_no_comma, suffix_comma) =
    match val_trim_end.strip_suffix(',') {
      Some(rest) => (rest.trim_end(), ","),
      None => (val_trim_end, ""),
    };
  let (quote, inner) = if val_no_comma.len() >= 2
    && ((val_no_comma.starts_with('"')
      && val_no_comma.ends_with('"'))
      || (val_no_comma.starts_with('\'')
        && val_no_comma.ends_with('\'')))
  {
    (
      Some(&val_no_comma[..1]),
      &val_no_comma[1..val_no_comma.len() - 1],
    )
  } else {
    (None, val_no_comma)
  };
  let inner_trimmed = inner.trim();
  if inner_trimmed.is_empty()
    || inner_trimmed == "***"
    || secret_detect::has_wharf_ref(inner_trimmed)
    || secret_detect::is_placeholder_value(inner_trimmed)
    || matches!(inner_trimmed, "{" | "[" | "|" | ">")
  {
    return (line.to_string(), false);
  }
  let prefix_end = body_offset + val_start + ws_len;
  let mut out = String::with_capacity(line.len());
  out.push_str(&line[..prefix_end]);
  match quote {
    Some(q) => {
      out.push_str(q);
      out.push_str("***");
      out.push_str(q);
    }
    None => out.push_str("***"),
  }
  out.push_str(suffix_comma);
  (out, true)
}

/// 逐行脱敏配置文件或 compose 文本，处理多行 PEM 私钥块与单行疑似明文密钥。
pub(crate) fn redact_lines(lines: &[&str]) -> (Vec<String>, bool) {
  let mut out = Vec::with_capacity(lines.len());
  let mut any_redacted = false;
  let mut in_pem_key = false;
  for &line in lines {
    let trimmed = line.trim();
    if in_pem_key {
      out.push("***".to_string());
      any_redacted = true;
      if trimmed.starts_with("-----END ")
        && trimmed.contains("PRIVATE KEY-----")
      {
        in_pem_key = false;
      }
      continue;
    }
    if secret_detect::private_key_header(trimmed)
      || (trimmed.contains("-----BEGIN ")
        && trimmed.contains("PRIVATE KEY-----"))
    {
      out.push("***".to_string());
      any_redacted = true;
      if !trimmed.contains("-----END ") {
        in_pem_key = true;
      }
      continue;
    }
    let (masked, changed) = redact_single_line(line);
    any_redacted |= changed;
    out.push(masked);
  }
  (out, any_redacted)
}

fn redact_single_line(line: &str) -> (String, bool) {
  let mut cur = crate::log_redact::redact_text(line);
  let mut changed = cur != line;
  let (next, c) = mask_url_credentials_preserving_refs(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_authorization_preserving_refs(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_kv_secret_line(&cur);
  cur = next;
  changed |= c;
  let (next, c) = mask_known_tokens(&cur);
  cur = next;
  changed |= c;
  (cur, changed)
}

/// 脱敏单个标量字符串字段，保留 Wharf 密钥引用名。
pub(crate) fn redact_scalar_field(
  kind: &str,
  name: &str,
  path: &str,
  raw: &str,
) -> (String, bool) {
  if raw.is_empty() {
    return (String::new(), false);
  }
  if is_always_secret_path(path) {
    return ("***".into(), true);
  }
  if is_secret_ref_path(path) {
    if secret_detect::private_key_header(raw.trim())
      || secret_detect::detect_secret_value(raw).is_some()
    {
      return ("***".into(), true);
    }
    let masked = crate::log_redact::redact_text(raw);
    let changed = masked != raw;
    return (masked, changed);
  }
  if raw.contains('\n') {
    let raw_lines: Vec<&str> = raw.lines().collect();
    let (masked_lines, changed) = redact_lines(&raw_lines);
    return (masked_lines.join("\n"), changed);
  }
  if secret_detect::has_wharf_ref(raw) {
    return redact_single_line(raw);
  }
  if let Some(key) = sensitive_key_for_path(kind, name, path)
    && (secret_detect::env_secret_reason(key, raw).is_some()
      || (is_sensitive_config_key(key)
        && !secret_detect::is_placeholder_value(raw)))
  {
    return ("***".into(), true);
  }
  if secret_detect::private_key_header(raw.trim())
    || secret_detect::known_format(raw.trim()).is_some()
  {
    return ("***".into(), true);
  }
  redact_single_line(raw)
}

/// 递归脱敏整份 JSON 配置（用于新增/删除对象的完整快照输出）。
pub(crate) fn redact_value(
  kind: &str,
  name: &str,
  path: &str,
  value: &Value,
) -> (Value, bool) {
  match value {
    Value::String(s) => {
      let (masked, changed) =
        redact_scalar_field(kind, name, path, s);
      (Value::String(masked), changed)
    }
    Value::Object(map) => {
      let mut out = Map::new();
      let mut any = false;
      let keys: BTreeSet<&String> = map.keys().collect();
      for key in keys {
        let sub = if path.is_empty() {
          key.clone()
        } else {
          format!("{path}.{key}")
        };
        let (v, c) = redact_value(kind, name, &sub, &map[key]);
        any |= c;
        out.insert(key.clone(), v);
      }
      (Value::Object(out), any)
    }
    Value::Array(items) => {
      let mut out = Vec::with_capacity(items.len());
      let mut any = false;
      for (idx, item) in items.iter().enumerate() {
        let sub = format!("{path}[{idx}]");
        let (v, c) = redact_value(kind, name, &sub, item);
        any |= c;
        out.push(v);
      }
      (Value::Array(out), any)
    }
    other => (other.clone(), false),
  }
}

/// 逐字段对比两份原始 JSON 配置并输出脱敏后的字段差异（按 `path` 升序）。
pub(crate) fn diff_values(
  kind: &str,
  name: &str,
  before: &Value,
  after: &Value,
) -> (Vec<DiffFieldChange>, bool) {
  let mut out = Vec::new();
  let mut truncated = false;
  walk_diff(
    kind,
    name,
    "",
    Some(before),
    Some(after),
    &mut out,
    &mut truncated,
  );
  (out, truncated)
}

fn walk_diff(
  kind: &str,
  name: &str,
  path: &str,
  before: Option<&Value>,
  after: Option<&Value>,
  out: &mut Vec<DiffFieldChange>,
  truncated: &mut bool,
) {
  if before == after {
    return;
  }
  if let (Some(Value::Object(b)), Some(Value::Object(a))) =
    (before, after)
  {
    let keys: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
    for key in keys {
      if out.len() >= MAX_FIELDS_PER_ITEM {
        *truncated = true;
        return;
      }
      let sub = if path.is_empty() {
        key.clone()
      } else {
        format!("{path}.{key}")
      };
      walk_diff(
        kind,
        name,
        &sub,
        b.get(key),
        a.get(key),
        out,
        truncated,
      );
    }
    return;
  }
  let before = before.filter(|v| !v.is_null());
  let after = after.filter(|v| !v.is_null());
  if before == after {
    return;
  }
  if out.len() >= MAX_FIELDS_PER_ITEM {
    *truncated = true;
    return;
  }
  if let (Some(Value::String(b)), Some(Value::String(a))) =
    (before, after)
    && (b.contains('\n') || a.contains('\n'))
  {
    let res = multiline_field_diff(b, a);
    out.push(DiffFieldChange {
      path: path.to_string(),
      before: None,
      after: None,
      lines: res.lines,
      redacted: res.redacted,
      hidden_change: res.hidden_changes > 0,
      note: if res.truncated {
        Some("多行内容超过显示上限，已截断".into())
      } else if res.hidden_changes > 0 {
        Some(HIDDEN_CHANGE_NOTE.into())
      } else {
        None
      },
      truncated: res.truncated,
    });
    return;
  }
  let (masked_before, red_b) = match before {
    Some(v) => {
      let (m, r) = redact_value(kind, name, path, v);
      (Some(m), r)
    }
    None => (None, false),
  };
  let (masked_after, red_a) = match after {
    Some(v) => {
      let (m, r) = redact_value(kind, name, path, v);
      (Some(m), r)
    }
    None => (None, false),
  };
  let redacted = red_b || red_a;
  let hidden_change = masked_before == masked_after;
  let note = hidden_change.then(|| HIDDEN_CHANGE_NOTE.to_string());
  out.push(DiffFieldChange {
    path: path.to_string(),
    before: masked_before,
    after: masked_after,
    lines: Vec::new(),
    redacted,
    hidden_change,
    note,
    truncated: false,
  });
}
