//! 配方占位符解析、替换与明文密钥检测工具。

use std::collections::BTreeMap;

use crate::{
  ApiError, SEALED_NOTE_PREFIX,
  references::{
    SecretMode, parse_placeholder, parse_public_ref,
    parse_service_ref, placeholders, valid_var_name,
  },
  secret_detect,
};

pub const RECIPE_SERVICE_NAME_TOKEN: &str = "{{SERVICE_NAME}}";

/// 配方模板中识别到的单个占位符。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipeToken<'a> {
  ServiceName,
  Var(&'a str),
  Secret { mode: SecretMode, key: &'a str },
}

pub fn format_secret_token(mode: SecretMode, key: &str) -> String {
  match mode {
    SecretMode::Plain => format!("{{{{secret:{key}}}}}"),
    SecretMode::Url => format!("{{{{secret:url:{key}}}}}"),
    SecretMode::B64 => format!("{{{{secret:b64:{key}}}}}"),
    SecretMode::Json => format!("{{{{secret:json:{key}}}}}"),
    SecretMode::File => format!("{{{{secret:file:{key}}}}}"),
  }
}

pub fn format_var_token(key: &str) -> String {
  format!("{{{{var:{key}}}}}")
}

pub fn format_wharf_secret_ref(
  mode: SecretMode,
  secret_name: &str,
) -> String {
  match mode {
    SecretMode::Plain => format!("[[{secret_name}]]"),
    SecretMode::Url => format!("[[url:{secret_name}]]"),
    SecretMode::B64 => format!("[[b64:{secret_name}]]"),
    SecretMode::Json => format!("[[json:{secret_name}]]"),
    SecretMode::File => format!("[[FILE:{secret_name}]]"),
  }
}

fn parse_recipe_token_inner(
  inner: &str,
) -> Result<Option<RecipeToken<'_>>, ApiError> {
  if inner == "SERVICE_NAME" {
    return Ok(Some(RecipeToken::ServiceName));
  }
  if let Some(key) = inner.strip_prefix("var:") {
    if !valid_var_name(key) {
      return Err(ApiError::invalid(format!(
        "配方变量占位符 {{{{{inner}}}}} 名称不合法"
      ))
      .with_hint("变量名须为大写字母、数字和下划线，且以大写字母或下划线开头"));
    }
    return Ok(Some(RecipeToken::Var(key)));
  }
  if let Some(rest) = inner.strip_prefix("secret:") {
    let (mode, key) = match rest.split_once(':') {
      None => (SecretMode::Plain, rest),
      Some(("url", key)) => (SecretMode::Url, key),
      Some(("b64", key)) => (SecretMode::B64, key),
      Some(("json", key)) => (SecretMode::Json, key),
      Some(("file", key)) => (SecretMode::File, key),
      Some((bad, _)) => {
        return Err(ApiError::invalid(format!(
          "配方密钥占位符不支持修饰符 {bad}：{{{{{inner}}}}}"
        ))
        .with_hint(
          "可用形式：{{secret:KEY}}、{{secret:url:KEY}}、{{secret:b64:KEY}}、{{secret:json:KEY}}、{{secret:file:KEY}}",
        ));
      }
    };
    if !valid_var_name(key) {
      return Err(ApiError::invalid(format!(
        "配方密钥占位符 {{{{{inner}}}}} 名称不合法"
      ))
      .with_hint("密钥占位符名须为大写字母、数字和下划线，且以大写字母或下划线开头"));
    }
    return Ok(Some(RecipeToken::Secret { mode, key }));
  }
  Ok(None)
}

/// 扫描文本中全部配方占位符（忽略 Go 模板 `{{ .Value }}` 等非前缀双花括号）。
pub fn scan_recipe_tokens(
  text: &str,
) -> Result<Vec<RecipeToken<'_>>, ApiError> {
  let mut out = Vec::new();
  let mut rest = text;
  while let Some(start) = rest.find("{{") {
    let after = &rest[start + 2..];
    let Some(end) = after.find("}}") else {
      break;
    };
    let inner = &after[..end];
    if let Some(tok) = parse_recipe_token_inner(inner)? {
      out.push(tok);
      rest = &after[end + 2..];
    } else {
      rest = after;
    }
  }
  Ok(out)
}

/// 替换文本中的全部配方占位符。
pub fn substitute_recipe_tokens(
  text: &str,
  service_name: &str,
  vars: &BTreeMap<String, String>,
  secrets: &BTreeMap<String, String>,
) -> Result<String, ApiError> {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(start) = rest.find("{{") {
    let after = &rest[start + 2..];
    let Some(end) = after.find("}}") else {
      break;
    };
    let inner = &after[..end];
    if let Some(tok) = parse_recipe_token_inner(inner)? {
      out.push_str(&rest[..start]);
      match tok {
        RecipeToken::ServiceName => out.push_str(service_name),
        RecipeToken::Var(key) => {
          let val = vars.get(key).ok_or_else(|| {
            ApiError::invalid(format!("缺少配方变量 {key}"))
          })?;
          out.push_str(val);
        }
        RecipeToken::Secret { mode, key } => {
          let secret_name = secrets.get(key).ok_or_else(|| {
            ApiError::invalid(format!("缺少配方密钥映射 {key}"))
          })?;
          out.push_str(&format_wharf_secret_ref(mode, secret_name));
        }
      }
      rest = &after[end + 2..];
    } else {
      out.push_str(&rest[..start + 2]);
      rest = after;
    }
  }
  out.push_str(rest);
  Ok(out)
}

/// 将配方占位符临时替换为 `${RECIPE_PLACEHOLDER}`，便于复用 `secret_detect` 查明文泄露。
pub fn neutralize_recipe_tokens(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(start) = rest.find("{{") {
    let after = &rest[start + 2..];
    let Some(end) = after.find("}}") else {
      break;
    };
    let inner = &after[..end];
    if parse_recipe_token_inner(inner).ok().flatten().is_some() {
      out.push_str(&rest[..start]);
      out.push_str("${RECIPE_PLACEHOLDER}");
      rest = &after[end + 2..];
    } else {
      out.push_str(&rest[..start + 2]);
      rest = after;
    }
  }
  out.push_str(rest);
  out
}

/// 检测文本中是否残留明文密钥（支持多行与行内字段，自动放行配方占位符）。
pub fn detect_plaintext_secret(text: &str) -> Option<&'static str> {
  let masked = neutralize_recipe_tokens(text);
  for line in masked.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty() {
      continue;
    }
    if secret_detect::private_key_header(trimmed) {
      return Some("PEM 私钥格式");
    }
    if let Some(reason) = secret_detect::detect_secret_value(trimmed)
    {
      return Some(reason);
    }
    if secret_detect::url_credentials(trimmed).any(|(s, e)| {
      let auth = &trimmed[s..e];
      auth.split_once(':').is_some_and(|(_, pass)| {
        !pass.is_empty() && !secret_detect::has_wharf_ref(pass)
      })
    }) {
      return Some("URL 内嵌密码");
    }
    for token in trimmed.split(|c: char| {
      c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ',' | ';')
    }) {
      if let Some(reason) = secret_detect::known_format(token) {
        return Some(reason);
      }
    }
  }
  None
}

/// 检测文本是否包含原始集群 `[[...]]` 引用（放行跨服务可移植的 `[[SELF_...]]`）。
pub fn find_raw_cluster_ref(text: &str) -> Option<String> {
  for inner in placeholders(text) {
    if inner.starts_with("SELF_") {
      continue;
    }
    if parse_service_ref(inner).is_some()
      || parse_public_ref(inner, false).is_some()
      || parse_placeholder(inner, true).ok().flatten().is_some()
    {
      return Some(format!("[[{inner}]]"));
    }
  }
  None
}

pub fn has_sealed_note_line(text: &str) -> bool {
  text
    .split('\n')
    .any(|line| line.starts_with(SEALED_NOTE_PREFIX))
}

/// 将任意标识符规范化为合法的大写下划线配方参数名（`[A-Z_][A-Z0-9_]*`）。
pub fn normalize_param_key(raw: &str) -> String {
  let mut out = String::new();
  let mut last_us = false;
  for ch in raw.chars() {
    if ch.is_ascii_alphanumeric() {
      out.push(ch.to_ascii_uppercase());
      last_us = false;
    } else if !last_us && !out.is_empty() {
      out.push('_');
      last_us = true;
    }
  }
  while out.ends_with('_') {
    out.pop();
  }
  if out.is_empty() {
    return "VALUE".into();
  }
  if out.as_bytes()[0].is_ascii_digit() {
    out.insert(0, '_');
  }
  if out.len() > 64 {
    out.truncate(64);
  }
  out
}
