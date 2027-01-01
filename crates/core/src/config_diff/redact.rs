//! 期望配置与配置文件的统一密钥脱敏与字段级对比纯函数。
//!
//! 脱敏原则：宁可多打码。所有对象字段、多行字段与文件行统一经由本模块判敏；
//! 仅显式的 Wharf 引用（`[[...]]`）与花括号变量（`${...}`）可免于打码，普通 `$x` 不豁免。

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use wharf_api_types::{
  ApiError, diff::DiffFieldChange, secret_detect, spec::FileSpec,
};

use crate::{db::json_err, undo::Content, world::KIND_VAR};

use super::{
  file_diff::multiline_field_diff,
  redact_cli::{is_sensitive_cli_flag, mask_header_kv},
  redact_text::{is_pem_begin, redact_single_line},
};

pub(crate) use super::redact_text::redact_lines;

pub(crate) const HIDDEN_CHANGE_NOTE: &str = "已变更（值已隐藏）";

/// 单对象最多展开的字段差异条数。
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldPolicy {
  /// 永远整值打码（如 `heartbeat.token`）。
  AlwaysMask,
  /// 敏感键值或高危凭据字段：非纯引用时无论单行还是多行一律整值打码为 `***`。
  SensitiveWhole,
  /// 仅存放 Wharf 密钥引用名的结构字段：保留引用名；误填明文密钥或含换行时整值打码。
  SecretRefName,
  /// 普通文本/多行配置/命令/Caddy 字段：走统一的行块脱敏器。
  TextBlock,
}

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

/// 统一敏感键名判定（同时覆盖环境变量、请求头、JSON/YAML/INI/Caddy/Redis 键名）。
pub(super) fn is_sensitive_key(key: &str) -> bool {
  let key = key.trim().trim_matches(['"', '\'']);
  if key.is_empty() {
    return false;
  }
  let upper = key.to_ascii_uppercase().replace('-', "_");
  if upper == "PUBLIC_KEY"
    || upper.ends_with("_PUBLIC_KEY")
    || upper.rsplit_once('_').is_some_and(|(_, suffix)| {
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
          | "SECS"
          | "SECONDS"
          | "MS"
          | "COUNT"
          | "LIMIT"
          | "SIZE"
      )
    })
  {
    return false;
  }
  if secret_detect::is_sensitive_env_key(key)
    || upper.contains("API_KEY")
    || upper.contains("PRIVATE_KEY")
  {
    return true;
  }
  upper.split('_').any(|word| {
    matches!(
      word,
      "AUTH"
        | "AUTHORIZATION"
        | "BEARER"
        | "COOKIE"
        | "DSN"
        | "WEBHOOK"
        | "HMAC"
        | "SIGNATURE"
        | "SECRET"
        | "SECRETS"
        | "TOKEN"
        | "TOKENS"
        | "PASSWORD"
        | "PASSWD"
        | "PASS"
        | "APIKEY"
        | "APIKEYS"
        | "CREDENTIAL"
        | "CREDENTIALS"
        | "REQUIREPASS"
        | "MASTERAUTH"
    )
  })
}

/// 剥离所有显式 `[[...]]` 与 `${...}` 引用，返回剩余文本与是否至少包含一个显式引用。
fn strip_explicit_refs(value: &str) -> (String, bool) {
  let bytes = value.as_bytes();
  let mut out = String::with_capacity(value.len());
  let mut found = false;
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i..].starts_with(b"[[")
      && let Some(rel_end) = value[i + 2..].find("]]")
      && rel_end > 0
      && !value[i + 2..i + 2 + rel_end].contains('\n')
    {
      found = true;
      i += 2 + rel_end + 2;
      continue;
    }
    if bytes[i..].starts_with(b"${")
      && let Some(rel_end) = value[i + 2..].find('}')
    {
      let inner = &value[i + 2..i + 2 + rel_end];
      if inner
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && !inner.contains('\n')
      {
        found = true;
        i += 2 + rel_end + 1;
        continue;
      }
    }
    let ch = value[i..].chars().next().unwrap();
    out.push(ch);
    i += ch.len_utf8();
  }
  (out, found)
}

/// 严格判断值是否仅为显式引用（如 `[[KEY]]`、`Bearer [[TOK]]`、`${VAR}`，
/// 或仅密码位为引用的 URL）。普通 `$pass` 绝不豁免。
pub(super) fn is_pure_ref_value(value: &str) -> bool {
  let trimmed = value.trim();
  if trimmed.is_empty() || trimmed.contains('\n') {
    return false;
  }
  let (rest, found) = strip_explicit_refs(trimmed);
  if !found {
    return false;
  }
  let rest_trimmed = rest.trim();
  if rest_trimmed.is_empty() {
    return true;
  }
  let lower = rest_trimmed.to_ascii_lowercase();
  if matches!(
    lower.as_str(),
    "bearer" | "basic" | "token" | "apikey" | "api-key"
  ) {
    return true;
  }
  // URL 中仅凭据位使用显式引用时（如 postgres://admin:[[DB_PASS]]@db:5432/app）。
  if let Some((_, after_scheme)) = trimmed.split_once("://")
    && let Some(authority) = after_scheme
      .split(|c: char| {
        c.is_whitespace() || matches!(c, '/' | '?' | '#')
      })
      .next()
    && let Some((userinfo, _)) = authority.rsplit_once('@')
  {
    let cred = userinfo
      .split_once(':')
      .map(|(_, pass)| pass)
      .unwrap_or(userinfo);
    return !cred.is_empty() && is_pure_ref_value(cred);
  }
  false
}

/// 敏感字段/敏感键下允许原样展示的极窄白名单：空、`***`、纯布尔/占位符、纯显式引用。
/// 注意：纯数字（如 PIN / 数字密码）不豁免。
pub(super) fn is_exempt_sensitive_value(value: &str) -> bool {
  let trimmed = value.trim();
  if trimmed.is_empty() || trimmed == "***" {
    return true;
  }
  if is_pure_ref_value(trimmed) {
    return true;
  }
  let lower = trimmed.to_ascii_lowercase();
  matches!(
    lower.as_str(),
    "true"
      | "false"
      | "yes"
      | "no"
      | "on"
      | "off"
      | "null"
      | "none"
      | "disabled"
      | "changeme"
      | "example"
      | "placeholder"
      | "xxx"
  )
}

fn is_secret_ref_path(path: &str) -> bool {
  let leaf = path.rsplit('.').next().unwrap_or(path);
  let leaf = leaf.split('[').next().unwrap_or(leaf);
  matches!(
    leaf,
    "token_secret"
      | "auth_secret"
      | "eab_kid_secret"
      | "eab_hmac_secret"
      | "tls_cert"
      | "tls_key"
  ) || path.starts_with("build_secrets.")
    || path.contains(".build_secrets.")
    || path.starts_with("oidc_bearer.clients.")
    || path.contains(".oidc_bearer.clients.")
}

/// 单一路径策略入口：把对象字段的判敏收敛到这里。
fn classify_field_path(
  kind: &str,
  name: &str,
  path: &str,
) -> FieldPolicy {
  if path == "heartbeat.token" || path.ends_with(".heartbeat.token") {
    return FieldPolicy::AlwaysMask;
  }
  if is_secret_ref_path(path) {
    return FieldPolicy::SecretRefName;
  }
  if path == "auth.value"
    || path.ends_with(".auth.value")
    || (path.starts_with("sso.login.") && path.ends_with(".body"))
  {
    return FieldPolicy::SensitiveWhole;
  }
  if kind == KIND_VAR && path == "value" {
    return if is_sensitive_key(name) {
      FieldPolicy::SensitiveWhole
    } else {
      FieldPolicy::TextBlock
    };
  }
  for prefix in [
    "env.",
    "source.build.build_args.",
    "build_env.",
    "monitor.headers.",
    "headers.request_set.",
    "headers.response_set.",
  ] {
    if let Some(key) = path.strip_prefix(prefix) {
      return if is_sensitive_key(key) {
        FieldPolicy::SensitiveWhole
      } else {
        FieldPolicy::TextBlock
      };
    }
  }
  let leaf = path.rsplit('.').next().unwrap_or(path);
  let leaf_name = leaf.split('[').next().unwrap_or(leaf);
  if is_sensitive_key(leaf_name) {
    return FieldPolicy::SensitiveWhole;
  }
  FieldPolicy::TextBlock
}

/// 统一标量字符串字段脱敏入口（先判路径策略，再处理多行或行块脱敏）。
pub(crate) fn redact_scalar_field(
  kind: &str,
  name: &str,
  path: &str,
  raw: &str,
) -> (String, bool) {
  if raw.is_empty() {
    return (String::new(), false);
  }
  match classify_field_path(kind, name, path) {
    FieldPolicy::AlwaysMask => ("***".into(), true),
    FieldPolicy::SecretRefName => {
      if raw.contains('\n')
        || is_pem_begin(raw.trim())
        || secret_detect::detect_secret_value(raw).is_some()
      {
        return ("***".into(), true);
      }
      let masked = crate::log_redact::redact_text(raw);
      let changed = masked != raw;
      (masked, changed)
    }
    FieldPolicy::SensitiveWhole => {
      if is_exempt_sensitive_value(raw) {
        (raw.to_string(), false)
      } else {
        ("***".into(), true)
      }
    }
    FieldPolicy::TextBlock => {
      if raw.contains('\n') {
        let raw_lines: Vec<&str> = raw.lines().collect();
        let (masked_lines, changed) = redact_lines(&raw_lines);
        return (masked_lines.join("\n"), changed);
      }
      if is_pem_begin(raw.trim())
        || secret_detect::known_format(raw.trim()).is_some()
      {
        return ("***".into(), true);
      }
      let res = redact_single_line(raw);
      (res.line, res.changed)
    }
  }
}

/// 处理拆成数组元素的命令行（如 `command: ["mysql", "-u", "root", "-p", "secret"]`）。
fn redact_command_array(
  kind: &str,
  name: &str,
  path: &str,
  items: &[Value],
) -> (Value, bool) {
  let mut out = Vec::with_capacity(items.len());
  let mut any = false;
  let mut cmd_bin: Option<&str> = None;
  let mut mask_next = false;
  let mut next_is_header = false;

  for (idx, item) in items.iter().enumerate() {
    let sub = format!("{path}[{idx}]");
    let Value::String(raw) = item else {
      let (v, c) = redact_value(kind, name, &sub, item);
      any |= c;
      out.push(v);
      mask_next = false;
      next_is_header = false;
      continue;
    };
    let bare = raw.trim_matches(['\'', '"']);
    let (key, val) = bare
      .split_once('=')
      .map_or((bare, None), |(k, v)| (k, Some(v)));
    if cmd_bin.is_none()
      && val.is_none()
      && !bare.starts_with('-')
      && !matches!(bare, "sudo" | "env" | "exec" | "command")
    {
      cmd_bin = bare.rsplit('/').next();
    }
    let sensitive_flag = is_sensitive_cli_flag(key, cmd_bin);
    if next_is_header {
      next_is_header = false;
      if let Some(masked) = mask_header_kv(raw) {
        any = true;
        out.push(Value::String(masked));
        continue;
      }
    } else if mask_next && !bare.starts_with('-') {
      mask_next = false;
      if !is_exempt_sensitive_value(bare) {
        any = true;
        out.push(Value::String("***".into()));
        continue;
      }
    } else if let Some(pass) = key.strip_prefix("-p")
      && !pass.is_empty()
      && matches!(
        cmd_bin,
        Some("mysql" | "mariadb" | "mysqldump" | "redis-cli")
      )
      && !is_exempt_sensitive_value(pass)
    {
      any = true;
      out.push(Value::String("-p***".into()));
      continue;
    }
    let (masked, c) = redact_scalar_field(kind, name, &sub, raw);
    any |= c;
    out.push(Value::String(masked));
    mask_next = sensitive_flag && val.is_none();
    next_is_header = matches!(bare, "-H" | "--header");
  }
  (Value::Array(out), any)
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
    Value::Number(_)
      if matches!(
        classify_field_path(kind, name, path),
        FieldPolicy::AlwaysMask | FieldPolicy::SensitiveWhole
      ) =>
    {
      (Value::String("***".into()), true)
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
      if matches!(path, "command" | "entrypoint")
        || path.ends_with(".command")
        || path.ends_with(".entrypoint")
      {
        return redact_command_array(kind, name, path, items);
      }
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
  // 仅普通文本块允许展开多行对比；敏感路径一律先走整值脱敏，杜绝多行明文绕过。
  let policy = classify_field_path(kind, name, path);
  if policy == FieldPolicy::TextBlock
    && let (Some(Value::String(b)), Some(Value::String(a))) =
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
