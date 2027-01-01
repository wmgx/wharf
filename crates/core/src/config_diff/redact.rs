//! 期望配置与配置文件的默认隐藏脱敏与字段级对比纯函数。
//!
//! 1. `safe_value(key, value)` 仅放行明确安全的值，敏感键只放行纯 `[[引用]]`；
//! 2. 文件文本无跨行状态逐行处理，除结构行与通过 `safe_value` 的单键值外一律 `***`；
//! 3. 结构化配置仅显式归类的固定字段原样显示，自由文本与未归类新字段默认走 `safe_value`。

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use wharf_api_types::{diff::DiffFieldChange, secret_detect};

use crate::world::{
  KIND_ACTION_SET, KIND_BOOKMARK, KIND_DNS, KIND_EDGE,
  KIND_EGRESS_PROXY, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
  KIND_SERVICE, KIND_VAR,
};

use super::file_diff::multiline_field_diff;

pub(crate) const HIDDEN_CHANGE_NOTE: &str = "已变更（值已隐藏）";

/// 单对象最多展开的字段差异条数。
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 100;

const SAFE_SUFFIXES: &str = "FILE PATH DIR ENABLED ENABLE MODE TYPE \
  HEADER NAME USER USERNAME EMAIL HOST PORT URL TTL TIMEOUT EXPIRY \
  EXPIRES LENGTH ALGO ALGORITHM METHOD SECS SECONDS MS COUNT LIMIT \
  SIZE";
const SENSITIVE_SUBSTRS: &str = "PASSWORD PASSWD SECRET TOKEN APIKEY \
  API_KEY PRIVATE_KEY MASTER_KEY SSH_KEY SESSION_KEY CREDENTIAL AUTH \
  COOKIE WEBHOOK HMAC SIGNATURE";
const SAFE_WORDS: &str = "true false yes no on off null trace debug \
  info warn warning error fatal production development staging test \
  always unless-stopped on-failure never auto none default";
const SAFE_UNITS: &str = "ns us ms s m h d w b k kb ki kib mb mi mib \
  g gb gi gib t tb ti tib";
const LIMITS_FIELDS: &str = "memory_mb cpu_milli pids";
const TUNNEL_ORIGIN_FIELDS: &str = "https no_tls_verify http2_origin \
  http_host_header origin_server_name connect_timeout_secs \
  tls_timeout_secs keep_alive_timeout_secs";

// 全部结构化对象的固定类型字段白名单；未列出的字段一律默认走 safe_value。
const PLAIN_TABLES: &[(&str, &str)] = &[
  ("file_meta", "raw init_only mode owner on_change"),
  (KIND_BOOKMARK, "title group order"),
  (KIND_DNS, "hostname type ttl proxied priority weight port"),
  (
    KIND_EGRESS_PROXY,
    "rules.all rules.presets[] rules.domains[]",
  ),
  (KIND_ACTION_SET, "about auth.header ok.path error"),
  (
    KIND_SERVER,
    "region public_ip mirrors_only private_addr.ip \
     private_addr.network lan_addrs[] via egress_strict network_mode \
     tailscale_routes[] shell_user host_terminal host_exec \
     host_docker host_system traffic_quota_gb traffic_reset_day \
     renew_at agent_memory bg_bwlimit egress.all egress.presets[] \
     egress.domains[] baseline.timezone baseline.swap_gb \
     baseline.docker_log_size baseline.docker_log_files \
     baseline.journal_max baseline.security_updates \
     defaults.timezone defaults.log_max.max_bytes \
     defaults.log_max.max_files",
  ),
  (
    KIND_SERVICE,
    "server source.image source.compose.file source.build.upload \
     source.build.git.ref source.build.git.user source.build.path \
     source.build.dockerfile source.build.base source.build.template \
     source.build.target source.build.push_to tags[] crash_guard \
     ports[].name ports[].container ports[].host ports[].udp \
     volumes[].name volumes[].target volumes[].from_service \
     volumes[].read_only volumes[].host_path volumes[].owner \
     backup.to backup.exclude[] backup.retention.daily \
     backup.retention.weekly backup.retention.monthly stopped \
     monitor.interval_secs monitor.retries monitor.path monitor.port \
     monitor.expect actions.set actions.port start_timeout_secs \
     log_alerts[].window_mins \
     log_alerts[].min_count log_alerts[].container \
     heartbeat.every_mins heartbeat.grace_mins heartbeat.targeted \
     heartbeat.rotate auto_update auto_update_policy \
     auto_update_allow_stateful auto_update_backup \
     update_ignore[].image update_ignore[].scope container \
     stop_grace_secs stop_signal init_timeout_secs shm_size cap_add[] \
     init group_add[] hostname timezone pull_policy \
     log_max.max_bytes log_max.max_files lan self_refs compose_env \
     user use_egress extra_logs[] wait_for_timeout_secs \
     restart_schedule.cron restart_schedule.skip_if_stopped \
     restart_schedule.catch_up_mins display_name group hidden \
     primary_domain commit",
  ),
  (
    KIND_GATEWAY,
    "kind server default http_port https_port email image tls \
     account tunnel_protocol wildcard[] layer4[].listen layer4[].udp \
     layer4[].service layer4[].port layer4[].upstream \
     layer4[].allow_ips[] layer4[].proxy_protocol layer4[].tls_host \
     trusted_proxies.cloudflare trusted_proxies.cluster \
     trusted_proxies.cidrs[] read_header_timeout idle_timeout \
     grace_period http3 acme_challenge acme_ca.provider \
     acme_ca.directory scanner.paths[] scanner.user_agents[] \
     scanner.stats frpc.compression frpc.fast_heartbeat",
  ),
  (
    KIND_ROUTE,
    "hostname service upstream port gateway backup_gateway \
     failover_minutes dns_ttl dns sso.header sso.trust_internal \
     sso.mode sso.skip_paths[] sso.public sso.session_max_age_secs \
     sso.step_up sso.step_up_max_age_secs sso.oidc.redirect_uris[] \
     sso.oidc.public_client sso.oidc.access_token_ttl_secs \
     sso.login.use_account sso.login.ttl_hours sso.login.entry \
     sso.login.check_every_hours sso.login.takeover.paths[] \
     sso.login.takeover.skip_query[] sso.login.takeover.rd_param \
     sso.login.takeover.native_minutes sso.login.script.runtime \
     sso.login.script.image sso.login.script.timeout_secs auth \
     paths[].path paths[].service paths[].port paths[].upstream \
     paths[].upstream_host paths[].strip_prefix paths[].rewrite \
     caddy_file snippets[] link rate_limit block_scanners internal \
     core_mesh_only cf_origin_only expires_at redirect_status \
     default_path path_redirects[].from path_redirects[].status \
     deny_paths[] deny_status headers.request_remove[] \
     headers.response_remove[] allow_ips[] internal_paths[] \
     allow_methods[] allow_referers[] security_headers noindex \
     disabled share_keep share_max_uses upstream_protocol \
     upstream_tls_insecure upstream_backups[] \
     upstream_retry.duration_secs upstream_retry.interval_ms \
     upstream_retry.retries upstream_retry.non_idempotent \
     max_in_flight profile max_body_mb upstream_timeout_secs \
     compress cache_static mask_5xx cors.origins[] cors.methods[] \
     cors.headers[] cors.credentials cors.max_age \
     oidc_bearer.passthrough offline",
  ),
  (
    KIND_EDGE,
    "account kind project builder domains[] primary_domain routes[] \
     crons[] source.upload source.path source.script source.output \
     source.build_image source.git.ref source.git.user",
  ),
];

const SECRET_REF_TABLES: &[(&str, &str)] = &[
  (KIND_SERVICE, "source.build.git.token_secret actions.secret"),
  (
    KIND_GATEWAY,
    "acme_ca.eab_kid_secret acme_ca.eab_hmac_secret tls_cert tls_key",
  ),
  (KIND_ROUTE, "tls_cert tls_key"),
  (KIND_EDGE, "source.git.token_secret"),
  (KIND_EGRESS_PROXY, "auth_secret"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldPolicy {
  Plain,
  SecretRef,
  FileText,
  SafeValue,
}

fn in_words(table: &str, needle: &str) -> bool {
  table.split_whitespace().any(|w| w == needle)
}

/// 敏感键名判定（含无下划线写法如 `PGPASSWORD`、`MYSQL_PWD`）。
pub(crate) fn is_sensitive_key(key: &str) -> bool {
  let key = key.trim().trim_matches(['"', '\'']);
  if key.is_empty() {
    return false;
  }
  let upper = key.to_ascii_uppercase().replace('-', "_");
  if upper == "PUBLIC_KEY"
    || upper.ends_with("_PUBLIC_KEY")
    || upper
      .rsplit_once('_')
      .is_some_and(|(_, s)| in_words(SAFE_SUFFIXES, s))
  {
    return false;
  }
  secret_detect::is_sensitive_env_key(key)
    || SENSITIVE_SUBSTRS
      .split_whitespace()
      .any(|p| upper.contains(p))
    || ["_PWD", "_PASS", "_DSN", "_PIN", "_HASH", "_JWT"]
      .iter()
      .any(|s| upper.ends_with(s))
    || in_words(
      "PASS PGPASS MYSQLPWD REDISPASS REQUIREPASS DSN BEARER PIN \
       HASH JWT",
      &upper,
    )
}

fn is_pure_wharf_ref(v: &str) -> bool {
  v.strip_prefix("[[")
    .and_then(|r| r.strip_suffix("]]"))
    .is_some_and(|s| {
      !s.is_empty()
        && !s.contains("[[")
        && !s.contains("]]")
        && !s.chars().any(char::is_whitespace)
    })
}

fn is_short_number(s: &str) -> bool {
  let body = s.strip_prefix('-').unwrap_or(s);
  let (a, b) = match body.split_once('.') {
    Some((a, b)) if !a.is_empty() && !b.is_empty() => (a, b),
    Some(_) => return false,
    None => (body, ""),
  };
  (1..=5).contains(&(a.len() + b.len()))
    && a.bytes().all(|c| c.is_ascii_digit())
    && b.bytes().all(|c| c.is_ascii_digit())
}

fn is_unit_value(s: &str) -> bool {
  let i = s
    .find(|c: char| !(c.is_ascii_digit() || c == '.'))
    .unwrap_or(s.len());
  i > 0
    && i < s.len()
    && is_short_number(&s[..i])
    && in_words(SAFE_UNITS, &s[i..])
}

fn is_port_mapping(s: &str) -> bool {
  let core = s
    .strip_suffix("/tcp")
    .or_else(|| s.strip_suffix("/udp"))
    .unwrap_or(s);
  core.split_once(':').is_some_and(|(a, b)| {
    [a, b].into_iter().all(|p| {
      (1..=5).contains(&p.len())
        && p.bytes().all(|c| c.is_ascii_digit())
        && p.parse::<u16>().is_ok_and(|n| n > 0)
    })
  })
}

/// 默认隐藏判定：只有明确安全的值才返回 `true`，其余一律打码为 `***`。
pub(crate) fn safe_value(key: &str, value: &str) -> bool {
  let v = value.trim();
  if is_pure_wharf_ref(v) {
    return true;
  }
  if is_sensitive_key(key) || v.is_empty() || v.contains('\n') {
    return false;
  }
  let lower = v.to_ascii_lowercase();
  in_words(SAFE_WORDS, &lower)
    || is_short_number(&lower)
    || is_unit_value(&lower)
    || is_port_mapping(&lower)
}

/// 固定字段和备注里仍可能混入凭据：带账号的地址、带参数的地址或已知令牌格式，整段隐藏。
pub(crate) fn mask_plain(raw: &str) -> (String, bool) {
  let credential = (raw.contains("://") && raw.contains('@'))
    || (raw.contains('?') && raw.contains('='))
    || raw
      .split(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
      })
      .any(|t| secret_detect::known_format(t).is_some());
  if credential {
    return ("***".into(), true);
  }
  let masked = crate::log_redact::redact_text(raw);
  let changed = masked != raw;
  (masked, changed)
}

/// 键名某一段是长随机串时，键名本身可能就是令牌。
fn looks_random(key: &str) -> bool {
  key.split(['_', '.', '-']).any(|part| {
    part.len() >= 16
      && part.bytes().any(|b| b.is_ascii_digit())
      && part.bytes().any(|b| b.is_ascii_alphabetic())
  })
}

fn is_valid_file_key(key: &str) -> bool {
  let b = key.as_bytes();
  (1..=40).contains(&b.len())
    && (b[0].is_ascii_alphabetic() || b[0] == b'_')
    && b[1..].iter().all(|&c| {
      c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')
    })
    && secret_detect::known_format(key).is_none()
    && !looks_random(key)
}

fn strip_simple_quotes(s: &str) -> Option<&str> {
  s.strip_prefix('"')
    .and_then(|r| r.strip_suffix('"'))
    .or_else(|| {
      s.strip_prefix('\'').and_then(|r| r.strip_suffix('\''))
    })
    .filter(|inner| !inner.contains(['"', '\'', '\\']))
}

/// 单行无状态脱敏：仅保留结构行与通过 `safe_value` 的单个键值，其余一律 `***`。
fn redact_file_line(line: &str) -> (String, bool) {
  let trimmed = line.trim();
  let sec = trimmed
    .strip_prefix("[[")
    .and_then(|r| r.strip_suffix("]]"))
    .or_else(|| {
      trimmed.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
    });
  if trimmed.is_empty()
    || trimmed.bytes().all(|b| b"{}[](), \t".contains(&b))
    || sec.is_some_and(is_valid_file_key)
  {
    return (line.to_string(), false);
  }
  let leading = line.len() - line.trim_start().len();
  let hide = || (format!("{}***", &line[..leading]), true);
  if trimmed.starts_with(['#', '-', '{', '['])
    || trimmed.starts_with("//")
  {
    return hide();
  }
  let tail = &line[leading..];
  let (quoted_key, key, sep, after_sep) =
    if let Some(rest) = tail.strip_prefix('"') {
      let Some((k, r)) = rest.split_once('"') else {
        return hide();
      };
      let Some(after) = r.trim_start().strip_prefix(':') else {
        return hide();
      };
      (true, k, b':', after)
    } else {
      let Some(idx) = tail.find([':', '=']) else {
        return hide();
      };
      (
        false,
        tail[..idx].trim_end(),
        tail.as_bytes()[idx],
        &tail[idx + 1..],
      )
    };
  if !is_valid_file_key(key)
    || (!quoted_key
      && sep == b':'
      && !after_sep.is_empty()
      && !after_sep.starts_with([' ', '\t']))
  {
    return hide();
  }
  let raw_val = after_sep.trim();
  if sep == b':' && raw_val.is_empty() {
    return (line.to_string(), false);
  }
  if sep == b'=' && (raw_val.is_empty() || raw_val.starts_with('=')) {
    return hide();
  }
  let (val_body, comma) = raw_val
    .strip_suffix(',')
    .map_or((raw_val, ""), |v| (v.trim_end(), ","));
  let multi = if val_body.starts_with(['"', '\'']) {
    strip_simple_quotes(val_body).is_none()
  } else {
    (val_body.contains(',') && val_body.contains([':', '=']))
      || val_body.split_whitespace().skip(1).any(|t| {
        t.contains('=') || t.ends_with(':') || t.contains("\":")
      })
  };
  if val_body.is_empty() || multi {
    return hide();
  }
  let inner = match strip_simple_quotes(val_body) {
    Some(inner) => inner,
    None
      if quoted_key
        && val_body
          .contains([',', '{', '}', '[', ']', ';', '"', '\'']) =>
    {
      return hide();
    }
    None => val_body,
  };
  if safe_value(key, inner) {
    return (line.to_string(), false);
  }
  let ws = after_sep.len() - after_sep.trim_start().len();
  let prefix_end = line.len() - after_sep.len() + ws;
  (format!("{}***{comma}", &line[..prefix_end]), true)
}

/// 逐行无状态脱敏配置文本。
pub(crate) fn redact_lines(lines: &[&str]) -> (Vec<String>, bool) {
  let mut out = Vec::with_capacity(lines.len());
  let mut any = false;
  for &line in lines {
    let (masked, changed) = redact_file_line(line);
    any |= changed;
    out.push(masked);
  }
  (out, any)
}

fn normalize_path(path: &str) -> String {
  let mut out = String::with_capacity(path.len());
  let mut chars = path.chars().peekable();
  while let Some(c) = chars.next() {
    out.push(c);
    if c == '[' {
      while chars.peek().is_some_and(char::is_ascii_digit) {
        chars.next();
      }
    }
  }
  out
}

/// 显式白名单归类；未归类的任何新字段与 `var` 一律返回 `FieldPolicy::SafeValue`（默认隐藏）。
fn classify_field_path(kind: &str, path: &str) -> FieldPolicy {
  let norm = normalize_path(path);
  let p = norm.as_str();
  let leaf = p.rsplit('.').next().unwrap_or(p);
  if kind == KIND_SERVICE
    && (matches!(
      p,
      "source.compose.content" | "source.build.dockerfile_content"
    ) || (p.starts_with("files.") && p.ends_with(".content")))
  {
    return FieldPolicy::FileText;
  }
  if SECRET_REF_TABLES
    .iter()
    .any(|&(k, t)| k == kind && in_words(t, p))
    || (kind == KIND_SERVICE
      && p.starts_with("source.build.build_secrets."))
    || (kind == KIND_ROUTE && p.starts_with("oidc_bearer.clients."))
  {
    return FieldPolicy::SecretRef;
  }
  if PLAIN_TABLES
    .iter()
    .any(|&(k, t)| k == kind && in_words(t, p))
  {
    return FieldPolicy::Plain;
  }
  let shared_plain = match kind {
    KIND_SERVER => {
      p.strip_prefix("task_limits.")
        .or_else(|| p.strip_prefix("defaults.limits."))
        .is_some_and(|f| in_words(LIMITS_FIELDS, f))
        || (p.starts_with("egress.groups.") && p.ends_with("[]"))
    }
    KIND_SERVICE => {
      p.strip_prefix("limits.")
        .is_some_and(|f| in_words(LIMITS_FIELDS, f))
        || p.starts_with("pins.")
        || p.starts_with("tmpfs.")
        || p.starts_with("extra_hosts.")
        || (p.starts_with("files.")
          && in_words(
            "file raw init_only mode owner on_change",
            leaf,
          ))
        || (p.starts_with("port_checks.")
          && matches!(leaf, "kind" | "domain"))
        || (p.starts_with("ulimits.")
          && matches!(leaf, "soft" | "hard"))
        || (p.starts_with("container_limits.")
          && in_words(LIMITS_FIELDS, leaf))
        || (p.starts_with("networks.") && leaf == "internal")
        || (p.starts_with("wait_for.")
          && matches!(leaf, "kind" | "service" | "port" | "host"))
    }
    KIND_GATEWAY => {
      p.strip_prefix("limits.")
        .is_some_and(|f| in_words(LIMITS_FIELDS, f))
        || p
          .strip_prefix("tunnel_origin.")
          .is_some_and(|f| in_words(TUNNEL_ORIGIN_FIELDS, f))
        || (p.starts_with("frpc.udp_ports.") && p.ends_with("[]"))
    }
    KIND_ROUTE => {
      p.strip_prefix("tunnel_origin.")
        .is_some_and(|f| in_words(TUNNEL_ORIGIN_FIELDS, f))
        || p
          .strip_prefix("sso.login.steps[].")
          .or_else(|| p.strip_prefix("sso.login.check."))
          .is_some_and(|f| in_words("name method path expect[]", f))
    }
    KIND_EGRESS_PROXY => {
      p.starts_with("rules.groups.") && p.ends_with("[]")
    }
    KIND_ACTION_SET => p
      .strip_prefix("actions.")
      .and_then(|r| r.split_once('.'))
      .is_some_and(|(_, sub)| {
        in_words("about effect returns[] response", sub)
          || sub
            .strip_prefix("args.")
            .and_then(|r| r.split_once('.'))
            .is_some_and(|(_, f)| {
              in_words("type to position required repeat about", f)
            })
      }),
    _ => false,
  };
  if shared_plain {
    FieldPolicy::Plain
  } else {
    FieldPolicy::SafeValue
  }
}

fn effective_key<'a>(
  kind: &str,
  name: &'a str,
  path: &'a str,
) -> &'a str {
  if kind == KIND_VAR && path == "value" {
    return name;
  }
  if path == "auth.value" || path.ends_with(".auth.value") {
    return "auth";
  }
  let leaf = path.rsplit('.').next().unwrap_or(path);
  let key = if leaf == "default" {
    path.rsplit('.').nth(1).unwrap_or(leaf)
  } else {
    leaf
  };
  key.split('[').next().unwrap_or(key)
}

fn redact_scalar(
  kind: &str,
  name: &str,
  path: &str,
  raw: &str,
) -> (String, bool) {
  match classify_field_path(kind, path) {
    FieldPolicy::Plain => mask_plain(raw),
    FieldPolicy::SecretRef => {
      if raw.contains('\n')
        || secret_detect::detect_secret_value(raw).is_some()
        || crate::log_redact::redact_text(raw) != raw
      {
        ("***".into(), true)
      } else {
        (raw.to_string(), false)
      }
    }
    FieldPolicy::FileText => {
      let lines: Vec<&str> = raw.lines().collect();
      let (masked, changed) = redact_lines(&lines);
      (masked.join("\n"), changed)
    }
    FieldPolicy::SafeValue => {
      if safe_value(effective_key(kind, name, path), raw) {
        (raw.to_string(), false)
      } else {
        ("***".into(), true)
      }
    }
  }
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
      let (masked, changed) = redact_scalar(kind, name, path, s);
      (Value::String(masked), changed)
    }
    Value::Number(_) | Value::Bool(_)
      if classify_field_path(kind, path)
        == FieldPolicy::SafeValue =>
    {
      if safe_value(
        effective_key(kind, name, path),
        &value.to_string(),
      ) {
        (value.clone(), false)
      } else {
        (Value::String("***".into()), true)
      }
    }
    Value::Object(map) => {
      let mut out = Map::new();
      let mut any = false;
      for key in map.keys().collect::<BTreeSet<_>>() {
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
  if classify_field_path(kind, path) == FieldPolicy::FileText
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
  let (masked_before, red_b) = before.map_or((None, false), |v| {
    let (m, r) = redact_value(kind, name, path, v);
    (Some(m), r)
  });
  let (masked_after, red_a) = after.map_or((None, false), |v| {
    let (m, r) = redact_value(kind, name, path, v);
    (Some(m), r)
  });
  let hidden_change = masked_before == masked_after;
  out.push(DiffFieldChange {
    path: path.to_string(),
    before: masked_before,
    after: masked_after,
    lines: Vec::new(),
    redacted: red_b || red_a,
    hidden_change,
    note: hidden_change.then(|| HIDDEN_CHANGE_NOTE.to_string()),
    truncated: false,
  });
}
