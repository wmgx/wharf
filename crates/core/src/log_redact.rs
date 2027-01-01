use std::{
  cmp::Reverse,
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
  sync::{Arc, LazyLock, RwLock},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use serde_yaml_ng::Value;
use wharf_api_types::{
  ApiError,
  plan::Run,
  spec::{ServiceSpec, Source},
  view::{TaskKind, TaskSpec},
};

use crate::{
  db::{self, Db},
  redact, secret_policy,
  world::World,
};

static VALUES: RwLock<Option<Arc<Vec<String>>>> = RwLock::new(None);

fn prepare(values: &mut Vec<String>) {
  values.retain(|value| value.len() >= 6);
  add_encoded_values(values);
  values.sort_unstable_by(|a, b| {
    (Reverse(a.len()), a).cmp(&(Reverse(b.len()), b))
  });
  values.dedup();
}

pub(crate) fn add_encoded_values(values: &mut Vec<String>) {
  let mut escaped = Vec::new();
  for value in values.iter() {
    escaped.push(STANDARD.encode(value));
    if let std::borrow::Cow::Owned(encoded) =
      urlencoding::encode(value)
    {
      escaped.push(encoded);
    }
    if let Ok(json) = serde_json::to_string(value) {
      let json = &json[1..json.len() - 1];
      if json != value {
        escaped.push(json.to_string());
      }
      if json.contains(['<', '>', '&']) {
        escaped.push(
          json
            .replace('<', r"\u003c")
            .replace('>', r"\u003e")
            .replace('&', r"\u0026"),
        );
      }
    }
  }
  values.extend(escaped);
}

fn value(out: &mut Vec<String>, text: &str, sensitive: bool) {
  if text.contains("[[") || text.len() < 6 {
    return;
  }
  let mut credentials = false;
  for (start, end) in redact::url_credentials(text) {
    let userinfo = &text[start..end];
    out.push(userinfo.into());
    if let Some((_, password)) = userinfo.split_once(':') {
      out.push(password.into());
    }
    credentials = true;
  }
  if sensitive || credentials {
    out.push(text.into());
    out.extend(secret_policy::pem_body(text).map(str::to_string));
  }
}

pub fn service_values(spec: &ServiceSpec) -> Vec<String> {
  let mut out = Vec::new();
  if let Some(m) = &spec.monitor {
    for (key, text) in &m.headers {
      value(&mut out, text, crate::monitor::sensitive_header(key));
    }
  }
  if let Some(heartbeat) = &spec.heartbeat {
    out.push(heartbeat.token.clone());
  }
  for (key, text) in &spec.env {
    value(&mut out, text, redact::is_sensitive_env_key(key));
  }
  if let Source::Build(build) = &spec.source {
    for (key, text) in &build.build_args {
      value(&mut out, text, redact::is_sensitive_env_key(key));
    }
  }
  if let Source::Compose {
    content: Some(content),
    ..
  } = &spec.source
    && let Ok(yaml) = crate::render::parse_compose(content)
    && let Some(services) =
      yaml.get("services").and_then(Value::as_mapping)
  {
    for service in services.values() {
      match service.get("environment") {
        Some(Value::Mapping(env)) => {
          for (key, item) in env {
            let Some(key) = key.as_str() else { continue };
            let sensitive = redact::is_sensitive_env_key(key);
            if let Some(text) = item.as_str() {
              value(&mut out, text, sensitive);
            } else if sensitive && let Some(n) = item.as_f64() {
              out.push(n.to_string());
            }
          }
        }
        Some(Value::Sequence(env)) => {
          for (key, text) in env
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|line| line.split_once('='))
          {
            value(&mut out, text, redact::is_sensitive_env_key(key));
          }
        }
        _ => {}
      }
    }
  }
  out
}

fn collect(
  secrets: &BTreeMap<String, String>,
  previous: &BTreeMap<String, String>,
  passwords: impl Iterator<Item = String>,
  accounts: &[db::AccountRow],
  world: &World,
  tasks: impl Iterator<Item = TaskSpec>,
) -> Vec<String> {
  let mut out = secret_policy::redact_values(secrets);
  out.extend(secret_policy::redact_values(previous));
  for (name, text) in secrets.iter().chain(previous) {
    if secret_policy::describe(name).is_some_and(|meta| !meta.redact)
    {
      continue;
    }
    let token = if name.starts_with(crate::notify_keys::SECRET_PREFIX)
    {
      text.split_once("/notify/").map(|(_, token)| token)
    } else if name == crate::notify::FEISHU_WEBHOOK {
      text.rsplit_once('/').map(|(_, token)| token)
    } else {
      None
    };
    if let Some(token) = token
      .map(|t| t.split(['/', '?', '#']).next().unwrap_or_default())
      && token.len() >= 12
    {
      out.push(token.into());
    }
  }
  out.extend(passwords);
  for account in accounts {
    out.push(account.token.clone());
    if account.kind == "gcp"
      && let Ok(data) =
        serde_json::from_str::<serde_json::Value>(&account.token)
      && let Some(key) = data["private_key"].as_str()
    {
      out.extend(
        key
          .lines()
          .filter(|line| line.len() >= 32)
          .map(str::to_owned),
      );
    }
  }
  for service in world.services.values() {
    out.extend(service_values(&service.spec));
  }
  for server in world.servers.values() {
    let settings = &server.settings;
    for proxy in settings.pull_proxy.iter().chain(&settings.git_proxy)
    {
      value(&mut out, proxy, false);
    }
    for (key, text) in &settings.build_env {
      value(&mut out, text, redact::is_sensitive_env_key(key));
    }
    for mirror in settings
      .registry_mirrors
      .values()
      .flatten()
      .chain(&settings.github_mirror)
    {
      value(&mut out, mirror, false);
      let mirror =
        mirror.split_once("://").map_or(mirror.as_str(), |(_, m)| m);
      if let Some((_, path)) = mirror.split_once('/')
        && let Some(token) = path.split('/').next()
        && !token.contains("[[")
        && token.len() >= 12
      {
        out.push(token.into());
      }
    }
  }
  for task in tasks {
    if let TaskKind::Ping { token, .. }
    | TaskKind::Script {
      hook: Some(token), ..
    } = &task.how
    {
      out.push(token.clone());
    }
    if let TaskKind::Container { env, .. }
    | TaskKind::Script { env, .. } = &task.how
    {
      for (key, text) in env {
        value(&mut out, text, redact::is_sensitive_env_key(key));
      }
    }
  }
  prepare(&mut out);
  out
}

pub fn collect_values(
  conn: &rusqlite::Connection,
  key: &db::CredentialsKey,
  world: &World,
  secrets: &BTreeMap<String, String>,
  accounts: &[db::AccountRow],
) -> Result<Arc<Vec<String>>, ApiError> {
  let passwords =
    db::service_values(conn, key, BTreeMap::new(), None)?
      .into_iter()
      .filter_map(|(name, value)| {
        name.ends_with(".password").then_some(value)
      });
  let tasks = crate::tasks::load_rows(conn)?;
  let previous = db::previous_secrets(conn, key, db::now_ms())?;
  Ok(Arc::new(collect(
    secrets,
    &previous,
    passwords,
    accounts,
    world,
    tasks.into_iter().map(|(_, spec, _)| spec),
  )))
}

pub fn set_values(values: Arc<Vec<String>>) {
  *VALUES.write().unwrap_or_else(|e| e.into_inner()) = Some(values);
}

pub fn update(
  conn: &rusqlite::Connection,
  key: &db::CredentialsKey,
  world: &World,
  secrets: &BTreeMap<String, String>,
  accounts: &[db::AccountRow],
) -> Result<Arc<Vec<String>>, ApiError> {
  let values = collect_values(conn, key, world, secrets, accounts)?;
  set_values(Arc::clone(&values));
  Ok(values)
}

pub async fn refresh(db: &Db) {
  let result = db
    .call_credentials(|conn, key| {
      let world = World::from_rows(db::all_resources(conn)?)?;
      let mut secrets = crate::oidc::with_client_secrets(
        &world,
        &db::secrets(conn, key)?,
      );
      crate::oidc::standalone::insert_confidential_secrets(
        conn,
        &mut secrets,
      )?;
      update(conn, key, &world, &secrets, &db::accounts(conn, key)?)
    })
    .await;
  if result.is_err() {
    tracing::warn!("刷新日志打码清单失败");
  }
}

// 并行测试各自使用独立数据库，其他测试的 refresh 不应覆盖当前用例的值。
#[cfg(test)]
tokio::task_local! {
  pub(crate) static TEST_VALUES: Arc<Vec<String>>;
}

fn current() -> Option<Arc<Vec<String>>> {
  #[cfg(test)]
  if let Ok(values) = TEST_VALUES.try_with(Arc::clone) {
    return Some(values);
  }
  VALUES.read().unwrap_or_else(|e| e.into_inner()).clone()
}

// 云端临时凭据不落库，不依赖定期刷新的密钥清单。
static CLOUD_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)\b(?:(?:subject_?token|access_?token|oidctoken|accesskey(?:id|secret)|securitytoken|x-acs-security-token)["']?\s*[:=]\s*["']?[^"'\s,}&]+|ya29\.[a-z0-9._~+/=-]+|eyJ[a-z0-9_-]+\.eyJ[a-z0-9_-]+\.[a-z0-9_-]+)"#).unwrap()
});

pub fn redact_text(text: &str) -> String {
  let text = CLOUD_TOKEN.replace_all(text, "***");
  if let Some(values) = current() {
    return values.iter().fold(text.to_string(), |text, value| {
      if text.contains(value) {
        text.replace(value, "***")
      } else {
        text
      }
    });
  }
  text.into_owned()
}

pub fn redact_text_with(text: &str, extra: &[String]) -> String {
  if extra.is_empty() {
    return redact_text(text);
  }
  let mut values = extra.to_vec();
  prepare(&mut values);
  if let Some(current) = current() {
    values.extend(current.iter().cloned());
  }
  wharf_api_types::mask_values(
    &CLOUD_TOKEN.replace_all(text, "***"),
    &values,
  )
}

pub fn redact_error(mut error: ApiError) -> ApiError {
  error.message = redact_text(&error.message);
  error.hint = error.hint.map(|hint| redact_text(&hint));
  error
}

pub fn redact_run(run: &mut Run) {
  for step in &mut run.steps {
    for line in &mut step.log {
      *line = redact_text(line);
    }
    step.error = step.error.take().map(redact_error);
  }
}

/// 面向提 issue 场景的日志隐私脱敏上下文（8.66 `--sanitize`）。
#[derive(Debug, Clone, Default)]
pub struct SanitizeContext {
  root_domains: Vec<(String, String)>,
  server_ips: Vec<(String, String)>,
}

const TWO_LEVEL_TLDS: &[&str] = &[
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.cn", "net.cn", "org.cn",
  "gov.cn", "edu.cn", "com.hk", "com.tw", "com.au", "net.au",
  "org.au", "co.jp", "ne.jp", "or.jp", "co.kr", "com.sg", "com.br",
  "com.mx", "co.nz", "co.in", "co.za", "com.tr", "eu.org",
];

fn extract_root_domain(raw: &str) -> Option<String> {
  let host = raw
    .trim()
    .trim_start_matches("*.")
    .trim_end_matches('.')
    .to_ascii_lowercase();
  if host.is_empty() || host.parse::<IpAddr>().is_ok() {
    return None;
  }
  let labels: Vec<&str> = host.split('.').collect();
  if labels.len() < 2
    || labels.iter().any(|l| {
      l.is_empty()
        || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
  {
    return None;
  }
  let last = *labels.last()?;
  if matches!(
    last,
    "localhost"
      | "local"
      | "internal"
      | "lan"
      | "home"
      | "arpa"
      | "localdomain"
      | "example"
      | "invalid"
      | "test"
  ) {
    return None;
  }
  let last_two = format!(
    "{}.{}",
    labels[labels.len() - 2],
    labels[labels.len() - 1]
  );
  if matches!(
    last_two.as_str(),
    "ts.net" | "example.com" | "example.net" | "example.org"
  ) {
    return None;
  }
  if labels.len() >= 3 && TWO_LEVEL_TLDS.contains(&last_two.as_str())
  {
    Some(format!("{}.{last_two}", labels[labels.len() - 3]))
  } else {
    Some(last_two)
  }
}

fn is_maskable_server_ip(ip: &str) -> bool {
  let s = ip.trim();
  if s.is_empty() {
    return false;
  }
  match s.parse::<IpAddr>() {
    Ok(IpAddr::V4(v4)) => !v4.is_loopback() && !v4.is_unspecified(),
    Ok(IpAddr::V6(v6)) => !v6.is_loopback() && !v6.is_unspecified(),
    Err(_) => false,
  }
}

impl SanitizeContext {
  pub fn from_parts(
    hostnames: impl IntoIterator<Item = String>,
    ips: impl IntoIterator<Item = String>,
  ) -> Self {
    let mut domains = BTreeSet::new();
    for host in hostnames {
      if let Some(root) = extract_root_domain(&host) {
        domains.insert(root);
      }
    }
    let mut domain_list: Vec<String> = domains.into_iter().collect();
    domain_list.sort_by(|a, b| {
      (Reverse(a.len()), a).cmp(&(Reverse(b.len()), b))
    });
    let root_domains = domain_list
      .into_iter()
      .enumerate()
      .map(|(i, d)| (d, format!("domain-{}.example", i + 1)))
      .collect();

    let mut ip_set = BTreeSet::new();
    for ip in ips {
      let s = ip.trim();
      if is_maskable_server_ip(s) {
        ip_set.insert(s.to_ascii_lowercase());
      }
    }
    let mut ip_list: Vec<String> = ip_set.into_iter().collect();
    ip_list.sort_by(|a, b| {
      (Reverse(a.len()), a).cmp(&(Reverse(b.len()), b))
    });
    let server_ips = ip_list
      .into_iter()
      .enumerate()
      .map(|(i, ip)| (ip, format!("<server-ip-{}>", i + 1)))
      .collect();

    Self {
      root_domains,
      server_ips,
    }
  }

  pub fn from_snapshot(snap: &crate::snapshot::Snapshot) -> Self {
    let mut hostnames = Vec::new();
    hostnames.extend(snap.world.routes.keys().cloned());
    hostnames
      .extend(snap.edge_domains.iter().map(|d| d.hostname.clone()));
    hostnames.extend(
      snap
        .world
        .dns_records
        .values()
        .map(|r| r.spec.hostname.clone()),
    );
    let mut ips = Vec::new();
    for row in snap.world.servers.values() {
      if let Some(ip) = &row.settings.public_ip {
        ips.push(ip.clone());
      }
    }
    for agent in &snap.agents {
      if let Some(report) = &agent.report {
        if let Some(ip) = &report.public_ip {
          ips.push(ip.clone());
        }
        if let Some(priv_addr) = &report.private_addr {
          ips.push(priv_addr.ip.clone());
        }
        ips.extend(report.lan_ips.iter().cloned());
      }
    }
    Self::from_parts(hostnames, ips)
  }
}

static RE_AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s"',;}\]]+"#,
  )
  .unwrap()
});
static RE_BEARER: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}").unwrap()
});
static RE_BASIC: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"(?i)\b(basic\s+)[A-Za-z0-9+/=]{12,}").unwrap()
});
static RE_COOKIE: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r#"(?i)\b((?:set-)?cookie\s*[:=]\s*)[^\r\n"]+"#).unwrap()
});
static RE_URL_CREDS: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(r"(://)[^/\s@:]+:[^/\s@]+(@)").unwrap()
});
static RE_QUERY_SECRET: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"(?i)([?&](?:access_token|refresh_token|id_token|api_key|apikey|token|secret|password|passwd|auth|signature|sig|session|jwt)=)[^&\s"'#<>]+"#,
  )
  .unwrap()
});
static RE_KNOWN_SECRET: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|xox[bp]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b",
  )
  .unwrap()
});
static RE_IPV4: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
  )
  .unwrap()
});

fn replace_domain_ci(
  text: &str,
  domain: &str,
  replacement: &str,
) -> String {
  if domain.is_empty() || text.len() < domain.len() {
    return text.to_string();
  }
  let lower = text.to_ascii_lowercase();
  let bytes = lower.as_bytes();
  let mut out = String::with_capacity(text.len());
  let mut cursor = 0;
  while let Some(rel) = lower[cursor..].find(domain) {
    let start = cursor + rel;
    let end = start + domain.len();
    let prev_ok = start == 0 || {
      let b = bytes[start - 1];
      !b.is_ascii_alphanumeric() && b != b'-'
    };
    let next_ok = end == bytes.len() || {
      let b = bytes[end];
      !b.is_ascii_alphanumeric() && b != b'-' && b != b'.'
    };
    if prev_ok && next_ok {
      out.push_str(&text[cursor..start]);
      out.push_str(replacement);
      cursor = end;
    } else {
      out.push_str(&text[cursor..start + 1]);
      cursor = start + 1;
    }
  }
  out.push_str(&text[cursor..]);
  out
}

fn replace_ip_token(
  text: &str,
  ip: &str,
  replacement: &str,
) -> String {
  if ip.is_empty() || text.len() < ip.len() {
    return text.to_string();
  }
  let is_v6 = ip.contains(':');
  let lower = text.to_ascii_lowercase();
  let bytes = lower.as_bytes();
  let mut out = String::with_capacity(text.len());
  let mut cursor = 0;
  while let Some(rel) = lower[cursor..].find(ip) {
    let start = cursor + rel;
    let end = start + ip.len();
    let bad = |b: u8| {
      b.is_ascii_alphanumeric() || b == b'.' || (is_v6 && b == b':')
    };
    let prev_ok = start == 0 || !bad(bytes[start - 1]);
    let next_ok = end == bytes.len() || !bad(bytes[end]);
    if prev_ok && next_ok {
      out.push_str(&text[cursor..start]);
      out.push_str(replacement);
      cursor = end;
    } else {
      out.push_str(&text[cursor..start + 1]);
      cursor = start + 1;
    }
  }
  out.push_str(&text[cursor..]);
  out
}

fn sanitize_patterns(text: &str, ctx: &SanitizeContext) -> String {
  let out = RE_AUTH_HEADER.replace_all(text, "${1}<redacted>");
  let out = RE_BEARER.replace_all(&out, "${1}<redacted>");
  let out = RE_BASIC.replace_all(&out, "${1}<redacted>");
  let out = RE_COOKIE.replace_all(&out, "${1}<redacted>");
  let out = RE_URL_CREDS.replace_all(&out, "${1}***:***${2}");
  let out = RE_QUERY_SECRET.replace_all(&out, "${1}<redacted>");
  let out = RE_KNOWN_SECRET.replace_all(&out, "<redacted>");
  let mut out = out.into_owned();
  for (domain, placeholder) in &ctx.root_domains {
    out = replace_domain_ci(&out, domain, placeholder);
  }
  for (ip, placeholder) in &ctx.server_ips {
    out = replace_ip_token(&out, ip, placeholder);
  }
  let snapshot_bytes = out.as_bytes().to_vec();
  RE_IPV4
    .replace_all(&out, |caps: &regex::Captures| {
      let m = caps.get(0).unwrap();
      let ip = m.as_str();
      let prev_dot =
        m.start() > 0 && snapshot_bytes[m.start() - 1] == b'.';
      let next_dot = m.end() < snapshot_bytes.len()
        && snapshot_bytes[m.end()] == b'.';
      if prev_dot
        || next_dot
        || ip.starts_with("127.")
        || ip == "0.0.0.0"
      {
        ip.to_string()
      } else {
        "<ip>".to_string()
      }
    })
    .into_owned()
}

pub fn sanitize_text(text: &str, ctx: &SanitizeContext) -> String {
  let redacted = redact_text(text);
  sanitize_patterns(&redacted, ctx)
}

pub fn sanitize_text_with(
  text: &str,
  extra: &[String],
  ctx: &SanitizeContext,
) -> String {
  let redacted = redact_text_with(text, extra);
  sanitize_patterns(&redacted, ctx)
}

#[cfg(test)]
mod tests {
  #[test]
  fn redacts_anchor_env_secret() {
    let spec = serde_json::from_value(serde_json::json!({
      "server":"s1", "source":{"compose":{"content":
        "x-base: &b {environment: {API_SECRET: fixture-anchor-value}}\nservices: {app: {<<: *b, image: nginx}}"
      }}
    })).unwrap();
    assert!(
      service_values(&spec).contains(&"fixture-anchor-value".into())
    );
  }

  use super::*;

  #[tokio::test]
  async fn expired_previous_secret_is_removed_from_redaction_and_cannot_rollback()
   {
    let db = Db::memory();
    db.call_credentials(|c, key| {
      let old = "fixture@old\n\"";
      let new = "fixture@new";
      let now = db::now_ms();
      let expires = now + 60_000;
      key.put_secret(c, "K1", old, now, false)?;
      key.rotate_secret(c, "K1", new, now, Some(expires), false)?;
      key.rotate_secret(c, "K1", new, now, Some(expires), false)?;
      let secrets = db::secrets(c, key)?;
      let masks =
        collect_values(c, key, &World::default(), &secrets, &[])?;
      let json = serde_json::to_string(old).unwrap();
      let line = format!(
        "{old} {new} {} {} {}",
        STANDARD.encode(old),
        urlencoding::encode(old),
        &json[1..json.len() - 1]
      );
      assert_eq!(
        wharf_api_types::mask_values(&line, &masks),
        "*** *** *** *** ***"
      );
      assert_eq!(db::cleanup_expired_secret_prevs(c, expires)?, 1);
      assert_eq!(
        key.rollback_secret(c, "K1", expires).unwrap_err().code,
        wharf_api_types::ErrorCode::InvalidInput
      );
      assert!(
        !collect_values(c, key, &World::default(), &secrets, &[])?
          .iter()
          .any(|value| value == old)
      );
      Ok(())
    })
    .await
    .unwrap();
  }

  #[test]
  fn masks_url_and_go_json_secret_encodings() {
    let mut values =
      vec!["p@ss/w#1?".into(), "a<&>\nbcd".into(), "<&>".into()];
    prepare(&mut values);
    assert_eq!(
      wharf_api_types::mask_values(
        r"p%40ss%2Fw%231%3F a\u003c\u0026\u003e\nbcd %3C%26%3E",
        &values,
      ),
      "*** *** %3C%26%3E"
    );
  }

  #[test]
  fn masks_base64_url_and_json_secret_encodings() {
    let value = "p@s#1\n\"\\";
    let input = r#"cEBzIzEKIlw= p%40s%231%0A%22%5C p@s#1\n\"\\"#;
    let out = TEST_VALUES.sync_scope(Default::default(), || {
      redact_text_with(input, &[value.into()])
    });
    assert_eq!(out, "*** *** ***");
  }

  #[test]
  fn redacts_registered_sources_and_preserves_public_values() {
    let secrets = BTreeMap::from([
      ("APP_KEY".into(), "fixture-app-key".into()),
      ("PEM".into(), "\n-----BEGIN PRIVATE KEY----- \nYWJjZGVmZw==\n-----END PRIVATE KEY-----".into()),
      (crate::link::CA_CERT_SECRET.into(), "fixture-public-cert".into()),
      ("SHORT".into(), "short".into()),
    ]);
    let raw = "fixture-app-key   YWJjZGVmZw== fixture-public-cert short fixture-password fixture-inline fixture-heartbeat fixture-hook fixture-vendor   c2VydmljZQ==   dGFzay1rZXk=";
    let mut world = World::default();
    let spec = serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": {"compose": {"content": "services: {app: {environment: {DB_PASSWORD: fixture-inline}}}"}},
      "env": {"APP_PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\nc2VydmljZQ==\n-----END PRIVATE KEY-----"},
      "heartbeat": {"every_mins": 10, "token":"fixture-heartbeat"}
    })).unwrap();
    world.services.insert(
      "app".into(),
      crate::world::ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        instance_id: "svc_fixture".into(),
        spec,
        host_ports: BTreeMap::new(),
        import: None,
        pins: BTreeMap::new(),
        commit: None,
        version: 1,
      },
    );
    let task = serde_json::from_value(serde_json::json!({
      "server":"s1","schedule":"","kind":"script","runtime":"shell","code":"echo ok","hook":"fixture-hook",
      "env":{"TASK_PRIVATE_KEY":"-----BEGIN PRIVATE KEY-----\ndGFzay1rZXk=\n-----END PRIVATE KEY-----"}
    })).unwrap();
    let account = db::AccountRow {
      display_name: None,
      name: "fixture".into(),
      kind: "cloudflare".into(),
      token: "fixture-vendor".into(),
      zones: vec![],
      warnings: vec![],
      updated_at: 0,
    };
    let values = collect(
      &secrets,
      &BTreeMap::new(),
      ["fixture-password".to_string()].into_iter(),
      &[account],
      &world,
      [task].into_iter(),
    );
    let output = wharf_api_types::mask_values(raw, &values);
    assert_eq!(
      output,
      "***   *** fixture-public-cert short *** *** *** *** ***   ***   ***"
    );
    let found = crate::log_search::search(
      &output,
      &crate::log_search::Options {
        grep: Some("fixture-inline"),
        errors: false,
        max_line: 500,
        limit: 5,
        filters: None,
        until: None,
      },
    )
    .unwrap();
    assert_eq!(found.matched, 0);
  }

  #[test]
  fn sanitize_text_masks_bearer_cookie_domains_and_ips() {
    let ctx = SanitizeContext::from_parts(
      ["api.myhome.io".to_string(), "blog.myorg.co.uk".to_string()],
      ["203.0.113.10".to_string(), "100.64.0.9".to_string()],
    );
    let raw = concat!(
      "Authorization: Bearer tok_1234567890abcdef\n",
      "Cookie: sid=secret-cookie-val; theme=dark\n",
      "GET https://admin:s3cr3t@api.myhome.io/v1?token=abc987&page=1\n",
      "host=blog.myorg.co.uk srv=203.0.113.10:443 wg=100.64.0.9 client=198.51.100.42\n",
      "listen=127.0.0.1:8080 bind=0.0.0.0:80 ver=v1.2.3.4\n",
      "gh=ghp_123456789012345678901234567890123456"
    );
    // 普通 redact_text 不会脱敏非 Wharf 已知密钥的令牌、域名与 IP。
    let (plain, out) = TEST_VALUES
      .sync_scope(Default::default(), || {
        (redact_text(raw), sanitize_text(raw, &ctx))
      });
    assert!(plain.contains("tok_1234567890abcdef"));
    assert!(plain.contains("api.myhome.io"));
    assert!(plain.contains("203.0.113.10"));

    assert!(!out.contains("tok_1234567890abcdef"));
    assert!(!out.contains("secret-cookie-val"));
    assert!(!out.contains("admin:s3cr3t"));
    assert!(!out.contains("abc987"));
    assert!(!out.contains("myhome.io"));
    assert!(!out.contains("myorg.co.uk"));
    assert!(!out.contains("203.0.113.10"));
    assert!(!out.contains("100.64.0.9"));
    assert!(!out.contains("198.51.100.42"));
    assert!(!out.contains("ghp_1234567890"));
    assert!(out.contains("Authorization: Bearer <redacted>"));
    assert!(out.contains("Cookie: <redacted>"));
    assert!(out.contains("api.domain-2.example"));
    assert!(out.contains("blog.domain-1.example"));
    assert!(out.contains("<server-ip-1>:443"));
    assert!(out.contains("<server-ip-2>"));
    assert!(out.contains("client=<ip>"));
    assert!(out.contains("127.0.0.1:8080"));
    assert!(out.contains("0.0.0.0:80"));
    assert!(out.contains("v1.2.3.4"));
  }
}
