//! 配方提炼专用的敏感上下文收集、域名/IP 边界识别与文本脱敏辅助函数。

use std::collections::BTreeSet;

use wharf_api_types::spec::ServiceSpec;

use crate::{log_redact, snapshot::Snapshot};

pub(crate) struct SensitiveContext {
  pub(crate) known_secrets: Vec<String>,
  pub(crate) known_hosts: Vec<String>,
  pub(crate) known_ips: Vec<String>,
}

impl SensitiveContext {
  pub(crate) fn build(snap: &Snapshot, spec: &ServiceSpec) -> Self {
    let mut known_secrets = snap.log_values.as_ref().clone();
    known_secrets.extend(log_redact::service_values(spec));
    known_secrets.retain(|s| !s.is_empty());
    known_secrets.sort_unstable_by(|a, b| {
      b.len().cmp(&a.len()).then_with(|| a.cmp(b))
    });
    known_secrets.dedup();

    let mut host_set = BTreeSet::new();
    let mut add_host = |host: &str| {
      let h = wharf_api_types::normalize_host(host);
      if h.is_empty() || h == "localhost" {
        return;
      }
      host_set.insert(h.clone());
      let parts: Vec<_> = h.split('.').collect();
      if parts.len() >= 3 {
        let apex = format!(
          "{}.{}",
          parts[parts.len() - 2],
          parts[parts.len() - 1]
        );
        if apex.len() >= 4 {
          host_set.insert(apex);
        }
      }
    };
    for host in snap.world.routes.keys() {
      add_host(host);
    }
    for edge in snap.world.edge_apps.values() {
      for domain in &edge.spec.domains {
        add_host(domain);
      }
    }
    for host in spec.extra_hosts.keys() {
      add_host(host);
    }
    let mut known_hosts: Vec<_> = host_set.into_iter().collect();
    known_hosts.sort_unstable_by(|a, b| {
      b.len().cmp(&a.len()).then_with(|| a.cmp(b))
    });

    let net = snap.net(&snap.world);
    let mut ip_set = BTreeSet::new();
    let mut add_ip = |ip: &str| {
      let ip = ip.trim();
      if !ip.is_empty()
        && !matches!(ip, "127.0.0.1" | "0.0.0.0" | "::1")
      {
        ip_set.insert(ip.to_string());
      }
    };
    for ip in net.public_ip.values() {
      add_ip(ip);
    }
    for addr in
      net.private.values().chain(net.reported_private.values())
    {
      add_ip(&addr.ip);
    }
    for ips in net.lan_addrs.values().chain(net.lan_ips.values()) {
      for ip in ips {
        add_ip(ip);
      }
    }
    for ip in spec.extra_hosts.values() {
      add_ip(&ip.to_string());
    }
    let mut known_ips: Vec<_> = ip_set.into_iter().collect();
    known_ips.sort_unstable_by(|a, b| {
      b.len().cmp(&a.len()).then_with(|| a.cmp(b))
    });

    Self {
      known_secrets,
      known_hosts,
      known_ips,
    }
  }

  pub(crate) fn contains_known_secret(&self, text: &str) -> bool {
    self
      .known_secrets
      .iter()
      .any(|secret| text.contains(secret))
  }

  pub(crate) fn contains_known_host(&self, text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    self
      .known_hosts
      .iter()
      .any(|host| contains_host_boundary(&lower, host))
  }

  pub(crate) fn contains_known_ip(&self, text: &str) -> bool {
    self
      .known_ips
      .iter()
      .any(|ip| contains_ip_boundary(text, ip))
  }
}

fn contains_host_boundary(lower: &str, host: &str) -> bool {
  if host.is_empty() || !host.is_ascii() {
    return false;
  }
  let bytes = lower.as_bytes();
  let mut offset = 0;
  while let Some(pos) = lower[offset..].find(host) {
    let start = offset + pos;
    let end = start + host.len();
    let left_ok = start == 0
      || (!bytes[start - 1].is_ascii_alphanumeric()
        && bytes[start - 1] != b'-');
    let right_ok = end == bytes.len()
      || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'-');
    if left_ok && right_ok {
      return true;
    }
    offset = start + 1;
  }
  false
}

fn contains_ip_boundary(text: &str, ip: &str) -> bool {
  if ip.is_empty() || !ip.is_ascii() {
    return false;
  }
  let bytes = text.as_bytes();
  let mut offset = 0;
  while let Some(pos) = text[offset..].find(ip) {
    let start = offset + pos;
    let end = start + ip.len();
    let left_ok = start == 0
      || (!bytes[start - 1].is_ascii_digit()
        && bytes[start - 1] != b'.');
    let right_ok = end == bytes.len()
      || (!bytes[end].is_ascii_digit() && bytes[end] != b'.');
    if left_ok && right_ok {
      return true;
    }
    offset = start + 1;
  }
  false
}

pub(crate) fn contains_non_loopback_ipv4(text: &str) -> bool {
  for token in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 4
      || parts
        .iter()
        .any(|p| p.is_empty() || p.parse::<u8>().is_err())
    {
      continue;
    }
    if token != "127.0.0.1" && token != "0.0.0.0" {
      return true;
    }
  }
  false
}

pub(crate) fn contains_email(text: &str) -> bool {
  for token in text.split(|c: char| {
    c.is_whitespace()
      || matches!(c, '"' | '\'' | '<' | '>' | ',' | ';')
  }) {
    if let Some((user, domain)) = token.split_once('@')
      && !user.is_empty()
      && !user.contains("://")
      && !domain.is_empty()
      && domain.contains('.')
      && domain.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')
      })
    {
      return true;
    }
  }
  false
}

pub(crate) fn is_url_or_domain_env_key(key: &str) -> bool {
  let up = key.to_ascii_uppercase().replace('-', "_");
  matches!(
    up.as_str(),
    "DOMAIN"
      | "HOST"
      | "HOSTNAME"
      | "PUBLIC_URL"
      | "BASE_URL"
      | "APP_URL"
      | "SITE_URL"
      | "EXTERNAL_URL"
      | "ORIGIN"
      | "ALLOWED_ORIGINS"
      | "CORS_ORIGIN"
  ) || up.ends_with("_DOMAIN")
    || up.ends_with("_PUBLIC_URL")
    || up.ends_with("_BASE_URL")
    || up.ends_with("_SITE_URL")
    || up.ends_with("_EXTERNAL_URL")
}

pub(crate) fn has_non_local_http_url(text: &str) -> bool {
  for scheme in ["https://", "http://"] {
    let mut rest = text;
    while let Some(pos) = rest.find(scheme) {
      let after = &rest[pos + scheme.len()..];
      let host = after
        .split(['/', ':', '?', '#', ' ', '"', '\''])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
      if !host.is_empty()
        && !matches!(
          host.as_str(),
          "localhost" | "127.0.0.1" | "0.0.0.0"
        )
        && host.contains('.')
      {
        return true;
      }
      rest = after;
    }
  }
  false
}

pub(crate) fn replace_ci_boundary(
  text: &str,
  needle: &str,
  repl: &str,
) -> String {
  if needle.is_empty() || !needle.is_ascii() {
    return text.to_string();
  }
  let mut out = String::with_capacity(text.len());
  let lower = text.to_ascii_lowercase();
  let bytes = lower.as_bytes();
  let mut cursor = 0;
  while let Some(pos) = lower[cursor..].find(needle) {
    let start = cursor + pos;
    let end = start + needle.len();
    let left_ok = start == 0
      || !bytes[start - 1].is_ascii_alphanumeric()
        && bytes[start - 1] != b'-';
    let right_ok = end == bytes.len()
      || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'-';
    if left_ok && right_ok {
      out.push_str(&text[cursor..start]);
      out.push_str(repl);
      cursor = end;
    } else {
      out.push_str(&text[cursor..start + 1]);
      cursor = start + 1;
    }
  }
  out.push_str(&text[cursor..]);
  out
}
