//! 纯 DNS 记录纳管（8.57）、解析记录发现导入与换根域名（P13）。

mod guard;
mod handlers;
mod migrate;
mod plan;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_managed;

use std::{
  collections::{BTreeMap, BTreeSet},
  net::{Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError,
  spec::{EdgeKind, GatewayKind, ManagedDnsSpec, ManagedDnsType},
};
use wharf_providers::{DnsRecordSpec, DnsRecordType};

use crate::{render::Net, world::World};

pub(crate) use guard::{
  ForeignRecord, WriteGuard, observe_deletions,
};
pub use handlers::{discover, get, list};
pub use migrate::migrate_zone;
pub(crate) use plan::plan_items;

/// 有备注时保持原有标记语义。无备注时只相信本地账本里的远端主键。
pub(crate) fn remote_owner<'a>(
  record: &'a wharf_providers::RemoteRecord,
  account: &str,
  supports_comment: bool,
  owned: &'a [crate::db::OwnedRecord],
) -> Option<&'a str> {
  if supports_comment {
    record.marker.as_deref()?.strip_prefix("wharf:")
  } else {
    owned
      .iter()
      .find(|o| {
        o.account == account
          && o.scope == record.scope
          && o.remote_id == record.remote_id
      })
      .map(|o| o.route_id.as_str())
  }
}

pub const OWNER_PREFIX: &str = "dns:";

pub fn owner_id(id: &str) -> String {
  format!("{OWNER_PREFIX}{id}")
}

pub fn default_id(hostname: &str, ty: ManagedDnsType) -> String {
  format!("{hostname}-{}", ty.as_str().to_ascii_lowercase())
}

pub fn normalize_id(raw: &str) -> Result<String, ApiError> {
  let id = raw.trim().to_ascii_lowercase();
  let ok = !id.is_empty()
    && id.len() <= 128
    && (id.as_bytes()[0].is_ascii_alphanumeric()
      || id.as_bytes()[0] == b'_')
    && id.bytes().all(|b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'.' | b'-' | b'_')
    });
  if !ok {
    return Err(
      ApiError::invalid(format!("DNS 记录 ID '{raw}' 不合法"))
        .with_hint(
          "ID 长度 1 到 128，以字母、数字或下划线开头，只能含小写字母、数字、点、短横线或下划线",
        ),
    );
  }
  Ok(id)
}

pub fn normalize_dns_hostname(raw: &str) -> Result<String, ApiError> {
  let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
  let valid = !host.is_empty()
    && host.len() <= 253
    && host.contains('.')
    && host.split('.').all(|label| {
      !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|c| {
          c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
        })
    });
  if !valid {
    return Err(
      ApiError::invalid(format!("DNS 域名 '{raw}' 不合法"))
        .with_hint(
          "填写完整域名，例如 home.example.com 或 _dmarc.example.com",
        ),
    );
  }
  Ok(host)
}

fn valid_target_host(raw: &str) -> bool {
  let host = raw.trim().trim_end_matches('.');
  !host.is_empty()
    && host.len() <= 253
    && host.contains('.')
    && host.split('.').all(|label| {
      !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|c| {
          c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
        })
    })
}

pub fn normalize_spec(
  mut spec: ManagedDnsSpec,
) -> Result<ManagedDnsSpec, ApiError> {
  spec.hostname = normalize_dns_hostname(&spec.hostname)?;
  if spec.record_type != ManagedDnsType::Txt {
    spec.content = spec.content.trim().to_string();
  }
  if let Some(ttl) = spec.ttl {
    if ttl == 0 {
      spec.ttl = None;
    } else if ttl != 1 && !(60..=86400).contains(&ttl) {
      return Err(ApiError::invalid(
        "DNS TTL 必须是 1（自动）或 60 到 86400 秒之间",
      ));
    }
  }
  if spec.proxied {
    if !spec.record_type.supports_proxy() {
      return Err(ApiError::invalid(format!(
        "{} 记录不能开启 Cloudflare 代理",
        spec.record_type.as_str()
      )));
    }
    if spec.ttl.is_some_and(|t| t != 1) {
      return Err(ApiError::invalid(
        "开启 Cloudflare 代理的记录 TTL 由厂商自动管理，不能自定义 TTL",
      ));
    }
  }
  if spec.record_type == ManagedDnsType::Txt
    && spec.hostname.starts_with("_acme-challenge.")
  {
    return Err(
      ApiError::invalid(format!(
        "{} 为 Wharf 证书 DNS-01 验证保留，不能手动纳管",
        spec.hostname
      ))
      .with_hint("由 Wharf ACME 自动写入和清理"),
    );
  }
  if !matches!(
    spec.record_type,
    ManagedDnsType::Mx | ManagedDnsType::Srv
  ) && spec.priority.is_some()
  {
    return Err(ApiError::invalid(format!(
      "{} 记录不支持 priority",
      spec.record_type.as_str()
    )));
  }
  if spec.record_type != ManagedDnsType::Srv
    && (spec.weight.is_some() || spec.port.is_some())
  {
    return Err(ApiError::invalid(format!(
      "{} 记录不支持 weight 或 port",
      spec.record_type.as_str()
    )));
  }
  if let Some(server) = spec.server_ref() {
    if !matches!(
      spec.record_type,
      ManagedDnsType::A | ManagedDnsType::Aaaa
    ) {
      return Err(ApiError::invalid(
        "@server:<服务器> 只能用于 A 或 AAAA 记录",
      ));
    }
    if server.is_empty() {
      return Err(ApiError::invalid("@server: 后面必须写服务器名"));
    }
    spec.content = format!("@server:{server}");
    return Ok(spec);
  }
  match spec.record_type {
    ManagedDnsType::A => {
      let ip: Ipv4Addr = spec.content.parse().map_err(|_| {
        ApiError::invalid(format!(
          "A 记录值 '{}' 不是有效的 IPv4 地址",
          spec.content
        ))
        .with_hint("填写 IPv4 地址或 @server:<服务器名>")
      })?;
      spec.content = ip.to_string();
    }
    ManagedDnsType::Aaaa => {
      let ip: Ipv6Addr = spec.content.parse().map_err(|_| {
        ApiError::invalid(format!(
          "AAAA 记录值 '{}' 不是有效的 IPv6 地址",
          spec.content
        ))
        .with_hint("填写 IPv6 地址或 @server:<服务器名>")
      })?;
      spec.content = ip.to_string();
    }
    ManagedDnsType::Cname => {
      if !valid_target_host(&spec.content) {
        return Err(ApiError::invalid(format!(
          "CNAME 目标 '{}' 不是有效的域名",
          spec.content
        )));
      }
      spec.content =
        spec.content.trim_end_matches('.').to_ascii_lowercase();
    }
    ManagedDnsType::Txt => {
      if spec.content.is_empty()
        || spec.content.len() > 2048
        || spec.content.contains(['\0', '\r', '\n'])
      {
        return Err(ApiError::invalid(
          "TXT 记录内容不能为空、不超过 2048 字节且不能含换行",
        ));
      }
    }
    ManagedDnsType::Mx => {
      if spec.priority.is_none() {
        return Err(
          ApiError::invalid("MX 记录必须指定 --priority")
            .with_hint("例如 --priority 10"),
        );
      }
      if !valid_target_host(&spec.content) {
        return Err(ApiError::invalid(format!(
          "MX 目标 '{}' 不是有效的域名",
          spec.content
        )));
      }
      spec.content =
        spec.content.trim_end_matches('.').to_ascii_lowercase();
    }
    ManagedDnsType::Srv => {
      if spec.priority.is_none()
        || spec.weight.is_none()
        || spec.port.is_none()
      {
        return Err(
          ApiError::invalid(
            "SRV 记录必须指定 --priority、--weight 和 --port",
          )
          .with_hint("例如 --priority 5 --weight 10 --port 5060"),
        );
      }
      if spec.content != "." && !valid_target_host(&spec.content) {
        return Err(ApiError::invalid(format!(
          "SRV 目标 '{}' 须为有效域名或 '.'",
          spec.content
        )));
      }
      if spec.content != "." {
        spec.content =
          spec.content.trim_end_matches('.').to_ascii_lowercase();
      }
    }
  }
  Ok(spec)
}

pub fn validate_world(world: &World) -> Result<(), ApiError> {
  let mut by_host: BTreeMap<String, Vec<ManagedDnsType>> =
    BTreeMap::new();
  let mut unique = BTreeSet::new();
  for (id, row) in &world.dns_records {
    normalize_id(id)?;
    let normalized = normalize_spec(row.spec.clone())?;
    if let Some(server) = normalized.server_ref()
      && !world.servers.contains_key(server)
    {
      return Err(
        ApiError::invalid(format!(
          "DNS 记录 {id} 引用的服务器 {server} 不存在"
        ))
        .suggest("wharf server list"),
      );
    }
    let host = normalized.hostname.as_str();
    let is_addr = matches!(
      normalized.record_type,
      ManagedDnsType::A
        | ManagedDnsType::Aaaa
        | ManagedDnsType::Cname
    );
    if let Some(route) = world.routes.get(host) {
      if is_addr {
        return Err(
          ApiError::invalid(format!(
            "DNS 记录 {id} 的域名 {host} 已被路由占用"
          ))
          .with_hint("路由的 A/AAAA/CNAME 记录由路由本身管理"),
        );
      }
      let route_is_cname =
        world.route_gateways(&route.spec).iter().any(|gw| {
          world.gateways.get(*gw).is_some_and(|g| {
            g.spec.kind == GatewayKind::CloudflareTunnel
          })
        });
      if route_is_cname {
        return Err(ApiError::invalid(format!(
          "DNS 记录 {id}：域名 {host} 已有 Cloudflare 隧道路由（CNAME），不能共存 {} 记录",
          normalized.record_type.as_str()
        )));
      }
    }
    if let Some((app, edge)) = world.edge_domain(host)
      && (is_addr || edge.spec.kind == EdgeKind::Pages)
    {
      return Err(ApiError::invalid(format!(
        "DNS 记录 {id} 的域名 {host} 已被边缘应用 {app} 占用"
      )));
    }
    let dedupe_key = (
      normalized.hostname.clone(),
      normalized.record_type,
      normalized.content.clone(),
      normalized.priority,
      normalized.weight,
      normalized.port,
    );
    if !unique.insert(dedupe_key) {
      return Err(ApiError::invalid(format!(
        "DNS 记录 {id} 与已有记录完全重复（{} {}）",
        normalized.hostname,
        normalized.record_type.as_str()
      )));
    }
    by_host
      .entry(normalized.hostname)
      .or_default()
      .push(normalized.record_type);
  }
  for (host, types) in by_host {
    if types.len() > 1 && types.contains(&ManagedDnsType::Cname) {
      return Err(ApiError::invalid(format!(
        "域名 {host} 上的 CNAME 记录不能与其他 DNS 记录共存"
      )));
    }
  }
  Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDns {
  pub record_type: ManagedDnsType,
  pub content: String,
  pub ttl: u32,
  pub proxied: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub priority: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub weight: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<u16>,
}

impl ResolvedDns {
  pub fn to_provider(&self) -> DnsRecordSpec {
    DnsRecordSpec {
      record_type: match self.record_type {
        ManagedDnsType::A => DnsRecordType::A,
        ManagedDnsType::Aaaa => DnsRecordType::AAAA,
        ManagedDnsType::Cname => DnsRecordType::CNAME,
        ManagedDnsType::Txt => DnsRecordType::TXT,
        ManagedDnsType::Mx => DnsRecordType::MX,
        ManagedDnsType::Srv => DnsRecordType::SRV,
      },
      content: self.content.clone(),
      ttl: self.ttl,
      proxied: self.proxied,
      priority: self.priority,
      weight: self.weight,
      port: self.port,
    }
  }
}

pub fn resolve(
  id: &str,
  spec: &ManagedDnsSpec,
  net: &Net,
) -> Result<ResolvedDns, ApiError> {
  resolve_for_caps(
    id,
    "",
    spec,
    net,
    wharf_providers::DnsCapabilities::CLOUDFLARE,
  )
}

pub fn resolve_for_caps(
  id: &str,
  account: &str,
  spec: &ManagedDnsSpec,
  net: &Net,
  caps: wharf_providers::DnsCapabilities,
) -> Result<ResolvedDns, ApiError> {
  let content = if let Some(server) = spec.server_ref() {
    let ip = net.public_ip.get(server).ok_or_else(|| {
      ApiError::invalid(format!(
        "DNS 记录 {id} 引用的服务器 {server} 没有公网 IP"
      ))
      .with_hint("agent 没探测到公网 IP 时，可以手动设置")
      .suggest(format!("wharf server set {server} --public-ip <ip>"))
    })?;
    match spec.record_type {
      ManagedDnsType::A if ip.parse::<Ipv4Addr>().is_err() => {
        return Err(ApiError::invalid(format!(
          "DNS 记录 {id} 类型为 A，但服务器 {server} 的公网 IP '{ip}' 不是 IPv4"
        )));
      }
      ManagedDnsType::Aaaa if ip.parse::<Ipv6Addr>().is_err() => {
        return Err(ApiError::invalid(format!(
          "DNS 记录 {id} 类型为 AAAA，但服务器 {server} 的公网 IP '{ip}' 不是 IPv6"
        )));
      }
      _ => ip.clone(),
    }
  } else {
    spec.content.clone()
  };
  let proxied = spec.proxied && spec.record_type.supports_proxy();
  Ok(ResolvedDns {
    record_type: spec.record_type,
    content,
    ttl: crate::world::resolve_dns_ttl(
      account, spec.ttl, proxied, false, caps,
    )?,
    proxied,
    priority: spec.priority,
    weight: spec.weight,
    port: spec.port,
  })
}

pub fn affected_ids(
  current: &World,
  before_net: &Net,
  desired: &World,
  net: &Net,
) -> BTreeSet<String> {
  desired
    .dns_records
    .iter()
    .filter(|(id, row)| {
      current.dns_records.get(*id).is_none_or(|old| {
        old.spec != row.spec
          || resolve(id, &old.spec, before_net).ok()
            != resolve(id, &row.spec, net).ok()
      })
    })
    .map(|(id, _)| id.clone())
    .collect()
}
