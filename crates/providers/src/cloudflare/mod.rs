//! Cloudflare provider: DNS records, tunnels, Workers / Pages.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::{
  BoxFut, Credentials, Discovery, DnsProvider, DnsRecordSpec,
  DnsRecordType, Owner, ProviderFactory, ProviderSet, RemoteRecord,
  ZoneRemoteRecord, dns_canonical_record,
  error::{ProviderError, code},
};

use client::{CloudflareClient, Zone};

mod client;
mod edge;
mod tunnel;

pub const FACTORY: ProviderFactory = ProviderFactory {
  kind: "cloudflare",
  caps: crate::FactoryCaps {
    dns: true,
    tunnel: true,
    edge: true,
    compute: false,
  },
  build,
  discover,
};

pub(crate) async fn create_origin_cert(
  token: &str,
  origin_ca_key: Option<&str>,
  csr: &str,
  hostnames: &[String],
  requested_validity: u32,
) -> Result<crate::OriginCertResult, ProviderError> {
  let client = CloudflareClient::new(token)?;
  client
    .create_origin_cert(
      origin_ca_key,
      csr,
      hostnames,
      requested_validity,
    )
    .await
}

fn discover(token: String) -> BoxFut<'static, Discovery> {
  Box::pin(async move {
    let client = CloudflareClient::new(&token)?;
    discover_with(&client).await
  })
}

async fn discover_with(
  client: &CloudflareClient,
) -> Result<Discovery, ProviderError> {
  let mut zones: Vec<String> = client
    .list_zones()
    .await?
    .into_iter()
    .map(|z| z.name)
    .collect();
  zones.sort();
  zones.dedup();
  let mut warnings = Vec::new();
  if zones.is_empty() {
    warnings.push(
      "这个 token 看不到任何 zone。需要的权限：Zone → Zone → Read，Zone → DNS → Edit".into(),
    );
  }
  Ok(Discovery { zones, warnings })
}

fn build(creds: Credentials) -> Result<ProviderSet, ProviderError> {
  let client = Arc::new(CloudflareClient::new(&creds.token)?);
  Ok(ProviderSet {
    compute: None,
    dns: Some(Box::new(CloudflareDns {
      client: client.clone(),
      zones: creds.zones.clone(),
    })),
    tunnel: Some(Box::new(tunnel::CloudflareTunnel {
      client: client.clone(),
    })),
    edge: Some(Box::new(edge::CloudflareEdge::new(
      client,
      creds.zones,
    ))),
  })
}

struct CloudflareDns {
  client: Arc<CloudflareClient>,
  /// Allowed zone names. Empty = any zone the token sees.
  zones: Vec<String>,
}

impl CloudflareDns {
  async fn zone_for(
    &self,
    hostname: &str,
  ) -> Result<Zone, ProviderError> {
    let zones = self.client.list_zones().await?;
    let allowed: Vec<String> = zones
      .iter()
      .filter(|z| {
        self.zones.is_empty()
          || self
            .zones
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&z.name))
      })
      .map(|z| z.name.clone())
      .collect();
    let name =
      crate::match_zone(&allowed, hostname).ok_or_else(|| {
        ProviderError::new(
          code::ZONE_NOT_FOUND,
          format!("没有可用的 Cloudflare zone 包含 '{hostname}'"),
        )
      })?;
    zones
      .into_iter()
      .find(|z| z.name == name)
      .ok_or_else(|| ProviderError::internal("匹配到的 zone 不见了"))
  }
}

fn parse_u16(value: &Value) -> Option<u16> {
  value.as_u64().and_then(|n| u16::try_from(n).ok())
}

fn valid_dns_target(target: &str) -> bool {
  let target = target.trim_end_matches('.');
  !target.is_empty()
    && target.len() <= 253
    && target.bytes().all(|c| {
      c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_')
    })
}

fn record_from(
  zone: &str,
  value: &Value,
) -> Result<RemoteRecord, ProviderError> {
  let bad = || {
    ProviderError::new(
      code::PROVIDER_RESPONSE,
      "Cloudflare 返回的 DNS 记录无法解析",
    )
  };
  let record_type = value["type"].as_str().ok_or_else(bad)?;
  let ttl = value["ttl"].as_u64().unwrap_or(1) as u32;
  let (content, priority, weight, port) =
    if record_type.eq_ignore_ascii_case("SRV") {
      let data = &value["data"];
      if let Some(target) = data["target"].as_str() {
        (
          target.to_string(),
          parse_u16(&data["priority"])
            .or_else(|| parse_u16(&value["priority"])),
          parse_u16(&data["weight"]),
          parse_u16(&data["port"]),
        )
      } else {
        let raw = value["content"].as_str().ok_or_else(bad)?;
        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.len() != 3 {
          return Err(bad());
        }
        (
          parts[2].to_string(),
          parse_u16(&value["priority"]),
          parts[0].parse::<u16>().ok(),
          parts[1].parse::<u16>().ok(),
        )
      }
    } else if record_type.eq_ignore_ascii_case("MX") {
      (
        value["content"].as_str().ok_or_else(bad)?.to_string(),
        parse_u16(&value["priority"]),
        None,
        None,
      )
    } else {
      (
        value["content"].as_str().ok_or_else(bad)?.to_string(),
        None,
        None,
        None,
      )
    };
  Ok(RemoteRecord {
    remote_id: value["id"].as_str().ok_or_else(bad)?.to_string(),
    scope: zone.to_string(),
    canonical: dns_canonical_record(
      record_type,
      &content,
      ttl,
      value["proxied"].as_bool().unwrap_or(false),
      priority,
      weight,
      port,
    ),
    marker: value["comment"].as_str().map(str::to_string),
  })
}

impl DnsProvider for CloudflareDns {
  fn capabilities(&self) -> wharf_providers::DnsCapabilities {
    wharf_providers::DnsCapabilities::CLOUDFLARE
  }

  fn validate(
    &self,
    hostname: &str,
    spec: &DnsRecordSpec,
  ) -> Result<(), ProviderError> {
    if hostname.is_empty() || hostname.contains(['*', '/', ':']) {
      return Err(ProviderError::invalid(
        "An exact hostname is required",
      ));
    }
    if spec.proxied
      && matches!(
        spec.record_type,
        DnsRecordType::TXT | DnsRecordType::MX | DnsRecordType::SRV
      )
    {
      return Err(ProviderError::invalid(format!(
        "{} 记录不能开启代理",
        spec.record_type.as_str()
      )));
    }
    let content_ok = match spec.record_type {
      DnsRecordType::A => {
        spec.content.parse::<std::net::Ipv4Addr>().is_ok()
      }
      DnsRecordType::AAAA => {
        spec.content.parse::<std::net::Ipv6Addr>().is_ok()
      }
      DnsRecordType::CNAME => valid_dns_target(&spec.content),
      DnsRecordType::TXT => {
        !spec.content.is_empty()
          && spec.content.len() <= 2048
          && !spec.content.contains(['\0', '\r', '\n'])
      }
      DnsRecordType::MX => {
        valid_dns_target(&spec.content) && spec.priority.is_some()
      }
      DnsRecordType::SRV => {
        (spec.content.trim() == "."
          || valid_dns_target(&spec.content))
          && spec.priority.is_some()
          && spec.weight.is_some()
          && spec.port.is_some()
      }
    };
    if !content_ok {
      return Err(ProviderError::invalid(format!(
        "Invalid {} record content",
        spec.record_type.as_str()
      )));
    }
    if spec.ttl != 1 && !(60..=86400).contains(&spec.ttl) {
      return Err(ProviderError::invalid(
        "TTL must be 0 (auto) or between 60 and 86400",
      ));
    }
    Ok(())
  }

  fn list<'a>(
    &'a self,
    hostname: &'a str,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      let zone = self.zone_for(hostname).await?;
      self
        .client
        .list_dns(&zone.id, hostname)
        .await?
        .iter()
        .filter(|r| {
          matches!(r["type"].as_str(), Some("A" | "AAAA" | "CNAME"))
        })
        .map(|r| record_from(&zone.id, r))
        .collect()
    })
  }

  fn list_records<'a>(
    &'a self,
    hostname: &'a str,
    record_type: Option<DnsRecordType>,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      let zone = self.zone_for(hostname).await?;
      self
        .client
        .list_dns(&zone.id, hostname)
        .await?
        .iter()
        .filter(|r| match (record_type, r["type"].as_str()) {
          (Some(want), Some(actual)) => actual == want.as_str(),
          (
            None,
            Some("A" | "AAAA" | "CNAME" | "TXT" | "MX" | "SRV"),
          ) => true,
          _ => false,
        })
        .map(|r| record_from(&zone.id, r))
        .collect()
    })
  }

  fn list_zone_records<'a>(
    &'a self,
    zone_name: &'a str,
  ) -> BoxFut<'a, Vec<ZoneRemoteRecord>> {
    Box::pin(async move {
      let zones = self.client.list_zones().await?;
      let zone = zones
        .into_iter()
        .find(|z| {
          z.name.eq_ignore_ascii_case(zone_name)
            && (self.zones.is_empty()
              || self
                .zones
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&z.name)))
        })
        .ok_or_else(|| {
          ProviderError::new(
            code::ZONE_NOT_FOUND,
            format!("没有可用的 Cloudflare zone '{zone_name}'"),
          )
        })?;
      let mut out = Vec::new();
      for raw in self.client.list_zone_dns(&zone.id).await? {
        if !matches!(
          raw["type"].as_str(),
          Some("A" | "AAAA" | "CNAME" | "TXT" | "MX" | "SRV")
        ) {
          continue;
        }
        let Some(name) = raw["name"].as_str() else {
          continue;
        };
        let hostname =
          name.trim_end_matches('.').to_ascii_lowercase();
        out.push(ZoneRemoteRecord {
          hostname,
          record: record_from(&zone.id, &raw)?,
        });
      }
      Ok(out)
    })
  }

  fn list_txt<'a>(
    &'a self,
    name: &'a str,
    owner: &'a Owner,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      let zone = self.zone_for(name).await?;
      self
        .client
        .list_dns(&zone.id, name)
        .await?
        .iter()
        .filter(|r| {
          r["type"].as_str() == Some("TXT")
            && r["comment"].as_str() == Some(owner.marker().as_str())
        })
        .map(|r| record_from(&zone.id, r))
        .collect()
    })
  }

  fn create_txt<'a>(
    &'a self,
    name: &'a str,
    value: &'a str,
    owner: &'a Owner,
  ) -> BoxFut<'a, RemoteRecord> {
    Box::pin(async move {
      let zone = self.zone_for(name).await?;
      let result = self
        .client
        .create_dns(
          &zone.id,
          &json!({
            "type": "TXT",
            "name": name,
            "content": value,
            "ttl": 60,
            "comment": owner.marker(),
          }),
        )
        .await?;
      record_from(&zone.id, &result)
    })
  }

  fn upsert<'a>(
    &'a self,
    hostname: &'a str,
    spec: &'a DnsRecordSpec,
    owner: &'a Owner,
    existing: Option<&'a RemoteRecord>,
  ) -> BoxFut<'a, RemoteRecord> {
    Box::pin(async move {
      let ttl = if spec.proxied || spec.ttl == 0 {
        1
      } else {
        spec.ttl
      };
      let body = match spec.record_type {
        DnsRecordType::TXT => json!({
          "type": "TXT",
          "name": hostname,
          "content": spec.content,
          "ttl": ttl,
          "comment": owner.marker(),
        }),
        DnsRecordType::MX => json!({
          "type": "MX",
          "name": hostname,
          "content": spec.content,
          "priority": spec.priority.unwrap_or(0),
          "ttl": ttl,
          "comment": owner.marker(),
        }),
        DnsRecordType::SRV => json!({
          "type": "SRV",
          "name": hostname,
          "ttl": ttl,
          "comment": owner.marker(),
          "data": {
            "priority": spec.priority.unwrap_or(0),
            "weight": spec.weight.unwrap_or(0),
            "port": spec.port.unwrap_or(0),
            "target": spec.content,
          },
        }),
        _ => json!({
          "type": spec.record_type.as_str(),
          "name": hostname,
          "content": spec.content,
          "ttl": ttl,
          "proxied": spec.proxied,
          "comment": owner.marker(),
        }),
      };
      let (zone, result) = match existing {
        Some(existing) => (
          existing.scope.clone(),
          self
            .client
            .patch_dns(&existing.scope, &existing.remote_id, &body)
            .await?,
        ),
        None => {
          let zone = self.zone_for(hostname).await?;
          let result =
            self.client.create_dns(&zone.id, &body).await?;
          (zone.id, result)
        }
      };
      record_from(&zone, &result)
    })
  }

  fn delete<'a>(
    &'a self,
    scope: &'a str,
    remote_id: &'a str,
    owner: Option<&'a Owner>,
  ) -> BoxFut<'a, ()> {
    Box::pin(async move {
      let Some(current) =
        self.client.get_dns(scope, remote_id).await?
      else {
        return Ok(());
      };
      if let Some(owner) = owner {
        let record = record_from(scope, &current)?;
        if !self.is_owned(&record, owner) {
          // Someone replaced / re-claimed it. Not ours to delete anymore.
          tracing::warn!(
            "not deleting dns record {remote_id}: ownership marker is gone"
          );
          return Ok(());
        }
      }
      self.client.delete_dns(scope, remote_id).await
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::dns_canonical;

  #[test]
  fn record_from_normalizes() {
    let record = record_from(
      "z1",
      &json!({"id":"r1","type":"A","content":"1.2.3.4","ttl":300,"proxied":false,"comment":"wharf:rt_1"}),
    )
    .unwrap();
    assert_eq!(record.remote_id, "r1");
    assert_eq!(record.marker.as_deref(), Some("wharf:rt_1"));
    assert_eq!(
      record.canonical,
      dns_canonical("A", "1.2.3.4", 300, false)
    );
  }

  #[test]
  fn record_from_preserves_txt_case_and_parses_mx_srv() {
    let txt = record_from(
      "z1",
      &json!({"id":"r2","type":"TXT","content":"\"v=DKIM1; p=AbCdEf\"","ttl":120,"comment":"wharf:dns:dkim"}),
    )
    .unwrap();
    assert_eq!(
      txt.canonical,
      json!({"type":"TXT","content":"v=DKIM1; p=AbCdEf","ttl":120,"proxied":false})
    );
    let mx = record_from(
      "z1",
      &json!({"id":"r3","type":"MX","content":"Mail.Example.TEST.","priority":10,"ttl":300}),
    )
    .unwrap();
    assert_eq!(
      mx.canonical,
      json!({"type":"MX","content":"mail.example.test","priority":10,"ttl":300,"proxied":false})
    );
    let srv = record_from(
      "z1",
      &json!({
        "id":"r4","type":"SRV","ttl":60,
        "data":{"priority":5,"weight":10,"port":5060,"target":"SIP.Example.TEST."}
      }),
    )
    .unwrap();
    assert_eq!(
      srv.canonical,
      json!({"type":"SRV","content":"sip.example.test","priority":5,"weight":10,"port":5060,"ttl":60,"proxied":false})
    );
  }
}
