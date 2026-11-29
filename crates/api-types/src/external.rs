//! 只读外部检查的 API 结果。
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AclView {
  pub status: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub raw: Option<String>,
  #[serde(default)]
  pub groups: BTreeMap<String, Vec<String>>,
  #[serde(default, rename = "tagOwners")]
  pub tag_owners: BTreeMap<String, Vec<String>>,
  #[serde(default)]
  pub acls: usize,
  #[serde(default)]
  pub grants: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub modified_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TailnetKey {
  pub expires: Option<DateTime<Utc>>,
  pub never_expires: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TailnetRelay {
  pub from: String,
  pub to: String,
  pub relay: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExternalStatus {
  pub name: String,
  pub url: String,
  pub enabled: bool,
  pub indicator: Option<String>,
  pub description: String,
  pub incidents: Vec<ExternalIncident>,
  pub checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExternalIncident {
  pub name: String,
  pub url: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Upstream {
  DockerHub,
  GitHub,
  Cloudflare,
}

#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EgressInfo {
  pub ipv4: Option<String>,
  pub ipv6: Option<String>,
  pub asn: Option<String>,
  pub operator: Option<String>,
  pub country: Option<String>,
  pub city: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DockerQuota {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub remaining: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub limit: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub window_secs: Option<u32>,
  /// 查询失败时的简短原因；查到额度时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  pub checked_at: DateTime<Utc>,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DnsVerdict {
  Matches,
  Mismatch,
  Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsCheck {
  pub hostname: String,
  pub expected: String,
  pub effective: bool,
  pub resolvers: Vec<DnsResolver>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsResolver {
  pub resolver: String,
  pub a: Option<Vec<String>>,
  pub aaaa: Option<Vec<String>>,
  pub verdict: DnsVerdict,
  pub elapsed_ms: u64,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DnsDiscoverMode {
  Route,
  Dns,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsDiscoverItem {
  pub account: String,
  pub zone: String,
  pub remote_id: String,
  pub hostname: String,
  #[serde(rename = "type")]
  pub record_type: crate::spec::ManagedDnsType,
  pub content: String,
  pub ttl: u32,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub proxied: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub priority: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub weight: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub matched_server: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub matched_gateway: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub conflict_with: Option<String>,
  pub suggested_mode: DnsDiscoverMode,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsDiscoverResponse {
  pub items: Vec<DnsDiscoverItem>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MigrateZoneRequest {
  pub from: String,
  pub to: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub only: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub exclude: Vec<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub no_redirect: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub include_dns: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}
