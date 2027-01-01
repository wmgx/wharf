//! Provider abstraction. A provider kind (eg. `cloudflare`) is registered
//! once in [REGISTRY]: [DnsProvider] for records, [TunnelProvider] for
//! tunnel gateways, [EdgeProvider] for edge apps (Workers / Pages).
//! [gcp::Compute] 管理云实例和公网 IPv4。
//!
//! Adding a vendor = one new module + one line in [REGISTRY].

use std::{collections::BTreeMap, fmt, future::Future, pin::Pin};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub mod aliyun;
mod cloudflare;
pub mod error;
pub mod gcp;
pub mod http;
pub mod tailscale;
pub mod validate;

pub use error::ProviderError;

pub type BoxFut<'a, T> =
  Pin<Box<dyn Future<Output = Result<T, ProviderError>> + Send + 'a>>;

/// Who owns remote objects: a Wharf route.
#[derive(Debug, Clone)]
pub struct Owner {
  /// Route id
  pub id: String,
}

impl Owner {
  /// Marker written on remote objects which support comments.
  pub fn marker(&self) -> String {
    format!("wharf:{}", self.id)
  }
}

// DNS

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRecordType {
  A,
  AAAA,
  CNAME,
  TXT,
  MX,
  SRV,
}

impl DnsRecordType {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::A => "A",
      Self::AAAA => "AAAA",
      Self::CNAME => "CNAME",
      Self::TXT => "TXT",
      Self::MX => "MX",
      Self::SRV => "SRV",
    }
  }
}

/// Fully resolved desired DNS record.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsRecordSpec {
  pub record_type: DnsRecordType,
  pub content: String,
  /// 1 = provider automatic
  pub ttl: u32,
  pub proxied: bool,
  pub priority: Option<u16>,
  pub weight: Option<u16>,
  pub port: Option<u16>,
}

impl DnsRecordSpec {
  pub fn canonical(&self) -> Value {
    dns_canonical_record(
      self.record_type.as_str(),
      &self.content,
      self.ttl,
      self.proxied,
      self.priority,
      self.weight,
      self.port,
    )
  }
}

fn normalize_txt(content: &str) -> String {
  if content.len() >= 2
    && content.starts_with('"')
    && content.ends_with('"')
  {
    let inner = &content[1..content.len() - 1];
    if !inner.contains('"') {
      return inner.to_string();
    }
  }
  content.to_string()
}

fn normalize_target(content: &str) -> String {
  let trimmed = content.trim();
  if trimmed == "." {
    return ".".to_string();
  }
  trimmed.trim_end_matches('.').to_ascii_lowercase()
}

/// The normalized form compared by plan.
/// Providers MUST produce remote records in exactly this shape.
pub fn dns_canonical(
  record_type: &str,
  content: &str,
  ttl: u32,
  proxied: bool,
) -> Value {
  dns_canonical_record(
    record_type,
    content,
    ttl,
    proxied,
    None,
    None,
    None,
  )
}

pub fn dns_canonical_record(
  record_type: &str,
  content: &str,
  ttl: u32,
  proxied: bool,
  priority: Option<u16>,
  weight: Option<u16>,
  port: Option<u16>,
) -> Value {
  let kind = record_type.to_ascii_uppercase();
  match kind.as_str() {
    "TXT" => json!({
      "type": "TXT",
      "content": normalize_txt(content),
      "ttl": if ttl == 0 { 1 } else { ttl },
      "proxied": false,
    }),
    "MX" => json!({
      "type": "MX",
      "content": normalize_target(content),
      "priority": priority.unwrap_or(0),
      "ttl": if ttl == 0 { 1 } else { ttl },
      "proxied": false,
    }),
    "SRV" => json!({
      "type": "SRV",
      "content": normalize_target(content),
      "priority": priority.unwrap_or(0),
      "weight": weight.unwrap_or(0),
      "port": port.unwrap_or(0),
      "ttl": if ttl == 0 { 1 } else { ttl },
      "proxied": false,
    }),
    _ => {
      let content = content
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| {
          content.trim_end_matches('.').to_ascii_lowercase()
        });
      json!({
        "type": kind,
        "content": content,
        // proxied records always have automatic ttl
        "ttl": if proxied || ttl == 0 { 1 } else { ttl },
        "proxied": proxied,
      })
    }
  }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RemoteRecord {
  /// Provider object id
  pub remote_id: String,
  /// Provider container (eg. zone id), needed to write / delete
  pub scope: String,
  /// See [dns_canonical]
  pub canonical: Value,
  /// Ownership marker found on the record, if the provider has one.
  pub marker: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ZoneRemoteRecord {
  pub hostname: String,
  pub record: RemoteRecord,
}

/// 各服务商必须显式声明支持的 DNS 功能和 TTL 范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsCapabilities {
  pub supports_proxy: bool,
  pub supports_comment: bool,
  pub supports_auto_ttl: bool,
  pub default_ttl: u32,
  pub min_ttl: u32,
  pub max_ttl: u32,
  pub supports_apex_cname: bool,
  pub supports_acme_txt: bool,
  pub supports_zone_list: bool,
}

impl DnsCapabilities {
  pub const CLOUDFLARE: Self = Self {
    supports_proxy: true,
    supports_comment: true,
    supports_auto_ttl: true,
    default_ttl: 1,
    min_ttl: 60,
    max_ttl: 86400,
    supports_apex_cname: true,
    supports_acme_txt: true,
    supports_zone_list: true,
  };

  pub fn check_ttl(
    self,
    account: &str,
    ttl: u32,
  ) -> Result<(), ProviderError> {
    if ttl == 1 {
      if !self.supports_auto_ttl {
        return Err(ProviderError::invalid(format!(
          "账号 {account} 不支持自动 TTL（ttl=1），请留空使用默认 TTL（{} 秒）或指定 {}~{} 秒",
          self.default_ttl, self.min_ttl, self.max_ttl
        )));
      }
    } else if !(self.min_ttl..=self.max_ttl).contains(&ttl) {
      return Err(ProviderError::invalid(format!(
        "账号 {account} 支持的 DNS TTL 范围为 {}~{} 秒（收到 {ttl}）",
        self.min_ttl, self.max_ttl
      )));
    }
    Ok(())
  }
}

pub fn check_dns_capabilities(
  account: &str,
  hostname: &str,
  zone: Option<&str>,
  spec: &DnsRecordSpec,
  caps: &DnsCapabilities,
) -> Result<(), ProviderError> {
  if spec.proxied && !caps.supports_proxy {
    return Err(ProviderError::invalid(format!(
      "账号 {account} 的 DNS 服务商不支持代理（橙云），无法为 {hostname} 开启代理"
    )));
  }
  if spec.record_type == DnsRecordType::CNAME
    && !caps.supports_apex_cname
    && zone.is_some_and(|z| hostname.eq_ignore_ascii_case(z))
  {
    return Err(ProviderError::invalid(format!(
      "账号 {account} 不支持根域名 {hostname} 的 CNAME 记录（无 CNAME 展平），请改用子域名或 A/AAAA 记录"
    )));
  }
  caps.check_ttl(account, spec.ttl)
}

pub trait DnsProvider: Send + Sync {
  fn capabilities(&self) -> DnsCapabilities;

  /// Local validation of the desired record. No network.
  fn validate(
    &self,
    hostname: &str,
    spec: &DnsRecordSpec,
  ) -> Result<(), ProviderError>;

  /// All address records (A / AAAA / CNAME) named exactly `hostname`.
  fn list<'a>(
    &'a self,
    hostname: &'a str,
  ) -> BoxFut<'a, Vec<RemoteRecord>>;

  /// 列出 `hostname` 下全部受支持类型（或指定类型）的记录，供纯 DNS 纳管使用。
  fn list_records<'a>(
    &'a self,
    hostname: &'a str,
    record_type: Option<DnsRecordType>,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      let records = self.list(hostname).await?;
      Ok(match record_type {
        Some(ty) => records
          .into_iter()
          .filter(|r| {
            r.canonical["type"].as_str() == Some(ty.as_str())
          })
          .collect(),
        None => records,
      })
    })
  }

  /// 列出整个 zone 下全部受支持类型的记录，供解析记录发现与导入使用。
  fn list_zone_records<'a>(
    &'a self,
    _zone: &'a str,
  ) -> BoxFut<'a, Vec<ZoneRemoteRecord>> {
    Box::pin(async {
      Err(ProviderError::invalid("不支持列出 zone 全量记录"))
    })
  }

  /// 只看 TXT：`name` 上带 `owner` 标记的 TXT 记录。不影响 [Self::list]。
  fn list_txt<'a>(
    &'a self,
    _name: &'a str,
    _owner: &'a Owner,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async { Err(ProviderError::invalid("不支持 TXT")) })
  }

  /// 新建一条 TXT 记录，带 `owner` 标记，TTL 60 秒。
  fn create_txt<'a>(
    &'a self,
    _name: &'a str,
    _value: &'a str,
    _owner: &'a Owner,
  ) -> BoxFut<'a, RemoteRecord> {
    Box::pin(async { Err(ProviderError::invalid("不支持 TXT")) })
  }

  /// Create the record, or update `existing`. Writes the ownership marker.
  fn upsert<'a>(
    &'a self,
    hostname: &'a str,
    spec: &'a DnsRecordSpec,
    owner: &'a Owner,
    existing: Option<&'a RemoteRecord>,
  ) -> BoxFut<'a, RemoteRecord>;

  /// Delete a record. With `owner`, it must be a no-op if the record
  /// is already gone or no longer carries the owner's marker.
  /// Without `owner` (explicitly confirmed take over), delete it anyway.
  fn delete<'a>(
    &'a self,
    scope: &'a str,
    remote_id: &'a str,
    owner: Option<&'a Owner>,
  ) -> BoxFut<'a, ()>;

  fn is_owned(&self, record: &RemoteRecord, owner: &Owner) -> bool {
    record.marker.as_deref() == Some(owner.marker().as_str())
  }
}

// TUNNEL

/// A tunnel at the provider: container (eg. account id) and object id.
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelRef {
  pub scope: String,
  pub id: String,
}

#[derive(
  Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct TunnelRule {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hostname: Option<String>,
  #[serde(
    default,
    rename = "originRequest",
    skip_serializing_if = "BTreeMap::is_empty"
  )]
  pub origin_request: BTreeMap<String, Value>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  pub service: String,
}

/// Tunnels for `cloudflare_tunnel`-like gateways. Wharf creates the
/// tunnel and owns it entirely: the whole ingress configuration is
/// written by Wharf, so there is nothing to merge.
pub trait TunnelProvider: Send + Sync {
  /// A tunnel Wharf created earlier, by name (so a lost local record
  /// never leads to a second tunnel).
  fn find<'a>(
    &'a self,
    name: &'a str,
  ) -> BoxFut<'a, Option<TunnelRef>>;

  fn create<'a>(&'a self, name: &'a str) -> BoxFut<'a, TunnelRef>;

  /// Replace the ingress with `rules`, followed
  /// by a catch-all 404.
  fn put_rules<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
    rules: &'a [TunnelRule],
  ) -> BoxFut<'a, ()>;

  /// Read the current ingress rules (excluding default catch-all).
  /// Returns `Ok(None)` if the tunnel no longer exists on the provider (HTTP 404).
  fn get_rules<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
  ) -> BoxFut<'a, Option<Vec<TunnelRule>>>;

  /// Connector credential. Never log it.
  fn token<'a>(&'a self, tunnel: &'a TunnelRef)
  -> BoxFut<'a, String>;

  /// eg. `healthy`, `down`, `inactive`.
  fn status<'a>(
    &'a self,
    tunnel: &'a TunnelRef,
  ) -> BoxFut<'a, String>;

  /// No-op if already gone.
  fn delete<'a>(&'a self, tunnel: &'a TunnelRef) -> BoxFut<'a, ()>;

  /// Where hostnames of this tunnel should point.
  fn dns_target(&self, tunnel: &TunnelRef) -> DnsRecordSpec;
}

// EDGE

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
  Worker,
  Pages,
}

/// A Worker script or a Pages project at the provider.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EdgeProject {
  pub name: String,
  /// Default public url, if enabled.
  pub url: Option<String>,
  pub modified_at: Option<String>,
  /// Worker: ES module format.
  pub modules: bool,
  /// Pages: deployments to this branch are production.
  pub production_branch: Option<String>,
  /// Pages: `<x>.pages.dev`, where custom hostnames must point.
  pub subdomain: Option<String>,
  /// Latest production deployment: time and trigger (`wrangler`, `dashboard`...).
  pub deployed_at: Option<String>,
  pub deployed_by: Option<String>,
}

/// One version (Worker) or deployment (Pages).
#[derive(Debug, Clone, PartialEq)]
pub struct EdgeVersion {
  pub id: String,
  pub created_at: String,
  pub last_deployed_at: Option<String>,
  pub source: Option<String>,
  pub message: Option<String>,
  pub active: bool,
  pub url: Option<String>,
  pub env: Option<String>,
  pub branch: Option<String>,
  pub percentage: Option<f64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EdgeVersionEnv {
  #[default]
  Production,
  Preview,
  All,
}

/// One resolved environment variable or encrypted secret synced to an edge app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeEnvVar {
  pub name: String,
  pub value: String,
  pub secret: bool,
}

/// Traffic split entry for Cloudflare Workers percentage deployments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSplitTarget {
  pub version_id: String,
  pub percentage: u8,
}

/// Active Cloudflare Workers Tail session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeTailSession {
  pub id: String,
  pub url: String,
  pub expires_at: Option<String>,
}

/// Optional server-side filters for Cloudflare Workers Tail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdgeTailFilter {
  /// `"ok"`, `"error"`, or `"canceled"`.
  pub status: Option<String>,
  /// Uppercase HTTP method, e.g. `"GET"`.
  pub method: Option<String>,
  /// Free-text search query.
  pub search: Option<String>,
}

/// Per-Worker request metrics within a UTC day.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdgeScriptUsage {
  pub requests: u64,
  pub errors: u64,
  pub subrequests: u64,
}

/// Account-wide Workers usage aggregated over a UTC day.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdgeAccountUsage {
  pub total_requests: u64,
  pub total_errors: u64,
  pub total_subrequests: u64,
  pub by_script: BTreeMap<String, EdgeScriptUsage>,
}

/// The main module of a Worker.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkerScript {
  pub filename: String,
  pub content: String,
  pub modules: bool,
}

/// Workers / Pages. Wharf never deletes provider projects: removing an
/// edge app only stops managing it.
pub trait EdgeProvider: Send + Sync {
  /// The provider account (eg. Cloudflare account id) wrangler deploys to.
  fn account_id(&self) -> BoxFut<'_, String>;

  /// Every Worker and Pages project the token can see.
  fn list(&self) -> BoxFut<'_, Vec<(EdgeKind, EdgeProject)>>;

  /// `None` if it does not exist.
  fn get<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
  ) -> BoxFut<'a, Option<EdgeProject>>;

  fn download_worker<'a>(
    &'a self,
    name: &'a str,
  ) -> BoxFut<'a, WorkerScript>;

  /// Upload a single file Worker as a new deployed version. Variables,
  /// secrets and bindings configured in the dashboard are kept.
  fn upload_worker<'a>(
    &'a self,
    name: &'a str,
    script: &'a WorkerScript,
  ) -> BoxFut<'a, ()>;

  /// Upload a single file Worker as a new inactive version (does not route 100% traffic).
  fn upload_worker_version<'a>(
    &'a self,
    name: &'a str,
    script: &'a WorkerScript,
    message: Option<&'a str>,
  ) -> BoxFut<'a, String>;

  /// Create the Pages project if missing.
  fn ensure_pages<'a>(
    &'a self,
    name: &'a str,
  ) -> BoxFut<'a, EdgeProject>;

  /// Newest first (production deployments for Pages).
  fn versions<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
  ) -> BoxFut<'a, Vec<EdgeVersion>> {
    self.versions_env(kind, name, EdgeVersionEnv::Production)
  }

  /// Newest first, filtered by environment for Pages.
  fn versions_env<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    env: EdgeVersionEnv,
  ) -> BoxFut<'a, Vec<EdgeVersion>>;

  fn rollback<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    version: &'a str,
  ) -> BoxFut<'a, String>;

  /// Route Worker traffic across one or more versions by percentage (sum == 100).
  fn split_worker<'a>(
    &'a self,
    name: &'a str,
    versions: &'a [EdgeSplitTarget],
    message: Option<&'a str>,
  ) -> BoxFut<'a, ()>;

  /// Sync Wharf-managed environment variables and secrets, removing only previously
  /// Wharf-managed keys listed in `remove` while preserving unmanaged bindings.
  fn sync_env<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    vars: &'a [EdgeEnvVar],
    remove: &'a [String],
  ) -> BoxFut<'a, ()>;

  /// Custom hostnames bound to the project.
  fn domains<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
  ) -> BoxFut<'a, Vec<String>>;

  /// Bind a custom hostname. `takeover`: replace an existing DNS record
  /// (Workers manage the record themselves).
  fn attach_domain<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    hostname: &'a str,
    takeover: bool,
  ) -> BoxFut<'a, ()>;

  /// No-op if not bound.
  fn detach_domain<'a>(
    &'a self,
    kind: EdgeKind,
    name: &'a str,
    hostname: &'a str,
  ) -> BoxFut<'a, ()>;

  /// Attach a Worker route pattern (e.g. `example.test/api/*`), returning its remote route id.
  fn attach_route<'a>(
    &'a self,
    name: &'a str,
    pattern: &'a str,
  ) -> BoxFut<'a, String>;

  /// Detach a Worker route pattern. No-op if not bound.
  fn detach_route<'a>(
    &'a self,
    name: &'a str,
    pattern: &'a str,
    remote_id: Option<&'a str>,
  ) -> BoxFut<'a, ()>;

  /// Start a live Workers Tail session (returns WebSocket URL and tail id).
  fn start_worker_tail<'a>(
    &'a self,
    name: &'a str,
    filter: &'a EdgeTailFilter,
  ) -> BoxFut<'a, EdgeTailSession>;

  /// Stop a live Workers Tail session. No-op if already expired or deleted.
  fn stop_worker_tail<'a>(
    &'a self,
    name: &'a str,
    tail_id: &'a str,
  ) -> BoxFut<'a, ()>;

  /// Replace a Worker's Cron Triggers (`[]` clears all triggers).
  fn sync_worker_crons<'a>(
    &'a self,
    name: &'a str,
    crons: &'a [String],
  ) -> BoxFut<'a, ()>;

  /// Query account-wide Workers request usage over `[since_utc, until_utc)` via GraphQL Analytics.
  fn workers_daily_usage<'a>(
    &'a self,
    since_utc: &'a str,
    until_utc: &'a str,
  ) -> BoxFut<'a, EdgeAccountUsage>;

  /// The DNS record a custom hostname needs, when the provider does not
  /// create it with the binding (Pages). `None`: the provider manages it.
  fn domain_dns(
    &self,
    kind: EdgeKind,
    project: &EdgeProject,
  ) -> Option<DnsRecordSpec>;
}

// REGISTRY

/// Credentials of one account. No Debug output of the token.
#[derive(Clone)]
pub struct Credentials {
  pub name: String,
  pub token: String,
  /// Discovered zones the account may use. Empty = any visible zone.
  pub zones: Vec<String>,
}

impl fmt::Debug for Credentials {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Credentials")
      .field("name", &self.name)
      .field("token", &"***")
      .finish()
  }
}

/// What a token can see, so the UI / CLI never asks for ids.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Discovery {
  pub zones: Vec<String>,
  pub warnings: Vec<String>,
}

#[derive(Default)]
pub struct ProviderSet {
  pub compute: Option<gcp::Compute>,
  pub dns: Option<Box<dyn DnsProvider>>,
  pub tunnel: Option<Box<dyn TunnelProvider>>,
  pub edge: Option<Box<dyn EdgeProvider>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactoryCaps {
  pub dns: bool,
  pub tunnel: bool,
  pub edge: bool,
  pub compute: bool,
}

pub struct ProviderFactory {
  pub caps: FactoryCaps,
  pub kind: &'static str,
  pub build: fn(Credentials) -> Result<ProviderSet, ProviderError>,
  /// List the zones a token can access (read only).
  pub discover: fn(String) -> BoxFut<'static, Discovery>,
}

/// Add new vendors here.
pub static REGISTRY: &[ProviderFactory] =
  &[cloudflare::FACTORY, gcp::FACTORY];

pub fn factory(kind: &str) -> Option<&'static ProviderFactory> {
  REGISTRY.iter().find(|f| f.kind == kind)
}

/// Cloudflare Origin CA 支持的证书有效期（天）。
pub const ORIGIN_CERT_VALIDITY_DAYS: &[u32] =
  &[7, 30, 90, 365, 730, 1095, 5475];

/// Cloudflare Origin CA 签发结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginCertResult {
  pub id: String,
  pub certificate: String,
  pub expires_on: Option<String>,
  pub hostnames: Vec<String>,
}

/// 调用 Cloudflare Origin CA 接口签发源站证书。
pub async fn cloudflare_create_origin_cert(
  token: &str,
  origin_ca_key: Option<&str>,
  csr: &str,
  hostnames: &[String],
  requested_validity: u32,
) -> Result<OriginCertResult, ProviderError> {
  cloudflare::create_origin_cert(
    token,
    origin_ca_key,
    csr,
    hostnames,
    requested_validity,
  )
  .await
}

/// Longest-suffix zone match: the zone `hostname` belongs to.
pub fn match_zone<'a>(
  zones: &'a [String],
  hostname: &str,
) -> Option<&'a str> {
  let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
  zones
    .iter()
    .filter(|zone| {
      hostname == **zone || hostname.ends_with(&format!(".{zone}"))
    })
    .max_by_key(|zone| zone.len())
    .map(String::as_str)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn zone_match_is_longest_suffix() {
    let zones =
      vec!["example.com".to_string(), "a.example.com".into()];
    assert_eq!(
      match_zone(&zones, "x.a.example.com"),
      Some("a.example.com")
    );
    assert_eq!(
      match_zone(&zones, "who.example.com"),
      Some("example.com")
    );
    assert_eq!(match_zone(&zones, "xexample.com"), None);
  }

  #[test]
  fn canonical_normalizes() {
    assert_eq!(
      dns_canonical("CNAME", "X.Example.com.", 300, true),
      json!({"type":"CNAME","content":"x.example.com","ttl":1,"proxied":true})
    );
  }
}
