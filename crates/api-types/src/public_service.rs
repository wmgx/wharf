//! 公共服务：标记共享提供方、绑定消费应用、生成受控密钥与依赖联动。
//!
//! 公共服务本体（SMTP 中继、MinIO/RustFS/Garage/R2 等）仍按普通 Wharf 服务或外部地址运行，
//! Wharf 只负责登记提供方、为消费应用开账号/桶、写入受限密钥并经标准 Plan 注入环境变量。

mod extended;
mod validate;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::plan::Plan;

pub use extended::{
  LlmAdminMode, LlmProviderConfig, PostgresProviderConfig,
  PublicServiceUsageItem, PublicServiceUsageReport,
  RedisProviderConfig, derive_pg_ident, validate_budget,
  validate_pg_ident, validate_redis_acl_rules,
  validate_redis_key_prefix, validate_redis_user,
};
pub use validate::{
  PUBSVC_SECRET_PREFIX, pubsvc_secret_name, validate_bucket_name,
  validate_env_prefix,
};

fn default_true() -> bool {
  true
}

fn is_true(v: &bool) -> bool {
  *v
}

pub(crate) fn default_s3_region() -> String {
  "us-east-1".into()
}

fn default_s3_bucket_prefix() -> String {
  "wharf-".into()
}

/// 公共服务类型（支持 SMTP、S3、Postgres、Redis 与统一大模型出口 LLM）。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PublicServiceKind {
  Smtp,
  S3,
  Postgres,
  Redis,
  Llm,
}

impl PublicServiceKind {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Smtp => "smtp",
      Self::S3 => "s3",
      Self::Postgres => "postgres",
      Self::Redis => "redis",
      Self::Llm => "llm",
    }
  }

  pub fn parse(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "smtp" => Some(Self::Smtp),
      "s3" => Some(Self::S3),
      "postgres" | "pg" => Some(Self::Postgres),
      "redis" => Some(Self::Redis),
      "llm" => Some(Self::Llm),
      _ => None,
    }
  }

  pub fn has_data_entity(self) -> bool {
    matches!(self, Self::S3 | Self::Postgres | Self::Redis)
  }
}

/// 公共服务提供方来源：已部署的 Wharf 服务或外部托管地址。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PublicServiceSource {
  Service {
    service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<String>,
  },
  External,
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
  #[default]
  Starttls,
  Tls,
  None,
}

impl SmtpTlsMode {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Starttls => "starttls",
      Self::Tls => "tls",
      Self::None => "none",
    }
  }
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SmtpRelayMode {
  /// 复用提供方共享中继或外部账号，为每个应用克隆一份独立受控密钥与发件人。
  #[default]
  Shared,
  /// 每个接入应用单独指定或自动生成应用密码写入受控密钥。
  PerAppSecret,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct SmtpProviderConfig {
  /// 外部提供方必填；服务型提供方留空则通过 `[[@<service>:host]]` 自动解析。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub host: Option<String>,
  /// 外部提供方默认 587；服务型提供方留空则通过 `[[@<service>:port]]` 自动解析。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<u16>,
  #[serde(default)]
  pub tls: SmtpTlsMode,
  /// 按应用自动派生默认发件人 `<service>@<from_domain>`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub from_domain: Option<String>,
  /// 未配置 `from_domain` 时的默认发件人地址。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default_from: Option<String>,
  /// 共享发信账号用户名（非敏感）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub username: Option<String>,
  /// 存放发信密码的 Wharf 普通密钥名（绝不存明文）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub password_secret: Option<String>,
  #[serde(default)]
  pub relay_mode: SmtpRelayMode,
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum S3AdminMode {
  /// 标准 AWS SigV4 HTTP 接口（兼容 MinIO / RustFS / Garage / Cloudflare R2 / AWS S3）。
  #[default]
  Sigv4,
  /// Garage Admin v1 HTTP API：按应用签发独立 Access Key、建桶并授权，删服真吊销。
  Garage,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct S3ProviderConfig {
  /// 外部提供方必填（如 R2/外部 MinIO 地址）；服务型提供方留空则按服务内网地址拼接。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// 仅用于服务型提供方未显式填写 `endpoint` 时选择 `https://`（默认 `http://`）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub tls: bool,
  #[serde(default = "default_s3_region")]
  pub region: String,
  #[serde(default = "default_true", skip_serializing_if = "is_true")]
  pub path_style: bool,
  #[serde(default = "default_s3_bucket_prefix")]
  pub bucket_prefix: String,
  /// 提供方管理员 Access Key 对应的 Wharf 密钥名（`sigv4` 模式必填；`garage` 模式可选，仅清空删桶时使用）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub access_key_secret: Option<String>,
  /// 提供方管理员 Secret Key 对应的 Wharf 密钥名（`sigv4` 模式必填）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret_key_secret: Option<String>,
  #[serde(default)]
  pub admin_mode: S3AdminMode,
  /// Garage Admin API 地址（`admin_mode = garage` 时必填，如 `http://100.64.0.10:3903`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub admin_endpoint: Option<String>,
  /// Garage Admin Bearer Token 对应的 Wharf 密钥名（`admin_mode = garage` 时必填）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub admin_token_secret: Option<String>,
}

impl Default for S3ProviderConfig {
  fn default() -> Self {
    Self {
      endpoint: None,
      tls: false,
      region: default_s3_region(),
      path_style: true,
      bucket_prefix: default_s3_bucket_prefix(),
      access_key_secret: None,
      secret_key_secret: None,
      admin_mode: S3AdminMode::Sigv4,
      admin_endpoint: None,
      admin_token_secret: None,
    }
  }
}

/// 公共服务类型专属配置。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PublicServiceConfig {
  Smtp(SmtpProviderConfig),
  S3(S3ProviderConfig),
  Postgres(PostgresProviderConfig),
  Redis(RedisProviderConfig),
  Llm(LlmProviderConfig),
}

impl PublicServiceConfig {
  pub fn kind(&self) -> PublicServiceKind {
    match self {
      Self::Smtp(_) => PublicServiceKind::Smtp,
      Self::S3(_) => PublicServiceKind::S3,
      Self::Postgres(_) => PublicServiceKind::Postgres,
      Self::Redis(_) => PublicServiceKind::Redis,
      Self::Llm(_) => PublicServiceKind::Llm,
    }
  }

  /// 返回该提供方引用的全部 Wharf 普通密钥名（去重保序）。
  pub fn secret_refs(&self) -> Vec<&str> {
    let candidates: [Option<&str>; 3] = match self {
      Self::Smtp(c) => [c.password_secret.as_deref(), None, None],
      Self::S3(c) => [
        c.access_key_secret.as_deref(),
        c.secret_key_secret.as_deref(),
        c.admin_token_secret.as_deref(),
      ],
      Self::Postgres(c) => {
        [c.admin_password_secret.as_deref(), None, None]
      }
      Self::Redis(c) => {
        [c.admin_password_secret.as_deref(), None, None]
      }
      Self::Llm(c) => {
        [Some(c.admin_token_secret.as_str()), None, None]
      }
    };
    let mut out = Vec::new();
    for name in candidates.into_iter().flatten() {
      if !name.is_empty() && !out.contains(&name) {
        out.push(name);
      }
    }
    out
  }
}

/// 登记或更新公共服务提供方的请求体。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct SavePublicServiceRequest {
  pub name: String,
  pub source: PublicServiceSource,
  pub config: PublicServiceConfig,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
  #[serde(default)]
  pub dry_run: bool,
}

/// 公共服务列表摘要。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PublicServiceSummary {
  pub name: String,
  pub kind: PublicServiceKind,
  pub source: PublicServiceSource,
  pub binding_count: usize,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// 公共服务绑定详情（面向 CLI / API）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PublicServiceBindingView {
  pub id: String,
  pub provider: String,
  pub service: String,
  pub kind: PublicServiceKind,
  /// 已分配的外部实体标识（如 S3 桶名、SMTP 发件人）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub resource: Option<String>,
  /// 凭据发放模式：`shared_copy` / `dedicated` / `provisioned_key` / `no_auth`。
  pub credential_mode: String,
  /// 该绑定托管并绑定 `secret_allowed_services` 的 `PUBSVC_*` 密钥名。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub secrets: Vec<String>,
  /// 注入到消费服务的环境变量名列表（不含明文值）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub env_keys: Vec<String>,
  /// 注入到消费服务的环境变量模板（值已脱敏，密钥部分为 `[[PUBSVC_...]]`）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub env_vars: BTreeMap<String, String>,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// 公共服务详情响应。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PublicServiceView {
  pub name: String,
  pub kind: PublicServiceKind,
  pub source: PublicServiceSource,
  pub config: PublicServiceConfig,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub bindings: Vec<PublicServiceBindingView>,
  #[serde(default)]
  pub dry_run: bool,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// 将消费服务绑定到公共服务的请求体。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct BindPublicServiceRequest {
  pub service: String,
  /// 自定义注入环境变量前缀（SMTP 默认 `SMTP_`，S3 默认 `S3_`，Redis 默认 `REDIS_`，LLM 默认 `OPENAI_`，Postgres 默认无前缀）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub env_prefix: Option<String>,
  /// SMTP 发件人覆盖（默认 `<service>@<from_domain>` 或 `default_from`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub from: Option<String>,
  /// SMTP 用户名覆盖。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub username: Option<String>,
  /// SMTP `per_app_secret` 模式下指定来源普通密钥名（省略则自动生成随机密码）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub password_secret: Option<String>,
  /// S3 桶名覆盖（默认 `<bucket_prefix><service>`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bucket: Option<String>,
  /// S3 `sigv4` 模式下可选指定该应用独立 Access Key 密钥名（与 `secret_key_secret` 成对提供）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub access_key_secret: Option<String>,
  /// S3 `sigv4` 模式下可选指定该应用独立 Secret Key 密钥名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret_key_secret: Option<String>,
  /// Postgres 库名覆盖（默认 `<db_prefix><service>`，转下划线）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub database: Option<String>,
  /// Postgres 角色名覆盖（默认与库名一致）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub db_user: Option<String>,
  /// Redis 键前缀覆盖（默认 `<service>:`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub key_prefix: Option<String>,
  /// Redis 逻辑库编号覆盖（`0..=15`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub redis_db: Option<u8>,
  /// LLM 虚拟 key 预算上限覆盖（美元）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_budget: Option<f64>,
  /// LLM 虚拟 key 允许的模型白名单覆盖。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub models: Vec<String>,
  /// LLM 注入到 `{prefix}MODEL` 的默认模型名（可选）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub model: Option<String>,
  /// 消费服务已有同名环境变量时允许覆盖。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub overwrite_env: bool,
  /// 仅预览将创建的密钥与注入环境变量，不调远端、不写库。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub dry_run: bool,
  /// 计划备注（同步写入生成的 Plan）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

/// 绑定公共服务的响应体（含绑定信息与生成的标准部署计划）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BindPublicServiceResult {
  pub binding: PublicServiceBindingView,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub plan: Option<Plan>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default)]
  pub dry_run: bool,
}

/// 解除消费服务与公共服务绑定的请求体。
#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct UnbindPublicServiceRequest {
  pub service: String,
  /// 连同 S3 存储桶等持久化数据实体一并清空删除（默认保留，开启后强制 --confirm）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub purge_public_data: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}
