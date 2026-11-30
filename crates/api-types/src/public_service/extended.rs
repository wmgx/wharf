//! 公共服务扩展类型：Postgres、Redis、统一大模型调用出口（LLM）配置与用量视图。

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ApiError, validate_name};

use super::{PublicServiceKind, validate::check_http_url};

pub(crate) fn default_pg_admin_user() -> String {
  "postgres".into()
}

pub(crate) fn default_pg_admin_db() -> String {
  "postgres".into()
}

pub(crate) fn default_pg_prefix() -> String {
  "wharf_".into()
}

pub(crate) fn default_redis_acl_rules() -> String {
  "+@all -@dangerous".into()
}

fn is_zero_u8(v: &u8) -> bool {
  *v == 0
}

/// 共享 Postgres 实例提供方配置（通过 `ServiceExec` 在容器内建角色/建库，仅支持 Wharf 服务型提供方）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PostgresProviderConfig {
  /// Compose 多容器服务中的数据库子容器名（单容器服务留空自动选择）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  /// 容器内 `psql -U` 使用的管理员角色名（默认 `postgres`）。
  #[serde(default = "default_pg_admin_user")]
  pub admin_user: String,
  /// 容器内 `psql -d` 连接的维护库名（默认 `postgres`）。
  #[serde(default = "default_pg_admin_db")]
  pub admin_db: String,
  /// 可选管理员密码对应的 Wharf 普通密钥名（通过容器内 `PGPASSWORD` 传入）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub admin_password_secret: Option<String>,
  /// 为消费应用自动建库/建角色的前缀（默认 `wharf_`）。
  #[serde(default = "default_pg_prefix")]
  pub db_prefix: String,
  /// 注入 `DATABASE_URL` 时附加的 `sslmode`（`disable` / `prefer` / `require`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ssl_mode: Option<String>,
}

impl Default for PostgresProviderConfig {
  fn default() -> Self {
    Self {
      container: None,
      admin_user: default_pg_admin_user(),
      admin_db: default_pg_admin_db(),
      admin_password_secret: None,
      db_prefix: default_pg_prefix(),
      ssl_mode: None,
    }
  }
}

/// 共享 Redis 实例提供方配置（通过 `ServiceExec` 在容器内管理 Redis 6+ ACL 用户与键前缀隔离）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RedisProviderConfig {
  /// Compose 多容器服务中的 Redis 子容器名（单容器服务留空自动选择）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  /// 管理员用户名（省略时默认 `default`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub admin_user: Option<String>,
  /// 管理员密码对应的 Wharf 普通密钥名（通过 `REDISCLI_AUTH` 传入）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub admin_password_secret: Option<String>,
  /// 默认逻辑库编号（`0..=15`，默认 `0`）。
  #[serde(default, skip_serializing_if = "is_zero_u8")]
  pub default_db: u8,
  /// 注入 `REDIS_URL` 时是否使用 `rediss://`（默认 `false`）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub tls: bool,
  /// 为消费应用授予的 Redis ACL 命令规则（默认 `+@all -@dangerous`）。
  #[serde(default = "default_redis_acl_rules")]
  pub acl_rules: String,
}

impl Default for RedisProviderConfig {
  fn default() -> Self {
    Self {
      container: None,
      admin_user: None,
      admin_password_secret: None,
      default_db: 0,
      tls: false,
      acl_rules: default_redis_acl_rules(),
    }
  }
}

/// 统一大模型调用出口的管理接口模式。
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
pub enum LlmAdminMode {
  /// LiteLLM Proxy 管理 API（`/key/generate`、`/key/delete`、`/key/info`）。
  #[default]
  Litellm,
  /// one-api / New API 管理 API（`/api/token/`、`/api/token/search`、`/api/token/{id}`）。
  OneApi,
}

impl LlmAdminMode {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Litellm => "litellm",
      Self::OneApi => "one_api",
    }
  }
}

/// 统一大模型调用出口提供方配置（LiteLLM / one-api，作为普通服务或外部地址登记）。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct LlmProviderConfig {
  /// 外部提供方必填；服务型提供方留空则自动拼接 `http(s)://[[@<service>.<port>]]`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub endpoint: Option<String>,
  /// 服务型提供方未显式填写 `endpoint` 时是否使用 `https://`（默认 `false`）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub tls: bool,
  #[serde(default)]
  pub admin_mode: LlmAdminMode,
  /// 存放 LiteLLM Master Key 或 one-api 系统访问令牌的 Wharf 普通密钥名（必填）。
  pub admin_token_secret: String,
  /// one-api / New API 请求头 `New-Api-User` 对应的管理员用户 ID（默认 `1`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub admin_user_id: Option<u64>,
  /// 每个消费应用默认预算上限（美元，可选）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default_max_budget: Option<f64>,
  /// 默认允许消费应用调用的模型白名单（留空表示不限制）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub default_models: Vec<String>,
}

/// 单个公共服务绑定的用量统计项。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PublicServiceUsageItem {
  pub provider: String,
  pub service: String,
  pub kind: PublicServiceKind,
  /// 已分配实体标识（库名 / 键前缀 / 桶名 / 虚拟 key 别名）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub resource: Option<String>,
  pub collected_at: DateTime<Utc>,
  /// 是否来自本地缓存表而非本次实时采集。
  #[serde(default)]
  pub cached: bool,
  /// 占用字节数（Postgres 库大小、S3 桶总字节、Redis 实例内存）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bytes: Option<u64>,
  /// 对象/键/表数量（S3 对象数、Redis 前缀键数、Postgres 用户表数）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub objects: Option<u64>,
  /// 当前活跃连接数（Postgres 该库连接数、Redis 客户端连接数）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub connections: Option<u64>,
  /// 调用次数（LLM 虚拟 key 请求数，若上游返回）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub requests: Option<u64>,
  /// 累计花费（美元，LLM 虚拟 key）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub spend_usd: Option<f64>,
  /// 预算上限（美元，LLM 虚拟 key）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub budget_usd: Option<f64>,
  /// 补充说明（如分批扫描截断提示、SMTP 无用量采集说明）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  /// 单条采集失败原因（不影响同一响应中其他绑定项返回）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

/// 公共服务用量汇总响应。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PublicServiceUsageReport {
  pub items: Vec<PublicServiceUsageItem>,
  pub collected_at: DateTime<Utc>,
  /// 本次实时采集是否已写入本地缓存表（控制面冻结或 `--cached` 时为 `false`）。
  #[serde(default)]
  pub cache_updated: bool,
}

/// 校验 PostgreSQL 标识符（库名/角色名：`^[a-z_][a-z0-9_]{0,62}$`）。
pub fn validate_pg_ident(
  label: &str,
  raw: &str,
) -> Result<String, ApiError> {
  let ident = raw.trim().to_ascii_lowercase();
  let ok = (1..=63).contains(&ident.len())
    && ident
      .as_bytes()
      .first()
      .is_some_and(|b| b.is_ascii_lowercase() || *b == b'_')
    && ident.bytes().all(|b| {
      b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
    });
  if ok {
    Ok(ident)
  } else {
    Err(
      ApiError::invalid(format!("{label} '{raw}' 不合法"))
        .with_hint(
          "须以小写字母或下划线开头，仅含小写字母、数字和下划线，最长 63 字符",
        ),
    )
  }
}

/// 根据前缀与服务名生成合法且 ≤ 63 字符的 Postgres 标识符（超长时附加 8 位哈希）。
pub fn derive_pg_ident(prefix: &str, service: &str) -> String {
  let mut raw = format!(
    "{}{}",
    prefix.to_ascii_lowercase().replace('-', "_"),
    service.to_ascii_lowercase().replace('-', "_")
  );
  if raw
    .as_bytes()
    .first()
    .is_none_or(|b| !(b.is_ascii_lowercase() || *b == b'_'))
  {
    raw.insert_str(0, "w_");
  }
  if raw.len() <= 63 {
    return raw;
  }
  let mut hasher = Sha256::new();
  hasher.update(prefix.as_bytes());
  hasher.update(b"\0");
  hasher.update(service.as_bytes());
  let digest = hex::encode(hasher.finalize());
  let hash8 = &digest[..8];
  let head = raw[..54].trim_end_matches('_');
  format!("{head}_{hash8}")
}

/// 校验 Redis ACL 用户名（1～64 字符，仅字母/数字/下划线/短横线）。
pub fn validate_redis_user(raw: &str) -> Result<String, ApiError> {
  let user = raw.trim();
  let ok = (1..=64).contains(&user.len())
    && user
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
  if ok {
    Ok(user.to_string())
  } else {
    Err(
      ApiError::invalid(format!("Redis ACL 用户名 '{raw}' 不合法"))
        .with_hint("仅支持 1～64 个字母、数字、下划线或连字符"),
    )
  }
}

/// 校验 Redis 键前缀（1～64 字符，禁止空白、通配符 `*`/`?`/`[`/`]`、引号与控制字符）。
pub fn validate_redis_key_prefix(
  raw: &str,
) -> Result<String, ApiError> {
  let prefix = raw.trim();
  let ok = (1..=64).contains(&prefix.len())
    && prefix.bytes().all(|b| {
      b.is_ascii_alphanumeric()
        || matches!(b, b'_' | b'-' | b':' | b'.' | b'/')
    });
  if ok {
    Ok(prefix.to_string())
  } else {
    Err(
      ApiError::invalid(format!("Redis 键前缀 '{raw}' 不合法"))
        .with_hint("仅支持 1～64 个字母、数字及 _ - : . /"),
    )
  }
}

/// 校验 Redis ACL 命令规则串（仅允许安全词法项，如 `+@all -@dangerous`）。
pub fn validate_redis_acl_rules(
  raw: &str,
) -> Result<String, ApiError> {
  let trimmed = raw.trim();
  let tokens: Vec<&str> = trimmed.split_whitespace().collect();
  let ok = !tokens.is_empty()
    && tokens.len() <= 32
    && tokens.iter().all(|tok| {
      (tok.starts_with('+') || tok.starts_with('-'))
        && tok.len() >= 2
        && tok[1..].bytes().all(|b| {
          b.is_ascii_alphanumeric()
            || matches!(b, b'@' | b'_' | b'|' | b':')
        })
    });
  if ok {
    Ok(tokens.join(" "))
  } else {
    Err(
      ApiError::invalid(format!("Redis ACL 规则 '{raw}' 不合法"))
        .with_hint("示例：+@all -@dangerous（每项以 + 或 - 开头）"),
    )
  }
}

/// 校验非负有限美元预算。
pub fn validate_budget(
  field: &str,
  value: f64,
) -> Result<f64, ApiError> {
  if !(0.0..=1_000_000.0).contains(&value) {
    return Err(ApiError::invalid(format!(
      "{field} 须为 0 到 1000000 之间的有限数值"
    )));
  }
  Ok(value)
}

pub(super) fn validate_postgres_config(
  cfg: &mut PostgresProviderConfig,
  is_external: bool,
) -> Result<(), ApiError> {
  if is_external {
    return Err(
      ApiError::invalid(
        "共享 Postgres 公共服务仅支持 Wharf 服务型提供方（--service）",
      )
      .with_hint(
        "请先按普通 Wharf 服务部署 Postgres，再用 --service <服务名> 登记为公共服务",
      ),
    );
  }
  if let Some(c) = &cfg.container {
    let trimmed = c.trim();
    cfg.container = if trimmed.is_empty() {
      None
    } else {
      validate_name("容器", trimmed)?;
      Some(trimmed.to_string())
    };
  }
  if cfg.admin_user.trim().is_empty() {
    cfg.admin_user = default_pg_admin_user();
  } else {
    cfg.admin_user =
      validate_pg_ident("Postgres 管理员角色", &cfg.admin_user)?;
  }
  if cfg.admin_db.trim().is_empty() {
    cfg.admin_db = default_pg_admin_db();
  } else {
    cfg.admin_db =
      validate_pg_ident("Postgres 维护库", &cfg.admin_db)?;
  }
  if let Some(s) = &cfg.admin_password_secret {
    let trimmed = s.trim();
    cfg.admin_password_secret =
      (!trimmed.is_empty()).then(|| trimmed.to_string());
  }
  cfg.db_prefix =
    cfg.db_prefix.trim().to_ascii_lowercase().replace('-', "_");
  if !cfg.db_prefix.is_empty() {
    if cfg.db_prefix.len() > 24 {
      return Err(ApiError::invalid("Postgres 库前缀最长 24 字符"));
    }
    validate_pg_ident("Postgres 库前缀", &cfg.db_prefix)?;
  }
  if let Some(mode) = &cfg.ssl_mode {
    let trimmed = mode.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
      cfg.ssl_mode = None;
    } else if matches!(
      trimmed.as_str(),
      "disable"
        | "allow"
        | "prefer"
        | "require"
        | "verify-ca"
        | "verify-full"
    ) {
      cfg.ssl_mode = Some(trimmed);
    } else {
      return Err(ApiError::invalid(format!(
        "不支持的 Postgres sslmode '{trimmed}'（支持 disable/prefer/require/verify-ca/verify-full）"
      )));
    }
  }
  Ok(())
}

pub(super) fn validate_redis_config(
  cfg: &mut RedisProviderConfig,
  is_external: bool,
) -> Result<(), ApiError> {
  if is_external {
    return Err(
      ApiError::invalid(
        "共享 Redis 公共服务仅支持 Wharf 服务型提供方（--service）",
      )
      .with_hint(
        "请先按普通 Wharf 服务部署 Redis，再用 --service <服务名> 登记为公共服务",
      ),
    );
  }
  if let Some(c) = &cfg.container {
    let trimmed = c.trim();
    cfg.container = if trimmed.is_empty() {
      None
    } else {
      validate_name("容器", trimmed)?;
      Some(trimmed.to_string())
    };
  }
  if let Some(u) = &cfg.admin_user {
    let trimmed = u.trim();
    cfg.admin_user = if trimmed.is_empty() {
      None
    } else {
      Some(validate_redis_user(trimmed)?)
    };
  }
  if let Some(s) = &cfg.admin_password_secret {
    let trimmed = s.trim();
    cfg.admin_password_secret =
      (!trimmed.is_empty()).then(|| trimmed.to_string());
  }
  if cfg.default_db > 15 {
    return Err(ApiError::invalid(
      "Redis 默认库编号须在 0 到 15 之间",
    ));
  }
  if cfg.acl_rules.trim().is_empty() {
    cfg.acl_rules = default_redis_acl_rules();
  } else {
    cfg.acl_rules = validate_redis_acl_rules(&cfg.acl_rules)?;
  }
  Ok(())
}

pub(super) fn validate_llm_config(
  cfg: &mut LlmProviderConfig,
  is_external: bool,
) -> Result<(), ApiError> {
  if let Some(ep) = &cfg.endpoint {
    let trimmed = ep.trim();
    cfg.endpoint = if trimmed.is_empty() {
      None
    } else {
      Some(check_http_url("LLM endpoint", trimmed)?)
    };
  }
  if is_external && cfg.endpoint.is_none() {
    return Err(ApiError::invalid(
      "外部 LLM 提供方必须填写 endpoint",
    ));
  }
  cfg.admin_token_secret = cfg.admin_token_secret.trim().to_string();
  if cfg.admin_token_secret.is_empty() {
    return Err(
      ApiError::invalid("LLM 提供方必须指定 admin_token_secret")
        .with_hint(
          "先用 wharf secret set 存入 LiteLLM Master Key 或 one-api 访问令牌，再通过 --admin-token-secret 关联",
        ),
    );
  }
  if let Some(budget) = cfg.default_max_budget {
    cfg.default_max_budget =
      Some(validate_budget("LLM 默认预算上限", budget)?);
  }
  let mut clean_models = Vec::new();
  for m in &cfg.default_models {
    let trimmed = m.trim();
    if trimmed.is_empty() {
      continue;
    }
    if trimmed.len() > 128 || trimmed.contains(['\n', '\r', '\0']) {
      return Err(ApiError::invalid(format!(
        "LLM 模型名 '{trimmed}' 不合法"
      )));
    }
    if !clean_models.iter().any(|x| x == trimmed) {
      clean_models.push(trimmed.to_string());
    }
  }
  cfg.default_models = clean_models;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::super::*;

  #[test]
  fn extended_public_service_validation_rules() {
    assert_eq!(
      validate_pg_ident("库名", "wharf_blog").unwrap(),
      "wharf_blog"
    );
    assert!(validate_pg_ident("库名", "1bad").is_err());
    assert!(validate_pg_ident("库名", "bad;drop").is_err());
    let long_pg = derive_pg_ident("wharf_", &"a".repeat(60));
    assert!(long_pg.len() <= 63);
    assert!(validate_pg_ident("库名", &long_pg).is_ok());

    assert!(validate_redis_user("wharf_blog").is_ok());
    assert!(validate_redis_user("bad user").is_err());
    assert!(validate_redis_key_prefix("blog:").is_ok());
    assert!(validate_redis_key_prefix("blog:*").is_err());
    assert!(validate_redis_acl_rules("+@all -@dangerous").is_ok());
    assert!(validate_redis_acl_rules("FLUSHALL").is_err());
    assert!(validate_budget("预算", 10.5).is_ok());
    assert!(validate_budget("预算", -1.0).is_err());
    assert!(validate_budget("预算", f64::NAN).is_err());

    let mut ext_pg = SavePublicServiceRequest {
      name: "pg".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::Postgres(
        PostgresProviderConfig::default(),
      ),
      note: String::new(),
      dry_run: false,
    };
    assert!(ext_pg.validate_and_normalize().is_err());

    let mut bad_redis_db = SavePublicServiceRequest {
      name: "redis".into(),
      source: PublicServiceSource::Service {
        service: "redis-svc".into(),
        port: None,
      },
      config: PublicServiceConfig::Redis(RedisProviderConfig {
        default_db: 16,
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    };
    assert!(bad_redis_db.validate_and_normalize().is_err());

    let mut llm_missing_token = SavePublicServiceRequest {
      name: "llm".into(),
      source: PublicServiceSource::Service {
        service: "litellm".into(),
        port: None,
      },
      config: PublicServiceConfig::Llm(LlmProviderConfig::default()),
      note: String::new(),
      dry_run: false,
    };
    assert!(llm_missing_token.validate_and_normalize().is_err());

    let mut ext_llm_missing_ep = SavePublicServiceRequest {
      name: "llm".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::Llm(LlmProviderConfig {
        admin_token_secret: "LITELLM_MASTER".into(),
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    };
    assert!(ext_llm_missing_ep.validate_and_normalize().is_err());
  }
}
