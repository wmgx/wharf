//! `wharf pubsvc` 子命令参数定义。

use clap::{Args, Subcommand};

use crate::ApplyFlags;

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum PubSvcCmd {
  /// 列出已登记的公共服务提供方。
  #[command(visible_alias = "ls")]
  List {
    /// 按类型筛选：smtp、s3、postgres、redis 或 llm。
    #[arg(long, value_parser = ["smtp", "s3", "postgres", "redis", "llm"])]
    kind: Option<String>,
  },
  /// 查看单个公共服务提供方的配置及已绑定应用。
  Show {
    /// 公共服务名。
    name: String,
  },
  /// 登记一个公共服务提供方（Wharf 服务或外部地址）。
  Add(Box<AddArgs>),
  /// 查看或更新公共服务提供方配置（不传修改参数时只读查看当前配置）。
  Edit(Box<EditArgs>),
  /// 删除公共服务提供方（要求已解除全部应用绑定）。
  Rm {
    /// 公共服务名。
    name: String,
    /// 仅校验并预览，不写入数据库。
    #[arg(long)]
    dry_run: bool,
  },
  /// 列出公共服务与应用之间的绑定关系。
  Bindings {
    /// 只看某个公共服务提供方。
    #[arg(long)]
    provider: Option<String>,
    /// 只看某个消费服务。
    #[arg(long)]
    service: Option<String>,
  },
  /// 查看公共服务用量（Postgres 库大小、Redis 键数/内存、S3 桶占用、LLM 花费与预算）。
  Usage {
    /// 可选指定单个公共服务提供方名；省略时汇总全部已绑定公共服务。
    provider: Option<String>,
    /// 只看某个消费服务的公共服务用量。
    #[arg(long)]
    service: Option<String>,
    /// 仅读取本地缓存表，不向远端提供方实时采集（纯只读）。
    #[arg(long)]
    cached: bool,
  },
  /// 将消费服务绑定到公共服务：创建独立受控密钥（及账号/库/桶/虚拟 key）并生成注入计划。
  Bind(Box<BindArgs>),
  /// 解除消费服务与公共服务的绑定：生成移除环境变量与回收账号/密钥的标准计划。
  Unbind {
    /// 公共服务名。
    provider: String,
    /// 消费服务名。
    service: String,
    /// 连同 S3 存储桶、Postgres 数据库或 Redis 键数据一并清空删除（默认保留，开启后需 --confirm）。
    #[arg(long)]
    purge_public_data: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Args)]
pub struct AddArgs {
  /// 公共服务名（小写字母、数字和短横线，最长 48 字符）。
  pub name: String,
  /// 公共服务类型：smtp、s3、postgres、redis 或 llm。
  #[arg(long, value_parser = ["smtp", "s3", "postgres", "redis", "llm"])]
  pub kind: String,
  /// 提供方对应的 Wharf 服务名（与 --external 二选一）。
  #[arg(
    long,
    required_unless_present = "external",
    conflicts_with = "external"
  )]
  pub service: Option<String>,
  /// 外部托管服务（非 Wharf 管理容器；Postgres/Redis 不支持）。
  #[arg(long, required_unless_present = "service")]
  pub external: bool,
  /// 服务型提供方的端口名（多端口服务必填）。
  #[arg(long, requires = "service")]
  pub port: Option<String>,
  /// Compose 多容器提供方中的数据库/Redis 子容器名。
  #[arg(long)]
  pub container: Option<String>,
  /// SMTP 服务器地址（外部提供方必填；服务型留空自动生成 [[@service:host]]）。
  #[arg(long)]
  pub host: Option<String>,
  /// SMTP 端口（外部提供方默认 587；服务型留空自动生成 [[@service:port]]）。
  #[arg(long = "smtp-port")]
  pub smtp_port: Option<u16>,
  /// SMTP 加密模式：starttls / tls / none。
  #[arg(long, value_parser = ["starttls", "tls", "none"])]
  pub tls: Option<String>,
  /// SMTP 发件域名（自动为每个应用派生 <service>@<from_domain>）。
  #[arg(long)]
  pub from_domain: Option<String>,
  /// SMTP 默认发件人地址。
  #[arg(long)]
  pub default_from: Option<String>,
  /// SMTP 共享用户名。
  #[arg(long = "user", alias = "username")]
  pub user: Option<String>,
  /// SMTP 密码对应的 Wharf 密钥名（不传明文密码）。
  #[arg(long)]
  pub password_secret: Option<String>,
  /// SMTP 凭据模式：shared / per_app_secret。
  #[arg(long, value_parser = ["shared", "per_app_secret"])]
  pub relay_mode: Option<String>,
  /// S3 或 LLM 端点 URL（外部提供方必填；服务型留空按内网地址拼接）。
  #[arg(long)]
  pub endpoint: Option<String>,
  /// 服务型 S3 未显式指定 --endpoint 时默认使用 https://。
  #[arg(long)]
  pub s3_tls: bool,
  /// S3 Region，默认 us-east-1。
  #[arg(long)]
  pub region: Option<String>,
  /// 关闭 S3 Path-Style（默认开启，兼容 MinIO/RustFS/Garage）。
  #[arg(long)]
  pub no_path_style: bool,
  /// S3 自动建桶前缀，默认 wharf-。
  #[arg(long)]
  pub bucket_prefix: Option<String>,
  /// S3 管理员 Access Key 对应的 Wharf 密钥名。
  #[arg(long)]
  pub access_key_secret: Option<String>,
  /// S3 管理员 Secret Key 对应的 Wharf 密钥名。
  #[arg(long)]
  pub secret_key_secret: Option<String>,
  /// S3 账号管理模式：sigv4（默认）或 garage（Garage Admin v1 独立子账号）。
  #[arg(long, value_parser = ["sigv4", "garage"])]
  pub admin_mode: Option<String>,
  /// Garage Admin API 地址（--admin-mode garage 时必填）。
  #[arg(long)]
  pub admin_endpoint: Option<String>,
  /// Garage Admin Token 或 LLM Master Key / one-api 访问令牌对应的 Wharf 密钥名。
  #[arg(long)]
  pub admin_token_secret: Option<String>,
  /// Postgres 或 Redis 管理员用户名（Postgres 默认 postgres，Redis 默认 default）。
  #[arg(long)]
  pub admin_user: Option<String>,
  /// Postgres 维护库名（默认 postgres）。
  #[arg(long)]
  pub admin_db: Option<String>,
  /// Postgres 或 Redis 管理员密码对应的 Wharf 密钥名。
  #[arg(long)]
  pub admin_password_secret: Option<String>,
  /// Postgres 自动建库/建角色前缀（默认 wharf_）。
  #[arg(long)]
  pub db_prefix: Option<String>,
  /// Postgres 注入 DATABASE_URL 时附加的 sslmode（disable/prefer/require）。
  #[arg(long)]
  pub ssl_mode: Option<String>,
  /// Redis 默认逻辑库编号（0～15，默认 0）。
  #[arg(long)]
  pub redis_default_db: Option<u8>,
  /// Redis 连接使用 rediss://。
  #[arg(long)]
  pub redis_tls: bool,
  /// Redis 消费应用 ACL 命令规则（默认 "+@all -@dangerous"）。
  #[arg(long)]
  pub acl_rules: Option<String>,
  /// LLM 管理接口模式：litellm（默认）或 one_api。
  #[arg(long, value_parser = ["litellm", "one_api"])]
  pub llm_mode: Option<String>,
  /// 服务型 LLM 未显式指定 --endpoint 时默认使用 https://。
  #[arg(long)]
  pub llm_tls: bool,
  /// one-api / New API 的管理员用户 ID（默认 1）。
  #[arg(long)]
  pub admin_user_id: Option<u64>,
  /// LLM 消费应用默认预算上限（美元）。
  #[arg(long)]
  pub default_max_budget: Option<f64>,
  /// LLM 默认允许的模型名（可重复传入）。
  #[arg(long)]
  pub default_model: Vec<String>,
  /// 备注说明。
  #[arg(long)]
  pub note: Option<String>,
  /// 仅校验配置并预览，不写入数据库。
  #[arg(long)]
  pub dry_run: bool,
}

#[derive(Args)]
pub struct EditArgs {
  /// 公共服务名。
  pub name: String,
  /// 切换为指定 Wharf 服务作为提供方。
  #[arg(long, conflicts_with = "external")]
  pub service: Option<String>,
  /// 切换为外部托管提供方。
  #[arg(long)]
  pub external: bool,
  /// 更新服务型提供方的端口名。
  #[arg(long, conflicts_with = "clear_port")]
  pub port: Option<String>,
  /// 清空服务型提供方的端口名设置。
  #[arg(long)]
  pub clear_port: bool,
  /// 更新 Postgres/Redis 子容器名（传空字符串清空）。
  #[arg(long)]
  pub container: Option<String>,
  /// 更新 SMTP 服务器地址（传空字符串清空）。
  #[arg(long)]
  pub host: Option<String>,
  /// 更新 SMTP 端口。
  #[arg(long = "smtp-port")]
  pub smtp_port: Option<u16>,
  /// 更新 SMTP 加密模式：starttls / tls / none。
  #[arg(long, value_parser = ["starttls", "tls", "none"])]
  pub tls: Option<String>,
  /// 更新 SMTP 发件域名（传空字符串清空）。
  #[arg(long)]
  pub from_domain: Option<String>,
  /// 更新 SMTP 默认发件人（传空字符串清空）。
  #[arg(long)]
  pub default_from: Option<String>,
  /// 更新 SMTP 共享用户名（传空字符串清空）。
  #[arg(long = "user", alias = "username")]
  pub user: Option<String>,
  /// 更新 SMTP 密码密钥名（传空字符串清空）。
  #[arg(long)]
  pub password_secret: Option<String>,
  /// 更新 SMTP 凭据模式：shared / per_app_secret。
  #[arg(long, value_parser = ["shared", "per_app_secret"])]
  pub relay_mode: Option<String>,
  /// 更新 S3/LLM 端点 URL（传空字符串清空）。
  #[arg(long)]
  pub endpoint: Option<String>,
  /// 更新服务型 S3 默认是否使用 https://（true/false）。
  #[arg(long)]
  pub s3_tls: Option<bool>,
  /// 更新 S3 Region。
  #[arg(long)]
  pub region: Option<String>,
  /// 更新 S3 是否使用 Path-Style（true/false）。
  #[arg(long)]
  pub path_style: Option<bool>,
  /// 更新 S3 建桶前缀。
  #[arg(long)]
  pub bucket_prefix: Option<String>,
  /// 更新 S3 管理员 Access Key 密钥名（传空字符串清空）。
  #[arg(long)]
  pub access_key_secret: Option<String>,
  /// 更新 S3 管理员 Secret Key 密钥名（传空字符串清空）。
  #[arg(long)]
  pub secret_key_secret: Option<String>,
  /// 更新 S3 管理模式：sigv4 / garage。
  #[arg(long, value_parser = ["sigv4", "garage"])]
  pub admin_mode: Option<String>,
  /// 更新 Garage Admin API 地址（传空字符串清空）。
  #[arg(long)]
  pub admin_endpoint: Option<String>,
  /// 更新 Garage/LLM 管理员 Token 密钥名（传空字符串清空）。
  #[arg(long)]
  pub admin_token_secret: Option<String>,
  /// 更新 Postgres/Redis 管理员用户名。
  #[arg(long)]
  pub admin_user: Option<String>,
  /// 更新 Postgres 维护库名。
  #[arg(long)]
  pub admin_db: Option<String>,
  /// 更新 Postgres/Redis 管理员密码密钥名（传空字符串清空）。
  #[arg(long)]
  pub admin_password_secret: Option<String>,
  /// 更新 Postgres 自动建库前缀。
  #[arg(long)]
  pub db_prefix: Option<String>,
  /// 更新 Postgres sslmode（传空字符串清空）。
  #[arg(long)]
  pub ssl_mode: Option<String>,
  /// 更新 Redis 默认逻辑库编号（0～15）。
  #[arg(long)]
  pub redis_default_db: Option<u8>,
  /// 更新 Redis 是否使用 rediss://（true/false）。
  #[arg(long)]
  pub redis_tls: Option<bool>,
  /// 更新 Redis ACL 命令规则。
  #[arg(long)]
  pub acl_rules: Option<String>,
  /// 更新 LLM 管理模式：litellm / one_api。
  #[arg(long, value_parser = ["litellm", "one_api"])]
  pub llm_mode: Option<String>,
  /// 更新服务型 LLM 默认是否使用 https://（true/false）。
  #[arg(long)]
  pub llm_tls: Option<bool>,
  /// 更新 one-api 管理员用户 ID。
  #[arg(long)]
  pub admin_user_id: Option<u64>,
  /// 更新 LLM 默认预算上限（美元）。
  #[arg(long)]
  pub default_max_budget: Option<f64>,
  /// 替换 LLM 默认允许的模型白名单（可重复传入）。
  #[arg(long)]
  pub default_model: Vec<String>,
  /// 更新备注。
  #[arg(long)]
  pub note: Option<String>,
  /// 仅校验配置并预览，不写入数据库。
  #[arg(long)]
  pub dry_run: bool,
}

impl EditArgs {
  pub(super) fn has_changes(&self) -> bool {
    self.service.is_some()
      || self.external
      || self.port.is_some()
      || self.clear_port
      || self.endpoint.is_some()
      || self.admin_token_secret.is_some()
      || self.has_pg_or_redis_shared_flags()
      || self.has_smtp_flags()
      || self.has_s3_only_flags()
      || self.has_pg_only_flags()
      || self.has_redis_only_flags()
      || self.has_llm_only_flags()
      || self.note.is_some()
  }

  pub(super) fn has_pg_or_redis_shared_flags(&self) -> bool {
    self.container.is_some()
      || self.admin_user.is_some()
      || self.admin_password_secret.is_some()
  }

  pub(super) fn has_smtp_flags(&self) -> bool {
    self.host.is_some()
      || self.smtp_port.is_some()
      || self.tls.is_some()
      || self.from_domain.is_some()
      || self.default_from.is_some()
      || self.user.is_some()
      || self.password_secret.is_some()
      || self.relay_mode.is_some()
  }

  pub(super) fn has_s3_only_flags(&self) -> bool {
    self.s3_tls.is_some()
      || self.region.is_some()
      || self.path_style.is_some()
      || self.bucket_prefix.is_some()
      || self.access_key_secret.is_some()
      || self.secret_key_secret.is_some()
      || self.admin_mode.is_some()
      || self.admin_endpoint.is_some()
  }

  pub(super) fn has_pg_only_flags(&self) -> bool {
    self.admin_db.is_some()
      || self.db_prefix.is_some()
      || self.ssl_mode.is_some()
  }

  pub(super) fn has_redis_only_flags(&self) -> bool {
    self.redis_default_db.is_some()
      || self.redis_tls.is_some()
      || self.acl_rules.is_some()
  }

  pub(super) fn has_llm_only_flags(&self) -> bool {
    self.llm_mode.is_some()
      || self.llm_tls.is_some()
      || self.admin_user_id.is_some()
      || self.default_max_budget.is_some()
      || !self.default_model.is_empty()
  }
}

#[derive(Args)]
pub struct BindArgs {
  /// 公共服务名。
  pub provider: String,
  /// 要接入的消费服务名。
  pub service: String,
  /// 自定义注入环境变量前缀（SMTP 默认 SMTP_，S3 默认 S3_，Redis 默认 REDIS_，LLM 默认 OPENAI_，Postgres 默认无前缀）。
  #[arg(long)]
  pub env_prefix: Option<String>,
  /// SMTP 发件人覆盖（默认 <service>@<from_domain> 或提供方 default_from）。
  #[arg(long)]
  pub from: Option<String>,
  /// SMTP 或 Redis 用户名覆盖。
  #[arg(long = "user", alias = "username")]
  pub user: Option<String>,
  /// SMTP per_app_secret 模式下指定来源密钥名（省略则自动生成随机密码）。
  #[arg(long)]
  pub password_secret: Option<String>,
  /// S3 桶名覆盖（默认 <bucket_prefix><service>）。
  #[arg(long)]
  pub bucket: Option<String>,
  /// S3 sigv4 模式下可选指定该应用独立 Access Key 密钥名（需与 --secret-key-secret 成对提供）。
  #[arg(long)]
  pub access_key_secret: Option<String>,
  /// S3 sigv4 模式下可选指定该应用独立 Secret Key 密钥名。
  #[arg(long)]
  pub secret_key_secret: Option<String>,
  /// Postgres 库名覆盖（默认 <db_prefix><service>）。
  #[arg(long)]
  pub database: Option<String>,
  /// Postgres 角色名覆盖（默认与库名一致）。
  #[arg(long)]
  pub db_user: Option<String>,
  /// Redis 键前缀覆盖（默认 <service>:）。
  #[arg(long)]
  pub key_prefix: Option<String>,
  /// Redis 逻辑库编号覆盖（0～15）。
  #[arg(long)]
  pub redis_db: Option<u8>,
  /// LLM 虚拟 key 预算上限覆盖（美元）。
  #[arg(long)]
  pub max_budget: Option<f64>,
  /// LLM 虚拟 key 允许的模型白名单覆盖（可重复传入）。
  #[arg(long = "allow-model")]
  pub models: Vec<String>,
  /// LLM 注入到 {prefix}MODEL 的默认模型名（可选）。
  #[arg(long)]
  pub model: Option<String>,
  /// 允许覆盖消费服务中已有的同名环境变量。
  #[arg(long)]
  pub overwrite_env: bool,
  /// 仅预览将生成的受控密钥与注入环境变量，不调远端、不写库。
  #[arg(long, conflicts_with = "apply")]
  pub dry_run: bool,
  #[command(flatten)]
  pub apply: ApplyFlags,
}
