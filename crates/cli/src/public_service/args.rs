//! `wharf pubsvc` 子命令参数定义与请求构造。

use clap::{Args, Subcommand};
use wharf_api_types::{
  ApiError,
  public_service::{
    PublicServiceConfig, PublicServiceKind, PublicServiceSource,
    PublicServiceView, S3AdminMode, S3ProviderConfig,
    SavePublicServiceRequest, SmtpProviderConfig, SmtpRelayMode,
    SmtpTlsMode,
  },
};

use crate::ApplyFlags;

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum PubSvcCmd {
  /// 列出已登记的公共服务提供方。
  #[command(visible_alias = "ls")]
  List {
    /// 按类型筛选：smtp 或 s3。
    #[arg(long, value_parser = ["smtp", "s3"])]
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
  /// 将消费服务绑定到公共服务：创建独立受控密钥（及可选 S3 桶/账号）并生成注入计划。
  Bind(Box<BindArgs>),
  /// 解除消费服务与公共服务的绑定：生成移除环境变量与回收账号/密钥的标准计划。
  Unbind {
    /// 公共服务名。
    provider: String,
    /// 消费服务名。
    service: String,
    /// 连同 S3 存储桶等持久化数据一并清空删除（默认保留，开启后需 --confirm）。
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
  /// 公共服务类型：smtp 或 s3。
  #[arg(long, value_parser = ["smtp", "s3"])]
  pub kind: String,
  /// 提供方对应的 Wharf 服务名（与 --external 二选一）。
  #[arg(
    long,
    required_unless_present = "external",
    conflicts_with = "external"
  )]
  pub service: Option<String>,
  /// 外部托管服务（非 Wharf 管理容器）。
  #[arg(long, required_unless_present = "service")]
  pub external: bool,
  /// 服务型提供方的端口名（多端口服务必填）。
  #[arg(long, requires = "service")]
  pub port: Option<String>,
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
  /// S3 端点 URL（外部提供方必填；服务型留空按内网地址拼接）。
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
  /// Garage Admin Bearer Token 对应的 Wharf 密钥名（--admin-mode garage 时必填）。
  #[arg(long)]
  pub admin_token_secret: Option<String>,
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
  /// 更新 S3 端点 URL（传空字符串清空）。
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
  /// 更新 Garage Admin Token 密钥名（传空字符串清空）。
  #[arg(long)]
  pub admin_token_secret: Option<String>,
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
      || self.has_smtp_flags()
      || self.has_s3_flags()
      || self.note.is_some()
  }

  fn has_smtp_flags(&self) -> bool {
    self.host.is_some()
      || self.smtp_port.is_some()
      || self.tls.is_some()
      || self.from_domain.is_some()
      || self.default_from.is_some()
      || self.user.is_some()
      || self.password_secret.is_some()
      || self.relay_mode.is_some()
  }

  fn has_s3_flags(&self) -> bool {
    self.endpoint.is_some()
      || self.s3_tls.is_some()
      || self.region.is_some()
      || self.path_style.is_some()
      || self.bucket_prefix.is_some()
      || self.access_key_secret.is_some()
      || self.secret_key_secret.is_some()
      || self.admin_mode.is_some()
      || self.admin_endpoint.is_some()
      || self.admin_token_secret.is_some()
  }
}

#[derive(Args)]
pub struct BindArgs {
  /// 公共服务名。
  pub provider: String,
  /// 要接入的消费服务名。
  pub service: String,
  /// 自定义注入环境变量前缀（SMTP 默认 SMTP_，S3 默认 S3_）。
  #[arg(long)]
  pub env_prefix: Option<String>,
  /// SMTP 发件人覆盖（默认 <service>@<from_domain> 或提供方 default_from）。
  #[arg(long)]
  pub from: Option<String>,
  /// SMTP 用户名覆盖。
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
  /// 允许覆盖消费服务中已有的同名环境变量。
  #[arg(long)]
  pub overwrite_env: bool,
  /// 仅预览将生成的受控密钥与注入环境变量，不调远端、不写库。
  #[arg(long, conflicts_with = "apply")]
  pub dry_run: bool,
  #[command(flatten)]
  pub apply: ApplyFlags,
}

fn parse_tls(raw: &str) -> Result<SmtpTlsMode, ApiError> {
  match raw {
    "starttls" => Ok(SmtpTlsMode::Starttls),
    "tls" => Ok(SmtpTlsMode::Tls),
    "none" => Ok(SmtpTlsMode::None),
    _ => Err(ApiError::invalid(format!(
      "不支持的 SMTP TLS 模式 {raw}（支持 starttls/tls/none）"
    ))),
  }
}

fn parse_relay_mode(raw: &str) -> Result<SmtpRelayMode, ApiError> {
  match raw {
    "shared" => Ok(SmtpRelayMode::Shared),
    "per_app_secret" => Ok(SmtpRelayMode::PerAppSecret),
    _ => Err(ApiError::invalid(format!(
      "不支持的 SMTP 凭据模式 {raw}（支持 shared/per_app_secret）"
    ))),
  }
}

fn parse_admin_mode(raw: &str) -> Result<S3AdminMode, ApiError> {
  match raw {
    "sigv4" => Ok(S3AdminMode::Sigv4),
    "garage" => Ok(S3AdminMode::Garage),
    _ => Err(ApiError::invalid(format!(
      "不支持的 S3 管理模式 {raw}（支持 sigv4/garage）"
    ))),
  }
}

fn apply_opt_str(slot: &mut Option<String>, value: Option<String>) {
  if let Some(raw) = value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      *slot = None;
    } else {
      *slot = Some(trimmed.to_string());
    }
  }
}

pub(super) fn build_add_request(
  args: &AddArgs,
) -> Result<SavePublicServiceRequest, ApiError> {
  let kind =
    PublicServiceKind::parse(&args.kind).ok_or_else(|| {
      ApiError::invalid(format!(
        "不支持的公共服务类型 {}（支持 smtp、s3）",
        args.kind
      ))
    })?;
  let has_smtp = args.host.is_some()
    || args.smtp_port.is_some()
    || args.tls.is_some()
    || args.from_domain.is_some()
    || args.default_from.is_some()
    || args.user.is_some()
    || args.password_secret.is_some()
    || args.relay_mode.is_some();
  let has_s3 = args.endpoint.is_some()
    || args.s3_tls
    || args.region.is_some()
    || args.no_path_style
    || args.bucket_prefix.is_some()
    || args.access_key_secret.is_some()
    || args.secret_key_secret.is_some()
    || args.admin_mode.is_some()
    || args.admin_endpoint.is_some()
    || args.admin_token_secret.is_some();

  let source = match (&args.service, args.external) {
    (Some(service), false) => PublicServiceSource::Service {
      service: service.clone(),
      port: args.port.clone(),
    },
    (None, true) => PublicServiceSource::External,
    _ => {
      return Err(ApiError::invalid(
        "必须通过 --service <服务名> 或 --external 指定公共服务来源",
      ));
    }
  };

  let config = match kind {
    PublicServiceKind::Smtp => {
      if has_s3 {
        return Err(ApiError::invalid(
          "SMTP 公共服务不能传入 S3 专属参数（--endpoint/--region/--bucket-prefix/--admin-mode 等）",
        ));
      }
      PublicServiceConfig::Smtp(SmtpProviderConfig {
        host: args.host.clone(),
        port: args.smtp_port,
        tls: match args.tls.as_deref() {
          Some(raw) => parse_tls(raw)?,
          None => SmtpTlsMode::Starttls,
        },
        from_domain: args.from_domain.clone(),
        default_from: args.default_from.clone(),
        username: args.user.clone(),
        password_secret: args.password_secret.clone(),
        relay_mode: match args.relay_mode.as_deref() {
          Some(raw) => parse_relay_mode(raw)?,
          None => SmtpRelayMode::Shared,
        },
      })
    }
    PublicServiceKind::S3 => {
      if has_smtp {
        return Err(ApiError::invalid(
          "S3 公共服务不能传入 SMTP 专属参数（--host/--smtp-port/--from-domain/--relay-mode 等）",
        ));
      }
      let mut cfg = S3ProviderConfig {
        endpoint: args.endpoint.clone(),
        tls: args.s3_tls,
        path_style: !args.no_path_style,
        access_key_secret: args.access_key_secret.clone(),
        secret_key_secret: args.secret_key_secret.clone(),
        admin_mode: match args.admin_mode.as_deref() {
          Some(raw) => parse_admin_mode(raw)?,
          None => S3AdminMode::Sigv4,
        },
        admin_endpoint: args.admin_endpoint.clone(),
        admin_token_secret: args.admin_token_secret.clone(),
        ..S3ProviderConfig::default()
      };
      if let Some(region) = &args.region {
        cfg.region = region.clone();
      }
      if let Some(prefix) = &args.bucket_prefix {
        cfg.bucket_prefix = prefix.clone();
      }
      PublicServiceConfig::S3(cfg)
    }
  };

  Ok(SavePublicServiceRequest {
    name: args.name.clone(),
    source,
    config,
    note: args.note.clone().unwrap_or_default(),
    dry_run: args.dry_run,
  })
}

pub(super) fn merge_edit_request(
  current: &PublicServiceView,
  args: EditArgs,
) -> Result<SavePublicServiceRequest, ApiError> {
  let mut source = current.source.clone();
  if args.external {
    source = PublicServiceSource::External;
  } else if let Some(service) = args.service.clone() {
    let port = if args.clear_port {
      None
    } else if let Some(p) = args.port.clone() {
      Some(p)
    } else if let PublicServiceSource::Service {
      service: cur_svc,
      port: cur_port,
    } = &current.source
      && cur_svc == &service
    {
      cur_port.clone()
    } else {
      None
    };
    source = PublicServiceSource::Service { service, port };
  } else if args.port.is_some() || args.clear_port {
    match &mut source {
      PublicServiceSource::Service { port, .. } => {
        *port = if args.clear_port {
          None
        } else {
          args.port.clone()
        };
      }
      PublicServiceSource::External => {
        return Err(ApiError::invalid(
          "外部公共服务不支持 --port / --clear-port",
        ));
      }
    }
  }

  let mut config = current.config.clone();
  match &mut config {
    PublicServiceConfig::Smtp(cfg) => {
      if args.has_s3_flags() {
        return Err(ApiError::invalid(
          "当前公共服务类型为 smtp，不能修改 S3 专属参数",
        ));
      }
      apply_opt_str(&mut cfg.host, args.host);
      if let Some(port) = args.smtp_port {
        cfg.port = Some(port);
      }
      if let Some(raw) = args.tls.as_deref() {
        cfg.tls = parse_tls(raw)?;
      }
      apply_opt_str(&mut cfg.from_domain, args.from_domain);
      apply_opt_str(&mut cfg.default_from, args.default_from);
      apply_opt_str(&mut cfg.username, args.user);
      apply_opt_str(&mut cfg.password_secret, args.password_secret);
      if let Some(raw) = args.relay_mode.as_deref() {
        cfg.relay_mode = parse_relay_mode(raw)?;
      }
    }
    PublicServiceConfig::S3(cfg) => {
      if args.has_smtp_flags() {
        return Err(ApiError::invalid(
          "当前公共服务类型为 s3，不能修改 SMTP 专属参数",
        ));
      }
      apply_opt_str(&mut cfg.endpoint, args.endpoint);
      if let Some(tls) = args.s3_tls {
        cfg.tls = tls;
      }
      if let Some(region) = args.region {
        cfg.region = region;
      }
      if let Some(ps) = args.path_style {
        cfg.path_style = ps;
      }
      if let Some(prefix) = args.bucket_prefix {
        cfg.bucket_prefix = prefix;
      }
      apply_opt_str(
        &mut cfg.access_key_secret,
        args.access_key_secret,
      );
      apply_opt_str(
        &mut cfg.secret_key_secret,
        args.secret_key_secret,
      );
      if let Some(raw) = args.admin_mode.as_deref() {
        cfg.admin_mode = parse_admin_mode(raw)?;
      }
      apply_opt_str(&mut cfg.admin_endpoint, args.admin_endpoint);
      apply_opt_str(
        &mut cfg.admin_token_secret,
        args.admin_token_secret,
      );
    }
  }

  Ok(SavePublicServiceRequest {
    name: current.name.clone(),
    source,
    config,
    note: args.note.unwrap_or_else(|| current.note.clone()),
    dry_run: args.dry_run,
  })
}
