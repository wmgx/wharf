//! 将 `wharf pubsvc add/edit` CLI 参数转换为 `SavePublicServiceRequest`。

use wharf_api_types::{
  ApiError,
  public_service::{
    LlmAdminMode, LlmProviderConfig, PostgresProviderConfig,
    PublicServiceConfig, PublicServiceKind, PublicServiceSource,
    PublicServiceView, RedisProviderConfig, S3AdminMode,
    S3ProviderConfig, SavePublicServiceRequest, SmtpProviderConfig,
    SmtpRelayMode, SmtpTlsMode,
  },
};

use super::args::{AddArgs, EditArgs};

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

fn parse_llm_mode(raw: &str) -> Result<LlmAdminMode, ApiError> {
  match raw {
    "litellm" => Ok(LlmAdminMode::Litellm),
    "one_api" => Ok(LlmAdminMode::OneApi),
    _ => Err(ApiError::invalid(format!(
      "不支持的 LLM 管理模式 {raw}（支持 litellm/one_api）"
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
  let kind = PublicServiceKind::parse(&args.kind).ok_or_else(|| {
    ApiError::invalid(format!(
      "不支持的公共服务类型 {}（支持 smtp、s3、postgres、redis、llm）",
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
  let has_s3_only = args.s3_tls
    || args.region.is_some()
    || args.no_path_style
    || args.bucket_prefix.is_some()
    || args.access_key_secret.is_some()
    || args.secret_key_secret.is_some()
    || args.admin_mode.is_some()
    || args.admin_endpoint.is_some();
  let has_pg_or_redis_shared = args.container.is_some()
    || args.admin_user.is_some()
    || args.admin_password_secret.is_some();
  let has_pg_only = args.admin_db.is_some()
    || args.db_prefix.is_some()
    || args.ssl_mode.is_some();
  let has_redis_only = args.redis_default_db.is_some()
    || args.redis_tls
    || args.acl_rules.is_some();
  let has_llm_only = args.llm_mode.is_some()
    || args.llm_tls
    || args.admin_user_id.is_some()
    || args.default_max_budget.is_some()
    || !args.default_model.is_empty();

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
      if has_s3_only
        || args.endpoint.is_some()
        || args.admin_token_secret.is_some()
        || has_pg_or_redis_shared
        || has_pg_only
        || has_redis_only
        || has_llm_only
      {
        return Err(ApiError::invalid(
          "SMTP 公共服务不能传入 S3/Postgres/Redis/LLM 专属参数",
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
      if has_smtp
        || has_pg_or_redis_shared
        || has_pg_only
        || has_redis_only
        || has_llm_only
      {
        return Err(ApiError::invalid(
          "S3 公共服务不能传入 SMTP/Postgres/Redis/LLM 专属参数",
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
    PublicServiceKind::Postgres => {
      if has_smtp
        || has_s3_only
        || args.endpoint.is_some()
        || args.admin_token_secret.is_some()
        || has_redis_only
        || has_llm_only
      {
        return Err(ApiError::invalid(
          "Postgres 公共服务不能传入 SMTP/S3/Redis/LLM 专属参数",
        ));
      }
      let mut cfg = PostgresProviderConfig {
        container: args.container.clone(),
        admin_password_secret: args.admin_password_secret.clone(),
        ssl_mode: args.ssl_mode.clone(),
        ..PostgresProviderConfig::default()
      };
      if let Some(u) = &args.admin_user {
        cfg.admin_user = u.clone();
      }
      if let Some(db) = &args.admin_db {
        cfg.admin_db = db.clone();
      }
      if let Some(prefix) = &args.db_prefix {
        cfg.db_prefix = prefix.clone();
      }
      PublicServiceConfig::Postgres(cfg)
    }
    PublicServiceKind::Redis => {
      if has_smtp
        || has_s3_only
        || args.endpoint.is_some()
        || args.admin_token_secret.is_some()
        || has_pg_only
        || has_llm_only
      {
        return Err(ApiError::invalid(
          "Redis 公共服务不能传入 SMTP/S3/Postgres/LLM 专属参数",
        ));
      }
      let mut cfg = RedisProviderConfig {
        container: args.container.clone(),
        admin_user: args.admin_user.clone(),
        admin_password_secret: args.admin_password_secret.clone(),
        default_db: args.redis_default_db.unwrap_or(0),
        tls: args.redis_tls,
        ..RedisProviderConfig::default()
      };
      if let Some(rules) = &args.acl_rules {
        cfg.acl_rules = rules.clone();
      }
      PublicServiceConfig::Redis(cfg)
    }
    PublicServiceKind::Llm => {
      if has_smtp
        || has_s3_only
        || has_pg_or_redis_shared
        || has_pg_only
        || has_redis_only
      {
        return Err(ApiError::invalid(
          "LLM 公共服务不能传入 SMTP/S3/Postgres/Redis 专属参数",
        ));
      }
      PublicServiceConfig::Llm(LlmProviderConfig {
        endpoint: args.endpoint.clone(),
        tls: args.llm_tls,
        admin_mode: match args.llm_mode.as_deref() {
          Some(raw) => parse_llm_mode(raw)?,
          None => LlmAdminMode::Litellm,
        },
        admin_token_secret: args
          .admin_token_secret
          .clone()
          .unwrap_or_default(),
        admin_user_id: args.admin_user_id,
        default_max_budget: args.default_max_budget,
        default_models: args.default_model.clone(),
      })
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
      if args.has_s3_only_flags()
        || args.endpoint.is_some()
        || args.admin_token_secret.is_some()
        || args.has_pg_or_redis_shared_flags()
        || args.has_pg_only_flags()
        || args.has_redis_only_flags()
        || args.has_llm_only_flags()
      {
        return Err(ApiError::invalid(
          "当前公共服务类型为 smtp，不能修改其他类型专属参数",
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
      if args.has_smtp_flags()
        || args.has_pg_or_redis_shared_flags()
        || args.has_pg_only_flags()
        || args.has_redis_only_flags()
        || args.has_llm_only_flags()
      {
        return Err(ApiError::invalid(
          "当前公共服务类型为 s3，不能修改其他类型专属参数",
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
    PublicServiceConfig::Postgres(cfg) => {
      if args.has_smtp_flags()
        || args.has_s3_only_flags()
        || args.endpoint.is_some()
        || args.admin_token_secret.is_some()
        || args.has_redis_only_flags()
        || args.has_llm_only_flags()
      {
        return Err(ApiError::invalid(
          "当前公共服务类型为 postgres，不能修改其他类型专属参数",
        ));
      }
      apply_opt_str(&mut cfg.container, args.container);
      if let Some(u) = args.admin_user {
        cfg.admin_user = u;
      }
      if let Some(db) = args.admin_db {
        cfg.admin_db = db;
      }
      apply_opt_str(
        &mut cfg.admin_password_secret,
        args.admin_password_secret,
      );
      if let Some(prefix) = args.db_prefix {
        cfg.db_prefix = prefix;
      }
      apply_opt_str(&mut cfg.ssl_mode, args.ssl_mode);
    }
    PublicServiceConfig::Redis(cfg) => {
      if args.has_smtp_flags()
        || args.has_s3_only_flags()
        || args.endpoint.is_some()
        || args.admin_token_secret.is_some()
        || args.has_pg_only_flags()
        || args.has_llm_only_flags()
      {
        return Err(ApiError::invalid(
          "当前公共服务类型为 redis，不能修改其他类型专属参数",
        ));
      }
      apply_opt_str(&mut cfg.container, args.container);
      apply_opt_str(&mut cfg.admin_user, args.admin_user);
      apply_opt_str(
        &mut cfg.admin_password_secret,
        args.admin_password_secret,
      );
      if let Some(db) = args.redis_default_db {
        cfg.default_db = db;
      }
      if let Some(tls) = args.redis_tls {
        cfg.tls = tls;
      }
      if let Some(rules) = args.acl_rules {
        cfg.acl_rules = rules;
      }
    }
    PublicServiceConfig::Llm(cfg) => {
      if args.has_smtp_flags()
        || args.has_s3_only_flags()
        || args.has_pg_or_redis_shared_flags()
        || args.has_pg_only_flags()
        || args.has_redis_only_flags()
      {
        return Err(ApiError::invalid(
          "当前公共服务类型为 llm，不能修改其他类型专属参数",
        ));
      }
      apply_opt_str(&mut cfg.endpoint, args.endpoint);
      if let Some(tls) = args.llm_tls {
        cfg.tls = tls;
      }
      if let Some(raw) = args.llm_mode.as_deref() {
        cfg.admin_mode = parse_llm_mode(raw)?;
      }
      if let Some(tok) = args.admin_token_secret {
        cfg.admin_token_secret = tok;
      }
      if let Some(uid) = args.admin_user_id {
        cfg.admin_user_id = Some(uid);
      }
      if let Some(b) = args.default_max_budget {
        cfg.default_max_budget = Some(b);
      }
      if !args.default_model.is_empty() {
        cfg.default_models = args.default_model;
      }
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
