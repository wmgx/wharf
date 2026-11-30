//! SMTP 公共服务适配器：为消费应用生成连接配置与受控密钥（不自建邮件服务器本体）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError,
  public_service::{
    BindPublicServiceRequest, PublicServiceSource,
    SmtpProviderConfig, SmtpRelayMode, pubsvc_secret_name,
    validate_env_prefix,
  },
};

use crate::{snapshot::Snapshot, world::ServiceRow};

/// 持久化在 `public_service_bindings.config` 中的 SMTP 绑定元数据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmtpBindingData {
  pub env_prefix: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub from: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub username: Option<String>,
  pub credential_mode: String,
  #[serde(default)]
  pub env_vars: BTreeMap<String, String>,
}

/// 适配器产出的待落盘与待注入计划。
pub struct SmtpPreparedBind {
  pub data: SmtpBindingData,
  /// 待写入 `secrets` 并绑定到消费服务白名单的 `(secret_name, plaintext_value)`。
  pub secrets_to_store: Vec<(String, String)>,
  pub warnings: Vec<String>,
}

fn service_ref_target(
  service: &str,
  explicit_port: Option<&str>,
  row: &ServiceRow,
) -> Result<String, ApiError> {
  if let Some(port) = explicit_port {
    if !row.spec.ports.iter().any(|p| p.name == port) {
      return Err(ApiError::invalid(format!(
        "提供方服务 {service} 没有声明端口 {port}"
      )));
    }
    return Ok(format!("{service}.{port}"));
  }
  match row.spec.ports.as_slice() {
    [only] => Ok(format!("{service}.{}", only.name)),
    [] => Err(ApiError::invalid(format!(
      "提供方服务 {service} 未声明端口，请在公共服务配置中指定 host 与 port"
    ))),
    _ => Err(
      ApiError::invalid(format!(
        "提供方服务 {service} 有多个端口，请指定公共服务使用的端口名"
      ))
      .with_hint("用 --port <端口名> 指定 SMTP 端口"),
    ),
  }
}

fn resolve_host_and_port(
  source: &PublicServiceSource,
  cfg: &SmtpProviderConfig,
  snap: &Snapshot,
) -> Result<(String, String), ApiError> {
  if let (Some(h), Some(p)) = (&cfg.host, cfg.port) {
    return Ok((h.clone(), p.to_string()));
  }
  match source {
    PublicServiceSource::External => {
      let host = cfg.host.clone().ok_or_else(|| {
        ApiError::invalid("外部 SMTP 提供方缺少 host 配置")
      })?;
      let port = cfg.port.unwrap_or(587).to_string();
      Ok((host, port))
    }
    PublicServiceSource::Service { service, port } => {
      let row =
        snap.world.services.get(service).ok_or_else(|| {
          ApiError::invalid(format!(
            "公共服务引用的提供方服务 {service} 不存在"
          ))
        })?;
      let host = match &cfg.host {
        Some(h) => h.clone(),
        None => {
          let target =
            service_ref_target(service, port.as_deref(), row)?;
          format!("[[@{target}:host]]")
        }
      };
      let port_val = match cfg.port {
        Some(p) => p.to_string(),
        None => {
          let target =
            service_ref_target(service, port.as_deref(), row)?;
          format!("[[@{target}:port]]")
        }
      };
      Ok((host, port_val))
    }
  }
}

fn resolve_from(
  cfg: &SmtpProviderConfig,
  req: &BindPublicServiceRequest,
) -> Result<Option<String>, ApiError> {
  if let Some(raw) = &req.from {
    let f = raw.trim();
    if !f.contains('@') || f.contains(['\n', '\r', '\0']) {
      return Err(ApiError::invalid(format!(
        "发件人地址 '{f}' 不合法"
      )));
    }
    return Ok(Some(f.to_string()));
  }
  if let Some(domain) = &cfg.from_domain {
    return Ok(Some(format!("{}@{domain}", req.service)));
  }
  Ok(cfg.default_from.clone())
}

fn random_app_password() -> Result<String, ApiError> {
  let mut bytes = [0u8; 24];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(hex::encode(bytes))
}

/// 校验并构造 SMTP 绑定结果（`dry_run = true` 时不读取或生成密码明文，仅返回密钥名预览）。
pub fn prepare_bind(
  provider: &str,
  source: &PublicServiceSource,
  cfg: &SmtpProviderConfig,
  req: &BindPublicServiceRequest,
  snap: &Snapshot,
  dry_run: bool,
) -> Result<SmtpPreparedBind, ApiError> {
  let prefix = match &req.env_prefix {
    Some(raw) => validate_env_prefix(raw)?,
    None => "SMTP_".into(),
  };
  let (host, port) = resolve_host_and_port(source, cfg, snap)?;
  let from = resolve_from(cfg, req)?;
  let username = req
    .username
    .as_deref()
    .map(str::trim)
    .filter(|u| !u.is_empty())
    .map(str::to_string)
    .or_else(|| cfg.username.clone());

  let pass_secret_name =
    pubsvc_secret_name(provider, &req.service, "SMTP_PASS");
  let mut secrets_to_store = Vec::new();
  let mut warnings = Vec::new();
  let mut has_password = false;

  let credential_mode = match cfg.relay_mode {
    SmtpRelayMode::Shared => {
      if let Some(src_secret) = &cfg.password_secret {
        let value =
          snap.secrets.get(src_secret).ok_or_else(|| {
            ApiError::invalid(format!(
              "SMTP 提供方 {provider} 引用的密钥 {src_secret} 不存在"
            ))
            .with_hint(format!(
              "先用 wharf secret set {src_secret} 写入发信密码"
            ))
          })?;
        has_password = true;
        if !dry_run {
          secrets_to_store
            .push((pass_secret_name.clone(), value.clone()));
        }
        "shared_copy".to_string()
      } else {
        warnings.push(format!(
          "SMTP 提供方 {provider} 未配置 password_secret，按免密码内网中继注入"
        ));
        "no_auth".to_string()
      }
    }
    SmtpRelayMode::PerAppSecret => {
      has_password = true;
      if let Some(src_secret) = &req.password_secret {
        let value =
          snap.secrets.get(src_secret).ok_or_else(|| {
            ApiError::invalid(format!(
              "指定的 SMTP 应用密码密钥 {src_secret} 不存在"
            ))
          })?;
        if !dry_run {
          secrets_to_store
            .push((pass_secret_name.clone(), value.clone()));
        }
      } else if !dry_run {
        secrets_to_store
          .push((pass_secret_name.clone(), random_app_password()?));
        warnings.push(
          "已为该服务生成独立 SMTP 应用密码并写入受控密钥；如中继要求登记账号，请在 SMTP 服务侧同步该凭据".into(),
        );
      }
      "dedicated".to_string()
    }
  };

  let mut env_vars = BTreeMap::new();
  env_vars.insert(format!("{prefix}HOST"), host);
  env_vars.insert(format!("{prefix}PORT"), port);
  if let Some(u) = &username {
    env_vars.insert(format!("{prefix}USER"), u.clone());
  }
  if has_password {
    env_vars.insert(
      format!("{prefix}PASS"),
      format!("[[{pass_secret_name}]]"),
    );
  }
  if let Some(f) = &from {
    env_vars.insert(format!("{prefix}FROM"), f.clone());
  }

  Ok(SmtpPreparedBind {
    data: SmtpBindingData {
      env_prefix: prefix,
      from,
      username,
      credential_mode,
      env_vars,
    },
    secrets_to_store,
    warnings,
  })
}
