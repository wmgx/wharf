//! 公共服务配置校验、受控密钥命名与桶名/环境变量前缀校验。

use sha2::{Digest, Sha256};

use crate::{
  ApiError, SEALED_NOTE_PREFIX, secret_detect, validate_name,
};

use super::{
  PublicServiceConfig, PublicServiceSource, S3AdminMode,
  SavePublicServiceRequest, default_s3_region,
  extended::{
    validate_llm_config, validate_postgres_config,
    validate_redis_config,
  },
};

pub const PUBSVC_SECRET_PREFIX: &str = "PUBSVC_";
const MAX_NOTE_CHARS: usize = 4000;
const MAX_SECRET_NAME_LEN: usize = 64;

/// 构造合法且 ≤ 64 字符的受控公共服务密钥名（`PUBSVC_<P>_<S>_<FIELD>`）。
pub fn pubsvc_secret_name(
  provider: &str,
  service: &str,
  field: &str,
) -> String {
  let p = provider.to_ascii_uppercase().replace('-', "_");
  let s = service.to_ascii_uppercase().replace('-', "_");
  let f = field.to_ascii_uppercase().replace('-', "_");
  let direct = format!("{PUBSVC_SECRET_PREFIX}{p}_{s}_{f}");
  if direct.len() <= MAX_SECRET_NAME_LEN {
    return direct;
  }
  let mut hasher = Sha256::new();
  hasher.update(provider.as_bytes());
  hasher.update(b"\0");
  hasher.update(service.as_bytes());
  hasher.update(b"\0");
  hasher.update(field.as_bytes());
  let digest = hex::encode(hasher.finalize());
  let hash8 = &digest[..8];
  let fixed = PUBSVC_SECRET_PREFIX.len() + 3 + hash8.len() + f.len();
  let avail = MAX_SECRET_NAME_LEN.saturating_sub(fixed);
  let p_len = (avail / 2).min(p.len());
  let s_len = avail.saturating_sub(p_len).min(s.len());
  let p_part = p[..p_len].trim_end_matches('_');
  let s_part = s[..s_len].trim_end_matches('_');
  format!("{PUBSVC_SECRET_PREFIX}{p_part}_{s_part}_{hash8}_{f}")
}

/// 校验 S3 存储桶名（DNS 兼容：3～63 字符，仅小写字母、数字和单 `-`，首尾非 `-`）。
pub fn validate_bucket_name(bucket: &str) -> Result<(), ApiError> {
  let ok = (3..=63).contains(&bucket.len())
    && bucket.bytes().all(|b| {
      b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
    })
    && !bucket.starts_with('-')
    && !bucket.ends_with('-')
    && !bucket.contains("--");
  if ok {
    Ok(())
  } else {
    Err(
      ApiError::invalid(format!("S3 存储桶名 '{bucket}' 不合法"))
        .with_hint(
          "须为 3 到 63 个字符的小写字母、数字或单连字符，且以字母或数字开头和结尾",
        ),
    )
  }
}

/// 校验环境变量前缀（如 `SMTP_`、`S3_`、`APP_S3_`）。
pub fn validate_env_prefix(raw: &str) -> Result<String, ApiError> {
  let mut prefix = raw.trim().to_ascii_uppercase();
  if prefix.is_empty() {
    return Err(ApiError::invalid("环境变量前缀不能为空"));
  }
  if !prefix.ends_with('_') {
    prefix.push('_');
  }
  let valid = prefix.len() <= 32
    && prefix
      .as_bytes()
      .first()
      .is_some_and(|b| b.is_ascii_uppercase() || *b == b'_')
    && prefix.bytes().all(|b| {
      b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
    });
  if valid {
    Ok(prefix)
  } else {
    Err(
      ApiError::invalid(format!("环境变量前缀 '{raw}' 不合法"))
        .with_hint(
          "只能包含大写字母、数字和下划线，且不超过 32 字符",
        ),
    )
  }
}

pub(super) fn check_http_url(
  field: &str,
  raw: &str,
) -> Result<String, ApiError> {
  let trimmed = raw.trim().trim_end_matches('/');
  let url = reqwest::Url::parse(trimmed).map_err(|_| {
    ApiError::invalid(format!("{field} 不是合法 URL：{trimmed}"))
  })?;
  if !matches!(url.scheme(), "http" | "https")
    || url.host_str().is_none()
  {
    return Err(ApiError::invalid(format!(
      "{field} 须使用 http:// 或 https:// 且包含主机名"
    )));
  }
  if !url.username().is_empty() || url.password().is_some() {
    return Err(
      ApiError::invalid(format!("{field} 不能内嵌账号密码"))
        .with_hint("凭据请通过 Wharf 密钥名参数单独传入"),
    );
  }
  Ok(trimmed.to_string())
}

fn check_no_plaintext(
  field: &str,
  text: &str,
) -> Result<(), ApiError> {
  if text
    .split('\n')
    .any(|line| line.starts_with(SEALED_NOTE_PREFIX))
  {
    return Err(ApiError::invalid(format!(
      "{field} 不能包含加密备忘密文行"
    )));
  }
  if let Some(reason) = secret_detect::detect_secret_value(text) {
    return Err(
      ApiError::invalid(format!(
        "{field} 疑似包含明文密钥（{reason}）"
      ))
      .with_hint(
        "敏感凭据请先用 wharf secret set 保存后再引用密钥名",
      ),
    );
  }
  Ok(())
}

fn check_hostname(
  field: &str,
  raw: &str,
) -> Result<String, ApiError> {
  let host = raw.trim();
  let ok = !host.is_empty()
    && host.len() <= 253
    && host.bytes().all(|b| {
      b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')
    });
  if ok {
    Ok(host.to_string())
  } else {
    Err(ApiError::invalid(format!(
      "{field} 主机地址 '{host}' 不合法"
    )))
  }
}

impl SavePublicServiceRequest {
  /// 校验并规范化公共服务登记请求（不含 DB 存在性校验）。
  pub fn validate_and_normalize(&mut self) -> Result<(), ApiError> {
    self.name = self.name.trim().to_string();
    validate_name("公共服务", &self.name)?;
    self.note = self.note.trim().to_string();
    if self.note.chars().count() > MAX_NOTE_CHARS {
      return Err(ApiError::invalid(format!(
        "公共服务备注最多 {MAX_NOTE_CHARS} 个字"
      )));
    }
    if !self.note.is_empty() {
      check_no_plaintext("公共服务备注", &self.note)?;
    }
    match &mut self.source {
      PublicServiceSource::Service { service, port } => {
        *service = service.trim().to_string();
        validate_name("服务", service)?;
        if let Some(p) = port {
          *p = p.trim().to_string();
          if p.is_empty() {
            *port = None;
          } else {
            validate_name("端口", p)?;
          }
        }
      }
      PublicServiceSource::External => {}
    }
    let is_external =
      matches!(self.source, PublicServiceSource::External);
    match &mut self.config {
      PublicServiceConfig::Smtp(cfg) => {
        if let Some(host) = &cfg.host {
          let trimmed = host.trim();
          cfg.host = if trimmed.is_empty() {
            None
          } else {
            Some(check_hostname("SMTP host", trimmed)?)
          };
        }
        if is_external && cfg.host.is_none() {
          return Err(
            ApiError::invalid("外部 SMTP 公共服务必须指定 host")
              .with_hint("例如 --host smtp.example.com --port 587"),
          );
        }
        if cfg.port == Some(0) {
          return Err(ApiError::invalid("SMTP 端口不能为 0"));
        }
        if let Some(domain) = &cfg.from_domain {
          let d = domain
            .trim()
            .trim_start_matches('@')
            .to_ascii_lowercase();
          if d.is_empty() {
            cfg.from_domain = None;
          } else if !d.contains('.')
            || d.bytes().any(|b| {
              !(b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-'))
            })
          {
            return Err(ApiError::invalid(format!(
              "SMTP 发件域名 '{d}' 不合法"
            )));
          } else {
            cfg.from_domain = Some(d);
          }
        }
        if let Some(from) = &cfg.default_from {
          let f = from.trim();
          if f.is_empty() {
            cfg.default_from = None;
          } else if !f.contains('@') || f.contains(['\n', '\r', '\0'])
          {
            return Err(ApiError::invalid(format!(
              "SMTP 默认发件人 '{f}' 不合法"
            )));
          } else {
            cfg.default_from = Some(f.to_string());
          }
        }
        if let Some(user) = &cfg.username {
          let u = user.trim();
          if u.is_empty() {
            cfg.username = None;
          } else {
            check_no_plaintext("SMTP username", u)?;
            cfg.username = Some(u.to_string());
          }
        }
        if let Some(sec) = &cfg.password_secret {
          let s = sec.trim();
          cfg.password_secret =
            (!s.is_empty()).then(|| s.to_string());
        }
      }
      PublicServiceConfig::S3(cfg) => {
        if let Some(ep) = &cfg.endpoint {
          let trimmed = ep.trim();
          cfg.endpoint = if trimmed.is_empty() {
            None
          } else {
            Some(check_http_url("S3 endpoint", trimmed)?)
          };
        }
        if is_external && cfg.endpoint.is_none() {
          return Err(
            ApiError::invalid("外部 S3 公共服务必须指定 endpoint")
              .with_hint(
                "例如 --endpoint https://<account>.r2.cloudflarestorage.com",
              ),
          );
        }
        cfg.region = cfg.region.trim().to_string();
        if cfg.region.is_empty() {
          cfg.region = default_s3_region();
        }
        if !cfg.region.bytes().all(|b| {
          b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        }) {
          return Err(ApiError::invalid(format!(
            "S3 region '{}' 不合法",
            cfg.region
          )));
        }
        cfg.bucket_prefix =
          cfg.bucket_prefix.trim().to_ascii_lowercase();
        if !cfg.bucket_prefix.is_empty()
          && (!cfg.bucket_prefix.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
          }) || cfg.bucket_prefix.starts_with('-')
            || cfg.bucket_prefix.len() > 32)
        {
          return Err(
            ApiError::invalid(format!(
              "S3 桶前缀 '{}' 不合法",
              cfg.bucket_prefix
            ))
            .with_hint(
              "须为小写字母、数字或连字符，以字母或数字开头，最长 32 字符",
            ),
          );
        }
        for opt in [
          &mut cfg.access_key_secret,
          &mut cfg.secret_key_secret,
          &mut cfg.admin_token_secret,
        ] {
          if let Some(s) = opt {
            let trimmed = s.trim();
            *opt = (!trimmed.is_empty()).then(|| trimmed.to_string());
          }
        }
        if let Some(ep) = &cfg.admin_endpoint {
          let trimmed = ep.trim();
          cfg.admin_endpoint = if trimmed.is_empty() {
            None
          } else {
            Some(check_http_url("S3 admin_endpoint", trimmed)?)
          };
        }
        match cfg.admin_mode {
          S3AdminMode::Sigv4 => {
            if cfg.access_key_secret.is_none()
              || cfg.secret_key_secret.is_none()
            {
              return Err(
                ApiError::invalid(
                  "S3 sigv4 模式必须指定 access_key_secret 与 secret_key_secret",
                )
                .with_hint(
                  "先用 wharf secret set 存入管理员 AK/SK，再通过 --access-key-secret / --secret-key-secret 关联",
                ),
              );
            }
          }
          S3AdminMode::Garage => {
            if cfg.admin_endpoint.is_none()
              || cfg.admin_token_secret.is_none()
            {
              return Err(
                ApiError::invalid(
                  "S3 garage 模式必须指定 admin_endpoint 与 admin_token_secret",
                )
                .with_hint(
                  "提供 Garage Admin API 地址与存放 Admin Token 的 Wharf 密钥名",
                ),
              );
            }
          }
        }
      }
      PublicServiceConfig::Postgres(cfg) => {
        validate_postgres_config(cfg, is_external)?;
      }
      PublicServiceConfig::Redis(cfg) => {
        validate_redis_config(cfg, is_external)?;
      }
      PublicServiceConfig::Llm(cfg) => {
        validate_llm_config(cfg, is_external)?;
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::super::*;
  use crate::SEALED_NOTE_PREFIX;

  #[test]
  fn public_service_validation_and_secret_name_bounds() {
    let short = pubsvc_secret_name("mail", "blog", "SMTP_PASS");
    assert_eq!(short, "PUBSVC_MAIL_BLOG_SMTP_PASS");
    assert!(short.len() <= 64);

    let long_p = "a".repeat(40);
    let long_s = "b".repeat(40);
    let long_name = pubsvc_secret_name(&long_p, &long_s, "S3_SK");
    assert!(long_name.starts_with(PUBSVC_SECRET_PREFIX));
    assert!(long_name.len() <= 64, "len={}", long_name.len());
    let long_other = pubsvc_secret_name(
      &format!("{}c", "a".repeat(39)),
      &long_s,
      "S3_SK",
    );
    assert_ne!(long_name, long_other);

    assert!(validate_bucket_name("wharf-blog").is_ok());
    assert!(validate_bucket_name("ab").is_err());
    assert!(validate_bucket_name("Bad_Bucket").is_err());
    assert!(validate_bucket_name("-bad").is_err());

    assert_eq!(validate_env_prefix("mail").unwrap(), "MAIL_");
    assert_eq!(validate_env_prefix("S3_").unwrap(), "S3_");
    assert!(validate_env_prefix("1BAD").is_err());

    let mut ext_smtp_missing_host = SavePublicServiceRequest {
      name: "mail".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::Smtp(SmtpProviderConfig::default()),
      note: String::new(),
      dry_run: false,
    };
    assert!(ext_smtp_missing_host.validate_and_normalize().is_err());

    let mut s3_embedded_creds = SavePublicServiceRequest {
      name: "r2".into(),
      source: PublicServiceSource::External,
      config: PublicServiceConfig::S3(S3ProviderConfig {
        endpoint: Some("https://user:pass@r2.example.test".into()),
        access_key_secret: Some("R2_AK".into()),
        secret_key_secret: Some("R2_SK".into()),
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    };
    assert!(s3_embedded_creds.validate_and_normalize().is_err());

    let mut garage_missing_admin = SavePublicServiceRequest {
      name: "garage".into(),
      source: PublicServiceSource::Service {
        service: "garage-svc".into(),
        port: None,
      },
      config: PublicServiceConfig::S3(S3ProviderConfig {
        admin_mode: S3AdminMode::Garage,
        ..Default::default()
      }),
      note: String::new(),
      dry_run: false,
    };
    assert!(garage_missing_admin.validate_and_normalize().is_err());

    let mut sealed_note = SavePublicServiceRequest {
      name: "mail".into(),
      source: PublicServiceSource::Service {
        service: "mail-relay".into(),
        port: None,
      },
      config: PublicServiceConfig::Smtp(SmtpProviderConfig::default()),
      note: format!("说明\n{SEALED_NOTE_PREFIX}deadbeef"),
      dry_run: false,
    };
    assert!(sealed_note.validate_and_normalize().is_err());
  }
}
