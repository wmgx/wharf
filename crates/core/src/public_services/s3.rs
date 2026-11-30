//! S3 兼容对象存储公共服务适配器（支持 SigV4 与 Garage Admin v1 两种模式）。

use std::{collections::BTreeMap, time::Duration};

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  public_service::{
    BindPublicServiceRequest, PublicServiceSource, S3AdminMode,
    S3ProviderConfig, pubsvc_secret_name, validate_bucket_name,
    validate_env_prefix,
  },
};

use super::s3_sigv4::{
  BucketUsage, SigV4Target, bucket_usage, empty_and_delete_bucket,
  ensure_bucket,
};
use crate::{snapshot::Snapshot, world::ServiceRow};

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// 持久化在 `public_service_bindings.config` 中的 S3 绑定元数据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct S3BindingData {
  pub env_prefix: String,
  pub bucket: String,
  pub endpoint: String,
  pub region: String,
  pub credential_mode: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub garage_key_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub garage_bucket_id: Option<String>,
  #[serde(default)]
  pub env_vars: BTreeMap<String, String>,
}

pub struct S3PreparedBind {
  pub data: S3BindingData,
  pub secrets_to_store: Vec<(String, String)>,
  pub warnings: Vec<String>,
}

fn s3_client() -> Result<reqwest::Client, ApiError> {
  reqwest::Client::builder()
    .timeout(HTTP_TIMEOUT)
    .build()
    .map_err(|e| {
      ApiError::internal(format!("初始化 HTTP 客户端失败：{e}"))
    })
}

fn service_port_info<'a>(
  service: &str,
  explicit_port: Option<&'a str>,
  row: &'a ServiceRow,
) -> Result<(&'a str, u16), ApiError> {
  let port_name = if let Some(p) = explicit_port {
    if !row.spec.ports.iter().any(|x| x.name == p) {
      return Err(ApiError::invalid(format!(
        "提供方服务 {service} 没有声明端口 {p}"
      )));
    }
    p
  } else {
    match row.spec.ports.as_slice() {
      [only] => only.name.as_str(),
      [] => {
        return Err(ApiError::invalid(format!(
          "提供方服务 {service} 未声明端口，请显式填写 S3 endpoint"
        )));
      }
      _ => {
        return Err(ApiError::invalid(format!(
          "提供方服务 {service} 有多个端口，请用 --port 指定 S3 API 端口名"
        )));
      }
    }
  };
  let host_port =
    row.host_ports.get(port_name).copied().ok_or_else(|| {
      ApiError::invalid(format!(
        "提供方服务 {service} 端口 {port_name} 尚未分配宿主机端口，请先部署该服务或显式填写 endpoint"
      ))
    })?;
  Ok((port_name, host_port))
}

fn resolve_endpoints(
  source: &PublicServiceSource,
  cfg: &S3ProviderConfig,
  snap: &Snapshot,
) -> Result<(String, String), ApiError> {
  if let Some(ep) = &cfg.endpoint {
    return Ok((ep.clone(), ep.clone()));
  }
  let PublicServiceSource::Service { service, port } = source else {
    return Err(ApiError::invalid("外部 S3 提供方必须填写 endpoint"));
  };
  let row = snap.world.services.get(service).ok_or_else(|| {
    ApiError::invalid(format!(
      "公共服务引用的提供方服务 {service} 不存在"
    ))
  })?;
  let (port_name, host_port) =
    service_port_info(service, port.as_deref(), row)?;
  let scheme = if cfg.tls { "https" } else { "http" };
  let env_endpoint = format!("{scheme}://[[@{service}.{port_name}]]");

  let net = snap.net(&snap.world);
  let server = &row.spec.server;
  let core_ip = if net.core_server.as_deref() == Some(server.as_str())
  {
    Some("127.0.0.1".to_string())
  } else {
    net
      .private
      .get(server)
      .map(|a| a.ip.clone())
      .or_else(|| {
        net.lan_addrs.get(server).and_then(|v| v.first()).cloned()
      })
      .or_else(|| {
        net.lan_ips.get(server).and_then(|v| v.first()).cloned()
      })
      .or_else(|| net.public_ip.get(server).cloned())
  };
  let host = core_ip.ok_or_else(|| {
    ApiError::invalid(format!(
      "控制面无法解析提供方服务器 {server} 的可达地址，请显式填写 S3 endpoint"
    ))
  })?;
  let admin_endpoint = format!("{scheme}://{host}:{host_port}");
  Ok((env_endpoint, admin_endpoint))
}

fn resolve_bucket(
  cfg: &S3ProviderConfig,
  req: &BindPublicServiceRequest,
) -> Result<String, ApiError> {
  let raw = match &req.bucket {
    Some(b) => b.trim().to_ascii_lowercase(),
    None => format!("{}{}", cfg.bucket_prefix, req.service),
  };
  validate_bucket_name(&raw)?;
  Ok(raw)
}

fn require_secret<'a>(
  snap: &'a Snapshot,
  secret_name: Option<&str>,
  label: &str,
) -> Result<&'a str, ApiError> {
  let name = secret_name.ok_or_else(|| {
    ApiError::invalid(format!("S3 提供方缺少 {label} 配置"))
  })?;
  snap.secrets.get(name).map(String::as_str).ok_or_else(|| {
    ApiError::invalid(format!("S3 提供方引用的密钥 {name} 不存在"))
      .with_hint(format!("先用 wharf secret set {name} 写入凭据"))
  })
}

async fn garage_request(
  client: &reqwest::Client,
  method: Method,
  admin_endpoint: &str,
  token: &str,
  path: &str,
  body: Option<Value>,
  cancel: &CancellationToken,
) -> Result<(reqwest::StatusCode, Value), ApiError> {
  let url = format!("{}{path}", admin_endpoint.trim_end_matches('/'));
  let mut req = client
    .request(method, &url)
    .header("authorization", format!("Bearer {token}"));
  if let Some(payload) = body {
    req = req.json(&payload);
  }
  let resp = tokio::select! {
    _ = cancel.cancelled() => {
      return Err(ApiError::new(ErrorCode::Cancelled, "Garage Admin 请求已取消"));
    }
    res = req.send() => res.map_err(|e| {
      ApiError::new(ErrorCode::Provider, format!("连接 Garage Admin API 失败：{e}"))
    })?,
  };
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  let json = serde_json::from_str::<Value>(&text)
    .unwrap_or_else(|_| json!({ "raw": text }));
  Ok((status, json))
}

struct GarageProvisioned {
  access_key_id: String,
  secret_access_key: String,
  bucket_id: String,
  existed: bool,
}

async fn provision_garage(
  client: &reqwest::Client,
  admin_endpoint: &str,
  token: &str,
  key_name: &str,
  bucket: &str,
  cancel: &CancellationToken,
) -> Result<GarageProvisioned, ApiError> {
  let (k_status, k_json) = garage_request(
    client,
    Method::POST,
    admin_endpoint,
    token,
    "/v1/key",
    Some(json!({ "name": key_name })),
    cancel,
  )
  .await?;
  if !k_status.is_success() {
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "Garage 创建应用 Access Key 失败（HTTP {}）",
        k_status.as_u16()
      ),
    ));
  }
  let access_key_id = k_json["accessKeyId"]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Provider,
        "Garage 响应缺少 accessKeyId",
      )
    })?
    .to_string();
  let secret_access_key = k_json["secretAccessKey"]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Provider,
        "Garage 响应缺少 secretAccessKey",
      )
    })?
    .to_string();

  let alias_q =
    format!("/v1/bucket?globalAlias={}", urlencoding::encode(bucket));
  let (b_get, b_get_json) = garage_request(
    client,
    Method::GET,
    admin_endpoint,
    token,
    &alias_q,
    None,
    cancel,
  )
  .await?;
  let (bucket_id, existed) = if b_get.is_success() {
    let id = b_get_json["id"]
      .as_str()
      .ok_or_else(|| {
        ApiError::new(ErrorCode::Provider, "Garage 桶查询响应缺少 id")
      })?
      .to_string();
    (id, true)
  } else {
    let (b_put, b_put_json) = garage_request(
      client,
      Method::POST,
      admin_endpoint,
      token,
      "/v1/bucket",
      Some(json!({ "globalAlias": bucket })),
      cancel,
    )
    .await?;
    if !b_put.is_success() {
      let _ = revoke_garage_key(
        client,
        admin_endpoint,
        token,
        &access_key_id,
        cancel,
      )
      .await;
      return Err(ApiError::new(
        ErrorCode::Provider,
        format!(
          "Garage 创建存储桶 {bucket} 失败（HTTP {}）",
          b_put.as_u16()
        ),
      ));
    }
    let id = b_put_json["id"]
      .as_str()
      .ok_or_else(|| {
        ApiError::new(ErrorCode::Provider, "Garage 建桶响应缺少 id")
      })?
      .to_string();
    (id, false)
  };

  let (a_status, _) = garage_request(
    client,
    Method::POST,
    admin_endpoint,
    token,
    "/v1/bucket/allow",
    Some(json!({
      "bucketId": bucket_id,
      "accessKeyId": access_key_id,
      "permissions": { "read": true, "write": true, "owner": true }
    })),
    cancel,
  )
  .await?;
  if !a_status.is_success() {
    let _ = revoke_garage_key(
      client,
      admin_endpoint,
      token,
      &access_key_id,
      cancel,
    )
    .await;
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "Garage 授予桶 {bucket} 权限失败（HTTP {}）",
        a_status.as_u16()
      ),
    ));
  }

  Ok(GarageProvisioned {
    access_key_id,
    secret_access_key,
    bucket_id,
    existed,
  })
}

pub async fn revoke_garage_key(
  client: &reqwest::Client,
  admin_endpoint: &str,
  token: &str,
  key_id: &str,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let path = format!("/v1/key?id={}", urlencoding::encode(key_id));
  let (status, _) = garage_request(
    client,
    Method::DELETE,
    admin_endpoint,
    token,
    &path,
    None,
    cancel,
  )
  .await?;
  if status.is_success() || status.as_u16() == 404 {
    return Ok(());
  }
  Err(ApiError::new(
    ErrorCode::Provider,
    format!(
      "Garage 吊销 Access Key {key_id} 失败（HTTP {}）",
      status.as_u16()
    ),
  ))
}

/// 预览或执行 S3 公共服务绑定（`dry_run = true` 时不发远端请求、不写密钥明文）。
pub async fn prepare_bind(
  provider: &str,
  source: &PublicServiceSource,
  cfg: &S3ProviderConfig,
  req: &BindPublicServiceRequest,
  snap: &Snapshot,
  dry_run: bool,
) -> Result<S3PreparedBind, ApiError> {
  let prefix = match &req.env_prefix {
    Some(raw) => validate_env_prefix(raw)?,
    None => "S3_".into(),
  };
  let bucket = resolve_bucket(cfg, req)?;
  let (env_endpoint, http_endpoint) =
    resolve_endpoints(source, cfg, snap)?;

  let ak_secret_name =
    pubsvc_secret_name(provider, &req.service, "S3_AK");
  let sk_secret_name =
    pubsvc_secret_name(provider, &req.service, "S3_SK");
  let mut secrets_to_store = Vec::new();
  let mut warnings = Vec::new();
  let mut garage_key_id = None;
  let mut garage_bucket_id = None;

  if req.access_key_secret.is_some()
    != req.secret_key_secret.is_some()
  {
    return Err(ApiError::invalid(
      "自定义 S3 应用凭据时，access_key_secret 与 secret_key_secret 必须成对提供",
    ));
  }

  let cancel = CancellationToken::new();
  let credential_mode = match cfg.admin_mode {
    S3AdminMode::Sigv4 => {
      let admin_ak = require_secret(
        snap,
        cfg.access_key_secret.as_deref(),
        "access_key_secret",
      )?;
      let admin_sk = require_secret(
        snap,
        cfg.secret_key_secret.as_deref(),
        "secret_key_secret",
      )?;
      let (app_ak, app_sk, mode) = if let (
        Some(ak_ref),
        Some(sk_ref),
      ) =
        (&req.access_key_secret, &req.secret_key_secret)
      {
        let ak = require_secret(
          snap,
          Some(ak_ref.as_str()),
          "应用 access_key_secret",
        )?;
        let sk = require_secret(
          snap,
          Some(sk_ref.as_str()),
          "应用 secret_key_secret",
        )?;
        (ak, sk, "dedicated")
      } else {
        warnings.push(
            "当前 S3 提供方处于 sigv4 共享凭据模式（未做桶级 IAM 隔离），已将凭据克隆到该服务专属受限密钥；如需桶级隔离请改用 garage 模式或指定独立应用凭据".into(),
          );
        (admin_ak, admin_sk, "shared_copy")
      };

      if !dry_run {
        let client = s3_client()?;
        let target = SigV4Target {
          endpoint: &http_endpoint,
          region: &cfg.region,
          access_key: admin_ak,
          secret_key: admin_sk,
        };
        let created =
          ensure_bucket(&client, target, &bucket, &cancel).await?;
        if !created {
          warnings.push(format!(
            "S3 存储桶 {bucket} 已存在，直接复用到服务 {}",
            req.service
          ));
        }
        secrets_to_store
          .push((ak_secret_name.clone(), app_ak.to_string()));
        secrets_to_store
          .push((sk_secret_name.clone(), app_sk.to_string()));
      }
      mode.to_string()
    }
    S3AdminMode::Garage => {
      let admin_ep =
        cfg.admin_endpoint.as_deref().ok_or_else(|| {
          ApiError::invalid("Garage 模式缺少 admin_endpoint")
        })?;
      let token = require_secret(
        snap,
        cfg.admin_token_secret.as_deref(),
        "admin_token_secret",
      )?;
      if !dry_run {
        let client = s3_client()?;
        let key_name = format!("wharf-{provider}-{}", req.service);
        let prov = provision_garage(
          &client, admin_ep, token, &key_name, &bucket, &cancel,
        )
        .await?;
        if prov.existed {
          warnings.push(format!(
            "Garage 存储桶 {bucket} 已存在，已为新签发的子账号授权访问"
          ));
        }
        garage_key_id = Some(prov.access_key_id.clone());
        garage_bucket_id = Some(prov.bucket_id);
        secrets_to_store
          .push((ak_secret_name.clone(), prov.access_key_id));
        secrets_to_store
          .push((sk_secret_name.clone(), prov.secret_access_key));
      }
      "provisioned_key".to_string()
    }
  };

  let mut env_vars = BTreeMap::new();
  env_vars.insert(format!("{prefix}ENDPOINT"), env_endpoint.clone());
  env_vars.insert(format!("{prefix}BUCKET"), bucket.clone());
  env_vars.insert(format!("{prefix}REGION"), cfg.region.clone());
  env_vars.insert(
    format!("{prefix}ACCESS_KEY"),
    format!("[[{ak_secret_name}]]"),
  );
  env_vars.insert(
    format!("{prefix}SECRET_KEY"),
    format!("[[{sk_secret_name}]]"),
  );

  Ok(S3PreparedBind {
    data: S3BindingData {
      env_prefix: prefix,
      bucket,
      endpoint: env_endpoint,
      region: cfg.region.clone(),
      credential_mode,
      garage_key_id,
      garage_bucket_id,
      env_vars,
    },
    secrets_to_store,
    warnings,
  })
}

/// 回收 S3 绑定的远端账号及可选清空删桶（仅 `purge_data = true` 时删桶）。
pub async fn revoke_remote(
  source: &PublicServiceSource,
  cfg: &S3ProviderConfig,
  binding: &S3BindingData,
  binding_secrets: &[String],
  snap: &Snapshot,
  purge_data: bool,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let client = s3_client()?;
  match cfg.admin_mode {
    S3AdminMode::Sigv4 => {
      if purge_data {
        let (_, http_endpoint) =
          resolve_endpoints(source, cfg, snap)?;
        let ak = require_secret(
          snap,
          cfg.access_key_secret.as_deref(),
          "access_key_secret",
        )?;
        let sk = require_secret(
          snap,
          cfg.secret_key_secret.as_deref(),
          "secret_key_secret",
        )?;
        let target = SigV4Target {
          endpoint: &http_endpoint,
          region: &cfg.region,
          access_key: ak,
          secret_key: sk,
        };
        empty_and_delete_bucket(
          &client,
          target,
          &binding.bucket,
          cancel,
        )
        .await?;
      }
    }
    S3AdminMode::Garage => {
      let admin_ep =
        cfg.admin_endpoint.as_deref().ok_or_else(|| {
          ApiError::invalid("Garage 模式缺少 admin_endpoint")
        })?;
      let token = require_secret(
        snap,
        cfg.admin_token_secret.as_deref(),
        "admin_token_secret",
      )?;
      if purge_data {
        let (_, http_endpoint) =
          resolve_endpoints(source, cfg, snap)?;
        let creds = binding_secrets
          .first()
          .zip(binding_secrets.get(1))
          .and_then(|(ak_name, sk_name)| {
            Some((
              snap.secrets.get(ak_name)?.as_str(),
              snap.secrets.get(sk_name)?.as_str(),
            ))
          })
          .or_else(|| {
            Some((
              snap
                .secrets
                .get(cfg.access_key_secret.as_deref()?)?
                .as_str(),
              snap
                .secrets
                .get(cfg.secret_key_secret.as_deref()?)?
                .as_str(),
            ))
          });
        if let Some((ak, sk)) = creds {
          let target = SigV4Target {
            endpoint: &http_endpoint,
            region: &cfg.region,
            access_key: ak,
            secret_key: sk,
          };
          empty_and_delete_bucket(
            &client,
            target,
            &binding.bucket,
            cancel,
          )
          .await?;
        }
        if let Some(bucket_id) = &binding.garage_bucket_id {
          let path = format!(
            "/v1/bucket?id={}",
            urlencoding::encode(bucket_id)
          );
          let (status, _) = garage_request(
            &client,
            Method::DELETE,
            admin_ep,
            token,
            &path,
            None,
            cancel,
          )
          .await?;
          if !status.is_success() && status.as_u16() != 404 {
            return Err(ApiError::new(
              ErrorCode::Provider,
              format!(
                "Garage 删除存储桶 {} 失败（HTTP {}）",
                binding.bucket,
                status.as_u16()
              ),
            ));
          }
        }
      }
      if let Some(key_id) = &binding.garage_key_id {
        revoke_garage_key(&client, admin_ep, token, key_id, cancel)
          .await?;
      }
    }
  }
  Ok(())
}

/// 统计 S3 绑定对应存储桶的对象数量与占用字节数。
pub(super) async fn collect_usage(
  source: &PublicServiceSource,
  cfg: &S3ProviderConfig,
  binding: &S3BindingData,
  binding_secrets: &[String],
  snap: &Snapshot,
  cancel: &CancellationToken,
) -> Result<BucketUsage, ApiError> {
  let (_, http_endpoint) = resolve_endpoints(source, cfg, snap)?;
  let (ak, sk) = binding_secrets
    .first()
    .zip(binding_secrets.get(1))
    .and_then(|(ak_name, sk_name)| {
      Some((
        snap.secrets.get(ak_name)?.as_str(),
        snap.secrets.get(sk_name)?.as_str(),
      ))
    })
    .or_else(|| {
      Some((
        snap
          .secrets
          .get(cfg.access_key_secret.as_deref()?)?
          .as_str(),
        snap
          .secrets
          .get(cfg.secret_key_secret.as_deref()?)?
          .as_str(),
      ))
    })
    .ok_or_else(|| {
      ApiError::invalid(
        "缺少用于读取 S3 桶占用的 Access Key / Secret Key",
      )
    })?;
  let client = s3_client()?;
  let target = SigV4Target {
    endpoint: &http_endpoint,
    region: &cfg.region,
    access_key: ak,
    secret_key: sk,
  };
  bucket_usage(&client, target, &binding.bucket, cancel).await
}
