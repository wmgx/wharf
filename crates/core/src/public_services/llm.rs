//! 统一大模型调用出口（LLM）公共服务适配器：支持 LiteLLM Proxy 与 one-api / New API。

use std::{collections::BTreeMap, time::Duration};

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  public_service::{
    BindPublicServiceRequest, LlmAdminMode, LlmProviderConfig,
    pubsvc_secret_name, validate_budget, validate_env_prefix,
  },
};

use super::{
  PublicServiceRow,
  exec::{ProvisionCtx, RevokeCtx, resolve_http_endpoints},
};
use crate::snapshot::Snapshot;

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const ONE_API_QUOTA_PER_USD: f64 = 500_000.0;

/// 持久化在 `public_service_bindings.config` 中的 LLM 绑定元数据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmBindingData {
  pub env_prefix: String,
  pub endpoint: String,
  pub admin_mode: LlmAdminMode,
  pub key_alias: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub remote_key_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_budget: Option<f64>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub models: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub model: Option<String>,
  pub credential_mode: String,
  #[serde(default)]
  pub env_vars: BTreeMap<String, String>,
}

pub struct LlmPreparedBind {
  pub data: LlmBindingData,
  pub secrets_to_store: Vec<(String, String)>,
  pub warnings: Vec<String>,
  pub created_key_id: Option<String>,
}

pub struct LlmUsage {
  pub spend_usd: Option<f64>,
  pub budget_usd: Option<f64>,
  pub requests: Option<u64>,
}

fn http_client() -> Result<reqwest::Client, ApiError> {
  reqwest::Client::builder()
    .timeout(HTTP_TIMEOUT)
    .build()
    .map_err(|e| {
      ApiError::internal(format!("初始化 HTTP 客户端失败：{e}"))
    })
}

fn admin_token<'a>(
  cfg: &LlmProviderConfig,
  snap: &'a Snapshot,
) -> Result<&'a str, ApiError> {
  snap
    .secrets
    .get(&cfg.admin_token_secret)
    .map(String::as_str)
    .ok_or_else(|| {
      ApiError::invalid(format!(
        "LLM 管理令牌密钥 {} 不存在，请先用 wharf secret set 创建",
        cfg.admin_token_secret
      ))
    })
}

fn api_base_url(endpoint: &str) -> String {
  let trimmed = endpoint.trim_end_matches('/');
  if trimmed.ends_with("/v1") {
    trimmed.to_string()
  } else {
    format!("{trimmed}/v1")
  }
}

async fn send_json(
  client: &reqwest::Client,
  method: Method,
  url: &str,
  token: &str,
  one_api_user: Option<u64>,
  body: Option<Value>,
  cancel: &CancellationToken,
) -> Result<(reqwest::StatusCode, Value, String), ApiError> {
  let mut req = client
    .request(method, url)
    .header("authorization", format!("Bearer {token}"));
  if let Some(uid) = one_api_user {
    req = req.header("new-api-user", uid.to_string());
  }
  if let Some(payload) = body {
    req = req.json(&payload);
  }
  let resp = tokio::select! {
    _ = cancel.cancelled() => {
      return Err(ApiError::new(ErrorCode::Cancelled, "LLM 管理请求已取消"));
    }
    res = req.send() => {
      res.map_err(|e| ApiError::new(ErrorCode::Provider, format!("请求 LLM 管理接口失败：{e}")))?
    }
  };
  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  let parsed =
    serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
  Ok((status, parsed, text))
}

struct LlmProvisionTarget<'a> {
  client: &'a reqwest::Client,
  base: &'a str,
  token: &'a str,
  alias: &'a str,
  budget: Option<f64>,
  models: &'a [String],
  cancel: &'a CancellationToken,
}

async fn provision_litellm(
  t: &LlmProvisionTarget<'_>,
  provider_name: &str,
  service: &str,
) -> Result<(String, String), ApiError> {
  let url = format!("{}/key/generate", t.base.trim_end_matches('/'));
  let mut payload = json!({
    "key_alias": t.alias,
    "metadata": {
      "wharf_provider": provider_name,
      "wharf_service": service,
    }
  });
  if let Some(b) = t.budget {
    payload["max_budget"] = json!(b);
  }
  if !t.models.is_empty() {
    payload["models"] = json!(t.models);
  }
  let (status, body, text) = send_json(
    t.client,
    Method::POST,
    &url,
    t.token,
    None,
    Some(payload),
    t.cancel,
  )
  .await?;
  if !status.is_success() {
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "LiteLLM 签发虚拟 key 失败（HTTP {}）：{}",
        status.as_u16(),
        text.chars().take(240).collect::<String>()
      ),
    ));
  }
  let api_key = body["key"]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Provider,
        "LiteLLM /key/generate 响应缺少 key 字段",
      )
    })?
    .to_string();
  let key_id = body["token"]
    .as_str()
    .filter(|s| !s.is_empty())
    .unwrap_or(&api_key)
    .to_string();
  Ok((key_id, api_key))
}

async fn provision_one_api(
  t: &LlmProvisionTarget<'_>,
  user_id: u64,
) -> Result<(String, String), ApiError> {
  let root = t.base.trim_end_matches('/');
  let remain_quota = t
    .budget
    .map(|usd| (usd * ONE_API_QUOTA_PER_USD).round() as i64)
    .unwrap_or(0);
  let payload = json!({
    "name": t.alias,
    "expired_time": -1,
    "unlimited_quota": t.budget.is_none(),
    "remain_quota": remain_quota,
    "model_limits_enabled": !t.models.is_empty(),
    "model_limits": t.models.join(","),
  });
  let (status, body, text) = send_json(
    t.client,
    Method::POST,
    &format!("{root}/api/token/"),
    t.token,
    Some(user_id),
    Some(payload),
    t.cancel,
  )
  .await?;
  if !status.is_success() || body["success"].as_bool() == Some(false)
  {
    let msg = body["message"]
      .as_str()
      .unwrap_or(text.as_str())
      .chars()
      .take(240)
      .collect::<String>();
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "one-api 创建令牌失败（HTTP {}）：{msg}",
        status.as_u16()
      ),
    ));
  }

  let direct_key = body["data"]["key"]
    .as_str()
    .filter(|s| !s.is_empty())
    .map(str::to_string);
  let direct_id = body["data"]["id"].as_i64().map(|n| n.to_string());
  if let (Some(id), Some(raw_key)) = (direct_id, direct_key) {
    let api_key = if raw_key.starts_with("sk-") {
      raw_key
    } else {
      format!("sk-{raw_key}")
    };
    return Ok((id, api_key));
  }

  // 标准 one-api POST /api/token/ 只返 success=true，再按 keyword 查刚创建的令牌 ID 与 key。
  let search_url = format!(
    "{root}/api/token/search?keyword={}",
    urlencoding::encode(t.alias)
  );
  let (s_status, s_body, s_text) = send_json(
    t.client,
    Method::GET,
    &search_url,
    t.token,
    Some(user_id),
    None,
    t.cancel,
  )
  .await?;
  if !s_status.is_success() {
    return Err(ApiError::new(
      ErrorCode::Provider,
      format!(
        "one-api 查询新令牌失败（HTTP {}）：{}",
        s_status.as_u16(),
        s_text.chars().take(240).collect::<String>()
      ),
    ));
  }
  let items = s_body["data"]
    .as_array()
    .or_else(|| s_body["data"]["items"].as_array())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Provider,
        "one-api 令牌查询响应缺少 data 数组",
      )
    })?;
  let found = items
    .iter()
    .filter(|item| item["name"].as_str() == Some(t.alias))
    .max_by_key(|item| item["id"].as_i64().unwrap_or(0))
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Provider,
        format!("one-api 未找到刚创建的令牌 {}", t.alias),
      )
    })?;
  let id =
    found["id"].as_i64().map(|n| n.to_string()).ok_or_else(|| {
      ApiError::new(ErrorCode::Provider, "one-api 令牌缺少 id 字段")
    })?;
  let raw_key = found["key"]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      ApiError::new(ErrorCode::Provider, "one-api 令牌缺少 key 字段")
    })?;
  let api_key = if raw_key.starts_with("sk-") {
    raw_key.to_string()
  } else {
    format!("sk-{raw_key}")
  };
  Ok((id, api_key))
}

/// 准备 LLM 绑定：签发按服务命名的虚拟 API Key 并生成 `OPENAI_BASE_URL` / `OPENAI_API_KEY` 注入计划。
pub(super) async fn prepare_bind(
  ctx: &ProvisionCtx<'_>,
  provider: &PublicServiceRow,
  cfg: &LlmProviderConfig,
  req: &BindPublicServiceRequest,
) -> Result<LlmPreparedBind, ApiError> {
  let (env_endpoint, core_endpoint) = resolve_http_endpoints(
    &provider.source,
    cfg.endpoint.as_deref(),
    cfg.tls,
    ctx.snap,
    "LLM",
  )?;
  let env_prefix = match &req.env_prefix {
    Some(raw) => validate_env_prefix(raw)?,
    None => "OPENAI_".into(),
  };
  let budget = match req.max_budget {
    Some(b) => Some(validate_budget("LLM 预算上限", b)?),
    None => cfg.default_max_budget,
  };
  let models = if !req.models.is_empty() {
    req.models.clone()
  } else {
    cfg.default_models.clone()
  };
  let model = req
    .model
    .as_deref()
    .map(str::trim)
    .filter(|m| !m.is_empty())
    .map(str::to_string);
  let key_alias = format!("{}-{}", provider.name, req.service);
  let key_secret =
    pubsvc_secret_name(&provider.name, &req.service, "LLM_KEY");

  let base_url = api_base_url(&env_endpoint);
  let mut env_vars = BTreeMap::new();
  env_vars.insert(format!("{env_prefix}BASE_URL"), base_url);
  env_vars.insert(
    format!("{env_prefix}API_KEY"),
    format!("[[{key_secret}]]"),
  );
  if let Some(m) = &model {
    env_vars.insert(format!("{env_prefix}MODEL"), m.clone());
  }

  let mut data = LlmBindingData {
    env_prefix,
    endpoint: env_endpoint,
    admin_mode: cfg.admin_mode,
    key_alias: key_alias.clone(),
    remote_key_id: None,
    max_budget: budget,
    models: models.clone(),
    model,
    credential_mode: "virtual_key".into(),
    env_vars,
  };

  if ctx.dry_run {
    return Ok(LlmPreparedBind {
      data,
      secrets_to_store: vec![],
      warnings: vec![],
      created_key_id: None,
    });
  }

  let token = admin_token(cfg, ctx.snap)?;
  let client = http_client()?;
  let target = LlmProvisionTarget {
    client: &client,
    base: &core_endpoint,
    token,
    alias: &key_alias,
    budget,
    models: &models,
    cancel: ctx.cancel,
  };
  let (key_id, api_key) = match cfg.admin_mode {
    LlmAdminMode::Litellm => {
      provision_litellm(&target, &provider.name, &req.service).await?
    }
    LlmAdminMode::OneApi => {
      provision_one_api(&target, cfg.admin_user_id.unwrap_or(1))
        .await?
    }
  };

  data.remote_key_id = Some(key_id.clone());
  Ok(LlmPreparedBind {
    data,
    secrets_to_store: vec![(key_secret, api_key)],
    warnings: vec![],
    created_key_id: Some(key_id),
  })
}

/// 吊销 LLM 远端虚拟 key（404 视为已吊销，幂等）。
pub(super) async fn revoke_key_by_id(
  provider: &PublicServiceRow,
  cfg: &LlmProviderConfig,
  key_id: &str,
  snap: &Snapshot,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let (_, core_endpoint) = resolve_http_endpoints(
    &provider.source,
    cfg.endpoint.as_deref(),
    cfg.tls,
    snap,
    "LLM",
  )?;
  let token = admin_token(cfg, snap)?;
  let client = http_client()?;
  let root = core_endpoint.trim_end_matches('/');
  match cfg.admin_mode {
    LlmAdminMode::Litellm => {
      let (status, _, text) = send_json(
        &client,
        Method::POST,
        &format!("{root}/key/delete"),
        token,
        None,
        Some(json!({ "keys": [key_id] })),
        cancel,
      )
      .await?;
      if !status.is_success() && status.as_u16() != 404 {
        return Err(ApiError::new(
          ErrorCode::Provider,
          format!(
            "吊销 LiteLLM 虚拟 key 失败（HTTP {}）：{}",
            status.as_u16(),
            text.chars().take(240).collect::<String>()
          ),
        ));
      }
    }
    LlmAdminMode::OneApi => {
      let (status, body, text) = send_json(
        &client,
        Method::DELETE,
        &format!("{root}/api/token/{}", urlencoding::encode(key_id)),
        token,
        Some(cfg.admin_user_id.unwrap_or(1)),
        None,
        cancel,
      )
      .await?;
      if !status.is_success()
        && status.as_u16() != 404
        && body["success"].as_bool() != Some(true)
      {
        return Err(ApiError::new(
          ErrorCode::Provider,
          format!(
            "吊销 one-api 令牌失败（HTTP {}）：{}",
            status.as_u16(),
            text.chars().take(240).collect::<String>()
          ),
        ));
      }
    }
  }
  Ok(())
}

pub(super) async fn revoke_remote(
  ctx: &RevokeCtx<'_>,
  provider: &PublicServiceRow,
  cfg: &LlmProviderConfig,
  data: &LlmBindingData,
) -> Result<(), ApiError> {
  let Some(key_id) = data.remote_key_id.as_deref() else {
    return Ok(());
  };
  revoke_key_by_id(provider, cfg, key_id, ctx.snap, ctx.cancel).await
}

/// 采集单个 LLM 虚拟 key 的调用次数、花费与预算。
pub(super) async fn collect_usage(
  snap: &Snapshot,
  provider: &PublicServiceRow,
  cfg: &LlmProviderConfig,
  data: &LlmBindingData,
  cancel: &CancellationToken,
) -> Result<LlmUsage, ApiError> {
  let Some(key_id) = data.remote_key_id.as_deref() else {
    return Ok(LlmUsage {
      spend_usd: None,
      budget_usd: data.max_budget,
      requests: None,
    });
  };
  let (_, core_endpoint) = resolve_http_endpoints(
    &provider.source,
    cfg.endpoint.as_deref(),
    cfg.tls,
    snap,
    "LLM",
  )?;
  let token = admin_token(cfg, snap)?;
  let client = http_client()?;
  let root = core_endpoint.trim_end_matches('/');

  match cfg.admin_mode {
    LlmAdminMode::Litellm => {
      let url = format!(
        "{root}/key/info?key={}",
        urlencoding::encode(key_id)
      );
      let (status, body, text) = send_json(
        &client,
        Method::GET,
        &url,
        token,
        None,
        None,
        cancel,
      )
      .await?;
      if !status.is_success() {
        return Err(ApiError::new(
          ErrorCode::Provider,
          format!(
            "查询 LiteLLM 用量失败（HTTP {}）：{}",
            status.as_u16(),
            text.chars().take(240).collect::<String>()
          ),
        ));
      }
      let info = if body["info"].is_object() {
        &body["info"]
      } else {
        &body
      };
      let spend_usd = info["spend"].as_f64();
      let budget_usd =
        info["max_budget"].as_f64().or(data.max_budget);
      let requests = info["request_count"]
        .as_u64()
        .or_else(|| info["total_requests"].as_u64());
      Ok(LlmUsage {
        spend_usd,
        budget_usd,
        requests,
      })
    }
    LlmAdminMode::OneApi => {
      let url =
        format!("{root}/api/token/{}", urlencoding::encode(key_id));
      let (status, body, text) = send_json(
        &client,
        Method::GET,
        &url,
        token,
        Some(cfg.admin_user_id.unwrap_or(1)),
        None,
        cancel,
      )
      .await?;
      if !status.is_success()
        || body["success"].as_bool() == Some(false)
      {
        return Err(ApiError::new(
          ErrorCode::Provider,
          format!(
            "查询 one-api 令牌用量失败（HTTP {}）：{}",
            status.as_u16(),
            text.chars().take(240).collect::<String>()
          ),
        ));
      }
      let d = &body["data"];
      let used = d["used_quota"].as_f64().unwrap_or(0.0);
      let remain = d["remain_quota"].as_f64().unwrap_or(0.0);
      let unlimited = d["unlimited_quota"].as_bool().unwrap_or(false);
      let spend_usd = Some(used / ONE_API_QUOTA_PER_USD);
      let budget_usd = if unlimited {
        None
      } else {
        Some((used + remain) / ONE_API_QUOTA_PER_USD)
      };
      let requests = d["request_count"].as_u64();
      Ok(LlmUsage {
        spend_usd,
        budget_usd,
        requests,
      })
    }
  }
}
