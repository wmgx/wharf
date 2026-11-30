//! Tailscale API：用 OAuth 客户端现开一次性加入密钥（design 2.10）。
//!
//! - OAuth 客户端要有 Auth Keys 写权限，并允许打 `tag`；通过 OAuth 开的密钥必须带标签。
//! - 密钥只能用一次、预先批准、1 小时内有效。
//! - 凭据和密钥不出现在错误里。

use std::time::Duration;

use serde_json::{Value, json};

use crate::error::{ProviderError, code};

const API: &str = "https://api.tailscale.com/api/v2";
const KEY_TTL_SECS: u64 = 3600;

/// `credential` 是 `client_id:client_secret`。返回一个只能用一次的加入密钥。
pub async fn auth_key(
  credential: &str,
  tag: &str,
  description: &str,
) -> Result<String, ProviderError> {
  let client = crate::http::Http::new(Duration::from_secs(25))
    .map_err(|_| {
      ProviderError::internal("无法初始化 Tailscale HTTP 客户端")
    })?;
  let fail = |_: reqwest::Error| {
    ProviderError::new(
      code::PROVIDER_UNAVAILABLE,
      "连不上 Tailscale API",
    )
    .retryable()
  };

  let token = access_token(credential).await.map_err(|e| {
    ProviderError::new(
      if e.denied() {
        code::AUTH_FAILED
      } else {
        code::PROVIDER_UNAVAILABLE
      },
      e.message(),
    )
  })?;

  let body = json!({
    "capabilities": { "devices": { "create": {
      "reusable": false,
      "ephemeral": false,
      "preauthorized": true,
      "tags": [tag],
    }}},
    "expirySeconds": KEY_TTL_SECS,
    "description": description,
  });
  let resp = client
    .send(|c| {
      c.post(format!("{API}/tailnet/-/keys"))
        .bearer_auth(&token)
        .json(&body)
    })
    .await
    .map_err(fail)?;
  let status = resp.status();
  if !status.is_success() {
    let detail = read_error_message(resp).await;
    let message = match detail {
      Some(msg) => format!(
        "Tailscale 拒绝创建加入密钥（HTTP {}）：{msg}",
        status.as_u16()
      ),
      None => format!(
        "Tailscale 拒绝创建加入密钥（HTTP {}）",
        status.as_u16()
      ),
    };
    return Err(ProviderError::new(code::PROVIDER_REJECTED, message));
  }
  let body: Value = resp.json().await.map_err(fail)?;
  body["key"].as_str().map(str::to_string).ok_or_else(|| {
    ProviderError::new(
      code::PROVIDER_RESPONSE,
      "Tailscale 没有返回密钥",
    )
  })
}

fn parse_error_message(raw: &str) -> Option<String> {
  let parsed = serde_json::from_str::<Value>(raw).ok()?;
  let msg = parsed["message"]
    .as_str()
    .or_else(|| parsed["error_description"].as_str())
    .or_else(|| parsed["error"].as_str())?;
  let compact: String = msg
    .split_whitespace()
    .collect::<Vec<_>>()
    .join(" ")
    .chars()
    .take(200)
    .collect();
  (!compact.is_empty()).then_some(compact)
}

async fn read_error_message(
  resp: reqwest::Response,
) -> Option<String> {
  let bytes =
    crate::http::limited_body(resp, 16 * 1024).await.ok()?;
  let text = String::from_utf8(bytes).ok()?;
  parse_error_message(&text)
}

#[derive(Debug, Clone)]
pub enum ReadError {
  InvalidCredential,
  Http(reqwest::StatusCode, Option<String>),
  Unavailable,
}

impl ReadError {
  pub fn denied(&self) -> bool {
    matches!(
      self,
      Self::InvalidCredential
        | Self::Http(
          reqwest::StatusCode::BAD_REQUEST
            | reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::FORBIDDEN,
          _,
        )
    )
  }

  /// Tailscale OAuth 对缺 scope 的只读接口可能返回 404，和 401/403 一样按缺权限处理。
  pub fn missing_scope(&self) -> bool {
    matches!(
      self,
      Self::Http(
        reqwest::StatusCode::UNAUTHORIZED
          | reqwest::StatusCode::FORBIDDEN
          | reqwest::StatusCode::NOT_FOUND,
        _,
      )
    )
  }

  pub fn message(&self) -> String {
    match self {
      Self::InvalidCredential => {
        "Tailscale 凭据格式应为 client_id:client_secret".into()
      }
      Self::Http(status, Some(detail)) => {
        format!(
          "Tailscale API 返回 HTTP {}：{detail}",
          status.as_u16()
        )
      }
      Self::Http(status, None) => {
        format!("Tailscale API 返回 HTTP {}", status.as_u16())
      }
      Self::Unavailable => "Tailscale API 查不到".into(),
    }
  }
}

fn read_client() -> Result<crate::http::Http, ReadError> {
  crate::http::Http::new(Duration::from_secs(10))
    .map_err(|_| ReadError::Unavailable)
}

async fn checked(
  resp: reqwest::Response,
) -> Result<reqwest::Response, ReadError> {
  let status = resp.status();
  if status.is_success() {
    Ok(resp)
  } else {
    Err(ReadError::Http(status, read_error_message(resp).await))
  }
}

pub async fn access_token(
  credential: &str,
) -> Result<String, ReadError> {
  let (id, secret) = credential
    .split_once(':')
    .filter(|(id, secret)| !id.is_empty() && !secret.is_empty())
    .ok_or(ReadError::InvalidCredential)?;
  let client = read_client()?;
  let resp = client
    .send(|c| {
      c.post(format!("{API}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
          "client_id={}&client_secret={}",
          urlencoding::encode(id),
          urlencoding::encode(secret)
        ))
    })
    .await
    .map_err(|_| ReadError::Unavailable)?;
  let body =
    crate::http::limited_body(checked(resp).await?, 64 * 1024)
      .await
      .map_err(|_| ReadError::Unavailable)?;
  let body: Value = serde_json::from_slice(&body)
    .map_err(|_| ReadError::Unavailable)?;
  body["access_token"]
    .as_str()
    .map(str::to_string)
    .ok_or(ReadError::Unavailable)
}

pub async fn devices(token: &str) -> Result<Value, ReadError> {
  let resp = read_client()?
    .send(|c| {
      c.get(format!("{API}/tailnet/-/devices")).bearer_auth(token)
    })
    .await
    .map_err(|_| ReadError::Unavailable)?;
  let body =
    crate::http::limited_body(checked(resp).await?, 4 * 1024 * 1024)
      .await
      .map_err(|_| ReadError::Unavailable)?;
  let data: Value = serde_json::from_slice(&body)
    .map_err(|_| ReadError::Unavailable)?;
  if !data["devices"].is_array() {
    return Err(ReadError::Unavailable);
  }
  Ok(data)
}

pub async fn policy(
  token: &str,
) -> Result<(String, Option<String>), ReadError> {
  let resp = read_client()?
    .send(|c| {
      c.get(format!("{API}/tailnet/-/acl"))
        .bearer_auth(token)
        .header("accept", "application/hujson")
    })
    .await
    .map_err(|_| ReadError::Unavailable)?;
  let resp = checked(resp).await?;
  let modified = resp
    .headers()
    .get("last-modified")
    .and_then(|v| v.to_str().ok())
    .map(str::to_string);
  let raw = resp.text().await.map_err(|_| ReadError::Unavailable)?;
  Ok((raw, modified))
}

pub async fn policy_versioned(
  token: &str,
) -> Result<(String, String), ReadError> {
  let client = read_client()?;
  let resp = client
    .send(|c| {
      c.get(format!("{API}/tailnet/-/acl"))
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, "application/hujson")
    })
    .await
    .map_err(|_| ReadError::Unavailable)?;
  let resp = checked(resp).await?;
  let etag = resp
    .headers()
    .get(reqwest::header::ETAG)
    .and_then(|value| value.to_str().ok())
    .filter(|value| !value.is_empty() && *value != "*")
    .ok_or(ReadError::Unavailable)?
    .to_owned();
  let bytes = crate::http::limited_body(resp, 1024 * 1024)
    .await
    .map_err(|_| ReadError::Unavailable)?;
  let raw =
    String::from_utf8(bytes).map_err(|_| ReadError::Unavailable)?;
  Ok((raw, etag))
}

pub async fn validate_policy(
  token: &str,
  policy: &str,
) -> Result<(), ReadError> {
  let client = read_client()?;
  let resp = client
    .send(|c| {
      c.post(format!("{API}/tailnet/-/acl/validate"))
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/hujson")
        .body(policy.to_owned())
    })
    .await
    .map_err(|_| ReadError::Unavailable)?;
  checked(resp).await?;
  Ok(())
}

pub async fn replace_policy(
  token: &str,
  policy: &str,
  etag: &str,
) -> Result<Option<String>, ReadError> {
  let client = read_client()?;
  let resp = client
    .send(|c| {
      c.post(format!("{API}/tailnet/-/acl"))
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/hujson")
        .header(reqwest::header::ACCEPT, "application/hujson")
        .header(reqwest::header::IF_MATCH, etag)
        .body(policy.to_owned())
    })
    .await
    .map_err(|_| ReadError::Unavailable)?;
  Ok(
    checked(resp)
      .await?
      .headers()
      .get(reqwest::header::ETAG)
      .and_then(|value| value.to_str().ok())
      .filter(|value| !value.is_empty() && *value != "*")
      .map(str::to_owned),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn error_message_parsed_and_included_in_read_error() {
    assert_eq!(
      parse_error_message(
        r#"{"message":"requested tag tag:wharf is not owned"}"#
      )
      .as_deref(),
      Some("requested tag tag:wharf is not owned")
    );
    let err = ReadError::Http(
      reqwest::StatusCode::FORBIDDEN,
      Some("tagOwners missing".into()),
    );
    assert!(err.denied());
    assert!(err.missing_scope());
    assert_eq!(
      err.message(),
      "Tailscale API 返回 HTTP 403：tagOwners missing"
    );
  }
}
