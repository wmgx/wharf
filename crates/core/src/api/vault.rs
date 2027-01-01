use std::sync::Arc;

use axum::{Json, extract::State};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{ApiError, ErrorCode, view::Perm};

use crate::{auth::Auth, db::sql_err, state::AppState};

use super::ApiResult;

/// 备注私密内容的数据密钥，由浏览器用登录密码包好后存在这里；控制面只存不解。
const VAULT_KEY: &str = "note_vault";
const VAULT_VERSION_KEY: &str = "note_vault.version";

#[derive(Deserialize)]
pub(super) struct VaultRequest {
  pub(super) vault: String,
  #[serde(default)]
  pub(super) expected_version: Option<i64>,
  /// 首次创建金库时附带管理员登录密码，防止空库误输入错密码建库。
  #[serde(default)]
  pub(super) password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrappedVault {
  v: u8,
  salt: String,
  iv: String,
  key: String,
}

fn validate_vault_payload(raw: &str) -> Result<(), ApiError> {
  use base64::{Engine, engine::general_purpose::STANDARD};
  if raw.len() > 2000 {
    return Err(ApiError::invalid("vault 格式不对"));
  }
  let parsed: WrappedVault = serde_json::from_str(raw)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  if parsed.v != 1 {
    return Err(ApiError::invalid("vault 版本不支持"));
  }
  let salt = STANDARD
    .decode(&parsed.salt)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  let iv = STANDARD
    .decode(&parsed.iv)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  let key = STANDARD
    .decode(&parsed.key)
    .map_err(|_| ApiError::invalid("vault 格式不对"))?;
  if salt.len() != 16
    || iv.len() != 12
    || !(32..=256).contains(&key.len())
  {
    return Err(ApiError::invalid("vault 字段长度不对"));
  }
  Ok(())
}

fn vault_version(
  c: &rusqlite::Connection,
  has_vault: bool,
) -> Result<i64, ApiError> {
  if !has_vault {
    return Ok(0);
  }
  Ok(
    crate::db::setting(c, VAULT_VERSION_KEY)?
      .and_then(|v| v.parse::<i64>().ok())
      .filter(|&v| v > 0)
      .unwrap_or(1),
  )
}

pub(super) async fn show_vault(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  crate::login::require_human(&auth)?;
  let (vault, version) = s
    .db
    .call(|c| {
      let vault = crate::db::setting(c, VAULT_KEY)?;
      let version = vault_version(c, vault.is_some())?;
      Ok((vault, version))
    })
    .await?;
  Ok(Json(json!({ "vault": vault, "version": version })))
}

pub(super) async fn set_vault(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<VaultRequest>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  crate::login::require_human(&auth)?;
  validate_vault_payload(&req.vault)?;
  if let Some(password) = req.password {
    let ok = match crate::login::admin(&s.db).await? {
      Some((_, hash)) => {
        crate::login::verify_password_async(password, hash).await?
      }
      None => false,
    };
    if !ok {
      return Err(
        ApiError::new(ErrorCode::Forbidden, "登录密码不对").into(),
      );
    }
  }
  let version = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let existing = crate::db::setting(&tx, VAULT_KEY)?;
      let current = vault_version(&tx, existing.is_some())?;
      if let Some(expected) = req.expected_version
        && expected != current
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "私密备注密钥已被其他会话更新，请刷新后重试",
        ));
      }
      let next = current + 1;
      crate::db::set_setting(&tx, VAULT_KEY, Some(&req.vault))?;
      crate::db::set_setting(
        &tx,
        VAULT_VERSION_KEY,
        Some(&next.to_string()),
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(next)
    })
    .await?;
  Ok(Json(json!({ "ok": true, "version": version })))
}
