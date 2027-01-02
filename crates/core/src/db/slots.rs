//! SQLite 全量 7 类密文位点的单一真相源与全量校验器。

use std::path::Path;

use rusqlite::{Connection, OptionalExtension as _, params};
use wharf_api_types::{ApiError, ErrorCode};

use super::{
  credentials::CredentialsKey,
  key_files::{KeyFileRead, read_key_file_follow},
  sql_err,
};

pub(super) const ENCRYPTED: &str = "enc:v1:";

pub(super) const ENCRYPTED_SETTINGS: &[&str] = &[
  "gate.key",
  "gate.key.prev",
  "gate.rt_key",
  "gate.revocation_seed",
  "oidc.rsa",
  "oidc.rsa.prev",
  "oidc.client_key",
  "oidc.refresh_key",
  "oidc.sub_seed",
];

pub(super) const ADMIN_TOTP_COLUMNS: [&str; 2] =
  ["totp_secret", "totp_pending"];

/// 全库 7 类 SQLite 密文位点的单一真相源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncryptedSlot {
  SecretValue,
  SecretPrevValue,
  AppAccountPassword,
  AccountToken,
  EncryptedSetting(&'static str),
  AdminTotp(&'static str),
  SsoUserTotp,
}

pub(crate) const ALL_ENCRYPTED_SLOTS: &[EncryptedSlot] = &[
  EncryptedSlot::SecretValue,
  EncryptedSlot::SecretPrevValue,
  EncryptedSlot::AppAccountPassword,
  EncryptedSlot::AccountToken,
  EncryptedSlot::EncryptedSetting("gate.key"),
  EncryptedSlot::EncryptedSetting("gate.key.prev"),
  EncryptedSlot::EncryptedSetting("gate.rt_key"),
  EncryptedSlot::EncryptedSetting("gate.revocation_seed"),
  EncryptedSlot::EncryptedSetting("oidc.rsa"),
  EncryptedSlot::EncryptedSetting("oidc.rsa.prev"),
  EncryptedSlot::EncryptedSetting("oidc.client_key"),
  EncryptedSlot::EncryptedSetting("oidc.refresh_key"),
  EncryptedSlot::EncryptedSetting("oidc.sub_seed"),
  EncryptedSlot::AdminTotp("totp_secret"),
  EncryptedSlot::AdminTotp("totp_pending"),
  EncryptedSlot::SsoUserTotp,
];

impl EncryptedSlot {
  pub(crate) fn aad(self, row_id: &str) -> String {
    match self {
      Self::SecretValue => format!("secrets:{row_id}"),
      Self::SecretPrevValue => format!("secrets:prev:{row_id}"),
      Self::AppAccountPassword => format!("app_accounts:{row_id}"),
      Self::AccountToken => format!("accounts:{row_id}"),
      Self::EncryptedSetting(key) => format!("settings:{key}"),
      Self::AdminTotp(col) => format!("admin:{col}"),
      Self::SsoUserTotp => format!("sso_users:{row_id}"),
    }
  }

  /// 历史版本漏检的两列：常规启动时若遇坏密文仅打警告、不阻断启动；
  /// 在线轮换时必须严格拒绝并指明出错行。
  pub(crate) fn is_legacy_warn_only_on_boot(self) -> bool {
    matches!(self, Self::SecretPrevValue | Self::SsoUserTotp)
  }

  pub(crate) fn allows_plaintext_compat(self) -> bool {
    matches!(
      self,
      Self::AccountToken
        | Self::EncryptedSetting(_)
        | Self::AdminTotp(_)
    )
  }

  pub(crate) fn describe_row(self, row_id: &str) -> String {
    match self {
      Self::SecretValue => format!("secrets.value（名称：{row_id}）"),
      Self::SecretPrevValue => {
        format!("secrets.prev_value（名称：{row_id}）")
      }
      Self::AppAccountPassword => {
        format!("app_accounts.password（名称：{row_id}）")
      }
      Self::AccountToken => {
        format!("accounts.token（名称：{row_id}）")
      }
      Self::EncryptedSetting(key) => {
        format!("settings.value（键：{key}）")
      }
      Self::AdminTotp(col) => format!("admin.{col}"),
      Self::SsoUserTotp => {
        format!("sso_users.totp_secret（用户：{row_id}）")
      }
    }
  }

  fn table(self) -> &'static str {
    match self {
      Self::SecretValue | Self::SecretPrevValue => "secrets",
      Self::AppAccountPassword => "app_accounts",
      Self::AccountToken => "accounts",
      Self::EncryptedSetting(_) => "settings",
      Self::AdminTotp(_) => "admin",
      Self::SsoUserTotp => "sso_users",
    }
  }

  fn column(self) -> &'static str {
    match self {
      Self::SecretValue => "value",
      Self::SecretPrevValue => "prev_value",
      Self::AppAccountPassword => "password",
      Self::AccountToken => "token",
      Self::EncryptedSetting(_) => "value",
      Self::AdminTotp(col) => col,
      Self::SsoUserTotp => "totp_secret",
    }
  }

  pub(crate) fn read_rows(
    self,
    conn: &Connection,
    check_schema: bool,
  ) -> Result<Vec<(String, String)>, ApiError> {
    if check_schema
      && (!has_table(conn, self.table())?
        || !table_has_column(conn, self.table(), self.column()))
    {
      return Ok(Vec::new());
    }
    match self {
      Self::SecretValue => {
        query_pair_rows(conn, "SELECT name, value FROM secrets")
      }
      Self::SecretPrevValue => query_pair_rows(
        conn,
        "SELECT name, prev_value FROM secrets WHERE prev_value IS NOT NULL",
      ),
      Self::AppAccountPassword => query_pair_rows(
        conn,
        "SELECT name, password FROM app_accounts",
      ),
      Self::AccountToken => {
        query_pair_rows(conn, "SELECT name, token FROM accounts")
      }
      Self::EncryptedSetting(key) => {
        let value: Option<String> = conn
          .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [key],
            |r| r.get(0),
          )
          .optional()
          .map_err(sql_err)?;
        Ok(value.into_iter().map(|v| (key.to_string(), v)).collect())
      }
      Self::AdminTotp(col) => {
        let value: Option<String> = conn
          .query_row(
            &format!(
              "SELECT {col} FROM admin WHERE id = 1 AND {col} IS NOT NULL"
            ),
            [],
            |r| r.get(0),
          )
          .optional()
          .map_err(sql_err)?;
        Ok(value.into_iter().map(|v| (col.to_string(), v)).collect())
      }
      Self::SsoUserTotp => query_pair_rows(
        conn,
        "SELECT username, totp_secret FROM sso_users WHERE totp_secret IS NOT NULL",
      ),
    }
  }

  pub(crate) fn update_row(
    self,
    conn: &Connection,
    row_id: &str,
    new_value: &str,
  ) -> Result<(), ApiError> {
    match self {
      Self::SecretValue => {
        conn
          .execute(
            "UPDATE secrets SET value = ?2 WHERE name = ?1",
            params![row_id, new_value],
          )
          .map_err(sql_err)?;
      }
      Self::SecretPrevValue => {
        conn
          .execute(
            "UPDATE secrets SET prev_value = ?2 WHERE name = ?1",
            params![row_id, new_value],
          )
          .map_err(sql_err)?;
      }
      Self::AppAccountPassword => {
        conn
          .execute(
            "UPDATE app_accounts SET password = ?2 WHERE name = ?1",
            params![row_id, new_value],
          )
          .map_err(sql_err)?;
      }
      Self::AccountToken => {
        conn
          .execute(
            "UPDATE accounts SET token = ?2 WHERE name = ?1",
            params![row_id, new_value],
          )
          .map_err(sql_err)?;
      }
      Self::EncryptedSetting(key) => {
        conn
          .execute(
            "UPDATE settings SET value = ?2 WHERE key = ?1",
            params![key, new_value],
          )
          .map_err(sql_err)?;
      }
      Self::AdminTotp(col) => {
        conn
          .execute(
            &format!("UPDATE admin SET {col} = ?1 WHERE id = 1"),
            [new_value],
          )
          .map_err(sql_err)?;
      }
      Self::SsoUserTotp => {
        conn
          .execute(
            "UPDATE sso_users SET totp_secret = ?2 WHERE username = ?1",
            params![row_id, new_value],
          )
          .map_err(sql_err)?;
      }
    }
    Ok(())
  }
}

#[derive(Debug, Clone)]
pub(crate) struct SlotDecryptError {
  pub slot: EncryptedSlot,
  pub row_id: String,
}

impl SlotDecryptError {
  pub(crate) fn describe(&self) -> String {
    self.slot.describe_row(&self.row_id)
  }
}

#[derive(Debug)]
pub(crate) enum VerifyError {
  Decrypt(SlotDecryptError),
  Db(ApiError),
}

impl VerifyError {
  pub(crate) fn describe(&self) -> String {
    match self {
      Self::Decrypt(err) => {
        format!("无法用当前主密钥解密 {}", err.describe())
      }
      Self::Db(err) => err.message.clone(),
    }
  }
}

pub(crate) fn encrypted_setting_slot(
  name: &str,
) -> Option<EncryptedSlot> {
  ENCRYPTED_SETTINGS
    .iter()
    .copied()
    .find(|&key| key == name)
    .map(EncryptedSlot::EncryptedSetting)
}

pub(crate) fn admin_totp_slot(field: &str) -> Option<EncryptedSlot> {
  ADMIN_TOTP_COLUMNS
    .iter()
    .copied()
    .find(|&col| col == field)
    .map(EncryptedSlot::AdminTotp)
}

pub(crate) fn verify_all_slots_decryptable(
  conn: &Connection,
  key: &CredentialsKey,
  check_schema: bool,
) -> Result<(), VerifyError> {
  for &slot in ALL_ENCRYPTED_SLOTS {
    let rows = slot
      .read_rows(conn, check_schema)
      .map_err(VerifyError::Db)?;
    for (row_id, value) in rows {
      if value.starts_with(ENCRYPTED)
        && key.decrypt_slot(slot, &row_id, &value).is_err()
      {
        return Err(VerifyError::Decrypt(SlotDecryptError {
          slot,
          row_id,
        }));
      }
    }
  }
  Ok(())
}

pub(super) fn has_any_encrypted_row(
  conn: &Connection,
) -> Result<Option<(EncryptedSlot, String)>, ApiError> {
  for &slot in ALL_ENCRYPTED_SLOTS {
    let rows = slot.read_rows(conn, false)?;
    for (row_id, value) in rows {
      if value.starts_with(ENCRYPTED) {
        return Ok(Some((slot, row_id)));
      }
    }
  }
  Ok(None)
}

/// 离线恢复与快照校验：仅在遇到密文行时按需跟随软链读取 32B 主密钥并遍历全部 7 类位点。
/// 无密文且无密钥文件时放行；历史漏检两列（`secrets.prev_value`、`sso_users.totp_secret`）
/// 坏密文仅打警告放行，保持与启动不变量 4 一致；其余 5 类核心列解密失败时拒绝并指明表、列、行名（不含值）。
pub fn verify_snapshot_decryptable(
  c: &Connection,
  path: &Path,
) -> Result<(), ApiError> {
  let invalid = |detail: &str| {
    ApiError::new(
      ErrorCode::Conflict,
      format!("快照中的加密凭据无法用当前主密钥解密（{detail}）"),
    )
    .with_hint("核对数据目录中的 secrets.key")
  };
  let mut key: Option<CredentialsKey> = None;
  for &slot in ALL_ENCRYPTED_SLOTS {
    let rows =
      slot.read_rows(c, true).map_err(|e| invalid(&e.message))?;
    for (row_id, value) in rows {
      if !value.starts_with(ENCRYPTED) {
        continue;
      }
      if key.is_none() {
        let loaded = match read_key_file_follow(path) {
          Ok(KeyFileRead::Valid(bytes)) => {
            CredentialsKey::new(&bytes.0)
          }
          _ => {
            return Err(invalid(
              "secrets.key 缺失、不可读或长度不是 32 字节",
            ));
          }
        };
        key = Some(loaded);
      }
      if key.as_ref().is_some_and(|k| {
        k.decrypt_slot(slot, &row_id, &value).is_err()
      }) {
        let loc = slot.describe_row(&row_id);
        if slot.is_legacy_warn_only_on_boot() {
          tracing::warn!(
            "快照校验跳过历史坏密文（已放行恢复，轮换主密钥前需先修复或清理）：{loc}"
          );
          continue;
        }
        return Err(invalid(&loc));
      }
    }
  }
  Ok(())
}

fn query_pair_rows(
  conn: &Connection,
  sql: &str,
) -> Result<Vec<(String, String)>, ApiError> {
  let mut stmt = conn.prepare(sql).map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?
    .collect::<Result<Vec<_>, _>>()
    .map_err(sql_err)?;
  Ok(rows)
}

fn has_table(c: &Connection, table: &str) -> Result<bool, ApiError> {
  c.query_row(
    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
    [table],
    |r| r.get(0),
  )
  .map_err(sql_err)
}

fn table_has_column(
  c: &Connection,
  table: &str,
  column: &str,
) -> bool {
  let Ok(mut stmt) =
    c.prepare(&format!("PRAGMA table_info({table})"))
  else {
    return false;
  };
  stmt
    .query_map([], |r| r.get::<_, String>(1))
    .ok()
    .is_some_and(|rows| rows.flatten().any(|name| name == column))
}
