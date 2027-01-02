//! `CredentialsKey` 加解密原语、静态凭据迁移与业务凭据读写接口。

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
  ChaCha20Poly1305, KeyInit as _, Nonce,
  aead::{Aead as _, Payload},
};
use rusqlite::{Connection, OptionalExtension as _, params};
use wharf_api_types::ApiError;

use super::{
  AccountRow, clear_secret_prev, json_err,
  key_files::key_fingerprint,
  secret_not_found, set_setting, setting,
  slots::{
    ALL_ENCRYPTED_SLOTS, ENCRYPTED, EncryptedSlot, admin_totp_slot,
    encrypted_setting_slot,
  },
  sql_err,
};

pub struct CredentialsKey {
  cipher: ChaCha20Poly1305,
  fingerprint: String,
}

impl CredentialsKey {
  pub(super) fn new(bytes: &[u8; 32]) -> Self {
    Self {
      cipher: ChaCha20Poly1305::new(bytes.into()),
      fingerprint: key_fingerprint(bytes),
    }
  }

  pub fn fingerprint(&self) -> &str {
    &self.fingerprint
  }

  pub(super) fn decrypt_error(name: &str) -> ApiError {
    ApiError::internal(format!("主密钥不匹配，无法解密密钥 {name}"))
  }

  pub(crate) fn encrypt_slot(
    &self,
    slot: EncryptedSlot,
    row_id: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce)
      .map_err(|_| ApiError::internal("随机数不可用"))?;
    let aad = slot.aad(row_id);
    let ciphertext = self
      .cipher
      .encrypt(
        Nonce::from_slice(&nonce),
        Payload {
          msg: value.as_bytes(),
          aad: aad.as_bytes(),
        },
      )
      .map_err(|_| {
        ApiError::internal(format!(
          "无法加密 {}",
          slot.describe_row(row_id)
        ))
      })?;
    let mut record = nonce.to_vec();
    record.extend(ciphertext);
    Ok(format!("{ENCRYPTED}{}", STANDARD.encode(record)))
  }

  pub(crate) fn decrypt_slot(
    &self,
    slot: EncryptedSlot,
    row_id: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    let err = || Self::decrypt_error(&slot.describe_row(row_id));
    let bytes = STANDARD
      .decode(value.strip_prefix(ENCRYPTED).ok_or_else(err)?)
      .map_err(|_| err())?;
    let (nonce, ciphertext) =
      bytes.split_at_checked(12).ok_or_else(err)?;
    let aad = slot.aad(row_id);
    let plaintext = self
      .cipher
      .decrypt(
        Nonce::from_slice(nonce),
        Payload {
          msg: ciphertext,
          aad: aad.as_bytes(),
        },
      )
      .map_err(|_| err())?;
    String::from_utf8(plaintext).map_err(|_| err())
  }

  pub(crate) fn decrypt_slot_compat(
    &self,
    slot: EncryptedSlot,
    row_id: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    if value.starts_with(ENCRYPTED) {
      self.decrypt_slot(slot, row_id, value)
    } else {
      Ok(value.to_string())
    }
  }

  pub(super) fn migrate(
    &self,
    conn: &mut Connection,
  ) -> Result<bool, ApiError> {
    let tx = conn.transaction().map_err(sql_err)?;
    let mut changed = false;
    for &slot in ALL_ENCRYPTED_SLOTS {
      let rows = slot.read_rows(&tx, false)?;
      for (row_id, value) in rows {
        if value.starts_with(ENCRYPTED) {
          if let Err(err) = self.decrypt_slot(slot, &row_id, &value) {
            if slot.is_legacy_warn_only_on_boot() {
              tracing::warn!(
                "静态凭据校验跳过历史坏密文（已放行启动，轮换主密钥前需先修复或清理）：{}",
                slot.describe_row(&row_id)
              );
              continue;
            }
            return Err(err);
          }
        } else {
          let encrypted = self.encrypt_slot(slot, &row_id, &value)?;
          slot.update_row(&tx, &row_id, &encrypted)?;
          changed = true;
        }
      }
    }
    tx.commit().map_err(sql_err)?;
    Ok(changed)
  }

  pub fn setting(
    &self,
    conn: &Connection,
    name: &str,
  ) -> Result<Option<String>, ApiError> {
    let slot = encrypted_setting_slot(name).ok_or_else(|| {
      ApiError::internal(format!("未登记的加密设置键：{name}"))
    })?;
    setting(conn, name)?
      .map(|value| self.decrypt_slot_compat(slot, name, &value))
      .transpose()
  }

  pub fn set_setting(
    &self,
    conn: &Connection,
    name: &str,
    value: Option<&str>,
  ) -> Result<(), ApiError> {
    let slot = encrypted_setting_slot(name).ok_or_else(|| {
      ApiError::internal(format!("未登记的加密设置键：{name}"))
    })?;
    let encrypted = value
      .map(|v| self.encrypt_slot(slot, name, v))
      .transpose()?;
    set_setting(conn, name, encrypted.as_deref())
  }

  pub fn put_account(
    &self,
    conn: &Connection,
    mut row: AccountRow,
  ) -> Result<AccountRow, ApiError> {
    let token = self.encrypt_slot(
      EncryptedSlot::AccountToken,
      &row.name,
      &row.token,
    )?;
    row.display_name = conn
      .query_row(
        "INSERT INTO accounts (name, kind, token, zones, warnings, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (name) DO UPDATE SET token = excluded.token,
           zones = excluded.zones, warnings = excluded.warnings, updated_at = excluded.updated_at
         WHERE accounts.kind = excluded.kind RETURNING display_name",
        params![
          row.name,
          row.kind,
          token,
          serde_json::to_string(&row.zones).map_err(json_err)?,
          serde_json::to_string(&row.warnings).map_err(json_err)?,
          row.updated_at
        ],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| {
        ApiError::invalid("同名账号已属于其他厂商，请换一个名字")
      })?;
    Ok(row)
  }

  pub fn encrypt_admin_field(
    &self,
    field: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    let slot = admin_totp_slot(field).ok_or_else(|| {
      ApiError::internal(format!("未登记的管理员加密字段：{field}"))
    })?;
    self.encrypt_slot(slot, field, value)
  }

  pub fn decrypt_admin_field(
    &self,
    field: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    let slot = admin_totp_slot(field).ok_or_else(|| {
      ApiError::internal(format!("未登记的管理员加密字段：{field}"))
    })?;
    self.decrypt_slot_compat(slot, field, value)
  }

  pub fn secret(
    &self,
    conn: &Connection,
    name: &str,
  ) -> Result<Option<String>, ApiError> {
    let value: Option<String> = conn
      .query_row(
        "SELECT value FROM secrets WHERE name = ?1",
        [name],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?;
    value
      .map(|value| {
        self.decrypt_slot(EncryptedSlot::SecretValue, name, &value)
      })
      .transpose()
  }

  pub fn rotate_secret(
    &self,
    conn: &Connection,
    name: &str,
    value: &str,
    now: i64,
    keep_until: Option<i64>,
    create: bool,
  ) -> Result<(), ApiError> {
    let tx = conn.unchecked_transaction().map_err(sql_err)?;
    self
      .rotate_secret_in(&tx, name, value, now, keep_until, create)?;
    tx.commit().map_err(sql_err)
  }

  pub(crate) fn rotate_secret_in(
    &self,
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    value: &str,
    now: i64,
    keep_until: Option<i64>,
    create: bool,
  ) -> Result<(), ApiError> {
    match self.secret(tx, name)? {
      None if create => {
        self.put_secret(tx, name, value, now, false)?
      }
      None => return Err(secret_not_found(name)),
      Some(old) if old != value => {
        crate::pending::egress_secret_changed(tx, name, value)?;
        let previous = keep_until
          .map(|_| {
            self.encrypt_slot(
              EncryptedSlot::SecretPrevValue,
              name,
              &old,
            )
          })
          .transpose()?;
        tx.execute(
          "UPDATE secrets SET value = ?2, updated_at = ?3, prev_value = ?4,
           prev_expires_at = ?5 WHERE name = ?1",
          params![
            name,
            self.encrypt_slot(EncryptedSlot::SecretValue, name, value)?,
            now,
            previous,
            keep_until
          ],
        )
        .map_err(sql_err)?;
      }
      Some(_) if keep_until.is_none() => {
        clear_secret_prev(tx, name)?;
      }
      Some(_) => {}
    }
    Ok(())
  }

  pub fn rollback_secret(
    &self,
    conn: &Connection,
    name: &str,
    now: i64,
  ) -> Result<(), ApiError> {
    let tx = conn.unchecked_transaction().map_err(sql_err)?;
    let previous: Option<String> = tx
      .query_row(
        "SELECT CASE WHEN prev_expires_at > ?2 THEN prev_value END FROM secrets WHERE name = ?1",
        params![name, now],
        |row| row.get(0),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| secret_not_found(name))?;
    clear_secret_prev(&tx, name)?;
    if let Some(previous) = previous {
      let value = self.decrypt_slot(
        EncryptedSlot::SecretPrevValue,
        name,
        &previous,
      )?;
      crate::pending::egress_secret_changed(&tx, name, &value)?;
      self.put_secret(&tx, name, &value, now, true)?;
      return tx.commit().map_err(sql_err);
    }
    tx.commit().map_err(sql_err)?;
    Err(
      ApiError::invalid(format!(
        "密钥 {name} 没有可回退的旧值（未保留或已过期）"
      ))
      .with_hint("用 wharf secret set 重新写入需要的值"),
    )
  }

  pub fn put_secret(
    &self,
    conn: &Connection,
    name: &str,
    value: &str,
    now: i64,
    replace: bool,
  ) -> Result<(), ApiError> {
    let value =
      self.encrypt_slot(EncryptedSlot::SecretValue, name, value)?;
    conn
      .execute(
        "INSERT INTO secrets (name, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at WHERE ?4",
        params![name, value, now, replace],
      )
      .map_err(sql_err)?;
    Ok(())
  }

  pub fn app_password(
    &self,
    conn: &Connection,
    name: &str,
  ) -> Result<Option<String>, ApiError> {
    let value: Option<String> = conn
      .query_row(
        "SELECT password FROM app_accounts WHERE name = ?1",
        [name],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?;
    value
      .map(|value| {
        self.decrypt_slot(
          EncryptedSlot::AppAccountPassword,
          name,
          &value,
        )
      })
      .transpose()
  }

  pub fn encrypt_sso_user_totp(
    &self,
    username: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    self.encrypt_slot(EncryptedSlot::SsoUserTotp, username, value)
  }

  pub fn decrypt_sso_user_totp(
    &self,
    username: &str,
    value: &str,
  ) -> Result<String, ApiError> {
    self.decrypt_slot(EncryptedSlot::SsoUserTotp, username, value)
  }

  pub fn put_app_account(
    &self,
    conn: &Connection,
    name: &str,
    username: &str,
    password: &str,
    note: Option<&str>,
    now: i64,
  ) -> Result<(), ApiError> {
    let password = self.encrypt_slot(
      EncryptedSlot::AppAccountPassword,
      name,
      password,
    )?;
    conn
      .execute(
        "INSERT INTO app_accounts (name, username, password, note, updated_at) VALUES (?1, ?2, ?3, COALESCE(?4, ''), ?5)
         ON CONFLICT (name) DO UPDATE SET username = excluded.username, password = excluded.password,
         note = COALESCE(?4, app_accounts.note), updated_at = excluded.updated_at",
        params![name, username, password, note, now],
      )
      .map_err(sql_err)?;
    Ok(())
  }
}
