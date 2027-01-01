//! 旧主密钥副本（`secrets.key.prev`）的安全守卫清理（规格 §5.4 #5 / #7 / #8）。

use std::{
  fs,
  io::ErrorKind,
  path::{Path, PathBuf},
};

use rusqlite::Connection;
use wharf_api_types::{ApiError, ErrorCode};

use super::{
  Db, DbInner,
  credentials::CredentialsKey,
  key_files::{
    CREDENTIALS_KEY_FILE, CREDENTIALS_KEY_NEXT_FILE,
    CREDENTIALS_KEY_PREV_FILE, KEY_FINGERPRINT_SETTING, KeyFileRead,
    PREV_EXPIRES_AT_SETTING, PREV_FINGERPRINT_SETTING,
    read_regular_key_file, same_inode, sync_dir,
    wipe_and_remove_regular_file,
  },
  rekey::{RekeyError, RekeyOutcome},
  set_setting, setting,
  slots::{has_any_encrypted_row, verify_all_slots_decryptable},
};

impl Db {
  /// 手工清理 `secrets.key.prev`（严格落实规格 §5.4 #7）。
  pub(crate) async fn purge_prev_key_file(
    &self,
    data_dir: PathBuf,
  ) -> Result<bool, ApiError> {
    let inner = self.inner.clone();
    tokio::task::spawn_blocking(move || {
      let guard = inner.lock().unwrap_or_else(|p| p.into_inner());
      purge_prev_locked(&guard, &data_dir, None)
    })
    .await
    .map_err(|e| ApiError::internal(format!("数据库任务失败：{e}")))?
  }

  /// 到期自动清理 `secrets.key.prev`（严格落实规格 §5.4 #8）。
  /// 守卫不满足时记录警告并跳过清理，保留 `secrets.key.prev`。
  pub(crate) async fn cleanup_expired_prev_key(
    &self,
    data_dir: PathBuf,
    now: i64,
  ) -> Result<bool, ApiError> {
    let inner = self.inner.clone();
    tokio::task::spawn_blocking(move || {
      let guard = inner.lock().unwrap_or_else(|p| p.into_inner());
      match purge_prev_locked(&guard, &data_dir, Some(now)) {
        Ok(removed) => Ok(removed),
        Err(err) if err.code == ErrorCode::Conflict => {
          tracing::warn!(
            "到期自动清理 secrets.key.prev 未通过安全守卫，已跳过并保留旧密钥：{}",
            err.message
          );
          Ok(false)
        }
        Err(err) => Err(err),
      }
    })
    .await
    .map_err(|e| ApiError::internal(format!("数据库任务失败：{e}")))?
  }
}

/// §5.4 #5：keep_prev_hours == 0 在 rename 成功后按守卫清理历史 .prev。
pub(super) fn cleanup_historical_prev_after_promote(
  inner: &DbInner,
  data_dir: &Path,
  expected_fp: &str,
) -> Result<bool, ApiError> {
  cleanup_historical_prev_with_key(
    &inner.conn,
    &inner.credentials,
    data_dir,
    expected_fp,
  )
}

/// 供 Step 4 与启动恢复分支 A 共用的 §5.4 #5 守卫：校验无 `.next`、重读磁盘 `secrets.key` 并
/// 直接用磁盘密钥验证全量 7 类位点可解、确认 `.prev` 非同 inode，再覆写清零删除。
pub(super) fn cleanup_historical_prev_with_key(
  conn: &Connection,
  active_key: &CredentialsKey,
  data_dir: &Path,
  expected_fp: &str,
) -> Result<bool, ApiError> {
  let key_path = data_dir.join(CREDENTIALS_KEY_FILE);
  let next_path = data_dir.join(CREDENTIALS_KEY_NEXT_FILE);
  let prev_path = data_dir.join(CREDENTIALS_KEY_PREV_FILE);
  if !matches!(
    fs::symlink_metadata(&next_path),
    Err(e) if e.kind() == ErrorKind::NotFound
  ) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "检测到 secrets.key.next 仍存在",
    ));
  }
  let disk_key = match read_regular_key_file(&key_path) {
    Ok(KeyFileRead::Valid(bytes)) => bytes,
    _ => {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "新 secrets.key 缺失或非普通 32 字节文件",
      ));
    }
  };
  let disk_cred = CredentialsKey::new(&disk_key.0);
  if disk_cred.fingerprint() != expected_fp
    || active_key.fingerprint() != expected_fp
    || verify_all_slots_decryptable(conn, &disk_cred, false).is_err()
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "新 secrets.key 复核未通过",
    ));
  }
  if same_inode(&prev_path, &key_path).unwrap_or(true) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "secrets.key.prev 与 secrets.key 指向同一 inode",
    ));
  }
  wipe_and_remove_regular_file(&prev_path, &[&key_path])
}

/// §5.4 #7（手工 purge_prev）与 #8（到期 cleanup_expired_prev）共用的守卫清理逻辑。
fn purge_prev_locked(
  inner: &DbInner,
  data_dir: &Path,
  require_expired_at: Option<i64>,
) -> Result<bool, ApiError> {
  if inner.credentials_broken {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "主密钥状态未决，拒绝删除 secrets.key.prev",
    ));
  }
  if let Some(now) = require_expired_at {
    let Some(raw) = setting(&inner.conn, PREV_EXPIRES_AT_SETTING)?
    else {
      return Ok(false);
    };
    let Ok(expires_at) = raw.parse::<i64>() else {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "credentials.prev_expires_at 格式无效，跳过清理",
      ));
    };
    if now < expires_at {
      return Ok(false);
    }
  }

  let key_path = data_dir.join(CREDENTIALS_KEY_FILE);
  let next_path = data_dir.join(CREDENTIALS_KEY_NEXT_FILE);
  let prev_path = data_dir.join(CREDENTIALS_KEY_PREV_FILE);

  match fs::symlink_metadata(&next_path) {
    Err(e) if e.kind() == ErrorKind::NotFound => {}
    _ => {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "检测到未完成的 secrets.key.next，拒绝删除 secrets.key.prev",
      ));
    }
  }

  if matches!(
    fs::symlink_metadata(&prev_path),
    Err(e) if e.kind() == ErrorKind::NotFound
  ) {
    set_setting(&inner.conn, PREV_FINGERPRINT_SETTING, None)?;
    set_setting(&inner.conn, PREV_EXPIRES_AT_SETTING, None)?;
    return Ok(false);
  }

  let disk_key = match read_regular_key_file(&key_path) {
    Ok(KeyFileRead::Valid(bytes)) => bytes,
    _ => {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "磁盘 secrets.key 缺失或损坏，拒绝删除 secrets.key.prev",
      ));
    }
  };
  if disk_key.fingerprint() != inner.credentials.fingerprint() {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "磁盘 secrets.key 与内存主密钥指纹不一致，拒绝删除 secrets.key.prev",
    ));
  }
  if let Err(err) = verify_all_slots_decryptable(
    &inner.conn,
    &inner.credentials,
    false,
  ) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!(
        "当前 secrets.key 未通过全量密文校验（{}），拒绝删除 secrets.key.prev",
        err.describe()
      ),
    ));
  }

  let removed =
    wipe_and_remove_regular_file(&prev_path, &[&key_path])?;
  set_setting(&inner.conn, PREV_FINGERPRINT_SETTING, None)?;
  set_setting(&inner.conn, PREV_EXPIRES_AT_SETTING, None)?;
  Ok(removed)
}

/// §5.4 #1：仅当 rollback 完整、磁盘 secrets.key(OLD) 32B 完好且全量可解、
/// 且 db_fp != Some(new_fp) 时才删除 secrets.key.next；否则保留 .next 并冻结写入。
pub(super) fn cleanup_next_before_commit_or_freeze(
  inner: &mut DbInner,
  key_path: &Path,
  next_path: &Path,
  old_fp: &str,
  new_fp: &str,
  new_credentials: CredentialsKey,
  original_err: ApiError,
) -> Result<RekeyOutcome, RekeyError> {
  let disk_old_ok = matches!(
    read_regular_key_file(key_path),
    Ok(KeyFileRead::Valid(ref k)) if k.fingerprint() == old_fp
  );
  let db_old_ok = verify_all_slots_decryptable(
    &inner.conn,
    &inner.credentials,
    false,
  )
  .is_ok();
  let db_fp_ok = setting(&inner.conn, KEY_FINGERPRINT_SETTING)
    .is_ok_and(|fp| fp.as_deref() != Some(new_fp));

  if disk_old_ok && db_old_ok && db_fp_ok {
    let remove_res = fs::remove_file(next_path)
      .and_then(|()| next_path.parent().map_or(Ok(()), sync_dir));
    if remove_res.is_ok() {
      return Err(RekeyError::normal(original_err));
    }
  }

  enter_uncertain_freeze(inner, new_credentials, new_fp);
  Err(RekeyError::freeze(ApiError::internal(format!(
    "主密钥轮换回滚后安全复核未通过，已保留 secrets.key.next 并冻结写入，请检查磁盘后重启控制面：{}",
    original_err.message
  ))))
}

/// 探测库内实际密钥归属以对齐内存密钥（或置位 credentials_broken），
/// 并立即对 SQLite 连接开启 `PRAGMA query_only = ON`。
/// 空库判定口径与启动恢复 `recover_interrupted_rekey` 完全一致。
pub(super) fn enter_uncertain_freeze(
  inner: &mut DbInner,
  new_credentials: CredentialsKey,
  new_fp: &str,
) {
  let db_fp = setting(&inner.conn, KEY_FINGERPRINT_SETTING);
  let has_cipher = has_any_encrypted_row(&inner.conn);
  let old_fp = inner.credentials.fingerprint();
  match (db_fp, has_cipher) {
    (Ok(db_fp), Ok(has_cipher)) => {
      let has_cipher = has_cipher.is_some();
      let old_ok = if has_cipher {
        verify_all_slots_decryptable(
          &inner.conn,
          &inner.credentials,
          false,
        )
        .is_ok()
      } else {
        db_fp.is_none() || db_fp.as_deref() == Some(old_fp)
      };
      let new_ok = if has_cipher {
        verify_all_slots_decryptable(
          &inner.conn,
          &new_credentials,
          false,
        )
        .is_ok()
      } else {
        db_fp.as_deref() == Some(new_fp)
      };
      if new_ok
        && (!old_ok
          || (!has_cipher && db_fp.as_deref() == Some(new_fp)))
      {
        inner.credentials = new_credentials;
      } else if old_ok && !new_ok && db_fp.as_deref() != Some(new_fp)
      {
        // 内存维持 old_credentials，但绝不删除 .next。
      } else {
        inner.credentials_broken = true;
      }
    }
    _ => {
      inner.credentials_broken = true;
    }
  }
  if let Err(e) = inner.conn.pragma_update(None, "query_only", true) {
    tracing::error!(
      "主密钥异常冻结设置 PRAGMA query_only=ON 失败：{e}"
    );
  }
}
