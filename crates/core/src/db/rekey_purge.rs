//! 旧主密钥副本（`secrets.key.prev`）的安全守卫清理（规格 §5.4 #5 / #7 / #8）。

use std::{
  fs,
  io::ErrorKind,
  path::{Path, PathBuf},
};

use wharf_api_types::{ApiError, ErrorCode};

use super::{
  Db, DbInner,
  key_files::{
    CREDENTIALS_KEY_FILE, CREDENTIALS_KEY_NEXT_FILE,
    CREDENTIALS_KEY_PREV_FILE, KeyFileRead, PREV_EXPIRES_AT_SETTING,
    PREV_FINGERPRINT_SETTING, read_regular_key_file, same_inode,
    wipe_and_remove_regular_file,
  },
  set_setting, setting,
  slots::verify_all_slots_decryptable,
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
  let disk_ok = matches!(
    read_regular_key_file(&key_path),
    Ok(KeyFileRead::Valid(ref k)) if k.fingerprint() == expected_fp
  );
  if !disk_ok
    || verify_all_slots_decryptable(
      &inner.conn,
      &inner.credentials,
      false,
    )
    .is_err()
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
