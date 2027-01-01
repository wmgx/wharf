//! 控制面主密钥磁盘文件常量、`ZeroizingKey` 与防符号链接/硬链原子文件操作。

use std::{
  fs::{self, File, OpenOptions},
  io::{self, Read as _, Seek as _, SeekFrom, Write as _},
  os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
  path::Path,
};

use rusqlite::Connection;
use sha2::{Digest as _, Sha256};
use wharf_api_types::{ApiError, ErrorCode};

use super::sql_err;

pub const CREDENTIALS_KEY_FILE: &str = "secrets.key";
pub const CREDENTIALS_KEY_NEXT_FILE: &str = "secrets.key.next";
pub const CREDENTIALS_KEY_PREV_FILE: &str = "secrets.key.prev";
pub(crate) const CREDENTIALS_KEY_NEXT_TMP: &str =
  ".secrets.key.next.tmp";
pub(crate) const CREDENTIALS_KEY_PREV_TMP: &str =
  ".secrets.key.prev.tmp";

pub const KEY_FINGERPRINT_SETTING: &str =
  "credentials.key_fingerprint";
pub const REKEY_AT_SETTING: &str = "credentials.rekey_at";
pub const PREV_FINGERPRINT_SETTING: &str =
  "credentials.prev_fingerprint";
pub const PREV_EXPIRES_AT_SETTING: &str =
  "credentials.prev_expires_at";

/// 轮换期间临时持有 32 字节原始密钥，离开作用域立即易失清零。
pub struct ZeroizingKey(pub [u8; 32]);

impl ZeroizingKey {
  pub fn random() -> Result<Self, ApiError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
      .map_err(|_| ApiError::internal("随机数不可用"))?;
    Ok(Self(bytes))
  }

  pub fn fingerprint(&self) -> String {
    key_fingerprint(&self.0)
  }
}

impl std::fmt::Debug for ZeroizingKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("ZeroizingKey([REDACTED])")
  }
}

impl Drop for ZeroizingKey {
  fn drop(&mut self) {
    for byte in &mut self.0 {
      // 避免编译器省略密钥清零。
      unsafe { std::ptr::write_volatile(byte, 0) };
    }
  }
}

/// 仅返回 8 位截断 SHA-256 指纹，不暴露任何原始密钥字节。
pub fn key_fingerprint(bytes: &[u8; 32]) -> String {
  hex::encode(&Sha256::digest(bytes)[..4])
}

pub(crate) enum KeyFileRead {
  Missing,
  NotRegular,
  WrongLength,
  Valid(ZeroizingKey),
}

pub(crate) fn read_regular_key_file(
  path: &Path,
) -> io::Result<KeyFileRead> {
  let meta = match fs::symlink_metadata(path) {
    Ok(meta) => meta,
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      return Ok(KeyFileRead::Missing);
    }
    Err(e) => return Err(e),
  };
  if !meta.is_file() {
    return Ok(KeyFileRead::NotRegular);
  }
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW)
    .open(path)?;
  read_key_from_file(file)
}

/// 仅用于常规只读启动加载与快照只读校验：允许跟随符号链接，
/// 仍严格要求目标为普通文件且长度恰好 32 字节；悬空符号链接返回 `NotRegular`。
pub(crate) fn read_key_file_follow(
  path: &Path,
) -> io::Result<KeyFileRead> {
  let meta = match fs::metadata(path) {
    Ok(meta) => meta,
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      return match fs::symlink_metadata(path) {
        Ok(_) => Ok(KeyFileRead::NotRegular),
        Err(se) if se.kind() == io::ErrorKind::NotFound => {
          Ok(KeyFileRead::Missing)
        }
        Err(se) => Err(se),
      };
    }
    Err(e) => return Err(e),
  };
  if !meta.is_file() {
    return Ok(KeyFileRead::NotRegular);
  }
  let file = File::open(path)?;
  read_key_from_file(file)
}

fn read_key_from_file(mut file: File) -> io::Result<KeyFileRead> {
  if !file.metadata()?.is_file() {
    return Ok(KeyFileRead::NotRegular);
  }
  let mut buf = [0u8; 33];
  let mut total = 0;
  while total < buf.len() {
    let n = file.read(&mut buf[total..])?;
    if n == 0 {
      break;
    }
    total += n;
  }
  if total != 32 {
    for byte in &mut buf {
      unsafe { std::ptr::write_volatile(byte, 0) };
    }
    return Ok(KeyFileRead::WrongLength);
  }
  let mut key = ZeroizingKey([0u8; 32]);
  key.0.copy_from_slice(&buf[..32]);
  for byte in &mut buf {
    unsafe { std::ptr::write_volatile(byte, 0) };
  }
  Ok(KeyFileRead::Valid(key))
}

pub(super) fn sync_dir(dir: &Path) -> io::Result<()> {
  File::open(dir).and_then(|f| f.sync_all())
}

pub(super) fn same_inode(a: &Path, b: &Path) -> io::Result<bool> {
  let ma = fs::symlink_metadata(a)?;
  let mb = fs::symlink_metadata(b)?;
  Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino())
}

fn same_inode_any(
  path: &Path,
  protect: &[&Path],
) -> io::Result<bool> {
  let meta = fs::symlink_metadata(path)?;
  for other in protect {
    match fs::symlink_metadata(other) {
      Ok(om) if om.dev() == meta.dev() && om.ino() == meta.ino() => {
        return Ok(true);
      }
      Ok(_) => {}
      Err(e) if e.kind() == io::ErrorKind::NotFound => {}
      Err(e) => return Err(e),
    }
  }
  Ok(false)
}

pub(super) fn has_stale_tmp_file(data_dir: &Path) -> bool {
  [CREDENTIALS_KEY_NEXT_TMP, CREDENTIALS_KEY_PREV_TMP]
    .into_iter()
    .any(|name| fs::symlink_metadata(data_dir.join(name)).is_ok())
}

pub(super) fn clean_stale_tmp_key_files(
  data_dir: &Path,
  protect: &[&Path],
) -> io::Result<()> {
  let mut removed = false;
  for name in [CREDENTIALS_KEY_NEXT_TMP, CREDENTIALS_KEY_PREV_TMP] {
    let path = data_dir.join(name);
    let meta = match fs::symlink_metadata(&path) {
      Ok(m) => m,
      Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    };
    if !meta.is_file() || same_inode_any(&path, protect)? {
      continue;
    }
    fs::remove_file(&path)?;
    removed = true;
  }
  if removed {
    sync_dir(data_dir)?;
  }
  Ok(())
}

pub(super) fn write_atomic_key_file(
  tmp_path: &Path,
  final_path: &Path,
  bytes: &[u8; 32],
  protect: &[&Path],
) -> io::Result<()> {
  let dir = final_path.parent().ok_or_else(|| {
    io::Error::new(io::ErrorKind::InvalidInput, "密钥路径缺少父目录")
  })?;
  if let Ok(meta) = fs::symlink_metadata(tmp_path) {
    if !meta.is_file() || same_inode_any(tmp_path, protect)? {
      return Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "临时密钥路径异常，拒绝覆盖",
      ));
    }
    fs::remove_file(tmp_path)?;
  }
  let mut file = OpenOptions::new()
    .create_new(true)
    .write(true)
    .mode(0o600)
    .custom_flags(libc::O_NOFOLLOW)
    .open(tmp_path)?;
  let write_res =
    file.write_all(bytes).and_then(|()| file.sync_all());
  drop(file);
  if let Err(e) = write_res {
    let _ = fs::remove_file(tmp_path);
    return Err(e);
  }
  if let Err(e) = fs::rename(tmp_path, final_path) {
    let _ = fs::remove_file(tmp_path);
    return Err(e);
  }
  sync_dir(dir)
}

pub(super) fn wipe_and_remove_regular_file(
  path: &Path,
  protect: &[&Path],
) -> Result<bool, ApiError> {
  let meta = match fs::symlink_metadata(path) {
    Ok(m) => m,
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      return Ok(false);
    }
    Err(e) => {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!("读取待清理密钥文件元数据失败：{}", e.kind()),
      ));
    }
  };
  if !meta.is_file() {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "待清理密钥文件不是普通文件，已拒绝删除",
    ));
  }
  if same_inode_any(path, protect).map_err(|e| {
    ApiError::new(
      ErrorCode::Conflict,
      format!("核对密钥文件 inode 失败：{}", e.kind()),
    )
  })? {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "待清理密钥文件与生效主密钥指向同一文件，已拒绝删除",
    ));
  }
  let mut file = OpenOptions::new()
    .write(true)
    .custom_flags(libc::O_NOFOLLOW)
    .open(path)
    .map_err(|e| {
      ApiError::new(
        ErrorCode::Conflict,
        format!("打开待清理密钥文件失败：{}", e.kind()),
      )
    })?;
  let fd_meta = file.metadata().map_err(|e| {
    ApiError::new(
      ErrorCode::Conflict,
      format!("读取密钥文件描述符元数据失败：{}", e.kind()),
    )
  })?;
  if !fd_meta.is_file() {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "待清理密钥文件不是普通文件，已拒绝删除",
    ));
  }
  for other in protect {
    if let Ok(om) = fs::symlink_metadata(other)
      && om.dev() == fd_meta.dev()
      && om.ino() == fd_meta.ino()
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "待清理密钥文件与生效主密钥指向同一文件，已拒绝删除",
      ));
    }
  }
  file
    .seek(SeekFrom::Start(0))
    .and_then(|_| file.write_all(&[0u8; 32]))
    .and_then(|()| file.sync_all())
    .map_err(|e| {
      ApiError::new(
        ErrorCode::Conflict,
        format!("覆写清零旧密钥文件失败：{}", e.kind()),
      )
    })?;
  drop(file);
  fs::remove_file(path).map_err(|e| {
    ApiError::new(
      ErrorCode::Conflict,
      format!("删除旧密钥文件失败：{}", e.kind()),
    )
  })?;
  if let Some(dir) = path.parent() {
    sync_dir(dir).map_err(|e| {
      ApiError::new(
        ErrorCode::Conflict,
        format!("同步数据目录失败：{}", e.kind()),
      )
    })?;
  }
  Ok(true)
}

pub(super) fn wal_checkpoint_truncate(
  conn: &Connection,
) -> Result<(), ApiError> {
  let (busy, _, _): (i64, i64, i64) = conn
    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
      Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
    .map_err(sql_err)?;
  if busy != 0 {
    return Err(ApiError::internal(
      "WAL checkpoint 被阻塞，未能截断旧密文帧",
    ));
  }
  Ok(())
}
