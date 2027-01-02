//! 控制面启动时的主密钥加载与中断轮换双态恢复判定（分支 A / B / C）。

use std::{
  fs::{self, OpenOptions},
  io::{self, Write as _},
  os::unix::fs::OpenOptionsExt as _,
  path::Path,
};

use anyhow::Context as _;
use rusqlite::Connection;

use super::{
  credentials::CredentialsKey,
  key_files::{
    CREDENTIALS_KEY_NEXT_FILE, CREDENTIALS_KEY_PREV_FILE,
    CREDENTIALS_KEY_PREV_TMP, KEY_FINGERPRINT_SETTING, KeyFileRead,
    PREV_EXPIRES_AT_SETTING, ZeroizingKey, clean_stale_tmp_key_files,
    has_stale_tmp_file, read_key_file_follow, read_regular_key_file,
    sync_dir, wal_checkpoint_truncate, write_atomic_key_file,
  },
  rekey_purge::cleanup_historical_prev_with_key,
  setting,
  slots::{
    ENCRYPTED, EncryptedSlot, has_any_encrypted_row,
    verify_all_slots_decryptable,
  },
};

impl CredentialsKey {
  pub(super) fn load(
    conn: &Connection,
    path: &Path,
    fenced: bool,
  ) -> anyhow::Result<Self> {
    let data_dir = path.parent().ok_or_else(|| {
      anyhow::anyhow!("主密钥路径无效：{}", path.display())
    })?;
    let next_path = data_dir.join(CREDENTIALS_KEY_NEXT_FILE);
    match fs::symlink_metadata(&next_path) {
      Ok(_) => recover_interrupted_rekey(
        conn, data_dir, path, &next_path, fenced,
      ),
      Err(e) if e.kind() == io::ErrorKind::NotFound => {
        load_regular(conn, data_dir, path, fenced)
      }
      Err(e) => Err(e).with_context(|| {
        format!("检查未完成主密钥文件 {}", next_path.display())
      }),
    }
  }
}

fn load_regular(
  conn: &Connection,
  data_dir: &Path,
  path: &Path,
  fenced: bool,
) -> anyhow::Result<CredentialsKey> {
  match read_key_file_follow(path)
    .with_context(|| format!("读取主密钥 {}", path.display()))?
  {
    KeyFileRead::Valid(bytes) => {
      let key = CredentialsKey::new(&bytes.0);
      // 不变量 4：历史漏检的两列若存在旧坏密文，启动仅记警告、不拒启；轮换时严格拒绝并指明条目。
      for slot in
        [EncryptedSlot::SecretPrevValue, EncryptedSlot::SsoUserTotp]
      {
        if let Ok(rows) = slot.read_rows(conn, false) {
          for (row_id, value) in rows {
            if value.starts_with(ENCRYPTED)
              && key.decrypt_slot(slot, &row_id, &value).is_err()
            {
              tracing::warn!(
                "检测到历史密文无法用当前主密钥解密（已放行启动，轮换主密钥前需先修复或清理）：{}",
                slot.describe_row(&row_id)
              );
            }
          }
        }
      }
      // §5.4 #9：仅在非冻结且已验证生效主密钥全量可解后清理残留临时文件。
      if !fenced
        && has_stale_tmp_file(data_dir)
        && verify_all_slots_decryptable(conn, &key, false).is_ok()
      {
        let _ = clean_stale_tmp_key_files(data_dir, &[path]);
      }
      Ok(key)
    }
    KeyFileRead::NotRegular => {
      anyhow::bail!("主密钥不是普通文件：{}", path.display())
    }
    KeyFileRead::WrongLength => {
      if let Some((slot, row_id)) = has_any_encrypted_row(conn)
        .map_err(|e| anyhow::anyhow!(e.message))?
      {
        anyhow::bail!(
          "{}",
          CredentialsKey::decrypt_error(&slot.describe_row(&row_id))
            .message
        );
      }
      anyhow::bail!("主密钥文件长度不对：{}", path.display())
    }
    KeyFileRead::Missing => {
      if let Some((slot, row_id)) = has_any_encrypted_row(conn)
        .map_err(|e| anyhow::anyhow!(e.message))?
      {
        anyhow::bail!(
          "{}",
          CredentialsKey::decrypt_error(&slot.describe_row(&row_id))
            .message
        );
      }
      let bytes = ZeroizingKey::random()
        .map_err(|e| anyhow::anyhow!(e.message))?;
      let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("创建主密钥 {}", path.display()))?;
      if let Err(e) =
        file.write_all(&bytes.0).and_then(|()| file.sync_all())
      {
        let _ = fs::remove_file(path);
        return Err(e)
          .with_context(|| format!("写入主密钥 {}", path.display()));
      }
      let _ = sync_dir(data_dir);
      Ok(CredentialsKey::new(&bytes.0))
    }
  }
}

fn recover_interrupted_rekey(
  conn: &Connection,
  data_dir: &Path,
  key_path: &Path,
  next_path: &Path,
  fenced: bool,
) -> anyhow::Result<CredentialsKey> {
  let cur = match read_regular_key_file(key_path)
    .with_context(|| format!("读取主密钥 {}", key_path.display()))?
  {
    KeyFileRead::Valid(bytes) => bytes,
    _ => {
      anyhow::bail!(
        "检测到中断的主密钥轮换，但 {} 缺失或损坏；未删除任何密钥文件，请核对数据目录或使用热快照离线恢复",
        key_path.display()
      );
    }
  };
  let cur_key = CredentialsKey::new(&cur.0);
  let db_fp = setting(conn, KEY_FINGERPRINT_SETTING)
    .map_err(|e| anyhow::anyhow!(e.message))?;

  let next = match read_regular_key_file(next_path).with_context(
    || format!("读取临时主密钥 {}", next_path.display()),
  )? {
    KeyFileRead::Valid(bytes) => bytes,
    KeyFileRead::WrongLength => {
      // §5.2 & §5.4 #6：截断/损坏的 .next 仅在 !fenced、cur 全量可解且 db_fp 为 None 或 cur_fp 时才清理。
      let fp_matches_cur = db_fp.is_none()
        || db_fp.as_deref() == Some(cur_key.fingerprint());
      if !fenced
        && fp_matches_cur
        && verify_all_slots_decryptable(conn, &cur_key, false).is_ok()
      {
        fs::remove_file(next_path).with_context(|| {
          format!("清理损坏的 {}", next_path.display())
        })?;
        sync_dir(data_dir).with_context(|| {
          format!("同步数据目录 {}", data_dir.display())
        })?;
        let _ = clean_stale_tmp_key_files(data_dir, &[key_path]);
        tracing::warn!(
          "检测到截断的 secrets.key.next 且原主密钥（{}）可解全部密文，已清理残留并沿用原主密钥",
          cur_key.fingerprint()
        );
        return Ok(cur_key);
      }
      anyhow::bail!(
        "检测到损坏的 secrets.key.next 且无法确认原主密钥（{}）状态；未删除任何密钥文件，请核对数据目录并按运维文档恢复",
        cur_key.fingerprint()
      );
    }
    KeyFileRead::NotRegular | KeyFileRead::Missing => {
      anyhow::bail!(
        "检测到异常的 secrets.key.next（非普通文件）；未删除任何密钥文件，请核对数据目录"
      );
    }
  };

  let next_key = CredentialsKey::new(&next.0);
  let has_cipher = has_any_encrypted_row(conn)
    .map_err(|e| anyhow::anyhow!(e.message))?
    .is_some();
  let cur_ver = verify_all_slots_decryptable(conn, &cur_key, false);
  let next_ver = verify_all_slots_decryptable(conn, &next_key, false);

  let next_ok = if has_cipher {
    next_ver.is_ok()
  } else {
    db_fp.as_deref() == Some(next_key.fingerprint())
  };
  let cur_ok = if has_cipher {
    cur_ver.is_ok()
  } else {
    db_fp.is_none() || db_fp.as_deref() == Some(cur_key.fingerprint())
  };

  // 分支 A：数据库已提交新密钥密文（或空库已写入 new_fp），向前收尾。
  if next_ok
    && (!cur_ok
      || (!has_cipher
        && db_fp.as_deref() == Some(next_key.fingerprint())))
  {
    if fenced {
      anyhow::bail!(
        "控制面处于搬迁冻结态，拒绝在启动时替换 secrets.key（{} → {}）；未修改任何密钥文件",
        cur_key.fingerprint(),
        next_key.fingerprint()
      );
    }
    anyhow::ensure!(
      next_ver.is_ok(),
      "无法确认新主密钥（{}）可解全部密文，拒绝替换 secrets.key",
      next_key.fingerprint()
    );
    let need_prev = setting(conn, PREV_EXPIRES_AT_SETTING)
      .map_err(|e| anyhow::anyhow!(e.message))?
      .is_some();
    if need_prev {
      let prev_path = data_dir.join(CREDENTIALS_KEY_PREV_FILE);
      let prev_already_cur = matches!(
        read_regular_key_file(&prev_path),
        Ok(KeyFileRead::Valid(ref existing)) if existing.0 == cur.0
      );
      if !prev_already_cur {
        let prev_tmp = data_dir.join(CREDENTIALS_KEY_PREV_TMP);
        write_atomic_key_file(
          &prev_tmp,
          &prev_path,
          &cur.0,
          &[key_path, next_path],
        )
        .with_context(|| {
          format!("补写旧主密钥副本 {}", prev_path.display())
        })?;
      }
    }
    fs::rename(next_path, key_path).with_context(|| {
      format!(
        "替换主密钥 {} → {}",
        next_path.display(),
        key_path.display()
      )
    })?;
    sync_dir(data_dir).with_context(|| {
      format!("同步数据目录 {}", data_dir.display())
    })?;
    wal_checkpoint_truncate(conn)
      .map_err(|e| anyhow::anyhow!(e.message))?;
    // §5.4 #5：keep_prev_hours == 0（!need_prev）提交后崩溃重启，分支 A 同步按守卫清理历史 .prev；
    // 清理失败仅打告警，不阻断启动。
    if !need_prev {
      let prev_path = data_dir.join(CREDENTIALS_KEY_PREV_FILE);
      if fs::symlink_metadata(&prev_path).is_ok()
        && let Err(err) = cleanup_historical_prev_with_key(
          conn,
          &next_key,
          data_dir,
          next_key.fingerprint(),
        )
      {
        tracing::warn!(
          "启动恢复分支 A 已完成主密钥替换，但清理历史 secrets.key.prev 未通过守卫（已保留）：{}",
          err.message
        );
      }
    }
    let _ = clean_stale_tmp_key_files(data_dir, &[key_path]);
    tracing::warn!(
      "检测到中断的主密钥轮换已完成数据库提交，已自动完成 secrets.key 替换（{} → {}）",
      cur_key.fingerprint(),
      next_key.fingerprint()
    );
    return Ok(next_key);
  }

  // 分支 B：数据库未提交，原密钥全量可解且 db_fp != new_fp，向后清理 .next。
  if cur_ok
    && !next_ok
    && db_fp.as_deref() != Some(next_key.fingerprint())
  {
    anyhow::ensure!(
      cur_ver.is_ok(),
      "原主密钥（{}）未通过全量密文校验，拒绝清理 secrets.key.next",
      cur_key.fingerprint()
    );
    if !fenced {
      fs::remove_file(next_path).with_context(|| {
        format!("清理未提交的 {}", next_path.display())
      })?;
      sync_dir(data_dir).with_context(|| {
        format!("同步数据目录 {}", data_dir.display())
      })?;
      let _ = clean_stale_tmp_key_files(data_dir, &[key_path]);
    }
    tracing::warn!(
      "检测到中断的主密钥轮换未提交数据库，已清理 secrets.key.next 并沿用原主密钥（{}）",
      cur_key.fingerprint()
    );
    return Ok(cur_key);
  }

  // 分支 C：无法确定，硬报错拒启，绝不删任何密钥文件。
  anyhow::bail!(
    "检测到中断的主密钥轮换且无法确定生效密钥（secrets.key 指纹 {}，secrets.key.next 指纹 {}）；未删除任何密钥文件，请核对数据目录中的 secrets.key / secrets.key.next / secrets.key.prev 或参考热快照离线恢复步骤",
    cur_key.fingerprint(),
    next_key.fingerprint()
  )
}
