//! 在线主密钥轮换事务引擎（Write-Ahead Key Staging + 不确定态三重写冻结）。

use std::{fs, io::ErrorKind, path::PathBuf};

use rusqlite::{Connection, TransactionBehavior};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{AuditEntry, CoreRekeyCounts},
};

use super::{
  Db, DbInner,
  credentials::CredentialsKey,
  key_files::{
    CREDENTIALS_KEY_FILE, CREDENTIALS_KEY_NEXT_FILE,
    CREDENTIALS_KEY_NEXT_TMP, CREDENTIALS_KEY_PREV_FILE,
    CREDENTIALS_KEY_PREV_TMP, KEY_FINGERPRINT_SETTING, KeyFileRead,
    PREV_EXPIRES_AT_SETTING, PREV_FINGERPRINT_SETTING,
    REKEY_AT_SETTING, ZeroizingKey, clean_stale_tmp_key_files,
    read_regular_key_file, sync_dir, wal_checkpoint_truncate,
    write_atomic_key_file,
  },
  now_ms,
  rekey_purge::{
    cleanup_historical_prev_after_promote,
    cleanup_next_before_commit_or_freeze, enter_uncertain_freeze,
  },
  set_setting, setting,
  slots::{
    ALL_ENCRYPTED_SLOTS, EncryptedSlot, has_any_encrypted_row,
    verify_all_slots_decryptable,
  },
  sql_err,
};

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct RekeyPauseHook {
  pub entered: std::sync::Arc<tokio::sync::Notify>,
  pub release: std::sync::Arc<
    std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
  >,
}

#[cfg(test)]
impl std::fmt::Debug for RekeyPauseHook {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("RekeyPauseHook")
  }
}

#[derive(Debug, Clone)]
pub(crate) struct RekeyParams {
  pub data_dir: PathBuf,
  pub keep_prev_hours: u16,
  pub skip_snapshot: bool,
  pub actor: String,
  pub source: Option<String>,
  #[cfg(test)]
  pub fault: Option<RekeyFault>,
  #[cfg(test)]
  pub pause_hook: Option<RekeyPauseHook>,
}

#[derive(Debug, Clone)]
pub(crate) struct RekeyOutcome {
  pub old_key_fingerprint: String,
  pub new_key_fingerprint: String,
  pub rotated_at_ms: i64,
  pub snapshot_id: Option<String>,
  pub counts: CoreRekeyCounts,
  pub prev_expires_at_ms: Option<i64>,
}

#[derive(Debug)]
pub(crate) struct RekeyError {
  pub error: ApiError,
  /// 为 true 时调用方须同步置位 `CoreMove::lock_writes_until_restart` 与 `safe_mode`。
  pub freeze_until_restart: bool,
}

impl RekeyError {
  pub(super) fn normal(error: ApiError) -> Self {
    Self {
      error,
      freeze_until_restart: false,
    }
  }

  pub(super) fn freeze(error: ApiError) -> Self {
    Self {
      error,
      freeze_until_restart: true,
    }
  }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RekeyFault {
  /// F2：写完 secrets.key.next 后、事务开始前模拟进程崩溃（不清理 .next）。
  CrashAfterNextStaged,
  /// F3 ①：事务内重加密中途注入 SQL 错误，验证安全回滚 + 复核后删 .next。
  SqlErrorInTx,
  /// F3 ②：写完 .next 后篡改 secrets.prev_value，验证回滚后复核失败 → 拒删 .next 并冻结写入。
  TamperSecretPrevAfterNext,
  /// F3 ②：写完 .next 后篡改 sso_users.totp_secret，验证回滚后复核失败 → 拒删 .next 并冻结写入。
  TamperSsoTotpAfterNext,
  /// F3b ①：tx.commit() 实际已提交后模拟返回 IO/fsync 错误。
  CommitErrActuallyCommitted,
  /// F3b ②：tx.commit() 实际未提交（已回滚）后模拟返回 IO/fsync 错误。
  CommitErrActuallyRolledBack,
  /// F4：tx.commit() 成功后直接跳过 Step 4 模拟掉电崩溃。
  CrashAfterCommitBeforeRename,
  /// F5：Step 4 rename(secrets.key.next, secrets.key) 返回模拟 IO 错误。
  RenameNextFailed,
  /// 提交后 panic：验证 catch_unwind 在同一 DbInner 锁内设 query_only=ON + credentials_broken=true 并返回 freeze。
  PanicAfterCommit,
}

impl Db {
  pub async fn key_fingerprint(&self) -> Result<String, ApiError> {
    let inner = self.inner.clone();
    tokio::task::spawn_blocking(move || {
      let guard = inner.lock().unwrap_or_else(|p| p.into_inner());
      if guard.credentials_broken {
        return Err(ApiError::internal(
          "主密钥状态未决，请重启控制面完成恢复",
        ));
      }
      Ok(guard.credentials.fingerprint().to_owned())
    })
    .await
    .map_err(|e| ApiError::internal(format!("数据库任务失败：{e}")))?
  }

  /// 在同一把 `DbInner` 锁内完成热快照（可选）、预落盘 `.next`、单事务全量重加密、
  /// WAL 截断、留存 `.prev`、原子替换 `secrets.key` 及内存即时切换。
  /// 发生 panic 时通过 `catch_unwind` 在释放 `DbInner` 锁之前即刻设置 `credentials_broken`
  /// 与 `PRAGMA query_only = ON` 并返回 `freeze`，彻底消除中间写入窗口。
  pub(crate) async fn rekey_with_snapshot(
    &self,
    params: RekeyParams,
  ) -> Result<RekeyOutcome, RekeyError> {
    let inner = self.inner.clone();
    tokio::task::spawn_blocking(move || {
      let mut guard = inner.lock().unwrap_or_else(|p| p.into_inner());
      match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || rekey_locked(&mut guard, params),
      )) {
        Ok(result) => result,
        Err(_) => {
          guard.credentials_broken = true;
          if let Err(e) =
            guard.conn.pragma_update(None, "query_only", true)
          {
            tracing::error!(
              "主密钥轮换 panic 兜底设置 PRAGMA query_only=ON 失败：{e}"
            );
          }
          Err(RekeyError::freeze(ApiError::internal(
            "主密钥轮换过程中发生异常中断，已保留现场并冻结全部写入，请检查日志并重启控制面完成恢复",
          )))
        }
      }
    })
    .await
    .map_err(|e| {
      RekeyError::freeze(ApiError::internal(format!(
        "主密钥轮换阻塞任务异常退出，已冻结全部写入，请重启控制面完成恢复：{e}"
      )))
    })?
  }
}

fn rekey_locked(
  inner: &mut DbInner,
  params: RekeyParams,
) -> Result<RekeyOutcome, RekeyError> {
  if inner.credentials_broken {
    return Err(RekeyError::normal(ApiError::internal(
      "主密钥状态未决，请重启控制面完成恢复",
    )));
  }
  let data_dir = &params.data_dir;
  let key_path = data_dir.join(CREDENTIALS_KEY_FILE);
  let next_path = data_dir.join(CREDENTIALS_KEY_NEXT_FILE);
  let prev_path = data_dir.join(CREDENTIALS_KEY_PREV_FILE);
  let next_tmp = data_dir.join(CREDENTIALS_KEY_NEXT_TMP);
  let prev_tmp = data_dir.join(CREDENTIALS_KEY_PREV_TMP);

  if let Some(expected) = &inner.key_path
    && expected != &key_path
  {
    return Err(RekeyError::normal(ApiError::new(
      ErrorCode::Conflict,
      "数据目录与已打开数据库的主密钥路径不一致，已拒绝轮换",
    )));
  }

  let old_key = match read_regular_key_file(&key_path) {
    Ok(KeyFileRead::Valid(bytes)) => bytes,
    Ok(KeyFileRead::Missing) => {
      return Err(RekeyError::normal(ApiError::new(
        ErrorCode::Conflict,
        "数据目录中缺少 secrets.key，无法轮换主密钥",
      )));
    }
    Ok(KeyFileRead::NotRegular) => {
      return Err(RekeyError::normal(
        ApiError::new(
          ErrorCode::Conflict,
          "secrets.key 不是普通文件（例如符号链接），已拒绝在线轮换",
        )
        .with_hint(
          "如需在线轮换，请先将 secrets.key 替换为数据目录内的普通 0600 文件；若由外部密钥管理挂载软链，请通过外部流程轮换",
        ),
      ));
    }
    Ok(KeyFileRead::WrongLength) => {
      return Err(RekeyError::normal(ApiError::new(
        ErrorCode::Conflict,
        "secrets.key 长度不是 32 字节，已拒绝轮换",
      )));
    }
    Err(e) => {
      return Err(RekeyError::normal(ApiError::internal(format!(
        "读取 secrets.key 失败：{}",
        e.kind()
      ))));
    }
  };
  let old_fp = old_key.fingerprint();
  if old_fp != inner.credentials.fingerprint() {
    return Err(RekeyError::normal(ApiError::new(
      ErrorCode::Conflict,
      "磁盘 secrets.key 与内存主密钥指纹不一致，已拒绝轮换",
    )));
  }

  match fs::symlink_metadata(&next_path) {
    Err(e) if e.kind() == ErrorKind::NotFound => {}
    Ok(_) => {
      return Err(RekeyError::normal(
        ApiError::new(
          ErrorCode::Conflict,
          "检测到未完成的 secrets.key.next，已拒绝执行新的主密钥轮换",
        )
        .with_hint("请检查磁盘并重启控制面完成上次中断恢复"),
      ));
    }
    Err(e) => {
      return Err(RekeyError::normal(ApiError::internal(format!(
        "检查 secrets.key.next 失败：{}",
        e.kind()
      ))));
    }
  }

  if crate::pending::load(&inner.conn)
    .map_err(RekeyError::normal)?
    .core_move
    .is_some()
  {
    return Err(RekeyError::normal(ApiError::new(
      ErrorCode::Busy,
      "存在未完成的控制面搬迁，禁止轮换主密钥",
    )));
  }
  if setting(&inner.conn, crate::armed_apply::ARMED_KEY)
    .map_err(RekeyError::normal)?
    .is_some()
  {
    return Err(RekeyError::normal(ApiError::new(
      ErrorCode::Busy,
      "存在带保险执行确认倒计时，禁止轮换主密钥",
    )));
  }

  // 不变量 4 & 5：落盘 .next 之前先全量验证全部 7 类位点密文可解；
  // 历史 secrets.prev_value / sso_users.totp_secret 存在坏密文时干净拒绝并指明具体条目。
  if let Err(err) = verify_all_slots_decryptable(
    &inner.conn,
    &inner.credentials,
    false,
  ) {
    return Err(RekeyError::normal(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "轮换前密文校验失败：{}，已中止主密钥轮换",
          err.describe()
        ),
      )
      .with_hint("请先修复或清理该条无法解密的历史凭据后再重试"),
    ));
  }

  // 空库且库内 credentials.key_fingerprint 与当前 secrets.key 不符时，
  // 在 Step 1/写 .next 之前修正为当前主密钥指纹，确保后续中断能确定性走分支 B 而非落入分支 C。
  let has_cipher = has_any_encrypted_row(&inner.conn)
    .map_err(RekeyError::normal)?
    .is_some();
  if !has_cipher
    && let Some(stale_fp) =
      setting(&inner.conn, KEY_FINGERPRINT_SETTING)
        .map_err(RekeyError::normal)?
    && stale_fp != old_fp
  {
    tracing::warn!(
      "检测到空库 credentials.key_fingerprint（{stale_fp}）与当前 secrets.key（{old_fp}）不符，轮换前已修正为当前主密钥指纹"
    );
    set_setting(&inner.conn, KEY_FINGERPRINT_SETTING, Some(&old_fp))
      .map_err(RekeyError::normal)?;
  }

  // [Step 1] 轮换前本机热快照（默认执行，可由 --skip-snapshot 跳过）。
  let snapshot_id = if params.skip_snapshot {
    None
  } else {
    let info = crate::db_snapshot::write_snapshot_on_conn(
      &inner.conn,
      data_dir,
      crate::db_snapshot::Trigger::Rekey,
      "轮换控制面主密钥前".into(),
    )
    .map_err(RekeyError::normal)?;
    Some(info.id)
  };

  // [Step 2] 生成新密钥并原子预落盘 secrets.key.next（此时数据库完全未动）。
  let _ = clean_stale_tmp_key_files(data_dir, &[&key_path]);
  let mut new_key =
    ZeroizingKey::random().map_err(RekeyError::normal)?;
  while new_key.fingerprint() == old_fp {
    new_key = ZeroizingKey::random().map_err(RekeyError::normal)?;
  }
  let new_fp = new_key.fingerprint();
  let new_credentials = CredentialsKey::new(&new_key.0);

  if let Err(e) = write_atomic_key_file(
    &next_tmp,
    &next_path,
    &new_key.0,
    &[&key_path],
  ) {
    let err = ApiError::internal(format!(
      "预落盘 secrets.key.next 失败：{}",
      e.kind()
    ));
    // 若 rename 已完成但 sync_dir 报错导致 .next 留在盘上，须走清理或冻结守卫，绝不放任残留。
    if !matches!(
      fs::symlink_metadata(&next_path),
      Err(meta_err) if meta_err.kind() == ErrorKind::NotFound
    ) {
      return cleanup_next_before_commit_or_freeze(
        inner,
        &key_path,
        &next_path,
        &old_fp,
        &new_fp,
        new_credentials,
        err,
      );
    }
    return Err(RekeyError::normal(err));
  }

  #[cfg(test)]
  if let Some(hook) = &params.pause_hook {
    hook.entered.notify_one();
    if let Some(rx) = hook
      .release
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .take()
    {
      let _ = rx.recv();
    }
  }

  #[cfg(test)]
  match params.fault {
    Some(RekeyFault::CrashAfterNextStaged) => {
      return Err(RekeyError::normal(ApiError::internal(
        "测试注入：写 secrets.key.next 后模拟崩溃",
      )));
    }
    Some(RekeyFault::TamperSecretPrevAfterNext) => {
      let _ = inner.conn.execute(
        "UPDATE secrets SET prev_value = 'enc:v1:AAAA' WHERE prev_value IS NOT NULL",
        [],
      );
    }
    Some(RekeyFault::TamperSsoTotpAfterNext) => {
      let _ = inner.conn.execute(
        "UPDATE sso_users SET totp_secret = 'enc:v1:AAAA' WHERE totp_secret IS NOT NULL",
        [],
      );
    }
    _ => {}
  }

  // [Step 3] 事务外确保 PRAGMA synchronous = FULL（结束后恢复原值）。
  // 此时 .next 已落盘，查询或设置失败均须经 cleanup_next_before_commit_or_freeze 清理或冻结。
  let prev_sync: i64 =
    match inner
      .conn
      .pragma_query_value(None, "synchronous", |r| r.get(0))
    {
      Ok(level) => level,
      Err(e) => {
        return cleanup_next_before_commit_or_freeze(
          inner,
          &key_path,
          &next_path,
          &old_fp,
          &new_fp,
          new_credentials,
          sql_err(e),
        );
      }
    };
  let restore_sync = (prev_sync < 2).then_some(prev_sync);
  if prev_sync < 2
    && let Err(e) =
      inner.conn.pragma_update(None, "synchronous", 2i64)
  {
    return cleanup_next_before_commit_or_freeze(
      inner,
      &key_path,
      &next_path,
      &old_fp,
      &new_fp,
      new_credentials,
      sql_err(e),
    );
  }

  let rotated_at_ms = now_ms();
  let prev_expires_at_ms = (params.keep_prev_hours > 0).then(|| {
    rotated_at_ms
      .saturating_add(i64::from(params.keep_prev_hours) * 3_600_000)
  });

  let step3 = run_rekey_transaction(
    inner,
    &new_credentials,
    &old_fp,
    &new_fp,
    rotated_at_ms,
    prev_expires_at_ms,
    snapshot_id.as_deref(),
    &params,
  );

  let counts = match step3 {
    Step3Result::Committed(counts) => {
      #[cfg(test)]
      if params.fault == Some(RekeyFault::PanicAfterCommit) {
        panic!("测试注入：tx.commit() 之后发生 panic");
      }
      #[cfg(test)]
      if params.fault
        == Some(RekeyFault::CrashAfterCommitBeforeRename)
      {
        restore_synchronous(&inner.conn, restore_sync);
        return Err(RekeyError::normal(ApiError::internal(
          "测试注入：tx.commit() 后跳过 Step 4 模拟掉电",
        )));
      }
      let cp = wal_checkpoint_truncate(&inner.conn);
      restore_synchronous(&inner.conn, restore_sync);
      if let Err(cp_err) = cp {
        enter_uncertain_freeze(inner, new_credentials, &new_fp);
        return Err(RekeyError::freeze(ApiError::internal(format!(
          "主密钥轮换事务已提交，但 WAL checkpoint 失败，已保留 secrets.key.next 并冻结写入，请检查磁盘后重启控制面：{}",
          cp_err.message
        ))));
      }
      counts
    }
    Step3Result::RolledBackBeforeCommit {
      tx_err,
      rollback_ok,
    } => {
      restore_synchronous(&inner.conn, restore_sync);
      if !rollback_ok || !inner.conn.is_autocommit() {
        enter_uncertain_freeze(inner, new_credentials, &new_fp);
        return Err(RekeyError::freeze(ApiError::internal(format!(
          "主密钥轮换事务回滚异常，已保留 secrets.key.next 并冻结写入，请重启控制面完成恢复：{}",
          tx_err.message
        ))));
      }
      return cleanup_next_before_commit_or_freeze(
        inner,
        &key_path,
        &next_path,
        &old_fp,
        &new_fp,
        new_credentials,
        tx_err,
      );
    }
    Step3Result::CommitUncertain(commit_err) => {
      if inner.conn.is_autocommit() {
        restore_synchronous(&inner.conn, restore_sync);
      }
      // 不变量 3 & §5.4 #2：tx.commit() 报错时无条件禁止删除或覆写任何密钥文件。
      enter_uncertain_freeze(inner, new_credentials, &new_fp);
      return Err(RekeyError::freeze(ApiError::internal(format!(
        "主密钥轮换提交结果不确定，已保留 secrets.key.next 并冻结全部写入，请检查磁盘后重启控制面完成恢复：{}",
        commit_err.message
      ))));
    }
  };

  // [Step 4] 前置断言（§5.4 #3 & #4）：确认新密钥全量可解、db_fp == new_fp、.next 完好。
  let step4_ready = verify_all_slots_decryptable(
    &inner.conn,
    &new_credentials,
    false,
  )
  .is_ok()
    && setting(&inner.conn, KEY_FINGERPRINT_SETTING)
      .ok()
      .flatten()
      .as_deref()
      == Some(new_fp.as_str())
    && matches!(
      read_regular_key_file(&next_path),
      Ok(KeyFileRead::Valid(ref k)) if k.fingerprint() == new_fp
    );
  if !step4_ready {
    enter_uncertain_freeze(inner, new_credentials, &new_fp);
    return Err(RekeyError::freeze(ApiError::internal(
      "主密钥轮换提交后前置复核未通过，已保留 secrets.key.next 并冻结写入，请检查磁盘后重启控制面",
    )));
  }

  if params.keep_prev_hours > 0
    && let Err(e) = write_atomic_key_file(
      &prev_tmp,
      &prev_path,
      &old_key.0,
      &[&key_path, &next_path],
    )
  {
    enter_uncertain_freeze(inner, new_credentials, &new_fp);
    return Err(RekeyError::freeze(ApiError::internal(format!(
      "写入旧主密钥副本 secrets.key.prev 失败（{}），已保留 secrets.key.next 并冻结写入，请检查磁盘后重启控制面",
      e.kind()
    ))));
  }

  #[cfg(test)]
  let rename_res: std::io::Result<()> =
    if params.fault == Some(RekeyFault::RenameNextFailed) {
      Err(std::io::Error::other("测试注入：rename 失败"))
    } else {
      fs::rename(&next_path, &key_path)
        .and_then(|()| sync_dir(data_dir))
    };
  #[cfg(not(test))]
  let rename_res: std::io::Result<()> =
    fs::rename(&next_path, &key_path)
      .and_then(|()| sync_dir(data_dir));

  if let Err(e) = rename_res {
    enter_uncertain_freeze(inner, new_credentials, &new_fp);
    return Err(RekeyError::freeze(ApiError::internal(format!(
      "原子替换 secrets.key 失败（{}），已保留 secrets.key.next 并冻结写入，请检查磁盘后重启控制面",
      e.kind()
    ))));
  }

  // 同一把 DbInner 锁内即时切换内存密钥，零竞态窗口。
  inner.credentials = new_credentials;

  // §5.4 #5：keep_prev_hours == 0 时，仅在 rename + sync_dir 成功后按守卫清理历史 .prev。
  if params.keep_prev_hours == 0
    && fs::symlink_metadata(&prev_path).is_ok()
    && let Err(err) =
      cleanup_historical_prev_after_promote(inner, data_dir, &new_fp)
  {
    tracing::warn!(
      "轮换已成功但清理历史 secrets.key.prev 未通过守卫（已保留）：{}",
      err.message
    );
  }

  Ok(RekeyOutcome {
    old_key_fingerprint: old_fp,
    new_key_fingerprint: new_fp,
    rotated_at_ms,
    snapshot_id,
    counts,
    prev_expires_at_ms,
  })
}

enum Step3Result {
  Committed(CoreRekeyCounts),
  RolledBackBeforeCommit { tx_err: ApiError, rollback_ok: bool },
  CommitUncertain(ApiError),
}

#[allow(clippy::too_many_arguments)]
fn run_rekey_transaction(
  inner: &mut DbInner,
  new_credentials: &CredentialsKey,
  old_fp: &str,
  new_fp: &str,
  rotated_at_ms: i64,
  prev_expires_at_ms: Option<i64>,
  snapshot_id: Option<&str>,
  params: &RekeyParams,
) -> Step3Result {
  let tx = match inner
    .conn
    .transaction_with_behavior(TransactionBehavior::Immediate)
  {
    Ok(tx) => tx,
    Err(e) => {
      return Step3Result::RolledBackBeforeCommit {
        tx_err: sql_err(e),
        rollback_ok: true,
      };
    }
  };

  let body_res: Result<CoreRekeyCounts, ApiError> = (|| {
    let mut counts = CoreRekeyCounts::default();
    for &slot in ALL_ENCRYPTED_SLOTS {
      let rows = slot.read_rows(&tx, false)?;
      for (row_id, raw_value) in rows {
        let plaintext = if slot.allows_plaintext_compat() {
          inner
            .credentials
            .decrypt_slot_compat(slot, &row_id, &raw_value)?
        } else {
          inner.credentials.decrypt_slot(slot, &row_id, &raw_value)?
        };
        let reencrypted =
          new_credentials.encrypt_slot(slot, &row_id, &plaintext)?;
        slot.update_row(&tx, &row_id, &reencrypted)?;
        match slot {
          EncryptedSlot::SecretValue => counts.secrets += 1,
          EncryptedSlot::SecretPrevValue => counts.secrets_prev += 1,
          EncryptedSlot::AppAccountPassword => {
            counts.app_accounts += 1
          }
          EncryptedSlot::AccountToken => counts.accounts += 1,
          EncryptedSlot::EncryptedSetting(_) => counts.settings += 1,
          EncryptedSlot::AdminTotp(_) => counts.admin_totp += 1,
          EncryptedSlot::SsoUserTotp => counts.sso_users_totp += 1,
        }
      }
      #[cfg(test)]
      if params.fault == Some(RekeyFault::SqlErrorInTx)
        && slot == EncryptedSlot::SecretValue
      {
        tx.execute(
          "UPDATE nonexistent_rekey_fault_table SET x = 1",
          [],
        )
        .map_err(sql_err)?;
      }
    }

    set_setting(&tx, KEY_FINGERPRINT_SETTING, Some(new_fp))?;
    set_setting(
      &tx,
      REKEY_AT_SETTING,
      Some(&rotated_at_ms.to_string()),
    )?;
    let prev_fp = prev_expires_at_ms.map(|_| old_fp);
    let prev_exp_str = prev_expires_at_ms.map(|ms| ms.to_string());
    set_setting(&tx, PREV_FINGERPRINT_SETTING, prev_fp)?;
    set_setting(
      &tx,
      PREV_EXPIRES_AT_SETTING,
      prev_exp_str.as_deref(),
    )?;

    let detail = format!(
      "在线轮换控制面主密钥：{old_fp} → {new_fp}（重加密 {} 条，热快照：{}）",
      counts.total(),
      snapshot_id.unwrap_or("已跳过")
    );
    crate::audit::insert_on(
      &tx,
      AuditEntry {
        id: 0,
        at: rotated_at_ms,
        kind: "api".into(),
        actor: params.actor.clone(),
        method: "POST".into(),
        path: "/api/core/rekey".into(),
        status: Some(200),
        duration_ms: None,
        detail: Some(detail),
        source: params.source.clone(),
      },
    )?;
    Ok(counts)
  })();

  let counts = match body_res {
    Ok(counts) => counts,
    Err(tx_err) => {
      let rollback_ok = tx.rollback().is_ok();
      return Step3Result::RolledBackBeforeCommit {
        tx_err,
        rollback_ok,
      };
    }
  };

  #[cfg(test)]
  let commit_res: Result<(), ApiError> = match params.fault {
    Some(RekeyFault::CommitErrActuallyCommitted) => {
      if let Err(e) = tx.commit() {
        Err(sql_err(e))
      } else {
        Err(ApiError::internal(
          "测试注入：tx.commit() 后模拟 fsync/IO 错误（实际已提交）",
        ))
      }
    }
    Some(RekeyFault::CommitErrActuallyRolledBack) => {
      let _ = tx.rollback();
      Err(ApiError::internal(
        "测试注入：tx.commit() 模拟 fsync/IO 错误（实际未提交）",
      ))
    }
    _ => tx.commit().map_err(sql_err),
  };
  #[cfg(not(test))]
  let commit_res: Result<(), ApiError> = tx.commit().map_err(sql_err);

  match commit_res {
    Ok(()) => Step3Result::Committed(counts),
    Err(commit_err) => Step3Result::CommitUncertain(commit_err),
  }
}

fn restore_synchronous(conn: &Connection, restore: Option<i64>) {
  if let Some(level) = restore
    && let Err(e) = conn.pragma_update(None, "synchronous", level)
  {
    tracing::warn!("恢复 PRAGMA synchronous={level} 失败：{e}");
  }
}
