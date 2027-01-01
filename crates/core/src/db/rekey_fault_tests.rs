//! 规格 §9.2 故障注入测试：覆盖 F1、F2、F3（①/②）、F3b（①/②）、F4（含空库）、F5、F6。

use std::fs;

use wharf_api_types::ErrorCode;

use super::{
  CREDENTIALS_KEY_FILE, CREDENTIALS_KEY_NEXT_FILE,
  CREDENTIALS_KEY_PREV_FILE, Db, KEY_FINGERPRINT_SETTING,
  PREV_EXPIRES_AT_SETTING, RekeyFault, ZeroizingKey, key_fingerprint,
  now_ms,
  rekey_tests::{
    assert_all_plaintexts_readable, params_for, read_raw_ciphertexts,
    seed_all_seven_slots,
  },
  set_setting,
  slots::{ALL_ENCRYPTED_SLOTS, EncryptedSlot},
  sql_err,
};

#[tokio::test]
async fn fault_f1_snapshot_failure_leaves_key_and_db_untouched() {
  let fx = seed_all_seven_slots().await;
  let old_key =
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap();
  fs::write(fx.dir.path().join("snapshots"), b"blocker").unwrap();

  let err = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 168, false, None))
    .await
    .unwrap_err();
  assert!(!err.freeze_until_restart);
  assert!(!fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    old_key
  );
  assert_all_plaintexts_readable(&fx.db).await;
}

#[tokio::test]
async fn fault_f2_crash_after_next_staged_recovers_via_branch_b() {
  let fx = seed_all_seven_slots().await;
  let old_fp = fx.db.key_fingerprint().await.unwrap();
  let err = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      168,
      true,
      Some(RekeyFault::CrashAfterNextStaged),
    ))
    .await
    .unwrap_err();
  assert!(!err.freeze_until_restart);
  assert!(fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
  drop(fx.db);

  let reopened = Db::open(&fx.db_path).unwrap();
  assert!(!fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
  assert_eq!(reopened.key_fingerprint().await.unwrap(), old_fp);
  assert_all_plaintexts_readable(&reopened).await;
}

#[tokio::test]
async fn fault_f3_sql_error_in_tx_rolls_back_and_cleans_next() {
  let fx = seed_all_seven_slots().await;
  let old_fp = fx.db.key_fingerprint().await.unwrap();
  let raw_before = read_raw_ciphertexts(&fx.db).await;
  let err = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      168,
      true,
      Some(RekeyFault::SqlErrorInTx),
    ))
    .await
    .unwrap_err();
  assert!(!err.freeze_until_restart);
  assert!(!fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
  assert_eq!(fx.db.key_fingerprint().await.unwrap(), old_fp);
  assert_eq!(read_raw_ciphertexts(&fx.db).await, raw_before);
  assert_all_plaintexts_readable(&fx.db).await;
}

#[tokio::test]
async fn fault_f3_tampered_slots_after_next_preserve_next_and_freeze()
{
  for fault in [
    RekeyFault::TamperSecretPrevAfterNext,
    RekeyFault::TamperSsoTotpAfterNext,
  ] {
    let fx = seed_all_seven_slots().await;
    let err = fx
      .db
      .rekey_with_snapshot(params_for(
        fx.dir.path(),
        168,
        true,
        Some(fault),
      ))
      .await
      .unwrap_err();
    // §5.4 #1：回滚后全量复核发现坏密文，严禁删 .next 并转入冻结。
    assert!(err.freeze_until_restart, "{fault:?}");
    assert!(fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
    assert!(
      fx.db
        .call(|c| set_setting(c, "probe.frozen", Some("1")))
        .await
        .is_err()
    );
    drop(fx.db);
    let conn = rusqlite::Connection::open(&fx.db_path).unwrap();
    let old_bytes: [u8; 32] =
      fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE))
        .unwrap()
        .try_into()
        .unwrap();
    let old_key = super::credentials::CredentialsKey::new(&old_bytes);
    assert_eq!(
      old_key.secret(&conn, "APP_API_KEY").unwrap().as_deref(),
      Some("plain-v2")
    );
  }
}

#[tokio::test]
async fn fault_f3b_commit_err_actually_committed_freezes_then_rolls_forward()
 {
  let fx = seed_all_seven_slots().await;
  let old_key =
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap();
  let err = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      168,
      true,
      Some(RekeyFault::CommitErrActuallyCommitted),
    ))
    .await
    .unwrap_err();
  assert!(err.freeze_until_restart);
  let next_path = fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  assert!(next_path.exists());
  let next_bytes = fs::read(&next_path).unwrap();
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    old_key
  );
  // 内存已自动对齐为 NEW，只读解密正常；PRAGMA query_only=ON 阻断写入；备份/导出被 .next 阻断。
  assert_all_plaintexts_readable(&fx.db).await;
  assert!(
    fx.db
      .call(|c| set_setting(c, "probe.write", Some("denied")))
      .await
      .is_err()
  );
  assert!(
    crate::core_rekey::reject_if_pending_rekey(fx.dir.path())
      .is_err()
  );
  assert!(crate::core_export::preflight(fx.dir.path(), 0).is_err());

  // 模拟重启：命中分支 A，自动补 .prev、完成 rename(.next -> secrets.key) 并恢复正常写入。
  drop(fx.db);
  let reopened = Db::open(&fx.db_path).unwrap();
  assert!(!next_path.exists());
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    next_bytes
  );
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_PREV_FILE)).unwrap(),
    old_key
  );
  assert_all_plaintexts_readable(&reopened).await;
  reopened
    .call(|c| set_setting(c, "probe.after_restart", Some("ok")))
    .await
    .unwrap();
}

#[tokio::test]
async fn fault_f3b_commit_err_actually_rolled_back_freezes_then_rolls_back()
 {
  let fx = seed_all_seven_slots().await;
  let old_key =
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap();
  let old_fp = fx.db.key_fingerprint().await.unwrap();
  let err = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      168,
      true,
      Some(RekeyFault::CommitErrActuallyRolledBack),
    ))
    .await
    .unwrap_err();
  assert!(err.freeze_until_restart);
  let next_path = fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  assert!(next_path.exists());
  // 内存保持 OLD，只读正常；PRAGMA query_only=ON 阻断直连写入。
  assert_eq!(fx.db.key_fingerprint().await.unwrap(), old_fp);
  assert_all_plaintexts_readable(&fx.db).await;
  assert!(
    fx.db
      .call(|c| set_setting(c, "probe.write", Some("denied")))
      .await
      .is_err()
  );

  // 模拟重启：命中分支 B，确认 OLD 全量可解后删 .next，恢复正常写入。
  drop(fx.db);
  let reopened = Db::open(&fx.db_path).unwrap();
  assert!(!next_path.exists());
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    old_key
  );
  assert_eq!(reopened.key_fingerprint().await.unwrap(), old_fp);
  assert_all_plaintexts_readable(&reopened).await;
  reopened
    .call(|c| set_setting(c, "probe.after_restart", Some("ok")))
    .await
    .unwrap();
}

#[tokio::test]
async fn fault_f4_crash_after_commit_before_rename_recovers_populated_and_empty_db()
 {
  // 场景 1：有数据的库。
  let fx = seed_all_seven_slots().await;
  let old_key =
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap();
  let _ = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      168,
      true,
      Some(RekeyFault::CrashAfterCommitBeforeRename),
    ))
    .await
    .unwrap_err();
  let next_path = fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  assert!(next_path.exists());
  let next_bytes = fs::read(&next_path).unwrap();
  drop(fx.db);

  let reopened = Db::open(&fx.db_path).unwrap();
  assert!(!next_path.exists());
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    next_bytes
  );
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_PREV_FILE)).unwrap(),
    old_key
  );
  assert_all_plaintexts_readable(&reopened).await;

  // 场景 2：空库（凭 credentials.key_fingerprint 确定性命中分支 A）。
  let empty_dir = tempfile::tempdir().unwrap();
  let empty_db_path = empty_dir.path().join("wharf.db");
  let empty_db = Db::open(&empty_db_path).unwrap();
  let _ = empty_db
    .rekey_with_snapshot(params_for(
      empty_dir.path(),
      168,
      true,
      Some(RekeyFault::CrashAfterCommitBeforeRename),
    ))
    .await
    .unwrap_err();
  let empty_next = empty_dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  let empty_next_bytes = fs::read(&empty_next).unwrap();
  drop(empty_db);

  let reopened_empty = Db::open(&empty_db_path).unwrap();
  assert!(!empty_next.exists());
  assert_eq!(
    fs::read(empty_dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    empty_next_bytes
  );
  let expected_fp = key_fingerprint(
    &<[u8; 32]>::try_from(empty_next_bytes.as_slice()).unwrap(),
  );
  assert_eq!(
    reopened_empty.key_fingerprint().await.unwrap(),
    expected_fp
  );
}

#[tokio::test]
async fn fault_f5_rename_failure_keeps_next_freezes_and_recovers_on_restart()
 {
  let fx = seed_all_seven_slots().await;
  let err = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      168,
      true,
      Some(RekeyFault::RenameNextFailed),
    ))
    .await
    .unwrap_err();
  assert!(err.freeze_until_restart);
  let next_path = fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  assert!(next_path.exists());
  let next_bytes = fs::read(&next_path).unwrap();
  assert_all_plaintexts_readable(&fx.db).await;
  assert!(
    fx.db
      .call(|c| set_setting(c, "probe.f5", Some("1")))
      .await
      .is_err()
  );
  assert!(
    crate::core_rekey::reject_if_pending_rekey(fx.dir.path())
      .is_err()
  );

  drop(fx.db);
  let reopened = Db::open(&fx.db_path).unwrap();
  assert!(!next_path.exists());
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    next_bytes
  );
  assert_all_plaintexts_readable(&reopened).await;
}

#[tokio::test]
async fn fault_f6_deletion_guards_and_synchronous_elevation() {
  let fx = seed_all_seven_slots().await;
  let _ = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 1, true, None))
    .await
    .unwrap();
  let key_path = fx.dir.path().join(CREDENTIALS_KEY_FILE);
  let prev_path = fx.dir.path().join(CREDENTIALS_KEY_PREV_FILE);
  let next_path = fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  fx.db
    .call(|c| {
      set_setting(
        c,
        PREV_EXPIRES_AT_SETTING,
        Some(&(now_ms() - 1000).to_string()),
      )
    })
    .await
    .unwrap();

  // ① 存在 .next → purge_prev 与 cleanup_expired_prev 均拒删。
  fs::write(&next_path, ZeroizingKey::random().unwrap().0).unwrap();
  assert_eq!(
    fx.db
      .purge_prev_key_file(fx.dir.path().to_path_buf())
      .await
      .unwrap_err()
      .code,
    ErrorCode::Conflict
  );
  assert!(
    !fx
      .db
      .cleanup_expired_prev_key(fx.dir.path().to_path_buf(), now_ms())
      .await
      .unwrap()
  );
  assert!(prev_path.exists());
  fs::remove_file(&next_path).unwrap();

  // ① .prev 硬链接到 secrets.key → 均拒删。
  fs::remove_file(&prev_path).unwrap();
  fs::hard_link(&key_path, &prev_path).unwrap();
  assert_eq!(
    fx.db
      .purge_prev_key_file(fx.dir.path().to_path_buf())
      .await
      .unwrap_err()
      .code,
    ErrorCode::Conflict
  );
  assert!(
    !fx
      .db
      .cleanup_expired_prev_key(fx.dir.path().to_path_buf(), now_ms())
      .await
      .unwrap()
  );
  assert!(key_path.exists() && prev_path.exists());
  fs::remove_file(&prev_path).unwrap();

  // ② 截断 .next + 空库未知指纹 → 走分支 C 拒启且不删任何文件。
  let bad_dir = tempfile::tempdir().unwrap();
  let bad_db_path = bad_dir.path().join("wharf.db");
  let bad_db = Db::open(&bad_db_path).unwrap();
  bad_db
    .call(|c| {
      set_setting(c, KEY_FINGERPRINT_SETTING, Some("deadbeef"))
    })
    .await
    .unwrap();
  drop(bad_db);
  let bad_next = bad_dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  fs::write(&bad_next, &ZeroizingKey::random().unwrap().0[..10])
    .unwrap();
  assert!(Db::open(&bad_db_path).is_err());
  assert!(bad_dir.path().join(CREDENTIALS_KEY_FILE).exists());
  assert!(bad_next.exists());

  // ③ 降级为 PRAGMA synchronous = NORMAL 后轮换：成功且结束后恢复 NORMAL。
  fx.db
    .call(|c| {
      c.pragma_update(None, "synchronous", 1i64).map_err(sql_err)
    })
    .await
    .unwrap();
  let _ = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 0, true, None))
    .await
    .unwrap();
  let after_sync: i64 = fx
    .db
    .call(|c| {
      c.pragma_query_value(None, "synchronous", |r| r.get(0))
        .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(after_sync, 1);
  assert!(
    ALL_ENCRYPTED_SLOTS.contains(&EncryptedSlot::SecretPrevValue)
  );
  assert!(ALL_ENCRYPTED_SLOTS.contains(&EncryptedSlot::SsoUserTotp));
}

#[tokio::test]
async fn fault_f4_keep_prev_zero_cleans_historical_prev_on_restart() {
  let fx = seed_all_seven_slots().await;
  let prev_path = fx.dir.path().join(CREDENTIALS_KEY_PREV_FILE);
  let next_path = fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE);

  // 第 1 次轮换保留 .prev。
  let _ = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 168, true, None))
    .await
    .unwrap();
  assert!(prev_path.exists());

  // 第 2 次轮换指定 keep_prev_hours = 0 并在提交后、改名前崩溃。
  let _ = fx
    .db
    .rekey_with_snapshot(params_for(
      fx.dir.path(),
      0,
      true,
      Some(RekeyFault::CrashAfterCommitBeforeRename),
    ))
    .await
    .unwrap_err();
  assert!(next_path.exists());
  assert!(prev_path.exists());
  let next_bytes = fs::read(&next_path).unwrap();
  drop(fx.db);

  // 重启命中分支 A：晋升 .next 为 secrets.key，同时按 §5.4 #5 守卫清掉历史 .prev。
  let reopened = Db::open(&fx.db_path).unwrap();
  assert!(!next_path.exists());
  assert!(!prev_path.exists());
  assert_eq!(
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap(),
    next_bytes
  );
  assert_all_plaintexts_readable(&reopened).await;
}

#[tokio::test]
async fn empty_db_mismatched_fp_rekey_crash_still_boots() {
  let dir = tempfile::tempdir().unwrap();
  let db_path = dir.path().join("wharf.db");
  let db = Db::open(&db_path).unwrap();
  let old_fp = db.key_fingerprint().await.unwrap();
  let stale_fp = if old_fp == "00000000" {
    "ffffffff"
  } else {
    "00000000"
  };
  db.call(move |c| {
    set_setting(c, KEY_FINGERPRINT_SETTING, Some(stale_fp))
  })
  .await
  .unwrap();

  // 轮换前应修正空库陈旧指纹；随后在写 .next 后崩溃，重启须命中分支 B 正常启动。
  let _ = db
    .rekey_with_snapshot(params_for(
      dir.path(),
      168,
      true,
      Some(RekeyFault::CrashAfterNextStaged),
    ))
    .await
    .unwrap_err();
  let next_path = dir.path().join(CREDENTIALS_KEY_NEXT_FILE);
  assert!(next_path.exists());
  drop(db);

  let reopened = Db::open(&db_path).unwrap();
  assert!(!next_path.exists());
  assert_eq!(reopened.key_fingerprint().await.unwrap(), old_fp);
}
