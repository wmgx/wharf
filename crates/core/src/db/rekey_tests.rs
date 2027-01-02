//! 规格 §9.1 全量密文覆盖、连续轮换、空库轮换、白名单防漏、非目标零干扰与不变量 4 测试。

use std::{
  collections::BTreeMap,
  fs,
  os::unix::fs::PermissionsExt as _,
  path::{Path, PathBuf},
};

use rusqlite::params;
use wharf_api_types::{ErrorCode, view::CoreRekeyCounts};

use super::{
  AccountRow, CREDENTIALS_KEY_FILE, CREDENTIALS_KEY_NEXT_FILE,
  CREDENTIALS_KEY_PREV_FILE, Db, KEY_FINGERPRINT_SETTING, RekeyFault,
  RekeyParams, ZeroizingKey, accounts, inputs, now_ms,
  previous_secrets, secrets, set_setting, setting,
  slots::{ALL_ENCRYPTED_SLOTS, ENCRYPTED_SETTINGS},
  sql_err, verify_snapshot_decryptable,
};

pub(super) struct Fixture {
  pub dir: tempfile::TempDir,
  pub db_path: PathBuf,
  pub db: Db,
}

pub(super) async fn seed_all_seven_slots() -> Fixture {
  let dir = tempfile::tempdir().unwrap();
  let db_path = dir.path().join("wharf.db");
  let db = Db::open(&db_path).unwrap();
  let future = now_ms() + 7 * 24 * 3600 * 1000;
  db.call_credentials(move |c, key| {
    // 1. secrets.value（普通密钥 + NOTIFY_TARGET_*）与 2. secrets.prev_value
    key.put_secret(c, "APP_API_KEY", "plain-v1", 10, false)?;
    key.rotate_secret(
      c,
      "APP_API_KEY",
      "plain-v2",
      20,
      Some(future),
      false,
    )?;
    key.put_secret(
      c,
      "NOTIFY_TARGET_1_TOKEN",
      "nt-token-val",
      15,
      false,
    )?;
    // 3. app_accounts.password
    key.put_app_account(
      c,
      "pg_shared",
      "app_user",
      "app-pass-val",
      Some("note"),
      30,
    )?;
    // 4. accounts.token
    key.put_account(
      c,
      AccountRow {
        display_name: None,
        name: "cf_main".into(),
        kind: "cloudflare".into(),
        token: "cf-token-val".into(),
        zones: vec!["example.test".into()],
        warnings: vec![],
        updated_at: 40,
      },
    )?;
    // 5. settings 全部 9 个加密键
    for &k in ENCRYPTED_SETTINGS {
      key.set_setting(c, k, Some(&format!("seed-for-{k}")))?;
    }
    // 6. admin.totp_secret & admin.totp_pending
    let admin_totp =
      key.encrypt_admin_field("totp_secret", "ADMIN_TOTP_BASE32")?;
    let admin_pend =
      key.encrypt_admin_field("totp_pending", "PENDING_TOTP_BASE32")?;
    c.execute(
      "INSERT INTO admin (id, username, password_hash, created_at, totp_secret, totp_pending)
       VALUES (1, 'admin', '$argon2id$fixture-hash', 50, ?1, ?2)",
      params![admin_totp, admin_pend],
    )
    .map_err(sql_err)?;
    // 7. sso_users.totp_secret
    let user_totp =
      key.encrypt_sso_user_totp("alice", "ALICE_TOTP_BASE32")?;
    c.execute(
      "INSERT INTO sso_users (username, password_hash, sub, totp_secret, created_at, updated_at)
       VALUES ('alice', '$argon2id$alice-hash', 'sub-alice', ?1, 60, 60)",
      [user_totp],
    )
    .map_err(sql_err)?;
    Ok(())
  })
  .await
  .unwrap();
  Fixture { dir, db_path, db }
}

pub(super) async fn read_raw_ciphertexts(
  db: &Db,
) -> BTreeMap<(String, String), String> {
  db.call(|c| {
    let mut map = BTreeMap::new();
    for &slot in ALL_ENCRYPTED_SLOTS {
      for (row_id, val) in slot.read_rows(c, false)? {
        map.insert((slot.aad(&row_id), row_id), val);
      }
    }
    Ok(map)
  })
  .await
  .unwrap()
}

pub(super) async fn assert_all_plaintexts_readable(db: &Db) {
  let now = now_ms();
  db.call_credentials(move |c, key| {
    let secs = secrets(c, key)?;
    assert_eq!(
      secs.get("APP_API_KEY").map(String::as_str),
      Some("plain-v2")
    );
    assert_eq!(
      secs.get("NOTIFY_TARGET_1_TOKEN").map(String::as_str),
      Some("nt-token-val")
    );
    let prevs = previous_secrets(c, key, now)?;
    assert_eq!(
      prevs.get("APP_API_KEY").map(String::as_str),
      Some("plain-v1")
    );
    assert_eq!(
      key.app_password(c, "pg_shared")?.as_deref(),
      Some("app-pass-val")
    );
    let accs = accounts(c, key)?;
    assert_eq!(accs[0].token, "cf-token-val");
    for &k in ENCRYPTED_SETTINGS {
      assert_eq!(
        key.setting(c, k)?.as_deref(),
        Some(format!("seed-for-{k}").as_str())
      );
    }
    let (s_raw, p_raw): (String, String) = c
      .query_row(
        "SELECT totp_secret, totp_pending FROM admin WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .map_err(sql_err)?;
    assert_eq!(
      key.decrypt_admin_field("totp_secret", &s_raw)?,
      "ADMIN_TOTP_BASE32"
    );
    assert_eq!(
      key.decrypt_admin_field("totp_pending", &p_raw)?,
      "PENDING_TOTP_BASE32"
    );
    let u_raw: String = c
      .query_row(
        "SELECT totp_secret FROM sso_users WHERE username = 'alice'",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)?;
    assert_eq!(
      key.decrypt_sso_user_totp("alice", &u_raw)?,
      "ALICE_TOTP_BASE32"
    );
    Ok(())
  })
  .await
  .unwrap();
}

pub(super) fn params_for(
  dir: &Path,
  keep_prev_hours: u16,
  skip_snapshot: bool,
  fault: Option<RekeyFault>,
) -> RekeyParams {
  RekeyParams {
    data_dir: dir.to_path_buf(),
    keep_prev_hours,
    skip_snapshot,
    actor: "tester".into(),
    source: Some("127.0.0.1".into()),
    fault,
    pause_hook: None,
  }
}

#[tokio::test]
async fn rekey_covers_all_seven_slots_twice_and_preserves_non_targets()
 {
  let fx = seed_all_seven_slots().await;
  // 非目标数据（§9.1 #5）：必须逐字节不变。
  let core_key_bytes = ZeroizingKey::random().unwrap().0;
  let core_key_path = fx.dir.path().join("core.key");
  fs::write(&core_key_path, core_key_bytes).unwrap();
  fx.db
    .call(|c| {
      set_setting(c, "note_vault", Some("wharf-enc:v1:vault-blob"))?;
      c.execute(
        "INSERT INTO service_notes (service, note, updated_at)
         VALUES ('app', 'wharf-enc:v1:note-blob', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO api_tokens (name, hash, scope, created_at)
         VALUES ('tok1', 'sha256-tok-hash', '[\"read\"]', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO sessions (hash, created_at, expires_at)
         VALUES ('sha256-sess-hash', 1, 9999999999999)",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let plan_fp_before = fx
    .db
    .call_credentials(|c, key| inputs(c, key, None))
    .await
    .unwrap();
  let raw_before = read_raw_ciphertexts(&fx.db).await;
  let old_key_bytes =
    fs::read(fx.dir.path().join(CREDENTIALS_KEY_FILE)).unwrap();

  // 第 1 次在线轮换（含热快照 + 保留 .prev）。
  let out1 = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 168, false, None))
    .await
    .unwrap();
  assert_ne!(out1.old_key_fingerprint, out1.new_key_fingerprint);
  assert!(out1.snapshot_id.is_some());
  assert_eq!(
    out1.counts,
    CoreRekeyCounts {
      secrets: 2,
      secrets_prev: 1,
      app_accounts: 1,
      accounts: 1,
      settings: 9,
      admin_totp: 2,
      sso_users_totp: 1,
    }
  );
  // 全部 7 类位点每一条原始密文都已变更。
  let raw_after1 = read_raw_ciphertexts(&fx.db).await;
  assert_eq!(raw_before.len(), raw_after1.len());
  for (k, before_val) in &raw_before {
    assert_ne!(
      raw_after1.get(k).unwrap(),
      before_val,
      "位点 {k:?} 密文未更新"
    );
  }
  // 无需重启，内存立即解出全部 7 类明文。
  assert_all_plaintexts_readable(&fx.db).await;
  // secrets.key 权限 0600、长度 32B、指纹匹配；旧密钥拒解、新密钥可解。
  let key_path = fx.dir.path().join(CREDENTIALS_KEY_FILE);
  let prev_path = fx.dir.path().join(CREDENTIALS_KEY_PREV_FILE);
  let key_meta = fs::metadata(&key_path).unwrap();
  assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
  let key1_bytes = fs::read(&key_path).unwrap();
  assert_eq!(key1_bytes.len(), 32);
  assert_eq!(fs::read(&prev_path).unwrap(), old_key_bytes);
  assert!(!fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
  let kp_check = key_path.clone();
  let pp_check = prev_path.clone();
  fx.db
    .call(move |c| {
      verify_snapshot_decryptable(c, &kp_check)?;
      assert!(verify_snapshot_decryptable(c, &pp_check).is_err());
      Ok(())
    })
    .await
    .unwrap();
  let wal_path = fx.dir.path().join("wharf.db-wal");
  assert!(
    !wal_path.exists() || fs::metadata(&wal_path).unwrap().len() == 0
  );
  // 非目标数据逐字节不变，且 plan 输入指纹零漂移。
  assert_eq!(fs::read(&core_key_path).unwrap(), core_key_bytes);
  fx.db
    .call(|c| {
      assert_eq!(
        setting(c, "note_vault")?.as_deref(),
        Some("wharf-enc:v1:vault-blob")
      );
      let sn: String = c
        .query_row(
          "SELECT note FROM service_notes WHERE service = 'app'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(sn, "wharf-enc:v1:note-blob");
      let tok: String = c
        .query_row(
          "SELECT hash FROM api_tokens WHERE name = 'tok1'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(tok, "sha256-tok-hash");
      let sess: String = c
        .query_row("SELECT hash FROM sessions LIMIT 1", [], |r| {
          r.get(0)
        })
        .map_err(sql_err)?;
      assert_eq!(sess, "sha256-sess-hash");
      let ph: String = c
        .query_row(
          "SELECT password_hash FROM admin WHERE id = 1",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(ph, "$argon2id$fixture-hash");
      Ok(())
    })
    .await
    .unwrap();
  let plan_fp_after = fx
    .db
    .call_credentials(|c, key| inputs(c, key, None))
    .await
    .unwrap();
  assert_eq!(plan_fp_before, plan_fp_after);

  // 第 2 次连续轮换（§9.1 #2）：.prev 更新为第 1 次的新密钥。
  let out2 = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 24, true, None))
    .await
    .unwrap();
  assert_eq!(out2.old_key_fingerprint, out1.new_key_fingerprint);
  assert_ne!(out2.new_key_fingerprint, out1.new_key_fingerprint);
  assert_eq!(fs::read(&prev_path).unwrap(), key1_bytes);
  assert_all_plaintexts_readable(&fx.db).await;

  // 防漏白名单断言（§9.1 #4）。
  fx.db
    .call_credentials(|c, key| {
      assert!(
        key.set_setting(c, "unregistered.key", Some("x")).is_err()
      );
      assert!(key.setting(c, "unregistered.key").is_err());
      Ok(())
    })
    .await
    .unwrap();

  // 第 3 次轮换 keep_prev_hours == 0：晋升后按 §5.4 #5 自动清理历史 .prev。
  let _out3 = fx
    .db
    .rekey_with_snapshot(params_for(fx.dir.path(), 0, true, None))
    .await
    .unwrap();
  assert!(!prev_path.exists());
  assert_all_plaintexts_readable(&fx.db).await;
}

#[tokio::test]
async fn rekey_empty_db_sets_fingerprint_and_reopens_cleanly() {
  let dir = tempfile::tempdir().unwrap();
  let db_path = dir.path().join("wharf.db");
  let db = Db::open(&db_path).unwrap();
  let out = db
    .rekey_with_snapshot(params_for(dir.path(), 168, true, None))
    .await
    .unwrap();
  assert_eq!(out.counts.total(), 0);
  let stored_fp = db
    .call(|c| setting(c, KEY_FINGERPRINT_SETTING))
    .await
    .unwrap();
  assert_eq!(
    stored_fp.as_deref(),
    Some(out.new_key_fingerprint.as_str())
  );
  drop(db);

  let reopened = Db::open(&db_path).unwrap();
  assert_eq!(
    reopened.key_fingerprint().await.unwrap(),
    out.new_key_fingerprint
  );
}

#[tokio::test]
async fn legacy_bad_prev_and_sso_totp_warns_on_boot_but_blocks_rekey()
{
  let fx = seed_all_seven_slots().await;
  fx.db
    .call(|c| {
      c.execute(
        "UPDATE secrets SET prev_value = 'enc:v1:AAAA' WHERE name = 'APP_API_KEY'",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "UPDATE sso_users SET totp_secret = 'enc:v1:BBBB' WHERE username = 'alice'",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  drop(fx.db);

  // 不变量 4：启动不得失败（仅打警告），轮换拒绝并指出 secrets.prev_value 行。
  let reopened = Db::open(&fx.db_path).unwrap();
  let err = reopened
    .rekey_with_snapshot(params_for(fx.dir.path(), 168, true, None))
    .await
    .unwrap_err();
  assert!(!err.freeze_until_restart);
  assert_eq!(err.error.code, ErrorCode::Conflict);
  assert!(
    err.error.message.contains("secrets.prev_value")
      && err.error.message.contains("APP_API_KEY"),
    "应指明出错的 secrets.prev_value 行：{}",
    err.error.message
  );
  assert!(!fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());

  // 修复 secrets.prev_value，保留损坏的 sso_users.totp_secret：启动仍放行，轮换仍拒绝并指出 alice。
  reopened
    .call(|c| {
      c.execute(
        "UPDATE secrets SET prev_value = NULL, prev_expires_at = NULL WHERE name = 'APP_API_KEY'",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  drop(reopened);

  let reopened2 = Db::open(&fx.db_path).unwrap();
  let err2 = reopened2
    .rekey_with_snapshot(params_for(fx.dir.path(), 168, true, None))
    .await
    .unwrap_err();
  assert!(!err2.freeze_until_restart);
  assert!(
    err2.error.message.contains("sso_users.totp_secret")
      && err2.error.message.contains("alice"),
    "应指明出错的 sso_users.totp_secret 行：{}",
    err2.error.message
  );
  assert!(!fx.dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
}

#[tokio::test]
async fn symlink_key_boots_and_verifies_but_rekey_rejects() {
  let dir = tempfile::tempdir().unwrap();
  let real_key = dir.path().join("external-secrets.key");
  let link_key = dir.path().join(CREDENTIALS_KEY_FILE);
  let db_path = dir.path().join("wharf.db");

  let key_bytes = ZeroizingKey::random().unwrap();
  fs::write(&real_key, key_bytes.0).unwrap();
  std::os::unix::fs::symlink(&real_key, &link_key).unwrap();

  let db = Db::open(&db_path).unwrap();
  db.call_credentials(|c, key| {
    key.put_secret(c, "SYMLINK_SECRET", "from-symlink", 1, false)
  })
  .await
  .unwrap();
  drop(db);

  // 常规启动与只读快照校验均允许跟随符号链接。
  let reopened = Db::open(&db_path).unwrap();
  let link_check = link_key.clone();
  reopened
    .call_credentials(move |c, key| {
      assert_eq!(
        key.secret(c, "SYMLINK_SECRET")?.as_deref(),
        Some("from-symlink")
      );
      verify_snapshot_decryptable(c, &link_check)?;
      Ok(())
    })
    .await
    .unwrap();

  // 在线轮换在写任何文件前严格拒绝符号链接并附带提示。
  let err = reopened
    .rekey_with_snapshot(params_for(dir.path(), 168, true, None))
    .await
    .unwrap_err();
  assert!(!err.freeze_until_restart);
  assert_eq!(err.error.code, ErrorCode::Conflict);
  assert!(err.error.hint.is_some());
  assert!(!dir.path().join(CREDENTIALS_KEY_NEXT_FILE).exists());
}
