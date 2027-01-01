//! 取消安全与提交后 panic 兜底冻结测试。

use std::{sync::Mutex, time::Duration};

use axum::{
  body::{Body, to_bytes},
  http::{Method, Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt as _;
use wharf_api_types::agent::OneTimeSecret;

use super::{
  tests::{admin_auth, authed_request, local_peer, setup_core},
  *,
};
use crate::{
  api::router,
  auth::{encode_perms, hash_token},
  db::{
    Db, ZeroizingKey, now_ms, previous_secrets, set_setting, sql_err,
  },
};

/// ① handler future 在轮换期间被丢弃（客户端断开），独立 tokio 任务仍跑完，
/// 期间写闸门与互斥锁继续拦截并发写入，结束后全部守卫正常释放。
#[tokio::test]
async fn handler_cancelled_mid_rekey_finishes_and_holds_gate_until_done()
 {
  let tc = setup_core(true).await;
  let app = router(tc.state.clone());
  let peer = local_peer(45);
  let old_fp = tc.state.db.key_fingerprint().await.unwrap();

  let entered = Arc::new(tokio::sync::Notify::new());
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let hook = db::RekeyPauseHook {
    entered: entered.clone(),
    release: Arc::new(Mutex::new(Some(release_rx))),
  };

  let rekey_fut = rekey_inner(
    tc.state.clone(),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    peer,
    HeaderMap::new(),
    AuditSlot::default(),
    None,
    CoreRekeyRequest {
      confirm: "core/rekey".into(),
      password: Some(OneTimeSecret(tc.admin_password.clone())),
      skip_snapshot: true,
      keep_prev_hours: Some(168),
    },
    None,
    Some(hook),
  );

  // 轮换进入 spawn_blocking 并持有全部锁与 WritePause 后，立即丢弃 handler future。
  tokio::select! {
    _ = rekey_fut => panic!("轮换不应在放行前返回"),
    _ = entered.notified() => {}
  }

  // handler 已被丢弃，但独立任务仍在运行：后台写、HTTP 写、Global 锁、key.operation 均继续受保护。
  assert!(
    tc.state
      .core_move
      .background_write("取消期间后台写")
      .is_none()
  );
  let blocked_req = authed_request(
    Method::PUT,
    "/api/secrets/BLOCKED_AFTER_CANCEL",
    &tc.admin_token,
    peer,
    json!({ "value": "should-fail" }),
  );
  let blocked_resp = app.clone().oneshot(blocked_req).await.unwrap();
  assert_eq!(blocked_resp.status(), StatusCode::CONFLICT);
  let blocked_text = String::from_utf8(
    to_bytes(blocked_resp.into_body(), 1024 * 1024)
      .await
      .unwrap()
      .to_vec(),
  )
  .unwrap();
  assert!(
    blocked_text.contains("控制面正在轮换主密钥"),
    "取消期间应保持轮换写闸门提示：{blocked_text}"
  );
  assert_eq!(
    tc.state
      .locks
      .acquire(LockSpec::CoreBackup, "并发备份")
      .err()
      .unwrap()
      .code,
    ErrorCode::Busy
  );
  assert!(tc.state.key.operation.try_lock().is_err());

  // 放行阻塞线程，等待独立任务完成并释放全部守卫。
  release_tx.send(()).unwrap();
  let mut released = false;
  for _ in 0..200 {
    if let Ok(guard) =
      tc.state.locks.acquire(LockSpec::Global, "确认锁已释放")
    {
      drop(guard);
      released = true;
      break;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
  assert!(released, "独立轮换任务超时未完成并释放锁");

  // 任务已完整收尾：密钥已切换、.next 已清理、闸门已释放、后续写入正常。
  assert_ne!(tc.state.db.key_fingerprint().await.unwrap(), old_fp);
  assert!(
    !tc.dir.path().join(db::CREDENTIALS_KEY_NEXT_FILE).exists()
  );
  assert!(!tc.state.core_move.writes_locked_until_restart());
  assert!(!tc.state.is_safe_mode());
  assert!(
    tc.state
      .core_move
      .background_write("结束后后台写")
      .is_some()
  );
  let ok_req = authed_request(
    Method::PUT,
    "/api/secrets/ALLOWED_AFTER_CANCEL",
    &tc.admin_token,
    peer,
    json!({ "value": "after-ok" }),
  );
  let ok_resp = app.clone().oneshot(ok_req).await.unwrap();
  assert_eq!(ok_resp.status(), StatusCode::OK);
  let val = tc
    .state
    .db
    .call_credentials(|c, key| key.secret(c, "TEST_SECRET"))
    .await
    .unwrap();
  assert_eq!(val.as_deref(), Some("super-secret-value-42"));
}

/// ② tx.commit() 之后发生 panic：catch_unwind 在同一把 DbInner 锁内立即设置
/// credentials_broken=true 与 PRAGMA query_only=ON 并返回 freeze；随后全部写入被拒，
/// 重启后由启动恢复分支 A 自动完成切换，新密钥可解全部密文。
#[tokio::test]
async fn panic_after_commit_freezes_writes_and_restarts_with_new_key()
{
  let tc = setup_core(true).await;
  let app = router(tc.state.clone());
  let peer = local_peer(46);
  let future = now_ms() + 7 * 24 * 3600 * 1000;

  // 额外写入多类密文位点，验证重启后全部密文均可被新密钥解开。
  tc.state
    .db
    .call_credentials(move |c, key| {
      key.rotate_secret(
        c,
        "TEST_SECRET",
        "super-secret-value-v2",
        20,
        Some(future),
        false,
      )?;
      key.put_app_account(
        c,
        "pg_panic",
        "u1",
        "app-pass-panic",
        None,
        30,
      )?;
      key.set_setting(c, "gate.key", Some("gate-seed-panic"))?;
      let u_totp =
        key.encrypt_sso_user_totp("bob", "BOB_TOTP_PANIC")?;
      c.execute(
        "INSERT INTO sso_users (username, password_hash, sub, totp_secret, created_at, updated_at)
         VALUES ('bob', '$argon2id$bob', 'sub-bob', ?1, 40, 40)",
        [u_totp],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let err = rekey_inner(
    tc.state.clone(),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    peer,
    HeaderMap::new(),
    AuditSlot::default(),
    None,
    CoreRekeyRequest {
      confirm: "core/rekey".into(),
      password: Some(OneTimeSecret(tc.admin_password.clone())),
      skip_snapshot: true,
      keep_prev_hours: Some(168),
    },
    Some(db::RekeyFault::PanicAfterCommit),
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Internal);

  // panic 后立即生效：.next 保留、写闸门永久冻结、safe_mode 开启、SQLite query_only=ON、credentials_broken=true。
  let next_path = tc.dir.path().join(db::CREDENTIALS_KEY_NEXT_FILE);
  assert!(next_path.exists());
  let next_bytes = fs::read(&next_path).unwrap();
  assert!(tc.state.core_move.writes_locked_until_restart());
  assert!(tc.state.is_safe_mode());
  assert!(
    tc.state
      .core_move
      .background_write("panic 后后台写")
      .is_none()
  );
  let blocked_req = authed_request(
    Method::PUT,
    "/api/secrets/BLOCKED_AFTER_PANIC",
    &tc.admin_token,
    peer,
    json!({ "value": "denied" }),
  );
  let blocked_resp = app.clone().oneshot(blocked_req).await.unwrap();
  assert_eq!(blocked_resp.status(), StatusCode::CONFLICT);
  assert!(
    tc.state
      .db
      .call(|c| set_setting(c, "probe.after_panic", Some("denied")))
      .await
      .is_err()
  );
  assert!(
    tc.state
      .db
      .call_credentials(|c, key| key.secret(c, "TEST_SECRET"))
      .await
      .is_err()
  );

  // 模拟重启控制面：命中分支 A，自动完成 secrets.key 替换，新密钥解开全部密文并恢复写入。
  let db_path = tc.dir.path().join("wharf.db");
  let key_path = tc.dir.path().join(db::CREDENTIALS_KEY_FILE);
  drop(app);
  drop(tc.state);

  let reopened = Db::open(&db_path).unwrap();
  assert!(!next_path.exists());
  assert_eq!(fs::read(&key_path).unwrap(), next_bytes);
  let now = now_ms();
  reopened
    .call_credentials(move |c, key| {
      assert_eq!(
        key.secret(c, "TEST_SECRET")?.as_deref(),
        Some("super-secret-value-v2")
      );
      assert_eq!(
        previous_secrets(c, key, now)?
          .get("TEST_SECRET")
          .map(String::as_str),
        Some("super-secret-value-42")
      );
      assert_eq!(
        key.app_password(c, "pg_panic")?.as_deref(),
        Some("app-pass-panic")
      );
      assert_eq!(
        key.setting(c, "gate.key")?.as_deref(),
        Some("gate-seed-panic")
      );
      let raw: String = c
        .query_row(
          "SELECT totp_secret FROM sso_users WHERE username = 'bob'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(
        key.decrypt_sso_user_totp("bob", &raw)?,
        "BOB_TOTP_PANIC"
      );
      set_setting(c, "probe.after_panic_restart", Some("ok"))?;
      Ok(())
    })
    .await
    .unwrap();
}

/// 限次令牌（max_uses = 1）调用 POST /api/core/rekey 时必须正常扣减次数并失效，且无自死锁。
#[tokio::test]
async fn max_uses_token_consumes_use_on_rekey() {
  let tc = setup_core(true).await;
  let app = router(tc.state.clone());
  let peer = local_peer(47);

  let once_token = format!(
    "once-{}",
    hex::encode(&ZeroizingKey::random().unwrap().0[..12])
  );
  let tok_hash = hash_token(&once_token);
  let scope = encode_perms(&[Perm::Read, Perm::Admin, Perm::Confirm]);
  tc.state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO api_tokens (name, hash, scope, created_at, max_uses, used_count)
         VALUES ('once-rekey', ?1, ?2, 1, 1, 0)",
        rusqlite::params![tok_hash, scope],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let req = authed_request(
    Method::POST,
    "/api/core/rekey",
    &once_token,
    peer,
    json!({
      "confirm": "core/rekey",
      "password": tc.admin_password,
      "skip_snapshot": true,
      "keep_prev_hours": 168
    }),
  );
  let resp = app.clone().oneshot(req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);

  // 次数已扣尽并清理，再次使用同一令牌必须被拒绝（401）。
  let remaining: i64 = tc
    .state
    .db
    .call(|c| {
      c.query_row(
        "SELECT COUNT(*) FROM api_tokens WHERE name = 'once-rekey'",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(remaining, 0);

  let mut reuse = Request::builder()
    .method(Method::GET)
    .uri("/api/core/rekey")
    .header(header::AUTHORIZATION, format!("Bearer {once_token}"))
    .body(Body::empty())
    .unwrap();
  reuse.extensions_mut().insert(ConnectInfo(peer));
  let reuse_resp = app.clone().oneshot(reuse).await.unwrap();
  assert_eq!(reuse_resp.status(), StatusCode::UNAUTHORIZED);
}
