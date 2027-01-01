//! 规格 §9.3 HTTP 路由无自死锁、写闸门、并发互斥、权限与密码校验、防泄露及备份/恢复兼容测试。

use std::collections::BTreeSet;

use axum::{
  body::{Body, to_bytes},
  http::{Method, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use wharf_api_types::agent::OneTimeSecret;

use super::*;
use crate::{
  api::router,
  auth::{encode_perms, hash_token},
  db::{Db, ZeroizingKey, now_ms, set_setting, sql_err},
  login::hash_password,
};

pub(super) struct TestCore {
  pub(super) dir: tempfile::TempDir,
  pub(super) state: Arc<AppState>,
  pub(super) admin_password: String,
  pub(super) admin_token: String,
}

pub(super) async fn setup_core(with_admin: bool) -> TestCore {
  let dir = tempfile::tempdir().unwrap();
  let db_path = dir.path().join("wharf.db");
  let db = Db::open(&db_path).unwrap();
  // core_export / core_restore 要求 core.key 为 64 位十六进制字符串。
  let signing = ed25519_dalek::SigningKey::from_bytes(
    &ZeroizingKey::random().unwrap().0,
  );
  fs::write(
    dir.path().join("core.key"),
    hex::encode(signing.to_bytes()),
  )
  .unwrap();

  let admin_password = format!(
    "pw-{}",
    hex::encode(&ZeroizingKey::random().unwrap().0[..8])
  );
  let admin_token = format!(
    "tok-{}",
    hex::encode(&ZeroizingKey::random().unwrap().0[..12])
  );
  let tok_hash = hash_token(&admin_token);
  let scope = encode_perms(&[Perm::Read, Perm::Admin, Perm::Confirm]);
  let pw_hash =
    with_admin.then(|| hash_password(&admin_password).unwrap());

  db.call_credentials(move |c, key| {
    key.put_secret(
      c,
      "TEST_SECRET",
      "super-secret-value-42",
      1,
      false,
    )?;
    if let Some(hash) = pw_hash {
      c.execute(
        "INSERT INTO admin (id, username, password_hash, created_at)
         VALUES (1, 'admin', ?1, 1)",
        [hash],
      )
      .map_err(sql_err)?;
    }
    c.execute(
      "INSERT INTO api_tokens (name, hash, scope, created_at)
       VALUES ('admin-cli', ?1, ?2, 1)",
      rusqlite::params![tok_hash, scope],
    )
    .map_err(sql_err)?;
    Ok(())
  })
  .await
  .unwrap();

  let mut state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut state).unwrap();
  s.db = db;
  s.data_dir = dir.path().to_path_buf();
  TestCore {
    dir,
    state,
    admin_password,
    admin_token,
  }
}

pub(super) fn local_peer(last_octet: u8) -> SocketAddr {
  SocketAddr::from(([127, 0, 0, last_octet], 45678))
}

pub(super) fn admin_auth(
  perms: &[Perm],
  services: Option<BTreeSet<String>>,
) -> Auth {
  Auth {
    name: "admin-cli".into(),
    perms: perms.iter().copied().collect(),
    expires_at: None,
    allowed_from: vec![],
    services,
    human: false,
  }
}

pub(super) fn authed_request(
  method: Method,
  uri: &str,
  token: &str,
  peer: SocketAddr,
  body: serde_json::Value,
) -> Request<Body> {
  let mut req = Request::builder()
    .method(method)
    .uri(uri)
    .header(header::AUTHORIZATION, format!("Bearer {token}"))
    .header(header::CONTENT_TYPE, "application/json")
    .body(Body::from(body.to_string()))
    .unwrap();
  req.extensions_mut().insert(ConnectInfo(peer));
  req
}

#[tokio::test]
async fn router_rekey_no_self_deadlock_and_write_gate_blocks_concurrent_writes()
 {
  let tc = setup_core(true).await;
  let app = router(tc.state.clone());

  // 1. 通过完整路由调用 GET /api/core/rekey 与 POST /api/core/rekey（经过 freeze_guard + audit::layer），无自死锁。
  let mut status_req = Request::builder()
    .method(Method::GET)
    .uri("/api/core/rekey")
    .header(
      header::AUTHORIZATION,
      format!("Bearer {}", tc.admin_token),
    )
    .body(Body::empty())
    .unwrap();
  let peer = local_peer(41);
  status_req.extensions_mut().insert(ConnectInfo(peer));
  let status_resp = app.clone().oneshot(status_req).await.unwrap();
  assert_eq!(status_resp.status(), StatusCode::OK);
  let status_body = to_bytes(status_resp.into_body(), 1024 * 1024)
    .await
    .unwrap();
  let status_view: CoreRekeyStatusView =
    serde_json::from_slice(&status_body).unwrap();
  assert!(!status_view.has_previous_key);

  let rekey_req = authed_request(
    Method::POST,
    "/api/core/rekey",
    &tc.admin_token,
    peer,
    json!({
      "confirm": "core/rekey",
      "password": tc.admin_password,
      "keep_prev_hours": 168
    }),
  );
  let resp = app.clone().oneshot(rekey_req).await.unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
  let result: CoreRekeyResult =
    serde_json::from_slice(&body).unwrap();
  assert_eq!(result.old_key_fingerprint, status_view.key_fingerprint);
  assert_ne!(result.old_key_fingerprint, result.new_key_fingerprint);

  // 2. 轮换持有写闸门期间，并发 HTTP 写与 background_write 均被拒绝且提示为“轮换主密钥”而非“搬迁”。
  let pause = tc
    .state
    .core_move
    .pause_writes(REKEY_PAUSE_REASON)
    .await
    .unwrap();
  assert!(
    tc.state.core_move.background_write("并发后台写").is_none()
  );
  let write_req = authed_request(
    Method::PUT,
    "/api/secrets/BLOCKED_DURING_REKEY",
    &tc.admin_token,
    peer,
    json!({ "value": "x" }),
  );
  let blocked_resp = app.clone().oneshot(write_req).await.unwrap();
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
    "实际提示：{blocked_text}"
  );
  assert!(
    !blocked_text.contains("搬迁")
      && !blocked_text.contains("unfreeze-move"),
    "不应误报搬迁提示：{blocked_text}"
  );
  drop(pause);

  // 写闸门释放后，正常写入立即恢复。
  assert!(
    tc.state
      .core_move
      .background_write("恢复后后台写")
      .is_some()
  );

  // 3. F3b / F5 触发三重写冻结：HTTP 写、background_write、safe_mode、备份/导出/快照全部拦截。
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
    Some(db::RekeyFault::CommitErrActuallyCommitted),
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Internal);
  assert!(tc.state.core_move.writes_locked_until_restart());
  assert!(tc.state.is_safe_mode());
  assert!(
    tc.state
      .core_move
      .background_write("冻结后后台写")
      .is_none()
  );
  let frozen_write = authed_request(
    Method::PUT,
    "/api/secrets/FROZEN_AFTER_F3B",
    &tc.admin_token,
    peer,
    json!({ "value": "y" }),
  );
  let frozen_resp = app.clone().oneshot(frozen_write).await.unwrap();
  assert_eq!(frozen_resp.status(), StatusCode::CONFLICT);
  let stage_dir = tc.dir.path().join(".test-stage");
  assert!(
    crate::core_backup::stage(&tc.state, &stage_dir)
      .await
      .is_err()
  );
  assert!(
    crate::core_export::preflight(&tc.state.data_dir, 0).is_err()
  );
  assert!(
    crate::db_snapshot::create_api(
      State(tc.state.clone()),
      admin_auth(&[Perm::Admin], None),
      axum::Json(serde_json::from_value(json!({})).unwrap()),
    )
    .await
    .is_err()
  );
}

#[tokio::test]
async fn rekey_rejects_when_locked_or_frozen_or_armed() {
  let tc = setup_core(true).await;
  let old_key =
    fs::read(tc.dir.path().join(db::CREDENTIALS_KEY_FILE)).unwrap();
  let call_rekey = || {
    rekey_inner(
      tc.state.clone(),
      admin_auth(&[Perm::Admin, Perm::Confirm], None),
      local_peer(42),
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
      None,
    )
  };

  // 持有 Apply 锁
  let apply_lock = tc
    .state
    .locks
    .acquire(LockSpec::apply(["app".into()]), "部署中")
    .unwrap();
  assert_eq!(call_rekey().await.unwrap_err().0.code, ErrorCode::Busy);
  drop(apply_lock);

  // 持有 CoreBackup 锁
  let backup_lock = tc
    .state
    .locks
    .acquire(LockSpec::CoreBackup, "控制面备份中")
    .unwrap();
  assert_eq!(call_rekey().await.unwrap_err().0.code, ErrorCode::Busy);
  drop(backup_lock);

  // 搬迁冻结态
  tc.state.core_move.set_frozen_for_test(true);
  assert_eq!(call_rekey().await.unwrap_err().0.code, ErrorCode::Busy);
  tc.state.core_move.set_frozen_for_test(false);

  // 带保险执行确认倒计时
  tc.state
    .db
    .call(|c| {
      set_setting(c, crate::armed_apply::ARMED_KEY, Some("{}"))
    })
    .await
    .unwrap();
  assert_eq!(call_rekey().await.unwrap_err().0.code, ErrorCode::Busy);
  tc.state
    .db
    .call(|c| set_setting(c, crate::armed_apply::ARMED_KEY, None))
    .await
    .unwrap();

  assert!(
    !tc.dir.path().join(db::CREDENTIALS_KEY_NEXT_FILE).exists()
  );
  assert_eq!(
    fs::read(tc.dir.path().join(db::CREDENTIALS_KEY_FILE)).unwrap(),
    old_key
  );
  // 所有拒绝路径均不得冻结写闸门（不变量 5）。
  assert!(!tc.state.core_move.writes_locked_until_restart());
}

#[tokio::test]
async fn rekey_enforces_auth_password_confirm_and_never_leaks_secrets()
 {
  // Q1=A：未设置管理员密码时必须拒绝，不放行。
  let tc_no_admin = setup_core(false).await;
  let peer = local_peer(43);
  let err_no_admin = rekey(
    State(tc_no_admin.state.clone()),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    ConnectInfo(peer),
    HeaderMap::new(),
    Extension(AuditSlot::default()),
    None,
    axum::Json(CoreRekeyRequest {
      confirm: "core/rekey".into(),
      password: Some(OneTimeSecret("any-password".into())),
      skip_snapshot: true,
      keep_prev_hours: Some(168),
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(err_no_admin.0.code, ErrorCode::Conflict);

  let tc = setup_core(true).await;
  let make_req =
    |confirm: &str, password: Option<&str>| CoreRekeyRequest {
      confirm: confirm.into(),
      password: password.map(|p| OneTimeSecret(p.into())),
      skip_snapshot: true,
      keep_prev_hours: Some(168),
    };

  // 无 Admin
  assert_eq!(
    rekey(
      State(tc.state.clone()),
      admin_auth(&[Perm::Read, Perm::Confirm], None),
      ConnectInfo(peer),
      HeaderMap::new(),
      Extension(AuditSlot::default()),
      None,
      axum::Json(make_req("core/rekey", Some(&tc.admin_password))),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  // 缺 Confirm
  assert_eq!(
    rekey(
      State(tc.state.clone()),
      admin_auth(&[Perm::Admin], None),
      ConnectInfo(peer),
      HeaderMap::new(),
      Extension(AuditSlot::default()),
      None,
      axum::Json(make_req("core/rekey", Some(&tc.admin_password))),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  // 服务受限令牌
  let scoped = Some(["app".to_string()].into_iter().collect());
  assert_eq!(
    status(
      State(tc.state.clone()),
      admin_auth(&[Perm::Read], scoped.clone()),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );
  assert_eq!(
    rekey(
      State(tc.state.clone()),
      admin_auth(&[Perm::Admin, Perm::Confirm], scoped),
      ConnectInfo(peer),
      HeaderMap::new(),
      Extension(AuditSlot::default()),
      None,
      axum::Json(make_req("core/rekey", Some(&tc.admin_password))),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  // 错误确认串 -> ConfirmRequired
  assert_eq!(
    rekey(
      State(tc.state.clone()),
      admin_auth(&[Perm::Admin, Perm::Confirm], None),
      ConnectInfo(peer),
      HeaderMap::new(),
      Extension(AuditSlot::default()),
      None,
      axum::Json(make_req("wrong/confirm", Some(&tc.admin_password))),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::ConfirmRequired
  );

  // 缺少密码 -> Unauthorized
  assert_eq!(
    rekey(
      State(tc.state.clone()),
      admin_auth(&[Perm::Admin, Perm::Confirm], None),
      ConnectInfo(peer),
      HeaderMap::new(),
      Extension(AuditSlot::default()),
      None,
      axum::Json(make_req("core/rekey", None)),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Unauthorized
  );

  // 错误管理员密码 -> Forbidden
  assert_eq!(
    rekey(
      State(tc.state.clone()),
      admin_auth(&[Perm::Admin, Perm::Confirm], None),
      ConnectInfo(peer),
      HeaderMap::new(),
      Extension(AuditSlot::default()),
      None,
      axum::Json(make_req(
        "core/rekey",
        Some("wrong-admin-password")
      )),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  // 合法轮换后验证响应 JSON 与 audit_log.detail 均不泄露任何密钥、密码或明文凭据。
  let old_key_bytes =
    fs::read(tc.dir.path().join(db::CREDENTIALS_KEY_FILE)).unwrap();
  let res = rekey(
    State(tc.state.clone()),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    ConnectInfo(peer),
    HeaderMap::new(),
    Extension(AuditSlot::default()),
    None,
    axum::Json(make_req("core/rekey", Some(&tc.admin_password))),
  )
  .await
  .unwrap()
  .0;
  let new_key_bytes =
    fs::read(tc.dir.path().join(db::CREDENTIALS_KEY_FILE)).unwrap();
  let resp_json = serde_json::to_string(&res).unwrap();
  let audit_detail: String = tc
    .state
    .db
    .call(|c| {
      c.query_row(
        "SELECT detail FROM audit_log WHERE path = '/api/core/rekey' ORDER BY id DESC LIMIT 1",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  let forbidden_leaks = [
    hex::encode(&old_key_bytes),
    STANDARD.encode(&old_key_bytes),
    hex::encode(&new_key_bytes),
    STANDARD.encode(&new_key_bytes),
    tc.admin_password.clone(),
    "super-secret-value-42".to_string(),
  ];
  for leak in &forbidden_leaks {
    assert!(!resp_json.contains(leak), "响应 JSON 泄露敏感数据");
    assert!(!audit_detail.contains(leak), "审计日志泄露敏感数据");
  }
}

#[tokio::test]
async fn rekey_backup_restore_offline_snapshot_and_prev_purge() {
  let tc = setup_core(true).await;
  let peer = local_peer(44);

  // 1. 轮换前导出离线加密灾备包（.wharf-core.enc）。
  let (_bundle_dir, bundle_path, _, _) =
    crate::core_export::build_locked(
      tc.state.clone(),
      tc.admin_password.clone(),
      false,
      CancellationToken::new(),
    )
    .await
    .unwrap();

  // 2. 执行在线轮换（生成轮换前热快照 + secrets.key.prev）。
  let res = rekey(
    State(tc.state.clone()),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    ConnectInfo(peer),
    HeaderMap::new(),
    Extension(AuditSlot::default()),
    None,
    axum::Json(CoreRekeyRequest {
      confirm: "core/rekey".into(),
      password: Some(OneTimeSecret(tc.admin_password.clone())),
      skip_snapshot: false,
      keep_prev_hours: Some(168),
    }),
  )
  .await
  .unwrap()
  .0;
  let snap_id = res.snapshot_id.clone().unwrap();
  assert!(tc.dir.path().join(db::CREDENTIALS_KEY_PREV_FILE).exists());

  // 3. 用轮换前导出的 .wharf-core.enc 离线恢复到新目录（含残留 .prev/.next 归档验证）。
  let restore_dir = tempfile::tempdir().unwrap();
  fs::write(
    restore_dir.path().join(db::CREDENTIALS_KEY_PREV_FILE),
    ZeroizingKey::random().unwrap().0,
  )
  .unwrap();
  fs::write(
    restore_dir.path().join(db::CREDENTIALS_KEY_NEXT_FILE),
    ZeroizingKey::random().unwrap().0,
  )
  .unwrap();
  crate::core_restore::restore(
    restore_dir.path(),
    &bundle_path,
    true,
    || Ok(tc.admin_password.clone()),
  )
  .unwrap();
  assert!(
    !restore_dir
      .path()
      .join(db::CREDENTIALS_KEY_PREV_FILE)
      .exists()
  );
  assert!(
    !restore_dir
      .path()
      .join(db::CREDENTIALS_KEY_NEXT_FILE)
      .exists()
  );
  let restored_db =
    Db::open(&restore_dir.path().join("wharf.db")).unwrap();
  let restored_val = restored_db
    .call_credentials(|c, key| key.secret(c, "TEST_SECRET"))
    .await
    .unwrap();
  assert_eq!(restored_val.as_deref(), Some("super-secret-value-42"));
  drop(restored_db);

  // 4. 在独立副本上验证离线热快照恢复：直接恢复被拒绝且提示 secrets.key.prev；复制 .prev 覆盖 secrets.key 后恢复成功。
  let snap_test_dir = tempfile::tempdir().unwrap();
  for name in [
    "wharf.db",
    db::CREDENTIALS_KEY_FILE,
    db::CREDENTIALS_KEY_PREV_FILE,
  ] {
    fs::copy(
      tc.dir.path().join(name),
      snap_test_dir.path().join(name),
    )
    .unwrap();
  }
  fs::create_dir(snap_test_dir.path().join("snapshots")).unwrap();
  for ext in ["db", "json"] {
    let fname = format!("{snap_id}.{ext}");
    fs::copy(
      tc.dir.path().join("snapshots").join(&fname),
      snap_test_dir.path().join("snapshots").join(&fname),
    )
    .unwrap();
  }
  let offline_err = crate::db_snapshot::offline(
    snap_test_dir.path(),
    crate::db_snapshot::OfflineCommand::Restore {
      id: snap_id.clone(),
      yes: true,
      no_pre_snapshot: true,
    },
  )
  .unwrap_err();
  assert_eq!(offline_err.code, ErrorCode::Conflict);
  assert!(
    offline_err
      .hint
      .as_deref()
      .unwrap_or_default()
      .contains("secrets.key.prev"),
    "离线恢复提示应包含 secrets.key.prev：{:?}",
    offline_err.hint
  );
  fs::copy(
    snap_test_dir.path().join(db::CREDENTIALS_KEY_PREV_FILE),
    snap_test_dir.path().join(db::CREDENTIALS_KEY_FILE),
  )
  .unwrap();
  crate::db_snapshot::offline(
    snap_test_dir.path(),
    crate::db_snapshot::OfflineCommand::Restore {
      id: snap_id.clone(),
      yes: true,
      no_pre_snapshot: true,
    },
  )
  .unwrap();
  let snap_restored_db =
    Db::open(&snap_test_dir.path().join("wharf.db")).unwrap();
  let snap_val = snap_restored_db
    .call_credentials(|c, key| key.secret(c, "TEST_SECRET"))
    .await
    .unwrap();
  assert_eq!(snap_val.as_deref(), Some("super-secret-value-42"));
  drop(snap_restored_db);

  // 5. 手工 purge_prev（带 prune_old_snapshots: true）删除 .prev 与旧指纹热快照。
  let purge = purge_prev(
    State(tc.state.clone()),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    ConnectInfo(peer),
    HeaderMap::new(),
    Extension(AuditSlot::default()),
    None,
    axum::Json(CoreRekeyPurgeRequest {
      confirm: "core/rekey/purge-prev".into(),
      prune_old_snapshots: true,
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(purge.removed_prev_key);
  assert_eq!(purge.removed_snapshots, vec![snap_id]);
  assert!(
    !tc.dir.path().join(db::CREDENTIALS_KEY_PREV_FILE).exists()
  );

  // 6. 第 2 次轮换后调过期时间，验证 cleanup_expired_prev 自动删除 secrets.key.prev。
  let _res2 = rekey(
    State(tc.state.clone()),
    admin_auth(&[Perm::Admin, Perm::Confirm], None),
    ConnectInfo(peer),
    HeaderMap::new(),
    Extension(AuditSlot::default()),
    None,
    axum::Json(CoreRekeyRequest {
      confirm: "core/rekey".into(),
      password: Some(OneTimeSecret(tc.admin_password.clone())),
      skip_snapshot: true,
      keep_prev_hours: Some(1),
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(tc.dir.path().join(db::CREDENTIALS_KEY_PREV_FILE).exists());
  tc.state
    .db
    .call(|c| {
      set_setting(
        c,
        db::PREV_EXPIRES_AT_SETTING,
        Some(&(now_ms() - 5000).to_string()),
      )
    })
    .await
    .unwrap();
  assert!(cleanup_expired_prev(&tc.state).await.unwrap());
  assert!(
    !tc.dir.path().join(db::CREDENTIALS_KEY_PREV_FILE).exists()
  );
}
