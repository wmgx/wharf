use std::time::{Duration, Instant};

use axum::{
  Json,
  extract::{ConnectInfo, Path, State},
  http::StatusCode,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use wharf_api_types::view::{
  PasskeyRegisterBeginRequest, SsoUserCreateRequest,
  SsoUserUpdateRequest,
};

use super::{
  tests::{
    SoftAuthenticator, extract_cookie_pair, local_headers,
    local_peer, parse_challenge,
  },
  *,
};
use crate::{
  db::sql_err,
  lockout::{self, LockScope},
  login,
  rules::tests::{TEST_LOCK, reset_memory, test_state},
  security_receipt::tests::auth,
};

#[tokio::test]
async fn sso_user_passkey_gate_oidc_isolation_and_disabled_rejection()
{
  let _lock = TEST_LOCK.lock().await;
  reset_memory();
  clear_all_challenges();
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  let s = test_state();
  let admin_pw = login::hash_password("AdminPass123!").unwrap();
  s.db
    .call(move |c| login::set_admin(c, "operator", &admin_pw))
    .await
    .unwrap();

  let Json(user) = crate::sso_users::create(
    State(s.clone()),
    auth(true),
    Json(SsoUserCreateRequest {
      username: "alice".into(),
      password: "AlicePass123!".into(),
      display_name: Some("Alice".into()),
      email: Some("alice@example.test".into()),
      enabled: true,
      allowed_oidc_clients: vec!["notes-app".into()],
      allowed_routes: vec!["notes.example.test".into()],
    }),
  )
  .await
  .unwrap();

  let peer = local_peer();
  let sso_cookie = crate::sso_users::create_sso_session(
    &s,
    "alice".into(),
    peer.ip(),
    &local_headers(None),
    "127.0.0.1".into(),
  )
  .await
  .unwrap();
  let sso_pair = sso_cookie.split(';').next().unwrap().to_string();

  // 1. 普通账号自助注册通行密钥（重验密码）
  let Json(started) = self_service::user_register_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&sso_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "iPhone Face ID".into(),
      password: "AlicePass123!".into(),
      code: String::new(),
    }),
  )
  .await
  .unwrap();
  let chal = started.options["publicKey"]["challenge"]
    .as_str()
    .unwrap()
    .to_string();
  let user_handle = URL_SAFE_NO_PAD
    .decode(
      started.options["publicKey"]["user"]["id"].as_str().unwrap(),
    )
    .unwrap();
  let dev = SoftAuthenticator::new(b"alice-cred-1".to_vec());
  let Json(created) = self_service::user_register_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&sso_pair)),
    Json(RegisterFinishRequest {
      challenge_id: started.challenge_id,
      credential: dev.register(
        "localhost",
        "http://localhost:7700",
        &chal,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(created.name, "iPhone Face ID");

  // 2. 普通账号通行密钥不能登录管理页（物理隔离）
  let adm_begin = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (adm_cookie, adm_started, adm_chal) =
    parse_challenge(adm_begin).await;
  let isolated = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&adm_cookie)),
    Json(LoginFinishRequest {
      challenge_id: adm_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &adm_chal,
        &user_handle,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(isolated.status(), StatusCode::UNAUTHORIZED);
  assert!(extract_cookie_pair(&isolated, login::COOKIE).is_none());
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 3. 非法跳转地址被拒
  assert!(
    gate_login_begin(
      State(s.clone()),
      ConnectInfo(peer),
      local_headers(None),
      Json(GateLoginBeginRequest {
        next: "https://evil.example.test/steal".into(),
      }),
    )
    .await
    .is_err()
  );

  // 4. OIDC / 门禁登录页 Passkey 登录成功，只发 wharf_sso_session
  let next = "/oidc/authorize?client_id=notes-app&response_type=code";
  let gate_begin = gate_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
    Json(GateLoginBeginRequest { next: next.into() }),
  )
  .await
  .unwrap();
  let (gate_cookie, gate_started, gate_chal) =
    parse_challenge(gate_begin).await;
  let gate_done = gate_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&gate_cookie)),
    Json(LoginFinishRequest {
      challenge_id: gate_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &gate_chal,
        &user_handle,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(gate_done.status(), StatusCode::OK);
  assert!(
    extract_cookie_pair(&gate_done, crate::sso_users::COOKIE)
      .is_some()
  );
  assert!(extract_cookie_pair(&gate_done, login::COOKIE).is_none());

  // 4b. 同步型凭据（sign_count == 0）在登录验签与提交之间被删时拒绝签发会话
  let Json(started2) = self_service::user_register_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&sso_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "iPad Synced".into(),
      password: "AlicePass123!".into(),
      code: String::new(),
    }),
  )
  .await
  .unwrap();
  let chal2 = started2.options["publicKey"]["challenge"]
    .as_str()
    .unwrap()
    .to_string();
  let dev2 = SoftAuthenticator::new(b"alice-cred-sync-2".to_vec());
  let Json(created2) = self_service::user_register_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&sso_pair)),
    Json(RegisterFinishRequest {
      challenge_id: started2.challenge_id,
      credential: dev2.register(
        "localhost",
        "http://localhost:7700",
        &chal2,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  let race_begin = gate_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
    Json(GateLoginBeginRequest { next: next.into() }),
  )
  .await
  .unwrap();
  let (_, race_started, race_chal) =
    parse_challenge(race_begin).await;
  let race_entry =
    take_login_challenge(&race_started.challenge_id).unwrap();
  let race_ctx =
    resolve_rp_context(peer.ip(), &local_headers(None)).unwrap();
  let race_wa = race_ctx.webauthn().unwrap();
  let race_assert = dev2.assert_login(
    "localhost",
    "http://localhost:7700",
    &race_chal,
    &user_handle,
    true,
    0,
  );
  let verified = login_flow::verify_discoverable_assertion(
    &s.db,
    &race_wa,
    &race_ctx.rp_id,
    race_entry.state,
    &race_assert,
    true,
  )
  .await
  .ok()
  .unwrap();
  let del_sub = user.sub.clone();
  let del_id = created2.id.clone();
  s.db
    .call(move |c| {
      delete_passkey_on(c, OwnerKind::SsoUser, &del_sub, &del_id)
    })
    .await
    .unwrap();
  let before_sessions: i64 = s
    .db
    .call(|c| {
      c.query_row("SELECT COUNT(*) FROM sso_user_sessions", [], |r| {
        r.get(0)
      })
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert!(
    login_flow::commit_verified_login(
      &s.db,
      verified,
      true,
      "127.0.0.1".into(),
      "",
    )
    .await
    .unwrap()
    .is_err()
  );
  let after_sessions: i64 = s
    .db
    .call(|c| {
      c.query_row("SELECT COUNT(*) FROM sso_user_sessions", [], |r| {
        r.get(0)
      })
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(before_sessions, after_sessions);

  // 5. 停用账号后拒绝登录且不泄露账号状态
  let _ = crate::sso_users::update(
    State(s.clone()),
    auth(true),
    Path("alice".into()),
    Json(SsoUserUpdateRequest {
      enabled: Some(false),
      ..Default::default()
    }),
  )
  .await
  .unwrap();
  let dis_begin = gate_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
    Json(GateLoginBeginRequest { next: next.into() }),
  )
  .await
  .unwrap();
  let (dis_cookie, dis_started, dis_chal) =
    parse_challenge(dis_begin).await;
  let dis_resp = gate_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&dis_cookie)),
    Json(LoginFinishRequest {
      challenge_id: dis_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &dis_chal,
        &user_handle,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(dis_resp.status(), StatusCode::UNAUTHORIZED);
  let dis_body = String::from_utf8(
    axum::body::to_bytes(dis_resp.into_body(), 65536)
      .await
      .unwrap()
      .to_vec(),
  )
  .unwrap();
  assert!(!dis_body.contains("停用"));

  // 6. 删除账号同步清理 Passkey
  let _ = crate::sso_users::remove(
    State(s.clone()),
    auth(true),
    Path("alice".into()),
  )
  .await
  .unwrap();
  let remaining = s
    .db
    .call(move |c| {
      count_for_owner_on(c, OwnerKind::SsoUser, &user.sub)
    })
    .await
    .unwrap();
  assert_eq!(remaining, 0);

  clear_all_challenges();
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");
}

#[tokio::test]
async fn challenge_purpose_session_binding_expiry_and_reset_admin_cleanup()
 {
  let _lock = TEST_LOCK.lock().await;
  reset_memory();
  clear_all_challenges();
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  let s = test_state();
  let pw = "AdminPass123!";
  let pw_hash = login::hash_password(pw).unwrap();
  s.db
    .call(move |c| login::set_admin(c, "operator", &pw_hash))
    .await
    .unwrap();

  let peer = local_peer();
  let admin_cookie = login::create_session_cookie(
    &s,
    peer.ip(),
    &local_headers(None),
    "127.0.0.1".into(),
  )
  .await
  .unwrap();
  let session_pair =
    admin_cookie.split(';').next().unwrap().to_string();

  let Json(started) = admin_register_begin(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "Key1".into(),
      password: pw.into(),
      code: String::new(),
    }),
  )
  .await
  .unwrap();
  let chal = started.options["publicKey"]["challenge"]
    .as_str()
    .unwrap()
    .to_string();
  let user_handle = URL_SAFE_NO_PAD
    .decode(
      started.options["publicKey"]["user"]["id"].as_str().unwrap(),
    )
    .unwrap();
  let dev = SoftAuthenticator::new(b"admin-bind-1".to_vec());
  let _ = admin_register_finish(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(RegisterFinishRequest {
      challenge_id: started.challenge_id,
      credential: dev.register(
        "localhost",
        "http://localhost:7700",
        &chal,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();

  // 1. 门禁登录挑战不能被管理页登录接口消费（用途绑定）
  let gate_begin = gate_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
    Json(GateLoginBeginRequest {
      next: "/gate/passkeys".into(),
    }),
  )
  .await
  .unwrap();
  let (gate_cookie, gate_started, gate_chal) =
    parse_challenge(gate_begin).await;
  let cross_purpose = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&gate_cookie)),
    Json(LoginFinishRequest {
      challenge_id: gate_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &gate_chal,
        &user_handle,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(cross_purpose.status(), StatusCode::UNAUTHORIZED);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 2. 伪造会话绑定 cookie 被拒
  let adm_begin = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (_, adm_started, adm_chal) = parse_challenge(adm_begin).await;
  let wrong_cookie = format!("{CHALLENGE_COOKIE}=wrong-binding");
  let wrong_session = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&wrong_cookie)),
    Json(LoginFinishRequest {
      challenge_id: adm_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &adm_chal,
        &user_handle,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(wrong_session.status(), StatusCode::UNAUTHORIZED);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 3. 超过 5 分钟过期挑战自动失效
  let exp_begin = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (exp_cookie, exp_started, exp_chal) =
    parse_challenge(exp_begin).await;
  {
    let mut map = challenges::PENDING_LOGIN_CHALLENGES
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    if let Some(item) = map.get_mut(&exp_started.challenge_id) {
      item.expires_at = Instant::now() - Duration::from_secs(1);
    }
  }
  let expired_resp = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&exp_cookie)),
    Json(LoginFinishRequest {
      challenge_id: exp_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &exp_chal,
        &user_handle,
        true,
        0,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(expired_resp.status(), StatusCode::UNAUTHORIZED);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 4. 管理员 reset-password（set_admin）清除旧 Passkey
  let new_hash = login::hash_password("NewAdminPass123!").unwrap();
  s.db
    .call(move |c| login::set_admin(c, "operator", &new_hash))
    .await
    .unwrap();
  let left = s
    .db
    .call(|c| {
      count_for_owner_on(c, OwnerKind::Admin, ADMIN_OWNER_KEY)
    })
    .await
    .unwrap();
  assert_eq!(left, 0);

  clear_all_challenges();
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");
}
