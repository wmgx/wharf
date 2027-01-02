use std::net::{IpAddr, SocketAddr};

use aws_lc_rs::{
  rand::SystemRandom,
  signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
  },
};
use axum::{
  Json,
  extract::{ConnectInfo, Path, State},
  http::{HeaderMap, StatusCode, header},
  response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{
  PublicKeyCredential, RegisterPublicKeyCredential,
};
use wharf_api_types::{
  ErrorCode,
  view::{
    PasskeyChallengeResponse, PasskeyDeleteRequest,
    PasskeyRegisterBeginRequest, PasskeyRenameRequest,
  },
};

use super::*;
use crate::{
  db::{now_ms, sql_err},
  lockout::{self, LockScope},
  login,
  rules::tests::{TEST_LOCK, reset_memory, test_state},
  security_receipt::tests::auth,
};

fn totp_code_at(secret: &[u8], step: u64) -> u32 {
  use hmac::{Hmac, Mac};
  use sha1::Sha1;
  let mut mac = Hmac::<Sha1>::new_from_slice(secret).unwrap();
  mac.update(&step.to_be_bytes());
  let bytes = mac.finalize().into_bytes();
  let offset = (bytes[19] & 15) as usize;
  (u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
    & 0x7fffffff)
    % 1_000_000
}

pub(super) struct SoftAuthenticator {
  key_pair: EcdsaKeyPair,
  cred_id: Vec<u8>,
}

impl SoftAuthenticator {
  pub(super) fn new(cred_id: Vec<u8>) -> Self {
    let key_pair =
      EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
        .unwrap();
    Self { key_pair, cred_id }
  }

  fn cose_pubkey(&self) -> Vec<u8> {
    let raw = self.key_pair.public_key().as_ref();
    assert_eq!(raw.len(), 65);
    assert_eq!(raw[0], 0x04);
    let x = &raw[1..33];
    let y = &raw[33..65];
    // CBOR map {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(x), -3: bstr(y)}
    let mut out = Vec::with_capacity(77);
    out
      .extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01]);
    out.extend_from_slice(&[0x21, 0x58, 0x20]);
    out.extend_from_slice(x);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(y);
    out
  }

  pub(super) fn register(
    &self,
    rp_id: &str,
    origin: &str,
    challenge_b64: &str,
    uv: bool,
    sign_count: u32,
  ) -> RegisterPublicKeyCredential {
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    let flags: u8 = 0x01 | 0x40 | if uv { 0x04 } else { 0x00 };
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data
      .extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&self.cred_id);
    auth_data.extend_from_slice(&self.cose_pubkey());

    // CBOR map {"fmt": "none", "attStmt": {}, "authData": bstr(auth_data)}
    let mut att_obj = Vec::new();
    att_obj.push(0xa3);
    att_obj.push(0x63);
    att_obj.extend_from_slice(b"fmt");
    att_obj.push(0x64);
    att_obj.extend_from_slice(b"none");
    att_obj.push(0x67);
    att_obj.extend_from_slice(b"attStmt");
    att_obj.push(0xa0);
    att_obj.push(0x68);
    att_obj.extend_from_slice(b"authData");
    if auth_data.len() < 24 {
      att_obj.push(0x40 | auth_data.len() as u8);
    } else if auth_data.len() <= 255 {
      att_obj.push(0x58);
      att_obj.push(auth_data.len() as u8);
    } else {
      att_obj.push(0x59);
      att_obj
        .extend_from_slice(&(auth_data.len() as u16).to_be_bytes());
    }
    att_obj.extend_from_slice(&auth_data);

    let client_data = serde_json::to_vec(&json!({
      "type": "webauthn.create",
      "challenge": challenge_b64,
      "origin": origin,
      "crossOrigin": false,
    }))
    .unwrap();
    let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
    serde_json::from_value(json!({
      "id": id_b64,
      "rawId": id_b64,
      "type": "public-key",
      "response": {
        "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
        "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
      },
      "extensions": {},
    }))
    .unwrap()
  }

  pub(super) fn assert_login(
    &self,
    rp_id: &str,
    origin: &str,
    challenge_b64: &str,
    user_handle: &[u8],
    uv: bool,
    sign_count: u32,
  ) -> PublicKeyCredential {
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    let flags: u8 = 0x01 | if uv { 0x04 } else { 0x00 };
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let client_data = serde_json::to_vec(&json!({
      "type": "webauthn.get",
      "challenge": challenge_b64,
      "origin": origin,
      "crossOrigin": false,
    }))
    .unwrap();
    let mut to_sign = auth_data.clone();
    to_sign.extend_from_slice(&Sha256::digest(&client_data));
    let sig =
      self.key_pair.sign(&SystemRandom::new(), &to_sign).unwrap();
    let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
    serde_json::from_value(json!({
      "id": id_b64,
      "rawId": id_b64,
      "type": "public-key",
      "response": {
        "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
        "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
        "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
        "userHandle": URL_SAFE_NO_PAD.encode(user_handle),
      },
      "extensions": {},
    }))
    .unwrap()
  }
}

pub(super) fn local_headers(cookie: Option<&str>) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.insert(header::HOST, "localhost:7700".parse().unwrap());
  h.insert(header::ORIGIN, "http://localhost:7700".parse().unwrap());
  if let Some(c) = cookie {
    h.insert(header::COOKIE, c.parse().unwrap());
  }
  h
}

pub(super) fn extract_cookie_pair(
  resp: &Response,
  name: &str,
) -> Option<String> {
  let prefix = format!("{name}=");
  resp
    .headers()
    .get_all(header::SET_COOKIE)
    .iter()
    .filter_map(|v| v.to_str().ok())
    .find_map(|raw| {
      let pair = raw.split(';').next()?.trim();
      pair.starts_with(&prefix).then(|| pair.to_string())
    })
}

pub(super) fn local_peer() -> SocketAddr {
  "127.0.0.1:43210".parse().unwrap()
}

pub(super) async fn parse_challenge(
  resp: Response,
) -> (String, PasskeyChallengeResponse, String) {
  let chal_cookie =
    extract_cookie_pair(&resp, CHALLENGE_COOKIE).unwrap();
  let bytes =
    axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
  let started: PasskeyChallengeResponse =
    serde_json::from_slice(&bytes).unwrap();
  let chal = started.options["publicKey"]["challenge"]
    .as_str()
    .unwrap()
    .to_string();
  (chal_cookie, started, chal)
}

#[test]
fn rp_context_enforces_localhost_or_trusted_https_and_rejects_ip() {
  let peer: IpAddr = "127.0.0.1".parse().unwrap();

  let mut ok_local = HeaderMap::new();
  ok_local.insert(header::HOST, "localhost:7700".parse().unwrap());
  let ctx = resolve_rp_context(peer, &ok_local).unwrap();
  assert_eq!(ctx.rp_id, "localhost");
  assert_eq!(ctx.rp_origin.as_str(), "http://localhost:7700/");

  let mut bad_ip = HeaderMap::new();
  bad_ip.insert(header::HOST, "127.0.0.1:7700".parse().unwrap());
  assert!(resolve_rp_context(peer, &bad_ip).is_err());

  let mut bad_plain_http = HeaderMap::new();
  bad_plain_http
    .insert(header::HOST, "core.example.test".parse().unwrap());
  assert!(resolve_rp_context(peer, &bad_plain_http).is_err());

  let untrusted: IpAddr = "203.0.113.10".parse().unwrap();
  let mut spoofed = HeaderMap::new();
  spoofed.insert(header::HOST, "core.example.test".parse().unwrap());
  spoofed.insert("x-forwarded-proto", "https".parse().unwrap());
  spoofed
    .insert("x-forwarded-host", "core.example.test".parse().unwrap());
  assert!(resolve_rp_context(untrusted, &spoofed).is_err());
}

#[tokio::test]
async fn admin_passkey_main_path_and_security_guards() {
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

  // 1. 注册前重验密码：错密码被拒
  let bad_pw = admin_register_begin(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "MacBook".into(),
      password: "wrong-password".into(),
      code: String::new(),
    }),
  )
  .await;
  assert_eq!(bad_pw.unwrap_err().0.code, ErrorCode::Forbidden);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 2. 开启 TOTP 后缺验证码被拒
  let totp_secret = b"12345678901234567890";
  let totp_b32 = crate::totp::base32_encode(totp_secret);
  s.db
    .call_credentials(move |c, ck| {
      let enc = ck.encrypt_admin_field("totp_secret", &totp_b32)?;
      c.execute(
        "UPDATE admin SET totp_secret = ?1, totp_last_step = NULL WHERE id = 1",
        [enc],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let missing_totp = admin_register_begin(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "MacBook".into(),
      password: pw.into(),
      code: String::new(),
    }),
  )
  .await;
  assert_eq!(missing_totp.unwrap_err().0.code, ErrorCode::Forbidden);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  let code_now = || {
    format!(
      "{:06}",
      totp_code_at(totp_secret, now_ms() as u64 / 1000 / 30)
    )
  };
  let reset_totp_step = || {
    let db = s.db.clone();
    async move {
      db.call(|c| {
        c.execute(
          "UPDATE admin SET totp_last_step = NULL WHERE id = 1",
          [],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    }
  };

  // 3. 缺 UV 注册被拒
  let Json(start_no_uv) = admin_register_begin(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "NoUV".into(),
      password: pw.into(),
      code: code_now(),
    }),
  )
  .await
  .unwrap();
  let chal_no_uv = start_no_uv.options["publicKey"]["challenge"]
    .as_str()
    .unwrap()
    .to_string();
  let dev = SoftAuthenticator::new(b"admin-cred-1".to_vec());
  assert!(
    admin_register_finish(
      State(s.clone()),
      auth(true),
      ConnectInfo(peer),
      local_headers(Some(&session_pair)),
      Json(RegisterFinishRequest {
        challenge_id: start_no_uv.challenge_id,
        credential: dev.register(
          "localhost",
          "http://localhost:7700",
          &chal_no_uv,
          false,
          1,
        ),
      }),
    )
    .await
    .is_err()
  );

  // 4. 错误 origin 被拒且立即消耗挑战（重放亦被拒）
  reset_totp_step().await;
  let Json(started) = admin_register_begin(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "MacBook Touch ID".into(),
      password: pw.into(),
      code: code_now(),
    }),
  )
  .await
  .unwrap();
  assert_eq!(
    started.options["publicKey"]["authenticatorSelection"]["userVerification"],
    "required"
  );
  let chal = started.options["publicKey"]["challenge"]
    .as_str()
    .unwrap()
    .to_string();
  assert!(
    admin_register_finish(
      State(s.clone()),
      auth(true),
      ConnectInfo(peer),
      local_headers(Some(&session_pair)),
      Json(RegisterFinishRequest {
        challenge_id: started.challenge_id.clone(),
        credential: dev.register(
          "localhost",
          "https://evil.example.test",
          &chal,
          true,
          1,
        ),
      }),
    )
    .await
    .is_err()
  );
  assert!(
    admin_register_finish(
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
          1,
        ),
      }),
    )
    .await
    .is_err()
  );

  // 5. 正常注册 -> 重命名 -> 登录（counter 1 -> 2）-> 检查 last_used_at
  reset_totp_step().await;
  let Json(started) = admin_register_begin(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Json(PasskeyRegisterBeginRequest {
      name: "MacBook Touch ID".into(),
      password: pw.into(),
      code: code_now(),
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
  let Json(created) = admin_register_finish(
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
        1,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(created.name, "MacBook Touch ID");
  assert!(created.last_used_at.is_none());

  let Json(renamed) = admin_rename(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Path(created.id.clone()),
    Json(PasskeyRenameRequest {
      name: "工作本指纹".into(),
    }),
  )
  .await
  .unwrap();
  assert_eq!(renamed.name, "工作本指纹");

  let begin_resp = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (chal_cookie, login_started, login_chal) =
    parse_challenge(begin_resp).await;
  let assertion = dev.assert_login(
    "localhost",
    "http://localhost:7700",
    &login_chal,
    &user_handle,
    true,
    2,
  );
  let finish_resp = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&chal_cookie)),
    Json(LoginFinishRequest {
      challenge_id: login_started.challenge_id.clone(),
      credential: assertion.clone(),
    }),
  )
  .await
  .unwrap();
  assert_eq!(finish_resp.status(), StatusCode::OK);
  assert!(extract_cookie_pair(&finish_resp, login::COOKIE).is_some());

  let Json(listed) =
    admin_list(State(s.clone()), auth(true)).await.unwrap();
  assert_eq!(listed.len(), 1);
  assert!(listed[0].last_used_at.is_some());

  // 6. 挑战重放被拒
  let replay_resp = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&chal_cookie)),
    Json(LoginFinishRequest {
      challenge_id: login_started.challenge_id,
      credential: assertion,
    }),
  )
  .await
  .unwrap();
  assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 7. 签名计数异常（stored=2，传入 2）被拒
  let begin_c = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (c_cookie, c_started, c_chal) = parse_challenge(begin_c).await;
  let bad_counter_resp = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&c_cookie)),
    Json(LoginFinishRequest {
      challenge_id: c_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &c_chal,
        &user_handle,
        true,
        2,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(bad_counter_resp.status(), StatusCode::UNAUTHORIZED);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 8. 登录缺 UV 被拒
  let begin_uv = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (uv_cookie, uv_started, uv_chal) =
    parse_challenge(begin_uv).await;
  let no_uv_resp = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&uv_cookie)),
    Json(LoginFinishRequest {
      challenge_id: uv_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "http://localhost:7700",
        &uv_chal,
        &user_handle,
        false,
        3,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(no_uv_resp.status(), StatusCode::UNAUTHORIZED);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 8b. 登录阶段错误 origin 被拒
  let begin_orig = admin_login_begin(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(None),
  )
  .await
  .unwrap();
  let (orig_cookie, orig_started, orig_chal) =
    parse_challenge(begin_orig).await;
  let bad_orig_resp = admin_login_finish(
    State(s.clone()),
    ConnectInfo(peer),
    local_headers(Some(&orig_cookie)),
    Json(LoginFinishRequest {
      challenge_id: orig_started.challenge_id,
      credential: dev.assert_login(
        "localhost",
        "https://evil.example.test",
        &orig_chal,
        &user_handle,
        true,
        3,
      ),
    }),
  )
  .await
  .unwrap();
  assert_eq!(bad_orig_resp.status(), StatusCode::UNAUTHORIZED);
  assert!(
    extract_cookie_pair(&bad_orig_resp, login::COOKIE).is_none()
  );
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  // 9. 删除缺密码或 TOTP 被拒，正确密码 + TOTP 才放行
  reset_totp_step().await;
  let del_no_pw = admin_delete(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Path(created.id.clone()),
    Json(PasskeyDeleteRequest {
      password: String::new(),
      code: code_now(),
    }),
  )
  .await;
  assert_eq!(del_no_pw.unwrap_err().0.code, ErrorCode::Forbidden);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  reset_totp_step().await;
  let del_no_totp = admin_delete(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Path(created.id.clone()),
    Json(PasskeyDeleteRequest {
      password: pw.into(),
      code: String::new(),
    }),
  )
  .await;
  assert_eq!(del_no_totp.unwrap_err().0.code, ErrorCode::Forbidden);
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");

  reset_totp_step().await;
  let Json(deleted) = admin_delete(
    State(s.clone()),
    auth(true),
    ConnectInfo(peer),
    local_headers(Some(&session_pair)),
    Path(created.id),
    Json(PasskeyDeleteRequest {
      password: pw.into(),
      code: code_now(),
    }),
  )
  .await
  .unwrap();
  assert_eq!(deleted.name, "工作本指纹");
  assert!(
    admin_list(State(s.clone()), auth(true))
      .await
      .unwrap()
      .0
      .is_empty()
  );

  clear_all_challenges();
  lockout::clear(LockScope::AdminLogin, "127.0.0.1");
}
