//! Passkey 登录验证流程（管理页面、站点门禁、OIDC 登录页）。

use std::{
  net::{IpAddr, SocketAddr},
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{ConnectInfo, State},
  http::{HeaderMap, HeaderValue, Method, header},
  response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{OptionalExtension, params};
use serde_json::json;
use webauthn_rs::prelude::{
  DiscoverableAuthentication, DiscoverableKey, Passkey,
  PublicKeyCredential, Webauthn, WebauthnError,
};
use wharf_api_types::{
  ApiError, ErrorCode, view::PasskeyChallengeResponse,
};

use crate::{
  api::AppError,
  auth::{hash_token, new_token, require_same_origin},
  db::{self, Db, now_ms, sql_err},
  lockout::{self, LockScope},
  login,
  state::AppState,
};

use super::{
  ADMIN_UID_SETTING, CHALLENGE_TTL, GateLoginBeginRequest,
  LoginFinishRequest, LoginPurpose, OwnerKind, PendingLoginChallenge,
  challenge_cookie, challenge_cookie_value,
  discoverable_login_options_json, expired_challenge_cookie,
  insert_login_challenge, login_source_bucket, resolve_rp_context,
  take_login_challenge, with_cookie,
};

struct StoredPasskeyRow {
  id: String,
  owner_kind: OwnerKind,
  owner_key: String,
  user_uuid: String,
  rp_id: String,
  credential_json: String,
  sign_count: i64,
}

pub(super) struct VerifiedAssertion {
  passkey_id: String,
  owner_kind: OwnerKind,
  owner_key: String,
  user_uuid: String,
  rp_id: String,
  old_count: i64,
  new_count: i64,
  updated_json: String,
  actor_hint: String,
}

pub(super) enum CommittedSession {
  Admin { username: String, cookie: String },
  SsoUser { username: String, cookie: String },
}

pub(super) enum AuthFail {
  Generic { actor: String },
  CounterAnomaly { actor: String },
}

pub(super) async fn verify_discoverable_assertion(
  db: &Db,
  webauthn: &Webauthn,
  rp_id: &str,
  auth_state: DiscoverableAuthentication,
  credential: &PublicKeyCredential,
  allow_sso_user: bool,
) -> Result<VerifiedAssertion, AuthFail> {
  let unknown = || AuthFail::Generic {
    actor: "未知用户".into(),
  };
  let Ok((user_uuid, raw_cred_id)) =
    webauthn.identify_discoverable_authentication(credential)
  else {
    return Err(unknown());
  };
  let cred_id_b64 = URL_SAFE_NO_PAD.encode(raw_cred_id);
  let row = db
    .call(move |c| {
      c.query_row(
        "SELECT id, owner_kind, owner_key, user_uuid, rp_id, credential_json, sign_count
         FROM passkeys WHERE cred_id = ?1",
        [cred_id_b64],
        |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i64>(6)?,
          ))
        },
      )
      .optional()
      .map_err(sql_err)
    })
    .await
    .ok()
    .flatten();
  let Some((
    id,
    kind_raw,
    owner_key,
    stored_uid,
    stored_rp_id,
    credential_json,
    sign_count,
  )) = row
  else {
    return Err(unknown());
  };
  let Some(owner_kind) = OwnerKind::parse(&kind_raw) else {
    return Err(unknown());
  };
  let row = StoredPasskeyRow {
    id,
    owner_kind,
    owner_key,
    user_uuid: stored_uid,
    rp_id: stored_rp_id,
    credential_json,
    sign_count,
  };
  if row.user_uuid != user_uuid.to_string() || row.rp_id != rp_id {
    return Err(unknown());
  }
  let actor_name = match row.owner_kind {
    OwnerKind::Admin => {
      let Some((username, _)) = login::admin(db).await.ok().flatten()
      else {
        return Err(unknown());
      };
      username
    }
    OwnerKind::SsoUser => {
      if !allow_sso_user {
        return Err(unknown());
      }
      let sub = row.owner_key.clone();
      let user = db
        .call(move |c| crate::sso_users::lookup_by_sub(c, &sub))
        .await
        .ok()
        .flatten();
      let Some(user) = user else {
        return Err(unknown());
      };
      if !user.enabled {
        return Err(AuthFail::Generic {
          actor: user.username,
        });
      }
      user.username
    }
  };
  let Ok(mut passkey) =
    serde_json::from_str::<Passkey>(&row.credential_json)
  else {
    return Err(AuthFail::Generic { actor: actor_name });
  };
  let dk = DiscoverableKey::from(&passkey);
  let auth_res = match webauthn.finish_discoverable_authentication(
    credential,
    auth_state,
    &[dk],
  ) {
    Ok(res) => res,
    Err(WebauthnError::CredentialPossibleCompromise) => {
      tracing::warn!(
        passkey_id = %row.id,
        actor = %actor_name,
        "检测到通行密钥签名计数异常，已拒绝登录"
      );
      return Err(AuthFail::CounterAnomaly { actor: actor_name });
    }
    Err(_) => return Err(AuthFail::Generic { actor: actor_name }),
  };
  if !auth_res.user_verified() {
    return Err(AuthFail::Generic { actor: actor_name });
  }
  let new_count = i64::from(auth_res.counter());
  if (row.sign_count > 0 || new_count > 0)
    && new_count <= row.sign_count
  {
    tracing::warn!(
      passkey_id = %row.id,
      actor = %actor_name,
      "检测到通行密钥签名计数未递增，已拒绝登录"
    );
    return Err(AuthFail::CounterAnomaly { actor: actor_name });
  }
  let _ = passkey.update_credential(&auth_res);
  let Ok(updated_json) = serde_json::to_string(&passkey) else {
    return Err(AuthFail::Generic { actor: actor_name });
  };
  Ok(VerifiedAssertion {
    passkey_id: row.id,
    owner_kind: row.owner_kind,
    owner_key: row.owner_key,
    user_uuid: row.user_uuid,
    rp_id: row.rp_id,
    old_count: row.sign_count,
    new_count,
    updated_json,
    actor_hint: actor_name,
  })
}

/// 单事务原子提交：复查凭据仍在、计数无回退、账号仍启用 → CAS 更新计数 → 写入会话。
pub(super) async fn commit_verified_login(
  db: &Db,
  verified: VerifiedAssertion,
  allow_sso_user: bool,
  source: String,
  secure: &'static str,
) -> Result<Result<CommittedSession, AuthFail>, ApiError> {
  db.call(move |c| {
    let tx = c.unchecked_transaction().map_err(sql_err)?;
    let cur: Option<(String, String, String, String, i64)> = tx
      .query_row(
        "SELECT owner_kind, owner_key, user_uuid, rp_id, sign_count
         FROM passkeys WHERE id = ?1",
        [&verified.passkey_id],
        |r| {
          Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
          ))
        },
      )
      .optional()
      .map_err(sql_err)?;
    let Some((kind_raw, owner_key, user_uuid, rp_id, cur_count)) =
      cur
    else {
      return Ok(Err(AuthFail::Generic {
        actor: verified.actor_hint,
      }));
    };
    if OwnerKind::parse(&kind_raw) != Some(verified.owner_kind)
      || owner_key != verified.owner_key
      || user_uuid != verified.user_uuid
      || rp_id != verified.rp_id
    {
      return Ok(Err(AuthFail::Generic {
        actor: verified.actor_hint,
      }));
    }
    if cur_count != verified.old_count
      || ((cur_count > 0 || verified.new_count > 0)
        && verified.new_count <= cur_count)
    {
      tracing::warn!(
        passkey_id = %verified.passkey_id,
        actor = %verified.actor_hint,
        "检测到通行密钥并发签名计数异常，已拒绝登录"
      );
      return Ok(Err(AuthFail::CounterAnomaly {
        actor: verified.actor_hint,
      }));
    }
    let now = now_ms();
    match verified.owner_kind {
      OwnerKind::Admin => {
        let admin_name: Option<String> = tx
          .query_row(
            "SELECT username FROM admin WHERE id = 1",
            [],
            |r| r.get(0),
          )
          .optional()
          .map_err(sql_err)?;
        let admin_uid = db::setting(&tx, ADMIN_UID_SETTING)?;
        let Some(username) = admin_name else {
          return Ok(Err(AuthFail::Generic {
            actor: verified.actor_hint,
          }));
        };
        if admin_uid.as_deref() != Some(verified.user_uuid.as_str()) {
          return Ok(Err(AuthFail::Generic { actor: username }));
        }
        let changed = tx
          .execute(
            "UPDATE passkeys
             SET credential_json = ?1, sign_count = ?2, last_used_at = ?3
             WHERE id = ?4 AND sign_count = ?5",
            params![
              verified.updated_json,
              verified.new_count,
              now,
              verified.passkey_id,
              cur_count,
            ],
          )
          .map_err(sql_err)?;
        if changed != 1 {
          return Ok(Err(AuthFail::CounterAnomaly {
            actor: username,
          }));
        }
        let cookie =
          login::insert_session_on(&tx, &source, secure, now)?;
        tx.commit().map_err(sql_err)?;
        Ok(Ok(CommittedSession::Admin { username, cookie }))
      }
      OwnerKind::SsoUser => {
        if !allow_sso_user {
          return Ok(Err(AuthFail::Generic {
            actor: verified.actor_hint,
          }));
        }
        let user_row: Option<(String, i64)> = tx
          .query_row(
            "SELECT username, enabled FROM sso_users WHERE sub = ?1",
            [&verified.owner_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
          )
          .optional()
          .map_err(sql_err)?;
        let Some((username, enabled)) = user_row else {
          return Ok(Err(AuthFail::Generic {
            actor: verified.actor_hint,
          }));
        };
        if enabled == 0 {
          return Ok(Err(AuthFail::Generic { actor: username }));
        }
        let changed = tx
          .execute(
            "UPDATE passkeys
             SET credential_json = ?1, sign_count = ?2, last_used_at = ?3
             WHERE id = ?4 AND sign_count = ?5",
            params![
              verified.updated_json,
              verified.new_count,
              now,
              verified.passkey_id,
              cur_count,
            ],
          )
          .map_err(sql_err)?;
        if changed != 1 {
          return Ok(Err(AuthFail::CounterAnomaly {
            actor: username,
          }));
        }
        let cookie = crate::sso_users::insert_sso_session_on(
          &tx, &username, &source, secure, now,
        )?;
        tx.commit().map_err(sql_err)?;
        Ok(Ok(CommittedSession::SsoUser { username, cookie }))
      }
    }
  })
  .await
}

fn challenge_stale_response(
  clear_cookie: Option<String>,
) -> Response {
  let resp = AppError(ApiError::new(
    ErrorCode::Unauthorized,
    "登录挑战已过期或被覆盖，请重新点击通行密钥登录",
  ))
  .into_response();
  match clear_cookie {
    Some(cookie) => with_cookie(resp, cookie),
    None => resp,
  }
}

async fn login_fail_response(
  s: &Arc<AppState>,
  peer: IpAddr,
  headers: &HeaderMap,
  client_key: &str,
  fail: AuthFail,
) -> Response {
  let src = login::source(peer, headers);
  match fail {
    AuthFail::CounterAnomaly { actor } => {
      crate::audit::login_event(
        s,
        "passkey_counter_anomaly",
        &actor,
        src.clone(),
      )
      .await;
      crate::audit::login_event(s, "login_failed", &actor, src).await;
    }
    AuthFail::Generic { actor } => {
      crate::audit::login_event(s, "login_failed", &actor, src).await;
    }
  }
  lockout::record_and_notify(
    s,
    LockScope::AdminLogin,
    client_key,
    None,
  )
  .await;
  tokio::time::sleep(Duration::from_secs(1)).await;
  let clear = expired_challenge_cookie(peer, headers);
  with_cookie(
    AppError(ApiError::new(
      ErrorCode::Unauthorized,
      "通行密钥验证失败",
    ))
    .into_response(),
    clear,
  )
}

async fn unknown_fail(
  s: &Arc<AppState>,
  peer: IpAddr,
  headers: &HeaderMap,
  key: &str,
) -> Response {
  login_fail_response(
    s,
    peer,
    headers,
    key,
    AuthFail::Generic {
      actor: "未知用户".into(),
    },
  )
  .await
}

/// `POST /api/passkey/login/begin`：管理页面 Passkey 登录开始（不查用户名，不泄露账号是否存在）。
pub async fn admin_login_begin(
  State(_s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let key = login::client_key(peer.ip(), &headers);
  if let Some(minutes) = lockout::locked(LockScope::AdminLogin, &key)
  {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        format!("输错次数太多，{minutes} 分钟后再试"),
      )
      .into(),
    );
  }
  let ctx = resolve_rp_context(peer.ip(), &headers)?;
  let webauthn = ctx.webauthn()?;
  let (options, auth_state) =
    discoverable_login_options_json(&webauthn)?;
  let binding_secret = new_token();
  let source_bucket = login_source_bucket(peer.ip(), &headers);
  let challenge_id = insert_login_challenge(PendingLoginChallenge {
    purpose: LoginPurpose::Admin,
    rp_id: ctx.rp_id,
    rp_origin: ctx.rp_origin,
    session_binding: hash_token(&binding_secret),
    source_bucket,
    seq: 0,
    expires_at: Instant::now() + CHALLENGE_TTL,
    state: auth_state,
    next: None,
  });
  let cookie = challenge_cookie(&binding_secret, peer.ip(), &headers);
  Ok(with_cookie(
    Json(PasskeyChallengeResponse {
      challenge_id,
      options,
    })
    .into_response(),
    cookie,
  ))
}

/// `POST /api/passkey/login/finish`：管理页面 Passkey 登录完成，签发 `wharf_session`。
pub async fn admin_login_finish(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<LoginFinishRequest>,
) -> Result<Response, AppError> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let clear = expired_challenge_cookie(peer.ip(), &headers);
  let key = login::client_key(peer.ip(), &headers);
  if let Some(minutes) = lockout::locked(LockScope::AdminLogin, &key)
  {
    return Ok(with_cookie(
      AppError(ApiError::new(
        ErrorCode::Unauthorized,
        format!("输错次数太多，{minutes} 分钟后再试"),
      ))
      .into_response(),
      clear,
    ));
  }
  let ctx = match resolve_rp_context(peer.ip(), &headers) {
    Ok(ctx) => ctx,
    Err(err) => {
      return Ok(with_cookie(AppError(err).into_response(), clear));
    }
  };
  let Some(binding_raw) = challenge_cookie_value(&headers) else {
    return Ok(challenge_stale_response(Some(clear)));
  };
  let Some(entry) = take_login_challenge(&req.challenge_id) else {
    return Ok(challenge_stale_response(Some(clear)));
  };
  if entry.purpose != LoginPurpose::Admin
    || entry.rp_id != ctx.rp_id
    || entry.rp_origin != ctx.rp_origin
  {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  }
  if entry.session_binding != hash_token(binding_raw) {
    return Ok(challenge_stale_response(None));
  }
  let webauthn = ctx.webauthn()?;
  let verified = match verify_discoverable_assertion(
    &s.db,
    &webauthn,
    &ctx.rp_id,
    entry.state,
    &req.credential,
    false,
  )
  .await
  {
    Ok(v) => v,
    Err(fail) => {
      return Ok(
        login_fail_response(&s, peer.ip(), &headers, &key, fail)
          .await,
      );
    }
  };
  let src = login::source(peer.ip(), &headers);
  let secure = login::secure_attr(peer.ip(), &headers);
  let committed = match commit_verified_login(
    &s.db,
    verified,
    false,
    src.clone(),
    secure,
  )
  .await?
  {
    Ok(committed) => committed,
    Err(fail) => {
      return Ok(
        login_fail_response(&s, peer.ip(), &headers, &key, fail)
          .await,
      );
    }
  };
  let CommittedSession::Admin { username, cookie } = committed else {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  lockout::clear(LockScope::AdminLogin, &key);
  crate::sessions::notify_new(&s, &key, &headers).await;
  crate::audit::login_event(&s, "login", &username, src).await;
  let resp = login::session_response(username, cookie);
  Ok(with_cookie(resp, clear))
}

/// `POST /gate/auth/passkey/begin`：站点门禁与 OIDC 登录页 Passkey 登录开始。
pub async fn gate_login_begin(
  State(_s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<GateLoginBeginRequest>,
) -> Result<Response, AppError> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  if !crate::sso_users::valid_next(&req.next) {
    return Err(ApiError::invalid("登录跳转地址无效").into());
  }
  let key = login::client_key(peer.ip(), &headers);
  if let Some(minutes) = lockout::locked(LockScope::AdminLogin, &key)
  {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        format!("输错次数太多，请 {minutes} 分钟后再试"),
      )
      .into(),
    );
  }
  let ctx = resolve_rp_context(peer.ip(), &headers)?;
  let webauthn = ctx.webauthn()?;
  let (options, auth_state) =
    discoverable_login_options_json(&webauthn)?;
  let binding_secret = new_token();
  let source_bucket = login_source_bucket(peer.ip(), &headers);
  let challenge_id = insert_login_challenge(PendingLoginChallenge {
    purpose: LoginPurpose::Gate,
    rp_id: ctx.rp_id,
    rp_origin: ctx.rp_origin,
    session_binding: hash_token(&binding_secret),
    source_bucket,
    seq: 0,
    expires_at: Instant::now() + CHALLENGE_TTL,
    state: auth_state,
    next: Some(req.next),
  });
  let cookie = challenge_cookie(&binding_secret, peer.ip(), &headers);
  Ok(with_cookie(
    Json(PasskeyChallengeResponse {
      challenge_id,
      options,
    })
    .into_response(),
    cookie,
  ))
}

/// `POST /gate/auth/passkey/finish`：站点门禁与 OIDC 登录页 Passkey 登录完成。
pub async fn gate_login_finish(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<LoginFinishRequest>,
) -> Result<Response, AppError> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let clear = expired_challenge_cookie(peer.ip(), &headers);
  let key = login::client_key(peer.ip(), &headers);
  if let Some(minutes) = lockout::locked(LockScope::AdminLogin, &key)
  {
    return Ok(with_cookie(
      AppError(ApiError::new(
        ErrorCode::Unauthorized,
        format!("输错次数太多，请 {minutes} 分钟后再试"),
      ))
      .into_response(),
      clear,
    ));
  }
  let ctx = match resolve_rp_context(peer.ip(), &headers) {
    Ok(ctx) => ctx,
    Err(err) => {
      return Ok(with_cookie(AppError(err).into_response(), clear));
    }
  };
  let Some(binding_raw) = challenge_cookie_value(&headers) else {
    return Ok(challenge_stale_response(Some(clear)));
  };
  let Some(entry) = take_login_challenge(&req.challenge_id) else {
    return Ok(challenge_stale_response(Some(clear)));
  };
  if entry.purpose != LoginPurpose::Gate
    || entry.rp_id != ctx.rp_id
    || entry.rp_origin != ctx.rp_origin
  {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  }
  if entry.session_binding != hash_token(binding_raw) {
    return Ok(challenge_stale_response(None));
  }
  let Some(next) = entry.next else {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  if !crate::sso_users::valid_next(&next) {
    return Ok(with_cookie(
      AppError(ApiError::invalid("登录跳转地址无效")).into_response(),
      clear,
    ));
  }
  let webauthn = ctx.webauthn()?;
  let verified = match verify_discoverable_assertion(
    &s.db,
    &webauthn,
    &ctx.rp_id,
    entry.state,
    &req.credential,
    true,
  )
  .await
  {
    Ok(v) => v,
    Err(fail) => {
      return Ok(
        login_fail_response(&s, peer.ip(), &headers, &key, fail)
          .await,
      );
    }
  };
  let src = login::source(peer.ip(), &headers);
  let secure = login::secure_attr(peer.ip(), &headers);
  let committed = match commit_verified_login(
    &s.db,
    verified,
    true,
    src.clone(),
    secure,
  )
  .await?
  {
    Ok(committed) => committed,
    Err(fail) => {
      return Ok(
        login_fail_response(&s, peer.ip(), &headers, &key, fail)
          .await,
      );
    }
  };
  lockout::clear(LockScope::AdminLogin, &key);
  let mut resp = Json(json!({ "redirect": next })).into_response();
  resp.headers_mut().insert(
    header::REFERRER_POLICY,
    HeaderValue::from_static("no-referrer"),
  );
  match committed {
    CommittedSession::Admin { username, cookie } => {
      crate::sessions::notify_new(&s, &key, &headers).await;
      crate::audit::login_event(&s, "login", &username, src).await;
      let clear_sso =
        crate::sso_users::expired_sso_cookie(peer.ip(), &headers);
      resp = with_cookie(resp, cookie);
      resp = with_cookie(resp, clear_sso);
    }
    CommittedSession::SsoUser { username, cookie } => {
      crate::audit::login_event(&s, "login", &username, src).await;
      resp = with_cookie(resp, cookie);
    }
  }
  Ok(with_cookie(resp, clear))
}
