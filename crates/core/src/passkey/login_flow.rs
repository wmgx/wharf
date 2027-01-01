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
  db::{Db, now_ms, sql_err},
  lockout::{self, LockScope},
  login,
  state::AppState,
};

use super::{
  CHALLENGE_TTL, ChallengePurpose, ChallengeState,
  GateLoginBeginRequest, LoginFinishRequest, OwnerKind,
  PendingChallenge, challenge_cookie, challenge_cookie_value,
  discoverable_login_options_json, expired_challenge_cookie,
  insert_challenge, resolve_rp_context, take_challenge, with_cookie,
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

enum VerifiedActor {
  Admin { username: String },
  SsoUser { username: String },
}

enum AuthFail {
  Generic { actor: String },
  CounterAnomaly { actor: String },
}

async fn verify_discoverable_assertion(
  db: &Db,
  webauthn: &Webauthn,
  rp_id: &str,
  auth_state: DiscoverableAuthentication,
  credential: &PublicKeyCredential,
  allow_sso_user: bool,
) -> Result<VerifiedActor, AuthFail> {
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
  let resolved = match row.owner_kind {
    OwnerKind::Admin => {
      let Some((username, _)) = login::admin(db).await.ok().flatten()
      else {
        return Err(unknown());
      };
      VerifiedActor::Admin { username }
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
      VerifiedActor::SsoUser {
        username: user.username,
      }
    }
  };
  let actor_name = match &resolved {
    VerifiedActor::Admin { username }
    | VerifiedActor::SsoUser { username } => username.clone(),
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
  let _ = passkey.update_credential(&auth_res);
  let Ok(updated_json) = serde_json::to_string(&passkey) else {
    return Err(AuthFail::Generic { actor: actor_name });
  };
  let new_count = i64::from(auth_res.counter());
  let old_count = row.sign_count;
  let pk_id = row.id;
  let now = now_ms();
  let saved = db
    .call(move |c| {
      if old_count > 0 || new_count > 0 {
        let n = c
          .execute(
            "UPDATE passkeys SET credential_json = ?1, sign_count = ?2, last_used_at = ?3
             WHERE id = ?4 AND sign_count = ?5",
            params![updated_json, new_count, now, pk_id, old_count],
          )
          .map_err(sql_err)?;
        Ok(n == 1)
      } else {
        c.execute(
          "UPDATE passkeys SET credential_json = ?1, last_used_at = ?2 WHERE id = ?3",
          params![updated_json, now, pk_id],
        )
        .map_err(sql_err)?;
        Ok(true)
      }
    })
    .await
    .unwrap_or(false);
  if !saved {
    return Err(AuthFail::CounterAnomaly { actor: actor_name });
  }
  Ok(resolved)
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
  let challenge_id = insert_challenge(PendingChallenge {
    purpose: ChallengePurpose::AdminLogin,
    rp_id: ctx.rp_id,
    rp_origin: ctx.rp_origin,
    session_binding: hash_token(&binding_secret),
    expires_at: Instant::now() + CHALLENGE_TTL,
    state: ChallengeState::Login {
      state: auth_state,
      next: None,
    },
  })?;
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
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  let Some(entry) = take_challenge(&req.challenge_id) else {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  if entry.purpose != ChallengePurpose::AdminLogin
    || entry.session_binding != hash_token(binding_raw)
    || entry.rp_id != ctx.rp_id
    || entry.rp_origin != ctx.rp_origin
  {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  }
  let ChallengeState::Login {
    state: auth_state, ..
  } = entry.state
  else {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  let webauthn = ctx.webauthn()?;
  let verified = match verify_discoverable_assertion(
    &s.db,
    &webauthn,
    &ctx.rp_id,
    auth_state,
    &req.credential,
    false,
  )
  .await
  {
    Ok(actor) => actor,
    Err(fail) => {
      return Ok(
        login_fail_response(&s, peer.ip(), &headers, &key, fail)
          .await,
      );
    }
  };
  let VerifiedActor::Admin { username } = verified else {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  let src = login::source(peer.ip(), &headers);
  lockout::clear(LockScope::AdminLogin, &key);
  crate::sessions::notify_new(&s, &key, &headers).await;
  crate::audit::login_event(&s, "login", &username, src.clone())
    .await;
  let resp =
    login::start_session(&s, peer.ip(), &headers, username, src)
      .await?;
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
  let challenge_id = insert_challenge(PendingChallenge {
    purpose: ChallengePurpose::GateLogin,
    rp_id: ctx.rp_id,
    rp_origin: ctx.rp_origin,
    session_binding: hash_token(&binding_secret),
    expires_at: Instant::now() + CHALLENGE_TTL,
    state: ChallengeState::Login {
      state: auth_state,
      next: Some(req.next),
    },
  })?;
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
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  let Some(entry) = take_challenge(&req.challenge_id) else {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  };
  if entry.purpose != ChallengePurpose::GateLogin
    || entry.session_binding != hash_token(binding_raw)
    || entry.rp_id != ctx.rp_id
    || entry.rp_origin != ctx.rp_origin
  {
    return Ok(unknown_fail(&s, peer.ip(), &headers, &key).await);
  }
  let ChallengeState::Login {
    state: auth_state,
    next: Some(next),
  } = entry.state
  else {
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
    auth_state,
    &req.credential,
    true,
  )
  .await
  {
    Ok(actor) => actor,
    Err(fail) => {
      return Ok(
        login_fail_response(&s, peer.ip(), &headers, &key, fail)
          .await,
      );
    }
  };
  let src = login::source(peer.ip(), &headers);
  lockout::clear(LockScope::AdminLogin, &key);
  let mut resp = Json(json!({ "redirect": next })).into_response();
  resp.headers_mut().insert(
    header::REFERRER_POLICY,
    HeaderValue::from_static("no-referrer"),
  );
  match verified {
    VerifiedActor::Admin { username } => {
      crate::sessions::notify_new(&s, &key, &headers).await;
      crate::audit::login_event(&s, "login", &username, src.clone())
        .await;
      let admin_cookie =
        login::create_session_cookie(&s, peer.ip(), &headers, src)
          .await?;
      let clear_sso =
        crate::sso_users::expired_sso_cookie(peer.ip(), &headers);
      resp = with_cookie(resp, admin_cookie);
      resp = with_cookie(resp, clear_sso);
    }
    VerifiedActor::SsoUser { username } => {
      crate::audit::login_event(&s, "login", &username, src.clone())
        .await;
      let sso_cookie = crate::sso_users::create_sso_session(
        &s,
        username,
        peer.ip(),
        &headers,
        src,
      )
      .await?;
      resp = with_cookie(resp, sso_cookie);
    }
  }
  Ok(with_cookie(resp, clear))
}
