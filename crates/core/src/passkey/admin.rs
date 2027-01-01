//! 管理员自身通行密钥管理与普通门禁账号通行密钥管理接口。

use std::{
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{ConnectInfo, Path, State},
  http::{HeaderMap, Method},
};
use rusqlite::params;
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{
    PasskeyChallengeResponse, PasskeyDeleteRequest,
    PasskeyDeleteResult, PasskeyRegisterBeginRequest,
    PasskeyRenameRequest, PasskeyView, Perm,
  },
};

use crate::{
  api::{ApiResult, AppError},
  auth::{Auth, hash_token, require_same_origin},
  db::{self, now_ms, sql_err},
  lockout::{self, LockScope},
  login,
  state::AppState,
};

use super::{
  ADMIN_OWNER_KEY, ADMIN_UID_SETTING, CHALLENGE_TTL,
  MAX_PASSKEYS_PER_OWNER, OwnerKind, PendingRegisterChallenge,
  RegisterFinishRequest, RegisterPurpose, clean_name,
  count_for_owner_on, delete_passkey_on, ensure_admin_uid_on,
  existing_cred_ids_on, insert_register_challenge, list_for_owner_on,
  map_register_err, registration_options_json, rename_passkey_on,
  resolve_rp_context, save_registered_passkey_on,
  take_register_challenge,
};

/// 管理员操作通行密钥前的密码 + TOTP（若已启用）二次验证。
async fn verify_admin_step_up(
  s: &Arc<AppState>,
  auth: &Auth,
  peer: SocketAddr,
  headers: &HeaderMap,
  password: String,
  code: String,
) -> Result<(String, String), AppError> {
  let key = login::client_key(peer.ip(), headers);
  if let Some(minutes) = lockout::locked(LockScope::AdminLogin, &key)
  {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        format!("输错次数太多，{minutes} 分钟后再试"),
      )
      .into(),
    );
  }
  let src = login::source(peer.ip(), headers);
  let Some((username, hash)) = login::admin(&s.db).await? else {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "管理员账号未初始化")
        .into(),
    );
  };
  let pw_ok =
    login::verify_password_async(password, hash.clone()).await?;
  if !pw_ok {
    lockout::record_and_notify(
      s,
      LockScope::AdminLogin,
      &key,
      Some("通行密钥"),
    )
    .await;
    crate::audit::login_event(s, "login_failed", &auth.name, src)
      .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Err(
      ApiError::new(ErrorCode::Forbidden, "密码或验证码不对").into(),
    );
  }
  let result = s
    .db
    .call_credentials(move |c, cred_key| {
      let tx = c.transaction().map_err(sql_err)?;
      let still_same: bool = tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM admin WHERE id = 1 AND password_hash = ?1)",
          [&hash],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      if !still_same {
        return Ok(None);
      }
      let enabled: bool = tx
        .query_row(
          "SELECT totp_secret IS NOT NULL FROM admin WHERE id = 1",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let recovery = if enabled {
        let Some(rec) = crate::totp::verify(&tx, cred_key, &code)?
        else {
          return Ok(None);
        };
        rec
      } else {
        false
      };
      tx.commit().map_err(sql_err)?;
      Ok(Some(recovery))
    })
    .await?;
  let Some(recovery) = result else {
    lockout::record_and_notify(
      s,
      LockScope::AdminLogin,
      &key,
      Some("通行密钥"),
    )
    .await;
    crate::audit::login_event(s, "login_failed", &auth.name, src)
      .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Err(
      ApiError::new(ErrorCode::Forbidden, "密码或验证码不对").into(),
    );
  };
  lockout::clear(LockScope::AdminLogin, &key);
  if recovery {
    crate::totp::used(s, &auth.name, src).await;
  }
  Ok((username, key))
}

pub async fn admin_list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<PasskeyView>> {
  login::require_human(&auth)?;
  let rows = s
    .db
    .call(|c| list_for_owner_on(c, OwnerKind::Admin, ADMIN_OWNER_KEY))
    .await?;
  Ok(Json(rows))
}

pub async fn admin_register_begin(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<PasskeyRegisterBeginRequest>,
) -> ApiResult<PasskeyChallengeResponse> {
  login::require_human(&auth)?;
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let name = clean_name(&req.name)?;
  let Some(session_hash) =
    login::cookie_value(&headers).map(hash_token)
  else {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "需要页面登录").into(),
    );
  };
  let ctx = resolve_rp_context(peer.ip(), &headers)?;
  let webauthn = ctx.webauthn()?;
  let (username, _) = verify_admin_step_up(
    &s,
    &auth,
    peer,
    &headers,
    req.password,
    req.code,
  )
  .await?;
  let (user_uuid, exclude) = s
    .db
    .call(|c| {
      let count =
        count_for_owner_on(c, OwnerKind::Admin, ADMIN_OWNER_KEY)?;
      if count as usize >= MAX_PASSKEYS_PER_OWNER {
        return Err(ApiError::invalid(format!(
          "每个账号最多注册 {MAX_PASSKEYS_PER_OWNER} 把通行密钥"
        )));
      }
      let uid = ensure_admin_uid_on(c)?;
      let ids =
        existing_cred_ids_on(c, OwnerKind::Admin, ADMIN_OWNER_KEY)?;
      Ok((uid, ids))
    })
    .await?;
  let (options, reg_state) = registration_options_json(
    &webauthn, user_uuid, &username, &username, exclude,
  )?;
  let challenge_id =
    insert_register_challenge(PendingRegisterChallenge {
      purpose: RegisterPurpose::Admin,
      rp_id: ctx.rp_id,
      rp_origin: ctx.rp_origin,
      session_binding: session_hash,
      seq: 0,
      expires_at: Instant::now() + CHALLENGE_TTL,
      state: reg_state,
      owner_kind: OwnerKind::Admin,
      owner_key: ADMIN_OWNER_KEY.into(),
      user_uuid,
      name,
    });
  Ok(Json(PasskeyChallengeResponse {
    challenge_id,
    options,
  }))
}

pub async fn admin_register_finish(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<RegisterFinishRequest>,
) -> ApiResult<PasskeyView> {
  login::require_human(&auth)?;
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let Some(session_hash) =
    login::cookie_value(&headers).map(hash_token)
  else {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "需要页面登录").into(),
    );
  };
  let ctx = resolve_rp_context(peer.ip(), &headers)?;
  let entry =
    take_register_challenge(&req.challenge_id).ok_or_else(|| {
      ApiError::invalid("通行密钥注册挑战已过期或已使用，请重试")
    })?;
  if entry.purpose != RegisterPurpose::Admin
    || entry.session_binding != session_hash
    || entry.rp_id != ctx.rp_id
    || entry.rp_origin != ctx.rp_origin
  {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "通行密钥注册上下文不匹配")
        .into(),
    );
  }
  let webauthn = ctx.webauthn()?;
  let passkey = webauthn
    .finish_passkey_registration(&req.credential, &entry.state)
    .map_err(map_register_err)?;
  let rp_id = ctx.rp_id;
  let saved_name = entry.name.clone();
  let owner_kind = entry.owner_kind;
  let owner_key = entry.owner_key;
  let user_uuid = entry.user_uuid;
  let name = entry.name;
  let view = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let now = now_ms();
      let session_alive: bool = tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM sessions WHERE hash = ?1 AND expires_at > ?2)",
          params![session_hash, now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      if !session_alive {
        return Err(ApiError::new(
          ErrorCode::Unauthorized,
          "登录会话已失效，请重新登录",
        ));
      }
      let admin_exists: bool = tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM admin WHERE id = 1)",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let admin_uid = db::setting(&tx, ADMIN_UID_SETTING)?;
      let expected_uid = user_uuid.to_string();
      if !admin_exists
        || admin_uid.as_deref() != Some(expected_uid.as_str())
      {
        return Err(ApiError::new(
          ErrorCode::Unauthorized,
          "管理员状态已变更，请重新登录后再试",
        ));
      }
      let view = save_registered_passkey_on(
        &tx,
        owner_kind,
        &owner_key,
        user_uuid,
        &saved_name,
        &rp_id,
        &passkey,
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(view)
    })
    .await?;
  let src = login::source(peer.ip(), &headers);
  let key = login::client_key(peer.ip(), &headers);
  crate::audit::login_event(&s, "passkey_register", &auth.name, src)
    .await;
  crate::security_receipt::send(
    &s,
    &auth.name,
    &key,
    format!("添加通行密钥：{name}"),
  )
  .await;
  Ok(Json(view))
}

pub async fn admin_rename(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Path(id): Path<String>,
  Json(req): Json<PasskeyRenameRequest>,
) -> ApiResult<PasskeyView> {
  login::require_human(&auth)?;
  require_same_origin(&Method::PUT, Some(peer.ip()), &headers)?;
  let name = clean_name(&req.name)?;
  let view = s
    .db
    .call(move |c| {
      rename_passkey_on(
        c,
        OwnerKind::Admin,
        ADMIN_OWNER_KEY,
        &id,
        &name,
      )
    })
    .await?;
  Ok(Json(view))
}

pub async fn admin_delete(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Path(id): Path<String>,
  Json(req): Json<PasskeyDeleteRequest>,
) -> ApiResult<PasskeyDeleteResult> {
  login::require_human(&auth)?;
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let (_, key) = verify_admin_step_up(
    &s,
    &auth,
    peer,
    &headers,
    req.password,
    req.code,
  )
  .await?;
  let deleted = s
    .db
    .call(move |c| {
      delete_passkey_on(c, OwnerKind::Admin, ADMIN_OWNER_KEY, &id)
    })
    .await?;
  crate::audit::login_event(
    &s,
    "passkey_delete",
    &auth.name,
    login::source(peer.ip(), &headers),
  )
  .await;
  crate::security_receipt::send(
    &s,
    &auth.name,
    &key,
    format!("删除通行密钥：{}", deleted.name),
  )
  .await;
  Ok(Json(deleted))
}

pub async fn sso_user_admin_list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
) -> ApiResult<Vec<PasskeyView>> {
  auth.require(Perm::Read)?;
  let username = crate::sso_users::validate_username(&raw_username)?;
  let rows = s
    .db
    .call(move |c| {
      let Some((user, _)) =
        crate::sso_users::get_user_with_hash(c, &username)?
      else {
        return Err(ApiError::not_found(format!(
          "登录账号 {username} 不存在"
        )));
      };
      list_for_owner_on(c, OwnerKind::SsoUser, &user.sub)
    })
    .await?;
  Ok(Json(rows))
}

pub async fn sso_user_admin_delete(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Path((raw_username, id)): Path<(String, String)>,
) -> ApiResult<PasskeyDeleteResult> {
  auth.require(Perm::Admin)?;
  let username = crate::sso_users::validate_username(&raw_username)?;
  let u = username.clone();
  let deleted = s
    .db
    .call(move |c| {
      let Some((user, _)) =
        crate::sso_users::get_user_with_hash(c, &u)?
      else {
        return Err(ApiError::not_found(format!(
          "登录账号 {u} 不存在"
        )));
      };
      delete_passkey_on(c, OwnerKind::SsoUser, &user.sub, &id)
    })
    .await?;
  crate::audit::login_event(
    &s,
    "passkey_delete",
    &format!("{}:{username}", auth.name),
    login::source(peer.ip(), &headers),
  )
  .await;
  Ok(Json(deleted))
}
