//! 普通门禁账号的通行密钥自助管理页与同源 WebAuthn 脚本（`/gate/passkeys*`）。
//!
//! 严格与控制面 `/api/*` 隔离：仅接受普通账号的 `wharf_sso_session` Cookie，
//! 不读取管理员令牌，管理员访问 `/gate/passkeys` 时自动跳往 `/account`。

use std::{
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{ConnectInfo, Path, State},
  http::{HeaderMap, HeaderValue, Method, StatusCode, header},
  response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, params};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{
    PasskeyChallengeResponse, PasskeyDeleteRequest,
    PasskeyDeleteResult, PasskeyRegisterBeginRequest,
    PasskeyRenameRequest, PasskeyView,
  },
};

use crate::{
  api::{ApiResult, AppError},
  auth::{hash_token, require_same_origin},
  db::{now_ms, sql_err},
  gate::{
    passes::{escape_html, html_page},
    response, rt_key,
  },
  lockout::{self, LockScope},
  login,
  sso_users::{GateActor, SsoUserRecord},
  state::AppState,
};

use super::{
  CHALLENGE_TTL, MAX_PASSKEYS_PER_OWNER, OwnerKind,
  PendingRegisterChallenge, RegisterFinishRequest, RegisterPurpose,
  clean_name, count_for_owner_on, delete_passkey_on,
  existing_cred_ids_on, insert_register_challenge, list_for_owner_on,
  map_register_err, registration_options_json, rename_passkey_on,
  resolve_rp_context, save_registered_passkey_on, sso_user_uid,
  take_register_challenge,
};

pub(crate) const GATE_SCRIPT_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'";

async fn require_sso_user(
  s: &AppState,
  headers: &HeaderMap,
) -> Result<(SsoUserRecord, String), AppError> {
  let Some(raw) = crate::sso_users::cookie_value(headers) else {
    return Err(
      ApiError::new(ErrorCode::Unauthorized, "请先登录普通门禁账号")
        .into(),
    );
  };
  let hash = hash_token(raw);
  let Some(GateActor::SsoUser { user, session_hash }) =
    crate::sso_users::browser_actor(s, headers).await?
  else {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        "登录会话已失效，请重新登录",
      )
      .into(),
    );
  };
  if session_hash != hash || !user.enabled {
    return Err(
      ApiError::new(
        ErrorCode::Unauthorized,
        "登录会话已失效，请重新登录",
      )
      .into(),
    );
  }
  Ok((user, session_hash))
}

async fn verify_sso_user_step_up(
  s: &Arc<AppState>,
  user: &SsoUserRecord,
  peer: SocketAddr,
  headers: &HeaderMap,
  password: String,
  code: String,
) -> Result<(), AppError> {
  let key = login::client_key(peer.ip(), headers);
  if let Some(minutes) = lockout::locked(LockScope::AdminLogin, &key)
  {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        format!("输错次数太多，请 {minutes} 分钟后再试"),
      )
      .into(),
    );
  }
  let src = login::source(peer.ip(), headers);
  let u = user.username.clone();
  let hash = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT password_hash FROM sso_users WHERE username = ?1 AND enabled = 1",
        [u],
        |r| r.get::<_, String>(0),
      )
      .optional()
      .map_err(sql_err)
    })
    .await?;
  let Some(hash) = hash else {
    return Err(
      ApiError::new(ErrorCode::Unauthorized, "账号不可用").into(),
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
    crate::audit::login_event(s, "login_failed", &user.username, src)
      .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Err(
      ApiError::new(ErrorCode::Forbidden, "密码或验证码不对").into(),
    );
  }
  let u = user.username.clone();
  let verified = s
    .db
    .call_credentials(move |c, cred_key| {
      let tx = c.transaction().map_err(sql_err)?;
      let row: Option<(String, Option<String>)> = tx
        .query_row(
          "SELECT password_hash, totp_secret FROM sso_users WHERE username = ?1 AND enabled = 1",
          [&u],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
      let Some((cur_hash, totp_secret)) = row else {
        return Ok(false);
      };
      if cur_hash != hash {
        return Ok(false);
      }
      if totp_secret.is_some()
        && !crate::sso_users::verify_user_totp(
          &tx, cred_key, &u, &code,
        )?
      {
        return Ok(false);
      }
      tx.commit().map_err(sql_err)?;
      Ok(true)
    })
    .await?;
  if !verified {
    lockout::record_and_notify(
      s,
      LockScope::AdminLogin,
      &key,
      Some("通行密钥"),
    )
    .await;
    crate::audit::login_event(s, "login_failed", &user.username, src)
      .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Err(
      ApiError::new(ErrorCode::Forbidden, "密码或验证码不对").into(),
    );
  }
  lockout::clear(LockScope::AdminLogin, &key);
  Ok(())
}

/// `GET /gate/passkeys`：普通门禁账号自助管理通行密钥的 HTML 页。
pub async fn page_get(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let Some(actor) =
    crate::sso_users::browser_actor(&s, &headers).await?
  else {
    return Ok(response(
      302,
      Some(&crate::sso_users::auth_path("/gate/passkeys")),
      "",
      &[],
    ));
  };
  let GateActor::SsoUser { user, .. } = actor else {
    return Ok(response(302, Some("/account"), "", &[]));
  };
  let csrf = crate::sso_users::csrf_token(&rt_key(&s.db).await?);
  let user_esc = escape_html(&user.username);
  let csrf_esc = escape_html(&csrf);
  let totp_flag = if user.totp_enabled { "1" } else { "0" };
  let inner = format!(
    "<p>当前账号：<strong>{user_esc}</strong></p>\
<div id=\"pk-manage-root\" data-totp=\"{totp_flag}\">\
  <p id=\"pk-err\" class=\"err\" hidden></p>\
  <div id=\"pk-list\" style=\"margin-bottom:14px;\"></div>\
  <div id=\"pk-add-box\" hidden style=\"margin-bottom:14px;\">\
    <button type=\"button\" id=\"pk-add-toggle\">添加通行密钥</button>\
    <form id=\"pk-add-form\" hidden style=\"margin-top:12px;\">\
      <input type=\"text\" id=\"pk-add-name\" placeholder=\"名称\" maxlength=\"64\" required>\
      <input type=\"password\" id=\"pk-add-pw\" autocomplete=\"current-password\" placeholder=\"登录密码\" required>\
      <input type=\"text\" id=\"pk-add-code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"6 位验证码\" hidden>\
      <button type=\"submit\" id=\"pk-add-submit\">验证并注册</button>\
    </form>\
  </div>\
  <form id=\"pk-del-form\" hidden style=\"margin-bottom:14px;\">\
    <p id=\"pk-del-title\" style=\"margin-bottom:8px;\"></p>\
    <input type=\"password\" id=\"pk-del-pw\" autocomplete=\"current-password\" placeholder=\"登录密码\" required>\
    <input type=\"text\" id=\"pk-del-code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"6 位验证码\" hidden>\
    <div style=\"display:flex;gap:8px;\">\
      <button type=\"button\" id=\"pk-del-cancel\" style=\"background:#fff;color:#111827;border:1px solid #d1d5db;\">取消</button>\
      <button type=\"submit\" id=\"pk-del-submit\" style=\"background:#b91c1c;\">确认删除</button>\
    </div>\
  </form>\
</div>\
<form method=\"post\" action=\"/gate/auth/logout\" style=\"margin-top:12px;\">\
  <input type=\"hidden\" name=\"csrf\" value=\"{csrf_esc}\">\
  <button type=\"submit\" style=\"background:#fff;color:#374151;border:1px solid #d1d5db;\">退出登录</button>\
</form>\
<script src=\"/gate/passkeys/webauthn.js\" defer></script>"
  );
  let mut r = html_page(200, "通行密钥", &inner);
  r.headers_mut().insert(
    header::HeaderName::from_static("content-security-policy"),
    HeaderValue::from_static(GATE_SCRIPT_CSP),
  );
  Ok(r)
}

/// `GET /gate/passkeys/webauthn.js`：供 `/gate/auth` 与 `/gate/passkeys` 使用的同源脚本。
pub async fn script_get() -> Response {
  let mut r = (StatusCode::OK, WEBAUTHN_JS).into_response();
  let h = r.headers_mut();
  h.insert(
    header::CONTENT_TYPE,
    HeaderValue::from_static("application/javascript; charset=utf-8"),
  );
  h.insert(
    header::CACHE_CONTROL,
    HeaderValue::from_static("no-store"),
  );
  h.insert(
    header::X_CONTENT_TYPE_OPTIONS,
    HeaderValue::from_static("nosniff"),
  );
  r
}

pub async fn user_list(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let (user, _) = require_sso_user(&s, &headers).await?;
  let rows = s
    .db
    .call(move |c| {
      list_for_owner_on(c, OwnerKind::SsoUser, &user.sub)
    })
    .await?;
  let mut r = Json(rows).into_response();
  r.headers_mut().insert(
    header::CACHE_CONTROL,
    HeaderValue::from_static("no-store, private"),
  );
  Ok(r)
}

pub async fn user_register_begin(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<PasskeyRegisterBeginRequest>,
) -> ApiResult<PasskeyChallengeResponse> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let (user, session_hash) = require_sso_user(&s, &headers).await?;
  let name = clean_name(&req.name)?;
  let ctx = resolve_rp_context(peer.ip(), &headers)?;
  let webauthn = ctx.webauthn()?;
  verify_sso_user_step_up(
    &s,
    &user,
    peer,
    &headers,
    req.password,
    req.code,
  )
  .await?;
  let sub = user.sub.clone();
  let exclude = s
    .db
    .call(move |c| {
      let count = count_for_owner_on(c, OwnerKind::SsoUser, &sub)?;
      if count as usize >= MAX_PASSKEYS_PER_OWNER {
        return Err(ApiError::invalid(format!(
          "每个账号最多注册 {MAX_PASSKEYS_PER_OWNER} 把通行密钥"
        )));
      }
      existing_cred_ids_on(c, OwnerKind::SsoUser, &sub)
    })
    .await?;
  let user_uuid = sso_user_uid(&user.sub);
  let display = if user.display_name.is_empty() {
    user.username.as_str()
  } else {
    user.display_name.as_str()
  };
  let (options, reg_state) = registration_options_json(
    &webauthn,
    user_uuid,
    &user.username,
    display,
    exclude,
  )?;
  let challenge_id =
    insert_register_challenge(PendingRegisterChallenge {
      purpose: RegisterPurpose::SsoUser,
      rp_id: ctx.rp_id,
      rp_origin: ctx.rp_origin,
      session_binding: session_hash,
      seq: 0,
      expires_at: Instant::now() + CHALLENGE_TTL,
      state: reg_state,
      owner_kind: OwnerKind::SsoUser,
      owner_key: user.sub,
      user_uuid,
      name,
    });
  Ok(Json(PasskeyChallengeResponse {
    challenge_id,
    options,
  }))
}

pub async fn user_register_finish(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<RegisterFinishRequest>,
) -> ApiResult<PasskeyView> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let (user, session_hash) = require_sso_user(&s, &headers).await?;
  let ctx = resolve_rp_context(peer.ip(), &headers)?;
  let entry =
    take_register_challenge(&req.challenge_id).ok_or_else(|| {
      ApiError::invalid("通行密钥注册挑战已过期或已使用，请重试")
    })?;
  if entry.purpose != RegisterPurpose::SsoUser
    || entry.session_binding != session_hash
    || entry.rp_id != ctx.rp_id
    || entry.rp_origin != ctx.rp_origin
  {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "通行密钥注册上下文不匹配")
        .into(),
    );
  }
  if entry.owner_kind != OwnerKind::SsoUser
    || entry.owner_key != user.sub
  {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "通行密钥归属不匹配")
        .into(),
    );
  }
  let webauthn = ctx.webauthn()?;
  let passkey = webauthn
    .finish_passkey_registration(&req.credential, &entry.state)
    .map_err(map_register_err)?;
  let rp_id = ctx.rp_id;
  let owner_kind = entry.owner_kind;
  let owner_key = entry.owner_key;
  let user_uuid = entry.user_uuid;
  let name = entry.name;
  let username = user.username.clone();
  let view = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let now = now_ms();
      let session_alive: bool = tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM sso_user_sessions WHERE hash = ?1 AND username = ?2 AND expires_at > ?3)",
          params![session_hash, username, now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      if !session_alive {
        return Err(ApiError::new(
          ErrorCode::Unauthorized,
          "登录会话已失效，请重新登录",
        ));
      }
      let user_enabled: bool = tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM sso_users WHERE sub = ?1 AND username = ?2 AND enabled = 1)",
          params![&owner_key, &username],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      if !user_enabled {
        return Err(ApiError::new(
          ErrorCode::Unauthorized,
          "账号不可用",
        ));
      }
      let view = save_registered_passkey_on(
        &tx,
        owner_kind,
        &owner_key,
        user_uuid,
        &name,
        &rp_id,
        &passkey,
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(view)
    })
    .await?;
  crate::audit::login_event(
    &s,
    "passkey_register",
    &user.username,
    login::source(peer.ip(), &headers),
  )
  .await;
  Ok(Json(view))
}

pub async fn user_rename(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Path(id): Path<String>,
  Json(req): Json<PasskeyRenameRequest>,
) -> ApiResult<PasskeyView> {
  require_same_origin(&Method::PUT, Some(peer.ip()), &headers)?;
  let (user, _) = require_sso_user(&s, &headers).await?;
  let name = clean_name(&req.name)?;
  let view = s
    .db
    .call(move |c| {
      rename_passkey_on(c, OwnerKind::SsoUser, &user.sub, &id, &name)
    })
    .await?;
  Ok(Json(view))
}

pub async fn user_delete(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Path(id): Path<String>,
  Json(req): Json<PasskeyDeleteRequest>,
) -> ApiResult<PasskeyDeleteResult> {
  require_same_origin(&Method::POST, Some(peer.ip()), &headers)?;
  let (user, _) = require_sso_user(&s, &headers).await?;
  verify_sso_user_step_up(
    &s,
    &user,
    peer,
    &headers,
    req.password,
    req.code,
  )
  .await?;
  let sub = user.sub.clone();
  let deleted = s
    .db
    .call(move |c| {
      delete_passkey_on(c, OwnerKind::SsoUser, &sub, &id)
    })
    .await?;
  crate::audit::login_event(
    &s,
    "passkey_delete",
    &user.username,
    login::source(peer.ip(), &headers),
  )
  .await;
  Ok(Json(deleted))
}

const WEBAUTHN_JS: &str = include_str!("webauthn.js");
