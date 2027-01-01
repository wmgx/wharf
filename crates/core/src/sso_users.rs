//! 普通登录账号（仅用于门禁 / OIDC 登录，零控制面后台权限）。
//!
//! 会话与 Cookie（`wharf_sso_session`）与管理员的 `wharf_session` 物理隔离：
//! 控制面后台和所有 `/api/*` 鉴权中间件从不读取 `wharf_sso_session`。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::{IpAddr, SocketAddr},
  sync::{Arc, LazyLock, Mutex},
  time::{Duration, Instant},
};

use axum::{
  Form, Json,
  extract::{ConnectInfo, Path, Query, State},
  http::{HeaderMap, header},
  response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use sha2::Sha256;
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{
    Perm, SsoUserCreateRequest, SsoUserRevokeResult,
    SsoUserTotpConfirmRequest, SsoUserTotpSetup,
    SsoUserUpdateRequest, SsoUserView,
  },
};

use crate::{
  api::{ApiResult, AppError},
  auth::{Auth, hash_token, new_token},
  db::{self, Db, now_ms, sql_err},
  gate::{
    passes::{escape_html, html_page},
    response, revocations, rt_key,
    step_up::SessionInfo,
  },
  lockout::{self, LockScope},
  login,
  state::AppState,
};

pub(crate) const COOKIE: &str = "wharf_sso_session";
const SESSION_TTL: Duration = Duration::from_secs(7 * 86_400);
const CSRF_CONTEXT: &[u8] = b"wharf-sso-auth-csrf-v1:";
const PENDING_CONTEXT: &[u8] = b"wharf-sso-auth-pending-v1:";
const CSRF_TTL_SECS: i64 = 1800;
const PENDING_TTL_SECS: i64 = 180;
const TOTP_SETUP_TTL: Duration = Duration::from_secs(600);
const MAX_ALLOWED_ITEMS: usize = 100;
const RESERVED_USERNAMES: &[&str] =
  &["new", "login", "logout", "sessions", "totp", "revoke"];

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE sso_users (
  username TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  email TEXT,
  sub TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1,
  allowed_oidc_clients TEXT NOT NULL DEFAULT '[]',
  allowed_routes TEXT NOT NULL DEFAULT '[]',
  totp_secret TEXT,
  totp_last_step INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE sso_user_sessions (
  hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  last_seen_at INTEGER,
  step_up_at INTEGER
);
CREATE INDEX sso_user_sessions_user ON sso_user_sessions (username);
ALTER TABLE oidc_refresh_tokens ADD COLUMN user_sub TEXT;
"#;

struct PendingUserTotp {
  secret: String,
  expires: Instant,
}

static PENDING_TOTP: LazyLock<
  Mutex<BTreeMap<String, PendingUserTotp>>,
> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

#[derive(Debug, Clone)]
pub(crate) struct SsoUserRecord {
  pub username: String,
  pub display_name: String,
  pub email: Option<String>,
  pub sub: String,
  pub enabled: bool,
  pub allowed_oidc_clients: Vec<String>,
  pub allowed_routes: Vec<String>,
  pub totp_enabled: bool,
  pub created_at: i64,
  pub updated_at: i64,
}

impl SsoUserRecord {
  pub(crate) fn allows_oidc(&self, client_id: &str) -> bool {
    let target = client_id.trim().to_ascii_lowercase();
    self
      .allowed_oidc_clients
      .iter()
      .any(|item| item.eq_ignore_ascii_case(&target))
  }

  pub(crate) fn allows_route(&self, host: &str) -> bool {
    let target = wharf_api_types::normalize_host(host);
    self
      .allowed_routes
      .iter()
      .any(|item| item.eq_ignore_ascii_case(&target))
  }

  fn to_view(
    &self,
    active_sessions: u32,
    passkey_count: u32,
  ) -> SsoUserView {
    SsoUserView {
      username: self.username.clone(),
      display_name: self.display_name.clone(),
      email: self.email.clone(),
      sub: self.sub.clone(),
      enabled: self.enabled,
      allowed_oidc_clients: self.allowed_oidc_clients.clone(),
      allowed_routes: self.allowed_routes.clone(),
      totp_enabled: self.totp_enabled,
      active_sessions,
      passkey_count,
      created_at: db::to_time(self.created_at),
      updated_at: db::to_time(self.updated_at),
    }
  }
}

#[derive(Debug, Clone)]
pub(crate) enum GateActor {
  Admin {
    username: String,
    session_hash: String,
  },
  SsoUser {
    user: SsoUserRecord,
    session_hash: String,
  },
}

impl GateActor {
  pub(crate) fn username(&self) -> &str {
    match self {
      Self::Admin { username, .. } => username,
      Self::SsoUser { user, .. } => &user.username,
    }
  }

  pub(crate) fn session_hash(&self) -> &str {
    match self {
      Self::Admin { session_hash, .. }
      | Self::SsoUser { session_hash, .. } => session_hash,
    }
  }
}

pub(crate) fn cookie_value(headers: &HeaderMap) -> Option<&str> {
  headers
    .get_all(header::COOKIE)
    .iter()
    .filter_map(|v| v.to_str().ok())
    .flat_map(|v| v.split(';'))
    .find_map(|kv| kv.trim().strip_prefix(&format!("{COOKIE}=")))
    .filter(|v| !v.is_empty())
}

fn parse_string_list(raw: &str) -> Vec<String> {
  serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn map_user_row(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<SsoUserRecord> {
  let clients_raw: String = r.get(6)?;
  let routes_raw: String = r.get(7)?;
  Ok(SsoUserRecord {
    username: r.get(0)?,
    display_name: r.get(2)?,
    email: r.get(3)?,
    sub: r.get(4)?,
    enabled: r.get::<_, i64>(5)? != 0,
    allowed_oidc_clients: parse_string_list(&clients_raw),
    allowed_routes: parse_string_list(&routes_raw),
    totp_enabled: r.get::<_, Option<String>>(8)?.is_some(),
    created_at: r.get(9)?,
    updated_at: r.get(10)?,
  })
}

const SELECT_USER_COLS: &str = "SELECT username, password_hash, display_name, email, sub, enabled, allowed_oidc_clients, allowed_routes, totp_secret, created_at, updated_at FROM sso_users";

pub(crate) fn get_user_with_hash(
  c: &Connection,
  username: &str,
) -> Result<Option<(SsoUserRecord, String)>, ApiError> {
  c.query_row(
    &format!("{SELECT_USER_COLS} WHERE username = ?1"),
    [username],
    |r| Ok((map_user_row(r)?, r.get::<_, String>(1)?)),
  )
  .optional()
  .map_err(sql_err)
}

pub(crate) fn lookup_by_sub(
  c: &Connection,
  sub: &str,
) -> Result<Option<SsoUserRecord>, ApiError> {
  c.query_row(
    &format!("{SELECT_USER_COLS} WHERE sub = ?1"),
    [sub],
    map_user_row,
  )
  .optional()
  .map_err(sql_err)
}

pub(crate) fn lookup_session_basic(
  c: &Connection,
  hash: &str,
  now_millis: i64,
) -> Result<Option<(String, i64)>, ApiError> {
  c.query_row(
    "SELECT u.username, s.expires_at
     FROM sso_user_sessions s
     JOIN sso_users u ON u.username = s.username
     WHERE s.hash = ?1 AND s.expires_at > ?2 AND u.enabled = 1",
    params![hash, now_millis],
    |r| Ok((r.get(0)?, r.get::<_, i64>(1)? / 1000)),
  )
  .optional()
  .map_err(sql_err)
}

pub(crate) fn lookup_session_info(
  c: &Connection,
  hash: &str,
  now_millis: i64,
) -> Result<Option<SessionInfo>, ApiError> {
  c.query_row(
    "SELECT u.username, s.created_at, s.expires_at, s.step_up_at, u.allowed_routes
     FROM sso_user_sessions s
     JOIN sso_users u ON u.username = s.username
     WHERE s.hash = ?1 AND s.expires_at > ?2 AND u.enabled = 1",
    params![hash, now_millis],
    |r| {
      let routes_raw: String = r.get(4)?;
      Ok(SessionInfo {
        username: r.get(0)?,
        created_at_secs: r.get::<_, i64>(1)? / 1000,
        expires_at_secs: r.get::<_, i64>(2)? / 1000,
        step_up_at_secs: r
          .get::<_, Option<i64>>(3)?
          .map(|ms| ms / 1000),
        allowed_routes: Some(parse_string_list(&routes_raw)),
      })
    },
  )
  .optional()
  .map_err(sql_err)
}

pub(crate) fn cleanup_sessions(
  c: &Connection,
  now_millis: i64,
) -> Result<(), ApiError> {
  c.execute(
    "DELETE FROM sso_user_sessions WHERE expires_at <= ?1",
    [now_millis],
  )
  .map_err(sql_err)?;
  Ok(())
}

/// 仅限 `/gate/*` 与 `/oidc/*` 调用：优先识别 `wharf_sso_session`，其次管理员 `wharf_session`。
pub(crate) async fn browser_actor(
  state: &AppState,
  headers: &HeaderMap,
) -> Result<Option<GateActor>, ApiError> {
  if let Some(raw) = cookie_value(headers) {
    let hash = hash_token(raw);
    let track = state
      .core_move
      .background_write("记录普通账号会话活动")
      .is_some();
    let hash_for_db = hash.clone();
    let found = state
      .db
      .call(move |c| {
        let now = now_ms();
        let row: Option<SsoUserRecord> = c
          .query_row(
            "SELECT u.username, u.password_hash, u.display_name, u.email, u.sub, u.enabled, u.allowed_oidc_clients, u.allowed_routes, u.totp_secret, u.created_at, u.updated_at
             FROM sso_user_sessions s
             JOIN sso_users u ON u.username = s.username
             WHERE s.hash = ?1 AND s.expires_at > ?2 AND u.enabled = 1",
            params![hash_for_db, now],
            map_user_row,
          )
          .optional()
          .map_err(sql_err)?;
        if track && row.is_some() {
          let _ = c.execute(
            "UPDATE sso_user_sessions SET last_seen_at = ?2 WHERE hash = ?1 AND (last_seen_at IS NULL OR last_seen_at < ?2 - 60000)",
            params![hash_for_db, now],
          );
        }
        Ok(row)
      })
      .await?;
    if let Some(user) = found {
      return Ok(Some(GateActor::SsoUser {
        user,
        session_hash: hash,
      }));
    }
  }
  if let Some(username) = login::session_user(state, headers).await? {
    let hash = hash_token(login::cookie_value(headers).unwrap());
    return Ok(Some(GateActor::Admin {
      username,
      session_hash: hash,
    }));
  }
  Ok(None)
}

pub(crate) async fn verify_user_password(
  db: &Db,
  username: &str,
  password: String,
) -> Result<bool, ApiError> {
  let name = username.to_string();
  let hash = db
    .call(move |c| {
      c.query_row(
        "SELECT password_hash FROM sso_users WHERE username = ?1 AND enabled = 1",
        [name],
        |r| r.get::<_, String>(0),
      )
      .optional()
      .map_err(sql_err)
    })
    .await?;
  match hash {
    Some(hash) => login::verify_password_async(password, hash).await,
    None => Ok(false),
  }
}

pub(crate) fn verify_user_totp(
  c: &Connection,
  cred_key: &db::CredentialsKey,
  username: &str,
  code: &str,
) -> Result<bool, ApiError> {
  let row: Option<(Option<String>, Option<u64>)> = c
    .query_row(
      "SELECT totp_secret, totp_last_step FROM sso_users WHERE username = ?1 AND enabled = 1",
      [username],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql_err)?;
  let Some((Some(enc_secret), last_step)) = row else {
    return Ok(false);
  };
  let secret =
    cred_key.decrypt_sso_user_totp(username, &enc_secret)?;
  let normalized = crate::totp::normalized(code);
  let Some(step) = crate::totp::check(
    &secret,
    &normalized,
    now_ms() as u64 / 1000,
    last_step,
  ) else {
    return Ok(false);
  };
  let updated = c
    .execute(
      "UPDATE sso_users SET totp_last_step = ?1 WHERE username = ?2 AND (totp_last_step IS NULL OR totp_last_step < ?1)",
      params![step, username],
    )
    .map_err(sql_err)?;
  Ok(updated == 1)
}

pub(crate) fn record_step_up(
  c: &Connection,
  session_hash: &str,
  now_millis: i64,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE sso_user_sessions SET step_up_at = ?1, last_seen_at = ?1 WHERE hash = ?2",
    params![now_millis, session_hash],
  )
  .map_err(sql_err)?;
  Ok(())
}

// ---------- 校验工具 ----------

pub(crate) fn validate_username(
  raw: &str,
) -> Result<String, ApiError> {
  let name = raw.trim().to_ascii_lowercase();
  if !(2..=32).contains(&name.len()) {
    return Err(ApiError::invalid(
      "用户名长度须在 2 到 32 个字符之间",
    ));
  }
  if RESERVED_USERNAMES.contains(&name.as_str()) {
    return Err(ApiError::invalid(format!(
      "用户名不能使用保留字 {name}"
    )));
  }
  let bytes = name.as_bytes();
  if !bytes[0].is_ascii_alphanumeric()
    || name.ends_with('.')
    || name.contains("..")
    || !name.bytes().all(|b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'-' | b'_' | b'.')
    })
  {
    return Err(ApiError::invalid(
      "用户名只能用小写字母、数字、-、_、.，以字母或数字开头，不能以 . 结尾",
    ));
  }
  Ok(name)
}

fn validate_password(raw: &str) -> Result<(), ApiError> {
  let len = raw.chars().count();
  if !(8..=256).contains(&len) {
    return Err(ApiError::invalid(
      "密码长度须在 8 到 256 个字符之间",
    ));
  }
  Ok(())
}

fn clean_display_name(
  raw: Option<String>,
) -> Result<String, ApiError> {
  let text = raw.unwrap_or_default().trim().to_string();
  if text.chars().count() > 64 {
    return Err(ApiError::invalid("显示名称最长 64 个字符"));
  }
  if text.chars().any(char::is_control) {
    return Err(ApiError::invalid("显示名称不能包含控制字符"));
  }
  Ok(text)
}

fn clean_email(
  raw: Option<String>,
) -> Result<Option<String>, ApiError> {
  let Some(raw) = raw else {
    return Ok(None);
  };
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Ok(None);
  }
  if !crate::oidc::email_ok(trimmed) {
    return Err(ApiError::invalid("邮箱格式不对"));
  }
  Ok(Some(trimmed.to_string()))
}

fn clean_allowed_clients(
  raw: Vec<String>,
) -> Result<Vec<String>, ApiError> {
  let mut set = BTreeSet::new();
  for item in raw {
    let id = item.trim().to_ascii_lowercase();
    if id.is_empty() {
      continue;
    }
    if id.len() > 128
      || !id.as_bytes()[0].is_ascii_alphanumeric()
      || id.ends_with('.')
      || id.contains("..")
      || !id.bytes().all(|b| {
        b.is_ascii_lowercase()
          || b.is_ascii_digit()
          || matches!(b, b'-' | b'_' | b'.')
      })
    {
      return Err(ApiError::invalid(format!(
        "允许的 OIDC 客户端 {id} 格式不对"
      )));
    }
    set.insert(id);
  }
  if set.len() > MAX_ALLOWED_ITEMS {
    return Err(ApiError::invalid(format!(
      "允许的 OIDC 客户端最多 {MAX_ALLOWED_ITEMS} 个"
    )));
  }
  Ok(set.into_iter().collect())
}

fn clean_allowed_routes(
  raw: Vec<String>,
) -> Result<Vec<String>, ApiError> {
  let mut set = BTreeSet::new();
  for item in raw {
    let host = wharf_api_types::normalize_host(&item);
    if host.is_empty() {
      continue;
    }
    if host.len() > 253
      || host.contains('/')
      || host.contains(' ')
      || host.chars().any(char::is_control)
    {
      return Err(ApiError::invalid(format!(
        "允许的门禁域名 {host} 格式不对"
      )));
    }
    set.insert(host);
  }
  if set.len() > MAX_ALLOWED_ITEMS {
    return Err(ApiError::invalid(format!(
      "允许的门禁域名最多 {MAX_ALLOWED_ITEMS} 个"
    )));
  }
  Ok(set.into_iter().collect())
}

fn admin_username_on(
  c: &Connection,
) -> Result<Option<String>, ApiError> {
  c.query_row("SELECT username FROM admin WHERE id = 1", [], |r| {
    r.get(0)
  })
  .optional()
  .map_err(sql_err)
}

fn active_session_counts(
  c: &Connection,
  now_millis: i64,
) -> Result<BTreeMap<String, u32>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT username, COUNT(*) FROM sso_user_sessions WHERE expires_at > ?1 GROUP BY username",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([now_millis], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
    })
    .map_err(sql_err)?;
  let mut map = BTreeMap::new();
  for row in rows {
    let (u, count) = row.map_err(sql_err)?;
    map.insert(u, count);
  }
  Ok(map)
}

fn revoke_user_all_on(
  c: &Connection,
  username: &str,
  sub: &str,
  now_millis: i64,
) -> Result<(usize, usize), ApiError> {
  let sessions_revoked = c
    .execute(
      "DELETE FROM sso_user_sessions WHERE username = ?1",
      [username],
    )
    .map_err(sql_err)?;
  let refresh_tokens_revoked =
    crate::oidc::ops::revoke_user_tokens(c, sub, now_millis)?;
  revocations::record_subject(c, username.to_string())?;
  Ok((sessions_revoked, refresh_tokens_revoked))
}

// ---------- 管理后台 API（仅管理员可用） ----------

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<SsoUserView>> {
  auth.require(Perm::Read)?;
  let rows = s
    .db
    .call(|c| {
      let now = now_ms();
      let counts = active_session_counts(c, now)?;
      let pk_counts = crate::passkey::counts_for_sso_users_on(c)?;
      let mut stmt = c
        .prepare(&format!("{SELECT_USER_COLS} ORDER BY username"))
        .map_err(sql_err)?;
      let items = stmt
        .query_map([], map_user_row)
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
      Ok(
        items
          .into_iter()
          .map(|u| {
            let active =
              counts.get(&u.username).copied().unwrap_or(0);
            let pks = pk_counts.get(&u.sub).copied().unwrap_or(0);
            u.to_view(active, pks)
          })
          .collect(),
      )
    })
    .await?;
  Ok(Json(rows))
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<SsoUserCreateRequest>,
) -> ApiResult<SsoUserView> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&req.username)?;
  validate_password(&req.password)?;
  let display_name = clean_display_name(req.display_name)?;
  let email = clean_email(req.email)?;
  let clients = clean_allowed_clients(req.allowed_oidc_clients)?;
  let routes = clean_allowed_routes(req.allowed_routes)?;
  let password_hash =
    login::hash_password_async(req.password).await?;
  let sub =
    format!("u_{}", hex::encode(crate::totp::random::<16>()?));
  let now = now_ms();
  let clients_json =
    serde_json::to_string(&clients).map_err(db::json_err)?;
  let routes_json =
    serde_json::to_string(&routes).map_err(db::json_err)?;
  let enabled = req.enabled;
  let u = username.clone();
  let view = s
    .db
    .call(move |c| {
      if admin_username_on(c)?
        .is_some_and(|admin| admin.eq_ignore_ascii_case(&u))
      {
        return Err(ApiError::invalid(
          "普通登录账号不能与管理员账号同名",
        ));
      }
      if get_user_with_hash(c, &u)?.is_some() {
        return Err(ApiError::new(
          ErrorCode::AlreadyExists,
          format!("登录账号 {u} 已存在"),
        ));
      }
      c.execute(
        "INSERT INTO sso_users (username, password_hash, display_name, email, sub, enabled, allowed_oidc_clients, allowed_routes, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
        params![
          u,
          password_hash,
          display_name,
          email,
          sub,
          if enabled { 1 } else { 0 },
          clients_json,
          routes_json,
          now,
        ],
      )
      .map_err(sql_err)?;
      let (record, _) = get_user_with_hash(c, &u)?
        .ok_or_else(|| ApiError::internal("写入登录账号失败"))?;
      Ok(record.to_view(0, 0))
    })
    .await?;
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
  Json(req): Json<SsoUserUpdateRequest>,
) -> ApiResult<SsoUserView> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&raw_username)?;
  let next_password_hash = match req.password {
    Some(pw) => {
      validate_password(&pw)?;
      Some(login::hash_password_async(pw).await?)
    }
    None => None,
  };
  let next_display = match req.display_name {
    Some(name) => Some(clean_display_name(Some(name))?),
    None => None,
  };
  let next_email = match req.email {
    Some(raw) => Some(clean_email(Some(raw))?),
    None => None,
  };
  let next_clients = req
    .allowed_oidc_clients
    .map(clean_allowed_clients)
    .transpose()?;
  let next_routes =
    req.allowed_routes.map(clean_allowed_routes).transpose()?;
  let next_enabled = req.enabled;
  let now = now_ms();
  let view = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let Some((cur, cur_pw)) = get_user_with_hash(&tx, &username)?
      else {
        return Err(ApiError::not_found(format!(
          "登录账号 {username} 不存在"
        )));
      };
      let pw_changed = next_password_hash.is_some();
      let pw_final = next_password_hash.unwrap_or(cur_pw);
      let display_final = next_display.unwrap_or(cur.display_name);
      let email_final = next_email.unwrap_or(cur.email);
      let enabled_final = next_enabled.unwrap_or(cur.enabled);
      let clients_final =
        next_clients.unwrap_or_else(|| cur.allowed_oidc_clients.clone());
      let routes_final =
        next_routes.unwrap_or_else(|| cur.allowed_routes.clone());

      let removed_clients: Vec<String> = cur
        .allowed_oidc_clients
        .iter()
        .filter(|old| !clients_final.contains(old))
        .cloned()
        .collect();
      let route_shrunk = cur
        .allowed_routes
        .iter()
        .any(|old| !routes_final.contains(old));

      tx.execute(
        "UPDATE sso_users
         SET password_hash = ?2, display_name = ?3, email = ?4, enabled = ?5,
             allowed_oidc_clients = ?6, allowed_routes = ?7, updated_at = ?8
         WHERE username = ?1",
        params![
          username,
          pw_final,
          display_final,
          email_final,
          if enabled_final { 1 } else { 0 },
          serde_json::to_string(&clients_final).map_err(db::json_err)?,
          serde_json::to_string(&routes_final).map_err(db::json_err)?,
          now,
        ],
      )
      .map_err(sql_err)?;

      if pw_changed || !enabled_final {
        revoke_user_all_on(&tx, &username, &cur.sub, now)?;
        crate::passkey::clear_owner_challenges(
          crate::passkey::OwnerKind::SsoUser,
          &cur.sub,
        );
      } else {
        if route_shrunk {
          revocations::record_subject(&tx, username.clone())?;
        }
        for cid in &removed_clients {
          crate::oidc::ops::revoke_user_client_tokens(
            &tx, &cur.sub, cid, now,
          )?;
        }
      }
      let (record, _) = get_user_with_hash(&tx, &username)?
        .ok_or_else(|| ApiError::internal("更新登录账号失败"))?;
      let active: u32 = tx
        .query_row(
          "SELECT COUNT(*) FROM sso_user_sessions WHERE username = ?1 AND expires_at > ?2",
          params![username, now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let pks = crate::passkey::count_for_owner_on(
        &tx,
        crate::passkey::OwnerKind::SsoUser,
        &record.sub,
      )?;
      tx.commit().map_err(sql_err)?;
      Ok(record.to_view(active, pks))
    })
    .await?;
  Ok(Json(view))
}

pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
) -> ApiResult<SsoUserRevokeResult> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&raw_username)?;
  let now = now_ms();
  PENDING_TOTP
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(&username);
  let res = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let Some((cur, _)) = get_user_with_hash(&tx, &username)? else {
        return Err(ApiError::not_found(format!(
          "登录账号 {username} 不存在"
        )));
      };
      let (sessions_revoked, refresh_tokens_revoked) =
        revoke_user_all_on(&tx, &username, &cur.sub, now)?;
      crate::passkey::delete_owner_passkeys_on(
        &tx,
        crate::passkey::OwnerKind::SsoUser,
        &cur.sub,
      )?;
      tx.execute(
        "DELETE FROM sso_users WHERE username = ?1",
        [&username],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      crate::passkey::clear_owner_challenges(
        crate::passkey::OwnerKind::SsoUser,
        &cur.sub,
      );
      Ok(SsoUserRevokeResult {
        username,
        sessions_revoked,
        refresh_tokens_revoked,
      })
    })
    .await?;
  Ok(Json(res))
}

pub async fn revoke(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
) -> ApiResult<SsoUserRevokeResult> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&raw_username)?;
  let now = now_ms();
  let res = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let Some((cur, _)) = get_user_with_hash(&tx, &username)? else {
        return Err(ApiError::not_found(format!(
          "登录账号 {username} 不存在"
        )));
      };
      let (sessions_revoked, refresh_tokens_revoked) =
        revoke_user_all_on(&tx, &username, &cur.sub, now)?;
      tx.commit().map_err(sql_err)?;
      crate::passkey::clear_owner_challenges(
        crate::passkey::OwnerKind::SsoUser,
        &cur.sub,
      );
      Ok(SsoUserRevokeResult {
        username,
        sessions_revoked,
        refresh_tokens_revoked,
      })
    })
    .await?;
  Ok(Json(res))
}

pub async fn totp_begin(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
) -> ApiResult<SsoUserTotpSetup> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&raw_username)?;
  let u = username.clone();
  s.db
    .call(move |c| {
      if get_user_with_hash(c, &u)?.is_none() {
        return Err(ApiError::not_found(format!(
          "登录账号 {u} 不存在"
        )));
      }
      Ok(())
    })
    .await?;
  let secret =
    crate::totp::base32_encode(&crate::totp::random::<20>()?);
  let uri = crate::totp::otpauth_uri(&username, &secret);
  let qr_svg = qrcode::QrCode::new(uri.as_bytes())
    .map_err(|_| ApiError::internal("二维码生成失败"))?
    .render::<qrcode::render::svg::Color>()
    .build();
  {
    let mut map =
      PENDING_TOTP.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    map.retain(|_, item| item.expires > now);
    map.insert(
      username.clone(),
      PendingUserTotp {
        secret: secret.clone(),
        expires: now + TOTP_SETUP_TTL,
      },
    );
  }
  Ok(Json(SsoUserTotpSetup {
    username,
    secret,
    uri,
    qr_svg,
  }))
}

pub async fn totp_enable(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
  Json(req): Json<SsoUserTotpConfirmRequest>,
) -> ApiResult<SsoUserView> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&raw_username)?;
  let secret = {
    let map = PENDING_TOTP.lock().unwrap_or_else(|e| e.into_inner());
    map
      .get(&username)
      .filter(|item| item.expires > Instant::now())
      .map(|item| item.secret.clone())
  }
  .ok_or_else(|| {
    ApiError::invalid("两步验证配置已过期，请重新生成二维码")
  })?;
  let code = crate::totp::normalized(&req.code);
  let now = now_ms();
  let Some(step) =
    crate::totp::check(&secret, &code, now as u64 / 1000, None)
  else {
    return Err(ApiError::invalid("验证码不对").into());
  };
  let u = username.clone();
  let view = s
    .db
    .call_credentials(move |c, cred_key| {
      if get_user_with_hash(c, &u)?.is_none() {
        return Err(ApiError::not_found(format!(
          "登录账号 {u} 不存在"
        )));
      }
      let enc = cred_key.encrypt_sso_user_totp(&u, &secret)?;
      c.execute(
        "UPDATE sso_users SET totp_secret = ?2, totp_last_step = ?3, updated_at = ?4 WHERE username = ?1",
        params![u, enc, step, now],
      )
      .map_err(sql_err)?;
      let (record, _) = get_user_with_hash(c, &u)?
        .ok_or_else(|| ApiError::internal("保存两步验证失败"))?;
      let active: u32 = c
        .query_row(
          "SELECT COUNT(*) FROM sso_user_sessions WHERE username = ?1 AND expires_at > ?2",
          params![u, now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let pks = crate::passkey::count_for_owner_on(
        c,
        crate::passkey::OwnerKind::SsoUser,
        &record.sub,
      )?;
      Ok(record.to_view(active, pks))
    })
    .await?;
  PENDING_TOTP
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(&username);
  Ok(Json(view))
}

pub async fn totp_disable(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_username): Path<String>,
) -> ApiResult<SsoUserView> {
  auth.require(Perm::Admin)?;
  let username = validate_username(&raw_username)?;
  let now = now_ms();
  PENDING_TOTP
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(&username);
  let view = s
    .db
    .call(move |c| {
      if get_user_with_hash(c, &username)?.is_none() {
        return Err(ApiError::not_found(format!(
          "登录账号 {username} 不存在"
        )));
      }
      c.execute(
        "UPDATE sso_users SET totp_secret = NULL, totp_last_step = NULL, updated_at = ?2 WHERE username = ?1",
        params![username, now],
      )
      .map_err(sql_err)?;
      let (record, _) = get_user_with_hash(c, &username)?
        .ok_or_else(|| ApiError::internal("关闭两步验证失败"))?;
      let active: u32 = c
        .query_row(
          "SELECT COUNT(*) FROM sso_user_sessions WHERE username = ?1 AND expires_at > ?2",
          params![username, now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let pks = crate::passkey::count_for_owner_on(
        c,
        crate::passkey::OwnerKind::SsoUser,
        &record.sub,
      )?;
      Ok(record.to_view(active, pks))
    })
    .await?;
  Ok(Json(view))
}

// ---------- 门禁与 OIDC 独立登录页（/gate/auth） ----------

pub(crate) fn valid_next(next: &str) -> bool {
  (next.starts_with("/gate/login?")
    || next.starts_with("/oidc/authorize?")
    || next.starts_with("/gate/step-up?")
    || next == "/gate/passkeys")
    && !next.starts_with("//")
    && !next.chars().any(|ch| ch.is_control() || ch == '\\')
}

pub(crate) fn auth_path(next: &str) -> String {
  format!(
    "/gate/auth?{}",
    reqwest::Url::parse_with_params(
      "https://example.test",
      [("next", next)]
    )
    .unwrap()
    .query()
    .unwrap()
  )
}

fn target_label(next: &str) -> Option<String> {
  let url =
    reqwest::Url::parse(&format!("https://example.test{next}"))
      .ok()?;
  if url.path() == "/oidc/authorize" {
    return url
      .query_pairs()
      .find(|(k, _)| k == "client_id")
      .map(|(_, v)| v.into_owned());
  }
  if url.path() == "/gate/login" {
    let rd = url
      .query_pairs()
      .find(|(k, _)| k == "rd")
      .map(|(_, v)| v.into_owned())?;
    return reqwest::Url::parse(&rd)
      .ok()
      .and_then(|u| u.host_str().map(str::to_string));
  }
  None
}

fn sign_token(key: &[u8], context: &[u8], body: &str) -> String {
  let mut mac =
    Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度");
  mac.update(context);
  mac.update(body.as_bytes());
  format!(
    "{body}.{}",
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
  )
}

fn verify_token<'a>(
  key: &[u8],
  context: &[u8],
  token: &'a str,
) -> Option<&'a str> {
  let (body, sig) = token.rsplit_once('.')?;
  let raw_sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
  let mut mac =
    Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度");
  mac.update(context);
  mac.update(body.as_bytes());
  mac.verify_slice(&raw_sig).ok()?;
  Some(body)
}

pub(crate) fn csrf_token(key: &[u8]) -> String {
  let exp = now_ms() / 1000 + CSRF_TTL_SECS;
  let body = format!("{exp}:{}", new_token());
  sign_token(key, CSRF_CONTEXT, &body)
}

fn csrf_valid(key: &[u8], token: &str) -> bool {
  let Some(body) = verify_token(key, CSRF_CONTEXT, token) else {
    return false;
  };
  let Some((exp_str, _)) = body.split_once(':') else {
    return false;
  };
  exp_str
    .parse::<i64>()
    .is_ok_and(|exp| exp >= now_ms() / 1000)
}

fn sign_pending(
  key: &[u8],
  is_admin: bool,
  username: &str,
) -> String {
  let kind = if is_admin { "a" } else { "u" };
  let exp = now_ms() / 1000 + PENDING_TTL_SECS;
  let body = format!("{kind}:{exp}:{username}");
  sign_token(key, PENDING_CONTEXT, &body)
}

fn parse_pending(key: &[u8], token: &str) -> Option<(bool, String)> {
  let body = verify_token(key, PENDING_CONTEXT, token)?;
  let mut parts = body.splitn(3, ':');
  let kind = parts.next()?;
  let exp: i64 = parts.next()?.parse().ok()?;
  let username = parts.next()?.to_string();
  if exp < now_ms() / 1000 || username.is_empty() {
    return None;
  }
  match kind {
    "a" => Some((true, username)),
    "u" => Some((false, username)),
    _ => None,
  }
}

pub(crate) fn forbidden_page(
  key: &[u8],
  username: &str,
  target: &str,
  next: &str,
) -> Response {
  let u_esc = escape_html(username);
  let t_esc = escape_html(target);
  let next_esc = escape_html(next);
  let csrf_esc = escape_html(&csrf_token(key));
  let inner = format!(
    "<p>当前登录账号 <strong>{u_esc}</strong> 没有访问 <strong>{t_esc}</strong> 的权限。</p>\
     <form method=\"post\" action=\"/gate/auth/logout\">\
     <input type=\"hidden\" name=\"next\" value=\"{next_esc}\">\
     <input type=\"hidden\" name=\"csrf\" value=\"{csrf_esc}\">\
     <button type=\"submit\">切换其他账号</button>\
     </form>"
  );
  html_page(403, "无权访问", &inner)
}

fn render_auth_form(
  status: u16,
  next: &str,
  csrf: &str,
  username: &str,
  pending: Option<&str>,
  is_admin_pending: bool,
  error: Option<&str>,
) -> Response {
  let next_esc = escape_html(next);
  let csrf_esc = escape_html(csrf);
  let user_esc = escape_html(username);
  let err_html = error
    .map(|msg| format!("<p class=\"err\">{}</p>", escape_html(msg)))
    .unwrap_or_default();
  let target_html = target_label(next)
    .map(|t| {
      format!(
        "<p>登录后继续访问 <strong>{}</strong></p>",
        escape_html(&t)
      )
    })
    .unwrap_or_default();
  let inner = if let Some(pend) = pending {
    let pend_esc = escape_html(pend);
    let placeholder = if is_admin_pending {
      "6 位验证码或恢复码"
    } else {
      "6 位验证码"
    };
    format!(
      "{target_html}{err_html}\
       <p>账号 <strong>{user_esc}</strong> 已开启两步验证，请输入验证码。</p>\
       <form method=\"post\" action=\"/gate/auth\">\
       <input type=\"hidden\" name=\"next\" value=\"{next_esc}\">\
       <input type=\"hidden\" name=\"csrf\" value=\"{csrf_esc}\">\
       <input type=\"hidden\" name=\"pending\" value=\"{pend_esc}\">\
       <input type=\"text\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" placeholder=\"{placeholder}\" autofocus required>\
       <button type=\"submit\">验证并继续</button>\
       </form>"
    )
  } else {
    let manage_link = if next != "/gate/passkeys" {
      "<p class=\"meta\"><a href=\"/gate/passkeys\" style=\"color:#4b5563;\">通行密钥管理</a></p>"
    } else {
      ""
    };
    format!(
      "{target_html}{err_html}\
       <form method=\"post\" action=\"/gate/auth\">\
       <input type=\"hidden\" name=\"next\" value=\"{next_esc}\">\
       <input type=\"hidden\" name=\"csrf\" value=\"{csrf_esc}\">\
       <input type=\"text\" name=\"username\" autocomplete=\"username\" placeholder=\"用户名\" value=\"{user_esc}\" autofocus required>\
       <input type=\"password\" name=\"password\" autocomplete=\"current-password\" placeholder=\"密码\" required>\
       <button type=\"submit\">登录</button>\
       </form>\
       <div id=\"pk-login-box\" hidden data-next=\"{next_esc}\" style=\"margin-top:10px;\">\
       <button type=\"button\" id=\"pk-login-btn\" style=\"background:#fff;color:#111827;border:1px solid #d1d5db;\">使用通行密钥登录</button>\
       <p id=\"pk-err\" class=\"err\" hidden style=\"margin-top:10px;\"></p>\
       {manage_link}\
       </div>\
       <script src=\"/gate/passkeys/webauthn.js\" defer></script>"
    )
  };
  let mut r = html_page(status, "登录 Wharf", &inner);
  if pending.is_none() {
    r.headers_mut().insert(
      "content-security-policy",
      crate::passkey::self_service::GATE_SCRIPT_CSP
        .parse()
        .unwrap(),
    );
  }
  r
}

pub(crate) fn expired_sso_cookie(
  peer: IpAddr,
  headers: &HeaderMap,
) -> String {
  format!(
    "{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
    login::secure_attr(peer, headers),
  )
}

pub(crate) fn insert_sso_session_on(
  c: &Connection,
  username: &str,
  source: &str,
  secure: &'static str,
  now: i64,
) -> Result<String, ApiError> {
  let token = new_token();
  let hash = hash_token(&token);
  let expires = now + SESSION_TTL.as_millis() as i64;
  c.execute(
    "DELETE FROM sso_user_sessions WHERE expires_at <= ?1",
    [now],
  )
  .map_err(sql_err)?;
  c.execute(
    "INSERT INTO sso_user_sessions (hash, username, created_at, expires_at, source, last_seen_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?3)",
    params![hash, username, now, expires, source],
  )
  .map_err(sql_err)?;
  Ok(format!(
    "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
    SESSION_TTL.as_secs(),
  ))
}

pub(crate) async fn create_sso_session(
  state: &AppState,
  username: String,
  peer: IpAddr,
  headers: &HeaderMap,
  source: String,
) -> Result<String, ApiError> {
  let secure = login::secure_attr(peer, headers);
  let now = now_ms();
  state
    .db
    .call(move |c| {
      insert_sso_session_on(c, &username, &source, secure, now)
    })
    .await
}

#[derive(Deserialize)]
pub struct AuthQuery {
  next: String,
}

#[derive(Deserialize)]
pub struct AuthForm {
  next: String,
  csrf: String,
  #[serde(default)]
  username: String,
  #[serde(default)]
  password: String,
  #[serde(default)]
  pending: String,
  #[serde(default)]
  code: String,
}

#[derive(Deserialize)]
pub struct AuthLogoutForm {
  #[serde(default)]
  next: String,
  csrf: String,
}

pub async fn auth_get(
  State(s): State<Arc<AppState>>,
  Query(q): Query<AuthQuery>,
) -> Result<Response, AppError> {
  if !valid_next(&q.next) {
    return Ok(html_page(
      400,
      "地址不对",
      "<p>登录跳转地址无效，请返回原应用重试。</p>",
    ));
  }
  let key = rt_key(&s.db).await?;
  let csrf = csrf_token(&key);
  Ok(render_auth_form(200, &q.next, &csrf, "", None, false, None))
}

pub async fn auth_post(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Form(form): Form<AuthForm>,
) -> Result<Response, AppError> {
  if !valid_next(&form.next) {
    return Ok(html_page(
      400,
      "地址不对",
      "<p>登录跳转地址无效，请返回原应用重试。</p>",
    ));
  }
  let key = rt_key(&s.db).await?;
  if !csrf_valid(&key, &form.csrf) {
    let fresh = csrf_token(&key);
    return Ok(render_auth_form(
      403,
      &form.next,
      &fresh,
      &form.username,
      None,
      false,
      Some("页面已过期，请重新登录"),
    ));
  }
  let client_key = login::client_key(peer.ip(), &headers);
  let src = login::source(peer.ip(), &headers);
  let fresh_csrf = csrf_token(&key);
  if let Some(minutes) =
    lockout::locked(LockScope::AdminLogin, &client_key)
  {
    return Ok(render_auth_form(
      429,
      &form.next,
      &fresh_csrf,
      &form.username,
      None,
      false,
      Some(&format!("输错次数太多，请 {minutes} 分钟后再试")),
    ));
  }

  // 第 2 步：两步验证
  if !form.pending.is_empty() {
    let Some((is_admin, username)) =
      parse_pending(&key, &form.pending)
    else {
      return Ok(render_auth_form(
        401,
        &form.next,
        &fresh_csrf,
        "",
        None,
        false,
        Some("验证已超时，请重新输入账号密码"),
      ));
    };
    let code = form.code.clone();
    if is_admin {
      let result = s
        .db
        .call_credentials(move |c, cred_key| {
          crate::totp::verify(c, cred_key, &code)
        })
        .await?;
      let Some(recovery) = result else {
        lockout::record_and_notify(
          &s,
          LockScope::AdminLogin,
          &client_key,
          None,
        )
        .await;
        crate::audit::login_event(&s, "login_failed", &username, src)
          .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        return Ok(render_auth_form(
          401,
          &form.next,
          &fresh_csrf,
          &username,
          Some(&form.pending),
          true,
          Some("验证码或恢复码不对"),
        ));
      };
      if recovery {
        crate::totp::used(&s, &username, src.clone()).await;
      }
      lockout::clear(LockScope::AdminLogin, &client_key);
      crate::sessions::notify_new(&s, &client_key, &headers).await;
      crate::audit::login_event(&s, "login", &username, src.clone())
        .await;
      let admin_cookie =
        login::create_session_cookie(&s, peer.ip(), &headers, src)
          .await?;
      let clear_sso = expired_sso_cookie(peer.ip(), &headers);
      let mut r = response(
        302,
        Some(&form.next),
        "",
        &[admin_cookie, clear_sso],
      );
      r.headers_mut().insert(
        header::REFERRER_POLICY,
        "no-referrer".parse().unwrap(),
      );
      return Ok(r);
    } else {
      let u = username.clone();
      let ok = s
        .db
        .call_credentials(move |c, cred_key| {
          verify_user_totp(c, cred_key, &u, &code)
        })
        .await?;
      if !ok {
        lockout::record_and_notify(
          &s,
          LockScope::AdminLogin,
          &client_key,
          None,
        )
        .await;
        crate::audit::login_event(&s, "login_failed", &username, src)
          .await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        return Ok(render_auth_form(
          401,
          &form.next,
          &fresh_csrf,
          &username,
          Some(&form.pending),
          false,
          Some("验证码不对"),
        ));
      }
      lockout::clear(LockScope::AdminLogin, &client_key);
      crate::audit::login_event(&s, "login", &username, src.clone())
        .await;
      let cookie =
        create_sso_session(&s, username, peer.ip(), &headers, src)
          .await?;
      let mut r = response(302, Some(&form.next), "", &[cookie]);
      r.headers_mut().insert(
        header::REFERRER_POLICY,
        "no-referrer".parse().unwrap(),
      );
      return Ok(r);
    }
  }

  // 第 1 步：账号密码验证（先查管理员，再查普通账号）
  let username = form.username.trim().to_ascii_lowercase();
  let admin_match = login::admin(&s.db)
    .await?
    .filter(|(name, _)| name == &username);
  if let Some((admin_name, hash)) = admin_match {
    if !login::verify_password_async(form.password, hash).await? {
      lockout::record_and_notify(
        &s,
        LockScope::AdminLogin,
        &client_key,
        None,
      )
      .await;
      crate::audit::login_event(&s, "login_failed", &admin_name, src)
        .await;
      tokio::time::sleep(Duration::from_secs(1)).await;
      return Ok(render_auth_form(
        401,
        &form.next,
        &fresh_csrf,
        &username,
        None,
        false,
        Some("账号或密码不对"),
      ));
    }
    if crate::totp::view(&s.db).await?.enabled {
      let pending = sign_pending(&key, true, &admin_name);
      return Ok(render_auth_form(
        200,
        &form.next,
        &fresh_csrf,
        &admin_name,
        Some(&pending),
        true,
        None,
      ));
    }
    lockout::clear(LockScope::AdminLogin, &client_key);
    crate::sessions::notify_new(&s, &client_key, &headers).await;
    crate::audit::login_event(&s, "login", &admin_name, src.clone())
      .await;
    let admin_cookie =
      login::create_session_cookie(&s, peer.ip(), &headers, src)
        .await?;
    let clear_sso = expired_sso_cookie(peer.ip(), &headers);
    let mut r =
      response(302, Some(&form.next), "", &[admin_cookie, clear_sso]);
    r.headers_mut().insert(
      header::REFERRER_POLICY,
      "no-referrer".parse().unwrap(),
    );
    return Ok(r);
  }

  let u_lookup = username.clone();
  let sso_match =
    s.db.call(move |c| get_user_with_hash(c, &u_lookup)).await?;
  let Some((user, pw_hash)) = sso_match else {
    lockout::record_and_notify(
      &s,
      LockScope::AdminLogin,
      &client_key,
      None,
    )
    .await;
    crate::audit::login_event(&s, "login_failed", "未知用户", src)
      .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Ok(render_auth_form(
      401,
      &form.next,
      &fresh_csrf,
      &username,
      None,
      false,
      Some("账号或密码不对"),
    ));
  };
  if !user.enabled {
    crate::audit::login_event(
      &s,
      "login_failed",
      &user.username,
      src,
    )
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Ok(render_auth_form(
      403,
      &form.next,
      &fresh_csrf,
      &username,
      None,
      false,
      Some("该账号已停用"),
    ));
  }
  if !login::verify_password_async(form.password, pw_hash).await? {
    lockout::record_and_notify(
      &s,
      LockScope::AdminLogin,
      &client_key,
      None,
    )
    .await;
    crate::audit::login_event(
      &s,
      "login_failed",
      &user.username,
      src,
    )
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    return Ok(render_auth_form(
      401,
      &form.next,
      &fresh_csrf,
      &username,
      None,
      false,
      Some("账号或密码不对"),
    ));
  }
  if user.totp_enabled {
    let pending = sign_pending(&key, false, &user.username);
    return Ok(render_auth_form(
      200,
      &form.next,
      &fresh_csrf,
      &user.username,
      Some(&pending),
      false,
      None,
    ));
  }
  lockout::clear(LockScope::AdminLogin, &client_key);
  crate::audit::login_event(&s, "login", &user.username, src.clone())
    .await;
  let cookie =
    create_sso_session(&s, user.username, peer.ip(), &headers, src)
      .await?;
  let mut r = response(302, Some(&form.next), "", &[cookie]);
  r.headers_mut()
    .insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
  Ok(r)
}

pub async fn auth_logout(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Form(form): Form<AuthLogoutForm>,
) -> Result<Response, AppError> {
  let key = rt_key(&s.db).await?;
  if !csrf_valid(&key, &form.csrf) {
    return Ok(html_page(
      403,
      "请求已过期",
      "<p>页面已过期，请返回刷新后重试。</p>",
    ));
  }
  if let Some(raw) = cookie_value(&headers) {
    let hash = hash_token(raw);
    crate::passkey::clear_session_challenges(&hash);
    s.db
      .call(move |c| {
        c.execute(
          "DELETE FROM sso_user_sessions WHERE hash = ?1",
          [hash],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await?;
  }
  let clear = expired_sso_cookie(peer.ip(), &headers);
  if valid_next(&form.next) {
    return Ok(response(
      302,
      Some(&auth_path(&form.next)),
      "",
      &[clear],
    ));
  }
  let mut r =
    html_page(200, "已退出登录", "<p>已退出当前登录账号。</p>");
  r.headers_mut()
    .append(header::SET_COOKIE, clear.parse().unwrap());
  Ok(r)
}

#[cfg(test)]
mod tests {
  use super::*;
  use axum::http::StatusCode;
  use std::net::{IpAddr, Ipv4Addr};

  fn admin_auth() -> Auth {
    Auth {
      name: "admin".into(),
      perms: [Perm::Read, Perm::Admin].into(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: true,
    }
  }

  #[tokio::test]
  async fn sso_user_isolated_from_admin_and_enforces_allowlist_and_totp()
   {
    let state = crate::rules::tests::test_state();
    let admin_pw = login::hash_password("AdminPass123!").unwrap();
    state
      .db
      .call(move |c| login::set_admin(c, "admin", &admin_pw))
      .await
      .unwrap();

    // 1. 不能和管理员同名
    let err = create(
      State(state.clone()),
      admin_auth(),
      Json(SsoUserCreateRequest {
        username: "admin".into(),
        password: "UserPass123!".into(),
        display_name: None,
        email: None,
        enabled: true,
        allowed_oidc_clients: vec![],
        allowed_routes: vec![],
      }),
    )
    .await
    .unwrap_err();
    assert!(err.0.message.contains("管理员"));

    // 2. 创建普通登录账号（仅允许 spinpace 与 notes.example.test）
    let Json(created) = create(
      State(state.clone()),
      admin_auth(),
      Json(SsoUserCreateRequest {
        username: "alice".into(),
        password: "AlicePass123!".into(),
        display_name: Some("Alice".into()),
        email: Some("alice@example.test".into()),
        enabled: true,
        allowed_oidc_clients: vec!["spinpace".into()],
        allowed_routes: vec!["notes.example.test".into()],
      }),
    )
    .await
    .unwrap();
    assert_eq!(created.username, "alice");
    assert!(created.sub.starts_with("u_"));
    assert_eq!(created.allowed_oidc_clients, vec!["spinpace"]);
    assert_eq!(created.allowed_routes, vec!["notes.example.test"]);

    // 3. 通过 /gate/auth 登录拿到 wharf_sso_session（不含 wharf_session），且不能访问后台
    let key = rt_key(&state.db).await.unwrap();
    let csrf = csrf_token(&key);
    let peer =
      SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
    let next =
      "/oidc/authorize?client_id=spinpace&response_type=code";
    let resp = auth_post(
      State(state.clone()),
      ConnectInfo(peer),
      HeaderMap::new(),
      Form(AuthForm {
        next: next.into(),
        csrf,
        username: "alice".into(),
        password: "AlicePass123!".into(),
        pending: String::new(),
        code: String::new(),
      }),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let set_cookie = resp
      .headers()
      .get(header::SET_COOKIE)
      .unwrap()
      .to_str()
      .unwrap()
      .to_string();
    assert!(set_cookie.starts_with("wharf_sso_session="));
    assert!(!set_cookie.contains("wharf_session="));

    let cookie_pair = set_cookie.split(';').next().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie_pair.parse().unwrap());

    // 控制面 login::session_user 必须返回 None（物理隔离）
    assert!(
      login::session_user(&state, &headers)
        .await
        .unwrap()
        .is_none()
    );

    // browser_actor 返回 SsoUser 且校验白名单
    let Some(GateActor::SsoUser { user, .. }) =
      browser_actor(&state, &headers).await.unwrap()
    else {
      panic!("期望识别为普通登录账号");
    };
    assert!(user.allows_oidc("spinpace"));
    assert!(!user.allows_oidc("other-app"));
    assert!(user.allows_route("notes.example.test"));
    assert!(!user.allows_route("admin-panel.example.test"));

    // 4. 开启 TOTP 并防重放
    let Json(setup) = totp_begin(
      State(state.clone()),
      admin_auth(),
      Path("alice".into()),
    )
    .await
    .unwrap();
    assert!(setup.qr_svg.contains("<svg"));
    let now_step = (now_ms() as u64 / 1000) / 30;
    let raw_secret = {
      let mut out = Vec::new();
      let mut acc = 0u32;
      let mut bits = 0;
      const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      for b in setup.secret.bytes() {
        let n = ALPHA.iter().position(|v| *v == b).unwrap();
        acc = (acc << 5) | n as u32;
        bits += 5;
        if bits >= 8 {
          bits -= 8;
          out.push((acc >> bits) as u8);
        }
      }
      out
    };
    let mut mac =
      Hmac::<sha1::Sha1>::new_from_slice(&raw_secret).unwrap();
    mac.update(&now_step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let off = (digest[19] & 15) as usize;
    let totp_code = format!(
      "{:06}",
      (u32::from_be_bytes(digest[off..off + 4].try_into().unwrap())
        & 0x7fffffff)
        % 1_000_000
    );

    let Json(enabled_view) = totp_enable(
      State(state.clone()),
      admin_auth(),
      Path("alice".into()),
      Json(SsoUserTotpConfirmRequest {
        code: totp_code.clone(),
      }),
    )
    .await
    .unwrap();
    assert!(enabled_view.totp_enabled);

    // 同时间步重放必须被拒
    let replayed = state
      .db
      .call_credentials(move |c, ck| {
        verify_user_totp(c, ck, "alice", &totp_code)
      })
      .await
      .unwrap();
    assert!(!replayed);

    // 5. 吊销会话后立刻失效
    let Json(revoked) = revoke(
      State(state.clone()),
      admin_auth(),
      Path("alice".into()),
    )
    .await
    .unwrap();
    assert_eq!(revoked.sessions_revoked, 1);
    assert!(browser_actor(&state, &headers).await.unwrap().is_none());
  }
}
