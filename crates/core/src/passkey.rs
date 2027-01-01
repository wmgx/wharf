//! Passkey（WebAuthn）数据模型、RP/Origin 严格解析、挑战存储与数据库读写。
//!
//! - `passkeys` 表只存公钥凭据与元数据，不用主密钥加密；
//! - RP ID 严格绑定控制面自身域名（不含端口，不扩大到上级域或下游门禁域）；
//! - 强制用户验证（UV required）、一次性 5 分钟挑战、绑定会话与用途。

use std::{
  collections::BTreeMap,
  net::IpAddr,
  sync::{LazyLock, Mutex},
  time::{Duration, Instant},
};

use axum::{
  http::{HeaderMap, HeaderValue, header},
  response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{
  CredentialID, DiscoverableAuthentication, Passkey,
  PasskeyRegistration, PublicKeyCredential,
  RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
  WebauthnError,
};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{PasskeyDeleteResult, PasskeyView},
};

use crate::{
  auth::new_token,
  db::{self, now_ms, sql_err},
  login, source_trust,
};

pub(crate) mod admin;
pub(crate) mod login_flow;
pub(crate) mod self_service;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_sso;

pub(crate) use admin::{
  admin_delete, admin_list, admin_register_begin,
  admin_register_finish, admin_rename, sso_user_admin_delete,
  sso_user_admin_list,
};
pub(crate) use login_flow::{
  admin_login_begin, admin_login_finish, gate_login_begin,
  gate_login_finish,
};

pub(crate) const MIGRATION: &str = r#"
CREATE TABLE passkeys (
  id TEXT PRIMARY KEY,
  owner_kind TEXT NOT NULL,
  owner_key TEXT NOT NULL,
  user_uuid TEXT NOT NULL,
  cred_id TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  credential_json TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX passkeys_owner_idx ON passkeys (owner_kind, owner_key);
CREATE INDEX passkeys_user_uuid_idx ON passkeys (user_uuid);
"#;

pub(crate) const ADMIN_OWNER_KEY: &str = "admin";
const ADMIN_UID_SETTING: &str = "passkey.admin_uid";
pub(crate) const CHALLENGE_COOKIE: &str = "wharf_pk_chal";
pub(crate) const CHALLENGE_TTL: Duration =
  Duration::from_secs(5 * 60);
const MAX_PENDING_CHALLENGES: usize = 1024;
pub(crate) const MAX_PASSKEYS_PER_OWNER: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerKind {
  Admin,
  SsoUser,
}

impl OwnerKind {
  pub(crate) fn as_str(self) -> &'static str {
    match self {
      Self::Admin => "admin",
      Self::SsoUser => "sso_user",
    }
  }

  pub(crate) fn parse(raw: &str) -> Option<Self> {
    match raw {
      "admin" => Some(Self::Admin),
      "sso_user" => Some(Self::SsoUser),
      _ => None,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChallengePurpose {
  AdminRegister,
  SsoUserRegister,
  AdminLogin,
  GateLogin,
}

pub(crate) enum ChallengeState {
  Register {
    state: PasskeyRegistration,
    owner_kind: OwnerKind,
    owner_key: String,
    user_uuid: Uuid,
    name: String,
  },
  Login {
    state: DiscoverableAuthentication,
    next: Option<String>,
  },
}

pub(crate) struct PendingChallenge {
  pub(crate) purpose: ChallengePurpose,
  pub(crate) rp_id: String,
  pub(crate) rp_origin: Url,
  pub(crate) session_binding: String,
  pub(crate) expires_at: Instant,
  pub(crate) state: ChallengeState,
}

pub(crate) static PENDING_CHALLENGES: LazyLock<
  Mutex<BTreeMap<String, PendingChallenge>>,
> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

#[derive(Deserialize)]
pub struct RegisterFinishRequest {
  pub challenge_id: String,
  pub credential: RegisterPublicKeyCredential,
}

#[derive(Deserialize)]
pub struct LoginFinishRequest {
  pub challenge_id: String,
  pub credential: PublicKeyCredential,
}

#[derive(Deserialize)]
pub struct GateLoginBeginRequest {
  pub next: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RpContext {
  pub(crate) rp_id: String,
  pub(crate) rp_origin: Url,
}

impl RpContext {
  pub(crate) fn webauthn(&self) -> Result<Webauthn, ApiError> {
    WebauthnBuilder::new(&self.rp_id, &self.rp_origin)
      .map_err(|_| {
        ApiError::invalid("当前访问域名无法构造通行密钥配置")
          .with_hint("请通过 https 域名或 localhost 访问控制面")
      })?
      .rp_name("Wharf")
      .allow_subdomains(false)
      .allow_any_port(false)
      .timeout(CHALLENGE_TTL)
      .build()
      .map_err(|_| ApiError::internal("初始化通行密钥校验器失败"))
  }
}

/// 按可信代理规则从请求推导控制面的精确 `(rp_id, rp_origin)`。
pub(crate) fn resolve_rp_context(
  peer: IpAddr,
  headers: &HeaderMap,
) -> Result<RpContext, ApiError> {
  let trusted_proxy = source_trust::is_direct_proxy(peer);
  let scheme =
    if trusted_proxy && headers.contains_key("x-forwarded-proto") {
      source_trust::forwarded_proto_with(true, headers).ok_or_else(
        || ApiError::invalid("请求协议头无效，无法使用通行密钥"),
      )?
    } else {
      "http"
    };
  let auth =
    if trusted_proxy && headers.contains_key("x-forwarded-host") {
      source_trust::forwarded_host_with(true, headers)
    } else {
      source_trust::single_header(headers, "host")
        .and_then(source_trust::authority)
    }
    .ok_or_else(|| {
      ApiError::invalid("缺少有效 Host，无法使用通行密钥")
    })?;
  let host = auth.host().to_ascii_lowercase();
  if host.starts_with('[') || host.parse::<IpAddr>().is_ok() {
    return Err(
      ApiError::invalid("IP 地址不支持通行密钥")
        .with_hint("请通过 https 域名或 localhost 访问控制面"),
    );
  }
  if scheme == "http" && host != "localhost" {
    return Err(
      ApiError::invalid("通行密钥需要通过 HTTPS 访问").with_hint(
        "请使用 https 域名，或本地通过 http://localhost 访问",
      ),
    );
  }
  let default_port = if scheme == "https" { 443 } else { 80 };
  let origin_str = match auth.port_u16() {
    Some(p) if p != default_port => format!("{scheme}://{host}:{p}"),
    _ => format!("{scheme}://{host}"),
  };
  let rp_origin = Url::parse(&origin_str).map_err(|_| {
    ApiError::invalid("当前访问地址无效，无法使用通行密钥")
  })?;
  if rp_origin.domain() != Some(host.as_str()) {
    return Err(
      ApiError::invalid("当前访问域名不支持通行密钥")
        .with_hint("请通过标准域名或 localhost 访问控制面"),
    );
  }
  Ok(RpContext {
    rp_id: host,
    rp_origin,
  })
}

pub(crate) fn clean_name(raw: &str) -> Result<String, ApiError> {
  let name = raw.trim();
  let len = name.chars().count();
  if !(1..=64).contains(&len) {
    return Err(ApiError::invalid(
      "通行密钥名称长度须在 1 到 64 个字符之间",
    ));
  }
  if name.chars().any(char::is_control) {
    return Err(ApiError::invalid("通行密钥名称不能包含控制字符"));
  }
  Ok(name.to_string())
}

fn new_passkey_id() -> Result<String, ApiError> {
  let mut buf = [0u8; 12];
  getrandom::fill(&mut buf)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(format!("pk_{}", hex::encode(buf)))
}

pub(crate) fn challenge_cookie_value(
  headers: &HeaderMap,
) -> Option<&str> {
  headers
    .get_all(header::COOKIE)
    .iter()
    .filter_map(|v| v.to_str().ok())
    .flat_map(|v| v.split(';'))
    .find_map(|kv| {
      kv.trim().strip_prefix(&format!("{CHALLENGE_COOKIE}="))
    })
    .filter(|v| !v.is_empty())
}

pub(crate) fn challenge_cookie(
  token: &str,
  peer: IpAddr,
  headers: &HeaderMap,
) -> String {
  format!(
    "{CHALLENGE_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
    CHALLENGE_TTL.as_secs(),
    login::secure_attr(peer, headers),
  )
}

pub(crate) fn expired_challenge_cookie(
  peer: IpAddr,
  headers: &HeaderMap,
) -> String {
  format!(
    "{CHALLENGE_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
    login::secure_attr(peer, headers),
  )
}

pub(crate) fn with_cookie(
  mut resp: Response,
  cookie: String,
) -> Response {
  if let Ok(val) = HeaderValue::from_str(&cookie) {
    resp.headers_mut().append(header::SET_COOKIE, val);
  }
  resp
}

pub(crate) fn insert_challenge(
  entry: PendingChallenge,
) -> Result<String, ApiError> {
  let mut map =
    PENDING_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  map.retain(|_, item| item.expires_at > now);
  if map.len() >= MAX_PENDING_CHALLENGES {
    return Err(ApiError::new(
      ErrorCode::Busy,
      "待验证的通行密钥请求太多，请稍后再试",
    ));
  }
  let id = new_token();
  map.insert(id.clone(), entry);
  Ok(id)
}

/// 原子取出一次性挑战：无论后续验证是否成功，该挑战均立即作废防重放。
pub(crate) fn take_challenge(id: &str) -> Option<PendingChallenge> {
  let mut map =
    PENDING_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  map.retain(|_, item| item.expires_at > now);
  map.remove(id).filter(|item| item.expires_at > now)
}

pub(crate) fn clear_all_challenges() {
  PENDING_CHALLENGES
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clear();
}

pub(crate) fn clear_owner_challenges(
  kind: OwnerKind,
  owner_key: &str,
) {
  let mut map =
    PENDING_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| match &item.state {
    ChallengeState::Register {
      owner_kind,
      owner_key: key,
      ..
    } => !(*owner_kind == kind && key == owner_key),
    ChallengeState::Login { .. } => true,
  });
}

pub(crate) fn clear_session_challenges(session_hash: &str) {
  let mut map =
    PENDING_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| item.session_binding != session_hash);
}

pub(crate) fn clear_session_challenges_by_prefix(prefix: &str) {
  let mut map =
    PENDING_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| {
    !matches!(
      item.purpose,
      ChallengePurpose::AdminRegister
        | ChallengePurpose::SsoUserRegister
    ) || !item.session_binding.starts_with(prefix)
  });
}

pub(crate) fn clear_other_session_challenges(
  keep_session_hash: &str,
) {
  let mut map =
    PENDING_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, item| {
    item.purpose != ChallengePurpose::AdminRegister
      || item.session_binding == keep_session_hash
  });
}

fn has_passkeys_table(c: &Connection) -> Result<bool, ApiError> {
  c.query_row(
    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'passkeys')",
    [],
    |r| r.get(0),
  )
  .map_err(sql_err)
}

pub(crate) fn delete_admin_on(
  c: &Connection,
) -> Result<(), ApiError> {
  if has_passkeys_table(c)? {
    c.execute(
      "DELETE FROM passkeys WHERE owner_kind = ?1",
      [OwnerKind::Admin.as_str()],
    )
    .map_err(sql_err)?;
  }
  let _ = db::set_setting(c, ADMIN_UID_SETTING, None);
  Ok(())
}

pub(crate) fn delete_owner_passkeys_on(
  c: &Connection,
  kind: OwnerKind,
  owner_key: &str,
) -> Result<usize, ApiError> {
  c.execute(
    "DELETE FROM passkeys WHERE owner_kind = ?1 AND owner_key = ?2",
    params![kind.as_str(), owner_key],
  )
  .map_err(sql_err)
}

pub(crate) fn count_for_owner_on(
  c: &Connection,
  kind: OwnerKind,
  owner_key: &str,
) -> Result<u32, ApiError> {
  c.query_row(
    "SELECT COUNT(*) FROM passkeys WHERE owner_kind = ?1 AND owner_key = ?2",
    params![kind.as_str(), owner_key],
    |r| r.get(0),
  )
  .map_err(sql_err)
}

pub(crate) fn counts_for_sso_users_on(
  c: &Connection,
) -> Result<BTreeMap<String, u32>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT owner_key, COUNT(*) FROM passkeys WHERE owner_kind = 'sso_user' GROUP BY owner_key",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
    })
    .map_err(sql_err)?;
  let mut map = BTreeMap::new();
  for row in rows {
    let (sub, count) = row.map_err(sql_err)?;
    map.insert(sub, count);
  }
  Ok(map)
}

pub(crate) fn list_for_owner_on(
  c: &Connection,
  kind: OwnerKind,
  owner_key: &str,
) -> Result<Vec<PasskeyView>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, name, rp_id, created_at, last_used_at
       FROM passkeys
       WHERE owner_kind = ?1 AND owner_key = ?2
       ORDER BY created_at DESC, id DESC",
    )
    .map_err(sql_err)?;
  let items = stmt
    .query_map(params![kind.as_str(), owner_key], |r| {
      Ok(PasskeyView {
        id: r.get(0)?,
        name: r.get(1)?,
        rp_id: r.get(2)?,
        created_at: r.get(3)?,
        last_used_at: r.get(4)?,
      })
    })
    .map_err(sql_err)?
    .collect::<Result<Vec<_>, _>>()
    .map_err(sql_err)?;
  Ok(items)
}

pub(crate) fn existing_cred_ids_on(
  c: &Connection,
  kind: OwnerKind,
  owner_key: &str,
) -> Result<Vec<CredentialID>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT cred_id FROM passkeys WHERE owner_kind = ?1 AND owner_key = ?2",
    )
    .map_err(sql_err)?;
  let raw_ids: Vec<String> = stmt
    .query_map(params![kind.as_str(), owner_key], |r| r.get(0))
    .map_err(sql_err)?
    .collect::<Result<Vec<_>, _>>()
    .map_err(sql_err)?;
  Ok(
    raw_ids
      .into_iter()
      .filter_map(|raw| URL_SAFE_NO_PAD.decode(raw).ok())
      .map(CredentialID::from)
      .collect(),
  )
}

pub(crate) fn ensure_admin_uid_on(
  c: &Connection,
) -> Result<Uuid, ApiError> {
  if let Some(raw) = db::setting(c, ADMIN_UID_SETTING)?
    && let Ok(uid) = Uuid::parse_str(&raw)
  {
    return Ok(uid);
  }
  let uid = Uuid::new_v4();
  db::set_setting(c, ADMIN_UID_SETTING, Some(&uid.to_string()))?;
  Ok(uid)
}

/// 由普通账号稳定无 PII 的 `sub`（`u_<32 hex>`）确定性映射到 WebAuthn `user.id` UUID。
pub(crate) fn sso_user_uid(sub: &str) -> Uuid {
  if let Some(hex_part) = sub.strip_prefix("u_")
    && let Ok(bytes) = hex::decode(hex_part)
    && let Ok(arr) = <[u8; 16]>::try_from(bytes.as_slice())
  {
    return Uuid::from_bytes(arr);
  }
  let digest =
    Sha256::digest(format!("wharf-passkey-uid-v1:{sub}").as_bytes());
  let arr: [u8; 16] = digest[..16].try_into().expect("SHA-256 >= 16");
  Uuid::from_bytes(arr)
}

/// 生成注册挑战 JSON，显式要求可发现凭据（residentKey=required）和用户验证（UV=required）。
pub(crate) fn registration_options_json(
  webauthn: &Webauthn,
  user_uuid: Uuid,
  username: &str,
  display_name: &str,
  exclude: Vec<CredentialID>,
) -> Result<(Value, PasskeyRegistration), ApiError> {
  let exclude = (!exclude.is_empty()).then_some(exclude);
  let (ccr, reg_state) = webauthn
    .start_passkey_registration(
      user_uuid,
      username,
      display_name,
      exclude,
    )
    .map_err(|_| ApiError::internal("生成通行密钥注册挑战失败"))?;
  let mut options =
    serde_json::to_value(&ccr).map_err(db::json_err)?;
  if let Some(sel) = options
    .get_mut("publicKey")
    .and_then(|pk| pk.get_mut("authenticatorSelection"))
    .and_then(Value::as_object_mut)
  {
    sel.insert("residentKey".into(), json!("required"));
    sel.insert("requireResidentKey".into(), json!(true));
  }
  Ok((options, reg_state))
}

/// 生成可发现登录挑战 JSON（不查用户名，不泄露账号是否存在；强制 UV=required）。
pub(crate) fn discoverable_login_options_json(
  webauthn: &Webauthn,
) -> Result<(Value, DiscoverableAuthentication), ApiError> {
  let (rcr, auth_state) = webauthn
    .start_discoverable_authentication()
    .map_err(|_| ApiError::internal("生成通行密钥登录挑战失败"))?;
  let mut options =
    serde_json::to_value(&rcr).map_err(db::json_err)?;
  if let Some(obj) = options.as_object_mut() {
    obj.remove("mediation");
  }
  Ok((options, auth_state))
}

pub(crate) fn save_registered_passkey_on(
  c: &Connection,
  owner_kind: OwnerKind,
  owner_key: &str,
  user_uuid: Uuid,
  name: &str,
  rp_id: &str,
  passkey: &Passkey,
) -> Result<PasskeyView, ApiError> {
  let count = count_for_owner_on(c, owner_kind, owner_key)?;
  if count as usize >= MAX_PASSKEYS_PER_OWNER {
    return Err(ApiError::invalid(format!(
      "每个账号最多注册 {MAX_PASSKEYS_PER_OWNER} 把通行密钥"
    )));
  }
  let cred_id = URL_SAFE_NO_PAD.encode(passkey.cred_id().as_ref());
  let exists: bool = c
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM passkeys WHERE cred_id = ?1)",
      [&cred_id],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if exists {
    return Err(ApiError::new(
      ErrorCode::AlreadyExists,
      "该通行密钥已注册",
    ));
  }
  let id = new_passkey_id()?;
  let now = now_ms();
  let cred_val =
    serde_json::to_value(passkey).map_err(db::json_err)?;
  let initial_count = cred_val
    .get("cred")
    .and_then(|c| c.get("counter"))
    .and_then(Value::as_i64)
    .unwrap_or(0);
  let cred_json =
    serde_json::to_string(&cred_val).map_err(db::json_err)?;
  c.execute(
    "INSERT INTO passkeys
     (id, owner_kind, owner_key, user_uuid, cred_id, name, rp_id, credential_json, sign_count, created_at, last_used_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
    params![
      id,
      owner_kind.as_str(),
      owner_key,
      user_uuid.to_string(),
      cred_id,
      name,
      rp_id,
      cred_json,
      initial_count,
      now,
    ],
  )
  .map_err(sql_err)?;
  Ok(PasskeyView {
    id,
    name: name.to_string(),
    rp_id: rp_id.to_string(),
    created_at: now,
    last_used_at: None,
  })
}

pub(crate) fn rename_passkey_on(
  c: &Connection,
  owner_kind: OwnerKind,
  owner_key: &str,
  id: &str,
  name: &str,
) -> Result<PasskeyView, ApiError> {
  let updated = c
    .execute(
      "UPDATE passkeys SET name = ?1 WHERE id = ?2 AND owner_kind = ?3 AND owner_key = ?4",
      params![name, id, owner_kind.as_str(), owner_key],
    )
    .map_err(sql_err)?;
  if updated == 0 {
    return Err(ApiError::not_found("通行密钥不存在"));
  }
  c.query_row(
    "SELECT id, name, rp_id, created_at, last_used_at FROM passkeys WHERE id = ?1",
    [id],
    |r| {
      Ok(PasskeyView {
        id: r.get(0)?,
        name: r.get(1)?,
        rp_id: r.get(2)?,
        created_at: r.get(3)?,
        last_used_at: r.get(4)?,
      })
    },
  )
  .map_err(sql_err)
}

pub(crate) fn delete_passkey_on(
  c: &Connection,
  owner_kind: OwnerKind,
  owner_key: &str,
  id: &str,
) -> Result<PasskeyDeleteResult, ApiError> {
  let name: Option<String> = c
    .query_row(
      "SELECT name FROM passkeys WHERE id = ?1 AND owner_kind = ?2 AND owner_key = ?3",
      params![id, owner_kind.as_str(), owner_key],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  let Some(name) = name else {
    return Err(ApiError::not_found("通行密钥不存在"));
  };
  c.execute(
    "DELETE FROM passkeys WHERE id = ?1 AND owner_kind = ?2 AND owner_key = ?3",
    params![id, owner_kind.as_str(), owner_key],
  )
  .map_err(sql_err)?;
  Ok(PasskeyDeleteResult {
    id: id.to_string(),
    name,
  })
}

pub(crate) fn map_register_err(err: WebauthnError) -> ApiError {
  match err {
    WebauthnError::UserNotVerified
    | WebauthnError::UserNotPresent => ApiError::invalid(
      "通行密钥必须完成设备用户验证（指纹、面容或 PIN）",
    ),
    WebauthnError::InvalidRPOrigin
    | WebauthnError::InvalidRPIDHash
    | WebauthnError::CredentialCrossOrigin => ApiError::new(
      ErrorCode::Forbidden,
      "通行密钥来源或域名校验失败",
    ),
    WebauthnError::MismatchedChallenge => {
      ApiError::invalid("通行密钥挑战不匹配，请重试")
    }
    _ => ApiError::invalid("通行密钥注册校验失败"),
  }
}
