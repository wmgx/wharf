//! OIDC 自定义 claims 校验、脱敏失败日志、单应用密钥轮换与独立刷新令牌管理。

use std::{
  collections::{BTreeMap, VecDeque},
  sync::{Arc, LazyLock, Mutex, RwLock},
};

use axum::{
  Json,
  body::Bytes,
  extract::{Path, Query, State},
};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::Sha256;
use wharf_api_types::{
  ApiError,
  spec::{OidcClaimScalar, OidcClaimValue},
  view::{
    OidcLogEntry, OidcRevokeResult, OidcRotateRequest,
    OidcRotateResult, Perm,
  },
};

use crate::{
  api::AppError,
  auth::{Auth, hash_token, new_token},
  db::{self, now_ms, sql_err},
  state::AppState,
};

const MAX_LOGS: usize = 20;
const MAX_CLAIMS: usize = 32;
const MAX_CLAIMS_BYTES: usize = 4096;
const MAX_CLAIM_LIST_LEN: usize = 32;
const MAX_CLAIM_TEXT_LEN: usize = 256;
const MAX_ROTATE_GRACE_SECS: u64 = 7 * 86_400;
const REFRESH_TOKEN_TTL_MS: i64 = 30 * 86_400 * 1000;
const REAUTH_TTL_SECS: i64 = 60;
const MAX_REAUTH_ENTRIES: usize = 1000;

/// 协议保留字段，禁止通过应用自定义 claims 覆盖。
pub(crate) const RESERVED_CLAIMS: &[&str] = &[
  "wharf_use",
  "iss",
  "sub",
  "aud",
  "azp",
  "exp",
  "iat",
  "nbf",
  "jti",
  "auth_time",
  "nonce",
  "at_hash",
  "c_hash",
  "sid",
  "client_id",
  "scope",
  "amr",
  "acr",
];

#[derive(Debug, Clone, Default)]
pub(crate) struct ClientSecretState {
  pub version: u32,
  pub rotated_at: Option<i64>,
  pub prev_version: Option<u32>,
  pub prev_expires_at: Option<i64>,
}

static LOGS: LazyLock<Mutex<VecDeque<OidcLogEntry>>> =
  LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_LOGS)));

static CLIENT_SECRETS: LazyLock<
  RwLock<BTreeMap<String, ClientSecretState>>,
> = LazyLock::new(|| RwLock::new(BTreeMap::new()));

static REAUTH: LazyLock<Mutex<BTreeMap<(String, String), i64>>> =
  LazyLock::new(|| Mutex::new(BTreeMap::new()));

fn mac(key: &[u8], text: &str) -> Hmac<Sha256> {
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受任意长度密钥");
  mac.update(text.as_bytes());
  mac
}

pub(crate) fn derive_secret(
  key: &[u8],
  client_id: &str,
  version: u32,
) -> String {
  let label = if version == 0 {
    format!("client:{client_id}")
  } else {
    format!("client:{client_id}:v{version}")
  };
  hex::encode(mac(key, &label).finalize().into_bytes())
}

fn secret_matches_version(
  key: &[u8],
  client_id: &str,
  version: u32,
  candidate: &str,
) -> bool {
  let label = if version == 0 {
    format!("client:{client_id}")
  } else {
    format!("client:{client_id}:v{version}")
  };
  hex::decode(candidate)
    .is_ok_and(|b| mac(key, &label).verify_slice(&b).is_ok())
}

pub(crate) fn load_secret_states(
  c: &Connection,
) -> Result<(), ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT client_id, version, rotated_at, prev_version, prev_expires_at
       FROM oidc_client_secrets",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        ClientSecretState {
          version: r.get::<_, u32>(1)?,
          rotated_at: Some(r.get::<_, i64>(2)?),
          prev_version: r.get::<_, Option<u32>>(3)?,
          prev_expires_at: r.get::<_, Option<i64>>(4)?,
        },
      ))
    })
    .map_err(sql_err)?;
  let mut map = BTreeMap::new();
  for row in rows {
    let (id, st) = row.map_err(sql_err)?;
    map.insert(id, st);
  }
  *CLIENT_SECRETS.write().unwrap_or_else(|e| e.into_inner()) = map;
  Ok(())
}

pub(crate) fn secret_state(client_id: &str) -> ClientSecretState {
  CLIENT_SECRETS
    .read()
    .unwrap_or_else(|e| e.into_inner())
    .get(client_id)
    .cloned()
    .unwrap_or_default()
}

pub(crate) fn drop_secret_state(client_id: &str) {
  CLIENT_SECRETS
    .write()
    .unwrap_or_else(|e| e.into_inner())
    .remove(client_id);
}

pub(crate) fn current_secret(key: &[u8], client_id: &str) -> String {
  let st = secret_state(client_id);
  derive_secret(key, client_id, st.version)
}

pub(crate) fn verify_secret(
  key: &[u8],
  client_id: &str,
  candidate: &str,
  now_millis: i64,
) -> bool {
  let st = secret_state(client_id);
  if secret_matches_version(key, client_id, st.version, candidate) {
    return true;
  }
  if let (Some(prev), Some(exp)) =
    (st.prev_version, st.prev_expires_at)
    && exp > now_millis
  {
    return secret_matches_version(key, client_id, prev, candidate);
  }
  false
}

/// 校验客户端自定义 claims 的键名、保留字段、值大小与总长度。
pub(crate) fn validate_claims(
  host: &str,
  claims: &BTreeMap<String, OidcClaimValue>,
) -> Result<(), ApiError> {
  let fail =
    |msg: &str| ApiError::invalid(format!("域名 {host}：{msg}"));
  if claims.len() > MAX_CLAIMS {
    return Err(fail("OIDC 自定义 claims 最多 32 个"));
  }
  let check_scalar = |s: &OidcClaimScalar| -> Result<(), ApiError> {
    if let OidcClaimScalar::Text(text) = s
      && text.chars().count() > MAX_CLAIM_TEXT_LEN
    {
      return Err(fail("OIDC 自定义 claim 字符串最长 256 个字符"));
    }
    Ok(())
  };
  for (key, value) in claims {
    let valid_key = (1..=64).contains(&key.len())
      && key
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
      && key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b));
    if !valid_key {
      return Err(fail(&format!("OIDC claim 名字 {key} 写得不对")));
    }
    if RESERVED_CLAIMS.contains(&key.as_str()) {
      return Err(fail(&format!(
        "OIDC claim {key} 是保留字段，不能自定义覆盖"
      )));
    }
    match value {
      OidcClaimValue::Scalar(s) => check_scalar(s)?,
      OidcClaimValue::List(items) => {
        if items.len() > MAX_CLAIM_LIST_LEN {
          return Err(fail(&format!(
            "OIDC claim {key} 列表最多 {MAX_CLAIM_LIST_LEN} 项"
          )));
        }
        for item in items {
          check_scalar(item)?;
        }
      }
    }
  }
  let size = serde_json::to_vec(claims).map(|v| v.len()).unwrap_or(0);
  if size > MAX_CLAIMS_BYTES {
    return Err(fail("OIDC 自定义 claims 总大小不能超过 4KB"));
  }
  Ok(())
}

/// 将客户端自定义 claims 合并到输出 JSON Map（始终跳过保留字段）。
pub(crate) fn apply_custom_claims(
  target: &mut Map<String, Value>,
  claims: &BTreeMap<String, OidcClaimValue>,
) {
  for (k, v) in claims {
    if !RESERVED_CLAIMS.contains(&k.as_str()) {
      target.insert(k.clone(), v.to_json_value());
    }
  }
}

/// 剥离 URI 中的查询参数和片段，仅保留协议/主机/路径供排障日志展示。
pub(crate) fn sanitize_uri_for_log(raw: &str) -> String {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return "(空)".into();
  }
  if let Ok(mut u) = reqwest::Url::parse(trimmed) {
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.set_query(None);
    u.set_fragment(None);
    return u.to_string();
  }
  trimmed
    .split(['?', '#'])
    .next()
    .unwrap_or("")
    .chars()
    .take(160)
    .collect()
}

/// 记录一条脱敏的 OIDC 失败调试日志到环形缓冲区（最多 20 条）。
pub(crate) fn record_failure(
  endpoint: &str,
  client_id: Option<&str>,
  error: &str,
  detail: impl Into<String>,
) {
  let raw_detail = detail.into();
  let redacted = crate::log_redact::redact_text(&raw_detail)
    .chars()
    .take(300)
    .collect();
  let entry = OidcLogEntry {
    at: now_ms(),
    endpoint: endpoint.to_string(),
    client_id: client_id
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(|s| s.chars().take(128).collect()),
    error: error.to_string(),
    detail: redacted,
  };
  let mut logs = LOGS.lock().unwrap_or_else(|e| e.into_inner());
  if logs.len() >= MAX_LOGS {
    logs.pop_front();
  }
  logs.push_back(entry);
}

#[derive(Deserialize)]
pub struct LogsQuery {
  client_id: Option<String>,
}

pub async fn list_logs(
  auth: Auth,
  Query(q): Query<LogsQuery>,
) -> Result<Json<Vec<OidcLogEntry>>, AppError> {
  auth.require(Perm::Admin)?;
  let filter = q
    .client_id
    .as_deref()
    .map(wharf_api_types::normalize_host)
    .filter(|s| !s.is_empty());
  let logs = LOGS.lock().unwrap_or_else(|e| e.into_inner());
  let out: Vec<OidcLogEntry> = logs
    .iter()
    .rev()
    .filter(|entry| {
      filter.as_deref().is_none_or(|h| {
        entry
          .client_id
          .as_deref()
          .is_some_and(|cid| cid.eq_ignore_ascii_case(h))
      })
    })
    .cloned()
    .collect();
  Ok(Json(out))
}

pub async fn rotate_secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
  body: Bytes,
) -> Result<Json<OidcRotateResult>, AppError> {
  auth.require(Perm::Admin)?;
  let host = wharf_api_types::normalize_host(&host);
  let req: OidcRotateRequest = if body.is_empty() {
    OidcRotateRequest::default()
  } else {
    serde_json::from_slice(&body)
      .map_err(|_| ApiError::invalid("轮换请求体格式不对"))?
  };
  let grace_secs = req.grace_secs.unwrap_or(0);
  if grace_secs > MAX_ROTATE_GRACE_SECS {
    return Err(
      ApiError::invalid("旧密钥宽限期最长 7 天（604800 秒）").into(),
    );
  }
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(resolved) =
    super::resolve_client(&s.db, &snap.world, &host).await?
  else {
    return Err(
      ApiError::not_found(format!("域名 {host} 没有用 oidc 方式"))
        .into(),
    );
  };
  let spec = resolved.spec();
  if spec.public_client {
    return Err(
      ApiError::invalid(format!(
        "客户端 {host} 是公开客户端（PKCE），没有 client_secret 可轮换"
      ))
      .into(),
    );
  }
  let now = now_ms();
  let host_db = host.clone();
  let updated = s
    .db
    .call(move |c| {
      let current_ver: u32 = c
        .query_row(
          "SELECT version FROM oidc_client_secrets WHERE client_id = ?1",
          [&host_db],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?
        .unwrap_or(0);
      let next_ver = current_ver.saturating_add(1);
      let (prev_version, prev_expires_at) = if grace_secs > 0 {
        (Some(current_ver), Some(now + grace_secs as i64 * 1000))
      } else {
        (None, None)
      };
      c.execute(
        "INSERT INTO oidc_client_secrets (client_id, version, rotated_at, prev_version, prev_expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (client_id) DO UPDATE SET
           version = excluded.version,
           rotated_at = excluded.rotated_at,
           prev_version = excluded.prev_version,
           prev_expires_at = excluded.prev_expires_at",
        params![host_db, next_ver, now, prev_version, prev_expires_at],
      )
      .map_err(sql_err)?;
      Ok(ClientSecretState {
        version: next_ver,
        rotated_at: Some(now),
        prev_version,
        prev_expires_at,
      })
    })
    .await?;
  CLIENT_SECRETS
    .write()
    .unwrap_or_else(|e| e.into_inner())
    .insert(host.clone(), updated.clone());
  crate::log_redact::refresh(&s.db).await;
  let (secret_ref, next) = if resolved.is_standalone() {
    let tip = if updated.prev_expires_at.is_some() {
      "新密钥已生效，旧密钥将在宽限期内继续有效；请到应用侧更新 client_secret"
        .to_string()
    } else {
      "新密钥已生效，旧密钥已立即失效；请到应用侧更新 client_secret"
        .to_string()
    };
    (String::new(), tip)
  } else {
    let secret_ref = format!("[[{}]]", super::secret_name(&host));
    let tip = if updated.prev_expires_at.is_some() {
      format!(
        "新密钥已写入 {secret_ref}，旧密钥将在宽限期内继续有效；请执行 wharf plan --apply 重部署引用该密钥的服务"
      )
    } else {
      format!(
        "新密钥已写入 {secret_ref}，旧密钥已立即失效；请执行 wharf plan --apply 重部署引用该密钥的服务"
      )
    };
    (secret_ref, tip)
  };
  Ok(Json(OidcRotateResult {
    client_id: host,
    version: updated.version,
    secret_ref,
    rotated_at: now,
    prev_expires_at: updated.prev_expires_at,
    next,
  }))
}

pub(crate) fn cleanup_expired_secret_prevs(
  c: &Connection,
  now_millis: i64,
) -> Result<usize, ApiError> {
  let n = c
    .execute(
      "UPDATE oidc_client_secrets
       SET prev_version = NULL, prev_expires_at = NULL
       WHERE prev_expires_at IS NOT NULL AND prev_expires_at <= ?1",
      [now_millis],
    )
    .map_err(sql_err)?;
  if n > 0 {
    load_secret_states(c)?;
  }
  Ok(n)
}

pub(crate) enum RotateRefreshOutcome {
  Ok {
    new_token: String,
    scope: String,
    auth_time: i64,
    user_sub: Option<String>,
  },
  Reused,
  Invalid,
}

pub(crate) fn issue_refresh_token(
  c: &Connection,
  client_id: &str,
  session_hash: &str,
  scope: &str,
  auth_time: i64,
  now_millis: i64,
) -> Result<String, ApiError> {
  issue_refresh_token_for(
    c,
    client_id,
    session_hash,
    scope,
    auth_time,
    now_millis,
    None,
  )
}

pub(crate) fn issue_refresh_token_for(
  c: &Connection,
  client_id: &str,
  session_hash: &str,
  scope: &str,
  auth_time: i64,
  now_millis: i64,
  user_sub: Option<&str>,
) -> Result<String, ApiError> {
  let raw = new_token();
  let family = new_token();
  let hash = hash_token(&raw);
  let expires_at = now_millis + REFRESH_TOKEN_TTL_MS;
  c.execute(
    "INSERT INTO oidc_refresh_tokens
     (hash, family, client_id, session_hash, scope, auth_time, created_at, expires_at, user_sub)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    params![
      hash,
      family,
      client_id,
      session_hash,
      scope,
      auth_time,
      now_millis,
      expires_at,
      user_sub
    ],
  )
  .map_err(sql_err)?;
  Ok(raw)
}

struct StoredRefresh {
  family: String,
  session_hash: String,
  scope: String,
  auth_time: i64,
  expires_at: i64,
  used_at: Option<i64>,
  revoked_at: Option<i64>,
  user_sub: Option<String>,
}

pub(crate) fn rotate_refresh_token(
  c: &Connection,
  client_id: &str,
  raw_token: &str,
  now_millis: i64,
) -> Result<RotateRefreshOutcome, ApiError> {
  let hash = hash_token(raw_token);
  let tx = c.unchecked_transaction().map_err(sql_err)?;
  let row = tx
    .query_row(
      "SELECT family, session_hash, scope, auth_time, expires_at, used_at, revoked_at, user_sub
       FROM oidc_refresh_tokens
       WHERE hash = ?1 AND client_id = ?2",
      params![hash, client_id],
      |r| {
        Ok(StoredRefresh {
          family: r.get(0)?,
          session_hash: r.get(1)?,
          scope: r.get(2)?,
          auth_time: r.get(3)?,
          expires_at: r.get(4)?,
          used_at: r.get(5)?,
          revoked_at: r.get(6)?,
          user_sub: r.get(7)?,
        })
      },
    )
    .optional()
    .map_err(sql_err)?;
  let Some(row) = row else {
    return Ok(RotateRefreshOutcome::Invalid);
  };
  if row.revoked_at.is_some() || row.expires_at <= now_millis {
    return Ok(RotateRefreshOutcome::Invalid);
  }
  if let Some(sub) = &row.user_sub {
    let allowed = crate::sso_users::lookup_by_sub(&tx, sub)?
      .is_some_and(|u| u.enabled && u.allows_oidc(client_id));
    if !allowed {
      tx.execute(
        "UPDATE oidc_refresh_tokens SET revoked_at = ?1
         WHERE family = ?2 AND revoked_at IS NULL",
        params![now_millis, row.family],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      return Ok(RotateRefreshOutcome::Invalid);
    }
  }
  if row.used_at.is_some() {
    tx.execute(
      "UPDATE oidc_refresh_tokens SET revoked_at = ?1
       WHERE family = ?2 AND revoked_at IS NULL",
      params![now_millis, row.family],
    )
    .map_err(sql_err)?;
    tx.commit().map_err(sql_err)?;
    return Ok(RotateRefreshOutcome::Reused);
  }
  let marked = tx
    .execute(
      "UPDATE oidc_refresh_tokens SET used_at = ?1
       WHERE hash = ?2 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?1",
      params![now_millis, hash],
    )
    .map_err(sql_err)?;
  if marked != 1 {
    return Ok(RotateRefreshOutcome::Invalid);
  }
  let new_raw = new_token();
  let new_hash = hash_token(&new_raw);
  let next_exp = now_millis + REFRESH_TOKEN_TTL_MS;
  tx.execute(
    "INSERT INTO oidc_refresh_tokens
     (hash, family, client_id, session_hash, scope, auth_time, created_at, expires_at, user_sub)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    params![
      new_hash,
      row.family,
      client_id,
      row.session_hash,
      row.scope,
      row.auth_time,
      now_millis,
      next_exp,
      row.user_sub
    ],
  )
  .map_err(sql_err)?;
  tx.commit().map_err(sql_err)?;
  Ok(RotateRefreshOutcome::Ok {
    new_token: new_raw,
    scope: row.scope,
    auth_time: row.auth_time,
    user_sub: row.user_sub,
  })
}

const REVOCATIONS_SETTING: &str = "oidc.revocations";
const REVOCATION_ALL_KEY: &str = "_all";

fn load_revocations(
  c: &Connection,
) -> Result<BTreeMap<String, i64>, ApiError> {
  db::setting(c, REVOCATIONS_SETTING)?.map_or_else(
    || Ok(BTreeMap::new()),
    |raw| {
      serde_json::from_str(&raw)
        .map_err(|_| ApiError::internal("OIDC 吊销记录格式不对"))
    },
  )
}

fn save_revocations(
  c: &Connection,
  map: &BTreeMap<String, i64>,
) -> Result<(), ApiError> {
  if map.is_empty() {
    return db::set_setting(c, REVOCATIONS_SETTING, None);
  }
  let raw = serde_json::to_string(map)
    .map_err(|_| ApiError::internal("无法保存 OIDC 吊销记录"))?;
  db::set_setting(c, REVOCATIONS_SETTING, Some(&raw))
}

fn prune_revocations(map: &mut BTreeMap<String, i64>, now_secs: i64) {
  map.retain(|_, ts| *ts > now_secs - super::TOKEN_TTL);
}

fn record_revocation_key(
  c: &Connection,
  key: &str,
  now_secs: i64,
) -> Result<(), ApiError> {
  let mut map = load_revocations(c)?;
  prune_revocations(&mut map, now_secs);
  let entry = map.entry(key.to_string()).or_insert(now_secs);
  *entry = (*entry).max(now_secs);
  save_revocations(c, &map)
}

pub(crate) fn record_all_revocation(
  c: &Connection,
  now_secs: i64,
) -> Result<(), ApiError> {
  record_revocation_key(c, REVOCATION_ALL_KEY, now_secs)
}

pub(crate) fn record_client_revocation(
  c: &Connection,
  client_id: &str,
  now_secs: i64,
) -> Result<(), ApiError> {
  record_revocation_key(c, client_id, now_secs)
}

pub(crate) fn cleanup_revocations(
  c: &Connection,
  now_secs: i64,
) -> Result<(), ApiError> {
  let mut map = load_revocations(c)?;
  let before = map.len();
  prune_revocations(&mut map, now_secs);
  if map.len() != before {
    save_revocations(c, &map)?;
  }
  Ok(())
}

pub(crate) fn is_access_token_revoked(
  c: &Connection,
  client_id: &str,
  iat: i64,
  now_secs: i64,
) -> Result<bool, ApiError> {
  let mut map = load_revocations(c)?;
  prune_revocations(&mut map, now_secs);
  Ok(
    map
      .get(REVOCATION_ALL_KEY)
      .is_some_and(|cutoff| iat <= *cutoff)
      || map.get(client_id).is_some_and(|cutoff| iat <= *cutoff),
  )
}

pub(crate) fn is_user_token_revoked(
  c: &Connection,
  client_id: &str,
  user_sub: &str,
  iat: i64,
  now_secs: i64,
) -> Result<bool, ApiError> {
  let mut map = load_revocations(c)?;
  prune_revocations(&mut map, now_secs);
  let user_key = format!("user:{user_sub}");
  Ok(
    map
      .get(REVOCATION_ALL_KEY)
      .is_some_and(|cutoff| iat <= *cutoff)
      || map.get(client_id).is_some_and(|cutoff| iat <= *cutoff)
      || map.get(&user_key).is_some_and(|cutoff| iat <= *cutoff),
  )
}

pub(crate) fn revoke_user_tokens(
  c: &Connection,
  user_sub: &str,
  now_millis: i64,
) -> Result<usize, ApiError> {
  let count = c
    .execute(
      "UPDATE oidc_refresh_tokens SET revoked_at = ?1
       WHERE user_sub = ?2 AND revoked_at IS NULL AND used_at IS NULL AND expires_at > ?1",
      params![now_millis, user_sub],
    )
    .map_err(sql_err)?;
  record_revocation_key(
    c,
    &format!("user:{user_sub}"),
    now_millis / 1000,
  )?;
  Ok(count)
}

pub(crate) fn revoke_user_client_tokens(
  c: &Connection,
  user_sub: &str,
  client_id: &str,
  now_millis: i64,
) -> Result<usize, ApiError> {
  let count = c
    .execute(
      "UPDATE oidc_refresh_tokens SET revoked_at = ?1
       WHERE user_sub = ?2 AND client_id = ?3 AND revoked_at IS NULL AND used_at IS NULL AND expires_at > ?1",
      params![now_millis, user_sub, client_id],
    )
    .map_err(sql_err)?;
  record_revocation_key(
    c,
    &format!("user:{user_sub}"),
    now_millis / 1000,
  )?;
  Ok(count)
}

pub(crate) fn revoke_client_tokens(
  c: &Connection,
  client_id: &str,
  now_millis: i64,
) -> Result<usize, ApiError> {
  let count = c
    .execute(
      "UPDATE oidc_refresh_tokens SET revoked_at = ?1
       WHERE client_id = ?2 AND revoked_at IS NULL AND used_at IS NULL AND expires_at > ?1",
      params![now_millis, client_id],
    )
    .map_err(sql_err)?;
  record_client_revocation(c, client_id, now_millis / 1000)?;
  Ok(count)
}

pub(crate) fn revoke_all_tokens(
  c: &Connection,
  now_millis: i64,
) -> Result<usize, ApiError> {
  let count = c
    .execute(
      "UPDATE oidc_refresh_tokens SET revoked_at = ?1 WHERE revoked_at IS NULL",
      [now_millis],
    )
    .map_err(sql_err)?;
  record_all_revocation(c, now_millis / 1000)?;
  Ok(count)
}

pub(crate) fn active_refresh_counts(
  c: &Connection,
  now_millis: i64,
) -> Result<BTreeMap<String, usize>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT client_id, COUNT(*) FROM oidc_refresh_tokens
       WHERE revoked_at IS NULL AND used_at IS NULL AND expires_at > ?1
       GROUP BY client_id",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([now_millis], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, usize>(1)?))
    })
    .map_err(sql_err)?;
  let mut counts = BTreeMap::new();
  for row in rows {
    let (id, count) = row.map_err(sql_err)?;
    counts.insert(id, count);
  }
  Ok(counts)
}

pub(crate) fn cleanup_refresh_tokens(
  c: &Connection,
  now_millis: i64,
) -> Result<usize, ApiError> {
  let keep_cutoff = now_millis - 86_400 * 1000;
  c.execute(
    "DELETE FROM oidc_refresh_tokens
     WHERE expires_at <= ?1
        OR (revoked_at IS NOT NULL AND revoked_at <= ?1)
        OR (used_at IS NOT NULL AND used_at <= ?1)",
    [keep_cutoff],
  )
  .map_err(sql_err)
}

pub async fn revoke_client(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
) -> Result<Json<OidcRevokeResult>, AppError> {
  auth.require(Perm::Admin)?;
  let host = wharf_api_types::normalize_host(&host);
  let snap = crate::snapshot::load(&s.db).await?;
  if super::resolve_client(&s.db, &snap.world, &host)
    .await?
    .is_none()
  {
    return Err(
      ApiError::not_found(format!("域名 {host} 没有用 oidc 方式"))
        .into(),
    );
  }
  let now = now_ms();
  let host_db = host.clone();
  let revoked_tokens = s
    .db
    .call(move |c| revoke_client_tokens(c, &host_db, now))
    .await?;
  let revoked_codes = super::remove_codes_for_client(&host);
  Ok(Json(OidcRevokeResult {
    client_id: host,
    revoked_tokens,
    revoked_codes,
  }))
}

pub(crate) fn mark_reauth(
  session_hash: &str,
  client_id: &str,
  now_secs: i64,
) {
  let mut map = REAUTH.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, exp| *exp > now_secs);
  if map.len() >= MAX_REAUTH_ENTRIES
    && let Some(first) = map.keys().next().cloned()
  {
    map.remove(&first);
  }
  map.insert(
    (session_hash.to_string(), client_id.to_string()),
    now_secs + REAUTH_TTL_SECS,
  );
}

pub(crate) fn take_reauth(
  session_hash: &str,
  client_id: &str,
  now_secs: i64,
) -> bool {
  let mut map = REAUTH.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, exp| *exp > now_secs);
  map
    .remove(&(session_hash.to_string(), client_id.to_string()))
    .is_some_and(|exp| exp > now_secs)
}

pub(crate) fn clear_reauth() {
  REAUTH.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
pub(crate) fn reset_test_state() {
  LOGS.lock().unwrap_or_else(|e| e.into_inner()).clear();
  CLIENT_SECRETS
    .write()
    .unwrap_or_else(|e| e.into_inner())
    .clear();
  clear_reauth();
}
