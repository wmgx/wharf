//! 不绑定域名的独立 OIDC 客户端（给手机 App、桌面工具、独立代理等使用）。

use std::{collections::BTreeMap, sync::Arc};

use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use wharf_api_types::{
  ApiError,
  spec::{OidcClaimValue, OidcClientSpec},
  view::{
    OidcClientView, OidcRevokeResult, OidcStandaloneClientRequest,
    Perm,
  },
};

use crate::{
  api::AppError,
  auth::Auth,
  db::{now_ms, sql_err},
  state::AppState,
};

pub const MIN_ACCESS_TOKEN_TTL_SECS: u64 = 60;
pub const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 3600;
pub const DEFAULT_STANDALONE_TTL_SECS: u64 = 300;

const RESERVED_IDS: &[&str] = &[
  "logs", "rotate", "revoke", "add", "edit", "rm", "list", "clients",
];

pub const MIGRATION: &str = r#"
CREATE TABLE oidc_clients (
  client_id TEXT PRIMARY KEY,
  name TEXT,
  redirect_uris TEXT NOT NULL,
  public_client INTEGER NOT NULL DEFAULT 1,
  access_token_ttl_secs INTEGER NOT NULL DEFAULT 300,
  claims TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone)]
pub(crate) struct StandaloneClient {
  pub client_id: String,
  pub name: Option<String>,
  pub spec: OidcClientSpec,
}

pub(crate) fn validate_ttl(ttl: Option<u64>) -> Result<(), ApiError> {
  if let Some(secs) = ttl
    && !(MIN_ACCESS_TOKEN_TTL_SECS..=MAX_ACCESS_TOKEN_TTL_SECS)
      .contains(&secs)
  {
    return Err(ApiError::invalid(format!(
      "access_token 有效期须在 {MIN_ACCESS_TOKEN_TTL_SECS} 到 {MAX_ACCESS_TOKEN_TTL_SECS} 秒之间"
    )));
  }
  Ok(())
}

pub(crate) fn validate_client_id(
  raw: &str,
) -> Result<String, ApiError> {
  let id = raw.trim().to_ascii_lowercase();
  if id.is_empty() || id.len() > 64 {
    return Err(ApiError::invalid(
      "client_id 长度须在 1 到 64 个字符之间",
    ));
  }
  if RESERVED_IDS.contains(&id.as_str())
    || !super::allowed_client_id(&id)
  {
    return Err(ApiError::invalid(format!(
      "client_id 不能使用保留字 {id}"
    )));
  }
  let bytes = id.as_bytes();
  if !bytes[0].is_ascii_alphanumeric()
    || id.ends_with('.')
    || id.contains("..")
    || !id.chars().all(|c| {
      c.is_ascii_lowercase()
        || c.is_ascii_digit()
        || matches!(c, '-' | '_' | '.')
    })
  {
    return Err(ApiError::invalid(
      "client_id 只能用小写字母、数字、-、_、.，以字母或数字开头，不能以 . 结尾",
    ));
  }
  Ok(id)
}

fn is_loopback_host(host: &str) -> bool {
  matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

pub(crate) fn validate_redirect_uri(raw: &str) -> bool {
  if raw.is_empty() || raw.chars().any(|c| c.is_control() || c == ' ')
  {
    return false;
  }
  reqwest::Url::parse(raw).is_ok_and(|u| {
    let custom = !matches!(
      u.scheme(),
      "http" | "https" | "javascript" | "data" | "file" | "vbscript"
    );
    let https = u.scheme() == "https" && u.host_str().is_some();
    let loopback = u.scheme() == "http"
      && u.host_str().is_some_and(is_loopback_host);
    u.fragment().is_none()
      && u.username().is_empty()
      && u.password().is_none()
      && (custom || https || loopback)
  })
}

/// 精确匹配回调地址；对未写端口的本机回环 http 地址，按 RFC 8252 允许任意端口。
pub(crate) fn redirect_matches(
  allowed: &[String],
  requested: &str,
) -> bool {
  if allowed.iter().any(|u| u == requested) {
    return true;
  }
  let Ok(req) = reqwest::Url::parse(requested) else {
    return false;
  };
  if req.scheme() != "http"
    || !req.host_str().is_some_and(is_loopback_host)
    || req.fragment().is_some()
    || !req.username().is_empty()
    || req.password().is_some()
  {
    return false;
  }
  allowed.iter().any(|raw| {
    reqwest::Url::parse(raw).is_ok_and(|a| {
      a.scheme() == "http"
        && a.port().is_none()
        && a.host_str() == req.host_str()
        && a.path() == req.path()
        && a.query() == req.query()
    })
  })
}

fn clean_name(
  raw: Option<String>,
) -> Result<Option<String>, ApiError> {
  let Some(name) = raw.map(|s| s.trim().to_string()) else {
    return Ok(None);
  };
  if name.is_empty() {
    return Ok(None);
  }
  if name.chars().count() > 64 {
    return Err(ApiError::invalid("备注名最多 64 个字"));
  }
  Ok(Some(name))
}

fn clean_redirects(uris: &[String]) -> Result<Vec<String>, ApiError> {
  if !(1..=10).contains(&uris.len()) {
    return Err(ApiError::invalid("回调地址须为 1 到 10 个"));
  }
  let mut out = Vec::with_capacity(uris.len());
  for raw in uris {
    let uri = raw.trim().to_string();
    if !validate_redirect_uri(&uri) {
      return Err(ApiError::invalid(format!(
        "回调地址 {uri} 不合法：支持自定义协议、https 地址或本机回环 http 地址"
      )));
    }
    if !out.contains(&uri) {
      out.push(uri);
    }
  }
  Ok(out)
}

fn parse_row(
  client_id: String,
  name: Option<String>,
  redirect_uris_json: String,
  public_client: i64,
  ttl: i64,
  claims_json: String,
) -> Result<StandaloneClient, ApiError> {
  let redirect_uris: Vec<String> =
    serde_json::from_str(&redirect_uris_json).map_err(|e| {
      ApiError::internal(format!("回调地址解析失败：{e}"))
    })?;
  let claims: BTreeMap<String, OidcClaimValue> =
    serde_json::from_str(&claims_json).map_err(|e| {
      ApiError::internal(format!("claims 解析失败：{e}"))
    })?;
  let ttl_secs = u64::try_from(ttl)
    .ok()
    .filter(|v| {
      (MIN_ACCESS_TOKEN_TTL_SECS..=MAX_ACCESS_TOKEN_TTL_SECS)
        .contains(v)
    })
    .unwrap_or(DEFAULT_STANDALONE_TTL_SECS);
  Ok(StandaloneClient {
    client_id,
    name,
    spec: OidcClientSpec {
      redirect_uris,
      public_client: public_client != 0,
      claims,
      access_token_ttl_secs: Some(ttl_secs),
    },
  })
}

pub(crate) fn list(
  c: &Connection,
) -> Result<Vec<StandaloneClient>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT client_id, name, redirect_uris, public_client, access_token_ttl_secs, claims
       FROM oidc_clients ORDER BY client_id",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, Option<String>>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, i64>(3)?,
        r.get::<_, i64>(4)?,
        r.get::<_, String>(5)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (id, name, uris, pub_c, ttl, claims) =
      row.map_err(sql_err)?;
    out.push(parse_row(id, name, uris, pub_c, ttl, claims)?);
  }
  Ok(out)
}

pub(crate) fn get(
  c: &Connection,
  client_id: &str,
) -> Result<Option<StandaloneClient>, ApiError> {
  let row = c
    .query_row(
      "SELECT client_id, name, redirect_uris, public_client, access_token_ttl_secs, claims
       FROM oidc_clients WHERE client_id = ?1",
      [client_id],
      |r| {
        Ok((
          r.get::<_, String>(0)?,
          r.get::<_, Option<String>>(1)?,
          r.get::<_, String>(2)?,
          r.get::<_, i64>(3)?,
          r.get::<_, i64>(4)?,
          r.get::<_, String>(5)?,
        ))
      },
    )
    .optional()
    .map_err(sql_err)?;
  match row {
    Some((id, name, uris, pub_c, ttl, claims)) => {
      Ok(Some(parse_row(id, name, uris, pub_c, ttl, claims)?))
    }
    None => Ok(None),
  }
}

pub(crate) fn exists(
  c: &Connection,
  client_id: &str,
) -> Result<bool, ApiError> {
  let found: Option<i64> = c
    .query_row(
      "SELECT 1 FROM oidc_clients WHERE client_id = ?1",
      [client_id],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  Ok(found.is_some())
}

pub(crate) fn post_logout_allowed(
  c: &Connection,
  uri: &str,
) -> Result<bool, ApiError> {
  let Ok(parsed) = reqwest::Url::parse(uri) else {
    return Ok(false);
  };
  if uri.chars().any(|ch| ch.is_control() || ch == ' ')
    || parsed.fragment().is_some()
    || !parsed.username().is_empty()
    || parsed.password().is_some()
  {
    return Ok(false);
  }
  for client in list(c)? {
    if redirect_matches(&client.spec.redirect_uris, uri) {
      return Ok(true);
    }
    if parsed.scheme() == "https" {
      let same_origin = client.spec.redirect_uris.iter().any(|raw| {
        reqwest::Url::parse(raw).is_ok_and(|u| {
          u.scheme() == "https"
            && u.host_str() == parsed.host_str()
            && u.port_or_known_default()
              == parsed.port_or_known_default()
        })
      });
      if same_origin {
        return Ok(true);
      }
    }
  }
  Ok(false)
}

/// 把非公开独立客户端的派生密钥加入日志打码表，避免明文密钥出现在日志里。
pub(crate) fn insert_confidential_secrets(
  c: &Connection,
  out: &mut BTreeMap<String, String>,
) -> Result<(), ApiError> {
  let Some(key) = super::CLIENT_KEY.get() else {
    return Ok(());
  };
  for client in list(c)? {
    if !client.spec.public_client {
      out.insert(
        format!("__OIDC_STANDALONE_{}", client.client_id),
        super::client_secret(key, &client.client_id),
      );
    }
  }
  Ok(())
}

pub(crate) fn build_view(
  item: &StandaloneClient,
  counts: &BTreeMap<String, usize>,
  now: i64,
) -> OidcClientView {
  let st = super::ops::secret_state(&item.client_id);
  let prev_expires_at = st.prev_expires_at.filter(|exp| *exp > now);
  OidcClientView {
    client_id: item.client_id.clone(),
    secret_ref: String::new(),
    redirect_uris: item.spec.redirect_uris.clone(),
    public: false,
    public_client: item.spec.public_client,
    claims: item.spec.claims.clone(),
    secret_version: st.version,
    secret_rotated_at: st.rotated_at,
    secret_prev_expires_at: prev_expires_at,
    active_refresh_tokens: counts
      .get(&item.client_id)
      .copied()
      .unwrap_or(0),
    standalone: true,
    name: item.name.clone(),
    access_token_ttl_secs: Some(
      item
        .spec
        .access_token_ttl_secs
        .unwrap_or(DEFAULT_STANDALONE_TTL_SECS),
    ),
  }
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<OidcStandaloneClientRequest>,
) -> Result<Json<OidcClientView>, AppError> {
  auth.require(Perm::Admin)?;
  let raw_id = req
    .client_id
    .as_deref()
    .ok_or_else(|| ApiError::invalid("缺少 client_id"))?;
  let id = validate_client_id(raw_id)?;
  let name = clean_name(req.name)?;
  let redirect_uris = clean_redirects(&req.redirect_uris)?;
  let public_client = req.public_client.unwrap_or(true);
  validate_ttl(req.access_token_ttl_secs)?;
  let ttl = req
    .access_token_ttl_secs
    .unwrap_or(DEFAULT_STANDALONE_TTL_SECS);
  super::ops::validate_claims(&id, &req.claims)?;

  let snap = crate::snapshot::load(&s.db).await?;
  if snap.world.routes.contains_key(&id) {
    return Err(
      ApiError::invalid(format!(
        "client_id {id} 与已有路由域名重名，请换一个名称"
      ))
      .into(),
    );
  }

  let now = now_ms();
  let uris_json = serde_json::to_string(&redirect_uris)
    .map_err(|e| ApiError::internal(format!("序列化失败：{e}")))?;
  let claims_json = serde_json::to_string(&req.claims)
    .map_err(|e| ApiError::internal(format!("序列化失败：{e}")))?;
  let id_db = id.clone();
  let name_db = name.clone();
  let counts = s
    .db
    .call(move |c| {
      if exists(c, &id_db)? {
        return Err(ApiError::invalid(format!(
          "独立 OIDC 客户端 {id_db} 已存在"
        )));
      }
      c.execute(
        "INSERT INTO oidc_clients
           (client_id, name, redirect_uris, public_client, access_token_ttl_secs, claims, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![
          id_db,
          name_db,
          uris_json,
          i64::from(public_client),
          ttl as i64,
          claims_json,
          now
        ],
      )
      .map_err(sql_err)?;
      super::ops::active_refresh_counts(c, now)
    })
    .await?;

  if !public_client {
    crate::log_redact::refresh(&s.db).await;
  }

  let item = StandaloneClient {
    client_id: id,
    name,
    spec: OidcClientSpec {
      redirect_uris,
      public_client,
      claims: req.claims,
      access_token_ttl_secs: Some(ttl),
    },
  };
  Ok(Json(build_view(&item, &counts, now)))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_id): Path<String>,
  Json(req): Json<OidcStandaloneClientRequest>,
) -> Result<Json<OidcClientView>, AppError> {
  auth.require(Perm::Admin)?;
  let id = wharf_api_types::normalize_host(&raw_id);
  if let Some(body_id) = req.client_id.as_deref()
    && validate_client_id(body_id)? != id
  {
    return Err(
      ApiError::invalid("不支持修改 client_id，请新建客户端后迁移")
        .into(),
    );
  }
  let name = clean_name(req.name)?;
  let redirect_uris = clean_redirects(&req.redirect_uris)?;
  let public_client = req.public_client.unwrap_or(true);
  validate_ttl(req.access_token_ttl_secs)?;
  let ttl = req
    .access_token_ttl_secs
    .unwrap_or(DEFAULT_STANDALONE_TTL_SECS);
  super::ops::validate_claims(&id, &req.claims)?;

  let now = now_ms();
  let uris_json = serde_json::to_string(&redirect_uris)
    .map_err(|e| ApiError::internal(format!("序列化失败：{e}")))?;
  let claims_json = serde_json::to_string(&req.claims)
    .map_err(|e| ApiError::internal(format!("序列化失败：{e}")))?;
  let id_db = id.clone();
  let name_db = name.clone();
  let (prev_public, counts) = s
    .db
    .call(move |c| {
      let Some(prev) = get(c, &id_db)? else {
        return Err(ApiError::not_found(format!(
          "独立 OIDC 客户端 {id_db} 不存在"
        )));
      };
      c.execute(
        "UPDATE oidc_clients
         SET name = ?2, redirect_uris = ?3, public_client = ?4,
             access_token_ttl_secs = ?5, claims = ?6, updated_at = ?7
         WHERE client_id = ?1",
        params![
          id_db,
          name_db,
          uris_json,
          i64::from(public_client),
          ttl as i64,
          claims_json,
          now
        ],
      )
      .map_err(sql_err)?;
      let counts = super::ops::active_refresh_counts(c, now)?;
      Ok((prev.spec.public_client, counts))
    })
    .await?;

  if !prev_public || !public_client {
    crate::log_redact::refresh(&s.db).await;
  }

  let item = StandaloneClient {
    client_id: id,
    name,
    spec: OidcClientSpec {
      redirect_uris,
      public_client,
      claims: req.claims,
      access_token_ttl_secs: Some(ttl),
    },
  };
  Ok(Json(build_view(&item, &counts, now)))
}

pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(raw_id): Path<String>,
) -> Result<Json<OidcRevokeResult>, AppError> {
  auth.require(Perm::Admin)?;
  let id = wharf_api_types::normalize_host(&raw_id);
  let now = now_ms();
  let id_db = id.clone();
  let (was_confidential, revoked_tokens) = s
    .db
    .call(move |c| {
      let Some(prev) = get(c, &id_db)? else {
        return Err(ApiError::not_found(format!(
          "独立 OIDC 客户端 {id_db} 不存在"
        )));
      };
      let revoked = super::ops::revoke_client_tokens(c, &id_db, now)?;
      c.execute(
        "DELETE FROM oidc_client_secrets WHERE client_id = ?1",
        [&id_db],
      )
      .map_err(sql_err)?;
      c.execute(
        "DELETE FROM oidc_clients WHERE client_id = ?1",
        [&id_db],
      )
      .map_err(sql_err)?;
      Ok((!prev.spec.public_client, revoked))
    })
    .await?;
  super::ops::drop_secret_state(&id);
  let revoked_codes = super::remove_codes_for_client(&id);
  if was_confidential {
    crate::log_redact::refresh(&s.db).await;
  }
  Ok(Json(OidcRevokeResult {
    client_id: id,
    revoked_tokens,
    revoked_codes,
  }))
}
