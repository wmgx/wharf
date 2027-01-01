//! 门禁凭据与一次性票据；页面会话仍是唯一的登录状态。
use crate::{
  api::AppError,
  auth::{Auth, hash_token, new_token},
  db::{self, Db, now_ms, sql_err},
  state::AppState,
};
use axum::{
  Form,
  extract::{ConnectInfo, Path, Query, State},
  http::{HeaderMap, header},
  response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
  sync::{Arc, LazyLock, Mutex, OnceLock, RwLock},
};
use wharf_api_types::{
  ApiError, validate_name,
  view::{GateKeyRequest, GateKeyView, Perm},
};

mod credentials;
pub(crate) mod passes;
pub(crate) mod paths;
pub(crate) mod revocations;
pub(crate) mod step_up;
pub(crate) use credentials::{access_cookie_capped, rt_sign};
use credentials::{
  credential_host, refresh_return_uri, rt_parse_detail, rt_sign_at,
  rt_user,
};
pub(crate) use paths::{
  login_rd, normalize_skip_path, site_endpoints, takeover_path,
};
use paths::{rd_url, site_gate_rd};

/// 24-3 唯一数据库迁移：扩展 `gate_keys`，新增临时通行证、临时会话和分享次数表。
pub const ACCESS_MIGRATION: &str = r#"
ALTER TABLE gate_keys ADD COLUMN expires_at INTEGER;
ALTER TABLE gate_keys ADD COLUMN paths TEXT NOT NULL DEFAULT '[]';
ALTER TABLE gate_keys ADD COLUMN allowed_from TEXT NOT NULL DEFAULT '[]';
ALTER TABLE gate_keys ADD COLUMN max_uses INTEGER;
ALTER TABLE gate_keys ADD COLUMN used_count INTEGER NOT NULL DEFAULT 0;

CREATE TABLE gate_passes (
  id TEXT PRIMARY KEY,
  hash TEXT UNIQUE NOT NULL,
  host TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  max_uses INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0,
  session_ttl_secs INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX gate_passes_host_idx ON gate_passes (host, expires_at);

CREATE TABLE gate_temp_sessions (
  hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  host TEXT NOT NULL,
  subject TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX gate_temp_sessions_ref_idx ON gate_temp_sessions (kind, ref_id);
CREATE INDEX gate_temp_sessions_exp_idx ON gate_temp_sessions (expires_at);

CREATE TABLE share_uses (
  hostname TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
"#;

// 不可变启动参数与可热轮换的门禁公钥缓存（仅存公钥，不保存私钥）。
struct GateKeyCache {
  public: String,
  prev_public: Option<String>,
  prev_expires_at: Option<i64>,
  rotated_at: Option<i64>,
}
static BOOT: OnceLock<(u16, Option<String>, bool)> = OnceLock::new();
static KEYS: LazyLock<RwLock<Option<GateKeyCache>>> =
  LazyLock::new(|| RwLock::new(None));
static TICKETS: LazyLock<Mutex<BTreeMap<String, Ticket>>> =
  LazyLock::new(|| Mutex::new(BTreeMap::new()));
struct Ticket {
  host: String,
  session_hash: String,
  expires: i64,
}

const RT_SEED: &str = "gate.rt_key";
pub(crate) const PREV_KEY_SETTING: &str = "gate.key.prev";
pub(crate) const PREV_EXPIRES_SETTING: &str =
  "gate.key.prev_expires_at";
pub(crate) const ROTATED_AT_SETTING: &str = "gate.key.rotated_at";

#[cfg(test)]
pub(crate) fn fixture_ticket(insert: bool) -> bool {
  let mut tickets = TICKETS.lock().unwrap_or_else(|e| e.into_inner());
  if insert {
    tickets.insert(
      "revoke-all-fixture".into(),
      Ticket {
        host: "a.example.test".into(),
        session_hash: "fixture-session".into(),
        expires: i64::MAX,
      },
    );
  }
  tickets.contains_key("revoke-all-fixture")
}

pub(crate) fn clear_tickets() {
  TICKETS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

pub(crate) fn rotate_seed(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  name: &str,
) -> Result<(), ApiError> {
  let mut seed = [0; 32];
  getrandom::fill(&mut seed)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  key.set_setting(c, name, Some(&hex::encode(seed)))
}

pub(crate) fn seed(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  name: &str,
) -> Result<[u8; 32], ApiError> {
  let text = match key.setting(c, name)? {
    Some(text) => text,
    None => {
      rotate_seed(c, key, name)?;
      key
        .setting(c, name)?
        .ok_or_else(|| ApiError::internal("门禁密钥未保存"))?
    }
  };
  hex::decode(text)
    .ok()
    .and_then(|b| b.try_into().ok())
    .ok_or_else(|| ApiError::internal("门禁密钥格式不对"))
}
pub(crate) async fn key(db: &Db) -> Result<SigningKey, ApiError> {
  db.call_credentials(|c, key| {
    Ok(SigningKey::from_bytes(&seed(c, key, "gate.key")?))
  })
  .await
}
pub(crate) fn prev_key_from_conn(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  now: i64,
) -> Result<Option<(SigningKey, i64)>, ApiError> {
  let Some(exp) = db::setting(c, PREV_EXPIRES_SETTING)?
    .and_then(|s| s.parse::<i64>().ok())
    .filter(|exp| *exp > now)
  else {
    return Ok(None);
  };
  let Some(raw) = key.setting(c, PREV_KEY_SETTING)? else {
    return Ok(None);
  };
  let bytes: [u8; 32] = hex::decode(raw)
    .ok()
    .and_then(|b| b.try_into().ok())
    .ok_or_else(|| ApiError::internal("旧门禁密钥格式不对"))?;
  Ok(Some((SigningKey::from_bytes(&bytes), exp)))
}
pub(crate) async fn verify_keys(
  db: &Db,
) -> Result<Vec<SigningKey>, ApiError> {
  let now = now_ms();
  db.call_credentials(move |c, key| {
    let mut keys =
      vec![SigningKey::from_bytes(&seed(c, key, "gate.key")?)];
    if let Some((prev, _)) = prev_key_from_conn(c, key, now)? {
      keys.push(prev);
    }
    Ok(keys)
  })
  .await
}
pub(crate) fn sync_key_cache_from_conn(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  now: i64,
) -> Result<(), ApiError> {
  let current = SigningKey::from_bytes(&seed(c, key, "gate.key")?);
  let prev = prev_key_from_conn(c, key, now)?;
  let rotated_at = db::setting(c, ROTATED_AT_SETTING)?
    .and_then(|s| s.parse::<i64>().ok());
  let cache = GateKeyCache {
    public: public_b64(&current),
    prev_public: prev.as_ref().map(|(k, _)| public_b64(k)),
    prev_expires_at: prev.map(|(_, exp)| exp),
    rotated_at,
  };
  *KEYS.write().unwrap_or_else(|e| e.into_inner()) = Some(cache);
  Ok(())
}
pub(crate) struct GateKeySlot {
  pub public: String,
  pub prev_public: Option<String>,
  pub prev_expires_at: Option<i64>,
  pub rotated_at: Option<i64>,
}
pub(crate) fn cached_key_slot(now: i64) -> Option<GateKeySlot> {
  let guard = KEYS.read().unwrap_or_else(|e| e.into_inner());
  let cache = guard.as_ref()?;
  let active_prev = cache
    .prev_expires_at
    .filter(|exp| *exp > now)
    .and_then(|exp| Some((cache.prev_public.clone()?, exp)));
  Some(GateKeySlot {
    public: cache.public.clone(),
    prev_public: active_prev.as_ref().map(|(p, _)| p.clone()),
    prev_expires_at: active_prev.map(|(_, exp)| exp),
    rotated_at: cache.rotated_at,
  })
}
pub(crate) async fn probe_cookie(
  db: &Db,
  host: &str,
) -> Option<axum::http::HeaderValue> {
  let seed = db
    .call_credentials(|c, key| key.setting(c, "gate.key"))
    .await
    .ok()??;
  let seed = hex::decode(seed).ok()?.try_into().ok()?;
  let key = SigningKey::from_bytes(&seed);
  let token = credentials::probe_token(&key, host, now_ms() / 1000);
  let mut cookie =
    axum::http::HeaderValue::from_str(&format!("wharf_gate={token}"))
      .ok()?;
  cookie.set_sensitive(true);
  Some(cookie)
}

pub(crate) async fn rt_key(db: &Db) -> Result<[u8; 32], ApiError> {
  db.call_credentials(|c, key| seed(c, key, RT_SEED)).await
}
pub async fn init(
  s: &AppState,
  loopback_only: bool,
) -> Result<(), ApiError> {
  let now = now_ms();
  s.db
    .call_credentials(move |c, key| {
      sync_key_cache_from_conn(c, key, now)
    })
    .await?;
  BOOT
    .set((s.listen_port, s.public_url.clone(), loopback_only))
    .map_err(|_| ApiError::internal("门禁重复初始化"))
}
pub(crate) fn core_listener() -> Option<(u16, bool)> {
  BOOT.get().map(|(port, _, loopback)| (*port, *loopback))
}

pub(crate) fn public_url() -> Option<&'static str> {
  BOOT.get()?.1.as_deref()
}

#[cfg(test)]
tokio::task_local! {
  static TEST_RENDER_CONTEXT: (String, String);
}

#[cfg(test)]
pub(crate) async fn with_test_render_context<
  F: std::future::Future,
>(
  public: &str,
  login: &str,
  fut: F,
) -> F::Output {
  TEST_RENDER_CONTEXT
    .scope((public.to_string(), login.to_string()), fut)
    .await
}

pub fn render_context(
  world: &crate::world::World,
  net: &crate::render::Net,
) -> (Option<String>, Option<String>) {
  if !world
    .routes
    .values()
    .any(|r| r.spec.uses_gate() || r.spec.uses_inject_auth())
  {
    return (None, None);
  }
  #[cfg(test)]
  if let Ok(ctx) = TEST_RENDER_CONTEXT.try_with(Clone::clone) {
    return (Some(ctx.0), Some(ctx.1));
  }
  let Some((port, fallback, _)) = BOOT.get() else {
    return (None, None);
  };
  let public = {
    let guard = KEYS.read().unwrap_or_else(|e| e.into_inner());
    guard.as_ref().map(|k| k.public.clone())
  };
  let Some(public) = public else {
    return (None, None);
  };
  let login = crate::join::default_url_with(
    world,
    net,
    *port,
    fallback.as_deref(),
  );
  (Some(public), login)
}
pub(crate) fn render_prev_public(
  world: &crate::world::World,
) -> Option<String> {
  if !world
    .routes
    .values()
    .any(|r| r.spec.uses_gate() || r.spec.uses_inject_auth())
  {
    return None;
  }
  let now = now_ms();
  let guard = KEYS.read().unwrap_or_else(|e| e.into_inner());
  let cache = guard.as_ref()?;
  if cache.prev_expires_at.is_some_and(|exp| exp > now) {
    cache.prev_public.clone()
  } else {
    None
  }
}
pub fn is_core_host(
  world: &crate::world::World,
  net: &crate::render::Net,
  host: &str,
) -> bool {
  let port = net
    .core_listener
    .map(|(port, _)| port)
    .or_else(|| BOOT.get().map(|(port, _, _)| *port));
  port.is_some_and(|port| {
    world.routes.get(host).is_some_and(|route| {
      crate::join::is_core_route(world, net, &route.spec, port)
    })
  })
}
pub(crate) fn public_b64(key: &SigningKey) -> String {
  STANDARD.encode(key.verifying_key().to_bytes())
}
pub(crate) async fn session(
  db: &Db,
  hash: String,
) -> Result<Option<(String, i64)>, ApiError> {
  db.call(move |c| {
    let now = now_ms();
    if let Some(admin_sess) = c
      .query_row(
        "SELECT a.username, s.expires_at FROM sessions s, admin a WHERE s.hash=?1 AND s.expires_at>?2 AND a.id=1",
        params![hash, now],
        |r| Ok((r.get(0)?, r.get::<_, i64>(1)? / 1000)),
      )
      .optional()
      .map_err(sql_err)?
    {
      return Ok(Some(admin_sess));
    }
    crate::sso_users::lookup_session_basic(c, &hash, now)
  })
  .await
}
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
  headers
    .get_all(header::COOKIE)
    .iter()
    .filter_map(|v| v.to_str().ok())
    .flat_map(|v| v.split(';'))
    .find_map(|p| {
      p.trim()
        .split_once('=')
        .filter(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v)
    })
}
pub(crate) fn response(
  status: u16,
  location: Option<&str>,
  body: &str,
  cookies: &[String],
) -> Response {
  let mut r = (
    axum::http::StatusCode::from_u16(status).unwrap(),
    body.to_string(),
  )
    .into_response();
  r.headers_mut()
    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
  if let Some(location) = location
    && let Ok(value) = location.parse()
  {
    r.headers_mut().insert(header::LOCATION, value);
  }
  for cookie in cookies {
    r.headers_mut()
      .append(header::SET_COOKIE, cookie.parse().unwrap());
  }
  r
}
pub(crate) fn is_https(peer: IpAddr, headers: &HeaderMap) -> bool {
  crate::source_trust::forwarded_proto(peer, headers) != Some("http")
}
pub(crate) fn gate_cookie_secure(
  name: &str,
  value: &str,
  age: i64,
  secure: bool,
) -> String {
  let sec = if secure { "; Secure" } else { "" };
  format!(
    "{name}={value}; Path=/; HttpOnly{sec}; SameSite=Lax; Max-Age={age}"
  )
}
fn gate_cookie(name: &str, value: &str, age: i64) -> String {
  gate_cookie_secure(name, value, age, true)
}
fn take_ticket(
  tickets: &mut BTreeMap<String, Ticket>,
  code: &str,
  host: &str,
  now: i64,
) -> Option<Ticket> {
  tickets
    .remove(code)
    .filter(|t| t.host == host && t.expires > now)
}
#[derive(Deserialize)]
pub struct LoginQuery {
  rd: String,
  hop: Option<String>,
  silent: Option<String>,
  native: Option<String>,
}
fn login_path(rd: &str) -> String {
  format!(
    "/gate/login?{}",
    reqwest::Url::parse_with_params(
      "https://example.test",
      [("rd", rd)]
    )
    .unwrap()
    .query()
    .unwrap()
  )
}

fn silent_native(
  world: &crate::world::World,
  url: &reqwest::Url,
  rd: &str,
) -> Option<reqwest::Url> {
  use crate::sso_login::takeover_matches;
  use wharf_api_types::spec::SsoMode;
  let config =
    world.routes.get(url.host_str()?)?.spec.sso.as_ref()?;
  let takeover = config.login.as_ref()?.takeover.as_ref()?;
  if !config.public
    || config.mode != SsoMode::Login
    || url.path() != "/_wharf/login"
    || !takeover_matches(&takeover_path(rd)?, &takeover.paths)
  {
    return None;
  }
  let mut target = url.clone();
  target.set_path("/_wharf/native");
  target.set_query(None);
  target.set_fragment(None);
  target.query_pairs_mut().append_pair("rd", rd);
  Some(target)
}

pub async fn login(
  State(s): State<Arc<AppState>>,
  Query(q): Query<LoginQuery>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(url) = rd_url(&snap.world, &q.rd) else {
    return Ok(response(400, None, "跳转地址不对", &[]));
  };
  let native_target = if q.silent.as_deref() == Some("1") {
    let Some(target) = q
      .native
      .as_deref()
      .and_then(|rd| silent_native(&snap.world, &url, rd))
    else {
      return Ok(response(400, None, "原生登录地址不对", &[]));
    };
    Some(target)
  } else {
    None
  };
  if let Some(actor) =
    crate::sso_users::browser_actor(&s, &headers).await?
  {
    let now = now_ms() / 1000;
    let host_str = url.host_str().unwrap();
    if let crate::sso_users::GateActor::SsoUser {
      user: sso_u, ..
    } = &actor
      && !sso_u.allows_route(host_str)
    {
      let actor_name = sso_u.username.clone();
      let host_owned = host_str.to_string();
      s.db
        .call(move |c| {
          c.execute(
            "INSERT INTO audit_log (at,kind,actor,method,path) VALUES (?1,'login_failed',?2,'gate',?3)",
            params![now_ms(), actor_name, host_owned],
          )
          .map_err(sql_err)?;
          Ok(())
        })
        .await?;
      let key = rt_key(&s.db).await?;
      return Ok(crate::sso_users::forbidden_page(
        &key,
        &sso_u.username,
        host_str,
        &login_path(&q.rd),
      ));
    }
    let user = actor.username().to_string();
    let hash = actor.session_hash().to_string();
    let route_sso = snap
      .world
      .routes
      .get(host_str)
      .and_then(|r| r.spec.sso.as_ref());
    let info = step_up::session_info(&s.db, hash.clone()).await?;
    if info
      .as_ref()
      .and_then(|i| step_up::effective_domain_exp(route_sso, i, now))
      .is_none()
    {
      return Ok(response(
        302,
        Some(&step_up::step_up_path(&q.rd)),
        "",
        &[],
      ));
    }
    let code = new_token();
    {
      let mut tickets =
        TICKETS.lock().unwrap_or_else(|e| e.into_inner());
      tickets.retain(|_, t| t.expires > now);
      if tickets.len() >= 1000 {
        return Ok(response(
          503,
          None,
          "登录请求太多，稍后重试",
          &[],
        ));
      }
      tickets.insert(
        code.clone(),
        Ticket {
          host: host_str.into(),
          session_hash: hash,
          expires: now + 60,
        },
      );
    }
    let mut target = url.clone();
    target.set_path("/_wharf/gate");
    target.set_query(None);
    target.set_fragment(None);
    let rd = format!(
      "{}{}",
      url.path(),
      url.query().map(|q| format!("?{q}")).unwrap_or_default()
    );
    target
      .query_pairs_mut()
      .append_pair("code", &code)
      .append_pair("rd", &rd);
    let host = host_str.to_string();
    s.db.call(move|c|{c.execute("INSERT INTO audit_log (at,kind,actor,method,path) VALUES (?1,'login',?2,'gate',?3)",params![now_ms(),user,host]).map_err(sql_err)?;Ok(())}).await?;
    return Ok(response(302, Some(target.as_str()), "", &[]));
  }
  let mut path = login_path(&q.rd);
  if let Some(target) = &native_target {
    if q.hop.as_deref() == Some("1") {
      return Ok(response(302, Some(target.as_str()), "", &[]));
    }
    path.push_str("&silent=1&native=");
    path.push_str(&urlencoding::encode(q.native.as_deref().unwrap()));
  }
  if q.hop.as_deref() != Some("1") {
    let target = format!("{path}&hop=1")
      .replace('&', "&amp;")
      .replace('"', "&quot;");
    let mut r = response(
      200,
      None,
      &format!(
        "<meta http-equiv=\"refresh\" content=\"0;url={target}\">正在跳转…"
      ),
      &[],
    );
    r.headers_mut().insert(
      header::CONTENT_TYPE,
      "text/html; charset=utf-8".parse().unwrap(),
    );
    return Ok(r);
  }
  Ok(response(
    302,
    Some(&crate::sso_users::auth_path(&path)),
    "",
    &[],
  ))
}
#[derive(Deserialize)]
pub struct SiteQuery {
  #[serde(default)]
  code: Option<String>,
  rd: Option<String>,
}
#[derive(Deserialize)]
pub struct SitePostForm {
  #[serde(default)]
  code: Option<String>,
  #[serde(default)]
  pin: Option<String>,
  #[serde(default)]
  rd: Option<String>,
}
pub async fn site_gate(
  State(s): State<Arc<AppState>>,
  Query(q): Query<SiteQuery>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let Some(host) = credential_host(peer.ip(), &headers) else {
    return Ok(response(403, None, "请求未经过可信网关", &[]));
  };
  if let Some(code) = q.code.as_deref()
    && code.starts_with("wgp_")
  {
    return passes::redeem_get(
      &s,
      peer.ip(),
      &headers,
      &host,
      code,
      q.rd.as_deref(),
    )
    .await;
  }
  let Some(code) = q.code.as_deref() else {
    return crate::share::site_pin_get(&s, &host, q.rd.as_deref())
      .await;
  };
  let now = now_ms() / 1000;
  let ticket = take_ticket(
    &mut TICKETS.lock().unwrap_or_else(|e| e.into_inner()),
    code,
    &host,
    now,
  );
  let expired =
    || response(400, None, "登录链接已经过期，重新打开页面", &[]);
  let Some(ticket) = ticket else {
    return Ok(expired());
  };
  let Some(info) =
    step_up::session_info(&s.db, ticket.session_hash.clone()).await?
  else {
    return Ok(expired());
  };
  if !info.allows_route(&ticket.host) {
    return Ok(expired());
  }
  let snap = crate::snapshot::load(&s.db).await?;
  let route_sso = snap
    .world
    .routes
    .get(&ticket.host)
    .and_then(|r| r.spec.sso.as_ref());
  let Some(exp) =
    step_up::effective_domain_exp(route_sso, &info, now)
  else {
    return Ok(expired());
  };
  let secure = is_https(peer.ip(), &headers);
  let now_millis = now_ms();
  let remaining = (exp - now).max(1);
  let cookies = vec![
    access_cookie_capped(
      &key(&s.db).await?,
      &info.username,
      &ticket.host,
      now,
      remaining,
      secure,
    ),
    gate_cookie_secure(
      "wharf_gate_rt",
      &rt_sign_at(
        &rt_key(&s.db).await?,
        &ticket.session_hash,
        &ticket.host,
        exp,
        now_millis,
      ),
      remaining,
      secure,
    ),
  ];
  Ok(response(
    302,
    Some(site_gate_rd(q.rd.as_deref().unwrap_or("/"))),
    "",
    &cookies,
  ))
}
pub async fn site_gate_post(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
  Form(form): Form<SitePostForm>,
) -> Result<Response, AppError> {
  let Some(host) = credential_host(peer.ip(), &headers) else {
    return Ok(response(403, None, "请求未经过可信网关", &[]));
  };
  if let Some(code) = form.code.as_deref()
    && code.starts_with("wgp_")
  {
    return passes::redeem_post(
      &s,
      peer.ip(),
      &headers,
      &host,
      code,
      form.rd.as_deref(),
    )
    .await;
  }
  crate::share::site_pin_post(
    &s,
    peer.ip(),
    &headers,
    &host,
    form.pin.as_deref(),
    form.rd.as_deref(),
  )
  .await
}
pub async fn refresh(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let Some(host) = credential_host(peer.ip(), &headers) else {
    return Ok(response(401, None, "{\"error\":\"需要登录\"}", &[]));
  };
  let now_millis = now_ms();
  let now = now_millis / 1000;
  let rt_key = rt_key(&s.db).await?;
  let secure = is_https(peer.ip(), &headers);
  if let Some((hash, rt_exp, rt_iat)) =
    cookie(&headers, "wharf_gate_rt")
      .and_then(|t| rt_parse_detail(&rt_key, t, &host, now))
  {
    if let Some(info) =
      step_up::session_info(&s.db, hash.clone()).await?
      && info.allows_route(&host)
    {
      let snap = crate::snapshot::load(&s.db).await?;
      let route_sso = snap
        .world
        .routes
        .get(&host)
        .and_then(|r| r.spec.sso.as_ref());
      if let Some(domain_exp) =
        step_up::effective_domain_exp(route_sso, &info, now)
      {
        let capped_exp = rt_exp.min(domain_exp);
        if capped_exp > now {
          let remaining = (capped_exp - now).max(1);
          let access = access_cookie_capped(
            &key(&s.db).await?,
            &info.username,
            &host,
            now,
            remaining,
            secure,
          );
          let is_login_route = route_sso.is_some_and(|sso| {
            sso.mode == wharf_api_types::spec::SsoMode::Login
          });
          let refresh_at = if is_login_route {
            let host_key = format!("sso.refresh.{host}");
            s.db
              .call(move |c| db::setting(c, &host_key))
              .await?
              .and_then(|v| v.parse::<i64>().ok())
          } else {
            None
          };
          if let Some(at) = refresh_at.filter(|at| *at > rt_iat) {
            let clear_sso =
              gate_cookie_secure("wharf_sso", "", 0, secure);
            let clear_native =
              gate_cookie_secure("wharf_native", "", 0, secure);
            if let Some(uri) = refresh_return_uri(&headers) {
              let refreshed_rt = gate_cookie_secure(
                "wharf_gate_rt",
                &rt_sign_at(
                  &rt_key,
                  &hash,
                  &host,
                  capped_exp,
                  now_millis.max(at),
                ),
                remaining,
                secure,
              );
              let login_target = format!(
                "/_wharf/login?rd={}",
                urlencoding::encode(&uri)
              );
              return Ok(response(
                302,
                Some(&login_target),
                "",
                &[access, refreshed_rt, clear_sso, clear_native],
              ));
            }
            let mut r = response(
              200,
              None,
              "",
              &[access, clear_sso, clear_native],
            );
            if let Ok(value) = info.username.parse() {
              r.headers_mut().insert("X-Wharf-User", value);
            }
            return Ok(r);
          }
          let mut r = response(200, None, "", &[access]);
          if let Ok(value) = info.username.parse() {
            r.headers_mut().insert("X-Wharf-User", value);
          }
          return Ok(r);
        }
      }
    }
    let host_lookup = host.clone();
    if let Some((subject, exp_secs, kind, _ref_id)) = s
      .db
      .call(move |c| {
        passes::temp_session(c, &hash, &host_lookup, now_millis)
      })
      .await?
    {
      let snap = crate::snapshot::load(&s.db).await?;
      let valid = match kind.as_str() {
        "pass" => {
          passes::route_allows_pass(&snap.world, &host).is_ok()
        }
        "share" => snap.world.routes.get(&host).is_some_and(|r| {
          r.spec.uses_share_gate()
            && r.spec.expires_at.is_some_and(|ms| ms > now_millis)
        }),
        _ => false,
      };
      if valid && exp_secs > now {
        let mut r = response(
          200,
          None,
          "",
          &[access_cookie_capped(
            &key(&s.db).await?,
            &subject,
            &host,
            now,
            exp_secs - now,
            secure,
          )],
        );
        if let Ok(value) = subject.parse() {
          r.headers_mut().insert("X-Wharf-User", value);
        }
        return Ok(r);
      }
    }
  }
  let cookies = [gate_cookie_secure("wharf_gate_rt", "", 0, secure)];
  if let Some(rd) =
    credentials::refresh_return_url(peer.ip(), &headers, &host)
  {
    let login =
      crate::join::default_url(&s).await.unwrap_or_default();
    Ok(response(
      302,
      Some(&format!("{login}{}", login_path(&rd))),
      "",
      &cookies,
    ))
  } else {
    Ok(response(401, None, "{\"error\":\"需要登录\"}", &cookies))
  }
}
fn storage_page(
  values: &[(bool, String, String)],
  rd: &str,
) -> String {
  let js = |s: &str| {
    serde_json::to_string(s).unwrap().replace('<', "\\u003c")
  };
  let mut script = String::new();
  for (local, key, value) in values {
    script.push_str(&format!(
      "{}Storage.setItem({},{});",
      if *local { "local" } else { "session" },
      js(key),
      js(value)
    ));
  }
  format!(
    "<!doctype html><meta charset=\"utf-8\"><script>{script}location.replace({});</script><noscript>需要开启脚本才能自动登录</noscript>",
    js(rd)
  )
}
#[derive(Deserialize)]
pub struct SiteLoginQuery {
  rd: Option<String>,
}
pub async fn site_login(
  State(s): State<Arc<AppState>>,
  Query(q): Query<SiteLoginQuery>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  use wharf_api_types::spec::{LoginWrite, SsoMode};
  let Some(host) = credential_host(peer.ip(), &headers) else {
    return Ok(response(403, None, "请求未经过可信网关", &[]));
  };
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(route) = snap.world.routes.get(&host) else {
    return Ok(response(404, None, "域名没有配置代登录", &[]));
  };
  let Some(login) = route
    .spec
    .sso
    .as_ref()
    .filter(|s| s.mode == SsoMode::Login)
    .and_then(|s| s.login.as_ref())
  else {
    return Ok(response(404, None, "域名没有配置代登录", &[]));
  };
  let rd = if login.takeover.is_some() {
    crate::sso_login::takeover_rd(login, q.rd.as_deref())
  } else {
    login_rd(
      q.rd.as_deref().or(login.entry.as_deref()).unwrap_or("/"),
    )
  };
  let signing_keys = verify_keys(&s.db).await?;
  let authenticated =
    revocations::access_user(&s.db, &signing_keys, &headers, &host)
      .await?
      .is_some_and(|user| !user.starts_with('_'))
      || rt_user(&s.db, &headers, &host).await?.is_some();
  if !authenticated {
    let origin = crate::source_trust::forwarded_authority_for_proto(
      peer.ip(),
      &headers,
      "https",
    )
    .filter(|auth| {
      auth == &host
        || auth
          .strip_prefix(&host)
          .is_some_and(|rest| rest.starts_with(':'))
    })
    .map(|auth| format!("https://{auth}"))
    .unwrap_or_else(|| {
      let gw = snap
        .world
        .live_gateway(&host, &route.spec)
        .and_then(|name| snap.world.gateways.get(name))
        .map(|g| &g.spec);
      wharf_api_types::spec::route_url(&host, gw)
    });
    let target =
      format!("{origin}/_wharf/login?rd={}", urlencoding::encode(rd));
    let core = crate::join::default_url(&s).await.unwrap_or_default();
    return Ok(response(
      302,
      Some(&format!("{core}{}", login_path(&target))),
      "",
      &[],
    ));
  }
  let secrets = crate::secret_policy::login_secrets(
    &snap.world,
    &route.spec,
    &snap.secrets,
  );
  let outcome = crate::sso_login::run(&s, &host).await;
  let mut cookies = Vec::new();
  let mut storage = Vec::new();
  let result = (|| -> Result<bool, ApiError> {
    let outcome = outcome.as_ref().map_err(|e| e.clone())?;
    if !outcome.ok {
      return Ok(false);
    }
    let scripted = outcome.script_log.is_some();
    if scripted != login.script.is_some() {
      return Err(ApiError::invalid("代登录配置已改变"));
    }
    let writes = if scripted {
      cookies.extend(outcome.set_cookies.clone());
      storage.extend(outcome.script_storage.clone());
      &[]
    } else {
      login.write.as_slice()
    };
    for write in writes {
      match write {
        LoginWrite::Cookies(_) => {
          cookies.extend(outcome.set_cookies.clone())
        }
        LoginWrite::Cookie {
          name,
          value,
          http_only,
        } => {
          let value =
            crate::sso_login::render(value, &outcome.vars, &secrets)?;
          cookies.push(crate::sso_login::cookie_header(
            name, &value, *http_only,
          )?);
        }
        LoginWrite::LocalStorage { key, value }
        | LoginWrite::SessionStorage { key, value } => {
          storage.push((
            matches!(write, LoginWrite::LocalStorage { .. }),
            key.clone(),
            crate::sso_login::render(value, &outcome.vars, &secrets)?,
          ))
        }
      }
    }
    if cookies
      .iter()
      .any(|v| v.parse::<axum::http::HeaderValue>().is_err())
    {
      return Err(ApiError::invalid("应用 cookie 格式不对"));
    }
    Ok(true)
  })();
  let ok = result.as_ref().is_ok_and(|ok| *ok);
  // 执行器已记录步骤结果；交接失败也覆盖最近状态，不保存任何值。
  if let Err(e) = result
    && outcome.is_ok()
  {
    crate::sso_login::record(&s, &host, false, Some(e.message))
      .await?;
  }
  if !ok {
    let age = std::env::var("WHARF_SSO_FAIL_SECS")
      .ok()
      .and_then(|s| s.parse::<i64>().ok())
      .filter(|n| *n > 0 && *n <= 300)
      .unwrap_or(300);
    return Ok(response(
      302,
      Some(rd),
      "",
      &[gate_cookie("wharf_sso", "fail", age)],
    ));
  }
  cookies.push(gate_cookie(
    "wharf_sso",
    "1",
    i64::from(login.ttl_hours) * 3600,
  ));
  // 若通过直达 `/_wharf/login` 完成重登，顺带更新 `wharf_gate_rt` 的签发时间，避免下次访问重复触发刷新跳转。
  let now_millis = now_ms();
  let now = now_millis / 1000;
  let rt_secret = rt_key(&s.db).await?;
  if let Some((hash, rt_exp, _)) = cookie(&headers, "wharf_gate_rt")
    .and_then(|t| rt_parse_detail(&rt_secret, t, &host, now))
  {
    let remaining = (rt_exp - now).max(1);
    cookies.push(gate_cookie_secure(
      "wharf_gate_rt",
      &rt_sign_at(&rt_secret, &hash, &host, rt_exp, now_millis),
      remaining,
      is_https(peer.ip(), &headers),
    ));
  }
  if storage.is_empty() {
    return Ok(response(302, Some(rd), "", &cookies));
  }
  let mut response =
    response(200, None, &storage_page(&storage, rd), &cookies);
  response.headers_mut().insert(
    header::CONTENT_TYPE,
    "text/html; charset=utf-8".parse().unwrap(),
  );
  Ok(response)
}

pub async fn site_logout(
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
) -> Response {
  let secure = is_https(peer.ip(), &headers);
  response(
    200,
    None,
    "已退出",
    &[
      gate_cookie_secure("wharf_gate", "", 0, secure),
      gate_cookie_secure("wharf_gate_rt", "", 0, secure),
      gate_cookie_secure("wharf_sso", "", 0, secure),
      gate_cookie_secure("wharf_native", "", 0, secure),
      gate_cookie_secure("wharf_takeover", "", 0, secure),
    ],
  )
}

pub fn trusted_ranges(
  net: &crate::render::Net,
  server: &str,
) -> Vec<String> {
  crate::source_trust::gate_trusted_ranges(net, server)
}

pub(crate) fn normalize_key_path(
  raw: &str,
) -> Result<String, ApiError> {
  let raw = raw.trim();
  if raw.is_empty()
    || raw.len() > 200
    || !raw.starts_with('/')
    || raw.contains("//")
    || raw.split('/').any(|p| matches!(p, "." | ".."))
    || raw == "/_wharf"
    || raw.starts_with("/_wharf/")
    || !raw
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"/_-.*".contains(&b))
  {
    return Err(
      ApiError::invalid(format!("路径规则 {raw} 无效"))
        .with_hint("必须以 / 开头，通配符只允许写成末尾 /*，例如 /api/* 或 /metrics"),
    );
  }
  if let Some(prefix) = raw.strip_suffix("/*") {
    if prefix.contains('*') {
      return Err(ApiError::invalid(format!(
        "路径规则 {raw} 只能把 * 放在末尾 /*"
      )));
    }
    return Ok(raw.to_string());
  }
  if raw.contains('*') {
    return Err(ApiError::invalid(format!(
      "路径规则 {raw} 只能把 * 放在末尾 /*"
    )));
  }
  let trimmed = raw.trim_end_matches('/');
  Ok(if trimmed.is_empty() {
    "/".into()
  } else {
    trimmed.to_string()
  })
}

fn normalize_key_paths(
  raw: &[String],
) -> Result<Vec<String>, ApiError> {
  let mut out = Vec::with_capacity(raw.len());
  for item in raw {
    out.push(normalize_key_path(item)?);
  }
  out.sort_unstable();
  out.dedup();
  Ok(out)
}

fn normalize_allowed_from(
  raw: &[String],
) -> Result<Vec<String>, ApiError> {
  let mut out = Vec::with_capacity(raw.len());
  for value in raw {
    let text = value.trim();
    if text.is_empty() {
      return Err(ApiError::invalid("allowed_from 里不能有空项"));
    }
    let range = text
      .parse::<IpNet>()
      .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
      .map_err(|_| {
        ApiError::invalid(format!(
          "来源地址 {text} 不是合法的地址或网段"
        ))
        .with_hint(
          "例如 100.64.0.0/10、fd7a:115c:a1e0::/48 或 203.0.113.7",
        )
      })?;
    out.push(range.trunc().to_string());
  }
  out.sort_unstable();
  out.dedup();
  Ok(out)
}

fn path_matches_patterns(
  req_path: &str,
  raw_path: Option<&str>,
  patterns: &[String],
) -> bool {
  if !req_path.starts_with('/') {
    return false;
  }
  let normalized = req_path.trim_end_matches('/');
  let normalized = if normalized.is_empty() {
    "/"
  } else {
    normalized
  };
  for pattern in patterns {
    if let Some(prefix) = pattern.strip_suffix("/*") {
      if prefix.is_empty() {
        return true;
      }
      if let Some(raw) = raw_path
        && !raw.starts_with(&format!("{prefix}/"))
      {
        continue;
      }
      if normalized == prefix
        || normalized.starts_with(&format!("{prefix}/"))
      {
        return true;
      }
    } else if raw_path.is_none() && normalized == pattern {
      return true;
    }
  }
  false
}

pub async fn list_keys(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> Result<axum::Json<Vec<GateKeyView>>, AppError> {
  auth.require(Perm::Admin)?;
  let now = now_ms();
  Ok(axum::Json(
    s.db
      .call(move |c| {
        let mut stmt = c
          .prepare(
            "SELECT name, hosts, created_at, last_used_at,
                    expires_at, paths, allowed_from, max_uses, used_count
             FROM gate_keys ORDER BY name",
          )
          .map_err(sql_err)?;
        let rows = stmt
          .query_map([], |r| {
            Ok((
              r.get::<_, String>(0)?,
              r.get::<_, String>(1)?,
              r.get::<_, i64>(2)?,
              r.get::<_, Option<i64>>(3)?,
              r.get::<_, Option<i64>>(4)?,
              r.get::<_, String>(5)?,
              r.get::<_, String>(6)?,
              r.get::<_, Option<u32>>(7)?,
              r.get::<_, u32>(8)?,
            ))
          })
          .map_err(sql_err)?;
        rows
          .map(|r| {
            let (
              name,
              hosts,
              created_at,
              last_used_at,
              expires_at,
              paths,
              allowed_from,
              max_uses,
              used_count,
            ) = r.map_err(sql_err)?;
            Ok(GateKeyView {
              name,
              hosts: serde_json::from_str(&hosts).map_err(|_| {
                ApiError::internal("访问凭证域名格式不对")
              })?,
              created_at,
              last_used_at,
              expires_at,
              paths: serde_json::from_str(&paths).unwrap_or_default(),
              allowed_from: serde_json::from_str(&allowed_from)
                .unwrap_or_default(),
              max_uses,
              used_count,
              expired: expires_at.is_some_and(|e| e <= now),
            })
          })
          .collect()
      })
      .await?,
  ))
}

pub async fn put_key(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  axum::Json(req): axum::Json<GateKeyRequest>,
) -> Result<axum::Json<serde_json::Value>, AppError> {
  auth.require(Perm::Admin)?;
  validate_name("访问凭证", &name)?;
  if req.hosts.is_empty() {
    return Err(ApiError::invalid("至少选一个域名").into());
  }
  let mut hosts = Vec::with_capacity(req.hosts.len());
  for host in &req.hosts {
    hosts.push(crate::world::normalize_hostname(host)?);
  }
  hosts.sort_unstable();
  hosts.dedup();
  let paths = normalize_key_paths(&req.paths)?;
  let allowed_from = normalize_allowed_from(&req.allowed_from)?;
  if let Some(max_uses) = req.max_uses
    && !(1..=1_000_000).contains(&max_uses)
  {
    return Err(
      ApiError::invalid("最大使用次数须在 1 到 1000000 之间").into(),
    );
  }
  let world = crate::snapshot::load(&s.db).await?.world;
  let mut legacy_gateways = BTreeSet::new();
  for host in &hosts {
    let Some(route) = world.routes.get(host) else {
      return Err(
        ApiError::invalid(format!("域名 {host} 没开门禁")).into(),
      );
    };
    if route.spec.sso.as_ref().is_none_or(|s| !s.gated()) {
      return Err(
        ApiError::invalid(format!("域名 {host} 没开门禁")).into(),
      );
    }
    if !paths.is_empty() {
      for gw_name in world.route_gateways(&route.spec) {
        if let Some(gw) = world.gateways.get(gw_name)
          && !crate::render::caddy_image_supports_24_3(
            gw.spec.image.as_deref(),
          )
        {
          legacy_gateways.insert(gw_name.to_string());
        }
      }
    }
  }
  let warning = (!legacy_gateways.is_empty()).then(|| {
    format!(
      "入口 {} 当前网关镜像早于 wharf-caddy:2.11.9-11，升级镜像前带路径限制的密钥会默认拒绝",
      legacy_gateways.into_iter().collect::<Vec<_>>().join("、")
    )
  });
  let expires_at = req.expires_at;
  let max_uses = req.max_uses;
  let now = now_ms();
  Ok(axum::Json(
    s.db
      .call(move |c| {
        let hosts_json = serde_json::to_string(&hosts)
          .map_err(|_| ApiError::internal("访问凭证域名格式不对"))?;
        let paths_json = serde_json::to_string(&paths)
          .map_err(|_| ApiError::internal("访问凭证路径格式不对"))?;
        let from_json = serde_json::to_string(&allowed_from)
          .map_err(|_| ApiError::internal("访问凭证来源格式不对"))?;
        let tx = c.unchecked_transaction().map_err(sql_err)?;
        let existing: Option<(Option<i64>, u32)> = tx
          .query_row(
            "SELECT expires_at, used_count FROM gate_keys WHERE name = ?1",
            [&name],
            |r| Ok((r.get(0)?, r.get(1)?)),
          )
          .optional()
          .map_err(sql_err)?;
        if let Some(exp) = expires_at {
          let unchanged = existing.is_some_and(|(old, _)| old == Some(exp));
          if !unchanged && exp <= now {
            return Err(ApiError::invalid("有效期必须晚于现在"));
          }
        }
        if let Some((_, used_count)) = existing
          && let Some(limit) = max_uses
          && limit < used_count
        {
          return Err(ApiError::invalid(format!(
            "最大使用次数（{limit}）不能小于已使用次数（{used_count}）"
          )));
        }
        let mut result = json!({
          "name": name,
          "hosts": hosts,
          "expires_at": expires_at,
          "paths": paths,
          "allowed_from": allowed_from,
          "max_uses": max_uses,
        });
        if let Some(w) = warning {
          result["warning"] = w.into();
        }
        if existing.is_some() {
          tx.execute(
            "UPDATE gate_keys
             SET hosts = ?2, expires_at = ?3, paths = ?4, allowed_from = ?5, max_uses = ?6
             WHERE name = ?1",
            params![name, hosts_json, expires_at, paths_json, from_json, max_uses],
          )
          .map_err(sql_err)?;
        } else {
          let key = format!("wgk_{}", new_token());
          tx.execute(
            "INSERT INTO gate_keys
             (name, hash, hosts, created_at, expires_at, paths, allowed_from, max_uses, used_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
              name,
              hash_token(&key),
              hosts_json,
              now,
              expires_at,
              paths_json,
              from_json,
              max_uses
            ],
          )
          .map_err(sql_err)?;
          result["key"] = key.into();
        }
        tx.commit().map_err(sql_err)?;
        Ok(result)
      })
      .await?,
  ))
}

pub async fn remove_key(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> Result<axum::Json<serde_json::Value>, AppError> {
  auth.require(Perm::Admin)?;
  let removed = s
    .db
    .call(move |c| {
      c.execute("DELETE FROM gate_keys WHERE name=?1", [name])
        .map_err(sql_err)
    })
    .await?;
  Ok(axum::Json(json!({"removed":removed > 0})))
}

#[derive(Debug, PartialEq, Eq)]
enum KeyVerdict {
  Allowed { exhausted_name: Option<String> },
  FrozenBlocked,
  Denied { missing_path_header: bool },
}

struct KeyCheckInput<'a> {
  key: &'a str,
  host: &'a str,
  path: Option<&'a str>,
  raw_path: Option<&'a str>,
  client_ip: Option<IpAddr>,
  now_ms: i64,
  can_write: bool,
}

struct GateKeyRow {
  name: String,
  hosts_raw: String,
  expires_at: Option<i64>,
  paths_raw: String,
  from_raw: String,
  max_uses: Option<u32>,
  used_count: u32,
}

fn check_key_row(
  c: &rusqlite::Connection,
  input: KeyCheckInput<'_>,
) -> Result<KeyVerdict, ApiError> {
  let hash = hash_token(input.key);
  let tx = c.unchecked_transaction().map_err(sql_err)?;
  let row = tx
    .query_row(
      "SELECT name, hosts, expires_at, paths, allowed_from, max_uses, used_count
       FROM gate_keys WHERE hash = ?1",
      [&hash],
      |r| {
        Ok(GateKeyRow {
          name: r.get(0)?,
          hosts_raw: r.get(1)?,
          expires_at: r.get(2)?,
          paths_raw: r.get(3)?,
          from_raw: r.get(4)?,
          max_uses: r.get(5)?,
          used_count: r.get(6)?,
        })
      },
    )
    .optional()
    .map_err(sql_err)?;
  let Some(GateKeyRow {
    name,
    hosts_raw,
    expires_at,
    paths_raw,
    from_raw,
    max_uses,
    used_count,
  }) = row
  else {
    return Ok(KeyVerdict::Denied {
      missing_path_header: false,
    });
  };
  let host_ok = serde_json::from_str::<Vec<String>>(&hosts_raw)
    .ok()
    .is_some_and(|hosts| hosts.iter().any(|h| h == input.host));
  if !host_ok || expires_at.is_some_and(|exp| exp <= input.now_ms) {
    return Ok(KeyVerdict::Denied {
      missing_path_header: false,
    });
  }
  let allowed_from: Vec<String> =
    serde_json::from_str(&from_raw).unwrap_or_default();
  if !allowed_from.is_empty()
    && !input.client_ip.is_some_and(|ip| {
      wharf_api_types::token::ip_in_ranges(ip, &allowed_from)
    })
  {
    return Ok(KeyVerdict::Denied {
      missing_path_header: false,
    });
  }
  let paths: Vec<String> =
    serde_json::from_str(&paths_raw).unwrap_or_default();
  if !paths.is_empty() {
    let Some(req_path) = input.path else {
      return Ok(KeyVerdict::Denied {
        missing_path_header: true,
      });
    };
    if !path_matches_patterns(req_path, input.raw_path, &paths) {
      return Ok(KeyVerdict::Denied {
        missing_path_header: false,
      });
    }
  }
  if let Some(limit) = max_uses {
    if !input.can_write {
      return Ok(KeyVerdict::FrozenBlocked);
    }
    let changed = tx
      .execute(
        "UPDATE gate_keys
         SET used_count = used_count + 1, last_used_at = ?2
         WHERE hash = ?1 AND used_count < max_uses",
        params![hash, input.now_ms],
      )
      .map_err(sql_err)?;
    if changed == 0 {
      tx.execute("DELETE FROM gate_keys WHERE hash = ?1", [&hash])
        .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      return Ok(KeyVerdict::Denied {
        missing_path_header: false,
      });
    }
    let new_used = used_count.saturating_add(1);
    let exhausted_name = if new_used >= limit {
      tx.execute("DELETE FROM gate_keys WHERE hash = ?1", [&hash])
        .map_err(sql_err)?;
      Some(name)
    } else {
      None
    };
    tx.commit().map_err(sql_err)?;
    return Ok(KeyVerdict::Allowed { exhausted_name });
  }
  if input.can_write {
    tx.execute(
      "UPDATE gate_keys SET last_used_at = ?2
       WHERE hash = ?1 AND (last_used_at IS NULL OR last_used_at <= ?2 - 60000)",
      params![hash, input.now_ms],
    )
    .map_err(sql_err)?;
    tx.commit().map_err(sql_err)?;
  }
  Ok(KeyVerdict::Allowed {
    exhausted_name: None,
  })
}

pub async fn check_key(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  use crate::lockout::{self, LockScope};

  let Some(host) = credential_host(peer.ip(), &headers) else {
    return Ok(response(403, None, "请求未经过可信网关", &[]));
  };
  let source = crate::login::client_key(peer.ip(), &headers);
  if headers.get("x-wharf-share").and_then(|v| v.to_str().ok())
    == Some("consume")
  {
    return crate::share::consume_share(&s, &host, &source).await;
  }

  if lockout::locked(LockScope::GateKey, &source).is_some() {
    tracing::warn!(source = %source, "门禁访问凭证来源已锁定");
    return Ok(response(
      401,
      None,
      "{\"error\":\"访问凭证无效\"}",
      &[],
    ));
  }
  let key = headers
    .get("x-wharf-key")
    .and_then(|v| v.to_str().ok())
    .unwrap_or_default()
    .to_string();
  let req_path = headers
    .get("x-wharf-path")
    .and_then(|v| v.to_str().ok())
    .map(str::to_string);
  let raw_path = headers
    .get("x-wharf-raw-path")
    .and_then(|v| v.to_str().ok())
    .map(str::to_string);
  let client_ip = source.parse::<IpAddr>().ok();
  let key_host = host.clone();
  let activity = s.core_move.background_write("记录门禁密钥使用");
  let can_write = activity.is_some();
  let now = now_ms();
  let verdict = s
    .db
    .call(move |c| {
      check_key_row(
        c,
        KeyCheckInput {
          key: &key,
          host: &key_host,
          path: req_path.as_deref(),
          raw_path: raw_path.as_deref(),
          client_ip,
          now_ms: now,
          can_write,
        },
      )
    })
    .await?;
  drop(activity);
  match verdict {
    KeyVerdict::Allowed { exhausted_name } => {
      lockout::clear(LockScope::GateKey, &source);
      if let Some(name) = exhausted_name {
        crate::audit::login_event(
          &s,
          "gate_key_exhausted",
          &name,
          format!("{host} {source}"),
        )
        .await;
      }
      return Ok(response(200, None, "", &[]));
    }
    KeyVerdict::FrozenBlocked => {
      return Ok(response(
        503,
        None,
        "{\"error\":\"控制面正在搬迁，限次访问凭证暂时不可用\"}",
        &[],
      ));
    }
    KeyVerdict::Denied {
      missing_path_header,
    } => {
      if missing_path_header {
        tracing::warn!(
          host = %host,
          "网关镜像版本过旧，未传 X-Wharf-Path，拒绝带路径限制的门禁密钥"
        );
      }
    }
  }
  lockout::record_and_notify(
    &s,
    LockScope::GateKey,
    &source,
    Some(&host),
  )
  .await;
  crate::audit::login_event(&s, "gate_key_failed", &host, source)
    .await;
  tokio::time::sleep(std::time::Duration::from_millis(200)).await;
  Ok(response(401, None, "{\"error\":\"访问凭证无效\"}", &[]))
}

#[cfg(test)]
mod tests {
  #[test]
  fn login_redirect_path() {
    for bad in
      ["//evil", "/\\evil", "/_wharf/login", "/docs/../index"]
    {
      assert_eq!(super::login_rd(bad), "/");
    }
    assert_eq!(super::login_rd("/a?x=1&y=2"), "/a?x=1&y=2");
    let login = "/_wharf/login?rd=%2Fa";
    assert_eq!(super::site_gate_rd(login), login);
    assert_eq!(super::site_gate_rd("/_wharf/logout"), "/");
  }
  #[test]
  fn storage_script_escape() {
    let page = super::storage_page(
      &[(true, "</script>".into(), "</script>".into())],
      "/</script>",
    );
    assert_eq!(page.matches("</script>").count(), 1);
    assert!(page.contains("\\u003c/script>"));
  }

  use super::*;
  use wharf_api_types::spec::RouteSpec;
  fn world() -> crate::world::World {
    let mut w = crate::world::World::default();
    let spec: RouteSpec = serde_json::from_value(json!({"hostname":"a.example.test","upstream":"127.0.0.1:8080","sso":{"mode":"gate"}})).unwrap();
    w.routes.insert(
      spec.hostname.clone(),
      crate::world::RouteRow {
        id: "r1".into(),
        spec,
        version: 1,
      },
    );
    w
  }
  #[test]
  fn trusted_lan_ranges() {
    let net = crate::render::Net {
      lan_ips: BTreeMap::from([(
        "s1".into(),
        ["203.0.113.7", "10.20.0.5", "172.20.0.1"]
          .map(str::to_string)
          .to_vec(),
      )]),
      docker_subnets: BTreeMap::from([(
        "s1".into(),
        vec!["172.20.0.0/16".into()],
      )]),
      ..Default::default()
    };
    assert_eq!(
      trusted_ranges(&net, "s1"),
      ["10.20.0.0/24", "127.0.0.0/8", "::1/128"]
    );
    assert_eq!(
      trusted_ranges(&net, "s2"),
      ["127.0.0.0/8", "::1/128"]
    );
  }
  fn key_db() -> rusqlite::Connection {
    let c = rusqlite::Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE gate_keys (name TEXT PRIMARY KEY,hash TEXT UNIQUE,hosts TEXT,created_at INTEGER,last_used_at INTEGER);").unwrap();
    c.execute_batch(ACCESS_MIGRATION).unwrap();
    c.execute("INSERT INTO gate_keys (name,hash,hosts,created_at,last_used_at) VALUES ('k1',?1,'[\"a.example.test\"]',0,NULL)",[hash_token("lab-key")]).unwrap();
    c
  }
  fn key_allowed(
    c: &rusqlite::Connection,
    key: &str,
    host: &str,
    track_at: Option<i64>,
  ) -> Result<bool, ApiError> {
    Ok(matches!(
      check_key_row(
        c,
        KeyCheckInput {
          key,
          host,
          path: None,
          raw_path: None,
          client_ip: None,
          now_ms: track_at.unwrap_or(100_000),
          can_write: track_at.is_some(),
        },
      )?,
      KeyVerdict::Allowed { .. }
    ))
  }
  #[test]
  fn key_scope_and_last_use() {
    let c = key_db();
    assert!(
      !key_allowed(&c, "wrong", "a.example.test", Some(100000))
        .unwrap()
    );
    assert!(
      !key_allowed(&c, "lab-key", "b.example.test", Some(100000))
        .unwrap()
    );
    assert!(
      key_allowed(&c, "lab-key", "a.example.test", Some(100000))
        .unwrap()
    );
    assert!(
      key_allowed(&c, "lab-key", "a.example.test", Some(100001))
        .unwrap()
    );
    let used: i64 = c
      .query_row("SELECT last_used_at FROM gate_keys", [], |r| {
        r.get(0)
      })
      .unwrap();
    assert_eq!(used, 100000);
    assert!(
      key_allowed(&c, "lab-key", "a.example.test", Some(160000))
        .unwrap()
    );
    let used: i64 = c
      .query_row("SELECT last_used_at FROM gate_keys", [], |r| {
        r.get(0)
      })
      .unwrap();
    assert_eq!(used, 160000);
  }
  #[test]
  fn key_revocation_is_immediate() {
    let c = key_db();
    assert!(
      key_allowed(&c, "lab-key", "a.example.test", Some(100000))
        .unwrap()
    );
    c.execute("DELETE FROM gate_keys", []).unwrap();
    assert!(
      !key_allowed(&c, "lab-key", "a.example.test", Some(100001))
        .unwrap()
    );
  }
  #[test]
  fn key_expires_paths_from_restrictions() {
    let c = key_db();
    c.execute(
      "INSERT INTO gate_keys (name,hash,hosts,created_at,expires_at,paths,allowed_from)
       VALUES ('ci',?1,'[\"a.example.test\"]',0,200000,'[\"/api/*\",\"/metrics\"]','[\"10.0.0.0/8\",\"203.0.113.7/32\"]')",
      [hash_token("ci-key")],
    )
    .unwrap();
    let check = |now_ms, path, raw_path, ip: Option<&str>| {
      check_key_row(
        &c,
        KeyCheckInput {
          key: "ci-key",
          host: "a.example.test",
          path,
          raw_path,
          client_ip: ip.and_then(|s| s.parse().ok()),
          now_ms,
          can_write: true,
        },
      )
      .unwrap()
    };
    // 过期拒绝
    assert_eq!(
      check(200_000, Some("/api/v1"), None, Some("10.1.2.3")),
      KeyVerdict::Denied {
        missing_path_header: false
      }
    );
    // IP 不在范围拒绝
    assert_eq!(
      check(100_000, Some("/api/v1"), None, Some("198.51.100.1")),
      KeyVerdict::Denied {
        missing_path_header: false
      }
    );
    // 旧网关镜像未传 X-Wharf-Path 时 fail-closed
    assert_eq!(
      check(100_000, None, None, Some("10.1.2.3")),
      KeyVerdict::Denied {
        missing_path_header: true
      }
    );
    // 路径不匹配或编码斜杠绕过拒绝
    assert_eq!(
      check(100_000, Some("/admin"), None, Some("10.1.2.3")),
      KeyVerdict::Denied {
        missing_path_header: false
      }
    );
    assert_eq!(
      check(
        100_000,
        Some("/api/x"),
        Some("/other%2f..%2fapi/x"),
        Some("10.1.2.3")
      ),
      KeyVerdict::Denied {
        missing_path_header: false
      }
    );
    // 精确匹配与前缀匹配放行
    assert_eq!(
      check(100_000, Some("/metrics"), None, Some("203.0.113.7")),
      KeyVerdict::Allowed {
        exhausted_name: None
      }
    );
    assert_eq!(
      check(100_000, Some("/api/v1/items"), None, Some("10.1.2.3")),
      KeyVerdict::Allowed {
        exhausted_name: None
      }
    );
    assert!(normalize_key_path("/api/*").is_ok());
    assert!(normalize_key_path("/a/*/b").is_err());
    assert!(normalize_key_path("/_wharf/gate").is_err());
  }
  #[test]
  fn key_max_uses_atomically_destroys_on_exhaustion() {
    let c = key_db();
    c.execute(
      "INSERT INTO gate_keys (name,hash,hosts,created_at,max_uses,used_count)
       VALUES ('once',?1,'[\"a.example.test\"]',0,2,0)",
      [hash_token("once-key")],
    )
    .unwrap();
    // 控制面冻结时：限次密钥 fail-closed，不限次密钥只读放行。
    assert_eq!(
      check_key_row(
        &c,
        KeyCheckInput {
          key: "once-key",
          host: "a.example.test",
          path: None,
          raw_path: None,
          client_ip: None,
          now_ms: 100_000,
          can_write: false,
        },
      )
      .unwrap(),
      KeyVerdict::FrozenBlocked
    );
    assert_eq!(
      check_key_row(
        &c,
        KeyCheckInput {
          key: "lab-key",
          host: "a.example.test",
          path: None,
          raw_path: None,
          client_ip: None,
          now_ms: 100_000,
          can_write: false,
        },
      )
      .unwrap(),
      KeyVerdict::Allowed {
        exhausted_name: None
      }
    );
    // 第 1 次使用：保留，used_count = 1
    assert_eq!(
      check_key_row(
        &c,
        KeyCheckInput {
          key: "once-key",
          host: "a.example.test",
          path: None,
          raw_path: None,
          client_ip: None,
          now_ms: 100_000,
          can_write: true,
        },
      )
      .unwrap(),
      KeyVerdict::Allowed {
        exhausted_name: None
      }
    );
    let used: u32 = c
      .query_row(
        "SELECT used_count FROM gate_keys WHERE name='once'",
        [],
        |r| r.get(0),
      )
      .unwrap();
    assert_eq!(used, 1);
    // 第 2 次使用：放行并立即销毁
    assert_eq!(
      check_key_row(
        &c,
        KeyCheckInput {
          key: "once-key",
          host: "a.example.test",
          path: None,
          raw_path: None,
          client_ip: None,
          now_ms: 100_001,
          can_write: true,
        },
      )
      .unwrap(),
      KeyVerdict::Allowed {
        exhausted_name: Some("once".into())
      }
    );
    let remaining: u32 = c
      .query_row(
        "SELECT COUNT(*) FROM gate_keys WHERE name='once'",
        [],
        |r| r.get(0),
      )
      .unwrap();
    assert_eq!(remaining, 0);
    // 第 3 次拒绝
    assert_eq!(
      check_key_row(
        &c,
        KeyCheckInput {
          key: "once-key",
          host: "a.example.test",
          path: None,
          raw_path: None,
          client_ip: None,
          now_ms: 100_002,
          can_write: true,
        },
      )
      .unwrap(),
      KeyVerdict::Denied {
        missing_path_header: false
      }
    );
  }
  #[test]
  fn rd_query_roundtrip() {
    let rd = "https://a.example.test/x?a=1&b=2";
    let path = login_path(rd);
    let url = reqwest::Url::parse(&format!(
      "https://core.example.test{path}"
    ))
    .unwrap();
    assert_eq!(
      url.query_pairs().find(|(k, _)| k == "rd").unwrap().1,
      rd
    );
    assert_eq!(
      rd_url(&world(), rd).unwrap().query(),
      Some("a=1&b=2")
    );
    assert_eq!(login_rd("//evil.example"), "/");
    assert_eq!(login_rd("/\\evil.example"), "/");
  }
  #[test]
  fn rd_requires_gate() {
    let mut w = world();
    assert!(rd_url(&w, "https://evil.example/").is_none());
    assert!(rd_url(&w, "http://a.example.test/").is_none());
    let spec = &mut w.routes.get_mut("a.example.test").unwrap().spec;
    let sso = spec.sso.as_mut().unwrap();
    sso.mode = wharf_api_types::spec::SsoMode::Oidc;
    sso.public = true;
    assert!(rd_url(&w, "https://a.example.test/").is_none());
    w.routes.get_mut("a.example.test").unwrap().spec.sso = None;
    assert!(rd_url(&w, "https://a.example.test/").is_none());
  }
  #[test]
  fn ticket_once_and_host_bound() {
    let mut tickets = BTreeMap::new();
    let add = |tickets: &mut BTreeMap<_, _>| {
      tickets.insert(
        "code".into(),
        Ticket {
          host: "a.example.test".into(),
          session_hash: "hash".into(),
          expires: 100,
        },
      );
    };
    add(&mut tickets);
    assert!(
      take_ticket(&mut tickets, "code", "b.example.test", 1)
        .is_none()
    );
    assert!(
      take_ticket(&mut tickets, "code", "a.example.test", 1)
        .is_none()
    );
    add(&mut tickets);
    assert!(
      take_ticket(&mut tickets, "code", "a.example.test", 1)
        .is_some()
    );
    assert!(
      take_ticket(&mut tickets, "code", "a.example.test", 1)
        .is_none()
    );
    add(&mut tickets);
    assert!(
      take_ticket(&mut tickets, "code", "a.example.test", 100)
        .is_none()
    );
  }

  #[tokio::test]
  async fn site_logout_clears_all_sso_cookies() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let mut w = world();
    w.gateways.insert(
      "edge".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(json!({
          "kind": "caddy",
          "server": "s1",
          "default": true
        }))
        .unwrap(),
        version: 1,
      },
    );
    crate::source_trust::refresh_core_proxies(
      &w,
      &Default::default(),
    );
    let peer: std::net::SocketAddr =
      "127.0.0.1:12345".parse().unwrap();
    let mut https_headers = HeaderMap::new();
    https_headers
      .insert("x-forwarded-proto", "https".parse().unwrap());
    let res = site_logout(ConnectInfo(peer), https_headers).await;
    let cookies: Vec<String> = res
      .headers()
      .get_all(header::SET_COOKIE)
      .iter()
      .map(|v| v.to_str().unwrap().to_string())
      .collect();
    for name in [
      "wharf_gate",
      "wharf_gate_rt",
      "wharf_sso",
      "wharf_native",
      "wharf_takeover",
    ] {
      assert!(
        cookies.iter().any(|c| {
          c.starts_with(&format!("{name}="))
            && c.contains("Max-Age=0")
            && c.contains("; Secure")
        }),
        "missing cleared secure cookie {name}: {cookies:?}"
      );
    }
    let mut http_headers = HeaderMap::new();
    http_headers.insert("x-forwarded-proto", "http".parse().unwrap());
    let http_res = site_logout(ConnectInfo(peer), http_headers).await;
    assert!(
      http_res
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .all(|v| !v.to_str().unwrap().contains("; Secure"))
    );
  }

  #[tokio::test]
  async fn non_443_gateway_rd_and_refresh_return_url() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let mut w = world();
    w.gateways.insert(
      "alt".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(json!({
          "kind": "caddy",
          "server": "s1",
          "https_port": 8443
        }))
        .unwrap(),
        version: 1,
      },
    );
    w.routes.get_mut("a.example.test").unwrap().spec.gateway =
      Some("alt".into());
    crate::source_trust::refresh_core_proxies(
      &w,
      &Default::default(),
    );
    assert!(rd_url(&w, "https://a.example.test:8443/app").is_some());
    assert!(rd_url(&w, "https://a.example.test/app").is_some());
    assert!(rd_url(&w, "https://a.example.test:9443/app").is_none());

    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-method", "GET".parse().unwrap());
    headers.insert(header::ACCEPT, "text/html".parse().unwrap());
    headers.insert("x-forwarded-uri", "/home?x=1".parse().unwrap());
    headers.insert("x-forwarded-proto", "https".parse().unwrap());
    headers.insert(
      "x-forwarded-host",
      "a.example.test:8443".parse().unwrap(),
    );
    let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(
      credentials::refresh_return_url(
        peer,
        &headers,
        "a.example.test"
      )
      .as_deref(),
      Some("https://a.example.test:8443/home?x=1")
    );
  }
}
