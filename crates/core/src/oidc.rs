//! Wharf 当 OIDC 身份提供方：单用户、授权码流程（可带 PKCE）、RS256 签名。
//! 登录状态就是页面会话；会话失效后，应用的 refresh token 也一起失效。
use crate::{
  api::AppError,
  auth::{Auth, new_token},
  db::{self, Db, now_ms, sql_err},
  state::AppState,
};
use aws_lc_rs::{
  encoding::AsDer,
  rand::SystemRandom,
  rsa::{KeyPair as RsaKeyPair, KeySize},
  signature::{
    KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
    UnparsedPublicKey,
  },
};
use axum::{
  Form, Json,
  extract::{Path, Query, State},
  http::{HeaderMap, StatusCode, header},
  response::{IntoResponse, Response},
};
use base64::{
  Engine,
  engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, Mac};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
  collections::BTreeMap,
  sync::{Arc, LazyLock, Mutex, OnceLock, RwLock},
};
use wharf_api_types::{
  ApiError,
  spec::{OidcClientSpec, SsoMode, SsoSpec},
  view::{
    OidcClientView, OidcSecretView, OidcSettingsRequest, OidcView,
    Perm, SsoKeySlotView,
  },
};

#[cfg(test)]
pub(crate) mod extra_tests;
pub(crate) mod ops;
pub(crate) mod standalone;

pub(crate) use ops::{mark_reauth, revoke_all_tokens};

const CODE_TTL: i64 = 60;
const TOKEN_TTL: i64 = 3600;
const MAX_CODES: usize = 1000;
pub(crate) const RSA_SETTING: &str = "oidc.rsa";
pub(crate) const PREV_RSA_SETTING: &str = "oidc.rsa.prev";
pub(crate) const PREV_EXPIRES_SETTING: &str =
  "oidc.rsa.prev_expires_at";
pub(crate) const ROTATED_AT_SETTING: &str = "oidc.rsa.rotated_at";

#[derive(Clone)]
struct Signer {
  pair: Arc<RsaKeyPair>,
  kid: String,
  n: String,
  e: String,
}

#[derive(Clone)]
struct OidcKeyRing {
  current: Signer,
  previous: Option<(Signer, i64)>,
  rotated_at: Option<i64>,
}

static SIGNER: LazyLock<RwLock<Option<OidcKeyRing>>> =
  LazyLock::new(|| RwLock::new(None));
static CODES: LazyLock<Mutex<BTreeMap<String, Code>>> =
  LazyLock::new(|| Mutex::new(BTreeMap::new()));

pub(crate) fn rotate_refresh_seed(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
) -> Result<(), ApiError> {
  crate::gate::rotate_seed(c, key, "oidc.refresh_key")
}

#[cfg(test)]
pub(crate) fn fixture_code(insert: bool) -> bool {
  let mut codes = CODES.lock().unwrap_or_else(|e| e.into_inner());
  if insert {
    codes.insert(
      "revoke-all-fixture".into(),
      Code {
        client_id: "a.example.test".into(),
        redirect_uri: String::new(),
        nonce: None,
        challenge: None,
        scope: String::new(),
        session_hash: "fixture-session".into(),
        user_sub: None,
        auth_time: 0,
        expires: i64::MAX,
      },
    );
  }
  codes.contains_key("revoke-all-fixture")
}

pub(crate) fn clear_codes() {
  CODES.lock().unwrap_or_else(|e| e.into_inner()).clear();
  ops::clear_reauth();
}

pub(crate) fn remove_codes_for_client(client_id: &str) -> usize {
  let mut codes = CODES.lock().unwrap_or_else(|e| e.into_inner());
  let before = codes.len();
  codes.retain(|_, c| c.client_id != client_id);
  before - codes.len()
}

#[derive(Clone)]
struct Code {
  client_id: String,
  redirect_uri: String,
  nonce: Option<String>,
  challenge: Option<(String, String)>,
  scope: String,
  session_hash: String,
  user_sub: Option<String>,
  auth_time: i64,
  expires: i64,
}

pub const SECRET_PREFIX: &str = "OIDC_";

/// 服务环境变量里引用 client 密钥用的名字。
pub fn secret_name(host: &str) -> String {
  format!(
    "{SECRET_PREFIX}{}",
    host.to_ascii_uppercase().replace(['.', '-'], "_")
  )
}

fn mac(key: &[u8], text: &str) -> Hmac<Sha256> {
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受任意长度密钥");
  mac.update(text.as_bytes());
  mac
}

/// client 密钥由主密钥派生，结合单应用轮换代次，不单独存明文，部署时一定存在。
fn client_secret(key: &[u8], client_id: &str) -> String {
  ops::current_secret(key, client_id)
}

#[cfg(test)]
fn secret_ok(key: &[u8], client_id: &str, secret: &str) -> bool {
  ops::verify_secret(key, client_id, secret, now_ms())
}

/// 启动时读出的 client 主密钥；只在内存里，用来派生各 client 的密钥。
static CLIENT_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// 给密钥表补上 world 里各机密 client 的密钥，`[[OIDC_…]]` 就能直接替换（公开客户端跳过）。
/// 规划时传 desired world，同一次计划里新加的 client 也能用。
pub fn with_client_secrets(
  world: &crate::world::World,
  secrets: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
  let mut out = secrets.clone();
  if let Some(key) = CLIENT_KEY.get() {
    for (host, r) in &world.routes {
      if let Some(spec) = client(world, host)
        && !spec.public_client
      {
        // 派生值优先：手动设的同名密钥会和校验用的值对不上。
        let _ = r;
        out.insert(secret_name(host), client_secret(key, host));
      }
    }
  }
  out
}

fn is_oidc(sso: &SsoSpec) -> bool {
  sso.mode == SsoMode::Oidc
}

pub(crate) async fn has_client(
  db: &Db,
  world: &crate::world::World,
  id: &str,
) -> bool {
  if client(world, id).is_some() {
    return true;
  }
  let id_owned = id.to_string();
  db.call(move |c| standalone::exists(c, &id_owned))
    .await
    .unwrap_or(false)
}

pub(crate) fn route_is_oidc(
  route: &wharf_api_types::spec::RouteSpec,
) -> bool {
  route.sso.as_ref().is_some_and(is_oidc)
}

fn parse_signer(der: &[u8]) -> Result<Signer, ApiError> {
  let pair = RsaKeyPair::from_pkcs8(der)
    .map_err(|_| ApiError::internal("OIDC 签名密钥格式不对"))?;
  let public = pair.public_key();
  let n = URL_SAFE_NO_PAD
    .encode(public.modulus().big_endian_without_leading_zero());
  let e = URL_SAFE_NO_PAD
    .encode(public.exponent().big_endian_without_leading_zero());
  let kid = hex::encode(&Sha256::digest(n.as_bytes())[..8]);
  Ok(Signer {
    pair: Arc::new(pair),
    kid,
    n,
    e,
  })
}

pub(crate) fn generate_rsa_der() -> Result<Vec<u8>, ApiError> {
  let pair = RsaKeyPair::generate(KeySize::Rsa2048)
    .map_err(|_| ApiError::internal("生成 OIDC 签名密钥失败"))?;
  Ok(
    pair
      .as_der()
      .map_err(|_| ApiError::internal("导出 OIDC 签名密钥失败"))?
      .as_ref()
      .to_vec(),
  )
}

pub(crate) fn sync_ring_from_conn(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  now: i64,
) -> Result<(), ApiError> {
  let der = if let Some(text) = key.setting(c, RSA_SETTING)? {
    hex::decode(text)
      .map_err(|_| ApiError::internal("OIDC 签名密钥格式不对"))?
  } else {
    let der = generate_rsa_der()?;
    key.set_setting(c, RSA_SETTING, Some(&hex::encode(&der)))?;
    der
  };
  let current = parse_signer(&der)?;
  let previous = match (
    key.setting(c, PREV_RSA_SETTING)?,
    db::setting(c, PREV_EXPIRES_SETTING)?
      .and_then(|s| s.parse::<i64>().ok()),
  ) {
    (Some(text), Some(exp)) if exp > now => {
      let prev_der = hex::decode(text).map_err(|_| {
        ApiError::internal("旧 OIDC 签名密钥格式不对")
      })?;
      Some((parse_signer(&prev_der)?, exp))
    }
    _ => None,
  };
  let rotated_at = db::setting(c, ROTATED_AT_SETTING)?
    .and_then(|s| s.parse::<i64>().ok());
  let ring = OidcKeyRing {
    current,
    previous,
    rotated_at,
  };
  *SIGNER.write().unwrap_or_else(|e| e.into_inner()) = Some(ring);
  Ok(())
}

pub(crate) async fn ensure_ring(db: &Db) -> Result<(), ApiError> {
  if SIGNER.read().unwrap_or_else(|e| e.into_inner()).is_some() {
    return Ok(());
  }
  let now = now_ms();
  db.call_credentials(move |c, key| {
    sync_ring_from_conn(c, key, now)?;
    Ok(())
  })
  .await
}

pub(crate) fn status_slot(
  now: i64,
) -> Result<SsoKeySlotView, ApiError> {
  let ring = signer_ring()?;
  let prev = ring.previous.as_ref().filter(|(_, exp)| *exp > now);
  Ok(SsoKeySlotView {
    current_id: ring.current.kid,
    rotated_at: ring.rotated_at.map(db::to_time),
    previous_id: prev.map(|(s, _)| s.kid.clone()),
    previous_expires_at: prev.map(|(_, exp)| db::to_time(*exp)),
    in_grace: prev.is_some(),
  })
}

pub async fn init(s: &AppState) -> Result<(), ApiError> {
  if SIGNER.read().unwrap_or_else(|e| e.into_inner()).is_some() {
    return Err(ApiError::internal("OIDC 重复初始化"));
  }
  let now = now_ms();
  s.db
    .call_credentials(move |c, key| {
      let _ =
        CLIENT_KEY.set(crate::gate::seed(c, key, "oidc.client_key")?);
      ops::load_secret_states(c)?;
      crate::gate::seed(c, key, "oidc.refresh_key")?;
      if db::setting(c, "oidc.sub")?.is_none() {
        let sub = hex::encode(
          &crate::gate::seed(c, key, "oidc.sub_seed")?[..16],
        );
        db::set_setting(c, "oidc.sub", Some(&sub))?;
      }
      sync_ring_from_conn(c, key, now)?;
      Ok(())
    })
    .await
}

fn signer_ring() -> Result<OidcKeyRing, ApiError> {
  SIGNER
    .read()
    .unwrap_or_else(|e| e.into_inner())
    .clone()
    .ok_or_else(|| ApiError::internal("OIDC 没有初始化"))
}

pub(crate) fn sign(
  claims: &Value,
  typ: &str,
) -> Result<String, ApiError> {
  let signer = signer_ring()?.current;
  let header = URL_SAFE_NO_PAD.encode(
    json!({"alg":"RS256","typ":typ,"kid":signer.kid}).to_string(),
  );
  let raw = format!(
    "{header}.{}",
    URL_SAFE_NO_PAD.encode(claims.to_string())
  );
  let mut sig = vec![0; signer.pair.public_modulus_len()];
  signer
    .pair
    .sign(
      &RSA_PKCS1_SHA256,
      &SystemRandom::new(),
      raw.as_bytes(),
      &mut sig,
    )
    .map_err(|_| ApiError::internal("OIDC 签名失败"))?;
  Ok(format!("{raw}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

fn verify_with(signer: &Signer, raw: &str, sig: &[u8]) -> bool {
  UnparsedPublicKey::new(
    &RSA_PKCS1_2048_8192_SHA256,
    signer.pair.public_key().as_ref(),
  )
  .verify(raw.as_bytes(), sig)
  .is_ok()
}

pub(crate) fn verify(
  token: &str,
  issuer: &str,
  now: i64,
  expected_typ: &str,
) -> Option<Value> {
  let ring = signer_ring().ok()?;
  let (raw, sig) = token.rsplit_once('.')?;
  let (header_b64, body) = raw.split_once('.')?;
  let header: Value =
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).ok()?)
      .ok()?;
  if !matches!(expected_typ, "JWT" | "at+jwt")
    || header["alg"].as_str() != Some("RS256")
    || header["typ"].as_str() != Some(expected_typ)
  {
    return None;
  }
  let sig_bytes = URL_SAFE_NO_PAD.decode(sig).ok()?;
  let valid = verify_with(&ring.current, raw, &sig_bytes)
    || ring
      .previous
      .as_ref()
      .filter(|(_, exp)| *exp > now.saturating_mul(1000))
      .is_some_and(|(prev, _)| verify_with(prev, raw, &sig_bytes));
  if !valid {
    return None;
  }
  let claims: Value =
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?)
      .ok()?;
  (claims["iss"] == issuer
    && claims.get("wharf_use").is_none()
    && claims["sub"] != "wharf-cloud"
    && claims["aud"].as_str().is_none_or(allowed_client_id)
    && claims["exp"].as_i64().is_some_and(|e| e > now))
  .then_some(claims)
}

/// OIDC 要求 issuer 是 https 地址；控制面没有对外 https 域名时不可用。
pub(crate) async fn issuer(s: &AppState) -> Option<String> {
  crate::join::default_url(s)
    .await
    .map(|u| u.trim_end_matches('/').to_string())
    .filter(|u| u.starts_with("https://"))
}

fn no_issuer() -> ApiError {
  ApiError::invalid(
    "控制面没有对外的 https 地址，不能当 OIDC 身份提供方",
  )
  .with_hint("给控制面加一个域名，或用 --public-url 启动控制面")
}

pub(super) fn client<'a>(
  world: &'a crate::world::World,
  id: &str,
) -> Option<&'a OidcClientSpec> {
  world
    .routes
    .get(id)
    .and_then(|r| r.spec.sso.as_ref())
    .filter(|s| is_oidc(s))
    .and_then(|s| s.oidc.as_ref())
}

pub(crate) enum ResolvedClient {
  Route(OidcClientSpec),
  Standalone(standalone::StandaloneClient),
}

impl ResolvedClient {
  pub(crate) fn spec(&self) -> &OidcClientSpec {
    match self {
      Self::Route(spec) => spec,
      Self::Standalone(item) => &item.spec,
    }
  }

  pub(crate) fn is_standalone(&self) -> bool {
    matches!(self, Self::Standalone(_))
  }

  pub(crate) fn access_token_ttl(&self) -> i64 {
    match self {
      Self::Route(spec) => {
        spec.access_token_ttl_secs.map_or(TOKEN_TTL, |s| s as i64)
      }
      Self::Standalone(item) => {
        item.spec.access_token_ttl_secs.map_or(
          standalone::DEFAULT_STANDALONE_TTL_SECS as i64,
          |s| s as i64,
        )
      }
    }
  }
}

// 客户端 ID 会直接成为 aud。旧配置也不能占用云凭据的字段或资源地址。
fn allowed_client_id(id: &str) -> bool {
  !matches!(id, "wharf_use" | "sub" | "wharf-cloud")
    && !id.starts_with("wharf-aliyun-")
    && !id.contains('/')
}

pub(crate) async fn resolve_client(
  db: &Db,
  world: &crate::world::World,
  id: &str,
) -> Result<Option<ResolvedClient>, ApiError> {
  if !allowed_client_id(id) {
    return Ok(None);
  }
  if let Some(spec) = client(world, id) {
    return Ok(Some(ResolvedClient::Route(spec.clone())));
  }
  let id_owned = id.to_string();
  Ok(
    db.call(move |c| standalone::get(c, &id_owned))
      .await?
      .map(ResolvedClient::Standalone),
  )
}

/// 把配置里的回调地址按网关端口展开成完整地址。
pub fn redirect_uris_for_gateway(
  host: &str,
  spec: &OidcClientSpec,
  gw: Option<&wharf_api_types::spec::GatewaySpec>,
) -> Vec<String> {
  let origin = wharf_api_types::spec::route_url(host, gw);
  spec
    .redirect_uris
    .iter()
    .map(|u| {
      if u.starts_with('/') {
        format!("{origin}{u}")
      } else {
        u.clone()
      }
    })
    .collect()
}

/// 把配置里的回调地址按路由绑定的所有网关（及默认 443 反代入口）展开并去重。
pub(crate) fn redirect_uris_for_route(
  world: &crate::world::World,
  host: &str,
  spec: &OidcClientSpec,
) -> Vec<String> {
  let mut out = Vec::new();
  if let Some(route) = world.routes.get(host) {
    for name in world.route_gateways(&route.spec) {
      if let Some(gw) = world.gateways.get(name) {
        for uri in
          redirect_uris_for_gateway(host, spec, Some(&gw.spec))
        {
          if !out.contains(&uri) {
            out.push(uri);
          }
        }
      }
    }
  }
  for uri in redirect_uris_for_gateway(host, spec, None) {
    if !out.contains(&uri) {
      out.push(uri);
    }
  }
  out
}

/// 回调地址：本域名路径、本域名的 https 地址（可匹配网关非 443 端口），或手机 app 的自定义协议。
#[cfg(test)]
pub fn validate(host: &str, sso: &SsoSpec) -> Result<(), ApiError> {
  validate_with_ports(host, sso, &[None])
}

pub(crate) fn validate_with_ports(
  host: &str,
  sso: &SsoSpec,
  allowed_ports: &[Option<u16>],
) -> Result<(), ApiError> {
  let fail = |s: &str| ApiError::invalid(format!("域名 {host}：{s}"));
  if is_oidc(sso) != sso.oidc.is_some() {
    return Err(fail(
      "只有 oidc 方式才能写回调地址，oidc 方式必须有回调地址",
    ));
  }
  let Some(spec) = &sso.oidc else {
    return Ok(());
  };
  if !allowed_client_id(host) {
    return Err(fail("客户端标识已保留"));
  }
  if !(1..=10).contains(&spec.redirect_uris.len()) {
    return Err(fail("回调地址须为 1 到 10 个"));
  }
  for raw in &spec.redirect_uris {
    let is_relative = raw.starts_with('/');
    let uri = if is_relative {
      format!("https://{host}{raw}")
    } else {
      raw.clone()
    };
    let ok = reqwest::Url::parse(&uri).is_ok_and(|u| {
      let custom = !matches!(
        u.scheme(),
        "http"
          | "https"
          | "javascript"
          | "data"
          | "file"
          | "vbscript"
      );
      let port_ok = is_relative || allowed_ports.contains(&u.port());
      u.fragment().is_none()
        && u.username().is_empty()
        && u.password().is_none()
        && (custom
          || (u.scheme() == "https"
            && u.host_str() == Some(host)
            && port_ok))
    }) && !uri.contains(['\r', '\n', ' ']);
    if !ok {
      return Err(fail(&format!(
        "回调地址 {raw} 写得不对：要是本域名的路径或 https 地址，或手机 app 的自定义协议"
      )));
    }
  }
  ops::validate_claims(host, &spec.claims)?;
  standalone::validate_ttl(spec.access_token_ttl_secs)?;
  Ok(())
}

/// 两个非公开客户端域名换算出同一个密钥名时拒绝（例如 a-b.com 和 a.b.com）。
pub fn validate_names(
  world: &crate::world::World,
) -> Result<(), ApiError> {
  let mut seen = BTreeMap::new();
  for host in world.routes.keys() {
    if let Some(spec) = client(world, host)
      && !spec.public_client
      && let Some(other) = seen.insert(secret_name(host), host)
    {
      return Err(ApiError::invalid(format!(
        "域名 {other} 和 {host} 的 OIDC 密钥名相同，只能有一个用 oidc 方式"
      )));
    }
  }
  Ok(())
}

fn no_store(mut r: Response) -> Response {
  r.headers_mut()
    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
  r.headers_mut()
    .insert(header::PRAGMA, "no-cache".parse().unwrap());
  r
}

fn cors(mut r: Response) -> Response {
  r.headers_mut().insert(
    header::ACCESS_CONTROL_ALLOW_ORIGIN,
    "*".parse().unwrap(),
  );
  r
}

fn redirect(location: &str) -> Response {
  no_store(
    (
      StatusCode::FOUND,
      [(header::LOCATION, location.to_string())],
    )
      .into_response(),
  )
}

fn page(status: StatusCode, text: &str) -> Response {
  no_store(
    (
      status,
      [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
      text.to_string(),
    )
      .into_response(),
  )
}

fn token_error(
  status: StatusCode,
  error: &str,
  text: &str,
) -> Response {
  no_store(
    (
      status,
      Json(json!({"error":error,"error_description":text})),
    )
      .into_response(),
  )
}

pub async fn discovery(
  State(s): State<Arc<AppState>>,
) -> Result<Response, AppError> {
  let issuer = issuer(&s).await.ok_or_else(no_issuer)?;
  Ok(cors(
    Json(json!({
      "issuer": issuer,
      "authorization_endpoint": format!("{issuer}/oidc/authorize"),
      "token_endpoint": format!("{issuer}/oidc/token"),
      "userinfo_endpoint": format!("{issuer}/oidc/userinfo"),
      "jwks_uri": format!("{issuer}/oidc/jwks"),
      "end_session_endpoint": format!("{issuer}/oidc/logout"),
      "response_types_supported": ["code"],
      "response_modes_supported": ["query"],
      "grant_types_supported": ["authorization_code", "refresh_token"],
      "subject_types_supported": ["public"],
      "id_token_signing_alg_values_supported": ["RS256"],
      "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
      "code_challenge_methods_supported": ["S256", "plain"],
      "scopes_supported": ["openid", "profile", "email", "groups", "offline_access"],
      "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name", "preferred_username", "email", "email_verified", "groups"],
      "authorization_response_iss_parameter_supported": true,
    }))
    .into_response(),
  ))
}

fn jwks_value_from_ring(ring: &OidcKeyRing, now: i64) -> Value {
  let mut keys = vec![json!({
    "kty": "RSA",
    "use": "sig",
    "alg": "RS256",
    "kid": ring.current.kid,
    "n": ring.current.n,
    "e": ring.current.e,
  })];
  if let Some((prev, exp)) = &ring.previous
    && *exp > now
  {
    keys.push(json!({
      "kty": "RSA",
      "use": "sig",
      "alg": "RS256",
      "kid": prev.kid,
      "n": prev.n,
      "e": prev.e,
    }));
  }
  json!({"keys": keys})
}

pub(crate) fn jwks_json() -> Result<String, ApiError> {
  let ring = signer_ring()?;
  let value = jwks_value_from_ring(&ring, now_ms());
  serde_json::to_string(&value).map_err(|e| {
    ApiError::internal(format!("序列化 OIDC 公钥失败：{e}"))
  })
}

pub(crate) fn jwks_hash() -> Option<String> {
  let ring =
    SIGNER.read().unwrap_or_else(|e| e.into_inner()).clone()?;
  let value = jwks_value_from_ring(&ring, now_ms());
  let text = serde_json::to_string(&value).ok()?;
  Some(crate::render::hash(&text))
}

pub async fn jwks() -> Result<Response, AppError> {
  let ring = signer_ring()?;
  let value = jwks_value_from_ring(&ring, now_ms());
  Ok(cors(Json(value).into_response()))
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
  #[serde(default)]
  response_type: String,
  #[serde(default)]
  client_id: String,
  #[serde(default)]
  redirect_uri: String,
  #[serde(default)]
  scope: String,
  state: Option<String>,
  nonce: Option<String>,
  code_challenge: Option<String>,
  code_challenge_method: Option<String>,
  prompt: Option<String>,
  max_age: Option<String>,
  hop: Option<String>,
}

fn with_params(uri: &str, pairs: &[(&str, &str)]) -> String {
  let mut url = reqwest::Url::parse(uri).expect("回调地址已校验");
  {
    let mut q = url.query_pairs_mut();
    for (k, v) in pairs {
      q.append_pair(k, v);
    }
  }
  url.to_string()
}

pub async fn authorize(
  State(s): State<Arc<AppState>>,
  Query(q): Query<AuthorizeQuery>,
  headers: HeaderMap,
  uri: axum::http::Uri,
) -> Result<Response, AppError> {
  let issuer = issuer(&s).await.ok_or_else(no_issuer)?;
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(resolved) =
    resolve_client(&s.db, &snap.world, &q.client_id).await?
  else {
    ops::record_failure(
      "authorize",
      Some(&q.client_id),
      "invalid_client",
      "client_id 未在 Wharf 配置为 OIDC 应用",
    );
    return Ok(page(
      StatusCode::BAD_REQUEST,
      "这个应用没有配置用 Wharf 登录",
    ));
  };
  let spec = resolved.spec();
  let (redirect_ok, allowed_count) = match &resolved {
    ResolvedClient::Route(_) => {
      let allowed =
        redirect_uris_for_route(&snap.world, &q.client_id, spec);
      (allowed.contains(&q.redirect_uri), allowed.len())
    }
    ResolvedClient::Standalone(item) => (
      standalone::redirect_matches(
        &item.spec.redirect_uris,
        &q.redirect_uri,
      ),
      item.spec.redirect_uris.len(),
    ),
  };
  if !redirect_ok {
    ops::record_failure(
      "authorize",
      Some(&q.client_id),
      "invalid_redirect_uri",
      format!(
        "回调地址不匹配：收到 {}，当前配置了 {} 个回调地址",
        ops::sanitize_uri_for_log(&q.redirect_uri),
        allowed_count
      ),
    );
    return Ok(page(
      StatusCode::BAD_REQUEST,
      "回调地址不在这个应用的配置里",
    ));
  }
  let state = q.state.clone().unwrap_or_default();
  let fail = |error: &str, detail: &str| {
    ops::record_failure(
      "authorize",
      Some(&q.client_id),
      error,
      detail,
    );
    let mut pairs = vec![("error", error), ("iss", issuer.as_str())];
    if q.state.is_some() {
      pairs.push(("state", state.as_str()));
    }
    redirect(&with_params(&q.redirect_uri, &pairs))
  };
  if q.response_type != "code" {
    return Ok(fail(
      "unsupported_response_type",
      "仅支持 response_type=code",
    ));
  }
  if !q.scope.split(' ').any(|v| v == "openid") {
    return Ok(fail("invalid_scope", "scope 必须包含 openid"));
  }
  let prompts: Vec<&str> = q
    .prompt
    .as_deref()
    .map(|p| p.split_whitespace().collect())
    .unwrap_or_default();
  let prompt_none = prompts.contains(&"none");
  let prompt_login = prompts.contains(&"login");
  if prompt_none && prompt_login {
    return Ok(fail(
      "invalid_request",
      "prompt 不能同时包含 none 和 login",
    ));
  }
  let max_age = match q.max_age.as_deref() {
    None | Some("") => None,
    Some(raw) => match raw.parse::<i64>() {
      Ok(secs) if secs >= 0 => Some(secs),
      _ => {
        return Ok(fail(
          "invalid_request",
          "max_age 必须是非负整数秒",
        ));
      }
    },
  };
  let challenge =
    match (&q.code_challenge, q.code_challenge_method.as_deref()) {
      (None, _) => None,
      (Some(c), None | Some("plain")) => {
        Some((c.clone(), "plain".into()))
      }
      (Some(c), Some("S256")) => Some((c.clone(), "S256".into())),
      _ => {
        return Ok(fail(
          "invalid_request",
          "不支持的 code_challenge_method",
        ));
      }
    };
  if spec.public_client {
    let pkce_s256 = challenge.as_ref().is_some_and(|(c, m)| {
      m == "S256" && (43..=128).contains(&c.len())
    });
    if !pkce_s256 {
      return Ok(fail(
        "invalid_request",
        "公开客户端必须携带 S256 方式的 PKCE code_challenge",
      ));
    }
  }
  let Some(actor) =
    crate::sso_users::browser_actor(&s, &headers).await?
  else {
    if prompt_none {
      return Ok(fail(
        "login_required",
        "prompt=none 但浏览器未登录",
      ));
    }
    // 会话 cookie 是 SameSite=Strict，从应用跳过来时带不上；先在本站跳一次。
    let path = uri
      .path_and_query()
      .map(|p| p.as_str().to_string())
      .unwrap_or_default();
    if q.hop.as_deref() != Some("1") {
      let target = format!("{path}&hop=1")
        .replace('&', "&amp;")
        .replace('"', "&quot;");
      return Ok(page(
        StatusCode::OK,
        &format!(
          "<meta http-equiv=\"refresh\" content=\"0;url={target}\">正在跳转…"
        ),
      ));
    }
    let next = path.replace("&hop=1", "");
    return Ok(redirect(&crate::sso_users::auth_path(&next)));
  };
  let clean_path = uri
    .path_and_query()
    .map(|p| p.as_str().replace("&hop=1", ""))
    .unwrap_or_default();
  let (user, hash, user_sub) = match actor {
    crate::sso_users::GateActor::Admin {
      username,
      session_hash,
    } => (username, session_hash, None),
    crate::sso_users::GateActor::SsoUser {
      user: sso_u,
      session_hash,
    } => {
      if !sso_u.allows_oidc(&q.client_id) {
        if prompt_none {
          return Ok(fail(
            "access_denied",
            "当前登录账号无权访问该 OIDC 应用",
          ));
        }
        ops::record_failure(
          "authorize",
          Some(&q.client_id),
          "access_denied",
          format!("普通登录账号 {} 不在允许列表内", sso_u.username),
        );
        let key = crate::gate::rt_key(&s.db).await?;
        return Ok(crate::sso_users::forbidden_page(
          &key,
          &sso_u.username,
          &q.client_id,
          &clean_path,
        ));
      }
      (sso_u.username, session_hash, Some(sso_u.sub))
    }
  };
  let now = now_ms() / 1000;
  let info =
    crate::gate::step_up::session_info(&s.db, hash.clone()).await?;
  let Some(info) = info else {
    return Ok(fail("login_required", "浏览器会话已过期"));
  };
  let auth_time = info
    .step_up_at_secs
    .unwrap_or(info.created_at_secs)
    .max(info.created_at_secs);
  let route_sso = snap
    .world
    .routes
    .get(&q.client_id)
    .and_then(|r| r.spec.sso.as_ref());
  let needs_step_up = route_sso.is_some_and(|sso| {
    sso.step_up
      && crate::gate::step_up::effective_domain_exp(
        Some(sso),
        &info,
        now,
      )
      .is_none()
  });
  let needs_prompt_login =
    prompt_login && !ops::take_reauth(&hash, &q.client_id, now);
  let needs_max_age =
    max_age.is_some_and(|secs| now.saturating_sub(auth_time) > secs);
  if needs_prompt_login || needs_max_age || needs_step_up {
    if prompt_none {
      return Ok(fail(
        "login_required",
        "认证时间已超过 max_age 或需要二次认证，prompt=none 无法交互",
      ));
    }
    return Ok(redirect(&crate::gate::step_up::step_up_path(
      &clean_path,
    )));
  }
  let code = new_token();
  {
    let mut codes = CODES.lock().unwrap_or_else(|e| e.into_inner());
    codes.retain(|_, c| c.expires > now);
    if codes.len() >= MAX_CODES {
      return Ok(fail(
        "temporarily_unavailable",
        "待换授权码已达上限",
      ));
    }
    codes.insert(
      code.clone(),
      Code {
        client_id: q.client_id.clone(),
        redirect_uri: q.redirect_uri.clone(),
        nonce: q.nonce.clone(),
        challenge,
        scope: q.scope.clone(),
        session_hash: hash,
        user_sub,
        auth_time,
        expires: now + CODE_TTL,
      },
    );
  }
  let host = q.client_id.clone();
  s.db
    .call(move |c| {
      c.execute(
        "INSERT INTO audit_log (at,kind,actor,method,path) VALUES (?1,'login',?2,'oidc',?3)",
        params![now_ms(), user, host],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  let mut pairs =
    vec![("code", code.as_str()), ("iss", issuer.as_str())];
  if q.state.is_some() {
    pairs.push(("state", state.as_str()));
  }
  Ok(redirect(&with_params(&q.redirect_uri, &pairs)))
}

#[derive(Deserialize)]
pub struct TokenForm {
  #[serde(default)]
  grant_type: String,
  code: Option<String>,
  redirect_uri: Option<String>,
  code_verifier: Option<String>,
  client_id: Option<String>,
  client_secret: Option<String>,
  refresh_token: Option<String>,
}

/// client 认证：Basic 头或表单里的 client_id（机密客户端需 client_secret，公开客户端可不传密钥）。
fn credentials(
  headers: &HeaderMap,
  form: &TokenForm,
) -> Option<(String, Option<String>)> {
  if let Some(basic) = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Basic "))
  {
    let text =
      String::from_utf8(STANDARD.decode(basic.trim()).ok()?).ok()?;
    let (id, secret) = text.split_once(':')?;
    return Some((
      urlencoding::decode(id).ok()?.into_owned(),
      Some(urlencoding::decode(secret).ok()?.into_owned()),
    ));
  }
  Some((form.client_id.clone()?, form.client_secret.clone()))
}

fn pkce_ok(
  challenge: &Option<(String, String)>,
  verifier: Option<&str>,
) -> bool {
  match (challenge, verifier) {
    (None, _) => true,
    (Some(_), None) => false,
    (Some((c, m)), Some(v)) if m == "S256" => {
      URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())) == *c
    }
    (Some((c, _)), Some(v)) => c == v,
  }
}

#[cfg(test)]
fn refresh_sign(
  key: &[u8],
  session_hash: &str,
  client_id: &str,
  scope: &str,
  auth_time: i64,
) -> String {
  let raw = format!(
    "{session_hash}.{}.{}.{auth_time}",
    URL_SAFE_NO_PAD.encode(client_id),
    URL_SAFE_NO_PAD.encode(scope)
  );
  format!(
    "{raw}.{}",
    URL_SAFE_NO_PAD.encode(mac(key, &raw).finalize().into_bytes())
  )
}

/// 返回 (会话哈希, client_id, scope, auth_time)。
fn refresh_parse(
  key: &[u8],
  token: &str,
) -> Option<(String, String, String, i64)> {
  let (raw, sig) = token.rsplit_once('.')?;
  mac(key, raw)
    .verify_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?)
    .ok()?;
  let mut parts = raw.split('.');
  let hash = parts.next()?.to_string();
  let client =
    String::from_utf8(URL_SAFE_NO_PAD.decode(parts.next()?).ok()?)
      .ok()?;
  let scope =
    String::from_utf8(URL_SAFE_NO_PAD.decode(parts.next()?).ok()?)
      .ok()?;
  let auth_time = parts.next()?.parse().ok()?;
  Some((hash, client, scope, auth_time))
}

struct Identity {
  sub: String,
  username: String,
  display_name: String,
  email: Option<String>,
  is_admin: bool,
}

async fn identity(db: &Db) -> Result<Identity, ApiError> {
  db.call(|c| {
    let username: String = c
      .query_row("SELECT username FROM admin WHERE id=1", [], |r| {
        r.get(0)
      })
      .map_err(sql_err)?;
    Ok(Identity {
      sub: db::setting(c, "oidc.sub")?
        .ok_or_else(|| ApiError::internal("OIDC 没有初始化"))?,
      display_name: username.clone(),
      username,
      email: db::setting(c, "oidc.email")?,
      is_admin: true,
    })
  })
  .await
}

async fn identity_for_sub(
  db: &Db,
  user_sub: Option<&str>,
  client_id: &str,
) -> Result<Option<Identity>, ApiError> {
  let Some(sub) = user_sub else {
    return Ok(Some(identity(db).await?));
  };
  let sub_owned = sub.to_string();
  let cid = client_id.to_string();
  db.call(move |c| {
    let Some(u) = crate::sso_users::lookup_by_sub(c, &sub_owned)?
    else {
      return Ok(None);
    };
    if !u.enabled || !u.allows_oidc(&cid) {
      return Ok(None);
    }
    let display_name = if u.display_name.is_empty() {
      u.username.clone()
    } else {
      u.display_name
    };
    Ok(Some(Identity {
      sub: u.sub,
      username: u.username,
      display_name,
      email: u.email,
      is_admin: false,
    }))
  })
  .await
}

/// 按 scope 给出用户信息字段。
fn profile(
  who: &Identity,
  scope: &str,
) -> serde_json::Map<String, Value> {
  let has = |name: &str| scope.split(' ').any(|v| v == name);
  let mut out = serde_json::Map::new();
  out.insert("sub".into(), json!(who.sub));
  if has("profile") {
    out.insert("name".into(), json!(who.display_name));
    out.insert("preferred_username".into(), json!(who.username));
  }
  if has("email")
    && let Some(email) = &who.email
  {
    out.insert("email".into(), json!(email));
    out.insert("email_verified".into(), json!(true));
  }
  if has("groups") {
    let groups = if who.is_admin {
      json!(["admin"])
    } else {
      json!(["user"])
    };
    out.insert("groups".into(), groups);
  }
  out
}

pub async fn token(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
  Form(form): Form<TokenForm>,
) -> Result<Response, AppError> {
  let Some(issuer) = issuer(&s).await else {
    ops::record_failure(
      "token",
      form.client_id.as_deref(),
      "invalid_request",
      "控制面没有对外的 https 地址",
    );
    return Ok(token_error(
      StatusCode::BAD_REQUEST,
      "invalid_request",
      "控制面没有对外的 https 地址",
    ));
  };
  let snap = crate::snapshot::load(&s.db).await?;
  let key = *CLIENT_KEY
    .get()
    .ok_or_else(|| ApiError::internal("OIDC 没有初始化"))?;
  let Some((client_id, client_secret_opt)) =
    credentials(&headers, &form)
  else {
    ops::record_failure(
      "token",
      None,
      "invalid_client",
      "缺少 client_id 或客户端认证头",
    );
    return Ok(token_error(
      StatusCode::UNAUTHORIZED,
      "invalid_client",
      "应用的 client_id 或密钥不对",
    ));
  };
  let Some(resolved) =
    resolve_client(&s.db, &snap.world, &client_id).await?
  else {
    ops::record_failure(
      "token",
      Some(&client_id),
      "invalid_client",
      "client_id 未在 Wharf 配置为 OIDC 应用",
    );
    return Ok(token_error(
      StatusCode::UNAUTHORIZED,
      "invalid_client",
      "应用的 client_id 或密钥不对",
    ));
  };
  let spec = resolved.spec();
  let access_ttl = resolved.access_token_ttl();
  let now_millis = now_ms();
  let now = now_millis / 1000;
  let auth_ok = if spec.public_client {
    client_secret_opt.as_deref().is_none_or(str::is_empty)
  } else {
    client_secret_opt.as_deref().is_some_and(|sec| {
      ops::verify_secret(&key, &client_id, sec, now_millis)
    })
  };
  if !auth_ok {
    ops::record_failure(
      "token",
      Some(&client_id),
      "invalid_client",
      if spec.public_client {
        "公开客户端不应携带 client_secret"
      } else {
        "client_secret 校验失败或缺失"
      },
    );
    return Ok(token_error(
      StatusCode::UNAUTHORIZED,
      "invalid_client",
      "应用的 client_id 或密钥不对",
    ));
  }
  let invalid = |detail: &str| {
    ops::record_failure(
      "token",
      Some(&client_id),
      "invalid_grant",
      detail,
    );
    token_error(
      StatusCode::BAD_REQUEST,
      "invalid_grant",
      "授权码或 refresh token 无效，重新登录",
    )
  };
  let has_offline = |scope: &str| {
    scope.split_whitespace().any(|v| v == "offline_access")
  };
  let (scope, nonce, auth_time, refresh_out, user_sub): (
    String,
    Option<String>,
    i64,
    Option<String>,
    Option<String>,
  ) = match form.grant_type.as_str() {
    "authorization_code" => {
      let code = form.code.as_deref().unwrap_or("");
      let found = CODES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(code)
        .filter(|c| c.expires > now && c.client_id == client_id);
      let Some(found) = found else {
        return Ok(invalid("授权码不存在、已过期或不属于该应用"));
      };
      if form.redirect_uri.as_deref()
        != Some(found.redirect_uri.as_str())
      {
        return Ok(invalid(&format!(
          "换码时 redirect_uri 不匹配：收到 {}",
          ops::sanitize_uri_for_log(
            form.redirect_uri.as_deref().unwrap_or("")
          )
        )));
      }
      if spec.public_client
        && found.challenge.as_ref().is_none_or(|(_, m)| m != "S256")
      {
        return Ok(invalid("公开客户端缺少 S256 PKCE 挑战"));
      }
      if !pkce_ok(&found.challenge, form.code_verifier.as_deref()) {
        return Ok(invalid("PKCE code_verifier 校验失败"));
      }
      if crate::gate::session(&s.db, found.session_hash.clone())
        .await?
        .is_none()
      {
        return Ok(invalid("签发授权码对应的浏览器会话已失效"));
      }
      let refresh = if has_offline(&found.scope) {
        let cid = client_id.clone();
        let sh = found.session_hash.clone();
        let sc = found.scope.clone();
        let at = found.auth_time;
        let sub_opt = found.user_sub.clone();
        Some(
          s.db
            .call(move |c| {
              ops::issue_refresh_token_for(
                c,
                &cid,
                &sh,
                &sc,
                at,
                now_millis,
                sub_opt.as_deref(),
              )
            })
            .await?,
        )
      } else {
        None
      };
      (
        found.scope,
        found.nonce,
        found.auth_time,
        refresh,
        found.user_sub,
      )
    }
    "refresh_token" => {
      let Some(raw_rt) =
        form.refresh_token.as_deref().filter(|s| !s.is_empty())
      else {
        return Ok(invalid("缺少 refresh_token"));
      };
      let cid = client_id.clone();
      let raw_owned = raw_rt.to_string();
      let rotated = s
        .db
        .call(move |c| {
          ops::rotate_refresh_token(c, &cid, &raw_owned, now_millis)
        })
        .await?;
      match rotated {
        ops::RotateRefreshOutcome::Ok {
          new_token,
          scope,
          auth_time,
          user_sub,
        } => (scope, None, auth_time, Some(new_token), user_sub),
        ops::RotateRefreshOutcome::Reused => {
          return Ok(invalid(
            "检测到已轮换的 refresh_token 被重放，已撤销该会话族全部刷新令牌",
          ));
        }
        ops::RotateRefreshOutcome::Invalid => {
          // 兼容升级前签发的旧 HMAC refresh_token（含 '.'），仍绑定原浏览器会话且升级为持久化轮换令牌。
          let refresh_key = s
            .db
            .call_credentials(|c, key| {
              crate::gate::seed(c, key, "oidc.refresh_key")
            })
            .await?;
          let Some((hash, _, scope, auth_time)) = raw_rt
            .contains('.')
            .then(|| refresh_parse(&refresh_key, raw_rt))
            .flatten()
            .filter(|(_, c, _, _)| *c == client_id)
          else {
            return Ok(invalid("refresh_token 无效、已过期或已撤销"));
          };
          if crate::gate::session(&s.db, hash.clone())
            .await?
            .is_none()
          {
            return Ok(invalid(
              "旧 refresh_token 绑定的浏览器会话已失效",
            ));
          }
          let next = if has_offline(&scope) {
            let cid = client_id.clone();
            let sc = scope.clone();
            Some(
              s.db
                .call(move |c| {
                  ops::issue_refresh_token(
                    c, &cid, &hash, &sc, auth_time, now_millis,
                  )
                })
                .await?,
            )
          } else {
            None
          };
          (scope, None, auth_time, next, None)
        }
      }
    }
    _ => {
      ops::record_failure(
        "token",
        Some(&client_id),
        "unsupported_grant_type",
        format!("不支持的 grant_type：{}", form.grant_type),
      );
      return Ok(token_error(
        StatusCode::BAD_REQUEST,
        "unsupported_grant_type",
        "只支持 authorization_code 和 refresh_token",
      ));
    }
  };
  let Some(who) =
    identity_for_sub(&s.db, user_sub.as_deref(), &client_id).await?
  else {
    return Ok(invalid("当前登录账号已停用或无权访问该应用"));
  };
  let mut id_claims = profile(&who, &scope);
  ops::apply_custom_claims(&mut id_claims, &spec.claims);
  for (k, v) in [
    ("iss", json!(issuer)),
    ("sub", json!(who.sub)),
    ("aud", json!(client_id)),
    ("azp", json!(client_id)),
    ("iat", json!(now)),
    ("exp", json!(now + TOKEN_TTL)),
    ("auth_time", json!(auth_time)),
  ] {
    id_claims.insert(k.into(), v);
  }
  if let Some(nonce) = nonce {
    id_claims.insert("nonce".into(), json!(nonce));
  }
  let access = sign(
    &json!({"iss":issuer,"sub":who.sub,"aud":client_id,"client_id":client_id,"scope":scope,"iat":now,"exp":now+access_ttl,"jti":new_token()}),
    "at+jwt",
  )?;
  let id_token = sign(&Value::Object(id_claims), "JWT")?;
  let mut payload = json!({
    "access_token": access,
    "token_type": "Bearer",
    "expires_in": access_ttl,
    "id_token": id_token,
    "scope": scope,
  });
  if let Some(refresh) = refresh_out {
    payload["refresh_token"] = json!(refresh);
  }
  Ok(no_store(Json(payload).into_response()))
}

pub async fn userinfo(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
) -> Result<Response, AppError> {
  let unauthorized = |client_id: Option<&str>, detail: &str| {
    ops::record_failure(
      "userinfo",
      client_id,
      "invalid_token",
      detail,
    );
    let mut r = token_error(
      StatusCode::UNAUTHORIZED,
      "invalid_token",
      "access token 无效或过期",
    );
    r.headers_mut().insert(
      header::WWW_AUTHENTICATE,
      "Bearer error=\"invalid_token\"".parse().unwrap(),
    );
    r
  };
  let Some(issuer) = issuer(&s).await else {
    return Ok(unauthorized(None, "控制面没有对外的 https 地址"));
  };
  let now_secs = now_ms() / 1000;
  let Some(claims) = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "))
    .and_then(|t| verify(t.trim(), &issuer, now_secs, "at+jwt"))
  else {
    return Ok(unauthorized(
      None,
      "Bearer access_token 缺失、签名无效或已过期",
    ));
  };
  let admin_who = identity(&s.db).await?;
  let Some(client_id) = claims["client_id"].as_str() else {
    return Ok(unauthorized(None, "access_token 缺少 client_id"));
  };
  let Some(sub_str) = claims["sub"].as_str() else {
    return Ok(unauthorized(
      Some(client_id),
      "access_token 缺少 sub",
    ));
  };
  let (who, user_sub_check) = if sub_str == admin_who.sub.as_str() {
    (admin_who, None)
  } else {
    let Some(sso_who) =
      identity_for_sub(&s.db, Some(sub_str), client_id).await?
    else {
      return Ok(unauthorized(
        Some(client_id),
        "access_token 的 sub 不匹配或账号无权访问该应用",
      ));
    };
    (sso_who, Some(sub_str.to_string()))
  };
  let Some(iat) = claims["iat"].as_i64() else {
    return Ok(unauthorized(
      Some(client_id),
      "access_token 缺少签发时间 iat",
    ));
  };
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(resolved) =
    resolve_client(&s.db, &snap.world, client_id).await?
  else {
    return Ok(unauthorized(
      Some(client_id),
      "OIDC 应用已停用或不存在",
    ));
  };
  let spec = resolved.spec();
  let cid = client_id.to_string();
  let revoked = s
    .db
    .call(move |c| match user_sub_check.as_deref() {
      Some(sub) => {
        ops::is_user_token_revoked(c, &cid, sub, iat, now_secs)
      }
      None => ops::is_access_token_revoked(c, &cid, iat, now_secs),
    })
    .await?;
  if revoked {
    return Ok(unauthorized(
      Some(client_id),
      "access_token 对应的会话或应用令牌已吊销",
    ));
  }
  let scope = claims["scope"].as_str().unwrap_or("openid");
  let mut out = profile(&who, scope);
  ops::apply_custom_claims(&mut out, &spec.claims);
  out.insert("sub".into(), json!(who.sub));
  Ok(cors(no_store(Json(Value::Object(out)).into_response())))
}

#[derive(Deserialize)]
pub struct LogoutQuery {
  post_logout_redirect_uri: Option<String>,
  state: Option<String>,
}

/// 应用发起的退出：只跳回应用，不退出 Wharf 本身的登录。
pub async fn logout(
  State(s): State<Arc<AppState>>,
  Query(q): Query<LogoutQuery>,
) -> Result<Response, AppError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let mut target =
    q.post_logout_redirect_uri.as_deref().filter(|uri| {
      !uri.chars().any(|c| c.is_control() || c == ' ')
        && reqwest::Url::parse(uri).is_ok_and(|u| {
          u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.host_str().is_some_and(|h| {
              snap.world.routes.get(h).is_some_and(|r| {
                r.spec.sso.as_ref().is_some_and(is_oidc)
                  && crate::gate::paths::route_https_port_matches(
                    &snap.world,
                    &r.spec,
                    u.port(),
                  )
              })
            })
        })
    });
  if target.is_none()
    && let Some(raw_uri) = q.post_logout_redirect_uri.as_deref()
  {
    let uri_owned = raw_uri.to_string();
    if s
      .db
      .call(move |c| standalone::post_logout_allowed(c, &uri_owned))
      .await?
    {
      target = Some(raw_uri);
    }
  }
  Ok(match target {
    Some(uri) => {
      let pairs: Vec<(&str, &str)> = q
        .state
        .as_deref()
        .map(|v| ("state", v))
        .into_iter()
        .collect();
      redirect(&with_params(uri, &pairs))
    }
    None => page(StatusCode::OK, "已退出应用"),
  })
}

pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> Result<Json<OidcView>, AppError> {
  auth.require(Perm::Read)?;
  let issuer = issuer(&s).await;
  let snap = crate::snapshot::load(&s.db).await?;
  let who = identity(&s.db).await?;
  let now = now_ms();
  let (counts, standalone_clients) = s
    .db
    .call(move |c| {
      Ok((ops::active_refresh_counts(c, now)?, standalone::list(c)?))
    })
    .await?;
  let mut clients: Vec<OidcClientView> = snap
    .world
    .routes
    .iter()
    .filter_map(|(host, r)| {
      let sso = r.spec.sso.as_ref().filter(|s| is_oidc(s))?;
      let spec = sso.oidc.as_ref()?;
      let st = ops::secret_state(host);
      let prev_expires_at =
        st.prev_expires_at.filter(|exp| *exp > now);
      let gw = snap
        .world
        .route_gateway(&r.spec)
        .and_then(|name| snap.world.gateways.get(name))
        .map(|g| &g.spec);
      Some(OidcClientView {
        client_id: host.clone(),
        secret_ref: if spec.public_client {
          String::new()
        } else {
          format!("[[{}]]", secret_name(host))
        },
        redirect_uris: redirect_uris_for_gateway(host, spec, gw),
        public: sso.public,
        public_client: spec.public_client,
        claims: spec.claims.clone(),
        secret_version: st.version,
        secret_rotated_at: st.rotated_at,
        secret_prev_expires_at: prev_expires_at,
        active_refresh_tokens: counts.get(host).copied().unwrap_or(0),
        standalone: false,
        name: None,
        access_token_ttl_secs: Some(
          spec.access_token_ttl_secs.unwrap_or(TOKEN_TTL as u64),
        ),
      })
    })
    .collect();
  clients.extend(
    standalone_clients
      .iter()
      .map(|item| standalone::build_view(item, &counts, now)),
  );
  Ok(Json(OidcView {
    discovery: issuer
      .as_ref()
      .map(|i| format!("{i}/.well-known/openid-configuration")),
    issuer,
    username: who.username,
    email: who.email,
    clients,
  }))
}

pub(crate) fn email_ok(email: &str) -> bool {
  email.len() <= 254
    && email.split_once('@').is_some_and(|(a, b)| {
      !a.is_empty()
        && b.contains('.')
        && !b.starts_with('.')
        && !b.ends_with('.')
    })
    && !email.contains([' ', '\r', '\n', '<', '>', '"'])
}

pub async fn settings(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<OidcSettingsRequest>,
) -> Result<Json<Value>, AppError> {
  auth.require(Perm::Admin)?;
  let email = req
    .email
    .map(|e| e.trim().to_string())
    .filter(|e| !e.is_empty());
  if email.as_deref().is_some_and(|e| !email_ok(e)) {
    return Err(ApiError::invalid("邮箱格式不对").into());
  }
  s.db
    .call(move |c| db::set_setting(c, "oidc.email", email.as_deref()))
    .await?;
  Ok(Json(json!({"ok": true})))
}

/// 给不由 Wharf 部署的应用手工配置用；只能在页面上登录后查看。
pub async fn secret(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
) -> Result<Json<OidcSecretView>, AppError> {
  auth.require(Perm::Admin)?;
  crate::login::require_human(&auth)?;
  let host = wharf_api_types::normalize_host(&host);
  let snap = crate::snapshot::load(&s.db).await?;
  let Some(resolved) =
    resolve_client(&s.db, &snap.world, &host).await?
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
        "域名 {host} 是公开客户端，没有 client_secret，请使用 PKCE（S256）认证"
      ))
      .into(),
    );
  }
  let key = *CLIENT_KEY
    .get()
    .ok_or_else(|| ApiError::internal("OIDC 没有初始化"))?;
  Ok(Json(OidcSecretView {
    client_secret: client_secret(&key, &host),
    client_id: host,
  }))
}

pub(crate) async fn cleanup(s: &AppState) -> Result<(), ApiError> {
  let now = now_ms();
  let prev_cleared = s
    .db
    .call(move |c| {
      ops::cleanup_refresh_tokens(c, now)?;
      ops::cleanup_revocations(c, now / 1000)?;
      crate::sso_users::cleanup_sessions(c, now)?;
      ops::cleanup_expired_secret_prevs(c, now)
    })
    .await?;
  if prev_cleared > 0 {
    crate::log_redact::refresh(&s.db).await;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn client_secret_and_pkce() {
    let key = [7u8; 32];
    let secret = client_secret(&key, "a.example.test");
    assert!(secret_ok(&key, "a.example.test", &secret));
    assert!(!secret_ok(&key, "b.example.test", &secret));
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = Some((
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
      "S256".into(),
    ));
    assert!(pkce_ok(&challenge, Some(verifier)));
    assert!(!pkce_ok(&challenge, Some("wrong")));
    assert!(!pkce_ok(&challenge, None));
  }
  #[tokio::test]
  async fn rs256_sign_and_verify() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let _oidc_lock = super::extra_tests::OIDC_TEST_LOCK.lock().await;
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let n = URL_SAFE_NO_PAD
      .encode(public.modulus().big_endian_without_leading_zero());
    *SIGNER.write().unwrap_or_else(|e| e.into_inner()) =
      Some(OidcKeyRing {
        current: Signer {
          pair: Arc::new(pair),
          kid: "k".into(),
          n,
          e: "AQAB".into(),
        },
        previous: None,
        rotated_at: None,
      });
    let token = sign(
      &json!({"iss":"https://w.example.test","sub":"x","exp":200}),
      "JWT",
    )
    .unwrap();
    assert_eq!(
      verify(&token, "https://w.example.test", 100, "JWT").unwrap()["sub"],
      "x"
    );
    assert!(
      verify(&token, "https://w.example.test", 100, "at+jwt")
        .is_none()
    );
    assert!(
      verify(&token, "https://w.example.test", 300, "JWT").is_none()
    );
    assert!(
      verify(&token, "https://other.example.test", 100, "JWT")
        .is_none()
    );
    let (raw, _) = token.rsplit_once('.').unwrap();
    assert!(
      verify(
        &format!("{raw}.AAAA"),
        "https://w.example.test",
        100,
        "JWT"
      )
      .is_none()
    );
  }
  #[test]
  fn refresh_round_trip() {
    let key = [3u8; 32];
    let t =
      refresh_sign(&key, "abc", "a.example.test", "openid email", 9);
    assert_eq!(
      refresh_parse(&key, &t),
      Some((
        "abc".into(),
        "a.example.test".into(),
        "openid email".into(),
        9
      ))
    );
    assert!(refresh_parse(&key, &t.replace("abc", "abd")).is_none());
  }
  #[test]
  fn redirect_rules() {
    let sso = |uris: &[&str]| -> SsoSpec {
      serde_json::from_value(
        json!({"mode":"oidc","oidc":{"redirect_uris":uris}}),
      )
      .unwrap()
    };
    let host = "a.example.test";
    validate(
      host,
      &sso(&[
        "/cb",
        "https://a.example.test/x",
        "app.immich:///oauth-callback",
      ]),
    )
    .unwrap();
    for bad in [
      "https://evil.test/cb",
      "http://a.example.test/cb",
      "javascript:alert(1)",
      "https://a.example.test:8443/cb",
    ] {
      assert!(validate(host, &sso(&[bad])).is_err(), "{bad}");
    }
  }

  #[tokio::test]
  async fn verify_rejects_wrong_typ_and_alg() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let _oidc_lock = super::extra_tests::OIDC_TEST_LOCK.lock().await;
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let n = URL_SAFE_NO_PAD
      .encode(public.modulus().big_endian_without_leading_zero());
    *SIGNER.write().unwrap_or_else(|e| e.into_inner()) =
      Some(OidcKeyRing {
        current: Signer {
          pair: Arc::new(pair),
          kid: "k".into(),
          n,
          e: "AQAB".into(),
        },
        previous: None,
        rotated_at: None,
      });
    let at = sign(
      &json!({"iss":"https://w.example.test","sub":"x","exp":200}),
      "at+jwt",
    )
    .unwrap();
    let id = sign(
      &json!({"iss":"https://w.example.test","sub":"x","exp":200}),
      "JWT",
    )
    .unwrap();
    assert!(
      verify(&at, "https://w.example.test", 100, "at+jwt").is_some()
    );
    assert!(
      verify(&id, "https://w.example.test", 100, "at+jwt").is_none()
    );
    let (_, rest) = at.split_once('.').unwrap();
    let fake_header =
      URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"at+jwt"}"#);
    assert!(
      verify(
        &format!("{fake_header}.{rest}"),
        "https://w.example.test",
        100,
        "at+jwt"
      )
      .is_none()
    );
  }

  #[test]
  fn non_443_redirect_uris_and_validate() {
    let sso: SsoSpec = serde_json::from_value(json!({
      "mode": "oidc",
      "oidc": {
        "redirect_uris": ["/cb", "https://a.example.test:8443/done"]
      }
    }))
    .unwrap();
    let gw: wharf_api_types::spec::GatewaySpec =
      serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "https_port": 8443
      }))
      .unwrap();
    let uris = redirect_uris_for_gateway(
      "a.example.test",
      sso.oidc.as_ref().unwrap(),
      Some(&gw),
    );
    assert_eq!(
      uris,
      vec![
        "https://a.example.test:8443/cb",
        "https://a.example.test:8443/done",
      ]
    );
    assert!(
      validate_with_ports("a.example.test", &sso, &[Some(8443)])
        .is_ok()
    );
    assert!(
      validate_with_ports("a.example.test", &sso, &[None]).is_err()
    );
    assert!(
      validate_with_ports("a.example.test", &sso, &[Some(9443)])
        .is_err()
    );
  }
}
