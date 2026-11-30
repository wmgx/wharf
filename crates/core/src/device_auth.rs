//! CLI 浏览器一键授权登录（Device Authorization Flow + X25519 端到端加密回传，`R17.1`）。
//!
//! 流程：
//! 1. CLI 生成临时 X25519 密钥对，调用 `POST /api/device-auth/start` 获取 5 分钟短码 `user_code`、确认地址和控制面公钥短指纹；
//! 2. 用户在浏览器打开 `/device-auth?code=...`，若未登录则就地使用管理员账号密码（含 TOTP）登录；
//! 3. 确认页面展示短码、公钥指纹与请求的权限/范围/有效期，经 CSRF 校验后由管理员批准；
//! 4. 控制面生成 API token，用 X25519 + ChaCha20-Poly1305 加密 `{ token, core_key, token_name, perms }` 暂存内存；
//! 5. CLI 轮询 `POST /api/device-auth/poll` 一次性领走密文并立即销毁内存条目。

use std::{
  collections::{BTreeMap, HashMap},
  net::SocketAddr,
  sync::{Arc, LazyLock, Mutex},
};

use axum::{
  Json,
  extract::{ConnectInfo, State},
  http::{HeaderMap, header},
  response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use wharf_api_types::{
  ApiError, ErrorCode,
  seal::{KeyShare, Role},
  validate_name,
  view::{
    DeviceAuthPollRequest, DeviceAuthPollResponse,
    DeviceAuthStartRequest, DeviceAuthStartResponse,
    DeviceAuthStatus, Perm, TokenSettings,
  },
};

use crate::{
  api::AppError, auth::new_token, db::now_ms, state::AppState,
};

#[path = "device_auth_page.rs"]
mod page;
pub use page::{page_get, page_login, page_post};

const DEVICE_TTL_MS: i64 = 5 * 60 * 1000;
const POLL_INTERVAL_SECS: u64 = 2;
const MAX_PENDING: usize = 200;
const START_RATE_WINDOW_MS: i64 = 15 * 60 * 1000;
const START_RATE_MAX_PER_IP: usize = 20;
const START_RATE_MAX_IPS: usize = 1024;
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

enum DeviceState {
  Pending,
  Approved {
    server_public_key: String,
    sealed_payload: String,
  },
  Denied,
}

struct DeviceAuthEntry {
  device_code: String,
  user_code: String,
  cli_public_key: String,
  name: Option<String>,
  settings: TokenSettings,
  hostname: Option<String>,
  source_ip: String,
  core_key_fingerprint: String,
  expires_at: i64,
  state: DeviceState,
}

#[derive(Serialize)]
struct SealedCredentials<'a> {
  token: &'a str,
  core_key: &'a str,
  token_name: &'a str,
  perms: &'a [Perm],
}

static PENDING: LazyLock<Mutex<BTreeMap<String, DeviceAuthEntry>>> =
  LazyLock::new(|| Mutex::new(BTreeMap::new()));

static START_RATE: LazyLock<Mutex<HashMap<String, Vec<i64>>>> =
  LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn clear_pending() {
  PENDING.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
pub(crate) fn clear_rate_limit_for_test() {
  START_RATE.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn check_start_rate(ip: &str, now: i64) -> Result<(), ApiError> {
  let mut table =
    START_RATE.lock().unwrap_or_else(|e| e.into_inner());
  table.retain(|_, times| {
    times.retain(|t| now - *t < START_RATE_WINDOW_MS);
    !times.is_empty()
  });
  if table.len() >= START_RATE_MAX_IPS && !table.contains_key(ip) {
    return Err(ApiError::new(
      ErrorCode::Busy,
      "当前登录授权请求过多，请稍后再试",
    ));
  }
  let list = table.entry(ip.to_string()).or_default();
  if list.len() >= START_RATE_MAX_PER_IP {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "当前来源发起登录授权过于频繁，请 15 分钟后再试",
    ));
  }
  list.push(now);
  Ok(())
}

fn generate_user_code() -> Result<String, ApiError> {
  let mut raw = [0u8; 8];
  getrandom::fill(&mut raw)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  let chars: String = raw
    .iter()
    .map(|b| {
      CODE_ALPHABET[(*b as usize) % CODE_ALPHABET.len()] as char
    })
    .collect();
  Ok(format!("{}-{}", &chars[..4], &chars[4..]))
}

fn normalize_user_code(raw: &str) -> String {
  let clean: String = raw
    .chars()
    .filter(|c| c.is_ascii_alphanumeric())
    .map(|c| c.to_ascii_uppercase())
    .collect();
  if clean.len() == 8 {
    format!("{}-{}", &clean[..4], &clean[4..])
  } else {
    clean
  }
}

fn sanitize_hostname(raw: Option<String>) -> Option<String> {
  let cleaned: String = raw?
    .trim()
    .chars()
    .filter(|c| !c.is_control())
    .take(64)
    .collect();
  (!cleaned.is_empty()).then_some(cleaned)
}

fn csrf_token(
  key: &[u8; 32],
  session_hash: &str,
  code: &str,
) -> String {
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受 32 字节密钥");
  mac.update(b"wharf-device-auth-csrf-v1:");
  mac.update(session_hash.as_bytes());
  mac.update(b":");
  mac.update(code.as_bytes());
  URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn csrf_ok(
  key: &[u8; 32],
  session_hash: &str,
  code: &str,
  submitted: &str,
) -> bool {
  let Ok(sig) = URL_SAFE_NO_PAD.decode(submitted.trim()) else {
    return false;
  };
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受 32 字节密钥");
  mac.update(b"wharf-device-auth-csrf-v1:");
  mac.update(session_hash.as_bytes());
  mac.update(b":");
  mac.update(code.as_bytes());
  mac.verify_slice(&sig).is_ok()
}

fn no_store_json<T: Serialize>(value: T) -> Response {
  let mut r = Json(value).into_response();
  r.headers_mut()
    .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
  r
}

async fn request_origin(
  s: &AppState,
  peer: std::net::IpAddr,
  headers: &HeaderMap,
) -> String {
  if let Some(url) = crate::join::default_url(s).await {
    return url.trim_end_matches('/').to_string();
  }
  let proto = crate::source_trust::forwarded_proto(peer, headers)
    .unwrap_or("http");
  if let Some(host) = headers
    .get(header::HOST)
    .and_then(|v| v.to_str().ok())
    .filter(|h| !h.is_empty() && !h.contains(['/', ' ', '\r', '\n']))
  {
    return format!("{proto}://{host}");
  }
  String::new()
}

/// `POST /api/device-auth/start`：发起浏览器一键授权登录（无需 token）。
pub async fn start(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<DeviceAuthStartRequest>,
) -> Result<Response, AppError> {
  let now = now_ms();
  let source_ip = crate::login::client_key(peer.ip(), &headers);
  check_start_rate(&source_ip, now)?;

  // 校验 CLI 临时公钥格式且拒绝低阶点。
  KeyShare::generate()
    .finish(&req.cli_public_key, "validate", Role::Core)
    .map_err(|_| {
      ApiError::invalid("cli_public_key 格式不对或无效")
    })?;

  if let Some(name) = &req.name {
    validate_name("令牌", name)?;
  }
  if let Some(exp) = req.expires_at
    && exp.timestamp_millis() <= now
  {
    return Err(ApiError::invalid("有效期必须晚于现在").into());
  }
  let perms = if req.perms.is_empty() {
    vec![Perm::Read, Perm::Plan, Perm::Apply]
  } else {
    req.perms
  };
  let mut settings = TokenSettings {
    perms,
    expires_at: req.expires_at,
    allowed_from: req.allowed_from,
    services: req.services,
    max_uses: req.max_uses,
  };
  settings.normalize()?;

  let device_code = new_token();
  let user_code = generate_user_code()?;
  let core_key_fingerprint =
    crate::key_rotation::fingerprint(&s.core_keys().public_key());
  let origin = request_origin(&s, peer.ip(), &headers).await;
  let verification_url = format!("{origin}/device-auth");
  let verification_url_complete = format!(
    "{verification_url}?code={}",
    urlencoding::encode(&user_code)
  );

  {
    let mut table = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    table.retain(|_, entry| entry.expires_at > now);
    if table.len() >= MAX_PENDING {
      return Err(
        ApiError::new(
          ErrorCode::Busy,
          "待批准登录请求过多，请稍后再试",
        )
        .into(),
      );
    }
    table.insert(
      device_code.clone(),
      DeviceAuthEntry {
        device_code: device_code.clone(),
        user_code: user_code.clone(),
        cli_public_key: req.cli_public_key,
        name: req.name,
        settings,
        hostname: sanitize_hostname(req.hostname),
        source_ip,
        core_key_fingerprint: core_key_fingerprint.clone(),
        expires_at: now + DEVICE_TTL_MS,
        state: DeviceState::Pending,
      },
    );
  }

  Ok(no_store_json(DeviceAuthStartResponse {
    device_code,
    user_code,
    verification_url,
    verification_url_complete,
    expires_in: (DEVICE_TTL_MS / 1000) as u64,
    interval: POLL_INTERVAL_SECS,
    core_key_fingerprint,
  }))
}

fn empty_poll(status: DeviceAuthStatus) -> DeviceAuthPollResponse {
  DeviceAuthPollResponse {
    status,
    server_public_key: None,
    sealed_payload: None,
    core_key_fingerprint: None,
  }
}

/// `POST /api/device-auth/poll`：CLI 轮询审批结果，批准后一次性领取加密凭据。
pub async fn poll(
  Json(req): Json<DeviceAuthPollRequest>,
) -> Result<Response, AppError> {
  let now = now_ms();
  let response = {
    let mut table = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    table.retain(|_, entry| entry.expires_at > now);
    match table.get(&req.device_code) {
      None => empty_poll(DeviceAuthStatus::Expired),
      Some(entry) => match &entry.state {
        DeviceState::Pending => empty_poll(DeviceAuthStatus::Pending),
        DeviceState::Denied => {
          table.remove(&req.device_code);
          empty_poll(DeviceAuthStatus::Denied)
        }
        DeviceState::Approved { .. } => {
          let consumed = table.remove(&req.device_code).unwrap();
          let DeviceState::Approved {
            server_public_key,
            sealed_payload,
          } = consumed.state
          else {
            unreachable!()
          };
          DeviceAuthPollResponse {
            status: DeviceAuthStatus::Approved,
            server_public_key: Some(server_public_key),
            sealed_payload: Some(sealed_payload),
            core_key_fingerprint: Some(consumed.core_key_fingerprint),
          }
        }
      },
    }
  };
  Ok(no_store_json(response))
}

#[cfg(test)]
#[path = "device_auth_tests.rs"]
mod tests;
