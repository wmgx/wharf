use super::{cookie, rt_key};
use crate::db::{Db, now_ms};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;
use wharf_api_types::ApiError;

pub(super) const ACCESS_TTL: i64 = 600;

pub(super) fn credential_host(
  peer: std::net::IpAddr,
  headers: &HeaderMap,
) -> Option<String> {
  crate::source_trust::forwarded_host(peer, headers)
}

pub(super) fn refresh_return_uri(
  headers: &HeaderMap,
) -> Option<String> {
  use crate::source_trust::single_header;
  if single_header(headers, "x-forwarded-method") != Some("GET")
    || !headers
      .get(axum::http::header::ACCEPT)
      .and_then(|v| v.to_str().ok())
      .is_some_and(|v| v.contains("text/html"))
  {
    return None;
  }
  let uri = single_header(headers, "x-forwarded-uri")?;
  (uri.starts_with('/')
    && !uri.chars().any(|ch| ch.is_control() || ch == '\\'))
  .then(|| uri.to_string())
}

pub(super) fn refresh_return_url(
  peer: std::net::IpAddr,
  headers: &HeaderMap,
  host: &str,
) -> Option<String> {
  let uri = refresh_return_uri(headers)?;
  let proto = crate::source_trust::forwarded_proto(peer, headers)?;
  let authority = crate::source_trust::forwarded_authority_for_proto(
    peer, headers, proto,
  )
  .filter(|auth| {
    auth == host
      || auth
        .strip_prefix(host)
        .is_some_and(|rest| rest.starts_with(':'))
  })
  .unwrap_or_else(|| host.to_string());
  Some(format!("{proto}://{authority}{uri}"))
}

fn sign(
  key: &SigningKey,
  username: &str,
  host: &str,
  now: i64,
) -> String {
  sign_ttl(key, username, host, now, ACCESS_TTL)
}
fn sign_ttl(
  key: &SigningKey,
  username: &str,
  host: &str,
  now: i64,
  ttl: i64,
) -> String {
  let header =
    URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
  let claims = URL_SAFE_NO_PAD.encode(
    json!({"iss":"wharf","sub":username,"aud":host,"iat":now,"exp":now+ttl})
      .to_string(),
  );
  let raw = format!("{header}.{claims}");
  format!(
    "{raw}.{}",
    URL_SAFE_NO_PAD.encode(key.sign(raw.as_bytes()).to_bytes())
  )
}
pub(super) fn probe_token(
  key: &SigningKey,
  host: &str,
  now: i64,
) -> String {
  sign_ttl(key, "_wharf_probe", host, now, 30)
}

#[test]
fn probe_cookie_is_audience_bound_and_short_lived() {
  let key = SigningKey::from_bytes(&[3; 32]);
  let token = probe_token(&key, "app.example.test", 100);
  assert_eq!(
    verify(&key, &token, "app.example.test", 129).as_deref(),
    Some("_wharf_probe")
  );
  assert!(verify(&key, &token, "other.example.test", 129).is_none());
  assert!(verify(&key, &token, "app.example.test", 130).is_none());
}

pub(crate) fn rt_sign(
  key: &[u8],
  hash: &str,
  host: &str,
  exp: i64,
) -> String {
  let raw = format!("{hash}.{}.{exp}", URL_SAFE_NO_PAD.encode(host));
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受任意长度密钥");
  mac.update(raw.as_bytes());
  format!(
    "{raw}.{}",
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
  )
}
pub(super) fn rt_sign_at(
  key: &[u8],
  hash: &str,
  host: &str,
  exp: i64,
  iat: i64,
) -> String {
  let raw =
    format!("{hash}.{}.{exp}.{iat}", URL_SAFE_NO_PAD.encode(host));
  let mut mac = Hmac::<Sha256>::new_from_slice(key)
    .expect("HMAC 接受任意长度密钥");
  mac.update(raw.as_bytes());
  format!(
    "{raw}.{}",
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
  )
}
/// 解析刷新凭据，返回 `(session_hash, exp_secs, iat_secs)`；兼容旧 3 段无 `iat` 凭据（`iat = 0`）。
pub(super) fn rt_parse_detail(
  key: &[u8],
  text: &str,
  host: &str,
  now: i64,
) -> Option<(String, i64, i64)> {
  let (raw, sig) = text.rsplit_once('.')?;
  let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
  mac.update(raw.as_bytes());
  mac.verify_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
  let parts: Vec<&str> = raw.split('.').collect();
  let (hash, audience, exp_str, iat) = match parts.as_slice() {
    [hash, audience, exp] => (*hash, *audience, *exp, 0),
    [hash, audience, exp, iat] => {
      (*hash, *audience, *exp, iat.parse::<i64>().ok()?)
    }
    _ => return None,
  };
  let exp = exp_str.parse::<i64>().ok()?;
  if host.is_empty()
    || URL_SAFE_NO_PAD.decode(audience).ok()?.as_slice()
      != host.as_bytes()
    || hash.len() != 64
    || !hash.bytes().all(|b| b.is_ascii_hexdigit())
    || exp <= now
  {
    return None;
  }
  Some((hash.into(), exp, iat))
}
pub(super) fn rt_parse(
  key: &[u8],
  text: &str,
  host: &str,
  now: i64,
) -> Option<String> {
  rt_parse_detail(key, text, host, now).map(|(hash, _, _)| hash)
}
pub(crate) fn access_cookie_capped(
  key: &SigningKey,
  user: &str,
  host: &str,
  now: i64,
  max_ttl: i64,
  secure: bool,
) -> String {
  // 只给隔离 lab 缩短凭据，不改变正式的十分钟有效期；临时会话不超过剩余时长。
  let base = std::env::var("WHARF_GATE_ACCESS_SECS")
    .ok()
    .and_then(|v| v.parse::<i64>().ok())
    .filter(|n| *n > 0 && *n <= ACCESS_TTL)
    .unwrap_or(ACCESS_TTL);
  let ttl = base.min(max_ttl.max(1));
  let token = if ttl == ACCESS_TTL {
    sign(key, user, host, now)
  } else {
    sign_ttl(key, user, host, now, ttl)
  };
  super::gate_cookie_secure("wharf_gate", &token, ttl, secure)
}
pub(super) async fn rt_user(
  db: &Db,
  headers: &HeaderMap,
  host: &str,
) -> Result<Option<String>, ApiError> {
  let key = rt_key(db).await?;
  let Some(hash) = cookie(headers, "wharf_gate_rt")
    .and_then(|t| rt_parse(&key, t, host, now_ms() / 1000))
  else {
    return Ok(None);
  };
  let Some(info) = super::step_up::session_info(db, hash).await?
  else {
    return Ok(None);
  };
  Ok(info.allows_route(host).then_some(info.username))
}
pub(super) fn verify(
  key: &SigningKey,
  token: &str,
  host: &str,
  now: i64,
) -> Option<String> {
  let parts: Vec<_> = token.split('.').collect();
  if parts.len() != 3 {
    return None;
  }
  let head: serde_json::Value =
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).ok()?)
      .ok()?;
  if head["alg"] != "EdDSA" {
    return None;
  }
  let signature = ed25519_dalek::Signature::from_slice(
    &URL_SAFE_NO_PAD.decode(parts[2]).ok()?,
  )
  .ok()?;
  key
    .verifying_key()
    .verify_strict(
      format!("{}.{}", parts[0], parts[1]).as_bytes(),
      &signature,
    )
    .ok()?;
  let claims: serde_json::Value =
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).ok()?)
      .ok()?;
  if host.is_empty()
    || claims["iss"] != "wharf"
    || claims["aud"].as_str() != Some(host)
    || claims["exp"].as_i64()? <= now
  {
    return None;
  }
  let user = claims["sub"].as_str()?;
  (!user.is_empty()).then(|| user.to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  const HOST: &str = "a.example.test";

  #[test]
  fn access_verify() {
    let key = SigningKey::from_bytes(&[0; 32]);
    let token = sign(&key, "admin", HOST, 1700000000);
    assert_eq!(
      token,
      "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJhLmV4YW1wbGUudGVzdCIsImV4cCI6MTcwMDAwMDYwMCwiaWF0IjoxNzAwMDAwMDAwLCJpc3MiOiJ3aGFyZiIsInN1YiI6ImFkbWluIn0.mA9nTq0irJFh-Gxp7BiJFOSovAJbyyicFL_a5cl1FOH-8FbuBVqAHoZJnLqLNxiiYBckxNthjjFNUc8gi6NDBQ"
    );
    assert_eq!(
      verify(&key, &token, HOST, 1700000001).as_deref(),
      Some("admin")
    );
    assert!(
      verify(&key, &token, "b.example.test", 1700000001).is_none()
    );
    assert!(verify(&key, &token, HOST, 1700000600).is_none());
    assert!(
      verify(
        &SigningKey::from_bytes(&[2; 32]),
        &token,
        HOST,
        1700000001
      )
      .is_none()
    );
    assert!(rt_parse(&[0; 32], &token, HOST, 1700000001).is_none());
  }

  #[test]
  fn probe_token_is_scoped_to_one_host_and_thirty_seconds() {
    let key = SigningKey::from_bytes(&[0; 32]);
    let token = probe_token(&key, HOST, 1000);
    assert_eq!(
      verify(&key, &token, HOST, 1029).as_deref(),
      Some("_wharf_probe")
    );
    assert!(verify(&key, &token, HOST, 1030).is_none());
    assert!(verify(&key, &token, "b.example.test", 1000).is_none());
  }

  #[test]
  fn refresh_signature_and_expiry() {
    let hash = "a".repeat(64);
    let key = [7; 32];
    let good = rt_sign(&key, &hash, HOST, 2000);
    assert_eq!(rt_parse(&key, &good, HOST, 1000), Some(hash.clone()));
    assert!(rt_parse(&key, &good, "b.example.test", 1000).is_none());
    assert!(rt_parse(&[8; 32], &good, HOST, 1000).is_none());
    assert!(rt_parse(&key, &good, HOST, 2000).is_none());
    assert!(
      rt_parse(&key, &good.replace(".2000.", ".3000."), HOST, 1000)
        .is_none()
    );

    let legacy = format!("{hash}.2000");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(legacy.as_bytes());
    let legacy = format!(
      "{legacy}.{}",
      URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    );
    assert!(rt_parse(&key, &legacy, HOST, 1000).is_none());
  }

  #[tokio::test]
  async fn untrusted_peer_cannot_redeem_site_ticket() {
    use super::super::{SiteQuery, TICKETS, Ticket, site_gate};
    use axum::extract::{ConnectInfo, Query, State};
    let state = crate::rules::tests::test_state();
    let code = "untrusted-peer-fixture".to_string();
    TICKETS.lock().unwrap().insert(
      code.clone(),
      Ticket {
        host: HOST.into(),
        session_hash: "session-fixture".into(),
        expires: now_ms() / 1000 + 60,
      },
    );
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-host", HOST.parse().unwrap());
    let response = site_gate(
      State(state),
      Query(SiteQuery {
        code: Some(code.clone()),
        rd: None,
      }),
      ConnectInfo("203.0.113.19:12345".parse().unwrap()),
      headers,
    )
    .await
    .ok()
    .unwrap();
    let ticket = TICKETS.lock().unwrap().remove(&code);
    assert_eq!(response.status(), 403);
    assert!(!response.headers().contains_key("set-cookie"));
    assert!(ticket.is_some());
  }

  #[test]
  fn host_normalization() {
    let mut headers = HeaderMap::new();
    headers.insert(
      "x-forwarded-host",
      "A.example.test:443".parse().unwrap(),
    );
    assert_eq!(
      crate::source_trust::forwarded_host_with(true, &headers)
        .map(|v| v.host().to_ascii_lowercase())
        .as_deref(),
      Some(HOST)
    );
    headers.append(
      "x-forwarded-host",
      "other.example.test".parse().unwrap(),
    );
    assert!(
      crate::source_trust::forwarded_host_with(true, &headers)
        .is_none()
    );
  }
}
