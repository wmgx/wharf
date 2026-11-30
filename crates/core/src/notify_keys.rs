//! 通知出口：给自己的服务和脚本发通知用的地址 `POST /notify/<口令>`，消息走 Wharf 已配置的通知渠道。
//!
//! 每个调用方一个凭证（按名字）。完整地址同时存成密钥 `NOTIFY_URL_<名字>`，
//! 服务在环境变量里写 `[[NOTIFY_URL_<名字>]]` 就能用，不用把地址抄来抄去。删凭证时密钥一起删。

use std::{
  collections::HashMap,
  sync::{Arc, Mutex},
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{ConnectInfo, Path, State},
  http::{HeaderMap, StatusCode},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{ApiError, validate_name, view::Perm};

use crate::{
  api::ApiResult,
  auth::{Auth, hash_token, new_token},
  db::{now_ms, sql_err},
  notify::{self, Event},
  state::AppState,
};

pub const SECRET_PREFIX: &str = "NOTIFY_URL_";
/// 消息最长 8 KB，超出截断。
const MAX_BODY: usize = 8 * 1024;
/// 每个凭证每分钟最多发这么多条，防止脚本写错了刷屏。
const PER_MINUTE: usize = 20;

pub fn secret_name(name: &str) -> String {
  format!(
    "{SECRET_PREFIX}{}",
    name.to_ascii_uppercase().replace('-', "_")
  )
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<Value>> {
  auth.require(Perm::Read)?;
  Ok(Json(
    s.db
      .call(|c| {
        let mut stmt = c
          .prepare("SELECT name, created_at, last_used_at FROM notify_keys ORDER BY name")
          .map_err(sql_err)?;
        let rows = stmt
          .query_map([], |r| {
            let name: String = r.get(0)?;
            Ok(json!({
              "name": name,
              "secret": secret_name(&name),
              "created_at": r.get::<_, i64>(1)?,
              "last_used_at": r.get::<_, Option<i64>>(2)?,
            }))
          })
          .map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
      })
      .await?,
  ))
}

/// 新建凭证，返回完整地址。同名已存在时换一个新口令，旧地址失效。
pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  validate_name("通知凭证", &name)?;
  let base = crate::join::default_url(&s).await.ok_or_else(|| {
    ApiError::invalid("不知道控制面的访问地址，没法生成通知地址")
      .with_hint("先给控制面配一个域名或公网地址")
  })?;
  let token =
    format!("wnk_{}", new_token().trim_start_matches("wh_"));
  let url = format!("{}/notify/{token}", base.trim_end_matches('/'));
  let secret = secret_name(&name);
  let (n, sec, u) = (name.clone(), secret.clone(), url.clone());
  s.db
    .call_credentials(move |c, key| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      tx.execute(
        "INSERT INTO notify_keys (name, hash, created_at) VALUES (?1, ?2, ?3)
         ON CONFLICT (name) DO UPDATE SET hash = excluded.hash, created_at = excluded.created_at, last_used_at = NULL",
        params![n, hash_token(&token), now_ms()],
      )
      .map_err(sql_err)?;
      key.put_secret(&tx, &sec, &u, now_ms(), true)?;
      tx.commit().map_err(sql_err)
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(json!({ "name": name, "secret": secret, "url": url })))
}

pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  let secret = secret_name(&name);
  let removed = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let n = tx
        .execute("DELETE FROM notify_keys WHERE name = ?1", [&name])
        .map_err(sql_err)?;
      tx.execute(
        "DELETE FROM notify_dedupe WHERE key_name = ?1",
        [&name],
      )
      .map_err(sql_err)?;
      tx.execute("DELETE FROM secrets WHERE name = ?1", [&secret])
        .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(n)
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(json!({ "removed": removed > 0 })))
}

const DEFAULT_COOLDOWN_SECS: i64 = 300;
const MAX_COOLDOWN_SECS: i64 = 24 * 3600;
const MAX_DEDUPE_KEY: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryLevel {
  Urgent,
  Digest,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedMessage {
  title: Option<String>,
  text: String,
  level: DeliveryLevel,
  dedupe_key: Option<String>,
  cooldown_ms: Option<i64>,
}

fn parse_cooldown_secs(v: &Value) -> Result<i64, &'static str> {
  let secs = if let Some(n) = v.as_i64() {
    n
  } else if let Some(raw) = v.as_str() {
    let s = raw.trim();
    if let Ok(n) = s.parse::<i64>() {
      n
    } else if let Some((digits, mul)) = s
      .strip_suffix('s')
      .map(|d| (d, 1_i64))
      .or_else(|| s.strip_suffix('m').map(|d| (d, 60)))
      .or_else(|| s.strip_suffix('h').map(|d| (d, 3600)))
      .or_else(|| s.strip_suffix('d').map(|d| (d, 86_400)))
    {
      let n = digits.parse::<i64>().map_err(
        |_| "cooldown 须为 1 秒到 24 小时（如 300、10m、1h）",
      )?;
      n.checked_mul(mul)
        .ok_or("cooldown 须为 1 秒到 24 小时（如 300、10m、1h）")?
    } else {
      return Err("cooldown 须为 1 秒到 24 小时（如 300、10m、1h）");
    }
  } else {
    return Err("cooldown 须为 1 秒到 24 小时（如 300、10m、1h）");
  };
  if !(1..=MAX_COOLDOWN_SECS).contains(&secs) {
    return Err("cooldown 须为 1 秒到 24 小时（如 300、10m、1h）");
  }
  Ok(secs)
}

fn parse_message(
  _headers: &HeaderMap,
  body: &str,
) -> Result<ParsedMessage, &'static str> {
  let (title, raw_text, level, dedupe_key, cooldown_ms) =
    match serde_json::from_str::<Value>(body) {
      Ok(v) if v.is_object() => {
        let title = v
          .get("title")
          .and_then(Value::as_str)
          .map(str::trim)
          .filter(|t| !t.is_empty())
          .map(crate::log_redact::redact_text);
        let has_explicit_text = v
          .get("text")
          .and_then(Value::as_str)
          .or_else(|| v.get("message").and_then(Value::as_str));
        let text = match has_explicit_text {
          Some(s) => s.to_string(),
          None if title.is_some() => String::new(),
          None => body.to_string(),
        };
        let level = match v.get("level") {
          None | Some(Value::Null) => DeliveryLevel::Urgent,
          Some(Value::String(s))
            if s.trim().eq_ignore_ascii_case("urgent") =>
          {
            DeliveryLevel::Urgent
          }
          Some(Value::String(s))
            if s.trim().eq_ignore_ascii_case("digest") =>
          {
            DeliveryLevel::Digest
          }
          _ => return Err("level 只支持 urgent 或 digest"),
        };
        let dedupe_key = match v.get("dedupe_key") {
          None | Some(Value::Null) => None,
          Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
              || trimmed.len() > MAX_DEDUPE_KEY
              || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
              return Err("dedupe_key 须为 1 到 128 字节的非空文本");
            }
            Some(trimmed.to_string())
          }
          _ => return Err("dedupe_key 须为字符串"),
        };
        let cooldown_val =
          v.get("cooldown").or_else(|| v.get("cooldown_secs"));
        let cooldown_ms = match cooldown_val {
          None | Some(Value::Null) => {
            dedupe_key.as_ref().map(|_| DEFAULT_COOLDOWN_SECS * 1000)
          }
          Some(val) => {
            if dedupe_key.is_none() {
              return Err("使用 cooldown 必须同时提供 dedupe_key");
            }
            Some(parse_cooldown_secs(val)? * 1000)
          }
        };
        (title, text, level, dedupe_key, cooldown_ms)
      }
      _ => {
        (None, body.to_string(), DeliveryLevel::Urgent, None, None)
      }
    };
  let mut text = crate::log_redact::redact_text(raw_text.trim());
  if text.len() > MAX_BODY {
    let mut end = MAX_BODY;
    while !text.is_char_boundary(end) {
      end -= 1;
    }
    text.truncate(end);
    text.push_str("\n…（太长，已截断）");
  }
  Ok(ParsedMessage {
    title,
    text,
    level,
    dedupe_key,
    cooldown_ms,
  })
}

#[cfg(test)]
fn message(
  headers: &HeaderMap,
  body: &str,
) -> (Option<String>, String) {
  let parsed = parse_message(headers, body).expect("测试消息应有效");
  (parsed.title, parsed.text)
}

pub(crate) async fn prune_dedupe(
  state: &AppState,
  now: i64,
) -> Result<usize, ApiError> {
  state
    .db
    .call(move |c| {
      c.execute(
        "DELETE FROM notify_dedupe WHERE expires_at <= ?1",
        [now],
      )
      .map_err(sql_err)
    })
    .await
}

#[derive(Default)]
pub(crate) struct RequestLimit {
  seen: HashMap<String, Vec<Instant>>,
  pruned_at: Option<Instant>,
}

impl RequestLimit {
  pub fn blocked(&mut self, key: &str, limit: usize) -> bool {
    let now = Instant::now();
    let active = |time: &Instant| {
      now.duration_since(*time) < Duration::from_secs(60)
    };
    if self.pruned_at.is_none_or(|last| !active(&last)) {
      self
        .seen
        .retain(|_, times| times.last().is_some_and(active));
      self.pruned_at = Some(now);
    }
    self.seen.get_mut(key).is_some_and(|times| {
      times.retain(active);
      times.len() >= limit
    })
  }

  pub fn record(&mut self, key: &str, limit: usize) -> bool {
    if self.blocked(key, limit) {
      return false;
    }
    if self.seen.len() >= 4096
      && !self.seen.contains_key(key)
      && let Some(oldest) = self
        .seen
        .iter()
        .min_by_key(|(_, times)| times.last())
        .map(|(key, _)| key.clone())
    {
      self.seen.remove(&oldest);
    }
    self
      .seen
      .entry(key.to_string())
      .or_default()
      .push(Instant::now());
    true
  }
}

static INVALID_SEEN: std::sync::LazyLock<Mutex<RequestLimit>> =
  std::sync::LazyLock::new(Default::default);
static SEEN: std::sync::LazyLock<Mutex<RequestLimit>> =
  std::sync::LazyLock::new(Default::default);

fn limited() -> (StatusCode, Json<Value>) {
  (
    StatusCode::TOO_MANY_REQUESTS,
    Json(json!({ "ok": false, "error": "请求过于频繁" })),
  )
}

async fn mark_used_and_dedupe(
  s: &AppState,
  hash: String,
  key_name: String,
  dedupe: Option<(String, i64)>,
  now: i64,
) {
  let _ = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      tx.execute(
        "UPDATE notify_keys SET last_used_at = MAX(COALESCE(last_used_at, 0), ?2) WHERE hash = ?1",
        params![hash, now],
      )
      .map_err(sql_err)?;
      if let Some((dedupe_key, cooldown_ms)) = dedupe {
        tx.execute(
          "INSERT INTO notify_dedupe (key_name, dedupe_key, expires_at, suppressed_count)
           VALUES (?1, ?2, ?3, 0)
           ON CONFLICT (key_name, dedupe_key)
           DO UPDATE SET expires_at = excluded.expires_at, suppressed_count = 0",
          params![key_name, dedupe_key, now + cooldown_ms],
        )
        .map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)
    })
    .await;
}

/// `POST /notify/{token}`：不用登录，口令就是凭证。
pub async fn send(
  State(s): State<Arc<AppState>>,
  Path(token): Path<String>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
  body: String,
) -> (StatusCode, Json<Value>) {
  let source = crate::login::client_key(peer.ip(), &headers);
  if INVALID_SEEN
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .blocked(&source, PER_MINUTE)
  {
    return limited();
  }
  let hash = hash_token(&token);
  let h = hash.clone();
  let found = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT name FROM notify_keys WHERE hash = ?1",
        [&h],
        |r| r.get::<_, String>(0),
      )
      .optional()
      .map_err(sql_err)
    })
    .await;
  let name = match found {
    Ok(Some(name)) => name,
    Ok(None) => {
      if !INVALID_SEEN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(&source, PER_MINUTE)
      {
        return limited();
      }
      return (
        StatusCode::NOT_FOUND,
        Json(json!({ "ok": false, "error": "地址不对或已失效" })),
      );
    }
    Err(_) => {
      return (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "ok": false, "error": "稍后再试" })),
      );
    }
  };
  if !SEEN
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .record(&hash, PER_MINUTE)
  {
    return (
      StatusCode::TOO_MANY_REQUESTS,
      Json(
        json!({ "ok": false, "error": format!("每分钟最多 {PER_MINUTE} 条") }),
      ),
    );
  }
  let parsed = match parse_message(&headers, &body) {
    Ok(v) => v,
    Err(err) => {
      return (
        StatusCode::BAD_REQUEST,
        Json(json!({ "ok": false, "error": err })),
      );
    }
  };
  if parsed.text.is_empty() && parsed.title.is_none() {
    return (
      StatusCode::BAD_REQUEST,
      Json(json!({ "ok": false, "error": "消息是空的" })),
    );
  }
  if s.is_safe_mode() {
    return (
      StatusCode::SERVICE_UNAVAILABLE,
      Json(
        json!({ "ok": false, "error": "安全接管模式已暂停通知出口" }),
      ),
    );
  }
  let now = now_ms();
  if let Some(ref dkey) = parsed.dedupe_key {
    let (kn, dk, h_copy) = (name.clone(), dkey.clone(), hash.clone());
    let hit = s
      .db
      .call(move |c| {
        let tx = c.unchecked_transaction().map_err(sql_err)?;
        let existing: Option<i64> = tx
          .query_row(
            "SELECT expires_at FROM notify_dedupe WHERE key_name = ?1 AND dedupe_key = ?2",
            params![kn, dk],
            |r| r.get(0),
          )
          .optional()
          .map_err(sql_err)?;
        if let Some(until) = existing.filter(|&exp| exp > now) {
          tx.execute(
            "UPDATE notify_dedupe SET suppressed_count = suppressed_count + 1
             WHERE key_name = ?1 AND dedupe_key = ?2",
            params![kn, dk],
          )
          .map_err(sql_err)?;
          tx.execute(
            "UPDATE notify_keys SET last_used_at = MAX(COALESCE(last_used_at, 0), ?2) WHERE hash = ?1",
            params![h_copy, now],
          )
          .map_err(sql_err)?;
          tx.commit().map_err(sql_err)?;
          return Ok(Some(until));
        }
        Ok(None)
      })
      .await;
    if let Ok(Some(until)) = hit {
      return (
        StatusCode::OK,
        Json(json!({
          "ok": true,
          "delivery": "deduped",
          "deduped": true,
          "cooldown_until": until,
        })),
      );
    }
  }
  let dedupe = parsed.dedupe_key.zip(parsed.cooldown_ms);
  if parsed.level == DeliveryLevel::Digest {
    let summary = match &parsed.title {
      Some(t) => format!("{name}：{t}"),
      None => {
        let line = parsed.text.lines().next().unwrap_or("").trim();
        format!("{name}：{line}")
      }
    };
    let digest_title: String = summary.chars().take(200).collect();
    if let Err(e) = crate::rules::enqueue_notify_digest(
      &s,
      &name,
      &digest_title,
      now,
    )
    .await
    {
      tracing::warn!("通知出口 {name} 写入汇总失败：{}", e.message);
      return (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "ok": false, "error": "稍后再试" })),
      );
    }
    mark_used_and_dedupe(&s, hash, name, dedupe, now).await;
    return (
      StatusCode::OK,
      Json(json!({
        "ok": true,
        "delivery": "digest",
        "deduped": false,
      })),
    );
  }
  let event = Event {
    title: match parsed.title {
      Some(t) => format!("{name}：{t}"),
      None => name.clone(),
    },
    body: parsed.text,
  };
  match notify::send_report(&s, &event).await {
    Ok(report) if !report.succeeded.is_empty() => {
      mark_used_and_dedupe(&s, hash, name.clone(), dedupe, now).await;
      let mut resp = json!({
        "ok": true,
        "delivery": "urgent",
        "deduped": false,
      });
      if !report.failed.is_empty() {
        for fail in &report.failed {
          tracing::warn!(
            "通知出口 {name} 渠道 {} 发送失败：{}",
            fail.channel.as_str(),
            crate::log_redact::redact_text(&fail.error.message)
          );
        }
        resp["failed_channels"] = json!(
          report
            .failed
            .iter()
            .map(|f| f.channel.as_str())
            .collect::<Vec<_>>()
        );
      }
      (StatusCode::OK, Json(resp))
    }
    Ok(report) => {
      for fail in &report.failed {
        tracing::warn!(
          "通知出口 {name} 渠道 {} 发送失败：{}",
          fail.channel.as_str(),
          crate::log_redact::redact_text(&fail.error.message)
        );
      }
      (
        StatusCode::BAD_GATEWAY,
        Json(
          json!({ "ok": false, "error": "通知发送失败，请检查控制面通知渠道配置" }),
        ),
      )
    }
    Err(e) => {
      tracing::warn!(
        "通知出口 {name} 发送失败：{}",
        crate::log_redact::redact_text(&e.message)
      );
      (
        StatusCode::BAD_GATEWAY,
        Json(
          json!({ "ok": false, "error": "通知发送失败，请检查控制面通知渠道配置" }),
        ),
      )
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn reads_json_or_plain_text() {
    let json_headers = HeaderMap::from_iter([(
      axum::http::header::CONTENT_TYPE,
      "application/json".parse().unwrap(),
    )]);
    assert_eq!(
      message(&json_headers, r#"{"title":"备份","text":"完成"}"#),
      (Some("备份".into()), "完成".into())
    );
    assert_eq!(
      message(&HeaderMap::new(), "磁盘快满了\n"),
      (None, "磁盘快满了".into())
    );
    assert_eq!(secret_name("nas-backup"), "NOTIFY_URL_NAS_BACKUP");
  }
}

#[test]
fn limits_invalid_notification_sources() {
  let mut seen = RequestLimit::default();
  for _ in 0..20 {
    assert!(seen.record("203.0.113.1", PER_MINUTE));
  }
  assert!(seen.blocked("203.0.113.1", PER_MINUTE));
  assert!(!seen.blocked("203.0.113.2", PER_MINUTE));
}

#[tokio::test]
async fn notify_limits_unknown_tokens_and_only_marks_successful_delivery()
 {
  let state = crate::rules::tests::test_state();
  let peer = ConnectInfo("203.0.113.13:12345".parse().unwrap());
  let send_to = |token: &str, peer| {
    send(
      State(state.clone()),
      Path(token.to_string()),
      peer,
      HeaderMap::new(),
      "fixture message".into(),
    )
  };
  for index in 0..25 {
    let (status, _) = send_to("invalid-fixture", peer).await;
    assert_eq!(
      status,
      if index < 20 {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::TOO_MANY_REQUESTS
      }
    );
  }
  state.db.call(|c| {
    c.execute("INSERT INTO notify_keys (name, hash, created_at) VALUES ('fixture', ?1, 0)", [hash_token("fixture-valid")])
      .map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let (status, body) = send_to(
    "fixture-valid",
    ConnectInfo("203.0.113.14:12345".parse().unwrap()),
  )
  .await;
  assert_eq!(status, StatusCode::BAD_GATEWAY);
  assert_eq!(
    body.0["error"],
    "通知发送失败，请检查控制面通知渠道配置"
  );
  let last = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT last_used_at FROM notify_keys WHERE name = 'fixture'",
        [],
        |row| row.get::<_, Option<i64>>(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert!(last.is_none());
}

#[tokio::test]
async fn notify_digest_enqueues_digest_and_rejects_safe_mode() {
  use std::sync::atomic::Ordering;

  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      c.execute(
        "INSERT INTO notify_keys (name, hash, created_at) VALUES ('backup', ?1, 0)",
        [hash_token("digest-token")],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let peer = ConnectInfo("203.0.113.21:12345".parse().unwrap());
  let (status, body) = send(
    State(state.clone()),
    Path("digest-token".into()),
    peer,
    HeaderMap::new(),
    r#"{"title":"夜间备份","text":"完成","level":"digest"}"#.into(),
  )
  .await;
  assert_eq!(status, StatusCode::OK);
  assert_eq!(body.0["delivery"], "digest");
  assert_eq!(body.0["deduped"], false);
  let row: (String, String, String) = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT source, subject, title FROM alert_digest",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(
    row,
    ("notify".into(), "backup".into(), "backup：夜间备份".into())
  );

  state.safe_mode.store(true, Ordering::Release);
  let (status, _) = send(
    State(state.clone()),
    Path("digest-token".into()),
    peer,
    HeaderMap::new(),
    r#"{"text":"停发","level":"digest"}"#.into(),
  )
  .await;
  assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn notify_dedupe_suppresses_within_cooldown_and_allows_after_expiry()
 {
  use axum::{Router, routing::post};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let hits = Arc::new(AtomicUsize::new(0));
  let h = hits.clone();
  let app = Router::new().route(
    "/hook",
    post(move || {
      h.fetch_add(1, Ordering::Relaxed);
      async { StatusCode::OK }
    }),
  );
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("http://{}/hook", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    axum::serve(listener, app).await.unwrap();
  });

  let state = crate::rules::tests::test_state();
  state
    .db
    .call_credentials(move |c, key| {
      key.put_secret(c, notify::WEBHOOK_URL, &url, now_ms(), false)?;
      c.execute(
        "INSERT INTO notify_keys (name, hash, created_at) VALUES ('cron', ?1, 0)",
        [hash_token("dedupe-token")],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let peer = ConnectInfo("203.0.113.22:12345".parse().unwrap());
  let payload =
    r#"{"text":"任务失败","dedupe_key":"job-1","cooldown":"10m"}"#;
  let (s1, b1) = send(
    State(state.clone()),
    Path("dedupe-token".into()),
    peer,
    HeaderMap::new(),
    payload.into(),
  )
  .await;
  assert_eq!(s1, StatusCode::OK);
  assert_eq!(b1.0["delivery"], "urgent");
  assert_eq!(b1.0["deduped"], false);
  assert_eq!(hits.load(Ordering::Relaxed), 1);

  let (s2, b2) = send(
    State(state.clone()),
    Path("dedupe-token".into()),
    peer,
    HeaderMap::new(),
    payload.into(),
  )
  .await;
  assert_eq!(s2, StatusCode::OK);
  assert_eq!(b2.0["delivery"], "deduped");
  assert_eq!(b2.0["deduped"], true);
  assert_eq!(hits.load(Ordering::Relaxed), 1);

  state
    .db
    .call(|c| {
      let suppressed: i64 = c
        .query_row(
          "SELECT suppressed_count FROM notify_dedupe
           WHERE key_name = 'cron' AND dedupe_key = 'job-1'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      assert_eq!(suppressed, 1);
      c.execute(
        "UPDATE notify_dedupe SET expires_at = 1
         WHERE key_name = 'cron' AND dedupe_key = 'job-1'",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let (s3, b3) = send(
    State(state.clone()),
    Path("dedupe-token".into()),
    peer,
    HeaderMap::new(),
    payload.into(),
  )
  .await;
  assert_eq!(s3, StatusCode::OK);
  assert_eq!(b3.0["deduped"], false);
  assert_eq!(hits.load(Ordering::Relaxed), 2);

  let (bad_lvl, _) = send(
    State(state.clone()),
    Path("dedupe-token".into()),
    peer,
    HeaderMap::new(),
    r#"{"text":"x","level":"critical"}"#.into(),
  )
  .await;
  assert_eq!(bad_lvl, StatusCode::BAD_REQUEST);

  let (bad_cd, _) = send(
    State(state.clone()),
    Path("dedupe-token".into()),
    peer,
    HeaderMap::new(),
    r#"{"text":"x","dedupe_key":"k","cooldown":"10分"}"#.into(),
  )
  .await;
  assert_eq!(bad_cd, StatusCode::BAD_REQUEST);
  server.abort();
}

#[tokio::test]
async fn notify_keys_remove_clears_dedupe_rows() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      c.execute(
        "INSERT INTO notify_keys (name, hash, created_at) VALUES ('cron', 'h', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO notify_dedupe (key_name, dedupe_key, expires_at, suppressed_count)
         VALUES ('cron', 'job-1', 9999999999999, 2), ('other', 'job-2', 9999999999999, 1)",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let auth = Auth {
    name: "admin".into(),
    perms: std::collections::BTreeSet::from([Perm::Admin]),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  };
  let Json(res) =
    remove(State(state.clone()), auth, Path("cron".into()))
      .await
      .unwrap();
  assert_eq!(res["removed"], true);
  let remaining: Vec<String> = state
    .db
    .call(|c| {
      let mut stmt = c
        .prepare(
          "SELECT key_name FROM notify_dedupe ORDER BY key_name",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map([], |r| r.get(0))
        .map_err(sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sql_err)?;
      Ok(rows)
    })
    .await
    .unwrap();
  assert_eq!(remaining, vec!["other"]);
}
