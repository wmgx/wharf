//! 边缘应用实时日志（Cloudflare Workers Tail）：
//!
//! - 控制面持 Cloudflare Token 创建 tail 会话并代连 `wss://tail.developers.workers.dev/...`
//!   （附 `Sec-WebSocket-Protocol: trace-v1`），对外以 SSE / 纯文本分块流推送；
//! - 输出统一经过 `log_redact::redact_text` 脱敏，兼容 Cloudflare Binary 与 Text JSON 帧；
//! - 客户端断开、达到时长上限或流异常结束时，无条件调用 `DELETE /tails/{id}` 回收远端会话。

use std::{
  collections::HashMap,
  convert::Infallible,
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use axum::{
  Json,
  body::Body,
  extract::{Path, Query, State},
  http::{HeaderMap, StatusCode, header},
  response::{IntoResponse, Response},
};
use chrono::{DateTime, FixedOffset};
use futures_util::{SinkExt, StreamExt, stream};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::{
  Message, client::IntoClientRequest,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode, spec::EdgeKind, view::Perm,
};
use wharf_providers::{EdgeProvider, EdgeTailFilter};

use crate::{
  api::AppError,
  auth::Auth,
  edge,
  snapshot::{self, with_timeout},
  state::AppState,
};

const MAX_GLOBAL_TAILS: usize = 16;
const MAX_APP_TAILS: usize = 3;
const BACKLOG: usize = 1000;
const KEEPALIVE_EVERY: Duration = Duration::from_secs(25);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DURATION_SECS: u64 = 30 * 60;
const MAX_DURATION_SECS: u64 = 30 * 60;

#[derive(Default)]
struct TailCounts {
  global: usize,
  per_app: HashMap<String, usize>,
}

struct EdgeTailLimiter {
  counts: Mutex<TailCounts>,
  max_global: usize,
  max_per_app: usize,
}

impl EdgeTailLimiter {
  fn new(max_global: usize, max_per_app: usize) -> Self {
    Self {
      counts: Default::default(),
      max_global,
      max_per_app,
    }
  }

  fn acquire(
    self: &Arc<Self>,
    app: &str,
  ) -> Result<TailPermit, &'static str> {
    let mut counts =
      self.counts.lock().unwrap_or_else(|e| e.into_inner());
    if counts.global >= self.max_global {
      return Err(
        "当前活跃 Workers 实时日志流总数已达上限，请稍后再试",
      );
    }
    let current = counts.per_app.get(app).copied().unwrap_or(0);
    if current >= self.max_per_app {
      return Err(
        "该 Worker 当前活跃实时日志流数量已达上限，请稍后再试",
      );
    }
    counts.global += 1;
    *counts.per_app.entry(app.to_string()).or_insert(0) += 1;
    Ok(TailPermit {
      limiter: Arc::clone(self),
      app: app.to_string(),
    })
  }
}

struct TailPermit {
  limiter: Arc<EdgeTailLimiter>,
  app: String,
}

impl Drop for TailPermit {
  fn drop(&mut self) {
    let mut counts = self
      .limiter
      .counts
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    counts.global = counts.global.saturating_sub(1);
    if let Some(n) = counts.per_app.get_mut(&self.app) {
      if *n <= 1 {
        counts.per_app.remove(&self.app);
      } else {
        *n -= 1;
      }
    }
  }
}

static LIMITER: LazyLock<Arc<EdgeTailLimiter>> =
  LazyLock::new(|| {
    Arc::new(EdgeTailLimiter::new(MAX_GLOBAL_TAILS, MAX_APP_TAILS))
  });

#[derive(Deserialize, Default)]
pub struct EdgeLogsQuery {
  #[serde(default)]
  status: Option<String>,
  #[serde(default)]
  method: Option<String>,
  #[serde(default)]
  search: Option<String>,
  #[serde(default)]
  format: Option<String>,
  #[serde(default)]
  duration: Option<u64>,
}

fn wants_sse(headers: &HeaderMap) -> bool {
  headers
    .get(header::ACCEPT)
    .and_then(|v| v.to_str().ok())
    .is_some_and(|v| {
      v.to_ascii_lowercase().contains("text/event-stream")
    })
}

fn too_many_tails(msg: &str) -> Response {
  (
    StatusCode::TOO_MANY_REQUESTS,
    Json(ApiError::new(ErrorCode::Busy, msg)),
  )
    .into_response()
}

fn parse_query(
  q: EdgeLogsQuery,
) -> Result<(EdgeTailFilter, bool, Duration), ApiError> {
  let status = match q
    .status
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  {
    None => None,
    Some(s @ ("ok" | "error" | "canceled")) => Some(s.to_string()),
    Some(other) => {
      return Err(ApiError::invalid(format!(
        "不支持的状态过滤 {other}，可选：ok、error、canceled"
      )));
    }
  };
  let method = match q
    .method
    .as_deref()
    .map(str::trim)
    .filter(|m| !m.is_empty())
  {
    None => None,
    Some(m) => {
      let upper = m.to_ascii_uppercase();
      if upper.len() > 16
        || !upper.bytes().all(|b| b.is_ascii_uppercase())
      {
        return Err(ApiError::invalid(format!(
          "HTTP 方法过滤 {m} 不合法（例如 GET、POST）"
        )));
      }
      Some(upper)
    }
  };
  let search = match q
    .search
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  {
    None => None,
    Some(s) => {
      if s.chars().count() > 200 {
        return Err(ApiError::invalid(
          "搜索关键词长度不能超过 200 字符",
        ));
      }
      Some(s.to_string())
    }
  };
  let json_mode = match q.format.as_deref() {
    None | Some("pretty") => false,
    Some("json") => true,
    Some(other) => {
      return Err(ApiError::invalid(format!(
        "不支持的日志格式 {other}，可选：pretty、json"
      )));
    }
  };
  let secs = match q.duration {
    None => DEFAULT_DURATION_SECS,
    Some(0) => {
      return Err(ApiError::invalid(
        "duration 须在 1 到 1800 秒之间",
      ));
    }
    Some(s) => s.min(MAX_DURATION_SECS),
  };
  Ok((
    EdgeTailFilter {
      status,
      method,
      search,
    },
    json_mode,
    Duration::from_secs(secs),
  ))
}

/// `GET /api/edge/{name}/logs/stream`：Cloudflare Workers Tail 实时日志流。
pub async fn stream(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: HeaderMap,
  Path(name): Path<String>,
  Query(q): Query<EdgeLogsQuery>,
) -> Result<Response, AppError> {
  auth.require(Perm::Read)?;
  let (filter, json_mode, duration) = parse_query(q)?;
  let snap = snapshot::load(&s.db).await?;
  let spec = &snap
    .world
    .edge_apps
    .get(&name)
    .ok_or_else(|| edge::edge_not_found(&name))?
    .spec;
  if spec.kind != EdgeKind::Worker {
    return Err(
      ApiError::invalid(format!(
        "{name} 是 Pages，Cloudflare 仅支持对 Worker 拉取实时 Tail 日志"
      ))
      .into(),
    );
  }
  let project = spec.project_name(&name).to_string();
  let provider: Arc<dyn EdgeProvider> = Arc::from(
    snapshot::edge_provider(edge::account(&snap, &spec.account)?)?,
  );
  let permit = match LIMITER.acquire(&name) {
    Ok(p) => p,
    Err(msg) => return Ok(too_many_tails(msg)),
  };
  let session = with_timeout(
    &format!("创建 {name} 的实时日志会话"),
    provider.start_worker_tail(&project, &filter),
  )
  .await?;
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let sse = wants_sse(&headers);
  let (tx, rx) = mpsc::channel::<String>(BACKLOG);
  let cancel = CancellationToken::new();
  let guard = cancel.clone().drop_guard();
  let tail_id = session.id;
  let tail_url = session.url;
  tokio::spawn(async move {
    if let Err(msg) = pump_tail_ws(
      &tail_url, &tx, json_mode, duration, offset, &cancel,
    )
    .await
      && !cancel.is_cancelled()
    {
      let _ = tx
        .send(format!(
          "[wharf] Workers 实时日志流中断：{}",
          crate::log_redact::redact_text(&msg)
        ))
        .await;
    }
    let _ = tokio::time::timeout(
      STOP_TIMEOUT,
      provider.stop_worker_tail(&project, &tail_id),
    )
    .await;
  });
  let content_type = if sse {
    "text/event-stream; charset=utf-8"
  } else {
    "text/plain; charset=utf-8"
  };
  let body =
    build_stream_body(rx, guard, permit, sse, KEEPALIVE_EVERY);
  Ok(
    (
      [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "no-cache"),
        (header::HeaderName::from_static("x-accel-buffering"), "no"),
      ],
      body,
    )
      .into_response(),
  )
}

fn format_sse_data(line: &str) -> String {
  let mut frame = String::with_capacity(line.len() + 16);
  for part in line.split('\n') {
    frame.push_str("data: ");
    frame.push_str(part);
    frame.push('\n');
  }
  frame.push('\n');
  frame
}

fn build_stream_body(
  rx: mpsc::Receiver<String>,
  guard: tokio_util::sync::DropGuard,
  permit: TailPermit,
  sse: bool,
  keepalive_every: Duration,
) -> Body {
  if sse {
    let body = stream::unfold(
      (rx, guard, permit),
      move |(mut rx, guard, permit)| async move {
        tokio::select! {
          line = rx.recv() => {
            let line = line?;
            Some((Ok::<_, Infallible>(format_sse_data(&line)), (rx, guard, permit)))
          }
          _ = tokio::time::sleep(keepalive_every) => {
            Some((Ok::<_, Infallible>(": keepalive\n\n".to_string()), (rx, guard, permit)))
          }
        }
      },
    );
    Body::from_stream(body)
  } else {
    let body = stream::unfold(
      (rx, guard, permit),
      |(mut rx, guard, permit)| async move {
        let line = rx.recv().await?;
        Some((
          Ok::<_, Infallible>(format!("{line}\n")),
          (rx, guard, permit),
        ))
      },
    );
    Body::from_stream(body)
  }
}

fn tail_ws_request(
  url: &str,
) -> Result<
  tokio_tungstenite::tungstenite::handshake::client::Request,
  String,
> {
  let mut req = url
    .into_client_request()
    .map_err(|e| format!("Tail WebSocket 地址无效：{e}"))?;
  if let Ok(proto) = "trace-v1".parse() {
    req.headers_mut().insert("sec-websocket-protocol", proto);
  }
  Ok(req)
}

async fn pump_tail_ws(
  url: &str,
  tx: &mpsc::Sender<String>,
  json_mode: bool,
  duration: Duration,
  offset: FixedOffset,
  cancel: &CancellationToken,
) -> Result<(), String> {
  let req = tail_ws_request(url)?;
  let (mut ws, _) = tokio::select! {
    _ = cancel.cancelled() => return Ok(()),
    res = tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::connect_async(req)) => {
      res
        .map_err(|_| "连接 Cloudflare Tail 日志流超时".to_string())?
        .map_err(|e| format!("连接 Cloudflare Tail 日志流失败：{e}"))?
    }
  };
  let deadline = tokio::time::sleep(duration);
  tokio::pin!(deadline);
  loop {
    tokio::select! {
      _ = cancel.cancelled() => break,
      _ = &mut deadline => break,
      msg = ws.next() => match msg {
        Some(Ok(Message::Text(text))) => {
          for line in format_tail_event_at(&text, json_mode, offset) {
            let _ = tx.try_send(line);
          }
        }
        Some(Ok(Message::Binary(bytes))) => {
          if let Ok(text) = std::str::from_utf8(&bytes) {
            for line in format_tail_event_at(text, json_mode, offset) {
              let _ = tx.try_send(line);
            }
          }
        }
        Some(Ok(Message::Ping(payload))) => {
          let _ = ws.send(Message::Pong(payload)).await;
        }
        Some(Ok(Message::Close(_))) | None => break,
        Some(Ok(_)) => {}
        Some(Err(e)) => return Err(format!("读取 Tail 帧失败：{e}")),
      }
    }
  }
  let _ = ws.close(None).await;
  Ok(())
}

fn default_offset() -> FixedOffset {
  FixedOffset::east_opt(8 * 3600).expect("东八区偏移有效")
}

/// 将一条 Cloudflare Workers Tail JSON 事件格式化为输出行（已脱敏，默认东八区）。
pub fn format_tail_event(raw: &str, json_mode: bool) -> Vec<String> {
  format_tail_event_at(raw, json_mode, default_offset())
}

fn format_tail_event_at(
  raw: &str,
  json_mode: bool,
  offset: FixedOffset,
) -> Vec<String> {
  format_tail_event_with(raw, json_mode, &[], offset)
}

fn format_tail_event_with(
  raw: &str,
  json_mode: bool,
  extra_secrets: &[String],
  offset: FixedOffset,
) -> Vec<String> {
  let redact =
    |s: &str| crate::log_redact::redact_text_with(s, extra_secrets);
  let Ok(val) = serde_json::from_str::<Value>(raw) else {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return Vec::new();
    }
    return vec![redact(trimmed)];
  };
  if json_mode {
    let compact =
      serde_json::to_string(&val).unwrap_or_else(|_| raw.to_string());
    return vec![redact(&compact)];
  }
  let ts = format_ts(val["eventTimestamp"].as_i64(), offset);
  let outcome = val["outcome"].as_str().unwrap_or("unknown");
  let header = if let Some(req) = val["event"]["request"].as_object()
  {
    let method =
      req.get("method").and_then(Value::as_str).unwrap_or("REQ");
    let url = req.get("url").and_then(Value::as_str).unwrap_or("-");
    format!("[{ts}] {method} {url} ({outcome})")
  } else if let Some(cron) = val["event"]["cron"].as_str() {
    format!("[{ts}] cron \"{cron}\" ({outcome})")
  } else {
    let script = val["scriptName"].as_str().unwrap_or("worker");
    format!("[{ts}] {script} ({outcome})")
  };
  let mut lines = vec![redact(&header)];
  if let Some(logs) = val["logs"].as_array() {
    for entry in logs {
      let level = entry["level"]
        .as_str()
        .unwrap_or("log")
        .to_ascii_uppercase();
      let msg = format_message_parts(&entry["message"]);
      lines.push(redact(&format!("  [{level}] {msg}")));
    }
  }
  if let Some(exceptions) = val["exceptions"].as_array() {
    for ex in exceptions {
      let name = ex["name"].as_str().unwrap_or("Error");
      let msg = ex["message"].as_str().unwrap_or("");
      lines.push(redact(&format!("  [EXCEPTION] {name}: {msg}")));
    }
  }
  lines
}

fn format_ts(ms: Option<i64>, offset: FixedOffset) -> String {
  ms.and_then(DateTime::from_timestamp_millis)
    .map(|t| t.with_timezone(&offset).format("%H:%M:%S").to_string())
    .unwrap_or_else(|| "--:--:--".to_string())
}

fn format_message_parts(value: &Value) -> String {
  match value {
    Value::Array(items) => items
      .iter()
      .map(|item| match item {
        Value::String(s) => s.clone(),
        other => other.to_string(),
      })
      .collect::<Vec<_>>()
      .join(" "),
    Value::String(s) => s.clone(),
    Value::Null => String::new(),
    other => other.to_string(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[test]
  fn tail_formats_request_cron_and_redacts_secrets() {
    let secret = "super-secret-tail-token-123".to_string();
    let req_event = json!({
      "eventTimestamp": 1_700_000_000_000_i64,
      "outcome": "exception",
      "scriptName": "api",
      "event": {
        "request": {
          "method": "POST",
          "url": "https://example.test/hook?token=super-secret-tail-token-123"
        }
      },
      "logs": [
        { "level": "info", "message": ["received", {"ok": true}] },
        { "level": "error", "message": ["failed with super-secret-tail-token-123"] }
      ],
      "exceptions": [
        { "name": "TypeError", "message": "cannot read property" }
      ]
    })
    .to_string();

    let pretty = format_tail_event_with(
      &req_event,
      false,
      std::slice::from_ref(&secret),
      default_offset(),
    );
    assert_eq!(pretty.len(), 4);
    assert!(pretty[0].starts_with("[06:13:20] "));
    assert!(
      pretty[0].contains("POST https://example.test/hook?token=***")
    );
    assert!(pretty[0].contains("(exception)"));
    assert!(pretty[1].contains("[INFO] received {\"ok\":true}"));
    assert!(pretty[2].contains("[ERROR] failed with ***"));
    assert!(
      pretty[3]
        .contains("[EXCEPTION] TypeError: cannot read property")
    );
    assert!(!pretty.join("\n").contains(&secret));

    let json_lines = format_tail_event_with(
      &req_event,
      true,
      std::slice::from_ref(&secret),
      default_offset(),
    );
    assert_eq!(json_lines.len(), 1);
    assert!(!json_lines[0].contains(&secret));
    assert!(serde_json::from_str::<Value>(&json_lines[0]).is_ok());

    let cron_event = json!({
      "eventTimestamp": 1_700_000_000_000_i64,
      "outcome": "ok",
      "event": { "cron": "*/5 * * * *" },
      "logs": []
    })
    .to_string();
    let cron_lines = format_tail_event(&cron_event, false);
    assert_eq!(cron_lines.len(), 1);
    assert!(cron_lines[0].contains("cron \"*/5 * * * *\" (ok)"));
  }

  #[tokio::test]
  #[allow(clippy::result_large_err)]
  async fn tail_streams_binary_and_text_frames_and_enforces_limits() {
    // 1. 并发限流校验（单应用与全局）
    let limiter = Arc::new(EdgeTailLimiter::new(3, 2));
    let p1 = limiter.acquire("api").unwrap();
    let p2 = limiter.acquire("api").unwrap();
    assert!(limiter.acquire("api").is_err());
    let p3 = limiter.acquire("web").unwrap();
    assert!(limiter.acquire("other").is_err());
    drop(p1);
    let p4 = limiter.acquire("api").unwrap();
    drop((p2, p3, p4));

    // 2. 校验 trace-v1 子协议头与本地 mock WebSocket 的 Binary/Text 帧双兼容
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("ws://{addr}/tail");
    let req = tail_ws_request(&url).unwrap();
    assert_eq!(
      req
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok()),
      Some("trace-v1")
    );
    let server = tokio::spawn(async move {
      use tokio_tungstenite::tungstenite::handshake::server::{
        Request as WsRequest, Response as WsResponse,
      };
      let (tcp, _) = listener.accept().await.unwrap();
      let mut ws = tokio_tungstenite::accept_hdr_async(
        tcp,
        |req: &WsRequest, mut resp: WsResponse| {
          if let Some(proto) =
            req.headers().get("sec-websocket-protocol")
          {
            resp
              .headers_mut()
              .insert("sec-websocket-protocol", proto.clone());
          }
          Ok(resp)
        },
      )
      .await
      .unwrap();
      let binary_event = json!({
        "eventTimestamp": 1_700_000_000_000_i64,
        "outcome": "ok",
        "event": { "request": { "method": "GET", "url": "https://example.test/bin" } },
        "logs": [{ "level": "log", "message": ["from-binary"] }]
      })
      .to_string();
      ws.send(Message::Binary(binary_event.into_bytes().into()))
        .await
        .unwrap();
      let text_event = json!({
        "eventTimestamp": 1_700_000_000_000_i64,
        "outcome": "ok",
        "event": { "cron": "0 * * * *" },
        "logs": []
      })
      .to_string();
      ws.send(Message::Text(text_event.into())).await.unwrap();
      ws.send(Message::Close(None)).await.unwrap();
    });

    let (tx, mut rx) = mpsc::channel(16);
    let cancel = CancellationToken::new();
    pump_tail_ws(
      &url,
      &tx,
      false,
      Duration::from_secs(5),
      default_offset(),
      &cancel,
    )
    .await
    .unwrap();
    drop(tx);
    server.await.unwrap();
    let mut got = Vec::new();
    while let Some(line) = rx.recv().await {
      got.push(line);
    }
    assert!(
      got
        .iter()
        .any(|l| l.contains("GET https://example.test/bin"))
    );
    assert!(got.iter().any(|l| l.contains("[LOG] from-binary")));
    assert!(
      got.iter().any(|l| l.contains("cron \"0 * * * *\" (ok)"))
    );
  }
}
