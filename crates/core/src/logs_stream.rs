//! 日志流：页面打开日志面板时，持续把新日志推给浏览器。
//!
//! 返回纯文本分块响应，一行一条。浏览器断开时响应体被丢弃，
//! 取消令牌随之触发，agent 那边的 `docker compose logs -f` 会被杀掉。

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
use futures_util::stream;
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode, agent::AgentOp, view::Perm,
};

use crate::{
  api::{AppError, gateway_not_found},
  auth::Auth,
  hub::ProgressFn,
  snapshot,
  state::AppState,
  world::gateway_project,
};

/// 和 agent 的跟随上限一致，再留一点余量。
const FOLLOW_TIMEOUT: Duration = Duration::from_secs(30 * 60 + 30);
/// 浏览器读得慢时最多积压的行数，超过就丢弃。
const BACKLOG: usize = 2000;
const MAX_TAIL: u32 = 5000;
const MAX_GLOBAL_STREAMS: usize = 64;
const MAX_SERVER_STREAMS: usize = 16;
const KEEPALIVE_EVERY: Duration = Duration::from_secs(25);

#[derive(Default)]
struct StreamCounts {
  global: usize,
  per_server: HashMap<String, usize>,
}

struct LogStreamLimiter {
  counts: Mutex<StreamCounts>,
  max_global: usize,
  max_per_server: usize,
}

impl LogStreamLimiter {
  fn new(max_global: usize, max_per_server: usize) -> Self {
    Self {
      counts: Default::default(),
      max_global,
      max_per_server,
    }
  }

  fn acquire(
    self: &Arc<Self>,
    server: &str,
  ) -> Result<StreamPermit, &'static str> {
    let mut counts =
      self.counts.lock().unwrap_or_else(|e| e.into_inner());
    if counts.global >= self.max_global {
      return Err("当前活跃日志流总数已达上限，请稍后再试");
    }
    let current = counts.per_server.get(server).copied().unwrap_or(0);
    if current >= self.max_per_server {
      return Err("该服务器活跃日志流数量已达上限，请稍后再试");
    }
    counts.global += 1;
    *counts.per_server.entry(server.to_string()).or_insert(0) += 1;
    Ok(StreamPermit {
      limiter: Arc::clone(self),
      server: server.to_string(),
    })
  }
}

struct StreamPermit {
  limiter: Arc<LogStreamLimiter>,
  server: String,
}

impl Drop for StreamPermit {
  fn drop(&mut self) {
    let mut counts = self
      .limiter
      .counts
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    counts.global = counts.global.saturating_sub(1);
    if let Some(n) = counts.per_server.get_mut(&self.server) {
      if *n <= 1 {
        counts.per_server.remove(&self.server);
      } else {
        *n -= 1;
      }
    }
  }
}

static LIMITER: LazyLock<Arc<LogStreamLimiter>> =
  LazyLock::new(|| {
    Arc::new(LogStreamLimiter::new(
      MAX_GLOBAL_STREAMS,
      MAX_SERVER_STREAMS,
    ))
  });

fn wants_sse(headers: &HeaderMap) -> bool {
  headers
    .get(header::ACCEPT)
    .and_then(|v| v.to_str().ok())
    .is_some_and(|v| {
      v.to_ascii_lowercase().contains("text/event-stream")
    })
}

fn too_many_streams(msg: &str) -> Response {
  (
    StatusCode::TOO_MANY_REQUESTS,
    Json(ApiError::new(ErrorCode::Busy, msg)),
  )
    .into_response()
}

#[derive(Deserialize)]
pub struct FollowQuery {
  #[serde(default)]
  container: Option<String>,
  file: Option<String>,
  #[serde(default = "default_tail")]
  tail: u32,
  #[serde(default)]
  sanitize: bool,
}

fn default_tail() -> u32 {
  200
}

pub async fn service(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: HeaderMap,
  Path(name): Path<String>,
  Query(q): Query<FollowQuery>,
) -> Result<Response, AppError> {
  auth.require(Perm::Read)?;
  if q.file.is_some() {
    return Err(
      wharf_api_types::ApiError::invalid("--file 不支持持续跟随")
        .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let (server, project) =
    crate::multi_logs::service_target(&snap, &name)?;
  crate::service_container::validate(
    &snap.world.services[&name],
    &name,
    q.container.as_deref(),
  )?;
  let conn = q
    .container
    .as_ref()
    .map(|_| s.hub.exec_v2_conn_id(server, "按子容器看日志"))
    .transpose()?;
  let permit = match LIMITER.acquire(server) {
    Ok(permit) => permit,
    Err(msg) => return Ok(too_many_streams(msg)),
  };
  let sanitize = q.sanitize.then(|| {
    Arc::new(crate::log_redact::SanitizeContext::from_snapshot(&snap))
  });
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  Ok(follow(
    s,
    server.to_string(),
    project,
    q.tail.clamp(1, MAX_TAIL),
    q.container,
    conn,
    wants_sse(&headers),
    permit,
    sanitize,
    offset,
  ))
}

pub async fn gateway(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: HeaderMap,
  Path(name): Path<String>,
  Query(q): Query<FollowQuery>,
) -> Result<Response, AppError> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .gateways
    .get(&name)
    .ok_or_else(|| gateway_not_found(&name))?;
  let permit = match LIMITER.acquire(&row.spec.server) {
    Ok(permit) => permit,
    Err(msg) => return Ok(too_many_streams(msg)),
  };
  let sanitize = q.sanitize.then(|| {
    Arc::new(crate::log_redact::SanitizeContext::from_snapshot(&snap))
  });
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  Ok(follow(
    s.clone(),
    row.spec.server.clone(),
    gateway_project(&name),
    q.tail.clamp(1, MAX_TAIL),
    None,
    None,
    wants_sse(&headers),
    permit,
    sanitize,
    offset,
  ))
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
  permit: StreamPermit,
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

#[allow(clippy::too_many_arguments)]
fn follow(
  state: Arc<AppState>,
  server: String,
  project: String,
  tail: u32,
  container: Option<String>,
  conn: Option<u64>,
  sse: bool,
  permit: StreamPermit,
  sanitize: Option<Arc<crate::log_redact::SanitizeContext>>,
  offset: chrono::FixedOffset,
) -> Response {
  let (tx, rx) = mpsc::channel::<String>(BACKLOG);
  let cancel = CancellationToken::new();
  let guard = cancel.clone().drop_guard();
  let line_tx = tx.clone();
  let line_sanitize = sanitize.clone();
  let progress: ProgressFn = Arc::new(move |line| {
    let cleaned = match &line_sanitize {
      Some(ctx) => crate::log_redact::sanitize_text(&line, ctx),
      None => crate::log_redact::redact_text(&line),
    };
    let cleaned =
      crate::log_search::convert_text_timestamps(&cleaned, offset);
    let _ = line_tx.try_send(cleaned);
  });
  tokio::spawn(async move {
    let result = state
      .hub
      .call_optional_bound::<String>(
        &server,
        conn,
        AgentOp::Logs {
          project,
          container,
          tail,
          follow: true,
          since: None,
          until: None,
        },
        FOLLOW_TIMEOUT,
        Some(progress),
        &cancel,
      )
      .await;
    if let Err(e) = result
      && !cancel.is_cancelled()
    {
      let msg = match &sanitize {
        Some(ctx) => {
          crate::log_redact::sanitize_text(&e.message, ctx)
        }
        None => crate::log_redact::redact_text(&e.message),
      };
      let _ = tx.send(format!("[wharf] 日志流中断：{msg}")).await;
    }
  });
  let content_type = if sse {
    "text/event-stream; charset=utf-8"
  } else {
    "text/plain; charset=utf-8"
  };
  let body =
    build_stream_body(rx, guard, permit, sse, KEEPALIVE_EVERY);
  (
    [
      (header::CONTENT_TYPE, content_type),
      (header::CACHE_CONTROL, "no-cache"),
      (header::HeaderName::from_static("x-accel-buffering"), "no"),
    ],
    body,
  )
    .into_response()
}

#[cfg(test)]
mod tests {
  use super::*;
  use futures_util::StreamExt;

  #[tokio::test]
  async fn logs_stream_enforces_limits_and_emits_sse_keepalive() {
    let limiter = Arc::new(LogStreamLimiter::new(3, 2));
    let p1 = limiter.acquire("s1").unwrap();
    let p2 = limiter.acquire("s1").unwrap();
    // 单机上限 2
    assert!(limiter.acquire("s1").is_err());
    // 全局上限 3
    let p3 = limiter.acquire("s2").unwrap();
    assert!(limiter.acquire("s2").is_err());
    // 释放后恢复
    drop(p1);
    let p4 = limiter.acquire("s1").unwrap();
    drop((p2, p3, p4));

    let mut headers = HeaderMap::new();
    assert!(!wants_sse(&headers));
    headers.insert(
      header::ACCEPT,
      header::HeaderValue::from_static("text/event-stream"),
    );
    assert!(wants_sse(&headers));

    // 验证 SSE 静默期输出 keepalive 注释帧，日志到达后按 data: 输出。
    let (tx, rx) = mpsc::channel(4);
    let cancel = CancellationToken::new();
    let permit = limiter.acquire("s1").unwrap();
    let body = build_stream_body(
      rx,
      cancel.drop_guard(),
      permit,
      true,
      Duration::from_millis(30),
    );
    let mut stream = body.into_data_stream();
    let keepalive =
      tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(keepalive.as_ref(), b": keepalive\n\n");

    tx.send("hello".into()).await.unwrap();
    let data =
      tokio::time::timeout(Duration::from_secs(1), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(data.as_ref(), b"data: hello\n\n");
    drop(tx);
    assert!(stream.next().await.is_none());
  }
}
