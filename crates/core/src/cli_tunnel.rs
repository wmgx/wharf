//! CLI 加密通道的控制面一端（协议见 [wharf_api_types::tunnel]）。
//!
//! 握手后把解密出来的字节流当成一条普通 HTTP/1.1 连接，交给同一套路由处理（支持 WebSocket 升级），
//! 所以各接口完全不感知加密。经通道进来的请求带 [Sealed] 标记，用 token 的请求必须有它。

use std::{
  net::SocketAddr,
  sync::{
    Arc, LazyLock, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

use axum::{
  body::Bytes,
  extract::{
    ConnectInfo, State,
    ws::{Message, WebSocket, WebSocketUpgrade},
  },
  http::StatusCode,
  response::{IntoResponse, Response},
};
use hyper_util::rt::TokioIo;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};
use wharf_api_types::{
  seal::{KeyShare, Role},
  tunnel::{TunnelHello, TunnelWelcome, tunnel_payload},
};

use crate::{notify_keys::RequestLimit, state::AppState};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const PING_EVERY: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// 握手后这么久没有通过有效鉴权即断开，防未登录占坑。
const UNAUTH_IDLE: Duration = Duration::from_secs(30);
/// 一个加密帧最多装多少明文。
const FRAME: usize = 64 * 1024;
const MAX_WS_MESSAGE: usize = FRAME + 4096;
/// 每个客户端 IP 每分钟最多发起多少次隧道握手。
const HANDSHAKE_RATE_LIMIT: usize = 60;
/// 全局最多同时保持多少条 CLI 加密通道。
const MAX_CONCURRENT_TUNNELS: usize = 128;

struct TunnelLimiter {
  rate: Mutex<RequestLimit>,
  slots: Arc<Semaphore>,
}

impl TunnelLimiter {
  fn new(max_concurrent: usize) -> Self {
    Self {
      rate: Default::default(),
      slots: Arc::new(Semaphore::new(max_concurrent)),
    }
  }

  fn admit(
    &self,
    client_key: &str,
    rate_limit: usize,
  ) -> Result<OwnedSemaphorePermit, &'static str> {
    let allowed = self
      .rate
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .record(client_key, rate_limit);
    if !allowed {
      return Err("加密通道握手过于频繁，请稍后重试");
    }
    self
      .slots
      .clone()
      .try_acquire_owned()
      .map_err(|_| "加密通道并发连接已达上限，请稍后重试")
  }
}

static LIMITER: LazyLock<TunnelLimiter> =
  LazyLock::new(|| TunnelLimiter::new(MAX_CONCURRENT_TUNNELS));

/// 请求经加密通道进来。
#[derive(Clone, Copy)]
pub struct Sealed;

/// 通道内请求通过鉴权时立即点亮，避免长耗时首个请求触发未认证超时。
#[derive(Clone)]
pub(crate) struct TunnelAuthed(Arc<AtomicBool>);

impl TunnelAuthed {
  pub(crate) fn mark(&self) {
    self.0.store(true, Ordering::Release);
  }
}

/// 通道内请求要沿用外层连接的这些头：Host 是 CLI 真正连的控制面地址
/// （通道内是本机端口），`X-Forwarded-*` 是网关加的。
const OUTER_HEADERS: [&str; 4] = [
  "host",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
];

/// `GET /api/tunnel`（WebSocket）。不需要登录：通道只负责加密，里面的请求照常带 token。
pub async fn open(
  State(s): State<Arc<AppState>>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: axum::http::HeaderMap,
  ws: WebSocketUpgrade,
) -> Response {
  let key = crate::login::client_key(peer.ip(), &headers);
  let permit = match LIMITER.admit(&key, HANDSHAKE_RATE_LIMIT) {
    Ok(permit) => permit,
    Err(msg) => {
      return (StatusCode::TOO_MANY_REQUESTS, msg).into_response();
    }
  };
  let outer: Vec<_> = OUTER_HEADERS
    .into_iter()
    .flat_map(|name| {
      headers.get_all(name).iter().map(move |v| (name, v.clone()))
    })
    .collect();
  ws.max_message_size(MAX_WS_MESSAGE).on_upgrade(
    move |socket| async move {
      let _permit = permit;
      if let Err(e) = serve(s, peer, outer, socket).await {
        tracing::debug!("CLI 加密通道 {peer} 结束：{e:#}");
      }
    },
  )
}

async fn handshake(
  s: &Arc<AppState>,
  socket: &mut WebSocket,
) -> anyhow::Result<(
  wharf_api_types::seal::Sealer,
  wharf_api_types::seal::Opener,
)> {
  let hello = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
    loop {
      let msg = socket
        .recv()
        .await
        .ok_or_else(|| anyhow::anyhow!("连接关闭"))??;
      match msg {
        Message::Text(text) => {
          return serde_json::from_str::<TunnelHello>(&text)
            .map_err(anyhow::Error::from);
        }
        Message::Ping(p) => {
          let _ = socket.send(Message::Pong(p)).await;
        }
        Message::Close(_) => anyhow::bail!("连接关闭"),
        _ => {}
      }
    }
  })
  .await
  .map_err(|_| anyhow::anyhow!("握手超时"))??;
  let share = KeyShare::generate();
  let kx = share.public.clone();
  let (signature, alt_signature) = s
    .core_keys()
    .sign(&tunnel_payload(&hello.nonce, &kx, &hello.kx));
  let welcome = TunnelWelcome {
    kx,
    signature,
    alt_signature,
  };
  tokio::time::timeout(
    SOCKET_WRITE_TIMEOUT,
    socket.send(Message::text(serde_json::to_string(&welcome)?)),
  )
  .await
  .map_err(|_| anyhow::anyhow!("发送握手超时"))??;
  share
    .finish(&hello.kx, &hello.nonce, Role::Core)
    .map_err(|e| anyhow::anyhow!("{e}"))
}

async fn serve(
  s: Arc<AppState>,
  peer: SocketAddr,
  outer: Vec<(&'static str, axum::http::HeaderValue)>,
  mut socket: WebSocket,
) -> anyhow::Result<()> {
  let (mut sealer, mut opener) = handshake(&s, &mut socket).await?;
  let (inner, plain) = tokio::io::duplex(4 * FRAME);
  let (mut outer_rx, mut outer_tx) = tokio::io::split(plain);
  let authed = Arc::new(AtomicBool::new(false));

  let (up_tx, mut up_rx) = mpsc::channel::<Option<Vec<u8>>>(16);
  // 单独任务写内层 duplex，避免双向大流量时 bridge 卡在 write_all 死锁或饿死心跳。
  let up_writer = tokio::spawn(async move {
    while let Some(chunk) = up_rx.recv().await {
      match chunk {
        Some(bytes) => {
          if let Err(e) = outer_tx.write_all(&bytes).await {
            return Err(anyhow::Error::from(e));
          }
        }
        None => {
          let _ = outer_tx.shutdown().await;
          break;
        }
      }
    }
    anyhow::Ok(())
  });

  // 单循环独占 WebSocket，消除 split 后 Pong 饿死并统一执行 Ping 与空闲超时。
  let bridge = {
    let authed = authed.clone();
    async move {
      let mut buf = vec![0u8; FRAME];
      let mut ping = tokio::time::interval(PING_EVERY);
      ping.set_missed_tick_behavior(
        tokio::time::MissedTickBehavior::Delay,
      );
      ping.tick().await;
      let mut last_seen = Instant::now();
      let unauth_deadline = tokio::time::sleep(UNAUTH_IDLE);
      tokio::pin!(unauth_deadline);
      let mut up_open = true;
      let mut up_pending: Option<Option<Vec<u8>>> = None;
      let mut up_stall: Option<Instant> = None;
      let result: anyhow::Result<()> = loop {
        let idle_left =
          IDLE_TIMEOUT.saturating_sub(last_seen.elapsed());
        if idle_left.is_zero() {
          break Err(anyhow::anyhow!("加密通道空闲超时"));
        }
        let stall_left = up_stall
          .map(|t| SOCKET_WRITE_TIMEOUT.saturating_sub(t.elapsed()));
        if stall_left.is_some_and(|d| d.is_zero()) {
          break Err(anyhow::anyhow!("写入内层连接超时"));
        }
        let wait = stall_left.map_or(idle_left, |s| idle_left.min(s));
        let timeout_sleep = tokio::time::sleep(wait);
        tokio::select! {
          msg = socket.recv(), if up_pending.is_none() => match msg {
            Some(Ok(Message::Binary(frame))) => {
              last_seen = Instant::now();
              let plain = match opener.open(&frame) {
                Ok(plain) => plain,
                Err(e) => break Err(anyhow::anyhow!("{e}")),
              };
              if up_open {
                let item = if plain.is_empty() {
                  up_open = false;
                  None
                } else {
                  Some(plain)
                };
                match up_tx.try_send(item) {
                  Ok(()) => {}
                  Err(mpsc::error::TrySendError::Full(item)) => {
                    up_pending = Some(item);
                    up_stall = Some(Instant::now());
                  }
                  Err(mpsc::error::TrySendError::Closed(_)) => {
                    up_open = false;
                  }
                }
              }
            }
            Some(Ok(Message::Ping(p))) => {
              last_seen = Instant::now();
              match tokio::time::timeout(
                SOCKET_WRITE_TIMEOUT,
                socket.send(Message::Pong(p)),
              )
              .await
              {
                Ok(Ok(())) => {}
                Ok(Err(e)) => break Err(e.into()),
                Err(_) => break Err(anyhow::anyhow!("回复心跳超时")),
              }
            }
            Some(Ok(Message::Pong(_))) => {
              last_seen = Instant::now();
            }
            Some(Ok(Message::Close(_))) | None => {
              break Ok(());
            }
            Some(Ok(_)) => {
              last_seen = Instant::now();
            }
            Some(Err(e)) => break Err(e.into()),
          },
          permit = up_tx.reserve(), if up_pending.is_some() => match permit {
            Ok(permit) => {
              if let Some(item) = up_pending.take() {
                permit.send(item);
              }
              up_stall = None;
            }
            Err(_) => {
              up_pending = None;
              up_stall = None;
              up_open = false;
            }
          },
          n = outer_rx.read(&mut buf) => {
            let n = match n {
              Ok(n) => n,
              Err(e) => break Err(e.into()),
            };
            if n == 0 {
              // 应用提前回复时，CLI 还在上传。等对端收到关闭帧，
              // 避免带着未读数据关 TCP，重置连接导致最后的响应丢失。
              let _ = tokio::time::timeout(Duration::from_secs(2), async {
                socket.send(Message::Close(None)).await?;
                while let Some(Ok(msg)) = socket.recv().await {
                  if matches!(msg, Message::Close(_)) {
                    break;
                  }
                }
                anyhow::Ok(())
              }).await;
              break Ok(());
            }
            let frame = Message::Binary(sealer.seal(&buf[..n]).into());
            match tokio::time::timeout(
              SOCKET_WRITE_TIMEOUT,
              socket.send(frame),
            )
            .await
            {
              Ok(Ok(())) => {}
              Ok(Err(e)) => break Err(e.into()),
              Err(_) => break Err(anyhow::anyhow!("发送超时")),
            }
          }
          _ = ping.tick() => {
            match tokio::time::timeout(
              SOCKET_WRITE_TIMEOUT,
              socket.send(Message::Ping(Bytes::new())),
            )
            .await
            {
              Ok(Ok(())) => {}
              Ok(Err(e)) => break Err(e.into()),
              Err(_) => break Err(anyhow::anyhow!("心跳发送超时")),
            }
          }
          _ = &mut unauth_deadline, if !authed.load(Ordering::Acquire) => {
            break Err(anyhow::anyhow!("握手后超时未收到有效认证请求"));
          }
          _ = timeout_sleep => {
            if up_stall.is_some_and(|t| t.elapsed() >= SOCKET_WRITE_TIMEOUT) {
              break Err(anyhow::anyhow!("写入内层连接超时"));
            }
            break Err(anyhow::anyhow!("加密通道空闲超时"));
          }
        }
      };
      drop(up_tx);
      drop(outer_rx);
      if result.is_err() {
        up_writer.abort();
        return result;
      }
      let abort = up_writer.abort_handle();
      if tokio::time::timeout(Duration::from_secs(2), up_writer)
        .await
        .is_err()
      {
        abort.abort();
      }
      result
    }
  };

  let router = crate::api::router(s);
  let service = hyper::service::service_fn(
    move |mut req: hyper::Request<hyper::body::Incoming>| {
      let h = req.headers_mut();
      for name in OUTER_HEADERS {
        h.remove(name);
      }
      for (name, value) in &outer {
        h.append(*name, value.clone());
      }
      // 内层鉴权使用外层 TCP 对端，不能把 CLI 本地转发端口当作来源。
      req.extensions_mut().insert(ConnectInfo(peer));
      req.extensions_mut().insert(Sealed);
      req.extensions_mut().insert(TunnelAuthed(authed.clone()));
      tower::ServiceExt::oneshot(router.clone(), req)
    },
  );
  let http = async move {
    hyper::server::conn::http1::Builder::new()
      .serve_connection(TokioIo::new(inner), service)
      .with_upgrades()
      .await
      .map_err(anyhow::Error::from)
  };
  tokio::try_join!(http, bridge)?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn tunnel_open_enforces_ip_rate_limit_and_concurrency_cap() {
    let limiter = TunnelLimiter::new(2);
    // 并发上限：前两条放行，第三条被拒，释放后恢复。
    let p1 = limiter.admit("203.0.113.1", 10).unwrap();
    let p2 = limiter.admit("203.0.113.2", 10).unwrap();
    assert!(limiter.admit("203.0.113.3", 10).is_err());
    drop(p1);
    let p3 = limiter.admit("203.0.113.3", 10).unwrap();
    drop((p2, p3));

    // 单 IP 频率上限：超过阈值立即被拒，不影响其他 IP。
    let limiter = TunnelLimiter::new(10);
    for _ in 0..3 {
      let _p = limiter.admit("203.0.113.9", 3).unwrap();
    }
    assert!(limiter.admit("203.0.113.9", 3).is_err());
    assert!(limiter.admit("203.0.113.10", 3).is_ok());
  }
}
