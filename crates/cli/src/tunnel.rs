//! CLI 加密通道（协议见 [wharf_api_types::tunnel]）。
//!
//! 在本机 127.0.0.1 开一个随机端口，HTTP 客户端和 WebSocket 都连它；
//! 每条本地连接对应一条到控制面 `/api/tunnel` 的加密 WebSocket，原样转发字节。
//! 上层只是换了个地址，不感知加密。

use std::{
  sync::{Arc, Mutex},
  time::Duration,
};

use anyhow::{Context, anyhow, bail};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use tokio::{
  io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
  net::{TcpListener, TcpStream},
};
use tokio_tungstenite::tungstenite::Message;
use wharf_api_types::{
  seal::{KeyShare, Opener, Role, Sealer},
  tunnel::{TUNNEL_PATH, TunnelHello, TunnelWelcome, tunnel_payload},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const PING_EVERY: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const FRAME: usize = 64 * 1024;

pub struct Tunnel {
  /// 本地地址，例如 `http://127.0.0.1:53124`。
  pub local: String,
  /// 最近一次建通道失败的原因，HTTP 客户端报错时附上。
  pub last_error: Arc<Mutex<Option<String>>>,
}

pub fn parse_core_key(hex_key: &str) -> anyhow::Result<VerifyingKey> {
  let bytes: [u8; 32] = hex::decode(hex_key.trim())
    .ok()
    .and_then(|b| b.try_into().ok())
    .context("控制面公钥格式不对（应为 64 位十六进制）")?;
  VerifyingKey::from_bytes(&bytes).context("控制面公钥无效")
}

fn ws_url(base: &str) -> String {
  let full = format!("{base}{TUNNEL_PATH}");
  if full
    .get(..7)
    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
  {
    format!("ws://{}", &full[7..])
  } else if full
    .get(..8)
    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
  {
    format!("wss://{}", &full[8..])
  } else {
    full
  }
}

/// 必须在 tokio 运行时里调用。
pub fn start(
  bases: &[String],
  core_key: VerifyingKey,
) -> anyhow::Result<Tunnel> {
  let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
  listener.set_nonblocking(true)?;
  let local = format!("http://{}", listener.local_addr()?);
  let listener = TcpListener::from_std(listener)?;
  let urls: Arc<Vec<String>> =
    Arc::new(bases.iter().map(|base| ws_url(base)).collect());
  let last_error: Arc<Mutex<Option<String>>> = Default::default();
  let errors = last_error.clone();
  tokio::spawn(async move {
    while let Ok((sock, _)) = listener.accept().await {
      let urls = urls.clone();
      let errors = errors.clone();
      tokio::spawn(async move {
        if let Err(e) = pipe_candidates(sock, &urls, &core_key).await
        {
          *errors.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("{e:#}"));
        }
      });
    }
  });
  Ok(Tunnel { local, last_error })
}

trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}

type Ws = tokio_tungstenite::WebSocketStream<
  tokio_tungstenite::MaybeTlsStream<Box<dyn Transport>>,
>;

fn resolve_proxy_for(url: &reqwest::Url) -> Option<String> {
  let get = |key: &str| std::env::var(key).ok();
  proxy_from(url, get)
}

fn proxy_from(
  url: &reqwest::Url,
  get: impl Fn(&str) -> Option<String>,
) -> Option<String> {
  let host = url.host_str()?.trim_matches(['[', ']']);
  let no_proxy = get("no_proxy")
    .or_else(|| get("NO_PROXY"))
    .unwrap_or_default();
  if no_proxy.split(',').map(str::trim).any(|entry| {
    let entry = entry.trim_start_matches('.');
    if entry == "*"
      || host.eq_ignore_ascii_case(entry.trim_matches(['[', ']']))
    {
      return true;
    }
    if let Some((domain, port)) = entry.rsplit_once(':')
      && let Ok(port) = port.parse::<u16>()
      && url.port().or_else(|| match url.scheme() {
        "ws" | "http" => Some(80),
        "wss" | "https" => Some(443),
        _ => None,
      }) == Some(port)
      && host.eq_ignore_ascii_case(domain.trim_matches(['[', ']']))
    {
      return true;
    }
    if entry.contains('/')
      && let Ok(ip) = host.parse()
    {
      return wharf_api_types::token::ip_in_ranges(
        ip,
        &[entry.to_string()],
      );
    }
    !entry.is_empty()
      && host
        .to_ascii_lowercase()
        .ends_with(&format!(".{}", entry.to_ascii_lowercase()))
  }) {
    return None;
  }
  let variables = if matches!(url.scheme(), "https" | "wss") {
    ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
  } else {
    ["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
  };
  variables
    .into_iter()
    .filter_map(get)
    .find(|url| !url.is_empty())
}

async fn via_proxy(
  proxy: &str,
  destination: &str,
) -> anyhow::Result<Box<dyn Transport>> {
  let url = reqwest::Url::parse(proxy)
    .map_err(|_| anyhow!("代理地址无效"))?;
  anyhow::ensure!(
    matches!(url.scheme(), "http" | "https"),
    "代理只支持 HTTP CONNECT"
  );
  let host = url
    .host_str()
    .context("代理缺少主机名")?
    .trim_matches(['[', ']']);
  let port = url.port_or_known_default().context("代理缺少端口")?;
  let socket = TcpStream::connect((host, port))
    .await
    .context("无法连接代理")?;
  let _ = socket.set_nodelay(true);
  let mut socket: Box<dyn Transport> = if url.scheme() == "https" {
    use tokio_rustls::rustls::{
      ClientConfig, RootCertStore, pki_types::ServerName,
    };
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(
      rustls_native_certs::load_native_certs().certs,
    );
    let config = ClientConfig::builder()
      .with_root_certificates(roots)
      .with_no_client_auth();
    let server = ServerName::try_from(host.to_string())
      .map_err(|_| anyhow!("代理主机名无效"))?;
    Box::new(
      tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server, socket)
        .await
        .context("代理 TLS 握手失败")?,
    )
  } else {
    Box::new(socket)
  };
  let connect = format!(
    "CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n"
  );
  socket.write_all(connect.as_bytes()).await?;
  if !url.username().is_empty() || url.password().is_some() {
    let auth = reqwest::Client::new()
      .get("http://localhost")
      .basic_auth(
        decode_userinfo(url.username())?,
        url.password().map(decode_userinfo).transpose()?,
      )
      .build()
      .map_err(|_| anyhow!("代理凭据格式无效"))?;
    if let Some(value) = auth.headers().get("authorization") {
      socket.write_all(b"Proxy-Authorization: ").await?;
      socket.write_all(value.as_bytes()).await?;
      socket.write_all(b"\r\n").await?;
    }
  }
  socket.write_all(b"\r\n").await?;
  socket.flush().await?;
  let mut response = Vec::new();
  while response.len() < 8192 && !response.ends_with(b"\r\n\r\n") {
    response
      .push(socket.read_u8().await.context("读取代理应答失败")?);
  }
  let code = response
    .split(|b| *b == b'\n')
    .next()
    .and_then(|line| std::str::from_utf8(line).ok())
    .and_then(|line| line.split_ascii_whitespace().nth(1));
  anyhow::ensure!(
    response.ends_with(b"\r\n\r\n") && code == Some("200"),
    "代理拒绝建立通道"
  );
  Ok(socket)
}

fn decode_userinfo(input: &str) -> anyhow::Result<String> {
  let mut out = Vec::new();
  let mut bytes = input.bytes();
  while let Some(byte) = bytes.next() {
    if byte == b'%' {
      let hex = [
        bytes.next().context("代理凭据编码无效")?,
        bytes.next().context("代理凭据编码无效")?,
      ];
      let hex =
        std::str::from_utf8(&hex).context("代理凭据编码无效")?;
      out.push(
        u8::from_str_radix(hex, 16).context("代理凭据编码无效")?,
      );
    } else {
      out.push(byte);
    }
  }
  String::from_utf8(out).map_err(|_| anyhow!("代理凭据编码无效"))
}

async fn connect_ws(raw: &str) -> anyhow::Result<Ws> {
  let url = reqwest::Url::parse(raw).context("控制面地址无效")?;
  let host = url.host_str().context("控制面缺少主机名")?;
  let port = url.port().unwrap_or(if url.scheme() == "wss" {
    443
  } else {
    80
  });
  let socket: Box<dyn Transport> =
    if let Some(proxy) = resolve_proxy_for(&url) {
      via_proxy(&proxy, &format!("{host}:{port}")).await?
    } else {
      let socket =
        TcpStream::connect((host.trim_matches(['[', ']']), port))
          .await?;
      socket.set_nodelay(true)?;
      Box::new(socket)
    };
  tokio_tungstenite::client_async_tls_with_config(
    raw, socket, None, None,
  )
  .await
  .map(|(ws, _)| ws)
  .map_err(|e| match e {
    tokio_tungstenite::tungstenite::Error::Http(resp)
      if resp.status() == 404 =>
    {
      anyhow!("控制面版本太旧，不支持加密通道，请先升级控制面")
    }
    tokio_tungstenite::tungstenite::Error::Http(resp)
      if resp.status() == 429 =>
    {
      anyhow!(
        "加密通道握手过于频繁或并发已满（HTTP 429），请稍后重试"
      )
    }
    _ => anyhow!("连接控制面失败"),
  })
}

async fn handshake(
  url: &str,
  core_key: &VerifyingKey,
) -> anyhow::Result<(Ws, Sealer, Opener)> {
  let mut ws =
    tokio::time::timeout(HANDSHAKE_TIMEOUT, connect_ws(url))
      .await
      .context("连接控制面超时")??;
  let share = KeyShare::generate();
  let mut nonce = [0u8; 24];
  getrandom::fill(&mut nonce)
    .map_err(|e| anyhow!("随机数不可用：{e}"))?;
  let hello = TunnelHello {
    kx: share.public.clone(),
    nonce: hex::encode(nonce),
  };
  tokio::time::timeout(
    HANDSHAKE_TIMEOUT,
    ws.send(Message::text(serde_json::to_string(&hello)?)),
  )
  .await
  .context("发送握手超时")??;
  let welcome = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
    loop {
      match ws.next().await {
        Some(Ok(Message::Text(t))) => {
          return serde_json::from_str::<TunnelWelcome>(&t)
            .context("控制面握手格式不对");
        }
        Some(Ok(_)) => continue,
        Some(Err(e)) => return Err(e.into()),
        None => bail!("控制面关闭了连接"),
      }
    }
  })
  .await
  .context("握手超时")??;
  let payload = tunnel_payload(&hello.nonce, &welcome.kx, &hello.kx);
  let verifies = |signature: &str| {
    hex::decode(signature)
      .ok()
      .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
      .is_some_and(|bytes| {
        core_key
          .verify(&payload, &Signature::from_bytes(&bytes))
          .is_ok()
      })
  };
  if !verifies(&welcome.signature) {
    if !welcome.alt_signature.as_deref().is_some_and(verifies) {
      bail!(
        "控制面签名和记下的公钥对不上：可能连到了假的控制面（中间人），或者控制面换过密钥"
      );
    }
    static WARNED: std::sync::atomic::AtomicBool =
      std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
      eprintln!(
        "控制面公钥正在轮换过渡期，请用 wharf ops core key 查看新公钥并更新本机配置"
      );
    }
  }
  let (sealer, opener) = share
    .finish(&welcome.kx, &hello.nonce, Role::Agent)
    .map_err(|e| anyhow!("{e}"))?;
  Ok((ws, sealer, opener))
}

async fn pipe_candidates(
  sock: TcpStream,
  urls: &[String],
  core_key: &VerifyingKey,
) -> anyhow::Result<()> {
  use futures_util::stream::FuturesUnordered;
  let mut attempts: FuturesUnordered<_> =
    urls.iter().map(|url| handshake(url, core_key)).collect();
  let mut error = anyhow!("没有可用的控制面入口");
  while let Some(result) = attempts.next().await {
    match result {
      Ok(tunnel) => {
        drop(attempts);
        return pipe_verified(sock, tunnel, Duration::from_secs(5))
          .await;
      }
      Err(err) => error = err,
    }
  }
  Err(error)
}

#[cfg(test)]
async fn pipe_with(
  sock: TcpStream,
  url: &str,
  core_key: &VerifyingKey,
  drain: Duration,
) -> anyhow::Result<()> {
  pipe_verified(sock, handshake(url, core_key).await?, drain).await
}

async fn pipe_verified(
  sock: TcpStream,
  (mut ws, mut sealer, mut opener): (Ws, Sealer, Opener),
  drain: Duration,
) -> anyhow::Result<()> {
  let _ = sock.set_nodelay(true);
  let (mut rx, mut tx) = sock.into_split();
  let mut buf = vec![0u8; FRAME];
  let mut up_open = true;
  let mut drain_deadline: Option<std::time::Instant> = None;
  let mut ping = tokio::time::interval(PING_EVERY);
  ping
    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
  ping.tick().await;
  let mut last_seen = std::time::Instant::now();
  // 单循环独占 ws：不拆 split() 避免 Pong 饿死；本地 TCP 半关闭不调 ws.close() 保留未读完响应，
  // 若对端在 drain 窗口内无响应则直接退出，防止失联卡死。
  loop {
    let idle_left = IDLE_TIMEOUT.saturating_sub(last_seen.elapsed());
    if idle_left.is_zero() {
      bail!("加密通道空闲超时");
    }
    let drain_left = drain_deadline.map(|deadline| {
      deadline.saturating_duration_since(std::time::Instant::now())
    });
    if drain_left.is_some_and(|d| d.is_zero()) {
      break;
    }
    let wait = drain_left.map_or(idle_left, |d| idle_left.min(d));
    let timeout = tokio::time::sleep(wait);
    tokio::select! {
      n = rx.read(&mut buf), if up_open => {
        let n = n?;
        let frame = Message::Binary(sealer.seal(&buf[..n]).into());
        tokio::time::timeout(SOCKET_WRITE_TIMEOUT, ws.send(frame))
          .await
          .context("发送超时")??;
        if n == 0 {
          up_open = false;
          drain_deadline = Some(std::time::Instant::now() + drain);
        }
      }
      msg = ws.next() => match msg {
        Some(Ok(Message::Binary(frame))) => {
          last_seen = std::time::Instant::now();
          let plain =
            opener.open(&frame).map_err(|e| anyhow!("{e}"))?;
          if !plain.is_empty() {
            tx.write_all(&plain).await?;
            if drain_deadline.is_some() {
              drain_deadline = Some(std::time::Instant::now() + drain);
            }
          }
        }
        Some(Ok(Message::Ping(p))) => {
          last_seen = std::time::Instant::now();
          tokio::time::timeout(
            SOCKET_WRITE_TIMEOUT,
            ws.send(Message::Pong(p)),
          )
          .await
          .context("回复心跳超时")??;
        }
        Some(Ok(Message::Pong(_))) => {
          last_seen = std::time::Instant::now();
        }
        Some(Ok(Message::Close(_))) | None => break,
        Some(Ok(_)) => {
          last_seen = std::time::Instant::now();
        }
        Some(Err(e)) => return Err(e.into()),
      },
      _ = ping.tick() => {
        tokio::time::timeout(
          SOCKET_WRITE_TIMEOUT,
          ws.send(Message::Ping(Vec::new().into())),
        )
        .await
        .context("发送心跳超时")??;
      }
      _ = timeout => {
        if drain_deadline.is_some_and(|d| std::time::Instant::now() >= d) {
          break;
        }
        bail!("加密通道空闲超时");
      }
    }
  }
  drop(ws);
  let _ = tx.shutdown().await;
  if up_open {
    // 先让本地 HTTP 客户端读完提前返回的响应，再关闭仍有上传数据的读端。
    let _ = tokio::time::timeout(
      drain,
      tokio::io::copy(&mut rx, &mut tokio::io::sink()),
    )
    .await;
  }
  Ok(())
}

#[test]
fn ws_url_handles_uppercase_scheme() {
  assert_eq!(
    ws_url("HTTPS://core.example.test"),
    "wss://core.example.test/api/tunnel"
  );
  assert_eq!(
    ws_url("HTTP://127.0.0.1:7700"),
    "ws://127.0.0.1:7700/api/tunnel"
  );
}

#[tokio::test]
async fn tunnel_fails_over_and_preserves_response_after_tcp_half_close()
 {
  use ed25519_dalek::{Signer, SigningKey};

  let core_key = SigningKey::from_bytes(&[9u8; 32]);
  let verifying = core_key.verifying_key();
  let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let ws_addr = ws_listener.local_addr().unwrap();
  let wrong = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let wrong_addr = wrong.local_addr().unwrap();
  let fake_ready = Arc::new(tokio::sync::Notify::new());
  let ready = fake_ready.clone();
  let impostor = tokio::spawn(async move {
    let (tcp, _) = wrong.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let hello = ws.next().await.unwrap().unwrap();
    let hello: TunnelHello =
      serde_json::from_str(hello.to_text().unwrap()).unwrap();
    let key = SigningKey::from_bytes(&[8u8; 32]);
    let share = KeyShare::generate();
    let signature = key.sign(&tunnel_payload(
      &hello.nonce,
      &share.public,
      &hello.kx,
    ));
    let welcome = TunnelWelcome {
      kx: share.public,
      signature: hex::encode(signature.to_bytes()),
      alt_signature: None,
    };
    ws.send(Message::text(serde_json::to_string(&welcome).unwrap()))
      .await
      .unwrap();
    ready.notify_one();
    assert!(!matches!(ws.next().await, Some(Ok(Message::Binary(_)))));
  });
  let server = tokio::spawn(async move {
    let (tcp, _) = ws_listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let Message::Text(hello_text) = ws.next().await.unwrap().unwrap()
    else {
      panic!("应收到 TunnelHello");
    };
    let hello: TunnelHello =
      serde_json::from_str(&hello_text).unwrap();
    fake_ready.notified().await;
    let share = KeyShare::generate();
    let sig = core_key.sign(&tunnel_payload(
      &hello.nonce,
      &share.public,
      &hello.kx,
    ));
    let welcome = TunnelWelcome {
      kx: share.public.clone(),
      signature: hex::encode(sig.to_bytes()),
      alt_signature: None,
    };
    ws.send(Message::text(serde_json::to_string(&welcome).unwrap()))
      .await
      .unwrap();
    let (mut sealer, mut opener) =
      share.finish(&hello.kx, &hello.nonce, Role::Core).unwrap();

    // 收到请求明文 + 空明文半关闭帧
    let Message::Binary(req_frame) =
      ws.next().await.unwrap().unwrap()
    else {
      panic!("应收到密文请求帧");
    };
    assert_eq!(opener.open(&req_frame).unwrap(), b"ping-req");
    let Message::Binary(eof_frame) =
      ws.next().await.unwrap().unwrap()
    else {
      panic!("应收到半关闭空帧");
    };
    assert!(opener.open(&eof_frame).unwrap().is_empty());

    // 半关闭后发送 Ping，验证 CLI 能正常回 Pong 且连接未被提前 close
    ws.send(Message::Ping(b"probe".to_vec().into()))
      .await
      .unwrap();
    let pong = tokio::time::timeout(Duration::from_secs(2), async {
      loop {
        if let Some(Ok(Message::Pong(p))) = ws.next().await {
          return p;
        }
      }
    })
    .await
    .expect("应及时回复 Pong");
    assert_eq!(pong.as_ref(), b"probe");

    // 延迟返回响应后再关闭，验证客户端读到完整响应
    ws.send(Message::Binary(sealer.seal(b"late-resp").into()))
      .await
      .unwrap();
    ws.close(None).await.unwrap();
  });

  let local_listener =
    TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_addr = local_listener.local_addr().unwrap();
  let client = tokio::spawn(async move {
    let mut c = TcpStream::connect(local_addr).await.unwrap();
    c.write_all(b"ping-req").await.unwrap();
    c.shutdown().await.unwrap();
    let mut resp = Vec::new();
    c.read_to_end(&mut resp).await.unwrap();
    resp
  });
  let (sock, _) = local_listener.accept().await.unwrap();
  let url = format!("ws://{ws_addr}{TUNNEL_PATH}");
  let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let dead = unavailable.local_addr().unwrap();
  drop(unavailable);
  pipe_candidates(
    sock,
    &[format!("ws://{dead}"), format!("ws://{wrong_addr}"), url],
    &verifying,
  )
  .await
  .unwrap();
  impostor.await.unwrap();
  let resp = client.await.unwrap();
  assert_eq!(resp, b"late-resp");
  server.await.unwrap();
}

#[test]
fn websocket_proxy_uses_https_and_honors_no_proxy() {
  let env = |key: &str| match key {
    "HTTPS_PROXY" => Some("http://127.0.0.1:8118".into()),
    "NO_PROXY" => {
      Some(".example.test,100.64.0.0/10,203.0.113.3:8443".into())
    }
    _ => None,
  };
  for raw in [
    "wss://core.example.test",
    "wss://100.64.0.5",
    "wss://203.0.113.3:8443",
  ] {
    assert_eq!(
      proxy_from(&reqwest::Url::parse(raw).unwrap(), env),
      None
    );
  }
  assert_eq!(
    proxy_from(
      &reqwest::Url::parse("wss://core.example.net").unwrap(),
      env
    )
    .as_deref(),
    Some("http://127.0.0.1:8118")
  );
}

#[tokio::test]
async fn cli_tunnel_accepts_old_and_new_core_keys_in_window() {
  use ed25519_dalek::{Signer, SigningKey};
  let old = SigningKey::from_bytes(&[27; 32]);
  let current = SigningKey::from_bytes(&[28; 32]);
  let old_public = old.verifying_key();
  let new_public = current.verifying_key();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("ws://{}", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    for _ in 0..2 {
      let (socket, _) = listener.accept().await.unwrap();
      let mut ws =
        tokio_tungstenite::accept_async(socket).await.unwrap();
      let hello = ws.next().await.unwrap().unwrap();
      let hello: TunnelHello =
        serde_json::from_str(hello.to_text().unwrap()).unwrap();
      let share = KeyShare::generate();
      let payload =
        tunnel_payload(&hello.nonce, &share.public, &hello.kx);
      let welcome = TunnelWelcome {
        signature: hex::encode(current.sign(&payload).to_bytes()),
        alt_signature: Some(hex::encode(
          old.sign(&payload).to_bytes(),
        )),
        kx: share.public.clone(),
      };
      let (mut tx, _) =
        share.finish(&hello.kx, &hello.nonce, Role::Core).unwrap();
      ws.send(Message::text(
        serde_json::to_string(&welcome).unwrap(),
      ))
      .await
      .unwrap();
      ws.send(Message::binary(tx.seal(b"fixture"))).await.unwrap();
    }
  });
  for key in [old_public, new_public] {
    let (mut ws, _, mut opener) =
      handshake(&url, &key).await.unwrap();
    let message = ws.next().await.unwrap().unwrap().into_data();
    assert_eq!(opener.open(&message).unwrap(), b"fixture");
  }
  server.await.unwrap();
}

#[tokio::test]
async fn cli_tunnel_pipe_exits_when_local_closes_against_stalled_peer()
 {
  use ed25519_dalek::{Signer, SigningKey};
  let key = SigningKey::from_bytes(&[29; 32]);
  let public = key.verifying_key();
  let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("ws://{}", ws_listener.local_addr().unwrap());
  let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
  let server = tokio::spawn(async move {
    let (socket, _) = ws_listener.accept().await.unwrap();
    let mut ws =
      tokio_tungstenite::accept_async(socket).await.unwrap();
    let hello = ws.next().await.unwrap().unwrap();
    let hello: TunnelHello =
      serde_json::from_str(hello.to_text().unwrap()).unwrap();
    let share = KeyShare::generate();
    let payload =
      tunnel_payload(&hello.nonce, &share.public, &hello.kx);
    let welcome = TunnelWelcome {
      signature: hex::encode(key.sign(&payload).to_bytes()),
      alt_signature: None,
      kx: share.public.clone(),
    };
    ws.send(Message::text(serde_json::to_string(&welcome).unwrap()))
      .await
      .unwrap();
    let _ = hold_rx.await;
    drop(ws);
  });
  let local_listener =
    TcpListener::bind("127.0.0.1:0").await.unwrap();
  let local_addr = local_listener.local_addr().unwrap();
  let client = TcpStream::connect(local_addr).await.unwrap();
  let (server_sock, _) = local_listener.accept().await.unwrap();
  drop(client);
  tokio::time::timeout(
    Duration::from_secs(3),
    pipe_with(server_sock, &url, &public, Duration::from_millis(100)),
  )
  .await
  .unwrap()
  .unwrap();
  let _ = hold_tx.send(());
  server.await.unwrap();
}
