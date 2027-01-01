//! `wharf connect`：按服务名在本机开一个端口，连到服务的端口。
//!
//! 路径自动选：组网地址 → 局域网地址 → 经控制面中转（CLI ⇄ 控制面 ⇄ agent ⇄ 服务）。
//! 先逐个探测直连地址，通了就直连；都不通或端口没发布到宿主机时走中转。
//! 到期（`--ttl`）或 Ctrl-C 时停止监听并断开所有连接。

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::{TcpListener, TcpStream},
  sync::mpsc,
};
use tokio_tungstenite::tungstenite::Message;
use wharf_api_types::{
  ApiError,
  spec::{PortSpec, ServiceSpec},
  view::ServiceView,
};

use crate::client::{CliResult, Client, seg};

const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const PING_EVERY: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CHUNK: usize = 32 * 1024;

#[derive(Serialize)]
struct Opened {
  local: String,
  service: String,
  /// direct（直连）或 relay（经控制面中转）。
  via: &'static str,
  /// 直连时连的地址。
  #[serde(skip_serializing_if = "Option::is_none")]
  target: Option<String>,
  ttl_secs: u64,
}

pub struct Args {
  pub service: String,
  pub port: Option<String>,
  pub component: Option<String>,
  pub local: Option<u16>,
  pub ttl: Duration,
  pub relay: bool,
}

fn validate_connect_target<'a>(
  service: &str,
  spec: &'a ServiceSpec,
  port: Option<&str>,
  local: Option<u16>,
) -> Result<Option<&'a PortSpec>, ApiError> {
  if spec.stopped {
    return Err(
      ApiError::invalid(format!("服务 {service} 已停止"))
        .with_hint(format!("先启动：wharf service start {service}")),
    );
  }
  if local == Some(0) {
    return Err(ApiError::invalid("本机端口必须在 1 到 65535 之间"));
  }
  if port == Some("0") {
    return Err(ApiError::invalid("端口号必须在 1 到 65535 之间"));
  }
  if let Some(p) = spec.find_port(port) {
    if p.udp {
      return Err(ApiError::invalid(format!(
        "服务 {service} 的端口 {} 是 UDP，wharf network connect 只转发 TCP",
        p.name
      )));
    }
    return Ok(Some(p));
  }
  if port
    .and_then(|p| p.parse::<u16>().ok())
    .is_some_and(|n| n > 0)
  {
    return Ok(None);
  }
  let names: Vec<&str> =
    spec.ports.iter().map(|p| p.name.as_str()).collect();
  let message = match port {
    Some(p) => format!("服务 {service} 没有端口 {p}"),
    None if names.is_empty() => {
      format!("服务 {service} 没有声明端口")
    }
    None => {
      format!("服务 {service} 要指定端口，现有：{}", names.join("、"))
    }
  };
  Err(
    ApiError::invalid(message)
      .with_hint("用 --port 指定端口名或容器端口"),
  )
}

pub async fn run(c: &Client, a: Args, j: bool) -> CliResult<()> {
  let view: ServiceView =
    c.get(&format!("/api/services/{}", seg(&a.service))).await?;
  let declared = validate_connect_target(
    &a.service,
    &view.spec,
    a.port.as_deref(),
    a.local,
  )?;
  let candidates: Vec<String> = match declared {
    Some(p) if a.component.is_none() && !a.relay => view
      .addresses
      .get(&p.name)
      .into_iter()
      .chain(view.lan_addresses.get(&p.name).into_iter().flatten())
      .cloned()
      .collect(),
    _ => vec![],
  };
  let mut direct = None;
  for addr in candidates {
    if probe(&addr).await {
      direct = Some(addr);
      break;
    }
  }
  // 本地端口：没指定时优先用服务自己的端口号（5432 之类），占用了就随机。
  let want = a.local.or_else(|| {
    declared
      .and_then(|p| p.container)
      .or_else(|| a.port.as_deref().and_then(|p| p.parse().ok()))
  });
  let listener = match want {
    Some(port) => {
      match TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(_) if a.local.is_none() => bind_any().await?,
        Err(e) => {
          return Err(
            ApiError::invalid(format!("本机端口 {port} 不能用：{e}"))
              .into(),
          );
        }
      }
    }
    None => bind_any().await?,
  };
  let local = listener
    .local_addr()
    .map_err(|e| ApiError::internal(e.to_string()))?
    .to_string();
  let mut path =
    format!("/api/services/{}/connect?", seg(&a.service));
  if let Some(p) = &a.port {
    path.push_str(&format!("port={}&", seg(p)));
  }
  if let Some(comp) = &a.component {
    path.push_str(&format!("component={}", seg(comp)));
  }
  let opened = Opened {
    local: local.clone(),
    service: a.service.clone(),
    via: if direct.is_some() { "direct" } else { "relay" },
    target: direct.clone(),
    ttl_secs: a.ttl.as_secs(),
  };
  if j {
    crate::print::json(&opened);
  } else {
    let how = match &direct {
      Some(t) => format!("直连 {t}"),
      None => "经控制面中转".to_string(),
    };
    let t = a.ttl.as_secs();
    let ttl = if t < 60 {
      format!("{t} 秒")
    } else {
      format!("{} 分钟", t / 60)
    };
    println!(
      "{local} → {}（{how}），{ttl}后断开，Ctrl-C 结束",
      a.service
    );
  }
  let serve = async {
    loop {
      let (sock, _) = match listener.accept().await {
        Ok(pair) => pair,
        Err(_) => {
          tokio::time::sleep(Duration::from_millis(50)).await;
          continue;
        }
      };
      let _ = sock.set_nodelay(true);
      let direct = direct.clone();
      let req = c.ws_request(&path);
      tokio::spawn(async move {
        let result = match (direct, req) {
          (Some(addr), _) => pipe_direct(sock, &addr).await,
          (None, Ok(req)) => pipe_relay(sock, req).await,
          (None, Err(_)) => Err("地址无效".into()),
        };
        if let Err(e) = result {
          eprintln!("连接出错：{e}");
        }
      });
    }
  };
  tokio::select! {
    _ = serve => {}
    _ = tokio::time::sleep(a.ttl) => {
      if !j { println!("已到期，断开"); }
    }
    _ = tokio::signal::ctrl_c() => {}
  }
  Ok(())
}

/// `90s`、`30m`、`2h`、`1d`，不带单位按分钟。最长 12 小时（控制面单条连接的上限）。
pub fn parse_ttl(s: &str) -> Result<Duration, String> {
  let s = s.trim();
  let (num, unit) = s.split_at(
    s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()),
  );
  let n: u64 = num.parse().map_err(|_| format!("时长写错了：{s}"))?;
  let mult: u64 = match unit {
    "s" => 1,
    "" | "m" => 60,
    "h" => 3600,
    "d" => 86400,
    _ => return Err(format!("时长单位只能是 s、m、h、d：{s}")),
  };
  let Some(secs) = n.checked_mul(mult) else {
    return Err("时长要在 1 秒到 12 小时之间".into());
  };
  if secs == 0 || secs > 12 * 3600 {
    return Err("时长要在 1 秒到 12 小时之间".into());
  }
  Ok(Duration::from_secs(secs))
}

async fn bind_any() -> CliResult<TcpListener> {
  TcpListener::bind(("127.0.0.1", 0)).await.map_err(|e| {
    ApiError::internal(format!("本机开不了端口：{e}")).into()
  })
}

async fn probe(addr: &str) -> bool {
  matches!(
    tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr))
      .await,
    Ok(Ok(_))
  )
}

async fn pipe_direct(
  mut sock: TcpStream,
  addr: &str,
) -> Result<(), String> {
  let mut up =
    tokio::time::timeout(PROBE_TIMEOUT * 4, TcpStream::connect(addr))
      .await
      .map_err(|_| format!("连接 {addr} 超时"))?
      .map_err(|e| format!("连不上 {addr}：{e}"))?;
  let _ = up.set_nodelay(true);
  tokio::io::copy_bidirectional(&mut sock, &mut up)
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

type RelaySocket = tokio_tungstenite::WebSocketStream<
  tokio_tungstenite::MaybeTlsStream<TcpStream>,
>;

async fn pipe_relay(
  sock: TcpStream,
  req: tokio_tungstenite::tungstenite::handshake::client::Request,
) -> Result<(), String> {
  pipe_socket(sock, open_relay(req).await?).await
}

async fn open_relay(
  req: tokio_tungstenite::tungstenite::handshake::client::Request,
) -> Result<RelaySocket, String> {
  let (ws, _) = tokio::time::timeout(
    Duration::from_secs(15),
    tokio_tungstenite::connect_async(req),
  )
  .await
  .map_err(|_| "连接控制面超时".to_string())?
  .map_err(ws_err)?;
  Ok(ws)
}

pub(crate) async fn open_host_relay(
  client: &Client,
  server: &str,
  target: &str,
) -> Result<RelaySocket, String> {
  let req = client
    .ws_request(&format!(
      "/api/servers/{}/connect?target={}",
      seg(server),
      seg(target)
    ))
    .map_err(|e| format!("{e:?}"))?;
  let mut ws = open_relay(req).await?;
  match tokio::time::timeout(Duration::from_secs(25), ws.next()).await
  {
    Ok(Some(Ok(Message::Text(text)))) if text == "ready" => Ok(ws),
    Ok(Some(Ok(Message::Text(text)))) => Err(text.to_string()),
    _ => Err("目标转发未就绪".into()),
  }
}

pub(crate) async fn pipe_socket(
  sock: TcpStream,
  ws: RelaySocket,
) -> Result<(), String> {
  let (rd, wr) = sock.into_split();
  pipe_io(rd, wr, ws).await
}

pub(crate) async fn pipe_io(
  mut rd: impl tokio::io::AsyncRead + Unpin,
  mut wr: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
  mut ws: RelaySocket,
) -> Result<(), String> {
  let (wr_tx, mut wr_rx) = mpsc::channel::<Vec<u8>>(32);
  let mut writer = tokio::task::JoinSet::new();
  writer.spawn(async move {
    while let Some(chunk) = wr_rx.recv().await {
      wr.write_all(&chunk).await.map_err(|e| e.to_string())?;
      // 标准输出有行缓冲，SSH 握手和二进制帧不能等到换行。
      wr.flush().await.map_err(|e| e.to_string())?;
    }
    let _ = wr.shutdown().await;
    Ok::<(), String>(())
  });
  let mut buf = vec![0u8; CHUNK];
  let mut up_open = true;
  let mut ping = tokio::time::interval(PING_EVERY);
  ping
    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
  ping.tick().await;
  let mut last_seen = Instant::now();
  let mut result = Ok(());
  // 单循环独占 ws，避免 split() 导致 Pong 饿死。
  loop {
    let idle_left = IDLE_TIMEOUT.saturating_sub(last_seen.elapsed());
    if idle_left.is_zero() {
      result = Err("转发连接空闲超时".to_string());
      break;
    }
    let idle = tokio::time::sleep(idle_left);
    tokio::select! {
      n = rd.read(&mut buf), if up_open => {
        let n = match n {
          Ok(n) => n,
          Err(e) => {
            result = Err(e.to_string());
            break;
          }
        };
        // 空帧告诉对端这边不再发送。
        let send_res = tokio::time::timeout(
          SOCKET_WRITE_TIMEOUT,
          ws.send(Message::Binary(buf[..n].to_vec().into())),
        )
        .await;
        match send_res {
          Ok(Ok(())) => {}
          Ok(Err(e)) => {
            result = Err(e.to_string());
            break;
          }
          Err(_) => {
            result = Err("转发发送超时".to_string());
            break;
          }
        }
        if n == 0 {
          up_open = false;
        }
      }
      msg = ws.next() => match msg {
        Some(Ok(Message::Binary(b))) => {
          last_seen = Instant::now();
          match tokio::time::timeout(
            SOCKET_WRITE_TIMEOUT,
            wr_tx.send(b.to_vec()),
          )
          .await
          {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
              result = Err("本地连接已关闭".to_string());
              break;
            }
            Err(_) => {
              result = Err("写入本地连接超时".to_string());
              break;
            }
          }
        }
        Some(Ok(Message::Text(t))) => {
          result = Err(t.to_string());
          break;
        }
        Some(Ok(Message::Ping(p))) => {
          last_seen = Instant::now();
          if !matches!(
            tokio::time::timeout(
              SOCKET_WRITE_TIMEOUT,
              ws.send(Message::Pong(p)),
            )
            .await,
            Ok(Ok(()))
          ) {
            result = Err("转发回复心跳失败".to_string());
            break;
          }
        }
        Some(Ok(Message::Pong(_))) => {
          last_seen = Instant::now();
        }
        Some(Ok(Message::Close(_))) | None => break,
        Some(Ok(_)) => {
          last_seen = Instant::now();
        }
        Some(Err(e)) => {
          result = Err(e.to_string());
          break;
        }
      },
      _ = ping.tick() => {
        if !matches!(
          tokio::time::timeout(
            SOCKET_WRITE_TIMEOUT,
            ws.send(Message::Ping(Vec::new().into())),
          )
          .await,
          Ok(Ok(()))
        ) {
          result = Err("转发心跳发送失败".to_string());
          break;
        }
      }
      _ = idle => {
        result = Err("转发连接空闲超时".to_string());
        break;
      }
    }
  }
  drop(ws);
  drop(wr_tx);
  if result.is_err() {
    writer.abort_all();
    return result;
  }
  match tokio::time::timeout(SOCKET_WRITE_TIMEOUT, writer.join_next())
    .await
  {
    Ok(Some(Ok(res))) => res,
    Ok(Some(Err(e))) => Err(e.to_string()),
    Ok(None) => Ok(()),
    Err(_) => Err("写入本地连接超时".to_string()),
  }
}

fn ws_err(e: tokio_tungstenite::tungstenite::Error) -> String {
  use tokio_tungstenite::tungstenite::Error;
  match e {
    Error::Http(resp) => {
      let body = resp.body().as_deref().unwrap_or_default();
      serde_json::from_slice::<ApiError>(body)
        .map(|e| match e.hint {
          Some(h) => format!("{}（{h}）", e.message),
          None => e.message,
        })
        .unwrap_or_else(|_| {
          format!("控制面返回 HTTP {}", resp.status())
        })
    }
    other => other.to_string(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_ttl_rejects_overflow_and_validates_bounds() {
    assert_eq!(parse_ttl("30m").unwrap(), Duration::from_secs(1800));
    assert_eq!(parse_ttl("90s").unwrap(), Duration::from_secs(90));
    assert!(parse_ttl("0s").is_err());
    assert!(parse_ttl("13h").is_err());
    // u64 乘法溢出不能 panic 或回绕绕过 12h 上限
    assert!(parse_ttl("307445734561825861m").is_err());
    assert!(parse_ttl("18446744073709551615d").is_err());
  }

  #[test]
  fn connect_rejects_udp_and_port_zero() {
    let mut spec: ServiceSpec =
      serde_json::from_value(serde_json::json!({
        "server": "s1",
        "source": { "image": "dns:1" },
        "ports": [{ "name": "dns", "container": 53, "udp": true }]
      }))
      .unwrap();
    assert!(
      validate_connect_target("dns", &spec, Some("dns"), None)
        .unwrap_err()
        .message
        .contains("UDP")
    );
    assert!(
      validate_connect_target("dns", &spec, Some("0"), None).is_err()
    );
    assert!(
      validate_connect_target("dns", &spec, Some("5353"), Some(0))
        .is_err()
    );
    assert!(
      validate_connect_target("dns", &spec, Some("5353"), Some(5353))
        .is_ok()
    );

    spec.stopped = true;
    assert!(
      validate_connect_target("dns", &spec, Some("5353"), None)
        .unwrap_err()
        .message
        .contains("已停止")
    );
  }
}
