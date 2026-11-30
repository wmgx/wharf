//! 通过已授权的宿主机转发，在本机回环地址提供固定端口或临时代理。

use std::{
  net::{Ipv4Addr, Ipv6Addr},
  time::Duration,
};

use futures_util::{StreamExt, stream::FuturesUnordered};
use serde_json::json;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::{TcpListener, TcpStream},
};
use wharf_api_types::{ApiError, net_probe::tcp_target};

use crate::{
  client::{CliResult, Client},
  connect,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONNS: usize = 64;

pub(crate) async fn run(
  client: &Client,
  server: &str,
  target: Option<&str>,
  local: Option<u16>,
  ttl: Duration,
  json_output: bool,
) -> CliResult<()> {
  let default_port = target
    .map(|target| {
      tcp_target(target).map(|(_, port)| port).ok_or_else(|| {
        ApiError::invalid(
          "目标必须是 IP:端口、[IPv6]:端口或主机名:端口",
        )
      })
    })
    .transpose()?
    .unwrap_or(0);
  let listener = match TcpListener::bind((
    Ipv4Addr::LOCALHOST,
    local.unwrap_or(default_port),
  ))
  .await
  {
    Ok(listener) => listener,
    Err(_) if local.is_none() => {
      TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| ApiError::invalid(e.to_string()))?
    }
    Err(e) => return Err(ApiError::invalid(e.to_string()).into()),
  };
  let listen = listener
    .local_addr()
    .map_err(|e| ApiError::internal(e.to_string()))?;
  if json_output {
    crate::print::json(&json!({
      "local": listen,
      "server": server,
      "target": target,
      "ttl_secs": ttl.as_secs()
    }));
  } else {
    println!(
      "{listen} → {server} {}（Ctrl-C 结束）",
      target.unwrap_or("SOCKS5/HTTP")
    );
  }
  let mut connections = FuturesUnordered::new();
  let serve = async {
    loop {
      tokio::select! {
        conn = listener.accept(), if connections.len() < MAX_CONNS => {
          let (sock, _) = conn.map_err(|e| ApiError::internal(e.to_string()))?;
          connections.push(handle(client, server, target, sock));
        }
        Some(result) = connections.next() => {
          if let Err(error) = result {
            eprintln!("转发失败：{error}");
          }
        }
      }
    }
  };
  tokio::select! {
    result = serve => result,
    _ = tokio::time::sleep(ttl) => Ok(()),
    _ = tokio::signal::ctrl_c() => Ok(()),
  }
}

enum Request {
  Socks(String),
  Http(String, Option<Vec<u8>>),
}

impl Request {
  fn target(&self) -> &str {
    match self {
      Self::Socks(t) | Self::Http(t, _) => t,
    }
  }

  async fn answer(
    &self,
    sock: &mut TcpStream,
    ok: bool,
  ) -> std::io::Result<()> {
    match self {
      Self::Socks(_) => {
        sock.write_all(&[5, if ok { 0 } else { 2 }, 0, 1, 0, 0, 0, 0, 0, 0]).await
      }
      Self::Http(_, _) if !ok => {
        sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await
      }
      Self::Http(_, None) => {
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await
      }
      _ => Ok(()),
    }
  }
}

async fn handle(
  client: &Client,
  server: &str,
  fixed: Option<&str>,
  mut sock: TcpStream,
) -> Result<(), String> {
  let request = if fixed.is_none() {
    Some(
      tokio::time::timeout(HANDSHAKE_TIMEOUT, request(&mut sock))
        .await
        .map_err(|_| "本地代理握手超时")?
        .map_err(|e| e.to_string())?,
    )
  } else {
    None
  };
  let target = fixed
    .or_else(|| request.as_ref().map(Request::target))
    .ok_or("没有转发目标")?;
  let relay = connect::open_host_relay(client, server, target).await;
  if let Some(req) = &request {
    tokio::time::timeout(
      HANDSHAKE_TIMEOUT,
      req.answer(&mut sock, relay.is_ok()),
    )
    .await
    .map_err(|_| "回复本地代理握手超时")?
    .map_err(|e| e.to_string())?;
  }
  let mut relay = relay?;
  if let Some(Request::Http(_, Some(request))) = request {
    use futures_util::SinkExt;
    tokio::time::timeout(
      HANDSHAKE_TIMEOUT,
      relay.send(tokio_tungstenite::tungstenite::Message::Binary(
        request.into(),
      )),
    )
    .await
    .map_err(|_| "发送 HTTP 请求超时")?
    .map_err(|e| e.to_string())?;
  }
  connect::pipe_socket(sock, relay).await
}

async fn request(sock: &mut TcpStream) -> std::io::Result<Request> {
  let first = sock.read_u8().await?;
  if first == 5 {
    return socks(sock).await;
  }
  let mut head = vec![first];
  while !head.ends_with(b"\r\n\r\n") {
    if head.len() >= 32 * 1024 {
      return Err(std::io::Error::other("代理请求头过长"));
    }
    head.push(sock.read_u8().await?);
  }
  parse_http(&head)
    .ok_or_else(|| std::io::Error::other("无效 HTTP 代理请求"))
}

async fn socks(sock: &mut TcpStream) -> std::io::Result<Request> {
  let methods = sock.read_u8().await? as usize;
  let mut offered = vec![0; methods];
  sock.read_exact(&mut offered).await?;
  if !offered.contains(&0) {
    sock.write_all(&[5, 255]).await?;
    return Err(std::io::Error::other(
      "SOCKS5 客户端未提供无认证方式",
    ));
  }
  sock.write_all(&[5, 0]).await?;
  let mut header = [0; 4];
  sock.read_exact(&mut header).await?;
  if !matches!(header, [5, 1, 0, 1 | 3 | 4]) {
    sock.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    return Err(std::io::Error::other("SOCKS5 只支持 CONNECT"));
  }
  let host = match header[3] {
    1 => {
      let mut ip = [0; 4];
      sock.read_exact(&mut ip).await?;
      Ipv4Addr::from(ip).to_string()
    }
    4 => {
      let mut ip = [0; 16];
      sock.read_exact(&mut ip).await?;
      format!("[{}]", Ipv6Addr::from(ip))
    }
    _ => {
      let len = sock.read_u8().await? as usize;
      let mut host = vec![0; len];
      sock.read_exact(&mut host).await?;
      String::from_utf8(host).map_err(std::io::Error::other)?
    }
  };
  let target = format!("{host}:{}", sock.read_u16().await?);
  if tcp_target(&target).is_none() {
    return Err(std::io::Error::other("无效 SOCKS5 目标"));
  }
  Ok(Request::Socks(target))
}

fn parse_http(head: &[u8]) -> Option<Request> {
  let text = std::str::from_utf8(head).ok()?;
  let (line, headers) = text.split_once("\r\n")?;
  let mut parts = line.split(' ');
  let (method, address, version) =
    (parts.next()?, parts.next()?, parts.next()?);
  if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    || parts.next().is_some()
    || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
  {
    return None;
  }
  if method == "CONNECT" {
    tcp_target(address)?;
    return Some(Request::Http(address.into(), None));
  }
  let url = reqwest::Url::parse(address).ok()?;
  if url.scheme() != "http"
    || !url.username().is_empty()
    || url.password().is_some()
  {
    return None;
  }
  let host = url.host_str()?;
  let authority = format!("{host}:{}", url.port_or_known_default()?);
  tcp_target(&authority)?;
  let mut path = url.path().to_owned();
  if let Some(query) = url.query() {
    path.push('?');
    path.push_str(query);
  }
  let mut request = format!(
    "{method} {path} {version}\r\nHost: {host}{}\r\nConnection: close\r\n",
    url.port().map_or(String::new(), |port| format!(":{port}"))
  );
  for line in
    headers.split("\r\n").take_while(|line| !line.is_empty())
  {
    let (name, _) = line.split_once(':')?;
    if name.is_empty()
      || !name.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
      })
    {
      return None;
    }
    if ![
      "host",
      "connection",
      "proxy-authorization",
      "proxy-connection",
      "upgrade",
    ]
    .iter()
    .any(|skip| name.eq_ignore_ascii_case(skip))
    {
      request.push_str(line);
      request.push_str("\r\n");
    }
  }
  request.push_str("\r\n");
  Some(Request::Http(authority, Some(request.into_bytes())))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn socks5_proxy_reads_domain_and_port_without_forwarding_handshake()
   {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client =
      TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let remote =
      tokio::spawn(
        async move { request(&mut server).await.unwrap() },
      );
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    let mut connect = vec![5, 1, 0, 3, 8];
    connect.extend_from_slice(b"nas.test");
    connect.extend_from_slice(&443u16.to_be_bytes());
    client.write_all(&connect).await.unwrap();
    let request = remote.await.unwrap();
    assert!(
      matches!(request, Request::Socks(ref target) if target == "nas.test:443")
    );
  }

  #[test]
  fn http_proxy_targets_authority_without_forwarding_proxy_credentials()
   {
    let Some(Request::Http(target, Some(request))) = parse_http(
      b"GET http://nas.test:8080/a?q=1 HTTP/1.1\r\nProxy-Authorization: Basic test\r\n\r\n"
    ) else { panic!("HTTP 请求未解析") };
    assert_eq!(target, "nas.test:8080");
    assert_eq!(request, b"GET /a?q=1 HTTP/1.1\r\nHost: nas.test:8080\r\nConnection: close\r\n\r\n");
    assert!(
      parse_http(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n").is_some()
    );
  }
}
