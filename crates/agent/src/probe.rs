//! 连通性探测：每个 agent 在探测端口回一行 `wharf <服务器名>`；
//! 控制面让网关所在机器的 agent 去连服务所在机器，判断网关能不能直连服务。

use std::{net::IpAddr, sync::Arc, time::Duration};

use reqwest::{
  Client, ClientBuilder, IntoUrl, StatusCode,
  header::{HeaderMap, HeaderName, HeaderValue},
};
use tokio::{
  io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
  net::{TcpListener, TcpStream},
};
use wharf_api_types::{agent::ProbeTarget, gateway_http::inspect};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// 公网探测选路单次超时：快速判断端口或 ICMP 是否可达，避免全不可达时拖慢整轮测速。
const SELECT_TIMEOUT: Duration = Duration::from_millis(2500);
/// 连通性探测单次超时与重试：DERP 中继高延迟加偶发丢包时，TCP 重传会超过 3 秒。
const PROBE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const PROBE_ATTEMPTS: usize = 2;
const PROBE_RETRY_DELAY: Duration = Duration::from_millis(150);
/// TCP 第一次重传 SYN 大约在 1 秒后。
const RETRANSMIT_MS: f64 = 1000.0;

fn banner(server: &str) -> String {
  format!("wharf {server}\n")
}

/// 在探测端口上回答。端口被占用时只记日志，不影响 agent 其他功能。
pub async fn serve(server: String, port: u16) {
  let listener = match TcpListener::bind(("0.0.0.0", port)).await {
    Ok(l) => l,
    Err(e) => {
      tracing::warn!(
        "探测端口 {port} 监听失败，别的机器会判断为连不到这台：{e}"
      );
      return;
    }
  };
  let permits = Arc::new(tokio::sync::Semaphore::new(32));
  let line = banner(&server);
  loop {
    let Ok((mut stream, peer)) = listener.accept().await else {
      continue;
    };
    if !is_probe_peer_allowed(peer.ip()) {
      continue;
    }
    let Ok(permit) = permits.clone().try_acquire_owned() else {
      continue;
    };
    let line = line.clone();
    tokio::spawn(async move {
      let _permit = permit;
      let _ = tokio::time::timeout(
        CONNECT_TIMEOUT,
        stream.write_all(line.as_bytes()),
      )
      .await;
    });
  }
}

/// 并行探测，结果和 `targets` 一一对应。
pub async fn check(targets: Vec<ProbeTarget>) -> Vec<bool> {
  futures_util::future::join_all(targets.iter().map(one)).await
}

async fn one(target: &ProbeTarget) -> bool {
  one_with(
    target,
    PROBE_ATTEMPT_TIMEOUT,
    PROBE_ATTEMPTS,
    PROBE_RETRY_DELAY,
  )
  .await
}

async fn one_with(
  target: &ProbeTarget,
  timeout: Duration,
  attempts: usize,
  retry_delay: Duration,
) -> bool {
  let attempts = attempts.max(1);
  for attempt in 0..attempts {
    match one_once(target, timeout).await {
      Some(matched) => return matched,
      None if attempt + 1 < attempts => {
        tokio::time::sleep(retry_delay).await;
      }
      None => return false,
    }
  }
  false
}

/// 返回 `Some(true)` 表示匹配，`Some(false)` 表示对端返回了不匹配的应答（无需重试），
/// `None` 表示建连失败、断连或超时（可能是慢链路/丢包，可重试）。
async fn one_once(
  target: &ProbeTarget,
  timeout: Duration,
) -> Option<bool> {
  let attempt = async {
    let stream = TcpStream::connect(&target.addr).await.ok()?;
    if target.plain {
      return Some(true);
    }
    let mut line = String::new();
    let n = BufReader::new(stream.take(256))
      .read_line(&mut line)
      .await
      .ok()?;
    if n == 0 {
      return None;
    }
    Some(line == banner(&target.server))
  };
  tokio::time::timeout(timeout, attempt).await.ok().flatten()
}

/// 链路质量：每个目标间隔 200 毫秒连 `count` 次，记建连耗时，所有目标并行。
pub async fn quality(
  targets: Vec<ProbeTarget>,
  count: u8,
) -> Vec<wharf_api_types::agent::LinkSample> {
  let count = count.clamp(1, 30);
  futures_util::future::join_all(
    targets.iter().map(|t| quality_one(t, count)),
  )
  .await
}

fn is_public_probe(target: &ProbeTarget) -> bool {
  target.plain
    || !target.fallbacks.is_empty()
    || target.icmp_ip.is_some()
}

fn tcp_via(addr: &str) -> String {
  addr
    .parse::<std::net::SocketAddr>()
    .map(|sa| format!("tcp:{}", sa.port()))
    .unwrap_or_else(|_| "tcp".into())
}

enum PublicChannel {
  Tcp { addr: String, via: String },
  Icmp(IpAddr),
}

impl PublicChannel {
  fn via(&self) -> String {
    match self {
      Self::Tcp { via, .. } => via.clone(),
      Self::Icmp(_) => "icmp".into(),
    }
  }
}

async fn quality_one(
  target: &ProbeTarget,
  count: u8,
) -> wharf_api_types::agent::LinkSample {
  if is_public_probe(target) {
    return quality_public(target, count).await;
  }
  let mut times = Vec::new();
  for i in 0..count {
    if i > 0 {
      tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    if let Some(ms) = timed(target).await {
      times.push(ms);
    }
  }
  build_sample(count, &times, None)
}

async fn quality_public(
  target: &ProbeTarget,
  count: u8,
) -> wharf_api_types::agent::LinkSample {
  let Some((channel, first_ms)) = select_public_channel(target).await
  else {
    return wharf_api_types::agent::LinkSample {
      sent: count,
      ok: 0,
      avg_ms: None,
      via: None,
    };
  };
  let mut times = Vec::with_capacity(usize::from(count));
  times.push(first_ms);
  for i in 1..count {
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let ms = match &channel {
      PublicChannel::Tcp { addr, .. } => {
        timed_tcp_plain(addr, CONNECT_TIMEOUT).await
      }
      PublicChannel::Icmp(ip) => {
        crate::icmp::ping_once(*ip, u16::from(i) + 1, CONNECT_TIMEOUT)
          .await
      }
    };
    if let Some(ms) = ms {
      times.push(ms);
    }
  }
  build_sample(count, &times, Some(channel.via()))
}

async fn select_public_channel(
  target: &ProbeTarget,
) -> Option<(PublicChannel, f64)> {
  let mut candidates: Vec<&str> = Vec::new();
  if !target.addr.is_empty() {
    candidates.push(target.addr.as_str());
  }
  for fb in &target.fallbacks {
    if !fb.is_empty() && !candidates.contains(&fb.as_str()) {
      candidates.push(fb.as_str());
    }
  }
  candidates.truncate(4);

  if let Some((&first, rest)) = candidates.split_first() {
    if let Some(ms) = timed_tcp_plain(first, SELECT_TIMEOUT).await {
      return Some((
        PublicChannel::Tcp {
          addr: first.to_string(),
          via: tcp_via(first),
        },
        ms,
      ));
    }
    if !rest.is_empty() {
      let probes = futures_util::future::join_all(
        rest
          .iter()
          .map(|addr| timed_tcp_plain(addr, SELECT_TIMEOUT)),
      )
      .await;
      for (addr, ms) in rest.iter().zip(probes) {
        if let Some(ms) = ms {
          return Some((
            PublicChannel::Tcp {
              addr: (*addr).to_string(),
              via: tcp_via(addr),
            },
            ms,
          ));
        }
      }
    }
  }
  if let Some(ip) = target
    .icmp_ip
    .as_deref()
    .and_then(|s| s.parse::<IpAddr>().ok())
    && let Some(ms) =
      crate::icmp::ping_once(ip, 1, SELECT_TIMEOUT).await
  {
    return Some((PublicChannel::Icmp(ip), ms));
  }
  None
}

fn build_sample(
  count: u8,
  times: &[f64],
  via: Option<String>,
) -> wharf_api_types::agent::LinkSample {
  // 握手包丢了 TCP 会在约 1 秒后重传，最后照样连上；超过这个时间的算一次丢包，
  // 否则丢包全被算进延迟里，看不出来。延迟仍按全部成功的几次平均。
  let ok = times.iter().filter(|ms| **ms < RETRANSMIT_MS).count();
  wharf_api_types::agent::LinkSample {
    sent: count,
    ok: ok as u8,
    avg_ms: (!times.is_empty())
      .then(|| times.iter().sum::<f64>() / times.len() as f64),
    via,
  }
}

/// 一次纯 TCP 建连测速（不读 banner），成功时返回建连耗时（毫秒）。
async fn timed_tcp_plain(
  addr: &str,
  timeout: Duration,
) -> Option<f64> {
  let start = std::time::Instant::now();
  tokio::time::timeout(timeout, TcpStream::connect(addr))
    .await
    .ok()?
    .ok()?;
  Some(start.elapsed().as_secs_f64() * 1000.0)
}

/// 一次探测，成功时返回 TCP 建连耗时（毫秒）。
async fn timed(target: &ProbeTarget) -> Option<f64> {
  let start = std::time::Instant::now();
  let attempt = async {
    let stream = TcpStream::connect(&target.addr).await.ok()?;
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    if target.plain {
      return Some(ms);
    }
    let mut line = String::new();
    BufReader::new(stream.take(256))
      .read_line(&mut line)
      .await
      .ok()?;
    (line == banner(&target.server)).then_some(ms)
  };
  tokio::time::timeout(CONNECT_TIMEOUT, attempt)
    .await
    .ok()
    .flatten()
}

pub(crate) fn http_client() -> ClientBuilder {
  Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy()
}

pub(crate) fn http_headers<'a>(
  values: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<HeaderMap, &'static str> {
  let mut headers = HeaderMap::new();
  for (key, value) in values {
    let (Ok(name), Ok(mut value)) = (
      HeaderName::from_bytes(key.as_bytes()),
      HeaderValue::from_str(value),
    ) else {
      return Err("监控请求头格式无效");
    };
    value.set_sensitive(true);
    headers.append(name, value);
  }
  Ok(headers)
}

pub(crate) async fn http_response(
  client: &Client,
  url: impl IntoUrl,
  headers: HeaderMap,
  gated: bool,
  read_body: bool,
) -> Result<(StatusCode, bool, Vec<u8>), reqwest::Error> {
  let response = client.get(url).headers(headers).send().await?;
  inspect(response, gated, read_body).await
}

/// 自定义监控：从本机发一次 GET，只读前 64KB 找关键字，不跟随跳转。
pub async fn http(
  job: wharf_api_types::agent::HttpCheck,
) -> wharf_api_types::agent::HttpCheckResult {
  use wharf_api_types::agent::HttpCheckResult;
  let start = std::time::Instant::now();
  let client = match http_client()
    .timeout(std::time::Duration::from_secs(
      job.timeout_secs.clamp(1, 60),
    ))
    .user_agent("wharf-monitor")
    .build()
  {
    Ok(c) => c,
    Err(e) => {
      return HttpCheckResult {
        error: Some(e.to_string()),
        ..Default::default()
      };
    }
  };
  let ms = |s: std::time::Instant| s.elapsed().as_millis() as u64;
  let headers = match http_headers(
    job.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
  ) {
    Ok(headers) => headers,
    Err(error) => {
      return HttpCheckResult {
        error: Some(error.into()),
        ..Default::default()
      };
    }
  };
  let (status, _, body) = match http_response(
    &client,
    &job.url,
    headers,
    false,
    job.keyword.is_some(),
  )
  .await
  {
    Ok(r) => r,
    Err(e) => {
      let error = if e.is_timeout() {
        "超时没有应答".to_string()
      } else if e.is_connect() {
        "连不上".to_string()
      } else {
        e.without_url().to_string()
      };
      return HttpCheckResult {
        ms: ms(start),
        error: Some(error),
        ..Default::default()
      };
    }
  };
  let found = job
    .keyword
    .as_ref()
    .map(|k| String::from_utf8_lossy(&body).contains(k.as_str()));
  HttpCheckResult {
    status: Some(status.as_u16()),
    ms: ms(start),
    found,
    error: None,
  }
}

/// 代登录：不跟随跳转，不记录可能含凭据的请求、应答或底层错误。
pub async fn fetch(
  job: wharf_api_types::agent::HttpFetch,
) -> wharf_api_types::agent::HttpFetchResult {
  use wharf_api_types::agent::{
    HTTP_CONNECT_FAILED, HTTP_TIMEOUT, HttpFetchResult,
  };
  let result = async {
    let url =
      reqwest::Url::parse(&job.url).map_err(|_| "请求地址无效")?;
    if url.scheme() != "http"
      || !url.username().is_empty()
      || url.password().is_some()
    {
      return Err("代登录只支持 http 上游");
    }
    let method = match job.method.as_str() {
      "GET" | "POST" | "PUT" | "PATCH" | "DELETE" => {
        reqwest::Method::from_bytes(job.method.as_bytes())
          .map_err(|_| "请求方法无效")?
      }
      _ => return Err("请求方法无效"),
    };
    let client = reqwest::Client::builder()
      .no_proxy()
      .redirect(reqwest::redirect::Policy::none())
      .retry(reqwest::retry::never())
      .user_agent("wharf-sso")
      .timeout(Duration::from_secs(job.timeout_secs.clamp(1, 30)))
      .build()
      .map_err(|_| "创建请求失败")?;
    let mut request = client.request(method, url);
    for (name, value) in job.headers {
      request = request.header(name, value);
    }
    if let Some(body) = job.body {
      request = request.body(body);
    }
    let mut response = request.send().await.map_err(|e| {
      if e.is_connect() {
        HTTP_CONNECT_FAILED
      } else if e.is_timeout() {
        HTTP_TIMEOUT
      } else {
        "应用连接已中断"
      }
    })?;
    let status = response.status().as_u16();
    let headers = response
      .headers()
      .iter()
      .filter_map(|(k, v)| {
        Some((k.to_string(), v.to_str().ok()?.to_string()))
      })
      .collect();
    let mut body = Vec::new();
    while body.len() < 256 * 1024 {
      let Some(chunk) = response.chunk().await.map_err(|e| {
        if e.is_timeout() {
          HTTP_TIMEOUT
        } else {
          "读取应答中断"
        }
      })?
      else {
        break;
      };
      body.extend_from_slice(
        &chunk[..chunk.len().min(256 * 1024 - body.len())],
      );
    }
    Ok(HttpFetchResult {
      status: Some(status),
      headers,
      body: String::from_utf8_lossy(&body).into_owned(),
      error: None,
    })
  }
  .await;
  result.unwrap_or_else(|e| HttpFetchResult {
    error: Some(e.into()),
    ..Default::default()
  })
}

fn is_probe_peer_allowed(ip: IpAddr) -> bool {
  match ip.to_canonical() {
    IpAddr::V4(ip) => {
      ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || matches!(ip.octets(), [100, 64..=127, ..])
    }
    IpAddr::V6(ip) => {
      ip.is_loopback()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
    }
  }
}

pub(crate) async fn alpine_secdb(
  release: &str,
  proxy: Option<&str>,
) -> Result<[String; 2], wharf_api_types::ApiError> {
  use wharf_api_types::{ApiError, ErrorCode};

  let valid_part = |part: &str| {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
  };
  if release.len() > 12
    || !release
      .strip_prefix('v')
      .and_then(|v| v.split_once('.'))
      .is_some_and(|(major, minor)| {
        valid_part(major) && valid_part(minor)
      })
  {
    return Err(ApiError::invalid("Alpine 发行版版本无效"));
  }
  let err = || {
    ApiError::new(ErrorCode::AgentFailed, "读取 Alpine SecDB 失败")
  };
  let mut builder = Client::builder()
    .timeout(Duration::from_secs(15))
    .redirect(reqwest::redirect::Policy::none())
    .user_agent("wharf");
  if let Some(proxy) = proxy {
    builder = builder
      .no_proxy()
      .proxy(reqwest::Proxy::all(proxy).map_err(|_| err())?);
  }
  let client = builder.build().map_err(|_| err())?;
  let fetch = async |repo: &str| {
    let mut response = client
      .get(format!(
        "https://secdb.alpinelinux.org/{release}/{repo}.json"
      ))
      .send()
      .await
      .map_err(|_| err())?;
    if response.status() != StatusCode::OK {
      return Err(err());
    }
    let mut body = Vec::new();
    while let Some(chunk) =
      response.chunk().await.map_err(|_| err())?
    {
      if body.len() + chunk.len() > 2 * 1024 * 1024 {
        return Err(err());
      }
      body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| err())
  };
  let (main, community) =
    tokio::try_join!(fetch("main"), fetch("community"))?;
  Ok([main, community])
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn checks_server_name() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
      loop {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(banner("s1").as_bytes()).await.unwrap();
      }
    });
    let target = |server: &str| ProbeTarget {
      server: server.into(),
      addr: addr.clone(),
      plain: false,
      ..Default::default()
    };
    let unused = ProbeTarget {
      server: "s1".into(),
      addr: "127.0.0.1:1".into(),
      plain: false,
      ..Default::default()
    };
    assert_eq!(
      check(vec![target("s1"), target("s2"), unused]).await,
      vec![true, false, false]
    );
  }
}

#[test]
fn probe_allows_only_local_peers() {
  assert!(!is_probe_peer_allowed("203.0.113.10".parse().unwrap()));
  for ip in ["100.64.0.5", "10.0.0.2", "127.0.0.1", "::1", "fd00::1"]
  {
    assert!(is_probe_peer_allowed(ip.parse().unwrap()));
  }
}

#[tokio::test]
async fn probe_bounds_unterminated_banner() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let target = ProbeTarget {
    server: "s1".into(),
    addr: listener.local_addr().unwrap().to_string(),
    plain: false,
    ..Default::default()
  };
  let writer = tokio::spawn(async move {
    let (mut socket, _) = listener.accept().await.unwrap();
    let _ = socket.write_all(&[b'x'; 1024]).await;
    std::future::pending::<()>().await;
  });
  assert!(
    !tokio::time::timeout(Duration::from_secs(1), one(&target))
      .await
      .unwrap()
  );
  writer.abort();
}

#[tokio::test]
async fn http_probe_forwards_host_and_custom_header() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url =
    format!("http://{}/health", listener.local_addr().unwrap());
  let peer = tokio::spawn(async move {
    let (stream, _) = listener.accept().await.unwrap();
    let mut stream = BufReader::new(stream);
    let mut lines = Vec::new();
    loop {
      let mut line = String::new();
      if stream.read_line(&mut line).await.unwrap() == 0
        || line == "\r\n"
      {
        break;
      }
      lines.push(line.trim().to_string());
    }
    stream
      .get_mut()
      .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
      .await
      .unwrap();
    lines
  });
  let result = http(wharf_api_types::agent::HttpCheck {
    url,
    headers: std::collections::BTreeMap::from([
      ("Host".into(), "app.example.test".into()),
      ("Authorization".into(), "Bearer fixture-value".into()),
    ]),
    keyword: None,
    timeout_secs: 2,
  })
  .await;
  assert_eq!(result.status, Some(200));
  let lines = peer.await.unwrap();
  assert!(
    lines
      .iter()
      .any(|l| l.eq_ignore_ascii_case("host: app.example.test"))
  );
  assert!(lines.iter().any(|l| {
    l.eq_ignore_ascii_case("authorization: Bearer fixture-value")
  }));
}

#[tokio::test]
async fn http_check_propagates_body_read_error() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url =
    format!("http://{}/truncated", listener.local_addr().unwrap());
  let peer = tokio::spawn(async move {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buf = [0u8; 1024];
    let _ =
      tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
    // 声明 100 字节响应体但只发 7 字节即直接断连。
    let _ = stream
      .write_all(
        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial",
      )
      .await;
  });
  let result = http(wharf_api_types::agent::HttpCheck {
    url,
    headers: Default::default(),
    keyword: Some("partial".into()),
    timeout_secs: 2,
  })
  .await;
  peer.await.unwrap();
  assert!(
    result.error.is_some(),
    "读响应体提前断连必须报错而不是伪装成 HTTP 200：{result:?}"
  );
  assert_eq!(result.status, None);
}

#[tokio::test]
async fn probe_tolerates_slow_link_and_transient_loss() {
  // 1. 超过旧 3 秒超时但在 4 秒窗口内的慢链路（如 DERP 中继 + TCP 重传）应判为连通。
  let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let slow_target = ProbeTarget {
    server: "s1".into(),
    addr: slow.local_addr().unwrap().to_string(),
    plain: false,
    ..Default::default()
  };
  let slow_peer = tokio::spawn(async move {
    let (mut socket, _) = slow.accept().await.unwrap();
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let _ = socket.write_all(banner("s1").as_bytes()).await;
  });
  assert!(one(&slow_target).await);
  slow_peer.await.unwrap();

  // 2. 首次建连遇丢包断连、重试后应答正确 banner 时应判为连通。
  let flaky = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let flaky_target = ProbeTarget {
    server: "s1".into(),
    addr: flaky.local_addr().unwrap().to_string(),
    plain: false,
    ..Default::default()
  };
  let flaky_peer = tokio::spawn(async move {
    let (dropped, _) = flaky.accept().await.unwrap();
    drop(dropped);
    let (mut second, _) = flaky.accept().await.unwrap();
    let _ = second.write_all(banner("s1").as_bytes()).await;
  });
  assert!(one(&flaky_target).await);
  flaky_peer.await.unwrap();
}

#[tokio::test]
async fn quality_public_falls_back_to_open_tcp_and_handles_unreachable()
 {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let open_addr = listener.local_addr().unwrap();
  let accept = tokio::spawn(async move {
    while let Ok((_stream, _)) = listener.accept().await {}
  });
  // 主端口拒绝连接，自动回退到备用开放端口，且不要求返回 banner。
  let reachable = ProbeTarget {
    server: "s2".into(),
    addr: "127.0.0.1:1".into(),
    plain: true,
    fallbacks: vec![open_addr.to_string()],
    icmp_ip: None,
  };
  // 全部端口不可达且未配置 ICMP：直接记全丢包、via 为空。
  let unreachable = ProbeTarget {
    server: "s3".into(),
    addr: "127.0.0.1:1".into(),
    plain: true,
    fallbacks: vec![],
    icmp_ip: None,
  };
  let samples = quality(vec![reachable, unreachable], 3).await;
  accept.abort();
  assert_eq!(samples[0].sent, 3);
  assert_eq!(samples[0].ok, 3);
  assert!(samples[0].avg_ms.is_some());
  assert_eq!(
    samples[0].via.as_deref(),
    Some(format!("tcp:{}", open_addr.port()).as_str())
  );
  assert_eq!(samples[1].sent, 3);
  assert_eq!(samples[1].ok, 0);
  assert!(samples[1].avg_ms.is_none());
  assert!(samples[1].via.is_none());
}
