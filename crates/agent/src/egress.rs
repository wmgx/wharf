//! 出口（p8），两种监听都跑在 agent 进程里：
//!
//! - 提供出口（serve）：在内网地址的 8118 端口起 HTTP 代理，要 `Proxy-Authorization: Basic wharf:<口令>`；
//! - 本地分流（route）：在 8119 端口起 HTTP 代理，只接受本机和 docker 网段来的连接。
//!   命中规则的经出口（CONNECT 隧道）出去，其余直连；出口连不上时也直连。
//!   dockerd、构建、拉代码都指向它，改规则不用重启 dockerd。
//!
//! 两种都支持 `CONNECT host:port` 和绝对地址的普通 HTTP 请求。
//! 配置存在数据目录的 `egress.json`，agent 重启后自动恢复。

use std::{
  collections::{BTreeMap, VecDeque},
  net::{IpAddr, SocketAddr},
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Duration,
};

use base64::Engine;
use tokio::{
  io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
  net::{TcpListener, TcpStream},
  sync::Semaphore,
  time::Instant,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{
    EgressConfig, EgressHostSummary, EgressLogEntry, EgressLogResult,
    EgressRoute, EgressRuntimeState,
  },
  egress::{LOCAL_PORT, SERVE_PORT, via_exit},
};

mod target;
use target::Target;

pub fn local_url() -> String {
  format!("http://127.0.0.1:{LOCAL_PORT}")
}

const FILE: &str = "egress.json";
const HEAD_LIMIT: usize = 16 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// 连出口的超时：超过就当出口不通，改用直连。
const EXIT_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_CONNS: usize = 128;
const LOG_CAP: usize = 200;
const HOST_CAP: usize = 500;

#[derive(Default)]
struct EgressLogStore {
  entries: VecDeque<EgressLogEntry>,
  hosts: BTreeMap<String, EgressHostSummary>,
  total_recorded: u64,
}

impl EgressLogStore {
  fn record(&mut self, entry: EgressLogEntry) {
    self.total_recorded = self.total_recorded.saturating_add(1);
    let host = target_host(&entry.target);
    if !host.is_empty() {
      if !self.hosts.contains_key(&host)
        && self.hosts.len() >= HOST_CAP
        && let Some(oldest) = self
          .hosts
          .iter()
          .min_by_key(|(_, v)| v.last_at_ms)
          .map(|(k, _)| k.clone())
      {
        self.hosts.remove(&oldest);
      }
      let summary =
        self.hosts.entry(host.clone()).or_insert_with(|| {
          EgressHostSummary {
            host,
            ..Default::default()
          }
        });
      summary.requests = summary.requests.saturating_add(1);
      if !entry.ok {
        summary.failed = summary.failed.saturating_add(1);
      }
      match entry.path.as_str() {
        "direct" => summary.direct = summary.direct.saturating_add(1),
        "exit" => {
          summary.via_exit = summary.via_exit.saturating_add(1);
        }
        "fallback" => {
          summary.fallback = summary.fallback.saturating_add(1);
        }
        "blocked" => {
          summary.blocked = summary.blocked.saturating_add(1);
        }
        _ => {}
      }
      summary.bytes_tx =
        summary.bytes_tx.saturating_add(entry.bytes_tx);
      summary.bytes_rx =
        summary.bytes_rx.saturating_add(entry.bytes_rx);
      summary.last_at_ms = summary.last_at_ms.max(entry.at_ms);
    }
    self.entries.push_back(entry);
    while self.entries.len() > LOG_CAP {
      self.entries.pop_front();
    }
  }

  fn query(
    &self,
    limit: u32,
    filter: Option<&str>,
    top: bool,
  ) -> EgressLogResult {
    let limit = if limit == 0 {
      50
    } else {
      (limit as usize).min(LOG_CAP)
    };
    let filter_norm = filter
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_ascii_lowercase);
    if top {
      let mut top_hosts: Vec<EgressHostSummary> = self
        .hosts
        .values()
        .filter(|h| match filter_norm.as_deref() {
          Some("failed") => h.failed > 0,
          Some("direct") => h.direct > 0,
          Some("via" | "exit") => h.via_exit > 0 || h.fallback > 0,
          Some("blocked") => h.blocked > 0,
          _ => true,
        })
        .cloned()
        .collect();
      top_hosts.sort_by(|a, b| {
        b.requests
          .cmp(&a.requests)
          .then_with(|| {
            b.bytes_tx
              .saturating_add(b.bytes_rx)
              .cmp(&a.bytes_tx.saturating_add(a.bytes_rx))
          })
          .then_with(|| a.host.cmp(&b.host))
      });
      top_hosts.truncate(limit);
      return EgressLogResult {
        server: String::new(),
        capacity: LOG_CAP as u32,
        total_recorded: self.total_recorded,
        entries: Vec::new(),
        top_hosts,
      };
    }
    let entries = self
      .entries
      .iter()
      .rev()
      .filter(|e| match filter_norm.as_deref() {
        Some("failed") => !e.ok,
        Some("direct") => e.path == "direct",
        Some("via" | "exit") => {
          matches!(e.path.as_str(), "exit" | "fallback")
        }
        Some("blocked") => e.path == "blocked",
        _ => true,
      })
      .take(limit)
      .cloned()
      .collect();
    EgressLogResult {
      server: String::new(),
      capacity: LOG_CAP as u32,
      total_recorded: self.total_recorded,
      entries,
      top_hosts: Vec::new(),
    }
  }
}

fn target_host(target: &str) -> String {
  let trimmed = target.trim();
  if let Some(rest) = trimmed.strip_prefix('[')
    && let Some((host, _)) = rest.split_once(']')
  {
    return host.to_ascii_lowercase();
  }
  match trimmed.rsplit_once(':') {
    Some((host, port))
      if !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit()) =>
    {
      host.to_ascii_lowercase()
    }
    _ => trimmed.to_ascii_lowercase(),
  }
}

fn parse_status_code(status: &str) -> Option<u16> {
  status.split_whitespace().next()?.parse::<u16>().ok()
}

static LOG_STORE: Mutex<Option<EgressLogStore>> = Mutex::new(None);

fn record_egress(entry: EgressLogEntry) {
  if let Ok(mut guard) = LOG_STORE.lock() {
    guard
      .get_or_insert_with(EgressLogStore::default)
      .record(entry);
  }
}

pub fn query_log(
  limit: u32,
  filter: Option<&str>,
  top: bool,
) -> EgressLogResult {
  LOG_STORE
    .lock()
    .map(|guard| {
      guard.as_ref().map_or_else(
        || EgressLogResult {
          server: String::new(),
          capacity: LOG_CAP as u32,
          total_recorded: 0,
          entries: Vec::new(),
          top_hosts: Vec::new(),
        },
        |store| store.query(limit, filter, top),
      )
    })
    .unwrap_or_else(|_| EgressLogResult {
      server: String::new(),
      capacity: LOG_CAP as u32,
      total_recorded: 0,
      entries: Vec::new(),
      top_hosts: Vec::new(),
    })
}

#[derive(Clone, Copy)]
enum Policy {
  PublicOnly,
  #[cfg(test)]
  AllowLoopbackForTest,
}

/// 正在运行的配置、停止 token 与代次号。
static RUNNING: Mutex<
  Option<(u64, EgressConfig, CancellationToken)>,
> = Mutex::new(None);
static NEXT_GEN: AtomicU64 = AtomicU64::new(1);

/// agent 启动时按上次保存的配置恢复。
pub fn restore(data_dir: &Path, core_url: &str) {
  let Ok(text) = std::fs::read_to_string(data_dir.join(FILE)) else {
    return;
  };
  let cfg = match serde_json::from_str::<EgressConfig>(&text) {
    Ok(cfg) => cfg,
    Err(e) => {
      tracing::warn!("出口配置读不了：{e}");
      return;
    }
  };
  // 开机时组网可能还没起来，内网地址绑不上：每 10 秒重试，最多 10 分钟。
  let core = Arc::new(Target::core(core_url));
  tokio::spawn(async move {
    for attempt in 1..=60 {
      // 控制面已经下发过新配置，不用再恢复旧的。
      if RUNNING.lock().map(|r| r.is_some()).unwrap_or(true) {
        return;
      }
      match start(cfg.clone(), core.clone()) {
        Ok(()) => return,
        Err(e) if attempt == 1 || attempt == 60 => {
          tracing::warn!(
            "恢复出口失败（第 {attempt} 次）：{}",
            e.message
          )
        }
        Err(_) => {}
      }
      tokio::time::sleep(Duration::from_secs(10)).await;
    }
  });
}

/// 设置出口。配置没变时什么都不做。
pub async fn apply(
  data_dir: PathBuf,
  core_url: &str,
  cfg: EgressConfig,
) -> Result<(), ApiError> {
  let same = RUNNING
    .lock()
    .map(|r| {
      r.as_ref().is_some_and(|(_, c, cancel)| {
        c == &cfg && !cancel.is_cancelled()
      })
    })
    .unwrap_or(false);
  if same {
    return Ok(());
  }
  stop();
  let path = data_dir.join(FILE);
  if cfg.serve.is_none() && cfg.route.is_none() {
    let _ = std::fs::remove_file(&path);
    return Ok(());
  }
  let core = Arc::new(Target::core(core_url));
  // 旧监听由后台任务释放，端口可能要稍等才能重新绑定。
  let mut attempt = 0;
  while let Err(e) = start(cfg.clone(), core.clone()) {
    attempt += 1;
    if attempt == 20 {
      return Err(e);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  write_private(
    &path,
    &serde_json::to_string(&cfg).unwrap_or_default(),
  )
}

fn write_private(path: &Path, text: &str) -> Result<(), ApiError> {
  crate::docker::write_private(path, text).map_err(|e| {
    ApiError::internal(format!("保存出口配置失败：{}", e.message))
  })
}

fn stop() {
  if let Ok(mut r) = RUNNING.lock()
    && let Some((_, _, cancel)) = r.take()
  {
    cancel.cancel();
  }
}

fn basic(token: &str) -> String {
  format!(
    "Basic {}",
    base64::engine::general_purpose::STANDARD
      .encode(format!("wharf:{token}"))
  )
}

#[derive(Clone)]
enum Mode {
  /// 提供出口：要口令，直连目标。
  Serve { expected: String },
  /// 本地分流：按规则经出口或直连。
  Route(Arc<EgressRoute>),
}

fn listen(addr: (&str, u16)) -> Result<TcpListener, ApiError> {
  let l = std::net::TcpListener::bind(addr).map_err(|e| {
    ApiError::invalid(format!(
      "出口不能监听 {}:{}：{e}",
      addr.0, addr.1
    ))
  })?;
  l.set_nonblocking(true)
    .map_err(|e| ApiError::internal(e.to_string()))?;
  TcpListener::from_std(l)
    .map_err(|e| ApiError::internal(e.to_string()))
}

fn start(
  cfg: EgressConfig,
  core: Arc<Option<Target>>,
) -> Result<(), ApiError> {
  // 先把要监听的都绑上，有一个失败就都不起。
  let mut listeners = Vec::new();
  if let Some(s) = &cfg.serve {
    listeners.push((
      listen((s.bind.as_str(), SERVE_PORT))?,
      Mode::Serve {
        expected: basic(&s.token),
      },
    ));
    tracing::info!("出口代理监听 {}:{SERVE_PORT}", s.bind);
  }
  if let Some(r) = &cfg.route {
    listeners.push((
      listen(("0.0.0.0", LOCAL_PORT))?,
      Mode::Route(Arc::new(r.clone())),
    ));
    tracing::info!("本地分流代理监听 {LOCAL_PORT}，出口 {}", r.exit);
  }
  crate::network_subnets::refresh_bridge_cidrs_from_ifaces();
  let cancel = CancellationToken::new();
  let epoch = NEXT_GEN.fetch_add(1, Ordering::Relaxed);
  for (listener, mode) in listeners {
    let stop = cancel.clone();
    let core = core.clone();
    let permits = Arc::new(Semaphore::new(MAX_CONNS));
    tokio::spawn(async move {
      loop {
        let accepted = tokio::select! {
          a = listener.accept() => a,
          _ = stop.cancelled() => break,
        };
        let Ok((conn, peer)) = accepted else { continue };
        if matches!(mode, Mode::Route(_)) && !local_peer(peer) {
          continue;
        }
        let Ok(permit) = permits.clone().try_acquire_owned() else {
          continue;
        };
        let mode = mode.clone();
        let stop = stop.clone();
        let core = core.clone();
        tokio::spawn(async move {
          let _permit = permit;
          tokio::select! {
            r = handle(conn, &mode, core.as_ref().as_ref(), Policy::PublicOnly) => {
              if let Err(e) = r {
                tracing::debug!("出口连接结束：{e}");
              }
            }
            _ = stop.cancelled() => {}
          }
        });
      }
      if !stop.is_cancelled() {
        stop.cancel();
        if let Ok(mut r) = RUNNING.lock()
          && r.as_ref().is_some_and(|(g, _, _)| *g == epoch)
        {
          *r = None;
        }
      }
    });
  }
  if let Ok(mut r) = RUNNING.lock() {
    *r = Some((epoch, cfg, cancel));
  }
  Ok(())
}

pub(crate) fn workload_ready() -> bool {
  RUNNING.lock().is_ok_and(|state| {
    state.as_ref().is_some_and(|(_, cfg, cancel)| {
      cfg.route.is_some() && !cancel.is_cancelled()
    })
  })
}

pub(crate) fn runtime_state() -> EgressRuntimeState {
  let Ok(state) = RUNNING.lock() else {
    return EgressRuntimeState::default();
  };
  let Some((_, cfg, cancel)) = state.as_ref() else {
    return EgressRuntimeState::default();
  };
  if cancel.is_cancelled() {
    return EgressRuntimeState::default();
  }
  let serve_bind = cfg.serve.as_ref().map(|s| s.bind.clone());
  let (exits, all, domains, strict) = match &cfg.route {
    Some(r) => {
      let mut exits = Vec::with_capacity(1 + r.alternates.len());
      exits.push(r.exit.clone());
      exits.extend(r.alternates.iter().map(|a| a.exit.clone()));
      (exits, r.all, r.domains.clone(), r.strict)
    }
    None => (vec![], false, vec![], false),
  };
  EgressRuntimeState {
    serve_bind,
    exits,
    all,
    domains,
    strict,
  }
}

/// 本地分流只接受本机和动态发现的 Docker 网桥网段（未发现时兜底 172.16.0.0/12）。
pub(crate) fn local_peer(peer: SocketAddr) -> bool {
  let ip = match peer.ip() {
    IpAddr::V6(v6) => {
      if let Some(v4) = v6.to_ipv4_mapped() {
        IpAddr::V4(v4)
      } else {
        IpAddr::V6(v6)
      }
    }
    v4 => v4,
  };
  if ip.is_loopback() {
    return true;
  }
  if let Some(matched) =
    crate::network_subnets::is_docker_bridge_ip(ip)
  {
    return matched;
  }
  match ip {
    IpAddr::V4(v4) => {
      let o = v4.octets();
      o[0] == 172 && (16..32).contains(&o[1])
    }
    IpAddr::V6(_) => false,
  }
}

#[cfg(test)]
fn local_peer_with_cidrs(
  peer: SocketAddr,
  cidrs: &[crate::network_subnets::IpCidr],
) -> bool {
  let ip = match peer.ip() {
    IpAddr::V6(v6) => {
      v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
    }
    v4 => v4,
  };
  ip.is_loopback() || cidrs.iter().any(|c| c.contains(ip))
}

async fn handle(
  mut client: TcpStream,
  mode: &Mode,
  core: Option<&Target>,
  policy: Policy,
) -> std::io::Result<()> {
  let started = Instant::now();
  let mode_name = match mode {
    Mode::Serve { .. } => "serve",
    Mode::Route(_) => "route",
  };
  let head =
    tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut client))
      .await
      .map_err(|_| std::io::Error::other("读请求头超时"))??;
  let Some(req) = parse(&head.text) else {
    return reply(&mut client, "400 Bad Request").await;
  };
  let target = req.target.authority();
  let make_entry = |path: &str,
                    ok: bool,
                    status: Option<u16>,
                    error: Option<String>,
                    bytes_tx: u64,
                    bytes_rx: u64| {
    EgressLogEntry {
      at_ms: chrono::Utc::now().timestamp_millis(),
      target: target.clone(),
      mode: mode_name.to_string(),
      path: path.to_string(),
      ok,
      status,
      error,
      duration_ms: started.elapsed().as_millis() as u64,
      bytes_tx,
      bytes_rx,
    }
  };
  if let Mode::Serve { expected } = mode
    && !same(req.auth.unwrap_or_default(), expected)
  {
    record_egress(make_entry(
      "auth_failed",
      false,
      Some(407),
      Some("代理认证失败".into()),
      0,
      0,
    ));
    return client.write_all(
      b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"wharf\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    ).await;
  }
  if req.target.blocked(core, policy) {
    record_egress(make_entry(
      "blocked",
      false,
      Some(403),
      Some("目标地址被禁止".into()),
      0,
      0,
    ));
    return reply(&mut client, "403 Forbidden").await;
  }
  let mut route_path = "direct";
  let mut tunneled = None;
  if let Mode::Route(route) = mode {
    let mut matched = false;
    let mut last_status = None;
    for exit in
      std::iter::once(route.as_ref()).chain(route.alternates.iter())
    {
      if !via_exit(&req.target.host, exit.all, &exit.domains) {
        continue;
      }
      matched = true;
      match through_exit(exit, &req.target, core, policy).await {
        Ok(Ok(stream)) => {
          route_path = "exit";
          tunneled = Some(stream);
          break;
        }
        Ok(Err(status)) if status == "403 Forbidden" => {
          record_egress(make_entry(
            "exit",
            false,
            Some(403),
            Some(status.clone()),
            0,
            0,
          ));
          return reply(&mut client, &status).await;
        }
        Ok(Err(status)) => last_status = Some(status),
        Err(_) => {}
      }
    }
    if matched && tunneled.is_none() {
      if route.strict || last_status.is_some() {
        let status =
          last_status.as_deref().unwrap_or("502 Bad Gateway");
        record_egress(make_entry(
          "exit",
          false,
          parse_status_code(status),
          Some(status.into()),
          0,
          0,
        ));
        return reply(&mut client, status).await;
      }
      route_path = "fallback";
    }
  }
  let (mut upstream, early) = match tunneled {
    Some(t) => t,
    None => {
      let addrs = match req.target.resolve(core, policy).await {
        Ok(addrs) => addrs,
        Err(status) => {
          record_egress(make_entry(
            route_path,
            false,
            parse_status_code(status),
            Some(status.into()),
            0,
            0,
          ));
          return reply(&mut client, status).await;
        }
      };
      match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect(addrs.as_slice()),
      )
      .await
      {
        Ok(Ok(s)) => (s, Vec::new()),
        _ => {
          record_egress(make_entry(
            route_path,
            false,
            Some(502),
            Some("连接目标失败".into()),
            0,
            0,
          ));
          return reply(&mut client, "502 Bad Gateway").await;
        }
      }
    }
  };
  let (to_upstream, to_client) = match req.forward {
    None => {
      let mut response =
        b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
      response.extend_from_slice(&early);
      (head.rest, response)
    }
    Some(first) => {
      let mut request = first.into_bytes();
      request.extend_from_slice(&head.rest);
      (request, early)
    }
  };
  let tx = AtomicU64::new(0);
  let rx = AtomicU64::new(0);
  let res = forward_counted(
    &mut client,
    &mut upstream,
    &to_upstream,
    &to_client,
    IDLE_TIMEOUT,
    Some(&tx),
    Some(&rx),
  )
  .await;
  record_egress(make_entry(
    route_path,
    res.is_ok(),
    res.is_ok().then_some(200),
    res.as_ref().err().map(|e| e.to_string()),
    tx.load(Ordering::Relaxed),
    rx.load(Ordering::Relaxed),
  ));
  res
}

#[cfg(test)]
async fn forward(
  client: impl AsyncRead + AsyncWrite + Unpin,
  upstream: impl AsyncRead + AsyncWrite + Unpin,
  to_upstream: &[u8],
  to_client: &[u8],
  idle_timeout: Duration,
) -> std::io::Result<()> {
  forward_counted(
    client,
    upstream,
    to_upstream,
    to_client,
    idle_timeout,
    None,
    None,
  )
  .await
}

async fn forward_counted(
  client: impl AsyncRead + AsyncWrite + Unpin,
  upstream: impl AsyncRead + AsyncWrite + Unpin,
  to_upstream: &[u8],
  to_client: &[u8],
  idle_timeout: Duration,
  tx: Option<&AtomicU64>,
  rx: Option<&AtomicU64>,
) -> std::io::Result<()> {
  let (client_read, client_write) = tokio::io::split(client);
  let (upstream_read, upstream_write) = tokio::io::split(upstream);
  let activity = Mutex::new(Instant::now());
  let transfer = async {
    tokio::try_join!(
      copy(
        to_upstream.chain(client_read),
        upstream_write,
        &activity,
        tx
      ),
      copy(
        to_client.chain(upstream_read),
        client_write,
        &activity,
        rx
      ),
    )?;
    Ok(())
  };
  let idle = async {
    loop {
      let deadline =
        *activity.lock().unwrap_or_else(|p| p.into_inner())
          + idle_timeout;
      tokio::time::sleep_until(deadline).await;
      if activity.lock().unwrap_or_else(|p| p.into_inner()).elapsed()
        >= idle_timeout
      {
        return Ok(());
      }
    }
  };
  tokio::select! {
    result = transfer => result,
    result = idle => result,
  }
}

async fn copy(
  mut read: impl AsyncRead + Unpin,
  mut write: impl AsyncWrite + Unpin,
  activity: &Mutex<Instant>,
  counter: Option<&AtomicU64>,
) -> std::io::Result<()> {
  let mut buf = [0; 8192];
  loop {
    let n = read.read(&mut buf).await?;
    if n == 0 {
      return write.shutdown().await;
    }
    *activity.lock().unwrap_or_else(|p| p.into_inner()) =
      Instant::now();
    let mut remaining = &buf[..n];
    while !remaining.is_empty() {
      let n = write.write(remaining).await?;
      if n == 0 {
        return Err(std::io::ErrorKind::WriteZero.into());
      }
      if let Some(c) = counter {
        c.fetch_add(n as u64, Ordering::Relaxed);
      }
      remaining = &remaining[n..];
      *activity.lock().unwrap_or_else(|p| p.into_inner()) =
        Instant::now();
    }
  }
}

/// 经出口打通到 `target` 的隧道。外层错误表示出口本身连不上（应改用直连），
/// 内层错误是出口返回的失败状态。
async fn through_exit(
  r: &EgressRoute,
  target: &Target,
  core: Option<&Target>,
  policy: Policy,
) -> std::io::Result<Result<(TcpStream, Vec<u8>), String>> {
  if let Some(upstream) =
    wharf_api_types::egress::upstream_url(&r.exit)
  {
    let addrs = match target.resolve(core, policy).await {
      Ok(addrs) => addrs,
      Err(status) => return Ok(Err(status.into())),
    };
    let mut last = std::io::Error::other("外部出口不可用");
    for addr in addrs {
      match tokio::time::timeout(
        EXIT_TIMEOUT,
        external(&upstream, addr, &r.token),
      )
      .await
      {
        Ok(Ok(stream)) => return Ok(Ok(stream)),
        Ok(Err(error)) => last = error,
        Err(_) => break,
      }
    }
    return Err(last);
  }
  let target = target.authority();
  let mut exit =
    tokio::time::timeout(EXIT_TIMEOUT, TcpStream::connect(&r.exit))
      .await
      .map_err(|_| std::io::Error::other("连接超时"))??;
  exit
    .write_all(
      format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {}\r\n\r\n",
        basic(&r.token)
      )
      .as_bytes(),
    )
    .await?;
  let head =
    tokio::time::timeout(CONNECT_TIMEOUT, read_head(&mut exit))
      .await
      .map_err(|_| std::io::Error::other("出口应答超时"))??;
  let status = head.text.lines().next().unwrap_or("").to_string();
  let code = status.split(' ').nth(1).unwrap_or("");
  Ok(match code {
    "200" => Ok((exit, head.rest)),
    "403" => Err("403 Forbidden".into()),
    "" => Err("502 Bad Gateway".into()),
    _ => Err(
      status
        .split_once(' ')
        .map_or("502 Bad Gateway".into(), |(_, s)| s.to_string()),
    ),
  })
}

async fn external(
  upstream: &reqwest::Url,
  target: SocketAddr,
  credentials: &str,
) -> std::io::Result<(TcpStream, Vec<u8>)> {
  let invalid = || std::io::Error::other("外部代理握手失败");
  let host = upstream
    .host_str()
    .ok_or_else(invalid)?
    .trim_matches(['[', ']']);
  let port = upstream.port_or_known_default().ok_or_else(invalid)?;
  let addrs = tokio::net::lookup_host((host, port))
    .await?
    .collect::<Vec<_>>();
  if addrs.is_empty()
    || addrs.iter().any(|a| {
      wharf_api_types::net_probe::blocked_host_target(a.ip())
    })
  {
    return Err(invalid());
  }
  let mut stream = TcpStream::connect(addrs.as_slice()).await?;
  if upstream.scheme() == "http" {
    let auth = if credentials.is_empty() {
      String::new()
    } else {
      let encoded =
        base64::engine::general_purpose::STANDARD.encode(credentials);
      format!("Proxy-Authorization: Basic {encoded}\r\n")
    };
    stream
      .write_all(
        format!(
          "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n"
        )
        .as_bytes(),
      )
      .await?;
    let head = read_head(&mut stream).await?;
    if head
      .text
      .lines()
      .next()
      .and_then(|line| line.split_whitespace().nth(1))
      != Some("200")
    {
      return Err(invalid());
    }
    return Ok((stream, head.rest));
  }
  let wanted = if credentials.is_empty() { 0 } else { 2 };
  stream.write_all(&[5, 1, wanted]).await?;
  let mut method = [0; 2];
  stream.read_exact(&mut method).await?;
  if method != [5, wanted] {
    return Err(invalid());
  }
  if wanted == 2 {
    let (user, password) =
      credentials.split_once(':').ok_or_else(invalid)?;
    let mut login =
      vec![1, u8::try_from(user.len()).map_err(|_| invalid())?];
    login.extend_from_slice(user.as_bytes());
    login.push(u8::try_from(password.len()).map_err(|_| invalid())?);
    login.extend_from_slice(password.as_bytes());
    stream.write_all(&login).await?;
    stream.read_exact(&mut method).await?;
    if method != [1, 0] {
      return Err(invalid());
    }
  }
  let mut request = vec![5, 1, 0];
  match target.ip() {
    std::net::IpAddr::V4(ip) => {
      request.push(1);
      request.extend(ip.octets());
    }
    std::net::IpAddr::V6(ip) => {
      request.push(4);
      request.extend(ip.octets());
    }
  }
  request.extend(target.port().to_be_bytes());
  stream.write_all(&request).await?;
  let mut reply = [0; 4];
  stream.read_exact(&mut reply).await?;
  let addr_len = match reply {
    [5, 0, 0, 1] => 4,
    [5, 0, 0, 4] => 16,
    [5, 0, 0, 3] => stream.read_u8().await? as usize,
    _ => return Err(invalid()),
  };
  stream.read_exact(&mut vec![0; addr_len + 2]).await?;
  Ok((stream, vec![]))
}

async fn reply(
  client: &mut TcpStream,
  status: &str,
) -> std::io::Result<()> {
  client
    .write_all(
      format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .as_bytes(),
    )
    .await
}

struct Head {
  text: String,
  /// 请求头之后已经读到的字节（请求体或 TLS 握手）。
  rest: Vec<u8>,
}

async fn read_head(c: &mut TcpStream) -> std::io::Result<Head> {
  let mut buf = Vec::new();
  let mut chunk = [0u8; 4096];
  loop {
    let n = c.read(&mut chunk).await?;
    if n == 0 {
      return Err(std::io::Error::other("连接提前关闭"));
    }
    buf.extend_from_slice(&chunk[..n]);
    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      if i + 4 > HEAD_LIMIT {
        return Err(std::io::Error::other("请求头太长"));
      }
      let rest = buf.split_off(i + 4);
      return Ok(Head {
        text: String::from_utf8_lossy(&buf).into_owned(),
        rest,
      });
    }
    if buf.len() > HEAD_LIMIT {
      return Err(std::io::Error::other("请求头太长"));
    }
  }
}

#[derive(Debug, PartialEq)]
struct Request<'a> {
  target: Target,
  auth: Option<&'a str>,
  /// 普通 HTTP：改写成相对路径后发给上游的请求头。CONNECT 时为 `None`。
  forward: Option<String>,
}

fn parse(head: &str) -> Option<Request<'_>> {
  let mut lines = head.split("\r\n");
  let first = lines.next()?;
  let mut parts = first.split(' ');
  let (method, uri, version) =
    (parts.next()?, parts.next()?, parts.next()?);
  if parts.next().is_some()
    || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    || !method.bytes().all(|b| b.is_ascii_alphabetic())
    || method.is_empty()
    || uri.bytes().any(|b| {
      b.is_ascii_control() || b.is_ascii_whitespace() || b == b'#'
    })
  {
    return None;
  }
  let mut headers = Vec::new();
  for line in lines.take_while(|l| !l.is_empty()) {
    let (key, value) = line.split_once(':')?;
    if key.is_empty()
      || !key.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
      })
      || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
    {
      return None;
    }
    headers.push((key, value.trim()));
  }
  let auth = headers
    .iter()
    .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
    .map(|(_, v)| *v);
  if method.eq_ignore_ascii_case("CONNECT") {
    return Some(Request {
      target: Target::parse(uri, None)?,
      auth,
      forward: None,
    });
  }
  let rest = uri.strip_prefix("http://")?;
  let end = rest.find(['/', '?']).unwrap_or(rest.len());
  let (authority, suffix) = rest.split_at(end);
  let target = Target::parse(authority, Some(80))?;
  let path = if suffix.starts_with('/') {
    suffix.to_owned()
  } else {
    format!("/{suffix}")
  };
  // 每个连接只转发一次，强制 `Connection: close`，不支持复用到别的主机。
  let mut out = format!("{method} {path} {version}\r\n");
  for (k, v) in &headers {
    let skip = [
      "host",
      "proxy-authorization",
      "proxy-connection",
      "connection",
    ]
    .iter()
    .any(|s| k.eq_ignore_ascii_case(s));
    if !skip {
      out.push_str(&format!("{k}: {v}\r\n"));
    }
  }
  out.push_str(&format!(
    "Host: {}\r\nConnection: close\r\n\r\n",
    target.http_host()
  ));
  Some(Request {
    target,
    auth,
    forward: Some(out),
  })
}

/// 比较口令，耗时和内容无关。
fn same(a: &str, b: &str) -> bool {
  a.len() == b.len()
    && a
      .bytes()
      .zip(b.bytes())
      .fold(0u8, |acc, (x, y)| acc | (x ^ y))
      == 0
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_connect_and_http() {
    let c = parse("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic abc\r\n\r\n").unwrap();
    assert_eq!(c.target.authority(), "api.example.com:443");
    assert_eq!(c.auth, Some("Basic abc"));
    assert!(c.forward.is_none());
    let h = parse("GET http://deb.example.org/dists/x HTTP/1.1\r\nHost: deb.example.org\r\nProxy-Authorization: Basic abc\r\nProxy-Connection: keep-alive\r\n\r\n").unwrap();
    assert_eq!(h.target.authority(), "deb.example.org:80");
    let f = h.forward.unwrap();
    assert!(f.starts_with("GET /dists/x HTTP/1.1\r\n"));
    assert!(!f.contains("Proxy-"));
    assert!(f.ends_with("Connection: close\r\n\r\n"));
    assert!(parse("GET /local HTTP/1.1\r\n\r\n").is_none());
  }

  #[tokio::test]
  async fn route_rejects_legacy_numeric_hosts_before_exit() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mode = Mode::Route(Arc::new(EgressRoute {
      alternates: vec![],
      strict: false,
      exit: exit.local_addr().unwrap().to_string(),
      token: String::new(),
      all: true,
      domains: vec![],
    }));
    for host in ["0177.0.0.1", "2130706433", "0x7f000001", "127.1"] {
      let mut client =
        TcpStream::connect(proxy.local_addr().unwrap())
          .await
          .unwrap();
      let (incoming, _) = proxy.accept().await.unwrap();
      client
        .write_all(
          format!("CONNECT {host}:80 HTTP/1.1\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
      tokio::select! {
        result = handle(incoming, &mode, None, Policy::PublicOnly) => result.unwrap(),
        _ = exit.accept() => panic!("非法地址被转发到出口"),
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("代理未结束"),
      }
      assert!(
        read_head(&mut client)
          .await
          .unwrap()
          .text
          .starts_with("HTTP/1.1 403 ")
      );
    }
  }

  #[test]
  fn http_host_omits_default_port() {
    for (authority, expected) in [
      ("example.test", "example.test"),
      ("example.test:80", "example.test"),
      ("example.test:8080", "example.test:8080"),
      ("[2001:db9::1]:80", "[2001:db9::1]"),
    ] {
      let request = format!(
        "GET http://{authority}/ HTTP/1.1\r\nHost: other.test\r\n\r\n"
      );
      let forwarded = parse(&request).unwrap().forward.unwrap();
      assert!(
        forwarded.contains(&format!("\r\nHost: {expected}\r\n"))
      );
    }
  }

  #[tokio::test]
  async fn forward_drains_both_directions_under_backpressure() {
    let (a, client) = tokio::io::duplex(8);
    let (upstream, b) = tokio::io::duplex(8);
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let first = [b'a'; 32];
    let second = [b'b'; 32];
    let transfer = async {
      let ((), (), (), (), ()) = tokio::try_join!(
        forward(
          client,
          upstream,
          &first,
          &second,
          Duration::from_secs(2)
        ),
        async {
          aw.write_all(b"left").await?;
          aw.shutdown().await
        },
        async {
          bw.write_all(b"right").await?;
          bw.shutdown().await
        },
        async {
          let mut got = Vec::new();
          ar.read_to_end(&mut got).await?;
          assert_eq!(got, [&second[..], b"right"].concat());
          std::io::Result::Ok(())
        },
        async {
          let mut got = Vec::new();
          br.read_to_end(&mut got).await?;
          assert_eq!(got, [&first[..], b"left"].concat());
          std::io::Result::Ok(())
        },
      )?;
      std::io::Result::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(3), transfer)
      .await
      .unwrap()
      .unwrap();
  }

  #[tokio::test]
  async fn egress_blocks_loopback_metadata_private_mesh_and_core_url()
  {
    let core = Target::core("https://core.example.test").unwrap();
    for host in [
      "127.0.0.1:7700",
      "[::1]:7700",
      "[::ffff:127.0.0.1]:7700",
      "0.0.0.0:7700",
      "169.254.169.254:80",
      "100.100.100.200:80",
      "[fd00:ec2::254]:80",
      "10.0.0.1:80",
      "172.17.0.1:7700",
      "100.64.0.2:7700",
      "core.example.test:443",
      "localhost:7700",
    ] {
      let request = format!("CONNECT {host} HTTP/1.1\r\n\r\n");
      assert!(
        parse(&request)
          .unwrap()
          .target
          .blocked(Some(&core), Policy::PublicOnly)
      );
    }
    let private = std::net::Ipv4Addr::new(192, 168, 1, 2);
    assert!(
      Target::parse(&format!("{private}:7700"), None)
        .unwrap()
        .blocked(Some(&core), Policy::PublicOnly)
    );
    let req =
      parse("GET http://[2001:db9::1]/ HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(req.target.authority(), "[2001:db9::1]:80");
    assert!(!req.target.blocked(Some(&core), Policy::PublicOnly));
    assert!(
      parse("GET http://user@host.test/ HTTP/1.1\r\n\r\n").is_none()
    );
    assert!(
      parse("CONNECT host.test\n:80 HTTP/1.1\r\n\r\n").is_none()
    );
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    let mut fixture = [0; 16];
    getrandom::fill(&mut fixture).unwrap();
    let fixture = hex::encode(fixture);
    let auth = basic(&fixture);
    let request = format!(
      "CONNECT {target} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    let route = EgressRoute {
      alternates: vec![],
      strict: false,
      exit: target.to_string(),
      token: fixture.clone(),
      all: true,
      domains: Vec::new(),
    };
    for mode in
      [Mode::Serve { expected: auth }, Mode::Route(Arc::new(route))]
    {
      let mut client =
        TcpStream::connect(proxy.local_addr().unwrap())
          .await
          .unwrap();
      client.write_all(request.as_bytes()).await.unwrap();
      let (conn, _) = proxy.accept().await.unwrap();
      tokio::time::timeout(
        Duration::from_secs(2),
        handle(conn, &mode, Some(&core), Policy::PublicOnly),
      )
      .await
      .unwrap()
      .unwrap();
      assert!(
        read_head(&mut client)
          .await
          .unwrap()
          .text
          .starts_with("HTTP/1.1 403 ")
      );
    }
    let exit_addr = upstream.local_addr().unwrap();
    let exit = async {
      let (mut conn, _) = upstream.accept().await.unwrap();
      assert!(
        read_head(&mut conn)
          .await
          .unwrap()
          .text
          .starts_with("CONNECT a.example.test:443 ")
      );
      reply(&mut conn, "403 Forbidden").await.unwrap();
    };
    let client = async {
      let mut client =
        TcpStream::connect(proxy.local_addr().unwrap())
          .await
          .unwrap();
      client
        .write_all(b"CONNECT a.example.test:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
      read_head(&mut client).await.unwrap()
    };
    let route = Mode::Route(Arc::new(EgressRoute {
      alternates: vec![],
      strict: false,
      exit: exit_addr.to_string(),
      token: fixture,
      all: true,
      domains: vec![],
    }));
    let server = async {
      let (conn, _) = proxy.accept().await.unwrap();
      handle(conn, &route, Some(&core), Policy::PublicOnly)
        .await
        .unwrap();
    };
    let (head, (), ()) =
      tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(client, exit, server)
      })
      .await
      .unwrap();
    assert!(head.text.starts_with("HTTP/1.1 403 "));
  }

  #[tokio::test]
  async fn tunnels_with_token_only() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    tokio::spawn(async move {
      while let Ok((mut c, _)) = upstream.accept().await {
        let _ = c.write_all(b"hi").await;
      }
    });
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = proxy.local_addr().unwrap();
    let mode = Mode::Serve {
      expected: basic("t0ken"),
    };
    tokio::spawn(async move {
      while let Ok((c, _)) = proxy.accept().await {
        let m = mode.clone();
        tokio::spawn(async move {
          handle(c, &m, None, Policy::AllowLoopbackForTest).await
        });
      }
    });
    let ask = |auth: &'static str| async move {
      let mut c = TcpStream::connect(addr).await.unwrap();
      let req = format!(
        "CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
      );
      c.write_all(req.as_bytes()).await.unwrap();
      let mut out = String::new();
      let _ = tokio::time::timeout(
        Duration::from_secs(2),
        c.read_to_string(&mut out),
      )
      .await;
      out
    };
    // base64("wharf:t0ken")
    let ok = ask("d2hhcmY6dDBrZW4=").await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.ends_with("hi"), "{ok}");
    let bad = ask("d2hhcmY6d3Jvbmc=").await;
    assert!(bad.starts_with("HTTP/1.1 407"), "{bad}");
  }

  #[tokio::test]
  async fn strict_egress_tries_alternate_and_never_dials_direct() {
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = direct.local_addr().unwrap();
    let authority = format!("[::ffff:127.0.0.1]:{}", target.port());
    let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable_addr = unavailable.local_addr().unwrap();
    drop(unavailable);
    let alternate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alternate_addr = alternate.local_addr().unwrap();
    let server = tokio::spawn(async move {
      let (mut stream, _) = alternate.accept().await.unwrap();
      let head = read_head(&mut stream).await.unwrap().text;
      assert!(
        head.starts_with(&format!("CONNECT {target} HTTP/1.1"))
      );
      stream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\nbackup")
        .await
        .unwrap();
    });
    let check = |alternates| {
      let authority = authority.clone();
      async move {
        let ingress = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client =
          TcpStream::connect(ingress.local_addr().unwrap())
            .await
            .unwrap();
        let (conn, _) = ingress.accept().await.unwrap();
        let route = EgressRoute {
          exit: unavailable_addr.to_string(),
          token: String::new(),
          all: true,
          domains: vec![],
          alternates,
          strict: true,
        };
        let forward = tokio::spawn(async move {
          handle(
            conn,
            &Mode::Route(Arc::new(route)),
            None,
            Policy::AllowLoopbackForTest,
          )
          .await
          .unwrap();
        });
        client
          .write_all(
            format!("CONNECT {authority} HTTP/1.1\r\n\r\n")
              .as_bytes(),
          )
          .await
          .unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(
          Duration::from_secs(2),
          client.read_to_string(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        forward.await.unwrap();
        response
      }
    };
    let response = check(vec![EgressRoute {
      exit: format!("http://{alternate_addr}"),
      token: String::new(),
      all: true,
      domains: vec![],
      alternates: vec![],
      strict: false,
    }])
    .await;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(response.ends_with("backup"));
    server.await.unwrap();
    assert!(check(vec![]).await.starts_with("HTTP/1.1 502"));
    assert!(
      tokio::time::timeout(
        Duration::from_millis(30),
        direct.accept()
      )
      .await
      .is_err()
    );
  }

  #[tokio::test]
  async fn routes_through_exit() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::parse(
      &upstream.local_addr().unwrap().to_string(),
      None,
    )
    .unwrap();
    tokio::spawn(async move {
      while let Ok((mut c, _)) = upstream.accept().await {
        let _ = c.write_all(b"hi").await;
      }
    });
    let exit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exit_addr = exit.local_addr().unwrap().to_string();
    let mode = Mode::Serve {
      expected: basic("t0ken"),
    };
    tokio::spawn(async move {
      while let Ok((c, _)) = exit.accept().await {
        let m = mode.clone();
        tokio::spawn(async move {
          handle(c, &m, None, Policy::AllowLoopbackForTest).await
        });
      }
    });
    let route = |token: &str, exit: &str| EgressRoute {
      alternates: vec![],
      strict: false,
      exit: exit.into(),
      token: token.into(),
      all: true,
      domains: vec![],
    };
    let (mut s, _) = through_exit(
      &route("t0ken", &exit_addr),
      &target,
      None,
      Policy::AllowLoopbackForTest,
    )
    .await
    .unwrap()
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "hi");
    let denied = through_exit(
      &route("bad", &exit_addr),
      &target,
      None,
      Policy::AllowLoopbackForTest,
    )
    .await
    .unwrap();
    assert!(denied.unwrap_err().starts_with("407"));
    // 出口不在：外层错误，调用方改直连。
    assert!(
      through_exit(
        &route("t0ken", "127.0.0.1:1"),
        &target,
        None,
        Policy::AllowLoopbackForTest
      )
      .await
      .is_err()
    );
    assert_eq!(Target::parse("[::1]:443", None).unwrap().host, "::1");
    assert_eq!(
      Target::parse("github.com:443", None).unwrap().host,
      "github.com"
    );
    assert!(local_peer("172.17.0.2:1".parse().unwrap()));
    assert!(!local_peer("100.64.0.2:1".parse().unwrap()));
  }

  #[test]
  fn egress_ring_buffer_caps_at_200_and_summarizes_hosts() {
    let mut store = EgressLogStore::default();
    for i in 0..240u64 {
      let (target, path, ok, status) = match i % 4 {
        0 => ("api.github.com:443", "exit", true, Some(200)),
        1 => ("registry-1.docker.io:443", "direct", true, Some(200)),
        2 => ("api.github.com:443", "fallback", true, Some(200)),
        _ => ("bad.example.com:443", "exit", false, Some(502)),
      };
      store.record(EgressLogEntry {
        at_ms: 1_700_000_000_000 + i as i64,
        target: target.into(),
        mode: "route".into(),
        path: path.into(),
        ok,
        status,
        error: (!ok).then(|| "502 Bad Gateway".into()),
        duration_ms: 15,
        bytes_tx: 100,
        bytes_rx: 300,
      });
    }
    let all = store.query(500, None, false);
    assert_eq!(all.capacity, 200);
    assert_eq!(all.total_recorded, 240);
    assert_eq!(all.entries.len(), 200);
    assert_eq!(all.entries[0].at_ms, 1_700_000_000_239);
    assert_eq!(all.entries[199].at_ms, 1_700_000_000_040);

    let failed = store.query(200, Some("failed"), false);
    assert_eq!(failed.entries.len(), 50);
    assert!(failed.entries.iter().all(|e| !e.ok));

    let direct = store.query(200, Some("direct"), false);
    assert_eq!(direct.entries.len(), 50);
    assert!(direct.entries.iter().all(|e| e.path == "direct"));

    let via = store.query(200, Some("via"), false);
    assert_eq!(via.entries.len(), 150);
    assert!(
      via
        .entries
        .iter()
        .all(|e| matches!(e.path.as_str(), "exit" | "fallback"))
    );

    let top = store.query(10, None, true);
    assert!(top.entries.is_empty());
    assert_eq!(top.top_hosts.len(), 3);
    assert_eq!(top.top_hosts[0].host, "api.github.com");
    assert_eq!(top.top_hosts[0].requests, 120);
    assert_eq!(top.top_hosts[0].via_exit, 60);
    assert_eq!(top.top_hosts[0].fallback, 60);
    assert_eq!(top.top_hosts[0].bytes_tx, 12_000);
    assert_eq!(top.top_hosts[0].bytes_rx, 36_000);
    let bad = top
      .top_hosts
      .iter()
      .find(|h| h.host == "bad.example.com")
      .unwrap();
    assert_eq!(bad.failed, 60);
  }

  #[test]
  fn local_peer_accepts_dynamic_docker_bridge_subnet() {
    let cidrs = vec![
      crate::network_subnets::IpCidr::parse("10.200.0.0/16").unwrap(),
      crate::network_subnets::IpCidr::parse("fd00:200::/64").unwrap(),
    ];
    assert!(local_peer_with_cidrs(
      "10.200.1.9:1234".parse().unwrap(),
      &cidrs
    ));
    assert!(local_peer_with_cidrs(
      "[::ffff:10.200.1.9]:1234".parse().unwrap(),
      &cidrs
    ));
    assert!(local_peer_with_cidrs(
      "[fd00:200::42]:1234".parse().unwrap(),
      &cidrs
    ));
    assert!(local_peer_with_cidrs(
      "127.0.0.1:9".parse().unwrap(),
      &cidrs
    ));
    assert!(!local_peer_with_cidrs(
      "172.17.0.2:1".parse().unwrap(),
      &cidrs
    ));
    assert!(!local_peer_with_cidrs(
      "100.64.0.2:1".parse().unwrap(),
      &cidrs
    ));
  }
}
