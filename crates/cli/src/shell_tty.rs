mod panes;

use std::{
  io::{IsTerminal, Write},
  os::fd::{AsRawFd, OwnedFd},
  time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use tokio::{
  io::unix::AsyncFd,
  signal::unix::{self, SignalKind},
  time::{self, Instant},
};
use tokio_tungstenite::tungstenite::{Error, Message};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{ServerView, Status},
};

use crate::client::{CliError, CliResult, Client, seg};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(clap::Args)]
pub struct Args {
  /// 一个服务器名或服务名，或 2～6 个不同的服务器名。
  names: Vec<String>,
  /// 接入指定的远端 tmux 会话，没有就新建。仅限单台服务器。
  #[arg(long, conflicts_with = "browser")]
  session: Option<String>,
  /// 在浏览器中打开单台服务器终端。
  #[arg(long)]
  browser: bool,
  /// 把键盘输入同步发送给所有分屏。
  #[arg(long)]
  sync: bool,
}

pub(crate) async fn run(
  args: Args,
  url: Option<String>,
  token: Option<String>,
  json: bool,
) -> CliResult<()> {
  if json || !is_tty() {
    return Err(
      ApiError::invalid("交互终端需要本机 TTY")
        .with_hint("请在终端里去掉 --json 运行 wharf shell")
        .into(),
    );
  }
  let multi = args.names.len() > 1;
  if args.names.len() > 6 || (args.sync && !multi) {
    return Err(
      ApiError::invalid("多机分屏和 --sync 需要 2～6 台服务器")
        .into(),
    );
  }
  if multi && (args.session.is_some() || args.browser) {
    return Err(
      ApiError::invalid("多机分屏不支持 --session 或 --browser")
        .into(),
    );
  }
  let c = Client::new(url.clone(), token.clone()).await?;
  let status: Status = c
    .get_timeout("/api/status?brief=1", CONNECT_TIMEOUT)
    .await?;
  if multi {
    for (i, name) in args.names.iter().enumerate() {
      if args.names[..i].contains(name) {
        return Err(
          ApiError::invalid(format!("重复的服务器名 {name}")).into(),
        );
      }
      resolve(&status, name, true)?;
    }
    return panes::open(
      &args.names,
      args.sync,
      c.base(),
      token.as_deref().unwrap_or_default(),
    )
    .await;
  }
  let name = match args.names.first() {
    Some(name) => name.as_str(),
    None => choose(&status.servers)?,
  };
  if matches!(resolve(&status, name, false)?, Target::Service) {
    if args.session.is_some() || args.browser {
      return Err(
        ApiError::invalid("服务终端不支持 --session 或 --browser")
          .with_hint(format!("请运行 wharf service shell {name}"))
          .into(),
      );
    }
    return service(&c, name, None, false).await;
  }
  if args.browser {
    return host_browser(url, name);
  }
  host(&c, url, name, args.session.as_deref()).await
}

fn remember(server: &str) -> std::io::Result<()> {
  let dir = crate::view::cache_dir();
  std::fs::create_dir_all(&dir)?;
  let mut file = tempfile::NamedTempFile::new_in(&dir)?;
  file.write_all(server.as_bytes())?;
  file.persist(dir.join("last-shell"))?;
  Ok(())
}

fn choose(servers: &[ServerView]) -> CliResult<&str> {
  let last = std::fs::read_to_string(
    crate::view::cache_dir().join("last-shell"),
  )
  .ok();
  let default = servers
    .iter()
    .find(|s| s.online && Some(s.name.as_str()) == last.as_deref());
  for (i, s) in servers.iter().enumerate() {
    let state = if s.online { "在线" } else { "离线" };
    eprintln!("  {}. {}  {state}", i + 1, s.name);
  }
  if !servers.iter().any(|s| s.online) {
    return Err(
      ApiError::new(ErrorCode::AgentOffline, "没有在线的服务器")
        .with_hint("请先用 wharf server list 检查服务器状态")
        .into(),
    );
  }
  eprint!("输入序号或服务器名");
  if let Some(s) = default {
    eprint!("（回车连接 {}）", s.name);
  }
  eprint!("：");
  let mut line = String::new();
  if std::io::stdin()
    .read_line(&mut line)
    .map_err(anyhow::Error::from)?
    == 0
  {
    return Err(CliError::Exit(130));
  }
  let text = line.trim();
  let selected = if text.is_empty() {
    default
  } else {
    text
      .parse::<usize>()
      .ok()
      .and_then(|i| i.checked_sub(1))
      .and_then(|i| servers.get(i))
      .or_else(|| servers.iter().find(|s| s.name == text))
  };
  selected.map(|s| s.name.as_str()).ok_or_else(|| {
    ApiError::invalid("请选择列表中的在线服务器")
      .with_hint("输入在线服务器的序号或完整名字")
      .into()
  })
}

enum Target {
  Server,
  Service,
}

/// 服务器优先。只在名字完全匹配时连接，拼写建议不参与选择。
fn resolve(
  status: &Status,
  name: &str,
  multi: bool,
) -> CliResult<Target> {
  let service = status.services.iter().any(|s| s.name == name);
  if let Some(server) = status.servers.iter().find(|s| s.name == name)
  {
    if service && !multi {
      eprintln!(
        "同名时优先连接服务器，进入服务请用 wharf service shell {name}"
      );
    }
    if !server.online {
      return Err(
        ApiError::new(
          ErrorCode::AgentOffline,
          format!("服务器 {name} 已离线"),
        )
        .with_hint("请改选在线服务器")
        .into(),
      );
    }
    return Ok(Target::Server);
  }
  if service {
    if multi {
      return Err(
        ApiError::invalid(format!(
          "{name} 是服务，多机分屏只接受服务器名"
        ))
        .into(),
      );
    }
    return Ok(Target::Service);
  }
  let closest = status
    .servers
    .iter()
    .map(|s| &s.name)
    .chain(status.services.iter().filter(|_| !multi).map(|s| &s.name))
    .min_by_key(|candidate| distance(name, candidate));
  let hint = match closest {
    Some(candidate) => format!("最接近的名字是 {candidate}"),
    None => "请用 wharf server list 查看服务器".into(),
  };
  Err(
    ApiError::not_found(format!("找不到 {name}"))
      .with_hint(hint)
      .into(),
  )
}

fn distance(name: &str, candidate: &str) -> usize {
  let mut row: Vec<_> = (0..=candidate.len()).collect();
  for a in name.bytes() {
    let mut diagonal = row[0];
    row[0] += 1;
    for (i, b) in candidate.bytes().enumerate() {
      let cost = (diagonal + usize::from(a != b))
        .min(1 + row[i].min(row[i + 1]));
      diagonal = std::mem::replace(&mut row[i + 1], cost);
    }
  }
  row[candidate.len()]
}

fn browser_url(base: &str, server: &str) -> CliResult<reqwest::Url> {
  let mut url =
    reqwest::Url::parse(base).map_err(anyhow::Error::from)?;
  if !matches!(url.scheme(), "http" | "https")
    || !url.username().is_empty()
    || url.password().is_some()
    || url.query().is_some()
    || url.fragment().is_some()
  {
    return Err(
      ApiError::invalid(
        "浏览器终端需要不带凭据的 HTTP(S) 控制面地址",
      )
      .into(),
    );
  }
  url
    .path_segments_mut()
    .map_err(|()| ApiError::invalid("控制面地址无效"))?
    .pop_if_empty()
    .push("servers")
    .push(server);
  url.query_pairs_mut().append_pair("tab", "terminal");
  Ok(url)
}

fn host_browser(base: Option<String>, server: &str) -> CliResult<()> {
  let base = match base {
    Some(value) => value,
    None => crate::client::Config::load_checked()?
      .primary_url()
      .map(str::to_owned)
      .ok_or_else(|| ApiError::invalid("请指定浏览器访问的 --url"))?,
  };
  let url = browser_url(&base, server)?;
  println!("{url}");
  crate::device_login::try_open_browser(url.as_str());
  Ok(())
}

fn is_tty() -> bool {
  std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

async fn host(
  c: &Client,
  base: Option<String>,
  server: &str,
  session: Option<&str>,
) -> CliResult<()> {
  let (cols, rows) = size();
  let mut path = format!(
    "/api/servers/{}/terminal?cols={cols}&rows={rows}",
    seg(server)
  );
  if let Some(session) = session {
    path.push_str(&format!("&session={}", seg(session)));
  }
  eprintln!("正在连接 {server}，按 Ctrl-C 取消…");
  match connect(c, &path, true).await {
    Ok(ws) => attach(ws, Some((c, &path, server))).await,
    // 只有首次握手被拒才回退到浏览器。
    Err(CliError::Api(e)) if e.code == ErrorCode::Forbidden => {
      eprintln!("{}\n改为在浏览器打开：", e.message);
      host_browser(base, server)
    }
    Err(e) => Err(e),
  }
}

struct Terminal {
  fd: OwnedFd,
  old: libc::termios,
  flags: libc::c_int,
}

fn check_os(result: libc::c_int) -> std::io::Result<()> {
  if result == -1 {
    return Err(std::io::Error::last_os_error());
  }
  Ok(())
}

impl Terminal {
  fn open(fd: OwnedFd) -> std::io::Result<Self> {
    let raw = fd.as_raw_fd();
    let mut old = std::mem::MaybeUninit::uninit();
    check_os(unsafe { libc::tcgetattr(raw, old.as_mut_ptr()) })?;
    let old = unsafe { old.assume_init() };
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    check_os(flags)?;
    let terminal = Self { fd, old, flags };
    let mut tty = old;
    // 终端退出后通过 Drop 恢复本地模式及文件状态。
    unsafe { libc::cfmakeraw(&mut tty) };
    check_os(unsafe { libc::tcsetattr(raw, libc::TCSANOW, &tty) })?;
    check_os(unsafe {
      libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK)
    })?;
    Ok(terminal)
  }
}

impl AsRawFd for Terminal {
  fn as_raw_fd(&self) -> std::os::fd::RawFd {
    self.fd.as_raw_fd()
  }
}

impl Drop for Terminal {
  fn drop(&mut self) {
    let fd = self.fd.as_raw_fd();
    unsafe {
      libc::tcsetattr(fd, libc::TCSANOW, &self.old);
      libc::fcntl(fd, libc::F_SETFL, self.flags);
    }
  }
}

fn size() -> (u16, u16) {
  let mut value: libc::winsize = unsafe { std::mem::zeroed() };
  if unsafe {
    libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut value)
  } == 0
    && value.ws_col > 0
    && value.ws_row > 0
  {
    return (value.ws_col, value.ws_row);
  }
  (100, 30)
}

fn exit_status(line: &str) -> Option<i32> {
  line
    .trim()
    .strip_prefix("[已退出，退出码 ")?
    .strip_suffix(']')?
    .parse::<i32>()
    .ok()
    .filter(|code| (0..=255).contains(code))
}

pub(crate) async fn service(
  c: &Client,
  name: &str,
  component: Option<&str>,
  json: bool,
) -> CliResult<()> {
  if json || !is_tty() {
    return Err(
      ApiError::invalid("服务交互终端需要本机 TTY")
        .with_hint("请在终端里去掉 --json 运行 wharf service shell")
        .into(),
    );
  }
  let (cols, rows) = size();
  let mut path = format!(
    "/api/services/{}/terminal?cols={cols}&rows={rows}",
    seg(name)
  );
  if let Some(component) = component {
    path.push_str(&format!("&service={}", seg(component)));
  }
  attach(connect(c, &path, false).await?, None).await
}

type Ws = tokio_tungstenite::WebSocketStream<
  tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

/// 仅宿主机把可重试的连接故障交给重连循环。拒绝重试以 HTTP 状态为准。
async fn connect(
  c: &Client,
  path: &str,
  host: bool,
) -> CliResult<Option<Ws>> {
  let request = c.ws_request(path)?;
  match time::timeout(
    CONNECT_TIMEOUT,
    tokio_tungstenite::connect_async(request),
  )
  .await
  {
    Ok(Ok((ws, _))) => Ok(Some(ws)),
    Ok(Err(Error::Http(resp))) => {
      let status = resp.status().as_u16();
      if host && !matches!(status, 401 | 403 | 404) {
        return Ok(None);
      }
      Err(
        rejected(status, resp.body().as_deref().unwrap_or_default())
          .into(),
      )
    }
    _ if host => Ok(None),
    Err(_) => {
      Err(ApiError::new(ErrorCode::Timeout, "连接终端超时").into())
    }
    Ok(Err(err)) => {
      Err(ApiError::invalid(format!("连接终端失败：{err}")).into())
    }
  }
}

/// 握手被拒时响应体可能没有读全，解析不了就按状态码给出错误。
fn rejected(status: u16, body: &[u8]) -> ApiError {
  serde_json::from_slice(body).unwrap_or_else(|_| {
    let code = match status {
      401 => ErrorCode::Unauthorized,
      403 => ErrorCode::Forbidden,
      404 => ErrorCode::NotFound,
      _ => ErrorCode::InvalidInput,
    };
    ApiError::new(
      code,
      format!("控制面拒绝打开终端（HTTP {status}）"),
    )
  })
}

async fn attach(
  mut ws: Option<Ws>,
  host: Option<(&Client, &str, &str)>,
) -> CliResult<()> {
  let mut interrupt = unix::signal(SignalKind::interrupt())
    .map_err(anyhow::Error::from)?;
  let mut terminate = unix::signal(SignalKind::terminate())
    .map_err(anyhow::Error::from)?;
  let mut hangup = unix::signal(SignalKind::hangup())
    .map_err(anyhow::Error::from)?;
  let mut quit =
    unix::signal(SignalKind::quit()).map_err(anyhow::Error::from)?;
  use std::os::fd::AsFd;
  let terminal = std::io::stdin()
    .as_fd()
    .try_clone_to_owned()
    .and_then(Terminal::open)
    .map_err(anyhow::Error::from)?;
  // SAFETY: Terminal 拥有稳定且保持打开的文件描述符。
  let input = unsafe { AsyncFd::register(terminal) }
    .map_err(anyhow::Error::from)?;
  let session = async {
    let mut first = true;
    loop {
      if let Some(socket) = ws.take() {
        if first && let Some((_, _, server)) = host {
          let _ = remember(server);
        }
        first = false;
        match pump(socket, &input, host.is_some()).await? {
          Some(0) => return Ok(()),
          Some(code) => return Err(CliError::Exit(code)),
          None => {}
        }
      }
      let Some((c, path, _)) = host else {
        return Err(disconnected());
      };
      ws = Some(reconnect(c, path, &input).await?);
    }
  };
  tokio::select! {
    result = session => result,
    _ = interrupt.recv() => Err(CliError::Exit(130)),
    _ = terminate.recv() => Err(CliError::Exit(143)),
    _ = hangup.recv() => Err(CliError::Exit(129)),
    _ = quit.recv() => Err(CliError::Exit(131)),
  }
}

fn disconnected() -> CliError {
  ApiError::invalid("终端已断开，再次执行同一条命令可以重新接入")
    .into()
}

async fn read_input(
  input: &AsyncFd<Terminal>,
  bytes: &mut [u8],
) -> CliResult<usize> {
  let n = input
    .async_io(tokio::io::Interest::READABLE, |fd| {
      let len = unsafe {
        libc::read(
          fd.as_raw_fd(),
          bytes.as_mut_ptr().cast(),
          bytes.len(),
        )
      };
      if len < 0 {
        Err(std::io::Error::last_os_error())
      } else {
        Ok(len as usize)
      }
    })
    .await
    .map_err(anyhow::Error::from)?;
  if n == 0 {
    return Err(disconnected());
  }
  Ok(n)
}

fn resize() -> Message {
  let (cols, rows) = size();
  Message::text(
    serde_json::json!({"cols":cols, "rows":rows}).to_string(),
  )
}

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);

/// 只有 WebSocket 断线返回 None。本地读写失败、远端退出和错误文本都直接结束。
async fn pump(
  mut ws: Ws,
  input: &AsyncFd<Terminal>,
  host: bool,
) -> CliResult<Option<i32>> {
  let mut resized = unix::signal(SignalKind::window_change())
    .map_err(anyhow::Error::from)?;
  let mut bytes = [0u8; 8192];
  let mut started = false;
  let mut ping = time::interval_at(Instant::now() + PING, PING);
  ping.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
  let mut deadline = Instant::now() + IDLE;
  loop {
    let message = tokio::select! {
      got = read_input(input, &mut bytes) => {
        let got = got?;
        if !started && bytes[..got].contains(&3) {
          return Err(CliError::Exit(130));
        }
        Message::binary(bytes[..got].to_vec())
      }
      _ = resized.recv() => resize(),
      _ = ping.tick(), if host => Message::Ping(Default::default()),
      _ = time::sleep_until(deadline), if host => return Ok(None),
      frame = ws.next() => {
        deadline = Instant::now() + IDLE;
        match frame {
          Some(Ok(Message::Binary(bytes))) => {
            started = true;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&bytes).and_then(|()| stdout.flush()).map_err(anyhow::Error::from)?;
          }
          Some(Ok(Message::Text(line))) => {
            return exit_status(&line).map(Some).ok_or_else(|| ApiError::invalid(line.trim()).into());
          }
          None | Some(Ok(Message::Close(_))) => return Ok(None),
          Some(Err(error)) if !host => return Err(anyhow::Error::from(error).into()),
          Some(Err(_)) => return Ok(None),
          _ => {}
        }
        continue;
      }
    };
    let until = Instant::now() + WRITE_TIMEOUT;
    let until = if host { until.min(deadline) } else { until };
    match time::timeout_at(until, ws.send(message)).await {
      Ok(Ok(())) => {}
      _ if host => return Ok(None),
      Ok(Err(error)) => {
        return Err(anyhow::Error::from(error).into());
      }
      Err(_) => {
        return Err(
          ApiError::new(ErrorCode::Timeout, "写入终端超时").into(),
        );
      }
    }
  }
}

async fn reconnect(
  c: &Client,
  path: &str,
  input: &AsyncFd<Terminal>,
) -> CliResult<Ws> {
  let retry = async {
    let mut delay = 1;
    loop {
      eprint!("\r\x1b[2K终端断线，{delay} 秒后重连，按 Ctrl-C 退出");
      time::sleep(Duration::from_secs(delay)).await;
      delay = (delay * 2).min(15);
      eprint!("\r\x1b[2K正在重连，按 Ctrl-C 退出");
      if let Some(mut ws) = connect(c, path, true).await?
        && matches!(
          time::timeout(WRITE_TIMEOUT, ws.send(resize())).await,
          Ok(Ok(()))
        )
      {
        return Ok(ws);
      }
    }
  };
  let mut bytes = [0u8; 8192];
  let discard = async {
    loop {
      let got = read_input(input, &mut bytes).await?;
      if bytes[..got].contains(&3) {
        return Err(CliError::Exit(130));
      }
    }
  };
  let result = tokio::select! {
    result = discard => result,
    result = retry => result,
    _ = time::sleep(Duration::from_secs(600)) => {
      Err(ApiError::new(ErrorCode::Timeout, "终端断线，重连 10 分钟仍未成功").into())
    }
  };
  eprint!("\r\x1b[2K");
  // 握手结束时仍在内核缓冲区的按键也不能送到远端。
  check_os(unsafe {
    libc::tcflush(input.as_raw_fd(), libc::TCIFLUSH)
  })
  .map_err(anyhow::Error::from)?;
  result
}

#[test]
fn shell_uses_browser_authorization_and_parses_terminal_status() {
  let url = browser_url("https://core.test/wharf", "s1/x").unwrap();
  assert_eq!(
    url.as_str(),
    "https://core.test/wharf/servers/s1%2Fx?tab=terminal"
  );
  assert!(
    browser_url("https://user:secret@core.test", "s1").is_err()
  );
  assert_eq!(exit_status("\r\n[已退出，退出码 7]\r\n"), Some(7));
  assert_eq!(exit_status("[终端出错]"), None);
  // 响应体读不全时，403 仍要能触发改用浏览器。
  assert_eq!(rejected(403, b"{\"code\":").code, ErrorCode::Forbidden);
}

#[test]
fn resolves_exact_names_before_suggesting_a_correction() {
  let mut status: Status = serde_json::from_value(serde_json::json!({
    "servers":[{"name":"app","online":true,"settings":{},"joined":true,"version":1}],
    "services":[{"name":"app","spec":{"server":"app","source":{"image":"nginx"}},
      "host_ports":{},"addresses":{},"version":1}],
    "gateways":[],"routes":[]
  })).unwrap();
  assert!(matches!(
    resolve(&status, "app", false),
    Ok(Target::Server)
  ));
  status.servers[0].name = "s1".into();
  assert!(matches!(
    resolve(&status, "app", false),
    Ok(Target::Service)
  ));
  let Err(CliError::Api(error)) = resolve(&status, "ap", false)
  else {
    panic!()
  };
  assert!(error.hint.unwrap().contains("app"));
}

#[tokio::test]
async fn reconnect_discards_typing_and_sends_size_before_input() {
  use std::{os::fd::FromRawFd, ptr::null_mut};
  let (mut master, mut slave) = (-1, -1);
  // 仅使用测试自己的伪终端和回环 WebSocket。
  unsafe {
    assert_eq!(
      libc::openpty(
        &mut master,
        &mut slave,
        null_mut(),
        null_mut(),
        null_mut()
      ),
      0
    );
  }
  let mut master = unsafe { std::fs::File::from_raw_fd(master) };
  let terminal =
    Terminal::open(unsafe { OwnedFd::from_raw_fd(slave) }).unwrap();
  let input = unsafe { AsyncFd::register(terminal) }.unwrap();
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let c = Client::test_endpoint(format!(
    "http://{}",
    listener.local_addr().unwrap()
  ));
  let server = async {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
    assert_eq!(ws.next().await.unwrap().unwrap(), resize());
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::binary(b"new".to_vec())
    );
    ws.send(Message::text("[已退出，退出码 0]")).await.unwrap();
  };
  let client = async {
    master.write_all(b"old").unwrap();
    let ws =
      reconnect(&c, "/terminal?session=s1", &input).await.unwrap();
    master.write_all(b"new").unwrap();
    assert_eq!(pump(ws, &input, true).await.unwrap(), Some(0));
  };
  time::timeout(Duration::from_secs(5), async {
    tokio::join!(server, client);
  })
  .await
  .unwrap();
}
