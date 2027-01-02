mod panes;
mod picker;
mod predict;

use std::{
  collections::HashMap,
  fs,
  io::{self, IsTerminal},
  os::fd::{AsRawFd, OwnedFd},
  time::{Duration, SystemTime},
};

use futures_util::{SinkExt, StreamExt};
use tokio::{
  io::unix::AsyncFd,
  signal::unix::{self, SignalKind},
  time::{self, Instant},
};
use tokio_tungstenite::tungstenite::{
  Error, Message, error::ProtocolError,
  protocol::frame::coding::CloseCode,
};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{ServerView, Status},
};

use crate::client::{CliError, CliResult, Client, seg};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(clap::Args)]
pub struct Args {
  /// 服务器名、服务名或 2～6 个服务器名。留空可选服务器、会话和服务容器。
  names: Vec<String>,
  /// 接入指定的远端 tmux 会话，没有就新建。仅限单台服务器。
  #[arg(long, conflicts_with = "browser")]
  session: Option<String>,
  /// 临时指定服务器登录用户，已有的指定会话保留原用户。
  #[arg(long, conflicts_with_all = ["root", "browser"])]
  user: Option<String>,
  /// 临时以 root 登录，等同于 --user root。
  #[arg(long, conflicts_with = "browser")]
  root: bool,
  /// 在浏览器中打开单台服务器终端。
  #[arg(long)]
  browser: bool,
  /// 把键盘输入同步发送给所有分屏。
  #[arg(long)]
  sync: bool,
  /// 关闭本地预测回显。若程序在同一轮静默关闭回显，预测可能短暂显示密码。
  #[arg(long)]
  no_predict: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Choice {
  Servers(Vec<String>, Option<String>),
  Service(String, Option<String>),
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
  let picking = args.names.is_empty()
    && std::env::var_os("TERM").is_none_or(|term| term != "dumb");
  let multi = args.names.len() > 1;
  if args.names.len() > 6 || (args.sync && !multi && !picking) {
    return Err(
      ApiError::invalid("多机分屏和 --sync 需要 2～6 台服务器")
        .with_hint("请指定或勾选 2～6 台不同的在线服务器")
        .into(),
    );
  }
  if (multi || args.sync) && (args.session.is_some() || args.browser)
  {
    return Err(
      ApiError::invalid("多机分屏不支持 --session 或 --browser")
        .with_hint("请去掉这些选项，或只连接一台服务器")
        .into(),
    );
  }
  let user = if args.root {
    Some("root")
  } else {
    args.user.as_deref()
  };
  if let Some(user) = user {
    wharf_api_types::session::validate_user(user)?;
  }
  let c = Client::new(url.clone(), token.clone()).await?;
  let choice = if picking {
    with_signals(picker::pick(&c, &args)).await?
  } else {
    let status: Status = c
      .get_timeout("/api/status?brief=1", CONNECT_TIMEOUT)
      .await?;
    named(&status, args.names)?
  };
  let (names, session) = match choice {
    Choice::Service(name, component) => {
      if args.session.is_some() || args.browser || user.is_some() {
        return Err(
          ApiError::invalid(
            "服务终端不支持 --session、--user、--root 或 --browser",
          )
          .with_hint(format!("请运行 wharf service shell {name}"))
          .into(),
        );
      }
      return service_tty(
        &c,
        &name,
        component.as_deref(),
        !args.no_predict,
      )
      .await;
    }
    Choice::Servers(names, session) => {
      (names, session.or(args.session))
    }
  };
  if names.len() > 1 {
    return with_signals(panes::open(
      &names,
      args.sync,
      args.no_predict,
      user,
      c.base(),
      token.as_deref().unwrap_or_default(),
    ))
    .await;
  }
  let name = &names[0];
  if args.browser {
    return host_browser(url, name);
  }
  host(&c, url, name, session.as_deref(), user, !args.no_predict)
    .await
}

fn named(status: &Status, names: Vec<String>) -> CliResult<Choice> {
  if names.is_empty() {
    return Ok(Choice::Servers(
      vec![choose(&status.servers)?.into()],
      None,
    ));
  }
  for (i, name) in names.iter().enumerate() {
    if names[..i].contains(name) {
      return Err(
        ApiError::invalid(format!("重复的服务器名 {name}")).into(),
      );
    }
    if matches!(
      resolve(status, name, names.len() > 1)?,
      Target::Service
    ) {
      return Ok(Choice::Service(name.clone(), None));
    }
  }
  Ok(Choice::Servers(names, None))
}

type History = HashMap<String, SystemTime>;

// 每个目标一个空文件，修改时间即上次使用时间。分屏并发写入互不覆盖。
fn remember(key: &str) -> io::Result<()> {
  let dir = crate::view::cache_dir().join("shell");
  fs::create_dir_all(&dir)?;
  if !key.contains('/') && !matches!(key, "" | "." | "..") {
    tempfile::NamedTempFile::new_in(&dir)?.persist(dir.join(key))?;
  }
  Ok(())
}

fn service_key(name: &str, component: Option<&str>) -> String {
  format!("@{name}:{}", component.unwrap_or_default())
}

fn history() -> History {
  fs::read_dir(crate::view::cache_dir().join("shell"))
    .into_iter()
    .flatten()
    .filter_map(|entry| {
      let file = entry.ok()?;
      Some((
        file.file_name().into_string().ok()?,
        file.metadata().ok()?.modified().ok()?,
      ))
    })
    .collect()
}

// 只有 TERM=dumb 仍需按行输入。
fn choose(servers: &[ServerView]) -> CliResult<&str> {
  let history = history();
  let default = servers
    .iter()
    .filter(|s| s.online)
    .filter_map(|s| history.get(&s.name).map(|t| (t, s)))
    .max_by_key(|(t, _)| *t)
    .map(|(_, s)| s);
  for (i, s) in servers.iter().enumerate() {
    let state = if s.online { "在线" } else { "离线" };
    eprintln!("  {}. {}  {state}", i + 1, picker::clean(&s.name));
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
    eprint!("（回车连接 {}）", picker::clean(&s.name));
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
  let server = selected.ok_or_else(|| {
    ApiError::invalid("请选择列表中的在线服务器")
      .with_hint("输入在线服务器的序号或完整名字")
  })?;
  online(server)
}

fn online(server: &ServerView) -> CliResult<&str> {
  if !server.online {
    return Err(
      ApiError::new(
        ErrorCode::AgentOffline,
        format!("服务器 {} 已离线", picker::clean(&server.name)),
      )
      .with_hint("请改选在线服务器")
      .into(),
    );
  }
  Ok(&server.name)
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
    online(server)?;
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
    Some(candidate) => {
      format!("最接近的名字是 {}", picker::clean(candidate))
    }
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

pub(crate) fn is_tty() -> bool {
  std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

struct Host<'a> {
  client: &'a Client,
  server: &'a str,
  session: Option<&'a str>,
  user: Option<&'a str>,
  retry_until: Option<Instant>,
  delay: Duration,
}

impl<'a> Host<'a> {
  fn new(
    client: &'a Client,
    server: &'a str,
    session: Option<&'a str>,
    user: Option<&'a str>,
  ) -> Self {
    Self {
      client,
      server,
      session,
      user,
      retry_until: None,
      delay: Duration::from_secs(1),
    }
  }

  async fn connect(&self) -> Result<Ws, HandshakeError> {
    let (cols, rows) = size();
    let mut path = format!(
      "/api/servers/{}/terminal?cols={cols}&rows={rows}",
      seg(self.server)
    );
    if let Some(session) = self.session {
      path.push_str(&format!("&session={}", seg(session)));
    }
    if let Some(user) = self.user {
      path.push_str(&format!("&user={}", seg(user)));
    }
    connect(self.client, &path).await
  }
}

async fn host(
  c: &Client,
  base: Option<String>,
  server: &str,
  session: Option<&str>,
  user: Option<&str>,
  predict: bool,
) -> CliResult<()> {
  let host = Host::new(c, server, session, user);
  eprintln!("正在连接 {}，按 Ctrl-C 取消…", picker::clean(server));
  match with_signals(async { Ok(host.connect().await) }).await? {
    Ok(ws) => {
      let _ = remember(server);
      attach(ws, Some(host), predict).await
    }
    Err(HandshakeError::Http(403, e))
      if user.is_none() && session.is_none() =>
    {
      eprintln!("{}\n改为在浏览器打开：", e.message);
      host_browser(base, server)
    }
    Err(e) => Err(e.into()),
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
  service_tty(c, name, component, true).await
}

async fn service_tty(
  c: &Client,
  name: &str,
  component: Option<&str>,
  predict: bool,
) -> CliResult<()> {
  let (cols, rows) = size();
  let mut path = format!(
    "/api/services/{}/terminal?cols={cols}&rows={rows}",
    seg(name)
  );
  if let Some(component) = component {
    path.push_str(&format!("&service={}", seg(component)));
  }
  let ws =
    with_signals(async { Ok(connect(c, &path).await) }).await??;
  let _ = remember(&service_key(name, component));
  attach(ws, None, predict).await
}

type Ws = tokio_tungstenite::WebSocketStream<
  tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

enum HandshakeError {
  Http(u16, ApiError),
  Network(ApiError),
  Other(CliError),
}

impl HandshakeError {
  fn retryable(&self) -> bool {
    match self {
      Self::Network(_) => true,
      Self::Http(status, e) => {
        matches!(*status, 408 | 429 | 500..=599)
          || matches!(
            e.code,
            ErrorCode::AgentOffline | ErrorCode::Busy
          )
      }
      Self::Other(_) => false,
    }
  }
}

impl From<HandshakeError> for CliError {
  fn from(error: HandshakeError) -> Self {
    match error {
      HandshakeError::Http(_, e) | HandshakeError::Network(e) => {
        e.into()
      }
      HandshakeError::Other(e) => e,
    }
  }
}

async fn connect(
  c: &Client,
  path: &str,
) -> Result<Ws, HandshakeError> {
  let request = c.ws_request(path).map_err(HandshakeError::Other)?;
  match time::timeout(
    CONNECT_TIMEOUT,
    tokio_tungstenite::connect_async(request),
  )
  .await
  {
    Ok(Ok((ws, _))) => Ok(ws),
    Ok(Err(Error::Http(resp))) => {
      let status = resp.status().as_u16();
      Err(HandshakeError::Http(
        status,
        rejected(status, resp.body().as_deref().unwrap_or_default()),
      ))
    }
    Err(_) => Err(HandshakeError::Network(
      ApiError::new(ErrorCode::Timeout, "连接终端超时")
        .with_hint("请检查本机网络和控制面是否可用，再重新连接"),
    )),
    // 加密通道连不上控制面时会关闭本机 TCP 连接，可能只读到 EOF。
    Ok(Err(
      err @ (Error::Io(_)
      | Error::ConnectionClosed
      | Error::Tls(_)
      | Error::Protocol(
        ProtocolError::HandshakeIncomplete
        | ProtocolError::ResetWithoutClosingHandshake,
      )),
    )) => Err(HandshakeError::Network(c.connection_error(err))),
    Ok(Err(err)) => Err(HandshakeError::Other(
      ApiError::invalid(format!("连接终端失败：{err}"))
        .with_hint("请检查控制面地址和 WebSocket 配置")
        .into(),
    )),
  }
}

/// 握手被拒时响应体可能没有读全，解析不了就按状态码给出错误。
fn rejected(status: u16, body: &[u8]) -> ApiError {
  let mut error = serde_json::from_slice(body).unwrap_or_else(|_| {
    let code = match status {
      401 => ErrorCode::Unauthorized,
      403 => ErrorCode::Forbidden,
      404 => ErrorCode::NotFound,
      409 => ErrorCode::Conflict,
      _ => ErrorCode::InvalidInput,
    };
    ApiError::new(
      code,
      format!("控制面拒绝打开终端（HTTP {status}）"),
    )
  });
  if error.hint.is_none() {
    error.hint = Some("请检查控制面地址、登录权限和终端设置".into());
  }
  error
}

async fn attach(
  mut ws: Ws,
  mut host: Option<Host<'_>>,
  predict: bool,
) -> CliResult<()> {
  use std::os::fd::AsFd;
  let terminal = std::io::stdin()
    .as_fd()
    .try_clone_to_owned()
    .and_then(Terminal::open)
    .map_err(anyhow::Error::from)?;
  // SAFETY: Terminal 拥有稳定且保持打开的文件描述符。
  let input = unsafe { AsyncFd::register(terminal) }
    .map_err(anyhow::Error::from)?;
  loop {
    let mut model = predict::Predict::default();
    if predict {
      model.resize(size());
    }
    let result =
      with_signals(pump(ws, &input, host.as_mut(), &mut model)).await;
    // 信号、错误和重连都先撤销，再允许断线提示写入终端。
    write_prediction(&input, &mut model, None).await;
    match result? {
      Some(0) => return Ok(()),
      Some(code) => return Err(CliError::Exit(code)),
      None => {}
    }
    let Some(host) = host.as_mut() else {
      return Err(disconnected());
    };
    ws = with_signals(reconnect(host, &input)).await?;
  }
}

async fn with_signals<T>(
  session: impl Future<Output = CliResult<T>>,
) -> CliResult<T> {
  let mut interrupt = unix::signal(SignalKind::interrupt())
    .map_err(anyhow::Error::from)?;
  let mut terminate = unix::signal(SignalKind::terminate())
    .map_err(anyhow::Error::from)?;
  let mut hangup = unix::signal(SignalKind::hangup())
    .map_err(anyhow::Error::from)?;
  let mut quit =
    unix::signal(SignalKind::quit()).map_err(anyhow::Error::from)?;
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

// 标准输入和输出通常是同一个终端，非阻塞标志也共用。输出写满时要等终端可写。
async fn write_output(
  input: &AsyncFd<Terminal>,
  out: std::os::fd::RawFd,
  mut bytes: &[u8],
) -> CliResult<()> {
  while !bytes.is_empty() {
    let result = input
      .async_io(tokio::io::Interest::WRITABLE, |_| {
        let len = unsafe {
          libc::write(out, bytes.as_ptr().cast(), bytes.len())
        };
        if len < 0 {
          Err(std::io::Error::last_os_error())
        } else {
          Ok(len as usize)
        }
      })
      .await;
    match result {
      Ok(0) => return Err(disconnected()),
      Ok(n) => bytes = &bytes[n..],
      Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
      Err(e) => return Err(anyhow::Error::from(e).into()),
    }
  }
  Ok(())
}

// 本地绘制失败只停用预测，远端数据的写入错误仍按原路径处理。
async fn write_prediction(
  input: &AsyncFd<Terminal>,
  model: &mut predict::Predict,
  typed: Option<(&[u8], Instant)>,
) {
  let out = match typed {
    Some((keys, sent)) => model.update(keys, &[], sent),
    None => model.clear().into(),
  };
  if write_output(input, libc::STDOUT_FILENO, &out)
    .await
    .is_err()
  {
    *model = predict::Predict::default();
  }
}

fn resize((cols, rows): (u16, u16)) -> Message {
  Message::text(
    serde_json::json!({"cols":cols, "rows":rows}).to_string(),
  )
}

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);

async fn discard_input(input: &AsyncFd<Terminal>) -> CliError {
  let mut bytes = [0u8; 8192];
  loop {
    match read_input(input, &mut bytes).await {
      Ok(got) if bytes[..got].contains(&3) => {
        return CliError::Exit(130);
      }
      Ok(_) => {}
      Err(e) => return e,
    }
  }
}

async fn restart_close(
  ws: &mut Ws,
  input: &AsyncFd<Terminal>,
  retry_until: Option<Instant>,
) -> CliResult<bool> {
  let until = Instant::now() + Duration::from_secs(2);
  let until = retry_until.map_or(until, |end| end.min(until));
  let wait = async {
    while let Some(Ok(frame)) = ws.next().await {
      if let Message::Close(close) = frame {
        return close.is_some_and(|f| f.code == CloseCode::Restart);
      }
    }
    false
  };
  tokio::select! {
    error = discard_input(input) => Err(error),
    restart = wait => Ok(restart),
    _ = time::sleep_until(until) => Ok(false),
  }
}

/// 返回 None 表示断线。终端退出、不可重试的错误和本机读写失败直接结束。
async fn pump(
  mut ws: Ws,
  input: &AsyncFd<Terminal>,
  mut host: Option<&mut Host<'_>>,
  model: &mut predict::Predict,
) -> CliResult<Option<i32>> {
  let is_host = host.is_some();
  let mut resized = unix::signal(SignalKind::window_change())
    .map_err(anyhow::Error::from)?;
  let mut bytes = [0u8; 8192];
  let mut started = false;
  let mut ping = time::interval_at(Instant::now() + PING, PING);
  ping.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
  let mut idle = Instant::now() + IDLE;
  loop {
    let deadline = host
      .as_ref()
      .and_then(|h| h.retry_until)
      .map_or(idle, |end| end.min(idle));
    let expires = model.deadline();
    let mut typed = 0;
    let message = tokio::select! {
      got = read_input(input, &mut bytes) => {
        let got = got?;
        if !started && bytes[..got].contains(&3) {
          return Err(CliError::Exit(130));
        }
        typed = got;
        Message::binary(bytes[..got].to_vec())
      }
      _ = resized.recv() => {
        write_prediction(input, model, None).await;
        let dimensions = size();
        if model.active() {
          model.resize(dimensions);
        }
        resize(dimensions)
      }
      _ = time::sleep_until(expires.unwrap_or(idle)), if expires.is_some() => {
        if model.expire(Instant::now()) {
          write_prediction(input, model, None).await;
        }
        continue;
      }
      _ = ping.tick(), if is_host => Message::Ping(Default::default()),
      _ = time::sleep_until(deadline), if is_host => return Ok(None),
      frame = ws.next() => {
        idle = Instant::now() + IDLE;
        match frame {
          Some(Ok(Message::Binary(bytes))) => {
            if !started && !bytes.is_empty() {
              started = true;
              // 握手和心跳只说明连接还在，收到终端输出才算接回。
              if let Some(h) = host.as_mut() {
                h.retry_until = None;
                h.delay = Duration::from_secs(1);
              }
            }
            let out = model.update(&[], &bytes, Instant::now());
            write_output(input, libc::STDOUT_FILENO, &out).await?;
          }
          Some(Ok(Message::Text(line))) => {
            write_prediction(input, model, None).await;
            if let Some(code) = exit_status(&line) {
              return Ok(Some(code));
            }
            if let Some(h) = host.as_ref()
              && line.trim().starts_with("[终端出错")
              && restart_close(&mut ws, input, h.retry_until).await?
            {
              return Ok(None);
            }
            return Err(ApiError::invalid(line.trim()).into());
          }
          None | Some(Ok(Message::Close(_))) => return Ok(None),
          Some(Err(error)) if !is_host => return Err(anyhow::Error::from(error).into()),
          Some(Err(_)) => return Ok(None),
          _ => {}
        }
        continue;
      }
    };
    let sent = Instant::now();
    let until = sent + WRITE_TIMEOUT;
    let until = if is_host { until.min(deadline) } else { until };
    match time::timeout_at(until, ws.send(message)).await {
      Ok(Ok(())) => {
        // 先发送原始帧，不让当前按键等待本地绘制。
        if typed != 0 {
          let keys = Some((&bytes[..typed], sent));
          write_prediction(input, model, keys).await;
        }
      }
      _ if is_host => return Ok(None),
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
  host: &mut Host<'_>,
  input: &AsyncFd<Terminal>,
) -> CliResult<Ws> {
  let until = *host
    .retry_until
    .get_or_insert_with(|| Instant::now() + Duration::from_secs(600));
  let retry = async {
    loop {
      let delay = host.delay;
      eprint!(
        "\r\x1b[2K终端断线，{} 秒后重连，按 Ctrl-C 退出",
        delay.as_secs()
      );
      time::sleep(delay).await;
      host.delay = (delay * 2).min(Duration::from_secs(15));
      eprint!("\r\x1b[2K正在重连，按 Ctrl-C 退出");
      let mut ws = match host.connect().await {
        Ok(ws) => ws,
        Err(e) if e.retryable() => continue,
        Err(e) => return Err(CliError::from(e)),
      };
      if matches!(
        time::timeout(WRITE_TIMEOUT, ws.send(resize(size()))).await,
        Ok(Ok(()))
      ) {
        return Ok(ws);
      }
    }
  };
  let result = tokio::select! {
    error = discard_input(input) => Err(error),
    result = retry => result,
    _ = time::sleep_until(until) => {
      Err(ApiError::new(ErrorCode::Timeout, "终端断线，重连 10 分钟仍未成功").into())
    }
  };
  eprint!("\r\x1b[2K");
  let ws = result?;
  // 握手结束时仍在内核缓冲区的按键也不能送到远端。
  check_os(unsafe {
    libc::tcflush(input.as_raw_fd(), libc::TCIFLUSH)
  })
  .map_err(anyhow::Error::from)?;
  Ok(ws)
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
  let conflict = rejected(409, b"");
  assert_eq!(conflict.code, ErrorCode::Conflict);
  assert!(!HandshakeError::Http(409, conflict).retryable());
  let busy = rejected(409, br#"{"code":"Busy","message":"busy"}"#);
  assert!(HandshakeError::Http(409, busy).retryable());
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
async fn large_output_waits_for_a_slow_terminal() {
  use std::{io::Read, os::fd::FromRawFd, ptr::null_mut};
  let (mut master, mut slave) = (-1, -1);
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
  let data: Vec<u8> = (0..256 * 1024).map(|i| i as u8).collect();
  let mut got = vec![0; data.len()];
  let reader = std::thread::spawn(move || {
    // 先让终端缓冲区写满。
    std::thread::sleep(Duration::from_millis(100));
    master.read_exact(&mut got).unwrap();
    got
  });
  time::timeout(
    Duration::from_secs(10),
    write_output(&input, input.as_raw_fd(), &data),
  )
  .await
  .unwrap()
  .unwrap();
  assert!(reader.join().unwrap() == data);
}

#[tokio::test]
async fn reconnect_discards_typing_and_sends_size_before_input() {
  use std::{io::Write, os::fd::FromRawFd, ptr::null_mut};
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
  use tokio_tungstenite::tungstenite::protocol::CloseFrame;
  const ERROR: &str = "[终端出错：连接断开]";
  let server = async {
    let accept = async || {
      let (tcp, _) = listener.accept().await.unwrap();
      tokio_tungstenite::accept_async(tcp).await.unwrap()
    };
    let mut ws = accept().await;
    assert_eq!(ws.next().await.unwrap().unwrap(), resize(size()));
    ws.send(Message::Pong(Default::default())).await.unwrap();
    ws.send(Message::text(ERROR)).await.unwrap();
    ws.close(Some(CloseFrame {
      code: CloseCode::Restart,
      reason: "".into(),
    }))
    .await
    .unwrap();

    let mut ws = accept().await;
    assert_eq!(ws.next().await.unwrap().unwrap(), resize(size()));
    assert_eq!(
      ws.next().await.unwrap().unwrap(),
      Message::binary(b"new".to_vec())
    );
    ws.send(Message::binary(b" ".to_vec())).await.unwrap();
    ws.send(Message::text("[已退出，退出码 0]")).await.unwrap();

    let mut ws = accept().await;
    ws.send(Message::text(ERROR)).await.unwrap();
    ws.close(Some(CloseFrame {
      code: CloseCode::Normal,
      reason: "".into(),
    }))
    .await
    .unwrap();
  };
  let client = async {
    let mut host = Host::new(&c, "s1", Some("test"), None);
    // 缩短退避，直接注入过期时间，避免测试真实等待。
    host.delay = Duration::from_nanos(1);
    let ws = reconnect(&mut host, &input).await.unwrap();
    let until = host.retry_until.unwrap();
    let mut model = predict::Predict::default();
    assert_eq!(
      pump(ws, &input, Some(&mut host), &mut model).await.unwrap(),
      None
    );
    master.write_all(b"old").unwrap();
    let ws = reconnect(&mut host, &input).await.unwrap();
    assert_eq!(host.retry_until, Some(until));
    assert_eq!(host.delay, Duration::from_nanos(4));
    master.write_all(b"new").unwrap();
    assert_eq!(
      pump(ws, &input, Some(&mut host), &mut model).await.unwrap(),
      Some(0)
    );
    assert!(host.retry_until.is_none());
    assert_eq!(host.delay, Duration::from_secs(1));

    let ws = host.connect().await.map_err(CliError::from).unwrap();
    assert!(
      matches!(pump(ws, &input, Some(&mut host), &mut model).await,
      Err(CliError::Api(e)) if e.message == ERROR)
    );

    host.retry_until = Some(Instant::now());
    host.delay = Duration::from_secs(15);
    assert!(matches!(reconnect(&mut host, &input).await,
      Err(CliError::Api(e)) if e.code == ErrorCode::Timeout));
  };
  time::timeout(Duration::from_secs(5), async {
    tokio::join!(server, client);
  })
  .await
  .unwrap();
}
