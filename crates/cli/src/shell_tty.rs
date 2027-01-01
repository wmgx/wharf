use std::{
  io::{IsTerminal, Write},
  os::fd::{AsRawFd, OwnedFd},
  time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use tokio::{
  io::unix::AsyncFd,
  signal::unix::{self, SignalKind},
};
use tokio_tungstenite::tungstenite::{Error, Message};
use wharf_api_types::{ApiError, ErrorCode};

use crate::client::{CliError, CliResult, Client, seg};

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

pub(crate) fn host_browser(
  base: Option<String>,
  server: &str,
  json: bool,
) -> CliResult<()> {
  let base = match base {
    Some(value) => value,
    None => crate::client::Config::load_checked()?
      .primary_url()
      .map(str::to_owned)
      .ok_or_else(|| ApiError::invalid("请指定浏览器访问的 --url"))?,
  };
  let url = browser_url(&base, server)?;
  if json {
    crate::print::json(&serde_json::json!({"url":url.as_str()}));
  } else {
    println!("{url}");
    crate::device_login::try_open_browser(url.as_str());
  }
  Ok(())
}

pub(crate) fn is_tty() -> bool {
  std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

pub(crate) async fn host(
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
  match connect(c, &path).await {
    Ok(ws) => attach(ws).await,
    // 权限或开关不满足（包括旧控制面）时，仍可由人在页面上打开。
    Err(CliError::Api(e)) if e.code == ErrorCode::Forbidden => {
      eprintln!("{}\n改为在浏览器打开：", e.message);
      host_browser(base, server, false)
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
  fn open() -> std::io::Result<Self> {
    use std::os::fd::AsFd;
    let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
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
    return Err(ApiError::invalid("服务交互终端需要本机 TTY").into());
  }
  let (cols, rows) = size();
  let mut path = format!(
    "/api/services/{}/terminal?cols={cols}&rows={rows}",
    seg(name)
  );
  if let Some(component) = component {
    path.push_str(&format!("&service={}", seg(component)));
  }
  attach(connect(c, &path).await?).await
}

type Ws = tokio_tungstenite::WebSocketStream<
  tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

async fn connect(c: &Client, path: &str) -> CliResult<Ws> {
  let request = c.ws_request(path)?;
  let result = tokio::time::timeout(
    Duration::from_secs(20),
    tokio_tungstenite::connect_async(request),
  )
  .await
  .map_err(|_| ApiError::new(ErrorCode::Timeout, "连接终端超时"))?;
  match result {
    Ok((ws, _)) => Ok(ws),
    Err(Error::Http(resp)) => Err(
      rejected(
        resp.status().as_u16(),
        resp.body().as_deref().unwrap_or_default(),
      )
      .into(),
    ),
    Err(err) => {
      Err(ApiError::invalid(format!("连接终端失败：{err}")).into())
    }
  }
}

/// 握手被拒时响应体可能没有读全，解析不了就按状态码给出错误。
fn rejected(status: u16, body: &[u8]) -> ApiError {
  serde_json::from_slice(body).unwrap_or_else(|_| {
    let code = if status == 403 {
      ErrorCode::Forbidden
    } else {
      ErrorCode::InvalidInput
    };
    ApiError::new(
      code,
      format!("控制面拒绝打开终端（HTTP {status}）"),
    )
  })
}

async fn attach(mut ws: Ws) -> CliResult<()> {
  let terminal = Terminal::open().map_err(anyhow::Error::from)?;
  // SAFETY: Terminal 拥有稳定且保持打开的文件描述符。
  let input = unsafe { AsyncFd::register(terminal) }
    .map_err(anyhow::Error::from)?;
  let mut resized = unix::signal(SignalKind::window_change())
    .map_err(anyhow::Error::from)?;
  let mut bytes = [0u8; 8192];
  let mut started = false;
  loop {
    tokio::select! {
      ready = input.readable() => {
        let mut ready = ready.map_err(anyhow::Error::from)?;
        let got = ready.try_io(|fd| {
          let len = unsafe { libc::read(fd.get_ref().as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
          if len < 0 { Err(std::io::Error::last_os_error()) } else { Ok(len as usize) }
        });
        if let Ok(got) = got {
          let got = got.map_err(anyhow::Error::from)?;
          if got == 0 { break; }
          // 远端还没有输出时按 Ctrl-C，直接取消连接。
          if !started && bytes[..got].contains(&3) {
            return Err(CliError::Exit(130));
          }
          ws.send(Message::binary(bytes[..got].to_vec())).await.map_err(anyhow::Error::from)?;
        }
      }
      _ = resized.recv() => {
        let (cols, rows) = size();
        ws.send(Message::text(serde_json::json!({"cols":cols, "rows":rows}).to_string()))
          .await.map_err(anyhow::Error::from)?;
      }
      frame = ws.next() => match frame {
        Some(Ok(Message::Binary(bytes))) => {
          started = true;
          let mut stdout = std::io::stdout().lock();
          stdout.write_all(&bytes).and_then(|()| stdout.flush()).map_err(anyhow::Error::from)?;
        }
        Some(Ok(Message::Text(line))) => {
          if let Some(code) = exit_status(&line) {
            return if code == 0 { Ok(()) } else { Err(CliError::Exit(code)) };
          }
          return Err(ApiError::invalid(line.trim()).into());
        }
        None | Some(Ok(Message::Close(_))) => break,
        Some(Err(error)) => return Err(anyhow::Error::from(error).into()),
        _ => {}
      },
    }
  }
  Err(
    ApiError::invalid("终端已断开，再次执行同一条命令可以重新接入")
      .into(),
  )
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
