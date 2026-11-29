//! 容器终端：开一个伪终端，在里面跑 `docker exec -it <容器> sh`。
//! 输出原样（base64）作为进度推给控制面，输入和窗口大小经 `CoreMsg::Input` 送进来。
//! 每个容器一个会话：浏览器断开后会话留着，重新打开时补发最近的输出接着用；
//! 没人连着并且 30 分钟没有输入输出就挂断。可以同时开几个窗口看同一个会话。

use std::{
  collections::{HashMap, VecDeque},
  fs::File,
  io::{Read, Write},
  os::fd::{AsRawFd, FromRawFd, OwnedFd},
  process::Stdio,
  sync::{
    Arc, LazyLock,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{ServiceSession, TerminalInput, TerminalJob, TerminalSize},
};

use crate::{docker::Docker, exec::Ctx};

/// 先报出 shell 在容器里的进程号（exec 之后不变），再换成 bash，没有 bash 用 sh。
/// 杀掉 docker exec 客户端不会结束容器里的进程，关闭时要靠这个进程号去挂断它。
const SHELL: &str = "printf '\\033]777;wharf-pid;%s\\007' $$; command -v bash >/dev/null 2>&1 && exec bash || exec sh";
const PID_MARK: &[u8] = b"\x1b]777;wharf-pid;";
/// 进程号标记应该在最开头，攒这么多还没找到就不找了。
const PID_SCAN: usize = 4096;

/// 浏览器断开后会话保留这么久（与后台持续输出无关），超时挂断。
const IDLE: Duration = Duration::from_secs(30 * 60);
/// 空闲回收检查间隔。
const IDLE_CHECK: Duration = Duration::from_secs(30);
/// 独立 PTY 写入线程的输入队列上限，避免在 Tokio 线程里同步 write_all 卡死。
const INPUT_BACKLOG: usize = 64;
/// 重新连上时补发的最近输出。
const REPLAY: usize = 64 * 1024;

/// 一个容器一个会话：断开只是离开，重新打开接着用，和宿主机终端的 tmux 会话一样。
struct Session {
  project: String,
  service: Option<String>,
  container: String,
  created: i64,
  master: OwnedFd,
  input_tx: mpsc::Sender<Vec<u8>>,
  /// 最近的输出和订阅放在同一把锁里，补发和实时输出不会重复也不会漏。
  out: std::sync::Mutex<(VecDeque<u8>, broadcast::Sender<Vec<u8>>)>,
  /// 当前连接的观众数量。
  viewers: AtomicUsize,
  /// 最后一个观众离开的时间；有观众连接时为 None，输出泵不会刷新它。
  detached_at: std::sync::Mutex<Option<Instant>>,
  pid: watch::Receiver<Option<u32>>,
  exited: watch::Receiver<Option<i32>>,
  /// 通知持有 Child 的任务安全终止并回收子进程，避免对已回收 PID 发裸 SIGKILL。
  terminate: CancellationToken,
}

static SESSIONS: LazyLock<
  std::sync::Mutex<HashMap<String, Arc<Session>>>,
> = LazyLock::new(Default::default);

static SPAWN_LOCKS: LazyLock<
  std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
> = LazyLock::new(Default::default);

fn spawn_lock(container: &str) -> Arc<tokio::sync::Mutex<()>> {
  let mut locks =
    SPAWN_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
  locks.entry(container.to_string()).or_default().clone()
}

struct ViewerGuard(Arc<Session>);

impl ViewerGuard {
  fn enter(session: Arc<Session>) -> Self {
    let mut detached = session
      .detached_at
      .lock()
      .unwrap_or_else(|e| e.into_inner());
    session.viewers.fetch_add(1, Ordering::AcqRel);
    *detached = None;
    drop(detached);
    Self(session)
  }
}

impl Drop for ViewerGuard {
  fn drop(&mut self) {
    let mut detached =
      self.0.detached_at.lock().unwrap_or_else(|e| e.into_inner());
    if self.0.viewers.fetch_sub(1, Ordering::AcqRel) == 1 {
      *detached = Some(Instant::now());
    }
  }
}

async fn get_or_spawn<F>(
  container: &str,
  size: TerminalSize,
  make: F,
) -> Result<Arc<Session>, ApiError>
where
  F: FnOnce() -> Result<Arc<Session>, ApiError>,
{
  let lock = spawn_lock(container);
  let _guard = lock.lock().await;
  let existing = SESSIONS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(container)
    .filter(|s| s.exited.borrow().is_none())
    .cloned();
  match existing {
    Some(s) => {
      resize(&s.master, size);
      Ok(s)
    }
    None => {
      let s = make()?;
      SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(container.to_string(), s.clone());
      Ok(s)
    }
  }
}

/// 进程优雅停机时通知所有容器终端会话结束，并在短宽限内等待回收完成。
pub async fn shutdown_all() {
  let sessions: Vec<Arc<Session>> = SESSIONS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .values()
    .cloned()
    .collect();
  let mut exits = Vec::with_capacity(sessions.len());
  for session in sessions {
    session.terminate.cancel();
    exits.push(session.exited.clone());
  }
  let _ = tokio::time::timeout(Duration::from_secs(2), async {
    for mut rx in exits {
      let _ = rx.wait_for(|v| v.is_some()).await;
    }
  })
  .await;
}

/// 列出指定服务当前活跃的容器终端会话。
pub fn sessions(project: &str) -> Vec<ServiceSession> {
  let mut rows: Vec<ServiceSession> = SESSIONS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .values()
    .filter(|s| s.project == project && s.exited.borrow().is_none())
    .map(|s| {
      let attached = s.viewers.load(Ordering::Acquire) as u32;
      let idle_secs = if attached == 0 {
        s.detached_at
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .map(|at| at.elapsed().as_secs())
      } else {
        None
      };
      ServiceSession {
        container: s.container.clone(),
        service: s.service.clone(),
        attached,
        created: s.created,
        idle_secs,
      }
    })
    .collect();
  rows.sort_by(|a, b| a.container.cmp(&b.container));
  rows
}

/// 结束指定服务的容器终端会话（`target` 为空时结束全部；否则按容器名或组件名匹配）。
pub async fn kill_session(
  docker: &Docker,
  project: &str,
  target: Option<&str>,
) -> Result<usize, ApiError> {
  let matched: Vec<Arc<Session>> = SESSIONS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .values()
    .filter(|s| {
      s.project == project
        && s.exited.borrow().is_none()
        && target.is_none_or(|t| {
          s.container == t || s.service.as_deref() == Some(t)
        })
    })
    .cloned()
    .collect();
  if matched.is_empty() {
    if let Some(t) = target {
      return Err(ApiError::not_found(format!(
        "服务 {project} 没有活跃的终端会话 {t}"
      )));
    }
    return Ok(0);
  }
  let count = matched.len();
  let mut exits = Vec::with_capacity(count);
  for session in matched {
    let mut exited = session.exited.clone();
    let pid = *session.pid.borrow();
    if let Some(pid) = pid {
      hang_up(docker, &session.container, pid, &mut exited).await;
    }
    session.terminate.cancel();
    exits.push(exited);
  }
  let _ = tokio::time::timeout(Duration::from_secs(3), async {
    for mut rx in exits {
      let _ = rx.wait_for(|v| v.is_some()).await;
    }
  })
  .await;
  Ok(count)
}

pub async fn run(
  docker: &Docker,
  job: &TerminalJob,
  ctx: &Ctx,
  input: mpsc::Receiver<TerminalInput>,
) -> Result<Value, ApiError> {
  let state = docker.one_status(&job.project, ctx).await?;
  let container = state
    .containers
    .iter()
    .filter(|c| !c.foreign && c.state == "running")
    .find(|c| job.service.as_deref().is_none_or(|s| s == c.service))
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::NotFound,
        format!("{} 没有在运行的容器", job.project),
      )
    })?;
  let service = (!container.service.is_empty())
    .then_some(container.service.as_str());
  let session = get_or_spawn(&container.name, job.size, || {
    spawn(docker, &job.project, service, &container.name, job.size)
  })
  .await?;
  attach(session, ctx, input).await
}

async fn attach(
  session: Arc<Session>,
  ctx: &Ctx,
  mut input: mpsc::Receiver<TerminalInput>,
) -> Result<Value, ApiError> {
  let _viewer = ViewerGuard::enter(session.clone());
  let (replay, mut rx) = {
    let out = session.out.lock().unwrap_or_else(|e| e.into_inner());
    (
      out.0.iter().copied().collect::<Vec<u8>>(),
      out.1.subscribe(),
    )
  };
  if !replay.is_empty() {
    ctx.say(STANDARD.encode(&replay));
  }
  let mut exited = session.exited.clone();
  if let Some(code) = *exited.borrow() {
    while let Ok(chunk) = rx.try_recv() {
      ctx.say(STANDARD.encode(&chunk));
    }
    return Ok(Value::from(code));
  }
  let mut input_open = true;
  loop {
    tokio::select! {
      chunk = rx.recv() => match chunk {
        Ok(chunk) => ctx.say(STANDARD.encode(&chunk)),
        Err(broadcast::error::RecvError::Lagged(_)) => {}
        Err(broadcast::error::RecvError::Closed) => {}
      },
      _ = exited.changed() => {
        let code = (*exited.borrow()).unwrap_or(-1);
        // 把最后一点输出送完。
        while let Ok(chunk) = rx.try_recv() {
          ctx.say(STANDARD.encode(&chunk));
        }
        return Ok(Value::from(code));
      }
      msg = input.recv(), if input_open => match msg {
        Some(msg) => {
          if let Some(data) =
            msg.data.and_then(|d| STANDARD.decode(d).ok())
          {
            tokio::select! {
              res = session.input_tx.send(data) => {
                if res.is_err() {
                  return Err(ApiError::new(
                    ErrorCode::AgentFailed,
                    "终端写入通道已关闭",
                  ));
                }
              }
              _ = exited.changed() => {
                let code = (*exited.borrow()).unwrap_or(-1);
                while let Ok(chunk) = rx.try_recv() {
                  ctx.say(STANDARD.encode(&chunk));
                }
                return Ok(Value::from(code));
              }
              _ = ctx.cancel.cancelled() => {
                return Err(ApiError::new(
                  ErrorCode::Cancelled,
                  "终端已断开，会话保留 30 分钟",
                ));
              }
            }
          }
          if let Some(size) = msg.size {
            resize(&session.master, size);
          }
        }
        None => input_open = false,
      },
      _ = ctx.cancel.cancelled() => {
        // 只是离开：会话留着，空闲超时后再挂断。
        return Err(ApiError::new(
          ErrorCode::Cancelled,
          "终端已断开，会话保留 30 分钟",
        ));
      }
    }
  }
}

/// 在容器里开一个新 shell，起读输出、写输入、等退出、空闲挂断后台任务。
fn spawn(
  docker: &Docker,
  project: &str,
  service: Option<&str>,
  container: &str,
  size: TerminalSize,
) -> Result<Arc<Session>, ApiError> {
  let mut cmd = tokio::process::Command::new(&docker.bin);
  cmd
    .args(["exec", "-it", "-e", "TERM=xterm-256color"])
    .arg(container)
    .args(["sh", "-c", SHELL]);
  spawn_command(
    project,
    service,
    container,
    cmd,
    size,
    Some(docker.clone()),
    IDLE,
    IDLE_CHECK,
  )
}

#[allow(clippy::too_many_arguments)]
fn spawn_command(
  project: &str,
  service: Option<&str>,
  container: &str,
  mut cmd: tokio::process::Command,
  size: TerminalSize,
  docker: Option<Docker>,
  idle_limit: Duration,
  check_every: Duration,
) -> Result<Arc<Session>, ApiError> {
  let (master, slave) = open_pty(size)?;
  cmd
    .stdin(Stdio::from(slave.try_clone().map_err(io)?))
    .stdout(Stdio::from(slave.try_clone().map_err(io)?))
    .stderr(Stdio::from(slave))
    .kill_on_drop(true);
  // 新会话并把伪终端设为控制终端，docker exec 才认它是 tty。
  unsafe {
    cmd.pre_exec(|| {
      libc::setsid();
      libc::ioctl(0, libc::TIOCSCTTY as _, 0);
      Ok(())
    });
  }
  let mut child = cmd.spawn().map_err(io)?;
  // 子进程已经拿到了自己那份 slave，这里的都关掉，shell 退出时读端才会结束。
  drop(cmd);
  let (pid_tx, pid) = watch::channel(None::<u32>);
  let (exit_tx, exited) = watch::channel(None::<i32>);
  let (input_tx, mut input_rx) =
    mpsc::channel::<Vec<u8>>(INPUT_BACKLOG);
  let terminate = CancellationToken::new();
  let mut writer = File::from(master.try_clone().map_err(io)?);
  let session = Arc::new(Session {
    project: project.to_string(),
    service: service.map(str::to_string),
    container: container.to_string(),
    created: chrono::Utc::now().timestamp(),
    input_tx,
    out: std::sync::Mutex::new((
      VecDeque::new(),
      broadcast::channel(1024).0,
    )),
    viewers: AtomicUsize::new(0),
    detached_at: std::sync::Mutex::new(Some(Instant::now())),
    pid,
    exited,
    terminate: terminate.clone(),
    master: master.try_clone().map_err(io)?,
  });

  tokio::task::spawn_blocking(move || {
    while let Some(data) = input_rx.blocking_recv() {
      if writer.write_all(&data).is_err() {
        break;
      }
    }
  });

  let mut reader = File::from(master);
  let pump = session.clone();
  tokio::task::spawn_blocking(move || {
    let mut buf = [0u8; 8192];
    // 找到进程号之前先攒着，标记从输出里去掉。
    let mut head = Some(Vec::new());
    while let Ok(n) = reader.read(&mut buf) {
      if n == 0 {
        break;
      }
      let chunk = match head.take() {
        None => buf[..n].to_vec(),
        Some(mut pending) => {
          pending.extend_from_slice(&buf[..n]);
          match take_pid(&pending) {
            Some((pid, rest)) => {
              let _ = pid_tx.send(Some(pid));
              rest
            }
            None if pending.len() < PID_SCAN => {
              head = Some(pending);
              continue;
            }
            None => pending,
          }
        }
      };
      if chunk.is_empty() {
        continue;
      }
      let mut out =
        pump.out.lock().unwrap_or_else(|e| e.into_inner());
      out.0.extend(&chunk);
      let extra = out.0.len().saturating_sub(REPLAY);
      out.0.drain(..extra);
      let _ = out.1.send(chunk);
    }
  });

  let done = session.clone();
  let stop = terminate.clone();
  tokio::spawn(async move {
    let code = tokio::select! {
      status = child.wait() => {
        status.ok().and_then(|s| s.code()).unwrap_or(-1)
      }
      _ = stop.cancelled() => {
        if let Some(pid) = child.id() {
          // 子进程尚未被 wait 回收，且通过 setsid 成为独立进程组首领，按负 pgid 清理不会误杀复用 PID。
          unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
          }
        }
        let _ = child.kill().await;
        child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1)
      }
    };
    let _ = exit_tx.send(Some(code));
    let mut all = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    if all
      .get(&done.container)
      .is_some_and(|s| Arc::ptr_eq(s, &done))
    {
      all.remove(&done.container);
    }
  });

  let idle = session.clone();
  tokio::spawn(async move {
    let mut exited = idle.exited.clone();
    loop {
      tokio::select! {
        _ = exited.changed() => return,
        _ = idle.terminate.cancelled() => return,
        _ = tokio::time::sleep(check_every) => {}
      }
      if idle.exited.borrow().is_some() {
        return;
      }
      if should_reap(&idle, idle_limit) {
        let pid = *idle.pid.borrow();
        if let Some(pid) = pid
          && let Some(docker) = &docker
        {
          hang_up(docker, &idle.container, pid, &mut exited).await;
        }
        idle.terminate.cancel();
        return;
      }
    }
  });
  Ok(session)
}

fn should_reap(session: &Session, idle_limit: Duration) -> bool {
  session.viewers.load(Ordering::Acquire) == 0
    && session
      .detached_at
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .is_some_and(|at| at.elapsed() >= idle_limit)
}

/// 在输出开头找 `ESC ]777;wharf-pid;<pid> BEL`，返回进程号和去掉标记后的输出。
fn take_pid(out: &[u8]) -> Option<(u32, Vec<u8>)> {
  let start =
    out.windows(PID_MARK.len()).position(|w| w == PID_MARK)?;
  let digits = start + PID_MARK.len();
  let end = digits + out[digits..].iter().position(|&b| b == 0x07)?;
  let pid =
    std::str::from_utf8(&out[digits..end]).ok()?.parse().ok()?;
  let mut rest = out[..start].to_vec();
  rest.extend_from_slice(&out[end + 1..]);
  Some((pid, rest))
}

/// 挂断容器里的 shell：依次尝试 HUP → TERM → KILL，每级等待 2 秒确认退出。
async fn hang_up(
  docker: &Docker,
  container: &str,
  pid: u32,
  exited: &mut watch::Receiver<Option<i32>>,
) {
  let pid_str = pid.to_string();
  for sig in ["-HUP", "-TERM", "-KILL"] {
    if exited.borrow().is_some() {
      return;
    }
    let ctx = Ctx::detached();
    let _ = docker
      .cmd()
      .args(["exec", container, "kill", sig, &pid_str])
      .timeout(Duration::from_secs(5))
      .run(&ctx)
      .await;
    let _ = tokio::time::timeout(
      Duration::from_secs(2),
      exited.wait_for(|v| v.is_some()),
    )
    .await;
  }
}

pub(crate) fn open_pty(
  size: TerminalSize,
) -> Result<(OwnedFd, OwnedFd), ApiError> {
  let mut master = 0;
  let mut slave = 0;
  let ws = winsize(size);
  let rc = unsafe {
    libc::openpty(
      &mut master,
      &mut slave,
      std::ptr::null_mut(),
      std::ptr::null_mut(),
      &ws as *const _ as *mut _,
    )
  };
  if rc != 0 {
    return Err(io(std::io::Error::last_os_error()));
  }
  unsafe {
    Ok((OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)))
  }
}

pub(crate) fn resize(master: &OwnedFd, size: TerminalSize) {
  let ws = winsize(size);
  unsafe {
    libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
  }
}

fn winsize(size: TerminalSize) -> libc::winsize {
  libc::winsize {
    ws_row: size.rows.max(1),
    ws_col: size.cols.max(1),
    ws_xpixel: 0,
    ws_ypixel: 0,
  }
}

pub(crate) fn io(e: std::io::Error) -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, format!("终端：{e}"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn strips_pid_mark() {
    let out = b"\x1b]777;wharf-pid;42\x07/ # ";
    assert_eq!(take_pid(out), Some((42, b"/ # ".to_vec())));
    assert_eq!(take_pid(b"\x1b]777;wharf-pid;4"), None);
  }

  #[tokio::test]
  async fn continuous_output_session_still_expires_after_detach() {
    let name = format!("test-cont-{}", crate::build::random_suffix());
    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", "while :; do echo tick; sleep 0.03; done"]);
    let session = spawn_command(
      "test-proj",
      Some("web"),
      &name,
      cmd,
      TerminalSize { cols: 80, rows: 24 },
      None,
      Duration::from_millis(150),
      Duration::from_millis(30),
    )
    .unwrap();
    let mut exited = session.exited.clone();
    // 即使进程不停输出，没有观众连接时仍须按期回收。
    tokio::time::timeout(
      Duration::from_secs(3),
      exited.wait_for(|v| v.is_some()),
    )
    .await
    .unwrap()
    .unwrap();
  }

  #[tokio::test]
  async fn concurrent_get_or_spawn_creates_single_session() {
    let name = format!("test-race-{}", crate::build::random_suffix());
    let spawns = Arc::new(AtomicUsize::new(0));
    let make = |name: String, spawns: Arc<AtomicUsize>| async move {
      get_or_spawn(&name, TerminalSize { cols: 80, rows: 24 }, || {
        spawns.fetch_add(1, Ordering::SeqCst);
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "exec sleep 5"]);
        spawn_command(
          "test-proj",
          Some("web"),
          &name,
          cmd,
          TerminalSize { cols: 80, rows: 24 },
          None,
          Duration::from_secs(30),
          Duration::from_secs(5),
        )
      })
      .await
      .unwrap()
    };
    let (s1, s2) = tokio::join!(
      make(name.clone(), spawns.clone()),
      make(name.clone(), spawns.clone()),
    );
    assert!(Arc::ptr_eq(&s1, &s2));
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    s1.terminate.cancel();
    let mut exited = s1.exited.clone();
    let _ = tokio::time::timeout(
      Duration::from_secs(2),
      exited.wait_for(|v| v.is_some()),
    )
    .await;
  }

  #[tokio::test]
  async fn blocked_pty_write_still_respects_cancel() {
    let name = format!("test-blk-{}", crate::build::random_suffix());
    let mut cmd = tokio::process::Command::new("sh");
    // 不读取 stdin，让 PTY 缓冲被大量输入填满。
    cmd.args(["-c", "exec sleep 10"]);
    let session = spawn_command(
      "test-proj",
      Some("web"),
      &name,
      cmd,
      TerminalSize { cols: 80, rows: 24 },
      None,
      Duration::from_secs(30),
      Duration::from_secs(5),
    )
    .unwrap();
    let ctx = Ctx::detached();
    let (tx, rx) = mpsc::channel(256);
    let cancel = ctx.cancel.clone();
    let filler = tokio::spawn(async move {
      let chunk = STANDARD.encode(vec![b'x'; 4096]);
      for _ in 0..128 {
        if tx
          .send(TerminalInput {
            data: Some(chunk.clone()),
            size: None,
            credit: None,
          })
          .await
          .is_err()
        {
          break;
        }
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
      cancel.cancel();
    });
    let err = tokio::time::timeout(
      Duration::from_secs(2),
      attach(session.clone(), &ctx, rx),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);
    let _ = filler.await;
    session.terminate.cancel();
  }

  #[tokio::test]
  async fn terminate_after_natural_exit_is_noop() {
    let name = format!("test-exit-{}", crate::build::random_suffix());
    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", "exit 0"]);
    let session = spawn_command(
      "test-proj",
      Some("web"),
      &name,
      cmd,
      TerminalSize { cols: 80, rows: 24 },
      None,
      Duration::from_secs(30),
      Duration::from_secs(5),
    )
    .unwrap();
    let mut exited = session.exited.clone();
    let code = tokio::time::timeout(
      Duration::from_secs(2),
      exited.wait_for(|v| v.is_some()),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(*code, Some(0));
    session.terminate.cancel();
  }

  #[tokio::test]
  async fn service_sessions_list_and_kill_terminates_matching_session()
   {
    let (_dir, docker) = crate::docker::fake_docker("exit 0");
    let proj = format!("proj-{}", crate::build::random_suffix());
    let cname = format!("{proj}-web-1");
    let _session = get_or_spawn(
      &cname,
      TerminalSize { cols: 80, rows: 24 },
      || {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "exec sleep 10"]);
        spawn_command(
          &proj,
          Some("web"),
          &cname,
          cmd,
          TerminalSize { cols: 80, rows: 24 },
          None,
          Duration::from_secs(30),
          Duration::from_secs(5),
        )
      },
    )
    .await
    .unwrap();

    let rows = sessions(&proj);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].container, cname);
    assert_eq!(rows[0].service.as_deref(), Some("web"));
    assert_eq!(rows[0].attached, 0);
    assert!(rows[0].idle_secs.is_some());

    // 匹配不到目标返回 NotFound
    let err = kill_session(&docker, &proj, Some("missing"))
      .await
      .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    // 按组件名结束会话
    let killed =
      kill_session(&docker, &proj, Some("web")).await.unwrap();
    assert_eq!(killed, 1);
    assert!(sessions(&proj).is_empty());
  }
}
