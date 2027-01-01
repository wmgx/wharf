//! 通过临时特权容器进入宿主机命名空间，提供终端和一次性命令执行。

use std::{
  fs::File,
  io::{Read, Write},
  path::Path,
  process::Stdio,
  sync::atomic::{AtomicU64, AtomicUsize, Ordering},
  time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  sync::{Mutex, mpsc},
};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    HostExecFailure, HostExecJob, HostExecOutcome, HostExecResult,
    HostLogin, HostSession, TerminalInput, TerminalSize,
  },
  session::{Action, validate_session, validate_user},
};

use crate::{
  docker::Docker,
  exec::Ctx,
  terminal::{io, open_pty, resize},
};

const FEATURE_LABEL: &str = "com.wharf.host-shell=1";
const SERVER_LABEL: &str = "com.wharf.host-shell.server";
const GENERATION_LABEL: &str = "com.wharf.host-shell.generation";
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const CLEANUP_STEP_TIMEOUT: Duration = Duration::from_secs(10);
const OUTPUT_LIMIT: usize = 64 * 1024;
const COMMAND_LIMIT: usize = 64 * 1024;
const TAIL_LIMIT: usize = 512;
const HOST_SHELL: &str = include_str!("host_shell.sh");
/// 每次都要起一个临时容器，磁盘忙的机器上要十几二十秒，留足余量。
const SESSION_CMD_TIMEOUT: u64 = 60;
const EXEC_WRAPPER: &str = "/bin/sh -c \"$1\"; code=$?; printf '\\n%s%d\\n' \"$2\" \"$code\" >&2; exit \"$code\"";

struct Prepared {
  image: String,
}

pub struct HostShell {
  docker: Docker,
  server: String,
  generation: String,
  /// 启动时检查一次；失败（例如开机时 docker 还很忙）就在下次使用时重查，不用重启 agent。
  prepared: Mutex<Result<Prepared, ApiError>>,
  next: AtomicU64,
}

impl HostShell {
  pub async fn prepare(docker: Docker, server: String) -> Self {
    let generation = random_id();
    let prepared = prepare(&docker, &server).await;
    if let Err(e) = &prepared {
      tracing::warn!("宿主机终端暂不可用：{e}");
    }
    Self {
      docker,
      server,
      generation,
      prepared: Mutex::new(prepared),
      next: AtomicU64::new(0),
    }
  }

  async fn image(&self) -> Result<String, ApiError> {
    let mut prepared = self.prepared.lock().await;
    if prepared.is_err() {
      *prepared = prepare(&self.docker, &self.server).await;
    }
    prepared
      .as_ref()
      .map(|p| p.image.clone())
      .map_err(Clone::clone)
  }

  fn name(&self) -> String {
    let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
    format!(
      "{}shell-{}-{id}",
      crate::helper::NAME_PREFIX,
      self.generation
    )
  }

  fn run_args(
    &self,
    name: &str,
    cwd: &str,
    tty: bool,
    image: &str,
  ) -> Vec<String> {
    let mut args = vec!["run", "--rm"];
    if tty {
      args.push("-it");
    }
    let mut args: Vec<String> =
      args.into_iter().map(str::to_string).collect();
    if tty {
      args.extend(["-e".into(), "TERM=xterm-256color".into()]);
    }
    args.extend([
      "--privileged".into(),
      "--pid=host".into(),
      "--net=host".into(),
      "--name".into(),
      name.into(),
      "--label".into(),
      "wharf.temp=1".into(),
      "--label".into(),
      crate::helper::LABEL.into(),
      "--label".into(),
      FEATURE_LABEL.into(),
      "--label".into(),
      format!("{SERVER_LABEL}={}", self.server),
      "--label".into(),
      format!("{GENERATION_LABEL}={}", self.generation),
      "-e".into(),
      "HOME=/root".into(),
      "-e".into(),
      "USER=root".into(),
      "-e".into(),
      "LOGNAME=root".into(),
      "-e".into(),
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
      "--entrypoint".into(),
      "nsenter".into(),
      image.into(),
      "-t".into(),
      "1".into(),
      "-m".into(),
      "-u".into(),
      "-i".into(),
      "-n".into(),
      "-p".into(),
      "--root".into(),
      format!("--wdns={cwd}"),
      "--".into(),
    ]);
    args
  }

  pub async fn terminal(
    &self,
    size: TerminalSize,
    login: HostLogin,
    ctx: &Ctx,
    mut input: mpsc::Receiver<TerminalInput>,
  ) -> Result<Value, ApiError> {
    validate_session(&login.session)?;
    validate_user(&login.user)?;
    wharf_api_types::validate_name("服务器", &self.server)?;
    let image = self.image().await?;
    let name = self.name();
    let (master, slave) = open_pty(size)?;
    let mut writer = File::from(master.try_clone().map_err(io)?);
    let mut reader = File::from(master.try_clone().map_err(io)?);
    let mut args = self.run_args(&name, "/", true, &image);
    args.extend([
      "/bin/sh".into(),
      "-c".into(),
      HOST_SHELL.into(),
      "wharf-host-shell".into(),
      login.session,
      login.user,
      self.server.clone(),
      if login.explicit { "attach" } else { "default" }.into(),
    ]);
    let mut cmd = tokio::process::Command::new(&self.docker.bin);
    cmd
      .args(args)
      .stdin(Stdio::from(slave.try_clone().map_err(io)?))
      .stdout(Stdio::from(slave.try_clone().map_err(io)?))
      .stderr(Stdio::from(slave))
      .kill_on_drop(true);
    unsafe {
      cmd.pre_exec(|| {
        libc::setsid();
        libc::ioctl(0, libc::TIOCSCTTY as _, 0);
        Ok(())
      });
    }
    let mut child = cmd.spawn().map_err(io)?;
    drop(cmd);

    let say = ctx.clone();
    let pump = tokio::task::spawn_blocking(move || {
      let mut buf = [0u8; 8192];
      while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
          break;
        }
        say.say(STANDARD.encode(&buf[..n]));
      }
    });

    let (pty_tx, mut pty_rx) = mpsc::channel::<Vec<u8>>(64);
    // 独立阻塞线程写 PTY，避免 Ctrl+S 或终端暂停读取导致异步循环卡死、无法响应取消并泄漏特权容器。
    let writer_task = tokio::task::spawn_blocking(move || {
      while let Some(data) = pty_rx.blocking_recv() {
        if writer.write_all(&data).is_err() {
          break;
        }
      }
    });

    let result = loop {
      tokio::select! {
        status = child.wait() => break status.map_err(io).map(exit_code),
        Some(msg) = input.recv() => {
          if let Some(size) = msg.size {
            resize(&master, size);
          }
          if let Some(data) = msg.data.and_then(|d| STANDARD.decode(d).ok())
            && !data.is_empty()
          {
            // 有界背压不丢粘贴字节，同时监听取消与子进程退出，避免 PTY 阻塞卡死。
            tokio::select! {
              sent = pty_tx.send(data) => {
                if sent.is_err() {
                  break Err(ApiError::new(ErrorCode::AgentFailed, "宿主机终端输入通道已关闭"));
                }
              }
              status = child.wait() => break status.map_err(io).map(exit_code),
              _ = ctx.cancel.cancelled() => break Err(ApiError::new(ErrorCode::Cancelled, "终端已关闭")),
            }
          }
        }
        _ = ctx.cancel.cancelled() => break Err(ApiError::new(ErrorCode::Cancelled, "终端已关闭")),
      }
    };
    drop(pty_tx);
    let cleanup = self.cleanup_after(&name, &mut child).await;
    drop(master);
    let _ =
      tokio::time::timeout(Duration::from_secs(1), writer_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), pump).await;
    if let Err(err) = cleanup {
      tracing::warn!(
        "宿主机终端容器 {name} 清理未完成，已转后台重试：{}",
        err.message
      );
    }
    result.map(Value::from)
  }

  /// 宿主机上的 tmux 会话。没装 tmux 或者一个会话都没有时是空列表。
  pub async fn sessions(
    &self,
    ctx: &Ctx,
  ) -> Result<Vec<HostSession>, ApiError> {
    let out = self
      .quick(
        "command -v tmux >/dev/null 2>&1 || exit 0; tmux -u -L wharf list-sessions -F '#{session_name}\t#{session_attached}\t#{session_created}' 2>/dev/null || true",
        ctx,
      )
      .await?;
    Ok(parse_sessions(&out))
  }

  pub async fn kill_session(
    &self,
    session: &str,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    validate_session(session)?;
    // 会话名已校验只含字母数字和 `_-`，可以直接拼进命令。
    self
      .quick(
        &format!(
          "tmux -u -L wharf kill-session -t '={session}' 2>/dev/null || true"
        ),
        ctx,
      )
      .await
      .map(|_| ())
  }

  pub async fn rename_session(
    &self,
    session: &str,
    to: &str,
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    validate_session(session)?;
    validate_session(to)?;
    if session.starts_with("ai-") || to.starts_with("ai-") {
      return Err(
        ApiError::invalid("ai- 名称保留给持续会话")
          .with_hint("请用 wharf session start 创建 AI 会话"),
      );
    }
    // 两个名字都已校验只含字母数字和 `_-`，可以直接拼进命令。
    let out = self
      .quick(
        &format!(
          "if tmux -u -L wharf has-session -t '={to}' 2>/dev/null; then echo exists; else tmux -u -L wharf rename-session -t '={session}' -- '{to}' 2>&1; fi"
        ),
        ctx,
      )
      .await?;
    match out.trim() {
      "" => Ok(()),
      "exists" => Err(ApiError::new(
        ErrorCode::Conflict,
        format!("已经有叫 {to} 的会话了"),
      )),
      other => Err(ApiError::new(
        ErrorCode::AgentFailed,
        format!("改名失败：{other}"),
      )),
    }
  }

  async fn quick(
    &self,
    command: &str,
    ctx: &Ctx,
  ) -> Result<String, ApiError> {
    let job = HostExecJob {
      workload_no_proxy: None,
      stream: false,
      command: command.into(),
      timeout_secs: SESSION_CMD_TIMEOUT,
      cwd: "/".into(),
    };
    let result =
      self.exec_inner(&job, ctx).await.map_err(|(e, _)| e)?;
    Ok(result.stdout)
  }

  pub async fn exec(
    &self,
    job: HostExecJob,
    ctx: &Ctx,
  ) -> HostExecOutcome {
    let started = Instant::now();
    match self.exec_inner(&job, ctx).await {
      Ok(mut result) => {
        result.duration_ms = started.elapsed().as_millis() as u64;
        HostExecOutcome::Finished(result)
      }
      Err((error, output_bytes)) => {
        HostExecOutcome::Failed(HostExecFailure {
          error,
          duration_ms: started.elapsed().as_millis() as u64,
          output_bytes,
        })
      }
    }
  }

  async fn exec_inner(
    &self,
    job: &HostExecJob,
    ctx: &Ctx,
  ) -> Result<HostExecResult, (ApiError, u64)> {
    let image = self.image().await.map_err(|e| (e, 0))?;
    validate_exec(job).map_err(|e| (e, 0))?;
    let name = self.name();
    let marker = format!("__WHARF_EXIT_{}__=", random_id());
    let marker_prefix = format!("\n{marker}");
    let mut args = self.run_args(&name, &job.cwd, false, &image);
    let mut env = std::collections::BTreeMap::new();
    if let Some(bypass) = &job.workload_no_proxy {
      crate::workload_egress::require_running()
        .map_err(|err| (err, 0))?;
      wharf_api_types::egress::workload_env(
        "127.0.0.1",
        bypass,
        &mut env,
      )
      .map_err(|err| (err, 0))?;
      let before = args
        .iter()
        .position(|arg| arg == "--entrypoint")
        .expect("宿主机命令带入口");
      args.splice(
        before..before,
        env.keys().flat_map(|key| ["--env".into(), key.clone()]),
      );
    }
    args.extend([
      "/bin/sh".into(),
      "-c".into(),
      EXEC_WRAPPER.into(),
      "wharf-host-exec".into(),
      job.command.clone(),
      marker,
    ]);
    let mut command = tokio::process::Command::new(&self.docker.bin);
    command
      .args(args)
      .envs(env)
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .kill_on_drop(true)
      .process_group(0);
    let mut child = command.spawn().map_err(|e| {
      (
        ApiError::new(
          ErrorCode::AgentFailed,
          format!("无法启动宿主机命令：{e}"),
        ),
        0,
      )
    })?;
    let stream = StreamOutput::new(job.stream, ctx);
    let mut stdout = tokio::spawn(capture(
      child.stdout.take(),
      stream.clone(),
      false,
    ));
    let mut stderr = tokio::spawn(capture(
      child.stderr.take(),
      stream.clone(),
      true,
    ));
    let deadline =
      tokio::time::sleep(Duration::from_secs(job.timeout_secs));
    tokio::pin!(deadline);
    let end = tokio::select! {
      status = child.wait() => status.map_err(|e| ApiError::internal(format!("等待宿主机命令失败：{e}"))),
      _ = &mut deadline => Err(ApiError::new(ErrorCode::Timeout, format!("宿主机命令超过 {} 秒未完成，已终止", job.timeout_secs))),
      _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "宿主机命令已取消")),
    };
    let cleanup = self.cleanup_after(&name, &mut child).await;
    let out = finish_capture(&mut stdout).await;
    let err = finish_capture(&mut stderr).await;
    let output_bytes = out.total.saturating_add(err.total);
    if let Err(e) = cleanup {
      tracing::warn!(
        "宿主机命令容器 {name} 清理未完成，已转后台重试：{}",
        e.message
      );
    }
    if let Err(e) = end {
      return Err((e, output_bytes));
    }
    let (err, exit_code) =
      finish_stderr(err, marker_prefix.as_bytes())
        .map_err(|e| (e, output_bytes))?;
    let output_bytes = out.total.saturating_add(err.total);
    let (stdout, stderr, truncated) =
      complete_output(out, err, stream.as_ref());
    Ok(HostExecResult {
      exit_code,
      stdout,
      stderr,
      truncated,
      duration_ms: 0,
      output_bytes,
    })
  }

  pub async fn session(
    &self,
    action: Action,
    ctx: &Ctx,
  ) -> Result<Value, ApiError> {
    action.validate()?;
    wharf_api_types::validate_name("服务器", &self.server)?;
    // 命令和输入只经 stdin 传递，避免出现在进程列表和容器参数里。
    let body = serde_json::to_vec(&action)
      .map_err(|e| ApiError::internal(e.to_string()))?;
    let (code, output, meta) = self
      .run_input(
        &[
          "python3",
          "-I",
          "-c",
          include_str!("session.py"),
          &self.server,
          HOST_SHELL,
          include_str!("session_pipe.py"),
        ],
        Some(body),
        Duration::from_secs(action.deadline_secs()),
        ctx,
      )
      .await?;
    // stdout 留给完整的 64 KiB 输出，结构化状态走 stderr。
    let mut data: Value =
      serde_json::from_str(meta.lines().last().unwrap_or_default())
        .map_err(|_| {
        ApiError::new(ErrorCode::AgentFailed, "宿主机会话未返回状态")
          .with_hint(
            "请确认服务器安装了 Python 3、tmux 和可用的登录 shell",
          )
      })?;
    if code != 0 {
      let error = serde_json::from_value::<ApiError>(data)
        .unwrap_or_else(|_| ApiError::internal("无法读取会话错误"));
      return Err(error);
    }
    if matches!(action, Action::Run { .. } | Action::Read { .. }) {
      data["output"] = Value::String(output);
    }
    Ok(data)
  }

  /// 直接以 argv 在宿主机命名空间执行命令，不经 `sh -c` 拼接。
  pub async fn run_argv(
    &self,
    argv: &[&str],
    timeout: Duration,
    ctx: &Ctx,
  ) -> Result<(i32, String, String), ApiError> {
    self.run_input(argv, None, timeout, ctx).await
  }

  async fn run_input(
    &self,
    argv: &[&str],
    input: Option<Vec<u8>>,
    timeout: Duration,
    ctx: &Ctx,
  ) -> Result<(i32, String, String), ApiError> {
    if argv.is_empty() || argv.iter().any(|arg| arg.contains('\0')) {
      return Err(ApiError::invalid("宿主机命令参数不合法"));
    }
    // 启动时探测失败也不能为一次会话请求额外起一个探测容器。
    let image =
      if input.is_some() && self.prepared.lock().await.is_err() {
        crate::adopt::self_image(&self.docker, ctx).await?
      } else {
        self.image().await?
      };
    let name = self.name();
    let mut args = self.run_args(&name, "/", false, &image);
    if input.is_some() {
      args.insert(1, "-i".into());
    }
    args.extend(argv.iter().map(|arg| (*arg).to_string()));
    let mut command = tokio::process::Command::new(&self.docker.bin);
    command
      .args(args)
      .stdin(if input.is_some() {
        Stdio::piped()
      } else {
        Stdio::null()
      })
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .kill_on_drop(true)
      .process_group(0);
    let mut child = command.spawn().map_err(|e| {
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("无法启动宿主机命令：{e}"),
      )
    })?;
    let mut stdout =
      tokio::spawn(capture(child.stdout.take(), None, false));
    let mut stderr =
      tokio::spawn(capture(child.stderr.take(), None, true));
    let wait = async {
      if let Some(body) = input {
        let mut stdin = child.stdin.take().expect("已设置输入管道");
        stdin.write_all(&body).await?;
      }
      child.wait().await
    };
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let end = tokio::select! {
      status = wait => status
        .map(|s| s.code().unwrap_or(1))
        .map_err(|e| ApiError::internal(format!("等待宿主机命令失败：{e}"))),
      _ = &mut deadline => Err(ApiError::new(
        ErrorCode::Timeout,
        format!("宿主机命令超过 {} 秒未完成，已终止", timeout.as_secs()),
      )),
      _ = ctx.cancel.cancelled() => Err(ApiError::new(
        ErrorCode::Cancelled,
        "宿主机命令已取消",
      )),
    };
    let cleanup = self.cleanup_after(&name, &mut child).await;
    let out = finish_capture(&mut stdout).await;
    let err = finish_capture(&mut stderr).await;
    if let Err(e) = cleanup {
      tracing::warn!(
        "宿主机命令容器 {name} 清理未完成，已转后台重试：{}",
        e.message
      );
    }
    let code = end?;
    let (stdout, stderr, _) = complete_output(out, err, None);
    Ok((code, stdout, stderr))
  }

  /// 清理临时特权容器：两次删除之间杀掉本地 docker CLI 进程，仍失败时转后台异步兜底，不覆盖已完成的命令结果。
  async fn cleanup_after(
    &self,
    name: &str,
    child: &mut tokio::process::Child,
  ) -> Result<(), ApiError> {
    let _ = self.remove(name).await;
    // 连同整个进程组一并杀掉，防止孙进程继续持有 PTY slave 导致阻塞读写线程无法退出。
    if let Some(pid) = child.id() {
      unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
      }
    }
    let _ = child.start_kill();
    let _ =
      tokio::time::timeout(Duration::from_secs(2), child.wait())
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let second = self.remove(name).await;
    if second.is_err() {
      let docker = self.docker.clone();
      let name = name.to_string();
      tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        crate::helper::force_remove(&docker, &name).await;
      });
    }
    second
  }

  async fn remove(&self, name: &str) -> Result<(), ApiError> {
    let ctx = Ctx::detached();
    let out = tokio::time::timeout(
      CLEANUP_STEP_TIMEOUT,
      self
        .docker
        .cmd()
        .args(["rm", "-f", name])
        .timeout(CLEANUP_STEP_TIMEOUT)
        .run(&ctx),
    )
    .await
    .map_err(|_| {
      ApiError::new(ErrorCode::Timeout, "清理宿主机命令容器超时")
    })??;
    if out.success || missing_container(&out.stderr) {
      Ok(())
    } else {
      Err(ApiError::new(
        ErrorCode::AgentFailed,
        "清理宿主机命令容器失败",
      ))
    }
  }
}

async fn prepare(
  docker: &Docker,
  server: &str,
) -> Result<Prepared, ApiError> {
  let ctx = Ctx::detached();
  let image = crate::adopt::self_image(docker, &ctx).await?;
  let helper = crate::helper::name("host-shell-check");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args(["--entrypoint", "sh", &image, "-c"])
    .arg(
      "command -v nsenter >/dev/null && nsenter --version >/dev/null",
    )
    .timeout(Duration::from_secs(60));
  let check =
    crate::helper::run_and_cleanup(docker, &helper, cmd, &ctx)
      .await?
      .check("检查 nsenter")?;
  drop(check);
  tokio::time::timeout(CLEANUP_TIMEOUT, cleanup_old(docker, server))
    .await
    .map_err(|_| {
      ApiError::new(ErrorCode::Timeout, "清理遗留宿主机命令容器超时")
    })??;
  Ok(Prepared { image })
}

async fn cleanup_old(
  docker: &Docker,
  server: &str,
) -> Result<(), ApiError> {
  let ctx = Ctx::detached();
  let server_label = format!("{SERVER_LABEL}={server}");
  let out = docker
    .cmd()
    .args([
      "ps",
      "-aq",
      "--filter",
      &format!("label={FEATURE_LABEL}"),
      "--filter",
      &format!("label={server_label}"),
    ])
    .timeout(CLEANUP_TIMEOUT)
    .run(&ctx)
    .await?
    .check("查找遗留宿主机命令容器")?;
  for id in out.stdout.lines().filter(|id| !id.is_empty()) {
    docker
      .cmd()
      .args(["rm", "-f", id])
      .timeout(CLEANUP_TIMEOUT)
      .run(&ctx)
      .await?
      .check("清理遗留宿主机命令容器")?;
  }
  Ok(())
}

fn validate_exec(job: &HostExecJob) -> Result<(), ApiError> {
  if job.command.trim().is_empty() {
    return Err(ApiError::invalid("命令不能为空"));
  }
  if job.command.len() > COMMAND_LIMIT {
    return Err(ApiError::invalid("命令不能超过 64 KiB"));
  }
  if job.command.contains('\0') {
    return Err(ApiError::invalid("命令不能包含 NUL"));
  }
  if !(1..=600).contains(&job.timeout_secs) {
    return Err(ApiError::invalid("超时必须在 1 到 600 秒之间"));
  }
  if !Path::new(&job.cwd).is_absolute() || job.cwd.contains('\0') {
    return Err(ApiError::invalid(
      "工作目录必须是绝对路径且不能包含 NUL",
    ));
  }
  Ok(())
}

#[derive(Default)]
pub(crate) struct Captured {
  kept: Vec<u8>,
  tail: Vec<u8>,
  pub(crate) total: u64,
}

impl Captured {
  pub(crate) fn tail(&self) -> &[u8] {
    &self.tail
  }

  fn push(&mut self, chunk: &[u8]) {
    self.total = self.total.saturating_add(chunk.len() as u64);
    let remaining = OUTPUT_LIMIT.saturating_sub(self.kept.len());
    self
      .kept
      .extend_from_slice(&chunk[..chunk.len().min(remaining)]);
    self.tail.extend_from_slice(chunk);
    if self.tail.len() > TAIL_LIMIT {
      self.tail.drain(..self.tail.len() - TAIL_LIMIT);
    }
  }
}

pub(crate) async fn capture(
  stream: Option<impl tokio::io::AsyncRead + Unpin>,
  output: Option<std::sync::Arc<StreamOutput>>,
  stderr: bool,
) -> Captured {
  let Some(mut stream) = stream else {
    return Captured::default();
  };
  let mut captured = Captured::default();
  let mut buf = [0u8; 8192];
  while let Ok(n) = stream.read(&mut buf).await {
    if n == 0 {
      break;
    }
    if let Some(output) = &output {
      captured.total = captured.total.saturating_add(n as u64);
      if stderr {
        captured.tail.extend_from_slice(&buf[..n]);
        let ready = captured.tail.len().saturating_sub(TAIL_LIMIT);
        output.send(true, &captured.tail[..ready]);
        captured.tail.drain(..ready);
      } else {
        output.send(false, &buf[..n]);
      }
    } else {
      captured.push(&buf[..n]);
    }
  }
  captured
}

pub(crate) async fn finish_capture(
  task: &mut tokio::task::JoinHandle<Captured>,
) -> Captured {
  match tokio::time::timeout(Duration::from_secs(2), &mut *task).await
  {
    Ok(Ok(captured)) => captured,
    _ => {
      task.abort();
      Captured::default()
    }
  }
}

pub(crate) fn finish_stderr(
  mut captured: Captured,
  marker: &[u8],
) -> Result<(Captured, i32), ApiError> {
  let Some(start) = captured
    .tail
    .windows(marker.len())
    .rposition(|w| w == marker)
  else {
    let detail = raw_stderr_summary(&captured);
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      if detail.is_empty() {
        "命令没有返回退出状态".into()
      } else {
        format!("命令没有返回退出状态：{detail}")
      },
    ));
  };
  let digits = start + marker.len();
  let end = digits
    + captured.tail[digits..]
      .iter()
      .position(|&b| b == b'\n')
      .ok_or_else(|| {
        ApiError::internal("宿主机命令退出状态不完整")
      })?;
  let code = std::str::from_utf8(&captured.tail[digits..end])
    .ok()
    .and_then(|s| s.parse().ok())
    .ok_or_else(|| ApiError::internal("宿主机命令退出状态不合法"))?;
  let marker_end = end + 1;
  let marker_len = marker_end - start;
  let tail_offset =
    captured.total.saturating_sub(captured.tail.len() as u64);
  let abs_start = tail_offset.saturating_add(start as u64);
  let abs_end = tail_offset.saturating_add(marker_end as u64);
  if abs_start < captured.kept.len() as u64 {
    let keep_start = abs_start as usize;
    let keep_end = (abs_end as usize).min(captured.kept.len());
    captured.kept.drain(keep_start..keep_end);
  }
  captured.tail.drain(start..marker_end);
  captured.total = captured.total.saturating_sub(marker_len as u64);
  Ok((captured, code))
}

fn raw_stderr_summary(captured: &Captured) -> String {
  let raw = if !captured.kept.is_empty() {
    &captured.kept
  } else {
    &captured.tail
  };
  let text = String::from_utf8_lossy(raw);
  let trimmed = text.trim();
  if trimmed.is_empty() {
    return String::new();
  }
  let mut out: String = trimmed.chars().take(500).collect();
  if trimmed.chars().count() > 500 {
    out.push('…');
  }
  out
}

pub(crate) struct StreamOutput {
  ctx: Ctx,
  bytes: AtomicUsize,
}

impl StreamOutput {
  pub(crate) fn new(
    enabled: bool,
    ctx: &Ctx,
  ) -> Option<std::sync::Arc<Self>> {
    enabled.then(|| {
      std::sync::Arc::new(Self {
        ctx: ctx.clone(),
        bytes: AtomicUsize::new(0),
      })
    })
  }

  fn send(&self, stderr: bool, chunk: &[u8]) {
    const LIMIT: usize = 1024 * 1024;
    if chunk.is_empty() {
      return;
    }
    let offset = self.bytes.fetch_add(chunk.len(), Ordering::Relaxed);
    let n = (LIMIT.saturating_sub(offset)).min(chunk.len());
    if n > 0 {
      self.ctx.say(
        serde_json::json!({
          "s": if stderr { "err" } else { "out" },
          "d": STANDARD.encode(&chunk[..n])
        })
        .to_string(),
      );
    }
  }
}

pub(crate) fn complete_output(
  out: Captured,
  err: Captured,
  stream: Option<&std::sync::Arc<StreamOutput>>,
) -> (String, String, bool) {
  if let Some(stream) = stream {
    stream.send(true, &err.tail);
    (
      String::new(),
      String::new(),
      stream.bytes.load(Ordering::Relaxed) > 1024 * 1024,
    )
  } else {
    let (stdout, a) = output_text(out);
    let (stderr, b) = output_text(err);
    (stdout, stderr, a || b)
  }
}

fn output_text(captured: Captured) -> (String, bool) {
  let mut text = String::from_utf8_lossy(&captured.kept).into_owned();
  let mut truncated = captured.total > captured.kept.len() as u64;
  if text.len() > OUTPUT_LIMIT {
    let mut end = OUTPUT_LIMIT;
    while !text.is_char_boundary(end) {
      end -= 1;
    }
    text.truncate(end);
    truncated = true;
  }
  (text, truncated)
}

fn exit_code(status: std::process::ExitStatus) -> i32 {
  use std::os::unix::process::ExitStatusExt;
  status
    .code()
    .or_else(|| status.signal().map(|signal| 128 + signal))
    .unwrap_or(-1)
}

fn missing_container(stderr: &str) -> bool {
  stderr.contains("No such container")
    || stderr.contains("No such object")
}

pub(crate) fn random_id() -> String {
  let mut bytes = [0u8; 8];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  hex::encode(bytes)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn streaming_stderr_strips_marker_at_every_split() {
    let prefix = b"\n__WHARF_EXIT_fixture__=";
    let marker = b"\n__WHARF_EXIT_fixture__=2\n";
    for split in 1..marker.len() {
      let mut captured = Captured::default();
      captured.push(b"hello\n");
      captured.push(&marker[..split]);
      captured.push(&marker[split..]);
      let (output, code) = finish_stderr(captured, prefix).unwrap();
      assert_eq!(output.tail, b"hello\n");
      assert_eq!(code, 2);
    }
  }

  #[test]
  fn capture_keeps_exact_prefix_and_exit_marker() {
    for size in [0, 65_535, 65_536, 65_537] {
      let mut captured = Captured::default();
      captured.push(&vec![b'x'; size]);
      let (text, truncated) = output_text(captured);
      assert_eq!(text.len(), size.min(OUTPUT_LIMIT));
      assert_eq!(truncated, size > OUTPUT_LIMIT);
    }

    let marker = b"\n__WHARF_EXIT_test__=";
    let mut captured = Captured::default();
    captured.push(b"warning\xff");
    captured.push(marker);
    captured.push(b"137\n");
    let (captured, code) = finish_stderr(captured, marker).unwrap();
    let (text, truncated) = output_text(captured);
    assert_eq!(code, 137);
    assert_eq!(text, "warning\u{fffd}");
    assert!(!truncated);

    let mut captured = Captured::default();
    captured.push(&vec![b'x'; OUTPUT_LIMIT - marker.len() / 2]);
    captured.push(marker);
    captured.push(b"0\n");
    let (captured, code) = finish_stderr(captured, marker).unwrap();
    let (text, truncated) = output_text(captured);
    assert_eq!(code, 0);
    assert!(text.bytes().all(|byte| byte == b'x'));
    assert!(!truncated);
  }

  #[test]
  fn validates_exec_boundaries() {
    let valid = HostExecJob {
      workload_no_proxy: None,
      stream: false,
      command: "printf ok".into(),
      timeout_secs: 600,
      cwd: "/tmp".into(),
    };
    assert!(validate_exec(&valid).is_ok());
    assert!(
      validate_exec(&HostExecJob {
        timeout_secs: 0,
        ..valid.clone()
      })
      .is_err()
    );
    assert!(
      validate_exec(&HostExecJob {
        cwd: "tmp".into(),
        ..valid
      })
      .is_err()
    );
  }

  #[test]
  fn finish_stderr_strips_non_trailing_marker_and_preserves_error_detail()
   {
    let marker = b"\n__WHARF_EXIT_mid__=";
    let mut captured = Captured::default();
    captured.push(b"before\n");
    captured.push(marker);
    captured.push(b"42\n");
    captured.push(b"late-child-stderr\n");
    let (cleaned, code) = finish_stderr(captured, marker).unwrap();
    assert_eq!(code, 42);
    assert_eq!(cleaned.tail, b"before\nlate-child-stderr\n");
    let (text, truncated) = output_text(cleaned);
    assert_eq!(text, "before\nlate-child-stderr\n");
    assert!(!truncated);

    // 没走到 wrapper（例如 nsenter 目录不存在）时必须带回真实 stderr 报错。
    let mut failed = Captured::default();
    failed.push(
      b"nsenter: cannot open /nonexistent: No such file or directory\n",
    );
    let err = finish_stderr(failed, marker).err().unwrap();
    assert!(
      err.message.contains("nsenter: cannot open /nonexistent"),
      "unexpected error: {}",
      err.message
    );
  }

  #[tokio::test]
  async fn terminal_cancel_does_not_block_when_pty_writer_stalls() {
    let (_dir, docker) = crate::docker::fake_docker(
      r#"if [ "$1" = "rm" ]; then exit 0; fi; sleep 30"#,
    );
    let shell = HostShell {
      docker,
      server: "s1".into(),
      generation: "g1".into(),
      prepared: Mutex::new(Ok(Prepared {
        image: "fixture:1".into(),
      })),
      next: AtomicU64::new(1),
    };
    let ctx = Ctx::detached();
    let cancel = ctx.cancel.clone();
    let (tx, rx) = mpsc::channel(128);
    // 连续灌入远超内核 PTY 缓冲的输入，若主循环同步 write_all 会在此永久卡死无法响应取消。
    let big = STANDARD.encode(vec![b'a'; 16 * 1024]);
    let feeder = tokio::spawn(async move {
      for _ in 0..80 {
        if tx
          .send(TerminalInput {
            data: Some(big.clone()),
            size: None,
            credit: None,
          })
          .await
          .is_err()
        {
          break;
        }
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
      cancel.cancel();
      drop(tx);
    });
    let err = tokio::time::timeout(
      Duration::from_secs(5),
      shell.terminal(
        TerminalSize { cols: 80, rows: 24 },
        HostLogin {
          session: "test".into(),
          user: "root".into(),
          explicit: true,
        },
        &ctx,
        rx,
      ),
    )
    .await
    .expect("PTY 写满时取消不应卡死")
    .unwrap_err();
    feeder.await.unwrap();
    assert_eq!(err.code, ErrorCode::Cancelled);
  }

  #[tokio::test]
  async fn cleanup_timeout_does_not_override_completed_exec_result() {
    let (_dir, docker) = crate::docker::fake_docker(
      r#"
if [ "$1" = "rm" ]; then
  echo "daemon busy" >&2
  exit 1
fi
marker=""
for arg in "$@"; do
  case "$arg" in __WHARF_EXIT_*) marker="$arg" ;; esac
done
printf 'hello\n'
printf '\n%s0\n' "$marker" >&2
exit 0
"#,
    );
    let shell = HostShell {
      docker,
      server: "s1".into(),
      generation: "g1".into(),
      prepared: Mutex::new(Ok(Prepared {
        image: "fixture:1".into(),
      })),
      next: AtomicU64::new(1),
    };
    let job = HostExecJob {
      workload_no_proxy: None,
      stream: false,
      command: "printf hello".into(),
      timeout_secs: 10,
      cwd: "/".into(),
    };
    let res = shell
      .exec_inner(&job, &Ctx::detached())
      .await
      .map_err(|(e, _)| e)
      .unwrap();
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout, "hello\n");
  }
}

fn parse_sessions(out: &str) -> Vec<HostSession> {
  let mut list: Vec<HostSession> = out
    .lines()
    .filter_map(|line| {
      let mut parts = line.split('\t');
      let name = parts.next()?.trim().to_string();
      let attached = parts.next()?.trim().parse().ok()?;
      let created = parts.next()?.trim().parse().ok()?;
      (!name.is_empty()).then_some(HostSession {
        name,
        attached,
        created,
      })
    })
    .collect();
  list.sort_by_key(|s| s.created);
  list
}

#[cfg(test)]
mod session_tests {
  use super::*;

  #[test]
  fn parses_tmux_list_and_rejects_bad_names() {
    let list =
      parse_sessions("wharf-2\t0\t200\nwharf\t1\t100\ngarbage\n");
    assert_eq!(
      list.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
      ["wharf", "wharf-2"]
    );
    assert!(validate_user("dev_1").is_ok());
    assert!(validate_user("dev;id").is_err());
    assert!(validate_session("wharf-3").is_ok());
    assert!(validate_session("-bad").is_err());
    assert!(validate_session("a;rm -rf /").is_err());
    assert!(validate_session("").is_err());
  }
}
