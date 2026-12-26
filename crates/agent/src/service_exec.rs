use std::{
  collections::BTreeMap,
  path::Path,
  process::Stdio,
  time::{Duration, Instant},
};

use tokio::process::Command;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    HostExecFailure, HostExecResult, ServiceExecJob,
    ServiceExecOutcome,
  },
  validate_container_name, validate_name,
};

use crate::{
  docker::Docker,
  exec::{Ctx, Output, kill_group},
  host_shell::{
    StreamOutput, capture, complete_output, finish_capture,
    finish_stderr, random_id,
  },
};

const QUICK: Duration = Duration::from_secs(5);
const WRAPPER: &str = r#"
umask 077
if ! command -v setsid >/dev/null 2>&1 || ! mkdir "$2" 2>/dev/null; then
  if [ "$4" != legacy ]; then
    printf '%s\n' '容器内执行需要 setsid 和可写的 /tmp' >&2
    exit 125
  fi
  # shortcut: 旧任务继续在极简镜像运行，镜像有 setsid 和可写 /tmp 后才能即时取消整个进程组。
  script='sh -c "$1"; rc=$?; printf "\n%s:DONE:%d\n" "$2" "$rc" >&2; exit "$rc"'
  if command -v timeout >/dev/null 2>&1; then
    timeout -s KILL "$5" sh -c "$script" _ "$1" "$3"
  else
    sh -c "$script" _ "$1" "$3"
  fi
  rc=$?
  printf '\n%s:WRAP:%d\n' "$3" "$rc" >&2
  exit "$rc"
fi
trap 'rm -f "$2/pid"; rmdir "$2"' EXIT
exec 3<&0
setsid sh -c '
  printf "%s\n" "$$" > "$2/pid" || exit 125
  if [ "$4" = stdin ]; then sh -s; else sh -c "$1"; fi
  rc=$?
  printf "\n%s:DONE:%d\n" "$3" "$rc" >&2
  exit "$rc"
' _ "$1" "$2" "$3" "$4" <&3 3<&- &
pid=$!
exec 3<&-
watchdog=
if [ "$5" -gt 0 ]; then
  (
    # 等 sleep 退出再走：它若被过继给容器 1 号进程，多数应用不回收，会一直占着进程数。
    # `$!` 还等于 `$pid` 说明 sleep 还没启动。
    trap '[ "$!" = "$pid" ] || { kill "$!"; wait "$!"; } 2>/dev/null; exit 0' TERM
    sleep "$5" &
    wait "$!" || exit 0
    killed=0
    if [ -r "$2/pid" ] && read -r pgid < "$2/pid" 2>/dev/null; then
      case "$pgid" in
        ''|*[!0-9]*) ;;
        *) [ "$pgid" -gt 1 ] && kill -KILL "-$pgid" 2>/dev/null && killed=1 ;;
      esac
    fi
    if [ "$killed" = 0 ]; then
      kill -KILL "-$pid" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
    fi
  ) </dev/null >/dev/null 2>&1 &
  watchdog=$!
fi
wait "$pid" 2>/dev/null
rc=$?
if [ -n "$watchdog" ]; then
  kill "$watchdog" 2>/dev/null || true
  wait "$watchdog" 2>/dev/null || true
fi
if [ -r "$2/pid" ] && read -r pgid < "$2/pid" 2>/dev/null; then
  case "$pgid" in
    ''|*[!0-9]*) ;;
    *) [ "$pgid" -gt 1 ] && kill -KILL "-$pgid" 2>/dev/null || true ;;
  esac
fi
kill -KILL "-$pid" 2>/dev/null || true
printf '\n%s:WRAP:%d\n' "$3" "$rc" >&2
exit "$rc"
"#;
const CLEANUP: &str = r#"
if read -r pid < "$1/pid"; then
  case "$pid" in ''|*[!0-9]*) exit 1;; esac
  [ "$pid" -gt 1 ] || exit 1
  if [ -r "/proc/$pid/stat" ]; then
    read -r stat < "/proc/$pid/stat" || exit 0
    set -- ${stat##*) }
    if [ "$3" = "$pid" ] && [ "$4" = "$pid" ]; then
      kill -KILL "-$pid" 2>/dev/null || [ ! -d "/proc/$pid" ]
    fi
  fi
fi
"#;

async fn find(
  docker: &Docker,
  job: &ServiceExecJob,
  ctx: &Ctx,
) -> Result<(String, String), ApiError> {
  validate_name("service", &job.project)?;
  if let Some(c) = &job.container {
    validate_container_name(c)?;
  }
  let dir = docker.project_dir(&job.project);
  let out = docker.cmd().args([
    "ps", "--no-trunc", "--filter", &format!("label=com.docker.compose.project={}", job.project),
    "--filter", "status=running", "--format",
    "{{.ID}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.project.working_dir\"}}",
  ]).timeout(QUICK).run(ctx).await?.check("查找运行中的子容器")?;
  let containers: Vec<_> = out
    .stdout
    .lines()
    .filter_map(|line| {
      let mut parts = line.splitn(3, '\t');
      let (id, service, working_dir) =
        (parts.next()?, parts.next()?, parts.next()?);
      (Path::new(working_dir) == dir
        && !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && validate_container_name(service).is_ok())
      .then_some((id, service))
    })
    .collect();
  let names = containers
    .iter()
    .map(|(_, name)| *name)
    .collect::<std::collections::BTreeSet<_>>()
    .into_iter()
    .collect::<Vec<_>>()
    .join("、");
  let choices: Vec<_> = containers
    .into_iter()
    .filter(|(_, name)| {
      job.container.as_deref().is_none_or(|c| c == *name)
    })
    .collect();
  match choices.as_slice() {
    [(id, name)] => Ok((id.to_string(), name.to_string())),
    [] => Err(
      ApiError::not_found(format!(
        "服务 {} 没有匹配的运行中容器",
        job.project
      ))
      .with_hint(format!("运行中的子容器：{names}")),
    ),
    _ => Err(
      ApiError::invalid(format!(
        "服务 {} 有多个匹配的运行中容器",
        job.project
      ))
      .with_hint(format!("用 --container 指定子容器：{names}")),
    ),
  }
}

pub(crate) async fn run(
  docker: &Docker,
  job: ServiceExecJob,
  ctx: &Ctx,
) -> ServiceExecOutcome {
  let started = Instant::now();
  match run_service(docker, job, ctx).await {
    Ok((container, mut result)) => {
      result.duration_ms = started.elapsed().as_millis() as u64;
      ServiceExecOutcome::Finished { container, result }
    }
    Err((error, output_bytes)) => {
      ServiceExecOutcome::Failed(HostExecFailure {
        error,
        output_bytes,
        duration_ms: started.elapsed().as_millis() as u64,
      })
    }
  }
}

async fn run_service(
  docker: &Docker,
  job: ServiceExecJob,
  ctx: &Ctx,
) -> Result<(String, HostExecResult), (ApiError, u64)> {
  if job.command.trim().is_empty()
    || job.command.len() > 64 * 1024
    || job.command.contains('\0')
    || !(1..=600).contains(&job.timeout_secs)
    || job.cwd.as_deref().is_some_and(|cwd| {
      cwd.contains('\0') || !Path::new(cwd).is_absolute()
    })
  {
    return Err((
      ApiError::invalid("容器内命令、工作目录或超时不合法"),
      0,
    ));
  }
  let (id, name) =
    find(docker, &job, ctx).await.map_err(|e| (e, 0))?;
  let mut cmd = Command::new(&docker.bin);
  cmd.arg("exec");
  if let Some(cwd) = job.cwd {
    cmd.args(["-w", &cwd]);
  }
  let session = Session::new();
  cmd.arg(&id).args(session.args(&job.command, "", "0"));
  cmd
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true)
    .process_group(0);
  let mut child = cmd
    .spawn()
    .map_err(|_| (ApiError::internal("无法启动容器命令"), 0))?;
  let pid = child.id();
  let stream = StreamOutput::new(job.stream, ctx);
  let mut stdout =
    tokio::spawn(capture(child.stdout.take(), stream.clone(), false));
  let mut stderr =
    tokio::spawn(capture(child.stderr.take(), stream.clone(), true));
  let end = tokio::select! {
    result = child.wait() => result.map_err(|_| ApiError::internal("等待容器命令失败")),
    () = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "容器命令已取消")),
    () = tokio::time::sleep(Duration::from_secs(job.timeout_secs)) => Err(ApiError::new(ErrorCode::Timeout, "容器命令超时")),
  };
  if end.is_err() {
    let ((), ()) = tokio::join!(
      kill_group(pid, &mut child),
      session.cleanup(docker, &id)
    );
  }
  let out = finish_capture(&mut stdout).await;
  let err = finish_capture(&mut stderr).await;
  let bytes = out.total.saturating_add(err.total);
  end.map_err(|e| (e, bytes))?;
  let (err, exit_code) =
    session.finish(err).map_err(|e| (e, bytes))?;
  let output_bytes = out.total.saturating_add(err.total);
  let (stdout, stderr, truncated) =
    complete_output(out, err, stream.as_ref());
  Ok((
    name,
    HostExecResult {
      exit_code,
      stdout,
      stderr,
      truncated,
      duration_ms: 0,
      output_bytes,
    },
  ))
}

struct Session {
  dir: String,
  marker: String,
}

impl Session {
  fn new() -> Self {
    let id = random_id();
    Self {
      dir: format!("/tmp/.wharf-exec-{id}"),
      marker: format!("__WHARF_SE_{id}__"),
    }
  }

  fn args<'a>(
    &'a self,
    command: &'a str,
    input: &'a str,
    timeout: &'a str,
  ) -> [&'a str; 9] {
    [
      "sh",
      "-c",
      WRAPPER,
      "wharf-service-exec",
      command,
      &self.dir,
      &self.marker,
      input,
      timeout,
    ]
  }

  fn finish(
    &self,
    err: crate::host_shell::Captured,
  ) -> Result<(crate::host_shell::Captured, i32), ApiError> {
    let wrap = format!("\n{}:WRAP:", self.marker);
    let done = format!("\n{}:DONE:", self.marker);
    let startup_error = exec_start_error(err.tail());
    let (err, _) = finish_stderr(err, wrap.as_bytes())
      .map_err(|_| startup_error.unwrap_or_else(no_exec_status))?;
    finish_stderr(err, done.as_bytes()).map_err(|_| no_exec_status())
  }

  async fn cleanup(&self, docker: &Docker, id: &str) {
    let ctx = Ctx::detached();
    for _ in 0..2 {
      let _ = docker
        .cmd()
        .args(["exec", id, "sh", "-c", CLEANUP, "_", &self.dir])
        .timeout(Duration::from_secs(2))
        .run(&ctx)
        .await;
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
  }
}

fn exec_start_error(stderr: &[u8]) -> Option<ApiError> {
  let stderr = String::from_utf8_lossy(stderr);
  stderr.lines().find_map(|line| {
    let (_, reason) = line.split_once("exec: \"sh\":")?;
    (reason.contains("executable file not found")
      || reason.contains("no such file or directory"))
    .then(|| {
      ApiError::new(
        ErrorCode::AgentFailed,
        "容器内没有 sh，无法执行 shell 命令",
      )
      .with_hint("请使用包含 /bin/sh 的镜像")
    })
  })
}

fn no_exec_status() -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, "容器命令没有返回退出状态")
    .with_hint("确认镜像包含 sh、setsid 且容器内 /tmp 可写")
}

pub(crate) async fn run_task(
  docker: &Docker,
  id: &str,
  command: &str,
  env: &BTreeMap<String, String>,
  timeout: Duration,
  ctx: &Ctx,
) -> Result<(Output, bool), ApiError> {
  let session = Session::new();
  let seconds = timeout.as_secs().to_string();
  let mut cmd = docker.cmd().arg("exec");
  let cmd = if env.is_empty() {
    cmd.arg(id).args(session.args(command, "legacy", &seconds))
  } else {
    // 通过标准输入传入，值既不进 argv，也不进入本地 Docker CLI 的环境。
    let mut script = String::from("{\n");
    for (key, value) in env {
      let mut bytes = key.bytes();
      if !bytes
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
        || !bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
        || value.contains('\0')
      {
        return Err(ApiError::invalid("临时环境变量不合法"));
      }
      script
        .push_str(&format!("export {key}={}\n", shell_quote(value)));
    }
    script.push_str(&format!(
      "exec sh -c {} </dev/null\n}}\n",
      shell_quote(command)
    ));
    cmd = cmd.arg("-i");
    cmd
      .arg(id)
      .args(session.args("", "stdin", &seconds))
      .input(script.into_bytes())
  }
  // 留出 docker exec 启动及回收输出的时间，由容器内的超时先结束命令。
  .timeout(timeout + QUICK);
  let result =
    crate::task::run_wrapped(cmd, &session.marker, ctx).await;
  if result.is_err()
    || result.as_ref().is_ok_and(|(_, timed_out)| *timed_out)
  {
    session.cleanup(docker, id).await;
  }
  result
}

fn shell_quote(value: &str) -> String {
  format!("'{}'", value.replace('\'', "'\"'\"'"))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
  use tokio::io::AsyncReadExt;

  use super::*;

  #[tokio::test]
  async fn exec_task_timeout_preserves_output_and_classifies_exit_137()
   {
    let temp = tempfile::tempdir().unwrap();
    for (idx, (command, expired)) in [
      (
        "printf 'before timeout\\n'; printf 'detail\\n' >&2; sleep 30",
        true,
      ),
      (
        "printf 'before timeout\\n'; printf 'detail\\n' >&2; exit 137",
        false,
      ),
    ]
    .into_iter()
    .enumerate()
    {
      let session = Session {
        dir: temp
          .path()
          .join(format!("exec-{idx}"))
          .to_string_lossy()
          .into_owned(),
        marker: "__WHARF_SE_fixture__".into(),
      };
      let cmd = crate::exec::Cmd::new("sh")
        .args(
          session.args(command, "legacy", "2").into_iter().skip(1),
        )
        .timeout(Duration::from_secs(15));
      let (output, timed_out) = crate::task::run_wrapped(
        cmd,
        &session.marker,
        &Ctx::detached(),
      )
      .await
      .unwrap();
      assert_eq!(timed_out, expired);
      assert_eq!(output.code, (!expired).then_some(137));
      assert!(output.stdout.contains("before timeout"), "{output:?}");
      assert!(output.stderr.contains("detail"), "{output:?}");
      assert!(!output.stderr.contains(&session.marker));
    }
  }

  #[tokio::test]
  async fn finished_exec_task_waits_for_watchdog_sleep() {
    let temp = tempfile::tempdir().unwrap();
    let ready = temp.path().join("ready");
    let exited = temp.path().join("exited");
    let session = Session {
      dir: temp.path().join("exec").to_string_lossy().into_owned(),
      marker: "__WHARF_SE_fixture__".into(),
    };
    // 替身收到 TERM 后 1 秒才退出，看门狗不等它的话任务会先结束。
    let script = r#"sleep() {
  trap 'command sleep 1; : > "$EXITED"; exit 0' TERM
  : > "$READY"
  while :; do command sleep 0.1; done
}
"#
    .to_string()
      + WRAPPER;
    let mut args = session.args(
      r#"while [ ! -e "$READY" ]; do sleep 0.05; done"#,
      "legacy",
      "30",
    );
    args[2] = &script;
    let cmd = crate::exec::Cmd::new("sh")
      .args(args.into_iter().skip(1))
      .env("READY", &ready.to_string_lossy())
      .env("EXITED", &exited.to_string_lossy())
      .timeout(Duration::from_secs(15));
    let (output, timed_out) = crate::task::run_wrapped(
      cmd,
      &session.marker,
      &Ctx::detached(),
    )
    .await
    .unwrap();
    assert!(!timed_out && output.success, "{output:?}");
    assert!(exited.exists(), "看门狗没有等 sleep 退出");
  }

  #[tokio::test]
  async fn exec_task_reports_unwritable_session_directory() {
    let temp = tempfile::tempdir().unwrap();
    let session = Session {
      dir: temp
        .path()
        .join("missing/exec")
        .to_string_lossy()
        .into_owned(),
      marker: "__WHARF_SE_fixture__".into(),
    };
    let cmd = crate::exec::Cmd::new("sh")
      .args(session.args("", "stdin", "1").into_iter().skip(1))
      .input(b"echo unexpected".to_vec())
      .timeout(Duration::from_secs(6));
    let (output, expired) = crate::task::run_wrapped(
      cmd,
      &session.marker,
      &Ctx::detached(),
    )
    .await
    .unwrap();
    assert!(!expired);
    assert_eq!(output.code, Some(125));
    assert!(output.stdout.is_empty());
    assert!(
      output
        .stderr
        .contains("容器内执行需要 setsid 和可写的 /tmp")
    );
  }

  #[tokio::test]
  async fn service_exec_reports_missing_sh() {
    let session = Session::new();
    let stderr = &b"OCI runtime exec failed: exec failed: unable to start container process: exec: \"sh\": executable file not found in $PATH: unknown"[..];
    let err = capture(Some(stderr), None, true).await;
    let error = session.finish(err).err().unwrap();
    assert_eq!(error.message, "容器内没有 sh，无法执行 shell 命令");
  }

  #[tokio::test]
  async fn cancelled_exec_kills_its_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let session = Session {
      dir: temp.path().join("exec").to_string_lossy().into_owned(),
      marker: "__WHARF_SE_fixture__".into(),
    };
    let mut child = Command::new("sh")
      .args(&session.args("sleep 30", "", "0")[1..])
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::piped())
      .kill_on_drop(true)
      .process_group(0)
      .spawn()
      .unwrap();
    let pidfile = Path::new(&session.dir).join("pid");
    let ready =
      tokio::time::timeout(Duration::from_secs(10), async {
        loop {
          if std::fs::read_to_string(&pidfile)
            .is_ok_and(|s| s.ends_with('\n') && !s.trim().is_empty())
          {
            return Ok(());
          }
          if let Some(status) = child.try_wait().unwrap() {
            return Err(status);
          }
          tokio::time::sleep(Duration::from_millis(10)).await;
        }
      })
      .await;
    if !matches!(ready, Ok(Ok(()))) {
      let pid_state = std::fs::read_to_string(&pidfile);
      let dir_exists = Path::new(&session.dir).exists();
      let mut buf = [0u8; 4096];
      let stderr = match child.stderr.take() {
        Some(mut pipe) => {
          let n = tokio::time::timeout(
            Duration::from_millis(200),
            pipe.read(&mut buf),
          )
          .await
          .ok()
          .and_then(Result::ok)
          .unwrap_or(0);
          String::from_utf8_lossy(&buf[..n]).into_owned()
        }
        None => String::new(),
      };
      let _ = child.start_kill();
      panic!(
        "等待 pidfile 失败：{ready:?}, dir_exists={dir_exists}, pidfile={pid_state:?}, stderr={stderr:?}"
      );
    }
    let result = Command::new("sh")
      .args(["-c", CLEANUP, "_", &session.dir])
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .status()
      .await
      .unwrap();
    assert!(result.success());
    let status =
      tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(137));
  }
}
