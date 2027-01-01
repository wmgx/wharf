//! 每个 agent 按需保留一读一写两个文件助手。每行一个带编号的 JSON 包，
//! 直接走管道，不经过 exec 的日志捕获和截断。
use std::{
  collections::HashMap,
  io::{BufRead, Read, Write},
  path::Path,
  process::Stdio,
  sync::atomic::{AtomicU64, Ordering},
  time::Duration,
};

use futures_util::{StreamExt, stream};
use serde_json::Value;
use tokio::{
  io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
  process::{Child, ChildStdin, ChildStdout, Command},
  sync::{Mutex, OnceCell, mpsc, oneshot},
  task::JoinHandle,
  time::timeout,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{ApiError, ErrorCode, agent::FilesOp};

use crate::{docker::Docker, exec::Ctx, helper};

const PARALLEL: usize = 4;
const IDLE: Duration = Duration::from_secs(60);
const REQUEST: Duration = Duration::from_secs(50);
const MAX_LINE: usize = 12 << 20;
type Reply = Result<Value, ApiError>;

fn read_only(op: &FilesOp) -> bool {
  matches!(op, FilesOp::HostInspect { .. } | FilesOp::HostRead { .. })
}

fn failed() -> ApiError {
  ApiError::new(
    ErrorCode::AgentFailed,
    "宿主机文件助手退出或通信中断",
  )
}

fn too_large() -> ApiError {
  ApiError::invalid("宿主机文件助手单条消息超过 12 MiB 上限")
}

fn encode(
  id: u64,
  body: &impl serde::Serialize,
) -> Result<Vec<u8>, ApiError> {
  let mut line =
    serde_json::to_vec(&(id, body)).map_err(|_| failed())?;
  line.push(b'\n');
  if line.len() > MAX_LINE {
    return Err(too_large());
  }
  Ok(line)
}

fn decode<T: serde::de::DeserializeOwned>(
  line: &[u8],
) -> Result<T, ApiError> {
  if line.len() > MAX_LINE {
    return Err(too_large());
  }
  if line.last() != Some(&b'\n') {
    return Err(failed());
  }
  serde_json::from_slice(line).map_err(|_| failed())
}

#[derive(Default)]
pub(crate) struct Workers {
  reader: Mutex<Option<Worker>>,
  writer: Mutex<Option<Worker>>,
  image: OnceCell<String>,
  next: AtomicU64,
  shutdown: CancellationToken,
}

struct Worker {
  requests: mpsc::Sender<Request>,
  stop: CancellationToken,
  task: JoinHandle<()>,
}

struct Request {
  id: u64,
  line: Vec<u8>,
  reply: oneshot::Sender<Reply>,
}

impl Workers {
  pub(super) async fn request(
    &self,
    docker: &Docker,
    op: FilesOp,
    ctx: &Ctx,
  ) -> Reply {
    tokio::select! {
      biased;
      _ = self.shutdown.cancelled() => Err(failed()),
      _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "文件操作已取消")),
      result = timeout(REQUEST, self.send(docker, op, ctx)) => {
        result.unwrap_or_else(|_| Err(ApiError::new(ErrorCode::Timeout, "文件助手请求超时")))
      }
    }
  }

  async fn send(
    &self,
    docker: &Docker,
    op: FilesOp,
    ctx: &Ctx,
  ) -> Reply {
    let id = self.next.fetch_add(1, Ordering::Relaxed);
    let line = encode(id, &op)?;
    let ro = read_only(&op);
    let mut slot =
      if ro { &self.reader } else { &self.writer }.lock().await;
    if let Some(worker) = slot.as_mut()
      && (worker.stop.is_cancelled() || worker.requests.is_closed())
    {
      // 等旧容器收完再启动。即使等待者被取消，句柄也留在原处。
      let _ = (&mut worker.task).await;
      *slot = None;
    }
    if slot.is_none() {
      let image = self
        .image
        .get_or_try_init(|| crate::adopt::self_image(docker, ctx))
        .await?;
      *slot = Some(Worker::start(
        docker,
        image,
        ro,
        self.shutdown.child_token(),
      )?);
    }
    let worker = slot.as_ref().unwrap();
    let (reply, result) = oneshot::channel();
    worker
      .requests
      .send(Request { id, line, reply })
      .await
      .map_err(|_| failed())?;
    // 入队之后不能判断写操作是否已经落盘。取消、超时或 future 被丢弃时
    // 终止这一代助手，绝不重放。收到完整业务错误也算正常应答。
    let guard = worker.stop.clone().drop_guard();
    drop(slot);
    let response = result.await.map_err(|_| failed())?;
    guard.disarm();
    response
  }

  pub(crate) async fn shutdown(&self) {
    self.shutdown.cancel();
    for slot in [&self.reader, &self.writer] {
      if let Some(worker) = slot.lock().await.take() {
        let _ = worker.task.await;
      }
    }
  }
}

impl Worker {
  fn start(
    docker: &Docker,
    image: &str,
    ro: bool,
    stop: CancellationToken,
  ) -> Result<Self, ApiError> {
    let name =
      helper::name(if ro { "host-file-ro" } else { "host-file-rw" });
    let mount = if ro {
      super::host_mount()
    } else {
      "type=bind,src=/,dst=/host"
    };
    let mut cmd = Command::new(&docker.bin);
    cmd.args([
      "run",
      "--rm",
      "--pull",
      "never",
      "--name",
      &name,
      "--label",
      "wharf.temp=1",
      "--label",
      helper::LABEL,
      "-i",
      "--network",
      "none",
      "--log-driver",
      "none",
      "--mount",
      mount,
      "--entrypoint",
      "wharf-agent",
      image,
      "host-file-chunk",
    ]);
    if ro {
      cmd.arg("--read-only");
    }
    let child = cmd
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::null())
      .kill_on_drop(true)
      .spawn()
      .map_err(|_| failed())?;
    let (requests, rx) = mpsc::channel(PARALLEL);
    let task = tokio::spawn(run(
      docker.clone(),
      name,
      child,
      rx,
      stop.clone(),
    ));
    Ok(Self {
      requests,
      stop,
      task,
    })
  }
}

async fn run(
  docker: Docker,
  name: String,
  mut child: Child,
  requests: mpsc::Receiver<Request>,
  stop: CancellationToken,
) {
  let stdin = child.stdin.take().unwrap();
  let stdout = child.stdout.take().unwrap();
  let mut pending = HashMap::new();
  let error = tokio::select! {
    _ = stop.cancelled() => failed(),
    _ = child.wait() => failed(),
    e = exchange(stdin, stdout, requests, &mut pending) => e,
  };
  stop.cancel();
  let interrupted = !pending.is_empty();
  // 先唤醒所有等待者，不能让它们等 docker rm。
  for reply in pending.into_values() {
    let _ = reply.send(Err(error.clone()));
  }
  // exchange 结束已关闭 stdin。正常 EOF 由 --rm 回收，异常时还要处理迟到的 create。
  if interrupted
    || !matches!(timeout(Duration::from_secs(2), child.wait()).await, Ok(Ok(s)) if s.success())
  {
    let _ = child.start_kill();
    helper::force_remove(&docker, &name).await;
    let _ = timeout(Duration::from_secs(2), child.wait()).await;
  }
}

async fn exchange(
  mut stdin: ChildStdin,
  stdout: ChildStdout,
  mut requests: mpsc::Receiver<Request>,
  pending: &mut HashMap<u64, oneshot::Sender<Reply>>,
) -> ApiError {
  // 在 select 的多次轮询之间保留读了一半的帧。
  let replies =
    stream::unfold(BufReader::new(stdout), |mut out| async move {
      let mut line = Vec::new();
      let result = match (&mut out)
        .take((MAX_LINE + 1) as u64)
        .read_until(b'\n', &mut line)
        .await
      {
        Ok(_) => decode::<(u64, Reply)>(&line),
        Err(_) => Err(failed()),
      };
      Some((result, out))
    });
  tokio::pin!(replies);
  loop {
    tokio::select! {
      request = requests.recv(), if pending.len() < PARALLEL => {
        let Some(request) = request else { return failed() };
        pending.insert(request.id, request.reply);
        if stdin.write_all(&request.line).await.is_err() {
          return failed();
        }
      }
      response = replies.next() => {
        let (id, result) = match response {
          Some(Ok(pair)) => pair,
          Some(Err(e)) => return e,
          None => return failed(),
        };
        let Some(reply) = pending.remove(&id) else { return failed() };
        let _ = reply.send(result);
      }
      _ = tokio::time::sleep(IDLE), if pending.is_empty() => return failed(),
    }
  }
}

// 子进程只在收发完整的一行时持有标准流锁。四个线程可以同时读写不同文件。
fn serve(
  ro: bool,
  activity: &std::sync::mpsc::Sender<()>,
) -> anyhow::Result<()> {
  loop {
    let mut line = Vec::new();
    let n = std::io::stdin()
      .lock()
      .take((MAX_LINE + 1) as u64)
      .read_until(b'\n', &mut line)?;
    if n == 0 {
      return Ok(());
    }
    let (id, op): (u64, FilesOp) = decode(&line)?;
    activity.send(())?;
    let result = if ro == read_only(&op) {
      crate::files::handle_host(Path::new("/host"), op)
    } else {
      Err(ApiError::invalid("文件操作与助手的挂载权限不匹配"))
    };
    let response =
      encode(id, &result).or_else(|e| encode(id, &Reply::Err(e)))?;
    let mut out = std::io::stdout().lock();
    out.write_all(&response)?;
    out.flush()?;
    activity.send(())?;
  }
}

pub(crate) fn file_cli(ro: bool) -> anyhow::Result<()> {
  // 即使 docker 客户端异常消失且没有传递 EOF，容器也会自行退出。
  let (activity, events) = std::sync::mpsc::channel();
  for _ in 0..PARALLEL {
    let activity = activity.clone();
    std::thread::spawn(move || {
      if serve(ro, &activity).is_err() {
        std::process::exit(1);
      }
    });
  }
  drop(activity);
  while events.recv_timeout(IDLE).is_ok() {}
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::agent::HostInspect;

  fn fixture() -> (tempfile::TempDir, Docker, Workers) {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
      [ "$1" = run ] || exit 0
      echo "$*" >> starts
      while IFS= read -r line; do
        id=${line%%,*}
        body=${line#*,}
        case "$body" in
          *wait*) touch received; read -r ignored ;;
        esac
        printf '%s,{"Ok":%s}]\n' "$id" "${body%]}"
      done
    "#,
    );
    let workers = Workers::default();
    workers.image.set("test".to_owned()).unwrap();
    (dir, docker, workers)
  }

  fn inspect(path: &str) -> FilesOp {
    FilesOp::HostInspect {
      path: path.into(),
      inspect: HostInspect::Stat,
    }
  }

  #[tokio::test]
  async fn hundred_operations_start_one_helper() {
    let (dir, docker, workers) = fixture();
    for i in 0..100 {
      let path = format!("/{i}");
      let reply = workers
        .request(&docker, inspect(&path), &Ctx::detached())
        .await
        .unwrap();
      assert_eq!(reply["path"], path);
    }
    workers.shutdown().await;
    let starts =
      std::fs::read_to_string(dir.path().join("starts")).unwrap();
    assert_eq!(starts.lines().count(), 1);
    assert!(starts.contains("wharf-helper-host-file-ro-"));
    assert!(starts.contains("--network none"));
    assert!(starts.contains("dst=/host,readonly"));
  }

  #[tokio::test]
  async fn cancelled_request_cannot_supply_the_next_reply() {
    let (dir, docker, workers) = fixture();
    let ctx = Ctx::detached();
    let (result, ()) = tokio::join!(
      workers.request(&docker, inspect("/wait"), &ctx),
      async {
        timeout(Duration::from_secs(5), async {
          while !dir.path().join("received").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
          }
        })
        .await
        .unwrap();
        ctx.cancel.cancel();
      }
    );
    assert_eq!(result.unwrap_err().code, ErrorCode::Cancelled);
    let reply = workers
      .request(&docker, inspect("/next"), &Ctx::detached())
      .await
      .unwrap();
    assert_eq!(reply["path"], "/next");
    workers.shutdown().await;
  }
}
