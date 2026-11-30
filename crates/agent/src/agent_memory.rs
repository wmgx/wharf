use std::{fs, path::PathBuf};

use serde_json::Value;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, agent::AgentMemory, resources::UNLIMITED_MEMORY,
};

use crate::{
  docker::Docker,
  exec::Ctx,
  upgrade::{QUICK, inspect, self_container},
};

pub fn sample() -> (Option<(bool, u64)>, Option<u64>) {
  let cgroup =
    fs::read_to_string("/proc/self/cgroup")
      .ok()
      .and_then(|text| {
        let path =
          text.lines().find_map(|line| line.strip_prefix("0::/"))?;
        Some(PathBuf::from("/sys/fs/cgroup").join(path))
      });
  let cpu = cgroup
    .as_ref()
    .and_then(|p| {
      let stat = fs::read_to_string(p.join("cpu.stat")).ok()?;
      field(&stat, "usage_usec ").map(|n| (true, n))
    })
    .or_else(|| process_cpu().map(|n| (false, n)));
  let mem = cgroup
    .and_then(|p| fs::read_to_string(p.join("memory.current")).ok())
    .and_then(|m| m.trim().parse().ok())
    .or_else(|| {
      field(&fs::read_to_string("/proc/self/status").ok()?, "VmRSS:")
        .map(|kb| kb * 1024)
    });
  (cpu, mem)
}

fn field(text: &str, key: &str) -> Option<u64> {
  text
    .lines()
    .find_map(|l| l.strip_prefix(key))?
    .split_whitespace()
    .next()?
    .parse()
    .ok()
}

fn process_cpu() -> Option<u64> {
  let stat = fs::read_to_string("/proc/self/stat").ok()?;
  let mut fields =
    stat.rsplit_once(')')?.1.split_whitespace().skip(11);
  let user: u64 = fields.next()?.parse().ok()?;
  let sys: u64 = fields.next()?.parse().ok()?;
  let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
    .ok()?;
  (user + sys).saturating_mul(1_000_000).checked_div(hz)
}

pub async fn configure(
  docker: Docker,
  mut requests: watch::Receiver<Option<u64>>,
  status: watch::Sender<Option<AgentMemory>>,
  cancel: CancellationToken,
) {
  let ctx = Ctx {
    cancel: cancel.clone(),
    progress: None,
  };
  loop {
    tokio::select! {
      changed = requests.changed() => if changed.is_err() { break; },
      _ = cancel.cancelled() => break,
    }
    let wanted = *requests.borrow_and_update();
    let Some(wanted) = wanted else { continue };
    let mut limit = None;
    let error = apply(&docker, wanted, &mut limit, &ctx)
      .await
      .err()
      .map(|e| {
        tracing::warn!("设置 agent 内存上限失败：{}", e.message);
        e.message
      });
    status.send_replace(Some(AgentMemory { limit, error }));
  }
}

fn limits(config: &Value) -> (u64, i64) {
  (
    config
      .pointer("/HostConfig/Memory")
      .and_then(Value::as_u64)
      .unwrap_or(0),
    config
      .pointer("/HostConfig/MemorySwap")
      .and_then(Value::as_i64)
      .unwrap_or(0),
  )
}

fn memory_applied(memory: u64, swap: i64, wanted: u64) -> bool {
  if wanted == 0 {
    (memory == 0 || memory >= UNLIMITED_MEMORY) && swap <= 0
  } else {
    memory == wanted && swap <= 0
  }
}

async fn apply(
  docker: &Docker,
  wanted: u64,
  observed: &mut Option<u64>,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  let id = self_container()?;
  apply_with_id(docker, &id, wanted, observed, ctx).await
}

async fn apply_with_id(
  docker: &Docker,
  id: &str,
  wanted: u64,
  observed: &mut Option<u64>,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  let (memory, swap) = limits(&inspect(docker, id, ctx).await?);
  let display_limit =
    |mem| if mem >= UNLIMITED_MEMORY { 0 } else { mem };
  *observed = Some(display_limit(memory));
  if memory_applied(memory, swap, wanted) {
    return Ok(());
  }
  let target = if wanted == 0 {
    UNLIMITED_MEMORY
  } else {
    wanted
  };
  let target_str = target.to_string();
  let mut out = docker
    .cmd()
    .args([
      "update",
      "--memory",
      &target_str,
      "--memory-swap",
      "-1",
      id,
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?;
  if !out.success
    && swap == 0
    && out.stderr.to_ascii_lowercase().contains("swap")
  {
    out = docker
      .cmd()
      .args(["update", "--memory", &target_str, id])
      .timeout(QUICK)
      .run(ctx)
      .await?;
  }
  let out = out.check("docker update")?;
  let (memory, swap) = limits(&inspect(docker, id, ctx).await?);
  *observed = Some(display_limit(memory));
  if !memory_applied(memory, swap, wanted) {
    return Err(ApiError::invalid(format!(
      "Docker 未应用内存上限 {}",
      out.stderr.trim()
    )));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn allows_swap_and_tolerates_missing_swapaccount() {
    let (dir, docker) = crate::docker::fake_docker(
      r#"
state="$WHARF_TEST_STATE"
case "$1" in
  inspect)
    mem=0
    [ -f "$state" ] && mem="$(cat "$state")"
    printf '[{"HostConfig":{"Memory":%s,"MemorySwap":0}}]\n' "$mem"
    ;;
  update)
    printf '%s\n' "$*" > "$state.args"
    shift
    mem=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --memory) mem="$2"; shift 2 ;;
        --memory-swap) shift 2 ;;
        *) shift ;;
      esac
    done
    printf '%s' "$mem" > "$state"
    printf 'Your kernel does not support swap limit capabilities.\n' >&2
    ;;
  *) exit 1 ;;
esac
"#,
    );
    let state_file = dir.path().join("mem-state");
    // 通过 wrapper 脚本注入状态文件路径，避免污染全局环境变量。
    let wrapper = dir.path().join("docker-wrap");
    std::fs::write(
      &wrapper,
      format!(
        "#!/bin/sh\nWHARF_TEST_STATE='{}' exec '{}' \"$@\"\n",
        state_file.display(),
        docker.bin
      ),
    )
    .unwrap();
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(
        &wrapper,
        std::fs::Permissions::from_mode(0o755),
      )
      .unwrap();
    }
    let docker = Docker {
      bin: wrapper.to_string_lossy().into_owned(),
      data_dir: docker.data_dir,
    };

    let wanted = 256 * 1024 * 1024;
    let mut observed = None;
    apply_with_id(
      &docker,
      "wharf-agent",
      wanted,
      &mut observed,
      &Ctx::detached(),
    )
    .await
    .unwrap();
    assert_eq!(observed, Some(wanted));
    let args = std::fs::read_to_string(format!(
      "{}.args",
      state_file.display()
    ))
    .unwrap();
    assert!(
      args.contains("--memory-swap -1"),
      "应放开 swap 上限而非锁死为 memory，实际参数：{args}"
    );
    assert!(memory_applied(wanted, 0, wanted));
    assert!(memory_applied(wanted, -1, wanted));
    assert!(!memory_applied(wanted, wanted as i64, wanted));
  }
}
