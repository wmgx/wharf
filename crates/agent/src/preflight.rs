//! 计划空跑只读校验：只读 `/proc`、`statvfs`、`lstat`、精简 `docker ps --format`
//! 和 `docker compose -f - config --quiet`，不拉镜像、不建容器、不写宿主机文件。
//! 文件系统系统调用放进受并发上限（2）与单项超时约束的 `spawn_blocking`，挂死挂载不拖住心跳。

use std::{
  io::ErrorKind,
  path::{Component, Path, PathBuf},
  sync::{Arc, OnceLock},
  time::Duration,
};

use tokio::sync::Semaphore;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    PlanPreflightJob, PlanPreflightResult, PreflightComposeCheck,
    PreflightComposeResult, PreflightMountKind, PreflightMountPath,
    PreflightMountResult, PreflightMountState,
  },
};

use crate::{docker::Docker, exec::Ctx};

mod ports;
#[cfg(test)]
mod tests;

const DOCKER_TIMEOUT: Duration = Duration::from_secs(5);
const COMPOSE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_COMPOSE_ERR_CHARS: usize = 400;
const MAX_FS_PROBES: usize = 2;
const FS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

static FS_PROBE_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn fs_probe_sem() -> &'static Arc<Semaphore> {
  FS_PROBE_SEM.get_or_init(|| Arc::new(Semaphore::new(MAX_FS_PROBES)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FsProbeError {
  TimedOut,
  Cancelled,
}

pub(super) async fn run_fs_probe<T, F>(
  ctx: &Ctx,
  f: F,
) -> Result<T, FsProbeError>
where
  T: Send + 'static,
  F: FnOnce() -> T + Send + 'static,
{
  run_fs_probe_with(fs_probe_sem(), FS_PROBE_TIMEOUT, ctx, f).await
}

async fn run_fs_probe_with<T, F>(
  sem: &Arc<Semaphore>,
  timeout: Duration,
  ctx: &Ctx,
  f: F,
) -> Result<T, FsProbeError>
where
  T: Send + 'static,
  F: FnOnce() -> T + Send + 'static,
{
  let deadline = tokio::time::Instant::now() + timeout;
  // 许可移入阻塞闭包内，挂死的 NFS/FUSE 阻塞线程在返回前不会释放名额，防止阻塞线程无限堆积。
  let permit = tokio::select! {
    biased;
    _ = ctx.cancel.cancelled() => return Err(FsProbeError::Cancelled),
    res = tokio::time::timeout_at(deadline, sem.clone().acquire_owned()) => match res {
      Ok(Ok(permit)) => permit,
      _ => return Err(FsProbeError::TimedOut),
    },
  };
  let mut handle = tokio::task::spawn_blocking(move || {
    let _permit = permit;
    f()
  });
  tokio::select! {
    biased;
    _ = ctx.cancel.cancelled() => Err(FsProbeError::Cancelled),
    res = tokio::time::timeout_at(deadline, &mut handle) => match res {
      Ok(Ok(value)) => Ok(value),
      _ => Err(FsProbeError::TimedOut),
    },
  }
}

pub async fn run(
  docker: &Docker,
  job: &PlanPreflightJob,
  ctx: &Ctx,
) -> Result<PlanPreflightResult, ApiError> {
  if ctx.cancel.is_cancelled() {
    return Err(ApiError::new(
      ErrorCode::Cancelled,
      "计划空跑校验已取消",
    ));
  }
  let mut result = PlanPreflightResult::default();
  if job.check_disk {
    let data_dir = docker.data_dir.clone();
    match run_fs_probe(ctx, move || {
      let srv = Path::new("/srv");
      let primary = if srv.is_dir() {
        srv
      } else {
        data_dir.as_path()
      };
      let disk = crate::report::disk_stat(primary)
        .or_else(|| crate::report::disk_stat(&data_dir))
        .map(|(disk, _)| disk);
      let docker_disk = crate::report::docker_disk(&data_dir);
      (disk, docker_disk)
    })
    .await
    {
      Ok((disk, docker_disk)) => {
        result.disk = disk;
        result.docker_disk = docker_disk;
      }
      Err(FsProbeError::TimedOut) => {}
      Err(FsProbeError::Cancelled) => {
        return Err(ApiError::new(
          ErrorCode::Cancelled,
          "计划空跑校验已取消",
        ));
      }
    }
  }
  if job.check_ports {
    match ports::collect_ports(docker, ctx).await {
      Ok(listens) => result.listens = Some(listens),
      Err(reason) => {
        if ctx.cancel.is_cancelled() {
          return Err(ApiError::new(
            ErrorCode::Cancelled,
            "计划空跑校验已取消",
          ));
        }
        result.ports_error = Some(reason);
      }
    }
  }
  if !job.mount_paths.is_empty() {
    let env_info = run_fs_probe(ctx, || {
      let in_container = is_containerized();
      let mountinfo = if in_container {
        std::fs::read_to_string("/proc/self/mountinfo")
          .unwrap_or_default()
      } else {
        String::new()
      };
      (in_container, Arc::new(mountinfo))
    })
    .await;
    let (in_container, mountinfo) = match env_info {
      Ok(pair) => pair,
      Err(FsProbeError::TimedOut) => {
        result.mounts = job
          .mount_paths
          .iter()
          .map(|item| PreflightMountResult {
            address: item.address.clone(),
            path: item.path.clone(),
            kind: item.kind,
            must_exist: item.must_exist,
            state: PreflightMountState::Unreachable,
            detail: Some("宿主机挂载信息读取超时".into()),
          })
          .collect();
        return finish_compose(docker, job, ctx, result).await;
      }
      Err(FsProbeError::Cancelled) => {
        return Err(ApiError::new(
          ErrorCode::Cancelled,
          "计划空跑校验已取消",
        ));
      }
    };
    let mut mounts = Vec::with_capacity(job.mount_paths.len());
    for item in &job.mount_paths {
      let item_owned = item.clone();
      let mountinfo_ref = mountinfo.clone();
      match run_fs_probe(ctx, move || {
        check_mount(&item_owned, in_container, &mountinfo_ref)
      })
      .await
      {
        Ok(res) => mounts.push(res),
        Err(FsProbeError::TimedOut) => {
          mounts.push(PreflightMountResult {
            address: item.address.clone(),
            path: item.path.clone(),
            kind: item.kind,
            must_exist: item.must_exist,
            state: PreflightMountState::Unreachable,
            detail: Some("宿主机路径探测超时".into()),
          });
        }
        Err(FsProbeError::Cancelled) => {
          return Err(ApiError::new(
            ErrorCode::Cancelled,
            "计划空跑校验已取消",
          ));
        }
      }
    }
    result.mounts = mounts;
  }
  finish_compose(docker, job, ctx, result).await
}

async fn finish_compose(
  docker: &Docker,
  job: &PlanPreflightJob,
  ctx: &Ctx,
  mut result: PlanPreflightResult,
) -> Result<PlanPreflightResult, ApiError> {
  if !job.compose_checks.is_empty() {
    let mut checks = Vec::with_capacity(job.compose_checks.len());
    for item in &job.compose_checks {
      if ctx.cancel.is_cancelled() {
        return Err(ApiError::new(
          ErrorCode::Cancelled,
          "计划空跑校验已取消",
        ));
      }
      checks.push(check_compose(docker, item, ctx).await?);
    }
    result.compose = checks;
  }
  Ok(result)
}

pub(super) fn is_containerized() -> bool {
  Path::new("/.dockerenv").exists()
    || Path::new("/run/.containerenv").exists()
}

/// 判断容器内的 agent 是否直接挂载了目标宿主机路径（不借助临时容器）。
pub(crate) fn host_path_visible_in_container(
  path: &str,
  mountinfo: &str,
) -> bool {
  let clean = path.trim_end_matches('/');
  let clean = if clean.is_empty() { "/" } else { clean };
  let mut best: Option<(&str, &str)> = None;
  for line in mountinfo.lines() {
    let Some((left, right)) = line.split_once(" - ") else {
      continue;
    };
    let Some(mount_point) = left.split_whitespace().nth(4) else {
      continue;
    };
    let Some(fstype) = right.split_whitespace().next() else {
      continue;
    };
    let matches = mount_point == "/"
      || clean == mount_point
      || clean
        .strip_prefix(mount_point)
        .is_some_and(|rest| rest.starts_with('/'));
    if !matches {
      continue;
    }
    if best.is_none_or(|(prev, _)| mount_point.len() > prev.len()) {
      best = Some((mount_point, fstype));
    }
  }
  let Some((mount_point, fstype)) = best else {
    return false;
  };
  if mount_point == "/" {
    return !matches!(fstype, "overlay" | "tmpfs" | "rootfs");
  }
  !matches!(
    mount_point,
    "/proc"
      | "/sys"
      | "/dev"
      | "/etc/hosts"
      | "/etc/resolv.conf"
      | "/etc/hostname"
  ) && !matches!(
    fstype,
    "proc" | "sysfs" | "devpts" | "cgroup" | "cgroup2" | "overlay"
  )
}

fn check_mount(
  item: &PreflightMountPath,
  in_container: bool,
  mountinfo: &str,
) -> PreflightMountResult {
  let make = |state, detail| PreflightMountResult {
    address: item.address.clone(),
    path: item.path.clone(),
    kind: item.kind,
    must_exist: item.must_exist,
    state,
    detail,
  };
  let raw = item.path.trim();
  if !raw.starts_with('/')
    || raw.contains(['\0', '\n'])
    || Path::new(raw)
      .components()
      .any(|c| matches!(c, Component::ParentDir))
  {
    return make(
      PreflightMountState::NotDir,
      Some("路径不合法".into()),
    );
  }
  if in_container && !host_path_visible_in_container(raw, mountinfo) {
    return make(
      PreflightMountState::Unreachable,
      Some("agent 容器未挂载该宿主机路径".into()),
    );
  }
  check_mount_fs(Path::new(raw), item.kind, make)
}

fn check_mount_fs(
  path: &Path,
  kind: PreflightMountKind,
  make: impl Fn(
    PreflightMountState,
    Option<String>,
  ) -> PreflightMountResult,
) -> PreflightMountResult {
  match kind {
    PreflightMountKind::ComposeBind => {
      match std::fs::metadata(path) {
        Ok(_) => make(PreflightMountState::Ok, None),
        Err(e) if e.kind() == ErrorKind::NotFound => {
          make(PreflightMountState::Missing, None)
        }
        Err(e) => {
          make(PreflightMountState::NotDir, Some(e.to_string()))
        }
      }
    }
    PreflightMountKind::ExternalDir
    | PreflightMountKind::ManagedDir => {
      let mut current = PathBuf::from("/");
      let mut depth = 0usize;
      for part in path.components() {
        match part {
          Component::RootDir | Component::CurDir => continue,
          Component::Normal(seg) => {
            depth += 1;
            current.push(seg);
          }
          _ => {
            return make(
              PreflightMountState::NotDir,
              Some("路径不合法".into()),
            );
          }
        }
        match std::fs::symlink_metadata(&current) {
          Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
              return make(
                PreflightMountState::NotDir,
                Some(format!("{} 是符号链接", current.display())),
              );
            }
            if !ft.is_dir() {
              return make(
                PreflightMountState::NotDir,
                Some(format!("{} 不是目录", current.display())),
              );
            }
          }
          Err(e) if e.kind() == ErrorKind::NotFound => {
            let detail = (kind == PreflightMountKind::ManagedDir
              && depth == 1)
              .then(|| {
                format!("根目录 {} 不存在", current.display())
              });
            return make(PreflightMountState::Missing, detail);
          }
          Err(e) => {
            return make(
              PreflightMountState::NotDir,
              Some(format!("无法访问 {}：{e}", current.display())),
            );
          }
        }
      }
      make(PreflightMountState::Ok, None)
    }
  }
}

async fn check_compose(
  docker: &Docker,
  item: &PreflightComposeCheck,
  ctx: &Ctx,
) -> Result<PreflightComposeResult, ApiError> {
  wharf_api_types::validate_name("服务", &item.project)?;
  let quiet = Ctx {
    progress: None,
    cancel: ctx.cancel.clone(),
  };
  let cwd = if docker.data_dir.is_dir() {
    docker.data_dir.as_path()
  } else {
    Path::new("/")
  };
  let out = docker
    .cmd()
    .args([
      "compose",
      "-p",
      &item.project,
      "-f",
      "-",
      "config",
      "--quiet",
    ])
    .cwd(cwd)
    .input(item.compose.as_bytes().to_vec())
    .timeout(COMPOSE_TIMEOUT)
    .run(&quiet)
    .await?;
  if out.success {
    return Ok(PreflightComposeResult {
      address: item.address.clone(),
      ok: true,
      error: None,
    });
  }
  let raw = crate::exec::tail_lines(&out.stderr, 4);
  let raw = if raw.is_empty() {
    crate::exec::tail_lines(&out.stdout, 4)
  } else {
    raw
  };
  let msg = if raw.is_empty() {
    "docker compose config 校验失败".to_string()
  } else {
    truncate_chars(&raw, MAX_COMPOSE_ERR_CHARS)
  };
  Ok(PreflightComposeResult {
    address: item.address.clone(),
    ok: false,
    error: Some(msg),
  })
}

fn truncate_chars(text: &str, max: usize) -> String {
  let mut chars = text.chars();
  let taken: String = chars.by_ref().take(max).collect();
  if chars.next().is_some() {
    format!("{taken}…")
  } else {
    taken
  }
}
