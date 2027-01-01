//! 计划空跑只读校验：只读 `/proc`、`statvfs`、`lstat` 和 `docker compose -f - config --quiet`，
//! 不拉镜像、不建容器、不写宿主机文件。

use std::{
  collections::BTreeSet,
  io::ErrorKind,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  path::{Component, Path, PathBuf},
  time::Duration,
};

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    Listen, PlanPreflightJob, PlanPreflightResult,
    PreflightComposeCheck, PreflightComposeResult,
    PreflightMountKind, PreflightMountPath, PreflightMountResult,
    PreflightMountState,
  },
};

use crate::{docker::Docker, exec::Ctx};

const DOCKER_TIMEOUT: Duration = Duration::from_secs(5);
const COMPOSE_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_COMPOSE_ERR_CHARS: usize = 400;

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
    let srv = Path::new("/srv");
    let primary = if srv.is_dir() { srv } else { &docker.data_dir };
    result.disk = crate::report::disk_stat(primary)
      .or_else(|| crate::report::disk_stat(&docker.data_dir))
      .map(|(disk, _)| disk);
    result.docker_disk = crate::report::docker_disk(&docker.data_dir);
  }
  if job.check_ports {
    match collect_ports(docker, ctx).await {
      Ok(listens) => result.listens = Some(listens),
      Err(reason) => result.ports_error = Some(reason),
    }
  }
  if !job.mount_paths.is_empty() {
    let in_container = is_containerized();
    let mountinfo = if in_container {
      std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
    } else {
      String::new()
    };
    let mut mounts = Vec::with_capacity(job.mount_paths.len());
    for item in &job.mount_paths {
      if ctx.cancel.is_cancelled() {
        return Err(ApiError::new(
          ErrorCode::Cancelled,
          "计划空跑校验已取消",
        ));
      }
      mounts.push(check_mount(item, in_container, &mountinfo));
    }
    result.mounts = mounts;
  }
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

fn is_containerized() -> bool {
  Path::new("/.dockerenv").exists()
    || Path::new("/run/.containerenv").exists()
}

async fn host_network_in_container(
  docker: &Docker,
  ctx: &Ctx,
) -> bool {
  let Ok(id) = crate::upgrade::self_container() else {
    return false;
  };
  crate::upgrade::inspect(docker, &id, ctx)
    .await
    .ok()
    .is_some_and(|v| v["HostConfig"]["NetworkMode"] == "host")
}

async fn collect_ports(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<Vec<Listen>, String> {
  if is_containerized()
    && !host_network_in_container(docker, ctx).await
  {
    return Err(
      "agent 未以 host 网络运行，无法在不建容器的前提下读取宿主机监听端口"
        .into(),
    );
  }
  let tcp = std::fs::read_to_string("/proc/net/tcp")
    .map_err(|e| format!("无法读取 /proc/net/tcp：{e}"))?;
  let tcp6 =
    std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
  let udp =
    std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
  let udp6 =
    std::fs::read_to_string("/proc/net/udp6").unwrap_or_default();
  let range = ephemeral_range(
    &std::fs::read_to_string(
      "/proc/sys/net/ipv4/ip_local_port_range",
    )
    .unwrap_or_default(),
  );

  let mut listens = Vec::new();
  for addr in crate::diagnose::parse_tcp(&tcp)
    .into_iter()
    .chain(crate::diagnose::parse_tcp(&tcp6))
  {
    listens.push(Listen {
      proto: "tcp".into(),
      addr: addr.ip().to_string(),
      port: addr.port(),
      ..Default::default()
    });
  }
  for addr in parse_udp(&udp).into_iter().chain(parse_udp(&udp6)) {
    listens.push(Listen {
      proto: "udp".into(),
      addr: addr.ip().to_string(),
      port: addr.port(),
      ..Default::default()
    });
  }

  let mut explicit = vec![false; listens.len()];
  if let Ok(ids_out) = docker
    .cmd()
    .args(["ps", "-q"])
    .timeout(DOCKER_TIMEOUT)
    .run(ctx)
    .await
    && ids_out.success
  {
    let ids: Vec<&str> = ids_out.stdout.split_whitespace().collect();
    if !ids.is_empty()
      && let Ok(out) = docker
        .cmd()
        .arg("inspect")
        .args(ids)
        .timeout(DOCKER_TIMEOUT)
        .run(ctx)
        .await
      && let Ok(values) =
        serde_json::from_str::<Vec<Value>>(&out.stdout)
      && (out.success || !values.is_empty())
    {
      attribute_docker_ports(&mut listens, &mut explicit, &values);
    }
  }

  let mut explicit_iter = explicit.into_iter();
  listens.retain(|l| {
    let is_explicit = explicit_iter.next().unwrap_or(false);
    is_explicit
      || !(l.proto == "udp" && (range.0..=range.1).contains(&l.port))
  });

  let mut seen = BTreeSet::new();
  listens.retain(|l| {
    seen.insert((
      l.proto.clone(),
      l.addr.clone(),
      l.port,
      l.container.clone(),
      l.project.clone(),
    ))
  });
  Ok(listens)
}

fn attribute_docker_ports(
  listens: &mut Vec<Listen>,
  explicit: &mut Vec<bool>,
  containers: &[Value],
) {
  for v in containers {
    let name = v["Name"]
      .as_str()
      .unwrap_or("")
      .trim_start_matches('/')
      .to_string();
    let project = v["Config"]["Labels"]["com.docker.compose.project"]
      .as_str()
      .map(str::to_string);
    let Some(ports) = v["NetworkSettings"]["Ports"].as_object()
    else {
      continue;
    };
    for (key, bindings) in ports {
      let Some((_, proto)) = key.split_once('/') else {
        continue;
      };
      let is_explicit_binding = v["HostConfig"]["PortBindings"]
        .get(key)
        .is_some_and(|b| !b.is_null());
      for b in bindings.as_array().into_iter().flatten() {
        let Some(port) =
          b["HostPort"].as_str().and_then(|p| p.parse::<u16>().ok())
        else {
          continue;
        };
        let raw_ip = b["HostIp"]
          .as_str()
          .filter(|s| !s.is_empty())
          .unwrap_or("0.0.0.0");
        let addr = raw_ip.split('%').next().unwrap_or(raw_ip);
        let mut matched = false;
        for (listen, exp) in
          listens.iter_mut().zip(explicit.iter_mut())
        {
          if listen.proto == proto
            && listen.port == port
            && (listen.addr == addr
              || listen.addr == "*"
              || (addr == "0.0.0.0" && listen.addr == "::"))
          {
            listen.container = Some(name.clone());
            listen.project = project.clone();
            *exp |= is_explicit_binding;
            matched = true;
          }
        }
        // 关闭 docker-proxy 时 /proc/net 不会看到发布端口，用 Docker 实际绑定补齐。
        if !matched {
          explicit.push(is_explicit_binding);
          listens.push(Listen {
            proto: proto.into(),
            addr: addr.into(),
            port,
            container: Some(name.clone()),
            project: project.clone(),
            ..Default::default()
          });
        }
      }
    }
  }
}

fn ephemeral_range(text: &str) -> (u16, u16) {
  let mut parts = text.split_whitespace();
  match (
    parts.next().and_then(|p| p.parse().ok()),
    parts.next().and_then(|p| p.parse().ok()),
  ) {
    (Some(start), Some(end)) if start <= end => (start, end),
    _ => (32768, 60999),
  }
}

/// 解析 Linux `/proc/net/udp` 和 `/proc/net/udp6` 中处于未连接监听态（`07`、远端端口 0）的套接字。
pub(crate) fn parse_udp(text: &str) -> Vec<SocketAddr> {
  text
    .lines()
    .filter_map(|line| {
      let mut cols = line.split_whitespace();
      let local = cols.nth(1)?;
      let remote = cols.next()?;
      let state = cols.next()?;
      if state != "07" {
        return None;
      }
      let (_, remote_port) = remote.split_once(':')?;
      if u16::from_str_radix(remote_port, 16).ok()? != 0 {
        return None;
      }
      let (hex, port) = local.split_once(':')?;
      let port = u16::from_str_radix(port, 16).ok()?;
      if port == 0 {
        return None;
      }
      let ip = parse_proc_ip(hex)?;
      Some(SocketAddr::new(ip, port))
    })
    .collect()
}

fn parse_proc_ip(hex: &str) -> Option<IpAddr> {
  match hex.len() {
    8 => Some(IpAddr::V4(Ipv4Addr::from(
      u32::from_str_radix(hex, 16).ok()?.to_le_bytes(),
    ))),
    32 if hex.is_ascii() => {
      let mut bytes = [0u8; 16];
      for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
        let word =
          u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        chunk.copy_from_slice(&word.to_le_bytes());
      }
      let ip = Ipv6Addr::from(bytes);
      Some(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4))
    }
    _ => None,
  }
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
    // 容器根挂载通常是 overlay；若非虚拟/叠层根挂载则视为可见。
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

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_udp_extracts_listening_sockets_and_skips_connected() {
    let proc_udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 100 2 0 0
   1: 0100007F:1F90 0200007F:0035 01 00000000:00000000 00:00000000 00000000     0        0 101 2 0 0
   2: 0100007F:2328 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 102 2 0 0
";
    let addrs = parse_udp(proc_udp);
    assert_eq!(
      addrs,
      vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9000),
      ]
    );
  }

  #[test]
  fn host_path_visibility_matches_container_mountinfo() {
    let mountinfo = "\
101 99 0:50 / / rw,relatime - overlay overlay rw
102 101 8:1 /srv /srv rw,relatime - ext4 /dev/sda1 rw
103 101 8:1 /var/lib/wharf /var/lib/wharf rw,relatime - ext4 /dev/sda1 rw
104 101 0:5 / /proc rw,nosuid - proc proc rw
";
    assert!(host_path_visible_in_container(
      "/srv/app/data",
      mountinfo
    ));
    assert!(host_path_visible_in_container(
      "/var/lib/wharf/projects",
      mountinfo
    ));
    assert!(!host_path_visible_in_container("/mnt/media", mountinfo));
    assert!(!host_path_visible_in_container("/opt/data", mountinfo));
    assert!(!host_path_visible_in_container("/proc/1", mountinfo));
  }

  #[test]
  fn check_mount_detects_missing_dir_file_and_symlink() {
    let root = tempfile::tempdir_in(
      std::env::temp_dir().canonicalize().unwrap(),
    )
    .unwrap();
    let dir = root.path().join("okdir");
    std::fs::create_dir(&dir).unwrap();
    let file = root.path().join("regular");
    std::fs::write(&file, "x").unwrap();
    let link = root.path().join("sym");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let missing = root.path().join("nope");

    let run_one = |p: &Path, kind: PreflightMountKind| {
      check_mount(
        &PreflightMountPath {
          address: "service/app".into(),
          path: p.display().to_string(),
          kind,
          must_exist: kind == PreflightMountKind::ExternalDir,
        },
        false,
        "",
      )
    };

    assert_eq!(
      run_one(&dir, PreflightMountKind::ExternalDir).state,
      PreflightMountState::Ok
    );
    assert_eq!(
      run_one(&missing, PreflightMountKind::ExternalDir).state,
      PreflightMountState::Missing
    );
    assert_eq!(
      run_one(&file, PreflightMountKind::ExternalDir).state,
      PreflightMountState::NotDir
    );
    assert_eq!(
      run_one(&link, PreflightMountKind::ExternalDir).state,
      PreflightMountState::NotDir
    );
    assert_eq!(
      run_one(&file, PreflightMountKind::ComposeBind).state,
      PreflightMountState::Ok
    );
    assert_eq!(
      run_one(&missing, PreflightMountKind::ComposeBind).state,
      PreflightMountState::Missing
    );
  }

  #[tokio::test]
  async fn compose_check_validates_via_stdin_without_temp_files() {
    let (_dir, docker) = crate::docker::fake_docker(
      r#"
if [ "$1" = "compose" ] && [ "$4" = "-f" ] && [ "$5" = "-" ] && [ "$6" = "config" ] && [ "$7" = "--quiet" ]; then
  body=$(cat)
  if printf '%s' "$body" | grep -q "BAD_SYNTAX"; then
    echo "services.web Additional property BAD_SYNTAX is not allowed" >&2
    exit 1
  fi
  exit 0
fi
echo "unexpected args: $*" >&2
exit 2
"#,
    );
    let ok = check_compose(
      &docker,
      &PreflightComposeCheck {
        address: "service/app".into(),
        project: "app".into(),
        compose: "services:\n  web:\n    image: nginx:1\n".into(),
      },
      &Ctx::detached(),
    )
    .await
    .unwrap();
    assert!(ok.ok);
    assert!(ok.error.is_none());

    let bad = check_compose(
      &docker,
      &PreflightComposeCheck {
        address: "service/app".into(),
        project: "app".into(),
        compose: "services:\n  web:\n    BAD_SYNTAX: 1\n".into(),
      },
      &Ctx::detached(),
    )
    .await
    .unwrap();
    assert!(!bad.ok);
    assert!(
      bad
        .error
        .as_deref()
        .is_some_and(|e| e.contains("BAD_SYNTAX"))
    );
  }
}
