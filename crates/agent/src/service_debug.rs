//! 无侵入临时排障侧车容器（8.71）：共享目标容器网络命名空间，只读、降权、受限资源并保证回收。

use std::{
  collections::BTreeSet,
  path::Path,
  time::{Duration, Instant},
};

use wharf_api_types::{
  ApiError,
  agent::{ServiceDebugJob, ServiceDebugResult},
  validate_container_name, validate_name,
};

use crate::{docker::Docker, exec::Ctx};

pub(crate) const DEFAULT_IMAGE: &str = "nicolaka/netshoot:latest";
pub(crate) const DEFAULT_TIMEOUT_SECS: u32 = 30;
pub(crate) const MAX_TIMEOUT_SECS: u32 = 120;
const QUICK: Duration = Duration::from_secs(5);
const OUTPUT_LIMIT: usize = 64 * 1024;
const DEFAULT_SHELL_CMD: &str =
  "ip addr && (ss -tlnp 2>/dev/null || ss -tln)";

fn validate_image(raw: &str) -> Result<&str, ApiError> {
  let image = raw.trim();
  if image.is_empty()
    || image.len() > 256
    || image.starts_with('-')
    || image.chars().any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(ApiError::invalid(format!(
      "调试镜像名称不合法：{raw}"
    )));
  }
  Ok(image)
}

async fn find_running_target(
  docker: &Docker,
  project: &str,
  container: Option<&str>,
  ctx: &Ctx,
) -> Result<(String, String), ApiError> {
  validate_name("service", project)?;
  if let Some(c) = container {
    validate_container_name(c)?;
  }
  let dir = docker.project_dir(project);
  let out = docker
    .cmd()
    .args([
      "ps",
      "--no-trunc",
      "--filter",
      &format!("label=com.docker.compose.project={project}"),
      "--filter",
      "status=running",
      "--format",
      "{{.ID}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.project.working_dir\"}}",
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("查找运行中的目标容器")?;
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
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect::<Vec<_>>()
    .join("、");
  let choices: Vec<_> = containers
    .into_iter()
    .filter(|(_, name)| container.is_none_or(|c| c == *name))
    .collect();
  match choices.as_slice() {
    [(id, name)] => Ok((id.to_string(), name.to_string())),
    [] => {
      let mut err = ApiError::not_found(format!(
        "服务 {project} 没有匹配的运行中容器"
      ));
      if !names.is_empty() {
        err = err.with_hint(format!("运行中的子容器：{names}"));
      }
      Err(err)
    }
    _ => Err(
      ApiError::invalid(format!(
        "服务 {project} 有多个运行中容器，无法自动选择"
      ))
      .with_hint(format!("用 --container 指定子容器：{names}")),
    ),
  }
}

pub(crate) fn build_debug_args(
  target_id: &str,
  project: &str,
  image: &str,
  mount_data: bool,
  command: &[String],
) -> Vec<String> {
  let mut args = vec![
    "--network".to_string(),
    format!("container:{target_id}"),
    "--read-only".to_string(),
    "--tmpfs".to_string(),
    "/tmp:rw,noexec,nosuid,size=32m".to_string(),
    "--cap-drop".to_string(),
    "ALL".to_string(),
    "--security-opt".to_string(),
    "no-new-privileges".to_string(),
    "--memory".to_string(),
    "128m".to_string(),
    "--pids-limit".to_string(),
    "64".to_string(),
  ];
  if mount_data {
    args.push("-v".to_string());
    args.push(format!("/srv/{project}:/data:ro"));
  }
  args.push("--".to_string());
  args.push(image.to_string());
  if command.is_empty() {
    args.push("sh".to_string());
    args.push("-c".to_string());
    args.push(DEFAULT_SHELL_CMD.to_string());
  } else {
    args.extend(command.iter().cloned());
  }
  args
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
  if s.len() <= max_bytes {
    return (s.to_string(), false);
  }
  let mut end = max_bytes;
  while end > 0 && !s.is_char_boundary(end) {
    end -= 1;
  }
  (s[..end].to_string(), true)
}

pub async fn run(
  docker: &Docker,
  job: ServiceDebugJob,
  ctx: &Ctx,
) -> Result<ServiceDebugResult, ApiError> {
  let (target_id, target_name) = find_running_target(
    docker,
    &job.project,
    job.container.as_deref(),
    ctx,
  )
  .await?;
  let image = match job
    .image
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  {
    Some(img) => validate_image(img)?,
    None => DEFAULT_IMAGE,
  };
  if job.mount_data {
    let host_dir = Path::new("/srv").join(&job.project);
    let meta =
      std::fs::symlink_metadata(&host_dir).map_err(|_| {
        ApiError::not_found(format!(
          "服务 {} 的托管数据目录 {} 不存在",
          job.project,
          host_dir.display()
        ))
      })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
      return Err(ApiError::invalid(format!(
        "数据目录 {} 不是受托管的普通目录",
        host_dir.display()
      )));
    }
  }
  let timeout_secs = if job.timeout_secs == 0 {
    DEFAULT_TIMEOUT_SECS
  } else {
    job.timeout_secs.clamp(1, MAX_TIMEOUT_SECS)
  };
  let helper_name = crate::helper::name("debug");
  let args = build_debug_args(
    &target_id,
    &job.project,
    image,
    job.mount_data,
    &job.command,
  );
  let cmd = crate::helper::run_cmd(docker, &helper_name)
    .args(args)
    .timeout(Duration::from_secs(u64::from(timeout_secs)));
  let started = Instant::now();
  let out =
    crate::helper::run_and_cleanup(docker, &helper_name, cmd, ctx)
      .await?;
  let (stdout, out_trunc) = truncate_utf8(&out.stdout, OUTPUT_LIMIT);
  let (stderr, err_trunc) = truncate_utf8(&out.stderr, OUTPUT_LIMIT);
  let exit_code = out.code.unwrap_or(if out.success { 0 } else { 1 });
  Ok(ServiceDebugResult {
    container: target_name,
    image: image.to_string(),
    exit_code,
    stdout,
    stderr,
    truncated: out_trunc || err_trunc,
    duration_ms: started.elapsed().as_millis() as u64,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn build_debug_args_enforces_hardened_netns_and_ro_data_mount() {
    let args = build_debug_args(
      "abcdef012345",
      "demo",
      DEFAULT_IMAGE,
      false,
      &[],
    );
    assert!(args.windows(2).any(|w| {
      w[0] == "--network" && w[1] == "container:abcdef012345"
    }));
    assert!(args.iter().any(|a| a == "--read-only"));
    assert!(
      args
        .windows(2)
        .any(|w| w[0] == "--cap-drop" && w[1] == "ALL")
    );
    assert!(args.windows(2).any(|w| {
      w[0] == "--security-opt" && w[1] == "no-new-privileges"
    }));
    assert!(
      args
        .windows(2)
        .any(|w| w[0] == "--memory" && w[1] == "128m")
    );
    assert!(
      args
        .windows(2)
        .any(|w| w[0] == "--pids-limit" && w[1] == "64")
    );
    assert!(!args.iter().any(|a| a == "-v"));
    assert!(args.iter().any(|a| a == DEFAULT_IMAGE));
    assert!(args.iter().any(|a| a.contains("ip addr")));

    let with_data = build_debug_args(
      "abcdef012345",
      "demo",
      "alpine:3.20",
      true,
      &["ls".into(), "/data".into()],
    );
    assert!(
      with_data
        .windows(2)
        .any(|w| w[0] == "-v" && w[1] == "/srv/demo:/data:ro")
    );
    assert_eq!(
      &with_data[with_data.len() - 3..],
      ["alpine:3.20", "ls", "/data"]
    );
    assert!(validate_image("--privileged").is_err());
    assert!(validate_image("alpine 3").is_err());
    assert!(validate_image("nicolaka/netshoot:latest").is_ok());
  }
}
