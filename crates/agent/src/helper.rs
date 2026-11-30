//! agent 辅助容器的统一命名、标签、失败回收与残留清理。
//!
//! 宿主机只读探测、配置校验等短生命周期辅助容器统一使用 `wharf-helper-` 名称前缀
//! 与 `wharf.helper=1` 标签；超时、取消或启动失败（容器停在 Created，`--rm` 不生效）
//! 时立刻强制删除，并由后台清理循环定期回收遗留的非运行辅助容器。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::atomic::{AtomicU64, Ordering},
  time::Duration,
};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use wharf_api_types::ApiError;

use crate::{
  docker::Docker,
  exec::{Cmd, Ctx, Output},
};

pub(crate) const LABEL_KEY: &str = "wharf.helper";
pub(crate) const LABEL: &str = "wharf.helper=1";
pub(crate) const NAME_PREFIX: &str = "wharf-helper-";

const RM_TIMEOUT: Duration = Duration::from_secs(30);
const INSPECT_TIMEOUT: Duration = Duration::from_secs(30);
const CREATE_TIMEOUT_MIN: Duration = Duration::from_secs(60);
const CREATE_TIMEOUT_MAX: Duration = Duration::from_secs(120);
const SHORT_TEST_TIMEOUT: Duration = Duration::from_secs(5);
const LATE_REMOVE_DELAYS: [Duration; 3] = [
  Duration::from_secs(2),
  Duration::from_secs(5),
  Duration::from_secs(10),
];
const SWEEP_INTERVAL: Duration = Duration::from_secs(300);
const STALE_MINUTES: i64 = 10;

static NEXT: AtomicU64 = AtomicU64::new(1);

/// 生成带 `wharf-helper-` 前缀的唯一容器名。
pub(crate) fn name(kind: &str) -> String {
  let seq = NEXT.fetch_add(1, Ordering::Relaxed);
  let mut bytes = [0u8; 6];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  let clean: String = kind
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
    .take(24)
    .collect();
  let clean = if clean.is_empty() {
    "run"
  } else {
    clean.as_str()
  };
  format!("{NAME_PREFIX}{clean}-{seq}-{}", hex::encode(bytes))
}

/// 构造带统一名称和 `wharf.helper=1` 标签的辅助容器创建命令。
/// 配合 `run_and_cleanup` 按 `create -> start -a -> 等待退出 -> 保证删除` 执行，
/// 避免 `docker run --rm` 在高负载超时只杀 CLI 而把容器留在 Created。
pub(crate) fn run_cmd(docker: &Docker, name: &str) -> Cmd {
  docker.cmd().args([
    "create",
    "--name",
    name,
    "--label",
    "wharf.temp=1",
    "--label",
    LABEL,
  ])
}

/// 构造带统一名称和 `wharf.helper=1` 标签的 `docker create --pull never` 命令。
pub(crate) fn create_cmd(docker: &Docker, name: &str) -> Cmd {
  docker.cmd().args([
    "create",
    "--pull",
    "never",
    "--name",
    name,
    "--label",
    "wharf.temp=1",
    "--label",
    LABEL,
  ])
}

/// 统一按 `create -> start (-a [-i]) -> 等待退出 -> 保证强制删除` 执行辅助容器。
/// 无论成功、失败、超时还是取消，都会保证删除容器；若超时/取消打断 CLI 时 dockerd
/// 仍在后台提交 Created 容器，会补做延迟强制删除。
pub(crate) async fn run_and_cleanup(
  docker: &Docker,
  name: &str,
  cmd: Cmd,
  ctx: &Ctx,
) -> Result<Output, ApiError> {
  let run_timeout = cmd.timeout_duration();
  let create_timeout = if run_timeout < SHORT_TEST_TIMEOUT {
    run_timeout
  } else {
    run_timeout.clamp(CREATE_TIMEOUT_MIN, CREATE_TIMEOUT_MAX)
  };
  run_and_cleanup_with_timeouts(
    docker,
    name,
    cmd,
    create_timeout,
    &LATE_REMOVE_DELAYS,
    ctx,
  )
  .await
}

pub(crate) async fn run_and_cleanup_with_timeouts(
  docker: &Docker,
  name: &str,
  mut cmd: Cmd,
  create_timeout: Duration,
  late_delays: &[Duration],
  ctx: &Ctx,
) -> Result<Output, ApiError> {
  let has_input = cmd.has_input();
  let mut start_base = docker.cmd().args(["start", "-a"]);
  if has_input {
    start_base = start_base.arg("-i");
  }
  start_base = start_base.arg(name);
  let start_cmd = cmd.take_start_cmd(start_base, create_timeout);

  match cmd.run(ctx).await {
    Ok(out) if out.success => {}
    Ok(out) => {
      ensure_removed(docker, name, false, late_delays).await;
      return Ok(out);
    }
    Err(err) => {
      ensure_removed(docker, name, true, late_delays).await;
      return Err(err);
    }
  }

  let started = start_cmd.run(ctx).await;
  ensure_removed(docker, name, started.is_err(), late_delays).await;
  started
}

async fn try_force_remove(docker: &Docker, name: &str) -> bool {
  docker
    .cmd()
    .args(["rm", "-f", name])
    .timeout(RM_TIMEOUT)
    .run(&Ctx::detached())
    .await
    .is_ok_and(|out| out.success)
}

/// 强制删除单个辅助容器；当 `may_appear_late` 为真且首次 `rm -f` 未命中或失败
/// （例如 CLI 超时退出但 dockerd 仍在提交 `ContainerCreate`）时，在后台按 `late_delays` 补删。
pub(crate) async fn ensure_removed(
  docker: &Docker,
  name: &str,
  may_appear_late: bool,
  late_delays: &[Duration],
) {
  if try_force_remove(docker, name).await {
    return;
  }
  if may_appear_late && !late_delays.is_empty() {
    let docker = docker.clone();
    let name = name.to_string();
    let delays = late_delays.to_vec();
    tokio::spawn(async move {
      for delay in delays {
        tokio::time::sleep(delay).await;
        if try_force_remove(&docker, &name).await {
          break;
        }
      }
    });
  }
}

/// 强制删除单个辅助容器（使用独立上下文，不受原请求取消影响）。
pub(crate) async fn force_remove(docker: &Docker, name: &str) {
  ensure_removed(docker, name, true, &LATE_REMOVE_DELAYS).await;
}

/// 判断容器是否为 wharf 辅助容器（用于清数据挂载检查中忽略辅助容器）。
pub(crate) fn is_helper_container(
  name: &str,
  labels: &Option<BTreeMap<String, String>>,
) -> bool {
  let name = name.trim_start_matches('/');
  if matches!(name, "wharf-agent" | "wharf-core") {
    return false;
  }
  let lbl = |key: &str| {
    labels
      .as_ref()
      .and_then(|map| map.get(key))
      .map(String::as_str)
      .filter(|value| !value.is_empty())
  };
  if lbl(LABEL_KEY) == Some("1")
    || lbl("com.wharf.host-shell") == Some("1")
    || name.starts_with(NAME_PREFIX)
    || name.starts_with("wharf-exposure-")
  {
    return true;
  }
  // 兼容旧版本未打 wharf.helper=1 的临时辅助容器，但排除备份、部署初始化与业务容器。
  lbl("wharf.temp") == Some("1")
    && lbl("wharf.restic.service").is_none()
    && lbl("wharf.init").is_none()
    && lbl("com.docker.compose.project").is_none()
    && lbl("wharf.task").is_none()
    && lbl("wharf.service").is_none()
}

/// 启动时立即清一次，随后定期回收残留的非运行辅助容器。
pub(crate) async fn sweep_loop(docker: Docker) {
  loop {
    match sweep_once(&docker, Utc::now()).await {
      Ok(0) => {}
      Ok(removed) => {
        tracing::info!("已清理 {removed} 个残留辅助容器");
      }
      Err(error) => {
        tracing::debug!("清理残留辅助容器失败：{error}");
      }
    }
    tokio::time::sleep(SWEEP_INTERVAL).await;
  }
}

#[derive(Debug, Default, Clone)]
struct HelperImageMatcher {
  /// 当前辅助镜像的精确标识（镜像 ID 与引用名）。
  exact: BTreeSet<String>,
  /// 当前 agent 镜像仓库名（用于升级后识别旧版 agent 镜像留下的辅助容器）。
  repo: Option<String>,
  /// 当前 agent 自身容器 ID（绝对不清理）。
  self_id: Option<String>,
}

impl HelperImageMatcher {
  fn is_empty(&self) -> bool {
    self.exact.is_empty() && self.repo.is_none()
  }

  fn matches_direct(
    &self,
    image_id: &str,
    config_image: &str,
  ) -> bool {
    if self.exact.contains(image_id)
      || self.exact.contains(config_image)
    {
      return true;
    }
    if let Some(repo) = &self.repo
      && !config_image.is_empty()
      && !config_image.starts_with("sha256:")
      && crate::upgrade::repository(config_image) == repo.as_str()
    {
      return true;
    }
    false
  }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectMount {
  #[serde(rename = "Type")]
  kind: String,
  #[serde(default)]
  source: String,
  #[serde(default)]
  destination: String,
  #[serde(rename = "RW", default = "default_rw")]
  rw: bool,
}

fn default_rw() -> bool {
  true
}

#[derive(Debug, Clone, Deserialize)]
struct InspectContainer(
  String,
  String,
  String,
  DateTime<Utc>,
  String,
  String,
  Option<BTreeMap<String, String>>,
  Option<Vec<String>>,
  Option<Vec<String>>,
  Option<Vec<InspectMount>>,
);

#[derive(Deserialize)]
struct InspectImage(
  String,
  Option<Vec<String>>,
  Option<Vec<String>>,
  Option<BTreeMap<String, String>>,
  Option<Vec<String>>,
);

fn label<'a>(
  labels: &'a Option<BTreeMap<String, String>>,
  key: &str,
) -> Option<&'a str> {
  labels
    .as_ref()?
    .get(key)
    .map(String::as_str)
    .filter(|value| !value.is_empty())
}

fn has_readonly_host_root_mount(
  mounts: &Option<Vec<InspectMount>>,
) -> bool {
  mounts.iter().flatten().any(|m| {
    m.kind == "bind"
      && m.source == "/"
      && m.destination == "/host"
      && !m.rw
  })
}

fn is_legacy_helper_command(
  entrypoint: &Option<Vec<String>>,
  cmd: &Option<Vec<String>>,
  has_temp_label: bool,
) -> bool {
  let argv: Vec<&str> = entrypoint
    .iter()
    .flatten()
    .chain(cmd.iter().flatten())
    .map(String::as_str)
    .collect();
  match argv.as_slice() {
    ["chroot", "/host", ..] => true,
    ["sh" | "/bin/sh", "-c" | "-ec", script, ..] => {
      let s = script.trim_start();
      s.starts_with("chroot /host")
        || s.starts_with("ss=$(chroot /host ")
        || s.starts_with("{ chroot /host ")
        || s.starts_with("H=\"chroot /host\"")
        || (has_temp_label
          && s
            .starts_with("grep '^PRETTY_NAME=' /host/etc/os-release")
          && s.contains("chroot /host "))
    }
    ["nice", "-n", "19", "sh", "-c", script] => {
      has_temp_label
        && script.trim_start().starts_with(
          "cd /host\nset --\necho \"data .wharf-migrate ",
        )
    }
    _ => false,
  }
}

fn is_protected_container(
  c: &InspectContainer,
  self_id: Option<&str>,
) -> bool {
  if self_id.is_some_and(|id| id == c.0.as_str()) {
    return true;
  }
  let name = c.1.trim_start_matches('/');
  matches!(name, "wharf-agent" | "wharf-core" | "wharf-agent-upgrade")
}

/// 除镜像匹配外，检查旧版本匿名辅助容器是否满足全部严格清理前提。
fn legacy_candidate_except_image(
  c: &InspectContainer,
  now: DateTime<Utc>,
  self_id: Option<&str>,
) -> bool {
  if is_protected_container(c, self_id) {
    return false;
  }
  if !matches!(c.2.as_str(), "created" | "exited") {
    return false;
  }
  if now.signed_duration_since(c.3)
    < chrono::Duration::minutes(STALE_MINUTES)
  {
    return false;
  }
  if label(&c.6, "wharf.system") == Some("core") {
    return false;
  }
  for forbidden in [
    "com.docker.compose.project",
    "wharf.service",
    "wharf.task",
    "wharf.restic.service",
    "wharf.repair.lease",
    "wharf.sso-runner",
    "wharf.init",
    "wharf.core-move",
  ] {
    if label(&c.6, forbidden).is_some() {
      return false;
    }
  }
  if !has_readonly_host_root_mount(&c.9) {
    return false;
  }
  let has_temp = label(&c.6, "wharf.temp") == Some("1");
  is_legacy_helper_command(&c.7, &c.8, has_temp)
}

/// 判断容器是否应被清理：
/// 1. 带 `wharf.helper=1`、非运行中（created/exited/dead）、创建超过 10 分钟；
/// 2. 旧版本留下的匹配“镜像=辅助镜像 + 只读挂载 /:/host + 命令匹配 chroot /host 辅助
///    + 状态 Created/Exited + 创建超过 10 分钟 + 无业务标签”的残留容器。
fn should_sweep(
  c: &InspectContainer,
  matcher: &HelperImageMatcher,
  now: DateTime<Utc>,
) -> bool {
  if is_protected_container(c, matcher.self_id.as_deref()) {
    return false;
  }
  if now.signed_duration_since(c.3)
    < chrono::Duration::minutes(STALE_MINUTES)
  {
    return false;
  }
  if label(&c.6, LABEL_KEY) == Some("1") {
    return matches!(c.2.as_str(), "created" | "exited" | "dead");
  }
  if matcher.is_empty() {
    return false;
  }
  legacy_candidate_except_image(c, now, matcher.self_id.as_deref())
    && matcher.matches_direct(&c.4, &c.5)
}

async fn resolve_helper_images(
  docker: &Docker,
  ctx: &Ctx,
) -> HelperImageMatcher {
  let mut matcher = HelperImageMatcher::default();
  if let Ok(image) = std::env::var("WHARF_SELF_IMAGE")
    && !image.is_empty()
  {
    matcher.exact.insert(image.clone());
    if !image.starts_with("sha256:") {
      matcher.repo = Some(crate::upgrade::repository(&image).into());
    }
    if let Ok(out) = docker
      .cmd()
      .args(["image", "inspect", "--format", "{{.Id}}", "--", &image])
      .timeout(INSPECT_TIMEOUT)
      .run(ctx)
      .await
      && out.success
    {
      let id = out.stdout.trim();
      if !id.is_empty() {
        matcher.exact.insert(id.to_string());
      }
    }
    return matcher;
  }
  let Ok(self_id) = crate::upgrade::self_container() else {
    return matcher;
  };
  matcher.self_id = Some(self_id.clone());
  let Ok(out) = docker
    .cmd()
    .args([
      "inspect",
      "--format",
      r#"[{{json .Image}},{{json .Config.Image}}]"#,
      "--",
      &self_id,
    ])
    .timeout(INSPECT_TIMEOUT)
    .run(ctx)
    .await
  else {
    return matcher;
  };
  if !out.success {
    return matcher;
  }
  let Ok((image_id, config_image)) =
    serde_json::from_str::<(String, String)>(out.stdout.trim())
  else {
    return matcher;
  };
  if !image_id.is_empty() {
    matcher.exact.insert(image_id.clone());
  }
  if !config_image.is_empty() {
    matcher.exact.insert(config_image.clone());
    if !config_image.starts_with("sha256:") {
      matcher.repo =
        Some(crate::upgrade::repository(&config_image).into());
    }
  }
  if matcher.repo.is_none()
    && !image_id.is_empty()
    && let Ok(out) = docker
      .cmd()
      .args([
        "image",
        "inspect",
        "--format",
        r#"[{{json .Id}},{{json .RepoTags}},{{json .RepoDigests}},{{json .Config.Labels}},{{json .Config.Entrypoint}}]"#,
        "--",
        &image_id,
      ])
      .timeout(INSPECT_TIMEOUT)
      .run(ctx)
      .await
    && out.success
    && let Ok(img) =
      serde_json::from_str::<InspectImage>(out.stdout.trim())
  {
    matcher.repo = img
      .1
      .iter()
      .flatten()
      .chain(img.2.iter().flatten())
      .find(|entry| {
        !entry.is_empty() && entry.as_str() != "<none>:<none>"
      })
      .map(|entry| crate::upgrade::repository(entry).to_string());
  }
  matcher
}

fn image_is_agent_helper(
  img: &InspectImage,
  repo: Option<&str>,
) -> bool {
  if let Some(repo) = repo
    && img.1.iter().flatten().chain(img.2.iter().flatten()).any(
      |entry| {
        !entry.is_empty()
          && entry.as_str() != "<none>:<none>"
          && crate::upgrade::repository(entry) == repo
      },
    )
  {
    return true;
  }
  label(&img.3, "wharf.system") == Some("agent")
    && img
      .4
      .as_deref()
      .is_some_and(|ep| ep.len() == 1 && ep[0] == "wharf-agent")
}

async fn expand_legacy_agent_images(
  docker: &Docker,
  candidates: &[InspectContainer],
  matcher: &mut HelperImageMatcher,
  now: DateTime<Utc>,
  ctx: &Ctx,
) {
  if matcher.is_empty() {
    return;
  }
  let image_ids: Vec<&str> = candidates
    .iter()
    .filter(|c| {
      label(&c.6, LABEL_KEY) != Some("1")
        && legacy_candidate_except_image(
          c,
          now,
          matcher.self_id.as_deref(),
        )
        && !matcher.matches_direct(&c.4, &c.5)
        && !c.4.is_empty()
    })
    .map(|c| c.4.as_str())
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
  if image_ids.is_empty() {
    return;
  }
  let Ok(out) = docker
    .cmd()
    .args([
      "image",
      "inspect",
      "--format",
      r#"[{{json .Id}},{{json .RepoTags}},{{json .RepoDigests}},{{json .Config.Labels}},{{json .Config.Entrypoint}}]"#,
      "--",
    ])
    .args(image_ids)
    .timeout(INSPECT_TIMEOUT)
    .run(ctx)
    .await
  else {
    return;
  };
  for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
    if let Ok(img) = serde_json::from_str::<InspectImage>(line)
      && image_is_agent_helper(&img, matcher.repo.as_deref())
    {
      matcher.exact.insert(img.0);
    }
  }
}

/// 扫描并删除当前可安全清理的残留辅助容器；返回删除数量。
pub(crate) async fn sweep_once(
  docker: &Docker,
  now: DateTime<Utc>,
) -> Result<usize, ApiError> {
  let ctx = Ctx::detached();
  let mut matcher = resolve_helper_images(docker, &ctx).await;
  sweep_once_with_matcher(docker, &mut matcher, now, &ctx).await
}

async fn sweep_once_with_matcher(
  docker: &Docker,
  matcher: &mut HelperImageMatcher,
  now: DateTime<Utc>,
  ctx: &Ctx,
) -> Result<usize, ApiError> {
  let listed = docker
    .cmd()
    .args(["ps", "-aq", "--no-trunc"])
    .timeout(INSPECT_TIMEOUT)
    .run(ctx)
    .await?
    .check("列出容器")?;
  let ids: Vec<&str> = listed.stdout.split_whitespace().collect();
  if ids.is_empty() {
    return Ok(0);
  }
  let mut containers = Vec::new();
  for chunk in ids.chunks(100) {
    let out = docker
      .cmd()
      .args([
        "container",
        "inspect",
        "--format",
        r#"[{{json .Id}},{{json .Name}},{{json .State.Status}},{{json .Created}},{{json .Image}},{{json .Config.Image}},{{json .Config.Labels}},{{json .Config.Entrypoint}},{{json .Config.Cmd}},{{json .Mounts}}]"#,
        "--",
      ])
      .args(chunk.iter().copied())
      .timeout(INSPECT_TIMEOUT)
      .run(ctx)
      .await?;
    if !out.success && out.stdout.trim().is_empty() {
      continue;
    }
    for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
      if let Ok(row) = serde_json::from_str::<InspectContainer>(line)
      {
        containers.push(row);
      }
    }
  }
  expand_legacy_agent_images(docker, &containers, matcher, now, ctx)
    .await;
  let stale: Vec<&str> = containers
    .iter()
    .filter(|c| should_sweep(c, matcher, now))
    .map(|c| c.0.as_str())
    .collect();
  if stale.is_empty() {
    return Ok(0);
  }
  let mut removed = 0;
  for chunk in stale.chunks(50) {
    let out = docker
      .cmd()
      .args(["rm", "-f", "--"])
      .args(chunk.iter().copied())
      .timeout(RM_TIMEOUT)
      .run(ctx)
      .await;
    if let Ok(out) = out {
      if out.success {
        removed += chunk.len();
      } else {
        removed += out
          .stdout
          .lines()
          .filter(|line| !line.trim().is_empty())
          .count();
      }
    }
  }
  Ok(removed)
}

#[cfg(test)]
mod tests;
