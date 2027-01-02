//! restic 备份、列快照、恢复、清理旧快照。restic 跑在临时容器里，agent 镜像里不用装。
//!
//! - 只碰 `/srv/<service>/`，路径由服务名拼出；
//! - 仓库地址和口令走环境变量传给 docker，不出现在命令行里；
//! - 每次命令使用独立的容器名：杀掉 `docker run` 并不会停掉容器，取消或超时后用名字删掉它。

use std::{
  net::IpAddr,
  path::{Path, PathBuf},
  sync::atomic::{AtomicU64, Ordering},
  time::Duration,
};

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    BACKUP_ROOT, BackupSummary, CORE_BACKUP_DIR, CORE_BACKUP_ROOT,
    EscapedMount, RESTIC_IMAGE, ResticAction, ResticJob,
    ResticKeyInfo, ResticPreflight, ResticPreflightMode,
    ResticPreflightResult, ResticRepo, ResticTarget, Snapshot,
  },
  backup::{
    KEEP_TAG, NOTE_TAG_PREFIX, RESTIC_DUMP_TIMEOUT,
    RESTIC_INDEX_TIMEOUT, restic_exclude_patterns,
  },
  validate_name,
};

use crate::{
  dirfd::{
    DirFd, component, dir_error, tree_symlinks, validate_tree,
  },
  docker::{Docker, io_err},
  exec::{Ctx, Output},
};

mod browse;
mod diff;
mod policy;
pub(crate) use browse::ExtractStore;

const LONG_TIMEOUT: Duration = Duration::from_secs(6 * 3600);
const SHORT_TIMEOUT: Duration = Duration::from_secs(120);
/// restic 的退出码：仓库不存在。
const NO_REPO: i32 = 10;
const REPO_LOCKED: i32 = 11;
const WRONG_PASSWORD: i32 = 12;
static RESTIC_RUN: AtomicU64 = AtomicU64::new(0);
/// 恢复时的临时目录和原目录的保留位置，和 `/srv/<service>` 在同一个文件系统上，改名是原子的。
const RESTORE_DIR: &str = "/srv/.wharf-restore";

struct Job<'a> {
  docker: &'a Docker,
  service: &'a str,
  repo_name: &'a str,
  target: ResticTarget,
  repo: String,
  password: &'a str,
  http_auth: Option<(&'a str, &'a str)>,

  /// 额外的 `-v`。
  mounts: Vec<String>,
}

impl Job<'_> {
  pub(super) fn task_tag_filter(&self) -> Option<String> {
    self
      .target
      .is_task_data()
      .then(|| format!("wharf-task,task:{}", self.service))
  }

  pub(super) async fn resolve_snapshot_id(
    &self,
    id: &str,
    ctx: &Ctx,
  ) -> Result<String, ApiError> {
    check_snapshot(id)?;
    if !self.target.is_task_data() {
      return Ok(id.to_string());
    }
    let list = policy::snapshots(self, ctx).await?;
    if id == "latest" {
      return list
        .into_iter()
        .next()
        .map(|s| s.id)
        .ok_or_else(|| ApiError::not_found("没有找到快照 latest"));
    }
    let mut matches =
      list.into_iter().filter(|s| s.id.starts_with(id));
    let found = matches.next().ok_or_else(|| {
      ApiError::not_found(format!("没有找到快照 {id}"))
    })?;
    if matches.next().is_some() {
      return Err(ApiError::invalid("快照 id 不唯一，请使用完整 id"));
    }
    Ok(found.id)
  }

  fn restic_command(
    &self,
    args: &[&str],
    timeout: Duration,
  ) -> (crate::exec::Cmd, String) {
    let seq = RESTIC_RUN.fetch_add(1, Ordering::Relaxed);
    let name = format!(
      "wharf-restic-{}-{}-{seq}-{}",
      self.repo_name,
      std::process::id(),
      crate::build::random_suffix()
    );
    let label = format!("wharf.restic.service={}", self.repo_name);
    let mut cmd = self
      .docker
      .cmd()
      .args([
        "run",
        "--rm",
        "--label",
        "wharf.temp=1",
        "--label",
        &label,
        "--name",
        &name,
        "--network",
        "host",
      ])
      .args(["-e", "RESTIC_REPOSITORY", "-e", "RESTIC_PASSWORD"]);
    if let Some((user, password)) = self.http_auth {
      cmd = cmd
        .args([
          "-e",
          "RESTIC_REST_USERNAME",
          "-e",
          "RESTIC_REST_PASSWORD",
        ])
        .env("RESTIC_REST_USERNAME", user)
        .env("RESTIC_REST_PASSWORD", password);
    }
    for m in &self.mounts {
      cmd = cmd.args(["-v", m.as_str()]);
    }
    let transfer =
      matches!(args.first(), Some(&"backup" | &"restore"));
    let prune = args.contains(&"--prune");
    if transfer || prune {
      cmd = cmd
        .args(["-e", "RESTIC_PROGRESS_FPS"])
        .env("RESTIC_PROGRESS_FPS", "0.05");
    }
    cmd = cmd
      .arg(RESTIC_IMAGE)
      .args(args.iter().copied())
      .env("RESTIC_REPOSITORY", &self.repo)
      .env("RESTIC_PASSWORD", self.password)
      .timeout(timeout);
    if transfer {
      cmd = cmd
        .stall_timeout(Duration::from_secs(900), progress_matcher());
    } else if prune {
      cmd = cmd.stall_timeout(
        Duration::from_secs(1800),
        prune_progress_matcher(),
      );
    }
    (cmd, name)
  }

  async fn restic_to(
    &self,
    args: &[&str],
    limit: u64,
    dest: &mut (impl tokio::io::AsyncWrite + Unpin),
    ctx: &Ctx,
  ) -> Result<(), ApiError> {
    let timeout = if args.first() == Some(&"dump") {
      RESTIC_DUMP_TIMEOUT
    } else {
      RESTIC_INDEX_TIMEOUT
    };
    let (cmd, name) = self.restic_command(args, timeout);
    let result = cmd.stdout_to(ctx, limit, dest).await;
    match result {
      Err(e) => {
        self.remove_container(&name).await;
        Err(e)
      }
      Ok((Some(WRONG_PASSWORD), _)) => {
        Err(ApiError::new(ErrorCode::Forbidden, "备份仓库口令不匹配"))
      }
      Ok((Some(NO_REPO), _)) => {
        Err(ApiError::not_found("没有找到备份仓库"))
      }
      Ok((Some(REPO_LOCKED), _)) => self
        .check(
          Output {
            success: false,
            code: Some(REPO_LOCKED),
            stdout: String::new(),
            stderr: String::new(),
          },
          "restic",
        )
        .map(|_| ()),
      Ok((Some(0), _)) => Ok(()),
      Ok((_, stderr)) if missing_snapshot(&stderr) => {
        Err(ApiError::not_found("没有找到快照"))
      }
      Ok(_) => Err(ApiError::new(
        ErrorCode::AgentFailed,
        "restic 无法读取快照",
      )),
    }
  }

  async fn restic(
    &self,
    args: &[&str],
    timeout: Duration,
    stream: bool,
    ctx: &Ctx,
  ) -> Result<Output, ApiError> {
    let (mut cmd, name) = self.restic_command(args, timeout);
    let clean_line = |mut line: String| {
      for secret in
        [self.password, self.http_auth.map_or("", |(_, p)| p)]
      {
        if !secret.is_empty() {
          line = line.replace(secret, "***");
        }
      }
      line
    };
    let mut safe_ctx = ctx.clone();
    if stream {
      cmd = cmd.stream(false);
      if let Some(progress) = &ctx.progress {
        let progress = progress.clone();
        let password = self.password.to_string();
        let http_password =
          self.http_auth.map_or("", |(_, p)| p).to_string();
        safe_ctx.progress =
          Some(std::sync::Arc::new(move |mut line| {
            for secret in [&password, &http_password] {
              if !secret.is_empty() {
                line = line.replace(secret, "***");
              }
            }
            progress(line);
          }));
      }
    }
    let result = cmd.run(&safe_ctx).await.map(|mut out| {
      if !out.success {
        for output in [&mut out.stdout, &mut out.stderr] {
          *output = clean_line(std::mem::take(output));
        }
      }
      out
    });
    if result.is_err() {
      self.remove_container(&name).await;
    }
    match result {
      Ok(out) if restic_locked(&out) => self.check(out, "restic"),
      Err(e)
        if e.code == ErrorCode::Timeout
          && e.message.contains("无进展") =>
      {
        Err(e.with_hint(format!(
          "检查源机与备份机连通性，残留仓库锁可用 {} 清理",
          unlock_command(self.service, self.target)
        )))
      }
      other => other,
    }
  }

  fn check(
    &self,
    out: Output,
    what: &str,
  ) -> Result<Output, ApiError> {
    check_restic_output(out, what, self.service, self.target)
  }

  async fn remove_container(&self, name: &str) {
    let _ = self
      .docker
      .cmd()
      .args(["rm", "-f", name])
      .timeout(Duration::from_secs(30))
      .run(&Ctx::detached())
      .await;
  }
}

fn data_root(service: &str) -> Result<PathBuf, ApiError> {
  validate_name("service", service)?;
  Ok(Path::new("/srv").join(service))
}

fn open_local_repo_dir(
  base: &Path,
  repo_name: &str,
) -> Result<DirFd, ApiError> {
  wharf_api_types::validate_backup_repo_name(repo_name)?;
  let base_fd =
    DirFd::open_dir(base).map_err(|e| dir_error(base, e))?;
  let path = base.join(repo_name);
  let name = component(repo_name.as_ref()).map_err(io_err(&path))?;
  base_fd.open_subdir(&name).map_err(|e| dir_error(&path, e))
}

fn rest_url(
  host: &str,
  port: u16,
  service: &str,
) -> Result<String, ApiError> {
  let ip: IpAddr = host.parse().map_err(|_| {
    ApiError::invalid(format!("备份服务器地址不是 IP：{host}"))
  })?;
  let host = match ip {
    IpAddr::V6(v6) => format!("[{v6}]"),
    IpAddr::V4(v4) => v4.to_string(),
  };
  Ok(format!("rest:http://{host}:{port}/{service}"))
}

pub async fn run(
  docker: &Docker,
  job: &ResticJob,
  extracts: &ExtractStore,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  if matches!(
    &job.action,
    ResticAction::Check
      | ResticAction::Ls { .. }
      | ResticAction::ExtractPrepare { .. }
      | ResticAction::DiffSnapshots { .. }
      | ResticAction::DiffLocal { .. }
  ) {
    if job.core_marker.is_some()
      || (!job.target.is_task_data() && job.service == "wharf-core")
    {
      return Err(ApiError::invalid("控制面备份不支持浏览"));
    }
    if matches!(job.repo, ResticRepo::Local)
      == matches!(job.action, ResticAction::DiffLocal { .. })
    {
      return Err(ApiError::invalid("备份操作与仓库位置不匹配"));
    }
  }
  if job.target.is_task_data()
    && (job.core_marker.is_some()
      || matches!(job.repo, ResticRepo::LocalCore))
  {
    return Err(ApiError::invalid("脚本任务备份不支持控制面仓库"));
  }
  let repo_name = job.repo_name();
  let root = match &job.core_marker {
    Some(marker) => core_root(docker, marker, ctx).await?,
    None if job.target.is_task_data() => {
      validate_name("任务", &job.service)?;
      Path::new("/srv").join(&repo_name).join("data")
    }
    None => data_root(&job.service)?,
  };
  let (repo, mounts, http_auth) = match &job.repo {
    ResticRepo::Rest {
      host,
      port,
      user,
      password,
    } => {
      if matches!(job.action, ResticAction::RepoNonempty) {
        return Err(ApiError::invalid("只可检查本机仓库目录"));
      }
      (
        rest_url(host, *port, &repo_name)?,
        vec![],
        Some((user.as_str(), password.0.as_str())),
      )
    }
    ResticRepo::Local | ResticRepo::LocalCore => {
      let base = if matches!(job.repo, ResticRepo::LocalCore) {
        if job.service != "wharf-core"
          || !matches!(
            job.action,
            ResticAction::Snapshots
              | ResticAction::ListKeys
              | ResticAction::RepoNonempty
          )
        {
          return Err(ApiError::invalid("控制面本地仓库只支持查看"));
        }
        CORE_BACKUP_ROOT
      } else {
        BACKUP_ROOT
      };
      let dir = Path::new(base).join(&repo_name);
      let opened = if job.target.is_task_data() {
        open_local_repo_dir(Path::new(base), &repo_name)
      } else {
        DirFd::open_service_root(Path::new(base), &job.service)
      };
      match opened {
        Ok(_) => {}
        Err(e) if e.code == ErrorCode::NotFound => {
          ctx.say(if job.target.is_task_data() {
            "这台机器上还没有这个任务的备份"
          } else {
            "这台机器上还没有这个服务的备份"
          });
          return match job.action {
            ResticAction::RepoNonempty | ResticAction::Check => {
              to_value(false)
            }
            ResticAction::Snapshots => {
              to_value(Vec::<Snapshot>::new())
            }
            ResticAction::ListKeys => {
              to_value(Vec::<ResticKeyInfo>::new())
            }
            ResticAction::Unlock { .. }
            | ResticAction::Tag { .. } => Err(ApiError::new(
              ErrorCode::NotFound,
              "没有找到备份仓库",
            )),
            _ => Ok(Value::Null),
          };
        }
        Err(e) => return Err(e),
      }
      if matches!(
        job.action,
        ResticAction::RepoNonempty | ResticAction::Check
      ) {
        let entry = std::fs::read_dir(&dir)
          .map_err(io_err(&dir))?
          .next()
          .transpose()
          .map_err(io_err(&dir))?;
        if entry.is_none()
          || matches!(job.action, ResticAction::RepoNonempty)
        {
          return to_value(entry.is_some());
        }
      }
      (
        "/repo".to_string(),
        vec![format!("{}:/repo", dir.display())],
        None,
      )
    }
  };
  if !docker.image_exists(RESTIC_IMAGE, ctx).await {
    docker
      .pull(RESTIC_IMAGE, &job.pull, ctx, &mut vec![])
      .await?;
  }
  let mut j = Job {
    docker,
    service: &job.service,
    repo_name: &repo_name,
    target: job.target,
    repo,
    password: &job.password.0,
    http_auth,

    mounts,
  };
  match &job.action {
    ResticAction::Preflight(check) => {
      if job.core_marker.is_some() {
        return Err(ApiError::invalid("控制面备份不支持业务预检"));
      }
      to_value(preflight(&j, &root, check, ctx).await?)
    }
    ResticAction::Unlock { remove_all } => {
      let out = docker
        .cmd()
        .args([
          "ps",
          "-q",
          "--filter",
          &format!("label=wharf.restic.service={repo_name}"),
        ])
        .timeout(SHORT_TIMEOUT)
        .run(ctx)
        .await?
        .check("docker ps")?;
      if !out.stdout.trim().is_empty() {
        return Err(ApiError::new(
          ErrorCode::Busy,
          "该仓库仍有运行中的 restic 容器",
        ));
      }
      let args: &[&str] = if *remove_all {
        &["unlock", "--remove-all"]
      } else {
        &["unlock"]
      };
      let out = j.restic(args, SHORT_TIMEOUT, false, ctx).await?;
      if out.code == Some(WRONG_PASSWORD) {
        return Err(ApiError::new(
          ErrorCode::Forbidden,
          "备份仓库口令不匹配",
        ));
      }
      out.check("restic unlock")?;
      Ok(Value::Null)
    }
    ResticAction::Backup {
      host,
      excludes: rules,
      keep,
      note,
    } => {
      let patterns = restic_exclude_patterns(&root, rules)?;
      let note =
        note.as_deref().map(policy::encode_note_tag).transpose()?;
      // 控制面的目录不在 agent 容器里，上面已经在宿主机上确认过了。
      let excludes = if job.core_marker.is_none() {
        let dir = if job.target.is_task_data() {
          crate::files::open_task_data_root(
            Path::new("/srv"),
            &job.service,
            false,
          )?
          .ok_or_else(|| {
            ApiError::not_found(format!(
              "{} 不存在，没有数据可以备份",
              root.display()
            ))
          })?
        } else {
          DirFd::open_service_root(Path::new("/srv"), &job.service)
            .map_err(|e| {
              if e.code == ErrorCode::NotFound {
                ApiError::invalid(format!(
                  "{} 不存在，没有数据可以备份",
                  root.display()
                ))
              } else {
                e
              }
            })?
        };
        check_data_mount_users(docker, &root, &repo_name, true, ctx)
          .await?;
        backup_link_excludes(&root, &dir, ctx)?
      } else {
        vec![]
      };
      j.mounts.push(format!(
        "{}:{}:ro",
        root.display(),
        root.display()
      ));
      ensure_repo(&j, ctx).await?;
      ctx.say(format!("备份 {}", root.display()));
      let path = root.display().to_string();
      let mut args = vec![
        "backup", &path, "--host", host, "--tag", "wharf", "--json",
      ];
      let task_tag = job
        .target
        .is_task_data()
        .then(|| format!("task:{}", job.service));
      if let Some(tag) = task_tag.as_deref() {
        args.extend(["--tag", "wharf-task", "--tag", tag]);
      }
      let limit = job.bwlimit_kbps.map(|v| v.to_string());
      if let Some(limit) = limit.as_deref() {
        args.extend(["--limit-upload", limit]);
      }
      if *keep {
        args.extend(["--tag", KEEP_TAG]);
      }
      if let Some(note) = &note {
        args.extend(["--tag", note]);
      }
      let patterns: Vec<_> = patterns
        .into_iter()
        .map(|p| format!("--exclude={p}"))
        .collect();
      args.extend(patterns.iter().map(String::as_str));
      for exclude in &excludes {
        args.extend(["--exclude", exclude.as_str()]);
      }
      let out = j
        .restic(&args, LONG_TIMEOUT, false, ctx)
        .await?
        .check("restic backup")?;
      let summary = parse_summary(&out.stdout)?;
      ctx.say(format!(
        "快照 {}：{} 个文件，{}，新增 {}",
        &summary.snapshot_id[..8.min(summary.snapshot_id.len())],
        summary.files,
        human(summary.bytes),
        human(summary.added_bytes)
      ));
      to_value(summary)
    }
    ResticAction::Check => {
      let out = j
        .restic(
          &["check", "--read-data-subset=1%"],
          LONG_TIMEOUT,
          false,
          ctx,
        )
        .await?;
      match out.code {
        Some(WRONG_PASSWORD) => {
          return Err(ApiError::new(
            ErrorCode::Forbidden,
            "备份仓库口令不匹配",
          ));
        }
        Some(NO_REPO) => {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "备份目录非空，但未找到有效仓库",
          ));
        }
        _ => {}
      }
      j.check(out, "restic check")?;
      to_value(true)
    }
    ResticAction::Snapshots => {
      to_value(policy::snapshots(&j, ctx).await?)
    }
    ResticAction::Ls {
      snapshot,
      path,
      recursive,
      limit,
    } => to_value(
      browse::list(
        &j, &root, snapshot, path, *recursive, *limit, ctx,
      )
      .await?,
    ),
    ResticAction::ExtractPrepare {
      snapshot,
      path,
      max_bytes,
    } => to_value(
      extracts
        .prepare(&j, &root, snapshot, path, *max_bytes, ctx)
        .await?,
    ),
    ResticAction::DiffLocal {
      snapshot,
      excludes,
      limit,
    } => to_value(
      diff::live(&j, &root, snapshot, excludes, *limit, ctx).await?,
    ),
    ResticAction::DiffSnapshots {
      base,
      target,
      limit,
    } => to_value(
      diff::snapshots(&j, &root, base, target, *limit, ctx).await?,
    ),
    ResticAction::ExtractRead { .. }
    | ResticAction::ExtractClose { .. } => {
      Err(ApiError::invalid("提取会话操作不访问仓库"))
    }
    ResticAction::Tag {
      snapshot,
      keep,
      note,
      clear_note,
    } => {
      if job.core_marker.is_some()
        || !matches!(job.repo, ResticRepo::Local)
      {
        return Err(ApiError::invalid("留底只支持业务备份仓库"));
      }
      to_value(
        policy::tag(
          &j,
          snapshot,
          *keep,
          note.as_deref(),
          *clear_note,
          ctx,
        )
        .await?,
      )
    }
    ResticAction::PruneV2 {
      daily,
      weekly,
      monthly,
      keep_tag,
      protect_before,
    } => {
      policy::prune(
        &j,
        wharf_api_types::backup::BackupRetention {
          daily: *daily,
          weekly: *weekly,
          monthly: *monthly,
        },
        keep_tag.as_deref(),
        *protect_before,
        ctx,
      )
      .await?;
      Ok(Value::Null)
    }
    ResticAction::ListKeys => to_value(list_keys(&j, ctx).await?),
    ResticAction::RepoNonempty => {
      unreachable!("已在打开本机仓库时返回")
    }
    ResticAction::Restore { snapshot } => {
      if job.core_marker.is_some() {
        return Err(ApiError::invalid(
          "控制面备份请在宿主机上手动恢复",
        ));
      }
      restore(j, &root, snapshot, job.bwlimit_kbps, ctx).await
    }
    ResticAction::AddKey { new_password } => {
      add_key(j, &new_password.0, ctx).await
    }
    ResticAction::RemoveKey { id } => {
      if !id.bytes().all(|c| c.is_ascii_hexdigit()) || id.is_empty() {
        return Err(ApiError::invalid(format!(
          "钥匙 id 不合法：{id}"
        )));
      }
      ctx.say("删除旧口令");
      j.restic(&["key", "remove", id], SHORT_TIMEOUT, true, ctx)
        .await?
        .check("restic key remove")?;
      Ok(Value::Null)
    }
    ResticAction::Prune => {
      ctx.say("清理旧快照：保留最近 7 天、4 周、6 个月各一份");
      let tag_filter = j.task_tag_filter();
      let mut args = vec![
        "forget",
        "--keep-daily",
        "7",
        "--keep-weekly",
        "4",
        "--keep-monthly",
        "6",
      ];
      if let Some(tag) = tag_filter.as_deref() {
        args.extend(["--tag", tag]);
      }
      args.push("--prune");
      j.restic(&args, LONG_TIMEOUT, true, ctx)
        .await?
        .check("restic forget")?;
      Ok(Value::Null)
    }
  }
}

fn backup_link_excludes(
  root: &Path,
  dir: &DirFd,
  ctx: &Ctx,
) -> Result<Vec<String>, ApiError> {
  use wharf_api_types::symlink::{
    check_single_link, resolve_link, validate_symlinks,
  };

  let mut links = tree_symlinks(dir)?;
  let rejected: Vec<_> = links
    .iter()
    .filter(|(rel, target)| {
      rel.components().count() == 1
        || check_single_link(rel, target).is_err()
        || resolve_link(rel, target, &links).is_err()
    })
    .map(|(rel, _)| rel.clone())
    .collect();
  let mut excludes = Vec::new();
  for rel in rejected {
    let target = links.remove(&rel).expect("已扫描到软链");
    let path = root.join(&rel);
    let name = path.to_str().ok_or_else(|| {
      ApiError::invalid(format!(
        "无法排除路径非 UTF-8 的软链 {}",
        path.display()
      ))
    })?;
    ctx.say(format!(
      "备份跳过无法安全恢复的软链：{name} -> {}",
      target.display()
    ));
    let mut pattern = String::new();
    for ch in name.chars() {
      if matches!(ch, '\\' | '[' | '*' | '?') {
        pattern.push('\\');
      }
      pattern.push(ch);
    }
    excludes.push(pattern);
  }
  validate_symlinks(&links)?;
  Ok(excludes)
}

fn progress_matcher() -> impl FnMut(&str) -> bool {
  let mut previous = None;
  move |line| {
    if line.trim().is_empty() {
      return false;
    }
    let Ok(value) = serde_json::from_str::<Value>(line) else {
      return true;
    };
    if value["message_type"] != "status" {
      return true;
    }
    let files = value["files_done"]
      .as_u64()
      .or_else(|| value["files_restored"].as_u64())
      .unwrap_or_default();
    let bytes = value["bytes_done"]
      .as_u64()
      .or_else(|| value["bytes_restored"].as_u64())
      .unwrap_or_default();
    previous.replace((files, bytes)) != Some((files, bytes))
  }
}

fn prune_progress_matcher() -> impl FnMut(&str) -> bool {
  let mut previous = String::new();
  move |line| {
    let line = line.trim();
    let Some((_, counter)) =
      line.strip_prefix('[').and_then(|line| line.split_once(']'))
    else {
      return !line.is_empty();
    };
    // restic 会在计数不变时继续输出经过时间。
    let counter = counter.trim();
    if counter == previous {
      return false;
    }
    counter.clone_into(&mut previous);
    true
  }
}

fn missing_snapshot(stderr: &str) -> bool {
  [
    "no matching ID found for prefix",
    "no snapshot found",
    "no snapshots found",
  ]
  .iter()
  .any(|marker| stderr.contains(marker))
}

fn restic_locked(out: &Output) -> bool {
  !out.success
    && (out.code == Some(REPO_LOCKED)
      || ["repository is already locked", "unable to create lock"]
        .iter()
        .any(|text| out.stderr.contains(text)))
}

fn unlock_command(service: &str, target: ResticTarget) -> String {
  if target.is_task_data() {
    format!("wharf ops task backup unlock {service}")
  } else if service == "wharf-core" {
    "wharf data backup core --unlock".to_string()
  } else {
    format!("wharf data backup unlock {service}")
  }
}

fn check_restic_output(
  out: Output,
  what: &str,
  service: &str,
  target: ResticTarget,
) -> Result<Output, ApiError> {
  if restic_locked(&out) {
    let command = unlock_command(service, target);
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("备份仓库 {service} 已锁定"),
      )
      .with_hint("确认没有正在进行的备份任务后解锁仓库")
      .suggest(command),
    );
  }
  out.check(what)
}

async fn preflight(
  j: &Job<'_>,
  root: &Path,
  check: &ResticPreflight,
  ctx: &Ctx,
) -> Result<ResticPreflightResult, ApiError> {
  let srv = Path::new("/srv");
  let backup = matches!(&check.mode, ResticPreflightMode::Backup);
  if !backup {
    if j.target.is_task_data() {
      reject_task_mountpoints(srv, j.repo_name)?;
    } else {
      reject_mountpoint(srv, j.service)?;
    }
  }
  let escaped_mounts = if j.target.is_task_data() {
    match crate::files::open_task_data_root(srv, j.service, false)? {
      Some(_) => {
        detect_escaped_mounts_in(root, &check.managed_mounts)?
      }
      None if !backup => Vec::new(),
      None => {
        return Err(ApiError::not_found(format!(
          "{} 不存在，没有数据可以备份",
          root.display()
        )));
      }
    }
  } else {
    match DirFd::open_service_root(srv, j.service) {
      Ok(_) => {
        detect_escaped_mounts(srv, j.service, &check.managed_mounts)?
      }
      Err(e) if !backup && e.code == ErrorCode::NotFound => {
        Vec::new()
      }
      Err(e)
        if e.code == ErrorCode::InvalidInput
          && let Ok(target) = std::fs::read_link(root) =>
      {
        return Err(e.with_hint(format!(
          "{} 指向 {}，请把数据放进普通目录后重试",
          root.display(),
          target.display()
        )));
      }
      Err(e) => return Err(e),
    }
  };
  let targets: Vec<_> = std::iter::once(root.to_path_buf())
    .chain(escaped_mounts.iter().map(|m| PathBuf::from(&m.resolved)))
    .collect();
  let conflicting_users = j
    .docker
    .bind_mount_active_users(&targets, j.repo_name, backup, ctx)
    .await?;
  if conflicting_users.is_empty() {
    match &check.mode {
      ResticPreflightMode::Backup => {
        ensure_repo(j, ctx).await?;
        let tag_filter = j.task_tag_filter();
        let mut args = vec!["snapshots", "--latest", "1", "--json"];
        if let Some(tag) = tag_filter.as_deref() {
          args.extend(["--tag", tag]);
        }
        j.restic(&args, SHORT_TIMEOUT, false, ctx)
          .await?
          .check("restic snapshots")?;
      }
      ResticPreflightMode::Restore { snapshot } => {
        if j.target.is_task_data() {
          let _ = j.resolve_snapshot_id(snapshot, ctx).await?;
        } else {
          check_snapshot(snapshot)?;
          let args = if snapshot == "latest" {
            vec!["snapshots", "--latest", "1", "--json"]
          } else {
            vec!["snapshots", snapshot.as_str(), "--json"]
          };
          let out = j
            .restic(&args, SHORT_TIMEOUT, false, ctx)
            .await?
            .check("restic snapshots")?;
          let snapshots: Vec<Snapshot> =
            serde_json::from_str(&out.stdout)
              .map_err(|_| ApiError::internal("无法解析快照列表"))?;
          if snapshots.is_empty() {
            return Err(ApiError::new(
              ErrorCode::NotFound,
              format!("没有找到快照 {snapshot}"),
            ));
          }
        }
      }
    }
  }
  Ok(ResticPreflightResult {
    escaped_mounts,
    conflicting_users,
    is_mountpoint: false,
  })
}

fn detect_escaped_mounts(
  srv: &Path,
  service: &str,
  managed_mounts: &[String],
) -> Result<Vec<EscapedMount>, ApiError> {
  detect_escaped_mounts_in(&srv.join(service), managed_mounts)
}

fn detect_escaped_mounts_in(
  root: &Path,
  managed_mounts: &[String],
) -> Result<Vec<EscapedMount>, ApiError> {
  let root = root.to_path_buf();
  let mut paths: std::collections::BTreeSet<PathBuf> = managed_mounts
    .iter()
    .map(PathBuf::from)
    .filter(|p| p.starts_with(&root))
    .collect();
  for entry in std::fs::read_dir(&root).map_err(io_err(&root))? {
    paths.insert(entry.map_err(io_err(&root))?.path());
  }
  let mut escaped = Vec::new();
  for source in paths {
    let mut path = crate::docker::normalize_abs(&source)
      .ok_or_else(|| ApiError::invalid("挂载路径必须是绝对路径"))?;
    for hops in 0..=40 {
      let Ok(relative) = path.strip_prefix(&root) else {
        escaped.push(EscapedMount {
          source: source.display().to_string(),
          resolved: path.display().to_string(),
        });
        break;
      };
      let mut current = root.clone();
      let mut parts = relative.components();
      let mut expanded = None;
      while let Some(part) = parts.next() {
        let next = current.join(part);
        match std::fs::symlink_metadata(&next) {
          Ok(meta) if meta.is_symlink() => {
            let link =
              std::fs::read_link(&next).map_err(io_err(&next))?;
            expanded = crate::docker::normalize_abs(
              &current.join(link).join(parts.as_path()),
            );
            break;
          }
          Ok(_) => current = next,
          Err(e)
            if matches!(
              e.kind(),
              std::io::ErrorKind::NotFound
                | std::io::ErrorKind::NotADirectory
            ) =>
          {
            break;
          }
          Err(e) => return Err(io_err(&next)(e)),
        }
      }
      let Some(next) = expanded else {
        break;
      };
      if hops == 40 {
        return Err(ApiError::invalid(format!(
          "软链循环：{}",
          source.display()
        )));
      }
      path = next;
    }
  }
  Ok(escaped)
}

fn is_mountpoint(
  srv: &Path,
  service: &str,
  mountinfo: Option<&str>,
) -> Result<bool, ApiError> {
  let root = srv.join(service);
  let dir = match DirFd::open_service_root(srv, service) {
    Ok(dir) => dir,
    Err(e) if e.code == ErrorCode::NotFound => return Ok(false),
    Err(e) => return Err(e),
  };
  let parent = DirFd::open_dir(srv)
    .and_then(|fd| fd.stat_self())
    .map_err(io_err(srv))?;
  Ok(
    dir.stat_self().map_err(io_err(&root))?.st_dev != parent.st_dev
      || mountinfo.is_some_and(|info| {
        info
          .lines()
          .filter_map(|line| line.split_whitespace().nth(4))
          .any(|p| Path::new(p) == root)
      }),
  )
}

fn reject_mountpoint(
  srv: &Path,
  service: &str,
) -> Result<(), ApiError> {
  let info = std::fs::read_to_string("/proc/self/mountinfo")
    .map_err(io_err(Path::new("/proc/self/mountinfo")))?;
  check_restore_mounts(srv, service, &info)
}

fn check_restore_mounts(
  srv: &Path,
  service: &str,
  info: &str,
) -> Result<(), ApiError> {
  if is_mountpoint(srv, service, Some(info))? {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("/srv/{service} 本身是独立挂载点，无法整体切换目录"),
      )
      .with_hint(format!(
        "如将数据盘改挂到 /srv/{service}/data，恢复期间仍须卸载服务目录及其子目录的所有挂载"
      )),
    );
  }
  // 子挂载也无法随父目录安全换位。
  let root = srv.join(service);
  if info
    .lines()
    .filter_map(|line| line.split_whitespace().nth(4))
    .any(|p| Path::new(p) != root && Path::new(p).starts_with(&root))
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("/srv/{service} 下有活跃子挂载，无法整体切换目录"),
      )
      .with_hint("先卸载服务目录下的挂载，再恢复数据"),
    );
  }
  Ok(())
}

fn reject_task_mountpoints(
  srv: &Path,
  repo_name: &str,
) -> Result<(), ApiError> {
  let info = std::fs::read_to_string("/proc/self/mountinfo")
    .map_err(io_err(Path::new("/proc/self/mountinfo")))?;
  check_restore_task_mounts(srv, repo_name, &info)
}

fn check_restore_task_mounts(
  srv: &Path,
  repo_name: &str,
  info: &str,
) -> Result<(), ApiError> {
  let task_dir = srv.join(repo_name);
  let data_dir = task_dir.join("data");
  let srv_fd = DirFd::open_dir(srv).map_err(|e| dir_error(srv, e))?;
  let srv_dev = srv_fd.stat_self().map_err(io_err(srv))?.st_dev;
  let task_c =
    component(repo_name.as_ref()).map_err(io_err(&task_dir))?;
  if let Ok(task_fd) = srv_fd.open_subdir(&task_c) {
    let task_dev =
      task_fd.stat_self().map_err(io_err(&task_dir))?.st_dev;
    if task_dev != srv_dev
      || info
        .lines()
        .filter_map(|line| line.split_whitespace().nth(4))
        .any(|p| Path::new(p) == task_dir)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "{} 本身是独立挂载点，无法安全恢复 /data",
            task_dir.display()
          ),
        )
        .with_hint("先卸载任务目录上的挂载，再恢复数据"),
      );
    }
    if let Ok(data_fd) = task_fd.open_subdir(c"data") {
      let data_dev =
        data_fd.stat_self().map_err(io_err(&data_dir))?.st_dev;
      if data_dev != task_dev
        || info
          .lines()
          .filter_map(|line| line.split_whitespace().nth(4))
          .any(|p| Path::new(p) == data_dir)
      {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!(
              "{} 本身是独立挂载点，无法整体切换目录",
              data_dir.display()
            ),
          )
          .with_hint("先卸载任务 /data 及其子目录的挂载，再恢复数据"),
        );
      }
    }
  }
  if info
    .lines()
    .filter_map(|line| line.split_whitespace().nth(4))
    .any(|p| {
      let p = Path::new(p);
      p == data_dir || p.starts_with(&data_dir)
    })
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "{} 下有活跃挂载，无法整体切换目录",
          data_dir.display()
        ),
      )
      .with_hint("先卸载任务 /data 及其子目录的挂载，再恢复数据"),
    );
  }
  Ok(())
}

/// 控制面自身备份的目录。用标记确认这台就是控制面所在的机器。
/// 目录在宿主机上、不在 agent 容器里，借 agent 自己的镜像（每台都有）去读；
/// `--mount` 遇到不存在的目录会报错，不会像 `-v` 那样在别的机器上建出空目录。
async fn core_root(
  docker: &Docker,
  marker: &str,
  ctx: &Ctx,
) -> Result<PathBuf, ApiError> {
  let image = crate::adopt::self_image(docker, ctx).await?;
  let helper = crate::helper::name("core-backup");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args(["--network", "none", "--entrypoint", "cat", "--mount"])
    .arg(format!("type=bind,src={CORE_BACKUP_DIR},dst=/c,readonly"))
    .args([image.as_str(), "/c/.marker"])
    .timeout(SHORT_TIMEOUT);
  let found =
    crate::helper::run_and_cleanup(docker, &helper, cmd, ctx)
      .await
      .ok()
      .filter(|o| o.success)
      .map(|o| o.stdout);
  let root = PathBuf::from(CORE_BACKUP_DIR);
  if found.as_deref().map(str::trim) != Some(marker) {
    return Err(ApiError::new(
      ErrorCode::NotFound,
      "控制面不在这台机器上",
    ));
  }
  Ok(root)
}

/// 新口令写进 agent 数据目录下的临时文件（宿主机路径相同）挂给 restic，用完删掉。
async fn add_key(
  mut j: Job<'_>,
  new_password: &str,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  let before = key_ids(&j, ctx).await?;
  let mut random = [0u8; 16];
  getrandom::fill(&mut random)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  let file = j
    .docker
    .data_dir
    .join(format!(".restic-newkey-{}", hex::encode(random)));
  let guard = TempSecretFile::create(&file, new_password)?;
  j.mounts.push(format!("{}:/newkey:ro", file.display()));
  ctx.say("给备份仓库加一把口令");
  let added = j
    .restic(
      &["key", "add", "--new-password-file", "/newkey"],
      SHORT_TIMEOUT,
      false,
      ctx,
    )
    .await
    .and_then(|o| o.check("restic key add"));
  drop(guard);
  added?;
  j.mounts.pop();
  let after = key_ids(&j, ctx).await?;
  let new = after
    .into_iter()
    .find(|id| !before.contains(id))
    .ok_or_else(|| ApiError::internal("加了口令但没找到新钥匙"))?;
  to_value(new)
}

async fn key_ids(
  j: &Job<'_>,
  ctx: &Ctx,
) -> Result<Vec<String>, ApiError> {
  Ok(
    list_keys(j, ctx)
      .await?
      .into_iter()
      .map(|key| key.id)
      .collect(),
  )
}

async fn list_keys(
  j: &Job<'_>,
  ctx: &Ctx,
) -> Result<Vec<ResticKeyInfo>, ApiError> {
  let out = j
    .restic(&["key", "list", "--json"], SHORT_TIMEOUT, false, ctx)
    .await?;
  match out.code {
    Some(NO_REPO) => return Ok(vec![]),
    Some(WRONG_PASSWORD) => {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "备份仓库口令不匹配",
      ));
    }
    _ => {}
  }
  let out = out.check("restic key list")?;
  serde_json::from_str(&out.stdout).map_err(|e| {
    ApiError::internal(format!("解析 restic 钥匙列表失败：{e}"))
  })
}

async fn ensure_repo(j: &Job<'_>, ctx: &Ctx) -> Result<(), ApiError> {
  let out = j
    .restic(&["cat", "config"], SHORT_TIMEOUT, false, ctx)
    .await?;
  if out.success {
    return Ok(());
  }
  if out.code != Some(NO_REPO) {
    out.check("restic cat config")?;
  }
  ctx.say("初始化备份仓库");
  j.restic(&["init"], SHORT_TIMEOUT, true, ctx)
    .await?
    .check("restic init")?;
  Ok(())
}

/// 快照 id：restic 的十六进制 id（可以是短 id）或 `latest`。
fn check_snapshot(id: &str) -> Result<(), ApiError> {
  let ok = id == "latest"
    || (id.len() >= 8
      && id.len() <= 64
      && id.bytes().all(|c| c.is_ascii_hexdigit()));
  if ok {
    Ok(())
  } else {
    Err(ApiError::invalid(format!("快照 id 不合法：{id}")))
  }
}

async fn check_data_mount_users(
  docker: &Docker,
  root: &Path,
  service: &str,
  writable_only: bool,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  let mounts = docker
    .bind_mount_active_users(
      &[root.to_path_buf()],
      service,
      writable_only,
      ctx,
    )
    .await?;
  if mounts.is_empty() {
    return Ok(());
  }
  let users = mounts
    .into_iter()
    .map(|m| m.project.unwrap_or(m.container))
    .collect::<std::collections::BTreeSet<_>>()
    .into_iter()
    .collect::<Vec<_>>()
    .join("、");
  Err(
    ApiError::new(
      ErrorCode::Conflict,
      format!(
        "无法安全操作 {}，仍有活动挂载：{users}",
        root.display()
      ),
    )
    .with_hint(
      "先用 wharf service stop 停止共用该目录的服务，再重试",
    ),
  )
}

async fn restore(
  mut j: Job<'_>,
  root: &Path,
  snapshot: &str,
  bwlimit_kbps: Option<u32>,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  let snapshot = j.resolve_snapshot_id(snapshot, ctx).await?;
  let srv = Path::new("/srv");
  if j.target.is_task_data() {
    reject_task_mountpoints(srv, j.repo_name)?;
  } else {
    reject_mountpoint(srv, j.service)?;
  }
  let nonce = crate::build::random_suffix();
  let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
  let work_name = format!("{}-{stamp}-{nonce}", j.repo_name);
  let srv_fd = DirFd::open_dir(srv).map_err(|e| dir_error(srv, e))?;
  let restore_dir = Path::new(RESTORE_DIR);
  let restore_fd = srv_fd
    .ensure_subdir(c".wharf-restore", 0o700)
    .map_err(|e| dir_error(restore_dir, e))?;
  let work = restore_dir.join(&work_name);
  let work_name_fd =
    component(work_name.as_ref()).map_err(io_err(&work))?;
  restore_fd
    .mkdir(&work_name_fd, 0o700)
    .map_err(io_err(&work))?;
  let _work = RestoreWork(work.clone());
  j.mounts.push(format!("{}:/restore", work.display()));
  ctx.say(format!("恢复快照 {snapshot}"));
  let include = root.display().to_string();
  let mut args = vec![
    "restore",
    snapshot.as_str(),
    "--json",
    "--target",
    "/restore",
    "--include",
    &include,
  ];
  let limit = bwlimit_kbps.map(|v| v.to_string());
  if let Some(limit) = limit.as_deref() {
    args.extend(["--limit-download", limit]);
  }
  j.restic(&args, LONG_TIMEOUT, true, ctx)
    .await?
    .check("restic restore")?;
  let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
  let kept_name = format!("{}-before-{stamp}-{nonce}", j.repo_name);
  check_data_mount_users(j.docker, root, j.repo_name, false, ctx)
    .await?;
  let installed = if j.target.is_task_data() {
    install_restored_task_data(
      srv,
      j.repo_name,
      &work_name,
      &kept_name,
      &snapshot,
    )
  } else {
    install_restored_tree(
      srv, j.service, &work_name, &kept_name, &snapshot,
    )
  };
  if installed.map_err(|e| {
    if e.code == ErrorCode::NotFound {
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("快照 {snapshot} 里没有 {}", root.display()),
      )
    } else {
      e
    }
  })? {
    let kept = restore_dir.join(kept_name);
    ctx.say(format!("原来的数据保留在 {}", kept.display()));
    to_value(kept.display().to_string())
  } else {
    Ok(Value::Null)
  }
}

pub async fn cleanup_containers(docker: &Docker) {
  for status in ["exited", "dead"] {
    let ctx = Ctx::detached();
    if let Ok(out) = docker
      .cmd()
      .args([
        "ps",
        "-aq",
        "--filter",
        "label=wharf.restic.service",
        "--filter",
        &format!("status={status}"),
      ])
      .timeout(SHORT_TIMEOUT)
      .run(&ctx)
      .await
      && out.success
    {
      let ids: Vec<_> = out
        .stdout
        .split_whitespace()
        .filter(|id| id.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
      if !ids.is_empty() {
        let _ = docker
          .cmd()
          .arg("rm")
          .args(ids)
          .timeout(SHORT_TIMEOUT)
          .run(&ctx)
          .await;
      }
    }
  }
}

fn restore_parents(
  srv: &Path,
) -> Result<Vec<(PathBuf, DirFd)>, ApiError> {
  let root = DirFd::open_dir(srv).map_err(|e| dir_error(srv, e))?;
  let mut parents = Vec::new();
  match root.open_subdir(c".wharf-restore") {
    Ok(dir) => parents.push((srv.join(".wharf-restore"), dir)),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
    Err(e) => return Err(dir_error(&srv.join(".wharf-restore"), e)),
  }
  for entry in root.read_entries(srv)? {
    if entry.dir
      && !entry.link
      && validate_name("服务", &entry.name).is_ok()
      && let Ok(name) = component(entry.name.as_ref())
      && let Ok(dir) = root.open_subdir(&name)
    {
      parents.push((srv.join(&entry.name), dir));
    }
  }
  Ok(parents)
}

pub(crate) fn restore_dir_stamp(
  name: &str,
) -> Option<(&str, chrono::NaiveDateTime)> {
  let (stem, nonce) = name.rsplit_once('-')?;
  if !restore_nonce(nonce) {
    return None;
  }
  let (prefix, time) = stem.rsplit_once('-')?;
  let (service, date) = prefix.rsplit_once('-')?;
  if date.len() != 8
    || time.len() != 6
    || !date.bytes().chain(time.bytes()).all(|b| b.is_ascii_digit())
  {
    return None;
  }
  let stamp = chrono::NaiveDateTime::parse_from_str(
    &stem[service.len() + 1..],
    "%Y%m%d-%H%M%S",
  )
  .ok()?;
  Some((service, stamp))
}

fn restore_nonce(nonce: &str) -> bool {
  nonce.len() == 8 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

fn remove_restore_entry(
  parent: &Path,
  fd: &DirFd,
  entry: &wharf_api_types::agent::FileEntry,
  ctx: &Ctx,
) -> Result<u64, ApiError> {
  let path = parent.join(&entry.name);
  let name = component(entry.name.as_ref()).map_err(io_err(&path))?;
  // Linux 的 bind 挂载可能与父目录同设备，必须额外核对挂载表。
  #[cfg(target_os = "linux")]
  if std::fs::read_to_string("/proc/self/mountinfo")
    .map_err(io_err(Path::new("/proc/self/mountinfo")))?
    .lines()
    .filter_map(|line| line.split_whitespace().nth(4))
    .any(|mount| Path::new(mount).starts_with(&path))
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!("{} 不是可安全清理的普通目录", path.display()),
    ));
  }
  let cancelled = || {
    if ctx.cancel.is_cancelled() {
      Err(std::io::ErrorKind::Interrupted.into())
    } else {
      Ok(())
    }
  };
  let dev = fd.stat_self().map_err(io_err(&path))?.st_dev;
  let child = fd.open_subdir(&name).map_err(io_err(&path))?;
  let bytes =
    restore_bytes(&child, dev, ctx).map_err(io_err(&path))?;
  if ctx.cancel.is_cancelled() {
    return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
  }
  fd.remove_tree(&name, &cancelled).map_err(io_err(&path))?;
  Ok(bytes)
}

pub fn cleanup_stale_restore_work(srv: &Path) {
  let Ok(parents) = restore_parents(srv) else {
    return;
  };
  let ctx = Ctx::detached();
  for (parent, fd) in parents {
    let Ok(entries) = fd.read_entries(&parent) else {
      continue;
    };
    let central = parent
      .file_name()
      .is_some_and(|name| name == ".wharf-restore");
    for entry in
      entries.into_iter().filter(|entry| entry.dir && !entry.link)
    {
      // 服务可能叫 foo-before，疑似留底只交给显式清理。
      let work = if central {
        entry
          .name
          .strip_prefix(".install-")
          .is_some_and(restore_nonce)
          || (restore_dir_stamp(&entry.name).is_some()
            && !entry.name.contains("-before-"))
      } else {
        entry
          .name
          .strip_prefix(".wharf-restore-")
          .and_then(restore_dir_stamp)
          .is_some_and(|(name, _)| name == "work")
      };
      if work
        && let Err(e) =
          remove_restore_entry(&parent, &fd, &entry, &ctx)
      {
        tracing::warn!("{}", e.message);
      }
    }
  }
}

pub fn prune_restore_kept(
  srv: &Path,
  older_than_days: u32,
  ctx: &Ctx,
) -> Result<wharf_api_types::agent::PruneRestoreResult, ApiError> {
  let cutoff = chrono::Utc::now().timestamp_millis()
    - i64::from(older_than_days) * 86_400_000;
  let mut result = wharf_api_types::agent::PruneRestoreResult {
    removed: 0,
    bytes: 0,
  };
  for (parent, fd) in restore_parents(srv)? {
    let central = parent
      .file_name()
      .is_some_and(|name| name == ".wharf-restore");
    for entry in fd
      .read_entries(&parent)?
      .into_iter()
      .filter(|entry| entry.dir && !entry.link)
    {
      if ctx.cancel.is_cancelled() {
        return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
      }
      let stamp = if central {
        restore_dir_stamp(&entry.name).filter(|(prefix, _)| {
          prefix.strip_suffix("-before").is_some_and(|service| {
            wharf_api_types::validate_backup_repo_name(service)
              .is_ok()
          })
        })
      } else {
        entry
          .name
          .strip_prefix(".wharf-restore-")
          .and_then(restore_dir_stamp)
          .filter(|(prefix, _)| *prefix == "before")
      };
      if stamp.is_some_and(|(_, stamp)| {
        older_than_days == 0
          || stamp.and_utc().timestamp_millis() < cutoff
      }) {
        let bytes = remove_restore_entry(&parent, &fd, &entry, ctx)?;
        result.removed += 1;
        result.bytes = result.bytes.saturating_add(bytes);
      }
    }
  }
  Ok(result)
}

fn restore_bytes(
  dir: &DirFd,
  dev: libc::dev_t,
  ctx: &Ctx,
) -> std::io::Result<u64> {
  let meta = dir.stat_self()?;
  if meta.st_dev != dev {
    return Err(std::io::Error::other("恢复目录跨挂载点"));
  }
  let mut bytes = meta.st_size.max(0) as u64;
  dir.visit_names(|name| {
    if ctx.cancel.is_cancelled() {
      return Err(std::io::ErrorKind::Interrupted.into());
    }
    let st = dir.lstat(name)?;
    let size = if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
      restore_bytes(&dir.open_subdir(name)?, dev, ctx)?
    } else {
      st.st_size.max(0) as u64
    };
    bytes = bytes.saturating_add(size);
    Ok(true)
  })?;
  Ok(bytes)
}

struct RestoreWork(PathBuf);
impl Drop for RestoreWork {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

fn install_restored_tree(
  srv: &Path,
  service: &str,
  work_name: &str,
  kept_name: &str,
  snapshot: &str,
) -> Result<bool, ApiError> {
  let srv_fd = DirFd::open_dir(srv).map_err(|e| dir_error(srv, e))?;
  let restore = srv.join(".wharf-restore");
  let restore_fd = srv_fd
    .open_subdir(c".wharf-restore")
    .map_err(|e| dir_error(&restore, e))?;
  let work = restore.join(work_name);
  let work_name =
    component(work_name.as_ref()).map_err(io_err(&work))?;
  let work_fd = restore_fd
    .open_subdir(&work_name)
    .map_err(|e| dir_error(&work, e))?;
  let fresh_parent =
    open_restored_dir(&work_fd, c"srv", srv, snapshot)?;
  let root = srv.join(service);
  let service = component(service.as_ref()).map_err(io_err(&root))?;
  let staged = StagedRestore::new(
    &restore_fd,
    &restore,
    &fresh_parent,
    &service,
  )
  .map_err(|e| dir_error(&root, e))?;
  staged.validate(&root, snapshot)?;
  install_checked_tree(
    &staged,
    &srv_fd,
    &restore_fd,
    &service,
    &restore.join(kept_name),
    &root,
  )
}

fn install_restored_task_data(
  srv: &Path,
  repo_name: &str,
  work_name: &str,
  kept_name: &str,
  snapshot: &str,
) -> Result<bool, ApiError> {
  let srv_fd = DirFd::open_dir(srv).map_err(|e| dir_error(srv, e))?;
  let restore = srv.join(".wharf-restore");
  let restore_fd = srv_fd
    .open_subdir(c".wharf-restore")
    .map_err(|e| dir_error(&restore, e))?;
  let work = restore.join(work_name);
  let work_name =
    component(work_name.as_ref()).map_err(io_err(&work))?;
  let work_fd = restore_fd
    .open_subdir(&work_name)
    .map_err(|e| dir_error(&work, e))?;
  let fresh_srv = open_restored_dir(&work_fd, c"srv", srv, snapshot)?;
  let task_dir = srv.join(repo_name);
  let task_c =
    component(repo_name.as_ref()).map_err(io_err(&task_dir))?;
  let fresh_task =
    open_restored_dir(&fresh_srv, &task_c, &task_dir, snapshot)?;
  let root = task_dir.join("data");
  let staged =
    StagedRestore::new(&restore_fd, &restore, &fresh_task, c"data")
      .map_err(|e| dir_error(&root, e))?;
  staged.validate(&root, snapshot)?;
  let live_task = srv_fd
    .ensure_subdir(&task_c, 0o755)
    .map_err(|e| dir_error(&task_dir, e))?;
  install_checked_tree(
    &staged,
    &live_task,
    &restore_fd,
    c"data",
    &restore.join(kept_name),
    &root,
  )
}

struct StagedRestore {
  dir: DirFd,
  _cleanup: RestoreWork,
}

const RESTORE_HINT: &str =
  "检查备份服务器是否异常，或换一份更早的快照";

impl StagedRestore {
  fn new(
    restore: &DirFd,
    path: &Path,
    fresh_parent: &DirFd,
    service: &std::ffi::CStr,
  ) -> std::io::Result<Self> {
    // 先把目录项移出 restic 的挂载范围，再扫描最终要落位的目录项。
    let name = format!(".install-{}", crate::build::random_suffix());
    let name_fd = component(name.as_ref())?;
    restore.mkdir(&name_fd, 0o700)?;
    let cleanup = RestoreWork(path.join(name));
    let dir = restore.open_subdir(&name_fd)?;
    fresh_parent.rename_to(service, &dir, c"tree")?;
    Ok(Self {
      dir,
      _cleanup: cleanup,
    })
  }

  fn validate(
    &self,
    root: &Path,
    snapshot: &str,
  ) -> Result<(), ApiError> {
    let fresh =
      open_restored_dir(&self.dir, c"tree", root, snapshot)?;
    validate_tree(&fresh, true).map_err(|e| {
      if e.code == ErrorCode::InvalidInput {
        ApiError::invalid(format!("快照 {snapshot} 包含指向服务目录之外的符号链接（{}），已拒绝恢复", e.message))
          .with_hint(RESTORE_HINT)
      } else { e }
    })
  }
}

fn open_restored_dir(
  parent: &DirFd,
  name: &std::ffi::CStr,
  path: &Path,
  snapshot: &str,
) -> Result<DirFd, ApiError> {
  parent.open_subdir(name).map_err(|e| {
    if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
      let link = parent.readlink(name).ok()
        .map(|target| format!("（{} -> {}）", path.display(), target.display()))
        .unwrap_or_default();
      ApiError::invalid(format!(
        "快照 {snapshot} 中的 {} 是符号链接或非目录，已拒绝恢复{link}", path.display()
      )).with_hint(RESTORE_HINT)
    } else {
      dir_error(path, e)
    }
  })
}

fn install_checked_tree(
  staged: &StagedRestore,
  srv_fd: &DirFd,
  restore_fd: &DirFd,
  service: &std::ffi::CStr,
  kept_path: &Path,
  root: &Path,
) -> Result<bool, ApiError> {
  let kept_name =
    component(kept_path.file_name().expect("保留目录有文件名"))
      .map_err(io_err(kept_path))?;
  let had_old = match srv_fd.lstat(service) {
    Ok(_) => {
      srv_fd
        .rename_to(service, restore_fd, &kept_name)
        .map_err(io_err(root))?;
      true
    }
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
    Err(e) => return Err(io_err(root)(e)),
  };
  if let Err(e) = staged.dir.rename_to(c"tree", srv_fd, service) {
    if had_old {
      restore_fd.rename_to(&kept_name, srv_fd, service).map_err(|rollback| {
        ApiError::internal(format!("恢复落位失败：{e}。无法还原原目录：{rollback}。原数据保留在 {}", kept_path.display()))
      })?;
    }
    return Err(io_err(root)(e));
  }
  Ok(had_old)
}

/// `restic backup --json` 最后一行是汇总。
fn parse_summary(stdout: &str) -> Result<BackupSummary, ApiError> {
  stdout
    .lines()
    .rev()
    .filter_map(|l| serde_json::from_str::<Value>(l).ok())
    .find(|v| v["message_type"] == "summary")
    .map(|v| BackupSummary {
      escaped_mounts: Vec::new(),
      snapshot_id: v["snapshot_id"]
        .as_str()
        .unwrap_or_default()
        .into(),
      files: v["total_files_processed"].as_u64().unwrap_or(0),
      bytes: v["total_bytes_processed"].as_u64().unwrap_or(0),
      added_bytes: v["data_added"].as_u64().unwrap_or(0),
    })
    .ok_or_else(|| ApiError::internal("restic backup 没有输出汇总"))
}

fn human(bytes: u64) -> String {
  const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
  let mut v = bytes as f64;
  let mut unit = 0;
  while v >= 1024.0 && unit < UNITS.len() - 1 {
    v /= 1024.0;
    unit += 1;
  }
  if unit == 0 {
    format!("{bytes} B")
  } else {
    format!("{v:.1} {}", UNITS[unit])
  }
}

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, ApiError> {
  serde_json::to_value(v)
    .map_err(|e| ApiError::internal(e.to_string()))
}

struct TempSecretFile(PathBuf);

impl TempSecretFile {
  fn create(path: &Path, content: &str) -> Result<Self, ApiError> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(path)
      .map_err(io_err(path))?;
    let guard = Self(path.to_path_buf());
    file.write_all(content.as_bytes()).map_err(io_err(path))?;
    Ok(guard)
  }
}

impl Drop for TempSecretFile {
  fn drop(&mut self) {
    let _ = std::fs::remove_file(&self.0);
  }
}

pub fn cleanup_temp_keys(dir: &Path) {
  for entry in std::fs::read_dir(dir).into_iter().flatten().flatten()
  {
    if entry
      .file_name()
      .to_string_lossy()
      .starts_with(".restic-newkey-")
      && entry.file_type().is_ok_and(|kind| kind.is_file())
      && std::fs::remove_file(entry.path()).is_err()
    {
      tracing::warn!("清理备份临时口令文件失败");
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn summary_from_last_line() {
    let out = r#"{"message_type":"status","percent_done":0.5}
{"message_type":"summary","snapshot_id":"abcdef0123456789","total_files_processed":3,"total_bytes_processed":2048,"data_added":100}"#;
    let s = parse_summary(out).unwrap();
    assert_eq!(s.snapshot_id, "abcdef0123456789");
    assert_eq!((s.files, s.bytes, s.added_bytes), (3, 2048, 100));
    assert!(parse_summary("").is_err());
  }

  #[test]
  fn snapshot_ids_are_checked() {
    assert!(check_snapshot("latest").is_ok());
    assert!(check_snapshot("4f2a9c1e").is_ok());
    assert!(check_snapshot("--target=/").is_err());
    assert!(check_snapshot("abc").is_err());
  }
}

#[cfg(test)]
mod restore_tests;

#[test]
fn rest_url_formats_ipv6() {
  assert_eq!(
    rest_url("fd00::2", 8000, "app").unwrap(),
    "rest:http://[fd00::2]:8000/app"
  );
}

#[test]
fn restic_temporary_key_is_removed_on_drop_or_startup() {
  use std::os::unix::fs::PermissionsExt;
  let data = tempfile::tempdir().unwrap();
  let path = data.path().join(".restic-newkey-fixture");
  {
    let _guard =
      TempSecretFile::create(&path, "fixture-secret").unwrap();
    assert_eq!(
      std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
      0o600
    );
  }
  assert!(!path.exists());
  std::fs::write(&path, b"fixture-old").unwrap();
  cleanup_temp_keys(data.path());
  assert!(!path.exists());
}
