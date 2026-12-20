//! 从代码构建镜像：取代码 → 定 Dockerfile（没有就按语言生成）→ 按镜像源先拉基础镜像 →
//! `docker build`。
//!
//! - 代码放在 `<数据目录>/builds/` 下的临时目录，结束后删除；数据目录在宿主机和
//!   agent 容器里路径相同，git 容器才能挂载它；
//! - git 克隆在临时容器里做（固定名字，取消或超时后按名字删掉），仓库地址、ref、
//!   token 都走环境变量，不出现在命令行里；
//! - 上传的代码包带一次性口令从控制面下载，校验 sha256 后再解压。

use std::{
  fs::{DirBuilder, OpenOptions},
  io::Write,
  os::unix::fs::{DirBuilderExt, OpenOptionsExt},
  path::{Component, Path, PathBuf},
  time::Duration,
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    BuildFetch, BuildJob, BuildResult, BuildSecret, GIT_IMAGE,
    PullPolicy, ResolveCommit,
  },
  build::{
    self, GIT_CREDENTIAL_HELPER, SourceTree, is_commit, pick_commit,
  },
  validate_name,
};

use crate::{
  docker::{Docker, io_err},
  exec::{Cmd, Ctx},
};

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const CLONE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// 只查 commit，比拉代码短得多；国内机器连 GitHub 失败要一分多钟才报错，留够时间带回真实原因。
const LS_REMOTE_TIMEOUT: Duration = Duration::from_secs(150);
const BUILD_TIMEOUT: Duration = Duration::from_secs(40 * 60);
/// 代码包大小上限，和控制面接收上传的上限一致。
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
/// 每个服务保留几个旧镜像，回滚到最近的版本时不用重新构建。
const KEEP_IMAGES: usize = 3;

/// 构建临时目录守卫：无论正常结束、返回错误还是任务取消/panic，都自动删除目录。
pub(crate) struct BuildWorkDir(PathBuf);

impl BuildWorkDir {
  pub(crate) fn create(
    data_dir: &Path,
    prefix: &str,
  ) -> Result<Self, ApiError> {
    let work = data_dir
      .join("builds")
      .join(format!("{prefix}-{}", random_suffix()));
    std::fs::create_dir_all(&work).map_err(io_err(&work))?;
    Ok(Self(work))
  }

  pub(crate) fn path(&self) -> &Path {
    &self.0
  }
}

impl Drop for BuildWorkDir {
  fn drop(&mut self) {
    if let Err(e) = std::fs::remove_dir_all(&self.0)
      && e.kind() != std::io::ErrorKind::NotFound
    {
      tracing::warn!("删除构建目录 {} 失败：{e}", self.0.display());
    }
  }
}

pub async fn run(
  docker: &Docker,
  core_url: &str,
  job: &BuildJob,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  validate_name("service", &job.service)?;
  let force = job.force || job.no_cache;
  let exists = !force && docker.image_exists(&job.image, ctx).await;
  let actual = if exists && job.expected_commit.is_some() {
    docker.image_label(&job.image, ctx).await
  } else {
    None
  };
  if should_skip_build(
    force,
    exists,
    job.expected_commit.as_deref(),
    actual.as_deref(),
  ) {
    ctx.say(format!("镜像 {} 已存在，跳过构建", job.image));
    return to_value(BuildResult {
      skipped: true,
      commit: actual,
      pushed: None,
    });
  }
  let work = BuildWorkDir::create(&docker.data_dir, &job.service)?;
  let result =
    build_in(docker, core_url, job, work.path(), ctx).await;
  drop(work);
  let result = result?;
  prune_old_images(docker, &job.service, &job.image).await;
  to_value(result)
}

async fn build_in(
  docker: &Docker,
  core_url: &str,
  job: &BuildJob,
  work: &Path,
  ctx: &Ctx,
) -> Result<BuildResult, ApiError> {
  let src = work.join("src");
  let commit = fetch_code(
    docker,
    core_url,
    &job.service,
    &job.fetch,
    &job.pull,
    work,
    ctx,
  )
  .await?;
  if let Some(expected) = job.expected_commit.as_deref()
    && !commit_matches(expected, commit.as_deref())
  {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      "取到的代码与固定的 Git commit 不一致",
    ));
  }

  let context = checked_subdir(&src, job.path.as_deref())?;
  let (dockerfile, images) = dockerfile(job, &context, work, ctx)?;

  let mut warnings = Vec::new();
  for image in &images {
    if let Err(e) =
      docker.pull(image, &job.pull, ctx, &mut warnings).await
    {
      if e.code == ErrorCode::Cancelled {
        return Err(e);
      }
      ctx.say(format!(
        "提醒：基础镜像 {image} 没有拉下来，交给 docker build 自己拉"
      ));
    }
  }

  ctx.say(format!("构建 {}", job.image));
  let (_secret_files, secret_mounts) =
    SecretFiles::create(work, &job.build_secrets)?;
  let _auth = crate::docker::DockerAuthDir::create(
    &docker.data_dir,
    &job.pull,
    None,
  )?;
  let secret_values = secret_redaction_values(&job.build_secrets);
  let build_ctx = redacted_ctx(ctx, &secret_values, &job.pull);
  let proxy = usable_proxy(job.pull.git_proxy.as_deref(), ctx).await;
  let DockerBuildSpec { args, envs } = build_docker_spec(
    job,
    &dockerfile,
    &context,
    commit.as_deref(),
    &secret_mounts,
    proxy.as_deref(),
  )?;
  let mut cmd = docker.cmd().args(args);
  if let Some(auth) = &_auth {
    cmd = cmd
      .env("DOCKER_CONFIG", auth.path().to_string_lossy().as_ref());
  }
  for (key, value) in envs {
    cmd = cmd.env(&key, &value);
  }
  let out = cmd
    .timeout(BUILD_TIMEOUT)
    .stream(true)
    .run(&build_ctx)
    .await?;
  if !out.success {
    let clean = job
      .pull
      .redact(&redact_build_secrets(&out.stderr, &secret_values));
    return Err(build_failed(&clean));
  }
  ctx.say(format!("已构建 {}", job.image));
  let pushed = if let Some(push_to) = &job.push_to {
    let immutable = match commit.as_deref() {
      Some(sha) if !sha.is_empty() => {
        format!("git-{}", &sha[..sha.len().min(12)])
      }
      _ => {
        let hash = job
          .image
          .rsplit_once(':')
          .map(|(_, t)| t)
          .unwrap_or("latest");
        format!("build-{}", &hash[..hash.len().min(12)])
      }
    };
    Some(
      docker
        .push(&job.image, push_to, &immutable, &job.pull, ctx)
        .await?,
    )
  } else {
    None
  };
  Ok(BuildResult {
    skipped: false,
    commit,
    pushed,
  })
}

struct SecretFiles {
  dir: PathBuf,
  files: Vec<PathBuf>,
}

impl SecretFiles {
  fn create(
    work: &Path,
    secrets: &[BuildSecret],
  ) -> Result<(Self, Vec<(String, PathBuf)>), ApiError> {
    if secrets.is_empty() {
      return Ok((
        Self {
          dir: PathBuf::new(),
          files: Vec::new(),
        },
        Vec::new(),
      ));
    }
    for secret in secrets {
      if !build::is_valid_build_secret_id(&secret.id) {
        return Err(ApiError::invalid(format!(
          "构建期密钥 id {} 不合法",
          secret.id
        )));
      }
    }
    let dir = work.join("secrets");
    DirBuilder::new()
      .mode(0o700)
      .create(&dir)
      .map_err(io_err(&dir))?;
    let mut guard = Self {
      dir: dir.clone(),
      files: Vec::with_capacity(secrets.len()),
    };
    let mut mounts = Vec::with_capacity(secrets.len());
    for (idx, secret) in secrets.iter().enumerate() {
      let path = dir.join(format!("s{idx}"));
      let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(io_err(&path))?;
      guard.files.push(path.clone());
      file
        .write_all(secret.value.0.as_bytes())
        .map_err(io_err(&path))?;
      file.flush().map_err(io_err(&path))?;
      mounts.push((secret.id.clone(), path));
    }
    Ok((guard, mounts))
  }
}

impl Drop for SecretFiles {
  fn drop(&mut self) {
    for path in &self.files {
      if let Ok(meta) = std::fs::metadata(path)
        && let Ok(mut file) =
          OpenOptions::new().write(true).open(path)
      {
        let len = meta.len().min(1024 * 1024) as usize;
        let _ = file.write_all(&vec![0u8; len]);
        let _ = file.set_len(0);
      }
      let _ = std::fs::remove_file(path);
    }
    if !self.dir.as_os_str().is_empty() {
      let _ = std::fs::remove_dir_all(&self.dir);
    }
  }
}

fn secret_redaction_values(secrets: &[BuildSecret]) -> Vec<String> {
  let mut values = std::collections::BTreeSet::new();
  for secret in secrets {
    let raw = secret.value.0.as_str();
    if raw.len() >= 6 {
      values.insert(raw.to_string());
    }
    for line in raw.lines().map(str::trim) {
      if line.len() >= 6 && !line.starts_with("-----") {
        values.insert(line.to_string());
      }
    }
  }
  let mut out: Vec<String> = values.into_iter().collect();
  out.sort_by_key(|v| std::cmp::Reverse(v.len()));
  out
}

fn redact_build_secrets(text: &str, values: &[String]) -> String {
  values
    .iter()
    .fold(text.to_string(), |acc, val| acc.replace(val, "***"))
}

fn redacted_ctx(
  ctx: &Ctx,
  values: &[String],
  policy: &PullPolicy,
) -> Ctx {
  let mut out = ctx.clone();
  if values.is_empty() && policy.creds.is_empty() {
    return out;
  }
  if let Some(progress) = out.progress.take() {
    let values = values.to_vec();
    let policy = policy.clone();
    out.progress = Some(std::sync::Arc::new(move |line| {
      progress(policy.redact(&redact_build_secrets(&line, &values)));
    }));
  }
  out
}

struct DockerBuildSpec {
  args: Vec<String>,
  envs: Vec<(String, String)>,
}

fn build_docker_spec(
  job: &BuildJob,
  dockerfile: &Path,
  context: &Path,
  commit: Option<&str>,
  secret_mounts: &[(String, PathBuf)],
  proxy: Option<&str>,
) -> Result<DockerBuildSpec, ApiError> {
  let mut args = vec![
    "build".to_string(),
    "--progress".into(),
    "plain".into(),
    "--pull=false".into(),
  ];
  let mut envs =
    vec![("DOCKER_BUILDKIT".to_string(), "1".to_string())];
  if job.no_cache {
    args.push("--no-cache".into());
  }
  if let Some(target) = &job.target {
    if !build::is_valid_build_target(target) {
      return Err(ApiError::invalid(format!(
        "构建目标阶段 {target} 不合法"
      )));
    }
    args.push("--target".into());
    args.push(target.clone());
  }
  args.push("-t".into());
  args.push(job.image.clone());
  args.push("-f".into());
  args.push(dockerfile.to_string_lossy().to_string());
  args.push("--label".into());
  args.push(format!("wharf.service={}", job.service));
  if let Some(sha) = commit {
    args.push("--label".into());
    args.push(format!("wharf.commit={sha}"));
  }
  for (id, path) in secret_mounts {
    if !build::is_valid_build_secret_id(id) {
      return Err(ApiError::invalid(format!(
        "构建期密钥 id {id} 不合法"
      )));
    }
    args.push("--secret".into());
    args.push(format!("id={id},src={}", path.display()));
  }
  for (key, value) in &job.build_env {
    if !job.build_args.contains_key(key) {
      args.push("--build-arg".into());
      args.push(key.clone());
      envs.push((key.clone(), value.clone()));
    }
  }
  for (key, value) in &job.build_args {
    if !build::is_valid_build_arg_key(key) || value.contains('\0') {
      return Err(ApiError::invalid(format!(
        "构建参数 {key} 不合法或属于系统保留变量名"
      )));
    }
    args.push("--build-arg".into());
    args.push(format!("{key}={value}"));
  }
  // 构建时下载依赖也走出口；镜像源、内网直连。代理参数是预定义的，不会写进镜像历史。
  if let Some(p) = proxy {
    let p = if p.contains("://127.0.0.1:") {
      args.push("--add-host".into());
      args.push("host.docker.internal:host-gateway".into());
      p.replace("://127.0.0.1:", "://host.docker.internal:")
    } else {
      p.to_string()
    };
    let direct = no_proxy(
      &job.pull,
      job.build_env.values().chain(job.build_args.values()),
    );
    for (k, v) in [
      ("HTTP_PROXY", &p),
      ("HTTPS_PROXY", &p),
      ("http_proxy", &p),
      ("https_proxy", &p),
      ("NO_PROXY", &direct),
      ("no_proxy", &direct),
    ] {
      if !job.build_args.contains_key(k) {
        args.push("--build-arg".into());
        args.push(k.to_string());
        envs.push((k.to_string(), v.clone()));
      }
    }
  }
  args.push(context.to_string_lossy().to_string());
  Ok(DockerBuildSpec { args, envs })
}

/// 把代码取到 `<work>/src`：下载控制面上的代码包，或在容器里 git clone。
/// 返回 git 来源的 commit。
pub async fn fetch_code(
  docker: &Docker,
  core_url: &str,
  name: &str,
  fetch: &BuildFetch,
  pull: &PullPolicy,
  work: &Path,
  ctx: &Ctx,
) -> Result<Option<String>, ApiError> {
  let src = work.join("src");
  std::fs::create_dir_all(&src).map_err(io_err(&src))?;
  let commit = match fetch {
    BuildFetch::Upload { sha256, token } => {
      let archive = work.join("source.tar.gz");
      download(core_url, sha256, &token.0, &archive, ctx).await?;
      ctx.say("解压代码");
      let executable = std::env::current_exe().map_err(|e| {
        ApiError::internal(format!("找不到当前 agent 程序：{e}"))
      })?;
      unpack_upload(
        &executable,
        &archive,
        &src,
        Duration::from_secs(300),
        ctx,
      )
      .await?;
      None
    }
    BuildFetch::Git {
      repo,
      reference,
      token,
      user,
      fallback_ref,
    } => Some({
      // 先按服务器的镜像源拉 git 镜像，`docker run` 自己拉只认官方地址。
      if !docker.image_exists(GIT_IMAGE, ctx).await {
        docker.pull(GIT_IMAGE, pull, ctx, &mut Vec::new()).await?;
      }
      clone(
        docker,
        name,
        repo,
        reference,
        token.as_ref().map(|t| t.0.as_str()),
        user.as_deref(),
        fallback_ref.as_deref(),
        usable_proxy(pull.git_proxy.as_deref(), ctx)
          .await
          .as_deref(),
        pull.github_mirror.as_deref(),
        &src,
        ctx,
      )
      .await?
    }),
  };
  tokio::task::spawn_blocking(move || check_tree(&src))
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
  Ok(commit)
}

async fn unpack_upload(
  executable: &Path,
  archive: &Path,
  to: &Path,
  timeout: Duration,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  let out = Cmd::new(&executable.to_string_lossy())
    .arg("unpack")
    .arg(archive.to_string_lossy())
    .arg(to.to_string_lossy())
    .timeout(timeout)
    .run(ctx)
    .await?
    .check("解压代码包")?;
  serde_json::from_str::<Result<(), ApiError>>(&out.stdout)
    .map_err(|_| ApiError::internal("不能解析解压进程的结果"))?
}

/// 构建日志已经实时打出来了，错误里只留 BuildKit 报的 ERROR 行。
fn build_failed(stderr: &str) -> ApiError {
  let mut errors: Vec<&str> = Vec::new();
  for line in stderr.lines().filter(|l| l.contains("ERROR")) {
    let line = line.trim();
    if !errors.contains(&line) {
      errors.push(line);
    }
  }
  let detail = match errors.len() {
    0 => crate::exec::tail_lines(stderr, 5),
    n => errors[n.saturating_sub(3)..].join("\n"),
  };
  let error = ApiError::new(
    ErrorCode::AgentFailed,
    format!("构建失败：{detail}"),
  )
  .with_hint(
    if stderr.contains("unknown flag: --secret")
      || stderr.contains("requires BuildKit")
      || stderr.contains("legacy builder is deprecated")
    {
      "构建机 Docker 不支持 BuildKit，请升级 Docker 或安装 docker-buildx-plugin"
    } else {
      "完整的构建日志在这次执行的输出里"
    },
  );
  crate::external::build_error(error, &detail)
}

/// 用代码里的 Dockerfile，没有就按语言生成到构建目录外面（不混进代码）。
/// 返回 Dockerfile 路径和要先拉的镜像。
fn dockerfile(
  job: &BuildJob,
  context: &Path,
  work: &Path,
  ctx: &Ctx,
) -> Result<(PathBuf, Vec<String>), ApiError> {
  if let Some(path) = &job.dockerfile {
    relative(path)?;
  }
  let resolved = build::resolve_dockerfile(
    &FsTree(context),
    job.dockerfile_content.as_deref(),
    job.dockerfile.as_deref(),
    &build::Options {
      service: &job.service,
      port: job.port,
      base: job.base.as_deref(),
      start: job.start.as_deref(),
      template: job.template.as_deref(),
      install: job.install.as_deref(),
    },
  )?;
  use build::ResolvedDockerfile::*;
  let (content, images) = match resolved {
    File { path, images, .. } => {
      ctx.say(format!("使用代码里的 {path}"));
      return Ok((
        checked_path(context, &context.join(path))?,
        images,
      ));
    }
    Inline { content, images } => {
      ctx.say("使用 Wharf 里保存的 Dockerfile");
      (content, images)
    }
    Template(g) => {
      ctx.say(format!(
        "按 {} 模板生成 Dockerfile（启动：{}）：",
        g.language,
        g.start.replace('\n', "; ")
      ));
      for line in g.dockerfile.lines() {
        ctx.say(format!("  {line}"));
      }
      (g.dockerfile, g.images)
    }
  };
  let path = work.join("Dockerfile.wharf");
  std::fs::write(&path, content).map_err(io_err(&path))?;
  Ok((path, images))
}

/// 代理能连上才用；连不上（出口机器离线）时退回直连。
pub(crate) async fn usable_proxy(
  proxy: Option<&str>,
  ctx: &Ctx,
) -> Option<String> {
  let p = proxy?.trim();
  if p.is_empty() {
    return None;
  }
  let rest = p.split_once("://").map_or(p, |(_, r)| r);
  let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
  let host = host.trim_end_matches('/');
  let ok = tokio::time::timeout(
    Duration::from_secs(3),
    tokio::net::TcpStream::connect(host),
  )
  .await
  .is_ok_and(|r| r.is_ok());
  if !ok {
    ctx.say(format!(
      "提醒：代理 {} 连不上，改用直连",
      wharf_api_types::agent::mask_url(p)
    ));
  }
  ok.then(|| p.to_string())
}

/// 构建时不走代理的地址：内网、镜像源、构建参数里写的镜像站。
pub(crate) fn no_proxy<'a>(
  pull: &'a PullPolicy,
  env: impl Iterator<Item = &'a String>,
) -> String {
  let mut hosts: Vec<String> = [
    "localhost",
    "127.0.0.1",
    "::1",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
  ]
  .map(String::from)
  .to_vec();
  let urls = pull.mirrors.values().flatten().chain(env);
  for u in urls {
    if let Some(host) = extract_no_proxy_host(u)
      && !hosts.contains(&host)
    {
      hosts.push(host);
    }
  }
  hosts.join(",")
}

/// 只接受代码里的相对路径，不能跳出去。
pub(crate) fn relative(p: &str) -> Result<PathBuf, ApiError> {
  let path = PathBuf::from(p.trim_start_matches("./"));
  let ok = !p.is_empty()
    && path
      .components()
      .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
  if ok {
    Ok(path)
  } else {
    Err(ApiError::invalid(format!(
      "路径 {p} 不合法：要写代码里的相对路径"
    )))
  }
}

fn check_tree(root: &Path) -> Result<(), ApiError> {
  let fd = crate::dirfd::DirFd::open_dir(root)
    .map_err(|e| crate::dirfd::dir_error(root, e))?;
  crate::dirfd::validate_tree(&fd, false)
}

pub(crate) fn checked_path(
  root: &Path,
  path: &Path,
) -> Result<PathBuf, ApiError> {
  let base = root.canonicalize().map_err(io_err(root))?;
  let candidate = path.canonicalize().map_err(io_err(path))?;
  if candidate.starts_with(base) {
    Ok(candidate)
  } else {
    Err(ApiError::invalid(format!(
      "路径 {} 指向构建目录之外",
      path.display()
    )))
  }
}

pub(crate) fn checked_subdir(
  root: &Path,
  rel: Option<&str>,
) -> Result<PathBuf, ApiError> {
  let path =
    root.join(rel.map(relative).transpose()?.unwrap_or_default());
  let path = checked_path(root, &path)?;
  if !path.is_dir() {
    return Err(ApiError::invalid(format!(
      "代码里没有目录 {}",
      rel.unwrap_or_default()
    )));
  }
  Ok(path)
}

struct FsTree<'a>(&'a Path);

impl SourceTree for FsTree<'_> {
  fn exists(&self, path: &str) -> bool {
    checked_path(self.0, &self.0.join(path))
      .is_ok_and(|p| p.is_file())
  }

  fn read(&self, path: &str) -> Option<String> {
    let path = checked_path(self.0, &self.0.join(path)).ok()?;
    // 只读小文件：判断语言用不到大文件。
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
      return None;
    }
    std::fs::read_to_string(path).ok()
  }

  fn list(&self, dir: &str) -> Vec<String> {
    let Ok(path) = checked_path(self.0, &self.0.join(dir)) else {
      return vec![];
    };
    let Ok(entries) = std::fs::read_dir(path) else {
      return vec![];
    };
    entries
      .filter_map(Result::ok)
      .map(|e| {
        let name = e.file_name().to_string_lossy().to_string();
        if e.file_type().is_ok_and(|t| t.is_dir()) {
          format!("{name}/")
        } else {
          name
        }
      })
      .collect()
  }
}

async fn download(
  core_url: &str,
  sha256: &str,
  token: &str,
  to: &Path,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  if sha256.len() != 64
    || !sha256.bytes().all(|c| c.is_ascii_hexdigit())
  {
    return Err(ApiError::invalid("代码包的 sha256 不合法"));
  }
  ctx.say("从控制面下载代码包");
  let url = format!(
    "{}/agent/uploads/{sha256}",
    core_url.trim_end_matches('/')
  );
  let fetch = async {
    let client = reqwest::Client::builder()
      .timeout(DOWNLOAD_TIMEOUT)
      .build()
      .map_err(|e| ApiError::internal(e.to_string()))?;
    let resp = client
      .get(&url)
      .bearer_auth(token)
      .send()
      .await
      .map_err(|e| download_err(&e.without_url().to_string()))?;
    if !resp.status().is_success() {
      return Err(download_err(&format!("HTTP {}", resp.status())));
    }
    let mut file =
      tokio::fs::File::create(to).await.map_err(io_err(to))?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut resp = resp;
    while let Some(chunk) = resp
      .chunk()
      .await
      .map_err(|e| download_err(&e.without_url().to_string()))?
    {
      size += chunk.len() as u64;
      if size > MAX_ARCHIVE {
        return Err(download_err("代码包超过 512 MiB"));
      }
      hasher.update(&chunk);
      file.write_all(&chunk).await.map_err(io_err(to))?;
    }
    file.flush().await.map_err(io_err(to))?;
    if hex::encode(hasher.finalize()) != sha256 {
      return Err(download_err("sha256 不一致"));
    }
    ctx.say(format!("已下载 {} KiB", size / 1024));
    Ok(())
  };
  tokio::select! {
    r = fetch => r,
    _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "下载代码包已取消")),
  }
}

fn download_err(detail: &str) -> ApiError {
  ApiError::new(
    ErrorCode::AgentFailed,
    format!("从控制面下载代码包失败：{detail}"),
  )
}

/// 在临时容器里浅克隆到 `src`，返回 commit。
#[allow(clippy::too_many_arguments)]
async fn clone(
  docker: &Docker,
  service: &str,
  repo: &str,
  reference: &str,
  token: Option<&str>,
  user: Option<&str>,
  fallback_ref: Option<&str>,
  proxy: Option<&str>,
  mirror: Option<&str>,
  src: &Path,
  ctx: &Ctx,
) -> Result<String, ApiError> {
  match proxy {
    Some(p) => ctx.say(format!(
      "拉取代码 {repo} @ {reference}（经代理 {}）",
      wharf_api_types::agent::mask_url(p)
    )),
    None => ctx.say(format!("拉取代码 {repo} @ {reference}")),
  }
  let mirror = mirror.filter(|_| token.is_none());
  let name = format!("wharf-git-{service}-{}", random_suffix());
  let script = format!("{GIT_AUTH}\n{CLONE_SCRIPT}");
  let cmd = docker
    .cmd()
    .args([
      "create",
      "--label",
      "wharf.temp=1",
      "--name",
      &name,
      "--network",
      "host",
    ])
    .args(["-v", &format!("{}:/git", src.display()), "-w", "/git"])
    .args(GIT_FETCH_ENV)
    .args(["-e", "GIT_TERMINAL_PROMPT=0"])
    .args(GIT_MIRROR_ENV)
    .args(["--entrypoint", "sh", GIT_IMAGE, "-c", &script])
    .env("REPO", repo)
    .env("REF", reference)
    .env("WHARF_GIT_CREDENTIAL_HELPER", GIT_CREDENTIAL_HELPER)
    .env("GIT_USER", git_auth_user(repo, user))
    .env(
      "GIT_AUTH_SCOPE",
      &git_origin_scope(repo).unwrap_or_default(),
    )
    .env(
      "FALLBACK_REF",
      fallback_ref
        .filter(|_| is_commit(reference))
        .unwrap_or_default(),
    )
    .env("GIT_TOKEN", token.unwrap_or_default())
    .env("HTTPS_PROXY", proxy.unwrap_or_default())
    .env("HTTP_PROXY", proxy.unwrap_or_default())
    .env("https_proxy", proxy.unwrap_or_default())
    .env("http_proxy", proxy.unwrap_or_default())
    .env("NO_PROXY", &git_no_proxy(mirror))
    .env("no_proxy", &git_no_proxy(mirror))
    .envs(github_mirror_env(mirror))
    .timeout(CLONE_TIMEOUT);
  let result =
    crate::helper::run_and_cleanup(docker, &name, cmd, ctx).await;
  let hide = |mut e: ApiError| {
    if let Some(m) = mirror {
      e.message = wharf_api_types::agent::redact_addr(&e.message, m);
    }
    crate::external::github_error(e, repo, token)
  };
  let out = result.and_then(|o| o.check("拉取代码")).map_err(hide)?;
  let commit = out
    .stdout
    .lines()
    .map(str::trim)
    .rfind(|l| {
      l.len() == 40 && l.bytes().all(|c| c.is_ascii_hexdigit())
    })
    .ok_or_else(|| {
      ApiError::new(ErrorCode::AgentFailed, "拉取代码后读不到 commit")
    })?
    .to_string();
  ctx.say(format!("commit {}", &commit[..12]));
  Ok(commit)
}

const GIT_FETCH_ENV: [&str; 26] = [
  "-e",
  "REPO",
  "-e",
  "REF",
  "-e",
  "GIT_TOKEN",
  "-e",
  "GIT_USER",
  "-e",
  "GIT_AUTH_SCOPE",
  "-e",
  "WHARF_GIT_CREDENTIAL_HELPER",
  "-e",
  "FALLBACK_REF",
  "-e",
  "HTTPS_PROXY",
  "-e",
  "HTTP_PROXY",
  "-e",
  "https_proxy",
  "-e",
  "http_proxy",
  "-e",
  "NO_PROXY",
  "-e",
  "no_proxy",
];

const GIT_AUTH: &str = r#"set -e
export GIT_ALLOW_PROTOCOL=https:http:ssh:git
export GIT_SSH_COMMAND="ssh -oBatchMode=yes"
run_git() {
  if [ -n "$GIT_TOKEN" ] && [ -n "$GIT_AUTH_SCOPE" ]; then
    git -c protocol.file.allow=never -c http.followRedirects=initial -c credential.helper= -c "credential.$GIT_AUTH_SCOPE.helper=$WHARF_GIT_CREDENTIAL_HELPER" "$@"
  else
    git -c protocol.file.allow=never "$@"
  fi
}"#;

const CLONE_SCRIPT: &str = r#"git init -q
git remote add -- origin "$REPO"
target=FETCH_HEAD
if ! run_git fetch -q --depth 1 -- origin "$REF"; then
  [ -n "$FALLBACK_REF" ] || exit 1
  if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
    run_git fetch -q --unshallow -- origin "$FALLBACK_REF"
  else
    run_git fetch -q -- origin "$FALLBACK_REF"
  fi
  git cat-file -e "$REF^{commit}"
  target="$REF"
fi
git -c advice.detachedHead=false checkout -q "$target"
if [ -f .gitmodules ]; then
  run_git submodule sync --recursive
  run_git submodule update --init --recursive --depth 1 ||
    run_git submodule update --init --recursive
fi
git rev-parse HEAD
find . -name .git -prune -exec rm -rf {} +"#;

fn git_origin_scope(repo: &str) -> Option<String> {
  let url = reqwest::Url::parse(repo).ok()?;
  match url.scheme() {
    "http" | "https" if url.host().is_some() => {
      Some(format!("{}/", url.origin().ascii_serialization()))
    }
    _ => None,
  }
}

fn git_auth_user<'a>(repo: &str, user: Option<&'a str>) -> &'a str {
  user.unwrap_or_else(|| {
    let host = reqwest::Url::parse(repo)
      .ok()
      .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
    match host.as_deref() {
      Some("bitbucket.org") => "x-token-auth",
      Some(host) if host.contains("gitlab") => "oauth2",
      _ => "x-access-token",
    }
  })
}

fn git_no_proxy(mirror: Option<&str>) -> String {
  let mirror =
    mirror.and_then(|m| reqwest::Url::parse(m.trim()).ok());
  build::git_no_proxy(
    mirror.as_ref().and_then(reqwest::Url::host_str),
  )
}

/// 传给 git 容器的环境变量名：用 git 的 `GIT_CONFIG_*` 设 `url.<镜像>.insteadOf`。
const GIT_MIRROR_ENV: [&str; 6] = [
  "-e",
  "GIT_CONFIG_COUNT",
  "-e",
  "GIT_CONFIG_KEY_0",
  "-e",
  "GIT_CONFIG_VALUE_0",
];

/// 有 GitHub 镜像时把 `https://github.com/` 换成它；没有时 `GIT_CONFIG_COUNT=0`。
fn github_mirror_env(
  mirror: Option<&str>,
) -> Vec<(&'static str, String)> {
  match mirror.map(str::trim).filter(|m| !m.is_empty()) {
    Some(m) => vec![
      ("GIT_CONFIG_COUNT", "1".into()),
      (
        "GIT_CONFIG_KEY_0",
        format!("url.{}/.insteadOf", m.trim_end_matches('/')),
      ),
      ("GIT_CONFIG_VALUE_0", "https://github.com/".into()),
    ],
    None => vec![
      ("GIT_CONFIG_COUNT", "0".into()),
      ("GIT_CONFIG_KEY_0", String::new()),
      ("GIT_CONFIG_VALUE_0", String::new()),
    ],
  }
}

/// 分支或标签现在指向的 commit。已经是 commit 的原样返回。
pub async fn resolve_commit(
  _docker: &Docker,
  job: &ResolveCommit,
  ctx: &Ctx,
) -> Result<String, ApiError> {
  validate_name("service", &job.service)?;
  let BuildFetch::Git {
    repo,
    reference,
    token,
    user,
    ..
  } = &job.fetch
  else {
    return Err(ApiError::invalid("只有 git 来源能查 commit"));
  };
  if is_commit(reference) {
    return Ok(reference.to_lowercase());
  }
  let mirror = job
    .pull
    .github_mirror
    .as_deref()
    .filter(|_| token.is_none());
  let proxy = usable_proxy(job.pull.git_proxy.as_deref(), ctx)
    .await
    .unwrap_or_default();
  // 带上 `^{}`：附注标签要取它指向的 commit，不是标签对象本身。
  let script = format!(
    r#"{GIT_AUTH}
run_git ls-remote -- "$REPO" "$REF" "$REF^{{}}""#
  );
  let result = Cmd::new("sh")
    .args(["-c", &script])
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("REPO", repo)
    .env("REF", reference)
    .env("WHARF_GIT_CREDENTIAL_HELPER", GIT_CREDENTIAL_HELPER)
    .env("GIT_USER", git_auth_user(repo, user.as_deref()))
    .env(
      "GIT_AUTH_SCOPE",
      &git_origin_scope(repo).unwrap_or_default(),
    )
    .env(
      "GIT_TOKEN",
      token.as_ref().map(|t| t.0.as_str()).unwrap_or_default(),
    )
    .env("HTTPS_PROXY", &proxy)
    .env("HTTP_PROXY", &proxy)
    .env("https_proxy", &proxy)
    .env("http_proxy", &proxy)
    .env("NO_PROXY", &git_no_proxy(mirror))
    .env("no_proxy", &git_no_proxy(mirror))
    .envs(github_mirror_env(mirror))
    .timeout(LS_REMOTE_TIMEOUT)
    .run(ctx)
    .await;
  let out = result.and_then(|o| o.check("查询代码版本")).map_err(
    |mut e| {
      e.message = job.pull.redact(&e.message);
      crate::external::github_error(
        e,
        repo,
        token.as_ref().map(|t| t.0.as_str()),
      )
    },
  )?;
  pick_commit(&out.stdout, reference).ok_or_else(|| {
    ApiError::invalid(format!("仓库里没有分支或标签 {reference}"))
  })
}

pub(crate) async fn remove_container(docker: &Docker, name: &str) {
  let _ = docker
    .cmd()
    .args(["rm", "-f", name])
    .timeout(Duration::from_secs(30))
    .run(&Ctx::detached())
    .await;
}

/// 启动时清理上次异常退出遗留的构建临时目录和 Docker 登录凭据目录。
pub(crate) fn cleanup_stale_dirs(data_dir: &Path) {
  let builds = data_dir.join("builds");
  if let Ok(entries) = std::fs::read_dir(&builds) {
    for entry in entries.flatten() {
      let path = entry.path();
      let res = if path.is_dir() {
        std::fs::remove_dir_all(&path)
      } else {
        std::fs::remove_file(&path)
      };
      if let Err(e) = res
        && e.kind() != std::io::ErrorKind::NotFound
      {
        tracing::warn!(
          "清理遗留构建目录 {} 失败：{e}",
          path.display()
        );
      }
    }
  }
  let auth = data_dir.join("docker-auth");
  if let Ok(entries) = std::fs::read_dir(&auth) {
    for entry in entries.flatten() {
      let path = entry.path();
      let config = path.join("config.json");
      if let Ok(meta) = std::fs::metadata(&config) {
        let len = meta.len().min(1024 * 1024) as usize;
        let _ = std::fs::write(&config, vec![0u8; len]);
      }
      let res = if path.is_dir() {
        std::fs::remove_dir_all(&path)
      } else {
        std::fs::remove_file(&path)
      };
      if let Err(e) = res
        && e.kind() != std::io::ErrorKind::NotFound
      {
        tracing::warn!(
          "清理遗留临时凭据目录 {} 失败：{e}",
          path.display()
        );
      }
    }
  }
}

/// 启动时清理上次异常退出遗留的 git 克隆与边缘构建临时容器。
pub(crate) async fn cleanup_temp_containers(docker: &Docker) {
  for prefix in ["^/wharf-git-", "^/wharf-edge-"] {
    let Ok(out) = docker
      .cmd()
      .args([
        "ps",
        "-aq",
        "--filter",
        "label=wharf.temp=1",
        "--filter",
        &format!("name={prefix}"),
      ])
      .timeout(Duration::from_secs(15))
      .run(&Ctx::detached())
      .await
    else {
      continue;
    };
    if !out.success {
      continue;
    }
    for id in
      out.stdout.lines().map(str::trim).filter(|s| !s.is_empty())
    {
      remove_container(docker, id).await;
    }
  }
}

/// 删掉这个服务更早的镜像，保留最近几个。正在用的删不掉，忽略错误。
async fn prune_old_images(
  docker: &Docker,
  service: &str,
  current: &str,
) {
  let ctx = Ctx::detached();
  let Ok(out) = docker
    .cmd()
    .args([
      "images",
      "--no-trunc",
      "--filter",
      &format!("label=wharf.service={service}"),
      "--format",
      "{{.ID}}\t{{.Repository}}:{{.Tag}}",
    ])
    .timeout(Duration::from_secs(30))
    .run(&ctx)
    .await
  else {
    return;
  };
  for image in
    select_stale_image_ids(&out.stdout, current, KEEP_IMAGES)
  {
    let _ = docker
      .cmd()
      .args(["image", "rm", image])
      .timeout(Duration::from_secs(60))
      .run(&ctx)
      .await;
  }
}

fn select_stale_image_ids<'a>(
  lines: &'a str,
  keep: &str,
  count: usize,
) -> Vec<&'a str> {
  let rows = || lines.lines().filter_map(|l| l.split_once('\t'));
  let current =
    rows().find(|(_, tag)| *tag == keep).map(|(id, _)| id);
  let mut seen = std::collections::BTreeSet::new();
  rows()
    .map(|(id, _)| id)
    .filter(|id| Some(*id) != current && seen.insert(*id))
    .skip(count.saturating_sub(usize::from(current.is_some())))
    .collect()
}

pub(crate) fn random_suffix() -> String {
  let mut bytes = [0u8; 4];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  hex::encode(bytes)
}

pub(crate) fn to_value<T: serde::Serialize>(
  v: T,
) -> Result<Value, ApiError> {
  serde_json::to_value(v)
    .map_err(|e| ApiError::internal(e.to_string()))
}

fn extract_no_proxy_host(raw: &str) -> Option<String> {
  let url = if raw.contains("://") {
    reqwest::Url::parse(raw)
  } else {
    reqwest::Url::parse(&format!("http://{raw}"))
  }
  .ok()?;
  let host = url.host_str()?;
  (host.contains('.') || host.contains(':'))
    .then(|| host.trim_matches(['[', ']']).to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn picks_commit_from_ls_remote() {
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let c = "c".repeat(40);
    let out = format!(
      "{a}\trefs/heads/main\n{b}\trefs/tags/v1\n{c}\trefs/tags/v1^{{}}\n"
    );
    assert_eq!(pick_commit(&out, "main"), Some(a));
    // 附注标签取它指向的 commit。
    assert_eq!(pick_commit(&out, "v1"), Some(c));
    assert_eq!(pick_commit(&out, "dev"), None);
  }

  #[test]
  fn build_error_keeps_only_error_lines() {
    let log = "#8 RUN pip install\n#8 1.5 ERROR: HTTP 403\n#8 ERROR: exit 1\n------\n#8 1.5 ERROR: HTTP 403\nERROR: failed to solve";
    let e = build_failed(log);
    assert_eq!(
      e.message,
      "构建失败：#8 1.5 ERROR: HTTP 403\n#8 ERROR: exit 1\nERROR: failed to solve"
    );
  }

  #[test]
  fn paths_stay_inside_the_code() {
    assert!(relative("app").is_ok());
    assert!(relative("./svc/api").is_ok());
    for bad in ["", "/etc", "../x", "a/../../b"] {
      assert!(relative(bad).is_err(), "{bad}");
    }
  }

  #[tokio::test]
  async fn upload_unpack_stops_on_timeout_and_cancel() {
    use std::{fs, os::unix::fs::PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let executable = temp.path().join("worker");
    fs::write(
      &executable,
      "#!/bin/sh\nprintf started > \"$3\"\nexec sleep 30\n",
    )
    .unwrap();
    fs::set_permissions(
      &executable,
      fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let archive = temp.path().join("source");
    let started = temp.path().join("started");
    let ctx = Ctx::detached();
    assert_eq!(
      unpack_upload(
        &executable,
        &archive,
        &started,
        Duration::from_millis(500),
        &ctx
      )
      .await
      .unwrap_err()
      .code,
      ErrorCode::Timeout
    );
    fs::remove_file(&started).unwrap();
    let cancel = async {
      while !started.exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
      ctx.cancel.cancel();
    };
    let (result, ()) =
      tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
          unpack_upload(
            &executable,
            &archive,
            &started,
            Duration::from_secs(30),
            &ctx
          ),
          cancel
        )
      })
      .await
      .unwrap();
    assert_eq!(result.unwrap_err().code, ErrorCode::Cancelled);
  }

  #[test]
  fn build_tree_check_rejects_git_or_unpacked_escaping_symlinks() {
    use std::{fs, os::unix::fs::symlink};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("src");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, root.join("sub")).unwrap();
    assert_eq!(
      check_tree(&root).unwrap_err().code,
      ErrorCode::InvalidInput
    );
    assert_eq!(
      checked_subdir(&root, Some("sub")).unwrap_err().code,
      ErrorCode::InvalidInput
    );
    fs::remove_file(root.join("sub")).unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::create_dir(root.join("app")).unwrap();
    symlink("../app", root.join("sub/inside")).unwrap();
    assert!(check_tree(&root).is_ok());
    assert_eq!(
      checked_subdir(&root, Some("sub/inside")).unwrap(),
      root.join("app").canonicalize().unwrap()
    );
  }

  #[test]
  fn tree_lists_dirs_with_slash() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("cmd")).unwrap();
    std::fs::write(dir.path().join("go.mod"), "module x").unwrap();
    let tree = FsTree(dir.path());
    let mut names = tree.list("");
    names.sort();
    assert_eq!(names, vec!["cmd/", "go.mod"]);
    assert_eq!(tree.read("go.mod").as_deref(), Some("module x"));
  }
}

#[test]
fn build_no_proxy_omits_url_credentials() {
  assert_eq!(
    extract_no_proxy_host("https://u:p@pypi.example.test/simple")
      .as_deref(),
    Some("pypi.example.test")
  );
  assert_eq!(
    extract_no_proxy_host("[::1]:8000").as_deref(),
    Some("::1")
  );
}

fn should_skip_build(
  force: bool,
  exists: bool,
  expected: Option<&str>,
  actual: Option<&str>,
) -> bool {
  !force
    && exists
    && expected.is_none_or(|sha| commit_matches(sha, actual))
}

fn commit_matches(expected: &str, actual: Option<&str>) -> bool {
  actual.is_some_and(|sha| sha.starts_with(expected))
}

#[test]
fn should_skip_build_requires_matching_commit_label() {
  assert!(!should_skip_build(false, true, Some("bbb"), Some("aaa")));
  assert!(!should_skip_build(false, true, Some("bbb"), None));
  assert!(should_skip_build(false, true, Some("bbb"), Some("bbb")));
  assert!(should_skip_build(
    false,
    true,
    Some("bbbbbbb"),
    Some("bbbbbbbb")
  ));
}

#[cfg(test)]
mod build_v2_tests {
  use super::*;

  #[test]
  fn filesystem_tree_detects_large_binary_lock_file() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
      tmp.path().join("package-lock.json"),
      vec![0xff; 1_200_000],
    )
    .unwrap();
    let tree = FsTree(tmp.path());
    assert!(tree.exists("package-lock.json"));
    assert!(tree.read("package-lock.json").is_none());
  }

  #[test]
  fn git_fetch_scopes_credentials_and_fetches_submodules() {
    let repo = "https://gitlab.com/team/project";
    assert_eq!(
      git_origin_scope(repo).as_deref(),
      Some("https://gitlab.com/")
    );
    assert_eq!(git_auth_user(repo, None), "oauth2");
    assert_eq!(git_auth_user(repo, Some("ci")), "ci");
    assert!(GIT_AUTH.contains("credential.$GIT_AUTH_SCOPE.helper"));
    assert!(GIT_AUTH.contains("protocol.file.allow=never"));
    assert!(
      CLONE_SCRIPT.contains("submodule update --init --recursive")
    );
    assert!(CLONE_SCRIPT.contains("cat-file -e"));
    assert!(CLONE_SCRIPT.contains("find . -name .git -prune"));
    assert!(
      git_no_proxy(Some("https://mirror.example.test"))
        .ends_with(",mirror.example.test")
    );
  }

  #[test]
  fn pruning_keeps_current_image_and_counts_image_ids() {
    let rows = "e\t<none>:<none>\nd\tapp:b\nd\tapp:c\nc\t<none>:<none>\nb\t<none>:<none>\na\tapp:current\n";
    assert_eq!(
      select_stale_image_ids(rows, "app:current", 3),
      ["c", "b"]
    );
  }

  #[test]
  fn agent_build_secrets_tmpfile_drop_and_redact() {
    use std::{
      collections::BTreeMap, os::unix::fs::PermissionsExt,
      sync::Mutex,
    };
    use wharf_api_types::agent::OneTimeSecret;

    let work = tempfile::tempdir().unwrap();
    let secrets = vec![BuildSecret {
      id: "npmrc".into(),
      value: OneTimeSecret("tok_secret_123456".into()),
    }];
    let (guard, mounts) =
      SecretFiles::create(work.path(), &secrets).unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].0, "npmrc");
    let secret_path = mounts[0].1.clone();
    assert!(secret_path.starts_with(work.path().join("secrets")));
    assert!(!secret_path.starts_with(work.path().join("src")));
    let mode = std::fs::metadata(&secret_path)
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
      std::fs::read_to_string(&secret_path).unwrap(),
      "tok_secret_123456"
    );

    let job = BuildJob {
      expected_commit: None,
      service: "app".into(),
      image: "wharf-build/app:123456789012".into(),
      fetch: BuildFetch::Upload {
        sha256: "a".repeat(64),
        token: OneTimeSecret("tok".into()),
      },
      path: None,
      dockerfile: None,
      base: None,
      start: None,
      template: None,
      install: None,
      dockerfile_content: None,
      port: 8080,
      build_env: BTreeMap::from([
        (
          "PIP_INDEX_URL".into(),
          "https://mirror.example.test".into(),
        ),
        ("NODE_ENV".into(), "dev".into()),
      ]),
      build_args: BTreeMap::from([(
        "NODE_ENV".into(),
        "prod".into(),
      )]),
      target: Some("prod".into()),
      build_secrets: secrets.clone(),
      force: true,
      no_cache: true,
      push_to: None,
      pull: PullPolicy {
        mirrors: BTreeMap::new(),
        mirrors_only: false,
        attempt_timeout_secs: 10,
        git_proxy: None,
        github_mirror: None,
        registry_proxy: None,
        creds: BTreeMap::new(),
      },
    };
    let DockerBuildSpec { args, envs } = build_docker_spec(
      &job,
      &work.path().join("Dockerfile.wharf"),
      &work.path().join("src"),
      None,
      &mounts,
      None,
    )
    .unwrap();
    assert!(
      envs.iter().any(|(k, v)| k == "DOCKER_BUILDKIT" && v == "1")
    );
    assert!(args.contains(&"--no-cache".to_string()));
    assert!(args.windows(2).any(|w| w == ["--target", "prod"]));
    assert!(
      args
        .windows(2)
        .any(|w| w == ["--build-arg", "NODE_ENV=prod"])
    );
    assert!(!envs.iter().any(|(k, _)| k == "NODE_ENV"));
    let secret_arg =
      format!("id=npmrc,src={}", secret_path.display());
    assert!(
      args
        .windows(2)
        .any(|w| w == ["--secret", secret_arg.as_str()])
    );

    let values = secret_redaction_values(&secrets);
    let captured = std::sync::Arc::new(Mutex::new(Vec::new()));
    let sink = captured.clone();
    let base_ctx = Ctx {
      cancel: Default::default(),
      progress: Some(std::sync::Arc::new(move |line| {
        sink.lock().unwrap().push(line);
      })),
    };
    let masked_ctx = redacted_ctx(&base_ctx, &values, &job.pull);
    masked_ctx.say("leak tok_secret_123456 here");
    assert_eq!(
      captured.lock().unwrap().as_slice(),
      ["leak *** here"]
    );
    let err = build_failed(&redact_build_secrets(
      "ERROR: failed with tok_secret_123456",
      &values,
    ));
    assert!(!err.message.contains("tok_secret_123456"));
    assert!(err.message.contains("***"));
    assert!(
      build_failed("unknown flag: --secret")
        .hint
        .unwrap()
        .contains("BuildKit")
    );

    drop(guard);
    assert!(!secret_path.exists());
    assert!(!work.path().join("secrets").exists());
  }

  #[test]
  fn build_work_dir_drop_and_startup_cleanup_remove_stale_dirs() {
    let data = tempfile::tempdir().unwrap();
    let work_path = {
      let guard = BuildWorkDir::create(data.path(), "demo").unwrap();
      let path = guard.path().to_path_buf();
      assert!(path.is_dir());
      std::fs::write(path.join("marker"), b"ok").unwrap();
      path
    };
    assert!(!work_path.exists());

    let stale_build = data.path().join("builds").join("orphan-1234");
    std::fs::create_dir_all(&stale_build).unwrap();
    std::fs::write(stale_build.join("file"), b"data").unwrap();
    let stale_auth = data.path().join("docker-auth").join("abcd");
    std::fs::create_dir_all(&stale_auth).unwrap();
    std::fs::write(stale_auth.join("config.json"), b"{\"auths\":{}}")
      .unwrap();

    cleanup_stale_dirs(data.path());
    assert!(!stale_build.exists());
    assert!(!stale_auth.exists());
  }
}
