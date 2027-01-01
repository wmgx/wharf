//! 构建来源：`wharf deploy <目录>` 和 `wharf service deploy --git`。
//!
//! 本机目录先在本机预览（语言、启动命令、默认端口），再打包上传，最后照常生成计划。
//! JSON 模式把本机探测和计划一起输出。

use std::path::{Path, PathBuf};

use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  build::{self, ResolvedDockerfile},
  spec::{BuildSource, GitSource, Source},
};

use crate::{
  BuildArgs, BuildOpts,
  client::{CliError, CliResult, Client, seg},
  pack::PackedTree,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct ExposedPort {
  pub port: u16,
  pub udp: bool,
}

impl ExposedPort {
  pub fn tcp(port: u16) -> Self {
    Self { port, udp: false }
  }
}

pub(crate) fn merge_git(
  old: Option<&GitSource>,
  repo: &str,
  reference: Option<String>,
  token_secret: Option<String>,
  user: Option<String>,
) -> GitSource {
  let repo = repo.trim_end_matches('/');
  let same = old.filter(|old| old.repo.trim_end_matches('/') == repo);
  GitSource {
    repo: repo.into(),
    reference: reference
      .or_else(|| same.map(|g| g.reference.clone()))
      .unwrap_or_else(|| "main".into()),
    token_secret: token_secret
      .or_else(|| same.and_then(|g| g.token_secret.clone())),
    user: user.or_else(|| same.and_then(|g| g.user.clone())),
  }
}

impl BuildArgs {
  pub fn has_edits(&self) -> bool {
    let o = &self.opts;
    self.dir.is_some()
      || self.git.is_some()
      || self.git_ref.is_some()
      || self.git_token_secret.is_some()
      || self.git_user.is_some()
      || self.sync_gh_token
      || o.path.is_some()
      || o.dockerfile.is_some()
      || o.dockerfile_file.is_some()
      || o.template.is_some()
      || o.base.is_some()
      || o.install.is_some()
      || o.start.is_some()
      || o.start_file.is_some()
      || o.print_dockerfile
      || !o.build_arg.is_empty()
      || !o.rm_build_arg.is_empty()
      || o.clear_build_args
      || o.target.is_some()
      || o.unset_target
      || !o.build_secret.is_empty()
      || !o.rm_build_secret.is_empty()
      || o.clear_build_secrets
  }
}

/// 新建构建来源服务时，没给 `--port` 用的端口。
pub struct Built {
  pub source: Source,
  pub default_port: ExposedPort,
  pub detected: Option<DetectResult>,
}

/// 按参数得出构建来源。没给构建相关参数时返回 `None`（沿用现有来源）。
pub async fn source(
  c: &Client,
  name: &str,
  args: &BuildArgs,
  existing: Option<&Source>,
  port: Option<u16>,
  j: bool,
) -> CliResult<Option<Built>> {
  let o = &args.opts;
  if o.print_dockerfile && args.dir.is_none() {
    return Err(
      ApiError::invalid("--print-dockerfile 只支持本机目录").into(),
    );
  }
  let git_tweaks = args.git_ref.is_some()
    || args.git_token_secret.is_some()
    || args.git_user.is_some();
  let tweaks = git_tweaks
    || o.path.is_some()
    || o.dockerfile.is_some()
    || o.dockerfile_file.is_some()
    || o.template.is_some()
    || o.base.is_some()
    || o.install.is_some()
    || o.start.is_some()
    || o.start_file.is_some()
    || !o.build_arg.is_empty()
    || !o.rm_build_arg.is_empty()
    || o.clear_build_args
    || o.target.is_some()
    || o.unset_target
    || !o.build_secret.is_empty()
    || !o.rm_build_secret.is_empty()
    || o.clear_build_secrets
    || o.push_to.is_some()
    || o.unset_push_to;
  let old = match existing {
    Some(Source::Build(old)) => Some(old),
    _ => None,
  };
  // 重新给出 --dir / --git 时，没给的选项沿用现有配置。
  let mut b = match (&args.dir, &args.git, old) {
    (Some(_), Some(_), _) => {
      return Err(
        ApiError::invalid("--dir 和 --git 只能给一个").into(),
      );
    }
    (None, Some(_), _) | (Some(_), None, _) => BuildSource {
      upload: None,
      git: None,
      ..old.cloned().unwrap_or_default()
    },
    (None, None, Some(b)) if tweaks => b.clone(),
    (None, None, _) if tweaks => {
      return Err(
        ApiError::invalid(format!(
          "构建选项只用于从代码构建的服务，{name} 不是"
        ))
        .into(),
      );
    }
    (None, None, _) => return Ok(None),
  };
  if let Some(repo) = args.git.as_deref().or_else(|| {
    (git_tweaks && args.dir.is_none())
      .then(|| b.git.as_ref().map(|g| g.repo.as_str()))
      .flatten()
  }) {
    let mut git = merge_git(
      old.and_then(|b| b.git.as_ref()),
      repo,
      args.git_ref.clone(),
      args.git_token_secret.clone(),
      args.git_user.clone(),
    );
    if args.sync_gh_token
      || (args.git.is_some() && git.token_secret.is_none())
    {
      git.token_secret =
        crate::gh::private_token(c, repo, args.sync_gh_token).await?;
    }
    b.git = Some(git);
  } else if git_tweaks {
    return Err(ApiError::invalid("Git 参数需要 Git 来源").into());
  }
  apply_opts(&mut b, o)?;

  let mut default_port = ExposedPort::tcp(8080);
  let mut detected = None;
  if let Some(dir) = &args.dir {
    let local = inspect(dir, name, &b, port)?;
    default_port = local.detected.default_port;
    if o.print_dockerfile {
      if j {
        crate::print::json(&local.detected);
      } else {
        print!("{}", local.detected.dockerfile);
      }
      return Err(CliError::Exit(0));
    }
    if !j && !crate::print::is_quiet() {
      print_detected(&local.detected);
    }
    b.upload = Some(
      upload_packed(
        c,
        wharf_pack::pack_files(&local.root, local.files)?,
        !j,
      )
      .await?,
    );
    detected = Some(local.detected);
  }
  Ok(Some(Built {
    source: Source::Build(b),
    default_port,
    detected,
  }))
}

fn read_file(path: &Path) -> CliResult<String> {
  std::fs::read_to_string(path).map_err(|e| {
    ApiError::invalid(format!("读取 {}：{e}", path.display())).into()
  })
}

fn parse_build_arg(raw: &str) -> CliResult<(String, String)> {
  let (key, value) = raw.split_once('=').ok_or_else(|| {
    ApiError::invalid(format!("--build-arg 要写成 KEY=VALUE：{raw}"))
  })?;
  let key = key.trim();
  if !build::is_valid_build_arg_key(key) {
    return Err(
      ApiError::invalid(format!(
        "构建参数名 {key} 不合法或属于系统保留变量名"
      ))
      .into(),
    );
  }
  if value.contains('\0') || value.len() > build::MAX_BUILD_ARG_VALUE
  {
    return Err(
      ApiError::invalid(format!("构建参数 {key} 的值不合法或过长"))
        .into(),
    );
  }
  Ok((key.to_string(), value.to_string()))
}

fn parse_build_secret(raw: &str) -> CliResult<(String, String)> {
  let (id, secret) = match raw.split_once('=') {
    Some((id, secret)) => (id.trim(), secret.trim()),
    None => {
      let name = raw.trim();
      (name, name)
    }
  };
  if !build::is_valid_build_secret_id(id) {
    return Err(
      ApiError::invalid(format!("构建期密钥 id {id} 不合法")).into(),
    );
  }
  let ok = !secret.is_empty()
    && secret.len() <= 64
    && secret
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
  if !ok {
    return Err(
      ApiError::invalid(format!(
        "密钥名 {secret} 不合法，只能用字母、数字、_ 和 -"
      ))
      .into(),
    );
  }
  Ok((id.to_string(), secret.to_string()))
}

fn remove_map_key(
  map: &mut std::collections::BTreeMap<String, String>,
  key: &str,
  label: &str,
) -> CliResult<()> {
  if map.remove(key).is_none() {
    let hint = if map.is_empty() {
      format!("当前没有已配置的{label}")
    } else {
      let names = map.keys().cloned().collect::<Vec<_>>().join("、");
      format!("现有{label}：{names}")
    };
    return Err(
      ApiError::invalid(format!("{label} {key} 不存在"))
        .with_hint(hint)
        .into(),
    );
  }
  Ok(())
}

/// 把命令行选项合进构建来源。写 Dockerfile 和用模板互斥，换一种时清掉另一种的设置。
fn apply_opts(b: &mut BuildSource, o: &BuildOpts) -> CliResult<()> {
  if let Some(p) = &o.path {
    b.path = Some(p.clone());
  }
  let template_opts = o.template.is_some()
    || o.base.is_some()
    || o.install.is_some()
    || o.start.is_some()
    || o.start_file.is_some();
  if o.target.is_some() && template_opts {
    return Err(
      ApiError::invalid("--target 不能和模板选项同时指定")
        .with_hint(
          "--target 仅用于仓库 Dockerfile 或 --dockerfile-file 的多阶段构建",
        )
        .into(),
    );
  }
  if let Some(file) = &o.dockerfile_file {
    *b = BuildSource {
      dockerfile_content: Some(read_file(file)?),
      upload: b.upload.take(),
      git: b.git.take(),
      path: b.path.take(),
      build_args: std::mem::take(&mut b.build_args),
      target: b.target.take(),
      build_secrets: std::mem::take(&mut b.build_secrets),
      push_to: b.push_to.take(),
      ..BuildSource::default()
    };
  } else {
    if o.dockerfile.is_some() && template_opts {
      return Err(ApiError::invalid("--dockerfile 和模板选项不能同时指定")
        .with_hint("用仓库里的 Dockerfile 就只传 --dockerfile，用内置模板就只传模板选项").into());
    }
    if let Some(p) = &o.dockerfile {
      b.dockerfile = Some(p.clone());
      b.dockerfile_content = None;
      b.template = None;
      b.base = None;
      b.install = None;
      b.start = None;
    }
    if template_opts {
      b.dockerfile = None;
      b.dockerfile_content = None;
      b.target = None;
    }
    match o.template.as_deref() {
      Some("auto") => b.template = None,
      Some(t) => b.template = Some(t.to_string()),
      None => {}
    }
    if let Some(v) = &o.base {
      b.base = Some(v.clone());
    }
    if let Some(v) = &o.install {
      b.install = Some(v.clone());
    }
    if let Some(v) = &o.start {
      b.start = Some(v.clone());
    }
    if let Some(file) = &o.start_file {
      b.start = Some(read_file(file)?.trim_end().to_string());
    }
  }
  if o.unset_target {
    b.target = None;
  }
  if let Some(target) = &o.target {
    let target = target.trim();
    if !build::is_valid_build_target(target) {
      return Err(
        ApiError::invalid(format!("构建目标阶段 {target} 不合法"))
          .into(),
      );
    }
    b.target = Some(target.to_string());
  }
  if o.clear_build_args {
    b.build_args.clear();
  }
  for key in &o.rm_build_arg {
    remove_map_key(&mut b.build_args, key.trim(), "构建参数")?;
  }
  for raw in &o.build_arg {
    let (key, value) = parse_build_arg(raw)?;
    b.build_args.insert(key, value);
  }
  if o.clear_build_secrets {
    b.build_secrets.clear();
  }
  for id in &o.rm_build_secret {
    remove_map_key(&mut b.build_secrets, id.trim(), "构建期密钥")?;
  }
  for raw in &o.build_secret {
    let (id, secret) = parse_build_secret(raw)?;
    b.build_secrets.insert(id, secret);
  }
  if o.unset_push_to {
    b.push_to = None;
  }
  if let Some(push_to) = &o.push_to {
    let trimmed = push_to.trim();
    b.push_to = Some(build::validate_push_to(trimmed)?);
  }
  Ok(())
}

fn exposed_port(dockerfile: &str) -> Option<ExposedPort> {
  dockerfile.lines().find_map(|line| {
    let mut words = line.split('#').next()?.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("EXPOSE") {
      return None;
    }
    words.find_map(|word| {
      let (number, protocol) =
        word.split_once('/').unwrap_or((word, "tcp"));
      let udp = protocol.eq_ignore_ascii_case("udp");
      let port = number.parse::<u16>().ok()?;
      (port != 0 && (udp || protocol.eq_ignore_ascii_case("tcp")))
        .then_some(ExposedPort { port, udp })
    })
  })
}

#[derive(serde::Serialize)]
pub struct DetectResult {
  pub(crate) mode: &'static str,
  pub(crate) path: Option<String>,
  pub(crate) language: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  package_manager: Option<&'static str>,
  template: Option<String>,
  pub(crate) start: Option<String>,
  pub(crate) default_port: ExposedPort,
  dockerfile: String,
}

impl DetectResult {
  pub(crate) fn summary(&self) -> serde_json::Value {
    let mut summary = serde_json::json!(self);
    if let Some(fields) = summary.as_object_mut() {
      fields.remove("dockerfile");
    }
    summary
  }
}

struct LocalSource {
  root: std::path::PathBuf,
  files: Vec<std::path::PathBuf>,
  detected: DetectResult,
}

fn inspect(
  dir: &Path,
  name: &str,
  b: &BuildSource,
  port: Option<u16>,
) -> CliResult<LocalSource> {
  let relative = |s: &str| {
    wharf_api_types::symlink::check_relative_entry(Path::new(s))
  };
  let context_rel = relative(b.path.as_deref().unwrap_or("."))?;
  let root = dir
    .canonicalize()
    .map_err(|e| ApiError::invalid(format!("读取代码目录：{e}")))?;
  let context = root.join(&context_rel);
  let mut keep = vec![context_rel.join(".dockerignore")];
  if b.dockerfile_content.is_none() && b.template.is_none() {
    keep.push(context_rel.join(relative(
      b.dockerfile.as_deref().unwrap_or("Dockerfile"),
    )?));
  }
  let files = wharf_pack::list_files_with(&root, &keep)?;
  let tree = PackedTree {
    root: &context,
    allowed: files
      .iter()
      .filter_map(|p| {
        p.strip_prefix(&context_rel).ok().map(Path::to_path_buf)
      })
      .collect(),
  };
  let detected = detect(name, &tree, b, port)?;
  Ok(LocalSource {
    root,
    files,
    detected,
  })
}

pub(crate) fn print_detected(detected: &DetectResult) {
  match detected.mode {
    "template" => eprintln!(
      "使用 {} 模板，启动：{}",
      detected.language.as_deref().unwrap_or_default(),
      detected
        .start
        .as_deref()
        .unwrap_or_default()
        .replace('\n', "; ")
    ),
    "file" => eprintln!(
      "使用 {}",
      detected.path.as_deref().unwrap_or("Dockerfile")
    ),
    _ => eprintln!("使用 Wharf 里保存的 Dockerfile"),
  }
}

pub fn detect_only(
  dir: &Path,
  name: &str,
  build: &BuildOpts,
  port: Option<u16>,
  j: bool,
) -> CliResult<()> {
  let mut source = BuildSource::default();
  apply_opts(&mut source, build)?;
  let local = inspect(dir, name, &source, port)?;
  if j {
    let mut value = serde_json::to_value(&local.detected)
      .map_err(anyhow::Error::from)?;
    value["name"] = serde_json::json!(name);
    value["dir"] = serde_json::json!(dir);
    crate::print::json(&value);
  } else {
    print_detected(&local.detected);
    println!("{name}  默认端口 {}", local.detected.default_port.port);
  }
  Ok(())
}

pub(crate) fn detect(
  name: &str,
  tree: &PackedTree<'_>,
  b: &BuildSource,
  port: Option<u16>,
) -> CliResult<DetectResult> {
  let mut opts = build::Options {
    service: name,
    port: port.unwrap_or_default(),
    base: b.base.as_deref(),
    start: b.start.as_deref(),
    template: b.template.as_deref(),
    install: b.install.as_deref(),
  };
  let resolved = build::resolve_dockerfile(
    tree,
    b.dockerfile_content.as_deref(),
    b.dockerfile.as_deref(),
    &opts,
  )?;
  let (
    mode,
    path,
    language,
    package_manager,
    template,
    start,
    dockerfile,
    default_port,
  ) = match resolved {
    ResolvedDockerfile::Inline { content, .. } => {
      let port =
        exposed_port(&content).unwrap_or(ExposedPort::tcp(8080));
      ("inline", None, None, None, None, None, content, port)
    }
    ResolvedDockerfile::File { path, content, .. } => {
      let port =
        exposed_port(&content).unwrap_or(ExposedPort::tcp(8080));
      ("file", Some(path), None, None, None, None, content, port)
    }
    ResolvedDockerfile::Template(mut generated) => {
      let default = generated.default_port();
      if port.is_none() {
        opts.port = default;
        generated = build::generate(tree, &opts)?;
      }
      let language = generated.language.to_string();
      let template =
        b.template.clone().or_else(|| Some(language.clone()));
      (
        "template",
        b.path.clone(),
        Some(language),
        generated.package_manager,
        template,
        Some(generated.start),
        generated.dockerfile,
        ExposedPort::tcp(default),
      )
    }
  };
  Ok(DetectResult {
    mode,
    path,
    language,
    package_manager,
    template,
    start,
    default_port,
    dockerfile,
  })
}

/// 打包上传，返回 sha256。控制面已有同样的包就不再上传。
pub(crate) async fn upload(
  c: &Client,
  dir: &Path,
) -> CliResult<String> {
  upload_packed(c, wharf_pack::pack(dir)?, true).await
}

pub(crate) async fn upload_file(
  c: &Client,
  file: &Path,
) -> CliResult<String> {
  upload_packed(c, wharf_pack::pack_file(file)?, true).await
}

pub(crate) async fn upload_packed(
  c: &Client,
  packed: wharf_pack::Packed,
  verbose: bool,
) -> CliResult<String> {
  let verbose = verbose && !crate::print::is_quiet();
  if verbose {
    eprintln!(
      "打包 {} 个文件，{} KiB（{}）",
      packed.files,
      packed.bytes.len() / 1024,
      &packed.sha256[..12]
    );
  }
  let path = format!("/api/uploads/{}", packed.sha256);
  let existing: Value = c.get(&path).await?;
  if existing["exists"] == true {
    if verbose {
      eprintln!("控制面上已有这份代码，跳过上传");
    }
  } else {
    if verbose {
      eprintln!("上传到控制面");
    }
    let _: Value = c
      .put_bytes_with_progress(
        &path,
        packed.bytes,
        Some("上传代码包"),
      )
      .await?;
  }
  Ok(packed.sha256)
}

/// compose 文件最大 1MB。
const COMPOSE_MAX: usize = 1 << 20;

/// GitHub 的网页链接换成原始文件：`github.com/o/r/blob/<ref>/<路径>` →
/// `raw.githubusercontent.com/o/r/<ref>/<路径>`。
pub fn raw_url(url: &str) -> String {
  let url = url.trim();
  if let Some(rest) = url.strip_prefix("https://github.com/")
    && let [owner, repo, "blob", tail] =
      rest.splitn(4, '/').collect::<Vec<_>>().as_slice()
  {
    return format!(
      "https://raw.githubusercontent.com/{owner}/{repo}/{tail}"
    );
  }
  url.to_string()
}

/// 在本机下载 compose 文件，15 秒超时，最大 1MB，内容要有 `services`。
pub async fn fetch_compose(url: &str, j: bool) -> CliResult<String> {
  let url = raw_url(url);
  if !url.starts_with("https://") && !url.starts_with("http://") {
    return Err(
      ApiError::invalid(format!("{url} 不是网址"))
        .with_hint("写完整的 http:// 或 https:// 地址")
        .into(),
    );
  }
  let fail = |e: String| -> CliError {
    ApiError::invalid(format!("下载 {url} 失败：{e}"))
      .with_hint("网络不通时先下载到本地，再用 --compose <文件>")
      .into()
  };
  let mut resp = reqwest::Client::builder()
    .timeout(std::time::Duration::from_secs(15))
    .build()
    .map_err(|e| fail(e.to_string()))?
    .get(&url)
    .send()
    .await
    .map_err(|e| fail(e.to_string()))?;
  if !resp.status().is_success() {
    return Err(fail(format!("HTTP {}", resp.status().as_u16())));
  }
  let mut body = Vec::new();
  while let Some(chunk) =
    resp.chunk().await.map_err(|e| fail(e.to_string()))?
  {
    body.extend_from_slice(&chunk);
    if body.len() > COMPOSE_MAX {
      return Err(fail("文件超过 1MB，不像 compose 文件".into()));
    }
  }
  let text = String::from_utf8(body)
    .map_err(|_| fail("内容不是文本".into()))?;
  let doc = parse_compose(&text)
    .map_err(|e| fail(format!("不是 YAML：{e}")))?;
  if !doc.get("services").is_some_and(|s| s.is_mapping()) {
    return Err(fail(
      "内容里没有 services，不是 compose 文件".into(),
    ));
  }
  if !j && !crate::print::is_quiet() && text.contains("${") {
    eprintln!(
      "提醒：compose 里用了 ${{变量}}，原来靠 .env 文件提供的值要直接写进 compose，密码用 [[密钥名]]"
    );
  }
  Ok(text)
}

pub(crate) fn parse_compose(
  text: &str,
) -> Result<serde_yaml_ng::Value, serde_yaml_ng::Error> {
  use serde_yaml_ng::Value;
  fn merge(value: &mut Value) -> Result<(), serde_yaml_ng::Error> {
    match value {
      Value::Mapping(map) => {
        for value in map.values_mut() {
          merge(value)?;
        }
        if map.contains_key("<<") {
          value.apply_merge()?;
        }
      }
      Value::Sequence(values) => {
        for value in values {
          merge(value)?;
        }
      }
      Value::Tagged(tag) => merge(&mut tag.value)?,
      _ => {}
    }
    Ok(())
  }
  let mut value = serde_yaml_ng::from_str(text)?;
  merge(&mut value)?;
  Ok(value)
}

#[derive(Debug, Clone, serde::Serialize, schemars::JsonSchema)]
pub struct PullCodeResult {
  pub service: String,
  pub sha256: String,
  pub bytes: u64,
  pub path: String,
  pub mode: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub deployment: Option<i64>,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
  fn drop(&mut self) {
    let _ = std::fs::remove_file(&self.0);
  }
}

fn unique_temp_path(
  dir: &Path,
  prefix: &str,
  suffix: &str,
) -> CliResult<PathBuf> {
  let mut bytes = [0u8; 8];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("无法生成临时文件名"))?;
  Ok(dir.join(format!(
    "{prefix}-{}-{}{suffix}",
    std::process::id(),
    hex::encode(bytes),
  )))
}

fn check_unpack_target(target: &Path, force: bool) -> CliResult<()> {
  match std::fs::symlink_metadata(target) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(e) => Err(
      ApiError::invalid(format!(
        "读取目标路径 {} 失败：{e}",
        target.display()
      ))
      .into(),
    ),
    Ok(meta) => {
      if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(
          ApiError::invalid(format!(
            "目标路径 {} 不是目录",
            target.display()
          ))
          .into(),
        );
      }
      if !force {
        let mut entries = std::fs::read_dir(target).map_err(|e| {
          ApiError::invalid(format!(
            "读取目标目录 {} 失败：{e}",
            target.display()
          ))
        })?;
        if entries.next().is_some() {
          return Err(
            ApiError::new(
              ErrorCode::Conflict,
              format!("目标目录 {} 非空", target.display()),
            )
            .with_hint("改用 --to 指定空目录，或加 --force 覆盖")
            .into(),
          );
        }
      }
      Ok(())
    }
  }
}

pub(crate) fn unpack_code_archive(
  archive_path: &Path,
  target_dir: &Path,
  force: bool,
) -> CliResult<()> {
  check_unpack_target(target_dir, force)?;
  wharf_pack::validate_archive(archive_path)?;
  std::fs::create_dir_all(target_dir).map_err(|e| {
    ApiError::internal(format!(
      "创建目标目录 {} 失败：{e}",
      target_dir.display()
    ))
  })?;
  wharf_pack::unpack_validated(archive_path, target_dir)?;
  Ok(())
}

pub async fn pull_code(
  c: &Client,
  name: &str,
  to: Option<PathBuf>,
  deployment: Option<i64>,
  archive: Option<PathBuf>,
  force: bool,
  j: bool,
) -> CliResult<()> {
  use std::io::Write as _;

  use sha2::{Digest, Sha256};

  let target_dir = if let Some(archive_path) = &archive {
    match std::fs::symlink_metadata(archive_path) {
      Ok(meta) if meta.is_dir() => {
        return Err(
          ApiError::invalid(format!(
            "--archive 路径是目录：{}",
            archive_path.display()
          ))
          .into(),
        );
      }
      Ok(_) if !force => {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("目标文件已存在：{}", archive_path.display()),
          )
          .with_hint("更换 --archive 路径，或加 --force 覆盖")
          .into(),
        );
      }
      Ok(_) => {}
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
      Err(e) => {
        return Err(
          ApiError::invalid(format!(
            "读取目标路径 {} 失败：{e}",
            archive_path.display()
          ))
          .into(),
        );
      }
    }
    None
  } else {
    let dir = to.unwrap_or_else(|| PathBuf::from(name));
    check_unpack_target(&dir, force)?;
    Some(dir)
  };

  let path = match deployment {
    Some(id) => {
      format!("/api/services/{}/code?deployment={id}", seg(name))
    }
    None => format!("/api/services/{}/code", seg(name)),
  };
  let mut resp = c
    .download_response(&path, std::time::Duration::from_secs(300))
    .await?;
  let header_sha = resp
    .headers()
    .get("x-wharf-code-sha256")
    .and_then(|v| v.to_str().ok())
    .map(str::to_string);
  let expected_len = resp.content_length();

  let tmp_dir = if let Some(archive_path) = &archive {
    let parent = archive_path
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| {
      ApiError::internal(format!(
        "创建目录 {} 失败：{e}",
        parent.display()
      ))
    })?;
    parent.to_path_buf()
  } else {
    std::env::temp_dir()
  };
  let tmp = TempFileGuard(unique_temp_path(
    &tmp_dir,
    ".wharf-pull-code",
    ".tar.gz",
  )?);
  let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .open(&tmp.0)
    .map_err(|e| {
      ApiError::internal(format!(
        "创建临时文件 {} 失败：{e}",
        tmp.0.display()
      ))
    })?;
  let progress =
    crate::progress::Progress::new("下载代码包", expected_len);
  let mut hasher = Sha256::new();
  let mut received = 0u64;
  while let Some(chunk) = resp.chunk().await.map_err(|e| {
    ApiError::internal(format!("下载中断：{}", e.without_url()))
  })? {
    hasher.update(&chunk);
    received += chunk.len() as u64;
    progress.add(chunk.len() as u64);
    file
      .write_all(&chunk)
      .map_err(|e| ApiError::internal(format!("写入失败：{e}")))?;
  }
  progress.finish();
  file
    .flush()
    .map_err(|e| ApiError::internal(format!("刷新写入失败：{e}")))?;
  drop(file);

  if expected_len.is_some_and(|n| received != n) {
    return Err(
      ApiError::internal(
        "下载不完整：传输中断或远端代码包在下载期间已变化",
      )
      .with_hint("重新执行下载命令")
      .into(),
    );
  }
  let actual_sha = hex::encode(hasher.finalize());
  if header_sha
    .as_deref()
    .is_some_and(|expected| expected != actual_sha)
  {
    return Err(
      ApiError::internal("下载的代码包校验和不匹配")
        .with_hint("重新执行下载命令")
        .into(),
    );
  }

  let (out_path, mode) = if let Some(archive_path) = archive {
    std::fs::rename(&tmp.0, &archive_path).map_err(|e| {
      ApiError::internal(format!(
        "保存归档文件 {} 失败：{e}",
        archive_path.display()
      ))
    })?;
    (archive_path, "archive".to_string())
  } else {
    let dir = target_dir.expect("unpack mode has target_dir");
    unpack_code_archive(&tmp.0, &dir, force)?;
    (dir, "unpacked".to_string())
  };

  let result = PullCodeResult {
    service: name.to_string(),
    sha256: actual_sha,
    bytes: received,
    path: out_path.display().to_string(),
    mode,
    deployment,
  };
  crate::commands::out(j, &result, |r| {
    let short = &r.sha256[..12.min(r.sha256.len())];
    if r.mode == "archive" {
      println!(
        "已保存代码包到 {}（{} 字节，sha256: {short}）",
        r.path, r.bytes
      );
    } else {
      println!(
        "已解压代码到 {}（{} 字节，sha256: {short}）",
        r.path, r.bytes
      );
    }
  });
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn packed_preview_reads_udp_dockerfile_and_checks_large_lock_by_metadata()
   {
    use wharf_api_types::build::SourceTree;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    std::fs::write(
      root.join("Dockerfile"),
      "FROM alpine\nexpose\t53/UDP",
    )
    .unwrap();
    std::fs::write(root.join(".dockerignore"), "Dockerfile\n")
      .unwrap();
    std::fs::write(
      root.join("package-lock.json"),
      vec![0xff; 1_200_000],
    )
    .unwrap();
    let files =
      wharf_pack::list_files_with(&root, &["Dockerfile".into()])
        .unwrap();
    let tree = PackedTree {
      root: &root,
      allowed: files.into_iter().collect(),
    };
    assert!(tree.exists("package-lock.json"));
    assert!(tree.read("package-lock.json").is_none());
    let p = detect("api", &tree, &BuildSource::default(), None)
      .unwrap()
      .default_port;
    assert_eq!(
      p,
      ExposedPort {
        port: 53,
        udp: true
      }
    );
  }

  #[test]
  fn switch_from_dockerfile_to_template() {
    let mut b = BuildSource {
      dockerfile: Some("Dockerfile.prod".into()),
      ..Default::default()
    };
    apply_opts(
      &mut b,
      &BuildOpts {
        template: Some("node".into()),
        ..Default::default()
      },
    )
    .unwrap();
    assert!(b.dockerfile.is_none());
    assert_eq!(b.template.as_deref(), Some("node"));
  }

  #[test]
  fn rejects_dockerfile_with_template_options() {
    for opts in [
      BuildOpts {
        start: Some("node app.js".into()),
        ..Default::default()
      },
      BuildOpts {
        template: Some("auto".into()),
        ..Default::default()
      },
    ] {
      let opts = BuildOpts {
        dockerfile: Some("Dockerfile.prod".into()),
        ..opts
      };
      assert!(
        apply_opts(&mut BuildSource::default(), &opts).is_err()
      );
    }
  }

  #[test]
  fn git_options_are_inherited_only_for_the_same_repo() {
    let old = merge_git(
      None,
      "https://example.test/team/app",
      Some("prod".into()),
      Some("git-test".into()),
      Some("ci".into()),
    );
    assert_eq!(
      merge_git(
        Some(&old),
        "https://example.test/team/app/",
        None,
        None,
        None
      ),
      old
    );
    let other = merge_git(
      Some(&old),
      "https://example.test/team/other",
      None,
      None,
      None,
    );
    assert_eq!(other.reference, "main");
    assert!(other.token_secret.is_none() && other.user.is_none());
  }

  #[test]
  fn deploy_build_opts_incremental_and_dockerfile_file() {
    use std::collections::BTreeMap;

    let tmp = tempfile::tempdir().unwrap();
    let df = tmp.path().join("Dockerfile");
    std::fs::write(&df, "FROM alpine AS prod\n").unwrap();
    let mut b = BuildSource {
      build_args: BTreeMap::from([
        ("A".into(), "1".into()),
        ("B".into(), "2".into()),
      ]),
      build_secrets: BTreeMap::from([("old".into(), "OLD_S".into())]),
      ..Default::default()
    };
    apply_opts(
      &mut b,
      &BuildOpts {
        dockerfile_file: Some(df),
        rm_build_arg: vec!["A".into()],
        build_arg: vec!["B=3".into(), "C=4".into()],
        target: Some("prod".into()),
        rm_build_secret: vec!["old".into()],
        build_secret: vec![
          "npmrc=NPM_TOKEN".into(),
          "GITHUB_TOKEN".into(),
        ],
        ..Default::default()
      },
    )
    .unwrap();
    assert!(b.dockerfile_content.is_some());
    assert_eq!(b.target.as_deref(), Some("prod"));
    assert_eq!(
      b.build_args,
      BTreeMap::from([
        ("B".into(), "3".into()),
        ("C".into(), "4".into()),
      ])
    );
    assert_eq!(
      b.build_secrets,
      BTreeMap::from([
        ("GITHUB_TOKEN".into(), "GITHUB_TOKEN".into()),
        ("npmrc".into(), "NPM_TOKEN".into()),
      ])
    );

    assert!(
      apply_opts(
        &mut b,
        &BuildOpts {
          rm_build_arg: vec!["MISSING".into()],
          ..Default::default()
        },
      )
      .is_err()
    );
    apply_opts(
      &mut b,
      &BuildOpts {
        unset_target: true,
        clear_build_args: true,
        clear_build_secrets: true,
        ..Default::default()
      },
    )
    .unwrap();
    assert!(b.target.is_none());
    assert!(b.build_args.is_empty());
    assert!(b.build_secrets.is_empty());
  }

  #[test]
  fn pull_code_refuses_non_empty_dir_without_force_and_unpacks_safely()
   {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("app.txt"), "v2").unwrap();
    std::fs::write(src.join("sub/cfg.toml"), "ok = true\n").unwrap();
    let packed = wharf_pack::pack(&src).unwrap();
    let archive = tmp.path().join("code.tar.gz");
    std::fs::write(&archive, &packed.bytes).unwrap();

    // 非空目标目录且无 --force 时拒绝覆盖。
    let non_empty = tmp.path().join("existing");
    std::fs::create_dir_all(&non_empty).unwrap();
    std::fs::write(non_empty.join("app.txt"), "old").unwrap();
    let err =
      unpack_code_archive(&archive, &non_empty, false).unwrap_err();
    match err {
      CliError::Api(api) => {
        assert_eq!(api.code, ErrorCode::Conflict);
      }
      other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(
      std::fs::read_to_string(non_empty.join("app.txt")).unwrap(),
      "old"
    );

    // 带 --force 允许覆盖解包。
    unpack_code_archive(&archive, &non_empty, true).unwrap();
    assert_eq!(
      std::fs::read_to_string(non_empty.join("app.txt")).unwrap(),
      "v2"
    );
    assert_eq!(
      std::fs::read_to_string(non_empty.join("sub/cfg.toml"))
        .unwrap(),
      "ok = true\n"
    );

    // 全新目录直接创建并安全解包。
    let fresh = tmp.path().join("fresh");
    unpack_code_archive(&archive, &fresh, false).unwrap();
    assert_eq!(
      std::fs::read_to_string(fresh.join("app.txt")).unwrap(),
      "v2"
    );

    // 损坏归档在创建目标目录前即拒绝。
    let bad_archive = tmp.path().join("bad.tar.gz");
    std::fs::write(&bad_archive, b"not a gzip archive").unwrap();
    let bad_target = tmp.path().join("should-not-exist");
    assert!(
      unpack_code_archive(&bad_archive, &bad_target, false).is_err()
    );
    assert!(!bad_target.exists());
  }

  #[test]
  fn deploy_build_opts_push_to_and_unset() {
    let tmp = tempfile::tempdir().unwrap();
    let df = tmp.path().join("Dockerfile");
    std::fs::write(&df, "FROM alpine\n").unwrap();
    let mut b = BuildSource::default();
    apply_opts(
      &mut b,
      &BuildOpts {
        push_to: Some("ghcr.io/team/app:prod".into()),
        ..Default::default()
      },
    )
    .unwrap();
    assert_eq!(b.push_to.as_deref(), Some("ghcr.io/team/app:prod"));

    // 切换 --dockerfile-file 保留已有 push_to
    apply_opts(
      &mut b,
      &BuildOpts {
        dockerfile_file: Some(df),
        ..Default::default()
      },
    )
    .unwrap();
    assert_eq!(b.push_to.as_deref(), Some("ghcr.io/team/app:prod"));

    // --unset-push-to 清除推送目标
    apply_opts(
      &mut b,
      &BuildOpts {
        unset_push_to: true,
        ..Default::default()
      },
    )
    .unwrap();
    assert!(b.push_to.is_none());

    // 非法推送目标被拒
    for bad in ["https://ghcr.io/team/app", "my-app"] {
      assert!(
        apply_opts(
          &mut b,
          &BuildOpts {
            push_to: Some(bad.into()),
            ..Default::default()
          }
        )
        .is_err()
      );
    }
  }
}
