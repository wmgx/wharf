//! 边缘应用：取代码，在 node 容器里执行 wrangler 发布 Worker / Pages。
//!
//! - 代码放在 `<数据目录>/builds/` 下的临时目录，结束后删除；
//! - 项目里装了 wrangler 就用项目的，没装用固定版本；
//! - Cloudflare token 走环境变量，不出现在命令行里；npm 缓存放在数据目录，下次更快。

use std::{path::Path, time::Duration};

use serde_json::Value;
use wharf_api_types::{
  ApiError,
  agent::{
    EdgeBuildJob, EdgeBuildResult, NODE_IMAGE, WRANGLER_VERSION,
  },
  build::BUN_BASE,
  spec::EdgeKind,
  validate_name,
};

use crate::{
  build::{
    BuildWorkDir, checked_path, checked_subdir, fetch_code,
    random_suffix, relative, to_value, usable_proxy,
  },
  docker::{Docker, io_err},
  exec::Ctx,
};

const DEPLOY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const EDGE_NO_PROXY: &str =
  "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

const WRANGLER_CONFIGS: [&str; 3] =
  ["wrangler.toml", "wrangler.json", "wrangler.jsonc"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EdgePm {
  None,
  Npm,
  NpmCi,
  Pnpm { lock: bool },
  YarnClassic { lock: bool },
  YarnBerry { lock: bool },
  Bun { lock: bool },
}

impl EdgePm {
  fn as_env(self) -> &'static str {
    match self {
      Self::None => "none",
      Self::Npm => "npm",
      Self::NpmCi => "npm_ci",
      Self::Pnpm { lock: true } => "pnpm_frozen",
      Self::Pnpm { lock: false } => "pnpm",
      Self::YarnClassic { lock: true } => "yarn_classic_frozen",
      Self::YarnClassic { lock: false } => "yarn_classic",
      Self::YarnBerry { lock: true } => "yarn_berry_frozen",
      Self::YarnBerry { lock: false } => "yarn_berry",
      Self::Bun { lock: true } => "bun_frozen",
      Self::Bun { lock: false } => "bun",
    }
  }

  fn default_image(self) -> &'static str {
    match self {
      Self::Bun { .. } => BUN_BASE,
      _ => NODE_IMAGE,
    }
  }
}

fn detect_pm(dir: &Path) -> EdgePm {
  let has = |name: &str| dir.join(name).is_file();
  let pkg_manager = std::fs::read_to_string(dir.join("package.json"))
    .ok()
    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
    .and_then(|v| v["packageManager"].as_str().map(str::to_string));
  if let Some(pm) = pkg_manager.as_deref() {
    if pm.starts_with("bun@") {
      return EdgePm::Bun {
        lock: has("bun.lock") || has("bun.lockb"),
      };
    }
    if pm.starts_with("pnpm@") {
      return EdgePm::Pnpm {
        lock: has("pnpm-lock.yaml"),
      };
    }
    if pm.starts_with("yarn@") {
      let lock = has("yarn.lock");
      return if pm.starts_with("yarn@1.") {
        EdgePm::YarnClassic { lock }
      } else {
        EdgePm::YarnBerry { lock }
      };
    }
  }
  if has("bun.lock") || has("bun.lockb") {
    return EdgePm::Bun { lock: true };
  }
  if has("pnpm-lock.yaml") {
    return EdgePm::Pnpm { lock: true };
  }
  if has("yarn.lock") {
    return if has(".yarnrc.yml") {
      EdgePm::YarnBerry { lock: true }
    } else {
      EdgePm::YarnClassic { lock: true }
    };
  }
  if has("package-lock.json") {
    return EdgePm::NpmCi;
  }
  if has("package.json") {
    return EdgePm::Npm;
  }
  EdgePm::None
}

fn parse_wrangler_output(
  output: &str,
  kind: EdgeKind,
  upload_only: bool,
) -> (Option<String>, Option<String>) {
  let mut version_id = None;
  let mut preview_url = None;
  for line in output.lines() {
    let trimmed = line.trim();
    if upload_only
      && version_id.is_none()
      && let Some(rest) = trimmed.strip_prefix("Worker Version ID:")
    {
      let id = rest.trim();
      if !id.is_empty() {
        version_id = Some(id.to_string());
      }
    }
    if upload_only
      && preview_url.is_none()
      && let Some(rest) = trimmed.strip_prefix("Version Preview URL:")
    {
      let url = rest.trim();
      if url.starts_with("https://") {
        preview_url = Some(url.to_string());
      }
    }
    if kind == EdgeKind::Pages && preview_url.is_none() {
      for token in trimmed.split_whitespace() {
        let clean = token
          .trim_matches(|c: char| matches!(c, '(' | ')' | ',' | '.'));
        if clean.starts_with("https://")
          && clean.contains(".pages.dev")
        {
          preview_url = Some(clean.to_string());
          break;
        }
      }
    }
  }
  (version_id, preview_url)
}

/// 容器里执行的脚本。参数都从环境变量读。
const SCRIPT: &str = r#"set -e
ensure_pnpm() {
  if ! command -v pnpm >/dev/null 2>&1; then
    (command -v corepack >/dev/null 2>&1 && corepack enable && corepack prepare pnpm@latest --activate) || npm install -g pnpm --no-audit --no-fund
  fi
}
ensure_yarn() {
  if ! command -v yarn >/dev/null 2>&1; then
    (command -v corepack >/dev/null 2>&1 && corepack enable) || npm install -g yarn --no-audit --no-fund
  fi
}
case "$PKG_MANAGER" in
  bun_frozen) bun install --frozen-lockfile ;;
  bun) bun install ;;
  pnpm_frozen) ensure_pnpm; pnpm install --frozen-lockfile --store-dir /root/.pnpm-store ;;
  pnpm) ensure_pnpm; pnpm install --store-dir /root/.pnpm-store ;;
  yarn_berry_frozen) ensure_yarn; YARN_CACHE_FOLDER=/root/.cache/yarn yarn install --immutable ;;
  yarn_berry) ensure_yarn; YARN_CACHE_FOLDER=/root/.cache/yarn yarn install ;;
  yarn_classic_frozen) ensure_yarn; YARN_CACHE_FOLDER=/root/.cache/yarn YARN_REGISTRY="${YARN_REGISTRY:-$NPM_CONFIG_REGISTRY}" yarn install --frozen-lockfile ;;
  yarn_classic) ensure_yarn; YARN_CACHE_FOLDER=/root/.cache/yarn YARN_REGISTRY="${YARN_REGISTRY:-$NPM_CONFIG_REGISTRY}" yarn install ;;
  npm_ci) npm ci --no-audit --no-fund ;;
  npm) npm install --no-audit --no-fund ;;
esac
if [ -n "$BUILD_CMD" ]; then echo "> $BUILD_CMD"; sh -c "$BUILD_CMD"; fi
if [ -x node_modules/.bin/wrangler ]; then W=node_modules/.bin/wrangler
elif command -v bunx >/dev/null 2>&1; then W="bunx wrangler@$WRANGLER_VERSION"
else W="npx --yes wrangler@$WRANGLER_VERSION"
fi
fail_cf() { echo "wrangler 发布失败" >&2; exit "$1"; }
if [ "$KIND" = pages ]; then
  if [ ! -d "$OUTPUT" ]; then echo "发布目录 $OUTPUT 不存在" >&2; exit 1; fi
  $W pages deploy "$OUTPUT" --project-name "$PROJECT" --branch "$BRANCH" --commit-dirty=true || fail_cf $?
elif [ "$UPLOAD_ONLY" = 1 ]; then
  if [ -n "$MESSAGE" ]; then
    $W versions upload --name "$PROJECT" --message "$MESSAGE" || fail_cf $?
  else
    $W versions upload --name "$PROJECT" || fail_cf $?
  fi
else
  $W deploy --name "$PROJECT" --keep-vars || fail_cf $?
fi"#;

fn edge_memory_limit_mib(total_bytes: Option<u64>) -> u64 {
  const DEFAULT_MIB: u64 = 1536;
  const MIN_MIB: u64 = 512;
  const MAX_MIB: u64 = 2048;
  match total_bytes {
    Some(bytes) if bytes > 0 => {
      let total_mib = bytes / (1024 * 1024);
      (total_mib * 3 / 4).clamp(MIN_MIB, MAX_MIB)
    }
    _ => DEFAULT_MIB,
  }
}

fn read_host_mem_total_bytes() -> Option<u64> {
  let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
  for line in raw.lines() {
    if let Some(rest) = line.strip_prefix("MemTotal:") {
      let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
      return kb.checked_mul(1024);
    }
  }
  None
}

fn edge_progress_ctx(
  ctx: &Ctx,
  token: &str,
  pull: &wharf_api_types::agent::PullPolicy,
) -> Ctx {
  let mut masked = crate::external::wrangler_progress(ctx, token);
  if let Some(progress) = masked.progress.take() {
    let pull = pull.clone();
    masked.progress = Some(std::sync::Arc::new(move |line| {
      progress(pull.redact(&line));
    }));
  }
  masked
}

fn edge_error(
  mut error: ApiError,
  token: &str,
  pull: &wharf_api_types::agent::PullPolicy,
) -> ApiError {
  error.message = pull.redact(&error.message);
  crate::external::wrangler_error(error, token)
}

struct EdgeContainerSpec {
  args: Vec<String>,
  envs: Vec<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
fn build_edge_container_spec(
  name: &str,
  job: &EdgeBuildJob,
  context: &Path,
  npm_cache: &Path,
  extra_cache: Option<&(std::path::PathBuf, &'static str)>,
  output: &str,
  pm: EdgePm,
  image: &str,
  proxy: Option<&str>,
  memory_mib: u64,
) -> EdgeContainerSpec {
  let mut args: Vec<String> = [
    "create",
    "--label",
    "wharf.temp=1",
    "--name",
    name,
    "--network",
    "host",
    "--memory",
  ]
  .into_iter()
  .map(str::to_string)
  .collect();
  args.push(format!("{memory_mib}m"));
  args.extend([
    "-v".into(),
    format!("{}:/app", context.display()),
    "-w".into(),
    "/app".into(),
    "-v".into(),
    format!("{}:/root/.npm", npm_cache.display()),
  ]);
  if let Some((dir, target)) = extra_cache {
    args.push("-v".into());
    args.push(format!("{}:{target}", dir.display()));
  }
  for key in [
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "KIND",
    "PROJECT",
    "BRANCH",
    "OUTPUT",
    "BUILD_CMD",
    "PKG_MANAGER",
    "UPLOAD_ONLY",
    "MESSAGE",
    "WRANGLER_VERSION",
  ] {
    args.push("-e".into());
    args.push(key.into());
  }
  args.extend([
    "-e".into(),
    "CI=true".into(),
    "-e".into(),
    "WRANGLER_SEND_METRICS=false".into(),
  ]);
  let mut envs: Vec<(String, String)> = vec![
    ("CLOUDFLARE_API_TOKEN".into(), job.api_token.0.clone()),
    ("CLOUDFLARE_ACCOUNT_ID".into(), job.account_id.clone()),
    ("KIND".into(), job.kind.as_str().into()),
    ("PROJECT".into(), job.project.clone()),
    (
      "BRANCH".into(),
      job.branch.as_deref().unwrap_or("main").into(),
    ),
    ("OUTPUT".into(), output.into()),
    (
      "BUILD_CMD".into(),
      job.build.as_deref().unwrap_or_default().into(),
    ),
    ("PKG_MANAGER".into(), pm.as_env().into()),
    (
      "UPLOAD_ONLY".into(),
      if job.upload_only { "1" } else { "0" }.into(),
    ),
    (
      "MESSAGE".into(),
      job.message.as_deref().unwrap_or_default().into(),
    ),
    ("WRANGLER_VERSION".into(), WRANGLER_VERSION.into()),
  ];
  if let Some(p) = proxy {
    for (k, v) in [
      ("HTTP_PROXY", p),
      ("HTTPS_PROXY", p),
      ("http_proxy", p),
      ("https_proxy", p),
      ("NO_PROXY", EDGE_NO_PROXY),
      ("no_proxy", EDGE_NO_PROXY),
    ] {
      if !job.build_env.contains_key(k) {
        args.push("-e".into());
        args.push(k.into());
        envs.push((k.into(), v.into()));
      }
    }
  }
  for (key, value) in &job.build_env {
    args.push("-e".into());
    args.push(key.clone());
    envs.push((key.clone(), value.clone()));
  }
  args.extend([
    "--entrypoint".into(),
    "sh".into(),
    image.into(),
    "-c".into(),
    SCRIPT.into(),
  ]);
  EdgeContainerSpec { args, envs }
}

pub async fn run(
  docker: &Docker,
  core_url: &str,
  job: &EdgeBuildJob,
  ctx: &Ctx,
) -> Result<Value, ApiError> {
  validate_name("边缘应用", &job.app)?;
  let work = BuildWorkDir::create(
    &docker.data_dir,
    &format!("edge-{}", job.app),
  )?;
  let result =
    deploy_in(docker, core_url, job, work.path(), ctx).await;
  drop(work);
  to_value(result?)
}

async fn deploy_in(
  docker: &Docker,
  core_url: &str,
  job: &EdgeBuildJob,
  work: &std::path::Path,
  ctx: &Ctx,
) -> Result<EdgeBuildResult, ApiError> {
  let commit = fetch_code(
    docker, core_url, &job.app, &job.fetch, &job.pull, work, ctx,
  )
  .await?;
  let src = work.join("src");
  let context = checked_subdir(&src, job.path.as_deref())?;
  let output = match (&job.output, &job.build) {
    (Some(o), _) => {
      relative(o)?;
      o.clone()
    }
    (None, Some(_)) => "dist".to_string(),
    (None, None) => ".".to_string(),
  };
  if job.kind == EdgeKind::Worker
    && !WRANGLER_CONFIGS.iter().any(|f| {
      checked_path(&context, &context.join(f))
        .is_ok_and(|p| p.is_file())
    })
  {
    return Err(
      ApiError::invalid("代码里没有 wrangler.toml / wrangler.json(c)")
        .with_hint(
          "wrangler 项目要有配置文件；单文件 Worker 用 wharf network edge deploy <名字> --script <文件>",
        ),
    );
  }

  let pm = detect_pm(&context);
  let image = job
    .build_image
    .as_deref()
    .unwrap_or_else(|| pm.default_image());
  let mut warnings = Vec::new();
  docker.pull(image, &job.pull, ctx, &mut warnings).await?;
  let cache_root = docker.data_dir.join("cache");
  let npm_cache = cache_root.join("npm");
  std::fs::create_dir_all(&npm_cache).map_err(io_err(&npm_cache))?;
  let extra_cache = match pm {
    EdgePm::Pnpm { .. } => {
      Some((cache_root.join("pnpm"), "/root/.pnpm-store"))
    }
    EdgePm::YarnClassic { .. } | EdgePm::YarnBerry { .. } => {
      Some((cache_root.join("yarn"), "/root/.cache/yarn"))
    }
    EdgePm::Bun { .. } => {
      Some((cache_root.join("bun"), "/root/.bun/install/cache"))
    }
    _ => None,
  };
  if let Some((dir, _)) = &extra_cache {
    std::fs::create_dir_all(dir).map_err(io_err(dir))?;
  }

  let name = format!("wharf-edge-{}-{}", job.app, random_suffix());
  let fallback_egress =
    crate::egress::workload_ready().then(crate::egress::local_url);
  let proxy_candidate = job
    .pull
    .git_proxy
    .as_deref()
    .filter(|p| !p.trim().is_empty())
    .or(fallback_egress.as_deref());
  let proxy = usable_proxy(proxy_candidate, ctx).await;
  let memory_mib = edge_memory_limit_mib(read_host_mem_total_bytes());
  ctx.say(match (job.kind, job.upload_only) {
    (EdgeKind::Worker, true) => {
      format!(
        "用 wrangler 上传 Worker {} 新版本（不切流量）",
        job.project
      )
    }
    (EdgeKind::Worker, false) => {
      format!("用 wrangler 发布 Worker {}", job.project)
    }
    (EdgeKind::Pages, _) => {
      format!("发布 Pages {}（目录 {output}）", job.project)
    }
  });
  let spec = build_edge_container_spec(
    &name,
    job,
    &context,
    &npm_cache,
    extra_cache.as_ref(),
    &output,
    pm,
    image,
    proxy.as_deref(),
    memory_mib,
  );
  let mut cmd = docker.cmd().args(spec.args);
  for (key, value) in spec.envs {
    cmd = cmd.env(&key, &value);
  }
  let cmd = cmd.timeout(DEPLOY_TIMEOUT).stream(true);
  let progress_ctx =
    edge_progress_ctx(ctx, &job.api_token.0, &job.pull);
  let result =
    crate::helper::run_and_cleanup(docker, &name, cmd, &progress_ctx)
      .await;
  let out = result
    .map_err(|e| edge_error(e, &job.api_token.0, &job.pull))?
    .check("发布")
    .map_err(|e| edge_error(e, &job.api_token.0, &job.pull))?;
  let combined = format!("{}\n{}", out.stdout, out.stderr);
  let (version_id, preview_url) =
    parse_wrangler_output(&combined, job.kind, job.upload_only);
  ctx.say(if job.upload_only {
    "新版本已上传"
  } else {
    "已发布"
  });
  Ok(EdgeBuildResult {
    commit,
    version_id,
    preview_url,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn edge_detects_modern_package_managers_and_parses_wrangler_output()
  {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(detect_pm(dir.path()), EdgePm::None);

    std::fs::write(dir.path().join("package.json"), "{}").unwrap();
    assert_eq!(detect_pm(dir.path()), EdgePm::Npm);

    std::fs::write(dir.path().join("pnpm-lock.yaml"), "").unwrap();
    let pm = detect_pm(dir.path());
    assert_eq!(pm, EdgePm::Pnpm { lock: true });
    assert_eq!(pm.default_image(), NODE_IMAGE);

    std::fs::write(dir.path().join("bun.lock"), "").unwrap();
    let bun = detect_pm(dir.path());
    assert_eq!(bun, EdgePm::Bun { lock: true });
    assert_eq!(bun.default_image(), BUN_BASE);

    let yarn_dir = tempfile::tempdir().unwrap();
    std::fs::write(yarn_dir.path().join("yarn.lock"), "").unwrap();
    assert_eq!(
      detect_pm(yarn_dir.path()),
      EdgePm::YarnClassic { lock: true }
    );
    std::fs::write(yarn_dir.path().join(".yarnrc.yml"), "").unwrap();
    assert_eq!(
      detect_pm(yarn_dir.path()),
      EdgePm::YarnBerry { lock: true }
    );

    let worker_out = "\
Uploaded my-worker (1.23 sec)
Worker Version ID: 12345678-aaaa-bbbb-cccc-1234567890ab
Version Preview URL: https://12345678-my-worker.demo.workers.dev
";
    let (vid, url) =
      parse_wrangler_output(worker_out, EdgeKind::Worker, true);
    assert_eq!(
      vid.as_deref(),
      Some("12345678-aaaa-bbbb-cccc-1234567890ab")
    );
    assert_eq!(
      url.as_deref(),
      Some("https://12345678-my-worker.demo.workers.dev")
    );

    let pages_out = "✨ Deployment complete! Take a peek over at https://feat-1.site.pages.dev\n";
    let (vid, url) =
      parse_wrangler_output(pages_out, EdgeKind::Pages, false);
    assert!(vid.is_none());
    assert_eq!(url.as_deref(), Some("https://feat-1.site.pages.dev"));
  }

  #[test]
  fn edge_container_args_include_proxy_memory_and_random_name() {
    use std::collections::BTreeMap;
    use wharf_api_types::agent::{
      BuildFetch, OneTimeSecret, PullPolicy,
    };

    assert_eq!(edge_memory_limit_mib(None), 1536);
    assert_eq!(edge_memory_limit_mib(Some(512 * 1024 * 1024)), 512);
    assert_eq!(edge_memory_limit_mib(Some(1024 * 1024 * 1024)), 768);
    assert_eq!(
      edge_memory_limit_mib(Some(8 * 1024 * 1024 * 1024)),
      2048
    );

    let pull = PullPolicy {
      mirrors: BTreeMap::new(),
      mirrors_only: false,
      attempt_timeout_secs: 10,
      git_proxy: Some("http://u:proxy_secret@127.0.0.1:8119".into()),
      github_mirror: None,
      registry_proxy: None,
      creds: BTreeMap::new(),
    };
    let job = EdgeBuildJob {
      app: "site".into(),
      kind: EdgeKind::Pages,
      project: "site".into(),
      fetch: BuildFetch::Upload {
        sha256: "a".repeat(64),
        token: OneTimeSecret("dl".into()),
      },
      path: None,
      build: Some("npm run build".into()),
      output: Some("dist".into()),
      branch: None,
      account_id: "acc1".into(),
      api_token: OneTimeSecret("cf_secret_tok".into()),
      build_env: BTreeMap::from([("CUSTOM_FLAG".into(), "1".into())]),
      build_image: None,
      upload_only: false,
      message: None,
      pull: pull.clone(),
    };
    let name = format!("wharf-edge-{}-{}", job.app, random_suffix());
    assert_ne!(name, "wharf-edge-site");
    let spec = build_edge_container_spec(
      &name,
      &job,
      Path::new("/tmp/src"),
      Path::new("/tmp/npm"),
      None,
      "dist",
      EdgePm::Npm,
      NODE_IMAGE,
      Some("http://127.0.0.1:8119"),
      768,
    );
    assert_eq!(spec.args[0], "create");
    assert!(spec.args.windows(2).any(|w| w == ["--memory", "768m"]));
    assert!(spec.envs.iter().any(
      |(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:8119"
    ));
    assert!(
      spec
        .envs
        .iter()
        .any(|(k, v)| k == "NO_PROXY" && v == EDGE_NO_PROXY)
    );

    let err = edge_error(
      ApiError::internal(
        "failed with cf_secret_tok via http://u:proxy_secret@127.0.0.1:8119",
      ),
      &job.api_token.0,
      &pull,
    );
    assert!(!err.message.contains("cf_secret_tok"));
    assert!(!err.message.contains("proxy_secret"));
  }
}
