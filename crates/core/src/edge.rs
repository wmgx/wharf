//! 边缘应用（Cloudflare Workers / Pages）：校验、发布、绑定自定义域名、回滚、状态缓存。
//!
//! - 单文件 Worker 由控制面直接调厂商接口上传（保留面板里的变量和绑定）；
//!   wrangler 项目和 Pages 交给一台服务器的 agent，在 node 容器里执行 wrangler；
//! - 回滚用厂商自己的版本，不在 Wharf 里另存；
//! - 不再纳管时不删除厂商那边的项目，只解绑 Wharf 绑定的域名。

use std::{collections::BTreeMap, time::Duration};

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, EdgeBuildJob, EdgeBuildResult, OneTimeSecret},
  spec::{EdgeAppSpec, EdgeKind, EdgeSource, Region},
  validate_name,
  view::EdgeVersionView,
};
use wharf_providers::{
  EdgeEnvVar, EdgeSplitTarget, EdgeVersionEnv, WorkerScript,
};

use crate::{
  db::{self, AccountRow, EdgeDomainRow, EdgeRouteRow},
  hub::ProgressFn,
  snapshot::{self, Snapshot, with_timeout},
  state::AppState,
  world::{World, check_code_source, server_not_found},
};

/// wrangler 安装依赖、构建、上传都算在内。
const DEPLOY_TIMEOUT: Duration = Duration::from_secs(40 * 60);

pub fn provider_kind(kind: EdgeKind) -> wharf_providers::EdgeKind {
  match kind {
    EdgeKind::Worker => wharf_providers::EdgeKind::Worker,
    EdgeKind::Pages => wharf_providers::EdgeKind::Pages,
  }
}

pub fn parse_kind(kind: &str) -> Option<EdgeKind> {
  match kind {
    "worker" => Some(EdgeKind::Worker),
    "pages" => Some(EdgeKind::Pages),
    _ => None,
  }
}

// VALIDATE

pub fn normalize_route_pattern(
  raw: &str,
) -> Result<String, ApiError> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.contains("://")
    || trimmed.contains(char::is_whitespace)
    || trimmed.contains('?')
    || trimmed.contains('#')
  {
    return Err(ApiError::invalid(format!(
      "Worker 路由模式 {raw} 不合法"
    ))
    .with_hint("格式如 example.test/api/* 或 *.example.test/v1/*，不要带 http(s):// 或查询参数"));
  }
  let Some((host, path)) = trimmed.split_once('/') else {
    return Err(ApiError::invalid(format!(
      "Worker 路由模式 {raw} 需要包含路径（如 example.test/api/*）"
    )));
  };
  let host_lc = host.to_ascii_lowercase();
  let bare = host_lc.strip_prefix("*.").unwrap_or(&host_lc);
  if bare.is_empty()
    || !bare.contains('.')
    || bare.starts_with('.')
    || bare.ends_with('.')
    || bare.contains("..")
    || !bare
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
  {
    return Err(ApiError::invalid(format!(
      "Worker 路由模式 {raw} 的主机名不合法"
    )));
  }
  Ok(format!("{host_lc}/{path}"))
}

pub fn validate_env_key(key: &str) -> Result<(), ApiError> {
  let mut bytes = key.bytes();
  let first_ok = bytes
    .next()
    .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_');
  let rest_ok = bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_');
  if key.is_empty() || key.len() > 128 || !first_ok || !rest_ok {
    return Err(ApiError::invalid(format!(
      "环境变量名 {key} 不合法：须以字母或下划线开头，仅含 ASCII 字母、数字和下划线（≤128 字符）"
    )));
  }
  Ok(())
}

pub fn normalize_cron(raw: &str) -> Result<String, ApiError> {
  let normalized =
    raw.split_whitespace().collect::<Vec<_>>().join(" ");
  if normalized.is_empty() {
    return Err(ApiError::invalid("Worker Cron 表达式不能为空"));
  }
  crate::cron::Cron::parse(&normalized)?;
  Ok(normalized)
}

pub fn validate_branch(raw: &str) -> Result<String, ApiError> {
  let branch = raw.trim();
  if branch.is_empty()
    || branch.len() > 128
    || branch.starts_with('-')
    || branch.contains("..")
    || !branch.bytes().all(|c| {
      c.is_ascii_alphanumeric()
        || matches!(c, b'-' | b'_' | b'.' | b'/')
    })
  {
    return Err(
      ApiError::invalid(format!("预览分支名 {raw} 不合法"))
        .with_hint("只能包含字母、数字和 - _ . /，且不能以 - 开头"),
    );
  }
  Ok(branch.to_string())
}

pub fn validate_build_image(image: &str) -> Result<(), ApiError> {
  let trimmed = image.trim();
  if trimmed.is_empty()
    || trimmed != image
    || trimmed.starts_with('-')
    || trimmed.len() > 255
    || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(ApiError::invalid(format!(
      "构建镜像名 {image} 不合法"
    ))
    .with_hint("例如 node:22-slim 或 oven/bun:1-slim，不能包含空白或以 - 开头"));
  }
  Ok(())
}

pub fn validate_source(
  what: &str,
  kind: EdgeKind,
  src: &EdgeSource,
) -> Result<(), ApiError> {
  check_code_source(
    what,
    src.upload.as_ref(),
    src.git.as_ref(),
    &[&src.path, &src.script, &src.output],
  )?;
  if let Some(img) = &src.build_image {
    validate_build_image(img)?;
    if src.script.is_some() {
      return Err(ApiError::invalid(format!(
        "{what}：单文件 Worker 直接调用厂商接口上传，不使用 build_image"
      )));
    }
  }
  match kind {
    EdgeKind::Worker => {
      if src.build.is_some() || src.output.is_some() {
        return Err(ApiError::invalid(format!(
          "{what}：build、output 只用于 Pages"
        )));
      }
      if src.script.is_some() && src.git.is_some() {
        return Err(
          ApiError::invalid(format!(
            "{what}：单文件 Worker 要从本机上传"
          ))
          .with_hint("git 仓库请用 wrangler 项目（带 wrangler.toml），或用 wharf network edge deploy --script 上传本机文件"),
        );
      }
    }
    EdgeKind::Pages => {
      if src.script.is_some() {
        return Err(ApiError::invalid(format!(
          "{what}：script 只用于 Worker"
        )));
      }
    }
  }
  if src.build.as_deref().is_some_and(|b| b.trim().is_empty()) {
    return Err(ApiError::invalid(format!("{what} 的构建命令为空")));
  }
  Ok(())
}

pub fn validate_app(
  world: &World,
  name: &str,
  spec: &EdgeAppSpec,
) -> Result<(), ApiError> {
  validate_name("边缘应用", name)?;
  if world.services.contains_key(name) {
    return Err(ApiError::invalid(format!(
      "名字 {name} 已经被服务使用，边缘应用和服务共用名字"
    )));
  }
  let project = spec.project_name(name);
  if project.is_empty()
    || project.len() > 63
    || !project.bytes().all(|c| {
      c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'
    })
  {
    return Err(ApiError::invalid(format!(
      "边缘应用 {name} 的项目名 {project} 不合法：只能用小写字母、数字和 -"
    )));
  }
  for d in &spec.domains {
    if world.routes.contains_key(d) {
      return Err(ApiError::invalid(format!(
        "域名 {d} 已经是路由，不能再绑定到边缘应用 {name}"
      )));
    }
    if let Some((other, _)) =
      world.edge_domain(d).filter(|(o, _)| *o != name)
    {
      return Err(ApiError::invalid(format!(
        "域名 {d} 已经绑定到边缘应用 {other}"
      )));
    }
  }
  if let Some(primary) = &spec.primary_domain
    && !spec.domains.iter().any(|d| d == primary)
  {
    return Err(
      ApiError::invalid(format!(
        "边缘应用 {name} 的主域名 {primary} 不在已绑定的自定义域名列表中"
      ))
      .with_hint("请先绑定该自定义域名，或清空主域名设置"),
    );
  }
  if !spec.routes.is_empty() && spec.kind != EdgeKind::Worker {
    return Err(
      ApiError::invalid(format!(
        "边缘应用 {name}：子路径路由 routes 只用于 Worker，Pages 不支持"
      ))
      .with_hint("Pages 请用 domains 绑定自定义域名"),
    );
  }
  for r in &spec.routes {
    let normalized = normalize_route_pattern(r)?;
    if let Some((other, _)) =
      world.edge_apps.iter().find(|(o, row)| {
        o.as_str() != name
          && row.spec.routes.iter().any(|p| p == &normalized)
      })
    {
      return Err(ApiError::invalid(format!(
        "Worker 路由模式 {normalized} 已经绑定到边缘应用 {other}"
      )));
    }
  }
  for (key, value) in &spec.env {
    validate_env_key(key)?;
    if value.len() > 64 * 1024 {
      return Err(ApiError::invalid(format!(
        "边缘应用 {name} 的环境变量 {key} 超过 64 KiB"
      )));
    }
  }
  if !spec.crons.is_empty() {
    if spec.kind != EdgeKind::Worker {
      return Err(
        ApiError::invalid(format!(
          "边缘应用 {name}：定时触发器 crons 只用于 Worker，Pages 不支持"
        ))
        .with_hint("Pages 不支持 Cloudflare Cron Triggers"),
      );
    }
    if spec.crons.len() > 20 {
      return Err(ApiError::invalid(format!(
        "边缘应用 {name} 的定时触发器不能超过 20 条"
      )));
    }
    for expr in &spec.crons {
      normalize_cron(expr)?;
    }
  }
  if let Some(builder) = &spec.builder
    && !world.servers.contains_key(builder)
  {
    return Err(server_not_found(builder));
  }
  let Some(src) = &spec.source else {
    return Ok(());
  };
  let what = format!("边缘应用 {name}");
  validate_source(&what, spec.kind, src)
}

/// 同一目标的每个应用在原配置里就指向这里，才算存量冲突。
pub fn validate_owners(
  current: &World,
  desired: &World,
) -> Result<Vec<String>, ApiError> {
  use crate::edge_sync::target;

  let mut owners = BTreeMap::<_, Vec<_>>::new();
  for (name, app) in &desired.edge_apps {
    owners
      .entry(target(name, &app.spec))
      .or_default()
      .push(name);
  }
  let mut legacy = 0;
  for (project, names) in owners {
    if names.len() < 2 {
      continue;
    }
    let existing = |name: &str| {
      current
        .edge_apps
        .get(name)
        .is_some_and(|app| target(name, &app.spec) == project)
    };
    if let Some(name) =
      names.iter().copied().find(|name| !existing(name))
    {
      if let Some(other) =
        names.iter().copied().find(|name| existing(name))
      {
        return Err(
          ApiError::invalid(format!(
            "边缘应用 {name} 和 {other} 都指向厂商项目 {project}"
          ))
          .with_hint(format!(
            "换一个 --project，或改用已有的应用名 {other}"
          )),
        );
      }
      return Err(
        ApiError::invalid(format!(
          "同一批里的 {name} 和 {} 都指向厂商项目 {project}",
          names[1]
        ))
        .with_hint("换一个 --project"),
      );
    }
    legacy += 1;
  }
  // 限定服务的令牌也能生成 plan，警告里不显示厂商和应用名。
  let mut warnings = Vec::new();
  if legacy != 0 {
    warnings
      .push(format!("已有 {legacy} 个厂商项目被多个边缘应用纳管"));
  }
  Ok(warnings)
}

// HELPERS

pub fn account<'a>(
  snap: &'a Snapshot,
  name: &str,
) -> Result<&'a AccountRow, ApiError> {
  snap
    .accounts
    .iter()
    .find(|a| a.name == name)
    .ok_or_else(|| {
      ApiError::invalid(format!("厂商账号 {name} 不存在"))
        .suggest("wharf ops account list")
    })
}

fn app<'a>(
  snap: &'a Snapshot,
  name: &str,
) -> Result<&'a EdgeAppSpec, ApiError> {
  snap
    .world
    .edge_apps
    .get(name)
    .map(|r| &r.spec)
    .ok_or_else(|| edge_not_found(name))
}

pub fn edge_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("边缘应用 {name} 不存在"))
    .suggest("wharf network edge list")
}

/// 执行 wrangler 的服务器：指定的，或在线的海外服务器，或任一在线服务器。
pub(crate) fn builder(
  state: &AppState,
  snap: &Snapshot,
  spec: &EdgeAppSpec,
) -> Result<String, ApiError> {
  if let Some(b) = &spec.builder {
    return Ok(b.clone());
  }
  let online: Vec<&String> = snap
    .world
    .servers
    .keys()
    .filter(|s| state.hub.is_online(s))
    .collect();
  let overseas = online.iter().find(|s| {
    snap.world.servers[s.as_str()].settings.region
      == Some(Region::Overseas)
  });
  overseas
    .or(online.first())
    .map(|s| s.to_string())
    .ok_or_else(|| {
      ApiError::invalid("没有在线的服务器可以执行 wrangler")
        .with_hint("发布 Pages 和 wrangler 项目要在一台服务器上执行")
    })
}

/// .mjs / .cjs 显式选格式，.js 只识别明显的导出声明。
fn is_module(
  filename: &str,
  content: &str,
) -> Result<bool, ApiError> {
  if filename.ends_with(".mjs") {
    return Ok(true);
  }
  if filename.ends_with(".cjs") {
    return Ok(false);
  }
  let content = content.trim_start_matches('\u{feff}');
  let mut uncertain_context = false;
  let mut ambiguous = false;
  for line in content.split_inclusive('\n') {
    let mut inline = "";
    if line.trim_start().starts_with("//") {
      continue;
    }
    for statement in line.split_inclusive(';') {
      if let Some(after) =
        statement.trim_start().strip_prefix("export")
      {
        let tail = after.trim_start();
        let declaration = tail.starts_with(['{', '*'])
          || (after.starts_with(char::is_whitespace)
            && [
              "default", "const", "let", "var", "function", "class",
              "async",
            ]
            .iter()
            .any(|&keyword| {
              tail.strip_prefix(keyword).is_some_and(|rest| {
                rest.is_empty()
                  || rest.starts_with(char::is_whitespace)
                  || rest.starts_with(['{', '(', '[', '\'', '"'])
              })
            }));
        if declaration || tail.starts_with("/*") || tail.is_empty() {
          // 行首也可能处在多行模板字符串或注释里。只有明显的导出才自动选模块。
          if declaration
            && !uncertain_context
            && !inline.contains(['\'', '"', '/', '`', '\\'])
          {
            return Ok(true);
          }
          ambiguous = true;
        }
      }
      inline = &line[..inline.len() + statement.len()];
    }
    uncertain_context |=
      line.contains(['`', '\\']) || line.contains("/*");
  }
  if ambiguous {
    return Err(ApiError::invalid("无法确定单文件 Worker 的脚本格式")
      .with_hint("用 --script <文件.mjs> 指定 ES Module，或用 --script <文件.cjs> 指定旧式 Service Worker"));
  }
  Ok(false)
}

// DEPLOY

async fn call<T>(
  cancel: &CancellationToken,
  what: &str,
  fut: impl std::future::Future<
    Output = Result<T, wharf_providers::ProviderError>,
  >,
) -> Result<T, ApiError> {
  crate::apply::cancellable(cancel, with_timeout(what, fut)).await
}

#[derive(Debug, Clone, Default)]
pub struct DeployOptions {
  pub commit: Option<String>,
  pub branch: Option<String>,
  pub upload_only: bool,
  pub source: Option<EdgeSource>,
  pub message: Option<String>,
}

/// 发布边缘应用的代码。有计划固定的 commit 就按它构建；支持 Pages 预览分支与 Worker 仅上传版本。
pub async fn deploy(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  opts: DeployOptions,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  let Some(src) = opts.source.as_ref().or(spec.source.as_ref())
  else {
    return Err(
      ApiError::invalid(format!(
        "边缘应用 {name} 只纳管，没有代码来源"
      ))
      .suggest(format!(
        "wharf network edge deploy {name} --script <文件>"
      )),
    );
  };
  if opts.source.is_some() {
    validate_source(&format!("边缘应用 {name}"), spec.kind, src)?;
  }
  let account = account(snap, &spec.account)?;
  let provider = snapshot::edge_provider(account)?;
  let project = spec.project_name(name);
  let preview_or_upload = opts.branch.is_some() || opts.upload_only;

  if let (EdgeKind::Worker, Some(script), Some(sha)) =
    (spec.kind, &src.script, &src.upload)
  {
    let path = match &src.path {
      Some(p) => format!("{}/{script}", p.trim_end_matches('/')),
      None => script.clone(),
    };
    let content = crate::apply::cancellable(
      cancel,
      crate::uploads::read_file(state, sha, &path),
    )
    .await?;
    let filename = path.rsplit('/').next().unwrap_or("worker.js");
    let script = WorkerScript {
      filename: filename.to_string(),
      modules: is_module(filename, &content)?,
      content,
    };
    if opts.upload_only {
      progress(format!(
        "上传 {filename} 为 Worker {project} 新版本（不切换线上流量）"
      ));
      let version_id = call(
        cancel,
        &format!("上传 Worker {project} 新版本"),
        provider.upload_worker_version(
          project,
          &script,
          opts.message.as_deref(),
        ),
      )
      .await?;
      let short: String = version_id.chars().take(8).collect();
      progress(format!(
        "已上传版本 {version_id}（未切换线上流量）；灰度分流：wharf network edge split {name} <旧版>=90 {short}=10"
      ));
    } else {
      progress(format!(
        "上传 {filename} 到 Worker {project}（保留面板里的变量和绑定）"
      ));
      call(
        cancel,
        &format!("上传 Worker {project}"),
        provider.upload_worker(project, &script),
      )
      .await?;
      progress(format!("已发布 Worker {project}"));
    }
  } else {
    let server = builder(state, snap, spec)?;
    if src.git.as_ref().is_some_and(|g| g.user.is_some()) {
      state.hub.require_build_v2(&server)?;
    }
    if opts.upload_only {
      state.hub.require_edge_v2(
        &server,
        "Worker 仅上传版本（--upload-only）",
      )?;
    } else if src.build_image.is_some() {
      state.hub.require_edge_v2(
        &server,
        "自定义边缘构建镜像（build_image）",
      )?;
    }
    let (branch, pages_subdomain) = match spec.kind {
      EdgeKind::Pages => {
        let p = call(
          cancel,
          &format!("准备 Pages 项目 {project}"),
          provider.ensure_pages(project),
        )
        .await?;
        let target_branch =
          opts.branch.clone().or(p.production_branch);
        (target_branch, p.subdomain)
      }
      EdgeKind::Worker => (None, None),
    };
    let account_id =
      call(cancel, "读取 Cloudflare 账户", provider.account_id())
        .await?;
    let fetch = crate::build::code_fetch(
      state,
      &crate::secret_policy::non_system_secrets(&snap.secrets),
      &format!("边缘应用 {name}"),
      src.upload.as_ref(),
      src.git.as_ref(),
      opts.commit,
    )?;
    let server_row = &snap.world.servers[&server];
    progress(format!("在 {server} 上执行 wrangler"));
    let result: EdgeBuildResult = state
      .hub
      .call(
        &server,
        AgentOp::EdgeBuild(Box::new(EdgeBuildJob {
          app: name.to_string(),
          kind: spec.kind,
          project: project.to_string(),
          fetch,
          path: src.path.clone(),
          build: src.build.clone(),
          output: src.output.clone(),
          branch,
          account_id,
          api_token: OneTimeSecret(account.token.clone()),
          build_env: server_row.settings.build_env.clone(),
          build_image: src.build_image.clone(),
          upload_only: opts.upload_only,
          message: opts.message,
          pull: snap.pull_policy(server_row)?,
        })),
        DEPLOY_TIMEOUT,
        Some(progress.clone()),
        cancel,
      )
      .await?;
    if let Some(commit) = result.commit {
      progress(format!(
        "发布的 commit {}",
        &commit[..12.min(commit.len())]
      ));
    }
    if let Some(version_id) = result.version_id {
      let short: String = version_id.chars().take(8).collect();
      progress(format!(
        "已上传版本 {version_id}（未切换线上流量）；灰度分流：wharf network edge split {name} <旧版>=90 {short}=10"
      ));
    }
    if let Some(url) = result.preview_url {
      progress(format!("预览地址：{url}"));
    } else if let (Some(branch), Some(sub)) =
      (&opts.branch, pages_subdomain)
    {
      let slug: String = branch
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
      let slug = slug.trim_matches('-');
      if !slug.is_empty() {
        progress(format!("预览地址：https://{slug}.{sub}"));
      }
    }
  }
  if preview_or_upload {
    crate::edge_sync::after_preview(state, name).await;
  } else {
    crate::edge_sync::after_change(state, name).await;
  }
  Ok(())
}

// ENV & ROUTES

pub fn resolve_env(
  spec: &EdgeAppSpec,
  secrets: &BTreeMap<String, String>,
) -> Result<Vec<EdgeEnvVar>, ApiError> {
  let allowed = crate::secret_policy::non_system_secrets(secrets);
  let mut out = Vec::with_capacity(spec.env.len());
  for (name, raw) in &spec.env {
    let secret = crate::secret_policy::edge_env_has_secret(raw);
    let value = if secret {
      crate::render::substitute(raw, Some(&allowed))?
    } else {
      raw.clone()
    };
    out.push(EdgeEnvVar {
      name: name.clone(),
      value,
      secret,
    });
  }
  Ok(out)
}

pub async fn sync_env(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  let account = account(snap, &spec.account)?;
  let provider = snapshot::edge_provider(account)?;
  let project = spec.project_name(name);
  let vars = resolve_env(spec, &snap.secrets)?;
  let prev_keys = snap
    .edge_env
    .get(name)
    .map(|raw| crate::edge_plan::parse_env_state(raw).keys)
    .unwrap_or_default();
  let remove: Vec<String> = prev_keys
    .into_iter()
    .filter(|k| !spec.env.contains_key(k))
    .collect();
  progress(format!(
    "同步 {name} 的环境变量（{} 项，移除 {} 项）",
    vars.len(),
    remove.len()
  ));
  call(
    cancel,
    &format!("同步 {name} 的环境变量"),
    provider.sync_env(
      provider_kind(spec.kind),
      project,
      &vars,
      &remove,
    ),
  )
  .await?;
  let key = crate::edge_plan::env_key(name);
  let encoded = (!spec.env.is_empty())
    .then(|| crate::edge_plan::encode_env_state(name, spec, &vars));
  state
    .db
    .call(move |c| db::set_setting(c, &key, encoded.as_deref()))
    .await
}

pub async fn sync_crons(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  if spec.kind != EdgeKind::Worker {
    return Err(ApiError::invalid(format!(
      "{name} 是 Pages，不支持定时触发器"
    )));
  }
  let account = account(snap, &spec.account)?;
  let provider = snapshot::edge_provider(account)?;
  let project = spec.project_name(name);
  progress(if spec.crons.is_empty() {
    format!("清空 {name} 的 Worker 定时触发器")
  } else {
    format!(
      "同步 {name} 的 Worker 定时触发器（{} 条，按 UTC 触发）",
      spec.crons.len()
    )
  });
  call(
    cancel,
    &format!("同步 {name} 的定时触发器"),
    provider.sync_worker_crons(project, &spec.crons),
  )
  .await?;
  let key = crate::edge_plan::crons_key(name);
  let encoded = (!spec.crons.is_empty())
    .then(|| crate::edge_plan::encode_crons_state(&spec.crons));
  state
    .db
    .call(move |c| db::set_setting(c, &key, encoded.as_deref()))
    .await
}

pub async fn attach_route(
  state: &AppState,
  snap: &Snapshot,
  pattern: &str,
  name: &str,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  let account = account(snap, &spec.account)?;
  let provider = snapshot::edge_provider(account)?;
  let project = spec.project_name(name);
  let remote_id = call(
    cancel,
    &format!("绑定路由 {pattern}"),
    provider.attach_route(project, pattern),
  )
  .await?;
  let row = EdgeRouteRow {
    pattern: pattern.to_string(),
    app: name.to_string(),
    account: account.name.clone(),
    project: project.to_string(),
    remote_id,
  };
  state.db.call(move |c| db::put_edge_route(c, &row)).await
}

pub async fn detach_route(
  state: &AppState,
  snap: &Snapshot,
  row: &EdgeRouteRow,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let account = account(snap, &row.account)?;
  let provider = snapshot::edge_provider(account)?;
  let remote_id =
    (!row.remote_id.is_empty()).then_some(row.remote_id.as_str());
  call(
    cancel,
    &format!("解绑路由 {}", row.pattern),
    provider.detach_route(&row.project, &row.pattern, remote_id),
  )
  .await?;
  let pattern = row.pattern.clone();
  state
    .db
    .call(move |c| db::delete_edge_route(c, &pattern))
    .await
}

// DOMAINS

pub async fn attach_domain(
  state: &AppState,
  snap: &Snapshot,
  hostname: &str,
  name: &str,
  takeover: bool,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  let account = account(snap, &spec.account)?;
  let provider = snapshot::edge_provider(account)?;
  let project = spec.project_name(name);
  call(
    cancel,
    &format!("绑定 {hostname}"),
    provider.attach_domain(
      provider_kind(spec.kind),
      project,
      hostname,
      takeover,
    ),
  )
  .await?;
  let row = EdgeDomainRow {
    hostname: hostname.to_string(),
    app: name.to_string(),
    account: account.name.clone(),
    kind: spec.kind.as_str().to_string(),
    project: project.to_string(),
  };
  state.db.call(move |c| db::put_edge_domain(c, &row)).await
}

pub async fn detach_domain(
  state: &AppState,
  snap: &Snapshot,
  row: &EdgeDomainRow,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let kind = parse_kind(&row.kind).ok_or_else(|| {
    ApiError::internal(format!("未知的边缘应用类型 {}", row.kind))
  })?;
  let account = account(snap, &row.account)?;
  let provider = snapshot::edge_provider(account)?;
  call(
    cancel,
    &format!("解绑 {}", row.hostname),
    provider.detach_domain(
      provider_kind(kind),
      &row.project,
      &row.hostname,
    ),
  )
  .await?;
  let host = row.hostname.clone();
  state
    .db
    .call(move |c| db::delete_edge_domain(c, &host))
    .await
}

// VERSIONS

pub async fn versions(
  snap: &Snapshot,
  name: &str,
) -> Result<Vec<EdgeVersionView>, ApiError> {
  versions_env(snap, name, EdgeVersionEnv::Production).await
}

pub async fn versions_env(
  snap: &Snapshot,
  name: &str,
  env: EdgeVersionEnv,
) -> Result<Vec<EdgeVersionView>, ApiError> {
  let spec = app(snap, name)?;
  let provider =
    snapshot::edge_provider(account(snap, &spec.account)?)?;
  let list = with_timeout(
    &format!("读取 {name} 的版本"),
    provider.versions_env(
      provider_kind(spec.kind),
      spec.project_name(name),
      env,
    ),
  )
  .await?;
  Ok(
    list
      .into_iter()
      .map(|v| EdgeVersionView {
        id: v.id,
        created_at: v.created_at,
        last_deployed_at: v.last_deployed_at,
        source: v.source,
        message: v.message,
        active: v.active,
        url: v.url,
        env: v.env,
        branch: v.branch,
        percentage: v.percentage,
      })
      .collect(),
  )
}

pub fn resolve_split_targets(
  name: &str,
  versions: &[EdgeVersionView],
  requested: &[(String, u8)],
) -> Result<Vec<EdgeSplitTarget>, ApiError> {
  if requested.is_empty() {
    return Err(ApiError::invalid(
      "至少需要指定一个版本和比例，例如 <版本>=100",
    ));
  }
  let mut total: u32 = 0;
  let mut seen = std::collections::BTreeSet::new();
  let mut out = Vec::with_capacity(requested.len());
  for (raw_id, percentage) in requested {
    if *percentage == 0 || *percentage > 100 {
      return Err(ApiError::invalid(format!(
        "版本 {raw_id} 的比例 {percentage} 不合法，须在 1 到 100 之间"
      )));
    }
    total += u32::from(*percentage);
    let version_id =
      rollback_target(name, versions, Some(raw_id.as_str()))?;
    if !seen.insert(version_id.clone()) {
      return Err(ApiError::invalid(format!(
        "灰度分流列表里重复指定了同一个版本 {version_id}"
      )));
    }
    out.push(EdgeSplitTarget {
      version_id,
      percentage: *percentage,
    });
  }
  if total != 100 {
    return Err(ApiError::invalid(format!(
      "灰度分流比例总和须为 100，当前为 {total}"
    )));
  }
  Ok(out)
}

pub async fn split(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  targets: &[EdgeSplitTarget],
  message: Option<&str>,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  if spec.kind != EdgeKind::Worker {
    return Err(ApiError::invalid(format!(
      "{name} 是 Pages，不支持按比例灰度分流"
    ))
    .with_hint("Pages 请使用 wharf network edge deploy <应用> --branch <分支> 发布预览分支"));
  }
  let provider =
    snapshot::edge_provider(account(snap, &spec.account)?)?;
  let summary = targets
    .iter()
    .map(|t| {
      let short: String = t.version_id.chars().take(8).collect();
      format!("{short}={}%", t.percentage)
    })
    .collect::<Vec<_>>()
    .join(" / ");
  progress(format!("设置 {name} 灰度分流：{summary}"));
  call(
    cancel,
    &format!("设置 {name} 灰度分流"),
    provider.split_worker(spec.project_name(name), targets, message),
  )
  .await?;
  let mut ids: Vec<&str> =
    targets.iter().map(|t| t.version_id.as_str()).collect();
  ids.sort();
  complete_rollback(state, name, spec, ids.join(","), progress).await
}

/// 默认选最近一次承载过流量、现在已下线的版本。
pub fn rollback_target(
  name: &str,
  versions: &[EdgeVersionView],
  to: Option<&str>,
) -> Result<String, ApiError> {
  let list = format!("wharf network edge versions {name}");
  if let Some(raw) = to {
    let to = raw.trim();
    if to.is_empty() {
      return Err(ApiError::invalid("版本号不能为空").suggest(list));
    }
    if let Some(exact) = versions.iter().find(|v| v.id == to) {
      return Ok(exact.id.clone());
    }
    let matches: Vec<_> =
      versions.iter().filter(|v| v.id.starts_with(to)).collect();
    return match matches.as_slice() {
      [] => Err(
        ApiError::not_found(format!("没有版本 {to}")).suggest(list),
      ),
      [v] => Ok(v.id.clone()),
      _ => Err(
        ApiError::invalid(format!(
          "前缀 {to} 匹配到多个版本（{}），请多写几位",
          matches.len()
        ))
        .suggest(list),
      ),
    };
  }
  if let Some(version) = versions
    .iter()
    .rev()
    .filter(|v| !v.active)
    .filter_map(|v| v.last_deployed_at.as_ref().map(|time| (time, v)))
    .max_by_key(|(time, _)| *time)
    .map(|(_, v)| v)
  {
    return Ok(version.id.clone());
  }
  let error = if versions.iter().filter(|v| v.active).count() > 1 {
    ApiError::invalid(
      "当前有多个线上灰度版本，没有更早的已上线版本可自动回滚",
    )
    .with_hint(format!("用 --to 指定目标版本，先运行 {list}"))
  } else if versions.iter().any(|v| !v.active) {
    ApiError::invalid("没有曾经上线过的旧版本可以自动回滚").with_hint(
      format!(
        "如需切换到未上线版本，请用 --to 明确指定；查看列表：{list}"
      ),
    )
  } else {
    ApiError::invalid("没有更早的版本可以回滚")
  };
  Err(error.suggest(list))
}

pub async fn rollback(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  version: &str,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let spec = app(snap, name)?;
  let provider =
    snapshot::edge_provider(account(snap, &spec.account)?)?;
  let short: String = version.chars().take(8).collect();
  progress(format!("切换到版本 {short}"));
  let confirmed = call(
    cancel,
    &format!("回滚 {name}"),
    provider.rollback(
      provider_kind(spec.kind),
      spec.project_name(name),
      version,
    ),
  )
  .await?;
  complete_rollback(state, name, spec, confirmed, progress).await
}

async fn complete_rollback(
  state: &AppState,
  name: &str,
  spec: &EdgeAppSpec,
  confirmed: String,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let short: String = confirmed.chars().take(8).collect();
  let expected = db::EdgeExpected {
    target: crate::edge_sync::target(name, spec),
    versions: confirmed,
  };
  let app = name.to_string();
  state.db.call(move |c| db::put_edge_expected(c, &app, &expected)).await.map_err(|e| {
    let accept = format!("wharf network edge accept {name}");
    ApiError::internal(format!("远端 {name} 已切换到版本 {short}，但写入本地期望版本失败：{}", e.message))
      .with_hint(format!("运行 {accept} 将线上版本同步为期望版本")).suggest(accept)
  })?;
  if let Err(e) =
    crate::edge_sync::refresh_after_rollback(state, name).await
  {
    progress(format!(
      "提醒：远端回滚已生效并已记录期望版本，刷新线上状态失败（{}），稍后会自动同步",
      e.message
    ));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn v(
    id: &str,
    active: bool,
    deployed: Option<&str>,
  ) -> EdgeVersionView {
    EdgeVersionView {
      id: id.into(),
      created_at: String::new(),
      last_deployed_at: deployed.map(str::to_string),
      source: None,
      message: None,
      active,
      url: None,
      env: None,
      branch: None,
      percentage: None,
    }
  }

  #[test]
  fn split_targets_validate_sum_prefix_and_duplicates() {
    let versions = vec![
      v("aaaa1111bbbb", true, Some("t2")),
      v("cccc2222dddd", false, Some("t1")),
      v("cccd3333eeee", false, None),
    ];
    let ok = resolve_split_targets(
      "api",
      &versions,
      &[("aaaa".into(), 90), ("cccc".into(), 10)],
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
    assert_eq!(ok[0].version_id, "aaaa1111bbbb");
    assert_eq!(ok[0].percentage, 90);
    assert_eq!(ok[1].version_id, "cccc2222dddd");
    assert_eq!(ok[1].percentage, 10);

    // 单版本 100% 全量切换允许
    let full = resolve_split_targets(
      "api",
      &versions,
      &[("cccd".into(), 100)],
    )
    .unwrap();
    assert_eq!(full[0].version_id, "cccd3333eeee");

    // 比例总和不为 100 拒绝
    assert!(
      resolve_split_targets(
        "api",
        &versions,
        &[("aaaa".into(), 80), ("cccc".into(), 10)],
      )
      .is_err()
    );
    // 0 比例拒绝
    assert!(
      resolve_split_targets(
        "api",
        &versions,
        &[("aaaa".into(), 100), ("cccc".into(), 0)],
      )
      .is_err()
    );
    // 重复版本拒绝
    assert!(
      resolve_split_targets(
        "api",
        &versions,
        &[("aaaa".into(), 50), ("aaaa1111".into(), 50)],
      )
      .is_err()
    );
    // 歧义前缀拒绝
    assert!(
      resolve_split_targets("api", &versions, &[("ccc".into(), 100)])
        .is_err()
    );
  }

  #[test]
  fn rollback_target_picks_last_deployed_and_validates_prefix() {
    let list = [
      v("ab11", true, Some("t3")),
      v("ab22", true, Some("t3")),
      v("uploaded", false, None),
      v("earlier", false, Some("t1")),
      v("latest", false, Some("t2")),
    ];
    assert_eq!(rollback_target("w", &list, None).unwrap(), "latest");
    assert_eq!(
      rollback_target("w", &list, Some(" up ")).unwrap(),
      "uploaded"
    );
    assert_eq!(
      rollback_target("w", &list, Some("ab11")).unwrap(),
      "ab11"
    );
    for bad in [" ", "ab"] {
      assert_eq!(
        rollback_target("w", &list, Some(bad)).unwrap_err().code,
        wharf_api_types::ErrorCode::InvalidInput
      );
    }
    assert!(rollback_target("w", &list[..3], None).is_err());
  }

  #[tokio::test]
  async fn rollback_persists_expected_before_sync_readback() {
    let state = crate::rules::tests::test_state();
    let spec: EdgeAppSpec =
      serde_json::from_value(serde_json::json!({
        "kind":"worker", "account":"cf"
      }))
      .unwrap();
    let lines =
      std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = lines.clone();
    let progress: ProgressFn = std::sync::Arc::new(move |line| {
      output.lock().unwrap().push(line)
    });
    complete_rollback(
      &state,
      "w",
      &spec,
      "confirmed".into(),
      &progress,
    )
    .await
    .unwrap();
    assert!(lines.lock().unwrap()[0].contains("刷新线上状态失败"));
    let expected =
      state.db.call(|c| db::edge_expected(c)).await.unwrap();
    assert_eq!(expected["w"].versions, "confirmed");
    state.db.call(|c| c.execute_batch(
      "CREATE TRIGGER reject_version BEFORE INSERT ON edge_expected BEGIN SELECT RAISE(ABORT, 'test'); END;"
    ).map_err(db::sql_err)).await.unwrap();
    let err =
      complete_rollback(&state, "w", &spec, "next".into(), &progress)
        .await
        .unwrap_err();
    assert!(err.message.contains("远端 w 已切换"));
    assert_eq!(err.suggest, ["wharf network edge accept w"]);
  }

  #[test]
  fn detects_module_workers() {
    assert!(
      is_module("worker.js", "export default { fetch() {} }")
        .unwrap()
    );
    assert!(
      !is_module("worker.js", "addEventListener('fetch', e => {})")
        .unwrap()
    );
  }
}

#[cfg(test)]
mod module_tests {
  use super::is_module;

  #[test]
  fn recognizes_top_level_exports_only() {
    for src in [
      "export{h as default}",
      "export const x=1",
      "let x=1\nexport*from'./dep.js'",
      "function h(){};export{h as default}",
    ] {
      assert!(is_module("worker.js", src).unwrap(), "{src}");
    }
    for src in [
      "// export default\naddEventListener()",
      "const s=\"export default\";addEventListener()",
      "const s=/[;}export default]/",
      "let x=`a ${{v:`b ${1}`}} export default`",
    ] {
      assert!(!is_module("worker.js", src).unwrap(), "{src}");
    }
  }

  #[test]
  fn detects_exports_after_postfix_division_or_requires_explicit_format()
   {
    let script = "let i = 1; const x = i++ / 2; export default { fetch() { return new Response(String(x)); } };";
    let multiline = script.replace("; export", ";\nexport");
    assert!(is_module("worker.js", &multiline).unwrap());
    assert!(is_module("worker.js", script).is_err());
    assert!(is_module("worker.mjs", script).unwrap());
    let literal = "const text = `\nexport default {}\n`; addEventListener('fetch', f);";
    assert!(is_module("worker.js", literal).is_err());
    assert!(!is_module("worker.cjs", literal).unwrap());
  }

  #[tokio::test]
  async fn edge_provider_calls_respect_cancellation() {
    let cancel = super::CancellationToken::new();
    cancel.cancel();
    let err = super::call(
      &cancel,
      "慢厂商调用",
      std::future::pending::<
        Result<(), wharf_providers::ProviderError>,
      >(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, wharf_api_types::ErrorCode::Cancelled);
  }
}
