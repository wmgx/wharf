//! `wharf up`：读取当前/指定目录的 `wharf.toml`，打包源码，生成包含服务与路由的计划。

#[path = "up_manifest.rs"]
mod manifest;
#[path = "up_preserved.rs"]
mod preserved;
#[path = "up_render.rs"]
mod render;

use std::{
  collections::{BTreeMap, BTreeSet},
  path::{Path, PathBuf},
};

use clap::Args;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode, normalize_host,
  plan::{Plan, PlanRequest, Run},
  spec::{BuildSource, Change, RouteSpec, ServiceSpec, Source},
  symlink::check_relative_entry,
  view::{RouteView, ServiceView},
};

use crate::{
  ApplyFlags,
  client::{CliError, CliResult, Client, seg},
  deploy::{DetectResult, print_detected, upload_packed},
  pack::PackedTree,
  print,
};

use manifest::{MANIFEST_FILE, load_manifest, manifest_path_in_dir};
pub use manifest::{UpBuildSpec, UpRouteSpec, WharfManifest};
use preserved::collect_preserved_fields;
use render::{
  default_port_spec, manifest_from_service, render_from_toml,
  render_init_toml, write_manifest_exclusive,
};

#[derive(Args)]
pub struct UpArgs {
  /// 项目目录，默认当前目录。只读该目录下的 wharf.toml，不向上级目录递归查找。
  #[arg(default_value = ".")]
  pub dir: PathBuf,
  /// 生成 wharf.toml（已有文件时不覆盖）。默认按目录自动识别；配合 `--from` 从已有服务反向生成。
  #[arg(
    long,
    conflicts_with_all = [
      "apply",
      "brief",
      "confirm",
      "note",
      "confirm_within",
      "wait_lock",
      "verify_before_dns",
      "no_verify_before_dns",
      "no_defaults"
    ]
  )]
  pub init: bool,
  /// 与 `--init` 一起用：从已有服务反向生成 wharf.toml（不写出任何密钥明文）。
  #[arg(long, requires = "init")]
  pub from: Option<String>,
  /// 新建服务时跳过服务默认值（同 `wharf deploy` / `wharf plan -f`）。
  #[arg(long)]
  pub no_defaults: bool,
  #[command(flatten)]
  pub apply: ApplyFlags,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpContext {
  pub service: String,
  pub manifest: String,
  pub source_sha256: String,
  pub detected: Value,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub preserved: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub unlisted_routes: Vec<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpPreview {
  pub plan: Plan,
  pub up: UpContext,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpRun {
  pub plan: Plan,
  pub run: Run,
  pub up: UpContext,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpInitResult {
  pub path: String,
  pub service: String,
  pub mode: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detected: Option<Value>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub routes: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub skipped_secret_envs: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub preserved_online_fields: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

/// 离线执行 `wharf up --init`（不连接控制面）。
pub(crate) fn run_init_offline(dir: &Path, j: bool) -> CliResult<()> {
  let result = init_new_project(dir)?;
  print_init_result(&result, j);
  Ok(())
}

pub(crate) async fn run(
  c: &Client,
  args: UpArgs,
  j: bool,
) -> CliResult<()> {
  if args.init {
    let Some(from) = args.from.as_deref() else {
      return run_init_offline(&args.dir, j);
    };
    return run_init_from(c, &args.dir, from, j).await;
  }

  let (manifest_path, manifest) = load_manifest(&args.dir)?;
  let name = match &manifest.name {
    Some(name) => name.clone(),
    None => super::dir_name(&args.dir)?,
  };

  let existing = match c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await
  {
    Ok(view) => Some(view),
    Err(CliError::Api(e)) if e.code == ErrorCode::NotFound => None,
    Err(e) => return Err(e),
  };
  let all_routes: Vec<RouteView> = c.get("/api/routes").await?;

  let server = match (&manifest.server, &existing) {
    (Some(server), _) => server.clone(),
    (None, Some(view)) => view.spec.server.clone(),
    (None, None) => super::pick_server(c).await?,
  };

  let prepared = prepare_up(
    &args.dir,
    &manifest_path,
    &manifest,
    &name,
    &server,
    existing.as_ref(),
    &all_routes,
    args.no_defaults,
  )?;

  if !j && !print::is_quiet() {
    print_detected(&prepared.detected);
  }

  let existing_upload =
    existing.as_ref().and_then(|view| match &view.spec.source {
      Source::Build(b) => b.upload.as_deref(),
      _ => None,
    });
  let need_upload = existing_upload
    != Some(prepared.packed.sha256.as_str())
    || args.apply.apply;

  let mut cli_warnings = prepared.warnings;
  if need_upload {
    match upload_packed(c, prepared.packed, !j).await {
      Ok(_) => {}
      Err(CliError::Api(e))
        if !args.apply.apply && e.code == ErrorCode::Forbidden =>
      {
        cli_warnings.push(
          "当前令牌缺少 apply 权限，跳过代码包上传；预览可继续，执行部署需使用含 apply 权限的令牌"
            .into(),
        );
      }
      Err(e) => return Err(e),
    }
  }

  let req = PlanRequest {
    note: args.apply.note.clone(),
    ..prepared.request
  };
  let mut plan: Plan = c
    .post(
      crate::plan_cmd::brief_path("/api/plan", args.apply.brief)
        .as_ref(),
      &req,
    )
    .await?;

  for warning in cli_warnings {
    if !plan.warnings.contains(&warning) {
      plan.warnings.push(warning);
    }
  }

  if !j
    && !print::is_quiet()
    && !prepared.context.preserved.is_empty()
  {
    println!(
      "保持线上现值（{MANIFEST_FILE} 未写出）：{}",
      prepared.context.preserved.join("、")
    );
  }

  let ctx = serde_json::to_value(&prepared.context)
    .map_err(anyhow::Error::from)?;
  super::apply_prepared_plan(
    c,
    plan,
    args.apply,
    j,
    Some(("up", ctx)),
  )
  .await
}

async fn run_init_from(
  c: &Client,
  dir: &Path,
  from: &str,
  j: bool,
) -> CliResult<()> {
  let manifest_path = manifest_path_in_dir(dir)?;
  if std::fs::symlink_metadata(&manifest_path).is_ok() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("{} 已存在，不会覆盖", manifest_path.display()),
      )
      .with_hint("如需重新生成，请先手动备份并移走现有 wharf.toml")
      .into(),
    );
  }
  let service: ServiceView =
    c.get(&format!("/api/services/{}", seg(from))).await?;
  let routes: Vec<RouteView> = c.get("/api/routes").await?;
  let result = init_from_service(dir, &service, &routes)?;
  print_init_result(&result, j);
  Ok(())
}

pub(crate) fn init_new_project(
  dir: &Path,
) -> CliResult<UpInitResult> {
  let manifest_path = manifest_path_in_dir(dir)?;
  if std::fs::symlink_metadata(&manifest_path).is_ok() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("{} 已存在，不会覆盖", manifest_path.display()),
      )
      .with_hint("如需重新生成，请先手动备份并移走现有 wharf.toml")
      .into(),
    );
  }
  let name = super::dir_name(dir)?;
  let inspected =
    inspect_project(dir, &name, &BuildSource::default(), None)?;
  let content = render_init_toml(&name, &inspected.detected)?;
  write_manifest_exclusive(&manifest_path, &content)?;
  Ok(UpInitResult {
    path: manifest_path.display().to_string(),
    service: name,
    mode: "init".into(),
    detected: Some(inspected.detected.summary()),
    routes: Vec::new(),
    skipped_secret_envs: Vec::new(),
    preserved_online_fields: Vec::new(),
    warnings: Vec::new(),
  })
}

pub(crate) fn init_from_service(
  dir: &Path,
  service: &ServiceView,
  all_routes: &[RouteView],
) -> CliResult<UpInitResult> {
  let manifest_path = manifest_path_in_dir(dir)?;
  if std::fs::symlink_metadata(&manifest_path).is_ok() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("{} 已存在，不会覆盖", manifest_path.display()),
      )
      .with_hint("如需重新生成，请先手动备份并移走现有 wharf.toml")
      .into(),
    );
  }
  let rev = manifest_from_service(service, all_routes)?;
  let route_map = service_route_map(&service.name, all_routes);
  let preserved = collect_preserved_fields(
    &rev.manifest,
    &service.spec,
    &route_map,
  );
  let content = render_from_toml(&service.name, &rev, &preserved)?;
  write_manifest_exclusive(&manifest_path, &content)?;
  Ok(UpInitResult {
    path: manifest_path.display().to_string(),
    service: service.name.clone(),
    mode: "from".into(),
    detected: None,
    routes: rev.routes,
    skipped_secret_envs: rev
      .skipped_secret_envs
      .into_iter()
      .map(|(k, _)| k)
      .collect(),
    preserved_online_fields: preserved,
    warnings: rev.warnings,
  })
}

fn print_init_result(result: &UpInitResult, j: bool) {
  super::out(j, result, |r| {
    println!("已生成 {}（服务 {}）", r.path, r.service);
    if !r.routes.is_empty() {
      println!("包含域名：{}", r.routes.join("、"));
    }
    if !r.preserved_online_fields.is_empty() {
      println!(
        "未写入文件的线上字段（wharf up 保持现值）：{}",
        r.preserved_online_fields.join("、")
      );
    }
    for warning in &r.warnings {
      println!("提醒：{warning}");
    }
    println!("下一步：wharf up");
  });
}

pub(crate) struct PreparedUp {
  pub packed: wharf_pack::Packed,
  pub detected: DetectResult,
  pub request: PlanRequest,
  pub context: UpContext,
  pub warnings: Vec<String>,
}

struct InspectedProject {
  root: PathBuf,
  files: Vec<PathBuf>,
  detected: DetectResult,
}

fn inspect_project(
  dir: &Path,
  name: &str,
  build: &BuildSource,
  port: Option<u16>,
) -> CliResult<InspectedProject> {
  let context_rel = check_relative_entry(Path::new(
    build.path.as_deref().unwrap_or("."),
  ))?;
  let root = dir
    .canonicalize()
    .map_err(|e| ApiError::invalid(format!("读取代码目录：{e}")))?;
  let context = root.join(&context_rel);
  let mut keep = vec![context_rel.join(".dockerignore")];
  if build.dockerfile_content.is_none() && build.template.is_none() {
    keep.push(context_rel.join(check_relative_entry(Path::new(
      build.dockerfile.as_deref().unwrap_or("Dockerfile"),
    ))?));
  }
  let mut files = wharf_pack::list_files_with(&root, &keep)?;
  // 排除项目根目录下的 wharf.toml，确保仅改配置或反向生成后源码包摘要不变。
  files.retain(|p| p != Path::new(MANIFEST_FILE));
  let tree = PackedTree {
    root: &context,
    allowed: files
      .iter()
      .filter_map(|p| {
        p.strip_prefix(&context_rel).ok().map(Path::to_path_buf)
      })
      .collect(),
  };
  let detected = crate::deploy::detect(name, &tree, build, port)?;
  Ok(InspectedProject {
    root,
    files,
    detected,
  })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_up(
  dir: &Path,
  manifest_path: &Path,
  manifest: &WharfManifest,
  name: &str,
  server: &str,
  existing: Option<&ServiceView>,
  all_routes: &[RouteView],
  no_defaults: bool,
) -> CliResult<PreparedUp> {
  let old_build = existing.and_then(|v| match &v.spec.source {
    Source::Build(b) => Some(b),
    _ => None,
  });
  let mut build = merge_build(old_build, manifest.build.as_ref());

  let first_port = manifest
    .ports
    .as_ref()
    .and_then(|ports| ports.first())
    .and_then(|p| p.container)
    .or_else(|| {
      existing
        .and_then(|v| v.spec.ports.first())
        .and_then(|p| p.container)
    });

  let inspected = inspect_project(dir, name, &build, first_port)?;
  let packed =
    wharf_pack::pack_files(&inspected.root, inspected.files)?;
  let sha256 = packed.sha256.clone();
  build.upload = Some(sha256.clone());

  let is_new = existing.is_none();
  let was_compose = existing
    .is_some_and(|v| matches!(v.spec.source, Source::Compose { .. }));
  let mut spec = match existing {
    Some(view) => {
      let mut spec = view.spec.clone();
      super::reconcile_source_switch(
        &mut spec,
        Source::Build(build),
        false,
      );
      spec.server = server.to_string();
      spec
    }
    None => {
      empty_service_spec(server.to_string(), Source::Build(build))
    }
  };

  if let Some(ports) = &manifest.ports {
    spec.ports = ports.clone();
    spec
      .port_checks
      .retain(|pname, _| spec.ports.iter().any(|p| &p.name == pname));
  } else if (is_new || was_compose) && spec.ports.is_empty() {
    spec.ports =
      vec![default_port_spec(inspected.detected.default_port)];
  }

  if let Some(env) = &manifest.env {
    for (k, v) in env {
      spec.env.insert(k.clone(), v.clone());
    }
  }

  if let Some(volumes) = &manifest.volumes {
    spec.volumes = volumes.clone();
  }

  let owned_routes = service_route_map(name, all_routes);
  let mut changes = vec![Change::UpsertService {
    name: name.to_string(),
    spec,
    no_defaults,
    adopt: None,
    pins: None,
    commit: None,
    migrate: None,
  }];

  let mut declared_hosts = BTreeSet::new();
  if let Some(routes) = &manifest.routes {
    for r in routes {
      let host = normalize_host(&r.hostname);
      declared_hosts.insert(host.clone());
      let merged_route =
        merge_route(owned_routes.get(&host).copied(), name, &host, r);
      changes.push(Change::UpsertRoute {
        spec: merged_route,
        basic_auth: None,
        sso_account: r.sso_account.clone(),
      });
    }
  }

  let mut unlisted_routes = Vec::new();
  let mut warnings = Vec::new();
  if manifest.routes.is_some() {
    for host in owned_routes.keys() {
      if !declared_hosts.contains(host) {
        unlisted_routes.push(host.clone());
        warnings.push(format!(
          "线上路由 {host} 未在 {MANIFEST_FILE} 中声明，本次不会自动删除；如需删除请执行 wharf route rm {host}"
        ));
      }
    }
  }

  let preserved = existing
    .map(|view| {
      collect_preserved_fields(manifest, &view.spec, &owned_routes)
    })
    .unwrap_or_default();

  let context = UpContext {
    service: name.to_string(),
    manifest: manifest_path.display().to_string(),
    source_sha256: sha256,
    detected: inspected.detected.summary(),
    preserved,
    unlisted_routes,
  };

  Ok(PreparedUp {
    packed,
    detected: inspected.detected,
    request: PlanRequest {
      changes,
      ..Default::default()
    },
    context,
    warnings,
  })
}

fn merge_build(
  old: Option<&BuildSource>,
  over: Option<&UpBuildSpec>,
) -> BuildSource {
  let mut b = BuildSource {
    upload: None,
    git: None,
    ..old.cloned().unwrap_or_default()
  };
  let Some(o) = over else {
    return b;
  };
  if let Some(p) = &o.path {
    b.path = Some(p.clone());
  }
  let template_opts = o.template.is_some()
    || o.base.is_some()
    || o.install.is_some()
    || o.start.is_some();
  if let Some(content) = &o.dockerfile_content {
    b.dockerfile_content = Some(content.clone());
    b.dockerfile = None;
    b.template = None;
    b.base = None;
    b.install = None;
    b.start = None;
  } else {
    if let Some(df) = &o.dockerfile {
      b.dockerfile = Some(df.clone());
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
  }
  if let Some(v) = &o.target {
    b.target = Some(v.trim().to_string());
  }
  if let Some(v) = &o.push_to {
    b.push_to = Some(v.trim().to_string());
  }
  if let Some(args) = &o.build_args {
    b.build_args = args.clone();
  }
  if let Some(secrets) = &o.build_secrets {
    b.build_secrets = secrets.clone();
  }
  b
}

fn merge_route(
  old: Option<&RouteSpec>,
  service: &str,
  host: &str,
  r: &UpRouteSpec,
) -> RouteSpec {
  let mut spec = old.cloned().unwrap_or_else(|| RouteSpec {
    hostname: host.to_string(),
    service: service.to_string(),
    ..Default::default()
  });
  spec.hostname = host.to_string();
  spec.service = service.to_string();
  spec.upstream = None;
  spec.redirect = None;
  if let Some(v) = &r.port {
    spec.port = Some(v.clone());
  }
  if let Some(v) = &r.gateway {
    spec.gateway = Some(v.clone());
  }
  if let Some(v) = &r.backup_gateway {
    spec.backup_gateway = Some(v.clone());
  }
  if let Some(v) = r.failover_minutes {
    spec.failover_minutes = Some(v);
  }
  if let Some(v) = r.dns_ttl {
    spec.dns_ttl = Some(v);
  }
  if let Some(v) = r.dns {
    spec.dns = v;
  }
  if let Some(v) = r.link {
    spec.link = v;
  }
  if let Some(v) = r.auth {
    spec.auth = v;
  }
  if let Some(v) = r.internal {
    spec.internal = v;
  }
  if let Some(v) = r.rate_limit {
    spec.rate_limit = Some(v);
  }
  if let Some(v) = r.block_scanners {
    spec.block_scanners = v;
  }
  if let Some(v) = r.cf_origin_only {
    spec.cf_origin_only = v;
  }
  if let Some(v) = r.disabled {
    spec.disabled = v;
  }
  if let Some(v) = r.security_headers {
    spec.security_headers = v;
  }
  if let Some(v) = r.noindex {
    spec.noindex = v;
  }
  if let Some(v) = r.compress {
    spec.compress = v;
  }
  if let Some(v) = r.cache_static {
    spec.cache_static = v;
  }
  if let Some(v) = r.mask_5xx {
    spec.mask_5xx = v;
  }
  if let Some(v) = r.profile {
    spec.profile = Some(v);
  }
  if let Some(v) = &r.default_path {
    spec.default_path = Some(v.clone());
  }
  if let Some(v) = &r.sso {
    spec.sso = Some(v.clone());
  }
  spec
}

fn service_route_map<'a>(
  service: &str,
  all_routes: &'a [RouteView],
) -> BTreeMap<String, &'a RouteSpec> {
  all_routes
    .iter()
    .filter(|r| {
      r.spec.service == service
        && r.spec.upstream.is_none()
        && r.spec.redirect.is_none()
        && r.spec.expires_at.is_none()
    })
    .map(|r| (normalize_host(&r.spec.hostname), &r.spec))
    .collect()
}

fn empty_service_spec(server: String, source: Source) -> ServiceSpec {
  ServiceSpec {
    server,
    source,
    ports: Vec::new(),
    env: BTreeMap::new(),
    volumes: Vec::new(),
    backup: None,
    stopped: false,
    actions: None,
    monitor: None,
    start_timeout_secs: None,
    log_alerts: Vec::new(),
    port_checks: BTreeMap::new(),
    heartbeat: None,
    limits: None,
    auto_update: false,
    auto_update_policy: None,
    auto_update_allow_stateful: false,
    auto_update_backup: false,
    update_ignore: Vec::new(),
    container: None,
    files: Vec::new(),
    stop_grace_secs: None,
    stop_signal: None,
    init_cmd: None,
    init_timeout_secs: None,
    tags: BTreeSet::new(),
    crash_guard: false,
    lan: None,
    extra_hosts: BTreeMap::new(),
    self_refs: false,
    compose_env: false,
    user: None,
    use_egress: false,
    networks: BTreeMap::new(),
    command: None,
    shm_size: None,
    cap_add: Vec::new(),
    ulimits: BTreeMap::new(),
    init: None,
    group_add: Vec::new(),
    hostname: None,
    tmpfs: BTreeMap::new(),
    timezone: None,
    pull_policy: None,
    log_max: None,
    container_limits: BTreeMap::new(),
    extra_logs: Vec::new(),
    wait_for: BTreeMap::new(),
    wait_for_timeout_secs: None,
    restart_schedule: None,
    display_name: None,
    group: None,
    hidden: false,
    primary_domain: None,
  }
}

#[cfg(test)]
#[path = "up_tests.rs"]
mod tests;
