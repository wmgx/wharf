//! `wharf up`：读取当前/指定目录的 `wharf.toml`，打包源码，生成包含服务与路由的计划。

#[path = "up_manifest.rs"]
pub(crate) mod manifest;
#[path = "up_preserved.rs"]
mod preserved;
#[path = "up_render.rs"]
mod render;
#[path = "up_secret.rs"]
mod secret;

use std::{
  collections::{BTreeMap, BTreeSet},
  path::{Path, PathBuf},
};

use clap::Args;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode, normalize_host,
  plan::{Plan, PlanRequest, Run, RunStatus},
  spec::{AutoUpdatePolicy, BuildSource, Change, Source},
  symlink::check_relative_entry,
  verify::VerifyReport,
  view::{RouteView, ServiceView},
};

use crate::{
  ApplyFlags,
  client::{CliError, CliResult, Client, seg},
  deploy::{DetectResult, print_detected, upload_packed},
  pack::PackedTree,
  print,
};

#[cfg(test)]
use manifest::UpRouteSpec;
pub use manifest::UpVerifySpec;
pub use manifest::WharfManifest;
use manifest::{MANIFEST_FILE, load_manifest, manifest_path_in_dir};
use preserved::{
  collect_field_disposition, describe_route_owner,
  empty_service_spec, is_owned_normal_route, merge_build,
  merge_route, service_route_map,
};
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
      "no_defaults",
      "no_verify"
    ]
  )]
  pub init: bool,
  /// 与 `--init` 一起用：从已有服务反向生成 wharf.toml（不写出任何密钥明文）。
  #[arg(long, requires = "init")]
  pub from: Option<String>,
  /// 新建服务时跳过服务默认值（同 `wharf deploy` / `wharf plan -f`）。
  #[arg(long)]
  pub no_defaults: bool,
  /// 与 `--apply` 一起用：部署成功后跳过自动执行发布验收。
  #[arg(long, requires = "apply")]
  pub no_verify: bool,
  #[command(flatten)]
  pub apply: ApplyFlags,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpContext {
  pub service: String,
  pub manifest: String,
  pub source_sha256: String,
  pub detected: Value,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub source_switch: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub cleared: Vec<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UpRun {
  pub plan: Plan,
  pub run: Run,
  pub up: UpContext,
  #[serde(default)]
  pub deploy_succeeded: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub verify_skipped: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub verify: Option<VerifyReport>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<ApiError>,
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
  pub skipped_secret_build_args: Vec<String>,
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
  let verify_req = (!args.no_verify)
    .then(|| {
      super::verify::build_up_verify_request(
        &name,
        manifest.verify.as_ref(),
      )
    })
    .transpose()?;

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

  let ensure_upload = prepared.should_ensure_upload(args.apply.apply);
  let mut cli_warnings = prepared.warnings;
  if ensure_upload {
    match upload_packed(c, prepared.packed, !j).await {
      Ok(_) => {}
      Err(CliError::Api(e))
        if !args.apply.apply && e.code == ErrorCode::Forbidden =>
      {
        cli_warnings.push(
          "当前令牌缺少上传代码包的 apply 权限，源码包尚未上传到控制面（仅完成预览）；执行部署请改用含 apply 权限的令牌运行 wharf up --apply，不要直接 apply 本计划"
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

  if !j && !print::is_quiet() {
    if let Some(switch) = &prepared.context.source_switch {
      println!(
        "【注意：来源切换】服务 {}：{switch}",
        prepared.context.service
      );
    }
    if !prepared.context.cleared.is_empty() {
      println!(
        "将清空（来源或配置切换后不再适用）：{}",
        prepared.context.cleared.join("、")
      );
    }
    if !prepared.context.preserved.is_empty() {
      println!(
        "保持线上现值（{MANIFEST_FILE} 未写出）：{}",
        prepared.context.preserved.join("、")
      );
    }
  }

  let ctx = serde_json::to_value(&prepared.context)
    .map_err(anyhow::Error::from)?;
  let Some((plan, run, armed)) = super::run_prepared_plan(
    c,
    plan,
    args.apply,
    j,
    Some(("up", ctx)),
  )
  .await?
  else {
    return Ok(());
  };

  if run.status != RunStatus::Succeeded {
    let (out, code) = super::verify::build_up_outcome(
      plan,
      run,
      prepared.context,
      super::verify::UpVerifyOutcome::DeployFailed,
    );
    if j {
      print::json(&out);
    } else if !print::is_quiet() {
      print::run_summary(&out.run);
    }
    return Err(CliError::Exit(code));
  }

  if !j && !print::is_quiet() {
    print::run_summary(&run);
    if armed {
      crate::exec_guard::print_armed_banner_if_needed(c, &run.run_id)
        .await;
    }
  }

  let Some(verify_req) = verify_req else {
    let (out, _) = super::verify::build_up_outcome(
      plan,
      run,
      prepared.context,
      super::verify::UpVerifyOutcome::Skipped,
    );
    if j {
      print::json(&out);
    } else if print::is_quiet() {
      println!("{}", out.run.run_id);
    }
    return Ok(());
  };

  if !j && !print::is_quiet() {
    println!("\n部署已成功，开始发布验收...");
  }
  let outcome =
    match super::verify::execute_verify(c, &verify_req).await {
      Ok(report) => super::verify::UpVerifyOutcome::Report(report),
      Err(CliError::Api(err)) => {
        super::verify::UpVerifyOutcome::Errored(err)
      }
      Err(CliError::Exit(_)) => {
        super::verify::UpVerifyOutcome::Errored(ApiError::internal(
          "发布验收异常退出",
        ))
      }
    };
  let (out, code) = super::verify::build_up_outcome(
    plan,
    run,
    prepared.context,
    outcome,
  );
  if j {
    print::json(&out);
  } else if print::is_quiet() {
    if code == 0 {
      println!("{}", out.run.run_id);
    } else if let Some(err) = &out.error {
      print::error(err, false);
    }
  } else {
    if let Some(report) = &out.verify {
      super::verify::print_report(report);
    }
    if code != 0
      && let Some(err) = &out.error
    {
      if out.verify.is_none() {
        print::error(err, false);
      } else {
        eprintln!("\n{}", err.message);
      }
    }
  }
  if code == 0 {
    Ok(())
  } else {
    Err(CliError::Exit(code))
  }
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
    skipped_secret_build_args: Vec::new(),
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
  let preserved = collect_field_disposition(
    &rev.manifest,
    &service.spec,
    None,
    &route_map,
  )
  .preserved;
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
    skipped_secret_build_args: rev
      .skipped_secret_build_args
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
  pub has_changes: bool,
}

impl PreparedUp {
  /// 预览有配置/源码变化时确保源码包已在控制面，零变化预览不上传；
  /// `--apply` 时即使配置未变也需检查（`upload_packed` 先查 `/api/uploads/{sha256}`，已有则跳过），
  /// 防止现实漂移且控制面旧包已清理时 apply 缺包失败。
  pub(crate) fn should_ensure_upload(&self, apply: bool) -> bool {
    self.has_changes || apply
  }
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
  // 先校验清单域名归属冲突：已被非本服务普通路由占用的域名直接返回 Conflict，绝不上传或生成计划。
  if let Some(routes) = &manifest.routes {
    let all_route_map: BTreeMap<String, &RouteView> = all_routes
      .iter()
      .map(|r| (normalize_host(&r.spec.hostname), r))
      .collect();
    let mut conflicts = Vec::new();
    let mut conflict_details = Vec::new();
    for r in routes {
      let host = normalize_host(&r.hostname);
      if let Some(existing_route) = all_route_map.get(&host)
        && !is_owned_normal_route(name, existing_route)
      {
        let owner = describe_route_owner(name, existing_route);
        conflicts.push(format!("{host}（当前为{owner}）"));
        conflict_details.push(json!({
          "hostname": host,
          "owner": owner,
        }));
      }
    }
    if !conflicts.is_empty() {
      let mut message = format!(
        "{MANIFEST_FILE} 声明的域名已存在且不属于服务 {name} 的普通路由，拒绝生成计划："
      );
      for item in &conflicts {
        message.push_str("\n- ");
        message.push_str(item);
      }
      return Err(
        ApiError::new(ErrorCode::Conflict, message)
          .with_details(json!({ "conflicts": conflict_details }))
          .with_hint(
            "请改用其他未占用域名，或先通过 wharf route 调整/释放原路由后再运行 wharf up",
          )
          .into(),
      );
    }
  }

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
  let source_switch =
    existing.and_then(|view| match &view.spec.source {
      Source::Image(img) => {
        Some(format!("镜像（{img}）→ 本机源码构建"))
      }
      Source::Compose { .. } => Some("Compose → 本机源码构建".into()),
      Source::Build(b) if b.git.is_some() && b.upload.is_none() => {
        Some("Git 仓库构建 → 本机源码构建".into())
      }
      Source::Build(_) => None,
    });

  let mut spec = match existing {
    Some(view) => {
      let mut spec = view.spec.clone();
      super::reconcile_source_switch(
        &mut spec,
        Source::Build(build),
        false,
      );
      if was_compose {
        spec.compose_env = false;
      }
      if spec
        .auto_update_policy
        .is_some_and(|p| p != AutoUpdatePolicy::Digest)
      {
        spec.auto_update_policy = None;
      }
      spec.server = server.to_string();
      spec
    }
    None => {
      empty_service_spec(server.to_string(), Source::Build(build))
    }
  };

  if let Some(ports) = &manifest.ports {
    spec.ports = ports.clone();
  } else if (is_new || was_compose) && spec.ports.is_empty() {
    spec.ports =
      vec![default_port_spec(inspected.detected.default_port)];
  }
  if manifest.ports.is_some() || was_compose {
    spec
      .port_checks
      .retain(|pname, _| spec.ports.iter().any(|p| &p.name == pname));
  }

  if let Some(env) = &manifest.env {
    for (k, v) in env {
      spec.env.insert(k.clone(), v.clone());
    }
  }

  if let Some(volumes) = &manifest.volumes {
    spec.volumes = volumes.clone();
  }

  if let Some(links) = &manifest.links {
    let mut normalized = links.clone();
    wharf_api_types::spec::normalize_service_links(
      name,
      &mut normalized,
    )?;
    spec.links = normalized;
  }

  let owned_routes = service_route_map(name, all_routes);
  let disposition = existing
    .map(|view| {
      collect_field_disposition(
        manifest,
        &view.spec,
        Some(&spec),
        &owned_routes,
      )
    })
    .unwrap_or_default();

  let service_changed = existing.is_none_or(|view| view.spec != spec);
  let mut routes_changed = false;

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
      let old_route = owned_routes.get(&host).copied();
      let merged_route = merge_route(old_route, name, &host, r);
      if r.sso_account.is_some()
        || old_route.is_none_or(|old| *old != merged_route)
      {
        routes_changed = true;
      }
      changes.push(Change::UpsertRoute {
        spec: merged_route,
        basic_auth: None,
        sso_account: r.sso_account.clone(),
      });
    }
  }

  let mut unlisted_routes = Vec::new();
  let mut warnings = Vec::new();
  if let Some(switch) = &source_switch {
    let mut msg = format!(
      "【来源切换】服务 {name} 将从 {switch}；请确认这符合预期"
    );
    if !disposition.cleared.is_empty() {
      msg.push_str(&format!(
        "，并将清空不再适用的字段：{}",
        disposition.cleared.join("、")
      ));
    }
    warnings.push(msg);
  }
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

  let context = UpContext {
    service: name.to_string(),
    manifest: manifest_path.display().to_string(),
    source_sha256: sha256,
    detected: inspected.detected.summary(),
    source_switch,
    cleared: disposition.cleared,
    preserved: disposition.preserved,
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
    has_changes: service_changed || routes_changed,
  })
}

#[cfg(test)]
#[path = "up_rework_tests.rs"]
mod rework_tests;
#[cfg(test)]
#[path = "up_tests.rs"]
mod tests;
