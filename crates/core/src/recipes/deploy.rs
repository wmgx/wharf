//! 基于应用配方生成标准部署 `Plan`（走正常 `plan/apply` 流程）。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::Json;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Plan, PlanNote, PlanRequest},
  recipe::{
    DeployRecipeRequest, RecipeRouteHint, RecipeSource, RecipeSpec,
    substitute_recipe_tokens,
  },
  spec::{
    Change, FileSpec, LinkMode, MonitorSpec, OidcClientSpec,
    PortSpec, RouteSpec, ServiceSpec, Source, SsoMode, SsoSpec,
    VolumeSpec,
  },
  validate_name,
  view::Perm,
};

use crate::{
  api::{ApiResult, check_secret_name},
  audit::AuditSlot,
  auth::Auth,
  brief::MAX_PLAN_NOTES,
  log_redact, planner, secret_policy, snapshot,
  state::AppState,
  world::{normalize_hostname, server_not_found},
};

use super::{
  load_one, normalize_extra_tags, recipe_not_found, require_unscoped,
};

pub(crate) async fn run(
  s: Arc<AppState>,
  auth: Auth,
  audit: AuditSlot,
  recipe_name: String,
  brief: bool,
  req: DeployRecipeRequest,
) -> ApiResult<Plan> {
  auth.require(Perm::Plan)?;
  require_unscoped(&auth)?;
  validate_name("配方", &recipe_name)?;
  let lookup = recipe_name.clone();
  let view = s
    .db
    .call(move |c| load_one(c, &lookup))
    .await?
    .ok_or_else(|| recipe_not_found(&recipe_name))?;

  let snap = snapshot::load(&s.db).await?;
  let service = req.service.trim().to_string();
  validate_name("服务", &service)?;
  let server = req.server.trim().to_string();
  if !snap.world.servers.contains_key(&server) {
    return Err(server_not_found(&server).into());
  }
  if snap.world.services.contains_key(&service) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("服务 {service} 已存在，配方部署仅用于新建服务"),
      )
      .with_hint(
        "请用 --name 指定新服务名，或使用 wharf service deploy 修改已有服务",
      )
      .into(),
    );
  }
  if req.gateway.is_some() && req.host.is_none() {
    return Err(
      ApiError::invalid("--gateway 需配合 --host 使用").into(),
    );
  }

  let (vars, secrets) = resolve_params(&view.spec, &req)?;
  let mut deploy_warnings = Vec::new();
  let service_spec = materialize_service(
    &view.spec,
    &server,
    &service,
    &vars,
    &secrets,
    &req,
    &mut deploy_warnings,
  )?;

  let mut changes = vec![Change::UpsertService {
    name: service.clone(),
    spec: service_spec,
    no_defaults: req.no_defaults,
    adopt: None,
    pins: None,
    commit: None,
    migrate: None,
  }];

  if let Some(raw_host) = req.host.as_deref() {
    let host = normalize_hostname(raw_host)?;
    if snap.world.routes.contains_key(&host) {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("域名 {host} 已存在"),
        )
        .with_hint(
          "换一个新域名，或部署后用 wharf route 调整现有路由",
        )
        .into(),
      );
    }
    let route = build_route(
      &host,
      &service,
      req.gateway.clone(),
      view.spec.routes.first(),
      &mut deploy_warnings,
    );
    changes.push(Change::UpsertRoute {
      spec: route,
      basic_auth: None,
      sso_account: None,
    });
  } else if !view.spec.routes.is_empty() {
    deploy_warnings.push(
      "配方包含路由接入建议；如需顺带配置域名，可补充 --host <域名>"
        .into(),
    );
  }

  let note = req
    .note
    .as_deref()
    .map(str::trim)
    .filter(|n| !n.is_empty())
    .map(str::to_string)
    .or_else(|| Some(format!("基于配方 {recipe_name} 部署")));

  let plan_req = PlanRequest {
    changes,
    note,
    ..Default::default()
  };
  if let Err(err) =
    planner::require_plan_request(&s, &auth, &plan_req).await
  {
    audit.skip_record();
    return Err(err.into());
  }
  let mut planned = planner::make_plan_inner(
    &s,
    plan_req,
    snap,
    true,
    auth.has(Perm::Admin),
  )
  .await?;
  crate::token_scope::require_plan(
    &auth,
    &planned.plan,
    &planned.route_effects,
  )?;

  for w in deploy_warnings {
    if !planned.plan.warnings.contains(&w) {
      planned.plan.warnings.push(w);
    }
  }
  let recipe_note = view.spec.note.trim();
  if !recipe_note.is_empty()
    && planned.plan.notes.len() < MAX_PLAN_NOTES
  {
    planned.plan.notes.push(PlanNote {
      address: format!("recipe/{recipe_name}"),
      note: log_redact::redact_text(recipe_note),
    });
  }

  planner::save(&s, &planned).await?;
  audit.set_detail(format!(
    "recipe={recipe_name} plan={} service={service}",
    planned.plan.plan_id
  ));
  let mut plan = planned.plan;
  if brief {
    planner::compact_plan(&mut plan);
  }
  Ok(Json(plan))
}

type ResolvedParams =
  (BTreeMap<String, String>, BTreeMap<String, String>);

fn resolve_params(
  spec: &RecipeSpec,
  req: &DeployRecipeRequest,
) -> Result<ResolvedParams, ApiError> {
  let declared_vars: BTreeSet<&str> =
    spec.vars.iter().map(|v| v.key.as_str()).collect();
  for k in req.vars.keys() {
    if !declared_vars.contains(k.as_str()) {
      let allowed =
        declared_vars.iter().copied().collect::<Vec<_>>().join("、");
      return Err(
        ApiError::invalid(format!("配方未声明变量 {k}")).with_hint(
          if allowed.is_empty() {
            "该配方不需要 --var 参数".into()
          } else {
            format!("可用变量：{allowed}")
          },
        ),
      );
    }
  }

  let declared_secrets: BTreeSet<&str> =
    spec.secrets.iter().map(|s| s.key.as_str()).collect();
  for (k, secret_name) in &req.secrets {
    if !declared_secrets.contains(k.as_str()) {
      let allowed = declared_secrets
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .join("、");
      return Err(
        ApiError::invalid(format!("配方未声明密钥占位符 {k}"))
          .with_hint(if allowed.is_empty() {
            "该配方不需要 --secret 参数".into()
          } else {
            format!("可用密钥占位符：{allowed}")
          }),
      );
    }
    check_secret_name(secret_name)?;
    secret_policy::refuse_managed(secret_name)?;
    secret_policy::reject_system_secret(secret_name, "应用配方部署")?;
  }

  let mut resolved_vars = BTreeMap::new();
  let mut missing_vars = Vec::new();
  for param in &spec.vars {
    if let Some(val) = req.vars.get(&param.key) {
      resolved_vars.insert(param.key.clone(), val.clone());
    } else if let Some(default) = &param.default {
      resolved_vars.insert(param.key.clone(), default.clone());
    } else if param.required {
      missing_vars.push(param.key.as_str());
    } else {
      resolved_vars.insert(param.key.clone(), String::new());
    }
  }

  let mut resolved_secrets = BTreeMap::new();
  let mut missing_secrets = Vec::new();
  for param in &spec.secrets {
    if let Some(name) = req.secrets.get(&param.key) {
      resolved_secrets.insert(param.key.clone(), name.clone());
    } else if param.required {
      missing_secrets.push(param.key.as_str());
    }
  }

  if !missing_vars.is_empty() || !missing_secrets.is_empty() {
    let mut parts = Vec::new();
    let mut flags = Vec::new();
    if !missing_vars.is_empty() {
      parts
        .push(format!("缺少必填变量：{}", missing_vars.join("、")));
      for k in &missing_vars {
        flags.push(format!("--var {k}=<值>"));
      }
    }
    if !missing_secrets.is_empty() {
      parts.push(format!(
        "缺少必填密钥映射：{}",
        missing_secrets.join("、")
      ));
      for k in &missing_secrets {
        flags.push(format!("--secret {k}=<Wharf密钥名>"));
      }
    }
    return Err(
      ApiError::invalid(parts.join("；"))
        .with_hint(format!("请补充参数：{}", flags.join(" "))),
    );
  }

  Ok((resolved_vars, resolved_secrets))
}

fn materialize_service(
  recipe: &RecipeSpec,
  server: &str,
  service: &str,
  vars: &BTreeMap<String, String>,
  secrets: &BTreeMap<String, String>,
  req: &DeployRecipeRequest,
  warnings: &mut Vec<String>,
) -> Result<ServiceSpec, ApiError> {
  let sub = |text: &str| {
    substitute_recipe_tokens(text, service, vars, secrets)
  };
  let (source, container) = match &recipe.source {
    RecipeSource::Image(img) => (Source::Image(img.clone()), None),
    RecipeSource::Compose { content, container } => (
      Source::Compose {
        content: Some(sub(content)?),
        file: None,
      },
      container.clone(),
    ),
  };

  let mut env = BTreeMap::new();
  for (k, v) in &recipe.env {
    env.insert(k.clone(), sub(v)?);
  }

  let ports: Vec<PortSpec> = recipe
    .ports
    .iter()
    .map(|p| PortSpec {
      name: p.name.clone(),
      container: p.container,
      host: p.host,
      udp: p.udp,
    })
    .collect();

  let volumes: Vec<VolumeSpec> = recipe
    .volumes
    .iter()
    .map(|v| VolumeSpec {
      name: v.name.clone(),
      target: v.target.clone(),
      from_service: None,
      read_only: v.read_only,
      host_path: None,
      owner: v.owner.clone(),
    })
    .collect();

  let mut files = Vec::new();
  let mut missing_files = Vec::new();
  let mut provided_paths = BTreeSet::new();
  for tpl in &recipe.files {
    let content = if let Some(user_content) = req.files.get(&tpl.path)
    {
      provided_paths.insert(tpl.path.clone());
      sub(user_content)?
    } else if let Some(default_tpl) = &tpl.template {
      sub(default_tpl)?
    } else if tpl.required {
      missing_files.push(tpl.path.as_str());
      continue;
    } else {
      warnings.push(format!("已跳过可选配置文件槽位 {}", tpl.path));
      continue;
    };
    files.push(FileSpec {
      path: tpl.path.clone(),
      content,
      file: None,
      raw: tpl.raw,
      init_only: tpl.init_only,
      mode: tpl.mode.clone(),
      owner: tpl.owner.clone(),
      on_change: tpl.on_change.clone(),
    });
  }
  if !missing_files.is_empty() {
    let flags: Vec<_> = missing_files
      .iter()
      .map(|p| format!("--file {p}=<本地文件>"))
      .collect();
    return Err(
      ApiError::invalid(format!(
        "缺少配方要求的配置文件：{}",
        missing_files.join("、")
      ))
      .with_hint(format!("请补充参数：{}", flags.join(" "))),
    );
  }
  for (path, content) in &req.files {
    if provided_paths.contains(path) {
      continue;
    }
    if !path.starts_with('/') || path.contains(['\n', '\r', '\0']) {
      return Err(ApiError::invalid(format!(
        "配置文件路径 '{path}' 不合法"
      )));
    }
    files.push(FileSpec {
      path: path.clone(),
      content: sub(content)?,
      file: None,
      raw: false,
      init_only: false,
      mode: None,
      owner: None,
      on_change: None,
    });
  }

  let command = match &recipe.command {
    Some(args) => {
      let mut out = Vec::with_capacity(args.len());
      for arg in args {
        out.push(sub(arg)?);
      }
      Some(out)
    }
    None => None,
  };
  let init_cmd = match &recipe.init_cmd {
    Some(cmd) => Some(sub(cmd)?),
    None => None,
  };

  let monitor = recipe.monitor.as_ref().map(|m| MonitorSpec {
    headers: BTreeMap::new(),
    interval_secs: m.interval_secs,
    retries: m.retries,
    path: m.path.clone(),
    port: m.port.clone(),
    expect: m.expect,
    keyword: m.keyword.clone(),
  });

  let tags = if req.tags.is_empty() {
    recipe.tags.clone()
  } else {
    normalize_extra_tags(&req.tags)?
  };

  Ok(ServiceSpec {
    server: server.into(),
    source,
    tags,
    crash_guard: false,
    ports,
    env,
    volumes,
    backup: None,
    stopped: false,
    monitor,
    actions: None,
    start_timeout_secs: recipe.start_timeout_secs,
    log_alerts: vec![],
    port_checks: BTreeMap::new(),
    heartbeat: None,
    limits: recipe.limits.clone(),
    auto_update: false,
    auto_update_policy: None,
    auto_update_allow_stateful: false,
    auto_update_backup: false,
    update_ignore: vec![],
    container,
    files,
    stop_grace_secs: recipe.stop_grace_secs,
    stop_signal: recipe.stop_signal.clone(),
    init_cmd,
    init_timeout_secs: recipe.init_timeout_secs,
    command,
    shm_size: recipe.shm_size,
    cap_add: recipe.cap_add.clone(),
    ulimits: recipe.ulimits.clone(),
    init: recipe.init,
    group_add: recipe.group_add.clone(),
    hostname: recipe.hostname.clone(),
    tmpfs: recipe.tmpfs.clone(),
    timezone: recipe.timezone.clone(),
    pull_policy: recipe.pull_policy,
    log_max: recipe.log_max,
    container_limits: recipe.container_limits.clone(),
    lan: None,
    extra_hosts: BTreeMap::new(),
    self_refs: recipe.self_refs,
    networks: BTreeMap::new(),
    compose_env: recipe.compose_env,
    user: recipe.user.clone(),
    use_egress: false,
    extra_logs: vec![],
    wait_for: BTreeMap::new(),
    wait_for_timeout_secs: None,
    restart_schedule: None,
    display_name: None,
    group: None,
    hidden: false,
    primary_domain: None,
    links: BTreeMap::new(),
  })
}

pub(super) fn build_route(
  host: &str,
  service: &str,
  gateway: Option<String>,
  hint: Option<&RecipeRouteHint>,
  warnings: &mut Vec<String>,
) -> RouteSpec {
  let Some(hint) = hint else {
    return RouteSpec {
      hostname: host.into(),
      service: service.into(),
      gateway,
      link: LinkMode::Auto,
      ..Default::default()
    };
  };

  let sso = match &hint.sso_mode {
    None => None,
    Some(SsoMode::Gate) => Some(SsoSpec {
      login: None,
      header: None,
      trust_internal: false,
      mode: SsoMode::Gate,
      skip_paths: hint.sso_skip_paths.clone(),
      public: false,
      oidc: None,
      session_max_age_secs: None,
      step_up: false,
      step_up_max_age_secs: None,
    }),
    Some(SsoMode::Header) => {
      if hint.sso_header.is_some() {
        Some(SsoSpec {
          login: None,
          header: hint.sso_header.clone(),
          trust_internal: false,
          mode: SsoMode::Header,
          skip_paths: hint.sso_skip_paths.clone(),
          public: false,
          oidc: None,
          session_max_age_secs: None,
          step_up: false,
          step_up_max_age_secs: None,
        })
      } else {
        warnings.push(
          "配方建议 header 门禁但未指定请求头，已跳过自动开启 SSO"
            .into(),
        );
        None
      }
    }
    Some(SsoMode::Oidc) => {
      if !hint.sso_oidc_redirect_paths.is_empty() {
        Some(SsoSpec {
          login: None,
          header: None,
          trust_internal: false,
          mode: SsoMode::Oidc,
          skip_paths: hint.sso_skip_paths.clone(),
          public: hint.sso_public,
          oidc: Some(OidcClientSpec {
            redirect_uris: hint.sso_oidc_redirect_paths.clone(),
            public_client: false,
            claims: Default::default(),
            access_token_ttl_secs: None,
          }),
          session_max_age_secs: None,
          step_up: false,
          step_up_max_age_secs: None,
        })
      } else {
        warnings.push(
          "配方建议 oidc 门禁但未提供回调路径，请部署后用 wharf route sso 配置".into(),
        );
        None
      }
    }
    Some(SsoMode::Login) => {
      warnings.push(
        "配方建议 login 代登录门禁，请部署后配合应用账号执行 wharf route sso 配置".into(),
      );
      None
    }
  };

  let auth = sso.is_none() && hint.auth;
  RouteSpec {
    hostname: host.into(),
    service: service.into(),
    port: hint.port.clone(),
    gateway,
    sso,
    auth,
    link: LinkMode::Auto,
    rate_limit: hint.rate_limit,
    block_scanners: hint.block_scanners,
    internal: hint.internal,
    ..Default::default()
  }
}
