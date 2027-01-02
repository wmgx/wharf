use super::*;

fn ensure_created(
  result: &ProjectUpResult,
  service: &str,
) -> Result<(), ApiError> {
  if result.containers.is_empty()
    || result.containers.iter().any(|c| c.state == "running")
  {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("服务 {service} 创建后没有容器或容器仍在运行"),
    ));
  }
  Ok(())
}

pub(super) fn service_progress(
  values: Vec<String>,
  progress: ProgressFn,
) -> ProgressFn {
  Arc::new(move |line| {
    progress(crate::log_redact::redact_text_with(&line, &values))
  })
}

pub(crate) fn can_rollback_service(spec: &ServiceSpec) -> bool {
  !spec.stopped
    && spec.init_cmd.is_none()
    && spec.volumes.is_empty()
    && match &spec.source {
      Source::Compose { content, .. } => {
        !crate::import::compose_has_volumes(
          content.as_deref().unwrap_or_default(),
        )
      }
      _ => true,
    }
}

pub(crate) fn safe_rollback_warning(server: &str) -> String {
  format!(
    "服务器 {server} 的 agent 版本旧，部署或网关重建失败时无法自动回滚，建议先运行 wharf ops upgrade"
  )
}

pub(super) fn should_trial(
  spec: &ServiceSpec,
  rollback: bool,
  has_deployed: bool,
  has_trial_collision: bool,
) -> bool {
  rollback
    && spec.networks.is_empty()
    && !spec.use_egress
    && !crate::project_files::needs_agent(spec)
    && !matches!(spec.source, Source::Compose { .. })
    && !spec.stopped
    && !spec.ports.is_empty()
    && has_deployed
    && !has_trial_collision
}

pub(super) fn has_external_volumes(spec: &ServiceSpec) -> bool {
  spec.volumes.iter().any(|v| v.host_path.is_some())
}

pub(super) fn deploy_agent_reconnected(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::AgentOffline,
    format!("服务器 {server} 的 agent 已重连"),
  )
  .with_hint("重新生成计划")
}

/// 部署一个服务：构建来源先构建镜像（`force` 时重新构建），再 `up`。
pub(super) async fn check_host_groups(
  state: &AppState,
  service: &str,
  spec: &ServiceSpec,
  expected: &std::collections::BTreeMap<String, u32>,
  conn: u64,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let result =
    snapshot::resolve_host_groups(state, spec, conn, cancel).await;
  if result.as_ref().is_ok_and(|groups| groups != expected)
    || result
      .as_ref()
      .is_err_and(|error| error.code == ErrorCode::InvalidInput)
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {service} 的宿主机组已变化"),
      )
      .suggest("wharf plan"),
    );
  }
  result.map(|_| ())
}

#[allow(clippy::too_many_arguments)]
async fn service_up(
  state: &AppState,
  run_id: &str,
  snap: &snapshot::Snapshot,
  service: &str,
  force: bool,
  no_cache: bool,
  (expect, images, refresh_files_from): (
    Option<&str>,
    Option<&crate::pins::ImageSelection>,
    Option<&str>,
  ),
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let world = &snap.world;
  let net = snap.net(world);
  let row = world.services.get(service).ok_or_else(|| {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("服务 {service} 已不存在"),
    )
  })?;
  let server = &row.spec.server;
  crate::wait_for::run(state, world, service, server, cancel).await?;
  let old = snap
    .applied
    .get(service)
    .and_then(|applied| applied.spec.as_ref())
    .filter(|spec| &spec.server == server);
  let egress_conn = if row.spec.use_egress {
    crate::workload_egress::validate(world, &net, server)?;
    Some(
      crate::workload_egress::preflight(
        &state.hub, server, false, cancel,
      )
      .await?,
    )
  } else if old.is_some_and(|spec| spec.use_egress) {
    Some(state.hub.workload_egress_conn_id(server)?)
  } else {
    None
  };
  let files_conn = (crate::project_files::needs_agent(&row.spec)
    || old.is_some_and(crate::project_files::needs_agent))
  .then(|| state.hub.project_files_conn_id(server))
  .transpose()?;
  let bind_conn = (has_external_volumes(&row.spec)
    || old.is_some_and(has_external_volumes))
  .then(|| state.hub.host_bind_conn_id(server))
  .transpose()?;
  let env_conn = (row.spec.compose_env
    || old.is_some_and(|spec| spec.compose_env))
  .then(|| state.hub.compose_env_conn_id(server))
  .transpose()?;
  let network_conn = if !row.spec.networks.is_empty() {
    Some(
      crate::named_networks::preflight(&state.hub, &row.spec, cancel)
        .await?,
    )
  } else if old.is_some_and(|spec| !spec.networks.is_empty()) {
    Some(state.hub.named_network_conn_id(server)?)
  } else {
    None
  };
  crate::monitor::require_agent(state, &row.spec)?;
  if !row.spec.extra_logs.is_empty() {
    state.hub.extra_logs_conn_id(&row.spec.server)?;
  }
  let readiness = if let Some(m) =
    row.spec.monitor.as_ref().filter(|_| !row.spec.stopped)
  {
    let secrets = crate::secret_policy::service_secrets(
      world,
      service,
      &snap.secrets,
    );
    crate::monitor::readiness(row, m, &secrets)?
  } else {
    None
  };
  // 刚导入时本机已有的镜像不拉取，避免拉到新版本而重建容器。
  let pull_missing_only = row.import.is_some();
  if pull_missing_only {
    state.hub.require_safe_adopt(server)?;
  }
  let no_start = row.spec.stopped;
  if no_start && !pull_missing_only {
    state.hub.require_safe_migrate(server)?;
  }
  let (compose, hash) = snapshot::service_resolved(
    world,
    &net,
    service,
    &snap.render_values(world, service),
  )?;
  let init = if !row.spec.stopped && !no_start {
    row
      .spec
      .init_cmd
      .as_ref()
      .map(|command| {
        let target = match &row.spec.source {
          Source::Compose { .. } => render::compose_target(
            service,
            &compose,
            row.spec.container.as_deref(),
          )?,
          _ => service.to_string(),
        };
        Ok::<_, ApiError>(InitRun {
          service: target,
          command: command.clone(),
          timeout_secs: row.spec.init_timeout_secs,
        })
      })
      .transpose()?
  } else {
    None
  };
  let required = if init.is_some() {
    Some("部署前初始化")
  } else if wharf_api_types::compose::parse_compose_max_grace_secs(
    &compose,
  ) > 150
    || project_grace(state, server, service)
      .await?
      .unwrap_or_default()
      > 150
  {
    Some("超过 150 秒的优雅停机超时")
  } else {
    None
  };
  let values = crate::log_redact::service_values(&row.spec);
  let progress = service_progress(values.clone(), progress);
  if let Some(what) = required
    && !state.hub.supports_deploy_v2(server)
  {
    state.hub.deploy_v2_conn_id(server, what)?;
  }
  // 先比对指纹再构建：计划过期时不用白构建一次。
  check_expect(expect, &hash, &format!("服务 {service}"))?;
  let commit = crate::build::ensure_image(
    state, snap, service, force, no_cache, &progress, cancel,
  )
  .await?;
  let template = snapshot::service_template(world, &net, service)?;
  // 导入的服务：agent 拉好镜像后停掉原来的容器，启动失败时由 agent 恢复。
  let retire = row
    .import
    .as_ref()
    .filter(|a| {
      a.project.is_some()
        || !a.containers.is_empty()
        || !a.expected_services.is_empty()
    })
    .map(|a| Retire {
      service: service.to_string(),
      project: a.project.clone(),
      containers: a.containers.clone(),
      rename_containers: a.rename_containers.clone(),
      expected_services: a.expected_services.clone(),
    });
  // 有卷的服务可能已经迁移了数据，不能自动降级。
  let rollback = can_rollback_service(&row.spec)
    && !pull_missing_only
    && retire.is_none();
  let is_compose = matches!(row.spec.source, Source::Compose { .. });
  // 先试跑再替换：和自动换回上一版的条件一样，另外要已经部署过、不是要保持停止的。
  let has_deployed = rollback
    && !is_compose
    && !row.spec.ports.is_empty()
    && has_deployment(state, service, &row.instance_id).await?;
  let trial = if should_trial(
    &row.spec,
    rollback,
    has_deployed,
    world
      .services
      .contains_key(&format!("{TRIAL_PROJECT_PREFIX}{service}")),
  ) {
    Some(snapshot::service_trial(
      world,
      &net,
      service,
      &snap.render_values(world, service),
    )?)
  } else {
    None
  };
  if rollback
    && is_compose
    && !state.hub.supports_safe_rollback(server)
  {
    progress(safe_rollback_warning(server));
  }
  if (row.spec.start_timeout_secs.is_some() || readiness.is_some())
    && !state.hub.supports_runtime_v2(server)
  {
    progress(format!(
      "提醒：服务器 {server} 的 agent 版本较旧，自定义启动上限和就绪探活暂未生效，请运行 wharf ops upgrade 升级"
    ));
  }
  let project_files = crate::project_files::resolved(
    world,
    &net,
    service,
    &compose,
    &snap.render_values(world, service),
  )?;
  let runtime_conn = row
    .spec
    .uses_runtime_options()
    .then(|| state.hub.runtime_options_conn_id(server))
    .transpose()?;
  if let Some(conn) = runtime_conn
    && row.spec.host_groups().next().is_some()
  {
    check_host_groups(
      state,
      service,
      &row.spec,
      &row.host_groups,
      conn,
      cancel,
    )
    .await?;
  }
  let explicit_images =
    match (images, row.spec.pull_policy, runtime_conn) {
      (Some(images), Some(_), _) if images.is_empty() => {
        return Err(
          ApiError::new(ErrorCode::PlanStale, "计划缺少镜像身份")
            .suggest("wharf plan"),
        );
      }
      (Some(images), _, _) => images.clone(),
      (None, Some(_), Some(conn)) => {
        crate::pins::select_explicit_images(
          state, snap, row, conn, cancel,
        )
        .await?
      }
      _ => Default::default(),
    };
  let mut pins: std::collections::BTreeMap<String, String> = row
    .pins
    .iter()
    .filter(|(image, _)| !image.contains('@'))
    .map(|(image, digest)| (image.clone(), digest.clone()))
    .collect();
  pins.extend(explicit_images.pins);
  let op = AgentOp::ProjectUp(ProjectUp {
    image_pull_mode: row.spec.pull_policy,
    local_images: explicit_images.local,
    project: service.to_string(),
    compose,
    hash: hash.clone(),
    pull: snap.pull_policy(&world.servers[server])?,
    pull_missing_only,
    retire,
    rollback,
    pins,
    expected_images: row
      .import
      .as_ref()
      .map(|a| a.expected_images.clone())
      .unwrap_or_default(),
    no_start,
    trial,
    init,
    networks: row.spec.networks.clone(),
    project_files,
    workload_egress: row.spec.use_egress,
    refresh_files_from: refresh_files_from.map(str::to_string),
    volume_owners: row
      .spec
      .volumes
      .iter()
      .filter_map(|v| {
        v.owner.as_ref().map(|o| (v.name.clone(), o.clone()))
      })
      .collect(),
    host_binds: row
      .spec
      .volumes
      .iter()
      .filter(|v| v.host_path.is_some())
      .cloned()
      .collect(),
    project_env: crate::compose_env::inputs(
      world,
      &net,
      service,
      &snap.render_values(world, service),
    )?,
    start_timeout_secs: row.spec.start_timeout_secs,
    readiness,
  });
  let deploy_conn = required
    .map(|what| state.hub.deploy_v2_conn_id(server, what))
    .transpose()?;
  let checked_conn = lock(&state.runs.active)
    .get(run_id)
    .and_then(|run| run.deploy_connections.get(service))
    .copied();
  let connections = [
    checked_conn,
    runtime_conn,
    network_conn,
    deploy_conn,
    env_conn,
    bind_conn,
    files_conn,
    egress_conn,
  ];
  let conn = connections.into_iter().flatten().next();
  if connections.into_iter().flatten().any(|id| Some(id) != conn) {
    return Err(deploy_agent_reconnected(server));
  }
  let result: ProjectUpResult = state
    .hub
    .call_optional_bound(
      server,
      conn,
      op,
      SERVICE_UP_TIMEOUT,
      Some(progress.clone()),
      cancel,
    )
    .await
    .map_err(|mut e| {
      e.message =
        crate::log_redact::redact_text_with(&e.message, &values);
      e.hint = e.hint.map(|hint| {
        crate::log_redact::redact_text_with(&hint, &values)
      });
      e
    })?;
  let retired = result.retired.clone();
  for warning in &result.warnings {
    progress(format!("提醒：{warning}"));
  }
  let running = if no_start {
    ensure_created(&result, service)
  } else {
    ensure_running(
      &result,
      service,
      &format!("wharf service logs {service}"),
      &render::service_expected_components(service, &row.spec),
    )
  };
  if running.is_err() && !retired.is_empty() {
    restore(state, server, service, retired, &progress).await;
  }
  running?;
  if let Some(import) = row.import.clone() {
    let retired: Vec<String> = result
      .retired
      .iter()
      .map(|r| r.renamed.clone().unwrap_or_else(|| r.name.clone()))
      .collect();
    let (service, server) = (service.to_string(), server.to_string());
    let run_id = run_id.to_string();
    state
      .db
      .call_credentials(move |c, key| {
        record_retry_changes(c, key, &run_id, |tx| {
          db::finish_import(tx, &service, &server, &import, &retired)
        })
      })
      .await?;
  }
  record_deployment(
    state,
    Deployed {
      service,
      instance_id: &row.instance_id,
      server,
      run_id,
      hash: &hash,
      template: &template,
      spec: &row.spec,
      commit: commit.as_deref(),
    },
    &result,
  )
  .await?;
  Ok(())
}

/// 接管失败：删掉新起的 project，恢复原来的容器。不受取消影响。
pub(super) async fn restore(
  state: &AppState,
  server: &str,
  service: &str,
  retired: Vec<Retired>,
  progress: &ProgressFn,
) {
  progress("部署失败，恢复原来的容器".into());
  let cancel = CancellationToken::new();
  let down = project_down(
    state,
    (server, service),
    false,
    true,
    progress.clone(),
    &cancel,
  )
  .await;
  if let Err(e) = down {
    progress(format!("删除新容器失败：{}", e.message));
  }
  let back: Result<serde_json::Value, ApiError> = state
    .hub
    .call(
      server,
      AgentOp::Unretire { items: retired },
      SHORT_TIMEOUT,
      Some(progress.clone()),
      &cancel,
    )
    .await;
  match back {
    Ok(_) => progress("已恢复原来的容器".into()),
    Err(e) => progress(format!(
      "恢复原来的容器失败，需要手动处理：{}",
      e.message
    )),
  }
}

pub(super) async fn deploy(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::ServiceUp {
    service,
    expect,
    instance_id,
    refresh_files_from,
    images,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  check_step_instance(world, service, instance_id.as_deref())?;
  let migration = snap.pending.migrations.get(service).filter(|m| {
    m.phase != crate::pending::MigratePhase::UpDone
      && world
        .services
        .get(service)
        .is_some_and(|row| row.spec.server == m.payload.to)
  });
  if migration.is_some_and(|m| {
    m.payload.has_managed_data
      && m.phase != crate::pending::MigratePhase::Synced
  }) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "迁移数据尚未同步，先运行 wharf plan",
    ));
  }
  if snap.pending.adopt_data.contains_key(service) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "外部数据尚未复制，先重试数据收编",
    ));
  }
  if let Err(e) = service_up(
    state,
    run_id,
    snap,
    service,
    false,
    false,
    (
      expect.as_deref(),
      Some(images),
      refresh_files_from.as_deref(),
    ),
    progress.clone(),
    cancel,
  )
  .await
  {
    if let Some(m) = migration.filter(|m| m.payload.source_stopped) {
      let from = &m.payload.from;
      if crate::migrate::restart_source(
        state, from, service, progress,
      )
      .await
      {
        crate::migrate::reset_after_restart(state, service).await?;
        progress(format!(
          "迁移至 {} 失败，已恢复 {from} 上的 {service} 运行",
          m.payload.to
        ));
        return Err(e.with_hint(format!("源机已恢复运行；排查后可重试，或执行 wharf service move {service} --abort --apply 取消迁移")));
      }
      return Err(e.with_hint(format!("源机自动恢复失败，请先检查 {from} 并手动 wharf service restart {service}")));
    }
    return Err(e);
  }
  if let Some(m) = migration.filter(|m| m.payload.has_managed_data) {
    progress(format!(
      "{} 上的 /srv/{service}/ 保留 7 天，之后自动删除",
      m.payload.from
    ));
  }
  Ok(())
}

pub(super) async fn rebuild(
  ctx: StepContext<'_>,
  service: &str,
  no_cache: bool,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    cancel,
    ..
  } = ctx;
  crate::build::require_not_migrating(snap, service)?;
  service_up(
    state,
    run_id,
    snap,
    service,
    true,
    no_cache,
    (None, None, None),
    progress,
    cancel,
  )
  .await?;
  Ok(())
}
