use super::*;

pub(super) async fn service_restart(
  state: &AppState,
  server: &str,
  service: &str,
  container: Option<&str>,
  scheduled: bool,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let (conn, timeout) = if scheduled {
    let conn = state.hub.scheduled_restart_conn_id(server)?;
    let grace = project_grace(state, server, service).await?;
    if grace.is_some_and(|n| n > 150)
      && state
        .hub
        .deploy_v2_conn_id(server, "超过 150 秒的优雅停机超时")?
        != conn
    {
      return Err(crate::hub::offline(server));
    }
    (
      Some(conn),
      stop_rpc_timeout(Duration::from_secs(240), grace),
    )
  } else {
    (
      container
        .map(|_| state.hub.exec_v2_conn_id(server, "重启单个子容器"))
        .transpose()?,
      Duration::from_secs(240),
    )
  };
  let mut result: ProjectUpResult =
    if conn.is_some() || state.hub.supports_safe_gateway(server) {
      state
        .hub
        .call_optional_bound(
          server,
          conn,
          AgentOp::ProjectRestart {
            project: service.into(),
            container: container.map(str::to_string),
          },
          timeout,
          Some(progress.clone()),
          cancel,
        )
        .await?
    } else {
      project_stop_start(
        state, server, service, false, progress, cancel,
      )
      .await?;
      progress("已停止，正在重新启动".into());
      let resume = CancellationToken::new();
      project_stop_start(
        state, server, service, true, progress, &resume,
      )
      .await?;
      let mut status = snapshot::project_status(
        &state.hub,
        server,
        vec![service.into()],
        SHORT_TIMEOUT,
      )
      .await?;
      ProjectUpResult {
        containers: status
          .remove(service)
          .map_or_else(Vec::new, |s| s.containers),
        images: vec![],
        warnings: vec![],
        retired: vec![],
      }
    };
  if let Some(c) = container {
    result
      .containers
      .retain(|info| info.service == c && !info.foreign);
    if result.containers.is_empty()
      || result.containers.iter().any(|info| !info.is_running())
    {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          format!("子容器 {service}/{c} 未进入运行态"),
        )
        .suggest(format!(
          "wharf service logs {service} --container {c}"
        )),
      );
    }
  }
  ensure_running(
    &result,
    service,
    &format!("wharf service logs {service}"),
    &[],
  )
}

async fn project_recover(
  state: &AppState,
  server: &str,
  project: &str,
  service: Option<&str>,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  if !state.hub.supports_project_recover(server) {
    if let Some(svc) = service {
      return service_restart(
        state, server, svc, None, false, progress, cancel,
      )
      .await;
    }
    if state.hub.supports_safe_gateway(server) {
      let result: ProjectUpResult = state
        .hub
        .call(
          server,
          AgentOp::ProjectRestart {
            project: project.into(),
            container: None,
          },
          Duration::from_secs(240),
          Some(progress.clone()),
          cancel,
        )
        .await?;
      return ensure_running(&result, project, "", &[]);
    }
    project_stop_start(
      state, server, project, false, progress, cancel,
    )
    .await?;
    let resume = CancellationToken::new();
    project_stop_start(
      state, server, project, true, progress, &resume,
    )
    .await?;
    return Ok(());
  }
  let result: ProjectUpResult = state
    .hub
    .call(
      server,
      AgentOp::ProjectRecover {
        project: project.into(),
      },
      Duration::from_secs(300),
      Some(progress.clone()),
      cancel,
    )
    .await?;
  let logs_hint = service
    .map(|s| format!("wharf service logs {s}"))
    .unwrap_or_default();
  ensure_running(&result, service.unwrap_or(project), &logs_hint, &[])
}

pub(super) fn ensure_running(
  result: &ProjectUpResult,
  what: &str,
  logs: &str,
  expected: &[String],
) -> Result<(), ApiError> {
  let has_running = result.containers.iter().any(|c| c.is_running());
  let bad: Vec<String> = result
    .containers
    .iter()
    .filter(|c| !c.foreign && !c.is_healthy_state(has_running))
    .map(|c| {
      let detail = crate::status::container_failure_detail(c);
      if detail.is_empty() {
        format!("{} {}（{}）", c.service, c.state, c.status)
      } else {
        format!(
          "{} {}（{}）［{detail}］",
          c.service, c.state, c.status
        )
      }
    })
    .collect();
  if result.containers.iter().all(|c| c.foreign) {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("{what} 启动后没有容器"),
    ));
  }
  if !bad.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("{what} 有容器没在运行：{}", bad.join("，")),
      )
      .suggest(logs),
    );
  }
  let missing =
    render::missing_components(expected, &result.containers);
  if !missing.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("{what} 缺少组件：{}", missing.join("、")),
      )
      .suggest(logs),
    );
  }
  Ok(())
}

pub(super) fn service_server(
  snap: &snapshot::Snapshot,
  service: &str,
) -> Result<String, ApiError> {
  snapshot::service_runtime_server(snap, service)
    .map(str::to_string)
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {service} 已不存在"),
      )
    })
}

/// `docker compose stop` / `start`，容器不删除、不重建。
pub(super) async fn project_stop_start(
  state: &AppState,
  server: &str,
  service: &str,
  start: bool,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  project_stop_start_on(
    state,
    (server, None),
    service,
    start,
    progress,
    cancel,
  )
  .await
}

pub(crate) async fn project_stop_start_on(
  state: &AppState,
  (server, conn): (&str, Option<u64>),
  service: &str,
  start: bool,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let op = if start {
    AgentOp::ProjectStart {
      project: service.to_string(),
      containers: Vec::new(),
    }
  } else {
    AgentOp::ProjectStop {
      project: service.to_string(),
    }
  };
  let done: bool = if let Some(conn) = conn {
    let grace = if start {
      None
    } else {
      project_grace(state, server, service).await?
    };
    if grace.is_some_and(|g| g > 150)
      && state.hub.deploy_v2_conn_id(server, "优雅停机超时")? != conn
    {
      return Err(crate::hub::offline(server));
    }
    state
      .hub
      .call_bound(
        (server, conn),
        op,
        stop_rpc_timeout(STOP_START_TIMEOUT, grace),
        Some(progress.clone()),
        cancel,
      )
      .await?
  } else if start {
    state
      .hub
      .call(
        server,
        op,
        STOP_START_TIMEOUT,
        Some(progress.clone()),
        cancel,
      )
      .await?
  } else {
    call_with_stop_timeout(
      state,
      (server, service),
      op,
      STOP_START_TIMEOUT,
      progress,
      cancel,
    )
    .await?
  };
  if !done {
    return Err(ApiError::new(
      ErrorCode::NotFound,
      format!("{server} 上还没有部署 {service}"),
    ));
  }
  Ok(())
}

fn stop_rpc_timeout(base: Duration, grace: Option<u32>) -> Duration {
  base.max(Duration::from_secs(u64::from(grace.unwrap_or(10)) + 120))
}

pub(super) async fn project_grace(
  state: &AppState,
  server: &str,
  service: &str,
) -> Result<Option<u32>, ApiError> {
  let target = server.to_string();
  let service = service.to_string();
  let (deployed, wanted): (Option<String>, Option<String>) = state.db.call(move |c| {
    let deployed = c.query_row(
      "SELECT compose FROM deployments WHERE server = ?1 AND service = ?2 ORDER BY id DESC LIMIT 1",
      params![target, service], |r| r.get(0),
    ).optional().map_err(sql_err)?;
    let wanted = c.query_row(
      "SELECT spec FROM resources WHERE kind = 'service' AND name = ?1",
      [&service], |r| r.get(0),
    ).optional().map_err(sql_err)?;
    Ok((deployed, wanted))
  }).await?;
  let parse = |compose: &str| {
    wharf_api_types::compose::parse_compose_max_grace_secs(compose)
      as u32
  };
  let installed = deployed.as_deref().map(parse);
  let desired = wanted
    .as_deref()
    .map(serde_json::from_str::<ServiceSpec>)
    .transpose()
    .map_err(json_err)?
    .filter(|spec| spec.server == server)
    .and_then(|spec| match spec.source {
      Source::Compose { content, .. } => {
        content.as_deref().map(parse)
      }
      _ => spec.stop_grace_secs,
    });
  Ok(installed.max(desired))
}

pub(crate) async fn call_with_stop_timeout<
  T: serde::de::DeserializeOwned,
>(
  state: &AppState,
  (server, service): (&str, &str),
  op: AgentOp,
  base: Duration,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<T, ApiError> {
  let grace = project_grace(state, server, service).await?;
  let timeout = stop_rpc_timeout(base, grace);
  if grace.is_some_and(|n| n > 150) {
    let conn = state
      .hub
      .deploy_v2_conn_id(server, "超过 150 秒的优雅停机超时")?;
    state
      .hub
      .call_bound(
        (server, conn),
        op,
        timeout,
        Some(progress.clone()),
        cancel,
      )
      .await
  } else {
    state
      .hub
      .call(server, op, timeout, Some(progress.clone()), cancel)
      .await
  }
}

pub(super) async fn project_down(
  state: &AppState,
  (server, service): (&str, &str),
  purge: bool,
  require_safe_delete: bool,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let op = AgentOp::ProjectDown {
    project: service.to_string(),
    purge,
  };
  let grace = project_grace(state, server, service).await?;
  let timeout = stop_rpc_timeout(PROJECT_DOWN_TIMEOUT, grace);
  let deploy = if grace.is_some_and(|n| n > 150) {
    Some(
      state
        .hub
        .deploy_v2_conn_id(server, "超过 150 秒的优雅停机超时")?,
    )
  } else {
    None
  };
  let safe_delete = if require_safe_delete {
    let id = state.hub.safe_delete_conn_id(server)?;
    if deploy.is_some_and(|conn| conn != id) {
      return Err(crate::hub::offline(server));
    }
    Some(id)
  } else {
    deploy
  };
  let conn = if purge {
    let id = state.hub.shared_volumes_conn_id(server)?;
    if safe_delete.is_some_and(|conn| conn != id) {
      return Err(crate::hub::offline(server));
    }
    Some(id)
  } else {
    safe_delete
  };
  let _: serde_json::Value = if let Some(conn) = conn {
    state
      .hub
      .call_bound((server, conn), op, timeout, Some(progress), cancel)
      .await?
  } else {
    state
      .hub
      .call(server, op, timeout, Some(progress), cancel)
      .await?
  };
  Ok(())
}

pub(super) async fn start(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    net,
    cancel,
    ..
  } = ctx;
  let Step::ServiceStart {
    service,
    instance_id,
    expect,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  check_step_instance(world, service, Some(instance_id))?;
  let server = service_server(snap, service)?;
  let (_, hash) = snapshot::service_resolved(
    world,
    net,
    service,
    &snap.render_values(world, service),
  )?;
  check_expect(Some(expect), &hash, &format!("服务 {service}"))?;
  crate::wait_for::run(state, world, service, &server, cancel)
    .await?;
  project_stop_start(state, &server, service, true, progress, cancel)
    .await?;
  let (service, instance_id) = (service.clone(), instance_id.clone());
  state
    .db
    .call(move |c| {
      db::mark_deployment_started(
        c,
        &service,
        &server,
        &instance_id,
        &hash,
      )
    })
    .await?;
  Ok(())
}

pub(super) async fn restart(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::ServiceRestart {
    service,
    container,
    scheduled,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  let server = if let Some(identity) = scheduled {
    crate::tasks::restart_schedule::ready(
      state, snap, service, identity, cancel,
    )
    .await?
  } else {
    service_server(snap, service)?
  };
  if container.is_some()
    && snap.pending.migrations.get(service).is_some_and(|m| {
      m.phase != crate::pending::MigratePhase::UpDone
        && m.payload.from == server
        && m.payload.source_stopped
    })
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!(
        "服务 {service} 正在迁移，源服务已停，不能单独重启子容器"
      ),
    ));
  }
  crate::wait_for::run(state, world, service, &server, cancel)
    .await?;
  crate::pending::source_changed(state, service).await?;
  service_restart(
    state,
    &server,
    service,
    container.as_deref(),
    scheduled.is_some(),
    progress,
    cancel,
  )
  .await?;
  if container.is_none()
    && snap.pending.migrations.get(service).is_some_and(|m| {
      m.phase != crate::pending::MigratePhase::UpDone
        && m.payload.from == server
        && m.payload.source_stopped
    })
  {
    crate::migrate::reset_after_restart(state, service).await?;
  }
  Ok(())
}

pub(super) async fn recover_project(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::ProjectRecover {
    server,
    project,
    service,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  if let Some(service) = service {
    crate::wait_for::run(state, world, service, server, cancel)
      .await?;
    crate::pending::source_changed(state, service).await?;
  }
  project_recover(
    state,
    server,
    project,
    service.as_deref(),
    progress,
    cancel,
  )
  .await?;
  if let Some(service) = service
    && snap.pending.migrations.get(service).is_some_and(|m| {
      m.phase != crate::pending::MigratePhase::UpDone
        && m.payload.from == *server
        && m.payload.source_stopped
    })
  {
    crate::migrate::reset_after_restart(state, service).await?;
  }
  Ok(())
}
