use super::*;

pub(super) async fn service_limits_update(
  state: &AppState,
  snap: &snapshot::Snapshot,
  run_id: &str,
  server: &str,
  expected: &wharf_api_types::agent::ProjectLimitsJob,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let service = &expected.project;
  let row = &snap.world.services[service];
  let stale = || {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("服务 {service} 的运行状态已变化"),
    )
    .with_hint("重新运行 wharf plan")
    .suggest("wharf plan")
  };
  if row.spec.server != server
    || row.spec.stopped
    || snapshot::service_runtime_server(snap, service) != Some(server)
    || snap.pending.migrations.contains_key(service)
  {
    return Err(stale());
  }
  let applied = snap
    .applied
    .get(service)
    .filter(|known| {
      known.hash == expected.before_hash
        || known.hash == expected.hash
    })
    .ok_or_else(stale)?;
  let net = snap.net(&snap.world);
  let (compose, hash) = snapshot::service_resolved(
    &snap.world,
    &net,
    service,
    &snap.render_values(&snap.world, service),
  )?;
  if hash != expected.hash {
    return Err(stale());
  }
  let conn = state.hub.live_limits_conn_id(server)?;
  let mut job = expected.clone();
  job.compose = compose;
  let _: serde_json::Value = state.hub.call_bound(
    (server, conn), AgentOp::ProjectUpdateLimits(job),
    Duration::from_secs(600), Some(progress), cancel,
  ).await.map_err(|error| {
    if error.code == ErrorCode::PlanStale { return stale(); }
    error.with_hint(format!("用 wharf run show {run_id} 查看，再用 wharf run retry {run_id} 重试已失败步骤"))
  })?;
  if applied.hash == hash {
    return Ok(());
  }
  let images = applied
    .image_ids
    .keys()
    .chain(
      applied
        .digests
        .keys()
        .filter(|image| !applied.image_ids.contains_key(*image)),
    )
    .map(|image| wharf_api_types::agent::ImageInfo {
      id: applied.image_ids.get(image).cloned().unwrap_or_default(),
      image: image.clone(),
      digest: applied
        .digests
        .get(image)
        .map(|digest| format!("{image}@{digest}")),
    })
    .collect();
  let template =
    snapshot::service_template(&snap.world, &net, service)?;
  record_deployment(
    state,
    Deployed {
      service,
      server,
      run_id,
      hash: &hash,
      template: &template,
      instance_id: &row.instance_id,
      spec: &row.spec,
      commit: applied.commit.as_deref(),
    },
    &ProjectUpResult {
      containers: vec![],
      images,
      warnings: vec![],
      retired: vec![],
    },
  )
  .await
}

pub(super) async fn service_down(
  state: &AppState,
  snap: &snapshot::Snapshot,
  (server, service): (&str, &str),
  (purge_data, instance_id, has_relative_mounts): (
    bool,
    Option<&str>,
    bool,
  ),
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let stale = |message| {
    ApiError::new(ErrorCode::PlanStale, message)
      .with_hint("运行 wharf plan 查看当前状态")
      .suggest("wharf plan")
  };
  if let Some(row) = snap.world.services.get(service) {
    if instance_id.is_some_and(|expected| row.instance_id != expected)
    {
      return Err(stale(format!(
        "服务 {service} 已被重建为新实例，拒绝执行旧删除步骤"
      )));
    }
    if row.spec.server == server {
      return Err(stale(format!(
        "服务 {service} 当前配置仍在 {server} 上，拒绝删除"
      )));
    }
  } else if let Some(expected) = instance_id
    && !snap.pending.service_deletes.iter().any(|p| {
      p.service == service
        && p.server == server
        && p.instance_id == expected
        && p.purge_data == purge_data
    })
  {
    return Err(stale(format!(
      "服务 {service} 在 {server} 上的删除已完成或取消"
    )));
  }
  project_down(
    state,
    (server, service),
    purge_data,
    has_relative_mounts,
    progress,
    cancel,
  )
  .await?;
  let alert_changes = if snap.world.services.contains_key(service) {
    crate::rules::lifecycle::Changes::default()
  } else {
    crate::rules::ensure_loaded(state).await;
    crate::rules::lifecycle::Changes::deleted_service(service)
  };
  let (service, server, instance_id) = (
    service.to_string(),
    server.to_string(),
    instance_id.map(str::to_string),
  );
  let removed_firing = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      crate::pending::clear_delete(
        &tx,
        &service,
        &server,
        instance_id.as_deref(),
      )?;
      if crate::pending::load(&tx)?
        .migrations
        .get(&service)
        .is_some_and(|m| {
          m.phase == crate::pending::MigratePhase::UpDone
            && m.payload.from == server
        })
      {
        crate::pending::clear(&tx, "migrate", &service)?;
      }
      alert_changes.clear_storage(&tx)?;
      tx.commit().map_err(sql_err)?;
      Ok(alert_changes.clear_after_commit())
    })
    .await?;
  if removed_firing {
    crate::rules::schedule_unsuppress(state, now_ms()).await;
  }
  Ok(())
}

pub(super) async fn down(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::ServiceDown {
    server,
    service,
    purge_data,
    instance_id,
    has_relative_mounts,
  } = step
  else {
    unreachable!()
  };
  service_down(
    state,
    snap,
    (server, service),
    (*purge_data, instance_id.as_deref(), *has_relative_mounts),
    progress,
    cancel,
  )
  .await?;
  Ok(())
}
