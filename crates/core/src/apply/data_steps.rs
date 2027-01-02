use super::*;

pub(super) async fn adopt_data(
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
  let Step::AdoptData {
    server,
    instance_id,
    job,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  check_step_instance(world, &job.service, instance_id.as_deref())?;
  crate::adopt_data::execute(
    state,
    server,
    job,
    world.services[&job.service].spec.stopped,
    progress,
    cancel,
  )
  .await?;
  Ok(())
}

pub(super) async fn volume_sync(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    net,
    cancel,
    ..
  } = ctx;
  let Step::VolumeSync {
    service,
    from,
    to,
    instance_id,
    shared_data,
    bwlimit_kbps,
    explicit_bwlimit,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  check_step_instance(world, service, instance_id.as_deref())?;
  let binds: Vec<_> = world.services[service]
    .spec
    .volumes
    .iter()
    .filter(|v| v.host_path.is_some())
    .cloned()
    .collect();
  if !binds.is_empty() {
    let conn = state.hub.host_bind_conn_id(to)?;
    let _: serde_json::Value = state
      .hub
      .call_bound(
        (to, conn),
        AgentOp::HostBindCheck { binds },
        Duration::from_secs(120),
        None,
        cancel,
      )
      .await?;
  }
  let shared = *shared_data
    || crate::shared_volumes::consumers_on(world, service, to)
      .next()
      .is_some();
  crate::wait_for::run(state, world, service, to, cancel).await?;
  crate::migrate::volume_sync(
    state,
    net,
    service,
    (from, to, shared),
    (*bwlimit_kbps, *explicit_bwlimit),
    !world.services[service].spec.stopped,
    progress,
    cancel,
  )
  .await?;
  Ok(())
}

pub(super) async fn task_move(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
  already_guarded: bool,
) -> Result<(), ApiError> {
  let StepContext {
    state, net, cancel, ..
  } = ctx;
  let Step::TaskMove {
    task,
    from,
    to,
    migrate_data,
    bwlimit_kbps,
    explicit_bwlimit,
    spec,
    expected_version,
    expected_created_at,
  } = step
  else {
    unreachable!()
  };
  crate::tasks::data_move::execute(
    state,
    net,
    (task, from, to),
    (*migrate_data, *bwlimit_kbps, *explicit_bwlimit),
    spec.as_ref(),
    (*expected_version, *expected_created_at),
    progress,
    cancel,
    already_guarded,
  )
  .await?;
  Ok(())
}

pub(super) async fn task_restore(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
  already_guarded: bool,
) -> Result<(), ApiError> {
  let StepContext { state, cancel, .. } = ctx;
  let Step::TaskRestore {
    task,
    server,
    target,
    snapshot,
    pre_snapshot,
    expected_version,
    expected_created_at,
  } = step
  else {
    unreachable!()
  };
  crate::tasks::data_backup::execute_restore(
    state,
    task,
    server,
    target,
    snapshot,
    *pre_snapshot,
    (*expected_version, *expected_created_at),
    progress,
    cancel,
    already_guarded,
  )
  .await?;
  Ok(())
}

pub(super) async fn restore(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext { state, cancel, .. } = ctx;
  let Step::Restore {
    service,
    snapshot,
    target,
  } = step
  else {
    unreachable!()
  };
  crate::pending::source_changed(state, service).await?;
  crate::backup::restore(
    state,
    service,
    snapshot,
    target.as_deref(),
    progress,
    cancel,
  )
  .await?;
  Ok(())
}

pub(super) async fn core_backup(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::CoreBackup {
    options,
    user_key,
    target,
    owner_secret,
  } = step
  else {
    unreachable!()
  };
  crate::backup_move::require_idle(snap, crate::core_backup::REPO)?;
  crate::core_backup::backup(
    state,
    run_id,
    user_key.as_ref(),
    (target.as_deref(), owner_secret.as_ref(), options),
    progress,
    cancel,
  )
  .await?;
  Ok(())
}
