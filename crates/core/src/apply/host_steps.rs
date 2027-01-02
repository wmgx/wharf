use super::*;

pub(super) async fn docker_proxy(
  ctx: StepContext<'_>,
  server: &str,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let world = &snap.world;
  let settings = &world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?
    .settings;
  crate::docker_proxy::apply(
    state, server, settings, progress, cancel,
  )
  .await?;
  Ok(())
}

pub(super) async fn baseline(
  ctx: StepContext<'_>,
  server: &str,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let world = &snap.world;
  let baseline = &world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?
    .settings
    .baseline;
  crate::baseline::apply(state, server, baseline, progress, cancel)
    .await?;
  Ok(())
}

pub(super) async fn prune(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext { state, cancel, .. } = ctx;
  let Step::Prune {
    server,
    restore_days,
    scope,
    keep_days,
  } = step
  else {
    unreachable!()
  };
  crate::prune::prune(
    state,
    server,
    *restore_days,
    scope.unwrap_or_default(),
    *keep_days,
    progress,
    cancel,
  )
  .await?;
  Ok(())
}
