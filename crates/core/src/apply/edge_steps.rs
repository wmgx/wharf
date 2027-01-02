use super::*;

pub(super) async fn deploy(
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
  let Step::EdgeDeploy {
    app,
    commit,
    branch,
    upload_only,
    source,
    message,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  let preview_or_upload = branch.is_some() || *upload_only;
  let key = crate::edge_plan::deployed_key(app);
  let spec = &world
    .edge_apps
    .get(app)
    .ok_or_else(|| crate::edge::edge_not_found(app))?
    .spec;
  let effective_src = source.as_ref().or(spec.source.as_ref());
  if effective_src
    .and_then(|src| src.git.as_ref())
    .is_some_and(|git| git.user.is_some())
  {
    let server = crate::edge::builder(state, snap, spec)?;
    state.hub.require_build_v2(&server)?;
  }
  let fingerprint = crate::edge_plan::fingerprint(app, spec);
  if !preview_or_upload {
    let k = key.clone();
    state
      .db
      .call(move |c| {
        db::set_setting(c, &k, Some(crate::edge_plan::DEPLOYING))
      })
      .await?;
  }
  crate::edge::deploy(
    state,
    snap,
    app,
    crate::edge::DeployOptions {
      commit: commit.clone(),
      branch: branch.clone(),
      upload_only: *upload_only,
      source: source.clone(),
      message: message.clone(),
    },
    progress,
    cancel,
  )
  .await?;
  if !preview_or_upload {
    state
      .db
      .call(move |c| db::set_setting(c, &key, Some(&fingerprint)))
      .await?;
  }
  Ok(())
}

pub(super) async fn split(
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
  let Step::EdgeSplit {
    app,
    versions,
    message,
  } = step
  else {
    unreachable!()
  };
  let targets: Vec<wharf_providers::EdgeSplitTarget> = versions
    .iter()
    .map(|v| wharf_providers::EdgeSplitTarget {
      version_id: v.version_id.clone(),
      percentage: v.percentage,
    })
    .collect();
  crate::edge::split(
    state,
    snap,
    app,
    &targets,
    message.as_deref(),
    progress,
    cancel,
  )
  .await?;
  Ok(())
}
