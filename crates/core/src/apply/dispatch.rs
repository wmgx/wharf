use super::*;

#[cfg(test)]
pub(crate) async fn run_step(
  state: &AppState,
  run_id: &str,
  step: &Step,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  run_step_with_dns(
    state,
    run_id,
    step,
    progress,
    cancel,
    (Some(false), None, false),
  )
  .await
}

pub(super) async fn run_step_with_dns(
  state: &AppState,
  run_id: &str,
  step: &Step,
  progress: ProgressFn,
  cancel: &CancellationToken,
  (verify, manual_gateway, already_guarded): (
    Option<bool>,
    Option<&str>,
    bool,
  ),
) -> Result<(), ApiError> {
  let _gateway = match step {
    Step::GatewaySync { gateway, .. }
    | Step::GatewayDown { gateway, .. } => Some(tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      guard = state.locks.lock_key("gateway", gateway) => guard,
    }),
    _ => None,
  };
  let mut snap = snapshot::load(&state.db).await?;
  if matches!(step, Step::LinkUp { .. } | Step::GatewaySync { .. }) {
    let net = snap.net(&snap.world);
    snap.reach = tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      reach = crate::link::probe(state, &net, &snap.world) => reach,
    };
  }
  let world = &snap.world;
  let net = snap.net(world);
  if !matches!(
    step,
    Step::CrashStop { .. } | Step::ResumeProtected { .. }
  ) {
    for service in run_scope::step_services(step) {
      crate::crash_guard::require_idle(&snap, &service)?;
    }
  }
  let ctx = StepContext {
    state,
    run_id,
    snap: &snap,
    net: &net,
    cancel,
  };
  match step {
    Step::Cloud { operation } => {
      crate::cloud::execute(
        state, &snap, run_id, operation, progress, cancel,
      )
      .await?;
    }
    Step::Protected { operation } => {
      crate::protection::execute(
        state, &snap, run_id, operation, cancel,
      )
      .await?;
    }
    Step::CrashStop { service, evidence } => {
      crate::crash_guard::stop(
        state, &snap, run_id, service, evidence, progress, cancel,
      )
      .await?;
    }
    Step::ResumeProtected { service, instance } => {
      crate::crash_guard::resume(
        state, &snap, run_id, service, instance, progress, cancel,
      )
      .await?;
    }
    Step::RenameService { job } => {
      crate::planner::service_rename::execute(
        state, &snap, run_id, job, progress, cancel,
      )
      .await?;
    }
    Step::CloneData { job } => {
      crate::planner::service_clone::execute(
        state, &snap, run_id, job, progress, cancel,
      )
      .await?;
    }
    Step::EnsureDirs { server, dirs, .. } => {
      state
        .hub
        .call::<serde_json::Value>(
          server,
          AgentOp::EnsureDirs { dirs: dirs.clone() },
          SHORT_TIMEOUT,
          Some(progress),
          cancel,
        )
        .await?;
    }
    Step::AdoptData { .. } => {
      data_steps::adopt_data(ctx, step, &progress).await?
    }
    Step::VolumeSync { .. } => {
      data_steps::volume_sync(ctx, step, progress).await?
    }
    Step::TaskMove { .. } => {
      data_steps::task_move(ctx, step, progress, already_guarded)
        .await?
    }
    Step::BackupMove { .. } => {
      crate::backup_move::execute(
        state, &snap, run_id, step, &progress, cancel,
      )
      .await?;
    }
    Step::Backup { service, options } => {
      crate::backup_move::require_idle(&snap, service)?;
      crate::backup::backup_with_options(
        state, run_id, service, options, progress, cancel,
      )
      .await?;
    }
    Step::TaskBackup {
      task,
      options,
      scheduled,
    } => {
      crate::tasks::data_backup::backup_with_options(
        state, run_id, task, options, *scheduled, progress, cancel,
      )
      .await?;
    }
    Step::TaskRestore { .. } => {
      data_steps::task_restore(ctx, step, progress, already_guarded)
        .await?
    }
    Step::Restore { .. } => {
      data_steps::restore(ctx, step, progress).await?
    }
    Step::ServiceUp { .. } => {
      service::deploy(ctx, step, &progress).await?
    }
    Step::ServiceLimitsUpdate {
      server,
      instance_id,
      job,
    } => {
      check_step_instance(world, &job.project, Some(instance_id))?;
      service_limits_update(
        state, &snap, run_id, server, job, progress, cancel,
      )
      .await?;
    }
    Step::Rebuild { service, no_cache } => {
      service::rebuild(ctx, service, *no_cache, progress).await?
    }
    Step::AgentUpgrade { server } => {
      crate::agent_upgrade::upgrade(state, server, progress, cancel)
        .await?;
    }
    Step::AgentUpgrades { servers } => {
      crate::agent_upgrade::upgrade_each(
        state, servers, progress, cancel,
      )
      .await?;
    }
    Step::ServiceStart { .. } => {
      project::start(ctx, step, &progress).await?
    }
    Step::ServiceStop { service } => {
      let server = service_server(&snap, service)?;
      project_stop_start(
        state, &server, service, false, &progress, cancel,
      )
      .await?;
    }
    Step::ServiceRestart { .. } => {
      project::restart(ctx, step, &progress).await?
    }
    Step::ProjectRecover { .. } => {
      project::recover_project(ctx, step, &progress).await?
    }
    Step::CoreBackup { .. } => {
      data_steps::core_backup(ctx, step, progress).await?
    }
    Step::DockerProxy { server } => {
      host_steps::docker_proxy(ctx, server, progress).await?
    }
    Step::Baseline { server } => {
      host_steps::baseline(ctx, server, progress).await?
    }
    Step::Egress { server } => {
      crate::egress::apply(state, run_id, server, cancel).await?;
    }
    Step::Prune { .. } => {
      host_steps::prune(ctx, step, progress).await?
    }
    Step::EdgeDeploy { .. } => {
      edge_steps::deploy(ctx, step, &progress).await?
    }
    Step::EdgeSyncEnv { app } => {
      crate::edge::sync_env(state, &snap, app, &progress, cancel)
        .await?;
    }
    Step::EdgeSyncCrons { app } => {
      crate::edge::sync_crons(state, &snap, app, &progress, cancel)
        .await?;
    }
    Step::EdgeAttach {
      hostname,
      app,
      takeover,
    } => {
      crate::edge::attach_domain(
        state, &snap, hostname, app, *takeover, cancel,
      )
      .await?;
    }
    Step::EdgeDetach { domain } => {
      crate::edge::detach_domain(state, &snap, domain, cancel)
        .await?;
    }
    Step::EdgeAttachRoute { pattern, app } => {
      crate::edge::attach_route(state, &snap, pattern, app, cancel)
        .await?;
    }
    Step::EdgeDetachRoute { route } => {
      crate::edge::detach_route(state, &snap, route, cancel).await?;
    }
    Step::EdgeRollback { app, version } => {
      crate::edge::rollback(
        state, &snap, app, version, &progress, cancel,
      )
      .await?;
    }
    Step::EdgeSplit { .. } => {
      edge_steps::split(ctx, step, &progress).await?
    }
    Step::ServiceDown { .. } => {
      service_ops::down(ctx, step, progress).await?
    }
    Step::PubSvcRevoke {
      binding_id,
      purge_data,
      ..
    } => {
      crate::public_services::revoke_binding_step(
        state,
        &snap,
        binding_id,
        *purge_data,
        &progress,
        cancel,
      )
      .await?;
    }
    Step::CleanupData { .. } | Step::CleanupArchive { .. } => {
      return Err(ApiError::internal("清理只能由定时任务执行"));
    }
    Step::GatewaySync { .. } => {
      gateway_steps::sync(ctx, step, progress).await?
    }
    Step::LinkUp { .. } => {
      link_steps::up(ctx, step, progress).await?
    }
    Step::TailscaleUp {
      server,
      reuse_state,
    } => {
      link_steps::tailscale_up(ctx, server, *reuse_state, progress)
        .await?
    }
    Step::LinkDown { .. } => {
      link_steps::down(ctx, step, progress).await?
    }
    Step::GatewayDown { .. } => {
      gateway_steps::down(ctx, step, &progress).await?
    }
    Step::TunnelDelete { .. } => {
      gateway_steps::delete_tunnel(ctx, step).await?
    }
    Step::DnsUpsert { .. } => {
      dns::upsert(ctx, step, &progress, verify, manual_gateway)
        .await?
    }
    Step::DnsDelete { .. } => {
      dns::delete(ctx, step, &progress).await?
    }
    Step::DnsRecordUpsert { .. } => {
      dns::upsert_record(ctx, step, &progress).await?
    }
    Step::DnsRecordDelete { .. } => {
      dns::delete_record(ctx, step, &progress).await?
    }
  }
  Ok(())
}
