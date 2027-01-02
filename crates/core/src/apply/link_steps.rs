use super::*;

pub(super) async fn up(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    net,
    cancel,
  } = ctx;
  let Step::LinkUp {
    server,
    project,
    hot_reload,
    admin_port,
    ..
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  if *hot_reload && !state.hub.supports_frpc_reload(server) {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务器 {server} 当前不支持 frpc 热重载"),
      )
      .suggest("wharf plan"),
    );
  }
  let p = crate::link::projects(world, net)?
    .into_iter()
    .find(|p| &p.server == server && &p.project == project)
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("{server} 上已经不需要 {project}"),
      )
      .suggest("wharf plan")
    })?;
  let client = project != crate::link::SERVER_PROJECT;
  if !client {
    crate::link_cert::require_gateway_agent(
      &state.hub, server, &p.gateway,
    )?;
  }
  let gateway = p.gateway;
  let run_id = run_id.to_string();
  let (token, ca) = state
    .db
    .call_credentials({
      let gateway = gateway.clone();
      move |c, key| {
        let now = db::now_ms();
        record_retry_changes(c, key, &run_id, |tx| {
          let token = db::ensure_scoped_secret(
            tx,
            key,
            crate::link::TOKEN_PREFIX,
            &gateway,
            now,
          )?;
          let ca = if client {
            Some(crate::link_cert::ensure_ca(tx, key, now)?.cert)
          } else {
            None
          };
          Ok((token, ca))
        })
      }
    })
    .await?;
  let mut secrets = snap.secrets.clone();
  secrets
    .insert(format!("{}{gateway}", crate::link::TOKEN_PREFIX), token);
  if let Some(ca) = ca {
    secrets.insert(crate::link::CA_CERT_SECRET.into(), ca);
  }
  let p = crate::link::projects_for_servers(
    world,
    net,
    &secrets,
    &admin_port
      .map(|port| ((server.as_str(), project.as_str()), port))
      .into_iter()
      .collect(),
    |p| *hot_reload && &p.server == server && &p.project == project,
  )?
  .into_iter()
  .find(|p| &p.server == server && &p.project == project)
  .ok_or_else(|| ApiError::internal("反向隧道配置丢失"))?;
  let up = ProjectUp {
    image_pull_mode: None,
    local_images: Default::default(),
    project: project.clone(),
    compose: p.compose,
    hash: p.hash,
    pull: snap.pull_policy(&world.servers[server])?,
    pull_missing_only: false,
    retire: None,
    rollback: true,
    pins: Default::default(),
    expected_images: Default::default(),
    no_start: false,
    trial: None,
    start_timeout_secs: None,
    readiness: None,
    init: None,
    networks: Default::default(),
    project_env: None,
    host_binds: Vec::new(),
    volume_owners: Default::default(),
    project_files: Vec::new(),
    workload_egress: false,
    refresh_files_from: None,
  };
  let op = match p.reload {
    Some(r) => {
      AgentOp::LinkApply(wharf_api_types::agent::LinkApply {
        up,
        config: r.config,
        config_hash: r.config_hash,
        extra_files: r.extra_files,
        image: render::FRPC_IMAGE.into(),
      })
    }
    None => AgentOp::ProjectUp(up),
  };
  let result: ProjectUpResult = state
    .hub
    .call(server, op, GATEWAY_TIMEOUT, Some(progress), cancel)
    .await?;
  ensure_running(
    &result,
    &format!("反向隧道 {project}"),
    &format!(
      "在 {server} 上 docker logs {project}-{}-1",
      if project == crate::link::SERVER_PROJECT {
        "frps"
      } else {
        "frpc"
      }
    ),
    &[],
  )?;
  Ok(())
}

pub(super) async fn tailscale_up(
  ctx: StepContext<'_>,
  server: &str,
  reuse_state: bool,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let world = &snap.world;
  let (compose, hash) = crate::tailscale::deploy_compose(
    state,
    snap,
    server,
    reuse_state,
  )
  .await?;
  let result: ProjectUpResult = state
    .hub
    .call(
      server,
      AgentOp::ProjectUp(ProjectUp {
        image_pull_mode: None,
        local_images: Default::default(),
        project: crate::tailscale::PROJECT.to_string(),
        compose,
        hash,
        pull: snap.pull_policy(&world.servers[server])?,
        pull_missing_only: false,
        retire: None,
        rollback: false,
        pins: Default::default(),
        expected_images: Default::default(),
        no_start: false,
        trial: None,
        start_timeout_secs: None,
        readiness: None,
        init: None,
        networks: Default::default(),
        project_env: None,
        host_binds: Vec::new(),
        volume_owners: Default::default(),
        project_files: Vec::new(),
        workload_egress: false,
        refresh_files_from: None,
      }),
      GATEWAY_TIMEOUT,
      Some(progress),
      cancel,
    )
    .await?;
  ensure_running(
    &result,
    "Tailscale",
    &format!(
      "在 {server} 上 docker logs {}-tailscale-1",
      crate::tailscale::PROJECT
    ),
    &[],
  )?;
  Ok(())
}

pub(super) async fn down(
  ctx: StepContext<'_>,
  step: &Step,
  progress: ProgressFn,
) -> Result<(), ApiError> {
  let StepContext { state, cancel, .. } = ctx;
  let Step::LinkDown { server, project } = step else {
    unreachable!()
  };
  state
    .hub
    .call::<serde_json::Value>(
      server,
      AgentOp::ProjectDown {
        project: project.clone(),
        purge: false,
      },
      SHORT_TIMEOUT,
      Some(progress),
      cancel,
    )
    .await?;
  Ok(())
}
