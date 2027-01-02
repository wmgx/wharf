use super::*;

pub(super) async fn gateway_down(
  state: &AppState,
  snap: &snapshot::Snapshot,
  run_id: &str,
  (server, gateway, keep_tunnel): (&str, &str, bool),
  progress: &ProgressFn,
  cancel: &CancellationToken,
  destroy: impl std::future::Future<Output = Result<(), ApiError>> + Send,
) -> Result<(), ApiError> {
  let world = &snap.world;
  let current_server =
    world.gateways.get(gateway).map(|g| g.spec.server.as_str());
  let keep_tunnel = keep_tunnel || current_server.is_some();
  let key = format!("{gateway}@{server}");
  let mut deferred = false;
  if current_server != Some(server) {
    let down = if state.hub.is_online(server) {
      state
        .hub
        .call::<serde_json::Value>(
          server,
          AgentOp::ProjectDown {
            project: gateway_project(gateway),
            purge: false,
          },
          SHORT_TIMEOUT,
          Some(progress.clone()),
          cancel,
        )
        .await
        .map(|_| ())
    } else {
      Err(ApiError::new(
        ErrorCode::AgentOffline,
        format!("服务器 {server} 不在线，无法停止旧网关容器"),
      ))
    };
    if let Err(e) = down {
      if e.code == ErrorCode::AgentOffline
        && !keep_tunnel
        && snap.tunnels.contains_key(gateway)
      {
        progress(format!("服务器 {server} 离线，继续删除远端隧道"));
        deferred = world.servers.contains_key(server);
      } else if e.code != ErrorCode::AgentOffline
        || world.servers.contains_key(server)
      {
        return Err(e.with_hint(
          "机器恢复在线后重新运行 wharf plan --apply 清理旧网关",
        ));
      }
    }
    if !keep_tunnel {
      destroy.await?;
    }
  }
  let payload = crate::pending::GatewayDownPayload {
    gateway: gateway.into(),
    server: server.into(),
    keep_tunnel: true,
  };
  let run_id = run_id.to_string();
  state
    .db
    .call(move |c| {
      if deferred {
        crate::pending::put_gateway_down(c, (&run_id, ""), &payload)
      } else {
        crate::pending::clear(c, "gateway_down", &key)
      }
    })
    .await?;
  Ok(())
}

pub(super) async fn sync(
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
  let Step::GatewaySync {
    gateway,
    expect,
    stale_acme_domains,
    ..
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  let gw = world.gateways.get(gateway).ok_or_else(|| {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("网关 {gateway} 已不存在"),
    )
  })?;
  if gw.spec.kind == GatewayKind::CloudflareTunnel {
    return crate::tunnel::sync(
      state, snap, gateway, progress, cancel,
    )
    .await;
  }
  let server = &gw.spec.server;
  let r = snapshot::gateway_render(world, net, gateway)?;
  // 旧计划保存的是完整指纹。
  if let Some(expected) = expect
    && *expected != r.fingerprint()
  {
    check_expect(
      Some(expected),
      &r.plan_fingerprint(world, net, gateway)?,
      &format!("网关 {gateway}"),
    )?;
  }
  if !state.hub.supports_safe_rollback(server) {
    let observed = match state
      .hub
      .call::<Vec<wharf_api_types::agent::ProjectState>>(
        server,
        AgentOp::ProjectStatus {
          projects: vec![gateway_project(gateway)],
          include_links: false,
        },
        SHORT_TIMEOUT,
        None,
        cancel,
      )
      .await
    {
      Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
      result => result.ok(),
    };
    if observed.as_deref().and_then(|p| p.first()).is_none_or(|p| {
      p.hash.as_deref() != Some(r.compose_hash.as_str())
        || !p.all_running()
    }) {
      progress(safe_rollback_warning(server));
    }
  }
  let r = gateway::caddyfile_for_apply(
    state, run_id, world, net, gateway, r,
  )
  .await?;
  let result: ProjectUpResult = state
    .hub
    .call(
      server,
      AgentOp::GatewayApply(GatewayApply {
        up: ProjectUp {
          image_pull_mode: None,
          local_images: Default::default(),
          project: gateway_project(gateway),
          compose: r.compose,
          hash: r.compose_hash,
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
        },
        caddyfile: r.config,
        caddyfile_hash: r.config_hash,
        extra_files: r.extra_files,
        image: render::gateway_image(&gw.spec),
      }),
      GATEWAY_TIMEOUT,
      Some(progress),
      cancel,
    )
    .await?;
  let needs_acme_dns = r.needs_acme_dns;
  ensure_running(
    &result,
    &format!("网关 {gateway}"),
    &format!("wharf gateway logs {gateway}"),
    &[],
  )?;
  if !stale_acme_domains.is_empty() {
    crate::acme_dns::cleanup_txt(snap, gateway, stale_acme_domains)
      .await;
  }
  if !needs_acme_dns {
    let secret = crate::acme_dns::secret_name(gateway);
    let _ = state
      .db
      .call(move |c| {
        c.execute(
          "DELETE FROM secrets WHERE name = ?1",
          params![secret],
        )
        .map(|_| ())
        .map_err(sql_err)
      })
      .await;
  }
  Ok(())
}

pub(super) async fn down(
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
  let Step::GatewayDown {
    server,
    gateway,
    keep_tunnel,
    acme_domains,
  } = step
  else {
    unreachable!()
  };
  gateway_down(
    state,
    snap,
    run_id,
    (server, gateway, *keep_tunnel),
    progress,
    cancel,
    crate::tunnel::destroy(state, snap, gateway, progress, cancel),
  )
  .await?;
  if !keep_tunnel && !acme_domains.is_empty() {
    crate::acme_dns::cleanup_txt(snap, gateway, acme_domains).await;
  }
  Ok(())
}

pub(super) async fn delete_tunnel(
  ctx: StepContext<'_>,
  step: &Step,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::TunnelDelete {
    gateway,
    account,
    scope,
    tunnel_id,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  if snap.tunnels.values().any(|t| {
    t.account == *account
      && t.scope == *scope
      && t.tunnel_id == *tunnel_id
  }) {
    return Err(ApiError::new(
      ErrorCode::PlanStale,
      "旧隧道仍在使用，先重新规划",
    ));
  }
  if world
    .gateways
    .get(gateway)
    .is_some_and(|g| g.spec.kind == GatewayKind::CloudflareTunnel)
    && snap
      .tunnels
      .get(gateway)
      .is_none_or(|t| t.config_hash.is_empty())
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "新隧道尚未就绪，暂缓删除旧隧道",
      )
      .suggest("wharf plan"),
    );
  }
  if snap.gateway_has_external_dns(world, gateway) {
    return Err(ApiError::new(
      ErrorCode::PlanStale,
      format!("入口 {gateway} 仍有外部 DNS，暂缓删除旧隧道"),
    ));
  }
  crate::tunnel::destroy_ref(snap, account, scope, tunnel_id, cancel)
    .await?;
  let key = format!("{account}:{tunnel_id}");
  state
    .db
    .call(move |c| crate::pending::clear(c, "tunnel_delete", &key))
    .await?;
  Ok(())
}
