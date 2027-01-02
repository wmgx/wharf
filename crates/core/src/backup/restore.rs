use super::*;

pub async fn restore(
  state: &AppState,
  service: &str,
  snapshot_id: &str,
  target: Option<&str>,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let target = restore_target(state, &snap, service, target).await?;
  let w = location(&snap, service, target);
  crate::wait_for::run(
    state,
    &snap.world,
    service,
    &w.server,
    cancel,
  )
  .await?;
  check_location(
    state,
    &snap,
    &w,
    service,
    crate::link::ProbeMode::Persist,
  )
  .await?;
  let creds = ensure_service_creds(state, service).await?;
  ensure_server(state, &snap, &w, Some(service), &progress, cancel)
    .await?;
  ensure_repo_has_service_key(
    state,
    &snap,
    (&w.target, service),
    &creds.key,
    cancel,
  )
  .await?;
  let (_, conn) = preflight(
    state,
    &snap,
    &w,
    service,
    &creds,
    ResticPreflightMode::Restore {
      snapshot: snapshot_id.to_string(),
    },
    &progress,
    cancel,
  )
  .await?;
  let stopped = stop(state, &w, service, &progress, cancel).await?;
  let restored = call_source::<serde_json::Value>(
    state,
    (&w.server, conn),
    limit_job(
      job(
        &snap,
        &w.server,
        service,
        rest_repo(
          &w.target_ip,
          REST_SERVER_PORT,
          service,
          &creds.http,
        ),
        &creds.key,
        ResticAction::Restore {
          snapshot: snapshot_id.to_string(),
        },
      ),
      state,
      &snap,
      (&w.server, &w.target),
      &progress,
    ),
    RESTIC_TIMEOUT,
    &progress,
    cancel,
  )
  .await;
  let started = start(
    state,
    &w,
    service,
    stopped,
    !snap.world.services[service].spec.stopped,
    &progress,
  )
  .await;
  combine_restart(restored.map(|_| ()), started, service, &progress)
}

pub async fn restore_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  peer: Option<
    axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
  >,
  headers: axum::http::HeaderMap,
  Json(req): Json<RestoreRequest>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Confirm)?;
  if req.skip_snapshot {
    auth.require(Perm::Admin)?;
  }
  let address = format!("service/{name}");
  if req.confirm != address {
    return Err(
      ApiError::new(
        ErrorCode::ConfirmRequired,
        format!("恢复会覆盖 {name} 现在的数据，需要确认 {address}"),
      )
      .with_hint("原来的数据会改名保留在 /srv/.wharf-restore/ 下")
      .suggest(format!(
        "wharf data backup restore {name} --snapshot {} --confirm {address}",
        req.snapshot
      ))
      .into(),
    );
  }
  crate::token_scope::require_service(&auth, &name)?;
  let guard = s.locks.acquire(
    crate::locks::LockSpec::apply([name.clone()]),
    "恢复服务数据",
  )?;
  let snap = snapshot::load(&s.db).await?;
  let target =
    restore_target(&s, &snap, &name, req.target.as_deref()).await?;
  guard.reserve_backup_target(target.clone())?;
  let skip = req
    .skip_snapshot
    .then(|| crate::db_snapshot::api_actor(&auth, peer, &headers));
  crate::db_snapshot::before(
    &s,
    crate::db_snapshot::Trigger::Restore,
    format!("恢复 {address}"),
    None,
    skip.as_ref(),
  )
  .await?;
  Ok(Json(
    apply::start_task_locked(
      s.clone(),
      format!("恢复 {name} 到快照 {}", req.snapshot),
      Step::Restore {
        service: name,
        snapshot: req.snapshot,
        target: Some(target),
      },
      Some(crate::apply::format_actor(&auth)),
      guard,
    )
    .await?,
  ))
}
