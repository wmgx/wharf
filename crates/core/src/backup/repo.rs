use super::*;

pub(crate) fn random_hex() -> String {
  let mut bytes = [0u8; 24];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  hex::encode(bytes)
}

pub(crate) async fn ensure_service_creds(
  state: &AppState,
  service: &str,
) -> Result<ServiceCreds, ApiError> {
  let (http, _) = service_http_pair(state, service).await?;
  let service = service.to_string();
  let key = state
    .db
    .call_credentials(move |c, master| {
      db::ensure_scoped_secret(
        c,
        master,
        KEY_PREFIX,
        &service,
        now_ms(),
      )
    })
    .await?;
  Ok(ServiceCreds { key, http })
}

pub(super) async fn service_http_pair(
  state: &AppState,
  service: &str,
) -> Result<(String, String), ApiError> {
  ensure_http_pair(
    state,
    db::scoped_secret_name(HTTP_PREFIX, service)?,
    db::scoped_secret_name(HTTP_HASH_PREFIX, service)?,
  )
  .await
}

pub(crate) async fn ensure_http_pair(
  state: &AppState,
  http_name: String,
  hash_name: String,
) -> Result<(String, String), ApiError> {
  loop {
    let (http, hash) = {
      let (http_name, hash_name) =
        (http_name.clone(), hash_name.clone());
      state
        .db
        .call_credentials(move |c, key| {
          Ok((key.secret(c, &http_name)?, key.secret(c, &hash_name)?))
        })
        .await?
    };
    if let (Some(http), Some(hash)) = (&http, hash) {
      return Ok((http.clone(), hash));
    }
    let candidate = http.clone().unwrap_or_else(random_hex);
    let hash = {
      let candidate = candidate.clone();
      tokio::task::spawn_blocking(move || {
        bcrypt::hash(candidate, bcrypt::DEFAULT_COST)
      })
      .await
      .map_err(|_| ApiError::internal("计算哈希失败"))?
      .map_err(|e| ApiError::internal(format!("计算哈希失败：{e}")))?
    };
    let (http_name, hash_name) =
      (http_name.clone(), hash_name.clone());
    let pair = state
      .db
      .call_credentials(move |c, key| {
        let tx = c.transaction().map_err(sql_err)?;
        if key.secret(&tx, &http_name)? != http {
          return Ok(None);
        }
        if http.is_some()
          && let Some(existing) = key.secret(&tx, &hash_name)?
        {
          return Ok(Some((candidate, existing)));
        }
        let now = now_ms();
        key.put_secret(&tx, &http_name, &candidate, now, false)?;
        key.put_secret(&tx, &hash_name, &hash, now, true)?;
        tx.commit().map_err(sql_err)?;
        Ok(Some((candidate, hash)))
      })
      .await?;
    if let Some(pair) = pair {
      return Ok(pair);
    }
  }
}

pub(crate) fn service_target(
  snap: &Snap,
  service: &str,
) -> Result<String, ApiError> {
  let row = snap
    .world
    .services
    .get(service)
    .ok_or_else(|| service_not_found(service))?;
  row
    .spec
    .backup
    .as_ref()
    .map(|b| b.to.clone())
    .ok_or_else(|| {
      ApiError::invalid(format!("服务 {service} 没有开启备份"))
        .suggest(format!(
          "wharf data backup enable {service} --to <server>"
        ))
    })
}

pub(super) async fn resolve_target(
  state: &AppState,
  snap: &Snap,
  service: &str,
  explicit: Option<&str>,
) -> Result<Option<String>, ApiError> {
  let row = snap
    .world
    .services
    .get(service)
    .ok_or_else(|| service_not_found(service))?;
  if let Some(target) = explicit {
    if !snap.world.servers.contains_key(target) {
      return Err(crate::world::server_not_found(target));
    }
    return Ok(Some(target.to_string()));
  }
  if let Some(b) = &row.spec.backup {
    return Ok(Some(b.to.clone()));
  }
  let service = service.to_string();
  state.db.call(move |c| {
    c.query_row(
      "SELECT target FROM backups WHERE service = ?1 ORDER BY ok DESC, id DESC LIMIT 1",
      [service], |r| r.get(0),
    ).optional().map_err(sql_err)
  }).await
}

pub(crate) async fn restore_target(
  state: &AppState,
  snap: &Snap,
  service: &str,
  target: Option<&str>,
) -> Result<String, ApiError> {
  resolve_target(state, snap, service, target)
    .await?
    .ok_or_else(|| missing_target(service))
}

pub(super) fn missing_target(service: &str) -> ApiError {
  ApiError::invalid(format!(
    "服务 {service} 没有开启备份，也没有历史备份记录"
  ))
  .with_hint("若快照在其他备份服务器上，可传 --from <server> 指定")
}

pub(super) fn location(
  snap: &Snap,
  service: &str,
  target: String,
) -> Where {
  let server = snapshot::service_runtime_server(snap, service)
    .unwrap_or(&snap.world.services[service].spec.server)
    .to_string();
  let target_ip = snap
    .net(&snap.world)
    .private
    .get(&target)
    .map(|a| a.ip.clone())
    .unwrap_or_default();
  Where {
    server,
    target,
    target_ip,
  }
}

pub(super) async fn check_location(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  service: &str,
  mode: crate::link::ProbeMode,
) -> Result<(), ApiError> {
  if !snap.world.servers.contains_key(&w.target) {
    return Err(crate::world::server_not_found(&w.target));
  }
  if w.server == w.target {
    return Err(ApiError::invalid(format!(
      "服务 {service} 现在就在备份服务器 {} 上，换一台备份服务器",
      w.target
    )));
  }
  if w.target_ip.is_empty() {
    return Err(
      ApiError::invalid(format!(
        "备份服务器 {} 没有内网地址",
        w.target
      ))
      .suggest(format!(
        "wharf server set {} --private-ip <ip>",
        w.target
      )),
    );
  }
  require_safe_backup(state, &w.server)?;
  require_safe_backup(state, &w.target)?;
  crate::link::require_reach(
    state,
    &snap.net(&snap.world),
    &w.server,
    &w.target,
    "连接备份服务器",
    mode,
  )
  .await
}

pub(crate) fn job(
  snap: &Snap,
  server: &str,
  service: &str,
  repo: ResticRepo,
  key: &str,
  action: ResticAction,
) -> AgentOp {
  AgentOp::Restic(ResticJob {
    service: service.to_string(),
    repo,
    password: OneTimeSecret(key.to_string()),
    action,
    pull: snap
      .world
      .servers
      .get(server)
      .and_then(|row| match snap.pull_policy(row) {
        Ok(policy) => Some(policy),
        Err(e) => {
          tracing::warn!("解析服务器 {server} 镜像源配置失败：{e}");
          None
        }
      })
      .unwrap_or(wharf_api_types::agent::PullPolicy {
        mirrors: Default::default(),
        mirrors_only: false,
        attempt_timeout_secs: snapshot::PULL_ATTEMPT_SECS,
        git_proxy: None,
        github_mirror: None,
        registry_proxy: None,
        creds: Default::default(),
      }),
    core_marker: None,
    bwlimit_kbps: None,
    target: wharf_api_types::agent::ResticTarget::Service,
  })
}

pub(crate) fn limit_job(
  mut op: AgentOp,
  state: &AppState,
  snap: &Snap,
  (server, target): (&str, &str),
  progress: &ProgressFn,
) -> AgentOp {
  if let AgentOp::Restic(job) = &mut op
    && matches!(
      &job.action,
      ResticAction::Backup { .. } | ResticAction::Restore { .. }
    )
    && let Some(limit) = [server, target]
      .into_iter()
      .filter_map(|name| {
        snap
          .world
          .servers
          .get(name)
          .and_then(|row| row.settings.bg_bwlimit_kbps())
      })
      .min()
  {
    if state.hub.supports_migrate_v2(server) {
      job.bwlimit_kbps = Some(limit);
    } else {
      progress(format!(
        "服务器 {server} 的 agent 版本旧，跳过备份或恢复限速；先 wharf ops upgrade"
      ));
    }
  }
  op
}

pub(crate) fn rest_repo(
  target_ip: &str,
  port: u16,
  user: &str,
  http: &str,
) -> ResticRepo {
  ResticRepo::Rest {
    host: target_ip.into(),
    port,
    user: user.into(),
    password: OneTimeSecret(http.into()),
  }
}

pub(crate) fn require_isolation(
  state: &AppState,
  server: &str,
) -> Result<(), ApiError> {
  if !state.hub.is_online(server) {
    return Err(crate::hub::offline(server));
  }
  if !state.hub.supports_backup_isolation(server) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!("服务器 {server} 的 agent 版本旧，请先升级 agent 再执行隔离备份"),
    ).with_hint(format!("运行 wharf server upgrade {server}")));
  }
  Ok(())
}

pub(crate) fn old_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 版本旧，无法安全备份或恢复"),
  )
  .with_hint("运行 wharf ops upgrade 升级 agent")
}

pub(crate) fn require_safe_backup(
  state: &AppState,
  server: &str,
) -> Result<(), ApiError> {
  if !state.hub.is_online(server) {
    return Err(crate::hub::offline(server));
  }
  if !state.hub.supports_safe_backup(server) {
    return Err(old_agent(server));
  }
  Ok(())
}

#[cfg(test)]
pub(super) async fn target_htpasswd(
  state: &AppState,
  snap: &Snap,
  target: &str,
  extra_service: Option<&str>,
) -> Result<String, ApiError> {
  target_htpasswd_for(state, snap, target, extra_service, None).await
}

async fn target_htpasswd_for(
  state: &AppState,
  snap: &Snap,
  target: &str,
  extra_service: Option<&str>,
  extra_task: Option<&str>,
) -> Result<String, ApiError> {
  let mut htpasswd = String::new();
  for (service, row) in &snap.world.services {
    if extra_service == Some(service.as_str())
      || row
        .spec
        .backup
        .as_ref()
        .is_some_and(|backup| backup.to == target)
    {
      let (_, hash) = service_http_pair(state, service).await?;
      htpasswd.push_str(&format!("{service}:{hash}\n"));
    }
  }
  let mut task_names: BTreeSet<String> = state
    .db
    .call(|c| {
      crate::tasks::data_backup::load_script_backup_tasks_in(c)
    })
    .await?
    .into_iter()
    .filter(|(_, _, backup)| backup.to == target)
    .map(|(name, _, _)| name)
    .collect();
  if let Some(task) = extra_task {
    task_names.insert(task.to_string());
  }
  for task in task_names {
    let (_, hash) =
      crate::tasks::data_backup::task_http_pair(state, &task).await?;
    let user = crate::tasks::data_backup::repo_name(&task);
    htpasswd.push_str(&format!("{user}:{hash}\n"));
  }
  Ok(htpasswd)
}

pub(crate) async fn ensure_server(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  extra_service: Option<&str>,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  ensure_server_for(
    state,
    snap,
    w,
    extra_service,
    None,
    progress,
    cancel,
  )
  .await
}

pub(crate) async fn ensure_server_for(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  extra_service: Option<&str>,
  extra_task: Option<&str>,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  require_isolation(state, &w.target)?;
  let htpasswd = target_htpasswd_for(
    state,
    snap,
    &w.target,
    extra_service,
    extra_task,
  )
  .await?;
  let compose =
    render::backup_server_compose(&w.target_ip, &htpasswd);
  deploy_server(
    state,
    snap,
    w,
    (BACKUP_PROJECT, compose),
    progress,
    cancel,
  )
  .await
}

/// 备份服务器上的 rest-server 配置没变且在运行时什么也不做。
pub(crate) async fn deploy_server(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  (project, compose): (&str, String),
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let hash = render::hash(&compose);
  let states: Vec<wharf_api_types::agent::ProjectState> = state
    .hub
    .call(
      &w.target,
      AgentOp::ProjectStatus {
        projects: vec![project.into()],
        include_links: false,
      },
      LIST_TIMEOUT,
      None,
      cancel,
    )
    .await?;
  if states.iter().any(|s| {
    s.project == project
      && s.hash.as_deref() == Some(hash.as_str())
      && s.all_running()
  }) {
    return Ok(());
  }
  progress(format!("在 {} 上部署备份服务（rest-server）", w.target));
  let result: ProjectUpResult = state
    .hub
    .call(
      &w.target,
      AgentOp::ProjectUp(ProjectUp {
        image_pull_mode: None,
        local_images: Default::default(),
        project: project.to_string(),
        compose,
        hash,
        pull: snap.pull_policy(&snap.world.servers[&w.target])?,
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
      SERVER_TIMEOUT,
      Some(progress.clone()),
      cancel,
    )
    .await?;
  if result.containers.is_empty()
    || result.containers.iter().any(|c| c.state != "running")
  {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("{} 上的备份服务没有运行起来", w.target),
    ));
  }
  // rest-server 刚起来时端口可能还没开始监听。
  tokio::select! {
    () = cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
    () = tokio::time::sleep(Duration::from_secs(2)) => Ok(()),
  }
}

pub(crate) async fn repository_secrets(
  state: &AppState,
  service: &str,
) -> Result<(Option<String>, Option<String>), ApiError> {
  let name = db::scoped_secret_name(KEY_PREFIX, service)?;
  state
    .db
    .call_credentials(move |c, key| {
      Ok((key.secret(c, &name)?, key.secret(c, LEGACY_KEY_SECRET)?))
    })
    .await
}

pub(crate) fn restic_call_timeout(action: &ResticAction) -> Duration {
  use wharf_api_types::backup::{
    RESTIC_DUMP_TIMEOUT, RESTIC_INDEX_TIMEOUT,
  };
  let browse_budget = match action {
    ResticAction::ExtractPrepare { .. } => {
      RESTIC_INDEX_TIMEOUT + RESTIC_DUMP_TIMEOUT
    }
    ResticAction::DiffSnapshots { .. } => RESTIC_INDEX_TIMEOUT * 3,
    ResticAction::Ls { .. } | ResticAction::DiffLocal { .. } => {
      RESTIC_INDEX_TIMEOUT
    }
    ResticAction::Check
    | ResticAction::Prune
    | ResticAction::PruneV2 { .. } => {
      return RESTIC_TIMEOUT;
    }
    _ => return LIST_TIMEOUT,
  };
  browse_budget + Duration::from_secs(15)
}

pub(super) async fn local_call<T: serde::de::DeserializeOwned>(
  state: &AppState,
  snap: &Snap,
  (target, service): (&str, &str),
  key: &str,
  action: ResticAction,
  cancel: &CancellationToken,
) -> Result<T, ApiError> {
  let timeout = restic_call_timeout(&action);
  state
    .hub
    .call(
      target,
      job(snap, target, service, ResticRepo::Local, key, action),
      timeout,
      None,
      cancel,
    )
    .await
}
