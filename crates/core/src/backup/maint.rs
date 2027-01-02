use super::*;

fn prune_key(service: &str, target: &str) -> String {
  format!("backup.retention_v2.{service}.{target}")
}

pub(crate) async fn guard_kept(
  state: &AppState,
  service: &str,
) -> Result<(), ApiError> {
  let key = format!("backup.has_kept.{service}");
  state
    .db
    .call(move |c| db::set_setting(c, &key, Some("1")))
    .await
}

pub(crate) async fn prune_action(
  state: &AppState,
  service: &str,
  target: &str,
  executor: &str,
  retention: Option<BackupRetention>,
  progress: &ProgressFn,
) -> Result<Option<ResticAction>, ApiError> {
  let transition = prune_key(service, target);
  let kept = format!("backup.has_kept.{service}");
  let supported = state.hub.supports_backup_v2(executor);
  let cutoff = state
    .db
    .call(move |c| {
      let cutoff = db::setting(c, &transition)?;
      if !supported {
        if retention.is_some()
          || cutoff.is_some()
          || db::setting(c, &kept)?.is_some()
        {
          return Err(old_backup_v2("备份执行机"));
        }
      } else if cutoff.is_none() {
        db::set_setting(c, &transition, Some(&now_ms().to_string()))?;
      }
      Ok(cutoff)
    })
    .await?;
  if !supported {
    progress(
      "备份机 agent 版本旧，建议升级以启用快照留底保护".into(),
    );
    return Ok(Some(ResticAction::Prune));
  }
  let Some(cutoff) = cutoff else {
    progress("保留策略开始过渡，本次保留现有快照".into());
    return Ok(None);
  };
  let protect_before = cutoff
    .parse()
    .ok()
    .and_then(chrono::DateTime::from_timestamp_millis)
    .ok_or_else(|| ApiError::internal("备份保留策略过渡时间无效"))?;
  let BackupRetention {
    daily,
    weekly,
    monthly,
  } = retention.unwrap_or_default();
  Ok(Some(ResticAction::PruneV2 {
    daily,
    weekly,
    monthly,
    keep_tag: Some(KEEP_TAG.into()),
    protect_before: Some(protect_before),
  }))
}

pub(crate) async fn ensure_repo_has_service_key(
  state: &AppState,
  snap: &Snap,
  repo: (&str, &str),
  service_key: &str,
  cancel: &CancellationToken,
) -> Result<MigrationStatus, ApiError> {
  let (_, legacy) = repository_secrets(state, repo.1).await?;
  let list = |key: &str| {
    let op = job(
      snap,
      repo.0,
      repo.1,
      ResticRepo::Local,
      key,
      ResticAction::ListKeys,
    );
    state.hub.call::<Vec<ResticKeyInfo>>(
      repo.0,
      op,
      LIST_TIMEOUT,
      None,
      cancel,
    )
  };
  match list(service_key).await {
    Ok(keys) => {
      return Ok(if keys.is_empty() {
        MigrationStatus::NoRepo
      } else {
        MigrationStatus::AlreadyOk
      });
    }
    Err(e) if e.code == ErrorCode::Forbidden && legacy.is_some() => {}
    Err(e) => return Err(e),
  }
  let legacy = legacy.expect("已确认存在旧备份口令");
  if list(&legacy).await?.is_empty() {
    return Ok(MigrationStatus::NoRepo);
  }
  local_call::<String>(
    state,
    snap,
    repo,
    &legacy,
    ResticAction::AddKey {
      new_password: OneTimeSecret(service_key.to_string()),
    },
    cancel,
  )
  .await?;
  if list(service_key).await?.is_empty() {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      "加钥匙后找不到备份仓库",
    ));
  }
  Ok(MigrationStatus::Migrated)
}

/// 历史目标也可能还有仓库，清理前必须逐个确认。
async fn repositories(
  state: &AppState,
  snap: &Snap,
) -> Result<BTreeSet<(String, String)>, ApiError> {
  let mut repos = state.db.call(|c| {
    let mut stmt = c.prepare("SELECT DISTINCT target, service FROM backups WHERE service <> ?1")
      .map_err(sql_err)?;
    let rows = stmt.query_map([crate::core_backup::REPO], |r| Ok((r.get(0)?, r.get(1)?)))
      .map_err(sql_err)?;
    rows.collect::<Result<BTreeSet<_>, _>>().map_err(sql_err)
  }).await?;
  for (service, row) in &snap.world.services {
    if let Some(backup) = &row.spec.backup
      && service != crate::core_backup::REPO
    {
      repos.insert((backup.to.clone(), service.clone()));
    }
  }
  for (task, _, backup) in state
    .db
    .call(|c| {
      crate::tasks::data_backup::load_script_backup_tasks_in(c)
    })
    .await?
  {
    repos.insert((
      backup.to,
      crate::tasks::data_backup::repo_name(&task),
    ));
  }
  Ok(repos)
}

/// 只读清单。沿用迁移和清理的范围，包括以前用过的备份机。
pub async fn maintenance(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<serde_json::Value> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let repos = repositories(&s, &snap).await?;
  let legacy = [
    LEGACY_KEY_SECRET,
    LEGACY_HTTP_SECRET,
    LEGACY_HTTP_HASH_SECRET,
  ]
  .iter()
  .any(|name| snap.secrets.contains_key(*name));
  Ok(Json(serde_json::json!({
    "repositories": repos.into_iter().map(|(target, service)| serde_json::json!({
      "target": target, "service": service
    })).collect::<Vec<_>>(),
    "legacy": legacy,
    "can_check": auth.has(Perm::Plan),
    "can_migrate": auth.has(Perm::Admin),
    "can_cleanup": auth.has(Perm::Admin) && auth.has(Perm::Confirm),
  })))
}

async fn require_empty_repo(
  state: &AppState,
  snap: &Snap,
  repo: (&str, &str),
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  if local_call::<bool>(
    state,
    snap,
    repo,
    "",
    ResticAction::RepoNonempty,
    cancel,
  )
  .await?
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!(
        "服务器 {} 上的 {} 备份目录非空，但无法确认仓库口令",
        repo.0, repo.1
      ),
    ));
  }
  Ok(())
}

pub async fn check_all(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<MigrateReport> {
  auth.require(Perm::Read)?;
  auth.require(Perm::Plan)?;
  let snap = snapshot::load(&s.db).await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let mut results = Vec::new();
  for (target, service) in repositories(&s, &snap).await? {
    let outcome = async {
      let guard = s.locks.acquire(
        crate::locks::LockSpec::Backup(service.clone()),
        "校验备份仓库",
      )?;
      guard.reserve_backup_target(target.clone())?;
      if let Some(task) =
        crate::tasks::data_backup::task_name_from_repo(&service)
      {
        if let Some(key) =
          crate::tasks::data_backup::task_key_secret(&s, task).await?
        {
          return Ok(
            if crate::tasks::data_backup::local_call::<bool>(
              &s,
              &snap,
              (&target, task),
              &key,
              ResticAction::Check,
              &cancel,
            )
            .await?
            {
              MigrationStatus::Verified
            } else {
              MigrationStatus::NoRepo
            },
          );
        }
        crate::tasks::data_backup::require_empty_repo(
          &s,
          &snap,
          (&target, task),
          &cancel,
        )
        .await?;
        return Ok(MigrationStatus::NoRepo);
      }
      let (key, legacy) = repository_secrets(&s, &service).await?;
      let repo = (target.as_str(), service.as_str());
      if let Some(key) = &key {
        match local_call::<bool>(
          &s,
          &snap,
          repo,
          key,
          ResticAction::Check,
          &cancel,
        )
        .await
        {
          Ok(true) => return Ok(MigrationStatus::Verified),
          Ok(false) => return Ok(MigrationStatus::NoRepo),
          Err(e)
            if e.code == ErrorCode::Forbidden && legacy.is_some() => {
          }
          Err(e) => return Err(e),
        }
      }
      if let Some(legacy) = &legacy {
        return Ok(
          if local_call::<bool>(
            &s,
            &snap,
            repo,
            legacy,
            ResticAction::Check,
            &cancel,
          )
          .await?
          {
            MigrationStatus::Legacy
          } else {
            MigrationStatus::NoRepo
          },
        );
      }
      require_empty_repo(&s, &snap, repo, &cancel).await?;
      Ok(MigrationStatus::NoRepo)
    }
    .await;
    results
      .push(MigrationResult::from_result(target, service, outcome));
  }
  Ok(Json(MigrateReport {
    repositories: results,
  }))
}

impl MigrationResult {
  fn from_result(
    target: String,
    service: String,
    outcome: Result<MigrationStatus, ApiError>,
  ) -> Self {
    let (status, error) = match outcome {
      Ok(status) => (status, None),
      Err(e) if e.code == ErrorCode::AgentOffline => {
        (MigrationStatus::SkippedOffline, Some(e))
      }
      Err(e) => (MigrationStatus::Failed, Some(e)),
    };
    Self {
      target,
      service,
      status,
      error: error.map(crate::log_redact::redact_error),
    }
  }
}

pub async fn migrate_all(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<MigrateReport> {
  auth.require(Perm::Admin)?;
  let _lock = s
    .locks
    .acquire(crate::locks::LockSpec::Global, "维护业务备份仓库")?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let snap = snapshot::load(&s.db).await?;
  let mut results = Vec::new();
  for (target, service) in repositories(&s, &snap).await? {
    let outcome = async {
      if let Some(task) =
        crate::tasks::data_backup::task_name_from_repo(&service)
      {
        s.hub.require_task_data_backup(&target)?;
        if let Some(key) =
          crate::tasks::data_backup::task_key_secret(&s, task).await?
        {
          let keys: Vec<ResticKeyInfo> =
            crate::tasks::data_backup::local_call(
              &s,
              &snap,
              (&target, task),
              &key,
              ResticAction::ListKeys,
              &cancel,
            )
            .await?;
          return Ok(if keys.is_empty() {
            MigrationStatus::NoRepo
          } else {
            MigrationStatus::AlreadyOk
          });
        }
        crate::tasks::data_backup::require_empty_repo(
          &s,
          &snap,
          (&target, task),
          &cancel,
        )
        .await?;
        return Ok(MigrationStatus::NoRepo);
      }
      require_isolation(&s, &target)?;
      let creds = ensure_service_creds(&s, &service).await?;
      ensure_repo_has_service_key(
        &s,
        &snap,
        (&target, &service),
        &creds.key,
        &cancel,
      )
      .await
    }
    .await;
    results
      .push(MigrationResult::from_result(target, service, outcome));
  }
  Ok(Json(MigrateReport {
    repositories: results,
  }))
}

pub async fn cleanup_legacy(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  peer: Option<
    axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
  >,
  headers: axum::http::HeaderMap,
  Json(req): Json<CleanupRequest>,
) -> ApiResult<CleanupReport> {
  auth.require(Perm::Admin)?;
  auth.require(Perm::Confirm)?;
  if req.confirm.as_deref() != Some("backup/legacy") {
    return Err(ApiError::new(
      ErrorCode::ConfirmRequired,
      "清理旧全局备份口令后无法再回退用 WHARF_BACKUP_KEY 解密旧仓库，需要确认 backup/legacy",
    ).with_hint("先确认 wharf data backup core 和各服务的历史快照均已验证可读")
      .suggest("wharf data backup cleanup-legacy --confirm backup/legacy")
      .into());
  }
  let _lock = s
    .locks
    .acquire(crate::locks::LockSpec::Global, "维护业务备份仓库")?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let legacy = s
    .db
    .call_credentials(|c, key| key.secret(c, LEGACY_KEY_SECRET))
    .await?;
  let skip = req
    .skip_snapshot
    .then(|| crate::db_snapshot::api_actor(&auth, peer, &headers));
  let mut removals = Vec::new();
  let snap = if let Some(legacy) = &legacy {
    crate::core_backup::require_recovery_ready(&s).await?;
    let snap = snapshot::load(&s.db).await?;
    for (target, service) in repositories(&s, &snap).await? {
      if crate::tasks::data_backup::task_name_from_repo(&service)
        .is_some()
      {
        continue;
      }
      require_isolation(&s, &target)?;
      let repo = (target.as_str(), service.as_str());
      let key = repository_secrets(&s, &service).await?.0;
      // 尚无新口令时仍要用旧口令确认该机器是否真的没有仓库。
      let keys: Vec<ResticKeyInfo> = local_call(
        &s,
        &snap,
        repo,
        key.as_deref().unwrap_or(legacy),
        ResticAction::ListKeys,
        &cancel,
      )
      .await?;
      if keys.is_empty() {
        // 配置文件损坏也可能返回“找不到仓库”，不能据此删除旧口令。
        require_empty_repo(&s, &snap, repo, &cancel).await?;
        continue;
      }
      let key = key.ok_or_else(|| {
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {target} 上的 {service} 仓库还没有服务专属口令"
          ),
        )
        .with_hint("运行 wharf data backup migrate")
      })?;
      let current = current_key(&keys)?;
      let old_keys: Vec<ResticKeyInfo> = match local_call(
        &s,
        &snap,
        repo,
        legacy,
        ResticAction::ListKeys,
        &cancel,
      )
      .await
      {
        Ok(keys) => keys,
        Err(e) if e.code == ErrorCode::Forbidden => continue,
        Err(e) => return Err(e.into()),
      };
      let old = current_key(&old_keys)?;
      if old == current {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!("{service} 的旧钥匙仍在使用"),
          )
          .into(),
        );
      }
      removals.push((target, service, key, old.to_string()));
    }
    Some(snap)
  } else {
    None
  };
  crate::db_snapshot::before(
    &s,
    crate::db_snapshot::Trigger::CleanupLegacy,
    "清理旧全局备份口令".into(),
    None,
    skip.as_ref(),
  )
  .await?;
  if let (Some(legacy), Some(snap)) = (&legacy, snap) {
    for (target, service, key, id) in &removals {
      let repo = (target.as_str(), service.as_str());
      local_call::<serde_json::Value>(
        &s,
        &snap,
        repo,
        key,
        ResticAction::RemoveKey { id: id.clone() },
        &cancel,
      )
      .await?;
      let checked: Result<Vec<ResticKeyInfo>, _> = local_call(
        &s,
        &snap,
        repo,
        legacy,
        ResticAction::ListKeys,
        &cancel,
      )
      .await;
      match checked {
        Err(e) if e.code == ErrorCode::Forbidden => {}
        Err(e) => return Err(e.into()),
        Ok(_) => return Err(ApiError::new(
          ErrorCode::Conflict, format!("服务器 {target} 上的 {service} 仓库尚未确认移除旧口令，请重试"),
        ).into()),
      }
    }
  }
  let deleted_secrets = s
    .db
    .call(|c| {
      c.execute(
        "DELETE FROM secrets WHERE name IN (?1, ?2, ?3)",
        [
          LEGACY_KEY_SECRET,
          LEGACY_HTTP_SECRET,
          LEGACY_HTTP_HASH_SECRET,
        ],
      )
      .map_err(sql_err)
    })
    .await?;
  Ok(Json(CleanupReport {
    removed_keys: removals.len(),
    deleted_secrets,
  }))
}

fn current_key(keys: &[ResticKeyInfo]) -> Result<&str, ApiError> {
  keys
    .iter()
    .find(|k| k.current)
    .map(|k| k.id.as_str())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::AgentFailed,
        "找不到仓库当前使用的钥匙",
      )
    })
}

pub async fn unlock(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(service): Path<String>,
  body: Option<Json<UnlockRequest>>,
) -> ApiResult<BackupUnlockResult> {
  let req = body.map(|Json(req)| req).unwrap_or_default();
  auth.require(Perm::Apply)?;
  crate::token_scope::require_service(&auth, &service)?;
  let guard = s.locks.acquire(
    crate::locks::LockSpec::Backup(service.clone()),
    "解锁备份仓库",
  )?;
  let snap = snapshot::load(&s.db).await?;
  let target =
    resolve_target(&s, &snap, &service, req.target.as_deref())
      .await?
      .ok_or_else(|| missing_target(&service))?;
  guard.reserve_backup_target(target.clone())?;
  require_safe_backup(&s, &target)?;
  let (key, legacy) = repository_secrets(&s, &service).await?;
  let action = ResticAction::Unlock {
    remove_all: !req.stale_only,
  };
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let result = if let Some(key) = key {
    local_call::<serde_json::Value>(
      &s,
      &snap,
      (&target, &service),
      &key,
      action.clone(),
      &cancel,
    )
    .await
  } else {
    Err(ApiError::new(ErrorCode::Forbidden, "没有当前仓库口令"))
  };
  if let Some(legacy) = legacy
    && matches!(&result, Err(e) if e.code == ErrorCode::Forbidden)
  {
    local_call::<serde_json::Value>(
      &s,
      &snap,
      (&target, &service),
      &legacy,
      action,
      &cancel,
    )
    .await?;
  } else {
    result?;
  }
  Ok(Json(BackupUnlockResult {
    target,
    stale_only: req.stale_only,
    unlocked: true,
  }))
}
