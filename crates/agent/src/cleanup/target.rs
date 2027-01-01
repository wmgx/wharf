use super::*;

pub(super) fn directory_target(
  req: &CleanupDeleteRequest,
  srv: &Path,
  projects: &Path,
) -> Result<(PathBuf, PathBuf, String), ApiError> {
  let bad = || ApiError::invalid("清理目标不在允许的目录内");
  let path = Path::new(&req.target);
  let service = req.service.as_deref().filter(|name| valid(name));
  let migrate_owner = req
    .service
    .as_deref()
    .filter(|name| valid_service_or_task(name));
  let key = service.unwrap_or_default();
  let migrate_key = migrate_owner.unwrap_or_default();
  let name =
    path.file_name().and_then(|s| s.to_str()).ok_or_else(bad)?;
  let (base, rel, lock) = match req.kind {
    MigrateOldData
      if migrate_owner.is_some() && path == srv.join(migrate_key) =>
    {
      (
        srv.into(),
        PathBuf::from(migrate_key),
        migrate_key.to_string(),
      )
    }
    OrphanServiceData
      if service.is_some()
        && !reserved(key)
        && !key.starts_with(TASK_DATA_PREFIX)
        && path == srv.join(key) =>
    {
      (srv.into(), PathBuf::from(key), key.to_string())
    }
    OrphanTaskData
      if service.is_some()
        && path == srv.join(format!("{TASK_DATA_PREFIX}{key}")) =>
    {
      (srv.into(), name.into(), name.to_string())
    }
    MigrateTargetBackup
      if path == srv.join(MIGRATE).join(name)
        && stamped(name, "-before-")
          .is_some_and(|(owner, _)| Some(owner) == migrate_owner) =>
    {
      (
        srv.into(),
        Path::new(MIGRATE).join(name),
        migrate_key.to_string(),
      )
    }
    RestoreBackup
      if path == srv.join(RESTORE).join(name)
        && restore(name, None)
          .is_some_and(|(owner, _)| Some(owner) == migrate_owner) =>
    {
      (
        srv.into(),
        Path::new(RESTORE).join(name),
        migrate_key.to_string(),
      )
    }
    RestoreBackup
      if service.is_some()
        && path == srv.join(key).join(name)
        && restore(name, service).is_some() =>
    {
      (srv.join(key), name.into(), key.to_string())
    }
    BackupMoveRetired | OrphanBackupRepo
      if req.is_core
        && key == CORE
        && path == repo_path(key, true) =>
    {
      (
        PathBuf::from(backup_root(true)),
        key.into(),
        key.to_string(),
      )
    }
    BackupMoveRetired | OrphanBackupRepo
      if !req.is_core
        && migrate_owner.is_some()
        && path == repo_path(migrate_key, false) =>
    {
      (
        PathBuf::from(backup_root(false)),
        migrate_key.into(),
        migrate_key.to_string(),
      )
    }
    BackupMoveArchive
      if service.is_some()
        && req.is_core == (key == CORE)
        && path
          == Path::new(backup_root(req.is_core))
            .join(ARCHIVE)
            .join(name)
        && stamped(name, "-replaced-")
          .is_some_and(|(owner, _)| owner == key) =>
    {
      (
        PathBuf::from(backup_root(req.is_core)),
        Path::new(ARCHIVE).join(name),
        key.to_string(),
      )
    }
    OrphanCaddy
      if service.is_some()
        && path == srv.join(format!("wharf-gw-{key}"))
        && req.extra_project.as_deref() == Some(name) =>
    {
      (srv.into(), name.into(), name.to_string())
    }
    OrphanFrpc if frpc_project(&req.target) => (
      projects.into(),
      req.target.as_str().into(),
      req.target.clone(),
    ),
    _ => return Err(bad()),
  };
  Ok((base, rel, lock))
}
