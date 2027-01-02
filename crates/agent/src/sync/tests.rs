use super::*;

#[test]
fn rsync_args_live_omits_delete_and_final_enables_checksum_and_hardlinks()
 {
  let live =
    rsync_args(SyncPass::Live, SyncKind::ServiceData, Some(3072));
  let final_pass =
    rsync_args(SyncPass::Final, SyncKind::ServiceData, None);
  assert!(live.iter().any(|arg| arg == "--bwlimit=3072"));
  assert!(live.contains(&"-aH".to_string()));
  assert!(final_pass.contains(&"-aH".to_string()));
  for arg in ["--delete", "--checksum"] {
    assert!(!live.iter().any(|item| item == arg));
    assert!(final_pass.iter().any(|item| item == arg));
  }
}

#[test]
fn preserve_nonempty_target_renames_existing_dir_without_loss() {
  let tmp = tempfile::tempdir().unwrap();
  let photos = tmp.path().join("photos");
  std::fs::create_dir(&photos).unwrap();
  std::fs::write(photos.join("old.jpg"), "old").unwrap();
  let backup = preserve_nonempty_target(
    tmp.path(),
    "photos",
    "test",
    SyncKind::ServiceData,
  )
  .unwrap()
  .unwrap();
  assert_eq!(
    std::fs::read_to_string(backup.join("old.jpg")).unwrap(),
    "old"
  );
  assert!(
    preserve_nonempty_target(
      tmp.path(),
      "photos",
      "test",
      SyncKind::ServiceData
    )
    .unwrap()
    .is_none()
  );
}

#[test]
fn rsyncd_conf_disables_munge_symlinks_and_exit_24_only_ok_in_live() {
  let p = Path::new("/srv/notes");
  assert!(
    rsyncd_config(p, p, p, "100.64.0.1".parse().unwrap())
      .contains("munge symlinks = no\n")
  );
  assert_eq!(
    classify_rsync_exit(Some(24), SyncPass::Live),
    RsyncOutcome::VanishedOk
  );
  assert_eq!(
    classify_rsync_exit(Some(24), SyncPass::Final),
    RsyncOutcome::Fatal
  );
}

#[test]
fn dir_space_measures_existing_target_bytes() {
  let temp = tempfile::tempdir().unwrap();
  let cancel = tokio_util::sync::CancellationToken::new();
  let target = || {
    dir_space(
      temp.path(),
      "app",
      false,
      SyncKind::ServiceData,
      &cancel,
    )
    .unwrap()
  };
  assert_eq!(target().existing_bytes, 0);
  std::fs::create_dir(temp.path().join("app")).unwrap();
  std::fs::write(temp.path().join("app/received"), b"1234").unwrap();
  let measured = target();
  assert_eq!(measured.existing_bytes, 4);
  assert_eq!(measured.data_bytes, None);
}

#[test]
fn classify_rsync_exit_retries_only_transient_network_codes() {
  for code in [5, 11, 23] {
    assert_eq!(
      classify_rsync_exit(Some(code), SyncPass::Final),
      RsyncOutcome::Fatal
    );
  }
  for code in [10, 12, 30, 35] {
    assert_eq!(
      classify_rsync_exit(Some(code), SyncPass::Final),
      RsyncOutcome::Retryable
    );
  }
}

#[tokio::test]
async fn push_returns_not_found_when_source_dir_missing() {
  let job = SyncPush {
    service: "wharf-test-missing-70ca".into(),
    host: "100.64.0.2".into(),
    port: 1,
    password: wharf_api_types::agent::OneTimeSecret(String::new()),
    pass: SyncPass::Live,
    kind: SyncKind::ServiceData,
    bwlimit_kbps: None,
  };
  assert_eq!(
    push(&job, Path::new("/tmp"), &Ctx::detached())
      .await
      .unwrap_err()
      .code,
    ErrorCode::NotFound
  );
}

#[test]
fn only_service_dirs() {
  assert_eq!(
    sync_root(SyncKind::ServiceData, "blog", Path::new("/tmp"))
      .unwrap()
      .as_ref(),
    Path::new("/srv")
  );
  assert!(
    sync_root(SyncKind::ServiceData, "../etc", Path::new("/tmp"))
      .is_err()
  );
  assert!(
    sync_root(SyncKind::ServiceData, "a/b", Path::new("/tmp"))
      .is_err()
  );
  assert!(
    sync_root(SyncKind::CoreBackupRepo, "blog", Path::new("/tmp"))
      .is_err()
  );
}

#[test]
fn preserve_nonempty_task_target_archives_only_data_and_handles_long_name()
 {
  let tmp = tempfile::tempdir().unwrap();
  let srv = tmp.path().canonicalize().unwrap();
  let task = "a".repeat(40);
  let task_root = srv.join(format!("{TASK_DATA_PREFIX}{task}"));
  let data = task_root.join("data");
  let deps = task_root.join("deps");
  std::fs::create_dir_all(&data).unwrap();
  std::fs::create_dir_all(&deps).unwrap();
  std::fs::write(data.join("seed.txt"), b"hello").unwrap();
  std::fs::write(deps.join("pkg.py"), b"ignored-by-data-space")
    .unwrap();

  let cancel = tokio_util::sync::CancellationToken::new();
  let measured =
    dir_space(&srv, &task, true, SyncKind::TaskData, &cancel)
      .unwrap();
  assert_eq!(measured.data_bytes, Some(5));
  assert_eq!(measured.existing_bytes, 0);

  let missing = dir_space(
    &srv,
    "never-run-task",
    true,
    SyncKind::TaskData,
    &cancel,
  )
  .unwrap();
  assert_eq!(missing.data_bytes, Some(0));

  let backup =
    preserve_nonempty_task_target(&srv, &task, "20261101-120000")
      .unwrap()
      .unwrap();
  assert_eq!(
    backup,
    srv.join(format!(
      ".wharf-migrate/{TASK_DATA_PREFIX}{task}-before-20261101-120000"
    ))
  );
  assert_eq!(
    std::fs::read_to_string(backup.join("seed.txt")).unwrap(),
    "hello"
  );
  assert!(data.is_dir());
  assert!(std::fs::read_dir(&data).unwrap().next().is_none());
  assert_eq!(
    std::fs::read_to_string(deps.join("pkg.py")).unwrap(),
    "ignored-by-data-space"
  );
  assert!(
    preserve_nonempty_task_target(&srv, &task, "20261101-120001")
      .unwrap()
      .is_none()
  );

  let args =
    rsync_args(SyncPass::Final, SyncKind::TaskData, Some(2048));
  assert!(args.iter().any(|a| a == "--delete"));
  assert!(args.iter().any(|a| a == "--checksum"));
  assert!(args.iter().any(|a| a == "--bwlimit=2048"));
  assert!(!args.iter().any(|a| a == "--exclude=/locks/"));
}

#[tokio::test]
async fn push_task_data_succeeds_with_source_missing_when_absent() {
  let tmp = tempfile::tempdir().unwrap();
  let job = SyncPush {
    service: "never-run-script".into(),
    host: "100.64.0.2".into(),
    port: 1,
    password: wharf_api_types::agent::OneTimeSecret(String::new()),
    pass: SyncPass::Final,
    kind: SyncKind::TaskData,
    bwlimit_kbps: None,
  };
  let result =
    push_in(&job, tmp.path(), tmp.path(), &Ctx::detached())
      .await
      .unwrap();
  assert_eq!(result["synced"], true);
  assert_eq!(result["source_missing"], true);
}
