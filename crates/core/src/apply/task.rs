use super::*;

/// 不来自计划的执行同样占用 apply 锁。
#[allow(dead_code)]
pub async fn start_task(
  state: Arc<AppState>,
  title: String,
  step: Step,
) -> Result<ApplyResponse, ApiError> {
  start_task_by(state, title, step, Some("系统".into())).await
}

pub async fn start_task_by(
  state: Arc<AppState>,
  title: String,
  step: Step,
  actor: Option<String>,
) -> Result<ApplyResponse, ApiError> {
  let guard = lock_task(&state, &step, &title).await?;
  start_task_locked(state, title, step, actor, guard).await
}

pub(crate) async fn lock_task(
  state: &AppState,
  step: &Step,
  title: &str,
) -> Result<OpLockGuard, ApiError> {
  let spec = match step {
    Step::Backup { service, .. } => LockSpec::Backup(service.clone()),
    Step::TaskBackup { task, .. } => {
      LockSpec::Backup(crate::tasks::data_backup::repo_name(task))
    }
    Step::TaskRestore { task, .. } => {
      LockSpec::apply([crate::tasks::data_backup::repo_name(task)])
    }
    Step::CoreBackup { .. }
    | Step::BackupMove { is_core: true, .. } => LockSpec::CoreBackup,
    Step::BackupMove { service, .. } => {
      LockSpec::Backup(service.clone())
    }
    Step::CleanupArchive { entry, .. } => entry
      .service
      .as_ref()
      .map_or(LockSpec::CoreMaintenance, |service| {
        LockSpec::Cleanup(service.clone())
      }),
    Step::Prune {
      restore_days: Some(_),
      ..
    } => LockSpec::Global,
    _ => LockSpec::apply(run_scope::step_services(step)),
  };
  let guard = state.locks.acquire(spec, title)?;
  if !matches!(
    step,
    Step::CrashStop { .. } | Step::ResumeProtected { .. }
  ) {
    for service in run_scope::step_services(step) {
      crate::crash_guard::require_task_idle(state, &service).await?;
    }
  }
  match step {
    Step::BackupMove { from, to, .. } => {
      guard.reserve_backup_target(from.clone())?;
      guard.reserve_backup_target(to.clone())?;
    }
    Step::CoreBackup { .. } => {
      let snap = snapshot::load(&state.db).await?;
      crate::backup_move::require_idle(
        &snap,
        crate::core_backup::REPO,
      )?;
    }
    Step::Backup { service, .. } => {
      let snap = snapshot::load(&state.db).await?;
      crate::backup_move::require_idle(&snap, service)?;
      guard.reserve_backup_target(crate::backup::service_target(
        &snap, service,
      )?)?;
    }
    Step::TaskBackup { task, .. } => {
      guard.reserve_backup_target(
        crate::tasks::data_backup::task_target_for_backup(
          state, task,
        )
        .await?,
      )?;
    }
    Step::TaskRestore { target, .. } => {
      guard.reserve_backup_target(target.clone())?;
    }
    Step::Restore {
      service, target, ..
    } => {
      let snap = snapshot::load(&state.db).await?;
      let target = crate::backup::restore_target(
        state,
        &snap,
        service,
        target.as_deref(),
      )
      .await?;
      guard.reserve_backup_target(target)?;
    }
    Step::CleanupData { service, .. } => {
      guard.reserve_cleanup_path(format!("/srv/{service}").into())?;
    }
    Step::CleanupArchive { entry, .. } => {
      guard.reserve_cleanup_path(entry.target.clone().into())?;
    }
    _ => {}
  }
  Ok(guard)
}

pub(crate) async fn start_task_locked(
  state: Arc<AppState>,
  title: String,
  step: Step,
  actor: Option<String>,
  guard: OpLockGuard,
) -> Result<ApplyResponse, ApiError> {
  let (response, task) =
    spawn_task(state, title, step, actor, guard).await?;
  drop(task);
  Ok(response)
}

pub(crate) async fn run_cleanup_archive(
  state: Arc<AppState>,
  server: String,
  entry: wharf_api_types::agent::AgentCleanupEntry,
) -> Result<(), ApiError> {
  let title = format!("清理 {server} 上的到期留底 {}", entry.display);
  let step = Step::CleanupArchive { server, entry };
  let guard = lock_task(&state, &step, &title).await?;
  let (_, task) = spawn_task(
    state,
    title,
    step,
    Some(crate::data_cleanup::AUTO_ACTOR.into()),
    guard,
  )
  .await?;
  task.await.map_err(|e| {
    ApiError::internal(format!("到期清理任务中断：{e}"))
  })?;
  Ok(())
}

pub(crate) async fn spawn_task(
  state: Arc<AppState>,
  title: String,
  step: Step,
  actor: Option<String>,
  guard: OpLockGuard,
) -> Result<(ApplyResponse, tokio::task::JoinHandle<()>), ApiError> {
  let scope = Some(run_scope::step_services(&step));
  let replayable = !matches!(
    &step,
    Step::CoreBackup { .. }
      | Step::TaskBackup { .. }
      | Step::TaskRestore { .. }
      | Step::CleanupData { .. }
      | Step::CleanupArchive { .. }
  );
  let steps = vec![StepPlan {
    items: vec![],
    title,
    step,
  }];
  let run = Run {
    run_id: crate::world::new_id("r"),
    plan_id: String::new(),
    actor,
    retry_of: None,
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  };
  let run_id = run.run_id.clone();
  let stored = run.clone();
  let stored_steps = replayable.then(|| steps.clone());
  let scope_services = scope.clone();
  state
    .db
    .call_credentials(move |c, key| {
      let meta = stored_steps
        .map(|steps| {
          retry::RetryMeta::capture(
            c,
            key,
            (steps, 0),
            None,
            vec![],
            None,
            None,
          )
        })
        .transpose()?;
      insert_task_run(
        c,
        &stored,
        scope_services.as_deref(),
        meta.as_ref(),
      )
    })
    .await?;
  let task =
    spawn_run(state, run, scope, steps, (None, Some(false)), guard);
  Ok((ApplyResponse { run_id }, task))
}

pub(crate) async fn run_batch_sync(
  state: Arc<AppState>,
  steps: Vec<StepPlan>,
  guard: OpLockGuard,
  manual: Option<(&str, &crate::auth::Auth)>,
) -> Result<(String, Vec<RunStep>, OpLockGuard), ApiError> {
  let scope_services = manual
    .and_then(|(_, auth)| auth.services.as_ref())
    .map(|services| services.iter().cloned().collect::<Vec<_>>());
  let manual_gateway = manual.map(|(gateway, _)| gateway.to_string());
  let run = Run {
    run_id: crate::world::new_id("r"),
    plan_id: String::new(),
    actor: Some(manual.map_or_else(
      || "主备切换".into(),
      |(_, auth)| format_actor(auth),
    )),
    retry_of: None,
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  };
  guard.set_run(&run.run_id);
  let stored = run.clone();
  let scope = scope_services.clone();
  state
    .db
    .call(move |c| {
      insert_task_run(c, &stored, scope.as_deref(), None)
    })
    .await?;
  let cancel = CancellationToken::new();
  let shared = Arc::new(Mutex::new(run));
  lock(&state.runs.active).insert(
    lock(&shared).run_id.clone(),
    ActiveRun {
      deploy_connections: HashMap::new(),
      scope_services,
      run: shared.clone(),
      cancel: cancel.clone(),
    },
  );
  let guard = execute(
    state,
    shared.clone(),
    steps,
    (0, true, Some(false), manual_gateway),
    None,
    cancel,
    (guard, vec![]),
  )
  .await
  .expect("独立 DNS 步骤保留执行锁");
  let run = lock(&shared);
  Ok((run.run_id.clone(), run.steps.clone(), guard))
}

pub(super) fn pending_run_step(step: &StepPlan) -> RunStep {
  RunStep {
    items: step.items.clone(),
    title: step.title.clone(),
    status: StepStatus::Pending,
    log: vec![],
    log_lines: 0,
    log_truncated: false,
    error: None,
    started_at: None,
    finished_at: None,
  }
}

pub(super) fn insert_task_run(
  c: &rusqlite::Connection,
  run: &Run,
  scope: Option<&[String]>,
  meta: Option<&retry::RetryMeta>,
) -> Result<(), ApiError> {
  let body = run_scope::encode(run, scope)?;
  let meta = meta
    .map(serde_json::to_string)
    .transpose()
    .map_err(json_err)?;
  c.execute(
    "INSERT INTO runs (id, plan_id, status, body, started_at, actor, retry_of, retry_meta) VALUES (?1, ?2, 'running', ?3, ?4, ?5, ?6, ?7)",
    params![run.run_id, run.plan_id, body, now_ms(), run.actor, run.retry_of, meta],
  ).map_err(sql_err)?;
  Ok(())
}

pub(super) fn silence_steps(
  guard: &OpLockGuard,
  steps: &[StepPlan],
  actor: Option<&str>,
) {
  let targets = crate::rules::op_silence::steps_scope(steps);
  if targets.is_empty() {
    return;
  }
  let title =
    steps.first().map_or("执行计划", |step| step.title.as_str());
  let reason = actor
    .map_or_else(|| title.to_string(), |a| format!("{a}：{title}"));
  guard.silence_alerts(targets, reason);
}

pub(super) fn spawn_run(
  state: Arc<AppState>,
  run: Run,
  scope_services: Option<Vec<String>>,
  steps: Vec<StepPlan>,
  (actor, verify): (
    Option<crate::security_receipt::Actor>,
    Option<bool>,
  ),
  guard: OpLockGuard,
) -> tokio::task::JoinHandle<()> {
  let run_id = run.run_id.clone();
  guard.set_run(&run_id);
  silence_steps(&guard, &steps, run.actor.as_deref());
  let cancel = CancellationToken::new();
  let shared = Arc::new(Mutex::new(run));
  lock(&state.runs.active).insert(
    run_id,
    ActiveRun {
      deploy_connections: HashMap::new(),
      scope_services,
      run: shared.clone(),
      cancel: cancel.clone(),
    },
  );
  tokio::spawn(async move {
    execute(
      state,
      shared,
      steps,
      (0, false, verify, None),
      actor,
      cancel,
      (guard, vec![]),
    )
    .await;
  })
}
