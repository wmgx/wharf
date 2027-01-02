use super::*;

pub(super) async fn emit_deploy_event(
  state: &AppState,
  run: &Run,
  services: Vec<String>,
) {
  let (kind, severity, label) = match run.status {
    RunStatus::Succeeded => ("deploy.succeeded", "info", "完成"),
    RunStatus::Failed => ("deploy.failed", "error", "失败"),
    RunStatus::Cancelled => ("deploy.cancelled", "warn", "已取消"),
    RunStatus::Running => return,
  };
  let subject = if services.len() == 1 {
    services[0].clone()
  } else {
    run.run_id.clone()
  };
  let summary = run
    .steps
    .iter()
    .find_map(|s| s.error.as_ref().map(|e| e.message.clone()))
    .unwrap_or_else(|| format!("共 {} 个步骤", run.steps.len()));
  let title = if services.is_empty() {
    format!("变更 {} {label}", run.run_id)
  } else {
    format!("部署 {} {label}", services.join("、"))
  };
  crate::events::emit(
    state,
    crate::events::EmitEvent {
      kind: kind.into(),
      subject,
      severity,
      title,
      summary,
      data: serde_json::json!({
        "run_id": run.run_id,
        "plan_id": run.plan_id,
        "actor": run.actor,
        "services": services,
        "steps": run.steps.len(),
      }),
    },
  )
  .await;
}

#[allow(clippy::too_many_arguments)]
async fn execute_step_body(
  state: Arc<AppState>,
  run: Arc<Mutex<Run>>,
  run_id: String,
  step: StepPlan,
  index: usize,
  scope_services: Option<Vec<String>>,
  verify: Option<bool>,
  manual_gateway: Option<String>,
  actor: Option<crate::security_receipt::Actor>,
  cancel: CancellationToken,
  cleanup_guard: Option<OpLockGuard>,
) -> (bool, Option<String>) {
  let writer =
    Arc::new(Mutex::new(Some(crate::run_logs::StepLogWriter::open(
      &state.data_dir,
      &run_id,
      index,
    ))));
  let progress: ProgressFn = {
    let run = run.clone();
    let writer = writer.clone();
    Arc::new(move |line: String| {
      if let Some(writer) = lock(&writer).as_mut() {
        super::append_step_log(
          &mut lock(&run).steps[index],
          writer,
          &line,
        );
      }
    })
  };
  tracing::info!("[{run_id}] {}", step.title);
  let started = std::time::Instant::now();
  let op = service_op(&step.step);
  if let Some((service, action)) = op {
    record_op(
      &state,
      service,
      action,
      &run_id,
      OpStatus::Running,
      None,
    )
    .await;
  }
  let result = match &step.step {
    Step::CleanupData {
      service,
      server,
      instance_id,
    } => match crate::jobs::auto_cleanup_enabled(&state).await {
      Ok(true) => {
        crate::jobs::cleanup_data(
          &state,
          (service, server, instance_id.as_deref()),
          progress,
          &cancel,
          cleanup_guard.expect("清理任务必须先持有 apply 锁"),
        )
        .await
      }
      Ok(false) => {
        progress("自动清理已暂停".into());
        Ok(())
      }
      Err(e) => Err(e),
    },
    Step::CleanupArchive { server, entry } => {
      crate::data_cleanup::expire_archive(
        &state,
        server,
        entry.clone(),
        progress,
        &cancel,
      )
      .await
    }
    _ => {
      run_step_with_dns(
        &state,
        &run_id,
        &step.step,
        progress,
        &cancel,
        (verify, manual_gateway.as_deref(), true),
      )
      .await
    }
  };
  if let Step::Cloud { operation } = &step.step
    && let Some(server) = operation.rotating_server()
    && let Ok(snap) = snapshot::load(&state.db).await
  {
    crate::ip_acl::observe_server_public_ip(
      state.clone(),
      server.into(),
      snap.net(&snap.world).public_ip.get(server).cloned(),
    );
  }
  let result = if matches!(
    step.step,
    Step::CleanupData { .. } | Step::CleanupArchive { .. }
  ) {
    let audit = crate::data_cleanup::audit_auto_cleanup(
      &state,
      &run_id,
      &step.title,
      result.is_ok(),
    )
    .await;
    result.and(audit)
  } else {
    result
  };
  let result = match result {
    Ok(()) => crate::pending::finish_step(&state, &step.step).await,
    Err(e) => Err(e),
  };
  let finished_log = lock(&writer).take();
  if let Some(writer) = finished_log {
    let _ =
      tokio::task::spawn_blocking(move || writer.finish()).await;
  }
  crate::security_receipt::completed_step(
    &state,
    actor.as_ref(),
    &step.step,
    &result,
  )
  .await;
  if result.is_ok() {
    match &step.step {
      Step::ServiceUp { service, .. }
      | Step::Rebuild { service, .. } => {
        crate::heal::clear(&state, service).await;
        crate::auto_update::clear_failed(&state, service).await;
      }
      Step::ServiceRestart { service, .. }
        if !step
          .title
          .starts_with(crate::heal::AUTO_RESTART_TITLE) =>
      {
        crate::heal::clear(&state, service).await;
      }
      Step::GatewaySync { gateway, .. } => {
        crate::heal::clear_gateway(&state, gateway).await;
      }
      Step::LinkUp {
        server, project, ..
      } => {
        crate::heal::clear_infra(&state, server, project).await;
      }
      Step::TailscaleUp { server, .. } => {
        crate::heal::clear_infra(
          &state,
          server,
          crate::tailscale::PROJECT,
        )
        .await;
      }
      _ => {}
    }
  }
  let mut deployed_service = None;
  if let Some((service, action)) = op {
    let (status, error) = match &result {
      Ok(()) => (OpStatus::Succeeded, None),
      Err(e) => (
        OpStatus::Failed,
        Some(crate::log_redact::redact_text(&e.message)),
      ),
    };
    if result.is_ok()
      && matches!(
        step.step,
        Step::ServiceUp { .. } | Step::Rebuild { .. }
      )
    {
      deployed_service = Some(service.to_string());
      if matches!(step.step, Step::ServiceUp { .. })
        && let Ok(snap) = snapshot::load(&state.db).await
        && let Some(server) =
          snapshot::service_runtime_server(&snap, service)
      {
        crate::service_monitor::sync_watches(&state, Some(server))
          .await;
      }
    }
    record_op(&state, service, action, &run_id, status, error).await;
  }
  crate::metrics::step_done(
    &state,
    &step.step,
    started.elapsed(),
    result.is_ok(),
  )
  .await;
  let step_failed = {
    let mut r = lock(&run);
    let s = &mut r.steps[index];
    s.finished_at = Some(Utc::now());
    match result {
      Ok(()) => {
        s.status = StepStatus::Done;
        false
      }
      Err(e) => {
        let e = crate::log_redact::redact_error(e);
        tracing::warn!("[{run_id}] {} 失败：{e}", step.title);
        s.status = StepStatus::Failed;
        s.error = Some(e);
        true
      }
    }
  };
  let snapshot_run = lock(&run).clone();
  let _ =
    persist(&state, &snapshot_run, scope_services.as_deref()).await;
  crate::views::refresh_live_soon(state);
  (step_failed, deployed_service)
}

pub(super) async fn execute(
  state: Arc<AppState>,
  run: Arc<Mutex<Run>>,
  steps: Vec<StepPlan>,
  (offset, independent, verify, manual_gateway): (
    usize,
    bool,
    Option<bool>,
    Option<String>,
  ),
  actor: Option<crate::security_receipt::Actor>,
  cancel: CancellationToken,
  (guard, task_guards): (OpLockGuard, Vec<crate::tasks::RunGuard>),
) -> Option<OpLockGuard> {
  let mut guard = Some(guard);
  let run_id = lock(&run).run_id.clone();
  let mut failed = false;
  let scope_services = lock(&state.runs.active)
    .get(&run_id)
    .and_then(|a| a.scope_services.clone());
  let world = state
    .db
    .call(|c| crate::world::World::from_rows(db::all_resources(c)?))
    .await
    .unwrap_or_default();
  let batches = parallel::plan_batches(&steps, &world);
  // 部署过服务就重新查一次版本，免得页面还按旧镜像提示升级。
  let mut deployed = std::collections::BTreeSet::new();
  for batch in batches {
    if (failed && !independent) || cancel.is_cancelled() {
      let mut r = lock(&run);
      for i in batch {
        r.steps[offset + i].status = StepStatus::Skipped;
      }
      continue;
    }
    let started_at = Utc::now();
    {
      let mut r = lock(&run);
      for &i in &batch {
        r.steps[offset + i].status = StepStatus::Running;
        r.steps[offset + i].started_at = Some(started_at);
      }
    }
    let snapshot_run = lock(&run).clone();
    let _ =
      persist(&state, &snapshot_run, scope_services.as_deref()).await;
    if batch.len() == 1 {
      let i = batch[0];
      let cleanup_guard =
        matches!(steps[i].step, Step::CleanupData { .. })
          .then(|| guard.take())
          .flatten();
      let (step_failed, svc) = execute_step_body(
        state.clone(),
        run.clone(),
        run_id.clone(),
        steps[i].clone(),
        offset + i,
        scope_services.clone(),
        verify,
        manual_gateway.clone(),
        actor.clone(),
        cancel.clone(),
        cleanup_guard,
      )
      .await;
      if step_failed {
        failed = true;
      }
      if let Some(svc) = svc {
        deployed.insert(svc);
      }
    } else {
      let mut set = tokio::task::JoinSet::new();
      for i in batch {
        set.spawn(execute_step_body(
          state.clone(),
          run.clone(),
          run_id.clone(),
          steps[i].clone(),
          offset + i,
          scope_services.clone(),
          verify,
          manual_gateway.clone(),
          actor.clone(),
          cancel.clone(),
          None,
        ));
      }
      while let Some(res) = set.join_next().await {
        match res {
          Ok((step_failed, svc)) => {
            if step_failed {
              failed = true;
            }
            if let Some(svc) = svc {
              deployed.insert(svc);
            }
          }
          Err(err) => {
            tracing::error!("[{run_id}] 并发步骤任务异常：{err}");
            failed = true;
          }
        }
      }
    }
  }
  if failed || cancel.is_cancelled() {
    recover_skipped_migrations(&state, &run, &steps, offset).await;
  }
  let final_run = {
    let mut r = lock(&run);
    r.status = if cancel.is_cancelled() {
      RunStatus::Cancelled
    } else if failed {
      RunStatus::Failed
    } else {
      RunStatus::Succeeded
    };
    r.finished_at = Some(Utc::now());
    r.clone()
  };
  if let Some(guard) = &guard {
    guard.finish_silence(final_run.status == RunStatus::Succeeded);
  }
  if let Err(e) =
    persist(&state, &final_run, scope_services.as_deref()).await
  {
    tracing::error!("保存执行记录 {run_id} 失败：{e}");
  } else if steps
    .iter()
    .any(|step| matches!(step.step, Step::Cloud { .. }))
  {
    clear_cloud(&state, &run_id).await;
  }
  let event_services: Vec<String> = steps
    .iter()
    .flat_map(|s| run_scope::step_services(&s.step))
    .chain(scope_services.into_iter().flatten())
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
  emit_deploy_event(&state, &final_run, event_services).await;
  lock(&state.runs.active).remove(&run_id);
  tracing::info!("[{run_id}] 结束：{:?}", final_run.status);
  drop(task_guards);
  if !independent {
    drop(guard.take());
  }
  crate::armed_apply::on_run_finished(
    state.clone(),
    run_id.clone(),
    final_run.status,
  );
  crate::dns_check::after_apply(
    state.clone(),
    &steps,
    &final_run.steps[offset..],
  );
  if !deployed.is_empty() {
    tokio::spawn(async move {
      crate::updates::refresh_services(&state, deployed).await
    });
  }
  if independent { guard } else { None }
}

async fn recover_skipped_migrations(
  state: &AppState,
  run: &Arc<Mutex<Run>>,
  steps: &[StepPlan],
  offset: usize,
) {
  let snap = match snapshot::load(&state.db).await {
    Ok(snap) => snap,
    Err(e) => {
      tracing::warn!("读取待恢复的迁移失败：{e}");
      return;
    }
  };
  for (i, step) in steps.iter().enumerate() {
    let Step::ServiceUp {
      service,
      instance_id,
      ..
    } = &step.step
    else {
      continue;
    };
    let index = offset + i;
    if lock(run).steps[index].status != StepStatus::Skipped
      || check_step_instance(
        &snap.world,
        service,
        instance_id.as_deref(),
      )
      .is_err()
    {
      continue;
    }
    let Some(m) = snap.pending.migrations.get(service).filter(|m| {
      m.phase != crate::pending::MigratePhase::UpDone
        && m.payload.source_stopped
    }) else {
      continue;
    };
    let run = run.clone();
    let progress: ProgressFn = Arc::new(move |message| {
      lock(&run).steps[index]
        .log
        .push(crate::log_redact::redact_text(&message));
    });
    if crate::migrate::restart_source(
      state,
      &m.payload.from,
      service,
      &progress,
    )
    .await
      && let Err(e) =
        crate::migrate::reset_after_restart(state, service).await
    {
      progress(format!("源机已启动，更新迁移状态失败：{e}"));
    }
  }
}

/// 会改变服务现状的步骤，记进服务状态的"执行"一层。
pub(crate) fn append_step_log(
  step: &mut RunStep,
  writer: &mut crate::run_logs::StepLogWriter,
  line: &str,
) {
  let line = crate::log_redact::redact_text(line);
  for line in line.lines().chain(line.is_empty().then_some("")) {
    step.log_lines = step.log_lines.saturating_add(
      crate::run_logs::omitted_lines(line).unwrap_or(1),
    );
    writer.append(line);
    step.log.push(line.to_string());
  }
  if step.log.len() > MAX_LOG_LINES {
    step.log.drain(..step.log.len() - MAX_LOG_LINES);
    step.log_truncated = true;
  }
}

fn service_op(step: &Step) -> Option<(&str, &'static str)> {
  match step {
    Step::ServiceUp { service, .. } => Some((service, "部署")),
    Step::ServiceLimitsUpdate { job, .. } => {
      Some((&job.project, "原地更新资源上限"))
    }
    Step::Rebuild { service, .. } => Some((service, "重新构建")),
    Step::ServiceStop { service, .. } => Some((service, "停止")),
    Step::ServiceStart { service, .. } => Some((service, "启动")),
    Step::ServiceRestart { service, .. } => Some((service, "重启")),
    Step::ProjectRecover {
      service: Some(service),
      ..
    } => Some((service, "自愈")),
    Step::VolumeSync { service, .. } => Some((service, "迁移数据")),
    Step::AdoptData { job, .. } => Some((&job.service, "收编数据")),
    Step::Restore { service, .. } => Some((service, "恢复")),
    Step::ServiceDown { service, .. } => Some((service, "删除")),
    Step::PubSvcRevoke { service, .. } => {
      Some((service, "回收公共服务凭据"))
    }
    _ => None,
  }
}

/// 失败只记日志：状态显示不全不影响执行本身。
async fn record_op(
  state: &AppState,
  service: &str,
  action: &str,
  run_id: &str,
  status: OpStatus,
  error: Option<String>,
) {
  let service = service.to_string();
  let op = LastOp {
    action: action.to_string(),
    run_id: run_id.to_string(),
    status,
    at: Utc::now(),
    error,
  };
  let result = state
    .db
    .call(move |c| db::set_service_op(c, &service, &op))
    .await;
  if let Err(e) = result {
    tracing::warn!("记录服务操作失败：{e}");
  }
}
