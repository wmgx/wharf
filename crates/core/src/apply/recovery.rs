use super::*;

/// 控制面重启时，把上次没执行完的记录标为失败，不留下"一直在执行"。
pub async fn recover(state: &AppState) -> Result<(), ApiError> {
  state.db.call(|c| db::interrupt_service_ops(c)).await?;
  let rows: Vec<(String, String)> = state
    .db
    .call(|c| {
      let mut stmt = c
        .prepare("SELECT id, body FROM runs WHERE status = 'running'
           AND NOT EXISTS (SELECT 1 FROM settings WHERE key IN ('cloud.firewall.' || runs.id, 'cloud.power.' || runs.id))")
        .map_err(sql_err)?;
      let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sql_err)?;
      rows.collect::<Result<_, _>>().map_err(sql_err)
    })
    .await?;
  for (id, body) in rows {
    let mut stored: StoredRun =
      serde_json::from_str(&body).map_err(json_err)?;
    let run = &mut stored.run;
    for step in &mut run.steps {
      if matches!(
        step.status,
        StepStatus::Running | StepStatus::Pending
      ) {
        step.status = StepStatus::Skipped;
        step.error = Some(ApiError::new(
          ErrorCode::Cancelled,
          "控制面重启，执行中断",
        ));
      }
    }
    run.status = RunStatus::Failed;
    run.finished_at = Some(Utc::now());
    let data = state.data_dir.clone();
    let interrupted = id.clone();
    let _ = tokio::task::spawn_blocking(move || {
      crate::run_logs::seal_run_dir(&data, &interrupted)
    })
    .await;
    persist(state, &stored.run, stored.scope_services.as_deref())
      .await?;
    emit_deploy_event(
      state,
      &stored.run,
      stored.scope_services.unwrap_or_default(),
    )
    .await;
    tracing::warn!("执行记录 {id} 因控制面重启而中断");
  }
  Ok(())
}

// 有云端恢复日志的执行不能由普通中断处理判为失败。等控制面启动后再检查新连接。
pub async fn recover_cloud(
  state: &Arc<AppState>,
) -> Result<(), ApiError> {
  let pending = state
    .db
    .call(|c| {
      let mut pending = Vec::new();
      for (prefix, power) in
        [("cloud.firewall.", false), ("cloud.power.", true)]
      {
        pending.extend(
          db::settings_with_prefix(c, prefix)?
            .into_keys()
            .map(|id| (id, power)),
        );
      }
      Ok(pending)
    })
    .await?;
  for (id, power) in pending {
    let run = load_run(state, &id).await?;
    if run.status.finished() {
      clear_cloud(state, &id).await;
      continue;
    }
    let state = state.clone();
    let cancel = CancellationToken::new();
    let shared = Arc::new(Mutex::new(run));
    lock(&state.runs.active).insert(
      id.clone(),
      ActiveRun {
        deploy_connections: HashMap::new(),
        scope_services: None,
        run: shared.clone(),
        cancel: cancel.clone(),
      },
    );
    tokio::spawn(async move {
      let _write = loop {
        if let Some(w) =
          state.core_move.background_write("恢复云操作")
        {
          break w;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
      };
      let progress: ProgressFn = {
        let shared = shared.clone();
        Arc::new(move |line| {
          if let Some(step) = lock(&shared).steps.last_mut() {
            step.log.push(crate::log_redact::redact_text(&line));
            step.log_lines += 1;
          }
        })
      };
      let result = if power {
        crate::cloud::power::resume(&state, &id, progress, &cancel)
          .await
      } else {
        crate::cloud::firewall::resume(&state, &id, progress, &cancel)
          .await
      };
      let run = {
        let mut run = lock(&shared);
        run.status = if result.is_ok() {
          RunStatus::Succeeded
        } else {
          RunStatus::Failed
        };
        run.finished_at = Some(Utc::now());
        if let Some(step) = run.steps.last_mut() {
          step.status = if result.is_ok() {
            StepStatus::Done
          } else {
            StepStatus::Failed
          };
          step.error =
            result.err().map(crate::log_redact::redact_error);
          step.finished_at = Some(Utc::now());
        }
        run.clone()
      };
      if let Err(e) = persist(&state, &run, None).await {
        tracing::error!("恢复执行 {id} 写入失败：{e}");
      } else {
        clear_cloud(&state, &id).await;
      }
      lock(&state.runs.active).remove(&id);
      emit_deploy_event(&state, &run, vec![]).await;
    });
  }
  Ok(())
}

pub(super) async fn clear_cloud(s: &AppState, id: &str) {
  let run = id.to_owned();
  if let Err(e) = s
    .db
    .call(move |c| {
      db::set_setting(c, &format!("cloud.power.{run}"), None)?;
      if !crate::cloud::firewall::is_unconfirmed(c, &run)? {
        db::set_setting(c, &format!("cloud.firewall.{run}"), None)?;
      }
      Ok(())
    })
    .await
  {
    tracing::error!("清理云操作 {id} 恢复记录失败：{e}");
  }
}
