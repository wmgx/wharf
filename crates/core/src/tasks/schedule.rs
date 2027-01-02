use super::*;

const TICK: Duration = Duration::from_secs(15);

pub(super) const MAX_RETRY_WINDOW_MINS: i64 = 15;

/// `tick` 成功后推进 `checked`；失败时保留上次检查点（最多回看 15 分钟），
/// 避免数据库瞬断导致当分钟到点的定时任务被静默吞掉。
pub(super) fn next_checked(
  checked: DateTime<Utc>,
  now: DateTime<Utc>,
  ok: bool,
) -> DateTime<Utc> {
  if ok {
    now
  } else {
    checked
      .max(now - chrono::Duration::minutes(MAX_RETRY_WINDOW_MINS))
  }
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    let mut checked = minute_floor(Utc::now());
    tokio::time::sleep(Duration::from_secs(30)).await;
    loop {
      let now = minute_floor(Utc::now());
      let mut advance = true;
      if let Some(_write) =
        state.core_move.background_write("定时任务")
        && !state.is_safe_mode()
      {
        match tick(&state, checked, now).await {
          Ok(()) => {
            crate::core_status::record_loop("tasks", true, None);
          }
          Err(e) => {
            tracing::warn!("检查定时任务失败：{e}");
            crate::core_status::record_loop(
              "tasks",
              false,
              Some(e.message),
            );
            advance = false;
          }
        }
      }
      checked = next_checked(checked, now, advance);
      tokio::time::sleep(TICK).await;
    }
  });
}

/// `(after, until]` 之间每一分钟到点的任务各跑一次。
pub(super) async fn tick(
  state: &Arc<AppState>,
  after: DateTime<Utc>,
  until: DateTime<Utc>,
) -> Result<(), ApiError> {
  let resumed_at = state
    .resumed_at
    .get()
    .copied()
    .map(minute_floor)
    .unwrap_or(DateTime::<Utc>::MIN_UTC);
  let after = after.max(resumed_at);
  let rows = load(state).await?;
  let offset =
    state.db.call(|c| crate::config_api::offset(c)).await?;
  if let Err(error) =
    restart_schedule::tick(state, after, until, resumed_at, offset)
      .await
  {
    tracing::warn!("检查定时重启失败：{error}");
  }
  let snap = if rows
    .iter()
    .any(|(_, spec, _)| spec.enabled && spec.how.service().is_some())
  {
    Some(snapshot::load(&state.db).await?)
  } else {
    None
  };
  for (name, spec, updated_at) in rows {
    if !spec.enabled || spec.schedule.is_empty() {
      continue;
    }
    let Ok(cron) = Cron::parse(&spec.schedule) else {
      continue;
    };
    let cron = cron.with_offset(offset);
    if let TaskKind::Ping { grace_mins, .. } = spec.how {
      if until > after {
        crate::ping::check_due(
          state,
          &name,
          &spec,
          &cron,
          grace_mins,
          after.max(
            resumed_at
              + chrono::Duration::minutes(i64::from(grace_mins)),
          ),
          until,
        )
        .await;
      }
      continue;
    }
    let stopped = snap
      .as_ref()
      .and_then(|snap| should_skip_stopped(&spec, &snap.world));
    let service =
      snap.as_ref().and_then(|snap| run_service(&spec, snap));
    let target = service
      .zip(snap.as_ref())
      .map_or(Ok(spec.server.as_str()), |((name, _), snap)| {
        exec_target(snap, name)
      });
    let online = target
      .as_ref()
      .is_ok_and(|server| state.hub.is_online(server));
    let action = matches!(spec.how, TaskKind::Action { .. });
    let read = action
      && snap
        .as_ref()
        .and_then(|s| scheduled::effect(&s.world, &spec.how))
        == Some(Effect::Read);
    if until > after
      && let Some(due) =
        cron.next_after(after).filter(|t| *t <= until)
    {
      // 上轮可能在后续任务落库时失败。不能把已经执行的写动作再发一次。
      if action
        && !read
        && (due < until || scheduled_since(state, &name, due).await?)
      {
        continue;
      }
      if let Some(service) = stopped {
        record_skipped(
          state,
          &name,
          "schedule",
          service,
          snap.as_ref().expect("容器任务有快照"),
        )
        .await?;
        continue;
      }
      if spec.catch_up_mins.is_none()
        || online
        || target.is_err()
        || (action && !read)
      {
        start(state, &name, spec, "schedule", None).await?;
        continue;
      }
    }
    if action && !read {
      continue;
    }
    let Some(window) = spec.catch_up_mins else {
      continue;
    };
    let grace = chrono::Duration::minutes(i64::from(window));
    if let Some(due) = cron.prev_at_or_before(until, window)
      && due > resumed_at
      && due.timestamp_millis() >= updated_at
      && (stopped.is_some() || online)
      && let Some(guard) = RunGuard::acquire(&name)
      && !scheduled_since(state, &name, due).await?
    {
      if let Some(service) = stopped {
        record_skipped(
          state,
          &name,
          "catch_up",
          service,
          snap.as_ref().expect("容器任务有快照"),
        )
        .await?;
      } else {
        start_with_guard(
          state,
          &name,
          spec,
          "catch_up",
          None,
          Some(guard),
          RunTaskRequest::default(),
        )
        .await?;
      }
      continue;
    }
    if until > after
      && let Some(due) =
        cron.next_after((after - grace).max(resumed_at))
      && due + grace <= until
      && due.timestamp_millis() >= updated_at
      && !scheduled_since(state, &name, due).await?
    {
      let server = match target {
        Ok(server) => server,
        Err(reason) => {
          let (id, _) = insert_run_at(
            state,
            &name,
            (TaskStatus::Skipped, ""),
            "catch_up",
            due.timestamp_millis(),
            service,
            None,
          )
          .await?;
          finish(
            state,
            id,
            TaskStatus::Skipped,
            None,
            &reason,
            None,
            None,
          )
          .await;
          continue;
        }
      };
      let output = format!(
        "错过计划时间 {}，在 {window} 分钟宽限内服务器 {} 未补跑",
        due.with_timezone(&offset).format("%H:%M"),
        server,
      );
      // 这条记录对应未执行的旧计划点，用实际写入时间会挡住后续补跑。
      let (id, _) = insert_run_at(
        state,
        &name,
        (TaskStatus::Failed, ""),
        "catch_up",
        due.timestamp_millis(),
        service,
        None,
      )
      .await?;
      finish(
        state,
        id,
        TaskStatus::Failed,
        None,
        &output,
        None,
        None,
      )
      .await;
      let state = state.clone();
      let server = server.to_string();
      tokio::spawn(async move {
        let Some(_write) =
          state.core_move.background_write("通知定时任务补跑失败")
        else {
          return;
        };
        notify_result(
          &state,
          &name,
          id,
          TaskStatus::Failed,
          &output,
          Some(&server),
        )
        .await;
      });
    }
  }
  Ok(())
}

pub(super) fn should_skip_stopped<'a>(
  spec: &'a TaskSpec,
  world: &crate::world::World,
) -> Option<&'a str> {
  if spec.skip_if_stopped
    && let Some(service) = spec.how.service()
    && world.services.get(service).is_some_and(|r| r.spec.stopped)
  {
    return Some(service);
  }
  None
}

async fn record_skipped(
  state: &AppState,
  name: &str,
  trigger: &str,
  service: &str,
  snap: &snapshot::Snapshot,
) -> Result<(), ApiError> {
  let instance = snap
    .world
    .services
    .get(service)
    .map(|row| row.instance_id.as_str());
  let id = insert_run(
    state,
    name,
    TaskStatus::Skipped,
    trigger,
    Some((service, instance)),
  )
  .await?;
  finish(
    state,
    id,
    TaskStatus::Skipped,
    None,
    &format!("服务 {service} 已停止，按 skip_if_stopped 跳过"),
    None,
    None,
  )
  .await;
  Ok(())
}

pub(super) async fn scheduled_since(
  state: &AppState,
  name: &str,
  due: DateTime<Utc>,
) -> Result<bool, ApiError> {
  let name = name.to_string();
  state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT EXISTS(SELECT 1 FROM task_runs WHERE task = ?1
       AND trigger IN ('schedule', 'catch_up') AND started_at >= ?2)",
        params![name, due.timestamp_millis()],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
}

/// 记一条运行记录并在后台执行，返回记录 id。上一次还没跑完时记为跳过。
async fn start(
  state: &Arc<AppState>,
  name: &str,
  spec: TaskSpec,
  trigger: &str,
  input: Option<TaskInput>,
) -> Result<(i64, bool), ApiError> {
  start_with_guard(
    state,
    name,
    spec,
    trigger,
    input,
    RunGuard::acquire(name),
    RunTaskRequest::default(),
  )
  .await
}

pub(crate) fn exec_target<'a>(
  snap: &'a snapshot::Snapshot,
  service: &str,
) -> Result<&'a str, String> {
  if !snap.world.services.contains_key(service) {
    return Err(format!("服务 {service} 已不存在，跳过本次执行"));
  }
  if let Some(migration) = snap.pending.migrations.get(service) {
    if migration.phase == crate::pending::MigratePhase::UpDone {
      return Ok(&migration.payload.to);
    }
    return Err(format!("服务 {service} 正在迁移中，跳过本次执行"));
  }
  snap
    .deployed
    .get(service)
    .map(String::as_str)
    .ok_or_else(|| format!("服务 {service} 尚未部署，跳过本次执行"))
}

fn run_service<'s>(
  spec: &'s TaskSpec,
  snap: &'s snapshot::Snapshot,
) -> Option<(&'s str, Option<&'s str>)> {
  let service = spec.how.service()?;
  Some((
    service,
    snap
      .world
      .services
      .get(service)
      .map(|row| row.instance_id.as_str()),
  ))
}

fn same_except_server(a: &TaskSpec, b: &TaskSpec) -> bool {
  let mut rhs = b.clone();
  rhs.server.clone_from(&a.server);
  *a == rhs
}

pub(super) async fn start_with_guard(
  state: &Arc<AppState>,
  name: &str,
  spec: TaskSpec,
  trigger: &str,
  input: Option<TaskInput>,
  guard: Option<RunGuard>,
  mut request: RunTaskRequest,
) -> Result<(i64, bool), ApiError> {
  let spec = if guard.is_some() {
    let latest = load_one_row(state, name).await?.map(|(_, s, _)| s);
    match trigger {
      "schedule" | "catch_up" => {
        let Some(latest) = latest else {
          return Ok((0, true));
        };
        if !latest.enabled
          || matches!(latest.how, TaskKind::Ping { .. })
        {
          return Ok((0, true));
        }
        latest
      }
      "hook" => {
        let expected = task_token(&spec);
        let Some(latest) = latest.filter(|fresh| {
          fresh.enabled
            && matches!(
              (&fresh.how, expected),
              (TaskKind::Script { hook: Some(t), .. }, Some(old))
                if !t.is_empty() && constant_time_eq(t, old)
            )
        }) else {
          return Err(ApiError::not_found("触发地址无效"));
        };
        if !same_except_server(&spec, &latest) {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "任务配置已变更，请重试",
          ));
        }
        latest
      }
      "manual" => {
        let Some(latest) = latest else {
          return Err(
            ApiError::not_found(format!("没有定时任务 {name}"))
              .with_hint("wharf ops task ls"),
          );
        };
        if !same_except_server(&spec, &latest)
          || (latest.server != spec.server
            && crate::host_access::assess(
              crate::host_access::HostTarget::Task(&latest),
            )
            .required)
        {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "任务配置已变更，请重试",
          ));
        }
        latest
      }
      _ => latest.unwrap_or(spec),
    }
  } else {
    spec
  };
  let snap = snapshot::load(&state.db).await?;
  let service = run_service(&spec, &snap);
  let action = matches!(spec.how, TaskKind::Action { .. });
  let effect = scheduled::effect(&snap.world, &spec.how);
  if effect == Some(Effect::Write)
    && (trigger == "catch_up" || request.read_only)
  {
    return Err(ApiError::invalid(
      "写动作需要单独确认，不能批量运行或补跑",
    ));
  }
  let target =
    service.map_or(Ok(spec.server.as_str()), |(name, _)| {
      if action {
        // 动作失效须进入运行记录，不能按容器未部署直接跳过。
        Ok(
          snapshot::service_runtime_server(&snap, name)
            .unwrap_or(&spec.server),
        )
      } else {
        exec_target(&snap, name)
      }
    });
  if !request.env.is_empty()
    && service.is_some()
    && let Ok(server) = &target
  {
    request.conn = Some(
      state.hub.exec_v2_conn_id(server, "容器内任务临时 --env")?,
    );
  }
  let skip = if guard.is_none() {
    let reason = RUNNING
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .get(name)
      .and_then(|run| run.reason)
      .unwrap_or("上一次还没跑完");
    Some(reason.to_string())
  } else {
    target.as_ref().err().cloned()
  };
  let status = if skip.is_some() {
    TaskStatus::Skipped
  } else {
    TaskStatus::Running
  };
  let write = state
    .core_move
    .background_write(&format!("执行任务 {name}"))
    .ok_or_else(crate::core_move::busy)?;
  let target = target.ok().map(str::to_owned);
  let state = state.clone();
  let name = name.to_string();
  let trigger = trigger.to_string();
  let (started, ready) = tokio::sync::oneshot::channel();
  let task = tokio::spawn(async move {
    let _write = write;
    let started_ms = now_ms();
    let (id, guard) = insert_run_at(
      &state,
      &name,
      (
        status,
        match effect {
          Some(Effect::Write) => WRITING,
          Some(Effect::Read) => READING,
          None => "",
        },
      ),
      &trigger,
      started_ms,
      run_service(&spec, &snap),
      guard.filter(|_| skip.is_none()),
    )
    .await?;
    if let Some(reason) = skip {
      finish(
        &state,
        id,
        TaskStatus::Skipped,
        None,
        &reason,
        None,
        None,
      )
      .await;
      let _ = started.send((id, true));
      return Ok(());
    }
    let mut spec = spec;
    spec.server = target.expect("可执行任务已有目标");
    let guard = guard.expect("任务持有运行锁");
    let cancel = guard.cancel.clone();
    let _ = started.send((id, false));
    let (status, code, output, mem_peak, artifacts) = execute(
      &state,
      (id, &name),
      &spec,
      &snap,
      input,
      &request,
      &cancel,
    )
    .await;
    let (mut status, code, mut output) =
      if cancel.is_cancelled() && effect != Some(Effect::Write) {
        (TaskStatus::Cancelled, None, "已手动取消".into())
      } else {
        (status, code, output)
      };
    if status == TaskStatus::Succeeded
      && let Some(reason) = check_output_expectation(&spec, &output)
    {
      status = TaskStatus::Failed;
      if !output.is_empty() && !output.ends_with('\n') {
        output.push('\n');
      }
      output.push_str(&reason);
    }
    let ended_ms = now_ms();
    finish(&state, id, status, code, &output, mem_peak, artifacts)
      .await;
    drop(guard);
    notify_result(
      &state,
      &name,
      id,
      status,
      &output,
      Some(&spec.server),
    )
    .await;
    if status == TaskStatus::Succeeded && !action {
      let duration_ms = (ended_ms - started_ms).max(0);
      check_duration_spike(
        &state,
        &name,
        id,
        &spec,
        duration_ms,
        Some(&spec.server),
      )
      .await;
      check_output_change(
        &state,
        &name,
        id,
        &spec,
        &output,
        Some(&spec.server),
      )
      .await;
    }
    Ok::<_, ApiError>(())
  });
  match ready.await {
    Ok(result) => Ok(result),
    Err(_) => {
      task
        .await
        .map_err(|_| ApiError::internal("启动任务异常退出"))??;
      Err(ApiError::internal("任务未返回执行编号"))
    }
  }
}
