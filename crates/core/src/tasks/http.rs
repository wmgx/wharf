use super::*;

/// `GET /api/tasks`
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: axum::http::HeaderMap,
) -> ApiResult<Vec<TaskView>> {
  auth.require(Perm::Read)?;
  let views = build_views(&s, &auth, None, false).await?;
  check_cli(&headers, views.iter().map(|t| &t.spec))?;
  Ok(Json(views))
}

/// 单任务详情才测持久目录，失败不影响读取配置。
pub async fn get(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<TaskQuery>,
  headers: axum::http::HeaderMap,
) -> ApiResult<TaskView> {
  auth.require(Perm::Read)?;
  let mut task = build_views(&s, &auth, Some(&name), q.reveal)
    .await?
    .pop()
    .ok_or_else(|| {
      if let Some(allowed) = &auth.services {
        crate::token_scope::forbidden(&auth.name, allowed, "")
      } else {
        ApiError::not_found(format!("没有定时任务 {name}"))
      }
    })?;
  check_cli(&headers, std::iter::once(&task.spec))?;
  if matches!(task.spec.how, TaskKind::Script { .. }) {
    let disks: Result<Vec<ServiceDisk>, _> = s
      .hub
      .call(
        &task.spec.server,
        AgentOp::DiskUsage {
          services: vec![format!("{TASK_DATA_PREFIX}{name}")],
        },
        Duration::from_secs(30),
        None,
        &CancellationToken::new(),
      )
      .await;
    task.data_bytes =
      disks.ok().and_then(|v| v.first().map(|d| d.data));
  }
  Ok(Json(task))
}

/// `POST /api/tasks/{name}/run`：立即运行，返回运行记录 id。
pub async fn run_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<RunQuery>,
  body: Option<Json<RunTaskRequest>>,
) -> ApiResult<serde_json::Value> {
  let spec = load_one(&s, &name).await?;
  let snap = snapshot::load(&s.db).await?;
  need_change_perm(
    &auth,
    &spec,
    &snap.world,
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  if matches!(spec.how, TaskKind::Ping { .. }) {
    return Err(
      ApiError::invalid(format!(
        "{name} 由外部运行，Wharf 不能替它跑"
      ))
      .with_hint("在运行它的机器上手动跑一次脚本")
      .into(),
    );
  }
  check_action_write(&auth, &spec, &snap.world)?;
  let mut request =
    body.map_or_else(RunTaskRequest::default, |body| body.0);
  request.read_only = query.read_only || !auth.has(Perm::Admin);
  if !request.env.is_empty() {
    if matches!(spec.how, TaskKind::Action { .. }) {
      return Err(
        ApiError::invalid("服务动作不支持临时环境变量").into(),
      );
    }
    if matches!(spec.how, TaskKind::Host { .. }) {
      return Err(
        ApiError::invalid("宿主机任务不支持临时 --env")
          .with_hint("将变量写进命令，或使用脚本/容器任务")
          .into(),
      );
    }
    validate_run_env(&request.env)?;
    if spec.use_egress {
      wharf_api_types::egress::workload_env(
        "127.0.0.1",
        "",
        &mut request.env.clone(),
      )?;
    }
    crate::secret_policy::validate_task_env(
      &name,
      request.env.values().map(String::as_str),
      &snap.secret_restrictions,
    )?;
  }
  validate_task_refs(
    &auth,
    &name,
    &snap.world,
    crate::missing_refs::task_texts(&spec.how)
      .filter(|(field, _)| {
        field
          .strip_prefix("env.")
          .is_none_or(|key| !request.env.contains_key(key))
      })
      .map(|(_, text)| text)
      .chain(request.env.values().map(String::as_str)),
  )?;
  let (id, busy) = start_with_guard(
    &s,
    &name,
    spec,
    "manual",
    None,
    RunGuard::acquire(&name),
    request,
  )
  .await?;
  Ok(Json(
    serde_json::json!({ "id": id, "task": name, "status": if busy { "skipped" } else { "running" } }),
  ))
}

/// `GET /api/tasks/{name}/runs`
pub async fn runs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<RunsQuery>,
) -> ApiResult<Vec<TaskRunView>> {
  check_run_scope(&s, &auth, &name).await?;
  let limit = q.limit.clamp(1, KEEP_RUNS);
  let visible = visible_services(&auth)?;
  let rows = s
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(&format!(
          "SELECT {RUN_COLS} FROM task_runs WHERE task = ?1 AND (?3 IS NULL OR service IN (SELECT value FROM json_each(?3))) ORDER BY id DESC LIMIT ?2"
        ))
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![name, limit, visible], run_view)
        .map_err(sql_err)?;
      rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  Ok(Json(rows))
}

async fn check_run_scope(
  s: &AppState,
  auth: &Auth,
  name: &str,
) -> Result<(), crate::api::AppError> {
  auth.require(Perm::Read)?;
  if name.starts_with("@restart/") {
    return Err(ApiError::not_found("没有这个定时任务").into());
  }
  if let Some(allowed) = &auth.services {
    match load_one(s, name).await {
      Ok(spec)
        if spec
          .how
          .service()
          .is_some_and(|s| allowed.contains(s)) => {}
      Err(error) if error.code != ErrorCode::NotFound => {
        return Err(error.into());
      }
      _ => {
        return Err(
          crate::token_scope::forbidden(&auth.name, allowed, "")
            .into(),
        );
      }
    }
  }
  Ok(())
}

pub async fn run_detail(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path((name, id)): Path<(String, i64)>,
) -> ApiResult<TaskRunView> {
  check_run_scope(&s, &auth, &name).await?;
  let visible = visible_services(&auth)?;
  Ok(Json(s.db.call(move |c| {
    c.query_row(
      &format!("SELECT {RUN_COLS} FROM task_runs WHERE task = ?1 AND id = ?2 AND (?3 IS NULL OR service IN (SELECT value FROM json_each(?3)))"),
      params![name, id, visible], run_view,
    ).optional().map_err(sql_err)?.ok_or_else(|| {
      ApiError::not_found(format!("定时任务 {name} 没有运行记录 #{id}"))
        .with_hint(format!("只保留最近 50 条记录，查看列表：wharf ops task logs {name}"))
    })
  }).await?))
}

pub async fn cancel_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
  let (name, status): (String, String) = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT task, status FROM task_runs WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| {
        ApiError::not_found(format!("没有运行记录 #{id}"))
      })
    })
    .await?;
  let spec = load_one(&s, &name).await?;
  let snap = snapshot::load(&s.db).await?;
  need_change_perm(
    &auth,
    &spec,
    &snap.world,
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  if dec(&status) != TaskStatus::Running {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "运行记录 #{id} 已结束（{}），不能取消",
          status_text(dec(&status))
        ),
      )
      .into(),
    );
  }
  let active = RUNNING
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .get(&name)
    .filter(|run| run.id == id)
    .cloned();
  if let Some(run) = active {
    run.cancel.cancel();
  } else {
    s.db.call(move |c| {
      let changed = c.execute(
        "UPDATE task_runs SET status = 'cancelled', ended_at = ?2, output = '已手动取消' WHERE id = ?1 AND status = 'running'",
        params![id, now_ms()],
      ).map_err(sql_err)?;
      if changed == 0 {
        return Err(ApiError::new(ErrorCode::Conflict, format!("运行记录 #{id} 已结束")));
      }
      Ok(())
    }).await?;
  }
  Ok(Json(
    serde_json::json!({ "id": id, "task": name, "cancelled": true }),
  ))
}

/// 公开触发地址只按口令查找，不泄露任务是否存在。
pub async fn hook(
  State(s): State<Arc<AppState>>,
  Path(token): Path<String>,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  request: Request<Body>,
) -> Result<Response, crate::api::AppError> {
  let source = crate::login::client_key(peer.ip(), request.headers());
  if HOOK_FAILS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .blocked(&source, 30)
  {
    return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
  }
  let hash = crate::auth::hash_token(&token);
  let name = HOOK_INDEX
    .read()
    .unwrap_or_else(|e| e.into_inner())
    .get(&hash)
    .cloned();
  let found = if let Some(name) = name {
    s.db
      .call(move |c| {
        let row: Option<String> = c
          .query_row(
            "SELECT spec FROM tasks WHERE name = ?1",
            [&name],
            |r| r.get(0),
          )
          .optional()
          .map_err(sql_err)?;
        Ok(
          row
            .and_then(|row| {
              serde_json::from_str::<TaskSpec>(&row).ok()
            })
            .map(|spec| (name, spec)),
        )
      })
      .await?
  } else {
    None
  };
  let Some((name, spec)) = found.filter(|(_, spec)| {
    spec.enabled && matches!(&spec.how, TaskKind::Script { hook: Some(t), .. } if !t.is_empty() && constant_time_eq(t, &token))
  }) else {
    let allowed = HOOK_FAILS.lock().unwrap_or_else(|e| e.into_inner()).record(&source, 30);
    return Ok(if allowed { StatusCode::NOT_FOUND } else { StatusCode::TOO_MANY_REQUESTS }.into_response());
  };
  let Some(guard) = RunGuard::acquire(&name) else {
    return Ok(StatusCode::CONFLICT.into_response());
  };
  if !HOOKS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .record(&hash, 30)
  {
    return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
  }
  let method = request.method().to_string();
  let query = request.uri().query().unwrap_or_default().to_string();
  let body = match to_bytes(request.into_body(), 1024 * 1024).await {
    Ok(body) => body,
    Err(_) => {
      return Ok(StatusCode::PAYLOAD_TOO_LARGE.into_response());
    }
  };
  let input = TaskInput {
    method,
    query,
    body: STANDARD.encode(body),
  };
  let (id, _) = start_with_guard(
    &s,
    &name,
    spec,
    "hook",
    Some(input),
    Some(guard),
    RunTaskRequest::default(),
  )
  .await?;
  Ok(
    (StatusCode::ACCEPTED, Json(serde_json::json!({ "run": id })))
      .into_response(),
  )
}
