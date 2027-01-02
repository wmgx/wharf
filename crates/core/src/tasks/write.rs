use super::*;

fn needs_task_data_lock(
  old: Option<&TaskSpec>,
  new: &TaskSpec,
) -> bool {
  let new_script = matches!(new.how, TaskKind::Script { .. });
  match old {
    None => new_script,
    Some(old) => {
      let old_script = matches!(old.how, TaskKind::Script { .. });
      let old_backup_to =
        data_backup::script_backup(old).map(|b| b.to.as_str());
      let new_backup_to =
        data_backup::script_backup(new).map(|b| b.to.as_str());
      (old_script
        && (!new_script
          || old.server != new.server
          || old_backup_to != new_backup_to))
        || (!old_script && new_script)
    }
  }
}

fn task_data_basis(
  spec: Option<&TaskSpec>,
) -> Option<(bool, &str, Option<&str>)> {
  spec.map(|s| {
    (
      matches!(s.how, TaskKind::Script { .. }),
      s.server.as_str(),
      data_backup::script_backup(s).map(|b| b.to.as_str()),
    )
  })
}

fn reject_script_server_switch(
  name: &str,
  old: Option<&TaskSpec>,
  new: &TaskSpec,
) -> Result<(), ApiError> {
  if let Some(old) = old
    && matches!(old.how, TaskKind::Script { .. })
    && old.server != new.server
  {
    let cmd =
      format!("wharf ops task set {name} --server {}", new.server);
    return Err(
      ApiError::invalid(format!(
        "脚本任务 {name} 更换执行服务器请走迁移计划，不能直接修改 server"
      ))
      .with_hint(format!(
        "执行：{cmd}（跳过迁移 /data 可加 --no-migrate-data）"
      ))
      .suggest(cmd),
    );
  }
  Ok(())
}

/// `PUT /api/tasks/{name}`：新建或修改。
pub async fn put(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<PutTaskQuery>,
  headers: axum::http::HeaderMap,
  Json(mut body): Json<serde_json::Value>,
) -> ApiResult<TaskPutResult> {
  let action = body["kind"] == "action";
  if action {
    let fields = body.as_object_mut().expect("动作参数为对象");
    fields.entry("server").or_insert_with(|| "".into());
    fields.entry("timeout_secs").or_insert_with(|| 30.into());
  }
  let keep_notify_after = body.get("notify_after").is_none();
  let keep_backup = body.get("backup").is_none();
  let mut spec: TaskSpec =
    serde_json::from_value(body).map_err(|e| {
      if action {
        ApiError::invalid("服务动作任务配置无效")
      } else {
        ApiError::invalid(format!("任务配置无效：{e}"))
      }
    })?;
  let snap = snapshot::load(&s.db).await?;
  if let Some(service) = spec.how.service()
    && let Some(server) =
      snapshot::service_runtime_server(&snap, service)
  {
    spec.server = server.to_string();
  }
  let core_server = crate::join::core_server_of(&snap);
  need_change_perm(
    &auth,
    &spec,
    &snap.world,
    core_server.as_deref(),
  )?;
  check_action_write(&auth, &spec, &snap.world)?;
  let previous =
    load_one_row(&s, &name).await?.map(|(_, spec, _)| spec);
  if keep_backup
    && let TaskKind::Script { backup, .. } = &mut spec.how
  {
    *backup = previous
      .as_ref()
      .and_then(data_backup::script_backup)
      .cloned();
  }
  if let Some(old) = &previous {
    need_change_perm(
      &auth,
      old,
      &snap.world,
      core_server.as_deref(),
    )?;
    check_action_write(&auth, old, &snap.world)?;
  }
  reject_script_server_switch(&name, previous.as_ref(), &spec)?;
  let admin = auth.has(Perm::Admin);
  let guarded = action
    || previous
      .as_ref()
      .is_some_and(|old| matches!(old.how, TaskKind::Action { .. }));
  if guarded {
    check_cli(
      &headers,
      std::iter::once(&spec).chain(previous.iter()),
    )?;
  }
  if action && spec.limits.is_some() {
    return Err(
      ApiError::invalid("服务动作不支持容器资源限制").into(),
    );
  }
  validate_task_refs(
    &auth,
    &name,
    &snap.world,
    crate::missing_refs::task_texts(&spec.how).map(|(_, text)| text),
  )?;
  let defaults = snap
    .world
    .servers
    .get(&spec.server)
    .and_then(|server| server.settings.task_limits.as_ref());
  let effective = effective_task_limits(&spec, defaults)?;
  if effective.is_some() {
    s.hub.task_limits_conn_id(&spec.server)?;
  }
  if let Some(limits) = &mut spec.limits {
    limits.normalize();
    if limits.is_empty() {
      spec.limits = None;
    }
  }
  validate(&name, &spec, &snap)?;
  let _runtime = crate::task_runtimes::reference(&spec.how)
    .map(|env| {
      s.locks.acquire(
        crate::locks::LockSpec::TaskRuntime(env.into(), None),
        "保存任务运行环境",
      )
    })
    .transpose()?;
  let lock_data = needs_task_data_lock(previous.as_ref(), &spec);
  let _data_lock = if lock_data {
    Some(s.locks.acquire(
      crate::locks::LockSpec::apply([format!(
        "{TASK_DATA_PREFIX}{name}"
      )]),
      "保存定时任务",
    )?)
  } else {
    None
  };
  let old_cli = crate::api::cli_api(&headers) == Some(2);
  let task_name_for_cooldown = name.clone();
  let result = s.db.call(move |c| {
    let mut spec = spec;
    crate::task_runtimes::validate_task(c,&spec.how)?;
    crate::secret_policy::validate_task_restrictions(
      &name, &spec.how, &crate::secret_restrictions::load(c)?,
    )?;
    let rows = load_rows(c)?;
    let old = rows.iter().find(|(n, _, _)| n == &name).map(|(_, spec, _)| spec);
    if keep_backup
      && let TaskKind::Script { backup, .. } = &mut spec.how
    {
      *backup = old.and_then(data_backup::script_backup).cloned();
    }
    reject_script_server_switch(&name, old, &spec)?;
    if (lock_data || needs_task_data_lock(old, &spec))
      && task_data_basis(old) != task_data_basis(previous.as_ref())
    {
      return Err(ApiError::new(ErrorCode::Conflict, "任务配置已变更"));
    }
    let _guard = if guarded || old.is_some_and(|s| matches!(s.how, TaskKind::Action { .. })) {
      if previous.as_ref() != old {
        return Err(ApiError::new(ErrorCode::Conflict,"任务配置已变更"));
      }
      Some(RunGuard::acquire(&name).ok_or_else(||ApiError::new(ErrorCode::Busy,"任务仍在运行"))?)
    } else {None};
    if keep_notify_after {
      spec.notify_after = old.and_then(|s| s.notify_after);
    }
    if old_cli && old.is_some_and(|old| (old.limits.is_some() && spec.limits.is_none())
      || (old.inherit_server_limits && !spec.inherit_server_limits)
      || (old.expect_output.is_some() && spec.expect_output.is_none())
      || (old.warn_if_empty && !spec.warn_if_empty)
      || (old.notify_on_change && !spec.notify_on_change)
      || (crate::task_runtimes::reference(&old.how).is_some() && crate::task_runtimes::reference(&spec.how).is_none()))
    {
      return Err(crate::api::old_cli_runtime_options());
    }
    let warnings = Vec::new();
    if query.rotate_token {
      rotate_task_token(&mut spec.how)?;
    }
    if let TaskKind::Ping { token, .. } = &mut spec.how && token.is_empty() {
      *token = old.filter(|s| matches!(s.how, TaskKind::Ping { .. }))
        .and_then(task_token).map(str::to_string).unwrap_or_else(crate::auth::new_token);
    }
    if let TaskKind::Script { hook, .. } = &mut spec.how {
      let prior = old.filter(|s| matches!(s.how, TaskKind::Script { .. }))
        .and_then(task_token).map(str::to_string);
      *hook = next_hook(prior, hook.take());
    }
    if let Some(token) = task_token(&spec) {
      let used = rows.iter().any(|(n, other, _)| n != &name && task_token(other) == Some(token));
      validate_task_token(token, old.and_then(task_token), used)?;
    }
    let text = if action && admin {
      let mut stored = serde_json::to_value(&spec).map_err(db::json_err)?;
      stored["_action_admin"] = true.into();
      stored.to_string()
    } else {
      serde_json::to_string(&spec).map_err(db::json_err)?
    };
    let tx = c.transaction().map_err(sql_err)?;
    tx.execute(
      "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
       ON CONFLICT (name) DO UPDATE SET spec = excluded.spec, updated_at = excluded.updated_at, version = tasks.version + 1",
      params![name, text, now_ms()],
    ).map_err(sql_err)?;
    if matches!(spec.how, TaskKind::Script { .. })
      && old.is_none_or(|o| {
        !matches!(o.how, TaskKind::Script { .. })
          || o.server != spec.server
      })
    {
      tx.execute(
        "DELETE FROM cleanups WHERE service = ?1 AND server = ?2",
        params![format!("{TASK_DATA_PREFIX}{name}"), spec.server],
      )
      .map_err(sql_err)?;
    }
    if !spec.enabled || !spec.notify {
      crate::db::set_setting(&tx, &task_notice_key(&name), None)?;
    }
    if !spec.notify_on_change {
      crate::db::set_setting(&tx, &task_output_hash_key(&name), None)?;
    }
    tx.commit().map_err(sql_err)?;
    index_hooks(&load_rows(c)?);
    Ok(TaskPutResult { spec, warnings })
  }).await?;
  if lock_data {
    data_backup::clear_scheduled_cooldown_task(
      &task_name_for_cooldown,
    );
  }
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(result))
}

pub(super) fn require_confirm_task_data(
  auth: &Auth,
  name: &str,
  spec: &TaskSpec,
  data: bool,
) -> Result<(), crate::api::AppError> {
  if data
    && matches!(spec.how, TaskKind::Script { .. })
    && !auth.has(Perm::Confirm)
  {
    let have = auth
      .perms
      .iter()
      .map(|p| p.as_str())
      .collect::<Vec<_>>()
      .join(",");
    return Err(ApiError::new(ErrorCode::Forbidden, format!("永久删除定时任务 {name} 的持久数据需要 confirm 权限（当前 token 有：{have}）"))
      .with_hint("请用户在页面上操作，或在页面“设置 → CLI 与 AI 接入”换一个有 confirm 权限的 token").into());
  }
  Ok(())
}

/// 强制移除只停止调度，保留运行记录和数据。
pub(crate) fn forget(
  c: &rusqlite::Connection,
  name: &str,
) -> Result<RunGuard, ApiError> {
  let guard = RunGuard::acquire(name).ok_or_else(|| {
    ApiError::new(ErrorCode::Busy, format!("任务 {name} 仍在运行"))
  })?;
  c.execute("DELETE FROM tasks WHERE name = ?1", [name])
    .map_err(sql_err)?;
  data_backup::delete_http_secrets_in_tx(c, name)?;
  data_backup::clear_scheduled_cooldown_task(name);
  crate::db::set_setting(c, &task_notice_key(name), None)?;
  crate::db::set_setting(c, &task_output_hash_key(name), None)?;
  Ok(guard)
}

/// `DELETE /api/tasks/{name}`：连运行记录一起删。
pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<RemoveQuery>,
) -> ApiResult<serde_json::Value> {
  let spec = load_one(&s, &name).await?;
  let snap = snapshot::load(&s.db).await?;
  need_change_perm(
    &auth,
    &spec,
    &snap.world,
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  require_confirm_task_data(&auth, &name, &spec, q.data)?;
  let is_script = matches!(spec.how, TaskKind::Script { .. });
  let _data_lock = if is_script {
    Some(s.locks.acquire(
      crate::locks::LockSpec::apply([format!(
        "{TASK_DATA_PREFIX}{name}"
      )]),
      "删除定时任务",
    )?)
  } else {
    None
  };
  let _guard = RunGuard::acquire(&name).ok_or_else(|| {
    ApiError::new(ErrorCode::Busy, "任务仍在运行，结束后再删除")
  })?;
  if is_script {
    let fresh = load_one(&s, &name).await?;
    if fresh.server != spec.server
      || !matches!(fresh.how, TaskKind::Script { .. })
    {
      return Err(
        ApiError::new(ErrorCode::Conflict, "任务配置已变更").into(),
      );
    }
  }
  if matches!(spec.how, TaskKind::Action { .. })
    && load_one(&s, &name).await? != spec
  {
    return Err(
      ApiError::new(ErrorCode::Conflict, "任务配置已变更").into(),
    );
  }
  // 先在持锁期间完成远端持久化目录删除，失败时保留数据库记录以便用户重试。
  if q.data && is_script {
    let result: wharf_api_types::agent::RemoveDataResult = s
      .hub
      .call(
        &spec.server,
        AgentOp::RemoveData {
          service: format!("{TASK_DATA_PREFIX}{name}"),
        },
        Duration::from_secs(30),
        None,
        &CancellationToken::new(),
      )
      .await?;
    if !result.removed {
      return Err(ApiError::new(ErrorCode::Conflict, format!("未能删除任务数据 /srv/{TASK_DATA_PREFIX}{name}：仍有容器挂载（{}）", result.blocked_by.join("、"))).into());
    }
  }
  let task_name = name.clone();
  let task_server = spec.server.clone();
  let mut servers: std::collections::BTreeSet<String> = s.db.call(move |c| {
    let tx = c.transaction().map_err(sql_err)?;
    let servers = {
      let mut stmt = tx.prepare(
        "SELECT DISTINCT json_extract(artifacts, '$.server') FROM task_runs WHERE task = ?1 AND artifacts IS NOT NULL"
      ).map_err(sql_err)?;
      stmt.query_map([&name], |r| r.get(0)).and_then(Iterator::collect).map_err(sql_err)?
    };
    tx.execute("DELETE FROM tasks WHERE name = ?1", params![name]).map_err(sql_err)?;
    tx.execute("DELETE FROM task_runs WHERE task = ?1", params![name]).map_err(sql_err)?;
    if is_script {
      data_backup::delete_http_secrets_in_tx(&tx, &name)?;
    }
    if q.data && is_script {
      tx.execute(
        "DELETE FROM cleanups WHERE service = ?1 AND server = ?2",
        params![format!("{TASK_DATA_PREFIX}{name}"), task_server],
      )
      .map_err(sql_err)?;
    }
    crate::db::set_setting(&tx, &task_notice_key(&name), None)?;
    crate::db::set_setting(&tx, &task_output_hash_key(&name), None)?;
    tx.commit().map_err(sql_err)?;
    index_hooks(&load_rows(c)?);
    Ok(servers)
  }).await?;
  servers.insert(spec.server.clone());
  data_backup::clear_scheduled_cooldown_task(&task_name);
  artifacts::prune(&s, &task_name, &servers).await;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(serde_json::json!({ "ok": true })))
}

pub(super) fn rotate_task_token(
  kind: &mut TaskKind,
) -> Result<(), ApiError> {
  let token = match kind {
    TaskKind::Ping { token, .. }
    | TaskKind::Script {
      hook: Some(token), ..
    } => token,
    _ => {
      return Err(ApiError::invalid(
        "只有开启了 --hook 的脚本任务或 --ping 外部报到任务支持轮换口令",
      ));
    }
  };
  *token = crate::auth::new_token();
  Ok(())
}
