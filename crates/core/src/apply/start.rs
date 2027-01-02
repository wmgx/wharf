use super::*;

pub(crate) async fn start_with_actor(
  state: Arc<AppState>,
  req: ApplyRequest,
  perms: &BTreeSet<Perm>,
  caller: Option<(&crate::auth::Auth, String)>,
  system_actor: &str,
) -> Result<ApplyResponse, ApiError> {
  let auth = caller.as_ref().map(|(auth, _)| *auth);
  let stored = stored_plan(&state, &req.plan_id).await?;
  let plan = &stored.body.plan;
  let force_remove = stored.body.force_remove.is_some();
  let cloud_op =
    stored.steps.iter().find_map(|entry| match &entry.step {
      Step::Cloud { operation } => Some(operation.as_ref()),
      _ => None,
    });
  let cloud = cloud_op.is_some();
  let rotating = cloud_op
    .and_then(crate::cloud::Operation::rotating_server)
    .is_some();
  if cloud {
    crate::cloud::require_admin(auth.ok_or_else(|| {
      ApiError::new(ErrorCode::Forbidden, "云操作需要管理员身份")
    })?)?;
    if req.confirm_within_secs.is_some() {
      return Err(ApiError::invalid("云资源不支持定时回滚"));
    }
  }
  if force_remove {
    crate::force_remove::require_admin(auth.ok_or_else(|| {
      ApiError::new(ErrorCode::Forbidden, "强制移除需要管理员身份")
    })?)?;
    if req.confirm_within_secs.is_some() {
      return Err(ApiError::invalid("强制移除不支持自动回滚"));
    }
  }
  if stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::Protected { .. }))
  {
    if !perms.contains(&Perm::Admin)
      || auth.is_none_or(|auth| auth.services.is_some())
    {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "高危运维需要不受服务范围限制的管理员权限",
      ));
    }
    if req.confirm_within_secs.is_none() {
      return Err(
        ApiError::new(
          ErrorCode::ConfirmRequired,
          "高危运维必须使用带保险执行",
        )
        .with_hint("加 --confirm-within 3m 后重试"),
      );
    }
    let snap = snapshot::load(&state.db).await?;
    for entry in &stored.steps {
      if let Step::Protected { operation } = &entry.step {
        operation.recheck(&state, &snap, perms).await?;
      }
    }
  }
  let has_task_move = stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::TaskMove { .. }));
  let has_task_restore = stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::TaskRestore { .. }));
  if has_task_move || has_task_restore {
    crate::auth::require_perm(perms, Perm::Exec)?;
    if auth.is_some_and(|auth| auth.services.is_some()) {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        if has_task_restore {
          "脚本任务数据恢复需要不限制服务范围的令牌"
        } else {
          "脚本任务换机需要不限制服务范围的令牌"
        },
      ));
    }
    if req.confirm_within_secs.is_some() {
      return Err(ApiError::invalid(if has_task_restore {
        "定时任务数据恢复不支持自动回滚"
      } else {
        "定时任务换机不支持自动回滚"
      }));
    }
  }
  if plan.items.iter().any(|item| {
    item.address.starts_with("egress_proxy/")
      || item.address.starts_with("action_set/")
      || (item.layer == Layer::Config
        && item.address.starts_with("service/")
        && item.before.as_ref().and_then(|v| v.get("actions"))
          != item.after.as_ref().and_then(|v| v.get("actions")))
  }) {
    crate::auth::require_perm(perms, Perm::Admin)?;
  }
  if plan.service_action.as_ref().is_some_and(|action| {
    action.action == wharf_api_types::plan::ServiceActionKind::Rename
  }) {
    crate::auth::require_perm(perms, Perm::Admin)?;
    if auth.is_some_and(|auth| auth.services.is_some()) {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "服务改名需要不限制服务范围的管理员令牌",
      ));
    }
  }
  if let Some(auth) = auth {
    crate::token_scope::require_plan(
      auth,
      plan,
      &stored.body.route_effects,
    )?;
  }
  if let Some(wait_secs) = req.wait_lock_secs
    && (wait_secs == 0
      || wait_secs > wharf_api_types::exec_guard::WAIT_LOCK_MAX_SECS)
  {
    return Err(ApiError::invalid(format!(
      "--wait-lock 必须在 1 到 {} 秒之间",
      wharf_api_types::exec_guard::WAIT_LOCK_MAX_SECS
    )));
  }
  if let Some(confirm_secs) = req.confirm_within_secs {
    crate::armed_apply::validate_window(confirm_secs)?;
    if auth.is_some_and(|a| a.services.is_some()) {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "带保险的执行需要不限制服务范围的令牌",
      ));
    }
  }

  let mut services: BTreeSet<_> = stored
    .steps
    .iter()
    .flat_map(|p| run_scope::step_services(&p.step))
    .collect();
  let mut block_backups = false;
  let mut bind_sources = Vec::new();
  for entry in &stored.steps {
    if let Step::TaskMove { task, .. }
    | Step::TaskRestore { task, .. } = &entry.step
    {
      let key =
        format!("{}{task}", wharf_api_types::agent::TASK_DATA_PREFIX);
      bind_sources
        .push(std::path::PathBuf::from(format!("/srv/{key}")));
      services.insert(key);
    }
  }
  for write in &stored.writes {
    if let Write::Upsert {
      kind, name, spec, ..
    } = write
      && kind == crate::world::KIND_SERVICE
    {
      let spec =
        serde_json::from_value(spec.clone()).map_err(json_err)?;
      crate::monitor::require_agent(&state, &spec)?;
      let before = plan
        .items
        .iter()
        .find(|item| {
          item.layer == Layer::Config
            && item.address.strip_prefix("service/") == Some(name)
        })
        .and_then(|item| item.before.as_ref())
        .and_then(|value| {
          serde_json::from_value::<ServiceSpec>(value.clone()).ok()
        });
      let same_server = before
        .as_ref()
        .filter(|before| before.server == spec.server);
      if spec.restart_schedule.is_some()
        && same_server.is_none_or(|before| {
          before.restart_schedule != spec.restart_schedule
        })
      {
        state.hub.scheduled_restart_conn_id(&spec.server)?;
      }
      if same_server
        .is_none_or(|before| before.wait_for != spec.wait_for)
      {
        crate::wait_for::require_agent(&state, &spec.server, &spec)?;
      }
      if !spec.extra_logs.is_empty()
        && same_server
          .is_none_or(|before| before.extra_logs != spec.extra_logs)
      {
        state.hub.extra_logs_conn_id(&spec.server)?;
      }
      if spec.crash_guard
        && plan.items.iter().any(|item| {
          item.layer == wharf_api_types::plan::Layer::Config
            && item.address == format!("service/{name}")
            && item
              .before
              .as_ref()
              .and_then(|before| before.get("crash_guard"))
              .and_then(serde_json::Value::as_bool)
              != Some(true)
        })
      {
        state.hub.crash_guard_conn_id(&spec.server)?;
      }
      bind_sources.extend(
        crate::data::mounts(name, &spec).into_iter().filter_map(
          |mount| {
            use std::path::{Component, Path, PathBuf};
            let path = Path::new(&mount.source);
            if !path.is_absolute() {
              return None;
            }
            let mut normalized = PathBuf::from("/");
            for part in path.components() {
              match part {
                Component::Normal(part) => normalized.push(part),
                Component::ParentDir => {
                  normalized.pop();
                }
                _ => {}
              }
            }
            Some(normalized)
          },
        ),
      );
    }
    match write {
      Write::Upsert { kind, name, .. }
      | Write::Delete { kind, name }
        if kind == crate::world::KIND_SERVICE =>
      {
        services.insert(name.clone());
      }
      Write::Delete { kind, .. }
        if kind == crate::world::KIND_SERVER =>
      {
        block_backups = true
      }
      _ => {}
    }
  }
  let actor_label =
    auth.map_or_else(|| system_actor.to_string(), format_actor);
  let wait = Duration::from_secs(req.wait_lock_secs.unwrap_or(0));
  let guard = state
    .locks
    .acquire_or_wait(
      if force_remove || rotating {
        LockSpec::Global
      } else {
        LockSpec::Apply {
          services,
          block_backups,
          bind_sources,
        }
      },
      "执行计划",
      Some(&actor_label),
      wait,
    )
    .await?;
  for entry in &stored.steps {
    if let Step::TaskRestore { target, .. } = &entry.step {
      guard.reserve_backup_target(target.clone())?;
    }
  }
  if plan.status == PlanStatus::Applied {
    return Err(
      ApiError::new(ErrorCode::PlanStale, "这个计划已经执行过了")
        .suggest("wharf plan"),
    );
  }
  if plan.expires_at <= Utc::now() {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "计划已过期，需要重新 plan",
      )
      .suggest("wharf plan"),
    );
  }
  let is_protected = stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::Protected { .. }));
  let is_background_exempt = auth.is_none()
    && matches!(
      system_actor,
      "公网 IP 自动跟进" | "自动清理过期分享"
    );
  let preflight_exempt = plan.preflight_exempt
    || stored.body.undo_of.is_some()
    || is_protected
    || force_remove
    || is_background_exempt;
  if stored.body.unpinned_image_blocker
    || (!preflight_exempt && plan.has_preflight_blockers())
  {
    let allowed = auth.and_then(|a| a.services.as_ref());
    let visible_servers = if let Some(allowed) = allowed {
      let world = snapshot::load_inner(&state.db).await?.world;
      Some(crate::plan_preflight::visible_servers_for_scope(
        &world, plan, allowed,
      ))
    } else {
      None
    };
    return Err(crate::plan_preflight::block_apply_error_for(
      plan,
      allowed,
      visible_servers.as_ref(),
    ));
  }
  crate::dependent_confirm::check_apply(
    state.as_ref(),
    plan,
    &stored.steps,
    &stored.writes,
  )
  .await?;
  let visible_routes = if let Some(allowed) =
    auth.and_then(|auth| auth.services.as_ref())
  {
    crate::dependent_confirm::visible_routes(
      &snapshot::load_inner(&state.db).await?.world,
      plan,
      allowed,
    )
  } else {
    BTreeSet::new()
  };
  let deploy_connections = preflight::check_deployments(
    &state,
    &stored,
    perms,
    auth,
    system_actor,
  )
  .await?;
  if !perms.contains(&Perm::Admin)
    && plan.items.iter().any(|item| {
      if item.layer != Layer::Config
        || !item.address.starts_with("route/")
      {
        return false;
      }
      let before = item.before.as_ref().and_then(|v| v.get("sso"));
      let after = item.after.as_ref().and_then(|v| v.get("sso"));
      before != after
        && [before, after].into_iter().flatten().any(|s| {
          s.pointer("/login/script").is_some_and(|v| !v.is_null())
        })
    })
  {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "配置脚本代登录需要 admin 权限",
    ));
  }
  require_login_account(plan, perms.contains(&Perm::Admin))?;
  crate::caddy_validate::require_route_caddy(
    plan,
    perms.contains(&Perm::Admin),
  )?;
  confirm::require(
    &plan.plan_id,
    &plan.needs_confirm,
    &req.confirm,
    perms.contains(&Perm::Confirm),
  )
  .map_err(|error| {
    if error.code != ErrorCode::ConfirmRequired {
      return error;
    }
    let missing: Vec<_> = plan
      .needs_confirm
      .iter()
      .filter(|address| !req.confirm.contains(address))
      .collect();
    let mut visible = plan.clone();
    crate::dependent_confirm::project(
      &mut visible,
      auth.and_then(|auth| auth.services.as_ref()),
      &visible_routes,
    );
    crate::service_links::project_warnings(
      &mut visible,
      auth.and_then(|auth| auth.services.as_ref()),
    );
    crate::planner::impact_scope::project(
      &mut visible,
      auth.and_then(|auth| auth.services.as_ref()),
      &visible_routes,
    );
    let error = if let Some(item) =
      visible.items.iter().find(|item| {
        item.stopping_service && missing.contains(&&item.address)
      }) {
      let address = &item.address;
      ApiError::new(
        ErrorCode::ConfirmRequired,
        format!("停止 {address} 会影响其他对象，需要确认"),
      )
      .with_hint(format!(
        "查看计划影响后执行 wharf apply {} --confirm {address}",
        plan.plan_id
      ))
    } else {
      error
    };
    error.with_details(wharf_api_types::plan::confirm_details(
      &visible, &missing,
    ))
  })?;

  let skip = if req.skip_snapshot {
    crate::auth::require_perm(perms, Perm::Admin)?;
    Some(crate::security_receipt::Actor::from_request(
      caller.clone().ok_or_else(|| {
        ApiError::new(
          ErrorCode::Forbidden,
          "跳过热快照需要明确的管理员身份",
        )
      })?,
    ))
  } else {
    None
  };
  let scope_freshness_error = |error: ApiError| {
    if error.code == ErrorCode::PlanStale
      && auth.is_some_and(|auth| auth.services.is_some())
    {
      ApiError::new(ErrorCode::PlanStale, "计划依赖的资源已变更")
        .with_hint("重新生成并确认计划")
    } else {
      error
    }
  };
  // 看门狗按带保险记录回滚，升级前启动的执行也能完成。
  let auto_rollback = auth.is_none()
    && system_actor == crate::armed_apply::AUTO_ROLLBACK_ACTOR;
  let undo_source =
    stored.body.undo_of.as_ref().filter(|_| !auto_rollback);
  let undo_scope = auth.and_then(|a| a.services.clone());
  let reason =
    crate::db_snapshot::plan_trigger_reason(plan, &stored.steps);
  if reason.is_some() || skip.is_some() {
    let source = undo_source.cloned();
    let scope = undo_scope.clone();
    let checked_plan = plan.clone();
    let refs = stored.body.account_refs.clone();
    let base_instances = stored.body.base_instances.clone();
    let baseline_scope = stored.body.baseline_scope.clone();
    let checked_state = state.clone();
    let checked_steps = stored.steps.clone();
    state
      .db
      .call_credentials(move |c, key| {
        if let Some(id) = source {
          let world =
            crate::world::World::from_rows(db::all_resources(c)?)?;
          crate::undo::check_in_tx(c, &id, scope.as_ref(), &world)?;
        }
        require_fresh(
          c,
          key,
          &checked_plan,
          refs.as_ref(),
          base_instances.as_ref(),
          baseline_scope.as_ref(),
        )?;
        check_service_action_agents(&checked_state, c, &checked_steps)
      })
      .await
      .map_err(scope_freshness_error)?;
    crate::db_snapshot::before(
      &state,
      crate::db_snapshot::Trigger::Apply,
      reason.unwrap_or_else(|| "执行计划".into()),
      Some(plan),
      skip.as_ref(),
    )
    .await?;
  }

  // 检查版本并写入配置，在一个事务里完成。
  let run_id = crate::world::new_id("r");
  guard.set_run(&run_id);
  let mut steps = Vec::new();
  let config_items: Vec<u32> = plan
    .items
    .iter()
    .filter(|i| i.layer == wharf_api_types::plan::Layer::Config)
    .map(|i| i.id)
    .collect();
  if force_remove || !stored.writes.is_empty() {
    let now = Utc::now();
    steps.push(RunStep {
      items: config_items,
      title: if force_remove {
        "强制移除管理记录"
      } else {
        "写入配置"
      }
      .into(),
      status: StepStatus::Done,
      log: vec![],
      log_lines: 0,
      log_truncated: false,
      error: None,
      started_at: Some(now),
      finished_at: Some(now),
    });
  }
  let offset = steps.len();
  steps.extend(stored.steps.iter().map(pending_run_step));
  let run = Run {
    run_id: run_id.clone(),
    actor: Some(actor_label),
    retry_of: None,
    plan_id: plan.plan_id.clone(),
    status: if stored.steps.is_empty() {
      RunStatus::Succeeded
    } else {
      RunStatus::Running
    },
    started_at: Utc::now(),
    finished_at: stored.steps.is_empty().then(Utc::now),
    steps,
  };
  silence_steps(&guard, &stored.steps, run.actor.as_deref());
  let confirm_within_secs = req.confirm_within_secs;
  let task_move_guards = {
    let undo_of = stored.body.undo_of;
    let route_effects = stored.body.route_effects;
    let removal = stored.body.force_remove;
    let account_refs = stored.body.account_refs;
    let base_instances = stored.body.base_instances;
    let baseline_scope = stored.body.baseline_scope;
    let dns_gateways = stored.body.dns_gateways;
    if dns_gateways.is_none()
      && stored
        .steps
        .iter()
        .any(|s| matches!(s.step, Step::DnsUpsert { .. }))
    {
      return Err(
        ApiError::new(
          ErrorCode::PlanStale,
          "旧计划缺少 DNS 安全校验，请重新 plan",
        )
        .suggest("wharf plan"),
      );
    }
    let writes = stored.writes.clone();
    let step_plans = stored.steps.clone();
    let policy_plan = plan.clone();
    let admin = perms.contains(&Perm::Admin);
    let plan_id = plan.plan_id.clone();
    let run_body = serde_json::to_string(&run).map_err(json_err)?;
    let actor_name = run.actor.clone();
    let confirmed = req.confirm;
    let verify_before_dns = req.verify_before_dns;
    let run_status = if run.status == RunStatus::Running {
      "running"
    } else {
      "succeeded"
    };
    let run_id = run_id.clone();
    crate::rules::ensure_loaded(&state).await;
    let checked_state = state.clone();
    let (removed_firing, task_move_guards) = state
      .db
      .call_credentials(move |c, key| {
        let tx = c.transaction().map_err(sql_err)?;
        let before_world =
          crate::world::World::from_rows(db::all_resources(&tx)?)?;
        if !auto_rollback && let Some(id) = &undo_of {
          crate::undo::check_in_tx(&tx, id, undo_scope.as_ref(), &before_world)?;
        }
        require_fresh(
          &tx,
          key,
          &policy_plan,
          account_refs.as_ref(),
          base_instances.as_ref(),
          baseline_scope.as_ref(),
        )?;
        check_service_action_agents(&checked_state, &tx, &step_plans)?;
        crate::force_remove::check_cleanup(&tx, &step_plans)?;
        let _task_guards = removal.as_ref()
          .map(|r| r.apply(&checked_state, &tx, &before_world, &writes))
          .transpose()?;
        let mut task_move_guards = Vec::new();
        for entry in &step_plans {
          match &entry.step {
            Step::TaskMove { task, .. } => {
              let guard = crate::tasks::RunGuard::acquire_for(
                task,
                "任务正在迁移中",
              )
              .ok_or_else(|| {
                ApiError::new(
                  ErrorCode::Busy,
                  format!(
                    "任务 {task} 正在运行，请等待结束或取消后再迁移"
                  ),
                )
              })?;
              task_move_guards.push(guard);
            }
            Step::TaskRestore { task, .. } => {
              let guard = crate::tasks::RunGuard::acquire_for(
                task,
                "任务正在恢复数据中",
              )
              .ok_or_else(|| {
                ApiError::new(
                  ErrorCode::Busy,
                  format!(
                    "任务 {task} 正在运行，请等待结束或取消后再恢复"
                  ),
                )
              })?;
              task_move_guards.push(guard);
            }
            _ => {}
          }
        }
        let undo_record = crate::undo::build_record(
          &before_world,
          &writes,
          &step_plans,
          &run_id,
          &plan_id,
          actor_name.clone(),
          now_ms(),
        );
        let alert_changes = apply_writes_with_key(&tx, Some(key), &policy_plan, &writes, admin, Some((&checked_state, &step_plans)))?;
        let after_world =
          crate::world::World::from_rows(db::all_resources(&tx)?)?;
        if let Some(dns_gateways) = dns_gateways.filter(|m| !m.is_empty()) {
          let active = crate::failover::load_active_from_conn(&tx)?;
          for (host, gateway) in &dns_gateways {
            check_dns_gateway(&after_world, &active, host, gateway)?;
          }
        }
        if let Some(confirm_secs) = confirm_within_secs {
          let armed = crate::armed_apply::prepare_in_tx(
            &tx,
            &checked_state,
            &before_world,
            &after_world,
            &writes,
            &step_plans,
            &undo_record,
            confirm_secs,
          )?;
          crate::armed_apply::save_in_tx(&tx, &armed)?;
        }
        if !force_remove && !writes.is_empty() {
          crate::undo::save_in_tx(
            &tx, undo_record, &writes, (&before_world, &after_world),
            &policy_plan, &route_effects, undo_of.as_deref(),
          )?;
        }
        crate::pending::stage(&tx, &run_id, &policy_plan, &writes, &step_plans)?;
        tx.execute(
          "UPDATE plans SET status = 'applied' WHERE id = ?1",
          params![plan_id],
        )
        .map_err(sql_err)?;
        let meta = if force_remove || cloud || has_task_move || has_task_restore { None } else {
          let meta = retry::RetryMeta::capture(&tx, key, (step_plans, offset), account_refs, confirmed, verify_before_dns, baseline_scope)?;
          Some(serde_json::to_string(&meta).map_err(json_err)?)
        };
        tx.execute(
          "INSERT INTO runs (id, plan_id, status, body, started_at, actor, retry_meta) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
          params![run_id, plan_id, run_status, run_body, now_ms(), actor_name, meta],
        )
        .map_err(sql_err)?;
        alert_changes.clear_storage(&tx)?;
        tx.commit().map_err(sql_err)?;
        if let Some(server) = removal.as_ref().and_then(|r| r.server()) {
          checked_state.hub.disconnect(server);
        }
        Ok((alert_changes.clear_after_commit(), task_move_guards))
      })
      .await.map_err(scope_freshness_error)?;
    let _ = snapshot::sync_runtime(&state.db).await;
    if force_remove {
      let _ = crate::tasks::load_hooks(&state.db).await;
    }
    if removed_firing {
      crate::rules::schedule_unsuppress(&state, now_ms()).await;
    }
    task_move_guards
  };

  for write in &stored.writes {
    if let db::Write::Delete { kind, name } = write
      && kind == crate::world::KIND_SERVICE
    {
      crate::heal::forget(name);
      crate::rules::on_service_deleted(&state, name).await;
    }
  }
  let actor =
    caller.map(crate::security_receipt::Actor::from_request);
  if run.status == RunStatus::Running {
    let first_pending = run.steps.len() - stored.steps.len();
    let cancel = CancellationToken::new();
    let shared = Arc::new(Mutex::new(run));
    lock(&state.runs.active).insert(
      run_id.clone(),
      ActiveRun {
        deploy_connections,
        scope_services: None,
        run: shared.clone(),
        cancel: cancel.clone(),
      },
    );
    tokio::spawn(execute(
      state.clone(),
      shared,
      stored.steps,
      (first_pending, force_remove, req.verify_before_dns, None),
      actor.clone(),
      cancel,
      (guard, task_move_guards),
    ));
  } else {
    drop(task_move_guards);
    let services: Vec<String> = stored
      .writes
      .iter()
      .filter_map(|w| match w {
        db::Write::Upsert { kind, name, .. }
        | db::Write::Delete { kind, name }
          if kind == crate::world::KIND_SERVICE =>
        {
          Some(name.clone())
        }
        _ => None,
      })
      .collect::<BTreeSet<_>>()
      .into_iter()
      .collect();
    emit_deploy_event(&state, &run, services).await;
    drop(guard);
    if confirm_within_secs.is_some() {
      crate::armed_apply::on_run_finished(
        state.clone(),
        run_id.clone(),
        run.status,
      );
    }
  }
  if !stored.writes.is_empty() {
    crate::security_receipt::committed_config(
      &state,
      actor.as_ref(),
      &plan.items,
    )
    .await;
  }
  crate::service_monitor::sync_watches(&state, None).await;
  Ok(ApplyResponse { run_id })
}
