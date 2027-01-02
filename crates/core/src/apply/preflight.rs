use super::*;

pub(super) fn check_service_action_agents(
  state: &AppState,
  c: &rusqlite::Connection,
  steps: &[StepPlan],
) -> Result<(), ApiError> {
  for entry in steps {
    match &entry.step {
      Step::CloneData { job } => job.check_agents(state)?,
      Step::RenameService { job } => {
        let world =
          crate::world::World::from_rows(db::all_resources(c)?)?;
        for server in world.servers.keys() {
          state.hub.service_copy_conn_id(server)?;
        }
        let row =
          world.services.get(&job.source).ok_or_else(|| {
            crate::api::service_not_found(&job.source)
          })?;
        state.hub.require_safe_migrate(&job.server)?;
        if row.spec.uses_runtime_options() {
          state.hub.runtime_options_conn_id(&job.server)?;
        }
      }
      Step::ResumeProtected { service, .. } => {
        let world =
          crate::world::World::from_rows(db::all_resources(c)?)?;
        let row = world
          .services
          .get(service)
          .ok_or_else(|| crate::api::service_not_found(service))?;
        state.hub.crash_guard_conn_id(&row.spec.server)?;
      }
      Step::TaskMove {
        task,
        from,
        to,
        migrate_data,
        expected_version,
        expected_created_at,
        ..
      } => {
        crate::tasks::data_move::check_apply_in_tx(
          state,
          c,
          task,
          from,
          to,
          *migrate_data,
          *expected_version,
          *expected_created_at,
        )?;
      }
      Step::TaskRestore {
        task,
        server,
        target,
        expected_version,
        expected_created_at,
        ..
      } => {
        crate::tasks::data_backup::check_restore_apply_in_tx(
          state,
          c,
          task,
          server,
          target,
          *expected_version,
          *expected_created_at,
        )?;
      }
      _ => {}
    }
  }
  Ok(())
}

pub(crate) fn require_fresh(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  plan: &Plan,
  account_refs: Option<&BTreeSet<String>>,
  base_instances: Option<&std::collections::BTreeMap<String, String>>,
  baseline_scope: Option<&BaselineScope>,
) -> Result<(), ApiError> {
  let base = &plan.base_versions;
  let scoped = baseline_scope
    .map(|scope| {
      let (world, net) = plan_baseline::load_world_and_net(c)?;
      let watched =
        plan_baseline::expand_watched(scope, &world, &net);
      Ok::<_, ApiError>((scope, world, net, watched))
    })
    .transpose()?;
  if let Some(i) = &plan.inputs {
    let now = match &scoped {
      Some((scope, world, net, _)) => db::inputs_scoped(
        c,
        key,
        world,
        net,
        account_refs,
        &scope.inputs,
      )?,
      None => db::inputs(c, key, account_refs)?,
    };
    if i != &now {
      return Err(ApiError::new(ErrorCode::PlanStale,
        "plan 之后机器之间的连通性、密钥或机器地址变了，直连还是走隧道、渲染出的配置可能和计划不一样")
        .suggest("wharf plan"));
    }
  }
  if let Some(expected) = base_instances {
    check_base_instances(c, expected)?;
  }
  let (mut now_versions, watched) = match scoped {
    Some((_, world, _, watched)) => (world.versions(), watched),
    None => {
      let versions = db::versions(c)?;
      let watched =
        base.keys().chain(versions.keys()).cloned().collect();
      (versions, watched)
    }
  };
  for key in base.keys() {
    if let Some(task) = key.strip_prefix("task/")
      && let Some(ver) = db::task_version(c, task)?
    {
      now_versions.insert(key.clone(), ver);
    }
  }
  let stale: Vec<_> = watched
    .into_iter()
    .filter(|k| base.get(k) != now_versions.get(k))
    .collect();
  if !stale.is_empty() {
    if plan.service_action.is_some() {
      return Err(
        ApiError::new(
          ErrorCode::PlanStale,
          "服务操作的计划基线发生变化",
        )
        .with_hint("重新执行原命令生成计划"),
      );
    }
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("plan 之后这些资源被修改过：{}", stale.join("、")),
      )
      .with_hint("重新 plan，确认新的差异后再 apply")
      .suggest("wharf plan"),
    );
  }
  Ok(())
}

fn enables_login_account(plan: &Plan) -> bool {
  let enabled = |v: Option<&serde_json::Value>| {
    v.and_then(|v| v.pointer("/sso/login/use_account"))
      .and_then(serde_json::Value::as_bool)
      == Some(true)
  };
  plan.items.iter().any(|item| {
    item.layer == Layer::Config
      && item.address.starts_with("route/")
      && !enabled(item.before.as_ref())
      && enabled(item.after.as_ref())
  })
}

pub(crate) fn require_login_account(
  plan: &Plan,
  admin: bool,
) -> Result<(), ApiError> {
  if !admin && enables_login_account(plan) {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "开启代登录使用应用账号需要 admin 权限",
    ));
  }
  Ok(())
}

fn check_base_instances(
  c: &rusqlite::Connection,
  expected: &std::collections::BTreeMap<String, String>,
) -> Result<(), ApiError> {
  let actual = db::service_instances(c)?;
  let rebuilt: Vec<_> = expected
    .iter()
    .filter(|(name, id)| {
      actual.get(*name).is_some_and(|actual| actual != *id)
    })
    .map(|(name, _)| name.as_str())
    .collect();
  if !rebuilt.is_empty() {
    return Err(ApiError::new(ErrorCode::PlanStale,
      format!("plan 之后这些服务已被删除并重建：{}，旧计划不能作用到新服务", rebuilt.join("、")))
      .with_hint("重新 plan，确认新的差异后再 apply").suggest("wharf plan"));
  }
  Ok(())
}

/// 计划时的产物指纹和现在渲染的不一致：说明计划之后有东西变了，
/// 现在下发的和用户看过的不一样，重新 plan 再确认。
pub(crate) fn check_expect(
  expect: Option<&str>,
  current: &str,
  what: &str,
) -> Result<(), ApiError> {
  let Some(expect) = expect else {
    // 旧计划没有指纹，照常执行。
    return Ok(());
  };
  if expect == current {
    return Ok(());
  }
  Err(
    ApiError::new(
      ErrorCode::PlanStale,
      format!(
        "{what} 的配置在 plan 之后变了，现在下发的会和计划里看过的不一样"
      ),
    )
    .with_hint("重新 plan，确认新的差异后再 apply")
    .suggest("wharf plan"),
  )
}

pub(super) fn check_step_instance(
  world: &crate::world::World,
  service: &str,
  expected: Option<&str>,
) -> Result<(), ApiError> {
  if let Some(expected) = expected
    && world.services.get(service).map(|r| r.instance_id.as_str())
      != Some(expected)
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {service} 已被重建，中止旧步骤"),
      )
      .with_hint("重新运行 wharf plan")
      .suggest("wharf plan"),
    );
  }
  Ok(())
}

pub(super) async fn check_deployments(
  state: &AppState,
  stored: &StoredPlan,
  perms: &BTreeSet<Perm>,
  auth: Option<&crate::auth::Auth>,
  system_actor: &str,
) -> Result<HashMap<String, u64>, ApiError> {
  let plan = &stored.body.plan;
  let mut deploy_connections = HashMap::new();
  let network_services: BTreeSet<_> = stored
    .steps
    .iter()
    .filter_map(|step| match &step.step {
      Step::ServiceUp { service, .. }
      | Step::Rebuild { service, .. } => Some(service.as_str()),
      _ => None,
    })
    .collect();
  if !network_services.is_empty() {
    let current = state
      .db
      .call(|c| crate::world::World::from_rows(db::all_resources(c)?))
      .await?;
    let cancel = CancellationToken::new();
    for service in network_services {
      let previous =
        current.services.get(service).map(|row| &row.spec);
      let next = stored
        .writes
        .iter()
        .find_map(|w| match w {
          Write::Upsert {
            kind, name, spec, ..
          } if kind == crate::world::KIND_SERVICE
            && name == service =>
          {
            Some(spec)
          }
          _ => None,
        })
        .map(|spec| {
          serde_json::from_value::<ServiceSpec>(spec.clone())
            .map_err(json_err)
        })
        .transpose()?;
      if let Some(spec) = &next
        && crate::project_files::exec_changed(previous, spec)
      {
        crate::auth::require_perm(perms, Perm::Exec)?;
      }
      let Some(spec) = next.as_ref().or(previous) else {
        continue;
      };
      let server = &spec.server;
      let mut connections = Vec::new();
      if spec.use_egress || previous.is_some_and(|old| old.use_egress)
      {
        connections.push(state.hub.workload_egress_conn_id(server)?);
      }
      if crate::project_files::needs_agent(spec)
        || previous.is_some_and(crate::project_files::needs_agent)
      {
        connections.push(state.hub.project_files_conn_id(server)?);
      }
      if has_external_volumes(spec)
        || previous.is_some_and(has_external_volumes)
      {
        connections.push(state.hub.host_bind_conn_id(server)?);
      }
      if spec.compose_env
        || previous.is_some_and(|old| old.compose_env)
      {
        connections.push(state.hub.compose_env_conn_id(server)?);
      }
      if !spec.networks.is_empty()
        || previous.is_some_and(|old| !old.networks.is_empty())
      {
        connections.push(
          crate::named_networks::preflight(&state.hub, spec, &cancel)
            .await?,
        );
      }
      if let Some((&conn, rest)) = connections.split_first() {
        if rest.iter().any(|&id| id != conn) {
          return Err(deploy_agent_reconnected(server));
        }
        deploy_connections.insert(service.to_string(), conn);
      }
    }
  }
  let human = auth.is_some_and(|auth| auth.human)
    || (auth.is_none()
      && system_actor == crate::armed_apply::AUTO_ROLLBACK_ACTOR);
  if !stored.body.deployment_privilege_reviewed {
    let snap = snapshot::load(&state.db).await?;
    stored.check_deployment_privilege(&stored.steps, &snap.world)?;
    crate::host_access::check_privilege_review(
      plan,
      &snap.world,
      &stored.writes,
    )?;
  }
  let requirements = stored.body.host_requirements.as_deref();
  if requirements.is_none()
    || !human
      && (requirements.is_some_and(|reqs| !reqs.is_empty())
        || !plan.needs_host.is_empty()
        || plan.items.iter().any(|item| {
          item.needs_host() || item.address.starts_with("server/")
        }))
  {
    let snap = if requirements.is_some() {
      snapshot::load(&state.db).await?
    } else {
      snapshot::Snapshot::default()
    };
    let core_server =
      requirements.and_then(|_| crate::join::core_server_of(&snap));
    crate::host_access::require_plan_host(
      plan,
      &stored.steps,
      requirements,
      perms,
      human,
      &snap.world,
      core_server.as_deref(),
    )?;
  }
  for entry in &stored.steps {
    match &entry.step {
      Step::ServiceLimitsUpdate { server, .. } => {
        state.hub.live_limits_conn_id(server)?;
      }
      Step::ServiceUp { service, .. } => {
        if let Some((spec, meta)) =
          stored.writes.iter().find_map(|write| match write {
            Write::Upsert {
              kind,
              name,
              spec,
              meta,
            } if kind == crate::world::KIND_SERVICE
              && name == service =>
            {
              Some((spec, meta))
            }
            _ => None,
          })
        {
          let spec: ServiceSpec =
            serde_json::from_value(spec.clone()).map_err(json_err)?;
          if spec.uses_runtime_options() {
            let conn =
              state.hub.runtime_options_conn_id(&spec.server)?;
            if spec.host_groups().next().is_some() {
              check_host_groups(
                state,
                service,
                &spec,
                &serde_json::from_value(meta["host_groups"].clone())
                  .unwrap_or_default(),
                conn,
                &CancellationToken::new(),
              )
              .await?;
            }
          }
        }
      }
      _ => {}
    }
  }
  Ok(deploy_connections)
}
