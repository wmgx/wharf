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
