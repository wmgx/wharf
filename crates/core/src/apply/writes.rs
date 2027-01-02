use super::*;

pub(crate) fn apply_writes(
  tx: &rusqlite::Transaction<'_>,
  plan: &Plan,
  writes: &[crate::db::Write],
  admin: bool,
  waiting: Option<(&AppState, &[StepPlan])>,
) -> Result<crate::rules::lifecycle::Changes, ApiError> {
  apply_writes_with_key(tx, None, plan, writes, admin, waiting)
}

pub(crate) fn apply_writes_with_key(
  tx: &rusqlite::Transaction<'_>,
  key: Option<&db::CredentialsKey>,
  plan: &Plan,
  writes: &[crate::db::Write],
  admin: bool,
  waiting: Option<(&AppState, &[StepPlan])>,
) -> Result<crate::rules::lifecycle::Changes, ApiError> {
  let current =
    crate::world::World::from_rows(db::all_resources(tx)?)?;
  crate::secret_policy::require_apply(plan, &current, admin)?;
  let reserved = crate::pending::load(tx)?.clones;
  crate::crash_guard::check_writes(tx, writes)?;
  for write in writes {
    if matches!(write, Write::UpsertSecret { .. }) && !admin {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "写入登录保护账号需要 admin 权限",
      ));
    }
    if matches!(write, Write::SetRouteSsoAccount { .. }) && !admin {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "绑定代登录默认应用账号需要 admin 权限",
      ));
    }
    if let Write::Upsert { kind, name, .. } = write
      && kind == crate::world::KIND_SERVICE
      && reserved.contains(name)
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "克隆目标仍由原执行保留",
      ));
    }
    db::apply_write_with_key(tx, key, write)?;
    match write {
      Write::Delete { kind, name }
        if kind == crate::world::KIND_SERVICE =>
      {
        crate::heal::reset_notice(tx, name)?;
      }
      Write::Upsert {
        kind, name, spec, ..
      } if kind == crate::world::KIND_SERVICE
        && spec
          .get("stopped")
          .and_then(serde_json::Value::as_bool)
          == Some(true) =>
      {
        crate::heal::reset_notice(tx, name)?;
      }
      _ => {}
    }
    if let Write::Upsert { kind, name, .. } = write
      && kind == crate::world::KIND_SERVICE
      && !current.services.contains_key(name)
    {
      crate::pending::clear_service(tx, name, true)?;
      tx.execute("DELETE FROM cleanups WHERE service = ?1", [name])
        .map_err(sql_err)?;
    }
  }
  let desired =
    crate::world::World::from_rows(db::all_resources(tx)?)?;
  crate::secret_policy::validate_restrictions(
    &desired,
    &crate::secret_restrictions::load(tx)?,
  )?;
  desired.validate_against(&current)?;
  // 动作密钥不看值的版本，但生成计划到落库之间不能被删掉。
  for (name, row) in &desired.services {
    if let Some(secret) =
      crate::secret_policy::action_secret(&row.spec)
      && current.services.get(name).and_then(|old| {
        crate::secret_policy::action_secret(&old.spec)
      }) != Some(secret)
      && !tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
          [secret],
          |r| r.get::<_, bool>(0),
        )
        .map_err(sql_err)?
    {
      return Err(ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {name} 的动作密钥已删除，请重新生成计划"),
      ));
    }
  }
  crate::variables::validate_removals(&current, &desired)?;
  crate::egress::validate_api_via(
    &current,
    &desired,
    db::setting(tx, crate::egress::API_VIA)?.as_deref(),
  )?;
  crate::link::validate_new_admin_port_bindings(&current, &desired)?;
  crate::edge::validate_owners(&current, &desired)?;
  crate::secret_policy::validate_accounts(
    &desired,
    &crate::app_accounts::account_links(tx)?,
  )?;
  for (host, new_route) in &desired.routes {
    if new_route.spec.dns == RouteDnsMode::Manual
      && let Some(old_route) = current.routes.get(host)
      && old_route.spec.dns != RouteDnsMode::Manual
    {
      tx.execute(
        "DELETE FROM owned_records WHERE route_id = ?1",
        [&old_route.id],
      )
      .map_err(sql_err)?;
    }
  }
  if let Some((state, steps)) = waiting {
    for step in steps {
      let (service, destination) = match &step.step {
        Step::VolumeSync { service, to, .. } => (service, Some(to)),
        Step::ServiceUp { service, .. }
        | Step::ServiceStart { service, .. }
        | Step::Rebuild { service, .. } => (service, None),
        _ => continue,
      };
      if let Some(row) = desired.services.get(service)
        && !row.spec.stopped
      {
        crate::wait_for::require_agent(
          state,
          destination.unwrap_or(&row.spec.server),
          &row.spec,
        )?;
      }
    }
  }
  Ok(crate::rules::lifecycle::Changes::between(
    &current, &desired,
  ))
}
