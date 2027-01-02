use super::*;

fn find_account<'a>(
  snap: &'a snapshot::Snapshot,
  name: &str,
) -> Result<&'a db::AccountRow, ApiError> {
  snap
    .accounts
    .iter()
    .find(|a| a.name == name)
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("厂商账号 {name} 已不存在"),
      )
    })
}

pub(super) async fn add_owned(
  state: &AppState,
  route_id: &str,
  hostname: &str,
  account: &str,
  scope: &str,
  remote_id: &str,
) -> Result<(), ApiError> {
  let record = OwnedRecord {
    route_id: route_id.to_string(),
    hostname: hostname.to_string(),
    account: account.to_string(),
    scope: scope.to_string(),
    remote_id: remote_id.to_string(),
  };
  state.db.call(move |c| db::add_owned(c, &record)).await
}

pub(super) fn check_dns_gateway(
  world: &crate::world::World,
  active: &BTreeSet<String>,
  host: &str,
  gateway: &str,
) -> Result<(), ApiError> {
  let current = world.routes.get(host).and_then(|route| {
    route
      .spec
      .backup_gateway
      .as_deref()
      .filter(|_| active.contains(host))
      .or_else(|| world.route_gateway(&route.spec))
  });
  if current == Some(gateway) {
    return Ok(());
  }
  Err(
    ApiError::new(
      ErrorCode::PlanStale,
      format!(
        "plan 之后域名 {host} 的入口已变，旧计划不能写回切换前的入口"
      ),
    )
    .with_hint("重新 plan，确认当前活跃入口和 DNS 目标后再 apply")
    .suggest("wharf plan"),
  )
}

pub(crate) fn resolve_dns_tunnel(
  snap: &snapshot::Snapshot,
  spec: &crate::planner::DnsSpec,
) -> Result<crate::planner::DnsSpec, ApiError> {
  let Some(gateway) = &spec.tunnel else {
    return Ok(spec.clone());
  };
  let tunnel = snap
    .world
    .gateways
    .get(gateway)
    .and_then(|g| crate::tunnel::ready(snap, gateway, &g.spec))
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("网关 {gateway} 的隧道尚未就绪"),
      )
      .suggest("wharf plan")
    })?;
  Ok(crate::planner::DnsSpec {
    content: crate::planner::tunnel_target(&tunnel.tunnel_id),
    ..spec.clone()
  })
}

pub(super) async fn upsert_dns(
  state: &AppState,
  provider: &dyn wharf_providers::DnsProvider,
  guard: WriteGuard<'_>,
  owner: &Owner,
  want: &wharf_providers::DnsRecordSpec,
  (existing, extra): (Option<&RemoteRef>, &[RemoteRef]),
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let WriteGuard {
    hostname,
    account,
    kind,
    ..
  } = guard;
  let target = want.record_type.as_str();
  let type_changed = existing
    .and_then(|r| r.record_type.as_deref())
    .is_some_and(|t| t != target);
  let conflicts = |r: &&RemoteRef| {
    target == "CNAME" || r.record_type.as_deref() == Some("CNAME")
  };
  let replaced = existing.filter(|_| type_changed);
  delete_dns_records(
    state,
    guard,
    provider,
    owner,
    extra.iter().chain(replaced).filter(conflicts),
    cancel,
  )
  .await?;
  let existing_record =
    existing.filter(|_| !type_changed).map(|r| RemoteRecord {
      remote_id: r.remote_id.clone(),
      scope: r.scope.clone(),
      canonical: serde_json::Value::Null,
      marker: None,
    });
  cancellable(
    cancel,
    guard.before_upsert(
      state,
      provider,
      owner,
      existing.filter(|_| !type_changed),
      extra,
    ),
  )
  .await?;
  let record = cancellable(
    cancel,
    snapshot::with_timeout_for(
      kind,
      "写入 DNS 记录",
      provider.upsert(
        hostname,
        want,
        owner,
        existing_record.as_ref(),
      ),
    ),
  )
  .await?;
  add_owned(
    state,
    &owner.id,
    hostname,
    account,
    &record.scope,
    &record.remote_id,
  )
  .await?;
  if let Some(old) = existing.filter(|_| !type_changed)
    && (record.scope != old.scope
      || record.remote_id != old.remote_id)
  {
    remove_owned(state, account, old).await?;
  }
  delete_dns_records(
    state,
    guard,
    provider,
    owner,
    extra.iter().chain(replaced).filter(|r| !conflicts(r)),
    cancel,
  )
  .await
}

async fn delete_dns_records<'a>(
  state: &AppState,
  guard: WriteGuard<'_>,
  provider: &dyn wharf_providers::DnsProvider,
  owner: &Owner,
  records: impl Iterator<Item = &'a RemoteRef>,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  for r in records {
    cancellable(
      cancel,
      guard.delete(state, provider, Some(owner), r, true),
    )
    .await?;
    remove_owned(state, guard.account, r).await?;
  }
  Ok(())
}

async fn remove_owned(
  state: &AppState,
  account: &str,
  r: &RemoteRef,
) -> Result<(), ApiError> {
  let (account, scope, id) =
    (account.to_string(), r.scope.clone(), r.remote_id.clone());
  state
    .db
    .call(move |c| db::remove_owned(c, &account, &scope, &id))
    .await
}

pub(super) async fn upsert(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
  verify: Option<bool>,
  manual_gateway: Option<&str>,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    net,
    cancel,
  } = ctx;
  let Step::DnsUpsert {
    hostname,
    account,
    spec,
    existing,
    extra,
    expected_gateway,
    verify_target,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  if let Some(gateway) = expected_gateway {
    if manual_gateway != Some(gateway.as_str()) {
      let active = state
        .db
        .call(|c| crate::failover::load_active_from_conn(c))
        .await?;
      check_dns_gateway(world, &active, hostname, gateway)?;
    }
    if verify.unwrap_or(*verify_target)
      && let Some(route) = world.routes.get(hostname)
    {
      if spec.tunnel.is_none()
        && crate::planner::desired_record_at(
          snap,
          world,
          net,
          hostname,
          Some(gateway),
        )?
        .content
          != spec.content
      {
        return Err(
          ApiError::new(
            ErrorCode::PlanStale,
            format!("预验前发现 {hostname} 的 DNS 目标地址已变化"),
          )
          .suggest("wharf plan"),
        );
      }
      let checked = crate::gateway_probe::verify_before_dns(
        state,
        snap,
        net,
        (hostname, &route.spec, gateway),
        cancel,
      )
      .await?;
      progress(format!(
        "改 DNS 前预验 {gateway}：{}",
        checked.detail
      ));
    }
  } else if world.routes.contains_key(hostname) {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "旧计划缺少入口校验，请重新 plan",
      )
      .suggest("wharf plan"),
    );
  }
  let owner_id = world.dns_owner(hostname).ok_or_else(|| {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("域名 {hostname} 已经没有路由或边缘应用使用"),
    )
  })?;
  if owner_id.starts_with("l4:")
    && crate::planner::desired_record_at(
      snap, world, net, hostname, None,
    )?
    .content
      != spec.content
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("四层 TLS 域名 {hostname} 的目标 IP 已变化"),
      )
      .suggest("wharf plan"),
    );
  }
  let spec = super::resolve_dns_tunnel(snap, spec)?;
  let account_row = find_account(snap, account)?;
  let provider = snapshot::dns_provider(account_row)?;
  let owner = Owner { id: owner_id };
  progress(format!(
    "{hostname} → {} {}",
    spec.record_type, spec.content
  ));
  upsert_dns(
    state,
    provider.as_ref(),
    WriteGuard::new(run_id, account_row, hostname),
    &owner,
    &spec.to_provider(),
    (existing.as_ref(), extra),
    cancel,
  )
  .await?;
  Ok(())
}

pub(super) async fn delete(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::DnsDelete {
    hostname,
    account,
    remote,
    owner,
  } = step
  else {
    unreachable!()
  };
  let account_row = find_account(snap, account)?;
  let provider = snapshot::dns_provider(account_row)?;
  let owner = owner.as_ref().map(|id| Owner { id: id.clone() });
  progress(format!("删除 {hostname} 的记录 {}", remote.remote_id));
  cancellable(
    cancel,
    WriteGuard::new(run_id, account_row, hostname).delete(
      state,
      provider.as_ref(),
      owner.as_ref(),
      remote,
      false,
    ),
  )
  .await?;
  remove_owned(state, account, remote).await?;
  Ok(())
}

pub(super) async fn upsert_record(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::DnsRecordUpsert {
    id,
    hostname,
    account,
    spec,
    existing,
    extra,
  } = step
  else {
    unreachable!()
  };
  let world = &snap.world;
  if !world.dns_records.contains_key(id) {
    return Err(ApiError::new(
      ErrorCode::PlanStale,
      format!("DNS 记录 {id} 已被移除"),
    ));
  }
  let account_row = find_account(snap, account)?;
  let provider = snapshot::dns_provider(account_row)?;
  let owner = Owner {
    id: crate::dns_records::owner_id(id),
  };
  progress(format!(
    "{hostname} → {} {}",
    spec.record_type.as_str(),
    spec.content
  ));
  upsert_dns(
    state,
    provider.as_ref(),
    WriteGuard::new(run_id, account_row, hostname),
    &owner,
    &spec.to_provider(),
    (existing.as_ref(), extra),
    cancel,
  )
  .await?;
  Ok(())
}

pub(super) async fn delete_record(
  ctx: StepContext<'_>,
  step: &Step,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let StepContext {
    state,
    run_id,
    snap,
    cancel,
    ..
  } = ctx;
  let Step::DnsRecordDelete {
    id,
    hostname,
    account,
    remote,
    owner,
  } = step
  else {
    unreachable!()
  };
  let account_row = find_account(snap, account)?;
  let provider = snapshot::dns_provider(account_row)?;
  let owner = Owner { id: owner.clone() };
  progress(format!(
    "删除 {hostname}（{id}）的记录 {}",
    remote.remote_id
  ));
  cancellable(
    cancel,
    WriteGuard::new(run_id, account_row, hostname).delete(
      state,
      provider.as_ref(),
      Some(&owner),
      remote,
      false,
    ),
  )
  .await?;
  remove_owned(state, account, remote).await?;
  Ok(())
}
