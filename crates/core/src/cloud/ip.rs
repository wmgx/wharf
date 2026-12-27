//! 先保留原地址，确认可恢复，再换绑。仅改 Wharf 已持有且仍指向旧 IP 的 A 记录。
use std::collections::{BTreeMap, BTreeSet};
use wharf_api_types::{
  agent::{AgentOp, AgentReport},
  cloud::CloudAddress,
  spec::{GatewayKind, RouteDnsMode},
};
use wharf_providers::{Owner, gcp::Instance};

use super::*;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Rotation {
  pub vm: Instance,
  pub server: String,
  pub old: CloudAddress,
  pub new: Option<CloudAddress>,
  pub hosts: BTreeMap<String, Record>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Record {
  gateway: Option<String>,
  owned: db::OwnedRecord,
  spec: planner::DnsSpec,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  foreign: BTreeSet<(String, String)>,
}

fn dns_error(host: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("{host} 的解析未纳管或与预期不一致，未覆盖"),
  )
  .with_hint("先核对当前解析并执行 wharf plan")
}

fn routes(
  snap: &Snapshot,
  server: &str,
  ip: &str,
) -> Result<BTreeMap<String, Record>, ApiError> {
  let world = &snap.world;
  let net = snap.net(world);
  let mut hosts = BTreeMap::new();
  let owned =
    |host: &str, owner: &str| -> Result<db::OwnedRecord, ApiError> {
      let (account, _) =
        snap.account_for(host).ok_or_else(|| dns_error(host))?;
      snap
        .owned
        .iter()
        .find(|r| {
          r.route_id == owner
            && r.hostname == host
            && r.account == account.name
        })
        .cloned()
        .ok_or_else(|| dns_error(host))
    };
  for (id, row) in &world.dns_records {
    if row.spec.server_ref() != Some(server) {
      continue;
    }
    let host = &row.spec.hostname;
    let (account, _) =
      snap.account_for(host).ok_or_else(|| dns_error(host))?;
    let caps = snapshot::dns_provider(account)?.capabilities();
    let resolved = crate::dns_records::resolve_for_caps(
      id,
      &account.name,
      &row.spec,
      &net,
      caps,
    )?;
    if resolved.content != ip
      || resolved.to_provider().record_type
        != wharf_providers::DnsRecordType::A
      || hosts.contains_key(host)
    {
      return Err(dns_error(host));
    }
    hosts.insert(
      host.clone(),
      Record {
        foreign: BTreeSet::new(),
        gateway: None,
        owned: owned(host, &crate::dns_records::owner_id(id))?,
        spec: planner::DnsSpec {
          record_type: "A".into(),
          content: resolved.content,
          ttl: resolved.ttl,
          proxied: resolved.proxied,
          tunnel: None,
        },
      },
    );
  }
  for (host, row) in &world.routes {
    let Some(gateway) = world.live_gateway(host, &row.spec) else {
      continue;
    };
    let Some(gw) = world.gateways.get(gateway) else {
      continue;
    };
    if gw.spec.server != server
      || gw.spec.kind == GatewayKind::CloudflareTunnel
      || row.spec.internal
      || row.spec.dns == RouteDnsMode::Manual
    {
      continue;
    }
    let spec =
      planner::desired_record_at(snap, world, &net, host, None)?;
    if spec.record_type != "A"
      || spec.content != ip
      || hosts.contains_key(host)
    {
      return Err(dns_error(host));
    }
    hosts.insert(
      host.clone(),
      Record {
        foreign: BTreeSet::new(),
        gateway: Some(gateway.into()),
        owned: owned(host, &row.id)?,
        spec,
      },
    );
  }
  Ok(hosts)
}

impl Record {
  /// 每次写前重新查归属、当前值及代理开关。只允许原地改内容，不创建、接管或删除记录。
  async fn sync(
    &self,
    snap: &Snapshot,
    from: &str,
    to: &str,
  ) -> Result<BTreeSet<(String, String)>, ApiError> {
    let host = &self.owned.hostname;
    let (account, _) = snap
      .account_for(host)
      .filter(|(a, _)| a.name == self.owned.account)
      .ok_or_else(|| dns_error(host))?;
    let dns = snapshot::dns_provider(account)?;
    let owner = Owner {
      id: self.owned.route_id.clone(),
    };
    let comments = dns.capabilities().supports_comment;
    if !comments && !snap.owned.contains(&self.owned) {
      return Err(dns_error(host));
    }
    let mut want = self.spec.to_provider();
    let records = snapshot::with_timeout_for(
      &account.kind,
      "核对公网解析",
      if comments {
        dns.list(host)
      } else {
        dns.list_records(host, None)
      },
    )
    .await?;
    let mut foreign = BTreeSet::new();
    if !comments {
      for r in &records {
        if crate::dns_records::remote_owner(
          r,
          &account.name,
          false,
          &snap.owned,
        )
        .is_none()
        {
          foreign.insert((r.scope.clone(), r.remote_id.clone()));
        }
      }
      if from != to && !foreign.is_subset(&self.foreign) {
        return Err(dns_error(host));
      }
    }
    let mut a = records.iter().filter(|r| {
      r.canonical["type"] == "A" || r.canonical["type"] == "CNAME"
    });
    let record = a.next().ok_or_else(|| dns_error(host))?;
    if a.next().is_some()
      || record.scope != self.owned.scope
      || record.remote_id != self.owned.remote_id
      || (comments && !dns.is_owned(record, &owner))
    {
      return Err(dns_error(host));
    }
    want.content = to.to_owned();
    if record.canonical == want.canonical() {
      return Ok(foreign);
    }
    want.content = from.to_owned();
    if record.canonical != want.canonical() || from == to {
      return Err(dns_error(host));
    }
    want.content = to.to_owned();
    let updated = snapshot::with_timeout_for(
      &account.kind,
      "更新公网解析",
      dns.upsert(host, &want, &owner, Some(record)),
    )
    .await?;
    if updated.remote_id != record.remote_id
      || updated.canonical != want.canonical()
      || updated.scope != record.scope
      || (comments && !dns.is_owned(&updated, &owner))
    {
      return Err(dns_error(host));
    }
    Ok(foreign)
  }
}

pub(super) async fn prepare(
  state: &AppState,
  snap: &Snapshot,
  client: &Session,
  zone: &str,
  instance: &str,
  address: Option<&str>,
) -> Result<Rotation, ApiError> {
  let vm = read(client.instance(zone, instance))
    .await?
    .ok_or_else(|| ApiError::not_found("找不到云实例"))?;
  let mut view = vm.view.clone();
  link(state, snap, &client.project, &mut view);
  if let Some(reason) = view.blocked {
    return Err(ApiError::invalid(reason));
  }
  if view.name != instance
    || view.zone != zone
    || vm.nic.is_empty()
    || vm.config.is_empty()
  {
    return Err(stale());
  }
  let server = view.server.ok_or_else(stale)?;
  let ip = view.ip.ok_or_else(stale)?;
  let tier = view.tier.ok_or_else(stale)?;
  let region = gcp::region(zone).map_err(provider)?.to_string();
  let old = read(client.regional_addresses(&region))
    .await?
    .into_iter()
    .find(|a| a.ip == ip)
    .unwrap_or_else(|| CloudAddress {
      name: String::new(),
      status: "EPHEMERAL".into(),
      region: region.clone(),
      ip: ip.clone(),
      tier: tier.clone(),
    });
  if old.region != region
    || old.tier != tier
    || !matches!(old.status.as_str(), "IN_USE" | "EPHEMERAL")
  {
    return Err(stale());
  }
  let new = if let Some(name) = address {
    let reserved = read(client.address(&region, name))
      .await?
      .filter(|a| {
        a.status == "RESERVED"
          && a.region == region
          && a.tier == tier
          && a.ip != ip
          && a.name == name
      })
      .ok_or_else(|| {
        ApiError::invalid(
          "请选择同区域、同网络等级且空闲的静态公网 IPv4",
        )
      })?;
    Some(reserved)
  } else {
    None
  };
  let mut hosts = routes(snap, &server, &ip)?;
  for record in hosts.values_mut() {
    record.foreign = record.sync(snap, &ip, &ip).await?;
  }
  Ok(Rotation {
    vm,
    server,
    old,
    new,
    hosts,
  })
}

impl Rotation {
  async fn current(
    &self,
    client: &Session,
  ) -> Result<Instance, ApiError> {
    let v = &self.vm.view;
    read(client.instance(&v.zone, &v.name))
      .await?
      .filter(|vm| vm.view.id == v.id)
      .ok_or_else(stale)
  }

  /// 等待 Agent 重连并强制刷新公网地址，拒绝沿用缓存或已经被替换的连接。
  async fn refresh(
    &self,
    ctx: &Context<'_>,
    ip: &str,
    cancel: &CancellationToken,
  ) -> Result<(), ApiError> {
    let state = ctx.state;
    let id = identity(&ctx.client.project, &self.vm.view);
    tokio::time::timeout(Duration::from_secs(90), async {
      loop {
        if let Some((conn, key)) =
          state.hub.connected_identity(&self.server)
          && let Ok(report) = state
            .hub
            .call_bound::<AgentReport>(
              (&self.server, conn),
              AgentOp::Report,
              Duration::from_secs(20),
              None,
              cancel,
            )
            .await
          && state.hub.conn_id(&self.server) == Some(conn)
          && report.gcp.as_ref() == Some(&id)
          && report.public_ip.as_deref() == Some(ip)
        {
          let (saved, _) = crate::report_guard::record_report(
            &state.db,
            &self.server,
            &key,
            report,
          )
          .await?;
          if saved.public_ip.as_deref() != Some(ip) {
            return Err(stale());
          }
          return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
      }
    })
    .await
    .map_err(|_| {
      ApiError::new(
        ErrorCode::Timeout,
        format!("未能从 {} 的 Agent 确认公网地址 {ip}", self.server),
      )
    })?
  }

  async fn reserve(
    &self,
    ctx: &Context<'_>,
    previous: bool,
  ) -> Result<CloudAddress, ApiError> {
    let action = if previous { "keep" } else { "reserve" };
    let request = ctx.id(action);
    let mut addr = self.old.clone();
    addr.name = format!("wharf-{action}-{}", &request[..18]);
    if !previous {
      addr.ip.clear();
    }
    (ctx.progress)(format!(
      "保留静态地址 {}，网络等级 {}",
      addr.name, addr.tier
    ));
    let result = ctx
      .client
      .reserve(&addr, &request, ctx.progress.as_ref())
      .await;
    if let Err(e) = &result
      && !unknown_result(e)
    {
      return Err(provider(e.clone()));
    }
    let saved =
      read(ctx.client.address(&addr.region, &addr.name)).await?;
    let Some(saved) = saved else {
      result.map_err(provider)?;
      return Err(stale());
    };
    if saved.tier != addr.tier
      || saved.region != addr.region
      || saved.name != addr.name
      || (previous
        && (saved.ip != addr.ip || saved.status != "IN_USE"))
      || (!previous && saved.status != "RESERVED")
    {
      return Err(stale());
    }
    (ctx.progress)(format!("{} 已保留为 {}", saved.ip, saved.name));
    Ok(saved)
  }

  async fn restore(
    &self,
    ctx: &Context<'_>,
    new: &str,
    touched: &[String],
  ) -> Result<(), ApiError> {
    let client = ctx.client;
    let old = &self.old.ip;
    let current = self.current(client).await?;
    match current.view.ip.as_deref() {
      Some(ip) if ip == old => {}
      Some(ip)
        if ip == new
          && current.view.blocked.is_none()
          && current.view.tier == self.vm.view.tier
          && current.nic == self.vm.nic
          && current.config == self.vm.config =>
      {
        client
          .access(
            &self.vm,
            None,
            &ctx.id("undo-new"),
            ctx.progress.as_ref(),
          )
          .await
          .map_err(provider)?;
      }
      None if current.config.is_empty() => {}
      _ => return Err(stale()),
    }
    let current = self.current(client).await?;
    if current.view.ip.is_none() && current.config.is_empty() {
      client
        .access(
          &self.vm,
          Some(old),
          &ctx.id("undo-old"),
          ctx.progress.as_ref(),
        )
        .await
        .map_err(provider)?;
    }
    if self.current(client).await?.view.ip.as_ref() != Some(old) {
      return Err(stale());
    }
    (ctx.progress)(format!("原地址 {old} 已重新绑定"));
    let snap = snapshot::load(&ctx.state.db).await?;
    let mut failures = Vec::new();
    for host in touched {
      let record = &self.hosts[host];
      if record.sync(&snap, new, old).await.is_err() {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if record.sync(&snap, new, old).await.is_err() {
          failures.push(host.clone());
        }
      }
    }
    let refresh =
      self.refresh(ctx, old, &CancellationToken::new()).await;
    if !failures.is_empty() {
      return Err(ApiError::invalid(format!(
        "请执行 wharf plan 核对未恢复的解析 {}",
        failures.join("、")
      )));
    }
    refresh
  }

  async fn verify(
    &self,
    ctx: &Context<'_>,
    new: &str,
  ) -> Result<Snapshot, ApiError> {
    let vm = self.current(ctx.client).await?;
    if vm.view.ip.as_deref() != Some(new)
      || vm.view.tier != self.vm.view.tier
      || vm.nic != self.vm.nic
      || vm.config != self.vm.config
    {
      return Err(stale());
    }
    self.refresh(ctx, new, ctx.cancel).await?;
    let snap = snapshot::load(&ctx.state.db).await?;
    let net = snap.net(&snap.world);
    let current = routes(&snap, &self.server, new)?;
    if !current.keys().eq(self.hosts.keys()) {
      return Err(stale());
    }
    for (host, record) in &self.hosts {
      if current[host].owned != record.owned
        || current[host].gateway != record.gateway
      {
        return Err(stale());
      }
      let Some(gateway) = &record.gateway else {
        continue;
      };
      let check = crate::gateway_probe::verify_before_dns(
        ctx.state,
        &snap,
        &net,
        (host, &snap.world.routes[host].spec, gateway),
        ctx.cancel,
      )
      .await?;
      (ctx.progress)(format!(
        "{host} 入口预验通过，{}",
        check.detail
      ));
    }
    Ok(snap)
  }
}

pub(super) async fn run(
  ctx: &Context<'_>,
  snap: &Snapshot,
  change: &Rotation,
) -> Result<(), ApiError> {
  let vm = &change.vm.view;
  let client = ctx.client;
  let cancel = ctx.cancel;
  let current = cancellable(
    cancel,
    prepare(
      ctx.state,
      snap,
      client,
      &vm.zone,
      &vm.name,
      change.new.as_ref().map(|a| a.name.as_str()),
    ),
  )
  .await?;
  if current != *change {
    return Err(stale());
  }
  let old = if change.old.status == "EPHEMERAL" {
    cancellable(cancel, change.reserve(ctx, true)).await?
  } else {
    change.old.clone()
  };
  let new = if let Some(new) = &change.new {
    new.clone()
  } else {
    cancellable(cancel, change.reserve(ctx, false)).await?
  };
  if read(client.address(&old.region, &old.name)).await?.as_ref()
    != Some(&old)
    || read(client.address(&new.region, &new.name)).await?.as_ref()
      != Some(&new)
    || change.current(client).await? != change.vm
  {
    return Err(stale());
  }
  let check_cancel = || {
    if cancel.is_cancelled() {
      Err(ApiError::new(ErrorCode::Cancelled, "已取消换绑"))
    } else {
      Ok(())
    }
  };
  check_cancel()?;
  (ctx.progress)(format!(
    "{} 从 {} 换为 {}，原地址 {} 保留",
    change.server, old.ip, new.ip, old.name
  ));
  let mut touched = Vec::new();
  let mut detach_unknown = false;
  // 卸载与绑定期间不在请求中途丢弃响应。取消也要先核实状态并尝试恢复。
  let result = async {
    client
      .access(
        &change.vm,
        None,
        &ctx.id("detach"),
        ctx.progress.as_ref(),
      )
      .await
      .map_err(|e| {
        detach_unknown = unknown_result(&e);
        provider(e)
      })?;
    check_cancel()?;
    let detached = change.current(client).await?;
    if detached.view.ip.is_some() || !detached.config.is_empty() {
      return Err(stale());
    }
    client
      .access(
        &change.vm,
        Some(&new.ip),
        &ctx.id("attach"),
        ctx.progress.as_ref(),
      )
      .await
      .map_err(provider)?;
    let verified =
      cancellable(cancel, change.verify(ctx, &new.ip)).await?;
    // 已发出的 DNS 写入等到响应后再取消，避免回滚和原请求交错。
    for (host, record) in &change.hosts {
      check_cancel()?;
      touched.push(host.clone());
      record.sync(&verified, &old.ip, &new.ip).await?;
      (ctx.progress)(format!("已核对 {host} → {}", new.ip));
    }
    check_cancel()
  }
  .await;
  if let Err(e) = result {
    (ctx.progress)(format!(
      "换绑未完成，正在检查并恢复原地址 {}",
      old.ip
    ));
    if let Err(restore) = change.restore(ctx, &new.ip, &touched).await
    {
      let msg = format!(
        "{}。原地址 {} 的恢复未确认，{}。请核对云端和解析",
        e.message, old.ip, restore.message
      );
      (ctx.progress)(msg.clone());
      return Err(ApiError::new(ErrorCode::Provider, msg));
    }
    if detach_unknown {
      return Err(ApiError::new(
        e.code,
        format!(
          "{}。当前观察到原地址 {}，卸载操作结果仍需在云端确认",
          e.message, old.ip
        ),
      ));
    }
    return Err(ApiError::new(
      e.code,
      format!("{}。已恢复原地址 {}", e.message, old.ip),
    ));
  }
  (ctx.progress)(format!(
    "已确认公网地址 {}，原地址 {} 仍保留",
    new.ip, old.ip
  ));
  Ok(())
}
