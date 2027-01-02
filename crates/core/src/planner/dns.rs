use super::*;
use wharf_providers::DnsCapabilities;

/// 路由期望的 DNS 记录。
pub(crate) fn desired_record(
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  hostname: &str,
) -> Result<DnsSpec, ApiError> {
  desired_record_at(snap, desired, net, hostname, None)
}

pub(crate) fn desired_record_at(
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  hostname: &str,
  target: Option<&str>,
) -> Result<DnsSpec, ApiError> {
  // 手动 DNS 提示和无账号的预览仍可离线生成。真正写入的计划传入实际能力。
  let caps = snap
    .account_for(hostname)
    .filter(|_| {
      desired
        .routes
        .get(hostname)
        .is_none_or(|r| r.spec.dns != RouteDnsMode::Manual)
    })
    .and_then(|(a, _)| {
      snapshot::dns_provider(a)
        .ok()
        .map(|p| (a.name.as_str(), p.capabilities()))
    });
  desired_record_at_for_caps(
    snap, desired, net, hostname, target, caps,
  )
}

fn desired_record_at_for_caps(
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  hostname: &str,
  target: Option<&str>,
  caps: Option<(&str, DnsCapabilities)>,
) -> Result<DnsSpec, ApiError> {
  let default_ttl = caps
    .map_or_else(super::types::default_dns_ttl, |(_, c)| {
      c.default_ttl
    });
  if let Some((_, gateway)) = desired
    .layer4_tls_hosts()
    .find(|(host, _)| *host == hostname)
  {
    let server = &desired.gateways[gateway].spec.server;
    let ip: std::net::IpAddr = net.public_ip.get(server).and_then(|ip| ip.parse().ok()).ok_or_else(|| {
      ApiError::invalid(format!("网关 {gateway} 没有公网 IP，无法配置四层 TLS 域名 {hostname} 的 DNS"))
    })?;
    return Ok(DnsSpec {
      record_type: if ip.is_ipv4() {
        "A".into()
      } else {
        "AAAA".into()
      },
      content: ip.to_string(),
      proxied: false,
      ttl: default_ttl,
      tunnel: None,
    });
  }
  let route = &desired.routes[hostname];
  let gateway = target
    .or_else(|| desired.live_gateway(hostname, &route.spec))
    .ok_or_else(|| {
      ApiError::invalid(format!("路由 {hostname} 没有网关"))
    })?;
  let gw = &desired.gateways[gateway].spec;
  if gw.kind == GatewayKind::CloudflareTunnel {
    return Ok(DnsSpec {
      record_type: "CNAME".into(),
      content: crate::tunnel::ready(snap, gateway, gw)
        .map(|t| tunnel_target(&t.tunnel_id))
        .unwrap_or_else(|| TUNNEL_PENDING.into()),
      proxied: true,
      ttl: default_ttl,
      tunnel: Some(gateway.to_string()),
    });
  }
  let server = &gw.server;
  let ip = if route.spec.internal {
    net.private.get(server).map(|a| &a.ip).ok_or_else(|| {
      ApiError::invalid(format!("路由 {hostname} 只在内网访问，但入口 {gateway} 所在的 {server} 没有内网地址"))
        .with_hint("装好组网或手动指定内网地址")
        .suggest(format!("wharf server set {server} --private-ip <ip>"))
    })?
  } else {
    net.public_ip.get(server).ok_or_else(|| {
    ApiError::invalid(format!(
      "网关 {gateway} 所在的服务器 {server} 没有公网 IP，{hostname} 的 DNS 无处可指"
    ))
    .with_hint("agent 没探测到公网 IP 时，可以手动设置")
    .suggest(format!("wharf server set {server} --public-ip <ip>"))
  })?
  };
  let record_type = if ip.parse::<std::net::Ipv6Addr>().is_ok() {
    "AAAA"
  } else {
    "A"
  };
  Ok(DnsSpec {
    record_type: record_type.to_string(),
    content: ip.clone(),
    proxied: false,
    ttl: match caps {
      Some((account, caps)) => crate::world::effective_dns_ttl_for(
        account,
        &route.spec,
        false,
        caps,
      )?,
      None => crate::world::effective_dns_ttl(&route.spec, false),
    },
    tunnel: None,
  })
}

fn remote_ref(r: &RemoteRecord) -> RemoteRef {
  RemoteRef {
    scope: r.scope.clone(),
    remote_id: r.remote_id.clone(),
    record_type: r.canonical["type"].as_str().map(str::to_string),
  }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DnsCleanup {
  All,
  Scoped,
  None,
}

pub(super) type DnsRemovals<'a> =
  BTreeMap<(String, String, String), &'a db::OwnedRecord>;

#[cfg(test)]
pub(super) fn classify_dns_records<'a>(
  records: &'a [RemoteRecord],
  account: &str,
  owner_id: &str,
  deleting_owned: &mut DnsRemovals<'_>,
) -> (Vec<&'a RemoteRecord>, Vec<&'a RemoteRecord>, bool) {
  classify_dns_records_with_owner(
    records,
    account,
    owner_id,
    deleting_owned,
    true,
    &[],
  )
}

fn classify_dns_records_with_owner<'a>(
  records: &'a [RemoteRecord],
  account: &str,
  owner_id: &str,
  deleting_owned: &mut DnsRemovals<'_>,
  supports_comment: bool,
  owned: &[db::OwnedRecord],
) -> (Vec<&'a RemoteRecord>, Vec<&'a RemoteRecord>, bool) {
  let (mut ours, mut foreign) = (Vec::new(), Vec::new());
  let mut handover = false;
  for record in records {
    let owner = crate::dns_records::remote_owner(
      record,
      account,
      supports_comment,
      owned,
    );
    if owner == Some(owner_id) {
      ours.push(record);
      continue;
    }
    let key = (
      account.to_string(),
      record.scope.clone(),
      record.remote_id.clone(),
    );
    if deleting_owned
      .get(&key)
      .is_some_and(|old| owner == Some(old.route_id.as_str()))
    {
      handover = true;
      deleting_owned.remove(&key);
      ours.push(record);
    } else {
      foreign.push(record);
    }
  }
  (ours, foreign, handover)
}

pub(super) fn prefer_dns_record(
  records: &mut [&RemoteRecord],
  canonical: &serde_json::Value,
) {
  let target = &canonical["type"];
  if let Some((index, _)) =
    records.iter().enumerate().max_by_key(|(index, r)| {
      let same_type = &r.canonical["type"] == target;
      let same_content =
        same_type && r.canonical["content"] == canonical["content"];
      (same_content, same_type, std::cmp::Reverse(*index))
    })
  {
    records.swap(0, index);
  }
}

/// 要写 DNS 的域名、记录所有者，Pages 域名还带上边缘应用。
type DnsTarget<'a> =
  (String, String, Option<(&'a str, &'a EdgeAppSpec)>);

pub(super) fn retiring_ports(
  snap: &Snapshot,
  current: &World,
  desired: &World,
) -> BTreeMap<String, BTreeMap<(u16, bool), String>> {
  let mut reserved =
    BTreeMap::<String, BTreeMap<(u16, bool), String>>::new();
  for (name, old) in &current.services {
    let server =
      running_on(snap, current, name).unwrap_or(&old.spec.server);
    for (port, host) in &old.host_ports {
      let udp = old
        .spec
        .ports
        .iter()
        .find(|p| p.name == *port)
        .is_some_and(|p| p.udp);
      if desired.services.get(name).is_none_or(|new| {
        new.spec.server != server
          || !new.spec.ports.iter().any(|p| {
            p.name == *port
              && p.udp == udp
              && p.host.unwrap_or(*host) == *host
          })
      }) {
        reserved
          .entry(server.to_string())
          .or_default()
          .insert((*host, udp), name.clone());
      }
    }
  }
  reserved
}

/// 这次改动会让 DNS 期望值变化的域名：新增或改了的路由、指向变了的路由、改了的 Pages。
pub(super) fn affected_hosts(
  snap: &Snapshot,
  current: &World,
  before_net: &Net,
  desired: &World,
  net: &Net,
) -> BTreeSet<String> {
  let mut out: BTreeSet<String> = desired
    .routes
    .iter()
    .filter(|(host, r)| {
      current.routes.get(*host).is_none_or(|c| c != *r)
        || desired_record(snap, current, before_net, host).ok()
          != desired_record(snap, desired, net, host).ok()
    })
    .map(|(h, _)| h.clone())
    .collect();
  for (name, app) in &desired.edge_apps {
    if current
      .edge_apps
      .get(name)
      .is_none_or(|c| c.spec != app.spec)
    {
      out.extend(app.spec.domains.iter().cloned());
    }
  }
  let prior: BTreeMap<_, _> = current.layer4_tls_hosts().collect();
  for (host, gateway) in desired.layer4_tls_hosts() {
    if prior.get(host) != Some(&gateway)
      || desired_record(snap, current, before_net, host).ok()
        != desired_record(snap, desired, net, host).ok()
    {
      out.insert(host.to_string());
    }
  }
  out
}

pub(crate) async fn plan_dns_for_hosts(
  snap: &Snapshot,
  hosts: &BTreeSet<String>,
  target: Option<&str>,
) -> Vec<(String, Result<Option<StepPlan>, ApiError>)> {
  let net = snap.net(&snap.world);
  futures_util::future::join_all(hosts.iter().map(|host| {
    let net = &net;
    async move {
      let result = async {
        if snap
          .world
          .routes
          .get(host)
          .is_some_and(|r| r.spec.dns == RouteDnsMode::Manual)
        {
          return Err(ApiError::invalid(format!(
            "路由 {host} 使用手动 DNS，无法自动更新 DNS"
          )));
        }
        if snap.account_for(host).is_none() {
          return Err(ApiError::invalid(format!(
            "没有厂商账号管理 {host} 的 DNS"
          )));
        }
        if desired_record_at(snap, &snap.world, net, host, target)?
          .content
          == TUNNEL_PENDING
        {
          return Err(
            ApiError::new(
              ErrorCode::PlanStale,
              format!("{host} 的目标隧道尚未就绪"),
            )
            .suggest("wharf plan"),
          );
        }
        let mut b = Builder::default();
        let hosts = BTreeSet::from([host.clone()]);
        dns_items(
          &mut b,
          snap,
          &snap.world,
          net,
          None,
          Some(&hosts),
          DnsCleanup::None,
          target,
        )
        .await?;
        if b.items.iter().any(|item| item.action == Action::Adopt) {
          return Err(
            ApiError::invalid(format!(
              "{host} 的 DNS 需要先确认接管"
            ))
            .suggest("wharf plan"),
          );
        }
        Ok(b.steps.pop().map(|mut step| {
          step.items.clear();
          step
        }))
      }
      .await;
      (host.clone(), result)
    }
  }))
  .await
}

pub(super) fn dns_endpoint_changed(
  existing: &serde_json::Value,
  desired: &serde_json::Value,
) -> bool {
  ["type", "content", "proxied"]
    .iter()
    .any(|field| existing[*field] != desired[*field])
}

fn list_for_route<'a>(
  provider: &'a dyn wharf_providers::DnsProvider,
  host: &'a str,
) -> wharf_providers::BoxFut<'a, Vec<RemoteRecord>> {
  if provider.capabilities().supports_comment {
    provider.list(host)
  } else {
    provider.list_records(host, None)
  }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dns_items(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
  net: &Net,
  previous: Option<(&World, &Net)>,
  scope: Option<&BTreeSet<String>>,
  cleanup: DnsCleanup,
  target_gateway: Option<&str>,
) -> Result<(), ApiError> {
  let in_scope = |h: &str| scope.is_none_or(|s| s.contains(h));
  let edge_ids: Vec<String> = desired
    .edge_apps
    .values()
    .flat_map(|a| {
      a.spec.domains.iter().map(|d| crate::world::edge_owner(d))
    })
    .collect();
  let layer4_ids: BTreeMap<String, String> = desired
    .layer4_tls_hosts()
    .map(|(host, _)| (host.to_string(), format!("l4:{host}")))
    .collect();
  let live_ids: BTreeSet<&str> = desired
    .routes
    .values()
    .map(|r| r.id.as_str())
    .chain(edge_ids.iter().map(String::as_str))
    .chain(layer4_ids.values().map(String::as_str))
    .collect();
  let mut deleting_owned: DnsRemovals<'_> = snap
    .owned
    .iter()
    .filter(|owned| {
      let cleanup_allowed = match cleanup {
        DnsCleanup::All => true,
        DnsCleanup::Scoped => in_scope(&owned.hostname),
        DnsCleanup::None => false,
      };
      cleanup_allowed
        && !owned
          .route_id
          .starts_with(crate::dns_records::OWNER_PREFIX)
        && !live_ids.contains(owned.route_id.as_str())
    })
    .map(|owned| {
      (
        (
          owned.account.clone(),
          owned.scope.clone(),
          owned.remote_id.clone(),
        ),
        owned,
      )
    })
    .collect();

  for (host, route) in &desired.routes {
    if !in_scope(host) {
      continue;
    }
    for warning in plaintext_hop(desired, net, &route.spec) {
      b.warnings.push(format!("路由 {host}：{warning}"));
    }
  }

  if let Some((before_world, before_net)) = previous {
    for (host, route) in &desired.routes {
      if !in_scope(host) || route.spec.dns != RouteDnsMode::Manual {
        continue;
      }
      let before_route = before_world.routes.get(host);
      let switched_from_auto = before_route
        .is_some_and(|old| old.spec.dns != RouteDnsMode::Manual);
      if switched_from_auto
        && snap.owned.iter().any(|o| o.route_id == route.id)
      {
        b.warnings.push(format!(
          "路由 {host} 切为手动 DNS：远端已有 DNS 记录保留不动，后续删除或改网关时 Wharf 不再自动修改"
        ));
      }
      match desired_record_at(
        snap,
        desired,
        net,
        host,
        target_gateway,
      ) {
        Ok(after_rec) => {
          let target_changed = before_route.is_none()
            || switched_from_auto
            || desired_record_at(
              snap,
              before_world,
              before_net,
              host,
              target_gateway,
            )
            .ok()
            .is_none_or(|old| {
              old.record_type != after_rec.record_type
                || old.content != after_rec.content
            });
          if target_changed {
            b.warnings.push(format!(
              "路由 {host} 使用手动 DNS，请到你的 DNS 服务商配置 {} 记录指向 {}",
              after_rec.record_type, after_rec.content
            ));
          }
        }
        Err(_) if before_route.is_none() || switched_from_auto => {
          b.warnings.push(format!(
            "路由 {host} 使用手动 DNS，请到你的 DNS 服务商自行配置指向网关所在服务器的解析记录"
          ));
        }
        Err(_) => {}
      }
    }
  }

  // 代理路由，加上 Pages 的自定义域名；Workers 的由厂商连同 DNS 一起管，见 edge_plan。
  let mut targets: Vec<DnsTarget> = desired
    .routes
    .iter()
    .filter(|(host, r)| {
      in_scope(host) && r.spec.dns != RouteDnsMode::Manual
    })
    .map(|(host, r)| (host.clone(), r.id.clone(), None))
    .collect();
  if target_gateway.is_none() {
    targets.extend(
      layer4_ids
        .into_iter()
        .filter(|(host, _)| in_scope(host))
        .map(|(host, owner)| (host, owner, None)),
    );
  }
  for (name, app) in &desired.edge_apps {
    if app.spec.kind != EdgeKind::Pages {
      continue;
    }
    for d in app.spec.domains.iter().filter(|d| in_scope(d)) {
      targets.push((
        d.clone(),
        crate::world::edge_owner(d),
        Some((name.as_str(), &app.spec)),
      ));
    }
  }
  // 各域名的 DNS 记录并发读取：从国内逐个请求厂商 API 很慢。
  let mut fetched: BTreeMap<
    String,
    Result<Vec<RemoteRecord>, ApiError>,
  > = futures_util::future::join_all(targets.iter().filter_map(
    |(host, _, _)| {
      let (account, _) = snap.account_for(host)?;
      let provider = snapshot::dns_provider(account).ok()?;
      Some(async move {
        let records = snapshot::with_timeout_for(
          &account.kind,
          &format!("读取 {host} 的 DNS 记录"),
          list_for_route(provider.as_ref(), host),
        )
        .await;
        (host.clone(), records)
      })
    },
  ))
  .await
  .into_iter()
  .collect();
  for (host, owner_id, edge) in targets {
    let host = &host;
    let Some((account, zone)) = snap.account_for(host) else {
      b.warnings.push(format!(
        "没有厂商账号管理 {host} 所在的域名，DNS 需要自己配置（或执行 wharf ops account add）"
      ));
      continue;
    };
    let provider = snapshot::dns_provider(account)?;
    let caps = provider.capabilities();
    let spec = match edge {
      Some((name, app)) => {
        crate::edge_plan::pages_record(snap, name, app).await?
      }
      None => desired_record_at_for_caps(
        snap,
        desired,
        net,
        host,
        target_gateway,
        Some((&account.name, caps)),
      )?,
    };
    let want = spec.to_provider();
    wharf_providers::check_dns_capabilities(
      &account.name,
      host,
      Some(&zone),
      &want,
      &caps,
    )
    .map_err(|e| ApiError::invalid(e.message))?;
    if spec.content != TUNNEL_PENDING {
      provider.validate(host, &want).map_err(|e| {
        snapshot::provider_error_for(&account.kind, e)
      })?;
    }
    let mut records = match fetched.remove(host) {
      Some(records) => records?,
      None => {
        snapshot::with_timeout_for(
          &account.kind,
          &format!("读取 {host} 的 DNS 记录"),
          list_for_route(provider.as_ref(), host),
        )
        .await?
      }
    };
    if !caps.supports_comment {
      b.observe_dns(snap, &account.name, host, &records);
    }
    if !caps.supports_comment || owner_id.starts_with("l4:") {
      records.retain(|record| {
        matches!(
          record.canonical["type"].as_str(),
          Some("A" | "AAAA" | "CNAME")
        )
      });
    }
    let (mut ours, foreign, handover) =
      classify_dns_records_with_owner(
        &records,
        &account.name,
        &owner_id,
        &mut deleting_owned,
        caps.supports_comment,
        &snap.owned,
      );
    let gateway_changed = target_gateway.is_none()
      && (snap.pending.dns_cutovers.contains(host)
        || snap.world.routes.get(host).is_some_and(|old| {
          desired.routes.get(host).is_some_and(|new| {
            snap.world.live_gateway(host, &old.spec)
              != desired.live_gateway(host, &new.spec)
          })
        }));
    let canonical = want.canonical();
    let address = format!("{KIND_ROUTE}/{host}");
    let after = Some(canonical.clone());
    let upsert = |existing: Option<&RemoteRecord>,
                  extra: Vec<RemoteRef>,
                  verify_target: bool| {
      Step::DnsUpsert {
        hostname: host.clone(),
        account: account.name.clone(),
        spec: spec.clone(),
        existing: existing.map(remote_ref),
        extra,
        expected_gateway: target_gateway
          .or_else(|| {
            desired
              .routes
              .get(host)
              .and_then(|r| desired.live_gateway(host, &r.spec))
          })
          .map(str::to_string),
        verify_target,
      }
    };
    let title = format!("写入 {host} 的 DNS 记录");
    if !foreign.is_empty() {
      let mut targets: Vec<&RemoteRecord> = ours.clone();
      targets.extend(foreign.iter().copied());
      prefer_dns_record(&mut targets, &canonical);
      let existing = targets[0];
      let extra =
        targets[1..].iter().map(|r| remote_ref(r)).collect();
      let id = b.item(
        address,
        Layer::Dns,
        Action::Adopt,
        Some(json!(
          foreign
            .iter()
            .map(|r| r.canonical.clone())
            .collect::<Vec<_>>()
        )),
        after,
        vec![Impact::Overwrite],
        format!(
          "{host} 已有 {} 条不是 Wharf 创建的记录，接管会覆盖{}",
          foreign.len(),
          if targets.len() > 1 {
            "并删除多余记录"
          } else {
            ""
          }
        ),
      );
      b.step(vec![id], title, upsert(Some(existing), extra, true));
      continue;
    }
    prefer_dns_record(&mut ours, &canonical);
    match ours.as_slice() {
      [] => {
        let id = b.item(
          address,
          Layer::Dns,
          Action::Create,
          None,
          after,
          if edge.is_some() {
            vec![Impact::Public]
          } else {
            vec![]
          },
          if edge.is_some() {
            "新增边缘应用自定义域名的公网 DNS 记录".into()
          } else {
            format!("新建 {} 记录", spec.record_type)
          },
        );
        b.step(vec![id], title, upsert(None, vec![], true));
      }
      [only]
        if !handover
          && !gateway_changed
          && only.canonical == canonical => {}
      [first, rest @ ..] => {
        let id = b.item(
          address,
          Layer::Dns,
          Action::Update,
          Some(first.canonical.clone()),
          after,
          vec![Impact::Restart],
          if handover {
            "移交 DNS 记录归属并更新内容".to_string()
          } else if first.canonical == canonical {
            "删除重复的记录".to_string()
          } else {
            "记录内容变化".to_string()
          },
        );
        let extra = rest.iter().map(|r| remote_ref(r)).collect();
        let verify_target =
          dns_endpoint_changed(&first.canonical, &canonical)
            || handover
            || gateway_changed;
        b.step(
          vec![id],
          title,
          upsert(Some(first), extra, verify_target),
        );
      }
    }
  }
  // 已删除路由留下的记录。
  for owned in deleting_owned.values() {
    let id = b.item(
      format!("{KIND_ROUTE}/{}", owned.hostname),
      Layer::Dns,
      Action::Delete,
      Some(json!({ "account": owned.account, "remote_id": owned.remote_id })),
      None,
      vec![Impact::Remove],
      "删除路由留下的 DNS 记录",
    );
    b.step(
      vec![id],
      format!("删除 {} 的 DNS 记录", owned.hostname),
      Step::DnsDelete {
        hostname: owned.hostname.clone(),
        account: owned.account.clone(),
        remote: RemoteRef {
          scope: owned.scope.clone(),
          remote_id: owned.remote_id.clone(),
          record_type: None,
        },
        owner: Some(owned.route_id.clone()),
      },
    );
  }

  Ok(())
}
