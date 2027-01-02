//! `plan --target` 的运行时条目/步骤裁剪、编号重排与自动带入原因标注。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  ApiError,
  plan::{Layer, PlanItem},
};

use crate::{
  db::Write,
  render::Net,
  snapshot::{self, Snapshot},
  world::{
    KIND_ACTION_SET, KIND_BOOKMARK, KIND_DNS, KIND_EDGE,
    KIND_EGRESS_PROXY, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
    KIND_SERVICE, KIND_VAR, World,
  },
};

use super::{
  Builder,
  dns::affected_hosts,
  target::{
    TargetAddr, TargetContext, TargetKind, align_before_net,
    parse_kind_name,
  },
  target_closure::route_points_to,
  target_guard::RuntimeAllowed,
};

impl TargetContext {
  /// 在容器镜像/限额预检前先去掉无关服务的漂移条目与步骤，避免访问无关 agent。
  pub(crate) fn prune_service_phase(&self, b: &mut Builder) {
    let keep_ids: BTreeSet<u32> = b
      .items
      .iter()
      .filter(|item| {
        if let Some(name) = item.address.strip_prefix("service/") {
          self.allows_service(name)
        } else if let Some(rest) =
          item.address.strip_prefix("pubsvc/")
        {
          rest
            .split_once('/')
            .is_some_and(|(_, svc)| self.allows_service(svc))
        } else {
          true
        }
      })
      .map(|item| item.id)
      .collect();
    if keep_ids.len() == b.items.len() {
      return;
    }
    retain_and_renumber(b, &keep_ids);
  }

  /// 仅配置改动的快路收尾：标明自动带入原因、校验显式目标与总一致性。
  pub(crate) fn finalize_config_only(
    &self,
    snap: &Snapshot,
    current: &World,
    desired: &World,
    writes: &[Write],
    b: &mut Builder,
  ) -> Result<(), ApiError> {
    for item in &mut b.items {
      if let Some(addr) = parse_item_resource(&item.address) {
        item.auto_included_reason = self.closure_reason(&addr);
      }
    }
    self.ensure_targets_present(snap, current, desired, &b.items)?;
    self.verify_pruned_invariants(
      snap,
      (current, desired),
      writes,
      b,
      &RuntimeAllowed::default(),
    )?;
    b.targets =
      self.explicit.iter().map(TargetAddr::address).collect();
    Ok(())
  }

  /// 计划条目与步骤全部收集后，按依赖闭包与必需运行时联动裁剪无关漂移、重排编号并做总一致性校验。
  pub(crate) fn finalize(
    &self,
    snap: &Snapshot,
    (current, desired): (&World, &World),
    nets: (&Net, &Net),
    writes: &[Write],
    b: &mut Builder,
  ) -> Result<(), ApiError> {
    let (before_net, net) = nets;
    let before_net_cmp = align_before_net(before_net, net);
    let dns_affected =
      affected_hosts(snap, current, &before_net_cmp, desired, net);
    let dns_record_affected = crate::dns_records::affected_ids(
      current,
      &before_net_cmp,
      desired,
      net,
    );

    let mut changed_gateways = BTreeMap::<String, String>::new();
    for gw in desired
      .gateways
      .keys()
      .chain(current.gateways.keys())
      .collect::<BTreeSet<_>>()
    {
      let before =
        snapshot::gateway_render(current, &before_net_cmp, gw)
          .ok()
          .map(|r| (r.compose_hash, r.config_hash));
      let after = snapshot::gateway_render(desired, net, gw)
        .ok()
        .map(|r| (r.compose_hash, r.config_hash));
      if before != after {
        changed_gateways.insert(
          gw.clone(),
          gateway_sync_reason(self, current, desired, gw),
        );
      }
    }
    let before_links: BTreeMap<LinkKey, String> =
      crate::link::projects(current, &before_net_cmp)
        .unwrap_or_default()
        .into_iter()
        .map(|p| ((p.server, p.project), p.hash))
        .collect();
    let after_links: BTreeMap<LinkKey, (String, String)> =
      crate::link::projects(desired, net)
        .unwrap_or_default()
        .into_iter()
        .map(|p| ((p.server, p.project), (p.hash, p.gateway)))
        .collect();
    let mut egress_servers = BTreeMap::<String, String>::new();
    for srv in desired.servers.keys() {
      if self
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, srv))
      {
        continue;
      }
      if crate::egress::effective(srv, current, &before_net_cmp)
        != crate::egress::effective(srv, desired, net)
      {
        egress_servers.insert(
          srv.clone(),
          egress_change_reason(self, current, desired, srv),
        );
      }
    }
    for svc in self.service_names() {
      if let Some(row) = desired.services.get(&svc)
        && row.spec.use_egress
      {
        egress_servers
          .entry(row.spec.server.clone())
          .or_insert_with(|| {
            format!(
              "因 {} 上的目标服务启用了出口代理而自动包含",
              row.spec.server
            )
          });
      }
    }
    let kept_edge_domains =
      kept_edge_domain_map(snap, current, desired, &self.closure);
    let kept_layer4_hosts =
      kept_layer4_host_map(current, desired, &self.closure);

    let ctx = FinalizeContext {
      dns_affected: &dns_affected,
      dns_record_affected: &dns_record_affected,
      changed_gateways: &changed_gateways,
      before_links: &before_links,
      after_links: &after_links,
      egress_servers: &egress_servers,
      kept_edge_domains: &kept_edge_domains,
      kept_layer4_hosts: &kept_layer4_hosts,
    };
    let mut keep_ids = BTreeSet::new();
    let mut reasons = BTreeMap::<u32, Option<String>>::new();
    let mut runtime = RuntimeAllowed::default();
    for item in &b.items {
      if let Some(keep) =
        classify_item(self, item, &ctx, &mut runtime)
      {
        keep_ids.insert(item.id);
        let reason = match keep {
          KeepItem::Explicit => None,
          KeepItem::Auto(why) => Some(why),
        };
        reasons.insert(item.id, reason);
      }
    }
    for item in &mut b.items {
      if let Some(reason) = reasons.remove(&item.id) {
        item.auto_included_reason = reason;
      }
    }
    retain_and_renumber(b, &keep_ids);
    self.ensure_targets_present(snap, current, desired, &b.items)?;
    self.verify_pruned_invariants(
      snap,
      (current, desired),
      writes,
      b,
      &runtime,
    )?;
    b.targets =
      self.explicit.iter().map(TargetAddr::address).collect();
    Ok(())
  }
}

pub(super) type LinkKey = (String, String);

enum KeepItem {
  Explicit,
  Auto(String),
}

impl KeepItem {
  fn from_closure(reason: Option<String>) -> Self {
    match reason {
      Some(why) => Self::Auto(why),
      None => Self::Explicit,
    }
  }
}

struct FinalizeContext<'a> {
  dns_affected: &'a BTreeSet<String>,
  dns_record_affected: &'a BTreeSet<String>,
  changed_gateways: &'a BTreeMap<String, String>,
  before_links: &'a BTreeMap<LinkKey, String>,
  after_links: &'a BTreeMap<LinkKey, (String, String)>,
  egress_servers: &'a BTreeMap<String, String>,
  kept_edge_domains: &'a BTreeMap<String, String>,
  kept_layer4_hosts: &'a BTreeMap<String, String>,
}

fn classify_item(
  ctx: &TargetContext,
  item: &PlanItem,
  f: &FinalizeContext<'_>,
  runtime: &mut RuntimeAllowed,
) -> Option<KeepItem> {
  let (kind, rest) = item.address.split_once('/')?;
  match kind {
    KIND_SERVICE => {
      let addr = TargetAddr::new(TargetKind::Service, rest);
      if ctx.closure.contains_key(&addr) {
        Some(KeepItem::from_closure(ctx.closure_reason(&addr)))
      } else {
        ctx
          .auto_downstream
          .get(rest)
          .map(|reason| KeepItem::Auto(reason.clone()))
      }
    }
    KIND_SERVER | KIND_BOOKMARK | KIND_ACTION_SET
    | KIND_EGRESS_PROXY | KIND_VAR | KIND_EDGE => {
      let addr = parse_item_resource(&item.address)?;
      ctx
        .closure
        .contains_key(&addr)
        .then(|| KeepItem::from_closure(ctx.closure_reason(&addr)))
    }
    KIND_GATEWAY => {
      let addr = TargetAddr::new(TargetKind::Gateway, rest);
      if ctx.closure.contains_key(&addr) {
        Some(KeepItem::from_closure(ctx.closure_reason(&addr)))
      } else if let Some(reason) = f.changed_gateways.get(rest) {
        runtime.gateways.insert(rest.to_string());
        Some(KeepItem::Auto(reason.clone()))
      } else {
        None
      }
    }
    KIND_ROUTE => {
      let addr = TargetAddr::new(TargetKind::Route, rest);
      if ctx.closure.contains_key(&addr) {
        Some(KeepItem::from_closure(ctx.closure_reason(&addr)))
      } else if let Some(edge_app) = f.kept_edge_domains.get(rest) {
        runtime.routes.insert(rest.to_string());
        Some(KeepItem::Auto(format!(
          "因 edge/{edge_app} 绑定此域名而自动包含"
        )))
      } else if item.layer == Layer::Dns
        && let Some(gw) = f.kept_layer4_hosts.get(rest)
      {
        runtime.routes.insert(rest.to_string());
        Some(KeepItem::Auto(format!(
          "因 gateway/{gw} 的四层 TLS 转发使用此域名而自动包含"
        )))
      } else if matches!(item.layer, Layer::Dns | Layer::Edge)
        && f.dns_affected.contains(rest)
      {
        runtime.routes.insert(rest.to_string());
        Some(KeepItem::Auto(
          "因关联网关或边缘应用变更需同步解析而自动包含".into(),
        ))
      } else {
        None
      }
    }
    "sso_account" => {
      let addr = TargetAddr::new(TargetKind::Route, rest);
      ctx
        .closure
        .contains_key(&addr)
        .then(|| KeepItem::from_closure(ctx.closure_reason(&addr)))
    }
    "pubsvc" => {
      let (_, svc) = rest.split_once('/')?;
      let addr = TargetAddr::new(TargetKind::Service, svc);
      if ctx.closure.contains_key(&addr) {
        Some(KeepItem::from_closure(ctx.closure_reason(&addr)))
      } else {
        ctx
          .auto_downstream
          .get(svc)
          .map(|reason| KeepItem::Auto(reason.clone()))
      }
    }
    KIND_DNS => {
      let addr = TargetAddr::new(TargetKind::Dns, rest);
      if ctx.closure.contains_key(&addr) {
        Some(KeepItem::from_closure(ctx.closure_reason(&addr)))
      } else if f.dns_record_affected.contains(rest) {
        runtime.dns_records.insert(rest.to_string());
        Some(KeepItem::Auto(
          "因引用服务器地址变更需同步 DNS 记录而自动包含".into(),
        ))
      } else {
        None
      }
    }
    "egress" => {
      let addr = TargetAddr::new(TargetKind::Server, rest);
      if ctx.closure.contains_key(&addr) {
        Some(KeepItem::from_closure(ctx.closure_reason(&addr)))
      } else if let Some(reason) = f.egress_servers.get(rest) {
        runtime.egress_servers.insert(rest.to_string());
        Some(KeepItem::Auto(reason.clone()))
      } else {
        None
      }
    }
    "baseline" | "docker" => {
      let addr = TargetAddr::new(TargetKind::Server, rest);
      ctx
        .closure
        .contains_key(&addr)
        .then(|| KeepItem::from_closure(ctx.closure_reason(&addr)))
    }
    "network" => {
      let server = rest.strip_suffix("/tailscale")?;
      let addr = TargetAddr::new(TargetKind::Server, server);
      ctx
        .closure
        .contains_key(&addr)
        .then(|| KeepItem::from_closure(ctx.closure_reason(&addr)))
    }
    "link" => {
      let (server, project) = rest.split_once('/')?;
      let srv_addr = TargetAddr::new(TargetKind::Server, server);
      if ctx.closure.contains_key(&srv_addr) {
        return Some(KeepItem::from_closure(
          ctx.closure_reason(&srv_addr),
        ));
      }
      let key = (server.to_string(), project.to_string());
      let before_hash = f.before_links.get(&key);
      let after_entry = f.after_links.get(&key);
      let changed = before_hash != after_entry.map(|(h, _)| h);
      let gateway_kept = after_entry.is_some_and(|(_, gw)| {
        ctx
          .closure
          .contains_key(&TargetAddr::new(TargetKind::Gateway, gw))
          || f.changed_gateways.contains_key(gw)
      });
      if changed || gateway_kept {
        runtime.links.insert(key);
        Some(KeepItem::Auto(
          "因网关或跨机服务链路变更而自动包含".into(),
        ))
      } else {
        None
      }
    }
    _ => None,
  }
}

fn gateway_sync_reason(
  ctx: &TargetContext,
  current: &World,
  desired: &World,
  gateway: &str,
) -> String {
  let mut triggers = BTreeSet::new();
  for addr in ctx.closure.keys() {
    match addr.kind {
      TargetKind::Route => {
        let on_gw = [current, desired].into_iter().any(|w| {
          w.routes.get(&addr.name).is_some_and(|r| {
            w.route_gateways(&r.spec).contains(&gateway)
          })
        });
        if on_gw {
          triggers.insert(addr.address());
        }
      }
      TargetKind::Service => {
        let on_gw = [current, desired].into_iter().any(|w| {
          w.routes.values().any(|r| {
            route_points_to(&r.spec, &addr.name)
              && w.route_gateways(&r.spec).contains(&gateway)
          }) || w.gateways.get(gateway).is_some_and(|g| {
            g.spec.layer4.iter().any(|f| {
              f.service.as_deref() == Some(addr.name.as_str())
            })
          })
        });
        if on_gw {
          triggers.insert(addr.address());
        }
      }
      TargetKind::Server
      | TargetKind::Gateway
      | TargetKind::Edge
      | TargetKind::Bookmark
      | TargetKind::ActionSet
      | TargetKind::EgressProxy
      | TargetKind::Var
      | TargetKind::Dns => {}
    }
  }
  if triggers.is_empty() {
    "因所选目标变更需同步网关配置而自动包含".into()
  } else {
    let list: Vec<&str> =
      triggers.iter().map(String::as_str).collect();
    format!("因 {} 变更需同步网关配置而自动包含", list.join("、"))
  }
}

fn egress_change_reason(
  ctx: &TargetContext,
  current: &World,
  desired: &World,
  server: &str,
) -> String {
  let mut triggers = BTreeSet::new();
  for world in [current, desired] {
    let Some(row) = world.servers.get(server) else {
      continue;
    };
    for exit in crate::egress::via_candidates(&row.settings) {
      if let Some(proxy) = exit.strip_prefix("proxy:") {
        let addr = TargetAddr::new(TargetKind::EgressProxy, proxy);
        if ctx.closure.contains_key(&addr)
          && current.egress_proxies.get(proxy)
            != desired.egress_proxies.get(proxy)
        {
          triggers.insert(addr.address());
        }
      } else if wharf_api_types::egress::upstream_url(exit).is_none()
      {
        let addr = TargetAddr::new(TargetKind::Server, exit);
        if ctx.closure.contains_key(&addr)
          && current.servers.get(exit) != desired.servers.get(exit)
        {
          triggers.insert(addr.address());
        }
      }
    }
  }
  if triggers.is_empty() {
    format!("出口配置引用了 {}", ctx.explicit[0].address())
  } else {
    let list: Vec<&str> =
      triggers.iter().map(String::as_str).collect();
    format!("出口配置引用了 {}", list.join("、"))
  }
}

fn kept_layer4_host_map(
  current: &World,
  desired: &World,
  closure: &BTreeMap<TargetAddr, Vec<String>>,
) -> BTreeMap<String, String> {
  let mut out = BTreeMap::new();
  for addr in closure.keys() {
    if addr.kind != TargetKind::Gateway {
      continue;
    }
    for world in [current, desired] {
      for (host, gw) in world.layer4_tls_hosts() {
        if gw == addr.name.as_str() {
          out.insert(host.to_string(), addr.name.clone());
        }
      }
    }
  }
  out
}

fn kept_edge_domain_map(
  snap: &Snapshot,
  current: &World,
  desired: &World,
  closure: &BTreeMap<TargetAddr, Vec<String>>,
) -> BTreeMap<String, String> {
  let mut out = BTreeMap::new();
  for addr in closure.keys() {
    if addr.kind != TargetKind::Edge {
      continue;
    }
    for world in [current, desired] {
      if let Some(app) = world.edge_apps.get(&addr.name) {
        for domain in &app.spec.domains {
          out.insert(domain.clone(), addr.name.clone());
        }
      }
    }
    for row in &snap.edge_domains {
      if row.app == addr.name {
        out.insert(row.hostname.clone(), addr.name.clone());
      }
    }
  }
  out
}

fn parse_item_resource(address: &str) -> Option<TargetAddr> {
  let (kind, name) = address.split_once('/')?;
  parse_kind_name(kind, name)
}

pub(super) fn item_matches_target(
  item: &PlanItem,
  target: &TargetAddr,
  snap: &Snapshot,
  current: &World,
  desired: &World,
) -> bool {
  match target.kind {
    TargetKind::Server => {
      item.address == format!("{KIND_SERVER}/{}", target.name)
        || item.address == format!("egress/{}", target.name)
        || item.address == format!("baseline/{}", target.name)
        || item.address == format!("docker/{}", target.name)
        || item.address
          == format!("network/{}/tailscale", target.name)
        || item.address.starts_with(&format!("link/{}/", target.name))
    }
    TargetKind::Service => {
      item.address == format!("{KIND_SERVICE}/{}", target.name)
        || item
          .address
          .strip_prefix("pubsvc/")
          .and_then(|rest| rest.split_once('/'))
          .is_some_and(|(_, svc)| svc == target.name)
    }
    TargetKind::Route => {
      item.address == format!("{KIND_ROUTE}/{}", target.name)
        || item.address == format!("sso_account/{}", target.name)
    }
    TargetKind::Edge => {
      item.address == format!("{KIND_EDGE}/{}", target.name)
        || item.address.strip_prefix("route/").is_some_and(|host| {
          [current, desired].into_iter().any(|w| {
            w.edge_apps.get(&target.name).is_some_and(|app| {
              app.spec.domains.iter().any(|d| d == host)
            })
          }) || snap
            .edge_domains
            .iter()
            .any(|d| d.app == target.name && d.hostname == host)
        })
    }
    TargetKind::Gateway => {
      item.address == target.address()
        || (item.layer == Layer::Dns
          && item.address.strip_prefix("route/").is_some_and(
            |host| {
              [current, desired].into_iter().any(|w| {
                w.layer4_tls_hosts().any(|(h, gw)| {
                  gw == target.name.as_str() && h == host
                })
              })
            },
          ))
    }
    TargetKind::Bookmark
    | TargetKind::ActionSet
    | TargetKind::EgressProxy
    | TargetKind::Var
    | TargetKind::Dns => item.address == target.address(),
  }
}

fn retain_and_renumber(b: &mut Builder, keep_ids: &BTreeSet<u32>) {
  let mut id_map = BTreeMap::new();
  let mut next_items = Vec::with_capacity(keep_ids.len());
  for mut item in std::mem::take(&mut b.items) {
    if keep_ids.contains(&item.id) {
      let new_id = next_items.len() as u32 + 1;
      id_map.insert(item.id, new_id);
      item.id = new_id;
      next_items.push(item);
    }
  }
  b.items = next_items;

  let mut next_steps = Vec::with_capacity(b.steps.len());
  for mut step in std::mem::take(&mut b.steps) {
    step.items = step
      .items
      .into_iter()
      .filter_map(|old| id_map.get(&old).copied())
      .collect();
    if !step.items.is_empty() {
      next_steps.push(step);
    }
  }
  b.steps = next_steps;

  let old_effects = std::mem::take(&mut b.route_effects);
  for (old_id, routes) in old_effects {
    if let Some(&new_id) = id_map.get(&old_id) {
      b.route_effects.insert(new_id, routes);
    }
  }
}
