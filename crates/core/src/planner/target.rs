//! `wharf plan --target <kind/name>` 的目标解析、请求裁剪与上下文定义。
//!
//! 裁剪必须在控制面完成并落库成独立计划（自带 plan_id、base_versions、
//! baseline_scope、writes、steps、needs_confirm），执行端只认这份裁剪后的计划。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  ApiError,
  plan::{PlanItem, PlanRequest},
  spec::Change,
};

use crate::{
  render::Net,
  snapshot::Snapshot,
  world::{
    KIND_ACTION_SET, KIND_BOOKMARK, KIND_DNS, KIND_EDGE,
    KIND_EGRESS_PROXY, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
    KIND_SERVICE, KIND_VAR, World,
  },
};

use super::{dns::affected_hosts, target_closure::compute_closure};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TargetKind {
  Server,
  Service,
  Gateway,
  Route,
  Edge,
  Bookmark,
  ActionSet,
  EgressProxy,
  Var,
  Dns,
}

impl TargetKind {
  pub(crate) fn as_str(self) -> &'static str {
    match self {
      Self::Server => KIND_SERVER,
      Self::Service => KIND_SERVICE,
      Self::Gateway => KIND_GATEWAY,
      Self::Route => KIND_ROUTE,
      Self::Edge => KIND_EDGE,
      Self::Bookmark => KIND_BOOKMARK,
      Self::ActionSet => KIND_ACTION_SET,
      Self::EgressProxy => KIND_EGRESS_PROXY,
      Self::Var => KIND_VAR,
      Self::Dns => KIND_DNS,
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TargetAddr {
  pub(crate) kind: TargetKind,
  pub(crate) name: String,
}

impl TargetAddr {
  pub(crate) fn new(kind: TargetKind, name: impl AsRef<str>) -> Self {
    Self {
      kind,
      name: name.as_ref().to_string(),
    }
  }

  pub(crate) fn address(&self) -> String {
    format!("{}/{}", self.kind.as_str(), self.name)
  }
}

/// 构造对比用 `before_net`：整体对齐为本次探测的 `net.reach`，避免历史 reach 缓存为空或过期制造假差异。
pub(super) fn align_before_net(before_net: &Net, net: &Net) -> Net {
  let mut aligned = before_net.clone();
  aligned.reach.clone_from(&net.reach);
  aligned
}

pub(crate) fn reject_service_action() -> ApiError {
  ApiError::invalid("service_action 不能与 --target 同时使用")
    .with_hint("批量服务操作已自带目标筛选；如需按对象裁剪请使用 wharf plan --target <类型>/<名称>")
}

/// 解析并规范化 `--target <kind/name>`。
pub(crate) fn parse_target(
  raw: &str,
) -> Result<TargetAddr, ApiError> {
  let trimmed = raw.trim();
  let Some((kind_raw, name_raw)) = trimmed.split_once('/') else {
    return Err(
      ApiError::invalid(format!(
        "目标格式错误：{trimmed}，应写成 <类型>/<名称>"
      ))
      .with_hint(
        "示例：--target service/app、--target route/app.example.test、--target gateway/gw、--target server/s1",
      ),
    );
  };
  let name = name_raw.trim();
  if name.is_empty() {
    return Err(
      ApiError::invalid(format!("目标名称不能为空：{trimmed}"))
        .with_hint("格式应为 <类型>/<名称>，例如 service/app"),
    );
  }
  let kind_key = kind_raw.trim().to_ascii_lowercase();
  let kind = match kind_key.as_str() {
    "server" | "srv" => TargetKind::Server,
    "service" | "svc" => TargetKind::Service,
    "gateway" | "gw" => TargetKind::Gateway,
    "route" | "rt" => TargetKind::Route,
    "edge" => TargetKind::Edge,
    "bookmark" => TargetKind::Bookmark,
    "action_set" => TargetKind::ActionSet,
    "egress_proxy" => TargetKind::EgressProxy,
    "var" => TargetKind::Var,
    "dns" => TargetKind::Dns,
    other => {
      return Err(
        ApiError::invalid(format!("不支持的 --target 类型：{other}"))
          .with_hint(
            "支持的类型：service、route、gateway、server、edge、dns、var、bookmark、action_set、egress_proxy",
          ),
      );
    }
  };
  let normalized = match kind {
    TargetKind::Route => {
      if name.contains(':') {
        return Err(
          ApiError::invalid(format!("路由目标不能包含端口：{name}"))
            .with_hint(
              "请只填写域名本身，例如 --target route/app.example.test",
            ),
        );
      }
      crate::world::normalize_route_hostname(name).map_err(|err| {
        ApiError::invalid(format!(
          "路由目标域名不合法：{name}（{}）",
          err.message
        ))
        .with_hint(
          "请填写不含协议、路径和端口的域名，例如 --target route/app.example.test",
        )
      })?
    }
    TargetKind::Dns => crate::dns_records::normalize_id(name)
      .map_err(|err| {
        if err.hint.is_some() {
          err
        } else {
          err.with_hint(
            "请检查纯 DNS 记录 ID，例如 --target dns/my-record",
          )
        }
      })?,
    TargetKind::Server
    | TargetKind::Service
    | TargetKind::Gateway
    | TargetKind::Edge
    | TargetKind::Bookmark
    | TargetKind::ActionSet
    | TargetKind::EgressProxy
    | TargetKind::Var => name.to_string(),
  };
  Ok(TargetAddr::new(kind, normalized))
}

pub(super) fn parse_kind_name(
  kind: &str,
  name: &str,
) -> Option<TargetAddr> {
  let kind = match kind {
    KIND_SERVER => TargetKind::Server,
    KIND_SERVICE => TargetKind::Service,
    KIND_GATEWAY => TargetKind::Gateway,
    KIND_ROUTE => TargetKind::Route,
    KIND_EDGE => TargetKind::Edge,
    KIND_BOOKMARK => TargetKind::Bookmark,
    KIND_ACTION_SET => TargetKind::ActionSet,
    KIND_EGRESS_PROXY => TargetKind::EgressProxy,
    KIND_VAR => TargetKind::Var,
    KIND_DNS => TargetKind::Dns,
    _ => return None,
  };
  Some(TargetAddr::new(kind, name))
}

/// 穷尽匹配每一种 `Change`，返回它对应的规范目标地址。
pub(crate) fn change_address(
  change: &Change,
) -> Result<Option<TargetAddr>, ApiError> {
  match change {
    Change::UpsertActionSet { name, .. }
    | Change::RemoveActionSet { name } => {
      Ok(Some(TargetAddr::new(TargetKind::ActionSet, name)))
    }
    Change::UpsertEgressProxy { name, .. }
    | Change::RemoveEgressProxy { name } => {
      Ok(Some(TargetAddr::new(TargetKind::EgressProxy, name)))
    }
    Change::UpsertVar { name, .. } | Change::RemoveVar { name } => {
      Ok(Some(TargetAddr::new(TargetKind::Var, name)))
    }
    Change::UpsertBookmark { id: Some(id), .. }
    | Change::RemoveBookmark { id } => {
      Ok(Some(TargetAddr::new(TargetKind::Bookmark, id)))
    }
    Change::UpsertBookmark { id: None, .. } => Ok(None),
    Change::UpdateServer { name, .. } => {
      Ok(Some(TargetAddr::new(TargetKind::Server, name)))
    }
    Change::UpsertService { name, .. }
    | Change::SetCrashGuard { name, .. }
    | Change::EditServiceTags { name, .. }
    | Change::RemoveService { name, .. }
    | Change::RefreshImages { name, .. }
    | Change::RetagImage { name, .. } => {
      Ok(Some(TargetAddr::new(TargetKind::Service, name)))
    }
    Change::AdoptData { service, .. } => {
      Ok(Some(TargetAddr::new(TargetKind::Service, service)))
    }
    Change::UpsertGateway { name, .. }
    | Change::RemoveGateway { name } => {
      Ok(Some(TargetAddr::new(TargetKind::Gateway, name)))
    }
    Change::UpsertRoute { spec, .. } => {
      let host =
        crate::world::normalize_route_hostname(&spec.hostname)?;
      Ok(Some(TargetAddr::new(TargetKind::Route, host)))
    }
    Change::RemoveRoute { hostname } => {
      let host = crate::world::normalize_route_hostname(hostname)?;
      Ok(Some(TargetAddr::new(TargetKind::Route, host)))
    }
    Change::UpsertEdgeApp { name, .. }
    | Change::ImportEdgeApp { name, .. }
    | Change::RemoveEdgeApp { name } => {
      Ok(Some(TargetAddr::new(TargetKind::Edge, name)))
    }
    Change::UpsertDnsRecord { id, .. }
    | Change::RemoveDnsRecord { id } => {
      let norm = crate::dns_records::normalize_id(id)?;
      Ok(Some(TargetAddr::new(TargetKind::Dns, norm)))
    }
  }
}

pub(crate) struct TargetContext {
  pub(super) explicit: Vec<TargetAddr>,
  pub(super) explicit_set: BTreeSet<TargetAddr>,
  /// 闭包内所有对象 -> 自动带入原因列表（显式目标为空列表）。
  pub(super) closure: BTreeMap<TargetAddr, Vec<String>>,
  /// `desired_full` 相对 `current` 有改动、但未进闭包的对象，用于校验失败兜底提示。
  pub(super) omitted_changes: BTreeSet<TargetAddr>,
  /// 因目标变更导致渲染哈希变化而自动带入的下游服务 -> 原因。
  pub(super) auto_downstream: BTreeMap<String, String>,
}

impl TargetContext {
  /// 当请求包含 `targets` 时，校验目标存在性、推导必需依赖闭包并裁剪 `desired` 与 `req.changes`。
  pub(crate) fn prepare(
    snap: &Snapshot,
    current: &World,
    desired: &mut World,
    req: &mut PlanRequest,
    extra_secrets: &mut BTreeMap<String, String>,
    extra_sso_accounts: &mut BTreeMap<String, String>,
  ) -> Result<Option<Self>, ApiError> {
    if req.targets.is_empty() {
      return Ok(None);
    }
    let mut explicit = Vec::new();
    let mut explicit_set = BTreeSet::new();
    for raw in &req.targets {
      let parsed = parse_target(raw)?;
      if explicit_set.insert(parsed.clone()) {
        explicit.push(parsed);
      }
    }
    for target in &explicit {
      if !target_exists(snap, current, desired, target) {
        return Err(
          ApiError::not_found(format!(
            "目标 {} 不存在",
            target.address()
          ))
          .with_hint(
            "请核对 <类型>/<名称>，或先运行 wharf status / wharf plan 查看可用对象",
          )
          .suggest("wharf plan"),
        );
      }
    }
    let closure = compute_closure(current, desired, &explicit);
    let omitted_changes =
      collect_omitted_changes(current, desired, &closure);
    *desired = build_pruned_desired(current, desired, &closure);

    // 过滤随 changes 附带的副作用信息，防止未选中对象的 purge/refresh/secret 泄漏。
    let mut kept_changes = Vec::with_capacity(req.changes.len());
    for change in std::mem::take(&mut req.changes) {
      let keep = match change_address(&change)? {
        Some(addr) => closure.contains_key(&addr),
        None => false,
      };
      if keep {
        kept_changes.push(change);
      }
    }
    req.changes = kept_changes;
    let kept_route_secrets: BTreeSet<String> = closure
      .keys()
      .filter(|addr| addr.kind == TargetKind::Route)
      .map(|addr| crate::render::route_auth_secret(&addr.name))
      .collect();
    extra_secrets.retain(|k, _| kept_route_secrets.contains(k));
    extra_sso_accounts.retain(|host, _| {
      closure.contains_key(&TargetAddr::new(TargetKind::Route, host))
    });

    Ok(Some(Self {
      explicit,
      explicit_set,
      closure,
      omitted_changes,
      auto_downstream: BTreeMap::new(),
    }))
  }

  pub(crate) fn service_names(&self) -> BTreeSet<String> {
    self
      .closure
      .keys()
      .filter(|addr| addr.kind == TargetKind::Service)
      .map(|addr| addr.name.clone())
      .chain(self.auto_downstream.keys().cloned())
      .collect()
  }

  pub(crate) fn allows_service(&self, name: &str) -> bool {
    self
      .closure
      .contains_key(&TargetAddr::new(TargetKind::Service, name))
      || self.auto_downstream.contains_key(name)
  }

  pub(crate) fn dns_hosts(
    &self,
    snap: &Snapshot,
    current: &World,
    desired: &World,
    nets: (&Net, &Net),
  ) -> BTreeSet<String> {
    let (before_net, net) = nets;
    let before_net_cmp = align_before_net(before_net, net);
    let mut hosts =
      affected_hosts(snap, current, &before_net_cmp, desired, net);
    for addr in self.closure.keys() {
      match addr.kind {
        TargetKind::Route => {
          hosts.insert(addr.name.clone());
        }
        TargetKind::Edge => {
          for world in [current, desired] {
            if let Some(app) = world.edge_apps.get(&addr.name) {
              hosts.extend(app.spec.domains.iter().cloned());
            }
          }
          for row in &snap.edge_domains {
            if row.app == addr.name {
              hosts.insert(row.hostname.clone());
            }
          }
        }
        TargetKind::Gateway => {
          for world in [current, desired] {
            for (host, gw) in world.layer4_tls_hosts() {
              if gw == addr.name {
                hosts.insert(host.to_string());
              }
            }
          }
        }
        TargetKind::Server
        | TargetKind::Service
        | TargetKind::Bookmark
        | TargetKind::ActionSet
        | TargetKind::EgressProxy
        | TargetKind::Var
        | TargetKind::Dns => {}
      }
    }
    hosts
  }

  pub(crate) fn dns_record_ids(
    &self,
    current: &World,
    desired: &World,
    nets: (&Net, &Net),
  ) -> BTreeSet<String> {
    let (before_net, net) = nets;
    let before_net_cmp = align_before_net(before_net, net);
    let mut ids = crate::dns_records::affected_ids(
      current,
      &before_net_cmp,
      desired,
      net,
    );
    for addr in self.closure.keys() {
      if addr.kind == TargetKind::Dns {
        ids.insert(addr.name.clone());
      }
    }
    ids
  }

  pub(super) fn closure_reason(
    &self,
    addr: &TargetAddr,
  ) -> Option<String> {
    if self.explicit_set.contains(addr) {
      return None;
    }
    self
      .closure
      .get(addr)
      .filter(|list| !list.is_empty())
      .map(|list| list.join("；"))
  }

  pub(super) fn ensure_targets_present(
    &self,
    snap: &Snapshot,
    current: &World,
    desired: &World,
    items: &[PlanItem],
  ) -> Result<(), ApiError> {
    for target in &self.explicit {
      let present = items.iter().any(|item| {
        super::target_prune::item_matches_target(
          item, target, snap, current, desired,
        )
      });
      if !present {
        return Err(
          ApiError::invalid(format!(
            "目标 {} 不在本次计划的变更范围内（当前无配置差异或漂移）",
            target.address()
          ))
          .with_hint(
            "去掉 --target 先运行 wharf plan 查看本次计划包含的对象",
          )
          .suggest("wharf plan"),
        );
      }
    }
    Ok(())
  }
}

fn target_exists(
  snap: &Snapshot,
  current: &World,
  desired_full: &World,
  target: &TargetAddr,
) -> bool {
  let name = target.name.as_str();
  match target.kind {
    TargetKind::Server => {
      current.servers.contains_key(name)
        || desired_full.servers.contains_key(name)
    }
    TargetKind::Service => {
      current.services.contains_key(name)
        || desired_full.services.contains_key(name)
        || snap
          .pending
          .service_deletes
          .iter()
          .any(|p| p.service == name)
        || snap.deployed.contains_key(name)
    }
    TargetKind::Gateway => {
      current.gateways.contains_key(name)
        || desired_full.gateways.contains_key(name)
        || snap
          .pending
          .gateway_downs
          .iter()
          .any(|p| p.gateway == name)
        || snap
          .pending
          .tunnel_deletes
          .iter()
          .any(|p| p.gateway == name)
    }
    TargetKind::Route => {
      current.routes.contains_key(name)
        || desired_full.routes.contains_key(name)
        || snap.owned.iter().any(|o| {
          !o.route_id.starts_with(crate::dns_records::OWNER_PREFIX)
            && o.hostname == name
        })
        || snap.edge_domains.iter().any(|d| d.hostname == name)
        || snap.pending.dns_cutovers.contains(name)
    }
    TargetKind::Edge => {
      current.edge_apps.contains_key(name)
        || desired_full.edge_apps.contains_key(name)
        || snap.edge_domains.iter().any(|d| d.app == name)
        || snap.edge_routes.iter().any(|r| r.app == name)
    }
    TargetKind::Bookmark => {
      current.bookmarks.contains_key(name)
        || desired_full.bookmarks.contains_key(name)
    }
    TargetKind::ActionSet => {
      current.action_sets.contains_key(name)
        || desired_full.action_sets.contains_key(name)
    }
    TargetKind::EgressProxy => {
      current.egress_proxies.contains_key(name)
        || desired_full.egress_proxies.contains_key(name)
    }
    TargetKind::Var => {
      current.vars.contains_key(name)
        || desired_full.vars.contains_key(name)
    }
    TargetKind::Dns => {
      current.dns_records.contains_key(name)
        || desired_full.dns_records.contains_key(name)
        || snap.owned.iter().any(|o| {
          o.route_id.strip_prefix(crate::dns_records::OWNER_PREFIX)
            == Some(name)
        })
    }
  }
}

fn diff_kind<V: PartialEq>(
  kind: TargetKind,
  current: &BTreeMap<String, V>,
  desired: &BTreeMap<String, V>,
  closure: &BTreeMap<TargetAddr, Vec<String>>,
  out: &mut BTreeSet<TargetAddr>,
) {
  for name in current.keys().chain(desired.keys()) {
    if current.get(name) != desired.get(name) {
      let addr = TargetAddr::new(kind, name);
      if !closure.contains_key(&addr) {
        out.insert(addr);
      }
    }
  }
}

fn collect_omitted_changes(
  current: &World,
  desired_full: &World,
  closure: &BTreeMap<TargetAddr, Vec<String>>,
) -> BTreeSet<TargetAddr> {
  let mut out = BTreeSet::new();
  diff_kind(
    TargetKind::Server,
    &current.servers,
    &desired_full.servers,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Service,
    &current.services,
    &desired_full.services,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Gateway,
    &current.gateways,
    &desired_full.gateways,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Route,
    &current.routes,
    &desired_full.routes,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Edge,
    &current.edge_apps,
    &desired_full.edge_apps,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Bookmark,
    &current.bookmarks,
    &desired_full.bookmarks,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::ActionSet,
    &current.action_sets,
    &desired_full.action_sets,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::EgressProxy,
    &current.egress_proxies,
    &desired_full.egress_proxies,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Var,
    &current.vars,
    &desired_full.vars,
    closure,
    &mut out,
  );
  diff_kind(
    TargetKind::Dns,
    &current.dns_records,
    &desired_full.dns_records,
    closure,
    &mut out,
  );
  out
}

fn sync_map<V: Clone>(
  dst: &mut BTreeMap<String, V>,
  src: &BTreeMap<String, V>,
  name: &str,
) {
  match src.get(name) {
    Some(row) => {
      dst.insert(name.to_string(), row.clone());
    }
    None => {
      dst.remove(name);
    }
  }
}

fn build_pruned_desired(
  current: &World,
  desired_full: &World,
  closure: &BTreeMap<TargetAddr, Vec<String>>,
) -> World {
  let mut out = current.clone();
  for addr in closure.keys() {
    let name = addr.name.as_str();
    match addr.kind {
      TargetKind::Server => {
        if let Some(row) = desired_full.servers.get(name) {
          out.servers.insert(name.to_string(), row.clone());
        }
      }
      TargetKind::Service => {
        sync_map(&mut out.services, &desired_full.services, name)
      }
      TargetKind::Gateway => {
        sync_map(&mut out.gateways, &desired_full.gateways, name)
      }
      TargetKind::Route => {
        sync_map(&mut out.routes, &desired_full.routes, name)
      }
      TargetKind::Edge => {
        sync_map(&mut out.edge_apps, &desired_full.edge_apps, name)
      }
      TargetKind::Bookmark => {
        sync_map(&mut out.bookmarks, &desired_full.bookmarks, name)
      }
      TargetKind::ActionSet => sync_map(
        &mut out.action_sets,
        &desired_full.action_sets,
        name,
      ),
      TargetKind::EgressProxy => sync_map(
        &mut out.egress_proxies,
        &desired_full.egress_proxies,
        name,
      ),
      TargetKind::Var => {
        sync_map(&mut out.vars, &desired_full.vars, name)
      }
      TargetKind::Dns => sync_map(
        &mut out.dns_records,
        &desired_full.dns_records,
        name,
      ),
    }
  }
  out
}
