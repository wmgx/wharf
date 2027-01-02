//! `plan --target` 的下游哈希变更递归带入、校验兜底与裁剪后总一致性检查。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wharf_api_types::{ApiError, ErrorCode, plan::PlanItem};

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
  Builder, Step,
  target::{TargetAddr, TargetContext, TargetKind, parse_kind_name},
  target_closure::{
    route_points_to, service_uses_self_ref, service_uses_var,
  },
  target_prune::{LinkKey, item_matches_target},
};

const MAX_DOWNSTREAM_DEPTH: usize = 16;
const MAX_DOWNSTREAM_SERVICES: usize = 128;

/// `finalize` 阶段由 `classify_item` 核准放行的运行时联动资源集合。
#[derive(Default)]
pub(super) struct RuntimeAllowed {
  pub(super) gateways: BTreeSet<String>,
  pub(super) routes: BTreeSet<String>,
  pub(super) dns_records: BTreeSet<String>,
  pub(super) egress_servers: BTreeSet<String>,
  pub(super) links: BTreeSet<LinkKey>,
}

impl TargetContext {
  /// 递归发现因目标变更导致渲染哈希变化的下游服务，按纯哈希前后对比并排除服务自身漂移。
  pub(crate) fn discover_hash_changed_downstreams(
    &mut self,
    snap: &Snapshot,
    current: &World,
    desired: &World,
    nets: (&Net, &Net),
  ) {
    let (before_net, net) = nets;
    // 固定连通性探测结果，避免无关服务因历史 reach 缓存为空而在 before/after 之间产生假差异。
    let mut before_net_cmp = before_net.clone();
    for (pair, &reachable) in &net.reach {
      before_net_cmp.reach.insert(pair.clone(), reachable);
    }

    let mut hash_cache = BTreeMap::<String, bool>::new();
    let mut render_changed = |svc: &str| -> bool {
      if let Some(&cached) = hash_cache.get(svc) {
        return cached;
      }
      let before_vals = snap.render_values(current, svc);
      let after_vals = snap.render_values(desired, svc);
      let before_hash = snapshot::service_hash(
        current,
        &before_net_cmp,
        svc,
        &before_vals,
        None,
      );
      let after_hash =
        snapshot::service_hash(desired, net, svc, &after_vals, None);
      let changed = match (before_hash, after_hash) {
        (Ok(before), Ok(after)) => before != after,
        (Err(_), Ok(_)) => true,
        _ => false,
      };
      hash_cache.insert(svc.to_string(), changed);
      changed
    };

    let changed_sources: Vec<TargetAddr> = self
      .closure
      .keys()
      .filter(|addr| addr_changed(current, desired, addr))
      .cloned()
      .collect();
    if changed_sources.is_empty() {
      return;
    }

    let mut visited = BTreeSet::<TargetAddr>::new();
    let mut queue = VecDeque::<(TargetAddr, usize)>::new();
    for addr in &changed_sources {
      if visited.insert(addr.clone()) {
        queue.push_back((addr.clone(), 0));
      }
    }
    for addr in self.closure.keys() {
      if addr.kind == TargetKind::Service {
        visited.insert(addr.clone());
      }
    }

    let candidates: Vec<String> = desired
      .services
      .keys()
      .filter(|svc| {
        current.services.contains_key(*svc)
          && !self.closure.contains_key(&TargetAddr::new(
            TargetKind::Service,
            svc.as_str(),
          ))
      })
      .cloned()
      .collect();

    while let Some((src, depth)) = queue.pop_front() {
      if depth >= MAX_DOWNSTREAM_DEPTH
        || self.auto_downstream.len() >= MAX_DOWNSTREAM_SERVICES
      {
        break;
      }
      for svc in &candidates {
        if self.auto_downstream.len() >= MAX_DOWNSTREAM_SERVICES {
          break;
        }
        if self.auto_downstream.contains_key(svc) {
          continue;
        }
        if !service_references_source(current, desired, svc, &src) {
          continue;
        }
        if render_changed(svc) {
          self.auto_downstream.insert(
            svc.clone(),
            format!("引用了 {}，配置随之变化", src.address()),
          );
          let next = TargetAddr::new(TargetKind::Service, svc);
          if visited.insert(next.clone()) {
            queue.push_back((next, depth + 1));
          }
        }
      }
    }

    // 兜底扫一遍剩余非闭包服务，防止服务器设置等间接因素改写哈希却未走直接引用边。
    for svc in &candidates {
      if self.auto_downstream.len() >= MAX_DOWNSTREAM_SERVICES {
        break;
      }
      if self.auto_downstream.contains_key(svc) {
        continue;
      }
      if render_changed(svc) {
        let trigger =
          fallback_trigger(current, desired, svc, &changed_sources);
        self.auto_downstream.insert(
          svc.clone(),
          format!("引用了 {}，配置随之变化", trigger.address()),
        );
      }
    }
  }

  /// 裁剪后的世界若 `validate_against` 失败，拦截原始报错并提示应同时加上的 `--target`。
  pub(crate) fn wrap_validation_error(
    &self,
    current: &World,
    desired: &World,
    err: ApiError,
  ) -> ApiError {
    let mut suggested = Vec::<TargetAddr>::new();
    let mut seen = BTreeSet::<TargetAddr>::new();
    let mut push = |addr: TargetAddr| {
      if !self.closure.contains_key(&addr)
        && seen.insert(addr.clone())
      {
        suggested.push(addr);
      }
    };

    for addr in &self.omitted_changes {
      if mentions_token(&err.message, &addr.name) {
        push(addr.clone());
      }
    }
    for (kind, name) in world_resources(current, desired, false) {
      if mentions_token(&err.message, name) {
        push(TargetAddr::new(kind, name));
      }
    }
    if suggested.is_empty() {
      for (kind, name) in world_resources(current, desired, true) {
        if mentions_token(&err.message, name) {
          push(TargetAddr::new(kind, name));
        }
      }
    }
    if suggested.is_empty() && self.omitted_changes.len() <= 3 {
      for addr in &self.omitted_changes {
        push(addr.clone());
      }
    }
    suggested.truncate(4);

    let targets_text = self
      .explicit
      .iter()
      .map(TargetAddr::address)
      .collect::<Vec<_>>()
      .join("、");
    let base = ApiError::new(
      ErrorCode::InvalidInput,
      format!(
        "目标 {targets_text} 不能单独执行，需要与关联对象一起规划"
      ),
    );
    if suggested.is_empty() {
      base
        .with_hint(
          "请把与该目标耦合的变更对象一并加入 --target，或先去掉 --target 运行 wharf plan 查看完整变更",
        )
        .suggest("wharf plan")
    } else {
      let added = suggested
        .iter()
        .map(|a| format!("--target {}", a.address()))
        .collect::<Vec<_>>()
        .join(" ");
      let combined = self
        .explicit
        .iter()
        .chain(suggested.iter())
        .map(|a| format!("--target {}", a.address()))
        .collect::<Vec<_>>()
        .join(" ");
      base
        .with_hint(format!(
          "请同时加上 {added}（示例：wharf plan {combined}）"
        ))
        .suggest(format!("wharf plan {combined}"))
    }
  }

  /// 总一致性校验：writes、items（含确认项）、steps 中每个资源都必须在闭包或已核准自动带入内。
  pub(super) fn verify_pruned_invariants(
    &self,
    snap: &Snapshot,
    (current, desired): (&World, &World),
    writes: &[Write],
    b: &Builder,
    runtime: &RuntimeAllowed,
  ) -> Result<(), ApiError> {
    let route_secrets: BTreeSet<String> = self
      .closure
      .keys()
      .filter(|addr| addr.kind == TargetKind::Route)
      .map(|addr| crate::render::route_auth_secret(&addr.name))
      .collect();

    for write in writes {
      match write {
        Write::Upsert { kind, name, .. }
        | Write::Delete { kind, name } => {
          let ok = parse_kind_name(kind, name)
            .is_some_and(|addr| self.closure.contains_key(&addr));
          if !ok {
            return Err(ApiError::internal(format!(
              "裁剪计划一致性校验失败：检测到闭包外写入 {kind}/{name}"
            )));
          }
        }
        Write::UpsertSecret { name, .. } => {
          if !route_secrets.contains(name) {
            return Err(ApiError::internal(format!(
              "裁剪计划一致性校验失败：检测到闭包外密钥写入 {name}"
            )));
          }
        }
        Write::SetRouteSsoAccount { hostname, .. } => {
          let addr = TargetAddr::new(TargetKind::Route, hostname);
          if !self.closure.contains_key(&addr) {
            return Err(ApiError::internal(format!(
              "裁剪计划一致性校验失败：检测到闭包外代登录绑定 {hostname}"
            )));
          }
        }
      }
    }

    let mut valid_ids = BTreeSet::new();
    for item in &b.items {
      if !valid_ids.insert(item.id) {
        return Err(ApiError::internal(format!(
          "裁剪计划一致性校验失败：计划项编号重复 #{}",
          item.id
        )));
      }
      let is_explicit = self.explicit.iter().any(|t| {
        item_matches_target(item, t, snap, current, desired)
      });
      if !is_explicit
        && item
          .auto_included_reason
          .as_deref()
          .is_none_or(str::is_empty)
      {
        return Err(ApiError::internal(format!(
          "裁剪计划一致性校验失败：计划项 {} 既非显式目标也缺少自动带入原因",
          item.address
        )));
      }
      if !item_resource_allowed(self, item, runtime) {
        let label = if item.needs_confirm() {
          "确认项"
        } else {
          "计划项"
        };
        return Err(ApiError::internal(format!(
          "裁剪计划一致性校验失败：{label} {} 超出允许范围",
          item.address
        )));
      }
    }

    for step in &b.steps {
      if step.items.is_empty()
        || !step.items.iter().all(|id| valid_ids.contains(id))
      {
        return Err(ApiError::internal(format!(
          "裁剪计划一致性校验失败：步骤“{}”关联了无效计划项",
          step.title
        )));
      }
      if !step_resource_allowed(self, desired, &step.step, runtime) {
        return Err(ApiError::internal(format!(
          "裁剪计划一致性校验失败：步骤“{}”触达了闭包外资源",
          step.title
        )));
      }
    }
    Ok(())
  }
}

fn addr_changed(
  current: &World,
  desired: &World,
  addr: &TargetAddr,
) -> bool {
  let name = addr.name.as_str();
  match addr.kind {
    TargetKind::Server => {
      current.servers.get(name) != desired.servers.get(name)
    }
    TargetKind::Service => {
      current.services.get(name) != desired.services.get(name)
    }
    TargetKind::Gateway => {
      current.gateways.get(name) != desired.gateways.get(name)
    }
    TargetKind::Route => {
      current.routes.get(name) != desired.routes.get(name)
    }
    TargetKind::Edge => {
      current.edge_apps.get(name) != desired.edge_apps.get(name)
    }
    TargetKind::Bookmark => {
      current.bookmarks.get(name) != desired.bookmarks.get(name)
    }
    TargetKind::ActionSet => {
      current.action_sets.get(name) != desired.action_sets.get(name)
    }
    TargetKind::EgressProxy => {
      current.egress_proxies.get(name)
        != desired.egress_proxies.get(name)
    }
    TargetKind::Var => {
      current.vars.get(name) != desired.vars.get(name)
    }
    TargetKind::Dns => {
      current.dns_records.get(name) != desired.dns_records.get(name)
    }
  }
}

fn service_references_source(
  current: &World,
  desired: &World,
  svc: &str,
  src: &TargetAddr,
) -> bool {
  let Some(row) = desired.services.get(svc) else {
    return false;
  };
  let spec = &row.spec;
  match src.kind {
    TargetKind::Service => {
      crate::refs::uses(spec).iter().any(|u| u == &src.name)
        || crate::shared_volumes::owners(spec).any(|o| o == src.name)
    }
    TargetKind::Var => service_uses_var(spec, &src.name),
    TargetKind::Route => {
      service_uses_self_ref(spec)
        && [current, desired].into_iter().any(|w| {
          w.routes
            .get(&src.name)
            .is_some_and(|r| route_points_to(&r.spec, svc))
        })
    }
    TargetKind::Server => {
      spec.server == src.name
        || crate::refs::uses(spec).iter().any(|u| {
          current
            .services
            .get(u)
            .is_some_and(|r| r.spec.server == src.name)
            || desired
              .services
              .get(u)
              .is_some_and(|r| r.spec.server == src.name)
        })
    }
    TargetKind::Gateway
    | TargetKind::Edge
    | TargetKind::Bookmark
    | TargetKind::ActionSet
    | TargetKind::EgressProxy
    | TargetKind::Dns => false,
  }
}

fn fallback_trigger(
  current: &World,
  desired: &World,
  svc: &str,
  changed_sources: &[TargetAddr],
) -> TargetAddr {
  if let Some(row) = desired.services.get(svc) {
    let srv = TargetAddr::new(TargetKind::Server, &row.spec.server);
    if changed_sources.contains(&srv) {
      return srv;
    }
    for src in changed_sources {
      if src.kind == TargetKind::Gateway
        && [current, desired].into_iter().any(|w| {
          w.routes.values().any(|r| {
            route_points_to(&r.spec, svc)
              && w
                .route_gateways(&r.spec)
                .contains(&src.name.as_str())
          })
        })
      {
        return src.clone();
      }
    }
  }
  changed_sources[0].clone()
}

fn world_resources<'a>(
  current: &'a World,
  desired: &'a World,
  servers_only: bool,
) -> Vec<(TargetKind, &'a str)> {
  let mut out = Vec::new();
  for world in [current, desired] {
    if servers_only {
      out.extend(
        world
          .servers
          .keys()
          .map(|k| (TargetKind::Server, k.as_str())),
      );
      continue;
    }
    out.extend(
      world
        .services
        .keys()
        .map(|k| (TargetKind::Service, k.as_str())),
    );
    out.extend(
      world
        .gateways
        .keys()
        .map(|k| (TargetKind::Gateway, k.as_str())),
    );
    out.extend(
      world.routes.keys().map(|k| (TargetKind::Route, k.as_str())),
    );
    out.extend(
      world
        .edge_apps
        .keys()
        .map(|k| (TargetKind::Edge, k.as_str())),
    );
    out.extend(
      world
        .action_sets
        .keys()
        .map(|k| (TargetKind::ActionSet, k.as_str())),
    );
    out.extend(
      world
        .egress_proxies
        .keys()
        .map(|k| (TargetKind::EgressProxy, k.as_str())),
    );
    out.extend(
      world.vars.keys().map(|k| (TargetKind::Var, k.as_str())),
    );
    out.extend(
      world
        .dns_records
        .keys()
        .map(|k| (TargetKind::Dns, k.as_str())),
    );
  }
  out
}

fn mentions_token(haystack: &str, needle: &str) -> bool {
  if needle.is_empty() {
    return false;
  }
  let is_word = |c: char| {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
  };
  let mut offset = 0;
  while let Some(pos) = haystack[offset..].find(needle) {
    let start = offset + pos;
    let end = start + needle.len();
    let before_ok = haystack[..start]
      .chars()
      .next_back()
      .is_none_or(|c| !is_word(c));
    let after_ok =
      haystack[end..].chars().next().is_none_or(|c| !is_word(c));
    if before_ok && after_ok {
      return true;
    }
    offset = start + needle.len();
  }
  false
}

fn item_resource_allowed(
  ctx: &TargetContext,
  item: &PlanItem,
  runtime: &RuntimeAllowed,
) -> bool {
  let Some((kind, rest)) = item.address.split_once('/') else {
    return false;
  };
  match kind {
    KIND_SERVICE => ctx.allows_service(rest),
    KIND_GATEWAY => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Gateway, rest))
        || runtime.gateways.contains(rest)
    }
    KIND_ROUTE => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Route, rest))
        || runtime.routes.contains(rest)
    }
    KIND_DNS => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Dns, rest))
        || runtime.dns_records.contains(rest)
    }
    KIND_SERVER | KIND_EDGE | KIND_BOOKMARK | KIND_ACTION_SET
    | KIND_EGRESS_PROXY | KIND_VAR => parse_kind_name(kind, rest)
      .is_some_and(|addr| ctx.closure.contains_key(&addr)),
    "sso_account" => ctx
      .closure
      .contains_key(&TargetAddr::new(TargetKind::Route, rest)),
    "pubsvc" => rest
      .split_once('/')
      .is_some_and(|(_, svc)| ctx.allows_service(svc)),
    "egress" => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, rest))
        || runtime.egress_servers.contains(rest)
    }
    "baseline" | "docker" => ctx
      .closure
      .contains_key(&TargetAddr::new(TargetKind::Server, rest)),
    "network" => rest.strip_suffix("/tailscale").is_some_and(|srv| {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, srv))
    }),
    "link" => rest.split_once('/').is_some_and(|(srv, project)| {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, srv))
        || runtime
          .links
          .contains(&(srv.to_string(), project.to_string()))
    }),
    _ => false,
  }
}

fn step_resource_allowed(
  ctx: &TargetContext,
  desired: &World,
  step: &Step,
  runtime: &RuntimeAllowed,
) -> bool {
  match step {
    Step::ServiceUp { service, .. }
    | Step::ServiceDown { service, .. }
    | Step::VolumeSync { service, .. }
    | Step::ServiceStop { service }
    | Step::ServiceStart { service, .. }
    | Step::ServiceRestart { service, .. }
    | Step::CrashStop { service, .. }
    | Step::ResumeProtected { service, .. }
    | Step::Backup { service, .. }
    | Step::BackupMove { service, .. }
    | Step::Restore { service, .. }
    | Step::Rebuild { service, .. }
    | Step::CleanupData { service, .. }
    | Step::PubSvcRevoke { service, .. } => {
      ctx.allows_service(service)
    }
    Step::ServiceLimitsUpdate { job, .. } => {
      ctx.allows_service(&job.project)
    }
    Step::AdoptData { job, .. } => ctx.allows_service(&job.service),
    Step::EnsureDirs { server, .. } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, server))
        || desired.services.iter().any(|(svc, row)| {
          row.spec.server == *server && ctx.allows_service(svc)
        })
    }
    Step::GatewaySync { gateway, .. }
    | Step::GatewayDown { gateway, .. }
    | Step::TunnelDelete { gateway, .. } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Gateway, gateway))
        || runtime.gateways.contains(gateway)
    }
    Step::DnsUpsert { hostname, .. }
    | Step::DnsDelete { hostname, .. } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Route, hostname))
        || runtime.routes.contains(hostname)
    }
    Step::DnsRecordUpsert { id, .. }
    | Step::DnsRecordDelete { id, .. } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Dns, id))
        || runtime.dns_records.contains(id)
    }
    Step::EdgeDeploy { app, .. }
    | Step::EdgeSyncEnv { app }
    | Step::EdgeSyncCrons { app }
    | Step::EdgeRollback { app, .. }
    | Step::EdgeSplit { app, .. }
    | Step::EdgeAttach { app, .. }
    | Step::EdgeAttachRoute { app, .. } => ctx
      .closure
      .contains_key(&TargetAddr::new(TargetKind::Edge, app)),
    Step::EdgeDetach { domain } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Edge, &domain.app))
        || ctx.closure.contains_key(&TargetAddr::new(
          TargetKind::Route,
          &domain.hostname,
        ))
        || runtime.routes.contains(&domain.hostname)
    }
    Step::EdgeDetachRoute { route } => ctx
      .closure
      .contains_key(&TargetAddr::new(TargetKind::Edge, &route.app)),
    Step::LinkUp {
      server, project, ..
    }
    | Step::LinkDown { server, project } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, server))
        || runtime.links.contains(&(server.clone(), project.clone()))
    }
    Step::Egress { server } => {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, server))
        || runtime.egress_servers.contains(server)
    }
    Step::TailscaleUp { server, .. }
    | Step::DockerProxy { server }
    | Step::Baseline { server }
    | Step::AgentUpgrade { server }
    | Step::CleanupArchive { server, .. }
    | Step::Prune { server, .. } => ctx
      .closure
      .contains_key(&TargetAddr::new(TargetKind::Server, server)),
    Step::ProjectRecover {
      server, service, ..
    } => {
      service
        .as_deref()
        .is_some_and(|svc| ctx.allows_service(svc))
        || ctx
          .closure
          .contains_key(&TargetAddr::new(TargetKind::Server, server))
    }
    Step::RenameService { job } => ctx.allows_service(&job.source),
    Step::CloneData { job } => {
      ctx.allows_service(&job.source)
        || ctx.allows_service(&job.target)
    }
    Step::AgentUpgrades { servers } => servers.iter().all(|s| {
      ctx
        .closure
        .contains_key(&TargetAddr::new(TargetKind::Server, s))
    }),
    Step::Cloud { .. }
    | Step::Protected { .. }
    | Step::CoreBackup { .. } => false,
  }
}
