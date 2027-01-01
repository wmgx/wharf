//! `plan --target` 的目标存在性校验、依赖闭包推导与期望状态裁剪。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wharf_api_types::{
  references::{
    PublicRef, parse_public_ref, parse_service_ref, placeholders,
  },
  spec::{GatewayKind, RouteSpec, ServiceSpec},
};

use crate::world::World;

use super::target::{TargetAddr, TargetKind};

/// 广度优先计算目标的必需依赖闭包（自动防环），记录每个自动带入对象的原因。
pub(super) fn compute_closure(
  current: &World,
  desired_full: &World,
  explicit: &[TargetAddr],
) -> BTreeMap<TargetAddr, Vec<String>> {
  let explicit_set: BTreeSet<TargetAddr> =
    explicit.iter().cloned().collect();
  let mut included = BTreeMap::<TargetAddr, Vec<String>>::new();
  let mut visited = BTreeSet::<TargetAddr>::new();
  let mut queue = VecDeque::<TargetAddr>::new();

  for target in explicit {
    included.entry(target.clone()).or_default();
    if visited.insert(target.clone()) {
      queue.push_back(target.clone());
    }
  }

  while let Some(node) = queue.pop_front() {
    for (dep, reason) in required_deps(current, desired_full, &node) {
      if dep == node {
        continue;
      }
      let reasons = included.entry(dep.clone()).or_default();
      if !explicit_set.contains(&dep) && !reasons.contains(&reason) {
        reasons.push(reason);
      }
      if visited.insert(dep.clone()) {
        queue.push_back(dep);
      }
    }
  }

  included
}

fn required_deps(
  current: &World,
  desired_full: &World,
  node: &TargetAddr,
) -> Vec<(TargetAddr, String)> {
  let mut deps = Vec::new();
  let name = node.name.as_str();
  match node.kind {
    TargetKind::Service => {
      collect_service_deps(current, desired_full, name, &mut deps);
    }
    TargetKind::Route => {
      collect_route_deps(current, desired_full, name, &mut deps);
    }
    TargetKind::Gateway => {
      collect_gateway_deps(current, desired_full, name, &mut deps);
    }
    TargetKind::Edge => {
      if !desired_full.edge_apps.contains_key(name)
        && current.edge_apps.contains_key(name)
      {
        for (host, old_r) in &current.routes {
          if route_points_to(&old_r.spec, name)
            && desired_full
              .routes
              .get(host)
              .is_none_or(|new_r| !route_points_to(&new_r.spec, name))
          {
            deps.push((
              TargetAddr::new(TargetKind::Route, host),
              format!(
                "因删除 edge/{name} 需先解除此路由的引用而自动包含"
              ),
            ));
          }
        }
      }
    }
    TargetKind::Server => {
      if let Some(row) = desired_full.servers.get(name) {
        for exit in crate::egress::via_candidates(&row.settings) {
          if let Some(proxy) = exit.strip_prefix("proxy:") {
            deps.push((
              TargetAddr::new(TargetKind::EgressProxy, proxy),
              format!(
                "因 server/{name} 的代理出口引用了此外部出口而自动包含"
              ),
            ));
          } else if wharf_api_types::egress::upstream_url(exit)
            .is_none()
            && exit != name
          {
            deps.push((
              TargetAddr::new(TargetKind::Server, exit),
              format!(
                "因 server/{name} 的代理出口经由此服务器而自动包含"
              ),
            ));
          }
        }
      }
    }
    TargetKind::Dns => {
      if let Some(row) = desired_full.dns_records.get(name)
        && let Some(server) = row.spec.server_ref()
        && current.servers.get(server).map(|s| &s.settings.public_ip)
          != desired_full
            .servers
            .get(server)
            .map(|s| &s.settings.public_ip)
      {
        deps.push((
          TargetAddr::new(TargetKind::Server, server),
          format!(
            "因 dns/{name} 引用了 server/{server} 的公网 IP 而自动包含"
          ),
        ));
      }
    }
    TargetKind::Var => {
      if !desired_full.vars.contains_key(name)
        && current.vars.contains_key(name)
      {
        for (svc, old_s) in &current.services {
          if service_uses_var(&old_s.spec, name)
            && desired_full.services.get(svc).is_none_or(|new_s| {
              !service_uses_var(&new_s.spec, name)
            })
          {
            deps.push((
              TargetAddr::new(TargetKind::Service, svc),
              format!(
                "因删除 var/{name} 需先解除此服务的变量引用而自动包含"
              ),
            ));
          }
        }
      }
    }
    TargetKind::ActionSet => {
      if !desired_full.action_sets.contains_key(name)
        && current.action_sets.contains_key(name)
      {
        for (svc, old_s) in &current.services {
          let used_old = old_s
            .spec
            .actions
            .as_ref()
            .is_some_and(|a| a.set == name);
          if used_old
            && desired_full.services.get(svc).is_none_or(|new_s| {
              new_s
                .spec
                .actions
                .as_ref()
                .is_none_or(|a| a.set != name)
            })
          {
            deps.push((
              TargetAddr::new(TargetKind::Service, svc),
              format!(
                "因删除 action_set/{name} 需先解除此服务的动作绑定而自动包含"
              ),
            ));
          }
        }
      }
    }
    TargetKind::EgressProxy => {
      if !desired_full.egress_proxies.contains_key(name)
        && current.egress_proxies.contains_key(name)
      {
        let needle = format!("proxy:{name}");
        for (srv, old_srv) in &current.servers {
          let used_old =
            crate::egress::via_candidates(&old_srv.settings)
              .any(|v| v == needle);
          if used_old
            && desired_full.servers.get(srv).is_none_or(|new_srv| {
              !crate::egress::via_candidates(&new_srv.settings)
                .any(|v| v == needle)
            })
          {
            deps.push((
              TargetAddr::new(TargetKind::Server, srv),
              format!(
                "因删除 egress_proxy/{name} 需先解除此服务器的出口引用而自动包含"
              ),
            ));
          }
        }
      }
    }
    TargetKind::Bookmark => {}
  }
  deps
}

fn collect_service_deps(
  current: &World,
  desired_full: &World,
  name: &str,
  deps: &mut Vec<(TargetAddr, String)>,
) {
  let Some(row) = desired_full.services.get(name) else {
    if !current.services.contains_key(name) {
      return;
    }
    // 删除服务时，自动带入同步解除阻塞引用的路由、四层网关和硬依赖服务。
    for (host, old_r) in &current.routes {
      if route_points_to(&old_r.spec, name)
        && desired_full
          .routes
          .get(host)
          .is_none_or(|new_r| !route_points_to(&new_r.spec, name))
      {
        deps.push((
          TargetAddr::new(TargetKind::Route, host),
          format!(
            "因删除 service/{name} 需先解除此路由的引用而自动包含"
          ),
        ));
      }
    }
    for (gw, old_g) in &current.gateways {
      let has_old = old_g
        .spec
        .layer4
        .iter()
        .any(|f| f.service.as_deref() == Some(name));
      if has_old
        && desired_full.gateways.get(gw).is_none_or(|new_g| {
          !new_g
            .spec
            .layer4
            .iter()
            .any(|f| f.service.as_deref() == Some(name))
        })
      {
        deps.push((
          TargetAddr::new(TargetKind::Gateway, gw),
          format!(
            "因删除 service/{name} 需先解除此网关四层转发的引用而自动包含"
          ),
        ));
      }
    }
    for (other, old_s) in &current.services {
      if other == name {
        continue;
      }
      if service_hard_depends_on(&old_s.spec, name)
        && desired_full.services.get(other).is_none_or(|new_s| {
          !service_hard_depends_on(&new_s.spec, name)
        })
      {
        deps.push((
          TargetAddr::new(TargetKind::Service, other),
          format!(
            "因删除 service/{name} 需先解除此服务的硬依赖而自动包含"
          ),
        ));
      }
    }
    return;
  };

  let spec = &row.spec;
  for dep in crate::refs::uses(spec) {
    deps.push((
      TargetAddr::new(TargetKind::Service, dep),
      format!("因 service/{name} 引用了此服务而自动包含"),
    ));
  }
  for owner in crate::shared_volumes::owners(spec) {
    deps.push((
      TargetAddr::new(TargetKind::Service, owner),
      format!("因 service/{name} 挂载了此服务的共享卷而自动包含"),
    ));
  }
  for dep in spec.wait_for.values().filter_map(|w| w.service()) {
    deps.push((
      TargetAddr::new(TargetKind::Service, dep),
      format!("因 service/{name} 启动等待此服务而自动包含"),
    ));
  }
  // 声明式关联（A3）仅在目标服务为本次新建时才属于校验必需依赖，不拖入已有服务的无关改动。
  for target in spec.links.keys() {
    if !current.services.contains_key(target)
      && desired_full.services.contains_key(target)
    {
      deps.push((
        TargetAddr::new(TargetKind::Service, target),
        format!("因 service/{name} 声明关联了新建服务而自动包含"),
      ));
    }
  }
  for public_ref in crate::missing_refs::service_texts(spec)
    .flat_map(|(_, text)| placeholders(text))
    .filter_map(|raw| parse_public_ref(raw, spec.self_refs))
  {
    match public_ref {
      PublicRef::Var(var) => {
        deps.push((
          TargetAddr::new(TargetKind::Var, var),
          format!("因 service/{name} 引用了变量 {var} 而自动包含"),
        ));
      }
      PublicRef::Own("SELF_DOMAIN", None) => {
        if !current.routes.values().any(|r| r.spec.service == name) {
          for (host, r) in &desired_full.routes {
            if r.spec.service == name {
              deps.push((
                TargetAddr::new(TargetKind::Route, host),
                format!(
                  "因 service/{name} 引用了 SELF_DOMAIN 而自动包含"
                ),
              ));
            }
          }
        }
      }
      PublicRef::Own(..) => {}
    }
  }
  if let Some(binding) = &spec.actions {
    deps.push((
      TargetAddr::new(TargetKind::ActionSet, &binding.set),
      format!("因 service/{name} 绑定了此动作集而自动包含"),
    ));
  }
  if spec.use_egress
    && current
      .servers
      .get(&spec.server)
      .map(|s| &s.settings.egress)
      != desired_full
        .servers
        .get(&spec.server)
        .map(|s| &s.settings.egress)
  {
    deps.push((
      TargetAddr::new(TargetKind::Server, &spec.server),
      format!("因 service/{name} 启用了出口代理而自动包含"),
    ));
  }
  if let Some(old) = current.services.get(name) {
    if old.spec.server != spec.server
      && current
        .servers
        .get(&spec.server)
        .and_then(|s| s.settings.private_addr.as_ref())
        .is_none()
      && desired_full
        .servers
        .get(&spec.server)
        .and_then(|s| s.settings.private_addr.as_ref())
        .is_some()
    {
      deps.push((
        TargetAddr::new(TargetKind::Server, &spec.server),
        format!("因迁移 service/{name} 需要目标机内网地址而自动包含"),
      ));
    }
    collect_removed_port_deps(
      current,
      desired_full,
      name,
      &old.spec,
      spec,
      deps,
    );
  }
}

fn collect_removed_port_deps(
  current: &World,
  desired_full: &World,
  name: &str,
  old: &ServiceSpec,
  new: &ServiceSpec,
  deps: &mut Vec<(TargetAddr, String)>,
) {
  let next_ports: BTreeSet<&str> =
    new.ports.iter().map(|p| p.name.as_str()).collect();
  let removed_ports: BTreeSet<&str> = old
    .ports
    .iter()
    .map(|p| p.name.as_str())
    .filter(|p| !next_ports.contains(p))
    .collect();
  if removed_ports.is_empty() {
    return;
  }
  for (host, old_r) in &current.routes {
    let used_removed = (old_r.spec.service == name
      && old_r
        .spec
        .port
        .as_deref()
        .is_some_and(|p| removed_ports.contains(p)))
      || old_r.spec.paths.iter().any(|p| {
        p.service.as_deref() == Some(name)
          && p
            .port
            .as_deref()
            .is_some_and(|port| removed_ports.contains(port))
      });
    if used_removed && desired_full.routes.get(host) != Some(old_r) {
      deps.push((
        TargetAddr::new(TargetKind::Route, host),
        format!(
          "因 service/{name} 移除了端口需同步调整此路由而自动包含"
        ),
      ));
    }
  }
  for (other, old_s) in &current.services {
    if other == name {
      continue;
    }
    let used_removed =
      crate::missing_refs::service_texts(&old_s.spec)
        .flat_map(|(_, text)| placeholders(text))
        .filter_map(parse_service_ref)
        .any(|r| {
          r.service == name
            && r.port.is_some_and(|port| removed_ports.contains(port))
        });
    if used_removed && desired_full.services.get(other) != Some(old_s)
    {
      deps.push((
        TargetAddr::new(TargetKind::Service, other),
        format!(
          "因 service/{name} 移除了端口需同步调整引用服务而自动包含"
        ),
      ));
    }
  }
}

fn collect_route_deps(
  current: &World,
  desired_full: &World,
  host: &str,
  deps: &mut Vec<(TargetAddr, String)>,
) {
  let Some(row) = desired_full.routes.get(host) else {
    if let Some(old_r) = current.routes.get(host)
      && !old_r.spec.service.is_empty()
      && old_r.spec.upstream.is_none()
      && old_r.spec.redirect.is_none()
    {
      let svc = &old_r.spec.service;
      let other_route = current
        .routes
        .iter()
        .any(|(h, r)| h != host && r.spec.service == *svc);
      if !other_route
        && current
          .services
          .get(svc)
          .is_some_and(|s| service_uses_self_domain(&s.spec))
        && desired_full
          .services
          .get(svc)
          .is_none_or(|s| !service_uses_self_domain(&s.spec))
      {
        deps.push((
          TargetAddr::new(TargetKind::Service, svc),
          format!(
            "因删除 route/{host} 需先解除 service/{svc} 的 SELF_DOMAIN 引用而自动包含"
          ),
        ));
      }
    }
    return;
  };
  let spec = &row.spec;
  let mut add_target = |target_name: &str, reason: String| {
    if desired_full.services.contains_key(target_name)
      || current.services.contains_key(target_name)
    {
      deps.push((
        TargetAddr::new(TargetKind::Service, target_name),
        reason,
      ));
    } else if desired_full.edge_apps.contains_key(target_name)
      || current.edge_apps.contains_key(target_name)
    {
      deps.push((
        TargetAddr::new(TargetKind::Edge, target_name),
        reason,
      ));
    }
  };
  if spec.upstream.is_none()
    && spec.redirect.is_none()
    && !spec.service.is_empty()
  {
    add_target(
      &spec.service,
      format!("因 route/{host} 指向此目标而自动包含"),
    );
  }
  for path in &spec.paths {
    if let Some(svc) = &path.service {
      add_target(
        svc,
        format!("因 route/{host} 路径规则指向此目标而自动包含"),
      );
    }
  }
  for gw in desired_full.route_gateways(spec) {
    deps.push((
      TargetAddr::new(TargetKind::Gateway, gw),
      format!("因 route/{host} 经由此网关而自动包含"),
    ));
  }
}

fn collect_gateway_deps(
  current: &World,
  desired_full: &World,
  name: &str,
  deps: &mut Vec<(TargetAddr, String)>,
) {
  let Some(row) = desired_full.gateways.get(name) else {
    if !current.gateways.contains_key(name) {
      return;
    }
    for (host, old_r) in &current.routes {
      if current.route_gateways(&old_r.spec).contains(&name)
        && desired_full.routes.get(host).is_none_or(|new_r| {
          !desired_full.route_gateways(&new_r.spec).contains(&name)
        })
      {
        deps.push((
          TargetAddr::new(TargetKind::Route, host),
          format!(
            "因删除 gateway/{name} 需先解除此路由的网关引用而自动包含"
          ),
        ));
      }
    }
    return;
  };
  for forward in &row.spec.layer4 {
    if let Some(svc) = &forward.service {
      deps.push((
        TargetAddr::new(TargetKind::Service, svc),
        format!("因 gateway/{name} 的四层转发指向此服务而自动包含"),
      ));
    }
  }
  for svc in row.spec.frpc.iter().flat_map(|f| f.udp_ports.keys()) {
    deps.push((
      TargetAddr::new(TargetKind::Service, svc),
      format!("因 gateway/{name} 的隧道转发指向此服务而自动包含"),
    ));
  }
  if row.spec.kind == GatewayKind::Caddy
    && current
      .servers
      .get(&row.spec.server)
      .and_then(|s| s.settings.public_ip.as_ref())
      .is_none()
    && desired_full
      .servers
      .get(&row.spec.server)
      .and_then(|s| s.settings.public_ip.as_ref())
      .is_some()
  {
    deps.push((
      TargetAddr::new(TargetKind::Server, &row.spec.server),
      format!("因 gateway/{name} 需要所在服务器公网 IP 而自动包含"),
    ));
  }
}

pub(super) fn route_points_to(
  spec: &RouteSpec,
  target: &str,
) -> bool {
  (spec.upstream.is_none()
    && spec.redirect.is_none()
    && spec.service == target)
    || spec
      .paths
      .iter()
      .any(|p| p.service.as_deref() == Some(target))
}

fn service_hard_depends_on(spec: &ServiceSpec, target: &str) -> bool {
  crate::refs::uses(spec).iter().any(|s| s == target)
    || crate::shared_volumes::owners(spec).any(|s| s == target)
    || spec.wait_for.values().any(|w| w.service() == Some(target))
}

fn service_uses_var(spec: &ServiceSpec, var: &str) -> bool {
  crate::missing_refs::service_texts(spec)
    .flat_map(|(_, text)| placeholders(text))
    .filter_map(|raw| parse_public_ref(raw, spec.self_refs))
    .any(|r| matches!(r, PublicRef::Var(v) if v == var))
}

fn service_uses_self_domain(spec: &ServiceSpec) -> bool {
  crate::missing_refs::service_texts(spec)
    .flat_map(|(_, text)| placeholders(text))
    .filter_map(|raw| parse_public_ref(raw, spec.self_refs))
    .any(|r| matches!(r, PublicRef::Own("SELF_DOMAIN", None)))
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

pub(super) fn build_pruned_desired(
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
