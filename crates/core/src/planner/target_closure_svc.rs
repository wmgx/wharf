//! `plan --target` 的服务对象必需依赖推导（新建、修改、迁机、删端口、删共享卷、删除）。

use std::collections::BTreeSet;

use wharf_api_types::{
  references::{
    PublicRef, parse_public_ref, parse_service_ref, placeholders,
  },
  spec::ServiceSpec,
};

use crate::world::World;

use super::{
  target::{TargetAddr, TargetKind},
  target_closure::route_points_to,
};

pub(super) fn collect_service_deps(
  current: &World,
  desired_full: &World,
  name: &str,
  deps: &mut Vec<(TargetAddr, String)>,
) {
  let Some(row) = desired_full.services.get(name) else {
    if !current.services.contains_key(name) {
      return;
    }
    collect_service_delete_deps(current, desired_full, name, deps);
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
    if old.spec.server != spec.server {
      for (srv, role) in
        [(&old.spec.server, "源机"), (&spec.server, "目标机")]
      {
        if current
          .servers
          .get(srv)
          .and_then(|s| s.settings.private_addr.as_ref())
          .is_none()
          && desired_full
            .servers
            .get(srv)
            .and_then(|s| s.settings.private_addr.as_ref())
            .is_some()
        {
          deps.push((
            TargetAddr::new(TargetKind::Server, srv),
            format!(
              "因迁移 service/{name} 需要{role}内网地址而自动包含"
            ),
          ));
        }
      }
      for (other, old_other) in &current.services {
        if other == name {
          continue;
        }
        if crate::shared_volumes::owners(&old_other.spec)
          .any(|o| o == name)
          && desired_full.services.get(other) != Some(old_other)
        {
          deps.push((
            TargetAddr::new(TargetKind::Service, other),
            format!(
              "因共享卷拥有者 service/{name} 迁移需同步处理此消费服务而自动包含"
            ),
          ));
        }
      }
    }
    collect_removed_shared_vol_deps(
      current,
      desired_full,
      name,
      &old.spec,
      spec,
      deps,
    );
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

fn collect_service_delete_deps(
  current: &World,
  desired_full: &World,
  name: &str,
  deps: &mut Vec<(TargetAddr, String)>,
) {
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
    let has_old_l4 = old_g
      .spec
      .layer4
      .iter()
      .any(|f| f.service.as_deref() == Some(name));
    if has_old_l4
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
    let has_old_frpc = old_g
      .spec
      .frpc
      .as_ref()
      .is_some_and(|f| f.udp_ports.contains_key(name));
    if has_old_frpc
      && desired_full.gateways.get(gw).is_none_or(|new_g| {
        new_g
          .spec
          .frpc
          .as_ref()
          .is_none_or(|f| !f.udp_ports.contains_key(name))
      })
    {
      deps.push((
        TargetAddr::new(TargetKind::Gateway, gw),
        format!(
          "因删除 service/{name} 需先解除此网关 frpc UDP 转发的引用而自动包含"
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
}

fn collect_removed_shared_vol_deps(
  current: &World,
  desired_full: &World,
  name: &str,
  old: &ServiceSpec,
  new: &ServiceSpec,
  deps: &mut Vec<(TargetAddr, String)>,
) {
  let old_vols = wharf_api_types::compose::owned_volumes(name, old);
  let new_vols = wharf_api_types::compose::owned_volumes(name, new);
  let removed_vols: BTreeSet<&str> = old_vols
    .iter()
    .filter(|v| !new_vols.contains(*v))
    .map(String::as_str)
    .collect();
  if removed_vols.is_empty() {
    return;
  }
  for (other, old_other) in &current.services {
    if other == name {
      continue;
    }
    let used_removed = old_other.spec.volumes.iter().any(|v| {
      v.from_service
        .as_deref()
        .and_then(|raw| crate::shared_volumes::parse_ref(raw).ok())
        .is_some_and(|(owner, vol)| {
          owner == name && removed_vols.contains(vol)
        })
    });
    if used_removed
      && desired_full.services.get(other) != Some(old_other)
    {
      deps.push((
        TargetAddr::new(TargetKind::Service, other),
        format!(
          "因 service/{name} 移除了共享卷需同步调整此消费服务而自动包含"
        ),
      ));
    }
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
  let next_udp_ports: BTreeSet<&str> = new
    .ports
    .iter()
    .filter(|p| p.udp)
    .map(|p| p.name.as_str())
    .collect();
  let removed_udp_ports: BTreeSet<&str> = old
    .ports
    .iter()
    .filter(|p| p.udp && !next_udp_ports.contains(p.name.as_str()))
    .map(|p| p.name.as_str())
    .collect();
  if removed_ports.is_empty() && removed_udp_ports.is_empty() {
    return;
  }
  if !removed_udp_ports.is_empty() {
    for (gw, old_g) in &current.gateways {
      let used_removed = old_g
        .spec
        .frpc
        .as_ref()
        .and_then(|f| f.udp_ports.get(name))
        .is_some_and(|ports| {
          ports.iter().any(|p| removed_udp_ports.contains(p.as_str()))
        });
      if used_removed && desired_full.gateways.get(gw) != Some(old_g)
      {
        deps.push((
          TargetAddr::new(TargetKind::Gateway, gw),
          format!(
            "因 service/{name} 移除了 UDP 端口需同步调整此网关 frpc 配置而自动包含"
          ),
        ));
      }
    }
  }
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

fn service_hard_depends_on(spec: &ServiceSpec, target: &str) -> bool {
  crate::refs::uses(spec).iter().any(|s| s == target)
    || crate::shared_volumes::owners(spec).any(|s| s == target)
    || spec.wait_for.values().any(|w| w.service() == Some(target))
}
