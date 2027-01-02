//! 限定令牌的请求路径和计划范围。

use std::collections::{BTreeMap, BTreeSet};

use axum::http::Method;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, Layer, Plan, PlanItem, PlanRequest},
  spec::{Change, RouteSpec},
};

use crate::{
  auth::Auth,
  planner::{Step, StepPlan},
  render::Net,
  world::World,
};

pub use wharf_api_types::token::ip_in_ranges;

pub type RouteEffects = BTreeMap<u32, Vec<String>>;

/// 仅在把这次改过的路由恢复后能复现正在运行的配置时，才把重载归给这些路由。
pub fn gateway_routes(
  items: &[PlanItem],
  current: &World,
  desired: &World,
  net: &Net,
  gateway: &str,
  applied: &wharf_api_types::agent::ProjectState,
) -> Vec<String> {
  let changed: Vec<_> = items
    .iter()
    .filter(|item| item.layer == Layer::Config)
    .filter_map(|item| item.address.strip_prefix("route/"))
    .filter(|host| {
      [current, desired].into_iter().any(|world| {
        world.routes.get(*host).is_some_and(|route| {
          world.route_gateways(&route.spec).contains(&gateway)
        })
      })
    })
    .collect();
  if changed.is_empty() {
    return vec![];
  }
  let mut reverted = desired.clone();
  for host in &changed {
    if let Some(route) = current.routes.get(*host) {
      reverted.routes.insert((*host).to_string(), route.clone());
    } else {
      reverted.routes.remove(*host);
    }
  }
  if crate::snapshot::gateway_render(&reverted, net, gateway)
    .is_ok_and(|rendered| {
      crate::snapshot::gateway_config_matches(
        &reverted,
        net,
        gateway,
        &rendered,
        applied.config_hash.as_deref(),
        applied.acme_dns_url_hash.as_deref(),
      )
    })
  {
    changed
      .into_iter()
      .map(|host| format!("route/{host}"))
      .collect()
  } else {
    vec![]
  }
}

/// 删除解析时还要核对旧路由的所有权，避免把同名遗留记录算进来。
pub fn record_dns_routes(
  effects: &mut RouteEffects,
  steps: &[StepPlan],
  current: &World,
  desired: &World,
) {
  for step in steps {
    let host = match &step.step {
      Step::DnsUpsert { hostname, .. }
        if desired.routes.contains_key(hostname)
          && desired.edge_domain(hostname).is_none() =>
      {
        hostname
      }
      Step::DnsDelete {
        hostname,
        owner: Some(owner),
        ..
      } if !desired.routes.contains_key(hostname)
        && current
          .routes
          .get(hostname)
          .is_some_and(|r| &r.id == owner) =>
      {
        hostname
      }
      _ => continue,
    };
    for id in &step.items {
      effects.insert(*id, vec![format!("route/{host}")]);
    }
  }
}

fn contains_service(services: &BTreeSet<String>, raw: &str) -> bool {
  urlencoding::decode(raw)
    .is_ok_and(|name| services.contains(name.as_ref()))
}

pub fn check_service_scope(
  services: &BTreeSet<String>,
  method: &Method,
  path: &str,
) -> bool {
  if services.is_empty() {
    return false;
  }
  let path: Vec<_> = path.split('/').collect();
  match *method {
    Method::GET | Method::HEAD => match path.as_slice() {
      ["", "api", "whoami" | "version" | "actions"]
      | ["", "api", "undo"]
      | ["", "api", "undo", "list"]
      | ["", "api", "uploads", _] => true,
      ["", "api", "services", name, ..] => {
        contains_service(services, name)
      }
      [
        "",
        "api",
        "status" | "brief" | "diff" | "services" | "routes" | "certs"
        | "shares" | "data" | "alerts" | "doctor" | "report"
        | "schedule" | "uptime" | "export" | "plans" | "runs"
        | "secrets" | "tasks" | "refs" | "tree" | "search" | "lint"
        | "events" | "waste",
      ]
      | ["", "api", "alerts", "history"]
      | ["", "api", "data", "cleanup"]
      | ["", "api", "data", "cleanup", "policy"]
      | ["", "api", "logs", "services"]
      | ["", "api", "metrics"]
      | ["", "api", "metrics", "limits-suggest"]
      | ["", "api", "routes", _, "cert" | "dns-check" | "failover"]
      | ["", "api", "tasks", _]
      | ["", "api", "tasks", _, "runs" | "artifacts"]
      | ["", "api", "tasks", _, "runs", _, "artifacts", "download"]
      | ["", "api", "tasks", _, "runs", _]
      | ["", "api", "runs", _, "logs"]
      | ["", "api", "plans" | "runs", _]
      | ["", "api", "kb", "incidents" | "decisions" | "handoffs"]
      | ["", "api", "ip-acl", "leases"]
      | [
        "",
        "api",
        "kb",
        "incidents" | "decisions" | "handoffs",
        _,
      ] => true,
      _ => false,
    },
    _ => match path.as_slice() {
      ["", "api", "services", name, ..] => {
        contains_service(services, name)
      }
      ["", "api", "tasks", _] => {
        matches!(*method, Method::PUT | Method::DELETE)
      }
      ["", "api", "tasks", _, "run"]
      | ["", "api", "tasks", "runs", _, "cancel"] => {
        *method == Method::POST
      }
      ["", "api", "alerts", _, "services", name] => {
        *method == Method::PUT && contains_service(services, name)
      }
      ["", "api", "alerts", "ack" | "unack" | "custom" | "test"] => {
        *method == Method::POST
      }
      ["", "api", "alerts", "custom", _] => *method == Method::DELETE,
      ["", "api", "alerts", id] if *id != "options" => {
        *method == Method::PUT
      }
      ["", "api", "routes", "explain"]
      | ["", "api", "routes", _, "cert", "retry"]
      | ["", "api", "routes", _, "failover"]
      | ["", "api", "routes", _, "sso", "test" | "refresh"]
      | ["", "api", "sso", "test-all"]
      | ["", "api", "ip-acl", "allow-me"]
      | ["", "api", "plan" | "apply" | "undo" | "verify"]
      | ["", "api", "data", "cleanup"]
      | ["", "api", "runs", _, "cancel" | "retry"]
      | ["", "api", "convert", "docker-run"] => {
        *method == Method::POST
      }
      ["", "api", "ip-acl", "leases", _] => *method == Method::DELETE,
      ["", "api", "routes", _, "note"] => *method == Method::PUT,
      ["", "api", "kb", "incidents" | "decisions" | "handoffs"] => {
        *method == Method::POST
      }
      [
        "",
        "api",
        "kb",
        "incidents" | "decisions" | "handoffs",
        _,
      ] => {
        matches!(*method, Method::PUT | Method::DELETE)
      }
      ["", "api", "uploads", _] => {
        matches!(*method, Method::PUT | Method::POST)
      }
      _ => false,
    },
  }
}

pub fn forbidden(
  name: &str,
  services: &BTreeSet<String>,
  extra: &str,
) -> ApiError {
  let message = if services.is_empty() {
    format!(
      "访问令牌 {name} 的服务范围为空，不能执行任何服务操作{extra}"
    )
  } else {
    let names = services
      .iter()
      .map(String::as_str)
      .collect::<Vec<_>>()
      .join("、");
    format!("访问令牌 {name} 只能操作这些服务：{names}{extra}")
  };
  ApiError::new(ErrorCode::Forbidden, message)
    .with_hint("这个操作不属于名单里的服务；换一个不限服务的令牌，或在页面上操作")
}

pub fn require_service(
  auth: &Auth,
  service: &str,
) -> Result<(), ApiError> {
  if let Some(services) = &auth.services
    && !services.contains(service)
  {
    return Err(forbidden(&auth.name, services, ""));
  }
  Ok(())
}

pub fn require_route_by_host(
  auth: &Auth,
  world: &World,
  host: &str,
) -> Result<(), ApiError> {
  if let Some(services) = &auth.services
    && !world
      .routes
      .get(host)
      .is_some_and(|route| route_spec_in_scope(services, &route.spec))
  {
    return Err(forbidden(&auth.name, services, ""));
  }
  Ok(())
}

pub fn route_spec_in_scope(
  services: &BTreeSet<String>,
  route: &RouteSpec,
) -> bool {
  route.upstream.is_none()
    && route.redirect.is_none()
    && services.contains(&route.service)
    && route.paths.iter().all(|path| {
      path.upstream.is_none()
        && path
          .service
          .as_ref()
          .is_some_and(|name| services.contains(name))
    })
}

pub(crate) fn route_in_scope(
  services: &BTreeSet<String>,
  host: &str,
  item: &PlanItem,
) -> bool {
  let read_spec = |value: &Option<serde_json::Value>| {
    value
      .clone()
      .map(serde_json::from_value::<RouteSpec>)
      .transpose()
  };
  let (Ok(before), Ok(after)) =
    (read_spec(&item.before), read_spec(&item.after))
  else {
    return false;
  };
  if item.action != Action::Delete
    && crate::caddy_validate::route_caddy_changed(
      before.as_ref(),
      after.as_ref(),
    )
  {
    return false;
  }
  (before.is_some() || after.is_some())
    && [before, after].iter().flatten().all(|route| {
      route.hostname == host && route_spec_in_scope(services, route)
    })
}

pub fn check_plan_scope(
  services: &BTreeSet<String>,
  plan: &Plan,
  effects: &RouteEffects,
) -> Result<(), Vec<String>> {
  let routes: BTreeSet<_> = plan
    .items
    .iter()
    .filter(|item| item.layer == Layer::Config)
    .filter_map(|item| {
      let host = item.address.strip_prefix("route/")?;
      route_in_scope(services, host, item)
        .then_some(item.address.as_str())
    })
    .collect();
  let blocked: BTreeSet<_> = plan
    .items
    .iter()
    .filter(|item| {
      let Some((kind, name)) = item.address.split_once('/') else {
        return true;
      };
      let allowed = match kind {
        "service" => services.contains(name) && !item.needs_host(),
        "route" if item.layer == Layer::Config => {
          routes.contains(item.address.as_str())
        }
        "route" if item.layer == Layer::Dns => {
          effects.get(&item.id).is_some_and(|addresses| {
            addresses.as_slice() == [item.address.as_str()]
              && routes.contains(item.address.as_str())
          })
        }
        "gateway" if item.layer == Layer::Gateway => {
          effects.get(&item.id).is_some_and(|addresses| {
            !addresses.is_empty()
              && addresses.iter().all(|a| routes.contains(a.as_str()))
          })
        }
        "pubsvc" if item.action == Action::Delete => name
          .split_once('/')
          .is_some_and(|(_, svc)| services.contains(svc)),
        _ => false,
      };
      !allowed
    })
    .map(|item| item.address.clone())
    .chain(
      plan
        .service_action
        .iter()
        .flat_map(|action| &action.targets)
        .filter(|name| !services.contains(*name))
        .map(|name| format!("service/{name}")),
    )
    .collect();
  if blocked.is_empty() {
    Ok(())
  } else {
    Err(blocked.into_iter().collect())
  }
}

/// 撤销也会构造 PlanRequest，不经过 HTTP 的请求预检。
pub(crate) fn changes_actions(
  current: &World,
  req: &PlanRequest,
) -> bool {
  let binding = |name: &str| {
    current
      .services
      .get(name)
      .and_then(|r| r.spec.actions.as_ref())
  };
  req.changes.iter().any(|change| match change {
    Change::UpsertActionSet { .. }
    | Change::RemoveActionSet { .. } => true,
    Change::UpsertService { name, spec, .. } => {
      binding(name) != spec.actions.as_ref()
    }
    Change::RemoveService { name, .. } => binding(name).is_some(),
    _ => false,
  }) || req.fleet.iter().chain(req.partial.iter()).any(|fleet| {
    !fleet.action_sets.is_empty()
      || fleet
        .services
        .iter()
        .any(|(name, spec)| binding(name) != spec.actions.as_ref())
  }) || req.fleet.as_ref().is_some_and(|fleet| {
    !current.action_sets.is_empty()
      || current.services.iter().any(|(name, row)| {
        row.spec.actions.is_some()
          && !fleet.services.contains_key(name)
      })
  })
}

pub fn require_plan_request(
  auth: &Auth,
  current: &World,
  req: &PlanRequest,
) -> Result<(), ApiError> {
  if changes_actions(current, req)
    || req.changes.iter().any(|change| {
      matches!(
        change,
        Change::UpsertEgressProxy { .. }
          | Change::RemoveEgressProxy { .. }
      )
    })
    || req
      .fleet
      .iter()
      .chain(req.partial.iter())
      .any(|fleet| !fleet.egress_proxies.is_empty())
  {
    crate::auth::require_perm(
      &auth.perms,
      wharf_api_types::view::Perm::Admin,
    )?;
  }
  if req.changes.iter().any(|change| {
    matches!(
      change,
      Change::UpsertVar { .. } | Change::RemoveVar { .. }
    )
  }) || req
    .fleet
    .iter()
    .chain(req.partial.iter())
    .any(|fleet| !fleet.vars.is_empty())
  {
    crate::variables::require_global(auth)?;
    crate::auth::require_perm(
      &auth.perms,
      wharf_api_types::view::Perm::Admin,
    )?;
  }
  let submitted = req
    .fleet
    .iter()
    .chain(req.partial.iter())
    .flat_map(|f| &f.services)
    .chain(req.changes.iter().filter_map(|change| match change {
      Change::UpsertService { name, spec, .. } => Some((name, spec)),
      _ => None,
    }));
  if !auth.human {
    for (_, spec) in submitted.clone() {
      if spec.volumes.iter().any(|v| v.host_path.is_some())
        && auth.services.is_none()
      {
        crate::auth::require_perm(
          &auth.perms,
          wharf_api_types::view::Perm::Host,
        )?;
        if current
          .servers
          .get(&spec.server)
          .is_some_and(|server| !server.settings.host_docker)
        {
          return Err(
            ApiError::new(
              ErrorCode::Forbidden,
              format!(
                "服务器 {} 未开启宿主机 Docker 权限",
                spec.server
              ),
            )
            .with_hint("在服务器设置中开启特权与未纳管容器权限"),
          );
        }
      }
    }
  }
  if submitted.into_iter().any(|(name, spec)| {
    crate::project_files::exec_changed(
      current.services.get(name).map(|row| &row.spec),
      spec,
    )
  }) {
    crate::auth::require_perm(
      &auth.perms,
      wharf_api_types::view::Perm::Exec,
    )?;
  }
  let Some(services) = &auth.services else {
    return Ok(());
  };
  if req.fleet.is_some() {
    return Err(forbidden(
      &auth.name,
      services,
      "；请求包含范围外的改动：fleet",
    ));
  }
  let mut blocked = BTreeSet::new();
  let route_allowed =
    |route: &RouteSpec| route_spec_in_scope(services, route);
  let upsert_route =
    |route: &RouteSpec| -> Result<Option<String>, ApiError> {
      let host =
        crate::world::normalize_route_hostname(&route.hostname)?;
      let before = current.routes.get(&host).map(|r| &r.spec);
      Ok(
        (!route_allowed(route)
          || before.is_some_and(|r| !route_allowed(r))
          || crate::caddy_validate::route_caddy_changed(
            before,
            Some(route),
          ))
        .then(|| format!("route/{host}")),
      )
    };
  let submitted = req
    .partial
    .iter()
    .flat_map(|fleet| &fleet.services)
    .chain(req.changes.iter().filter_map(|change| match change {
      Change::UpsertService { name, spec, .. } => Some((name, spec)),
      _ => None,
    }));
  for (name, spec) in submitted {
    for (key, wait) in &spec.wait_for {
      if current
        .services
        .get(name)
        .and_then(|row| row.spec.wait_for.get(key))
        == Some(wait)
      {
        continue;
      }
      if wait.service().is_none_or(|dep| !services.contains(dep)) {
        return Err(ApiError::new(
          ErrorCode::Forbidden,
          "启动等待条件超出令牌范围",
        ));
      }
    }
    for (target, note) in &spec.links {
      if !services.contains(target) {
        let unchanged_undo = req.undo_of.is_some()
          && current
            .services
            .get(name)
            .and_then(|row| row.spec.links.get(target))
            == Some(note);
        if !unchanged_undo {
          return Err(ApiError::new(
            ErrorCode::Forbidden,
            "服务关联目标超出令牌范围",
          ));
        }
      }
    }
  }
  let shared_refs = req
    .partial
    .iter()
    .flat_map(|fleet| fleet.services.values())
    .chain(req.changes.iter().filter_map(|change| match change {
      Change::UpsertService { spec, .. } => Some(spec),
      _ => None,
    }));
  if shared_refs
    .clone()
    .any(|spec| spec.volumes.iter().any(|v| v.host_path.is_some()))
  {
    return Err(forbidden(
      &auth.name,
      services,
      "；外部挂载需要全局令牌",
    ));
  }
  blocked.extend(
    shared_refs
      .flat_map(crate::shared_volumes::owners)
      .filter(|owner| !services.contains(*owner))
      .map(|owner| format!("service/{owner}")),
  );
  if let Some(partial) = &req.partial {
    blocked.extend(
      partial
        .action_sets
        .keys()
        .map(|n| format!("action_set/{n}")),
    );
    blocked.extend(
      partial
        .egress_proxies
        .keys()
        .map(|n| format!("egress_proxy/{n}")),
    );
    blocked
      .extend(partial.servers.keys().map(|n| format!("server/{n}")));
    blocked.extend(
      partial.gateways.keys().map(|n| format!("gateway/{n}")),
    );
    blocked
      .extend(partial.edge_apps.keys().map(|n| format!("edge/{n}")));
    blocked.extend(
      partial.bookmarks.keys().map(|n| format!("bookmark/{n}")),
    );
    blocked.extend(
      partial.dns_records.keys().map(|id| format!("dns/{id}")),
    );
    blocked.extend(
      partial
        .services
        .keys()
        .filter(|n| !services.contains(*n))
        .map(|n| format!("service/{n}")),
    );
    for route in &partial.routes {
      blocked.extend(upsert_route(route)?);
    }
  }
  for change in &req.changes {
    let address = match change {
      Change::RemoveService { name, routes, .. } => {
        if !services.contains(name) {
          Some(format!("service/{name}"))
        } else {
          if routes.is_some() {
            for (host, r) in &current.routes {
              let touches = r.spec.service == *name
                || r.spec.paths.iter().any(|p| {
                  p.service.as_deref() == Some(name.as_str())
                });
              if touches && !route_allowed(&r.spec) {
                blocked.insert(format!("route/{host}"));
              }
            }
          }
          None
        }
      }
      Change::AdoptData { service: name, .. }
      | Change::EditServiceTags { name, .. }
      | Change::SetCrashGuard { name, .. }
      | Change::UpsertService { name, .. }
      | Change::RefreshImages { name, .. }
      | Change::RetagImage { name, .. } => {
        (!services.contains(name)).then(|| format!("service/{name}"))
      }
      Change::UpdateServer { name, .. } => {
        Some(format!("server/{name}"))
      }
      Change::UpsertGateway { name, .. }
      | Change::RemoveGateway { name } => {
        Some(format!("gateway/{name}"))
      }
      Change::UpsertEdgeApp { name, .. }
      | Change::ImportEdgeApp { name, .. }
      | Change::RemoveEdgeApp { name } => {
        Some(format!("edge/{name}"))
      }
      Change::UpsertBookmark { id, .. } => {
        Some(format!("bookmark/{}", id.as_deref().unwrap_or("new")))
      }
      Change::RemoveBookmark { id } => Some(format!("bookmark/{id}")),
      Change::UpsertActionSet { name, .. }
      | Change::RemoveActionSet { name } => {
        Some(format!("action_set/{name}"))
      }
      Change::UpsertEgressProxy { name, .. }
      | Change::RemoveEgressProxy { name } => {
        Some(format!("egress_proxy/{name}"))
      }
      Change::UpsertVar { name, .. } | Change::RemoveVar { name } => {
        Some(format!("var/{name}"))
      }
      Change::UpsertRoute {
        spec,
        basic_auth,
        sso_account,
      } => {
        if basic_auth.is_some() {
          let host =
            crate::world::normalize_route_hostname(&spec.hostname)?;
          Some(format!(
            "secret/{}",
            crate::render::route_auth_secret(&host)
          ))
        } else if let Some(account) = sso_account {
          Some(format!("app_account/{account}"))
        } else {
          upsert_route(spec)?
        }
      }
      Change::RemoveRoute { hostname } => {
        let host = crate::world::normalize_route_hostname(hostname)?;
        current
          .routes
          .get(&host)
          .is_none_or(|r| !route_allowed(&r.spec))
          .then(|| format!("route/{host}"))
      }
      Change::UpsertDnsRecord { id, .. }
      | Change::RemoveDnsRecord { id } => Some(format!("dns/{id}")),
    };
    blocked.extend(address);
  }
  for raw in &req.targets {
    let parsed = crate::planner::target::parse_target(raw)?;
    let allowed = match parsed.kind {
      crate::planner::target::TargetKind::Service => {
        services.contains(&parsed.name)
      }
      crate::planner::target::TargetKind::Route => {
        let in_current = current
          .routes
          .get(&parsed.name)
          .is_some_and(|r| route_allowed(&r.spec));
        let in_submitted = req
          .partial
          .iter()
          .flat_map(|f| &f.routes)
          .chain(req.changes.iter().filter_map(|c| match c {
            Change::UpsertRoute { spec, .. } => Some(spec),
            _ => None,
          }))
          .any(|spec| {
            crate::world::normalize_route_hostname(&spec.hostname)
              .ok()
              .as_deref()
              == Some(parsed.name.as_str())
              && route_allowed(spec)
          });
        in_current || in_submitted
      }
      crate::planner::target::TargetKind::Server
      | crate::planner::target::TargetKind::Gateway
      | crate::planner::target::TargetKind::Edge
      | crate::planner::target::TargetKind::Bookmark
      | crate::planner::target::TargetKind::ActionSet
      | crate::planner::target::TargetKind::EgressProxy
      | crate::planner::target::TargetKind::Var
      | crate::planner::target::TargetKind::Dns => false,
    };
    if !allowed {
      blocked.insert(parsed.address());
    }
  }
  if blocked.is_empty() {
    Ok(())
  } else {
    Err(forbidden(
      &auth.name,
      services,
      &format!(
        "；请求包含范围外的改动：{}",
        blocked.into_iter().collect::<Vec<_>>().join("、")
      ),
    ))
  }
}

/// 受限令牌写入服务时，将当前配置中超出令牌范围的 `spec.links` 键原样保留，
/// 避免受限读出后原样写回导致范围外关联丢失或产生多余 plan diff。
pub fn preserve_hidden_service_links(
  auth: &Auth,
  current: &World,
  req: &mut PlanRequest,
) {
  let Some(services) = &auth.services else {
    return;
  };
  let merge =
    |name: &str, spec: &mut wharf_api_types::spec::ServiceSpec| {
      if !services.contains(name) {
        return;
      }
      let Some(row) = current.services.get(name) else {
        return;
      };
      for (target, note) in &row.spec.links {
        if !services.contains(target) {
          spec.links.insert(target.clone(), note.clone());
        }
      }
    };
  if let Some(partial) = &mut req.partial {
    for (name, spec) in &mut partial.services {
      merge(name, spec);
    }
  }
  for change in &mut req.changes {
    if let Change::UpsertService { name, spec, .. } = change {
      merge(name, spec);
    }
  }
}

pub(crate) fn redact_plan_baseline(
  auth: &Auth,
  plan: &mut Plan,
  visible_routes: &BTreeSet<String>,
) {
  if let Some(services) = &auth.services {
    plan.base_versions.retain(|address, _| {
      address
        .strip_prefix("service/")
        .is_some_and(|name| services.contains(name))
        || address
          .strip_prefix("route/")
          .is_some_and(|host| visible_routes.contains(host))
    });
  }
}

pub fn require_plan(
  auth: &Auth,
  plan: &Plan,
  effects: &RouteEffects,
) -> Result<(), ApiError> {
  if plan
    .items
    .iter()
    .any(|item| item.address.starts_with("var/"))
  {
    crate::variables::require_global(auth)?;
    crate::auth::require_perm(
      &auth.perms,
      wharf_api_types::view::Perm::Admin,
    )?;
  }
  if let Some(services) = &auth.services {
    check_plan_scope(services, plan, effects).map_err(|blocked| {
      forbidden(
        &auth.name,
        services,
        &format!("；这个计划还会改：{}", blocked.join("、")),
      )
    })?;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[test]
  fn scoped_token_get_rejects_other_services_and_cluster_endpoints() {
    let scope = BTreeSet::from(["blog".into()]);
    for path in [
      "/api/services/other/logs",
      "/api/services/other/files",
      "/api/services/other/config-files/diff",
      "/api/core/logs",
      "/api/gateways/edge/config",
      "/api/servers/s1/agent-logs",
      "/api/audit",
      "/api/shell-log",
      "/api/note",
      "/api/kb/error-hints",
      "/api/kb/error-hints/hnt_1",
      "/api/capacity",
      "/api/servers/recommend",
      "/api/servers/s1/ports",
      "/api/servers/s1/images",
      "/api/servers/s1/prune/preview",
      "/api/apply/armed",
      "/api/locks",
      "/api/upgrade/preflight",
      "/api/upgrade/rollback",
    ] {
      assert!(
        !check_service_scope(&scope, &Method::GET, path),
        "{path}"
      );
    }
    assert!(!check_service_scope(&scope, &Method::PUT, "/api/note"));
    assert!(!check_service_scope(
      &scope,
      &Method::POST,
      "/api/kb/error-hints"
    ));
    assert!(!check_service_scope(
      &scope,
      &Method::DELETE,
      "/api/kb/error-hints/hnt_1"
    ));
    for path in [
      "/api/servers/s1/images/rm",
      "/api/servers/s1/host-units/demo.service/action",
      "/api/apply/confirm",
      "/api/apply/rollback",
      "/api/upgrade/rollback",
    ] {
      assert!(
        !check_service_scope(&scope, &Method::POST, path),
        "{path}"
      );
    }
  }

  #[test]
  fn scoped_token_events_and_prometheus_boundary() {
    let scope = BTreeSet::from(["blog".into()]);
    assert!(check_service_scope(&scope, &Method::GET, "/api/events"));
    for (method, path) in [
      (Method::GET, "/api/events/webhooks"),
      (Method::POST, "/api/events/webhooks"),
      (Method::DELETE, "/api/events/webhooks/ops"),
      (Method::GET, "/api/metrics/prometheus"),
    ] {
      assert!(
        !check_service_scope(&scope, &method, path),
        "{method} {path}"
      );
    }
  }

  #[test]
  fn empty_perms_and_empty_scope_fail_closed() {
    let mut settings = wharf_api_types::view::TokenSettings {
      perms: vec![],
      expires_at: None,
      allowed_from: vec![],
      services: vec![],
      max_uses: None,
    };
    assert_eq!(
      settings.normalize().unwrap_err().code,
      ErrorCode::InvalidInput
    );
    for path in ["/api/services/blog", "/api/whoami"] {
      assert!(!check_service_scope(
        &BTreeSet::new(),
        &Method::GET,
        path
      ));
    }
  }

  #[test]
  fn scoped_token_rejects_other_service_alerts_and_foreign_routes() {
    let scope = BTreeSet::from(["blog".into()]);
    for path in
      ["/api/alerts/http_5xx/services/other", "/api/alerts/options"]
    {
      assert!(!check_service_scope(&scope, &Method::PUT, path));
    }
    crate::scope_filter::tests::rejects_foreign_alerts_and_routes();
  }

  #[test]
  fn scoped_token_allows_own_service_and_route_reads() {
    let scope = BTreeSet::from(["blog".into()]);
    for path in [
      "/api/status",
      "/api/brief",
      "/api/diff",
      "/api/services/blog/config-files/diff",
      "/api/kb/incidents",
      "/api/kb/decisions",
      "/api/kb/handoffs",
      "/api/kb/incidents/inc_1",
      "/api/services/blog",
      "/api/services/blog/logs",
      "/api/services/blog/files/download",
      "/api/routes/blog.example.com/cert",
      "/api/routes/blog.example.com/dns-check",
      "/api/routes/blog.example.com/failover",
      "/api/metrics",
      "/api/alerts",
      "/api/export",
      "/api/whoami",
    ] {
      assert!(
        check_service_scope(&scope, &Method::GET, path),
        "{path}"
      );
    }
    crate::scope_filter::tests::allows_own_route();
  }

  #[test]
  fn scoped_token_allows_own_service_alerts_and_route_writes() {
    let scope = BTreeSet::from(["blog".into()]);
    for (method, path) in [
      (Method::PUT, "/api/alerts/http_5xx/services/blog"),
      (Method::POST, "/api/alerts/ack"),
      (Method::POST, "/api/runs/r1/retry"),
      (Method::POST, "/api/alerts/unack"),
      (Method::POST, "/api/alerts/custom"),
      (Method::DELETE, "/api/alerts/custom/slow"),
      (Method::POST, "/api/routes/explain"),
      (Method::POST, "/api/routes/blog.example.com/cert/retry"),
      (Method::POST, "/api/routes/blog.example.com/failover"),
      (Method::POST, "/api/verify"),
      (Method::PUT, "/api/routes/blog.example.com/note"),
    ] {
      assert!(check_service_scope(&scope, &method, path), "{path}");
    }
    crate::scope_filter::tests::allows_own_alerts();
  }

  #[test]
  fn service_probe_respects_service_scope() {
    let services = BTreeSet::from(["blog".into()]);
    assert!(check_service_scope(
      &services,
      &Method::POST,
      "/api/services/blog/probe"
    ));
    assert!(!check_service_scope(
      &services,
      &Method::POST,
      "/api/services/other/probe"
    ));
  }

  #[test]
  fn matches_both_address_families() {
    for (range, inside, outside) in [
      ("100.64.0.0/10", "100.64.0.7", "203.0.113.7"),
      ("fd7a:115c:a1e0::/48", "fd7a:115c:a1e0::7", "2001:db8::7"),
    ] {
      let ranges = [range.into()];
      assert!(ip_in_ranges(inside.parse().unwrap(), &ranges));
      assert!(!ip_in_ranges(outside.parse().unwrap(), &ranges));
    }
  }

  #[test]
  fn request_checks_encoded_names_and_host_terminal() {
    let services = BTreeSet::from(["blog".into()]);
    assert!(check_service_scope(
      &services,
      &Method::GET,
      "/api/services/%62log/connect"
    ));
    assert!(!check_service_scope(
      &services,
      &Method::GET,
      "/api/servers/s1/terminal"
    ));
  }

  #[test]
  fn scoped_token_cannot_read_access_logs() {
    let services = BTreeSet::from(["blog".into()]);
    for path in [
      "/api/gateways/edge/access-logs",
      "/api/routes/blog.example.com/access-logs",
    ] {
      assert!(!check_service_scope(&services, &Method::GET, path));
    }
  }

  #[test]
  fn scoped_token_cannot_probe_server() {
    assert!(!check_service_scope(
      &BTreeSet::from(["blog".into()]),
      &Method::POST,
      "/api/servers/aliyun/probe",
    ));
  }

  #[test]
  fn checks_route_targets_and_associated_dns() {
    let services = BTreeSet::from(["blog".into()]);
    let mut plan: Plan = serde_json::from_value(json!({
      "plan_id": "p", "status": "pending",
      "created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-01T00:01:00Z",
      "base_versions": {},
      "items": [
        {"id": 1, "address": "service/blog", "layer": "container", "action": "update", "reason": ""},
        {"id": 2, "address": "route/blog.example.com", "layer": "config", "action": "create", "reason": "",
         "after": {"hostname": "blog.example.com", "service": "blog"}},
        {"id": 3, "address": "route/blog.example.com", "layer": "dns", "action": "create", "reason": ""},
        {"id": 4, "address": "gateway/edge", "layer": "gateway", "action": "update", "reason": ""}
      ]
    })).unwrap();
    let effects = RouteEffects::from([
      (3, vec!["route/blog.example.com".into()]),
      (4, vec!["route/blog.example.com".into()]),
    ]);
    assert_eq!(check_plan_scope(&services, &plan, &effects), Ok(()));
    plan.items[1].action = Action::Update;
    plan.items[1].before = plan.items[1].after.clone();
    plan.items[1].before.as_mut().unwrap()["caddy"] =
      json!("respond 403");
    plan.items[1].after.as_mut().unwrap()["caddy"] =
      json!("respond 404");
    assert!(check_plan_scope(&services, &plan, &effects).is_err());
    plan.items[1].after.as_mut().unwrap()["caddy"] =
      json!("respond 403");
    plan.items[1].after.as_mut().unwrap()["rate_limit"] = json!(60);
    assert_eq!(check_plan_scope(&services, &plan, &effects), Ok(()));
    plan.items[1].after.as_mut().unwrap()["paths"] =
      json!([{"path": "/admin", "service": "halo"}]);
    assert_eq!(
      check_plan_scope(&services, &plan, &effects),
      Err(vec![
        "gateway/edge".into(),
        "route/blog.example.com".into()
      ])
    );
  }

  #[test]
  fn scoped_route_request_cannot_change_custom_caddy() {
    let host = "blog.example.com";
    let mut current = World::default();
    let spec: RouteSpec = serde_json::from_value(json!({
      "hostname": host, "service": "blog", "caddy": "respond 403"
    }))
    .unwrap();
    current.routes.insert(
      host.into(),
      crate::world::RouteRow {
        id: "r".into(),
        spec: spec.clone(),
        version: 1,
      },
    );
    let auth = Auth {
      name: "scoped".into(),
      perms: BTreeSet::from([wharf_api_types::view::Perm::Admin]),
      expires_at: None,
      allowed_from: vec![],
      services: Some(BTreeSet::from(["blog".into()])),
      human: false,
    };
    for caddy in [None, Some("respond 404"), Some("respond 403")] {
      let mut spec = spec.clone();
      spec.caddy = caddy.map(str::to_owned);
      spec.rate_limit = Some(60);
      for request in [
        PlanRequest {
          changes: vec![Change::UpsertRoute {
            spec: spec.clone(),
            basic_auth: None,
            sso_account: None,
          }],
          ..Default::default()
        },
        PlanRequest {
          partial: Some(wharf_api_types::spec::Fleet {
            routes: vec![spec.clone()],
            ..Default::default()
          }),
          ..Default::default()
        },
      ] {
        let result = require_plan_request(&auth, &current, &request);
        if caddy == Some("respond 403") {
          assert!(result.is_ok());
        } else {
          assert_eq!(result.unwrap_err().code, ErrorCode::Forbidden);
        }
      }
    }
  }
}

#[test]
fn scoped_token_cannot_mount_out_of_scope_service_volume() {
  let mut auth = crate::security_receipt::tests::auth(false);
  auth.services = Some(BTreeSet::from(["reader".into()]));
  let spec = serde_json::from_value(serde_json::json!({
    "server":"s1", "source":{"image":"fixture:1"},
    "volumes":[{"target":"/data","from_service":"photos:originals"}]
  }))
  .unwrap();
  let req = PlanRequest {
    changes: vec![Change::UpsertService {
      no_defaults: false,
      name: "reader".into(),
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    }],
    ..Default::default()
  };
  assert_eq!(
    require_plan_request(&auth, &World::default(), &req)
      .unwrap_err()
      .code,
    ErrorCode::Forbidden
  );
}
#[test]
fn scoped_token_cannot_access_recipes() {
  let scope = BTreeSet::from(["app".into()]);
  for (method, path) in [
    (Method::GET, "/api/recipes"),
    (Method::GET, "/api/recipes/demo"),
    (Method::POST, "/api/recipes"),
    (Method::POST, "/api/recipes/from-service"),
    (Method::PUT, "/api/recipes/demo"),
    (Method::DELETE, "/api/recipes/demo"),
    (Method::POST, "/api/recipes/demo/deploy"),
  ] {
    assert!(
      !check_service_scope(&scope, &method, path),
      "{method} {path} 应对受限令牌拒绝"
    );
  }
}
#[test]
fn scoped_token_cannot_access_pubsvc_and_allows_own_service_revoke() {
  let scope = BTreeSet::from(["app".into()]);
  for (method, path) in [
    (Method::GET, "/api/public-services"),
    (Method::GET, "/api/public-services/mail"),
    (Method::GET, "/api/public-services/bindings"),
    (Method::GET, "/api/public-services/usage"),
    (Method::GET, "/api/public-services/mail/usage"),
    (Method::POST, "/api/public-services"),
    (Method::PUT, "/api/public-services/mail"),
    (Method::DELETE, "/api/public-services/mail"),
    (Method::POST, "/api/public-services/mail/bind"),
    (Method::POST, "/api/public-services/mail/unbind"),
  ] {
    assert!(
      !check_service_scope(&scope, &method, path),
      "{method} {path} 应对受限令牌拒绝"
    );
  }
  let own_plan: Plan = serde_json::from_value(serde_json::json!({
    "plan_id": "p1", "status": "pending",
    "created_at": "2026-01-01T00:00:00Z",
    "expires_at": "2026-01-01T00:01:00Z",
    "base_versions": {}, "suggest": [],
    "items": [{
      "id": 1, "address": "pubsvc/mail/app",
      "layer": "config", "action": "delete", "reason": "回收"
    }]
  }))
  .unwrap();
  assert!(
    check_plan_scope(&scope, &own_plan, &Default::default()).is_ok()
  );

  let other_plan: Plan = serde_json::from_value(serde_json::json!({
    "plan_id": "p2", "status": "pending",
    "created_at": "2026-01-01T00:00:00Z",
    "expires_at": "2026-01-01T00:01:00Z",
    "base_versions": {}, "suggest": [],
    "items": [{
      "id": 1, "address": "pubsvc/mail/other",
      "layer": "config", "action": "delete", "reason": "回收"
    }]
  }))
  .unwrap();
  assert!(
    check_plan_scope(&scope, &other_plan, &Default::default())
      .is_err()
  );
}

#[test]
fn scoped_token_allows_service_troubleshoot_and_rejects_egress_log() {
  let scope = BTreeSet::from(["app".into()]);
  for (method, path) in [
    (Method::GET, "/api/services/app/inspect"),
    (Method::GET, "/api/services/app/env/live"),
    (Method::POST, "/api/services/app/debug"),
  ] {
    assert!(
      check_service_scope(&scope, &method, path),
      "{method} {path} 应对范围内服务放行"
    );
  }
  for (method, path) in [
    (Method::GET, "/api/services/other/inspect"),
    (Method::GET, "/api/services/other/env/live"),
    (Method::POST, "/api/services/other/debug"),
    (Method::GET, "/api/egress/log"),
  ] {
    assert!(
      !check_service_scope(&scope, &method, path),
      "{method} {path} 应对受限令牌拒绝"
    );
  }
}
