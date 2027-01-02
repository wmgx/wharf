//! 计划影响范围推导与受限令牌投影。
//!
//! 统一由同一份计划数据（`items`、`steps`、`warnings`、`snap`、`desired`）推导出：
//! - 会重建或中断的服务（`disrupted_services`）
//! - 受影响的域名（`affected_domains`）
//! - 下游关联服务（`downstream_services`，复用 A3 的 `dependent_confirm` 与 `service_links`）

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::plan::{
  Action, Impact, Layer, Plan, PlanImpactScope, PlanItem,
};

use crate::{
  protection::{HostChange, ProtectedOperation},
  snapshot::Snapshot,
  world::{KIND_DNS, KIND_EDGE, KIND_GATEWAY, KIND_ROUTE, World},
};

use super::{Step, StepPlan};

fn is_disruptive_impact(impact: Impact) -> bool {
  match impact {
    Impact::Restart | Impact::Downtime | Impact::Remove => true,
    Impact::DataLoss
    | Impact::Overwrite
    | Impact::Public
    | Impact::Privilege
    | Impact::Lockout => false,
  }
}

fn step_is_disruptive(
  step: &StepPlan,
  item_by_id: &BTreeMap<u32, &PlanItem>,
) -> bool {
  step.items.iter().any(|id| {
    item_by_id.get(id).is_some_and(|item| {
      item.action == Action::Delete
        || item.impacts.iter().copied().any(is_disruptive_impact)
    })
  })
}

/// 由当前计划条目、步骤、提醒和状态快照推导去重后的影响范围。
pub(crate) fn compute(
  snap: &Snapshot,
  desired: &World,
  items: &[PlanItem],
  steps: &[StepPlan],
  warnings: &[String],
) -> Option<PlanImpactScope> {
  if items.is_empty() && steps.is_empty() {
    return None;
  }
  let item_by_id: BTreeMap<u32, &PlanItem> =
    items.iter().map(|item| (item.id, item)).collect();
  let mut disrupted_services = BTreeSet::<String>::new();
  let mut affected_domains = BTreeSet::<String>::new();
  let mut downstream_services = BTreeSet::<String>::new();
  let mut rename_targets = BTreeSet::<&str>::new();

  // 1. 从计划条目归类重建/中断服务和直接受影响域名（穷尽 Layer / Impact）。
  for item in items {
    if let Some(svc) = item.address.strip_prefix("service/") {
      match item.layer {
        Layer::Container | Layer::Volume => {
          if item.action == Action::Delete
            || item.impacts.iter().copied().any(is_disruptive_impact)
          {
            disrupted_services.insert(svc.to_string());
          }
        }
        Layer::Config => {
          if item.action == Action::Delete
            || item.stopping_service
            || item.impacts.iter().copied().any(is_disruptive_impact)
          {
            disrupted_services.insert(svc.to_string());
          }
        }
        Layer::Cloud
        | Layer::CloudFirewall
        | Layer::Power
        | Layer::Gateway
        | Layer::Dns
        | Layer::Tunnel
        | Layer::Edge => {}
      }
    }
    if let Some((kind, rest)) = item.address.split_once('/') {
      match kind {
        KIND_ROUTE | "sso_account" => {
          affected_domains.insert(rest.to_string());
        }
        KIND_DNS => {
          for world in [&snap.world, desired] {
            if let Some(row) = world.dns_records.get(rest) {
              affected_domains.insert(row.spec.hostname.clone());
            }
          }
        }
        KIND_EDGE => {
          collect_edge_domains(
            snap,
            desired,
            rest,
            &mut affected_domains,
          );
        }
        KIND_GATEWAY
          if item.action == Action::Delete
            || item
              .impacts
              .iter()
              .copied()
              .any(is_disruptive_impact) =>
        {
          collect_gateway_domains(
            &snap.world,
            desired,
            rest,
            &mut affected_domains,
          );
        }
        "server" => {
          if item.layer == Layer::Power
            && item.impacts.iter().copied().any(is_disruptive_impact)
            && let Some(server) = rest.strip_suffix("/power")
          {
            collect_server_disruption(
              &snap.world,
              desired,
              server,
              &mut disrupted_services,
              &mut affected_domains,
            );
          }
        }
        _ => {}
      }
    }
  }

  // 2. 从步骤归类（穷尽所有 Step 变体，防止新增动作漏归类）。
  for step in steps {
    let disruptive = step_is_disruptive(step, &item_by_id);
    match &step.step {
      Step::VolumeSync { service, .. }
      | Step::ServiceStop { service }
      | Step::ServiceRestart { service, .. }
      | Step::ServiceDown { service, .. }
      | Step::CrashStop { service, .. }
      | Step::Restore { service, .. }
      | Step::Rebuild { service, .. } => {
        disrupted_services.insert(service.clone());
      }
      Step::RenameService { job } => {
        disrupted_services.insert(job.source.clone());
        rename_targets.insert(job.target.as_str());
      }
      Step::ServiceUp {
        service,
        refresh_files_from,
        ..
      } => {
        if refresh_files_from.is_none() && disruptive {
          disrupted_services.insert(service.clone());
        }
      }
      Step::AdoptData { job, .. } => {
        if disruptive {
          disrupted_services.insert(job.service.clone());
        }
      }
      Step::Protected { operation } => match operation.as_ref() {
        ProtectedOperation::Host {
          command: HostChange::Isolate { service, .. },
          ..
        } => {
          disrupted_services.insert(service.clone());
        }
        ProtectedOperation::Host {
          command:
            HostChange::Ssh { .. } | HostChange::Firewall { .. },
          ..
        }
        | ProtectedOperation::TailnetAcl { .. }
        | ProtectedOperation::ClosePublic => {}
      },
      Step::Cloud { operation } => {
        if let Some(server) = operation.rotating_server() {
          collect_server_gateway_domains(
            &snap.world,
            desired,
            server,
            &mut affected_domains,
          );
        }
      }
      Step::GatewaySync { gateway, .. } => {
        if disruptive {
          collect_gateway_domains(
            &snap.world,
            desired,
            gateway,
            &mut affected_domains,
          );
        }
      }
      Step::GatewayDown { gateway, .. }
      | Step::TunnelDelete { gateway, .. } => {
        collect_gateway_domains(
          &snap.world,
          desired,
          gateway,
          &mut affected_domains,
        );
      }
      Step::LinkUp {
        server,
        project,
        hot_reload,
        ..
      } => {
        if !hot_reload && disruptive {
          collect_link_domains(
            snap,
            desired,
            server,
            project,
            &mut affected_domains,
          );
        }
      }
      Step::LinkDown { server, project } => {
        if project != crate::tailscale::PROJECT {
          collect_link_domains(
            snap,
            desired,
            server,
            project,
            &mut affected_domains,
          );
        }
      }
      Step::DnsUpsert { hostname, .. }
      | Step::DnsDelete { hostname, .. }
      | Step::DnsRecordUpsert { hostname, .. }
      | Step::DnsRecordDelete { hostname, .. }
      | Step::EdgeAttach { hostname, .. } => {
        affected_domains.insert(hostname.clone());
      }
      Step::EdgeDetach { domain } => {
        affected_domains.insert(domain.hostname.clone());
      }
      Step::EdgeAttachRoute { pattern, .. } => {
        if let Some(host) = pattern_host(pattern) {
          affected_domains.insert(host);
        }
      }
      Step::EdgeDetachRoute { route } => {
        if let Some(host) = pattern_host(&route.pattern) {
          affected_domains.insert(host);
        }
      }
      Step::EdgeDeploy { app, .. }
      | Step::EdgeSyncEnv { app }
      | Step::EdgeSyncCrons { app }
      | Step::EdgeRollback { app, .. }
      | Step::EdgeSplit { app, .. } => {
        collect_edge_domains(
          snap,
          desired,
          app,
          &mut affected_domains,
        );
      }
      Step::EnsureDirs { .. }
      | Step::ServiceLimitsUpdate { .. }
      | Step::ServiceStart { .. }
      | Step::ResumeProtected { .. }
      | Step::CloneData { .. }
      | Step::TailscaleUp { .. }
      | Step::DockerProxy { .. }
      | Step::Baseline { .. }
      | Step::Egress { .. }
      | Step::Backup { .. }
      | Step::BackupMove { .. }
      | Step::CleanupData { .. }
      | Step::CleanupArchive { .. }
      | Step::AgentUpgrade { .. }
      | Step::AgentUpgrades { .. }
      | Step::ProjectRecover { .. }
      | Step::CoreBackup { .. }
      | Step::Prune { .. }
      | Step::TaskMove { .. }
      | Step::TaskBackup { .. }
      | Step::TaskRestore { .. }
      | Step::PubSvcRevoke { .. } => {}
    }
  }

  // 3. 指向会重建或中断服务的路由域名与四层 TLS 域名一并计入受影响域名。
  for svc in &disrupted_services {
    for world in [&snap.world, desired] {
      for (host, row) in &world.routes {
        let touches = (row.spec.upstream.is_none()
          && row.spec.redirect.is_none()
          && row.spec.service == *svc)
          || row
            .spec
            .paths
            .iter()
            .any(|p| p.service.as_deref() == Some(svc.as_str()));
        if touches {
          affected_domains.insert(host.clone());
        }
      }
      for gw in world.gateways.values() {
        for forward in &gw.spec.layer4 {
          if forward.service.as_deref() == Some(svc.as_str())
            && let Some(host) = &forward.tls_host
          {
            affected_domains.insert(host.clone());
          }
        }
      }
    }
  }

  // 4. 下游关联服务：直接复用 A3 的 dependent_confirm、catalog 与 service_links 结果并去重。
  for item in items {
    for dep in &item.dependents {
      if let Some(other) = dep.address.strip_prefix("service/")
        && !rename_targets.contains(other)
        && desired.services.contains_key(other)
      {
        downstream_services.insert(other.to_string());
      }
    }
  }
  for svc in &disrupted_services {
    for world in [&snap.world, desired] {
      for dep in crate::catalog::direct_dependents_with_pubsvc(
        world,
        &snap.public_services,
        &snap.public_service_bindings,
        svc,
      ) {
        if let Some(other) = dep.address.strip_prefix("service/")
          && other != svc
          && !rename_targets.contains(other)
          && desired.services.contains_key(other)
        {
          downstream_services.insert(other.to_string());
        }
      }
    }
  }
  for warning in warnings {
    if let Some(other) =
      crate::service_links::impact_warning_service(warning)
      && !rename_targets.contains(other)
      && desired.services.contains_key(other)
    {
      downstream_services.insert(other.to_string());
    }
  }

  let scope = PlanImpactScope {
    disrupted_services: disrupted_services.into_iter().collect(),
    affected_domains: affected_domains.into_iter().collect(),
    downstream_services: downstream_services.into_iter().collect(),
    hidden_downstream_services: 0,
    summary: None,
  };
  (!scope.is_empty()).then_some(scope)
}

/// 受限令牌过滤计划影响范围，隐藏范围外服务名与域名，不泄露信息。
pub(crate) fn project(
  plan: &mut Plan,
  scope: Option<&BTreeSet<String>>,
  visible_routes: &BTreeSet<String>,
) {
  let Some(allowed) = scope else { return };
  let Some(impact) = &mut plan.impact_scope else {
    return;
  };
  impact
    .disrupted_services
    .retain(|svc| allowed.contains(svc));
  impact
    .affected_domains
    .retain(|host| visible_routes.contains(host));
  let before = impact.downstream_services.len();
  impact
    .downstream_services
    .retain(|svc| allowed.contains(svc));
  impact.hidden_downstream_services +=
    before - impact.downstream_services.len();
  if impact.summary.is_some() {
    impact.summary = Some(impact.one_line_summary());
  }
  if impact.is_empty() {
    plan.impact_scope = None;
  }
}

fn pattern_host(pattern: &str) -> Option<String> {
  let host = pattern.split('/').next()?.trim();
  let host = host.trim_start_matches("*.");
  (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn collect_edge_domains(
  snap: &Snapshot,
  desired: &World,
  app: &str,
  out: &mut BTreeSet<String>,
) {
  for world in [&snap.world, desired] {
    if let Some(row) = world.edge_apps.get(app) {
      out.extend(row.spec.domains.iter().cloned());
    }
    for (host, route) in &world.routes {
      if route.spec.service == app
        || route
          .spec
          .paths
          .iter()
          .any(|p| p.service.as_deref() == Some(app))
      {
        out.insert(host.clone());
      }
    }
  }
  for domain in &snap.edge_domains {
    if domain.app == app {
      out.insert(domain.hostname.clone());
    }
  }
}

fn collect_gateway_domains(
  current: &World,
  desired: &World,
  gateway: &str,
  out: &mut BTreeSet<String>,
) {
  for world in [current, desired] {
    for (host, route) in &world.routes {
      if world.route_gateways(&route.spec).contains(&gateway) {
        out.insert(host.clone());
      }
    }
    if let Some(gw) = world.gateways.get(gateway) {
      for forward in &gw.spec.layer4 {
        if let Some(host) = &forward.tls_host {
          out.insert(host.clone());
        }
      }
    }
  }
}

fn collect_server_gateway_domains(
  current: &World,
  desired: &World,
  server: &str,
  out: &mut BTreeSet<String>,
) {
  for world in [current, desired] {
    for (name, gw) in &world.gateways {
      if gw.spec.server == server {
        collect_gateway_domains(current, desired, name, out);
      }
    }
  }
}

fn collect_server_disruption(
  current: &World,
  desired: &World,
  server: &str,
  disrupted: &mut BTreeSet<String>,
  domains: &mut BTreeSet<String>,
) {
  for world in [current, desired] {
    for (name, row) in &world.services {
      if row.spec.server == server && !row.spec.stopped {
        disrupted.insert(name.clone());
      }
    }
  }
  collect_server_gateway_domains(current, desired, server, domains);
}

fn collect_link_domains(
  snap: &Snapshot,
  desired: &World,
  server: &str,
  project: &str,
  out: &mut BTreeSet<String>,
) {
  let gateway_server = if project == crate::link::SERVER_PROJECT {
    server
  } else if let Some(gw_srv) = project.strip_prefix("wharf-link-") {
    gw_srv
  } else {
    return;
  };
  let is_frps = project == crate::link::SERVER_PROJECT;
  for world in [&snap.world, desired] {
    let net = snap.net(world);
    let Ok(tunnels) = crate::link::tunnels(world, &net) else {
      continue;
    };
    let tunnel_services: BTreeSet<&str> = tunnels
      .iter()
      .filter(|t| {
        t.gateway_server == gateway_server
          && (is_frps || t.service_server == server)
      })
      .map(|t| t.service.as_str())
      .collect();
    for (host, route) in &world.routes {
      let uses_gateway_server =
        world.route_gateways(&route.spec).into_iter().any(|gw| {
          world
            .gateways
            .get(gw)
            .is_some_and(|row| row.spec.server == gateway_server)
        });
      if !uses_gateway_server {
        continue;
      }
      let uses_tunnel_service = tunnel_services
        .contains(route.spec.service.as_str())
        || route.spec.paths.iter().any(|p| {
          p.service
            .as_deref()
            .is_some_and(|svc| tunnel_services.contains(svc))
        });
      if uses_tunnel_service {
        out.insert(host.clone());
      }
    }
  }
}
