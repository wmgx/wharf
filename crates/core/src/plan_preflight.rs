//! 计划阶段空跑只读校验：补齐镜像标签/架构、宿主机端口占用、磁盘安全线、
//! 目标目录/外部挂载、Compose 语法五类检查，结果分为会失败、可能失败、未检查。

use std::{
  collections::{BTreeMap, BTreeSet},
  time::Duration,
};

use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    PreflightComposeCheck, PreflightMountKind, PreflightMountPath,
    ProjectState, PullPolicy,
  },
  plan::{
    Plan, PlanItem, PreflightCheck, PreflightFinding, PreflightLevel,
  },
  spec::{GatewayKind, ImagePullMode, Source},
};

use crate::{
  pins::ObservedImage,
  planner::{Step, StepPlan},
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
  world::{World, gateway_project},
};

mod eval;
mod eval_host;
mod runner;
mod targets;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_pure;
#[cfg(test)]
mod tests_rework;
#[cfg(test)]
mod tests_scope;

pub(crate) use eval::is_definitive_image_not_found;

use eval::{classify_image_observation, redact_port_message};
use runner::{ServerPlan, collect_probe_tasks, execute_probe_tasks};
use targets::{
  ImageTarget, ProjectPortSet, caddy_expected_ports,
  collect_service_mounts, compose_image_platforms,
  compose_skip_reason, dedup_mounts, gateway_port_target, pinned_ref,
  server_arch, server_target_platform, service_expected_binds,
  service_host_net_ports, service_port_target,
};

/// 计划空跑校验默认总超时（从空跑校验开始独立计时）。
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// 计划空跑校验并发上限（同时发往各服务器/仓库的探测任务数）。
pub(crate) const MAX_CONCURRENCY: usize = 4;

#[derive(Debug, Default)]
pub(crate) struct PreflightOutcome {
  pub findings: Vec<PreflightFinding>,
  pub timed_out: bool,
}

fn plan_for<'a>(
  server_plans: &'a mut BTreeMap<String, ServerPlan>,
  server: &str,
) -> &'a mut ServerPlan {
  server_plans.entry(server.to_string()).or_insert_with(|| {
    ServerPlan {
      check_disk: false,
      ports: Vec::new(),
      mounts: Vec::new(),
      compose: Vec::new(),
      extra_images: Vec::new(),
    }
  })
}

fn pull_policy_for(
  cache: &mut BTreeMap<String, Option<PullPolicy>>,
  snap: &Snapshot,
  server: &str,
) -> Option<PullPolicy> {
  cache
    .entry(server.to_string())
    .or_insert_with(|| snap.committed_pull_policy(server).ok())
    .clone()
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
  state: &AppState,
  snap: &Snapshot,
  current: &World,
  desired: &World,
  net: &Net,
  status: &BTreeMap<String, Option<BTreeMap<String, ProjectState>>>,
  steps: &[StepPlan],
  items: &[PlanItem],
  observations: &[ObservedImage],
  skip_remote_images: bool,
  timeout: Duration,
) -> PreflightOutcome {
  let mut pull_cache: BTreeMap<String, Option<PullPolicy>> =
    BTreeMap::new();
  // 零变化计划不发任何外部请求；若 pins::resolve 已有异常记录，仅在内存归类。
  if items.is_empty() && steps.is_empty() {
    if observations.is_empty() {
      return PreflightOutcome::default();
    }
    let mut findings = Vec::new();
    for obs in observations {
      let policy =
        pull_policy_for(&mut pull_cache, snap, &obs.server);
      if let Some(finding) = classify_image_observation(
        &format!("service/{}", obs.service),
        &format!("服务 {}", obs.service),
        &obs.server,
        &obs.image,
        &obs.outcome,
        None,
        server_target_platform(snap, &obs.server).as_deref(),
        policy.as_ref(),
      ) {
        findings.push(finding);
      }
    }
    finalize_findings(&mut findings, &snap.log_values);
    return PreflightOutcome {
      findings,
      timed_out: false,
    };
  }

  let mut outcome = PreflightOutcome::default();
  let mut obs_by_key: BTreeMap<
    (String, String, String),
    &ObservedImage,
  > = BTreeMap::new();
  for obs in observations {
    obs_by_key.insert(
      (obs.service.clone(), obs.server.clone(), obs.image.clone()),
      obs,
    );
  }

  let mut ensure_dirs: BTreeSet<(String, String)> = BTreeSet::new();
  let mut local_images: BTreeMap<String, BTreeSet<String>> =
    BTreeMap::new();
  let mut service_ups = BTreeSet::new();
  let mut service_starts = BTreeSet::new();
  let mut gateway_syncs = BTreeSet::new();
  let mut released_projects: BTreeMap<String, BTreeSet<String>> =
    BTreeMap::new();
  let mut released_project_ports: BTreeMap<String, ProjectPortSet> =
    BTreeMap::new();
  let mut released_containers: BTreeMap<String, BTreeSet<String>> =
    BTreeMap::new();
  let mut released_unlabeled: BTreeMap<
    String,
    BTreeSet<(String, u16)>,
  > = BTreeMap::new();
  let mut server_plans: BTreeMap<String, ServerPlan> =
    BTreeMap::new();
  let current_net = snap.net(current);

  for step in steps {
    match &step.step {
      Step::EnsureDirs { server, dirs, .. } => {
        let plan = plan_for(&mut server_plans, server);
        for dir in dirs {
          ensure_dirs.insert((
            server.clone(),
            dir.trim_end_matches('/').to_string(),
          ));
          plan.mounts.push(PreflightMountPath {
            address: format!("server/{server}"),
            path: dir.clone(),
            kind: PreflightMountKind::ManagedDir,
            must_exist: false,
          });
        }
      }
      Step::ServiceUp {
        service, images, ..
      } => {
        service_ups.insert(service.clone());
        if !images.local.is_empty() {
          local_images
            .entry(service.clone())
            .or_default()
            .extend(images.local.keys().cloned());
        }
        if let Some(row) = desired.services.get(service) {
          if !row.spec.stopped {
            plan_for(&mut server_plans, &row.spec.server)
              .check_disk = true;
          }
          if let Some(old) = current.services.get(service) {
            let (old_binds, old_host_net) = service_expected_binds(
              service,
              old,
              current,
              &current_net,
            );
            let new_ports: BTreeSet<(String, u16)> =
              if row.spec.server == old.spec.server {
                service_expected_binds(service, row, desired, net)
                  .0
                  .into_iter()
                  .map(|b| (b.proto, b.port))
                  .collect()
              } else {
                BTreeSet::new()
              };
            for bind in old_binds {
              let key = (bind.proto, bind.port);
              if !new_ports.contains(&key) {
                released_project_ports
                  .entry(old.spec.server.clone())
                  .or_default()
                  .insert((service.clone(), key.0.clone(), key.1));
                if let Some(proj) =
                  old.import.as_ref().and_then(|i| i.project.as_ref())
                {
                  released_project_ports
                    .entry(old.spec.server.clone())
                    .or_default()
                    .insert((proj.clone(), key.0.clone(), key.1));
                }
                if old_host_net {
                  released_unlabeled
                    .entry(old.spec.server.clone())
                    .or_default()
                    .insert(key);
                }
              }
            }
          }
        }
      }
      Step::ServiceStart { service, .. } => {
        service_starts.insert(service.clone());
      }
      Step::ServiceDown {
        server, service, ..
      } => {
        released_projects
          .entry(server.clone())
          .or_default()
          .insert(service.clone());
        if let Some(row) = current.services.get(service) {
          if let Some(import) = &row.import {
            if let Some(proj) = &import.project {
              released_projects
                .entry(server.clone())
                .or_default()
                .insert(proj.clone());
            }
            released_containers
              .entry(server.clone())
              .or_default()
              .extend(import.containers.iter().cloned());
          }
          released_unlabeled
            .entry(server.clone())
            .or_default()
            .extend(service_host_net_ports(
              service,
              row,
              current,
              &current_net,
            ));
        }
      }
      Step::RenameService { job } => {
        released_projects
          .entry(job.server.clone())
          .or_default()
          .insert(job.source.clone());
        if let Some(row) = current.services.get(&job.source) {
          released_unlabeled
            .entry(job.server.clone())
            .or_default()
            .extend(service_host_net_ports(
              &job.source,
              row,
              current,
              &current_net,
            ));
        }
      }
      Step::GatewayDown {
        server, gateway, ..
      } => {
        released_projects
          .entry(server.clone())
          .or_default()
          .insert(gateway_project(gateway));
        if let Some(old) = current.gateways.get(gateway)
          && old.spec.kind == GatewayKind::Caddy
        {
          released_unlabeled
            .entry(server.clone())
            .or_default()
            .extend(
              caddy_expected_ports(&old.spec)
                .into_iter()
                .map(|p| (p.proto, p.port)),
            );
        }
      }
      Step::GatewaySync { gateway, .. } => {
        gateway_syncs.insert(gateway.clone());
        if let Some(gw) = desired.gateways.get(gateway) {
          let old = current.gateways.get(gateway);
          let needs_disk = old.is_none_or(|prev| {
            prev.spec.image != gw.spec.image
              || prev.spec.kind != gw.spec.kind
              || prev.spec.server != gw.spec.server
          });
          if needs_disk {
            plan_for(&mut server_plans, &gw.spec.server).check_disk =
              true;
          }
          if let Some(prev) = old
            && prev.spec.kind == GatewayKind::Caddy
          {
            let new_ports: BTreeSet<(String, u16)> = if gw.spec.kind
              == GatewayKind::Caddy
              && gw.spec.server == prev.spec.server
            {
              caddy_expected_ports(&gw.spec)
                .into_iter()
                .map(|p| (p.proto, p.port))
                .collect()
            } else {
              BTreeSet::new()
            };
            for bind in caddy_expected_ports(&prev.spec) {
              let key = (bind.proto, bind.port);
              if !new_ports.contains(&key) {
                released_project_ports
                  .entry(prev.spec.server.clone())
                  .or_default()
                  .insert((
                    gateway_project(gateway),
                    key.0.clone(),
                    key.1,
                  ));
                released_unlabeled
                  .entry(prev.spec.server.clone())
                  .or_default()
                  .insert(key);
              }
            }
          }
        }
      }
      Step::VolumeSync {
        service, from, to, ..
      } => {
        plan_for(&mut server_plans, to).check_disk = true;
        if from != to {
          released_projects
            .entry(from.clone())
            .or_default()
            .insert(service.clone());
          if let Some(row) = current.services.get(service) {
            released_unlabeled
              .entry(from.clone())
              .or_default()
              .extend(service_host_net_ports(
                service,
                row,
                current,
                &current_net,
              ));
          }
        }
      }
      Step::AdoptData { server, .. }
      | Step::LinkUp { server, .. }
      | Step::TailscaleUp { server, .. } => {
        plan_for(&mut server_plans, server).check_disk = true;
      }
      Step::CloneData { job } => {
        plan_for(&mut server_plans, &job.target_server).check_disk =
          true;
      }
      _ => {}
    }
  }

  let mut consumed_obs: BTreeSet<(String, String, String)> =
    BTreeSet::new();

  for name in &service_ups {
    let Some(row) = desired.services.get(name) else {
      continue;
    };
    let server = &row.spec.server;
    let address = format!("service/{name}");
    let label = format!("服务 {name}");
    let old = current.services.get(name);
    let compose_platforms = compose_image_platforms(&row.spec.source);
    let svc_locals = local_images.get(name);

    if row.import.is_none()
      && row.spec.pull_policy != Some(ImagePullMode::Never)
    {
      let mut imgs = crate::pins::images(&row.spec.source);
      imgs.extend(crate::pins::digest_images(
        &row.spec.source,
        server_arch(snap, server),
      ));
      imgs.sort_unstable();
      imgs.dedup();
      let image_changed = old.is_none_or(|prev| {
        prev.spec.source != row.spec.source
          || prev.spec.server != row.spec.server
      }) || !snap.deployed.contains_key(name);
      let policy = pull_policy_for(&mut pull_cache, snap, server);
      for img in imgs {
        let key = (name.clone(), server.clone(), img.clone());
        // Step::ServiceUp.images.local 已命中（含 if_missing 本机已有）不查远端。
        if svc_locals.is_some_and(|set| set.contains(&img)) {
          consumed_obs.insert(key);
          continue;
        }
        let explicit_platform = compose_platforms.get(&img).cloned();
        if let Some(obs) = obs_by_key.get(&key) {
          consumed_obs.insert(key);
          if let Some(finding) = classify_image_observation(
            &address,
            &label,
            server,
            &img,
            &obs.outcome,
            explicit_platform.as_deref(),
            server_target_platform(snap, server).as_deref(),
            policy.as_ref(),
          ) {
            outcome.findings.push(finding);
          }
        } else if image_changed && !skip_remote_images {
          let reference = row.pins.get(&img).map_or_else(
            || img.clone(),
            |digest| pinned_ref(&img, digest),
          );
          plan_for(&mut server_plans, server).extra_images.push(
            ImageTarget {
              address: address.clone(),
              label: label.clone(),
              image: img,
              reference,
              explicit_platform,
            },
          );
        }
      }
    }

    if !row.spec.stopped
      && let Some(target) =
        service_port_target(name, row, desired, net, status)
    {
      plan_for(&mut server_plans, server).ports.push(target);
    }
    collect_service_mounts(
      name,
      row,
      &address,
      &mut plan_for(&mut server_plans, server).mounts,
    );
    if let Source::Compose {
      content: Some(raw_yaml),
      ..
    } = &row.spec.source
      && !row.spec.compose_env
      && let Ok(template) =
        snapshot::service_template(desired, net, name)
    {
      if let Some(reason) = compose_skip_reason(raw_yaml, &template) {
        outcome.findings.push(PreflightFinding {
          address: address.clone(),
          server: Some(server.clone()),
          check: PreflightCheck::Compose,
          level: PreflightLevel::Unchecked,
          message: format!(
            "{reason}，计划阶段未执行 docker compose config 校验"
          ),
          hint: None,
        });
      } else {
        let compose =
          crate::render::mark_compose_refs(&template, |_| {
            "wharf_preflight_placeholder".to_string()
          });
        plan_for(&mut server_plans, server).compose.push(
          PreflightComposeCheck {
            address: address.clone(),
            project: name.clone(),
            compose,
          },
        );
      }
    }
  }

  for name in service_starts.difference(&service_ups) {
    let Some(row) = desired.services.get(name) else {
      continue;
    };
    let server = &row.spec.server;
    let address = format!("service/{name}");
    if !row.spec.stopped
      && let Some(target) =
        service_port_target(name, row, desired, net, status)
    {
      plan_for(&mut server_plans, server).ports.push(target);
    }
    collect_service_mounts(
      name,
      row,
      &address,
      &mut plan_for(&mut server_plans, server).mounts,
    );
  }

  for gateway in &gateway_syncs {
    let Some(gw) = desired.gateways.get(gateway) else {
      continue;
    };
    let server = &gw.spec.server;
    let address = format!("gateway/{gateway}");
    let label = format!("网关 {gateway}");
    let old = current.gateways.get(gateway);
    if !skip_remote_images
      && old.is_none_or(|prev| {
        prev.spec.image != gw.spec.image
          || prev.spec.kind != gw.spec.kind
          || prev.spec.server != gw.spec.server
      })
    {
      let image = crate::render::gateway_image(&gw.spec);
      plan_for(&mut server_plans, server).extra_images.push(
        ImageTarget {
          address: address.clone(),
          label,
          image: image.clone(),
          reference: image,
          explicit_platform: None,
        },
      );
    }
    if let Some(target) =
      gateway_port_target(gateway, gw, old, status)
    {
      plan_for(&mut server_plans, server).ports.push(target);
    }
  }

  // 把同一计划内会释放的项目/容器/端口并入同机端口豁免列表，防止同计划删除/改端口/迁走/改名交接误报。
  for (server, plan) in &mut server_plans {
    let rel_proj = released_projects.get(server);
    let rel_proj_ports = released_project_ports.get(server);
    let rel_cont = released_containers.get(server);
    let rel_unlab = released_unlabeled.get(server);
    for target in &mut plan.ports {
      if let Some(projs) = rel_proj {
        target.allow_projects.extend(projs.iter().cloned());
      }
      if let Some(proj_ports) = rel_proj_ports {
        target
          .allow_project_ports
          .extend(proj_ports.iter().cloned());
      }
      if let Some(conts) = rel_cont {
        target.allow_containers.extend(conts.iter().cloned());
      }
      if let Some(ports) = rel_unlab {
        target.ignore_unlabeled.extend(ports.iter().cloned());
      }
    }
    dedup_mounts(&mut plan.mounts);
  }

  for obs in observations {
    let key =
      (obs.service.clone(), obs.server.clone(), obs.image.clone());
    if consumed_obs.contains(&key) {
      continue;
    }
    if local_images
      .get(&obs.service)
      .is_some_and(|set| set.contains(&obs.image))
    {
      continue;
    }
    let policy = pull_policy_for(&mut pull_cache, snap, &obs.server);
    if let Some(finding) = classify_image_observation(
      &format!("service/{}", obs.service),
      &format!("服务 {}", obs.service),
      &obs.server,
      &obs.image,
      &obs.outcome,
      None,
      server_target_platform(snap, &obs.server).as_deref(),
      policy.as_ref(),
    ) {
      outcome.findings.push(finding);
    }
  }

  let (tasks, task_meta) = collect_probe_tasks(
    state,
    snap,
    &server_plans,
    &mut outcome.findings,
  );
  if !tasks.is_empty() {
    execute_probe_tasks(
      state,
      snap,
      &server_plans,
      &ensure_dirs,
      tasks,
      task_meta,
      timeout,
      &mut outcome,
    )
    .await;
  }

  finalize_findings(&mut outcome.findings, &snap.log_values);
  outcome
}

fn finalize_findings(
  findings: &mut Vec<PreflightFinding>,
  log_values: &[String],
) {
  for finding in findings.iter_mut() {
    finding.message =
      wharf_api_types::mask_values(&finding.message, log_values);
    if let Some(hint) = &mut finding.hint {
      *hint = wharf_api_types::mask_values(hint, log_values);
    }
  }
  findings.sort_by(|a, b| {
    a.level
      .cmp(&b.level)
      .then_with(|| a.address.cmp(&b.address))
      .then_with(|| a.check.cmp(&b.check))
      .then_with(|| a.message.cmp(&b.message))
  });
  findings.dedup();
}

pub(crate) fn block_apply_error(plan: &Plan) -> ApiError {
  let blockers: Vec<&PreflightFinding> = plan
    .preflight
    .iter()
    .filter(|item| item.level == PreflightLevel::WillFail)
    .collect();
  let summary = blockers
    .iter()
    .take(3)
    .map(|item| item.message.as_str())
    .collect::<Vec<_>>()
    .join("；");
  let more = if blockers.len() > 3 {
    format!(" 等 {} 项", blockers.len())
  } else {
    String::new()
  };
  let message = if summary.is_empty() {
    "计划空跑校验发现确定会失败的问题，已阻止执行".to_string()
  } else {
    format!(
      "计划空跑校验发现确定会失败的问题，已阻止执行：{summary}{more}"
    )
  };
  ApiError::new(ErrorCode::Conflict, message)
    .with_hint("修正上述问题后重新生成计划再执行")
    .suggest("wharf plan")
    .with_details(json!({
      "plan_id": plan.plan_id,
      "preflight": blockers,
    }))
}

pub(crate) fn block_apply_error_for(
  plan: &Plan,
  allowed_services: Option<&BTreeSet<String>>,
  visible_servers: Option<&BTreeSet<String>>,
) -> ApiError {
  if allowed_services.is_none() {
    return block_apply_error(plan);
  }
  let mut scoped = plan.clone();
  project_scoped(&mut scoped, allowed_services, visible_servers);
  block_apply_error(&scoped)
}

/// 计算受限令牌可见的服务器集合（范围内服务当前或计划目标所在机器）。
pub(crate) fn visible_servers_for_scope(
  world: &World,
  plan: &Plan,
  allowed: &BTreeSet<String>,
) -> BTreeSet<String> {
  let mut servers = BTreeSet::new();
  for name in allowed {
    if let Some(row) = world.services.get(name) {
      servers.insert(row.spec.server.clone());
    }
  }
  extend_visible_servers_from_plan(&mut servers, plan, allowed);
  servers
}

pub(crate) fn extend_visible_servers_from_plan(
  servers: &mut BTreeSet<String>,
  plan: &Plan,
  allowed: &BTreeSet<String>,
) {
  for item in &plan.items {
    let Some(svc) = item.address.strip_prefix("service/") else {
      continue;
    };
    if !allowed.contains(svc) {
      continue;
    }
    for side in [&item.before, &item.after] {
      if let Some(s) = side
        .as_ref()
        .and_then(|v| v.get("server"))
        .and_then(|v| v.as_str())
      {
        servers.insert(s.to_string());
      }
    }
  }
}

pub(crate) fn project_scoped(
  plan: &mut Plan,
  allowed_services: Option<&BTreeSet<String>>,
  visible_servers: Option<&BTreeSet<String>>,
) {
  let Some(allowed) = allowed_services else {
    return;
  };
  let item_addresses: BTreeSet<&str> = plan
    .items
    .iter()
    .map(|item| item.address.as_str())
    .collect();
  plan.preflight.retain(|finding| {
    if let Some(svc) = finding.address.strip_prefix("service/") {
      return allowed.contains(svc);
    }
    if let Some(srv) = finding.address.strip_prefix("server/") {
      return visible_servers.is_some_and(|set| set.contains(srv));
    }
    item_addresses.contains(finding.address.as_str())
  });
  for finding in &mut plan.preflight {
    if finding.check == PreflightCheck::Port {
      finding.message =
        redact_port_message(&finding.message, allowed);
    }
  }
}
