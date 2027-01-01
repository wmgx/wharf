//! 计划阶段空跑只读校验：补齐镜像标签/架构、宿主机端口占用、磁盘安全线、
//! 目标目录/外部挂载、Compose 语法五类检查，结果分为会失败、可能失败、未检查。

use std::{
  collections::{BTreeMap, BTreeSet},
  time::Duration,
};

use serde_json::json;
use tokio::time::Instant;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    PreflightComposeCheck, PreflightMountKind, PreflightMountPath,
    ProjectState,
  },
  plan::{Plan, PlanItem, PreflightFinding, PreflightLevel},
  spec::{ImagePullMode, Source},
};

use crate::{
  pins::ObservedImage,
  planner::{Step, StepPlan},
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
  world::World,
};

mod eval;
mod runner;
mod targets;
#[cfg(test)]
mod tests;

use eval::classify_image_observation;
use runner::{ServerPlan, collect_probe_tasks, execute_probe_tasks};
use targets::{
  ImageTarget, collect_service_mounts, compose_image_platforms,
  dedup_mounts, gateway_port_target, pinned_ref, server_arch,
  server_target_platform, service_port_target,
};

/// 计划空跑校验默认总超时。
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// 计划空跑校验并发上限（同时发往各服务器/仓库的探测任务数）。
pub(crate) const MAX_CONCURRENCY: usize = 4;

#[derive(Debug, Default)]
pub(crate) struct PreflightOutcome {
  pub findings: Vec<PreflightFinding>,
  pub timed_out: bool,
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
  pins_timed_out: bool,
  deadline: Instant,
) -> PreflightOutcome {
  // 零变化计划不发任何外部请求；若 pins::resolve 已有异常记录，仅在内存归类。
  if items.is_empty() && steps.is_empty() {
    if observations.is_empty() {
      return PreflightOutcome::default();
    }
    let mut findings = Vec::new();
    for obs in observations {
      if let Some(finding) = classify_image_observation(
        &format!("service/{}", obs.service),
        &format!("服务 {}", obs.service),
        &obs.server,
        &obs.image,
        &obs.outcome,
        None,
        server_target_platform(snap, &obs.server).as_deref(),
      ) {
        findings.push(finding);
      }
    }
    finalize_findings(&mut findings, &snap.log_values);
    return PreflightOutcome {
      findings,
      timed_out: pins_timed_out,
    };
  }

  let mut outcome = PreflightOutcome {
    findings: Vec::new(),
    timed_out: pins_timed_out,
  };
  let core_server = crate::core_node::server_of(snap);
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
  let mut service_ups = BTreeSet::new();
  let mut service_starts = BTreeSet::new();
  let mut gateway_syncs = BTreeSet::new();
  let mut server_plans: BTreeMap<String, ServerPlan> =
    BTreeMap::new();

  for step in steps {
    match &step.step {
      Step::EnsureDirs { server, dirs, .. } => {
        let plan = plan_for(&mut server_plans, server);
        plan.check_disk = true;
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
      Step::ServiceUp { service, .. } => {
        service_ups.insert(service.clone());
        if let Some(row) = desired.services.get(service) {
          plan_for(&mut server_plans, &row.spec.server).check_disk =
            true;
        }
      }
      Step::ServiceStart { service, .. } => {
        service_starts.insert(service.clone());
        if let Some(row) = desired.services.get(service) {
          plan_for(&mut server_plans, &row.spec.server).check_disk =
            true;
        }
      }
      Step::GatewaySync { gateway, .. } => {
        gateway_syncs.insert(gateway.clone());
        if let Some(gw) = desired.gateways.get(gateway) {
          plan_for(&mut server_plans, &gw.spec.server).check_disk =
            true;
        }
      }
      Step::VolumeSync { to, .. }
      | Step::LinkUp { server: to, .. }
      | Step::TailscaleUp { server: to, .. } => {
        plan_for(&mut server_plans, to).check_disk = true;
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
      for img in imgs {
        let key = (name.clone(), server.clone(), img.clone());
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
          ) {
            outcome.findings.push(finding);
          }
        } else if image_changed {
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
    if matches!(
      row.spec.source,
      Source::Compose {
        content: Some(_),
        ..
      }
    ) && !row.spec.compose_env
      && let Ok(template) =
        snapshot::service_template(desired, net, name)
    {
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
    if old.is_none_or(|prev| {
      prev.spec.image != gw.spec.image
        || prev.spec.kind != gw.spec.kind
        || prev.spec.server != gw.spec.server
    }) {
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

  for obs in observations {
    let key =
      (obs.service.clone(), obs.server.clone(), obs.image.clone());
    if consumed_obs.contains(&key) {
      continue;
    }
    if let Some(finding) = classify_image_observation(
      &format!("service/{}", obs.service),
      &format!("服务 {}", obs.service),
      &obs.server,
      &obs.image,
      &obs.outcome,
      None,
      server_target_platform(snap, &obs.server).as_deref(),
    ) {
      outcome.findings.push(finding);
    }
  }

  for plan in server_plans.values_mut() {
    dedup_mounts(&mut plan.mounts);
  }

  let (tasks, task_meta) = collect_probe_tasks(
    state,
    snap,
    core_server.as_deref(),
    &server_plans,
    &mut outcome.findings,
  );
  if !tasks.is_empty() {
    execute_probe_tasks(
      state,
      snap,
      core_server.as_deref(),
      &server_plans,
      &ensure_dirs,
      tasks,
      task_meta,
      deadline,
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
  ApiError::new(
    ErrorCode::Conflict,
    format!(
      "计划空跑校验发现确定会失败的问题，已阻止执行：{summary}{more}"
    ),
  )
  .with_hint("修正上述问题后重新生成计划再执行")
  .suggest("wharf plan")
  .with_details(json!({
    "plan_id": plan.plan_id,
    "preflight": blockers,
  }))
}

pub(crate) fn project_scoped(
  plan: &mut Plan,
  allowed_services: Option<&BTreeSet<String>>,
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
    finding.address.starts_with("server/")
      || item_addresses.contains(finding.address.as_str())
  });
}

fn plan_for<'a>(
  plans: &'a mut BTreeMap<String, ServerPlan>,
  server: &str,
) -> &'a mut ServerPlan {
  plans
    .entry(server.to_string())
    .or_insert_with(|| ServerPlan {
      check_disk: false,
      ports: Vec::new(),
      mounts: Vec::new(),
      compose: Vec::new(),
      extra_images: Vec::new(),
    })
}
