//! 计划空跑校验的并发探测调度：按服务器能力分流、受并发上限与总超时约束，
//! 超时后取消未完成请求并返回已完成部分。

use std::collections::{BTreeMap, BTreeSet};

use futures_util::StreamExt;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, PlanPreflightJob, PlanPreflightResult,
    PreflightComposeCheck, PreflightMountPath, PullPolicy,
    ResolveImages, ResolvedImage,
  },
  plan::{PreflightCheck, PreflightFinding, PreflightLevel},
};

use crate::{
  pins::ImageObservation, snapshot::Snapshot, state::AppState,
};

use super::{
  MAX_CONCURRENCY, PreflightOutcome,
  eval::{
    classify_image_observation, evaluate_compose, evaluate_disk,
    evaluate_mounts, evaluate_ports,
  },
  targets::{ImageTarget, PortTarget, server_target_platform},
};

pub(super) struct ServerPlan {
  pub check_disk: bool,
  pub ports: Vec<PortTarget>,
  pub mounts: Vec<PreflightMountPath>,
  pub compose: Vec<PreflightComposeCheck>,
  pub extra_images: Vec<ImageTarget>,
}

impl ServerPlan {
  pub fn needs_agent_preflight(&self) -> bool {
    self.check_disk
      || !self.ports.is_empty()
      || !self.mounts.is_empty()
      || !self.compose.is_empty()
  }
}

pub(super) enum ProbeTask {
  Agent {
    server: String,
    job: PlanPreflightJob,
  },
  Images {
    server: String,
    targets: Vec<ImageTarget>,
    pull: PullPolicy,
  },
}

enum ProbeDone {
  Agent {
    server: String,
    result: Result<PlanPreflightResult, ApiError>,
  },
  Images {
    server: String,
    targets: Vec<ImageTarget>,
    result: Result<Vec<ResolvedImage>, ApiError>,
  },
}

pub(super) enum ProbeMeta {
  Agent(String),
  Images(String, Vec<ImageTarget>),
}

type ProbeTasks = Vec<(usize, ProbeTask)>;
type ProbeMetas = Vec<(usize, ProbeMeta)>;

pub(super) fn collect_probe_tasks(
  state: &AppState,
  snap: &Snapshot,
  core_server: Option<&str>,
  server_plans: &BTreeMap<String, ServerPlan>,
  findings: &mut Vec<PreflightFinding>,
) -> (ProbeTasks, ProbeMetas) {
  let mut tasks = Vec::new();
  let mut meta = Vec::new();

  for (server, plan) in server_plans {
    let is_core = core_server == Some(server.as_str());
    let cached = snap.agent(server).and_then(|a| a.report.as_ref());
    let online = state.hub.is_online(server);
    let supported =
      online && state.hub.supports_plan_preflight(server);

    if !online {
      if plan.check_disk {
        findings.extend(evaluate_disk(
          server,
          is_core,
          cached.and_then(|r| r.disk),
          cached.and_then(|r| r.docker_disk),
          "离线且尚未上报磁盘容量",
        ));
      }
      push_unavailable_findings(
        findings,
        server,
        plan,
        "当前离线",
        None,
      );
      continue;
    }

    if !supported {
      if plan.check_disk {
        findings.extend(evaluate_disk(
          server,
          is_core,
          cached.and_then(|r| r.disk),
          cached.and_then(|r| r.docker_disk),
          "agent 版本旧且尚未上报磁盘容量",
        ));
      }
      push_unavailable_findings(
        findings,
        server,
        plan,
        "agent 版本旧",
        Some(format!(
          "运行 wharf server upgrade {server} 升级 agent 后启用完整空跑校验"
        )),
      );
      continue;
    }

    if plan.needs_agent_preflight() {
      let idx = tasks.len();
      let job = PlanPreflightJob {
        check_ports: !plan.ports.is_empty(),
        check_disk: plan.check_disk,
        mount_paths: plan.mounts.clone(),
        compose_checks: plan.compose.clone(),
      };
      meta.push((idx, ProbeMeta::Agent(server.clone())));
      tasks.push((
        idx,
        ProbeTask::Agent {
          server: server.clone(),
          job,
        },
      ));
    }

    if !plan.extra_images.is_empty() {
      match snap.committed_pull_policy(server) {
        Ok(pull) => {
          let idx = tasks.len();
          meta.push((
            idx,
            ProbeMeta::Images(
              server.clone(),
              plan.extra_images.clone(),
            ),
          ));
          tasks.push((
            idx,
            ProbeTask::Images {
              server: server.clone(),
              targets: plan.extra_images.clone(),
              pull,
            },
          ));
        }
        Err(err) => {
          for target in &plan.extra_images {
            findings.push(PreflightFinding {
              address: target.address.clone(),
              server: Some(server.clone()),
              check: PreflightCheck::Image,
              level: PreflightLevel::MayFail,
              message: format!(
                "{} 的镜像 {} 无法构造拉取策略：{}",
                target.label, target.image, err.message
              ),
              hint: err.hint.clone(),
            });
          }
        }
      }
    }
  }

  (tasks, meta)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_probe_tasks(
  state: &AppState,
  snap: &Snapshot,
  core_server: Option<&str>,
  server_plans: &BTreeMap<String, ServerPlan>,
  ensure_dirs: &BTreeSet<(String, String)>,
  tasks: ProbeTasks,
  task_meta: ProbeMetas,
  deadline: Instant,
  outcome: &mut PreflightOutcome,
) {
  let cancel = CancellationToken::new();
  let _cancel_guard = cancel.clone().drop_guard();
  let mut completed = Vec::with_capacity(tasks.len());
  let mut done = BTreeSet::new();
  let now = Instant::now();
  if now >= deadline {
    outcome.timed_out = true;
  } else {
    let remaining = deadline.saturating_duration_since(now);
    let mut stream = futures_util::stream::iter(tasks)
      .map(|(idx, task)| {
        let cancel = cancel.clone();
        async move {
          let result = match task {
            ProbeTask::Agent { server, job } => {
              let res = state
                .hub
                .call(
                  &server,
                  AgentOp::PlanPreflight(job),
                  remaining,
                  None,
                  &cancel,
                )
                .await;
              ProbeDone::Agent {
                server,
                result: res,
              }
            }
            ProbeTask::Images {
              server,
              targets,
              pull,
            } => {
              let images: Vec<String> = targets
                .iter()
                .map(|t| t.reference.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
              let res = state
                .hub
                .call(
                  &server,
                  AgentOp::ResolveImages(ResolveImages {
                    images,
                    pull,
                    tags: false,
                  }),
                  remaining,
                  None,
                  &cancel,
                )
                .await;
              ProbeDone::Images {
                server,
                targets,
                result: res,
              }
            }
          };
          (idx, result)
        }
      })
      .buffer_unordered(MAX_CONCURRENCY);

    loop {
      match tokio::time::timeout_at(deadline, stream.next()).await {
        Ok(Some((idx, res))) => {
          done.insert(idx);
          completed.push(res);
        }
        Ok(None) => break,
        Err(_) => {
          outcome.timed_out = true;
          cancel.cancel();
          break;
        }
      }
    }
  }

  for item in completed {
    apply_completed(
      item,
      snap,
      core_server,
      server_plans,
      ensure_dirs,
      outcome,
    );
  }

  for (idx, meta) in task_meta {
    if done.contains(&idx) {
      continue;
    }
    match meta {
      ProbeMeta::Agent(server) => {
        if let Some(plan) = server_plans.get(&server) {
          let is_core = core_server == Some(server.as_str());
          let cached =
            snap.agent(&server).and_then(|a| a.report.as_ref());
          if plan.check_disk {
            outcome.findings.extend(evaluate_disk(
              &server,
              is_core,
              cached.and_then(|r| r.disk),
              cached.and_then(|r| r.docker_disk),
              "空跑校验总超时未完成",
            ));
          }
          push_unavailable_findings(
            &mut outcome.findings,
            &server,
            plan,
            "空跑校验总超时未完成",
            None,
          );
        }
      }
      ProbeMeta::Images(server, targets) => {
        for target in targets {
          if let Some(finding) = classify_image_observation(
            &target.address,
            &target.label,
            &server,
            &target.image,
            &ImageObservation::TimedOut,
            target.explicit_platform.as_deref(),
            server_target_platform(snap, &server).as_deref(),
          ) {
            outcome.findings.push(finding);
          }
        }
      }
    }
  }
}

fn apply_completed(
  item: ProbeDone,
  snap: &Snapshot,
  core_server: Option<&str>,
  server_plans: &BTreeMap<String, ServerPlan>,
  ensure_dirs: &BTreeSet<(String, String)>,
  outcome: &mut PreflightOutcome,
) {
  match item {
    ProbeDone::Agent { server, result } => {
      let Some(plan) = server_plans.get(&server) else {
        return;
      };
      let is_core = core_server == Some(server.as_str());
      let cached =
        snap.agent(&server).and_then(|a| a.report.as_ref());
      match result {
        Ok(data) => {
          if plan.check_disk {
            let disk =
              data.disk.or_else(|| cached.and_then(|r| r.disk));
            let docker_disk = data
              .docker_disk
              .or_else(|| cached.and_then(|r| r.docker_disk));
            outcome.findings.extend(evaluate_disk(
              &server,
              is_core,
              disk,
              docker_disk,
              "无法读取磁盘容量",
            ));
          }
          outcome.findings.extend(evaluate_ports(
            &server,
            &plan.ports,
            data.listens.as_deref(),
            data.ports_error.as_deref(),
          ));
          outcome.findings.extend(evaluate_mounts(
            &server,
            &data.mounts,
            ensure_dirs,
          ));
          outcome
            .findings
            .extend(evaluate_compose(&server, &data.compose));
        }
        Err(err) => {
          if err.code == ErrorCode::Timeout {
            outcome.timed_out = true;
          }
          if plan.check_disk {
            outcome.findings.extend(evaluate_disk(
              &server,
              is_core,
              cached.and_then(|r| r.disk),
              cached.and_then(|r| r.docker_disk),
              "主机预检失败且无历史磁盘上报",
            ));
          }
          let reason = if err.code == ErrorCode::Timeout {
            "空跑校验超时".to_string()
          } else {
            format!("主机预检失败（{}）", err.message)
          };
          push_unavailable_findings(
            &mut outcome.findings,
            &server,
            plan,
            &reason,
            None,
          );
        }
      }
    }
    ProbeDone::Images {
      server,
      targets,
      result,
    } => {
      let fallback_platform = server_target_platform(snap, &server);
      match result {
        Ok(list) => {
          for target in targets {
            let obs = list
              .iter()
              .find(|r| r.image == target.reference)
              .cloned()
              .map_or(
                ImageObservation::Missing,
                ImageObservation::Resolved,
              );
            if let Some(finding) = classify_image_observation(
              &target.address,
              &target.label,
              &server,
              &target.image,
              &obs,
              target.explicit_platform.as_deref(),
              fallback_platform.as_deref(),
            ) {
              outcome.findings.push(finding);
            }
          }
        }
        Err(err) => {
          if err.code == ErrorCode::Timeout {
            outcome.timed_out = true;
          }
          let obs = ImageObservation::RpcError {
            code: err.code,
            message: err.message,
          };
          for target in targets {
            if let Some(finding) = classify_image_observation(
              &target.address,
              &target.label,
              &server,
              &target.image,
              &obs,
              target.explicit_platform.as_deref(),
              fallback_platform.as_deref(),
            ) {
              outcome.findings.push(finding);
            }
          }
        }
      }
    }
  }
}

fn push_unavailable_findings(
  out: &mut Vec<PreflightFinding>,
  server: &str,
  plan: &ServerPlan,
  reason: &str,
  hint: Option<String>,
) {
  for target in &plan.extra_images {
    out.push(PreflightFinding {
      address: target.address.clone(),
      server: Some(server.to_string()),
      check: PreflightCheck::Image,
      level: PreflightLevel::Unchecked,
      message: format!(
        "服务器 {server} {reason}，未检查{}的镜像 {}",
        target.label, target.image
      ),
      hint: hint.clone(),
    });
  }
  if !plan.ports.is_empty() {
    let mut addrs = BTreeSet::new();
    for target in &plan.ports {
      if addrs.insert(target.address.clone()) {
        out.push(PreflightFinding {
          address: target.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Port,
          level: PreflightLevel::Unchecked,
          message: format!(
            "服务器 {server} {reason}，未检查{}的宿主机端口占用",
            target.label
          ),
          hint: hint.clone(),
        });
      }
    }
  }
  if !plan.mounts.is_empty() {
    let mut addrs = BTreeSet::new();
    for mount in &plan.mounts {
      if addrs.insert(mount.address.clone()) {
        out.push(PreflightFinding {
          address: mount.address.clone(),
          server: Some(server.to_string()),
          check: PreflightCheck::Mount,
          level: PreflightLevel::Unchecked,
          message: format!(
            "服务器 {server} {reason}，未检查目标目录/外部挂载"
          ),
          hint: hint.clone(),
        });
      }
    }
  }
  for compose in &plan.compose {
    out.push(PreflightFinding {
      address: compose.address.clone(),
      server: Some(server.to_string()),
      check: PreflightCheck::Compose,
      level: PreflightLevel::Unchecked,
      message: format!(
        "服务器 {server} {reason}，未执行 docker compose config 语法校验"
      ),
      hint: hint.clone(),
    });
  }
}
