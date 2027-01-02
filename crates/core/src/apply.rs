//! 执行计划。
//!
//! 语义（教训：Komodo 的执行接口返回"进行中"的 Update，容易被当成结果）：
//! - `POST /api/apply` 先在一个事务里检查版本、写入配置，然后立刻返回 `run_id`；
//! - 现实层的步骤在后台按顺序执行，`GET /api/runs/{id}` 查看进度和结果；
//! - 某一步失败就停止，后面的步骤标为 skipped。配置已经写入，
//!   再 `wharf plan` 可以看到剩下的差异；
//! - 每一步都有超时，可以随时 `wharf run cancel`。

use std::{
  collections::{BTreeSet, HashMap},
  sync::{Arc, Mutex},
  time::Duration,
};

use chrono::Utc;
use rusqlite::{OptionalExtension, params};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, GatewayApply, InitRun, ProjectUp, ProjectUpResult,
    Retire, Retired, TRIAL_PROJECT_PREFIX,
  },
  plan::{
    ApplyRequest, ApplyResponse, Layer, Plan, PlanStatus, Run,
    RunStatus, RunStep, StepStatus,
  },
  spec::{GatewayKind, RouteDnsMode, ServiceSpec, Source},
  view::{LastOp, OpStatus, Perm},
};
use wharf_providers::{Owner, RemoteRecord};

use crate::dns_records::WriteGuard;
use crate::plan_baseline::{self, BaselineScope};

use crate::{
  db::{self, OwnedRecord, Write, json_err, now_ms, sql_err},
  hub::ProgressFn,
  locks::{LockSpec, OpLockGuard},
  planner::{RemoteRef, Step, StepPlan},
  render, snapshot,
  state::AppState,
  world::gateway_project,
};

/// 停止后最多补一次 docker stop，并复查现场。
const STOP_START_TIMEOUT: Duration = Duration::from_secs(330);
const PROJECT_DOWN_TIMEOUT: Duration = Duration::from_secs(210);
const SERVICE_UP_TIMEOUT: Duration = Duration::from_secs(70 * 60);
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const SHORT_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// 每个步骤最多保留的日志行数。
const MAX_LOG_LINES: usize = 400;

mod confirm;
mod data_steps;
mod deployment;
mod dispatch;
mod dns;
mod edge_steps;
mod execution;
pub(crate) mod gateway;
mod gateway_steps;
mod host_steps;
mod link_steps;
#[path = "apply/parallel.rs"]
mod parallel;
mod preflight;
mod project;
mod recovery;
#[path = "apply/retry.rs"]
mod retry;
#[path = "apply/run_scope.rs"]
mod run_scope;
mod service;
mod service_ops;
mod start;
mod task;
mod writes;

use deployment::{Deployed, has_deployment, record_deployment};
#[cfg(test)]
pub(crate) use dispatch::run_step;
use dispatch::run_step_with_dns;
use dns::check_dns_gateway;
pub(crate) use dns::resolve_dns_tunnel;
#[cfg(test)]
use dns::{add_owned, upsert_dns};
pub(crate) use execution::append_step_log;
use execution::{emit_deploy_event, execute};
#[cfg(test)]
use gateway_steps::gateway_down;
pub(crate) use preflight::{
  check_expect, require_fresh, require_login_account,
};
use preflight::{check_service_action_agents, check_step_instance};
#[cfg(test)]
use project::service_restart;
pub(crate) use project::{
  call_with_stop_timeout, project_stop_start_on,
};
use project::{
  ensure_running, project_down, project_grace, project_stop_start,
  service_server,
};
use recovery::clear_cloud;
pub use recovery::{recover, recover_cloud};
pub(crate) use retry::record_changes as record_retry_changes;
pub use retry::retry_run;
pub use run_scope::{
  PlanDetail, list_plans, list_runs, load_plan_for, load_run,
  load_run_for,
};
use run_scope::{StoredRun, persist};
pub(crate) use service::{
  can_rollback_service, safe_rollback_warning,
};
use service::{
  check_host_groups, deploy_agent_reconnected, has_external_volumes,
};
#[cfg(test)]
use service::{restore, service_progress, should_trial};
#[cfg(test)]
use service_ops::service_down;
use service_ops::service_limits_update;
pub(crate) use start::start_with_actor;
pub use task::start_task_by;
use task::{
  insert_task_run, pending_run_step, silence_steps, spawn_run,
};
pub(crate) use task::{
  lock_task, run_batch_sync, run_cleanup_archive, spawn_task,
  start_task_locked,
};
pub(crate) use writes::{apply_writes, apply_writes_with_key};

struct StepContext<'a> {
  state: &'a AppState,
  run_id: &'a str,
  snap: &'a snapshot::Snapshot,
  net: &'a render::Net,
  cancel: &'a CancellationToken,
}

struct ActiveRun {
  deploy_connections: HashMap<String, u64>,
  scope_services: Option<Vec<String>>,
  run: Arc<Mutex<Run>>,
  cancel: CancellationToken,
}

/// 进行中的执行记录。结束后只在数据库里。
#[derive(Default)]
pub struct Runs {
  active: Mutex<HashMap<String, ActiveRun>>,
}

impl Runs {
  pub(crate) fn is_active(&self, id: &str) -> bool {
    lock(&self.active).contains_key(id)
  }

  pub(crate) fn active_count(&self) -> usize {
    lock(&self.active).len()
  }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Runs {
  pub fn get(&self, id: &str) -> Option<Run> {
    lock(&self.active).get(id).map(|a| lock(&a.run).clone())
  }

  pub fn cancel(&self, id: &str) -> bool {
    match lock(&self.active).get(id) {
      Some(a) => {
        a.cancel.cancel();
        true
      }
      None => false,
    }
  }
}

#[derive(serde::Deserialize)]
struct StoredPlanBody {
  #[serde(default)]
  undo_of: Option<String>,
  #[serde(default)]
  force_remove: Option<crate::force_remove::Removal>,
  #[serde(default)]
  unpinned_image_blocker: bool,
  #[serde(flatten)]
  plan: Plan,
  #[serde(default)]
  base_instances: Option<std::collections::BTreeMap<String, String>>,
  #[serde(default)]
  baseline_scope: Option<BaselineScope>,
  // 旧计划没有引用清单，沿用生成时取所有账号的指纹。
  #[serde(default)]
  account_refs: Option<BTreeSet<String>>,
  #[serde(default)]
  route_effects: crate::token_scope::RouteEffects,
  #[serde(default)]
  dns_gateways: Option<std::collections::BTreeMap<String, String>>,
  #[serde(default)]
  host_requirements: Option<Vec<crate::host_access::HostRequirement>>,
  #[serde(default)]
  deployment_privilege_reviewed: bool,
}

struct StoredPlan {
  body: StoredPlanBody,
  steps: Vec<StepPlan>,
  writes: Vec<Write>,
}

impl StoredPlan {
  fn check_deployment_privilege(
    &self,
    steps: &[StepPlan],
    world: &crate::world::World,
  ) -> Result<(), ApiError> {
    if !self.body.deployment_privilege_reviewed
      && steps.iter().any(|entry| {
        let Step::ServiceUp { service, .. } = &entry.step else {
          return false;
        };
        let address = format!("service/{service}");
        self
          .body
          .plan
          .items
          .iter()
          .any(|item| item.address == address && item.needs_host())
          || self
            .body
            .host_requirements
            .iter()
            .flatten()
            .any(|req| req.address == address)
          || world.services.get(service).is_some_and(|row| {
            !crate::host_access::expanded_service_privilege(
              service, None, &row.spec,
            )
            .is_empty()
          })
      })
    {
      return Err(
        ApiError::new(
          ErrorCode::PlanStale,
          "旧计划的宿主机配置需要重新 plan",
        )
        .suggest("wharf plan"),
      );
    }
    Ok(())
  }
}

pub async fn load_plan(
  state: &AppState,
  id: &str,
) -> Result<Plan, ApiError> {
  Ok(stored_plan(state, id).await?.body.plan)
}

async fn stored_plan(
  state: &AppState,
  id: &str,
) -> Result<StoredPlan, ApiError> {
  let id = id.to_string();
  let row: Option<(String, String, String, String)> = state
    .db
    .call({
      let id = id.clone();
      move |c| {
        c.query_row(
          "SELECT status, body, steps, writes FROM plans WHERE id = ?1",
          params![id],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(sql_err)
      }
    })
    .await?;
  let (status, body, steps, writes) = row.ok_or_else(|| {
    ApiError::not_found(format!("计划 {id} 不存在"))
      .with_hint("计划保留 7 天，过期后需要重新 plan")
      .suggest("wharf plan")
  })?;
  let mut body: StoredPlanBody =
    serde_json::from_str(&body).map_err(json_err)?;
  body.plan.status =
    persisted_plan_status(&status, &body.plan, Utc::now());
  Ok(StoredPlan {
    body,
    steps: serde_json::from_str(&steps).map_err(json_err)?,
    writes: serde_json::from_str(&writes).map_err(json_err)?,
  })
}

fn persisted_plan_status(
  status: &str,
  plan: &Plan,
  now: chrono::DateTime<Utc>,
) -> PlanStatus {
  if status == "applied" {
    PlanStatus::Applied
  } else if plan.expires_at <= now {
    PlanStatus::Expired
  } else {
    PlanStatus::Pending
  }
}

pub(crate) fn format_actor(auth: &crate::auth::Auth) -> String {
  if auth.human {
    format!("网页 ({})", auth.name)
  } else {
    format!("令牌 {}", auth.name)
  }
}

pub async fn start(
  state: Arc<AppState>,
  req: ApplyRequest,
  perms: &std::collections::BTreeSet<Perm>,
  caller: Option<(&crate::auth::Auth, String)>,
) -> Result<ApplyResponse, ApiError> {
  start_with_actor(state, req, perms, caller, "系统").await
}

/// 不来自计划的执行同样占用 apply 锁。
#[allow(dead_code)]
pub async fn start_task(
  state: Arc<AppState>,
  title: String,
  step: Step,
) -> Result<ApplyResponse, ApiError> {
  start_task_by(state, title, step, Some("系统".into())).await
}

pub(crate) async fn cancellable<T>(
  cancel: &CancellationToken,
  fut: impl std::future::Future<Output = Result<T, ApiError>>,
) -> Result<T, ApiError> {
  tokio::select! {
    r = fut => r,
    _ = cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
  }
}

#[cfg(test)]
mod tests;
