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
mod deployment;
mod dns;
mod execution;
pub(crate) mod gateway;
mod gateway_steps;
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
mod task;
mod writes;

use deployment::{Deployed, has_deployment, record_deployment};
#[cfg(test)]
use dns::add_owned;
pub(crate) use dns::resolve_dns_tunnel;
use dns::{
  check_dns_gateway, find_account, remove_owned, upsert_dns,
};
pub(crate) use execution::append_step_log;
use execution::{emit_deploy_event, execute};
use gateway_steps::gateway_down;
pub(crate) use preflight::{
  check_expect, require_fresh, require_login_account,
};
use preflight::{check_service_action_agents, check_step_instance};
pub(crate) use project::{
  call_with_stop_timeout, project_stop_start_on,
};
use project::{
  ensure_running, project_down, project_grace, project_recover,
  project_stop_start, service_restart, service_server,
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
  service_up,
};
#[cfg(test)]
use service::{restore, service_progress, should_trial};
use service_ops::{service_down, service_limits_update};
use task::{
  insert_task_run, pending_run_step, silence_steps, spawn_run,
};
pub(crate) use task::{
  lock_task, run_batch_sync, run_cleanup_archive, spawn_task,
  start_task_locked,
};
pub use task::{start_task, start_task_by};
pub(crate) use writes::{apply_writes, apply_writes_with_key};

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

pub(crate) async fn start_with_actor(
  state: Arc<AppState>,
  req: ApplyRequest,
  perms: &BTreeSet<Perm>,
  caller: Option<(&crate::auth::Auth, String)>,
  system_actor: &str,
) -> Result<ApplyResponse, ApiError> {
  let auth = caller.as_ref().map(|(auth, _)| *auth);
  let stored = stored_plan(&state, &req.plan_id).await?;
  let plan = &stored.body.plan;
  let force_remove = stored.body.force_remove.is_some();
  let cloud_op =
    stored.steps.iter().find_map(|entry| match &entry.step {
      Step::Cloud { operation } => Some(operation.as_ref()),
      _ => None,
    });
  let cloud = cloud_op.is_some();
  let rotating = cloud_op
    .and_then(crate::cloud::Operation::rotating_server)
    .is_some();
  if cloud {
    crate::cloud::require_admin(auth.ok_or_else(|| {
      ApiError::new(ErrorCode::Forbidden, "云操作需要管理员身份")
    })?)?;
    if req.confirm_within_secs.is_some() {
      return Err(ApiError::invalid("云资源不支持定时回滚"));
    }
  }
  if force_remove {
    crate::force_remove::require_admin(auth.ok_or_else(|| {
      ApiError::new(ErrorCode::Forbidden, "强制移除需要管理员身份")
    })?)?;
    if req.confirm_within_secs.is_some() {
      return Err(ApiError::invalid("强制移除不支持自动回滚"));
    }
  }
  if stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::Protected { .. }))
  {
    if !perms.contains(&Perm::Admin)
      || auth.is_none_or(|auth| auth.services.is_some())
    {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "高危运维需要不受服务范围限制的管理员权限",
      ));
    }
    if req.confirm_within_secs.is_none() {
      return Err(
        ApiError::new(
          ErrorCode::ConfirmRequired,
          "高危运维必须使用带保险执行",
        )
        .with_hint("加 --confirm-within 3m 后重试"),
      );
    }
    let snap = snapshot::load(&state.db).await?;
    for entry in &stored.steps {
      if let Step::Protected { operation } = &entry.step {
        operation.recheck(&state, &snap, perms).await?;
      }
    }
  }
  let has_task_move = stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::TaskMove { .. }));
  let has_task_restore = stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::TaskRestore { .. }));
  if has_task_move || has_task_restore {
    crate::auth::require_perm(perms, Perm::Exec)?;
    if auth.is_some_and(|auth| auth.services.is_some()) {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        if has_task_restore {
          "脚本任务数据恢复需要不限制服务范围的令牌"
        } else {
          "脚本任务换机需要不限制服务范围的令牌"
        },
      ));
    }
    if req.confirm_within_secs.is_some() {
      return Err(ApiError::invalid(if has_task_restore {
        "定时任务数据恢复不支持自动回滚"
      } else {
        "定时任务换机不支持自动回滚"
      }));
    }
  }
  if plan.items.iter().any(|item| {
    item.address.starts_with("egress_proxy/")
      || item.address.starts_with("action_set/")
      || (item.layer == Layer::Config
        && item.address.starts_with("service/")
        && item.before.as_ref().and_then(|v| v.get("actions"))
          != item.after.as_ref().and_then(|v| v.get("actions")))
  }) {
    crate::auth::require_perm(perms, Perm::Admin)?;
  }
  if plan.service_action.as_ref().is_some_and(|action| {
    action.action == wharf_api_types::plan::ServiceActionKind::Rename
  }) {
    crate::auth::require_perm(perms, Perm::Admin)?;
    if auth.is_some_and(|auth| auth.services.is_some()) {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "服务改名需要不限制服务范围的管理员令牌",
      ));
    }
  }
  if let Some(auth) = auth {
    crate::token_scope::require_plan(
      auth,
      plan,
      &stored.body.route_effects,
    )?;
  }
  if let Some(wait_secs) = req.wait_lock_secs
    && (wait_secs == 0
      || wait_secs > wharf_api_types::exec_guard::WAIT_LOCK_MAX_SECS)
  {
    return Err(ApiError::invalid(format!(
      "--wait-lock 必须在 1 到 {} 秒之间",
      wharf_api_types::exec_guard::WAIT_LOCK_MAX_SECS
    )));
  }
  if let Some(confirm_secs) = req.confirm_within_secs {
    crate::armed_apply::validate_window(confirm_secs)?;
    if auth.is_some_and(|a| a.services.is_some()) {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "带保险的执行需要不限制服务范围的令牌",
      ));
    }
  }

  let mut services: BTreeSet<_> = stored
    .steps
    .iter()
    .flat_map(|p| run_scope::step_services(&p.step))
    .collect();
  let mut block_backups = false;
  let mut bind_sources = Vec::new();
  for entry in &stored.steps {
    if let Step::TaskMove { task, .. }
    | Step::TaskRestore { task, .. } = &entry.step
    {
      let key =
        format!("{}{task}", wharf_api_types::agent::TASK_DATA_PREFIX);
      bind_sources
        .push(std::path::PathBuf::from(format!("/srv/{key}")));
      services.insert(key);
    }
  }
  for write in &stored.writes {
    if let Write::Upsert {
      kind, name, spec, ..
    } = write
      && kind == crate::world::KIND_SERVICE
    {
      let spec =
        serde_json::from_value(spec.clone()).map_err(json_err)?;
      crate::monitor::require_agent(&state, &spec)?;
      let before = plan
        .items
        .iter()
        .find(|item| {
          item.layer == Layer::Config
            && item.address.strip_prefix("service/") == Some(name)
        })
        .and_then(|item| item.before.as_ref())
        .and_then(|value| {
          serde_json::from_value::<ServiceSpec>(value.clone()).ok()
        });
      let same_server = before
        .as_ref()
        .filter(|before| before.server == spec.server);
      if spec.restart_schedule.is_some()
        && same_server.is_none_or(|before| {
          before.restart_schedule != spec.restart_schedule
        })
      {
        state.hub.scheduled_restart_conn_id(&spec.server)?;
      }
      if same_server
        .is_none_or(|before| before.wait_for != spec.wait_for)
      {
        crate::wait_for::require_agent(&state, &spec.server, &spec)?;
      }
      if !spec.extra_logs.is_empty()
        && same_server
          .is_none_or(|before| before.extra_logs != spec.extra_logs)
      {
        state.hub.extra_logs_conn_id(&spec.server)?;
      }
      if spec.crash_guard
        && plan.items.iter().any(|item| {
          item.layer == wharf_api_types::plan::Layer::Config
            && item.address == format!("service/{name}")
            && item
              .before
              .as_ref()
              .and_then(|before| before.get("crash_guard"))
              .and_then(serde_json::Value::as_bool)
              != Some(true)
        })
      {
        state.hub.crash_guard_conn_id(&spec.server)?;
      }
      bind_sources.extend(
        crate::data::mounts(name, &spec).into_iter().filter_map(
          |mount| {
            use std::path::{Component, Path, PathBuf};
            let path = Path::new(&mount.source);
            if !path.is_absolute() {
              return None;
            }
            let mut normalized = PathBuf::from("/");
            for part in path.components() {
              match part {
                Component::Normal(part) => normalized.push(part),
                Component::ParentDir => {
                  normalized.pop();
                }
                _ => {}
              }
            }
            Some(normalized)
          },
        ),
      );
    }
    match write {
      Write::Upsert { kind, name, .. }
      | Write::Delete { kind, name }
        if kind == crate::world::KIND_SERVICE =>
      {
        services.insert(name.clone());
      }
      Write::Delete { kind, .. }
        if kind == crate::world::KIND_SERVER =>
      {
        block_backups = true
      }
      _ => {}
    }
  }
  let actor_label =
    auth.map_or_else(|| system_actor.to_string(), format_actor);
  let wait = Duration::from_secs(req.wait_lock_secs.unwrap_or(0));
  let guard = state
    .locks
    .acquire_or_wait(
      if force_remove || rotating {
        LockSpec::Global
      } else {
        LockSpec::Apply {
          services,
          block_backups,
          bind_sources,
        }
      },
      "执行计划",
      Some(&actor_label),
      wait,
    )
    .await?;
  for entry in &stored.steps {
    if let Step::TaskRestore { target, .. } = &entry.step {
      guard.reserve_backup_target(target.clone())?;
    }
  }
  if plan.status == PlanStatus::Applied {
    return Err(
      ApiError::new(ErrorCode::PlanStale, "这个计划已经执行过了")
        .suggest("wharf plan"),
    );
  }
  if plan.expires_at <= Utc::now() {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "计划已过期，需要重新 plan",
      )
      .suggest("wharf plan"),
    );
  }
  let is_protected = stored
    .steps
    .iter()
    .any(|entry| matches!(entry.step, Step::Protected { .. }));
  let is_background_exempt = auth.is_none()
    && matches!(
      system_actor,
      "公网 IP 自动跟进" | "自动清理过期分享"
    );
  let preflight_exempt = plan.preflight_exempt
    || stored.body.undo_of.is_some()
    || is_protected
    || force_remove
    || is_background_exempt;
  if stored.body.unpinned_image_blocker
    || (!preflight_exempt && plan.has_preflight_blockers())
  {
    let allowed = auth.and_then(|a| a.services.as_ref());
    let visible_servers = if let Some(allowed) = allowed {
      let world = snapshot::load_inner(&state.db).await?.world;
      Some(crate::plan_preflight::visible_servers_for_scope(
        &world, plan, allowed,
      ))
    } else {
      None
    };
    return Err(crate::plan_preflight::block_apply_error_for(
      plan,
      allowed,
      visible_servers.as_ref(),
    ));
  }
  crate::dependent_confirm::check_apply(
    state.as_ref(),
    plan,
    &stored.steps,
    &stored.writes,
  )
  .await?;
  let visible_routes = if let Some(allowed) =
    auth.and_then(|auth| auth.services.as_ref())
  {
    crate::dependent_confirm::visible_routes(
      &snapshot::load_inner(&state.db).await?.world,
      plan,
      allowed,
    )
  } else {
    BTreeSet::new()
  };
  let mut deploy_connections = HashMap::new();
  let network_services: BTreeSet<_> = stored
    .steps
    .iter()
    .filter_map(|step| match &step.step {
      Step::ServiceUp { service, .. }
      | Step::Rebuild { service, .. } => Some(service.as_str()),
      _ => None,
    })
    .collect();
  if !network_services.is_empty() {
    let current = state
      .db
      .call(|c| crate::world::World::from_rows(db::all_resources(c)?))
      .await?;
    let cancel = CancellationToken::new();
    for service in network_services {
      let previous =
        current.services.get(service).map(|row| &row.spec);
      let next = stored
        .writes
        .iter()
        .find_map(|w| match w {
          Write::Upsert {
            kind, name, spec, ..
          } if kind == crate::world::KIND_SERVICE
            && name == service =>
          {
            Some(spec)
          }
          _ => None,
        })
        .map(|spec| {
          serde_json::from_value::<ServiceSpec>(spec.clone())
            .map_err(json_err)
        })
        .transpose()?;
      if let Some(spec) = &next
        && crate::project_files::exec_changed(previous, spec)
      {
        crate::auth::require_perm(perms, Perm::Exec)?;
      }
      let Some(spec) = next.as_ref().or(previous) else {
        continue;
      };
      let server = &spec.server;
      let mut connections = Vec::new();
      if spec.use_egress || previous.is_some_and(|old| old.use_egress)
      {
        connections.push(state.hub.workload_egress_conn_id(server)?);
      }
      if crate::project_files::needs_agent(spec)
        || previous.is_some_and(crate::project_files::needs_agent)
      {
        connections.push(state.hub.project_files_conn_id(server)?);
      }
      if has_external_volumes(spec)
        || previous.is_some_and(has_external_volumes)
      {
        connections.push(state.hub.host_bind_conn_id(server)?);
      }
      if spec.compose_env
        || previous.is_some_and(|old| old.compose_env)
      {
        connections.push(state.hub.compose_env_conn_id(server)?);
      }
      if !spec.networks.is_empty()
        || previous.is_some_and(|old| !old.networks.is_empty())
      {
        connections.push(
          crate::named_networks::preflight(&state.hub, spec, &cancel)
            .await?,
        );
      }
      if let Some((&conn, rest)) = connections.split_first() {
        if rest.iter().any(|&id| id != conn) {
          return Err(deploy_agent_reconnected(server));
        }
        deploy_connections.insert(service.to_string(), conn);
      }
    }
  }
  let human = auth.is_some_and(|auth| auth.human)
    || (auth.is_none()
      && system_actor == crate::armed_apply::AUTO_ROLLBACK_ACTOR);
  if !stored.body.deployment_privilege_reviewed {
    let snap = snapshot::load(&state.db).await?;
    stored.check_deployment_privilege(&stored.steps, &snap.world)?;
    crate::host_access::check_privilege_review(
      plan,
      &snap.world,
      &stored.writes,
    )?;
  }
  let requirements = stored.body.host_requirements.as_deref();
  if requirements.is_none()
    || !human
      && (requirements.is_some_and(|reqs| !reqs.is_empty())
        || !plan.needs_host.is_empty()
        || plan.items.iter().any(|item| {
          item.needs_host() || item.address.starts_with("server/")
        }))
  {
    let snap = if requirements.is_some() {
      snapshot::load(&state.db).await?
    } else {
      snapshot::Snapshot::default()
    };
    let core_server =
      requirements.and_then(|_| crate::join::core_server_of(&snap));
    crate::host_access::require_plan_host(
      plan,
      &stored.steps,
      requirements,
      perms,
      human,
      &snap.world,
      core_server.as_deref(),
    )?;
  }
  for entry in &stored.steps {
    match &entry.step {
      Step::ServiceLimitsUpdate { server, .. } => {
        state.hub.live_limits_conn_id(server)?;
      }
      Step::ServiceUp { service, .. } => {
        if let Some((spec, meta)) =
          stored.writes.iter().find_map(|write| match write {
            Write::Upsert {
              kind,
              name,
              spec,
              meta,
            } if kind == crate::world::KIND_SERVICE
              && name == service =>
            {
              Some((spec, meta))
            }
            _ => None,
          })
        {
          let spec: ServiceSpec =
            serde_json::from_value(spec.clone()).map_err(json_err)?;
          if spec.uses_runtime_options() {
            let conn =
              state.hub.runtime_options_conn_id(&spec.server)?;
            if spec.host_groups().next().is_some() {
              check_host_groups(
                &state,
                service,
                &spec,
                &serde_json::from_value(meta["host_groups"].clone())
                  .unwrap_or_default(),
                conn,
                &CancellationToken::new(),
              )
              .await?;
            }
          }
        }
      }
      _ => {}
    }
  }
  if !perms.contains(&Perm::Admin)
    && plan.items.iter().any(|item| {
      if item.layer != Layer::Config
        || !item.address.starts_with("route/")
      {
        return false;
      }
      let before = item.before.as_ref().and_then(|v| v.get("sso"));
      let after = item.after.as_ref().and_then(|v| v.get("sso"));
      before != after
        && [before, after].into_iter().flatten().any(|s| {
          s.pointer("/login/script").is_some_and(|v| !v.is_null())
        })
    })
  {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "配置脚本代登录需要 admin 权限",
    ));
  }
  require_login_account(plan, perms.contains(&Perm::Admin))?;
  crate::caddy_validate::require_route_caddy(
    plan,
    perms.contains(&Perm::Admin),
  )?;
  confirm::require(
    &plan.plan_id,
    &plan.needs_confirm,
    &req.confirm,
    perms.contains(&Perm::Confirm),
  )
  .map_err(|error| {
    if error.code != ErrorCode::ConfirmRequired {
      return error;
    }
    let missing: Vec<_> = plan
      .needs_confirm
      .iter()
      .filter(|address| !req.confirm.contains(address))
      .collect();
    let mut visible = plan.clone();
    crate::dependent_confirm::project(
      &mut visible,
      auth.and_then(|auth| auth.services.as_ref()),
      &visible_routes,
    );
    crate::service_links::project_warnings(
      &mut visible,
      auth.and_then(|auth| auth.services.as_ref()),
    );
    crate::planner::impact_scope::project(
      &mut visible,
      auth.and_then(|auth| auth.services.as_ref()),
      &visible_routes,
    );
    let error = if let Some(item) =
      visible.items.iter().find(|item| {
        item.stopping_service && missing.contains(&&item.address)
      }) {
      let address = &item.address;
      ApiError::new(
        ErrorCode::ConfirmRequired,
        format!("停止 {address} 会影响其他对象，需要确认"),
      )
      .with_hint(format!(
        "查看计划影响后执行 wharf apply {} --confirm {address}",
        plan.plan_id
      ))
    } else {
      error
    };
    error.with_details(wharf_api_types::plan::confirm_details(
      &visible, &missing,
    ))
  })?;

  let skip = if req.skip_snapshot {
    crate::auth::require_perm(perms, Perm::Admin)?;
    Some(crate::security_receipt::Actor::from_request(
      caller.clone().ok_or_else(|| {
        ApiError::new(
          ErrorCode::Forbidden,
          "跳过热快照需要明确的管理员身份",
        )
      })?,
    ))
  } else {
    None
  };
  let scope_freshness_error = |error: ApiError| {
    if error.code == ErrorCode::PlanStale
      && auth.is_some_and(|auth| auth.services.is_some())
    {
      ApiError::new(ErrorCode::PlanStale, "计划依赖的资源已变更")
        .with_hint("重新生成并确认计划")
    } else {
      error
    }
  };
  // 看门狗按带保险记录回滚，升级前启动的执行也能完成。
  let auto_rollback = auth.is_none()
    && system_actor == crate::armed_apply::AUTO_ROLLBACK_ACTOR;
  let undo_source =
    stored.body.undo_of.as_ref().filter(|_| !auto_rollback);
  let undo_scope = auth.and_then(|a| a.services.clone());
  let reason =
    crate::db_snapshot::plan_trigger_reason(plan, &stored.steps);
  if reason.is_some() || skip.is_some() {
    let source = undo_source.cloned();
    let scope = undo_scope.clone();
    let checked_plan = plan.clone();
    let refs = stored.body.account_refs.clone();
    let base_instances = stored.body.base_instances.clone();
    let baseline_scope = stored.body.baseline_scope.clone();
    let checked_state = state.clone();
    let checked_steps = stored.steps.clone();
    state
      .db
      .call_credentials(move |c, key| {
        if let Some(id) = source {
          let world =
            crate::world::World::from_rows(db::all_resources(c)?)?;
          crate::undo::check_in_tx(c, &id, scope.as_ref(), &world)?;
        }
        require_fresh(
          c,
          key,
          &checked_plan,
          refs.as_ref(),
          base_instances.as_ref(),
          baseline_scope.as_ref(),
        )?;
        check_service_action_agents(&checked_state, c, &checked_steps)
      })
      .await
      .map_err(scope_freshness_error)?;
    crate::db_snapshot::before(
      &state,
      crate::db_snapshot::Trigger::Apply,
      reason.unwrap_or_else(|| "执行计划".into()),
      Some(plan),
      skip.as_ref(),
    )
    .await?;
  }

  // 检查版本并写入配置，在一个事务里完成。
  let run_id = crate::world::new_id("r");
  guard.set_run(&run_id);
  let mut steps = Vec::new();
  let config_items: Vec<u32> = plan
    .items
    .iter()
    .filter(|i| i.layer == wharf_api_types::plan::Layer::Config)
    .map(|i| i.id)
    .collect();
  if force_remove || !stored.writes.is_empty() {
    let now = Utc::now();
    steps.push(RunStep {
      items: config_items,
      title: if force_remove {
        "强制移除管理记录"
      } else {
        "写入配置"
      }
      .into(),
      status: StepStatus::Done,
      log: vec![],
      log_lines: 0,
      log_truncated: false,
      error: None,
      started_at: Some(now),
      finished_at: Some(now),
    });
  }
  let offset = steps.len();
  steps.extend(stored.steps.iter().map(pending_run_step));
  let run = Run {
    run_id: run_id.clone(),
    actor: Some(actor_label),
    retry_of: None,
    plan_id: plan.plan_id.clone(),
    status: if stored.steps.is_empty() {
      RunStatus::Succeeded
    } else {
      RunStatus::Running
    },
    started_at: Utc::now(),
    finished_at: stored.steps.is_empty().then(Utc::now),
    steps,
  };
  silence_steps(&guard, &stored.steps, run.actor.as_deref());
  let confirm_within_secs = req.confirm_within_secs;
  let task_move_guards = {
    let undo_of = stored.body.undo_of;
    let route_effects = stored.body.route_effects;
    let removal = stored.body.force_remove;
    let account_refs = stored.body.account_refs;
    let base_instances = stored.body.base_instances;
    let baseline_scope = stored.body.baseline_scope;
    let dns_gateways = stored.body.dns_gateways;
    if dns_gateways.is_none()
      && stored
        .steps
        .iter()
        .any(|s| matches!(s.step, Step::DnsUpsert { .. }))
    {
      return Err(
        ApiError::new(
          ErrorCode::PlanStale,
          "旧计划缺少 DNS 安全校验，请重新 plan",
        )
        .suggest("wharf plan"),
      );
    }
    let writes = stored.writes.clone();
    let step_plans = stored.steps.clone();
    let policy_plan = plan.clone();
    let admin = perms.contains(&Perm::Admin);
    let plan_id = plan.plan_id.clone();
    let run_body = serde_json::to_string(&run).map_err(json_err)?;
    let actor_name = run.actor.clone();
    let confirmed = req.confirm;
    let verify_before_dns = req.verify_before_dns;
    let run_status = if run.status == RunStatus::Running {
      "running"
    } else {
      "succeeded"
    };
    let run_id = run_id.clone();
    crate::rules::ensure_loaded(&state).await;
    let checked_state = state.clone();
    let (removed_firing, task_move_guards) = state
      .db
      .call_credentials(move |c, key| {
        let tx = c.transaction().map_err(sql_err)?;
        let before_world =
          crate::world::World::from_rows(db::all_resources(&tx)?)?;
        if !auto_rollback && let Some(id) = &undo_of {
          crate::undo::check_in_tx(&tx, id, undo_scope.as_ref(), &before_world)?;
        }
        require_fresh(
          &tx,
          key,
          &policy_plan,
          account_refs.as_ref(),
          base_instances.as_ref(),
          baseline_scope.as_ref(),
        )?;
        check_service_action_agents(&checked_state, &tx, &step_plans)?;
        crate::force_remove::check_cleanup(&tx, &step_plans)?;
        let _task_guards = removal.as_ref()
          .map(|r| r.apply(&checked_state, &tx, &before_world, &writes))
          .transpose()?;
        let mut task_move_guards = Vec::new();
        for entry in &step_plans {
          match &entry.step {
            Step::TaskMove { task, .. } => {
              let guard = crate::tasks::RunGuard::acquire_for(
                task,
                "任务正在迁移中",
              )
              .ok_or_else(|| {
                ApiError::new(
                  ErrorCode::Busy,
                  format!(
                    "任务 {task} 正在运行，请等待结束或取消后再迁移"
                  ),
                )
              })?;
              task_move_guards.push(guard);
            }
            Step::TaskRestore { task, .. } => {
              let guard = crate::tasks::RunGuard::acquire_for(
                task,
                "任务正在恢复数据中",
              )
              .ok_or_else(|| {
                ApiError::new(
                  ErrorCode::Busy,
                  format!(
                    "任务 {task} 正在运行，请等待结束或取消后再恢复"
                  ),
                )
              })?;
              task_move_guards.push(guard);
            }
            _ => {}
          }
        }
        let undo_record = crate::undo::build_record(
          &before_world,
          &writes,
          &step_plans,
          &run_id,
          &plan_id,
          actor_name.clone(),
          now_ms(),
        );
        let alert_changes = apply_writes_with_key(&tx, Some(key), &policy_plan, &writes, admin, Some((&checked_state, &step_plans)))?;
        let after_world =
          crate::world::World::from_rows(db::all_resources(&tx)?)?;
        if let Some(dns_gateways) = dns_gateways.filter(|m| !m.is_empty()) {
          let active = crate::failover::load_active_from_conn(&tx)?;
          for (host, gateway) in &dns_gateways {
            check_dns_gateway(&after_world, &active, host, gateway)?;
          }
        }
        if let Some(confirm_secs) = confirm_within_secs {
          let armed = crate::armed_apply::prepare_in_tx(
            &tx,
            &checked_state,
            &before_world,
            &after_world,
            &writes,
            &step_plans,
            &undo_record,
            confirm_secs,
          )?;
          crate::armed_apply::save_in_tx(&tx, &armed)?;
        }
        if !force_remove && !writes.is_empty() {
          crate::undo::save_in_tx(
            &tx, undo_record, &writes, (&before_world, &after_world),
            &policy_plan, &route_effects, undo_of.as_deref(),
          )?;
        }
        crate::pending::stage(&tx, &run_id, &policy_plan, &writes, &step_plans)?;
        tx.execute(
          "UPDATE plans SET status = 'applied' WHERE id = ?1",
          params![plan_id],
        )
        .map_err(sql_err)?;
        let meta = if force_remove || cloud || has_task_move || has_task_restore { None } else {
          let meta = retry::RetryMeta::capture(&tx, key, (step_plans, offset), account_refs, confirmed, verify_before_dns, baseline_scope)?;
          Some(serde_json::to_string(&meta).map_err(json_err)?)
        };
        tx.execute(
          "INSERT INTO runs (id, plan_id, status, body, started_at, actor, retry_meta) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
          params![run_id, plan_id, run_status, run_body, now_ms(), actor_name, meta],
        )
        .map_err(sql_err)?;
        alert_changes.clear_storage(&tx)?;
        tx.commit().map_err(sql_err)?;
        if let Some(server) = removal.as_ref().and_then(|r| r.server()) {
          checked_state.hub.disconnect(server);
        }
        Ok((alert_changes.clear_after_commit(), task_move_guards))
      })
      .await.map_err(scope_freshness_error)?;
    let _ = snapshot::sync_runtime(&state.db).await;
    if force_remove {
      let _ = crate::tasks::load_hooks(&state.db).await;
    }
    if removed_firing {
      crate::rules::schedule_unsuppress(&state, now_ms()).await;
    }
    task_move_guards
  };

  for write in &stored.writes {
    if let db::Write::Delete { kind, name } = write
      && kind == crate::world::KIND_SERVICE
    {
      crate::heal::forget(name);
      crate::rules::on_service_deleted(&state, name).await;
    }
  }
  let actor =
    caller.map(crate::security_receipt::Actor::from_request);
  if run.status == RunStatus::Running {
    let first_pending = run.steps.len() - stored.steps.len();
    let cancel = CancellationToken::new();
    let shared = Arc::new(Mutex::new(run));
    lock(&state.runs.active).insert(
      run_id.clone(),
      ActiveRun {
        deploy_connections,
        scope_services: None,
        run: shared.clone(),
        cancel: cancel.clone(),
      },
    );
    tokio::spawn(execute(
      state.clone(),
      shared,
      stored.steps,
      (first_pending, force_remove, req.verify_before_dns, None),
      actor.clone(),
      cancel,
      (guard, task_move_guards),
    ));
  } else {
    drop(task_move_guards);
    let services: Vec<String> = stored
      .writes
      .iter()
      .filter_map(|w| match w {
        db::Write::Upsert { kind, name, .. }
        | db::Write::Delete { kind, name }
          if kind == crate::world::KIND_SERVICE =>
        {
          Some(name.clone())
        }
        _ => None,
      })
      .collect::<BTreeSet<_>>()
      .into_iter()
      .collect();
    emit_deploy_event(&state, &run, services).await;
    drop(guard);
    if confirm_within_secs.is_some() {
      crate::armed_apply::on_run_finished(
        state.clone(),
        run_id.clone(),
        run.status,
      );
    }
  }
  if !stored.writes.is_empty() {
    crate::security_receipt::committed_config(
      &state,
      actor.as_ref(),
      &plan.items,
    )
    .await;
  }
  crate::service_monitor::sync_watches(&state, None).await;
  Ok(ApplyResponse { run_id })
}

#[cfg(test)]
pub(crate) async fn run_step(
  state: &AppState,
  run_id: &str,
  step: &Step,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  run_step_with_dns(
    state,
    run_id,
    step,
    progress,
    cancel,
    (Some(false), None, false),
  )
  .await
}

async fn run_step_with_dns(
  state: &AppState,
  run_id: &str,
  step: &Step,
  progress: ProgressFn,
  cancel: &CancellationToken,
  (verify, manual_gateway, already_guarded): (
    Option<bool>,
    Option<&str>,
    bool,
  ),
) -> Result<(), ApiError> {
  let _gateway = match step {
    Step::GatewaySync { gateway, .. }
    | Step::GatewayDown { gateway, .. } => Some(tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      guard = state.locks.lock_key("gateway", gateway) => guard,
    }),
    _ => None,
  };
  let mut snap = snapshot::load(&state.db).await?;
  if matches!(step, Step::LinkUp { .. } | Step::GatewaySync { .. }) {
    let net = snap.net(&snap.world);
    snap.reach = tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      reach = crate::link::probe(state, &net, &snap.world) => reach,
    };
  }
  let world = &snap.world;
  let net = snap.net(world);
  if !matches!(
    step,
    Step::CrashStop { .. } | Step::ResumeProtected { .. }
  ) {
    for service in run_scope::step_services(step) {
      crate::crash_guard::require_idle(&snap, &service)?;
    }
  }
  match step {
    Step::Cloud { operation } => {
      crate::cloud::execute(
        state, &snap, run_id, operation, progress, cancel,
      )
      .await?;
    }
    Step::Protected { operation } => {
      crate::protection::execute(
        state, &snap, run_id, operation, cancel,
      )
      .await?;
    }
    Step::CrashStop { service, evidence } => {
      crate::crash_guard::stop(
        state, &snap, run_id, service, evidence, progress, cancel,
      )
      .await?;
    }
    Step::ResumeProtected { service, instance } => {
      crate::crash_guard::resume(
        state, &snap, run_id, service, instance, progress, cancel,
      )
      .await?;
    }
    Step::RenameService { job } => {
      crate::planner::service_rename::execute(
        state, &snap, run_id, job, progress, cancel,
      )
      .await?;
    }
    Step::CloneData { job } => {
      crate::planner::service_clone::execute(
        state, &snap, run_id, job, progress, cancel,
      )
      .await?;
    }
    Step::EnsureDirs { server, dirs, .. } => {
      state
        .hub
        .call::<serde_json::Value>(
          server,
          AgentOp::EnsureDirs { dirs: dirs.clone() },
          SHORT_TIMEOUT,
          Some(progress),
          cancel,
        )
        .await?;
    }
    Step::AdoptData {
      server,
      instance_id,
      job,
    } => {
      check_step_instance(
        world,
        &job.service,
        instance_id.as_deref(),
      )?;
      crate::adopt_data::execute(
        state,
        server,
        job,
        world.services[&job.service].spec.stopped,
        &progress,
        cancel,
      )
      .await?;
    }
    Step::VolumeSync {
      service,
      from,
      to,
      instance_id,
      shared_data,
      bwlimit_kbps,
      explicit_bwlimit,
    } => {
      check_step_instance(world, service, instance_id.as_deref())?;
      let binds: Vec<_> = world.services[service]
        .spec
        .volumes
        .iter()
        .filter(|v| v.host_path.is_some())
        .cloned()
        .collect();
      if !binds.is_empty() {
        let conn = state.hub.host_bind_conn_id(to)?;
        let _: serde_json::Value = state
          .hub
          .call_bound(
            (to, conn),
            AgentOp::HostBindCheck { binds },
            Duration::from_secs(120),
            None,
            cancel,
          )
          .await?;
      }
      let shared = *shared_data
        || crate::shared_volumes::consumers_on(world, service, to)
          .next()
          .is_some();
      crate::wait_for::run(state, world, service, to, cancel).await?;
      crate::migrate::volume_sync(
        state,
        &net,
        service,
        (from, to, shared),
        (*bwlimit_kbps, *explicit_bwlimit),
        !world.services[service].spec.stopped,
        progress,
        cancel,
      )
      .await?;
    }
    Step::TaskMove {
      task,
      from,
      to,
      migrate_data,
      bwlimit_kbps,
      explicit_bwlimit,
      spec,
      expected_version,
      expected_created_at,
    } => {
      crate::tasks::data_move::execute(
        state,
        &net,
        (task, from, to),
        (*migrate_data, *bwlimit_kbps, *explicit_bwlimit),
        spec.as_ref(),
        (*expected_version, *expected_created_at),
        progress,
        cancel,
        already_guarded,
      )
      .await?;
    }
    Step::BackupMove { .. } => {
      crate::backup_move::execute(
        state, &snap, run_id, step, &progress, cancel,
      )
      .await?;
    }
    Step::Backup { service, options } => {
      crate::backup_move::require_idle(&snap, service)?;
      crate::backup::backup_with_options(
        state, run_id, service, options, progress, cancel,
      )
      .await?;
    }
    Step::TaskBackup {
      task,
      options,
      scheduled,
    } => {
      crate::tasks::data_backup::backup_with_options(
        state, run_id, task, options, *scheduled, progress, cancel,
      )
      .await?;
    }
    Step::TaskRestore {
      task,
      server,
      target,
      snapshot,
      pre_snapshot,
      expected_version,
      expected_created_at,
    } => {
      crate::tasks::data_backup::execute_restore(
        state,
        task,
        server,
        target,
        snapshot,
        *pre_snapshot,
        (*expected_version, *expected_created_at),
        progress,
        cancel,
        already_guarded,
      )
      .await?;
    }
    Step::Restore {
      service,
      snapshot,
      target,
    } => {
      crate::pending::source_changed(state, service).await?;
      crate::backup::restore(
        state,
        service,
        snapshot,
        target.as_deref(),
        progress,
        cancel,
      )
      .await?;
    }
    Step::ServiceUp {
      service,
      expect,
      instance_id,
      refresh_files_from,
      images,
    } => {
      check_step_instance(world, service, instance_id.as_deref())?;
      let migration =
        snap.pending.migrations.get(service).filter(|m| {
          m.phase != crate::pending::MigratePhase::UpDone
            && world
              .services
              .get(service)
              .is_some_and(|row| row.spec.server == m.payload.to)
        });
      if migration.is_some_and(|m| {
        m.payload.has_managed_data
          && m.phase != crate::pending::MigratePhase::Synced
      }) {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "迁移数据尚未同步，先运行 wharf plan",
        ));
      }
      if snap.pending.adopt_data.contains_key(service) {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "外部数据尚未复制，先重试数据收编",
        ));
      }
      if let Err(e) = service_up(
        state,
        run_id,
        &snap,
        service,
        false,
        false,
        (
          expect.as_deref(),
          Some(images),
          refresh_files_from.as_deref(),
        ),
        progress.clone(),
        cancel,
      )
      .await
      {
        if let Some(m) =
          migration.filter(|m| m.payload.source_stopped)
        {
          let from = &m.payload.from;
          if crate::migrate::restart_source(
            state, from, service, &progress,
          )
          .await
          {
            crate::migrate::reset_after_restart(state, service)
              .await?;
            progress(format!(
              "迁移至 {} 失败，已恢复 {from} 上的 {service} 运行",
              m.payload.to
            ));
            return Err(e.with_hint(format!("源机已恢复运行；排查后可重试，或执行 wharf service move {service} --abort --apply 取消迁移")));
          }
          return Err(e.with_hint(format!("源机自动恢复失败，请先检查 {from} 并手动 wharf service restart {service}")));
        }
        return Err(e);
      }
      if let Some(m) =
        migration.filter(|m| m.payload.has_managed_data)
      {
        progress(format!(
          "{} 上的 /srv/{service}/ 保留 7 天，之后自动删除",
          m.payload.from
        ));
      }
    }
    Step::ServiceLimitsUpdate {
      server,
      instance_id,
      job,
    } => {
      check_step_instance(world, &job.project, Some(instance_id))?;
      service_limits_update(
        state, &snap, run_id, server, job, progress, cancel,
      )
      .await?;
    }
    Step::Rebuild { service, no_cache } => {
      crate::build::require_not_migrating(&snap, service)?;
      service_up(
        state,
        run_id,
        &snap,
        service,
        true,
        *no_cache,
        (None, None, None),
        progress,
        cancel,
      )
      .await?;
    }
    Step::AgentUpgrade { server } => {
      crate::agent_upgrade::upgrade(state, server, progress, cancel)
        .await?;
    }
    Step::AgentUpgrades { servers } => {
      crate::agent_upgrade::upgrade_each(
        state, servers, progress, cancel,
      )
      .await?;
    }
    Step::ServiceStart {
      service,
      instance_id,
      expect,
    } => {
      check_step_instance(world, service, Some(instance_id))?;
      let server = service_server(&snap, service)?;
      let (_, hash) = snapshot::service_resolved(
        world,
        &net,
        service,
        &snap.render_values(world, service),
      )?;
      check_expect(Some(expect), &hash, &format!("服务 {service}"))?;
      crate::wait_for::run(state, world, service, &server, cancel)
        .await?;
      project_stop_start(
        state, &server, service, true, &progress, cancel,
      )
      .await?;
      let (service, instance_id) =
        (service.clone(), instance_id.clone());
      state
        .db
        .call(move |c| {
          db::mark_deployment_started(
            c,
            &service,
            &server,
            &instance_id,
            &hash,
          )
        })
        .await?;
    }
    Step::ServiceStop { service } => {
      let server = service_server(&snap, service)?;
      project_stop_start(
        state, &server, service, false, &progress, cancel,
      )
      .await?;
    }
    Step::ServiceRestart {
      service,
      container,
      scheduled,
    } => {
      let server = if let Some(identity) = scheduled {
        crate::tasks::restart_schedule::ready(
          state, &snap, service, identity, cancel,
        )
        .await?
      } else {
        service_server(&snap, service)?
      };
      if container.is_some()
        && snap.pending.migrations.get(service).is_some_and(|m| {
          m.phase != crate::pending::MigratePhase::UpDone
            && m.payload.from == server
            && m.payload.source_stopped
        })
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务 {service} 正在迁移，源服务已停，不能单独重启子容器"
          ),
        ));
      }
      crate::wait_for::run(state, world, service, &server, cancel)
        .await?;
      crate::pending::source_changed(state, service).await?;
      service_restart(
        state,
        &server,
        service,
        container.as_deref(),
        scheduled.is_some(),
        &progress,
        cancel,
      )
      .await?;
      if container.is_none()
        && snap.pending.migrations.get(service).is_some_and(|m| {
          m.phase != crate::pending::MigratePhase::UpDone
            && m.payload.from == server
            && m.payload.source_stopped
        })
      {
        crate::migrate::reset_after_restart(state, service).await?;
      }
    }
    Step::ProjectRecover {
      server,
      project,
      service,
    } => {
      if let Some(service) = service {
        crate::wait_for::run(state, world, service, server, cancel)
          .await?;
        crate::pending::source_changed(state, service).await?;
      }
      project_recover(
        state,
        server,
        project,
        service.as_deref(),
        &progress,
        cancel,
      )
      .await?;
      if let Some(service) = service
        && snap.pending.migrations.get(service).is_some_and(|m| {
          m.phase != crate::pending::MigratePhase::UpDone
            && m.payload.from == *server
            && m.payload.source_stopped
        })
      {
        crate::migrate::reset_after_restart(state, service).await?;
      }
    }
    Step::CoreBackup {
      options,
      user_key,
      target,
      owner_secret,
    } => {
      crate::backup_move::require_idle(
        &snap,
        crate::core_backup::REPO,
      )?;
      crate::core_backup::backup(
        state,
        run_id,
        user_key.as_ref(),
        (target.as_deref(), owner_secret.as_ref(), options),
        progress,
        cancel,
      )
      .await?;
    }
    Step::DockerProxy { server } => {
      let settings = &world
        .servers
        .get(server)
        .ok_or_else(|| crate::world::server_not_found(server))?
        .settings;
      crate::docker_proxy::apply(
        state, server, settings, progress, cancel,
      )
      .await?;
    }
    Step::Baseline { server } => {
      let baseline = &world
        .servers
        .get(server)
        .ok_or_else(|| crate::world::server_not_found(server))?
        .settings
        .baseline;
      crate::baseline::apply(
        state, server, baseline, progress, cancel,
      )
      .await?;
    }
    Step::Egress { server } => {
      crate::egress::apply(state, run_id, server, cancel).await?;
    }
    Step::Prune {
      server,
      restore_days,
      scope,
      keep_days,
    } => {
      crate::prune::prune(
        state,
        server,
        *restore_days,
        scope.unwrap_or_default(),
        *keep_days,
        progress,
        cancel,
      )
      .await?;
    }
    Step::EdgeDeploy {
      app,
      commit,
      branch,
      upload_only,
      source,
      message,
    } => {
      let preview_or_upload = branch.is_some() || *upload_only;
      let key = crate::edge_plan::deployed_key(app);
      let spec = &world
        .edge_apps
        .get(app)
        .ok_or_else(|| crate::edge::edge_not_found(app))?
        .spec;
      let effective_src = source.as_ref().or(spec.source.as_ref());
      if effective_src
        .and_then(|src| src.git.as_ref())
        .is_some_and(|git| git.user.is_some())
      {
        let server = crate::edge::builder(state, &snap, spec)?;
        state.hub.require_build_v2(&server)?;
      }
      let fingerprint = crate::edge_plan::fingerprint(app, spec);
      if !preview_or_upload {
        let k = key.clone();
        state
          .db
          .call(move |c| {
            db::set_setting(c, &k, Some(crate::edge_plan::DEPLOYING))
          })
          .await?;
      }
      crate::edge::deploy(
        state,
        &snap,
        app,
        crate::edge::DeployOptions {
          commit: commit.clone(),
          branch: branch.clone(),
          upload_only: *upload_only,
          source: source.clone(),
          message: message.clone(),
        },
        &progress,
        cancel,
      )
      .await?;
      if !preview_or_upload {
        state
          .db
          .call(move |c| db::set_setting(c, &key, Some(&fingerprint)))
          .await?;
      }
    }
    Step::EdgeSyncEnv { app } => {
      crate::edge::sync_env(state, &snap, app, &progress, cancel)
        .await?;
    }
    Step::EdgeSyncCrons { app } => {
      crate::edge::sync_crons(state, &snap, app, &progress, cancel)
        .await?;
    }
    Step::EdgeAttach {
      hostname,
      app,
      takeover,
    } => {
      crate::edge::attach_domain(
        state, &snap, hostname, app, *takeover, cancel,
      )
      .await?;
    }
    Step::EdgeDetach { domain } => {
      crate::edge::detach_domain(state, &snap, domain, cancel)
        .await?;
    }
    Step::EdgeAttachRoute { pattern, app } => {
      crate::edge::attach_route(state, &snap, pattern, app, cancel)
        .await?;
    }
    Step::EdgeDetachRoute { route } => {
      crate::edge::detach_route(state, &snap, route, cancel).await?;
    }
    Step::EdgeRollback { app, version } => {
      crate::edge::rollback(
        state, &snap, app, version, &progress, cancel,
      )
      .await?;
    }
    Step::EdgeSplit {
      app,
      versions,
      message,
    } => {
      let targets: Vec<wharf_providers::EdgeSplitTarget> = versions
        .iter()
        .map(|v| wharf_providers::EdgeSplitTarget {
          version_id: v.version_id.clone(),
          percentage: v.percentage,
        })
        .collect();
      crate::edge::split(
        state,
        &snap,
        app,
        &targets,
        message.as_deref(),
        &progress,
        cancel,
      )
      .await?;
    }
    Step::ServiceDown {
      server,
      service,
      purge_data,
      instance_id,
      has_relative_mounts,
    } => {
      service_down(
        state,
        &snap,
        (server, service),
        (*purge_data, instance_id.as_deref(), *has_relative_mounts),
        progress,
        cancel,
      )
      .await?;
    }
    Step::PubSvcRevoke {
      binding_id,
      purge_data,
      ..
    } => {
      crate::public_services::revoke_binding_step(
        state,
        &snap,
        binding_id,
        *purge_data,
        &progress,
        cancel,
      )
      .await?;
    }
    Step::CleanupData { .. } | Step::CleanupArchive { .. } => {
      return Err(ApiError::internal("清理只能由定时任务执行"));
    }
    Step::GatewaySync {
      gateway,
      expect,
      stale_acme_domains,
      ..
    } => {
      let gw = world.gateways.get(gateway).ok_or_else(|| {
        ApiError::new(
          ErrorCode::PlanStale,
          format!("网关 {gateway} 已不存在"),
        )
      })?;
      if gw.spec.kind == GatewayKind::CloudflareTunnel {
        return crate::tunnel::sync(
          state, &snap, gateway, progress, cancel,
        )
        .await;
      }
      let server = &gw.spec.server;
      let r = snapshot::gateway_render(world, &net, gateway)?;
      // 旧计划保存的是完整指纹。
      if let Some(expected) = expect
        && *expected != r.fingerprint()
      {
        check_expect(
          Some(expected),
          &r.plan_fingerprint(world, &net, gateway)?,
          &format!("网关 {gateway}"),
        )?;
      }
      if !state.hub.supports_safe_rollback(server) {
        let observed = match state
          .hub
          .call::<Vec<wharf_api_types::agent::ProjectState>>(
            server,
            AgentOp::ProjectStatus {
              projects: vec![gateway_project(gateway)],
              include_links: false,
            },
            SHORT_TIMEOUT,
            None,
            cancel,
          )
          .await
        {
          Err(e) if e.code == ErrorCode::Cancelled => return Err(e),
          result => result.ok(),
        };
        if observed.as_deref().and_then(|p| p.first()).is_none_or(
          |p| {
            p.hash.as_deref() != Some(r.compose_hash.as_str())
              || !p.all_running()
          },
        ) {
          progress(safe_rollback_warning(server));
        }
      }
      let r = gateway::caddyfile_for_apply(
        state, run_id, world, &net, gateway, r,
      )
      .await?;
      let result: ProjectUpResult = state
        .hub
        .call(
          server,
          AgentOp::GatewayApply(GatewayApply {
            up: ProjectUp {
              image_pull_mode: None,
              local_images: Default::default(),
              project: gateway_project(gateway),
              compose: r.compose,
              hash: r.compose_hash,
              pull: snap.pull_policy(&world.servers[server])?,
              pull_missing_only: false,
              retire: None,
              rollback: false,
              pins: Default::default(),
              expected_images: Default::default(),
              no_start: false,
              trial: None,
              start_timeout_secs: None,
              readiness: None,
              init: None,
              networks: Default::default(),
              project_env: None,
              host_binds: Vec::new(),
              volume_owners: Default::default(),
              project_files: Vec::new(),
              workload_egress: false,
              refresh_files_from: None,
            },
            caddyfile: r.config,
            caddyfile_hash: r.config_hash,
            extra_files: r.extra_files,
            image: render::gateway_image(&gw.spec),
          }),
          GATEWAY_TIMEOUT,
          Some(progress),
          cancel,
        )
        .await?;
      let needs_acme_dns = r.needs_acme_dns;
      ensure_running(
        &result,
        &format!("网关 {gateway}"),
        &format!("wharf gateway logs {gateway}"),
        &[],
      )?;
      if !stale_acme_domains.is_empty() {
        crate::acme_dns::cleanup_txt(
          &snap,
          gateway,
          stale_acme_domains,
        )
        .await;
      }
      if !needs_acme_dns {
        let secret = crate::acme_dns::secret_name(gateway);
        let _ = state
          .db
          .call(move |c| {
            c.execute(
              "DELETE FROM secrets WHERE name = ?1",
              params![secret],
            )
            .map(|_| ())
            .map_err(sql_err)
          })
          .await;
      }
    }
    Step::LinkUp {
      server,
      project,
      hot_reload,
      admin_port,
      ..
    } => {
      if *hot_reload && !state.hub.supports_frpc_reload(server) {
        return Err(
          ApiError::new(
            ErrorCode::PlanStale,
            format!("服务器 {server} 当前不支持 frpc 热重载"),
          )
          .suggest("wharf plan"),
        );
      }
      let p = crate::link::projects(world, &net)?
        .into_iter()
        .find(|p| &p.server == server && &p.project == project)
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::PlanStale,
            format!("{server} 上已经不需要 {project}"),
          )
          .suggest("wharf plan")
        })?;
      let client = project != crate::link::SERVER_PROJECT;
      if !client {
        crate::link_cert::require_gateway_agent(
          &state.hub, server, &p.gateway,
        )?;
      }
      let gateway = p.gateway;
      let run_id = run_id.to_string();
      let (token, ca) = state
        .db
        .call_credentials({
          let gateway = gateway.clone();
          move |c, key| {
            let now = db::now_ms();
            record_retry_changes(c, key, &run_id, |tx| {
              let token = db::ensure_scoped_secret(
                tx,
                key,
                crate::link::TOKEN_PREFIX,
                &gateway,
                now,
              )?;
              let ca = if client {
                Some(crate::link_cert::ensure_ca(tx, key, now)?.cert)
              } else {
                None
              };
              Ok((token, ca))
            })
          }
        })
        .await?;
      let mut secrets = snap.secrets.clone();
      secrets.insert(
        format!("{}{gateway}", crate::link::TOKEN_PREFIX),
        token,
      );
      if let Some(ca) = ca {
        secrets.insert(crate::link::CA_CERT_SECRET.into(), ca);
      }
      let p = crate::link::projects_for_servers(
        world,
        &net,
        &secrets,
        &admin_port
          .map(|port| ((server.as_str(), project.as_str()), port))
          .into_iter()
          .collect(),
        |p| {
          *hot_reload && &p.server == server && &p.project == project
        },
      )?
      .into_iter()
      .find(|p| &p.server == server && &p.project == project)
      .ok_or_else(|| ApiError::internal("反向隧道配置丢失"))?;
      let up = ProjectUp {
        image_pull_mode: None,
        local_images: Default::default(),
        project: project.clone(),
        compose: p.compose,
        hash: p.hash,
        pull: snap.pull_policy(&world.servers[server])?,
        pull_missing_only: false,
        retire: None,
        rollback: true,
        pins: Default::default(),
        expected_images: Default::default(),
        no_start: false,
        trial: None,
        start_timeout_secs: None,
        readiness: None,
        init: None,
        networks: Default::default(),
        project_env: None,
        host_binds: Vec::new(),
        volume_owners: Default::default(),
        project_files: Vec::new(),
        workload_egress: false,
        refresh_files_from: None,
      };
      let op = match p.reload {
        Some(r) => {
          AgentOp::LinkApply(wharf_api_types::agent::LinkApply {
            up,
            config: r.config,
            config_hash: r.config_hash,
            extra_files: r.extra_files,
            image: render::FRPC_IMAGE.into(),
          })
        }
        None => AgentOp::ProjectUp(up),
      };
      let result: ProjectUpResult = state
        .hub
        .call(server, op, GATEWAY_TIMEOUT, Some(progress), cancel)
        .await?;
      ensure_running(
        &result,
        &format!("反向隧道 {project}"),
        &format!(
          "在 {server} 上 docker logs {project}-{}-1",
          if project == crate::link::SERVER_PROJECT {
            "frps"
          } else {
            "frpc"
          }
        ),
        &[],
      )?;
    }
    Step::TailscaleUp {
      server,
      reuse_state,
    } => {
      let (compose, hash) = crate::tailscale::deploy_compose(
        state,
        &snap,
        server,
        *reuse_state,
      )
      .await?;
      let result: ProjectUpResult = state
        .hub
        .call(
          server,
          AgentOp::ProjectUp(ProjectUp {
            image_pull_mode: None,
            local_images: Default::default(),
            project: crate::tailscale::PROJECT.to_string(),
            compose,
            hash,
            pull: snap.pull_policy(&world.servers[server])?,
            pull_missing_only: false,
            retire: None,
            rollback: false,
            pins: Default::default(),
            expected_images: Default::default(),
            no_start: false,
            trial: None,
            start_timeout_secs: None,
            readiness: None,
            init: None,
            networks: Default::default(),
            project_env: None,
            host_binds: Vec::new(),
            volume_owners: Default::default(),
            project_files: Vec::new(),
            workload_egress: false,
            refresh_files_from: None,
          }),
          GATEWAY_TIMEOUT,
          Some(progress),
          cancel,
        )
        .await?;
      ensure_running(
        &result,
        "Tailscale",
        &format!(
          "在 {server} 上 docker logs {}-tailscale-1",
          crate::tailscale::PROJECT
        ),
        &[],
      )?;
    }
    Step::LinkDown { server, project } => {
      state
        .hub
        .call::<serde_json::Value>(
          server,
          AgentOp::ProjectDown {
            project: project.clone(),
            purge: false,
          },
          SHORT_TIMEOUT,
          Some(progress),
          cancel,
        )
        .await?;
    }
    Step::GatewayDown {
      server,
      gateway,
      keep_tunnel,
      acme_domains,
    } => {
      gateway_down(
        state,
        &snap,
        run_id,
        (server, gateway, *keep_tunnel),
        &progress,
        cancel,
        crate::tunnel::destroy(
          state, &snap, gateway, &progress, cancel,
        ),
      )
      .await?;
      if !keep_tunnel && !acme_domains.is_empty() {
        crate::acme_dns::cleanup_txt(&snap, gateway, acme_domains)
          .await;
      }
    }
    Step::TunnelDelete {
      gateway,
      account,
      scope,
      tunnel_id,
    } => {
      if snap.tunnels.values().any(|t| {
        t.account == *account
          && t.scope == *scope
          && t.tunnel_id == *tunnel_id
      }) {
        return Err(ApiError::new(
          ErrorCode::PlanStale,
          "旧隧道仍在使用，先重新规划",
        ));
      }
      if world
        .gateways
        .get(gateway)
        .is_some_and(|g| g.spec.kind == GatewayKind::CloudflareTunnel)
        && snap
          .tunnels
          .get(gateway)
          .is_none_or(|t| t.config_hash.is_empty())
      {
        return Err(
          ApiError::new(
            ErrorCode::PlanStale,
            "新隧道尚未就绪，暂缓删除旧隧道",
          )
          .suggest("wharf plan"),
        );
      }
      if snap.gateway_has_external_dns(world, gateway) {
        return Err(ApiError::new(
          ErrorCode::PlanStale,
          format!("入口 {gateway} 仍有外部 DNS，暂缓删除旧隧道"),
        ));
      }
      crate::tunnel::destroy_ref(
        &snap, account, scope, tunnel_id, cancel,
      )
      .await?;
      let key = format!("{account}:{tunnel_id}");
      state
        .db
        .call(move |c| {
          crate::pending::clear(c, "tunnel_delete", &key)
        })
        .await?;
    }
    Step::DnsUpsert {
      hostname,
      account,
      spec,
      existing,
      extra,
      expected_gateway,
      verify_target,
    } => {
      if let Some(gateway) = expected_gateway {
        if manual_gateway != Some(gateway.as_str()) {
          let active = state
            .db
            .call(|c| crate::failover::load_active_from_conn(c))
            .await?;
          check_dns_gateway(world, &active, hostname, gateway)?;
        }
        if verify.unwrap_or(*verify_target)
          && let Some(route) = world.routes.get(hostname)
        {
          if spec.tunnel.is_none()
            && crate::planner::desired_record_at(
              &snap,
              world,
              &net,
              hostname,
              Some(gateway),
            )?
            .content
              != spec.content
          {
            return Err(
              ApiError::new(
                ErrorCode::PlanStale,
                format!(
                  "预验前发现 {hostname} 的 DNS 目标地址已变化"
                ),
              )
              .suggest("wharf plan"),
            );
          }
          let checked = crate::gateway_probe::verify_before_dns(
            state,
            &snap,
            &net,
            (hostname, &route.spec, gateway),
            cancel,
          )
          .await?;
          progress(format!(
            "改 DNS 前预验 {gateway}：{}",
            checked.detail
          ));
        }
      } else if world.routes.contains_key(hostname) {
        return Err(
          ApiError::new(
            ErrorCode::PlanStale,
            "旧计划缺少入口校验，请重新 plan",
          )
          .suggest("wharf plan"),
        );
      }
      let owner_id = world.dns_owner(hostname).ok_or_else(|| {
        ApiError::new(
          ErrorCode::PlanStale,
          format!("域名 {hostname} 已经没有路由或边缘应用使用"),
        )
      })?;
      if owner_id.starts_with("l4:")
        && crate::planner::desired_record_at(
          &snap, world, &net, hostname, None,
        )?
        .content
          != spec.content
      {
        return Err(
          ApiError::new(
            ErrorCode::PlanStale,
            format!("四层 TLS 域名 {hostname} 的目标 IP 已变化"),
          )
          .suggest("wharf plan"),
        );
      }
      let spec = resolve_dns_tunnel(&snap, spec)?;
      let account_row = find_account(&snap, account)?;
      let provider = snapshot::dns_provider(account_row)?;
      let owner = Owner { id: owner_id };
      progress(format!(
        "{hostname} → {} {}",
        spec.record_type, spec.content
      ));
      upsert_dns(
        state,
        provider.as_ref(),
        WriteGuard::new(run_id, account_row, hostname),
        &owner,
        &spec.to_provider(),
        (existing.as_ref(), extra),
        cancel,
      )
      .await?;
    }
    Step::DnsDelete {
      hostname,
      account,
      remote,
      owner,
    } => {
      let account_row = find_account(&snap, account)?;
      let provider = snapshot::dns_provider(account_row)?;
      let owner = owner.as_ref().map(|id| Owner { id: id.clone() });
      progress(format!(
        "删除 {hostname} 的记录 {}",
        remote.remote_id
      ));
      cancellable(
        cancel,
        WriteGuard::new(run_id, account_row, hostname).delete(
          state,
          provider.as_ref(),
          owner.as_ref(),
          remote,
          false,
        ),
      )
      .await?;
      remove_owned(state, account, remote).await?;
    }
    Step::DnsRecordUpsert {
      id,
      hostname,
      account,
      spec,
      existing,
      extra,
    } => {
      if !world.dns_records.contains_key(id) {
        return Err(ApiError::new(
          ErrorCode::PlanStale,
          format!("DNS 记录 {id} 已被移除"),
        ));
      }
      let account_row = find_account(&snap, account)?;
      let provider = snapshot::dns_provider(account_row)?;
      let owner = Owner {
        id: crate::dns_records::owner_id(id),
      };
      progress(format!(
        "{hostname} → {} {}",
        spec.record_type.as_str(),
        spec.content
      ));
      upsert_dns(
        state,
        provider.as_ref(),
        WriteGuard::new(run_id, account_row, hostname),
        &owner,
        &spec.to_provider(),
        (existing.as_ref(), extra),
        cancel,
      )
      .await?;
    }
    Step::DnsRecordDelete {
      id,
      hostname,
      account,
      remote,
      owner,
    } => {
      let account_row = find_account(&snap, account)?;
      let provider = snapshot::dns_provider(account_row)?;
      let owner = Owner { id: owner.clone() };
      progress(format!(
        "删除 {hostname}（{id}）的记录 {}",
        remote.remote_id
      ));
      cancellable(
        cancel,
        WriteGuard::new(run_id, account_row, hostname).delete(
          state,
          provider.as_ref(),
          Some(&owner),
          remote,
          false,
        ),
      )
      .await?;
      remove_owned(state, account, remote).await?;
    }
  }
  Ok(())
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
