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

pub(crate) mod gateway;
#[path = "apply/parallel.rs"]
mod parallel;
#[path = "apply/run_scope.rs"]
mod run_scope;

pub use run_scope::{
  PlanDetail, list_plans, list_runs, load_plan_for, load_run,
  load_run_for,
};
use run_scope::{StoredRun, persist};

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

/// 控制面重启时，把上次没执行完的记录标为失败，不留下"一直在执行"。
pub async fn recover(state: &AppState) -> Result<(), ApiError> {
  state.db.call(|c| db::interrupt_service_ops(c)).await?;
  let rows: Vec<(String, String)> = state
    .db
    .call(|c| {
      let mut stmt = c
        .prepare("SELECT id, body FROM runs WHERE status = 'running'
           AND NOT EXISTS (SELECT 1 FROM settings WHERE key IN ('cloud.firewall.' || runs.id, 'cloud.power.' || runs.id))")
        .map_err(sql_err)?;
      let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(sql_err)?;
      rows.collect::<Result<_, _>>().map_err(sql_err)
    })
    .await?;
  for (id, body) in rows {
    let mut stored: StoredRun =
      serde_json::from_str(&body).map_err(json_err)?;
    let run = &mut stored.run;
    for step in &mut run.steps {
      if matches!(
        step.status,
        StepStatus::Running | StepStatus::Pending
      ) {
        step.status = StepStatus::Skipped;
        step.error = Some(ApiError::new(
          ErrorCode::Cancelled,
          "控制面重启，执行中断",
        ));
      }
    }
    run.status = RunStatus::Failed;
    run.finished_at = Some(Utc::now());
    let data = state.data_dir.clone();
    let interrupted = id.clone();
    let _ = tokio::task::spawn_blocking(move || {
      crate::run_logs::seal_run_dir(&data, &interrupted)
    })
    .await;
    persist(state, &stored.run, stored.scope_services.as_deref())
      .await?;
    emit_deploy_event(
      state,
      &stored.run,
      stored.scope_services.unwrap_or_default(),
    )
    .await;
    tracing::warn!("执行记录 {id} 因控制面重启而中断");
  }
  Ok(())
}

// 有云端恢复日志的执行不能由普通中断处理判为失败。等控制面启动后再检查新连接。
pub async fn recover_cloud(
  state: &Arc<AppState>,
) -> Result<(), ApiError> {
  let pending = state
    .db
    .call(|c| {
      let mut pending = Vec::new();
      for (prefix, power) in
        [("cloud.firewall.", false), ("cloud.power.", true)]
      {
        pending.extend(
          db::settings_with_prefix(c, prefix)?
            .into_keys()
            .map(|id| (id, power)),
        );
      }
      Ok(pending)
    })
    .await?;
  for (id, power) in pending {
    let run = load_run(state, &id).await?;
    if run.status.finished() {
      clear_cloud(state, &id).await;
      continue;
    }
    let state = state.clone();
    let cancel = CancellationToken::new();
    let shared = Arc::new(Mutex::new(run));
    lock(&state.runs.active).insert(
      id.clone(),
      ActiveRun {
        deploy_connections: HashMap::new(),
        scope_services: None,
        run: shared.clone(),
        cancel: cancel.clone(),
      },
    );
    tokio::spawn(async move {
      let _write = loop {
        if let Some(w) =
          state.core_move.background_write("恢复云操作")
        {
          break w;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
      };
      let progress: ProgressFn = {
        let shared = shared.clone();
        Arc::new(move |line| {
          if let Some(step) = lock(&shared).steps.last_mut() {
            step.log.push(crate::log_redact::redact_text(&line));
            step.log_lines += 1;
          }
        })
      };
      let result = if power {
        crate::cloud::power::resume(&state, &id, progress, &cancel)
          .await
      } else {
        crate::cloud::firewall::resume(&state, &id, progress, &cancel)
          .await
      };
      let run = {
        let mut run = lock(&shared);
        run.status = if result.is_ok() {
          RunStatus::Succeeded
        } else {
          RunStatus::Failed
        };
        run.finished_at = Some(Utc::now());
        if let Some(step) = run.steps.last_mut() {
          step.status = if result.is_ok() {
            StepStatus::Done
          } else {
            StepStatus::Failed
          };
          step.error =
            result.err().map(crate::log_redact::redact_error);
          step.finished_at = Some(Utc::now());
        }
        run.clone()
      };
      if let Err(e) = persist(&state, &run, None).await {
        tracing::error!("恢复执行 {id} 写入失败：{e}");
      } else {
        clear_cloud(&state, &id).await;
      }
      lock(&state.runs.active).remove(&id);
      emit_deploy_event(&state, &run, vec![]).await;
    });
  }
  Ok(())
}

async fn clear_cloud(s: &AppState, id: &str) {
  let run = id.to_owned();
  if let Err(e) = s
    .db
    .call(move |c| {
      db::set_setting(c, &format!("cloud.power.{run}"), None)?;
      if !crate::cloud::firewall::is_unconfirmed(c, &run)? {
        db::set_setting(c, &format!("cloud.firewall.{run}"), None)?;
      }
      Ok(())
    })
    .await
  {
    tracing::error!("清理云操作 {id} 恢复记录失败：{e}");
  }
}

async fn emit_deploy_event(
  state: &AppState,
  run: &Run,
  services: Vec<String>,
) {
  let (kind, severity, label) = match run.status {
    RunStatus::Succeeded => ("deploy.succeeded", "info", "完成"),
    RunStatus::Failed => ("deploy.failed", "error", "失败"),
    RunStatus::Cancelled => ("deploy.cancelled", "warn", "已取消"),
    RunStatus::Running => return,
  };
  let subject = if services.len() == 1 {
    services[0].clone()
  } else {
    run.run_id.clone()
  };
  let summary = run
    .steps
    .iter()
    .find_map(|s| s.error.as_ref().map(|e| e.message.clone()))
    .unwrap_or_else(|| format!("共 {} 个步骤", run.steps.len()));
  let title = if services.is_empty() {
    format!("变更 {} {label}", run.run_id)
  } else {
    format!("部署 {} {label}", services.join("、"))
  };
  crate::events::emit(
    state,
    crate::events::EmitEvent {
      kind: kind.into(),
      subject,
      severity,
      title,
      summary,
      data: serde_json::json!({
        "run_id": run.run_id,
        "plan_id": run.plan_id,
        "actor": run.actor,
        "services": services,
        "steps": run.steps.len(),
      }),
    },
  )
  .await;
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

mod confirm;
#[path = "apply/retry.rs"]
mod retry;

pub(crate) use retry::record_changes as record_retry_changes;
pub use retry::retry_run;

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

fn check_service_action_agents(
  state: &AppState,
  c: &rusqlite::Connection,
  steps: &[StepPlan],
) -> Result<(), ApiError> {
  for entry in steps {
    match &entry.step {
      Step::CloneData { job } => job.check_agents(state)?,
      Step::RenameService { job } => {
        let world =
          crate::world::World::from_rows(db::all_resources(c)?)?;
        for server in world.servers.keys() {
          state.hub.service_copy_conn_id(server)?;
        }
        let row =
          world.services.get(&job.source).ok_or_else(|| {
            crate::api::service_not_found(&job.source)
          })?;
        state.hub.require_safe_migrate(&job.server)?;
        if row.spec.uses_runtime_options() {
          state.hub.runtime_options_conn_id(&job.server)?;
        }
      }
      Step::ResumeProtected { service, .. } => {
        let world =
          crate::world::World::from_rows(db::all_resources(c)?)?;
        let row = world
          .services
          .get(service)
          .ok_or_else(|| crate::api::service_not_found(service))?;
        state.hub.crash_guard_conn_id(&row.spec.server)?;
      }
      Step::TaskMove {
        task,
        from,
        to,
        migrate_data,
        expected_version,
        expected_created_at,
        ..
      } => {
        crate::tasks::data_move::check_apply_in_tx(
          state,
          c,
          task,
          from,
          to,
          *migrate_data,
          *expected_version,
          *expected_created_at,
        )?;
      }
      Step::TaskRestore {
        task,
        server,
        target,
        expected_version,
        expected_created_at,
        ..
      } => {
        crate::tasks::data_backup::check_restore_apply_in_tx(
          state,
          c,
          task,
          server,
          target,
          *expected_version,
          *expected_created_at,
        )?;
      }
      _ => {}
    }
  }
  Ok(())
}

pub(crate) fn require_fresh(
  c: &rusqlite::Connection,
  key: &db::CredentialsKey,
  plan: &Plan,
  account_refs: Option<&BTreeSet<String>>,
  base_instances: Option<&std::collections::BTreeMap<String, String>>,
  baseline_scope: Option<&BaselineScope>,
) -> Result<(), ApiError> {
  let base = &plan.base_versions;
  let scoped = baseline_scope
    .map(|scope| {
      let (world, net) = plan_baseline::load_world_and_net(c)?;
      let watched =
        plan_baseline::expand_watched(scope, &world, &net);
      Ok::<_, ApiError>((scope, world, net, watched))
    })
    .transpose()?;
  if let Some(i) = &plan.inputs {
    let now = match &scoped {
      Some((scope, world, net, _)) => db::inputs_scoped(
        c,
        key,
        world,
        net,
        account_refs,
        &scope.inputs,
      )?,
      None => db::inputs(c, key, account_refs)?,
    };
    if i != &now {
      return Err(ApiError::new(ErrorCode::PlanStale,
        "plan 之后机器之间的连通性、密钥或机器地址变了，直连还是走隧道、渲染出的配置可能和计划不一样")
        .suggest("wharf plan"));
    }
  }
  if let Some(expected) = base_instances {
    check_base_instances(c, expected)?;
  }
  let (mut now_versions, watched) = match scoped {
    Some((_, world, _, watched)) => (world.versions(), watched),
    None => {
      let versions = db::versions(c)?;
      let watched =
        base.keys().chain(versions.keys()).cloned().collect();
      (versions, watched)
    }
  };
  for key in base.keys() {
    if let Some(task) = key.strip_prefix("task/")
      && let Some(ver) = db::task_version(c, task)?
    {
      now_versions.insert(key.clone(), ver);
    }
  }
  let stale: Vec<_> = watched
    .into_iter()
    .filter(|k| base.get(k) != now_versions.get(k))
    .collect();
  if !stale.is_empty() {
    if plan.service_action.is_some() {
      return Err(
        ApiError::new(
          ErrorCode::PlanStale,
          "服务操作的计划基线发生变化",
        )
        .with_hint("重新执行原命令生成计划"),
      );
    }
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("plan 之后这些资源被修改过：{}", stale.join("、")),
      )
      .with_hint("重新 plan，确认新的差异后再 apply")
      .suggest("wharf plan"),
    );
  }
  Ok(())
}

fn enables_login_account(plan: &Plan) -> bool {
  let enabled = |v: Option<&serde_json::Value>| {
    v.and_then(|v| v.pointer("/sso/login/use_account"))
      .and_then(serde_json::Value::as_bool)
      == Some(true)
  };
  plan.items.iter().any(|item| {
    item.layer == Layer::Config
      && item.address.starts_with("route/")
      && !enabled(item.before.as_ref())
      && enabled(item.after.as_ref())
  })
}

pub(crate) fn require_login_account(
  plan: &Plan,
  admin: bool,
) -> Result<(), ApiError> {
  if !admin && enables_login_account(plan) {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "开启代登录使用应用账号需要 admin 权限",
    ));
  }
  Ok(())
}

fn check_base_instances(
  c: &rusqlite::Connection,
  expected: &std::collections::BTreeMap<String, String>,
) -> Result<(), ApiError> {
  let actual = db::service_instances(c)?;
  let rebuilt: Vec<_> = expected
    .iter()
    .filter(|(name, id)| {
      actual.get(*name).is_some_and(|actual| actual != *id)
    })
    .map(|(name, _)| name.as_str())
    .collect();
  if !rebuilt.is_empty() {
    return Err(ApiError::new(ErrorCode::PlanStale,
      format!("plan 之后这些服务已被删除并重建：{}，旧计划不能作用到新服务", rebuilt.join("、")))
      .with_hint("重新 plan，确认新的差异后再 apply").suggest("wharf plan"));
  }
  Ok(())
}

pub(crate) fn apply_writes(
  tx: &rusqlite::Transaction<'_>,
  plan: &Plan,
  writes: &[crate::db::Write],
  admin: bool,
  waiting: Option<(&AppState, &[StepPlan])>,
) -> Result<crate::rules::lifecycle::Changes, ApiError> {
  apply_writes_with_key(tx, None, plan, writes, admin, waiting)
}

pub(crate) fn apply_writes_with_key(
  tx: &rusqlite::Transaction<'_>,
  key: Option<&db::CredentialsKey>,
  plan: &Plan,
  writes: &[crate::db::Write],
  admin: bool,
  waiting: Option<(&AppState, &[StepPlan])>,
) -> Result<crate::rules::lifecycle::Changes, ApiError> {
  let current =
    crate::world::World::from_rows(db::all_resources(tx)?)?;
  crate::secret_policy::require_apply(plan, &current, admin)?;
  let reserved = crate::pending::load(tx)?.clones;
  crate::crash_guard::check_writes(tx, writes)?;
  for write in writes {
    if matches!(write, Write::UpsertSecret { .. }) && !admin {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "写入登录保护账号需要 admin 权限",
      ));
    }
    if matches!(write, Write::SetRouteSsoAccount { .. }) && !admin {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "绑定代登录默认应用账号需要 admin 权限",
      ));
    }
    if let Write::Upsert { kind, name, .. } = write
      && kind == crate::world::KIND_SERVICE
      && reserved.contains(name)
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "克隆目标仍由原执行保留",
      ));
    }
    db::apply_write_with_key(tx, key, write)?;
    match write {
      Write::Delete { kind, name }
        if kind == crate::world::KIND_SERVICE =>
      {
        crate::heal::reset_notice(tx, name)?;
      }
      Write::Upsert {
        kind, name, spec, ..
      } if kind == crate::world::KIND_SERVICE
        && spec
          .get("stopped")
          .and_then(serde_json::Value::as_bool)
          == Some(true) =>
      {
        crate::heal::reset_notice(tx, name)?;
      }
      _ => {}
    }
    if let Write::Upsert { kind, name, .. } = write
      && kind == crate::world::KIND_SERVICE
      && !current.services.contains_key(name)
    {
      crate::pending::clear_service(tx, name, true)?;
      tx.execute("DELETE FROM cleanups WHERE service = ?1", [name])
        .map_err(sql_err)?;
    }
  }
  let desired =
    crate::world::World::from_rows(db::all_resources(tx)?)?;
  crate::secret_policy::validate_restrictions(
    &desired,
    &crate::secret_restrictions::load(tx)?,
  )?;
  desired.validate_against(&current)?;
  // 动作密钥不看值的版本，但生成计划到落库之间不能被删掉。
  for (name, row) in &desired.services {
    if let Some(secret) =
      crate::secret_policy::action_secret(&row.spec)
      && current.services.get(name).and_then(|old| {
        crate::secret_policy::action_secret(&old.spec)
      }) != Some(secret)
      && !tx
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
          [secret],
          |r| r.get::<_, bool>(0),
        )
        .map_err(sql_err)?
    {
      return Err(ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {name} 的动作密钥已删除，请重新生成计划"),
      ));
    }
  }
  crate::variables::validate_removals(&current, &desired)?;
  crate::egress::validate_api_via(
    &current,
    &desired,
    db::setting(tx, crate::egress::API_VIA)?.as_deref(),
  )?;
  crate::link::validate_new_admin_port_bindings(&current, &desired)?;
  crate::edge::validate_owners(&current, &desired)?;
  crate::secret_policy::validate_accounts(
    &desired,
    &crate::app_accounts::account_links(tx)?,
  )?;
  for (host, new_route) in &desired.routes {
    if new_route.spec.dns == RouteDnsMode::Manual
      && let Some(old_route) = current.routes.get(host)
      && old_route.spec.dns != RouteDnsMode::Manual
    {
      tx.execute(
        "DELETE FROM owned_records WHERE route_id = ?1",
        [&old_route.id],
      )
      .map_err(sql_err)?;
    }
  }
  if let Some((state, steps)) = waiting {
    for step in steps {
      let (service, destination) = match &step.step {
        Step::VolumeSync { service, to, .. } => (service, Some(to)),
        Step::ServiceUp { service, .. }
        | Step::ServiceStart { service, .. }
        | Step::Rebuild { service, .. } => (service, None),
        _ => continue,
      };
      if let Some(row) = desired.services.get(service)
        && !row.spec.stopped
      {
        crate::wait_for::require_agent(
          state,
          destination.unwrap_or(&row.spec.server),
          &row.spec,
        )?;
      }
    }
  }
  Ok(crate::rules::lifecycle::Changes::between(
    &current, &desired,
  ))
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

pub async fn start_task_by(
  state: Arc<AppState>,
  title: String,
  step: Step,
  actor: Option<String>,
) -> Result<ApplyResponse, ApiError> {
  let guard = lock_task(&state, &step, &title).await?;
  start_task_locked(state, title, step, actor, guard).await
}

pub(crate) async fn lock_task(
  state: &AppState,
  step: &Step,
  title: &str,
) -> Result<OpLockGuard, ApiError> {
  let spec = match step {
    Step::Backup { service, .. } => LockSpec::Backup(service.clone()),
    Step::TaskBackup { task, .. } => {
      LockSpec::Backup(crate::tasks::data_backup::repo_name(task))
    }
    Step::TaskRestore { task, .. } => {
      LockSpec::apply([crate::tasks::data_backup::repo_name(task)])
    }
    Step::CoreBackup { .. }
    | Step::BackupMove { is_core: true, .. } => LockSpec::CoreBackup,
    Step::BackupMove { service, .. } => {
      LockSpec::Backup(service.clone())
    }
    Step::CleanupArchive { entry, .. } => entry
      .service
      .as_ref()
      .map_or(LockSpec::CoreMaintenance, |service| {
        LockSpec::Cleanup(service.clone())
      }),
    Step::Prune {
      restore_days: Some(_),
      ..
    } => LockSpec::Global,
    _ => LockSpec::apply(run_scope::step_services(step)),
  };
  let guard = state.locks.acquire(spec, title)?;
  if !matches!(
    step,
    Step::CrashStop { .. } | Step::ResumeProtected { .. }
  ) {
    for service in run_scope::step_services(step) {
      crate::crash_guard::require_task_idle(state, &service).await?;
    }
  }
  match step {
    Step::BackupMove { from, to, .. } => {
      guard.reserve_backup_target(from.clone())?;
      guard.reserve_backup_target(to.clone())?;
    }
    Step::CoreBackup { .. } => {
      let snap = snapshot::load(&state.db).await?;
      crate::backup_move::require_idle(
        &snap,
        crate::core_backup::REPO,
      )?;
    }
    Step::Backup { service, .. } => {
      let snap = snapshot::load(&state.db).await?;
      crate::backup_move::require_idle(&snap, service)?;
      guard.reserve_backup_target(crate::backup::service_target(
        &snap, service,
      )?)?;
    }
    Step::TaskBackup { task, .. } => {
      guard.reserve_backup_target(
        crate::tasks::data_backup::task_target_for_backup(
          state, task,
        )
        .await?,
      )?;
    }
    Step::TaskRestore { target, .. } => {
      guard.reserve_backup_target(target.clone())?;
    }
    Step::Restore {
      service, target, ..
    } => {
      let snap = snapshot::load(&state.db).await?;
      let target = crate::backup::restore_target(
        state,
        &snap,
        service,
        target.as_deref(),
      )
      .await?;
      guard.reserve_backup_target(target)?;
    }
    Step::CleanupData { service, .. } => {
      guard.reserve_cleanup_path(format!("/srv/{service}").into())?;
    }
    Step::CleanupArchive { entry, .. } => {
      guard.reserve_cleanup_path(entry.target.clone().into())?;
    }
    _ => {}
  }
  Ok(guard)
}

pub(crate) async fn start_task_locked(
  state: Arc<AppState>,
  title: String,
  step: Step,
  actor: Option<String>,
  guard: OpLockGuard,
) -> Result<ApplyResponse, ApiError> {
  let (response, task) =
    spawn_task(state, title, step, actor, guard).await?;
  drop(task);
  Ok(response)
}

pub(crate) async fn run_cleanup_archive(
  state: Arc<AppState>,
  server: String,
  entry: wharf_api_types::agent::AgentCleanupEntry,
) -> Result<(), ApiError> {
  let title = format!("清理 {server} 上的到期留底 {}", entry.display);
  let step = Step::CleanupArchive { server, entry };
  let guard = lock_task(&state, &step, &title).await?;
  let (_, task) = spawn_task(
    state,
    title,
    step,
    Some(crate::data_cleanup::AUTO_ACTOR.into()),
    guard,
  )
  .await?;
  task.await.map_err(|e| {
    ApiError::internal(format!("到期清理任务中断：{e}"))
  })?;
  Ok(())
}

pub(crate) async fn spawn_task(
  state: Arc<AppState>,
  title: String,
  step: Step,
  actor: Option<String>,
  guard: OpLockGuard,
) -> Result<(ApplyResponse, tokio::task::JoinHandle<()>), ApiError> {
  let scope = Some(run_scope::step_services(&step));
  let replayable = !matches!(
    &step,
    Step::CoreBackup { .. }
      | Step::TaskBackup { .. }
      | Step::TaskRestore { .. }
      | Step::CleanupData { .. }
      | Step::CleanupArchive { .. }
  );
  let steps = vec![StepPlan {
    items: vec![],
    title,
    step,
  }];
  let run = Run {
    run_id: crate::world::new_id("r"),
    plan_id: String::new(),
    actor,
    retry_of: None,
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  };
  let run_id = run.run_id.clone();
  let stored = run.clone();
  let stored_steps = replayable.then(|| steps.clone());
  let scope_services = scope.clone();
  state
    .db
    .call_credentials(move |c, key| {
      let meta = stored_steps
        .map(|steps| {
          retry::RetryMeta::capture(
            c,
            key,
            (steps, 0),
            None,
            vec![],
            None,
            None,
          )
        })
        .transpose()?;
      insert_task_run(
        c,
        &stored,
        scope_services.as_deref(),
        meta.as_ref(),
      )
    })
    .await?;
  let task =
    spawn_run(state, run, scope, steps, (None, Some(false)), guard);
  Ok((ApplyResponse { run_id }, task))
}

pub(crate) async fn run_batch_sync(
  state: Arc<AppState>,
  steps: Vec<StepPlan>,
  guard: OpLockGuard,
  manual: Option<(&str, &crate::auth::Auth)>,
) -> Result<(String, Vec<RunStep>, OpLockGuard), ApiError> {
  let scope_services = manual
    .and_then(|(_, auth)| auth.services.as_ref())
    .map(|services| services.iter().cloned().collect::<Vec<_>>());
  let manual_gateway = manual.map(|(gateway, _)| gateway.to_string());
  let run = Run {
    run_id: crate::world::new_id("r"),
    plan_id: String::new(),
    actor: Some(manual.map_or_else(
      || "主备切换".into(),
      |(_, auth)| format_actor(auth),
    )),
    retry_of: None,
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  };
  guard.set_run(&run.run_id);
  let stored = run.clone();
  let scope = scope_services.clone();
  state
    .db
    .call(move |c| {
      insert_task_run(c, &stored, scope.as_deref(), None)
    })
    .await?;
  let cancel = CancellationToken::new();
  let shared = Arc::new(Mutex::new(run));
  lock(&state.runs.active).insert(
    lock(&shared).run_id.clone(),
    ActiveRun {
      deploy_connections: HashMap::new(),
      scope_services,
      run: shared.clone(),
      cancel: cancel.clone(),
    },
  );
  let guard = execute(
    state,
    shared.clone(),
    steps,
    (0, true, Some(false), manual_gateway),
    None,
    cancel,
    (guard, vec![]),
  )
  .await
  .expect("独立 DNS 步骤保留执行锁");
  let run = lock(&shared);
  Ok((run.run_id.clone(), run.steps.clone(), guard))
}

fn pending_run_step(step: &StepPlan) -> RunStep {
  RunStep {
    items: step.items.clone(),
    title: step.title.clone(),
    status: StepStatus::Pending,
    log: vec![],
    log_lines: 0,
    log_truncated: false,
    error: None,
    started_at: None,
    finished_at: None,
  }
}

fn insert_task_run(
  c: &rusqlite::Connection,
  run: &Run,
  scope: Option<&[String]>,
  meta: Option<&retry::RetryMeta>,
) -> Result<(), ApiError> {
  let body = run_scope::encode(run, scope)?;
  let meta = meta
    .map(serde_json::to_string)
    .transpose()
    .map_err(json_err)?;
  c.execute(
    "INSERT INTO runs (id, plan_id, status, body, started_at, actor, retry_of, retry_meta) VALUES (?1, ?2, 'running', ?3, ?4, ?5, ?6, ?7)",
    params![run.run_id, run.plan_id, body, now_ms(), run.actor, run.retry_of, meta],
  ).map_err(sql_err)?;
  Ok(())
}

fn silence_steps(
  guard: &OpLockGuard,
  steps: &[StepPlan],
  actor: Option<&str>,
) {
  let targets = crate::rules::op_silence::steps_scope(steps);
  if targets.is_empty() {
    return;
  }
  let title =
    steps.first().map_or("执行计划", |step| step.title.as_str());
  let reason = actor
    .map_or_else(|| title.to_string(), |a| format!("{a}：{title}"));
  guard.silence_alerts(targets, reason);
}

fn spawn_run(
  state: Arc<AppState>,
  run: Run,
  scope_services: Option<Vec<String>>,
  steps: Vec<StepPlan>,
  (actor, verify): (
    Option<crate::security_receipt::Actor>,
    Option<bool>,
  ),
  guard: OpLockGuard,
) -> tokio::task::JoinHandle<()> {
  let run_id = run.run_id.clone();
  guard.set_run(&run_id);
  silence_steps(&guard, &steps, run.actor.as_deref());
  let cancel = CancellationToken::new();
  let shared = Arc::new(Mutex::new(run));
  lock(&state.runs.active).insert(
    run_id,
    ActiveRun {
      deploy_connections: HashMap::new(),
      scope_services,
      run: shared.clone(),
      cancel: cancel.clone(),
    },
  );
  tokio::spawn(async move {
    execute(
      state,
      shared,
      steps,
      (0, false, verify, None),
      actor,
      cancel,
      (guard, vec![]),
    )
    .await;
  })
}

#[allow(clippy::too_many_arguments)]
async fn execute_step_body(
  state: Arc<AppState>,
  run: Arc<Mutex<Run>>,
  run_id: String,
  step: StepPlan,
  index: usize,
  scope_services: Option<Vec<String>>,
  verify: Option<bool>,
  manual_gateway: Option<String>,
  actor: Option<crate::security_receipt::Actor>,
  cancel: CancellationToken,
  cleanup_guard: Option<OpLockGuard>,
) -> (bool, Option<String>) {
  let writer =
    Arc::new(Mutex::new(Some(crate::run_logs::StepLogWriter::open(
      &state.data_dir,
      &run_id,
      index,
    ))));
  let progress: ProgressFn = {
    let run = run.clone();
    let writer = writer.clone();
    Arc::new(move |line: String| {
      if let Some(writer) = lock(&writer).as_mut() {
        append_step_log(&mut lock(&run).steps[index], writer, &line);
      }
    })
  };
  tracing::info!("[{run_id}] {}", step.title);
  let started = std::time::Instant::now();
  let op = service_op(&step.step);
  if let Some((service, action)) = op {
    record_op(
      &state,
      service,
      action,
      &run_id,
      OpStatus::Running,
      None,
    )
    .await;
  }
  let result = match &step.step {
    Step::CleanupData {
      service,
      server,
      instance_id,
    } => match crate::jobs::auto_cleanup_enabled(&state).await {
      Ok(true) => {
        crate::jobs::cleanup_data(
          &state,
          (service, server, instance_id.as_deref()),
          progress,
          &cancel,
          cleanup_guard.expect("清理任务必须先持有 apply 锁"),
        )
        .await
      }
      Ok(false) => {
        progress("自动清理已暂停".into());
        Ok(())
      }
      Err(e) => Err(e),
    },
    Step::CleanupArchive { server, entry } => {
      crate::data_cleanup::expire_archive(
        &state,
        server,
        entry.clone(),
        progress,
        &cancel,
      )
      .await
    }
    _ => {
      run_step_with_dns(
        &state,
        &run_id,
        &step.step,
        progress,
        &cancel,
        (verify, manual_gateway.as_deref(), true),
      )
      .await
    }
  };
  if let Step::Cloud { operation } = &step.step
    && let Some(server) = operation.rotating_server()
    && let Ok(snap) = snapshot::load(&state.db).await
  {
    crate::ip_acl::observe_server_public_ip(
      state.clone(),
      server.into(),
      snap.net(&snap.world).public_ip.get(server).cloned(),
    );
  }
  let result = if matches!(
    step.step,
    Step::CleanupData { .. } | Step::CleanupArchive { .. }
  ) {
    let audit = crate::data_cleanup::audit_auto_cleanup(
      &state,
      &run_id,
      &step.title,
      result.is_ok(),
    )
    .await;
    result.and(audit)
  } else {
    result
  };
  let result = match result {
    Ok(()) => crate::pending::finish_step(&state, &step.step).await,
    Err(e) => Err(e),
  };
  let finished_log = lock(&writer).take();
  if let Some(writer) = finished_log {
    let _ =
      tokio::task::spawn_blocking(move || writer.finish()).await;
  }
  crate::security_receipt::completed_step(
    &state,
    actor.as_ref(),
    &step.step,
    &result,
  )
  .await;
  if result.is_ok() {
    match &step.step {
      Step::ServiceUp { service, .. }
      | Step::Rebuild { service, .. } => {
        crate::heal::clear(&state, service).await;
        crate::auto_update::clear_failed(&state, service).await;
      }
      Step::ServiceRestart { service, .. }
        if !step
          .title
          .starts_with(crate::heal::AUTO_RESTART_TITLE) =>
      {
        crate::heal::clear(&state, service).await;
      }
      Step::GatewaySync { gateway, .. } => {
        crate::heal::clear_gateway(&state, gateway).await;
      }
      Step::LinkUp {
        server, project, ..
      } => {
        crate::heal::clear_infra(&state, server, project).await;
      }
      Step::TailscaleUp { server, .. } => {
        crate::heal::clear_infra(
          &state,
          server,
          crate::tailscale::PROJECT,
        )
        .await;
      }
      _ => {}
    }
  }
  let mut deployed_service = None;
  if let Some((service, action)) = op {
    let (status, error) = match &result {
      Ok(()) => (OpStatus::Succeeded, None),
      Err(e) => (
        OpStatus::Failed,
        Some(crate::log_redact::redact_text(&e.message)),
      ),
    };
    if result.is_ok()
      && matches!(
        step.step,
        Step::ServiceUp { .. } | Step::Rebuild { .. }
      )
    {
      deployed_service = Some(service.to_string());
      if matches!(step.step, Step::ServiceUp { .. })
        && let Ok(snap) = snapshot::load(&state.db).await
        && let Some(server) =
          snapshot::service_runtime_server(&snap, service)
      {
        crate::service_monitor::sync_watches(&state, Some(server))
          .await;
      }
    }
    record_op(&state, service, action, &run_id, status, error).await;
  }
  crate::metrics::step_done(
    &state,
    &step.step,
    started.elapsed(),
    result.is_ok(),
  )
  .await;
  let step_failed = {
    let mut r = lock(&run);
    let s = &mut r.steps[index];
    s.finished_at = Some(Utc::now());
    match result {
      Ok(()) => {
        s.status = StepStatus::Done;
        false
      }
      Err(e) => {
        let e = crate::log_redact::redact_error(e);
        tracing::warn!("[{run_id}] {} 失败：{e}", step.title);
        s.status = StepStatus::Failed;
        s.error = Some(e);
        true
      }
    }
  };
  let snapshot_run = lock(&run).clone();
  let _ =
    persist(&state, &snapshot_run, scope_services.as_deref()).await;
  crate::views::refresh_live_soon(state);
  (step_failed, deployed_service)
}

async fn execute(
  state: Arc<AppState>,
  run: Arc<Mutex<Run>>,
  steps: Vec<StepPlan>,
  (offset, independent, verify, manual_gateway): (
    usize,
    bool,
    Option<bool>,
    Option<String>,
  ),
  actor: Option<crate::security_receipt::Actor>,
  cancel: CancellationToken,
  (guard, task_guards): (OpLockGuard, Vec<crate::tasks::RunGuard>),
) -> Option<OpLockGuard> {
  let mut guard = Some(guard);
  let run_id = lock(&run).run_id.clone();
  let mut failed = false;
  let scope_services = lock(&state.runs.active)
    .get(&run_id)
    .and_then(|a| a.scope_services.clone());
  let world = state
    .db
    .call(|c| crate::world::World::from_rows(db::all_resources(c)?))
    .await
    .unwrap_or_default();
  let batches = parallel::plan_batches(&steps, &world);
  // 部署过服务就重新查一次版本，免得页面还按旧镜像提示升级。
  let mut deployed = std::collections::BTreeSet::new();
  for batch in batches {
    if (failed && !independent) || cancel.is_cancelled() {
      let mut r = lock(&run);
      for i in batch {
        r.steps[offset + i].status = StepStatus::Skipped;
      }
      continue;
    }
    let started_at = Utc::now();
    {
      let mut r = lock(&run);
      for &i in &batch {
        r.steps[offset + i].status = StepStatus::Running;
        r.steps[offset + i].started_at = Some(started_at);
      }
    }
    let snapshot_run = lock(&run).clone();
    let _ =
      persist(&state, &snapshot_run, scope_services.as_deref()).await;
    if batch.len() == 1 {
      let i = batch[0];
      let cleanup_guard =
        matches!(steps[i].step, Step::CleanupData { .. })
          .then(|| guard.take())
          .flatten();
      let (step_failed, svc) = execute_step_body(
        state.clone(),
        run.clone(),
        run_id.clone(),
        steps[i].clone(),
        offset + i,
        scope_services.clone(),
        verify,
        manual_gateway.clone(),
        actor.clone(),
        cancel.clone(),
        cleanup_guard,
      )
      .await;
      if step_failed {
        failed = true;
      }
      if let Some(svc) = svc {
        deployed.insert(svc);
      }
    } else {
      let mut set = tokio::task::JoinSet::new();
      for i in batch {
        set.spawn(execute_step_body(
          state.clone(),
          run.clone(),
          run_id.clone(),
          steps[i].clone(),
          offset + i,
          scope_services.clone(),
          verify,
          manual_gateway.clone(),
          actor.clone(),
          cancel.clone(),
          None,
        ));
      }
      while let Some(res) = set.join_next().await {
        match res {
          Ok((step_failed, svc)) => {
            if step_failed {
              failed = true;
            }
            if let Some(svc) = svc {
              deployed.insert(svc);
            }
          }
          Err(err) => {
            tracing::error!("[{run_id}] 并发步骤任务异常：{err}");
            failed = true;
          }
        }
      }
    }
  }
  if failed || cancel.is_cancelled() {
    recover_skipped_migrations(&state, &run, &steps, offset).await;
  }
  let final_run = {
    let mut r = lock(&run);
    r.status = if cancel.is_cancelled() {
      RunStatus::Cancelled
    } else if failed {
      RunStatus::Failed
    } else {
      RunStatus::Succeeded
    };
    r.finished_at = Some(Utc::now());
    r.clone()
  };
  if let Some(guard) = &guard {
    guard.finish_silence(final_run.status == RunStatus::Succeeded);
  }
  if let Err(e) =
    persist(&state, &final_run, scope_services.as_deref()).await
  {
    tracing::error!("保存执行记录 {run_id} 失败：{e}");
  } else if steps
    .iter()
    .any(|step| matches!(step.step, Step::Cloud { .. }))
  {
    clear_cloud(&state, &run_id).await;
  }
  let event_services: Vec<String> = steps
    .iter()
    .flat_map(|s| run_scope::step_services(&s.step))
    .chain(scope_services.into_iter().flatten())
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
  emit_deploy_event(&state, &final_run, event_services).await;
  lock(&state.runs.active).remove(&run_id);
  tracing::info!("[{run_id}] 结束：{:?}", final_run.status);
  drop(task_guards);
  if !independent {
    drop(guard.take());
  }
  crate::armed_apply::on_run_finished(
    state.clone(),
    run_id.clone(),
    final_run.status,
  );
  crate::dns_check::after_apply(
    state.clone(),
    &steps,
    &final_run.steps[offset..],
  );
  if !deployed.is_empty() {
    tokio::spawn(async move {
      crate::updates::refresh_services(&state, deployed).await
    });
  }
  if independent { guard } else { None }
}

async fn recover_skipped_migrations(
  state: &AppState,
  run: &Arc<Mutex<Run>>,
  steps: &[StepPlan],
  offset: usize,
) {
  let snap = match snapshot::load(&state.db).await {
    Ok(snap) => snap,
    Err(e) => {
      tracing::warn!("读取待恢复的迁移失败：{e}");
      return;
    }
  };
  for (i, step) in steps.iter().enumerate() {
    let Step::ServiceUp {
      service,
      instance_id,
      ..
    } = &step.step
    else {
      continue;
    };
    let index = offset + i;
    if lock(run).steps[index].status != StepStatus::Skipped
      || check_step_instance(
        &snap.world,
        service,
        instance_id.as_deref(),
      )
      .is_err()
    {
      continue;
    }
    let Some(m) = snap.pending.migrations.get(service).filter(|m| {
      m.phase != crate::pending::MigratePhase::UpDone
        && m.payload.source_stopped
    }) else {
      continue;
    };
    let run = run.clone();
    let progress: ProgressFn = Arc::new(move |message| {
      lock(&run).steps[index]
        .log
        .push(crate::log_redact::redact_text(&message));
    });
    if crate::migrate::restart_source(
      state,
      &m.payload.from,
      service,
      &progress,
    )
    .await
      && let Err(e) =
        crate::migrate::reset_after_restart(state, service).await
    {
      progress(format!("源机已启动，更新迁移状态失败：{e}"));
    }
  }
}

/// 会改变服务现状的步骤，记进服务状态的"执行"一层。
pub(crate) fn append_step_log(
  step: &mut RunStep,
  writer: &mut crate::run_logs::StepLogWriter,
  line: &str,
) {
  let line = crate::log_redact::redact_text(line);
  for line in line.lines().chain(line.is_empty().then_some("")) {
    step.log_lines = step.log_lines.saturating_add(
      crate::run_logs::omitted_lines(line).unwrap_or(1),
    );
    writer.append(line);
    step.log.push(line.to_string());
  }
  if step.log.len() > MAX_LOG_LINES {
    step.log.drain(..step.log.len() - MAX_LOG_LINES);
    step.log_truncated = true;
  }
}

fn service_op(step: &Step) -> Option<(&str, &'static str)> {
  match step {
    Step::ServiceUp { service, .. } => Some((service, "部署")),
    Step::ServiceLimitsUpdate { job, .. } => {
      Some((&job.project, "原地更新资源上限"))
    }
    Step::Rebuild { service, .. } => Some((service, "重新构建")),
    Step::ServiceStop { service, .. } => Some((service, "停止")),
    Step::ServiceStart { service, .. } => Some((service, "启动")),
    Step::ServiceRestart { service, .. } => Some((service, "重启")),
    Step::ProjectRecover {
      service: Some(service),
      ..
    } => Some((service, "自愈")),
    Step::VolumeSync { service, .. } => Some((service, "迁移数据")),
    Step::AdoptData { job, .. } => Some((&job.service, "收编数据")),
    Step::Restore { service, .. } => Some((service, "恢复")),
    Step::ServiceDown { service, .. } => Some((service, "删除")),
    Step::PubSvcRevoke { service, .. } => {
      Some((service, "回收公共服务凭据"))
    }
    _ => None,
  }
}

/// 计划时的产物指纹和现在渲染的不一致：说明计划之后有东西变了，
/// 现在下发的和用户看过的不一样，重新 plan 再确认。
pub(crate) fn check_expect(
  expect: Option<&str>,
  current: &str,
  what: &str,
) -> Result<(), ApiError> {
  let Some(expect) = expect else {
    // 旧计划没有指纹，照常执行。
    return Ok(());
  };
  if expect == current {
    return Ok(());
  }
  Err(
    ApiError::new(
      ErrorCode::PlanStale,
      format!(
        "{what} 的配置在 plan 之后变了，现在下发的会和计划里看过的不一样"
      ),
    )
    .with_hint("重新 plan，确认新的差异后再 apply")
    .suggest("wharf plan"),
  )
}

/// 失败只记日志：状态显示不全不影响执行本身。
async fn record_op(
  state: &AppState,
  service: &str,
  action: &str,
  run_id: &str,
  status: OpStatus,
  error: Option<String>,
) {
  let service = service.to_string();
  let op = LastOp {
    action: action.to_string(),
    run_id: run_id.to_string(),
    status,
    at: Utc::now(),
    error,
  };
  let result = state
    .db
    .call(move |c| db::set_service_op(c, &service, &op))
    .await;
  if let Err(e) = result {
    tracing::warn!("记录服务操作失败：{e}");
  }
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

fn ensure_created(
  result: &ProjectUpResult,
  service: &str,
) -> Result<(), ApiError> {
  if result.containers.is_empty()
    || result.containers.iter().any(|c| c.state == "running")
  {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("服务 {service} 创建后没有容器或容器仍在运行"),
    ));
  }
  Ok(())
}

async fn gateway_down(
  state: &AppState,
  snap: &snapshot::Snapshot,
  run_id: &str,
  (server, gateway, keep_tunnel): (&str, &str, bool),
  progress: &ProgressFn,
  cancel: &CancellationToken,
  destroy: impl std::future::Future<Output = Result<(), ApiError>> + Send,
) -> Result<(), ApiError> {
  let world = &snap.world;
  let current_server =
    world.gateways.get(gateway).map(|g| g.spec.server.as_str());
  let keep_tunnel = keep_tunnel || current_server.is_some();
  let key = format!("{gateway}@{server}");
  let mut deferred = false;
  if current_server != Some(server) {
    let down = if state.hub.is_online(server) {
      state
        .hub
        .call::<serde_json::Value>(
          server,
          AgentOp::ProjectDown {
            project: gateway_project(gateway),
            purge: false,
          },
          SHORT_TIMEOUT,
          Some(progress.clone()),
          cancel,
        )
        .await
        .map(|_| ())
    } else {
      Err(ApiError::new(
        ErrorCode::AgentOffline,
        format!("服务器 {server} 不在线，无法停止旧网关容器"),
      ))
    };
    if let Err(e) = down {
      if e.code == ErrorCode::AgentOffline
        && !keep_tunnel
        && snap.tunnels.contains_key(gateway)
      {
        progress(format!("服务器 {server} 离线，继续删除远端隧道"));
        deferred = world.servers.contains_key(server);
      } else if e.code != ErrorCode::AgentOffline
        || world.servers.contains_key(server)
      {
        return Err(e.with_hint(
          "机器恢复在线后重新运行 wharf plan --apply 清理旧网关",
        ));
      }
    }
    if !keep_tunnel {
      destroy.await?;
    }
  }
  let payload = crate::pending::GatewayDownPayload {
    gateway: gateway.into(),
    server: server.into(),
    keep_tunnel: true,
  };
  let run_id = run_id.to_string();
  state
    .db
    .call(move |c| {
      if deferred {
        crate::pending::put_gateway_down(c, (&run_id, ""), &payload)
      } else {
        crate::pending::clear(c, "gateway_down", &key)
      }
    })
    .await?;
  Ok(())
}

async fn service_restart(
  state: &AppState,
  server: &str,
  service: &str,
  container: Option<&str>,
  scheduled: bool,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let (conn, timeout) = if scheduled {
    let conn = state.hub.scheduled_restart_conn_id(server)?;
    let grace = project_grace(state, server, service).await?;
    if grace.is_some_and(|n| n > 150)
      && state
        .hub
        .deploy_v2_conn_id(server, "超过 150 秒的优雅停机超时")?
        != conn
    {
      return Err(crate::hub::offline(server));
    }
    (
      Some(conn),
      stop_rpc_timeout(Duration::from_secs(240), grace),
    )
  } else {
    (
      container
        .map(|_| state.hub.exec_v2_conn_id(server, "重启单个子容器"))
        .transpose()?,
      Duration::from_secs(240),
    )
  };
  let mut result: ProjectUpResult =
    if conn.is_some() || state.hub.supports_safe_gateway(server) {
      state
        .hub
        .call_optional_bound(
          server,
          conn,
          AgentOp::ProjectRestart {
            project: service.into(),
            container: container.map(str::to_string),
          },
          timeout,
          Some(progress.clone()),
          cancel,
        )
        .await?
    } else {
      project_stop_start(
        state, server, service, false, progress, cancel,
      )
      .await?;
      progress("已停止，正在重新启动".into());
      let resume = CancellationToken::new();
      project_stop_start(
        state, server, service, true, progress, &resume,
      )
      .await?;
      let mut status = snapshot::project_status(
        &state.hub,
        server,
        vec![service.into()],
        SHORT_TIMEOUT,
      )
      .await?;
      ProjectUpResult {
        containers: status
          .remove(service)
          .map_or_else(Vec::new, |s| s.containers),
        images: vec![],
        warnings: vec![],
        retired: vec![],
      }
    };
  if let Some(c) = container {
    result
      .containers
      .retain(|info| info.service == c && !info.foreign);
    if result.containers.is_empty()
      || result.containers.iter().any(|info| !info.is_running())
    {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          format!("子容器 {service}/{c} 未进入运行态"),
        )
        .suggest(format!(
          "wharf service logs {service} --container {c}"
        )),
      );
    }
  }
  ensure_running(
    &result,
    service,
    &format!("wharf service logs {service}"),
    &[],
  )
}

async fn project_recover(
  state: &AppState,
  server: &str,
  project: &str,
  service: Option<&str>,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  if !state.hub.supports_project_recover(server) {
    if let Some(svc) = service {
      return service_restart(
        state, server, svc, None, false, progress, cancel,
      )
      .await;
    }
    if state.hub.supports_safe_gateway(server) {
      let result: ProjectUpResult = state
        .hub
        .call(
          server,
          AgentOp::ProjectRestart {
            project: project.into(),
            container: None,
          },
          Duration::from_secs(240),
          Some(progress.clone()),
          cancel,
        )
        .await?;
      return ensure_running(&result, project, "", &[]);
    }
    project_stop_start(
      state, server, project, false, progress, cancel,
    )
    .await?;
    let resume = CancellationToken::new();
    project_stop_start(
      state, server, project, true, progress, &resume,
    )
    .await?;
    return Ok(());
  }
  let result: ProjectUpResult = state
    .hub
    .call(
      server,
      AgentOp::ProjectRecover {
        project: project.into(),
      },
      Duration::from_secs(300),
      Some(progress.clone()),
      cancel,
    )
    .await?;
  let logs_hint = service
    .map(|s| format!("wharf service logs {s}"))
    .unwrap_or_default();
  ensure_running(&result, service.unwrap_or(project), &logs_hint, &[])
}

fn ensure_running(
  result: &ProjectUpResult,
  what: &str,
  logs: &str,
  expected: &[String],
) -> Result<(), ApiError> {
  let has_running = result.containers.iter().any(|c| c.is_running());
  let bad: Vec<String> = result
    .containers
    .iter()
    .filter(|c| !c.foreign && !c.is_healthy_state(has_running))
    .map(|c| {
      let detail = crate::status::container_failure_detail(c);
      if detail.is_empty() {
        format!("{} {}（{}）", c.service, c.state, c.status)
      } else {
        format!(
          "{} {}（{}）［{detail}］",
          c.service, c.state, c.status
        )
      }
    })
    .collect();
  if result.containers.iter().all(|c| c.foreign) {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("{what} 启动后没有容器"),
    ));
  }
  if !bad.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("{what} 有容器没在运行：{}", bad.join("，")),
      )
      .suggest(logs),
    );
  }
  let missing =
    render::missing_components(expected, &result.containers);
  if !missing.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("{what} 缺少组件：{}", missing.join("、")),
      )
      .suggest(logs),
    );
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

fn find_account<'a>(
  snap: &'a snapshot::Snapshot,
  name: &str,
) -> Result<&'a db::AccountRow, ApiError> {
  snap
    .accounts
    .iter()
    .find(|a| a.name == name)
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("厂商账号 {name} 已不存在"),
      )
    })
}

async fn add_owned(
  state: &AppState,
  route_id: &str,
  hostname: &str,
  account: &str,
  scope: &str,
  remote_id: &str,
) -> Result<(), ApiError> {
  let record = OwnedRecord {
    route_id: route_id.to_string(),
    hostname: hostname.to_string(),
    account: account.to_string(),
    scope: scope.to_string(),
    remote_id: remote_id.to_string(),
  };
  state.db.call(move |c| db::add_owned(c, &record)).await
}

fn check_dns_gateway(
  world: &crate::world::World,
  active: &BTreeSet<String>,
  host: &str,
  gateway: &str,
) -> Result<(), ApiError> {
  let current = world.routes.get(host).and_then(|route| {
    route
      .spec
      .backup_gateway
      .as_deref()
      .filter(|_| active.contains(host))
      .or_else(|| world.route_gateway(&route.spec))
  });
  if current == Some(gateway) {
    return Ok(());
  }
  Err(
    ApiError::new(
      ErrorCode::PlanStale,
      format!(
        "plan 之后域名 {host} 的入口已变，旧计划不能写回切换前的入口"
      ),
    )
    .with_hint("重新 plan，确认当前活跃入口和 DNS 目标后再 apply")
    .suggest("wharf plan"),
  )
}

pub(crate) fn resolve_dns_tunnel(
  snap: &snapshot::Snapshot,
  spec: &crate::planner::DnsSpec,
) -> Result<crate::planner::DnsSpec, ApiError> {
  let Some(gateway) = &spec.tunnel else {
    return Ok(spec.clone());
  };
  let tunnel = snap
    .world
    .gateways
    .get(gateway)
    .and_then(|g| crate::tunnel::ready(snap, gateway, &g.spec))
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("网关 {gateway} 的隧道尚未就绪"),
      )
      .suggest("wharf plan")
    })?;
  Ok(crate::planner::DnsSpec {
    content: crate::planner::tunnel_target(&tunnel.tunnel_id),
    ..spec.clone()
  })
}

async fn upsert_dns(
  state: &AppState,
  provider: &dyn wharf_providers::DnsProvider,
  guard: WriteGuard<'_>,
  owner: &Owner,
  want: &wharf_providers::DnsRecordSpec,
  (existing, extra): (Option<&RemoteRef>, &[RemoteRef]),
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let WriteGuard {
    hostname,
    account,
    kind,
    ..
  } = guard;
  let target = want.record_type.as_str();
  let type_changed = existing
    .and_then(|r| r.record_type.as_deref())
    .is_some_and(|t| t != target);
  let conflicts = |r: &&RemoteRef| {
    target == "CNAME" || r.record_type.as_deref() == Some("CNAME")
  };
  let replaced = existing.filter(|_| type_changed);
  delete_dns_records(
    state,
    guard,
    provider,
    owner,
    extra.iter().chain(replaced).filter(conflicts),
    cancel,
  )
  .await?;
  let existing_record =
    existing.filter(|_| !type_changed).map(|r| RemoteRecord {
      remote_id: r.remote_id.clone(),
      scope: r.scope.clone(),
      canonical: serde_json::Value::Null,
      marker: None,
    });
  cancellable(
    cancel,
    guard.before_upsert(
      state,
      provider,
      owner,
      existing.filter(|_| !type_changed),
      extra,
    ),
  )
  .await?;
  let record = cancellable(
    cancel,
    snapshot::with_timeout_for(
      kind,
      "写入 DNS 记录",
      provider.upsert(
        hostname,
        want,
        owner,
        existing_record.as_ref(),
      ),
    ),
  )
  .await?;
  add_owned(
    state,
    &owner.id,
    hostname,
    account,
    &record.scope,
    &record.remote_id,
  )
  .await?;
  if let Some(old) = existing.filter(|_| !type_changed)
    && (record.scope != old.scope
      || record.remote_id != old.remote_id)
  {
    remove_owned(state, account, old).await?;
  }
  delete_dns_records(
    state,
    guard,
    provider,
    owner,
    extra.iter().chain(replaced).filter(|r| !conflicts(r)),
    cancel,
  )
  .await
}

async fn delete_dns_records<'a>(
  state: &AppState,
  guard: WriteGuard<'_>,
  provider: &dyn wharf_providers::DnsProvider,
  owner: &Owner,
  records: impl Iterator<Item = &'a RemoteRef>,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  for r in records {
    cancellable(
      cancel,
      guard.delete(state, provider, Some(owner), r, true),
    )
    .await?;
    remove_owned(state, guard.account, r).await?;
  }
  Ok(())
}

async fn remove_owned(
  state: &AppState,
  account: &str,
  r: &RemoteRef,
) -> Result<(), ApiError> {
  let (account, scope, id) =
    (account.to_string(), r.scope.clone(), r.remote_id.clone());
  state
    .db
    .call(move |c| db::remove_owned(c, &account, &scope, &id))
    .await
}

fn service_progress(
  values: Vec<String>,
  progress: ProgressFn,
) -> ProgressFn {
  Arc::new(move |line| {
    progress(crate::log_redact::redact_text_with(&line, &values))
  })
}

pub(crate) fn can_rollback_service(spec: &ServiceSpec) -> bool {
  !spec.stopped
    && spec.init_cmd.is_none()
    && spec.volumes.is_empty()
    && match &spec.source {
      Source::Compose { content, .. } => {
        !crate::import::compose_has_volumes(
          content.as_deref().unwrap_or_default(),
        )
      }
      _ => true,
    }
}

pub(crate) fn safe_rollback_warning(server: &str) -> String {
  format!(
    "服务器 {server} 的 agent 版本旧，部署或网关重建失败时无法自动回滚，建议先运行 wharf ops upgrade"
  )
}

#[cfg(test)]
#[test]
fn volumeless_compose_enables_rollback_without_trial() {
  for (service, rollback) in [
    ("{image: 'app:1'}", true),
    ("{image: 'app:1', volumes: ['store:/data']}", false),
  ] {
    let spec: ServiceSpec = serde_json::from_value(serde_json::json!({
      "server":"s1", "source":{"compose":{"content":format!("services: {{app: {service}}}")}},
      "ports":[{"name":"http","host":8080}]
    })).unwrap();
    assert_eq!(can_rollback_service(&spec), rollback);
    assert!(!should_trial(&spec, rollback, true, false));
  }
}

fn should_trial(
  spec: &ServiceSpec,
  rollback: bool,
  has_deployed: bool,
  has_trial_collision: bool,
) -> bool {
  rollback
    && spec.networks.is_empty()
    && !spec.use_egress
    && !crate::project_files::needs_agent(spec)
    && !matches!(spec.source, Source::Compose { .. })
    && !spec.stopped
    && !spec.ports.is_empty()
    && has_deployed
    && !has_trial_collision
}

fn has_external_volumes(spec: &ServiceSpec) -> bool {
  spec.volumes.iter().any(|v| v.host_path.is_some())
}

fn deploy_agent_reconnected(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::AgentOffline,
    format!("服务器 {server} 的 agent 已重连"),
  )
  .with_hint("重新生成计划")
}

/// 部署一个服务：构建来源先构建镜像（`force` 时重新构建），再 `up`。
async fn check_host_groups(
  state: &AppState,
  service: &str,
  spec: &ServiceSpec,
  expected: &std::collections::BTreeMap<String, u32>,
  conn: u64,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let result =
    snapshot::resolve_host_groups(state, spec, conn, cancel).await;
  if result.as_ref().is_ok_and(|groups| groups != expected)
    || result
      .as_ref()
      .is_err_and(|error| error.code == ErrorCode::InvalidInput)
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {service} 的宿主机组已变化"),
      )
      .suggest("wharf plan"),
    );
  }
  result.map(|_| ())
}

async fn service_limits_update(
  state: &AppState,
  snap: &snapshot::Snapshot,
  run_id: &str,
  server: &str,
  expected: &wharf_api_types::agent::ProjectLimitsJob,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let service = &expected.project;
  let row = &snap.world.services[service];
  let stale = || {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("服务 {service} 的运行状态已变化"),
    )
    .with_hint("重新运行 wharf plan")
    .suggest("wharf plan")
  };
  if row.spec.server != server
    || row.spec.stopped
    || snapshot::service_runtime_server(snap, service) != Some(server)
    || snap.pending.migrations.contains_key(service)
  {
    return Err(stale());
  }
  let applied = snap
    .applied
    .get(service)
    .filter(|known| {
      known.hash == expected.before_hash
        || known.hash == expected.hash
    })
    .ok_or_else(stale)?;
  let net = snap.net(&snap.world);
  let (compose, hash) = snapshot::service_resolved(
    &snap.world,
    &net,
    service,
    &snap.render_values(&snap.world, service),
  )?;
  if hash != expected.hash {
    return Err(stale());
  }
  let conn = state.hub.live_limits_conn_id(server)?;
  let mut job = expected.clone();
  job.compose = compose;
  let _: serde_json::Value = state.hub.call_bound(
    (server, conn), AgentOp::ProjectUpdateLimits(job),
    Duration::from_secs(600), Some(progress), cancel,
  ).await.map_err(|error| {
    if error.code == ErrorCode::PlanStale { return stale(); }
    error.with_hint(format!("用 wharf run show {run_id} 查看，再用 wharf run retry {run_id} 重试已失败步骤"))
  })?;
  if applied.hash == hash {
    return Ok(());
  }
  let images = applied
    .image_ids
    .keys()
    .chain(
      applied
        .digests
        .keys()
        .filter(|image| !applied.image_ids.contains_key(*image)),
    )
    .map(|image| wharf_api_types::agent::ImageInfo {
      id: applied.image_ids.get(image).cloned().unwrap_or_default(),
      image: image.clone(),
      digest: applied
        .digests
        .get(image)
        .map(|digest| format!("{image}@{digest}")),
    })
    .collect();
  let template =
    snapshot::service_template(&snap.world, &net, service)?;
  record_deployment(
    state,
    Deployed {
      service,
      server,
      run_id,
      hash: &hash,
      template: &template,
      instance_id: &row.instance_id,
      spec: &row.spec,
      commit: applied.commit.as_deref(),
    },
    &ProjectUpResult {
      containers: vec![],
      images,
      warnings: vec![],
      retired: vec![],
    },
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn service_up(
  state: &AppState,
  run_id: &str,
  snap: &snapshot::Snapshot,
  service: &str,
  force: bool,
  no_cache: bool,
  (expect, images, refresh_files_from): (
    Option<&str>,
    Option<&crate::pins::ImageSelection>,
    Option<&str>,
  ),
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let world = &snap.world;
  let net = snap.net(world);
  let row = world.services.get(service).ok_or_else(|| {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("服务 {service} 已不存在"),
    )
  })?;
  let server = &row.spec.server;
  crate::wait_for::run(state, world, service, server, cancel).await?;
  let old = snap
    .applied
    .get(service)
    .and_then(|applied| applied.spec.as_ref())
    .filter(|spec| &spec.server == server);
  let egress_conn = if row.spec.use_egress {
    crate::workload_egress::validate(world, &net, server)?;
    Some(
      crate::workload_egress::preflight(
        &state.hub, server, false, cancel,
      )
      .await?,
    )
  } else if old.is_some_and(|spec| spec.use_egress) {
    Some(state.hub.workload_egress_conn_id(server)?)
  } else {
    None
  };
  let files_conn = (crate::project_files::needs_agent(&row.spec)
    || old.is_some_and(crate::project_files::needs_agent))
  .then(|| state.hub.project_files_conn_id(server))
  .transpose()?;
  let bind_conn = (has_external_volumes(&row.spec)
    || old.is_some_and(has_external_volumes))
  .then(|| state.hub.host_bind_conn_id(server))
  .transpose()?;
  let env_conn = (row.spec.compose_env
    || old.is_some_and(|spec| spec.compose_env))
  .then(|| state.hub.compose_env_conn_id(server))
  .transpose()?;
  let network_conn = if !row.spec.networks.is_empty() {
    Some(
      crate::named_networks::preflight(&state.hub, &row.spec, cancel)
        .await?,
    )
  } else if old.is_some_and(|spec| !spec.networks.is_empty()) {
    Some(state.hub.named_network_conn_id(server)?)
  } else {
    None
  };
  crate::monitor::require_agent(state, &row.spec)?;
  if !row.spec.extra_logs.is_empty() {
    state.hub.extra_logs_conn_id(&row.spec.server)?;
  }
  let readiness = if let Some(m) =
    row.spec.monitor.as_ref().filter(|_| !row.spec.stopped)
  {
    let secrets = crate::secret_policy::service_secrets(
      world,
      service,
      &snap.secrets,
    );
    crate::monitor::readiness(row, m, &secrets)?
  } else {
    None
  };
  // 刚导入时本机已有的镜像不拉取，避免拉到新版本而重建容器。
  let pull_missing_only = row.import.is_some();
  if pull_missing_only {
    state.hub.require_safe_adopt(server)?;
  }
  let no_start = row.spec.stopped;
  if no_start && !pull_missing_only {
    state.hub.require_safe_migrate(server)?;
  }
  let (compose, hash) = snapshot::service_resolved(
    world,
    &net,
    service,
    &snap.render_values(world, service),
  )?;
  let init = if !row.spec.stopped && !no_start {
    row
      .spec
      .init_cmd
      .as_ref()
      .map(|command| {
        let target = match &row.spec.source {
          Source::Compose { .. } => render::compose_target(
            service,
            &compose,
            row.spec.container.as_deref(),
          )?,
          _ => service.to_string(),
        };
        Ok::<_, ApiError>(InitRun {
          service: target,
          command: command.clone(),
          timeout_secs: row.spec.init_timeout_secs,
        })
      })
      .transpose()?
  } else {
    None
  };
  let required = if init.is_some() {
    Some("部署前初始化")
  } else if wharf_api_types::compose::parse_compose_max_grace_secs(
    &compose,
  ) > 150
    || project_grace(state, server, service)
      .await?
      .unwrap_or_default()
      > 150
  {
    Some("超过 150 秒的优雅停机超时")
  } else {
    None
  };
  let values = crate::log_redact::service_values(&row.spec);
  let progress = service_progress(values.clone(), progress);
  if let Some(what) = required
    && !state.hub.supports_deploy_v2(server)
  {
    state.hub.deploy_v2_conn_id(server, what)?;
  }
  // 先比对指纹再构建：计划过期时不用白构建一次。
  check_expect(expect, &hash, &format!("服务 {service}"))?;
  let commit = crate::build::ensure_image(
    state, snap, service, force, no_cache, &progress, cancel,
  )
  .await?;
  let template = snapshot::service_template(world, &net, service)?;
  // 导入的服务：agent 拉好镜像后停掉原来的容器，启动失败时由 agent 恢复。
  let retire = row
    .import
    .as_ref()
    .filter(|a| {
      a.project.is_some()
        || !a.containers.is_empty()
        || !a.expected_services.is_empty()
    })
    .map(|a| Retire {
      service: service.to_string(),
      project: a.project.clone(),
      containers: a.containers.clone(),
      rename_containers: a.rename_containers.clone(),
      expected_services: a.expected_services.clone(),
    });
  // 有卷的服务可能已经迁移了数据，不能自动降级。
  let rollback = can_rollback_service(&row.spec)
    && !pull_missing_only
    && retire.is_none();
  let is_compose = matches!(row.spec.source, Source::Compose { .. });
  // 先试跑再替换：和自动换回上一版的条件一样，另外要已经部署过、不是要保持停止的。
  let has_deployed = rollback
    && !is_compose
    && !row.spec.ports.is_empty()
    && has_deployment(state, service, &row.instance_id).await?;
  let trial = if should_trial(
    &row.spec,
    rollback,
    has_deployed,
    world
      .services
      .contains_key(&format!("{TRIAL_PROJECT_PREFIX}{service}")),
  ) {
    Some(snapshot::service_trial(
      world,
      &net,
      service,
      &snap.render_values(world, service),
    )?)
  } else {
    None
  };
  if rollback
    && is_compose
    && !state.hub.supports_safe_rollback(server)
  {
    progress(safe_rollback_warning(server));
  }
  if (row.spec.start_timeout_secs.is_some() || readiness.is_some())
    && !state.hub.supports_runtime_v2(server)
  {
    progress(format!(
      "提醒：服务器 {server} 的 agent 版本较旧，自定义启动上限和就绪探活暂未生效，请运行 wharf ops upgrade 升级"
    ));
  }
  let project_files = crate::project_files::resolved(
    world,
    &net,
    service,
    &compose,
    &snap.render_values(world, service),
  )?;
  let runtime_conn = row
    .spec
    .uses_runtime_options()
    .then(|| state.hub.runtime_options_conn_id(server))
    .transpose()?;
  if let Some(conn) = runtime_conn
    && row.spec.host_groups().next().is_some()
  {
    check_host_groups(
      state,
      service,
      &row.spec,
      &row.host_groups,
      conn,
      cancel,
    )
    .await?;
  }
  let explicit_images =
    match (images, row.spec.pull_policy, runtime_conn) {
      (Some(images), Some(_), _) if images.is_empty() => {
        return Err(
          ApiError::new(ErrorCode::PlanStale, "计划缺少镜像身份")
            .suggest("wharf plan"),
        );
      }
      (Some(images), _, _) => images.clone(),
      (None, Some(_), Some(conn)) => {
        crate::pins::select_explicit_images(
          state, snap, row, conn, cancel,
        )
        .await?
      }
      _ => Default::default(),
    };
  let mut pins: std::collections::BTreeMap<String, String> = row
    .pins
    .iter()
    .filter(|(image, _)| !image.contains('@'))
    .map(|(image, digest)| (image.clone(), digest.clone()))
    .collect();
  pins.extend(explicit_images.pins);
  let op = AgentOp::ProjectUp(ProjectUp {
    image_pull_mode: row.spec.pull_policy,
    local_images: explicit_images.local,
    project: service.to_string(),
    compose,
    hash: hash.clone(),
    pull: snap.pull_policy(&world.servers[server])?,
    pull_missing_only,
    retire,
    rollback,
    pins,
    expected_images: row
      .import
      .as_ref()
      .map(|a| a.expected_images.clone())
      .unwrap_or_default(),
    no_start,
    trial,
    init,
    networks: row.spec.networks.clone(),
    project_files,
    workload_egress: row.spec.use_egress,
    refresh_files_from: refresh_files_from.map(str::to_string),
    volume_owners: row
      .spec
      .volumes
      .iter()
      .filter_map(|v| {
        v.owner.as_ref().map(|o| (v.name.clone(), o.clone()))
      })
      .collect(),
    host_binds: row
      .spec
      .volumes
      .iter()
      .filter(|v| v.host_path.is_some())
      .cloned()
      .collect(),
    project_env: crate::compose_env::inputs(
      world,
      &net,
      service,
      &snap.render_values(world, service),
    )?,
    start_timeout_secs: row.spec.start_timeout_secs,
    readiness,
  });
  let deploy_conn = required
    .map(|what| state.hub.deploy_v2_conn_id(server, what))
    .transpose()?;
  let checked_conn = lock(&state.runs.active)
    .get(run_id)
    .and_then(|run| run.deploy_connections.get(service))
    .copied();
  let connections = [
    checked_conn,
    runtime_conn,
    network_conn,
    deploy_conn,
    env_conn,
    bind_conn,
    files_conn,
    egress_conn,
  ];
  let conn = connections.into_iter().flatten().next();
  if connections.into_iter().flatten().any(|id| Some(id) != conn) {
    return Err(deploy_agent_reconnected(server));
  }
  let result: ProjectUpResult = state
    .hub
    .call_optional_bound(
      server,
      conn,
      op,
      SERVICE_UP_TIMEOUT,
      Some(progress.clone()),
      cancel,
    )
    .await
    .map_err(|mut e| {
      e.message =
        crate::log_redact::redact_text_with(&e.message, &values);
      e.hint = e.hint.map(|hint| {
        crate::log_redact::redact_text_with(&hint, &values)
      });
      e
    })?;
  let retired = result.retired.clone();
  for warning in &result.warnings {
    progress(format!("提醒：{warning}"));
  }
  let running = if no_start {
    ensure_created(&result, service)
  } else {
    ensure_running(
      &result,
      service,
      &format!("wharf service logs {service}"),
      &render::service_expected_components(service, &row.spec),
    )
  };
  if running.is_err() && !retired.is_empty() {
    restore(state, server, service, retired, &progress).await;
  }
  running?;
  if let Some(import) = row.import.clone() {
    let retired: Vec<String> = result
      .retired
      .iter()
      .map(|r| r.renamed.clone().unwrap_or_else(|| r.name.clone()))
      .collect();
    let (service, server) = (service.to_string(), server.to_string());
    let run_id = run_id.to_string();
    state
      .db
      .call_credentials(move |c, key| {
        record_retry_changes(c, key, &run_id, |tx| {
          db::finish_import(tx, &service, &server, &import, &retired)
        })
      })
      .await?;
  }
  record_deployment(
    state,
    Deployed {
      service,
      instance_id: &row.instance_id,
      server,
      run_id,
      hash: &hash,
      template: &template,
      spec: &row.spec,
      commit: commit.as_deref(),
    },
    &result,
  )
  .await?;
  Ok(())
}

fn service_server(
  snap: &snapshot::Snapshot,
  service: &str,
) -> Result<String, ApiError> {
  snapshot::service_runtime_server(snap, service)
    .map(str::to_string)
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {service} 已不存在"),
      )
    })
}

/// `docker compose stop` / `start`，容器不删除、不重建。
async fn project_stop_start(
  state: &AppState,
  server: &str,
  service: &str,
  start: bool,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  project_stop_start_on(
    state,
    (server, None),
    service,
    start,
    progress,
    cancel,
  )
  .await
}

pub(crate) async fn project_stop_start_on(
  state: &AppState,
  (server, conn): (&str, Option<u64>),
  service: &str,
  start: bool,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let op = if start {
    AgentOp::ProjectStart {
      project: service.to_string(),
      containers: Vec::new(),
    }
  } else {
    AgentOp::ProjectStop {
      project: service.to_string(),
    }
  };
  let done: bool = if let Some(conn) = conn {
    let grace = if start {
      None
    } else {
      project_grace(state, server, service).await?
    };
    if grace.is_some_and(|g| g > 150)
      && state.hub.deploy_v2_conn_id(server, "优雅停机超时")? != conn
    {
      return Err(crate::hub::offline(server));
    }
    state
      .hub
      .call_bound(
        (server, conn),
        op,
        stop_rpc_timeout(STOP_START_TIMEOUT, grace),
        Some(progress.clone()),
        cancel,
      )
      .await?
  } else if start {
    state
      .hub
      .call(
        server,
        op,
        STOP_START_TIMEOUT,
        Some(progress.clone()),
        cancel,
      )
      .await?
  } else {
    call_with_stop_timeout(
      state,
      (server, service),
      op,
      STOP_START_TIMEOUT,
      progress,
      cancel,
    )
    .await?
  };
  if !done {
    return Err(ApiError::new(
      ErrorCode::NotFound,
      format!("{server} 上还没有部署 {service}"),
    ));
  }
  Ok(())
}

fn stop_rpc_timeout(base: Duration, grace: Option<u32>) -> Duration {
  base.max(Duration::from_secs(u64::from(grace.unwrap_or(10)) + 120))
}

async fn project_grace(
  state: &AppState,
  server: &str,
  service: &str,
) -> Result<Option<u32>, ApiError> {
  let target = server.to_string();
  let service = service.to_string();
  let (deployed, wanted): (Option<String>, Option<String>) = state.db.call(move |c| {
    let deployed = c.query_row(
      "SELECT compose FROM deployments WHERE server = ?1 AND service = ?2 ORDER BY id DESC LIMIT 1",
      params![target, service], |r| r.get(0),
    ).optional().map_err(sql_err)?;
    let wanted = c.query_row(
      "SELECT spec FROM resources WHERE kind = 'service' AND name = ?1",
      [&service], |r| r.get(0),
    ).optional().map_err(sql_err)?;
    Ok((deployed, wanted))
  }).await?;
  let parse = |compose: &str| {
    wharf_api_types::compose::parse_compose_max_grace_secs(compose)
      as u32
  };
  let installed = deployed.as_deref().map(parse);
  let desired = wanted
    .as_deref()
    .map(serde_json::from_str::<ServiceSpec>)
    .transpose()
    .map_err(json_err)?
    .filter(|spec| spec.server == server)
    .and_then(|spec| match spec.source {
      Source::Compose { content, .. } => {
        content.as_deref().map(parse)
      }
      _ => spec.stop_grace_secs,
    });
  Ok(installed.max(desired))
}

pub(crate) async fn call_with_stop_timeout<
  T: serde::de::DeserializeOwned,
>(
  state: &AppState,
  (server, service): (&str, &str),
  op: AgentOp,
  base: Duration,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<T, ApiError> {
  let grace = project_grace(state, server, service).await?;
  let timeout = stop_rpc_timeout(base, grace);
  if grace.is_some_and(|n| n > 150) {
    let conn = state
      .hub
      .deploy_v2_conn_id(server, "超过 150 秒的优雅停机超时")?;
    state
      .hub
      .call_bound(
        (server, conn),
        op,
        timeout,
        Some(progress.clone()),
        cancel,
      )
      .await
  } else {
    state
      .hub
      .call(server, op, timeout, Some(progress.clone()), cancel)
      .await
  }
}

/// 接管失败：删掉新起的 project，恢复原来的容器。不受取消影响。
async fn restore(
  state: &AppState,
  server: &str,
  service: &str,
  retired: Vec<Retired>,
  progress: &ProgressFn,
) {
  progress("部署失败，恢复原来的容器".into());
  let cancel = CancellationToken::new();
  let down = project_down(
    state,
    (server, service),
    false,
    true,
    progress.clone(),
    &cancel,
  )
  .await;
  if let Err(e) = down {
    progress(format!("删除新容器失败：{}", e.message));
  }
  let back: Result<serde_json::Value, ApiError> = state
    .hub
    .call(
      server,
      AgentOp::Unretire { items: retired },
      SHORT_TIMEOUT,
      Some(progress.clone()),
      &cancel,
    )
    .await;
  match back {
    Ok(_) => progress("已恢复原来的容器".into()),
    Err(e) => progress(format!(
      "恢复原来的容器失败，需要手动处理：{}",
      e.message
    )),
  }
}

fn check_step_instance(
  world: &crate::world::World,
  service: &str,
  expected: Option<&str>,
) -> Result<(), ApiError> {
  if let Some(expected) = expected
    && world.services.get(service).map(|r| r.instance_id.as_str())
      != Some(expected)
  {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        format!("服务 {service} 已被重建，中止旧步骤"),
      )
      .with_hint("重新运行 wharf plan")
      .suggest("wharf plan"),
    );
  }
  Ok(())
}

async fn service_down(
  state: &AppState,
  snap: &snapshot::Snapshot,
  (server, service): (&str, &str),
  (purge_data, instance_id, has_relative_mounts): (
    bool,
    Option<&str>,
    bool,
  ),
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let stale = |message| {
    ApiError::new(ErrorCode::PlanStale, message)
      .with_hint("运行 wharf plan 查看当前状态")
      .suggest("wharf plan")
  };
  if let Some(row) = snap.world.services.get(service) {
    if instance_id.is_some_and(|expected| row.instance_id != expected)
    {
      return Err(stale(format!(
        "服务 {service} 已被重建为新实例，拒绝执行旧删除步骤"
      )));
    }
    if row.spec.server == server {
      return Err(stale(format!(
        "服务 {service} 当前配置仍在 {server} 上，拒绝删除"
      )));
    }
  } else if let Some(expected) = instance_id
    && !snap.pending.service_deletes.iter().any(|p| {
      p.service == service
        && p.server == server
        && p.instance_id == expected
        && p.purge_data == purge_data
    })
  {
    return Err(stale(format!(
      "服务 {service} 在 {server} 上的删除已完成或取消"
    )));
  }
  project_down(
    state,
    (server, service),
    purge_data,
    has_relative_mounts,
    progress,
    cancel,
  )
  .await?;
  let alert_changes = if snap.world.services.contains_key(service) {
    crate::rules::lifecycle::Changes::default()
  } else {
    crate::rules::ensure_loaded(state).await;
    crate::rules::lifecycle::Changes::deleted_service(service)
  };
  let (service, server, instance_id) = (
    service.to_string(),
    server.to_string(),
    instance_id.map(str::to_string),
  );
  let removed_firing = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      crate::pending::clear_delete(
        &tx,
        &service,
        &server,
        instance_id.as_deref(),
      )?;
      if crate::pending::load(&tx)?
        .migrations
        .get(&service)
        .is_some_and(|m| {
          m.phase == crate::pending::MigratePhase::UpDone
            && m.payload.from == server
        })
      {
        crate::pending::clear(&tx, "migrate", &service)?;
      }
      alert_changes.clear_storage(&tx)?;
      tx.commit().map_err(sql_err)?;
      Ok(alert_changes.clear_after_commit())
    })
    .await?;
  if removed_firing {
    crate::rules::schedule_unsuppress(state, now_ms()).await;
  }
  Ok(())
}

async fn project_down(
  state: &AppState,
  (server, service): (&str, &str),
  purge: bool,
  require_safe_delete: bool,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let op = AgentOp::ProjectDown {
    project: service.to_string(),
    purge,
  };
  let grace = project_grace(state, server, service).await?;
  let timeout = stop_rpc_timeout(PROJECT_DOWN_TIMEOUT, grace);
  let deploy = if grace.is_some_and(|n| n > 150) {
    Some(
      state
        .hub
        .deploy_v2_conn_id(server, "超过 150 秒的优雅停机超时")?,
    )
  } else {
    None
  };
  let safe_delete = if require_safe_delete {
    let id = state.hub.safe_delete_conn_id(server)?;
    if deploy.is_some_and(|conn| conn != id) {
      return Err(crate::hub::offline(server));
    }
    Some(id)
  } else {
    deploy
  };
  let conn = if purge {
    let id = state.hub.shared_volumes_conn_id(server)?;
    if safe_delete.is_some_and(|conn| conn != id) {
      return Err(crate::hub::offline(server));
    }
    Some(id)
  } else {
    safe_delete
  };
  let _: serde_json::Value = if let Some(conn) = conn {
    state
      .hub
      .call_bound((server, conn), op, timeout, Some(progress), cancel)
      .await?
  } else {
    state
      .hub
      .call(server, op, timeout, Some(progress), cancel)
      .await?
  };
  Ok(())
}

async fn has_deployment(
  state: &AppState,
  service: &str,
  instance_id: &str,
) -> Result<bool, ApiError> {
  let (service, instance_id) =
    (service.to_string(), instance_id.to_string());
  state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT 1 FROM deployments WHERE service = ?1 AND instance_id = ?2 AND started = 1 LIMIT 1",
        params![service, instance_id],
        |_| Ok(()),
      )
      .optional()
      .map(|r| r.is_some())
      .map_err(sql_err)
    })
    .await
}

struct Deployed<'a> {
  instance_id: &'a str,
  service: &'a str,
  server: &'a str,
  run_id: &'a str,
  hash: &'a str,
  template: &'a str,
  spec: &'a ServiceSpec,
  /// 构建来源：实际构建的 git commit。
  commit: Option<&'a str>,
}

async fn record_deployment(
  state: &AppState,
  d: Deployed<'_>,
  result: &ProjectUpResult,
) -> Result<(), ApiError> {
  let mut images = result.images.clone();
  wharf_api_types::agent::normalize_image_digests(&mut images);
  let encoded_images =
    serde_json::to_string(&images).map_err(json_err)?;
  let spec = serde_json::to_string(d.spec).map_err(json_err)?;
  let commit = d.commit.map(str::to_string);
  let started = !d.spec.stopped;
  let instance_id = d.instance_id.to_string();
  // 记下实际跑起来的版本：导入（按本机已有的镜像启动）和每次部署之后，固定的版本都和正在跑的一致。
  let pinnable = crate::pins::images(&d.spec.source);
  let pins: std::collections::BTreeMap<&str, &str> = images
    .iter()
    .filter(|i| pinnable.contains(&i.image))
    .filter_map(|i| {
      let (_, digest) = i.digest.as_deref()?.split_once('@')?;
      Some((i.image.as_str(), digest))
    })
    .collect();
  let pins = (!pins.is_empty())
    .then(|| serde_json::to_string(&pins))
    .transpose()
    .map_err(json_err)?;
  let values = (
    d.service.to_string(),
    d.server.to_string(),
    d.run_id.to_string(),
    d.hash.to_string(),
    crate::log_redact::redact_text(d.template),
  );
  state
    .db
    .call(move |c| {
      let (service, server, run_id, hash, compose) = values;
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, commit_sha, instance_id, started)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![service, server, run_id, hash, compose, encoded_images, now_ms(), spec, commit, instance_id, started],
      )
      .map_err(sql_err)?;
      if let Some(pins) = pins {
        crate::undo::sync_deployment_pins(&tx, &run_id, &service, &pins)?;
        tx.execute(
          "UPDATE resources SET meta = json_set(COALESCE(meta, '{}'), '$.pins', json(?1))
           WHERE kind = 'service' AND name = ?2",
          params![pins, service],
        )
        .map_err(sql_err)?;
      }
      if let Some(m) = crate::pending::load(&tx)?.migrations.remove(&service)
        && m.payload.to == server && m.phase != crate::pending::MigratePhase::UpDone
      {
        if m.payload.has_managed_data {
          crate::jobs::schedule_cleanup(&tx, &service, &m.payload.from, Some(&instance_id))?;
        }
        crate::pending::update_migration(&tx, &service, |m| {
          m.phase = crate::pending::MigratePhase::UpDone;
          m.payload.source_stopped = false;
        })?;
      }
      tx.commit().map_err(sql_err)
    })
    .await
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn migration_stop_uses_source_server_grace() {
    let state = crate::migrate::tests::seed_service(false).await;
    state.db.call(|c| {
      c.execute(
        "UPDATE resources SET spec = json_set(spec, '$.stop_grace_secs', 300) WHERE kind = 'service' AND name = 'notes'", [],
      ).map_err(sql_err)?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at) VALUES ('notes', 's1', 'r1', 'old', 'services: {notes: {image: fixture}}', '{}', 0)", [],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    assert_eq!(
      project_grace(&state, "s1", "notes").await.unwrap(),
      Some(10)
    );
    assert_eq!(
      project_grace(&state, "s2", "notes").await.unwrap(),
      Some(300)
    );
    state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::ProjectStop { project } if project == "notes"));
      Ok(serde_json::json!(true))
    });
    let progress: ProgressFn = Arc::new(|_| {});
    let stopped: bool = call_with_stop_timeout(
      &state,
      ("s1", "notes"),
      AgentOp::ProjectStop {
        project: "notes".into(),
      },
      STOP_START_TIMEOUT,
      &progress,
      &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert!(stopped);
  }

  #[test]
  fn crash_progress_redacts_inline_service_value() {
    let spec = serde_json::from_value::<ServiceSpec>(serde_json::json!({
      "server": "s1", "source": {"image": "fixture:1"}, "env": {"PASSWORD": "fixture-inline-value"},
    })).unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let capture = lines.clone();
    let progress = service_progress(
      crate::log_redact::service_values(&spec),
      Arc::new(move |line| lock(&capture).push(line)),
    );
    progress("app 启动失败 fixture-inline-value".into());
    assert_eq!(&*lock(&lines), &["app 启动失败 ***"]);
  }

  #[test]
  fn no_port_service_skips_trial() {
    let spec = serde_json::from_value(serde_json::json!({
      "server": "s1", "source": {"image": "fixture:1"},
    }))
    .unwrap();
    assert!(!should_trial(&spec, true, true, false));
  }

  #[tokio::test]
  async fn partial_apply_starts_consumer_after_silenced_dependency_probes_pass()
   {
    use serde_json::json;
    let state = crate::rules::tests::test_state();
    let weak = Arc::downgrade(&state);
    let mut projects = std::collections::BTreeMap::new();
    let mut port_ok = false;
    let mut http_ok = false;
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { projects: names, .. } => Ok(json!(
        names.iter().filter_map(|name| projects.get(name)).collect::<Vec<_>>()
      )),
      AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
      AgentOp::ProjectUp(up) => {
        if up.project == "a-wait-client" {
          assert!(port_ok && http_ok);
        } else {
          assert_eq!(up.project, "z-wait-store");
        }
        let containers = json!([{"service":up.project,"name":format!("{}-1",up.project),
          "state":"running","health":"healthy"}]);
        projects.insert(up.project.clone(), json!({"project":up.project,"hash":up.hash,"containers":containers}));
        Ok(json!({"containers":containers,"images":[],"warnings":[],"retired":[]}))
      }
      AgentOp::PortChecks { checks } => {
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].port, 22000);
        assert!(projects.contains_key("z-wait-store"));
        assert!(crate::rules::op_silence::service_busy(&weak.upgrade().unwrap(), "z-wait-store"));
        port_ok = true;
        Ok(json!([true]))
      }
      AgentOp::HttpCheck(_) => {
        assert!(projects.contains_key("z-wait-store"));
        assert!(crate::rules::op_silence::service_busy(&weak.upgrade().unwrap(), "z-wait-store"));
        http_ok = true;
        Ok(json!({"status":200,"ms":1}))
      }
      _ => panic!("额外的 agent 操作"),
    });
    state.hub.enable_mock_service_checks("s1");
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )
      })
      .await
      .unwrap();
    let request = serde_json::from_value(json!({"partial":{"services":{
      "a-wait-client":{"server":"s1","source":{"image":"fixture:1"},"wait_for_timeout_secs":2,
        "wait_for":{"ready":{"kind":"service","service":"z-wait-store"}}},
      "z-wait-store":{"server":"s1","source":{"image":"fixture:1"},
        "ports":[{"name":"http","container":8080,"host":22000}],"monitor":{"path":"/health"}}
    }}})).unwrap();
    let planned =
      crate::planner::make_plan(&state, request).await.unwrap();
    crate::planner::save(&state, &planned).await.unwrap();
    let response = start(
      state.clone(),
      ApplyRequest {
        plan_id: planned.plan.plan_id,
        confirm: vec![],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin]),
      None,
    )
    .await
    .unwrap();
    let run = tokio::time::timeout(Duration::from_secs(8), async {
      loop {
        let run = load_run(&state, &response.run_id).await.unwrap();
        if run.status != RunStatus::Running {
          break run;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
    })
    .await
    .unwrap();
    assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
  }

  #[tokio::test]
  async fn apply_keeps_stopped_intent_when_wait_probe_agent_is_replaced()
   {
    use serde_json::json;
    let state = crate::rules::tests::test_state();
    state.db.call(|c| {
      for (kind, name, spec) in [
        ("server", "s1", json!({})),
        ("service", "paused-app", json!({"server":"s1","source":{"image":"fixture:1"},
          "stopped":true,"wait_for":{"dns":{"kind":"dns","host":"check.example.test"}}})),
      ] {
        db::apply_write(c, &Write::Upsert {
          kind: kind.into(), name: name.into(), spec, meta: json!({}),
        })?;
      }
      Ok(())
    }).await.unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([])),
      AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
      _ => panic!("计划期发了意外请求"),
    });
    state.hub.enable_mock_net_probe("s1");
    let request = serde_json::from_value(json!({"changes":[{
      "op":"upsert_service","name":"paused-app",
      "spec":{"server":"s1","source":{"image":"fixture:1"},
        "wait_for":{"dns":{"kind":"dns","host":"check.example.test"}}}
    }]}))
    .unwrap();
    let planned =
      crate::planner::make_plan(&state, request).await.unwrap();
    assert!(planned.steps.iter().any(|step| matches!(
      &step.step, Step::ServiceUp { service, .. } if service == "paused-app"
    )));
    crate::planner::save(&state, &planned).await.unwrap();
    state.hub.mock_agent("s1", false, |_| {
      panic!("能力不足时不应发送 agent 请求")
    });
    let plan_id = planned.plan.plan_id;
    let error = start(
      state.clone(),
      ApplyRequest {
        plan_id: plan_id.clone(),
        confirm: vec![],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin]),
      None,
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(error.hint.unwrap().contains("wharf ops upgrade"));
    assert_eq!(
      stored_plan(&state, &plan_id)
        .await
        .unwrap()
        .body
        .plan
        .status,
      PlanStatus::Pending
    );
    assert!(snapshot::load(&state.db).await.unwrap().world.services["paused-app"].spec.stopped);
  }

  #[tokio::test]
  async fn stale_delete_plan_rejected_after_recreate_same_version() {
    use wharf_api_types::{plan::PlanRequest, spec::Change};
    let state = crate::rules::tests::test_state();
    let seed = |c: &rusqlite::Connection| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "service".into(),
          name: "blog".into(),
          spec: serde_json::json!({"server":"s1","source":{"image":"fixture:1"}}),
          meta: serde_json::json!({}),
        },
      )
    };
    state
      .db
      .call(move |c| {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
        seed(c)
      })
      .await
      .unwrap();
    let plan = crate::planner::make_plan(
      &state,
      PlanRequest {
        changes: vec![Change::RemoveService {
          name: "blog".into(),
          purge_data: true,
          routes: None,
          purge_public_data: false,
        }],
        ..Default::default()
      },
    )
    .await
    .unwrap();
    crate::planner::save(&state, &plan).await.unwrap();
    state
      .db
      .call(move |c| {
        db::apply_write(
          c,
          &Write::Delete {
            kind: "service".into(),
            name: "blog".into(),
          },
        )?;
        seed(c)
      })
      .await
      .unwrap();
    let result = start(
      state.clone(),
      ApplyRequest {
        plan_id: plan.plan.plan_id,
        confirm: vec!["service/blog".into()],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin, Perm::Confirm]),
      None,
    )
    .await;
    let error = result.err().unwrap();
    assert_eq!(error.code, ErrorCode::PlanStale);
    assert!(error.message.contains("已被删除并重建"));
    assert_eq!(
      snapshot::load(&state.db).await.unwrap().world.services["blog"]
        .version,
      1
    );
  }

  fn baseline_fixture(
    kind: &str,
    name: &str,
    spec: serde_json::Value,
    meta: serde_json::Value,
  ) -> Write {
    Write::Upsert {
      kind: kind.into(),
      name: name.into(),
      spec,
      meta,
    }
  }

  async fn apply_baseline_fixture(
    state: &Arc<AppState>,
    plan: &crate::planner::Planned,
  ) -> Result<ApplyResponse, ApiError> {
    start(
      state.clone(),
      ApplyRequest {
        plan_id: plan.plan.plan_id.clone(),
        confirm: plan.plan.needs_confirm.clone(),
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin, Perm::Confirm]),
      None,
    )
    .await
  }

  #[tokio::test]
  async fn scoped_plan_applies_after_unrelated_changes() {
    use serde_json::json;

    let state = crate::rules::tests::test_state();
    let app = json!({"server":"s1", "source":{"image":"fixture:1"},
      "ports":[{"name":"http", "container":8080, "host":20000}]});
    let seeded_app = app.clone();
    state
      .db
      .call(move |c| {
        for write in [
          baseline_fixture("server", "s1", json!({}), json!({})),
          baseline_fixture(
            "server",
            "s2",
            json!({"public_ip":"203.0.113.2"}),
            json!({}),
          ),
          baseline_fixture(
            "service",
            "app",
            seeded_app,
            json!({"host_ports":{"http":20000}}),
          ),
          baseline_fixture(
            "service",
            "other",
            json!({"server":"s2", "source":{"image":"other:1"}}),
            json!({}),
          ),
        ] {
          db::apply_write(c, &write)?;
        }
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([])),
      AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
      AgentOp::ProjectUp(up) => Ok(json!({"containers":[{"service":up.project,"name":"app-1","state":"running"}],"images":[],"warnings":[],"retired":[]})),
      _ => panic!("额外的 agent 操作"),
    });

    let mut new_app = app;
    new_app["env"] = json!({"SETTING":"new"});
    let request = serde_json::from_value(json!({"changes":[
      {"op":"upsert_service", "name":"app", "spec":new_app}
    ]}))
    .unwrap();
    let plan =
      crate::planner::make_plan(&state, request).await.unwrap();
    assert!(plan.baseline_scope.is_some());
    for key in ["service/app", "server/s1"] {
      assert!(plan.plan.base_versions.contains_key(key));
    }
    for key in ["service/other", "server/s2"] {
      assert!(!plan.plan.base_versions.contains_key(key));
      assert!(!plan.base_instances.contains_key(key));
    }

    crate::planner::save(&state, &plan).await.unwrap();
    state
      .db
      .call_credentials(|c, key| {
        let before =
          db::service_instances(c)?["service/other"].clone();
        db::apply_write(
          c,
          &Write::Delete {
            kind: "service".into(),
            name: "other".into(),
          },
        )?;
        db::apply_write(
          c,
          &baseline_fixture(
            "service",
            "other",
            json!({"server":"s2", "source":{"image":"other:2"}}),
            json!({}),
          ),
        )?;
        let after =
          db::service_instances(c)?["service/other"].clone();
        assert_ne!(before, after);
        key.put_secret(
          c,
          "UNRELATED_SECRET",
          "fixture-value",
          db::now_ms(),
          true,
        )?;
        db::set_reach(
          c,
          &[("s2".into(), "s1".into(), false)],
          db::now_ms(),
        )?;
        db::apply_write(
          c,
          &baseline_fixture(
            "server",
            "s2",
            json!({"public_ip":"203.0.113.3"}),
            json!({}),
          ),
        )?;
        Ok(())
      })
      .await
      .unwrap();

    let response =
      apply_baseline_fixture(&state, &plan).await.unwrap();
    let run = tokio::time::timeout(Duration::from_secs(8), async {
      loop {
        let run = load_run(&state, &response.run_id).await.unwrap();
        if run.status != RunStatus::Running {
          break run;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
    })
    .await
    .unwrap();
    assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
    let snap = snapshot::load_inner(&state.db).await.unwrap();
    assert_eq!(snap.world.services["app"].spec.env["SETTING"], "new");
    assert_eq!(
      serde_json::to_value(&snap.world.services["other"].spec.source)
        .unwrap()["image"],
      "other:2",
    );
  }

  #[tokio::test]
  async fn scoped_plan_rejects_dependency_and_phantom_conflicts() {
    use serde_json::json;

    let db = |image: &str| {
      baseline_fixture(
        "service",
        "db",
        json!({"server":"s2", "source":{"image":image},
        "ports":[{"name":"db","container":5432,"host":20001}]}),
        json!({"host_ports":{"db":20001}}),
      )
    };
    let route = |host: &str| json!({"hostname":host, "gateway":"gw1", "dns":"manual", "upstream":"127.0.0.1:8080"});
    for (label, seed, change, concurrent, conflict) in [
      (
        "显式依赖",
        vec![
          baseline_fixture(
            "server",
            "s2",
            json!({"private_addr":{"ip":"100.64.0.2","network":"tailscale"}}),
            json!({}),
          ),
          db("db:1"),
        ],
        json!({"op":"upsert_service","name":"app","spec":{"server":"s1","source":{"image":"fixture:1"},"env":{"DB":"[[@db]]"}}}),
        db("db:2"),
        "service/db",
      ),
      (
        "同网关路由",
        vec![
          baseline_fixture(
            "gateway",
            "gw1",
            json!({"kind":"caddy","server":"s1","tls":"off"}),
            json!({}),
          ),
          baseline_fixture(
            "route",
            "a.example.test",
            route("a.example.test"),
            json!({}),
          ),
        ],
        json!({"op":"upsert_route","spec":{"hostname":"a.example.test","gateway":"gw1","dns":"manual","upstream":"127.0.0.1:8081"}}),
        baseline_fixture(
          "route",
          "b.example.test",
          route("b.example.test"),
          json!({}),
        ),
        "route/b.example.test",
      ),
      (
        "同机端口",
        vec![],
        json!({"op":"upsert_service","name":"new-a","spec":{"server":"s1","source":{"image":"fixture:1"},"ports":[{"name":"http","container":8080}]}}),
        baseline_fixture(
          "service",
          "new-b",
          json!({"server":"s1","source":{"image":"fixture:1"},"ports":[{"name":"http","container":8080,"host":20000}]}),
          json!({"host_ports":{"http":20000}}),
        ),
        "service/new-b",
      ),
    ] {
      let state = crate::rules::tests::test_state();
      state.hub.mock_agent("s1", false, |op| match op {
        AgentOp::ProjectStatus { .. } => Ok(json!([])),
        AgentOp::Probe { targets } => Ok(json!(vec![true; targets.len()])),
        AgentOp::ResolveImages(_) => Ok(json!([{"image":"fixture:1","digest":format!("sha256:{}", "a".repeat(64))}])),
        op => panic!("额外的 agent 操作 {op:?}"),
      });
      state.db.call(move |c| {
        db::apply_write(c, &baseline_fixture("server", "s1",
          json!({"private_addr":{"ip":"100.64.0.1","network":"tailscale"}}), json!({})))?;
        for write in seed {
          db::apply_write(c, &write)?;
        }
        Ok(())
      }).await.unwrap();
      let request =
        serde_json::from_value(json!({"changes":[change]})).unwrap();
      let plan = crate::planner::make_plan(&state, request)
        .await
        .unwrap_or_else(|e| panic!("{label}: {e:?}"));
      assert!(plan.baseline_scope.is_some(), "{label}");
      assert_eq!(plan.writes.len(), 1, "{label}");
      assert!(
        plan
          .plan
          .items
          .iter()
          .all(|item| item.address != "service/db")
      );
      assert_eq!(
        plan.plan.base_versions.contains_key(conflict),
        label == "显式依赖"
      );
      if label == "同机端口" {
        let [Write::Upsert { meta, .. }] = &plan.writes[..] else {
          panic!("应生成新增服务写入");
        };
        assert_eq!(meta["host_ports"]["http"], 20000);
      }
      crate::planner::save(&state, &plan).await.unwrap();
      let before = state
        .db
        .call(move |c| {
          db::apply_write(c, &concurrent)?;
          db::versions(c)
        })
        .await
        .unwrap();
      let error =
        apply_baseline_fixture(&state, &plan).await.unwrap_err();
      assert_eq!(
        error.code,
        ErrorCode::PlanStale,
        "{label}: {error:?}"
      );
      assert!(error.message.contains(conflict), "{label}: {error:?}");
      let after = state.db.call(|c| db::versions(c)).await.unwrap();
      assert_eq!(before, after, "{label} 应有零笔资源落库");
    }

    let state = crate::rules::tests::test_state();
    for request in [
      json!({"fleet":{}}),
      json!({"changes":[{"op":"remove_var","name":"FIXTURE"}]}),
    ] {
      state
        .db
        .call(|c| {
          db::apply_write(
            c,
            &baseline_fixture(
              "var",
              "FIXTURE",
              json!({"value":"old"}),
              json!({}),
            ),
          )
        })
        .await
        .unwrap();
      let plan = crate::planner::make_plan(
        &state,
        serde_json::from_value(request).unwrap(),
      )
      .await
      .unwrap();
      assert!(plan.baseline_scope.is_none());
      assert!(plan.plan.base_versions.contains_key("var/FIXTURE"));
    }
  }

  #[tokio::test]
  async fn old_agent_cannot_delete_relative_bind() {
    let state = crate::rules::tests::test_state();
    state
      .hub
      .mock_agent("s1", false, |_| panic!("不应发送删除请求"));
    let err = run_step(
      &state,
      "r1",
      &Step::ServiceDown {
        server: "s1".into(),
        service: "app".into(),
        purge_data: false,
        instance_id: None,
        has_relative_mounts: true,
      },
      Arc::new(|_| {}),
      &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
  }

  #[tokio::test]
  async fn resumed_purge_clears_deleted_service_alerts() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        crate::pending::put_delete(
          c,
          ("r1", "p1"),
          &crate::pending::ServiceDeletePayload {
            service: "photos".into(),
            server: "s1".into(),
            instance_id: "svc_old".into(),
            purge_data: true,
            has_relative_mounts: false,
          },
        )?;
        c.execute(
          "INSERT INTO alert_acks (rule, subject, by_actor, at) VALUES
            ('port_down', 'photos:80', 'fixture', 1),
            ('server_offline', 'photos', 'fixture', 1)",
          [],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::ProjectDown { project, purge: true } if project == "photos"));
      Ok(serde_json::Value::Null)
    });
    state.hub.mock_shared_volumes_agent("s1");
    run_step(
      &state,
      "r2",
      &Step::ServiceDown {
        server: "s1".into(),
        service: "photos".into(),
        purge_data: true,
        instance_id: Some("svc_old".into()),
        has_relative_mounts: false,
      },
      Arc::new(|_| {}),
      &CancellationToken::new(),
    )
    .await
    .unwrap();
    let remaining: String = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT group_concat(rule) FROM alert_acks",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(remaining, "server_offline");
  }

  #[tokio::test]
  async fn offline_agent_is_reported_offline_for_relative_bind_delete()
   {
    let state = crate::rules::tests::test_state();
    let err = service_down(
      &state,
      &snapshot::Snapshot::default(),
      ("s1", "s1"),
      (false, None, true),
      Arc::new(|_| {}),
      &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentOffline);
  }

  #[tokio::test]
  async fn takeover_rollback_does_not_send_project_down_to_old_agent()
  {
    let state = crate::rules::tests::test_state();
    let (sent, received) = tokio::sync::oneshot::channel();
    let mut sent = Some(sent);
    state.hub.mock_agent("s1", false, move |op| {
      assert!(
        matches!(op, AgentOp::Unretire { items } if items.len() == 1)
      );
      sent.take().unwrap().send(()).unwrap();
      Ok(serde_json::Value::Null)
    });
    let progress: ProgressFn = Arc::new(|_| {});
    restore(
      &state,
      "s1",
      "s1",
      vec![Retired {
        id: "s1".into(),
        name: "s1".into(),
        renamed: None,
        restart: "no".into(),
        was_running: true,
      }],
      &progress,
    )
    .await;
    received.await.unwrap();
  }

  #[tokio::test]
  async fn migration_service_up_failure_restarts_source_and_resets_phase()
   {
    use crate::migrate::tests::{seed_migration, seed_service};
    let state = seed_service(false).await;
    seed_migration(&state, "synced", true).await;
    state.hub.mock_agent("s2", false, |op| {
      assert!(matches!(op, AgentOp::ProjectUp(up) if !up.no_start));
      Ok(serde_json::json!({"containers": [{"service": "notes", "name": "notes-1", "state": "exited"}],
        "images": [{"image": "fixture:1", "id": "i1", "digest": "fixture@sha256:abcd"}]}))
    });
    let (started, mut observed) = tokio::sync::oneshot::channel();
    let mut started = Some(started);
    state.hub.mock_agent("s1", false, move |op| {
      assert!(matches!(op, AgentOp::ProjectStart { .. }));
      started.take().unwrap().send(()).unwrap();
      Ok(serde_json::json!(true))
    });
    let step = Step::ServiceUp {
      images: Default::default(),
      service: "notes".into(),
      instance_id: None,
      expect: None,
      refresh_files_from: None,
    };
    assert!(
      run_step(
        &state,
        "r1",
        &step,
        Arc::new(|_| {}),
        &CancellationToken::new()
      )
      .await
      .is_err()
    );
    observed.try_recv().unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    assert_eq!(
      snap.pending.migrations["notes"].phase,
      crate::pending::MigratePhase::Pending
    );
    assert!(!snap.pending.migrations["notes"].payload.source_stopped);
    assert!(
      snap.deployed.is_empty()
        && snap.world.services["notes"].pins.is_empty()
    );
    state
      .db
      .call(|c| {
        assert_eq!(
          c.query_row("SELECT count(*) FROM cleanups", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
          0
        );
        Ok(())
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn failed_post_sync_step_restarts_source_of_skipped_deploy() {
    use crate::migrate::tests::{seed_migration, seed_service};
    let state = seed_service(false).await;
    seed_migration(&state, "synced", true).await;
    state.hub.mock_agent("s2", false, |op| {
      assert!(matches!(op, AgentOp::EnsureDirs { .. }));
      Err(ApiError::internal("创建目标目录失败"))
    });
    let (started, mut observed) = tokio::sync::oneshot::channel();
    let mut started = Some(started);
    state.hub.mock_agent("s1", false, move |op| {
      assert!(matches!(op, AgentOp::ProjectStart { project, .. } if project == "notes"));
      started.take().unwrap().send(()).unwrap();
      Ok(serde_json::json!(true))
    });
    let steps: Vec<_> = [
      Step::EnsureDirs {
        server: "s2".into(),
        dirs: vec!["/srv/notes/data".into()],
        after_sync: true,
      },
      Step::ServiceUp {
        images: Default::default(),
        service: "notes".into(),
        expect: None,
        refresh_files_from: None,
        instance_id: None,
      },
    ]
    .into_iter()
    .map(|step| StepPlan {
      title: "迁移".into(),
      items: vec![],
      step,
    })
    .collect();
    let run = Arc::new(Mutex::new(Run {
      run_id: "r1".into(),
      plan_id: String::new(),
      actor: None,
      retry_of: None,
      status: RunStatus::Running,
      started_at: Utc::now(),
      finished_at: None,
      steps: steps.iter().map(pending_run_step).collect(),
    }));
    let guard = state
      .locks
      .acquire(LockSpec::apply(["notes".into()]), "测试迁移")
      .unwrap();
    execute(
      state.clone(),
      run.clone(),
      steps,
      (0, false, None, None),
      None,
      CancellationToken::new(),
      (guard, vec![]),
    )
    .await;
    observed.try_recv().unwrap();
    assert_eq!(lock(&run).steps[1].status, StepStatus::Skipped);
    let snap = snapshot::load(&state.db).await.unwrap();
    let migration = &snap.pending.migrations["notes"];
    assert_eq!(
      migration.phase,
      crate::pending::MigratePhase::Pending
    );
    assert!(!migration.payload.source_stopped);
  }

  #[tokio::test]
  async fn failed_source_recovery_suggests_restart_on_source() {
    use crate::migrate::tests::{seed_migration, seed_service};
    let state = seed_service(false).await;
    seed_migration(&state, "synced", true).await;
    let mut starts = 0;
    state.hub.mock_agent("s1", false, move |op| {
      match op {
        AgentOp::ProjectStart { project, .. }
          if project == "notes" =>
        {
          starts += 1;
          if starts == 1 {
            return Err(ApiError::internal("启动失败"));
          }
        }
        AgentOp::ProjectStop { project } if project == "notes" => {
          assert_eq!(starts, 1)
        }
        AgentOp::ProjectStatus { .. } => return Ok(serde_json::json!([{
          "project": "notes", "containers": [{"name": "notes-1", "service": "notes", "state": "running"}]
        }])),
        _ => panic!("意外请求"),
      }
      Ok(serde_json::json!(true))
    });
    let cancel = CancellationToken::new();
    let progress: ProgressFn = Arc::new(|_| {});
    let up = Step::ServiceUp {
      images: Default::default(),
      service: "notes".into(),
      instance_id: None,
      expect: None,
      refresh_files_from: None,
    };
    let error =
      run_step(&state, "r1", &up, progress.clone(), &cancel)
        .await
        .unwrap_err();
    assert!(
      error.hint.unwrap().contains("wharf service restart notes")
    );
    let restart = Step::ServiceRestart {
      service: "notes".into(),
      scheduled: None,
      container: None,
    };
    run_step(&state, "r2", &restart, progress, &cancel)
      .await
      .unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    assert!(!snap.pending.migrations["notes"].payload.source_stopped);
  }

  #[tokio::test]
  async fn disabling_project_env_rejects_reconnected_old_agent() {
    let state = crate::migrate::tests::seed_service(false).await;
    state.db.call(|c| {
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id)
         SELECT name, 's2', 'test', 'old', '', '[]', 0,
         json_set(spec, '$.compose_env', json('true')), json_extract(meta, '$.instance_id')
         FROM resources WHERE kind = 'service' AND name = 'notes'", [],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    state.hub.mock_agent("s2", false, |_| {
      panic!("关闭项目变量不能派发给旧 agent")
    });
    let step = Step::ServiceUp {
      images: Default::default(),

      service: "notes".into(),
      expect: None,
      instance_id: None,
      refresh_files_from: None,
    };
    let error = run_step(
      &state,
      "r1",
      &step,
      Arc::new(|_| {}),
      &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(error.message.contains("项目变量"));
  }

  #[tokio::test]
  async fn starting_precreated_service_marks_its_deployment_started()
  {
    let state = crate::migrate::tests::seed_service(true).await;
    let step = Step::ServiceUp {
      images: Default::default(),
      service: "notes".into(),
      instance_id: None,
      expect: None,
      refresh_files_from: None,
    };
    state.hub.mock_agent("s2", false, |_| {
      panic!("不能对旧 agent 部署停机服务")
    });
    let cancel = CancellationToken::new();
    let result =
      run_step(&state, "r1", &step, Arc::new(|_| {}), &cancel).await;
    assert_eq!(result.unwrap_err().code, ErrorCode::Conflict);
    state.hub.mock_safe_migrate_agent("s2", |op, _| {
      assert!(matches!(op, AgentOp::ProjectUp(up) if up.no_start && !up.rollback && up.trial.is_none()));
      Some(Ok(serde_json::json!({"containers": [
        {"service": "notes", "name": "notes-1", "state": "created"}
      ], "images": []})))
    });
    run_step(&state, "r2", &step, Arc::new(|_| {}), &cancel)
      .await
      .unwrap();
    state
      .db
      .call(|c| {
        assert!(
          !c.query_row("SELECT started FROM deployments", [], |r| {
            r.get::<_, bool>(0)
          })
          .unwrap()
        );
        Ok(())
      })
      .await
      .unwrap();
    state.db.call(|c| {
      c.execute(
        "UPDATE resources SET spec = json_set(json_remove(spec, '$.stopped'), '$.wait_for', json(?1)) WHERE kind = 'service' AND name = 'notes'",
        [r#"{"dns":{"kind":"dns","host":"check.example.test"}}"#],
      ).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let mut dns_ok = false;
    state.hub.mock_agent("s2", false, move |op| match op {
      AgentOp::NetProbe(job) => {
        assert_eq!(job.kind, wharf_api_types::net_probe::NetProbeKind::Dns);
        assert_eq!(job.target, "check.example.test");
        dns_ok = true;
        Ok(serde_json::json!({"elapsed_ms":0,"dns":{"ips":["203.0.113.1"],
          "elapsed_ms":0,"nameservers":[],"search":[]}}))
      }
      AgentOp::ProjectStart { project, containers } => {
        assert!(dns_ok && project == "notes" && containers.is_empty());
        Ok(serde_json::json!(true))
      }
      _ => panic!("额外的 agent 操作"),
    });
    state.hub.enable_mock_net_probe("s2");
    let start = Step::ServiceStart {
      service: "notes".into(),
      instance_id: snap.world.services["notes"].instance_id.clone(),
      expect: snap.applied["notes"].hash.clone(),
    };
    run_step(&state, "r3", &start, Arc::new(|_| {}), &cancel)
      .await
      .unwrap();
    state
      .db
      .call(|c| {
        assert!(
          c.query_row("SELECT started FROM deployments", [], |r| {
            r.get::<_, bool>(0)
          })
          .map_err(sql_err)?
        );
        Ok(())
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn live_limit_deployment_preserves_history_image_digest() {
    let state = crate::migrate::tests::seed_service(false).await;
    let digest = format!("sha256:{}", "a".repeat(64));
    let snap = snapshot::load(&state.db).await.unwrap();
    let row = &snap.world.services["notes"];
    let image = "fixture:1";
    record_deployment(
      &state,
      Deployed {
        service: "notes",
        server: "s2",
        run_id: "old-run",
        hash: "before",
        template: "",
        instance_id: &row.instance_id,
        spec: &row.spec,
        commit: None,
      },
      &ProjectUpResult {
        containers: vec![],
        images: vec![wharf_api_types::agent::ImageInfo {
          id: "sha256:local".into(),
          image: image.into(),
          digest: Some(format!("fixture@{digest}")),
        }],
        warnings: vec![],
        retired: vec![],
      },
    )
    .await
    .unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let (_, hash) = snapshot::service_resolved(
      &snap.world,
      &snap.net(&snap.world),
      "notes",
      &snap.render_values(&snap.world, "notes"),
    )
    .unwrap();
    state.hub.mock_agent("s2", false, |op| {
      assert!(matches!(op, AgentOp::ProjectUpdateLimits(_)));
      Ok(serde_json::json!(null))
    });
    let job = wharf_api_types::agent::ProjectLimitsJob {
      project: "notes".into(),
      before_hash: "before".into(),
      hash,
      compose: String::new(),
      changes: Default::default(),
      images: Default::default(),
    };
    service_limits_update(
      &state,
      &snap,
      "new-run",
      "s2",
      &job,
      Arc::new(|_| {}),
      &CancellationToken::new(),
    )
    .await
    .unwrap();
    let after = snapshot::load(&state.db).await.unwrap();
    assert_eq!(after.applied["notes"].digests[image], digest);
  }

  #[tokio::test]
  async fn rebuild_rejected_while_migration_pending() {
    let state = crate::migrate::tests::seed_service(false).await;
    crate::migrate::tests::seed_migration(&state, "pending", false)
      .await;
    let step = Step::Rebuild {
      service: "notes".into(),
      no_cache: false,
    };
    let error = run_step(
      &state,
      "r1",
      &step,
      Arc::new(|_| {}),
      &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
  }

  #[derive(Default)]
  struct DnsMock(Mutex<Vec<String>>);

  impl wharf_providers::DnsProvider for DnsMock {
    fn capabilities(&self) -> wharf_providers::DnsCapabilities {
      wharf_providers::DnsCapabilities::CLOUDFLARE
    }

    fn validate(
      &self,
      _: &str,
      _: &wharf_providers::DnsRecordSpec,
    ) -> Result<(), wharf_providers::ProviderError> {
      unreachable!()
    }

    fn list<'a>(
      &'a self,
      _: &'a str,
    ) -> wharf_providers::BoxFut<'a, Vec<RemoteRecord>> {
      unreachable!()
    }

    fn upsert<'a>(
      &'a self,
      _: &'a str,
      want: &'a wharf_providers::DnsRecordSpec,
      _: &'a Owner,
      existing: Option<&'a RemoteRecord>,
    ) -> wharf_providers::BoxFut<'a, RemoteRecord> {
      Box::pin(async move {
        let mut calls = lock(&self.0);
        if want.record_type.as_str() == "CNAME"
          && (existing.is_some() || calls.len() != 2)
        {
          return Err(wharf_providers::ProviderError::invalid(
            "记录类型冲突",
          ));
        }
        calls.push(existing.map_or_else(
          || "新建".into(),
          |r| format!("更新 {}", r.remote_id),
        ));
        Ok(RemoteRecord {
          scope: "zone".into(),
          remote_id: existing
            .map_or_else(|| "R3".into(), |r| r.remote_id.clone()),
          canonical: want.canonical(),
          marker: None,
        })
      })
    }

    fn delete<'a>(
      &'a self,
      _: &'a str,
      id: &'a str,
      _: Option<&'a Owner>,
    ) -> wharf_providers::BoxFut<'a, ()> {
      Box::pin(async move {
        lock(&self.0).push(format!("删除 {id}"));
        Ok(())
      })
    }
  }

  #[tokio::test]
  async fn dns_replaces_record_types_before_creating_cname() {
    use wharf_providers::{DnsRecordSpec, DnsRecordType};
    let state = crate::rules::tests::test_state();
    let entry = |id: &str, kind: &str| RemoteRef {
      scope: "zone".into(),
      remote_id: id.into(),
      record_type: Some(kind.into()),
    };
    let host = "a.example.com";
    for (ty, extra, expect, remaining) in [
      (
        DnsRecordType::CNAME,
        "AAAA",
        ["删除 R2", "删除 R1", "新建"].as_slice(),
        "R3",
      ),
      (
        DnsRecordType::A,
        "A",
        ["更新 R1", "删除 R2"].as_slice(),
        "R1",
      ),
    ] {
      let provider = DnsMock::default();
      let owner = Owner {
        id: "rt_new".into(),
      };
      for id in ["R1", "R2"] {
        add_owned(&state, "rt_old", host, "cf", "zone", id)
          .await
          .unwrap();
      }
      let spec = DnsRecordSpec {
        record_type: ty,
        content: if ty == DnsRecordType::CNAME {
          "target.example.com"
        } else {
          "203.0.113.1"
        }
        .into(),
        ttl: 1,
        proxied: ty == DnsRecordType::CNAME,
        priority: None,
        weight: None,
        port: None,
      };
      upsert_dns(
        &state,
        &provider,
        WriteGuard {
          hostname: host,
          account: "cf",
          kind: "cloudflare",
          run_id: "",
        },
        &owner,
        &spec,
        (Some(&entry("R1", "A")), &[entry("R2", extra)]),
        &CancellationToken::new(),
      )
      .await
      .unwrap();
      assert_eq!(lock(&provider.0).as_slice(), expect);
      state
        .db
        .call(move |c| {
          let owned = db::owned_records(c)?;
          assert!(owned.iter().any(
            |r| r.remote_id == remaining && r.route_id == "rt_new"
          ));
          assert!(
            !owned
              .iter()
              .any(|r| r.remote_id == "R2" || r.route_id == "rt_old")
          );
          Ok(())
        })
        .await
        .unwrap();
    }
  }

  #[tokio::test]
  async fn dns_writes_a_before_removing_aaaa() {
    use wharf_providers::{DnsRecordSpec, DnsRecordType};
    let state = crate::rules::tests::test_state();
    let want = DnsRecordSpec {
      record_type: DnsRecordType::A,
      content: "203.0.113.10".into(),
      ttl: 60,
      proxied: false,
      priority: None,
      weight: None,
      port: None,
    };
    let records = [
      RemoteRef {
        scope: "zone".into(),
        remote_id: "R1".into(),
        record_type: Some("AAAA".into()),
      },
      RemoteRef {
        scope: "zone".into(),
        remote_id: "R2".into(),
        record_type: Some("A".into()),
      },
    ];
    let owner = Owner {
      id: "rt_fixture".into(),
    };
    for (existing, extra, expected) in [
      (&records[0], &records[..0], ["新建", "删除 R1"]),
      (&records[1], &records[..1], ["更新 R2", "删除 R1"]),
    ] {
      let provider = DnsMock::default();
      upsert_dns(
        &state,
        &provider,
        WriteGuard {
          hostname: "a.example.com",
          account: "cf",
          kind: "cloudflare",
          run_id: "",
        },
        &owner,
        &want,
        (Some(existing), extra),
        &CancellationToken::new(),
      )
      .await
      .unwrap();
      assert_eq!(lock(&provider.0).as_slice(), expected);
    }
  }

  #[tokio::test]
  async fn offline_gateway_deletes_remote_tunnel_and_defers_connector()
   {
    let state = crate::migrate::tests::seed_service(false).await;
    state.db.call(|c| {
      c.execute("INSERT INTO tunnels VALUES ('edge','cf','scope','t1','hash',0)", []).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let mut destroyed = false;
    gateway_down(
      &state,
      &snap,
      "r1",
      ("s1", "edge", false),
      &(Arc::new(|_| {}) as ProgressFn),
      &CancellationToken::new(),
      async {
        destroyed = true;
        state
          .db
          .call(|c| {
            c.execute("DELETE FROM tunnels WHERE gateway='edge'", [])
              .map_err(sql_err)?;
            Ok(())
          })
          .await
      },
    )
    .await
    .unwrap();
    assert!(destroyed);
    let snap = snapshot::load(&state.db).await.unwrap();
    assert!(snap.tunnels.is_empty());
    let pending = &snap.pending.gateway_downs[0];
    assert_eq!(
      (&*pending.gateway, &*pending.server, pending.keep_tunnel),
      ("edge", "s1", true)
    );
  }

  #[tokio::test]
  async fn dns_502_skips_removing_old_site_and_explicit_skip_reaches_provider()
   {
    let state = crate::rules::tests::test_state();
    let mut world = crate::world::World::default();
    world.servers.insert(
      "s2".into(),
      crate::world::ServerRow {
        settings: serde_json::from_str(
          r#"{"public_ip":"203.0.113.2"}"#,
        )
        .unwrap(),
        version: 1,
      },
    );
    world.gateways.insert(
      "gw2".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_str(
          r#"{"kind":"caddy","server":"s2"}"#,
        )
        .unwrap(),
        version: 1,
      },
    );
    world.routes.insert("a.example.test".into(), crate::world::RouteRow {
      spec: serde_json::from_str(r#"{"hostname":"a.example.test","upstream":"100.64.0.2:80","gateway":"gw2"}"#).unwrap(),
      id: "rt_verify".into(),
      version: 1,
    });
    let writes = world.writes_from(&crate::world::World::default());
    state
      .db
      .call(move |c| {
        for write in writes {
          db::apply_write(c, &write)?;
        }
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_agent("s2", false, |op| Ok(match op {
      AgentOp::ProjectStatus { .. } => serde_json::json!([{
        "project":"wharf-gw-gw2","containers":[{"name":"gw2-1","service":"caddy","state":"running"}]
      }]),
      AgentOp::GatewayProbe(_) => serde_json::json!({
        "ok":false,"stage":"gateway_http_bad","status":502,"detail":"HTTP 502"
      }),
      _ => panic!("不应同步旧网关"),
    }));
    state.hub.enable_mock_failover_features("s2");
    let dns: Step = serde_json::from_value(serde_json::json!({
      "kind":"dns_upsert","hostname":"a.example.test","account":"fixture",
      "expected_gateway":"gw2","verify_target":true,
      "spec":{"record_type":"A","content":"203.0.113.2","proxied":false},
      "existing":null,"extra":[]
    })).unwrap();
    let steps: Vec<StepPlan> = [
      dns.clone(),
      Step::GatewaySync {
        gateway: "gw1".into(),
        after_dns: true,
        expect: None,
        stale_acme_domains: vec![],
      },
    ]
    .into_iter()
    .map(|step| StepPlan {
      step,
      title: "切入口".into(),
      items: vec![],
    })
    .collect();
    let run = Arc::new(Mutex::new(Run {
      run_id: "r-verify".into(),
      plan_id: String::new(),
      actor: None,
      retry_of: None,
      status: RunStatus::Running,
      started_at: Utc::now(),
      finished_at: None,
      steps: steps.iter().map(pending_run_step).collect(),
    }));
    let guard = state
      .locks
      .acquire(LockSpec::apply([]), "测试写入 DNS")
      .unwrap();
    let cancel = CancellationToken::new();
    execute(
      state.clone(),
      run.clone(),
      steps,
      (0, false, None, None),
      None,
      cancel.clone(),
      (guard, vec![]),
    )
    .await;
    {
      let run = lock(&run);
      let error = run.steps[0].error.as_ref().unwrap();
      assert_eq!(error.code, ErrorCode::Conflict);
      assert!(error.message.contains("HTTP 502"));
      assert_eq!(run.steps[1].status, StepStatus::Skipped);
    }
    let error = run_step_with_dns(
      &state,
      "r-skip",
      &dns,
      Arc::new(|_| {}),
      &cancel,
      (Some(false), None, false),
    )
    .await
    .unwrap_err();
    // 未配置测试厂商，进入查账号这一步即证明预验已被跳过。
    assert_eq!(error.code, ErrorCode::PlanStale);
    assert!(error.message.contains("账号"));
  }

  #[tokio::test]
  async fn independent_dns_batch_keeps_running_after_stale_step() {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::EnsureDirs { .. }));
      Ok(serde_json::Value::Null)
    });
    let dns: Step = serde_json::from_value(serde_json::json!({
      "kind":"dns_upsert","hostname":"a.example.com","account":"cf",
      "expected_gateway":"edge","spec":{"record_type":"A","content":"203.0.113.1","proxied":false},
      "existing":null,"extra":[]
    })).unwrap();
    let steps = [
      dns,
      Step::EnsureDirs {
        server: "s1".into(),
        dirs: vec![],
        after_sync: false,
      },
    ]
    .into_iter()
    .map(|step| StepPlan {
      step,
      items: vec![],
      title: "测试".into(),
    })
    .collect();
    let guard = state
      .locks
      .acquire(LockSpec::apply([]), "主备切换测试")
      .unwrap();
    let (_, results, _) =
      run_batch_sync(state, steps, guard, None).await.unwrap();
    assert_eq!(
      results[0].error.as_ref().unwrap().code,
      ErrorCode::PlanStale
    );
    assert_eq!(results[1].status, StepStatus::Done);
  }

  #[tokio::test]
  async fn capable_agent_restarts_in_one_operation_and_checks_running()
   {
    let state = crate::rules::tests::test_state();
    state.hub.mock_safe_gateway_agent("s1", |op| {
      assert!(matches!(op, AgentOp::ProjectRestart { project, container: None } if project == "notes"));
      Ok(serde_json::json!({"containers":[{"name":"notes-1","service":"notes","state":"exited"}],"images":[]}))
    });
    let progress: ProgressFn = Arc::new(|_| {});
    let err = service_restart(
      &state,
      "s1",
      "notes",
      None,
      false,
      &progress,
      &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentFailed);
  }

  #[tokio::test]
  async fn restart_one_container_never_falls_back_to_project_restart()
  {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s1", false, |op| {
      assert!(matches!(op, AgentOp::ProjectRestart { container: Some(c), .. } if c == "db"));
      Ok(serde_json::json!({"containers":[
        {"name":"stack-db-1","service":"db","state":"running"},
        {"name":"stack-web-1","service":"web","state":"exited","exit_code":1}
      ],"images":[]}))
    });
    let progress: ProgressFn = Arc::new(|_| {});
    let cancel = CancellationToken::new();
    let restart = || {
      service_restart(
        &state,
        "s1",
        "stack",
        Some("db"),
        false,
        &progress,
        &cancel,
      )
    };
    assert_eq!(
      restart().await.unwrap_err().code,
      ErrorCode::Conflict
    );
    state.hub.enable_mock_exec_v2("s1");
    restart().await.unwrap();
  }

  #[tokio::test]
  async fn legacy_restart_starts_even_if_stop_cancels() {
    let state = crate::rules::tests::test_state();
    let cancel = CancellationToken::new();
    state.hub.mock_agent("s1", false, |op| {
      Ok(match op {
        AgentOp::ProjectStop { .. } => serde_json::json!(true),
        AgentOp::ProjectStart { .. } => serde_json::json!(true),
        AgentOp::ProjectStatus { .. } => serde_json::json!([{
          "project": "notes", "containers": [{"name": "notes-1", "service": "notes", "state": "running"}]
        }]),
        _ => panic!("意外请求"),
      })
    });
    let during_stop = cancel.clone();
    let progress: ProgressFn = Arc::new(move |line| {
      if line == "已停止，正在重新启动" {
        during_stop.cancel();
      }
    });
    service_restart(
      &state, "s1", "notes", None, false, &progress, &cancel,
    )
    .await
    .unwrap();
    assert!(cancel.is_cancelled());
  }

  #[test]
  fn old_plan_without_fingerprint_still_runs() {
    let step: Step = serde_json::from_str(
      r#"{"kind":"service_up","service":"web"}"#,
    )
    .unwrap();
    assert_eq!(
      step,
      Step::ServiceUp {
        images: Default::default(),
        instance_id: None,
        service: "web".into(),
        expect: None,
        refresh_files_from: None,
      }
    );
    let with = serde_json::to_string(&Step::ServiceUp {
      images: Default::default(),
      instance_id: None,
      service: "web".into(),
      expect: Some("h".into()),
      refresh_files_from: None,
    })
    .unwrap();
    assert!(with.contains(r#""expect":"h""#));
    let gateway: Step = serde_json::from_str(
      r#"{"kind":"gateway_sync","gateway":"gw"}"#,
    )
    .unwrap();
    assert_eq!(
      gateway,
      Step::GatewaySync {
        gateway: "gw".into(),
        after_dns: false,
        expect: None,
        stale_acme_domains: vec![],
      }
    );
  }

  #[test]
  fn fingerprint_mismatch_asks_for_a_new_plan() {
    assert!(check_expect(None, "x", "服务 web").is_ok());
    assert!(check_expect(Some("x"), "x", "服务 web").is_ok());
    let e = check_expect(Some("x"), "y", "服务 web").unwrap_err();
    assert_eq!(e.code, ErrorCode::PlanStale);
    assert_eq!(e.suggest, ["wharf plan"]);
  }

  #[test]
  fn api_token_cannot_apply_opening_host_exec() {
    let now = Utc::now();
    let plan = Plan {
      plan_id: "p1".into(),
      status: PlanStatus::Pending,
      created_at: now,
      expires_at: now,
      base_versions: Default::default(),
      service_action: None,
      inputs: None,
      items: vec![wharf_api_types::plan::PlanItem {
        id: 1,
        address: "server/s1".into(),
        layer: wharf_api_types::plan::Layer::Config,
        action: wharf_api_types::plan::Action::Update,
        before: Some(serde_json::json!({})),
        after: Some(serde_json::json!({"host_exec": true})),
        impacts: vec![],
        reason: "修改配置".into(),
        changes: vec![],
        host_access: vec![],
        dependents: vec![],
        hidden_dependents: 0,
        stopping_service: false,
        auto_included_reason: None,
        hint: None,
      }],
      warnings: vec![],
      needs_host: vec![],
      needs_confirm: vec![],
      suggest: vec![],
      note: None,
      notes: vec![],
      can_arm: false,
      require_armed: false,
      targets: vec![],
      impact_scope: None,
      preflight: vec![],
      preflight_exempt: false,
      preflight_timed_out: false,
    };
    assert_eq!(
      crate::host_access::require_plan_host(
        &plan,
        &[],
        Some(&[]),
        &Perm::ALL.into_iter().collect(),
        false,
        &Default::default(),
        Some("core"),
      )
      .unwrap_err()
      .code,
      ErrorCode::Forbidden
    );
  }
}

#[tokio::test]
async fn purge_delete_rejects_old_agent_without_shared_volumes() {
  let state = crate::rules::tests::test_state();
  state
    .hub
    .mock_safe_delete_agent("s1", |_| panic!("不能发送删数请求"));
  let e = project_down(
    &state,
    ("s1", "photos"),
    true,
    false,
    Arc::new(|_| {}),
    &CancellationToken::new(),
  )
  .await
  .unwrap_err();
  assert_eq!(e.code, ErrorCode::Conflict);
  assert_eq!(e.suggest, ["wharf ops upgrade"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn execute_runs_independent_cross_server_steps_concurrently() {
  use std::sync::Condvar;
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      for srv in ["s1", "s2"] {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: crate::world::KIND_SERVER.into(),
            name: srv.into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  let gate = Arc::new((Mutex::new(0usize), Condvar::new()));
  for srv in ["s1", "s2"] {
    let gate = gate.clone();
    state.hub.mock_agent(srv, false, move |op| match op {
      AgentOp::EnsureDirs { .. } => {
        let (lock_count, cvar) = &*gate;
        let mut count = lock_count.lock().unwrap();
        *count += 1;
        cvar.notify_all();
        let (_guard, wait) = cvar
          .wait_timeout_while(count, Duration::from_secs(3), |c| {
            *c < 2
          })
          .unwrap();
        assert!(
          !wait.timed_out(),
          "不同服务器的独立步骤必须并发执行"
        );
        Ok(serde_json::json!({}))
      }
      _ => Ok(serde_json::json!({})),
    });
  }
  let steps = vec![
    StepPlan {
      items: vec![1],
      title: "在 s1 建目录".into(),
      step: Step::EnsureDirs {
        server: "s1".into(),
        dirs: vec!["/srv/a".into()],
        after_sync: false,
      },
    },
    StepPlan {
      items: vec![2],
      title: "在 s2 建目录".into(),
      step: Step::EnsureDirs {
        server: "s2".into(),
        dirs: vec!["/srv/b".into()],
        after_sync: false,
      },
    },
  ];
  let run_id = "r_parallel_test".to_string();
  let run = Run {
    run_id: run_id.clone(),
    actor: Some("测试".into()),
    retry_of: None,
    plan_id: "p_parallel".into(),
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  };
  let body = serde_json::to_string(&run).unwrap();
  let rid = run_id.clone();
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO runs (id, plan_id, status, body, started_at, actor) VALUES (?1, 'p_parallel', 'running', ?2, ?3, '测试')",
        params![rid, body, now_ms()],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let guard = state
    .locks
    .acquire(LockSpec::apply([]), "并发测试")
    .unwrap();
  let shared = Arc::new(Mutex::new(run));
  let cancel = CancellationToken::new();
  execute(
    state.clone(),
    shared.clone(),
    steps,
    (0, false, None, None),
    None,
    cancel,
    (guard, vec![]),
  )
  .await;
  let final_run = lock(&shared).clone();
  assert_eq!(final_run.status, RunStatus::Succeeded);
  assert_eq!(final_run.steps[0].status, StepStatus::Done);
  assert_eq!(final_run.steps[1].status, StepStatus::Done);
}
