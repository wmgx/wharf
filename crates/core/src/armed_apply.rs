//! 带保险的执行（`wharf apply --confirm-within <时长>`）。
//!
//! 变更完成后进入确认窗口：若在窗口内未确认、主执行失败、或目标机 agent
//! 在确认前断线超过宽限时长，看门狗自动生成并执行反向计划回滚配置。
//!
//! 同时为 27-5（SSH / 防火墙 / 组网 ACL / 紧急关门）预留 `rollback_hooks` 扩展位。

use std::{
  collections::BTreeSet,
  sync::{Arc, Mutex},
  time::Duration,
};

use axum::{Extension, Json, extract::State};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  exec_guard::{
    ARMED_MAX_SECS, ARMED_MIN_SECS, ArmedApplyView,
    ArmedConfirmRequest, ArmedRollbackHook, ArmedRollbackRequest,
    ArmedStatus,
  },
  spec::Change,
  view::{Issue, IssueLevel, Perm},
};

use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{self, Write, json_err, now_ms},
  planner::{Step, StepPlan},
  state::AppState,
  undo::UndoRecord,
  world::{KIND_GATEWAY, KIND_SERVER, KIND_SERVICE, World},
};

mod watchdog;
pub use watchdog::spawn_recovery;
pub(crate) use watchdog::{execute_rollback, on_run_finished};

pub const ARMED_KEY: &str = "armed.active";
pub const AUTO_ROLLBACK_ACTOR: &str = "带保险自动回滚";
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_DISCONNECT_GRACE: Duration = Duration::from_secs(15);

#[derive(Clone, Default)]
pub struct ArmedState {
  inner: Arc<Mutex<ArmedRuntime>>,
  pub(crate) completion: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Default)]
struct ArmedRuntime {
  active_run_id: Option<String>,
  watchdog_cancel: Option<CancellationToken>,
  #[cfg(test)]
  poll_interval: Option<Duration>,
  #[cfg(test)]
  disconnect_grace: Option<Duration>,
  #[cfg(test)]
  confirm_override: Option<Duration>,
}

impl ArmedState {
  fn poll_interval(&self) -> Duration {
    #[cfg(test)]
    {
      self
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .poll_interval
        .unwrap_or(DEFAULT_POLL_INTERVAL)
    }
    #[cfg(not(test))]
    {
      DEFAULT_POLL_INTERVAL
    }
  }

  fn disconnect_grace(&self) -> Duration {
    #[cfg(test)]
    {
      self
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .disconnect_grace
        .unwrap_or(DEFAULT_DISCONNECT_GRACE)
    }
    #[cfg(not(test))]
    {
      DEFAULT_DISCONNECT_GRACE
    }
  }

  fn confirm_window_ms(&self, confirm_within_secs: u64) -> i64 {
    #[cfg(test)]
    {
      if let Some(d) = self
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .confirm_override
      {
        return d.as_millis() as i64;
      }
    }
    (confirm_within_secs as i64).saturating_mul(1000)
  }

  #[cfg(test)]
  pub(crate) fn set_test_timings(
    &self,
    poll: Duration,
    disconnect_grace: Duration,
    confirm_override: Duration,
  ) {
    let mut rt = self.inner.lock().unwrap_or_else(|p| p.into_inner());
    rt.poll_interval = Some(poll);
    rt.disconnect_grace = Some(disconnect_grace);
    rt.confirm_override = Some(confirm_override);
  }

  fn register_watchdog(&self, run_id: &str) -> CancellationToken {
    let mut rt = self.inner.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(prev) = rt.watchdog_cancel.take() {
      prev.cancel();
    }
    let cancel = CancellationToken::new();
    rt.active_run_id = Some(run_id.to_string());
    rt.watchdog_cancel = Some(cancel.clone());
    cancel
  }

  fn cancel_watchdog(&self, run_id: &str) {
    let mut rt = self.inner.lock().unwrap_or_else(|p| p.into_inner());
    if rt.active_run_id.as_deref() == Some(run_id) {
      if let Some(cancel) = rt.watchdog_cancel.take() {
        cancel.cancel();
      }
      rt.active_run_id = None;
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ArmedRecord {
  pub run_id: String,
  pub plan_id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub confirm_within_secs: u64,
  pub armed_at_ms: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub confirm_started_at_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub deadline_at_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub confirmed_at_ms: Option<i64>,
  pub status: ArmedStatus,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_trigger: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_run_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_error: Option<String>,
  #[serde(default)]
  pub watch_servers: Vec<String>,
  #[serde(default)]
  pub disconnected_servers: Vec<String>,
  #[serde(default)]
  pub undo_changes: Vec<Change>,
  #[serde(default)]
  pub rollback_hooks: Vec<ArmedRollbackHook>,
}

impl ArmedRecord {
  pub(crate) fn to_view(&self, now: i64) -> ArmedApplyView {
    let remaining_secs = (self.status == ArmedStatus::PendingConfirm)
      .then_some(self.deadline_at_ms)
      .flatten()
      .map(|deadline| (deadline - now).max(0) / 1000);
    ArmedApplyView {
      run_id: self.run_id.clone(),
      plan_id: self.plan_id.clone(),
      status: self.status,
      actor: self.actor.clone(),
      confirm_within_secs: self.confirm_within_secs,
      armed_at_ms: self.armed_at_ms,
      confirm_started_at_ms: self.confirm_started_at_ms,
      deadline_at_ms: self.deadline_at_ms,
      remaining_secs,
      confirmed_at_ms: self.confirmed_at_ms,
      rollback_trigger: self.rollback_trigger.clone(),
      rollback_run_id: self.rollback_run_id.clone(),
      rollback_error: self.rollback_error.clone(),
      watch_servers: self.watch_servers.clone(),
      disconnected_servers: self.disconnected_servers.clone(),
      hooks_count: self.rollback_hooks.len(),
    }
  }
}

pub(crate) fn load_from_conn(
  c: &Connection,
) -> Result<Option<ArmedRecord>, ApiError> {
  let Some(raw) = db::setting(c, ARMED_KEY)? else {
    return Ok(None);
  };
  Ok(serde_json::from_str(&raw).ok())
}

pub(crate) fn save_in_tx(
  c: &Connection,
  record: &ArmedRecord,
) -> Result<(), ApiError> {
  let raw = serde_json::to_string(record).map_err(json_err)?;
  db::set_setting(c, ARMED_KEY, Some(&raw))
}

pub(crate) fn validate_window(secs: u64) -> Result<(), ApiError> {
  if !(ARMED_MIN_SECS..=ARMED_MAX_SECS).contains(&secs) {
    return Err(
      ApiError::new(
        ErrorCode::InvalidInput,
        format!(
          "--confirm-within 必须在 {ARMED_MIN_SECS} 到 {ARMED_MAX_SECS} 秒之间"
        ),
      )
      .with_hint("例如 --confirm-within 180s 或 --confirm-within 3m"),
    );
  }
  Ok(())
}

fn step_servers(step: &Step, world: &World) -> Vec<String> {
  match step {
    Step::Protected { operation } => {
      operation.server().map(str::to_string).into_iter().collect()
    }
    Step::EnsureDirs { server, .. }
    | Step::AdoptData { server, .. }
    | Step::ServiceLimitsUpdate { server, .. }
    | Step::GatewayDown { server, .. }
    | Step::LinkUp { server, .. }
    | Step::LinkDown { server, .. }
    | Step::TailscaleUp { server, .. }
    | Step::DockerProxy { server }
    | Step::Baseline { server }
    | Step::Egress { server }
    | Step::ServiceDown { server, .. }
    | Step::CleanupData { server, .. }
    | Step::CleanupArchive { server, .. }
    | Step::AgentUpgrade { server }
    | Step::Prune { server, .. } => vec![server.clone()],
    Step::VolumeSync { from, to, .. }
    | Step::TaskMove { from, to, .. } => {
      vec![from.clone(), to.clone()]
    }
    Step::TaskRestore { server, target, .. } => {
      vec![server.clone(), target.clone()]
    }
    Step::ServiceUp { service, .. }
    | Step::Rebuild { service, .. }
    | Step::ServiceStop { service }
    | Step::ServiceStart { service, .. }
    | Step::ServiceRestart { service, .. } => world
      .services
      .get(service)
      .map(|s| vec![s.spec.server.clone()])
      .unwrap_or_default(),
    Step::GatewaySync { gateway, .. } => world
      .gateways
      .get(gateway)
      .map(|g| vec![g.spec.server.clone()])
      .unwrap_or_default(),
    _ => vec![],
  }
}

fn collect_watch_servers(
  state: &AppState,
  before: &World,
  after: &World,
  writes: &[Write],
  steps: &[StepPlan],
) -> Vec<String> {
  let mut touched = BTreeSet::new();
  for write in writes {
    let (kind, name) = match write {
      Write::Upsert { kind, name, .. }
      | Write::Delete { kind, name } => {
        (kind.as_str(), name.as_str())
      }
      Write::UpsertSecret { .. }
      | Write::SetRouteSsoAccount { .. } => continue,
    };
    match kind {
      KIND_SERVER => {
        touched.insert(name.to_string());
      }
      KIND_SERVICE => {
        if let Some(s) = before.services.get(name) {
          touched.insert(s.spec.server.clone());
        }
        if let Some(s) = after.services.get(name) {
          touched.insert(s.spec.server.clone());
        }
      }
      KIND_GATEWAY => {
        if let Some(g) = before.gateways.get(name) {
          touched.insert(g.spec.server.clone());
        }
        if let Some(g) = after.gateways.get(name) {
          touched.insert(g.spec.server.clone());
        }
      }
      _ => {}
    }
  }
  for entry in steps {
    for server in step_servers(&entry.step, after) {
      touched.insert(server);
    }
  }
  touched
    .into_iter()
    .filter(|server| state.hub.is_online(server))
    .collect()
}

/// 静态判断该计划是否支持带保险执行（`confirm_within_secs`）。
/// 与 `apply::start_with_actor`、`prepare_in_tx` 保持同一套判定规则。
pub(crate) fn plan_supports_armed(
  before: &World,
  writes: &[Write],
  steps: &[StepPlan],
  has_force_remove: bool,
) -> bool {
  if has_force_remove
    || steps.iter().any(|entry| {
      matches!(
        entry.step,
        Step::Cloud { .. }
          | Step::TaskMove { .. }
          | Step::TaskRestore { .. }
      )
    })
  {
    return false;
  }
  let undo =
    crate::undo::build_record(before, writes, steps, "", "", None, 0);
  if !undo.non_reversible_reasons.is_empty() {
    return false;
  }
  let has_protected = steps
    .iter()
    .any(|entry| matches!(entry.step, Step::Protected { .. }));
  !undo.inverse_changes.is_empty() || has_protected
}

/// 在 apply 事务内校验并构建 `ArmedRecord`（与配置提交原子落库）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_in_tx(
  c: &Connection,
  state: &AppState,
  before: &World,
  after: &World,
  writes: &[Write],
  steps: &[StepPlan],
  undo: &UndoRecord,
  confirm_within_secs: u64,
) -> Result<ArmedRecord, ApiError> {
  validate_window(confirm_within_secs)?;
  if let Some(existing) = load_from_conn(c)?
    && existing.status.is_active()
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "当前已有进行中的带保险执行（{}），请先确认或回滚后再发起新的带保险执行",
          existing.run_id
        ),
      )
      .with_hint("运行 wharf run armed 查看状态，wharf run confirm 确认或 wharf run rollback 回滚")
      .suggest("wharf run armed"),
    );
  }
  if !undo.non_reversible_reasons.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "该计划包含不可自动回滚的步骤，不能使用 --confirm-within：{}",
          undo.non_reversible_reasons.join("；")
        ),
      )
      .with_hint("请去掉 --confirm-within 或拆分不可逆变更"),
    );
  }
  let rollback_hooks = steps
    .iter()
    .filter_map(|entry| {
      if let Step::Protected { operation } = &entry.step {
        Some(operation.hook())
      } else {
        None
      }
    })
    .collect::<Result<Vec<_>, _>>()?;
  if undo.inverse_changes.is_empty() && rollback_hooks.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "该计划没有可自动回滚的配置变更，不支持 --confirm-within",
      )
      .with_hint("仅带可逆配置改动的计划支持带保险执行"),
    );
  }
  let watch_servers =
    collect_watch_servers(state, before, after, writes, steps);
  Ok(ArmedRecord {
    run_id: undo.run_id.clone(),
    plan_id: undo.plan_id.clone(),
    actor: undo.actor.clone(),
    confirm_within_secs,
    armed_at_ms: now_ms(),
    confirm_started_at_ms: None,
    deadline_at_ms: None,
    confirmed_at_ms: None,
    status: ArmedStatus::Running,
    rollback_trigger: None,
    rollback_run_id: None,
    rollback_error: None,
    watch_servers,
    disconnected_servers: Vec::new(),
    undo_changes: undo.inverse_changes.clone(),
    rollback_hooks,
  })
}

/// 接入 `/api/status` 概览问题列表（纯只读）。
pub async fn issues(state: &AppState) -> Vec<Issue> {
  let Ok(Some(record)) = state.db.call(|c| load_from_conn(c)).await
  else {
    return Vec::new();
  };
  let now = now_ms();
  match record.status {
    ArmedStatus::PendingConfirm => {
      let rem =
        record.deadline_at_ms.map_or(0, |d| (d - now).max(0) / 1000);
      vec![Issue {
        code: "armed_apply_pending".into(),
        level: IssueLevel::Warn,
        subject: None,
        title: format!(
          "带保险执行 {} 等待确认（剩余 {rem}s），超时将自动回滚",
          record.run_id
        ),
        hint: Some(
          "确认正常请运行 wharf run confirm；需要撤回请运行 wharf run rollback"
            .into(),
        ),
        ack: None,
        alert: None,
      }]
    }
    ArmedStatus::RollbackFailed => vec![Issue {
      code: "armed_apply_rollback_failed".into(),
      level: IssueLevel::Fault,
      subject: None,
      title: format!(
        "带保险执行 {} 自动回滚失败：{}",
        record.run_id,
        record.rollback_error.as_deref().unwrap_or("未知错误")
      ),
      hint: Some(
        "请运行 wharf run armed 查看详情并人工核对恢复".into(),
      ),
      ack: None,
      alert: None,
    }],
    _ => Vec::new(),
  }
}

/// `GET /api/apply/armed`：纯只读查看当前/最近一次带保险执行状态。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Option<ArmedApplyView>> {
  auth.require(Perm::Read)?;
  let now = now_ms();
  let view = s
    .db
    .call(move |c| Ok(load_from_conn(c)?.map(|r| r.to_view(now))))
    .await?;
  Ok(Json(view))
}

/// `POST /api/apply/confirm`：确认带保险执行生效并解除自动回滚。
pub async fn confirm(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  body: Option<Json<ArmedConfirmRequest>>,
) -> ApiResult<ArmedApplyView> {
  auth.require(Perm::Apply)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let write = s
    .core_move
    .background_write("确认带保险执行")
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Conflict,
        "控制面正在迁移，请稍后重试确认",
      )
    })?;
  let record = tokio::spawn(async move {
    let _write = write;
    confirm_record(s, auth, req).await
  })
  .await
  .map_err(|_| ApiError::internal("确认执行异常中断"))??;
  audit.set_detail(format!("确认带保险执行 {}", record.run_id));
  Ok(Json(record.to_view(now_ms())))
}

async fn confirm_record(
  s: Arc<AppState>,
  auth: Auth,
  req: ArmedConfirmRequest,
) -> Result<ArmedRecord, ApiError> {
  let _completion = s.armed.completion.lock().await;
  let now = now_ms();
  let active = s.db.call(|c| load_from_conn(c)).await?;
  if let Some(record) = &active
    && !record.rollback_hooks.is_empty()
  {
    crate::protection::require_admin(&auth)?;
    if record
      .rollback_hooks
      .iter()
      .any(|hook| hook.server.is_some())
    {
      auth.require(Perm::Host).map_err(|e| e.0)?;
    }
    if record.status == ArmedStatus::PendingConfirm
      && req
        .run_id
        .as_ref()
        .is_none_or(|expected| expected == &record.run_id)
    {
      if record
        .deadline_at_ms
        .is_some_and(|deadline| now >= deadline)
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "确认窗口已经结束",
        ));
      }
      crate::protection::complete_hooks(&s, record, true).await?;
    }
  }
  let record = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(db::sql_err)?;
      let mut record = load_from_conn(&tx)?.ok_or_else(|| {
        ApiError::not_found("当前没有带保险执行记录")
      })?;
      if let Some(expected) = &req.run_id
        && &record.run_id != expected
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          format!(
            "当前活跃的带保险执行是 {}，不是 {expected}",
            record.run_id
          ),
        ));
      }
      match record.status {
        ArmedStatus::PendingConfirm => {
          record.status = ArmedStatus::Confirmed;
          record.confirmed_at_ms = Some(now);
          save_in_tx(&tx, &record)?;
          tx.commit().map_err(db::sql_err)?;
          Ok(record)
        }
        ArmedStatus::Confirmed => Ok(record),
        ArmedStatus::Running => Err(ApiError::new(
          ErrorCode::Conflict,
          "主执行尚未完成，请等待执行完成后再确认",
        )),
        ArmedStatus::RollingBack => Err(ApiError::new(
          ErrorCode::Conflict,
          "已触发自动回滚，无法再确认",
        )),
        ArmedStatus::RolledBack | ArmedStatus::RollbackFailed => {
          Err(ApiError::new(
            ErrorCode::Conflict,
            "该次带保险执行已回滚，无法再确认",
          ))
        }
      }
    })
    .await?;
  s.armed.cancel_watchdog(&record.run_id);
  Ok(record)
}

/// `POST /api/apply/rollback`：在确认窗口内主动触发回滚。
pub async fn rollback(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  body: Option<Json<ArmedRollbackRequest>>,
) -> ApiResult<ArmedApplyView> {
  auth.require(Perm::Apply)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let record = s
    .db
    .call(|c| load_from_conn(c))
    .await?
    .ok_or_else(|| ApiError::not_found("当前没有带保险执行记录"))?;
  if !record.rollback_hooks.is_empty() {
    crate::protection::require_admin(&auth)?;
  }
  if let Some(expected) = &req.run_id
    && &record.run_id != expected
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "当前活跃的带保险执行是 {}，不是 {expected}",
          record.run_id
        ),
      )
      .into(),
    );
  }
  if record.status == ArmedStatus::Running {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "主执行仍在进行中，请先取消主执行（取消后会自动回滚）",
      )
      .suggest(format!("wharf run cancel {}", record.run_id))
      .into(),
    );
  }
  if record.status != ArmedStatus::PendingConfirm {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "当前带保险执行状态为 {:?}，无法手动回滚",
          record.status
        ),
      )
      .into(),
    );
  }
  let reason = req.reason.as_deref().unwrap_or("manual");
  audit.set_detail(format!(
    "手动回滚带保险执行 {}（{reason}）",
    record.run_id
  ));
  let write = s
    .core_move
    .background_write("手动回滚带保险执行")
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Conflict,
        "控制面正在迁移，请稍后重试回滚",
      )
    })?;
  let state = s.clone();
  let reason = reason.to_string();
  tokio::spawn(async move {
    let _write = write;
    execute_rollback(state, record.run_id, &reason, Vec::new(), true)
      .await;
  })
  .await
  .map_err(|_| ApiError::internal("回滚执行异常中断"))?;
  let updated = s
    .db
    .call(|c| load_from_conn(c))
    .await?
    .ok_or_else(|| ApiError::internal("回滚状态缺失"))?;
  Ok(Json(updated.to_view(now_ms())))
}

#[cfg(test)]
mod tests;
