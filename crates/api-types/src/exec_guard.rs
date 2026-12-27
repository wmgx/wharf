//! 27-4 执行保障（带保险的执行、撤销、操作排队、控制面升级体检与自身回滚）共享类型。

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{ApiError, ErrorCode};

/// 带保险的执行允许的确认窗口下限与上限（秒）。
pub const ARMED_MIN_SECS: u64 = 30;
pub const ARMED_MAX_SECS: u64 = 1800;
/// 操作排队允许的最大等待时长（秒）。
pub const WAIT_LOCK_MAX_SECS: u64 = 600;

/// 解析人类可读时长字符串（如 `30s`、`3m`、`180`），返回秒数并校验上下限。
pub fn parse_duration_secs(
  raw: &str,
  min: u64,
  max: u64,
) -> Result<u64, ApiError> {
  let s = raw.trim().to_ascii_lowercase();
  let invalid = || {
    ApiError::new(
      ErrorCode::InvalidInput,
      format!("时长格式不对：{raw}"),
    )
    .with_hint(format!("请传 {min} 到 {max} 秒，例如 60s、3m 或 180"))
  };
  if s.is_empty() {
    return Err(invalid());
  }
  let (digits, mul) = if let Some(n) = s.strip_suffix('s') {
    (n, 1u64)
  } else if let Some(n) = s.strip_suffix('m') {
    (n, 60u64)
  } else if let Some(n) = s.strip_suffix('h') {
    (n, 3600u64)
  } else {
    (s.as_str(), 1u64)
  };
  if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit())
  {
    return Err(invalid());
  }
  let value: u64 = digits.parse().map_err(|_| invalid())?;
  let secs = value.checked_mul(mul).ok_or_else(invalid)?;
  if !(min..=max).contains(&secs) {
    return Err(
      ApiError::new(
        ErrorCode::InvalidInput,
        format!("时长超出范围：{raw}（须在 {min} 到 {max} 秒之间）"),
      )
      .with_hint(format!("例如 {}s 或 3m", min.max(30))),
    );
  }
  Ok(secs)
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ArmedStatus {
  Running,
  PendingConfirm,
  Confirmed,
  RollingBack,
  RolledBack,
  RollbackFailed,
}

impl ArmedStatus {
  pub fn is_active(self) -> bool {
    matches!(
      self,
      Self::Running | Self::PendingConfirm | Self::RollingBack
    )
  }
}

/// 为 27-5（SSH/防火墙/组网 ACL/紧急关门）预留的扩展回滚钩子描述。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ArmedRollbackHook {
  pub kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  #[serde(default)]
  pub payload: serde_json::Value,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ArmedApplyView {
  pub run_id: String,
  pub plan_id: String,
  pub status: ArmedStatus,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub confirm_within_secs: u64,
  pub armed_at_ms: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub confirm_started_at_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub deadline_at_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub remaining_secs: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub confirmed_at_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_trigger: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_run_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_error: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub watch_servers: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub disconnected_servers: Vec<String>,
  #[serde(default)]
  pub hooks_count: usize,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct ArmedConfirmRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct ArmedRollbackRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct UndoStatusView {
  pub available: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub plan_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub at_ms: Option<i64>,
  pub reversible: bool,
  pub already_undone: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub summary: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub non_reversible_reasons: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub stale_resources: Vec<String>,
  #[serde(default)]
  pub can_undo: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub resources: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub undo_of: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub undone_by: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UndoRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  /// 仅兼容旧客户端，不再允许跳过检查。
  #[serde(default)]
  pub force: bool,
  /// 从执行记录发起时，限定要撤回的原计划。续跑沿用同一计划编号。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expected_plan_id: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ActiveLockInfo {
  pub id: u64,
  pub title: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  pub acquired_at_ms: i64,
  pub held_secs: u64,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct QueuedLockInfo {
  pub position: usize,
  pub title: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub enqueued_at_ms: i64,
  pub waiting_secs: u64,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct LockQueueView {
  pub active: Vec<ActiveLockInfo>,
  pub queued: Vec<QueuedLockInfo>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct UpgradeServerCheck {
  pub server: String,
  pub online: bool,
  pub joined: bool,
  pub is_core: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub agent_build: Option<String>,
  pub needs_upgrade: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disk_free_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub docker_disk_free_bytes: Option<u64>,
  pub status: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub blockers: Vec<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreRollbackTarget {
  pub previous_version: String,
  pub previous_build: String,
  pub previous_image: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_image_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshot_id: Option<String>,
  pub upgraded_at_ms: i64,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct UpgradePreflightView {
  pub ready: bool,
  pub current_version: String,
  pub current_build: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest_build: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub core_server: Option<String>,
  pub core_verified: bool,
  pub safe_mode: bool,
  pub core_move_frozen: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub blockers: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub active_locks: Vec<ActiveLockInfo>,
  pub servers: Vec<UpgradeServerCheck>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest_upgrade_snapshot: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_target: Option<CoreRollbackTarget>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreRollbackRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub to_tag: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshot_id: Option<String>,
  #[serde(default)]
  pub restore_db: bool,
  #[serde(default)]
  pub skip_snapshot: bool,
  #[serde(default)]
  pub dry_run: bool,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreRollbackPreview {
  pub current_version: String,
  pub current_build: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub core_server: Option<String>,
  pub can_rollback: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_image: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_build: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshot_id: Option<String>,
  pub restore_db: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub blockers: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub recorded: Option<CoreRollbackTarget>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreRollbackResult {
  pub image: String,
  pub started: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshot_restored: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pre_rollback_snapshot: Option<String>,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_duration_secs_handles_units_and_bounds() {
    assert_eq!(parse_duration_secs("30s", 30, 1800).unwrap(), 30);
    assert_eq!(parse_duration_secs("3m", 30, 1800).unwrap(), 180);
    assert_eq!(parse_duration_secs("180", 30, 1800).unwrap(), 180);
    assert_eq!(parse_duration_secs("1h", 30, 3600).unwrap(), 3600);
    assert!(parse_duration_secs("10s", 30, 1800).is_err());
    assert!(parse_duration_secs("31m", 30, 1800).is_err());
    assert!(parse_duration_secs("abc", 30, 1800).is_err());
    assert!(parse_duration_secs("", 30, 1800).is_err());
  }
}
