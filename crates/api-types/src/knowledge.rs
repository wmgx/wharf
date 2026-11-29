//! 知识层视图与请求（全局备忘、开局摘要）。

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
  ErrorCode,
  plan::RunStatus,
  view::{Issue, Tone},
};

fn is_zero(n: &usize) -> bool {
  *n == 0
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
pub struct GlobalNoteView {
  /// 全局备忘公开正文（网页会话含私密密文行，非网页令牌已剥离密文行）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  /// 是否包含页面加密私密内容（`wharf-enc:v1:`）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_sealed_note: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub updated_at: Option<DateTime<Utc>>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct GlobalNoteRequest {
  #[serde(default)]
  pub note: String,
  /// 为 true 时在现有公开正文末尾追加一段（空行分隔），不覆盖原内容。
  #[serde(default)]
  pub append: bool,
}

/// 开局摘要（`GET /api/brief`）。后续 29-2 可在尾部追加可选 `handoffs` 列表。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BriefView {
  /// 复用 `--changed` 的既有去噪键，避免无变化时因时间戳抖动误报变更。
  pub observed_at: DateTime<Utc>,
  pub core: BriefCore,
  pub counts: BriefCounts,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub servers: Vec<BriefServer>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub attention_services: Vec<BriefService>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub healthy_services: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub services: Vec<BriefService>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub issues: Vec<Issue>,
  #[serde(default, skip_serializing_if = "is_zero")]
  pub issues_omitted: usize,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub recent_runs: Vec<BriefRun>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub global_note: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub global_note_truncated: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_sealed_global_note: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub global_note_updated_at: Option<DateTime<Utc>>,
  /// 最近未关闭的会话交接（受限令牌仅含授权范围内的交接）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub handoffs: Vec<HandoffView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BriefCore {
  pub version: String,
  pub safe_mode: bool,
  pub frozen: bool,
  pub scoped: bool,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct BriefCounts {
  pub servers_total: usize,
  pub servers_online: usize,
  pub services_total: usize,
  pub services_running: usize,
  pub services_stopped: usize,
  pub services_attention: usize,
  pub gateways_total: usize,
  pub routes_total: usize,
  pub issues_total: usize,
  pub issues_unacked: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BriefServer {
  pub name: String,
  pub online: bool,
  pub joined: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cpu_pct: Option<f32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mem_pct: Option<f32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disk_free_gb: Option<f64>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub agent_outdated: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BriefService {
  pub name: String,
  pub server: String,
  pub summary: String,
  pub tone: Tone,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stopped: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tags: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BriefRun {
  pub run_id: String,
  pub status: RunStatus,
  pub started_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub summary: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub plan_note: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failed_step: Option<String>,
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
pub enum IncidentStatus {
  Open,
  Archived,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IncidentView {
  pub id: String,
  /// 挂靠目标（`service/<名>`、`server/<名>`、`route/<域名>`、`gateway/<名>`）；为空表示集群级。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  pub title: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub symptom: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub root_cause: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub fix: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  pub status: IncidentStatus,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub archived_at: Option<DateTime<Utc>>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CreateIncidentRequest {
  #[serde(default)]
  pub target: Option<String>,
  pub title: String,
  #[serde(default)]
  pub symptom: String,
  #[serde(default)]
  pub root_cause: String,
  #[serde(default)]
  pub fix: String,
  #[serde(default)]
  pub run_id: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UpdateIncidentRequest {
  #[serde(default)]
  pub target: Option<String>,
  #[serde(default)]
  pub title: Option<String>,
  #[serde(default)]
  pub symptom: Option<String>,
  #[serde(default)]
  pub root_cause: Option<String>,
  #[serde(default)]
  pub fix: Option<String>,
  #[serde(default)]
  pub run_id: Option<String>,
  #[serde(default)]
  pub clear_run_id: bool,
  #[serde(default)]
  pub status: Option<IncidentStatus>,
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
pub enum DecisionStatus {
  Active,
  Archived,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DecisionView {
  pub id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  pub title: String,
  pub reason: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub alternatives: String,
  pub status: DecisionStatus,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub archived_at: Option<DateTime<Utc>>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CreateDecisionRequest {
  #[serde(default)]
  pub target: Option<String>,
  pub title: String,
  pub reason: String,
  #[serde(default)]
  pub alternatives: String,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UpdateDecisionRequest {
  #[serde(default)]
  pub target: Option<String>,
  #[serde(default)]
  pub title: Option<String>,
  #[serde(default)]
  pub reason: Option<String>,
  #[serde(default)]
  pub alternatives: Option<String>,
  #[serde(default)]
  pub status: Option<DecisionStatus>,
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
pub enum HandoffStatus {
  Open,
  Done,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HandoffView {
  pub id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  pub summary: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub done: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub remaining: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub caveats: String,
  pub status: HandoffStatus,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub closed_at: Option<DateTime<Utc>>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CreateHandoffRequest {
  #[serde(default)]
  pub target: Option<String>,
  pub summary: String,
  #[serde(default)]
  pub done: String,
  #[serde(default)]
  pub remaining: String,
  #[serde(default)]
  pub caveats: String,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UpdateHandoffRequest {
  #[serde(default)]
  pub target: Option<String>,
  #[serde(default)]
  pub summary: Option<String>,
  #[serde(default)]
  pub done: Option<String>,
  #[serde(default)]
  pub remaining: Option<String>,
  #[serde(default)]
  pub caveats: Option<String>,
  #[serde(default)]
  pub status: Option<HandoffStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ErrorHintView {
  pub id: String,
  pub code: ErrorCode,
  pub keyword: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  pub hint: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub suggest: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreateErrorHintRequest {
  pub code: ErrorCode,
  pub keyword: String,
  #[serde(default)]
  pub target: Option<String>,
  pub hint: String,
  #[serde(default)]
  pub suggest: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UpdateErrorHintRequest {
  #[serde(default)]
  pub code: Option<ErrorCode>,
  #[serde(default)]
  pub keyword: Option<String>,
  #[serde(default)]
  pub target: Option<String>,
  #[serde(default)]
  pub hint: Option<String>,
  #[serde(default)]
  pub suggest: Option<String>,
  #[serde(default)]
  pub clear_suggest: bool,
}
