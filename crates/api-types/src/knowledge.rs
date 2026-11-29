//! 知识层视图与请求（全局备忘、开局摘要）。

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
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
