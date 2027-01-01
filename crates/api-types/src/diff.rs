//! 配置差异（`wharf diff`）与托管配置文件部署间差异（`wharf service file diff`）共享类型。

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::plan::RunStatus;

/// 单个时间点或执行编号锚点的解析结果。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DiffAnchor {
  /// 用户传入或默认使用的原始表达式（如 `24h`、`now`、`r_xxx`）。
  pub input: String,
  /// 解析后的 UTC 时间。
  pub at: DateTime<Utc>,
  /// 按执行编号定位时的执行 ID。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  /// 对应撤销记录顺序号（同毫秒多次写入时用于精确排序）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub seq: Option<i64>,
}

/// 单个对象或文件的差异状态。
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
pub enum DiffStatus {
  Added,
  Removed,
  Modified,
  /// 现有历史不足以还原，不能当作无变化。
  NoHistory,
}

/// 单个字段的前后值差异。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DiffFieldChange {
  /// 字段路径，例如 `source.image`、`env.TZ`、`files./etc/app.conf.content`。
  pub path: String,
  /// 变更前值（已脱敏）；新增字段或多行文本行对比时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub before: Option<Value>,
  /// 变更后值（已脱敏）；删除字段或多行文本行对比时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub after: Option<Value>,
  /// 多行文本按行对比（已脱敏）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub lines: Vec<String>,
  /// 是否包含脱敏值。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub redacted: bool,
  /// 打码后前后相同但原值不同。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub hidden_change: bool,
  /// 附加说明（例如 `已变更（值已隐藏）` 或截断提示）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  /// 多行文本对比是否因长度上限被截断。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub truncated: bool,
}

/// 单个对象的期望配置差异。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DiffItem {
  /// 资源地址，例如 `service/app`、`route/a.example.test`、`server/s1`。
  pub address: String,
  pub kind: String,
  pub name: String,
  pub status: DiffStatus,
  /// 历史还原来源（`undo` / `deployment` / `current` / `none`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub history_source: Option<String>,
  /// 无法还原时的说明（`status == no_history` 时填充）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
  /// 删除对象时的旧配置（已脱敏）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub before: Option<Value>,
  /// 新增对象时的新配置（已脱敏）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub after: Option<Value>,
  /// 修改对象的字段级差异（按 `path` 升序）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub fields: Vec<DiffFieldChange>,
  /// 字段列表是否因数量上限被截断。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub fields_truncated: bool,
}

/// 时间段内关联的执行记录摘要。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DiffRunRef {
  pub run_id: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub plan_id: String,
  pub status: RunStatus,
  pub started_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  /// 该次执行涉及的资源地址（按令牌范围过滤并按字典序排序）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub addresses: Vec<String>,
}

/// `GET /api/diff` 的返回结果。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ConfigDiffView {
  pub from: DiffAnchor,
  pub to: DiffAnchor,
  /// 按 `(kind, name)` 排序的对象差异。
  #[serde(default)]
  pub items: Vec<DiffItem>,
  /// 区间内关联的执行记录（按 `started_at, run_id` 排序）。
  #[serde(default)]
  pub runs: Vec<DiffRunRef>,
  pub added: usize,
  pub removed: usize,
  pub modified: usize,
  pub no_history: usize,
  /// 是否因对象数量或历史扫描上限被截断。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub truncated: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub truncated_reason: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

/// 托管配置文件对比引用的部署版本信息。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DeploymentRef {
  pub id: i64,
  pub run_id: String,
  pub server: String,
  pub created_at: DateTime<Utc>,
  /// 该部署记录是否保存了当时的服务配置快照（`spec`）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_spec: bool,
}

/// 单个托管配置文件在两次部署之间的差异。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServiceFileDiffEntry {
  pub path: String,
  pub status: DiffStatus,
  /// 统一 diff 文本（含 `---`/`+++`/`@@` 头，已脱敏）。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub diff: String,
  /// 元数据字段变化（`mode`、`owner`、`init_only`、`on_change`、`raw`）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub metadata_changes: Vec<DiffFieldChange>,
  /// 是否包含脱敏内容。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub redacted: bool,
  /// 打码后相同但原值不同的改动行数。
  #[serde(default, skip_serializing_if = "is_zero")]
  pub hidden_changes: usize,
  /// 本文件 diff 是否因大文件或行数上限被截断。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub truncated: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub truncated_reason: Option<String>,
}

/// `GET /api/services/{name}/config-files/diff` 的返回结果。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServiceFileDiffView {
  pub service: String,
  pub from: DeploymentRef,
  pub to: DeploymentRef,
  /// 部署记录缺少配置快照无法对比时为 true。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub no_history: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
  /// 按 `path` 升序排列的文件差异。
  #[serde(default)]
  pub files: Vec<ServiceFileDiffEntry>,
  /// 是否因文件数或总行数上限被截断。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub truncated: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub truncated_reason: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

fn is_zero(n: &usize) -> bool {
  *n == 0
}
