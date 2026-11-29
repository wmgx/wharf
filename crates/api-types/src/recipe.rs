//! 应用配方：从已部署服务提炼或手工维护的中立可复用部署蓝图。
//!
//! 配方格式保持中立稳定（`format_version = 1`），绝不保存明文密钥、真实域名、
//! 机器 IP 或在线配置文件正文，为后续公共配方库打基础。

mod tokens;
mod validate;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::spec::{ImagePullMode, Limits, LogMax, SsoMode, Ulimit};

pub use tokens::{
  RECIPE_SERVICE_NAME_TOKEN, RecipeToken, detect_plaintext_secret,
  find_raw_cluster_ref, format_secret_token, format_var_token,
  format_wharf_secret_ref, has_sealed_note_line,
  neutralize_recipe_tokens, normalize_param_key, scan_recipe_tokens,
  substitute_recipe_tokens,
};

pub const RECIPE_FORMAT_VERSION: u32 = 1;

fn default_format_version() -> u32 {
  RECIPE_FORMAT_VERSION
}

fn default_true() -> bool {
  true
}

fn is_true(v: &bool) -> bool {
  *v
}

fn default_monitor_path() -> String {
  "/".into()
}

/// 配方来源：单个可拉取镜像或脱敏后的 Compose 模板。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RecipeSource {
  Image(String),
  Compose {
    content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
  },
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipePort {
  pub name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub host: Option<u16>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub udp: bool,
}

/// 仅用于 `Image` 来源的托管数据卷模板（部署时挂载到 `/srv/<service>/<name>`）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeVolume {
  pub name: String,
  pub target: String,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub read_only: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub owner: Option<String>,
}

/// 配置文件模板槽位：提炼时绝不复制在线文件正文，可由作者补充脱敏模板或部署时提供。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeFileTemplate {
  pub path: String,
  #[serde(default = "default_true", skip_serializing_if = "is_true")]
  pub required: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub raw: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub init_only: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mode: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub owner: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub on_change: Option<String>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub description: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub template: Option<String>,
}

/// 配方非敏感变量声明（对应 `{{var:KEY}}`）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeVarParam {
  pub key: String,
  #[serde(default = "default_true", skip_serializing_if = "is_true")]
  pub required: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default: Option<String>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub description: String,
}

/// 配方密钥槽位声明（对应 `{{secret:[mode:]KEY}}`，部署时映射到 Wharf 已有密钥名）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeSecretParam {
  pub key: String,
  #[serde(default = "default_true", skip_serializing_if = "is_true")]
  pub required: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub file: bool,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub description: String,
}

/// 路由接入建议（绝不包含真实域名、网关名或原始 Caddy 片段）。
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
pub struct RecipeRouteHint {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sso_mode: Option<SsoMode>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub sso_public: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sso_header: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub sso_skip_paths: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub sso_oidc_redirect_paths: Vec<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub auth: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub block_scanners: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rate_limit: Option<u32>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub internal: bool,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
}

/// 可移植的健康探针建议（不含自定义敏感请求头）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeMonitor {
  #[serde(default = "default_monitor_path")]
  pub path: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub interval_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retries: Option<u8>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expect: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keyword: Option<String>,
}

/// 中立应用配方正文（TOML 导出/导入与 API 共享此结构）。
///
/// 注意：为兼容 `toml` 序列化规则，所有标量与基本数组字段必须声明在表字段之前。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeSpec {
  #[serde(default = "default_format_version")]
  pub format_version: u32,
  pub name: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub title: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub description: String,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub tags: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub command: Option<Vec<String>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init_cmd: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub start_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub stop_grace_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub stop_signal: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub shm_size: Option<u64>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub cap_add: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init: Option<bool>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub group_add: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hostname: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timezone: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pull_policy: Option<ImagePullMode>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub user: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub self_refs: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub compose_env: bool,
  // ---- 以下为表与数组表字段 ----
  pub source: RecipeSource,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub ports: Vec<RecipePort>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub volumes: Vec<RecipeVolume>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub files: Vec<RecipeFileTemplate>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub env: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub vars: Vec<RecipeVarParam>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub secrets: Vec<RecipeSecretParam>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub routes: Vec<RecipeRouteHint>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub limits: Option<Limits>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub container_limits: BTreeMap<String, Limits>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub ulimits: BTreeMap<String, Ulimit>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub tmpfs: BTreeMap<String, u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub log_max: Option<LogMax>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub monitor: Option<RecipeMonitor>,
}

impl RecipeSpec {
  pub fn source_kind(&self) -> &'static str {
    match self.source {
      RecipeSource::Image(_) => "image",
      RecipeSource::Compose { .. } => "compose",
    }
  }

  pub fn image_name(&self) -> Option<&str> {
    match &self.source {
      RecipeSource::Image(img) => Some(img.as_str()),
      RecipeSource::Compose { .. } => None,
    }
  }
}

/// 配方列表项摘要。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeSummary {
  pub name: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub title: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub description: String,
  pub source_kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image: Option<String>,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub tags: BTreeSet<String>,
  pub var_count: usize,
  pub secret_count: usize,
  pub has_route: bool,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// 配方详情响应。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeView {
  pub name: String,
  pub spec: RecipeSpec,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// 新建或导入配方请求。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct SaveRecipeRequest {
  pub spec: RecipeSpec,
  #[serde(default)]
  pub overwrite: bool,
}

/// 从已部署服务提炼配方请求。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ExtractRecipeRequest {
  pub service: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub title: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub description: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tags: Vec<String>,
  #[serde(default)]
  pub overwrite: bool,
  #[serde(default)]
  pub dry_run: bool,
}

/// 基于配方生成标准部署计划的请求。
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
pub struct DeployRecipeRequest {
  pub server: String,
  pub service: String,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub vars: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub secrets: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub files: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub host: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tags: Vec<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub no_defaults: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

/// CLI `wharf recipe export --json` 输出结构。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RecipeExportView {
  pub name: String,
  pub format_version: u32,
  pub toml: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub output: Option<String>,
}
