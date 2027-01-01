//! `POST /api/routes/explain` 请求与响应类型。

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// 单条模拟请求头（仅用于控制面内存中推演，不写日志，响应不回显敏感头值）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainHeader {
  pub name: String,
  pub value: String,
}

/// `POST /api/routes/explain` 请求体。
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
pub struct RouteExplainRequest {
  /// 要推演的完整 URL 或 `域名/路径`，例如 `https://app.example.test/api/v1`。
  pub url: String,
  /// HTTP 方法，默认 `GET`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub method: Option<String>,
  /// 模拟来源 IP（IPv4 或 IPv6）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ip: Option<String>,
  /// 模拟来源请求头，可传多项。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub headers: Vec<RouteExplainHeader>,
}

/// 推演后的脱敏请求摘要（不含查询参数和请求头明文值）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainInput {
  pub scheme: String,
  pub hostname: String,
  pub path: String,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_query: bool,
  pub method: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ip: Option<String>,
  /// 已提供的请求头名称（不回显头值，避免泄露敏感凭据）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub header_names: Vec<String>,
}

/// 单步规则的判定结果。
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
pub enum RouteExplainStatus {
  Hit,
  Miss,
  Unknown,
}

/// 按真实渲染顺序排列的单条规则解释。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainStep {
  /// 稳定规则标识（与渲染阶段绑定）。
  pub rule: String,
  /// 人类可读的阶段标题。
  pub label: String,
  /// 命中、未命中或无法判断。
  pub status: RouteExplainStatus,
  /// 对应的 `RouteSpec` 或网关配置字段名。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub fields: Vec<String>,
  /// 本步判断说明（已脱敏，不含敏感头值或查询参数）。
  pub detail: String,
  /// 命中后返回的状态码（如 403/404/405/410/503/301/302/204/200）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub http_status: Option<u16>,
  /// 命中子路径重写或跳转后的目标路径/地址。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  /// 命中本步后是否终止后续规则。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub terminal: bool,
}

/// 推演结论类别。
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
pub enum RouteExplainOutcomeKind {
  Upstream,
  Redirect,
  Respond,
  Abort,
  AuthRequired,
  Edge,
  Unknown,
}

/// 最终去向结构化描述。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainDestination {
  pub kind: RouteExplainOutcomeKind,
  /// 预期 HTTP 状态码（转发上游或断开连接时为空）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub http_status: Option<u16>,
  /// 最终目标（上游地址、跳转地址、服务名或边缘应用名）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  /// 命中服务时对应的服务名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  /// 命中服务时对应的端口名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  /// 网关到上游的链路方式（`local`、`direct`、`tunnel` 或 `external`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub link: Option<String>,
  /// 发往上游的最终路径（经 `strip_prefix` 或 `rewrite` 改写后）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_path: Option<String>,
  /// 回源 Host 覆写（`paths[].upstream_host`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_host: Option<String>,
  /// 外部备用上游列表（`upstream_backups`）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub backup_upstreams: Vec<String>,
  /// 上游传输协议（`http`/`https`/`h2c`/`grpc`/`grpcs`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_protocol: Option<String>,
  /// 跳转是否保留原始查询参数（不回显参数值）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub preserves_query: bool,
}

/// 入口主备状态摘要。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainFailover {
  pub primary_gateway: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup_gateway: Option<String>,
  pub active_gateway: String,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub on_backup: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pinned: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failover_minutes: Option<u32>,
}

/// 转发或响应阶段的非终止规则说明（不改变路由去向，但在请求/响应阶段生效）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainModifier {
  pub rule: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub fields: Vec<String>,
  pub detail: String,
}

/// `POST /api/routes/explain` 响应。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteExplainView {
  /// 脱敏后的输入请求。
  pub request: RouteExplainInput,
  /// 命中的路由域名（精确域名或 `*.zone` 泛域名）。
  pub matched_route: String,
  /// 实际承接请求的网关名（边缘应用时为空）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  /// 网关类型（`caddy`、`cloudflare_tunnel` 或 `edge`）。
  pub gateway_kind: String,
  /// 入口主备状态（经过网关的路由提供）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failover: Option<RouteExplainFailover>,
  /// 按真实渲染/执行顺序排列的各规则判定步骤。
  pub steps: Vec<RouteExplainStep>,
  /// 转发或响应阶段附加的非终止改写。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub modifiers: Vec<RouteExplainModifier>,
  /// 是否存在无法静态判断的前置或运行时步骤。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_unknown: bool,
  /// 最终去向结构化结果。
  pub destination: RouteExplainDestination,
  /// 一行结论。
  pub conclusion: String,
}
