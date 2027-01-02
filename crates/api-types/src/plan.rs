//! plan / apply，见设计文档第 3、4 节。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
  ApiError,
  spec::{Change, Fleet},
};

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
  /// 仅控制面生成撤销计划时设置，不接受客户端传入。
  #[serde(skip)]
  pub undo_of: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service_action: Option<ServiceAction>,
  /// 局部修改。与 fleet、partial、service_action 互斥。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub changes: Vec<Change>,
  /// 完整期望状态，文件里没有的服务、网关、路由会被计划删除。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub fleet: Option<Fleet>,
  /// 局部期望状态：只新建或修改文件里写到的对象，没写到的不动，也不会删除。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub partial: Option<Fleet>,
  /// Fleet 或局部 Fleet 跳过新建默认值和冻结值。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub no_defaults: bool,
  /// 计划备注，随计划保存，执行时记进操作记录。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  /// 只规划指定对象及其必需依赖（格式 `<类型>/<名称>`，可重复）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub targets: Vec<String>,
}

fn default_true() -> bool {
  true
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskMovePlan {
  pub task: String,
  pub to: String,
  #[serde(default = "default_true")]
  pub migrate_data: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bwlimit: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub spec: Option<crate::view::TaskSpec>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaskRestorePlan {
  pub task: String,
  pub snapshot: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub from: Option<String>,
  #[serde(default = "default_true")]
  pub pre_snapshot: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(
  tag = "action",
  rename_all = "snake_case",
  deny_unknown_fields
)]
pub enum ServiceAction {
  Restart {
    tag: String,
  },
  Stop {
    tag: String,
  },
  Update {
    tag: String,
  },
  ResumeProtected {
    service: String,
  },
  Rename {
    source: String,
    target: String,
  },
  Clone {
    source: String,
    target: String,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    copy_data: bool,
  },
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
pub enum ServiceActionKind {
  Restart,
  Stop,
  Update,
  Clone,
  Rename,
  ResumeProtected,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PlannedServiceAction {
  pub action: ServiceActionKind,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tag: Option<String>,
  pub targets: Vec<String>,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
  /// 控制面数据库里的配置。
  Config,
  Cloud,
  CloudFirewall,
  Power,
  Volume,
  Container,
  Gateway,
  Dns,
  Tunnel,
  /// 边缘应用（Workers / Pages）：发布、绑定自定义域名。
  Edge,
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
pub enum Action {
  Create,
  Update,
  Delete,
  /// 接管一个不是 Wharf 创建的远端对象。
  Adopt,
}

/// 计划项会造成的影响，一项可以有多个。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Impact {
  /// 重建容器，断几秒。
  Restart,
  /// 较长时间不可用：迁移同步、停止服务、删除路由后域名打不开。
  Downtime,
  /// 删除服务、容器、网关、隧道或记录（数据保留）。
  Remove,
  /// 数据会被删，或迁移后服务看不到这些数据。
  DataLoss,
  /// 覆盖不是 Wharf 创建的东西：DNS 记录、同名 compose 里的容器。
  Overwrite,
  /// 对公网开放，且没开 auth。
  Public,
  Privilege,
  Lockout,
}

impl Impact {
  pub fn label(self) -> &'static str {
    match self {
      Self::Restart => "重启",
      Self::Downtime => "停服",
      Self::Remove => "删除",
      Self::DataLoss => "丢数据",
      Self::Overwrite => "覆盖",
      Self::Public => "公开",
      Self::Privilege => "提权",
      Self::Lockout => "可能失联",
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PlanItem {
  pub id: u32,
  /// 例如 `service/whoami`、`route/who.example.com`。
  pub address: String,
  pub layer: Layer,
  pub action: Action,
  #[serde(default)]
  pub before: Option<Value>,
  #[serde(default)]
  pub after: Option<Value>,
  /// 旧计划里没有这个字段（当时是单个 `risk`），读出来为空。
  #[serde(default)]
  pub impacts: Vec<Impact>,
  pub reason: String,
  /// 修改时具体改了哪些字段，由 `before`、`after` 算出。旧计划里没有。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub changes: Vec<FieldChange>,
  /// 触达宿主机的原因；非空时 apply 阶段需要 host 权限且目标服务器开启对应开关。旧计划里没有。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub host_access: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub dependents: Vec<Dependent>,
  #[serde(default, skip_serializing_if = "count_zero")]
  pub hidden_dependents: usize,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stopping_service: bool,
  /// 使用 `--target` 裁剪计划时，因被其他目标依赖而自动带入的原因。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auto_included_reason: Option<String>,
  /// 可选的操作提示（例如控制面缺少代码包时需要重新上传）。旧计划里没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  #[schemars(skip)]
  pub hint: Option<String>,
}

fn count_zero(n: &usize) -> bool {
  *n == 0
}

#[derive(
  Debug,
  Clone,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct Dependent {
  pub address: String,
  pub kind: String,
  pub field: String,
  pub disposition: DependentDisposition,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DependentDisposition {
  Retained,
  Detached,
  Removed,
  Stopping,
}

/// 配置里改动的一个字段。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct FieldChange {
  /// 字段路径，例如 `env.TZ`、`source.compose.content`。
  pub path: String,
  /// 没有这个字段时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub before: Option<Value>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub after: Option<Value>,
  /// 多行文本（比如 compose）按行对比：`-` 删掉的行，`+` 新增的行，
  /// 空格开头是上下文，`…` 表示省略了没变的行。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub lines: Vec<String>,
}

/// 逐字段对比两份配置。对象按键展开，数组和标量整体比较。
pub fn field_changes(
  before: &Value,
  after: &Value,
) -> Vec<FieldChange> {
  let mut out = Vec::new();
  walk("", Some(before), Some(after), &mut out);
  out
}

fn walk(
  path: &str,
  before: Option<&Value>,
  after: Option<&Value>,
  out: &mut Vec<FieldChange>,
) {
  if before == after {
    return;
  }
  if let (Some(Value::Object(b)), Some(Value::Object(a))) =
    (before, after)
  {
    let keys: std::collections::BTreeSet<&String> =
      b.keys().chain(a.keys()).collect();
    for k in keys {
      let sub = if path.is_empty() {
        k.clone()
      } else {
        format!("{path}.{k}")
      };
      walk(&sub, b.get(k), a.get(k), out);
    }
    return;
  }
  // 字段从无到有或从有到无时，null 和缺失看作一样。
  let before = before.filter(|v| !v.is_null());
  let after = after.filter(|v| !v.is_null());
  if before == after {
    return;
  }
  let lines = match (before, after) {
    (Some(Value::String(b)), Some(Value::String(a)))
      if b.contains('\n') || a.contains('\n') =>
    {
      line_diff(b, a)
    }
    _ => vec![],
  };
  let (before, after) = if lines.is_empty() {
    (before.cloned(), after.cloned())
  } else {
    (None, None)
  };
  out.push(FieldChange {
    path: path.to_string(),
    before,
    after,
    lines,
  });
}

/// 按行对比（最长公共子序列），改动处前后各留 2 行上下文。
fn line_diff(before: &str, after: &str) -> Vec<String> {
  const CONTEXT: usize = 2;
  let b: Vec<&str> = before.lines().collect();
  let a: Vec<&str> = after.lines().collect();
  let (n, m) = (b.len(), a.len());
  let mut lcs = vec![vec![0u32; m + 1]; n + 1];
  for i in (0..n).rev() {
    for j in (0..m).rev() {
      lcs[i][j] = if b[i] == a[j] {
        lcs[i + 1][j + 1] + 1
      } else {
        lcs[i + 1][j].max(lcs[i][j + 1])
      };
    }
  }
  let mut ops: Vec<(char, &str)> = Vec::new();
  let (mut i, mut j) = (0, 0);
  while i < n || j < m {
    if i < n && j < m && b[i] == a[j] {
      ops.push((' ', b[i]));
      i += 1;
      j += 1;
    } else if i < n && (j == m || lcs[i + 1][j] >= lcs[i][j + 1]) {
      ops.push(('-', b[i]));
      i += 1;
    } else {
      ops.push(('+', a[j]));
      j += 1;
    }
  }
  let near = |k: usize| {
    let lo = k.saturating_sub(CONTEXT);
    let hi = (k + CONTEXT + 1).min(ops.len());
    ops[lo..hi].iter().any(|(c, _)| *c != ' ')
  };
  let mut out = Vec::new();
  let mut skipped = false;
  for (k, (c, line)) in ops.iter().enumerate() {
    if near(k) {
      if skipped {
        out.push("…".to_string());
        skipped = false;
      }
      out.push(format!("{c} {line}"));
    } else {
      skipped = true;
    }
  }
  if skipped {
    out.push("…".to_string());
  }
  out
}

impl PlanItem {
  /// 触达宿主机，apply 时需要 `host` 权限且目标服务器开启对应开关。
  pub fn needs_host(&self) -> bool {
    !self.host_access.is_empty()
  }

  /// 要 `--confirm <address>`：丢数据、覆盖、公开，以及删除服务。
  pub fn needs_confirm(&self) -> bool {
    (self.stopping_service
      && (!self.dependents.is_empty() || self.hidden_dependents > 0))
      || self.impacts.iter().any(|i| match i {
        Impact::DataLoss
        | Impact::Overwrite
        | Impact::Public
        | Impact::Privilege
        | Impact::Lockout => true,
        Impact::Remove => self.address.starts_with("service/"),
        _ => false,
      })
  }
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
pub enum PlanStatus {
  Pending,
  Applied,
  Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Plan {
  pub plan_id: String,
  pub status: PlanStatus,
  pub created_at: DateTime<Utc>,
  /// 过期后不能 apply，需要重新 plan。
  pub expires_at: DateTime<Utc>,
  /// plan 时读到的资源版本。apply 时任何一个变了都拒绝执行。
  pub base_versions: BTreeMap<String, u64>,
  /// plan 时连通性结果和密钥的指纹：直连还是走隧道、渲染出的配置都取决于它们，
  /// apply 时变了就拒绝执行。旧计划没有这个字段，不检查。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub inputs: Option<String>,
  pub items: Vec<PlanItem>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service_action: Option<PlannedServiceAction>,
  /// 不阻止 apply 的提醒，例如某台服务器离线，查不到现状。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  /// 触达宿主机、apply 时需要 `host` 权限且目标服务器开启对应开关的地址。
  #[serde(
    default,
    alias = "needs_admin",
    skip_serializing_if = "Vec::is_empty"
  )]
  pub needs_host: Vec<String>,
  /// 需要 `--confirm` 的地址。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub needs_confirm: Vec<String>,
  /// 建议的下一步命令。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub suggest: Vec<String>,
  /// 生成计划时写的备注。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  /// 本次计划涉及资源的公开备注（自动带出，不含页面加密内容）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub notes: Vec<PlanNote>,
  /// 本次计划是否支持带保险执行（`confirm_within_secs`）。
  #[serde(default)]
  pub can_arm: bool,
  /// 本次计划是否必须带保险执行（高危保护操作）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub require_armed: bool,
  /// 使用 `--target` 生成裁剪计划时选中的目标列表。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub targets: Vec<String>,
  /// 本次计划的影响范围汇总。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub impact_scope: Option<PlanImpactScope>,
  /// 计划空跑校验结果（会失败、可能失败、未检查）。旧计划没有。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub preflight: Vec<PreflightFinding>,
  /// 本计划是否免受空跑校验一般性阻断（如撤销、自动回滚、紧急关门；未固定镜像版本仍阻断）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub preflight_exempt: bool,
  /// 空跑校验是否达到总超时而提前返回已完成部分。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub preflight_timed_out: bool,
}

/// 计划空跑校验结论分级。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PreflightLevel {
  // 确定会失败，阻止执行。
  WillFail,
  // 可能失败，仅警告不阻止执行。
  MayFail,
  // 无法核验（旧 agent、离线或超时未完成）。
  Unchecked,
}

impl PreflightLevel {
  pub fn label(self) -> &'static str {
    match self {
      Self::WillFail => "会失败",
      Self::MayFail => "可能失败",
      Self::Unchecked => "未检查",
    }
  }
}

/// 计划空跑校验类别。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PreflightCheck {
  Image,
  Port,
  Disk,
  Mount,
  Compose,
}

impl PreflightCheck {
  pub fn label(self) -> &'static str {
    match self {
      Self::Image => "镜像",
      Self::Port => "端口",
      Self::Disk => "磁盘",
      Self::Mount => "挂载",
      Self::Compose => "Compose",
    }
  }
}

/// 单条计划空跑校验结果。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PreflightFinding {
  pub address: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  pub check: PreflightCheck,
  pub level: PreflightLevel,
  pub message: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

/// 计划影响范围汇总，由计划条目、步骤及依赖关系推导并去重。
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
pub struct PlanImpactScope {
  /// 会重建、迁移、停止、重启或删除的服务。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub disrupted_services: Vec<String>,
  /// 会变更配置、网关规则、DNS、证书或上游可达性的域名。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub affected_domains: Vec<String>,
  /// 依赖或关联到受影响服务的下游服务。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub downstream_services: Vec<String>,
  /// 受限令牌范围外被隐藏的下游关联服务数量。
  #[serde(default, skip_serializing_if = "count_zero")]
  pub hidden_downstream_services: usize,
  /// `--brief` 模式下的一行汇总。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub summary: Option<String>,
}

fn brief_join(items: &[String], limit: usize) -> String {
  if items.len() <= limit {
    items.join("、")
  } else {
    format!("{} 等 {} 项", items[..limit].join("、"), items.len())
  }
}

impl PlanImpactScope {
  pub fn is_empty(&self) -> bool {
    self.disrupted_services.is_empty()
      && self.affected_domains.is_empty()
      && self.downstream_services.is_empty()
      && self.hidden_downstream_services == 0
  }

  pub fn one_line_summary(&self) -> String {
    let mut parts = Vec::new();
    if !self.disrupted_services.is_empty() {
      parts.push(format!(
        "重建/中断服务 {} 个（{}）",
        self.disrupted_services.len(),
        brief_join(&self.disrupted_services, 5)
      ));
    }
    if !self.affected_domains.is_empty() {
      parts.push(format!(
        "受影响域名 {} 个（{}）",
        self.affected_domains.len(),
        brief_join(&self.affected_domains, 5)
      ));
    }
    if !self.downstream_services.is_empty()
      || self.hidden_downstream_services > 0
    {
      let mut desc = if self.downstream_services.is_empty() {
        String::new()
      } else {
        brief_join(&self.downstream_services, 5)
      };
      if self.hidden_downstream_services > 0 {
        if !desc.is_empty() {
          desc.push('，');
        }
        desc.push_str(&format!(
          "另有 {} 个不可见",
          self.hidden_downstream_services
        ));
      }
      let total = self.downstream_services.len()
        + self.hidden_downstream_services;
      parts.push(format!("下游关联服务 {total} 个（{desc}）"));
    }
    if parts.is_empty() {
      "无重建、域名或下游服务影响".into()
    } else {
      parts.join("；")
    }
  }
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PlanNote {
  pub address: String,
  pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PlanSummary {
  pub plan_id: String,
  pub status: PlanStatus,
  pub created_at: DateTime<Utc>,
  pub expires_at: DateTime<Utc>,
  pub expires_in_secs: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  pub item_count: usize,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub needs_confirm: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub addresses: Vec<String>,
}

pub fn confirm_details(plan: &Plan, missing: &[&String]) -> Value {
  let items: Vec<_> = plan.items.iter()
    .filter(|item| missing.contains(&&item.address) && (item.needs_confirm() || item.layer == Layer::Config && item.action == Action::Delete))
    .map(|item| serde_json::json!({
      "id": item.id, "address": item.address, "layer": item.layer,
      "action": item.action, "impacts": item.impacts, "reason": item.reason,
      "host_access": item.host_access, "dependents": item.dependents,
      "hidden_dependents": item.hidden_dependents, "stopping_service": item.stopping_service,
    })).collect();
  serde_json::json!({
    "plan_id": plan.plan_id, "expires_at": plan.expires_at, "needs_confirm": missing,
    "items": items, "warnings": plan.warnings,
  })
}

impl Plan {
  pub fn is_empty(&self) -> bool {
    self.items.is_empty()
  }

  /// 计划空跑校验中是否存在会阻止本次执行的确定失败项。
  pub fn has_preflight_blockers(&self) -> bool {
    !self.preflight_exempt
      && self
        .preflight
        .iter()
        .any(|item| item.level == PreflightLevel::WillFail)
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
  pub plan_id: String,
  /// 确认高风险项的地址。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub confirm: Vec<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub skip_snapshot: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub verify_before_dns: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub confirm_within_secs: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub wait_lock_secs: Option<u64>,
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
pub enum RunStatus {
  Running,
  Succeeded,
  /// 有步骤失败。配置已经写入，再执行 `wharf plan` 可以看到剩下的差异。
  Failed,
  Cancelled,
}

impl RunStatus {
  pub fn finished(self) -> bool {
    self != Self::Running
  }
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
pub enum StepStatus {
  Pending,
  Running,
  Done,
  Failed,
  /// 前面的步骤失败或执行被取消，没有执行。
  Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunStep {
  /// 对应的计划项 id。一个步骤可能完成多个计划项，例如配置写入。
  pub items: Vec<u32>,
  pub title: String,
  pub status: StepStatus,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub log: Vec<String>,
  /// 本步骤收到的日志总行数。
  #[serde(default, skip_serializing_if = "run_log_lines_zero")]
  pub log_lines: u64,
  /// 摘要日志只保留尾部；完整日志可另行读取。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub log_truncated: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<ApiError>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub started_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub finished_at: Option<DateTime<Utc>>,
}

fn run_log_lines_zero(n: &u64) -> bool {
  *n == 0
}

/// 一次执行记录。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Run {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retry_of: Option<String>,
  pub run_id: String,
  pub plan_id: String,
  pub status: RunStatus,
  pub started_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub finished_at: Option<DateTime<Utc>>,
  pub steps: Vec<RunStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ApplyResponse {
  pub run_id: String,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn confirm_follows_impacts() {
    let item = |address: &str, impacts: Vec<Impact>| PlanItem {
      id: 1,
      address: address.into(),
      layer: Layer::Config,
      action: Action::Delete,
      before: None,
      after: None,
      impacts,
      reason: String::new(),
      changes: vec![],
      host_access: vec![],
      dependents: vec![],
      hidden_dependents: 0,
      stopping_service: false,
      auto_included_reason: None,
      hint: None,
    };
    assert!(item("service/a", vec![Impact::Remove]).needs_confirm());
    // 删除网关、隧道只提示，不用确认。
    assert!(!item("gateway/a", vec![Impact::Remove]).needs_confirm());
    assert!(
      !item("service/a", vec![Impact::Restart]).needs_confirm()
    );
    assert!(
      item("route/a", vec![Impact::Restart, Impact::Public])
        .needs_confirm()
    );
  }

  #[test]
  fn impact_scope_one_line_summary_and_serde_compat() {
    let scope = PlanImpactScope {
      disrupted_services: vec!["api".into(), "db".into()],
      affected_domains: vec!["app.example.test".into()],
      downstream_services: vec!["worker".into()],
      hidden_downstream_services: 1,
      summary: None,
    };
    assert!(!scope.is_empty());
    assert_eq!(
      scope.one_line_summary(),
      "重建/中断服务 2 个（api、db）；受影响域名 1 个（app.example.test）；下游关联服务 2 个（worker，另有 1 个不可见）"
    );
    // 旧版无 targets/impact_scope 的 Plan JSON 仍能正常反序列化。
    let legacy: Plan = serde_json::from_value(serde_json::json!({
      "plan_id": "p_legacy",
      "status": "pending",
      "created_at": "2027-01-02T00:00:00Z",
      "expires_at": "2027-01-02T01:00:00Z",
      "base_versions": {},
      "items": []
    }))
    .unwrap();
    assert!(legacy.targets.is_empty());
    assert!(legacy.impact_scope.is_none());
    let serialized = serde_json::to_value(&legacy).unwrap();
    assert!(serialized.get("targets").is_none());
    assert!(serialized.get("impact_scope").is_none());
  }

  #[test]
  fn field_changes_by_path() {
    let before = serde_json::json!({
      "env": {"TZ": "UTC", "OLD": "1"},
      "ports": [80],
      "source": {"compose": {"content": "a\nb\nc\nd\ne\nf\ng\n"}},
      "auth": null,
    });
    let after = serde_json::json!({
      "env": {"TZ": "Asia/Shanghai", "NEW": "2"},
      "ports": [80],
      "source": {"compose": {"content": "a\nb\nc\nd\nE\nf\ng\n"}},
    });
    let c = field_changes(&before, &after);
    let paths: Vec<&str> =
      c.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
      paths,
      ["env.NEW", "env.OLD", "env.TZ", "source.compose.content"]
    );
    assert_eq!(c[0].before, None);
    assert_eq!(c[0].after, Some(serde_json::json!("2")));
    assert_eq!(c[1].after, None);
    assert_eq!(
      c[3].lines,
      ["…", "  c", "  d", "- e", "+ E", "  f", "  g"]
    );
  }
}
