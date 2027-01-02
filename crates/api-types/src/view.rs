//! API 返回的视图。字段只增不改，AI 可以依赖它们。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
  agent::{AgentReport, ContainerInfo},
  spec::{
    BookmarkSpec, EdgeAppSpec, EdgeKind, GatewaySpec, NetworkMode,
    PrivateAddr, RouteSpec, ServerSettings, ServiceSpec,
  },
};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreBackupVerifySnapshot {
  pub id: String,
  pub short_id: String,
  pub time: DateTime<Utc>,
  #[serde(default)]
  pub has_core_path: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreBackupVerifyView {
  pub ok: bool,
  pub target: String,
  pub username: String,
  pub user_key_current: bool,
  pub login_password_ok: bool,
  pub htpasswd_ok: bool,
  pub repo_decrypt_ok: bool,
  pub repo_exists: bool,
  pub snapshot_count: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest_snapshot: Option<CoreBackupVerifySnapshot>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreBackupExportResult {
  pub output: String,
  pub size_bytes: u64,
  pub sha256: String,
  pub format: String,
  pub restore_command: String,
}

/// `GET /api/network`：各机器怎么接入、谁能连谁。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NetworkView {
  pub servers: Vec<NetworkServer>,
  /// 探测过的方向，没探测过的不在里面。
  pub reach: Vec<ReachView>,
  /// 最近一轮链路质量（每 5 分钟测一次，控制面重启后要等下一轮）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub links: Vec<LinkView>,
  /// 直连差、经第三台中转两段都好的方向。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub relays: Vec<RelayHint>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tailnet_reach: Vec<ReachView>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tailnet_relays: Vec<crate::external::TailnetRelay>,
}

/// 链路质量探测路径。
#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LinkPath {
  /// 两台机器经内网/组网地址互通。
  #[default]
  Private,
  /// 至少一端未接入组网，经公网地址测速（不影响直连/隧道决策）。
  Public,
}

impl LinkPath {
  pub fn is_private(&self) -> bool {
    matches!(self, Self::Private)
  }
}

/// 一个方向的链路质量。历史曲线：`GET /api/metrics?subject=<from>><to>&names=link.ms,link.loss`。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LinkView {
  pub from: String,
  pub to: String,
  /// 建连或回包平均耗时（毫秒），全部失败时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ms: Option<f64>,
  /// 丢包率，0 到 100。
  pub loss: f64,
  pub at: DateTime<Utc>,
  /// 探测路径：默认内网，公网测速为 `public`。
  #[serde(default, skip_serializing_if = "LinkPath::is_private")]
  pub path: LinkPath,
  /// 公网测速实际使用的方式（如 `"tcp:443"`、`"icmp"`）；内网为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub via: Option<String>,
}

/// 中转建议：`from` → `via` → `to` 比直连好。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RelayHint {
  pub from: String,
  pub to: String,
  pub via: String,
  /// 直连丢包率。
  pub direct_loss: f64,
  /// 经中转两段合计的丢包率。
  pub via_loss: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NetworkServer {
  pub name: String,
  pub mode: NetworkMode,
  /// 接入方式是在设置里指定的（否则是按检测到的地址推断）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub configured: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub private_ip: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tailnet_ip: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub public_ip: Option<String>,
  pub online: bool,
}

/// `from` 所在机器能不能连到 `to` 的内网地址。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ReachView {
  pub from: String,
  pub to: String,
  pub ok: bool,
  pub checked_at: DateTime<Utc>,
  /// 超过一天没重新探测，结果不作数。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServerView {
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub omitted: BTreeMap<String, usize>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub key_rotation: bool,
  /// 当前已注册 agent 公钥的 12 位指纹。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub key_fingerprint: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_sealed_note: bool,
  pub name: String,
  pub settings: ServerSettings,
  #[serde(default)]
  pub agent: crate::resources::AgentUsage,
  /// agent 是否已经加入（完成过 join）。
  pub joined: bool,
  pub online: bool,
  /// 该报废机器已撤销接入，旧引用和历史仍可查询。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub retired: bool,
  /// 当前连接的 agent 支持宿主机终端和命令执行。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub host_shell: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_seen: Option<DateTime<Utc>>,
  /// agent 最近一次上报。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub report: Option<AgentReport>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tailnet_key: Option<crate::external::TailnetKey>,
  /// 实际使用的公网 IP：设置里的覆盖值，否则是 agent 探测值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub public_ip: Option<String>,
  /// 实际使用的内网地址：设置里的覆盖值，否则是 agent 检测到的组网地址。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub private_addr: Option<PrivateAddr>,
  /// 控制面到 agent 的往返延迟（websocket ping），毫秒。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rtt_ms: Option<u32>,
  /// agent 的构建号和控制面不一致，可以 `wharf server upgrade`。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub agent_outdated: bool,
  pub version: u64,
  /// 最近一次检查和基线不一样的项（每 6 小时检查一次）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub baseline_drift: Vec<String>,
  /// 按近 7 天趋势预计几天后磁盘写满；数据不足或没在增长时没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disk_days_left: Option<f64>,
  /// 和控制面的时间差（毫秒，agent 比控制面快为正）。旧 agent 没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub clock_offset_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceComposeExport {
  pub service: String,
  pub compose: String,
  pub variables: BTreeMap<String, String>,
  pub files: BTreeMap<String, String>,
  pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(
  tag = "action",
  rename_all = "snake_case",
  deny_unknown_fields
)]
pub enum ServiceRepairRequest {
  Start,
  Exec {
    command: String,
    timeout_secs: Option<u64>,
  },
  Exit,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RepairView {
  pub service: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub phase: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub execution: Option<ServiceExecResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CrashGuardView {
  pub enabled: bool,
  pub supported: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub phase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceRenderView {
  pub service: String,
  pub server: String,
  pub source: String,
  pub compose: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init_cmd: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub secrets_masked: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub project_env_keys: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct HostExecResponse {
  pub exit_code: i32,
  pub stdout: String,
  pub stderr: String,
  pub truncated: bool,
  pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceExecResponse {
  pub service: String,
  pub server: String,
  pub container: String,
  pub exit_code: i32,
  pub stdout: String,
  pub stderr: String,
  pub truncated: bool,
  pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceDebugRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image: Option<String>,
  #[serde(default)]
  pub mount_data: bool,
  #[serde(default)]
  pub command: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timeout_secs: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceDebugResponse {
  pub service: String,
  pub server: String,
  pub container: String,
  pub image: String,
  pub exit_code: i32,
  pub stdout: String,
  pub stderr: String,
  pub truncated: bool,
  pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExecStreamEvent {
  Stdout {
    data: String,
  },
  Stderr {
    data: String,
  },
  Done {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
    exit_code: i32,
    truncated: bool,
    duration_ms: u64,
  },
  Error {
    error: crate::ApiError,
  },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ShellLog {
  pub id: i64,
  pub at: DateTime<Utc>,
  pub actor: String,
  pub server: String,
  pub kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub command: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub exit_code: Option<i32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub duration_ms: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub output_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MigrationView {
  pub from: String,
  pub to: String,
  pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceView {
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub omitted: BTreeMap<String, usize>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub migration: Option<MigrationView>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub risks: Vec<String>,
  pub name: String,
  pub spec: ServiceSpec,
  /// 端口名到宿主机端口。
  pub host_ports: BTreeMap<String, u16>,
  /// 服务之间互相访问用的地址（内网地址:宿主机端口），例如 `100.101.102.103:20001`。
  pub addresses: BTreeMap<String, String>,
  /// 局域网地址：端口名 → 各个局域网地址:宿主机端口（服务器设置了 lan_addrs 时才有）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub lan_addresses: BTreeMap<String, Vec<String>>,
  /// 备注：给人看的说明，不影响部署。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_sealed_note: bool,
  pub version: u64,
  /// 容器现状，查不到时为空；状态看 `status`。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub containers: Vec<crate::agent::ContainerInfo>,
  /// 服务挂载的数据和归属，从配置里算出来。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub data: Vec<DataMount>,
  /// 从服务器上已有的容器导入时的记录。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub import: Option<ImportRecord>,
  /// 分层状态；只读配置、不查现状时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<ServiceStatus>,
  /// 自定义监控的最近一次结果；没配监控或还没检查过时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub monitor: Option<MonitorView>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub log_alerts: Vec<crate::service_checks::LogAlertView>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub port_checks: BTreeMap<String, bool>,
  /// 在线 agent 是否支持端口探测，能力未知时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port_checks_supported: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub heartbeat: Option<crate::service_checks::HeartbeatView>,
  /// 用 `[[@服务]]` 引用了哪些服务。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub uses: Vec<String>,
  /// 被哪些服务引用。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub used_by: Vec<String>,
  /// 后台版本检查发现新镜像、commit 或版本标签。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_update: bool,
}

impl ServiceView {
  pub fn base_readiness(&self) -> (bool, String) {
    let Some(st) = &self.status else {
      return (false, "还查不到现状".into());
    };
    let synced = st
      .desired_hash
      .as_ref()
      .is_none_or(|d| st.actual_hash.as_ref() == Some(d));
    let ok = if st.want_running {
      st.actual == Actual::Running
        && matches!(st.health, Health::Healthy | Health::None)
        && synced
    } else {
      st.actual == Actual::Stopped
    };
    (ok, st.summary.clone())
  }

  fn fresh_monitor(self: &ServiceView) -> Option<&MonitorView> {
    let monitor = self.monitor.as_ref()?;
    self
      .status
      .as_ref()
      .and_then(|status| status.applied.as_ref())
      .is_none_or(|a| monitor.at >= a.at.timestamp_millis())
      .then_some(monitor)
  }

  fn pending_port(&self) -> Option<&str> {
    if self.port_checks_supported == Some(false) {
      return None;
    }
    self.spec.ports.iter().find_map(|p| {
      let enabled = match self.spec.port_checks.get(&p.name) {
        Some(crate::service_checks::PortCheckSpec::Off) => false,
        None => !p.udp,
        _ => true,
      };
      (enabled
        && (self.host_ports.contains_key(&p.name)
          || p.host.is_some())
        && self.port_checks.get(&p.name) != Some(&true))
      .then_some(p.name.as_str())
    })
  }

  pub fn service_ready(&self) -> (bool, String) {
    let base = self.base_readiness();
    if !base.0
      || !self.status.as_ref().is_some_and(|st| st.want_running)
    {
      return base;
    }
    if self.spec.monitor.is_some() {
      match self.fresh_monitor() {
        Some(m) if !m.ok => return (false, m.detail.clone()),
        Some(_) => {}
        None => return (false, "等待自定义监控结果".into()),
      }
    }
    if let Some(port) = self.pending_port() {
      return (false, format!("端口 {port} 尚未通过探测"));
    }
    base
  }

  pub fn needs_service_probe(&self) -> bool {
    self.base_readiness().0
      && self.status.as_ref().is_some_and(|st| st.want_running)
      && ((self.spec.monitor.is_some()
        && !self.fresh_monitor().is_some_and(|m| m.ok))
        || self.pending_port().is_some())
  }
}

/// 服务的分层状态：期望、已应用、实际、健康、执行，加上按优先级挑出的一句话。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServiceStatus {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub recovery: Option<String>,
  /// 期望：按配置应该在运行（`stopped` 时为 false）。
  pub want_running: bool,
  /// 期望：当前配置生成的 compose 哈希；缺密钥等算不出时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub desired_hash: Option<String>,
  /// 已应用：上次成功部署。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub applied: Option<Applied>,
  /// 实际：容器现状。
  pub actual: Actual,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub missing_components: Vec<String>,
  /// 实际：容器上标记的哈希。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actual_hash: Option<String>,
  pub health: Health,
  /// 执行：最近一次和这个服务有关的部署、启停、重启、迁移、恢复。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_op: Option<LastOp>,
  pub tone: Tone,
  /// 一句话，例如"运行中"、"部署失败"、"服务器离线"。
  pub summary: String,
  /// 查不到现状时的原因。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  /// 最后一次成功查到这台服务器现状的时间；服务器离线时就是"多久前看到的"。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub observed_at: Option<DateTime<Utc>>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct Applied {
  pub hash: String,
  pub at: DateTime<Utc>,
  /// image 来源实际部署的镜像 digest（`sha256:…`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub digest: Option<String>,
  /// 部署时的镜像（compose 里写的名字）和镜像 ID。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image_id: Option<String>,
  /// 部署时 compose 里每个镜像的 digest 和镜像 ID：镜像（compose 里写的名字）→ `sha256:…`。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub digests: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub image_ids: BTreeMap<String, String>,
  /// git 构建来源实际构建的 commit，和当时的 `仓库#分支`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub commit: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub git: Option<String>,
  /// 上次部署时的服务配置，计划时用它判断 compose 里哪些容器要重建。
  #[serde(skip)]
  #[schemars(skip)]
  pub spec: Option<crate::spec::ServiceSpec>,
  /// 上次部署保存的 Compose 模板，仅用于比较已部署的运行设置。
  #[serde(skip)]
  #[schemars(skip)]
  pub compose: Option<String>,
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
pub enum Actual {
  Running,
  Restarting,
  /// 有的容器在运行，有的没有。
  Partial,
  Stopped,
  /// 服务器上没有这个服务的容器。
  Missing,
  /// 服务器的 agent 不在线。
  Offline,
  /// agent 在线但查询失败。
  Unknown,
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
pub enum Health {
  Healthy,
  Unhealthy,
  Starting,
  /// 没配健康检查。
  None,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct LastOp {
  /// 部署、重启、停止、迁移数据、恢复。
  pub action: String,
  pub run_id: String,
  pub status: OpStatus,
  pub at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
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
pub enum OpStatus {
  Running,
  Succeeded,
  Failed,
}

/// 页面上的颜色。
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
pub enum Tone {
  Ok,
  Warn,
  Bad,
  Idle,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ImportRecord {
  pub server: String,
  /// 原来的 compose 项目。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  /// 原来 `docker run` 起的容器。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub containers: Vec<String>,
  /// 被停掉留着回退用的旧容器（改名后的名字）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub retired: Vec<String>,
  /// 第一次部署成功的时间；还没部署时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub done_at: Option<DateTime<Utc>>,
}

/// 数据归属：决定迁移、备份、删除时动不动它。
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
pub enum DataKind {
  /// `/srv/<服务>/` 下：迁移时同步、每天备份、迁走后旧机器上的 7 天后删除。
  Managed,
  /// 数据归同机的拥有者服务。
  Shared,
  /// 其他宿主机目录：Wharf 不迁移、不备份、不删除。
  ExternalDir,
  /// docker 命名卷或匿名卷：Wharf 不迁移、不备份、不删除。
  NamedVolume,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DataMount {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub from_service: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub read_only: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub resolved: Option<String>,
  pub kind: DataKind,
  /// 宿主机路径或卷名；匿名卷为空。
  pub source: String,
  /// 容器内路径。
  pub target: String,
  /// compose 里的服务名；image / build 来源为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
}

/// 一个服务的数据备份状态。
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
pub enum DataStatus {
  /// 开了备份，最近 48 小时内成功过。
  Ok,
  /// 开了备份，最近 48 小时内没有成功（包括从没成功、最近一次失败）。
  Stale,
  /// 有 Wharf 管的目录，但没开备份。
  Off,
  /// 开了备份，但还有不归 Wharf 管的数据，备份盖不到。
  Uncovered,
  /// 没有任何挂载。
  None,
}

/// `GET /api/data`：每个服务的数据在哪、备份有没有在跑。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataView {
  pub services: Vec<ServiceData>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceData {
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub repo_empty: bool,
  pub name: String,
  /// 数据所在的服务器。
  pub server: String,
  /// 备份存到哪台服务器，没开备份时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_ok: Option<DateTime<Utc>>,
  /// 只在这个时间比最近成功晚时才有，也就是最近一次尝试失败了。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_failed: Option<DateTime<Utc>>,
  pub mounts: Vec<DataMount>,
  pub status: DataStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LiveState {
  /// `running`、`partial`、`stopped`、`missing`、`unknown`。
  pub state: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub containers: Vec<ContainerInfo>,
  /// 现状是否和控制面里的配置一致。`false` 时执行 `wharf plan` 可以看到差异。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub in_sync: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GatewayView {
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub omitted: BTreeMap<String, usize>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gate_core: Option<String>,
  pub name: String,
  pub spec: GatewaySpec,
  /// 承载的路由 hostname。
  pub routes: Vec<String>,
  pub version: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub live: Option<LiveState>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image: Option<GatewayImageView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GatewayImageView {
  pub configured: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub running: Option<crate::agent::GatewayRuntime>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub newer: Option<bool>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tags: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FailoverPendingView {
  pub target_backup: bool,
  pub attempts: u32,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RouteView {
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub omitted: BTreeMap<String, usize>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failover_pending: Option<FailoverPendingView>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failover_pinned: Option<FailoverPinTarget>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub core: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_sealed_note: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sso_login: Option<SsoLoginState>,
  pub id: String,
  pub spec: RouteSpec,
  /// 期望主网关（spec 里没填时是默认网关）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  /// 当前实际生效的网关（故障转移期间可能指向备用网关）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub live_gateway: Option<String>,
  /// 网关转发到的上游地址。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream: Option<String>,
  pub url: String,
  pub version: u64,
  /// 最近一次域名体检的 HTTP(S) 结果和连续失败次数；还没检查过时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub probe: Option<ProbeView>,
  /// 当前生效入口是备用网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub on_backup: bool,
  /// 是否为所属服务的主域名。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub primary: bool,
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
pub enum FailoverTarget {
  Primary,
  Backup,
  Auto,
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
pub enum FailoverPinTarget {
  Backup,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RouteFailoverRequest {
  pub target: FailoverTarget,
  #[serde(default = "default_failover_verify")]
  pub verify_before_dns: bool,
  #[serde(default)]
  pub force: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
}

fn default_failover_verify() -> bool {
  true
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FailoverEntryHealth {
  pub ok: bool,
  pub stage: String,
  pub detail: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<u16>,
}

impl From<crate::agent::GatewayProbeResult> for FailoverEntryHealth {
  fn from(result: crate::agent::GatewayProbeResult) -> Self {
    Self {
      ok: result.ok,
      stage: result.stage,
      detail: result.detail,
      status: result.status,
    }
  }
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct FailoverHealthSnapshot {
  pub at: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub primary: Option<FailoverEntryHealth>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup: Option<FailoverEntryHealth>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub service_stopped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RouteFailoverView {
  pub hostname: String,
  pub primary_gateway: String,
  pub backup_gateway: String,
  pub on_backup: bool,
  #[serde(default)]
  pub pinned: Option<FailoverPinTarget>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pending: Option<FailoverPendingView>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub health: Option<FailoverHealthSnapshot>,
  #[serde(default)]
  pub changed: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub run_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub verification: Option<String>,
}

/// 自定义监控的最近一次结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MonitorView {
  pub ok: bool,
  /// 例如 `HTTP 200 · 12 ms`、`HTTP 502，期望 2xx 或 3xx`。
  pub detail: String,
  /// 毫秒时间戳。
  pub at: i64,
  #[serde(default)]
  pub fails: u32,
}

/// 域名探测结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ProbeView {
  pub ok: bool,
  /// 例如 `HTTP 200`、`15 秒没有应答`。
  pub detail: String,
  pub ms: u64,
  /// 毫秒时间戳。
  pub at: i64,
  /// 连续失败次数。
  #[serde(default)]
  pub fails: u32,
  /// https 证书还剩几天。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cert_days: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeAppView {
  pub name: String,
  pub spec: EdgeAppSpec,
  pub version: u64,
  /// 厂商那边的现状（后台同步后存在控制面），还没同步过时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub live: Option<EdgeLive>,
  /// 和 Wharf 记录的不一致时的说明，例如线上版本被别处改过、项目被删了。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub drift: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeLive {
  /// 厂商那边是否存在这个 Worker / Pages 项目。
  pub exists: bool,
  /// 默认访问地址，例如 `https://x.y.workers.dev`、`https://x.pages.dev`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url: Option<String>,
  /// 最近一次发布。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub deployed_at: Option<String>,
  /// 最近一次发布的来源，例如 `wrangler`、`dashboard`、`api`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub deployed_by: Option<String>,
  /// 读取失败时的原因。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  pub checked_at: DateTime<Utc>,
}

/// 厂商账号下自动发现的 Worker / Pages 项目。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeProjectView {
  /// 所在的厂商账号。
  #[serde(default)]
  pub account: String,
  pub kind: EdgeKind,
  pub project: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub modified_at: Option<String>,
  /// 已经导入时是边缘应用的名字。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub managed_as: Option<String>,
}

/// 边缘应用的一个版本（Workers 的 version / Pages 的 deployment）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeVersionView {
  pub id: String,
  pub created_at: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_deployed_at: Option<String>,
  /// `wrangler`、`dashboard`、`api` 等。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub source: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub message: Option<String>,
  /// 正在线上的版本。
  pub active: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url: Option<String>,
  /// Pages 部署环境：`production` 或 `preview`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub env: Option<String>,
  /// Pages 对应的分支名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub branch: Option<String>,
  /// Worker 当前灰度流量比例（0–100）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub percentage: Option<f64>,
}

/// `wharf edge pull`：Worker 当前线上的脚本。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeScript {
  /// 文件名，例如 `worker.js`。
  pub filename: String,
  pub content: String,
  /// ES Module 格式（`export default`）还是旧的 Service Worker 格式。
  pub modules: bool,
}

/// 单个 Worker 脚本在当天 UTC 的请求用量明细。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeScriptQuota {
  pub script: String,
  pub requests: u64,
  #[serde(default, skip_serializing_if = "is_zero_u64")]
  pub errors: u64,
  #[serde(default, skip_serializing_if = "is_zero_u64")]
  pub subrequests: u64,
}

fn is_zero_u64(v: &u64) -> bool {
  *v == 0
}

/// Cloudflare 账号当天（UTC）Workers 请求数与免费额度占比。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EdgeQuotaView {
  /// Wharf 里的 Cloudflare 账号名。
  pub account: String,
  /// 统计窗口对应的 UTC 日期（`YYYY-MM-DD`）。
  pub date_utc: String,
  /// 当天 UTC 累计请求数（账号下全部 Worker 合计）。
  pub requests: u64,
  /// 免费日额度上限（默认 100,000）。
  pub daily_limit: u64,
  /// 占免费日额度的百分比（0.0–100.0+）。
  pub used_pct: f64,
  /// 当天按 Worker 拆分的请求分布（按请求数降序）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub by_script: Vec<EdgeScriptQuota>,
  /// 本账号在 Wharf 中纳管的 Worker 列表。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub managed_workers: Vec<String>,
  /// 最近一次查询时间。
  pub checked_at: DateTime<Utc>,
  /// 读取失败或缺少 Analytics 读权限时的说明。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccountView {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub account_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub region: Option<String>,
  pub name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub display_name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project_number: Option<String>,
  pub kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub federation: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  /// 脱敏后的 token，例如 `abcd…wxyz`。
  pub token: String,
  /// 自动发现的 zone。
  pub zones: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SecretView {
  /// 当前值的 8 位 SHA-256 指纹。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub fingerprint: Option<String>,
  /// 是否保留了可回退的旧值。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub has_previous: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prev_expires_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prev_fingerprint: Option<String>,
  /// 非服务引用方。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub other_refs: Vec<String>,
  pub name: String,
  pub updated_at: DateTime<Utc>,
  /// 允许引用的服务。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub allowed_services: Option<Vec<String>>,
  /// 用到它的服务。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub used_by: Vec<String>,
  /// Wharf 自己生成的，不能改也不能删。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub managed: bool,
  /// 系统功能用的（网关登录、组网、通知等）：在对应功能里改，不算应用密钥。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub system: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RotateSecretResponse {
  pub secret: SecretView,
  pub needs_plan: bool,
  pub affected_services: Vec<String>,
  pub affected_gateways: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub affected_edge_apps: Vec<String>,
  pub other_refs: Vec<String>,
  pub suggest: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeploymentView {
  /// 容器是否启动并通过运行校验。
  #[serde(default = "yes")]
  pub started: bool,
  pub id: i64,
  pub service: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub original_service: Option<String>,
  pub server: String,
  pub run_id: String,
  /// 渲染后的 compose（密钥未替换）。
  pub compose: String,
  pub images: Vec<crate::agent::ImageInfo>,
  /// 部署时的服务配置。早于记录这一项的部署没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub spec: Option<ServiceSpec>,
  pub hash: String,
  pub created_at: DateTime<Utc>,
  /// git 来源时部署的 commit。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub commit: Option<String>,
}

/// 回滚到某次部署时要提交的服务配置和版本。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RollbackTarget {
  pub service: String,
  pub deployment_id: i64,
  pub deployed_at: DateTime<Utc>,
  pub spec: ServiceSpec,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pins: Option<BTreeMap<String, String>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub commit: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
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
pub enum IssueLevel {
  /// 现在就不能用。
  Fault,
  /// 能用，但要看一眼。
  Warn,
  /// 可以做的事：有新版本、有没执行完的改动。
  Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IssueSubject {
  /// server、service、gateway、edge、task、route。
  pub kind: String,
  pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Issue {
  /// 这是哪一类问题，页面按它决定给什么按钮。取值见下表。
  /// oom_killed：服务的容器因内存超限被杀。
  /// recovery_low：恢复码少于 3 个。
  /// exposed_port：未确认的对公网监听端口。
  /// port_blocked：入口的 TCP 端口被云防火墙拦住。
  /// log_keyword、port_down、heartbeat_late：服务监控触发（Fault）。
  /// service_stopped_long、unmanaged_container：长期停止和未纳管容器（Info）。
  pub code: String,
  pub level: IssueLevel,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub subject: Option<IssueSubject>,
  /// 给人看的一句话。
  pub title: String,
  /// 只给命令行看的补充（怎么用命令处理）。页面不显示。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ack: Option<AlertAckView>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub alert: Option<AlertTarget>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct CoreSafeModeView {
  pub safe_mode: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub resumed: Option<bool>,
  #[serde(default)]
  pub paused: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Status {
  #[serde(default)]
  pub safe_mode: bool,
  #[serde(default)]
  pub bookmarks: Vec<BookmarkView>,
  pub servers: Vec<ServerView>,
  pub services: Vec<ServiceView>,
  #[serde(default)]
  pub edge_apps: Vec<EdgeAppView>,
  /// 厂商账号里还没纳管的 Workers / Pages（来自最近一次同步）。
  #[serde(default)]
  pub edge_unmanaged: Vec<EdgeProjectView>,
  pub gateways: Vec<GatewayView>,
  pub routes: Vec<RouteView>,
  /// 需要注意的问题，例如服务器离线、服务没在运行。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub problems: Vec<String>,
  #[serde(default)]
  pub issues: Vec<Issue>,
  /// 最近一次域名检查（后台每 5 分钟），控制面刚启动时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub health: Option<DoctorReport>,
  /// 后台检查的新版本和未执行的改动，控制面刚启动时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub updates: Option<UpdatesView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BookmarkView {
  pub id: String,
  pub spec: BookmarkSpec,
  pub version: u64,
}

/// `wharf server add` 的返回：在目标机器上执行 `join` 里的任一命令即可加入。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JoinInfo {
  pub server: String,
  /// 一次性加入凭据，24 小时内有效，用过即失效。
  pub join_token: String,
  pub expires_at: DateTime<Utc>,
  /// 例如 `{ "script": "curl ... | sh ...", "docker": "docker run ...", "binary": "wharf-agent join ..." }`。
  pub commands: BTreeMap<String, String>,
  /// 命令里 agent 连接控制面用的地址。
  #[serde(default)]
  pub core_url: String,
}

/// 控制面能被 agent 访问到的地址。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreAddresses {
  /// 控制面所在的服务器（网卡地址和 agent 上报的地址比对得到），找不到时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  pub port: u16,
  pub addresses: Vec<CoreAddress>,
  /// 控制面默认的 agent 镜像。
  #[serde(default)]
  pub agent_image: String,
}

/// 控制面的一个候选地址，加服务器时选一个给 agent 连。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreAddress {
  pub url: String,
  /// route（经网关开放的域名）、configured（启动时配置的地址）、public、tailscale、lan。
  pub kind: String,
  /// 走这个地址时 agent 和控制面之间是明文。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub plaintext: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JoinRequest {
  pub join_token: String,
  /// agent 的 ed25519 公钥，hex。
  pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct JoinResponse {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_core_public_key: Option<String>,
  pub server: String,
  /// 控制面的 ed25519 公钥，hex。agent 用它确认连上的是真的控制面。
  pub core_public_key: String,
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
/// 旧的权限档位，现在只作为新建 token 时的预设，见 [`Perm::of_scope`]。
pub enum TokenScope {
  Read,
  Plan,
  /// 可以执行只含 safe 和 disruptive 项的计划。AI 默认用它。
  ApplySafe,
  /// 全部权限，包括确认高风险项、管理服务器和账号。
  ApplyAll,
}

/// 权限点。token 持有一组；页面登录的会话有全部权限。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Hash,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Perm {
  /// 极低权限聚合摘要：仅能查看集群纯计数概况（`/api/summary`），不含主机名、服务名、域名或配置详情。
  Summary,
  /// 使用服务动作，包括获取所绑定面板里任意用户的代理连接地址。admin 也有此权限，exec 不包含此权限。
  Use,
  /// 查看一切（不含密钥明文）。
  Read,
  /// 生成计划、探测网络、预览导入。
  Plan,
  /// 执行不含高风险项的计划、上传代码包、触发备份、重新发布边缘应用。
  Apply,
  /// 确认高风险项（删数据、覆盖、公开）、从备份恢复。
  Confirm,
  /// 容器内操作：容器终端、端口转发、改服务文件、创建或运行容器/脚本定时任务（不含宿主机访问）。
  Exec,
  /// 宿主机级操作：执行宿主机命令/目录/apt/任务、部署特权或 host 网络容器、操作未纳管容器、修改宿主机系统配置（需目标服务器开启对应开关；控制面所在机另需 admin）。
  Host,
  /// 控制面管理：服务器增删、厂商账号、密钥、访问令牌、审计、升级 Wharf、SSO 与应用账号（以及控制面所在机的宿主机操作）。
  Admin,
}

impl Perm {
  pub const ALL: [Perm; 9] = [
    Perm::Summary,
    Perm::Use,
    Perm::Read,
    Perm::Plan,
    Perm::Apply,
    Perm::Confirm,
    Perm::Exec,
    Perm::Host,
    Perm::Admin,
  ];

  pub fn as_str(self) -> &'static str {
    match self {
      Perm::Summary => "summary",
      Perm::Use => "use",
      Perm::Read => "read",
      Perm::Plan => "plan",
      Perm::Apply => "apply",
      Perm::Confirm => "confirm",
      Perm::Exec => "exec",
      Perm::Host => "host",
      Perm::Admin => "admin",
    }
  }

  pub fn parse(s: &str) -> Option<Perm> {
    Perm::ALL.into_iter().find(|p| p.as_str() == s)
  }

  /// 旧档位对应的一组权限点。
  pub fn of_scope(scope: TokenScope) -> Vec<Perm> {
    match scope {
      TokenScope::Read => vec![Perm::Read],
      TokenScope::Plan => vec![Perm::Read, Perm::Plan],
      TokenScope::ApplySafe => {
        vec![Perm::Read, Perm::Plan, Perm::Apply]
      }
      TokenScope::ApplyAll => Perm::ALL.to_vec(),
    }
  }
}

fn is_zero_u32(v: &u32) -> bool {
  *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenView {
  pub name: String,
  pub perms: Vec<Perm>,
  #[serde(default)]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default)]
  pub allowed_from: Vec<String>,
  #[serde(default)]
  pub services: Vec<String>,
  pub created_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_used_at: Option<DateTime<Utc>>,
  /// 令牌最大使用次数；未设置时无限次，达到上限后自动销毁。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
  /// 已使用次数（配合 max_uses 使用）。
  #[serde(default, skip_serializing_if = "is_zero_u32")]
  pub used_count: u32,
  /// 平滑轮换旧值的截止时间；无旧值或已过期时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prev_expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CreatedToken {
  pub name: String,
  pub perms: Vec<Perm>,
  #[serde(default)]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default)]
  pub allowed_from: Vec<String>,
  #[serde(default)]
  pub services: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
  /// 只返回这一次。
  pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenSettings {
  pub perms: Vec<Perm>,
  #[serde(default)]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default)]
  pub allowed_from: Vec<String>,
  #[serde(default)]
  pub services: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
}

/// `POST /api/tokens/{name}/rotate`：轮换访问令牌（可选保留旧值过渡窗口）。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct TokenRotateRequest {
  /// 旧令牌保留过渡窗口（秒）；0 或省略表示立即作废旧值，最大 30 天。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub grace_secs: Option<u64>,
  /// 新的到期时间；不传时沿用旧令牌的到期时间。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<DateTime<Utc>>,
  /// 设为 true 时清除到期时间（永不过期）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub clear_expiry: bool,
}

/// 轮换访问令牌的响应。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RotatedToken {
  pub name: String,
  pub perms: Vec<Perm>,
  #[serde(default)]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default)]
  pub allowed_from: Vec<String>,
  #[serde(default)]
  pub services: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
  /// 旧令牌继续有效的截止时间；立即轮换时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prev_expires_at: Option<DateTime<Utc>>,
  /// 新令牌明文，只返回这一次。
  pub token: String,
}

/// `GET /api/summary`：极低权限纯聚合摘要（不含主机名、服务名、域名或配置详情）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SummaryView {
  pub servers_total: usize,
  pub servers_online: usize,
  pub servers_offline: usize,
  pub services_total: usize,
  pub services_running: usize,
  pub services_stopped: usize,
  pub services_unhealthy: usize,
  pub routes_total: usize,
  pub routes_disabled: usize,
  pub alerts_firing: usize,
  pub alerts_urgent: usize,
  pub issues_total: usize,
  /// 所有设了月流量额度的服务器中最高的已用百分比（保留 1 位小数）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub traffic_quota_max_pct: Option<f64>,
  pub safe_mode: bool,
  pub updated_at: DateTime<Utc>,
}

/// 门禁或 OIDC 签名私钥槽位状态。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoKeySlotView {
  /// 当前签名公钥指纹（gate）或 kid（oidc）。
  pub current_id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rotated_at: Option<DateTime<Utc>>,
  /// 过渡期内的上一代签名公钥指纹或 kid；无旧槽或已过期时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_expires_at: Option<DateTime<Utc>>,
  pub in_grace: bool,
}

/// `GET /api/sso/keys`：门禁与 OIDC 签名私钥状态。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoKeysStatusView {
  pub gate: SsoKeySlotView,
  pub oidc: SsoKeySlotView,
  /// 仍需执行 plan/apply 同步门禁公钥的网关名。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub gateways_need_sync: Vec<String>,
}

/// 签名私钥轮换目标。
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
pub enum SsoKeyTarget {
  Gate,
  Oidc,
  All,
}

/// `POST /api/sso/rotate-keys`：轮换或收口门禁/OIDC 签名私钥。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoRotateKeysRequest {
  pub target: SsoKeyTarget,
  /// 过渡宽限期（秒）；默认 86400（24 小时），范围 60 秒 ～ 30 天。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub grace_secs: Option<u64>,
  /// 应急模式：立刻清除旧槽并吊销全部既有门禁会话与 OIDC 授权码/刷新种子。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub immediate: bool,
  /// 收口模式：不生成新密钥，立即清除过渡旧槽。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub finalize: bool,
}

/// `POST /api/sso/rotate-keys` 的结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoRotateKeysResult {
  pub status: SsoKeysStatusView,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub rotated: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub finalized: Vec<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub revoked: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub next: Option<String>,
}

/// `POST /api/device-auth/start`：CLI 发起浏览器一键授权登录。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceAuthStartRequest {
  /// CLI 临时 X25519 公钥（64 位 hex）。
  pub cli_public_key: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub perms: Vec<Perm>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allowed_from: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub services: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
  /// 发起登录的本机主机名（仅在浏览器确认页展示）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hostname: Option<String>,
}

/// `POST /api/device-auth/start` 响应。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceAuthStartResponse {
  pub device_code: String,
  pub user_code: String,
  pub verification_url: String,
  pub verification_url_complete: String,
  pub expires_in: u64,
  pub interval: u64,
  /// 控制面公钥短指纹，用于和浏览器确认页核对防中间人。
  pub core_key_fingerprint: String,
}

/// `POST /api/device-auth/poll` 请求。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceAuthPollRequest {
  pub device_code: String,
}

/// 设备授权当前状态。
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
pub enum DeviceAuthStatus {
  Pending,
  Approved,
  Denied,
  Expired,
}

/// `POST /api/device-auth/poll` 响应。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeviceAuthPollResponse {
  pub status: DeviceAuthStatus,
  /// 批准后返回的 Core 临时 X25519 公钥（64 位 hex）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server_public_key: Option<String>,
  /// 批准后经 X25519+ChaCha20-Poly1305 加密的凭据载荷（base64url）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sealed_payload: Option<String>,
  /// 控制面公钥短指纹（与启动阶段一致）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub core_key_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenExplain {
  pub token: String,
  pub service: Option<String>,
  pub from: Option<String>,
  pub items: Vec<TokenExplainItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TokenExplainItem {
  pub op: String,
  pub method: String,
  pub path: String,
  pub perm: Option<Perm>,
  pub verdict: ExplainVerdict,
  pub reason: Option<String>,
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
#[serde(rename_all = "lowercase")]
pub enum ExplainVerdict {
  Allow,
  Deny,
  Depends,
}

/// 一次备份的记录（成功或失败）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BackupRecord {
  pub id: i64,
  /// 数据所在的服务器。
  pub server: String,
  /// 备份存到的服务器。
  pub target: String,
  pub run_id: String,
  pub ok: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub summary: Option<crate::agent::BackupSummary>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct BackupUnlockResult {
  pub target: String,
  pub stale_only: bool,
  pub unlocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BackupMoveStatus {
  pub from: String,
  pub to: String,
  pub phase: String,
  pub source_snapshots: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_archive: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BackupMovePreview {
  pub service: String,
  pub is_core: bool,
  pub from: String,
  pub to: String,
  pub source_snapshots: usize,
  pub target_existing_snapshots: usize,
  pub resuming: bool,
  pub needs_confirm: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub confirm: Option<String>,
  pub old_repo_path: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BackupMoveAbort {
  pub aborted: bool,
  pub service: String,
}

/// `GET /api/services/{name}/backups`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BackupsView {
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub exclude: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retention: Option<crate::backup::BackupRetention>,
  pub service: String,
  /// 没开启备份时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  /// 列出快照时使用的备份服务器，关闭自动备份后可来自历史记录。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshot_target: Option<String>,
  /// 最近的备份记录，新的在前。
  pub records: Vec<BackupRecord>,
  /// 备份服务器上的快照，新的在前。
  pub snapshots: Vec<crate::agent::Snapshot>,
  /// 读取快照失败的原因（例如备份服务器离线）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshots_error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pending_move: Option<BackupMoveStatus>,
}

/// `POST /api/services/{name}/restore`
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RestoreRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  /// 快照 id，或 `latest`。
  pub snapshot: String,
  /// 必须是 `service/<名称>`：恢复会覆盖现有数据。
  pub confirm: String,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub skip_snapshot: bool,
}

pub const SNAPSHOT_RESTORE_HINT: &str = "离线恢复（用当前容器的镜像和数据挂载，以下为默认容器和目录）：
  IMAGE=$(docker inspect --format '{{.Image}}' wharf-core)
  docker stop wharf-core
  docker run --rm -v /var/lib/wharf-core:/var/lib/wharf-core \"$IMAGE\" snapshot restore <id> --yes
  docker start wharf-core
  启动后运行 wharf plan 检查漂移。整机灾备使用 wharf data backup core";

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct DbSnapshotInfo {
  pub id: String,
  pub created_at: DateTime<Utc>,
  pub trigger: String,
  #[serde(default)]
  pub reason: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub plan_id: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub addresses: Vec<String>,
  #[serde(default)]
  pub build: String,
  #[serde(default)]
  pub schema_version: usize,
  pub size_bytes: u64,
  #[serde(default)]
  pub sha256: String,
  #[serde(default)]
  pub key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreSnapshotsView {
  pub dir_bytes: u64,
  pub max_count: usize,
  pub max_total_bytes: u64,
  pub min_free_after_bytes: u64,
  pub snapshots: Vec<DbSnapshotInfo>,
  pub restore_hint: String,
}

/// `GET /api/servers/{name}/unmanaged`：服务器上还没纳管的一组容器，
/// 是一个 compose 项目或一个 `docker run` 起的容器。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Unmanaged {
  #[serde(default)]
  pub ignored: bool,
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  pub containers: Vec<crate::agent::FoundContainer>,
  /// 导入时默认的服务名。
  pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ExtractedSecretItem {
  pub env_key: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub component: Option<String>,
  pub secret_name: String,
  pub reason: String,
  pub action: String,
}

/// `POST /api/import`：compose 项目和容器二选一。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImportRequest {
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  /// 服务名，不填时由项目名或容器名得出。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub extract_secrets: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub commit_secrets: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret_prefix: Option<String>,
  #[serde(default)]
  pub secret_conflict: SecretImportMode,
}

/// 导入预览：用 `upsert_service` 提交即可。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ImportPreview {
  pub name: String,
  pub spec: ServiceSpec,
  /// 提交 `UpsertService` 时原样带上。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub adopt: Option<crate::spec::AdoptSpec>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub extracted_secrets: Vec<ExtractedSecretItem>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub secrets_committed: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct ServiceImportPreview {
  pub import: ImportPreview,
  pub hint: String,
}

/// `POST /api/convert/docker-run` 的请求：一条 `docker run` 命令。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DockerRunRequest {
  pub command: String,
  /// 服务名，不填时取命令里的 `--name` 或镜像名。compose 来源里的数据目录按它写。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
}

/// 从 `docker run` 命令转出的服务配置草稿，还没选服务器。
/// 端口、环境变量、数据卷、资源上限能表达的转成镜像来源，用了别的参数时转成 compose 来源。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceDraft {
  pub name: String,
  pub source: crate::spec::Source,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub ports: Vec<crate::spec::PortSpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub env: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub volumes: Vec<crate::spec::VolumeSpec>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub limits: Option<crate::spec::Limits>,
  /// 转换时改动或没认出的地方，要给用户看。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

/// `wharf doctor` 的结果：沿每个域名的访问链路逐层检查。只读。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DoctorReport {
  pub checked_at: DateTime<Utc>,
  pub servers: Vec<DoctorCheck>,
  pub routes: Vec<RouteDiagnosis>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub vendors: Vec<DoctorCheck>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub config: Vec<DoctorCheck>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub checks: Vec<DoctorCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RouteDiagnosis {
  pub hostname: String,
  pub url: String,
  /// 按访问顺序：域名解析 → HTTPS → 网关 → 网关到上游 → 容器。
  pub checks: Vec<DoctorCheck>,
  /// HTTPS 证书到期时间，连不上或不是 HTTPS 时没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cert_expires: Option<DateTime<Utc>>,
  /// 这个域名的注册到期时间（后台用 RDAP 查，查不到没有）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub domain_expires: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub edge_app: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DoctorCheck {
  /// 哪一层，例如 `dns`、`https`、`gateway`、`link`、`container`、`agent`。
  pub layer: String,
  /// 检查对象，例如 `server1 上的网关 edge`。
  pub subject: String,
  pub status: CheckStatus,
  pub detail: String,
  pub at: DateTime<Utc>,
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
pub enum CheckStatus {
  Ok,
  Warn,
  Bad,
  /// 前面一层已经不通，或这一层不适用。
  Skip,
}

/// 后台检查：镜像标签、代码分支有没有比固定版本新的（每 6 小时），
/// 现在的配置和机器上的现状差几项（每 10 分钟算一次计划，不保存）。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UpdatesView {
  /// 服务 → 版本检查结果，只有 image 和 git 构建来源的服务。
  #[serde(default)]
  pub services: BTreeMap<String, VersionCheck>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pending: Option<PendingCheck>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct ImageVersionCheck {
  pub newer: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct VersionCheck {
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub images: BTreeMap<String, ImageVersionCheck>,
  pub at: DateTime<Utc>,
  /// 仓库里有比固定版本新的。
  pub newer: bool,
  /// 查到的最新版本（镜像 digest 或 commit）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest: Option<String>,
  /// 这次没查到时的原因，`newer` 沿用上一次的结果。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  /// 仓库里有比现在写的标签更高的版本（例如 `2.20` → `2.21`）。换标签要改配置，不会自动升级。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tags: Vec<NewerTag>,
  /// 有新 digest 的镜像名。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub newer_images: Vec<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct NewerTag {
  /// compose 里写的镜像，例如 `halo/halo:2.20`。
  pub image: String,
  /// 更高版本的标签，例如 `2.21`。
  pub tag: String,
  /// 换了大版本（第一位数字变了），通常有不兼容的改动。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub major: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PendingCheck {
  pub at: DateTime<Utc>,
  /// 计划项的地址，例如 `service/whoami`。
  #[serde(default)]
  pub items: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

/// 定时任务。名字全局唯一。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct TaskSpec {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub limits: Option<crate::spec::Limits>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub inherit_server_limits: bool,
  pub server: String,
  /// 5 段 cron（分 时 日 月 周），北京时间。
  pub schedule: String,
  #[serde(flatten)]
  pub how: TaskKind,
  /// 超时秒数，默认 600；宿主机命令最长 600，其他最长 6 小时。
  #[serde(default = "default_task_timeout")]
  pub timeout_secs: u64,
  #[serde(default = "yes")]
  pub enabled: bool,
  /// 失败和恢复时发通知。
  #[serde(default = "yes")]
  pub notify: bool,
  /// 连续失败几次后通知；不填时根据调度间隔决定。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub notify_after: Option<u8>,
  /// 关联服务停用时跳过定时执行。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub skip_if_stopped: bool,
  /// 错过触发后允许补跑的分钟数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub catch_up_mins: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub artifacts_max_mb: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub artifacts_keep: Option<u32>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub use_egress: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expect_output: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub expect_regex: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub warn_if_empty: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub notify_on_change: bool,
}

/// `PUT /api/tasks/{name}` 的响应：扁平展开 `TaskSpec`（空警告时与旧响应字节一致），
/// 并附带需要提醒用户的提示（如脚本任务更换服务器时不自动迁移持久数据）。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct TaskPutResult {
  #[serde(flatten)]
  pub spec: TaskSpec,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

fn default_task_timeout() -> u64 {
  600
}

fn yes() -> bool {
  true
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskKind {
  /// 由控制面调用服务动作，参数中的密钥只保存引用。
  Action {
    service: String,
    action: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    args: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    notify_fields: Vec<String>,
  },
  /// 在服务的容器里执行命令。
  Exec {
    service: String,
    /// compose 服务名，服务只有一个容器时不用填。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
    command: String,
  },
  /// 一次性容器，跑完删除。
  Container {
    image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mounts: Vec<String>,
  },
  /// 在一次性容器里执行代码。
  Script {
    runtime: ScriptRuntime,
    /// 引用独立环境，不填时沿用任务自己的镜像和依赖。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_env: Option<String>,
    code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    deps: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook: Option<String>,
    /// 脚本任务 `/data` 持久目录的定时备份策略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup: Option<crate::spec::BackupSpec>,
  },
  /// 宿主机命令，要服务器开了"命令执行"。
  Host { command: String },
  /// 外部报到：Wharf 不执行，由别处（cron、systemd timer、脚本）跑完后请求报到地址。
  /// `schedule` 是预期的运行时间，过了 `grace_mins` 分钟还没报到就记一次失败并通知。
  Ping {
    /// 报到地址里的口令，新建时自动生成。
    #[serde(default)]
    token: String,
    #[serde(default = "default_grace")]
    grace_mins: u32,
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
pub enum ScriptRuntime {
  Python,
  Node,
  Shell,
}

impl TaskKind {
  pub fn service(&self) -> Option<&str> {
    match self {
      Self::Exec { service, .. } | Self::Action { service, .. } => {
        Some(service)
      }
      _ => None,
    }
  }
}

fn default_grace() -> u32 {
  60
}

#[derive(
  Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
  Running,
  Succeeded,
  Failed,
  TimedOut,
  Skipped,
  Cancelled,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct RestartScheduleView {
  pub spec: Option<crate::spec::RestartSchedule>,
  pub next_at: Option<chrono::DateTime<chrono::Utc>>,
  pub last: Option<RestartScheduleRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RestartScheduleRun {
  pub status: TaskStatus,
  pub trigger: String,
  pub due_at: chrono::DateTime<chrono::Utc>,
  pub ended_at: Option<chrono::DateTime<chrono::Utc>>,
  pub run_id: Option<String>,
  pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TaskRunView {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mem_peak: Option<u64>,
  pub id: i64,
  pub task: String,
  pub status: TaskStatus,
  /// 定时触发还是手动（`manual`）。
  pub trigger: String,
  pub started_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ended_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub exit_code: Option<i32>,
  /// 输出的最后 16 KB，密钥值已换成 `***`；出错时是错误信息。
  pub output: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub artifacts: Vec<crate::agent::TaskArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TaskView {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub action_effect: Option<crate::service_actions::Effect>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub action_issue: Option<String>,
  /// 实际采用的连续失败次数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub effective_notify_after: Option<u8>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_server: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub migrating: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub data_bytes: Option<u64>,
  pub name: String,
  pub spec: TaskSpec,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last: Option<TaskRunView>,
  /// 下次运行时间；停用时没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub next_at: Option<DateTime<Utc>>,
  /// 外部报到任务的报到地址：成功请求它，失败请求它加 `/fail`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ping_url: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hook_url: Option<String>,
  pub updated_at: DateTime<Utc>,
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AlertLevel {
  #[default]
  Urgent,
  Digest,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct AlertAckView {
  pub by: String,
  pub at: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct AlertTarget {
  pub rule: String,
  pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BuiltinSuppressionView {
  pub id: String,
  pub name: String,
  pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertSuppressionView {
  pub id: i64,
  pub source_rule: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub source_subject: Option<String>,
  pub target_rule: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_subject: Option<String>,
  pub created_at: i64,
}

/// 按服务的内置告警规则覆盖。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceAlertOverrideView {
  pub rule: String,
  pub service: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub threshold: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub for_n: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub level: Option<AlertLevel>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub muted_until: Option<i64>,
}

/// 用户自定义的按服务告警规则。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CustomAlertRuleView {
  pub name: String,
  pub service: String,
  /// 指标名：`svc.cpu`、`svc.mem`（MB）、`svc.mem_pct`、`req.err`、`req.p95`。
  pub metric: String,
  /// `>` 或 `<`。
  pub op: String,
  pub threshold: f64,
  pub for_n: u32,
  /// 人能读的条件，例如 `req.p95 > 500 ms 连续 3 次（每分钟一次）`。
  pub condition: String,
  pub enabled: bool,
  #[serde(default)]
  pub level: AlertLevel,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub muted_until: Option<i64>,
  pub created_at: i64,
}

/// `GET /api/alerts`：告警规则、事件通知的开关，正在触发的告警和最近的推送。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertsView {
  pub rules: Vec<AlertRuleView>,
  pub notices: Vec<NoticeView>,
  pub firing: Vec<FiringView>,
  /// 最近的推送（新的在前，保留 14 天）。
  pub history: Vec<AlertHistoryView>,
  /// 触发的告警里附带服务最近的日志。
  #[serde(default)]
  pub include_logs: bool,
  #[serde(default)]
  pub builtin_suppressions: Vec<BuiltinSuppressionView>,
  #[serde(default)]
  pub suppressions: Vec<AlertSuppressionView>,
  #[serde(default)]
  pub service_overrides: Vec<ServiceAlertOverrideView>,
  #[serde(default)]
  pub custom_rules: Vec<CustomAlertRuleView>,
}

/// 一条告警规则：对一个指标的每个对象，最近 `for_n` 个点都满足 `比较 阈值` 时触发。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertRuleView {
  pub id: String,
  pub name: String,
  /// 指标名，例如 `server.online`。
  pub metric: String,
  /// 人能读的条件，例如"在线 < 1 连续 3 次（每分钟一次）"。
  pub condition: String,
  /// `<`、`>`、`>=`。
  pub op: String,
  pub threshold: f64,
  pub for_n: u32,
  /// 阈值是不是有意义可改（`online < 1` 这种就不让改）。
  pub threshold_editable: bool,
  pub enabled: bool,
  #[serde(default)]
  pub level: AlertLevel,
  /// 静默到这个时间（毫秒），期间照常判断但不推送。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub muted_until: Option<i64>,
  /// 绑定的通知对象 ID 列表（空表示发往全部启用的通知对象）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub targets: Vec<String>,
  /// 和内置默认值不同。
  pub customized: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub defaults: Option<AlertRuleDefaults>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertRuleDefaults {
  pub enabled: bool,
  pub threshold: f64,
  pub for_n: u32,
  pub level: AlertLevel,
}

/// 一类事件通知：发生就推，没有阈值。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NoticeView {
  pub id: String,
  pub name: String,
  pub enabled: bool,
  #[serde(default)]
  pub level: AlertLevel,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub muted_until: Option<i64>,
  /// 绑定的通知对象 ID 列表（空表示发往全部启用的通知对象）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub targets: Vec<String>,
  #[serde(default)]
  pub customized: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default_level: Option<AlertLevel>,
}

/// 告警触发时附带的来源 IP 现场摘要（用于一键封禁与排查）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertOffenderIp {
  pub ip: String,
  /// 命中次数（如 5 分钟内 401/403 次数、扫描次数或登录失败次数）。
  pub count: usize,
  /// 窗口内该 IP 的总请求数（未知时为 0）。
  #[serde(default)]
  pub total: usize,
  /// 该 IP 命中的域名列表（用于判断单域名封禁还是全局封禁）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub hosts: Vec<String>,
  /// 代表性路径（最多 3 条，已脱敏）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<String>,
  /// 建议封禁范围（1 个域名为 route，多域名或门禁/扫描为 global）。
  #[serde(default = "default_ban_scope")]
  pub suggested_scope: IpBanScopeKind,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub suggested_target: String,
  /// 受保护原因（非空时提示不可自动封禁，例如“内网/组网”“管理员近期登录”“白名单”）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub protected_reason: Option<String>,
}

/// 自动处置记录摘要（记在告警现场里，便于回看与一键解封）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertAutoAction {
  /// 动作类型：`ban`（已自动封禁）或 `suggest_ban`（观察模式建议）。
  pub action: String,
  pub rule_id: String,
  pub target: String,
  #[serde(default = "default_ban_scope")]
  pub scope_kind: IpBanScopeKind,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub scope_target: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ban_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_secs: Option<u64>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub summary: String,
}

/// 告警结构化现场（随正在触发告警和历史记录一起返回）。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct AlertMeta {
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub offenders: Vec<AlertOffenderIp>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub auto_actions: Vec<AlertAutoAction>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FiringView {
  #[serde(default)]
  pub level: AlertLevel,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub group: Option<String>,
  pub rule: String,
  pub subject: String,
  pub title: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub body: String,
  /// 开始触发的时间（毫秒）。
  pub since: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ack: Option<AlertAckView>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub meta: Option<AlertMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertHistoryView {
  #[serde(default)]
  pub id: i64,
  pub at: i64,
  /// 规则或事件通知的 id。
  pub source: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub subject: Option<String>,
  pub title: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub body: String,
  /// true 是恢复。
  pub ok: bool,
  /// 没发出去的原因：关了、静默中、没有渠道、发送失败。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub skipped: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub meta: Option<AlertMeta>,
}

/// `PUT /api/alerts/{id}`：只改给了的字段。`reset` 恢复默认值。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct AlertPatch {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub threshold: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub for_n: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub level: Option<AlertLevel>,
  /// 静默多少分钟，0 取消静默。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mute_minutes: Option<u32>,
  /// 绑定的通知对象 ID 列表；空数组表示清空绑定、恢复发往全部启用对象。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub targets: Option<Vec<String>>,
  #[serde(default)]
  pub reset: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertOptions {
  pub include_logs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertAckRequest {
  pub rule: String,
  pub subject: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertUnackRequest {
  pub rule: String,
  pub subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertSuppressionRequest {
  pub source_rule: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub source_subject: Option<String>,
  pub target_rule: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CustomAlertRuleRequest {
  pub name: String,
  pub service: String,
  /// `cpu`、`mem`（MB）、`mem_pct`、`err`、`p95`（也接受完整指标名）。
  pub metric: String,
  /// `>` 或 `<`。
  pub op: String,
  pub threshold: f64,
  pub for_n: u32,
  #[serde(default)]
  pub level: AlertLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertDigestPreview {
  pub count: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub title: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub body: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_sent_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NotifyChannelView {
  pub id: String,
  pub name: String,
  pub configured: bool,
  pub signed: bool,
  #[serde(default)]
  pub secrets: Vec<String>,
  #[serde(default)]
  pub missing_secrets: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct NotifyTestRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub channel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ChannelTestOutcome {
  pub channel: String,
  pub ok: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<u16>,
  pub duration_ms: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NotifyTestResult {
  pub ok: bool,
  #[serde(default)]
  pub channels: Vec<ChannelTestOutcome>,
}

fn default_notify_target_enabled() -> bool {
  true
}

/// 一个命名通知对象（含内置 `default` 全局默认对象与自定义命名对象）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NotifyTargetView {
  pub id: String,
  pub name: String,
  /// `builtin`（全局默认）、`feishu`、`webhook`、`bark`、`telegram`、`dingtalk`。
  pub kind: String,
  #[serde(default)]
  pub builtin: bool,
  pub enabled: bool,
  pub configured: bool,
  #[serde(default)]
  pub signed: bool,
  /// 脱敏后的目标摘要（如域名 host 或已配置渠道列表，不含任何密钥或路径）。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub summary: String,
  /// 绑定了该通知对象的告警规则 / 事件通知 ID。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub bound_rules: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub created_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub updated_at: Option<i64>,
}

/// 新增命名通知对象请求；凭据由控制面加密写入密钥表，不落明文。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NotifyTargetRequest {
  pub id: String,
  #[serde(default)]
  pub name: String,
  /// `feishu`、`webhook`、`bark`、`telegram`、`dingtalk`。
  pub kind: String,
  #[serde(default = "default_notify_target_enabled")]
  pub enabled: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bot_token: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub chat_id: Option<String>,
}

/// 更新命名通知对象请求；凭据字段留空表示保持原密钥不变。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct NotifyTargetPatch {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret: Option<String>,
  #[serde(default)]
  pub clear_secret: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bot_token: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub chat_id: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct WebhookTestRequest {
  #[serde(default)]
  pub dry_run: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub title: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub body: Option<String>,
  /// 指定事件订阅名称时测试对应事件订阅 Webhook；为空则测试通用通知 Webhook。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub subscription: Option<String>,
  /// 事件订阅自测时使用的样例事件类型（默认 `deploy.succeeded`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub event_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct WebhookTestResult {
  pub ok: bool,
  pub dry_run: bool,
  pub signed: bool,
  pub target_host: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<u16>,
  pub duration_ms: u64,
  #[serde(default)]
  pub headers: BTreeMap<String, String>,
  pub payload: serde_json::Value,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub response_preview: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventView {
  pub id: u64,
  pub at: DateTime<Utc>,
  pub kind: String,
  pub subject: String,
  pub severity: String,
  pub title: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub summary: String,
  #[serde(default)]
  pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventListResponse {
  pub events: Vec<EventView>,
  pub next_cursor: u64,
  pub has_more: bool,
  pub latest_cursor: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct EventWebhookView {
  pub name: String,
  pub url: String,
  pub target_host: String,
  pub signed: bool,
  #[serde(default)]
  pub kinds: Vec<String>,
  pub enabled: bool,
  pub last_cursor: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_sent_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_error: Option<String>,
  pub pending_deliveries: u64,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct EventWebhookUpsertRequest {
  pub name: String,
  pub url: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret: Option<String>,
  #[serde(default)]
  pub clear_secret: bool,
  #[serde(default)]
  pub kinds: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct AlertTestRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rule: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub subject: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub metric: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub op: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub threshold: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub for_n: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pattern: Option<String>,
  #[serde(default)]
  pub regex: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub window_mins: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub min_count: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub since: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub until: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub assume_firing: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub test_suppress_source: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub test_suppress_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertTestEvent {
  pub at: i64,
  pub kind: String,
  pub subject: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub value: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub suppressed_by: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SuppressionCheckView {
  pub suppressed: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub suppressed_by: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub matched_suppression: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlertTestResult {
  pub mode: String,
  pub rule: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub subject: Option<String>,
  pub condition: String,
  pub replayable: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
  pub window_start: i64,
  pub window_end: i64,
  pub sampled_points: usize,
  pub fire_count: usize,
  pub suppressed_count: usize,
  #[serde(default)]
  pub events: Vec<AlertTestEvent>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub suppression_check: Option<SuppressionCheckView>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

/// 一条操作记录或登录记录。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
  pub id: i64,
  pub at: i64,
  pub kind: String,
  pub actor: String,
  pub method: String,
  pub path: String,
  pub status: Option<u16>,
  pub duration_ms: Option<i64>,
  pub detail: Option<String>,
  pub source: Option<String>,
}

/// 服务时间线上的一条。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TimelineItem {
  pub at: i64,
  /// deploy / backup / task / heal / alert / op / auto_update
  pub kind: String,
  pub title: String,
  /// 成功还是失败；没有这个概念的（自动重启）为空。
  pub ok: Option<bool>,
  /// 只有 op 有：谁做的。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Timeline {
  pub items: Vec<TimelineItem>,
  /// 还有更早的记录时，下一页用它作 `before`。
  pub next_before: Option<i64>,
}

/// 一个服务的一次自动更新。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AutoUpdateResult {
  pub service: String,
  /// `updated`、`failed`、`skipped`。
  pub status: String,
  /// 这次要更新到的版本（镜像 digest 或 commit）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub latest: Option<String>,
  /// 失败或跳过的原因。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TotpView {
  pub enabled: bool,
  pub recovery_left: u32,
}

/// 页面登录设备。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionRow {
  pub id: String,
  pub created_at: i64,
  #[serde(default)]
  pub last_seen_at: Option<i64>,
  #[serde(default)]
  pub addr: Option<String>,
  #[serde(default)]
  pub agent: Option<String>,
  pub current: bool,
}

#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ExposureView {
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub changed_ports: Vec<String>,
  pub checked_at: Option<i64>,
  pub outdated: bool,
  pub ports: Vec<PortRow>,
  pub risks: Vec<RiskRow>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cloud: Option<CloudFirewallView>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct CloudFirewallView {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub account: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub checked_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub unused: Vec<UnusedFirewallRule>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rules: Option<Vec<UnusedFirewallRule>>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct UnusedFirewallRule {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub rule: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub proto: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub ports: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub source: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PortRow {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub process: String,
  pub proto: String,
  pub port: u16,
  pub addr: String,
  pub owner: String,
  pub name: String,
  pub expected: bool,
  pub acked: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub family: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reach: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RiskRow {
  pub container: String,
  pub project: Option<String>,
  pub service: Option<String>,
  pub risks: Vec<String>,
  pub own: bool,
}

pub fn risk_text(code: &str) -> &str {
  match code {
    "privileged" => "特权模式",
    "docker_sock" => "挂了 docker 套接字",
    "host_root" => "挂了宿主机根目录",
    "host_sensitive" => "挂了宿主机敏感目录",
    "host_network" => "host 网络",
    "host_pid" => "host 进程空间",
    "cap_admin" => "加了高危权限",
    _ => code,
  }
}

/// Wharf 作为 OIDC 身份提供方的信息；不含任何密钥值。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcView {
  /// 控制面没有对外 https 地址时为空，OIDC 不可用。
  pub issuer: Option<String>,
  pub discovery: Option<String>,
  pub username: String,
  /// 发给应用的邮箱；很多应用要求有邮箱。
  pub email: Option<String>,
  pub clients: Vec<OidcClientView>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcClientView {
  pub client_id: String,
  /// 服务环境变量里引用密钥的写法，例如 `[[OIDC_BLOG_EXAMPLE_COM]]`；公开客户端为空。
  pub secret_ref: String,
  pub redirect_uris: Vec<String>,
  pub public: bool,
  /// 是否为公开客户端（无 client_secret，强制 PKCE S256）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub public_client: bool,
  /// 按应用自定义的固定 claims。
  #[serde(
    default,
    skip_serializing_if = "std::collections::BTreeMap::is_empty"
  )]
  pub claims:
    std::collections::BTreeMap<String, crate::spec::OidcClaimValue>,
  /// client_secret 当前轮换代次（0 表示初始派生版本）。
  #[serde(default)]
  pub secret_version: u32,
  /// 上次轮换 client_secret 的毫秒时间戳。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret_rotated_at: Option<i64>,
  /// 旧密钥宽限期截止毫秒时间戳；为空表示无宽限期或已过期。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret_prev_expires_at: Option<i64>,
  /// 该应用当前有效的离线刷新令牌数量。
  #[serde(default)]
  pub active_refresh_tokens: usize,
  /// 是否为不绑定域名的独立 OIDC 客户端。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub standalone: bool,
  /// 独立客户端的可选备注名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// 签发的 access_token 有效期（秒）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub access_token_ttl_secs: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcSettingsRequest {
  pub email: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcSecretView {
  pub client_id: String,
  pub client_secret: String,
}
/// 脱敏的 OIDC 失败调试日志条目（仅内存保留最近 20 条，不含密钥、令牌或授权码）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcLogEntry {
  pub at: i64,
  pub endpoint: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub client_id: Option<String>,
  pub error: String,
  pub detail: String,
}
/// `POST /api/oidc/clients/{host}/rotate` 请求体。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct OidcRotateRequest {
  /// 旧密钥保留宽限期（秒，最长 7 天）；为空或 0 表示旧密钥立即失效。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub grace_secs: Option<u64>,
}
/// `POST /api/oidc/clients/{host}/rotate` 返回值（不回显明文密钥）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcRotateResult {
  pub client_id: String,
  pub version: u32,
  pub secret_ref: String,
  pub rotated_at: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prev_expires_at: Option<i64>,
  pub next: String,
}
/// `POST /api/oidc/clients/{host}/revoke` 返回值。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcRevokeResult {
  pub client_id: String,
  pub revoked_tokens: usize,
  pub revoked_codes: usize,
}
/// `POST /api/oidc/clients` 与 `PUT /api/oidc/clients/{id}` 请求体（独立 OIDC 客户端）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OidcStandaloneClientRequest {
  /// 新建时必填的 client_id；更新时可省略，默认以路径参数为准。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub client_id: Option<String>,
  /// 可选备注名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// 允许的回调地址（1 到 10 个，支持自定义协议、https 或本机回环 http）。
  pub redirect_uris: Vec<String>,
  /// 是否为公开客户端（无 client_secret，强制 PKCE S256）；为空时默认 true。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub public_client: Option<bool>,
  /// 签发的 access_token 有效期（秒，60 到 3600）；为空时默认 300 秒（5 分钟）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub access_token_ttl_secs: Option<u64>,
  /// 按应用自定义的固定 claims。
  #[serde(
    default,
    skip_serializing_if = "std::collections::BTreeMap::is_empty"
  )]
  pub claims:
    std::collections::BTreeMap<String, crate::spec::OidcClaimValue>,
}

fn default_sso_user_enabled() -> bool {
  true
}

/// 普通登录账号视图（仅用于门禁 / OIDC 登录，不能访问控制面后台）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoUserView {
  pub username: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub display_name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub email: Option<String>,
  pub sub: String,
  pub enabled: bool,
  /// 允许登录的 OIDC 客户端 ID 列表（含独立客户端与路由 OIDC 域名）。
  #[serde(default)]
  pub allowed_oidc_clients: Vec<String>,
  /// 允许通过门禁的域名列表。
  #[serde(default)]
  pub allowed_routes: Vec<String>,
  /// 是否已开启两步验证（TOTP）。
  #[serde(default)]
  pub totp_enabled: bool,
  /// 当前活跃的浏览器登录会话数。
  #[serde(default)]
  pub active_sessions: u32,
  /// 已注册的通行密钥数量。
  #[serde(default)]
  pub passkey_count: u32,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// `POST /api/sso/users` 新建普通登录账号的请求。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoUserCreateRequest {
  pub username: String,
  pub password: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub display_name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub email: Option<String>,
  #[serde(default = "default_sso_user_enabled")]
  pub enabled: bool,
  #[serde(default)]
  pub allowed_oidc_clients: Vec<String>,
  #[serde(default)]
  pub allowed_routes: Vec<String>,
}

/// `PUT /api/sso/users/{username}` 修改普通登录账号的请求（留空字段保持原值）。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct SsoUserUpdateRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub password: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub display_name: Option<String>,
  /// 传空字符串清空邮箱；不传保持原值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub email: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub allowed_oidc_clients: Option<Vec<String>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub allowed_routes: Option<Vec<String>>,
}

/// `POST /api/sso/users/{username}/totp/begin` 返回的一次性 TOTP 绑定信息。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoUserTotpSetup {
  pub username: String,
  pub secret: String,
  pub uri: String,
  pub qr_svg: String,
}

/// `POST /api/sso/users/{username}/totp/enable` 确认绑定 TOTP 的请求。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoUserTotpConfirmRequest {
  pub code: String,
}

/// `POST /api/sso/users/{username}/revoke` 返回值。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoUserRevokeResult {
  pub username: String,
  pub sessions_revoked: usize,
  pub refresh_tokens_revoked: usize,
}

/// 已注册的通行密钥（Passkey）元数据；只含公开标识与时间，不含私钥或密钥材料。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PasskeyView {
  pub id: String,
  pub name: String,
  pub rp_id: String,
  pub created_at: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_used_at: Option<i64>,
}

/// `POST /api/passkeys/register/begin` 请求体（须先重新验证登录密码，启用 TOTP 时须同时提供验证码）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PasskeyRegisterBeginRequest {
  pub name: String,
  pub password: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub code: String,
}

/// WebAuthn 注册或登录开始接口返回的一次性挑战与浏览器选项。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PasskeyChallengeResponse {
  pub challenge_id: String,
  pub options: serde_json::Value,
}

/// `PUT /api/passkeys/{id}` 重命名通行密钥的请求体。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PasskeyRenameRequest {
  pub name: String,
}

/// `POST /api/passkeys/{id}/delete` 删除通行密钥的请求体（须先重新验证登录密码，启用 TOTP 时须同时提供验证码）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PasskeyDeleteRequest {
  pub password: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub code: String,
}

/// 删除通行密钥的返回值。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PasskeyDeleteResult {
  pub id: String,
  pub name: String,
}

/// 门禁访问凭证；列表不包含明文或哈希。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GateKeyView {
  pub name: String,
  pub hosts: Vec<String>,
  pub created_at: i64,
  pub last_used_at: Option<i64>,
  /// 过期时间（毫秒时间戳），为空表示永不过期。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<i64>,
  /// 允许访问的路径规则（如 `/api/*` 或 `/metrics`），空表示不限路径。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<String>,
  /// 允许的来源 IP/CIDR，空表示不限来源。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allowed_from: Vec<String>,
  /// 最大使用次数，为空表示不限次数；用完最后一次后立即自动销毁。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
  /// 已使用次数。
  #[serde(default)]
  pub used_count: u32,
  /// 是否已超过有效期。
  #[serde(default)]
  pub expired: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GateKeyRequest {
  pub hosts: Vec<String>,
  /// 过期时间（毫秒时间戳），为空表示永不过期。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<i64>,
  /// 允许访问的路径规则（如 `/api/*` 或 `/metrics`），空表示不限路径。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<String>,
  /// 允许的来源 IP/CIDR，空表示不限来源。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allowed_from: Vec<String>,
  /// 最大使用次数（1～1000000），为空表示不限次数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
}

/// 门禁一次性/限次临时通行证视图；不包含明文通行码。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GatePassView {
  pub id: String,
  pub host: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
  pub max_uses: u32,
  pub used_count: u32,
  /// 核销后签发的临时会话时长（秒）。
  pub session_ttl_secs: u64,
  pub created_at: i64,
  pub expires_at: i64,
  pub last_used_at: Option<i64>,
  pub expired: bool,
  pub exhausted: bool,
  /// 当前仍有效的临时会话数量。
  pub active_sessions: u32,
}

/// 创建门禁临时通行证的请求。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GatePassCreateRequest {
  pub host: String,
  /// 通行链接的有效期（秒），默认 7200（2 小时），范围 60～604800。
  pub ttl_secs: u64,
  /// 最多可核销次数，默认 1，范围 1～1000。
  pub max_uses: u32,
  /// 核销后临时登录态持续时长（秒），默认等于 `ttl_secs`（范围 300～604800）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub session_ttl_secs: Option<u64>,
  /// 备注说明，最多 200 个字符。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
}

/// 创建临时通行证的响应，包含只显示一次的通行链接。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GatePassCreated {
  pub pass: GatePassView,
  pub url: String,
}

/// 临时分享的访问保护方式。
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
pub enum ShareProtection {
  Public,
  Gate,
  Auth,
  Pin,
}

/// 临时分享列表项。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ShareView {
  pub hostname: String,
  pub url: String,
  pub service: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  pub expires_at: i64,
  pub expired: bool,
  pub keep: bool,
  pub protection: ShareProtection,
  pub has_pin: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_uses: Option<u32>,
  pub used_count: u32,
  pub exhausted: bool,
}

/// 证书申请状态，从网关最近的日志里读出来。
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
pub enum CertState {
  /// 已签好。
  Ok,
  /// 正在申请。
  Obtaining,
  /// 申请失败，网关会自动重试。
  Failed,
  /// 日志里没有这个域名的申请记录（日志被轮转掉了，或者入口还没加载这个域名）。
  Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CertStatus {
  pub hostname: String,
  pub gateway: String,
  pub state: CertState,
  /// 这一轮开始申请的时间（毫秒）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub since: Option<i64>,
  /// 最近一次失败的原因，说人话。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
  /// 最近一次失败的原始报错（截断）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  /// 失败的时间（毫秒）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failed_at: Option<i64>,
  /// 网关下次自动重试的时间（毫秒）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub next_retry_at: Option<i64>,
  /// 这一轮已经失败了几次。
  #[serde(default)]
  pub attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoTestResult {
  pub ok: bool,
  pub steps: Vec<SsoStepResult>,
  pub check: Option<SsoStepResult>,
  pub would_write: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub script_log: Option<String>,
}

/// `POST /api/routes/{hostname}/sso/test` 可选请求体。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct SsoTestRequest {
  /// 本地草稿代登录配置；传入时仅试跑草稿，不修改线上配置也不覆盖最近登录状态。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub login: Option<crate::spec::LoginSpec>,
}

/// `POST /api/routes/{hostname}/sso/refresh` 返回值。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoRefreshResult {
  pub hostname: String,
  pub refreshed_at: i64,
  pub public: bool,
  pub login_url: String,
}

/// `POST /api/sso/test-all` 单条域名测试结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoTestAllItem {
  pub hostname: String,
  pub ok: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub skipped: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub skip_reason: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub result: Option<SsoTestResult>,
}

/// `POST /api/sso/test-all` 汇总结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoTestAllResult {
  pub total: usize,
  pub ok: usize,
  pub failed: usize,
  pub skipped: usize,
  pub results: Vec<SsoTestAllItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AppAccountView {
  pub name: String,
  pub username: String,
  pub note: String,
  pub updated_at: DateTime<Utc>,
  pub domains: Vec<AppAccountDomain>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AppAccountDomain {
  pub hostname: String,
  pub is_default: bool,
  pub exists: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoStepResult {
  pub number: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  pub method: String,
  pub path: String,
  pub status: Option<u16>,
  pub ms: u64,
  pub extracted: std::collections::BTreeMap<String, usize>,
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SsoLoginState {
  pub at: i64,
  pub ok: bool,
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreKeyView {
  pub public_key: String,
  pub fingerprint: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_expires_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub pending_agents: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyRotation {
  pub server: String,
  pub key_fingerprint: String,
  pub rotated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConfigItemView {
  pub key: String,
  pub value: serde_json::Value,
  pub default_value: serde_json::Value,
  pub customized: bool,
  pub value_type: String,
  pub readonly: bool,
  pub description: String,
}

#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SecretImportMode {
  #[default]
  FailOnConflict,
  OnlyMissing,
  Overwrite,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct SecretImportResponse {
  pub created: Vec<String>,
  pub updated: Vec<String>,
  pub skipped: Vec<String>,
  pub needs_plan: bool,
  pub affected_services: Vec<String>,
  pub affected_gateways: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub affected_edge_apps: Vec<String>,
  pub suggest: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RefHit {
  pub kind: String,
  pub name: String,
  pub field: String,
  pub relation: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RefReport {
  pub kind: String,
  pub name: String,
  pub exists: bool,
  pub count: usize,
  pub refs: Vec<RefHit>,
  #[serde(default)]
  pub complete: bool,
  #[serde(default)]
  pub removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TreeView {
  pub routes: Vec<TreeRouteNode>,
  pub orphan_services: Vec<TreeServiceNode>,
  pub servers: Vec<TreeServerNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TreeRouteNode {
  pub hostname: String,
  pub https: bool,
  pub gate: bool,
  pub basic_auth: bool,
  pub gateway: Option<TreeGatewayNode>,
  pub backup_gateway: Option<TreeGatewayNode>,
  pub backup_active: bool,
  pub link: Option<String>,
  pub service: Option<TreeServiceNode>,
  pub port: Option<String>,
  pub path_services: Vec<TreeServiceNode>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TreeGatewayNode {
  pub name: String,
  pub server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TreeServiceNode {
  pub name: String,
  pub server: Option<String>,
  pub ports: BTreeMap<String, String>,
  pub dependencies: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub dependency_details: Vec<TreeDependency>,
  pub backup_to: Option<String>,
  pub stopped: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TreeDependency {
  pub service: String,
  pub server: Option<String>,
  pub kind: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TreeServerNode {
  pub name: String,
  pub services: Vec<TreeServiceNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SearchResponse {
  pub total: usize,
  pub hits: Vec<SearchHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SearchHit {
  pub kind: String,
  pub name: String,
  pub field: String,
  pub match_text: String,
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
pub enum LintSeverity {
  Info,
  Warning,
  Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LintFinding {
  pub id: String,
  pub category: String,
  pub severity: LintSeverity,
  pub subject: String,
  pub message: String,
  pub suggest: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct LintSummary {
  pub error: usize,
  pub warning: usize,
  pub info: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LintReport {
  pub ok: bool,
  pub summary: LintSummary,
  pub findings: Vec<LintFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct TaskArtifactsView {
  pub task: String,
  pub run_id: Option<i64>,
  pub started_at: Option<DateTime<Utc>>,
  pub status: Option<TaskStatus>,
  pub total_bytes: u64,
  pub artifacts: Vec<crate::agent::TaskArtifact>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataCleanupPolicy {
  /// 是否启用到期自动清理（默认 false，拍板 1 选 A）。
  #[serde(default)]
  pub auto_expire: bool,
  /// 迁移/恢复/换备份机留底默认保留天数（1..=365，默认 7）。
  #[serde(default = "default_cleanup_keep_days")]
  pub keep_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataCleanupItem {
  /// 稳定短 ID（如 `cln_a1b2c3d4e5f6`，由 `kind + server + target` 算 SHA-256 前 12 位），供 `--id` 精准删除。
  pub id: String,
  pub kind: crate::agent::CleanupKind,
  /// 中文来源描述（如 `"迁移旧机目录"`、`"恢复前留底"`、`"换备份机旧仓库"`、`"孤儿服务数据"`、`"Caddy 残留"` 等）。
  pub source: String,
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub is_core: bool,
  pub target: String,
  pub display: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub size_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub size_estimated: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub created_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default)]
  pub expired: bool,
  /// 绑定服务实例 ID（主要来自 `cleanups` 表）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub instance_id: Option<String>,
  /// 是否被在用容器、共享卷或实例变化阻拦，阻拦时禁止删除。
  #[serde(default)]
  pub blocked: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub blocked_reason: Option<String>,
  /// 无 compose project 标签的悬空卷，默认批量不纳入。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub unlabeled: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server_status: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CleanupSkippedServer {
  pub server: String,
  pub reason: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataCleanupView {
  pub policy: DataCleanupPolicy,
  pub total_items: usize,
  pub expired_items: usize,
  pub blocked_items: usize,
  pub total_bytes: u64,
  pub expired_bytes: u64,
  /// 各在线服务器 `AgentReport.docker_disk` 汇总的可回收通用镜像/构建缓存字节（仅提示用，归 `wharf server prune`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prune_reclaimable_bytes: Option<u64>,
  pub items: Vec<DataCleanupItem>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub skipped_servers: Vec<CleanupSkippedServer>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataCleanupActionResult {
  pub id: String,
  pub kind: crate::agent::CleanupKind,
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  pub display: String,
  /// `"deleted"` | `"skipped"` | `"blocked"` | `"failed"`
  pub status: String,
  #[serde(default)]
  pub freed_bytes: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataCleanupResult {
  pub deleted: usize,
  pub skipped: usize,
  pub blocked: usize,
  pub failed: usize,
  pub freed_bytes: u64,
  pub results: Vec<DataCleanupActionResult>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}
fn default_cleanup_keep_days() -> u32 {
  7
}

impl Default for DataCleanupPolicy {
  fn default() -> Self {
    Self {
      auto_expire: false,
      keep_days: default_cleanup_keep_days(),
    }
  }
}
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct DataCleanupExecRequest {
  /// 显式按 ID 删除（与 expired_only / all 互斥）。
  #[serde(default)]
  pub ids: Vec<String>,
  /// 仅清理已到期项（expires_at <= now；不含无到期时间的孤儿项与 unlabeled 卷）。
  #[serde(default)]
  pub expired_only: bool,
  /// 清理筛选范围内的全部未阻塞项（仍默认跳过 unlabeled 卷，除非 include_unlabeled = true）。
  #[serde(default)]
  pub all: bool,
  #[serde(default)]
  pub server: Option<String>,
  #[serde(default)]
  pub service: Option<String>,
  #[serde(default)]
  pub kind: Option<crate::agent::CleanupKind>,
  #[serde(default)]
  pub include_unlabeled: bool,
  /// 确认串：单选为 `data-cleanup/<id>`；批量为 `data-cleanup/batch-<8位hex>`。
  #[serde(default)]
  pub confirm: Option<String>,
}

#[derive(
  Default, Debug, Clone, Serialize, Deserialize, JsonSchema,
)]
#[serde(default)]
pub struct CoreMovePreflight {
  #[serde(skip_serializing_if = "Option::is_none")]
  pub source_image: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub source_image_digest: Option<String>,
  pub containerized: bool,
  pub docker_sock_ok: bool,
  pub host_network: bool,
  pub mem_total: u64,
  pub mem_available: u64,
  pub swap_total: u64,
  pub swap_free: u64,
  pub disk_avail: u64,
  pub existing_container: bool,
  pub existing_data_nonempty: bool,
  pub host_data_visible: bool,
  pub port_in_use: bool,
}

// 从网关第一次切流开始：切流余量 210 秒，提交上限约 273 秒。
pub const CORE_MOVE_WATCHDOG_SECS: u64 = 540;
pub const CORE_MOVE_WATCHDOG_MIN_SECS: u64 = 510;
// 旧机额外留 30 秒，agent 看门狗最大支持 600 秒。
pub const CORE_MOVE_WATCHDOG_MAX_SECS: u64 = 570;

#[derive(
  Default, Debug, Clone, Serialize, Deserialize, JsonSchema,
)]
#[serde(default)]
pub struct CoreMovePlan {
  pub from: String,
  pub to: String,
  pub listen: String,
  pub core_url: String,
  pub image: String,
  pub core_routes: Vec<String>,
  pub transfer: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub transfer_timeout_secs: Option<u64>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub bwlimit_kbps: Option<u32>,
  pub memory_bytes: u64,
  pub memory_swap_bytes: u64,
  pub needed_disk_bytes: u64,
  pub preflight: CoreMovePreflight,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub backup_to: Option<String>,
  pub warnings: Vec<String>,
  pub archive_existing: bool,
}

#[derive(
  Default, Debug, Clone, Serialize, Deserialize, JsonSchema,
)]
#[serde(default)]
pub struct CoreMoveStatus {
  pub move_id: String,
  pub from: String,
  pub to: String,
  pub phase: String,
  pub started_at: i64,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub transfer_progress: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreProcessStats {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cpu_secs: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rss_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub open_fds: Option<u64>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreStorageStats {
  pub db_bytes: u64,
  pub wal_bytes: u64,
  pub shm_bytes: u64,
  pub uploads_bytes: u64,
  pub snapshots_bytes: u64,
  pub snapshots_count: usize,
  pub page_size: u64,
  pub page_count: u64,
  pub freelist_count: u64,
  pub auto_vacuum: String,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreConnectionsStats {
  pub agents_online: usize,
  pub agents_total: usize,
  #[serde(default)]
  pub online_servers: Vec<String>,
  pub active_runs: usize,
  #[serde(default)]
  pub active_locks: Vec<String>,
  #[serde(default)]
  pub active_writes: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct DbMaintStatus {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_vacuum_at: Option<i64>,
  #[serde(default)]
  pub last_vacuum_freed_pages: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_vacuum_error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_quick_check_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_quick_check_ok: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_quick_check_detail: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct DeadmanStatus {
  pub configured: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_host: Option<String>,
  pub interval_mins: u16,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_ping_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_ok: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_status: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreLoopStatus {
  pub name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_run_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_ok_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_error_at: Option<i64>,
  pub run_count: u64,
  pub error_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreStatusView {
  pub version: String,
  pub pid: u32,
  pub started_at: DateTime<Utc>,
  pub uptime_secs: u64,
  pub safe_mode: bool,
  pub core_move_frozen: bool,
  pub process: CoreProcessStats,
  pub storage: CoreStorageStats,
  pub connections: CoreConnectionsStats,
  pub db_maint: DbMaintStatus,
  pub deadman: DeadmanStatus,
  #[serde(default)]
  pub loops: Vec<CoreLoopStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleItemView {
  pub at: DateTime<Utc>,
  pub server: String,
  pub kind: String,
  pub name: String,
  pub label: String,
  pub heavy: bool,
  #[serde(default)]
  pub conflict: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleConflictView {
  pub server: String,
  pub window_start: DateTime<Utc>,
  pub window_end: DateTime<Utc>,
  #[serde(default)]
  pub items: Vec<String>,
  pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleView {
  pub generated_at: DateTime<Utc>,
  pub window_start: DateTime<Utc>,
  pub window_end: DateTime<Utc>,
  pub hours: u32,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  #[serde(default)]
  pub items: Vec<ScheduleItemView>,
  #[serde(default)]
  pub conflicts: Vec<ScheduleConflictView>,
}
/// Git 推送自动重建 Webhook 状态视图。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DeployHookView {
  pub service: String,
  pub configured: bool,
  pub enabled: bool,
  /// 脱敏触发地址预览，例如 `/deploy-hook/wdh_a1b2…`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url_preview: Option<String>,
  /// 完整触发地址，仅在首次启用或轮换口令时一次性返回。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub url: Option<String>,
  /// 绑定的签名校验密钥名（Wharf 密钥库）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret: Option<String>,
  /// 服务当前配置的 Git 分支/标签引用。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub branch: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub created_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_triggered_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_commit: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_run_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_status: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

/// 开启、暂停、轮换或更新 Git 推送自动重建 Webhook。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct DeployHookRequest {
  #[serde(default)]
  pub enabled: Option<bool>,
  #[serde(default)]
  pub rotate: bool,
  /// 签名密钥名；空字符串表示取消签名校验，`None` 表示保持原值。
  #[serde(default)]
  pub secret: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DnsRecordView {
  pub id: String,
  pub spec: crate::spec::ManagedDnsSpec,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub resolved_content: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub resolve_error: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub account: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub zone: Option<String>,
  pub version: u64,
}
/// 私有镜像仓库凭据视图（不返回明文密码）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RegistryCredView {
  pub host: String,
  pub username: String,
  pub secret: String,
  pub secret_exists: bool,
  pub created_at: DateTime<Utc>,
  pub updated_at: DateTime<Utc>,
}

/// 创建或更新私有镜像仓库凭据。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistryCredRequest {
  pub username: String,
  pub secret: String,
}
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct DiskRow {
  pub name: String,
  pub shared: bool,
  pub data: u64,
  pub logs: u64,
  pub vols: u64,
  #[serde(default)]
  pub writable: u64,
  pub total: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub day: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub week: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub writable_day: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub writable_hint: Option<String>,
  pub at: i64,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct DiskView {
  #[serde(default)]
  pub rows: Vec<DiskRow>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub measured_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub ghost_files: Vec<crate::agent::DeletedFileEntry>,
  #[serde(default)]
  pub ghost_bytes: u64,
}

/// 手动封禁来源 IP 的生效范围。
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
pub enum IpBanScopeKind {
  Global,
  Gateway,
  Route,
}

/// 一条来源 IP/CIDR 封禁记录。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IpBanView {
  pub id: String,
  pub cidr: String,
  pub scope_kind: IpBanScopeKind,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub scope_target: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub reason: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub actor: String,
  pub created_at: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<i64>,
  pub expired: bool,
  #[serde(default)]
  pub disabled: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disabled_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_secs: Option<u64>,
}

/// 重新启用已停用或已过期的来源 IP 封禁记录。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct IpBanEnableRequest {
  /// 允许重新封禁包含当前调用方 IP 的网段（默认拦截防自锁）。
  #[serde(default)]
  pub force: bool,
}

/// 创建来源 IP/CIDR 封禁请求。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IpBanRequest {
  pub cidr: String,
  #[serde(default = "default_ban_scope")]
  pub scope_kind: IpBanScopeKind,
  #[serde(default)]
  pub scope_target: String,
  /// 临时封禁时长（秒）；为空表示永久封禁（直到手动解除）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_secs: Option<u64>,
  #[serde(default)]
  pub reason: String,
  /// 允许封禁包含当前调用方 IP 的网段（默认拦截防自锁）。
  #[serde(default)]
  pub force: bool,
}

fn default_ban_scope() -> IpBanScopeKind {
  IpBanScopeKind::Global
}

/// 自动封禁规则的运行模式。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Default,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AutoBanMode {
  #[default]
  Off,
  /// 仅观察并记录建议，不下发封禁。
  Suggest,
  /// 自动下发限时封禁并热重载受影响网关。
  Auto,
}

/// 自动封禁作用域策略。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Default,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AutoBanScopePolicy {
  /// 单域名命中封单域名，多域名命中全局封禁。
  #[default]
  Adaptive,
  /// 尽量只封单域名，无法归属单域名时回退全局。
  Route,
  /// 始终全局封禁（全部 Caddy 入口）。
  Global,
}

/// 单条自动封禁规则的参数。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AutoBanRuleConfig {
  #[serde(default)]
  pub mode: AutoBanMode,
  /// 单 IP 在统计窗口内最少命中次数。
  pub min_hits: u32,
  /// 单 IP 异常请求占比下限（0..=100；401/403 规则使用）。
  #[serde(default)]
  pub min_error_pct: u8,
  /// 统计时间窗口（分钟）。
  pub window_mins: u32,
  /// 首次封禁时长（秒）。
  pub ban_ttl_secs: u64,
  /// 24 小时内重复触发升级后的封禁时长（秒）。
  pub repeat_ttl_secs: u64,
  #[serde(default)]
  pub scope: AutoBanScopePolicy,
}

fn default_auto_ban_max() -> u32 {
  200
}

fn default_http_401_403_rule() -> AutoBanRuleConfig {
  AutoBanRuleConfig {
    mode: AutoBanMode::Off,
    min_hits: 30,
    min_error_pct: 80,
    window_mins: 5,
    ban_ttl_secs: 3600,
    repeat_ttl_secs: 86_400,
    scope: AutoBanScopePolicy::Adaptive,
  }
}

fn default_scanner_rule() -> AutoBanRuleConfig {
  AutoBanRuleConfig {
    mode: AutoBanMode::Off,
    min_hits: 20,
    min_error_pct: 0,
    window_mins: 5,
    ban_ttl_secs: 86_400,
    repeat_ttl_secs: 7 * 86_400,
    scope: AutoBanScopePolicy::Adaptive,
  }
}

fn default_login_lockout_rule() -> AutoBanRuleConfig {
  AutoBanRuleConfig {
    mode: AutoBanMode::Off,
    min_hits: 2,
    min_error_pct: 0,
    window_mins: 60,
    ban_ttl_secs: 86_400,
    repeat_ttl_secs: 7 * 86_400,
    scope: AutoBanScopePolicy::Adaptive,
  }
}

/// 自动封禁整体配置。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AutoBanConfig {
  #[serde(default = "default_http_401_403_rule")]
  pub http_401_403: AutoBanRuleConfig,
  #[serde(default = "default_scanner_rule")]
  pub scanner: AutoBanRuleConfig,
  #[serde(default = "default_login_lockout_rule")]
  pub login_lockout: AutoBanRuleConfig,
  /// 手动配置的“永不自动封禁”白名单（支持 IP、CIDR 或 `@server:<服务器>`）。
  #[serde(default)]
  pub whitelist: Vec<String>,
  /// 生效中的自动封禁条数上限（默认 200）。
  #[serde(default = "default_auto_ban_max")]
  pub max_active_bans: u32,
}

impl Default for AutoBanConfig {
  fn default() -> Self {
    Self {
      http_401_403: default_http_401_403_rule(),
      scanner: default_scanner_rule(),
      login_lockout: default_login_lockout_rule(),
      whitelist: Vec::new(),
      max_active_bans: default_auto_ban_max(),
    }
  }
}

/// 一条自动封禁处置或观察建议记录。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AutoBanEventView {
  pub id: i64,
  pub at: i64,
  pub rule_id: String,
  pub ip: String,
  /// `ban` | `suggest` | `skipped_protected` | `skipped_limit`
  pub action: String,
  #[serde(default = "default_ban_scope")]
  pub scope_kind: IpBanScopeKind,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub scope_target: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub hosts: Vec<String>,
  pub hits: usize,
  #[serde(default)]
  pub total: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_secs: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ban_id: Option<String>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub reason: String,
}

/// `GET /api/ip-acl/auto-ban` 返回视图。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AutoBanView {
  pub config: AutoBanConfig,
  pub active_auto_bans: usize,
  #[serde(default)]
  pub protected_sources: Vec<String>,
  #[serde(default)]
  pub recent_events: Vec<AutoBanEventView>,
}

/// 加入自动封禁白名单请求（可选同时解除一条封禁）。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct AutoBanWhitelistRequest {
  pub entry: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub unban_id: Option<String>,
}

/// 临时敲门放行（`wharf allow-me`）目标类型。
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
pub enum AllowLeaseTargetKind {
  Route,
  Layer4,
}

/// 一条临时敲门放行租约记录。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AllowLeaseView {
  pub id: String,
  pub cidr: String,
  pub target_kind: AllowLeaseTargetKind,
  pub target_key: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub actor: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
  pub created_at: i64,
  pub expires_at: i64,
  pub expired: bool,
  #[serde(default)]
  pub disabled: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disabled_at: Option<i64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_secs: Option<u64>,
}

/// 临时敲门放行请求（`route` 与 `forward` 二选一）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AllowMeRequest {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub route: Option<String>,
  /// 四层转发目标，格式 `<网关>:<端口>` 或 `<网关>:udp/<端口>`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub forward: Option<String>,
  /// 放行时长（秒），默认 14400（4 小时），范围 60～604800。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl_secs: Option<u64>,
  /// 显式指定放行 IP/CIDR；为空时自动取当前请求来源 IP。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ip: Option<String>,
  #[serde(default)]
  pub note: String,
}

/// IP 规则同步到在线网关后的回执。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct IpAclSyncResult {
  #[serde(default)]
  pub synced_gateways: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub sync_warnings: Vec<String>,
}

/// 新增封禁结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct IpBanCreateResult {
  pub ban: IpBanView,
  #[serde(default)]
  pub synced_gateways: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub sync_warnings: Vec<String>,
}

/// 新增临时敲门放行结果。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AllowMeResult {
  pub lease: AllowLeaseView,
  #[serde(default)]
  pub synced_gateways: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub sync_warnings: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UptimeOutage {
  pub started_at: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ended_at: Option<i64>,
  pub duration_secs: u64,
  pub rule: String,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub reason: String,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UptimeTargetRow {
  pub kind: String,
  pub target: String,
  pub uptime_pct: f64,
  pub incidents: u64,
  pub downtime_secs: u64,
  pub longest_secs: u64,
  pub ongoing: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub recent: Vec<UptimeOutage>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UptimeView {
  pub range: String,
  pub window_start: i64,
  pub window_end: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tracking_since: Option<i64>,
  pub rows: Vec<UptimeTargetRow>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct NoisyRuleRow {
  pub rule: String,
  pub name: String,
  pub fires: u64,
  pub resolved: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub avg_recovery_secs: Option<u64>,
  pub suppressed: u64,
  pub suppressed_pct: f64,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub subjects: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct UptimeNoisyView {
  pub range: String,
  pub window_start: i64,
  pub window_end: i64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tracking_since: Option<i64>,
  pub rows: Vec<NoisyRuleRow>,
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
pub enum CertSource {
  Acme,
  Wildcard,
  Custom,
  Internal,
  CloudflareEdge,
  Link,
  LinkCa,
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
pub enum CertHealth {
  Ok,
  Expiring,
  Expired,
  Error,
  Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CertBoardItem {
  pub id: String,
  pub name: String,
  pub source: CertSource,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub covered_hosts: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub challenge: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ca: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub issuer: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<DateTime<Utc>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub days_left: Option<i64>,
  pub status: CertHealth,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub detail: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub secret_name: Option<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CertBoardSummary {
  pub total: usize,
  pub ok: usize,
  pub expiring: usize,
  pub expired: usize,
  pub error: usize,
  pub unknown: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CertBoardView {
  pub checked_at: DateTime<Utc>,
  pub summary: CertBoardSummary,
  pub items: Vec<CertBoardItem>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct OriginCertRequest {
  #[serde(default)]
  pub hostnames: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub account: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ca_key_secret: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub validity_days: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cert_secret: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub key_secret: Option<String>,
  #[serde(default)]
  pub bind: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OriginCertResponse {
  pub gateway: String,
  pub account: String,
  pub certificate_id: String,
  pub hostnames: Vec<String>,
  pub validity_days: u32,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<DateTime<Utc>>,
  pub cert_secret: String,
  pub key_secret: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub plan_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub plan: Option<crate::plan::Plan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreRekeyStatusView {
  pub key_fingerprint: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub last_rotated_at: Option<DateTime<Utc>>,
  pub has_previous_key: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_key_fingerprint: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub previous_expires_at: Option<DateTime<Utc>>,
  pub old_key_snapshots: usize,
  pub backup_configured: bool,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreRekeyRequest {
  #[serde(default)]
  pub confirm: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub password: Option<crate::agent::OneTimeSecret>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub skip_snapshot: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keep_prev_hours: Option<u16>,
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
pub struct CoreRekeyCounts {
  pub secrets: usize,
  pub secrets_prev: usize,
  pub app_accounts: usize,
  pub accounts: usize,
  pub settings: usize,
  pub admin_totp: usize,
  pub sso_users_totp: usize,
}

impl CoreRekeyCounts {
  pub fn total(&self) -> usize {
    self.secrets
      + self.secrets_prev
      + self.app_accounts
      + self.accounts
      + self.settings
      + self.admin_totp
      + self.sso_users_totp
  }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreRekeyResult {
  pub old_key_fingerprint: String,
  pub new_key_fingerprint: String,
  pub rotated_at: DateTime<Utc>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub snapshot_id: Option<String>,
  pub reencrypted: CoreRekeyCounts,
  pub total_reencrypted: usize,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub prev_expires_at: Option<DateTime<Utc>>,
  pub backup_configured: bool,
  pub next_steps: Vec<String>,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct CoreRekeyPurgeRequest {
  #[serde(default)]
  pub confirm: String,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub prune_old_snapshots: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct CoreRekeyPurgeResult {
  pub removed_prev_key: bool,
  pub removed_snapshots: Vec<String>,
}
