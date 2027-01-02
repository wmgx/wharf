//! 控制面和 agent 之间的 websocket 协议。握手是 JSON 文本帧，之后是加密的二进制帧。
//!
//! 握手（双向认证 + 交换临时密钥，不依赖 TLS）：
//! 1. agent 连上 `/agent/ws`，控制面发 [CoreMsg::Challenge]；
//! 2. agent 回 [AgentMsg::Hello]：自己的 nonce、临时公钥 `kx`，
//!    以及对 [auth_payload_v2]（含 challenge nonce 和 `kx`）的签名；
//! 3. 控制面验证 agent 公钥，回 [CoreMsg::Welcome]：自己的临时公钥 `kx`，
//!    以及对 agent nonce 和双方临时公钥的签名；
//! 4. agent 用 join 时记下的控制面公钥验证，双方用临时密钥派生会话密钥（[crate::seal]），
//!    之后每条消息都是一个加密的二进制帧，内容仍是 JSON。
//!
//! 旧 agent（协议版本低于 [crate::PROTOCOL]）不发 `kx`，按旧握手认证、明文通信，只接受升级请求。
//!
//! 请求：控制面发 [CoreMsg::Request]，agent 执行中可以发任意条
//! [AgentMsg::Progress]，最后发一条 [AgentMsg::Response]。
//! 控制面可以随时发 [CoreMsg::Cancel]；连接断开时 agent 取消全部请求。

use std::collections::BTreeMap;

pub use crate::resources::{AgentMemory, LocalImage};
use schemars::JsonSchema;

use serde::{Deserialize, Serialize};

use crate::{ApiError, spec::PrivateAddr};

pub use crate::net_probe::{NetProbeJob, NetProbeResult};

mod payloads;
pub use payloads::*;

/// 被签名的内容。`role` 是 `agent` 或 `core`，防止把一方的签名拿去冒充另一方。
pub fn auth_payload(
  role: &str,
  server: &str,
  nonce: &str,
) -> Vec<u8> {
  format!("wharf-auth-v1|{role}|{server}|{nonce}").into_bytes()
}

/// 带临时公钥的签名内容。`keys`：agent 签自己的临时公钥；控制面签 `控制面临时公钥,agent 临时公钥`。
pub fn auth_payload_v2(
  role: &str,
  server: &str,
  nonce: &str,
  keys: &str,
) -> Vec<u8> {
  format!("wharf-auth-v2|{role}|{server}|{nonce}|{keys}").into_bytes()
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoreMsg {
  Challenge {
    nonce: String,
  },
  /// `signature`：控制面对 `auth_payload_v2("core", server, agent_nonce, "<kx>,<agent kx>")` 的签名；
  /// 旧 agent 收到的是对 `auth_payload("core", server, agent_nonce)` 的签名，没有 `kx`。
  Welcome {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    backfill: bool,
    signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alt_signature: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    confirm_key: bool,
    /// 控制面的临时 X25519 公钥，hex。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kx: Option<String>,
  },
  KeyAccepted,
  AgentMemory {
    bytes: u64,
  },
  LogWatches {
    watches: Vec<crate::service_checks::LogWatch>,
  },
  Request {
    id: u64,
    timeout_ms: u64,
    op: AgentOp,
  },
  Cancel {
    id: u64,
  },
  /// 发给进行中的 [AgentOp::Terminal]、[AgentOp::HostTerminal] 或 [AgentOp::Forward]：输入字节或窗口大小变化。
  Input {
    id: u64,
    #[serde(flatten)]
    input: TerminalInput,
  },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TerminalInput {
  /// 输入的字节，base64。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub data: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub size: Option<TerminalSize>,
  /// `Forward` 转发的流控信用额度（补充可发送的块数），旧 agent 自动忽略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub credit: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TerminalSize {
  pub cols: u16,
  pub rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentMsg {
  Hello {
    server: String,
    public_key: String,
    /// 对 `auth_payload_v2("agent", server, challenge_nonce, kx)` 的签名（旧 agent 是 `auth_payload`）。
    signature: String,
    nonce: String,
    /// agent 的临时 X25519 公钥，hex。旧 agent 没有。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kx: Option<String>,
    version: String,
    /// 协议版本，见 [crate::PROTOCOL]。旧 agent 不发这个字段，反序列化成 0。
    #[serde(default)]
    protocol: u32,
    /// 是否支持宿主机终端和命令执行。旧 agent 缺省为不支持。
    #[serde(default)]
    host_shell: bool,
    /// 宿主机登录用户、独立 tmux 服务端和 AI 会话。
    #[serde(default)]
    shell_sessions: bool,
    #[serde(default)]
    runtime_v2: bool,
    #[serde(default)]
    monitor_v2: bool,
    #[serde(default)]
    task_artifacts: bool,
    #[serde(default)]
    backfill: bool,
    /// 是否支持 [AgentOp::Forward]。旧 agent 缺省为不支持。
    #[serde(default)]
    forward: bool,
    #[serde(default)]
    service_checks: bool,
    #[serde(default)]
    container_diagnosis: bool,
    #[serde(default)]
    access_logs: bool,
    #[serde(default)]
    net_probe: bool,
    #[serde(default)]
    container_probe: bool,
    #[serde(default)]
    ssh_logins: bool,
    #[serde(default)]
    gateway_extra_files: bool,
    #[serde(default)]
    core_probe: bool,
    #[serde(default)]
    backup_isolation: bool,
    #[serde(default)]
    safe_delete: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    service_runtime_opts: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    live_limits_update: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    task_resource_limits: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    data_cleanup: bool,
    #[serde(default)]
    exec_v2: bool,
    #[serde(default)]
    shared_volumes: bool,
    #[serde(default)]
    safe_gateway: bool,
    #[serde(default, rename = "gateway_probe_v2")]
    gateway_probe: bool,
    #[serde(default)]
    frpc_reload: bool,
    #[serde(default)]
    safe_adopt: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    deploy_v2: bool,
    #[serde(default)]
    safe_migrate: bool,
    #[serde(default)]
    migrate_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    service_copy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    crash_guard: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    service_repair: bool,
    #[serde(default)]
    data_ops: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    http_stream: bool,
    #[serde(default)]
    safe_backup: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    backup_move: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    core_move_m1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    core_move_v1: bool,
    #[serde(default)]
    backup_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    backup_check: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    task_runtime: bool,
    #[serde(default)]
    build_v2: bool,
    #[serde(default)]
    safe_rollback: bool,
    #[serde(default)]
    key_rotation: bool,
    /// 支持扩展文件操作和日志截止时间。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    files_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    named_networks_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    compose_env_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    safe_host_bind_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    project_files_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    workload_egress_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    egress_proxy_auth: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    extra_logs_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    build_v3: bool,
    /// 支持服务文件普通上传隔离临时名与 `AbortWrite` 清理。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    files_upload_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_files_v2: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_ops_v1: bool,
    /// 支持服务容器终端会话列表与手动结束。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    service_sessions: bool,
    /// 支持私有镜像仓库凭据（`PullPolicy.creds`）与构建后推送（`BuildJob.push_to`）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    registry_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    obs_v1: bool,
    /// 支持按已接管列表查询宿主机程序（放行 /lib/systemd 等）与批量采集。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_units_v2: bool,
    /// 支持独立助手分步 create/start、健康检查与可靠回滚升级。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    safe_upgrade: bool,
    /// 支持升级分步拉取镜像（UpgradePrepare）与按层进度判活的无进展超时。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    upgrade_pull_v2: bool,
    /// 支持边缘应用自定义构建镜像、现代包管理器（pnpm/bun/yarn）与 Worker 仅上传版本。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    edge_v2: bool,
    /// 支持原地 `compose up -d --pull never` 自愈恢复容器（[AgentOp::ProjectRecover]）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    project_recover_v1: bool,
    /// 支持无侵入排障操作（出口代理日志、容器运行态检查、生效环境变量脱敏与临时排障容器）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    troubleshoot_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    exec_guard_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    gateway_certs: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    gateway_snippets: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    gateway_runtime: bool,
    /// 能从本机按分流配置读取 Alpine SecDB。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    alpine_secdb_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    forward_target_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    egress_v2: bool,
    /// 支持计划空跑只读校验（端口监听、磁盘余量、挂载目录、Compose 语法，不拉镜像、不建容器、不写宿主机）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    plan_preflight_v1: bool,
    /// 支持脚本任务 `/data` 持久目录的文件操作（[AgentOp::TaskFiles]）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    task_data_files: bool,
    /// 支持脚本任务换机时同步 `/data` 持久目录（`SyncKind::TaskData`）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    task_data_sync: bool,
    /// 支持脚本任务 `/data` 持久目录的定时备份、浏览与恢复（`ResticTarget::TaskData`）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    task_data_backup: bool,
  },
  KeyReady {
    core_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_primary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_alt: Option<String>,
  },
  Report(Box<AgentReport>),
  Backfill {
    samples: Vec<BufferedSample>,
    #[serde(default)]
    dropped: u32,
  },
  Progress {
    id: u64,
    line: String,
  },
  Response {
    id: u64,
    result: Result<serde_json::Value, ApiError>,
  },
}

/// agent 定期上报的机器信息。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct AgentReport {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub aliyun: Option<crate::cloud::AliyunIdentity>,
  /// 云端身份与公网地址无关，重装同名实例时 ID 会变。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gcp: Option<crate::cloud::GcpIdentity>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gcp_project_number: Option<String>,
  /// 仅用于展示规格和公开参考价，不参与云实例身份匹配。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gcp_machine_type: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup_repos: Option<std::collections::BTreeMap<String, u32>>,
  pub version: String,
  pub hostname: String,
  pub os: String,
  pub arch: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub docker_version: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub compose_version: Option<String>,
  /// 检测到的组网地址（目前只检测 Tailscale / Headscale）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub private_addr: Option<PrivateAddr>,
  /// 其余网卡的 IPv4 地址（不含回环和 docker 网桥），
  /// 没有组网工具时作为内网地址的候选。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub lan_ips: Vec<String>,
  /// 探测到的公网出口 IP。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub public_ip: Option<String>,
  /// 公网 IP 只是路由器的出口地址，不属于这台机器。旧版本 agent 没有。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub behind_nat: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub egress_info: Option<crate::external::EgressInfo>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub docker_quota: Option<crate::external::DockerQuota>,
  /// agent 存放 compose 文件的目录。
  pub data_dir: String,
  /// 构建号，见 [crate::BUILD]。旧版本 agent 没有。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub build: String,
  /// `data_dir` 所在磁盘的容量。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub disk: Option<Disk>,
  /// Docker 镜像和容器所在磁盘的容量，和 `disk` 不是同一块盘时才有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub docker_disk: Option<Disk>,
  /// 最近一次检查 agent 容器内存上限的结果。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub agent_memory: Option<AgentMemory>,
  /// 资源采样，每分钟一次。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub metrics: Option<Box<Metrics>>,
  /// agent 发送上报时的 Unix 毫秒时间，旧版本没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub time_ms: Option<i64>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub log_hits: Vec<crate::service_checks::LogHit>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub host_subnets: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub docker_subnets: Vec<DockerSubnet>,
  /// 本机出口代理运行态摘要（不含口令），旧版本 agent 没有。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub egress_runtime: Option<EgressRuntimeState>,
}

/// agent 当前出口代理的运行态摘要（不含口令），用于检测监听或上游地址漂移。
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
pub struct EgressRuntimeState {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub serve_bind: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub exits: Vec<String>,
  #[serde(default)]
  pub all: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub domains: Vec<String>,
  #[serde(default)]
  pub strict: bool,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DockerSubnet {
  pub name: String,
  pub subnet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ContainerDiagnosis {
  pub name: String,
  pub running: bool,
  pub restarting: bool,
  pub exit_code: i32,
  pub oom_killed: bool,
  pub started_at: String,
  pub restart_count: u64,
  pub network_mode: String,
  /// 本次查询命中的宿主机端口到容器 TCP 端口的映射。
  pub ports: BTreeMap<u16, u16>,
  /// None 表示读取失败或容器未运行。
  pub listeners: Option<Vec<std::net::SocketAddr>>,
  pub user: Option<ContainerUser>,
  pub mounts: Vec<BindMountDiagnosis>,
  pub log_keywords: Vec<ContainerLogKeyword>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ContainerUser {
  pub uid: u32,
  /// 退出容器只配了数字 UID 时，镜像内的主组可能未知。
  pub gid: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BindMountDiagnosis {
  pub source: String,
  /// None 表示未检查。
  pub permissions: Option<DirectoryPermissions>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DirectoryPermissions {
  pub uid: u32,
  pub gid: u32,
  pub mode: u32,
  pub writable: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerLogKeyword {
  PermissionDenied,
  Eacces,
  ReadOnlyFileSystem,
  ExecFormatError,
}

/// 一次资源采样。速率是和上一次采样相比的平均值。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct Metrics {
  /// 整机 CPU 使用率，0 到 100。
  pub cpu: f32,
  pub mem_used: u64,
  pub mem_total: u64,
  /// 本次采样的宿主机逻辑 CPU 数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cpu_cores: Option<u32>,
  /// 字节每秒，不含回环、docker 网桥和组网网卡。
  pub net_rx: u64,
  pub net_tx: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub net_rx_bytes: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub net_tx_bytes: Option<u64>,
  pub disk_used: u64,
  pub disk_total: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub inode_used: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub inode_total: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub agent_cpu: Option<f32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub agent_mem: Option<u64>,
  /// compose project 名到它的容器合计。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub projects: BTreeMap<String, ProjectMetrics>,
  /// 本机 Caddy 网关上一段时间各域名的请求统计。旧 agent 没有。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub hosts: BTreeMap<String, HostTraffic>,
  /// 上次上报以来因内存超限被杀过容器的 compose project 名。
  /// 旧 agent 没有这个字段；新 agent 每次都带，没有就是空列表。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub oom: Option<Vec<String>>,
  /// 结构化 OOM 事件（含子容器名、底座容器与定时任务）。旧 agent 为空。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub oom_events: Vec<OomEvent>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_used: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_total: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_in_ps: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_out_ps: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pgmajfault_ps: Option<f64>,
}

/// 单条容器 OOM 事件。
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
pub struct OomEvent {
  #[serde(default)]
  pub at_ms: i64,
  #[serde(default)]
  pub container: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub task: Option<String>,
}

/// 一个域名在上报间隔内经网关的请求（只算转发到上游的）。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct HostTraffic {
  pub reqs: u64,
  /// 5xx 的个数。
  pub errors: u64,
  /// 这段统计的秒数。
  pub secs: f32,
  pub p50_ms: f32,
  pub p95_ms: f32,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub c2xx: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub c4xx: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub c429: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub c401_403: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bytes_in: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bytes_out: Option<u64>,
}

#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ComponentMetrics {
  pub cpu: f32,
  pub mem: u64,
}

#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ProjectMetrics {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub containers: Option<u32>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub components: BTreeMap<String, ComponentMetrics>,
  /// 占整机 CPU 的百分比，0 到 100。
  pub cpu: f32,
  pub mem: u64,
  pub net_rx: u64,
  pub net_tx: u64,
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
pub struct Disk {
  pub total: u64,
  pub free: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentOp {
  RotateAgentKey(RotateAgentKeyJob),
  TrustCoreKey(TrustCoreKeyJob),
  /// 结果是 Vec<LocalImage>。
  ListImages,
  /// 立刻回一份最新的 [AgentReport]。
  Report,
  /// 结果是 `Vec<ResolvedImage>`。
  ResolveImages(ResolveImages),
  ReadHostGroups {
    groups: Vec<String>,
  },
  InspectLocalImages {
    images: Vec<String>,
  },
  /// 查 git 分支或标签现在指向的 commit（`git ls-remote`，不下载代码），结果是 40 位 commit。
  ResolveCommit(ResolveCommit),
  /// 读取若干 compose project 的现状，结果是 `Vec<ProjectState>`。
  ProjectStatus {
    projects: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    include_links: bool,
  },
  /// 只读诊断指定宿主机端口。端口为空时检查项目中已停止或重启中的容器。
  DiagnoseContainer {
    project: String,
    ports: Vec<u16>,
  },
  /// 创建目录（数据卷）。已存在不报错。
  EnsureDirs {
    dirs: Vec<String>,
  },
  /// 写入 compose、拉镜像、`up -d`。结果是 [ProjectUpResult]。
  ProjectUp(ProjectUp),
  NamedNetworksCheck {
    networks: BTreeMap<String, crate::spec::NetworkAttachment>,
  },
  WorkloadEgressStatus,
  HostBindCheck {
    binds: Vec<crate::spec::VolumeSpec>,
  },
  ComposeEnvCheck {
    project: String,
    compose: String,
    project_env: BTreeMap<String, String>,
  },
  ProjectCheckLimits(ProjectLimitsJob),
  ProjectUpdateLimits(ProjectLimitsJob),
  GatewayProbe(GatewayProbeJob),
  GatewayRuntime {
    project: String,
    caddy: bool,
  },
  LinkApply(LinkApply),
  ProjectMounts {
    projects: Vec<String>,
  },
  /// `down` 并删除 project 目录。数据目录保留；`purge` 时连同 `/srv/<project>` 和 compose 声明的命名卷一起删。
  ProjectDown {
    project: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    purge: bool,
  },
  /// 最近的日志，结果是字符串。`follow` 时持续把新日志作为进度推送，
  /// 直到被取消或超时，结果是空字符串。
  Logs {
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
    tail: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    follow: bool,
    /// 只要这个时间之后的：`30m`、`2h`，或 RFC 3339 时间。旧 agent 不认识，会忽略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<String>,
  },
  PreviousLogs {
    project: String,
    #[serde(default)]
    index: u32,
    #[serde(default)]
    tail: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    list: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<String>,
  },
  /// 校验并应用网关配置，失败自动回滚。结果是 [ProjectUpResult]。
  GatewayApply(GatewayApply),
  /// 结果是 [crate::access_logs::AccessLogsResult]。
  AccessLogs(crate::access_logs::AccessLogsRequest),
  /// 配置不变，强制热重载网关（`caddy reload --force`），让还没签下来的证书立刻重新申请。
  /// 旧 agent 不认识，会忽略，调用方等到超时。
  GatewayReload {
    project: String,
  },
  /// `docker compose restart`：重启容器。
  ProjectRestart {
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
  },
  /// 原地自愈恢复：`docker compose up -d --remove-orphans --pull never`（不拉镜像、不改配置），
  /// 并重启原先处于 `running (unhealthy)` 的容器。结果是 [ProjectUpResult]。
  ProjectRecover {
    project: String,
  },
  ProjectStop {
    project: String,
  },
  /// `docker compose start`：启动已停止的容器。
  ProjectStart {
    project: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    containers: Vec<String>,
  },
  ServiceStopForData {
    project: String,
  },
  CleanupScan(CleanupScanRequest),
  CleanupDelete(CleanupDeleteRequest),
  PruneRestore {
    older_than_days: u32,
  },
  /// 迁移的接收端：在内网地址上临时起一个 rsync 服务，写入 `/srv/<service>/`。
  /// 就绪后推送一条进度 `ready <port>`，之后一直运行，直到请求被取消。
  SyncServe(SyncServe),
  /// 迁移的发送端：把本机 `/srv/<service>/` 推送到另一台机器的 [AgentOp::SyncServe]。
  SyncPush(SyncPush),
  ServiceCopy(ServiceCopy),
  CrashGuard(CrashGuardOp),
  ServiceRepair(ServiceRepairOp),
  DirSpace {
    service: String,
    #[serde(default)]
    measure_data: bool,
    #[serde(
      default,
      skip_serializing_if = "SyncKind::is_service_data"
    )]
    kind: SyncKind,
  },
  /// 删除迁移后留在旧服务器上的 `/srv/<service>/`。这台机器上还部署着这个服务时拒绝。
  RemoveData {
    service: String,
  },
  BindMountUsers(BindMountQuery),
  Restic(ResticJob),
  ProbeCoreHost(CoreHostProbe),
  CoreMoveCheck(CoreMoveCheckJob),
  CoreMovePrepare(CoreMovePrepareJob),
  CoreMoveFetch(CoreMoveFetchJob),
  CoreMoveStage(CoreMoveStageJob),
  SetCoreUrl(SetCoreUrlJob),
  CoreMoveControl(CoreMoveControlJob),
  /// 取代码、`docker build`，结果是 [BuildResult]。镜像已存在且不是 `force` 时跳过。
  Build(Box<BuildJob>),
  /// 取代码，在 node 容器里执行 wrangler 发布 Worker / Pages，结果是 [EdgeBuildResult]。
  EdgeBuild(Box<EdgeBuildJob>),
  /// 列出本机的全部容器（不含 agent 自己），结果是 `Vec<FoundContainer>`。
  Discover,
  /// 宿主机上 systemd 跑的、自己装的程序（只读），结果是 `Vec<HostUnit>`。
  HostUnits,
  /// 带已接管名单的宿主机程序列表（放行已接管的 `/lib/systemd` 服务），结果是 `Vec<HostUnit>`。
  HostUnitsWith {
    #[serde(default)]
    watched: Vec<String>,
  },
  /// 结果是 [ExposureReport]。
  Exposure,
  /// 宿主机程序最近的日志（journalctl -u），结果是字符串。
  HostUnitLogs {
    unit: String,
    lines: u32,
  },
  /// Wharf 自己的容器（agent、控制面）最近的日志，标准输出和标准错误按时间合在一起，结果是字符串。
  /// 这台机器上没有这个容器时报 NotFound。旧 agent 不认识。
  ContainerLogs {
    container: String,
    tail: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<String>,
  },
  /// 测各服务的占用：`/srv/<服务>`、容器日志、挂载的命名卷。要遍历文件，结果是 `Vec<ServiceDisk>`。
  DiskUsage {
    services: Vec<String>,
  },
  /// 删除没纳管的容器（`docker rm -f`）；`volumes` 时连同它们的具名数据卷一起删，别的容器还在用的不删。
  RemoveContainers {
    containers: Vec<String>,
    #[serde(default)]
    volumes: bool,
  },
  /// 读取要导入的 compose 项目或容器的配置，结果是 [ImportRaw]。
  ImportRead(ImportTarget),
  /// 恢复 [ProjectUp::retire] 停掉的容器。
  Unretire {
    items: Vec<Retired>,
  },
  /// 从本机去连别的服务器的探测端口，结果是 `Vec<bool>`（和 `targets` 一一对应）。
  Probe {
    targets: Vec<ProbeTarget>,
  },
  /// 从本机发一次 HTTP GET（自定义监控），结果是 [HttpCheckResult]。
  HttpCheck(HttpCheck),
  PortChecks {
    checks: Vec<crate::service_checks::PortCheck>,
  },
  /// 代登录请求，不记录请求和应答内容。
  HttpFetch(HttpFetch),
  /// 本机应用的流式请求，会话只在当前连接有效。
  HttpStream(HttpStreamOp),
  AlpineSecDb {
    release: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proxy: Option<String>,
  },
  NetProbe(NetProbeJob),
  /// 链路质量：对每个目标连 `count` 次，结果是 `Vec<LinkSample>`（和 `targets` 一一对应）。
  Quality {
    targets: Vec<ProbeTarget>,
    count: u8,
  },
  /// 升级 agent 自己（或 `container` 指定的同机容器，例如控制面）：
  /// 拉新镜像，起一个接班容器换掉当前容器，结果是 [UpgradeResult]。
  /// 回复之后连接会断开，新 agent 重新连上才算完成。
  Upgrade(UpgradeJob),
  /// 只拉镜像并比较容器的镜像 ID。结果是 [UpgradePreparation]。
  UpgradePrepare(UpgradeJob),
  /// 删除没有容器在用的镜像和构建缓存，结果是字符串（释放了多少）。
  Prune,
  /// 在 project 的容器里开一个 shell。输出作为进度推送（base64），
  /// 输入经 [CoreMsg::Input] 送进来；shell 退出时结束，结果是退出码。
  Terminal(TerminalJob),
  /// 在宿主机命名空间里开一个登录 shell。输入输出与 [AgentOp::Terminal] 相同。
  HostTerminal {
    size: TerminalSize,
    login: HostLogin,
  },
  /// 转发一条 TCP 连接：连上目标后，收到的字节作为进度（base64）推回，
  /// 经 [CoreMsg::Input] 送进来的字节写给目标。任一方关闭就结束，结果是转发的字节数。
  Forward(ForwardJob),
  /// 宿主机上的 tmux 会话列表，结果是 `Vec<HostSession>`。没装 tmux 时是空列表。
  HostSessions,
  /// 结束宿主机上的一个 tmux 会话，里面跑着的程序会一起结束。
  HostSessionKill {
    session: String,
  },
  /// 给宿主机上的 tmux 会话改名。
  HostSessionRename {
    session: String,
    to: String,
  },
  /// 指定服务当前活跃的容器终端会话列表，结果是 `Vec<ServiceSession>`。
  ServiceSessions {
    project: String,
  },
  /// 结束指定服务的容器终端会话（`container` 为空时结束全部），结果是结束数量 `usize`。
  ServiceSessionKill {
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
  },
  /// 在宿主机命名空间里执行一次命令。结果是 [HostExecOutcome]。
  HostExec(HostExecJob),
  /// 在宿主机的持续会话中操作。
  ShellSession(crate::session::Action),
  ServiceExec(ServiceExecJob),
  /// 定时任务：在服务容器里执行命令，或跑一次性容器。结果是 [TaskRunResult]。
  TaskRun(TaskRunJob),
  /// 构建或清理独立任务环境。
  TaskRuntime(crate::task_runtime::Job),
  TaskArtifactRead {
    task: String,
    run_id: i64,
    path: String,
    offset: u64,
    len: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expect: Option<FileVersion>,
  },
  TaskArtifactPrune {
    task: String,
    #[serde(default)]
    keep_run_ids: Vec<i64>,
  },
  /// 脚本任务 `/data` 持久目录的文件操作。
  TaskFiles {
    task: String,
    file_op: TaskFilesOp,
  },
  /// 入口服务器上仍在使用的代登录目录和运行容器。
  SsoCleanup {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    runners: Vec<String>,
  },
  /// 设置这台机器的出口：提供出口、本地分流，两部分都可以没有。
  /// 配置存在 agent 数据目录，重启后自动恢复。
  Egress(EgressConfig),
  /// 读宿主机的系统版本、待装更新、docker 和日志占用，结果是 [HostInfo]。只读。
  HostInfo,
  /// 近 30 天 sshd 成功登录，结果是采样时间和登录记录。
  SshLogins,
  /// 上一次升级接班容器的最后几十行日志，升级失败时控制面拿来显示原因。结果是字符串。
  UpgradeLog,
  /// 服务数据目录 `/srv/<service>/` 里的文件：列目录、分块读、分块写。
  Files(FilesOp),
  AdoptDataInspect(crate::adopt_data::AdoptDataJob),
  AdoptDataCopy(crate::adopt_data::AdoptDataJob),
  DataManifest {
    service: String,
    request: crate::data_sync::ManifestRequest,
  },
  DataSqliteSnap {
    service: String,
    path: String,
  },
  DataSqliteRead {
    snap_id: String,
    offset: u64,
  },
  DataSqliteClose {
    snap_id: String,
  },
  /// 列宿主机上的一个目录（只读挂载宿主机根目录），结果是 `Vec<String>`，目录名以 `/` 结尾。
  HostListDir {
    path: String,
  },
  /// 把宿主机上的目录按 `.gitignore` 打成代码包，用一次性口令上传到控制面，
  /// 结果是 [PackedUpload]。
  HostPack(HostPackJob),
  /// 启停或重启受允许的非关键宿主机 systemd 服务，结果是 [crate::host_ops::HostUnitActionResult]。
  HostUnitAction {
    unit: String,
    action: crate::host_ops::HostUnitAction,
  },
  /// 精细化清理镜像与构建缓存（支持 dry-run、keep-days、only）。
  PruneV2(crate::host_ops::PruneJob),
  /// 精准删除未在用的单个本地镜像，结果是 [crate::host_ops::ImageRemoveResult]。
  RemoveImage {
    target: String,
  },
  /// 采集本机全量监听端口（含回环与私网），结果是 `Vec<Listen>`。
  HostPorts,
  /// 采集服务运行中容器的前 N 个进程快照（只读 `docker top`，已脱敏），结果是 [ServiceTopResult]。
  ServiceTop {
    project: String,
    #[serde(default)]
    limit: u32,
  },
  /// 扫描宿主机与容器进程仍持有的已删除大文件句柄（`/proc/*/fd`），结果是 `Vec<DeletedFileEntry>`。
  DiskGhostFiles {
    #[serde(default)]
    min_bytes: u64,
    #[serde(default)]
    limit: u32,
  },
  /// 查询出口分流代理内存环形日志（最近 200 条）与按目标域名汇总，结果是 [EgressLogResult]。
  EgressLog {
    #[serde(default)]
    limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    filter: Option<String>,
    #[serde(default)]
    top: bool,
  },
  /// 采集服务容器脱敏运行态诊断卡（绝不返回环境变量明文），结果是 [ServiceInspectResult]。
  ServiceInspect {
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
  },
  /// 采集服务容器当前生效环境变量的脱敏视图（敏感值仅返 SHA-256 前 8 位指纹），结果是 [ServiceEnvLiveResult]。
  ServiceEnvLive {
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
  },
  /// 启动共享目标容器网络命名空间的只读临时排障容器，结果是 [ServiceDebugResult]。
  ServiceDebug(ServiceDebugJob),
  /// 计划空跑只读校验（端口监听、磁盘余量、挂载目录、Compose 语法），不拉镜像、不建容器、不写宿主机。结果是 [PlanPreflightResult]。
  PlanPreflight(PlanPreflightJob),
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct HostPackJob {
  /// 宿主机上的绝对路径。
  pub path: String,
  /// 上传口令，只能用一次。
  pub token: String,
  /// 控制面是否支持 `HEAD /agent/uploads/{sha256}` 去重探测。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub check_exists: bool,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PackedUpload {
  pub sha256: String,
  pub size: u64,
  pub files: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostInspect {
  Stat,
  List,
  Hash,
}

#[derive(
  Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
  File,
  Dir,
  Link,
  Special,
}

pub const HOST_DIR_LIMIT: usize = 20_000;

#[derive(Debug, Serialize, Deserialize)]
pub struct HostEntry {
  pub name: String,
  pub kind: HostKind,
  pub size: u64,
  pub exec: u32,
  #[serde(default)]
  pub hardlink: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sha256: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub link: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostWriteOptions {
  #[serde(default)]
  pub exec: Option<u32>,
  #[serde(default)]
  pub edit_sha256: Option<String>,
}

/// Host 操作使用宿主机绝对路径，其余相对于 `/srv/<service>/`。都不跟随符号链接。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FilesOp {
  HostInspect {
    path: String,
    inspect: HostInspect,
  },
  HostMkdir {
    path: String,
  },
  HostRead {
    path: String,
    offset: u64,
    len: u32,
    expect: Option<FileVersion>,
  },
  HostWrite {
    path: String,
    offset: u64,
    data: String,
    last: bool,
    upload: String,
    #[serde(default)]
    options: HostWriteOptions,
  },
  HostAbort {
    path: String,
    upload: String,
  },
  /// 结果是 `Vec<FileEntry>`。
  List {
    service: String,
    path: String,
  },
  DataMkdir {
    service: String,
    path: String,
  },
  Remove {
    service: String,
    path: String,
  },
  AbortWrite {
    service: String,
    path: String,
    upload: String,
  },
  DataWrite {
    service: String,
    path: String,
    upload: String,
    offset: u64,
    data: String,
    last: bool,
    mode: u32,
  },
  /// 结果是 [FileChunk]。
  Read {
    service: String,
    path: String,
    offset: u64,
    len: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expect: Option<FileVersion>,
  },
  /// 写进临时文件，`last` 时换成正式文件（保留原文件或所在目录的属主）。
  /// `offset` 为 0 时从头写。结果为空。
  Write {
    service: String,
    path: String,
    offset: u64,
    /// base64。
    data: String,
    last: bool,
    /// 新版 agent 使用独立临时名 `.wharf-data-{upload}.wharf-upload`，取消时可 `AbortWrite` 清理。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upload: Option<String>,
  },
  Tail {
    service: String,
    path: String,
    #[serde(default = "default_file_lines")]
    lines: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u32>,
  },
  ExtraLog {
    service: String,
    path: String,
    lines: u32,
  },
  Grep {
    service: String,
    #[serde(default)]
    path: String,
    pattern: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    regex: bool,
    #[serde(default = "default_file_lines")]
    limit: u32,
  },
  Rm {
    service: String,
    path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    recursive: bool,
  },
  Mv {
    service: String,
    from: String,
    to: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    force: bool,
  },
  Mkdir {
    service: String,
    path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    parents: bool,
  },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TaskFilesOp {
  /// 结果是 `Vec<FileEntry>`；`/data` 尚未创建时返回空列表。
  List {
    path: String,
  },
  /// 结果是 [FileChunk]。
  Read {
    path: String,
    offset: u64,
    len: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expect: Option<FileVersion>,
  },
  /// 写进临时文件，`last` 时换成正式文件；`offset` 为 0 时若 `/data` 不存在自动创建。
  Write {
    path: String,
    offset: u64,
    /// base64。
    data: String,
    last: bool,
    upload: String,
  },
  AbortWrite {
    path: String,
    upload: String,
  },
  Tail {
    path: String,
    #[serde(default = "default_file_lines")]
    lines: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_bytes: Option<u32>,
  },
  Grep {
    #[serde(default)]
    path: String,
    pattern: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    regex: bool,
    #[serde(default = "default_file_lines")]
    limit: u32,
  },
  Rm {
    path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    recursive: bool,
  },
  Mv {
    from: String,
    to: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    force: bool,
  },
  Mkdir {
    path: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    parents: bool,
  },
}

fn default_file_lines() -> u32 {
  100
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileTailResult {
  pub path: String,
  pub size: u64,
  pub lines: u32,
  pub content: String,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileGrepMatch {
  pub path: String,
  pub line: u64,
  pub text: String,
}

#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct FileGrepResult {
  pub matches: Vec<FileGrepMatch>,
  pub scanned_files: u32,
  #[serde(default, skip_serializing_if = "is_zero_u32")]
  pub skipped_binary: u32,
  #[serde(default, skip_serializing_if = "is_zero_u32")]
  pub skipped_large: u32,
  #[serde(default, skip_serializing_if = "is_zero_u32")]
  pub skipped_links: u32,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub truncated: bool,
}

fn is_zero_u32(value: &u32) -> bool {
  *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileMkdirResult {
  pub path: String,
  pub created: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileMvResult {
  pub from: String,
  pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileRmResult {
  pub path: String,
  pub removed: u64,
}

/// 分块传输的块大小：base64 后远小于 websocket 单帧上限。
pub const FILE_CHUNK: u32 = 4 << 20;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileEntry {
  pub name: String,
  pub dir: bool,
  /// 符号链接（不跟进）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub link: bool,
  pub size: u64,
  /// 修改时间，毫秒。
  pub modified: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersion {
  pub dev: u64,
  pub ino: u64,
  pub size: u64,
  pub mtime_secs: i64,
  pub mtime_nanos: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoveDataResult {
  #[serde(default)]
  pub removed: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub blocked_by: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChunk {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub mode: Option<u32>,
  /// base64。
  pub data: String,
  /// 文件总大小。
  pub size: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub version: Option<FileVersion>,
}

/// 服务器详情页的宿主机信息，打开页面时现查。
#[derive(
  Debug, Clone, Default, Serialize, Deserialize, JsonSchema,
)]
pub struct HostInfo {
  /// `/etc/os-release` 的 PRETTY_NAME。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub os: Option<String>,
  pub kernel: String,
  pub uptime_secs: u64,
  pub mem_total: u64,
  pub mem_available: u64,
  /// 1、5、15 分钟负载。
  pub load: [f64; 3],
  pub cpus: u32,
  /// 按上次 `apt update` 的结果算的待装更新；不是 apt 系统时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub updates: Option<Vec<PackageUpdate>>,
  pub reboot_required: bool,
  /// `docker system df` 的每一行。
  pub docker: Vec<DockerUsage>,
  /// 容器日志（json-file）合计字节数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container_logs: Option<u64>,
  /// systemd journal 字节数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub journal: Option<u64>,
  /// `/var/log` 合计字节数（含 journal）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub var_log: Option<u64>,
  /// 近 30 天 sshd 的成功登录，最多 20 条，新的在前；读不到 journal 时为空。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub ssh_logins: Vec<SshLogin>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_total: Option<u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_used: Option<u64>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct SshLogin {
  pub at: chrono::DateTime<chrono::Utc>,
  pub user: String,
  pub from: String,
  /// 认证方式，例如 publickey、password。
  pub method: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PackageUpdate {
  pub name: String,
  pub from: String,
  pub to: String,
  /// 来自安全更新源。
  pub security: bool,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct DockerUsage {
  /// Images / Containers / Local Volumes / Build Cache。
  pub kind: String,
  pub total: String,
  pub active: String,
  pub size: String,
  pub reclaimable: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerminalJob {
  pub project: String,
  /// compose 里的服务名，不填时用第一个在运行的容器。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  pub size: TerminalSize,
}

/// 转发目标。`project` 为空时连宿主机 `127.0.0.1:port`，
/// 否则连该 compose 项目里在运行的容器的 `容器地址:port`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForwardJob {
  /// 仅用于经权限校验的宿主机转发。域名由 agent 解析并检查每个结果。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  /// compose 里的服务名，不填时用第一个在运行的容器。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  pub port: u16,
  /// 控制面下发的初始发送窗口（块数）；旧控制面省略时 agent 不限流。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub window: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostLogin {
  pub user: String,
  pub session: String,
  pub explicit: bool,
}

/// 宿主机上的一个 tmux 会话。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSession {
  pub name: String,
  /// 现在有几个终端连着它。
  pub attached: u32,
  /// 创建时间，unix 秒。
  pub created: i64,
}

/// 容器终端会话（`wharf service sessions`）。
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ServiceSession {
  pub container: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  /// 现在有几个终端连着它。
  pub attached: u32,
  /// 创建时间，unix 秒。
  pub created: i64,
  /// 无人连接后已闲置多少秒；有人连接时为 null。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub idle_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostExecJob {
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stream: bool,
  pub command: String,
  pub timeout_secs: u64,
  pub cwd: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub workload_no_proxy: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceExecJob {
  pub project: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  pub command: String,
  pub timeout_secs: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cwd: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stream: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServiceExecOutcome {
  Finished {
    container: String,
    result: HostExecResult,
  },
  Failed(HostExecFailure),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HostExecOutcome {
  Finished(HostExecResult),
  Failed(HostExecFailure),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostExecResult {
  pub exit_code: i32,
  pub stdout: String,
  pub stderr: String,
  pub truncated: bool,
  pub duration_ms: u64,
  /// stdout 和 stderr 实际读到的原始字节数，包含截掉的部分。
  pub output_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostExecFailure {
  pub error: ApiError,
  pub duration_ms: u64,
  pub output_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeJob {
  /// 镜像标签，例如 `sha-0b45a47`。不填时重新拉当前镜像。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tag: Option<String>,
  pub pull: PullPolicy,
  /// 要换掉的容器 id，不填是 agent 自己。不在这台机器上时回复 NotFound。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  /// 新容器日志里出现这段文字才算起来了，不填是 agent 连上控制面的日志。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ready: Option<String>,
  /// 使用已经拉取的镜像，标签变化时拒绝执行。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expected_image: Option<String>,
  /// 控制面健康检查地址（例如 `http://127.0.0.1:7700/healthz`）；旧 agent 不支持时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub health_url: Option<String>,
  /// 换容器与就绪等待的总超时秒数；不填由助手采用默认值。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub total_timeout_secs: Option<u64>,
  /// 拉镜像连续无层进展超时秒数；不填时按原有固定超时行为。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pull_stall_timeout_secs: Option<u64>,
  /// 拉镜像总时长上限秒数；不填时沿用 `pull.attempt_timeout_secs`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pull_max_timeout_secs: Option<u64>,
  /// 升级完成后保留旧镜像并打回滚标签，供控制面自身回滚使用。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub keep_old_image: bool,
  /// 直接回滚到指定的本地或远端镜像引用，优先使用本地缓存镜像。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rollback_image: Option<String>,
  /// 停掉旧控制面后、启动回滚容器前要恢复的本机热快照 ID。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub restore_snapshot: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpgradePreparation {
  pub image: String,
  /// 当前容器已经使用该镜像时为空。
  pub image_id: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub current_image_id: Option<String>,
}

/// 从 `/proc/self/mountinfo` 认出当前所在的容器 id：
/// `/etc/hostname` 之类的挂载来自 `.../containers/<id>/`。
pub fn container_id(mountinfo: &str) -> Option<String> {
  mountinfo.lines().find_map(|line| {
    let rest =
      &line[line.find("/containers/")? + "/containers/".len()..];
    let id: String =
      rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    (id.len() == 64).then_some(id)
  })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeResult {
  /// 新镜像。
  pub image: String,
  /// `false`：已经是这个镜像，没有换容器。
  pub started: bool,
  /// 检查最新构建失败的原因（未能确认是否有新构建时附带，用于提示而非误报"已经是最新版本"）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub check_error: Option<String>,
}

/// 探测目标：内网模式连上 `addr` 后对方要回 `wharf <server>`；
/// 公网模式（`plain` 或带 `icmp_ip`）只测 TCP 建连，失败时试 `fallbacks` 或回退 `icmp_ip`。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ProbeTarget {
  pub server: String,
  /// `ip:端口`；纯 ICMP 探测时可为空。
  pub addr: String,
  /// 只看 TCP 能不能连上，不要求对方是 agent 的探测端口（诊断网关到上游、公网测速用）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub plain: bool,
  /// 公网测速的备选 TCP 地址（主地址连不上时继续尝试）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub fallbacks: Vec<String>,
  /// TCP 地址均不可达（或无 TCP 地址）时回退的 ICMP Echo 目标 IP。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub icmp_ip: Option<String>,
}

/// 一个目标的链路质量采样。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct LinkSample {
  pub sent: u8,
  /// 连上（内网模式还需对方回了正确名字）的次数。
  pub ok: u8,
  /// 成功那几次建连或回包的平均耗时（毫秒），一次都没成功时为空。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub avg_ms: Option<f64>,
  /// 实际采用的探测方式（例如 `"tcp:443"`、`"icmp"`；内网默认省略）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub via: Option<String>,
}

/// agent 的探测端口：连上后回一行 `wharf <服务器名>`。
pub const PROBE_PORT: u16 = 7701;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRotatePhase {
  Prepare,
  Activate,
  Abort,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateAgentKeyJob {
  pub phase: KeyRotatePhase,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expected_public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateAgentKeyResult {
  pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustCoreKeyJob {
  pub current: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub alt: Option<String>,
  #[serde(default)]
  pub reconnect: bool,
}

/// HttpFetch 和 HttpStream 都用这个错误表示尚未向应用发出请求。
pub const HTTP_CONNECT_FAILED: &str = "连不上应用端口";
pub const HTTP_STREAM_CHUNK: usize = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum HttpStreamOp {
  Open {
    id: u64,
    url: String,
    method: String,
    headers: Vec<(String, String)>,
    body_len: u64,
  },
  Write {
    id: u64,
    data: String,
  },
  Head {
    id: u64,
  },
  Read {
    id: u64,
  },
  Close {
    id: u64,
  },
}

#[derive(Serialize, Deserialize)]
pub struct HttpStreamHead {
  pub status: u16,
  pub length: Option<u64>,
  pub disposition: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct HttpStreamChunk {
  pub done: bool,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub data: String,
}

#[cfg(test)]
mod compat_tests {
  use super::*;
  use serde_json::{from_value, json, to_value};

  // 只保留历史接收端要读的字段，避免新旧两端共用同一份类型。
  #[derive(Deserialize)]
  #[serde(tag = "type", rename_all = "snake_case")]
  enum OldCoreWelcome864604ea {
    Welcome {
      signature: String,
      #[serde(default)]
      kx: Option<String>,
    },
  }

  #[derive(Deserialize)]
  struct OldUpgradeJobEfa8c0b2 {
    tag: Option<String>,
    pull: OldPullPolicyEfa8c0b2,
    container: Option<String>,
    ready: Option<String>,
  }

  #[derive(Deserialize)]
  struct OldPullPolicyEfa8c0b2 {
    mirrors: BTreeMap<String, Vec<String>>,
    mirrors_only: bool,
    attempt_timeout_secs: u64,
    git_proxy: Option<String>,
  }

  #[derive(Deserialize)]
  struct OldAgentReport864604ea {
    version: String,
    hostname: String,
    os: String,
    arch: String,
    data_dir: String,
    build: String,
  }

  #[test]
  fn legacy_wire_fixtures_and_forward_field_tolerance() {
    assert_eq!(crate::PROTOCOL, 2);
    // efa8c0b2 的协议 1 和 864604ea 的协议 2 线格式。
    let hello = |v| from_value::<AgentMsg>(v).unwrap();
    assert!(matches!(
      hello(json!({
        "type":"hello","server":"s1","public_key":"pk1",
        "signature":"sig1","nonce":"n1","version":"0.1.0","protocol":1
      })),
      AgentMsg::Hello {
        protocol: 1,
        kx: None,
        host_shell: false,
        safe_upgrade: false,
        upgrade_pull_v2: false,
        egress_v2: false,
        plan_preflight_v1: false,
        task_data_files: false,
        task_data_sync: false,
        task_data_backup: false,
        ..
      }
    ));
    assert!(matches!(
      hello(json!({
        "type":"hello","server":"s1","public_key":"pk1",
        "signature":"sig2","nonce":"n2","kx":"kx2","version":"0.2.0",
        "protocol":2,"host_shell":true,"forward":true
      })),
      AgentMsg::Hello {
        protocol: 2, kx: Some(kx), host_shell: true, forward: true,
        key_rotation: false, exec_guard_v1: false, ..
      } if kx == "kx2"
    ));
    let report = |v| {
      let AgentMsg::Report(r) = from_value(v).unwrap() else {
        panic!("不是上报")
      };
      assert!(r.gcp.is_none() && r.time_ms.is_none());
      assert!(r.log_hits.is_empty() && r.egress_runtime.is_none());
      assert!(r.metrics.as_ref().unwrap().oom_events.is_empty());
      *r
    };
    let v1 = report(json!({
      "type":"report","version":"0.1.0","hostname":"s1-host",
      "os":"linux","arch":"amd64","docker_version":"27.0.0",
      "data_dir":"/var/lib/wharf","disk":{"total":1000,"free":500},
      "metrics":{
        "cpu":12.5,"mem_used":1024,"mem_total":4096,
        "net_rx":10,"net_tx":20,"disk_used":500,"disk_total":1000,
        "projects":{"app":{"cpu":1.5,"mem":128,"net_rx":1,"net_tx":2}}
      }
    }));
    assert_eq!(v1.metrics.unwrap().projects["app"].mem, 128);
    let result: UpgradeResult = from_value(json!({
      "image":"ghcr.io/wmgx/wharf-agent:latest","started":true
    }))
    .unwrap();
    assert!(result.started && result.check_error.is_none());
    let v2 = report(json!({
      "type":"report","version":"0.2.0","hostname":"s1-host",
      "os":"linux","arch":"amd64","data_dir":"/var/lib/wharf",
      "build":"864604e","docker_disk":{"total":2000,"free":1200},
      "metrics":{
        "cpu":5.0,"mem_used":512,"mem_total":4096,
        "net_rx":0,"net_tx":0,"disk_used":800,"disk_total":2000,
        "hosts":{"a.example.com":{
          "reqs":10,"errors":1,"secs":60.0,"p50_ms":12.0,"p95_ms":45.0
        }}
      }
    }));
    assert_eq!(v2.docker_disk.as_ref().unwrap().free, 1200);
    assert_eq!(
      v2.metrics.as_ref().unwrap().hosts["a.example.com"].reqs,
      10
    );

    let welcome = CoreMsg::Welcome {
      signature: "sig2".into(),
      kx: Some("kx2".into()),
      backfill: true,
      alt_signature: Some("alt".into()),
      confirm_key: true,
    };
    let OldCoreWelcome864604ea::Welcome { signature, kx } =
      from_value(to_value(welcome).unwrap()).unwrap();
    assert_eq!(signature, "sig2");
    assert_eq!(kx.as_deref(), Some("kx2"));

    let job: UpgradeJob = from_value(json!({
      "tag":"latest","container":"s1","ready":"ready",
      "pull":{"mirrors":{},"mirrors_only":false,"attempt_timeout_secs":60,
        "git_proxy":"http://203.0.113.1","github_mirror":"https://example.com",
        "registry_proxy":"http://203.0.113.2",
        "creds":{"example.com":{"username":"s1","password":""}}},
      "expected_image":"sha256:new","health_url":"http://203.0.113.1/healthz",
      "total_timeout_secs":300,"pull_stall_timeout_secs":10,
      "pull_max_timeout_secs":120,"keep_old_image":true,
      "rollback_image":"old","restore_snapshot":"snap"
    })).unwrap();
    let old: OldUpgradeJobEfa8c0b2 =
      from_value(to_value(job).unwrap()).unwrap();
    assert_eq!(old.tag.as_deref(), Some("latest"));
    assert_eq!(old.container.as_deref(), Some("s1"));
    assert_eq!(old.ready.as_deref(), Some("ready"));
    assert!(old.pull.mirrors.is_empty() && !old.pull.mirrors_only);
    assert_eq!(old.pull.attempt_timeout_secs, 60);
    assert_eq!(
      old.pull.git_proxy.as_deref(),
      Some("http://203.0.113.1")
    );

    let new = AgentReport {
      gcp: Some(crate::cloud::GcpIdentity {
        project: "app".into(),
        zone: "a".into(),
        id: "s1".into(),
      }),
      backup_repos: Some(BTreeMap::from([("app".into(), 1)])),
      time_ms: Some(1000),
      log_hits: vec![crate::service_checks::LogHit {
        id: "app".into(),
        count: 1,
        at: 1000,
        lines: vec![],
      }],
      host_subnets: vec!["203.0.113.0/24".into()],
      egress_runtime: Some(EgressRuntimeState::default()),
      ..v2
    };
    let mut wire = to_value(new).unwrap();
    let old: OldAgentReport864604ea =
      from_value(wire.clone()).unwrap();
    assert_eq!(old.version, "0.2.0");
    assert_eq!(old.hostname, "s1-host");
    assert_eq!(old.os, "linux");
    assert_eq!(old.arch, "amd64");
    assert_eq!(old.data_dir, "/var/lib/wharf");
    assert_eq!(old.build, "864604e");
    // 03eb0299 后的接收端也必须忽略未来新增字段。
    wire["future_field"] = json!(true);
    from_value::<AgentReport>(wire).unwrap();
  }
}
