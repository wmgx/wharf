//! 期望配置。字段与设计文档第 2 节一一对应。
//!
//! 资源名不放在 spec 里，由外层的 key（fleet.toml 的表名、API 路径）给出，
//! 这样意图文件里不会出现"名字写了两遍还不一致"的问题。

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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
pub enum Region {
  Cn,
  Overseas,
}

/// 服务器上可以由用户修改的设置。IP 由 agent 上报，这里只是覆盖值。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServerSettings {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub task_limits: Option<Limits>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub region: Option<Region>,
  /// 覆盖 agent 探测到的公网 IP。caddy 网关的 DNS 记录指向它。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub public_ip: Option<String>,
  /// 拉镜像时的镜像源，按顺序尝试，最后才尝试原地址。
  /// 例如 `{ "docker.io" = ["docker.1ms.run"], "ghcr.io" = ["ghcr.nju.edu.cn"] }`。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub registry_mirrors: BTreeMap<String, Vec<String>>,
  /// 是否跳过原地址（例如国内机器访问不了 Docker Hub，直连只会白等）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub mirrors_only: bool,
  /// 覆盖 agent 探测到的内网地址。没有组网工具、直接走内网时用它。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub private_addr: Option<PrivateAddr>,
  /// 额外绑定的局域网地址（只能是 10/8、172.16/12、192.168/16）。镜像和代码来源服务的端口
  /// 除了 127.0.0.1 和内网地址，也绑到这些地址上，在同一局域网里可以直接访问。
  /// 机器之间互相访问仍走内网地址，不受影响。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub lan_addrs: Vec<String>,
  /// 构建时传给内置模板的参数，例如 `PIP_INDEX_URL`、`GOPROXY`（国内机器配镜像源）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub build_env: BTreeMap<String, String>,
  /// 拉代码、查 commit 时用的 HTTP 代理，例如 `http://<海外机器内网地址>:<端口>`。
  /// 设了 `via` 时不用它。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub git_proxy: Option<String>,
  /// 这台提供出口：agent 在内网地址上起 HTTP 代理（要口令），规则决定哪些域名经它出去。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub egress: Option<crate::egress::EgressSpec>,
  /// 经哪台的出口出去（那台要设了 `egress`）：本机 agent 起分流代理，
  /// dockerd 拉镜像、构建、拉代码都经它，按出口的规则分流，出口连不上时直连。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub via: Option<String>,
  /// 出口不可用时拒绝匹配分流规则的请求。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub egress_strict: bool,
  /// 拉镜像时 dockerd 用的 HTTP 代理，例如 `http://<海外机器内网地址>:<端口>`。设了 `via` 时不用它。
  /// 写进宿主机的 /etc/docker/daemon.json；镜像源和内网地址直连，其余仓库（ghcr 等）走代理。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pull_proxy: Option<String>,
  /// 代替 `https://github.com/` 拉代码的地址，例如 `https://github.<域名>/[[MIRROR_TOKEN]]`
  /// （wharf 的 mirror 服务）。可以用 `[[NAME]]` 引用密钥。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub github_mirror: Option<String>,
  /// 接入方式（design 2.10）。不填按检测到的地址推断。`tailscale` 且没检测到 Tailscale 时
  /// 由 Wharf 装 Tailscale 容器并加入；`public` 不用内网地址，网关到这台一律走反向隧道。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub network_mode: Option<NetworkMode>,
  /// 由 Wharf 管理的 Tailscale 容器发布的子网 CIDR。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tailscale_routes: Option<Vec<String>>,
  /// 宿主机交互终端的默认登录用户，留空用 root。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub shell_user: Option<String>,
  /// 允许从页面打开宿主机终端。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub host_terminal: bool,
  /// 允许通过 API 在宿主机执行命令。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub host_exec: bool,
  /// 允许通过 API 部署特权/host 网络/越界挂载容器、挂载宿主机路径的容器任务、操作未纳管容器，以及修改网关镜像和本地四层转发。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub host_docker: bool,
  /// 允许通过 API 修改服务器宿主机设置、纠正基线、配置 dockerd 代理/外网代理/Tailscale，以及查看监视宿主机 systemd 程序。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub host_system: bool,
  /// 每月出站流量额度（GB），用于显示本期用了多少，用到 80% 时提醒（阈值在告警规则里改）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub traffic_quota_gb: Option<u32>,
  /// 流量每月几号重置（1 到 28，按北京时间），不填是 1 号。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub traffic_reset_day: Option<u8>,
  /// 服务器续费日（`YYYY-MM-DD`，北京时间）。只用来提醒，不影响任何部署。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub renew_at: Option<String>,
  /// 机器基线：系统设置的期望值，agent 定时检查差异，apply 时纠正。
  #[serde(default, skip_serializing_if = "Baseline::is_empty")]
  pub baseline: Baseline,
  /// agent 内存上限，例如 256M、1G，none 为不限，缺省为 256 MiB。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub agent_memory: Option<String>,
  /// 后台传输限速，例如 3M 或 500K。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bg_bwlimit: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub defaults: Option<ServiceDefaults>,
}

/// 机器基线（P9）。字段不填就不管；去掉某项只是不再管，不会改回去。
/// 不含 ssh 和防火墙：配错会把自己锁在机器外面。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct Baseline {
  /// 时区，例如 `Asia/Shanghai`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timezone: Option<String>,
  /// 没有 swap 时建一个这么大的 /swapfile（GB）；已有 swap 不改。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub swap_gb: Option<u32>,
  /// 内核参数，写进 /etc/sysctl.d/90-wharf.conf，例如 `net.ipv4.tcp_congestion_control = bbr`。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub sysctl: BTreeMap<String, String>,
  /// 容器日志轮转：单个文件上限，例如 `20m`。写进 daemon.json，只对新建的容器生效。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub docker_log_size: Option<String>,
  /// 容器日志轮转：保留几个文件，默认 3。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub docker_log_files: Option<u32>,
  /// journald 日志总上限，例如 `500M`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub journal_max: Option<String>,
  /// 自动安装安全更新（unattended-upgrades，只支持 apt 系统）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub security_updates: Option<bool>,
}

impl Baseline {
  pub fn is_empty(&self) -> bool {
    self == &Self::default()
  }
}

/// 机器的接入方式（design 2.10）。不指定时按检测到的地址推断：有 Tailscale 地址是 `tailscale`，
/// 有别的内网地址是 `lan`，都没有是 `public`（只能经公网和反向隧道）。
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
pub enum NetworkMode {
  Tailscale,
  Lan,
  Public,
}

impl NetworkMode {
  pub fn of(addr: Option<&PrivateAddr>) -> Self {
    match addr.map(|a| a.network) {
      Some(PrivateNetwork::Tailscale) => Self::Tailscale,
      Some(_) => Self::Lan,
      None => Self::Public,
    }
  }
}

/// 服务器之间互相访问用的地址：网关跨机器访问服务时连它，
/// 服务端口除了 127.0.0.1 也只绑定它。
///
/// Wharf 不负责打洞，组网交给专门的工具；这里只记地址在哪个网络、
/// 网络本身是否加密。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PrivateAddr {
  pub ip: String,
  pub network: PrivateNetwork,
}

/// 内网地址所在的网络。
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
pub enum PrivateNetwork {
  /// Tailscale 或 Headscale（同一个客户端），agent 自动检测。加密。
  Tailscale,
  /// 其他加密组网：WireGuard、ZeroTier、Netbird 等，手动指定。
  Overlay,
  /// 普通内网直连（公司内网、云厂商 VPC、家里局域网）。明文。
  Lan,
}

impl PrivateNetwork {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Tailscale => "tailscale",
      Self::Overlay => "overlay",
      Self::Lan => "lan",
    }
  }

  /// 网络本身是否加密。不加密时，跨机器的流量是明文。
  pub fn encrypted(self) -> bool {
    self != Self::Lan
  }
}

/// 服务来源，三选一。git 来源在 P4。
///
/// 意图文件里写作 `source = { image = "traefik/whoami" }` 或
/// `source = { compose = { file = "blog.yaml" } }`。
#[allow(clippy::large_enum_variant)]
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Source {
  /// 单个镜像，系统自动生成只有一个服务的 compose。
  Image(String),
  /// 完整的 compose 文件内容。CLI 和意图文件也可以写 `file = "路径"`，
  /// 由 CLI 读出内容后再提交。
  Compose {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<String>,
  },
  /// 从代码构建镜像（在服务所在的服务器上 `docker build`），其余和 image 来源一样。
  Build(BuildSource),
}

/// 代码来源：本机目录（CLI 打包上传）或 git 仓库，二选一。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct BuildSource {
  /// CLI 上传到控制面的代码包（tar.gz）的 sha256。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upload: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub git: Option<GitSource>,
  /// 代码里的子目录，作为构建目录。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// Dockerfile 路径（相对构建目录）。不填时有 `Dockerfile` 就用，没有就按语言用内置模板。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dockerfile: Option<String>,
  /// 内置模板的基础镜像，例如 `python:3.12-slim`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub base: Option<String>,
  /// 内置模板的启动命令，例如 `uvicorn main:app --host 0.0.0.0 --port $PORT`。
  /// 可以多行（启动脚本），用 `sh -c` 执行。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub start: Option<String>,
  /// 内置模板：`python` / `node` / `go` / `static`，不填时按文件识别。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub template: Option<String>,
  /// 覆盖内置模板安装依赖的命令（Python、Node），例如 `npm ci && npm run build`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub install: Option<String>,
  /// 存在 Wharf 里的 Dockerfile 内容，优先于代码里的 Dockerfile 和模板。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dockerfile_content: Option<String>,
  /// 传给 `docker build --build-arg` 的非敏感构建参数。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub build_args: BTreeMap<String, String>,
  /// 多阶段 Dockerfile 的目标阶段（`docker build --target`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target: Option<String>,
  /// 构建期 BuildKit 密钥映射：`BuildKit secret id -> Wharf 密钥名`。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub build_secrets: BTreeMap<String, String>,
  /// 构建完成后自动推送到的目标镜像仓库（如 `ghcr.io/org/app` 或 `ghcr.io/org/app:prod`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub push_to: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct GitSource {
  /// https 地址，例如 `https://github.com/owner/repo`。
  pub repo: String,
  /// 分支、标签或 commit。
  #[serde(rename = "ref")]
  pub reference: String,
  /// 私有仓库：保存访问 token 的密钥名（`wharf secret set`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub token_secret: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub user: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PortSpec {
  /// 端口名，路由用它指定目标端口，例如 `http`。
  pub name: String,
  /// 容器内端口。image / build 来源必填；compose 来源不填（映射写在 compose 里）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<u16>,
  /// 宿主机端口。compose 来源必填（compose 里已经发布的端口）；
  /// image / build 来源选填，不填由系统从 20000 起自动分配。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub host: Option<u16>,
  /// UDP 端口，只能用于四层转发，不能给域名用。默认 TCP。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub udp: bool,
}

/// 目录挂载：宿主机 `/srv/<service>/<name>/` 挂到容器内 `target`。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct VolumeSpec {
  /// 本地卷名。共享卷省略时取拥有者的卷名。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub name: String,
  pub target: String,
  /// 同机拥有者的托管卷，格式为 <服务名>:<卷名>。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub from_service: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub read_only: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub host_path: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub owner: Option<String>,
}

pub fn parse_uid_gid(raw: &str) -> Option<(u32, u32)> {
  let (uid, gid) = raw.split_once(':')?;
  let parse = |id: &str| {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
      return None;
    }
    id.parse::<u32>().ok().filter(|id| *id != u32::MAX)
  };
  Some((parse(uid)?, parse(gid)?))
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServiceSpec {
  /// 运行在哪台服务器上。
  pub server: String,
  pub source: Source,
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub tags: BTreeSet<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub crash_guard: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub ports: Vec<PortSpec>,
  /// 环境变量。值里可以用 `[[SECRET_NAME]]` 引用密钥；compose 来源加到 `container` 指定的容器上，
  /// compose 文件内容也会做同样的替换。
  /// 也可以用 `[[@服务]]` 引用别的服务，部署时换成它的 `内网地址:宿主机端口`；
  /// `[[@服务.端口名]]` 指定端口，末尾加 `:host` / `:port` 只取地址或端口。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub env: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub volumes: Vec<VolumeSpec>,
  /// 每天自动备份 `/srv/<服务>/` 到另一台服务器（restic）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup: Option<BackupSpec>,
  /// 停止：容器保留但不运行，部署后也保持停止。不影响 compose，也就不会重建容器。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stopped: bool,
  /// 自定义监控：服务所在机器的 agent 每分钟从本机请求一次，连续 3 次不正常推送。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub monitor: Option<MonitorSpec>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actions: Option<crate::service_actions::ActionBinding>,
  /// 启动等待上限（秒），缺省 120。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub start_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub log_alerts: Vec<crate::service_checks::LogAlertSpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub port_checks:
    BTreeMap<String, crate::service_checks::PortCheckSpec>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub heartbeat: Option<crate::service_checks::HeartbeatSpec>,
  /// 资源上限，不填不限。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub limits: Option<Limits>,
  /// 自动更新：每天检查一次，有新版本就自动更新。默认只支持无数据卷服务，有数据卷需显式开启 `auto_update_allow_stateful`。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub auto_update: bool,
  /// 自动更新策略：默认 `digest`（只跟当前标签）；`patch` / `minor` 按 SemVer 自动换标签，大版本只提醒不自动升。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub auto_update_policy: Option<AutoUpdatePolicy>,
  /// 允许有数据卷的服务开启自动更新（更新失败不自动回滚）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub auto_update_allow_stateful: bool,
  /// 有数据卷服务自动更新前先执行一次备份，备份失败则中止更新。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub auto_update_backup: bool,
  /// 镜像和构建版本的更新忽略规则。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub update_ignore: Vec<UpdateIgnoreSpec>,
  /// compose 来源：环境变量、资源上限和配置文件加在哪个容器上。只有一个容器时不用填。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  /// 配置文件：内容存在 Wharf 里，部署时放进容器（只读，属主 root），跟着部署历史和回滚走。
  /// 应用自己改写的内容下次部署会被覆盖。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub files: Vec<FileSpec>,
  /// 容器优雅停机等待秒数（1 到 600），缺省用 Docker 默认。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub stop_grace_secs: Option<u32>,
  /// 容器停机信号，缺省用镜像默认。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub stop_signal: Option<String>,
  /// 部署前在临时容器内执行的初始化命令。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init_cmd: Option<String>,
  /// 初始化超时秒数（10 到 1800），缺省 300 秒。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub command: Option<Vec<String>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub shm_size: Option<u64>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub cap_add: Vec<String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub ulimits: BTreeMap<String, Ulimit>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub init: Option<bool>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub group_add: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hostname: Option<String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub tmpfs: BTreeMap<String, u64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timezone: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pull_policy: Option<ImagePullMode>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub log_max: Option<LogMax>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub container_limits: BTreeMap<String, Limits>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub lan: Option<bool>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub extra_hosts: BTreeMap<String, std::net::IpAddr>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub self_refs: bool,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub networks: BTreeMap<String, NetworkAttachment>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub compose_env: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub user: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub use_egress: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub extra_logs: Vec<String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub wait_for: BTreeMap<String, WaitCondition>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub wait_for_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub restart_schedule: Option<RestartSchedule>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub display_name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub group: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub hidden: bool,
  /// 主域名：服务有多个域名时优先展示的域名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub primary_domain: Option<String>,
  /// 显式声明的服务关联（目标服务名 → 备注），仅用于提示，不改变启停顺序，修改不重建容器。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub links: BTreeMap<String, String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RestartSchedule {
  pub cron: String,
  #[serde(default = "skip_stopped_by_default")]
  pub skip_if_stopped: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub catch_up_mins: Option<u32>,
}

fn skip_stopped_by_default() -> bool {
  true
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WaitCondition {
  Service { service: String },
  Tcp { service: String, port: String },
  Dns { host: String },
}

impl WaitCondition {
  pub fn service(&self) -> Option<&str> {
    match self {
      Self::Service { service } | Self::Tcp { service, .. } => {
        Some(service)
      }
      Self::Dns { .. } => None,
    }
  }

  pub fn valid_port(spec: &ServiceSpec, port: &str) -> bool {
    spec.ports.iter().any(|p| p.name == port && !p.udp)
  }
}

pub fn validate_service_dependencies<'a>(
  services: impl IntoIterator<Item = (&'a str, &'a ServiceSpec)>,
) -> Result<(), crate::ApiError> {
  let mut has_wait = false;
  let mut dependencies = BTreeMap::<&str, BTreeSet<&str>>::new();
  for (name, spec) in services {
    let waits =
      spec.wait_for.values().filter_map(WaitCondition::service);
    let owners = spec.volumes.iter().filter_map(|volume| {
      let (owner, _) =
        volume.from_service.as_deref()?.split_once(':')?;
      Some(owner)
    });
    for dep in waits.inspect(|_| has_wait = true).chain(owners) {
      dependencies.entry(name).or_default().insert(dep);
    }
  }
  while !dependencies.is_empty() {
    let ready: Vec<_> = dependencies
      .iter()
      .filter(|(_, owners)| {
        owners.iter().all(|owner| !dependencies.contains_key(owner))
      })
      .map(|(&service, _)| service)
      .collect();
    if ready.is_empty() {
      if !has_wait {
        let services =
          dependencies.keys().copied().collect::<Vec<_>>();
        return Err(
          crate::ApiError::invalid(format!(
            "共享卷依赖成环：{}",
            services.join("、")
          ))
          .with_hint("解除其中一个共享卷引用后再试")
          .with_details(
            serde_json::json!({"dependency_cycle": services}),
          ),
        );
      }
      let mut chain = Vec::new();
      let mut next = *dependencies.keys().next().unwrap();
      loop {
        if let Some(start) =
          chain.iter().position(|&name| name == next)
        {
          chain.push(next);
          let cycle = &chain[start..];
          return Err(
            crate::ApiError::invalid(format!(
              "启动等待成环：{}",
              cycle.join(" → ")
            ))
            .with_hint("移除一条启动等待关系")
            .with_details(
              serde_json::json!({"dependency_cycle": cycle}),
            ),
          );
        }
        chain.push(next);
        next = *dependencies[next]
          .iter()
          .find(|&&name| dependencies.contains_key(name))
          .unwrap();
      }
    }
    for service in ready {
      dependencies.remove(service);
    }
  }
  Ok(())
}

pub fn validate_wait_for(
  spec: &ServiceSpec,
) -> Result<(), crate::ApiError> {
  if spec.wait_for.len() > 16 {
    return Err(crate::ApiError::invalid(
      "最多配置 16 项启动前等待条件",
    ));
  }
  if spec
    .wait_for_timeout_secs
    .is_some_and(|s| !(1..=1800).contains(&s))
  {
    return Err(crate::ApiError::invalid(
      "启动前等待上限需在 1 到 1800 秒之间",
    ));
  }
  for (name, condition) in &spec.wait_for {
    crate::validate_name("等待条件", name)?;
    if let Some(service) = condition.service() {
      crate::validate_name("服务", service)?;
    }
    match condition {
      WaitCondition::Tcp { port, .. } => {
        crate::validate_name("端口", port)?
      }
      WaitCondition::Dns { host }
        if host.len() > 253
          || host.parse::<std::net::IpAddr>().is_ok()
          || !crate::net_probe::dns_target(host)
          || host
            .trim_end_matches('.')
            .split('.')
            .all(|part| part.bytes().all(|b| b.is_ascii_digit())) =>
      {
        return Err(crate::ApiError::invalid(
          "DNS 等待目标必须是域名",
        ));
      }
      _ => {}
    }
  }
  Ok(())
}

pub const MAX_SERVICE_LINKS: usize = 64;
pub const MAX_SERVICE_LINK_NOTE_CHARS: usize = 200;

pub fn normalize_service_link_note(
  raw: &str,
) -> Result<String, crate::ApiError> {
  let trimmed = raw.trim();
  if trimmed.chars().any(char::is_control) {
    return Err(
      crate::ApiError::invalid("服务关联备注不能包含换行或控制字符")
        .with_hint("请使用单行简短备注（最多 200 字）"),
    );
  }
  if trimmed.chars().count() > MAX_SERVICE_LINK_NOTE_CHARS {
    return Err(crate::ApiError::invalid(format!(
      "服务关联备注最多 {MAX_SERVICE_LINK_NOTE_CHARS} 个字符"
    )));
  }
  Ok(trimmed.to_string())
}

pub fn validate_service_links(
  service: &str,
  links: &BTreeMap<String, String>,
) -> Result<(), crate::ApiError> {
  if links.len() > MAX_SERVICE_LINKS {
    return Err(crate::ApiError::invalid(format!(
      "每个服务最多声明 {MAX_SERVICE_LINKS} 条服务关联"
    )));
  }
  for (target, note) in links {
    crate::validate_name("服务", target)?;
    if !service.is_empty() && target == service {
      return Err(
        crate::ApiError::invalid(format!(
          "服务 {service} 不能关联自己"
        ))
        .with_hint("填写其他服务名"),
      );
    }
    normalize_service_link_note(note)?;
  }
  Ok(())
}

pub fn normalize_service_links(
  service: &str,
  links: &mut BTreeMap<String, String>,
) -> Result<(), crate::ApiError> {
  validate_service_links(service, links)?;
  for note in links.values_mut() {
    *note = normalize_service_link_note(note)?;
  }
  Ok(())
}

pub fn validate_extra_log_path(
  path: &str,
) -> Result<(), crate::ApiError> {
  crate::data_sync::path_parts(path).map_err(|_| {
    crate::ApiError::invalid("日志文件不在服务托管目录内")
  })?;
  if path.is_empty()
    || path
      .chars()
      .any(|c| c.is_control() || "*?[]{}\\".contains(c))
  {
    return Err(crate::ApiError::invalid(
      "日志文件不在服务托管目录内",
    ));
  }
  Ok(())
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct NetworkAttachment {
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub internal: bool,
}

pub fn named_network_name(name: &str) -> String {
  format!("wharf-net-{name}")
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
pub struct UpdateIgnoreSpec {
  /// 镜像仓库名、完整镜像标签，或 *。
  pub image: String,
  pub scope: UpdateIgnoreScope,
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
pub enum UpdateIgnoreScope {
  All,
  Major,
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
pub enum AutoUpdatePolicy {
  #[default]
  Digest,
  Patch,
  Minor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemverBump {
  Patch,
  Minor,
  Major,
}

/// 镜像标签里的语义化版本号：`v` 前缀 + 点分纯数字 + 后缀（例如 `-alpine`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemverTag {
  pub v: bool,
  pub nums: Vec<u64>,
  pub rest: String,
}

impl SemverTag {
  pub fn parse(tag: &str) -> Option<Self> {
    let (v, t) = match tag.strip_prefix('v') {
      Some(t) => (true, t),
      None => (false, tag),
    };
    let end = t
      .find(|c: char| !c.is_ascii_digit() && c != '.')
      .unwrap_or(t.len());
    let (head, rest) = t.split_at(end);
    let nums = head
      .split('.')
      .map(|n| n.parse().ok())
      .collect::<Option<Vec<u64>>>()?;
    Some(Self {
      v,
      nums,
      rest: rest.to_string(),
    })
  }

  pub fn like(&self, other: &Self) -> bool {
    self.v == other.v
      && self.nums.len() == other.nums.len()
      && self.rest == other.rest
  }
}

/// 判断 `candidate` 相对 `current` 的 SemVer 升级级别；前缀、段数或后缀不同返回 `None`。
pub fn semver_bump(
  current: &str,
  candidate: &str,
) -> Option<SemverBump> {
  let cur = SemverTag::parse(current)?;
  let next = SemverTag::parse(candidate)?;
  if !next.like(&cur) || next.nums <= cur.nums {
    return None;
  }
  if next.nums[0] != cur.nums[0] {
    Some(SemverBump::Major)
  } else if cur.nums.len() >= 3 && next.nums[1] == cur.nums[1] {
    Some(SemverBump::Patch)
  } else {
    Some(SemverBump::Minor)
  }
}

impl AutoUpdatePolicy {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Digest => "digest",
      Self::Patch => "patch",
      Self::Minor => "minor",
    }
  }

  pub fn parse(raw: &str) -> Result<Self, crate::ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "digest" => Ok(Self::Digest),
      "patch" => Ok(Self::Patch),
      "minor" => Ok(Self::Minor),
      other => Err(
        crate::ApiError::invalid(format!(
          "不支持的自动更新策略 {other:?}，可选：digest、patch、minor"
        ))
        .with_hint(
          "digest 只跟当前标签；patch 升同 minor 修订号；minor 升同 major 小版本（大版本只提醒不自动升）",
        ),
      ),
    }
  }

  pub fn allows_bump(self, bump: SemverBump) -> bool {
    match self {
      Self::Digest => false,
      Self::Patch => bump == SemverBump::Patch,
      Self::Minor => {
        matches!(bump, SemverBump::Patch | SemverBump::Minor)
      }
    }
  }
}

pub fn image_repo(image: &str) -> &str {
  let image = image.split_once('@').map_or(image, |(repo, _)| repo);
  let segment = image.rfind('/').map_or(0, |i| i + 1);
  image[segment..]
    .find(':')
    .map_or(image, |i| &image[..segment + i])
}

/// 一个配置文件。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct FileSpec {
  /// 容器内的绝对路径，例如 `/etc/app/config.yaml`。
  pub path: String,
  /// 文本内容，最大 64 KB。可以用 `[[密钥名]]` 和 `[[@服务]]`，部署时替换。
  #[serde(default)]
  pub content: String,
  /// 意图文件中的外置配置路径。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub file: Option<String>,
  /// 跳过 plan 阶段的配置文件语法预检。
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
}

impl FileSpec {
  pub fn managed_dir(&self) -> bool {
    self.init_only
      || self
        .on_change
        .as_deref()
        .is_some_and(|value| value != "recreate")
  }

  pub fn needs_agent(&self) -> bool {
    self.managed_dir() || self.mode.is_some() || self.owner.is_some()
  }
}

pub fn parse_file_mode(mode: &str) -> Option<u32> {
  (mode.len() == 4 && mode.starts_with('0'))
    .then(|| u32::from_str_radix(mode, 8).ok())
    .flatten()
}

pub const HOST_GROUPS: &[&str] = &["video", "render", "dialout"];

impl ServiceSpec {
  pub fn effective_auto_update_policy(&self) -> AutoUpdatePolicy {
    self.auto_update_policy.unwrap_or_default()
  }

  pub fn host_groups(&self) -> impl Iterator<Item = &str> {
    self
      .group_add
      .iter()
      .filter_map(|group| group.strip_prefix("host:"))
  }

  pub fn image_runtime_fields(
    &self,
  ) -> impl Iterator<Item = &'static str> {
    [
      ("command", self.command.is_some()),
      ("shm_size", self.shm_size.is_some()),
      ("cap_add", !self.cap_add.is_empty()),
      ("ulimits", !self.ulimits.is_empty()),
      ("init", self.init.is_some()),
      ("group_add", !self.group_add.is_empty()),
      ("hostname", self.hostname.is_some()),
      ("tmpfs", !self.tmpfs.is_empty()),
      ("timezone", self.timezone.is_some()),
      ("log_max", self.log_max.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, enabled)| enabled.then_some(name))
  }

  pub fn uses_runtime_options(&self) -> bool {
    self.image_runtime_fields().next().is_some()
      || self.pull_policy.is_some()
      || !self.container_limits.is_empty()
      || self
        .limits
        .as_ref()
        .is_some_and(|limits| limits.pids.is_some())
  }

  /// 按端口名、容器端口或宿主机端口找声明过的端口。`arg` 为空时只有一个端口就用它。
  pub fn find_port(&self, arg: Option<&str>) -> Option<&PortSpec> {
    let Some(arg) = arg else {
      return match self.ports.as_slice() {
        [only] => Some(only),
        _ => None,
      };
    };
    if let Some(p) = self.ports.iter().find(|p| p.name == arg) {
      return Some(p);
    }
    let n: u16 = arg.parse().ok()?;
    self
      .ports
      .iter()
      .find(|p| p.container == Some(n) || p.host == Some(n))
  }
}

/// 自定义监控：`http://127.0.0.1:<宿主机端口><path>`。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct MonitorSpec {
  /// 自定义请求头，值支持密钥引用。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub headers: BTreeMap<String, String>,
  /// 检查间隔（秒），缺省 60。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub interval_secs: Option<u32>,
  /// 单轮失败后的重试次数。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retries: Option<u8>,
  /// 请求路径，默认 `/`。
  #[serde(default = "default_monitor_path")]
  pub path: String,
  /// 端口名，默认第一个端口。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  /// 期望的状态码；不写时 2xx、3xx 都算正常。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expect: Option<u16>,
  /// 响应里必须包含的文字（只看前 64KB）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keyword: Option<String>,
}

/// 资源上限。compose 来源加在 `container` 指定的容器上。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct Limits {
  /// 内存上限，单位 MB。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub memory_mb: Option<u32>,
  /// CPU 上限，单位是千分之一核，500 表示 0.5 核。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cpu_milli: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub pids: Option<u32>,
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
pub struct Ulimit {
  pub soft: i64,
  pub hard: i64,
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
pub struct LogMax {
  pub max_bytes: u64,
  pub max_files: u32,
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
pub enum ImagePullMode {
  IfMissing,
  Never,
  Always,
}

#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct ServiceDefaults {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub timezone: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub log_max: Option<LogMax>,
  #[serde(default, skip_serializing_if = "Limits::is_empty")]
  pub limits: Limits,
}

impl ServiceDefaults {
  pub fn is_empty(&self) -> bool {
    self.timezone.is_none()
      && self.log_max.is_none()
      && self.limits.is_empty()
  }

  pub fn with_fallback(mut self, fallback: &Self) -> Self {
    self.timezone =
      self.timezone.or_else(|| fallback.timezone.clone());
    self.log_max = self.log_max.or(fallback.log_max);
    self.limits.memory_mb =
      self.limits.memory_mb.or(fallback.limits.memory_mb);
    self.limits.cpu_milli =
      self.limits.cpu_milli.or(fallback.limits.cpu_milli);
    self.limits.pids = self.limits.pids.or(fallback.limits.pids);
    self
  }

  pub fn patch(
    &mut self,
    patch: serde_json::Value,
  ) -> Result<(), crate::ApiError> {
    use serde_json::Value;

    fn read<T: serde::de::DeserializeOwned>(
      field: &str,
      value: &Value,
    ) -> Result<T, crate::ApiError> {
      serde_json::from_value(value.clone()).map_err(|error| {
        crate::ApiError::invalid(format!("默认值 {field} 无效"))
          .with_hint(error.to_string())
      })
    }

    for (field, value) in patch
      .as_object()
      .ok_or_else(|| crate::ApiError::invalid("默认值更新需为对象"))?
    {
      match field.as_str() {
        "timezone" => self.timezone = read(field, value)?,
        "log_max" => self.log_max = read(field, value)?,
        "limits" if value.is_null() => {
          self.limits = Limits::default()
        }
        "limits" => {
          for (dimension, value) in
            value.as_object().ok_or_else(|| {
              crate::ApiError::invalid("默认值 limits 无效")
            })?
          {
            match dimension.as_str() {
              "memory_mb" => {
                self.limits.memory_mb = read(dimension, value)?
              }
              "cpu_milli" => {
                self.limits.cpu_milli = read(dimension, value)?
              }
              "pids" => self.limits.pids = read(dimension, value)?,
              _ => {
                return Err(crate::ApiError::invalid(format!(
                  "默认值 {dimension} 无效"
                )));
              }
            }
          }
        }
        _ => {
          return Err(crate::ApiError::invalid(format!(
            "默认值 {field} 无效"
          )));
        }
      }
    }
    Ok(())
  }
}

impl LogMax {
  pub fn validate(&self) -> Result<(), crate::ApiError> {
    if self.max_bytes == 0 || self.max_files == 0 {
      return Err(
        crate::ApiError::invalid("日志轮转需要正数大小和保留文件数")
          .with_hint("例如 --log-max 5m:1"),
      );
    }
    Ok(())
  }
}

impl Limits {
  pub fn is_empty(&self) -> bool {
    self.memory_mb.is_none()
      && self.cpu_milli.is_none()
      && self.pids.is_none()
  }

  pub fn normalize(&mut self) {
    self.memory_mb = self.memory_mb.filter(|n| *n != 0);
    self.cpu_milli = self.cpu_milli.filter(|n| *n != 0);
    self.pids = self.pids.filter(|n| *n != 0);
  }
}

impl Default for MonitorSpec {
  fn default() -> Self {
    Self {
      path: default_monitor_path(),
      port: None,
      expect: None,
      keyword: None,
      headers: BTreeMap::new(),
      interval_secs: None,
      retries: None,
    }
  }
}

fn default_monitor_path() -> String {
  "/".into()
}

/// 导入前容器是怎么跑的。和服务同名的 compose 项目不需要接管，Wharf 直接沿用。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct AdoptSpec {
  /// 原来的 compose 项目名（和服务名不同时）：停掉它的容器。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  /// 原来 `docker run` 起的容器：改名为 `<名字>-wharf-old` 并停掉，留着回退用。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub containers: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub rename_containers: Vec<String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub expected_images: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub initial_pins: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub expected_services: Vec<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct BackupSpec {
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub exclude: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retention: Option<crate::backup::BackupRetention>,
  /// 备份存到哪台服务器，不能是服务所在的服务器。
  pub to: String,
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
pub enum GatewayKind {
  Caddy,
  /// Wharf 在厂商账号下创建隧道，服务器上跑 cloudflared，不需要公网 IP 和开放端口。
  CloudflareTunnel,
}

impl GatewayKind {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Caddy => "caddy",
      Self::CloudflareTunnel => "cloudflare_tunnel",
    }
  }
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct GatewaySpec {
  pub kind: GatewayKind,
  /// 网关跑在哪台服务器上。
  pub server: String,
  /// 默认入口：添加路由时不选网关就用它。最多一个。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub default: bool,
  /// caddy：HTTP 端口，默认 80。改端口只用于测试，签证书需要 80。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub http_port: Option<u16>,
  /// caddy：HTTPS 端口，默认 443。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub https_port: Option<u16>,
  /// caddy：ACME 账号邮箱，可选。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub email: Option<String>,
  /// caddy：镜像，默认 Wharf 自建的 wharf-caddy。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image: Option<String>,
  /// caddy：证书方式，默认 `auto`（公网签证书）。
  #[serde(default, skip_serializing_if = "GatewayTls::is_auto")]
  pub tls: GatewayTls,
  /// cloudflare_tunnel：在哪个厂商账号下建隧道（`wharf account list`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub account: Option<String>,
  #[serde(default, skip_serializing_if = "TunnelProtocol::is_auto")]
  pub tunnel_protocol: TunnelProtocol,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tunnel_origin: Option<TunnelOriginSpec>,
  /// caddy：网关连不上服务时（502、503、504）显示的 HTML。不填用内置的默认页。
  /// 内容里可以写 `{err.status_code}`，显示时换成状态码。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error_page: Option<String>,
  /// caddy：签一张 *.<zone>，这个入口上 zone 下一级的域名都用它。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub wildcard: Vec<String>,
  /// caddy：四层转发，只经过入口所在机器，服务自己的端口不对公网开放。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub layer4: Vec<Layer4Forward>,
  /// caddy：可信上游代理（Cloudflare 官方网段、集群网关/组网地址、自定义 CIDR）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub trusted_proxies:
    Option<crate::trusted_proxies::TrustedProxiesSpec>,
  /// caddy：读取请求头的超时（秒），默认 10。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub read_header_timeout: Option<u32>,
  /// caddy：连接空闲超时（秒），默认 120。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub idle_timeout: Option<u32>,
  /// caddy：重载时等待正在处理的请求（秒），默认 10。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub grace_period: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub limits: Option<Limits>,
  #[serde(default, skip_serializing_if = "GatewayHttp3::is_on")]
  pub http3: GatewayHttp3,
  #[serde(default, skip_serializing_if = "AcmeChallenge::is_http")]
  pub acme_challenge: AcmeChallenge,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub acme_ca: Option<AcmeCaSpec>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tls_cert: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tls_key: Option<String>,
  /// 网关上的可复用 Caddy 片段，路由以名称引用。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub snippets: BTreeMap<String, String>,
  /// 由 Wharf 管理的额外 Caddy 文件。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub extra_d: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub scanner: Option<GatewayScannerSpec>,
  /// 反向隧道的客户端附加配置，只作用于已使用反向隧道的项目。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub frpc: Option<FrpcSpec>,
}

/// 网关扫描拦截补充规则。仅作用于已开启 block_scanners 的路由。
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
pub struct GatewayScannerSpec {
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub user_agents: Vec<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub stats: bool,
}

/// cloudflared 到 Cloudflare 边缘的连接协议。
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
pub enum TunnelProtocol {
  #[default]
  Auto,
  Http2,
  Quic,
}

impl TunnelProtocol {
  pub fn is_auto(&self) -> bool {
    *self == Self::Auto
  }
}

/// 隧道回源参数。路由仅覆盖自己设置的字段。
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
#[serde(deny_unknown_fields)]
pub struct TunnelOriginSpec {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub https: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub no_tls_verify: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub http2_origin: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub http_host_header: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub origin_server_name: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub connect_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tls_timeout_secs: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keep_alive_timeout_secs: Option<u32>,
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
pub enum GatewayHttp3 {
  #[default]
  On,
  Off,
}

impl GatewayHttp3 {
  pub fn is_on(&self) -> bool {
    *self == Self::On
  }
}

/// 在入口机器上监听 TCP 或 UDP，原样转给服务。服务和上游二选一。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct Layer4Forward {
  pub listen: u16,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub udp: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream: Option<String>,
  /// 来源 IP / CIDR 白名单（支持 `@server:<机>` 动态跟随；非空时仅放行匹配来源，其余关闭连接）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allow_ips: Vec<String>,
  /// 向 TCP 后端发送的 PROXY Protocol 版本。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub proxy_protocol: Option<ProxyProtocol>,
  /// 在入口终结 TLS，要求客户端使用这个 SNI。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tls_host: Option<String>,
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
pub enum ProxyProtocol {
  V1,
  V2,
}

impl ProxyProtocol {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::V1 => "v1",
      Self::V2 => "v2",
    }
  }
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
pub struct FrpcSpec {
  /// 为已有 frp 服务附加的 UDP 端口名，按服务分组。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub udp_ports: BTreeMap<String, Vec<String>>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub compression: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub fast_heartbeat: bool,
}

/// 网关的证书方式。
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
pub enum GatewayTls {
  /// 自动向 Let's Encrypt 等申请证书，需要公网可达的域名。
  #[default]
  Auto,
  /// Caddy 自签证书，浏览器会提示不受信任。用于内网。
  Internal,
  /// 只走 HTTP，不用证书。用于内网演示。
  Off,
}

impl GatewayTls {
  pub fn is_auto(&self) -> bool {
    *self == Self::Auto
  }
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
pub enum AcmeChallenge {
  #[default]
  Http,
  Dns,
}

impl AcmeChallenge {
  pub fn is_http(&self) -> bool {
    *self == Self::Http
  }

  pub fn as_str(self) -> &'static str {
    match self {
      Self::Http => "http",
      Self::Dns => "dns",
    }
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
pub enum AcmeCaProvider {
  Letsencrypt,
  Zerossl,
  Google,
  Custom,
}

impl AcmeCaProvider {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Letsencrypt => "letsencrypt",
      Self::Zerossl => "zerossl",
      Self::Google => "google",
      Self::Custom => "custom",
    }
  }

  pub fn default_directory(self) -> Option<&'static str> {
    match self {
      Self::Letsencrypt => {
        Some("https://acme-v02.api.letsencrypt.org/directory")
      }
      Self::Zerossl => Some("https://acme.zerossl.com/v2/DV90"),
      Self::Google => {
        Some("https://dv.acme-v02.api.pki.goog/directory")
      }
      Self::Custom => None,
    }
  }
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct AcmeCaSpec {
  pub provider: AcmeCaProvider,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub directory: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub eab_kid_secret: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub eab_hmac_secret: Option<String>,
}

impl AcmeCaSpec {
  pub fn directory_url(&self) -> Option<&str> {
    match self.provider {
      AcmeCaProvider::Custom => self.directory.as_deref(),
      other => other.default_directory(),
    }
  }

  pub fn has_eab(&self) -> bool {
    self.eab_kid_secret.is_some() || self.eab_hmac_secret.is_some()
  }
}

#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteSpec {
  /// 例如 `blog.example.com`。
  pub hostname: String,
  /// 目标服务。和 `upstream`、`redirect` 三选一。边缘应用的域名写在边缘应用的 `domains` 里。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub service: String,
  /// 不归 Wharf 管的上游，写网关所在机器能访问到的 `主机:端口`，例如 `127.0.0.1:7700`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream: Option<String>,
  /// 目标端口名。服务只有一个端口时可以不填；边缘应用不填。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  /// 入口网关。不填则用默认网关；边缘应用的域名不经过网关，不填。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub gateway: Option<String>,
  /// 备用入口：主入口持续不可达且备用可达时切换 DNS，主入口持续恢复后切回。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup_gateway: Option<String>,
  /// 自动切备和切回所需的连续异常或恢复分钟数，默认 5 分钟。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub failover_minutes: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub dns_ttl: Option<u32>,
  #[serde(default, skip_serializing_if = "RouteDnsMode::is_auto")]
  pub dns: RouteDnsMode,
  /// 门禁。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub sso: Option<SsoSpec>,
  /// 登录保护（P3）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub auth: bool,
  /// 按路径转发到别的上游，其余路径仍到 `service`。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<PathRoute>,
  /// 自定义 Caddy 配置：原样插进网关里这个域名的站点块，例如按路径拦截、加响应头。
  /// 网关下发前会用 Caddy 校验，写错了不会生效。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub caddy: Option<String>,
  /// 意图文件中的外置 Caddy 片段路径。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub caddy_file: Option<String>,
  /// 要导入的网关命名片段。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub snippets: Vec<String>,
  /// 网关到服务的走法。不填为自动：同机、能直连内网地址就直连，否则走反向隧道。
  #[serde(default, skip_serializing_if = "LinkMode::is_auto")]
  pub link: LinkMode,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tunnel_origin: Option<TunnelOriginSpec>,
  /// 跳转：整个域名 301 到这个网址，保留路径和参数，例如 `https://a.com`。
  /// 和 `service`、`upstream` 三选一。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub redirect: Option<String>,
  /// 限速：同一个来源 IP 每分钟最多这么多次请求，超过的返回 429。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rate_limit: Option<u32>,
  /// 拦截常见扫描：请求命中扫描路径或扫描器的 UA 时直接返回 404，不转给服务。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub block_scanners: bool,
  /// 只在内网访问：DNS 指向入口所在机器的内网地址，证书用 DNS 验证签，入口只放行内网来源。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub internal: bool,
  /// 仅向组网内来源开放控制面页面。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub core_mesh_only: bool,
  /// 只接受 Cloudflare 官方网段的直连请求。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub cf_origin_only: bool,
  /// 临时分享：到这个时间（毫秒时间戳）以后，网关直接断开这个域名的请求；默认到期后自动清理路由和 DNS。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<i64>,
  /// 整域名跳转状态码：301（默认）、302、307、308。仅配合 `redirect` 使用。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub redirect_status: Option<u16>,
  /// 访问根路径 `/` 时自动 302 跳转到的默认入口路径，例如 `/ui/`。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default_path: Option<String>,
  /// 子路径跳转规则。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub path_redirects: Vec<PathRedirect>,
  /// 显式屏蔽的路径（返回 404 或 `deny_status`，不转给上游）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub deny_paths: Vec<String>,
  /// 屏蔽路径返回的状态码：404（默认）或 403。仅配合 `deny_paths` 使用。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub deny_status: Option<u16>,
  /// 上下游请求/响应头改写。只支持 caddy 网关。
  #[serde(
    default,
    skip_serializing_if = "RouteHeadersSpec::is_empty"
  )]
  pub headers: RouteHeadersSpec,
  /// 来源 IP / CIDR 白名单（支持静态 IP/CIDR 与 `@server:<机>` 动态跟随；非空时仅放行匹配来源，其余返回 403）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allow_ips: Vec<String>,
  /// 仅允许内网/组网来源访问的路径（外部访问返回 403）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub internal_paths: Vec<String>,
  /// 允许的 HTTP 方法白名单（非空时其余返回 405；只读即 `GET`/`HEAD`/`OPTIONS`）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allow_methods: Vec<String>,
  /// 防盗链 Referer 域名白名单（允许本站、白名单域名与空 Referer，其余返回 403）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub allow_referers: Vec<String>,
  /// 一键添加常用安全响应头（HTTPS 下加 HSTS，通用加 X-Frame-Options/nosniff/Referrer-Policy）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub security_headers: bool,
  /// 禁止搜索引擎收录（返回 `X-Robots-Tag: noindex, nofollow`）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub noindex: bool,
  /// 按域名的 502/503/504 错误页 HTML（覆盖网关错误页）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error_page: Option<String>,
  /// 按域名的 404 错误页 HTML（覆盖上游 404 响应）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error_page_404: Option<String>,
  /// 临时停用：保留路由配置和 DNS 解析，入口不再转发流量（返回 503 停用页）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub disabled: bool,
  /// 临时分享到期后保留路由和 DNS 记录，不自动清理（仍会在到期时断开访问）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub share_keep: bool,
  /// 临时分享访问密码哈希（PBKDF2-HMAC-SHA256，不存明文）。与 `sso`、`auth` 互斥。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub share_pin_hash: Option<String>,
  /// 临时分享允许解锁/访问的最大次数。与 `sso`、`auth` 互斥。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub share_max_uses: Option<u32>,
  /// 显式上游协议（`http`/`https`/`h2c`/`grpc`/`grpcs`）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_protocol: Option<UpstreamProtocol>,
  /// 上游为自签 HTTPS/gRPCS 时忽略证书校验。仅配合 `https`/`grpcs` 使用，只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub upstream_tls_insecure: bool,
  /// 外部上游备用地址列表（配合 `upstream` 使用，按顺序主备切换）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub upstream_backups: Vec<String>,
  /// 上游失败重试与非幂等防重放策略。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_retry: Option<UpstreamRetrySpec>,
  /// 单路由最大并发在途请求数保护（超限短暂排队后返回 503）。只支持 caddy 网关（需 `wharf-caddy:2.11.9-12+`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_in_flight: Option<u32>,
  /// 流量场景预设（`stream` 流式、`long_conn` 长连接、`large_upload` 大文件上传）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub profile: Option<RouteProfile>,
  /// 请求体大小上限（MB，1～102400；不填时 `large_upload` 预设默认 2048 MB）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_body_mb: Option<u32>,
  /// 上游读写与响应头超时（秒，1～3600；覆写预设默认超时）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_timeout_secs: Option<u32>,
  /// 开启实时响应压缩（`encode zstd gzip`；`stream`/`grpc`/`grpcs` 自动跳过）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub compress: bool,
  /// 开启浏览器端静态资源缓存头预设（对 `.js`/`.css`/图片/字体补 `Cache-Control`）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub cache_static: bool,
  /// 公网隐藏上游 5xx 原始错误详情（替换为干净错误页，内网/组网来源保留原始响应）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub mask_5xx: bool,
  /// `/.well-known/<键>` 静态验证文件内容（键为相对路径，如 `atproto-did`）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub well_known: BTreeMap<String, String>,
  /// 路由级 CORS 跨域策略。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub cors: Option<RouteCorsSpec>,
  /// 网关级 API 令牌代换（OIDC Bearer），与 `sso`、`auth` 互斥。只支持 caddy 网关（需 `wharf-caddy:2.11.9-13+`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub oidc_bearer: Option<OidcBearerSpec>,
  /// 路由级自定义网页脚本注入（网关油猴能力）。只支持 caddy 网关（需 `wharf-caddy:2.11.9-14+`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub inject: Option<RouteInjectSpec>,
  /// 服务已下线：不绑定服务或上游，保留路由与 DNS，返回 410 已下线页。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub offline: bool,
  /// 自定义 410 已下线页 HTML（仅配合 `offline` 使用）。只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub offline_page: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tls_cert: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tls_key: Option<String>,
}

impl RouteSpec {
  /// 是否启用了 Caddy 专属路由规则（不含同时支持隧道的 `disabled` / `offline`）。
  pub fn has_caddy_route_rules(&self) -> bool {
    !self.snippets.is_empty()
      || self.redirect_status.is_some()
      || self.default_path.is_some()
      || !self.path_redirects.is_empty()
      || !self.deny_paths.is_empty()
      || self.deny_status.is_some()
      || !self.headers.is_empty()
      || !self.allow_ips.is_empty()
      || !self.internal_paths.is_empty()
      || !self.allow_methods.is_empty()
      || !self.allow_referers.is_empty()
      || self.security_headers
      || self.noindex
      || self.error_page.is_some()
      || self.error_page_404.is_some()
      || self.upstream_protocol.is_some()
      || self.upstream_tls_insecure
      || !self.upstream_backups.is_empty()
      || self.upstream_retry.is_some()
      || self.max_in_flight.is_some()
      || self.profile.is_some()
      || self.max_body_mb.is_some()
      || self.upstream_timeout_secs.is_some()
      || self.compress
      || self.cache_static
      || self.mask_5xx
      || !self.well_known.is_empty()
      || self.cors.is_some()
      || self.oidc_bearer.is_some()
      || self.inject.is_some()
      || self.offline_page.is_some()
      || self
        .paths
        .iter()
        .any(|p| p.strip_prefix || p.rewrite.is_some())
  }

  /// 是否处于停用或已下线状态（不再转发上游流量）。
  pub fn is_inactive(&self) -> bool {
    self.disabled || self.offline
  }

  /// 是否处于网关层只读模式（仅放行 `GET`/`HEAD`/`OPTIONS`）。
  pub fn is_read_only(&self) -> bool {
    self.allow_methods.len() == 3
      && self
        .allow_methods
        .iter()
        .all(|m| matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS"))
  }

  /// 是否启用了临时分享自带的密码或次数门禁（通过 `wharf_sso share_mode` 生效）。
  pub fn uses_share_gate(&self) -> bool {
    self.share_pin_hash.is_some() || self.share_max_uses.is_some()
  }

  /// 是否需要在网关上渲染 `wharf_sso`（含管理员门禁或临时分享密码/限次门禁）。
  pub fn uses_gate(&self) -> bool {
    self.sso.is_some() || self.uses_share_gate()
  }

  /// 是否开启了仅已过门禁用户可见的网页脚本注入（需要门禁公钥和吊销上下文）。
  pub fn uses_inject_auth(&self) -> bool {
    self.inject.as_ref().is_some_and(|i| i.auth_only)
  }
}

/// 路由上游传输协议。只支持 caddy 网关。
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
pub enum UpstreamProtocol {
  Http,
  Https,
  H2c,
  Grpc,
  Grpcs,
}

/// 路由上游重试与防重放策略。只支持 caddy 网关。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct UpstreamRetrySpec {
  /// 重试总时长（秒）；0 表示关闭重试，默认 8（0～60）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub duration_secs: Option<u16>,
  /// 重试间隔（毫秒），默认 250（50～5000）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub interval_ms: Option<u32>,
  /// 单次请求最多重试次数（0～10）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub retries: Option<u8>,
  /// 是否允许重试非幂等方法（POST/PATCH/DELETE）；默认 false（仅重试 GET/HEAD/OPTIONS）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub non_idempotent: bool,
}

/// 路由流量场景预设。只支持 caddy 网关。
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
pub enum RouteProfile {
  /// 流式输出（AI/SSE）：禁用响应缓冲、跳过压缩、长响应超时。
  Stream,
  /// 长连接（WebSocket/终端）：禁用响应缓冲、长读写超时。
  LongConn,
  /// 大文件上传/下载：放宽请求体大小上限（默认 2048 MB）与长读写超时。
  LargeUpload,
}

/// 路由级 CORS 跨域策略。只支持 caddy 网关。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteCorsSpec {
  /// 允许的跨域来源（如 `https://app.example.com` 或 `*`）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub origins: Vec<String>,
  /// 允许的 HTTP 方法（默认 GET, POST, PUT, PATCH, DELETE, OPTIONS）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub methods: Vec<String>,
  /// 允许的请求头（默认 Authorization, Content-Type）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub headers: Vec<String>,
  /// 是否允许携带凭证；不可与 `*` 来源同时开启。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub credentials: bool,
  /// 预检响应缓存时间（秒，0～86400），默认 600。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub max_age: Option<u32>,
}

/// 网关级 API 令牌代换（OIDC Bearer）：校验 Wharf 签发的短效 access_token 并按客户端替换上游 API Key。只支持 caddy 网关（需 `wharf-caddy:2.11.9-13+`）。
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
pub struct OidcBearerSpec {
  /// 客户端映射：`client_id` → Wharf 密钥名（密钥里存发往上游的 API Key）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub clients: BTreeMap<String, String>,
  /// 允许已有非 JWT 凭证（如 `sk-...`）原样透传到上游，不影响老客户端。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub passthrough: bool,
}

/// 路由级自定义网页脚本注入（网关油猴能力）。只支持 caddy 网关（需 `wharf-caddy:2.11.9-14+`）。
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
pub struct RouteInjectSpec {
  /// 要注入的 JavaScript 代码，禁止包含密钥或应用账号占位符。
  pub js: String,
  /// 仅对匹配路径前缀的 HTML 生效；为空时全站生效。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub paths: Vec<String>,
  /// 公开站点仅对已过门禁（持有有效 `wharf_gate`/`wharf_gate_rt`）的用户注入，脚本端点同步验签。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub auth_only: bool,
}

/// 删除服务时，指向该服务的路由去向。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RemoveServiceRoutes {
  /// 连带删除指向该服务的路由及其托管 DNS 记录。
  Delete,
  /// 将指向该服务的路由改为整域名跳转。
  Redirect {
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
  },
  /// 将指向该服务的路由改为 410 已下线页，保留域名和 DNS。
  Offline {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    page: Option<String>,
  },
}

/// 子路径跳转规则。只支持 caddy 网关。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PathRedirect {
  /// 匹配路径，例如 `/.well-known/caldav` 或 `/old/*`。
  pub from: String,
  /// 跳转目标：站内绝对路径（如 `/remote.php/dav`）或 `http(s)://...`；以 `/*` 结尾时保留后缀路径和参数。
  pub to: String,
  /// HTTP 状态码：301（默认）、302、307、308。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub status: Option<u16>,
}

/// 路由级请求/响应头改写。只支持 caddy 网关。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct RouteHeadersSpec {
  /// 发往上游前设置或覆盖的请求头（Caddy `header_up`）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub request_set: BTreeMap<String, String>,
  /// 发往上游前删除的请求头（Caddy `header_up -Name`）。
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub request_remove: BTreeSet<String>,
  /// 返回客户端前设置或覆盖的响应头（Caddy `header`）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub response_set: BTreeMap<String, String>,
  /// 返回客户端前删除的响应头（Caddy `header -Name`）。
  #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
  pub response_remove: BTreeSet<String>,
}

impl RouteHeadersSpec {
  pub fn is_empty(&self) -> bool {
    self.request_set.is_empty()
      && self.request_remove.is_empty()
      && self.response_set.is_empty()
      && self.response_remove.is_empty()
  }
}

/// 根据网关 TLS 与端口配置拼接路由的完整访问 URL。
pub fn route_url(hostname: &str, gw: Option<&GatewaySpec>) -> String {
  match gw {
    Some(g) if g.tls == GatewayTls::Off => {
      match g.http_port.filter(|p| *p != 80) {
        Some(port) => format!("http://{hostname}:{port}"),
        None => format!("http://{hostname}"),
      }
    }
    g => match g.and_then(|g| g.https_port).filter(|p| *p != 443) {
      Some(port) => format!("https://{hostname}:{port}"),
      None => format!("https://{hostname}"),
    },
  }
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
pub enum RouteDnsMode {
  #[default]
  Auto,
  Manual,
}

impl RouteDnsMode {
  pub fn is_auto(&self) -> bool {
    *self == Self::Auto
  }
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
#[serde(rename_all = "UPPERCASE")]
pub enum ManagedDnsType {
  A,
  Aaaa,
  Cname,
  Txt,
  Mx,
  Srv,
}

impl ManagedDnsType {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::A => "A",
      Self::Aaaa => "AAAA",
      Self::Cname => "CNAME",
      Self::Txt => "TXT",
      Self::Mx => "MX",
      Self::Srv => "SRV",
    }
  }

  pub fn parse(raw: &str) -> Option<Self> {
    match raw.trim().to_ascii_uppercase().as_str() {
      "A" => Some(Self::A),
      "AAAA" => Some(Self::Aaaa),
      "CNAME" => Some(Self::Cname),
      "TXT" => Some(Self::Txt),
      "MX" => Some(Self::Mx),
      "SRV" => Some(Self::Srv),
      _ => None,
    }
  }

  pub fn supports_proxy(self) -> bool {
    matches!(self, Self::A | Self::Aaaa | Self::Cname)
  }
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ManagedDnsSpec {
  pub hostname: String,
  #[serde(rename = "type")]
  pub record_type: ManagedDnsType,
  pub content: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub ttl: Option<u32>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub proxied: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub priority: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub weight: Option<u16>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<u16>,
}

impl ManagedDnsSpec {
  pub fn server_ref(&self) -> Option<&str> {
    self.content.trim().strip_prefix("@server:")
  }
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct SsoSpec {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub login: Option<LoginSpec>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub header: Option<String>,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub trust_internal: bool,
  pub mode: SsoMode,
  /// 不过门禁的路径前缀。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub skip_paths: Vec<String>,
  /// 公开站点：不加门禁，所有人都能访问。login 方式只提供 `/_wharf/login`
  /// 入口，主人从入口登录 Wharf 后代登录进应用；oidc 方式由应用自己决定哪里要登录。
  /// 只能和 login、oidc 方式一起用。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub public: bool,
  /// oidc 方式：应用用 Wharf 账号登录（Wharf 当 OIDC 身份提供方）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub oidc: Option<OidcClientSpec>,
  /// 按域名覆写门禁会话时长（秒，60 秒到 30 天）；为空时沿用浏览器主会话时长。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub session_max_age_secs: Option<u64>,
  /// 敏感后台二次认证：进入前需再验一次 TOTP（未开启时验密码）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub step_up: bool,
  /// 二次认证有效窗口（秒，60 秒到 24 小时）；仅开启 `step_up` 时有效，默认 900 秒。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub step_up_max_age_secs: Option<u64>,
}
/// OIDC 自定义 claim 的标量值。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(untagged)]
pub enum OidcClaimScalar {
  Bool(bool),
  Int(i64),
  Text(String),
}
/// OIDC 自定义 claim 的值：单个标量或标量列表。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(untagged)]
pub enum OidcClaimValue {
  Scalar(OidcClaimScalar),
  List(Vec<OidcClaimScalar>),
}
impl OidcClaimValue {
  pub fn to_json_value(&self) -> serde_json::Value {
    serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
  }
}
/// OIDC 客户端。client_id 就是域名，密钥由 Wharf 生成，
/// 服务环境变量里用 `[[OIDC_<域名大写，. 和 - 换成 _>]]` 引用。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct OidcClientSpec {
  /// 登录完成后的回调地址。`/` 开头的是本域名下的路径；
  /// 也可以写本域名的完整 https 地址，或手机 app 的自定义协议（如 `app.immich:///oauth-callback`）。
  pub redirect_uris: Vec<String>,
  /// 是否为公开客户端（无 client_secret，强制使用 PKCE S256）。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub public_client: bool,
  /// 按应用自定义的固定 claims，写入 id_token 与 userinfo（不能覆盖标准保留字段）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub claims: BTreeMap<String, OidcClaimValue>,
  /// 签发的 access_token 有效期（秒，范围 60 到 3600）；为空时默认 3600 秒。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub access_token_ttl_secs: Option<u64>,
}
impl SsoSpec {
  /// 网关是否挡住没登录的访问。
  pub fn gated(&self) -> bool {
    !self.public
  }
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SsoMode {
  Gate,
  Header,
  Login,
  Oidc,
}

/// 网关到服务的走法偏好。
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
pub enum LinkMode {
  #[default]
  Auto,
  /// 总是走反向隧道，不经过组网。
  Tunnel,
}

impl LinkMode {
  pub fn is_auto(&self) -> bool {
    *self == Self::Auto
  }
}

/// 路由里的一条路径转发。`service` 和 `upstream` 二选一。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PathRoute {
  /// `/ws` 只匹配这个路径，`/api/*` 匹配前缀。
  pub path: String,
  /// 目标服务。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  /// 目标端口名，服务只有一个端口时可以不填。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub port: Option<String>,
  /// 不归 Wharf 管的上游，例如网关所在机器上的 `127.0.0.1:17891`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upstream_host: Option<String>,
  /// 转发前剥离匹配的路径前缀（Caddy `handle_path`）。与 `rewrite` 互斥，只支持 caddy 网关。
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub strip_prefix: bool,
  /// 路径重写目标：前缀路径 `/v1/*` 配 `/openai/v1/*` 做前缀替换，不带 `/*` 时重写为固定路径。与 `strip_prefix` 互斥。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rewrite: Option<String>,
}

/// 边缘应用的种类。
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
pub enum EdgeKind {
  /// Cloudflare Workers。
  Worker,
  /// Cloudflare Pages。
  Pages,
}

impl EdgeKind {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Worker => "worker",
      Self::Pages => "pages",
    }
  }
}

/// 边缘应用的代码来源。和服务的构建来源一样，代码来自本机目录上传或 git。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EdgeSource {
  /// 本机目录上传到控制面的代码包 sha256（`wharf edge deploy` 自动填）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub upload: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub git: Option<GitSource>,
  /// 代码里的子目录。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub path: Option<String>,
  /// worker：单文件脚本（相对代码目录）。直接调用厂商接口上传，
  /// 保留面板里配置的变量和绑定。不填时按 wrangler 项目发布。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub script: Option<String>,
  /// pages：构建命令，例如 `npm run build`。不填就是静态目录。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub build: Option<String>,
  /// pages：要发布的目录（相对代码目录）。不填时有构建命令用 `dist`，否则用代码目录本身。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub output: Option<String>,
  /// 覆盖默认构建镜像（默认 `node:22-slim`，bun 项目默认 `oven/bun:1-slim`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub build_image: Option<String>,
}

/// 边缘应用：Cloudflare Workers / Pages。没有端口、数据卷、迁移、备份。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EdgeAppSpec {
  /// 厂商账号。
  pub account: String,
  pub kind: EdgeKind,
  /// 厂商那边的脚本名 / 项目名。不填时等于边缘应用的名字。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
  /// 不填表示只纳管：Wharf 显示状态、管域名、回滚，不发布代码。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub source: Option<EdgeSource>,
  /// 在哪台服务器上执行 wrangler（构建 Pages、发布 wrangler 项目）。不填时自动选，优先海外。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub builder: Option<String>,
  /// 绑定的自定义域名，不经过网关。Worker 的 DNS 由 Cloudflare 管；Pages 由 Wharf 写 CNAME。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub domains: Vec<String>,
  /// 主域名：边缘应用绑定多个自定义域名时优先展示的域名。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub primary_domain: Option<String>,
  /// Worker 子路径路由匹配模式（如 `example.test/api/*`），走标准 plan/apply 管理；仅 Worker 支持。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub routes: Vec<String>,
  /// 环境变量。值里可用 `[[SECRET_NAME]]` 引用密钥；纯文本写明文变量，含 `[[密钥]]` 的写加密 secret，发布及密钥轮换时自动同步到 Cloudflare。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub env: BTreeMap<String, String>,
  /// Worker 定时触发器（Cloudflare Cron Triggers，标准 5 段 UTC cron，如 `0 3 * * *`）；仅 Worker 支持。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub crons: Vec<String>,
}

impl EdgeAppSpec {
  /// 厂商那边的名字。
  pub fn project_name<'a>(&'a self, name: &'a str) -> &'a str {
    self.project.as_deref().unwrap_or(name)
  }
}

/// 首页上的一条书签：不归 Wharf 管的地址。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct BookmarkSpec {
  pub title: String,
  /// 只允许 http:// 或 https://。
  pub url: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub group: Option<String>,
  #[serde(default)]
  pub order: i32,
}

/// 意图文件 fleet.toml 的全部内容。plan 时作为完整期望状态：
/// 文件里没有的服务、网关、路由会被计划删除。
#[derive(
  Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct Fleet {
  /// 服务器设置。服务器本身通过 `wharf server add` 加入，不在这里创建或删除。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub servers: BTreeMap<String, ServerSettings>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub services: BTreeMap<String, ServiceSpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub gateways: BTreeMap<String, GatewaySpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub edge_apps: BTreeMap<String, EdgeAppSpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub bookmarks: BTreeMap<String, BookmarkSpec>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub routes: Vec<RouteSpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub dns_records: BTreeMap<String, ManagedDnsSpec>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub vars: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub egress_proxies: BTreeMap<String, crate::egress::EgressProxy>,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub action_sets:
    BTreeMap<String, crate::service_actions::ActionSet>,
  /// 定时任务与脚本快照（口令已脱敏；`plan`/`apply` 不变更任务，仍用 `wharf task` 管理）。
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub tasks: BTreeMap<String, crate::view::TaskSpec>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct VarView {
  pub name: String,
  pub value: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct MigrateOptions {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub bwlimit: Option<String>,
}

/// 对期望状态的局部修改。CLI 的 `service deploy`、`route add` 等命令都生成它。
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // 一次计划只有几个，装箱改动面太大
pub enum Change {
  UpsertActionSet {
    name: String,
    spec: crate::service_actions::ActionSet,
  },
  RemoveActionSet {
    name: String,
  },
  UpsertEgressProxy {
    name: String,
    spec: crate::egress::EgressProxy,
  },
  RemoveEgressProxy {
    name: String,
  },
  UpsertVar {
    name: String,
    value: String,
  },
  RemoveVar {
    name: String,
  },
  /// id 为空时新建，否则修改已有书签。
  UpsertBookmark {
    id: Option<String>,
    spec: BookmarkSpec,
  },
  RemoveBookmark {
    id: String,
  },
  /// 服务器必须已经 `wharf server add` 过。
  UpdateServer {
    name: String,
    settings: ServerSettings,
  },
  UpsertService {
    name: String,
    spec: ServiceSpec,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_defaults: bool,
    /// 导入时接管的现有容器：第一次部署前停掉它们，失败时恢复。部署成功后记进导入记录，不再起作用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    adopt: Option<AdoptSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pins: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    migrate: Option<MigrateOptions>,
  },
  SetCrashGuard {
    name: String,
    enabled: bool,
  },
  EditServiceTags {
    name: String,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
  },
  AdoptData {
    service: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mounts: Vec<crate::adopt_data::AdoptMountSpec>,
  },
  RemoveService {
    name: String,
    /// 连同数据一起删：`/srv/<服务>` 目录和 compose 声明的命名卷。外部目录不动。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    purge_data: bool,
    /// 删除服务时，指向该服务的路由去向（不填时若仍有路由引用则报错）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    routes: Option<RemoveServiceRoutes>,
    /// 回收公共服务绑定时同时清空并删除存储桶等持久化数据实体（默认保留）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    purge_public_data: bool,
  },
  /// 检查更新：重新查镜像标签（image 来源）或分支（git 构建来源）现在对应的版本，有新版本时计划里会更新。
  RefreshImages {
    name: String,
    /// 只检查这一个镜像（compose 里写的名字）；不填检查服务里的全部镜像。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    image: Option<String>,
  },
  /// 把服务里的镜像换成同一仓库的另一个标签（image 来源改镜像，compose 来源改 `image:` 那一行），
  /// 计划时查新标签的版本。例：`halo/halo:2.20` 换成 `2.21`。
  RetagImage {
    name: String,
    /// 现在写的镜像，和 compose 里的一字不差。
    image: String,
    tag: String,
  },
  UpsertGateway {
    name: String,
    spec: GatewaySpec,
  },
  RemoveGateway {
    name: String,
  },
  UpsertRoute {
    spec: RouteSpec,
    /// 随路由改动原子写入该域名的登录保护账号（`用户名:密码`），由控制面哈希后存入密钥表。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    basic_auth: Option<String>,
    /// 随路由改动原子绑定该域名的代登录默认应用账号（需开启 `sso.mode=login` 且 `use_account=true`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sso_account: Option<String>,
  },
  RemoveRoute {
    hostname: String,
  },
  UpsertEdgeApp {
    name: String,
    spec: EdgeAppSpec,
  },
  ImportEdgeApp {
    name: String,
    spec: EdgeAppSpec,
  },
  /// 只是不再纳管，不删除厂商那边的 Worker / Pages 项目。
  RemoveEdgeApp {
    name: String,
  },
  UpsertDnsRecord {
    id: String,
    spec: ManagedDnsSpec,
  },
  RemoveDnsRecord {
    id: String,
  },
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct LoginSpec {
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub use_account: bool,
  #[serde(default)]
  pub steps: Vec<LoginStep>,
  #[serde(default)]
  pub write: Vec<LoginWrite>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub script: Option<LoginScript>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub check: Option<LoginStep>,
  #[serde(default = "login_ttl")]
  pub ttl_hours: u16,
  /// 代登录完成后跳到的路径，例如后台 `/ghost/`；不填就是 `/`。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub entry: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub takeover: Option<LoginTakeover>,
  /// 定期自动巡检间隔（小时，1 到 168）；为空时不自动巡检。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub check_every_hours: Option<u16>,
}
fn login_ttl() -> u16 {
  24
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct LoginTakeover {
  pub paths: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub skip_query: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub rd_param: Option<String>,
  #[serde(default = "native_minutes")]
  pub native_minutes: u16,
}
fn native_minutes() -> u16 {
  10
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct LoginScript {
  pub runtime: crate::view::ScriptRuntime,
  pub code: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub image: Option<String>,
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub deps: String,
  #[serde(default = "script_timeout")]
  pub timeout_secs: u64,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub env: BTreeMap<String, String>,
}
fn script_timeout() -> u64 {
  30
}
fn login_method() -> String {
  "GET".into()
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct LoginStep {
  /// 可选步骤名称，便于配置阅读与测试输出排障。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  #[serde(default = "login_method")]
  pub method: String,
  pub path: String,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub headers: BTreeMap<String, String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub form: Option<BTreeMap<String, String>>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub json: Option<serde_json::Value>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub body: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expect: Option<Vec<u16>>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub extract: Vec<Extract>,
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum Extract {
  Json { name: String, path: String },
  Body { name: String, between: [String; 2] },
  Header { name: String, header: String },
  Cookie { name: String, cookie: String },
}
impl Extract {
  pub fn name(&self) -> &str {
    match self {
      Self::Json { name, .. }
      | Self::Body { name, .. }
      | Self::Header { name, .. }
      | Self::Cookie { name, .. } => name,
    }
  }
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LoginWrite {
  Cookies(AllCookies),
  Cookie {
    name: String,
    value: String,
    #[serde(default = "cookie_http_only")]
    http_only: bool,
  },
  LocalStorage {
    key: String,
    value: String,
  },
  SessionStorage {
    key: String,
    value: String,
  },
}
fn cookie_http_only() -> bool {
  true
}
#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AllCookies {
  All,
}

#[cfg(test)]
mod auto_update_policy_tests {
  use super::*;

  #[test]
  fn semver_bump_classification_and_policy_filtering() {
    assert_eq!(
      semver_bump("1.2.3", "1.2.5"),
      Some(SemverBump::Patch)
    );
    assert_eq!(
      semver_bump("1.2.3", "1.3.0"),
      Some(SemverBump::Minor)
    );
    assert_eq!(
      semver_bump("1.2.3", "2.0.0"),
      Some(SemverBump::Major)
    );
    assert_eq!(semver_bump("2.20", "2.22"), Some(SemverBump::Minor));
    assert_eq!(semver_bump("2.20", "3.0"), Some(SemverBump::Major));
    assert_eq!(semver_bump("15", "16"), Some(SemverBump::Major));
    assert_eq!(
      semver_bump("v1.2.3-alpine", "v1.2.4-alpine"),
      Some(SemverBump::Patch)
    );
    // 后缀或前缀不一致、预发布或非递增均不匹配
    assert_eq!(semver_bump("1.2.3", "1.2.4-rc1"), None);
    assert_eq!(semver_bump("v1.2.3", "1.2.4"), None);
    assert_eq!(semver_bump("1.2.3", "1.2.3"), None);
    assert_eq!(semver_bump("1.2.3", "1.2.2"), None);
    assert_eq!(semver_bump("latest", "1.2.3"), None);

    assert!(!AutoUpdatePolicy::Digest.allows_bump(SemverBump::Patch));
    assert!(AutoUpdatePolicy::Patch.allows_bump(SemverBump::Patch));
    assert!(!AutoUpdatePolicy::Patch.allows_bump(SemverBump::Minor));
    assert!(!AutoUpdatePolicy::Patch.allows_bump(SemverBump::Major));
    assert!(AutoUpdatePolicy::Minor.allows_bump(SemverBump::Patch));
    assert!(AutoUpdatePolicy::Minor.allows_bump(SemverBump::Minor));
    assert!(!AutoUpdatePolicy::Minor.allows_bump(SemverBump::Major));

    // 存量 ServiceSpec 零漂移：默认缺省且省略序列化
    let legacy: ServiceSpec =
      serde_json::from_value(serde_json::json!({
        "server": "s1",
        "source": { "image": "nginx:1.25.1" }
      }))
      .unwrap();
    assert_eq!(
      legacy.effective_auto_update_policy(),
      AutoUpdatePolicy::Digest
    );
    assert!(!legacy.auto_update_allow_stateful);
    assert!(!legacy.auto_update_backup);
    let serialized = serde_json::to_value(&legacy).unwrap();
    assert!(serialized.get("auto_update_policy").is_none());
    assert!(serialized.get("auto_update_allow_stateful").is_none());
    assert!(serialized.get("auto_update_backup").is_none());
    assert!(serialized.get("links").is_none());
  }

  #[test]
  fn service_links_validation_allows_cycles_and_rejects_self_or_control_chars()
   {
    let mut a: ServiceSpec =
      serde_json::from_value(serde_json::json!({
        "server": "s1",
        "source": { "image": "fixture:1" },
        "links": { "b": "  面板 SQLite 上游  " }
      }))
      .unwrap();
    let b: ServiceSpec = serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": { "image": "fixture:1" },
      "links": { "a": "回调通知" }
    }))
    .unwrap();
    normalize_service_links("a", &mut a.links).unwrap();
    assert_eq!(a.links["b"], "面板 SQLite 上游");
    // 声明式关联允许循环，不影响启动依赖环校验。
    validate_service_dependencies([("a", &a), ("b", &b)]).unwrap();

    // 拒绝自关联与换行控制字符。
    let self_link =
      BTreeMap::from([("a".to_string(), "self".to_string())]);
    assert!(validate_service_links("a", &self_link).is_err());
    let newline = BTreeMap::from([(
      "b".to_string(),
      "第一行\n第二行".to_string(),
    )]);
    assert!(validate_service_links("a", &newline).is_err());
  }
}
