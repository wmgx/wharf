//! `wharf`：Wharf 的命令行，给 AI 用。
//!
//! - 所有命令都支持 `--json`，输出结构稳定；
//! - 修改类命令只生成计划，`wharf apply <plan_id>` 才执行；加 `--apply` 可以一步完成；
//! - 错误统一为 `{ code, message, hint, suggest }`；
//! - 退出码：0 成功，1 出错，2 需要确认，3 计划已过期，4 执行部分失败。

use clap::{Args, Parser, Subcommand};

mod access_logs;
mod alert;
mod audit;
mod backup_extract;
mod bookmark;
mod brief;
mod bundle;
mod capacity;
mod catalog;
mod cert;
mod client;
mod command_paths;
mod commands;
mod config_cmd;
mod connect;
mod core_export;
mod core_move;
mod core_rekey;
mod cp;
mod data_cleanup;
mod data_sync;
mod defaults;
mod deploy;
mod describe;
mod device_login;
mod dns;
mod dotenv;
mod edge;
mod edit;
mod env_sync;
mod events;
mod exec_command;
mod exec_guard;
mod external;
mod files;
mod fleet;
mod gate;
mod gateway_snippets;
mod gh;
mod knowledge;
mod lint_cmd;
mod list_filters;
mod log_options;
mod note;
mod pack;
mod plan_cmd;
mod preview;
mod print;
mod probe;
mod progress;
mod protection;
mod proxy;
mod public_service;
mod recipe;
mod registry;
mod report;
mod runtime_options;
mod schedule;
mod schema;
mod secret_import;
mod selfcmd;
mod server;
mod service_checks;
mod session;
mod share;
mod shell_tty;
mod ssh;
mod sso_ops;
mod task;
mod task_artifacts;
mod token;
mod top;
mod tunnel;
mod uptime;
mod variables;
mod view;
mod wait;
mod x;

#[derive(Subcommand)]
pub enum DataCmd {
  /// 查看迁移、恢复和换备份机的留底及孤儿资源。加 --apply 申请删除确认。
  Cleanup(data_cleanup::CleanupArgs),
  /// 拉取服务数据到本地。
  Pull {
    #[command(flatten)]
    common: data_sync::TransferArgs,
    #[arg(long)]
    sqlite_safe: bool,
  },
  /// 比较本地和远端数据，加 --apply 执行。
  Push {
    #[command(flatten)]
    common: data_sync::TransferArgs,
    #[arg(long)]
    apply: bool,
  },
}

#[derive(Parser)]
#[command(
  name = "wharf",
  version,
  about = "Wharf：多服务器管理（服务器、服务、网关、路由）"
)]
pub struct Cli {
  /// 输出 JSON（给程序和 AI 用；非终端时输出紧凑单行）。
  #[arg(long, global = true)]
  pub json: bool,
  /// 列表、计划和执行只输出主键，等待时静默。
  #[arg(short, long, global = true, conflicts_with_all = ["json", "fields", "page_size", "changed"])]
  pub quiet: bool,
  /// 只输出这些字段，逗号分隔，`a.b` 取嵌套字段，列表按每一项取；隐含 `--json`。
  /// 例：`wharf service list --fields name,status.summary`。
  #[arg(long, global = true)]
  pub fields: Option<String>,
  /// 列表分页：每页多少项；隐含 `--json`。总数随 JSON 一起返回。
  /// 例：`wharf service list --page-size 20 --page 2`。
  #[arg(long, global = true)]
  pub page_size: Option<usize>,
  /// 第几页，从 1 开始，和 `--page-size` 一起用。
  #[arg(
    long,
    global = true,
    default_value_t = 1,
    requires = "page_size"
  )]
  pub page: usize,
  /// 只输出和上次执行同一条命令相比变了的地方（`path`、`before`、`after`）；隐含 `--json`。
  /// 第一次执行时整份输出算一条变化。上次的结果存在本机缓存目录里。
  #[arg(long, global = true, num_args = 0..=1, require_equals = true, default_missing_value = "default", value_name = "CURSOR", value_parser = changed_cursor)]
  pub changed: Option<String>,
  /// 比较时保留延迟和观测时间等高频变化字段。
  #[arg(long, global = true, requires = "changed")]
  pub include_volatile: bool,
  /// 这次操作的原因，记进操作记录（`wharf inspect audit` 和页面上看得到）。
  /// 例：`wharf service restart blog --reason "内存泄漏，先重启"`。
  #[arg(long, global = true)]
  pub reason: Option<String>,
  /// 控制面地址，默认读 `~/.config/wharf/config.toml`。
  #[arg(long, env = "WHARF_URL", global = true)]
  pub url: Option<String>,
  /// API token，默认读配置文件。
  #[arg(
    long,
    env = "WHARF_TOKEN",
    global = true,
    hide_env_values = true
  )]
  pub token: Option<String>,
  #[command(subcommand)]
  pub command: Command,
}

#[derive(Subcommand)]
pub enum SsoCmd {
  #[command(
    long_about = "实际登录一次应用并检查结果。传 --file <文件> 时试跑本地草稿 YAML/JSON，不修改线上配置也不覆盖最近状态；传 --all 时批量测试全部代登录域名。"
  )]
  Test {
    /// 目标域名（传 --all 时省略）。
    hostname: Option<String>,
    /// 本地代登录草稿 YAML 或 JSON 文件（- 从标准输入读），不改线上配置也不覆盖最近状态。
    #[arg(long, conflicts_with = "all")]
    file: Option<String>,
    /// 批量测试全部启用代登录的域名（跳过已停用或已停服务的域名）。
    #[arg(long, conflicts_with_all = ["hostname", "file"])]
    all: bool,
  },
  /// 使指定域名的代登录缓存失效，下次打开页面立即重新执行代登录。
  Refresh { hostname: String },
  /// Wharf 当 OIDC 身份提供方的信息、失败日志、密钥轮换和单应用撤销。
  #[command(
    args_conflicts_with_subcommands = true,
    long_about = "不带子命令时查看 issuer、发现地址与各应用接入信息（给了域名或 client_id 只看该应用）。子命令：add/edit/rm 管理独立 OIDC 客户端；logs 查看最近 20 条脱敏失败日志；rotate 轮换单个应用密钥；revoke 撤销单个应用的离线刷新令牌。"
  )]
  Oidc {
    #[command(subcommand)]
    action: Option<sso_ops::SsoOidcCmd>,
    hostname: Option<String>,
  },
  /// 设置发给应用的邮箱；--clear 清除。
  Email {
    email: Option<String>,
    #[arg(long, visible_alias = "off", conflicts_with = "email")]
    clear: bool,
  },
  /// 管理应用账号和关联域名。
  #[command(subcommand)]
  Account(AppAccountCmd),
  /// 管理普通登录账号（仅用于门禁与 OIDC 登录，不能访问控制面后台）。
  #[command(subcommand)]
  User(sso_ops::SsoUserCmd),
  /// 查看或零中断双槽轮换门禁/OIDC 签名私钥（不传 --target 时只读查看状态）。
  RotateKeys {
    /// 轮换或收口目标：gate、oidc 或 all；不传时查看当前槽位状态。
    #[arg(long, value_parser = ["gate", "oidc", "all"])]
    target: Option<String>,
    /// 过渡宽限期（默认 24h，例如 1h、24h、7d；仅轮换模式有效）。
    #[arg(
      long,
      requires = "target",
      conflicts_with_all = ["immediate", "finalize"]
    )]
    grace: Option<String>,
    /// 泄露应急模式：立刻清除旧槽并吊销全部既有门禁会话与 OIDC 授权码/刷新种子。
    #[arg(long, requires = "target", conflicts_with = "finalize")]
    immediate: bool,
    /// 收口模式：不生成新私钥，立即清除过渡期旧槽。
    #[arg(long, requires = "target", conflicts_with = "immediate")]
    finalize: bool,
  },
}

#[derive(Subcommand)]
pub enum AppAccountCmd {
  /// 列出应用账号。
  List,
  /// 新建或更新应用账号，密码从标准输入读取，不回显。
  Set {
    name: String,
    #[arg(long)]
    user: String,
    #[arg(long)]
    note: Option<String>,
    /// 保留现有密码，跳过密码输入，仅适用于已有账号。
    #[arg(long)]
    keep_password: bool,
  },
  /// 查看应用账号。
  Show {
    name: String,
    /// 显示密码，会记一条操作记录。
    #[arg(long)]
    reveal: bool,
  },
  /// 删除应用账号。
  Rm { name: String },
  /// 关联域名。
  Link {
    name: String,
    hostname: String,
    /// 设为该域名的默认账号。
    #[arg(long)]
    default: bool,
  },
  /// 取消关联域名。
  Unlink { name: String, hostname: String },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // 命令行参数，只解析一次
pub enum Command {
  /// 生成 SSH、防火墙、组网策略或应急隔离的带保险计划。
  Protect {
    #[command(subcommand)]
    cmd: protection::ProtectCmd,
  },
  /// 强制移除 Wharf 管理记录，需要全局管理员权限。默认只预览，远端资源可能保留。
  Forget {
    #[arg(value_parser = ["server", "service", "gateway", "route", "dns"])]
    kind: String,
    /// 资源名称。route 填域名，dns 填独立 DNS 记录 ID。
    name: String,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 统一登录：应用账号、代登录测试、OIDC 信息和邮箱。
  #[command(subcommand)]
  Sso(SsoCmd),
  /// 纯 DNS 记录纳管、解析发现导入与换根域名。
  #[command(subcommand)]
  Dns(dns::DnsCmd),
  /// 保存控制面地址和 token（支持 --browser 浏览器一键授权，或标准输入 / 文件 / 命令提供 token）。
  Login {
    #[arg(long)]
    url: String,
    /// 控制面公钥（页面“设置 → CLI 与 AI 接入”里的登录命令带着）。之后只认这个公钥，防中间人；--browser 模式可省略，登录时按指纹核对。
    #[arg(
      long,
      env = "WHARF_CORE_KEY",
      required_unless_present = "browser"
    )]
    core_key: Option<String>,
    /// 从文件读取 token。
    #[arg(long, conflicts_with_all = ["token_cmd", "browser"])]
    token_file: Option<String>,
    /// 执行命令，从标准输出首行读取 token。
    #[arg(long, conflicts_with_all = ["token_file", "browser"])]
    token_cmd: Option<String>,
    /// 浏览器一键授权登录（终端显示验证码与公钥指纹，在浏览器批准后加密回传令牌）。
    #[arg(long)]
    browser: bool,
    /// --browser 模式下创建的令牌名（不传时自动生成 cli-...）。
    #[arg(long, requires = "browser")]
    name: Option<String>,
    /// --browser 模式下申请的权限点，逗号分隔（默认 read,plan,apply）。
    #[arg(long, requires = "browser", conflicts_with = "scope")]
    perms: Option<String>,
    /// --browser 模式下使用的旧档位预设：read、plan、apply_safe、apply_all。
    #[arg(
      long,
      requires = "browser",
      value_parser = ["read", "plan", "apply_safe", "apply_all"]
    )]
    scope: Option<String>,
    /// --browser 模式下令牌有效期（默认 90d；支持 30m、12h、7d、2026-12-31 或 never）。
    #[arg(long, requires = "browser")]
    expires: Option<String>,
    /// --browser 模式下允许的来源地址或网段，逗号分隔。
    #[arg(long, requires = "browser")]
    from: Option<String>,
    /// --browser 模式下允许操作的服务，逗号分隔。
    #[arg(long, requires = "browser")]
    services: Option<String>,
    /// --browser 模式下令牌最大使用次数（用完后自动销毁）。
    #[arg(long, requires = "browser")]
    max_uses: Option<u32>,
  },
  /// 总览：服务器、服务、网关、路由的状态。加 --summary 返回极低权限纯聚合计数（可用 summary 令牌）。
  Status {
    #[arg(long, conflicts_with = "summary")]
    brief: bool,
    /// 只获取纯计数摘要（GET /api/summary，不含主机名/服务名/域名，适合极低权限监控）。
    #[arg(long, conflicts_with = "brief")]
    summary: bool,
  },
  /// 开局摘要：一次返回控制面状态、服务器、需关注服务、待处理事项、最近执行和全局备忘。
  Brief(brief::BriefArgs),
  /// 查看或修改集群级全局备忘（不传正文时查看；加 --append 追加，加 --file - 从标准输入读取）。
  Note(note::GlobalNoteArgs),
  /// 知识层记录：事故记录、决策记录、会话交接与错误提示积累。
  #[command(subcommand)]
  Kb(knowledge::KbCmd),
  /// 应用配方：从已部署服务提炼脱敏蓝图、TOML 导出/导入与按配方生成部署计划。
  #[command(subcommand)]
  Recipe(recipe::RecipeCmd),
  /// 公共服务管理：登记 SMTP/S3 等共享提供方，为应用分配独立受控凭据与自动回收。
  #[command(name = "pubsvc", subcommand)]
  PubSvc(public_service::PubSvcCmd),
  /// 全局资源或镜像排行。server usage 看单台用量均值，server disk 看目录和卷，server host 看整机概况。
  Top(top::TopArgs),
  /// 周期指标和告警摘要报告（默认对比近 7 天与上一个 7 天）。
  Report(report::ReportArgs),
  /// 未来计划日程表（定时任务、备份、自动更新、磁盘扫描和定时重启）及同机冲突检查。
  Schedule(schedule::ScheduleArgs),
  /// 集群容量余量、整机疏散沙盘推演与新增负载模拟（纯只读）。
  Capacity(capacity::CapacityArgs),
  /// 全集群历史可用率账本（保留 90 天）与高频噪音告警排行。
  Uptime(uptime::UptimeArgs),
  /// 部署本机代码目录：打包上传，在服务器上构建并运行。
  /// Python、Node、Go、静态站点自动识别，有 Dockerfile 就用。再次执行就是发布新版本。
  Deploy {
    /// 代码目录，默认当前目录。
    #[arg(default_value = ".")]
    dir: std::path::PathBuf,
    /// 服务名，默认取目录名。
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    server: Option<String>,
    /// 端口 `名字=容器端口`，不给时 Python 用 8000、Node 用 3000，其余用 8080。
    #[arg(long)]
    port: Vec<String>,
    #[arg(long, conflicts_with = "port")]
    add_port: Vec<String>,
    #[arg(
      long,
      visible_alias = "unset-port",
      conflicts_with = "port"
    )]
    rm_port: Vec<String>,
    /// 增加标签，可重复。
    #[arg(long)]
    add_tag: Vec<String>,
    /// 移除标签，可重复。
    #[arg(long)]
    rm_tag: Vec<String>,
    #[arg(long, visible_alias = "add-env")]
    env: Vec<String>,
    #[arg(long, visible_alias = "rm-env")]
    unset_env: Vec<String>,
    /// 只识别语言、Dockerfile 和默认端口，不上传也不部署。
    #[arg(long, conflicts_with = "apply")]
    detect_only: bool,
    #[command(flatten)]
    build: Box<BuildOpts>,
    #[command(flatten)]
    ops: Box<DeployOps>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 读取项目目录的 wharf.toml，打包源码并生成含服务与路由的计划；默认只预览，加 `--apply` 执行。
  /// 用 `--init` 生成 wharf.toml，加 `--from <服务>` 从已有服务反向生成。
  Up(commands::up::UpArgs),
  /// 升级 Wharf：控制面换成最新镜像，再把各服务器的 agent 升到同一版本，最后把本机 CLI 也换成同一版本。
  Upgrade {
    /// 紧急跳过数据库热快照，需要 Admin。
    #[arg(long)]
    skip_snapshot: bool,
    /// 只做升级前健康体检与预览，不执行升级。
    #[arg(long, conflicts_with = "force")]
    dry_run: bool,
    /// 忽略非冻结类的升级体检阻塞项，强制执行升级。
    #[arg(long, conflicts_with = "rollback")]
    force: bool,
    /// 指定控制面目标镜像标签（例如 `sha-4d08beb` 或 `latest`）；不填时自动升级到最新构建。
    #[arg(long, value_name = "TAG", conflicts_with = "rollback")]
    tag: Option<String>,
    /// 回滚控制面到上一版或 `--to` 指定的版本（等同 `wharf ops core rollback`）。
    #[arg(long)]
    rollback: bool,
    /// 与 `--rollback` 一起用：指定回滚镜像标签（如 sha-abc1234）。
    #[arg(long, requires = "rollback")]
    to: Option<String>,
    /// 与 `--rollback` 一起用：同步恢复升级前数据库热快照。
    #[arg(long, requires = "rollback")]
    restore_db: bool,
    /// 与 `--rollback --restore-db` 一起用：指定要恢复的热快照 ID。
    #[arg(long, requires_all = ["rollback", "restore_db"])]
    snapshot: Option<String>,
  },
  /// 把本机 CLI 换成和控制面同一构建的版本，顺带更新已装的 Skill。
  SelfUpdate,
  /// 当前用的是哪个 token、有哪些权限、连的哪个控制面，以及 CLI 和控制面的版本。
  Whoami,
  /// 控制面自己：日志。
  #[command(subcommand)]
  Core(CoreCmd),
  /// 出口：控制面调厂商 API（Cloudflare、Google Cloud、Tailscale）经哪台出口，以及预置分组。
  /// 不带参数时显示现状。
  Egress {
    #[command(subcommand)]
    cmd: Option<EgressCmd>,
  },
  /// 通知：查看已配置渠道、发测试消息，或管理给脚本用的通知地址。
  /// 渠道用密钥配置（飞书、Webhook、Bark、Telegram、钉钉）。
  #[command(subcommand)]
  Notify(NotifyCmd),
  /// 出站通知与事件订阅 Webhook 联调自测（支持 `--dry-run` 签名预览）。
  #[command(subcommand)]
  Webhook(WebhookCmd),
  /// 事件总线：按游标补拉结构化事件，或管理事件出站 Webhook 订阅。
  Events(events::EventsArgs),
  /// 只读诊断：沿每个域名逐层检查（解析 → HTTPS → 网关 → 网关连上游 → 容器）。
  /// 有不通的项时退出码为 1。
  Doctor {
    /// 只查这个域名。
    #[arg(conflicts_with_all = ["service", "server"])]
    hostname: Option<String>,
    #[arg(long, conflicts_with = "server")]
    service: Option<String>,
    #[arg(long)]
    server: Option<String>,
  },
  /// 发布验收：一次性检查容器健康、端口、网关到上游、DNS、HTTPS、门禁生效及指定路径。
  /// 有失败或无法判断时退出码为 1，不自动回滚并给出可直接运行的回滚命令。
  Verify(commands::verify::VerifyArgs),
  /// 打点：服务器或服务的资源曲线（host.* / svc.*），或加 `--prometheus` 导出 Prometheus 指标。
  Metrics {
    /// 服务器名或服务名（使用 `--prometheus` 时无需填写）。
    #[arg(
      required_unless_present = "prometheus",
      conflicts_with = "prometheus"
    )]
    subject: Option<String>,
    /// 只看这些，逗号分隔，例如 host.cpu,host.mem。
    #[arg(long, conflicts_with = "prometheus")]
    names: Option<String>,
    #[arg(long, default_value = "24h", value_parser = ["1h", "24h", "7d", "14d", "30d"])]
    range: String,
    /// 导出 Prometheus text 0.0.4 格式的集群/服务器/服务/路由指标。
    #[arg(long)]
    prometheus: bool,
  },
  /// 数据：每个服务的挂载和备份情况。
  Data {
    #[command(subcommand)]
    cmd: Option<DataCmd>,
  },
  /// 按服务名在本机开一个端口连到服务（数据库客户端等用）。
  /// 能直连组网或局域网地址就直连，否则经控制面中转。
  Connect {
    #[arg(
      required_unless_present = "target",
      conflicts_with = "target"
    )]
    service: Option<String>,
    /// 经指定机器连接宿主机或内网 TCP 地址。
    #[arg(long, requires = "target")]
    server: Option<String>,
    /// TCP 地址（IP:端口、[IPv6]:端口或主机名:端口）。
    #[arg(long, requires = "server", conflicts_with_all = ["port", "component"])]
    target: Option<String>,
    /// 端口名、容器端口或宿主机端口；服务只有一个端口时可以不填。
    #[arg(long)]
    port: Option<String>,
    /// compose 里的组件名，连没有发布的容器端口时用。
    #[arg(long)]
    component: Option<String>,
    /// 本机端口，默认用服务的端口号，被占用时随机。
    #[arg(long)]
    local: Option<u16>,
    /// 多久后自动断开，例如 30m、2h。
    #[arg(long, default_value = "2h", value_parser = connect::parse_ttl)]
    ttl: std::time::Duration,
    /// 不探测直连，直接经控制面中转。
    #[arg(long)]
    relay: bool,
  },
  /// 经 Wharf 使用本机 SSH，首次使用先执行 wharf ssh setup。
  Ssh(ssh::Args),
  /// 经指定机器在本机启动临时 SOCKS5/HTTP 代理。
  Proxy {
    #[arg(long)]
    via: String,
    #[arg(long)]
    local: Option<u16>,
    #[arg(long, default_value = "2h", value_parser = connect::parse_ttl)]
    ttl: std::time::Duration,
  },
  /// 临时分享：无参数列出全部临时分享；传服务名与 `--ttl` 创建随机子域名分享，支持 `list` / `renew` / `prune`。
  /// 例：`wharf route share blog --ttl 2h --pin auto --apply`、`wharf route share renew <host> --ttl 4h --apply`、`wharf route share prune --apply`。
  #[command(args_conflicts_with_subcommands = true)]
  Share {
    #[command(subcommand)]
    cmd: Option<share::ShareCmd>,
    #[command(flatten)]
    create: Box<share::ShareCreateArgs>,
  },
  /// 临时敲门放行：无参数列出全部临时放行；指定 `--route` 或 `--forward` 将当前公网 IP 临时加入白名单。
  /// 例：`wharf route allow-me --route admin.example.com --ttl 4h`、`wharf route allow-me --forward edge:5432 --ttl 2h`。
  #[command(args_conflicts_with_subcommands = true)]
  AllowMe {
    #[command(subcommand)]
    cmd: Option<commands::ip_acl::AllowMeCmd>,
    #[command(flatten)]
    create: Box<commands::ip_acl::AllowMeArgs>,
  },
  /// 在宿主机执行一次非交互 shell 命令。需要保留目录和变量时用 wharf session。
  Exec {
    #[arg(required_unless_present_any = ["servers", "all"], conflicts_with_all = ["servers", "all"])]
    server: Option<String>,
    /// 指定多台机器，逗号分隔。
    #[arg(long, value_delimiter = ',', conflicts_with = "all")]
    servers: Vec<String>,
    /// 对全部已纳管机器逐台执行。
    #[arg(long)]
    all: bool,
    #[command(flatten)]
    args: exec_command::ExecArgs,
    #[arg(last = true, required_unless_present = "script")]
    command: Option<String>,
  },
  /// 在宿主机上使用持续会话，保留目录、变量和后台程序，始终输出 JSON。
  ///
  /// 需要 exec、host 权限和宿主机命令开关，控制面所在机器还需要 admin 权限。
  /// 用 wharf shell <服务器> --session <会话名> 可进入同一终端。
  #[command(subcommand)]
  Session(session::Command),
  /// 本机与服务器或两台服务器间复制文件或目录，远端写作 服务器:/绝对路径。
  Cp(cp::Args),
  /// 用本机编辑器修改服务器上的文本文件（最多 1 MiB），确认后备份并写回。
  Edit { target: String },
  /// 打开服务器或服务终端。省略名字时选择服务器，多台服务器用本机 tmux 平铺。
  ///
  /// 宿主机需要 host 和 admin 权限，并开启“宿主机终端”和“宿主机命令”。
  /// 断线后自动重连最多 10 分钟，按 Ctrl-C 取消。远端没有 tmux 时会话不保留，重连得到新 shell。
  /// 同名时优先服务器，容器终端需要 exec 权限，可用 wharf service shell 指定。
  Shell(shell_tty::Args),
  /// 操作记录和登录记录：谁在什么时候做了什么。
  Audit(Box<audit::AuditArgs>),
  /// 查看资源被哪些对象引用。
  Refs { target: String },
  /// 查看路由、入口和服务的拓扑。
  Tree(catalog::TreeArgs),
  /// 在资源名称和配置中搜索。
  Search(catalog::SearchArgs),
  /// 静态体检：检查失效引用和部署配置。
  Lint(lint_cmd::LintArgs),
  /// 只读盘点可清理资源：长期零流量域名、低占用服务、闲置云 IP、未引用密钥、无主数据和旧镜像。
  Waste(commands::waste::WasteArgs),
  /// 查看或调整控制面配置。
  Config {
    #[command(subcommand)]
    cmd: Option<config_cmd::ConfigCmd>,
  },
  /// 查看或修改新建服务的默认值。
  Defaults(Box<defaults::Args>),
  /// 宿主机终端和命令执行审计。
  ShellLog {
    #[arg(long)]
    server: Option<String>,
    #[arg(long, default_value_t = 50)]
    limit: u32,
  },
  /// 组网：各服务器怎么接入（tailscale / lan / public）、谁能连谁的内网地址。
  Network {
    /// 先让每台在线服务器探测其余服务器，再显示结果。
    #[arg(long)]
    probe: bool,
    #[command(subcommand)]
    action: Option<external::NetworkCmd>,
  },
  /// 外部服务状态。
  #[command(subcommand)]
  External(external::ExternalCmd),
  /// 告警规则、事件通知、确认、每日汇总和抑制。
  #[command(subcommand)]
  Alert(alert::AlertCmd),
  /// 服务器。
  #[command(subcommand)]
  Server(ServerCmd),
  /// 服务（一个服务就是一个 compose project）。
  #[command(subcommand)]
  Service(ServiceCmd),
  /// 列出或调用已绑定的服务动作。用 `wharf x <服务> <动作> --help` 查看参数。
  X(x::XArgs),
  /// 网关。
  #[command(subcommand)]
  Gateway(GatewayCmd),
  /// 路由（域名）。
  #[command(subcommand)]
  Route(RouteCmd),
  /// 门禁管理：访问凭证（`key`）与一次性/限次临时通行链接（`pass`）。
  #[command(subcommand)]
  Gate(gate::GateCmd),
  /// 厂商账号（Cloudflare、Google Cloud）。
  #[command(subcommand)]
  Account(AccountCmd),
  /// 边缘应用（Cloudflare Workers / Pages）：导入、发布、版本和回滚。
  #[command(subcommand)]
  Edge(edge::EdgeCmd),
  /// 首页书签。
  #[command(subcommand)]
  Bookmark(bookmark::BookmarkCmd),
  /// 查看或修改全局变量。
  #[command(subcommand)]
  Var(variables::VarCmd),
  /// 密钥。服务的环境变量里用 `[[NAME]]` 引用。
  #[command(subcommand)]
  Secret(SecretCmd),
  /// 私有镜像仓库凭据（绑定 Wharf 密钥，供拉取、构建、查版本和推送使用）。
  #[command(subcommand)]
  Registry(registry::RegistryCmd),
  /// 备份：服务的 /srv/<服务>/ 每天用 restic 备份到另一台服务器。
  #[command(subcommand)]
  Backup(BackupCmd),
  /// 定时任务：按 cron（北京时间）在服务容器里、一次性容器里或宿主机上执行命令。
  /// 改动直接生效，不走计划。
  #[command(subcommand)]
  Task(task::TaskCmd),
  /// 生成计划。不带参数时只检查漂移；`-f` 时以意图文件为完整期望状态，
  /// 加 `--partial` 时只新建或修改文件里写到的对象，加 `--target <类型>/<名称>` 只规划选中对象及其必需依赖。
  /// 例：`wharf plan --target service/blog`、`wharf plan -f blog.toml --partial`。
  Plan {
    #[command(subcommand)]
    cmd: Option<plan_cmd::PlanCmd>,
    #[arg(short = 'f', long)]
    file: Option<std::path::PathBuf>,
    /// 文件是局部的：没写到的服务、网关、路由保持原样，不会被删除。
    #[arg(long, requires = "file")]
    partial: bool,
    /// 跳过新建模板及已有的冻结值。
    #[arg(long, requires = "file")]
    no_defaults: bool,
    /// 只规划指定对象及其必需依赖（格式 `<类型>/<名称>`，可重复）。
    #[arg(long = "target", value_name = "KIND/NAME")]
    target: Vec<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 执行计划。
  Apply {
    #[arg(long)]
    brief: bool,
    plan_id: String,
    /// 紧急跳过数据库热快照，需要 Admin。
    #[arg(long)]
    skip_snapshot: bool,
    #[command(flatten)]
    dns_verify: DnsVerifyFlags,
    /// 确认高风险项，可以多次使用。
    #[arg(long)]
    confirm: Vec<String>,
    /// 带保险的执行：主执行成功后须在此窗口内确认（如 180s、3m），超时或目标机断线自动回滚。
    #[arg(long)]
    confirm_within: Option<String>,
    /// 遇到锁冲突时按先进先出排队等待最多多少秒（1～600），超时返回 Busy。
    #[arg(long)]
    wait_lock: Option<u64>,
    /// 不等待执行结束，只返回 run_id。
    #[arg(long)]
    no_wait: bool,
  },
  /// 撤销指定执行，默认选最近一次尚未撤销的原执行。默认预览，加 `--apply` 执行。
  Undo(exec_guard::UndoArgs),
  /// 比较两个时间点或执行编号之间的期望配置差异，默认“24 小时前 → 现在”。
  /// 例：`wharf diff`、`wharf diff 2h`、`wharf diff r_1 r_2 --service app`。
  Diff(commands::diff::DiffArgs),
  /// 执行记录。
  #[command(subcommand)]
  Run(RunCmd),
  /// 导出当前期望状态为 TOML 意图文件。给了 `--service` 时只导出这些服务和指向它们的域名，
  /// 改完用 `wharf plan -f <文件> --partial` 交回。
  Export {
    #[arg(short = 'o', long)]
    output: Option<std::path::PathBuf>,
    /// 只导出这个服务（连同它的域名），可以多次使用。
    #[arg(long)]
    service: Vec<String>,
    #[arg(long, requires = "output")]
    with_secrets: bool,
    #[command(flatten)]
    passphrase: bundle::Passphrase,
  },
  /// 从加密便携包导入，默认预览。
  Import(bundle::ImportArgs),
  /// 离线检查单个 TOML 或目录下所有意图片段的格式、名字和引用。
  /// 机器、账号这些要控制面才知道的，用 `wharf plan -f` 检查。
  Validate { file: std::path::PathBuf },
  /// 输出字段说明（JSON Schema），不需要连接控制面。
  Schema {
    /// 类型名或命令路径。不填则列出全部类型。
    resource: Vec<String>,
    /// 同名时查询命令，例如 schema --command plan。
    #[arg(long = "command", requires = "resource")]
    command_query: bool,
    #[arg(long, requires = "resource")]
    paths: bool,
  },
  /// API token。
  #[command(subcommand)]
  Token(TokenCmd),
  /// 等到某件事发生再返回：服务正常运行、域名各层都通、“需要注意”清空。每 5 秒查一次，超时退出码 1。
  #[command(subcommand)]
  Wait(WaitCmd),
  /// 证书看板与续签管理：查看全集群 HTTPS 证书覆盖范围、颁发机构与到期状态。
  #[command(subcommand)]
  Cert(cert::CertCmd),
  /// 全部命令和参数的机器可读说明（JSON），不需要连接控制面。给了前缀只列这一组，例如 `wharf commands service`。
  #[command(visible_alias = "describe")]
  Commands {
    prefix: Vec<String>,
    /// 只看这一版和本机上次用的版本相比，命令和参数有哪些增删改。
    #[arg(long)]
    changes: bool,
    #[arg(long, conflicts_with = "changes")]
    usable: bool,
  },
}

#[derive(Subcommand)]
pub enum CoreCmd {
  /// 查看控制面自身健康状态、存储占用、数据库维护、外部心跳和后台循环。
  Status,
  /// 预检、迁移或回退控制面。
  #[command(group(clap::ArgGroup::new("core_move_mode").required(true).args(["to", "resume", "rollback", "status"])))]
  Move(Box<core_move::MoveArgs>),
  /// 解除安全接管模式。
  Resume,
  /// 解冻旧控制面。省略参数可查询冻结中的搬迁 ID。
  UnfreezeMove {
    #[arg(long, requires = "confirm")]
    move_id: Option<String>,
    #[arg(long, requires = "move_id")]
    confirm: Option<String>,
  },
  /// 本机数据库热快照。整机异地灾备用 `wharf data backup core`。
  #[command(subcommand)]
  Snapshot(CoreSnapshotCmd),
  /// 查看控制面的签名公钥与过渡期限。
  Key,
  /// 在线轮换控制面签名公钥。
  RotateKey {
    #[arg(long, conflicts_with_all = ["commit", "rollback"])]
    window_hours: Option<u16>,
    #[arg(long, conflicts_with_all = ["commit", "rollback"])]
    force: bool,
    #[arg(long, conflicts_with = "rollback")]
    commit: bool,
    #[arg(long)]
    rollback: bool,
  },
  /// 在线轮换控制面静态凭据主密钥（secrets.key）。
  Rekey(core_rekey::RekeyArgs),
  /// 查看控制面的候选地址。
  Addresses,
  /// 立即检查控制面有没有新构建。
  Check,
  /// 回滚控制面镜像到上一版或指定标签，可选同步恢复升级前数据库热快照。
  Rollback(exec_guard::CoreRollbackArgs),

  /// 控制面自己的日志。例：`wharf ops core logs --since 1h --errors`。
  Logs(LogArgs),
}

#[derive(Subcommand)]
pub enum CoreSnapshotCmd {
  /// 列出本机热快照和离线恢复步骤。
  List,
  /// 立即创建一份本机热快照。
  Create {
    #[arg(long)]
    reason: Option<String>,
  },
  /// 删除指定的本机热快照。
  Rm { id: String },
}

#[derive(Args)]
pub struct DeployOps {
  /// 新建时跳过服务默认值。
  #[arg(long)]
  pub no_defaults: bool,
  #[command(flatten)]
  pub runtime: Box<runtime_options::RuntimeOptions>,
  /// 启动前等待，写作 KEY=service:NAME、KEY=tcp:NAME.PORT 或 KEY=dns:HOST。
  #[arg(long, conflicts_with = "clear_wait_for")]
  pub add_wait_for: Vec<String>,
  #[arg(long, conflicts_with = "clear_wait_for")]
  pub rm_wait_for: Vec<String>,
  #[arg(long)]
  pub clear_wait_for: bool,
  #[arg(long, conflicts_with = "unset_wait_for_timeout")]
  pub wait_for_timeout: Option<u32>,
  #[arg(long)]
  pub unset_wait_for_timeout: bool,
  /// 声明服务托管目录中的日志文件，可多次使用。
  #[arg(long, conflicts_with = "clear_extra_logs")]
  pub add_extra_log: Vec<String>,
  #[arg(long, conflicts_with = "clear_extra_logs")]
  pub rm_extra_log: Vec<String>,
  #[arg(long)]
  pub clear_extra_logs: bool,
  /// 优雅停机等待秒数（1 到 600），0 恢复 Docker 默认。
  #[arg(long)]
  pub stop_grace: Option<u32>,
  /// 停机信号，例如 SIGINT。空字符串恢复镜像默认。
  #[arg(long)]
  pub stop_signal: Option<String>,
  /// 部署前执行的初始化命令。空字符串清除命令和超时。
  #[arg(long)]
  pub init_cmd: Option<String>,
  /// 初始化超时秒数（10 到 1800），0 恢复默认 300 秒。
  #[arg(long)]
  pub init_timeout: Option<u32>,
  #[arg(long, conflicts_with = "stop_grace")]
  pub unset_stop_grace: bool,
  #[arg(long, conflicts_with = "stop_signal")]
  pub unset_stop_signal: bool,
  #[arg(long, conflicts_with = "init_cmd")]
  pub unset_init_cmd: bool,
  #[arg(long, conflicts_with_all = ["no_lan", "inherit_lan"])]
  pub lan: bool,
  #[arg(long, conflicts_with = "inherit_lan")]
  pub no_lan: bool,
  #[arg(long)]
  pub inherit_lan: bool,
  #[arg(long, value_name = "NAME=IP")]
  pub add_extra_host: Vec<String>,
  #[arg(long, value_name = "NAME")]
  pub rm_extra_host: Vec<String>,
  #[arg(long, conflicts_with = "no_self_refs")]
  pub self_refs: bool,
  #[arg(long)]
  pub no_self_refs: bool,
  #[arg(long, value_name = "NAME[=internal]")]
  pub add_network: Vec<String>,
  #[arg(long, value_name = "NAME")]
  pub rm_network: Vec<String>,
  #[arg(long, conflicts_with = "no_compose_env")]
  pub compose_env: bool,
  #[arg(long)]
  pub no_compose_env: bool,
  #[arg(long, value_name = "HOST_PATH:/TARGET[:ro|:rw]")]
  pub add_host_volume: Vec<String>,
  #[arg(long, value_name = "TARGET")]
  pub rm_host_volume: Vec<String>,
  #[arg(long, conflicts_with = "unset_user")]
  pub user: Option<String>,
  #[arg(long)]
  pub unset_user: bool,
  #[arg(long, value_name = "NAME=UID:GID|auto")]
  pub volume_owner: Vec<String>,
  #[arg(long, value_name = "NAME")]
  pub unset_volume_owner: Vec<String>,
  #[arg(long, conflicts_with = "no_use_egress")]
  pub use_egress: bool,
  #[arg(long)]
  pub no_use_egress: bool,
}

/// 看日志的公共参数。
#[derive(Args, Clone)]
pub struct LogArgs {
  /// 最多输出多少行（`--errors` 时是多少种报错）。
  #[arg(long, default_value_t = 200)]
  pub tail: u32,
  /// 只看这段时间内的：30m、2h、3d，或 RFC 3339 时间。
  #[arg(long)]
  pub since: Option<String>,
  /// 只看含这个关键字的行，不分大小写。筛选时在最近 5000 行里找。
  #[arg(long)]
  pub grep: Option<String>,
  /// 只看报错，同一种报错合成一条，带次数和首末时间。
  #[arg(long)]
  pub errors: bool,
  /// 每行最多多少字符，超出截断（筛选时默认 500）。
  #[arg(long)]
  pub max_line: Option<usize>,
  #[command(flatten)]
  pub filters: Box<log_options::LogOptions>,
}

#[derive(Subcommand)]
pub enum WaitCmd {
  /// 服务按配置在运行、健康检查通过（没配就不看），而且容器是当前配置；停止的服务等到它停下。
  /// 例：`wharf wait service blog --timeout 5m`。
  Service {
    name: String,
    /// 最多等多久：90s、10m、1h。
    #[arg(long, default_value = "10m")]
    timeout: String,
  },
  /// 域名从解析到容器各层都通（和 `wharf doctor <域名>` 一样的检查）。
  Route {
    hostname: String,
    #[arg(long, default_value = "10m")]
    timeout: String,
  },
  /// 等 agent 在线，且网关、链路和运行中的容器正常。
  Server {
    name: String,
    #[arg(long)]
    online_only: bool,
    #[arg(long, default_value = "10m")]
    timeout: String,
  },
  /// 等公共 DNS 解析生效。
  Dns {
    hostname: String,
    #[arg(long)]
    all: bool,
    #[arg(long, default_value = "10m")]
    timeout: String,
  },
  /// 等 HTTPS 证书可用。
  Cert {
    hostname: String,
    #[arg(long, default_value = "10m")]
    timeout: String,
  },
  /// “需要注意”里没有事了；给了 `--subject` 只看这一个对象（名字或 `service/blog` 这种写法）。
  Clear {
    #[arg(long)]
    subject: Option<String>,
    /// 连同 Info 级提示和已确认项一起等清零。
    #[arg(long)]
    strict: bool,
    #[arg(long, default_value = "10m")]
    timeout: String,
  },
}

/// 从代码构建：本机目录或 git 仓库，加上构建选项。
#[derive(Args, Clone, Default)]
pub struct BuildArgs {
  /// 本机代码目录：打包上传，在服务器上构建（Python、Node、Go、静态站点自动识别，有 Dockerfile 就用）。
  #[arg(long)]
  pub dir: Option<std::path::PathBuf>,
  /// git 仓库（https 地址），在服务器上拉代码构建。
  #[arg(long)]
  pub git: Option<String>,
  /// git 的分支、标签或 commit，默认 main。
  #[arg(long = "ref", visible_alias = "git-ref")]
  pub git_ref: Option<String>,
  /// 私有仓库：保存访问 token 的密钥名（先 `wharf secret set`）。
  /// GitHub 私有仓库不给时，沿用控制面已有的 GITHUB_TOKEN。
  #[arg(long)]
  pub git_token_secret: Option<String>,
  /// 私有 Git 仓库的 HTTP 认证用户名。
  #[arg(long)]
  pub git_user: Option<String>,
  /// 用本机 gh 的登录写入或覆盖控制面 GITHUB_TOKEN。
  #[arg(long, requires = "git", conflicts_with = "git_token_secret")]
  pub sync_gh_token: bool,
  #[command(flatten)]
  pub opts: BuildOpts,
}

/// 怎么构建：代码里的 Dockerfile、Wharf 里保存的 Dockerfile，或内置模板。
#[derive(Args, Clone, Default)]
pub struct BuildOpts {
  /// 代码里的子目录，作为构建目录。
  #[arg(long)]
  pub path: Option<String>,
  /// 代码里的 Dockerfile 路径（相对构建目录）。不给时有 Dockerfile 就用，没有就用模板。
  #[arg(long)]
  pub dockerfile: Option<String>,
  /// 本机的 Dockerfile 文件，内容存进 Wharf（代码里不用放 Dockerfile）。
  #[arg(long, conflicts_with_all = ["dockerfile", "template", "base", "start", "start_file", "install"])]
  pub dockerfile_file: Option<std::path::PathBuf>,
  /// 内置模板，`auto` 表示按文件识别。
  #[arg(long, value_parser = ["auto", "python", "node", "go", "static"])]
  pub template: Option<String>,
  /// 内置模板的基础镜像，例如 `python:3.12-slim`。
  #[arg(long)]
  pub base: Option<String>,
  /// 覆盖内置模板安装依赖的命令（Python、Node），例如 `npm ci && npm run build`。
  #[arg(long)]
  pub install: Option<String>,
  /// 内置模板的启动命令，监听端口用 `$PORT`，例如 `python run.py`。
  #[arg(long, conflicts_with = "start_file")]
  pub start: Option<String>,
  /// 启动脚本文件（多行 shell），内容存进 Wharf。
  #[arg(long)]
  pub start_file: Option<std::path::PathBuf>,
  /// 只打印会用的 Dockerfile，不部署（只支持本机目录）。
  #[arg(long)]
  pub print_dockerfile: bool,
  /// 构建参数 `KEY=VALUE`（可重复，增量写入；禁止引用密钥占位符）。
  #[arg(long = "build-arg", visible_alias = "add-build-arg")]
  pub build_arg: Vec<String>,
  /// 移除一个构建参数。
  #[arg(
    long = "rm-build-arg",
    visible_alias = "unset-build-arg",
    conflicts_with = "clear_build_args"
  )]
  pub rm_build_arg: Vec<String>,
  /// 清空全部构建参数。
  #[arg(
    long = "clear-build-args",
    conflicts_with_all = ["build_arg", "rm_build_arg"]
  )]
  pub clear_build_args: bool,
  /// 多阶段 Dockerfile 的目标阶段（`docker build --target`）。
  #[arg(
    long,
    conflicts_with_all = [
      "unset_target",
      "template",
      "base",
      "install",
      "start",
      "start_file"
    ]
  )]
  pub target: Option<String>,
  /// 清除多阶段构建目标阶段。
  #[arg(long, conflicts_with = "target")]
  pub unset_target: bool,
  /// 构建期密钥 `ID=密钥名` 或 `密钥名`（BuildKit `--secret`，可重复，增量写入）。
  #[arg(long = "build-secret", visible_alias = "add-build-secret")]
  pub build_secret: Vec<String>,
  /// 按 BuildKit secret id 移除构建期密钥。
  #[arg(
    long = "rm-build-secret",
    visible_alias = "unset-build-secret",
    conflicts_with = "clear_build_secrets"
  )]
  pub rm_build_secret: Vec<String>,
  /// 清空全部构建期密钥。
  #[arg(
    long = "clear-build-secrets",
    conflicts_with_all = ["build_secret", "rm_build_secret"]
  )]
  pub clear_build_secrets: bool,
  /// 构建完成后推送到目标镜像仓库（如 `ghcr.io/org/app` 或 `ghcr.io/org/app:prod`）。
  #[arg(long = "push-to", conflicts_with = "unset_push_to")]
  pub push_to: Option<String>,
  /// 清除构建后推送目标。
  #[arg(long = "unset-push-to", conflicts_with = "push_to")]
  pub unset_push_to: bool,
}

#[derive(Args, Clone, Default)]
pub struct DnsVerifyFlags {
  /// 写入路由 DNS 前始终预验目标网关。
  #[arg(long, conflicts_with = "no_verify_before_dns")]
  verify_before_dns: bool,
  /// 写入路由 DNS 前跳过目标网关预验。
  #[arg(long)]
  no_verify_before_dns: bool,
}

impl DnsVerifyFlags {
  fn mode(&self) -> Option<bool> {
    self
      .verify_before_dns
      .then_some(true)
      .or(self.no_verify_before_dns.then_some(false))
  }
}

// 修改类命令共用：生成计划后是否直接执行。
// 用普通注释：文档注释会被 clap 当成没写说明的子命令（例如 `rm`）的说明。
#[derive(Args, Clone, Default)]
pub struct ApplyFlags {
  /// 生成计划后直接执行并等待结束。有高风险项时仍需要 `--confirm`。
  #[arg(long)]
  pub apply: bool,
  /// 省略计划和执行记录中较大的内容。
  #[arg(long)]
  pub brief: bool,
  /// 和 `--apply` 一起用：确认高风险项。
  #[arg(long)]
  pub confirm: Vec<String>,
  #[command(flatten)]
  pub dns_verify: DnsVerifyFlags,
  /// 计划备注，随计划保存，执行时记进操作记录。
  #[arg(long)]
  pub note: Option<String>,
  /// 和 `--apply` 一起用：带保险执行，须在此窗口内确认（如 180s、3m），否则自动回滚。
  #[arg(long, requires = "apply")]
  pub confirm_within: Option<String>,
  /// 和 `--apply` 一起用：遇锁冲突时排队等待最多多少秒（1～600）。
  #[arg(long, requires = "apply")]
  pub wait_lock: Option<u64>,
  #[arg(skip)]
  pub(crate) skip_snapshot: bool,
}

impl ApplyFlags {
  pub(crate) fn check_read_only(
    &self,
  ) -> Result<(), wharf_api_types::ApiError> {
    if self.apply
      || self.note.is_some()
      || !self.confirm.is_empty()
      || self.confirm_within.is_some()
      || self.wait_lock.is_some()
    {
      return Err(
        wharf_api_types::ApiError::invalid("没有指定要修改的配置项")
          .with_hint(
            "去掉计划参数可只读查看当前配置，或传入要修改的参数",
          ),
      );
    }
    Ok(())
  }
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // 命令行参数，只解析一次
pub enum ServerCmd {
  /// 发现云服务器、申请实例或更换公网 IP。
  #[command(subcommand)]
  Cloud(CloudCmd),
  /// 查看云端状态，或预览开机、关机、重启。
  Power {
    server: String,
    #[command(subcommand)]
    command: PowerCmd,
  },
  /// 实时查看入站规则，按列表选择并预览变更。
  Firewall {
    server: String,
    #[command(subcommand)]
    command: FirewallCmd,
  },
  /// 在线轮换服务器的 agent 通信密钥。
  RotateKey {
    name: String,
  },
  /// 从指定服务器探测一个目标。只返回响应头和诊断结果，禁止探测云元数据地址。
  Probe(probe::ServerProbeArgs),
  /// 查看最近一次系统更新的状态，或开始安装更新。
  Apt {
    name: String,
    /// 开始安装系统更新。
    #[arg(long)]
    apply: bool,
    /// 预览或安装仅安全更新。
    #[arg(long)]
    security_only: bool,
  },
  /// 列出宿主机目录。
  Dirs {
    name: String,
    #[arg(default_value = "/")]
    path: String,
  },
  /// 把宿主机目录打包并上传到控制面。
  Pack {
    name: String,
    path: String,
    /// 为这个服务记住代码来源目录。
    #[arg(long)]
    service: Option<String>,
  },
  /// 查看或管理宿主机终端会话。
  Sessions {
    name: String,
    /// 结束指定会话。
    #[arg(long, conflicts_with = "rename")]
    end: Option<String>,
    /// 给会话改名，依次传旧名和新名。
    #[arg(long, num_args = 2, value_names = ["旧名", "新名"])]
    rename: Option<Vec<String>>,
  },
  /// 查看宿主机程序。
  HostUnits {
    name: String,
  },
  /// 查看状态或启停、重启允许操作的宿主机程序（系统关键服务受保护禁止操作）。
  HostUnit {
    name: String,
    #[command(subcommand)]
    action: server::HostUnitCmd,
  },
  /// 查看一个宿主机程序的日志。
  HostLogs {
    name: String,
    unit: String,
    #[arg(long, default_value_t = 200)]
    lines: u32,
  },
  /// 监视一个宿主机程序。
  WatchUnit {
    name: String,
    unit: String,
    /// 取消监视。
    #[arg(long)]
    off: bool,
    #[arg(long, conflicts_with = "off")]
    on: bool,
  },
  /// 查看单台服务器的服务、网关和 agent 最近 10 分钟平均资源用量。
  Usage {
    name: String,
  },
  /// 查看服务器本周期的流量。
  Traffic {
    name: String,
  },

  /// 设置服务器备注，直接生效。
  Note {
    name: String,
    #[command(flatten)]
    args: note::NoteArgs,
  },
  /// 本机监听端口和容器风险。
  Exposure {
    name: String,
    #[arg(long)]
    refresh: bool,
    /// 标为正常，多个端口用逗号分隔，如 tcp/8080,udp/8080。
    #[arg(long, conflicts_with = "unack")]
    ack: Option<String>,
    /// 取消确认，多个端口用逗号分隔。
    #[arg(long)]
    unack: Option<String>,
  },
  List(list_filters::ServerFilters),
  Show {
    name: String,
  },
  /// 登记服务器并给出 agent 加入命令。
  Add {
    name: String,
    /// 已加入的服务器重新生成加入命令（换机器、重装 agent 时）。
    #[arg(long)]
    rejoin: bool,
    /// agent 连接控制面用的地址，例如 https://wharf.example.com。不给时用控制面的启动配置。
    #[arg(long)]
    core_url: Option<String>,
    /// agent 镜像，国内机器可以换成镜像站地址。
    #[arg(long)]
    agent_image: Option<String>,
  },
  /// 修改服务器设置。
  Set {
    #[command(flatten)]
    task_limits: runtime_options::ServerTaskLimitEdits,
    name: String,
    #[arg(long, value_parser = ["cn", "overseas"])]
    region: Option<String>,
    /// 覆盖 agent 探测的公网 IP；传空字符串清除。
    #[arg(long)]
    public_ip: Option<String>,
    /// 镜像源，例如 `docker.io=docker.1ms.run,docker.m.daocloud.io`，可以多次使用。
    #[arg(long)]
    mirror: Vec<String>,
    #[arg(long, conflicts_with = "clear_mirrors")]
    rm_mirror: Vec<String>,
    /// 清空全部镜像源。
    #[arg(long)]
    clear_mirrors: bool,
    /// 有镜像源时不再尝试原地址。
    #[arg(long)]
    mirrors_only: Option<bool>,
    /// 手动指定内网地址（没有组网工具、机器之间内网直通时用）；传空字符串恢复自动检测。
    #[arg(long)]
    private_ip: Option<String>,
    /// 内网地址所在网络：lan（普通内网，明文）或 overlay（WireGuard 等加密组网）。
    #[arg(long, value_parser = ["lan", "overlay"])]
    network: Option<String>,
    /// 接入方式：tailscale（没装时由 Wharf 装 Tailscale 容器并加入）、lan（要 --private-ip）、
    /// public（不用内网地址，网关一律走反向隧道）、auto（按检测到的地址推断）。
    #[arg(long, value_parser = ["tailscale", "lan", "public", "auto"])]
    mode: Option<String>,
    /// 额外绑定的局域网地址（私有网段），可以多次使用；服务端口也绑到这些地址上。
    /// 可选地址见 `wharf server show <name>` 里 agent 上报的 lan_ips。
    #[arg(long, visible_alias = "add-lan-ip")]
    lan_ip: Vec<String>,
    #[arg(long, conflicts_with = "clear_lan_ips")]
    rm_lan_ip: Vec<String>,
    /// 清空额外绑定的局域网地址。
    #[arg(long)]
    clear_lan_ips: bool,
    /// 构建时传给内置模板的参数 `KEY=VALUE`（国内机器配 PIP_INDEX_URL、GOPROXY），可以多次使用。
    #[arg(long, visible_alias = "add-build-env")]
    build_env: Vec<String>,
    #[arg(
      long,
      visible_alias = "unset-build-env",
      conflicts_with = "clear_build_env"
    )]
    rm_build_env: Vec<String>,
    /// 清空构建参数。
    #[arg(long)]
    clear_build_env: bool,
    /// 拉代码时用的 HTTP 代理，例如 `http://100.x.x.x:8118`；传空字符串清除。设了 `--via` 时不用它。
    #[arg(long)]
    git_proxy: Option<String>,
    /// 拉镜像时 dockerd 用的 HTTP 代理，例如 `http://100.x.x.x:8118`；镜像源和内网直连。
    /// apply 时改宿主机的 daemon.json 并重启 dockerd（开启 live-restore，容器不停）；传空字符串清除。
    /// 设了 `--via` 时不用它。
    #[arg(long)]
    pull_proxy: Option<String>,
    /// 这台提供出口，以及经它出去的规则：`all`（除内网外全部），或逗号分隔的预置分组和域名，
    /// 例如 `github,cloudflare,*.example.com`（分组见 `wharf network egress presets`）；`off` 关闭。
    #[arg(long)]
    egress: Option<String>,
    /// 经哪台的出口出去：本机起分流代理，拉镜像、构建、拉代码按那台的规则分流，出口连不上时直连；
    /// 传空字符串清除。
    #[arg(long)]
    via: Option<String>,
    /// 匹配出口规则的请求在所有出口失败时返回错误。
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    strict: Option<bool>,
    /// 增加或替换命名分组，如 internal=example.com,*.example.com。
    #[arg(long)]
    egress_group: Vec<String>,
    /// 删除命名分组。
    #[arg(long)]
    rm_egress_group: Vec<String>,
    /// 自建 Tailscale 容器发布的子网 CIDR，可重复。
    #[arg(long, conflicts_with = "clear_tailscale_routes")]
    tailscale_route: Vec<String>,
    /// 清除自建 Tailscale 容器发布的子网。
    #[arg(long)]
    clear_tailscale_routes: bool,
    /// 代替 `https://github.com/` 拉代码的地址，例如 `https://gh.example.com/[[MIRROR_TOKEN]]`；
    /// 可以引用密钥；传空字符串清除。
    #[arg(long)]
    github_mirror: Option<String>,
    /// 宿主机交互终端的默认登录用户。传空字符串恢复 root。
    #[arg(long)]
    shell_user: Option<String>,
    /// 是否允许从页面打开宿主机终端。用 token 只能关（false），打开要在页面上操作。
    #[arg(long)]
    host_terminal: Option<bool>,
    /// 是否允许通过 API 在宿主机执行命令。用 token 只能关（false），打开要在页面上操作。
    #[arg(long)]
    host_exec: Option<bool>,
    /// 是否允许通过 API 操作特权与未纳管容器。用 token 只能关（false），打开要在页面上操作。
    #[arg(long)]
    host_docker: Option<bool>,
    /// 是否允许通过 API 操作宿主机系统配置。用 token 只能关（false），打开要在页面上操作。
    #[arg(long)]
    host_system: Option<bool>,
    /// 每月出站流量额度（GB），只用于显示用了多少；0 清除。
    #[arg(long)]
    traffic_quota_gb: Option<u32>,
    /// 流量每月几号重置（1 到 28，北京时间）；0 清除（按 1 号）。
    #[arg(long)]
    traffic_reset_day: Option<u8>,
    /// 服务器续费日（YYYY-MM-DD，北京时间）；传空字符串清除。
    #[arg(long)]
    renew_at: Option<String>,
    /// agent 内存上限，例如 256M、1G 或 none（不限）。默认 256 MiB，应用时无需重启 agent。
    #[arg(long, value_parser = top::parse_agent_memory)]
    agent_memory: Option<String>,
    #[arg(long, conflicts_with = "public_ip")]
    unset_public_ip: bool,
    #[arg(long, conflicts_with = "private_ip")]
    unset_private_ip: bool,
    #[arg(long, conflicts_with = "git_proxy")]
    unset_git_proxy: bool,
    #[arg(long, conflicts_with = "pull_proxy")]
    unset_pull_proxy: bool,
    #[arg(long, conflicts_with = "via")]
    unset_via: bool,
    #[arg(long, conflicts_with = "github_mirror")]
    unset_github_mirror: bool,
    #[arg(long, conflicts_with = "renew_at")]
    unset_renew_at: bool,
    #[arg(long, conflicts_with = "traffic_quota_gb")]
    unset_traffic_quota: bool,
    #[arg(long, conflicts_with = "traffic_reset_day")]
    unset_traffic_reset_day: bool,
    #[arg(long, conflicts_with = "agent_memory")]
    unset_agent_memory: bool,
    /// 后台传输限速，例如 3M 或 500K。
    #[arg(long)]
    bg_bwlimit: Option<String>,
    #[arg(long, conflicts_with = "bg_bwlimit")]
    unset_bg_bwlimit: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 生成加入命令，机器上线后预览基线与网络配置。
  Onboard {
    name: String,
    #[arg(long)]
    copy_from: String,
    #[arg(long, value_parser = ["auto", "tailscale", "lan", "public"])]
    network: Option<String>,
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=600))]
    wait_online: u64,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 改名并更新现有配置中的机器引用。
  Rename {
    name: String,
    to: String,
  },
  /// 删除服务器（上面不能还有服务和网关）。
  Rm {
    name: String,
    /// 报废机离线时撤销接入，保留配置及历史。
    #[arg(long)]
    force: bool,
    /// 确认执行预览中的强制退役。
    #[arg(long, requires = "force")]
    apply: bool,
  },
  /// 机器基线：不带设置参数时立即检查并列出差异；带参数时修改基线，--apply 时纠正。
  /// 有差异时只加 --apply 也会纠正。不管 ssh 和防火墙。
  Baseline {
    name: String,
    /// 时区，例如 Asia/Shanghai；传空字符串不再管。
    #[arg(long)]
    timezone: Option<String>,
    /// 没有 swap 时建一个这么大的 /swapfile（GB）；0 不再管。
    #[arg(long)]
    swap_gb: Option<u32>,
    /// 内核参数 `KEY=VALUE`，例如 net.ipv4.tcp_congestion_control=bbr，可以多次使用；值为空不再管。
    #[arg(long)]
    sysctl: Vec<String>,
    /// 容器日志轮转：单个文件上限和保留个数，例如 `20m:3`；传空字符串不再管。
    #[arg(long)]
    docker_log: Option<String>,
    /// journald 日志总上限，例如 500M；传空字符串不再管。
    #[arg(long)]
    journal_max: Option<String>,
    /// 自动安装安全更新：on、off，或 none 不再管。
    #[arg(long, value_parser = ["on", "off", "none"])]
    security_updates: Option<String>,
    /// 从另一台服务器复制整份基线。
    #[arg(long)]
    copy_from: Option<String>,
    #[arg(long, conflicts_with = "timezone")]
    unset_timezone: bool,
    #[arg(long, conflicts_with = "swap_gb")]
    unset_swap: bool,
    #[arg(long, conflicts_with = "docker_log")]
    unset_docker_log: bool,
    #[arg(long, conflicts_with = "journal_max")]
    unset_journal_max: bool,
    #[arg(long)]
    unset_sysctl: Vec<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 升级 agent 到和控制面相同的版本：拉新镜像，换掉 agent 容器，新 agent 连不上就恢复旧的。
  Upgrade {
    /// 服务器名；不给时用 `--all`。
    name: Option<String>,
    /// 升级全部版本落后的在线服务器，一台接一台。
    #[arg(long, conflicts_with = "name")]
    all: bool,
  },
  /// 删除没有容器在用的镜像和构建缓存，腾出磁盘。
  Prune {
    name: String,
    /// 只读预览可清理对象与预估释放空间，不执行删除。
    #[arg(long)]
    dry_run: bool,
    /// 保留最近 N 天内创建的镜像和构建缓存（0 到 3650）。
    #[arg(long)]
    keep_days: Option<u32>,
    /// 只清理镜像或只清理构建缓存。
    #[arg(long, value_enum)]
    only: Option<server::PruneOnly>,
    /// 显式清理超过指定天数的恢复留底，0 表示全部。
    /// 用 wharf data cleanup --kind restore_backup 可单独查看。
    #[arg(long)]
    restore_days: Option<u32>,
  },
  /// 查看或精准点删单台服务器上的本地镜像。
  #[command(subcommand)]
  Image(server::ServerImageCmd),
  /// 查看宿主机与全容器实时监听端口归属全景表（含回环、内网和公网）。
  Ports(server::PortsArgs),
  /// 按容量余量推荐适合新建服务的服务器。
  Recommend(server::RecommendArgs),
  /// 宿主机信息：系统版本、待装更新、docker 和日志占用。
  Host {
    name: String,
  },
  /// 磁盘占用排行：每个服务的数据目录、容器日志、数据卷（每天测一次），从大到小。
  /// 镜像、构建缓存和系统日志看 `wharf server host`。
  Disk {
    name: String,
    /// 现在就测一次（要遍历文件，可能要几分钟）。
    #[arg(long)]
    measure: bool,
  },
  /// 这台机器上 agent 自己的日志。例：`wharf server logs home --errors`。
  Logs {
    name: String,
    #[command(flatten)]
    logs: LogArgs,
  },
}

#[derive(Subcommand)]
// 只在启动时解析一次，变体大小无所谓。
#[allow(clippy::large_enum_variant)]
pub enum ServiceCmd {
  /// 在当前 TTY 打开容器终端。
  Shell {
    name: String,
    #[arg(long)]
    container: Option<String>,
  },
  /// 查看或同步服务环境变量。
  Env(env_sync::ServiceEnvArgs),
  /// 查看、新增或删除声明式服务关联（仅用于提示，不重建容器）。
  Link(commands::service_link::ServiceLinkArgs),
  /// 从服务容器的网络探测一个目标。
  Probe(probe::ServiceProbeArgs),
  /// 查看服务的代码包来自哪台服务器的哪个目录。
  Origin {
    name: String,
  },
  /// 删除未纳管的容器或 Compose 项目。
  UnmanagedRemove {
    server: String,
    #[arg(
      long,
      required_unless_present = "container",
      conflicts_with = "container"
    )]
    project: Option<String>,
    #[arg(long)]
    container: Option<String>,
    /// 同时删除具名数据卷。
    #[arg(long)]
    volumes: bool,
  },

  /// 忽略未纳管容器的通知和待处理提示，用 --undo 取消忽略。
  UnmanagedIgnore {
    server: String,
    #[arg(
      long,
      required_unless_present = "container",
      conflicts_with = "container"
    )]
    project: Option<String>,
    #[arg(long)]
    container: Option<String>,
    #[arg(long)]
    undo: bool,
  },
  /// 列出、添加或删除日志关键字告警。--off 关闭全部。
  LogAlert {
    name: String,
    #[arg(long)]
    off: bool,
    #[command(flatten)]
    apply: ApplyFlags,
    #[command(subcommand)]
    action: Option<service_checks::LogAlertCmd>,
  },
  /// 设置宿主机端口探测。默认检查 TCP，UDP 需要提供 DNS 或自定义报文。
  PortCheck(service_checks::PortArgs),
  /// 设置服务心跳。启停时重新部署以添加或移除 WHARF_HEARTBEAT_URL。
  Heartbeat(service_checks::HeartbeatArgs),

  /// 服务的时间线：部署、备份、任务、自动重启、告警、操作记录。
  Timeline {
    name: String,
    #[arg(long, default_value_t = 50)]
    limit: u32,
    /// 只看这个毫秒时间戳之前的（上一页返回的 next_before）。
    #[arg(long)]
    before: Option<i64>,
  },
  List(list_filters::ServiceFilters),
  Show {
    name: String,
    /// 显示完整的心跳报到地址。
    #[arg(long)]
    reveal: bool,
  },
  /// 在服务的运行容器内执行一次非交互命令。
  Exec {
    name: String,
    /// Compose 子容器名；只有一个运行容器时可省略。
    #[arg(long)]
    container: Option<String>,
    #[command(flatten)]
    args: exec_command::ExecArgs,
    #[arg(last = true, required_unless_present = "script")]
    command: Vec<String>,
  },
  /// 查看服务容器的脱敏运行态诊断卡（绝不返回环境变量明文）。
  Inspect {
    name: String,
    /// Compose 子容器名；不填则显示全部容器。
    #[arg(long)]
    container: Option<String>,
  },
  /// 启动共享目标容器网络命名空间的只读临时排障容器。
  Debug {
    name: String,
    /// Compose 子容器名；只有一个运行容器时可省略。
    #[arg(long)]
    container: Option<String>,
    /// 自定义调试镜像（默认 nicolaka/netshoot:latest）。
    #[arg(long)]
    image: Option<String>,
    /// 以只读方式挂载服务托管数据目录到 /data。
    #[arg(long)]
    mount_data: bool,
    /// 执行超时秒数（1～120，默认 30）。
    #[arg(long)]
    timeout: Option<u32>,
    /// 在排障容器中执行的命令（留空默认输出网卡与监听端口）。
    #[arg(last = true)]
    command: Vec<String>,
  },
  /// 查看或修改服务展示元数据（展示名、分组、隐藏标记、主域名，命中配置快路零重建）。
  Set {
    name: String,
    /// 自定义展示名称（1～64 个非控制字符）。
    #[arg(long, conflicts_with = "unset_display_name")]
    display_name: Option<String>,
    /// 清除展示名称。
    #[arg(long)]
    unset_display_name: bool,
    /// 服务分组名（1～40 个非控制字符）。
    #[arg(long, conflicts_with = "unset_group")]
    group: Option<String>,
    /// 清除服务分组。
    #[arg(long)]
    unset_group: bool,
    /// 在首页默认折叠隐藏该服务。
    #[arg(long, conflicts_with = "no_hidden")]
    hidden: bool,
    /// 取消隐藏该服务。
    #[arg(long)]
    no_hidden: bool,
    /// 设为主域名（服务有多个域名时优先展示）。
    #[arg(long, conflicts_with = "unset_primary_domain")]
    primary_domain: Option<String>,
    /// 清除主域名设置。
    #[arg(long)]
    unset_primary_domain: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 预览展开后的 Compose，密钥自动打码。
  Render {
    name: String,
  },
  /// 查看或修改服务的定时重启。
  RestartSchedule {
    name: String,
    #[arg(long, conflicts_with = "off")]
    cron: Option<String>,
    #[arg(long, action = clap::ArgAction::Set, conflicts_with = "off")]
    skip_if_stopped: Option<bool>,
    #[arg(long, conflicts_with_all = ["off", "unset_catch_up"])]
    catch_up: Option<u32>,
    #[arg(long, conflicts_with = "off")]
    unset_catch_up: bool,
    #[arg(long)]
    off: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 为已停止且依赖可核实的服务生成改名计划。
  Rename {
    source: String,
    target: String,
  },
  /// 克隆服务，生成保持停止的计划。
  Clone {
    source: String,
    target: String,
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    copy_data: bool,
  },
  /// 导出普通 Compose 和所需变量、文件清单。
  ExportCompose {
    name: String,
    /// 将 YAML 写入新文件。
    #[arg(short, long)]
    output: Option<std::path::PathBuf>,
  },
  /// 看日志。可以给多个服务，按时间合在一起看。支持按时间、关键字筛和用 `--errors` 合并同类报错。
  /// 例：`wharf service logs blog --since 2h --errors`、`wharf service logs blog --grep timeout --tail 50`。
  Logs {
    /// 服务名，可给 1～10 个。
    #[arg(required = true, num_args = 1..=10)]
    names: Vec<String>,
    /// 仅看这个已声明的日志文件。
    #[arg(long, conflicts_with_all = ["follow", "container", "previous", "previous_list"])]
    file: Option<String>,
    /// 仅看指定 Compose 子容器。
    #[arg(long, conflicts_with_all = ["previous", "previous_list"])]
    container: Option<String>,
    /// 查看第 N 份重建前日志，缺省为最近一份。
    #[arg(long, num_args = 0..=1, default_missing_value = "1", conflicts_with = "follow")]
    previous: Option<u32>,
    /// 列出当前服务留存的重建前日志。
    #[arg(long, conflicts_with_all = ["follow", "previous", "until", "exclude", "regex", "after_context", "before_context", "context", "where_exprs", "cols"])]
    previous_list: bool,
    /// 最多输出多少行（`--errors` 时是多少种报错）。
    #[arg(long, default_value_t = 200)]
    tail: u32,
    /// 持续输出单个服务的新日志，Ctrl-C 结束。不能与时间范围、关键字、报错筛选或行长限制同用。
    #[arg(short, long, conflicts_with_all = ["since", "grep", "errors", "max_line", "until", "exclude", "regex", "after_context", "before_context", "context", "where_exprs", "cols"])]
    follow: bool,
    /// 只看这段时间内的：30m、2h、3d，或 RFC 3339 时间。
    #[arg(long)]
    since: Option<String>,
    /// 只看含这个关键字的行，不分大小写。单服务筛选时在最近 5000 行里找。
    #[arg(long)]
    grep: Option<String>,
    /// 只看报错（error、exception、panic、failed 等），同一种报错只是 id、耗时不同的合成一条，带次数和首末时间。
    #[arg(long)]
    errors: bool,
    /// 每行最多多少字符，超出截断（筛选时默认 500）。
    #[arg(long)]
    max_line: Option<usize>,
    #[command(flatten)]
    filters: Box<log_options::LogOptions>,
  },
  /// 列出服务数据目录（`/srv/<服务>/`）里的文件。例：`wharf service files blog config`。
  #[command(args_conflicts_with_subcommands = true)]
  Files {
    #[command(subcommand)]
    cmd: Option<files::FilesCmd>,
    name: Option<String>,
    path: Option<String>,
  },
  /// 从服务数据目录下载一个文件。例：`wharf service download blog config/app.ini -o app.ini`。
  Download {
    name: String,
    /// 数据目录下的相对路径。
    path: String,
    /// 存到哪里，不给时用文件名存在当前目录；`-` 输出到标准输出。
    #[arg(short, long)]
    output: Option<String>,
    /// 本地目标文件已存在时强制覆盖。
    #[arg(short, long)]
    force: bool,
  },
  /// 上传一个本机文件到服务数据目录，已有的会被覆盖（最大 100 MB）。需要 exec 权限。
  /// 例：`wharf service upload blog ./app.ini config/app.ini`。
  Upload {
    name: String,
    /// 本机文件。
    local: std::path::PathBuf,
    /// 数据目录下的相对路径。
    path: String,
  },
  /// 查看或结束服务容器的终端会话（`--end` 结束全部，`--end <容器或组件>` 结束单个）。
  Sessions {
    name: String,
    /// 结束容器终端会话；不填目标时结束该服务全部活跃会话。需要 exec 权限。
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    end: Option<String>,
  },
  /// 部署历史。
  History {
    name: String,
  },
  /// 设置备注，直接生效。
  Note {
    name: String,
    #[command(flatten)]
    args: note::NoteArgs,
  },
  /// 停止：容器保留但不运行，之后部署也保持停止。生成计划。
  Stop {
    #[arg(required_unless_present = "tag")]
    name: Option<String>,
    /// 按标签选服务，只生成计划。
    #[arg(long, conflicts_with_all = ["name", "apply"])]
    tag: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 进入、查询、执行修复命令或退出修复模式。
  Repair {
    name: String,
    #[arg(long, conflicts_with_all = ["exit", "command", "timeout"])]
    status: bool,
    #[arg(long, conflicts_with_all = ["command", "timeout"])]
    exit: bool,
    #[arg(long, requires = "command")]
    timeout: Option<u64>,
    #[arg(last = true)]
    command: Vec<String>,
  },
  /// 查看或设置重启循环保护。
  CrashGuard {
    name: String,
    #[arg(long, conflicts_with = "off")]
    on: bool,
    #[arg(long)]
    off: bool,
  },
  /// 启动之前停止的服务。生成计划。
  Start {
    name: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 重启容器，不改配置、不重建。
  Restart {
    #[arg(required_unless_present = "tag")]
    name: Option<String>,
    /// 按标签选服务，只生成计划。
    #[arg(long, conflicts_with_all = ["name", "container"])]
    tag: Option<String>,
    /// 仅重启指定 Compose 子容器。
    #[arg(long)]
    container: Option<String>,
  },
  /// 检查更新：镜像（image 来源和 compose 里的镜像）重新查标签现在的版本，git 构建来源重新查分支现在的 commit，
  /// 有新版本时计划里会更新。平时改配置不会换版本。不会换标签，换标签用 `wharf service retag`。
  Update {
    #[arg(required_unless_present = "tag")]
    name: Option<String>,
    /// 按标签选服务，只生成计划。
    #[arg(long, conflicts_with_all = ["name", "image", "apply"])]
    tag: Option<String>,
    /// 只检查这一个镜像，和 compose 里写的一字不差；不填检查全部镜像。
    /// 例：`wharf service update halo --image mysql:8.0.36`。
    #[arg(long)]
    image: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 把服务里的镜像换成另一个标签（例如升级大版本），compose 来源只改对应的 `image:` 行。生成计划。
  /// 例：`wharf service retag halo registry.fit2cloud.com/halo/halo:2.20 2.21 --apply`。
  /// 更高版本的标签在 `wharf status` 的“需要注意”和更新提醒里能看到。
  Retag {
    name: String,
    /// 现在写的镜像，和 compose 里的一字不差。
    image: String,
    tag: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 有新版本时每天自动更新；--off 关闭。支持 --policy 和有卷服务放开。生成计划。
  AutoUpdate {
    name: String,
    #[arg(long)]
    off: bool,
    #[arg(long, conflicts_with = "off")]
    on: bool,
    /// 自动更新策略：digest（默认，同标签更新）、patch（补丁版换标签）、minor（次版本换标签）。
    #[arg(
      long,
      conflicts_with = "off",
      value_parser = ["digest", "patch", "minor"]
    )]
    policy: Option<String>,
    /// 放开有数据卷服务的自动更新（有备份策略时默认开启更新前自动备份）。
    #[arg(
      long,
      conflicts_with_all = ["off", "disallow_stateful"]
    )]
    allow_stateful: bool,
    /// 恢复禁止有数据卷服务自动更新。
    #[arg(long, conflicts_with = "allow_stateful")]
    disallow_stateful: bool,
    /// 自动更新前先触发一次备份，备份失败则中止更新。
    #[arg(
      long,
      conflicts_with_all = ["off", "no_backup_before_update"]
    )]
    backup_before_update: bool,
    /// 关闭更新前自动备份。
    #[arg(long, conflicts_with = "backup_before_update")]
    no_backup_before_update: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 现在跑一轮自动更新，不受每天更新时间限制。
  AutoUpdateRun,
  /// 回滚到之前的一次部署（默认是上一个不同的版本）。
  /// image 来源会固定到当时的镜像 digest。
  Rollback {
    name: String,
    /// 部署记录 id，见 `wharf service history`。
    #[arg(long)]
    to: Option<i64>,
    /// 允许缺少 digest 或 commit 时按标签或分支回滚。
    #[arg(long)]
    allow_unpinned: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 列出服务器上还没纳管的容器（compose 项目或 `docker run` 起的容器）。
  Discover {
    server: String,
  },
  /// 把服务器上已有的 compose 项目或容器导入成服务。
  Import {
    server: String,
    /// compose 项目名。
    #[arg(
      long,
      conflicts_with = "container",
      required_unless_present = "container"
    )]
    project: Option<String>,
    /// `docker run` 起的容器名。
    #[arg(long)]
    container: Option<String>,
    /// 服务名，不填时由项目名或容器名得出。和原 compose 项目同名时不重建容器。
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    extract_secrets: bool,
    #[arg(long, requires = "extract_secrets")]
    secret_prefix: Option<String>,
    #[arg(
      long,
      requires = "extract_secrets",
      conflicts_with = "overwrite_secrets"
    )]
    only_missing_secrets: bool,
    #[arg(long, requires = "extract_secrets")]
    overwrite_secrets: bool,
    /// 打印转换出的 compose。
    #[arg(long)]
    print: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 新建或更新服务。已存在的服务只修改给出的参数。
  Deploy {
    name: String,
    /// 目标 Compose 容器。
    #[arg(long)]
    container: Option<String>,
    /// 镜像，例如 `traefik/whoami`。
    #[arg(long, conflicts_with = "compose")]
    image: Option<String>,
    /// compose 文件路径。
    #[arg(long)]
    compose: Option<std::path::PathBuf>,
    /// 照着一条 `docker run` 命令新建：端口、环境变量、数据卷、资源上限一起转过来，
    /// 用了镜像来源表达不了的参数时转成 compose 来源。没转换的参数会列出来。
    /// 例：`wharf service deploy app --from-run 'docker run -d -p 8080:80 -v data:/data nginx'`。
    #[arg(long, conflicts_with_all = ["image", "compose", "compose_url"])]
    from_run: Option<String>,
    /// 从网址取 compose 文件（在本机下载，GitHub 的网页链接自动换成原始文件）。
    #[arg(long, conflicts_with_all = ["image", "compose"])]
    compose_url: Option<String>,
    /// 运行在哪台服务器上。只有一台服务器时可以不填。
    #[arg(long)]
    server: Option<String>,
    /// 端口：`名字=容器端口` 或 `名字=容器端口:宿主机端口`，可以多次使用。
    /// compose 来源只有宿主机端口，写 `名字=:宿主机端口`。给出后替换全部端口。
    #[arg(long)]
    port: Vec<String>,
    #[arg(long, conflicts_with = "port")]
    add_port: Vec<String>,
    #[arg(
      long,
      visible_alias = "unset-port",
      conflicts_with = "port"
    )]
    rm_port: Vec<String>,
    /// 增加标签，可重复。
    #[arg(long)]
    add_tag: Vec<String>,
    /// 移除标签，可重复。
    #[arg(long)]
    rm_tag: Vec<String>,
    #[arg(long, conflicts_with_all = ["port", "add_port", "rm_port"])]
    clear_ports: bool,
    /// 环境变量 `KEY=VALUE`，值里可以用 `[[SECRET]]`。可以多次使用。
    #[arg(long, visible_alias = "add-env")]
    env: Vec<String>,
    /// 删除环境变量。
    #[arg(long, visible_alias = "rm-env")]
    unset_env: Vec<String>,
    #[arg(long, conflicts_with_all = ["env", "unset_env"])]
    clear_env: bool,
    /// 启动等待上限（秒），0 恢复默认。
    #[arg(long)]
    start_timeout: Option<u32>,
    /// 部署就绪检查和运行中监控用的 HTTP 路径。
    #[arg(long)]
    health_path: Option<String>,
    /// 数据卷：名字:/路径[:ro|:rw] 或 [本地名=]服务:卷:/路径[:ro|:rw]。
    #[arg(long, visible_alias = "add-volume")]
    volume: Vec<String>,
    /// 按本地卷名解除挂载。
    #[arg(long, visible_alias = "rm-volume")]
    unset_volume: Vec<String>,
    #[arg(long, conflicts_with = "start_timeout")]
    unset_start_timeout: bool,
    #[command(flatten)]
    build: Box<BuildArgs>,
    #[command(flatten)]
    ops: Box<DeployOps>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 从代码构建的服务：按固定的 commit 重新构建并部署（本机目录用上次上传的）。
  /// 要换成最新代码用 `wharf service update`。
  Rebuild {
    name: String,
    /// 构建时忽略 Docker 层缓存（`--no-cache`）。
    #[arg(long)]
    no_cache: bool,
    /// 用本机 gh 的登录写入或覆盖控制面 GITHUB_TOKEN。
    #[arg(long)]
    sync_gh_token: bool,
    /// 只发起，不等结束。
    #[arg(long)]
    no_wait: bool,
  },
  /// 下载从本机目录构建的源码包并安全解压到目标目录（或用 `--archive` 保存为 tar.gz）。
  PullCode {
    name: String,
    /// 解压目标目录（默认 `./<服务名>`）。与 `--archive` 互斥。
    #[arg(long, visible_alias = "dir", conflicts_with = "archive")]
    to: Option<std::path::PathBuf>,
    /// 下载指定历史部署记录的代码包（默认当前生效版本）。
    #[arg(long)]
    deployment: Option<i64>,
    /// 直接保存为 tar.gz 文件而不解压。
    #[arg(long, conflicts_with = "to")]
    archive: Option<std::path::PathBuf>,
    /// 目标目录非空或归档文件已存在时允许覆盖。
    #[arg(long)]
    force: bool,
  },
  /// 查看或配置 Git 推送自动重建 Webhook（不传修改参数为只读查看）。
  DeployHook {
    name: String,
    /// 开启部署钩子（首次开启会生成并一次性返回完整触发地址）。
    #[arg(
      long,
      visible_alias = "enable",
      conflicts_with_all = ["off", "rm"]
    )]
    on: bool,
    /// 暂停部署钩子（保留口令和配置）。
    #[arg(
      long,
      visible_alias = "disable",
      conflicts_with_all = ["on", "rm"]
    )]
    off: bool,
    /// 轮换触发口令并一次性返回新地址（旧地址立即失效）。
    #[arg(long, conflicts_with = "rm")]
    rotate: bool,
    /// 绑定 Wharf 密钥库中的签名校验密钥名（支持 GitHub/Gitea/GitLab）。
    #[arg(long, conflicts_with_all = ["unset_secret", "rm"])]
    secret: Option<String>,
    /// 取消签名校验密钥绑定。
    #[arg(long, conflicts_with_all = ["secret", "rm"])]
    unset_secret: bool,
    /// 删除部署钩子。
    #[arg(long)]
    rm: bool,
  },
  /// 把外部目录和命名卷复制到 Wharf 管理的数据目录。
  AdoptData {
    name: String,
    #[arg(long)]
    mount: Vec<String>,
    #[arg(long, value_parser = commands::parse_server_mapping)]
    rename: Vec<(String, String)>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 迁移到另一台服务器：同步 /srv/<服务>/ 的数据，在新服务器上启动，
  /// 网关改指新地址后删除旧容器，域名不变。旧服务器上的数据目录保留。
  Move {
    name: String,
    #[arg(long, required_unless_present = "abort")]
    to: Option<String>,
    #[arg(long, conflicts_with = "to")]
    abort: bool,
    /// 迁移限速，例如 3M、500K 或 none。
    #[arg(long, conflicts_with = "abort")]
    bwlimit: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 删除服务（数据目录保留）。
  Rm {
    name: String,
    /// 连同数据一起删：/srv/<服务> 目录和 compose 声明的命名卷，不能恢复。外部目录不动。
    #[arg(long)]
    purge_data: bool,
    /// 指向该服务的路由去向：`delete`（连带删）、`offline`（挂 410 已下线页）或 `redirect=https://...`（改跳转）。
    #[arg(long, value_name = "delete|offline|redirect=URL")]
    routes: Option<String>,
    /// 配合 `--routes redirect=...` 使用的跳转状态码（301/302/307/308）。
    #[arg(long, requires = "routes")]
    redirect_status: Option<u16>,
    /// 配合 `--routes offline` 使用的自定义 410 已下线页 HTML 文件；`-` 从标准输入读。
    #[arg(long, requires = "routes")]
    offline_page: Option<String>,
    /// 同时清空并删除该服务绑定的公共服务持久化数据（如 S3 存储桶；默认保留数据仅回收账号/密钥）。
    #[arg(long)]
    purge_public_data: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看或配置镜像更新忽略规则。
  UpdateIgnore {
    name: String,
    /// 镜像标签、仓库名或 *。
    #[arg(long, requires = "update_ignore_action")]
    image: Option<String>,
    /// 忽略全部更新。
    #[arg(long, group = "update_ignore_action")]
    all: bool,
    /// 仅忽略跨大版本标签。
    #[arg(long, group = "update_ignore_action")]
    major: bool,
    /// 清除一条规则，省略镜像则清空。
    #[arg(long, group = "update_ignore_action")]
    clear: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看或替换服务动作绑定，--off 解除。修改需要 admin 权限。
  Actions(x::BindingArgs),
  /// 自定义监控：服务所在机器每分钟请求 `http://127.0.0.1:<端口><路径>`，连续 3 次不正常推送。
  /// 例：`wharf service monitor blog --path /health --keyword ok --apply`；`--off` 关闭。
  Monitor {
    name: String,
    /// 启动等待上限（秒），0 恢复默认。
    #[arg(long)]
    start_timeout: Option<u32>,
    /// 请求路径，默认 `/`。
    #[arg(long)]
    path: Option<String>,
    /// 端口名，默认第一个端口。
    #[arg(long)]
    port: Option<String>,
    /// 期望的状态码；不写时 2xx、3xx 都算正常。
    #[arg(long)]
    expect: Option<u16>,
    /// 应答里必须包含的文字。
    #[arg(long)]
    keyword: Option<String>,
    /// 设置请求头，可重复传入。
    #[arg(long)]
    header: Vec<String>,
    /// 删除请求头，可重复传入。
    #[arg(long)]
    unset_header: Vec<String>,
    /// 清空请求头。
    #[arg(long)]
    clear_headers: bool,
    /// 检查间隔（秒），0 恢复默认。
    #[arg(long)]
    interval: Option<u32>,
    /// 单轮失败后的重试次数（0～5）。
    #[arg(long)]
    retries: Option<u8>,
    /// 关闭监控。
    #[arg(long)]
    off: bool,
    #[arg(long, conflicts_with = "off")]
    on: bool,
    #[arg(long, conflicts_with_all = ["port", "off"])]
    unset_port: bool,
    #[arg(long, conflicts_with_all = ["expect", "off"])]
    unset_expect: bool,
    #[arg(long, conflicts_with_all = ["keyword", "off"])]
    unset_keyword: bool,
    #[arg(long, conflicts_with = "start_timeout")]
    unset_start_timeout: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 资源上限。例：`wharf service limits blog --memory 512 --cpus 0.5 --apply`；`--off` 去掉全部上限。
  Limits {
    name: String,
    /// 目标 Compose 容器。
    #[arg(long)]
    container: Option<String>,
    #[command(flatten)]
    limits: runtime_options::LimitEdits,
    /// 去掉选中容器的全部上限。
    #[arg(long, conflicts_with_all = ["memory", "cpus", "pids", "unset_memory", "unset_cpus", "unset_pids"])]
    off: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 配置文件：内容存在 Wharf 里，部署时放进容器（只读），跟着部署历史和回滚走。
  /// 内容里可以用 `[[密钥名]]`、`[[@服务]]`。只给服务名时列出全部；给了路径不带参数时打印内容；
  /// 对比部署间差异用 `wharf service file diff <服务> [路径]`。
  /// 例：`wharf service file app /etc/app/config.yaml --file ./config.yaml --apply`。
  #[command(args_conflicts_with_subcommands = true)]
  File {
    #[command(subcommand)]
    cmd: Option<commands::diff::ServiceFileCmd>,
    name: Option<String>,
    /// 目标 Compose 容器。
    #[arg(long)]
    container: Option<String>,
    /// 容器内的绝对路径。
    path: Option<String>,
    /// 从本地文件读内容，`-` 表示标准输入。生成计划。
    #[arg(long, requires = "path", conflicts_with = "rm")]
    file: Option<String>,
    /// 跳过语法预检。
    #[arg(long, requires = "file", conflicts_with = "rm")]
    raw: bool,
    /// 去掉这个配置文件。生成计划。
    #[arg(long, requires = "path")]
    rm: bool,
    #[command(flatten)]
    metadata: FileOptions,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Args)]
pub struct FileOptions {
  #[arg(long, requires = "path", conflicts_with_all = ["no_init_only", "rm"])]
  pub init_only: bool,
  #[arg(long, requires = "path", conflicts_with = "rm")]
  pub no_init_only: bool,
  #[arg(long, requires = "path", conflicts_with_all = ["unset_mode", "rm"])]
  pub mode: Option<String>,
  #[arg(long, requires = "path", conflicts_with = "rm")]
  pub unset_mode: bool,
  #[arg(long, requires = "path", conflicts_with_all = ["unset_owner", "rm"])]
  pub owner: Option<String>,
  #[arg(long, requires = "path", conflicts_with = "rm")]
  pub unset_owner: bool,
  #[arg(long, requires = "path", conflicts_with_all = ["unset_on_change", "rm"])]
  pub on_change: Option<String>,
  #[arg(long, requires = "path", conflicts_with = "rm")]
  pub unset_on_change: bool,
}

impl FileOptions {
  pub fn has_edits(&self) -> bool {
    self.init_only
      || self.no_init_only
      || self.mode.is_some()
      || self.unset_mode
      || self.owner.is_some()
      || self.unset_owner
      || self.on_change.is_some()
      || self.unset_on_change
  }
}

fn parse_tunnel_origin(
  raw: &str,
) -> Result<wharf_api_types::spec::TunnelOriginSpec, String> {
  serde_json::from_str(raw)
    .map_err(|error| format!("回源参数 JSON 无效：{error}"))
}

#[derive(Subcommand)]
pub enum GatewayCmd {
  List(list_filters::GatewayFilters),
  Show {
    name: String,
    /// 立即查询镜像和插件，需要 Plan 权限。
    #[arg(long)]
    refresh: bool,
  },
  /// 查询镜像并生成网关升级计划。
  Update {
    name: String,
    /// 目标标签，缺省继续跟踪当前标签。
    #[arg(long)]
    tag: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看生成的 Caddyfile 和 compose。
  Config {
    name: String,
  },
  /// 轮换网关反向隧道的凭据。省略 --link-token 和 --cert 时同时轮换两者。
  RotateLink {
    name: String,
    /// 轮换反向隧道的认证密钥。
    #[arg(long)]
    link_token: bool,
    /// 轮换反向隧道的叶证书。
    #[arg(long)]
    cert: bool,
    /// 兼容旧调用。高风险项仍需逐项传入 --confirm <地址>。
    #[arg(long = "yes", requires = "apply")]
    _yes: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看网关容器日志，或加 --access 查看 HTTP 访问日志。
  #[command(group(
    clap::ArgGroup::new("access_filters")
      .args(["host", "status", "path", "method"])
      .multiple(true)
      .requires("access")
  ))]
  Logs(access_logs::GatewayArgs),
  /// 在某台服务器上新建网关。修改已有网关时只改给出的参数。
  Add(Box<GatewayAddArgs>),
  /// 查看或修改 Caddy 片段。--extra 操作托管的额外文件。
  Snippet(gateway_snippets::SnippetArgs),
  /// 设置追加的扫描拦截规则。仅对已开启扫描拦截的路由生效。
  Scanners(gateway_snippets::ScannerArgs),
  /// 错误页：网关连不上服务时（502、503、504）显示的页面。
  /// 例：`wharf gateway error-page edge --file 502.html --apply`；`--default` 换回内置页。
  ErrorPage {
    name: String,
    /// HTML 文件；`-` 从标准输入读。
    #[arg(long, conflicts_with = "default")]
    file: Option<String>,
    /// 换回内置的默认页。
    #[arg(long, visible_alias = "off")]
    default: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 泛域名证书：给 *.<zone> 签一张证书，DNS 验证记录由控制面写。
  /// 例：`wharf gateway wildcard edge --zone example.com --apply`；`--off` 关闭。
  Wildcard {
    name: String,
    #[arg(long)]
    zone: Option<String>,
    #[arg(long, requires = "zone")]
    off: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看或配置网关 ACME 策略（强制 DNS-01、切换 ACME CA 与 EAB 密钥）。
  Acme(cert::GatewayAcmeArgs),
  /// 查看或配置网关默认自带 TLS 证书（引用 Wharf 密钥）。
  Cert(cert::GatewayCertArgs),
  /// 调用 Cloudflare Origin CA 签发 15 年源站证书并写入密钥库，可选生成绑定计划。
  OriginCert(cert::GatewayOriginCertArgs),
  /// 配置可信上游代理。不带修改参数时查看当前配置。
  TrustedProxies {
    name: String,
    /// 信任 Cloudflare 官方回源网段。
    #[arg(long)]
    cloudflare: Option<bool>,
    /// 信任集群网关和组网服务器的实际地址。
    #[arg(long)]
    cluster: Option<bool>,
    /// 追加自定义 IP 或 CIDR，可多次使用。
    #[arg(long)]
    add: Vec<String>,
    /// 移除自定义 IP 或 CIDR，可多次使用。
    #[arg(long)]
    rm: Vec<String>,
    /// 清空可信代理配置。
    #[arg(long, conflicts_with_all = ["cloudflare", "cluster", "add", "rm"])]
    off: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看或修改 Caddy 的连接超时和热重载宽限。
  Timeouts(commands::entry_protection::TimeoutsArgs),
  /// 四层转发：入口监听公网 TCP 或 UDP 端口，转给服务。--rm 删除。
  Forward {
    name: String,
    #[arg(long)]
    listen: Option<u16>,
    #[arg(long)]
    udp: bool,
    #[arg(long, requires = "listen", conflicts_with = "upstream")]
    service: Option<String>,
    #[arg(long, requires = "service")]
    port: Option<String>,
    #[arg(long, requires = "listen")]
    upstream: Option<String>,
    /// 允许访问的来源 IP/CIDR 或 `@server:<机>`（可多次使用；替换该转发的白名单）。
    #[arg(long, requires = "listen", value_name = "IP|CIDR|@server:NAME", conflicts_with_all = ["rm", "clear_allow_ips"])]
    allow_ip: Vec<String>,
    /// 清空该四层转发的来源 IP 白名单。
    #[arg(long, requires = "listen", conflicts_with = "rm")]
    clear_allow_ips: bool,
    /// 向 TCP 后端发送 PROXY Protocol。
    #[arg(long, requires = "listen", conflicts_with_all = ["rm", "udp"], value_parser = ["v1", "v2", "off"])]
    proxy_protocol: Option<String>,
    /// 按指定 SNI 终结 TLS。
    #[arg(long, requires = "listen", conflicts_with_all = ["rm", "udp", "clear_tls_host"])]
    tls_host: Option<String>,
    #[arg(long, requires = "listen", conflicts_with_all = ["rm", "udp"])]
    clear_tls_host: bool,
    #[arg(long, requires = "listen", visible_alias = "off", conflicts_with_all = ["service", "upstream", "port"])]
    rm: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 删除网关。生成计划。
  Rm {
    name: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Args)]
#[group(id = "Add")]
pub struct GatewayAddArgs {
  name: String,
  /// 新建时必填。
  #[arg(long)]
  server: Option<String>,
  /// caddy（默认）：服务器要有公网 IP 和 80/443；cloudflare_tunnel：走 Cloudflare 隧道，不用开端口。
  #[arg(long, value_parser = ["caddy", "cloudflare_tunnel"])]
  kind: Option<String>,
  /// cloudflare_tunnel：在哪个厂商账号下建隧道，只有一个账号时可以不填。
  #[arg(long)]
  account: Option<String>,
  /// 设为默认入口，原来的默认入口在同一个计划里取消。
  #[arg(long)]
  default: bool,
  #[arg(long)]
  http_port: Option<u16>,
  #[arg(long)]
  https_port: Option<u16>,
  #[arg(long)]
  email: Option<String>,
  /// 镜像：caddy 默认 Wharf 自建的 wharf-caddy，cloudflare_tunnel 默认 cloudflare/cloudflared。
  #[arg(long)]
  image: Option<String>,
  /// 证书方式：auto（默认，公网签证书）、internal（自签）、off（只走 HTTP，内网用）。
  #[arg(long, value_parser = ["auto", "internal", "off"])]
  tls: Option<String>,
  /// ACME 验证方式：http（默认 HTTP-01）或 dns（强制 DNS-01）。
  #[arg(long, value_parser = ["http", "dns"])]
  acme_challenge: Option<String>,
  /// Cloudflare 隧道连接器协议，默认 auto。
  #[arg(long, value_parser = ["auto", "http2", "quic"])]
  tunnel_protocol: Option<String>,
  /// Cloudflare 隧道回源参数（JSON），例如 '{"https":true,"connect_timeout_secs":10}'。
  #[arg(long, conflicts_with = "unset_tunnel_origin", value_parser = parse_tunnel_origin)]
  tunnel_origin: Option<wharf_api_types::spec::TunnelOriginSpec>,
  /// 清除本级回源参数。
  #[arg(long)]
  unset_tunnel_origin: bool,
  /// Caddy HTTP/3 开关，默认 on。
  #[arg(long, value_parser = ["on", "off"])]
  http3: Option<String>,
  /// 网关和其反向隧道容器的内存上限（MB），0 清除这一项。
  #[arg(long)]
  memory_mb: Option<u32>,
  /// CPU 上限（千分之一核），0 清除这一项。
  #[arg(long)]
  cpu_milli: Option<u32>,
  /// PID 上限，0 清除这一项。
  #[arg(long)]
  pids: Option<u32>,
  /// 清除资源上限。
  #[arg(long, conflicts_with_all = ["memory_mb", "cpu_milli", "pids"])]
  unset_limits: bool,
  #[arg(long, conflicts_with = "default")]
  no_default: bool,
  #[arg(long, conflicts_with = "email")]
  unset_email: bool,
  #[arg(long, conflicts_with = "image")]
  unset_image: bool,
  #[arg(long, conflicts_with = "account")]
  unset_account: bool,
  #[arg(long, conflicts_with = "http_port")]
  unset_http_port: bool,
  #[arg(long, conflicts_with = "https_port")]
  unset_https_port: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // 命令行参数，只解析一次
pub enum RouteCmd {
  List(list_filters::RouteFilters),
  /// 查看主备状态，或手动切备、切回、解除锁定。
  Failover {
    hostname: String,
    /// backup 切备并锁定，primary 切回并恢复自动，auto 仅解除锁定。
    #[arg(long, value_parser = ["backup", "primary", "auto"])]
    to: Option<String>,
    /// 跳过改 DNS 前的预验。
    #[arg(long, requires = "to")]
    no_verify: bool,
    /// 即使目标入口不健康或未同步也执行。
    #[arg(long, requires = "to")]
    force: bool,
    /// 记录到审计和通知的切换原因。
    #[arg(long, requires = "to")]
    reason: Option<String>,
  },
  /// 按域名看访问日志。例：wharf route logs blog.example.com --status 5xx --since 1h。
  Logs(access_logs::RouteArgs),
  /// 只读解释某个 URL 按真实渲染顺序命中哪些路由规则及最终去向（不发真实请求）。
  Explain(commands::route_explain::RouteExplainArgs),
  /// 向三个公共 DNS 检查 A 和 AAAA 是否生效。
  DnsCheck {
    hostname: String,
  },
  /// 设置域名备注，直接生效。
  Note {
    host: String,
    #[command(flatten)]
    args: note::NoteArgs,
  },
  /// 新增或修改路由。修改已有域名时只改给出的参数。
  #[command(visible_alias = "set")]
  Add {
    hostname: String,
    /// 服务或边缘应用（Workers / Pages）的名字。
    #[arg(long, conflicts_with_all = ["upstream", "redirect"])]
    service: Option<String>,
    /// 不归 Wharf 管的上游，写网关所在机器能访问到的 主机:端口，例如 127.0.0.1:7700。
    #[arg(long)]
    upstream: Option<String>,
    /// 只做跳转：整个域名跳转到这个网址，保留路径和参数，例如 https://a.com。只支持 caddy 网关。
    #[arg(long, conflicts_with = "upstream")]
    redirect: Option<String>,
    /// 整域名跳转状态码（301、302、307、308），默认 301。
    #[arg(long, conflicts_with = "unset_redirect_status")]
    redirect_status: Option<u16>,
    /// 跳转状态码恢复默认 301。
    #[arg(long)]
    unset_redirect_status: bool,
    /// 访问 `/` 时 302 跳转到的默认路径，例如 /management.html。
    #[arg(long, conflicts_with = "unset_default_path")]
    default_path: Option<String>,
    /// 清除默认跳转路径。
    #[arg(long)]
    unset_default_path: bool,
    /// 端口名，服务只有一个端口时可以不填。
    #[arg(long)]
    port: Option<String>,
    /// 网关，不填用默认网关。
    #[arg(long)]
    gateway: Option<String>,
    /// 备用入口：另一台机器上的网关。主入口连续不可达且备用可达时切换 DNS。
    /// 传空字符串清除。
    #[arg(long)]
    backup_gateway: Option<String>,
    /// 自动切备或切回所需连续分钟数，默认 5。
    #[arg(long, conflicts_with = "no_failover_minutes", value_parser = clap::value_parser!(u32).range(1..=60))]
    failover_minutes: Option<u32>,
    /// 恢复默认切换门槛。
    #[arg(long)]
    no_failover_minutes: bool,
    /// DNS TTL（秒），1 表示自动。
    #[arg(
      long,
      conflicts_with = "no_dns_ttl",
      value_name = "SECONDS"
    )]
    dns_ttl: Option<u32>,
    /// 恢复默认的 DNS TTL 策略。
    #[arg(long)]
    no_dns_ttl: bool,
    /// DNS 管理模式：auto 由 Wharf 自动管理（默认），manual 仅下发网关配置、由你自己维护 DNS。
    #[arg(long, value_parser = ["auto", "manual"])]
    dns: Option<String>,
    /// 登录保护：访问时要输入账号密码。账号用 `wharf secret set BASIC_AUTH_<域名，. 换成 _>` 设置。
    #[arg(long, conflicts_with = "no_auth")]
    auth: bool,
    /// 关闭登录保护。
    #[arg(long)]
    no_auth: bool,
    /// Cloudflare 隧道回源参数（JSON），例如 '{"https":true,"connect_timeout_secs":10}'。
    #[arg(long, conflicts_with = "unset_tunnel_origin", value_parser = parse_tunnel_origin)]
    tunnel_origin: Option<wharf_api_types::spec::TunnelOriginSpec>,
    /// 清除本级回源参数。
    #[arg(long)]
    unset_tunnel_origin: bool,
    /// 按路径转发，可以多次给：`/ws=服务[:端口名]` 或 `/ws=127.0.0.1:17891`。
    /// `/api/*` 匹配前缀，`,host=主机` 覆写回源 Host。Caddy 可用 `,strip` 剥前缀或 `,rewrite=/新前缀/*` 改写。给出后替换全部路径转发。
    #[arg(
      long = "path",
      value_name = "PATH=TARGET[,strip|rewrite=PATH][,host=HOST]",
      conflicts_with = "no_paths"
    )]
    paths: Vec<String>,
    /// 清空全部路径转发。
    #[arg(long)]
    no_paths: bool,
    #[arg(long, conflicts_with_all = ["paths", "no_paths"])]
    add_path: Vec<String>,
    #[arg(long, conflicts_with_all = ["paths", "no_paths"])]
    rm_path: Vec<String>,
    /// 追加子路径跳转：`原路径=目标[,状态码]`，如 `/old/*=/new/*,302`。
    #[arg(long, value_name = "FROM=TO[,CODE]")]
    add_path_redirect: Vec<String>,
    /// 移除指定原路径的子路径跳转。
    #[arg(
      long,
      value_name = "FROM",
      conflicts_with = "clear_path_redirects"
    )]
    rm_path_redirect: Vec<String>,
    /// 清空全部子路径跳转。
    #[arg(long)]
    clear_path_redirects: bool,
    /// 总是走反向隧道。不给时自动选：同机、能直连内网地址就直连，否则走隧道。
    #[arg(long, conflicts_with = "no_tunnel")]
    tunnel: bool,
    /// 恢复自动选走法。
    #[arg(long)]
    no_tunnel: bool,
    /// 只在内网访问：DNS 指向入口所在机器的内网地址，入口只放行内网来源，证书用 DNS 验证签。
    #[arg(long, conflicts_with = "no_internal")]
    internal: bool,
    /// 恢复公网访问。
    #[arg(long)]
    no_internal: bool,
    #[command(flatten)]
    protection: commands::entry_protection::RouteProtectionArgs,
    #[arg(long, conflicts_with = "backup_gateway")]
    unset_backup_gateway: bool,
    #[arg(long, conflicts_with = "port")]
    unset_port: bool,
    /// 自带证书 PEM 密钥名（路由级覆盖网关默认证书，须与 --tls-key 成对设置）。
    #[arg(
      long,
      requires = "tls_key",
      conflicts_with = "unset_tls_cert"
    )]
    tls_cert: Option<String>,
    /// 自带私钥 PEM 密钥名（须与 --tls-cert 成对设置）。
    #[arg(
      long,
      requires = "tls_cert",
      conflicts_with = "unset_tls_cert"
    )]
    tls_key: Option<String>,
    /// 清除路由级自带证书，恢复跟随网关配置。
    #[arg(long)]
    unset_tls_cert: bool,
    /// 将此域名设为目标服务的主域名。
    #[arg(long, conflicts_with = "no_primary")]
    primary: bool,
    /// 取消此域名的主域名标记。
    #[arg(long)]
    no_primary: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 域名门禁；不给 --mode 时显示当前配置。
  Sso {
    name: String,
    /// gate 只挡门；header 传用户名；login 代登录；oidc 让应用用 Wharf 账号登录（应用要支持 OIDC）。
    #[arg(long, value_parser = ["gate", "header", "login", "oidc", "off"])]
    mode: Option<String>,
    /// oidc 方式的回调地址，可写多次：本域名路径（如 /login/generic_oauth）或手机 app 的自定义协议。
    #[arg(long = "redirect", requires = "mode")]
    redirect: Vec<String>,
    #[arg(long = "skip", requires = "mode")]
    skip: Vec<String>,
    #[arg(long, conflicts_with = "skip")]
    add_skip: Vec<String>,
    #[arg(long, conflicts_with = "skip")]
    rm_skip: Vec<String>,
    #[arg(long, conflicts_with = "redirect")]
    add_redirect: Vec<String>,
    #[arg(long, conflicts_with = "redirect")]
    rm_redirect: Vec<String>,
    #[arg(
      long,
      requires = "mode",
      conflicts_with = "no_trust_internal"
    )]
    trust_internal: bool,
    #[arg(long, requires = "mode")]
    no_trust_internal: bool,
    #[arg(long, requires = "mode")]
    header: Option<String>,
    /// 代登录的 YAML 或 JSON 文件，steps 或 script 二选一。- 从标准输入读。entry 指定代登录后跳到的路径，例如 /ghost/。
    #[arg(long, requires = "mode")]
    file: Option<String>,
    /// 绑定代登录默认应用账号（mode=login 且配置了 use_account 时可用，随本次计划原子生效）。
    #[arg(long)]
    account: Option<String>,
    /// 公开站点（如博客）：不加门禁，访客照常访问。login 方式由主人打开 https://<域名>/_wharf/login 代登录进后台；oidc 方式由应用自己决定哪里要登录。只能配 login 或 oidc。
    #[arg(long, requires = "mode")]
    public: bool,
    #[arg(long, conflicts_with = "mode")]
    off: bool,
    #[arg(long, requires = "mode", conflicts_with_all = ["skip", "add_skip", "rm_skip"])]
    unset_skip: bool,
    #[arg(long, requires = "mode", conflicts_with = "header")]
    unset_header: bool,
    #[command(flatten)]
    extra: sso_ops::RouteSsoExtraArgs,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 防护与访问控制：限速、拦扫描、IP 白名单、内网路径、屏蔽路径、方法限制、防盗链、安全响应头和禁止收录。
  Guard(commands::route_rules::RouteGuardArgs),
  /// 请求头和响应头改写；不给参数时查看当前配置。
  Headers(commands::route_rules::RouteHeadersArgs),
  /// 按域名自定义 502/503/504 和 404 错误页；不给参数时查看当前配置。
  ErrorPage(commands::route_rules::RouteErrorPageArgs),
  /// 上游传输协议、自签 HTTPS、外部主备上游、重试防重放、超时与最大并发保护；不给参数时查看当前配置。
  Upstream(Box<commands::route_advanced::RouteUpstreamArgs>),
  /// 流量体验开关：场景预设（流式/长连接/大文件）、请求体上限、压缩、静态缓存、5xx 脱敏与 410 已下线页；不给参数时查看当前配置。
  Traffic(Box<commands::route_advanced::RouteTrafficArgs>),
  /// 路由级 CORS 跨域策略；不给参数时查看当前配置。
  Cors(Box<commands::route_advanced::RouteCorsArgs>),
  /// 路由级 `/.well-known/` 静态验证文件；不给参数时查看当前配置。
  WellKnown(Box<commands::route_advanced::RouteWellKnownArgs>),
  /// 网关级 API 令牌代换（OIDC Bearer）；不给参数时查看当前配置。
  Bearer(Box<commands::route_advanced::RouteBearerArgs>),
  /// 路由级网页脚本注入（网关油猴能力）；不给参数时查看当前配置。
  Inject(Box<commands::route_inject::RouteInjectArgs>),
  /// 手动封禁/解封来源 IP 或 CIDR（立即热重载在线 Caddy 网关）。
  #[command(subcommand)]
  Ban(commands::ip_acl::RouteBanCmd),
  /// 临时停用域名：返回 503 停用页，保留配置、证书和 DNS。
  Disable {
    hostname: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 恢复已停用的域名。
  Enable {
    hostname: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 证书申请状态：申请中、失败原因和下次自动重试的时间。`--retry` 让入口立刻重新申请。
  Cert {
    name: String,
    /// 让入口立刻重新申请（强制热重载入口，配置不变）。同一个入口 1 分钟内只能一次。
    #[arg(long)]
    retry: bool,
  },
  /// 自定义 Caddy 配置：原样插进网关里这个域名的站点块，Caddy 能做的都能写（按路径拦截、加响应头等）。
  /// 网关下发前会用 Caddy 校验，写错了不会生效。不给参数时显示现在的配置。
  /// 例：`printf '@admin path /admin/*\nrespond @admin 403\n' | wharf route caddy a.example.com --file - --apply`。
  Caddy {
    name: String,
    /// 配置文件；`-` 从标准输入读。给出后替换整段。
    #[arg(long, conflicts_with = "off")]
    file: Option<String>,
    /// 用给出的名称替换网关片段引用，可传多次。
    #[arg(long, conflicts_with = "off")]
    snippet: Vec<String>,
    /// 清空网关片段引用。
    #[arg(long, conflicts_with = "snippet")]
    clear_snippets: bool,
    /// 去掉自定义配置。
    #[arg(long)]
    off: bool,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 删除路由（域名）。生成计划。
  Rm {
    hostname: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

#[derive(Subcommand)]
pub enum PowerCmd {
  Status,
  Start(ApplyFlags),
  Stop(ApplyFlags),
  Reboot(ApplyFlags),
}

#[derive(Subcommand)]
pub enum FirewallCmd {
  List,
  /// 从列表选择安全组或 VPC 网络，多组时须传 --group。
  Add(FirewallArgs),
  /// 只改传入的字段。
  Edit {
    /// 规则列表中的 choice。
    rule: String,
    #[command(flatten)]
    args: FirewallArgs,
  },
  Rm {
    /// 规则列表中的 choice。
    rule: String,
    #[arg(long)]
    group: Option<String>,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 确认连通正常，提前结束观察。
  Confirm {
    run_id: String,
  },
  /// 立即撤回观察中的规则。
  Rollback {
    run_id: String,
  },
}

#[derive(Args)]
pub struct FirewallArgs {
  /// 安全组或 VPC 列表中的 choice。
  #[arg(long)]
  group: Option<String>,
  #[arg(long,alias="proto",value_parser=["tcp","udp","all"])]
  protocol: Option<String>,
  /// 单个端口或范围，例如 8000-8010。
  #[arg(long)]
  port: Option<String>,
  /// IP 地址或 CIDR。
  #[arg(long)]
  source: Option<String>,
  #[arg(long,value_parser=["allow","deny"])]
  policy: Option<String>,
  #[arg(long)]
  description: Option<String>,
  /// 优先级：阿里云 1–100（默认 100），Google Cloud 0–65535（未指定默认 100）。
  #[arg(long)]
  priority: Option<u16>,
  #[command(flatten)]
  flags: ApplyFlags,
}

#[derive(Subcommand)]
pub enum CloudCmd {
  /// 发现项目内的实例、已关联的服务器和静态地址。
  List { account: String },
  /// 列出可用区，指定可用区后列出机型和子网。
  Options {
    account: String,
    #[arg(long)]
    zone: Option<String>,
  },
  /// 预览创建收费实例，安装 Docker 并自动接入。
  Create {
    account: String,
    name: String,
    #[arg(long)]
    zone: String,
    #[arg(long)]
    machine_type: String,
    #[arg(long)]
    subnet: String,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 预览更换静态公网 IPv4，保留旧地址。
  RotateIp {
    account: String,
    instance: String,
    #[arg(long)]
    zone: String,
    /// 空闲静态地址名称，留空则申请新地址。
    #[arg(long)]
    address: Option<String>,
    #[command(flatten)]
    flags: ApplyFlags,
  },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowPoints(pub Vec<String>);

#[derive(Clone)]
struct AllowPointsParser(&'static [&'static str]);

impl clap::builder::TypedValueParser for AllowPointsParser {
  type Value = AllowPoints;

  fn parse_ref(
    &self,
    cmd: &clap::Command,
    arg: Option<&clap::Arg>,
    value: &std::ffi::OsStr,
  ) -> Result<Self::Value, clap::Error> {
    let invalid = |v: &std::ffi::OsStr| {
      let parser = clap::builder::PossibleValuesParser::new(
        self.0.iter().copied(),
      );
      match clap::builder::TypedValueParser::parse_ref(
        &parser, cmd, arg, v,
      ) {
        Err(e) => e,
        Ok(_) => unreachable!(),
      }
    };
    let Some(raw) = value.to_str() else {
      return Err(invalid(value));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return Ok(AllowPoints(Vec::new()));
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
      let item = part.trim();
      if !self.0.contains(&item) {
        return Err(invalid(std::ffi::OsStr::new(item)));
      }
      if !out.iter().any(|p| p == item) {
        out.push(item.to_owned());
      }
    }
    Ok(AllowPoints(out))
  }

  fn possible_values(
    &self,
  ) -> Option<
    Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>,
  > {
    Some(Box::new(
      self
        .0
        .iter()
        .copied()
        .map(clap::builder::PossibleValue::new),
    ))
  }
}

#[derive(Subcommand)]
pub enum AccountConnectCmd {
  /// 打印阿里云 Cloud Shell 授权命令。
  Aliyun {
    /// 已接入 Wharf 的阿里云服务器。
    #[arg(long)]
    server: String,
    /// 允许的操作点位（逗号分隔）：power（开关机）、firewall（改防火墙）；不带值或空值只保留查看，省略则保持现有权限。
    #[arg(
      long,
      num_args = 0..=1,
      default_missing_value = "",
      value_parser = clap::builder::ValueParser::new(AllowPointsParser(&["power", "firewall"]))
    )]
    allow: Option<AllowPoints>,
    /// 每 5 秒检测授权，成功后关联账号，最长等待 10 分钟。
    #[arg(long)]
    wait: bool,
  },
  /// 打印 Google Cloud Shell 授权命令，不需要创建密钥。
  Gcp {
    /// 已接入 Wharf 的 Google Cloud 服务器。
    #[arg(long)]
    server: String,
    /// 允许的操作点位（逗号分隔）：power（开关机）、firewall（改防火墙）、ip（换公网 IP）、create（买机器）；不带值或空值只保留查看，省略则保持现有权限。
    #[arg(
      long,
      num_args = 0..=1,
      default_missing_value = "",
      value_parser = clap::builder::ValueParser::new(AllowPointsParser(&["power", "firewall", "ip", "create"]))
    )]
    allow: Option<AllowPoints>,
    /// 每 5 秒检测授权，成功后关联账号，最长等待 10 分钟。
    #[arg(long)]
    wait: bool,
    /// 立即重新检查 Google Cloud 线路。
    #[arg(long)]
    refresh: bool,
  },
}

#[derive(Subcommand)]
pub enum AccountCmd {
  List,
  /// 修改厂商账号显示名，传空字符串恢复默认。
  Rename {
    name: String,
    display_name: String,
  },
  /// 通过云端授权关联账号或更改权限。
  #[command(subcommand)]
  Connect(AccountConnectCmd),
  /// 重新核对阿里云权限、地域内的实例数和关联服务器。
  Check {
    name: String,
  },
  /// 实测云账号当前具备和未授予的权限点位。
  Permissions {
    name: String,
  },
  /// 打印撤销云端授权的命令，请在删除账号前获取。
  RevokeCommand {
    name: String,
  },
  /// 从标准输入读取 Cloudflare token 或 Google Cloud 服务账号密钥文件，自动发现资源。
  Add {
    name: String,
    #[arg(long, default_value = "cloudflare", value_parser = ["cloudflare", "gcp"])]
    kind: String,
  },
  /// 重新发现域名或校验云资源读取权限。
  Discover {
    name: String,
  },
  Rm {
    name: String,
  },
}

#[derive(Subcommand)]
pub enum SecretCmd {
  List {
    #[arg(long)]
    detail: bool,
    #[arg(long)]
    prefix: Option<String>,
  },
  /// 原子导入 .env 中的业务密钥。
  Import(secret_import::ImportArgs),
  /// 查看一个密钥的引用。
  Refs {
    name: String,
  },
  /// 列出没有引用的密钥。
  Unused {
    #[arg(long)]
    include_system: bool,
  },
  /// 从标准输入读入新值并保留旧值。
  Rotate {
    name: String,
    #[arg(long)]
    keep_days: Option<u16>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  Rollback {
    name: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  ClearOld {
    name: String,
  },
  Show {
    name: String,
  },
  /// 设置密钥，值从标准输入读取。
  /// `BASIC_AUTH_<域名，. 换成 _>` 是这个域名的登录保护账号，值写成 `用户名:密码`，只保存哈希。
  Set {
    name: String,
    /// 随机生成业务密钥，已有值时拒绝覆盖。
    #[arg(long, conflicts_with = "dry_run")]
    generate: bool,
    /// 只预览会改什么，不执行。
    #[arg(long)]
    dry_run: bool,
  },
  Restrict {
    name: String,
    #[arg(long, value_delimiter = ',')]
    services: Vec<String>,
    #[arg(long, visible_alias = "off", conflicts_with = "services")]
    clear: bool,
  },
  /// 检查服务引用的公开 GitHub 仓库。
  LeakCheck {
    #[arg(long)]
    repo: Option<String>,
  },
  Rm {
    name: String,
    /// 只预览会改什么，不执行。
    #[arg(long)]
    dry_run: bool,
  },
}

#[derive(Args, Default)]
pub struct BackupRetentionArgs {
  #[arg(long, conflicts_with = "unset_retention")]
  keep_daily: Option<u16>,
  #[arg(long, conflicts_with = "unset_retention")]
  keep_weekly: Option<u16>,
  #[arg(long, conflicts_with = "unset_retention")]
  keep_monthly: Option<u16>,
  #[arg(long)]
  unset_retention: bool,
}

impl BackupRetentionArgs {
  fn edited(&self) -> bool {
    self.unset_retention
      || self.keep_daily.is_some()
      || self.keep_weekly.is_some()
      || self.keep_monthly.is_some()
  }

  fn merge(
    &self,
    previous: Option<wharf_api_types::backup::BackupRetention>,
  ) -> Result<
    Option<wharf_api_types::backup::BackupRetention>,
    wharf_api_types::ApiError,
  > {
    if self.unset_retention {
      return Ok(None);
    }
    if !self.edited() {
      return Ok(previous);
    }
    let mut r = previous.unwrap_or_default();
    r.daily = self.keep_daily.unwrap_or(r.daily);
    r.weekly = self.keep_weekly.unwrap_or(r.weekly);
    r.monthly = self.keep_monthly.unwrap_or(r.monthly);
    wharf_api_types::backup::validate_retention(r)?;
    Ok(Some(r))
  }
}

#[derive(Args)]
pub struct BackupLookup {
  #[arg(long, default_value = "latest")]
  snapshot: String,
  #[arg(long)]
  from: Option<String>,
}

#[derive(Subcommand)]
pub enum BackupCmd {
  /// 列出当前和历史业务备份仓库及可用的全局操作。
  Maintenance,
  /// 检查全部业务仓库的索引并抽查 1% 的数据包。
  Check,
  /// 无损迁移历史备份仓库，支持断点续传，保留旧仓库。
  Move {
    #[arg(required_unless_present = "core", conflicts_with = "core")]
    service: Option<String>,
    #[arg(long)]
    core: bool,
    #[arg(long, required_unless_present = "abort")]
    to: Option<String>,
    #[arg(long)]
    from: Option<String>,
    /// 只检查连通性、源快照和目标仓库冲突。
    #[arg(long, conflicts_with = "abort")]
    dry_run: bool,
    /// 丢弃续传进度，两端文件均保留。
    #[arg(long)]
    abort: bool,
    /// 确认归档目标机上的旧仓库，格式为 backup-move/<名称>。
    #[arg(long)]
    confirm: Option<String>,
    #[arg(long)]
    no_wait: bool,
  },
  /// 给历史业务仓库加上服务专属口令。
  Migrate,
  /// 验证业务仓库的新口令后，摘除并清理旧全局口令。
  CleanupLegacy {
    /// 紧急跳过数据库热快照，需要 Admin。
    #[arg(long)]
    skip_snapshot: bool,
    #[arg(long)]
    confirm: Option<String>,
  },
  /// 开启每天自动备份（先停服务、备份、再启动，通常几秒）。
  Enable {
    service: String,
    /// 备份存到哪台服务器，不能是服务所在的服务器。
    #[arg(long)]
    to: String,
    #[arg(long)]
    exclude: Vec<String>,
    #[command(flatten)]
    retention: BackupRetentionArgs,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 查看或修改备份目标、排除规则和保留策略。
  Set {
    service: String,
    #[arg(long)]
    to: Option<String>,
    #[arg(long)]
    exclude: Vec<String>,
    #[arg(long, conflicts_with = "clear_exclude")]
    unset_exclude: Vec<String>,
    #[arg(long)]
    clear_exclude: bool,
    #[command(flatten)]
    retention: BackupRetentionArgs,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 关闭自动备份。已有的快照保留在备份服务器上。
  Disable {
    service: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 立即备份一次并等待结束。
  Run {
    service: String,
    #[arg(long)]
    keep: bool,
    #[arg(long)]
    note: Option<String>,
    /// 不等待执行结束，只返回 run_id。
    #[arg(long)]
    no_wait: bool,
  },
  /// 备份记录和快照。
  List {
    service: String,
    #[arg(long)]
    from: Option<String>,
  },
  /// 浏览备份快照里的文件。
  Ls {
    service: String,
    #[arg(default_value = "")]
    path: String,
    #[command(flatten)]
    lookup: BackupLookup,
    #[arg(long)]
    recursive: bool,
    #[arg(long, default_value_t = 500)]
    limit: u32,
  },
  /// 从快照提取一个文件到本地或 stdout。
  Extract {
    service: String,
    path: String,
    #[command(flatten)]
    lookup: BackupLookup,
    #[arg(short = 'o', long)]
    output: Option<String>,
    #[arg(long)]
    force: bool,
  },
  /// 预览恢复差异，或比较两份快照。
  Diff {
    service: String,
    #[command(flatten)]
    lookup: BackupLookup,
    #[arg(long)]
    base: Option<String>,
    #[arg(long, default_value_t = 500)]
    limit: u32,
  },
  /// 设置或撤销快照留底，修改快照备注。
  Keep {
    service: String,
    snapshot: String,
    #[arg(long)]
    from: Option<String>,
    #[arg(long)]
    off: bool,
    #[arg(long, conflicts_with = "unset_note")]
    note: Option<String>,
    #[arg(long)]
    unset_note: bool,
  },
  /// 清理业务备份仓库残留的锁。
  Unlock {
    service: String,
    #[arg(long)]
    from: Option<String>,
    #[arg(long)]
    stale_only: bool,
  },
  /// 控制面异地灾备（数据库和密钥）。本机快速回退用 `wharf ops core snapshot`。
  /// 不带参数时查看状态和恢复命令。
  /// `--to` 开启或换备份服务器，会要求输入登录密码：它会成为恢复口令。
  Core {
    #[arg(long, conflicts_with = "run")]
    to: Option<String>,
    /// 立即备份一次。
    #[arg(long)]
    run: bool,
    /// 清理控制面备份仓库残留的锁。
    #[arg(long, conflicts_with_all = ["to", "run"])]
    unlock: bool,
    #[arg(long, requires = "unlock")]
    stale_only: bool,
    #[arg(long, requires = "run")]
    keep: bool,
    #[arg(long, requires = "run")]
    note: Option<String>,
    #[command(flatten)]
    retention: BackupRetentionArgs,
    /// 只读验证登录密码可用于灾备恢复。
    #[arg(long, conflicts_with_all = ["to", "run", "unlock", "export"])]
    verify_password: bool,
    /// 用控制面登录密码加密导出离线灾备包。
    #[arg(long, conflicts_with_all = ["to", "run", "unlock"])]
    export: bool,
    /// 输出路径或目录，- 表示 stdout。
    #[arg(short, long, requires = "export")]
    output: Option<std::path::PathBuf>,
    /// 覆盖已有普通文件。
    #[arg(long, requires = "export")]
    force: bool,
  },
  /// 恢复快照：停服务、恢复数据、启动。原来的数据改名保留在 /srv/.wharf-restore/ 下。
  Restore {
    service: String,
    #[arg(long)]
    from: Option<String>,
    /// 紧急跳过数据库热快照，需要 Admin。
    #[arg(long)]
    skip_snapshot: bool,
    /// 快照 id（见 `wharf data backup list`），默认最新的。
    #[arg(long, default_value = "latest")]
    snapshot: String,
    /// 必须写 `service/<名称>`：恢复会覆盖现有数据。
    #[arg(long)]
    confirm: Option<String>,
    #[arg(long)]
    no_wait: bool,
  },
}

#[derive(Subcommand)]
pub enum RunCmd {
  List {
    #[arg(long, default_value_t = 20)]
    limit: u32,
    #[arg(long)]
    failed: bool,
    #[arg(long, value_parser = ["running", "succeeded", "cancelled", "failed"])]
    status: Option<String>,
  },
  /// 续跑一次失败或取消执行中未完成的步骤。
  Retry {
    run_id: String,
    #[arg(long)]
    no_wait: bool,
  },
  Show {
    run_id: String,
  },
  /// 查看执行与构建日志，支持按步骤、关键字和报错筛选。
  Logs {
    run_id: String,
    /// 只看第几步，从 1 开始。
    #[arg(long)]
    step: Option<usize>,
    /// 最多输出多少行或多少种报错。
    #[arg(long, default_value_t = 500, conflicts_with = "all")]
    tail: u32,
    /// 返回完整日志，单次最多 2 MiB。
    #[arg(long)]
    all: bool,
    /// 只看含这个关键字的行，不分大小写。
    #[arg(long)]
    grep: Option<String>,
    /// 只看报错并合并同类计数。
    #[arg(long)]
    errors: bool,
    /// 每行最多多少字符。
    #[arg(long)]
    max_line: Option<usize>,
    #[command(flatten)]
    search: Box<log_options::SearchArgs>,
  },
  /// 等待执行结束。
  Wait {
    run_id: String,
  },
  Cancel {
    run_id: String,
  },
  /// 查看当前或最近一次带保险执行的状态与倒计时。
  Armed,
  /// 确认带保险执行生效并解除自动回滚。
  Confirm {
    run_id: Option<String>,
  },
  /// 主动撤回等待确认中的带保险执行。
  Rollback {
    run_id: Option<String>,
    #[arg(long)]
    reason: Option<String>,
  },
  /// 查看当前正在执行和排队等待的操作锁队列。
  Queue,
}

#[derive(Subcommand)]
pub enum TokenCmd {
  /// 作废所有网页会话、API 令牌和门禁凭证。
  RevokeAll {
    #[arg(long)]
    confirm: Option<String>,
  },
  List,
  /// 只读推演，不会真的发出被推演的请求或修改数据。
  Explain {
    name: String,
    /// 要推演的服务。
    #[arg(long)]
    service: Option<String>,
    /// 假设请求来自这个 IP 地址。
    #[arg(long)]
    from: Option<String>,
    /// 要推演的 HTTP 方法，例如 GET。
    #[arg(long, requires = "path")]
    method: Option<String>,
    /// 要推演的请求路径，以 /api/ 开头。
    #[arg(long, requires = "method")]
    path: Option<String>,
  },
  /// 新建 token（只显示这一次）。给 AI 常用 `--perms plan,apply,exec`；监控小组件可用 `--perms summary`。
  Create {
    name: String,
    /// 权限点，逗号分隔：summary、use、read、plan、apply、confirm、exec、host、admin。
    /// 只选 summary、use 中的一项或两项时不附带 read。use 可调用服务动作，
    /// 包括获取所绑定面板里任意用户的连接地址。admin 已含 use，exec 不含 use。
    #[arg(
      long,
      conflicts_with = "scope",
      required_unless_present = "scope"
    )]
    perms: Option<String>,
    /// 旧档位预设：read、plan、apply_safe、apply_all。
    #[arg(long, value_parser = ["read", "plan", "apply_safe", "apply_all"])]
    scope: Option<String>,
    /// 有效期，例如 30m、12h、7d 或 2026-12-31。
    #[arg(long)]
    expires: Option<String>,
    /// 允许的来源地址或网段，逗号分隔。
    #[arg(long)]
    from: Option<String>,
    /// 允许操作的服务，逗号分隔。
    #[arg(long)]
    services: Option<String>,
    /// 最大使用次数（用完最后一次后自动销毁）。
    #[arg(long)]
    max_uses: Option<u32>,
  },
  /// 修改访问令牌的权限和限制。
  Set {
    name: String,
    /// 权限点，逗号分隔。
    #[arg(long)]
    perms: Option<String>,
    /// 有效期，例如 30m、12h、7d、2026-12-31，或用 never 清除。
    #[arg(long)]
    expires: Option<String>,
    /// 允许的来源地址或网段，逗号分隔，或用 any 清除。
    #[arg(long)]
    from: Option<String>,
    /// 允许操作的服务，逗号分隔，或用 all 清除。
    #[arg(long)]
    services: Option<String>,
    /// 最大使用次数（必须大于当前已使用次数）。
    #[arg(long)]
    max_uses: Option<u32>,
    /// 只预览会改什么，不执行。
    #[arg(long)]
    dry_run: bool,
    #[arg(long, conflicts_with = "expires")]
    unset_expires: bool,
    #[arg(long, conflicts_with = "from")]
    unset_from: bool,
    #[arg(long, conflicts_with = "services")]
    unset_services: bool,
    #[arg(long, conflicts_with = "max_uses")]
    unset_max_uses: bool,
  },
  /// 轮换访问令牌（保留权限与限制，重置已用次数；加 --grace 24h 开启双值平滑过渡）。
  Rotate {
    name: String,
    /// 旧令牌继续有效的过渡窗口，例如 1h、24h、7d；不传时旧值立即失效。
    #[arg(long)]
    grace: Option<String>,
    /// 新的有效期（30m、12h、7d、2026-12-31 或 never）；不传时沿用旧有效期。
    #[arg(long)]
    expires: Option<String>,
  },
  Rm {
    name: String,
  },
}

fn changed_cursor(value: &str) -> Result<String, &'static str> {
  if (1..=64).contains(&value.len())
    && !matches!(value, "." | "..")
    && value.bytes().all(|byte| {
      byte.is_ascii_alphanumeric() || b"._-".contains(&byte)
    })
  {
    Ok(value.to_string())
  } else {
    Err(
      "游标名只允许 1 到 64 个字母、数字、.、_、-，且不能是 . 或 ..",
    )
  }
}

fn wants_json() -> bool {
  std::env::args_os()
    .skip(1)
    .take_while(|arg| arg != "--")
    .any(|arg| {
      let arg = arg.to_string_lossy();
      let flag = arg.split('=').next().unwrap_or_default();
      matches!(
        flag,
        "--json" | "--fields" | "--page-size" | "--changed"
      )
    })
}

fn quiet_supported(
  app: &clap::Command,
  matches: &clap::ArgMatches,
) -> bool {
  let mut path = Vec::new();
  let mut cmd = app;
  let mut args = matches;
  while let Some((sub, nested)) = args.subcommand() {
    path.push(sub);
    cmd = cmd.find_subcommand(sub).expect("已解析的子命令");
    args = nested;
  }
  let path = command_paths::business_path(&path);
  if path == ["x"] {
    return !args.contains_id("service");
  }
  let flag = |id| {
    args
      .try_get_one::<bool>(id)
      .ok()
      .flatten()
      .copied()
      .unwrap_or_default()
  };
  if flag("print_dockerfile")
    || flag("detect_only")
    || (path == ["up"] && flag("init"))
    || (path == ["pubsvc", "bind"] && flag("dry_run"))
    || (path == ["undo"] && (flag("status") || flag("list")))
  {
    return false;
  }
  if path == ["gateway", "rotate-link"]
    || matches!(path, ["secret", "rotate" | "rollback"])
  {
    return flag("apply");
  }
  if cmd.get_arguments().any(|arg| arg.get_id() == "apply")
    && cmd.get_arguments().any(|arg| arg.get_id() == "note")
  {
    return true;
  }
  (path == ["backup", "core"] && flag("run"))
    || matches!(
      path,
      ["apply"]
        | ["diff"]
        | ["service", "file", "diff"]
        | ["wait", _]
        | ["run", "list" | "retry" | "wait"]
        | ["service", "files" | "history" | "restart" | "rebuild"]
        | ["service", "files", "ls"]
        | ["core", "snapshot", "list"]
        | ["backup", "run" | "restore" | "list"]
        | ["alert", "suppress", "list"]
        | ["task", "ls"]
        | ["sso", "account", "list"]
        | ["notify" | "gate", "key", "list"]
        | ["gate", "pass", "list"]
        | ["share"]
        | ["share", "list"]
        | ["allow-me"]
        | ["allow-me", "list"]
        | ["route", "ban", "list"]
        | ["route", "ban", "auto", "show"]
        | ["pubsvc", "list" | "bindings"]
        | [
          "server"
            | "service"
            | "route"
            | "gateway"
            | "account"
            | "edge"
            | "token"
            | "secret"
            | "bookmark"
            | "external"
            | "notify",
          "list"
        ]
        | ["plan", "list"]
    )
}

#[tokio::main]
async fn main() {
  use clap::error::ErrorKind;
  let app = command_paths::app();
  let argv = x::prepare(&app, std::env::args_os().collect());
  let parse = command_paths::parse(&app, &argv);
  let (mut cli, matches) = match parse {
    Ok(parsed) => parsed,
    Err(err) => {
      if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
      ) {
        let _ = err.print();
        std::process::exit(0);
      }
      let cloud = argv.windows(2).any(|pair| {
        pair[0] == "server"
          && (pair[1] == "firewall" || pair[1] == "power")
      });
      if argv.iter().any(|arg| arg == "session")
        && app
          .clone()
          .ignore_errors(true)
          .try_get_matches_from(&argv)
          .is_ok_and(|m| m.subcommand_name() == Some("session"))
      {
        print::error(
          &wharf_api_types::ApiError::invalid("会话命令参数有误")
            .with_hint("用 wharf session <子命令> --help 查看参数"),
          true,
        );
      } else if (cloud || wants_json())
        && !ssh::proxy_invocation(&app, &argv)
      {
        let text = err.to_string();
        let message = text
          .lines()
          .next()
          .unwrap_or_default()
          .trim_start_matches("error: ");
        let mut api = wharf_api_types::ApiError::invalid(message);
        if let Some(hint) = text
          .lines()
          .find_map(|line| line.trim().strip_prefix("tip: "))
        {
          api = api.with_hint(hint);
        } else if cloud {
          api = api.with_hint("使用 --help 查看服务器操作参数");
        }
        print::error(&api, true);
      } else {
        let _ = err.print();
      }
      std::process::exit(1);
    }
  };
  if matches!(cli.command, Command::X(_)) && cli.changed.is_some() {
    print::error(
      &wharf_api_types::ApiError::invalid(
        "wharf x 不支持 --changed，动作结果可能包含连接地址，不能缓存到本机",
      ),
      true,
    );
    std::process::exit(1);
  }
  let session = matches!(cli.command, Command::Session(_));
  if cli.quiet && !quiet_supported(&app, &matches) {
    print::error(&print::quiet_unsupported(), session);
    std::process::exit(1);
  }
  print::set_quiet(cli.quiet);
  if let Some(fields) = &cli.fields {
    print::set_fields(fields);
    cli.json = true;
  }
  if session || cli.page_size.is_some() || cli.changed.is_some() {
    cli.json = true;
  }
  let cloud = matches!(
    cli.command,
    Command::Server(
      ServerCmd::Firewall { .. } | ServerCmd::Power { .. }
    )
  );
  if cloud {
    cli.json = true;
  }
  print::set_json(cli.json);
  if let Command::Verify(ref mut args) = cli.command
    && let Err(err) = commands::verify::hydrate_checks(
      args,
      matches.subcommand_matches("verify"),
    )
  {
    if let client::CliError::Api(api) = err {
      print::error(&api, cli.json);
    }
    std::process::exit(1);
  }
  if let Some(reason) = &cli.reason {
    let _ = client::REASON.set(reason.clone());
  }
  let changed_url = cli
    .url
    .clone()
    .or_else(|| std::env::var("WHARF_URL").ok())
    .or_else(|| {
      client::Config::load_checked().ok().and_then(|cfg| cfg.url)
    })
    .unwrap_or_default();
  let matched_cmd_path = command_paths::matched_path(&matches);
  let canonical_cmd_path =
    command_paths::business_path(&matched_cmd_path);
  let canonical_args = collect_changed_args(&matches);
  view::set(
    cli.page_size.map(|size| (size, cli.page)),
    cli.changed.as_deref().map(|cursor| view::ChangedKey {
      cursor,
      url: changed_url.as_str(),
      cmd_path: canonical_cmd_path,
      args: &canonical_args,
    }),
    cli.include_volatile,
  );
  let as_json = cli.json && canonical_cmd_path != ["ssh", "proxy"];
  if !as_json && !cli.quiet {
    let path = command_paths::matched_path(&matches);
    if let Some(group) =
      path.first().and_then(|name| command_paths::group(name))
      && path != ["shell"]
    {
      eprintln!("请改用 wharf {group} {}。", path.join(" "));
    }
  }
  let code = match commands::run(cli).await {
    Ok(()) => 0,
    Err(client::CliError::Exit(code)) => code,
    Err(client::CliError::Api(mut e)) => {
      if cloud && e.hint.is_none() {
        e = e.with_hint("请先核对云端状态和执行记录，再重新预览");
      }
      print::error(&e, as_json);
      e.code.exit_code()
    }
  };
  std::process::exit(code);
}

fn collect_changed_args(
  matches: &clap::ArgMatches,
) -> std::collections::BTreeMap<String, Vec<String>> {
  let mut out = std::collections::BTreeMap::new();
  let mut cur = Some(matches);
  let mut depth = 0usize;
  while let Some(m) = cur {
    for id in m.ids() {
      let key = id.as_str();
      if matches!(
        key,
        "changed"
          | "include_volatile"
          | "json"
          | "quiet"
          | "url"
          | "token"
          | "reason"
      ) {
        continue;
      }
      if m.value_source(key)
        != Some(clap::parser::ValueSource::CommandLine)
      {
        continue;
      }
      let vals: Vec<String> = if let Some(raw) = m.get_raw(key) {
        raw.map(|s| s.to_string_lossy().into_owned()).collect()
      } else if let Ok(Some(b)) = m.try_get_one::<bool>(key) {
        vec![b.to_string()]
      } else if let Ok(Some(n)) = m.try_get_one::<u8>(key) {
        vec![n.to_string()]
      } else {
        vec!["true".into()]
      };
      out.insert(format!("{depth}:{key}"), vals);
    }
    depth += 1;
    cur = m.subcommand().map(|(_, sub)| sub);
  }
  out
}

#[derive(Subcommand)]
pub enum NotifyCmd {
  /// 列出全部支持的通知渠道及其配置状态。
  List,
  /// 给已配置的渠道发一条测试消息（可按 `--channel` 定向单发）。
  Test {
    /// 只测试指定渠道。
    #[arg(long, value_parser = ["feishu", "webhook", "bark", "telegram", "dingtalk"])]
    channel: Option<String>,
  },
  /// 管理命名通知对象（增删改、启停、单对象测试；可供告警规则定向分流）。
  #[command(subcommand)]
  Target(NotifyTargetCmd),
  /// 通知地址：给自己的服务和脚本发通知用，`POST <地址>`，正文就是消息，
  /// 或者发 JSON `{"title": "...", "text": "...", "level": "urgent|digest", "dedupe_key": "...", "cooldown": "10m"}`。每个凭证每分钟最多 20 条。
  #[command(subcommand)]
  Key(NotifyKeyCmd),
}

#[derive(Subcommand)]
pub enum WebhookCmd {
  /// 自测出站通用 Webhook 或指定事件订阅 Webhook（支持 `--dry-run` 预览签名与载荷）。
  Test {
    /// 只构建载荷与 HMAC 签名头，不发实际 HTTP 请求。
    #[arg(long)]
    dry_run: bool,
    /// 自定义测试标题。
    #[arg(long)]
    title: Option<String>,
    /// 自定义测试正文。
    #[arg(long)]
    body: Option<String>,
    /// 指定事件订阅名（留空时测通用通知 Webhook）。
    #[arg(long)]
    subscription: Option<String>,
    /// 测试事件订阅时的样例事件类型（默认 deploy.succeeded）。
    #[arg(long, requires = "subscription")]
    event_kind: Option<String>,
  },
}

#[derive(Subcommand)]
pub enum NotifyTargetCmd {
  /// 列出全部通知对象（含内置全局默认对象 `default` 与自定义命名对象）。
  List,
  /// 新增命名通知对象（凭据加密存入密钥表，不落明文）。
  Add {
    /// 对象 ID（小写字母、数字、-、_，不能为 default）。
    id: String,
    /// 渠道类型：feishu、webhook、bark、telegram、dingtalk。
    #[arg(long, value_parser = ["feishu", "webhook", "bark", "telegram", "dingtalk"])]
    kind: String,
    /// 展示名称（留空则与 ID 相同）。
    #[arg(long, default_value = "")]
    name: String,
    /// Webhook / 机器人 / Bark 地址（feishu、webhook、bark、dingtalk 必填）。
    #[arg(long)]
    url: Option<String>,
    /// 可选签名密钥（feishu、webhook、dingtalk）。
    #[arg(long)]
    secret: Option<String>,
    /// Telegram Bot Token（telegram 必填）。
    #[arg(long)]
    bot_token: Option<String>,
    /// Telegram Chat ID（telegram 必填）。
    #[arg(long)]
    chat_id: Option<String>,
    /// 创建后初始设为停用状态。
    #[arg(long)]
    disabled: bool,
  },
  /// 修改命名通知对象的名称、启用状态或凭据（只改传入的选项）。
  Set {
    id: String,
    #[arg(long)]
    name: Option<String>,
    /// 启用该通知对象。
    #[arg(long, conflicts_with = "off")]
    on: bool,
    /// 停用该通知对象。
    #[arg(long)]
    off: bool,
    /// 更新通知地址。
    #[arg(long)]
    url: Option<String>,
    /// 更新可选签名密钥。
    #[arg(long, conflicts_with = "clear_secret")]
    secret: Option<String>,
    /// 清除可选签名密钥。
    #[arg(long)]
    clear_secret: bool,
    /// 更新 Telegram Bot Token。
    #[arg(long)]
    bot_token: Option<String>,
    /// 更新 Telegram Chat ID。
    #[arg(long)]
    chat_id: Option<String>,
  },
  /// 删除指定命名通知对象（若仍被告警规则绑定会拒绝删除）。
  Rm { id: String },
  /// 向指定通知对象（含 `default`）发送一条测试消息。
  Test { id: String },
}

#[derive(Subcommand)]
pub enum NotifyKeyCmd {
  /// 新建（同名已有时换新地址，旧地址失效）。地址存进密钥 `NOTIFY_URL_<名字>`，
  /// 服务的环境变量里写 `[[NOTIFY_URL_<名字>]]` 引用。
  Add {
    name: String,
    /// 把地址打印出来（地址就是凭证，给 Wharf 以外的脚本用时才需要）。
    #[arg(long)]
    show: bool,
  },
  List,
  /// 删除，地址立即失效，对应的密钥一起删。
  Rm {
    name: String,
  },
}

#[derive(Subcommand)]
pub enum EgressCmd {
  /// 从目标机器经过分流出口检查一个 HTTP(S) URL。
  Check {
    server: String,
    /// 要检查的网址。参数标识不能与全局 `--url` 相同，否则会改掉控制面地址。
    #[arg(id = "check_url", value_name = "URL")]
    url: String,
  },
  /// 设置控制面调厂商 API 经哪台出口（按那台的规则分流）；空字符串直连。
  Api {
    server: Option<String>,
    #[arg(long, conflicts_with = "server")]
    off: bool,
  },
  /// 列出预置分组和包含的域名。
  Presets,
  /// 查看指定服务器出口分流代理的内存环形日志与按域名汇总。
  Log {
    server: String,
    /// 最多返回多少条（1～200，默认 50）。
    #[arg(long)]
    limit: Option<u32>,
    /// 只看失败连接。
    #[arg(long, conflicts_with_all = ["direct", "via"])]
    failed: bool,
    /// 只看直连记录。
    #[arg(long, conflicts_with_all = ["failed", "via"])]
    direct: bool,
    /// 只看走出口或回退直连的记录。
    #[arg(long, conflicts_with_all = ["failed", "direct"])]
    via: bool,
    /// 按目标域名聚合显示请求数、分流路径与字节数排行。
    #[arg(long)]
    top: bool,
  },
}

#[test]
fn limits_autoupdate_serverset_watchunit_readonly() {
  for args in [
    &["service", "port-check", "app", "http"][..],
    &["service", "monitor", "app"],
    &["service", "heartbeat", "app"],
    &["service", "limits", "app"],
    &["service", "auto-update", "app"],
    &["service", "set", "app"],
    &["service", "inspect", "app"],
    &["service", "env", "live", "app"],
    &["service", "debug", "app"],
    &["egress", "log", "s1"],
    &["server", "set", "s1"],
    &["server", "watch-unit", "s1", "app.service"],
    &["route", "guard", "a.test"],
    &["route", "upstream", "a.test"],
    &["route", "traffic", "a.test"],
    &["route", "cors", "a.test"],
    &["route", "well-known", "a.test"],
    &["route", "bearer", "a.test"],
    &["allow-me"],
    &["token", "set", "example"],
    &["gate", "key", "set", "example"],
    &["share"],
    &["sso", "email"],
    &["secret", "restrict", "EXAMPLE"],
    &["external", "set", "example"],
    &["egress", "api"],
  ] {
    let cli = Cli::try_parse_from(
      std::iter::once("wharf").chain(args.iter().copied()),
    );
    assert!(cli.is_ok(), "{args:?}");
  }
}

#[test]
fn share_and_gate_cli_parsing() {
  for args in [
    &["share"][..],
    &["share", "list"],
    &[
      "share",
      "blog",
      "--ttl",
      "2h",
      "--pin",
      "auto",
      "--max-uses",
      "3",
      "--keep",
      "--apply",
    ],
    &["share", "blog", "--ttl", "2h", "--gate"],
    &["share", "blog", "--ttl", "2h", "--auth"],
    &["share", "renew", "a.example.test", "--ttl", "4h", "--keep"],
    &["share", "prune", "--exhausted", "--apply"],
    &[
      "gate",
      "key",
      "add",
      "ci",
      "--host",
      "a.test",
      "--expires",
      "7d",
      "--paths",
      "/api/*",
      "--from",
      "10.0.0.0/8",
      "--max-uses",
      "5",
    ],
    &[
      "gate",
      "key",
      "set",
      "ci",
      "--add-path",
      "/metrics",
      "--unset-max-uses",
      "--dry-run",
    ],
    &[
      "gate",
      "pass",
      "add",
      "a.test",
      "--ttl",
      "2h",
      "--uses",
      "1",
      "--session-ttl",
      "1h",
      "--note",
      "demo",
    ],
    &["gate", "pass", "list"],
    &["gate", "pass", "rm", "gp_123"],
  ] {
    let cli = Cli::try_parse_from(
      std::iter::once("wharf").chain(args.iter().copied()),
    );
    assert!(cli.is_ok(), "{args:?}: {:?}", cli.err());
  }
  // --pin 与 --gate 互斥
  assert!(
    Cli::try_parse_from([
      "wharf", "share", "blog", "--ttl", "2h", "--pin", "1234",
      "--gate"
    ])
    .is_err()
  );
}

#[test]
fn host_ops_v1_cli_commands_parse_and_route() {
  let app = command_paths::app();
  for words in [
    &["server", "host-unit", "s1", "status", "app"][..],
    &["server", "host-unit", "s1", "start", "app.service"],
    &["server", "host-unit", "s1", "stop", "app.service"],
    &["server", "host-unit", "s1", "restart", "app.service"],
    &[
      "server",
      "prune",
      "s1",
      "--dry-run",
      "--keep-days",
      "7",
      "--only",
      "images",
    ],
    &["server", "prune", "s1", "--only", "build-cache"],
    &["server", "image", "ls", "s1", "--unused"],
    &["server", "image", "rm", "s1", "nginx:1.25"],
    &[
      "server", "ports", "s1", "--scope", "loopback", "--proto",
      "tcp", "--port", "5432",
    ],
    &[
      "server",
      "recommend",
      "--memory",
      "512m",
      "--disk",
      "2g",
      "--region",
      "cn",
    ],
    &[
      "capacity",
      "--evacuate",
      "s1",
      "--add",
      "512m,2g",
      "--add",
      "1g",
      "--days",
      "14",
    ],
    &["inspect", "capacity", "--evacuate", "s1"],
  ] {
    let argv: Vec<_> = std::iter::once("wharf")
      .chain(words.iter().copied())
      .collect();
    assert!(
      command_paths::parse(&app, &argv).is_ok(),
      "命令解析失败：{words:?}"
    );
  }
}
#[cfg(test)]
mod quiet_arg_tests {
  use clap::CommandFactory;

  #[test]
  fn grouped_commands_keep_quiet_rules_and_exec_arguments() {
    use super::{Command, command_paths};
    let app = command_paths::app();
    for (words, quiet) in [
      (&["-q", "task", "list"][..], true),
      (&["ops", "task", "ls", "-q"][..], true),
      (&["backup", "core", "--run", "-q"][..], true),
      (&["data", "backup", "core", "--run", "-q"][..], true),
      (&["data", "backup", "core", "-q"][..], false),
      (&["ops", "core", "snapshot", "list", "-q"][..], true),
    ] {
      let argv: Vec<_> = std::iter::once("wharf")
        .chain(words.iter().copied())
        .collect();
      let (cli, matches) = command_paths::parse(&app, &argv).unwrap();
      assert!(cli.quiet);
      assert_eq!(
        super::quiet_supported(&app, &matches),
        quiet,
        "{words:?}"
      );
    }
    for group in [&[][..], &["config"][..]] {
      for edit in [&[][..], &["--timezone", "UTC"][..]] {
        let argv: Vec<_> = std::iter::once("wharf")
          .chain(group.iter().copied())
          .chain(["defaults", "--server", "s1"])
          .chain(edit.iter().copied())
          .collect();
        assert!(matches!(
          command_paths::parse(&app, &argv).unwrap().0.command,
          Command::Defaults(_)
        ));
      }
    }
    for group in [&[][..], &["server"][..]] {
      let parse = |tail: &[&str]| {
        let argv: Vec<_> = std::iter::once("wharf")
          .chain(group.iter().chain(tail).copied())
          .collect();
        command_paths::parse(&app, &argv).unwrap().0.command
      };
      assert!(matches!(
        parse(&["exec", "s1", "--script", "-"]),
        Command::Exec { command: None, .. }
      ));
      assert!(matches!(
        parse(&["exec", "s1", "--", "--quiet"]),
        Command::Exec { command: Some(command), .. } if command == "--quiet"
      ));
    }
  }

  #[test]
  fn quiet_support_for_21_2_commands() {
    let app = super::Cli::command();
    for (args, supported) in [
      (
        &["service", "restart", "app", "--container", "db"][..],
        true,
      ),
      (
        &[
          "service",
          "deploy",
          "app",
          "--container",
          "db",
          "--add-env",
          "X=1",
        ][..],
        true,
      ),
      (&["exec", "s1", "--script", "fixture.sh"][..], false),
      (
        &["service", "exec", "app", "--script", "fixture.sh"][..],
        false,
      ),
      (&["service", "render", "app"][..], false),
      (&["service", "logs", "app", "--container", "db"][..], false),
      (&["task", "set", "fixture"][..], false),
      (&["task", "enable", "fixture"][..], false),
      (&["task", "disable", "fixture"][..], false),
      (&["task", "cancel", "1"][..], false),
      (&["task", "run", "fixture"][..], false),
      (&["task", "logs", "fixture", "--run", "1"][..], false),
    ] {
      let matches = app
        .clone()
        .try_get_matches_from(
          ["wharf", "-q"].into_iter().chain(args.iter().copied()),
        )
        .unwrap();
      assert_eq!(
        super::quiet_supported(&app, &matches),
        supported,
        "{args:?}"
      );
    }
  }

  #[test]
  fn quiet_rejects_json_and_unsupported_commands_before_dispatch() {
    let app = super::Cli::command();
    let parse =
      |args: &[&str]| app.clone().try_get_matches_from(args);
    assert!(
      parse(&["wharf", "service", "list", "-q", "--json"]).is_err()
    );
    let status = parse(&["wharf", "status", "-q"]).unwrap();
    assert!(!super::quiet_supported(&app, &status));
    let plan = parse(&["wharf", "-q", "plan"]).unwrap();
    assert!(super::quiet_supported(&app, &plan));
    let plans = parse(&["wharf", "plan", "list", "-q"]).unwrap();
    assert!(super::quiet_supported(&app, &plans));
    let diff = parse(&["wharf", "diff", "-q"]).unwrap();
    assert!(super::quiet_supported(&app, &diff));
    let file_diff =
      parse(&["wharf", "service", "file", "diff", "app", "-q"])
        .unwrap();
    assert!(super::quiet_supported(&app, &file_diff));
    let up = parse(&["wharf", "up", "-q"]).unwrap();
    assert!(super::quiet_supported(&app, &up));
    let up_init = parse(&["wharf", "up", "--init", "-q"]).unwrap();
    assert!(!super::quiet_supported(&app, &up_init));
  }

  #[test]
  fn p28_6_events_webhook_and_prometheus_cli_parse() {
    let app = super::command_paths::app();
    for argv in [
      &[
        "wharf",
        "inspect",
        "events",
        "--since",
        "10",
        "--kind",
        "deploy.*",
        "--subject",
        "web",
        "--limit",
        "20",
      ][..],
      &["wharf", "inspect", "events", "webhook", "list"][..],
      &[
        "wharf",
        "inspect",
        "events",
        "webhook",
        "set",
        "ops",
        "--url",
        "https://example.com/hook",
        "--secret",
        "s1",
        "--kind",
        "deploy.*",
        "--kind",
        "expiry.*",
      ][..],
      &["wharf", "inspect", "events", "webhook", "rm", "ops"][..],
      &[
        "wharf",
        "ops",
        "webhook",
        "test",
        "--subscription",
        "ops",
        "--event-kind",
        "deploy.failed",
        "--dry-run",
      ][..],
      &["wharf", "inspect", "metrics", "--prometheus"][..],
      &["wharf", "inspect", "metrics", "web", "--range", "1h"][..],
    ] {
      assert!(
        super::command_paths::parse(&app, argv).is_ok(),
        "{argv:?}"
      );
    }
    assert!(
      super::command_paths::parse(
        &app,
        &[
          "wharf",
          "ops",
          "webhook",
          "test",
          "--event-kind",
          "deploy.failed"
        ],
      )
      .is_err()
    );
    assert!(
      super::command_paths::parse(
        &app,
        &["wharf", "inspect", "metrics"],
      )
      .is_err()
    );
    assert!(
      super::command_paths::parse(
        &app,
        &["wharf", "inspect", "metrics", "web", "--prometheus"],
      )
      .is_err()
    );
  }

  #[test]
  fn exec_guard_v1_cli_commands_parse_and_route() {
    use super::{Command, CoreCmd, RunCmd, command_paths};
    let app = command_paths::app();
    let parse = |args: &[&str]| command_paths::parse(&app, args);
    assert!(matches!(
      parse(&[
        "wharf",
        "apply",
        "p1",
        "--confirm-within",
        "3m",
        "--wait-lock",
        "60"
      ])
      .unwrap()
      .0
      .command,
      Command::Apply {
        confirm_within: Some(_),
        wait_lock: Some(60),
        ..
      }
    ));
    assert!(matches!(
      parse(&["wharf", "undo", "--status"]).unwrap().0.command,
      Command::Undo(args) if args.status
    ));
    assert!(matches!(
      parse(&["wharf", "undo", "r1", "--apply"]).unwrap().0.command,
      Command::Undo(args) if args.run_id.as_deref() == Some("r1") && args.apply.apply
    ));
    assert!(matches!(
      parse(&["wharf", "run", "armed"]).unwrap().0.command,
      Command::Run(RunCmd::Armed)
    ));
    assert!(matches!(
      parse(&["wharf", "run", "confirm", "r1"]).unwrap().0.command,
      Command::Run(RunCmd::Confirm { run_id: Some(_) })
    ));
    assert!(matches!(
      parse(&["wharf", "run", "rollback", "--reason", "测试"])
        .unwrap()
        .0
        .command,
      Command::Run(RunCmd::Rollback {
        reason: Some(_),
        ..
      })
    ));
    assert!(matches!(
      parse(&["wharf", "run", "queue"]).unwrap().0.command,
      Command::Run(RunCmd::Queue)
    ));
    assert!(matches!(
      parse(&["wharf", "ops", "upgrade", "--dry-run"])
        .unwrap()
        .0
        .command,
      Command::Upgrade { dry_run: true, .. }
    ));
    assert!(matches!(
      parse(&["wharf", "ops", "core", "rollback", "--dry-run"])
        .unwrap()
        .0
        .command,
      Command::Core(CoreCmd::Rollback(args)) if args.dry_run
    ));
    // --status 与 --apply 互斥，应直接报错。
    assert!(
      parse(&["wharf", "undo", "--status", "--apply"]).is_err()
    );
    // --snapshot 必须搭配 --restore-db。
    assert!(
      parse(&[
        "wharf",
        "ops",
        "core",
        "rollback",
        "--snapshot",
        "s1"
      ])
      .is_err()
    );
  }
}
