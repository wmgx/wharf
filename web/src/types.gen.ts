// 自动生成，不要手改。
// 重新生成：cargo run -q -p wharf-cli -- schema web | node web/scripts/gen-types.mjs > web/src/types.gen.ts

export interface AccessIpHostCount {
  count: number;
  host: string;
}

export interface AccessIpSummary {
  /**
   * 该 IP 命中的域名及次数（按次数降序）。
   */
  hosts?: AccessIpHostCount[];
  ip: string;
  /**
   * 窗口内命中筛选条件的请求次数。
   */
  matched: number;
  protected_reason?: string | null;
  /**
   * 代表性请求路径（不含 query，最多 5 条）。
   */
  sample_paths?: string[];
  /**
   * 窗口内该 IP 的总请求次数（未知时为 0）。
   */
  total: number;
}

export interface AccessLogEntry {
  client_ip: string;
  duration_ms: number;
  host: string;
  method: string;
  path: string;
  query: string;
  size: number;
  status: number;
  ts: string;
}

export interface AccessLogsResult {
  entries: AccessLogEntry[];
  matched: number;
  missing: boolean;
  scanned_files: number;
  scanned_lines: number;
  scanner_stats?: ScannerStats | null;
  skipped: number;
  top_ips?: AccessIpSummary[];
  truncated: boolean;
  warnings?: string[];
}

export interface AccountView {
  account_id?: string | null;
  display_name?: string | null;
  federation?: boolean | null;
  kind: string;
  name: string;
  project?: string | null;
  project_number?: string | null;
  region?: string | null;
  /**
   * 脱敏后的 token，例如 `abcd…wxyz`。
   */
  token: string;
  updated_at: string;
  warnings?: string[];
  /**
   * 自动发现的 zone。
   */
  zones: string[];
}

export interface AclView {
  acls: number;
  grants: number;
  groups: Record<string, string[]>;
  hint?: string | null;
  modified_at?: string | null;
  raw?: string | null;
  status: string;
  tagOwners: Record<string, string[]>;
}

export type AcmeCaProvider = "letsencrypt" | "zerossl" | "google" | "custom";

export interface AcmeCaSpec {
  directory?: string | null;
  eab_hmac_secret?: string | null;
  eab_kid_secret?: string | null;
  provider: AcmeCaProvider;
}

export type AcmeChallenge = "http" | "dns";

export type Action = "create" | "update" | "delete" | "adopt";

export interface ActionArg {
  about?: string;
  default?: unknown;
  position?: number | null;
  repeat?: boolean;
  required?: boolean;
  to?: string | null;
  type?: ArgType;
}

export interface ActionAuth {
  header?: string;
  value?: string;
}

export interface ActionBinding {
  defaults?: Record<string, unknown>;
  port?: string | null;
  secret?: string;
  set?: string;
}

export interface ActionCheck {
  equals?: unknown;
  path?: string;
}

export interface ActionSet {
  about?: string;
  actions?: Record<string, ActionSpec>;
  auth?: ActionAuth | null;
  error?: string | null;
  ok?: ActionCheck | null;
}

export interface ActionSpec {
  about?: string;
  args?: Record<string, ActionArg>;
  effect?: Effect | null;
  request?: string;
  response?: ResponseKind;
  returns?: string[];
}

export type Actual = "running" | "restarting" | "stopped" | "partial" | "missing" | "offline" | "unknown";

export interface AdoptMountSpec {
  rename_only?: boolean;
  source: string | null;
  target: string | null;
  volume_name: string | null;
}

/**
 * 导入前容器是怎么跑的。和服务同名的 compose 项目不需要接管，Wharf 直接沿用。
 */
export interface AdoptSpec {
  /**
   * 原来 `docker run` 起的容器：改名为 `<名字>-wharf-old` 并停掉，留着回退用。
   */
  containers?: string[];
  expected_images?: Record<string, string>;
  expected_services?: string[];
  initial_pins?: Record<string, string>;
  /**
   * 原来的 compose 项目名（和服务名不同时）：停掉它的容器。
   */
  project?: string | null;
  rename_containers?: string[];
}

export interface AgentMemory {
  error?: string | null;
  /**
   * Docker 实际上限，0 表示不限。
   */
  limit?: number | null;
}

/**
 * agent 定期上报的机器信息。
 */
export interface AgentReport {
  /**
   * 最近一次检查 agent 容器内存上限的结果。
   */
  agent_memory?: AgentMemory | null;
  aliyun?: AliyunIdentity | null;
  arch: string;
  backup_repos?: Record<string, number> | null;
  /**
   * 公网 IP 只是路由器的出口地址，不属于这台机器。旧版本 agent 没有。
   */
  behind_nat?: boolean;
  /**
   * 构建号，见 [crate::BUILD]。旧版本 agent 没有。
   */
  build?: string;
  compose_version?: string | null;
  /**
   * agent 存放 compose 文件的目录。
   */
  data_dir: string;
  /**
   * `data_dir` 所在磁盘的容量。
   */
  disk?: Disk | null;
  /**
   * Docker 镜像和容器所在磁盘的容量，和 `disk` 不是同一块盘时才有。
   */
  docker_disk?: Disk | null;
  docker_quota?: DockerQuota | null;
  docker_subnets?: DockerSubnet[];
  docker_version?: string | null;
  egress_info?: EgressInfo | null;
  /**
   * 本机出口代理运行态摘要（不含口令），旧版本 agent 没有。
   */
  egress_runtime?: EgressRuntimeState | null;
  /**
   * 云端身份与公网地址无关，重装同名实例时 ID 会变。
   */
  gcp?: GcpIdentity | null;
  /**
   * 仅用于展示规格和公开参考价，不参与云实例身份匹配。
   */
  gcp_machine_type?: string | null;
  gcp_project_number?: string | null;
  host_subnets?: string[];
  hostname: string;
  /**
   * 其余网卡的 IPv4 地址（不含回环和 docker 网桥），
   * 没有组网工具时作为内网地址的候选。
   */
  lan_ips?: string[];
  log_hits?: LogHit[];
  /**
   * 资源采样，每分钟一次。
   */
  metrics?: Metrics | null;
  os: string;
  /**
   * 检测到的组网地址（目前只检测 Tailscale / Headscale）。
   */
  private_addr?: PrivateAddr | null;
  /**
   * 探测到的公网出口 IP。
   */
  public_ip?: string | null;
  /**
   * agent 发送上报时的 Unix 毫秒时间，旧版本没有。
   */
  time_ms?: number | null;
  version: string;
}

export interface AgentUsage {
  configured_limit: number;
  cpu: number | null;
  limit_error: string | null;
  mem: number | null;
  memory_limit: number | null;
  memory_pct: number | null;
}

export interface AlertAckView {
  at: number;
  by: string;
  note?: string | null;
}

/**
 * 自动处置记录摘要（记在告警现场里，便于回看与一键解封）。
 */
export interface AlertAutoAction {
  /**
   * 动作类型：`ban`（已自动封禁）或 `suggest_ban`（观察模式建议）。
   */
  action: string;
  ban_id?: string | null;
  rule_id: string;
  scope_kind: IpBanScopeKind;
  scope_target?: string;
  summary?: string;
  target: string;
  ttl_secs?: number | null;
}

export interface AlertHistoryView {
  at: number;
  body?: string;
  id: number;
  meta?: AlertMeta | null;
  /**
   * true 是恢复。
   */
  ok: boolean;
  /**
   * 没发出去的原因：关了、静默中、没有渠道、发送失败。
   */
  skipped?: string | null;
  /**
   * 规则或事件通知的 id。
   */
  source: string;
  subject?: string | null;
  title: string;
}

export type AlertLevel = "urgent" | "digest";

/**
 * 告警结构化现场（随正在触发告警和历史记录一起返回）。
 */
export interface AlertMeta {
  auto_actions?: AlertAutoAction[];
  gateway?: string | null;
  offenders?: AlertOffenderIp[];
}

/**
 * 告警触发时附带的来源 IP 现场摘要（用于一键封禁与排查）。
 */
export interface AlertOffenderIp {
  /**
   * 命中次数（如 5 分钟内 401/403 次数、扫描次数或登录失败次数）。
   */
  count: number;
  /**
   * 该 IP 命中的域名列表（用于判断单域名封禁还是全局封禁）。
   */
  hosts?: string[];
  ip: string;
  /**
   * 代表性路径（最多 3 条，已脱敏）。
   */
  paths?: string[];
  /**
   * 受保护原因（非空时提示不可自动封禁，例如“内网/组网”“管理员近期登录”“白名单”）。
   */
  protected_reason?: string | null;
  /**
   * 建议封禁范围（1 个域名为 route，多域名或门禁/扫描为 global）。
   */
  suggested_scope: IpBanScopeKind;
  suggested_target?: string;
  /**
   * 窗口内该 IP 的总请求数（未知时为 0）。
   */
  total: number;
}

/**
 * `PUT /api/alerts/{id}`：只改给了的字段。`reset` 恢复默认值。
 */
export interface AlertPatch {
  enabled?: boolean | null;
  for_n?: number | null;
  level?: AlertLevel | null;
  /**
   * 静默多少分钟，0 取消静默。
   */
  mute_minutes?: number | null;
  reset: boolean;
  /**
   * 绑定的通知对象 ID 列表；空数组表示清空绑定、恢复发往全部启用对象。
   */
  targets?: string[] | null;
  threshold?: number | null;
}

/**
 * 单条告警规则在周期内的触发次数对比。
 */
export interface AlertReport {
  change_pct?: number | null;
  current: number;
  name: string;
  previous?: number | null;
  rule: string;
}

export interface AlertRuleDefaults {
  enabled: boolean;
  for_n: number;
  level: AlertLevel;
  threshold: number;
}

/**
 * 一条告警规则：对一个指标的每个对象，最近 `for_n` 个点都满足 `比较 阈值` 时触发。
 */
export interface AlertRuleView {
  /**
   * 人能读的条件，例如"在线 < 1 连续 3 次（每分钟一次）"。
   */
  condition: string;
  /**
   * 和内置默认值不同。
   */
  customized: boolean;
  defaults?: AlertRuleDefaults | null;
  enabled: boolean;
  for_n: number;
  id: string;
  level: AlertLevel;
  /**
   * 指标名，例如 `server.online`。
   */
  metric: string;
  /**
   * 静默到这个时间（毫秒），期间照常判断但不推送。
   */
  muted_until?: number | null;
  name: string;
  /**
   * `<`、`>`、`>=`。
   */
  op: string;
  /**
   * 绑定的通知对象 ID 列表（空表示发往全部启用的通知对象）。
   */
  targets?: string[];
  threshold: number;
  /**
   * 阈值是不是有意义可改（`online < 1` 这种就不让改）。
   */
  threshold_editable: boolean;
}

export interface AlertSuppressionView {
  created_at: number;
  id: number;
  source_rule: string;
  source_subject?: string | null;
  target_rule: string;
  target_subject?: string | null;
}

export interface AlertTarget {
  rule: string;
  subject: string;
}

/**
 * `GET /api/alerts`：告警规则、事件通知的开关，正在触发的告警和最近的推送。
 */
export interface AlertsView {
  builtin_suppressions: BuiltinSuppressionView[];
  custom_rules: CustomAlertRuleView[];
  firing: FiringView[];
  /**
   * 最近的推送（新的在前，保留 14 天）。
   */
  history: AlertHistoryView[];
  /**
   * 触发的告警里附带服务最近的日志。
   */
  include_logs: boolean;
  notices: NoticeView[];
  rules: AlertRuleView[];
  service_overrides: ServiceAlertOverrideView[];
  suppressions: AlertSuppressionView[];
}

export interface AliyunIdentity {
  account_id: string;
  instance_id: string;
  region: string;
}

export type AllCookies = "all";

/**
 * 临时敲门放行（`wharf allow-me`）目标类型。
 */
export type AllowLeaseTargetKind = "route" | "layer4";

/**
 * 一条临时敲门放行租约记录。
 */
export interface AllowLeaseView {
  actor?: string;
  cidr: string;
  created_at: number;
  disabled: boolean;
  disabled_at?: number | null;
  expired: boolean;
  expires_at: number;
  id: string;
  note?: string;
  target_key: string;
  target_kind: AllowLeaseTargetKind;
  ttl_secs?: number | null;
}

/**
 * 临时敲门放行请求（`route` 与 `forward` 二选一）。
 */
export interface AllowMeRequest {
  /**
   * 四层转发目标，格式 `<网关>:<端口>` 或 `<网关>:udp/<端口>`。
   */
  forward?: string | null;
  /**
   * 显式指定放行 IP/CIDR；为空时自动取当前请求来源 IP。
   */
  ip?: string | null;
  note: string;
  route?: string | null;
  /**
   * 放行时长（秒），默认 14400（4 小时），范围 60～604800。
   */
  ttl_secs?: number | null;
}

/**
 * 新增临时敲门放行结果。
 */
export interface AllowMeResult {
  lease: AllowLeaseView;
  sync_warnings?: string[];
  synced_gateways: string[];
}

/**
 * 统一错误格式。`message` 可以直接给用户看，不含 token 和厂商原始响应。
 */
export interface ApiError {
  code: ErrorCode;
  details?: unknown;
  /**
   * 怎么解决。
   */
  hint?: string | null;
  message: string;
  /**
   * 可以直接执行的下一步命令。
   */
  suggest?: string[];
  upstream?: Upstream | null;
}

export interface AppAccountDomain {
  exists: boolean;
  hostname: string;
  is_default: boolean;
}

export interface AppAccountView {
  domains: AppAccountDomain[];
  name: string;
  note: string;
  updated_at: string;
  username: string;
}

export interface Applied {
  at: string;
  /**
   * git 构建来源实际构建的 commit，和当时的 `仓库#分支`。
   */
  commit?: string | null;
  /**
   * image 来源实际部署的镜像 digest（`sha256:…`）。
   */
  digest?: string | null;
  /**
   * 部署时 compose 里每个镜像的 digest 和镜像 ID：镜像（compose 里写的名字）→ `sha256:…`。
   */
  digests?: Record<string, string>;
  git?: string | null;
  hash: string;
  /**
   * 部署时的镜像（compose 里写的名字）和镜像 ID。
   */
  image?: string | null;
  image_id?: string | null;
  image_ids?: Record<string, string>;
}

export interface ApplyRequest {
  /**
   * 确认高风险项的地址。
   */
  confirm?: string[];
  confirm_within_secs?: number | null;
  plan_id: string;
  skip_snapshot?: boolean;
  verify_before_dns?: boolean | null;
  wait_lock_secs?: number | null;
}

export type ArgType = "string" | "int" | "bytes" | "time_ms" | "file";

/**
 * 一条操作记录或登录记录。
 */
export interface AuditEntry {
  actor: string;
  at: number;
  detail: string | null;
  duration_ms: number | null;
  id: number;
  kind: string;
  method: string;
  path: string;
  source: string | null;
  status: number | null;
}

/**
 * 自动封禁整体配置。
 */
export interface AutoBanConfig {
  http_401_403: AutoBanRuleConfig;
  login_lockout: AutoBanRuleConfig;
  /**
   * 生效中的自动封禁条数上限（默认 200）。
   */
  max_active_bans: number;
  scanner: AutoBanRuleConfig;
  /**
   * 手动配置的“永不自动封禁”白名单（支持 IP、CIDR 或 `@server:<服务器>`）。
   */
  whitelist: string[];
}

/**
 * 一条自动封禁处置或观察建议记录。
 */
export interface AutoBanEventView {
  /**
   * `ban` | `suggest` | `skipped_protected` | `skipped_limit`
   */
  action: string;
  at: number;
  ban_id?: string | null;
  hits: number;
  hosts?: string[];
  id: number;
  ip: string;
  reason?: string;
  rule_id: string;
  scope_kind: IpBanScopeKind;
  scope_target?: string;
  total: number;
  ttl_secs?: number | null;
}

/**
 * 自动封禁规则的运行模式。
 */
export type AutoBanMode = "off" | "suggest" | "auto";

/**
 * 单条自动封禁规则的参数。
 */
export interface AutoBanRuleConfig {
  /**
   * 首次封禁时长（秒）。
   */
  ban_ttl_secs: number;
  /**
   * 单 IP 异常请求占比下限（0..=100；401/403 规则使用）。
   */
  min_error_pct: number;
  /**
   * 单 IP 在统计窗口内最少命中次数。
   */
  min_hits: number;
  mode: AutoBanMode;
  /**
   * 24 小时内重复触发升级后的封禁时长（秒）。
   */
  repeat_ttl_secs: number;
  scope: AutoBanScopePolicy;
  /**
   * 统计时间窗口（分钟）。
   */
  window_mins: number;
}

/**
 * 自动封禁作用域策略。
 */
export type AutoBanScopePolicy = "adaptive" | "route" | "global";

/**
 * `GET /api/ip-acl/auto-ban` 返回视图。
 */
export interface AutoBanView {
  active_auto_bans: number;
  config: AutoBanConfig;
  protected_sources: string[];
  recent_events: AutoBanEventView[];
}

/**
 * 加入自动封禁白名单请求（可选同时解除一条封禁）。
 */
export interface AutoBanWhitelistRequest {
  entry: string;
  unban_id?: string | null;
}

export type AutoUpdatePolicy = "digest" | "patch" | "minor";

export interface BackupMoveStatus {
  from: string;
  phase: string;
  source_snapshots: number;
  target_archive?: string | null;
  to: string;
}

/**
 * 一次备份的记录（成功或失败）。
 */
export interface BackupRecord {
  created_at: string;
  error?: string | null;
  id: number;
  ok: boolean;
  run_id: string;
  /**
   * 数据所在的服务器。
   */
  server: string;
  summary?: BackupSummary | null;
  /**
   * 备份存到的服务器。
   */
  target: string;
}

export interface BackupRetention {
  daily: number;
  monthly: number;
  weekly: number;
}

export interface BackupSpec {
  exclude?: string[];
  retention?: BackupRetention | null;
  /**
   * 备份存到哪台服务器，不能是服务所在的服务器。
   */
  to: string;
}

export interface BackupSummary {
  /**
   * 这次新增到仓库的字节数（去重后）。
   */
  added_bytes: number;
  bytes: number;
  escaped_mounts?: EscapedMount[];
  files: number;
  snapshot_id: string;
}

/**
 * `GET /api/services/{name}/backups`
 */
export interface BackupsView {
  exclude?: string[];
  pending_move?: BackupMoveStatus | null;
  /**
   * 最近的备份记录，新的在前。
   */
  records: BackupRecord[];
  retention?: BackupRetention | null;
  service: string;
  /**
   * 列出快照时使用的备份服务器，关闭自动备份后可来自历史记录。
   */
  snapshot_target?: string | null;
  /**
   * 备份服务器上的快照，新的在前。
   */
  snapshots: Snapshot[];
  /**
   * 读取快照失败的原因（例如备份服务器离线）。
   */
  snapshots_error?: string | null;
  /**
   * 没开启备份时为空。
   */
  target?: string | null;
}

/**
 * 机器基线（P9）。字段不填就不管；去掉某项只是不再管，不会改回去。
 * 不含 ssh 和防火墙：配错会把自己锁在机器外面。
 */
export interface Baseline {
  /**
   * 容器日志轮转：保留几个文件，默认 3。
   */
  docker_log_files?: number | null;
  /**
   * 容器日志轮转：单个文件上限，例如 `20m`。写进 daemon.json，只对新建的容器生效。
   */
  docker_log_size?: string | null;
  /**
   * journald 日志总上限，例如 `500M`。
   */
  journal_max?: string | null;
  /**
   * 自动安装安全更新（unattended-upgrades，只支持 apt 系统）。
   */
  security_updates?: boolean | null;
  /**
   * 没有 swap 时建一个这么大的 /swapfile（GB）；已有 swap 不改。
   */
  swap_gb?: number | null;
  /**
   * 内核参数，写进 /etc/sysctl.d/90-wharf.conf，例如 `net.ipv4.tcp_congestion_control = bbr`。
   */
  sysctl?: Record<string, string>;
  /**
   * 时区，例如 `Asia/Shanghai`。
   */
  timezone?: string | null;
}

/**
 * 首页上的一条书签：不归 Wharf 管的地址。
 */
export interface BookmarkSpec {
  group?: string | null;
  order: number;
  title: string;
  /**
   * 只允许 http:// 或 https://。
   */
  url: string;
}

export interface BookmarkView {
  id: string;
  spec: BookmarkSpec;
  version: number;
}

/**
 * 代码来源：本机目录（CLI 打包上传）或 git 仓库，二选一。
 */
export interface BuildSource {
  /**
   * 内置模板的基础镜像，例如 `python:3.12-slim`。
   */
  base?: string | null;
  /**
   * 传给 `docker build --build-arg` 的非敏感构建参数。
   */
  build_args?: Record<string, string>;
  /**
   * 构建期 BuildKit 密钥映射：`BuildKit secret id -> Wharf 密钥名`。
   */
  build_secrets?: Record<string, string>;
  /**
   * Dockerfile 路径（相对构建目录）。不填时有 `Dockerfile` 就用，没有就按语言用内置模板。
   */
  dockerfile?: string | null;
  /**
   * 存在 Wharf 里的 Dockerfile 内容，优先于代码里的 Dockerfile 和模板。
   */
  dockerfile_content?: string | null;
  git?: GitSource | null;
  /**
   * 覆盖内置模板安装依赖的命令（Python、Node），例如 `npm ci && npm run build`。
   */
  install?: string | null;
  /**
   * 代码里的子目录，作为构建目录。
   */
  path?: string | null;
  /**
   * 构建完成后自动推送到的目标镜像仓库（如 `ghcr.io/org/app` 或 `ghcr.io/org/app:prod`）。
   */
  push_to?: string | null;
  /**
   * 内置模板的启动命令，例如 `uvicorn main:app --host 0.0.0.0 --port $PORT`。
   * 可以多行（启动脚本），用 `sh -c` 执行。
   */
  start?: string | null;
  /**
   * 多阶段 Dockerfile 的目标阶段（`docker build --target`）。
   */
  target?: string | null;
  /**
   * 内置模板：`python` / `node` / `go` / `static`，不填时按文件识别。
   */
  template?: string | null;
  /**
   * CLI 上传到控制面的代码包（tar.gz）的 sha256。
   */
  upload?: string | null;
}

export interface BuiltinSuppressionView {
  enabled: boolean;
  id: string;
  name: string;
}

/**
 * 证书申请状态，从网关最近的日志里读出来。
 */
export type CertState = "ok" | "obtaining" | "failed" | "unknown";

export interface CertStatus {
  /**
   * 这一轮已经失败了几次。
   */
  attempts: number;
  /**
   * 最近一次失败的原始报错（截断）。
   */
  error?: string | null;
  /**
   * 失败的时间（毫秒）。
   */
  failed_at?: number | null;
  gateway: string;
  hostname: string;
  /**
   * 网关下次自动重试的时间（毫秒）。
   */
  next_retry_at?: number | null;
  /**
   * 最近一次失败的原因，说人话。
   */
  reason?: string | null;
  /**
   * 这一轮开始申请的时间（毫秒）。
   */
  since?: number | null;
  state: CertState;
}

/**
 * 对期望状态的局部修改。CLI 的 `service deploy`、`route add` 等命令都生成它。
 */
export type Change = {
  name: string;
  op: "upsert_action_set";
  spec: ActionSet;
} | {
  name: string;
  op: "remove_action_set";
} | {
  name: string;
  op: "upsert_egress_proxy";
  spec: EgressProxy;
} | {
  name: string;
  op: "remove_egress_proxy";
} | {
  name: string;
  op: "upsert_var";
  value: string;
} | {
  name: string;
  op: "remove_var";
} | {
  id: string | null;
  op: "upsert_bookmark";
  spec: BookmarkSpec;
} | {
  id: string;
  op: "remove_bookmark";
} | {
  name: string;
  op: "update_server";
  settings: ServerSettings;
} | {
  /**
   * 导入时接管的现有容器：第一次部署前停掉它们，失败时恢复。部署成功后记进导入记录，不再起作用。
   */
  adopt?: AdoptSpec | null;
  commit?: string | null;
  migrate?: MigrateOptions | null;
  name: string;
  no_defaults?: boolean;
  op: "upsert_service";
  pins?: Record<string, string> | null;
  spec: ServiceSpec;
} | {
  enabled: boolean;
  name: string;
  op: "set_crash_guard";
} | {
  add: string[];
  name: string;
  op: "edit_service_tags";
  remove: string[];
} | {
  mounts?: AdoptMountSpec[];
  op: "adopt_data";
  service: string;
} | {
  name: string;
  op: "remove_service";
  /**
   * 连同数据一起删：`/srv/<服务>` 目录和 compose 声明的命名卷。外部目录不动。
   */
  purge_data?: boolean;
  /**
   * 回收公共服务绑定时同时清空并删除存储桶等持久化数据实体（默认保留）。
   */
  purge_public_data?: boolean;
  /**
   * 删除服务时，指向该服务的路由去向（不填时若仍有路由引用则报错）。
   */
  routes?: RemoveServiceRoutes | null;
} | {
  /**
   * 只检查这一个镜像（compose 里写的名字）；不填检查服务里的全部镜像。
   */
  image?: string | null;
  name: string;
  op: "refresh_images";
} | {
  /**
   * 现在写的镜像，和 compose 里的一字不差。
   */
  image: string;
  name: string;
  op: "retag_image";
  tag: string;
} | {
  name: string;
  op: "upsert_gateway";
  spec: GatewaySpec;
} | {
  name: string;
  op: "remove_gateway";
} | {
  /**
   * 随路由改动原子写入该域名的登录保护账号（`用户名:密码`），由控制面哈希后存入密钥表。
   */
  basic_auth?: string | null;
  op: "upsert_route";
  spec: RouteSpec;
  /**
   * 随路由改动原子绑定该域名的代登录默认应用账号（需开启 `sso.mode=login` 且 `use_account=true`）。
   */
  sso_account?: string | null;
} | {
  hostname: string;
  op: "remove_route";
} | {
  name: string;
  op: "upsert_edge_app";
  spec: EdgeAppSpec;
} | {
  name: string;
  op: "import_edge_app";
  spec: EdgeAppSpec;
} | {
  name: string;
  op: "remove_edge_app";
} | {
  id: string;
  op: "upsert_dns_record";
  spec: ManagedDnsSpec;
} | {
  id: string;
  op: "remove_dns_record";
};

export type CheckStatus = "ok" | "warn" | "bad" | "skip";

export type CleanupKind = "migrate_old_data" | "migrate_target_backup" | "restore_backup" | "backup_move_retired" | "core_move_retired" | "backup_move_archive" | "orphan_service_data" | "orphan_task_data" | "orphan_backup_repo" | "orphan_container" | "orphan_volume" | "orphan_network" | "orphan_image" | "orphan_caddy" | "orphan_frpc";

export interface CleanupSkippedServer {
  hint?: string | null;
  reason: string;
  server: string;
}

export interface CloudAddress {
  ip: string;
  name: string;
  region: string;
  status: string;
  tier: string;
}

export interface CloudFirewallView {
  account?: string;
  checked_at?: number | null;
  error?: string | null;
  rules?: UnusedFirewallRule[] | null;
  unused?: UnusedFirewallRule[];
}

export interface CloudInstance {
  blocked?: string | null;
  id: string;
  ip?: string | null;
  machine_type: string;
  name: string;
  server?: string | null;
  static_name?: string | null;
  status: string;
  tier?: string | null;
  zone: string;
}

export interface CloudInventory {
  addresses: CloudAddress[];
  instances: CloudInstance[];
  project: string;
}

export interface CloudOptions {
  machine_types: string[];
  subnets: string[];
  zones: string[];
}

export interface CloudPermissions {
  available: CloudPoint[];
  extra_policies: string[];
  granted: CloudPoint[];
}

export type CloudPoint = "power" | "firewall" | "ip" | "create";

export interface ComponentMetrics {
  cpu: number;
  mem: number;
}

export interface ComponentUsage {
  cpu_limit_milli: number | null;
  cpu_peak: number | null;
  memory_limit: number | null;
  memory_peak: number | null;
  name: string;
  pids_limit: number | null;
}

export interface ContainerInfo {
  container_id?: string | null;
  exit_code?: number | null;
  finished_at?: string | null;
  /**
   * 同名 compose 项目里不是 Wharf 部署的容器（compose 工作目录不是 Wharf 的项目目录）。
   */
  foreign?: boolean;
  health?: string | null;
  health_log?: HealthLogEntry[];
  image: string;
  name: string;
  restart_count?: number | null;
  restart_observed_at?: number | null;
  restart_policy?: string | null;
  /**
   * compose 里的服务名。
   */
  service: string;
  /**
   * `running`、`exited`、`restarting` 等。
   */
  state: string;
  status: string;
}

export interface ContainerProbeInfo {
  component: string | null;
  helper: boolean;
  name: string;
  network_mode: string;
  proxy_env: string[];
}

/**
 * 控制面的一个候选地址，加服务器时选一个给 agent 连。
 */
export interface CoreAddress {
  /**
   * route（经网关开放的域名）、configured（启动时配置的地址）、public、tailscale、lan。
   */
  kind: string;
  /**
   * 走这个地址时 agent 和控制面之间是明文。
   */
  plaintext?: boolean;
  url: string;
}

/**
 * 控制面能被 agent 访问到的地址。
 */
export interface CoreAddresses {
  addresses: CoreAddress[];
  /**
   * 控制面默认的 agent 镜像。
   */
  agent_image: string;
  port: number;
  /**
   * 控制面所在的服务器（网卡地址和 agent 上报的地址比对得到），找不到时为空。
   */
  server?: string | null;
}

export interface CoreKeyView {
  fingerprint: string;
  pending_agents?: string[];
  previous_expires_at?: string | null;
  public_key: string;
}

export interface CoreMovePlan {
  archive_existing: boolean;
  backup_to?: string | null;
  bwlimit_kbps?: number | null;
  core_routes: string[];
  core_url: string;
  from: string;
  image: string;
  listen: string;
  memory_bytes: number;
  memory_swap_bytes: number;
  needed_disk_bytes: number;
  preflight: CoreMovePreflight;
  to: string;
  transfer: string;
  transfer_timeout_secs?: number | null;
  warnings: string[];
}

export interface CoreMovePreflight {
  containerized: boolean;
  disk_avail: number;
  docker_sock_ok: boolean;
  existing_container: boolean;
  existing_data_nonempty: boolean;
  host_data_visible: boolean;
  host_network: boolean;
  mem_available: number;
  mem_total: number;
  port_in_use: boolean;
  source_image?: string | null;
  source_image_digest?: string | null;
  swap_free: number;
  swap_total: number;
}

export interface CoreMoveStatus {
  from: string;
  move_id: string;
  phase: string;
  started_at: number;
  to: string;
  transfer_progress?: string | null;
  warnings?: string[];
}

export interface CoreSnapshotsView {
  dir_bytes: number;
  max_count: number;
  max_total_bytes: number;
  min_free_after_bytes: number;
  restore_hint: string;
  snapshots: DbSnapshotInfo[];
}

export interface CreatedToken {
  allowed_from: string[];
  expires_at: string | null;
  max_uses?: number | null;
  name: string;
  perms: Perm[];
  services: string[];
  /**
   * 只返回这一次。
   */
  token: string;
}

/**
 * 用户自定义的按服务告警规则。
 */
export interface CustomAlertRuleView {
  /**
   * 人能读的条件，例如 `req.p95 > 500 ms 连续 3 次（每分钟一次）`。
   */
  condition: string;
  created_at: number;
  enabled: boolean;
  for_n: number;
  level: AlertLevel;
  /**
   * 指标名：`svc.cpu`、`svc.mem`（MB）、`svc.mem_pct`、`req.err`、`req.p95`。
   */
  metric: string;
  muted_until?: number | null;
  name: string;
  /**
   * `>` 或 `<`。
   */
  op: string;
  service: string;
  threshold: number;
}

export interface DataCleanupActionResult {
  display: string;
  freed_bytes: number;
  id: string;
  kind: CleanupKind;
  reason?: string | null;
  server: string;
  service?: string | null;
  /**
   * `"deleted"` | `"skipped"` | `"blocked"` | `"failed"`
   */
  status: string;
}

export interface DataCleanupExecRequest {
  /**
   * 清理筛选范围内的全部未阻塞项（仍默认跳过 unlabeled 卷，除非 include_unlabeled = true）。
   */
  all: boolean;
  /**
   * 确认串：单选为 `data-cleanup/<id>`；批量为 `data-cleanup/batch-<8位hex>`。
   */
  confirm: string | null;
  /**
   * 仅清理已到期项（expires_at <= now；不含无到期时间的孤儿项与 unlabeled 卷）。
   */
  expired_only: boolean;
  /**
   * 显式按 ID 删除（与 expired_only / all 互斥）。
   */
  ids: string[];
  include_unlabeled: boolean;
  kind: CleanupKind | null;
  server: string | null;
  service: string | null;
}

export interface DataCleanupItem {
  /**
   * 是否被在用容器、共享卷或实例变化阻拦，阻拦时禁止删除。
   */
  blocked: boolean;
  blocked_reason?: string | null;
  created_at?: string | null;
  detail?: string | null;
  display: string;
  expired: boolean;
  expires_at?: string | null;
  /**
   * 稳定短 ID（如 `cln_a1b2c3d4e5f6`，由 `kind + server + target` 算 SHA-256 前 12 位），供 `--id` 精准删除。
   */
  id: string;
  /**
   * 绑定服务实例 ID（主要来自 `cleanups` 表）。
   */
  instance_id?: string | null;
  is_core?: boolean;
  kind: CleanupKind;
  server: string;
  server_status?: string | null;
  service?: string | null;
  size_bytes?: number | null;
  size_estimated?: boolean;
  /**
   * 中文来源描述（如 `"迁移旧机目录"`、`"恢复前留底"`、`"换备份机旧仓库"`、`"孤儿服务数据"`、`"Caddy 残留"` 等）。
   */
  source: string;
  target: string;
  /**
   * 无 compose project 标签的悬空卷，默认批量不纳入。
   */
  unlabeled?: boolean;
}

export interface DataCleanupPolicy {
  /**
   * 是否启用到期自动清理（默认 false，拍板 1 选 A）。
   */
  auto_expire: boolean;
  /**
   * 迁移/恢复/换备份机留底默认保留天数（1..=365，默认 7）。
   */
  keep_days: number;
}

export interface DataCleanupResult {
  blocked: number;
  deleted: number;
  failed: number;
  freed_bytes: number;
  results: DataCleanupActionResult[];
  skipped: number;
  warnings?: string[];
}

export interface DataCleanupView {
  blocked_items: number;
  expired_bytes: number;
  expired_items: number;
  hint?: string | null;
  items: DataCleanupItem[];
  policy: DataCleanupPolicy;
  /**
   * 各在线服务器 `AgentReport.docker_disk` 汇总的可回收通用镜像/构建缓存字节（仅提示用，归 `wharf server prune`）。
   */
  prune_reclaimable_bytes?: number | null;
  skipped_servers?: CleanupSkippedServer[];
  total_bytes: number;
  total_items: number;
  warnings?: string[];
}

/**
 * 数据归属：决定迁移、备份、删除时动不动它。
 */
export type DataKind = "managed" | "shared" | "external_dir" | "named_volume";

export interface DataMount {
  /**
   * compose 里的服务名；image / build 来源为空。
   */
  container?: string | null;
  from_service?: string | null;
  kind: DataKind;
  read_only?: boolean;
  resolved?: string | null;
  /**
   * 宿主机路径或卷名；匿名卷为空。
   */
  source: string;
  /**
   * 容器内路径。
   */
  target: string;
}

/**
 * 一个服务的数据备份状态。
 */
export type DataStatus = "ok" | "stale" | "off" | "uncovered" | "none";

/**
 * `GET /api/data`：每个服务的数据在哪、备份有没有在跑。
 */
export interface DataView {
  services: ServiceData[];
}

export interface DbSnapshotInfo {
  addresses?: string[];
  build: string;
  created_at: string;
  id: string;
  key_fingerprint: string;
  plan_id?: string | null;
  reason: string;
  schema_version: number;
  sha256: string;
  size_bytes: number;
  trigger: string;
}

export interface Dependent {
  address: string;
  disposition: DependentDisposition;
  field: string;
  kind: string;
  note?: string | null;
}

export type DependentDisposition = "retained" | "detached" | "removed" | "stopping";

export interface DeploymentView {
  /**
   * git 来源时部署的 commit。
   */
  commit?: string | null;
  /**
   * 渲染后的 compose（密钥未替换）。
   */
  compose: string;
  created_at: string;
  hash: string;
  id: number;
  images: ImageInfo[];
  original_service?: string | null;
  run_id: string;
  server: string;
  service: string;
  /**
   * 部署时的服务配置。早于记录这一项的部署没有。
   */
  spec?: ServiceSpec | null;
  /**
   * 容器是否启动并通过运行校验。
   */
  started: boolean;
}

export interface Disk {
  free: number;
  total: number;
}

export interface DnsCheck {
  effective: boolean;
  expected: string;
  hostname: string;
  resolvers: DnsResolver[];
}

export interface DnsResolver {
  a: string[] | null;
  aaaa: string[] | null;
  elapsed_ms: number;
  resolver: string;
  verdict: DnsVerdict;
}

export type DnsVerdict = "matches" | "mismatch" | "unavailable";

export interface DockerQuota {
  checked_at: string;
  /**
   * 查询失败时的简短原因；查到额度时为空。
   */
  error?: string | null;
  limit?: number | null;
  remaining?: number | null;
  window_secs?: number | null;
}

/**
 * `POST /api/convert/docker-run` 的请求：一条 `docker run` 命令。
 */
export interface DockerRunRequest {
  command: string;
  /**
   * 服务名，不填时取命令里的 `--name` 或镜像名。compose 来源里的数据目录按它写。
   */
  name?: string | null;
}

export interface DockerSubnet {
  name: string;
  subnet: string;
}

export interface DockerUsage {
  active: string;
  /**
   * Images / Containers / Local Volumes / Build Cache。
   */
  kind: string;
  reclaimable: string;
  size: string;
  total: string;
}

export interface DoctorCheck {
  at: string;
  detail: string;
  /**
   * 哪一层，例如 `dns`、`https`、`gateway`、`link`、`container`、`agent`。
   */
  layer: string;
  status: CheckStatus;
  /**
   * 检查对象，例如 `server1 上的网关 edge`。
   */
  subject: string;
}

/**
 * `wharf doctor` 的结果：沿每个域名的访问链路逐层检查。只读。
 */
export interface DoctorReport {
  checked_at: string;
  checks?: DoctorCheck[];
  config?: DoctorCheck[];
  routes: RouteDiagnosis[];
  servers: DoctorCheck[];
  vendors?: DoctorCheck[];
}

/**
 * 边缘应用：Cloudflare Workers / Pages。没有端口、数据卷、迁移、备份。
 */
export interface EdgeAppSpec {
  /**
   * 厂商账号。
   */
  account: string;
  /**
   * 在哪台服务器上执行 wrangler（构建 Pages、发布 wrangler 项目）。不填时自动选，优先海外。
   */
  builder?: string | null;
  /**
   * Worker 定时触发器（Cloudflare Cron Triggers，标准 5 段 UTC cron，如 `0 3 * * *`）；仅 Worker 支持。
   */
  crons?: string[];
  /**
   * 绑定的自定义域名，不经过网关。Worker 的 DNS 由 Cloudflare 管；Pages 由 Wharf 写 CNAME。
   */
  domains?: string[];
  /**
   * 环境变量。值里可用 `[[SECRET_NAME]]` 引用密钥；纯文本写明文变量，含 `[[密钥]]` 的写加密 secret，发布及密钥轮换时自动同步到 Cloudflare。
   */
  env?: Record<string, string>;
  kind: EdgeKind;
  /**
   * 主域名：边缘应用绑定多个自定义域名时优先展示的域名。
   */
  primary_domain?: string | null;
  /**
   * 厂商那边的脚本名 / 项目名。不填时等于边缘应用的名字。
   */
  project?: string | null;
  /**
   * Worker 子路径路由匹配模式（如 `example.test/api/*`），走标准 plan/apply 管理；仅 Worker 支持。
   */
  routes?: string[];
  /**
   * 不填表示只纳管：Wharf 显示状态、管域名、回滚，不发布代码。
   */
  source?: EdgeSource | null;
}

export interface EdgeAppView {
  /**
   * 和 Wharf 记录的不一致时的说明，例如线上版本被别处改过、项目被删了。
   */
  drift?: string | null;
  /**
   * 厂商那边的现状（后台同步后存在控制面），还没同步过时为空。
   */
  live?: EdgeLive | null;
  name: string;
  spec: EdgeAppSpec;
  version: number;
}

/**
 * 边缘应用的种类。
 */
export type EdgeKind = "worker" | "pages";

export interface EdgeLive {
  checked_at: string;
  /**
   * 最近一次发布。
   */
  deployed_at?: string | null;
  /**
   * 最近一次发布的来源，例如 `wrangler`、`dashboard`、`api`。
   */
  deployed_by?: string | null;
  /**
   * 读取失败时的原因。
   */
  error?: string | null;
  /**
   * 厂商那边是否存在这个 Worker / Pages 项目。
   */
  exists: boolean;
  /**
   * 默认访问地址，例如 `https://x.y.workers.dev`、`https://x.pages.dev`。
   */
  url?: string | null;
}

/**
 * 厂商账号下自动发现的 Worker / Pages 项目。
 */
export interface EdgeProjectView {
  /**
   * 所在的厂商账号。
   */
  account: string;
  kind: EdgeKind;
  /**
   * 已经导入时是边缘应用的名字。
   */
  managed_as?: string | null;
  modified_at?: string | null;
  project: string;
  url?: string | null;
}

/**
 * 边缘应用的代码来源。和服务的构建来源一样，代码来自本机目录上传或 git。
 */
export interface EdgeSource {
  /**
   * pages：构建命令，例如 `npm run build`。不填就是静态目录。
   */
  build?: string | null;
  /**
   * 覆盖默认构建镜像（默认 `node:22-slim`，bun 项目默认 `oven/bun:1-slim`）。
   */
  build_image?: string | null;
  git?: GitSource | null;
  /**
   * pages：要发布的目录（相对代码目录）。不填时有构建命令用 `dist`，否则用代码目录本身。
   */
  output?: string | null;
  /**
   * 代码里的子目录。
   */
  path?: string | null;
  /**
   * worker：单文件脚本（相对代码目录）。直接调用厂商接口上传，
   * 保留面板里配置的变量和绑定。不填时按 wrangler 项目发布。
   */
  script?: string | null;
  /**
   * 本机目录上传到控制面的代码包 sha256（`wharf edge deploy` 自动填）。
   */
  upload?: string | null;
}

/**
 * 边缘应用的一个版本（Workers 的 version / Pages 的 deployment）。
 */
export interface EdgeVersionView {
  /**
   * 正在线上的版本。
   */
  active: boolean;
  /**
   * Pages 对应的分支名。
   */
  branch?: string | null;
  created_at: string;
  /**
   * Pages 部署环境：`production` 或 `preview`。
   */
  env?: string | null;
  id: string;
  last_deployed_at?: string | null;
  message?: string | null;
  /**
   * Worker 当前灰度流量比例（0–100）。
   */
  percentage?: number | null;
  /**
   * `wrangler`、`dashboard`、`api` 等。
   */
  source?: string | null;
  url?: string | null;
}

export type Effect = "read" | "write";

export interface EgressInfo {
  asn: string | null;
  city: string | null;
  country: string | null;
  ipv4: string | null;
  ipv6: string | null;
  operator: string | null;
}

/**
 * 可被多台服务器复用的外部出口，认证信息只保存密钥名称。
 */
export interface EgressProxy {
  address: string;
  auth_secret?: string | null;
  rules: EgressSpec;
}

/**
 * agent 当前出口代理的运行态摘要（不含口令），用于检测监听或上游地址漂移。
 */
export interface EgressRuntimeState {
  all: boolean;
  domains?: string[];
  exits?: string[];
  serve_bind?: string | null;
  strict: boolean;
}

/**
 * 服务器设置 `egress`：这台提供出口，以及经它出去的规则。
 */
export interface EgressSpec {
  /**
   * `true`：除内网外全部经出口；`false`：只有命中预置分组和自定义域名的经出口。
   */
  all: boolean;
  /**
   * 自定义域名：`example.com` 只匹配它自己，`*.example.com` 匹配所有子域名（不含自己）。
   */
  domains?: string[];
  /**
   * 自定义命名分组及其匹配的域名。
   */
  groups?: Record<string, string[]>;
  /**
   * 预置分组，见 [PRESETS]。
   */
  presets?: string[];
}

/**
 * 稳定的错误码。AI 和页面可以按它分支处理。
 */
export type ErrorCode = "InvalidInput" | "NotFound" | "AlreadyExists" | "Conflict" | "Unauthorized" | "Forbidden" | "PasswordRequired" | "AgentOffline" | "EgressBlocked" | "Timeout" | "Cancelled" | "NotImplemented" | "Internal" | "PlanStale" | "ConfirmRequired" | "Busy" | "AgentFailed" | "Provider";

export interface EscapedMount {
  resolved: string;
  source: string;
}

export type ExplainVerdict = "allow" | "deny" | "depends";

export interface ExposureView {
  changed_ports?: string[];
  checked_at: number | null;
  cloud?: CloudFirewallView | null;
  outdated: boolean;
  ports: PortRow[];
  risks: RiskRow[];
}

export interface ExternalIncident {
  name: string;
  url: string;
}

export interface ExternalStatus {
  checked_at: string | null;
  description: string;
  enabled: boolean;
  incidents: ExternalIncident[];
  indicator: string | null;
  name: string;
  url: string;
}

export type Extract = {
  from: "json";
  name: string;
  path: string;
} | {
  between: string[];
  from: "body";
  name: string;
} | {
  from: "header";
  header: string;
  name: string;
} | {
  cookie: string;
  from: "cookie";
  name: string;
};

export interface ExtractedSecretItem {
  action: string;
  component?: string | null;
  env_key: string;
  reason: string;
  secret_name: string;
}

export interface FailoverEntryHealth {
  detail: string;
  ok: boolean;
  stage: string;
  status?: number | null;
}

export interface FailoverHealthSnapshot {
  at: number;
  backup?: FailoverEntryHealth | null;
  primary?: FailoverEntryHealth | null;
  service_stopped?: boolean;
}

export interface FailoverPendingView {
  attempts: number;
  last_error?: string | null;
  target_backup: boolean;
}

export type FailoverPinTarget = "backup";

export type FailoverTarget = "primary" | "backup" | "auto";

/**
 * 配置里改动的一个字段。
 */
export interface FieldChange {
  after?: unknown;
  /**
   * 没有这个字段时为空。
   */
  before?: unknown;
  /**
   * 多行文本（比如 compose）按行对比：`-` 删掉的行，`+` 新增的行，
   * 空格开头是上下文，`…` 表示省略了没变的行。
   */
  lines?: string[];
  /**
   * 字段路径，例如 `env.TZ`、`source.compose.content`。
   */
  path: string;
}

export interface FileEntry {
  dir: boolean;
  /**
   * 符号链接（不跟进）。
   */
  link?: boolean;
  /**
   * 修改时间，毫秒。
   */
  modified: number;
  name: string;
  size: number;
}

/**
 * 一个配置文件。
 */
export interface FileSpec {
  /**
   * 文本内容，最大 64 KB。可以用 `[[密钥名]]` 和 `[[@服务]]`，部署时替换。
   */
  content: string;
  /**
   * 意图文件中的外置配置路径。
   */
  file?: string | null;
  init_only?: boolean;
  mode?: string | null;
  on_change?: string | null;
  owner?: string | null;
  /**
   * 容器内的绝对路径，例如 `/etc/app/config.yaml`。
   */
  path: string;
  /**
   * 跳过 plan 阶段的配置文件语法预检。
   */
  raw?: boolean;
}

export interface FiringView {
  ack?: AlertAckView | null;
  body?: string;
  group?: string | null;
  level: AlertLevel;
  meta?: AlertMeta | null;
  rule: string;
  /**
   * 开始触发的时间（毫秒）。
   */
  since: number;
  subject: string;
  title: string;
}

/**
 * 服务器上的一个容器。
 */
export interface FoundContainer {
  image: string;
  name: string;
  /**
   * 例如 `0.0.0.0:8080->80/tcp`。
   */
  ports?: string[];
  /**
   * 所属的 compose 项目，`docker run` 起的为空。
   */
  project?: string | null;
  state: string;
  status: string;
  /**
   * 挂载的具名数据卷（不含宿主机目录和匿名卷）。
   */
  volumes?: string[];
}

export interface FrpcSpec {
  compression?: boolean;
  fast_heartbeat?: boolean;
  /**
   * 为已有 frp 服务附加的 UDP 端口名，按服务分组。
   */
  udp_ports?: Record<string, string[]>;
}

export interface GateKeyRequest {
  /**
   * 允许的来源 IP/CIDR，空表示不限来源。
   */
  allowed_from?: string[];
  /**
   * 过期时间（毫秒时间戳），为空表示永不过期。
   */
  expires_at?: number | null;
  hosts: string[];
  /**
   * 最大使用次数（1～1000000），为空表示不限次数。
   */
  max_uses?: number | null;
  /**
   * 允许访问的路径规则（如 `/api/*` 或 `/metrics`），空表示不限路径。
   */
  paths?: string[];
}

/**
 * 门禁访问凭证；列表不包含明文或哈希。
 */
export interface GateKeyView {
  /**
   * 允许的来源 IP/CIDR，空表示不限来源。
   */
  allowed_from?: string[];
  created_at: number;
  /**
   * 是否已超过有效期。
   */
  expired: boolean;
  /**
   * 过期时间（毫秒时间戳），为空表示永不过期。
   */
  expires_at?: number | null;
  hosts: string[];
  last_used_at: number | null;
  /**
   * 最大使用次数，为空表示不限次数；用完最后一次后立即自动销毁。
   */
  max_uses?: number | null;
  name: string;
  /**
   * 允许访问的路径规则（如 `/api/*` 或 `/metrics`），空表示不限路径。
   */
  paths?: string[];
  /**
   * 已使用次数。
   */
  used_count: number;
}

/**
 * 创建门禁临时通行证的请求。
 */
export interface GatePassCreateRequest {
  host: string;
  /**
   * 最多可核销次数，默认 1，范围 1～1000。
   */
  max_uses: number;
  /**
   * 备注说明，最多 200 个字符。
   */
  note?: string;
  /**
   * 核销后临时登录态持续时长（秒），默认等于 `ttl_secs`（范围 300～604800）。
   */
  session_ttl_secs?: number | null;
  /**
   * 通行链接的有效期（秒），默认 7200（2 小时），范围 60～604800。
   */
  ttl_secs: number;
}

/**
 * 创建临时通行证的响应，包含只显示一次的通行链接。
 */
export interface GatePassCreated {
  pass: GatePassView;
  url: string;
}

/**
 * 门禁一次性/限次临时通行证视图；不包含明文通行码。
 */
export interface GatePassView {
  /**
   * 当前仍有效的临时会话数量。
   */
  active_sessions: number;
  created_at: number;
  exhausted: boolean;
  expired: boolean;
  expires_at: number;
  host: string;
  id: string;
  last_used_at: number | null;
  max_uses: number;
  note?: string;
  /**
   * 核销后签发的临时会话时长（秒）。
   */
  session_ttl_secs: number;
  used_count: number;
}

export type GatewayHttp3 = "on" | "off";

export interface GatewayImageView {
  configured: string;
  error?: string | null;
  latest?: string | null;
  newer?: boolean | null;
  running?: GatewayRuntime | null;
  tags?: string[];
}

export type GatewayKind = "caddy" | "cloudflare_tunnel";

export interface GatewayRuntime {
  digest?: string | null;
  image: string;
  plugins?: string[] | null;
}

/**
 * 网关扫描拦截补充规则。仅作用于已开启 block_scanners 的路由。
 */
export interface GatewayScannerSpec {
  paths?: string[];
  stats?: boolean;
  user_agents?: string[];
}

export interface GatewaySpec {
  /**
   * cloudflare_tunnel：在哪个厂商账号下建隧道（`wharf account list`）。
   */
  account?: string | null;
  acme_ca?: AcmeCaSpec | null;
  acme_challenge?: AcmeChallenge;
  /**
   * 默认入口：添加路由时不选网关就用它。最多一个。
   */
  default?: boolean;
  /**
   * caddy：ACME 账号邮箱，可选。
   */
  email?: string | null;
  /**
   * caddy：网关连不上服务时（502、503、504）显示的 HTML。不填用内置的默认页。
   * 内容里可以写 `{err.status_code}`，显示时换成状态码。
   */
  error_page?: string | null;
  /**
   * 由 Wharf 管理的额外 Caddy 文件。
   */
  extra_d?: Record<string, string>;
  /**
   * 反向隧道的客户端附加配置，只作用于已使用反向隧道的项目。
   */
  frpc?: FrpcSpec | null;
  /**
   * caddy：重载时等待正在处理的请求（秒），默认 10。
   */
  grace_period?: number | null;
  http3?: GatewayHttp3;
  /**
   * caddy：HTTP 端口，默认 80。改端口只用于测试，签证书需要 80。
   */
  http_port?: number | null;
  /**
   * caddy：HTTPS 端口，默认 443。
   */
  https_port?: number | null;
  /**
   * caddy：连接空闲超时（秒），默认 120。
   */
  idle_timeout?: number | null;
  /**
   * caddy：镜像，默认 Wharf 自建的 wharf-caddy。
   */
  image?: string | null;
  kind: GatewayKind;
  /**
   * caddy：四层转发，只经过入口所在机器，服务自己的端口不对公网开放。
   */
  layer4?: Layer4Forward[];
  limits?: Limits | null;
  /**
   * caddy：读取请求头的超时（秒），默认 10。
   */
  read_header_timeout?: number | null;
  scanner?: GatewayScannerSpec | null;
  /**
   * 网关跑在哪台服务器上。
   */
  server: string;
  /**
   * 网关上的可复用 Caddy 片段，路由以名称引用。
   */
  snippets?: Record<string, string>;
  /**
   * caddy：证书方式，默认 `auto`（公网签证书）。
   */
  tls?: GatewayTls;
  tls_cert?: string | null;
  tls_key?: string | null;
  /**
   * caddy：可信上游代理（Cloudflare 官方网段、集群网关/组网地址、自定义 CIDR）。
   */
  trusted_proxies?: TrustedProxiesSpec | null;
  tunnel_origin?: TunnelOriginSpec | null;
  tunnel_protocol?: TunnelProtocol;
  /**
   * caddy：签一张 *.<zone>，这个入口上 zone 下一级的域名都用它。
   */
  wildcard?: string[];
}

/**
 * 网关的证书方式。
 */
export type GatewayTls = "auto" | "internal" | "off";

export interface GatewayView {
  gate_core?: string | null;
  image?: GatewayImageView | null;
  live?: LiveState | null;
  name: string;
  omitted?: Record<string, number>;
  /**
   * 承载的路由 hostname。
   */
  routes: string[];
  spec: GatewaySpec;
  version: number;
}

export interface GcpIdentity {
  id: string;
  project: string;
  zone: string;
}

export interface GitSource {
  /**
   * 分支、标签或 commit。
   */
  ref: string;
  /**
   * https 地址，例如 `https://github.com/owner/repo`。
   */
  repo: string;
  /**
   * 私有仓库：保存访问 token 的密钥名（`wharf secret set`）。
   */
  token_secret?: string | null;
  user?: string | null;
}

export type Health = "healthy" | "unhealthy" | "starting" | "none";

export interface HealthLogEntry {
  ended_at?: string | null;
  exit_code: number;
  output: string;
  started_at?: string | null;
}

export interface HeartbeatReportView {
  at: number;
  ok: boolean;
  output: string;
}

export interface HeartbeatSpec {
  every_mins: number;
  grace_mins: number;
  rotate?: boolean;
  /**
   * 已按目标容器配置；旧心跳保留原来的全容器注入。
   */
  targeted?: boolean;
  token?: string;
}

export interface HeartbeatView {
  last_at: number | null;
  status: string;
  url: string;
}

/**
 * 服务器详情页的宿主机信息，打开页面时现查。
 */
export interface HostInfo {
  /**
   * 容器日志（json-file）合计字节数。
   */
  container_logs?: number | null;
  cpus: number;
  /**
   * `docker system df` 的每一行。
   */
  docker: DockerUsage[];
  /**
   * systemd journal 字节数。
   */
  journal?: number | null;
  kernel: string;
  /**
   * 1、5、15 分钟负载。
   */
  load: number[];
  mem_available: number;
  mem_total: number;
  /**
   * `/etc/os-release` 的 PRETTY_NAME。
   */
  os?: string | null;
  reboot_required: boolean;
  /**
   * 近 30 天 sshd 的成功登录，最多 20 条，新的在前；读不到 journal 时为空。
   */
  ssh_logins?: SshLogin[];
  swap_total?: number | null;
  swap_used?: number | null;
  /**
   * 按上次 `apt update` 的结果算的待装更新；不是 apt 系统时为空。
   */
  updates?: PackageUpdate[] | null;
  uptime_secs: number;
  /**
   * `/var/log` 合计字节数（含 journal）。
   */
  var_log?: number | null;
}

/**
 * 一个域名在上报间隔内经网关的请求（只算转发到上游的）。
 */
export interface HostTraffic {
  bytes_in?: number | null;
  bytes_out?: number | null;
  c2xx?: number | null;
  c401_403?: number | null;
  c429?: number | null;
  c4xx?: number | null;
  /**
   * 5xx 的个数。
   */
  errors: number;
  p50_ms: number;
  p95_ms: number;
  reqs: number;
  /**
   * 这段统计的秒数。
   */
  secs: number;
}

export interface ImageInfo {
  /**
   * `repo@sha256:…`，本地构建的镜像没有。
   */
  digest?: string | null;
  id: string;
  image: string;
}

export type ImagePullMode = "if_missing" | "never" | "always";

export interface ImageRow {
  created_at?: string | null;
  id: string;
  image: string;
  server: string;
  size: number;
  used_by: string[];
}

export interface ImageVersionCheck {
  error?: string | null;
  latest?: string | null;
  newer: boolean;
}

export interface ImagesView {
  errors: Record<string, string>;
  rows: ImageRow[];
  unused: Record<string, number>;
}

/**
 * 计划项会造成的影响，一项可以有多个。
 */
export type Impact = "privilege" | "lockout" | "restart" | "downtime" | "remove" | "data_loss" | "overwrite" | "public";

/**
 * 导入预览：用 `upsert_service` 提交即可。
 */
export interface ImportPreview {
  /**
   * 提交 `UpsertService` 时原样带上。
   */
  adopt?: AdoptSpec | null;
  extracted_secrets?: ExtractedSecretItem[];
  name: string;
  secrets_committed?: boolean;
  spec: ServiceSpec;
  warnings?: string[];
}

export interface ImportRecord {
  /**
   * 原来 `docker run` 起的容器。
   */
  containers?: string[];
  /**
   * 第一次部署成功的时间；还没部署时为空。
   */
  done_at?: string | null;
  /**
   * 原来的 compose 项目。
   */
  project?: string | null;
  /**
   * 被停掉留着回退用的旧容器（改名后的名字）。
   */
  retired?: string[];
  server: string;
}

/**
 * IP 规则同步到在线网关后的回执。
 */
export interface IpAclSyncResult {
  sync_warnings?: string[];
  synced_gateways: string[];
}

/**
 * 新增封禁结果。
 */
export interface IpBanCreateResult {
  ban: IpBanView;
  sync_warnings?: string[];
  synced_gateways: string[];
}

/**
 * 重新启用已停用或已过期的来源 IP 封禁记录。
 */
export interface IpBanEnableRequest {
  /**
   * 允许重新封禁包含当前调用方 IP 的网段（默认拦截防自锁）。
   */
  force: boolean;
}

/**
 * 创建来源 IP/CIDR 封禁请求。
 */
export interface IpBanRequest {
  cidr: string;
  /**
   * 允许封禁包含当前调用方 IP 的网段（默认拦截防自锁）。
   */
  force: boolean;
  reason: string;
  scope_kind: IpBanScopeKind;
  scope_target: string;
  /**
   * 临时封禁时长（秒）；为空表示永久封禁（直到手动解除）。
   */
  ttl_secs?: number | null;
}

/**
 * 手动封禁来源 IP 的生效范围。
 */
export type IpBanScopeKind = "global" | "gateway" | "route";

/**
 * 一条来源 IP/CIDR 封禁记录。
 */
export interface IpBanView {
  actor?: string;
  cidr: string;
  created_at: number;
  disabled: boolean;
  disabled_at?: number | null;
  expired: boolean;
  expires_at?: number | null;
  id: string;
  reason?: string;
  scope_kind: IpBanScopeKind;
  scope_target?: string;
  ttl_secs?: number | null;
}

export interface Issue {
  ack?: AlertAckView | null;
  alert?: AlertTarget | null;
  /**
   * 这是哪一类问题，页面按它决定给什么按钮。取值见下表。
   * oom_killed：服务的容器因内存超限被杀。
   * recovery_low：恢复码少于 3 个。
   * exposed_port：未确认的对公网监听端口。
   * port_blocked：入口的 TCP 端口被云防火墙拦住。
   * log_keyword、port_down、heartbeat_late：服务监控触发（Fault）。
   * service_stopped_long、unmanaged_container：长期停止和未纳管容器（Info）。
   */
  code: string;
  /**
   * 只给命令行看的补充（怎么用命令处理）。页面不显示。
   */
  hint?: string | null;
  level: IssueLevel;
  subject?: IssueSubject | null;
  /**
   * 给人看的一句话。
   */
  title: string;
}

export type IssueLevel = "fault" | "warn" | "info";

export interface IssueSubject {
  /**
   * server、service、gateway、edge、task、route。
   */
  kind: string;
  name: string;
}

/**
 * `wharf server add` 的返回：在目标机器上执行 `join` 里的任一命令即可加入。
 */
export interface JoinInfo {
  /**
   * 例如 `{ "script": "curl ... | sh ...", "docker": "docker run ...", "binary": "wharf-agent join ..." }`。
   */
  commands: Record<string, string>;
  /**
   * 命令里 agent 连接控制面用的地址。
   */
  core_url: string;
  expires_at: string;
  /**
   * 一次性加入凭据，24 小时内有效，用过即失效。
   */
  join_token: string;
  server: string;
}

export interface LastOp {
  /**
   * 部署、重启、停止、迁移数据、恢复。
   */
  action: string;
  at: string;
  error?: string | null;
  run_id: string;
  status: OpStatus;
}

export type Layer = "cloud" | "cloud_firewall" | "power" | "volume" | "container" | "gateway" | "dns" | "tunnel" | "config" | "edge";

/**
 * 在入口机器上监听 TCP 或 UDP，原样转给服务。服务和上游二选一。
 */
export interface Layer4Forward {
  /**
   * 来源 IP / CIDR 白名单（支持 `@server:<机>` 动态跟随；非空时仅放行匹配来源，其余关闭连接）。
   */
  allow_ips?: string[];
  listen: number;
  port?: string | null;
  /**
   * 向 TCP 后端发送的 PROXY Protocol 版本。
   */
  proxy_protocol?: ProxyProtocol | null;
  service?: string | null;
  /**
   * 在入口终结 TLS，要求客户端使用这个 SNI。
   */
  tls_host?: string | null;
  udp?: boolean;
  upstream?: string | null;
}

/**
 * 资源上限。compose 来源加在 `container` 指定的容器上。
 */
export interface Limits {
  /**
   * CPU 上限，单位是千分之一核，500 表示 0.5 核。
   */
  cpu_milli?: number | null;
  /**
   * 内存上限，单位 MB。
   */
  memory_mb?: number | null;
  pids?: number | null;
}

/**
 * 网关到服务的走法偏好。
 */
export type LinkMode = "auto" | "tunnel";

/**
 * 链路质量探测路径。
 */
export type LinkPath = "private" | "public";

/**
 * 一个方向的链路质量。历史曲线：`GET /api/metrics?subject=<from>><to>&names=link.ms,link.loss`。
 */
export interface LinkView {
  at: string;
  from: string;
  /**
   * 丢包率，0 到 100。
   */
  loss: number;
  /**
   * 建连或回包平均耗时（毫秒），全部失败时为空。
   */
  ms?: number | null;
  /**
   * 探测路径：默认内网，公网测速为 `public`。
   */
  path?: LinkPath;
  to: string;
  /**
   * 公网测速实际使用的方式（如 `"tcp:443"`、`"icmp"`）；内网为空。
   */
  via?: string | null;
}

export interface LiveState {
  containers?: ContainerInfo[];
  error?: string | null;
  /**
   * 现状是否和控制面里的配置一致。`false` 时执行 `wharf plan` 可以看到差异。
   */
  in_sync?: boolean | null;
  /**
   * `running`、`partial`、`stopped`、`missing`、`unknown`。
   */
  state: string;
}

export interface LogAlertSpec {
  container?: string | null;
  min_count: number;
  pattern: string;
  regex: boolean;
  window_mins: number;
}

export interface LogAlertView {
  firing: boolean;
  last_hit: number | null;
  pattern: string;
}

export interface LogHit {
  at: number;
  count: number;
  id: string;
  lines: string[];
}

export interface LogMax {
  max_bytes: number;
  max_files: number;
}

export interface LoginScript {
  code: string;
  deps?: string;
  env?: Record<string, string>;
  image?: string | null;
  runtime: ScriptRuntime;
  timeout_secs: number;
}

export interface LoginSpec {
  check?: LoginStep | null;
  /**
   * 定期自动巡检间隔（小时，1 到 168）；为空时不自动巡检。
   */
  check_every_hours?: number | null;
  /**
   * 代登录完成后跳到的路径，例如后台 `/ghost/`；不填就是 `/`。
   */
  entry?: string | null;
  script?: LoginScript | null;
  steps: LoginStep[];
  takeover?: LoginTakeover | null;
  ttl_hours: number;
  use_account?: boolean;
  write: LoginWrite[];
}

export interface LoginStep {
  body?: string | null;
  expect?: number[] | null;
  extract?: Extract[];
  form?: Record<string, string> | null;
  headers?: Record<string, string>;
  json?: unknown;
  method: string;
  /**
   * 可选步骤名称，便于配置阅读与测试输出排障。
   */
  name?: string | null;
  path: string;
}

export interface LoginTakeover {
  native_minutes: number;
  paths: string[];
  rd_param?: string | null;
  skip_query?: string[];
}

export type LoginWrite = {
  cookies: AllCookies;
} | {
  cookie: {
  http_only: boolean;
  name: string;
  value: string;
};
} | {
  local_storage: {
  key: string;
  value: string;
};
} | {
  session_storage: {
  key: string;
  value: string;
};
};

export interface ManagedDnsSpec {
  content: string;
  hostname: string;
  port?: number | null;
  priority?: number | null;
  proxied?: boolean;
  ttl?: number | null;
  type: ManagedDnsType;
  weight?: number | null;
}

export type ManagedDnsType = "A" | "AAAA" | "CNAME" | "TXT" | "MX" | "SRV";

/**
 * 单个指标的本期值、上期值与环比变化百分比。
 */
export interface MetricDelta {
  /**
   * 相对上期的变化百分比（正数增加，负数减少）；上期无数据或上期为 0 且本期非 0 时为空。
   */
  change_pct?: number | null;
  current?: number | null;
  previous?: number | null;
}

/**
 * 一次资源采样。速率是和上一次采样相比的平均值。
 */
export interface Metrics {
  agent_cpu?: number | null;
  agent_mem?: number | null;
  /**
   * 整机 CPU 使用率，0 到 100。
   */
  cpu: number;
  /**
   * 本次采样的宿主机逻辑 CPU 数。
   */
  cpu_cores?: number | null;
  disk_total: number;
  disk_used: number;
  /**
   * 本机 Caddy 网关上一段时间各域名的请求统计。旧 agent 没有。
   */
  hosts?: Record<string, HostTraffic>;
  inode_total?: number | null;
  inode_used?: number | null;
  mem_total: number;
  mem_used: number;
  /**
   * 字节每秒，不含回环、docker 网桥和组网网卡。
   */
  net_rx: number;
  net_rx_bytes?: number | null;
  net_tx: number;
  net_tx_bytes?: number | null;
  /**
   * 上次上报以来因内存超限被杀过容器的 compose project 名。
   * 旧 agent 没有这个字段；新 agent 每次都带，没有就是空列表。
   */
  oom?: string[] | null;
  /**
   * 结构化 OOM 事件（含子容器名、底座容器与定时任务）。旧 agent 为空。
   */
  oom_events?: OomEvent[];
  pgmajfault_ps?: number | null;
  /**
   * compose project 名到它的容器合计。
   */
  projects?: Record<string, ProjectMetrics>;
  swap_in_ps?: number | null;
  swap_out_ps?: number | null;
  swap_total?: number | null;
  swap_used?: number | null;
}

export interface MigrateOptions {
  bwlimit?: string | null;
}

export interface MigrationView {
  from: string;
  phase: string;
  to: string;
}

/**
 * 自定义监控：`http://127.0.0.1:<宿主机端口><path>`。
 */
export interface MonitorSpec {
  /**
   * 期望的状态码；不写时 2xx、3xx 都算正常。
   */
  expect?: number | null;
  /**
   * 自定义请求头，值支持密钥引用。
   */
  headers?: Record<string, string>;
  /**
   * 检查间隔（秒），缺省 60。
   */
  interval_secs?: number | null;
  /**
   * 响应里必须包含的文字（只看前 64KB）。
   */
  keyword?: string | null;
  /**
   * 请求路径，默认 `/`。
   */
  path: string;
  /**
   * 端口名，默认第一个端口。
   */
  port?: string | null;
  /**
   * 单轮失败后的重试次数。
   */
  retries?: number | null;
}

/**
 * 自定义监控的最近一次结果。
 */
export interface MonitorView {
  /**
   * 毫秒时间戳。
   */
  at: number;
  /**
   * 例如 `HTTP 200 · 12 ms`、`HTTP 502，期望 2xx 或 3xx`。
   */
  detail: string;
  fails: number;
  ok: boolean;
}

export interface NetProbeCertificate {
  days_left: number;
  issuer: string | null;
  not_after: string;
  san: string[];
  subject_cn: string | null;
}

export interface NetProbeDns {
  elapsed_ms: number;
  ips: string[];
  nameservers: string[];
  resolved_by_egress?: boolean;
  search: string[];
}

export interface NetProbeError {
  kind: NetProbeErrorKind;
  message: string;
}

export type NetProbeErrorKind = "dns_failed" | "blocked" | "refused" | "timeout" | "unreachable" | "tls" | "other" | "cancelled";

export interface NetProbeHttp {
  egress: boolean;
  headers: Record<string, string>;
  status: number;
}

export type NetProbeKind = "tcp" | "http" | "dns";

export interface NetProbeReport {
  certificate: NetProbeCertificate | null;
  container?: ContainerProbeInfo | null;
  dns: NetProbeDns | null;
  elapsed_ms: number;
  error: NetProbeError | null;
  hint: string | null;
  http: NetProbeHttp | null;
  kind: NetProbeKind;
  ok: boolean;
  reachable: boolean;
  server: string;
  target: string;
  tcp: NetProbeTcp | null;
  tls: NetProbeTls | null;
}

export interface NetProbeRequest {
  component?: string | null;
  egress?: boolean | null;
  kind?: NetProbeKind | null;
  target: string;
  timeout_secs?: number | null;
}

export interface NetProbeTcp {
  elapsed_ms: number;
  remote_addr: string;
}

export interface NetProbeTls {
  verified: boolean;
  verify_error: string | null;
}

export interface NetworkAttachment {
  internal?: boolean;
}

/**
 * 机器的接入方式（design 2.10）。不指定时按检测到的地址推断：有 Tailscale 地址是 `tailscale`，
 * 有别的内网地址是 `lan`，都没有是 `public`（只能经公网和反向隧道）。
 */
export type NetworkMode = "tailscale" | "lan" | "public";

export interface NetworkServer {
  /**
   * 接入方式是在设置里指定的（否则是按检测到的地址推断）。
   */
  configured?: boolean;
  mode: NetworkMode;
  name: string;
  online: boolean;
  private_ip?: string | null;
  public_ip?: string | null;
  tailnet_ip?: string | null;
}

/**
 * `GET /api/network`：各机器怎么接入、谁能连谁。
 */
export interface NetworkView {
  /**
   * 最近一轮链路质量（每 5 分钟测一次，控制面重启后要等下一轮）。
   */
  links?: LinkView[];
  /**
   * 探测过的方向，没探测过的不在里面。
   */
  reach: ReachView[];
  /**
   * 直连差、经第三台中转两段都好的方向。
   */
  relays?: RelayHint[];
  servers: NetworkServer[];
  tailnet_reach?: ReachView[];
  tailnet_relays?: TailnetRelay[];
}

export interface NewerTag {
  /**
   * compose 里写的镜像，例如 `halo/halo:2.20`。
   */
  image: string;
  /**
   * 换了大版本（第一位数字变了），通常有不兼容的改动。
   */
  major?: boolean;
  /**
   * 更高版本的标签，例如 `2.21`。
   */
  tag: string;
}

/**
 * 一类事件通知：发生就推，没有阈值。
 */
export interface NoticeView {
  customized: boolean;
  default_level?: AlertLevel | null;
  enabled: boolean;
  id: string;
  level: AlertLevel;
  muted_until?: number | null;
  name: string;
  /**
   * 绑定的通知对象 ID 列表（空表示发往全部启用的通知对象）。
   */
  targets?: string[];
}

export interface NotifyChannelView {
  configured: boolean;
  id: string;
  missing_secrets: string[];
  name: string;
  secrets: string[];
  signed: boolean;
}

/**
 * 更新命名通知对象请求；凭据字段留空表示保持原密钥不变。
 */
export interface NotifyTargetPatch {
  bot_token?: string | null;
  chat_id?: string | null;
  clear_secret: boolean;
  enabled?: boolean | null;
  name?: string | null;
  secret?: string | null;
  url?: string | null;
}

/**
 * 新增命名通知对象请求；凭据由控制面加密写入密钥表，不落明文。
 */
export interface NotifyTargetRequest {
  bot_token?: string | null;
  chat_id?: string | null;
  enabled: boolean;
  id: string;
  /**
   * `feishu`、`webhook`、`bark`、`telegram`、`dingtalk`。
   */
  kind: string;
  name: string;
  secret?: string | null;
  url?: string | null;
}

/**
 * 一个命名通知对象（含内置 `default` 全局默认对象与自定义命名对象）。
 */
export interface NotifyTargetView {
  /**
   * 绑定了该通知对象的告警规则 / 事件通知 ID。
   */
  bound_rules?: string[];
  builtin: boolean;
  configured: boolean;
  created_at?: number | null;
  enabled: boolean;
  id: string;
  /**
   * `builtin`（全局默认）、`feishu`、`webhook`、`bark`、`telegram`、`dingtalk`。
   */
  kind: string;
  name: string;
  signed: boolean;
  /**
   * 脱敏后的目标摘要（如域名 host 或已配置渠道列表，不含任何密钥或路径）。
   */
  summary?: string;
  updated_at?: number | null;
}

/**
 * 网关级 API 令牌代换（OIDC Bearer）：校验 Wharf 签发的短效 access_token 并按客户端替换上游 API Key。只支持 caddy 网关（需 `wharf-caddy:2.11.9-13+`）。
 */
export interface OidcBearerSpec {
  /**
   * 客户端映射：`client_id` → Wharf 密钥名（密钥里存发往上游的 API Key）。
   */
  clients?: Record<string, string>;
  /**
   * 允许已有非 JWT 凭证（如 `sk-...`）原样透传到上游，不影响老客户端。
   */
  passthrough?: boolean;
}

/**
 * OIDC 自定义 claim 的标量值。
 */
export type OidcClaimScalar = boolean | number | string;

/**
 * OIDC 自定义 claim 的值：单个标量或标量列表。
 */
export type OidcClaimValue = OidcClaimScalar | OidcClaimScalar[];

/**
 * OIDC 客户端。client_id 就是域名，密钥由 Wharf 生成，
 * 服务环境变量里用 `[[OIDC_<域名大写，. 和 - 换成 _>]]` 引用。
 */
export interface OidcClientSpec {
  /**
   * 签发的 access_token 有效期（秒，范围 60 到 3600）；为空时默认 3600 秒。
   */
  access_token_ttl_secs?: number | null;
  /**
   * 按应用自定义的固定 claims，写入 id_token 与 userinfo（不能覆盖标准保留字段）。
   */
  claims?: Record<string, OidcClaimValue>;
  /**
   * 是否为公开客户端（无 client_secret，强制使用 PKCE S256）。
   */
  public_client?: boolean;
  /**
   * 登录完成后的回调地址。`/` 开头的是本域名下的路径；
   * 也可以写本域名的完整 https 地址，或手机 app 的自定义协议（如 `app.immich:///oauth-callback`）。
   */
  redirect_uris: string[];
}

export interface OidcClientView {
  /**
   * 签发的 access_token 有效期（秒）。
   */
  access_token_ttl_secs?: number | null;
  /**
   * 该应用当前有效的离线刷新令牌数量。
   */
  active_refresh_tokens: number;
  /**
   * 按应用自定义的固定 claims。
   */
  claims?: Record<string, OidcClaimValue>;
  client_id: string;
  /**
   * 独立客户端的可选备注名。
   */
  name?: string | null;
  public: boolean;
  /**
   * 是否为公开客户端（无 client_secret，强制 PKCE S256）。
   */
  public_client?: boolean;
  redirect_uris: string[];
  /**
   * 旧密钥宽限期截止毫秒时间戳；为空表示无宽限期或已过期。
   */
  secret_prev_expires_at?: number | null;
  /**
   * 服务环境变量里引用密钥的写法，例如 `[[OIDC_BLOG_EXAMPLE_COM]]`；公开客户端为空。
   */
  secret_ref: string;
  /**
   * 上次轮换 client_secret 的毫秒时间戳。
   */
  secret_rotated_at?: number | null;
  /**
   * client_secret 当前轮换代次（0 表示初始派生版本）。
   */
  secret_version: number;
  /**
   * 是否为不绑定域名的独立 OIDC 客户端。
   */
  standalone?: boolean;
}

/**
 * 脱敏的 OIDC 失败调试日志条目（仅内存保留最近 20 条，不含密钥、令牌或授权码）。
 */
export interface OidcLogEntry {
  at: number;
  client_id?: string | null;
  detail: string;
  endpoint: string;
  error: string;
}

/**
 * `POST /api/oidc/clients/{host}/revoke` 返回值。
 */
export interface OidcRevokeResult {
  client_id: string;
  revoked_codes: number;
  revoked_tokens: number;
}

/**
 * `POST /api/oidc/clients/{host}/rotate` 请求体。
 */
export interface OidcRotateRequest {
  /**
   * 旧密钥保留宽限期（秒，最长 7 天）；为空或 0 表示旧密钥立即失效。
   */
  grace_secs?: number | null;
}

/**
 * `POST /api/oidc/clients/{host}/rotate` 返回值（不回显明文密钥）。
 */
export interface OidcRotateResult {
  client_id: string;
  next: string;
  prev_expires_at?: number | null;
  rotated_at: number;
  secret_ref: string;
  version: number;
}

export interface OidcSecretView {
  client_id: string;
  client_secret: string;
}

export interface OidcSettingsRequest {
  email: string | null;
}

/**
 * `POST /api/oidc/clients` 与 `PUT /api/oidc/clients/{id}` 请求体（独立 OIDC 客户端）。
 */
export interface OidcStandaloneClientRequest {
  /**
   * 签发的 access_token 有效期（秒，60 到 3600）；为空时默认 300 秒（5 分钟）。
   */
  access_token_ttl_secs?: number | null;
  /**
   * 按应用自定义的固定 claims。
   */
  claims?: Record<string, OidcClaimValue>;
  /**
   * 新建时必填的 client_id；更新时可省略，默认以路径参数为准。
   */
  client_id?: string | null;
  /**
   * 可选备注名。
   */
  name?: string | null;
  /**
   * 是否为公开客户端（无 client_secret，强制 PKCE S256）；为空时默认 true。
   */
  public_client?: boolean | null;
  /**
   * 允许的回调地址（1 到 10 个，支持自定义协议、https 或本机回环 http）。
   */
  redirect_uris: string[];
}

/**
 * Wharf 作为 OIDC 身份提供方的信息；不含任何密钥值。
 */
export interface OidcView {
  clients: OidcClientView[];
  discovery: string | null;
  /**
   * 发给应用的邮箱；很多应用要求有邮箱。
   */
  email: string | null;
  /**
   * 控制面没有对外 https 地址时为空，OIDC 不可用。
   */
  issuer: string | null;
  username: string;
}

/**
 * 单条容器 OOM 事件。
 */
export interface OomEvent {
  at_ms: number;
  container: string;
  project?: string | null;
  service?: string | null;
  task?: string | null;
}

export type OpStatus = "running" | "succeeded" | "failed";

export interface PackageUpdate {
  from: string;
  name: string;
  /**
   * 来自安全更新源。
   */
  security: boolean;
  to: string;
}

/**
 * WebAuthn 注册或登录开始接口返回的一次性挑战与浏览器选项。
 */
export interface PasskeyChallengeResponse {
  challenge_id: string;
  options: unknown;
}

/**
 * `POST /api/passkeys/{id}/delete` 删除通行密钥的请求体（须先重新验证登录密码，启用 TOTP 时须同时提供验证码）。
 */
export interface PasskeyDeleteRequest {
  code?: string;
  password: string;
}

/**
 * 删除通行密钥的返回值。
 */
export interface PasskeyDeleteResult {
  id: string;
  name: string;
}

/**
 * `POST /api/passkeys/register/begin` 请求体（须先重新验证登录密码，启用 TOTP 时须同时提供验证码）。
 */
export interface PasskeyRegisterBeginRequest {
  code?: string;
  name: string;
  password: string;
}

/**
 * `PUT /api/passkeys/{id}` 重命名通行密钥的请求体。
 */
export interface PasskeyRenameRequest {
  name: string;
}

/**
 * 已注册的通行密钥（Passkey）元数据；只含公开标识与时间，不含私钥或密钥材料。
 */
export interface PasskeyView {
  created_at: number;
  id: string;
  last_used_at?: number | null;
  name: string;
  rp_id: string;
}

/**
 * 子路径跳转规则。只支持 caddy 网关。
 */
export interface PathRedirect {
  /**
   * 匹配路径，例如 `/.well-known/caldav` 或 `/old/*`。
   */
  from: string;
  /**
   * HTTP 状态码：301（默认）、302、307、308。
   */
  status?: number | null;
  /**
   * 跳转目标：站内绝对路径（如 `/remote.php/dav`）或 `http(s)://...`；以 `/*` 结尾时保留后缀路径和参数。
   */
  to: string;
}

/**
 * 路由里的一条路径转发。`service` 和 `upstream` 二选一。
 */
export interface PathRoute {
  /**
   * `/ws` 只匹配这个路径，`/api/*` 匹配前缀。
   */
  path: string;
  /**
   * 目标端口名，服务只有一个端口时可以不填。
   */
  port?: string | null;
  /**
   * 路径重写目标：前缀路径 `/v1/*` 配 `/openai/v1/*` 做前缀替换，不带 `/*` 时重写为固定路径。与 `strip_prefix` 互斥。
   */
  rewrite?: string | null;
  /**
   * 目标服务。
   */
  service?: string | null;
  /**
   * 转发前剥离匹配的路径前缀（Caddy `handle_path`）。与 `rewrite` 互斥，只支持 caddy 网关。
   */
  strip_prefix?: boolean;
  /**
   * 不归 Wharf 管的上游，例如网关所在机器上的 `127.0.0.1:17891`。
   */
  upstream?: string | null;
  upstream_host?: string | null;
}

export interface PendingCheck {
  at: string;
  error?: string | null;
  /**
   * 计划项的地址，例如 `service/whoami`。
   */
  items: string[];
}

/**
 * 权限点。token 持有一组；页面登录的会话有全部权限。
 */
export type Perm = "summary" | "use" | "read" | "plan" | "apply" | "confirm" | "exec" | "host" | "admin";

export interface Plan {
  /**
   * plan 时读到的资源版本。apply 时任何一个变了都拒绝执行。
   */
  base_versions: Record<string, number>;
  /**
   * 本次计划是否支持带保险执行（`confirm_within_secs`）。
   */
  can_arm: boolean;
  created_at: string;
  /**
   * 过期后不能 apply，需要重新 plan。
   */
  expires_at: string;
  /**
   * 本次计划的影响范围汇总。
   */
  impact_scope?: PlanImpactScope | null;
  /**
   * plan 时连通性结果和密钥的指纹：直连还是走隧道、渲染出的配置都取决于它们，
   * apply 时变了就拒绝执行。旧计划没有这个字段，不检查。
   */
  inputs?: string | null;
  items: PlanItem[];
  /**
   * 需要 `--confirm` 的地址。
   */
  needs_confirm?: string[];
  /**
   * 触达宿主机、apply 时需要 `host` 权限且目标服务器开启对应开关的地址。
   */
  needs_host?: string[];
  /**
   * 生成计划时写的备注。
   */
  note?: string | null;
  /**
   * 本次计划涉及资源的公开备注（自动带出，不含页面加密内容）。
   */
  notes?: PlanNote[];
  plan_id: string;
  /**
   * 计划空跑校验结果（会失败、可能失败、未检查）。旧计划没有。
   */
  preflight?: PreflightFinding[];
  /**
   * 本计划是否免受空跑校验一般性阻断（如撤销、自动回滚、紧急关门；未固定镜像版本仍阻断）。
   */
  preflight_exempt?: boolean;
  /**
   * 空跑校验是否达到总超时而提前返回已完成部分。
   */
  preflight_timed_out?: boolean;
  /**
   * 本次计划是否必须带保险执行（高危保护操作）。
   */
  require_armed?: boolean;
  service_action?: PlannedServiceAction | null;
  status: PlanStatus;
  /**
   * 建议的下一步命令。
   */
  suggest?: string[];
  /**
   * 使用 `--target` 生成裁剪计划时选中的目标列表。
   */
  targets?: string[];
  /**
   * 不阻止 apply 的提醒，例如某台服务器离线，查不到现状。
   */
  warnings?: string[];
}

/**
 * 计划影响范围汇总，由计划条目、步骤及依赖关系推导并去重。
 */
export interface PlanImpactScope {
  /**
   * 会变更配置、网关规则、DNS、证书或上游可达性的域名。
   */
  affected_domains?: string[];
  /**
   * 会重建、迁移、停止、重启或删除的服务。
   */
  disrupted_services?: string[];
  /**
   * 依赖或关联到受影响服务的下游服务。
   */
  downstream_services?: string[];
  /**
   * 受限令牌范围外被隐藏的下游关联服务数量。
   */
  hidden_downstream_services?: number;
  /**
   * `--brief` 模式下的一行汇总。
   */
  summary?: string | null;
}

export interface PlanItem {
  action: Action;
  /**
   * 例如 `service/whoami`、`route/who.example.com`。
   */
  address: string;
  after: unknown;
  /**
   * 使用 `--target` 裁剪计划时，因被其他目标依赖而自动带入的原因。
   */
  auto_included_reason?: string | null;
  before: unknown;
  /**
   * 修改时具体改了哪些字段，由 `before`、`after` 算出。旧计划里没有。
   */
  changes?: FieldChange[];
  dependents?: Dependent[];
  hidden_dependents?: number;
  /**
   * 触达宿主机的原因；非空时 apply 阶段需要 host 权限且目标服务器开启对应开关。旧计划里没有。
   */
  host_access?: string[];
  id: number;
  /**
   * 旧计划里没有这个字段（当时是单个 `risk`），读出来为空。
   */
  impacts: Impact[];
  layer: Layer;
  reason: string;
  stopping_service?: boolean;
}

export interface PlanNote {
  address: string;
  note: string;
}

export type PlanStatus = "pending" | "applied" | "expired";

export interface PlanSummary {
  addresses?: string[];
  created_at: string;
  expires_at: string;
  expires_in_secs: number;
  item_count: number;
  needs_confirm?: string[];
  note?: string | null;
  plan_id: string;
  status: PlanStatus;
}

export interface PlannedServiceAction {
  action: ServiceActionKind;
  tag?: string | null;
  targets: string[];
}

export type PortCheckSpec = {
  kind: "off";
} | {
  domain: string;
  kind: "dns";
} | {
  expect: string;
  kind: "custom";
  send: string;
};

export interface PortRow {
  acked: boolean;
  addr: string;
  expected: boolean;
  family?: string | null;
  name: string;
  owner: string;
  port: number;
  process?: string;
  proto: string;
  reach?: string | null;
}

export interface PortSpec {
  /**
   * 容器内端口。image / build 来源必填；compose 来源不填（映射写在 compose 里）。
   */
  container?: number | null;
  /**
   * 宿主机端口。compose 来源必填（compose 里已经发布的端口）；
   * image / build 来源选填，不填由系统从 20000 起自动分配。
   */
  host?: number | null;
  /**
   * 端口名，路由用它指定目标端口，例如 `http`。
   */
  name: string;
  /**
   * UDP 端口，只能用于四层转发，不能给域名用。默认 TCP。
   */
  udp?: boolean;
}

/**
 * 计划空跑校验类别。
 */
export type PreflightCheck = "image" | "port" | "disk" | "mount" | "compose";

/**
 * 单条计划空跑校验结果。
 */
export interface PreflightFinding {
  address: string;
  check: PreflightCheck;
  hint?: string | null;
  level: PreflightLevel;
  message: string;
  server?: string | null;
}

/**
 * 计划空跑校验结论分级。
 */
export type PreflightLevel = "will_fail" | "may_fail" | "unchecked";

/**
 * 服务器之间互相访问用的地址：网关跨机器访问服务时连它，
 * 服务端口除了 127.0.0.1 也只绑定它。
 * 
 * Wharf 不负责打洞，组网交给专门的工具；这里只记地址在哪个网络、
 * 网络本身是否加密。
 */
export interface PrivateAddr {
  ip: string;
  network: PrivateNetwork;
}

/**
 * 内网地址所在的网络。
 */
export type PrivateNetwork = "tailscale" | "overlay" | "lan";

/**
 * 域名探测结果。
 */
export interface ProbeView {
  /**
   * 毫秒时间戳。
   */
  at: number;
  /**
   * https 证书还剩几天。
   */
  cert_days?: number | null;
  /**
   * 例如 `HTTP 200`、`15 秒没有应答`。
   */
  detail: string;
  /**
   * 连续失败次数。
   */
  fails: number;
  ms: number;
  ok: boolean;
}

export interface ProjectMetrics {
  components?: Record<string, ComponentMetrics>;
  containers?: number | null;
  /**
   * 占整机 CPU 的百分比，0 到 100。
   */
  cpu: number;
  mem: number;
  net_rx: number;
  net_tx: number;
}

export type Protection = {
  action: "ssh";
  disable_password: boolean;
  public_keys: string[];
  server: string;
  user: string;
} | {
  action: "firewall";
  /**
   * 替换 Wharf 管理的入站来源封禁列表，空列表清除这些封禁。
   */
  deny: string[];
  server: string;
} | {
  action: "tailnet_acl";
  policy: string;
} | {
  action: "close_public";
} | {
  action: "isolate";
  service: string;
} | {
  action: "unisolate";
  service: string;
};

export interface ProtectionPlan {
  note?: string | null;
  protection: Protection;
}

export type ProxyProtocol = "v1" | "v2";

/**
 * `from` 所在机器能不能连到 `to` 的内网地址。
 */
export interface ReachView {
  checked_at: string;
  from: string;
  ok: boolean;
  /**
   * 超过一天没重新探测，结果不作数。
   */
  stale?: boolean;
  to: string;
}

export type Region = "cn" | "overseas";

/**
 * 中转建议：`from` → `via` → `to` 比直连好。
 */
export interface RelayHint {
  /**
   * 直连丢包率。
   */
  direct_loss: number;
  from: string;
  to: string;
  via: string;
  /**
   * 经中转两段合计的丢包率。
   */
  via_loss: number;
}

/**
 * 删除服务时，指向该服务的路由去向。
 */
export type RemoveServiceRoutes = {
  mode: "delete";
} | {
  mode: "redirect";
  status?: number | null;
  target: string;
} | {
  mode: "offline";
  page?: string | null;
};

/**
 * 报告实际覆盖的时间范围。
 */
export interface ReportCoverage {
  earliest_at?: number | null;
  has_current: boolean;
  has_previous: boolean;
  latest_at?: number | null;
  period_end: number;
  period_start: number;
  previous_end: number;
  /**
   * 上期实际覆盖的时间比例（0.0～1.0），按 `earliest_at` 到 `previous_end` 计算。
   */
  previous_ratio: number;
  previous_start: number;
}

/**
 * `GET /api/report` 的返回结构。
 */
export interface ReportView {
  alerts: AlertReport[];
  coverage: ReportCoverage;
  days: number;
  servers: ServerReport[];
  services: ServiceReport[];
  summary: string[];
}

export interface ResolvedImage {
  /**
   * 这台机器平台对应的镜像 ID（`sha256:…`），和 `docker image inspect` 的 Id 相同。
   */
  config?: string | null;
  /**
   * `sha256:…`。
   */
  digest?: string | null;
  error?: string | null;
  /**
   * 目标 agent 的平台，例如 `linux/arm64`。
   */
  host_platform?: string | null;
  image: string;
  /**
   * `tags` 时：同一大版本里最高的标签，和跨大版本最高的标签（没有就不列）。
   */
  newer_tags?: string[];
  /**
   * 镜像支持的平台，例如 `linux/amd64`。
   */
  platforms?: string[] | null;
}

export type ResponseKind = "json" | "file";

export interface RestartSchedule {
  catch_up_mins?: number | null;
  cron: string;
  skip_if_stopped: boolean;
}

/**
 * `POST /api/services/{name}/restore`
 */
export interface RestoreRequest {
  /**
   * 必须是 `service/<名称>`：恢复会覆盖现有数据。
   */
  confirm: string;
  skip_snapshot?: boolean;
  /**
   * 快照 id，或 `latest`。
   */
  snapshot: string;
  target?: string | null;
}

export interface RiskRow {
  container: string;
  own: boolean;
  project: string | null;
  risks: string[];
  service: string | null;
}

/**
 * 回滚到某次部署时要提交的服务配置和版本。
 */
export interface RollbackTarget {
  commit?: string | null;
  deployed_at: string;
  deployment_id: number;
  pins?: Record<string, string> | null;
  service: string;
  spec: ServiceSpec;
  warnings?: string[];
}

/**
 * 轮换访问令牌的响应。
 */
export interface RotatedToken {
  allowed_from: string[];
  expires_at: string | null;
  max_uses?: number | null;
  name: string;
  perms: Perm[];
  /**
   * 旧令牌继续有效的截止时间；立即轮换时省略。
   */
  prev_expires_at?: string | null;
  services: string[];
  /**
   * 新令牌明文，只返回这一次。
   */
  token: string;
}

/**
 * 路由级 CORS 跨域策略。只支持 caddy 网关。
 */
export interface RouteCorsSpec {
  /**
   * 是否允许携带凭证；不可与 `*` 来源同时开启。
   */
  credentials?: boolean;
  /**
   * 允许的请求头（默认 Authorization, Content-Type）。
   */
  headers?: string[];
  /**
   * 预检响应缓存时间（秒，0～86400），默认 600。
   */
  max_age?: number | null;
  /**
   * 允许的 HTTP 方法（默认 GET, POST, PUT, PATCH, DELETE, OPTIONS）。
   */
  methods?: string[];
  /**
   * 允许的跨域来源（如 `https://app.example.com` 或 `*`）。
   */
  origins?: string[];
}

export interface RouteDiagnosis {
  /**
   * HTTPS 证书到期时间，连不上或不是 HTTPS 时没有。
   */
  cert_expires?: string | null;
  /**
   * 按访问顺序：域名解析 → HTTPS → 网关 → 网关到上游 → 容器。
   */
  checks: DoctorCheck[];
  /**
   * 这个域名的注册到期时间（后台用 RDAP 查，查不到没有）。
   */
  domain_expires?: string | null;
  edge_app?: string | null;
  hostname: string;
  url: string;
}

export type RouteDnsMode = "auto" | "manual";

/**
 * 最终去向结构化描述。
 */
export interface RouteExplainDestination {
  /**
   * 外部备用上游列表（`upstream_backups`）。
   */
  backup_upstreams?: string[];
  /**
   * 预期 HTTP 状态码（转发上游或断开连接时为空）。
   */
  http_status?: number | null;
  kind: RouteExplainOutcomeKind;
  /**
   * 网关到上游的链路方式（`local`、`direct`、`tunnel` 或 `external`）。
   */
  link?: string | null;
  /**
   * 命中服务时对应的端口名。
   */
  port?: string | null;
  /**
   * 跳转是否保留原始查询参数（不回显参数值）。
   */
  preserves_query?: boolean;
  /**
   * 命中服务时对应的服务名。
   */
  service?: string | null;
  /**
   * 最终目标（上游地址、跳转地址、服务名或边缘应用名）。
   */
  target?: string | null;
  /**
   * 回源 Host 覆写（`paths[].upstream_host`）。
   */
  upstream_host?: string | null;
  /**
   * 发往上游的最终路径（经 `strip_prefix` 或 `rewrite` 改写后）。
   */
  upstream_path?: string | null;
  /**
   * 上游传输协议（`http`/`https`/`h2c`/`grpc`/`grpcs`）。
   */
  upstream_protocol?: string | null;
}

/**
 * 入口主备状态摘要。
 */
export interface RouteExplainFailover {
  active_gateway: string;
  backup_gateway?: string | null;
  failover_minutes?: number | null;
  on_backup?: boolean;
  pinned?: string | null;
  primary_gateway: string;
}

/**
 * 单条模拟请求头（仅用于控制面内存中推演，不写日志，响应不回显敏感头值）。
 */
export interface RouteExplainHeader {
  name: string;
  value: string;
}

/**
 * 推演后的脱敏请求摘要（不含查询参数和请求头明文值）。
 */
export interface RouteExplainInput {
  has_query?: boolean;
  /**
   * 已提供的请求头名称（不回显头值，避免泄露敏感凭据）。
   */
  header_names?: string[];
  hostname: string;
  ip?: string | null;
  method: string;
  path: string;
  scheme: string;
}

/**
 * 转发或响应阶段的非终止规则说明（不改变路由去向，但在请求/响应阶段生效）。
 */
export interface RouteExplainModifier {
  detail: string;
  fields?: string[];
  rule: string;
}

/**
 * 推演结论类别。
 */
export type RouteExplainOutcomeKind = "upstream" | "redirect" | "respond" | "abort" | "auth_required" | "edge" | "unknown";

/**
 * `POST /api/routes/explain` 请求体。
 */
export interface RouteExplainRequest {
  /**
   * 模拟来源请求头，可传多项。
   */
  headers?: RouteExplainHeader[];
  /**
   * 模拟来源 IP（IPv4 或 IPv6）。
   */
  ip?: string | null;
  /**
   * HTTP 方法，默认 `GET`。
   */
  method?: string | null;
  /**
   * 要推演的完整 URL 或 `域名/路径`，例如 `https://app.example.test/api/v1`。
   */
  url: string;
}

/**
 * 单步规则的判定结果。
 */
export type RouteExplainStatus = "hit" | "miss" | "unknown";

/**
 * 按真实渲染顺序排列的单条规则解释。
 */
export interface RouteExplainStep {
  /**
   * 本步判断说明（已脱敏，不含敏感头值或查询参数）。
   */
  detail: string;
  /**
   * 对应的 `RouteSpec` 或网关配置字段名。
   */
  fields?: string[];
  /**
   * 命中后返回的状态码（如 403/404/405/410/503/301/302/204/200）。
   */
  http_status?: number | null;
  /**
   * 人类可读的阶段标题。
   */
  label: string;
  /**
   * 稳定规则标识（与渲染阶段绑定）。
   */
  rule: string;
  /**
   * 命中、未命中或无法判断。
   */
  status: RouteExplainStatus;
  /**
   * 命中子路径重写或跳转后的目标路径/地址。
   */
  target?: string | null;
  /**
   * 命中本步后是否终止后续规则。
   */
  terminal?: boolean;
}

/**
 * `POST /api/routes/explain` 响应。
 */
export interface RouteExplainView {
  /**
   * 一行结论。
   */
  conclusion: string;
  /**
   * 最终去向结构化结果。
   */
  destination: RouteExplainDestination;
  /**
   * 入口主备状态（经过网关的路由提供）。
   */
  failover?: RouteExplainFailover | null;
  /**
   * 实际承接请求的网关名（边缘应用时为空）。
   */
  gateway?: string | null;
  /**
   * 网关类型（`caddy`、`cloudflare_tunnel` 或 `edge`）。
   */
  gateway_kind: string;
  /**
   * 是否存在无法静态判断的前置或运行时步骤。
   */
  has_unknown?: boolean;
  /**
   * 命中的路由域名（精确域名或 `*.zone` 泛域名）。
   */
  matched_route: string;
  /**
   * 转发或响应阶段附加的非终止改写。
   */
  modifiers?: RouteExplainModifier[];
  /**
   * 脱敏后的输入请求。
   */
  request: RouteExplainInput;
  /**
   * 按真实渲染/执行顺序排列的各规则判定步骤。
   */
  steps: RouteExplainStep[];
}

export interface RouteFailoverRequest {
  force: boolean;
  reason?: string | null;
  target: FailoverTarget;
  verify_before_dns: boolean;
}

export interface RouteFailoverView {
  backup_gateway: string;
  changed: boolean;
  health?: FailoverHealthSnapshot | null;
  hostname: string;
  on_backup: boolean;
  pending?: FailoverPendingView | null;
  pinned: FailoverPinTarget | null;
  primary_gateway: string;
  run_id?: string | null;
  verification?: string | null;
}

/**
 * 路由级请求/响应头改写。只支持 caddy 网关。
 */
export interface RouteHeadersSpec {
  /**
   * 发往上游前删除的请求头（Caddy `header_up -Name`）。
   */
  request_remove?: string[];
  /**
   * 发往上游前设置或覆盖的请求头（Caddy `header_up`）。
   */
  request_set?: Record<string, string>;
  /**
   * 返回客户端前删除的响应头（Caddy `header -Name`）。
   */
  response_remove?: string[];
  /**
   * 返回客户端前设置或覆盖的响应头（Caddy `header`）。
   */
  response_set?: Record<string, string>;
}

/**
 * 路由级自定义网页脚本注入（网关油猴能力）。只支持 caddy 网关（需 `wharf-caddy:2.11.9-14+`）。
 */
export interface RouteInjectSpec {
  /**
   * 公开站点仅对已过门禁（持有有效 `wharf_gate`/`wharf_gate_rt`）的用户注入，脚本端点同步验签。
   */
  auth_only?: boolean;
  /**
   * 要注入的 JavaScript 代码，禁止包含密钥或应用账号占位符。
   */
  js: string;
  /**
   * 仅对匹配路径前缀的 HTML 生效；为空时全站生效。
   */
  paths?: string[];
}

/**
 * 路由流量场景预设。只支持 caddy 网关。
 */
export type RouteProfile = "stream" | "long_conn" | "large_upload";

export interface RouteSpec {
  /**
   * 来源 IP / CIDR 白名单（支持静态 IP/CIDR 与 `@server:<机>` 动态跟随；非空时仅放行匹配来源，其余返回 403）。只支持 caddy 网关。
   */
  allow_ips?: string[];
  /**
   * 允许的 HTTP 方法白名单（非空时其余返回 405；只读即 `GET`/`HEAD`/`OPTIONS`）。只支持 caddy 网关。
   */
  allow_methods?: string[];
  /**
   * 防盗链 Referer 域名白名单（允许本站、白名单域名与空 Referer，其余返回 403）。只支持 caddy 网关。
   */
  allow_referers?: string[];
  /**
   * 登录保护（P3）。
   */
  auth?: boolean;
  /**
   * 备用入口：主入口持续不可达且备用可达时切换 DNS，主入口持续恢复后切回。
   */
  backup_gateway?: string | null;
  /**
   * 拦截常见扫描：请求命中扫描路径或扫描器的 UA 时直接返回 404，不转给服务。只支持 caddy 网关。
   */
  block_scanners?: boolean;
  /**
   * 开启浏览器端静态资源缓存头预设（对 `.js`/`.css`/图片/字体补 `Cache-Control`）。只支持 caddy 网关。
   */
  cache_static?: boolean;
  /**
   * 自定义 Caddy 配置：原样插进网关里这个域名的站点块，例如按路径拦截、加响应头。
   * 网关下发前会用 Caddy 校验，写错了不会生效。只支持 caddy 网关。
   */
  caddy?: string | null;
  /**
   * 意图文件中的外置 Caddy 片段路径。
   */
  caddy_file?: string | null;
  /**
   * 只接受 Cloudflare 官方网段的直连请求。
   */
  cf_origin_only?: boolean;
  /**
   * 开启实时响应压缩（`encode zstd gzip`；`stream`/`grpc`/`grpcs` 自动跳过）。只支持 caddy 网关。
   */
  compress?: boolean;
  /**
   * 仅向组网内来源开放控制面页面。
   */
  core_mesh_only?: boolean;
  /**
   * 路由级 CORS 跨域策略。只支持 caddy 网关。
   */
  cors?: RouteCorsSpec | null;
  /**
   * 访问根路径 `/` 时自动 302 跳转到的默认入口路径，例如 `/ui/`。只支持 caddy 网关。
   */
  default_path?: string | null;
  /**
   * 显式屏蔽的路径（返回 404 或 `deny_status`，不转给上游）。只支持 caddy 网关。
   */
  deny_paths?: string[];
  /**
   * 屏蔽路径返回的状态码：404（默认）或 403。仅配合 `deny_paths` 使用。
   */
  deny_status?: number | null;
  /**
   * 临时停用：保留路由配置和 DNS 解析，入口不再转发流量（返回 503 停用页）。
   */
  disabled?: boolean;
  dns?: RouteDnsMode;
  dns_ttl?: number | null;
  /**
   * 按域名的 502/503/504 错误页 HTML（覆盖网关错误页）。只支持 caddy 网关。
   */
  error_page?: string | null;
  /**
   * 按域名的 404 错误页 HTML（覆盖上游 404 响应）。只支持 caddy 网关。
   */
  error_page_404?: string | null;
  /**
   * 临时分享：到这个时间（毫秒时间戳）以后，网关直接断开这个域名的请求；默认到期后自动清理路由和 DNS。
   */
  expires_at?: number | null;
  /**
   * 自动切备和切回所需的连续异常或恢复分钟数，默认 5 分钟。
   */
  failover_minutes?: number | null;
  /**
   * 入口网关。不填则用默认网关；边缘应用的域名不经过网关，不填。
   */
  gateway?: string | null;
  /**
   * 上下游请求/响应头改写。只支持 caddy 网关。
   */
  headers?: RouteHeadersSpec;
  /**
   * 例如 `blog.example.com`。
   */
  hostname: string;
  /**
   * 路由级自定义网页脚本注入（网关油猴能力）。只支持 caddy 网关（需 `wharf-caddy:2.11.9-14+`）。
   */
  inject?: RouteInjectSpec | null;
  /**
   * 只在内网访问：DNS 指向入口所在机器的内网地址，证书用 DNS 验证签，入口只放行内网来源。只支持 caddy 网关。
   */
  internal?: boolean;
  /**
   * 仅允许内网/组网来源访问的路径（外部访问返回 403）。只支持 caddy 网关。
   */
  internal_paths?: string[];
  /**
   * 网关到服务的走法。不填为自动：同机、能直连内网地址就直连，否则走反向隧道。
   */
  link?: LinkMode;
  /**
   * 公网隐藏上游 5xx 原始错误详情（替换为干净错误页，内网/组网来源保留原始响应）。只支持 caddy 网关。
   */
  mask_5xx?: boolean;
  /**
   * 请求体大小上限（MB，1～102400；不填时 `large_upload` 预设默认 2048 MB）。只支持 caddy 网关。
   */
  max_body_mb?: number | null;
  /**
   * 单路由最大并发在途请求数保护（超限短暂排队后返回 503）。只支持 caddy 网关（需 `wharf-caddy:2.11.9-12+`）。
   */
  max_in_flight?: number | null;
  /**
   * 禁止搜索引擎收录（返回 `X-Robots-Tag: noindex, nofollow`）。只支持 caddy 网关。
   */
  noindex?: boolean;
  /**
   * 服务已下线：不绑定服务或上游，保留路由与 DNS，返回 410 已下线页。
   */
  offline?: boolean;
  /**
   * 自定义 410 已下线页 HTML（仅配合 `offline` 使用）。只支持 caddy 网关。
   */
  offline_page?: string | null;
  /**
   * 网关级 API 令牌代换（OIDC Bearer），与 `sso`、`auth` 互斥。只支持 caddy 网关（需 `wharf-caddy:2.11.9-13+`）。
   */
  oidc_bearer?: OidcBearerSpec | null;
  /**
   * 子路径跳转规则。只支持 caddy 网关。
   */
  path_redirects?: PathRedirect[];
  /**
   * 按路径转发到别的上游，其余路径仍到 `service`。只支持 caddy 网关。
   */
  paths?: PathRoute[];
  /**
   * 目标端口名。服务只有一个端口时可以不填；边缘应用不填。
   */
  port?: string | null;
  /**
   * 流量场景预设（`stream` 流式、`long_conn` 长连接、`large_upload` 大文件上传）。只支持 caddy 网关。
   */
  profile?: RouteProfile | null;
  /**
   * 限速：同一个来源 IP 每分钟最多这么多次请求，超过的返回 429。只支持 caddy 网关。
   */
  rate_limit?: number | null;
  /**
   * 跳转：整个域名 301 到这个网址，保留路径和参数，例如 `https://a.com`。
   * 和 `service`、`upstream` 三选一。只支持 caddy 网关。
   */
  redirect?: string | null;
  /**
   * 整域名跳转状态码：301（默认）、302、307、308。仅配合 `redirect` 使用。
   */
  redirect_status?: number | null;
  /**
   * 一键添加常用安全响应头（HTTPS 下加 HSTS，通用加 X-Frame-Options/nosniff/Referrer-Policy）。只支持 caddy 网关。
   */
  security_headers?: boolean;
  /**
   * 目标服务。和 `upstream`、`redirect` 三选一。边缘应用的域名写在边缘应用的 `domains` 里。
   */
  service?: string;
  /**
   * 临时分享到期后保留路由和 DNS 记录，不自动清理（仍会在到期时断开访问）。
   */
  share_keep?: boolean;
  /**
   * 临时分享允许解锁/访问的最大次数。与 `sso`、`auth` 互斥。
   */
  share_max_uses?: number | null;
  /**
   * 临时分享访问密码哈希（PBKDF2-HMAC-SHA256，不存明文）。与 `sso`、`auth` 互斥。
   */
  share_pin_hash?: string | null;
  /**
   * 要导入的网关命名片段。
   */
  snippets?: string[];
  /**
   * 门禁。
   */
  sso?: SsoSpec | null;
  tls_cert?: string | null;
  tls_key?: string | null;
  tunnel_origin?: TunnelOriginSpec | null;
  /**
   * 不归 Wharf 管的上游，写网关所在机器能访问到的 `主机:端口`，例如 `127.0.0.1:7700`。
   */
  upstream?: string | null;
  /**
   * 外部上游备用地址列表（配合 `upstream` 使用，按顺序主备切换）。只支持 caddy 网关。
   */
  upstream_backups?: string[];
  /**
   * 显式上游协议（`http`/`https`/`h2c`/`grpc`/`grpcs`）。只支持 caddy 网关。
   */
  upstream_protocol?: UpstreamProtocol | null;
  /**
   * 上游失败重试与非幂等防重放策略。只支持 caddy 网关。
   */
  upstream_retry?: UpstreamRetrySpec | null;
  /**
   * 上游读写与响应头超时（秒，1～3600；覆写预设默认超时）。只支持 caddy 网关。
   */
  upstream_timeout_secs?: number | null;
  /**
   * 上游为自签 HTTPS/gRPCS 时忽略证书校验。仅配合 `https`/`grpcs` 使用，只支持 caddy 网关。
   */
  upstream_tls_insecure?: boolean;
  /**
   * `/.well-known/<键>` 静态验证文件内容（键为相对路径，如 `atproto-did`）。只支持 caddy 网关。
   */
  well_known?: Record<string, string>;
}

export interface RouteView {
  core?: boolean;
  failover_pending?: FailoverPendingView | null;
  failover_pinned?: FailoverPinTarget | null;
  /**
   * 期望主网关（spec 里没填时是默认网关）。
   */
  gateway?: string | null;
  has_sealed_note?: boolean;
  id: string;
  /**
   * 当前实际生效的网关（故障转移期间可能指向备用网关）。
   */
  live_gateway?: string | null;
  note?: string | null;
  omitted?: Record<string, number>;
  /**
   * 当前生效入口是备用网关。
   */
  on_backup?: boolean;
  /**
   * 是否为所属服务的主域名。
   */
  primary?: boolean;
  /**
   * 最近一次域名体检的 HTTP(S) 结果和连续失败次数；还没检查过时为空。
   */
  probe?: ProbeView | null;
  spec: RouteSpec;
  sso_login?: SsoLoginState | null;
  /**
   * 网关转发到的上游地址。
   */
  upstream?: string | null;
  url: string;
  version: number;
}

/**
 * 一次执行记录。
 */
export interface Run {
  actor?: string | null;
  finished_at?: string | null;
  plan_id: string;
  retry_of?: string | null;
  run_id: string;
  started_at: string;
  status: RunStatus;
  steps: RunStep[];
}

export type RunStatus = "running" | "succeeded" | "cancelled" | "failed";

export interface RunStep {
  error?: ApiError | null;
  finished_at?: string | null;
  /**
   * 对应的计划项 id。一个步骤可能完成多个计划项，例如配置写入。
   */
  items: number[];
  log?: string[];
  /**
   * 本步骤收到的日志总行数。
   */
  log_lines?: number;
  /**
   * 摘要日志只保留尾部；完整日志可另行读取。
   */
  log_truncated?: boolean;
  started_at?: string | null;
  status: StepStatus;
  title: string;
}

export interface ScannerIp {
  count: number;
  ip: string;
}

export interface ScannerStats {
  blocked: number;
  top_ips: ScannerIp[];
}

export type ScriptRuntime = "python" | "node" | "shell";

export interface SecretView {
  /**
   * 允许引用的服务。
   */
  allowed_services?: string[] | null;
  /**
   * 当前值的 8 位 SHA-256 指纹。
   */
  fingerprint?: string | null;
  /**
   * 是否保留了可回退的旧值。
   */
  has_previous?: boolean;
  /**
   * Wharf 自己生成的，不能改也不能删。
   */
  managed?: boolean;
  name: string;
  /**
   * 非服务引用方。
   */
  other_refs?: string[];
  prev_expires_at?: string | null;
  prev_fingerprint?: string | null;
  /**
   * 系统功能用的（网关登录、组网、通知等）：在对应功能里改，不算应用密钥。
   */
  system?: string | null;
  updated_at: string;
  /**
   * 用到它的服务。
   */
  used_by?: string[];
}

/**
 * 单台服务器的周期指标。
 */
export interface ServerReport {
  /**
   * CPU 均值（%）。
   */
  cpu_avg: MetricDelta;
  /**
   * CPU 峰值（%）。
   */
  cpu_peak: MetricDelta;
  /**
   * 周期内磁盘用量变化（字节，末值减初值）。
   */
  disk_change: MetricDelta;
  /**
   * 本期最新磁盘总量（字节）。
   */
  disk_total?: number | null;
  /**
   * 本期最新磁盘已用（字节）。
   */
  disk_used?: number | null;
  /**
   * 内存均值（字节）。
   */
  mem_avg: MetricDelta;
  /**
   * 内存峰值（字节）。
   */
  mem_peak: MetricDelta;
  /**
   * 整机内存容量（字节），用于判断峰值是否接近上限。
   */
  mem_total?: number | null;
  name: string;
  /**
   * 周期内网络接收总量（字节）。
   */
  net_rx_bytes: MetricDelta;
  /**
   * 周期内网络发送总量（字节）。
   */
  net_tx_bytes: MetricDelta;
  /**
   * 该对象的上期覆盖比例（0.0～1.0）。
   */
  previous_ratio?: number | null;
}

/**
 * 服务器上可以由用户修改的设置。IP 由 agent 上报，这里只是覆盖值。
 */
export interface ServerSettings {
  /**
   * agent 内存上限，例如 256M、1G，none 为不限，缺省为 256 MiB。
   */
  agent_memory?: string | null;
  /**
   * 机器基线：系统设置的期望值，agent 定时检查差异，apply 时纠正。
   */
  baseline?: Baseline;
  /**
   * 后台传输限速，例如 3M 或 500K。
   */
  bg_bwlimit?: string | null;
  /**
   * 构建时传给内置模板的参数，例如 `PIP_INDEX_URL`、`GOPROXY`（国内机器配镜像源）。
   */
  build_env?: Record<string, string>;
  defaults?: ServiceDefaults | null;
  /**
   * 这台提供出口：agent 在内网地址上起 HTTP 代理（要口令），规则决定哪些域名经它出去。
   */
  egress?: EgressSpec | null;
  /**
   * 出口不可用时拒绝匹配分流规则的请求。
   */
  egress_strict?: boolean;
  /**
   * 拉代码、查 commit 时用的 HTTP 代理，例如 `http://<海外机器内网地址>:<端口>`。
   * 设了 `via` 时不用它。
   */
  git_proxy?: string | null;
  /**
   * 代替 `https://github.com/` 拉代码的地址，例如 `https://github.<域名>/[[MIRROR_TOKEN]]`
   * （wharf 的 mirror 服务）。可以用 `[[NAME]]` 引用密钥。
   */
  github_mirror?: string | null;
  /**
   * 允许通过 API 部署特权/host 网络/越界挂载容器、挂载宿主机路径的容器任务、操作未纳管容器，以及修改网关镜像和本地四层转发。
   */
  host_docker?: boolean;
  /**
   * 允许通过 API 在宿主机执行命令。
   */
  host_exec?: boolean;
  /**
   * 允许通过 API 修改服务器宿主机设置、纠正基线、配置 dockerd 代理/外网代理/Tailscale，以及查看监视宿主机 systemd 程序。
   */
  host_system?: boolean;
  /**
   * 允许从页面打开宿主机终端。
   */
  host_terminal?: boolean;
  /**
   * 额外绑定的局域网地址（只能是 10/8、172.16/12、192.168/16）。镜像和代码来源服务的端口
   * 除了 127.0.0.1 和内网地址，也绑到这些地址上，在同一局域网里可以直接访问。
   * 机器之间互相访问仍走内网地址，不受影响。
   */
  lan_addrs?: string[];
  /**
   * 是否跳过原地址（例如国内机器访问不了 Docker Hub，直连只会白等）。
   */
  mirrors_only?: boolean;
  /**
   * 接入方式（design 2.10）。不填按检测到的地址推断。`tailscale` 且没检测到 Tailscale 时
   * 由 Wharf 装 Tailscale 容器并加入；`public` 不用内网地址，网关到这台一律走反向隧道。
   */
  network_mode?: NetworkMode | null;
  /**
   * 覆盖 agent 探测到的内网地址。没有组网工具、直接走内网时用它。
   */
  private_addr?: PrivateAddr | null;
  /**
   * 覆盖 agent 探测到的公网 IP。caddy 网关的 DNS 记录指向它。
   */
  public_ip?: string | null;
  /**
   * 拉镜像时 dockerd 用的 HTTP 代理，例如 `http://<海外机器内网地址>:<端口>`。设了 `via` 时不用它。
   * 写进宿主机的 /etc/docker/daemon.json；镜像源和内网地址直连，其余仓库（ghcr 等）走代理。
   */
  pull_proxy?: string | null;
  region?: Region | null;
  /**
   * 拉镜像时的镜像源，按顺序尝试，最后才尝试原地址。
   * 例如 `{ "docker.io" = ["docker.1ms.run"], "ghcr.io" = ["ghcr.nju.edu.cn"] }`。
   */
  registry_mirrors?: Record<string, string[]>;
  /**
   * 服务器续费日（`YYYY-MM-DD`，北京时间）。只用来提醒，不影响任何部署。
   */
  renew_at?: string | null;
  /**
   * 宿主机交互终端的默认登录用户，留空用 root。
   */
  shell_user?: string | null;
  /**
   * 由 Wharf 管理的 Tailscale 容器发布的子网 CIDR。
   */
  tailscale_routes?: string[] | null;
  task_limits?: Limits | null;
  /**
   * 每月出站流量额度（GB），用于显示本期用了多少，用到 80% 时提醒（阈值在告警规则里改）。
   */
  traffic_quota_gb?: number | null;
  /**
   * 流量每月几号重置（1 到 28，按北京时间），不填是 1 号。
   */
  traffic_reset_day?: number | null;
  /**
   * 经哪台的出口出去（那台要设了 `egress`）：本机 agent 起分流代理，
   * dockerd 拉镜像、构建、拉代码都经它，按出口的规则分流，出口连不上时直连。
   */
  via?: string | null;
}

export interface ServerView {
  agent: AgentUsage;
  /**
   * agent 的构建号和控制面不一致，可以 `wharf server upgrade`。
   */
  agent_outdated?: boolean;
  /**
   * 最近一次检查和基线不一样的项（每 6 小时检查一次）。
   */
  baseline_drift?: string[];
  /**
   * 和控制面的时间差（毫秒，agent 比控制面快为正）。旧 agent 没有。
   */
  clock_offset_ms?: number | null;
  /**
   * 按近 7 天趋势预计几天后磁盘写满；数据不足或没在增长时没有。
   */
  disk_days_left?: number | null;
  has_sealed_note?: boolean;
  /**
   * 当前连接的 agent 支持宿主机终端和命令执行。
   */
  host_shell?: boolean;
  /**
   * agent 是否已经加入（完成过 join）。
   */
  joined: boolean;
  /**
   * 当前已注册 agent 公钥的 12 位指纹。
   */
  key_fingerprint?: string | null;
  key_rotation?: boolean;
  last_seen?: string | null;
  name: string;
  note?: string | null;
  omitted?: Record<string, number>;
  online: boolean;
  /**
   * 实际使用的内网地址：设置里的覆盖值，否则是 agent 检测到的组网地址。
   */
  private_addr?: PrivateAddr | null;
  /**
   * 实际使用的公网 IP：设置里的覆盖值，否则是 agent 探测值。
   */
  public_ip?: string | null;
  /**
   * agent 最近一次上报。
   */
  report?: AgentReport | null;
  /**
   * 该报废机器已撤销接入，旧引用和历史仍可查询。
   */
  retired?: boolean;
  /**
   * 控制面到 agent 的往返延迟（websocket ping），毫秒。
   */
  rtt_ms?: number | null;
  settings: ServerSettings;
  tailnet_key?: TailnetKey | null;
  version: number;
}

export type ServiceActionKind = "restart" | "stop" | "update" | "clone" | "rename" | "resume_protected";

/**
 * 按服务的内置告警规则覆盖。
 */
export interface ServiceAlertOverrideView {
  enabled?: boolean | null;
  for_n?: number | null;
  level?: AlertLevel | null;
  muted_until?: number | null;
  rule: string;
  service: string;
  threshold?: number | null;
}

export interface ServiceData {
  /**
   * 只在这个时间比最近成功晚时才有，也就是最近一次尝试失败了。
   */
  last_failed?: string | null;
  last_ok?: string | null;
  mounts: DataMount[];
  name: string;
  repo_empty?: boolean;
  /**
   * 数据所在的服务器。
   */
  server: string;
  status: DataStatus;
  /**
   * 备份存到哪台服务器，没开备份时为空。
   */
  target?: string | null;
}

export interface ServiceDefaults {
  limits?: Limits;
  log_max?: LogMax | null;
  timezone?: string | null;
}

/**
 * 从 `docker run` 命令转出的服务配置草稿，还没选服务器。
 * 端口、环境变量、数据卷、资源上限能表达的转成镜像来源，用了别的参数时转成 compose 来源。
 */
export interface ServiceDraft {
  env?: Record<string, string>;
  limits?: Limits | null;
  name: string;
  ports?: PortSpec[];
  source: Source;
  volumes?: VolumeSpec[];
  /**
   * 转换时改动或没认出的地方，要给用户看。
   */
  warnings?: string[];
}

export interface ServiceExecResponse {
  container: string;
  duration_ms: number;
  exit_code: number;
  server: string;
  service: string;
  stderr: string;
  stdout: string;
  truncated: boolean;
}

export interface ServiceRenderView {
  compose: string;
  init_cmd?: string | null;
  project_env_keys?: string[];
  secrets_masked?: string[];
  server: string;
  service: string;
  source: string;
  warnings?: string[];
}

/**
 * 单个服务的周期指标。
 */
export interface ServiceReport {
  /**
   * CPU 均值（%）。
   */
  cpu_avg: MetricDelta;
  /**
   * 5xx 占比均值（%）。
   */
  err_pct: MetricDelta;
  /**
   * 内存均值（字节）。
   */
  mem_avg: MetricDelta;
  /**
   * 配置的内存上限（字节）。
   */
  mem_limit?: number | null;
  /**
   * 内存峰值（字节）。
   */
  mem_peak: MetricDelta;
  name: string;
  /**
   * p95 延迟均值（毫秒）。
   */
  p95_ms: MetricDelta;
  /**
   * 该对象的上期覆盖比例（0.0～1.0）。
   */
  previous_ratio?: number | null;
  /**
   * 经网关的总请求数估算。
   */
  requests: MetricDelta;
  server: string;
}

export interface ServiceSpec {
  actions?: ActionBinding | null;
  /**
   * 自动更新：每天检查一次，有新版本就自动更新。默认只支持无数据卷服务，有数据卷需显式开启 `auto_update_allow_stateful`。
   */
  auto_update?: boolean;
  /**
   * 允许有数据卷的服务开启自动更新（更新失败不自动回滚）。
   */
  auto_update_allow_stateful?: boolean;
  /**
   * 有数据卷服务自动更新前先执行一次备份，备份失败则中止更新。
   */
  auto_update_backup?: boolean;
  /**
   * 自动更新策略：默认 `digest`（只跟当前标签）；`patch` / `minor` 按 SemVer 自动换标签，大版本只提醒不自动升。
   */
  auto_update_policy?: AutoUpdatePolicy | null;
  /**
   * 每天自动备份 `/srv/<服务>/` 到另一台服务器（restic）。
   */
  backup?: BackupSpec | null;
  cap_add?: string[];
  command?: string[] | null;
  compose_env?: boolean;
  /**
   * compose 来源：环境变量、资源上限和配置文件加在哪个容器上。只有一个容器时不用填。
   */
  container?: string | null;
  container_limits?: Record<string, Limits>;
  crash_guard?: boolean;
  display_name?: string | null;
  /**
   * 环境变量。值里可以用 `[[SECRET_NAME]]` 引用密钥；compose 来源加到 `container` 指定的容器上，
   * compose 文件内容也会做同样的替换。
   * 也可以用 `[[@服务]]` 引用别的服务，部署时换成它的 `内网地址:宿主机端口`；
   * `[[@服务.端口名]]` 指定端口，末尾加 `:host` / `:port` 只取地址或端口。
   */
  env?: Record<string, string>;
  extra_hosts?: Record<string, string>;
  extra_logs?: string[];
  /**
   * 配置文件：内容存在 Wharf 里，部署时放进容器（只读，属主 root），跟着部署历史和回滚走。
   * 应用自己改写的内容下次部署会被覆盖。
   */
  files?: FileSpec[];
  group?: string | null;
  group_add?: string[];
  heartbeat?: HeartbeatSpec | null;
  hidden?: boolean;
  hostname?: string | null;
  init?: boolean | null;
  /**
   * 部署前在临时容器内执行的初始化命令。
   */
  init_cmd?: string | null;
  /**
   * 初始化超时秒数（10 到 1800），缺省 300 秒。
   */
  init_timeout_secs?: number | null;
  lan?: boolean | null;
  /**
   * 资源上限，不填不限。
   */
  limits?: Limits | null;
  /**
   * 显式声明的服务关联（目标服务名 → 备注），仅用于提示，不改变启停顺序，修改不重建容器。
   */
  links?: Record<string, string>;
  log_alerts?: LogAlertSpec[];
  log_max?: LogMax | null;
  /**
   * 自定义监控：服务所在机器的 agent 每分钟从本机请求一次，连续 3 次不正常推送。
   */
  monitor?: MonitorSpec | null;
  networks?: Record<string, NetworkAttachment>;
  port_checks?: Record<string, PortCheckSpec>;
  ports?: PortSpec[];
  /**
   * 主域名：服务有多个域名时优先展示的域名。
   */
  primary_domain?: string | null;
  pull_policy?: ImagePullMode | null;
  restart_schedule?: RestartSchedule | null;
  self_refs?: boolean;
  /**
   * 运行在哪台服务器上。
   */
  server: string;
  shm_size?: number | null;
  source: Source;
  /**
   * 启动等待上限（秒），缺省 120。
   */
  start_timeout_secs?: number | null;
  /**
   * 容器优雅停机等待秒数（1 到 600），缺省用 Docker 默认。
   */
  stop_grace_secs?: number | null;
  /**
   * 容器停机信号，缺省用镜像默认。
   */
  stop_signal?: string | null;
  /**
   * 停止：容器保留但不运行，部署后也保持停止。不影响 compose，也就不会重建容器。
   */
  stopped?: boolean;
  tags?: string[];
  timezone?: string | null;
  tmpfs?: Record<string, number>;
  ulimits?: Record<string, Ulimit>;
  /**
   * 镜像和构建版本的更新忽略规则。
   */
  update_ignore?: UpdateIgnoreSpec[];
  use_egress?: boolean;
  user?: string | null;
  volumes?: VolumeSpec[];
  wait_for?: Record<string, WaitCondition>;
  wait_for_timeout_secs?: number | null;
}

/**
 * 服务的分层状态：期望、已应用、实际、健康、执行，加上按优先级挑出的一句话。
 */
export interface ServiceStatus {
  /**
   * 实际：容器现状。
   */
  actual: Actual;
  /**
   * 实际：容器上标记的哈希。
   */
  actual_hash?: string | null;
  /**
   * 已应用：上次成功部署。
   */
  applied?: Applied | null;
  /**
   * 期望：当前配置生成的 compose 哈希；缺密钥等算不出时为空。
   */
  desired_hash?: string | null;
  /**
   * 查不到现状时的原因。
   */
  error?: string | null;
  health: Health;
  /**
   * 执行：最近一次和这个服务有关的部署、启停、重启、迁移、恢复。
   */
  last_op?: LastOp | null;
  missing_components?: string[];
  /**
   * 最后一次成功查到这台服务器现状的时间；服务器离线时就是"多久前看到的"。
   */
  observed_at?: string | null;
  recovery?: string | null;
  /**
   * 一句话，例如"运行中"、"部署失败"、"服务器离线"。
   */
  summary: string;
  tone: Tone;
  /**
   * 期望：按配置应该在运行（`stopped` 时为 false）。
   */
  want_running: boolean;
}

export interface ServiceView {
  /**
   * 服务之间互相访问用的地址（内网地址:宿主机端口），例如 `100.101.102.103:20001`。
   */
  addresses: Record<string, string>;
  /**
   * 容器现状，查不到时为空；状态看 `status`。
   */
  containers?: ContainerInfo[];
  /**
   * 服务挂载的数据和归属，从配置里算出来。
   */
  data?: DataMount[];
  has_sealed_note?: boolean;
  /**
   * 后台版本检查发现新镜像、commit 或版本标签。
   */
  has_update?: boolean;
  heartbeat?: HeartbeatView | null;
  /**
   * 端口名到宿主机端口。
   */
  host_ports: Record<string, number>;
  /**
   * 从服务器上已有的容器导入时的记录。
   */
  import?: ImportRecord | null;
  /**
   * 局域网地址：端口名 → 各个局域网地址:宿主机端口（服务器设置了 lan_addrs 时才有）。
   */
  lan_addresses?: Record<string, string[]>;
  log_alerts?: LogAlertView[];
  migration?: MigrationView | null;
  /**
   * 自定义监控的最近一次结果；没配监控或还没检查过时为空。
   */
  monitor?: MonitorView | null;
  name: string;
  /**
   * 备注：给人看的说明，不影响部署。
   */
  note?: string | null;
  omitted?: Record<string, number>;
  port_checks?: Record<string, boolean>;
  /**
   * 在线 agent 是否支持端口探测，能力未知时为空。
   */
  port_checks_supported?: boolean | null;
  risks?: string[];
  spec: ServiceSpec;
  /**
   * 分层状态；只读配置、不查现状时为空。
   */
  status?: ServiceStatus | null;
  /**
   * 被哪些服务引用。
   */
  used_by?: string[];
  /**
   * 用 `[[@服务]]` 引用了哪些服务。
   */
  uses?: string[];
  version: number;
}

/**
 * 页面登录设备。
 */
export interface SessionRow {
  addr: string | null;
  agent: string | null;
  created_at: number;
  current: boolean;
  id: string;
  last_seen_at: number | null;
}

/**
 * 临时分享的访问保护方式。
 */
export type ShareProtection = "public" | "gate" | "auth" | "pin";

/**
 * 临时分享列表项。
 */
export interface ShareView {
  exhausted: boolean;
  expired: boolean;
  expires_at: number;
  gateway?: string | null;
  has_pin: boolean;
  hostname: string;
  keep: boolean;
  max_uses?: number | null;
  port?: string | null;
  protection: ShareProtection;
  service: string;
  url: string;
  used_count: number;
}

export interface ShellLog {
  actor: string;
  at: string;
  command?: string | null;
  duration_ms?: number | null;
  error?: string | null;
  exit_code?: number | null;
  id: number;
  kind: string;
  output_bytes?: number | null;
  server: string;
}

export interface Snapshot {
  hostname: string;
  id: string;
  keep?: boolean;
  note?: string | null;
  paths: string[];
  short_id: string;
  tags?: string[];
  time: string;
}

/**
 * 服务来源，三选一。git 来源在 P4。
 * 
 * 意图文件里写作 `source = { image = "traefik/whoami" }` 或
 * `source = { compose = { file = "blog.yaml" } }`。
 */
export type Source = {
  image: string;
} | {
  compose: {
  content?: string | null;
  file?: string | null;
};
} | {
  build: BuildSource;
};

export interface SshLogin {
  at: string;
  from: string;
  /**
   * 认证方式，例如 publickey、password。
   */
  method: string;
  user: string;
}

/**
 * 门禁或 OIDC 签名私钥槽位状态。
 */
export interface SsoKeySlotView {
  /**
   * 当前签名公钥指纹（gate）或 kid（oidc）。
   */
  current_id: string;
  in_grace: boolean;
  previous_expires_at?: string | null;
  /**
   * 过渡期内的上一代签名公钥指纹或 kid；无旧槽或已过期时省略。
   */
  previous_id?: string | null;
  rotated_at?: string | null;
}

/**
 * 签名私钥轮换目标。
 */
export type SsoKeyTarget = "gate" | "oidc" | "all";

/**
 * `GET /api/sso/keys`：门禁与 OIDC 签名私钥状态。
 */
export interface SsoKeysStatusView {
  gate: SsoKeySlotView;
  /**
   * 仍需执行 plan/apply 同步门禁公钥的网关名。
   */
  gateways_need_sync?: string[];
  oidc: SsoKeySlotView;
}

export interface SsoLoginState {
  at: number;
  error: string | null;
  ok: boolean;
}

export type SsoMode = "gate" | "header" | "login" | "oidc";

/**
 * `POST /api/routes/{hostname}/sso/refresh` 返回值。
 */
export interface SsoRefreshResult {
  hostname: string;
  login_url: string;
  public: boolean;
  refreshed_at: number;
}

/**
 * `POST /api/sso/rotate-keys`：轮换或收口门禁/OIDC 签名私钥。
 */
export interface SsoRotateKeysRequest {
  /**
   * 收口模式：不生成新密钥，立即清除过渡旧槽。
   */
  finalize?: boolean;
  /**
   * 过渡宽限期（秒）；默认 86400（24 小时），范围 60 秒 ～ 30 天。
   */
  grace_secs?: number | null;
  /**
   * 应急模式：立刻清除旧槽并吊销全部既有门禁会话与 OIDC 授权码/刷新种子。
   */
  immediate?: boolean;
  target: SsoKeyTarget;
}

/**
 * `POST /api/sso/rotate-keys` 的结果。
 */
export interface SsoRotateKeysResult {
  finalized?: string[];
  next?: string | null;
  revoked?: boolean;
  rotated?: string[];
  status: SsoKeysStatusView;
}

export interface SsoSpec {
  header?: string | null;
  login?: LoginSpec | null;
  mode: SsoMode;
  /**
   * oidc 方式：应用用 Wharf 账号登录（Wharf 当 OIDC 身份提供方）。
   */
  oidc?: OidcClientSpec | null;
  /**
   * 公开站点：不加门禁，所有人都能访问。login 方式只提供 `/_wharf/login`
   * 入口，主人从入口登录 Wharf 后代登录进应用；oidc 方式由应用自己决定哪里要登录。
   * 只能和 login、oidc 方式一起用。
   */
  public?: boolean;
  /**
   * 按域名覆写门禁会话时长（秒，60 秒到 30 天）；为空时沿用浏览器主会话时长。
   */
  session_max_age_secs?: number | null;
  /**
   * 不过门禁的路径前缀。
   */
  skip_paths?: string[];
  /**
   * 敏感后台二次认证：进入前需再验一次 TOTP（未开启时验密码）。
   */
  step_up?: boolean;
  /**
   * 二次认证有效窗口（秒，60 秒到 24 小时）；仅开启 `step_up` 时有效，默认 900 秒。
   */
  step_up_max_age_secs?: number | null;
  trust_internal?: boolean;
}

export interface SsoStepResult {
  error: string | null;
  extracted: Record<string, number>;
  method: string;
  ms: number;
  name?: string | null;
  number: number;
  path: string;
  status: number | null;
}

/**
 * `POST /api/sso/test-all` 单条域名测试结果。
 */
export interface SsoTestAllItem {
  error?: string | null;
  hostname: string;
  ok: boolean;
  result?: SsoTestResult | null;
  skip_reason?: string | null;
  skipped?: boolean;
}

/**
 * `POST /api/sso/test-all` 汇总结果。
 */
export interface SsoTestAllResult {
  failed: number;
  ok: number;
  results: SsoTestAllItem[];
  skipped: number;
  total: number;
}

/**
 * `POST /api/routes/{hostname}/sso/test` 可选请求体。
 */
export interface SsoTestRequest {
  /**
   * 本地草稿代登录配置；传入时仅试跑草稿，不修改线上配置也不覆盖最近登录状态。
   */
  login?: LoginSpec | null;
}

export interface SsoTestResult {
  check: SsoStepResult | null;
  ok: boolean;
  script_log?: string | null;
  steps: SsoStepResult[];
  would_write: string[];
}

/**
 * `POST /api/sso/users` 新建普通登录账号的请求。
 */
export interface SsoUserCreateRequest {
  allowed_oidc_clients: string[];
  allowed_routes: string[];
  display_name?: string | null;
  email?: string | null;
  enabled: boolean;
  password: string;
  username: string;
}

/**
 * `POST /api/sso/users/{username}/revoke` 返回值。
 */
export interface SsoUserRevokeResult {
  refresh_tokens_revoked: number;
  sessions_revoked: number;
  username: string;
}

/**
 * `POST /api/sso/users/{username}/totp/enable` 确认绑定 TOTP 的请求。
 */
export interface SsoUserTotpConfirmRequest {
  code: string;
}

/**
 * `POST /api/sso/users/{username}/totp/begin` 返回的一次性 TOTP 绑定信息。
 */
export interface SsoUserTotpSetup {
  qr_svg: string;
  secret: string;
  uri: string;
  username: string;
}

/**
 * `PUT /api/sso/users/{username}` 修改普通登录账号的请求（留空字段保持原值）。
 */
export interface SsoUserUpdateRequest {
  allowed_oidc_clients?: string[] | null;
  allowed_routes?: string[] | null;
  display_name?: string | null;
  /**
   * 传空字符串清空邮箱；不传保持原值。
   */
  email?: string | null;
  enabled?: boolean | null;
  password?: string | null;
}

/**
 * 普通登录账号视图（仅用于门禁 / OIDC 登录，不能访问控制面后台）。
 */
export interface SsoUserView {
  /**
   * 当前活跃的浏览器登录会话数。
   */
  active_sessions: number;
  /**
   * 允许登录的 OIDC 客户端 ID 列表（含独立客户端与路由 OIDC 域名）。
   */
  allowed_oidc_clients: string[];
  /**
   * 允许通过门禁的域名列表。
   */
  allowed_routes: string[];
  created_at: string;
  display_name?: string;
  email?: string | null;
  enabled: boolean;
  /**
   * 已注册的通行密钥数量。
   */
  passkey_count: number;
  sub: string;
  /**
   * 是否已开启两步验证（TOTP）。
   */
  totp_enabled: boolean;
  updated_at: string;
  username: string;
}

export interface Status {
  bookmarks: BookmarkView[];
  edge_apps: EdgeAppView[];
  /**
   * 厂商账号里还没纳管的 Workers / Pages（来自最近一次同步）。
   */
  edge_unmanaged: EdgeProjectView[];
  gateways: GatewayView[];
  /**
   * 最近一次域名检查（后台每 5 分钟），控制面刚启动时为空。
   */
  health?: DoctorReport | null;
  issues: Issue[];
  /**
   * 需要注意的问题，例如服务器离线、服务没在运行。
   */
  problems?: string[];
  routes: RouteView[];
  safe_mode: boolean;
  servers: ServerView[];
  services: ServiceView[];
  /**
   * 后台检查的新版本和未执行的改动，控制面刚启动时为空。
   */
  updates?: UpdatesView | null;
}

export type StepStatus = "pending" | "running" | "done" | "failed" | "skipped";

/**
 * `GET /api/summary`：极低权限纯聚合摘要（不含主机名、服务名、域名或配置详情）。
 */
export interface SummaryView {
  alerts_firing: number;
  alerts_urgent: number;
  issues_total: number;
  routes_disabled: number;
  routes_total: number;
  safe_mode: boolean;
  servers_offline: number;
  servers_online: number;
  servers_total: number;
  services_running: number;
  services_stopped: number;
  services_total: number;
  services_unhealthy: number;
  /**
   * 所有设了月流量额度的服务器中最高的已用百分比（保留 1 位小数）。
   */
  traffic_quota_max_pct?: number | null;
  updated_at: string;
}

export interface TailnetKey {
  expires: string | null;
  never_expires: boolean;
}

export interface TailnetRelay {
  from: string;
  relay: string;
  to: string;
}

export interface TaskArtifact {
  path: string;
  sha256: string;
  size: number;
}

export type TaskKind = {
  action: string;
  args?: Record<string, unknown>;
  kind: "action";
  notify_fields?: string[];
  service: string;
} | {
  command: string;
  /**
   * compose 服务名，服务只有一个容器时不用填。
   */
  container?: string | null;
  kind: "exec";
  service: string;
} | {
  command?: string | null;
  env?: Record<string, string>;
  image: string;
  kind: "container";
  mounts?: string[];
} | {
  /**
   * 脚本任务 `/data` 持久目录的定时备份策略。
   */
  backup?: BackupSpec | null;
  code: string;
  deps?: string;
  env?: Record<string, string>;
  hook?: string | null;
  image?: string | null;
  kind: "script";
  runtime: ScriptRuntime;
  /**
   * 引用独立环境，不填时沿用任务自己的镜像和依赖。
   */
  runtime_env?: string | null;
} | {
  command: string;
  kind: "host";
} | {
  grace_mins: number;
  kind: "ping";
  /**
   * 报到地址里的口令，新建时自动生成。
   */
  token: string;
};

export interface TaskMovePlan {
  bwlimit?: string | null;
  migrate_data: boolean;
  note?: string | null;
  spec?: TaskSpec | null;
  task: string;
  to: string;
}

export interface TaskRestorePlan {
  from?: string | null;
  note?: string | null;
  pre_snapshot: boolean;
  snapshot: string;
  task: string;
}

export interface TaskRunView {
  artifacts?: TaskArtifact[];
  ended_at?: string | null;
  exit_code?: number | null;
  id: number;
  mem_peak?: number | null;
  /**
   * 输出的最后 16 KB，密钥值已换成 `***`；出错时是错误信息。
   */
  output: string;
  service?: string | null;
  started_at: string;
  status: TaskStatus;
  task: string;
  /**
   * 定时触发还是手动（`manual`）。
   */
  trigger: string;
}

/**
 * 定时任务。名字全局唯一。
 */
export type TaskSpec = ({
  action: string;
  args?: Record<string, unknown>;
  kind: "action";
  notify_fields?: string[];
  service: string;
} | {
  command: string;
  /**
   * compose 服务名，服务只有一个容器时不用填。
   */
  container?: string | null;
  kind: "exec";
  service: string;
} | {
  command?: string | null;
  env?: Record<string, string>;
  image: string;
  kind: "container";
  mounts?: string[];
} | {
  /**
   * 脚本任务 `/data` 持久目录的定时备份策略。
   */
  backup?: BackupSpec | null;
  code: string;
  deps?: string;
  env?: Record<string, string>;
  hook?: string | null;
  image?: string | null;
  kind: "script";
  runtime: ScriptRuntime;
  /**
   * 引用独立环境，不填时沿用任务自己的镜像和依赖。
   */
  runtime_env?: string | null;
} | {
  command: string;
  kind: "host";
} | {
  grace_mins: number;
  kind: "ping";
  /**
   * 报到地址里的口令，新建时自动生成。
   */
  token: string;
}) & {
  artifacts_keep?: number | null;
  artifacts_max_mb?: number | null;
  /**
   * 错过触发后允许补跑的分钟数。
   */
  catch_up_mins?: number | null;
  enabled: boolean;
  expect_output?: string | null;
  expect_regex?: boolean;
  inherit_server_limits?: boolean;
  limits?: Limits | null;
  /**
   * 失败和恢复时发通知。
   */
  notify: boolean;
  /**
   * 连续失败几次后通知；不填时根据调度间隔决定。
   */
  notify_after?: number | null;
  notify_on_change?: boolean;
  /**
   * 5 段 cron（分 时 日 月 周），北京时间。
   */
  schedule: string;
  server: string;
  /**
   * 关联服务停用时跳过定时执行。
   */
  skip_if_stopped?: boolean;
  /**
   * 超时秒数，默认 600；宿主机命令最长 600，其他最长 6 小时。
   */
  timeout_secs: number;
  use_egress?: boolean;
  warn_if_empty?: boolean;
};

export type TaskStatus = "running" | "succeeded" | "failed" | "timed_out" | "skipped" | "cancelled";

export interface TaskView {
  action_effect?: Effect | null;
  action_issue?: string | null;
  data_bytes?: number | null;
  /**
   * 实际采用的连续失败次数。
   */
  effective_notify_after?: number | null;
  hook_url?: string | null;
  last?: TaskRunView | null;
  migrating?: boolean;
  name: string;
  /**
   * 下次运行时间；停用时没有。
   */
  next_at?: string | null;
  /**
   * 外部报到任务的报到地址：成功请求它，失败请求它加 `/fail`。
   */
  ping_url?: string | null;
  spec: TaskSpec;
  target_server?: string | null;
  updated_at: string;
}

export interface Timeline {
  items: TimelineItem[];
  /**
   * 还有更早的记录时，下一页用它作 `before`。
   */
  next_before: number | null;
}

/**
 * 服务时间线上的一条。
 */
export interface TimelineItem {
  /**
   * 只有 op 有：谁做的。
   */
  actor?: string | null;
  at: number;
  detail?: string | null;
  /**
   * deploy / backup / task / heal / alert / op / auto_update
   */
  kind: string;
  /**
   * 成功还是失败；没有这个概念的（自动重启）为空。
   */
  ok: boolean | null;
  title: string;
}

export interface TokenExplain {
  from: string | null;
  items: TokenExplainItem[];
  service: string | null;
  token: string;
}

export interface TokenExplainItem {
  method: string;
  op: string;
  path: string;
  perm: Perm | null;
  reason: string | null;
  verdict: ExplainVerdict;
}

/**
 * `POST /api/tokens/{name}/rotate`：轮换访问令牌（可选保留旧值过渡窗口）。
 */
export interface TokenRotateRequest {
  /**
   * 设为 true 时清除到期时间（永不过期）。
   */
  clear_expiry?: boolean;
  /**
   * 新的到期时间；不传时沿用旧令牌的到期时间。
   */
  expires_at?: string | null;
  /**
   * 旧令牌保留过渡窗口（秒）；0 或省略表示立即作废旧值，最大 30 天。
   */
  grace_secs?: number | null;
}

export interface TokenSettings {
  allowed_from: string[];
  expires_at: string | null;
  max_uses?: number | null;
  perms: Perm[];
  services: string[];
}

export interface TokenView {
  allowed_from: string[];
  created_at: string;
  expires_at: string | null;
  last_used_at?: string | null;
  /**
   * 令牌最大使用次数；未设置时无限次，达到上限后自动销毁。
   */
  max_uses?: number | null;
  name: string;
  perms: Perm[];
  /**
   * 平滑轮换旧值的截止时间；无旧值或已过期时省略。
   */
  prev_expires_at?: string | null;
  services: string[];
  /**
   * 已使用次数（配合 max_uses 使用）。
   */
  used_count?: number;
}

/**
 * 页面上的颜色。
 */
export type Tone = "ok" | "warn" | "bad" | "idle";

export interface TotpView {
  enabled: boolean;
  recovery_left: number;
}

/**
 * Caddy 网关的可信上游代理配置。
 */
export interface TrustedProxiesSpec {
  /**
   * 额外手动指定的可信代理 IP 或 CIDR（如前置 CDN 或局域网反代）。
   */
  cidrs?: string[];
  /**
   * 自动同步并信任 Cloudflare 官方回源网段（IPv4 + IPv6）。
   */
  cloudflare?: boolean;
  /**
   * 自动包含本集群所有网关和组网服务器的实际地址（精确 /32 或 /128）。
   */
  cluster?: boolean;
}

/**
 * 隧道回源参数。路由仅覆盖自己设置的字段。
 */
export interface TunnelOriginSpec {
  connect_timeout_secs?: number | null;
  http2_origin?: boolean | null;
  http_host_header?: string | null;
  https?: boolean | null;
  keep_alive_timeout_secs?: number | null;
  no_tls_verify?: boolean | null;
  origin_server_name?: string | null;
  tls_timeout_secs?: number | null;
}

/**
 * cloudflared 到 Cloudflare 边缘的连接协议。
 */
export type TunnelProtocol = "auto" | "http2" | "quic";

export interface Ulimit {
  hard: number;
  soft: number;
}

/**
 * `GET /api/servers/{name}/unmanaged`：服务器上还没纳管的一组容器，
 * 是一个 compose 项目或一个 `docker run` 起的容器。
 */
export interface Unmanaged {
  container?: string | null;
  containers: FoundContainer[];
  ignored: boolean;
  /**
   * 导入时默认的服务名。
   */
  name: string;
  project?: string | null;
  server: string;
}

export interface UnusedFirewallRule {
  ports?: string;
  proto?: string;
  rule?: string;
  source?: string;
}

export type UpdateIgnoreScope = "all" | "major";

export interface UpdateIgnoreSpec {
  /**
   * 镜像仓库名、完整镜像标签，或 *。
   */
  image: string;
  scope: UpdateIgnoreScope;
}

/**
 * 后台检查：镜像标签、代码分支有没有比固定版本新的（每 6 小时），
 * 现在的配置和机器上的现状差几项（每 10 分钟算一次计划，不保存）。
 */
export interface UpdatesView {
  pending?: PendingCheck | null;
  /**
   * 服务 → 版本检查结果，只有 image 和 git 构建来源的服务。
   */
  services: Record<string, VersionCheck>;
}

export type Upstream = "docker_hub" | "git_hub" | "cloudflare";

/**
 * 路由上游传输协议。只支持 caddy 网关。
 */
export type UpstreamProtocol = "http" | "https" | "h2c" | "grpc" | "grpcs";

/**
 * 路由上游重试与防重放策略。只支持 caddy 网关。
 */
export interface UpstreamRetrySpec {
  /**
   * 重试总时长（秒）；0 表示关闭重试，默认 8（0～60）。
   */
  duration_secs?: number | null;
  /**
   * 重试间隔（毫秒），默认 250（50～5000）。
   */
  interval_ms?: number | null;
  /**
   * 是否允许重试非幂等方法（POST/PATCH/DELETE）；默认 false（仅重试 GET/HEAD/OPTIONS）。
   */
  non_idempotent?: boolean;
  /**
   * 单次请求最多重试次数（0～10）。
   */
  retries?: number | null;
}

export type UsageKind = "service" | "gateway" | "agent";

export interface UsageRow {
  components?: ComponentUsage[];
  cpu: number | null;
  kind: UsageKind;
  mem: number | null;
  memory_limit: number | null;
  memory_pct: number | null;
  name: string;
  net_rx: number | null;
  net_tx: number | null;
  server: string;
}

export interface VersionCheck {
  at: string;
  /**
   * 这次没查到时的原因，`newer` 沿用上一次的结果。
   */
  error?: string | null;
  images?: Record<string, ImageVersionCheck>;
  /**
   * 查到的最新版本（镜像 digest 或 commit）。
   */
  latest?: string | null;
  /**
   * 仓库里有比固定版本新的。
   */
  newer: boolean;
  /**
   * 有新 digest 的镜像名。
   */
  newer_images?: string[];
  /**
   * 仓库里有比现在写的标签更高的版本（例如 `2.20` → `2.21`）。换标签要改配置，不会自动升级。
   */
  tags?: NewerTag[];
}

/**
 * 目录挂载：宿主机 `/srv/<service>/<name>/` 挂到容器内 `target`。
 */
export interface VolumeSpec {
  /**
   * 同机拥有者的托管卷，格式为 <服务名>:<卷名>。
   */
  from_service?: string | null;
  host_path?: string | null;
  /**
   * 本地卷名。共享卷省略时取拥有者的卷名。
   */
  name?: string;
  owner?: string | null;
  read_only?: boolean;
  target: string;
}

export type WaitCondition = {
  kind: "service";
  service: string;
} | {
  kind: "tcp";
  port: string;
  service: string;
} | {
  host: string;
  kind: "dns";
};
