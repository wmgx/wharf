// 和 crates/api-types 对应的类型，只写页面用到的字段。

import type * as Gen from "./types.gen";
export type {
  AclView,
  BackupSpec,
  CloudAddress,
  CloudInstance,
  CloudInventory,
  CloudOptions,
  ExternalStatus,
  Limits,
  UpdateIgnoreScope,
  UpdateIgnoreSpec,
  UsageRow,
} from "./types.gen";

export type PrivateNetwork = "tailscale" | "overlay" | "lan";

export interface CoreAddress {
  url: string;
  kind: "route" | "configured" | "public" | "tailscale" | "lan" | string;
  plaintext?: boolean;
}

export interface CoreAddresses {
  /** 控制面所在的服务器。 */
  server?: string;
  port: number;
  addresses: CoreAddress[];
  /** 控制面默认的 agent 镜像。 */
  agent_image: string;
}

export interface JoinInfo {
  server: string;
  join_token: string;
  expires_at: string;
  commands: Record<string, string>;
  core_url: string;
}

export interface PrivateAddr {
  ip: string;
  network: PrivateNetwork;
}

export interface AgentReport extends Pick<Gen.AgentReport, "aliyun" | "gcp" | "gcp_project_number" | "gcp_machine_type" | "public_ip" | "egress_info" | "docker_quota"> {
  version: string;
  hostname: string;
  os: string;
  arch: string;
  docker_version?: string;
  compose_version?: string;
  build?: string;
  lan_ips?: string[];
  disk?: { total: number; free: number };
  docker_disk?: { total: number; free: number };
}

export interface ServerView extends Pick<Gen.ServerView, "key_fingerprint" | "key_rotation"> {
  note?: string;
  name: string;
  settings: Record<string, unknown> & {
    host_terminal: boolean;
    host_exec: boolean;
    host_docker?: boolean;
    host_system?: boolean;
    egress?: EgressSpec;
    egress_strict?: boolean;
    via?: string;
    renew_at?: string;
    agent_memory?: string | null;
    registry_mirrors?: Gen.ServerSettings["registry_mirrors"];
  };
  agent?: Gen.AgentUsage;
  joined: boolean;
  online: boolean;
  host_shell: boolean;
  last_seen?: string;
  report?: AgentReport;
  public_ip?: string;
  private_addr?: PrivateAddr;
  rtt_ms?: number;
  agent_outdated?: boolean;
  baseline_drift?: string[];
  disk_days_left?: number;
  clock_offset_ms?: number;
}

export type BuildSource = Gen.BuildSource;

export type Source = Gen.Source;

export type PortSpec = Gen.PortSpec;

export type VolumeSpec = Gen.VolumeSpec;

export type ServiceDraft = Gen.ServiceDraft;

export type ServiceSpec = Gen.ServiceSpec;

export type ActionArg = Gen.ActionArg;
export type ActionBinding = Gen.ActionBinding;
export type ActionSet = Gen.ActionSet;
export type Effect = Gen.Effect;
export type ResponseKind = Gen.ResponseKind;

export interface ActionSummary {
  name: string;
  about: string;
  effect: Effect;
  response: ResponseKind;
  needs_input: boolean;
  has_file_arg: boolean;
}

export interface ActionListItem {
  name: string;
  set: string;
  items?: ActionSummary[];
}

export interface ActionInfo {
  about: string;
  effect: Effect;
  response: ResponseKind;
  args: Record<string, ActionArg>;
  returns?: string[];
}

export interface ActionCatalog {
  name: string;
  set: string;
  about: string;
  actions: Record<string, ActionInfo>;
}

export type MonitorSpec = Gen.MonitorSpec;

export interface MonitorView {
  ok: boolean;
  detail: string;
  at: number;
  fails: number;
}

export interface FoundContainer {
  name: string;
  image: string;
  state: string;
  status: string;
  ports?: string[];
  project?: string;
  /** 挂载的具名数据卷。 */
  volumes?: string[];
}

/** 服务器上没纳管的一个 compose 项目或单个容器。 */
export interface Unmanaged {
  ignored?: boolean;
  server: string;
  project?: string;
  container?: string;
  containers: FoundContainer[];
  name: string;
}

/** 导入时接管的现有容器：提交 upsert_service 时原样带上。 */
export interface AdoptSpec {
  project?: string;
  containers?: string[];
}

export interface ImportRecord {
  server: string;
  project?: string;
  containers?: string[];
  /** 被停掉留着回退用的旧容器。 */
  retired?: string[];
  /** 第一次部署成功的时间；还没部署时为空。 */
  done_at?: string;
}

export interface ImportPreview {
  name: string;
  spec: ServiceSpec;
  adopt?: AdoptSpec;
  warnings?: string[];
}

export interface ContainerInfo {
  service: string;
  name: string;
  state: string;
  status: string;
  health?: string;
  image: string;
}

export interface LiveState {
  state: "running" | "stopped" | "partial" | "missing" | "unknown" | string;
  containers?: ContainerInfo[];
  in_sync?: boolean | null;
  error?: string;
}

export interface ServiceView {
  risks?: string[];
  monitor?: MonitorView;
  log_alerts?: Gen.LogAlertView[];
  port_checks?: Record<string, boolean>;
  heartbeat?: Gen.HeartbeatView;
  uses?: string[];
  used_by?: string[];
  name: string;
  spec: ServiceSpec;
  host_ports: Record<string, number>;
  addresses: Record<string, string>;
  /** 局域网地址：端口名 → 各局域网地址:宿主机端口。 */
  lan_addresses?: Record<string, string[]>;
  /** 备注，不影响部署。 */
  note?: string;
  version: number;
  containers?: ContainerInfo[];
  data?: DataMount[];
  status?: ServiceStatus;
  import?: ImportRecord;
}

export type GatewayTls = "auto" | "internal" | "off";

export interface GatewaySpec {
  kind: "caddy" | "cloudflare_tunnel";
  server: string;
  default?: boolean;
  http_port?: number;
  https_port?: number;
  email?: string;
  image?: string;
  tls?: GatewayTls;
  /** cloudflare_tunnel：在哪个厂商账号下建隧道。 */
  account?: string;
  error_page?: string;
  wildcard?: string[];
  layer4?: Gen.Layer4Forward[];
  trusted_proxies?: Gen.TrustedProxiesSpec;
  read_header_timeout?: number;
  idle_timeout?: number;
  grace_period?: number;
}

export interface GatewayView {
  name: string;
  spec: GatewaySpec;
  routes: string[];
  version: number;
  live?: LiveState;
}

export interface RouteSpec {
  sso?: Gen.SsoSpec;
  oidc_bearer?: Gen.OidcBearerSpec | null;
  rate_limit?: number;
  block_scanners?: boolean;
  core_mesh_only?: boolean;
  cf_origin_only?: boolean;
  internal?: boolean;
  expires_at?: number;
  hostname: string;
  /** 和 upstream、redirect 三选一，指向地址或跳转时为空。 */
  service?: string;
  /** 不归 Wharf 管的上游，例如 127.0.0.1:7700。 */
  upstream?: string;
  /** 只做跳转：整个域名 301 到这个网址。和 service、upstream 三选一。 */
  redirect?: string;
  port?: string;
  gateway?: string;
  /** 另一台机器上的网关：主网关那台离线 5 分钟后 DNS 自动切过去。 */
  backup_gateway?: string;
  auth?: boolean;
  /** 网关到服务的走法：不填为自动，tunnel 总是走反向隧道。 */
  link?: "auto" | "tunnel";
  /** 按路径转发，service 和 upstream 二选一。 */
  paths?: {
    path: string;
    service?: string;
    port?: string;
    upstream?: string;
  }[];
  /** 自定义 Caddy 配置，原样插进网关里这个域名的站点块。 */
  caddy?: string;
  /** 路由级自定义网页脚本注入（网关油猴能力）。 */
  inject?: Gen.RouteInjectSpec | null;
}

export interface RouteView {
  core?: boolean;
  note?: string;
  sso_login?: Gen.SsoLoginState;
  id: string;
  spec: RouteSpec;
  gateway?: string;
  live_gateway?: string | null;
  upstream?: string;
  url: string;
  probe?: ProbeView;
  on_backup?: boolean;
  primary?: boolean;
}

/** 域名探测（控制面每 5 分钟一次）。 */
export interface ProbeView {
  ok: boolean;
  detail: string;
  ms: number;
  at: number;
  fails: number;
  cert_days?: number;
}

export type EdgeKind = "worker" | "pages";

export interface EdgeSource {
  upload?: string;
  git?: { repo: string; ref: string; token_secret?: string };
  path?: string;
  /** 单文件 Worker 的脚本文件名。 */
  script?: string;
  /** Pages 的构建命令。 */
  build?: string;
  output?: string;
}

export interface EdgeAppSpec {
  account: string;
  kind: EdgeKind;
  /** 厂商那边的项目名，和名字相同时不写。 */
  project?: string;
  source?: EdgeSource;
  builder?: string;
  env?: Record<string, string>;
  /** 绑定的自定义域名，不经过网关。 */
  domains?: string[];
  /** 主域名：绑定多个自定义域名时优先展示。 */
  primary_domain?: string | null;
}

export interface EdgeLive {
  exists: boolean;
  url?: string;
  deployed_at?: string;
  deployed_by?: string;
  error?: string;
  checked_at: string;
}

export interface EdgeAppView {
  name: string;
  spec: EdgeAppSpec;
  version: number;
  live?: EdgeLive;
  /** 和 Wharf 记录的不一致时的说明。 */
  drift?: string;
}

export interface EdgeProjectView {
  account: string;
  kind: EdgeKind;
  project: string;
  url?: string;
  modified_at?: string;
  managed_as?: string;
}

export interface EdgeVersionView {
  last_deployed_at?: string | null;
  id: string;
  created_at: string;
  source?: string | null;
  message?: string | null;
  active: boolean;
  url?: string | null;
  branch?: string | null;
  env?: string | null;
  percentage?: number | null;
}

export type IssueLevel = Gen.IssueLevel;
export type IssueSubject = Gen.IssueSubject;
export type Issue = Gen.Issue;

export interface Status {
  safe_mode?: boolean;
  bookmarks: BookmarkView[];
  servers: ServerView[];
  services: ServiceView[];
  edge_apps?: EdgeAppView[];
  /** 厂商账号里还没纳管的 Workers / Pages。 */
  edge_unmanaged?: EdgeProjectView[];
  gateways: GatewayView[];
  routes: RouteView[];
  problems?: string[];
  issues: Issue[];
  /** 最近一次域名检查，控制面刚启动时没有。 */
  health?: DoctorReport;
  /** 后台检查的新版本（6 小时）和未执行的改动（10 分钟）。 */
  updates?: UpdatesView;
}

export type VersionCheck = Gen.VersionCheck;

export type UpdatesView = Gen.UpdatesView;

export type CheckStatus = Gen.CheckStatus;
export type DoctorCheck = Gen.DoctorCheck;
export type RouteDiagnosis = Gen.RouteDiagnosis;
export type DoctorReport = Gen.DoctorReport;

export type AccountView = Gen.AccountView;

export type FirewallRule = {
  proto: string; ports: string; source: string; policy: string; description: string; priority: number;
};

export type CloudPlanAction =
  | { action: "power"; server: string; operation: "start" | "stop" | "reboot" }
  | { action: "firewall"; server: string; group?: string; rule?: string; value?: FirewallRule }
  | {
      action: "rotate_ip";
      account: string;
      zone: string;
      instance: string;
      address?: string;
    }
  | {
      action: "create";
      account: string;
      zone: string;
      name: string;
      machine_type: string;
      subnet: string;
    };

export interface BookmarkSpec {
  title: string;
  url: string;
  group?: string;
  order: number;
}

export interface BookmarkView {
  id: string;
  spec: BookmarkSpec;
  version: number;
}

export type Change =
  | { op: "upsert_action_set"; name: string; spec: ActionSet }
  | { op: "remove_action_set"; name: string }
  | { op: "upsert_egress_proxy"; name: string; spec: EgressProxy }
  | { op: "remove_egress_proxy"; name: string }
  | { op: "upsert_var"; name: string; value: string }
  | { op: "remove_var"; name: string }
  | { op: "upsert_bookmark"; id?: string; spec: BookmarkSpec }
  | { op: "remove_bookmark"; id: string }
  | { op: "update_server"; name: string; settings: Record<string, unknown> }
  | { op: "upsert_service"; name: string; spec: ServiceSpec; adopt?: AdoptSpec; pins?: Record<string, string>; commit?: string }
  | { op: "remove_service"; name: string; purge_data?: boolean }
  | { op: "refresh_images"; name: string; image?: string }
  | { op: "retag_image"; name: string; image: string; tag: string }
  | { op: "upsert_gateway"; name: string; spec: GatewaySpec }
  | { op: "remove_gateway"; name: string }
  | { op: "upsert_route"; spec: RouteSpec; basic_auth?: string; sso_account?: string }
  | { op: "remove_route"; hostname: string }
  | { op: "upsert_edge_app"; name: string; spec: EdgeAppSpec }
  | { op: "import_edge_app"; name: string; spec: EdgeAppSpec }
  | { op: "remove_edge_app"; name: string }
  | { op: "upsert_dns_record"; [k: string]: unknown }
  | { op: "remove_dns_record"; [k: string]: unknown };

export type Impact =
  "restart" | "downtime" | "remove" | "data_loss" | "overwrite" | "public" | "privilege" | "lockout";

export interface PlanItem extends Pick<Gen.PlanItem, "dependents" | "hidden_dependents" | "stopping_service" | "auto_included_reason"> {
  id: number;
  address: string;
  layer: string;
  action: "create" | "update" | "delete" | "adopt";
  before?: unknown;
  after?: unknown;
  impacts?: Impact[];
  reason: string;
  changes?: Gen.FieldChange[];
  host_access?: string[];
}

export interface Plan {
  plan_id: string;
  expires_at: string;
  items: PlanItem[];
  note?: string | null;
  notes?: Gen.PlanNote[];
  warnings?: string[];
  needs_host?: string[];
  needs_confirm?: string[];
  suggest?: string[];
  can_arm?: boolean;
  require_armed?: boolean;
  targets?: string[];
  impact_scope?: Gen.PlanImpactScope | null;
  preflight?: Gen.PreflightFinding[];
  preflight_exempt?: boolean;
  preflight_timed_out?: boolean;
}

export interface PlanDetail extends Plan, Pick<Gen.Plan, "status" | "service_action"> {
  latest_run_id?: string;
  retry_blocked?: string;
}

export type StepStatus = "pending" | "running" | "done" | "failed" | "skipped";

export type GatePassView = Gen.GatePassView;
export type GatePassCreated = Gen.GatePassCreated;
export type AppAccountView = Gen.AppAccountView;
export type OidcView = Gen.OidcView;
export type OidcSecretView = Gen.OidcSecretView;
export type ManagedDnsType = Gen.ManagedDnsType;
export type ManagedDnsSpec = Gen.ManagedDnsSpec;
export type IpBanView = Gen.IpBanView;
export type AllowLeaseView = Gen.AllowLeaseView;
export type IpBanRequest = Gen.IpBanRequest;
export type AllowMeRequest = Gen.AllowMeRequest;
export type IpBanScopeKind = Gen.IpBanScopeKind;
export type AutoBanMode = Gen.AutoBanMode;
export type AutoBanScopePolicy = Gen.AutoBanScopePolicy;
export type AutoBanRuleConfig = Gen.AutoBanRuleConfig;
export type AutoBanConfig = Gen.AutoBanConfig;
export type AutoBanEventView = Gen.AutoBanEventView;
export type AutoBanView = Gen.AutoBanView;
export type AutoBanWhitelistRequest = Gen.AutoBanWhitelistRequest;
export type AlertOffenderIp = Gen.AlertOffenderIp;
export type AlertAutoAction = Gen.AlertAutoAction;
export type AlertMeta = Gen.AlertMeta;
export type FiringView = Gen.FiringView;
export type AccessIpSummary = Gen.AccessIpSummary;
export type PlanSummary = Gen.PlanSummary;
export type ProtectionPlan = Gen.ProtectionPlan;
export type DataCleanupPolicy = Gen.DataCleanupPolicy;
export type DataCleanupView = Gen.DataCleanupView;

export interface DnsRecordView {
  id: string;
  spec: ManagedDnsSpec;
  resolved_content?: string | null;
  resolve_error?: string | null;
  account?: string | null;
  zone?: string | null;
  version: number;
}

export interface DnsDiscoverItem {
  account: string;
  zone: string;
  remote_id: string;
  hostname: string;
  type: ManagedDnsType;
  content: string;
  ttl: number;
  proxied?: boolean;
  priority?: number | null;
  weight?: number | null;
  port?: number | null;
  matched_server?: string | null;
  matched_gateway?: string | null;
  conflict_with?: string | null;
  suggested_mode: "route" | "dns";
}

export interface DnsDiscoverResponse {
  items: DnsDiscoverItem[];
  warnings?: string[];
}

export interface OriginCertRequest {
  hostnames: string[];
  account?: string | null;
  ca_key_secret?: string | null;
  validity_days?: number | null;
  cert_secret?: string | null;
  key_secret?: string | null;
  bind?: boolean;
}

export interface OriginCertResponse {
  gateway: string;
  account: string;
  certificate_id: string;
  hostnames: string[];
  validity_days: number;
  expires_at?: string | null;
  cert_secret: string;
  key_secret: string;
  plan_id?: string | null;
  plan?: Plan | null;
}

export interface RotateLinkResponse {
  gateway: string;
  rotated_token?: boolean;
  rotated_cert?: boolean;
  cert_expires_at?: string | null;
  cert_fingerprint?: string | null;
}

export interface ArmedApplyView {
  run_id: string;
  plan_id: string;
  status: "running" | "pending_confirm" | "confirmed" | "rolling_back" | "rolled_back" | "rollback_failed";
  actor?: string | null;
  confirm_within_secs: number;
  armed_at_ms: number;
  confirm_started_at_ms?: number | null;
  deadline_at_ms?: number | null;
  remaining_secs?: number | null;
  confirmed_at_ms?: number | null;
  rollback_trigger?: string | null;
  rollback_run_id?: string | null;
  rollback_error?: string | null;
  watch_servers?: string[];
  disconnected_servers?: string[];
  hooks_count?: number;
}

export type ServiceAction =
  | { action: "restart"; tag: string }
  | { action: "stop"; tag: string }
  | { action: "update"; tag: string }
  | { action: "resume_protected"; service: string }
  | { action: "rename"; source: string; target: string }
  | { action: "clone"; source: string; target: string; server?: string };

export interface HandoffView {
  id: string;
  target?: string | null;
  summary: string;
  done: string;
  remaining: string;
  caveats: string;
  status: "open" | "done";
  actor?: string | null;
  created_at: string;
  updated_at: string;
  closed_at?: string | null;
}

export interface DecisionView {
  id: string;
  target?: string | null;
  title: string;
  reason: string;
  alternatives: string;
  status: "active" | "archived";
  actor?: string | null;
  created_at: string;
  updated_at: string;
  archived_at?: string | null;
}

export interface IncidentView {
  id: string;
  target?: string | null;
  title: string;
  symptom: string;
  root_cause: string;
  fix: string;
  run_id?: string | null;
  status: "open" | "resolved" | "archived";
  actor?: string | null;
  created_at: string;
  updated_at: string;
  archived_at?: string | null;
}

export interface ErrorHintView {
  id: string;
  code: string;
  keyword: string;
  target?: string | null;
  hint: string;
  suggest?: string | null;
  actor?: string | null;
  created_at: string;
  updated_at: string;
}

export interface BriefView {
  observed_at: string;
  core: { version: string; safe_mode: boolean; frozen: boolean; scoped: boolean };
  counts: { servers_total: number; servers_online: number; services_total: number; services_running: number; services_stopped: number; services_attention: number };
  global_note?: string | null;
  has_sealed_global_note?: boolean;
  handoffs?: HandoffView[];
  decisions?: DecisionView[];
  incidents?: IncidentView[];
}

export interface VarView {
  name: string;
  value: string;
}

export interface PublicServiceBindingView {
  id: string;
  provider: string;
  service: string;
  kind: string;
  resource?: string | null;
  credential_mode: string;
  secrets?: string[];
  env_keys?: string[];
  env_vars?: Record<string, string>;
  created_at: string;
  updated_at: string;
}

export interface PublicServiceView {
  name: string;
  kind: string;
  source: Record<string, unknown>;
  config: Record<string, unknown>;
  note: string;
  binding_count?: number;
  bindings: PublicServiceBindingView[];
  dry_run?: boolean;
  created_at: string;
  updated_at: string;
}

export type PublicServiceSummaryView = Omit<PublicServiceView, "bindings"> & {
  binding_count?: number;
  bindings?: PublicServiceBindingView[];
};

export interface PublicServiceUsageItem {
  provider: string;
  service: string;
  kind: string;
  resource?: string | null;
  collected_at: string;
  cached?: boolean;
  bytes?: number | null;
  objects?: number | null;
  connections?: number | null;
  requests?: number | null;
  spend_usd?: number | null;
  budget_usd?: number | null;
  note?: string | null;
  error?: string | null;
}

export interface PublicServiceUsageReport {
  items: PublicServiceUsageItem[];
  collected_at: string;
  cache_updated?: boolean;
}

export interface DeployHookView {
  service: string;
  configured: boolean;
  enabled: boolean;
  url_preview?: string | null;
  url?: string | null;
  secret?: string | null;
  branch?: string | null;
  created_at?: string | null;
  last_triggered_at?: string | null;
  last_commit?: string | null;
  last_run_id?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  hint?: string | null;
}

export interface RepairView {
  service: string;
  phase?: string | null;
  expires_ms?: number | null;
  execution?: { stdout?: string; stderr?: string; exit_code: number } | null;
}

export interface ServiceComposeExport {
  service: string;
  compose: string;
}

export type ServiceRenderView = Gen.ServiceRenderView;
export type HeartbeatReportView = Gen.HeartbeatReportView;
export type AlertHistoryView = Gen.AlertHistoryView;
export type TaskArtifact = Gen.TaskArtifact;
export type ShellLog = Gen.ShellLog;
export type ReportView = Gen.ReportView;
export type NotifyChannelView = Gen.NotifyChannelView;
export type NotifyTargetView = Gen.NotifyTargetView;
export type ImagesView = Gen.ImagesView;
export type ImageRow = Gen.ImageRow;
export type CoreMoveStatus = Gen.CoreMoveStatus;
export type CoreMovePlan = Gen.CoreMovePlan;
export type CoreSnapshotsView = Gen.CoreSnapshotsView;
export type DbSnapshotInfo = Gen.DbSnapshotInfo;

export interface ConfigItemView {
  key: string;
  value: unknown;
  default_value: unknown;
  value_type: string;
  customized: boolean;
  readonly: boolean;
  description: string;
}

export interface UpgradeServerCheck {
  server: string;
  online: boolean;
  joined: boolean;
  is_core: boolean;
  agent_build?: string | null;
  needs_upgrade: boolean;
  disk_free_bytes?: number | null;
  docker_disk_free_bytes?: number | null;
  status: string;
  warnings?: string[];
  blockers?: string[];
}

export interface UpgradePreflightView {
  ready: boolean;
  current_version: string;
  current_build: string;
  latest_build?: string | null;
  core_server?: string | null;
  core_verified: boolean;
  safe_mode: boolean;
  core_move_frozen: boolean;
  blockers?: string[];
  warnings?: string[];
  servers: UpgradeServerCheck[];
  latest_upgrade_snapshot?: string | null;
}

export interface CoreRollbackPreview {
  current_version: string;
  current_build: string;
  core_server?: string | null;
  can_rollback: boolean;
  target_image?: string | null;
  target_build?: string | null;
  snapshot_id?: string | null;
  restore_db?: boolean;
  blockers?: string[];
  warnings?: string[];
}

export interface CoreRollbackRequest {
  to_tag?: string;
  snapshot_id?: string;
  restore_db?: boolean;
  skip_snapshot?: boolean;
  dry_run?: boolean;
}

export interface CoreRollbackResult {
  image: string;
  started: boolean;
  snapshot_restored?: string | null;
  pre_rollback_snapshot?: string | null;
}

export interface EventWebhookView {
  name: string;
  url: string;
  target_host: string;
  signed: boolean;
  kinds: string[];
  enabled: boolean;
  last_cursor: number;
  last_sent_at?: string | null;
  last_error?: string | null;
  pending_deliveries: number;
  created_at: string;
  updated_at: string;
}

export interface PruneImagePreview {
  id?: string;
  tags?: string[];
  size: number;
}

export interface PrunePreview {
  server: string;
  scope: "images" | "build-cache" | "all";
  keep_days?: number | null;
  images: PruneImagePreview[];
  image_bytes: number;
  build_cache_count: number;
  build_cache_bytes: number;
  restore_count: number;
  restore_bytes: number;
  total_bytes: number;
  warnings?: string[];
}

export interface TaskArtifactsView {
  task: string;
  run_id?: number | null;
  started_at?: string | null;
  status?: TaskStatus | null;
  total_bytes: number;
  artifacts: TaskArtifact[];
  hint?: string | null;
}

export type CertHealth = "ok" | "expiring" | "expired" | "error" | "unknown";

export type CertSource = "acme" | "custom" | "internal" | "cloudflare_edge" | "link" | "link_ca";

export interface CertBoardItem {
  id: string;
  name: string;
  source: CertSource;
  gateway?: string | null;
  server?: string | null;
  covered_hosts?: string[];
  challenge?: string | null;
  ca?: string | null;
  issuer?: string | null;
  expires_at?: string | null;
  days_left?: number | null;
  status: CertHealth;
  detail?: string | null;
  secret_name?: string | null;
}

export interface CertBoardSummary {
  total: number;
  ok: number;
  expiring: number;
  expired: number;
  error: number;
  unknown: number;
}

export interface CertBoardView {
  checked_at: string;
  summary: CertBoardSummary;
  items: CertBoardItem[];
}

export interface UndoStatusView {
  available: boolean;
  run_id?: string | null;
  plan_id?: string | null;
  actor?: string | null;
  at_ms?: number | null;
  reversible: boolean;
  already_undone: boolean;
  can_undo: boolean;
  resources?: string[];
  undo_of?: string;
  undone_by?: string;
  summary?: string[];
  non_reversible_reasons?: string[];
  stale_resources?: string[];
}

export interface FileEntry {
  name: string;
  dir: boolean;
  link?: boolean;
  size: number;
  modified: number;
}

export interface FilesListView {
  path: string;
  entries: FileEntry[];
}

export interface FileTailResult {
  path: string;
  size: number;
  lines: number;
  content: string;
  truncated?: boolean;
}



export interface RecipeView {
  name: string;
  description?: string | null;
  spec: ServiceSpec;
  [k: string]: unknown;
}

export interface RegistryView {
  host: string;
  username?: string | null;
  has_password?: boolean;
  updated_at?: string;
}

export interface IpLeaseView {
  id: string;
  ip: string;
  target: string;
  expires_at?: number | null;
  created_at?: string;
  note?: string | null;
}

/** 证书看板改用 CertBoardView / CertBoardItem */

export interface ConfigEntry {
  key: string;
  value: unknown;
  default?: unknown;
  description?: string;
}

export interface DbSnapshotView {
  id: string;
  created_at: string;
  size_bytes: number;
  note?: string | null;
}

export interface CoreMoveStatusView {
  active: boolean;
  stage?: string;
  target?: string | null;
  frozen?: boolean;
  error?: string | null;
  [k: string]: unknown;
}

export interface CoreMovePlanView {
  target: string;
  checks: { name: string; ok: boolean; detail: string }[];
  ready: boolean;
  [k: string]: unknown;
}

export type ApiErrorBody = {
  code: string;
  message: string;
  hint?: string;
  suggest?: string[];
  details?: Record<string, unknown> | null;
}

export interface RunStep {
  title: string;
  status: StepStatus;
  /** 没有日志时后端省略这个字段。 */
  log?: string[];
  error?: ApiErrorBody;
}

export interface Run {
  run_id: string;
  plan_id?: string;
  status: "running" | "succeeded" | "failed" | "cancelled";
  started_at?: string;
  finished_at?: string;
  steps: RunStep[];
}

export interface ImageInfo {
  image: string;
  id: string;
  digest?: string;
}

export interface DeploymentView {
  started?: boolean;
  id: number;
  server: string;
  run_id: string;
  compose: string;
  images: ImageInfo[];
  spec?: ServiceSpec;
  hash: string;
  created_at: string;
  commit?: string;
}

export interface RollbackTarget {
  pins?: Record<string, string>;
  commit?: string;
  warnings?: string[];
  deployment_id: number;
  deployed_at: string;
  spec: ServiceSpec;
}

export interface BackupSummary {
  snapshot_id: string;
  files: number;
  bytes: number;
  added_bytes: number;
  escaped_mounts?: Gen.EscapedMount[];
}

export interface BackupRecord {
  id: number;
  server: string;
  target: string;
  run_id: string;
  ok: boolean;
  summary?: BackupSummary;
  error?: string;
  created_at: string;
}

export interface Snapshot {
  tags?: string[];
  keep?: boolean;
  note?: string | null;
  id: string;
  short_id: string;
  time: string;
  hostname: string;
  paths?: string[];
}

export interface BackupsView {
  exclude?: string[];
  retention?: Gen.BackupRetention | null;
  service: string;
  target?: string;
  snapshot_target?: string;
  records: BackupRecord[];
  snapshots: Snapshot[];
  snapshots_error?: string;
}

export type NetworkMode = "tailscale" | "lan" | "public";

export interface NetworkView extends Pick<Gen.NetworkView, "tailnet_reach" | "tailnet_relays"> {
  servers: {
    name: string;
    mode: NetworkMode;
    configured?: boolean;
    private_ip?: string;
    tailnet_ip?: Gen.NetworkServer["tailnet_ip"];
    public_ip?: string;
    online: boolean;
  }[];
  reach: {
    from: string;
    to: string;
    ok: boolean;
    checked_at: string;
    stale?: boolean;
  }[];
  links?: {
    from: string;
    to: string;
    ms?: number;
    loss: number;
    at: string;
    path?: "private" | "public";
    via?: string;
  }[];
  relays?: { from: string; to: string; via: string; direct_loss: number; via_loss: number }[];
}

export type SecretView = Gen.SecretView;

export type Perm = Gen.Perm;
export type TokenView = Gen.TokenView;
export type CreatedToken = Gen.CreatedToken;
export type TokenSettings = Gen.TokenSettings;

export interface CoreBackupView {
  repo_empty?: boolean;
  retention?: Gen.BackupRetention | null;
  to?: string;
  user_key_current: boolean;
  records: BackupRecord[];
  restore_command?: string;
}

export interface PackageUpdate {
  name: string;
  from: string;
  to: string;
  security: boolean;
}

export interface DockerUsage {
  kind: string;
  total: string;
  active: string;
  size: string;
  reclaimable: string;
}

/** 服务器详情页的宿主机信息，现查。 */
export interface HostInfo {
  os?: string;
  kernel: string;
  uptime_secs: number;
  mem_total: number;
  mem_available: number;
  load: [number, number, number];
  cpus: number;
  /** 不是 apt 系统时没有。 */
  updates?: PackageUpdate[];
  reboot_required: boolean;
  docker: DockerUsage[];
  container_logs?: number;
  journal?: number;
  var_log?: number;
  ssh_logins?: SshLogin[];
}

export interface SshLogin {
  at: string;
  user: string;
  from: string;
  method: string;
}

export interface FileEntry {
  name: string;
  dir: boolean;
  link?: boolean;
  size: number;
  /** 毫秒。 */
  modified: number;
}

/** 数据归属：只有 managed 会被迁移、备份。 */
export type DataKind = Gen.DataKind;

export interface DataMount {
  kind: DataKind;
  from_service?: string | null;
  read_only?: boolean;
  resolved?: string;
  /** 宿主机路径或卷名；匿名卷为空。 */
  source: string;
  target: string;
  container?: string;
}

/** 一个服务的备份状态。stale：开了备份但 48 小时没成功过。 */
export type DataStatus = "ok" | "stale" | "off" | "uncovered" | "none";

export interface ServiceData {
  repo_empty?: boolean;
  name: string;
  /** 数据所在的服务器。 */
  server: string;
  /** 没开备份时为空。 */
  target?: string;
  last_ok?: string;
  /** 只在这个时间比最近成功晚时才有。 */
  last_failed?: string;
  mounts: DataMount[];
  status: DataStatus;
}

export interface DataView {
  services: ServiceData[];
}

/** 分层状态：期望、已应用、实际、健康、执行，summary 是按优先级挑出的一句话。 */
export interface ServiceStatus {
  recovery?: Gen.ServiceStatus["recovery"];
  want_running: boolean;
  desired_hash?: string;
  applied?: { hash: string; at: string };
  actual: Gen.Actual;
  missing_components?: Gen.ServiceStatus["missing_components"];
  actual_hash?: string;
  health: "healthy" | "unhealthy" | "starting" | "none";
  last_op?: {
    action: string;
    run_id: string;
    status: "running" | "succeeded" | "failed";
    at: string;
    error?: string;
  };
  tone: "ok" | "warn" | "bad" | "idle";
  summary: string;
  error?: string;
  observed_at?: string;
}

export type ScriptRuntime = "python" | "node" | "shell";

export interface TaskRuntime {
  name: string;
  version: number;
  built_in: boolean;
  spec: { lang: ScriptRuntime; base: string; deps: string; apt: string[] };
  users: string[];
  builds: Record<string, { status: "ok" | "building" | "stale" | "error"; size?: number; at: number }>;
}

export type TaskKind =
  | {
      kind: "action";
      service: string;
      action: string;
      args?: Record<string, string | number | (string | number)[]>;
      notify_fields?: string[];
    }
  | { kind: "exec"; service: string; container?: string; command: string }
  | {
      kind: "container";
      image: string;
      command?: string;
      env?: Record<string, string>;
      mounts?: string[];
    }
  | { kind: "script"; runtime: ScriptRuntime; runtime_env?: string; code: string; deps?: string; image?: string; env?: Record<string, string>; hook?: string; backup?: Gen.BackupSpec | null }
  | { kind: "host"; command: string }
  | { kind: "ping"; token?: string; grace_mins: number };

export type TaskSpec = TaskKind & {
  server: string;
  schedule: string;
  timeout_secs: number;
  enabled: boolean;
  notify: boolean;
  notify_after?: number | null;
  skip_if_stopped?: boolean;
  catch_up_mins?: number;
  limits?: Gen.TaskSpec["limits"];
  inherit_server_limits?: Gen.TaskSpec["inherit_server_limits"];
  use_egress?: boolean;
  notify_on_change?: boolean;
  warn_if_empty?: boolean;
  expect_output?: string | null;
  expect_regex?: boolean;
  artifacts_max_mb?: number | null;
  artifacts_keep?: number | null;
};

export interface TaskMovePlan {
  task: string;
  to: string;
  migrate_data: boolean;
  bwlimit?: string | null;
  spec?: TaskSpec | null;
  note?: string | null;
}

export interface TaskRestorePlan {
  task: string;
  snapshot: string;
  from?: string | null;
  pre_snapshot: boolean;
  note?: string | null;
}

export type TaskStatus =
  "running" | "succeeded" | "failed" | "timed_out" | "skipped" | "cancelled";

export interface TaskRunView {
  service?: string;
  mem_peak?: number;
  id: number;
  task: string;
  status: TaskStatus;
  trigger: string;
  started_at: string;
  ended_at?: string;
  exit_code?: number;
  output: string;
  artifacts?: TaskArtifact[];
}

export interface TaskView {
  action_effect?: Effect;
  action_issue?: string;
  target_server?: string;
  migrating?: boolean;
  data_bytes?: number;
  name: string;
  spec: TaskSpec;
  last?: TaskRunView;
  next_at?: string;
  /** 外部报到任务的报到地址。 */
  ping_url?: string;
  hook_url?: string;
  updated_at: string;
}

/** 出口规则：全部走，或预置分组加自定义域名。 */
export type EgressProxy = { address: string; auth_secret?: string; rules: EgressSpec };
export type EgressView = { via?: string; serve_port?: number; presets: EgressPreset[]; proxies?: Record<string, EgressProxy> };
export type EgressSpec = {
  all?: boolean;
  groups?: Record<string, string[]>;
  presets?: string[];
  domains?: string[];
};
export type EgressPreset = { name: string; label: string; domains: string[] };

export type AlertLevel = Gen.AlertLevel;
export type AlertAckView = Gen.AlertAckView;
export type AlertTarget = Gen.AlertTarget;
export type BuiltinSuppressionView = Gen.BuiltinSuppressionView;
export type AlertSuppressionView = Gen.AlertSuppressionView;
export type ServiceAlertOverrideView = Gen.ServiceAlertOverrideView;
export type CustomAlertRuleView = Gen.CustomAlertRuleView;

export interface AlertRuleView {
  id: string;
  name: string;
  metric: string;
  condition: string;
  op: string;
  threshold: number;
  for_n: number;
  threshold_editable: boolean;
  enabled: boolean;
  level: AlertLevel;
  muted_until?: number | null;
  targets?: string[];
  customized: boolean;
}

export interface NoticeView {
  id: string;
  name: string;
  enabled: boolean;
  level: AlertLevel;
  muted_until?: number | null;
  targets?: string[];
  customized?: boolean;
}

export interface AlertsView {
  include_logs?: boolean;
  rules: AlertRuleView[];
  notices: NoticeView[];
  firing: FiringView[];
  history: AlertHistoryView[];
  builtin_suppressions?: BuiltinSuppressionView[];
  suppressions?: AlertSuppressionView[];
  service_overrides?: ServiceAlertOverrideView[];
  custom_rules?: CustomAlertRuleView[];
}

export interface AlertPatch {
  enabled?: boolean;
  threshold?: number;
  for_n?: number;
  level?: AlertLevel;
  mute_minutes?: number;
  targets?: string[];
  reset?: boolean;
}

export interface AuditEntry {
  id: number;
  at: number;
  kind: string;
  actor: string;
  method: string;
  path: string;
  status?: number;
  duration_ms?: number;
  detail?: string;
  source?: string;
}

export type TimelineItem = Gen.TimelineItem;

export type Timeline = Gen.Timeline;
export type GateKeyView = Gen.GateKeyView;
export type GateKeyRequest = Gen.GateKeyRequest;

export interface UptimeTargetRow {
  kind: string;
  target: string;
  uptime_pct: number;
  incidents: number;
  downtime_secs: number;
  longest_secs: number;
  ongoing: boolean;
}

export interface UptimeView {
  range: string;
  window_start: number;
  window_end: number;
  tracking_since?: number | null;
  rows: UptimeTargetRow[];
}

export interface LimitSuggestion {
  container?: string | null;
  name: string;
  server: string;
  current_memory_mb?: number | null;
  current_cpu_milli?: number | null;
  memory_mb?: number | null;
  cpu_milli?: number | null;
  oom_points: number;
  memory_class: string;
  skip?: string | null;
  memory_reason?: string | null;
  cpu_reason?: string | null;
}

export interface ServiceDebugResponse {
  service: string;
  server: string;
  container: string;
  image: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  duration_ms: number;
}

export interface FileGrepMatch {
  path: string;
  line: number;
  text: string;
}

export interface FileGrepResult {
  matches: FileGrepMatch[];
  scanned_files: number;
  skipped_binary?: number;
  skipped_large?: number;
  skipped_links?: number;
  truncated?: boolean;
}

export interface BackupDiffSummary {
  added: number;
  removed: number;
  modified: number;
  unchanged: number;
  added_bytes: number;
  removed_bytes: number;
  removed_excluded_bytes: number;
  modified_before_bytes: number;
  modified_after_bytes: number;
}

export interface BackupDiffEntry {
  path: string;
  status: string;
  kind: string;
  before_size?: number | null;
  after_size?: number | null;
  excluded: boolean;
}

export interface BackupDiffView {
  service: string;
  mode: string;
  base: string;
  target: string;
  summary: BackupDiffSummary;
  entries: BackupDiffEntry[];
  truncated: boolean;
  note?: string | null;
}

export interface RouteTrafficRow {
  host: string;
  target: string;
  target_kind: string;
  servers?: string[];
  reqs: number;
  c2xx: number;
  c4xx: number;
  c5xx: number;
  c429: number;
  c401_403: number;
  bytes_in: number;
  bytes_out: number;
  bytes_total: number;
  err_pct: number;
  p50_ms?: number | null;
  p95_ms?: number | null;
  qps?: number | null;
}

export interface RouteTopView {
  range: string;
  by: string;
  rows: RouteTrafficRow[];
}

export interface ServerPortRow {
  proto: string;
  port: number;
  addr: string;
  family?: string | null;
  scope: "public" | "private" | "loopback" | string;
  wildcard: boolean;
  listening: boolean;
  owner_kind: string;
  owner_name: string;
  expected_owner?: string | null;
  status: "ok" | "not_listening" | "conflict" | "unexpected_public" | "unmanaged" | string;
  process?: string | null;
  unit?: string | null;
  container?: string | null;
  project?: string | null;
}

export interface ServerPortsView {
  server: string;
  collected_at_ms: number;
  summary: {
    total: number;
    listening: number;
    ok: number;
    not_listening: number;
    conflict: number;
    unexpected_public: number;
    unmanaged: number;
  };
  ports: ServerPortRow[];
}

export interface PlacementRecommendation {
  server: string;
  region?: string | null;
  online: boolean;
  eligible: boolean;
  score: number;
  mem_headroom_bytes: number;
  disk_headroom_bytes: number;
  projected_mem_pct?: number | null;
  projected_disk_pct?: number | null;
  reason: string;
}

export interface EgressLogEntry {
  at_ms: number;
  target: string;
  mode: string;
  path: string;
  ok: boolean;
  status?: number | null;
  error?: string | null;
  duration_ms: number;
  bytes_tx: number;
  bytes_rx: number;
}

export interface EgressLogResult {
  server: string;
  capacity: number;
  total_recorded: number;
  entries: EgressLogEntry[];
}

export interface SecretLeakReport {
  scanned: string[];
  failed: { repo: string; reference: string; message: string }[];
  hits: { repo: string; file: string; commit: string; secret: string }[];
}

export interface CoreStatusView {
  version: string;
  pid: number;
  started_at: string;
  uptime_secs: number;
  safe_mode: boolean;
  core_move_frozen: boolean;
  process?: { rss_bytes?: number; cpu_pct?: number };
  storage?: { db_bytes?: number; wal_bytes?: number; uploads_bytes?: number };
  connections?: { online_agents?: number; total_agents?: number; in_flight_writes?: number };
  loops?: {
    name: string;
    last_run_at?: string | null;
    last_ok_at?: string | null;
    last_error?: string | null;
    run_count: number;
    error_count: number;
  }[];
}

export interface NetProbeReport {
  server: string;
  kind: string;
  target: string;
  ok: boolean;
  reachable: boolean;
  hint?: string | null;
  elapsed_ms: number;
  error?: { kind?: string; detail?: string } | null;
}

export interface AlertDigestPreview {
  count: number;
  title?: string | null;
  body?: string | null;
  last_sent_date?: string | null;
}
