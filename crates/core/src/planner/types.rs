use super::*;

/// 计划的有效期。
pub const PLAN_TTL_MINUTES: i64 = 60;
pub(super) const STATUS_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteRef {
  pub scope: String,
  pub remote_id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub record_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsSpec {
  pub record_type: String,
  pub content: String,
  pub proxied: bool,
  #[serde(default = "default_dns_ttl")]
  pub ttl: u32,
  /// 指向这个 cloudflare_tunnel 网关的隧道。隧道可能在同一次执行里才创建，
  /// 所以执行时按网关重新取隧道 id。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tunnel: Option<String>,
}

pub fn tunnel_target(id: &str) -> String {
  format!("{id}.cfargotunnel.com")
}

pub(super) fn default_dns_ttl() -> u32 {
  1
}

impl DnsSpec {
  pub fn to_provider(&self) -> DnsRecordSpec {
    DnsRecordSpec {
      record_type: match self.record_type.as_str() {
        "AAAA" => DnsRecordType::AAAA,
        "CNAME" => DnsRecordType::CNAME,
        _ => DnsRecordType::A,
      },
      content: self.content.clone(),
      ttl: self.ttl,
      proxied: self.proxied,
      priority: None,
      weight: None,
      port: None,
    }
  }
}

/// 可执行的步骤。按 [Step::order] 排序执行。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
  Cloud {
    operation: Box<crate::cloud::Operation>,
  },
  Protected {
    operation: Box<crate::protection::ProtectedOperation>,
  },
  DnsDelete {
    hostname: String,
    account: String,
    remote: RemoteRef,
    /// 有值时只删带这个 route_id 标记的记录。
    owner: Option<String>,
  },
  EnsureDirs {
    server: String,
    dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    after_sync: bool,
  },
  /// 迁移数据：先在服务运行时同步一遍，停掉旧服务器上的容器，再增量同步。
  VolumeSync {
    service: String,
    from: String,
    to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    shared_data: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bwlimit_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    explicit_bwlimit: bool,
  },
  AdoptData {
    server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    job: wharf_api_types::adopt_data::AdoptDataJob,
  },
  ServiceUp {
    service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    /// 计划时渲染出的 compose 指纹，执行前重算比对；没有这个字段的旧计划不校验。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_files_from: Option<String>,
    #[serde(
      default,
      skip_serializing_if = "crate::pins::ImageSelection::is_empty"
    )]
    images: crate::pins::ImageSelection,
  },
  ServiceLimitsUpdate {
    server: String,
    instance_id: String,
    job: wharf_api_types::agent::ProjectLimitsJob,
  },
  GatewaySync {
    gateway: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    after_dns: bool,
    /// 计划时渲染出的 compose 和配置的指纹，执行前重算比对。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expect: Option<String>,
    /// 本次网关变更后不再需要 DNS-01 验证的域名，应用成功后清理对应 `_acme-challenge.*` TXT。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    stale_acme_domains: Vec<String>,
  },
  DnsUpsert {
    hostname: String,
    account: String,
    spec: DnsSpec,
    existing: Option<RemoteRef>,
    /// 接管时要删掉的多余记录。
    extra: Vec<RemoteRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_gateway: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    verify_target: bool,
  },
  DnsRecordUpsert {
    id: String,
    hostname: String,
    account: String,
    spec: crate::dns_records::ResolvedDns,
    existing: Option<RemoteRef>,
    extra: Vec<RemoteRef>,
  },
  DnsRecordDelete {
    id: String,
    hostname: String,
    account: String,
    remote: RemoteRef,
    owner: String,
  },
  GatewayDown {
    server: String,
    gateway: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    keep_tunnel: bool,
    /// 删网关后一并清理的 `_acme-challenge.*` TXT 域名清单。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acme_domains: Vec<String>,
  },
  TunnelDelete {
    gateway: String,
    account: String,
    scope: String,
    tunnel_id: String,
  },
  /// 部署反向隧道的 frps 或 frpc（design 2.7.2）。
  LinkUp {
    server: String,
    project: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    hot_reload: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admin_port: Option<u16>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    after_dns: bool,
  },
  LinkDown {
    server: String,
    project: String,
  },
  /// 起 Wharf 管理的 Tailscale 容器并加入网络（design 2.10）。删除用 LinkDown。
  TailscaleUp {
    server: String,
    /// 重建已有 Tailscale 容器时复用卷内登录态，不重新调 OAuth 申请一次性 key。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reuse_state: bool,
  },
  /// 按服务器设置 `pull_proxy` 改 dockerd 的代理，有变化时重启 dockerd。
  DockerProxy {
    server: String,
  },
  /// 按服务器设置 `baseline` 纠正系统设置（机器基线）。
  Baseline {
    server: String,
  },
  /// 按服务器设置 `egress` 开关这台的出口代理。
  Egress {
    server: String,
  },
  /// 备份和恢复不来自计划，是单独发起的执行。
  Backup {
    service: String,
    #[serde(flatten)]
    options: wharf_api_types::backup::BackupRunRequest,
  },
  BackupMove {
    service: String,
    #[serde(default)]
    is_core: bool,
    from: String,
    to: String,
    #[serde(default)]
    replace_target: bool,
  },
  Restore {
    service: String,
    snapshot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
  },
  /// 构建来源：按固定的 commit 重新构建并部署（没固定过的拉最新代码）。单独发起，不来自计划。
  Rebuild {
    service: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    no_cache: bool,
  },
  ServiceDown {
    server: String,
    service: String,
    /// 连同数据目录和命名卷一起删。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    purge_data: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    has_relative_mounts: bool,
  },
  CleanupData {
    service: String,
    server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
  },
  CleanupArchive {
    server: String,
    entry: wharf_api_types::agent::AgentCleanupEntry,
  },
  /// 发布边缘应用的代码。
  EdgeDeploy {
    app: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    upload_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<wharf_api_types::spec::EdgeSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
  },
  /// 同步边缘应用的环境变量与密钥。
  EdgeSyncEnv {
    app: String,
  },
  /// 同步 Worker 的定时触发器（Cloudflare Cron Triggers）。
  EdgeSyncCrons {
    app: String,
  },
  /// 把自定义域名绑定到边缘应用。`takeover`：覆盖已有的 DNS 记录（Workers）。
  EdgeAttach {
    hostname: String,
    app: String,
    takeover: bool,
  },
  /// 按记录解绑自定义域名。
  EdgeDetach {
    domain: db::EdgeDomainRow,
  },
  /// 绑定 Worker 子路径路由（Route Pattern）。
  EdgeAttachRoute {
    pattern: String,
    app: String,
  },
  /// 解绑 Worker 子路径路由。
  EdgeDetachRoute {
    route: db::EdgeRouteRow,
  },
  /// 升级服务器上的 agent。单独发起，不来自计划。
  AgentUpgrade {
    server: String,
  },
  /// 逐台升级 agent：一台失败不影响其余的，最后汇总报错。单独发起，不来自计划。
  AgentUpgrades {
    servers: Vec<String>,
  },
  /// 停止服务的容器（配置没变，不重建）。
  ServiceStop {
    service: String,
  },
  CloneData {
    job: Box<service_clone::CloneJob>,
  },
  RenameService {
    job: Box<service_rename::RenameJob>,
  },
  CrashStop {
    service: String,
    evidence: crate::crash_guard::Evidence,
  },
  ResumeProtected {
    service: String,
    instance: String,
  },
  /// 按计划启动配置已一致的容器。
  ServiceStart {
    service: String,
    instance_id: String,
    expect: String,
  },
  /// 重启服务的容器。单独发起，不来自计划。
  ServiceRestart {
    service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    container: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scheduled:
      Option<crate::tasks::restart_schedule::RestartIdentity>,
  },
  /// 自动自愈原地拉起容器（`compose up -d --pull never`，不改配置、不拉镜像）。单独发起，不来自计划。
  ProjectRecover {
    server: String,
    project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    service: Option<String>,
  },
  /// 控制面自身备份。`user_key`：开启时输入的登录密码，加成仓库的恢复口令。
  CoreBackup {
    #[serde(flatten)]
    options: wharf_api_types::backup::BackupRunRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_key: Option<wharf_api_types::agent::OneTimeSecret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_secret: Option<wharf_api_types::agent::OneTimeSecret>,
  },
  /// 清理服务器上没在用的镜像。单独发起，不来自计划。
  Prune {
    server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<wharf_api_types::host_ops::PruneScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    keep_days: Option<u32>,
  },
  /// 边缘应用回滚到厂商那边的旧版本。单独发起，不来自计划。
  EdgeRollback {
    app: String,
    version: String,
  },
  /// Worker 按比例灰度分流。单独发起，不来自计划。
  EdgeSplit {
    app: String,
    versions: Vec<EdgeSplitEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
  },
  /// 回收公共服务为消费应用分配的账号/子 key、受控密钥及可选持久化数据实体（如 S3 桶）。
  PubSvcRevoke {
    provider: String,
    service: String,
    binding_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    purge_data: bool,
  },
  /// 脚本任务换执行机迁移 `/data` 并切换服务器。
  TaskMove {
    task: String,
    from: String,
    to: String,
    migrate_data: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bwlimit_kbps: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    explicit_bwlimit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spec: Option<wharf_api_types::view::TaskSpec>,
    expected_version: u64,
    #[serde(default)]
    expected_created_at: i64,
  },
  /// 脚本任务 `/data` 定时或手动备份。
  TaskBackup {
    task: String,
    #[serde(default)]
    options: wharf_api_types::backup::BackupRunRequest,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scheduled: bool,
  },
  /// 脚本任务 `/data` 从快照安全恢复（走 plan/apply）。
  TaskRestore {
    task: String,
    server: String,
    target: String,
    snapshot: String,
    #[serde(default)]
    pre_snapshot: bool,
    expected_version: u64,
    #[serde(default)]
    expected_created_at: i64,
  },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeSplitEntry {
  pub version_id: String,
  pub percentage: u8,
}

impl Step {
  /// 删除 DNS → 建目录 → 迁移数据 → 起服务 → 网关 → 写 DNS → 下线网关 → 下线服务。
  ///
  /// 迁移时旧服务器上的容器在"下线服务"这一步才删除，网关切到新地址之前旧容器一直在。
  pub(crate) fn order(&self) -> u8 {
    match self {
      Self::DnsDelete { .. }
      | Self::DnsRecordDelete { .. }
      | Self::EdgeDetach { .. }
      | Self::EdgeDetachRoute { .. } => 0,
      // 先换好拉镜像的路，后面起服务时就用上。
      Self::DockerProxy { .. }
      | Self::Protected { .. }
      | Self::Cloud { .. } => 1,
      Self::Baseline { .. } => 1,
      Self::Egress { .. } => 1,
      Self::EnsureDirs { after_sync, .. } => {
        if *after_sync {
          2
        } else {
          1
        }
      }
      Self::CloneData { .. } | Self::RenameService { .. } => 1,
      Self::VolumeSync { .. }
      | Self::AdoptData { .. }
      | Self::TaskMove { .. } => 2,
      Self::ServiceUp { .. }
      | Self::ServiceLimitsUpdate { .. }
      | Self::EdgeDeploy { .. }
      | Self::TailscaleUp { .. }
      | Self::ServiceStop { .. }
      | Self::ServiceStart { .. } => 3,
      Self::LinkUp { project, .. }
        if project == crate::link::SERVER_PROJECT =>
      {
        3
      }
      Self::GatewaySync {
        after_dns: true, ..
      } => 7,
      Self::GatewaySync { .. }
      | Self::EdgeSyncEnv { .. }
      | Self::EdgeSyncCrons { .. } => 4,
      Self::LinkUp {
        after_dns: true, ..
      } => 7,
      Self::LinkUp { .. } => 5,
      Self::DnsUpsert { .. }
      | Self::DnsRecordUpsert { .. }
      | Self::EdgeAttach { .. }
      | Self::EdgeAttachRoute { .. } => 6,
      Self::GatewayDown { .. }
      | Self::LinkDown { .. }
      | Self::TunnelDelete { .. } => 7,
      Self::ServiceDown { .. } => 8,
      Self::Backup { .. }
      | Self::BackupMove { .. }
      | Self::Restore { .. }
      | Self::TaskBackup { .. }
      | Self::TaskRestore { .. }
      | Self::Rebuild { .. }
      | Self::AgentUpgrade { .. }
      | Self::AgentUpgrades { .. }
      | Self::Prune { .. }
      | Self::CoreBackup { .. }
      | Self::ServiceRestart { .. }
      | Self::ProjectRecover { .. }
      | Self::CrashStop { .. }
      | Self::ResumeProtected { .. }
      | Self::CleanupData { .. }
      | Self::CleanupArchive { .. }
      | Self::EdgeRollback { .. }
      | Self::EdgeSplit { .. }
      | Self::PubSvcRevoke { .. } => 9,
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepPlan {
  pub items: Vec<u32>,
  pub title: String,
  pub step: Step,
}

/// 存进数据库的完整计划。
#[derive(Clone)]
pub struct Planned {
  pub(crate) undo_of: Option<String>,
  pub(crate) force_remove: Option<crate::force_remove::Removal>,
  pub(crate) unpinned_image_blocker: bool,
  pub plan: Plan,
  pub base_instances: BTreeMap<String, String>,
  pub(crate) baseline_scope:
    Option<crate::plan_baseline::BaselineScope>,
  pub account_refs: BTreeSet<String>,
  pub host_requirements: Vec<crate::host_access::HostRequirement>,
  pub route_effects: crate::token_scope::RouteEffects,
  pub(crate) dns_foreign: BTreeSet<crate::dns_records::ForeignRecord>,
  pub steps: Vec<StepPlan>,
  pub writes: Vec<Write>,
}

#[derive(Default)]
pub(crate) struct Builder {
  pub(crate) force_remove: Option<crate::force_remove::Removal>,
  pub(crate) full_baseline: bool,
  pub(crate) targets: Vec<String>,
  pub(super) service_targets: Option<BTreeSet<String>>,
  pub(super) migration_limits: BTreeMap<String, (Option<u32>, bool)>,
  pub(super) migration_mounts:
    BTreeMap<String, Vec<wharf_api_types::agent::ContainerMount>>,
  pub(crate) items: Vec<PlanItem>,
  pub(crate) steps: Vec<StepPlan>,
  pub(super) route_effects: crate::token_scope::RouteEffects,
  pub(crate) dns_foreign: BTreeSet<crate::dns_records::ForeignRecord>,
  pub(crate) warnings: Vec<String>,
  /// 计划空跑校验结果、豁免与是否超时。
  pub(crate) preflight: Vec<wharf_api_types::plan::PreflightFinding>,
  pub(crate) preflight_exempt: bool,
  pub(crate) preflight_timed_out: bool,
  pub(crate) unpinned_image_blocker: bool,
  /// 这次计划查到的镜像 ID：服务 → 镜像 → `sha256:…`。
  pub(super) image_ids: BTreeMap<String, BTreeMap<String, String>>,
  pub(super) explicit_pins: BTreeSet<String>,
  /// 删除时连同数据一起删的服务。
  pub(super) purge_data: BTreeSet<String>,
  /// 删除时连同公共服务数据实体（如 S3 桶）一起删的服务。
  pub(super) purge_public_data: BTreeSet<String>,
}

pub(super) async fn build_agent_warnings(
  state: &AppState,
  desired: &World,
  b: &mut Builder,
) -> Result<(), ApiError> {
  let mut warned = BTreeSet::new();
  let mut push_targets: Vec<(String, String, String)> = Vec::new();
  for step in &b.steps {
    let Step::ServiceUp { service, .. } = &step.step else {
      continue;
    };
    let row = &desired.services[service];
    let Source::Build(build) = &row.spec.source else {
      continue;
    };
    let server = &row.spec.server;
    if state.hub.is_online(server) {
      if !state.hub.supports_build_v2(server) {
        if build.git.as_ref().is_some_and(|g| g.user.is_some()) {
          return Err(crate::build::old_git_agent(server));
        }
        if warned.insert(server) {
          b.warnings.push(crate::build::old_agent_warning(server));
        }
      }
      if let Some(what) = crate::build::build_v3_feature(build, false)
        && !state.hub.supports_build_v3(server)
      {
        return Err(crate::build::old_build_v3_agent(server, what));
      }
      if build.push_to.is_some()
        && !state.hub.supports_registry_v1(server)
      {
        return Err(crate::build::old_registry_v1_agent(
          server,
          "构建后推送镜像（push_to）",
        ));
      }
    }
    if let Some(push_to) = &build.push_to
      && let Ok((host, _, _)) =
        wharf_api_types::build::parse_push_to(push_to)
    {
      push_targets.push((service.clone(), push_to.clone(), host));
    }
  }
  if !push_targets.is_empty() {
    let configured: BTreeSet<String> = state
      .db
      .call(|c| crate::registry_creds::load_all(c))
      .await?
      .into_iter()
      .map(|row| row.host)
      .collect();
    for (service, push_to, host) in push_targets {
      if !configured.contains(&host) {
        b.warnings.push(format!(
          "服务 {service} 配置了构建后推送目标 {push_to}，但尚未配置 {host} 的仓库凭据；如为私有仓库请先运行 wharf ops registry set {host} --user <用户名> --secret <密钥>"
        ));
      }
    }
  }
  Ok(())
}

/// 控制面缺少本地上传的代码包时，不因其他服务阻断整个 plan：
/// - 无需重建（未产生 `Step::ServiceUp`）或目标机本地已有同指纹 `wharf-build/<服务>:<hash>` 镜像时，不视为阻断；
/// - 确实需要重建且目标机也没有对应构建镜像时，将该服务单独标成需要重新上传并附 hint。
pub(super) async fn check_missing_uploads(
  state: &AppState,
  desired: &World,
  status: &StatusMap,
  b: &mut Builder,
) {
  let mut up_item_ids: BTreeMap<String, Vec<u32>> = BTreeMap::new();
  for step in &b.steps {
    if let Step::ServiceUp { service, .. } = &step.step {
      up_item_ids
        .entry(service.clone())
        .or_default()
        .extend(&step.items);
    }
  }
  if up_item_ids.is_empty() {
    return;
  }
  let missing: Vec<(&str, &crate::world::ServiceRow, &str, String)> =
    desired
      .services
      .iter()
      .filter(|(name, _)| up_item_ids.contains_key(name.as_str()))
      .filter_map(|(name, svc)| {
        let Source::Build(build) = &svc.spec.source else {
          return None;
        };
        let sha = build.upload.as_deref()?;
        (!crate::uploads::exists(state, sha)).then(|| {
          let image =
            crate::render::build_image(name, build, &svc.spec.ports);
          (name.as_str(), svc, sha, image)
        })
      })
      .collect();
  if missing.is_empty() {
    return;
  }
  let mut to_inspect: BTreeMap<&str, BTreeSet<String>> =
    BTreeMap::new();
  for (name, svc, _, image) in &missing {
    let server = svc.spec.server.as_str();
    let live = status
      .get(server)
      .and_then(|s| s.as_ref())
      .and_then(|p| p.get(*name));
    let running_with_image = live.is_some_and(|st| {
      st.containers
        .iter()
        .any(|c| !c.foreign && c.image == *image)
    });
    if !running_with_image && state.hub.is_online(server) {
      to_inspect.entry(server).or_default().insert(image.clone());
    }
  }
  let inspect_futs =
    to_inspect.into_iter().map(|(server, images)| {
      let images: Vec<String> = images.into_iter().collect();
      async move {
        let result: Result<
          Vec<wharf_api_types::agent::ImageInfo>,
          ApiError,
        > = state
          .hub
          .call(
            server,
            wharf_api_types::agent::AgentOp::InspectLocalImages {
              images,
            },
            STATUS_TIMEOUT,
            None,
            &tokio_util::sync::CancellationToken::new(),
          )
          .await;
        (server, result)
      }
    });
  let mut local_present: BTreeSet<(&str, String)> = BTreeSet::new();
  for (server, result) in
    futures_util::future::join_all(inspect_futs).await
  {
    if let Ok(infos) = result {
      for info in infos {
        if !info.id.is_empty() {
          local_present.insert((server, info.image));
        }
      }
    }
  }
  for (name, svc, sha, image) in missing {
    let server = svc.spec.server.as_str();
    let live = status
      .get(server)
      .and_then(|s| s.as_ref())
      .and_then(|p| p.get(name));
    let running_with_image = live.is_some_and(|st| {
      st.containers.iter().any(|c| !c.foreign && c.image == image)
    });
    let has_image = running_with_image
      || local_present.contains(&(server, image.clone()));
    if has_image {
      continue;
    }
    let Some(item_ids) = up_item_ids.get(name) else {
      continue;
    };
    let short_sha = &sha[..sha.len().min(12)];
    let build_suffix = format!("（镜像不在 {server} 上时先构建）");
    let hint = format!(
      "请运行 wharf deploy <目录> 重新上传服务 {name} 的代码包"
    );
    for item in &mut b.items {
      if item_ids.contains(&item.id) {
        let base = item
          .reason
          .strip_suffix(&build_suffix)
          .unwrap_or(&item.reason);
        item.reason = format!(
          "{base}；需要重新上传代码包（控制面缺少代码包 {short_sha}，且 {server} 上没有镜像 {image}）"
        );
        item.hint = Some(hint.clone());
      }
    }
    b.warnings.push(format!(
      "服务 {name} 需要重新构建，但代码包 {short_sha} 不在控制面上且 {server} 上缺少镜像 {image}；{hint}"
    ));
  }
}

impl Builder {
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn item(
    &mut self,
    address: String,
    layer: Layer,
    action: Action,
    before: Option<Value>,
    after: Option<Value>,
    impacts: Vec<Impact>,
    reason: impl Into<String>,
  ) -> u32 {
    let id = self.items.len() as u32 + 1;
    let changes = match (&before, &after) {
      (Some(b), Some(a)) => {
        wharf_api_types::plan::field_changes(b, a)
      }
      _ => vec![],
    };
    self.items.push(PlanItem {
      id,
      address,
      layer,
      action,
      before,
      after,
      impacts,
      reason: reason.into(),
      changes,
      host_access: vec![],
      dependents: vec![],
      hidden_dependents: 0,
      stopping_service: false,
      auto_included_reason: None,
      hint: None,
    });
    id
  }

  pub(crate) fn step(
    &mut self,
    items: Vec<u32>,
    title: impl Into<String>,
    step: Step,
  ) {
    self.steps.push(StepPlan {
      items,
      title: title.into(),
      step,
    });
  }
}
