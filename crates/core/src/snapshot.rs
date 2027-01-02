//! plan、apply、status 共用的数据快照和小工具。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::Duration,
};

use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{ProjectState, PullPolicy},
  spec::{GatewayKind, GatewayTls, RouteDnsMode},
  view::SsoLoginState,
};
use wharf_providers::{
  Credentials, DnsProvider, ProviderError, TunnelRule, error::code,
};

use crate::{
  db::{self, AccountRow, AgentRow, Db, OwnedRecord},
  render::{self, Net},
  world::{ServerRow, World},
};

/// 每次 `docker pull` 的超时。国内拉海外镜像慢，给足时间，但不会无限等。
pub const PULL_ATTEMPT_SECS: u64 = 30 * 60;

#[derive(Default)]
pub struct Snapshot {
  pub world: World,
  pub global_defaults: wharf_api_types::spec::ServiceDefaults,
  pub container_timezone: Option<String>,
  pub core_server: Option<String>,
  pub api_via: Option<String>,
  pub heartbeat_url: Option<String>,
  pub sso_login: BTreeMap<String, SsoLoginState>,
  pub log_values: Arc<Vec<String>>,
  pub agents: Vec<AgentRow>,
  pub retired_servers: std::collections::BTreeSet<String>,
  pub accounts: Vec<AccountRow>,
  pub gcp_accounts: BTreeMap<String, String>,
  pub aliyun_accounts: BTreeMap<String, String>,
  pub app_account_defaults: BTreeMap<String, String>,
  pub app_account_names: std::collections::BTreeSet<String>,
  pub owned: Vec<OwnedRecord>,
  pub secrets: BTreeMap<String, String>,
  /// 已解析的私有镜像仓库凭据（与本次快照同事务读取）。
  pub registry_creds:
    BTreeMap<String, wharf_api_types::agent::RegistryCred>,
  /// 持久化的自动更新失败记录（`settings` 中 `autoupdate.failed.<service>`）。
  pub auto_update_failed: BTreeMap<String, String>,
  pub secret_restrictions: crate::secret_restrictions::Restrictions,
  pub account_links: crate::app_accounts::AccountLinks,
  pub service_values: BTreeMap<String, String>,
  /// 每个服务最近一次成功部署在哪台服务器上。和配置里的服务器不同，说明迁移还没完成。
  pub deployed: BTreeMap<String, String>,
  pub pending: crate::pending::PendingState,
  pub recovery: BTreeMap<String, crate::crash_guard::Recovery>,
  /// cloudflare_tunnel 网关已经创建的隧道。
  pub tunnels: BTreeMap<String, db::TunnelRow>,
  /// 已绑定到边缘应用的自定义域名。
  pub edge_domains: Vec<db::EdgeDomainRow>,
  /// 已绑定到边缘应用的 Worker 子路径路由。
  pub edge_routes: Vec<db::EdgeRouteRow>,
  /// 边缘应用的同步结果。
  pub edge_cache: BTreeMap<String, crate::edge_sync::AppCache>,
  /// 厂商账号里的 Workers / Pages（最近一次同步）。
  pub edge_accounts:
    BTreeMap<String, Vec<wharf_api_types::view::EdgeProjectView>>,
  /// 同步时间（毫秒），key 是 `app:<名字>` / `account:<账号>`。
  pub edge_checked: BTreeMap<String, i64>,
  /// 每个服务上次成功部署。
  pub applied: BTreeMap<String, wharf_api_types::view::Applied>,
  /// 导入记录（已完成的）。
  pub imports: BTreeMap<String, wharf_api_types::view::ImportRecord>,
  /// 每个服务最近一次操作。
  pub ops: BTreeMap<String, wharf_api_types::view::LastOp>,
  pub heartbeats:
    BTreeMap<String, crate::service_monitor::heartbeat::Reading>,
  /// 服务备注。
  pub notes: BTreeMap<String, String>,
  pub server_notes: BTreeMap<String, String>,
  pub route_notes: BTreeMap<String, String>,
  /// 按资源规范地址（如 `service/blog`）分组的生效决策摘要。
  pub decisions: BTreeMap<String, Vec<String>>,
  /// 已登记的公共服务提供方与消费绑定。
  pub public_services:
    BTreeMap<String, crate::public_services::PublicServiceRow>,
  pub public_service_bindings:
    Vec<crate::public_services::PublicServiceBindingRow>,
  /// Wharf 记录的线上版本。
  pub edge_expected: BTreeMap<String, db::EdgeExpected>,
  /// 边缘应用上次发布成功的配置指纹（或"发布中"）。
  pub edge_deployed: BTreeMap<String, String>,
  /// 边缘应用上次同步成功的环境变量摘要（含托管键列表，不含明文值）。
  pub edge_env: BTreeMap<String, String>,
  /// 边缘应用上次同步成功的 Worker Cron Triggers（JSON 数组）。
  pub edge_crons: BTreeMap<String, String>,
  /// 连通性探测结果。
  pub reach: db::Reach,
}

pub fn service_runtime_server<'a>(
  snap: &'a Snapshot,
  service: &str,
) -> Option<&'a str> {
  let row = snap.world.services.get(service)?;
  crate::report_guard::metric_owner_server(
    service,
    &snap.deployed,
    &snap.pending,
  )
  .or(Some(row.spec.server.as_str()))
}

/// 迁移或换端口没完成时，不能把新分配的端口当成正在监听的端口。
pub(crate) fn service_runtime_ports<'a>(
  snap: &'a Snapshot,
  name: &str,
  row: &'a crate::world::ServiceRow,
) -> (
  &'a str,
  &'a wharf_api_types::spec::ServiceSpec,
  BTreeMap<String, u16>,
) {
  let server =
    service_runtime_server(snap, name).unwrap_or(&row.spec.server);
  let applied = snap.applied.get(name);
  let spec = applied.and_then(|a| a.spec.as_ref());
  let spec = spec.unwrap_or(&row.spec);
  if spec.server != server {
    return (server, spec, BTreeMap::new());
  }
  let mut ports = BTreeMap::new();
  // 镜像服务由 Wharf 依声明顺序为每个端口生成一条回环映射。
  if spec.ports.iter().any(|p| p.host.is_none())
    && !matches!(
      spec.source,
      wharf_api_types::spec::Source::Compose { .. }
    )
    && let Some(compose) = applied.and_then(|a| a.compose.as_deref())
    && let Ok(published) =
      crate::host_access::compose_published_ports(compose)
  {
    let local: Vec<_> = published
      .iter()
      .filter(|p| p.host_ip.as_deref() == Some("127.0.0.1"))
      .collect();
    if local.len() == spec.ports.len() {
      for (declared, bound) in spec.ports.iter().zip(local) {
        if declared.udp == bound.udp {
          ports.insert(declared.name.clone(), bound.host_port);
        }
      }
    }
  }
  // 老部署可能没有保留 Compose，只有同机且端口声明未变时才能回退。
  if ports.is_empty()
    && server == row.spec.server
    && spec.ports == row.spec.ports
  {
    ports.clone_from(&row.host_ports);
  }
  for p in &spec.ports {
    if let Some(host) = p.host {
      ports.insert(p.name.clone(), host);
    }
  }
  (server, spec, ports)
}

impl Snapshot {
  /// 解析同步结果。解析不了的旧数据当作没同步过。
  fn with_edge_cache(
    mut self,
    rows: BTreeMap<String, (String, i64)>,
  ) -> Self {
    for (key, (data, checked)) in rows {
      if let Some(app) = key.strip_prefix("app:") {
        if let Ok(c) = serde_json::from_str(&data) {
          self.edge_cache.insert(app.to_string(), c);
        }
      } else if let Some(account) = key.strip_prefix("account:")
        && let Ok(list) = serde_json::from_str(&data)
      {
        self.edge_accounts.insert(account.to_string(), list);
      }
      self.edge_checked.insert(key, checked);
    }
    self
  }
}

#[tokio::test]
async fn snapshot_masks_legacy_errors_without_rewriting_rows() {
  let db = Db::memory();
  let sso =
    r#"{"at":1,"ok":false,"error":"login: fixture-legacy-key"}"#;
  db.call_credentials(move |c, key| {
    key.put_secret(c, "LEGACY_KEY", "fixture-legacy-key", 1, true)?;
    c.execute(
      "INSERT INTO service_ops (service, action, run_id, status, at, error)
       VALUES ('app', '部署', 'r1', 'failed', 1, 'pull: fixture-legacy-key')",
      [],
    )
    .map_err(db::sql_err)?;
    db::set_setting(c, "sso.login.app.example.test", Some(sso))
  })
  .await
  .unwrap();
  let snap = load_inner(&db).await.unwrap();
  assert_eq!(snap.ops["app"].error.as_deref(), Some("pull: ***"));
  assert_eq!(
    snap.sso_login["app.example.test"].error.as_deref(),
    Some("login: ***")
  );
  db.call(move |c| {
    assert_eq!(
      db::service_ops(c)?["app"].error.as_deref(),
      Some("pull: fixture-legacy-key")
    );
    let raw = db::setting(c, "sso.login.app.example.test")?;
    assert_eq!(raw.as_deref(), Some(sso));
    Ok(())
  })
  .await
  .unwrap();
}

/// 最近一次加载的密钥：拉镜像策略里的 `[[NAME]]`（例如镜像源地址里的访问口令）用它替换。
/// 每个调用 [pull_policy] 的地方都是刚加载完快照，所以是新的。
static SECRETS: std::sync::RwLock<BTreeMap<String, String>> =
  std::sync::RwLock::new(BTreeMap::new());
static REGISTRY_CREDS: std::sync::RwLock<
  BTreeMap<String, wharf_api_types::agent::RegistryCred>,
> = std::sync::RwLock::new(BTreeMap::new());

fn with_secrets(
  text: &str,
  secrets: &BTreeMap<String, String>,
) -> Result<String, ApiError> {
  crate::render::substitute(text, Some(secrets))
}

pub(crate) async fn refresh_registry_creds(
  db: &Db,
) -> Result<(), ApiError> {
  let creds = db
    .call_credentials(|c, key| {
      let secrets = db::secrets(c, key)?;
      crate::registry_creds::resolved_map(c, &secrets)
    })
    .await?;
  *REGISTRY_CREDS.write().unwrap_or_else(|e| e.into_inner()) = creds;
  Ok(())
}

/// 纯只读加载快照，不修改进程全局缓存。
pub async fn load(db: &Db) -> Result<Snapshot, ApiError> {
  load_inner(db).await
}

/// 在启动或配置变更写路径后同步进程全局运行态缓存（密钥、仓库凭据、日志脱敏、API 出口与代理信任）。
pub async fn sync_runtime(db: &Db) -> Result<Snapshot, ApiError> {
  let snap = load_inner(db).await?;
  *SECRETS.write().unwrap_or_else(|e| e.into_inner()) =
    crate::secret_policy::non_system_secrets(&snap.secrets);
  *REGISTRY_CREDS.write().unwrap_or_else(|e| e.into_inner()) =
    snap.registry_creds.clone();
  crate::log_redact::set_values(Arc::clone(&snap.log_values));
  crate::egress::apply_api_route(&snap);
  crate::source_trust::refresh_core_proxies(
    &snap.world,
    &snap.net(&snap.world),
  );
  Ok(snap)
}

pub(crate) async fn load_inner(
  db: &Db,
) -> Result<Snapshot, ApiError> {
  db.call_credentials(|c, key| {
    let world = World::from_rows(db::all_resources(c)?)?;
    let agents = db::agents(c)?;
    let core_server = crate::core_node::load_persisted(c)?
      .filter(|(server, key)| {
        world.servers.contains_key(server)
          && agents.iter().any(|a| {
            &a.server == server && a.public_key.as_ref() == Some(key)
          })
      })
      .map(|(server, _)| server);
    let secrets =
      crate::oidc::with_client_secrets(&world, &db::secrets(c, key)?);
    let registry_creds =
      crate::registry_creds::resolved_map(c, &secrets)?;
    let service_values = db::service_values(
      c,
      key,
      secrets.clone(),
      Some(&render::service_account_refs(&world)),
    )?;
    let accounts = db::accounts(c, key)?;
    let log_values = crate::log_redact::collect_values(
      c, key, &world, &secrets, &accounts,
    )?;
    let redact =
      |text: &str| wharf_api_types::mask_values(text, &log_values);
    let sso_login = db::settings_with_prefix(c, "sso.login.")?
      .into_iter()
      .filter_map(|(host, value)| {
        let mut result: SsoLoginState =
          serde_json::from_str(&value).ok()?;
        result.error = result.error.as_deref().map(redact);
        Some((host, result))
      })
      .collect();
    let mut ops = db::service_ops(c)?;
    for op in ops.values_mut() {
      op.error = op.error.as_deref().map(redact);
    }
    Ok(
      Snapshot {
        recovery: crate::crash_guard::load(c, &world)?,
        world,
        global_defaults: crate::service_defaults::load(c)?,
        container_timezone: db::setting(c, "core.timezone")?,
        agents,
        retired_servers: db::settings_with_prefix(
          c,
          crate::server_lifecycle::RETIRED,
        )?
        .into_keys()
        .collect(),
        core_server,
        api_via: db::setting(c, crate::egress::API_VIA)?,
        heartbeat_url: db::setting(c, "core.heartbeat_url")?,
        // 同项目按账号名取第一个，快照不保留云主机凭据。
        gcp_accounts: accounts
          .iter()
          .rev()
          .filter(|a| a.kind == "gcp")
          .filter_map(|a| {
            Some((
              wharf_providers::gcp::project(&a.token)?,
              a.name.clone(),
            ))
          })
          .collect(),
        aliyun_accounts: accounts
          .iter()
          .filter(|a| a.kind == "aliyun")
          .filter_map(|a| {
            let (id, _) =
              crate::cloud::aliyun::account(&a.token).ok()?;
            Some((id, a.name.clone()))
          })
          .collect(),
        // 部署快照只供域名、隧道和边缘应用使用。云主机操作按需单独取凭据。
        accounts: accounts
          .into_iter()
          .filter(|a| is_deploy_account_kind(&a.kind))
          .collect(),
        app_account_defaults: crate::app_accounts::defaults(c)?,
        app_account_names: {
          let mut stmt = c
            .prepare("SELECT name FROM app_accounts")
            .map_err(db::sql_err)?;
          stmt
            .query_map([], |r| r.get(0))
            .and_then(Iterator::collect)
            .map_err(db::sql_err)?
        },
        sso_login,
        log_values,
        owned: db::owned_records(c)?,
        secrets,
        registry_creds,
        auto_update_failed: db::settings_with_prefix(
          c,
          "autoupdate.failed.",
        )?,
        secret_restrictions: crate::secret_restrictions::load(c)?,
        service_values,
        account_links: crate::app_accounts::account_links(c)?,
        deployed: db::deployed_servers(c)?,
        pending: crate::pending::load(c)?,
        applied: db::applied(c)?,
        ops,
        heartbeats: crate::service_monitor::heartbeat::load(c)?,
        notes: db::service_notes(c)?,
        server_notes: crate::notes::resource_notes(
          c,
          crate::world::KIND_SERVER,
        )?,
        route_notes: crate::notes::resource_notes(
          c,
          crate::world::KIND_ROUTE,
        )?,
        decisions: crate::knowledge::decisions::active_by_target(c)?,
        public_services: crate::public_services::load_providers(c)?,
        public_service_bindings:
          crate::public_services::load_bindings(c)?,
        imports: db::imports(c)?,
        tunnels: db::tunnels(c)?,
        edge_domains: db::edge_domains(c)?,
        edge_routes: db::edge_routes(c)?,
        edge_cache: BTreeMap::new(),
        edge_accounts: BTreeMap::new(),
        edge_checked: BTreeMap::new(),
        edge_expected: db::edge_expected(c)?,
        edge_deployed: db::settings_with_prefix(c, "edge.deployed.")?,
        edge_env: db::settings_with_prefix(c, "edge.env.")?,
        edge_crons: db::settings_with_prefix(c, "edge.crons.")?,
        reach: db::reach(c)?,
      }
      .with_edge_cache(db::edge_cache(c)?),
    )
  })
  .await
}

impl Snapshot {
  pub fn render_values(
    &self,
    world: &World,
    service: &str,
  ) -> BTreeMap<String, String> {
    let mut values = crate::secret_policy::service_secrets(
      world,
      service,
      &crate::oidc::with_client_secrets(world, &self.secrets),
    );
    if let Some(row) = world.services.get(service) {
      values.extend(
        crate::secret_policy::service_account_refs(&row.spec)
          .filter(|(_, account)| {
            crate::app_accounts::linked_account(
              world,
              service,
              account,
              &self.account_links,
            )
          })
          .filter_map(|(name, _)| {
            Some((
              name.to_string(),
              self.service_values.get(name)?.clone(),
            ))
          }),
      );
    }
    values
  }

  pub fn agent(&self, server: &str) -> Option<&AgentRow> {
    self.agents.iter().find(|a| a.server == server)
  }

  pub fn net(&self, world: &World) -> Net {
    let mut base = Net::derive(&world.servers, &self.agents);
    base.core_server = crate::core_node::server_of(self);
    base.core_listener = crate::gate::core_listener();
    base.acme_dns_url = base
      .core_listener
      .and_then(|(port, _)| {
        crate::join::default_url_with(
          world,
          &base,
          port,
          crate::gate::public_url(),
        )
      })
      .filter(|url| crate::caddy_validate::valid_public_url(url));
    let (gate_public, gate_login) =
      crate::gate::render_context(world, &base);
    let gate_prev_public = crate::gate::render_prev_public(world);
    Net {
      gate_public,
      gate_prev_public,
      gate_login,
      heartbeat_url: self.heartbeat_url.clone().or_else(|| {
        crate::service_monitor::heartbeat::base_url(
          world,
          &base,
          base.core_listener.map(|(port, _)| port),
          crate::gate::public_url(),
        )
      }),
      basic_auth: self
        .secrets
        .iter()
        .filter(|(k, _)| render::is_auth_secret(k))
        .filter_map(|(k, v)| {
          Some((k.clone(), render::BasicAuth::parse(v)?))
        })
        .collect(),
      link_ca_cert: self
        .secrets
        .get(crate::link::CA_CERT_SECRET)
        .map(|cert| render::hash(cert)),
      link_token_hashes: self
        .secrets
        .iter()
        .filter_map(|(name, token)| {
          Some((
            name.strip_prefix(crate::link::TOKEN_PREFIX)?.to_string(),
            render::hash(token),
          ))
        })
        .collect(),
      link_certs: crate::link_cert::LinkCertState::from_secrets(
        &self.secrets,
      ),
      gateway_secrets: gateway_secret_hashes(world, &self.secrets),
      oidc_jwks_hash: crate::oidc::jwks_hash(),
      reach: self.reach.clone(),
      cloudflare_ips: crate::cloudflare_ips::cached_cidrs(),
      ip_acl: crate::ip_acl::cached_snapshot(),
      tailnet_ips: self
        .secrets
        .get(crate::tailscale::OAUTH_SECRET)
        .map(|credential| {
          crate::tailnet_ips::cached_cidrs(credential)
        })
        .unwrap_or_default(),
      ..base
    }
  }

  pub(crate) fn gateway_has_external_dns(
    &self,
    world: &World,
    gateway: &str,
  ) -> bool {
    world.routes.iter().any(|(host, r)| {
      world.route_gateways(&r.spec).contains(&gateway)
        && (self.account_for(host).is_none()
          || r.spec.dns == RouteDnsMode::Manual)
    })
  }

  /// hostname 所属的厂商账号和 zone，取最长匹配。
  pub fn account_for(
    &self,
    hostname: &str,
  ) -> Option<(&AccountRow, String)> {
    self
      .accounts
      .iter()
      .filter(|a| is_dns_account_kind(&a.kind))
      .filter_map(|a| {
        wharf_providers::match_zone(&a.zones, hostname)
          .map(|z| (a, z.to_string()))
      })
      .max_by_key(|(_, z)| z.len())
  }
  /// 使用本次快照自身的密钥与仓库凭据渲染拉镜像策略，避免依赖全局缓存。
  pub fn pull_policy(
    &self,
    server: &ServerRow,
  ) -> Result<PullPolicy, ApiError> {
    let secrets =
      crate::secret_policy::non_system_secrets(&self.secrets);
    let mut policy = pull_policy_with_secrets(server, &secrets)?;
    policy.creds = self.registry_creds.clone();
    Ok(policy)
  }

  pub fn committed_pull_policy(
    &self,
    server: &str,
  ) -> Result<PullPolicy, ApiError> {
    match self.world.servers.get(server) {
      Some(row) => self.pull_policy(row),
      None => self.pull_policy(&ServerRow {
        settings: Default::default(),
        version: 0,
      }),
    }
  }
}

#[cfg(test)]
pub fn committed_pull_policy(
  current: &World,
  server: &str,
) -> Result<PullPolicy, ApiError> {
  current.servers.get(server).map_or_else(
    || {
      pull_policy(&ServerRow {
        settings: Default::default(),
        version: 0,
      })
    },
    pull_policy,
  )
}

pub fn pull_policy(
  server: &ServerRow,
) -> Result<PullPolicy, ApiError> {
  let secrets = SECRETS.read().unwrap_or_else(|e| e.into_inner());
  let mut policy = pull_policy_with_secrets(server, &secrets)?;
  policy.creds = REGISTRY_CREDS
    .read()
    .unwrap_or_else(|e| e.into_inner())
    .clone();
  Ok(policy)
}

fn pull_policy_with_secrets(
  server: &ServerRow,
  secrets: &BTreeMap<String, String>,
) -> Result<PullPolicy, ApiError> {
  let mut mirrors = BTreeMap::new();
  for (k, v) in &server.settings.registry_mirrors {
    let mut resolved = Vec::with_capacity(v.len());
    for m in v {
      resolved.push(with_secrets(m, secrets)?);
    }
    mirrors.insert(k.clone(), resolved);
  }
  let github_mirror = server
    .settings
    .github_mirror
    .as_deref()
    .map(|m| with_secrets(m, secrets))
    .transpose()?;
  Ok(PullPolicy {
    mirrors,
    mirrors_only: server.settings.mirrors_only,
    attempt_timeout_secs: PULL_ATTEMPT_SECS,
    // 经出口时拉代码、构建都指向本机的分流代理。
    git_proxy: match crate::egress::via(&server.settings) {
      Some(_) => Some(crate::egress::local_url()),
      None => server.settings.git_proxy.clone(),
    },
    github_mirror,
    registry_proxy: crate::docker_proxy::wanted(&server.settings)
      .map(|(proxy, _)| proxy),
    creds: BTreeMap::new(),
  })
}

/// 服务实际要部署的内容（已替换密钥）和它的指纹。
pub fn service_resolved(
  world: &World,
  net: &Net,
  name: &str,
  secrets: &BTreeMap<String, String>,
) -> Result<(String, String), ApiError> {
  resolve_service(world, net, name, secrets, false)
}

pub(crate) fn service_hash(
  world: &World,
  net: &Net,
  name: &str,
  secrets: &BTreeMap<String, String>,
  observed: Option<&str>,
) -> Result<String, ApiError> {
  let (_, hash) = service_resolved(world, net, name, secrets)?;
  if let Some(observed) = observed
    && observed != hash
    && net.private.values().any(|a| a.ip.contains(':'))
    && resolve_service(world, net, name, secrets, true)
      .is_ok_and(|(_, legacy)| legacy == observed)
  {
    // 旧指纹和现有内容完全一致时，保留已有部署。下次部署写入裸 IPv6。
    return Ok(observed.into());
  }
  Ok(hash)
}

pub(crate) fn runtime_spec(
  row: &crate::world::ServiceRow,
) -> Result<
  std::borrow::Cow<'_, wharf_api_types::spec::ServiceSpec>,
  ApiError,
> {
  if row.spec.host_groups().next().is_none() {
    return Ok(std::borrow::Cow::Borrowed(&row.spec));
  }
  let mut spec = row.spec.clone();
  for group in &mut spec.group_add {
    if let Some(host) = group.strip_prefix("host:") {
      let id = row.host_groups.get(host).ok_or_else(|| {
        ApiError::new(
          wharf_api_types::ErrorCode::PlanStale,
          format!(
            "服务器 {} 的宿主机组 {host} 尚未解析",
            spec.server
          ),
        )
        .suggest("wharf plan")
      })?;
      *group = id.to_string();
    }
  }
  Ok(std::borrow::Cow::Owned(spec))
}

pub(crate) async fn resolve_host_groups(
  state: &crate::state::AppState,
  spec: &wharf_api_types::spec::ServiceSpec,
  conn: u64,
  cancel: &tokio_util::sync::CancellationToken,
) -> Result<BTreeMap<String, u32>, ApiError> {
  let groups = spec
    .host_groups()
    .collect::<std::collections::BTreeSet<_>>();
  if groups.is_empty() {
    return Ok(BTreeMap::new());
  }
  let actual: BTreeMap<String, u32> = state
    .hub
    .call_bound(
      (&spec.server, conn),
      wharf_api_types::agent::AgentOp::ReadHostGroups {
        groups: groups.iter().map(|&group| group.into()).collect(),
      },
      std::time::Duration::from_secs(10),
      None,
      cancel,
    )
    .await
    .map_err(|error| {
      if error.code == ErrorCode::Conflict {
        error.with_hint(format!(
          "在服务器 {} 上用 getent group {} 查询第三列 GID，把 group_add 中的 host:<组名> 改为该数值（CLI 用 --rm-group 和 --add-group）",
          spec.server,
          groups.iter().copied().collect::<Vec<_>>().join(" "),
        ))
      } else {
        error
      }
    })?;
  if let Some(group) =
    groups.iter().find(|&&group| !actual.contains_key(group))
  {
    return Err(
      ApiError::invalid(format!(
        "服务器 {} 上没有组 {group}",
        spec.server
      ))
      .with_hint("确认设备组，或指定数值 GID"),
    );
  }
  Ok(actual)
}

fn resolve_service(
  world: &World,
  net: &Net,
  name: &str,
  secrets: &BTreeMap<String, String>,
  legacy: bool,
) -> Result<(String, String), ApiError> {
  let row = world.services.get(name).ok_or_else(|| {
    ApiError::not_found(format!("服务 {name} 不存在"))
  })?;
  let runtime = runtime_spec(row)?;
  let component = crate::compose_env::component_settings(&runtime);
  let (spec, substitutions) = crate::variables::prepare_spec(
    world,
    net,
    name,
    &component,
    Some(secrets),
  )?;
  let (resolved, mounts) = render::service_compose(
    name,
    &spec,
    &row.host_ports,
    &net.bind_ips(&row.spec),
    Some(secrets),
  )?;
  let resolved = crate::service_monitor::heartbeat::compose(
    &resolved,
    &row.spec,
    net.heartbeat_url.as_deref(),
    true,
  )?;
  let resolved = crate::refs::resolve_with_host_style(
    &resolved, name, world, net, legacy,
  )?;
  let resolved = substitutions.finish_compose(resolved)?;
  let resolved =
    crate::workload_egress::render(name, &row.spec, net, resolved)?;
  let resolved = with_files(
    world,
    net,
    name,
    &resolved,
    mounts,
    Some(secrets),
    legacy,
  )?;
  crate::syntax_check::validate_rendered_compose(name, &resolved)?;
  let hash = match &row.spec.init_cmd {
    Some(command) => {
      let init = serde_json::json!([
        command,
        row.spec.init_timeout_secs.unwrap_or(300)
      ]);
      render::hash(&format!("{resolved}\n# wharf.init={init}"))
    }
    None => render::hash(&resolved),
  };
  let hash = crate::project_files::fingerprint(
    world, net, name, secrets, hash,
  )?;
  let owners: BTreeMap<_, _> = row
    .spec
    .volumes
    .iter()
    .filter_map(|v| v.owner.as_ref().map(|owner| (&v.name, owner)))
    .collect();
  let hash = if owners.is_empty() {
    hash
  } else {
    let owners =
      serde_json::to_string(&owners).map_err(crate::db::json_err)?;
    render::hash(&format!("{hash}\n# wharf.volume_owners={owners}"))
  };
  let hash = if let Some(inputs) =
    crate::compose_env::inputs(world, net, name, secrets)?
  {
    let inputs =
      serde_json::to_string(&inputs).map_err(crate::db::json_err)?;
    render::hash(&format!("{hash}\n# wharf.project_env={inputs}"))
  } else {
    hash
  };
  Ok((resolved, hash))
}

pub fn service_trial(
  world: &World,
  net: &Net,
  name: &str,
  secrets: &BTreeMap<String, String>,
) -> Result<String, ApiError> {
  let row = world.services.get(name).ok_or_else(|| {
    ApiError::not_found(format!("服务 {name} 不存在"))
  })?;
  let runtime = runtime_spec(row)?;
  let component = crate::compose_env::component_settings(&runtime);
  let (spec, substitutions) = crate::variables::prepare_spec(
    world,
    net,
    name,
    &component,
    Some(secrets),
  )?;
  let (trial, mounts) =
    render::trial_compose(name, &spec, Some(secrets))?;
  let trial = crate::service_monitor::heartbeat::compose(
    &trial,
    &row.spec,
    net.heartbeat_url.as_deref(),
    true,
  )?;
  let trial = crate::refs::resolve(&trial, name, world, net)?;
  let trial = substitutions.finish_compose(trial)?;
  with_files(world, net, name, &trial, mounts, Some(secrets), false)
}

pub(crate) fn render_config_file(
  world: &World,
  net: &Net,
  name: &str,
  file: &wharf_api_types::spec::FileSpec,
  secrets: Option<&BTreeMap<String, String>>,
  mounts: &mut BTreeSet<String>,
) -> Result<String, ApiError> {
  render_config_file_with_host_style(
    world, net, name, file, secrets, mounts, false,
  )
}

fn render_config_file_with_host_style(
  world: &World,
  net: &Net,
  name: &str,
  file: &wharf_api_types::spec::FileSpec,
  secrets: Option<&BTreeMap<String, String>>,
  mounts: &mut BTreeSet<String>,
  legacy: bool,
) -> Result<String, ApiError> {
  let (content, substitutions) = crate::variables::prepare_file(
    world,
    net,
    name,
    &file.content,
    secrets,
  )?;
  let content = render::file_content(&content, secrets, mounts)?;
  let content = crate::refs::resolve_with_host_style(
    &content, name, world, net, legacy,
  )?;
  Ok(substitutions.finish_text(&content, false))
}

/// 加上服务的配置文件，内容里的密钥和 `[[@服务]]` 先替换好。
pub(crate) fn with_files(
  world: &World,
  net: &Net,
  name: &str,
  compose: &str,
  mounts: render::SecretMounts,
  secrets: Option<&BTreeMap<String, String>>,
  legacy: bool,
) -> Result<String, ApiError> {
  let row = &world.services[name];
  let spec = &row.spec;
  let mut file_secrets = BTreeSet::new();
  let files = spec
    .files
    .iter()
    .map(|f| {
      let content = render_config_file_with_host_style(
        world,
        net,
        name,
        f,
        secrets,
        &mut file_secrets,
        legacy,
      )?;
      Ok((f.path.clone(), content))
    })
    .collect::<Result<Vec<_>, ApiError>>()?;
  let compose = render::add_files(
    name,
    spec,
    compose,
    &files,
    file_secrets,
    mounts,
    secrets,
  )?;
  crate::project_files::compose(name, &row.instance_id, spec, compose)
}

pub fn service_template(
  world: &World,
  net: &Net,
  name: &str,
) -> Result<String, ApiError> {
  let row = &world.services[name];
  let runtime = runtime_spec(row)?;
  let component = crate::compose_env::component_settings(&runtime);
  let (spec, substitutions) = crate::variables::prepare_spec(
    world, net, name, &component, None,
  )?;
  let (text, mounts) = render::service_compose(
    name,
    &spec,
    &row.host_ports,
    &net.bind_ips(&row.spec),
    None,
  )?;
  let text = crate::service_monitor::heartbeat::compose(
    &text,
    &row.spec,
    net.heartbeat_url.as_deref(),
    false,
  )?;
  let text = crate::refs::resolve(&text, name, world, net)?;
  let text = substitutions.finish_compose(text)?;
  let text =
    crate::workload_egress::render(name, &row.spec, net, text)?;
  with_files(world, net, name, &text, mounts, None, false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomCertRef {
  pub stem: String,
  pub cert_secret: String,
  pub key_secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerFileRef {
  pub host: String,
  pub clients: BTreeMap<String, String>,
}

pub(crate) fn gateway_cert_stem() -> &'static str {
  "gw"
}

pub(crate) fn route_cert_stem(host: &str) -> String {
  format!("route-{}", &render::hash(host)[..16])
}

pub(crate) fn cert_container_paths(stem: &str) -> (String, String) {
  (
    format!("/etc/caddy/certs/{stem}.crt"),
    format!("/etc/caddy/certs/{stem}.key"),
  )
}

fn gateway_secret_hashes(
  world: &World,
  secrets: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
  let mut out = BTreeMap::new();
  let mut record = |name: Option<&str>| {
    if let Some(name) = name
      && let Some(value) = secrets.get(name)
    {
      out.insert(name.to_string(), render::hash(value));
    }
  };
  for row in world.gateways.values() {
    record(row.spec.tls_cert.as_deref());
    record(row.spec.tls_key.as_deref());
    if let Some(ca) = &row.spec.acme_ca {
      record(ca.eab_kid_secret.as_deref());
      record(ca.eab_hmac_secret.as_deref());
    }
  }
  for row in world.routes.values() {
    record(row.spec.tls_cert.as_deref());
    record(row.spec.tls_key.as_deref());
    if let Some(bearer) = &row.spec.oidc_bearer {
      for secret in bearer.clients.values() {
        record(Some(secret.as_str()));
      }
    }
  }
  out
}

pub(crate) fn gateway_config_hash(
  config: &str,
  link_tag: Option<&str>,
  secret_tags: &[(String, String)],
) -> String {
  if secret_tags.is_empty() {
    return match link_tag {
      Some(tag) => crate::link_cert::config_hash(config, tag),
      None => render::hash(config),
    };
  }
  let mut buf = String::from(config);
  if let Some(tag) = link_tag {
    buf.push_str("\n#wharf-link-cert:");
    buf.push_str(tag);
  }
  for (key, value) in secret_tags {
    buf.push_str("\n#wharf-secret:");
    buf.push_str(key);
    buf.push('=');
    buf.push_str(value);
  }
  render::hash(&buf)
}

/// 网关的 compose、Caddyfile，以及它承载的站点。
pub struct GatewayRender {
  /// cloudflare_tunnel 的 compose 里 token 是占位，执行时才替换。
  pub compose: String,
  pub compose_hash: String,
  /// caddy：Caddyfile；cloudflare_tunnel：入口规则（JSON）。
  pub config: String,
  pub config_hash: String,
  pub sites: Vec<render::Site>,
  pub tunnel_rules: Vec<TunnelRule>,
  pub forwards: Vec<(bool, u16, String)>,
  pub needs_acme_dns: bool,
  pub needs_link_cert: bool,
  pub custom_certs: Vec<CustomCertRef>,
  pub bearer_files: Vec<BearerFileRef>,
  pub secret_hash_tags: Vec<(String, String)>,
  pub extra_files: BTreeMap<String, String>,
}

impl GatewayRender {
  // 封禁和租约独立生效。计划校验只排除这部分，实际下发仍用最新规则。
  pub fn plan_fingerprint(
    &self,
    world: &World,
    net: &Net,
    name: &str,
  ) -> Result<String, ApiError> {
    if net.ip_acl.bans.is_empty() && net.ip_acl.leases.is_empty() {
      return Ok(self.fingerprint());
    }
    let mut base = net.clone();
    base.ip_acl = Default::default();
    Ok(gateway_render(world, &base, name)?.fingerprint())
  }

  /// 下发内容的指纹：compose 和配置各自的 hash 一起再算一次。
  pub fn fingerprint(&self) -> String {
    render::hash(&format!(
      "{} {}",
      self.compose_hash, self.config_hash
    ))
  }
}

/// 给人看的网关配置：不带出登录保护的密码哈希。
pub fn redacted_config(config: &str, net: &Net) -> String {
  net
    .basic_auth
    .values()
    .fold(config.to_string(), |c, a| c.replace(&a.hash, "<bcrypt>"))
}

pub fn gateway_render(
  world: &World,
  net: &Net,
  name: &str,
) -> Result<GatewayRender, ApiError> {
  gateway_render_with_fill(
    world,
    net,
    name,
    render::CaddyFill::default(),
  )
}

fn gate_core_direct(
  net: &Net,
  gateway_server: &str,
) -> Option<String> {
  let (port, loopback_only) = net.core_listener?;
  let core = net.core_server.as_ref()?;
  if gateway_server == core {
    return Some(format!("http://127.0.0.1:{port}"));
  }
  let ip = net
    .private
    .get(core)
    .filter(|addr| addr.network.encrypted())?;
  if loopback_only
    || net.reach.get(&(gateway_server.into(), core.clone()))
      != Some(&true)
  {
    return None;
  }
  let ip: std::net::IpAddr = ip.ip.parse().ok()?;
  Some(format!("http://{}", std::net::SocketAddr::new(ip, port)))
}

pub(crate) fn acme_dns_bootstrap_deadlock(
  world: &World,
  gateway: &str,
  spec: &wharf_api_types::spec::GatewaySpec,
  sites: &[render::Site],
  url: &str,
) -> bool {
  let Ok(parsed) = reqwest::Url::parse(url) else {
    return false;
  };
  let Some(host) = parsed.host_str() else {
    return false;
  };
  let Some(_) = world
    .routes
    .get(host)
    .filter(|r| world.route_gateways(&r.spec).contains(&gateway))
  else {
    return false;
  };
  if let Some((_, zone)) = host.split_once('.')
    && spec.wildcard.iter().any(|z| z == zone)
  {
    return true;
  }
  sites.iter().any(|s| s.hostname == host && s.dns.is_some())
}

/// 网关签发 DNS-01 证书时回连控制面的地址：
/// 优先沿用公网地址保持存量网关指纹零漂移；仅在会触发同 zone 泛域名/内网域名死锁时，
/// 回退到同机回环或加密私网直连控制面地址；未配置公网地址时保持 `None` 以避免渲染漂移。
pub(crate) fn acme_dns_url_for(
  world: &World,
  net: &Net,
  gateway: &str,
  sites: &[render::Site],
) -> Option<String> {
  let gw = world.gateways.get(gateway)?;
  let public = net.acme_dns_url.as_deref()?;
  if !acme_dns_bootstrap_deadlock(
    world, gateway, &gw.spec, sites, public,
  ) {
    return Some(public.to_string());
  }
  gate_core_direct(net, &gw.spec.server)
    .or_else(|| Some(public.to_string()))
}

pub(crate) fn gateway_config_matches(
  world: &World,
  net: &Net,
  name: &str,
  rendered: &GatewayRender,
  applied: Option<&str>,
  observed_acme_dns: Option<&str>,
) -> bool {
  let expected_acme_url =
    acme_dns_url_for(world, net, name, &rendered.sites);
  if let (Some(observed), Some(expected)) =
    (observed_acme_dns, expected_acme_url.as_deref())
    && rendered.needs_acme_dns
    && observed
      != render::hash(&format!(
        "{}/agent/acme-dns",
        expected.trim_end_matches('/')
      ))
  {
    return false;
  }
  if applied == Some(rendered.config_hash.as_str()) {
    return true;
  }
  // 旧指纹只忽略回调地址占位符，保留门禁回源等实际配置差异。
  if world.gateways[name].spec.kind != GatewayKind::Caddy
    || !rendered.needs_acme_dns
  {
    return false;
  }
  gateway_render_inner(
    world,
    net,
    name,
    render::CaddyFill::default(),
    false,
  )
  .is_ok_and(|r| applied == Some(r.config_hash.as_str()))
}

pub fn gateway_render_with_fill(
  world: &World,
  net: &Net,
  name: &str,
  fill: render::CaddyFill<'_>,
) -> Result<GatewayRender, ApiError> {
  gateway_render_inner(world, net, name, fill, true)
}

pub(crate) struct BuiltRouteSite {
  pub site: render::Site,
  pub auth_secret_missing: bool,
  pub gate_login_missing: bool,
  pub bearer_issuer_missing: bool,
}

enum SiteBuildMode<'a> {
  Render {
    custom_certs: &'a mut BTreeMap<String, (String, String)>,
    bearer_files: &'a mut Vec<BearerFileRef>,
  },
  Explain,
}

impl SiteBuildMode<'_> {
  fn is_strict(&self) -> bool {
    matches!(self, Self::Render { .. })
  }
}

/// 供只读 `route explain` 复用与 `gateway_render` 完全一致的单站点构造逻辑。
pub(crate) fn build_route_site_for_explain(
  world: &World,
  net: &Net,
  gateway_name: &str,
  host: &str,
  route: &crate::world::RouteRow,
) -> Result<BuiltRouteSite, ApiError> {
  let gateway =
    world.gateways.get(gateway_name).ok_or_else(|| {
      ApiError::not_found(format!("网关 {gateway_name} 不存在"))
    })?;
  build_route_site_inner(
    world,
    net,
    (gateway_name, &gateway.spec),
    host,
    route,
    SiteBuildMode::Explain,
  )
}

fn build_route_site_inner(
  world: &World,
  net: &Net,
  gateway: (&str, &wharf_api_types::spec::GatewaySpec),
  host: &str,
  route: &crate::world::RouteRow,
  mut mode: SiteBuildMode<'_>,
) -> Result<BuiltRouteSite, ApiError> {
  let (name, gw_spec) = gateway;
  let caddy_tls_on = gw_spec.kind == GatewayKind::Caddy
    && gw_spec.tls != GatewayTls::Off;
  let protection = crate::entry_protection::SiteProtection::new(
    world,
    net,
    gw_spec,
    host,
    &route.spec,
  )?;
  let tls_cert = if caddy_tls_on {
    if let (Some(cert), Some(key)) =
      (&route.spec.tls_cert, &route.spec.tls_key)
    {
      let stem = route_cert_stem(host);
      if let SiteBuildMode::Render { custom_certs, .. } = &mut mode {
        custom_certs
          .insert(stem.clone(), (cert.clone(), key.clone()));
      }
      Some(cert_container_paths(&stem))
    } else if gw_spec.tls_cert.is_some() && gw_spec.tls_key.is_some()
    {
      Some(cert_container_paths(gateway_cert_stem()))
    } else {
      None
    }
  } else {
    None
  };
  let site_dns = if tls_cert.is_some() {
    None
  } else if let Some(suffix) = host.strip_prefix("*.") {
    (gw_spec.tls == GatewayTls::Auto).then(|| suffix.to_string())
  } else {
    ((gw_spec.acme_challenge
      == wharf_api_types::spec::AcmeChallenge::Dns
      || route.spec.internal)
      && gw_spec.tls == GatewayTls::Auto
      && !host.split_once('.').is_some_and(|(_, zone)| {
        gw_spec.wildcard.iter().any(|z| z == zone)
      }))
    .then(|| host.to_string())
  };
  let banned_ips = net.ip_acl.banned_for_route(name, host);
  if route.spec.disabled {
    if crate::gate::is_core_host(world, net, host) {
      return Err(
        ApiError::invalid("控制面自己的域名不能临时停用").with_hint(
          "如需替换控制面入口，请先准备备用入口后再删除路由",
        ),
      );
    }
    return Ok(BuiltRouteSite {
      site: render::Site {
        protection,
        hostname: host.to_string(),
        disabled: true,
        banned_ips,
        internal: route.spec.internal,
        internal_ranges: if route.spec.internal {
          crate::source_trust::internal_route_ranges(
            net,
            &gw_spec.server,
          )
        } else {
          vec![]
        },
        dns: site_dns,
        tls_cert,
        ..Default::default()
      },
      auth_secret_missing: false,
      gate_login_missing: false,
      bearer_issuer_missing: false,
    });
  }
  if route.spec.offline {
    if crate::gate::is_core_host(world, net, host) {
      return Err(
        ApiError::invalid("控制面自己的域名不能设为已下线")
          .with_hint(
            "如需替换控制面入口，请先准备备用入口后再删除路由",
          ),
      );
    }
    return Ok(BuiltRouteSite {
      site: render::Site {
        protection,
        hostname: host.to_string(),
        offline: true,
        offline_page: route
          .spec
          .offline_page
          .clone()
          .filter(|p| !p.trim().is_empty()),
        banned_ips,
        internal: route.spec.internal,
        internal_ranges: if route.spec.internal {
          crate::source_trust::internal_route_ranges(
            net,
            &gw_spec.server,
          )
        } else {
          vec![]
        },
        dns: site_dns,
        tls_cert,
        ..Default::default()
      },
      auth_secret_missing: false,
      gate_login_missing: false,
      bearer_issuer_missing: false,
    });
  }
  if let Some(target) = &route.spec.redirect {
    return Ok(BuiltRouteSite {
      site: render::Site {
        protection,
        hostname: host.to_string(),
        upstream: String::new(),
        auth: None,
        paths: Vec::new(),
        redirect: Some(target.clone()),
        redirect_status: route.spec.redirect_status,
        banned_ips,
        dns: site_dns,
        tls_cert,
        ..Default::default()
      },
      auth_secret_missing: false,
      gate_login_missing: false,
      bearer_issuer_missing: false,
    });
  }
  let tunnel = gw_spec.kind == GatewayKind::CloudflareTunnel;
  if route.spec.auth && tunnel {
    return Err(ApiError::invalid(format!(
      "路由 {host}：cloudflare_tunnel 网关还不支持登录保护，换 caddy 网关或去掉 --auth"
    )));
  }
  let mut auth_secret_missing = false;
  if route.spec.auth && net.auth_for(host).is_none() {
    if mode.is_strict() {
      return Err(
        ApiError::invalid(format!(
          "路由 {host} 开启了登录保护，但还没有设置账号"
        ))
        .with_hint(
          "值写成 用户名:密码，从标准输入读取，不会出现在命令行里",
        )
        .suggest(format!(
          "wharf secret set {}",
          render::route_auth_secret(host)
        )),
      );
    }
    auth_secret_missing = true;
  }
  let mut paths = Vec::new();
  for p in &route.spec.paths {
    let upstream = match (&p.service, &p.upstream) {
      (_, Some(up)) => up.clone(),
      (Some(svc), None) => {
        let port = world
          .service_port(svc, p.port.as_deref())
          .ok_or_else(|| {
            ApiError::invalid(format!(
              "路由 {host} 的路径 {} 没有可用的端口",
              p.path
            ))
          })?;
        render::upstream(
          world,
          net,
          gw_spec,
          svc,
          port,
          route.spec.link,
        )?
      }
      (None, None) => continue,
    };
    paths.push(render::SitePath {
      path: p.path.clone(),
      upstream,
      upstream_host: p.upstream_host.clone(),
      strip_prefix: p.strip_prefix,
      rewrite: p.rewrite.clone(),
    });
  }
  let mut gate_login_missing = false;
  let gate = if let Some(sso) = route.spec.sso.as_ref() {
    let (login, core) = match net
      .gate_login
      .as_ref()
      .filter(|u| u.starts_with("https://"))
    {
      Some(login) => match reqwest::Url::parse(login) {
        Ok(url) => {
          if url.host_str() == Some(host)
            || crate::gate::is_core_host(world, net, host)
          {
            return Err(ApiError::invalid(
              "控制面自己的域名不能开门禁",
            ));
          }
          let core = url
            .host_str()
            .and_then(|h| world.routes.get(h))
            .filter(|r| world.route_gateways(&r.spec).contains(&name))
            .map(|r| {
              world.route_upstream(
                net,
                gw_spec,
                &r.spec.hostname,
                &r.spec,
              )
            })
            .transpose()?
            .map(|u| format!("http://{u}"))
            .or_else(|| gate_core_direct(net, &gw_spec.server))
            .unwrap_or_else(|| login.clone());
          (login.clone(), core)
        }
        Err(_) if !mode.is_strict() => {
          gate_login_missing = true;
          (String::new(), String::new())
        }
        Err(_) => {
          return Err(ApiError::invalid(
            "控制面还没有公网域名，开不了门禁",
          ));
        }
      },
      None if !mode.is_strict() => {
        gate_login_missing = true;
        (String::new(), String::new())
      }
      None => {
        return Err(
          ApiError::invalid("控制面还没有公网域名，开不了门禁")
            .with_hint("先给控制面加一个域名"),
        );
      }
    };
    Some(render::Gate {
      public: sso.public,
      site_endpoints: crate::gate::site_endpoints(sso),
      app_login: sso.mode == wharf_api_types::spec::SsoMode::Login,
      user_header: (sso.mode
        == wharf_api_types::spec::SsoMode::Header)
        .then(|| {
          sso.header.clone().unwrap_or_else(|| "Remote-User".into())
        }),
      trusted: if sso.trust_internal {
        crate::gate::trusted_ranges(net, &gw_spec.server)
      } else {
        vec![]
      },
      login,
      core,
      skip_paths: sso.skip_paths.clone(),
      takeover: sso.login.as_ref().and_then(|login| {
        login.takeover.clone().map(|takeover| {
          (takeover, login.entry.as_deref().unwrap_or("/").into())
        })
      }),
      share_mode: None,
    })
  } else if route.spec.uses_share_gate() {
    let login_url = net.gate_login.as_ref().filter(|u| {
      u.starts_with("https://") || u.starts_with("http://")
    });
    let same_gw_core = login_url
      .and_then(|u| reqwest::Url::parse(u).ok())
      .and_then(|u| u.host_str().map(str::to_string))
      .and_then(|h| world.routes.get(&h))
      .filter(|r| world.route_gateways(&r.spec).contains(&name))
      .map(|r| {
        world.route_upstream(net, gw_spec, &r.spec.hostname, &r.spec)
      })
      .transpose()?
      .map(|u| format!("http://{u}"));
    let core_opt = same_gw_core
      .or_else(|| gate_core_direct(net, &gw_spec.server))
      .or_else(|| login_url.cloned());
    let core = match core_opt {
      Some(c) => c,
      None if !mode.is_strict() => {
        gate_login_missing = true;
        String::new()
      }
      None => {
        return Err(
          ApiError::invalid(
            "找不到控制面地址，无法启用临时分享访问密码或次数限制",
          )
          .with_hint(
            "给控制面加一个域名，或让网关所在机器与控制面连通",
          ),
        );
      }
    };
    let login = login_url.cloned().unwrap_or_else(|| core.clone());
    let mode_kind = if route.spec.share_pin_hash.is_some() {
      render::ShareGateMode::Pin
    } else {
      render::ShareGateMode::Count
    };
    Some(render::Gate {
      public: false,
      site_endpoints: true,
      app_login: false,
      user_header: None,
      trusted: vec![],
      login,
      core,
      skip_paths: vec![],
      takeover: None,
      share_mode: Some(mode_kind),
    })
  } else {
    None
  };
  let mut bearer_issuer_missing = false;
  let bearer = if gw_spec.kind == GatewayKind::Caddy
    && let Some(bearer_spec) = route.spec.oidc_bearer.as_ref()
  {
    let issuer = match net
      .gate_login
      .as_ref()
      .map(|u| u.trim_end_matches('/'))
      .filter(|u| u.starts_with("https://"))
    {
      Some(issuer) => match reqwest::Url::parse(issuer) {
        Ok(url) => {
          if url.host_str() == Some(host)
            || crate::gate::is_core_host(world, net, host)
          {
            return Err(ApiError::invalid(
              "控制面自己的域名不能开启 API 令牌代换",
            ));
          }
          issuer.to_string()
        }
        Err(_) if !mode.is_strict() => {
          bearer_issuer_missing = true;
          String::new()
        }
        Err(_) => {
          return Err(ApiError::invalid(
            "控制面还没有公网 HTTPS 域名，开不了 API 令牌代换",
          ));
        }
      },
      None if !mode.is_strict() => {
        bearer_issuer_missing = true;
        String::new()
      }
      None => {
        return Err(
          ApiError::invalid(
            "控制面还没有公网 HTTPS 域名，开不了 API 令牌代换",
          )
          .with_hint("先给控制面加一个 HTTPS 域名"),
        );
      }
    };
    let resource =
      wharf_api_types::spec::route_url(host, Some(gw_spec));
    if let SiteBuildMode::Render { bearer_files, .. } = &mut mode {
      bearer_files.push(BearerFileRef {
        host: host.to_string(),
        clients: bearer_spec.clients.clone(),
      });
    }
    Some(render::BearerGate {
      issuer,
      resource,
      jwks_file: "/etc/caddy/bearer/jwks.json".to_string(),
      keys_file: format!("/etc/caddy/bearer/{host}.json"),
      passthrough: bearer_spec.passthrough,
    })
  } else {
    None
  };
  let need_internal_ranges = route.spec.internal
    || !route.spec.internal_paths.is_empty()
    || route.spec.mask_5xx;
  let allow_ips_configured = !route.spec.allow_ips.is_empty();
  let allow_ips = if allow_ips_configured {
    let leases = net.ip_acl.leases_for_route(host);
    crate::ip_acl::resolve_allow_ips(
      &route.spec.allow_ips,
      &net.public_ip,
      &leases,
    )
  } else {
    vec![]
  };
  let auth = if route.spec.auth {
    net.auth_for(host).cloned().or_else(|| {
      auth_secret_missing.then(|| render::BasicAuth {
        user: String::new(),
        hash: String::new(),
      })
    })
  } else {
    None
  };
  let inject = render::inject::build_site_inject(
    world,
    net,
    name,
    gw_spec,
    host,
    &route.spec,
    gate.as_ref().map(|g| g.core.as_str()),
    gate_core_direct(net, &gw_spec.server),
  )?;
  Ok(BuiltRouteSite {
    site: render::Site {
      protection,
      gate,
      bearer,
      inject,
      core_route: crate::gate::is_core_host(world, net, host),
      wildcard: false,
      internal: route.spec.internal,
      internal_ranges: if need_internal_ranges {
        crate::source_trust::internal_route_ranges(
          net,
          &gw_spec.server,
        )
      } else {
        vec![]
      },
      expires_at: route.spec.expires_at,
      dns: site_dns,
      tls_cert,
      rate_limit: route.spec.rate_limit,
      block_scanners: route.spec.block_scanners,
      custom: if route.spec.snippets.is_empty() {
        route.spec.caddy.clone().filter(|c| !c.trim().is_empty())
      } else {
        let imports = route
          .spec
          .snippets
          .iter()
          .map(|key| format!("import wharf_user_{key}"))
          .collect::<Vec<_>>()
          .join("\n");
        Some(
          match route
            .spec
            .caddy
            .as_deref()
            .filter(|c| !c.trim().is_empty())
          {
            Some(custom) => format!("{imports}\n{custom}"),
            None => imports,
          },
        )
      },
      redirect: None,
      redirect_status: None,
      default_path: route.spec.default_path.clone(),
      path_redirects: route.spec.path_redirects.clone(),
      deny_paths: route.spec.deny_paths.clone(),
      deny_status: route.spec.deny_status,
      headers: route.spec.headers.clone(),
      allow_ips,
      allow_ips_configured,
      banned_ips,
      internal_paths: route.spec.internal_paths.clone(),
      allow_methods: route.spec.allow_methods.clone(),
      allow_referers: route.spec.allow_referers.clone(),
      security_headers: route.spec.security_headers,
      noindex: route.spec.noindex,
      error_page: route
        .spec
        .error_page
        .clone()
        .filter(|p| !p.trim().is_empty()),
      error_page_404: route
        .spec
        .error_page_404
        .clone()
        .filter(|p| !p.trim().is_empty()),
      disabled: false,
      offline: false,
      offline_page: None,
      upstream_protocol: route.spec.upstream_protocol,
      upstream_tls_insecure: route.spec.upstream_tls_insecure,
      upstream_backups: route.spec.upstream_backups.clone(),
      upstream_retry: route.spec.upstream_retry.clone(),
      max_in_flight: route.spec.max_in_flight,
      profile: route.spec.profile,
      max_body_mb: route.spec.max_body_mb,
      upstream_timeout_secs: route.spec.upstream_timeout_secs,
      compress: route.spec.compress,
      cache_static: route.spec.cache_static,
      mask_5xx: route.spec.mask_5xx,
      well_known: route.spec.well_known.clone(),
      cors: route.spec.cors.clone(),
      paths,
      auth,
      hostname: host.to_string(),
      upstream: world.route_upstream(
        net,
        gw_spec,
        host,
        &route.spec,
      )?,
    },
    auth_secret_missing,
    gate_login_missing,
    bearer_issuer_missing,
  })
}

fn gateway_render_inner(
  world: &World,
  net: &Net,
  name: &str,
  fill: render::CaddyFill<'_>,
  include_acme_url: bool,
) -> Result<GatewayRender, ApiError> {
  let gateway = world.gateways.get(name).ok_or_else(|| {
    ApiError::not_found(format!("网关 {name} 不存在"))
  })?;
  let mut sites = Vec::new();
  let mut custom_certs_map: BTreeMap<String, (String, String)> =
    BTreeMap::new();
  let mut bearer_files: Vec<BearerFileRef> = Vec::new();
  let caddy_tls_on = gateway.spec.kind == GatewayKind::Caddy
    && gateway.spec.tls != GatewayTls::Off;
  if caddy_tls_on
    && let (Some(cert), Some(key)) =
      (&gateway.spec.tls_cert, &gateway.spec.tls_key)
  {
    custom_certs_map.insert(
      gateway_cert_stem().into(),
      (cert.clone(), key.clone()),
    );
  }
  for (host, route) in &world.routes {
    if !world.route_gateways(&route.spec).contains(&name) {
      continue;
    }
    let built = build_route_site_inner(
      world,
      net,
      (name, &gateway.spec),
      host,
      route,
      SiteBuildMode::Render {
        custom_certs: &mut custom_certs_map,
        bearer_files: &mut bearer_files,
      },
    )?;
    sites.push(built.site);
  }
  sites.sort_by(|a, b| a.hostname.cmp(&b.hostname));
  let mut needs_acme_dns = false;
  let needs_link_cert = gateway.spec.kind == GatewayKind::Caddy
    && crate::link::caddy_site(world, net, name, &gateway.spec)?;
  let mut forwards: Vec<render::Layer4Render> = Vec::new();
  let mut tunnel_rules = Vec::new();
  let (compose, config) = match gateway.spec.kind {
    GatewayKind::Caddy => {
      let gw_bans = net.ip_acl.banned_for_gateway(name);
      for f in &gateway.spec.layer4 {
        let upstream = if let Some(up) = &f.upstream {
          up.clone()
        } else if let Some(svc) = &f.service {
          let port = world
            .service_port(svc, f.port.as_deref())
            .ok_or_else(|| {
              ApiError::invalid(format!(
                "入口 {name} 的四层转发 {}：找不到服务 {svc} 的端口",
                f.listen
              ))
            })?;
          render::upstream(
            world,
            net,
            &gateway.spec,
            svc,
            port,
            wharf_api_types::spec::LinkMode::Auto,
          )?
        } else {
          return Err(ApiError::invalid(format!(
            "入口 {name} 的四层转发 {}：服务和上游二选一",
            f.listen
          )));
        };
        let allow_ips_configured = !f.allow_ips.is_empty();
        let allow_ips = if allow_ips_configured {
          let leases =
            net.ip_acl.leases_for_layer4(name, f.udp, f.listen);
          crate::ip_acl::resolve_allow_ips(
            &f.allow_ips,
            &net.public_ip,
            &leases,
          )
        } else {
          vec![]
        };
        forwards.push(render::Layer4Render {
          udp: f.udp,
          proxy_protocol: f.proxy_protocol,
          tls_host: f.tls_host.clone(),
          listen: f.listen,
          upstream,
          allow_ips_configured,
          allow_ips,
          banned_ips: gw_bans.clone(),
        });
      }
      forwards.sort_by_key(|f| (f.udp, f.listen));
      let mut caddy_sites = sites.clone();
      for zone in &gateway.spec.wildcard {
        let host = format!("*.{zone}");
        if caddy_sites.iter().any(|s| s.hostname == host) {
          continue;
        }
        caddy_sites.push(render::Site {
          hostname: host,
          wildcard: true,
          dns: (gateway.spec.tls == GatewayTls::Auto)
            .then(|| zone.clone()),
          ..Default::default()
        });
      }
      for host in forwards
        .iter()
        .filter_map(|forward| forward.tls_host.as_deref())
      {
        if caddy_sites.iter().any(|site| {
          site.hostname == host
            || site.hostname.strip_prefix("*.").is_some_and(
              |suffix| {
                host
                  .split_once('.')
                  .is_some_and(|(_, zone)| suffix == zone)
              },
            )
        }) {
          continue;
        }
        caddy_sites.push(render::Site {
          hostname: host.to_string(),
          wildcard: true,
          dns: (gateway.spec.tls == GatewayTls::Auto
            && gateway.spec.acme_challenge
              == wharf_api_types::spec::AcmeChallenge::Dns)
            .then(|| host.to_string()),
          ..Default::default()
        });
      }
      needs_acme_dns = caddy_sites.iter().any(|s| s.dns.is_some());
      let resolved_acme_url = if include_acme_url && needs_acme_dns {
        acme_dns_url_for(world, net, name, &caddy_sites)
      } else {
        None
      };
      (
        render::gateway_compose(name, &gateway.spec),
        render::caddyfile_with_layer4(
          name,
          &gateway.spec,
          &caddy_sites,
          &forwards,
          needs_link_cert,
          net.gate_public.as_deref(),
          &crate::source_trust::gateway_trusted_proxies(
            world,
            net,
            &gateway.spec,
            &net.cloudflare_ips,
          ),
          render::CaddyFill {
            acme_dns_url: resolved_acme_url.as_deref(),
            gate_prev_public: net.gate_prev_public.as_deref(),
            ..fill
          },
        ),
      )
    }
    GatewayKind::CloudflareTunnel => {
      tunnel_rules =
        crate::tunnel::ingress_rules(world, &gateway.spec, &sites)?;
      (
        render::tunnel_compose(name, &gateway.spec, None),
        serde_json::to_string_pretty(&tunnel_rules)
          .unwrap_or_default(),
      )
    }
  };
  let custom_certs: Vec<CustomCertRef> = custom_certs_map
    .into_iter()
    .map(|(stem, (cert_secret, key_secret))| CustomCertRef {
      stem,
      cert_secret,
      key_secret,
    })
    .collect();
  let mut secret_hash_tags = Vec::new();
  for cert in &custom_certs {
    let c = net
      .gateway_secrets
      .get(&cert.cert_secret)
      .map_or("missing", String::as_str);
    let k = net
      .gateway_secrets
      .get(&cert.key_secret)
      .map_or("missing", String::as_str);
    secret_hash_tags
      .push((format!("cert:{}", cert.stem), format!("{c}:{k}")));
  }
  if !bearer_files.is_empty() {
    let jwks = net.oidc_jwks_hash.as_deref().unwrap_or("missing");
    secret_hash_tags.push(("bearer:jwks".into(), jwks.into()));
    for bf in &bearer_files {
      for (client_id, secret_name) in &bf.clients {
        let h = net
          .gateway_secrets
          .get(secret_name)
          .map_or("missing", String::as_str);
        secret_hash_tags.push((
          format!("bearer:{}:{client_id}", bf.host),
          h.into(),
        ));
      }
    }
  }
  if gateway.spec.kind == GatewayKind::Caddy
    && gateway.spec.tls == GatewayTls::Auto
    && let Some(ca) = &gateway.spec.acme_ca
    && let (Some(kid), Some(hmac)) =
      (&ca.eab_kid_secret, &ca.eab_hmac_secret)
  {
    let k = net
      .gateway_secrets
      .get(kid)
      .map_or("missing", String::as_str);
    let h = net
      .gateway_secrets
      .get(hmac)
      .map_or("missing", String::as_str);
    secret_hash_tags.push(("eab".into(), format!("{k}:{h}")));
  }
  let link_tag =
    needs_link_cert.then(|| match net.link_certs.get(name) {
      Some(cert)
        if !crate::link_cert::needs_renew(
          cert.expires_at,
          chrono::Utc::now(),
        ) =>
      {
        cert.fingerprint.as_str()
      }
      Some(_) => "renew",
      None => "pending",
    });
  let config_hash =
    gateway_config_hash(&config, link_tag, &secret_hash_tags);
  Ok(GatewayRender {
    compose_hash: render::hash(&compose),
    config_hash,
    compose,
    config,
    sites,
    tunnel_rules,
    forwards: forwards
      .into_iter()
      .map(|f| (f.udp, f.listen, f.upstream))
      .collect(),
    needs_acme_dns,
    needs_link_cert,
    custom_certs,
    bearer_files,
    secret_hash_tags,
    extra_files: gateway
      .spec
      .extra_d
      .iter()
      .map(|(key, content)| {
        (
          format!("extra.d/wharf-managed/{key}.caddy"),
          content.clone(),
        )
      })
      .collect(),
  })
}

/// 查询一台服务器上若干 project 的现状。
pub async fn project_status(
  hub: &crate::hub::Hub,
  server: &str,
  projects: Vec<String>,
  timeout: Duration,
) -> Result<BTreeMap<String, ProjectState>, ApiError> {
  project_status_with_links(hub, server, projects, timeout, false)
    .await
}

pub(crate) async fn project_status_with_links(
  hub: &crate::hub::Hub,
  server: &str,
  projects: Vec<String>,
  timeout: Duration,
  include_links: bool,
) -> Result<BTreeMap<String, ProjectState>, ApiError> {
  let states: Vec<ProjectState> = hub
    .call(
      server,
      wharf_api_types::agent::AgentOp::ProjectStatus {
        projects,
        include_links,
      },
      timeout,
      None,
      &tokio_util::sync::CancellationToken::new(),
    )
    .await?;
  Ok(states.into_iter().map(|s| (s.project.clone(), s)).collect())
}

pub(crate) async fn read_legacy_acme_dns_hash(
  hub: &crate::hub::Hub,
  server: &str,
  project: &str,
) -> Option<String> {
  use wharf_api_types::agent::{
    AgentOp, TaskHow, TaskRunJob, TaskRunResult,
  };
  // 只在 Caddy 容器内读取回调地址的指纹，避免传输完整配置。
  let result: TaskRunResult = hub
    .call(
      server,
      AgentOp::TaskRun(TaskRunJob {
        workload_no_proxy: None,
        limits: None,
        name: "gateway-acme-hash".into(),
        how: TaskHow::Exec {
          cancellable: false,
          env: BTreeMap::new(),
          project: project.into(),
          service: Some("caddy".into()),
          command: r#"url=$(awk '$1 == "server_url" && $2 ~ /\/agent\/acme-dns$/ {print $2; exit}' /etc/caddy/Caddyfile) && [ -n "$url" ] && printf '%s' "$url" | sha256sum"#.into(),
        },
        input: None,
        network_host: false,
        out_dir: false,
        wait_for_deps: false,
        run_id: None,
        artifacts_max_bytes: None,
        artifacts_keep: None,
        timeout_secs: 5,
        pull: PullPolicy {
          mirrors: BTreeMap::new(),
          mirrors_only: false,
          attempt_timeout_secs: PULL_ATTEMPT_SECS,
          git_proxy: None,
          github_mirror: None,
          registry_proxy: None,
          creds: BTreeMap::new(),
        },
      }),
      Duration::from_secs(10),
      None,
      &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .ok()?;
  let hash = result.output.split_whitespace().next()?;
  (result.exit_code == Some(0)
    && hash.len() == 64
    && hash.bytes().all(|b| b.is_ascii_hexdigit()))
  .then(|| hash.to_string())
}

pub fn provider_error(e: ProviderError) -> ApiError {
  provider_error_for("cloudflare", e)
}

pub fn provider_failure(kind: &str, err: ApiError) -> ApiError {
  let service = match kind {
    "cloudflare" => "Cloudflare",
    _ => return err,
  };
  crate::external_status::failure(err, service)
}

pub fn provider_error_for(kind: &str, e: ProviderError) -> ApiError {
  e.log("dns");
  let hint = match e.code {
    code::AUTH_FAILED if kind != "cloudflare" => {
      Some("检查账号凭据是否有效以及是否具备 DNS 读写权限")
    }
    code::PROVIDER_REJECTED if kind != "cloudflare" => {
      Some("检查凭据是否有效或到 DNS 服务商控制台确认记录冲突")
    }
    code::AUTH_FAILED => Some(
      "检查 Cloudflare token 权限：Zone → DNS → Edit，Zone → Zone → Read；Workers / Pages 还要 Account → Workers Scripts → Edit、Account → Cloudflare Pages → Edit、Zone → Workers Routes → Edit",
    ),
    code::PROVIDER_REJECTED => Some(
      "检查 token 是否完整复制、是否已过期或被删除；DNS 记录冲突时到 Cloudflare 面板确认",
    ),
    code::ZONE_NOT_FOUND => {
      Some("执行 wharf ops account discover <account> 重新发现 zone")
    }
    code::RATE_LIMITED
    | code::PROVIDER_UNAVAILABLE
    | code::TIMEOUT => Some("稍后重试"),
    _ => None,
  };
  let mut err = ApiError::new(
    ErrorCode::Provider,
    format!("{}（{}）", e.message, e.code),
  );
  if let Some(hint) = hint {
    err = err.with_hint(hint);
  }
  provider_failure(kind, err)
}

pub fn is_dns_account_kind(kind: &str) -> bool {
  #[cfg(test)]
  if kind == "must-not-call" || test_dns::is_registered(kind) {
    return true;
  }
  wharf_providers::factory(kind).is_some_and(|f| f.caps.dns)
}

fn is_deploy_account_kind(kind: &str) -> bool {
  is_dns_account_kind(kind)
    || wharf_providers::factory(kind)
      .is_some_and(|f| f.caps.tunnel || f.caps.edge)
}

#[cfg(test)]
pub(crate) mod test_dns {
  use super::*;
  use std::sync::{LazyLock, Mutex};

  type Key = (String, String, String);
  type Build = Box<dyn Fn() -> Box<dyn DnsProvider> + Send + Sync>;
  static PROVIDERS: LazyLock<Mutex<BTreeMap<Key, Build>>> =
    LazyLock::new(Default::default);

  pub struct Guard(Key);

  impl Drop for Guard {
    fn drop(&mut self) {
      PROVIDERS.lock().unwrap().remove(&self.0);
    }
  }

  pub fn register(
    kind: &str,
    name: &str,
    token: &str,
    dns: impl DnsProvider + Clone + 'static,
  ) -> Guard {
    let key = (kind.to_owned(), name.to_owned(), token.to_owned());
    let old = PROVIDERS
      .lock()
      .unwrap()
      .insert(key.clone(), Box::new(move || Box::new(dns.clone())));
    assert!(old.is_none());
    Guard(key)
  }

  pub(super) fn is_registered(kind: &str) -> bool {
    PROVIDERS.lock().unwrap().keys().any(|(k, _, _)| k == kind)
  }

  pub(super) fn get(a: &AccountRow) -> Option<Box<dyn DnsProvider>> {
    PROVIDERS
      .lock()
      .unwrap()
      .get(&(a.kind.clone(), a.name.clone(), a.token.clone()))
      .map(|build| build())
  }
}

pub fn dns_provider(
  account: &AccountRow,
) -> Result<Box<dyn DnsProvider>, ApiError> {
  #[cfg(test)]
  if let Some(provider) = test_dns::get(account) {
    return Ok(provider);
  }
  let factory =
    wharf_providers::factory(&account.kind).ok_or_else(|| {
      ApiError::internal(format!("不支持的厂商类型 {}", account.kind))
    })?;
  (factory.build)(Credentials {
    name: account.name.clone(),
    token: account.token.clone(),
    zones: account.zones.clone(),
  })
  .map_err(|e| provider_error_for(&account.kind, e))?
  .dns
  .ok_or_else(|| {
    ApiError::internal(format!("账号 {} 不支持 DNS", account.name))
  })
}

pub fn tunnel_provider(
  account: &AccountRow,
) -> Result<Box<dyn wharf_providers::TunnelProvider>, ApiError> {
  #[cfg(test)]
  if test_dns::get(account).is_some() {
    return Err(ApiError::invalid("内存 DNS 账号不访问远端隧道"));
  }
  let factory =
    wharf_providers::factory(&account.kind).ok_or_else(|| {
      ApiError::internal(format!("不支持的厂商类型 {}", account.kind))
    })?;
  (factory.build)(Credentials {
    name: account.name.clone(),
    token: account.token.clone(),
    zones: account.zones.clone(),
  })
  .map_err(provider_error)?
  .tunnel
  .ok_or_else(|| {
    ApiError::invalid(format!("账号 {} 不支持隧道", account.name))
  })
}

pub fn edge_provider(
  account: &AccountRow,
) -> Result<Box<dyn wharf_providers::EdgeProvider>, ApiError> {
  let factory =
    wharf_providers::factory(&account.kind).ok_or_else(|| {
      ApiError::internal(format!("不支持的厂商类型 {}", account.kind))
    })?;
  (factory.build)(Credentials {
    name: account.name.clone(),
    token: account.token.clone(),
    zones: account.zones.clone(),
  })
  .map_err(provider_error)?
  .edge
  .ok_or_else(|| {
    ApiError::invalid(format!(
      "账号 {} 不支持 Workers / Pages",
      account.name
    ))
  })
}

/// 厂商调用的总超时（客户端自己也有单次请求超时）。
pub async fn with_timeout<T>(
  what: &str,
  fut: impl std::future::Future<Output = Result<T, ProviderError>>,
) -> Result<T, ApiError> {
  with_timeout_for("cloudflare", what, fut).await
}

pub async fn with_timeout_for<T>(
  kind: &str,
  what: &str,
  fut: impl std::future::Future<Output = Result<T, ProviderError>>,
) -> Result<T, ApiError> {
  match tokio::time::timeout(Duration::from_secs(90), fut).await {
    Ok(result) => result.map_err(|e| provider_error_for(kind, e)),
    Err(_) => Err(provider_failure(
      kind,
      ApiError::new(
        ErrorCode::Timeout,
        format!("{what} 超过 90 秒没有完成"),
      ),
    )),
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use super::*;
  use crate::{
    render::Net,
    world::{ServerRow, ServiceRow, World},
  };

  fn world(host_port: u16) -> World {
    let spec = serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": {"image": "nginx:1"},
      "ports": [{"name": "http", "container": 80}],
    }))
    .unwrap();
    let mut world = World::default();
    world.servers.insert(
      "s1".to_string(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    world.services.insert(
      "app".to_string(),
      ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        instance_id: "svc_fixture".into(),
        spec,
        host_ports: BTreeMap::from([("http".to_string(), host_port)]),
        import: None,
        pins: BTreeMap::new(),
        commit: None,
        version: 1,
      },
    );
    world
  }

  #[test]
  fn pull_policy_renders_encoded_mirror_credentials() {
    let server = ServerRow {
      settings: serde_json::from_value(serde_json::json!({
        "registry_mirrors": {"docker.io": ["https://registry.example.test/[[url:K]]/[[b64:K]]"]},
        "github_mirror": "https://git.example.test/[[json:K]]",
      })).unwrap(),
      version: 1,
    };
    let secrets =
      BTreeMap::from([("K".into(), "p@s#1\n\"\\".into())]);
    let pull = pull_policy_with_secrets(&server, &secrets).unwrap();
    assert_eq!(
      pull.mirrors["docker.io"],
      [
        "https://registry.example.test/p%40s%231%0A%22%5C/cEBzIzEKIlw="
      ]
    );
    assert_eq!(
      pull.github_mirror.as_deref(),
      Some(r#"https://git.example.test/p@s#1\n\"\\"#)
    );
  }

  #[test]
  fn legacy_image_and_compose_bytes_and_hash_are_unchanged() {
    let mut w = world(21000);
    let secrets = BTreeMap::from([("KEY".into(), "ok123".into())]);
    let net = Net::default();
    w.services
      .get_mut("app")
      .unwrap()
      .spec
      .env
      .insert("KEY".into(), "[[KEY]]".into());
    let legacy_image = concat!(
      "# 由 Wharf 生成，不要手改。\n",
      "name: app\nservices:\n  app:\n    image: nginx:1\n",
      "    restart: unless-stopped\n    environment:\n      KEY: ok123\n",
      "    ports:\n    - 127.0.0.1:21000:80\n",
      "    labels:\n      wharf.service: app\n",
    );
    assert_eq!(
      service_resolved(&w, &net, "app", &secrets).unwrap(),
      (legacy_image.to_string(), render::hash(legacy_image)),
    );

    let raw = "# 注释\nservices:\n  app:\n    image: nginx:1\n    environment:\n      KEY: [[KEY]] # 保留格式\n";
    let spec = &mut w.services.get_mut("app").unwrap().spec;
    spec.env.clear();
    spec.source = serde_json::from_value(
      serde_json::json!({"compose": {"content": raw}}),
    )
    .unwrap();
    let before = serde_json::to_value(&*spec).unwrap();
    let mut legacy = before.clone();
    let object = legacy.as_object_mut().unwrap();
    for key in [
      "wait_for",
      "wait_for_timeout_secs",
      "restart_schedule",
      "extra_logs",
    ] {
      assert!(object.remove(key).is_none());
    }
    let restored: wharf_api_types::spec::ServiceSpec =
      serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(serde_json::to_value(restored).unwrap(), legacy);
    assert!(
      legacy.get("tags").is_none()
        && legacy.get("crash_guard").is_none()
    );
    spec.tags.insert("试验".into());
    spec.crash_guard = true;
    let legacy_compose = raw.replace("[[KEY]]", "ok123");
    let legacy_hash = render::hash(&legacy_compose);
    assert_eq!(
      service_resolved(&w, &net, "app", &secrets).unwrap(),
      (legacy_compose, legacy_hash),
    );
  }

  #[test]
  fn stored_flow_compose_with_anchors_keeps_resolved_bytes_and_hash()
  {
    let mut w = world(21000);
    let raw = concat!(
      "# 注释和流式写法\n",
      "x-base: &b {image: nginx:1, environment: {PASS: \"[[json:K]]\"}}\n",
      "services: {app: {<<: *b}}\n",
    );
    w.services.get_mut("app").unwrap().spec.source =
      serde_json::from_value(
        serde_json::json!({"compose": {"content": raw}}),
      )
      .unwrap();
    let expected = raw.replace("[[json:K]]", r#"a\"b'c"#);
    assert_eq!(
      service_resolved(
        &w,
        &Net::default(),
        "app",
        &BTreeMap::from([("K".into(), "a\"b'c".into())])
      )
      .unwrap(),
      (expected.clone(), render::hash(&expected)),
    );
  }

  #[test]
  fn image_secret_file_is_private_to_resolved_compose_and_trial() {
    let mut w = world(21000);
    let spec = &mut w.services.get_mut("app").unwrap().spec;
    spec.source =
      wharf_api_types::spec::Source::Image("postgres:16".into());
    spec.env.insert(
      "POSTGRES_PASSWORD_FILE".into(),
      "[[FILE:PG_PASS]]".into(),
    );
    let secrets =
      BTreeMap::from([("PG_PASS".into(), "p$ss\"1[[@app]]".into())]);
    let net = Net::default();
    let (out, _) =
      service_resolved(&w, &net, "app", &secrets).unwrap();
    let trial = service_trial(&w, &net, "app", &secrets).unwrap();
    for out in [out, trial] {
      let doc: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&out).unwrap();
      let app = &doc["services"]["app"];
      let mount = &app["configs"][0];
      let id = mount["source"].as_str().unwrap();
      let suffix = id.strip_prefix("wharf-secret-PG_PASS-").unwrap();
      assert_eq!(suffix.len(), 12);
      assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
      assert_eq!(doc["configs"][id]["content"], "p$$ss\"1[[@app]]");
      assert_eq!(mount["target"], "/run/wharf-secrets/PG_PASS");
      assert!(mount.get("mode").is_none());
      assert_eq!(
        app["environment"]["POSTGRES_PASSWORD_FILE"],
        "/run/wharf-secrets/PG_PASS"
      );
    }
    let template = service_template(&w, &net, "app").unwrap();
    assert!(template.contains("[[FILE:PG_PASS]]"));
    assert!(!template.contains("configs:"));
    assert!(!template.contains("p$ss"));
  }

  #[test]
  fn compose_secret_file_mounts_and_hash_follow_each_container() {
    let mut w = world(21000);
    let spec = &mut w.services.get_mut("app").unwrap().spec;
    let raw = concat!(
      "services:\n",
      "  db:\n    image: postgres:16\n    environment:\n      PASS_FILE: [[FILE:PG_PASS]]\n",
      "  app:\n    image: nginx:1\n    environment:\n      KEY_FILE: \"[[FILE:API_KEY]]\"\n",
    );
    spec.source = serde_json::from_value(
      serde_json::json!({"compose": {"content": raw}}),
    )
    .unwrap();
    let net = Net::default();
    let resolved = |db_key: &str| {
      let secrets = BTreeMap::from([
        ("PG_PASS".into(), db_key.into()),
        ("API_KEY".into(), "fixture-app".into()),
      ]);
      let (out, hash) =
        service_resolved(&w, &net, "app", &secrets).unwrap();
      (
        serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&out)
          .unwrap(),
        hash,
      )
    };
    let (before, hash) = resolved("fixture-before");
    let (after, new_hash) = resolved("fixture-after");
    assert_ne!(hash, new_hash);
    for (container, secret) in [("db", "PG_PASS"), ("app", "API_KEY")]
    {
      let body = &before["services"][container];
      let mounts = body["configs"].as_sequence().unwrap();
      assert_eq!(mounts.len(), 1);
      assert_eq!(
        mounts[0]["target"].as_str().unwrap(),
        format!("/run/wharf-secrets/{secret}")
      );
    }
    assert_ne!(
      before["services"]["db"]["configs"][0]["source"],
      after["services"]["db"]["configs"][0]["source"],
    );
    assert_eq!(before["services"]["app"], after["services"]["app"]);
  }

  #[test]
  fn compose_secret_file_checks_inherited_configs_and_each_reference()
  {
    let mut w = world(21000);
    let net = Net::default();
    let secrets =
      BTreeMap::from([("PG_PASS".into(), "fixture-value".into())]);
    let raw = concat!(
      "x-base: &base\n",
      "  environment:\n    PASS_FILE: [[FILE:PG_PASS]]\n",
      "  configs:\n    - source: fixture\n      target: /etc/fixture\n",
      "x-derived: &derived\n  <<: *base\n",
      "services:\n  app:\n    <<: *derived\n    image: nginx:1\n",
      "configs:\n  fixture:\n    content: fixture\n",
    );
    let mut resolve = |raw: &str| {
      w.services.get_mut("app").unwrap().spec.source =
        serde_json::from_value(
          serde_json::json!({"compose": {"content": raw}}),
        )
        .unwrap();
      service_resolved(&w, &net, "app", &secrets)
    };
    let (out, _) = resolve(raw).unwrap();
    let doc: serde_yaml_ng::Value =
      serde_yaml_ng::from_str(&out).unwrap();
    let mounts =
      doc["services"]["app"]["configs"].as_sequence().unwrap();
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0]["target"], "/etc/fixture");
    assert_eq!(mounts[1]["target"], "/run/wharf-secrets/PG_PASS");

    for alias in [
      "/run/wharf-secrets//PG_PASS",
      "/run/wharf-secrets/./PG_PASS",
      "/run/wharf-secrets/../wharf-secrets/PG_PASS",
    ] {
      let error =
        resolve(&raw.replace("/etc/fixture", alias)).unwrap_err();
      assert_eq!(
        error.message,
        "服务 app 的容器 app 已有重复的挂载目标 /run/wharf-secrets/PG_PASS",
      );
    }
    let orphan = format!("{raw}x-extra: [[FILE:PG_PASS]]\n");
    assert_eq!(
      resolve(&orphan).unwrap_err().message,
      "[[FILE:...]] 只能写在 services 下的容器配置里",
    );
  }

  #[test]
  fn service_volume_rejects_normalized_secret_directory() {
    let mut w = world(21000);
    w.services.get_mut("app").unwrap().spec.volumes.push(
      wharf_api_types::spec::VolumeSpec {
        from_service: None,
        owner: None,
        host_path: None,
        read_only: false,
        name: "data".into(),
        target: "/run/fixture/../wharf-secrets//PG_PASS".into(),
      },
    );
    assert!(
      w.validate()
        .unwrap_err()
        .message
        .contains(render::SECRET_FILE_DIR)
    );
  }

  #[test]
  fn config_file_secret_is_mounted_once_and_reserves_its_directory() {
    let mut w = world(21000);
    let spec = &mut w.services.get_mut("app").unwrap().spec;
    spec
      .env
      .insert("PASSWORD_FILE".into(), "[[FILE:DB_PASS]]".into());
    spec.files.push(wharf_api_types::spec::FileSpec {
      file: None,
      path: "/etc/app/conf.toml".into(),
      content: "pass_file = \"[[FILE:DB_PASS]]\"\n".into(),
      raw: false,
      init_only: false,
      mode: None,
      owner: None,
      on_change: None,
    });
    let net = Net::default();
    let secrets =
      BTreeMap::from([("DB_PASS".into(), "fixture-db".into())]);
    let (out, _) =
      service_resolved(&w, &net, "app", &secrets).unwrap();
    let doc: serde_yaml_ng::Value =
      serde_yaml_ng::from_str(&out).unwrap();
    let mounts =
      doc["services"]["app"]["configs"].as_sequence().unwrap();
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[1]["target"], "/run/wharf-secrets/DB_PASS");
    let id = mounts[0]["source"].as_str().unwrap();
    assert_eq!(
      doc["configs"][id]["content"],
      "pass_file = \"/run/wharf-secrets/DB_PASS\"\n"
    );
    w.services.get_mut("app").unwrap().spec.files[0].path =
      "/run/wharf-secrets/DB_PASS".into();
    let error = w.validate().unwrap_err();
    assert!(error.message.contains("/run/wharf-secrets/"));
    assert!(error.hint.unwrap().contains("换其他路径"));
  }

  fn fingerprint(compose: &str, config: &str) -> String {
    GatewayRender {
      compose: compose.to_string(),
      compose_hash: render::hash(compose),
      config: config.to_string(),
      config_hash: render::hash(config),
      sites: Vec::new(),
      tunnel_rules: Vec::new(),
      forwards: Vec::new(),
      needs_acme_dns: false,
      needs_link_cert: false,
      custom_certs: Vec::new(),
      bearer_files: Vec::new(),
      secret_hash_tags: Vec::new(),
      extra_files: BTreeMap::new(),
    }
    .fingerprint()
  }

  #[test]
  fn service_hash_follows_the_rendered_compose() {
    let net = Net::default();
    let secrets = BTreeMap::new();
    let same = world(21000);
    let moved = world(21001);
    let hash = |w: &World| {
      service_resolved(w, &net, "app", &secrets).unwrap().1
    };
    assert_eq!(hash(&same), hash(&same));
    assert_ne!(hash(&same), hash(&moved));
  }

  #[test]
  fn existing_ipv6_reference_keeps_its_deployed_hash() {
    let mut world = world(21000);
    world
      .services
      .get_mut("app")
      .unwrap()
      .spec
      .env
      .insert("APP_HOST".into(), "[[@app:host]]".into());
    let mut net = Net::default();
    net.private.insert(
      "s1".into(),
      wharf_api_types::spec::PrivateAddr {
        ip: "2001:db8::1".into(),
        network: wharf_api_types::spec::PrivateNetwork::Overlay,
      },
    );
    let secrets = BTreeMap::new();
    let (_, legacy) =
      resolve_service(&world, &net, "app", &secrets, true).unwrap();
    let (_, new) =
      service_resolved(&world, &net, "app", &secrets).unwrap();
    assert_ne!(legacy, new);
    assert_eq!(
      service_hash(&world, &net, "app", &secrets, Some(&legacy))
        .unwrap(),
      legacy
    );
    assert_eq!(
      service_hash(&world, &net, "app", &secrets, None).unwrap(),
      new
    );
  }

  #[tokio::test]
  async fn old_services_and_old_agent_stay_unchanged_in_global_plan()
  {
    use serde_json::json;
    use wharf_api_types::{agent::AgentOp, plan::PlanRequest};
    let state = crate::rules::tests::test_state();
    let mut world = world(21000);
    world.servers.get_mut("s1").unwrap().settings.private_addr = Some(
      serde_json::from_value(
        json!({"ip":"fd00:23:4::1","network":"overlay"}),
      )
      .unwrap(),
    );
    let row = world.services.remove("app").unwrap();
    for (i, name) in ["image", "compose", "stopped", "v6"]
      .into_iter()
      .enumerate()
    {
      let mut current = row.clone();
      current.instance_id = format!("instance-{name}");
      current.host_ports.insert("http".into(), 21000 + i as u16);
      current.pins.insert(
        "nginx:1".into(),
        format!("sha256:{}", "a".repeat(64)),
      );
      if name == "compose" {
        current.spec.source=serde_json::from_value(json!({"compose":{"content":"services:\n  web:\n    image: nginx:1\n"}})).unwrap();
        current.spec.ports.clear();
        current.host_ports.clear();
      } else if name == "stopped" {
        current.spec.stopped = true;
      } else if name == "v6" {
        current
          .spec
          .env
          .insert("APP_HOST".into(), "[[@image:host]]".into());
      }
      let old = serde_json::to_value(&current.spec).unwrap();
      assert!(
        old.get("tags").is_none() && old.get("crash_guard").is_none()
      );
      world.services.insert(name.into(), current);
    }
    let mut snap = Snapshot {
      world,
      ..Default::default()
    };
    let net = snap.net(&snap.world);
    let mut live = Vec::new();
    for name in ["image", "compose", "stopped", "v6"] {
      let values = Default::default();
      let (_, hash) = resolve_service(
        &snap.world,
        &net,
        name,
        &values,
        name == "v6",
      )
      .unwrap();
      let component = if name == "compose" { "web" } else { name };
      let state = if name == "stopped" {
        "exited"
      } else {
        "running"
      };
      live.push(json!({"project":name,"hash":hash,"containers":[{"service":component,"name":format!("{name}-1"),"state":state}]}));
      snap.deployed.insert(name.into(), "s1".into());
    }
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!(live)),
      _ => panic!("旧服务的普通 plan 不应执行额外操作"),
    });
    let result = crate::planner::make_plan_inner(
      &state,
      PlanRequest::default(),
      snap,
      false,
      true,
    )
    .await
    .unwrap();
    assert!(result.writes.is_empty() && result.steps.is_empty());
    assert!(result.plan.items.is_empty(), "{:?}", result.plan.items);
    let mut saved = serde_json::to_value(result.plan).unwrap();
    saved.as_object_mut().unwrap().remove("service_action");
    assert!(
      serde_json::from_value::<wharf_api_types::plan::Plan>(saved)
        .unwrap()
        .service_action
        .is_none()
    );
  }

  #[test]
  fn references_follow_the_target_service() {
    use wharf_api_types::spec::{PrivateAddr, PrivateNetwork};
    let mut net = Net::default();
    for (s, ip) in [("s1", "100.64.0.1"), ("s2", "100.64.0.2")] {
      net.private.insert(
        s.to_string(),
        PrivateAddr {
          ip: ip.to_string(),
          network: PrivateNetwork::Tailscale,
        },
      );
    }
    let with_web = |db_server: &str| {
      let mut w = world(21000);
      w.servers.insert(
        "s2".to_string(),
        ServerRow {
          settings: Default::default(),
          version: 1,
        },
      );
      let mut web = w.services["app"].clone();
      web.spec.env.insert("DB".into(), "http://[[@app]]/".into());
      w.services.insert("web".to_string(), web);
      w.services.get_mut("app").unwrap().spec.server =
        db_server.into();
      w
    };
    let secrets = BTreeMap::new();
    let (here, _) =
      service_resolved(&with_web("s1"), &net, "web", &secrets)
        .unwrap();
    assert!(here.contains("http://100.64.0.1:21000/"));
    let (moved, _) =
      service_resolved(&with_web("s2"), &net, "web", &secrets)
        .unwrap();
    assert!(moved.contains("http://100.64.0.2:21000/"));

    let mut gone = with_web("s1");
    gone.services.remove("app");
    let err =
      service_resolved(&gone, &net, "web", &secrets).unwrap_err();
    assert!(err.message.contains("不存在"));
  }

  #[test]
  fn gateway_fingerprint_covers_both_payloads() {
    assert_eq!(fingerprint("a", "b"), fingerprint("a", "b"));
    assert_ne!(fingerprint("a", "b"), fingerprint("a2", "b"));
    assert_ne!(fingerprint("a", "b"), fingerprint("a", "b2"));
  }
  #[test]
  fn gate_core_uses_local_upstream() {
    let mut world = World::default();
    for (name, server) in [("edge", "s1"), ("other", "s2")] {
      world.gateways.insert(
        name.into(),
        crate::world::GatewayRow {
          version: 1,
          spec: serde_json::from_value(
            serde_json::json!({"kind":"caddy","server":server}),
          )
          .unwrap(),
        },
      );
    }
    for (host, gateway, sso) in [
      ("core.example.test", "edge", false),
      ("a.example.test", "edge", true),
      ("b.example.test", "other", true),
    ] {
      let spec=serde_json::from_value(serde_json::json!({"hostname":host,"gateway":gateway,"upstream":"127.0.0.1:7700","sso":if sso {Some(serde_json::json!({"mode":"gate"}))} else {None}})).unwrap();
      world.routes.insert(
        host.into(),
        crate::world::RouteRow {
          id: host.into(),
          version: 1,
          spec,
        },
      );
    }
    let net = Net {
      gate_login: Some("https://core.example.test".into()),
      gate_public: Some("public".into()),
      ..Default::default()
    };
    assert!(
      gateway_render(&world, &net, "edge")
        .unwrap()
        .config
        .contains("core http://127.0.0.1:7700")
    );
    assert!(
      gateway_render(&world, &net, "other")
        .unwrap()
        .config
        .contains("core https://core.example.test")
    );
    let mut direct = Net {
      core_server: Some("s1".into()),
      core_listener: Some((7700, false)),
      ..net
    };
    direct.private.insert(
      "s1".into(),
      wharf_api_types::spec::PrivateAddr {
        ip: "100.64.0.2".into(),
        network: wharf_api_types::spec::PrivateNetwork::Tailscale,
      },
    );
    direct.reach.insert(("s2".into(), "s1".into()), true);
    let upstream = |n: &Net| {
      gateway_render(&world, n, "other").unwrap().sites[0]
        .gate
        .as_ref()
        .unwrap()
        .core
        .clone()
    };
    assert_eq!(upstream(&direct), "http://100.64.0.2:7700");
    direct.core_listener = Some((7700, true));
    assert_eq!(upstream(&direct), "https://core.example.test");
    direct.core_listener = Some((7700, false));
    direct.reach.clear();
    assert_eq!(upstream(&direct), "https://core.example.test");
  }

  #[test]
  fn acme_callback_updates_fingerprint_without_drifting_legacy_hash()
  {
    let mut w = World::default();
    w.gateways.insert("edge".into(), crate::world::GatewayRow {
      spec: serde_json::from_value(serde_json::json!({"kind":"caddy","server":"s1","wildcard":["example.com"]})).unwrap(),
      version: 1,
    });
    let mut net = Net::default();
    let legacy = gateway_render(&w, &net, "edge").unwrap();
    net.acme_dns_url = Some("https://old.example.net".into());
    let before = gateway_render(&w, &net, "edge").unwrap();
    assert!(gateway_config_matches(
      &w,
      &net,
      "edge",
      &before,
      Some(&legacy.config_hash),
      Some(&render::hash("https://old.example.net/agent/acme-dns")),
    ));
    net.acme_dns_url = Some("https://new.example.net".into());
    let after = gateway_render(&w, &net, "edge").unwrap();
    assert!(
      after
        .config
        .contains("https://new.example.net/agent/acme-dns")
    );
    assert!(after.config.contains(render::ACME_DNS_KEY));
    assert!(!gateway_config_matches(
      &w,
      &net,
      "edge",
      &after,
      Some(&before.config_hash),
      None,
    ));
    assert!(!gateway_config_matches(
      &w,
      &net,
      "edge",
      &after,
      Some(&legacy.config_hash),
      Some(&render::hash("https://old.example.net/agent/acme-dns"))
    ));
    assert_eq!(before.compose_hash, after.compose_hash);
  }

  #[tokio::test]
  async fn pull_policy_errors_on_missing_secret_and_load_is_read_only_and_trial_injects_heartbeat()
   {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    // 1. 缺密钥时 pull_policy 返回 Err，不再把字面 [[MISSING]] 发给 Agent
    let srv = ServerRow {
      settings: serde_json::from_value(serde_json::json!({
        "registry_mirrors": {"docker.io": ["mirror.example.test/[[MISSING_TOK]]"]}
      }))
      .unwrap(),
      version: 1,
    };
    let err =
      pull_policy_with_secrets(&srv, &BTreeMap::new()).unwrap_err();
    assert!(err.message.contains("MISSING_TOK"), "{}", err.message);
    let ok = pull_policy_with_secrets(
      &srv,
      &BTreeMap::from([("MISSING_TOK".into(), "secret123".into())]),
    )
    .unwrap();
    assert_eq!(
      ok.mirrors["docker.io"],
      ["mirror.example.test/secret123"]
    );

    // 2. snapshot::load 不覆盖全局 SECRETS，sync_runtime 才同步
    let db = Db::memory();
    db.call_credentials(|c, key| {
      key.put_secret(c, "SNAP_RO_TEST_SECRET", "val-1", 1, false)
    })
    .await
    .unwrap();
    let _snap = load(&db).await.unwrap();
    assert!(
      !SECRETS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key("SNAP_RO_TEST_SECRET")
    );
    let snap = sync_runtime(&db).await.unwrap();
    assert_eq!(
      snap.secrets.get("SNAP_RO_TEST_SECRET").map(String::as_str),
      Some("val-1")
    );

    // 3. service_trial 注入 WHARF_HEARTBEAT_URL
    let mut world = World::default();
    world.servers.insert(
      "s1".into(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    world.services.insert(
      "app".into(),
      crate::world::ServiceRow {
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        spec: serde_json::from_value(serde_json::json!({
          "server": "s1",
          "source": {"image": "nginx:1"},
          "ports": [{"name": "http", "container": 80}],
          "heartbeat": {"every_mins": 5, "token": "hb-tok-1"}
        }))
        .unwrap(),
        pins: BTreeMap::new(),
        commit: None,
        host_ports: BTreeMap::from([("http".into(), 20001)]),
        instance_id: "svc_app".into(),
        import: None,
        version: 1,
      },
    );
    let net = Net {
      heartbeat_url: Some("https://core.example.test".into()),
      ..Default::default()
    };
    let trial =
      service_trial(&world, &net, "app", &BTreeMap::new()).unwrap();
    assert!(
      trial.contains("WHARF_HEARTBEAT_URL")
        && trial.contains("https://core.example.test/ping/hb-tok-1"),
      "{trial}"
    );
  }
}
