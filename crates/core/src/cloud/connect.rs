//! 免密钥关联。云端确认可用之后才替换本地凭据，权限始终由 Google 决定。
use super::*;
use crate::{api::account_view, audit::AuditSlot, oidc};
use axum::Extension;
use futures_util::future::join_all;
use serde_json::Value;
use tokio::{sync::Mutex, time::Instant};
use wharf_api_types::egress::EgressSpec;
use wharf_providers::{gcp::Compute, http::Http};

pub(super) struct Level {
  pub(super) name: &'static str,
  label: &'static str,
  pub(super) roles: &'static [&'static str],
  permissions: &'static [&'static str],
}

// 从低到高。每档列出相对基础读取权限额外需要的权限。
pub(super) const LEVELS: &[Level] = &[
  Level {
    name: "read",
    label: "只读",
    roles: &["roles/compute.viewer"],
    permissions: &[
      "compute.instances.list",
      "compute.instances.get",
      "compute.instances.getEffectiveFirewalls",
      "compute.instances.getGuestAttributes",
      "compute.addresses.list",
      "compute.addresses.get",
      "compute.machineTypes.list",
      "compute.subnetworks.list",
      "compute.zones.list",
      "compute.zoneOperations.get",
      "compute.regionOperations.get",
    ],
  },
  Level {
    name: "manage",
    label: "管理",
    roles: &[
      // 此角色比 v1 少授予镜像、快照等写权限。
      "roles/compute.instanceAdmin",
      "roles/compute.publicIpAdmin",
    ],
    permissions: &[
      "compute.instances.create",
      "compute.instances.setMetadata",
      "compute.instances.setLabels",
      "compute.disks.create",
      "compute.subnetworks.use",
      "compute.subnetworks.useExternalIp",
      "compute.networks.useExternalIp",
      "compute.instances.update",
      "compute.addresses.create",
      "compute.addresses.use",
      "compute.instances.deleteAccessConfig",
      "compute.instances.addAccessConfig",
    ],
  },
];

fn by_name(name: &str) -> Result<&'static Level, ApiError> {
  LEVELS.iter().find(|l| l.name == name).ok_or_else(|| {
    ApiError::invalid("请选择有效的 Google Cloud 权限")
  })
}

async fn current(
  client: &Session,
  target: Option<&Level>,
) -> Result<&'static str, ApiError> {
  let permissions = LEVELS
    .iter()
    .flat_map(|l| l.permissions.iter().copied())
    .collect::<Vec<_>>();
  let granted = read(client.permissions(&permissions)).await?;
  measured(&granted, target)
}

fn measured(
  granted: &[String],
  target: Option<&Level>,
) -> Result<&'static str, ApiError> {
  let has = |l: &Level| {
    l.permissions.iter().all(|p| granted.iter().any(|g| g == p))
  };
  let (read, manage) = (&LEVELS[0], &LEVELS[1]);
  let can_read = has(read);
  let can_manage = has(manage);
  let partial = !can_manage
    && granted
      .iter()
      .any(|p| manage.permissions.contains(&p.as_str()));
  if target.is_some() && (!can_read || partial) {
    return Err(provider(ProviderError::new(
      wharf_providers::error::code::AUTH_FAILED,
      "权限正在更新",
    )));
  }
  if !can_read {
    return Err(provider(ProviderError::new(
      wharf_providers::error::code::AUTH_FAILED,
      "还不能查看服务器，请确认已运行授权命令",
    )));
  }
  let level = if can_manage { manage } else { read };
  if let Some(wanted) = target
    && wanted.name != level.name
  {
    return Err(provider(ProviderError::new(
      wharf_providers::error::code::AUTH_FAILED,
      format!(
        "云端目前是“{}”，正在等它变成“{}”",
        level.label, wanted.label
      ),
    )));
  }
  Ok(level.name)
}

pub(super) const GCP_POWER_PERMS: &[&str] = &[
  "compute.instances.start",
  "compute.instances.stop",
  "compute.instances.reset",
  "compute.instances.get",
  "compute.zoneOperations.get",
];

pub(super) const GCP_FIREWALL_WRITE_PERMS: &[&str] = &[
  "compute.firewalls.create",
  "compute.firewalls.update",
  "compute.firewalls.delete",
  "compute.networks.updatePolicy",
  "compute.globalOperations.get",
];

pub(super) async fn gcp_power_level(
  client: &Session,
) -> Result<&'static str, ApiError> {
  let granted = read(client.permissions(GCP_POWER_PERMS)).await?;
  let ok = GCP_POWER_PERMS
    .iter()
    .all(|p| granted.iter().any(|g| g == p));
  Ok(if ok { "manage" } else { "read" })
}

pub(super) fn gcp_power_denied(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Forbidden,
    "Google Cloud 账号当前权限为“只读”，电源操作需要“管理”（manage）权限",
  )
  .with_hint(format!(
    "在账号中升级权限，或运行 wharf ops account connect gcp --server {server} --level manage --wait"
  ))
  .with_details(json!({
    "current_level": "read",
    "required_level": "manage",
  }))
}

pub(super) async fn require_gcp_power(
  client: &Session,
  server: &str,
) -> Result<(), ApiError> {
  let granted = read(client.permissions(GCP_POWER_PERMS)).await?;
  let missing: Vec<_> = GCP_POWER_PERMS
    .iter()
    .copied()
    .filter(|p| !granted.iter().any(|g| g == p))
    .collect();
  if missing.is_empty() {
    return Ok(());
  }
  Err(gcp_power_denied(server).with_details(json!({
    "current_level": "read",
    "required_level": "manage",
    "missing_permissions": missing,
  })))
}

pub(super) async fn gcp_firewall_writable(
  client: &Session,
) -> Result<bool, ApiError> {
  let granted =
    read(client.permissions(GCP_FIREWALL_WRITE_PERMS)).await?;
  Ok(
    GCP_FIREWALL_WRITE_PERMS
      .iter()
      .all(|p| granted.iter().any(|g| g == p)),
  )
}

pub(super) fn gcp_firewall_denied(
  server: &str,
  current_level: &str,
  missing: &[&str],
) -> ApiError {
  let msg = if current_level == "manage" {
    "Google Cloud 账号当前权限为“管理”，缺少 VPC 防火墙写权限（现有角色不包含防火墙修改权限）"
  } else {
    "Google Cloud 账号当前权限为“只读”，修改 VPC 防火墙缺少防火墙写权限（现有只读/管理角色均不包含防火墙修改权限）"
  };
  ApiError::new(ErrorCode::Forbidden, msg)
    .with_hint(format!(
      "需在 Google Cloud 为该账号授予防火墙写权限（如 roles/compute.securityAdmin），或运行 wharf ops account connect gcp --server {server} --level manage --wait"
    ))
    .with_details(json!({
      "current_level": current_level,
      "required_level": "firewall",
      "missing_permissions": missing,
    }))
}

pub(super) async fn require_gcp_firewall_write(
  client: &Session,
  server: &str,
) -> Result<(), ApiError> {
  let granted =
    read(client.permissions(GCP_FIREWALL_WRITE_PERMS)).await?;
  let missing: Vec<_> = GCP_FIREWALL_WRITE_PERMS
    .iter()
    .copied()
    .filter(|p| !granted.iter().any(|g| g == p))
    .collect();
  if missing.is_empty() {
    return Ok(());
  }
  let level = gcp_power_level(client).await.unwrap_or("read");
  Err(gcp_firewall_denied(server, level, &missing))
}

pub(super) async fn require_manage(
  client: &Session,
  snap: &Snapshot,
) -> Result<(), ApiError> {
  if current(client, None).await? == "manage" {
    return Ok(());
  }
  let server = snap
    .agents
    .iter()
    .find(|a| {
      a.report.as_ref().is_some_and(|r| {
        r.gcp_project_number.is_some()
          && r
            .gcp
            .as_ref()
            .is_some_and(|g| g.project == client.project)
      })
    })
    .map_or("<服务器名>", |a| a.server.as_str());
  Err(ApiError::new(ErrorCode::Forbidden, "当前权限为“只读”，买机器或更换 IP 需要管理权限")
    .with_hint(format!("在账号中升级权限，或运行 wharf ops account connect gcp --server {server} --level manage --wait")))
}

fn issuer_error() -> ApiError {
  ApiError::invalid(
    "控制面需要可从公网访问的 HTTPS 域名，请先配置公网入口",
  )
}

pub(super) fn validate_issuer(issuer: &str) -> Result<(), ApiError> {
  let authority =
    issuer.strip_prefix("https://").ok_or_else(issuer_error)?;
  if !crate::caddy_validate::valid_http_host(authority) {
    return Err(issuer_error());
  }
  let url =
    reqwest::Url::parse(issuer).map_err(|_| issuer_error())?;
  let host = url.domain().ok_or_else(issuer_error)?;
  let (_, suffix) = host.rsplit_once('.').ok_or_else(issuer_error)?;
  if matches!(
    suffix,
    "localhost"
      | "local"
      | "internal"
      | "lan"
      | "home"
      | "arpa"
      | "localdomain"
      | "example"
      | "invalid"
      | "test"
      | "onion"
  ) {
    return Err(issuer_error());
  }
  Ok(())
}

pub(super) async fn issuer(
  state: &AppState,
) -> Result<String, ApiError> {
  let url = oidc::issuer(state).await.ok_or_else(issuer_error)?;
  validate_issuer(&url)?;
  Ok(url)
}

fn sign(
  issuer: &str,
  number: &str,
  now: i64,
) -> Result<String, ApiError> {
  oidc::sign(
    &json!({
      "iss":issuer, "sub":"wharf-cloud",
      "aud":format!("https:{}", gcp::audience(number)),
      "wharf_use":"gcp", "iat":now, "exp":now+300,
    }),
    // 用标准类型，避免 Google 拒绝。防冒用靠 aud、sub 和 wharf_use。
    "JWT",
  )
}

#[cfg(test)]
pub(crate) static TEST_GCP_ENDPOINT: std::sync::Mutex<
  Option<String>,
> = std::sync::Mutex::new(None);
#[cfg(test)]
pub(crate) static TEST_GCP_LOCK: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());

pub(crate) async fn open(
  state: &AppState,
  token: &str,
) -> Result<Session, ApiError> {
  let compute = Compute::parse(token).map_err(provider)?;
  #[cfg(test)]
  if let Some(base) = TEST_GCP_ENDPOINT
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clone()
  {
    let project = match compute {
      Compute::WharfFederation { project_id, .. }
      | Compute::ServiceAccount { project_id, .. } => project_id,
    };
    return gcp::Session::loopback_for_test(
      project,
      &base,
      "test-token",
    )
    .map_err(provider);
  }
  let subject = match &compute {
    Compute::WharfFederation { project_number, .. } => Some(sign(
      &issuer(state).await?,
      project_number,
      db::now_ms() / 1000,
    )?),
    Compute::ServiceAccount { .. } => None,
  };
  read(compute.connect(subject.as_deref())).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
  #[serde(default)]
  server: Option<String>,
  #[serde(default)]
  account: Option<String>,
  #[serde(default)]
  name: Option<String>,
  #[serde(default)]
  level: Option<String>,
}

fn existing(
  row: &db::AccountRow,
) -> Result<(String, String), ApiError> {
  match Compute::parse(gcp_token(row)?).map_err(provider)? {
    Compute::WharfFederation {
      project_id,
      project_number,
    } => Ok((project_id, project_number)),
    Compute::ServiceAccount { .. } => Err(ApiError::invalid(
      "这是密钥账号，请通过项目中的服务器关联免密钥账号",
    )),
  }
}

impl Request {
  async fn project(
    &self,
    s: &AppState,
  ) -> Result<(String, String), ApiError> {
    match (&self.server, &self.account) {
      (None, Some(account)) => {
        existing(&account_row(s, account).await?)
      }
      (Some(server), None) => {
        let name = server.clone();
        let report = s
          .db
          .call(move |c| db::agent(c, &name))
          .await?
          .filter(|agent| agent.public_key.is_some())
          .and_then(|agent| agent.report)
          .ok_or_else(|| {
            ApiError::invalid("尚未收到这台服务器的上报")
          })?;
        let id = report.gcp.ok_or_else(|| {
          ApiError::invalid("这台服务器未识别为 Google Cloud 实例")
        })?;
        let number = report.gcp_project_number.ok_or_else(|| {
          ApiError::invalid(
            "缺少项目编号，请先升级这台服务器的 Agent",
          )
        })?;
        if !gcp::valid_project(&id.project, &number) {
          return Err(ApiError::invalid(
            "上报的 Google Cloud 项目标识无效",
          ));
        }
        Ok((id.project, number))
      }
      _ => {
        Err(ApiError::invalid("请选择一台服务器或一个已关联的账号"))
      }
    }
  }
}

fn shell_url(project: &str) -> String {
  format!("https://shell.cloud.google.com/?project={project}")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preflight {
  #[serde(default)]
  refresh: bool,
}

async fn reachable(refresh: bool) -> Result<bool, ApiError> {
  static CACHE: Mutex<Option<(Instant, bool)>> =
    Mutex::const_new(None);
  let limit = Duration::from_secs(6);
  let deadline = Instant::now() + limit;
  let mut cache = tokio::time::timeout_at(deadline, CACHE.lock())
    .await
    .map_err(|_| ApiError::internal("检查线路超时"))?;
  if !refresh
    && let Some((at, ok)) = *cache
    && at.elapsed() < Duration::from_secs(60)
  {
    return Ok(ok);
  }
  let http = Http::new(limit)
    .map_err(|_| ApiError::internal("无法检查线路"))?;
  let mut probes = Vec::new();
  for host in gcp::hosts() {
    probes
      .push(http.send(move |c| c.head(format!("https://{host}/"))));
  }
  let ok = tokio::time::timeout_at(deadline, join_all(probes))
    .await
    .is_ok_and(|results| results.iter().all(Result::is_ok));
  *cache = Some((Instant::now(), ok));
  Ok(ok)
}

fn blocked(exit: Option<(&str, &EgressSpec)>) -> ApiError {
  let error = ApiError::new(
    ErrorCode::EgressBlocked,
    "Wharf 连不上 Google Cloud",
  );
  let Some((server, rules)) = exit.filter(|(_, rules)| {
    !rules.all && !rules.presets.iter().any(|p| p == "gcp")
  }) else {
    return error
      .with_hint("请用 wharf network egress api 检查出口设置");
  };
  let mut egress = rules.clone();
  egress.presets.push("gcp".into());
  let domains = egress
    .presets
    .iter()
    .chain(&egress.domains)
    .cloned()
    .collect::<Vec<_>>()
    .join(",");
  let mut hint =
    format!("wharf server set {server} --egress '{domains}'");
  for (group, hosts) in &egress.groups {
    hint.push_str(&format!(
      " --egress-group '{group}={}'",
      hosts.join(",")
    ));
  }
  error.with_hint(hint).with_details(json!({
    "server":server, "egress":egress
  }))
}

pub(crate) async fn preflight(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<Preflight>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  if reachable(q.refresh).await? {
    return Ok(Json(json!({"reachable":true})));
  }
  let error = s
    .db
    .call(|c| {
      let via = db::setting(c, crate::egress::API_VIA)?;
      let world =
        crate::world::World::from_rows(db::all_resources(c)?)?;
      let exit = via.as_deref().map(str::trim).and_then(|server| {
        Some((
          server,
          world.servers.get(server)?.settings.egress.as_ref()?,
        ))
      });
      Ok(blocked(exit))
    })
    .await?;
  Err(error.into())
}

pub(super) async fn public_issuer(
  s: &AppState,
) -> Result<String, ApiError> {
  let issuer = issuer(s).await?;
  let url =
    reqwest::Url::parse(&issuer).map_err(|_| issuer_error())?;
  let host = url.domain().ok_or_else(issuer_error)?;
  let mut addresses = tokio::time::timeout(
    Duration::from_secs(5),
    tokio::net::lookup_host((host, url.port().unwrap_or(443))),
  )
  .await
  .map_err(|_| issuer_error())?
  .map_err(|_| issuer_error())?
  .peekable();
  if addresses.peek().is_none()
    || !addresses
      .all(|addr| wharf_api_types::net_probe::is_public(addr.ip()))
  {
    return Err(issuer_error());
  }
  Ok(issuer)
}

pub(crate) async fn command(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Query(req): Query<Request>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let target = by_name(req.level.as_deref().unwrap_or("read"))?;
  let (project, number) = req.project(&s).await?;
  let issuer = public_issuer(&s).await?;
  let command = super::command::generate(
    &project,
    &number,
    &issuer,
    Some(target),
  )?;
  audit.require_record(format!(
    "生成 Google Cloud 授权命令 {project} {}",
    target.name
  ));
  Ok(Json(
    json!({"project":project,"level":target.name,"command":command,"shell_url":shell_url(&project)}),
  ))
}

pub(crate) async fn revoke(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let row = account_row(&s, &name).await?;
  if row.kind == "aliyun" {
    audit.require_record(format!("生成阿里云撤销命令 {name}"));
    return aliyun::revoke(&s, &row.token).await;
  }
  let (project, number) = existing(&row)?;
  let command = super::command::generate(
    &project,
    &number,
    &issuer(&s).await?,
    None,
  )?;
  audit.require_record(format!("生成 Google Cloud 撤销命令 {name}"));
  Ok(Json(
    json!({"command":command,"shell_url":shell_url(&project)}),
  ))
}

pub(crate) async fn level(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let row = account_row(&s, &name).await?;
  if row.kind == "aliyun" {
    audit.require_record(format!("核对阿里云权限 {name}"));
    let inventory = aliyun::inspect(&s, &row.token).await?;
    return Ok(Json(
      json!({"level":aliyun::level(&inventory), "extra_policies":inventory.extra_policies}),
    ));
  }
  audit.require_record(format!("核对 Google Cloud 权限 {name}"));
  let client = open(&s, gcp_token(&row)?).await?;
  Ok(Json(json!({"level":current(&client, None).await?})))
}

// 与快照一致，同项目按账号名取第一个。
fn project_account<'a>(
  accounts: &'a [db::AccountRow],
  project: &str,
) -> Option<&'a db::AccountRow> {
  accounts.iter().find(|a| {
    a.kind == "gcp"
      && gcp::project(&a.token).as_deref() == Some(project)
  })
}

// CLI（含旧版）只传服务器。已有密钥改成免密钥，仍按首次关联处理。
async fn target_level(
  s: &AppState,
  project: &str,
  req: &Request,
) -> Result<Option<&'static Level>, ApiError> {
  let Some(level) = req.level.as_deref() else {
    return Ok(None);
  };
  let target = by_name(level)?;
  if req.account.is_some() {
    return Ok(Some(target));
  }
  let project = project.to_owned();
  s.db
    .call_credentials(move |c, key| {
      let accounts = db::accounts(c, key)?;
      let account = project_account(&accounts, &project)
        .and_then(|a| Compute::parse(&a.token).ok());
      let linked =
        matches!(account, Some(Compute::WharfFederation { .. }));
      Ok(linked.then_some(target))
    })
    .await
}

async fn save(
  s: &AppState,
  project: String,
  name: Option<String>,
  token: String,
) -> Result<db::AccountRow, ApiError> {
  let _lock = s
    .locks
    .acquire(crate::locks::LockSpec::apply([]), "关联云账号")?;
  s.db
    .call_credentials(move |c, key| {
      let accounts = db::accounts(c, key)?;
      let name = if let Some(a) = project_account(&accounts, &project)
      {
        a.name.clone()
      } else {
        let name = name.unwrap_or_else(|| format!("gcp-{project}"));
        if accounts.iter().any(|a| a.name == name) {
          return Err(ApiError::new(
            ErrorCode::AlreadyExists,
            "同名账号已存在，请更换账号名",
          ));
        }
        name
      };
      let row = db::AccountRow {
        display_name: None,
        name,
        kind: "gcp".into(),
        token,
        zones: vec![],
        warnings: vec![],
        updated_at: db::now_ms(),
      };
      key.put_account(c, row)
    })
    .await
}

pub(super) fn waiting(e: ApiError) -> ApiResult<Value> {
  if e.details.as_ref().is_some_and(|v| {
    v["provider_code"] == wharf_providers::error::code::AUTH_FAILED
  }) {
    return Ok(Json(json!({"connected":false, "reason":e.message})));
  }
  Err(e.into())
}

pub(crate) async fn check(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(req): Json<Request>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  if let Some(name) = &req.name {
    wharf_api_types::validate_name("账号", name)?;
  }
  let (project, number) = req.project(&s).await?;
  let target = target_level(&s, &project, &req).await?;
  audit.set_detail(format!("检测 Google Cloud 授权 {project}"));
  let token = json!({"type":"wharf_federation","project_id":project,"project_number":number}).to_string();
  let probe = async {
    let client = open(&s, &token).await?;
    let level = current(&client, target).await?;
    let inventory = read(client.inventory()).await?;
    Ok::<_, ApiError>((level, inventory))
  };
  let (level, mut inventory) =
    match tokio::time::timeout(Duration::from_secs(90), probe)
      .await
      .map_err(|_| {
      ApiError::new(
        ErrorCode::Timeout,
        "Google Cloud 响应超时，请重试",
      )
    })? {
      Ok(pair) => pair,
      Err(e) => return waiting(e),
    };
  let snap = snapshot::load(&s.db).await?;
  for vm in &mut inventory.instances {
    link(&s, &snap, &project, vm);
  }
  let linked = inventory
    .instances
    .iter()
    .filter(|vm| vm.server.is_some())
    .count();
  if let Some(server) = &req.server
    && !inventory
      .instances
      .iter()
      .any(|vm| vm.server.as_ref() == Some(server))
  {
    return Err(
      ApiError::invalid(
        "云端未匹配到这台服务器，请核对项目和实例身份",
      )
      .into(),
    );
  }
  let row = save(&s, project, req.name, token).await?;
  audit.set_detail(format!(
    "关联 Google Cloud 账号 {} {level}",
    row.name
  ));
  crate::log_redact::refresh(&s.db).await;
  tokio::spawn(async move {
    if let Ok(snap) = snapshot::load(&s.db).await {
      crate::cloud_firewall::refresh(&s, &snap, None).await;
    }
  });
  let mut result = json!(account_view(&row));
  result["connected"] = json!(true);
  result["level"] = json!(level);
  result["linked"] = json!(linked);
  Ok(Json(result))
}

#[cfg(test)]
mod tests {
  use super::*;
  use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

  #[test]
  fn repair_only_appends_gcp() {
    let rules: EgressSpec = serde_json::from_value(json!({
      "presets":["github"], "domains":["*.example.com"],
      "groups":{"other":["example.com"]}
    }))
    .unwrap();
    let error = blocked(Some(("s1", &rules)));
    let mut expected = rules;
    expected.presets.push("gcp".into());
    assert_eq!(error.details.unwrap()["egress"], json!(expected));
    assert_eq!(
      error.hint.unwrap(),
      "wharf server set s1 --egress 'github,gcp,*.example.com' --egress-group 'other=example.com'"
    );
    assert!(blocked(Some(("s1", &expected))).details.is_none());
  }

  #[tokio::test]
  async fn cloud_token_is_only_for_google() {
    let _lock = oidc::extra_tests::OIDC_TEST_LOCK.lock().await;
    oidc::ensure_ring(&db::Db::memory()).await.unwrap();
    let issuer = "https://s1.example.com";
    let token = sign(issuer, "123456789012", 100).unwrap();
    let mut parts = token.split('.');
    let mut decode = || {
      serde_json::from_slice::<Value>(
        &URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap(),
      )
      .unwrap()
    };
    let header = decode();
    let claims = decode();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(
      claims,
      json!({
        "iss":issuer, "sub":"wharf-cloud", "iat":100, "exp":400, "wharf_use":"gcp",
        "aud":"https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/wharf-pool/providers/wharf"
      })
    );
    assert!(
      oidc::standalone::validate_client_id(
        claims["aud"].as_str().unwrap()
      )
      .is_err()
    );
    for typ in ["JWT", "at+jwt", "wharf-cloud+jwt"] {
      assert!(oidc::verify(&token, issuer, 101, typ).is_none());
      let relabeled = oidc::sign(&claims, typ).unwrap();
      assert!(oidc::verify(&relabeled, issuer, 101, typ).is_none());
    }
    let raw = json!({"subjectToken":token,"access_token":"fixture-first","accessToken":"fixture-second"}).to_string();
    let masked = crate::log_redact::redact_text(&raw);
    assert!(!masked.contains("fixture-") && !masked.contains(&token));
  }

  #[tokio::test]
  async fn pending_does_not_replace_key_until_success() {
    let state = crate::rules::tests::test_state();
    let old = json!({"type":"service_account","project_id":"proj-a","client_email":"s1@proj-a.iam.gserviceaccount.com","private_key_id":"fixture","private_key":"fixture"}).to_string();
    assert_eq!(gcp::project(&old).as_deref(), Some("proj-a"));
    state
      .db
      .call_credentials(move |c, key| {
        key.put_account(
          c,
          db::AccountRow {
            display_name: None,
            name: "original".into(),
            kind: "gcp".into(),
            token: old,
            zones: vec![],
            warnings: vec![],
            updated_at: 1,
          },
        )
      })
      .await
      .unwrap();
    let pending = waiting(measured(&[], None).unwrap_err()).unwrap();
    assert_eq!(pending.0["connected"], false);
    assert!(pending.0["reason"].is_string());
    let read = &LEVELS[0];
    let mut granted: Vec<_> =
      read.permissions.iter().map(|p| p.to_string()).collect();
    let req: Request = serde_json::from_value(json!({
      "server":"s1", "level":"manage"
    }))
    .unwrap();
    for project in ["project-1", "proj-a"] {
      let target = target_level(&state, project, &req).await.unwrap();
      assert_eq!(measured(&granted, target).unwrap(), "read");
    }
    assert_eq!(measured(&granted, Some(read)).unwrap(), "read");
    granted.push("compute.addresses.create".into());
    assert_eq!(
      measured(&granted, Some(read)).unwrap_err().message,
      "权限正在更新"
    );
    assert!(
      waiting(provider(ProviderError::new(
        wharf_providers::error::code::TIMEOUT,
        "超时"
      )))
      .is_err()
    );
    let token = json!({"type":"wharf_federation","project_id":"proj-a","project_number":"123456789012"}).to_string();
    let saved =
      save(&state, "proj-a".into(), Some("new".into()), token)
        .await
        .unwrap();
    assert_eq!(saved.name, "original");
    let rows = state
      .db
      .call_credentials(|c, key| db::accounts(c, key))
      .await
      .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
      gcp::project(&rows[0].token).as_deref(),
      Some("proj-a")
    );
    assert_eq!(account_view(&rows[0]).federation, Some(true));
    let target = target_level(&state, "proj-a", &req).await.unwrap();
    granted.pop();
    assert!(measured(&granted, target).is_err());
    granted
      .extend(LEVELS[1].permissions.iter().map(|p| p.to_string()));
    assert_eq!(measured(&granted, None).unwrap(), "manage");
    assert_eq!(
      measured(&granted, Some(read)).unwrap_err().message,
      "云端目前是“管理”，正在等它变成“只读”"
    );
  }
}
