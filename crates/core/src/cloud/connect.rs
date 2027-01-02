//! 免密钥关联。云端确认可用之后才替换本地凭据，权限始终由 Google 决定。
use super::*;
use crate::{api::account_view, audit::AuditSlot, oidc};
use axum::Extension;
use futures_util::future::join_all;
use serde_json::Value;
use tokio::{sync::Mutex, time::Instant};
use wharf_api_types::egress::EgressSpec;
use wharf_providers::{gcp::Compute, http::Http};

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
    let federation =
      matches!(compute, Compute::WharfFederation { .. });
    let project = match compute {
      Compute::WharfFederation { project_id, .. }
      | Compute::ServiceAccount { project_id, .. } => project_id,
    };
    let mut session =
      gcp::Session::loopback_for_test(project, &base, "test-token")
        .map_err(provider)?;
    session.federation = federation;
    return Ok(session);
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
pub(crate) struct ConnectQuery {
  #[serde(default)]
  server: Option<String>,
  #[serde(default)]
  account: Option<String>,
  #[serde(default)]
  allow: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConnectBody {
  #[serde(default)]
  server: Option<String>,
  #[serde(default)]
  account: Option<String>,
  #[serde(default)]
  name: Option<String>,
  #[serde(default)]
  allow: Option<Vec<String>>,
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

async fn resolve_project(
  s: &AppState,
  server: Option<&str>,
  account: Option<&str>,
) -> Result<(String, String), ApiError> {
  match (server, account) {
    (None, Some(account)) => {
      existing(&account_row(s, account).await?)
    }
    (Some(server), None) => {
      let name = server.to_owned();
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
        ApiError::invalid("缺少项目编号，请先升级这台服务器的 Agent")
      })?;
      if !gcp::valid_project(&id.project, &number) {
        return Err(ApiError::invalid(
          "上报的 Google Cloud 项目标识无效",
        ));
      }
      Ok((id.project, number))
    }
    _ => Err(ApiError::invalid("请选择一台服务器或一个已关联的账号")),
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

async fn find_project_account(
  s: &AppState,
  project: &str,
) -> Result<Option<db::AccountRow>, ApiError> {
  let project = project.to_owned();
  s.db
    .call_credentials(move |c, key| {
      let accounts = db::accounts(c, key)?;
      Ok(project_account(&accounts, &project).cloned())
    })
    .await
}

async fn resolve_gcp_command_allow(
  s: &AppState,
  project: &str,
  requested: Option<BTreeSet<CloudPoint>>,
) -> Result<(Vec<CloudPoint>, Option<Vec<CloudPoint>>), ApiError> {
  let existing = find_project_account(s, project).await?;
  match (existing, requested) {
    (None, None) => Ok((Vec::new(), Some(Vec::new()))),
    (None, Some(wanted)) => {
      Ok((wanted.into_iter().collect(), Some(Vec::new())))
    }
    (Some(row), None) => {
      // allow 省略且账号已存在时保持云端现有点位，读取失败不得悄悄收权。
      let client = open(s, gcp_token(&row)?).await.map_err(|e| {
        e.with_hint(
          "无法读取云端现有点位，请显式传 --allow 指定所需点位",
        )
      })?;
      let cur =
        points::current_gcp(&client, None).await.map_err(|e| {
          e.with_hint(
            "无法读取云端现有点位，请显式传 --allow 指定所需点位",
          )
        })?;
      Ok((cur.clone(), Some(cur)))
    }
    (Some(row), Some(wanted)) => {
      let cur = match open(s, gcp_token(&row)?).await {
        Ok(client) => points::current_gcp(&client, None).await.ok(),
        Err(_) => None,
      };
      Ok((wanted.into_iter().collect(), cur))
    }
  }
}

pub(crate) async fn command(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Query(req): Query<ConnectQuery>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let requested =
    points::parse_allow_query(req.allow.as_deref(), "gcp")?;
  let (project, number) = resolve_project(
    &s,
    req.server.as_deref(),
    req.account.as_deref(),
  )
  .await?;
  let (target, cur) =
    resolve_gcp_command_allow(&s, &project, requested).await?;
  let issuer = public_issuer(&s).await?;
  let command = super::command::generate(
    &project,
    &number,
    &issuer,
    Some(&target),
  )?;
  let current_known = cur.is_some();
  let (added, removed) =
    points::compute_diff(&target, cur.as_deref());
  audit.require_record(format!(
    "生成 Google Cloud 授权命令 {project} {}",
    points::format_points_audit(&target)
  ));
  Ok(Json(json!({
    "project": project,
    "allow": target,
    "current_known": current_known,
    "added": added,
    "removed": removed,
    "command": command,
    "shell_url": shell_url(&project),
  })))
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

pub(crate) async fn permissions(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
) -> ApiResult<CloudPermissions> {
  require_admin(&auth)?;
  let row = account_row(&s, &name).await?;
  if row.kind == "aliyun" {
    audit.require_record(format!("核对阿里云权限 {name}"));
    let session = aliyun::open_cloud(&s, &row.token).await?;
    return Ok(Json(CloudPermissions {
      granted: session.granted,
      available: CloudPoint::ALIYUN.to_vec(),
      extra_policies: session.extra_policies,
    }));
  }
  audit.require_record(format!("核对 Google Cloud 权限 {name}"));
  let client = open(&s, gcp_token(&row)?).await?;
  let granted = points::current_gcp(&client, None).await?;
  Ok(Json(CloudPermissions {
    granted,
    available: CloudPoint::GCP.to_vec(),
    extra_policies: Vec::new(),
  }))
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

async fn target_points(
  s: &AppState,
  project: &str,
  requested: Option<BTreeSet<CloudPoint>>,
) -> Result<Option<BTreeSet<CloudPoint>>, ApiError> {
  if let Some(wanted) = requested {
    return Ok(Some(wanted));
  }
  let existing = find_project_account(s, project).await?;
  // 已有账号省略 allow 时保持现有点位；首次关联默认只给查看。
  Ok(existing.is_none().then(BTreeSet::new))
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
  Json(req): Json<ConnectBody>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  if let Some(name) = &req.name {
    wharf_api_types::validate_name("账号", name)?;
  }
  let requested =
    points::parse_allow_list(req.allow.as_deref(), "gcp")?;
  let (project, number) = resolve_project(
    &s,
    req.server.as_deref(),
    req.account.as_deref(),
  )
  .await?;
  let target = target_points(&s, &project, requested).await?;
  audit.set_detail(format!("检测 Google Cloud 授权 {project}"));
  let token = json!({"type":"wharf_federation","project_id":project,"project_number":number}).to_string();
  let probe = async {
    let client = open(&s, &token).await?;
    let granted =
      points::current_gcp(&client, target.as_ref()).await?;
    let inventory = read(client.inventory()).await?;
    Ok::<_, ApiError>((granted, inventory))
  };
  let (granted, mut inventory) =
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
    "关联 Google Cloud 账号 {} {}",
    row.name,
    points::format_points_audit(&granted)
  ));
  crate::log_redact::refresh(&s.db).await;
  tokio::spawn(async move {
    if let Ok(snap) = snapshot::load(&s.db).await {
      crate::cloud_firewall::refresh(&s, &snap, None).await;
    }
  });
  let mut result = json!(account_view(&row));
  result["connected"] = json!(true);
  result["granted"] = json!(granted);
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
    let pending =
      waiting(points::measured(&[], None).unwrap_err()).unwrap();
    assert_eq!(pending.0["connected"], false);
    assert!(pending.0["reason"].is_string());
    let mut granted: Vec<_> = CloudPoint::GCP_VIEW_PERMISSIONS
      .iter()
      .map(|p| (*p).to_string())
      .collect();
    let empty = BTreeSet::new();
    assert_eq!(
      points::measured(&granted, Some(&empty)).unwrap(),
      vec![]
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
    // 已有免密钥账号省略 allow 时保持现有点位（不强制清零）。
    assert_eq!(
      target_points(&state, "proj-a", None).await.unwrap(),
      None
    );
    // 首次关联省略 allow 时默认仅查看。
    assert_eq!(
      target_points(&state, "project-1", None).await.unwrap(),
      Some(BTreeSet::new())
    );
    // 未选点位仍具备时提示到云控制台收回。
    granted.extend(
      CloudPoint::Firewall
        .gcp_check_permissions()
        .iter()
        .map(|p| (*p).to_string()),
    );
    assert_eq!(
      points::measured(&granted, Some(&empty))
        .unwrap_err()
        .message,
      "仍有「改防火墙」权限，若是你另外授予的，请到云控制台收回"
    );
  }

  #[tokio::test]
  async fn omitted_allow_keeps_existing_cloud_points() {
    let _lock = TEST_GCP_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    let token = json!({"type":"wharf_federation","project_id":"proj-a","project_number":"123456789012"}).to_string();
    save(&state, "proj-a".into(), None, token).await.unwrap();
    let mut perms: Vec<&str> =
      CloudPoint::GCP_VIEW_PERMISSIONS.to_vec();
    perms
      .extend_from_slice(CloudPoint::Power.gcp_check_permissions());
    perms.extend_from_slice(CloudPoint::Ip.gcp_check_permissions());
    let (base, handle) = crate::cloud::gcp_test_support::serve_fake(
      move |_, path, _| {
        if path.contains(":testIamPermissions") {
          return (200, json!({"permissions": perms}));
        }
        (404, json!({}))
      },
    )
    .await;
    let _ep =
      crate::cloud::gcp_test_support::EndpointGuard::set(base);
    let (target, cur) =
      resolve_gcp_command_allow(&state, "proj-a", None)
        .await
        .unwrap();
    assert_eq!(target, vec![CloudPoint::Power, CloudPoint::Ip]);
    assert_eq!(cur, Some(vec![CloudPoint::Power, CloudPoint::Ip]));
    let (first, _) =
      resolve_gcp_command_allow(&state, "proj-new", None)
        .await
        .unwrap();
    assert!(first.is_empty());
    handle.abort();
  }
}
