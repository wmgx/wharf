//! 云服务器仍走原有的 plan / apply。计划只存资源标识，凭据在执行时取。
pub(crate) mod aliyun;
mod aliyun_command;
mod command;
pub(crate) mod connect;
mod create;
pub(crate) mod firewall;
#[cfg(test)]
pub(super) mod gcp_test_support;
mod ip;
mod points;
pub(crate) mod power;

use crate::{
  api::ApiResult,
  apply::cancellable,
  auth::Auth,
  db,
  hub::ProgressFn,
  planner::{self, Builder, Planned, Step},
  snapshot::{self, Snapshot},
  state::AppState,
};
use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  cloud::{
    CloudAction, CloudInstance, CloudInventory, CloudOptions,
    CloudPermissions, CloudPlan, CloudPoint, GcpIdentity,
  },
  plan::{Action, Impact, Layer},
  view::Perm,
};
use wharf_providers::{
  ProviderError,
  gcp::{self, Session},
};

pub(crate) fn require_admin(auth: &Auth) -> Result<(), ApiError> {
  if !auth.has(Perm::Admin) || auth.services.is_some() {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "云服务器操作需要全局管理员权限",
    ));
  }
  Ok(())
}

fn stale() -> ApiError {
  ApiError::new(
    ErrorCode::PlanStale,
    "云账号、实例或关联资源已变化，请重新预览",
  )
}

fn provider(e: ProviderError) -> ApiError {
  let mut details = json!({"provider_code": e.code});
  if wharf_providers::aliyun::is_cert_changed(&e) {
    details["cert_changed"] = json!(true);
  }
  ApiError::new(ErrorCode::Provider, e.message).with_details(details)
}

// 写请求的结果不明时可以回读目标资源，不能依据名称重发请求。
fn unknown_result(e: &ProviderError) -> bool {
  use wharf_providers::error::code;
  matches!(
    e.code,
    code::PROVIDER_UNAVAILABLE
      | code::PROVIDER_RESPONSE
      | code::TIMEOUT
  )
}

pub(crate) async fn read<T>(
  fut: impl Future<Output = Result<T, ProviderError>>,
) -> Result<T, ApiError> {
  tokio::time::timeout(Duration::from_secs(90), fut)
    .await
    .map_err(|_| {
      ApiError::new(
        ErrorCode::Timeout,
        "Google Cloud 响应超时，请重试",
      )
    })?
    .map_err(provider)
}

async fn account_row(
  state: &AppState,
  account: &str,
) -> Result<db::AccountRow, ApiError> {
  let account = account.to_owned();
  state
    .db
    .call_credentials(move |c, key| {
      db::accounts(c, key)?
        .into_iter()
        .find(|a| {
          a.name == account
            && matches!(a.kind.as_str(), "gcp" | "aliyun")
        })
        .ok_or_else(|| ApiError::not_found("找不到对应的云账号"))
    })
    .await
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(super) enum InstanceId {
  Aliyun(wharf_api_types::cloud::AliyunIdentity),
  Google(GcpIdentity),
}

impl InstanceId {
  pub(super) fn project_or_account(&self) -> &str {
    match self {
      Self::Aliyun(id) => &id.account_id,
      Self::Google(id) => &id.project,
    }
  }

  pub(super) fn console_name(&self) -> &'static str {
    match self {
      Self::Aliyun(_) => "阿里云控制台",
      Self::Google(_) => "Google Cloud 控制台",
    }
  }

  pub(super) fn same_scope(&self, other: &Self) -> bool {
    match (self, other) {
      (Self::Aliyun(a), Self::Aliyun(b)) => {
        a.account_id == b.account_id && a.region == b.region
      }
      (Self::Google(a), Self::Google(b)) => a.project == b.project,
      _ => false,
    }
  }
}

pub(super) enum MachineClient {
  Aliyun {
    client: wharf_providers::aliyun::Session,
    id: wharf_api_types::cloud::AliyunIdentity,
    account: String,
    revision: i64,
  },
  Google {
    client: Session,
    id: GcpIdentity,
    account: String,
    revision: i64,
  },
}

pub(super) async fn open_machine(
  state: &AppState,
  snap: &Snapshot,
  server: &str,
) -> Result<MachineClient, ApiError> {
  if let Some((id, name)) =
    crate::cloud_firewall::linked_instance(snap, server)
  {
    let row = account_row(state, &name).await?;
    if row.kind != "aliyun"
      || aliyun::account(&row.token)?.0 != id.account_id
    {
      return Err(stale());
    }
    let subject = aliyun::subject(state, &id.account_id).await?;
    let client = wharf_providers::aliyun::open(
      &id.account_id,
      &id.region,
      &subject,
    )
    .await
    .map_err(provider)?;
    return Ok(MachineClient::Aliyun {
      client,
      id,
      account: name,
      revision: row.updated_at,
    });
  }
  if let Some((id, name)) =
    crate::cloud_firewall::linked_gcp_instance(snap, server)
  {
    let row = account_row(state, &name).await?;
    if row.kind != "gcp"
      || gcp::project(&row.token).as_deref()
        != Some(id.project.as_str())
    {
      return Err(stale());
    }
    let client = connect::open(state, gcp_token(&row)?).await?;
    return Ok(MachineClient::Google {
      client,
      id,
      account: name,
      revision: row.updated_at,
    });
  }
  Err(
    ApiError::invalid("找不到唯一关联的云实例")
      .with_hint("请先核对服务器与云账号的关联"),
  )
}

async fn machine(
  state: &AppState,
  snap: &Snapshot,
  server: &str,
  required: Option<CloudPoint>,
) -> Result<
  (
    wharf_providers::aliyun::Session,
    wharf_api_types::cloud::AliyunIdentity,
    String,
    i64,
  ),
  ApiError,
> {
  let (id, name) = crate::cloud_firewall::linked_instance(
    snap, server,
  )
  .ok_or_else(|| {
    ApiError::invalid("找不到唯一关联的云实例")
      .with_hint("请先核对服务器与云账号的关联")
  })?;
  let row = account_row(state, &name).await?;
  if row.kind != "aliyun"
    || aliyun::account(&row.token)?.0 != id.account_id
  {
    return Err(stale());
  }
  let subject = aliyun::subject(state, &id.account_id).await?;
  let client = wharf_providers::aliyun::open(
    &id.account_id,
    &id.region,
    &subject,
  )
  .await
  .map_err(provider)?;
  if let Some(point) = required
    && !client.has_point(point)
  {
    return Err(points::aliyun_point_denied(
      Some(&client.granted),
      server,
      point,
    ));
  }
  Ok((client, id, name, row.updated_at))
}

fn gcp_token(row: &db::AccountRow) -> Result<&str, ApiError> {
  if row.kind != "gcp" {
    return Err(ApiError::not_found(
      "找不到对应的 Google Cloud 账号",
    ));
  }
  Ok(&row.token)
}

pub(crate) async fn session(
  state: &AppState,
  account: &str,
) -> Result<(Session, i64), ApiError> {
  let row = account_row(state, account).await?;
  Ok((
    connect::open(state, gcp_token(&row)?).await?,
    row.updated_at,
  ))
}

fn identity(project: &str, vm: &CloudInstance) -> GcpIdentity {
  GcpIdentity {
    project: project.into(),
    zone: vm.zone.clone(),
    id: vm.id.clone(),
  }
}

/// 仅由身份三元组关联。IP 可以变，名称可能被复用。
fn link(
  s: &AppState,
  snap: &Snapshot,
  project: &str,
  vm: &mut CloudInstance,
) {
  let id = identity(project, vm);
  let mut matches = snap.agents.iter().filter(|a| {
    a.public_key.is_some()
      && a.report.as_ref().and_then(|r| r.gcp.as_ref()) == Some(&id)
      && snap.world.servers.contains_key(&a.server)
  });
  let Some(agent) = matches.next() else {
    vm.blocked = Some("未关联 Wharf 服务器".into());
    return;
  };
  if matches.next().is_some() {
    vm.blocked = Some("多台服务器报告了相同的实例 ID".into());
    return;
  }
  let server = &agent.server;
  vm.server = Some(server.clone());
  if vm.blocked.is_some() {
    return;
  }
  let net = snap.net(&snap.world);
  let reason = if net.core_server.as_ref() == Some(server)
    || snap.api_via.as_deref().map(str::trim) == Some(server)
  {
    Some("控制面或厂商 API 出口使用中")
  } else if !s.hub.is_online(server) {
    Some("Agent 离线")
  } else if snap.world.servers[server].settings.public_ip.is_some() {
    Some("已手动指定公网 IP")
  } else if net.public_ip.get(server) != vm.ip.as_ref() {
    Some("Agent 和云端的公网 IP 不一致")
  } else if snap.world.routes.values().any(|r| {
    snap
      .world
      .route_gateways(&r.spec)
      .into_iter()
      .filter_map(|g| snap.world.gateways.get(g))
      .any(|g| &g.spec.server == server)
      && crate::join::is_core_route(
        &snap.world,
        &net,
        &r.spec,
        s.listen_port,
      )
  }) {
    Some("控制面正在使用这台机器的入口")
  } else if snap
    .world
    .gateways
    .values()
    .any(|g| &g.spec.server == server && !g.spec.layer4.is_empty())
  {
    Some("四层转发入口使用中")
  } else if let Some((name, gateway)) =
    crate::link::link_gateway(&snap.world, server)
    && crate::link::caddy_site(&snap.world, &net, name, gateway)
      .unwrap_or(true)
  {
    Some("反向隧道入口使用中")
  } else {
    None
  };
  vm.blocked = reason.map(str::to_owned);
}

pub(crate) async fn inventory(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(account): Path<String>,
) -> ApiResult<CloudInventory> {
  require_admin(&auth)?;
  let (client, _) = session(&s, &account).await?;
  let mut inventory = read(client.inventory()).await?;
  let snap = snapshot::load(&s.db).await?;
  for vm in &mut inventory.instances {
    link(&s, &snap, &inventory.project, vm);
  }
  Ok(Json(inventory))
}

#[derive(Deserialize)]
pub(crate) struct OptionsQuery {
  zone: Option<String>,
}

pub(crate) async fn options(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(account): Path<String>,
  Query(q): Query<OptionsQuery>,
) -> ApiResult<CloudOptions> {
  require_admin(&auth)?;
  let (client, _) = session(&s, &account).await?;
  Ok(Json(read(client.options(q.zone.as_deref())).await?))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Operation {
  account: String,
  project: String,
  revision: i64,
  seed: String,
  change: Change,
}

impl Operation {
  pub(crate) fn rotating_server(&self) -> Option<&str> {
    match &self.change {
      Change::Create(_) | Change::Firewall(_) | Change::Power(_) => {
        None
      }
      Change::RotateIp(r) => Some(&r.server),
    }
  }

  /// 换绑公网 IP 计划中涉及的保留地址（IP 与云端静态地址名），供盘点排除。
  pub(crate) fn retained_addresses(
    &self,
  ) -> (Vec<String>, Vec<String>) {
    let Change::RotateIp(r) = &self.change else {
      return (Vec::new(), Vec::new());
    };
    let mut ips = Vec::new();
    let mut names = Vec::new();
    if !r.old.ip.is_empty() {
      ips.push(r.old.ip.clone());
    }
    if !r.old.name.is_empty() {
      names.push(r.old.name.clone());
    }
    names.push(format!(
      "wharf-keep-{}",
      &request_id(&self.seed, "keep")[..18]
    ));
    names.push(format!(
      "wharf-reserve-{}",
      &request_id(&self.seed, "reserve")[..18]
    ));
    if let Some(new) = &r.new {
      if !new.ip.is_empty() {
        ips.push(new.ip.clone());
      }
      if !new.name.is_empty() {
        names.push(new.name.clone());
      }
    }
    (ips, names)
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Change {
  Firewall(Box<firewall::Update>),
  Power(Box<power::Power>),
  Create(create::Purchase),
  RotateIp(Box<ip::Rotation>),
}

// 每次厂商写操作有独立且可从已保存计划重算的 UUID。
fn request_id(seed: &str, step: &str) -> String {
  let mut bytes = Sha256::digest(format!("{seed}/{step}"));
  bytes[6] = (bytes[6] & 15) | 0x40;
  bytes[8] = (bytes[8] & 63) | 0x80;
  let h = hex::encode(&bytes[..16]);
  format!(
    "{}-{}-{}-{}-{}",
    &h[..8],
    &h[8..12],
    &h[12..16],
    &h[16..20],
    &h[20..]
  )
}

pub(crate) async fn plan(
  state: &AppState,
  req: CloudPlan,
) -> Result<Planned, ApiError> {
  let account = match &req.cloud {
    CloudAction::Power { server, operation } => {
      return power::plan(
        state,
        server.clone(),
        *operation,
        req.note,
      )
      .await;
    }
    CloudAction::Firewall { .. } => {
      return tokio::time::timeout(
        Duration::from_secs(90),
        firewall::plan(state, req),
      )
      .await
      .map_err(|_| {
        ApiError::new(ErrorCode::Timeout, "读取防火墙超时")
          .with_hint("稍后重新预览")
      })?;
    }
    CloudAction::Create { account, .. }
    | CloudAction::RotateIp { account, .. } => account.clone(),
  };
  let (client, revision) = session(state, &account).await?;
  let snap = snapshot::load(&state.db).await?;
  let required = match &req.cloud {
    CloudAction::Create { .. } => CloudPoint::Create,
    CloudAction::RotateIp { .. } => CloudPoint::Ip,
    CloudAction::Firewall { .. } | CloudAction::Power { .. } => {
      unreachable!()
    }
  };
  let hint_server = points::gcp_hint_server(&snap, &client.project);
  points::require_gcp_point(&client, hint_server, required).await?;
  let mut b = Builder::default();
  b.full_baseline = true;
  let seed = crate::world::new_id("cloud");
  let (change, id, title) = match req.cloud {
    CloudAction::Firewall { .. } | CloudAction::Power { .. } => {
      unreachable!()
    }
    CloudAction::Create {
      name,
      zone,
      machine_type,
      subnet,
      ..
    } => {
      let purchase = create::prepare(
        state,
        &snap,
        &client,
        name,
        zone,
        machine_type,
        subnet,
      )
      .await?;
      let title = if purchase.resume.is_some() {
        "继续接入已有实例，不再购机"
      } else {
        "创建收费实例，安装 Docker 并接入 Wharf"
      };
      let id = b.item(
        format!("cloud/{account}/{}/{}", purchase.zone, purchase.name),
        Layer::Cloud,
        if purchase.resume.is_some() {
          Action::Update
        } else {
          Action::Create
        },
        None,
        Some(json!({
          "project":client.project, "zone":purchase.zone, "name":purchase.name,
          "machine_type":purchase.machine_type, "subnet":purchase.subnet,
          "image":"Debian 12", "disk":"20 GB pd-balanced",
          "ipv4":"临时公网 IPv4", "core":purchase.url
        })),
        vec![Impact::Public],
        format!(
          "{title}。项目 {}，{}，机型 {}，子网 {}，Debian 12，20 GB 均衡磁盘，临时公网 IPv4",
          client.project, purchase.zone, purchase.machine_type, purchase.subnet
        ),
      );
      b.warnings.push("实例、磁盘和公网 IPv4 按 Google Cloud 计费。取消或接入失败不会删除已创建的资源。".into());
      (Change::Create(purchase), id, title)
    }
    CloudAction::RotateIp {
      zone,
      instance,
      address,
      ..
    } => {
      let change = ip::prepare(
        state,
        &snap,
        &client,
        &zone,
        &instance,
        address.as_deref(),
      )
      .await?;
      let title = "更换公网 IPv4，验证入口并更新受管解析";
      let target = change
        .new
        .as_ref()
        .map_or("新申请静态地址", |a| a.ip.as_str());
      let id = b.item(
        format!("cloud/{account}/{zone}/{instance}/ip"),
        Layer::Cloud,
        Action::Update,
        Some(json!({
          "ip":change.old.ip, "tier":change.old.tier, "instance_id":change.vm.view.id
        })),
        Some(json!({
          "ip":target, "tier":change.old.tier, "instance_id":change.vm.view.id,
          "server":change.server, "dns":change.hosts.keys().collect::<Vec<_>>()
        })),
        vec![Impact::Downtime, Impact::Overwrite],
        format!(
          "项目 {}，服务器 {}，{} → {}，涉及 {} 条受管解析",
          client.project, change.server, change.old.ip, target, change.hosts.len()
        ),
      );
      b.warnings.push("换绑会短暂断网。原临时地址会先转为静态地址，原地址保留，闲置地址仍可能计费。手动解析需自行更新。".into());
      (Change::RotateIp(Box::new(change)), id, title)
    }
  };
  let operation = Operation {
    account,
    project: client.project,
    revision,
    seed,
    change,
  };
  b.step(
    vec![id],
    title,
    Step::Cloud {
      operation: Box::new(operation),
    },
  );
  Ok(planner::finish_plan(
    &snap,
    &snap.world,
    b,
    vec![],
    BTreeSet::new(),
    req.note.as_deref(),
  ))
}

pub(crate) async fn execute(
  state: &AppState,
  snap: &Snapshot,
  run_id: &str,
  operation: &Operation,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  if let Change::Power(p) = &operation.change {
    return power::run(
      state, snap, run_id, operation, p, progress, cancel,
    )
    .await;
  }
  if let Change::Firewall(update) = &operation.change {
    return firewall::run(
      state, snap, run_id, operation, update, progress, cancel,
    )
    .await;
  }
  let (session, revision) =
    cancellable(cancel, session(state, &operation.account)).await?;
  if session.project != operation.project
    || revision != operation.revision
  {
    return Err(stale());
  }
  let ctx = Context {
    state,
    client: &session,
    seed: &operation.seed,
    progress,
    cancel,
  };
  match &operation.change {
    Change::Firewall(_) | Change::Power(_) => unreachable!(),
    Change::Create(p) => {
      cancellable(
        cancel,
        points::require_gcp_point(
          &session,
          points::gcp_hint_server(snap, &session.project),
          CloudPoint::Create,
        ),
      )
      .await?;
      cancellable(cancel, create::run(&ctx, snap, p)).await
    }
    Change::RotateIp(r) => {
      cancellable(
        cancel,
        points::require_gcp_point(
          &session,
          Some(&r.server),
          CloudPoint::Ip,
        ),
      )
      .await?;
      ip::run(&ctx, snap, r).await
    }
  }
}

struct Context<'a> {
  state: &'a AppState,
  client: &'a Session,
  seed: &'a str,
  progress: ProgressFn,
  cancel: &'a CancellationToken,
}

impl Context<'_> {
  fn id(&self, step: &str) -> String {
    request_id(self.seed, step)
  }
}
