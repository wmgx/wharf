use hmac::{Hmac, Mac};

use wharf_api_types::agent::{
  CoreMoveAction, CoreMoveControlJob, CoreMoveControlResult,
  SetCoreUrlJob,
};

use wharf_api_types::spec::GatewayKind;

use super::*;

pub(super) const COMPLETED: &str = "core_move.completed";
pub(super) const LOCAL_TAKEOVER: &str = "core_move.local_takeover";
pub(crate) const RETIRED: &str = "core_move.retired.";
const RETAIN_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const SOURCE_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
pub(crate) struct RetiredCore {
  pub move_id: String,
  pub container_id: String,
  pub expires_at: i64,
  pub committed_at: i64,
}

#[derive(Deserialize)]
pub struct SessionRequest {
  pub(super) confirm: String,
}

#[derive(Serialize)]
pub struct Session {
  status: CoreMoveStatus,
  plan: CoreMovePlan,
  takeover: bool,
  pub(super) normal_recreated: bool,
  source_url: Option<String>,
  cutover_timeout_secs: Option<u64>,
  fence_token: OneTimeSecret,
}

pub(super) fn load(
  c: &rusqlite::Connection,
) -> Result<Option<PendingCoreMove>, ApiError> {
  if let Some(pending) = crate::pending::load(c)?.core_move {
    return Ok(Some(pending));
  }
  db::setting(c, COMPLETED)?
    .as_deref()
    .map(serde_json::from_str)
    .transpose()
    .map_err(db::json_err)
}

pub(super) fn proof(
  s: &AppState,
  id: &str,
) -> Result<OneTimeSecret, ApiError> {
  crate::core_rekey::reject_if_pending_rekey(&s.data_dir)?;
  let secret =
    std::fs::read(s.data_dir.join(db::CREDENTIALS_KEY_FILE))
      .map_err(|_| ApiError::internal("无法读取搬迁围栏主密钥"))?;
  if secret.len() != 32 {
    return Err(ApiError::internal("搬迁围栏主密钥格式无效"));
  }
  let mut mac = Hmac::<Sha256>::new_from_slice(&secret)
    .map_err(|_| ApiError::internal("无法生成搬迁围栏凭据"))?;
  mac.update(b"wharf/core-move/fence/v1/");
  mac.update(id.as_bytes());
  Ok(OneTimeSecret(hex::encode(mac.finalize().into_bytes())))
}

pub async fn session(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<SessionRequest>,
) -> ApiResult<Session> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  let p = s
    .db
    .call(|c| load(c))
    .await?
    .ok_or_else(|| ApiError::not_found("没有待续做的控制面搬迁"))?;
  if req.confirm != format!("core-move/{}", p.status.to)
    && req.confirm != "core-move/rollback"
  {
    return Err(confirm_required(&p.status.to).into());
  }
  let fence_token = proof(&s, &p.status.move_id)?;
  if hash(&fence_token.0) != p.fence_hash {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "无法恢复旧版本生成的围栏凭据",
      )
      .with_hint("使用 wharf ops core unfreeze-move 解冻，再重新搬迁")
      .into(),
    );
  }
  Ok(Json(Session {
    status: p.status,
    plan: p.plan,
    takeover: s.core_move.takeover || !s.core_move.frozen(),
    normal_recreated: p.normal_recreated,
    source_url: p.source_url,
    cutover_timeout_secs: p.cutover_timeout_secs,
    fence_token,
  }))
}

fn control_step(action: &CoreMoveAction) -> Option<&'static str> {
  match action {
    CoreMoveAction::SwitchGateway { .. } => Some("SwitchGateway"),
    CoreMoveAction::StopOld { .. } => Some("StopOld"),
    CoreMoveAction::CheckOld { .. } => Some("CheckOld"),
    CoreMoveAction::Retire { .. } => Some("Retire"),
    CoreMoveAction::Ack => Some("Ack"),
    _ => None,
  }
}

pub(super) async fn control(
  s: &AppState,
  p: &PendingCoreMove,
  server: &str,
  action: CoreMoveAction,
  timeout: Duration,
  cancel: &CancellationToken,
) -> Result<CoreMoveControlResult, ApiError> {
  if let Some(step) = control_step(&action) {
    report_cutover(s, format!("等待 {server} 的 agent 完成 {step}"));
  }
  s.hub
    .call(
      server,
      AgentOp::CoreMoveControl(CoreMoveControlJob {
        move_id: p.status.move_id.clone(),
        action,
      }),
      timeout,
      None,
      cancel,
    )
    .await
}

async fn control_from(
  s: &AppState,
  p: &PendingCoreMove,
  action: CoreMoveAction,
  timeout: Duration,
  cancel: &CancellationToken,
) -> Result<CoreMoveControlResult, ApiError> {
  let server = p.status.from.as_str();
  let Some((conn_id, _)) = s.hub.connected_identity(server) else {
    return Err(crate::hub::offline(server));
  };
  if let Some(step) = control_step(&action) {
    report_cutover(s, format!("等待 {server} 的 agent 完成 {step}"));
  }
  let call = s.hub.call_bound(
    (server, conn_id),
    AgentOp::CoreMoveControl(CoreMoveControlJob {
      move_id: p.status.move_id.clone(),
      action,
    }),
    timeout,
    None,
    cancel,
  );
  match tokio::time::timeout(timeout, call).await {
    Ok(result) => result,
    Err(_) => {
      // 旧机静默无应答时逐出僵死连接，避免后续强切或重试一直被旧连接拦住。
      s.hub.disconnect_conn(server, conn_id);
      Err(crate::hub::offline(server))
    }
  }
}

pub(super) fn report_cutover(s: &AppState, step: String) {
  let mut current = s
    .core_move
    .progress
    .lock()
    .unwrap_or_else(|e| e.into_inner());
  if current.as_ref() != Some(&step) {
    tracing::info!("控制面搬迁：{step}");
    *current = Some(step);
  }
}

async fn change_url(
  s: &AppState,
  p: &PendingCoreMove,
  server: &str,
  url: String,
  only_private: bool,
  watchdog_secs: u64,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  report_cutover(
    s,
    format!("等待 {server} 的 agent 完成 SetCoreUrl"),
  );
  s.hub
    .call::<serde_json::Value>(
      server,
      AgentOp::SetCoreUrl(SetCoreUrlJob {
        move_id: p.status.move_id.clone(),
        url,
        only_private,
        watchdog_secs,
      }),
      RPC_TIMEOUT,
      None,
      cancel,
    )
    .await?;
  Ok(())
}

fn routes_for_move(
  world: &crate::world::World,
  p: &PendingCoreMove,
) -> Result<crate::world::World, ApiError> {
  let mut new = world.clone();
  for (host, previous) in &p.previous_routes {
    let route = new
      .routes
      .get_mut(host)
      .filter(|row| row.spec.upstream.as_ref() == Some(previous))
      .ok_or_else(|| {
        ApiError::new(
          ErrorCode::Conflict,
          "控制面入口与冻结时的配置不一致",
        )
      })?;
    route.spec.upstream = Some(p.plan.listen.clone());
  }
  Ok(new)
}

fn target_net(
  snap: &crate::snapshot::Snapshot,
  world: &crate::world::World,
  mut net: crate::render::Net,
  p: &PendingCoreMove,
) -> Result<crate::render::Net, ApiError> {
  let listen: SocketAddr = p
    .plan
    .listen
    .parse()
    .map_err(|_| ApiError::invalid("新控制面监听地址无效"))?;
  let to = &p.status.to;
  net.core_server = Some(to.clone());
  net.core_ips = Some(
    net
      .lan_ips
      .get(to)
      .into_iter()
      .chain(net.lan_addrs.get(to))
      .flatten()
      .cloned()
      .chain((!listen.ip().is_loopback()).then(
        || match listen.ip() {
          std::net::IpAddr::V4(ip) => ip.to_string(),
          std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        },
      ))
      .collect(),
  );
  net.core_listener =
    Some((listen.port(), listen.ip().is_loopback()));
  let url = crate::join::default_url_with(
    world,
    &net,
    listen.port(),
    Some(&p.plan.core_url),
  );
  if net.gate_public.is_some() {
    net.gate_login = url.clone();
  }
  net.acme_dns_url =
    url.filter(|url| crate::caddy_validate::valid_public_url(url));
  net.heartbeat_url = Some(
    snap
      .heartbeat_url
      .clone()
      .unwrap_or_else(|| p.plan.core_url.clone()),
  );
  Ok(net)
}

fn move_tunnel_configs(
  snap: &crate::snapshot::Snapshot,
  p: &PendingCoreMove,
  restore: bool,
) -> Result<Vec<(String, crate::snapshot::GatewayRender)>, ApiError> {
  let mut world = snap.world.clone();
  let mut names = std::collections::BTreeSet::new();
  for (host, previous) in &p.previous_routes {
    let route = world.routes.get_mut(host).ok_or_else(|| {
      ApiError::new(ErrorCode::Conflict, "控制面路由已变化")
    })?;
    route.spec.upstream = Some(if restore {
      previous.clone()
    } else {
      p.plan.listen.clone()
    });
    names.extend(
      world
        .route_gateways(&world.routes[host].spec)
        .into_iter()
        .filter(|name| {
          world.gateways.get(*name).is_some_and(|row| {
            row.spec.kind == GatewayKind::CloudflareTunnel
          })
        })
        .map(str::to_owned),
    );
  }
  let mut net = snap.net(&world);
  if restore {
    net.core_server = Some(p.status.from.clone());
  } else {
    net = target_net(snap, &world, net, p)?;
  }
  names
    .into_iter()
    .map(|name| {
      let config =
        crate::snapshot::gateway_render(&world, &net, &name)?;
      Ok((name, config))
    })
    .collect()
}

pub(super) async fn switch_tunnels(
  s: &AppState,
  p: &PendingCoreMove,
  restore: bool,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let configs = move_tunnel_configs(&snap, p, restore)?;
  // 等所有厂商请求结束后再决定是否回退，避免恢复与仍在切换的请求交错。
  futures_util::future::join_all(configs.iter().map(
    |(name, config)| {
      crate::tunnel::switch_existing_rules(
        &snap, name, config, cancel,
      )
    },
  ))
  .await
  .into_iter()
  .collect()
}

pub(super) struct GatewaySwitch {
  server: String,
  project: String,
  config: String,
  hash: String,
}

pub(super) async fn gateways(
  s: &AppState,
  p: &PendingCoreMove,
) -> Result<Vec<GatewaySwitch>, ApiError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let listen = p
    .plan
    .listen
    .parse::<SocketAddr>()
    .map_err(|_| ApiError::invalid("新控制面监听地址无效"))?;
  let remote: std::collections::BTreeSet<_> = p
    .plan
    .core_routes
    .iter()
    .filter_map(|host| snap.world.routes.get(host))
    .flat_map(|route| snap.world.route_gateways(&route.spec))
    .filter_map(|name| snap.world.gateways.get(name))
    .map(|row| row.spec.server.as_str())
    .filter(|name| *name != p.status.to)
    .collect();
  let cancel = CancellationToken::new();
  futures_util::future::try_join_all(remote.into_iter().map(
    |server| {
      let cancel = &cancel;
      async move {
        let result: wharf_api_types::agent::NetProbeResult = s
          .hub
          .call(
            server,
            AgentOp::NetProbe(wharf_api_types::agent::NetProbeJob {
              kind: wharf_api_types::net_probe::NetProbeKind::Tcp,
              target: listen.to_string(),
              timeout_secs: 5,
              egress: false,
              container: None,
            }),
            Duration::from_secs(8),
            None,
            cancel,
          )
          .await?;
        if result.tcp.is_none() {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            format!("网关服务器 {server} 无法访问新控制面监听地址"),
          ));
        }
        Ok(())
      }
    },
  ))
  .await?;
  render_gateways(s, &snap, p, false).await
}

pub(super) async fn validate_gateways(
  s: &AppState,
  snap: &crate::snapshot::Snapshot,
  p: &PendingCoreMove,
) -> Result<(), ApiError> {
  render_gateways(s, snap, p, true).await?;
  move_tunnel_configs(snap, p, false)?;
  Ok(())
}

async fn render_gateways(
  s: &AppState,
  snap: &crate::snapshot::Snapshot,
  p: &PendingCoreMove,
  preflight: bool,
) -> Result<Vec<GatewaySwitch>, ApiError> {
  let world = &snap.world;
  let updated = routes_for_move(world, p)?;
  let current = snap.net(world);
  let target = target_net(snap, &updated, current.clone(), p)?;
  let mut key = None;
  let mut changes = Vec::new();
  for (name, row) in &world.gateways {
    if row.spec.kind == GatewayKind::CloudflareTunnel {
      continue;
    }
    let before =
      crate::snapshot::gateway_render(world, &current, name)?;
    let after =
      crate::snapshot::gateway_render(&updated, &target, name)?;
    if before.config == after.config {
      continue;
    }
    if row.spec.kind != GatewayKind::Caddy {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "控制面切流需要支持本地回滚的 Caddy 网关",
      ));
    }
    if preflight {
      s.hub.require_core_move(&row.spec.server)?;
    }
    if !p.participants.contains(&row.spec.server) {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "网关未包含在冻结快照，请回退后重新搬迁",
      ));
    }
    let acme_url;
    let acme = if after.needs_acme_dns {
      let secret = snap
        .secrets
        .get(&crate::acme_dns::secret_name(name))
        .ok_or_else(|| {
          ApiError::not_found("网关缺少已有 DNS 验证凭据")
        })?;
      acme_url = crate::snapshot::acme_dns_url_for(
        &updated,
        &target,
        name,
        &after.sites,
      )
      .ok_or_else(|| ApiError::invalid("缺少 DNS 验证回调地址"))?;
      Some(crate::render::AcmeDnsFill {
        key: secret,
        url: &acme_url,
      })
    } else {
      None
    };
    if key.is_none()
      && after.sites.iter().any(|site| {
        site.gate.is_some()
          || site.inject.as_ref().is_some_and(|i| i.auth_only)
      })
    {
      // 真实密钥在冻结事务里初始化。
      key = Some(if preflight {
        "0".repeat(64)
      } else {
        crate::gate::revocations::config_key(&s.db).await?
      });
    }
    let acme_eab = if row.spec.tls
      == wharf_api_types::spec::GatewayTls::Auto
      && let Some(ca) = &row.spec.acme_ca
      && let (Some(kid_name), Some(hmac_name)) =
        (&ca.eab_kid_secret, &ca.eab_hmac_secret)
    {
      let kid = snap.secrets.get(kid_name).ok_or_else(|| {
        ApiError::not_found(format!(
          "网关缺少 ACME EAB 密钥 {kid_name}"
        ))
      })?;
      let hmac = snap.secrets.get(hmac_name).ok_or_else(|| {
        ApiError::not_found(format!(
          "网关缺少 ACME EAB 密钥 {hmac_name}"
        ))
      })?;
      crate::caddy_validate::validate_acme_eab_fill(kid, hmac)?;
      Some(crate::render::AcmeEabFill {
        key_id: kid,
        mac_key: hmac,
      })
    } else {
      None
    };
    let config = crate::snapshot::gateway_render_with_fill(
      &updated,
      &target,
      name,
      crate::render::CaddyFill {
        acme_dns: acme,
        acme_eab,
        gate_revocation_key: key.as_deref(),
        ..Default::default()
      },
    )?
    .config;
    changes.push(GatewaySwitch {
      server: row.spec.server.clone(),
      project: crate::world::gateway_project(name),
      config,
      hash: after.config_hash,
    });
  }
  Ok(changes)
}

pub async fn cutover(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<FenceRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  // 入口重载可能断开当前 CLI 隧道。
  tokio::spawn(async move { cutover_inner(&s, &req).await })
    .await
    .map_err(|_| ApiError::internal("切换控制面入口异常结束"))?
    .map(Json)
    .map_err(Into::into)
}

pub(super) async fn cutover_inner(
  s: &Arc<AppState>,
  req: &FenceRequest,
) -> Result<CoreMoveStatus, ApiError> {
  let _operation =
    s.core_move.operation.try_lock().map_err(|_| busy())?;
  reject_if_rekey_blocked(s)?;
  if s.core_move.takeover {
    return Ok(checked_fence(s, req).await?.status);
  }
  let mut p = source_fence(s, req).await?;
  if !matches!(p.status.phase.as_str(), "staged" | "cutting_over") {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "须先还原目标控制面",
    ));
  }
  let changes = if p.status.phase == "staged" {
    if staged_container(s, &p).await?.is_none() {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "目标控制面未就绪，请续做还原",
      ));
    }
    let changes = gateways(s, &p).await?;
    p.status.phase = "cutting_over".into();
    // 旧机停掉后永远不能靠冻结 TTL 自行恢复为可写。
    let persisted = p.clone();
    s.db
      .call(move |c| {
        with_fence_write(c, |c| {
          let tx = c.transaction().map_err(db::sql_err)?;
          db::set_setting(&tx, FENCE_EXPIRY, None)?;
          crate::pending::put_core_move(
            &tx,
            &persisted.status.move_id,
            &persisted,
          )?;
          tx.commit().map_err(db::sql_err)
        })
      })
      .await?;
    changes
  } else {
    let snap = crate::snapshot::load(&s.db).await?;
    render_gateways(s, &snap, &p, false).await?
  };
  let cancelled = CancellationToken::new();
  let _cancel = cancelled.clone().drop_guard();
  let resume = p.cutover_gateways_queued;
  let changes = changes
    .into_iter()
    .filter(|change| !resume || s.hub.is_online(&change.server));
  switch_gateways(s, &p, changes, &cancelled).await?;
  if !p.cutover_gateways_queued {
    p.cutover_gateways_queued = true;
    persist_phase(s, &p).await?;
  }
  futures_util::future::try_join_all(
    p.participants
      .iter()
      .filter(|name| {
        **name != p.status.from
          && **name != p.status.to
          && s.hub.is_online(name)
      })
      .map(|name| {
        change_url(
          s,
          &p,
          name,
          p.plan.core_url.clone(),
          !p.plan.core_routes.is_empty(),
          cutover_watch(&p),
          &cancelled,
        )
      }),
  )
  .await?;
  switch_tunnels(s, &p, false, &cancelled).await?;
  if !p.cutover_target_url_started || s.hub.is_online(&p.status.to) {
    if !p.cutover_target_url_started {
      s.hub.require_core_move(&p.status.to)?;
      // 地址写入后目标 agent 可能已离开，即使旧核没收到回执。
      p.cutover_target_url_started = true;
      persist_phase(s, &p).await?;
    }
    change_target_url(s, &p, &cancelled).await?;
  }
  stop_old(s, &p, &cancelled).await?;
  Ok(p.status)
}

fn cutover_watch(p: &PendingCoreMove) -> u64 {
  p.cutover_timeout_secs
    .unwrap_or(CORE_MOVE_WATCHDOG_SECS)
    .max(CORE_MOVE_WATCHDOG_MIN_SECS)
}

async fn switch_gateways(
  s: &AppState,
  p: &PendingCoreMove,
  changes: impl Iterator<Item = GatewaySwitch> + Send,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  futures_util::future::join_all(changes.map(|change| async move {
    control(
      s,
      p,
      &change.server,
      CoreMoveAction::SwitchGateway {
        project: change.project,
        config: change.config,
        hash: change.hash,
        watchdog_secs: cutover_watch(p),
      },
      RPC_TIMEOUT,
      cancel,
    )
    .await
    .map(|_| ())
  }))
  .await
  .into_iter()
  .collect()
}

async fn change_target_url(
  s: &AppState,
  p: &PendingCoreMove,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let listen: SocketAddr = p
    .plan
    .listen
    .parse()
    .map_err(|_| ApiError::invalid("新控制面监听地址无效"))?;
  change_url(
    s,
    p,
    &p.status.to,
    format!("http://{listen}"),
    false,
    cutover_watch(p),
    cancel,
  )
  .await
}

async fn stop_old(
  s: &AppState,
  p: &PendingCoreMove,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  control_from(
    s,
    p,
    CoreMoveAction::StopOld {
      container_id: p.old_container_id.clone(),
      watchdog_secs: cutover_watch(p) + 30,
      url: p.plan.core_url.clone(),
    },
    RPC_TIMEOUT,
    cancel,
  )
  .await?;
  Ok(())
}

#[derive(Deserialize)]
pub struct CommitRequest {
  #[serde(flatten)]
  pub(super) fence: FenceRequest,
  #[serde(default)]
  pub(super) force_fence: bool,
}

pub async fn commit(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<CommitRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  tokio::spawn(async move { commit_inner(&s, auth, req).await })
    .await
    .map_err(|_| ApiError::internal("提交控制面搬迁异常结束"))?
}

pub(super) async fn commit_inner(
  s: &Arc<AppState>,
  auth: Auth,
  req: CommitRequest,
) -> ApiResult<CoreMoveStatus> {
  let _operation =
    s.core_move.operation.try_lock().map_err(|_| busy())?;
  reject_if_rekey_blocked(s)?;
  let mut p = checked_fence(s, &req.fence).await?;
  if matches!(p.status.phase.as_str(), "committed" | "done") {
    return Ok(Json(p.status));
  }
  let on_target = s.core_move.takeover
    && s.core_move.frozen()
    && matches!(p.status.phase.as_str(), "staged" | "cutting_over");
  let on_source =
    !s.core_move.takeover && p.status.phase == "cutting_over";
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let forced =
    on_target && req.force_fence && !s.hub.is_online(&p.status.from);
  if on_target {
    p.status.warnings = wait_for_agents(s, &p, forced)?;
  }
  let mut resume_cutover = false;
  if on_source || (on_target && !forced) {
    let timeout = if on_source {
      SOURCE_CHECK_TIMEOUT
    } else {
      RPC_TIMEOUT
    };
    let check = control_from(
      s,
      &p,
      CoreMoveAction::CheckOld {
        container_id: p.old_container_id.clone(),
      },
      timeout,
      &cancel,
    )
    .await?;
    if check.rolled_back {
      return Err(
        ApiError::new(ErrorCode::Conflict, "旧机看门狗已回退切流")
          .into(),
      );
    }
    if on_target && !check.stopped {
      if check.stop_scheduled {
        return Err(
          ApiError::new(ErrorCode::Busy, "旧控制面尚未停止").into(),
        );
      }
      resume_cutover = true;
    }
  }
  if !on_target {
    return Err(
      ApiError::new(ErrorCode::Busy, "等待切换到目标控制面").into(),
    );
  }
  change_target_url(s, &p, &cancel).await?;
  report_cutover(
    s,
    format!("等待 {} 的 agent 完成 ProbeCoreHost", p.status.to),
  );
  let local = crate::core_node::require_verified_target(
    s,
    &p.status.to,
    &cancel,
  )
  .await?;
  if local.container_id.is_none() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "目标控制面的同机校验未通过",
      )
      .into(),
    );
  }
  if resume_cutover {
    // 源机 agent 可能已沿入口迁走，剩余步骤必须由目标控制面发出。
    let snap = crate::snapshot::load(&s.db).await?;
    let changes = render_gateways(s, &snap, &p, false).await?;
    switch_gateways(s, &p, changes.into_iter(), &cancel).await?;
    switch_tunnels(s, &p, false, &cancel).await?;
    stop_old(s, &p, &cancel).await?;
    return Err(
      ApiError::new(ErrorCode::Busy, "等待旧控制面停止").into(),
    );
  }
  p.force_fenced = forced;
  if forced {
    p.status.warnings.push(format!(
      "旧机 {} 离线，已按人工确认的持久围栏提交",
      p.status.from
    ));
  }
  let now = db::now_ms();
  let expires_at = now.saturating_add(RETAIN_MS);
  if !forced {
    control_from(
      s,
      &p,
      CoreMoveAction::Retire {
        container_id: p.old_container_id.clone(),
        expires_at,
      },
      RPC_TIMEOUT,
      &cancel,
    )
    .await?;
  }
  let snapshot = crate::snapshot::load(&s.db).await?;
  let tunnel_configs = move_tunnel_configs(&snapshot, &p, false)?;
  let required = super::preflight::route_agents(
    &snapshot.world,
    &p.plan.core_routes,
  );
  futures_util::future::try_join_all(
    required
      .iter()
      .copied()
      .filter(|name| *name != p.status.from && *name != p.status.to)
      .map(|name| {
        control(
          s,
          &p,
          name,
          CoreMoveAction::Ack,
          RPC_TIMEOUT,
          &cancel,
        )
      }),
  )
  .await?;
  let _ = futures_util::future::join_all(
    p.participants
      .iter()
      .filter(|name| {
        **name != p.status.from
          && **name != p.status.to
          && !required.contains(name.as_str())
          && s.hub.is_online(name)
      })
      .map(|name| {
        control(
          s,
          &p,
          name,
          CoreMoveAction::Ack,
          Duration::from_secs(3),
          &cancel,
        )
      }),
  )
  .await;
  // 核心两端都 ACK 后才放开写入。旧数据库继续保留围栏。
  control(
    s,
    &p,
    &p.status.to,
    CoreMoveAction::Ack,
    RPC_TIMEOUT,
    &cancel,
  )
  .await?;
  if !forced {
    control_from(s, &p, CoreMoveAction::Ack, RPC_TIMEOUT, &cancel)
      .await?;
  }
  let _writes = s.core_move.drain_writes().await?;
  p.status.phase = "committed".into();
  p.staged_container = local.container_id;
  let saved = p.clone();
  let actor = auth.name;
  s.db.call(move |c| with_fence_write(c, |c| {
    let tx = c.transaction().map_err(db::sql_err)?;
    for (host, previous) in &saved.previous_routes {
      let changed = tx.execute("UPDATE resources SET spec = json_set(spec, '$.upstream', ?1), version = version + 1, updated_at = ?2 WHERE kind = 'route' AND name = ?3 AND json_extract(spec, '$.upstream') = ?4",
        rusqlite::params![saved.plan.listen, now, host, previous]).map_err(db::sql_err)?;
      if changed != 1 {
        return Err(ApiError::new(ErrorCode::Conflict, "控制面路由已发生变化"));
      }
    }
    for (gateway, render) in &tunnel_configs {
      tx.execute("UPDATE tunnels SET config_hash = ?1 WHERE gateway = ?2", rusqlite::params![render.config_hash, gateway]).map_err(db::sql_err)?;
    }
    let retired = serde_json::to_string(&RetiredCore {
      move_id: saved.status.move_id.clone(), container_id: saved.old_container_id.clone(),
      committed_at: now, expires_at,
    }).map_err(db::json_err)?;
    db::set_setting(&tx, &format!("{RETIRED}{}", saved.status.from), Some(&retired))?;
    db::set_setting(&tx, crate::core_node::SERVER_KEY, Some(&saved.status.to))?;
    db::set_setting(&tx, crate::core_node::PUBKEY_KEY, Some(&local.public_key))?;
    db::set_setting(&tx, LOCAL_TAKEOVER, Some(&saved.status.move_id))?;
    db::set_setting(&tx, FENCE, None)?;
    db::set_setting(&tx, FENCE_EXPIRY, None)?;
    crate::pending::put_core_move(&tx, &saved.status.move_id, &saved)?;
    record_move(&tx, actor, "commit", format!("控制面搬迁 {} 已提交", saved.status.move_id), None)?;
    tx.commit().map_err(db::sql_err)
  })).await?;
  s.db.call(|c| query_only(c, false)).await?;
  s.core_move
    .lock
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .take();
  s.core_move.frozen.store(false, Ordering::Release);
  if let Err(e) = s.db.migrate_credentials().await {
    tracing::warn!("换机提交后迁移静态凭据失败：{}", e.message);
  }
  let _ = crate::snapshot::sync_runtime(&s.db).await;
  Ok(Json(p.status))
}

#[derive(Deserialize)]
pub struct FinishRequest {
  #[serde(flatten)]
  pub(super) fence: FenceRequest,
  #[serde(default)]
  pub(super) complete: bool,
}

pub async fn finish(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<FinishRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  let _operation =
    s.core_move.operation.try_lock().map_err(|_| busy())?;
  reject_if_rekey_blocked(&s)?;
  let mut p = checked_fence(&s, &req.fence).await?;
  if p.status.phase == "done" {
    return Ok(Json(p.status));
  }
  if p.status.phase != "committed" || s.core_move.frozen() {
    return Err(
      ApiError::new(ErrorCode::Conflict, "须先提交控制面搬迁").into(),
    );
  }
  if !p.normal_recreated {
    let listen = p
      .plan
      .listen
      .parse()
      .map_err(|_| ApiError::invalid("新控制面监听地址无效"))?;
    let id = p
      .staged_container
      .clone()
      .ok_or_else(|| ApiError::internal("缺少目标控制面容器 ID"))?;
    let cancel = CancellationToken::new();
    let _cancel = cancel.clone().drop_guard();
    if let Err(err) = control(
      &s,
      &p,
      &p.status.to,
      CoreMoveAction::RecreateNormal {
        container_id: id,
        listen,
      },
      Duration::from_secs(120),
      &cancel,
    )
    .await
      && (s.core_move.takeover || err.code != ErrorCode::InvalidInput)
    {
      return Err(err.into());
    }
    for name in
      [&p.status.to, &p.status.from].into_iter().filter(|name| {
        !(p.force_fenced && name.as_str() == p.status.from)
      })
    {
      control(
        &s,
        &p,
        name,
        CoreMoveAction::CleanupStage,
        RPC_TIMEOUT,
        &cancel,
      )
      .await?;
    }
    p.normal_recreated = true;
    if !req.complete {
      let saved = p.clone();
      s.db
        .call(move |c| {
          let tx = c.transaction().map_err(db::sql_err)?;
          crate::pending::put_core_move(
            &tx,
            &saved.status.move_id,
            &saved,
          )?;
          tx.commit().map_err(db::sql_err)
        })
        .await?;
    }
  }
  if req.complete {
    p.status.phase = "done".into();
    let saved = p.clone();
    s.db
      .call(move |c| {
        let tx = c.transaction().map_err(db::sql_err)?;
        if crate::core_backup::target(&tx)?.as_deref()
          == Some(&saved.status.to)
        {
          return Err(ApiError::new(
            ErrorCode::Conflict,
            "控制面备份仍与当前控制面同机",
          ));
        }
        let text =
          serde_json::to_string(&saved).map_err(db::json_err)?;
        db::set_setting(&tx, COMPLETED, Some(&text))?;
        crate::pending::clear(&tx, KIND, TARGET)?;
        tx.commit().map_err(db::sql_err)
      })
      .await?;
    completion_receipt(&s, &auth, peer, &headers, &p.status).await;
  }
  Ok(Json(p.status))
}

// 旧控制面接回写入权之后才允许删除目标容器。
pub async fn rollback(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<FenceRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  tokio::spawn(async move { rollback_inner(&s, auth, req).await })
    .await
    .map_err(|_| ApiError::internal("控制面搬迁回退异常结束"))?
    .map(Json)
    .map_err(Into::into)
}

async fn cancel_rollback_fence(
  s: &AppState,
  p: &PendingCoreMove,
) -> Result<(), ApiError> {
  let _writes = s.core_move.drain_writes().await?;
  let done = p.status.phase == "done";
  s.db
    .call(move |c| {
      with_fence_write(c, |c| {
        let tx = c.transaction().map_err(db::sql_err)?;
        db::set_setting(&tx, FENCE, None)?;
        if done {
          crate::pending::clear(&tx, KIND, TARGET)?;
        }
        tx.commit().map_err(db::sql_err)
      })?;
      query_only(c, false)
    })
    .await?;
  s.safe_mode.store(p.previously_safe, Ordering::Release);
  s.core_move
    .lock
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .take();
  s.core_move.frozen.store(false, Ordering::Release);
  super::recovery::recover_after_boot(s).await;
  if let Err(e) = s.db.migrate_credentials().await {
    tracing::warn!("解冻后迁移静态凭据失败：{}", e.message);
  }
  let _ = crate::snapshot::sync_runtime(&s.db).await;
  Ok(())
}

pub(super) async fn rollback_inner(
  s: &Arc<AppState>,
  auth: Auth,
  mut req: FenceRequest,
) -> Result<CoreMoveStatus, ApiError> {
  let _operation = s.core_move.operation.lock().await;
  let confirmed_loss = req.confirm == "core-move/rollback";
  if confirmed_loss {
    let p =
      s.db.call(|c| load(c)).await?.ok_or_else(|| {
        ApiError::not_found("没有待回退的控制面搬迁")
      })?;
    req.confirm = format!("core-move/{}", p.status.to);
  }
  let mut p = checked_fence(s, &req).await?;
  let post_commit = matches!(
    p.status.phase.as_str(),
    "committed" | "done" | "rolling_back"
  );
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  if post_commit {
    if !confirmed_loss {
      return Err(
        ApiError::new(
          ErrorCode::ConfirmRequired,
          "回退将丢失切换后新产生的配置和运行数据",
        )
        .with_hint("确认后加 --confirm core-move/rollback"),
      );
    }
    let retired_key = format!("{RETIRED}{}", p.status.from);
    let retained = s
      .db
      .call(move |c| {
        let value =
          db::setting(c, &retired_key)?.ok_or_else(|| {
            ApiError::not_found("旧控制面的保留记录不存在")
          })?;
        serde_json::from_str::<RetiredCore>(&value)
          .map_err(db::json_err)
      })
      .await?;
    if retained.move_id != p.status.move_id
      || (p.status.phase != "rolling_back"
        && retained.expires_at <= db::now_ms())
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "旧控制面保留期已结束",
      ));
    }
    if retained.container_id != p.old_container_id {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "旧控制面容器已变化",
      ));
    }
  }
  let on_target = s.core_move.takeover || post_commit;
  if on_target {
    // 旧机离线时保留新控制面的写入能力。
    if let Err(error) = s.hub.require_core_move(&p.status.from) {
      if post_commit
        && p.status.phase != "rolling_back"
        && s.core_move.frozen()
      {
        cancel_rollback_fence(s, &p).await?;
      }
      if error.code != ErrorCode::AgentOffline {
        return Err(error);
      }
      if matches!(
        p.status.phase.as_str(),
        "rolling_back" | "returning"
      ) {
        return Err(ApiError::new(
          ErrorCode::Busy,
          "等待旧控制面接管",
        ));
      }
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "旧机 agent 离线，回退已拒绝",
      ));
    }
    if !s.core_move.frozen() {
      let _draining = s.core_move.start_drain();
      let _writes = s.core_move.drain_writes().await?;
      let lock = s.locks.acquire(LockSpec::Global, "控制面回退")?;
      p.previously_safe = s.safe_mode.load(Ordering::Acquire);
      let saved = p.clone();
      let actor = auth.name.clone();
      s.db
        .call(move |c| {
          let tx = c.transaction().map_err(db::sql_err)?;
          db::set_setting(&tx, FENCE, Some(&saved.status.move_id))?;
          crate::pending::put_core_move(
            &tx,
            &saved.status.move_id,
            &saved,
          )?;
          record_move(
            &tx,
            actor,
            "rollback",
            format!("控制面搬迁 {} 开始回退", saved.status.move_id),
            None,
          )?;
          tx.commit().map_err(db::sql_err)?;
          query_only(c, true)
        })
        .await?;
      s.safe_mode.store(true, Ordering::Release);
      *s.core_move.lock.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(lock);
      s.core_move.frozen.store(true, Ordering::Release);
    }
    if post_commit && p.status.phase != "rolling_back" {
      let start = control(
        s,
        &p,
        &p.status.from,
        CoreMoveAction::StartOld {
          container_id: p.old_container_id.clone(),
          authorize: false,
          post_commit,
        },
        RPC_TIMEOUT,
        &cancel,
      )
      .await;
      if let Err(error) = start {
        // 尚未交还写入权，此时可以解除新控制面的围栏。
        cancel_rollback_fence(s, &p).await?;
        return Err(error);
      }
      p.status.phase = "rolling_back".into();
      persist_phase(s, &p).await?;
    }
    if !post_commit && p.status.phase != "returning" {
      p.status.phase = "returning".into();
      persist_phase(s, &p).await?;
    }
    control(
      s,
      &p,
      &p.status.from,
      CoreMoveAction::StartOld {
        container_id: p.old_container_id.clone(),
        authorize: true,
        post_commit,
      },
      RPC_TIMEOUT,
      &cancel,
    )
    .await?;
    for name in
      p.participants.iter().filter(|name| **name != p.status.to)
    {
      if !s.hub.is_online(name) {
        continue;
      }
      control(
        s,
        &p,
        name,
        CoreMoveAction::Rollback {
          stop_new: false,
          confirmed_loss: true,
        },
        RPC_TIMEOUT,
        &cancel,
      )
      .await?;
    }
    switch_tunnels(s, &p, true, &cancel).await?;
    control(
      s,
      &p,
      &p.status.to,
      CoreMoveAction::Rollback {
        stop_new: false,
        confirmed_loss: true,
      },
      RPC_TIMEOUT,
      &cancel,
    )
    .await?;
    return Ok(p.status);
  }

  if p.status.phase == "cutting_over" {
    let ready = control(
      s,
      &p,
      &p.status.from,
      CoreMoveAction::CheckRollback {
        container_id: p.old_container_id.clone(),
      },
      RPC_TIMEOUT,
      &cancel,
    )
    .await?;
    if !ready.rolled_back {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "等待目标控制面交还写入权",
      ));
    }
    for name in
      p.participants.iter().filter(|name| s.hub.is_online(name))
    {
      control(
        s,
        &p,
        name,
        CoreMoveAction::Rollback {
          stop_new: false,
          confirmed_loss: true,
        },
        RPC_TIMEOUT,
        &cancel,
      )
      .await?;
    }
    switch_tunnels(s, &p, true, &cancel).await?;
    p.status.phase = "rolled_back".into();
    persist_phase(s, &p).await?;
  }
  let status = super::recovery::thaw(
    s,
    req.move_id,
    auth.name,
    None,
    "回退后解冻",
  )
  .await?;
  // 此处仍在旧控制面处理请求，且已恢复写入。
  if control(
    s,
    &p,
    &p.status.to,
    CoreMoveAction::Rollback {
      stop_new: true,
      confirmed_loss: true,
    },
    RPC_TIMEOUT,
    &cancel,
  )
  .await
  .is_err()
  {
    let mut status = status;
    status
      .warnings
      .push("目标控制面可能仍处于冻结状态，请核对目标容器".into());
    return Ok(status);
  }
  Ok(status)
}
