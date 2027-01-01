use std::{
  net::{IpAddr, SocketAddr},
  sync::Arc,
  time::Duration,
};

use axum::{Json, extract::State};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, CoreMoveCheckJob, CoreMoveCheckResult},
  spec::GatewayKind,
  view::{CoreMovePlan, CoreMovePreflight},
};

use super::require_move;
use crate::{
  api::ApiResult, auth::Auth, render::Net, state::AppState,
  world::World,
};

const MIB: u64 = 1024 * 1024;
const PROBE: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Deserialize)]
pub struct PlanQuery {
  pub(super) to: String,
  listen: Option<SocketAddr>,
  core_url: Option<String>,
  image: Option<String>,
  backup_to: Option<String>,
  memory: Option<u64>,
  memory_swap: Option<u64>,
  via: Option<String>,
  bwlimit: Option<u32>,
  transfer_timeout_secs: Option<u64>,
  #[serde(default)]
  force_memory: bool,
  #[serde(default)]
  archive_existing: bool,
}

pub async fn plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  axum::extract::Query(req): axum::extract::Query<PlanQuery>,
) -> ApiResult<CoreMovePlan> {
  require_move(&auth)?;
  Ok(Json(make_plan(&s, req).await?.0))
}

fn memory_ok(
  p: &CoreMovePreflight,
  memory: u64,
  memory_swap: u64,
) -> bool {
  p.mem_available.saturating_add(p.swap_free) >= memory_swap
    && (p.mem_available >= memory
      || (p.swap_total >= memory_swap
        && p.mem_available >= memory.min(160 * MIB)))
}

pub(super) fn route_agents<'a>(
  world: &'a World,
  core_routes: &[String],
) -> std::collections::BTreeSet<&'a str> {
  world
    .routes
    .iter()
    .filter(|(name, row)| {
      core_routes.contains(name)
        || row.spec.uses_gate()
        || row.spec.uses_inject_auth()
    })
    .flat_map(|(_, row)| world.route_gateways(&row.spec))
    .filter_map(|name| world.gateways.get(name))
    .map(|row| row.spec.server.as_str())
    .collect()
}

pub(super) async fn make_plan(
  s: &AppState,
  req: PlanQuery,
) -> Result<
  (
    CoreMovePlan,
    String,
    crate::snapshot::Snapshot,
    Option<String>,
  ),
  ApiError,
> {
  let snap = crate::snapshot::load(&s.db).await?;
  let world = &snap.world;
  if !world.servers.contains_key(&req.to) {
    return Err(crate::world::server_not_found(&req.to));
  }
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let source =
    crate::core_node::require_verified_readonly(s, &cancel).await?;
  let from = source.server.clone();
  let container_id =
    source.container_id.clone().ok_or_else(|| {
      ApiError::invalid("无法确认旧控制面的容器所在服务器")
    })?;
  if !world.servers.contains_key(&from) {
    return Err(crate::world::server_not_found(&from));
  }
  if from == req.to {
    return Err(ApiError::invalid("目标机已经是控制面所在服务器"));
  }
  s.hub.require_core_move(&from)?;
  s.hub.require_core_move(&req.to)?;
  let mut net = snap.net(world);
  net.core_server = Some(from.clone());
  let private_pair = net.private.contains_key(&from)
    && net.private.contains_key(&req.to);
  let transfer = match req.via.as_deref().unwrap_or("auto") {
    "auto"
      if private_pair
        && net.reach.get(&(from.clone(), req.to.clone()))
          == Some(&true) =>
    {
      "auto"
    }
    "auto" | "core-http" => "core-http",
    "direct" if private_pair => "direct",
    "direct" => {
      return Err(ApiError::invalid(
        "直连搬迁需要源机和目标机都有内网地址",
      ));
    }
    _ => {
      return Err(ApiError::invalid(
        "传输方式须为 auto、direct 或 core-http",
      ));
    }
  };
  if req.bwlimit == Some(0) {
    return Err(ApiError::invalid("传输限速必须大于零"));
  }
  if req
    .transfer_timeout_secs
    .is_some_and(|secs| !(1..=1800).contains(&secs))
  {
    return Err(ApiError::invalid("传输超时必须为 1–1800 秒"));
  }
  let listen = req
    .listen
    .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 7700)));
  if listen.port() == 0
    || !crate::source_trust::is_private_or_mesh(listen.ip())
    || listen.ip().is_unspecified()
  {
    return Err(ApiError::invalid(
      "控制面监听必须使用回环或目标机内网 IP 和非零端口",
    ));
  }
  if !listen.ip().is_loopback()
    && !target_address(&net, &req.to, listen.ip())
  {
    return Err(ApiError::invalid("监听地址不属于目标服务器"));
  }
  let core_url = req
    .core_url
    .or_else(|| {
      crate::join::route_urls(world, &net, s.listen_port)
        .into_iter()
        .next()
    })
    .ok_or_else(|| {
      ApiError::invalid(
        "没有控制面路由，需通过 --core-url 指定新控制面地址",
      )
    })?;
  validate_url(&core_url)?;
  if transfer != "core-http" && s.core_move.listen.is_none() {
    return Err(ApiError::internal("无法读取源控制面的监听地址"));
  }
  let core_routes =
    move_routes(world, &net, s.listen_port, &req.to, listen)?;
  for gateway in core_routes
    .iter()
    .flat_map(|host| world.route_gateways(&world.routes[host].spec))
  {
    let spec = &world.gateways[gateway].spec;
    if spec.kind == GatewayKind::CloudflareTunnel
      && crate::tunnel::ready(&snap, gateway, spec).is_none()
    {
      return Err(ApiError::invalid(
        "控制面隧道尚未部署，请先应用网关计划",
      ));
    }
  }
  for server in route_agents(world, &core_routes) {
    s.hub.require_core_move(server)?;
  }
  // Older agents do not report their current core URL, so any connected
  // agent may need its private address updated during cutover.
  for server in world
    .servers
    .keys()
    .filter(|server| s.hub.is_online(server))
  {
    s.hub.require_core_move(server)?;
  }
  let backup_target =
    s.db.call(|c| crate::core_backup::target(c)).await?;
  let backup_to = backup_destination(
    world,
    &from,
    &req.to,
    backup_target.as_deref(),
    req.backup_to,
  )?;
  let memory_bytes = req.memory.unwrap_or(256 * MIB);
  let memory_swap_bytes =
    req.memory_swap.unwrap_or(memory_bytes.saturating_mul(2));
  if memory_bytes < 64 * MIB || memory_swap_bytes < memory_bytes {
    return Err(ApiError::invalid(
      "内存至少为 64 MiB，内存与 swap 总上限不能低于内存上限",
    ));
  }
  let referenced_uploads = crate::uploads::referenced_uploads(&snap);
  let mut carried_uploads_bytes: u64 = 0;
  let mut unreferenced_uploads_bytes: u64 = 0;
  if let Ok(entries) = std::fs::read_dir(s.data_dir.join("uploads")) {
    for entry in entries.flatten() {
      let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
        continue;
      };
      if !meta.is_file() {
        continue;
      }
      let referenced = entry
        .file_name()
        .to_str()
        .and_then(|name| name.strip_suffix(".tar.gz"))
        .is_some_and(|sha| referenced_uploads.contains(sha));
      if referenced {
        carried_uploads_bytes =
          carried_uploads_bytes.saturating_add(meta.len());
      } else {
        unreferenced_uploads_bytes =
          unreferenced_uploads_bytes.saturating_add(meta.len());
      }
    }
  }
  crate::core_export::preflight(&s.data_dir, carried_uploads_bytes)?;
  if transfer == "direct" {
    crate::link::require_reach(
      s,
      &net,
      &from,
      &req.to,
      "直连搬迁",
      crate::link::ProbeMode::Plan,
    )
    .await?;
  }
  if let Some(backup) = &backup_to {
    for server in [&req.to, backup] {
      crate::backup::require_safe_backup(s, server)?;
      crate::backup::require_isolation(s, server)?;
      if !s.hub.supports_backup_move(server)
        || !net.private.contains_key(server)
      {
        return Err(ApiError::invalid(format!(
          "备份服务器 {server} 需要内网地址和支持备份迁移的 agent"
        )));
      }
    }
    crate::link::require_reach(
      s,
      &net,
      &req.to,
      backup,
      "迁移备份仓库",
      crate::link::ProbeMode::Plan,
    )
    .await?;
    crate::backup_move::check_for_core_move(
      s, &snap, &req.to, backup, &cancel,
    )
    .await?;
  }
  let base = s
    .data_dir
    .join("wharf.db")
    .metadata()
    .map_err(crate::core_export::io_error)?
    .len();
  let wal = s
    .data_dir
    .join("wharf.db-wal")
    .metadata()
    .map_or(0, |m| m.len());
  let needed_disk_bytes = base
    .saturating_add(wal)
    .saturating_mul(3)
    .saturating_add(carried_uploads_bytes.saturating_mul(2))
    .saturating_add(64 * MIB);
  let preflight: CoreMovePreflight = s
    .hub
    .call(
      &req.to,
      AgentOp::CoreMoveCheck(CoreMoveCheckJob {
        listen,
        source_container: None,
      }),
      PROBE,
      None,
      &cancel,
    )
    .await?;
  validate_host(
    &preflight,
    req.archive_existing,
    req.force_memory,
    memory_bytes,
    memory_swap_bytes,
    needed_disk_bytes,
  )?;
  let image = if let Some(image) = req.image {
    image
  } else {
    let info: CoreMoveCheckResult = source
      .call(
        s,
        AgentOp::CoreMoveCheck(CoreMoveCheckJob {
          listen,
          source_container: Some(container_id.clone()),
        }),
        PROBE,
        None,
        &cancel,
      )
      .await?;
    info.source_image.zip(info.source_image_digest)
      .map(|(image, digest)| format!("{image}@{digest}"))
      .or_else(crate::agent_upgrade::core_build_image)
      .ok_or_else(|| ApiError::invalid("旧镜像没有可拉取的 digest，且控制面没有构建号，请显式指定 --image"))?
  };
  let mut warnings = Vec::new();
  let (links, _) =
    crate::quality::view(&[from.clone(), req.to.clone()]);
  let poor_link = links.iter().any(|link| {
    link.loss >= 20.0 || link.ms.is_some_and(|ms| ms >= 500.0)
  });
  let relayed =
    crate::tailnet_probe::relays(&snap).iter().any(|relay| {
      (relay.from == from && relay.to == req.to)
        || (relay.from == req.to && relay.to == from)
    });
  if poor_link || relayed || transfer == "core-http" {
    warnings.push(
      "搬迁链路可能较慢，建议先检查两机直连，必要时延长传输超时"
        .into(),
    );
  }
  if req.bwlimit.is_some_and(|limit| {
    base
      .saturating_add(wal)
      .saturating_add(carried_uploads_bytes)
      / (u64::from(limit) * 1024)
      > 600
  }) {
    warnings.push("按当前限速估算，传输可能超过 10 分钟".into());
  }
  if unreferenced_uploads_bytes > 0 {
    warnings.push(format!(
      "uploads/ 有 {unreferenced_uploads_bytes} 字节未被引用的构建缓存未随搬迁携带，按需重新部署"
    ));
  }
  Ok((
    CoreMovePlan {
      from,
      to: req.to,
      listen: listen.to_string(),
      core_url,
      image,
      core_routes,
      transfer: transfer.into(),
      transfer_timeout_secs: req.transfer_timeout_secs,
      bwlimit_kbps: req.bwlimit,
      memory_bytes,
      memory_swap_bytes,
      needed_disk_bytes,
      preflight,
      backup_to,
      warnings,
      archive_existing: req.archive_existing,
    },
    container_id,
    snap,
    backup_target,
  ))
}

fn validate_url(url: &str) -> Result<(), ApiError> {
  if crate::caddy_validate::valid_public_url(url) {
    Ok(())
  } else {
    Err(ApiError::invalid(
      "控制面连接地址不符合 WHARF_PUBLIC_URL 的启动要求",
    ))
  }
}

pub(super) fn validate_source_url(url: &str) -> Result<(), ApiError> {
  let parsed = reqwest::Url::parse(url)
    .map_err(|_| ApiError::invalid("控制面连接地址无效"))?;
  if !matches!(parsed.scheme(), "http" | "https")
    || parsed.host().is_none()
    || !parsed.username().is_empty()
    || parsed.password().is_some()
    || parsed.query().is_some()
    || parsed.fragment().is_some()
  {
    return Err(ApiError::invalid(
      "控制面连接地址必须为不含凭据的 HTTP(S) URL",
    ));
  }
  Ok(())
}

fn move_routes(
  world: &World,
  net: &Net,
  old_port: u16,
  to: &str,
  listen: SocketAddr,
) -> Result<Vec<String>, ApiError> {
  let mut core_routes = Vec::new();
  let mut remote = false;
  let mut unavailable = false;
  for (name, row) in &world.routes {
    if !crate::join::is_core_route(world, net, &row.spec, old_port) {
      continue;
    }
    let gateways = world.route_gateways(&row.spec);
    if gateways.is_empty() {
      return Err(ApiError::invalid("控制面路由没有可用网关"));
    }
    for name in gateways {
      let gateway = world
        .gateways
        .get(name)
        .ok_or_else(|| ApiError::invalid("控制面路由没有可用网关"))?;
      if !matches!(
        gateway.spec.kind,
        GatewayKind::Caddy | GatewayKind::CloudflareTunnel
      ) {
        return Err(ApiError::invalid(
          "控制面切流需要 Caddy 或 Cloudflare Tunnel 入口",
        ));
      }
      if gateway.spec.server != to {
        remote = true;
        unavailable |= net
          .reach
          .get(&(gateway.spec.server.clone(), to.to_string()))
          == Some(&false);
      }
    }
    core_routes.push(name.clone());
  }
  if listen.ip().is_loopback() && (remote || core_routes.is_empty()) {
    return Err(
      ApiError::invalid(
        "没有能访问目标机回环监听地址的控制面 Caddy 路由",
      )
      .suggest(format!(
        "wharf gateway add <name> --server {} --apply",
        to
      ))
      .suggest(format!(
        "wharf ops core move --to {} --listen <目标机内网地址>:7700",
        to
      )),
    );
  }
  if unavailable {
    return Err(ApiError::invalid(
      "控制面现有网关无法连接目标机内网地址",
    ));
  }
  Ok(core_routes)
}

fn backup_destination(
  world: &World,
  from: &str,
  to: &str,
  current: Option<&str>,
  requested: Option<String>,
) -> Result<Option<String>, ApiError> {
  if current != Some(to) {
    return Ok(None);
  }
  let backup = requested.unwrap_or_else(|| from.to_string());
  if backup == to || !world.servers.contains_key(&backup) {
    return Err(ApiError::invalid(
      "控制面备份目标必须是另一台已登记的服务器",
    ));
  }
  Ok(Some(backup))
}

fn validate_host(
  preflight: &CoreMovePreflight,
  archive_existing: bool,
  force_memory: bool,
  memory_bytes: u64,
  memory_swap_bytes: u64,
  needed_disk_bytes: u64,
) -> Result<(), ApiError> {
  if !preflight.containerized
    || !preflight.docker_sock_ok
    || !preflight.host_network
  {
    return Err(ApiError::invalid(
      "目标机 agent 必须在容器内运行、挂载 Docker socket 并使用宿主机网络",
    ));
  }
  if preflight.existing_container || preflight.port_in_use {
    return Err(
      ApiError::invalid(
        "目标机已有 wharf-core 容器或监听端口已被占用",
      )
      .with_hint(
        "检查目标机的控制面容器和监听端口，或显式指定 --listen",
      ),
    );
  }
  if preflight.existing_data_nonempty && !archive_existing {
    return Err(
      ApiError::new(
        ErrorCode::ConfirmRequired,
        "目标机控制面数据目录非空",
      )
      .with_hint("确认归档旧数据后加 --archive-existing"),
    );
  }
  if !memory_ok(preflight, memory_bytes, memory_swap_bytes)
    && !force_memory
  {
    return Err(ApiError::invalid("目标机可用内存和 swap 不满足搬迁门槛")
      .with_hint("释放内存或增加 swap，也可用 --memory 显式调小内存上限或用 --force-memory 覆盖"));
  }
  if preflight.disk_avail < needed_disk_bytes {
    return Err(
      ApiError::invalid("目标机暂存目录磁盘空间不足")
        .with_hint("释放目标机磁盘空间后重新 plan"),
    );
  }
  Ok(())
}

fn target_address(
  net: &crate::render::Net,
  to: &str,
  ip: IpAddr,
) -> bool {
  net.private.get(to).is_some_and(|a| a.ip.parse() == Ok(ip))
    || net
      .lan_ips
      .get(to)
      .into_iter()
      .chain(net.lan_addrs.get(to))
      .flatten()
      .any(|s| s.parse() == Ok(ip))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn preflight_uses_available_memory_and_swap() {
    let mut report = CoreMovePreflight {
      mem_available: 512 * MIB,
      ..Default::default()
    };
    assert!(memory_ok(&report, 256 * MIB, 512 * MIB));
    report.mem_available = 180 * MIB;
    report.swap_total = 1024 * MIB;
    report.swap_free = 400 * MIB;
    assert!(memory_ok(&report, 256 * MIB, 512 * MIB));
    report.swap_free = 100 * MIB;
    assert!(!memory_ok(&report, 256 * MIB, 512 * MIB));
  }
  #[test]
  fn preflight_rejects_existing_container_and_requires_archive_confirmation()
   {
    let mut report = CoreMovePreflight {
      containerized: true,
      docker_sock_ok: true,
      host_network: true,
      existing_container: true,
      existing_data_nonempty: true,
      ..Default::default()
    };
    assert_eq!(
      validate_host(&report, false, true, 0, 0, 0)
        .unwrap_err()
        .code,
      ErrorCode::InvalidInput
    );
    report.existing_container = false;
    assert_eq!(
      validate_host(&report, false, true, 0, 0, 0)
        .unwrap_err()
        .code,
      ErrorCode::ConfirmRequired
    );
    assert!(validate_host(&report, true, true, 0, 0, 0).is_ok());
  }

  #[test]
  fn topology_distinguishes_same_host_cross_host_and_no_gateway() {
    use serde_json::json;
    let mut world = World::default();
    let net = Net {
      core_server: Some("s1".into()),
      private: [(
        "s1".into(),
        serde_json::from_value(
          json!({"ip":"100.64.0.1","network":"tailscale"}),
        )
        .unwrap(),
      )]
      .into(),
      ..Default::default()
    };
    let loopback = "127.0.0.1:7700".parse().unwrap();
    let private = "100.64.0.2:7700".parse().unwrap();
    assert!(
      !move_routes(&world, &net, 7700, "s2", loopback)
        .unwrap_err()
        .suggest
        .is_empty()
    );
    assert!(
      move_routes(&world, &net, 7700, "s2", private)
        .unwrap()
        .is_empty()
    );
    let host = "core.example.test";
    world.gateways.insert(
      "g".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy","server":"s2"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    world.routes.insert(host.into(), crate::world::RouteRow {
      id: "r".into(), version: 1,
      spec: serde_json::from_value(json!({"hostname":host,"gateway":"g","upstream":"100.64.0.1:7700"})).unwrap(),
    });
    assert_eq!(
      move_routes(&world, &net, 7700, "s2", loopback).unwrap(),
      [host]
    );
    world.gateways.get_mut("g").unwrap().spec.server = "s3".into();
    assert!(move_routes(&world, &net, 7700, "s2", loopback).is_err());
    assert_eq!(
      move_routes(&world, &net, 7700, "s2", private).unwrap(),
      [host]
    );
    world.gateways.get_mut("g").unwrap().spec.kind =
      GatewayKind::CloudflareTunnel;
    assert!(move_routes(&world, &net, 7700, "s2", loopback).is_err());
    assert_eq!(
      move_routes(&world, &net, 7700, "s2", private).unwrap(),
      [host]
    );
    let gate_host = "app.example.test";
    world.gateways.insert(
      "gate".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy","server":"s4"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    world.routes.insert(gate_host.into(), crate::world::RouteRow {
      id: "gate-route".into(),
      version: 1,
      spec: serde_json::from_value(json!({"hostname":gate_host,"gateway":"gate","upstream":"127.0.0.1:8080","sso":{"mode":"gate"}})).unwrap(),
    });
    world.gateways.insert(
      "inject-gw".into(),
      crate::world::GatewayRow {
        spec: serde_json::from_value(
          json!({"kind":"caddy","server":"s5"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    world.routes.insert(
      "inject.example.test".into(),
      crate::world::RouteRow {
        id: "inject-route".into(),
        version: 1,
        spec: serde_json::from_value(json!({
          "hostname": "inject.example.test",
          "gateway": "inject-gw",
          "upstream": "127.0.0.1:8080",
          "inject": {"js": "console.log(1);", "auth_only": true}
        }))
        .unwrap(),
      },
    );
    assert_eq!(
      route_agents(&world, &[host.into()]),
      ["s3", "s4", "s5"].into()
    );
  }

  #[test]
  fn colliding_backup_defaults_to_source_server() {
    let mut world = World::default();
    world.servers.insert(
      "s1".into(),
      crate::world::ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    assert_eq!(
      backup_destination(&world, "s1", "s2", Some("s2"), None)
        .unwrap()
        .as_deref(),
      Some("s1")
    );
    assert!(
      backup_destination(&world, "s1", "s2", Some("s3"), None)
        .unwrap()
        .is_none()
    );
  }
}
