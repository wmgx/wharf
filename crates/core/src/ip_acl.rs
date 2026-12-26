//! 24-2 动态来源 IP 规则：手动封禁（ip_bans）、临时敲门放行（wharf allow-me）与 @server:<机> 跟随。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  sync::{Arc, Mutex, RwLock},
  time::Duration,
};

use rusqlite::{Connection, OptionalExtension};
use wharf_api_types::{
  ApiError,
  spec::GatewayKind,
  view::{AllowLeaseTargetKind, IpAclSyncResult, IpBanScopeKind},
};

use crate::{
  db::{self, Db, now_ms, sql_err},
  snapshot,
  state::AppState,
  world::World,
};

mod api;
pub(crate) use api::{BanWrite, upsert_ban_row};
#[cfg(test)]
pub(crate) use api::{
  LeaseWrite, disable_ban_row, disable_lease_row, enable_ban_row,
  enable_lease_row, purge_ban_row, purge_lease_row, upsert_lease_row,
};
pub use api::{
  allow_me, create_ban, enable_ban, enable_lease, list_bans,
  list_leases, remove_ban, remove_lease,
};

pub const SERVER_REF_PREFIX: &str = "@server:";
const DEFAULT_LEASE_TTL_SECS: u64 = 4 * 3600;
const MIN_TTL_SECS: u64 = 60;
const MAX_LEASE_TTL_SECS: u64 = 7 * 86400;
const MAX_BAN_TTL_SECS: u64 = 365 * 86400;
const MAX_TEXT_CHARS: usize = 200;
const REAP_FIRST_TICK: Duration = Duration::from_secs(30);
const REAP_INTERVAL: Duration = Duration::from_secs(60);

pub const MIGRATION: &str = r#"
CREATE TABLE ip_bans (
  id TEXT PRIMARY KEY,
  cidr TEXT NOT NULL,
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('global', 'gateway', 'route')),
  scope_target TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER
);
CREATE INDEX ip_bans_expires_idx ON ip_bans (expires_at);
CREATE UNIQUE INDEX ip_bans_unique_idx ON ip_bans (cidr, scope_kind, scope_target);

CREATE TABLE ip_allow_leases (
  id TEXT PRIMARY KEY,
  cidr TEXT NOT NULL,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('route', 'layer4')),
  target_key TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX ip_allow_leases_expires_idx ON ip_allow_leases (expires_at);
CREATE UNIQUE INDEX ip_allow_leases_unique_idx ON ip_allow_leases (cidr, target_kind, target_key);
"#;

pub const SOFT_DISABLE_MIGRATION: &str = r#"
ALTER TABLE ip_bans ADD COLUMN disabled_at INTEGER;
ALTER TABLE ip_bans ADD COLUMN ttl_secs INTEGER;
ALTER TABLE ip_allow_leases ADD COLUMN disabled_at INTEGER;
ALTER TABLE ip_allow_leases ADD COLUMN ttl_secs INTEGER;
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpBanRule {
  pub cidr: String,
  pub scope_kind: IpBanScopeKind,
  pub scope_target: String,
  pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowLeaseRule {
  pub cidr: String,
  pub target_kind: AllowLeaseTargetKind,
  pub target_key: String,
  pub expires_at: i64,
}

/// 供渲染阶段同步读取的内存快照；空表时零漂移。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpAclSnapshot {
  pub bans: Vec<IpBanRule>,
  pub leases: Vec<AllowLeaseRule>,
}

impl IpAclSnapshot {
  pub fn banned_for_route(
    &self,
    gateway: &str,
    host: &str,
  ) -> Vec<String> {
    let mut set = BTreeSet::new();
    for ban in &self.bans {
      let matched = match ban.scope_kind {
        IpBanScopeKind::Global => true,
        IpBanScopeKind::Gateway => ban.scope_target == gateway,
        IpBanScopeKind::Route => ban.scope_target == host,
      };
      if matched {
        set.insert(ban.cidr.clone());
      }
    }
    set.into_iter().collect()
  }

  pub fn banned_for_gateway(&self, gateway: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for ban in &self.bans {
      let matched = match ban.scope_kind {
        IpBanScopeKind::Global => true,
        IpBanScopeKind::Gateway => ban.scope_target == gateway,
        IpBanScopeKind::Route => false,
      };
      if matched {
        set.insert(ban.cidr.clone());
      }
    }
    set.into_iter().collect()
  }

  pub fn leases_for_route(&self, host: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for lease in &self.leases {
      if lease.target_kind == AllowLeaseTargetKind::Route
        && lease.target_key == host
      {
        set.insert(lease.cidr.clone());
      }
    }
    set.into_iter().collect()
  }

  pub fn leases_for_layer4(
    &self,
    gateway: &str,
    udp: bool,
    listen: u16,
  ) -> Vec<String> {
    let key = format_layer4_key(gateway, udp, listen);
    let mut set = BTreeSet::new();
    for lease in &self.leases {
      if lease.target_kind == AllowLeaseTargetKind::Layer4
        && lease.target_key == key
      {
        set.insert(lease.cidr.clone());
      }
    }
    set.into_iter().collect()
  }
}

static CACHE: RwLock<IpAclSnapshot> = RwLock::new(IpAclSnapshot {
  bans: Vec::new(),
  leases: Vec::new(),
});
static SERVER_PUBLIC_IPS: Mutex<BTreeMap<String, Option<String>>> =
  Mutex::new(BTreeMap::new());

pub fn parse_server_ref(raw: &str) -> Option<&str> {
  raw
    .trim()
    .strip_prefix(SERVER_REF_PREFIX)
    .filter(|name| !name.is_empty())
}

pub fn format_layer4_key(
  gateway: &str,
  udp: bool,
  listen: u16,
) -> String {
  if udp {
    format!("{gateway}:udp/{listen}")
  } else {
    format!("{gateway}:{listen}")
  }
}

pub fn parse_layer4_key(
  raw: &str,
) -> Result<(String, bool, u16), ApiError> {
  let raw = raw.trim();
  let (gw, rest) = raw.rsplit_once(':').ok_or_else(|| {
    ApiError::invalid(
      "四层转发目标格式应为 <网关>:<端口> 或 <网关>:udp/<端口>",
    )
  })?;
  wharf_api_types::validate_name("网关", gw)?;
  let (udp, port_str) = if let Some(p) = rest.strip_prefix("udp/") {
    (true, p)
  } else if let Some(p) = rest.strip_prefix("tcp/") {
    (false, p)
  } else {
    (false, rest)
  };
  let port: u16 = port_str.parse().map_err(|_| {
    ApiError::invalid(format!("四层转发端口 {port_str} 不合法"))
  })?;
  if port == 0 {
    return Err(ApiError::invalid("四层转发端口不能为 0"));
  }
  Ok((gw.to_string(), udp, port))
}

pub fn ip_to_single_cidr(ip: IpAddr) -> String {
  match ip.to_canonical() {
    IpAddr::V4(v4) => format!("{v4}/32"),
    IpAddr::V6(v6) => format!("{v6}/128"),
  }
}

/// 展开静态 CIDR、`@server:<机>` 动态公网 IP 与临时敲门租约。
pub fn resolve_allow_ips(
  configured: &[String],
  public_ips: &BTreeMap<String, String>,
  leases: &[String],
) -> Vec<String> {
  let mut set = BTreeSet::new();
  for entry in configured {
    if let Some(server) = parse_server_ref(entry) {
      if let Some(ip) = public_ips
        .get(server)
        .and_then(|s| s.parse::<IpAddr>().ok())
      {
        set.insert(ip_to_single_cidr(ip));
      }
    } else {
      set.insert(entry.clone());
    }
  }
  for lease in leases {
    set.insert(lease.clone());
  }
  set.into_iter().collect()
}

pub fn parse_ban_cidr(
  raw: &str,
  caller_ip: Option<IpAddr>,
  protection: &crate::auto_ban::ProtectionContext,
  force: bool,
) -> Result<String, ApiError> {
  let net = wharf_api_types::trusted_proxies::parse_cidr(raw)?;
  if net.prefix_len() == 0 {
    return Err(ApiError::invalid("不能封禁全网地址段（/0）"));
  }
  if net.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST))
    || net.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST))
  {
    return Err(ApiError::invalid("不能封禁本机回环地址"));
  }
  if !force {
    let protected = protection
      .server_public_ips
      .iter()
      .find(|(ip, _)| net.contains(*ip))
      .map(|(ip, name)| format!("受管服务器 {name} 的公网 IP {ip}"))
      .or_else(|| {
        protection
          .trusted_proxy_nets
          .iter()
          .find(|proxy| {
            net.contains(&proxy.network())
              || proxy.contains(&net.network())
          })
          .map(|proxy| format!("可信代理网段 {proxy}"))
      });
    if let Some(reason) = protected {
      return Err(
        ApiError::invalid(format!("封禁网段 {net} 会影响{reason}"))
          .with_hint("如确认需要封禁，请显式加 --force"),
      );
    }
  }
  if !force
    && let Some(ip) = caller_ip
    && net.contains(&ip.to_canonical())
  {
    return Err(
      ApiError::invalid(format!(
        "封禁网段 {net} 包含当前请求来源 IP（{}），可能把自己锁在门外",
        ip.to_canonical()
      ))
      .with_hint("如确认需要封禁，请显式加 --force"),
    );
  }
  Ok(net.to_string())
}

fn scope_kind_str(kind: IpBanScopeKind) -> &'static str {
  match kind {
    IpBanScopeKind::Global => "global",
    IpBanScopeKind::Gateway => "gateway",
    IpBanScopeKind::Route => "route",
  }
}

pub(crate) fn parse_scope_kind(raw: &str) -> IpBanScopeKind {
  match raw {
    "gateway" => IpBanScopeKind::Gateway,
    "route" => IpBanScopeKind::Route,
    _ => IpBanScopeKind::Global,
  }
}

fn target_kind_str(kind: AllowLeaseTargetKind) -> &'static str {
  match kind {
    AllowLeaseTargetKind::Route => "route",
    AllowLeaseTargetKind::Layer4 => "layer4",
  }
}

fn parse_target_kind(raw: &str) -> AllowLeaseTargetKind {
  match raw {
    "layer4" => AllowLeaseTargetKind::Layer4,
    _ => AllowLeaseTargetKind::Route,
  }
}

pub(crate) fn load_snapshot_from_conn(
  c: &Connection,
  now: i64,
) -> Result<IpAclSnapshot, ApiError> {
  let mut ban_stmt = c
    .prepare(
      "SELECT cidr, scope_kind, scope_target, expires_at
       FROM ip_bans
       WHERE disabled_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)",
    )
    .map_err(sql_err)?;
  let bans = ban_stmt
    .query_map([now], |r| {
      Ok(IpBanRule {
        cidr: r.get(0)?,
        scope_kind: parse_scope_kind(&r.get::<_, String>(1)?),
        scope_target: r.get(2)?,
        expires_at: r.get(3)?,
      })
    })
    .and_then(Iterator::collect)
    .map_err(sql_err)?;
  let mut lease_stmt = c
    .prepare(
      "SELECT cidr, target_kind, target_key, expires_at
       FROM ip_allow_leases
       WHERE disabled_at IS NULL AND expires_at > ?1",
    )
    .map_err(sql_err)?;
  let leases = lease_stmt
    .query_map([now], |r| {
      Ok(AllowLeaseRule {
        cidr: r.get(0)?,
        target_kind: parse_target_kind(&r.get::<_, String>(1)?),
        target_key: r.get(2)?,
        expires_at: r.get(3)?,
      })
    })
    .and_then(Iterator::collect)
    .map_err(sql_err)?;
  Ok(IpAclSnapshot { bans, leases })
}

/// 连同审计和换机写入许可一起保留，入口重载可能断开 CLI 隧道。
pub async fn finish_write(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> axum::response::Response {
  use axum::{http::Method, response::IntoResponse};

  if req.uri().path().starts_with("/api/ip-acl/")
    && matches!(*req.method(), Method::POST | Method::DELETE)
  {
    return tokio::spawn(next.run(req)).await.unwrap_or_else(|e| {
      tracing::error!("IP 规则操作异常结束：{e}");
      crate::api::AppError(ApiError::internal("IP 规则操作异常结束"))
        .into_response()
    });
  }
  next.run(req).await
}

fn enqueue(
  c: &Connection,
  gateways: &BTreeSet<String>,
) -> Result<(), ApiError> {
  for name in gateways {
    c.execute(
      "INSERT OR REPLACE INTO ip_acl_pending (gateway, revision) VALUES (?1, ?2)",
      [name, &crate::world::new_id("acl")],
    )
    .map_err(sql_err)?;
  }
  Ok(())
}

/// 同一事务保存规则和待下发入口，提交后才更新渲染缓存。
pub(crate) fn commit_rules(
  tx: rusqlite::Transaction<'_>,
  affected: impl FnOnce(&World) -> BTreeSet<String>,
) -> Result<BTreeSet<String>, ApiError> {
  // 校验后路由可能已换入口，待下发名单必须和写规则用同一版资源。
  let world = World::from_rows(db::all_resources(&tx)?)?;
  let gateways = affected(&world);
  enqueue(&tx, &gateways)?;
  let snap = load_snapshot_from_conn(&tx, now_ms())?;
  tx.commit().map_err(sql_err)?;
  *CACHE.write().unwrap_or_else(|e| e.into_inner()) = snap;
  Ok(gateways)
}

fn pending(
  c: &Connection,
) -> Result<BTreeMap<String, String>, ApiError> {
  let mut stmt = c
    .prepare("SELECT gateway, revision FROM ip_acl_pending")
    .map_err(sql_err)?;
  stmt
    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
    .and_then(Iterator::collect)
    .map_err(sql_err)
}

pub fn cached_snapshot() -> IpAclSnapshot {
  let now = now_ms();
  let guard = CACHE.read().unwrap_or_else(|e| e.into_inner());
  IpAclSnapshot {
    bans: guard
      .bans
      .iter()
      .filter(|b| b.expires_at.is_none_or(|t| t > now))
      .cloned()
      .collect(),
    leases: guard
      .leases
      .iter()
      .filter(|l| l.expires_at > now)
      .cloned()
      .collect(),
  }
}

pub async fn init(db: &Db) {
  let loaded = db
    .call(|c| {
      let snap = load_snapshot_from_conn(c, now_ms())?;
      let agents = db::agents(c)?;
      let ips: BTreeMap<String, Option<String>> = agents
        .into_iter()
        .map(|a| (a.server, a.report.and_then(|r| r.public_ip)))
        .collect();
      Ok((snap, ips))
    })
    .await;
  match loaded {
    Ok((snap, ips)) => {
      *CACHE.write().unwrap_or_else(|e| e.into_inner()) = snap;
      *SERVER_PUBLIC_IPS.lock().unwrap_or_else(|e| e.into_inner()) =
        ips;
    }
    Err(e) => {
      tracing::warn!("加载 IP 访问控制缓存失败：{}", e.message)
    }
  }
}

pub(crate) fn affected_gateways_for_ban(
  world: &World,
  kind: IpBanScopeKind,
  target: &str,
) -> BTreeSet<String> {
  match kind {
    IpBanScopeKind::Global => world
      .gateways
      .iter()
      .filter(|(_, g)| g.spec.kind == GatewayKind::Caddy)
      .map(|(n, _)| n.clone())
      .collect(),
    IpBanScopeKind::Gateway => world
      .gateways
      .get(target)
      .filter(|g| g.spec.kind == GatewayKind::Caddy)
      .map(|_| target.to_string())
      .into_iter()
      .collect(),
    IpBanScopeKind::Route => world
      .routes
      .get(target)
      .map(|r| {
        world
          .route_gateways(&r.spec)
          .into_iter()
          .filter(|g| {
            world
              .gateways
              .get(*g)
              .is_some_and(|gw| gw.spec.kind == GatewayKind::Caddy)
          })
          .map(str::to_string)
          .collect()
      })
      .unwrap_or_default(),
  }
}

fn affected_gateways_for_lease(
  world: &World,
  kind: AllowLeaseTargetKind,
  key: &str,
) -> BTreeSet<String> {
  match kind {
    AllowLeaseTargetKind::Route => {
      affected_gateways_for_ban(world, IpBanScopeKind::Route, key)
    }
    AllowLeaseTargetKind::Layer4 => parse_layer4_key(key)
      .ok()
      .filter(|(gw, _, _)| {
        world
          .gateways
          .get(gw)
          .is_some_and(|g| g.spec.kind == GatewayKind::Caddy)
      })
      .map(|(gw, _, _)| gw)
      .into_iter()
      .collect(),
  }
}

pub(crate) fn gateways_referencing_server(
  world: &World,
  server: &str,
) -> BTreeSet<String> {
  let mut out = BTreeSet::new();
  for route in world.routes.values() {
    if route
      .spec
      .allow_ips
      .iter()
      .any(|raw| parse_server_ref(raw) == Some(server))
    {
      for gw in world.route_gateways(&route.spec) {
        if world
          .gateways
          .get(gw)
          .is_some_and(|g| g.spec.kind == GatewayKind::Caddy)
        {
          out.insert(gw.to_string());
        }
      }
    }
  }
  for (name, gw) in &world.gateways {
    if gw.spec.kind == GatewayKind::Caddy
      && gw.spec.layer4.iter().any(|f| {
        f.allow_ips
          .iter()
          .any(|raw| parse_server_ref(raw) == Some(server))
      })
    {
      out.insert(name.clone());
    }
  }
  out
}

pub async fn sync_gateways(
  state: &AppState,
  gateways: &BTreeSet<String>,
) -> IpAclSyncResult {
  let mut result = IpAclSyncResult::default();
  let jobs = gateways.iter().map(|name| sync_gateway(state, name));
  for (name, outcome) in gateways
    .iter()
    .zip(futures_util::future::join_all(jobs).await)
  {
    match outcome {
      Ok(true) => result.synced_gateways.push(name.clone()),
      Ok(false) => {}
      Err(e) => result
        .sync_warnings
        .push(format!("入口 {name} 同步失败：{}", e.message)),
    }
  }
  result
}

// 和 apply 共用入口锁。写规则的事务已提交，等待时不占数据库锁。
async fn sync_gateway(
  state: &AppState,
  name: &str,
) -> Result<bool, ApiError> {
  let _guard = state.locks.lock_key("gateway", name).await;
  if state.is_safe_mode() || state.core_move.frozen() {
    return Err(ApiError::new(
      wharf_api_types::ErrorCode::Busy,
      "控制面处于安全模式或换机冻结中，已跳过网关热重载",
    ));
  }
  let gateway = name.to_string();
  let revision: Option<String> = state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT revision FROM ip_acl_pending WHERE gateway = ?1",
        [gateway],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)
    })
    .await?;
  let Some(revision) = revision else {
    // 排队期间已下发。
    return Ok(true);
  };
  let snap = snapshot::load(&state.db).await?;
  let gw = snap
    .world
    .gateways
    .get(name)
    .filter(|g| g.spec.kind == GatewayKind::Caddy);
  if let Some(gw) = gw {
    if !state.hub.is_online(&gw.spec.server) {
      return Err(ApiError::new(
        wharf_api_types::ErrorCode::AgentOffline,
        format!(
          "服务器 {} 当前离线，规则已保存，待上线后同步",
          gw.spec.server
        ),
      ));
    }
    let net = snap.net(&snap.world);
    crate::apply::gateway::reload_caddy_gateway(
      state,
      &snap.world,
      &net,
      name,
    )
    .await?;
  }
  // 已下发或已撤掉的入口才清理，不能清掉重载期间写入的新版本。
  let gateway = name.to_string();
  state.db.call(move |c| {
    c.execute("DELETE FROM ip_acl_pending WHERE gateway = ?1 AND revision = ?2",
      [gateway, revision]).map_err(sql_err)?;
    Ok(())
  }).await?;
  Ok(gw.is_some())
}

async fn retry_gateway(state: Arc<AppState>, name: String) {
  let mut delay = REAP_INTERVAL;
  loop {
    {
      let Some(_write) =
        state.core_move.background_write("补发 IP 规则")
      else {
        return;
      };
      if state.is_safe_mode() {
        return;
      }
      match sync_gateway(&state, &name).await {
        Ok(_) => return,
        Err(e) => tracing::warn!(
          "入口 {name} 补发 IP 规则失败：{}",
          e.message
        ),
      }
    }
    tokio::time::sleep(delay).await;
    delay = (delay * 2).min(Duration::from_secs(600));
  }
}

/// 读取心跳上报过的服务器公网 IP 缓存（用于自动封禁防误封与 `@server:` 展开）。
pub(crate) fn observed_server_public_ips() -> BTreeMap<String, String>
{
  SERVER_PUBLIC_IPS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .iter()
    .filter_map(|(k, v)| v.clone().map(|ip| (k.clone(), ip)))
    .collect()
}

/// 心跳上报后检测服务器公网 IP 变动，若有 `@server:<机>` 引用则异步热重载受影响网关。
pub fn observe_server_public_ip(
  state: Arc<AppState>,
  server: String,
  public_ip: Option<String>,
) {
  let changed = {
    let mut map =
      SERVER_PUBLIC_IPS.lock().unwrap_or_else(|e| e.into_inner());
    match map.get(&server) {
      Some(prev) if *prev == public_ip => false,
      _ => {
        map.insert(server.clone(), public_ip);
        true
      }
    }
  };
  if !changed {
    return;
  }
  tokio::spawn(async move {
    let Ok(snap) = snapshot::load(&state.db).await else {
      return;
    };
    let gateways = gateways_referencing_server(&snap.world, &server);
    if gateways.is_empty() {
      return;
    }
    let queued = gateways.clone();
    if let Err(e) = state.db.call(move |c| enqueue(c, &queued)).await
    {
      tracing::warn!("记录动态白名单同步失败：{}", e.message);
      return;
    }
    let res = sync_gateways(&state, &gateways).await;
    for w in res.sync_warnings {
      tracing::warn!("更新 @server:{server} 动态白名单：{w}");
    }
  });
}

pub(crate) struct ReapedIpAcl {
  pub bans: Vec<(IpBanScopeKind, String)>,
  pub leases: Vec<(AllowLeaseTargetKind, String)>,
}

pub(crate) fn reap_expired_rows(
  c: &Connection,
  now: i64,
) -> Result<ReapedIpAcl, ApiError> {
  let mut ban_stmt = c
    .prepare(
      "SELECT scope_kind, scope_target FROM ip_bans
       WHERE disabled_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?1",
    )
    .map_err(sql_err)?;
  let bans: Vec<(IpBanScopeKind, String)> = ban_stmt
    .query_map([now], |r| {
      Ok((parse_scope_kind(&r.get::<_, String>(0)?), r.get(1)?))
    })
    .and_then(Iterator::collect)
    .map_err(sql_err)?;
  let mut lease_stmt = c
    .prepare(
      "SELECT target_kind, target_key FROM ip_allow_leases
       WHERE disabled_at IS NULL AND expires_at <= ?1",
    )
    .map_err(sql_err)?;
  let leases: Vec<(AllowLeaseTargetKind, String)> = lease_stmt
    .query_map([now], |r| {
      Ok((parse_target_kind(&r.get::<_, String>(0)?), r.get(1)?))
    })
    .and_then(Iterator::collect)
    .map_err(sql_err)?;
  if bans.is_empty() && leases.is_empty() {
    return Ok(ReapedIpAcl { bans, leases });
  }
  c.execute(
    "DELETE FROM ip_bans WHERE disabled_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?1",
    [now],
  )
  .map_err(sql_err)?;
  c.execute(
    "DELETE FROM ip_allow_leases WHERE disabled_at IS NULL AND expires_at <= ?1",
    [now],
  )
  .map_err(sql_err)?;
  Ok(ReapedIpAcl { bans, leases })
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(REAP_FIRST_TICK).await;
    let mut retries =
      BTreeMap::<String, tokio::task::JoinHandle<()>>::new();
    loop {
      retries.retain(|_, handle| !handle.is_finished());
      if let Some(_write) =
        state.core_move.background_write("清理过期 IP 规则")
      {
        let res = state
          .db
          .call(|c| {
            let tx = c.transaction().map_err(sql_err)?;
            let reaped = reap_expired_rows(&tx, now_ms())?;
            if !reaped.bans.is_empty() || !reaped.leases.is_empty() {
              commit_rules(tx, |world| {
                let mut gateways = BTreeSet::new();
                for (kind, target) in reaped.bans {
                  gateways.extend(affected_gateways_for_ban(
                    world, kind, &target,
                  ));
                }
                for (kind, key) in reaped.leases {
                  gateways.extend(affected_gateways_for_lease(
                    world, kind, &key,
                  ));
                }
                gateways
              })?;
            } else {
              tx.commit().map_err(sql_err)?;
            }
            pending(c)
          })
          .await;
        match res {
          Ok(gateways) => {
            for name in gateways.into_keys() {
              retries.entry(name.clone()).or_insert_with(|| {
                tokio::spawn(retry_gateway(state.clone(), name))
              });
            }
            crate::core_status::record_loop("ip_acl", true, None);
          }
          Err(e) => {
            tracing::warn!("清理过期 IP 规则失败：{}", e.message);
            crate::core_status::record_loop(
              "ip_acl",
              false,
              Some(e.message),
            );
          }
        }
      }
      tokio::time::sleep(REAP_INTERVAL).await;
    }
  });
}

#[cfg(test)]
#[path = "ip_acl_tests.rs"]
mod tests;
