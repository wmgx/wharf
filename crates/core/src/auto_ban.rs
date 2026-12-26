//! 确定性自动封禁引擎（401/403 异常、扫描器高频命中、登录/门禁防爆破升级）。
//!
//! 核心原则：
//! - 绝不自动封禁内网/组网段、受管服务器公网 IP、可信代理、近 24 小时管理员登录 IP、
//!   临时放行租约与手动白名单；
//! - 默认按命中域名数量自适应选择作用域：只命中 1 个域名封单域名，跨多个域名扫则全局封；
//! - 支持三档模式（关闭 / 仅建议 / 自动封禁），自动封禁均为限时封禁，并设条数上限防规则爆炸。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::{TimeDelta, Utc};
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  access_logs::AccessIpSummary,
  spec::GatewayKind,
  trusted_proxies::parse_cidr,
  view::{
    AlertAutoAction, AlertMeta, AlertOffenderIp, AutoBanConfig,
    AutoBanEventView, AutoBanMode, AutoBanRuleConfig,
    AutoBanScopePolicy, AutoBanView, AutoBanWhitelistRequest,
    IpBanScopeKind, Perm,
  },
};

use crate::{
  api::AppError,
  auth::Auth,
  db::{self, now_ms, sql_err},
  ip_acl::{
    self, BanWrite, IpBanRule, affected_gateways_for_ban,
    commit_rules, ip_to_single_cidr, parse_scope_kind,
    parse_server_ref, sync_gateways, upsert_ban_row,
  },
  notify::Event,
  snapshot,
  state::AppState,
  world::World,
};

const SETTING_KEY: &str = "ip_acl.auto_ban";
const SWEEP_FIRST_TICK: Duration = Duration::from_secs(45);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const LOG_TIMEOUT: Duration = Duration::from_secs(6);
const KEEP_EVENTS_MS: i64 = 14 * 24 * 60 * 60 * 1000;
const ADMIN_RECENT_MS: i64 = 24 * 60 * 60 * 1000;
const REPEAT_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
const EVENT_THROTTLE_MS: i64 = 15 * 60 * 1000;
const MAX_PER_ROUND: usize = 10;
const MAX_WHITELIST: usize = 200;
const MIN_BAN_TTL_SECS: u64 = 60;
const MAX_BAN_TTL_SECS: u64 = 365 * 86_400;

pub const RULE_HTTP_401_403: &str = "http_401_403";
pub const RULE_SCANNER: &str = "scanner";
pub const RULE_LOGIN_LOCKOUT: &str = "login_lockout";

pub const MIGRATION: &str = r#"
ALTER TABLE alert_firing ADD COLUMN meta TEXT;
ALTER TABLE alert_history ADD COLUMN body TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_history ADD COLUMN meta TEXT;
CREATE TABLE auto_ban_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  action TEXT NOT NULL,
  scope_kind TEXT NOT NULL,
  scope_target TEXT NOT NULL DEFAULT '',
  hosts TEXT NOT NULL DEFAULT '[]',
  hits INTEGER NOT NULL DEFAULT 0,
  total INTEGER NOT NULL DEFAULT 0,
  ttl_secs INTEGER,
  ban_id TEXT,
  reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX auto_ban_events_at ON auto_ban_events (at DESC, id DESC);
CREATE INDEX auto_ban_events_ip_at ON auto_ban_events (ip, at DESC);
"#;

type ThrottleMap = BTreeMap<(String, String, String), i64>;
type LockoutMap = BTreeMap<IpAddr, Vec<(i64, Option<String>)>>;

static SWEEP_LOCK: LazyLock<tokio::sync::Mutex<()>> =
  LazyLock::new(|| tokio::sync::Mutex::new(()));
static EVENT_THROTTLE: LazyLock<Mutex<ThrottleMap>> =
  LazyLock::new(Default::default);
static LOCKOUT_HISTORY: LazyLock<Mutex<LockoutMap>> =
  LazyLock::new(Default::default);

/// 防误封上下文：用于判断来源 IP 是否属于受保护地址。
#[derive(Debug, Default, Clone)]
pub(crate) struct ProtectionContext {
  pub server_public_ips: BTreeMap<IpAddr, String>,
  pub trusted_proxy_nets: Vec<IpNet>,
  pub admin_recent_ips: BTreeSet<IpAddr>,
  pub allow_lease_nets: Vec<IpNet>,
  pub whitelist_nets: Vec<IpNet>,
}

impl ProtectionContext {
  pub(crate) fn infrastructure(world: &World) -> Self {
    let observed = ip_acl::observed_server_public_ips();
    let mut server_public_ips = BTreeMap::new();
    for (name, server) in &world.servers {
      for raw in
        server.settings.public_ip.iter().chain(observed.get(name))
      {
        if let Ok(ip) = raw.parse::<IpAddr>() {
          server_public_ips.insert(ip.to_canonical(), name.clone());
        }
      }
    }
    Self {
      server_public_ips,
      trusted_proxy_nets: crate::source_trust::chain_proxies(),
      ..Default::default()
    }
  }

  pub(crate) fn protected_reason(
    &self,
    ip: IpAddr,
  ) -> Option<String> {
    let ip = ip.to_canonical();
    if let Some(name) = self.server_public_ips.get(&ip) {
      return Some(format!("受管服务器 {name}"));
    }
    if !crate::source_trust::is_global_unicast(ip) {
      return Some("内网/组网或保留地址".into());
    }
    if self.trusted_proxy_nets.iter().any(|net| net.contains(&ip)) {
      return Some("可信代理网段".into());
    }
    if self.admin_recent_ips.contains(&ip) {
      return Some("近期管理员登录 IP".into());
    }
    if self.allow_lease_nets.iter().any(|net| net.contains(&ip)) {
      return Some("临时放行租约中".into());
    }
    if self.whitelist_nets.iter().any(|net| net.contains(&ip)) {
      return Some("自动封禁白名单".into());
    }
    None
  }
}

pub(crate) fn managed_caddy_routes(
  world: &World,
) -> BTreeSet<String> {
  world
    .routes
    .iter()
    .filter(|(_, route)| {
      world.route_gateways(&route.spec).into_iter().any(|gw| {
        world
          .gateways
          .get(gw)
          .is_some_and(|g| g.spec.kind == GatewayKind::Caddy)
      })
    })
    .map(|(host, _)| host.to_ascii_lowercase())
    .collect()
}

/// 根据命中域名列表和策略决定封禁范围：
/// - `Adaptive`：只命中 1 个受管 Caddy 域名时封该域名，命中多个域名或无对应域名时全局封；
/// - `Route`：优先封命中的首个受管 Caddy 域名，找不到时回退全局；
/// - `Global`：始终全局封禁。
pub(crate) fn decide_ban_scope(
  policy: AutoBanScopePolicy,
  hosts: &[String],
  caddy_routes: &BTreeSet<String>,
) -> (IpBanScopeKind, String) {
  let mut distinct: Vec<String> = Vec::new();
  for raw in hosts {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if !h.is_empty() && !distinct.contains(&h) {
      distinct.push(h);
    }
  }
  match policy {
    AutoBanScopePolicy::Global => {
      (IpBanScopeKind::Global, String::new())
    }
    AutoBanScopePolicy::Adaptive => {
      if distinct.len() == 1 && caddy_routes.contains(&distinct[0]) {
        (IpBanScopeKind::Route, distinct.remove(0))
      } else {
        (IpBanScopeKind::Global, String::new())
      }
    }
    AutoBanScopePolicy::Route => {
      if let Some(first) =
        distinct.into_iter().find(|h| caddy_routes.contains(h))
      {
        (IpBanScopeKind::Route, first)
      } else {
        (IpBanScopeKind::Global, String::new())
      }
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecisionKind {
  Ban,
  Suggest,
  SkippedProtected,
  SkippedLimit,
}

#[derive(Debug, Clone)]
pub(crate) struct BanDecision {
  pub kind: DecisionKind,
  pub ip: IpAddr,
  pub cidr: String,
  pub scope_kind: IpBanScopeKind,
  pub scope_target: String,
  pub hosts: Vec<String>,
  pub hits: usize,
  pub total: usize,
  pub ttl_secs: Option<u64>,
  pub reason: String,
}

fn scope_covered_by_existing(
  ip: IpAddr,
  scope_kind: IpBanScopeKind,
  scope_target: &str,
  existing: &[IpBanRule],
  now: i64,
) -> bool {
  let ip = ip.to_canonical();
  existing.iter().any(|ban| {
    if ban.expires_at.is_some_and(|exp| exp <= now) {
      return false;
    }
    let Ok(net) = ban.cidr.parse::<IpNet>() else {
      return false;
    };
    if !net.contains(&ip) {
      return false;
    }
    match ban.scope_kind {
      IpBanScopeKind::Global => true,
      IpBanScopeKind::Route => {
        scope_kind == IpBanScopeKind::Route
          && ban.scope_target.eq_ignore_ascii_case(scope_target)
      }
      IpBanScopeKind::Gateway => false,
    }
  })
}

fn rule_label(rule_id: &str) -> &'static str {
  match rule_id {
    RULE_HTTP_401_403 => "401/403 异常",
    RULE_SCANNER => "扫描器拦截",
    RULE_LOGIN_LOCKOUT => "登录/门禁防爆破",
    _ => "自动封禁",
  }
}

fn format_hosts_brief(hosts: &[String]) -> String {
  match hosts.len() {
    0 => "多入口".into(),
    1 => format!("仅 {}", hosts[0]),
    n => format!("跨 {n} 个域名"),
  }
}

pub(crate) fn format_ttl_short(secs: u64) -> String {
  if secs.is_multiple_of(86_400) {
    format!("{} 天", secs / 86_400)
  } else if secs.is_multiple_of(3600) {
    format!("{} 小时", secs / 3600)
  } else {
    format!("{} 分钟", secs.div_ceil(60))
  }
}

pub(crate) struct EvalInput<'a> {
  pub rule_id: &'a str,
  pub rule: &'a AutoBanRuleConfig,
  pub summaries: &'a [AccessIpSummary],
  pub protection: &'a ProtectionContext,
  pub caddy_routes: &'a BTreeSet<String>,
  pub existing_bans: &'a [IpBanRule],
  pub recent_auto_banned: &'a BTreeSet<IpAddr>,
  pub active_auto_bans: usize,
  pub max_active_bans: usize,
  pub now: i64,
}

/// 纯函数：根据窗口内来源 IP 统计评估需要封禁、建议或跳过的条目。
pub(crate) fn evaluate_candidates(
  input: &EvalInput<'_>,
) -> Vec<BanDecision> {
  if input.rule.mode == AutoBanMode::Off {
    return Vec::new();
  }
  let mut out = Vec::new();
  let mut planned = 0usize;

  for row in input.summaries {
    if row.matched < input.rule.min_hits as usize {
      continue;
    }
    let Ok(ip) = row.ip.parse::<IpAddr>() else {
      continue;
    };
    let ip = ip.to_canonical();
    if input.rule.min_error_pct > 0 {
      if row.total == 0 {
        // 旧版 agent 未上报总请求数时，不盲目按占比触发自动封禁。
        continue;
      }
      let denom = row.total.max(row.matched) as u128;
      let pct = (row.matched as u128 * 100) / denom;
      if pct < u128::from(input.rule.min_error_pct) {
        continue;
      }
    }

    let hosts: Vec<String> =
      row.hosts.iter().map(|h| h.host.clone()).collect();
    let (scope_kind, scope_target) =
      decide_ban_scope(input.rule.scope, &hosts, input.caddy_routes);
    if scope_covered_by_existing(
      ip,
      scope_kind,
      &scope_target,
      input.existing_bans,
      input.now,
    ) {
      continue;
    }

    let cidr = ip_to_single_cidr(ip);
    if let Some(why) = input.protection.protected_reason(ip) {
      out.push(BanDecision {
        kind: DecisionKind::SkippedProtected,
        ip,
        cidr,
        scope_kind,
        scope_target,
        hosts,
        hits: row.matched,
        total: row.total,
        ttl_secs: None,
        reason: format!("受保护（{why}），已跳过自动封禁"),
      });
      continue;
    }

    let ttl_secs = if input.recent_auto_banned.contains(&ip) {
      input.rule.repeat_ttl_secs.max(input.rule.ban_ttl_secs)
    } else {
      input.rule.ban_ttl_secs
    };
    let pct_part = if row.total > 0 {
      let pct = (row.matched as u128 * 100)
        / (row.total.max(row.matched) as u128);
      format!("，占比 {pct}%")
    } else {
      String::new()
    };
    let reason = format!(
      "{}：{} 分钟内 {} 次（{}{}）",
      rule_label(input.rule_id),
      input.rule.window_mins,
      row.matched,
      format_hosts_brief(&hosts),
      pct_part
    );

    match input.rule.mode {
      AutoBanMode::Off => {}
      AutoBanMode::Suggest => {
        if planned >= MAX_PER_ROUND {
          break;
        }
        planned += 1;
        out.push(BanDecision {
          kind: DecisionKind::Suggest,
          ip,
          cidr,
          scope_kind,
          scope_target,
          hosts,
          hits: row.matched,
          total: row.total,
          ttl_secs: Some(ttl_secs),
          reason,
        });
      }
      AutoBanMode::Auto => {
        if input.active_auto_bans + planned >= input.max_active_bans {
          out.push(BanDecision {
            kind: DecisionKind::SkippedLimit,
            ip,
            cidr,
            scope_kind,
            scope_target,
            hosts,
            hits: row.matched,
            total: row.total,
            ttl_secs: Some(ttl_secs),
            reason: format!(
              "生效自动封禁已达上限 {} 条，跳过新增",
              input.max_active_bans
            ),
          });
          break;
        }
        if planned >= MAX_PER_ROUND {
          break;
        }
        planned += 1;
        out.push(BanDecision {
          kind: DecisionKind::Ban,
          ip,
          cidr,
          scope_kind,
          scope_target,
          hosts,
          hits: row.matched,
          total: row.total,
          ttl_secs: Some(ttl_secs),
          reason,
        });
      }
    }
  }
  out
}

pub(crate) fn load_config_from_conn(
  c: &Connection,
) -> Result<AutoBanConfig, ApiError> {
  match db::setting(c, SETTING_KEY)? {
    Some(raw) => serde_json::from_str(&raw).map_err(db::json_err),
    None => Ok(AutoBanConfig::default()),
  }
}

fn save_config_to_conn(
  c: &Connection,
  cfg: &AutoBanConfig,
) -> Result<(), ApiError> {
  let raw = serde_json::to_string(cfg).map_err(db::json_err)?;
  db::set_setting(c, SETTING_KEY, Some(&raw))
}

fn validate_rule(
  name: &str,
  r: &AutoBanRuleConfig,
) -> Result<(), ApiError> {
  if !(1..=100_000).contains(&r.min_hits) {
    return Err(ApiError::invalid(format!(
      "{name} 的最少命中次数须在 1 到 100000 之间"
    )));
  }
  if r.min_error_pct > 100 {
    return Err(ApiError::invalid(format!(
      "{name} 的异常占比须在 0 到 100 之间"
    )));
  }
  if !(1..=1440).contains(&r.window_mins) {
    return Err(ApiError::invalid(format!(
      "{name} 的统计窗口须在 1 到 1440 分钟之间"
    )));
  }
  if !(MIN_BAN_TTL_SECS..=MAX_BAN_TTL_SECS).contains(&r.ban_ttl_secs)
    || !(MIN_BAN_TTL_SECS..=MAX_BAN_TTL_SECS)
      .contains(&r.repeat_ttl_secs)
  {
    return Err(ApiError::invalid(format!(
      "{name} 的封禁时长须在 1 分钟到 365 天之间"
    )));
  }
  if r.repeat_ttl_secs < r.ban_ttl_secs {
    return Err(ApiError::invalid(format!(
      "{name} 的重复升级时长不能短于首次封禁时长"
    )));
  }
  Ok(())
}

pub(crate) fn normalize_whitelist_entry(
  raw: &str,
  world: &World,
) -> Result<String, ApiError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(ApiError::invalid("白名单条目不能为空"));
  }
  if let Some(server) = parse_server_ref(trimmed) {
    if !world.servers.contains_key(server) {
      return Err(ApiError::not_found(format!(
        "白名单引用的服务器 {server} 不存在"
      )));
    }
    return Ok(format!("@server:{server}"));
  }
  let net = parse_cidr(trimmed)?;
  if net.prefix_len() == 0 {
    return Err(ApiError::invalid("白名单不能填全网地址段（/0）"));
  }
  Ok(net.to_string())
}

pub(crate) fn validate_config(
  mut cfg: AutoBanConfig,
  world: &World,
) -> Result<AutoBanConfig, ApiError> {
  validate_rule("401/403 异常", &cfg.http_401_403)?;
  validate_rule("扫描器拦截", &cfg.scanner)?;
  validate_rule("登录/门禁防爆破", &cfg.login_lockout)?;
  if !(1..=2000).contains(&cfg.max_active_bans) {
    return Err(ApiError::invalid(
      "最大活跃自动封禁条数须在 1 到 2000 之间",
    ));
  }
  if cfg.whitelist.len() > MAX_WHITELIST {
    return Err(ApiError::invalid(format!(
      "白名单最多支持 {MAX_WHITELIST} 条"
    )));
  }
  let mut normalized = Vec::new();
  for entry in &cfg.whitelist {
    let item = normalize_whitelist_entry(entry, world)?;
    if !normalized.contains(&item) {
      normalized.push(item);
    }
  }
  cfg.whitelist = normalized;
  Ok(cfg)
}

pub(crate) async fn build_protection_context(
  state: &AppState,
  snap: &snapshot::Snapshot,
  cfg: &AutoBanConfig,
  now: i64,
) -> ProtectionContext {
  let infrastructure = ProtectionContext::infrastructure(&snap.world);
  let allow_lease_nets: Vec<IpNet> = ip_acl::cached_snapshot()
    .leases
    .into_iter()
    .filter(|l| l.expires_at > now)
    .filter_map(|l| l.cidr.parse::<IpNet>().ok())
    .collect();

  let cutoff = now - ADMIN_RECENT_MS;
  let admin_recent_ips: BTreeSet<IpAddr> = state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT source FROM sessions
           WHERE expires_at > ?1 AND last_seen_at >= ?2 AND source IS NOT NULL",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![now, cutoff], |r| r.get::<_, String>(0))
        .map_err(sql_err)?
        .filter_map(Result::ok)
        .filter_map(|src| {
          src.split_whitespace().next()?.parse::<IpAddr>().ok()
        })
        .map(|ip| ip.to_canonical())
        .collect();
      Ok(rows)
    })
    .await
    .unwrap_or_default();

  let mut whitelist_nets = Vec::new();
  for entry in &cfg.whitelist {
    if let Some(server) = parse_server_ref(entry) {
      for (ip, name) in &infrastructure.server_public_ips {
        if name == server {
          whitelist_nets.push(IpNet::from(*ip));
        }
      }
    } else if let Ok(net) = parse_cidr(entry) {
      whitelist_nets.push(net);
    }
  }

  ProtectionContext {
    admin_recent_ips,
    allow_lease_nets,
    whitelist_nets,
    ..infrastructure
  }
}

/// 构造单条来源 IP 的告警现场条目（供 `lockout`、`ssh_login`、`alert_context` 复用）。
pub(crate) async fn build_offender_ip(
  state: &AppState,
  snap: &snapshot::Snapshot,
  ip_raw: &str,
  count: usize,
  total: usize,
  hosts: Vec<String>,
  paths: Vec<String>,
) -> Option<AlertOffenderIp> {
  let ip = ip_raw.trim().parse::<IpAddr>().ok()?.to_canonical();
  let cfg = state
    .db
    .call(|c| load_config_from_conn(c))
    .await
    .unwrap_or_default();
  let protection =
    build_protection_context(state, snap, &cfg, now_ms()).await;
  let caddy_routes = managed_caddy_routes(&snap.world);
  let (suggested_scope, suggested_target) = decide_ban_scope(
    AutoBanScopePolicy::Adaptive,
    &hosts,
    &caddy_routes,
  );
  Some(AlertOffenderIp {
    ip: ip.to_string(),
    count,
    total,
    hosts,
    paths,
    suggested_scope,
    suggested_target,
    protected_reason: protection.protected_reason(ip),
  })
}

fn should_record_throttled(
  rule_id: &str,
  ip: IpAddr,
  action: &str,
  now: i64,
  bypass_throttle: bool,
) -> bool {
  if bypass_throttle || action == "ban" {
    return true;
  }
  let mut map =
    EVENT_THROTTLE.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, ts| now - *ts < EVENT_THROTTLE_MS);
  let key = (rule_id.to_string(), ip.to_string(), action.to_string());
  if map
    .get(&key)
    .is_some_and(|last| now - *last < EVENT_THROTTLE_MS)
  {
    return false;
  }
  map.insert(key, now);
  true
}

fn scope_kind_str(kind: IpBanScopeKind) -> &'static str {
  match kind {
    IpBanScopeKind::Global => "global",
    IpBanScopeKind::Gateway => "gateway",
    IpBanScopeKind::Route => "route",
  }
}

fn action_str(kind: &DecisionKind) -> &'static str {
  match kind {
    DecisionKind::Ban => "ban",
    DecisionKind::Suggest => "suggest",
    DecisionKind::SkippedProtected => "skipped_protected",
    DecisionKind::SkippedLimit => "skipped_limit",
  }
}

async fn load_active_and_recent(
  state: &AppState,
  now: i64,
) -> Result<(usize, BTreeSet<IpAddr>), ApiError> {
  let repeat_cutoff = now - REPEAT_WINDOW_MS;
  state
    .db
    .call(move |c| {
      let active: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM ip_bans
           WHERE disabled_at IS NULL AND actor LIKE 'auto:%' AND (expires_at IS NULL OR expires_at > ?1)",
          [now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let mut stmt = c
        .prepare(
          "SELECT DISTINCT ip FROM auto_ban_events
           WHERE action = 'ban' AND at >= ?1",
        )
        .map_err(sql_err)?;
      let recent: BTreeSet<IpAddr> = stmt
        .query_map([repeat_cutoff], |r| r.get::<_, String>(0))
        .map_err(sql_err)?
        .filter_map(Result::ok)
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .collect();
      Ok((active.max(0) as usize, recent))
    })
    .await
}

struct AppliedDecisions {
  actions: Vec<AlertAutoAction>,
  notice: Option<(Event, AlertMeta)>,
  limit_notice: Option<Event>,
}

async fn apply_decisions_core(
  state: &AppState,
  snap: &snapshot::Snapshot,
  rule_id: &str,
  decisions: Vec<BanDecision>,
  now: i64,
  bypass_throttle: bool,
) -> AppliedDecisions {
  let empty = AppliedDecisions {
    actions: Vec::new(),
    notice: None,
    limit_notice: None,
  };
  if decisions.is_empty() {
    return empty;
  }
  let filtered: Vec<BanDecision> = decisions
    .into_iter()
    .filter(|d| {
      should_record_throttled(
        rule_id,
        d.ip,
        action_str(&d.kind),
        now,
        bypass_throttle,
      )
    })
    .collect();
  if filtered.is_empty() {
    return empty;
  }

  let actor = format!("auto:{rule_id}");
  let rule_owned = rule_id.to_string();
  let affected_gateways: BTreeSet<_> = filtered
    .iter()
    .filter(|d| d.kind == DecisionKind::Ban)
    .flat_map(|d| {
      affected_gateways_for_ban(
        &snap.world,
        d.scope_kind,
        &d.scope_target,
      )
    })
    .collect();
  let queued = affected_gateways.clone();
  let filtered_for_db = filtered.clone();
  let written: Result<Vec<(BanDecision, Option<String>)>, ApiError> =
    state
      .db
      .call(move |c| {
        let tx = c.unchecked_transaction().map_err(sql_err)?;
        let mut results = Vec::with_capacity(filtered_for_db.len());
        let mut banned_any = false;
        for d in filtered_for_db {
          let ban_id = if d.kind == DecisionKind::Ban {
            let expires_at =
              d.ttl_secs.map(|s| now + (s as i64) * 1000);
            let view = upsert_ban_row(
              &tx,
              BanWrite {
                cidr: &d.cidr,
                scope_kind: d.scope_kind,
                scope_target: &d.scope_target,
                reason: &d.reason,
                actor: &actor,
                now,
                expires_at,
                ttl_secs: d.ttl_secs,
              },
            )?;
            banned_any = true;
            Some(view.id)
          } else {
            None
          };
          let hosts_json = serde_json::to_string(&d.hosts)
            .unwrap_or_else(|_| "[]".into());
          tx.execute(
            "INSERT INTO auto_ban_events
             (at, rule_id, ip, action, scope_kind, scope_target, hosts, hits, total, ttl_secs, ban_id, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
              now,
              rule_owned,
              d.ip.to_string(),
              action_str(&d.kind),
              scope_kind_str(d.scope_kind),
              d.scope_target,
              hosts_json,
              d.hits as i64,
              d.total as i64,
              d.ttl_secs.map(|s| s as i64),
              ban_id,
              d.reason,
            ],
          )
          .map_err(sql_err)?;
          results.push((d, ban_id));
        }
        tx.execute(
          "DELETE FROM auto_ban_events WHERE at < ?1",
          [now - KEEP_EVENTS_MS],
        )
        .map_err(sql_err)?;
        if banned_any {
          commit_rules(tx, &queued)?;
        } else {
          tx.commit().map_err(sql_err)?;
        }
        Ok(results)
      })
      .await;

  let written = match written {
    Ok(v) => v,
    Err(e) => {
      tracing::warn!("写入自动封禁结果失败：{}", e.message);
      return empty;
    }
  };

  let mut actions = Vec::new();
  let mut notice_offenders = Vec::new();
  let mut limit_warning: Option<String> = None;

  for (d, ban_id) in &written {
    match d.kind {
      DecisionKind::Ban => {
        let scope_text = match d.scope_kind {
          IpBanScopeKind::Global => "全局".to_string(),
          IpBanScopeKind::Gateway => {
            format!("入口 {}", d.scope_target)
          }
          IpBanScopeKind::Route => format!("域名 {}", d.scope_target),
        };
        let ttl_text = d
          .ttl_secs
          .map(format_ttl_short)
          .unwrap_or_else(|| "临时".into());
        actions.push(AlertAutoAction {
          action: "ban".into(),
          rule_id: rule_id.to_string(),
          target: d.ip.to_string(),
          scope_kind: d.scope_kind,
          scope_target: d.scope_target.clone(),
          ban_id: ban_id.clone(),
          ttl_secs: d.ttl_secs,
          summary: format!(
            "已自动封禁 {}（{scope_text}，{ttl_text}）",
            d.ip
          ),
        });
        notice_offenders.push(AlertOffenderIp {
          ip: d.ip.to_string(),
          count: d.hits,
          total: d.total,
          hosts: d.hosts.clone(),
          paths: Vec::new(),
          suggested_scope: d.scope_kind,
          suggested_target: d.scope_target.clone(),
          protected_reason: None,
        });
      }
      DecisionKind::Suggest => {
        let scope_text = match d.scope_kind {
          IpBanScopeKind::Global => "全局".to_string(),
          IpBanScopeKind::Gateway => {
            format!("入口 {}", d.scope_target)
          }
          IpBanScopeKind::Route => format!("域名 {}", d.scope_target),
        };
        actions.push(AlertAutoAction {
          action: "suggest_ban".into(),
          rule_id: rule_id.to_string(),
          target: d.ip.to_string(),
          scope_kind: d.scope_kind,
          scope_target: d.scope_target.clone(),
          ban_id: None,
          ttl_secs: d.ttl_secs,
          summary: format!("建议封禁 {}（{scope_text}）", d.ip),
        });
        notice_offenders.push(AlertOffenderIp {
          ip: d.ip.to_string(),
          count: d.hits,
          total: d.total,
          hosts: d.hosts.clone(),
          paths: Vec::new(),
          suggested_scope: d.scope_kind,
          suggested_target: d.scope_target.clone(),
          protected_reason: None,
        });
      }
      DecisionKind::SkippedLimit => {
        limit_warning = Some(d.reason.clone());
      }
      DecisionKind::SkippedProtected => {}
    }
  }

  if !affected_gateways.is_empty() {
    let sync = sync_gateways(state, &affected_gateways).await;
    for w in sync.sync_warnings {
      tracing::warn!("自动封禁同步网关警告：{w}");
    }
  }

  let notice = if !actions.is_empty() {
    let banned_cnt =
      actions.iter().filter(|a| a.action == "ban").count();
    let title = if banned_cnt > 0 {
      format!(
        "{}：已自动封禁 {} 个来源 IP",
        rule_label(rule_id),
        banned_cnt
      )
    } else {
      format!(
        "{}：发现 {} 个建议封禁的来源 IP（观察模式）",
        rule_label(rule_id),
        actions.len()
      )
    };
    let body = actions
      .iter()
      .map(|a| format!("- {}", a.summary))
      .collect::<Vec<_>>()
      .join("\n");
    let meta = AlertMeta {
      offenders: notice_offenders,
      auto_actions: actions.clone(),
      gateway: None,
    };
    Some((Event { title, body }, meta))
  } else {
    None
  };

  let limit_notice = limit_warning.map(|warn| Event {
    title: format!("{}：自动封禁已达上限", rule_label(rule_id)),
    body: format!(
      "{warn}。可能遇到分布式扫描，建议检查访问日志或启用限流 / Cloudflare 代理。"
    ),
  });

  AppliedDecisions {
    actions,
    notice,
    limit_notice,
  }
}

async fn apply_decisions(
  state: &AppState,
  snap: &snapshot::Snapshot,
  rule_id: &str,
  decisions: Vec<BanDecision>,
  now: i64,
  bypass_throttle: bool,
  emit_notice: bool,
) -> Vec<AlertAutoAction> {
  let applied = apply_decisions_core(
    state,
    snap,
    rule_id,
    decisions,
    now,
    bypass_throttle,
  )
  .await;
  if emit_notice && let Some((event, meta)) = applied.notice {
    crate::rules::notice_with_meta(
      state,
      "auto_ban",
      Some(rule_id),
      None,
      false,
      event,
      Some(meta),
    )
    .await;
  }
  if let Some(event) = applied.limit_notice {
    crate::rules::notice_with_meta(
      state,
      "auto_ban",
      Some(rule_id),
      None,
      false,
      event,
      None,
    )
    .await;
  }
  applied.actions
}

/// 在 `route_401_403_surge` 告警触发时直接复用已抓取的访问日志摘要评估自动封禁。
pub(crate) async fn evaluate_401_from_alert(
  state: &AppState,
  snap: &snapshot::Snapshot,
  summaries: &[AccessIpSummary],
  now: i64,
) -> Vec<AlertAutoAction> {
  if state.is_safe_mode() || state.core_move.frozen() {
    return Vec::new();
  }
  let _guard = SWEEP_LOCK.lock().await;
  let Ok(cfg) = state.db.call(|c| load_config_from_conn(c)).await
  else {
    return Vec::new();
  };
  if cfg.http_401_403.mode == AutoBanMode::Off {
    return Vec::new();
  }
  let Ok((active_auto_bans, recent_auto_banned)) =
    load_active_and_recent(state, now).await
  else {
    return Vec::new();
  };
  let protection =
    build_protection_context(state, snap, &cfg, now).await;
  let caddy_routes = managed_caddy_routes(&snap.world);
  let existing = ip_acl::cached_snapshot().bans;
  let decisions = evaluate_candidates(&EvalInput {
    rule_id: RULE_HTTP_401_403,
    rule: &cfg.http_401_403,
    summaries,
    protection: &protection,
    caddy_routes: &caddy_routes,
    existing_bans: &existing,
    recent_auto_banned: &recent_auto_banned,
    active_auto_bans,
    max_active_bans: cfg.max_active_bans as usize,
    now,
  });
  apply_decisions_core(
    state,
    snap,
    RULE_HTTP_401_403,
    decisions,
    now,
    false,
  )
  .await
  .actions
}

/// 在 `login_lockout` 触发时累计单 IP 锁定次数并按策略升级为网关封禁。
pub(crate) async fn on_login_lockout(
  state: &AppState,
  snap: &snapshot::Snapshot,
  ip: IpAddr,
  target_host: Option<&str>,
  now: i64,
) -> Vec<AlertAutoAction> {
  let ip = ip.to_canonical();
  let Ok(cfg) = state.db.call(|c| load_config_from_conn(c)).await
  else {
    return Vec::new();
  };
  let window_ms =
    i64::from(cfg.login_lockout.window_mins.max(1)) * 60 * 1000;
  let (hits, hosts) = {
    let mut map =
      LOCKOUT_HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    let list = map.entry(ip).or_default();
    list.push((now, target_host.map(str::to_string)));
    list.retain(|(ts, _)| now - *ts <= window_ms);
    let mut host_counts = BTreeMap::<String, usize>::new();
    for (_, h) in list.iter() {
      if let Some(h) = h.as_deref().filter(|s| !s.is_empty()) {
        *host_counts.entry(h.to_ascii_lowercase()).or_default() += 1;
      }
    }
    let hosts: Vec<_> = host_counts
      .into_iter()
      .map(|(host, count)| {
        wharf_api_types::access_logs::AccessIpHostCount {
          host,
          count,
        }
      })
      .collect();
    (list.len(), hosts)
  };
  if cfg.login_lockout.mode == AutoBanMode::Off
    || state.is_safe_mode()
    || state.core_move.frozen()
  {
    return Vec::new();
  }
  let _guard = SWEEP_LOCK.lock().await;
  let Ok((active_auto_bans, recent_auto_banned)) =
    load_active_and_recent(state, now).await
  else {
    return Vec::new();
  };
  let protection =
    build_protection_context(state, snap, &cfg, now).await;
  let caddy_routes = managed_caddy_routes(&snap.world);
  let existing = ip_acl::cached_snapshot().bans;
  let summary = AccessIpSummary {
    protected_reason: None,
    ip: ip.to_string(),
    matched: hits,
    total: hits,
    hosts,
    sample_paths: Vec::new(),
  };
  let decisions = evaluate_candidates(&EvalInput {
    rule_id: RULE_LOGIN_LOCKOUT,
    rule: &cfg.login_lockout,
    summaries: &[summary],
    protection: &protection,
    caddy_routes: &caddy_routes,
    existing_bans: &existing,
    recent_auto_banned: &recent_auto_banned,
    active_auto_bans,
    max_active_bans: cfg.max_active_bans as usize,
    now,
  });
  apply_decisions_core(
    state,
    snap,
    RULE_LOGIN_LOCKOUT,
    decisions,
    now,
    false,
  )
  .await
  .actions
}

/// 执行一轮周期/手动扫描（覆盖 401/403 跨域名异常与扫描器高频命中）。
pub(crate) async fn sweep_once(
  state: &AppState,
  bypass_throttle: bool,
  force_suggest: bool,
) -> Result<(), ApiError> {
  if state.is_safe_mode() || state.core_move.frozen() {
    return Ok(());
  }
  let _guard = SWEEP_LOCK.lock().await;
  let mut cfg = state.db.call(|c| load_config_from_conn(c)).await?;
  if force_suggest {
    if cfg.http_401_403.mode == AutoBanMode::Auto {
      cfg.http_401_403.mode = AutoBanMode::Suggest;
    }
    if cfg.scanner.mode == AutoBanMode::Auto {
      cfg.scanner.mode = AutoBanMode::Suggest;
    }
  }
  let run_401 = cfg.http_401_403.mode != AutoBanMode::Off;
  let run_scanner = cfg.scanner.mode != AutoBanMode::Off;
  if !run_401 && !run_scanner {
    return Ok(());
  }
  let snap = snapshot::load(&state.db).await?;
  let now = now_ms();
  let protection =
    build_protection_context(state, &snap, &cfg, now).await;
  let caddy_routes = managed_caddy_routes(&snap.world);

  if run_401 {
    let since = Utc::now()
      - TimeDelta::minutes(i64::from(cfg.http_401_403.window_mins));
    let summaries = crate::access_logs::summarize_online_caddy_ips(
      state,
      &snap,
      None,
      Some(vec![(401, 401), (403, 403)]),
      false,
      since,
      LOG_TIMEOUT,
    )
    .await;
    if !summaries.is_empty() {
      let (active_auto_bans, recent_auto_banned) =
        load_active_and_recent(state, now).await?;
      let existing = ip_acl::cached_snapshot().bans;
      let decisions = evaluate_candidates(&EvalInput {
        rule_id: RULE_HTTP_401_403,
        rule: &cfg.http_401_403,
        summaries: &summaries,
        protection: &protection,
        caddy_routes: &caddy_routes,
        existing_bans: &existing,
        recent_auto_banned: &recent_auto_banned,
        active_auto_bans,
        max_active_bans: cfg.max_active_bans as usize,
        now,
      });
      apply_decisions(
        state,
        &snap,
        RULE_HTTP_401_403,
        decisions,
        now,
        bypass_throttle,
        !force_suggest,
      )
      .await;
    }
  }

  let any_scanner_route =
    snap.world.routes.values().any(|r| r.spec.block_scanners);
  if run_scanner && any_scanner_route {
    let since = Utc::now()
      - TimeDelta::minutes(i64::from(cfg.scanner.window_mins));
    let summaries = crate::access_logs::summarize_online_caddy_ips(
      state,
      &snap,
      None,
      None,
      true,
      since,
      LOG_TIMEOUT,
    )
    .await;
    if !summaries.is_empty() {
      let (active_auto_bans, recent_auto_banned) =
        load_active_and_recent(state, now).await?;
      let existing = ip_acl::cached_snapshot().bans;
      let decisions = evaluate_candidates(&EvalInput {
        rule_id: RULE_SCANNER,
        rule: &cfg.scanner,
        summaries: &summaries,
        protection: &protection,
        caddy_routes: &caddy_routes,
        existing_bans: &existing,
        recent_auto_banned: &recent_auto_banned,
        active_auto_bans,
        max_active_bans: cfg.max_active_bans as usize,
        now,
      });
      apply_decisions(
        state,
        &snap,
        RULE_SCANNER,
        decisions,
        now,
        bypass_throttle,
        !force_suggest,
      )
      .await;
    }
  }
  Ok(())
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(SWEEP_FIRST_TICK).await;
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    tick.set_missed_tick_behavior(
      tokio::time::MissedTickBehavior::Skip,
    );
    loop {
      tick.tick().await;
      let Some(_write) =
        state.core_move.background_write("自动封禁巡检")
      else {
        continue;
      };
      if let Err(e) = sweep_once(&state, false, false).await {
        tracing::warn!("自动封禁巡检失败：{}", e.message);
      }
    }
  });
}

async fn build_view(
  state: &AppState,
) -> Result<AutoBanView, ApiError> {
  let now = now_ms();
  let (config, active_auto_bans, recent_events) = state
    .db
    .call(move |c| {
      let config = load_config_from_conn(c)?;
      let active: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM ip_bans
           WHERE disabled_at IS NULL AND actor LIKE 'auto:%' AND (expires_at IS NULL OR expires_at > ?1)",
          [now],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let mut stmt = c
        .prepare(
          "SELECT id, at, rule_id, ip, action, scope_kind, scope_target, hosts, hits, total, ttl_secs, ban_id, reason
           FROM auto_ban_events
           ORDER BY id DESC LIMIT 100",
        )
        .map_err(sql_err)?;
      let events: Vec<AutoBanEventView> = stmt
        .query_map([], |r| {
          let hosts_raw: String = r.get(7)?;
          let hosts: Vec<String> =
            serde_json::from_str(&hosts_raw).unwrap_or_default();
          let ttl: Option<i64> = r.get(10)?;
          Ok(AutoBanEventView {
            id: r.get(0)?,
            at: r.get(1)?,
            rule_id: r.get(2)?,
            ip: r.get(3)?,
            action: r.get(4)?,
            scope_kind: parse_scope_kind(&r.get::<_, String>(5)?),
            scope_target: r.get(6)?,
            hosts,
            hits: r.get::<_, i64>(8)?.max(0) as usize,
            total: r.get::<_, i64>(9)?.max(0) as usize,
            ttl_secs: ttl.and_then(|v| u64::try_from(v).ok()),
            ban_id: r.get(11)?,
            reason: r.get(12)?,
          })
        })
        .and_then(Iterator::collect)
        .map_err(sql_err)?;
      Ok((config, active.max(0) as usize, events))
    })
    .await?;

  Ok(AutoBanView {
    config,
    active_auto_bans,
    protected_sources: vec![
      "内网与组网段（RFC1918 / Tailscale / 回环）".into(),
      "受管服务器公网 IP".into(),
      "网关可信代理网段（含已开启的 Cloudflare 回源段）".into(),
      "近 24 小时管理员活跃登录 IP".into(),
      "生效中的临时放行租约（Allow Me）".into(),
    ],
    recent_events,
  })
}

/// `GET /api/ip-acl/auto-ban`
pub async fn get_api(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> Result<Json<AutoBanView>, AppError> {
  auth.require(Perm::Admin)?;
  Ok(Json(build_view(&s).await?))
}

/// `PUT /api/ip-acl/auto-ban`
pub async fn put_api(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<AutoBanConfig>,
) -> Result<Json<AutoBanView>, AppError> {
  auth.require(Perm::Admin)?;
  let snap = snapshot::load(&s.db).await?;
  let validated = validate_config(req, &snap.world)?;
  s.db
    .call(move |c| save_config_to_conn(c, &validated))
    .await?;
  Ok(Json(build_view(&s).await?))
}

/// `POST /api/ip-acl/auto-ban/whitelist`：添加白名单条目，可选同步解除指定封禁记录。
pub async fn add_whitelist_api(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<AutoBanWhitelistRequest>,
) -> Result<Json<AutoBanView>, AppError> {
  auth.require(Perm::Admin)?;
  let snap = snapshot::load(&s.db).await?;
  let normalized =
    normalize_whitelist_entry(&req.entry, &snap.world)?;
  let unban_id = req
    .unban_id
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty());

  let affected = s
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      let mut cfg = load_config_from_conn(&tx)?;
      if !cfg.whitelist.contains(&normalized) {
        if cfg.whitelist.len() >= MAX_WHITELIST {
          return Err(ApiError::invalid(format!(
            "白名单最多支持 {MAX_WHITELIST} 条"
          )));
        }
        cfg.whitelist.push(normalized);
        save_config_to_conn(&tx, &cfg)?;
      }
      let removed = if let Some(id) = unban_id {
        let row: Option<(String, String)> = tx
          .query_row(
            "SELECT scope_kind, scope_target FROM ip_bans WHERE id = ?1",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?)),
          )
          .optional()
          .map_err(sql_err)?;
        if let Some((kind_str, target)) = row {
          tx.execute(
            "UPDATE ip_bans SET disabled_at = COALESCE(disabled_at, ?2) WHERE id = ?1",
            params![&id, now_ms()],
          )
          .map_err(sql_err)?;
          Some((parse_scope_kind(&kind_str), target))
        } else {
          None
        }
      } else {
        None
      };
      if let Some((kind, target)) = removed {
        let affected =
          affected_gateways_for_ban(&snap.world, kind, &target);
        commit_rules(tx, &affected)?;
        Ok(affected)
      } else {
        tx.commit().map_err(sql_err)?;
        Ok(BTreeSet::new())
      }
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  for w in sync.sync_warnings {
    tracing::warn!("白名单解封同步网关：{w}");
  }
  Ok(Json(build_view(&s).await?))
}

#[derive(Default, Deserialize)]
pub struct AutoBanRunQuery {
  #[serde(default)]
  pub dry_run: bool,
}

/// `POST /api/ip-acl/auto-ban/run`：立即执行一轮自动封禁评估（支持 `?dry_run=true` 只做观察记录）。
pub async fn run_api(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<AutoBanRunQuery>,
) -> Result<Json<AutoBanView>, AppError> {
  auth.require(Perm::Admin)?;
  sweep_once(&s, true, q.dry_run).await?;
  Ok(Json(build_view(&s).await?))
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::access_logs::AccessIpHostCount;

  fn summary(
    ip: &str,
    matched: usize,
    total: usize,
    hosts: &[(&str, usize)],
  ) -> AccessIpSummary {
    AccessIpSummary {
      protected_reason: None,
      ip: ip.into(),
      matched,
      total,
      hosts: hosts
        .iter()
        .map(|(h, c)| AccessIpHostCount {
          host: (*h).into(),
          count: *c,
        })
        .collect(),
      sample_paths: vec![],
    }
  }

  #[test]
  fn adaptive_scope_bans_route_for_single_host_and_global_for_multi()
  {
    let routes: BTreeSet<String> =
      ["a.example.com".into(), "b.example.com".into()]
        .into_iter()
        .collect();
    assert_eq!(
      decide_ban_scope(
        AutoBanScopePolicy::Adaptive,
        &["a.example.com".into()],
        &routes,
      ),
      (IpBanScopeKind::Route, "a.example.com".into())
    );
    assert_eq!(
      decide_ban_scope(
        AutoBanScopePolicy::Adaptive,
        &["a.example.com".into(), "b.example.com".into()],
        &routes,
      ),
      (IpBanScopeKind::Global, String::new())
    );
    assert_eq!(
      decide_ban_scope(
        AutoBanScopePolicy::Adaptive,
        &["unmanaged.example.com".into()],
        &routes,
      ),
      (IpBanScopeKind::Global, String::new())
    );
  }

  #[test]
  fn evaluate_candidates_protects_admin_and_internal_and_escalates_scope()
   {
    let routes: BTreeSet<String> =
      ["a.example.com".into(), "b.example.com".into()]
        .into_iter()
        .collect();
    let rule = AutoBanRuleConfig {
      mode: AutoBanMode::Auto,
      min_hits: 30,
      min_error_pct: 80,
      window_mins: 5,
      ban_ttl_secs: 3600,
      repeat_ttl_secs: 86_400,
      scope: AutoBanScopePolicy::Adaptive,
    };
    let mut protection = ProtectionContext::default();
    protection
      .admin_recent_ips
      .insert("203.0.113.99".parse().unwrap());
    let mut recent = BTreeSet::new();
    recent.insert("203.0.113.2".parse().unwrap());
    let existing = vec![IpBanRule {
      cidr: "203.0.113.2/32".into(),
      scope_kind: IpBanScopeKind::Route,
      scope_target: "a.example.com".into(),
      expires_at: Some(2_000_000_000_000),
    }];
    let summaries = vec![
      // 内网 IP：必须跳过保护
      summary("100.64.0.5", 60, 60, &[("a.example.com", 60)]),
      // 近期管理员登录 IP：必须跳过保护
      summary("203.0.113.99", 60, 60, &[("a.example.com", 60)]),
      // 异常占比不够 80%（40/100=40%）：不触发
      summary("203.0.113.3", 40, 100, &[("a.example.com", 40)]),
      // 单域名首次触发：封单域名 1h
      summary("203.0.113.1", 40, 42, &[("a.example.com", 40)]),
      // 之前只封了单域，现在跨多域名再犯：升级为全局 24h
      summary(
        "203.0.113.2",
        50,
        50,
        &[("a.example.com", 25), ("b.example.com", 25)],
      ),
    ];
    let decisions = evaluate_candidates(&EvalInput {
      rule_id: RULE_HTTP_401_403,
      rule: &rule,
      summaries: &summaries,
      protection: &protection,
      caddy_routes: &routes,
      existing_bans: &existing,
      recent_auto_banned: &recent,
      active_auto_bans: 0,
      max_active_bans: 200,
      now: 1_700_000_000_000,
    });
    assert_eq!(decisions.len(), 4);
    assert_eq!(decisions[0].kind, DecisionKind::SkippedProtected);
    assert_eq!(decisions[1].kind, DecisionKind::SkippedProtected);
    assert_eq!(decisions[2].kind, DecisionKind::Ban);
    assert_eq!(decisions[2].scope_kind, IpBanScopeKind::Route);
    assert_eq!(decisions[2].scope_target, "a.example.com");
    assert_eq!(decisions[2].ttl_secs, Some(3600));
    assert_eq!(decisions[3].kind, DecisionKind::Ban);
    assert_eq!(decisions[3].scope_kind, IpBanScopeKind::Global);
    assert_eq!(decisions[3].ttl_secs, Some(86_400));
  }

  #[tokio::test]
  async fn apply_decisions_persists_bans_events_and_alert_history_meta()
   {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let state = crate::rules::tests::test_state();
    let snap = snapshot::load(&state.db).await.unwrap();
    let now = now_ms();
    let decision = BanDecision {
      kind: DecisionKind::Ban,
      ip: "203.0.113.55".parse().unwrap(),
      cidr: "203.0.113.55/32".into(),
      scope_kind: IpBanScopeKind::Global,
      scope_target: String::new(),
      hosts: vec!["a.example.com".into(), "b.example.com".into()],
      hits: 60,
      total: 62,
      ttl_secs: Some(3600),
      reason: "401/403 异常：5 分钟内 60 次（跨 2 个域名，占比 96%）"
        .into(),
    };
    let actions = apply_decisions(
      &state,
      &snap,
      RULE_HTTP_401_403,
      vec![decision],
      now,
      true,
      true,
    )
    .await;
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].action, "ban");
    assert!(actions[0].ban_id.is_some());

    let view = build_view(&state).await.unwrap();
    assert_eq!(view.active_auto_bans, 1);
    assert_eq!(view.recent_events.len(), 1);
    assert_eq!(view.recent_events[0].ip, "203.0.113.55");
    assert_eq!(view.recent_events[0].hosts.len(), 2);

    let (body, meta_raw): (String, Option<String>) = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT body, meta FROM alert_history WHERE source = 'auto_ban' ORDER BY id DESC LIMIT 1",
          [],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert!(body.contains("203.0.113.55"));
    let meta: AlertMeta =
      serde_json::from_str(&meta_raw.unwrap()).unwrap();
    assert_eq!(meta.offenders[0].ip, "203.0.113.55");
    assert_eq!(meta.auto_actions.len(), 1);
  }
}
