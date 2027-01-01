//! 告警和事件通知的统一入口。
//!
//! - 告警 = 指标 + 规则：各模块每轮检查只上报数值（[observe]），这里按内置规则判断，
//!   "规则 + 对象"的状态变化（触发 → 恢复）时推送；
//! - 事件通知（定时任务、备份结果、切换入口、新版本）发生就推，只有开关、级别和静默（[notice]）。
//!
//! 规则内置，页面上能改开关、阈值、连续次数、级别、静默，改动存在设置 `alerts.config`。
//! 状态沿用 `notify.state.<key>`（跨重启不重复推）；正在触发的存在 `alert_firing`，
//! 确认记录存在 `alert_acks`，待汇总条目存在 `alert_digest`，自定义抑制存在 `alert_suppressions`，
//! 推送记录存在 `alert_history`（保留 14 天）；指标序列只在内存里。

use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  sync::Mutex,
};

use serde::{Deserialize, Serialize};
use wharf_api_types::view::{
  AlertAckView, AlertLevel, AlertMeta, AlertTarget,
};

use crate::{
  db::now_ms,
  notify::{self, Event},
  state::AppState,
  world::World,
};

#[path = "external_alerts.rs"]
pub(crate) mod external;
#[path = "resource_alerts.rs"]
pub(crate) mod resources;

#[path = "rules/ack.rs"]
mod ack;
#[path = "rules/api.rs"]
mod api;
#[path = "rules/catalog.rs"]
mod catalog;
#[path = "rules/custom.rs"]
mod custom;
#[path = "rules/digest.rs"]
mod digest;
mod domains;
pub(crate) use domains::DomainBatch;
#[path = "rules/lifecycle.rs"]
pub(crate) mod lifecycle;
#[path = "rules/op_silence.rs"]
pub(crate) mod op_silence;
#[path = "rules/replay.rs"]
mod replay;
#[path = "rules/service_checks.rs"]
mod service_checks;
#[path = "rules/service_overrides.rs"]
pub(crate) mod service_overrides;
#[path = "rules/store.rs"]
mod store;
#[path = "rules/suppress.rs"]
mod suppress;
pub(crate) use suppress::{
  flush_due_unsuppressed, schedule_unsuppress,
};

use api::view;
use catalog::{NOTICES, RULES};
use store::{
  AckEntry, Delivery, FiringEntry, SuppressionRule, record_at,
  record_at_with_meta, set_firing, set_firing_context,
  set_firing_delivery, set_firing_suppressed,
};

pub use ack::{ack_api, unack_api};
pub use api::{history_api, list, patch, set_options};
pub(crate) use custom::{
  MIGRATION as CUSTOM_MIGRATION, delete_service_rows,
};
pub use custom::{
  add_api as custom_add_api, issues as custom_issues,
  on_service_deleted, rm_api as custom_rm_api,
};
pub use digest::{preview_api as digest_preview_api, spawn};
pub use replay::test_api;
pub use service_overrides::patch_service;
pub(crate) use store::MIGRATION;
pub use store::ensure_loaded;
pub use suppress::{
  add_api as suppress_add_api, list_api as suppress_list_api,
  rm_api as suppress_rm_api, sync_unavailable_gateways,
};

const CONFIG_KEY: &str = "alerts.config";
/// 每个序列最多留多少个点，也是"连续次数"的上限。
const KEEP: usize = 60;
/// 这么久没有新点的序列（服务器删了、服务停了监控）就丢掉。
const STALE_MS: i64 = 2 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
  Lt,
  Gt,
  Ge,
}

impl Op {
  fn hit(self, v: f64, t: f64) -> bool {
    match self {
      Op::Lt => v < t,
      Op::Gt => v > t,
      Op::Ge => v >= t,
    }
  }

  fn text(self) -> &'static str {
    match self {
      Op::Lt => "<",
      Op::Gt => ">",
      Op::Ge => ">=",
    }
  }
}

#[derive(Clone, Copy)]
enum Mode {
  /// 最近 `for_n` 个点都满足。
  Consecutive,
  /// 最近这么多个点里有 `for_n` 个满足（且最新一个满足）触发，全都不满足才恢复。
  Window(usize),
  ServiceLog,
  Heartbeat,
}

/// 一次判断的上下文，用来拼推送内容。
struct Ctx<'a> {
  subject: &'a str,
  value: f64,
  detail: &'a str,
  threshold: f64,
  for_n: u32,
}

struct Rule {
  id: &'static str,
  name: &'static str,
  metric: &'static str,
  op: Op,
  threshold: f64,
  threshold_editable: bool,
  for_n: u32,
  mode: Mode,
  /// 有值时要回到这一侧（`op` 取反）才算恢复，中间状态保持不变。
  recover: Option<f64>,
  every: &'static str,
  period_secs: u64,
  default_level: AlertLevel,
  /// 状态键，沿用改造前的，升级后不会重推。
  key: fn(&str) -> String,
  fire: fn(&Ctx) -> Event,
  ok: fn(&Ctx) -> Event,
}

fn ev(title: String, body: String) -> Event {
  Event { title, body }
}

/// `<服务器>:<程序>` 拆开。
/// 只识别规则能明确归属的资源，其余主体验证交给规则本身。
pub(crate) fn subject_resources<'a>(
  rule: &str,
  subject: &'a str,
  custom: bool,
) -> Vec<(&'static str, &'a str)> {
  if custom {
    return vec![("service", subject)];
  }
  if let Some(service) =
    service_overrides::service_of_subject(rule, subject)
  {
    return vec![("service", service)];
  }
  match rule {
    "host_cpu_high"
    | "host_mem_high"
    | "host_swap_high"
    | "host_swap_thrash"
    | "inode_high"
    | "agent_mem_high"
    | "traffic_quota"
    | "clock_skew"
    | "disk_forecast"
    | "tailnet_key_expiring"
    | "probe_vantage"
    | "server_offline"
    | "exposure"
    | "unmanaged_container" => vec![("server", subject)],
    "host_unit_down" => vec![("server", split_unit(subject).0)],
    "mem_forecast" => subject
      .strip_prefix("服务器 ")
      .map(|s| vec![("server", s)])
      .unwrap_or_default(),
    "domain_down"
    | "cert_expiring"
    | "sso_login_failed"
    | "failover"
    | "route_5xx"
    | "route_429_surge"
    | "route_401_403_surge"
    | "route_slow_degradation" => {
      vec![("route", subject)]
    }
    "link_cert_expiring" => vec![("gateway", subject)],
    "custom_cert_expiring" => match split_unit(subject) {
      ("gateway", name) => vec![("gateway", name)],
      ("route", host) => vec![("route", host)],
      _ => vec![],
    },
    "expiry_soon" | "expiry_urgent" => match split_unit(subject) {
      ("domain", name) => vec![("route", name)],
      ("server", name) => vec![("server", name)],
      _ => vec![],
    },
    "link_loss" | "tailnet_relay" => subject
      .split_once('>')
      .map(|(from, to)| vec![("server", from), ("server", to)])
      .unwrap_or_default(),
    "task" => vec![("task", subject)],
    _ => vec![],
  }
}

fn split_unit(s: &str) -> (&str, &str) {
  s.split_once(':').unwrap_or((s, ""))
}

fn is_rule(id: &str) -> bool {
  RULES.iter().any(|r| r.id == id)
    || with(|m| m.custom_rules.contains_key(id))
}

pub(crate) fn default_level(id: &str) -> AlertLevel {
  let custom = with(|m| m.custom_rules.get(id).map(|r| r.level));
  effective_level(id, custom, None)
}

pub(crate) fn rule_display_name(id: &str) -> String {
  display_name(id).to_string()
}

pub(crate) fn is_custom_rule(id: &str) -> bool {
  with(|m| m.custom_rules.contains_key(id))
}

fn display_name(id: &str) -> &str {
  if let Some(r) = RULES.iter().find(|r| r.id == id) {
    return r.name;
  }
  if let Some((_, name, _)) =
    NOTICES.iter().find(|(n, _, _)| *n == id)
  {
    return name;
  }
  if id == digest::SOURCE_ID {
    return "每日汇总";
  }
  if id == "notify" {
    return "通知出口";
  }
  id
}

pub(crate) async fn enqueue_notify_digest(
  state: &AppState,
  subject: &str,
  title: &str,
  now: i64,
) -> Result<(), wharf_api_types::ApiError> {
  let (subject, title) = (subject.to_string(), title.to_string());
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO alert_digest (source, subject, title, fired_at, recovered_at, is_notice)
         VALUES ('notify', ?1, ?2, ?3, NULL, 1)",
        rusqlite::params![subject, title, now],
      )
      .map(|_| ())
      .map_err(crate::db::sql_err)
    })
    .await
}

/// 页面上改过的值，没改的字段用默认。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Override {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  enabled: Option<bool>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  threshold: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  for_n: Option<u32>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  level: Option<AlertLevel>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  muted_until: Option<i64>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  targets: Vec<String>,
}

impl Override {
  fn enabled(&self) -> bool {
    self.enabled.unwrap_or(true)
  }

  fn muted(&self, now: i64) -> bool {
    self.muted_until.is_some_and(|t| t > now)
  }
}

#[derive(Default)]
struct Memory {
  loaded: bool,
  config: BTreeMap<String, Override>,
  /// （指标，对象）→ 最近的点和最后更新时间。
  series: BTreeMap<(String, String), (VecDeque<f64>, i64)>,
  /// （规则，对象）→ 触发记录，和表 `alert_firing` 一致，第一次用时从库里读。
  firing: BTreeMap<(String, String), FiringEntry>,
  recovered_at: BTreeMap<String, i64>,
  unsuppress_grace: BTreeMap<(String, String), i64>,
  /// （规则，对象）→ 确认记录，和表 `alert_acks` 一致。
  acks: BTreeMap<(String, String), AckEntry>,
  /// 自定义抑制规则，和表 `alert_suppressions` 一致。
  suppressions: Vec<SuppressionRule>,
  /// 当前容器不在运行的网关名，用于内置网关抑制。
  unavailable_gateways: BTreeSet<String>,
  /// （规则，服务）→ 按服务覆盖，和表 `alert_service_overrides` 一致。
  service_overrides: BTreeMap<(String, String), Override>,
  /// 自定义规则名称 → 规则定义，和表 `alert_custom_rules` 一致。
  custom_rules: BTreeMap<String, custom::CustomRule>,
}

static MEMORY: Mutex<Option<Memory>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Memory) -> T) -> T {
  let mut g = MEMORY.lock().unwrap_or_else(|e| e.into_inner());
  f(g.get_or_insert_with(Memory::default))
}

async fn config(state: &AppState) -> BTreeMap<String, Override> {
  ensure_loaded(state).await;
  with(|m| m.config.clone())
}

enum Verdict {
  Fire,
  Recover,
  Hold,
}

fn judge_consecutive(
  op: Op,
  threshold: f64,
  for_n: u32,
  recover: Option<f64>,
  strict_report: bool,
  points: &VecDeque<f64>,
) -> Verdict {
  let Some(&last) = points.back() else {
    return Verdict::Hold;
  };
  let bad = |v: f64| op.hit(v, threshold);
  let n = (for_n.max(1) as usize).min(KEEP);
  if points.len() >= n && points.iter().rev().take(n).all(|v| bad(*v))
  {
    return Verdict::Fire;
  }
  let recovered = match recover {
    Some(r) => !op.hit(last, r) && last != r,
    None => !bad(last) && (!strict_report || last != threshold),
  };
  if recovered {
    Verdict::Recover
  } else {
    Verdict::Hold
  }
}

fn metric_stale_ms(metric: &str) -> i64 {
  RULES
    .iter()
    .filter(|rule| rule.metric == metric)
    .map(|rule| rule.period_secs as i64 * 3000)
    .max()
    .unwrap_or_default()
    .max(STALE_MS)
}

fn validate_for_n(
  rule: &Rule,
  count: Option<u32>,
) -> Result<(), wharf_api_types::ApiError> {
  let max = match rule.mode {
    Mode::Window(window) => window,
    _ => KEEP,
  };
  if count.is_some_and(|n| n == 0 || n as usize > max) {
    return Err(
      wharf_api_types::ApiError::invalid(format!(
        "{}的连续次数要在 1 到 {max} 之间",
        rule.name
      ))
      .with_hint(format!("把 --for 改到 1..={max}")),
    );
  }
  Ok(())
}

pub(crate) async fn recover_idle_http(
  state: &AppState,
  now: i64,
  idle_services: &BTreeSet<String>,
) {
  let targets: BTreeSet<_> = with(|m| {
    let idle = |metric: &str, service: &str| {
      matches!(metric, "req.err" | "req.p95")
        && idle_services.contains(service)
    };
    m.series
      .retain(|(metric, service), _| !idle(metric, service));
    m.custom_rules
      .values()
      .filter(|r| {
        idle(&r.metric, &r.service)
          && matches!(r.op, Op::Gt)
          && m
            .firing
            .contains_key(&(r.name.clone(), r.service.clone()))
      })
      .map(|r| (r.metric.clone(), r.service.clone()))
      .collect()
  });
  for (metric, name) in targets {
    custom::evaluate_at(
      state,
      now,
      &metric,
      &name,
      0.0,
      "最近 1 分钟无请求",
      &VecDeque::new(),
    )
    .await;
  }
}

fn judge(
  rule: &Rule,
  threshold: f64,
  for_n: u32,
  points: &VecDeque<f64>,
) -> Verdict {
  let Some(&last) = points.back() else {
    return Verdict::Hold;
  };
  let bad = |v: f64| rule.op.hit(v, threshold);
  let n = (for_n.max(1) as usize).min(KEEP);
  match rule.mode {
    Mode::Consecutive => judge_consecutive(
      rule.op,
      threshold,
      for_n,
      rule.recover,
      resources::is_report_metric(rule.metric),
      points,
    ),
    Mode::ServiceLog if last == -f64::MAX => Verdict::Recover,
    Mode::ServiceLog
      if points.len() >= n
        && points
          .iter()
          .rev()
          .take(n)
          .all(|v| *v != -f64::MAX && bad(*v)) =>
    {
      Verdict::Fire
    }
    Mode::ServiceLog => Verdict::Hold,
    Mode::Heartbeat if last == f64::MAX => Verdict::Fire,
    Mode::Heartbeat if last == -f64::MAX || !bad(last) => {
      Verdict::Recover
    }
    Mode::Heartbeat
      if points.len() >= n
        && points.iter().rev().take(n).all(|v| bad(*v)) =>
    {
      Verdict::Fire
    }
    Mode::Heartbeat => Verdict::Hold,
    Mode::Window(w) => {
      let hits =
        points.iter().rev().take(w).filter(|v| bad(**v)).count();
      if bad(last) && hits >= n.min(w) {
        Verdict::Fire
      } else if hits == 0 {
        Verdict::Recover
      } else {
        Verdict::Hold
      }
    }
  }
}

/// 上报一个指标的一个点。`detail` 是给推送内容用的说明（例如失败原因）。
pub async fn observe(
  state: &AppState,
  metric: &str,
  subject: &str,
  value: f64,
  detail: &str,
) {
  observe_at(state, now_ms(), metric, subject, value, detail).await;
}

pub(crate) async fn observe_at(
  state: &AppState,
  now: i64,
  metric: &str,
  subject: &str,
  value: f64,
  detail: &str,
) {
  observe_sample(state, now, metric, subject, value, detail, None)
    .await;
}

async fn observe_sample(
  state: &AppState,
  now: i64,
  metric: &str,
  subject: &str,
  value: f64,
  detail: &str,
  mut batch: Option<&mut DomainBatch<'_>>,
) {
  ensure_loaded(state).await;
  let has_builtin = RULES.iter().any(|r| r.metric == metric);
  let has_custom = with(|m| {
    m.custom_rules
      .values()
      .any(|r| r.metric == metric && r.service == subject)
  });
  if !has_builtin && !has_custom {
    return;
  }
  let (cfg, svc_overrides) =
    with(|m| (m.config.clone(), m.service_overrides.clone()));
  let mut active_rules = Vec::new();
  for rule in RULES {
    if rule.metric != metric {
      continue;
    }
    let svc_override =
      service_overrides::service_of_subject(rule.id, subject)
        .and_then(|svc| {
          svc_overrides.get(&(rule.id.to_string(), svc.to_string()))
        });
    let o = service_overrides::effective_override(
      cfg.get(rule.id),
      svc_override,
      now,
    );
    if !op_silence::skip_sample(
      state,
      rule,
      subject,
      value,
      o.threshold.unwrap_or(rule.threshold),
      now,
    )
    .await
    {
      active_rules.push((rule, o));
    }
  }
  if active_rules.is_empty() && !has_custom {
    return;
  }
  let Some(points) = with(|m| {
    m.series.retain(|(metric, _), (_, at)| {
      now - *at < metric_stale_ms(metric)
    });
    let (p, at) = m
      .series
      .entry((metric.to_string(), subject.to_string()))
      .or_default();
    if resources::is_report_metric(metric)
      && !resources::prepare_sample(p, *at, now)
    {
      return None;
    }
    if (metric.starts_with("req.") || metric.starts_with("route."))
      && now < *at
    {
      return None;
    }
    if (metric.starts_with("req.") || metric.starts_with("route."))
      && *at > 0
      && at.div_euclid(60_000) == now.div_euclid(60_000)
    {
      p.pop_back();
    }
    p.push_back(value);
    while p.len() > KEEP {
      p.pop_front();
    }
    *at = now;
    Some(p.clone())
  }) else {
    return;
  };
  for (rule, o) in active_rules {
    let fkey = (rule.id.to_string(), subject.to_string());
    if !o.enabled() {
      set_firing(state, fkey, None, now).await;
      continue;
    }
    let threshold = o.threshold.unwrap_or(rule.threshold);
    let for_n = o.for_n.unwrap_or(rule.for_n);
    let ctx = Ctx {
      subject,
      value,
      detail,
      threshold,
      for_n,
    };
    let mut prev = None;
    let (ok, event) = match judge(rule, threshold, for_n, &points) {
      Verdict::Hold => continue,
      Verdict::Fire => {
        let e = (rule.fire)(&ctx);
        set_firing(
          state,
          fkey.clone(),
          Some(FiringEntry {
            since: now,
            title: e.title.clone(),
            body: e.body.clone(),
            delivery: Delivery::None,
            suppressed: false,
            meta: None,
          }),
          now,
        )
        .await;
        ack::on_firing_change(state, &fkey, true, now).await;
        (false, e)
      }
      Verdict::Recover => {
        prev = with(|m| m.firing.get(&fkey).cloned());
        set_firing(state, fkey.clone(), None, now).await;
        ack::on_firing_change(state, &fkey, false, now).await;
        (true, (rule.ok)(&ctx))
      }
    };
    if notify::transition(state, &(rule.key)(subject), ok).await
      || (!ok && suppress::confirm_sample(state, &fkey, now).await)
    {
      let event = if ok && rule.id == "server_offline" {
        // 开始触发前已经连续离线了 for_n 分钟。
        let since =
          prev.as_ref().map(|f| f.since - i64::from(for_n) * 60_000);
        crate::alert_context::back_online(
          state, subject, since, event,
        )
        .await
      } else {
        event
      };
      push(
        state,
        PushArgs {
          id: rule.id,
          subject: Some(subject),
          o: &o,
          ok,
          event,
          meta: None,
          prev_delivery: prev.map(|f| f.delivery),
          now,
          world: batch.as_ref().map(|b| b.world),
        },
        batch.as_deref_mut(),
      )
      .await;
      if ok {
        suppress::schedule_unsuppress(state, now).await;
      }
    }
  }
  if has_custom {
    custom::evaluate_at(
      state, now, metric, subject, value, detail, &points,
    )
    .await;
  }
}

/// 事件通知。`key` 有值时只在状态变化时发（失败 → 恢复），没有就每次都发。
pub async fn notice(
  state: &AppState,
  id: &'static str,
  subject: Option<&str>,
  key: Option<&str>,
  ok: bool,
  event: Event,
) {
  notice_at_with_meta(
    state,
    now_ms(),
    id,
    subject,
    key,
    ok,
    event,
    None,
  )
  .await;
}

/// 附带结构化现场（来源 IP / 自动处置结果）的事件通知。
pub async fn notice_with_meta(
  state: &AppState,
  id: &'static str,
  subject: Option<&str>,
  key: Option<&str>,
  ok: bool,
  event: Event,
  meta: Option<AlertMeta>,
) {
  notice_at_with_meta(
    state,
    now_ms(),
    id,
    subject,
    key,
    ok,
    event,
    meta,
  )
  .await;
}

pub(crate) async fn task_notice(
  state: &AppState,
  name: &str,
  ok: bool,
  retry: bool,
  event: Event,
) -> bool {
  let now = now_ms();
  // 首次已记入历史，抑制或静默期间不重复记录。
  if retry {
    let cfg = config(state).await;
    if cfg
      .get("task")
      .is_some_and(|o| !o.enabled() || o.muted(now))
      || suppress::check(state, "task", Some(name), &cfg, None, now)
        .await
        .is_some()
    {
      return false;
    }
  }
  notice_at_with_meta(
    state,
    now,
    "task",
    Some(name),
    None,
    ok,
    event,
    None,
  )
  .await
}

pub(crate) async fn backup_suppressed(
  state: &AppState,
  subject: &str,
) -> bool {
  let now = now_ms();
  let cfg = config(state).await;
  suppress::check(state, "backup", Some(subject), &cfg, None, now)
    .await
    .is_some()
}

#[allow(clippy::too_many_arguments)]
async fn notice_at_with_meta(
  state: &AppState,
  now: i64,
  id: &'static str,
  subject: Option<&str>,
  key: Option<&str>,
  ok: bool,
  event: Event,
  meta: Option<AlertMeta>,
) -> bool {
  if let Some(k) = key
    && !notify::transition(state, k, ok).await
  {
    return false;
  }
  let o = config(state).await.get(id).cloned().unwrap_or_default();
  push_with_world(
    state,
    PushArgs {
      id,
      subject,
      o: &o,
      ok,
      event,
      meta,
      prev_delivery: None,
      now,
      world: None,
    },
  )
  .await
}

struct PushArgs<'a> {
  id: &'a str,
  subject: Option<&'a str>,
  o: &'a Override,
  ok: bool,
  event: Event,
  meta: Option<AlertMeta>,
  prev_delivery: Option<Delivery>,
  now: i64,
  world: Option<&'a World>,
}

/// 告警和事件通知的唯一推送出口：依次检查开关、静默、确认、抑制、级别。
async fn push_with_world(
  state: &AppState,
  args: PushArgs<'_>,
) -> bool {
  push(state, args, None).await
}

async fn push(
  state: &AppState,
  args: PushArgs<'_>,
  batch: Option<&mut DomainBatch<'_>>,
) -> bool {
  if state.is_safe_mode() {
    return false;
  }
  let PushArgs {
    id,
    subject,
    o,
    ok,
    event,
    meta,
    prev_delivery,
    now,
    world,
  } = args;
  if !o.enabled() {
    record_at_with_meta(
      state,
      now,
      id,
      subject,
      &event,
      meta.as_ref(),
      ok,
      Some("已关闭".into()),
    )
    .await;
    return false;
  }
  if o.muted(now) {
    record_at_with_meta(
      state,
      now,
      id,
      subject,
      &event,
      meta.as_ref(),
      ok,
      Some("静默中".into()),
    )
    .await;
    return false;
  }
  if let Some(subj) = subject
    && ack::is_active(state, id, subj, now).await
  {
    record_at_with_meta(
      state,
      now,
      id,
      subject,
      &event,
      meta.as_ref(),
      ok,
      Some("已确认".into()),
    )
    .await;
    return false;
  }
  let cfg = config(state).await;
  let tracked = is_rule(id);
  if !ok || !tracked {
    if let Some(reason) =
      suppress::check(state, id, subject, &cfg, world, now).await
    {
      if tracked
        && !ok
        && let Some(subj) = subject
      {
        set_firing_suppressed(
          state,
          (id.to_string(), subj.to_string()),
          true,
        )
        .await;
      }
      record_at_with_meta(
        state,
        now,
        id,
        subject,
        &event,
        meta.as_ref(),
        ok,
        Some(format!("被抑制：{reason}")),
      )
      .await;
      return false;
    }
  } else {
    match prev_delivery {
      Some(Delivery::None) => {
        let reason =
          match suppress::check(state, id, subject, &cfg, world, now)
            .await
          {
            Some(r) => format!("被抑制：{r}"),
            None => "触发未推送".into(),
          };
        record_at_with_meta(
          state,
          now,
          id,
          subject,
          &event,
          meta.as_ref(),
          ok,
          Some(reason),
        )
        .await;
        return false;
      }
      Some(Delivery::Digest) => {
        record_at_with_meta(
          state,
          now,
          id,
          subject,
          &event,
          meta.as_ref(),
          ok,
          Some("并入每日汇总".into()),
        )
        .await;
        return false;
      }
      Some(Delivery::Urgent) | None => {}
    }
  }
  let (event, meta) = if !ok {
    crate::alert_context::enrich_with_meta(
      state, id, subject, event, meta, now,
    )
    .await
  } else {
    (event, meta)
  };
  if tracked
    && !ok
    && let Some(subj) = subject
  {
    set_firing_context(
      state,
      (id.to_string(), subj.to_string()),
      &event.body,
      meta.as_ref(),
    )
    .await;
  }
  let level = effective_level(id, o.level, meta.as_ref());
  if level == AlertLevel::Digest {
    digest::enqueue(
      state,
      id,
      subject,
      &event.title,
      ok,
      !tracked,
      now,
    )
    .await;
    if tracked
      && !ok
      && let Some(subj) = subject
    {
      set_firing_delivery(
        state,
        (id.to_string(), subj.to_string()),
        Delivery::Digest,
      )
      .await;
    }
    record_at_with_meta(
      state,
      now,
      id,
      subject,
      &event,
      meta.as_ref(),
      ok,
      Some("并入每日汇总".into()),
    )
    .await;
    return true;
  }
  if let (Some(batch), Some(host)) = (batch, subject)
    && let Some(group) = domain_group(batch.world, id, host)
  {
    batch.add(group, host, ok, o, event, meta);
    return true;
  }
  send_urgent(state, id, subject, &o.targets, ok, event, meta, now)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_urgent(
  state: &AppState,
  id: &str,
  subject: Option<&str>,
  targets: &[String],
  ok: bool,
  event: Event,
  meta: Option<AlertMeta>,
  now: i64,
) -> bool {
  let (skipped, retries, sent) =
    match notify::deliver_tracked_to_targets(state, &event, targets)
      .await
    {
      Ok(report) if report.failed.is_empty() => {
        (None, Vec::new(), true)
      }
      Ok(report) => {
        let mut retries = Vec::new();
        let mut perm_msgs = Vec::new();
        let mut retry_msgs = Vec::new();
        for fail in report.failed {
          let ch = fail.retry_key;
          if fail.retryable {
            tracing::warn!(
              "通知渠道 {ch} 发送失败，等待重试：{}",
              fail.error.message
            );
            retry_msgs.push(format!("{ch}：{}", fail.error.message));
            retries.push((Some(ch), fail.error.message));
          } else {
            tracing::warn!(
              "通知渠道 {ch} 发送失败：{}",
              fail.error.message
            );
            perm_msgs.push(format!("{ch}：{}", fail.error.message));
          }
        }
        let skipped = if !retries.is_empty() && perm_msgs.is_empty() {
          Some(format!(
            "发送失败（重试中）：{}",
            retry_msgs.join("；")
          ))
        } else if !retries.is_empty() {
          Some(format!(
            "部分发送失败（部分重试中）：{}",
            perm_msgs.join("；")
          ))
        } else if !report.succeeded.is_empty() {
          Some(format!("部分发送失败：{}", perm_msgs.join("；")))
        } else {
          Some(format!("发送失败：{}", perm_msgs.join("；")))
        };
        (skipped, retries, !report.succeeded.is_empty())
      }
      Err(notify::SendErr::Retryable(e)) => {
        tracing::warn!("发送通知失败，等待重试：{}", e.message);
        (
          Some(format!("发送失败（重试中）：{}", e.message)),
          vec![(None, e.message)],
          false,
        )
      }
      Err(notify::SendErr::Permanent(e))
        if e.code == wharf_api_types::ErrorCode::NotFound =>
      {
        (Some("没有配置通知渠道".into()), Vec::new(), false)
      }
      Err(notify::SendErr::Permanent(e)) => {
        tracing::warn!("发送通知失败：{}", e.message);
        (Some(format!("发送失败：{}", e.message)), Vec::new(), false)
      }
    };
  if !ok
    && let Some(subj) = subject
    && is_rule(id)
  {
    set_firing_delivery(
      state,
      (id.to_string(), subj.to_string()),
      Delivery::Urgent,
    )
    .await;
  }
  let accepted = sent || !retries.is_empty();
  store::record_delivery(
    state,
    now,
    id,
    subject,
    &event,
    meta.as_ref(),
    ok,
    skipped,
    retries,
  )
  .await;
  accepted
}

/// 关注项被删除或服务停止时，清除告警、确认和通知状态，不发恢复通知。
pub async fn retain_subjects(
  state: &AppState,
  id: &str,
  keep: &BTreeSet<String>,
) {
  let id = id.to_string();
  let keep = keep.clone();
  lifecycle::clear_matching(state, move |rule, subject| {
    rule == id
      && !keep.contains(subject)
      && !(rule == "external_incident"
        && keep.iter().any(|name| name.eq_ignore_ascii_case(subject)))
  })
  .await;
}

pub fn firing_since(rule: &str, subject: &str) -> Option<i64> {
  with(|m| {
    m.firing
      .get(&(rule.to_string(), subject.to_string()))
      .map(|f| f.since)
  })
}

pub fn firing_subjects(rule: &str) -> Vec<(String, String)> {
  with(|m| {
    m.firing
      .iter()
      .filter(|((r, _), _)| r == rule)
      .map(|((_, s), f)| (s.clone(), f.title.clone()))
      .collect()
  })
}

fn domain_group(
  world: &World,
  rule: &str,
  host: &str,
) -> Option<String> {
  if rule != "domain_down" {
    return None;
  }
  let route = world.routes.get(host)?;
  world.live_gateway(host, &route.spec).map(str::to_string)
}

pub(crate) fn suspect_source(
  ip: &wharf_api_types::view::AlertOffenderIp,
) -> bool {
  ip.protected_reason.is_none()
    && ip.count >= 20
    && ip.paths.len() <= 2
}

fn effective_level(
  id: &str,
  configured: Option<AlertLevel>,
  meta: Option<&AlertMeta>,
) -> AlertLevel {
  if let Some(level) = configured {
    return level;
  }
  if id == "route_401_403_surge"
    && let Some(meta) = meta
    && !meta.offenders.is_empty()
    && !meta.offenders.iter().any(suspect_source)
  {
    return AlertLevel::Digest;
  }
  RULES.iter().find(|r| r.id == id).map_or_else(
    || {
      NOTICES
        .iter()
        .find(|(name, _, _)| *name == id)
        .map_or(AlertLevel::Urgent, |r| r.2)
    },
    |r| r.default_level,
  )
}

fn firing_level(
  m: &Memory,
  rule: &str,
  subject: &str,
  f: &FiringEntry,
) -> AlertLevel {
  let configured =
    service_overrides::service_of_subject(rule, subject)
      .and_then(|svc| {
        m.service_overrides
          .get(&(rule.into(), svc.into()))
          .and_then(|o| o.level)
      })
      .or_else(|| m.custom_rules.get(rule).map(|r| r.level))
      .or_else(|| m.config.get(rule).and_then(|o| o.level));
  effective_level(rule, configured, f.meta.as_ref())
}

/// 聚合当前正在触发的告警总数与紧急级别告警数（不含任何对象名称，供 `/api/summary` 使用）。
pub async fn firing_counts(state: &AppState) -> (usize, usize) {
  ensure_loaded(state).await;
  with(|m| {
    let urgent = m
      .firing
      .iter()
      .filter(|((rule, subject), f)| {
        firing_level(m, rule, subject, f) == AlertLevel::Urgent
      })
      .count();
    (m.firing.len(), urgent)
  })
}

pub(crate) fn firing_count() -> usize {
  with(|m| m.firing.len())
}
/// 给“需要注意”条目对上正在触发的告警键和确认状态。
pub fn issue_alert(
  rule: &str,
  subject: &str,
) -> (Option<AlertTarget>, Option<AlertAckView>) {
  let now = now_ms();
  let firing = with(|m| {
    m.firing
      .contains_key(&(rule.to_string(), subject.to_string()))
  });
  if !firing {
    return (None, None);
  }
  (
    Some(AlertTarget {
      rule: rule.to_string(),
      subject: subject.to_string(),
    }),
    ack::view_of(rule, subject, now),
  )
}

#[cfg(test)]
#[path = "rules/tests.rs"]
pub(crate) mod tests;

pub(crate) fn rename_service_cache(from: &str, to: &str) {
  with(|m| {
    let mut moved = Vec::new();
    m.service_overrides.retain(|(rule, service), config| {
      if service != from {
        return true;
      }
      moved.push(((rule.clone(), to.to_owned()), config.clone()));
      false
    });
    m.service_overrides.extend(moved);
    for rule in m
      .custom_rules
      .values_mut()
      .filter(|rule| rule.service == from)
    {
      rule.service = to.to_owned();
    }
  });
}
