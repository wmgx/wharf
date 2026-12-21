//! 告警规则历史回放与抑制模拟（`POST /api/alerts/test`）。
//!
//! 严格只读、零副作用：不改 `MEMORY`，不写 `alert_firing` / `alert_history` /
//! `alert_digest` / `notify_retry`，也不触发任何外发通知。

use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  sync::Arc,
  time::Duration,
};

use axum::{Json, extract::State};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::AgentOp,
  service_checks::LogAlertSpec,
  view::{
    AlertTestEvent, AlertTestRequest, AlertTestResult, Perm,
    SuppressionCheckView,
  },
};

use super::{
  Delivery, FiringEntry, Override, SuppressionRule, custom,
  ensure_loaded, suppress, with,
};
use crate::{
  api::ApiResult, auth::Auth, db::now_ms, snapshot, state::AppState,
  world::World,
};

#[path = "replay_metrics.rs"]
mod metrics;

pub(super) const COMPACTION_AGE_MS: i64 = 24 * 3_600_000;
pub(super) const MAX_EVENTS: usize = 200;
const DEFAULT_WINDOW_MS: i64 = 24 * 3_600_000;
const MAX_WINDOW_MS: i64 = 7 * 24 * 3_600_000;
const LOG_TAIL: u32 = 5_000;
const LOG_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct SuppressionSim {
  pub(super) firing: BTreeMap<(String, String), FiringEntry>,
  pub(super) unavailable_gateways: BTreeSet<String>,
  pub(super) cfg: BTreeMap<String, Override>,
  pub(super) base_suppressions: Vec<SuppressionRule>,
  pub(super) candidate: Option<(SuppressionRule, String)>,
  pub(super) custom_rules: BTreeMap<String, custom::CustomRule>,
}

impl SuppressionSim {
  fn build(
    req: &AlertTestRequest,
    world: &World,
    allowed: Option<&BTreeSet<String>>,
    window_end: i64,
  ) -> Result<Self, ApiError> {
    let (
      mut firing,
      mut unavailable_gateways,
      cfg,
      mut base_suppressions,
      custom_rules,
    ) = with(|m| {
      (
        m.firing.clone(),
        m.unavailable_gateways.clone(),
        m.config.clone(),
        m.suppressions.clone(),
        m.custom_rules.clone(),
      )
    });
    if let Some(allowed) = allowed {
      base_suppressions.clear();
      unavailable_gateways.clear();
      firing.retain(|(rule, subj), _| {
        let cr = custom_rules.get(rule).map(|r| r.service.as_str());
        crate::scope_filter::alert_in_scope(
          allowed,
          world,
          cr,
          rule,
          Some(subj),
        )
      });
    }
    for raw in &req.assume_firing {
      let (rule, subject) = parse_rule_subject(raw, true)?;
      let subj = subject.expect("已要求非空对象");
      firing.insert(
        (rule.clone(), subj.clone()),
        FiringEntry {
          since: window_end,
          title: format!("模拟触发：{rule}（{subj}）"),
          body: String::new(),
          delivery: Delivery::Urgent,
          suppressed: false,
          meta: None,
        },
      );
    }
    let candidate =
      match (&req.test_suppress_source, &req.test_suppress_target) {
        (Some(src), Some(dst)) => {
          let (source_rule, source_subject) =
            parse_rule_subject(src, false)?;
          let (target_rule, target_subject) =
            parse_rule_subject(dst, false)?;
          let label = format!("候选抑制：{src} -> {dst}");
          Some((
            SuppressionRule {
              id: 0,
              source_rule,
              source_subject,
              target_rule,
              target_subject,
              created_at: window_end,
            },
            label,
          ))
        }
        (None, None) => None,
        _ => {
          return Err(ApiError::invalid(
            "--suppress 和 --ignore 须同时提供",
          ));
        }
      };
    Ok(Self {
      firing,
      unavailable_gateways,
      cfg,
      base_suppressions,
      candidate,
      custom_rules,
    })
  }

  pub(super) fn check(
    &self,
    rule_id: &str,
    subject: Option<&str>,
    world: &World,
  ) -> (Option<String>, Option<String>) {
    let base = suppress::match_reason(
      rule_id,
      subject,
      Some(world),
      &self.firing,
      &self.unavailable_gateways,
      &self.cfg,
      &self.base_suppressions,
      &self.custom_rules,
    );
    if let Some(reason) = base {
      let kind = if reason.starts_with("网关 ") {
        "内置抑制：gateway_unavailable"
      } else if self
        .base_suppressions
        .iter()
        .any(|r| r.target_rule == rule_id)
      {
        "现有抑制规则"
      } else {
        "内置抑制：server_offline"
      };
      return (Some(reason), Some(kind.into()));
    }
    if let Some((cand, label)) = &self.candidate {
      let mut all = self.base_suppressions.clone();
      all.push(cand.clone());
      if let Some(reason) = suppress::match_reason(
        rule_id,
        subject,
        Some(world),
        &self.firing,
        &self.unavailable_gateways,
        &self.cfg,
        &all,
        &self.custom_rules,
      ) {
        return (Some(reason), Some(label.clone()));
      }
    }
    (None, None)
  }

  pub(super) fn summary(
    &self,
    rule_id: &str,
    subject: Option<&str>,
    world: &World,
    requested: bool,
  ) -> Option<SuppressionCheckView> {
    if !requested && subject.is_none() {
      return None;
    }
    let (suppressed_by, matched_suppression) =
      self.check(rule_id, subject, world);
    Some(SuppressionCheckView {
      suppressed: suppressed_by.is_some(),
      suppressed_by,
      matched_suppression,
    })
  }
}

fn parse_rule_subject(
  raw: &str,
  require_subject: bool,
) -> Result<(String, Option<String>), ApiError> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err(ApiError::invalid("规则参数不能为空"));
  }
  match trimmed.split_once(':') {
    Some((r, s)) => {
      let (r, s) = (r.trim(), s.trim());
      if r.is_empty() || s.is_empty() {
        return Err(ApiError::invalid(format!(
          "规则对象格式不对：{raw}"
        )));
      }
      Ok((r.to_string(), Some(s.to_string())))
    }
    None if require_subject => Err(
      ApiError::invalid(format!("缺少对象：{raw}"))
        .with_hint("格式为 <rule>:<subject>，例如 server_offline:s1"),
    ),
    None => Ok((trimmed.to_string(), None)),
  }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn unreplayable_result(
  mode: &str,
  rule: String,
  subject: Option<String>,
  condition: String,
  reason: &str,
  window_start: i64,
  window_end: i64,
  suppression_check: Option<SuppressionCheckView>,
) -> AlertTestResult {
  AlertTestResult {
    mode: mode.into(),
    rule,
    subject,
    condition,
    replayable: false,
    reason: Some(reason.into()),
    window_start,
    window_end,
    sampled_points: 0,
    fire_count: 0,
    suppressed_count: 0,
    events: Vec::new(),
    suppression_check,
    warnings: Vec::new(),
  }
}

fn clip_sample(msg: &str, max_chars: usize) -> String {
  let trimmed = msg.trim();
  if trimmed.chars().count() <= max_chars {
    return trimmed.to_string();
  }
  let mut out: String = trimmed.chars().take(max_chars).collect();
  out.push('…');
  out
}

/// `POST /api/alerts/test`：只读回放历史指标或容器日志，并模拟抑制关系。
pub async fn test_api(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<AlertTestRequest>,
) -> ApiResult<AlertTestResult> {
  auth.require(Perm::Read)?;
  ensure_loaded(&s).await;
  let snap = snapshot::load(&s.db).await?;
  let offset = s.db.call(|c| crate::config_api::offset(c)).await?;
  let result =
    run_test(&s, &auth, &snap, offset, now_ms(), req).await?;
  Ok(Json(result))
}

pub(super) async fn run_test(
  s: &AppState,
  auth: &Auth,
  snap: &snapshot::Snapshot,
  offset: chrono::FixedOffset,
  real_now: i64,
  req: AlertTestRequest,
) -> Result<AlertTestResult, ApiError> {
  let window_end = match req
    .until
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
  {
    Some(raw) => crate::audit::parse_time_bound_at(
      raw,
      true,
      offset,
      real_now,
      "试跑截止时间格式不对",
    )?,
    None => real_now,
  };
  if window_end > real_now {
    return Err(ApiError::invalid("试跑截止时间不能晚于当前时间"));
  }
  let window_start = match req
    .since
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
  {
    Some(raw) => crate::audit::parse_time_bound_at(
      raw,
      false,
      offset,
      real_now,
      "试跑起始时间格式不对",
    )?,
    None => window_end - DEFAULT_WINDOW_MS,
  };
  if window_start >= window_end {
    return Err(ApiError::invalid("试跑起始时间须早于截止时间"));
  }
  if window_end - window_start > MAX_WINDOW_MS {
    return Err(
      ApiError::invalid("试跑窗口最长支持 7 天")
        .with_hint("缩短 --since / --until 到 7 天以内"),
    );
  }
  let subject_opt = req
    .subject
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(str::to_string);
  let rule_opt = req
    .rule
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(str::to_string);
  let requested_suppress = !req.assume_firing.is_empty()
    || req.test_suppress_source.is_some()
    || req.test_suppress_target.is_some();
  let sim = SuppressionSim::build(
    &req,
    &snap.world,
    auth.services.as_ref(),
    window_end,
  )?;

  if rule_opt.as_deref() == Some("log_keyword")
    || req.pattern.is_some()
  {
    return run_log_test(
      s,
      auth,
      snap,
      &req,
      &sim,
      subject_opt,
      window_start,
      window_end,
      requested_suppress,
    )
    .await;
  }

  metrics::run_metric_test(
    s,
    auth,
    &snap.world,
    &req,
    &sim,
    rule_opt,
    subject_opt,
    real_now,
    window_start,
    window_end,
    requested_suppress,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn run_log_test(
  s: &AppState,
  auth: &Auth,
  snap: &snapshot::Snapshot,
  req: &AlertTestRequest,
  sim: &SuppressionSim,
  subject_opt: Option<String>,
  window_start: i64,
  window_end: i64,
  requested_suppress: bool,
) -> Result<AlertTestResult, ApiError> {
  let service = subject_opt.ok_or_else(|| {
    ApiError::invalid("日志试跑需要指定 --subject <服务名>")
      .with_hint(
        "例如：wharf ops alert test --rule log_keyword --subject web",
      )
  })?;
  if auth.services.is_some() {
    crate::token_scope::require_service(auth, &service)?;
  }
  let row = snap.world.services.get(&service).ok_or_else(|| {
    ApiError::not_found(format!("没有服务 {service}"))
  })?;
  let specs: Vec<LogAlertSpec> = if let Some(ref pat) = req.pattern {
    vec![LogAlertSpec {
      pattern: pat.clone(),
      regex: req.regex,
      window_mins: req.window_mins.unwrap_or(5),
      min_count: req.min_count.unwrap_or(1),
      container: req.container.clone(),
    }]
  } else {
    row.spec.log_alerts.clone()
  };
  let suppression_check = sim.summary(
    "log_keyword",
    Some(&service),
    &snap.world,
    requested_suppress,
  );
  if specs.is_empty() {
    return Ok(unreplayable_result(
      "log",
      "log_keyword".into(),
      Some(service),
      "未配置日志关键字规则".into(),
      "该服务尚未配置日志关键字规则，可传 --pattern 临时试跑",
      window_start,
      window_end,
      suppression_check,
    ));
  }
  let mut compiled = Vec::with_capacity(specs.len());
  for spec in &specs {
    compiled.push(spec.compile()?);
  }
  let server = snapshot::service_runtime_server(snap, &service)
    .ok_or_else(|| {
      ApiError::not_found(format!("没有服务 {service}"))
    })?;
  let since_rfc = crate::db::to_time(window_start).to_rfc3339();
  let until_rfc = req
    .until
    .is_some()
    .then(|| crate::db::to_time(window_end).to_rfc3339());
  let mut sampled_points = 0usize;
  let mut fire_count = 0usize;
  let mut suppressed_count = 0usize;
  let mut events = Vec::new();
  let mut warnings = Vec::new();
  let mut raw_cache: BTreeMap<Option<String>, String> =
    BTreeMap::new();
  for (spec, re) in specs.iter().zip(compiled.iter()) {
    let logs = if let Some(cached) = raw_cache.get(&spec.container) {
      cached
    } else {
      let exec_conn = spec
        .container
        .as_ref()
        .map(|_| s.hub.exec_v2_conn_id(server, "按子容器试跑日志"))
        .transpose()?;
      let files_conn = until_rfc
        .as_ref()
        .map(|_| {
          s.hub.files_v2_conn_id(server, "按 --until 试跑日志")
        })
        .transpose()?;
      if let (Some(a), Some(b)) = (exec_conn, files_conn)
        && a != b
      {
        return Err(crate::hub::offline(server));
      }
      let cancel = CancellationToken::new();
      let raw: String = s
        .hub
        .call_optional_bound(
          server,
          exec_conn.or(files_conn),
          AgentOp::Logs {
            project: service.clone(),
            container: spec.container.clone(),
            tail: LOG_TAIL,
            follow: false,
            since: Some(since_rfc.clone()),
            until: until_rfc.clone(),
          },
          LOG_TIMEOUT,
          None,
          &cancel,
        )
        .await?;
      let redacted = crate::log_redact::redact_text(&raw);
      raw_cache.entry(spec.container.clone()).or_insert(redacted)
    };
    let (scanned, fires, supp, evs, clipped) = replay_log_lines(
      logs,
      spec,
      re.as_ref(),
      &service,
      window_start,
      window_end,
      &snap.world,
      sim,
    );
    sampled_points += scanned;
    fire_count += fires;
    suppressed_count += supp;
    for ev in evs {
      if events.len() < MAX_EVENTS {
        events.push(ev);
      }
    }
    if clipped {
      warnings.push(format!("事件超过 {MAX_EVENTS} 条上限，已截断"));
    }
  }
  let condition = specs
    .iter()
    .map(|sp| {
      let mode = if sp.regex { "正则" } else { "关键字" };
      format!(
        "{mode} `{}` 在 {} 分钟内命中 >= {} 次",
        sp.pattern, sp.window_mins, sp.min_count
      )
    })
    .collect::<Vec<_>>()
    .join("；");
  Ok(AlertTestResult {
    mode: "log".into(),
    rule: "log_keyword".into(),
    subject: Some(service),
    condition,
    replayable: true,
    reason: None,
    window_start,
    window_end,
    sampled_points,
    fire_count,
    suppressed_count,
    events,
    suppression_check,
    warnings,
  })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replay_log_lines(
  logs: &str,
  spec: &LogAlertSpec,
  regex: Option<&regex::Regex>,
  service: &str,
  window_start: i64,
  window_end: i64,
  world: &World,
  sim: &SuppressionSim,
) -> (usize, usize, usize, Vec<AlertTestEvent>, bool) {
  let window_ms = i64::from(spec.window_mins) * 60_000;
  let min_count = spec.min_count as usize;
  let mut hits: VecDeque<i64> = VecDeque::new();
  let mut firing = false;
  let mut scanned = 0usize;
  let mut fire_count = 0usize;
  let mut suppressed_count = 0usize;
  let mut events = Vec::new();
  let mut clipped = false;
  for line in logs.lines() {
    if line.is_empty() {
      continue;
    }
    let (_, ts_str, msg) = crate::log_search::split(line);
    let ts_ms = ts_str
      .and_then(crate::log_search::parse_rfc3339_utc)
      .map(|t| t.timestamp_millis());
    if let Some(t) = ts_ms
      && !(window_start..=window_end).contains(&t)
    {
      continue;
    }
    scanned += 1;
    let at = ts_ms.unwrap_or(window_end);
    while hits.front().is_some_and(|&t| at - t > window_ms) {
      hits.pop_front();
    }
    if firing && hits.is_empty() {
      firing = false;
      if events.len() < MAX_EVENTS {
        events.push(AlertTestEvent {
          at,
          kind: "recover".into(),
          subject: service.to_string(),
          value: Some(0.0),
          suppressed_by: None,
          sample: None,
        });
      } else {
        clipped = true;
      }
    }
    let matched = match regex {
      Some(re) => re.is_match(msg),
      None => msg.contains(&spec.pattern),
    };
    if !matched {
      continue;
    }
    hits.push_back(at);
    if !firing && hits.len() >= min_count {
      firing = true;
      fire_count += 1;
      let (suppressed_by, _) =
        sim.check("log_keyword", Some(service), world);
      if suppressed_by.is_some() {
        suppressed_count += 1;
      }
      if events.len() < MAX_EVENTS {
        events.push(AlertTestEvent {
          at,
          kind: "fire".into(),
          subject: service.to_string(),
          value: Some(hits.len() as f64),
          suppressed_by,
          sample: Some(clip_sample(msg, 200)),
        });
      } else {
        clipped = true;
      }
    }
  }
  (scanned, fire_count, suppressed_count, events, clipped)
}
