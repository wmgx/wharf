//! 告警规则历史指标回放（`points` 表只读读取与单位换算）。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rusqlite::{params_from_iter, types::Value as SqlValue};
use wharf_api_types::{
  ApiError,
  resources::percent,
  view::{AlertTestEvent, AlertTestRequest, AlertTestResult},
};

use super::{
  COMPACTION_AGE_MS, MAX_EVENTS, SuppressionSim, unreplayable_result,
};
use crate::{
  auth::Auth,
  db::sql_err,
  rules::{
    KEEP, NOTICES, Op, RULES, Rule, Verdict, custom, judge,
    judge_consecutive, resources, service_overrides, validate_for_n,
    with,
  },
  state::AppState,
  world::World,
};

const MAX_REPLAY_POINTS: usize = 100_000;

#[derive(Clone, Copy)]
enum ReplayMetric {
  Direct(&'static str),
  SvcMemMb,
  HostMemPct,
  AgentMemPct,
  SvcMemPct,
  Http5xx5m,
}

impl ReplayMetric {
  fn for_builtin(rule_id: &str) -> Option<Self> {
    match rule_id {
      "host_cpu_high" => Some(Self::Direct("host.cpu")),
      "host_mem_high" => Some(Self::HostMemPct),
      "host_swap_high" => Some(Self::Direct("host.swap_pct")),
      "host_swap_thrash" => Some(Self::Direct("host.swap_io")),
      "inode_high" => Some(Self::Direct("host.inode_pct")),
      "agent_mem_high" => Some(Self::AgentMemPct),
      "svc_mem_near_limit" => Some(Self::SvcMemPct),
      "http_5xx" => Some(Self::Http5xx5m),
      "link_loss" => Some(Self::Direct("link.loss")),
      _ => None,
    }
  }

  fn for_metric(raw: &str) -> Result<(Self, &'static str), ApiError> {
    match raw.trim() {
      "cpu" | "svc.cpu" => Ok((Self::Direct("svc.cpu"), "svc.cpu")),
      "mem" | "svc.mem" => Ok((Self::SvcMemMb, "svc.mem")),
      "mem_pct" | "svc.mem_pct" => {
        Ok((Self::SvcMemPct, "svc.mem_pct"))
      }
      "err" | "req.err" => Ok((Self::Direct("req.err"), "req.err")),
      "p95" | "req.p95" => Ok((Self::Direct("req.p95"), "req.p95")),
      "host.cpu" => Ok((Self::Direct("host.cpu"), "host.cpu")),
      "host.mem_pct" => Ok((Self::HostMemPct, "host.mem_pct")),
      "host.swap_pct" => {
        Ok((Self::Direct("host.swap_pct"), "host.swap_pct"))
      }
      "host.swap_io" => {
        Ok((Self::Direct("host.swap_io"), "host.swap_io"))
      }
      "host.inode_pct" => {
        Ok((Self::Direct("host.inode_pct"), "host.inode_pct"))
      }
      "agent.mem_pct" => Ok((Self::AgentMemPct, "agent.mem_pct")),
      "link.loss" => Ok((Self::Direct("link.loss"), "link.loss")),
      "req.err_pct_5m" => Ok((Self::Http5xx5m, "req.err_pct_5m")),
      _ => {
        let m = custom::normalize_metric(raw)?;
        Self::for_metric(m)
      }
    }
  }

  fn db_names(self) -> &'static [&'static str] {
    match self {
      Self::Direct(name) => match name {
        "host.cpu" => &["host.cpu"],
        "host.swap_pct" => &["host.swap_pct"],
        "host.swap_io" => &["host.swap_io"],
        "host.inode_pct" => &["host.inode_pct"],
        "link.loss" => &["link.loss"],
        "svc.cpu" => &["svc.cpu"],
        "req.err" => &["req.err"],
        "req.p95" => &["req.p95"],
        _ => &[],
      },
      Self::SvcMemMb | Self::SvcMemPct => &["svc.mem"],
      Self::HostMemPct => &["host.mem", "host.mem_total"],
      Self::AgentMemPct => &["agent.mem"],
      Self::Http5xx5m => &["req.err", "req.qps"],
    }
  }

  fn is_service_metric(self) -> bool {
    matches!(
      self,
      Self::Direct("svc.cpu" | "req.err" | "req.p95")
        | Self::SvcMemMb
        | Self::SvcMemPct
        | Self::Http5xx5m
    )
  }

  fn is_report_metric(self) -> bool {
    matches!(
      self,
      Self::Direct(
        "host.cpu"
          | "host.swap_pct"
          | "host.swap_io"
          | "host.inode_pct"
          | "svc.cpu"
      ) | Self::SvcMemMb
        | Self::HostMemPct
        | Self::AgentMemPct
        | Self::SvcMemPct
    )
  }
}

fn parse_replay_op(raw: &str) -> Result<Op, ApiError> {
  match raw.trim().to_ascii_lowercase().as_str() {
    ">" | "gt" => Ok(Op::Gt),
    "<" | "lt" => Ok(Op::Lt),
    ">=" | "ge" => Ok(Op::Ge),
    _ => Err(
      ApiError::invalid(format!("不支持的比较符 {raw}"))
        .with_hint("支持 >、<、>=（或 gt、lt、ge）"),
    ),
  }
}

fn validate_threshold(v: f64) -> Result<f64, ApiError> {
  if !v.is_finite() {
    return Err(ApiError::invalid("阈值须为有效数字"));
  }
  Ok(v)
}

fn validate_for_n_plain(n: u32) -> Result<u32, ApiError> {
  if n == 0 || n as usize > KEEP {
    return Err(
      ApiError::invalid(format!("连续次数须在 1 到 {KEEP} 之间"))
        .with_hint(format!("把 --for 改到 1..={KEEP}")),
    );
  }
  Ok(n)
}

fn format_condition(
  metric_name: &str,
  op: Op,
  threshold: f64,
  for_n: u32,
) -> String {
  let unit = custom::metric_unit(metric_name);
  if unit.is_empty() {
    format!("{metric_name} {} {threshold} 连续 {for_n} 次", op.text())
  } else {
    format!(
      "{metric_name} {} {threshold} {unit} 连续 {for_n} 次",
      op.text()
    )
  }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_metric_test(
  s: &AppState,
  auth: &Auth,
  world: &World,
  req: &AlertTestRequest,
  sim: &SuppressionSim,
  rule_opt: Option<String>,
  subject_opt: Option<String>,
  real_now: i64,
  window_start: i64,
  window_end: i64,
  requested_suppress: bool,
) -> Result<AlertTestResult, ApiError> {
  enum EvalSpec<'a> {
    Builtin {
      rule: &'a Rule,
      metric: ReplayMetric,
      threshold: f64,
      for_n: u32,
      condition: String,
    },
    Adhoc {
      rule_id: String,
      metric: ReplayMetric,
      op: Op,
      threshold: f64,
      for_n: u32,
      condition: String,
      fixed_subject: Option<String>,
    },
  }

  let eval_spec = if let Some(rule_id) = rule_opt {
    if let Some(builtin) = RULES.iter().find(|r| r.id == rule_id) {
      if let Some(allowed) = &auth.services
        && !service_overrides::is_service_rule(builtin.id)
        && !matches!(
          builtin.id,
          "domain_down"
            | "cert_expiring"
            | "sso_login_failed"
            | "route_5xx"
            | "route_429_surge"
            | "route_401_403_surge"
            | "route_slow_degradation"
        )
      {
        return Err(crate::token_scope::forbidden(
          &auth.name,
          allowed,
          "；不能试跑集群级规则",
        ));
      }
      let Some(metric) = ReplayMetric::for_builtin(builtin.id) else {
        let suppression_check = sim.summary(
          builtin.id,
          subject_opt.as_deref(),
          world,
          requested_suppress,
        );
        return Ok(unreplayable_result(
          "metric",
          builtin.id.into(),
          subject_opt,
          format!(
            "{} {} {} 连续 {} 次（{}）",
            builtin.metric,
            builtin.op.text(),
            builtin.threshold,
            builtin.for_n,
            builtin.every
          ),
          "该规则依赖实时探测或事件流，历史采样点未落库，不支持指标回放；可用 --assume-firing 验证抑制关系",
          window_start,
          window_end,
          suppression_check,
        ));
      };
      let (cfg_o, svc_o) = with(|m| {
        let svc_o = subject_opt
          .as_deref()
          .and_then(|sub| {
            service_overrides::service_of_subject(builtin.id, sub)
          })
          .and_then(|svc| {
            m.service_overrides
              .get(&(builtin.id.to_string(), svc.to_string()))
              .cloned()
          });
        (m.config.get(builtin.id).cloned(), svc_o)
      });
      let eff = service_overrides::effective_override(
        cfg_o.as_ref(),
        svc_o.as_ref(),
        real_now,
      );
      let threshold = match req.threshold {
        Some(t) => validate_threshold(t)?,
        None => eff.threshold.unwrap_or(builtin.threshold),
      };
      let for_n = match req.for_n {
        Some(n) => {
          validate_for_n(builtin, Some(n))?;
          n
        }
        None => eff.for_n.unwrap_or(builtin.for_n),
      };
      let condition = format!(
        "{} {} {threshold} 连续 {for_n} 次（{}）",
        builtin.metric,
        builtin.op.text(),
        builtin.every
      );
      EvalSpec::Builtin {
        rule: builtin,
        metric,
        threshold,
        for_n,
        condition,
      }
    } else if let Some(cr) = sim.custom_rules.get(&rule_id).cloned() {
      if let Some(allowed) = &auth.services
        && !allowed.contains(&cr.service)
      {
        return Err(crate::token_scope::forbidden(
          &auth.name, allowed, "",
        ));
      }
      let (metric, metric_name) =
        ReplayMetric::for_metric(&cr.metric)?;
      let op = match req.op.as_deref() {
        Some(raw) => parse_replay_op(raw)?,
        None => cr.op,
      };
      let threshold = match req.threshold {
        Some(t) => validate_threshold(t)?,
        None => cr.threshold,
      };
      let for_n = match req.for_n {
        Some(n) => validate_for_n_plain(n)?,
        None => cr.for_n,
      };
      EvalSpec::Adhoc {
        rule_id: cr.name,
        metric,
        op,
        threshold,
        for_n,
        condition: format_condition(
          metric_name,
          op,
          threshold,
          for_n,
        ),
        fixed_subject: Some(cr.service),
      }
    } else if NOTICES.iter().any(|(id, _, _)| *id == rule_id) {
      if let Some(allowed) = &auth.services {
        return Err(crate::token_scope::forbidden(
          &auth.name,
          allowed,
          "；不能试跑事件通知",
        ));
      }
      let suppression_check = sim.summary(
        &rule_id,
        subject_opt.as_deref(),
        world,
        requested_suppress,
      );
      return Ok(unreplayable_result(
        "metric",
        rule_id,
        subject_opt,
        "事件通知".into(),
        "事件通知没有历史指标序列，不支持回放；可用 --assume-firing 验证抑制关系",
        window_start,
        window_end,
        suppression_check,
      ));
    } else {
      return Err(
        ApiError::not_found(format!("没有告警规则 {rule_id}"))
          .with_hint("用 wharf ops alert list 查看规则 id"),
      );
    }
  } else {
    let raw_metric = req.metric.as_deref().ok_or_else(|| {
      ApiError::invalid("请指定 --rule、--metric 或 --pattern")
        .with_hint(
          "例如：wharf ops alert test --rule host_cpu_high --threshold 80",
        )
    })?;
    let (metric, metric_name) = ReplayMetric::for_metric(raw_metric)?;
    if let Some(allowed) = &auth.services
      && !metric.is_service_metric()
    {
      return Err(crate::token_scope::forbidden(
        &auth.name,
        allowed,
        "；受限凭证只能试跑服务指标",
      ));
    }
    let op = match req.op.as_deref() {
      Some(raw) => parse_replay_op(raw)?,
      None => Op::Gt,
    };
    let threshold =
      validate_threshold(req.threshold.ok_or_else(|| {
        ApiError::invalid("按 --metric 试跑时必须提供 --threshold")
      })?)?;
    let for_n = validate_for_n_plain(req.for_n.unwrap_or(1))?;
    EvalSpec::Adhoc {
      rule_id: format!("adhoc:{metric_name}"),
      metric,
      op,
      threshold,
      for_n,
      condition: format_condition(metric_name, op, threshold, for_n),
      fixed_subject: None,
    }
  };

  let (rule_id, metric, condition, target_subject) = match &eval_spec
  {
    EvalSpec::Builtin {
      rule,
      metric,
      condition,
      ..
    } => (
      rule.id.to_string(),
      *metric,
      condition.clone(),
      subject_opt.clone(),
    ),
    EvalSpec::Adhoc {
      rule_id,
      metric,
      condition,
      fixed_subject,
      ..
    } => (
      rule_id.clone(),
      *metric,
      condition.clone(),
      subject_opt.clone().or_else(|| fixed_subject.clone()),
    ),
  };

  if let Some(allowed) = &auth.services
    && let Some(ref subj) = target_subject
    && !allowed.contains(subj)
  {
    return Err(crate::token_scope::forbidden(
      &auth.name, allowed, "",
    ));
  }

  let mut warnings = Vec::new();
  if window_start < real_now - COMPACTION_AGE_MS {
    warnings.push(
      "窗口包含 24 小时前的数据（已按 10 分钟或 1 小时聚合），短时峰值与连续次数可能被平滑".into(),
    );
  }
  let query_start = if matches!(metric, ReplayMetric::Http5xx5m) {
    window_start - 4 * 60_000
  } else {
    window_start
  };
  let (raw_rows, truncated_rows) = load_points(
    s,
    metric.db_names(),
    target_subject.as_deref(),
    auth.services.as_ref(),
    query_start,
    window_end,
  )
  .await?;
  if truncated_rows {
    warnings.push(format!(
      "历史采样点超过 {MAX_REPLAY_POINTS} 条上限，已截断，请缩小 --since 或指定 --subject"
    ));
  }

  let series_map = build_eval_series(
    metric,
    raw_rows,
    world,
    window_start,
    &mut warnings,
  );
  let mut sampled_points = 0usize;
  let mut fire_count = 0usize;
  let mut suppressed_count = 0usize;
  let mut events = Vec::new();
  let mut clipped = false;
  let report_gap = metric.is_report_metric();

  for (subj, pts) in series_map {
    let mut buf: VecDeque<f64> = VecDeque::with_capacity(KEEP);
    let mut prev_at: Option<i64> = None;
    let mut is_firing = false;
    for (at, val) in pts {
      if report_gap
        && let Some(prev) = prev_at
        && !resources::prepare_sample(&mut buf, prev, at)
      {
        continue;
      }
      prev_at = Some(at);
      sampled_points += 1;
      if buf.len() == KEEP {
        buf.pop_front();
      }
      buf.push_back(val);
      let verdict = match &eval_spec {
        EvalSpec::Builtin {
          rule,
          threshold,
          for_n,
          ..
        } => judge(rule, *threshold, *for_n, &buf),
        EvalSpec::Adhoc {
          op,
          threshold,
          for_n,
          ..
        } => judge_consecutive(
          *op, *threshold, *for_n, None, report_gap, &buf,
        ),
      };
      match verdict {
        Verdict::Fire if !is_firing => {
          is_firing = true;
          fire_count += 1;
          let (suppressed_by, _) =
            sim.check(&rule_id, Some(&subj), world);
          if suppressed_by.is_some() {
            suppressed_count += 1;
          }
          if events.len() < MAX_EVENTS {
            events.push(AlertTestEvent {
              at,
              kind: "fire".into(),
              subject: subj.clone(),
              value: Some(val),
              suppressed_by,
              sample: None,
            });
          } else {
            clipped = true;
          }
        }
        Verdict::Recover if is_firing => {
          is_firing = false;
          if events.len() < MAX_EVENTS {
            events.push(AlertTestEvent {
              at,
              kind: "recover".into(),
              subject: subj.clone(),
              value: Some(val),
              suppressed_by: None,
              sample: None,
            });
          } else {
            clipped = true;
          }
        }
        _ => {}
      }
    }
  }
  if clipped {
    warnings.push(format!("事件超过 {MAX_EVENTS} 条上限，已截断"));
  }
  events.sort_by_key(|e| e.at);
  let suppression_check = sim.summary(
    &rule_id,
    target_subject.as_deref(),
    world,
    requested_suppress,
  );
  Ok(AlertTestResult {
    mode: "metric".into(),
    rule: rule_id,
    subject: target_subject,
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

type PointRow = (String, String, i64, f64);

async fn load_points(
  s: &AppState,
  names: &'static [&'static str],
  subject: Option<&str>,
  allowed: Option<&BTreeSet<String>>,
  start: i64,
  end: i64,
) -> Result<(Vec<PointRow>, bool), ApiError> {
  let subject = subject.map(str::to_string);
  let allowed = allowed.cloned();
  s.db
    .call(move |c| {
      let mut values: Vec<SqlValue> = Vec::new();
      let placeholders = vec!["?"; names.len()].join(", ");
      for name in names {
        values.push(SqlValue::Text((*name).to_string()));
      }
      let mut sql = format!(
        "SELECT subject, name, at, value FROM points
         WHERE name IN ({placeholders}) AND at >= ? AND at <= ?"
      );
      values.push(SqlValue::Integer(start));
      values.push(SqlValue::Integer(end));
      if let Some(subj) = subject {
        sql.push_str(" AND subject = ?");
        values.push(SqlValue::Text(subj));
      } else if let Some(ref set) = allowed {
        if set.is_empty() {
          return Ok((Vec::new(), false));
        }
        let ph = vec!["?"; set.len()].join(", ");
        sql.push_str(&format!(" AND subject IN ({ph})"));
        for svc in set {
          values.push(SqlValue::Text(svc.clone()));
        }
      }
      sql.push_str(" ORDER BY subject ASC, at ASC LIMIT ?");
      values.push(SqlValue::Integer((MAX_REPLAY_POINTS + 1) as i64));
      let mut stmt = c.prepare(&sql).map_err(sql_err)?;
      let mut rows: Vec<PointRow> = stmt
        .query_map(params_from_iter(values), |r| {
          Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .and_then(Iterator::collect)
        .map_err(sql_err)?;
      let truncated = rows.len() > MAX_REPLAY_POINTS;
      if truncated {
        rows.truncate(MAX_REPLAY_POINTS);
      }
      Ok((rows, truncated))
    })
    .await
}

type Http5xxSample = (Option<f64>, Option<f64>);
type Http5xxTimeline = BTreeMap<i64, Http5xxSample>;

fn build_eval_series(
  metric: ReplayMetric,
  rows: Vec<PointRow>,
  world: &World,
  window_start: i64,
  warnings: &mut Vec<String>,
) -> BTreeMap<String, Vec<(i64, f64)>> {
  let mut out: BTreeMap<String, Vec<(i64, f64)>> = BTreeMap::new();
  match metric {
    ReplayMetric::Direct(_) => {
      for (subj, _, at, val) in rows {
        out.entry(subj).or_default().push((at, val));
      }
    }
    ReplayMetric::SvcMemMb => {
      for (subj, _, at, val) in rows {
        out
          .entry(subj)
          .or_default()
          .push((at, val / f64::from(1 << 20)));
      }
    }
    ReplayMetric::HostMemPct => {
      let mut by_key: BTreeMap<
        (String, i64),
        (Option<f64>, Option<f64>),
      > = BTreeMap::new();
      for (subj, name, at, val) in rows {
        let entry = by_key.entry((subj, at)).or_default();
        if name == "host.mem" {
          entry.0 = Some(val);
        } else {
          entry.1 = Some(val);
        }
      }
      for ((subj, at), (used, total)) in by_key {
        if let (Some(u), Some(t)) = (used, total)
          && let Some(pct) =
            percent(u.max(0.0) as u64, t.max(0.0) as u64)
        {
          out.entry(subj).or_default().push((at, pct));
        }
      }
    }
    ReplayMetric::AgentMemPct => {
      for (subj, _, at, val) in rows {
        if let Some(limit) = world
          .servers
          .get(&subj)
          .map(|s| s.settings.agent_memory_bytes())
          && let Some(pct) = percent(val.max(0.0) as u64, limit)
        {
          out.entry(subj).or_default().push((at, pct));
        }
      }
    }
    ReplayMetric::SvcMemPct => {
      let mut warned: BTreeSet<String> = BTreeSet::new();
      for (subj, _, at, val) in rows {
        match world
          .services
          .get(&subj)
          .and_then(|r| resources::service_limit(&r.spec))
        {
          Some(limit) => {
            if let Some(pct) = percent(val.max(0.0) as u64, limit) {
              out.entry(subj).or_default().push((at, pct));
            }
          }
          None if warned.insert(subj.clone()) => {
            warnings.push(format!(
              "服务 {subj} 未配置内存上限，已跳过 svc.mem_pct 试跑"
            ));
          }
          None => {}
        }
      }
    }
    ReplayMetric::Http5xx5m => {
      let mut by_subj: BTreeMap<String, Http5xxTimeline> =
        BTreeMap::new();
      for (subj, name, at, val) in rows {
        let slot =
          by_subj.entry(subj).or_default().entry(at).or_default();
        if name == "req.err" {
          slot.0 = Some(val);
        } else {
          slot.1 = Some(val);
        }
      }
      for (subj, timeline) in by_subj {
        let mut win: VecDeque<(i64, f64, f64)> = VecDeque::new();
        for (at, (err_opt, qps_opt)) in timeline {
          if let Some(err) = err_opt {
            win.push_back((at, err, qps_opt.unwrap_or(0.0).max(0.0)));
          }
          while win
            .front()
            .is_some_and(|(t, _, _)| at - *t > 4 * 60_000)
          {
            win.pop_front();
          }
          if at < window_start || win.is_empty() {
            continue;
          }
          let total_w: f64 = win.iter().map(|(_, _, q)| *q).sum();
          let avg = if total_w > 0.0 {
            win.iter().map(|(_, e, q)| e * q).sum::<f64>() / total_w
          } else {
            win.iter().map(|(_, e, _)| *e).sum::<f64>()
              / win.len() as f64
          };
          out.entry(subj.clone()).or_default().push((at, avg));
        }
      }
    }
  }
  out
}
