use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  view::{
    AlertAckView, AlertHistoryView, AlertOptions, AlertPatch,
    AlertRuleView, AlertsView, BuiltinSuppressionView, FiringView,
    NoticeView, Perm,
  },
};

use super::{
  CONFIG_KEY, Mode, NOTICES, Override, RULES, SuppressionRule, ack,
  config, custom, default_level, ensure_loaded, service_overrides,
  store, suppress, with,
};
use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms},
  state::AppState,
};

pub(super) async fn view(
  state: &AppState,
) -> Result<AlertsView, ApiError> {
  build_view(state, None).await
}

pub(super) async fn view_for(
  state: &AppState,
  auth: &Auth,
) -> Result<AlertsView, ApiError> {
  if auth.services.is_none() {
    return view(state).await;
  }
  build_view(state, auth.services.as_ref()).await
}

async fn build_view(
  state: &AppState,
  allowed: Option<&std::collections::BTreeSet<String>>,
) -> Result<AlertsView, ApiError> {
  ensure_loaded(state).await;
  let include_logs = state
    .db
    .call(|c| db::setting(c, "alerts.include_logs"))
    .await?
    .is_some();
  let cfg = config(state).await;
  let now = now_ms();
  let muted = |o: &Override| o.muted_until.filter(|t| *t > now);
  let rules = RULES
    .iter()
    .map(|r| {
      let o = cfg.get(r.id).cloned().unwrap_or_default();
      let threshold = o.threshold.unwrap_or(r.threshold);
      let for_n = o.for_n.unwrap_or(r.for_n);
      let level = o.level.unwrap_or(r.default_level);
      let times = match r.mode {
        Mode::Consecutive | Mode::ServiceLog | Mode::Heartbeat => {
          format!("连续 {for_n} 次")
        }
        Mode::Window(w) => format!("最近 {w} 次里有 {for_n} 次"),
      };
      AlertRuleView {
        defaults: Some(wharf_api_types::view::AlertRuleDefaults {
          enabled: true,
          threshold: r.threshold,
          for_n: r.for_n,
          level: r.default_level,
        }),
        id: r.id.into(),
        name: r.name.into(),
        metric: r.metric.into(),
        condition: format!(
          "{} {} {threshold} {times}（{}）",
          r.metric,
          r.op.text(),
          r.every
        ),
        op: r.op.text().into(),
        threshold,
        for_n,
        threshold_editable: r.threshold_editable,
        enabled: o.enabled(),
        level,
        muted_until: muted(&o),
        targets: o.targets.clone(),
        customized: o.threshold.is_some()
          || o.for_n.is_some()
          || o.level.is_some()
          || o.enabled == Some(false)
          || !o.targets.is_empty(),
      }
    })
    .collect();
  let notices = NOTICES
    .iter()
    .map(|(id, name, def_level)| {
      let o = cfg.get(*id).cloned().unwrap_or_default();
      NoticeView {
        default_level: Some(*def_level),
        id: (*id).into(),
        name: (*name).into(),
        enabled: o.enabled(),
        level: o.level.unwrap_or(*def_level),
        muted_until: muted(&o),
        targets: o.targets.clone(),
        customized: o.level.is_some()
          || o.enabled == Some(false)
          || !o.targets.is_empty(),
      }
    })
    .collect();
  let builtin_suppressions = suppress::BUILTINS
    .iter()
    .map(|(id, name)| {
      let o = cfg.get(*id).cloned().unwrap_or_default();
      BuiltinSuppressionView {
        id: (*id).into(),
        name: (*name).into(),
        enabled: o.enabled(),
      }
    })
    .collect();
  let history = store::history(state).await;
  let world = suppress::load_world(state).await;
  let mut alerts = with(|m| {
    let firing = m
      .firing
      .iter()
      .map(|((rule, subject), f)| FiringView {
        level: super::firing_level(m, rule, subject, f),
        group: world
          .as_ref()
          .and_then(|w| super::domain_group(w, rule, subject)),
        rule: rule.clone(),
        subject: subject.clone(),
        title: f.title.clone(),
        body: f.body.clone(),
        since: f.since,
        ack: m
          .acks
          .get(&(rule.clone(), subject.clone()))
          .filter(|a| !ack::is_expired(a, now))
          .map(|a| AlertAckView {
            by: a.by.clone(),
            at: a.at,
            note: a.note.clone(),
          }),
        meta: f.meta.clone(),
      })
      .collect();
    let suppressions = m
      .suppressions
      .iter()
      .map(SuppressionRule::to_view)
      .collect();
    let service_overrides =
      service_overrides::views(&m.service_overrides, now);
    let custom_rules =
      m.custom_rules.values().map(|r| r.to_view(now)).collect();
    AlertsView {
      include_logs,
      rules,
      notices,
      firing,
      history,
      builtin_suppressions,
      suppressions,
      service_overrides,
      custom_rules,
    }
  });
  if let Some(allowed) = allowed {
    let world = world
      .ok_or_else(|| ApiError::internal("加载告警作用域失败"))?;
    let tasks = scoped_tasks(state, allowed).await?;
    crate::scope_filter::filter_alerts(
      allowed,
      &world,
      &mut alerts,
      &tasks,
    );
  }
  Ok(alerts)
}

async fn scoped_tasks(
  state: &AppState,
  allowed: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ApiError> {
  Ok(
    crate::tasks::load(state)
      .await?
      .into_iter()
      .filter_map(|(name, spec, _)| {
        if let wharf_api_types::view::TaskKind::Exec {
          service, ..
        } = spec.how
          && allowed.contains(&service)
        {
          Some(name)
        } else {
          None
        }
      })
      .collect(),
  )
}

#[derive(Default, Deserialize)]
pub struct AlertHistoryQuery {
  pub subject: Option<String>,
  #[serde(alias = "source")]
  pub rule: Option<String>,
  pub q: Option<String>,
  pub skipped: Option<bool>,
  pub ok: Option<bool>,
  pub since: Option<String>,
  pub until: Option<String>,
  pub limit: Option<usize>,
}

/// `GET /api/alerts/history`：按对象/规则/时间窗口筛选告警历史。
pub async fn history_api(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<AlertHistoryQuery>,
) -> ApiResult<Vec<AlertHistoryView>> {
  auth.require(Perm::Read)?;
  ensure_loaded(&s).await;
  let limit = q.limit.unwrap_or(50).clamp(1, 200);
  let now = now_ms();
  let offset = if q.since.is_some() || q.until.is_some() {
    Some(s.db.call(|c| crate::config_api::offset(c)).await?)
  } else {
    None
  };
  let since = q
    .since
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(|raw| {
      crate::audit::parse_time_bound_at(
        raw,
        false,
        offset.expect("offset 已加载"),
        now,
        "告警历史时间格式不对",
      )
    })
    .transpose()?;
  let until = q
    .until
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(|raw| {
      crate::audit::parse_time_bound_at(
        raw,
        true,
        offset.expect("offset 已加载"),
        now,
        "告警历史时间格式不对",
      )
    })
    .transpose()?;
  if let (Some(a), Some(b)) = (since, until)
    && a > b
  {
    return Err(ApiError::invalid("起始时间不能晚于截止时间").into());
  }
  let filter = store::HistoryFilter {
    subject: q
      .subject
      .map(|v| v.trim().to_string())
      .filter(|v| !v.is_empty()),
    rule: q
      .rule
      .map(|v| v.trim().to_string())
      .filter(|v| !v.is_empty()),
    q: q.q.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
    skipped: q.skipped,
    ok: q.ok,
    since,
    until,
    limit: if auth.services.is_some() { 2000 } else { limit },
  };
  let mut rows = store::query_history(&s, filter).await?;
  if let Some(allowed) = &auth.services {
    let snap = crate::snapshot::load(&s.db).await?;
    let tasks = scoped_tasks(&s, allowed).await?;
    let custom_map: BTreeMap<String, String> = with(|m| {
      m.custom_rules
        .values()
        .map(|r| (r.name.clone(), r.service.clone()))
        .collect()
    });
    rows.retain(|entry| {
      crate::scope_filter::history_entry_in_scope(
        allowed,
        &snap.world,
        &custom_map,
        &tasks,
        entry,
      )
    });
    rows.truncate(limit);
  }
  Ok(Json(rows))
}

/// `GET /api/alerts`
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<AlertsView> {
  auth.require(Perm::Read)?;
  Ok(Json(view_for(&s, &auth).await?))
}

/// `PUT /api/alerts/{id}`：规则、事件通知或内置抑制的开关、阈值、连续次数、级别、静默。
pub async fn patch(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  Json(p): Json<AlertPatch>,
) -> ApiResult<AlertsView> {
  let rule = RULES.iter().find(|r| r.id == id);
  let notice = NOTICES.iter().find(|(n, _, _)| *n == id);
  let builtin_sup = suppress::is_builtin(&id);
  if rule.is_none() && notice.is_none() && !builtin_sup {
    ensure_loaded(&s).await;
    if with(|m| m.custom_rules.contains_key(&id)) {
      auth.require(Perm::Apply)?;
      custom::patch_custom(&s, &auth, &id, p, now_ms()).await?;
      return Ok(Json(view_for(&s, &auth).await?));
    }
  }
  if let Some(allowed) = &auth.services {
    return Err(
      crate::token_scope::forbidden(
        &auth.name,
        allowed,
        "；修改全局告警规则需要不限服务的 admin 令牌",
      )
      .into(),
    );
  }
  auth.require(Perm::Admin)?;
  if rule.is_none() && notice.is_none() && !builtin_sup {
    let ids: Vec<&str> = RULES
      .iter()
      .map(|r| r.id)
      .chain(NOTICES.iter().map(|n| n.0))
      .chain(suppress::BUILTINS.iter().map(|b| b.0))
      .collect();
    return Err(
      ApiError::not_found(format!("没有告警 {id}"))
        .with_hint(format!("可选：{}", ids.join("、")))
        .into(),
    );
  }
  if builtin_sup
    && (p.threshold.is_some()
      || p.for_n.is_some()
      || p.level.is_some()
      || p.mute_minutes.is_some()
      || p.targets.is_some())
  {
    return Err(
      ApiError::invalid("内置抑制规则只能开关或恢复默认").into(),
    );
  }
  if rule.is_none()
    && !builtin_sup
    && (p.threshold.is_some() || p.for_n.is_some())
  {
    return Err(
      ApiError::invalid(
        "事件通知没有阈值和连续次数，只能改开关、级别和静默",
      )
      .into(),
    );
  }
  if let Some(r) = rule {
    if p.threshold.is_some() && !r.threshold_editable {
      return Err(
        ApiError::invalid(format!(
          "{} 的阈值固定，改连续次数",
          r.name
        ))
        .into(),
      );
    }
    if id == "backup_spike"
      && p.threshold.is_some_and(|value| value <= 0.0)
    {
      return Err(ApiError::invalid("备份暴涨倍数必须大于 0").into());
    }
    if p.threshold.is_some_and(|t| !t.is_finite()) {
      return Err(ApiError::invalid("阈值要是数字").into());
    }
    super::validate_for_n(r, p.for_n)?;
  }
  let validated_targets = if let Some(raw_targets) = &p.targets {
    let mut dedup = Vec::new();
    for raw in raw_targets {
      let tid = raw.trim();
      if tid.is_empty() {
        continue;
      }
      if !dedup.iter().any(|t| t == tid) {
        dedup.push(tid.to_string());
      }
    }
    let check_ids = dedup.clone();
    s.db
      .call(move |c| {
        for tid in check_ids {
          if !crate::notify_targets::target_exists(c, &tid)? {
            return Err(
              ApiError::not_found(format!("通知对象 {tid} 不存在"))
                .with_hint(
                  "用 wharf ops notify target list 查看可用的通知对象",
                ),
            );
          }
        }
        Ok(())
      })
      .await?;
    Some(dedup)
  } else {
    None
  };
  let mut cfg = config(&s).await;
  let o = cfg.entry(id.clone()).or_default();
  if p.reset {
    *o = Override::default();
  }
  if let Some(v) = p.enabled {
    o.enabled = (!v).then_some(false);
  }
  if let Some(t) = p.threshold {
    o.threshold = rule.filter(|r| r.threshold != t).map(|_| t);
  }
  if let Some(n) = p.for_n {
    o.for_n = rule.filter(|r| r.for_n != n).map(|_| n);
  }
  if let Some(lvl) = p.level {
    o.level = (id == "route_401_403_surge"
      || lvl != default_level(&id))
    .then_some(lvl);
  }
  if let Some(m) = p.mute_minutes {
    o.muted_until = (m > 0).then(|| now_ms() + i64::from(m) * 60_000);
  }
  if let Some(targets) = validated_targets {
    o.targets = targets;
  }
  cfg.retain(|_, o| {
    o.enabled.is_some()
      || o.threshold.is_some()
      || o.for_n.is_some()
      || o.level.is_some()
      || o.muted_until.is_some()
      || !o.targets.is_empty()
  });
  let json = serde_json::to_string(&cfg)
    .map_err(|e| ApiError::internal(e.to_string()))?;
  s.db
    .call(move |c| db::set_setting(c, CONFIG_KEY, Some(&json)))
    .await?;
  with(|m| m.config = cfg);
  if rule.is_some() && p.enabled == Some(false) {
    let disabled = id.clone();
    let enabled_services = with(|m| {
      m.service_overrides
        .iter()
        .filter(|((rule, _), o)| {
          *rule == disabled && o.enabled == Some(true)
        })
        .map(|((_, svc), _)| svc.clone())
        .collect::<std::collections::BTreeSet<_>>()
    });
    super::lifecycle::clear_matching(&s, move |rule, subject| {
      rule == disabled
        && service_overrides::service_of_subject(rule, subject)
          .is_none_or(|svc| !enabled_services.contains(svc))
    })
    .await;
  }
  if builtin_sup && p.enabled == Some(false) {
    suppress::flush_unsuppressed_now(&s, now_ms()).await;
  }
  Ok(Json(view(&s).await?))
}

/// `PUT /api/alerts/options`：触发的告警是否附带服务日志。
pub async fn set_options(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(o): Json<AlertOptions>,
) -> ApiResult<AlertsView> {
  auth.require(Perm::Admin)?;
  s.db
    .call(move |c| {
      db::set_setting(
        c,
        "alerts.include_logs",
        o.include_logs.then_some("1"),
      )
    })
    .await?;
  Ok(Json(view(&s).await?))
}
