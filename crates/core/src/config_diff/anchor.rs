//! 历史锚点（时间点 / 执行编号）解析与执行记录范围校验。

use std::collections::BTreeSet;

use chrono::TimeZone;
use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  diff::DiffAnchor,
  plan::{Plan, Run},
};

use crate::{
  auth::Auth,
  db::{sql_err, to_time},
  token_scope::{self, RouteEffects},
  undo::{self, UndoRecord},
};

const DEFAULT_WINDOW_MS: i64 = 24 * 3_600_000;

#[derive(Clone)]
pub(super) struct ResolvedAnchor {
  pub(super) input: String,
  pub(super) at_ms: i64,
  pub(super) run_id: Option<String>,
  pub(super) seq: Option<i64>,
  pub(super) is_now: bool,
}

impl ResolvedAnchor {
  pub(super) fn to_view(&self) -> DiffAnchor {
    DiffAnchor {
      input: self.input.clone(),
      at: to_time(self.at_ms),
      run_id: self.run_id.clone(),
      seq: self.seq,
    }
  }
}

#[derive(Deserialize)]
pub(super) struct StoredRunBody {
  #[serde(flatten)]
  pub(super) run: Run,
  #[serde(default)]
  pub(super) scope_services: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(super) struct StoredPlanLite {
  #[serde(flatten)]
  pub(super) plan: Plan,
  #[serde(default)]
  pub(super) route_effects: RouteEffects,
}

fn parse_time_point(
  raw: &str,
  is_until: bool,
  offset: chrono::FixedOffset,
  now: i64,
) -> Option<i64> {
  let trimmed = raw.trim();
  if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(
    trimmed,
    "%Y-%m-%d %H:%M:%S",
  ) && let Some(local) = offset.from_local_datetime(&dt).single()
  {
    return Some(local.timestamp_millis());
  }
  crate::audit::parse_time_bound_at(
    trimmed,
    is_until,
    offset,
    now,
    "时间格式不对",
  )
  .ok()
}

fn plan_in_scope(
  c: &Connection,
  plan_id: &str,
  allowed: &BTreeSet<String>,
) -> Result<bool, ApiError> {
  if plan_id.is_empty() {
    return Ok(false);
  }
  let body: Option<String> = c
    .query_row(
      "SELECT body FROM plans WHERE id = ?1",
      [plan_id],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  let Some(body) = body else {
    return Ok(false);
  };
  let Ok(stored) = serde_json::from_str::<StoredPlanLite>(&body)
  else {
    return Ok(false);
  };
  let has_service_action_targets = stored
    .plan
    .service_action
    .as_ref()
    .is_some_and(|action| !action.targets.is_empty());
  if stored.plan.items.is_empty() && !has_service_action_targets {
    return Ok(false);
  }
  Ok(
    token_scope::check_plan_scope(
      allowed,
      &stored.plan,
      &stored.route_effects,
    )
    .is_ok(),
  )
}

pub(super) fn run_visible_in_db(
  c: &Connection,
  allowed: &BTreeSet<String>,
  undo_scope: Option<&BTreeSet<String>>,
  plan_id: &str,
  stored_scope: Option<&[String]>,
) -> Result<bool, ApiError> {
  if let Some(names) = undo_scope {
    return Ok(!names.is_empty() && names.is_subset(allowed));
  }
  if plan_id.is_empty() {
    return Ok(stored_scope.is_some_and(|names| {
      !names.is_empty() && names.iter().all(|n| allowed.contains(n))
    }));
  }
  plan_in_scope(c, plan_id, allowed)
}

pub(super) fn resolve_anchor(
  c: &Connection,
  auth: &Auth,
  raw: Option<&str>,
  is_to: bool,
  offset: chrono::FixedOffset,
  now: i64,
) -> Result<ResolvedAnchor, ApiError> {
  let Some(raw) = raw else {
    return Ok(if is_to {
      ResolvedAnchor {
        input: "now".into(),
        at_ms: now,
        run_id: None,
        seq: None,
        is_now: true,
      }
    } else {
      ResolvedAnchor {
        input: "24h".into(),
        at_ms: now.saturating_sub(DEFAULT_WINDOW_MS),
        run_id: None,
        seq: None,
        is_now: false,
      }
    });
  };
  let trimmed = raw.trim();
  if trimmed == "now" {
    return Ok(ResolvedAnchor {
      input: "now".into(),
      at_ms: now,
      run_id: None,
      seq: None,
      is_now: true,
    });
  }
  if let Some(ms) = parse_time_point(trimmed, is_to, offset, now) {
    if ms > now {
      return Err(
        ApiError::invalid(format!(
          "时间点 {trimmed} 不能晚于当前时间"
        ))
        .with_hint("例如：2h、24h、2026-11-28 10:00、now 或执行编号"),
      );
    }
    return Ok(ResolvedAnchor {
      input: trimmed.to_string(),
      at_ms: ms,
      run_id: None,
      seq: None,
      is_now: false,
    });
  }
  // 非时间表达式时按执行编号查找；受限令牌对“不存在”与“无权限”返回同一错误避免泄露名称。
  let undo_row: Option<UndoRecord> = {
    let mut stmt = c
      .prepare(
        "SELECT record, seq, undo_of, undone_by FROM undo_records WHERE run_id = ?1",
      )
      .map_err(sql_err)?;
    let mut rows = stmt.query([trimmed]).map_err(sql_err)?;
    match rows.next().map_err(sql_err)? {
      Some(row) => Some(undo::read_row(row)?),
      None => None,
    }
  };
  if let Some(record) = undo_row {
    if let Some(allowed) = &auth.services {
      let visible =
        record.scope_services.as_ref().is_some_and(|names| {
          !names.is_empty() && names.is_subset(allowed)
        });
      if !visible {
        return Err(token_scope::forbidden(&auth.name, allowed, ""));
      }
    }
    return Ok(ResolvedAnchor {
      input: trimmed.to_string(),
      at_ms: record.at_ms,
      run_id: Some(record.run_id),
      seq: Some(record.seq),
      is_now: false,
    });
  }
  let run_row: Option<(String, String, i64)> = c
    .query_row(
      "SELECT plan_id, body, started_at FROM runs WHERE id = ?1",
      [trimmed],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(sql_err)?;
  if let Some((plan_id, body, started_at)) = run_row {
    if let Some(allowed) = &auth.services {
      let stored = serde_json::from_str::<StoredRunBody>(&body).ok();
      let visible = run_visible_in_db(
        c,
        allowed,
        None,
        &plan_id,
        stored.as_ref().and_then(|s| s.scope_services.as_deref()),
      )?;
      if !visible {
        return Err(token_scope::forbidden(&auth.name, allowed, ""));
      }
    }
    return Ok(ResolvedAnchor {
      input: trimmed.to_string(),
      at_ms: started_at,
      run_id: Some(trimmed.to_string()),
      seq: None,
      is_now: false,
    });
  }
  if let Some(allowed) = &auth.services {
    return Err(token_scope::forbidden(&auth.name, allowed, ""));
  }
  Err(
    ApiError::invalid(format!(
      "无法识别的时间点或执行编号：{trimmed}"
    ))
    .with_hint(
      "支持相对时间（如 2h、24h、7d）、日期时间（2026-11-28 10:00、RFC3339）、now 或执行编号",
    )
    .suggest("wharf run list"),
  )
}

pub(super) fn anchor_after(
  a: &ResolvedAnchor,
  b: &ResolvedAnchor,
) -> bool {
  if let (Some(sa), Some(sb)) = (a.seq, b.seq) {
    sa > sb
  } else {
    a.at_ms > b.at_ms
  }
}

pub(super) fn undo_is_after_anchor(
  u_seq: i64,
  u_at_ms: i64,
  anchor: &ResolvedAnchor,
) -> bool {
  if anchor.is_now {
    return false;
  }
  match anchor.seq {
    Some(seq) => u_seq > seq,
    None => u_at_ms > anchor.at_ms,
  }
}

/// 当 `undo_records` 扫描窗口因达到上限截断时，判断锚点是否早于已加载的最小边界。
pub(super) fn anchor_before_scan_floor(
  anchor: &ResolvedAnchor,
  floor_seq: Option<i64>,
  floor_at_ms: Option<i64>,
) -> bool {
  match (anchor.seq, floor_seq) {
    (Some(s), Some(fs)) => s < fs,
    (None, _) => floor_at_ms.is_none_or(|f_ms| anchor.at_ms <= f_ms),
    _ => true,
  }
}
