//! 决策记录（`/api/kb/decisions`）与 `Plan.notes` 自动带出摘要加载。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  knowledge::{
    CreateDecisionRequest, DecisionStatus, DecisionView,
    UpdateDecisionRequest,
  },
  view::Perm,
};

use super::{
  BODY_LIMIT, KbListQuery, TITLE_LIMIT, check_len, clean_plain,
  format_target, new_kb_id, parse_target, require_target_scope,
  target_visible, visible_routes_in_db,
};
use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{now_ms, sql_err, to_time},
  state::AppState,
};

const MAX_DECISIONS_PER_TARGET: usize = 5;
const DECISION_SUMMARY_CHARS: usize = 160;

fn status_str(status: DecisionStatus) -> &'static str {
  match status {
    DecisionStatus::Active => "active",
    DecisionStatus::Archived => "archived",
  }
}

fn parse_status(raw: &str) -> DecisionStatus {
  match raw {
    "archived" => DecisionStatus::Archived,
    _ => DecisionStatus::Active,
  }
}

fn row_to_decision(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, DecisionView)> {
  let kind: String = r.get(1)?;
  let name: String = r.get(2)?;
  let status_raw: String = r.get(6)?;
  let view = DecisionView {
    id: r.get(0)?,
    target: format_target(&kind, &name),
    title: crate::log_redact::redact_text(&r.get::<_, String>(3)?),
    reason: crate::log_redact::redact_text(&r.get::<_, String>(4)?),
    alternatives: crate::log_redact::redact_text(
      &r.get::<_, String>(5)?,
    ),
    status: parse_status(&status_raw),
    actor: r.get(7)?,
    created_at: to_time(r.get(8)?),
    updated_at: to_time(r.get(9)?),
    archived_at: r.get::<_, Option<i64>>(10)?.map(to_time),
  };
  Ok((kind, name, view))
}

/// 加载全部生效中的决策摘要，供 `Snapshot` 与 `Plan.notes` 自动带出使用。
pub(crate) fn active_by_target(
  c: &Connection,
) -> Result<BTreeMap<String, Vec<String>>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, target_kind, target_name, title, reason
       FROM kb_decisions
       WHERE status = 'active' AND target_kind != 'global' AND target_name != ''
       ORDER BY updated_at DESC",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, String>(4)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
  for row in rows {
    let (id, kind, name, title, reason) = row.map_err(sql_err)?;
    let key = format!("{kind}/{name}");
    let bucket = out.entry(key).or_default();
    if bucket.len() >= MAX_DECISIONS_PER_TARGET {
      continue;
    }
    let first_reason = reason
      .lines()
      .map(str::trim)
      .find(|line| !line.is_empty())
      .unwrap_or("");
    let body = if first_reason.is_empty() {
      format!("[决策 {id}] {title}")
    } else {
      let short: String =
        if first_reason.chars().count() > DECISION_SUMMARY_CHARS {
          format!(
            "{}…",
            first_reason
              .chars()
              .take(DECISION_SUMMARY_CHARS)
              .collect::<String>()
          )
        } else {
          first_reason.to_string()
        };
      format!("[决策 {id}] {title}：{short}")
    };
    bucket.push(body);
  }
  Ok(out)
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<KbListQuery>,
) -> ApiResult<Vec<DecisionView>> {
  auth.require(Perm::Read)?;
  let status_filter = match q.status.as_deref().unwrap_or("active") {
    "active" => Some("active"),
    "archived" => Some("archived"),
    "all" => None,
    other => {
      return Err(
        ApiError::invalid(format!(
          "无效的 status：{other}（支持 active、archived、all）"
        ))
        .into(),
      );
    }
  };
  let limit = q.limit.unwrap_or(50).clamp(1, 200) as usize;
  let target_filter = q
    .target
    .as_deref()
    .map(|raw| parse_target(Some(raw)))
    .transpose()?;
  let rows = s
    .db
    .call(move |c| {
      let visible_routes = match auth.services.as_ref() {
        Some(allowed) => visible_routes_in_db(c, allowed)?,
        None => BTreeSet::new(),
      };
      let mut stmt = c
        .prepare(
          "SELECT id, target_kind, target_name, title, reason, alternatives,
                  status, actor, created_at, updated_at, archived_at
           FROM kb_decisions
           WHERE (?1 IS NULL OR status = ?1)
           ORDER BY updated_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([status_filter], row_to_decision)
        .map_err(sql_err)?;
      let mut out = Vec::new();
      for row in iter {
        let (kind, name, view) = row.map_err(sql_err)?;
        if let Some((ref fk, ref fnm)) = target_filter
          && (kind != *fk || name != *fnm)
        {
          continue;
        }
        if !target_visible(
          auth.services.as_ref(),
          &visible_routes,
          &kind,
          &name,
        ) {
          continue;
        }
        out.push(view);
        if out.len() >= limit {
          break;
        }
      }
      Ok(out)
    })
    .await?;
  Ok(Json(rows))
}

pub async fn get(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<DecisionView> {
  auth.require(Perm::Read)?;
  let view = s
    .db
    .call(move |c| {
      let found = c
        .query_row(
          "SELECT id, target_kind, target_name, title, reason, alternatives,
                  status, actor, created_at, updated_at, archived_at
           FROM kb_decisions WHERE id = ?1",
          [&id],
          row_to_decision,
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("决策记录 {id} 不存在"))
        })?;
      require_target_scope(c, &auth, &found.0, &found.1)?;
      Ok(found.2)
    })
    .await?;
  Ok(Json(view))
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(req): Json<CreateDecisionRequest>,
) -> ApiResult<DecisionView> {
  auth.require(Perm::Apply)?;
  let (kind, name) = parse_target(req.target.as_deref())?;
  let title = clean_plain(&req.title);
  let reason = clean_plain(&req.reason);
  let alternatives = clean_plain(&req.alternatives);
  check_len("标题", &title, 1, TITLE_LIMIT)?;
  check_len("原因", &reason, 1, BODY_LIMIT)?;
  check_len("备选方案", &alternatives, 0, BODY_LIMIT)?;
  let id = new_kb_id("dec")?;
  let target_label =
    format_target(&kind, &name).unwrap_or_else(|| "global".into());
  let audit_id = id.clone();
  let view = s
    .db
    .call(move |c| {
      require_target_scope(c, &auth, &kind, &name)?;
      let now = now_ms();
      c.execute(
        "INSERT INTO kb_decisions
          (id, target_kind, target_name, title, reason, alternatives,
           status, actor, created_at, updated_at, archived_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8, ?8, NULL)",
        params![
          id, kind, name, title, reason, alternatives, auth.name, now
        ],
      )
      .map_err(sql_err)?;
      c.query_row(
        "SELECT id, target_kind, target_name, title, reason, alternatives,
                status, actor, created_at, updated_at, archived_at
         FROM kb_decisions WHERE id = ?1",
        [&id],
        row_to_decision,
      )
      .map_err(sql_err)
      .map(|(_, _, view)| view)
    })
    .await?;
  audit.set_detail(format!(
    "kb_decision create id={audit_id} target={target_label}"
  ));
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(id): Path<String>,
  Json(req): Json<UpdateDecisionRequest>,
) -> ApiResult<DecisionView> {
  auth.require(Perm::Apply)?;
  let audit_id = id.clone();
  let (view, target_label) = s
    .db
    .call(move |c| {
      let existing = c
        .query_row(
          "SELECT target_kind, target_name, title, reason, alternatives, status, archived_at
           FROM kb_decisions WHERE id = ?1",
          [&id],
          |r| {
            Ok((
              r.get::<_, String>(0)?,
              r.get::<_, String>(1)?,
              r.get::<_, String>(2)?,
              r.get::<_, String>(3)?,
              r.get::<_, String>(4)?,
              r.get::<_, String>(5)?,
              r.get::<_, Option<i64>>(6)?,
            ))
          },
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("决策记录 {id} 不存在"))
        })?;
      require_target_scope(c, &auth, &existing.0, &existing.1)?;
      let (kind, name) = match req.target.as_deref() {
        Some(raw) => {
          let parsed = parse_target(Some(raw))?;
          require_target_scope(c, &auth, &parsed.0, &parsed.1)?;
          parsed
        }
        None => (existing.0, existing.1),
      };
      let title = match req.title {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("标题", &v, 1, TITLE_LIMIT)?;
          v
        }
        None => existing.2,
      };
      let reason = match req.reason {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("原因", &v, 1, BODY_LIMIT)?;
          v
        }
        None => existing.3,
      };
      let alternatives = match req.alternatives {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("备选方案", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.4,
      };
      let now = now_ms();
      let (st, archived_at) = match req.status {
        Some(DecisionStatus::Archived) => {
          ("archived", Some(existing.6.unwrap_or(now)))
        }
        Some(DecisionStatus::Active) => ("active", None),
        None => (status_str(parse_status(&existing.5)), existing.6),
      };
      c.execute(
        "UPDATE kb_decisions
         SET target_kind = ?2, target_name = ?3, title = ?4, reason = ?5,
             alternatives = ?6, status = ?7, updated_at = ?8, archived_at = ?9
         WHERE id = ?1",
        params![
          id, kind, name, title, reason, alternatives, st, now,
          archived_at
        ],
      )
      .map_err(sql_err)?;
      let target_label =
        format_target(&kind, &name).unwrap_or_else(|| "global".into());
      let view = c
        .query_row(
          "SELECT id, target_kind, target_name, title, reason, alternatives,
                  status, actor, created_at, updated_at, archived_at
           FROM kb_decisions WHERE id = ?1",
          [&id],
          row_to_decision,
        )
        .map_err(sql_err)?
        .2;
      Ok((view, target_label))
    })
    .await?;
  audit.set_detail(format!(
    "kb_decision update id={audit_id} target={target_label}"
  ));
  Ok(Json(view))
}

pub async fn delete(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(id): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  let audit_id = id.clone();
  s.db
    .call(move |c| {
      let target: (String, String) = c
        .query_row(
          "SELECT target_kind, target_name FROM kb_decisions WHERE id = ?1",
          [&id],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("决策记录 {id} 不存在"))
        })?;
      require_target_scope(c, &auth, &target.0, &target.1)?;
      c.execute("DELETE FROM kb_decisions WHERE id = ?1", [&id])
        .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("kb_decision delete id={audit_id}"));
  Ok(Json(json!({"ok": true, "id": audit_id})))
}
