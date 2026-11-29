//! 会话交接记录（`/api/kb/handoffs`）及 `GET /api/brief` 自动带出查询。

use std::{collections::BTreeSet, sync::Arc};

use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  knowledge::{
    CreateHandoffRequest, HandoffStatus, HandoffView,
    UpdateHandoffRequest,
  },
  view::Perm,
};

use super::{
  BODY_LIMIT, KbListQuery, check_len, clean_plain, format_target,
  new_kb_id, parse_target, require_target_scope, target_visible,
  visible_routes_in_db,
};
use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{now_ms, sql_err, to_time},
  state::AppState,
};

const SUMMARY_LIMIT: usize = 300;

fn status_str(status: HandoffStatus) -> &'static str {
  match status {
    HandoffStatus::Open => "open",
    HandoffStatus::Done => "done",
  }
}

fn parse_status(raw: &str) -> HandoffStatus {
  match raw {
    "done" => HandoffStatus::Done,
    _ => HandoffStatus::Open,
  }
}

fn row_to_handoff(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, HandoffView)> {
  let kind: String = r.get(1)?;
  let name: String = r.get(2)?;
  let status_raw: String = r.get(7)?;
  let view = HandoffView {
    id: r.get(0)?,
    target: format_target(&kind, &name),
    summary: crate::log_redact::redact_text(&r.get::<_, String>(3)?),
    done: crate::log_redact::redact_text(&r.get::<_, String>(4)?),
    remaining: crate::log_redact::redact_text(
      &r.get::<_, String>(5)?,
    ),
    caveats: crate::log_redact::redact_text(&r.get::<_, String>(6)?),
    status: parse_status(&status_raw),
    actor: r.get(8)?,
    created_at: to_time(r.get(9)?),
    updated_at: to_time(r.get(10)?),
    closed_at: r.get::<_, Option<i64>>(11)?.map(to_time),
  };
  Ok((kind, name, view))
}

/// 供 `GET /api/brief` 纯只读查询最近未关闭的会话交接。
pub(crate) fn list_open_for_brief(
  c: &Connection,
  scope: Option<&BTreeSet<String>>,
  visible_routes: &BTreeSet<String>,
  limit: usize,
) -> Result<Vec<HandoffView>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, target_kind, target_name, summary, done, remaining, caveats,
              status, actor, created_at, updated_at, closed_at
       FROM kb_handoffs
       WHERE status = 'open'
       ORDER BY updated_at DESC",
    )
    .map_err(sql_err)?;
  let rows = stmt.query_map([], row_to_handoff).map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (kind, name, view) = row.map_err(sql_err)?;
    if !target_visible(scope, visible_routes, &kind, &name) {
      continue;
    }
    out.push(view);
    if out.len() >= limit {
      break;
    }
  }
  Ok(out)
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<KbListQuery>,
) -> ApiResult<Vec<HandoffView>> {
  auth.require(Perm::Read)?;
  let status_filter = match q.status.as_deref().unwrap_or("open") {
    "open" => Some("open"),
    "done" => Some("done"),
    "all" => None,
    other => {
      return Err(
        ApiError::invalid(format!(
          "无效的 status：{other}（支持 open、done、all）"
        ))
        .into(),
      );
    }
  };
  let limit = q.limit.unwrap_or(20).clamp(1, 100) as usize;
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
          "SELECT id, target_kind, target_name, summary, done, remaining, caveats,
                  status, actor, created_at, updated_at, closed_at
           FROM kb_handoffs
           WHERE (?1 IS NULL OR status = ?1)
           ORDER BY updated_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([status_filter], row_to_handoff)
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
) -> ApiResult<HandoffView> {
  auth.require(Perm::Read)?;
  let view = s
    .db
    .call(move |c| {
      let found = c
        .query_row(
          "SELECT id, target_kind, target_name, summary, done, remaining, caveats,
                  status, actor, created_at, updated_at, closed_at
           FROM kb_handoffs WHERE id = ?1",
          [&id],
          row_to_handoff,
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("会话交接 {id} 不存在"))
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
  Json(req): Json<CreateHandoffRequest>,
) -> ApiResult<HandoffView> {
  auth.require(Perm::Apply)?;
  let (kind, name) = parse_target(req.target.as_deref())?;
  let summary = clean_plain(&req.summary);
  let done = clean_plain(&req.done);
  let remaining = clean_plain(&req.remaining);
  let caveats = clean_plain(&req.caveats);
  check_len("摘要", &summary, 1, SUMMARY_LIMIT)?;
  check_len("已完成", &done, 0, BODY_LIMIT)?;
  check_len("待处理", &remaining, 0, BODY_LIMIT)?;
  check_len("注意点", &caveats, 0, BODY_LIMIT)?;
  let id = new_kb_id("hof")?;
  let target_label =
    format_target(&kind, &name).unwrap_or_else(|| "global".into());
  let audit_id = id.clone();
  let view = s
    .db
    .call(move |c| {
      require_target_scope(c, &auth, &kind, &name)?;
      let now = now_ms();
      c.execute(
        "INSERT INTO kb_handoffs
          (id, target_kind, target_name, summary, done, remaining, caveats,
           status, actor, created_at, updated_at, closed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', ?8, ?9, ?9, NULL)",
        params![
          id, kind, name, summary, done, remaining, caveats, auth.name,
          now
        ],
      )
      .map_err(sql_err)?;
      c.query_row(
        "SELECT id, target_kind, target_name, summary, done, remaining, caveats,
                status, actor, created_at, updated_at, closed_at
         FROM kb_handoffs WHERE id = ?1",
        [&id],
        row_to_handoff,
      )
      .map_err(sql_err)
      .map(|(_, _, view)| view)
    })
    .await?;
  audit.set_detail(format!(
    "kb_handoff create id={audit_id} target={target_label}"
  ));
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(id): Path<String>,
  Json(req): Json<UpdateHandoffRequest>,
) -> ApiResult<HandoffView> {
  auth.require(Perm::Apply)?;
  let audit_id = id.clone();
  let (view, target_label) = s
    .db
    .call(move |c| {
      let existing = c
        .query_row(
          "SELECT target_kind, target_name, summary, done, remaining, caveats, status, closed_at
           FROM kb_handoffs WHERE id = ?1",
          [&id],
          |r| {
            Ok((
              r.get::<_, String>(0)?,
              r.get::<_, String>(1)?,
              r.get::<_, String>(2)?,
              r.get::<_, String>(3)?,
              r.get::<_, String>(4)?,
              r.get::<_, String>(5)?,
              r.get::<_, String>(6)?,
              r.get::<_, Option<i64>>(7)?,
            ))
          },
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("会话交接 {id} 不存在"))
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
      let summary = match req.summary {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("摘要", &v, 1, SUMMARY_LIMIT)?;
          v
        }
        None => existing.2,
      };
      let done = match req.done {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("已完成", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.3,
      };
      let remaining = match req.remaining {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("待处理", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.4,
      };
      let caveats = match req.caveats {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("注意点", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.5,
      };
      let now = now_ms();
      let (st, closed_at) = match req.status {
        Some(HandoffStatus::Done) => {
          ("done", Some(existing.7.unwrap_or(now)))
        }
        Some(HandoffStatus::Open) => ("open", None),
        None => (status_str(parse_status(&existing.6)), existing.7),
      };
      c.execute(
        "UPDATE kb_handoffs
         SET target_kind = ?2, target_name = ?3, summary = ?4, done = ?5,
             remaining = ?6, caveats = ?7, status = ?8, updated_at = ?9, closed_at = ?10
         WHERE id = ?1",
        params![
          id, kind, name, summary, done, remaining, caveats, st, now,
          closed_at
        ],
      )
      .map_err(sql_err)?;
      let target_label =
        format_target(&kind, &name).unwrap_or_else(|| "global".into());
      let view = c
        .query_row(
          "SELECT id, target_kind, target_name, summary, done, remaining, caveats,
                  status, actor, created_at, updated_at, closed_at
           FROM kb_handoffs WHERE id = ?1",
          [&id],
          row_to_handoff,
        )
        .map_err(sql_err)?
        .2;
      Ok((view, target_label))
    })
    .await?;
  audit.set_detail(format!(
    "kb_handoff update id={audit_id} target={target_label}"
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
          "SELECT target_kind, target_name FROM kb_handoffs WHERE id = ?1",
          [&id],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("会话交接 {id} 不存在"))
        })?;
      require_target_scope(c, &auth, &target.0, &target.1)?;
      c.execute("DELETE FROM kb_handoffs WHERE id = ?1", [&id])
        .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("kb_handoff delete id={audit_id}"));
  Ok(Json(json!({"ok": true, "id": audit_id})))
}
