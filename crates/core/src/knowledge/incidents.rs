//! 事故记录（`/api/kb/incidents`）。

use std::{collections::BTreeSet, sync::Arc};

use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  knowledge::{
    CreateIncidentRequest, IncidentStatus, IncidentView,
    UpdateIncidentRequest,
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

const RUN_ID_LIMIT: usize = 64;

fn status_str(status: IncidentStatus) -> &'static str {
  match status {
    IncidentStatus::Open => "open",
    IncidentStatus::Archived => "archived",
  }
}

fn parse_status(raw: &str) -> IncidentStatus {
  match raw {
    "archived" => IncidentStatus::Archived,
    _ => IncidentStatus::Open,
  }
}

fn row_to_incident(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, IncidentView)> {
  let kind: String = r.get(1)?;
  let name: String = r.get(2)?;
  let status_raw: String = r.get(8)?;
  let view = IncidentView {
    id: r.get(0)?,
    target: format_target(&kind, &name),
    title: crate::log_redact::redact_text(&r.get::<_, String>(3)?),
    symptom: crate::log_redact::redact_text(&r.get::<_, String>(4)?),
    root_cause: crate::log_redact::redact_text(
      &r.get::<_, String>(5)?,
    ),
    fix: crate::log_redact::redact_text(&r.get::<_, String>(6)?),
    run_id: r.get(7)?,
    status: parse_status(&status_raw),
    actor: r.get(9)?,
    created_at: to_time(r.get(10)?),
    updated_at: to_time(r.get(11)?),
    archived_at: r.get::<_, Option<i64>>(12)?.map(to_time),
  };
  Ok((kind, name, view))
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<KbListQuery>,
) -> ApiResult<Vec<IncidentView>> {
  auth.require(Perm::Read)?;
  let status_filter = match q.status.as_deref().unwrap_or("open") {
    "open" => Some("open"),
    "archived" => Some("archived"),
    "all" => None,
    other => {
      return Err(
        ApiError::invalid(format!(
          "无效的 status：{other}（支持 open、archived、all）"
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
          "SELECT id, target_kind, target_name, title, symptom, root_cause, fix,
                  run_id, status, actor, created_at, updated_at, archived_at
           FROM kb_incidents
           WHERE (?1 IS NULL OR status = ?1)
           ORDER BY updated_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([status_filter], row_to_incident)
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
) -> ApiResult<IncidentView> {
  auth.require(Perm::Read)?;
  let view = s
    .db
    .call(move |c| {
      let found = c
        .query_row(
          "SELECT id, target_kind, target_name, title, symptom, root_cause, fix,
                  run_id, status, actor, created_at, updated_at, archived_at
           FROM kb_incidents WHERE id = ?1",
          [&id],
          row_to_incident,
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("事故记录 {id} 不存在"))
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
  Json(req): Json<CreateIncidentRequest>,
) -> ApiResult<IncidentView> {
  auth.require(Perm::Apply)?;
  let (kind, name) = parse_target(req.target.as_deref())?;
  let title = clean_plain(&req.title);
  let symptom = clean_plain(&req.symptom);
  let root_cause = clean_plain(&req.root_cause);
  let fix = clean_plain(&req.fix);
  let run_id = req
    .run_id
    .as_deref()
    .map(clean_plain)
    .filter(|s| !s.is_empty());
  check_len("标题", &title, 1, TITLE_LIMIT)?;
  check_len("现象", &symptom, 0, BODY_LIMIT)?;
  check_len("根因", &root_cause, 0, BODY_LIMIT)?;
  check_len("修法", &fix, 0, BODY_LIMIT)?;
  if let Some(ref rid) = run_id {
    check_len("run_id", rid, 1, RUN_ID_LIMIT)?;
  }
  let id = new_kb_id("inc")?;
  let target_label =
    format_target(&kind, &name).unwrap_or_else(|| "global".into());
  let audit_id = id.clone();
  let view = s
    .db
    .call(move |c| {
      require_target_scope(c, &auth, &kind, &name)?;
      let now = now_ms();
      c.execute(
        "INSERT INTO kb_incidents
          (id, target_kind, target_name, title, symptom, root_cause, fix,
           run_id, status, actor, created_at, updated_at, archived_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', ?9, ?10, ?10, NULL)",
        params![
          id, kind, name, title, symptom, root_cause, fix, run_id,
          auth.name, now
        ],
      )
      .map_err(sql_err)?;
      c.query_row(
        "SELECT id, target_kind, target_name, title, symptom, root_cause, fix,
                run_id, status, actor, created_at, updated_at, archived_at
         FROM kb_incidents WHERE id = ?1",
        [&id],
        row_to_incident,
      )
      .map_err(sql_err)
      .map(|(_, _, view)| view)
    })
    .await?;
  audit.set_detail(format!(
    "kb_incident create id={audit_id} target={target_label}"
  ));
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(id): Path<String>,
  Json(req): Json<UpdateIncidentRequest>,
) -> ApiResult<IncidentView> {
  auth.require(Perm::Apply)?;
  let audit_id = id.clone();
  let (view, target_label) = s
    .db
    .call(move |c| {
      let existing = c
        .query_row(
          "SELECT target_kind, target_name, title, symptom, root_cause, fix,
                  run_id, status, archived_at
           FROM kb_incidents WHERE id = ?1",
          [&id],
          |r| {
            Ok((
              r.get::<_, String>(0)?,
              r.get::<_, String>(1)?,
              r.get::<_, String>(2)?,
              r.get::<_, String>(3)?,
              r.get::<_, String>(4)?,
              r.get::<_, String>(5)?,
              r.get::<_, Option<String>>(6)?,
              r.get::<_, String>(7)?,
              r.get::<_, Option<i64>>(8)?,
            ))
          },
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("事故记录 {id} 不存在"))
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
          let t = clean_plain(&raw);
          check_len("标题", &t, 1, TITLE_LIMIT)?;
          t
        }
        None => existing.2,
      };
      let symptom = match req.symptom {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("现象", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.3,
      };
      let root_cause = match req.root_cause {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("根因", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.4,
      };
      let fix = match req.fix {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("修法", &v, 0, BODY_LIMIT)?;
          v
        }
        None => existing.5,
      };
      let run_id = if req.clear_run_id {
        None
      } else if let Some(raw) = req.run_id {
        let v = clean_plain(&raw);
        if v.is_empty() {
          None
        } else {
          check_len("run_id", &v, 1, RUN_ID_LIMIT)?;
          Some(v)
        }
      } else {
        existing.6
      };
      let now = now_ms();
      let (st, archived_at) = match req.status {
        Some(IncidentStatus::Archived) => {
          ("archived", Some(existing.8.unwrap_or(now)))
        }
        Some(IncidentStatus::Open) => ("open", None),
        None => (status_str(parse_status(&existing.7)), existing.8),
      };
      c.execute(
        "UPDATE kb_incidents
         SET target_kind = ?2, target_name = ?3, title = ?4, symptom = ?5,
             root_cause = ?6, fix = ?7, run_id = ?8, status = ?9,
             updated_at = ?10, archived_at = ?11
         WHERE id = ?1",
        params![
          id, kind, name, title, symptom, root_cause, fix, run_id, st,
          now, archived_at
        ],
      )
      .map_err(sql_err)?;
      let target_label =
        format_target(&kind, &name).unwrap_or_else(|| "global".into());
      let view = c
        .query_row(
          "SELECT id, target_kind, target_name, title, symptom, root_cause, fix,
                  run_id, status, actor, created_at, updated_at, archived_at
           FROM kb_incidents WHERE id = ?1",
          [&id],
          row_to_incident,
        )
        .map_err(sql_err)?
        .2;
      Ok((view, target_label))
    })
    .await?;
  audit.set_detail(format!(
    "kb_incident update id={audit_id} target={target_label}"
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
          "SELECT target_kind, target_name FROM kb_incidents WHERE id = ?1",
          [&id],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("事故记录 {id} 不存在"))
        })?;
      require_target_scope(c, &auth, &target.0, &target.1)?;
      c.execute("DELETE FROM kb_incidents WHERE id = ?1", [&id])
        .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("kb_incident delete id={audit_id}"));
  Ok(Json(json!({"ok": true, "id": audit_id})))
}
