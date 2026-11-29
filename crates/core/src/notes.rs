//! 备注独立于部署配置，保存后立即生效。

use std::{collections::BTreeMap, sync::Arc};

use axum::{
  Extension, Json,
  extract::{Path, State},
};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  knowledge::{GlobalNoteRequest, GlobalNoteView},
  view::Perm,
};

use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{self, now_ms, sql_err},
  state::AppState,
  token_scope,
  world::{KIND_ROUTE, KIND_SERVER, KIND_SERVICE, server_not_found},
};

// 私密内容在浏览器里加密后以 base64 存进来，比原文长不少。
const NOTE_LIMIT: usize = 20000;
pub const GLOBAL_NOTE_KEY: &str = "knowledge.global_note";
pub const GLOBAL_NOTE_UPDATED_KEY: &str =
  "knowledge.global_note_updated_at";

#[derive(Deserialize)]
pub struct NoteRequest {
  note: String,
}

pub fn resource_notes(
  c: &Connection,
  kind: &str,
) -> Result<BTreeMap<String, String>, ApiError> {
  let mut stmt = c
    .prepare("SELECT name, note FROM resource_notes WHERE kind = ?1")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([kind], |r| Ok((r.get(0)?, r.get(1)?)))
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub async fn service(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<NoteRequest>,
) -> ApiResult<Value> {
  save(s, auth, KIND_SERVICE, name, req).await
}

pub async fn server(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<NoteRequest>,
) -> ApiResult<Value> {
  save(s, auth, KIND_SERVER, name, req).await
}

pub async fn route(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
  Json(req): Json<NoteRequest>,
) -> ApiResult<Value> {
  let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
  save(s, auth, KIND_ROUTE, host, req).await
}

async fn save(
  s: Arc<AppState>,
  auth: Auth,
  kind: &'static str,
  name: String,
  req: NoteRequest,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  let note = req.note.trim().to_string();
  if note.chars().count() > NOTE_LIMIT {
    return Err(
      ApiError::invalid(format!("备注最多 {NOTE_LIMIT} 个字")).into(),
    );
  }
  let value = s.db.call(move |c| {
    let tx = c.transaction().map_err(sql_err)?;
    if kind == KIND_ROUTE && let Some(allowed) = &auth.services {
      let spec: Option<String> = tx.query_row(
        "SELECT spec FROM resources WHERE kind = ?1 AND name = ?2",
        params![kind, name], |r| r.get(0),
      ).optional().map_err(sql_err)?;
      let spec = spec.as_deref().and_then(|spec| serde_json::from_str(spec).ok());
      if !spec.is_some_and(|route| crate::token_scope::route_spec_in_scope(allowed, &route)) {
        return Err(crate::token_scope::forbidden(&auth.name, allowed, ""));
      }
    }
    let exists: bool = tx.query_row(
      "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = ?1 AND name = ?2)",
      params![kind, name], |r| r.get(0),
    ).map_err(sql_err)?;
    if !exists {
      return Err(match kind {
        KIND_SERVER => server_not_found(&name),
        KIND_SERVICE => crate::api::service_not_found(&name),
        _ => ApiError::not_found(format!("域名 {name} 不存在")).with_hint("用 wharf route list 查看现有域名"),
      });
    }
    let (note, value) = if auth.human {
      (note, json!({"ok": true}))
    } else {
      let old: Option<String> = if kind == KIND_SERVICE {
        tx.query_row("SELECT note FROM service_notes WHERE service = ?1", [&name], |row| row.get(0))
      } else {
        tx.query_row("SELECT note FROM resource_notes WHERE kind = ?1 AND name = ?2", params![kind, name], |row| row.get(0))
      }.optional().map_err(sql_err)?;
      let (plain, _) = wharf_api_types::split_note(&note);
      let (_, sealed) = wharf_api_types::split_note(old.as_deref().unwrap_or_default());
      let final_note = std::iter::once(plain.as_str()).filter(|line| !line.is_empty())
        .chain(sealed.iter().copied()).collect::<Vec<_>>().join("\n");
      if final_note.chars().count() > NOTE_LIMIT {
        return Err(ApiError::invalid(format!("备注最多 {NOTE_LIMIT} 个字")));
      }
      let value = json!({"ok": true, "note": (!plain.is_empty()).then_some(plain), "has_sealed_note": !sealed.is_empty()});
      (final_note, value)
    };
    if kind == KIND_SERVICE {
      db::set_service_note(&tx, &name, &note)?;
      tx.commit().map_err(sql_err)?;
      return Ok(value);
    }
    if note.is_empty() {
      tx.execute("DELETE FROM resource_notes WHERE kind = ?1 AND name = ?2", params![kind, name])
    } else {
      tx.execute(
        "INSERT INTO resource_notes (kind, name, note, updated_at) VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(kind, name) DO UPDATE SET note = excluded.note, updated_at = excluded.updated_at",
        params![kind, name, note, now_ms()],
      )
    }.map_err(sql_err)?;
    tx.commit().map_err(sql_err)?;
    Ok(value)
  }).await?;
  Ok(Json(value))
}

fn join_plain_and_sealed(plain: &str, sealed: &[&str]) -> String {
  std::iter::once(plain)
    .filter(|line| !line.is_empty())
    .chain(sealed.iter().copied())
    .collect::<Vec<_>>()
    .join("\n")
}

fn require_unscoped_note(auth: &Auth) -> Result<(), ApiError> {
  if let Some(allowed) = &auth.services {
    return Err(token_scope::forbidden(
      &auth.name,
      allowed,
      "（全局备忘仅不限服务范围的令牌可访问）",
    ));
  }
  Ok(())
}

pub fn load_global_note(
  c: &Connection,
) -> Result<(Option<String>, Option<DateTime<Utc>>), ApiError> {
  let raw = db::setting(c, GLOBAL_NOTE_KEY)?;
  let updated_at = db::setting(c, GLOBAL_NOTE_UPDATED_KEY)?
    .and_then(|v| v.parse::<i64>().ok())
    .map(db::to_time);
  Ok((raw, updated_at))
}

pub fn format_global_note(
  mut note: Option<String>,
  updated_at: Option<DateTime<Utc>>,
  human: bool,
) -> GlobalNoteView {
  let mut has_sealed_note = false;
  wharf_api_types::filter_note(
    &mut note,
    &mut has_sealed_note,
    human,
  );
  GlobalNoteView {
    note,
    has_sealed_note,
    updated_at,
  }
}

pub fn merge_global_note(
  old: Option<&str>,
  input: &str,
  append: bool,
  human: bool,
) -> Result<(String, &'static str, usize), ApiError> {
  let too_long = || {
    ApiError::invalid(format!("全局备忘最多 {NOTE_LIMIT} 个字"))
      .with_hint("精简旧内容后再保存，或拆分到对应服务的备注")
  };
  if append {
    let (added, _) = wharf_api_types::split_note(input.trim());
    if added.is_empty() {
      return Err(
        ApiError::invalid("追加的备忘内容不能为空")
          .with_hint("传入要追加的文本，或改用 --clear 清空全局备忘"),
      );
    }
    let (old_plain, old_sealed) =
      wharf_api_types::split_note(old.unwrap_or_default());
    let merged_plain = if old_plain.is_empty() {
      added
    } else {
      format!("{old_plain}\n\n{added}")
    };
    let final_note =
      join_plain_and_sealed(&merged_plain, &old_sealed);
    if final_note.chars().count() > NOTE_LIMIT {
      return Err(too_long());
    }
    return Ok((final_note, "append", merged_plain.chars().count()));
  }
  let trimmed = input.trim();
  if human {
    if trimmed.chars().count() > NOTE_LIMIT {
      return Err(too_long());
    }
    let (plain, _) = wharf_api_types::split_note(trimmed);
    let action = if trimmed.is_empty() {
      "clear"
    } else {
      "replace"
    };
    return Ok((trimmed.to_string(), action, plain.chars().count()));
  }
  let (plain, _) = wharf_api_types::split_note(trimmed);
  let (_, old_sealed) =
    wharf_api_types::split_note(old.unwrap_or_default());
  let final_note = join_plain_and_sealed(&plain, &old_sealed);
  if final_note.chars().count() > NOTE_LIMIT {
    return Err(too_long());
  }
  let action = if plain.is_empty() { "clear" } else { "replace" };
  Ok((final_note, action, plain.chars().count()))
}

pub async fn global_get(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<GlobalNoteView> {
  auth.require(Perm::Read)?;
  require_unscoped_note(&auth)?;
  let (raw, updated_at) = s.db.call(|c| load_global_note(c)).await?;
  Ok(Json(format_global_note(raw, updated_at, auth.human)))
}

pub async fn global_put(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(req): Json<GlobalNoteRequest>,
) -> ApiResult<GlobalNoteView> {
  auth.require(Perm::Apply)?;
  require_unscoped_note(&auth)?;
  let human = auth.human;
  let (view, action, plain_chars) = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let old = db::setting(&tx, GLOBAL_NOTE_KEY)?;
      let (final_note, action, plain_chars) = merge_global_note(
        old.as_deref(),
        &req.note,
        req.append,
        human,
      )?;
      let (stored, updated_at) = if final_note.is_empty() {
        db::set_setting(&tx, GLOBAL_NOTE_KEY, None)?;
        db::set_setting(&tx, GLOBAL_NOTE_UPDATED_KEY, None)?;
        (None, None)
      } else {
        let ts = now_ms();
        db::set_setting(&tx, GLOBAL_NOTE_KEY, Some(&final_note))?;
        db::set_setting(
          &tx,
          GLOBAL_NOTE_UPDATED_KEY,
          Some(&ts.to_string()),
        )?;
        (Some(final_note), Some(db::to_time(ts)))
      };
      tx.commit().map_err(sql_err)?;
      Ok((
        format_global_note(stored, updated_at, human),
        action,
        plain_chars,
      ))
    })
    .await?;
  audit.set_detail(format!(
    "global_note action={action} chars={plain_chars}"
  ));
  Ok(Json(view))
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::ErrorCode;

  fn auth(human: bool, services: Option<&[&str]>) -> Auth {
    Auth {
      name: "fixture".into(),
      perms: [Perm::Read, Perm::Apply].into(),
      services: services
        .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
      allowed_from: vec![],
      expires_at: None,
      human,
    }
  }

  #[tokio::test]
  async fn global_note_crud_append_and_sealed_protection() {
    let state = crate::rules::tests::test_state();
    let Json(saved) = global_put(
      State(state.clone()),
      auth(true, None),
      Extension(AuditSlot::default()),
      Json(GlobalNoteRequest {
        note: "公开行\nwharf-enc:v1:CIPHER".into(),
        append: false,
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(
      saved.note.as_deref(),
      Some("公开行\nwharf-enc:v1:CIPHER")
    );
    assert!(saved.has_sealed_note);
    assert!(saved.updated_at.is_some());

    let Json(read) =
      global_get(State(state.clone()), auth(false, None))
        .await
        .map_err(|e| e.0)
        .unwrap();
    assert_eq!(read.note.as_deref(), Some("公开行"));
    assert!(read.has_sealed_note);

    let Json(appended) = global_put(
      State(state.clone()),
      auth(false, None),
      Extension(AuditSlot::default()),
      Json(GlobalNoteRequest {
        note: "追加段\nwharf-enc:v1:FAKE".into(),
        append: true,
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(appended.note.as_deref(), Some("公开行\n\n追加段"));
    assert!(appended.has_sealed_note);

    let Json(cleared) = global_put(
      State(state.clone()),
      auth(false, None),
      Extension(AuditSlot::default()),
      Json(GlobalNoteRequest {
        note: String::new(),
        append: false,
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(cleared.note, None);
    assert!(cleared.has_sealed_note);

    let Json(human_read) =
      global_get(State(state.clone()), auth(true, None))
        .await
        .map_err(|e| e.0)
        .unwrap();
    assert_eq!(
      human_read.note.as_deref(),
      Some("wharf-enc:v1:CIPHER")
    );
    assert!(human_read.has_sealed_note);
  }

  #[tokio::test]
  async fn global_note_rejects_scoped_token_and_oversize() {
    let state = crate::rules::tests::test_state();
    let get_err =
      global_get(State(state.clone()), auth(false, Some(&["blog"])))
        .await
        .unwrap_err()
        .0;
    assert_eq!(get_err.code, ErrorCode::Forbidden);

    let put_err = global_put(
      State(state.clone()),
      auth(false, Some(&["blog"])),
      Extension(AuditSlot::default()),
      Json(GlobalNoteRequest {
        note: "越界".into(),
        append: false,
      }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(put_err.code, ErrorCode::Forbidden);

    let empty_append = global_put(
      State(state.clone()),
      auth(false, None),
      Extension(AuditSlot::default()),
      Json(GlobalNoteRequest {
        note: "   ".into(),
        append: true,
      }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(empty_append.code, ErrorCode::InvalidInput);

    let oversize = global_put(
      State(state.clone()),
      auth(false, None),
      Extension(AuditSlot::default()),
      Json(GlobalNoteRequest {
        note: "a".repeat(NOTE_LIMIT + 1),
        append: false,
      }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(oversize.code, ErrorCode::InvalidInput);
  }
}
