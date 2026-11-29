//! 错误提示积累（`/api/kb/error-hints`）与 `AppError::into_response` 自动附加。
//!
//! 匹配规则：`ErrorCode` 精确匹配 + `error.message` 大小写不敏感关键字匹配（不做正则），
//! 可选按资源 `target` 进一步限定；读取走进程内 `RwLock` 缓存，零 DB 写入，不改错误码与退出码。

use std::{
  cmp::Reverse,
  sync::{Arc, RwLock},
};

use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  knowledge::{
    CreateErrorHintRequest, ErrorHintView, UpdateErrorHintRequest,
  },
  view::Perm,
};

use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  knowledge::{
    already_exists, check_len, clean_plain, format_target, new_kb_id,
    parse_target, require_unscoped_kb,
  },
  state::AppState,
};

const KEYWORD_MIN: usize = 2;
const KEYWORD_MAX: usize = 200;
const HINT_MAX: usize = 2000;
const SUGGEST_MAX: usize = 300;
const MAX_MATCHED_HINTS: usize = 2;

#[derive(Clone, Debug)]
struct CachedHint {
  code: ErrorCode,
  keyword_lower: String,
  target_name_lower: String,
  hint: String,
  suggest: Option<String>,
  updated_at: i64,
}

static CACHE: RwLock<Vec<CachedHint>> = RwLock::new(Vec::new());

#[derive(Default, Deserialize)]
pub struct HintListQuery {
  pub code: Option<String>,
  pub target: Option<String>,
  pub limit: Option<u32>,
}

fn load_cached(c: &Connection) -> Result<Vec<CachedHint>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT code, keyword, target_name, hint, suggest, updated_at
       FROM kb_error_hints",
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
        r.get::<_, i64>(5)?,
      ))
    })
    .map_err(sql_err)?;
  let mut rules = Vec::new();
  for row in rows {
    let (code_raw, keyword, target_name, hint, suggest, updated_at) =
      row.map_err(sql_err)?;
    let Some(code) = ErrorCode::parse(&code_raw) else {
      continue;
    };
    let keyword_lower = keyword.to_lowercase();
    if keyword_lower.chars().count() < KEYWORD_MIN {
      continue;
    }
    rules.push(CachedHint {
      code,
      keyword_lower,
      target_name_lower: target_name.to_lowercase(),
      hint,
      suggest: (!suggest.is_empty()).then_some(suggest),
      updated_at,
    });
  }
  sort_rules(&mut rules);
  Ok(rules)
}

fn sort_rules(rules: &mut [CachedHint]) {
  rules.sort_by(|a, b| {
    (
      a.target_name_lower.is_empty(),
      Reverse(a.keyword_lower.chars().count()),
      Reverse(a.updated_at),
    )
      .cmp(&(
        b.target_name_lower.is_empty(),
        Reverse(b.keyword_lower.chars().count()),
        Reverse(b.updated_at),
      ))
  });
}

fn replace_cache(rules: Vec<CachedHint>) {
  *CACHE.write().unwrap_or_else(|e| e.into_inner()) = rules;
}

/// 启动时加载错误提示缓存（纯只读 `SELECT`，冻结态亦可安全执行）。
pub async fn init(db: &db::Db) -> Result<(), ApiError> {
  let rules = db.call(|c| load_cached(c)).await?;
  replace_cache(rules);
  Ok(())
}

pub(crate) fn reload_on_conn(c: &Connection) -> Result<(), ApiError> {
  let rules = load_cached(c)?;
  replace_cache(rules);
  Ok(())
}

fn apply_rules(
  mut error: ApiError,
  rules: &[CachedHint],
) -> ApiError {
  if rules.is_empty() || error.message.is_empty() {
    return error;
  }
  let msg_lower = error.message.to_lowercase();
  let mut matched = 0usize;
  for rule in rules {
    if rule.code != error.code {
      continue;
    }
    if !msg_lower.contains(&rule.keyword_lower) {
      continue;
    }
    if !rule.target_name_lower.is_empty()
      && !msg_lower.contains(&rule.target_name_lower)
    {
      continue;
    }
    let clean_hint = crate::log_redact::redact_text(&rule.hint);
    if !clean_hint.is_empty() {
      match &mut error.hint {
        Some(existing) if existing.contains(&clean_hint) => {}
        Some(existing) => {
          existing.push_str("；历史经验：");
          existing.push_str(&clean_hint);
        }
        None => {
          error.hint = Some(format!("历史经验：{clean_hint}"));
        }
      }
    }
    if let Some(ref suggest) = rule.suggest {
      let clean_suggest = crate::log_redact::redact_text(suggest);
      if !clean_suggest.is_empty()
        && !error.suggest.contains(&clean_suggest)
      {
        error.suggest.push(clean_suggest);
      }
    }
    matched += 1;
    if matched >= MAX_MATCHED_HINTS {
      break;
    }
  }
  error
}

/// 在 `AppError::into_response` 脱敏后附加已积累的历史排障提示。
pub fn enrich(error: ApiError) -> ApiError {
  let rules = CACHE.read().unwrap_or_else(|e| e.into_inner());
  apply_rules(error, &rules)
}

fn row_to_view(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<ErrorHintView> {
  let code_raw: String = r.get(1)?;
  let code =
    ErrorCode::parse(&code_raw).unwrap_or(ErrorCode::Internal);
  let kind: String = r.get(3)?;
  let name: String = r.get(4)?;
  let suggest: String = r.get(6)?;
  Ok(ErrorHintView {
    id: r.get(0)?,
    code,
    keyword: crate::log_redact::redact_text(&r.get::<_, String>(2)?),
    target: format_target(&kind, &name),
    hint: crate::log_redact::redact_text(&r.get::<_, String>(5)?),
    suggest: (!suggest.is_empty())
      .then(|| crate::log_redact::redact_text(&suggest)),
    actor: r.get(7)?,
    created_at: to_time(r.get(8)?),
    updated_at: to_time(r.get(9)?),
  })
}

fn check_duplicate(
  c: &Connection,
  code: ErrorCode,
  keyword: &str,
  kind: &str,
  name: &str,
  exclude_id: Option<&str>,
) -> Result<(), ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, keyword FROM kb_error_hints
       WHERE code = ?1 AND target_kind = ?2 AND target_name = ?3",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map(params![code.as_str(), kind, name], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  let needle = keyword.to_lowercase();
  for row in rows {
    let (id, existing_kw) = row.map_err(sql_err)?;
    if exclude_id == Some(id.as_str()) {
      continue;
    }
    if existing_kw.to_lowercase() == needle {
      return Err(
        already_exists(format!("相同匹配规则已存在（{id}）"))
          .with_hint(format!(
            "用 wharf kb hint edit {id} 修改已有提示"
          )),
      );
    }
  }
  Ok(())
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<HintListQuery>,
) -> ApiResult<Vec<ErrorHintView>> {
  auth.require(Perm::Read)?;
  require_unscoped_kb(&auth)?;
  let code_filter = match q.code.as_deref() {
    Some(raw) => {
      let code = ErrorCode::parse(raw).ok_or_else(|| {
        ApiError::invalid(format!("未知错误码：{raw}"))
      })?;
      Some(code.as_str().to_string())
    }
    None => None,
  };
  let target_filter = q
    .target
    .as_deref()
    .map(|raw| parse_target(Some(raw)))
    .transpose()?;
  let limit = q.limit.unwrap_or(100).clamp(1, 200) as usize;
  let rows = s
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT id, code, keyword, target_kind, target_name, hint, suggest,
                  actor, created_at, updated_at
           FROM kb_error_hints
           WHERE (?1 IS NULL OR code = ?1)
           ORDER BY updated_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([code_filter.as_deref()], |r| {
          Ok((
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            row_to_view(r)?,
          ))
        })
        .map_err(sql_err)?;
      let mut out = Vec::new();
      for row in iter {
        let (kind, name, view) = row.map_err(sql_err)?;
        if let Some((ref fk, ref fnm)) = target_filter
          && (kind != *fk || name != *fnm)
        {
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
) -> ApiResult<ErrorHintView> {
  auth.require(Perm::Read)?;
  require_unscoped_kb(&auth)?;
  let view = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT id, code, keyword, target_kind, target_name, hint, suggest,
                actor, created_at, updated_at
         FROM kb_error_hints WHERE id = ?1",
        [&id],
        row_to_view,
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| {
        ApiError::not_found(format!("错误提示 {id} 不存在"))
      })
    })
    .await?;
  Ok(Json(view))
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(req): Json<CreateErrorHintRequest>,
) -> ApiResult<ErrorHintView> {
  auth.require(Perm::Apply)?;
  require_unscoped_kb(&auth)?;
  let (kind, name) = parse_target(req.target.as_deref())?;
  let keyword = clean_plain(&req.keyword);
  let hint = clean_plain(&req.hint);
  let suggest =
    req.suggest.as_deref().map(clean_plain).unwrap_or_default();
  check_len("关键字", &keyword, KEYWORD_MIN, KEYWORD_MAX)?;
  check_len("提示内容", &hint, 1, HINT_MAX)?;
  check_len("建议命令", &suggest, 0, SUGGEST_MAX)?;
  let id = new_kb_id("hnt")?;
  let audit_id = id.clone();
  let code = req.code;
  let view = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      check_duplicate(&tx, code, &keyword, &kind, &name, None)?;
      let now = now_ms();
      tx.execute(
        "INSERT INTO kb_error_hints
          (id, code, keyword, target_kind, target_name, hint, suggest,
           actor, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
        params![
          id,
          code.as_str(),
          keyword,
          kind,
          name,
          hint,
          suggest,
          auth.name,
          now
        ],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      reload_on_conn(c)?;
      c.query_row(
        "SELECT id, code, keyword, target_kind, target_name, hint, suggest,
                actor, created_at, updated_at
         FROM kb_error_hints WHERE id = ?1",
        [&id],
        row_to_view,
      )
      .map_err(sql_err)
    })
    .await?;
  audit.set_detail(format!(
    "kb_error_hint create id={audit_id} code={}",
    code.as_str()
  ));
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(id): Path<String>,
  Json(req): Json<UpdateErrorHintRequest>,
) -> ApiResult<ErrorHintView> {
  auth.require(Perm::Apply)?;
  require_unscoped_kb(&auth)?;
  let audit_id = id.clone();
  let (view, code_str) = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let existing = tx
        .query_row(
          "SELECT code, keyword, target_kind, target_name, hint, suggest
           FROM kb_error_hints WHERE id = ?1",
          [&id],
          |r| {
            Ok((
              r.get::<_, String>(0)?,
              r.get::<_, String>(1)?,
              r.get::<_, String>(2)?,
              r.get::<_, String>(3)?,
              r.get::<_, String>(4)?,
              r.get::<_, String>(5)?,
            ))
          },
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::not_found(format!("错误提示 {id} 不存在"))
        })?;
      let code = req.code.unwrap_or_else(|| {
        ErrorCode::parse(&existing.0).unwrap_or(ErrorCode::Internal)
      });
      let keyword = match req.keyword {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("关键字", &v, KEYWORD_MIN, KEYWORD_MAX)?;
          v
        }
        None => existing.1,
      };
      let (kind, name) = match req.target.as_deref() {
        Some(raw) => parse_target(Some(raw))?,
        None => (existing.2, existing.3),
      };
      let hint = match req.hint {
        Some(raw) => {
          let v = clean_plain(&raw);
          check_len("提示内容", &v, 1, HINT_MAX)?;
          v
        }
        None => existing.4,
      };
      let suggest = if req.clear_suggest {
        String::new()
      } else if let Some(raw) = req.suggest {
        let v = clean_plain(&raw);
        check_len("建议命令", &v, 0, SUGGEST_MAX)?;
        v
      } else {
        existing.5
      };
      check_duplicate(
        &tx,
        code,
        &keyword,
        &kind,
        &name,
        Some(id.as_str()),
      )?;
      let now = now_ms();
      tx.execute(
        "UPDATE kb_error_hints
         SET code = ?2, keyword = ?3, target_kind = ?4, target_name = ?5,
             hint = ?6, suggest = ?7, updated_at = ?8
         WHERE id = ?1",
        params![
          id,
          code.as_str(),
          keyword,
          kind,
          name,
          hint,
          suggest,
          now
        ],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      reload_on_conn(c)?;
      let view = c
        .query_row(
          "SELECT id, code, keyword, target_kind, target_name, hint, suggest,
                  actor, created_at, updated_at
           FROM kb_error_hints WHERE id = ?1",
          [&id],
          row_to_view,
        )
        .map_err(sql_err)?;
      Ok((view, code.as_str()))
    })
    .await?;
  audit.set_detail(format!(
    "kb_error_hint update id={audit_id} code={code_str}"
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
  require_unscoped_kb(&auth)?;
  let audit_id = id.clone();
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let changed = tx
        .execute("DELETE FROM kb_error_hints WHERE id = ?1", [&id])
        .map_err(sql_err)?;
      if changed == 0 {
        return Err(ApiError::not_found(format!(
          "错误提示 {id} 不存在"
        )));
      }
      tx.commit().map_err(sql_err)?;
      reload_on_conn(c)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("kb_error_hint delete id={audit_id}"));
  Ok(Json(json!({"ok": true, "id": audit_id})))
}

#[cfg(test)]
mod tests;
