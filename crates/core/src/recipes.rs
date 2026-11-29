//! 应用配方存储与 HTTP 接口（29-3）。
//!
//! 全部 GET 接口严格纯只读，无后台写库循环；写接口经 M4 `freeze_guard` 自动保护。

mod compose;
mod deploy;
mod extract;
mod redact;
#[cfg(test)]
mod tests;

use std::{collections::BTreeSet, sync::Arc};

use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::Plan,
  recipe::{
    DeployRecipeRequest, ExtractRecipeRequest, RecipeSource,
    RecipeSpec, RecipeSummary, RecipeView, SaveRecipeRequest,
  },
  validate_name,
  view::Perm,
};

use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{json_err, now_ms, sql_err, to_time},
  snapshot::{self, Snapshot},
  state::AppState,
};

pub const MIGRATION: &str = r#"
CREATE TABLE recipes (
  name TEXT PRIMARY KEY,
  title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  spec TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  actor TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_recipes_updated
  ON recipes (updated_at DESC, name ASC);
"#;

pub(crate) struct RecipeSearchRow {
  pub name: String,
  pub title: String,
  pub description: String,
  pub tags: Vec<String>,
  pub note: String,
  pub image: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct ListQuery {
  pub tag: Option<String>,
  pub q: Option<String>,
  pub limit: Option<usize>,
}

#[derive(Default, Deserialize)]
pub struct DeployQuery {
  pub brief: Option<String>,
}

impl DeployQuery {
  fn brief(&self) -> bool {
    matches!(self.brief.as_deref(), Some("1" | "true"))
  }
}

pub(crate) fn require_unscoped(auth: &Auth) -> Result<(), ApiError> {
  if let Some(allowed) = &auth.services {
    return Err(crate::token_scope::forbidden(
      &auth.name,
      allowed,
      "；应用配方属于集群级模板，不能使用限定服务范围的令牌访问",
    ));
  }
  Ok(())
}

fn recipe_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("配方 {name} 不存在"))
    .with_hint("用 wharf recipe list 查看已保存的应用配方")
}

fn recipe_conflict(name: &str) -> ApiError {
  ApiError::new(ErrorCode::Conflict, format!("配方 {name} 已存在"))
    .with_hint("传入 --overwrite 覆盖，或用 --name 指定新配方名")
}

/// 校验配方格式、Compose 安全白名单及不残留已知密钥值。
pub(crate) fn validate_for_storage(
  spec: &mut RecipeSpec,
  snap: &Snapshot,
) -> Result<(), ApiError> {
  spec.validate_and_normalize()?;
  if let RecipeSource::Compose { content, .. } = &spec.source {
    compose::validate_recipe_compose(content, &snap.log_values)?;
  }
  let serialized = serde_json::to_string(spec).map_err(json_err)?;
  if snap
    .log_values
    .iter()
    .any(|secret| !secret.is_empty() && serialized.contains(secret))
  {
    return Err(
      ApiError::invalid("配方内容包含集群已有密钥明文，已拒绝保存")
        .with_hint("请改用 {{secret:KEY}} 占位符"),
    );
  }
  Ok(())
}

fn load_one(
  c: &Connection,
  name: &str,
) -> Result<Option<RecipeView>, ApiError> {
  let row: Option<(String, Option<String>, i64, i64)> = c
    .query_row(
      "SELECT spec, actor, created_at, updated_at
       FROM recipes WHERE name = ?1",
      [name],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .optional()
    .map_err(sql_err)?;
  let Some((raw_spec, actor, created_at, updated_at)) = row else {
    return Ok(None);
  };
  let spec: RecipeSpec =
    serde_json::from_str(&raw_spec).map_err(json_err)?;
  Ok(Some(RecipeView {
    name: spec.name.clone(),
    spec,
    warnings: vec![],
    actor,
    created_at: to_time(created_at),
    updated_at: to_time(updated_at),
  }))
}

fn save_in_db(
  c: &mut Connection,
  spec: &RecipeSpec,
  actor: Option<&str>,
  overwrite: bool,
  must_exist: bool,
) -> Result<RecipeView, ApiError> {
  let tx = c.transaction().map_err(sql_err)?;
  let existing_created: Option<i64> = tx
    .query_row(
      "SELECT created_at FROM recipes WHERE name = ?1",
      [&spec.name],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  if must_exist && existing_created.is_none() {
    return Err(recipe_not_found(&spec.name));
  }
  if !must_exist && !overwrite && existing_created.is_some() {
    return Err(recipe_conflict(&spec.name));
  }
  let now = now_ms();
  let created_at = existing_created.unwrap_or(now);
  let spec_json = serde_json::to_string(spec).map_err(json_err)?;
  let tags_json =
    serde_json::to_string(&spec.tags).map_err(json_err)?;
  tx.execute(
    "INSERT INTO recipes (name, title, description, spec, source_kind, tags, actor, created_at, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
     ON CONFLICT(name) DO UPDATE SET
       title = excluded.title,
       description = excluded.description,
       spec = excluded.spec,
       source_kind = excluded.source_kind,
       tags = excluded.tags,
       actor = excluded.actor,
       updated_at = excluded.updated_at",
    params![
      spec.name,
      spec.title,
      spec.description,
      spec_json,
      spec.source_kind(),
      tags_json,
      actor,
      created_at,
      now,
    ],
  )
  .map_err(sql_err)?;
  tx.commit().map_err(sql_err)?;
  Ok(RecipeView {
    name: spec.name.clone(),
    spec: spec.clone(),
    warnings: vec![],
    actor: actor.map(str::to_string),
    created_at: to_time(created_at),
    updated_at: to_time(now),
  })
}

pub(crate) fn load_search_rows(
  c: &Connection,
) -> Result<Vec<RecipeSearchRow>, ApiError> {
  let mut stmt = c
    .prepare("SELECT name, spec FROM recipes ORDER BY updated_at DESC, name ASC")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (name, raw) = row.map_err(sql_err)?;
    let Ok(spec) = serde_json::from_str::<RecipeSpec>(&raw) else {
      continue;
    };
    out.push(RecipeSearchRow {
      name,
      title: spec.title.clone(),
      description: spec.description.clone(),
      tags: spec.tags.iter().cloned().collect(),
      note: spec.note.clone(),
      image: spec.image_name().map(str::to_string),
    });
  }
  Ok(out)
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ListQuery>,
) -> ApiResult<Vec<RecipeSummary>> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  let limit = q.limit.unwrap_or(100).clamp(1, 200);
  let tag_filter = q
    .tag
    .as_deref()
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(str::to_ascii_lowercase);
  let query_filter = q
    .q
    .as_deref()
    .map(str::trim)
    .filter(|t| !t.is_empty())
    .map(str::to_ascii_lowercase);
  let rows = s
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT spec, created_at, updated_at
           FROM recipes ORDER BY updated_at DESC, name ASC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([], |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
          ))
        })
        .map_err(sql_err)?;
      let mut out = Vec::new();
      for row in iter {
        let (raw, created_at, updated_at) = row.map_err(sql_err)?;
        let spec: RecipeSpec =
          serde_json::from_str(&raw).map_err(json_err)?;
        if let Some(tag) = &tag_filter
          && !spec.tags.iter().any(|t| t.to_ascii_lowercase() == *tag)
        {
          continue;
        }
        if let Some(needle) = &query_filter {
          let hay = [
            spec.name.as_str(),
            spec.title.as_str(),
            spec.description.as_str(),
            spec.image_name().unwrap_or_default(),
            spec.note.as_str(),
          ];
          let matched = hay
            .iter()
            .any(|s| s.to_ascii_lowercase().contains(needle))
            || spec
              .tags
              .iter()
              .any(|t| t.to_ascii_lowercase().contains(needle));
          if !matched {
            continue;
          }
        }
        out.push(RecipeSummary {
          name: spec.name.clone(),
          title: spec.title.clone(),
          description: spec.description.clone(),
          source_kind: spec.source_kind().into(),
          image: spec.image_name().map(str::to_string),
          tags: spec.tags.clone(),
          var_count: spec.vars.len(),
          secret_count: spec.secrets.len(),
          has_route: !spec.routes.is_empty(),
          created_at: to_time(created_at),
          updated_at: to_time(updated_at),
        });
        if out.len() >= limit {
          break;
        }
      }
      Ok(out)
    })
    .await?;
  Ok(Json(rows))
}

pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<RecipeView> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  validate_name("配方", &name)?;
  let lookup = name.clone();
  let view = s
    .db
    .call(move |c| load_one(c, &lookup))
    .await?
    .ok_or_else(|| recipe_not_found(&name))?;
  Ok(Json(view))
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(mut req): Json<SaveRecipeRequest>,
) -> ApiResult<RecipeView> {
  auth.require(Perm::Apply)?;
  require_unscoped(&auth)?;
  let snap = snapshot::load_inner(&s.db).await?;
  validate_for_storage(&mut req.spec, &snap)?;
  let actor = (!auth.name.is_empty()).then(|| auth.name.clone());
  let spec = req.spec;
  let overwrite = req.overwrite;
  let view = s
    .db
    .call(move |c| {
      save_in_db(c, &spec, actor.as_deref(), overwrite, false)
    })
    .await?;
  audit.set_detail(format!("recipe={} save", view.name));
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
  Json(mut req): Json<SaveRecipeRequest>,
) -> ApiResult<RecipeView> {
  auth.require(Perm::Apply)?;
  require_unscoped(&auth)?;
  validate_name("配方", &name)?;
  if req.spec.name.trim() != name {
    return Err(
      ApiError::invalid(format!(
        "请求体配方名 '{}' 与路径 '{name}' 不一致",
        req.spec.name
      ))
      .into(),
    );
  }
  let snap = snapshot::load_inner(&s.db).await?;
  validate_for_storage(&mut req.spec, &snap)?;
  let actor = (!auth.name.is_empty()).then(|| auth.name.clone());
  let spec = req.spec;
  let view = s
    .db
    .call(move |c| save_in_db(c, &spec, actor.as_deref(), true, true))
    .await?;
  audit.set_detail(format!("recipe={} update", view.name));
  Ok(Json(view))
}

pub async fn delete(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  require_unscoped(&auth)?;
  validate_name("配方", &name)?;
  let target = name.clone();
  let deleted = s
    .db
    .call(move |c| {
      let n = c
        .execute("DELETE FROM recipes WHERE name = ?1", [&target])
        .map_err(sql_err)?;
      Ok(n)
    })
    .await?;
  if deleted == 0 {
    return Err(recipe_not_found(&name).into());
  }
  audit.set_detail(format!("recipe={name} delete"));
  Ok(Json(json!({ "ok": true, "name": name })))
}

pub async fn from_service(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(req): Json<ExtractRecipeRequest>,
) -> ApiResult<RecipeView> {
  if req.dry_run {
    auth.require(Perm::Read)?;
    audit.skip_record();
  } else {
    auth.require(Perm::Apply)?;
  }
  require_unscoped(&auth)?;
  let snap = snapshot::load_inner(&s.db).await?;
  let (mut spec, warnings) = extract::from_service(&snap, &req)?;
  validate_for_storage(&mut spec, &snap)?;
  if req.dry_run {
    let now = to_time(now_ms());
    return Ok(Json(RecipeView {
      name: spec.name.clone(),
      spec,
      warnings,
      actor: (!auth.name.is_empty()).then(|| auth.name.clone()),
      created_at: now,
      updated_at: now,
    }));
  }
  let actor = (!auth.name.is_empty()).then(|| auth.name.clone());
  let overwrite = req.overwrite;
  let mut view = s
    .db
    .call(move |c| {
      save_in_db(c, &spec, actor.as_deref(), overwrite, false)
    })
    .await?;
  view.warnings = warnings;
  audit.set_detail(format!(
    "recipe={} extract_from={}",
    view.name, req.service
  ));
  Ok(Json(view))
}

pub async fn deploy(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<DeployQuery>,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
  Json(req): Json<DeployRecipeRequest>,
) -> ApiResult<Plan> {
  deploy::run(s, auth, audit, name, q.brief(), req).await
}

pub(crate) fn normalize_extra_tags(
  raw: &[String],
) -> Result<BTreeSet<String>, ApiError> {
  let mut out = BTreeSet::new();
  for tag in raw {
    out.insert(crate::world::normalize_service_tag(tag)?.to_string());
  }
  Ok(out)
}
