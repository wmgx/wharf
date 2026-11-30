//! 公共服务底座：提供方存储、只读查询、CRUD 与引用汇总。
//!
//! 公共服务登记在独立表 `public_services` 与 `public_service_bindings`，不改存量
//! `ServiceSpec` hash；所有写路由由全局 `core_move` 写闸门保护，GET 路由严格纯只读。

mod bindings;
mod exec;
pub mod llm;
pub mod postgres;
pub mod redis;
pub mod s3;
mod s3_sigv4;
pub mod smtp;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_p29_5;
#[cfg(test)]
mod tests_s3;
#[cfg(test)]
mod tests_usage;
mod usage;

use std::{collections::BTreeMap, sync::Arc};

use axum::{
  Json,
  extract::{Extension, Path, Query, State},
};
use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  public_service::{
    PUBSVC_SECRET_PREFIX, PublicServiceBindingView,
    PublicServiceConfig, PublicServiceKind, PublicServiceSource,
    PublicServiceSummary, PublicServiceView,
    SavePublicServiceRequest,
  },
  validate_name,
  view::Perm,
};

#[cfg(test)]
pub(crate) use bindings::BriefQuery;
pub(crate) use bindings::revoke_binding_step;
pub use bindings::{bind, list_bindings, unbind};
pub use usage::{USAGE_MIGRATION, get_provider_usage, get_usage};

use crate::{
  api::{ApiResult, check_secret_name, service_not_found},
  audit::AuditSlot,
  auth::Auth,
  db::{now_ms, sql_err},
  secret_policy,
  snapshot::{self, Snapshot},
  state::AppState,
};

pub const SECRET_PREFIX: &str = PUBSVC_SECRET_PREFIX;

pub const MIGRATION: &str = r#"
CREATE TABLE public_services (
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('smtp', 's3')),
  source_kind TEXT NOT NULL CHECK (source_kind IN ('service', 'external')),
  service_name TEXT,
  port TEXT,
  config TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX public_services_service_idx ON public_services (service_name);

CREATE TABLE public_service_bindings (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL REFERENCES public_services(name) ON DELETE RESTRICT,
  service TEXT NOT NULL,
  kind TEXT NOT NULL,
  config TEXT NOT NULL,
  secrets TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (provider, service)
);
CREATE INDEX public_service_bindings_service_idx ON public_service_bindings (service);
"#;

#[derive(Debug, Clone)]
pub struct PublicServiceRow {
  pub name: String,
  pub kind: PublicServiceKind,
  pub source: PublicServiceSource,
  pub config: PublicServiceConfig,
  pub note: String,
  pub created_at: i64,
  pub updated_at: i64,
}

impl PublicServiceRow {
  pub fn service_name(&self) -> Option<&str> {
    match &self.source {
      PublicServiceSource::Service { service, .. } => {
        Some(service.as_str())
      }
      PublicServiceSource::External => None,
    }
  }
}

#[derive(Debug, Clone)]
pub struct PublicServiceBindingRow {
  pub id: String,
  pub provider: String,
  pub service: String,
  pub kind: PublicServiceKind,
  pub config: Value,
  pub secrets: Vec<String>,
  pub created_at: i64,
  pub updated_at: i64,
}

impl PublicServiceBindingRow {
  pub fn resource_label(&self) -> Option<String> {
    match self.kind {
      PublicServiceKind::Smtp => self
        .config
        .get("from")
        .and_then(Value::as_str)
        .map(str::to_string),
      PublicServiceKind::S3 => self
        .config
        .get("bucket")
        .and_then(Value::as_str)
        .map(str::to_string),
      PublicServiceKind::Postgres => self
        .config
        .get("database")
        .and_then(Value::as_str)
        .map(str::to_string),
      PublicServiceKind::Redis => self
        .config
        .get("key_prefix")
        .and_then(Value::as_str)
        .map(str::to_string),
      PublicServiceKind::Llm => self
        .config
        .get("key_alias")
        .and_then(Value::as_str)
        .map(str::to_string),
    }
  }

  pub fn credential_mode(&self) -> String {
    self
      .config
      .get("credential_mode")
      .and_then(Value::as_str)
      .unwrap_or("unknown")
      .to_string()
  }

  pub fn env_vars(&self) -> BTreeMap<String, String> {
    self
      .config
      .get("env_vars")
      .and_then(|v| serde_json::from_value(v.clone()).ok())
      .unwrap_or_default()
  }

  pub fn to_view(&self) -> PublicServiceBindingView {
    let env_vars = self.env_vars();
    let env_keys = env_vars.keys().cloned().collect();
    PublicServiceBindingView {
      id: self.id.clone(),
      provider: self.provider.clone(),
      service: self.service.clone(),
      kind: self.kind,
      resource: self.resource_label(),
      credential_mode: self.credential_mode(),
      secrets: self.secrets.clone(),
      env_keys,
      env_vars,
      created_at: to_time(self.created_at),
      updated_at: to_time(self.updated_at),
    }
  }
}

pub(super) fn to_time(ms: i64) -> DateTime<Utc> {
  Utc
    .timestamp_millis_opt(ms)
    .single()
    .unwrap_or_else(Utc::now)
}

pub(crate) fn require_unscoped(auth: &Auth) -> Result<(), ApiError> {
  if auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "公共服务管理需要不限服务范围的全局令牌",
      )
      .with_hint(
        "请使用不带 --services 限制的访问令牌执行 wharf pubsvc",
      ),
    );
  }
  Ok(())
}

fn parse_provider_row(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<PublicServiceRow, ApiError>> {
  let name: String = r.get(0)?;
  let kind_raw: String = r.get(1)?;
  let source_kind: String = r.get(2)?;
  let service_name: Option<String> = r.get(3)?;
  let port: Option<String> = r.get(4)?;
  let config_raw: String = r.get(5)?;
  let note: String = r.get(6)?;
  let created_at: i64 = r.get(7)?;
  let updated_at: i64 = r.get(8)?;
  Ok((|| {
    let kind =
      PublicServiceKind::parse(&kind_raw).ok_or_else(|| {
        ApiError::internal(format!("未知公共服务类型 {kind_raw}"))
      })?;
    let source = match source_kind.as_str() {
      "service" => PublicServiceSource::Service {
        service: service_name.unwrap_or_default(),
        port,
      },
      _ => PublicServiceSource::External,
    };
    let config: PublicServiceConfig =
      serde_json::from_str(&config_raw).map_err(|e| {
        ApiError::internal(format!("公共服务配置损坏：{e}"))
      })?;
    Ok(PublicServiceRow {
      name,
      kind,
      source,
      config,
      note,
      created_at,
      updated_at,
    })
  })())
}

pub fn load_providers(
  conn: &Connection,
) -> Result<BTreeMap<String, PublicServiceRow>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT name, kind, source_kind, service_name, port, config, note, created_at, updated_at
       FROM public_services ORDER BY name",
    )
    .map_err(sql_err)?;
  let rows =
    stmt.query_map([], parse_provider_row).map_err(sql_err)?;
  let mut out = BTreeMap::new();
  for row in rows {
    let parsed = row.map_err(sql_err)??;
    out.insert(parsed.name.clone(), parsed);
  }
  Ok(out)
}

pub fn load_bindings(
  conn: &Connection,
) -> Result<Vec<PublicServiceBindingRow>, ApiError> {
  let mut stmt = conn
    .prepare(
      "SELECT id, provider, service, kind, config, secrets, created_at, updated_at
       FROM public_service_bindings ORDER BY provider, service",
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
        r.get::<_, String>(5)?,
        r.get::<_, i64>(6)?,
        r.get::<_, i64>(7)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (
      id,
      provider,
      service,
      kind_raw,
      cfg_raw,
      sec_raw,
      created,
      updated,
    ) = row.map_err(sql_err)?;
    let kind =
      PublicServiceKind::parse(&kind_raw).ok_or_else(|| {
        ApiError::internal(format!("未知公共服务绑定类型 {kind_raw}"))
      })?;
    let config: Value =
      serde_json::from_str(&cfg_raw).unwrap_or(json!({}));
    let secrets: Vec<String> =
      serde_json::from_str(&sec_raw).unwrap_or_default();
    out.push(PublicServiceBindingRow {
      id,
      provider,
      service,
      kind,
      config,
      secrets,
      created_at: created,
      updated_at: updated,
    });
  }
  Ok(out)
}

/// 供 `api.rs::read_secret_views` 汇报提供方引用的管理员密钥（防止被 `secret unused` 误判）。
pub fn all_secret_refs(
  conn: &Connection,
) -> Result<BTreeMap<String, Vec<String>>, ApiError> {
  let providers = load_providers(conn)?;
  let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
  for (name, row) in providers {
    for secret in row.config.secret_refs() {
      out
        .entry(secret.to_string())
        .or_default()
        .push(name.clone());
    }
  }
  Ok(out)
}

/// 某个密钥在公共服务模块中的引用位置：提供方列表与绑定 `(provider, service)` 列表。
pub struct PublicServiceSecretRefs {
  pub providers: Vec<String>,
  pub bindings: Vec<(String, String)>,
}

/// 供 `catalog::refs` 查询某个密钥被哪些公共服务提供方或绑定引用。
pub fn secret_refs(
  conn: &Connection,
  secret: &str,
) -> Result<PublicServiceSecretRefs, ApiError> {
  let providers = load_providers(conn)?;
  let mut prov_hits = Vec::new();
  for (name, row) in providers {
    if row.config.secret_refs().contains(&secret) {
      prov_hits.push(name);
    }
  }
  let bindings = load_bindings(conn)?;
  let bind_hits = bindings
    .into_iter()
    .filter(|b| b.secrets.iter().any(|s| s == secret))
    .map(|b| (b.provider, b.service))
    .collect();
  Ok(PublicServiceSecretRefs {
    providers: prov_hits,
    bindings: bind_hits,
  })
}

#[derive(Default, Deserialize)]
pub struct ListQuery {
  pub kind: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct DryRunQuery {
  #[serde(default)]
  pub dry_run: bool,
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ListQuery>,
) -> ApiResult<Vec<PublicServiceSummary>> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  let kind_filter = match q
    .kind
    .as_deref()
    .map(str::trim)
    .filter(|k| !k.is_empty())
  {
    Some(raw) => {
      Some(PublicServiceKind::parse(raw).ok_or_else(|| {
        ApiError::invalid(format!(
          "不支持的公共服务类型 {raw}（支持 smtp、s3、postgres、redis、llm）"
        ))
      })?)
    }
    None => None,
  };
  let (providers, bindings) = s
    .db
    .call(|c| Ok((load_providers(c)?, load_bindings(c)?)))
    .await?;
  let mut counts: BTreeMap<String, usize> = BTreeMap::new();
  for b in bindings {
    *counts.entry(b.provider).or_default() += 1;
  }
  let list = providers
    .into_values()
    .filter(|row| kind_filter.is_none_or(|k| row.kind == k))
    .map(|row| PublicServiceSummary {
      binding_count: counts.get(&row.name).copied().unwrap_or(0),
      name: row.name,
      kind: row.kind,
      source: row.source,
      note: row.note,
      created_at: to_time(row.created_at),
      updated_at: to_time(row.updated_at),
    })
    .collect();
  Ok(Json(list))
}

pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<PublicServiceView> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  validate_name("公共服务", &name)?;
  let (row, bindings) = s
    .db
    .call(move |c| {
      let providers = load_providers(c)?;
      let row = providers.get(&name).cloned().ok_or_else(|| {
        ApiError::not_found(format!("公共服务 {name} 不存在"))
      })?;
      let bindings: Vec<_> = load_bindings(c)?
        .into_iter()
        .filter(|b| b.provider == name)
        .map(|b| b.to_view())
        .collect();
      Ok((row, bindings))
    })
    .await?;
  Ok(Json(PublicServiceView {
    name: row.name,
    kind: row.kind,
    source: row.source,
    config: row.config,
    note: row.note,
    bindings,
    dry_run: false,
    created_at: to_time(row.created_at),
    updated_at: to_time(row.updated_at),
  }))
}

fn validate_provider_refs(
  snap: &Snapshot,
  req: &SavePublicServiceRequest,
) -> Result<(), ApiError> {
  if let PublicServiceSource::Service { service, port } = &req.source
  {
    let row = snap
      .world
      .services
      .get(service)
      .ok_or_else(|| service_not_found(service))?;
    if let Some(p) = port
      && !row.spec.ports.iter().any(|x| &x.name == p)
    {
      return Err(ApiError::invalid(format!(
        "服务 {service} 未声明端口 {p}"
      )));
    }
  }
  for secret in req.config.secret_refs() {
    check_secret_name(secret)?;
    secret_policy::refuse_managed(secret)?;
    secret_policy::reject_system_secret(secret, "公共服务")?;
    if !snap.secrets.contains_key(secret) {
      return Err(
        ApiError::invalid(format!(
          "公共服务引用的密钥 {secret} 不存在"
        ))
        .with_hint(format!(
          "先用 wharf secret set {secret} 创建密钥"
        )),
      );
    }
  }
  Ok(())
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Json(mut req): Json<SavePublicServiceRequest>,
) -> ApiResult<PublicServiceView> {
  require_unscoped(&auth)?;
  if req.dry_run {
    auth.require(Perm::Read)?;
  } else {
    auth.require(Perm::Admin)?;
  }
  req.validate_and_normalize()?;
  let snap = snapshot::load_inner(&s.db).await?;
  validate_provider_refs(&snap, &req)?;
  if snap.public_services.contains_key(&req.name) {
    return Err(
      ApiError::new(
        ErrorCode::AlreadyExists,
        format!("公共服务 {} 已存在", req.name),
      )
      .with_hint(format!(
        "如需修改请用 wharf pubsvc edit {}",
        req.name
      ))
      .into(),
    );
  }
  let now = now_ms();
  let view = PublicServiceView {
    name: req.name.clone(),
    kind: req.config.kind(),
    source: req.source.clone(),
    config: req.config.clone(),
    note: req.note.clone(),
    bindings: vec![],
    dry_run: req.dry_run,
    created_at: to_time(now),
    updated_at: to_time(now),
  };
  if req.dry_run {
    return Ok(Json(view));
  }
  let (source_kind, service_name, port) = match &req.source {
    PublicServiceSource::Service { service, port } => {
      ("service", Some(service.clone()), port.clone())
    }
    PublicServiceSource::External => ("external", None, None),
  };
  let cfg_json = serde_json::to_string(&req.config).map_err(|e| {
    ApiError::internal(format!("序列化配置失败：{e}"))
  })?;
  let name = req.name.clone();
  let kind_str = req.config.kind().as_str().to_string();
  let note = req.note.clone();
  s.db
    .call(move |c| {
      c.execute(
        "INSERT INTO public_services (name, kind, source_kind, service_name, port, config, note, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
        params![name, kind_str, source_kind, service_name, port, cfg_json, note, now],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("pubsvc={} add", view.name));
  Ok(Json(view))
}

pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(path_name): Path<String>,
  Json(mut req): Json<SavePublicServiceRequest>,
) -> ApiResult<PublicServiceView> {
  require_unscoped(&auth)?;
  if req.dry_run {
    auth.require(Perm::Read)?;
  } else {
    auth.require(Perm::Admin)?;
  }
  validate_name("公共服务", &path_name)?;
  req.name = path_name.clone();
  req.validate_and_normalize()?;
  let snap = snapshot::load_inner(&s.db).await?;
  let existing =
    snap.public_services.get(&path_name).ok_or_else(|| {
      ApiError::not_found(format!("公共服务 {path_name} 不存在"))
    })?;
  if existing.kind != req.config.kind() {
    return Err(
      ApiError::invalid(format!(
        "不能修改已有公共服务 {path_name} 的类型（当前为 {}）",
        existing.kind.as_str()
      ))
      .into(),
    );
  }
  validate_provider_refs(&snap, &req)?;
  let now = now_ms();
  let bindings: Vec<_> = snap
    .public_service_bindings
    .iter()
    .filter(|b| b.provider == path_name)
    .map(PublicServiceBindingRow::to_view)
    .collect();
  let view = PublicServiceView {
    name: req.name.clone(),
    kind: req.config.kind(),
    source: req.source.clone(),
    config: req.config.clone(),
    note: req.note.clone(),
    bindings,
    dry_run: req.dry_run,
    created_at: to_time(existing.created_at),
    updated_at: to_time(now),
  };
  if req.dry_run {
    return Ok(Json(view));
  }
  let (source_kind, service_name, port) = match &req.source {
    PublicServiceSource::Service { service, port } => {
      ("service", Some(service.clone()), port.clone())
    }
    PublicServiceSource::External => ("external", None, None),
  };
  let cfg_json = serde_json::to_string(&req.config).map_err(|e| {
    ApiError::internal(format!("序列化配置失败：{e}"))
  })?;
  let note = req.note.clone();
  s.db
    .call(move |c| {
      c.execute(
        "UPDATE public_services
         SET source_kind = ?2, service_name = ?3, port = ?4, config = ?5, note = ?6, updated_at = ?7
         WHERE name = ?1",
        params![path_name, source_kind, service_name, port, cfg_json, note, now],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("pubsvc={} edit", view.name));
  Ok(Json(view))
}

pub async fn delete(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(name): Path<String>,
  Query(q): Query<DryRunQuery>,
) -> ApiResult<Value> {
  require_unscoped(&auth)?;
  if q.dry_run {
    auth.require(Perm::Read)?;
  } else {
    auth.require(Perm::Admin)?;
  }
  validate_name("公共服务", &name)?;
  let snap = snapshot::load_inner(&s.db).await?;
  if !snap.public_services.contains_key(&name) {
    return Err(
      ApiError::not_found(format!("公共服务 {name} 不存在")).into(),
    );
  }
  let bound: Vec<_> = snap
    .public_service_bindings
    .iter()
    .filter(|b| b.provider == name)
    .map(|b| b.service.clone())
    .collect();
  if !bound.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "公共服务 {name} 仍有 {} 个已绑定应用：{}",
          bound.len(),
          bound.join("、")
        ),
      )
      .with_hint(format!(
        "请先用 wharf pubsvc unbind {name} <服务名> 解除全部绑定，再删除公共服务"
      ))
      .into(),
    );
  }
  if q.dry_run {
    return Ok(Json(
      json!({ "name": name, "removed": false, "dry_run": true }),
    ));
  }
  let del_name = name.clone();
  s.db
    .call(move |c| {
      c.execute(
        "DELETE FROM public_services WHERE name = ?1",
        [del_name],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  audit.set_detail(format!("pubsvc={name} delete"));
  Ok(Json(
    json!({ "name": name, "removed": true, "dry_run": false }),
  ))
}
