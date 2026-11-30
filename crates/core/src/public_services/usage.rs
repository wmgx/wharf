//! 公共服务用量采集与缓存查询（`GET /api/public-services/usage`）。
//!
//! 严格遵守控制面换机 M4 规则：写缓存前先获取
//! `state.core_move.background_write("采集公共服务用量")`，拿不到写许可时跳过写库只读返回。

use std::{collections::BTreeMap, sync::Arc};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use chrono::Utc;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  public_service::{
    PublicServiceConfig, PublicServiceKind, PublicServiceUsageItem,
    PublicServiceUsageReport,
  },
  validate_name,
  view::Perm,
};

use super::{
  PublicServiceBindingRow, PublicServiceRow, llm, postgres, redis,
  require_unscoped, s3, to_time,
};
use crate::{
  api::ApiResult,
  auth::Auth,
  db::{Db, now_ms, sql_err},
  snapshot::{self, Snapshot},
  state::AppState,
};

/// 放开 public_services.kind 的旧 CHECK 约束（允许 postgres/redis/llm）并新增用量缓存表。
///
/// `Db::init` 在开启 `PRAGMA foreign_keys = ON` 的事务内执行迁移，重建 `public_services` 前
/// 先把 `public_service_bindings` 暂存到同库过渡表再原样还原，避免外键拦截且不丢失既有绑定。
pub const USAGE_MIGRATION: &str = r#"
CREATE TABLE public_service_bindings_backup AS
SELECT id, provider, service, kind, config, secrets, created_at, updated_at
FROM public_service_bindings;
DROP TABLE public_service_bindings;

CREATE TABLE public_services_new (
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  source_kind TEXT NOT NULL CHECK (source_kind IN ('service', 'external')),
  service_name TEXT,
  port TEXT,
  config TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO public_services_new (
  name, kind, source_kind, service_name, port, config, note, created_at, updated_at
)
SELECT
  name, kind, source_kind, service_name, port, config, note, created_at, updated_at
FROM public_services;
DROP TABLE public_services;
ALTER TABLE public_services_new RENAME TO public_services;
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
INSERT INTO public_service_bindings (
  id, provider, service, kind, config, secrets, created_at, updated_at
)
SELECT
  id, provider, service, kind, config, secrets, created_at, updated_at
FROM public_service_bindings_backup;
DROP TABLE public_service_bindings_backup;
CREATE INDEX public_service_bindings_service_idx ON public_service_bindings (service);

CREATE TABLE public_service_usage_cache (
  provider TEXT NOT NULL,
  service TEXT NOT NULL,
  kind TEXT NOT NULL,
  resource TEXT,
  metrics TEXT NOT NULL,
  error TEXT,
  collected_at INTEGER NOT NULL,
  PRIMARY KEY (provider, service)
);
"#;

#[derive(Default, Deserialize)]
pub struct UsageQuery {
  pub provider: Option<String>,
  pub service: Option<String>,
  #[serde(default)]
  pub cached: bool,
}

#[derive(Default, Deserialize)]
pub struct ProviderUsageQuery {
  pub service: Option<String>,
  #[serde(default)]
  pub cached: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CachedMetrics {
  #[serde(default)]
  bytes: Option<u64>,
  #[serde(default)]
  objects: Option<u64>,
  #[serde(default)]
  connections: Option<u64>,
  #[serde(default)]
  requests: Option<u64>,
  #[serde(default)]
  spend_usd: Option<f64>,
  #[serde(default)]
  budget_usd: Option<f64>,
  #[serde(default)]
  note: Option<String>,
}

fn load_cached_usage(
  conn: &Connection,
) -> Result<
  BTreeMap<(String, String), PublicServiceUsageItem>,
  ApiError,
> {
  let mut stmt = conn
    .prepare(
      "SELECT provider, service, kind, resource, metrics, error, collected_at
       FROM public_service_usage_cache
       ORDER BY provider, service",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, Option<String>>(3)?,
        r.get::<_, String>(4)?,
        r.get::<_, Option<String>>(5)?,
        r.get::<_, i64>(6)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = BTreeMap::new();
  for row in rows {
    let (
      provider,
      service,
      kind_raw,
      resource,
      metrics_raw,
      error,
      collected_at,
    ) = row.map_err(sql_err)?;
    let Some(kind) = PublicServiceKind::parse(&kind_raw) else {
      continue;
    };
    let m: CachedMetrics =
      serde_json::from_str(&metrics_raw).unwrap_or_default();
    out.insert(
      (provider.clone(), service.clone()),
      PublicServiceUsageItem {
        provider,
        service,
        kind,
        resource,
        collected_at: to_time(collected_at),
        cached: true,
        bytes: m.bytes,
        objects: m.objects,
        connections: m.connections,
        requests: m.requests,
        spend_usd: m.spend_usd,
        budget_usd: m.budget_usd,
        note: m.note,
        error,
      },
    );
  }
  Ok(out)
}

async fn save_usage_cache(
  db: &Db,
  items: &[PublicServiceUsageItem],
) -> Result<(), ApiError> {
  let rows: Vec<_> = items
    .iter()
    .map(|it| {
      let metrics = serde_json::to_string(&CachedMetrics {
        bytes: it.bytes,
        objects: it.objects,
        connections: it.connections,
        requests: it.requests,
        spend_usd: it.spend_usd,
        budget_usd: it.budget_usd,
        note: it.note.clone(),
      })
      .unwrap_or_else(|_| "{}".into());
      (
        it.provider.clone(),
        it.service.clone(),
        it.kind.as_str().to_string(),
        it.resource.clone(),
        metrics,
        it.error.clone(),
        it.collected_at.timestamp_millis(),
      )
    })
    .collect();
  db.call(move |c| {
    let tx = c.transaction().map_err(sql_err)?;
    for (provider, service, kind, resource, metrics, error, at) in rows
    {
      tx.execute(
        "INSERT INTO public_service_usage_cache
           (provider, service, kind, resource, metrics, error, collected_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(provider, service) DO UPDATE SET
           kind = excluded.kind,
           resource = excluded.resource,
           metrics = excluded.metrics,
           error = excluded.error,
           collected_at = excluded.collected_at",
        params![provider, service, kind, resource, metrics, error, at],
      )
      .map_err(sql_err)?;
    }
    tx.commit().map_err(sql_err)?;
    Ok(())
  })
  .await
}

async fn collect_binding_usage(
  state: &AppState,
  snap: &Snapshot,
  provider: &PublicServiceRow,
  binding: &PublicServiceBindingRow,
  cancel: &CancellationToken,
) -> PublicServiceUsageItem {
  let collected_at = Utc::now();
  let mut item = PublicServiceUsageItem {
    provider: binding.provider.clone(),
    service: binding.service.clone(),
    kind: binding.kind,
    resource: binding.resource_label(),
    collected_at,
    cached: false,
    bytes: None,
    objects: None,
    connections: None,
    requests: None,
    spend_usd: None,
    budget_usd: None,
    note: None,
    error: None,
  };
  match &provider.config {
    PublicServiceConfig::Smtp(_) => {
      item.note = Some("SMTP 公共服务不采集存储或调用用量".into());
    }
    PublicServiceConfig::S3(cfg) => {
      let data: s3::S3BindingData =
        serde_json::from_value(binding.config.clone())
          .unwrap_or_default();
      match s3::collect_usage(
        &provider.source,
        cfg,
        &data,
        &binding.secrets,
        snap,
        cancel,
      )
      .await
      {
        Ok(u) => {
          item.bytes = Some(u.bytes);
          item.objects = Some(u.objects);
          if u.truncated {
            item.note =
              Some("S3 桶对象超过分页上限，统计结果已截断".into());
          }
        }
        Err(e) => item.error = Some(e.message),
      }
    }
    PublicServiceConfig::Postgres(cfg) => {
      let data: postgres::PostgresBindingData =
        serde_json::from_value(binding.config.clone())
          .unwrap_or_default();
      match postgres::collect_usage(
        state, snap, provider, cfg, &data, cancel,
      )
      .await
      {
        Ok(u) => {
          item.bytes = Some(u.bytes);
          item.connections = Some(u.connections);
          item.objects = u.tables;
        }
        Err(e) => item.error = Some(e.message),
      }
    }
    PublicServiceConfig::Redis(cfg) => {
      let data: redis::RedisBindingData =
        serde_json::from_value(binding.config.clone())
          .unwrap_or_default();
      match redis::collect_usage(
        state, snap, provider, cfg, &data, cancel,
      )
      .await
      {
        Ok(u) => {
          item.bytes = u.used_memory_bytes;
          item.objects = Some(u.key_count);
          item.connections = u.connections;
          if u.truncated {
            item.note =
              Some("Redis 键数量超过 10000，统计结果已截断".into());
          }
        }
        Err(e) => item.error = Some(e.message),
      }
    }
    PublicServiceConfig::Llm(cfg) => {
      let data: llm::LlmBindingData =
        serde_json::from_value(binding.config.clone())
          .unwrap_or_default();
      match llm::collect_usage(snap, provider, cfg, &data, cancel)
        .await
      {
        Ok(u) => {
          item.spend_usd = u.spend_usd;
          item.budget_usd = u.budget_usd;
          item.requests = u.requests;
        }
        Err(e) => item.error = Some(e.message),
      }
    }
  }
  item
}

async fn query_usage_inner(
  s: &Arc<AppState>,
  provider_filter: Option<&str>,
  service_filter: Option<&str>,
  cached_only: bool,
) -> Result<PublicServiceUsageReport, ApiError> {
  if let Some(p) = provider_filter {
    validate_name("公共服务", p)?;
  }
  if let Some(svc) = service_filter {
    validate_name("服务", svc)?;
  }
  let snap = snapshot::load_inner(&s.db).await?;
  if let Some(p) = provider_filter
    && !snap.public_services.contains_key(p)
  {
    return Err(ApiError::not_found(format!("公共服务 {p} 不存在")));
  }

  let matched: Vec<_> = snap
    .public_service_bindings
    .iter()
    .filter(|b| {
      provider_filter.is_none_or(|p| b.provider == p)
        && service_filter.is_none_or(|svc| b.service == svc)
    })
    .collect();

  let now = to_time(now_ms());
  if cached_only {
    let cache = s.db.call(|c| load_cached_usage(c)).await?;
    let items = matched
      .into_iter()
      .map(|b| {
        cache
          .get(&(b.provider.clone(), b.service.clone()))
          .cloned()
          .unwrap_or_else(|| PublicServiceUsageItem {
            provider: b.provider.clone(),
            service: b.service.clone(),
            kind: b.kind,
            resource: b.resource_label(),
            collected_at: now,
            cached: true,
            bytes: None,
            objects: None,
            connections: None,
            requests: None,
            spend_usd: None,
            budget_usd: None,
            note: Some(
              "尚无缓存记录，请不带 --cached 采集一次".into(),
            ),
            error: None,
          })
      })
      .collect();
    return Ok(PublicServiceUsageReport {
      items,
      collected_at: now,
      cache_updated: false,
    });
  }

  let cancel = CancellationToken::new();
  let mut items = Vec::with_capacity(matched.len());
  for b in matched {
    if let Some(provider) = snap.public_services.get(&b.provider) {
      items.push(
        collect_binding_usage(s, &snap, provider, b, &cancel).await,
      );
    }
  }

  // 控制面换机 M4 规矩：GET 顺带刷新缓存必须先拿 background_write，拿不到时只读返回不写库。
  let cache_updated = if !items.is_empty()
    && let Some(_write) =
      s.core_move.background_write("采集公共服务用量")
  {
    save_usage_cache(&s.db, &items).await.is_ok()
  } else {
    false
  };

  Ok(PublicServiceUsageReport {
    items,
    collected_at: Utc::now(),
    cache_updated,
  })
}

pub async fn get_usage(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<UsageQuery>,
) -> ApiResult<PublicServiceUsageReport> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  let report = query_usage_inner(
    &s,
    q.provider
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty()),
    q.service
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty()),
    q.cached,
  )
  .await?;
  Ok(Json(report))
}

pub async fn get_provider_usage(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<ProviderUsageQuery>,
) -> ApiResult<PublicServiceUsageReport> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  let report = query_usage_inner(
    &s,
    Some(name.as_str()),
    q.service
      .as_deref()
      .map(str::trim)
      .filter(|v| !v.is_empty()),
    q.cached,
  )
  .await?;
  Ok(Json(report))
}
