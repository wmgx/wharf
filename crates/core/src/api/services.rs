use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, State},
};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  view::{DeploymentView, Perm, ServiceView},
};

use crate::{
  auth::Auth,
  db::{json_err, sql_err, to_time},
  snapshot,
  state::AppState,
  views,
};

use super::{ApiResult, BriefQuery};

// SERVICES

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct ServiceListQuery {
  pub(super) server: Option<String>,
  pub(super) tag: Option<String>,
  pub(super) group: Option<String>,
  pub(super) status: Option<String>,
  pub(super) no_backup: bool,
  pub(super) has_update: bool,
  #[serde(flatten)]
  pub(super) brief: BriefQuery,
}

const SERVICE_LIST_STATES: &[&str] = &[
  "running",
  "stopped",
  "restarting",
  "partial",
  "missing",
  "offline",
  "unknown",
  "unhealthy",
  "abnormal",
];

pub(super) fn matches_service(
  q: &ServiceListQuery,
  v: &ServiceView,
) -> bool {
  use wharf_api_types::view::{Actual, Health, Tone};
  q.server
    .as_ref()
    .is_none_or(|server| v.spec.server == *server)
    && q
      .tag
      .as_deref()
      .is_none_or(|tag| v.spec.tags.contains(tag.trim()))
    && q
      .group
      .as_deref()
      .map(str::trim)
      .filter(|g| !g.is_empty())
      .is_none_or(|group| v.spec.group.as_deref() == Some(group))
    && (!q.no_backup || v.spec.backup.is_none())
    && (!q.has_update || v.has_update)
    && q.status.as_deref().is_none_or(|status| {
      v.status.as_ref().is_some_and(|st| match status {
        "running" => st.actual == Actual::Running,
        "stopped" => st.actual == Actual::Stopped,
        "restarting" => st.actual == Actual::Restarting,
        "partial" => st.actual == Actual::Partial,
        "missing" => st.actual == Actual::Missing,
        "offline" => st.actual == Actual::Offline,
        "unknown" => st.actual == Actual::Unknown,
        "unhealthy" => st.health == Health::Unhealthy,
        "abnormal" => matches!(st.tone, Tone::Bad | Tone::Warn),
        _ => false,
      })
    })
}

pub(super) async fn list_services(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ServiceListQuery>,
) -> ApiResult<Vec<ServiceView>> {
  auth.require(Perm::Read)?;
  if let Some(tag) = &q.tag {
    crate::world::normalize_service_tag(tag)?;
  }
  if let Some(status) = q.status.as_deref()
    && !SERVICE_LIST_STATES.contains(&status)
  {
    return Err(
      ApiError::invalid(format!("未知服务状态：{status}"))
        .with_hint(format!(
          "可选状态：{}",
          SERVICE_LIST_STATES.join("、")
        ))
        .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let updates = crate::updates::current(&snap);
  let history = crate::data::history(&s.db).await?;
  let live = views::cached_live(&s, &snap.world).await;
  let deps = views::ServiceDeps::build(&snap.world);
  Ok(Json(
    snap
      .world
      .services
      .keys()
      .filter(|n| {
        auth
          .services
          .as_ref()
          .is_none_or(|allowed| allowed.contains(*n))
      })
      .filter_map(|n| {
        let mut view = views::service_view_with_deps(
          &s,
          &snap,
          &net,
          n,
          Some(&live),
          &history,
          Some(&deps),
        )?;
        view.has_update = updates
          .as_ref()
          .and_then(|u| u.services.get(n))
          .is_some_and(|check| check.newer || !check.tags.is_empty());
        if let Some(allowed) = &auth.services {
          crate::scope_filter::filter_service_links(
            allowed, &mut view,
          );
        }
        wharf_api_types::filter_note(
          &mut view.note,
          &mut view.has_sealed_note,
          auth.human,
        );
        if q.brief.brief() {
          views::compact_service(&mut view);
        }
        Some(view)
      })
      .filter(|v| matches_service(&q, v))
      .collect(),
  ))
}

pub(crate) fn service_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("服务 {name} 不存在"))
    .suggest("wharf service list")
}

#[derive(Default, Deserialize)]
pub(super) struct ServiceQuery {
  #[serde(default)]
  pub(super) reveal: bool,
}

pub(super) async fn show_service(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<ServiceQuery>,
) -> ApiResult<ServiceView> {
  auth.require(Perm::Read)?;
  if query.reveal {
    auth.require(Perm::Apply)?;
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let history = crate::data::history(&s.db).await?;
  let live = views::cached_live(&s, &snap.world).await;
  let mut view = views::service_view(
    &s,
    &snap,
    &net,
    &name,
    Some(&live),
    &history,
  )
  .ok_or_else(|| service_not_found(&name))?;
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_service_links(allowed, &mut view);
  }
  if query.reveal {
    view.heartbeat = crate::service_monitor::heartbeat::view(
      &snap,
      &name,
      net.heartbeat_url.as_deref(),
      true,
    );
  }
  wharf_api_types::filter_note(
    &mut view.note,
    &mut view.has_sealed_note,
    auth.human,
  );
  Ok(Json(view))
}

#[derive(Deserialize)]
pub(super) struct HeartbeatReportsQuery {
  limit: Option<u32>,
}

pub(super) async fn heartbeat_reports(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<HeartbeatReportsQuery>,
) -> ApiResult<
  Vec<wharf_api_types::service_checks::HeartbeatReportView>,
> {
  auth.require(Perm::Read)?;
  let reports = s.db.call(move |c| {
    let exists: bool = c.query_row(
      "SELECT EXISTS(SELECT 1 FROM resources WHERE kind = 'service' AND name = ?1)",
      [&name], |row| row.get(0),
    ).map_err(crate::db::sql_err)?;
    if !exists {
      return Err(service_not_found(&name));
    }
    crate::service_monitor::heartbeat::reports(c, &name, q.limit.unwrap_or(20))
  }).await?;
  Ok(Json(reports))
}

pub(crate) async fn deployments(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Vec<DeploymentView>> {
  auth.require(Perm::Read)?;
  let rows = s
    .db
    .call(move |c| {
      let instance_id: String = c.query_row(
        "SELECT json_extract(meta, '$.instance_id') FROM resources WHERE kind = 'service' AND name = ?1",
        [&name], |r| r.get(0),
      ).optional().map_err(sql_err)?.ok_or_else(|| service_not_found(&name))?;
      let mut stmt = c
        .prepare(
          "SELECT id, service, server, run_id, compose, images, created_at, spec, hash, commit_sha, started, original_service FROM deployments
           WHERE service = ?1 AND instance_id = ?2 ORDER BY id DESC LIMIT 50",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![name, instance_id], |r| {
          Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, String>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, bool>(10)?,
            r.get::<_, Option<String>>(11)?,
          ))
        })
        .map_err(sql_err)?;
      rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  let mut out = Vec::new();
  for (
    id,
    service,
    server,
    run_id,
    compose,
    images,
    created,
    spec,
    hash,
    commit,
    started,
    original_service,
  ) in rows
  {
    let mut images: Vec<wharf_api_types::agent::ImageInfo> =
      serde_json::from_str(&images).map_err(json_err)?;
    wharf_api_types::agent::normalize_image_digests(&mut images);
    out.push(DeploymentView {
      started,
      original_service,
      id,
      service,
      server,
      run_id,
      compose: crate::log_redact::redact_text(&compose),
      images,
      spec: spec.and_then(|s| serde_json::from_str(&s).ok()).map(
        |spec| {
          let mut spec =
            crate::service_monitor::heartbeat::redact(&spec);
          if let Some(allowed) = &auth.services {
            crate::scope_filter::filter_service_spec_links(
              allowed, &mut spec,
            );
          }
          spec
        },
      ),
      hash,
      created_at: to_time(created),
      commit,
    });
  }
  Ok(Json(out))
}
