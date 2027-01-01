use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, RawQuery, State},
};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  view::{GatewayView, Perm, RouteView},
};

use crate::{
  auth::Auth, snapshot, state::AppState, views,
  world::gateway_project,
};

use super::{
  ApiResult,
  logs::{LogsQuery, project_logs},
};

// GATEWAYS

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct GatewayListQuery {
  server: Option<String>,
  kind: Option<String>,
}

pub(super) async fn list_gateways(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<GatewayListQuery>,
) -> ApiResult<Vec<GatewayView>> {
  auth.require(Perm::Read)?;
  if q.kind.as_deref().is_some_and(|kind| {
    !matches!(kind, "caddy" | "cloudflare_tunnel")
  }) {
    return Err(
      ApiError::invalid("网关类型须为 caddy 或 cloudflare_tunnel")
        .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let live = views::cached_live(&s, &snap.world).await;
  Ok(Json(
    snap
      .world
      .gateways
      .keys()
      .filter_map(|n| {
        views::gateway_view(&snap, &net, n, Some(&live))
      })
      .filter(|v| {
        q.server
          .as_ref()
          .is_none_or(|server| v.spec.server == *server)
          && q
            .kind
            .as_deref()
            .is_none_or(|kind| v.spec.kind.as_str() == kind)
      })
      .collect(),
  ))
}

pub(crate) fn gateway_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("网关 {name} 不存在"))
    .suggest("wharf gateway list")
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct GatewayQuery {
  refresh: bool,
  tag: Option<String>,
}

pub(super) async fn show_gateway(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<GatewayQuery>,
) -> ApiResult<GatewayView> {
  auth.require(Perm::Read)?;
  let refresh = q.refresh || q.tag.is_some();
  if refresh {
    auth.require(Perm::Plan)?;
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let live = views::cached_live(&s, &snap.world).await;
  let mut gateway =
    views::gateway_view(&snap, &net, &name, Some(&live))
      .ok_or_else(|| gateway_not_found(&name))?;
  gateway.image = Some(if refresh {
    crate::updates::gateway_version(
      &s,
      &snap,
      &name,
      q.tag.as_deref(),
    )
    .await?
  } else {
    crate::updates::gateway_image_view(&name, &gateway.spec)
  });
  Ok(Json(gateway))
}

pub(super) async fn gateway_config(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.gateways.contains_key(&name) {
    return Err(gateway_not_found(&name).into());
  }
  let net = snap.net(&snap.world);
  let r = snapshot::gateway_render(&snap.world, &net, &name)?;
  let kind = snap.world.gateways[&name].spec.kind;
  Ok(Json(json!({
    "gateway": name,
    "kind": kind.as_str(),
    "config": snapshot::redacted_config(&r.config, &net),
    "compose": r.compose,
  })))
}

pub(super) async fn gateway_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(mut q): Query<LogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  q.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .gateways
    .get(&name)
    .ok_or_else(|| gateway_not_found(&name))?;
  project_logs(&s, &row.spec.server, gateway_project(&name), &q, None)
    .await
}

// ROUTES

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct RouteListQuery {
  pub(super) gateway: Option<String>,
  pub(super) service: Option<String>,
  pub(super) public: bool,
  pub(super) internal: bool,
  pub(super) unprotected: bool,
  pub(super) disabled: bool,
}

pub(super) fn matches_route(
  q: &RouteListQuery,
  v: &RouteView,
) -> bool {
  q.gateway
    .as_ref()
    .is_none_or(|gateway| v.gateway.as_ref() == Some(gateway))
    && q.service.as_deref().is_none_or(|service| {
      v.spec.service == service
        || v
          .spec
          .paths
          .iter()
          .any(|p| p.service.as_deref() == Some(service))
    })
    && (!q.public || !v.spec.internal)
    && (!q.internal || v.spec.internal)
    && (!q.disabled || v.spec.disabled)
    && (!q.unprotected
      || (!v.spec.internal
        && !v.spec.is_inactive()
        && !v.spec.auth
        && v.spec.share_pin_hash.is_none()
        && v.spec.sso.as_ref().is_none_or(|s| s.public)))
}

pub(super) async fn list_routes(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RouteListQuery>,
) -> ApiResult<Vec<RouteView>> {
  auth.require(Perm::Read)?;
  if q.internal && (q.public || q.unprotected) {
    return Err(
      ApiError::invalid(
        "--internal 不能与 --public 或 --unprotected 同时指定",
      )
      .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let mut views: Vec<RouteView> = snap
    .world
    .routes
    .iter()
    .filter(|(_, route)| {
      auth.services.as_ref().is_none_or(|allowed| {
        crate::token_scope::route_spec_in_scope(allowed, &route.spec)
      })
    })
    .filter_map(|(h, _)| views::route_view(&snap, &net, h))
    .map(|mut view| {
      wharf_api_types::filter_note(
        &mut view.note,
        &mut view.has_sealed_note,
        auth.human,
      );
      view
    })
    .filter(|v| matches_route(&q, v))
    .collect();
  if q.service.is_some() {
    views.sort_by(|a, b| {
      b.primary
        .cmp(&a.primary)
        .then_with(|| a.spec.hostname.cmp(&b.spec.hostname))
    });
  }
  Ok(Json(views))
}
