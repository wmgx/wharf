use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, RawQuery, State},
  http::HeaderMap,
};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{ApplyResponse, Run},
  view::Perm,
};

use crate::{apply, auth::Auth, state::AppState};

use super::ApiResult;

#[derive(Deserialize)]
pub(super) struct RunsQuery {
  #[serde(default)]
  failed: bool,
  #[serde(default)]
  status: Option<wharf_api_types::plan::RunStatus>,
  #[serde(default = "default_limit")]
  limit: u32,
}

fn default_limit() -> u32 {
  20
}

pub(super) async fn list_runs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RunsQuery>,
) -> ApiResult<Vec<Run>> {
  auth.require(Perm::Read)?;
  let status = q
    .status
    .or(q.failed.then_some(wharf_api_types::plan::RunStatus::Failed));
  Ok(Json(
    apply::list_runs(&s, &auth, q.limit.min(200), status).await?,
  ))
}

pub(super) async fn show_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<Run> {
  auth.require(Perm::Read)?;
  Ok(Json(apply::load_run_for(&s, &auth, &id).await?))
}

pub(super) async fn retry_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  axum::Extension(audit): axum::Extension<crate::audit::AuditSlot>,
  axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
    std::net::SocketAddr,
  >,
  headers: HeaderMap,
) -> ApiResult<ApplyResponse> {
  let source = crate::login::client_key(peer.ip(), &headers);
  let response = apply::retry_run(s, &auth, &id, source).await?;
  audit.set_detail(format!("retry_of={id} run={}", response.run_id));
  Ok(Json(response))
}

pub(super) async fn run_logs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  Query(mut query): Query<crate::run_logs::RunLogsQuery>,
  RawQuery(raw): RawQuery,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  query.filters = crate::log_search::Filters::query(raw.as_deref())?;
  let run = apply::load_run_for(&s, &auth, &id).await?;
  let data = s.data_dir.clone();
  let result = tokio::task::spawn_blocking(move || {
    crate::run_logs::query(&data, run, query)
  })
  .await
  .map_err(|e| ApiError::internal(e.to_string()))??;
  Ok(Json(result))
}

pub(super) async fn cancel_run(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  if auth.services.is_some() {
    apply::load_run_for(&s, &auth, &id).await?;
  }
  if s.runs.cancel(&id) {
    Ok(Json(json!({ "cancelling": true })))
  } else {
    let run = apply::load_run(&s, &id).await?;
    Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("执行记录 {id} 已经结束（{:?}）", run.status),
      )
      .into(),
    )
  }
}
