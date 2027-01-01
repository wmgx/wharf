//! HTTP API。错误统一为 `{ code, message, hint, suggest }`。

use axum::{
  Json,
  http::StatusCode,
  response::{IntoResponse, Response},
};
use serde::Deserialize;
use wharf_api_types::ApiError;

mod accounts;
mod gateways;
mod link;
mod logs;
mod middleware;
mod overview;
mod plans;
mod routes;
mod runs;
mod secrets;
mod servers;
mod services;
mod vault;

pub(crate) use accounts::account_view;
pub(crate) use gateways::gateway_not_found;
pub(crate) use logs::{LogsQuery, service_logs};
pub(crate) use middleware::{cli_api, old_cli_runtime_options};
pub(crate) use plans::standard_plan;
pub use routes::router;
pub(crate) use secrets::{check_secret_name, read_secret_views};
pub(crate) use servers::{
  clear_server, register_join, server_config_references,
  server_references,
};
pub(crate) use services::{deployments, service_not_found};

#[derive(Debug)]
pub struct AppError(pub ApiError);

impl From<ApiError> for AppError {
  fn from(e: ApiError) -> Self {
    Self(e)
  }
}

impl IntoResponse for AppError {
  fn into_response(self) -> Response {
    let status = StatusCode::from_u16(self.0.code.http_status())
      .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let error = crate::error_hints::enrich(
      crate::log_redact::redact_error(self.0),
    );
    (status, Json(error)).into_response()
  }
}

pub(crate) type ApiResult<T> = Result<Json<T>, AppError>;

// STATUS

#[derive(Default, Deserialize)]
pub(crate) struct BriefQuery {
  brief: Option<String>,
  preview_secrets: Option<String>,
}

impl BriefQuery {
  fn brief(&self) -> bool {
    matches!(self.brief.as_deref(), Some("1" | "true"))
  }
}

#[cfg(test)]
mod tests;
