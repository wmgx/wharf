use axum::response::{IntoResponse, Response};
use wharf_api_types::{ApiError, ErrorCode, plan::PlanRequest};

use super::AppError;

pub(super) async fn security_headers(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> Response {
  use axum::http::{HeaderValue, header};

  // 放在鉴权、换机冻结和请求解析之外，拒绝请求时也不缓存。
  let path = req.uri().path();
  let action = path == "/api/actions"
    || path == "/api/tasks"
    || path.starts_with("/api/tasks/")
    || path.starts_with("/api/services/")
      && (path.ends_with("/actions") || path.contains("/actions/"));
  let mut res = next.run(req).await;
  let headers = res.headers_mut();
  if action {
    headers.insert(
      header::CACHE_CONTROL,
      HeaderValue::from_static("no-store, private"),
    );
    headers
      .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
  }
  headers
    .entry(axum::http::header::X_FRAME_OPTIONS)
    .or_insert(axum::http::HeaderValue::from_static("DENY"));
  headers
    .entry(axum::http::header::X_CONTENT_TYPE_OPTIONS)
    .or_insert(axum::http::HeaderValue::from_static("nosniff"));
  headers
    .entry(axum::http::header::REFERRER_POLICY)
    .or_insert(axum::http::HeaderValue::from_static(
      "strict-origin-when-cross-origin",
    ));
  res
}

pub(crate) fn cli_api(
  headers: &axum::http::HeaderMap,
) -> Option<u32> {
  headers
    .get(wharf_api_types::CLI_API_HEADER)?
    .to_str()
    .ok()?
    .parse()
    .ok()
}

pub(crate) fn old_cli_runtime_options() -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    "当前 CLI 会丢失已启用的运行配置",
  )
  .with_hint("升级 CLI 后重新执行")
}

pub(super) fn require_cli_runtime_options(
  world: &crate::world::World,
  request: &PlanRequest,
) -> Result<(), ApiError> {
  use wharf_api_types::spec::{Change, ServiceSpec};
  let changed = |name: &str, after: &ServiceSpec| {
    world.services.get(name).is_some_and(|row| {
      let old = &row.spec;
      old.image_runtime_fields().any(|field| {
        !after.image_runtime_fields().any(|key| key == field)
      }) || (old.pull_policy.is_some() && after.pull_policy.is_none())
        || (old
          .limits
          .as_ref()
          .and_then(|limits| limits.pids)
          .is_some()
          && after
            .limits
            .as_ref()
            .and_then(|limits| limits.pids)
            .is_none())
        || old
          .container_limits
          .keys()
          .any(|key| !after.container_limits.contains_key(key))
    })
  };
  let server_changed =
    |name: &str, after: &wharf_api_types::spec::ServerSettings| {
      after.task_limits.is_none()
        && world
          .servers
          .get(name)
          .is_some_and(|row| row.settings.task_limits.is_some())
    };
  if request.changes.iter().any(|change| match change {
    Change::UpsertService { name, spec, .. } => changed(name, spec),
    Change::UpdateServer { name, settings } => {
      server_changed(name, settings)
    }
    _ => false,
  }) || request.fleet.iter().chain(&request.partial).any(|fleet| {
    fleet
      .services
      .iter()
      .any(|(name, spec)| changed(name, spec))
      || fleet
        .servers
        .iter()
        .any(|(name, settings)| server_changed(name, settings))
  }) {
    return Err(old_cli_runtime_options());
  }
  Ok(())
}

/// 拦下太旧的 CLI。页面和控制面一起发布，不带这个头；更早的 CLI 也不带，放过。
pub(super) async fn check_cli(
  req: axum::extract::Request,
  next: axum::middleware::Next,
) -> Response {
  let api = cli_api(req.headers());
  if let Some(api) = api
    && api < wharf_api_types::MIN_CLI_API
  {
    let host = req
      .headers()
      .get("host")
      .and_then(|v| v.to_str().ok())
      .unwrap_or("<控制面地址>");
    let scheme = crate::source_trust::request_proto(&req);
    let base = format!("{scheme}://{host}");
    let hint = if crate::join::allows_script_install(&base) {
      format!(
        "更新后再试：curl -fsSL {base}/cli.sh | sh -s -- {base}"
      )
    } else {
      "请经 HTTPS 访问控制面，或从 GitHub Releases 下载最新 wharf 并核对 SHA256SUMS 后替换".into()
    };
    return AppError(
      ApiError::new(
        ErrorCode::InvalidInput,
        format!(
          "本机 wharf 太旧（接口版本 {api}，控制面至少要 {}）",
          wharf_api_types::MIN_CLI_API
        ),
      )
      .with_hint(hint),
    )
    .into_response();
  }
  let mut resp = next.run(req).await;
  resp.headers_mut().insert(
    wharf_api_types::BUILD_HEADER,
    axum::http::HeaderValue::from_static(wharf_api_types::BUILD),
  );
  resp
}
