//! 无侵入临时排障侧车容器接口（8.71）：`POST /api/services/{name}/debug`。

use std::{
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{
  Extension, Json,
  extract::{Path, State},
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, ServiceDebugJob, ServiceDebugResult},
  view::{Perm, ServiceDebugRequest, ServiceDebugResponse},
};

use crate::{
  api::{ApiResult, service_not_found},
  audit::AuditSlot,
  auth::Auth,
  exec_stream, snapshot,
  state::AppState,
};

const DEFAULT_TIMEOUT_SECS: u32 = 30;
const MAX_TIMEOUT_SECS: u32 = 120;
const PULL_HEADROOM_SECS: u64 = 90;

fn validate_image(
  raw: Option<&str>,
) -> Result<Option<String>, ApiError> {
  let Some(img) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
    return Ok(None);
  };
  if img.len() > 256
    || img.starts_with('-')
    || img.chars().any(|c| c.is_whitespace() || c.is_control())
  {
    return Err(ApiError::invalid(format!(
      "调试镜像名称不合法：{img}"
    )));
  }
  Ok(Some(img.to_string()))
}

pub async fn debug(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Extension(slot): Extension<AuditSlot>,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path(service): Path<String>,
  Json(req): Json<ServiceDebugRequest>,
) -> ApiResult<ServiceDebugResponse> {
  auth.require(Perm::Exec)?;
  crate::token_scope::require_service(&auth, &service)?;
  let snap = snapshot::load_inner(&state.db).await?;
  let row = snap
    .world
    .services
    .get(&service)
    .ok_or_else(|| service_not_found(&service))?;
  if row.spec.stopped {
    return Err(
      ApiError::invalid(format!(
        "服务 {service} 已停止，不能启动网络命名空间排障容器"
      ))
      .with_hint(format!("先启动：wharf service start {service}"))
      .into(),
    );
  }
  crate::service_container::validate(
    row,
    &service,
    req.container.as_deref(),
  )?;
  let image = validate_image(req.image.as_deref())?;
  let timeout_secs = req.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS);
  if !(1..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
    return Err(
      ApiError::invalid(format!(
        "超时需在 1 到 {MAX_TIMEOUT_SECS} 秒之间"
      ))
      .into(),
    );
  }
  let server = snapshot::service_runtime_server(&snap, &service)
    .ok_or_else(|| service_not_found(&service))?
    .to_string();

  let mut values = crate::log_redact::service_values(&row.spec);
  crate::log_redact::add_encoded_values(&mut values);
  values.extend(snap.log_values.iter().cloned());

  let cmd_text = if req.command.is_empty() {
    "ip addr && ss -tln".to_string()
  } else {
    req.command.join(" ")
  };
  let summary = exec_stream::redact(
    &crate::redact::redact_command(&cmd_text),
    &values,
    false,
  )
  .chars()
  .take(500)
  .collect::<String>();
  let audit = slot
    .start_exec(
      &state,
      &auth.name,
      format!(
        "debug service={service} container={} image={} mount_data={} command={summary}",
        req.container.as_deref().unwrap_or("自动选择"),
        image.as_deref().unwrap_or("default"),
        req.mount_data,
      ),
    )
    .await?;

  let job = ServiceDebugJob {
    project: service.clone(),
    container: req.container,
    image,
    mount_data: req.mount_data,
    command: req.command,
    timeout_secs,
  };
  let cancel = CancellationToken::new();
  let _guard = cancel.clone().drop_guard();
  let response = tokio::spawn(async move {
    let _write = write;
    let started = Instant::now();
    let result = state
      .hub
      .call::<ServiceDebugResult>(
        &server,
        AgentOp::ServiceDebug(job),
        Duration::from_secs(
          u64::from(timeout_secs) + PULL_HEADROOM_SECS,
        ),
        None,
        &cancel,
      )
      .await;
    let clean = |text: &str, truncated| {
      exec_stream::redact(text, &values, truncated)
    };
    let (status, duration, detail, response) = match result {
      Ok(r) => {
        let stdout = clean(&r.stdout, r.truncated);
        let stderr = clean(&r.stderr, r.truncated);
        let output_bytes = stdout.len() + stderr.len();
        let detail = format!(
          " resolved_container={} image={} exit_code={} output_bytes={output_bytes}",
          r.container, r.image, r.exit_code
        );
        (
          200,
          r.duration_ms,
          detail,
          Ok(ServiceDebugResponse {
            service,
            server,
            container: r.container,
            image: r.image,
            exit_code: r.exit_code,
            stdout,
            stderr,
            truncated: r.truncated,
            duration_ms: r.duration_ms,
          }),
        )
      }
      Err(mut e) => {
        let duration = started.elapsed().as_millis() as u64;
        if cancel.is_cancelled() {
          e = ApiError::new(ErrorCode::Cancelled, "排障容器已取消");
        }
        e.message = clean(&e.message, false);
        e.hint = e.hint.map(|h| clean(&h, false));
        (
          e.code.http_status(),
          duration,
          format!(" error={}", e.code.as_str()),
          Err(e),
        )
      }
    };
    crate::audit::finish_exec(&state, audit, status, duration, detail)
      .await?;
    response
  })
  .await
  .map_err(|_| ApiError::internal("排障任务中断"))??;
  Ok(Json(response))
}
