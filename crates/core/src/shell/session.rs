//! 每个目标只发一次请求；等待和游标都由宿主机管理。
use std::{
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{
  Extension, Json,
  extract::{Path, State},
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  session::{Action, ListError, ListResult, SessionInfo},
  view::Perm,
};

use super::{End, finish, start};
use crate::{
  api::{ApiResult, AppError},
  auth::Auth,
  core_move::WriteAdmitted,
  host_access::{HostTarget, require_with},
  log_redact, snapshot,
  state::AppState,
};

fn authorize(
  auth: &Auth,
  snap: &snapshot::Snapshot,
  name: &str,
) -> Result<(), AppError> {
  let settings = snap.world.servers.get(name).map(|r| &r.settings);
  require_with(
    auth,
    HostTarget::HostExec { server: name },
    settings,
    crate::join::core_server_of(snap).as_deref(),
  )?;
  if !settings
    .ok_or_else(|| crate::world::server_not_found(name))?
    .host_exec
  {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "宿主机命令未开启")
        .with_hint("请在服务器设置中开启宿主机命令")
        .into(),
    );
  }
  Ok(())
}

pub async fn request(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<WriteAdmitted>,
  Path(name): Path<String>,
  Json(action): Json<Action>,
) -> ApiResult<Value> {
  auth.require(Perm::Exec)?;
  let snap = snapshot::load(&s.db).await?;
  authorize(&auth, &snap, &name)?;
  action.validate()?;
  Ok(Json(call(s, write, auth.name, name, action).await?))
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<WriteAdmitted>,
) -> ApiResult<ListResult> {
  auth.require(Perm::Exec)?;
  auth.require(Perm::Host)?;
  let snap = snapshot::load(&s.db).await?;
  let requests = snap
    .world
    .servers
    .keys()
    .filter(|name| {
      s.hub.supports_shell_sessions(name)
        && authorize(&auth, &snap, name).is_ok()
    })
    .map(|name| {
      let request = call(
        s.clone(),
        write.clone(),
        auth.name.clone(),
        name.clone(),
        Action::List,
      );
      async move { (name, request.await) }
    });
  let mut list = ListResult::default();
  for (name, result) in futures_util::future::join_all(requests).await
  {
    match result.and_then(|data| {
      serde_json::from_value::<Vec<SessionInfo>>(data).map_err(|_| {
        ApiError::internal("会话列表格式错误")
          .with_hint("请检查该服务器的 agent 版本")
      })
    }) {
      Ok(items) => list.sessions.extend(items),
      Err(error) => list.errors.push(ListError {
        server: name.clone(),
        error,
      }),
    }
  }
  Ok(Json(list))
}

async fn call(
  s: Arc<AppState>,
  write: WriteAdmitted,
  actor: String,
  name: String,
  action: Action,
) -> Result<Value, ApiError> {
  let cancel = CancellationToken::new();
  let _guard = cancel.clone().drop_guard();
  // 客户端断开时取消等待，仍要把本次操作的审计写完。
  tokio::spawn(async move {
    let _write = write;
    let (kind, command) = match &action {
      Action::Start { .. } => ("session.start", None),
      Action::Run { command, .. } => {
        ("session.run", Some(command.as_str()))
      }
      Action::Send { text, key, .. } => {
        ("session.send", text.as_deref().or(key.as_deref()))
      }
      Action::Read { .. } => ("session.read", None),
      Action::List => ("session.list", None),
      Action::Stop { .. } => ("session.stop", None),
    };
    let audit = start(&s.db, &actor, &name, kind, command).await?;
    let started = Instant::now();
    let timeout = Duration::from_secs(action.deadline_secs() + 10);
    let result = s
      .hub
      .call::<Value>(
        &name,
        AgentOp::ShellSession(action),
        timeout,
        None,
        &cancel,
      )
      .await;
    match result {
      Ok(mut data) => {
        let output = data["output"].as_str().unwrap_or_default();
        let end = End {
          exit_code: data["exit_code"].as_i64().map(|c| c as i32),
          duration_ms: Some(started.elapsed().as_millis() as u64),
          output_bytes: Some(output.len() as u64),
          error: None,
        };
        if !output.is_empty() {
          data["output"] =
            Value::String(log_redact::redact_text(output));
        }
        finish(&s.db, audit, end).await;
        Ok(data)
      }
      Err(error) => {
        finish(&s.db, audit, End::error(&error)).await;
        Err(log_redact::redact_error(error))
      }
    }
  })
  .await
  .map_err(|e| ApiError::internal(e.to_string()))?
}
