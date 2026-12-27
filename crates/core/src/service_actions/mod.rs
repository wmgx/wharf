//! 动作清单和调用。服务地址、请求模板与密钥只在控制面组合。

mod files;
mod mask;
mod request;
mod response;
pub(crate) mod scheduled;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
  Extension, Json,
  body::Body,
  extract::{Path, State, rejection::JsonRejection},
  http::{HeaderMap, StatusCode},
  response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::Value;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, HTTP_CONNECT_FAILED, HttpFetch, HttpFetchResult},
  mask_values,
  service_actions::{
    ActionBinding, ActionCatalog, ActionInfo, ActionListItem,
    ActionSet, ActionSpec, ActionSummary, ArgType, Effect,
  },
  spec::ServiceSpec,
  view::Perm,
};

use crate::{
  api::{ApiResult, AppError},
  audit::AuditSlot,
  auth::Auth,
  core_move::WriteAdmitted,
  db, secret_policy, snapshot,
  state::AppState,
  world::{ServiceRow, World},
};

pub(crate) fn action_port_name<'a>(
  binding: &ActionBinding,
  spec: &'a ServiceSpec,
) -> Option<&'a str> {
  let mut ports = spec.ports.iter().filter(|p| {
    !p.udp && binding.port.as_ref().is_none_or(|n| *n == p.name)
  });
  let port = ports.next()?;
  ports.next().is_none().then_some(port.name.as_str())
}

pub(crate) fn action_port(
  binding: &ActionBinding,
  spec: &ServiceSpec,
  host_ports: &BTreeMap<String, u16>,
) -> Result<u16, ApiError> {
  if let Some(name) = action_port_name(binding, spec)
    && let Some(&host) = host_ports.get(name)
    && host > 0
  {
    return Ok(host);
  }
  Err(ApiError::invalid(
    "动作需要指定一个已分配宿主机端口的 TCP 端口，只有一个 TCP 端口时可省略",
  ))
}

fn require_list(auth: &Auth) -> Result<(), AppError> {
  if !auth.has(Perm::Read) {
    auth.require(Perm::Use)?;
  }
  Ok(())
}

fn binding<'a>(
  world: &'a World,
  name: &str,
) -> Result<
  (&'a ServiceRow, &'a ActionBinding, &'a ActionSet),
  ApiError,
> {
  let row = world
    .services
    .get(name)
    .ok_or_else(|| ApiError::not_found("服务不存在"))?;
  let binding = row
    .spec
    .actions
    .as_ref()
    .ok_or_else(|| ApiError::not_found("服务未绑定动作"))?;
  let set = world
    .action_sets
    .get(&binding.set)
    .ok_or_else(|| ApiError::not_found("动作定义不存在"))?;
  Ok((row, binding, &set.spec))
}

fn needs_input(action: &ActionSpec, binding: &ActionBinding) -> bool {
  action.args.iter().any(|(key, arg)| {
    arg.required
      && arg.default.is_none()
      && !binding.defaults.contains_key(key)
  })
}

pub(crate) async fn list(
  State(state): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<ActionListItem>> {
  require_list(&auth)?;
  let world = state
    .db
    .call(|c| World::from_rows(db::all_resources(c)?))
    .await?;
  Ok(Json(
    world
      .services
      .keys()
      .filter(|name| {
        auth
          .services
          .as_ref()
          .is_none_or(|allowed| allowed.contains(*name))
      })
      .filter_map(|name| {
        let (_, binding, set) = binding(&world, name).ok()?;
        Some(ActionListItem {
          name: name.clone(),
          set: binding.set.clone(),
          about: set.about.clone(),
          actions: set.actions.keys().cloned().collect(),
          items: set
            .actions
            .iter()
            .filter_map(|(name, action)| {
              Some(ActionSummary {
                name: name.clone(),
                about: action.about.clone(),
                effect: action.effect?,
                response: action.response,
                needs_input: needs_input(action, binding),
                has_file_arg: action
                  .args
                  .values()
                  .any(|arg| arg.kind == ArgType::File),
              })
            })
            .collect(),
        })
      })
      .collect(),
  ))
}

pub(crate) async fn catalog(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<ActionCatalog> {
  require_list(&auth)?;
  let world = state
    .db
    .call(|c| World::from_rows(db::all_resources(c)?))
    .await?;
  let (_, binding, set) = binding(&world, &name)?;
  let mut actions = BTreeMap::new();
  for (key, action) in &set.actions {
    let mut args = action.args.clone();
    for (name, arg) in &mut args {
      if let Some(default) = binding.defaults.get(name) {
        arg.default = Some(default.clone());
      }
    }
    actions.insert(
      key.clone(),
      ActionInfo {
        about: action.about.clone(),
        effect: action
          .effect
          .ok_or_else(|| ApiError::invalid("动作缺少 effect"))?,
        response: action.response,
        args,
        returns: action.returns.clone(),
      },
    );
  }
  Ok(Json(ActionCatalog {
    name,
    set: binding.set.clone(),
    about: set.about.clone(),
    actions,
  }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Call {
  #[serde(default)]
  auto_run: bool,
  #[serde(default)]
  args: BTreeMap<String, Value>,
}

pub(crate) async fn upload(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(path): Path<(String, String)>,
  Extension(audit): Extension<AuditSlot>,
  Extension(write): Extension<WriteAdmitted>,
  headers: HeaderMap,
  body: Body,
) -> Result<Response, AppError> {
  auth.require(Perm::Use)?;
  let (call, file) = files::upload(&headers, body)?;
  invoke(state, auth, path, audit, write, call, Some(file)).await
}

pub(crate) async fn call(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(path): Path<(String, String)>,
  Extension(audit): Extension<AuditSlot>,
  Extension(write): Extension<WriteAdmitted>,
  body: Result<Json<Call>, JsonRejection>,
) -> Result<Response, AppError> {
  auth.require(Perm::Use)?;
  let Json(call) =
    body.map_err(|_| ApiError::invalid("动作请求格式不正确"))?;
  invoke(state, auth, path, audit, write, call, None).await
}

fn auth_header<'a>(
  snap: &'a snapshot::Snapshot,
  name: &str,
  binding: &ActionBinding,
  set: &'a ActionSet,
) -> Result<
  Option<(&'a wharf_api_types::service_actions::ActionAuth, &'a str)>,
  ApiError,
> {
  Ok(if let Some(auth) = &set.auth {
    let secret = &binding.secret;
    if secret_policy::is_system_secret(secret)
      || snap
        .secret_restrictions
        .get(secret)
        .is_some_and(|allowed| !allowed.contains(name))
    {
      return Err(ApiError::new(
        ErrorCode::Forbidden,
        "服务无权使用绑定的密钥",
      ));
    }
    let value = snap
      .secrets
      .get(secret)
      .ok_or_else(|| ApiError::invalid("请检查服务绑定的密钥"))?;
    // 通用脱敏忽略短值，当前动作使用的密钥始终遮盖。
    Some((auth, value.as_str()))
  } else {
    None
  })
}

async fn fetch(
  state: &AppState,
  server: &str,
  action: &wharf_api_types::service_actions::ActionSpec,
  job: HttpFetch,
  cancel: &tokio_util::sync::CancellationToken,
) -> Result<HttpFetchResult, ApiError> {
  let timeout = Duration::from_secs(job.timeout_secs);
  state
    .hub
    .call(server, AgentOp::HttpFetch(job), timeout, None, cancel)
    .await
    .map_err(|err| {
      if matches!(
        err.code,
        ErrorCode::AgentOffline
          | ErrorCode::Busy
          | ErrorCode::Conflict
      ) {
        err
      } else {
        response::interrupted(action, err.code)
      }
    })
}

async fn invoke(
  state: Arc<AppState>,
  auth: Auth,
  (name, key): (String, String),
  audit: AuditSlot,
  write: WriteAdmitted,
  call: Call,
  upload: Option<files::Upload>,
) -> Result<Response, AppError> {
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load(&state.db).await?;
  let (row, binding, set) = binding(&snap.world, &name)?;
  let action = set
    .actions
    .get(&key)
    .ok_or_else(|| ApiError::not_found("服务没有此动作"))?;
  // 目录读取后仍可能发生变更，必须按实际执行的同一份快照把关。
  if call.auto_run
    && (action.effect != Some(Effect::Read)
      || action.uses_file()
      || needs_input(action, binding))
  {
    return Err(
      ApiError::new(ErrorCode::Conflict, "动作定义已变化")
        .with_details(serde_json::json!({"action_changed": true}))
        .into(),
    );
  }
  let detail = match action.effect {
    Some(Effect::Write) => "修改",
    _ => "查询",
  };
  audit.set_detail(detail.into());
  let (server, spec, ports) =
    snapshot::service_runtime_ports(&snap, &name, row);
  if row.spec.stopped
    || spec.stopped
    || !snap.applied.contains_key(&name)
  {
    return Err(ApiError::invalid("服务已停止或尚未部署").into());
  }
  if state.is_service_busy(&name) {
    return Err(
      ApiError::new(ErrorCode::Busy, "服务正在变更，请稍后再试")
        .into(),
    );
  }
  let auth_header = auth_header(&snap, &name, binding, set)?;
  let mut masks = secret_policy::redact_values(&snap.secrets);
  if let Some((_, value)) = auth_header {
    masks.push(value.to_owned());
  }
  crate::log_redact::add_encoded_values(&mut masks);
  let result: Result<Response, ApiError> = async {
    let (job, form) = request::build(
      action,
      auth_header,
      action_port(binding, spec, &ports)?,
      &binding.defaults,
      &call.args,
      db::now_ms(),
      upload.is_some(),
    )?;
    if action.uses_file() {
      let suffix = if upload.is_some() { "/upload" } else { "" };
      let path =
        format!("/api/services/{name}/actions/{key}{suffix}");
      let transfer = files::Transfer::start(
        state.clone(),
        server,
        audit,
        write,
        auth.name,
        path,
        detail,
      )?;
      return transfer
        .invoke(job, form, upload, set, action, &masks)
        .await;
    }
    // 不派生后台任务，请求断开时 Hub 的 InFlight 会取消 Agent 调用。
    let reply =
      fetch(&state, server, action, job, &Default::default()).await?;
    Ok(
      Json(response::filter(set, action, reply, &masks)?)
        .into_response(),
    )
  }
  .await;
  // 动作错误不附加控制面私有的历史排障提示。
  Ok(match result {
    Ok(result) => result,
    Err(mut e) => {
      if e.message == HTTP_CONNECT_FAILED {
        e = e.with_hint("请检查服务是否正在运行");
      }
      e.message = mask_values(&e.message, &masks);
      e.hint = e.hint.map(|h| mask_values(&h, &masks));
      let status = StatusCode::from_u16(e.code.http_status())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
      (status, Json(e)).into_response()
    }
  })
}

#[cfg(test)]
mod tests;
