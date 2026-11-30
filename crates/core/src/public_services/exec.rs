//! 公共服务适配器共用工具：受控容器执行（`ServiceExec` / `exec_v2`）、端点解析、随机密码与转义。

use std::time::Duration;

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, HostExecResult, ServiceExecJob, ServiceExecOutcome,
  },
  public_service::{
    PublicServiceConfig, PublicServiceSource, S3AdminMode,
  },
};

use super::{PublicServiceRow, llm, postgres, redis, s3};
use crate::{
  api::service_not_found,
  snapshot::{self, Snapshot},
  state::AppState,
  world::ServiceRow,
};

/// 绑定开通上下文，避免适配器签名超过 clippy 参数数阈值。
pub(super) struct ProvisionCtx<'a> {
  pub state: &'a AppState,
  pub snap: &'a Snapshot,
  pub dry_run: bool,
  pub cancel: &'a CancellationToken,
}

/// 绑定回收上下文。
pub(super) struct RevokeCtx<'a> {
  pub state: &'a AppState,
  pub snap: &'a Snapshot,
  pub purge_data: bool,
  pub cancel: &'a CancellationToken,
}

/// 容器命令执行目标描述。
pub(super) struct ExecTarget<'a> {
  pub service: &'a str,
  pub container: Option<&'a str>,
  pub timeout_secs: u64,
  pub label: &'a str,
}

/// 严格 POSIX 单引号转义。
pub(super) fn shell_quote(s: &str) -> String {
  format!("'{}'", s.replace('\'', "'\\''"))
}

/// 生成 192 位随机十六进制密码（48 位 `[0-9a-f]`，天然满足 URL / SQL / Shell 安全）。
pub(super) fn random_hex_password() -> Result<String, ApiError> {
  let mut bytes = [0u8; 24];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(hex::encode(bytes))
}

/// 解析服务型提供方的端口名与宿主机端口（用于拼接内网地址或 `[[@svc.port]]`）。
pub(super) fn service_port_info<'a>(
  service: &str,
  explicit_port: Option<&'a str>,
  row: &'a ServiceRow,
) -> Result<(&'a str, u16), ApiError> {
  let port_name = if let Some(p) = explicit_port {
    if !row.spec.ports.iter().any(|x| x.name == p) {
      return Err(ApiError::invalid(format!(
        "提供方服务 {service} 没有声明端口 {p}"
      )));
    }
    p
  } else {
    match row.spec.ports.as_slice() {
      [only] => only.name.as_str(),
      [] => {
        return Err(ApiError::invalid(format!(
          "提供方服务 {service} 未声明端口，请先声明端口或显式填写 endpoint"
        )));
      }
      _ => {
        return Err(ApiError::invalid(format!(
          "提供方服务 {service} 有多个端口，请用 --port 指定端口名"
        )));
      }
    }
  };
  let host_port =
    row.host_ports.get(port_name).copied().ok_or_else(|| {
      ApiError::invalid(format!(
        "提供方服务 {service} 端口 {port_name} 尚未分配宿主机端口，请先部署该服务"
      ))
    })?;
  Ok((port_name, host_port))
}

/// 生成 `[[@...]]` 的引用目标（如 `pg.pg`）。
pub(super) fn service_ref_target(
  source: &PublicServiceSource,
  snap: &Snapshot,
  kind_label: &str,
) -> Result<(String, String), ApiError> {
  let PublicServiceSource::Service { service, port } = source else {
    return Err(ApiError::invalid(format!(
      "{kind_label} 公共服务仅支持 Wharf 服务型提供方"
    )));
  };
  let row = snap.world.services.get(service).ok_or_else(|| {
    ApiError::invalid(format!(
      "公共服务引用的提供方服务 {service} 不存在"
    ))
  })?;
  let (port_name, _) =
    service_port_info(service, port.as_deref(), row)?;
  Ok((service.clone(), format!("{service}.{port_name}")))
}

/// 解析 HTTP 公共服务（如 LLM）的消费端地址与控制面访问地址。
pub(super) fn resolve_http_endpoints(
  source: &PublicServiceSource,
  explicit: Option<&str>,
  tls: bool,
  snap: &Snapshot,
  label: &str,
) -> Result<(String, String), ApiError> {
  if let Some(ep) = explicit {
    return Ok((ep.to_string(), ep.to_string()));
  }
  let PublicServiceSource::Service { service, port } = source else {
    return Err(ApiError::invalid(format!(
      "外部 {label} 提供方必须填写 endpoint"
    )));
  };
  let row = snap.world.services.get(service).ok_or_else(|| {
    ApiError::invalid(format!(
      "公共服务引用的提供方服务 {service} 不存在"
    ))
  })?;
  let (port_name, host_port) =
    service_port_info(service, port.as_deref(), row)?;
  let scheme = if tls { "https" } else { "http" };
  let env_endpoint = format!("{scheme}://[[@{service}.{port_name}]]");

  let net = snap.net(&snap.world);
  let server = &row.spec.server;
  let core_ip = if net.core_server.as_deref() == Some(server.as_str())
  {
    Some("127.0.0.1".to_string())
  } else {
    net
      .private
      .get(server)
      .map(|a| a.ip.clone())
      .or_else(|| {
        net.lan_addrs.get(server).and_then(|v| v.first()).cloned()
      })
      .or_else(|| {
        net.lan_ips.get(server).and_then(|v| v.first()).cloned()
      })
      .or_else(|| net.public_ip.get(server).cloned())
  };
  let ip = core_ip.ok_or_else(|| {
    ApiError::invalid(format!(
      "找不到提供方服务 {service} 所在服务器 {server} 的可达地址，请显式填写 endpoint"
    ))
  })?;
  Ok((env_endpoint, format!("{scheme}://{ip}:{host_port}")))
}

/// 对文本做控制面脱敏 + 临时敏感值替换。
pub(super) fn redact_text(
  text: &str,
  snap: &Snapshot,
  extra: &[String],
) -> String {
  let mut values = snap.log_values.as_ref().clone();
  for v in extra {
    if !v.is_empty() {
      values.push(v.clone());
    }
  }
  crate::exec_stream::redact(text, &values, false)
}

/// 通过 `ServiceExec`（受 `exec_v2` 能力位保护）在提供方容器内执行受控命令。
pub(super) async fn run_service_exec(
  state: &AppState,
  snap: &Snapshot,
  target: ExecTarget<'_>,
  command: String,
  extra_redact: &[String],
  cancel: &CancellationToken,
) -> Result<HostExecResult, ApiError> {
  let row = snap
    .world
    .services
    .get(target.service)
    .ok_or_else(|| service_not_found(target.service))?;
  if row.spec.stopped {
    return Err(
      ApiError::invalid(format!(
        "提供方服务 {} 已停止，无法执行{}",
        target.service, target.label
      ))
      .with_hint(format!(
        "先启动提供方：wharf service start {}",
        target.service
      )),
    );
  }
  crate::service_container::validate(
    row,
    target.service,
    target.container,
  )?;
  let server = snapshot::service_runtime_server(snap, target.service)
    .ok_or_else(|| service_not_found(target.service))?;
  let conn = state.hub.exec_v2_conn_id(server, target.label)?;

  let job = ServiceExecJob {
    project: target.service.to_string(),
    container: target.container.map(str::to_string),
    command,
    timeout_secs: target.timeout_secs,
    cwd: None,
    stream: false,
  };
  let timeout = Duration::from_secs(target.timeout_secs + 15);
  let res = state
    .hub
    .call_bound::<ServiceExecOutcome>(
      (server, conn),
      AgentOp::ServiceExec(job),
      timeout,
      None,
      cancel,
    )
    .await;

  match res {
    Ok(ServiceExecOutcome::Finished { mut result, .. }) => {
      result.stdout = redact_text(&result.stdout, snap, extra_redact);
      result.stderr = redact_text(&result.stderr, snap, extra_redact);
      Ok(result)
    }
    Ok(ServiceExecOutcome::Failed(f)) => {
      let mut err = f.error;
      err.message = redact_text(&err.message, snap, extra_redact);
      err.hint =
        err.hint.map(|h| redact_text(&h, snap, extra_redact));
      Err(err)
    }
    Err(mut err) => {
      if cancel.is_cancelled() {
        return Err(ApiError::new(
          ErrorCode::Cancelled,
          format!("{}已取消", target.label),
        ));
      }
      err.message = redact_text(&err.message, snap, extra_redact);
      err.hint =
        err.hint.map(|h| redact_text(&h, snap, extra_redact));
      Err(err)
    }
  }
}

/// 绑定落库或生成计划失败时的远端补偿回滚动作。
pub(super) enum RollbackRemote {
  None,
  GarageKey(String),
  LlmKey(String),
  PostgresRole {
    database: String,
    username: String,
  },
  RedisUser {
    acl_user: String,
    key_prefix: String,
  },
}

pub(super) async fn rollback_remote_provision(
  state: &AppState,
  provider: &PublicServiceRow,
  rollback: &RollbackRemote,
  snap: &Snapshot,
) {
  let cancel = CancellationToken::new();
  match (rollback, &provider.config) {
    (RollbackRemote::None, _) => {}
    (
      RollbackRemote::GarageKey(key_id),
      PublicServiceConfig::S3(cfg),
    ) if cfg.admin_mode == S3AdminMode::Garage => {
      let (Some(admin_ep), Some(tok_name)) = (
        cfg.admin_endpoint.as_deref(),
        cfg.admin_token_secret.as_deref(),
      ) else {
        return;
      };
      let Some(token) = snap.secrets.get(tok_name) else {
        return;
      };
      if let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
      {
        let _ = s3::revoke_garage_key(
          &client, admin_ep, token, key_id, &cancel,
        )
        .await;
      }
    }
    (
      RollbackRemote::LlmKey(key_id),
      PublicServiceConfig::Llm(cfg),
    ) => {
      let _ =
        llm::revoke_key_by_id(provider, cfg, key_id, snap, &cancel)
          .await;
    }
    (
      RollbackRemote::PostgresRole { database, username },
      PublicServiceConfig::Postgres(cfg),
    ) => {
      let rctx = RevokeCtx {
        state,
        snap,
        purge_data: false,
        cancel: &cancel,
      };
      let data = postgres::PostgresBindingData {
        database: database.clone(),
        username: username.clone(),
        ..Default::default()
      };
      let _ =
        postgres::revoke_remote(&rctx, provider, cfg, &data).await;
    }
    (
      RollbackRemote::RedisUser {
        acl_user,
        key_prefix,
      },
      PublicServiceConfig::Redis(cfg),
    ) => {
      let rctx = RevokeCtx {
        state,
        snap,
        purge_data: false,
        cancel: &cancel,
      };
      let data = redis::RedisBindingData {
        acl_user: acl_user.clone(),
        key_prefix: key_prefix.clone(),
        ..Default::default()
      };
      let _ = redis::revoke_remote(&rctx, provider, cfg, &data).await;
    }
    _ => {}
  }
}
