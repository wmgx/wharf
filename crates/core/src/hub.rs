//! agent 连接中心：握手认证、请求分发、超时和取消。
//!
//! 每个请求都有超时；超时、取消或连接断开时，等待方立刻拿到错误，
//! 并给 agent 发 `Cancel`。不会出现"一直在忙"的状态。

use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Duration,
};

use axum::{
  extract::{
    State, WebSocketUpgrade,
    ws::{Message, WebSocket},
  },
  response::Response,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use rusqlite::params;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode, PROTOCOL,
  agent::{
    AgentMsg, AgentOp, AgentReport, BufferedSample, CoreMsg,
    TerminalInput, auth_payload, auth_payload_v2,
  },
  seal::{KeyShare, Opener, Role, Sealer},
};

use crate::{
  db::{now_ms, sql_err},
  state::AppState,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// 控制面在 agent 超时之后再多等一会儿，让 agent 有机会报告超时原因。
const GRACE: Duration = Duration::from_secs(15);

pub type ProgressFn = Arc<dyn Fn(String) + Send + Sync>;

/// 按进度判活的请求超时策略：持续有真实进展时不断续期，直到触及无进展阈值或总时长上限。
pub struct ProgressTimeout {
  /// 连续无真实进展的超时上限。
  pub stall: Duration,
  /// 整个请求的总时长硬上限（同时作为 wire `timeout_ms` 传给 agent）。
  pub max: Duration,
  /// 判断一条进度行是否属于真实进展（返回 `true` 才刷新无进展计时器）。
  pub on_progress: Box<dyn FnMut(&str) -> bool + Send + 'static>,
}

enum CallTimeout {
  Fixed(Duration),
  Progress(ProgressTimeout),
}

struct Pending {
  done: oneshot::Sender<Result<Value, ApiError>>,
  progress: Option<ProgressFn>,
}

#[derive(Clone)]
struct Conn {
  conn_id: u64,
  public_key: String,
  core_probe: bool,
  key_rotation: bool,
  authenticated_core: Option<String>,
  /// 控制帧专用通道（Request/Cancel/LogWatches/AgentMemory），不被高频 Input 挤满。
  ctrl_tx: mpsc::Sender<CoreMsg>,
  /// 终端与端口转发输入通道，满队只断开对应会话而不踢断整台 Agent。
  input_tx: mpsc::Sender<CoreMsg>,
  pending: Arc<Mutex<HashMap<u64, Pending>>>,
  closed: CancellationToken,
  /// 最近一次 ping 的往返延迟，毫秒。
  rtt_ms: Arc<AtomicU64>,
  host_shell: bool,
  shell_sessions: bool,
  runtime_v2: bool,
  monitor_v2: bool,
  task_artifacts: bool,
  backfill: bool,
  forward: bool,
  service_checks: bool,
  container_diagnosis: bool,
  access_logs: bool,
  net_probe: bool,
  container_probe: bool,
  ssh_logins: bool,
  gateway_extra_files: bool,
  gateway_certs: bool,
  gateway_snippets: bool,
  gateway_runtime: bool,
  backup_isolation: bool,
  safe_delete: bool,
  named_networks_v1: bool,
  compose_env_v2: bool,
  safe_host_bind_v2: bool,
  project_files_v2: bool,
  workload_egress_v1: bool,
  egress_proxy_auth: bool,
  service_runtime_opts: bool,
  live_limits_update: bool,
  task_resource_limits: bool,
  data_cleanup: bool,
  exec_v2: bool,
  files_v2: bool,
  extra_logs_v1: bool,
  files_upload_v2: bool,
  host_files_v2: bool,
  host_ops_v1: bool,
  service_sessions: bool,
  obs_v1: bool,
  host_units_v2: bool,
  safe_upgrade: bool,
  upgrade_pull_v2: bool,
  project_recover_v1: bool,
  shared_volumes: bool,
  safe_gateway: bool,
  gateway_probe: bool,
  frpc_reload: bool,
  safe_adopt: bool,
  safe_migrate: bool,
  migrate_v2: bool,
  service_copy: bool,
  crash_guard: bool,
  service_repair: bool,
  data_ops: bool,
  http_stream: bool,
  safe_backup: bool,
  backup_move: bool,
  core_move_v1: bool,
  backup_v2: bool,
  backup_check: bool,
  task_runtime: bool,
  build_v2: bool,
  build_v3: bool,
  registry_v1: bool,
  edge_v2: bool,
  troubleshoot_v1: bool,
  deploy_v2: bool,
  safe_rollback: bool,
  exec_guard_v1: bool,
  alpine_secdb_v1: bool,
  forward_target_v1: bool,
  egress_v2: bool,
  plan_preflight_v1: bool,
  task_data_files: bool,
  task_data_sync: bool,
  task_data_backup: bool,
  /// 协议版本不一致：连接放行，但只接受升级相关的请求，好让它升上来。
  upgrade_only: bool,
}

fn strip_pull_creds(op: &mut AgentOp) {
  match op {
    AgentOp::ResolveImages(j) => j.pull.creds.clear(),
    AgentOp::ResolveCommit(j) => j.pull.creds.clear(),
    AgentOp::ProjectUp(j) => j.pull.creds.clear(),
    AgentOp::GatewayApply(j) => j.up.pull.creds.clear(),
    AgentOp::Restic(j) => j.pull.creds.clear(),
    AgentOp::CoreMovePrepare(j) => j.pull.creds.clear(),
    AgentOp::Build(j) => j.pull.creds.clear(),
    AgentOp::EdgeBuild(j) => j.pull.creds.clear(),
    AgentOp::Upgrade(j) | AgentOp::UpgradePrepare(j) => {
      j.pull.creds.clear()
    }
    AgentOp::TaskRun(j) => j.pull.creds.clear(),
    AgentOp::TaskRuntime(
      wharf_api_types::task_runtime::Job::Prepare { pull, .. },
    ) => pull.creds.clear(),
    _ => {}
  }
}

fn check_task_runtime(
  server: &str,
  conn: &Conn,
) -> Result<(), ApiError> {
  if conn.upgrade_only || !conn.task_runtime {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!("服务器 {server} 的 agent 不支持独立运行环境"),
    ));
  }
  Ok(())
}

fn check_data_cleanup(
  server: &str,
  conn: &Conn,
) -> Result<(), ApiError> {
  if conn.upgrade_only || !conn.data_cleanup {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "服务器 {server} 的 agent 版本旧，不支持数据与孤儿资源清理"
        ),
      )
      .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
      .suggest("wharf ops upgrade"),
    );
  }
  Ok(())
}

impl Conn {
  fn require_core_move(&self, server: &str) -> Result<(), ApiError> {
    if self.upgrade_only || !self.core_move_v1 {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持控制面搬迁"
          ),
        )
        .with_hint("先运行 wharf ops upgrade 升级全部 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(())
  }

  fn deliver_reply(&self, msg: AgentMsg) {
    match msg {
      AgentMsg::Progress { id, line } => {
        let progress = lock(&self.pending)
          .get(&id)
          .and_then(|p| p.progress.clone());
        if let Some(progress) = progress {
          progress(line);
        }
      }
      AgentMsg::Response { id, result } => {
        if let Some(pending) = lock(&self.pending).remove(&id) {
          let _ = pending.done.send(result);
        }
      }
      _ => {}
    }
  }

  fn require_deploy_v2(
    &self,
    server: &str,
    what: &str,
  ) -> Result<(), ApiError> {
    if self.upgrade_only || !self.deploy_v2 {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 版本较旧，不支持{what}"),
        )
        .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(())
  }

  fn check_net_probe(
    &self,
    server: &str,
    container: bool,
  ) -> Result<(), ApiError> {
    if self.upgrade_only
      || !self.net_probe
      || (container && !self.container_probe)
    {
      return Err(crate::net_probe::unsupported(server, container));
    }
    Ok(())
  }
}

struct InFlight<'a> {
  conn: &'a Conn,
  id: u64,
}

impl Drop for InFlight<'_> {
  fn drop(&mut self) {
    if lock(&self.conn.pending).remove(&self.id).is_some()
      && self
        .conn
        .ctrl_tx
        .try_send(CoreMsg::Cancel { id: self.id })
        .is_err()
    {
      self.conn.closed.cancel();
    }
  }
}

async fn wait_for_stall(
  stall: Option<(
    Duration,
    tokio::sync::watch::Receiver<tokio::time::Instant>,
  )>,
) {
  let Some((interval, mut activity)) = stall else {
    return std::future::pending().await;
  };
  loop {
    let until = *activity.borrow_and_update() + interval;
    match tokio::time::timeout_at(until, activity.changed()).await {
      Ok(Ok(())) => {}
      Ok(Err(_)) => {
        tokio::time::sleep_until(until).await;
        return;
      }
      Err(_) => return,
    }
  }
}

#[derive(Default)]
pub struct Hub {
  report_rate: crate::report_guard::RateGate,
  conns: Mutex<HashMap<String, Conn>>,
  next_id: AtomicU64,
  next_conn: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
  m.lock().unwrap_or_else(|p| p.into_inner())
}

fn safe_adopt_required(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!(
      "服务器 {server} 的 agent 版本旧，无法安全导入或接管容器"
    ),
  )
  .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
  .suggest("wharf ops upgrade")
}

pub fn old_workload_egress_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 不支持服务或任务分流代理"),
  )
  .with_hint("运行 wharf ops upgrade，升级后重新生成计划")
}

fn old_project_files_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 不支持项目文件和目录属主"),
  )
  .with_hint("运行 wharf ops upgrade，升级后重新生成计划")
}

fn old_host_bind_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 不支持安全外部挂载"),
  )
  .with_hint("运行 wharf ops upgrade，升级后重新生成计划")
}

fn old_compose_env_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 不支持 Compose 项目变量"),
  )
  .with_hint("运行 wharf ops upgrade，升级后重新生成计划")
}

fn old_network_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 不支持命名私网"),
  )
  .with_hint("运行 wharf ops upgrade，升级后重新生成计划")
}

fn old_host_ops_agent(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::AgentFailed,
    format!("服务器 {server} 的 agent 版本旧，不支持该宿主机操作"),
  )
  .with_hint(format!("先运行 wharf server upgrade {server} 后重试"))
  .suggest(format!("wharf server upgrade {server}"))
}

pub(crate) fn offline(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::AgentOffline,
    format!("服务器 {server} 的 agent 不在线"),
  )
  .with_hint("确认这台机器上 wharf-agent 在运行，并且能访问控制面")
  .suggest(format!("wharf server show {server}"))
}

impl Hub {
  pub fn core_probe_servers(&self) -> (Vec<String>, bool) {
    let conns = lock(&self.conns);
    let capable = conns
      .iter()
      .filter(|(_, c)| c.core_probe && !c.closed.is_cancelled())
      .map(|(name, _)| name.clone())
      .collect();
    let legacy = conns
      .values()
      .any(|c| !c.core_probe && !c.closed.is_cancelled());
    (capable, legacy)
  }

  pub fn connected_identity(
    &self,
    server: &str,
  ) -> Option<(u64, String)> {
    lock(&self.conns)
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .map(|c| (c.conn_id, c.public_key.clone()))
  }

  pub fn key_connection(&self, server: &str) -> Option<(u64, bool)> {
    lock(&self.conns)
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .map(|c| (c.conn_id, c.key_rotation))
  }

  pub fn rotation_agents(&self) -> Vec<(String, u64)> {
    lock(&self.conns)
      .iter()
      .filter(|(_, c)| c.key_rotation && !c.closed.is_cancelled())
      .map(|(server, c)| (server.clone(), c.conn_id))
      .collect()
  }

  pub fn uses_core_key(
    &self,
    server: &str,
    previous_conn: Option<u64>,
    public: &str,
  ) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      c.key_rotation
        && !c.closed.is_cancelled()
        && Some(c.conn_id) != previous_conn
        && c.authenticated_core.as_deref() == Some(public)
    })
  }

  pub fn core_probe_identity(
    &self,
    server: &str,
  ) -> Option<(u64, String)> {
    lock(&self.conns)
      .get(server)
      .filter(|c| c.core_probe && !c.closed.is_cancelled())
      .map(|c| (c.conn_id, c.public_key.clone()))
  }

  pub fn disconnect(&self, server: &str) {
    if let Some(conn) = lock(&self.conns).remove(server) {
      conn.closed.cancel();
    }
  }

  pub fn disconnect_conn(&self, server: &str, conn_id: u64) {
    let removed = {
      let mut conns = lock(&self.conns);
      if conns.get(server).is_some_and(|c| c.conn_id == conn_id) {
        conns.remove(server)
      } else {
        None
      }
    };
    if let Some(conn) = removed {
      conn.closed.cancel();
      for (_, pending) in lock(&conn.pending).drain() {
        let _ = pending.done.send(Err(offline(server)));
      }
    }
  }

  pub fn is_online(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.closed.is_cancelled())
  }

  pub fn online_servers(&self) -> Vec<String> {
    let mut servers: Vec<String> =
      lock(&self.conns).keys().cloned().collect();
    servers.sort();
    servers
  }

  pub fn ssh_login_servers(&self) -> Vec<String> {
    lock(&self.conns)
      .iter()
      .filter(|(_, conn)| !conn.upgrade_only && conn.ssh_logins)
      .map(|(server, _)| server.clone())
      .collect()
  }

  pub fn supports_host_shell(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|conn| conn.host_shell)
  }

  pub fn supports_shell_sessions(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|conn| {
      !conn.closed.is_cancelled()
        && !conn.upgrade_only
        && conn.host_shell
        && conn.shell_sessions
    })
  }

  pub fn can_obs(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|conn| !conn.upgrade_only && conn.obs_v1)
  }

  pub fn supports_runtime_v2(&self, server: &str) -> bool {
    self.runtime_v2_conn_id(server).is_ok()
  }

  pub(crate) fn runtime_v2_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.runtime_v2 {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 版本较旧，不支持该功能"),
        )
        .with_hint("运行 wharf ops upgrade 升级 agent"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn exec_guard_v1_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.exec_guard_v1 {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本较旧，不支持控制面回滚与执行保护"
          ),
        )
        .with_hint("先升级该服务器的 agent 后重试")
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    Ok(conn.conn_id)
  }

  pub fn supports_service_checks(&self, server: &str) -> bool {
    self.service_checks_support(server) == Some(true)
  }

  pub(crate) fn service_checks_support(
    &self,
    server: &str,
  ) -> Option<bool> {
    lock(&self.conns)
      .get(server)
      .filter(|c| !c.closed.is_cancelled() && !c.upgrade_only)
      .map(|c| c.service_checks)
  }

  pub fn supports_container_diagnosis(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.container_diagnosis)
  }

  pub(crate) fn require_safe_adopt(
    &self,
    server: &str,
  ) -> Result<(), ApiError> {
    let conns = lock(&self.conns);
    let c = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if c.upgrade_only || !c.safe_adopt {
      return Err(safe_adopt_required(server));
    }
    Ok(())
  }

  pub(crate) fn http_stream_conn(
    &self,
    server: &str,
  ) -> Result<(u64, CancellationToken), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.http_stream {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "当前 Agent 不支持文件动作",
        )
        .with_hint("请先运行 wharf ops upgrade"),
      );
    }
    Ok((conn.conn_id, conn.closed.clone()))
  }

  pub(crate) fn require_data_ops(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.data_ops {
      return Err(data_ops_required(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn service_repair_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.service_repair {
      return Err(
        ApiError::new(ErrorCode::AgentFailed, "agent 不支持服务修复")
          .with_hint(format!(
            "运行 wharf server upgrade {server} 后重试"
          )),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn host_ops_v1_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.host_ops_v1 {
      return Err(old_host_ops_agent(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn crash_guard_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.crash_guard {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          "agent 不支持重启循环保护",
        )
        .with_hint(format!(
          "运行 wharf server upgrade {server} 后重试"
        )),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn service_copy_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.service_copy {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          format!("服务器 {server} 的 agent 不支持服务复制"),
        )
        .with_hint(format!(
          "运行 wharf server upgrade {server} 后重试"
        )),
      );
    }
    Ok(conn.conn_id)
  }

  pub fn supports_migrate_v2(&self, server: &str) -> bool {
    self.require_migrate_v2(server).is_ok()
  }

  pub(crate) fn require_migrate_v2(
    &self,
    server: &str,
  ) -> Result<(), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.migrate_v2 {
      return Err(migrate_v2_required(server));
    }
    Ok(())
  }

  pub fn supports_safe_migrate(&self, server: &str) -> bool {
    self.require_safe_migrate(server).is_ok()
  }

  pub(crate) fn require_safe_migrate(
    &self,
    server: &str,
  ) -> Result<(), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.safe_migrate {
      return Err(safe_migrate_required(server));
    }
    Ok(())
  }

  pub fn require_core_move(
    &self,
    server: &str,
  ) -> Result<(), ApiError> {
    lock(&self.conns)
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?
      .require_core_move(server)
  }

  pub fn supports_backup_move(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.backup_move)
  }

  pub fn supports_host_units_v2(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled() && !c.upgrade_only && c.host_units_v2
    })
  }

  pub fn supports_backup_v2(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.backup_v2)
  }

  pub fn supports_safe_backup(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.safe_backup)
  }

  pub fn supports_build_v2(&self, server: &str) -> bool {
    self.build_v2_conn_id(server).is_some()
  }

  pub(crate) fn require_build_v2(
    &self,
    server: &str,
  ) -> Result<(), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.build_v2 {
      return Err(crate::build::old_git_agent(server));
    }
    Ok(())
  }

  pub(crate) fn build_v2_conn_id(&self, server: &str) -> Option<u64> {
    lock(&self.conns)
      .get(server)
      .filter(|c| {
        !c.closed.is_cancelled() && !c.upgrade_only && c.build_v2
      })
      .map(|c| c.conn_id)
  }

  pub fn supports_build_v3(&self, server: &str) -> bool {
    self.build_v3_conn_id(server, "").is_ok()
  }

  pub(crate) fn build_v3_conn_id(
    &self,
    server: &str,
    what: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.build_v3 {
      return Err(crate::build::old_build_v3_agent(server, what));
    }
    Ok(conn.conn_id)
  }

  pub fn supports_registry_v1(&self, server: &str) -> bool {
    self.registry_v1_conn_id(server, "").is_ok()
  }

  pub(crate) fn registry_v1_conn_id(
    &self,
    server: &str,
    what: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.registry_v1 {
      return Err(crate::build::old_registry_v1_agent(server, what));
    }
    Ok(conn.conn_id)
  }

  pub fn supports_edge_v2(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled() && !c.upgrade_only && c.edge_v2
    })
  }

  pub fn require_edge_v2(
    &self,
    server: &str,
    what: &str,
  ) -> Result<(), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.edge_v2 {
      return Err(old_edge_v2_agent(server, what));
    }
    Ok(())
  }

  #[cfg(test)]
  pub fn supports_troubleshoot_v1(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled() && !c.upgrade_only && c.troubleshoot_v1
    })
  }

  pub fn supports_safe_rollback(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.safe_rollback)
  }

  pub fn supports_gateway_probe(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.gateway_probe)
  }

  pub fn supports_frpc_reload(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.frpc_reload)
  }

  pub fn supports_backfill(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled() && !c.upgrade_only && c.backfill
    })
  }

  pub fn supports_plan_preflight(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled()
        && !c.upgrade_only
        && c.plan_preflight_v1
    })
  }

  pub(crate) fn task_runtime_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    check_task_runtime(server, conn)?;
    Ok(conn.conn_id)
  }

  pub(crate) fn task_limits_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.task_resource_limits {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持任务资源上限"),
        )
        .with_hint("运行 wharf ops upgrade 后重新运行任务")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn task_artifacts_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.task_artifacts {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持定时任务产物读取"
          ),
        )
        .with_hint("先升级 agent：wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub fn supports_monitor_v2(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled() && !c.upgrade_only && c.monitor_v2
    })
  }

  pub(crate) fn scheduled_restart_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.safe_gateway {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持定时温和重启"),
        )
        .with_hint("运行 wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub fn supports_safe_gateway(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.safe_gateway)
  }

  pub fn supports_project_recover(&self, server: &str) -> bool {
    lock(&self.conns).get(server).is_some_and(|c| {
      !c.closed.is_cancelled()
        && !c.upgrade_only
        && c.project_recover_v1
    })
  }

  pub fn supports_data_cleanup(&self, server: &str) -> bool {
    self.require_data_cleanup(server).is_ok()
  }

  pub(crate) fn require_data_cleanup(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    check_data_cleanup(server, conn)?;
    Ok(conn.conn_id)
  }

  pub fn supports_safe_delete(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.safe_delete)
  }

  pub fn supports_files_upload_v2(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.files_upload_v2)
  }

  pub fn supports_safe_upgrade(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.safe_upgrade)
  }

  pub fn supports_upgrade_pull_v2(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| c.upgrade_pull_v2)
  }

  pub fn supports_backup_isolation(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.backup_isolation)
  }

  pub fn gateway_extra_files(&self, server: &str) -> Option<bool> {
    lock(&self.conns)
      .get(server)
      .map(|c| !c.upgrade_only && c.gateway_extra_files)
  }

  pub fn supports_gateway_runtime(&self, server: &str) -> bool {
    lock(&self.conns)
      .get(server)
      .is_some_and(|c| !c.upgrade_only && c.gateway_runtime)
  }

  pub fn gateway_snippets(&self, server: &str) -> Option<bool> {
    lock(&self.conns)
      .get(server)
      .map(|conn| !conn.upgrade_only && conn.gateway_snippets)
  }

  pub fn gateway_certs(&self, server: &str) -> Option<bool> {
    lock(&self.conns)
      .get(server)
      .map(|c| !c.upgrade_only && c.gateway_certs)
  }

  pub fn supports_net_probe(
    &self,
    server: &str,
    container: bool,
  ) -> Result<(), ApiError> {
    self.net_probe_conn_id(server, container).map(|_| ())
  }

  pub(crate) fn net_probe_conn_id(
    &self,
    server: &str,
    container: bool,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    conn.check_net_probe(server, container)?;
    Ok(conn.conn_id)
  }

  pub fn log_watches(
    &self,
    server: &str,
    watches: Vec<wharf_api_types::service_checks::LogWatch>,
  ) {
    if let Some(conn) = lock(&self.conns).get(server)
      && !conn.upgrade_only
      && conn
        .ctrl_tx
        .try_send(CoreMsg::LogWatches { watches })
        .is_err()
    {
      conn.closed.cancel();
    }
  }

  /// 当前连接的编号，每次重连都会变。不在线时是 `None`。
  pub fn conn_id(&self, server: &str) -> Option<u64> {
    lock(&self.conns).get(server).map(|c| c.conn_id)
  }

  /// 控制面到 agent 的往返延迟。还没测到时是 `None`。
  pub fn rtt_ms(&self, server: &str) -> Option<u32> {
    let conns = lock(&self.conns);
    let ms = conns.get(server)?.rtt_ms.load(Ordering::Relaxed);
    (ms != u64::MAX).then_some(ms as u32)
  }

  /// 发一个请求并等待结果。
  pub async fn call<T: DeserializeOwned>(
    &self,
    server: &str,
    op: AgentOp,
    timeout: Duration,
    progress: Option<ProgressFn>,
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    self
      .call_as(self.new_id(), server, op, timeout, progress, cancel)
      .await
  }

  /// 请求编号。要在请求进行中给它发输入（终端）时，先拿编号再 [Self::call_as]。
  pub fn new_id(&self) -> u64 {
    self.next_id.fetch_add(1, Ordering::Relaxed) + 1
  }

  /// 给进行中的请求发输入。连接已断开或输入队列满时返回 false（仅断开该会话，不踢断 Agent）。
  pub async fn input(
    &self,
    server: &str,
    id: u64,
    input: TerminalInput,
  ) -> bool {
    let conn = lock(&self.conns).get(server).cloned();
    let Some(conn) = conn else {
      return false;
    };
    tokio::time::timeout(
      Duration::from_secs(1),
      conn.input_tx.send(CoreMsg::Input { id, input }),
    )
    .await
    .is_ok_and(|result| result.is_ok())
  }

  pub async fn call_as<T: DeserializeOwned>(
    &self,
    id: u64,
    server: &str,
    op: AgentOp,
    timeout: Duration,
    progress: Option<ProgressFn>,
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    let conn = lock(&self.conns)
      .get(server)
      .cloned()
      .ok_or_else(|| offline(server))?;
    Self::call_conn(
      id,
      server,
      conn,
      op,
      CallTimeout::Fixed(timeout),
      (progress, None),
      cancel,
    )
    .await
  }

  /// 发一个按进度判活的请求：只要 `timeout.on_progress` 判定有真实进展就不超时，
  /// 仅在连续 `stall` 无进展或总时长超过 `max` 时终止并通知 agent 取消。
  pub async fn call_with_progress_timeout<T: DeserializeOwned>(
    &self,
    server: &str,
    op: AgentOp,
    timeout: ProgressTimeout,
    progress: Option<ProgressFn>,
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    let conn = lock(&self.conns)
      .get(server)
      .cloned()
      .ok_or_else(|| offline(server))?;
    Self::call_conn(
      self.new_id(),
      server,
      conn,
      op,
      CallTimeout::Progress(timeout),
      (progress, None),
      cancel,
    )
    .await
  }

  pub async fn call_bound<T: DeserializeOwned>(
    &self,
    (server, conn_id): (&str, u64),
    op: AgentOp,
    timeout: Duration,
    progress: Option<ProgressFn>,
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    let conn = lock(&self.conns)
      .get(server)
      .filter(|c| c.conn_id == conn_id && !c.closed.is_cancelled())
      .cloned()
      .ok_or_else(|| offline(server))?;
    Self::call_conn(
      self.new_id(),
      server,
      conn,
      op,
      CallTimeout::Fixed(timeout),
      (progress, None),
      cancel,
    )
    .await
  }

  pub async fn call_bound_with_progress_timeout<
    T: DeserializeOwned,
  >(
    &self,
    (server, conn_id): (&str, u64),
    op: AgentOp,
    timeout: ProgressTimeout,
    progress: Option<ProgressFn>,
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    let conn = lock(&self.conns)
      .get(server)
      .filter(|c| c.conn_id == conn_id && !c.closed.is_cancelled())
      .cloned()
      .ok_or_else(|| offline(server))?;
    Self::call_conn(
      self.new_id(),
      server,
      conn,
      op,
      CallTimeout::Progress(timeout),
      (progress, None),
      cancel,
    )
    .await
  }

  pub fn supports_deploy_v2(&self, server: &str) -> bool {
    self.deploy_v2_conn_id(server, "").is_ok()
  }

  pub(crate) fn deploy_v2_conn_id(
    &self,
    server: &str,
    what: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    conn.require_deploy_v2(server, what)?;
    Ok(conn.conn_id)
  }

  pub(crate) fn shared_volumes_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.shared_volumes {
      return Err(shared_volumes_required(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn supports_shared_volumes(&self, server: &str) -> bool {
    self.shared_volumes_conn_id(server).is_ok()
  }

  pub(crate) fn exec_v2_conn_id(
    &self,
    server: &str,
    feature: &str,
  ) -> Result<u64, ApiError> {
    self.exec_connection(server).and_then(|(id, supported)| {
      if supported {
        Ok(id)
      } else {
        Err(
          ApiError::new(
            ErrorCode::Conflict,
            format!(
              "服务器 {server} 的 agent 版本旧，不支持{feature}"
            ),
          )
          .with_hint("先升级 agent：wharf ops upgrade"),
        )
      }
    })
  }

  pub(crate) fn host_exec_connection(
    &self,
    server: &str,
  ) -> Result<(u64, bool), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if !conn.host_shell || conn.upgrade_only {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持宿主机命令"),
        )
        .with_hint("先升级 agent：wharf ops upgrade"),
      );
    }
    Ok((conn.conn_id, conn.exec_v2))
  }

  fn exec_connection(
    &self,
    server: &str,
  ) -> Result<(u64, bool), ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|c| !c.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    Ok((conn.conn_id, !conn.upgrade_only && conn.exec_v2))
  }

  pub(crate) async fn call_optional_bound<T: DeserializeOwned>(
    &self,
    server: &str,
    conn: Option<u64>,
    op: AgentOp,
    timeout: Duration,
    progress: Option<ProgressFn>,
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    if let Some(conn) = conn {
      self
        .call_bound((server, conn), op, timeout, progress, cancel)
        .await
    } else {
      self.call(server, op, timeout, progress, cancel).await
    }
  }

  pub(crate) fn workload_egress_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.workload_egress_v1 {
      return Err(old_workload_egress_agent(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn project_files_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.project_files_v2 {
      return Err(old_project_files_agent(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn host_bind_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.safe_host_bind_v2 {
      return Err(old_host_bind_agent(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn compose_env_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.compose_env_v2 {
      return Err(old_compose_env_agent(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn named_network_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.named_networks_v1 {
      return Err(old_network_agent(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn live_limits_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.live_limits_update {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持原地更新资源上限"),
        )
        .with_hint("运行 wharf ops upgrade 后重新 plan")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn runtime_options_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.service_runtime_opts {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持运行参数"),
        )
        .with_hint("运行 wharf ops upgrade 后重新 plan")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn safe_delete_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.safe_delete {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，无法安全删除项目"
          ),
        )
        .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn files_v2_conn_id(
    &self,
    server: &str,
    feature: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.files_v2 {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 版本旧，不支持{feature}"),
        )
        .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn task_files_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.task_data_files {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持脚本任务 /data 文件管理"
          ),
        )
        .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn require_task_data_sync(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.task_data_sync {
      return Err(task_data_sync_required(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn require_task_data_backup(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only
      || !conn.task_data_backup
      || !conn.safe_backup
      || !conn.backup_v2
      || !conn.backup_isolation
    {
      return Err(task_data_backup_required(server));
    }
    Ok(conn.conn_id)
  }

  pub(crate) fn extra_logs_conn_id(
    &self,
    server: &str,
  ) -> Result<u64, ApiError> {
    let conns = lock(&self.conns);
    let conn = conns
      .get(server)
      .filter(|conn| !conn.closed.is_cancelled())
      .ok_or_else(|| offline(server))?;
    if conn.upgrade_only || !conn.files_v2 || !conn.extra_logs_v1 {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持文件日志"),
        )
        .with_hint("运行 wharf ops upgrade"),
      );
    }
    Ok(conn.conn_id)
  }

  pub(crate) async fn dispatch_cleanup(
    &self,
    server: &str,
    service: &str,
    progress: ProgressFn,
    cancel: &CancellationToken,
    guard: crate::locks::OpLockGuard,
  ) -> Result<wharf_api_types::agent::RemoveDataResult, ApiError> {
    let conn = lock(&self.conns)
      .get(server)
      .cloned()
      .ok_or_else(|| offline(server))?;
    Self::call_conn(
      self.new_id(),
      server,
      conn,
      AgentOp::RemoveData {
        service: service.to_string(),
      },
      CallTimeout::Fixed(Duration::from_secs(30 * 60)),
      (Some(progress), Some((guard, service.to_string()))),
      cancel,
    )
    .await
  }

  async fn call_conn<T: DeserializeOwned>(
    id: u64,
    server: &str,
    conn: Conn,
    mut op: AgentOp,
    timeout: CallTimeout,
    (progress, dispatch_guard): (
      Option<ProgressFn>,
      Option<(crate::locks::OpLockGuard, String)>,
    ),
    cancel: &CancellationToken,
  ) -> Result<T, ApiError> {
    if conn.upgrade_only || !conn.registry_v1 {
      strip_pull_creds(&mut op);
    }
    if matches!(
      &op,
      AgentOp::CoreMoveCheck(_)
        | AgentOp::CoreMovePrepare(_)
        | AgentOp::CoreMoveFetch(_)
        | AgentOp::CoreMoveStage(_)
        | AgentOp::SetCoreUrl(_)
        | AgentOp::CoreMoveControl(_)
    ) || matches!(&op, AgentOp::CleanupDelete(job) if job.kind == wharf_api_types::agent::CleanupKind::CoreMoveRetired)
      || matches!(&op, AgentOp::SyncServe(job) if job.kind == wharf_api_types::agent::SyncKind::CoreMovePackage)
      || matches!(&op, AgentOp::SyncPush(job) if job.kind == wharf_api_types::agent::SyncKind::CoreMovePackage)
    {
      conn.require_core_move(server)?;
    }
    if matches!(
      &op,
      AgentOp::CleanupScan(_) | AgentOp::CleanupDelete(_)
    ) {
      check_data_cleanup(server, &conn)?;
    }
    if !conn.monitor_v2
      && match &op {
        AgentOp::HttpCheck(job) => !job.headers.is_empty(),
        AgentOp::ComposeEnvCheck { .. } => true,
        AgentOp::ProjectUp(up) => {
          up.readiness.as_ref().is_some_and(|p| !p.headers.is_empty())
        }
        _ => false,
      }
    {
      return Err(crate::monitor::old_agent(server));
    }
    if let AgentOp::ProjectUp(up) = &op {
      if up.init.is_some() {
        conn.require_deploy_v2(server, "部署前初始化")?;
      } else if wharf_api_types::compose::parse_compose_max_grace_secs(
        &up.compose,
      ) > 150
      {
        conn
          .require_deploy_v2(server, "超过 150 秒的优雅停机超时")?;
      }
    }
    if (matches!(&op, AgentOp::ImportRead(_))
      || matches!(&op, AgentOp::ProjectUp(up) if up.pull_missing_only))
      && (conn.upgrade_only || !conn.safe_adopt)
    {
      return Err(safe_adopt_required(server));
    }
    if (matches!(&op, AgentOp::SyncServe(job) if job.kind.is_service_data())
      || matches!(&op, AgentOp::SyncPush(job) if job.kind.is_service_data())
      || matches!(&op, AgentOp::ProjectMounts { .. })
      || matches!(&op, AgentOp::ProjectUp(up) if up.no_start && !up.pull_missing_only))
      && (conn.upgrade_only || !conn.safe_migrate)
    {
      return Err(safe_migrate_required(server));
    }
    if matches!(
      &op,
      AgentOp::AdoptDataInspect(_)
        | AgentOp::AdoptDataCopy(_)
        | AgentOp::DataManifest { .. }
        | AgentOp::DataSqliteSnap { .. }
        | AgentOp::DataSqliteRead { .. }
        | AgentOp::DataSqliteClose { .. }
        | AgentOp::Files(
          wharf_api_types::agent::FilesOp::DataMkdir { .. }
            | wharf_api_types::agent::FilesOp::Remove { .. }
            | wharf_api_types::agent::FilesOp::AbortWrite { .. }
            | wharf_api_types::agent::FilesOp::DataWrite { .. }
        )
    ) && (conn.upgrade_only || !conn.data_ops)
    {
      return Err(data_ops_required(server));
    }
    if matches!(
      &op,
      AgentOp::Files(
        wharf_api_types::agent::FilesOp::HostInspect { .. }
          | wharf_api_types::agent::FilesOp::HostMkdir { .. }
          | wharf_api_types::agent::FilesOp::HostRead { .. }
          | wharf_api_types::agent::FilesOp::HostWrite { .. }
          | wharf_api_types::agent::FilesOp::HostAbort { .. }
      )
    ) && (conn.upgrade_only || !conn.host_files_v2)
    {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          "agent 不支持宿主机文件传输",
        )
        .with_hint(format!(
          "运行 wharf server upgrade {server} 后重试"
        )),
      );
    }
    if matches!(&op, AgentOp::ServiceRepair(_))
      && (conn.upgrade_only || !conn.service_repair)
    {
      return Err(
        ApiError::new(ErrorCode::AgentFailed, "agent 不支持服务修复")
          .with_hint(format!(
            "运行 wharf server upgrade {server} 后重试"
          )),
      );
    }
    if matches!(
      &op,
      AgentOp::HostUnitAction { .. }
        | AgentOp::PruneV2(_)
        | AgentOp::RemoveImage { .. }
        | AgentOp::HostPorts
    ) && (conn.upgrade_only || !conn.host_ops_v1)
    {
      return Err(old_host_ops_agent(server));
    }
    if matches!(
      &op,
      AgentOp::ServiceTop { .. } | AgentOp::DiskGhostFiles { .. }
    ) && (conn.upgrade_only || !conn.obs_v1)
    {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          format!("服务器 {server} 的 agent 版本旧，不支持深度观测"),
        )
        .with_hint(format!(
          "运行 wharf server upgrade {server} 后重试"
        )),
      );
    }
    if matches!(
      &op,
      AgentOp::EgressLog { .. }
        | AgentOp::ServiceInspect { .. }
        | AgentOp::ServiceEnvLive { .. }
        | AgentOp::ServiceDebug(_)
    ) && (conn.upgrade_only || !conn.troubleshoot_v1)
    {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持无侵入排障操作"
          ),
        )
        .with_hint(format!(
          "运行 wharf server upgrade {server} 后重试"
        )),
      );
    }
    if matches!(&op, AgentOp::HostUnitsWith { .. })
      && (conn.upgrade_only || !conn.host_units_v2)
    {
      op = AgentOp::HostUnits;
    }
    if matches!(&op, AgentOp::CrashGuard(_))
      && (conn.upgrade_only || !conn.crash_guard)
    {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          "agent 不支持重启循环保护",
        )
        .with_hint(format!(
          "运行 wharf server upgrade {server} 后重试"
        )),
      );
    }
    if (matches!(&op, AgentOp::ServiceCopy(_))
      || matches!(&op, AgentOp::SyncServe(job) if job.kind == wharf_api_types::agent::SyncKind::CloneData)
      || matches!(&op, AgentOp::SyncPush(job) if job.kind == wharf_api_types::agent::SyncKind::CloneSource))
      && (conn.upgrade_only || !conn.service_copy)
    {
      return Err(
        ApiError::new(ErrorCode::AgentFailed, "agent 不支持服务复制")
          .with_hint(format!(
            "运行 wharf server upgrade {server} 后重试"
          )),
      );
    }
    if (matches!(&op, AgentOp::DirSpace { kind, .. } if !kind.is_task_data())
      || matches!(&op, AgentOp::SyncPush(p) if p.bwlimit_kbps.is_some())
      || matches!(&op, AgentOp::Restic(j) if j.bwlimit_kbps.is_some()))
      && (conn.upgrade_only || !conn.migrate_v2)
    {
      return Err(migrate_v2_required(server));
    }
    if let AgentOp::Build(job) = &mut op
      && job.expected_commit.is_some()
      && !conn.safe_migrate
    {
      job.force = true;
    }
    if (matches!(&op, AgentOp::GatewayProbe(_))
      && !conn.gateway_probe)
      || (matches!(&op, AgentOp::GatewayRuntime { .. })
        && (conn.upgrade_only || !conn.gateway_runtime))
      || (matches!(&op, AgentOp::LinkApply(_)) && !conn.frpc_reload)
      || (matches!(&op, AgentOp::ProjectRecover { .. })
        && (conn.upgrade_only || !conn.project_recover_v1))
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 不支持该操作"),
        )
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    let requires_exec_v2 = match &op {
      AgentOp::ServiceExec(_) => true,
      AgentOp::HostExec(job) => job.stream,
      AgentOp::Logs { container, .. }
      | AgentOp::ProjectRestart { container, .. } => {
        container.is_some()
      }
      AgentOp::TaskRun(job) => {
        matches!(&job.how, wharf_api_types::agent::TaskHow::Exec { env, .. } if !env.is_empty())
      }
      _ => false,
    };
    if requires_exec_v2 && (conn.upgrade_only || !conn.exec_v2) {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 版本旧"),
        )
        .with_hint("先升级 agent：wharf ops upgrade"),
      );
    }
    let cancel_grace = match &op {
      AgentOp::HostExec(_)
      | AgentOp::ShellSession(_)
      | AgentOp::ServiceExec(_)
      | AgentOp::ServiceDebug(_)
      | AgentOp::TaskRuntime(_)
      | AgentOp::TaskRun(_) => Some(Duration::from_secs(15)),
      AgentOp::LinkApply(_) => Some(Duration::from_secs(90)),
      AgentOp::ServiceStopForData { .. } => {
        Some(Duration::from_secs(250))
      }
      AgentOp::Restic(job)
        if matches!(
          job.action,
          wharf_api_types::agent::ResticAction::Backup { .. }
            | wharf_api_types::agent::ResticAction::Restore { .. }
            | wharf_api_types::agent::ResticAction::Prune
            | wharf_api_types::agent::ResticAction::PruneV2 { .. }
        ) =>
      {
        Some(Duration::from_secs(45))
      }
      _ => None,
    };
    if matches!(
      &op,
      AgentOp::ProjectDown { purge: true, .. }
        | AgentOp::BindMountUsers(_)
    ) && (conn.upgrade_only || !conn.shared_volumes)
    {
      return Err(shared_volumes_required(server));
    }
    if let AgentOp::Egress(cfg) = &op
      && let Some(route) = &cfg.route
      && !conn.egress_proxy_auth
      && std::iter::once(route)
        .chain(route.alternates.iter())
        .any(|r| !r.token.is_empty() && r.exit.contains("://"))
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!("服务器 {server} 的 agent 不支持外部出口认证"),
      ));
    }
    use wharf_api_types::agent::{ResticAction, ResticRepo};
    let needs_backup_move = match &op {
      AgentOp::SyncServe(job) => {
        !job.kind.is_service_data() && !job.kind.is_task_data()
      }
      AgentOp::SyncPush(job) => {
        !job.kind.is_service_data() && !job.kind.is_task_data()
      }
      AgentOp::Restic(job) => {
        matches!(job.repo, ResticRepo::LocalCore)
          || matches!(job.action, ResticAction::RepoNonempty)
      }
      _ => false,
    };
    if needs_backup_move && (conn.upgrade_only || !conn.backup_move) {
      return Err(crate::backup_move::old_agent(server));
    }
    if let AgentOp::Restic(job) = &op
      && job.action.needs_backup_v2()
      && (conn.upgrade_only || !conn.backup_v2)
    {
      return Err(crate::backup::old_backup_v2(server));
    }
    if let AgentOp::Restic(job) = &op
      && matches!(job.action, ResticAction::Check)
      && (conn.upgrade_only || !conn.backup_check)
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!("服务器 {server} 的 agent 不支持备份校验"),
      ));
    }
    if matches!(&op, AgentOp::TaskRuntime(_))
      || matches!(&op, AgentOp::TaskRun(j) if matches!(&j.how, wharf_api_types::agent::TaskHow::Script { local_image: true, .. }))
    {
      check_task_runtime(server, &conn)?;
    }
    let needs_safe_backup = match &op {
      AgentOp::ServiceStopForData { .. }
      | AgentOp::PruneRestore { .. } => true,
      AgentOp::ProjectStart { containers, .. } => {
        !containers.is_empty()
      }
      AgentOp::Restic(job) => matches!(
        job.action,
        wharf_api_types::agent::ResticAction::Preflight(_)
          | wharf_api_types::agent::ResticAction::Unlock { .. }
          | wharf_api_types::agent::ResticAction::Backup { .. }
          | wharf_api_types::agent::ResticAction::Restore { .. }
      ),
      _ => false,
    };
    if needs_safe_backup && (conn.upgrade_only || !conn.safe_backup) {
      return Err(crate::backup::old_agent(server));
    }
    use wharf_api_types::agent::{BuildFetch, TaskHow};
    let fetch = match &op {
      AgentOp::Build(job) => Some(&job.fetch),
      AgentOp::EdgeBuild(job) => Some(&job.fetch),
      AgentOp::ResolveCommit(job) => Some(&job.fetch),
      _ => None,
    };
    if !conn.build_v2 {
      if matches!(fetch, Some(BuildFetch::Git { user: Some(_), .. }))
      {
        return Err(crate::build::old_git_agent(server));
      }
      if (matches!(&op, AgentOp::Build(_) | AgentOp::EdgeBuild(_))
        || matches!(&op, AgentOp::TaskRun(job) if matches!(&job.how, TaskHow::Script { .. })))
        && let Some(progress) = &progress
      {
        progress(crate::build::old_agent_warning(server));
      }
    }
    if let AgentOp::Build(job) = &op {
      let v3_what = if !job.build_secrets.is_empty() {
        Some("构建期密钥（build_secrets）")
      } else if !job.build_args.is_empty() {
        Some("构建参数（build_args）")
      } else if job.target.is_some() {
        Some("多阶段构建目标（target）")
      } else if job.no_cache {
        Some("无缓存重建（--no-cache）")
      } else {
        None
      };
      if let Some(what) = v3_what
        && (conn.upgrade_only || !conn.build_v3)
      {
        return Err(crate::build::old_build_v3_agent(server, what));
      }
      if job.push_to.is_some()
        && (conn.upgrade_only || !conn.registry_v1)
      {
        return Err(crate::build::old_registry_v1_agent(
          server,
          "构建后推送镜像（push_to）",
        ));
      }
    }
    if let AgentOp::EdgeBuild(job) = &op {
      let v2_what = if job.upload_only {
        Some("Worker 仅上传版本（--upload-only）")
      } else if job.build_image.is_some() {
        Some("自定义边缘构建镜像（build_image）")
      } else {
        None
      };
      if let Some(what) = v2_what
        && (conn.upgrade_only || !conn.edge_v2)
      {
        return Err(old_edge_v2_agent(server, what));
      }
    }
    let workload_egress = match &op {
      AgentOp::WorkloadEgressStatus => true,
      AgentOp::ProjectUp(up) => up.workload_egress,
      AgentOp::TaskRun(job) => job.workload_no_proxy.is_some(),
      AgentOp::HostExec(job) => job.workload_no_proxy.is_some(),
      _ => false,
    };
    if workload_egress
      && (conn.upgrade_only || !conn.workload_egress_v1)
    {
      return Err(old_workload_egress_agent(server));
    }
    if matches!(&op, AgentOp::ProjectUp(up) if !up.volume_owners.is_empty() || !up.project_files.is_empty())
      && (conn.upgrade_only || !conn.project_files_v2)
    {
      return Err(old_project_files_agent(server));
    }
    if (matches!(&op, AgentOp::HostBindCheck { .. })
      || matches!(&op, AgentOp::ProjectUp(up) if !up.host_binds.is_empty()))
      && (conn.upgrade_only || !conn.safe_host_bind_v2)
    {
      return Err(old_host_bind_agent(server));
    }
    if (matches!(&op, AgentOp::ComposeEnvCheck { .. })
      || matches!(&op, AgentOp::ProjectUp(up) if up.project_env.is_some()))
      && (conn.upgrade_only || !conn.compose_env_v2)
    {
      return Err(old_compose_env_agent(server));
    }
    if (matches!(&op, AgentOp::NamedNetworksCheck { .. })
      || matches!(&op, AgentOp::ProjectUp(up) if !up.networks.is_empty()))
      && (conn.upgrade_only || !conn.named_networks_v1)
    {
      return Err(old_network_agent(server));
    }
    if matches!(&op, AgentOp::RemoveData { .. })
      && (conn.upgrade_only || !conn.safe_delete)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，无法安全清理数据"
          ),
        )
        .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    if matches!(
      &op,
      AgentOp::RotateAgentKey(_) | AgentOp::TrustCoreKey(_)
    ) && !conn.key_rotation
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "agent 不支持在线轮换密钥",
      ));
    }
    if matches!(&op, AgentOp::ProbeCoreHost(_)) && !conn.core_probe {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "agent 不支持控制面同机校验",
      ));
    }
    if matches!(&op, AgentOp::SshLogins) && !conn.ssh_logins {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "agent 不支持采集 SSH 登录",
      ));
    }
    if let AgentOp::NetProbe(job) = &op {
      conn.check_net_probe(server, job.container.is_some())?;
    }
    if matches!(&op, AgentOp::AccessLogs(_))
      && (conn.upgrade_only || !conn.access_logs)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "网关所在机器的 agent 版本旧，不支持访问日志",
        )
        .with_hint("运行 wharf ops upgrade"),
      );
    }
    if matches!(
      &op,
      AgentOp::Restic(job) if matches!(job.action, wharf_api_types::agent::ResticAction::ListKeys)
    ) && (conn.upgrade_only || !conn.backup_isolation)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持备份密钥管理"
          ),
        )
        .with_hint("运行 wharf ops upgrade"),
      );
    }
    if let AgentOp::ProjectUp(job) = &op
      && matches!(
        job.project.as_str(),
        crate::render::BACKUP_PROJECT
          | crate::render::CORE_BACKUP_PROJECT
      )
      && (conn.upgrade_only || !conn.backup_isolation)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 版本旧，不支持隔离备份"),
        )
        .with_hint("运行 wharf ops upgrade"),
      );
    }
    if matches!(&op, AgentOp::AlpineSecDb { .. })
      && (conn.upgrade_only || !conn.alpine_secdb_v1)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "agent 不支持查询 Alpine SecDB",
        )
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    if let AgentOp::Upgrade(job) = &op
      && (job.rollback_image.is_some()
        || job.restore_snapshot.is_some())
      && (conn.upgrade_only || !conn.exec_guard_v1)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本较旧，不支持控制面回滚"
          ),
        )
        .with_hint("先升级该服务器的 agent 后重试")
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    if conn.upgrade_only
      && !matches!(
        &op,
        AgentOp::Upgrade(_)
          | AgentOp::UpgradePrepare(_)
          | AgentOp::UpgradeLog
      )
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 协议版本和控制面不一致，只能升级"),
        )
        .with_hint("运行 wharf ops upgrade 把 agent 升到和控制面一致"),
      );
    }
    if matches!(
      &op,
      AgentOp::HostTerminal { .. } | AgentOp::ShellSession(_)
    ) && !conn.shell_sessions
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "agent 不支持按用户登录和持续会话",
        )
        .with_hint("请先运行 wharf ops upgrade"),
      );
    }
    if matches!(
      &op,
      AgentOp::HostTerminal { .. }
        | AgentOp::HostExec(_)
        | AgentOp::ShellSession(_)
    ) && !conn.host_shell
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 还不支持宿主机终端"),
        )
        .with_hint("请先运行 wharf ops upgrade"),
      );
    }
    if matches!(&op, AgentOp::Egress(cfg) if cfg.route.as_ref().is_some_and(|route|
      route.strict || !route.alternates.is_empty() || route.exit.contains("://")))
      && (conn.upgrade_only || !conn.egress_v2)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "agent 不支持多出口、严格模式或外部上游",
        )
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    if matches!(&op, AgentOp::TaskFiles { .. })
      && (conn.upgrade_only || !conn.task_data_files)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持脚本任务 /data 文件管理"
          ),
        )
        .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
        .suggest("wharf ops upgrade"),
      );
    }
    if (matches!(&op, AgentOp::SyncServe(job) if job.kind.is_task_data())
      || matches!(&op, AgentOp::SyncPush(job) if job.kind.is_task_data())
      || matches!(&op, AgentOp::DirSpace { kind, .. } if kind.is_task_data()))
      && (conn.upgrade_only || !conn.task_data_sync)
    {
      return Err(task_data_sync_required(server));
    }
    if matches!(&op, AgentOp::Restic(job) if job.target.is_task_data())
      && (conn.upgrade_only
        || !conn.task_data_backup
        || !conn.safe_backup
        || !conn.backup_v2)
    {
      return Err(task_data_backup_required(server));
    }
    if matches!(&op, AgentOp::Forward(job) if job.target.is_some())
      && (conn.upgrade_only || !conn.forward_target_v1)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "agent 不支持宿主机地址转发",
        )
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    if matches!(&op, AgentOp::PlanPreflight(_))
      && (conn.upgrade_only || !conn.plan_preflight_v1)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 版本旧，不支持计划空跑校验"
          ),
        )
        .suggest(format!("wharf server upgrade {server}")),
      );
    }
    if matches!(&op, AgentOp::Forward(_)) && !conn.forward {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务器 {server} 的 agent 还不支持端口转发"),
        )
        .with_hint("请先运行 wharf ops upgrade"),
      );
    }
    if matches!(&op, AgentOp::DiagnoseContainer { .. })
      && !conn.container_diagnosis
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "agent 版本旧，升级后能看到原因（wharf ops upgrade）",
      ));
    }
    if matches!(
      &op,
      AgentOp::ServiceSessions { .. }
        | AgentOp::ServiceSessionKill { .. }
    ) && !conn.service_sessions
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!(
            "服务器 {server} 的 agent 还不支持服务终端会话管理"
          ),
        )
        .with_hint("请先运行 wharf ops upgrade"),
      );
    }
    let (timeout, stall_wait, stall_secs, progress) = match timeout {
      CallTimeout::Fixed(d) => (d, None, None, progress),
      CallTimeout::Progress(pt) => {
        let (activity_tx, activity_rx) =
          tokio::sync::watch::channel(tokio::time::Instant::now());
        let on_progress = std::sync::Mutex::new(pt.on_progress);
        let outer = progress;
        let wrapped: ProgressFn = Arc::new(move |line: String| {
          let advanced =
            on_progress.lock().is_ok_and(|mut check| check(&line));
          if advanced {
            activity_tx.send_replace(tokio::time::Instant::now());
          }
          if let Some(outer) = &outer {
            outer(line);
          }
        });
        (
          pt.max,
          Some((pt.stall, activity_rx)),
          Some(pt.stall.as_secs()),
          Some(wrapped),
        )
      }
    };
    let (done, mut rx) = oneshot::channel();
    lock(&conn.pending).insert(id, Pending { done, progress });
    let _in_flight = InFlight { conn: &conn, id };
    let activating_key = matches!(
      &op,
      AgentOp::RotateAgentKey(job)
        if matches!(job.phase, wharf_api_types::agent::KeyRotatePhase::Activate)
    );
    let changes_core_url = matches!(&op, AgentOp::SetCoreUrl(_));
    let http =
      matches!(&op, AgentOp::HttpFetch(_) | AgentOp::HttpStream(_));
    let sent = tokio::select! {
      biased;
      _ = cancel.cancelled() => {
        lock(&conn.pending).remove(&id);
        return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
      },
      _ = conn.closed.cancelled() => return Err(offline(server)),
      sent = tokio::time::timeout(
      Duration::from_secs(5),
      conn.ctrl_tx.send(CoreMsg::Request {
        id,
        timeout_ms: timeout.as_millis() as u64,
        op,
      }),
      ) => sent,
    };
    if let Some((guard, service)) = &dispatch_guard {
      guard.release_apply(service);
    }
    if !matches!(sent, Ok(Ok(()))) {
      lock(&conn.pending).remove(&id);
      return Err(offline(server));
    }
    let abort = |code: ErrorCode, message: String| {
      lock(&conn.pending).remove(&id);
      if conn.ctrl_tx.try_send(CoreMsg::Cancel { id }).is_err() {
        conn.closed.cancel();
      }
      ApiError::new(code, message)
    };
    let result = tokio::select! {
      biased;
      result = &mut rx => result.unwrap_or_else(|_| Err(offline(server))),
      _ = conn.closed.cancelled() => Err(offline(server)),
      _ = wait_for_stall(stall_wait) => Err(abort(
        ErrorCode::Timeout,
        format!(
          "服务器 {server} 连续 {} 秒无进展，已终止",
          stall_secs.unwrap_or(0)
        ),
      )),
      _ = tokio::time::sleep(timeout + cancel_grace.unwrap_or(GRACE)) => Err(abort(
        ErrorCode::Timeout,
        format!("服务器 {server} 超过 {} 秒没有响应", timeout.as_secs()),
      )),
      _ = cancel.cancelled() => {
        if let Some(grace) = cancel_grace {
          // 数据操作先等 agent 收尾。停服已成功时仍需返回原容器列表。
          if conn.ctrl_tx.try_send(CoreMsg::Cancel { id }).is_err() {
            conn.closed.cancel();
          }
          tokio::select! {
            result = &mut rx => result.unwrap_or_else(|_| Err(offline(server))),
            _ = conn.closed.cancelled() => Err(offline(server)),
            _ = tokio::time::sleep(grace) => Err(abort(ErrorCode::Timeout, "未收到 agent 收尾确认".into())),
          }
        } else {
          Err(abort(ErrorCode::Cancelled, "已取消".into()))
        }
      },
    };
    // SetCoreUrl can close this socket after persisting the new URL.
    let result = match result {
      Err(e)
        if changes_core_url && e.code == ErrorCode::AgentOffline =>
      {
        Ok(serde_json::Value::Null)
      }
      other => other,
    };
    let value = result.map_err(|e| {
      // 入队前离线可以确定没发出，入队后断线不能再当成未送达。
      if http && e.code == ErrorCode::AgentOffline {
        return ApiError::new(
          ErrorCode::AgentFailed,
          "Agent 连接中断",
        );
      }
      // 请求已发出，断线不能证明 agent 没有切换密钥。
      if activating_key && e.code == ErrorCode::AgentOffline {
        return ApiError::new(
          ErrorCode::Timeout,
          "未收到 agent 密钥切换确认",
        );
      }
      crate::external_status::agent_failure(e, server)
    })?;
    serde_json::from_value(value).map_err(|e| {
      ApiError::internal(format!("agent 返回的数据无法解析：{e}"))
    })
  }

  fn register(&self, server: &str, conn: Conn) {
    if let Some(old) =
      lock(&self.conns).insert(server.to_string(), conn)
    {
      // 同一台服务器重复连接：旧连接作废。
      old.closed.cancel();
    }
  }

  fn unregister(&self, server: &str, conn: &Conn) {
    let mut conns = lock(&self.conns);
    if conns.get(server).is_some_and(|c| c.conn_id == conn.conn_id) {
      conns.remove(server);
    }
    drop(conns);
    for (_, pending) in lock(&conn.pending).drain() {
      let _ = pending.done.send(Err(offline(server)));
    }
  }
}

pub async fn agent_ws(
  State(state): State<Arc<AppState>>,
  ws: WebSocketUpgrade,
) -> Response {
  ws.max_message_size(crate::report_guard::MAX_WS_MESSAGE_BYTES)
    .on_upgrade(move |socket| async move {
      if let Err(e) = handle_socket(state, socket).await {
        tracing::warn!("agent 连接结束：{e}");
      }
    })
}

fn random_nonce() -> String {
  let mut bytes = [0u8; 24];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  hex::encode(bytes)
}

fn decode_key(hex_key: &str) -> Option<VerifyingKey> {
  let bytes: [u8; 32] = hex::decode(hex_key).ok()?.try_into().ok()?;
  VerifyingKey::from_bytes(&bytes).ok()
}

fn decode_sig(hex_sig: &str) -> Option<Signature> {
  let bytes: [u8; 64] = hex::decode(hex_sig).ok()?.try_into().ok()?;
  Some(Signature::from_bytes(&bytes))
}

async fn recv_text(socket: &mut WebSocket) -> anyhow::Result<String> {
  loop {
    let msg = tokio::time::timeout(HANDSHAKE_TIMEOUT, socket.recv())
      .await
      .map_err(|_| anyhow::anyhow!("握手超时"))?
      .ok_or_else(|| anyhow::anyhow!("连接关闭"))??;
    match msg {
      Message::Text(text) => return Ok(text.to_string()),
      Message::Close(_) => anyhow::bail!("连接关闭"),
      _ => continue,
    }
  }
}

async fn send_msg(
  socket: &mut WebSocket,
  msg: &CoreMsg,
) -> anyhow::Result<()> {
  tokio::time::timeout(
    SOCKET_WRITE_TIMEOUT,
    socket.send(Message::text(serde_json::to_string(msg)?)),
  )
  .await
  .map_err(|_| anyhow::anyhow!("发送 WebSocket 消息超时"))??;
  Ok(())
}

/// 协议版本是否兼容。旧 agent（含不发这个字段的 0）只能明文连接，只接受升级请求。
fn protocol_ok(agent: u32) -> bool {
  agent == PROTOCOL
}

/// 握手之后的收发：新 agent 全部加密；旧 agent 明文，只用于下发升级。
enum Wire {
  Plain,
  Sealed(Sealer, Opener),
}

impl Wire {
  fn encode(&mut self, msg: &CoreMsg) -> anyhow::Result<Message> {
    let text = serde_json::to_string(msg)?;
    Ok(match self {
      Wire::Plain => Message::text(text),
      Wire::Sealed(tx, _) => {
        Message::binary(tx.seal(text.as_bytes()))
      }
    })
  }

  /// `Ok(None)`：不是这种通道该收的帧，忽略。解密失败返回错误，调用方断开。
  fn decode(
    &mut self,
    msg: Message,
  ) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(match (self, msg) {
      (Wire::Plain, Message::Text(t)) => Some(t.as_bytes().to_vec()),
      (Wire::Sealed(_, rx), Message::Binary(b)) => Some(rx.open(&b)?),
      _ => None,
    })
  }
}

async fn handle_socket(
  state: Arc<AppState>,
  mut socket: WebSocket,
) -> anyhow::Result<()> {
  let nonce = random_nonce();
  send_msg(
    &mut socket,
    &CoreMsg::Challenge {
      nonce: nonce.clone(),
    },
  )
  .await?;
  let hello: AgentMsg =
    serde_json::from_str(&recv_text(&mut socket).await?)?;
  let AgentMsg::Hello {
    server,
    public_key,
    signature,
    nonce: agent_nonce,
    kx: agent_kx,
    version,
    protocol,
    host_shell,
    shell_sessions,
    runtime_v2,
    monitor_v2,
    task_artifacts,
    backfill,
    forward,
    service_checks,
    container_diagnosis,
    access_logs,
    net_probe,
    container_probe,
    ssh_logins,
    gateway_extra_files,
    gateway_certs,
    gateway_snippets,
    gateway_runtime,
    core_probe,
    backup_isolation,
    safe_delete,
    named_networks_v1,
    compose_env_v2,
    safe_host_bind_v2,
    project_files_v2,
    workload_egress_v1,
    egress_proxy_auth,
    service_runtime_opts,
    live_limits_update,
    task_resource_limits,
    data_cleanup,
    exec_v2,
    files_v2,
    extra_logs_v1,
    files_upload_v2,
    host_files_v2,
    host_ops_v1,
    service_sessions,
    obs_v1,
    host_units_v2,
    safe_upgrade,
    upgrade_pull_v2,
    project_recover_v1,
    shared_volumes,
    safe_gateway,
    gateway_probe,
    frpc_reload,
    safe_adopt,
    safe_migrate,
    migrate_v2,
    service_copy,
    crash_guard,
    service_repair,
    data_ops,
    http_stream,
    safe_backup,
    backup_move,
    core_move_m1: _,
    core_move_v1,
    backup_v2,
    backup_check,
    task_runtime,
    build_v2,
    build_v3,
    registry_v1,
    edge_v2,
    troubleshoot_v1,
    deploy_v2,
    safe_rollback,
    key_rotation,
    exec_guard_v1,
    alpine_secdb_v1,
    forward_target_v1,
    egress_v2,
    plan_preflight_v1,
    task_data_files,
    task_data_sync,
    task_data_backup,
  } = hello
  else {
    anyhow::bail!("agent 没有先发 hello");
  };
  // 协议不一致也放行（认证照做），只接受升级请求，否则 agent 永远收不到升级指令。
  // 协议版本对但没交换密钥：不是正常 agent，拒绝。
  if protocol_ok(protocol) && agent_kx.is_none() {
    anyhow::bail!("服务器 {server} 的 agent 没有交换会话密钥");
  }
  let upgrade_only = !protocol_ok(protocol) || agent_kx.is_none();
  let key_rotation = key_rotation && !upgrade_only;
  if upgrade_only {
    tracing::warn!(
      "服务器 {server} 的 agent 协议版本 {protocol}，控制面要求 {PROTOCOL}：只接受升级请求，请运行 wharf ops upgrade"
    );
  }
  let (canonical_server, registered) = {
    let server = server.clone();
    let public = public_key.clone();
    state
      .db
      .call(move |c| {
        let canonical =
          crate::server_lifecycle::canonical(c, &server)?;
        let accepted = crate::key_rotation::accepts_agent(
          c,
          &canonical,
          &public,
          key_rotation,
        )?;
        Ok((canonical, accepted))
      })
      .await?
  };
  let verified = registered
    && decode_key(&public_key)
      .zip(decode_sig(&signature))
      .is_some_and(|(key, sig)| {
        key
          .verify(
            &match &agent_kx {
              Some(kx) => {
                auth_payload_v2("agent", &server, &nonce, kx)
              }
              None => auth_payload("agent", &server, &nonce),
            },
            &sig,
          )
          .is_ok()
      });
  if !verified {
    let _ = tokio::time::timeout(
      SOCKET_WRITE_TIMEOUT,
      socket.send(Message::Close(Some(axum::extract::ws::CloseFrame {
        code: 4001,
        reason: "认证失败：服务器未加入或密钥不匹配，请重新 wharf server add".into(),
      }))),
    )
    .await;
    anyhow::bail!("服务器 {server} 认证失败");
  }
  let keys = state.core_keys();
  let (welcome, mut wire) = match &agent_kx {
    Some(akx) => {
      let share = KeyShare::generate();
      let kx = share.public.clone();
      let (signature, alt_signature) = keys.sign(&auth_payload_v2(
        "core",
        &server,
        &agent_nonce,
        &format!("{kx},{akx}"),
      ));
      let (tx, rx) = share
        .finish(akx, &format!("{nonce}{agent_nonce}"), Role::Core)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
      (
        CoreMsg::Welcome {
          backfill: !upgrade_only,
          signature,
          alt_signature: if key_rotation {
            alt_signature
          } else {
            None
          },
          confirm_key: key_rotation,
          kx: Some(kx),
        },
        Wire::Sealed(tx, rx),
      )
    }
    None => {
      let (signature, _) =
        keys.sign(&auth_payload("core", &server, &agent_nonce));
      (
        CoreMsg::Welcome {
          backfill: !upgrade_only,
          signature,
          alt_signature: None,
          confirm_key: false,
          kx: None,
        },
        Wire::Plain,
      )
    }
  };
  send_msg(&mut socket, &welcome).await?;
  let server = canonical_server;

  // 第一个加密帧证明 agent 已验过 Welcome，之后才能提升注册公钥。
  let (authenticated_core, trusted_primary, trusted_alt) =
    if key_rotation {
      let (public, primary, alt) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
          while let Some(msg) = socket.recv().await.transpose()? {
            if let Some(text) = wire.decode(msg)? {
              if let AgentMsg::KeyReady {
                core_public_key,
                trusted_primary,
                trusted_alt,
              } = serde_json::from_slice(&text)?
              {
                return anyhow::Ok((
                  core_public_key,
                  trusted_primary,
                  trusted_alt,
                ));
              }
              break;
            }
          }
          anyhow::bail!("agent 未确认加密握手");
        })
        .await??;
      anyhow::ensure!(
        public == keys.public_key()
          || keys.previous_public_key().as_deref() == Some(&public),
        "agent 确认了未知的控制面公钥"
      );
      (Some(public), primary, alt)
    } else {
      (None, None, None)
    };

  let (ctrl_tx, mut ctrl_rx) = mpsc::channel(1024);
  let (input_tx, mut input_rx) = mpsc::channel(1024);
  let conn = Conn {
    conn_id: state.hub.next_conn.fetch_add(1, Ordering::Relaxed),
    public_key,
    core_probe: core_probe && !upgrade_only,
    key_rotation,
    authenticated_core,
    ctrl_tx,
    input_tx,
    pending: Default::default(),
    closed: CancellationToken::new(),
    rtt_ms: Arc::new(AtomicU64::new(u64::MAX)),
    host_shell,
    shell_sessions,
    runtime_v2,
    monitor_v2,
    task_artifacts,
    backfill,
    forward,
    service_checks,
    container_diagnosis,
    access_logs,
    net_probe,
    container_probe,
    ssh_logins,
    gateway_extra_files,
    gateway_certs,
    gateway_snippets,
    gateway_runtime,
    backup_isolation,
    safe_delete,
    named_networks_v1,
    compose_env_v2,
    safe_host_bind_v2,
    project_files_v2,
    workload_egress_v1,
    egress_proxy_auth,
    service_runtime_opts,
    live_limits_update,
    task_resource_limits,
    data_cleanup,
    exec_v2,
    files_v2,
    extra_logs_v1,
    files_upload_v2,
    host_files_v2,
    host_ops_v1,
    service_sessions,
    obs_v1,
    host_units_v2,
    safe_upgrade,
    upgrade_pull_v2,
    project_recover_v1,
    shared_volumes,
    safe_gateway,
    gateway_probe,
    frpc_reload,
    safe_adopt,
    safe_migrate,
    migrate_v2,
    service_copy,
    crash_guard,
    service_repair,
    data_ops,
    http_stream,
    safe_backup,
    backup_move,
    core_move_v1,
    backup_v2,
    backup_check,
    task_runtime,
    build_v2,
    build_v3,
    registry_v1,
    edge_v2,
    troubleshoot_v1,
    deploy_v2,
    safe_rollback,
    exec_guard_v1,
    alpine_secdb_v1,
    forward_target_v1,
    egress_v2,
    plan_preflight_v1,
    task_data_files,
    task_data_sync,
    task_data_backup,
    upgrade_only,
  };
  let write = state.core_move.background_write("登记 agent 公钥");
  let frozen = write.is_none();
  let state_on_db = state.clone();
  let socket_server = server.clone();
  let socket_conn = conn.clone();
  state
    .db
    .call(move |c| {
      if frozen {
        if !crate::key_rotation::accepts_agent(
          c,
          &socket_server,
          &socket_conn.public_key,
          key_rotation,
        )? {
          return Err(ApiError::new(
            ErrorCode::Unauthorized,
            "agent 注册公钥已变更",
          ));
        }
      } else {
        crate::key_rotation::register_agent_key(
          c,
          &socket_server,
          &socket_conn.public_key,
          key_rotation,
        )?;
      }
      state_on_db.hub.register(&socket_server, socket_conn);
      Ok(())
    })
    .await?;
  if key_rotation {
    let ack = wire.encode(&CoreMsg::KeyAccepted)?;
    if !matches!(
      tokio::time::timeout(SOCKET_WRITE_TIMEOUT, socket.send(ack))
        .await,
      Ok(Ok(()))
    ) {
      conn.closed.cancel();
      state.hub.unregister(&server, &conn);
      anyhow::bail!("发送握手确认失败");
    }
    if !frozen {
      tokio::spawn(crate::key_rotation::sync_agent(
        state.clone(),
        server.clone(),
        conn.conn_id,
        trusted_primary,
        trusted_alt,
      ));
    }
  }
  if !frozen && conn.core_probe {
    crate::core_node::spawn_probe_on_connect(
      state.clone(),
      server.clone(),
      conn.conn_id,
      conn.closed.clone(),
    );
  }
  tracing::info!("服务器 {server} 上线（agent {version}）");
  if !frozen {
    let seen = server.clone();
    state
      .db
      .call(move |c| {
        c.execute(
          "UPDATE agents SET last_seen = ?1 WHERE server = ?2",
          params![now_ms(), seen],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await?;
    crate::service_monitor::sync_watches(&state, Some(&server)).await;
  }
  drop(write);

  let (mut sink, mut stream) = socket.split();
  let mut ping = tokio::time::interval(PING_EVERY);
  let mut last_recv = tokio::time::Instant::now();
  let mut ping_sent: Option<tokio::time::Instant> = None;
  let reports = Arc::new(ReportSlot::default());
  let mut backfill_open = conn.backfill && !conn.upgrade_only;
  let report_task = tokio::spawn(report_worker(
    state.clone(),
    server.clone(),
    conn.clone(),
    reports.clone(),
  ));
  let result: anyhow::Result<()> = loop {
    tokio::select! {
      biased;
      _ = conn.closed.cancelled() => break Ok(()),
      out = ctrl_rx.recv() => {
        let Some(out) = out else { break Ok(()) };
        match tokio::time::timeout(SOCKET_WRITE_TIMEOUT, sink.send(wire.encode(&out)?)).await {
          Ok(Ok(())) => {}
          Ok(Err(e)) => break Err(e.into()),
          Err(_) => break Err(anyhow::anyhow!("发送 WebSocket 消息超时")),
        }
      }
      _ = ping.tick() => {
        // agent 每 30 秒上报一次，再加上 pong，正常连接不会这么久没消息。
        if last_recv.elapsed() > IDLE_TIMEOUT {
          break Err(anyhow::anyhow!("{} 秒没有收到消息", IDLE_TIMEOUT.as_secs()));
        }
        match tokio::time::timeout(SOCKET_WRITE_TIMEOUT, sink.send(Message::Ping(Default::default()))).await {
          Ok(Ok(())) => {}
          Ok(Err(e)) => break Err(e.into()),
          Err(_) => break Err(anyhow::anyhow!("发送 WebSocket ping 超时")),
        }
        ping_sent = Some(tokio::time::Instant::now());
      }
      incoming = stream.next() => {
        let msg = match incoming {
          None => break Ok(()),
          Some(Err(e)) => break Err(e.into()),
          Some(Ok(msg)) => msg,
        };
        last_recv = tokio::time::Instant::now();
        let text = match msg {
          Message::Close(_) => break Ok(()),
          Message::Pong(_) => {
            if let Some(sent) = ping_sent.take() {
              conn.rtt_ms.store(sent.elapsed().as_millis() as u64, Ordering::Relaxed);
            }
            continue;
          }
          msg => match wire.decode(msg) {
            Ok(Some(text)) => text,
            Ok(None) => continue,
            Err(e) => break Err(e),
          },
        };
        match serde_json::from_slice::<AgentMsg>(&text) {
          Ok(AgentMsg::Backfill { mut samples, dropped })
            if !state.core_move.frozen() && std::mem::take(&mut backfill_open) && state.hub.supports_backfill(&server) =>
          {
            samples.truncate(20);
            reports.push_backfill(now_ms(), samples, dropped);
          }
          Ok(AgentMsg::Backfill { .. }) => {
            tracing::debug!("忽略服务器 {server} 的重复或不支持的断连补传");
          }
          Ok(AgentMsg::Report(mut report)) => {
            backfill_open = false;
            if state.core_move.frozen() {
              continue;
            }
            use crate::report_guard::RateDecision::*;
            match state.hub.report_rate.check(&server, conn.conn_id, report.metrics.is_some(), std::time::Instant::now()) {
              DropAll => continue,
              AcceptNoMetrics => report.metrics = None,
              AcceptAll => {}
            }
            let mut hits = std::mem::take(&mut report.log_hits);
            crate::report_guard::sanitize_log_hits(&mut hits);
            if !conn.closed.is_cancelled() {
              crate::service_monitor::report(&server, hits);
            }
            reports.push(now_ms(), *report);
          }
          Ok(msg @ (AgentMsg::Progress { .. } | AgentMsg::Response { .. })) => {
            conn.deliver_reply(msg);
          }
          Ok(AgentMsg::Hello { .. } | AgentMsg::KeyReady { .. }) => {}
          Err(e) => tracing::debug!("无法解析 {server} 的消息：{:?}", e.classify()),
        }
      }
      out = input_rx.recv() => {
        let Some(out) = out else { break Ok(()) };
        match tokio::time::timeout(SOCKET_WRITE_TIMEOUT, sink.send(wire.encode(&out)?)).await {
          Ok(Ok(())) => {}
          Ok(Err(e)) => break Err(e.into()),
          Err(_) => break Err(anyhow::anyhow!("发送 WebSocket 消息超时")),
        }
      }
    }
  };
  conn.closed.cancel();
  report_task.abort();
  state.hub.unregister(&server, &conn);
  tracing::info!("服务器 {server} 离线");
  result
}

#[derive(Default)]
struct ReportSlot {
  latest: Mutex<Option<(i64, AgentReport)>>,
  backfill: Mutex<Option<(i64, Vec<BufferedSample>, u32)>>,
  ready: tokio::sync::Notify,
}

impl ReportSlot {
  fn push(&self, received: i64, report: AgentReport) {
    *lock(&self.latest) = Some((received, report));
    self.ready.notify_one();
  }

  fn push_backfill(
    &self,
    received: i64,
    samples: Vec<BufferedSample>,
    dropped: u32,
  ) {
    *lock(&self.backfill) = Some((received, samples, dropped));
    self.ready.notify_one();
  }

  async fn next(&self) -> IncomingReport {
    loop {
      if let Some((received, samples, dropped)) =
        lock(&self.backfill).take()
      {
        return IncomingReport::Backfill(received, samples, dropped);
      }
      if let Some((at, report)) = lock(&self.latest).take() {
        return IncomingReport::Live(at, Box::new(report));
      }
      self.ready.notified().await;
    }
  }
}

enum IncomingReport {
  Backfill(i64, Vec<BufferedSample>, u32),
  Live(i64, Box<AgentReport>),
}

async fn ingest_backfill(
  state: &Arc<AppState>,
  server: &str,
  public_key: &str,
  now: i64,
  mut samples: Vec<BufferedSample>,
  alerts: &crate::rules::resources::ReportQueue,
) -> Result<usize, ApiError> {
  let (name, key) = (server.to_string(), public_key.to_string());
  let (world, deployed, pending, mut last) = state.db.call(move |c| {
    if !crate::db::agents(c)?.iter().any(|a| a.server == name && a.public_key.as_deref() == Some(key.as_str())) {
      return Err(ApiError::not_found("agent 已取消注册"));
    }
    let world = crate::world::World::from_rows(crate::db::all_resources(c)?)?;
    let deployed = crate::db::deployed_servers(c)?;
    let last = c.query_row(
      "SELECT MAX(at) FROM points WHERE subject = ?1 AND name = 'host.net_rx'",
      [&name], |r| r.get::<_, Option<i64>>(0),
    ).map_err(sql_err)?.unwrap_or(i64::MIN);
    Ok((world, deployed, crate::pending::load(c)?, last))
  }).await?;
  samples.retain(|s| {
    // 后续实时报告可能在同一毫秒收到，补传只能排在它之前。
    (now - 20 * 60_000..now).contains(&s.at_ms)
  });
  samples.sort_by_key(|s| s.at_ms);
  let settings =
    crate::rules::resources::settings(state, server).await;
  let mut applied = 0;
  for sample in samples {
    let at = sample.at_ms;
    if at <= last {
      continue;
    }
    last = at;
    let mut hits = sample.log_hits;
    crate::report_guard::sanitize_log_hits(&mut hits);
    crate::service_monitor::report_at(server, at, hits);
    if let Some(mut m) = sample.metrics {
      crate::report_guard::sanitize_metrics(&mut m);
      crate::report_guard::filter_owned_metrics(
        server, &mut m, &world, &deployed, &pending,
      );
      let oom = m.oom.take();
      let oom_events = std::mem::take(&mut m.oom_events);
      let hosts = std::mem::take(&mut m.hosts);
      if !hosts.is_empty() {
        crate::http_stats::record_at(state, server, at, hosts).await;
      }
      crate::metrics::record_report_at(state, server, at, &m).await;
      if let Some((_, limits)) = &settings {
        alerts.push_backfill((at, m, limits.clone(), None)).await;
      }
      crate::oom::record_at(state, server, at, oom, oom_events).await;
    }
    applied += 1;
  }
  Ok(applied)
}

const AGENT_MEMORY_MAX_ATTEMPTS: u32 = 4;

#[derive(Default)]
struct AgentMemorySync {
  target: Option<u64>,
  attempts: u32,
  last_sent: Option<tokio::time::Instant>,
}

impl AgentMemorySync {
  fn retry_backoff(attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(3);
    Duration::from_secs(60 << shift)
  }

  fn should_send(
    &mut self,
    wanted: u64,
    reported: Option<&wharf_api_types::agent::AgentMemory>,
    now: tokio::time::Instant,
  ) -> bool {
    if self.target != Some(wanted) {
      self.target = Some(wanted);
      self.attempts = 0;
      self.last_sent = None;
    }
    let applied = reported
      .is_some_and(|m| m.error.is_none() && m.limit == Some(wanted));
    if applied {
      self.attempts = 0;
      self.last_sent = None;
      return false;
    }
    if self.attempts >= AGENT_MEMORY_MAX_ATTEMPTS {
      return false;
    }
    if self.attempts == 0 {
      return true;
    }
    self.last_sent.is_none_or(|at| {
      now.saturating_duration_since(at)
        >= Self::retry_backoff(self.attempts)
    })
  }

  fn mark_sent(&mut self, now: tokio::time::Instant) {
    self.attempts = self.attempts.saturating_add(1);
    self.last_sent = Some(now);
  }
}

async fn report_worker(
  state: Arc<AppState>,
  server: String,
  conn: Conn,
  reports: Arc<ReportSlot>,
) {
  let mut agent_memory = AgentMemorySync::default();
  let mut first_live = true;
  let mut last_private_ip: Option<String> = None;
  let alerts = crate::rules::resources::report_queue(
    state.clone(),
    server.clone(),
    conn.closed.clone(),
  );
  let process = async {
    loop {
      let report = reports.next().await;
      let Some(_write) =
        state.core_move.background_write("接收 agent 上报")
      else {
        continue;
      };
      let (received, report) = match report {
        IncomingReport::Live(at, report) => (at, *report),
        IncomingReport::Backfill(received, samples, dropped) => {
          match ingest_backfill(
            &state,
            &server,
            &conn.public_key,
            received,
            samples,
            &alerts,
          )
          .await
          {
            Ok(applied) if applied > 0 || dropped > 0 => {
              tracing::info!(
                "服务器 {server} 补传 {applied} 条断连采样（淘汰 {dropped} 条）"
              )
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(
              "服务器 {server} 补传失败：{}",
              e.message
            ),
          }
          continue;
        }
      };
      let state_on_db = state.clone();
      let conn_id = conn.conn_id;
      let (mut report, previous_public_ip) =
        match crate::report_guard::record_report_if(
          &state.db,
          &server,
          &conn.public_key,
          report,
          // 普通断线仍可写入最后一报，只有被新连接顶替时才丢弃。
          move |name| {
            state_on_db
              .hub
              .conn_id(name)
              .is_none_or(|id| id == conn_id)
          },
        )
        .await
        {
          Ok(report) => report,
          Err(e) if e.code == ErrorCode::AgentOffline => return,
          Err(e) => {
            tracing::warn!("校验服务器 {server} 上报失败：{e}");
            continue;
          }
        };
      if !conn.upgrade_only {
        let cur_private =
          report.private_addr.as_ref().map(|p| p.ip.clone());
        if first_live
          || (cur_private.is_some() && cur_private != last_private_ip)
        {
          crate::heal::trigger_server(&server);
        }
        first_live = false;
        last_private_ip = cur_private;
        if let Some(ip) =
          report.public_ip.as_deref().and_then(|ip| ip.parse().ok())
          && let Some(old) = previous_public_ip
        {
          crate::public_ip_follow::changed(
            state.clone(),
            server.clone(),
            old,
            ip,
          );
        }
      }
      let agent_ms = report.time_ms;
      crate::ip_acl::observe_server_public_ip(
        state.clone(),
        server.clone(),
        report.public_ip.clone(),
      );
      crate::clock::record(&state, &server, agent_ms).await;
      let settings =
        crate::rules::resources::settings(&state, &server).await;
      let now = tokio::time::Instant::now();
      if !conn.upgrade_only
        && let Some(bytes) = settings.as_ref().map(|s| s.0)
        && agent_memory.should_send(
          bytes,
          report.agent_memory.as_ref(),
          now,
        )
        && conn
          .ctrl_tx
          .try_send(CoreMsg::AgentMemory { bytes })
          .is_ok()
      {
        agent_memory.mark_sent(now);
      }
      if let Some(m) = report.metrics.as_mut() {
        let oom = m.oom.take();
        let oom_events = std::mem::take(&mut m.oom_events);
        let hosts = std::mem::take(&mut m.hosts);
        if !hosts.is_empty() {
          crate::http_stats::record_at(
            &state, &server, received, hosts,
          )
          .await;
        }
        crate::metrics::record_report_at(
          &state, &server, received, m,
        )
        .await;
        if let Some((wanted, limits)) = settings {
          let limit = report
            .agent_memory
            .as_ref()
            .and_then(|m| m.limit)
            .filter(|_| wanted > 0);
          alerts.push((received, m.as_ref().clone(), limits, limit));
        }
        crate::oom::record_at(
          &state, &server, received, oom, oom_events,
        )
        .await;
      }
    }
  };
  tokio::select! {
    biased;
    _ = conn.closed.cancelled() => {},
    _ = process => {},
  }
}

fn shared_volumes_required(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!(
      "服务器 {server} 的 agent 版本较旧，缺少共享挂载占用检查"
    ),
  )
  .with_hint("请先运行 wharf ops upgrade 升级 agent，再重试")
  .suggest("wharf ops upgrade")
}

fn old_edge_v2_agent(server: &str, what: &str) -> ApiError {
  let upgrade = format!("wharf server upgrade {server}");
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 版本旧，不支持{what}"),
  )
  .with_hint(format!("先升级这台机器的 agent：{upgrade}"))
  .suggest(upgrade)
}

#[cfg(test)]
pub(crate) struct MockRequest {
  pub id: u64,
  pub timeout_ms: u64,
  pub op: AgentOp,
  conn: Conn,
}

#[cfg(test)]
impl MockRequest {
  pub(crate) fn progress(&self, line: impl Into<String>) {
    self.conn.deliver_reply(AgentMsg::Progress {
      id: self.id,
      line: line.into(),
    });
  }

  pub(crate) fn reply(self, result: Result<Value, ApiError>) {
    self.conn.deliver_reply(AgentMsg::Response {
      id: self.id,
      result,
    });
  }
}

#[cfg(test)]
mod tests;

fn data_ops_required(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 版本旧，不支持数据收编或推拉"),
  )
  .with_hint("先升级 agent：wharf ops upgrade")
}

fn migrate_v2_required(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 版本旧，不支持迁移预检或限速"),
  )
  .with_hint("先升级 agent：wharf ops upgrade")
}

pub(crate) fn safe_migrate_required(server: &str) -> ApiError {
  ApiError::new(ErrorCode::Conflict, format!("服务器 {server} 的 agent 版本旧，无法安全同步数据或更新停机服务"))
    .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
    .suggest("wharf ops upgrade")
}

pub(crate) fn task_data_sync_required(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!(
      "服务器 {server} 的 agent 版本旧，不支持脚本任务换机迁移 /data"
    ),
  )
  .with_hint(
    "先运行 wharf ops upgrade 升级 agent，或加 --no-migrate-data 跳过数据迁移",
  )
  .suggest("wharf ops upgrade")
}

pub(crate) fn task_data_backup_required(server: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    format!(
      "服务器 {server} 的 agent 版本旧，不支持脚本任务 /data 备份与恢复"
    ),
  )
  .with_hint("先运行 wharf ops upgrade 升级 agent 后重试")
  .suggest("wharf ops upgrade")
}
