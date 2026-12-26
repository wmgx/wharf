//! 端口转发（`wharf connect` 的中转路径）：CLI ⇄ WebSocket ⇄ 控制面 ⇄ agent ⇄ 服务端口。
//!
//! 一条 WebSocket 对应一条 TCP 连接，双向都是二进制帧。CLI 发空帧表示自己不再发送（半关闭）。
//! agent 连上目标前不读 CLI 的数据，连不上时发一条文本帧说明原因再关闭。

use std::{
  collections::{BTreeMap, VecDeque},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::{Duration, Instant},
};

use axum::{
  Extension,
  body::Bytes,
  extract::{
    Path, Query, State, WebSocketUpgrade,
    ws::{Message, WebSocket},
  },
  http::Method,
  response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, ForwardJob, TerminalInput},
  spec::ServiceSpec,
  view::Perm,
};

use crate::{
  api::{AppError, service_not_found},
  auth::Auth,
  hub::ProgressFn,
  snapshot,
  state::AppState,
};

/// 一条转发连接最长开这么久。
const SESSION_MAX: Duration = Duration::from_secs(12 * 60 * 60);
/// 降单连接内存占用（96 × ~44 KiB ≈ 4 MiB），配合信用窗口把背压传回 agent。
const BACKLOG: usize = 96;
const FLOW_WINDOW: u32 = 64;
const CREDIT_BATCH: u32 = 16;
const EARLY_INPUT_CAP: usize = 32;
const MAX_WS_MESSAGE: usize = 256 * 1024;
const PING_EVERY: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
pub struct ConnectQuery {
  /// 端口名、容器端口或宿主机端口；只有一个端口时可以不填。
  port: Option<String>,
  /// compose 里的组件名，连没有声明的容器端口时用。
  component: Option<String>,
}

async fn prepare(
  s: &AppState,
  auth: &Auth,
  name: &str,
  q: ConnectQuery,
) -> Result<(String, ForwardJob), AppError> {
  // 能直连服务的任意端口（数据库等），和执行全部操作同一权限。
  auth.require(Perm::Exec)?;
  crate::token_scope::require_service(auth, name)?;
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .services
    .get(name)
    .ok_or_else(|| service_not_found(name))?;
  if row.spec.stopped {
    return Err(
      ApiError::invalid(format!("服务 {name} 已停止"))
        .with_hint(format!("先启动：wharf service start {name}"))
        .into(),
    );
  }
  crate::service_container::validate(
    row,
    name,
    q.component.as_deref(),
  )?;
  let server = snapshot::service_runtime_server(&snap, name)
    .unwrap_or(&row.spec.server);
  let empty_ports = BTreeMap::new();
  let (spec, host_ports) = if server == row.spec.server {
    (&row.spec, &row.host_ports)
  } else {
    (
      snap
        .applied
        .get(name)
        .and_then(|a| a.spec.as_ref())
        .unwrap_or(&row.spec),
      &empty_ports,
    )
  };
  let job =
    target(name, spec, host_ports, q.port.as_deref(), q.component)?;
  // 走宿主机端口映射时，按实际运行机检查保留端口和网关冲突。
  if job.project.is_none()
    && spec
      .find_port(q.port.as_deref())
      .is_some_and(|p| p.host.is_some())
  {
    let actual;
    let checked = if spec.server == server {
      spec
    } else {
      actual = ServiceSpec {
        server: server.to_string(),
        ..spec.clone()
      };
      &actual
    };
    crate::host_access::validate_service_ports(
      &snap.world,
      name,
      checked,
    )?;
  }
  if !s.hub.is_online(server) {
    return Err(crate::hub::offline(server).into());
  }
  Ok((server.to_string(), job))
}

/// `GET /api/services/{name}/connect`（WebSocket）
pub async fn open(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<ConnectQuery>,
  ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
  let (server, job) = prepare(&s, &auth, &name, q).await?;
  Ok(
    ws.max_message_size(MAX_WS_MESSAGE)
      .on_upgrade(move |socket| session(s, server, job, socket)),
  )
}

#[derive(Deserialize)]
pub struct HostConnectQuery {
  target: String,
}

pub async fn open_host(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<crate::audit::AuditSlot>,
  Path(server): Path<String>,
  Query(q): Query<HostConnectQuery>,
  ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
  use wharf_api_types::net_probe::{blocked_host_target, tcp_target};

  auth.require(Perm::Exec)?;
  auth.require(Perm::Host)?;
  if auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "限定服务的令牌不能转发宿主机地址",
      )
      .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .servers
    .get(&server)
    .ok_or_else(|| crate::world::server_not_found(&server))?;
  let core = crate::join::core_server_of(&snap);
  if core.as_deref().is_none_or(|core| core == server) {
    auth.require(Perm::Admin)?;
  }
  crate::host_access::require_with(
    &auth,
    crate::host_access::HostTarget::HostExec { server: &server },
    Some(&row.settings),
    core.as_deref(),
  )?;
  if !row.settings.host_exec {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "目标机未开启 host_exec")
        .into(),
    );
  }
  let (host, port) = tcp_target(&q.target)
    .filter(|(host, _)| host.len() <= 253)
    .ok_or_else(|| {
      ApiError::invalid(
        "目标必须是 IP:端口、[IPv6]:端口或主机名:端口",
      )
    })?;
  if host.parse().is_ok_and(blocked_host_target) {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "禁止转发云元数据或链路本地地址",
      )
      .into(),
    );
  }
  let _write = s
    .core_move
    .background_write("记录宿主机转发审计")
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Busy,
        "控制面冻结，暂时不能建立宿主机转发",
      )
    })?;
  audit
    .record_before_files(
      &s,
      &auth.name,
      Method::GET,
      format!("/api/servers/{server}/connect"),
      format!("转发到 {}", q.target),
    )
    .await?;
  let job = ForwardJob {
    project: None,
    service: None,
    port,
    window: Some(FLOW_WINDOW),
    target: Some(host.into()),
  };
  Ok(
    ws.max_message_size(MAX_WS_MESSAGE)
      .on_upgrade(move |socket| session(s, server, job, socket)),
  )
}

/// 声明过的端口在未指定组件时优先走宿主机端口（agent 在宿主机网络里）；
/// 显式指定 `--component` 或其余数字端口直接连容器网络。
fn target(
  name: &str,
  spec: &ServiceSpec,
  host_ports: &BTreeMap<String, u16>,
  port: Option<&str>,
  component: Option<String>,
) -> Result<ForwardJob, ApiError> {
  if port == Some("0") {
    return Err(ApiError::invalid("端口号必须在 1 到 65535 之间"));
  }
  if let Some(p) = spec.find_port(port) {
    if p.udp {
      let port = &p.name;
      return Err(ApiError::invalid(format!(
        "服务 {name} 的端口 {port} 是 UDP，wharf network connect 只转发 TCP"
      )));
    }
    if component.is_none()
      && let Some(host) = host_ports
        .get(&p.name)
        .copied()
        .or(p.host)
        .filter(|&h| h > 0)
    {
      return Ok(ForwardJob {
        target: None,
        project: None,
        service: None,
        port: host,
        window: Some(FLOW_WINDOW),
      });
    }
    if let Some(container) = p.container.filter(|&c| c > 0) {
      return Ok(ForwardJob {
        target: None,
        project: Some(name.to_string()),
        service: component,
        port: container,
        window: Some(FLOW_WINDOW),
      });
    }
    if component.is_some() {
      return Err(
        ApiError::invalid(format!(
          "服务 {name} 的端口 {} 没有容器端口，不能和 --component 一起用",
          p.name
        ))
        .with_hint("改用 --port 指定具体容器端口号"),
      );
    }
  }
  if let Some(n) = port.and_then(|p| p.parse::<u16>().ok()) {
    if n == 0 {
      return Err(ApiError::invalid("端口号必须在 1 到 65535 之间"));
    }
    return Ok(ForwardJob {
      target: None,
      project: Some(name.to_string()),
      service: component,
      port: n,
      window: Some(FLOW_WINDOW),
    });
  }
  let names: Vec<&str> =
    spec.ports.iter().map(|p| p.name.as_str()).collect();
  let message = match port {
    Some(p) => format!("服务 {name} 没有端口 {p}"),
    None if names.is_empty() => format!("服务 {name} 没有声明端口"),
    None => format!("服务 {name} 有多个端口：{}", names.join("、")),
  };
  Err(
    ApiError::invalid(message)
      .with_hint("用 --port 指定端口名或容器端口"),
  )
}

async fn session(
  state: Arc<AppState>,
  server: String,
  job: ForwardJob,
  mut socket: WebSocket,
) {
  let host_target = job.target.is_some();
  let id = state.hub.new_id();
  let cancel = CancellationToken::new();
  let overflow = Arc::new(AtomicBool::new(false));
  let (out_tx, mut out_rx) = mpsc::channel::<String>(BACKLOG);
  let progress_cancel = cancel.clone();
  let progress_overflow = overflow.clone();
  let progress: ProgressFn = Arc::new(move |chunk| {
    if out_tx.try_send(chunk).is_err() {
      progress_overflow.store(true, Ordering::Release);
      progress_cancel.cancel();
    }
  });
  let call = {
    let state = state.clone();
    let server = server.clone();
    let cancel = cancel.clone();
    tokio::spawn(async move {
      state
        .hub
        .call_as::<u64>(
          id,
          &server,
          AgentOp::Forward(job),
          SESSION_MAX,
          Some(progress),
          &cancel,
        )
        .await
    })
  };
  tokio::pin!(call);
  let mut ready = false;
  let mut pending_in: VecDeque<Vec<u8>> = VecDeque::new();
  let mut out_open = true;
  let mut pending_credit: u32 = 0;
  let mut ping = tokio::time::interval(PING_EVERY);
  ping
    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
  ping.tick().await;
  let mut last_seen = Instant::now();
  let end = loop {
    let idle_left = IDLE_TIMEOUT.saturating_sub(last_seen.elapsed());
    if idle_left.is_zero() {
      break None;
    }
    let idle = tokio::time::sleep(idle_left);
    tokio::select! {
      chunk = out_rx.recv(), if out_open => {
        let Some(chunk) = chunk else {
          out_open = false;
          continue;
        };
        if chunk.is_empty() {
          ready = true;
          if host_target && !send(&mut socket, Message::Text("ready".into())).await {
            break None;
          }
          while let Some(data) = pending_in.pop_front() {
            if !state.hub.input(&server, id, TerminalInput {
              data: Some(STANDARD.encode(&data)),
              size: None,
              credit: None,
            }).await {
              cancel.cancel();
              return;
            }
          }
          continue;
        }
        let Ok(bytes) = STANDARD.decode(chunk) else { continue };
        if !send(&mut socket, Message::Binary(bytes.into())).await {
          break None;
        }
        pending_credit += 1;
        if pending_credit >= CREDIT_BATCH {
          let credit = std::mem::take(&mut pending_credit);
          if !state.hub.input(&server, id, TerminalInput {
            data: None,
            size: None,
            credit: Some(credit),
          }).await {
            break None;
          }
        }
      }
      msg = socket.recv() => match msg {
        Some(Ok(Message::Binary(data))) => {
          last_seen = Instant::now();
          if ready {
            if !state.hub.input(&server, id, TerminalInput {
              data: Some(STANDARD.encode(&data)),
              size: None,
              credit: None,
            }).await {
              break None;
            }
          } else if pending_in.len() >= EARLY_INPUT_CAP {
            break None;
          } else {
            pending_in.push_back(data.to_vec());
          }
        }
        Some(Ok(Message::Ping(p))) => {
          last_seen = Instant::now();
          if !send(&mut socket, Message::Pong(p)).await {
            break None;
          }
        }
        Some(Ok(Message::Pong(_))) => {
          last_seen = Instant::now();
        }
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break None,
        Some(Ok(_)) => {
          last_seen = Instant::now();
        }
      },
      _ = ping.tick() => {
        if !send(&mut socket, Message::Ping(Bytes::new())).await {
          break None;
        }
      }
      _ = idle => break None,
      result = &mut call => break Some(result),
    }
  };
  let Some(result) = end else {
    cancel.cancel();
    return;
  };
  while let Ok(chunk) = out_rx.try_recv() {
    if let Ok(bytes) = STANDARD.decode(chunk)
      && !bytes.is_empty()
      && !send(&mut socket, Message::Binary(bytes.into())).await
    {
      return;
    }
  }
  if overflow.load(Ordering::Acquire) {
    let _ = send(
      &mut socket,
      Message::Text(
        "转发输出过快（接收端来不及消费），已断开".into(),
      ),
    )
    .await;
  } else if let Ok(Err(e)) = result {
    let text = match &e.hint {
      Some(h) => format!("{}（{h}）", e.message),
      None => e.message.clone(),
    };
    let _ = send(&mut socket, Message::Text(text.into())).await;
  }
  let _ = send(&mut socket, Message::Close(None)).await;
}

async fn send(socket: &mut WebSocket, message: Message) -> bool {
  tokio::time::timeout(SOCKET_WRITE_TIMEOUT, socket.send(message))
    .await
    .is_ok_and(|result| result.is_ok())
}

#[cfg(test)]
mod tests {
  use wharf_api_types::spec::{PortSpec, Source};

  use super::*;

  #[test]
  fn declared_port_uses_host_port_else_container() {
    let spec = ServiceSpec {
      server: "s1".into(),
      source: Source::Image("postgres:16".into()),
      ports: vec![PortSpec {
        name: "pg".into(),
        container: Some(5432),
        host: None,
        udp: false,
      }],
      env: Default::default(),
      volumes: vec![],
      backup: None,
      stopped: false,
      monitor: None,
      actions: None,
      start_timeout_secs: None,
      log_alerts: vec![],
      port_checks: Default::default(),
      heartbeat: None,
      limits: None,
      auto_update: false,
      auto_update_policy: None,
      auto_update_allow_stateful: false,
      auto_update_backup: false,
      update_ignore: vec![],
      container: None,
      files: vec![],
      stop_grace_secs: None,
      stop_signal: None,
      init_cmd: None,
      init_timeout_secs: None,
      tags: Default::default(),
      crash_guard: false,
      lan: None,
      extra_hosts: Default::default(),
      self_refs: false,
      compose_env: false,
      user: None,
      use_egress: false,
      networks: Default::default(),
      command: Default::default(),
      shm_size: Default::default(),
      cap_add: Default::default(),
      ulimits: Default::default(),
      init: Default::default(),
      group_add: Default::default(),
      hostname: Default::default(),
      tmpfs: Default::default(),
      timezone: Default::default(),
      pull_policy: Default::default(),
      log_max: Default::default(),
      container_limits: Default::default(),
      extra_logs: Vec::new(),
      wait_for: Default::default(),
      wait_for_timeout_secs: None,
      restart_schedule: None,
      display_name: None,
      group: None,
      hidden: false,
      primary_domain: None,
    };
    let hp = BTreeMap::from([("pg".to_string(), 20001)]);
    let j = target("db", &spec, &hp, None, None).unwrap();
    assert_eq!((j.project, j.port), (None, 20001));
    assert_eq!(j.window, Some(FLOW_WINDOW));
    let j = target("db", &spec, &hp, Some("6379"), None).unwrap();
    assert_eq!((j.project.as_deref(), j.port), (Some("db"), 6379));
    assert!(target("db", &spec, &hp, Some("x"), None).is_err());

    // 显式指定 component 时不再走 host_ports，保留 component 走容器转发。
    let j =
      target("db", &spec, &hp, Some("pg"), Some("worker".into()))
        .unwrap();
    assert_eq!(j.project.as_deref(), Some("db"));
    assert_eq!(j.service.as_deref(), Some("worker"));
    assert_eq!(j.port, 5432);

    // 拒绝端口 0。
    assert!(target("db", &spec, &hp, Some("0"), None).is_err());
  }

  #[tokio::test]
  async fn open_rejects_stopped_service_before_upgrade() {
    let state = crate::migrate::tests::seed_service(true).await;
    state.hub.mock_agent("s2", false, |_| unreachable!());
    let auth = Auth {
      name: "fixture".into(),
      perms: [Perm::Read, Perm::Exec].into_iter().collect(),
      services: Some(["notes".into()].into()),
      allowed_from: vec![],
      expires_at: None,
      human: false,
    };
    let err = prepare(
      &state,
      &auth,
      "notes",
      ConnectQuery {
        port: Some("5432".into()),
        component: None,
      },
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, wharf_api_types::ErrorCode::InvalidInput);
    assert!(err.message.contains("已停止"));
  }
}
