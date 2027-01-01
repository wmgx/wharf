//! 容器终端：浏览器 ⇄ WebSocket ⇄ 控制面 ⇄ agent ⇄ `docker exec -it`。
//!
//! 浏览器发 JSON `{data?, cols?, rows?}`（data 是键盘输入的文本），
//! 控制面回二进制帧（终端原始输出）。shell 退出时发一条文本帧再关闭。
//! 浏览器断开时取消请求：容器终端在 agent 上保留会话（空闲 30 分钟后挂断），宿主机终端留在 tmux 里。

use std::{
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::{Duration, Instant},
};

use axum::{
  Extension, Json,
  extract::{
    Path, Query, State, WebSocketUpgrade,
    ws::{CloseFrame, Message, WebSocket, close_code},
  },
  response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, HostLogin, ServiceSession, TerminalInput, TerminalJob,
    TerminalSize,
  },
  view::Perm,
};

use crate::{
  api::{ApiResult, AppError, service_not_found},
  auth::Auth,
  hub::ProgressFn,
  shell::{End, finish, start},
  snapshot,
  state::AppState,
};

/// 一次终端最长开这么久。
const SESSION_MAX: Duration = Duration::from_secs(4 * 60 * 60);
/// 浏览器读得慢时最多积压的输出块，超过就关闭会话。
const BACKLOG: usize = 4096;
const SOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const CLEANUP_WAIT: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
pub struct OpenQuery {
  #[serde(default = "default_cols")]
  cols: u16,
  #[serde(default = "default_rows")]
  rows: u16,
  /// compose 里的服务名，不填时用第一个在运行的容器。
  service: Option<String>,
  /// 宿主机终端接哪个 tmux 会话，不填是默认会话。
  session: Option<String>,
  user: Option<String>,
}

fn default_cols() -> u16 {
  100
}

fn default_rows() -> u16 {
  30
}

#[derive(Deserialize)]
struct ClientMsg {
  data: Option<String>,
  cols: Option<u16>,
  rows: Option<u16>,
}

/// `GET /api/services/{name}/terminal`（WebSocket）
pub async fn open(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path(name): Path<String>,
  Query(q): Query<OpenQuery>,
  ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
  // 能在容器里执行任意命令，和执行全部操作同一权限。
  auth.require(Perm::Exec)?;
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load(&s.db).await?;
  let server = snapshot::service_runtime_server(&snap, &name)
    .ok_or_else(|| service_not_found(&name))?;
  if !s.hub.is_online(server) {
    return Err(crate::hub::offline(server).into());
  }
  let server = server.to_string();
  let label = match q.service.as_deref().filter(|c| !c.is_empty()) {
    Some(component) => format!("{name}/{component}"),
    None => name.clone(),
  };
  let audit_id = start(
    &s.db,
    &auth.name,
    &server,
    "service_terminal",
    Some(&label),
  )
  .await?;
  let job = TerminalJob {
    project: name,
    service: q.service,
    size: TerminalSize {
      cols: q.cols,
      rows: q.rows,
    },
  };
  Ok(ws.on_upgrade(move |socket| async move {
    let _write = write;
    session(s, server, Target::Service(job), socket, Some(audit_id))
      .await;
  }))
}

const SESSION_OP_TIMEOUT: Duration = Duration::from_secs(30);

/// `GET /api/services/{name}/sessions`：查看该服务在 agent 上存活的容器终端会话。
pub async fn list_sessions(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Vec<ServiceSession>> {
  auth.require(Perm::Read)?;
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load(&s.db).await?;
  let server = snapshot::service_runtime_server(&snap, &name)
    .ok_or_else(|| service_not_found(&name))?;
  if !s.hub.is_online(server) {
    return Err(crate::hub::offline(server).into());
  }
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let rows: Vec<ServiceSession> = s
    .hub
    .call(
      server,
      AgentOp::ServiceSessions { project: name },
      SESSION_OP_TIMEOUT,
      None,
      &cancel,
    )
    .await?;
  Ok(Json(rows))
}

/// `DELETE /api/services/{name}/sessions`：结束该服务的全部容器终端会话。
pub async fn kill_all_sessions(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  do_kill_sessions(s, auth, write, name, None).await
}

/// `DELETE /api/services/{name}/sessions/{session}`：结束指定容器/组件的终端会话。
pub async fn kill_session(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path((name, session)): Path<(String, String)>,
) -> ApiResult<Value> {
  do_kill_sessions(s, auth, write, name, Some(session)).await
}

async fn do_kill_sessions(
  s: Arc<AppState>,
  auth: Auth,
  write: crate::core_move::WriteAdmitted,
  name: String,
  target: Option<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Exec)?;
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load(&s.db).await?;
  let server = snapshot::service_runtime_server(&snap, &name)
    .ok_or_else(|| service_not_found(&name))?
    .to_string();
  if !s.hub.is_online(&server) {
    return Err(crate::hub::offline(&server).into());
  }
  let label = match target.as_deref() {
    Some(t) => format!("{name}/{t}"),
    None => name.clone(),
  };
  let audit = start(
    &s.db,
    &auth.name,
    &server,
    "service_terminal.kill",
    Some(&label),
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let result: Result<usize, ApiError> = tokio::spawn(async move {
    let _write = write;
    let result: Result<usize, ApiError> = s
      .hub
      .call(
        &server,
        AgentOp::ServiceSessionKill {
          project: name,
          container: target,
        },
        SESSION_OP_TIMEOUT,
        None,
        &cancel,
      )
      .await;
    let end = match &result {
      Ok(_) => End {
        exit_code: Some(0),
        duration_ms: None,
        output_bytes: None,
        error: None,
      },
      Err(e) => End::error(e),
    };
    finish(&s.db, audit, end).await;
    result
  })
  .await
  .map_err(|e| ApiError::internal(e.to_string()))?;
  let killed = result?;
  Ok(Json(json!({ "killed": killed })))
}

/// `GET /api/servers/{name}/terminal`（WebSocket）
pub async fn open_host(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path(name): Path<String>,
  Query(q): Query<OpenQuery>,
  ws: WebSocketUpgrade,
) -> Result<Response, AppError> {
  let snap = snapshot::load(&s.db).await?;
  let row = snap.world.servers.get(&name);
  crate::host_access::require_with(
    &auth,
    crate::host_access::HostTarget::HostTerminal { server: &name },
    row.map(|r| &r.settings),
    None,
  )?;
  let row =
    row.ok_or_else(|| crate::world::server_not_found(&name))?;
  let default = row
    .settings
    .shell_user
    .as_deref()
    .filter(|u| !u.is_empty())
    .unwrap_or("root");
  let user = q.user.as_deref().unwrap_or(default);
  wharf_api_types::session::validate_user(user)?;
  let login = HostLogin {
    user: user.to_owned(),
    explicit: q.session.is_some()
      && !(auth.human && q.session.as_deref() == Some("wharf")),
    session: q.session.unwrap_or_else(|| {
      if user == default {
        "wharf".into()
      } else {
        format!("wharf-{user}")
      }
    }),
  };
  wharf_api_types::session::validate_session(&login.session)?;
  let audit_id =
    start(&s.db, &auth.name, &name, "terminal", None).await?;
  if !row.settings.host_terminal {
    let error = ApiError::new(
      ErrorCode::Forbidden,
      "宿主机终端未开启，请到“服务器详情 → 设置”开启“宿主机终端”。",
    );
    finish(&s.db, audit_id, End::error(&error)).await;
    return Err(error.into());
  }
  if !s.hub.is_online(&name) {
    let error = crate::hub::offline(&name);
    finish(&s.db, audit_id, End::error(&error)).await;
    return Err(error.into());
  }
  if !s.hub.supports_host_shell(&name) {
    let error = ApiError::new(
      ErrorCode::Conflict,
      format!("服务器 {name} 的 agent 还不支持宿主机终端"),
    )
    .with_hint("请先运行 wharf ops upgrade");
    finish(&s.db, audit_id, End::error(&error)).await;
    return Err(error.into());
  }
  let size = TerminalSize {
    cols: q.cols,
    rows: q.rows,
  };
  Ok(ws.on_upgrade(move |socket| async move {
    let _write = write;
    session(
      s,
      name,
      Target::Host(size, login),
      socket,
      Some(audit_id),
    )
    .await;
  }))
}

enum Target {
  Service(TerminalJob),
  Host(TerminalSize, HostLogin),
}

async fn session(
  state: Arc<AppState>,
  server: String,
  target: Target,
  mut socket: WebSocket,
  audit_id: Option<i64>,
) {
  let started = Instant::now();
  let id = state.hub.new_id();
  let cancel = CancellationToken::new();
  let (out_tx, mut out_rx) = mpsc::channel::<String>(BACKLOG);
  let output_bytes = Arc::new(AtomicU64::new(0));
  let overflow = Arc::new(AtomicBool::new(false));
  let progress_cancel = cancel.clone();
  let progress_bytes = output_bytes.clone();
  let progress_overflow = overflow.clone();
  let progress: ProgressFn = Arc::new(move |chunk| {
    if let Ok(bytes) = STANDARD.decode(&chunk) {
      progress_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
    }
    if out_tx.try_send(chunk).is_err() {
      progress_overflow.store(true, Ordering::Relaxed);
      progress_cancel.cancel();
    }
  });
  let host = matches!(&target, Target::Host(..));
  let call = {
    let state = state.clone();
    let server = server.clone();
    let cancel = cancel.clone();
    tokio::spawn(async move {
      let op = match target {
        Target::Service(job) => AgentOp::Terminal(job),
        Target::Host(size, login) => {
          AgentOp::HostTerminal { size, login }
        }
      };
      state
        .hub
        .call_as::<i32>(
          id,
          &server,
          op,
          SESSION_MAX,
          Some(progress),
          &cancel,
        )
        .await
    })
  };
  tokio::pin!(call);
  let mut out_open = true;
  let end = loop {
    tokio::select! {
      chunk = out_rx.recv(), if out_open => {
        let Some(chunk) = chunk else {
          out_open = false;
          continue;
        };
        let Ok(bytes) = STANDARD.decode(chunk) else { continue };
        if !send(&mut socket, Message::Binary(bytes.into())).await {
          break None;
        }
      }
      msg = socket.recv() => match msg {
        Some(Ok(Message::Text(text))) => {
          let Ok(m) = serde_json::from_str::<ClientMsg>(&text) else { continue };
          let size = m.cols.zip(m.rows).map(|(cols, rows)| TerminalSize { cols, rows });
          if !state.hub.input(&server, id, TerminalInput {
            data: m.data.map(|d| STANDARD.encode(d)),
            size,
            credit: None,
          }).await {
            break None;
          }
        }
        Some(Ok(Message::Binary(bytes))) => {
          if !state.hub.input(&server, id, TerminalInput {
            data: Some(STANDARD.encode(bytes)), size: None, credit: None,
          }).await {
            break None;
          }
        }
        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break None,
        Some(Ok(_)) => {}
      },
      result = &mut call => break Some(result),
    }
  };
  let client_open = end.is_some();
  let result = match end {
    Some(result) => Some(result),
    // 浏览器关了：取消请求，等 agent 清理完成后再结算审计。
    None => {
      cancel.cancel();
      tokio::time::timeout(CLEANUP_WAIT, &mut call).await.ok()
    }
  };
  if client_open {
    // 把还没发出去的输出送完。
    while let Ok(chunk) = out_rx.try_recv() {
      if let Ok(bytes) = STANDARD.decode(chunk)
        && !send(&mut socket, Message::Binary(bytes.into())).await
      {
        break;
      }
    }
    let (line, close) = match &result {
      Some(Ok(Ok(code))) => {
        (format!("\r\n[已退出，退出码 {code}]\r\n"), None)
      }
      Some(Ok(Err(_))) if overflow.load(Ordering::Relaxed) => {
        ("\r\n[终端输出过快，已断开]\r\n".to_string(), None)
      }
      Some(Ok(Err(e))) => terminal_error(host, e),
      Some(Err(_)) | None => ("\r\n[终端出错]\r\n".to_string(), None),
    };
    let _ = send(&mut socket, Message::Text(line.into())).await;
    let _ = send(&mut socket, Message::Close(close)).await;
  }
  if let Some(audit_id) = audit_id {
    let end = match result {
      Some(Ok(Ok(code))) => End {
        exit_code: Some(code),
        duration_ms: Some(started.elapsed().as_millis() as u64),
        output_bytes: Some(output_bytes.load(Ordering::Relaxed)),
        error: None,
      },
      Some(Ok(Err(_))) if overflow.load(Ordering::Relaxed) => End {
        exit_code: None,
        duration_ms: Some(started.elapsed().as_millis() as u64),
        output_bytes: Some(output_bytes.load(Ordering::Relaxed)),
        error: Some("backpressure".into()),
      },
      Some(Ok(Err(error))) => End {
        exit_code: None,
        duration_ms: Some(started.elapsed().as_millis() as u64),
        output_bytes: Some(output_bytes.load(Ordering::Relaxed)),
        error: Some(format!(
          "{}: {}",
          error.code.as_str(),
          error.message
        )),
      },
      Some(Err(_)) | None => End {
        exit_code: None,
        duration_ms: None,
        output_bytes: Some(output_bytes.load(Ordering::Relaxed)),
        error: Some("cleanup_timeout".into()),
      },
    };
    finish(&state.db, audit_id, end).await;
  }
}

async fn send(socket: &mut WebSocket, message: Message) -> bool {
  tokio::time::timeout(SOCKET_WRITE_TIMEOUT, socket.send(message))
    .await
    .is_ok_and(|result| result.is_ok())
}

fn terminal_error(
  host: bool,
  e: &ApiError,
) -> (String, Option<CloseFrame>) {
  let message = match &e.hint {
    Some(h) => format!("{}（{h}）", e.message),
    None => e.message.clone(),
  };
  // 网页仍显示原错误。宿主机客户端按关闭码判断能否接回，不解析错误原因。
  let close =
    (host && e.code == ErrorCode::AgentOffline).then(|| CloseFrame {
      code: close_code::RESTART,
      reason: "AgentOffline".into(),
    });
  (format!("\r\n[终端出错：{message}]\r\n"), close)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn host_agent_offline_signals_restart() {
    let (_, close) = terminal_error(true, &crate::hub::offline("s1"));
    assert_eq!(close.unwrap().code, 1012);
  }

  #[tokio::test]
  async fn service_terminal_writes_and_finishes_shell_log() {
    let state = crate::rules::tests::test_state();
    let _write =
      crate::core_move::WriteAdmitted::for_test(&state.core_move);
    let audit_id = start(
      &state.db,
      "fixture",
      "s1",
      "service_terminal",
      Some("app/web"),
    )
    .await
    .unwrap();
    finish(
      &state.db,
      audit_id,
      End {
        exit_code: Some(0),
        duration_ms: Some(12),
        output_bytes: Some(34),
        error: None,
      },
    )
    .await;
    let row: (String, Option<String>, Option<i32>) = state
      .db
      .call(move |c| {
        c.query_row(
          "SELECT kind, command, exit_code FROM shell_log WHERE id = ?1",
          rusqlite::params![audit_id],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(crate::db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(
      row,
      ("service_terminal".into(), Some("app/web".into()), Some(0))
    );
  }

  #[tokio::test]
  async fn service_sessions_api_checks_capability_and_audits_kill() {
    let state = crate::migrate::tests::seed_service(false).await;
    state.hub.mock_agent("s2", false, |op| match op {
      AgentOp::ServiceSessions { project } => {
        assert_eq!(project, "notes");
        Ok(json!([{
          "container": "notes-web-1",
          "service": "web",
          "attached": 1,
          "created": 1700000000,
          "idle_secs": null
        }]))
      }
      AgentOp::ServiceSessionKill { project, container } => {
        assert_eq!(project, "notes");
        assert_eq!(container.as_deref(), Some("web"));
        Ok(json!(1))
      }
      other => panic!("意外操作：{other:?}"),
    });
    let auth = || Auth {
      name: "fixture".into(),
      perms: [Perm::Read, Perm::Exec].into_iter().collect(),
      services: Some(["notes".into()].into()),
      allowed_from: vec![],
      expires_at: None,
      human: false,
    };

    // 旧 agent 缺少 service_sessions 能力位：返回 Conflict 提示升级。
    let err = list_sessions(
      State(state.clone()),
      auth(),
      Path("notes".into()),
    )
    .await
    .err()
    .unwrap()
    .0;
    assert_eq!(err.code, ErrorCode::Conflict);

    // 启用能力位后：列表与结束均成功且写入 shell_log 审计。
    state.hub.enable_mock_service_sessions("s2");
    let Json(rows) = list_sessions(
      State(state.clone()),
      auth(),
      Path("notes".into()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].container, "notes-web-1");

    let write =
      crate::core_move::WriteAdmitted::for_test(&state.core_move);
    let Json(killed) = kill_session(
      State(state.clone()),
      auth(),
      Extension(write),
      Path(("notes".into(), "web".into())),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(killed["killed"], 1);

    let row: (String, Option<String>, Option<i32>) = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT kind, command, exit_code FROM shell_log WHERE server = 's2'",
          [],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(crate::db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(
      row,
      (
        "service_terminal.kill".into(),
        Some("notes/web".into()),
        Some(0)
      )
    );
  }
}
