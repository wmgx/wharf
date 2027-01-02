//! 部署"服务器上的目录"：浏览宿主机目录、把目录打成代码包。
//! 页面检查宿主机终端开关，API 令牌需要 host 权限和宿主机命令开关。
//! 打出的包和 CLI 上传的一样，填进 `BuildSource.upload`；来源目录记在设置 `pack.origin.<服务>`，
//! 服务详情据此提供"重新打包并发布"。

use std::{sync::Arc, time::Duration};

use axum::{
  Extension, Json,
  body::Body,
  extract::{Path, Query, State},
  http::Method,
  response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{
    AgentOp, FILE_CHUNK, FilesOp, HostInspect, HostPackJob,
    HostSession, HostWriteOptions, PackedUpload,
  },
  view::Perm,
};

use crate::{
  api::{ApiResult, AppError},
  auth::Auth,
  db,
  shell::{End, finish, start},
  snapshot,
  state::AppState,
};

const LIST_TIMEOUT: Duration = Duration::from_secs(40);
const PACK_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub async fn check_server(
  s: &AppState,
  auth: &Auth,
  name: &str,
  target: crate::host_access::HostTarget<'_>,
) -> Result<(), AppError> {
  let snap = snapshot::load(&s.db).await?;
  let row = snap.world.servers.get(name);
  crate::host_access::require_with(
    auth,
    target,
    row.map(|r| &r.settings),
    crate::join::core_server_of(&snap).as_deref(),
  )?;
  let row =
    row.ok_or_else(|| crate::world::server_not_found(name))?;
  crate::host_access::check_host_dir_settings(
    auth,
    name,
    &row.settings,
  )?;
  if !s.hub.is_online(name) {
    return Err(crate::hub::offline(name).into());
  }
  Ok(())
}

#[derive(Deserialize)]
pub struct DirQuery {
  #[serde(default = "root")]
  path: String,
  #[serde(default)]
  file: bool,
  #[serde(default)]
  inspect: Option<HostInspect>,
  #[serde(default)]
  mkdir: bool,
  #[serde(default)]
  exec: Option<u32>,
  #[serde(default)]
  edit_sha256: Option<String>,
}

fn root() -> String {
  "/".into()
}

/// `GET /api/servers/{name}/dirs?path=`：列宿主机目录，目录名以 `/` 结尾。
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<DirQuery>,
  Extension(audit): Extension<crate::audit::AuditSlot>,
) -> Result<Response, AppError> {
  if q.file || q.inspect.is_some() {
    return download(s, auth, name, q.path, q.inspect, audit).await;
  }
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostDir {
      server: &name,
      action: "浏览宿主机目录",
    },
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let dirs: Vec<String> = s
    .hub
    .call(
      &name,
      AgentOp::HostListDir { path: q.path },
      LIST_TIMEOUT,
      None,
      &cancel,
    )
    .await?;
  Ok(Json(dirs).into_response())
}

async fn check_transfer(
  s: &AppState,
  auth: &Auth,
  name: &str,
  path: &str,
) -> Result<(), AppError> {
  auth.require(Perm::Exec)?;
  if auth.services.is_some() {
    return Err(
      ApiError::new(
        wharf_api_types::ErrorCode::Forbidden,
        "服务范围令牌不能传输宿主机文件",
      )
      .into(),
    );
  }
  if path != path.trim()
    || path.ends_with('/')
    || path.split('/').any(|part| part == ".")
  {
    return Err(
      ApiError::invalid("请指定宿主机文件的绝对路径").into(),
    );
  }
  validate_pack_path(path)?;
  check_server(
    s,
    auth,
    name,
    crate::host_access::HostTarget::HostDir {
      server: name,
      action: "传输宿主机文件",
    },
  )
  .await
}

async fn download(
  s: Arc<AppState>,
  auth: Auth,
  name: String,
  path: String,
  inspect: Option<HostInspect>,
  audit: crate::audit::AuditSlot,
) -> Result<Response, AppError> {
  check_transfer(&s, &auth, &name, &path).await?;
  let _write = s
    .core_move
    .background_write("记录宿主机文件下载")
    .ok_or_else(|| {
      ApiError::new(
        wharf_api_types::ErrorCode::Busy,
        "控制面迁移期间暂停宿主机文件传输",
      )
    })?;
  let action = match inspect {
    Some(HostInspect::Stat) => "查看属性",
    Some(HostInspect::List) => "列目录",
    Some(HostInspect::Hash) => "计算 SHA-256",
    None => "下载",
  };
  audit
    .record_before_files(
      &s,
      &auth.name,
      Method::GET,
      format!("/api/servers/{name}/dirs"),
      format!("{action} 宿主机文件 {name}:{path}"),
    )
    .await?;
  let cancel = CancellationToken::new();
  let guard = Arc::new(cancel.clone().drop_guard());
  if let Some(inspect) = inspect {
    let result: serde_json::Value = crate::files_api::call(
      &s,
      &name,
      FilesOp::HostInspect { path, inspect },
      &cancel,
    )
    .await?;
    return Ok(Json(result).into_response());
  }
  let file = path.clone();
  crate::files_api::stream_download(
    &path,
    None,
    move |offset, expect| {
      let s = s.clone();
      let name = name.clone();
      let cancel = cancel.clone();
      let guard = guard.clone();
      let path = file.clone();
      async move {
        let _guard = guard;
        crate::files_api::call(
          &s,
          &name,
          FilesOp::HostRead {
            path,
            offset,
            len: FILE_CHUNK,
            expect,
          },
          &cancel,
        )
        .await
      }
    },
  )
  .await
}

/// `PUT /api/servers/{name}/dirs?file=true&path=`。
pub async fn upload(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<DirQuery>,
  Extension(audit): Extension<crate::audit::AuditSlot>,
  body: Body,
) -> ApiResult<serde_json::Value> {
  let action = match (q.file, q.mkdir, &q.edit_sha256) {
    (true, false, None) => "上传",
    (false, true, None) => "建目录",
    (false, false, Some(sha))
      if sha.len() == 64
        && sha.bytes().all(|b| b.is_ascii_hexdigit()) =>
    {
      "备份并编辑"
    }
    _ => {
      return Err(
        ApiError::invalid("请指定上传、建目录或编辑操作").into(),
      );
    }
  };
  check_transfer(&s, &auth, &name, &q.path).await?;
  let _lock = s.locks.acquire(
    crate::locks::LockSpec::HostFile(
      name.clone(),
      q.path.clone().into(),
    ),
    "写入宿主机文件",
  )?;
  audit
    .record_before_files(
      &s,
      &auth.name,
      Method::PUT,
      format!("/api/servers/{name}/dirs"),
      format!("{action} 宿主机文件 {name}:{}", q.path),
    )
    .await?;
  if q.mkdir {
    let cancel = CancellationToken::new();
    let _guard = cancel.clone().drop_guard();
    return Ok(Json(
      crate::files_api::call(
        &s,
        &name,
        FilesOp::HostMkdir { path: q.path },
        &cancel,
      )
      .await?,
    ));
  }
  let options = HostWriteOptions {
    exec: q.exec,
    edit_sha256: q.edit_sha256,
  };
  crate::files_api::upload_file(
    s,
    name,
    crate::files_api::UploadTarget::Host,
    q.path,
    body,
    options,
  )
  .await
}

fn validate_pack_path(path: &str) -> Result<String, ApiError> {
  let p = path.trim();
  if !p.starts_with('/')
    || p.split('/').any(|seg| seg == "..")
    || p.contains(['\n', '\0'])
  {
    return Err(ApiError::invalid(format!(
      "路径要是绝对路径：{path}"
    )));
  }
  if p.split('/').all(|seg| seg.is_empty() || seg == ".") {
    return Err(ApiError::invalid(
      "不能打包根目录 /，请指定具体项目目录",
    ));
  }
  Ok(p.to_string())
}

#[derive(Deserialize)]
pub struct PackRequest {
  path: String,
  /// 给哪个服务用：记下来源目录，以后可以"重新打包并发布"。
  #[serde(default)]
  service: Option<String>,
}

/// `POST /api/servers/{name}/pack`：把宿主机目录打成代码包，上传到控制面。
pub async fn pack(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path(name): Path<String>,
  Json(req): Json<PackRequest>,
) -> ApiResult<PackedUpload> {
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostDir {
      server: &name,
      action: "打包宿主机目录",
    },
  )
  .await?;
  let path = validate_pack_path(&req.path)?;
  if let Some(service) = req.service.as_deref() {
    wharf_api_types::validate_name("service", service)?;
    let snap = snapshot::load(&s.db).await?;
    if !snap.world.services.contains_key(service) {
      return Err(crate::api::service_not_found(service).into());
    }
  }
  let audit =
    start(&s.db, &auth.name, &name, "pack", Some(&path)).await?;
  let started = std::time::Instant::now();
  let token = s.downloads.issue_upload();
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let service = req.service;
  let result: Result<PackedUpload, ApiError> =
    tokio::spawn(async move {
      let _write = write;
      let result: Result<PackedUpload, ApiError> = s
        .hub
        .call(
          &name,
          AgentOp::HostPack(HostPackJob {
            path: path.clone(),
            token,
            check_exists: true,
          }),
          PACK_TIMEOUT,
          None,
          &cancel,
        )
        .await;
      match &result {
        Ok(p) => {
          finish(
            &s.db,
            audit,
            End {
              exit_code: Some(0),
              duration_ms: Some(started.elapsed().as_millis() as u64),
              output_bytes: Some(p.size),
              error: None,
            },
          )
          .await;
          if let Some(service) = service {
            let snap = snapshot::load(&s.db).await?;
            if snap.world.services.contains_key(&service) {
              let origin = serde_json::to_string(&Origin {
                server: name.clone(),
                path: path.clone(),
              })
              .unwrap_or_default();
              s.db
                .call(move |c| {
                  db::set_setting(
                    c,
                    &format!("pack.origin.{service}"),
                    Some(&origin),
                  )
                })
                .await?;
            }
          }
        }
        Err(e) => finish(&s.db, audit, End::error(e)).await,
      }
      result
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
  Ok(Json(result?))
}

#[derive(Serialize, Deserialize)]
pub struct Origin {
  pub server: String,
  pub path: String,
}

/// `GET /api/services/{name}/origin`：代码包来自哪台服务器的哪个目录，没有时为 null。
pub async fn origin(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Option<Origin>> {
  auth.require(Perm::Read)?;
  let raw = s
    .db
    .call(move |c| db::setting(c, &format!("pack.origin.{name}")))
    .await?;
  Ok(Json(raw.and_then(|r| serde_json::from_str(&r).ok())))
}

const SESSION_TIMEOUT: Duration = Duration::from_secs(90);

/// `GET /api/servers/{name}/sessions`：宿主机上的 tmux 会话，终端页拿来列标签。
pub async fn sessions(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Vec<HostSession>> {
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostDir {
      server: &name,
      action: "查看宿主机终端会话",
    },
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  Ok(Json(
    s.hub
      .call(
        &name,
        AgentOp::HostSessions,
        SESSION_TIMEOUT,
        None,
        &cancel,
      )
      .await?,
  ))
}

/// `DELETE /api/servers/{name}/sessions/{session}`：结束一个 tmux 会话，记审计。
pub async fn kill_session(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(write): Extension<crate::core_move::WriteAdmitted>,
  Path((name, session)): Path<(String, String)>,
) -> ApiResult<()> {
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostDir {
      server: &name,
      action: "结束宿主机终端会话",
    },
  )
  .await?;
  let audit =
    start(&s.db, &auth.name, &name, "terminal.kill", Some(&session))
      .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let result: Result<(), ApiError> = tokio::spawn(async move {
    let _write = write;
    let result: Result<(), ApiError> = s
      .hub
      .call(
        &name,
        AgentOp::HostSessionKill { session },
        SESSION_TIMEOUT,
        None,
        &cancel,
      )
      .await;
    let end = match &result {
      Ok(()) => End {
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
  Ok(Json(result?))
}

#[derive(Deserialize)]
pub struct RenameRequest {
  to: String,
}

/// `PUT /api/servers/{name}/sessions/{session}`：给 tmux 会话改名。
pub async fn rename_session(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path((name, session)): Path<(String, String)>,
  Json(req): Json<RenameRequest>,
) -> ApiResult<()> {
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostDir {
      server: &name,
      action: "重命名宿主机终端会话",
    },
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  Ok(Json(
    s.hub
      .call(
        &name,
        AgentOp::HostSessionRename {
          session,
          to: req.to,
        },
        SESSION_TIMEOUT,
        None,
        &cancel,
      )
      .await?,
  ))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::host_access::tests::auth;
  use wharf_api_types::{ErrorCode, agent::CoreMsg};

  async fn seed_host_dir_server(state: &AppState) {
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            meta: serde_json::json!({}),
            spec: serde_json::json!({"host_exec": true}),
          },
        )
      })
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn host_transfer_requires_unscoped_exec_and_host_access() {
    let state = crate::rules::tests::test_state();
    seed_host_dir_server(&state).await;
    state.hub.mock_agent("s1", false, |_| unreachable!());
    let valid = auth([Perm::Exec, Perm::Host, Perm::Admin], false);
    assert!(
      check_transfer(&state, &valid, "s1", "/tmp/file")
        .await
        .is_ok()
    );
    let mut scoped = valid;
    scoped.services = Some(["app".into()].into());
    for denied in [
      scoped,
      auth([Perm::Exec, Perm::Admin], false),
      auth([Perm::Host, Perm::Admin], false),
    ] {
      let err = check_transfer(&state, &denied, "s1", "/tmp/file")
        .await
        .err()
        .unwrap();
      assert_eq!(err.0.code, ErrorCode::Forbidden);
    }
  }

  #[tokio::test]
  async fn pack_rejects_root_and_unknown_service() {
    let state = crate::rules::tests::test_state();
    seed_host_dir_server(&state).await;
    state.hub.mock_agent("s1", false, |_| {
      panic!("非法参数不应发往 agent");
    });

    for root_path in ["/", "///", "  /  ", "/.", "/./."] {
      let write =
        crate::core_move::WriteAdmitted::for_test(&state.core_move);
      let err = pack(
        State(state.clone()),
        auth([Perm::Host, Perm::Admin], false),
        Extension(write),
        Path("s1".into()),
        Json(PackRequest {
          path: root_path.into(),
          service: None,
        }),
      )
      .await
      .err()
      .unwrap()
      .0;
      assert_eq!(err.code, ErrorCode::InvalidInput);
    }

    let write =
      crate::core_move::WriteAdmitted::for_test(&state.core_move);
    let err = pack(
      State(state.clone()),
      auth([Perm::Host, Perm::Admin], false),
      Extension(write),
      Path("s1".into()),
      Json(PackRequest {
        path: "/opt/app".into(),
        service: Some("ghost".into()),
      }),
    )
    .await
    .err()
    .unwrap()
    .0;
    assert_eq!(err.code, ErrorCode::NotFound);

    let saved = state
      .db
      .call(|c| db::setting(c, "pack.origin.ghost"))
      .await
      .unwrap();
    assert!(saved.is_none());
  }

  #[tokio::test]
  async fn pack_drop_cancels_agent_and_finishes_shell_log() {
    let state = crate::rules::tests::test_state();
    seed_host_dir_server(&state).await;
    state.hub.mock_agent("s1", false, |_| unreachable!());
    let mut rx = state.hub.intercept_mock_tx("s1");

    let write =
      crate::core_move::WriteAdmitted::for_test(&state.core_move);
    let task = tokio::spawn(pack(
      State(state.clone()),
      auth([Perm::Host, Perm::Admin], false),
      Extension(write),
      Path("s1".into()),
      Json(PackRequest {
        path: "/opt/app".into(),
        service: None,
      }),
    ));

    let req = tokio::time::timeout(Duration::from_secs(2), rx.recv())
      .await
      .unwrap();
    let Some(CoreMsg::Request {
      id,
      op: AgentOp::HostPack(job),
      ..
    }) = req
    else {
      panic!("应收到 HostPack 请求");
    };
    assert!(job.check_exists);

    // 模拟客户端断连，丢弃 handler future
    task.abort();
    let _ = task.await;

    let cancel_msg =
      tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap();
    assert!(
      matches!(cancel_msg, Some(CoreMsg::Cancel { id: cid }) if cid == id)
    );

    // 等待后台 spawn 的 finish 完成结算
    let mut settled = None;
    for _ in 0..40 {
      let row: Option<(String, Option<String>)> = state
        .db
        .call(|c| {
          let mut stmt = c
            .prepare(
              "SELECT kind, error FROM shell_log WHERE server = 's1'",
            )
            .map_err(db::sql_err)?;
          let mut rows = stmt.query([]).map_err(db::sql_err)?;
          if let Some(r) = rows.next().map_err(db::sql_err)? {
            Ok(Some((
              r.get(0).map_err(db::sql_err)?,
              r.get(1).map_err(db::sql_err)?,
            )))
          } else {
            Ok(None)
          }
        })
        .await
        .unwrap();
      if let Some((kind, Some(err))) = row {
        settled = Some((kind, err));
        break;
      }
      tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (kind, err) =
      settled.expect("断连取消后 shell_log 应已结算 error");
    assert_eq!(kind, "pack");
    assert!(err.starts_with("Cancelled:"));
  }
}
