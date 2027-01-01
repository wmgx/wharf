//! 脚本任务 `/data` 持久目录的文件管治接口：浏览、下载、上传、预览、搜索、建目录、移动、删除。

use std::{sync::Arc, time::Duration};

use axum::{
  Extension, Json,
  body::Body,
  extract::{Path, Query, State},
  http::Method,
  response::Response,
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{
    AgentOp, FILE_CHUNK, FileEntry, FileGrepResult, FileMkdirResult,
    FileMvResult, FileRmResult, FileTailResult, HostWriteOptions,
    TASK_DATA_PREFIX, TaskFilesOp,
  },
  view::{Perm, TaskKind, TaskSpec},
};

use crate::{
  api::{ApiResult, AppError},
  audit::AuditSlot,
  auth::Auth,
  files_api::{
    self, FileQuery, GrepQuery, MkdirRequest, MvRequest, RmQuery,
    TailQuery, UploadTarget,
  },
  locks::LockSpec,
  state::AppState,
};

fn require_unscoped(auth: &Auth, perm: Perm) -> Result<(), AppError> {
  auth.require(perm)?;
  if let Some(allowed) = &auth.services {
    return Err(
      crate::token_scope::forbidden(&auth.name, allowed, "").into(),
    );
  }
  Ok(())
}

async fn load_script_target(
  s: &AppState,
  name: &str,
) -> Result<(TaskSpec, String, u64), AppError> {
  let spec = super::load_one(s, name).await?;
  if !matches!(spec.how, TaskKind::Script { .. }) {
    return Err(
      ApiError::invalid("只有脚本任务有 /data 持久目录").into(),
    );
  }
  let server = spec.server.clone();
  let conn = s.hub.task_files_conn_id(&server)?;
  Ok((spec, server, conn))
}

async fn redact_values_for_task(
  s: &AppState,
  spec: &TaskSpec,
) -> Result<Vec<String>, ApiError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let secrets =
    crate::secret_policy::non_system_secrets(&snap.secrets);
  let mut values = crate::secret_policy::redact_values(&secrets);
  if let TaskKind::Script { env, hook, .. } = &spec.how {
    if let Some(token) = hook {
      values.push(token.clone());
    }
    for (key, value) in env {
      let sensitive = crate::redact::is_sensitive_env_key(key);
      if let Ok(resolved) =
        crate::render::substitute(value, Some(&secrets))
        && (sensitive || resolved != *value)
      {
        values.push(resolved);
      }
      if sensitive {
        values.push(value.clone());
      }
    }
  }
  Ok(values)
}

/// `GET /api/tasks/{name}/files?path=`
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<FileQuery>,
) -> ApiResult<Vec<FileEntry>> {
  require_unscoped(&auth, Perm::Read)?;
  let (_, server, conn) = load_script_target(&s, &name).await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  Ok(Json(
    s.hub
      .call_bound(
        (&server, conn),
        AgentOp::TaskFiles {
          task: name,
          file_op: TaskFilesOp::List { path: q.path },
        },
        files_api::CHUNK_TIMEOUT,
        None,
        &cancel,
      )
      .await?,
  ))
}

/// `GET /api/tasks/{name}/files/download?path=`
pub async fn download(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<FileQuery>,
) -> Result<Response, AppError> {
  require_unscoped(&auth, Perm::Read)?;
  let (_, server, conn) = load_script_target(&s, &name).await?;
  let path = q.path.clone();
  let cancel = CancellationToken::new();
  let drop_guard = Arc::new(cancel.clone().drop_guard());
  files_api::stream_download(&q.path, None, move |offset, expect| {
    let state = Arc::clone(&s);
    let server = server.clone();
    let cancel = cancel.clone();
    let _drop = Arc::clone(&drop_guard);
    let op = AgentOp::TaskFiles {
      task: name.clone(),
      file_op: TaskFilesOp::Read {
        path: path.clone(),
        offset,
        len: FILE_CHUNK,
        expect,
      },
    };
    async move {
      let _drop = _drop;
      state
        .hub
        .call_bound(
          (&server, conn),
          op,
          files_api::CHUNK_TIMEOUT,
          None,
          &cancel,
        )
        .await
    }
  })
  .await
}

/// `PUT /api/tasks/{name}/files?path=`，流式分块转发到 agent，已有的文件会被覆盖。
pub async fn upload(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<FileQuery>,
  Extension(audit): Extension<AuditSlot>,
  body: Body,
) -> ApiResult<serde_json::Value> {
  require_unscoped(&auth, Perm::Exec)?;
  let _guard = s.locks.acquire(
    LockSpec::apply([format!("{TASK_DATA_PREFIX}{name}")]),
    "上传任务文件",
  )?;
  let (_, server, conn) = load_script_target(&s, &name).await?;
  audit.set_detail(format!("upload task/{name}:{}", q.path));
  files_api::upload_file(
    s,
    server,
    UploadTarget::TaskData {
      task: name,
      conn_id: conn,
    },
    q.path,
    body,
    HostWriteOptions::default(),
  )
  .await
}

/// `GET /api/tasks/{name}/files/tail?path=&lines=&max_bytes=`
pub async fn tail(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<TailQuery>,
  Extension(audit): Extension<AuditSlot>,
) -> ApiResult<FileTailResult> {
  require_unscoped(&auth, Perm::Read)?;
  let (spec, server, conn) = load_script_target(&s, &name).await?;
  audit.set_detail(format!(
    "tail task/{name}:{} lines={}",
    q.path, q.lines
  ));
  let values = redact_values_for_task(&s, &spec).await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let mut result: FileTailResult = s
    .hub
    .call_bound(
      (&server, conn),
      AgentOp::TaskFiles {
        task: name,
        file_op: TaskFilesOp::Tail {
          path: q.path,
          lines: q.lines,
          max_bytes: q.max_bytes,
        },
      },
      Duration::from_secs(30),
      None,
      &cancel,
    )
    .await
    .map_err(crate::log_redact::redact_error)?;
  result.content =
    crate::log_redact::redact_text_with(&result.content, &values);
  Ok(Json(result))
}

/// `GET /api/tasks/{name}/files/grep?path=&pattern=&regex=&limit=`
pub async fn grep(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<GrepQuery>,
  Extension(audit): Extension<AuditSlot>,
) -> ApiResult<FileGrepResult> {
  require_unscoped(&auth, Perm::Read)?;
  let (spec, server, conn) = load_script_target(&s, &name).await?;
  audit.set_detail(format!("grep task/{name}:{}", q.path));
  let values = redact_values_for_task(&s, &spec).await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let mut result: FileGrepResult = s
    .hub
    .call_bound(
      (&server, conn),
      AgentOp::TaskFiles {
        task: name,
        file_op: TaskFilesOp::Grep {
          path: q.path,
          pattern: q.pattern,
          regex: q.regex,
          limit: q.limit,
        },
      },
      Duration::from_secs(30),
      None,
      &cancel,
    )
    .await
    .map_err(crate::log_redact::redact_error)?;
  for hit in &mut result.matches {
    hit.text =
      crate::log_redact::redact_text_with(&hit.text, &values);
  }
  Ok(Json(result))
}

async fn edit<T: serde::de::DeserializeOwned>(
  s: &AppState,
  auth: &Auth,
  audit: &AuditSlot,
  name: &str,
  op: TaskFilesOp,
) -> Result<T, AppError> {
  require_unscoped(auth, Perm::Exec)?;
  let _guard = s.locks.acquire(
    LockSpec::apply([format!("{TASK_DATA_PREFIX}{name}")]),
    "修改任务文件",
  )?;
  let (_, server, conn) = load_script_target(s, name).await?;
  let (method, suffix, detail, timeout) = match &op {
    TaskFilesOp::Rm { path, recursive } => (
      Method::DELETE,
      "",
      format!("rm task/{name}:{path} recursive={recursive}"),
      60,
    ),
    TaskFilesOp::Mv { from, to, force } => (
      Method::POST,
      "/mv",
      format!("mv task/{name}:{from} -> {to} force={force}"),
      30,
    ),
    TaskFilesOp::Mkdir { path, parents } => (
      Method::POST,
      "/mkdir",
      format!("mkdir task/{name}:{path} parents={parents}"),
      30,
    ),
    _ => unreachable!(),
  };
  audit
    .record_before_files(
      s,
      &auth.name,
      method,
      format!("/api/tasks/{name}/files{suffix}"),
      detail,
    )
    .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  Ok(
    s.hub
      .call_bound(
        (&server, conn),
        AgentOp::TaskFiles {
          task: name.to_owned(),
          file_op: op,
        },
        Duration::from_secs(timeout),
        None,
        &cancel,
      )
      .await
      .map_err(crate::log_redact::redact_error)?,
  )
}

/// `DELETE /api/tasks/{name}/files?path=&recursive=`
pub async fn rm(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<RmQuery>,
  Extension(audit): Extension<AuditSlot>,
) -> ApiResult<FileRmResult> {
  let result: FileRmResult = edit(
    &s,
    &auth,
    &audit,
    &name,
    TaskFilesOp::Rm {
      path: q.path,
      recursive: q.recursive,
    },
  )
  .await?;
  audit.set_detail(format!(
    "rm task/{name}:{} recursive={} removed={}",
    result.path, q.recursive, result.removed
  ));
  Ok(Json(result))
}

/// `POST /api/tasks/{name}/files/mv`
pub async fn mv(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Extension(audit): Extension<AuditSlot>,
  Json(q): Json<MvRequest>,
) -> ApiResult<FileMvResult> {
  Ok(Json(
    edit(
      &s,
      &auth,
      &audit,
      &name,
      TaskFilesOp::Mv {
        from: q.from,
        to: q.to,
        force: q.force,
      },
    )
    .await?,
  ))
}

/// `POST /api/tasks/{name}/files/mkdir`
pub async fn mkdir(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Extension(audit): Extension<AuditSlot>,
  Json(q): Json<MkdirRequest>,
) -> ApiResult<FileMkdirResult> {
  Ok(Json(
    edit(
      &s,
      &auth,
      &audit,
      &name,
      TaskFilesOp::Mkdir {
        path: q.path,
        parents: q.parents,
      },
    )
    .await?,
  ))
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use axum::body::to_bytes;
  use base64::{Engine, engine::general_purpose::STANDARD};
  use serde_json::json;
  use wharf_api_types::ErrorCode;

  use super::*;

  async fn seed_task(
    state: &AppState,
    name: &str,
    spec: serde_json::Value,
  ) {
    let name = name.to_string();
    let raw = spec.to_string();
    state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO tasks(name,spec,created_at,updated_at) VALUES (?1,?2,0,0)",
          rusqlite::params![name, raw],
        )
        .map(|_| ())
        .map_err(crate::db::sql_err)
      })
      .await
      .unwrap();
  }

  fn token(
    perms: impl IntoIterator<Item = Perm>,
    services: Option<&[&str]>,
  ) -> Auth {
    Auth {
      name: "fixture".into(),
      perms: perms.into_iter().collect(),
      services: services
        .map(|s| s.iter().map(|v| (*v).to_string()).collect()),
      allowed_from: vec![],
      expires_at: None,
      human: false,
    }
  }

  #[tokio::test]
  async fn task_files_round_trip_list_upload_download_rm_and_running()
  {
    let state = crate::rules::tests::test_state();
    seed_task(
      &state,
      "data-files-nightly",
      json!({
        "server": "s1",
        "schedule": "",
        "kind": "script",
        "runtime": "python",
        "code": "print(1)",
        "notify": false,
      }),
    )
    .await;
    let store: Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>> =
      Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let store_ref = store.clone();
    state.hub.mock_agent("s1", false, move |op| {
      let AgentOp::TaskFiles { task, file_op: op } = op else {
        panic!("意外操作：{op:?}");
      };
      assert_eq!(task, "data-files-nightly");
      let mut files = store_ref.lock().unwrap();
      match op {
        TaskFilesOp::List { .. } => {
          let entries: Vec<FileEntry> = files
            .iter()
            .map(|(name, data)| FileEntry {
              name: name.clone(),
              dir: false,
              link: false,
              size: data.len() as u64,
              modified: 0,
            })
            .collect();
          Ok(serde_json::to_value(entries).unwrap())
        }
        TaskFilesOp::Write {
          path,
          offset,
          data,
          upload,
          ..
        } => {
          assert_eq!(upload.len(), 32);
          let bytes = STANDARD.decode(&data).unwrap();
          let entry = files.entry(path).or_default();
          if offset == 0 {
            entry.clear();
          }
          entry.extend_from_slice(&bytes);
          Ok(serde_json::Value::Null)
        }
        TaskFilesOp::Read { path, .. } => {
          let data = files
            .get(&path)
            .ok_or_else(|| ApiError::not_found("没有"))?;
          Ok(json!({
            "size": data.len(),
            "data": STANDARD.encode(data),
          }))
        }
        TaskFilesOp::Rm { path, .. } => {
          let removed = u64::from(files.remove(&path).is_some());
          Ok(json!({"path": path, "removed": removed}))
        }
        other => panic!("未预期操作：{other:?}"),
      }
    });
    state.hub.enable_mock_task_data_files("s1");

    // 未运行过的空任务 list 返回空列表。
    let Json(empty) = list(
      State(state.clone()),
      token([Perm::Read], None),
      Path("data-files-nightly".into()),
      Query(FileQuery { path: "".into() }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert!(empty.is_empty());

    // 运行中的任务仍允许读写（§8.2 选项 A）。
    let _running =
      super::super::RunGuard::acquire("data-files-nightly")
        .expect("应成功获取 RunGuard");

    // 上传、列表、下载、删除闭环。
    let Json(uploaded) = upload(
      State(state.clone()),
      token([Perm::Exec], None),
      Path("data-files-nightly".into()),
      Query(FileQuery {
        path: "seed.txt".into(),
      }),
      Extension(AuditSlot::default()),
      Body::from("hello-data"),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(uploaded["size"], 10);

    let Json(listed) = list(
      State(state.clone()),
      token([Perm::Read], None),
      Path("data-files-nightly".into()),
      Query(FileQuery { path: "".into() }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "seed.txt");

    let resp = download(
      State(state.clone()),
      token([Perm::Read], None),
      Path("data-files-nightly".into()),
      Query(FileQuery {
        path: "seed.txt".into(),
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    let body = to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(body.as_ref(), b"hello-data");

    let Json(removed) = rm(
      State(state.clone()),
      token([Perm::Exec], None),
      Path("data-files-nightly".into()),
      Query(RmQuery {
        path: "seed.txt".into(),
        recursive: false,
      }),
      Extension(AuditSlot::default()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(removed.removed, 1);

    let audit_count: i64 = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT count(*) FROM audit_log WHERE method='DELETE' AND path='/api/tasks/data-files-nightly/files'",
          [],
          |r| r.get(0),
        )
        .map_err(crate::db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(audit_count, 1);
  }

  #[tokio::test]
  async fn task_files_enforce_kind_perms_scope_and_capability() {
    let state = crate::rules::tests::test_state();
    seed_task(
      &state,
      "nightly",
      json!({
        "server": "s1",
        "schedule": "",
        "kind": "script",
        "runtime": "shell",
        "code": "echo ok",
        "notify": false,
      }),
    )
    .await;
    seed_task(
      &state,
      "host-job",
      json!({
        "server": "s1",
        "schedule": "",
        "kind": "host",
        "command": "uname",
        "notify": false,
      }),
    )
    .await;
    state
      .hub
      .mock_agent("s1", false, |_| Ok(serde_json::json!([])));

    // 旧 agent 缺 task_data_files 能力位时返回 409 且带升级提示。
    let err = list(
      State(state.clone()),
      token([Perm::Read], None),
      Path("nightly".into()),
      Query(FileQuery { path: "".into() }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Conflict);
    assert!(
      err
        .hint
        .as_deref()
        .unwrap_or("")
        .contains("wharf ops upgrade")
    );

    state.hub.enable_mock_task_data_files("s1");

    // 非脚本任务返回 400 InvalidInput。
    let err = list(
      State(state.clone()),
      token([Perm::Read], None),
      Path("host-job".into()),
      Query(FileQuery { path: "".into() }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::InvalidInput);

    // 仅带 Read 权限令牌不可写/删（403）。
    let err = upload(
      State(state.clone()),
      token([Perm::Read], None),
      Path("nightly".into()),
      Query(FileQuery {
        path: "a.txt".into(),
      }),
      Extension(AuditSlot::default()),
      Body::from("x"),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Forbidden);

    let err = rm(
      State(state.clone()),
      token([Perm::Read], None),
      Path("nightly".into()),
      Query(RmQuery {
        path: "a.txt".into(),
        recursive: false,
      }),
      Extension(AuditSlot::default()),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Forbidden);

    // 按服务限定的令牌一律拒绝，且路由层 check_service_scope 也为 false。
    let err = list(
      State(state.clone()),
      token([Perm::Read, Perm::Exec], Some(&["blog"])),
      Path("nightly".into()),
      Query(FileQuery { path: "".into() }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Forbidden);

    let err = upload(
      State(state.clone()),
      token([Perm::Read, Perm::Exec], Some(&["blog"])),
      Path("nightly".into()),
      Query(FileQuery {
        path: "a.txt".into(),
      }),
      Extension(AuditSlot::default()),
      Body::from("x"),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Forbidden);

    let services = ["blog".to_string()].into_iter().collect();
    for (method, path) in [
      (Method::GET, "/api/tasks/nightly/files"),
      (Method::GET, "/api/tasks/nightly/files/download"),
      (Method::GET, "/api/tasks/nightly/files/tail"),
      (Method::GET, "/api/tasks/nightly/files/grep"),
      (Method::PUT, "/api/tasks/nightly/files"),
      (Method::DELETE, "/api/tasks/nightly/files"),
      (Method::POST, "/api/tasks/nightly/files/mkdir"),
      (Method::POST, "/api/tasks/nightly/files/mv"),
    ] {
      assert!(
        !crate::token_scope::check_service_scope(
          &services, &method, path
        ),
        "{method} {path}"
      );
    }
  }
}
