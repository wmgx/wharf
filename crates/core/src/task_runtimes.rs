//! 独立脚本环境。定义和最近一次构建结果随控制面备份，任务只引用名字。
use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  task_runtime::{self, BUILTINS, Image, Job, Spec, builtin},
  view::{Perm, ScriptRuntime, TaskKind},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms},
  locks::LockSpec,
  snapshot::{self, Snapshot},
  state::AppState,
  tasks,
};

const PREFIX: &str = "task.runtime.";
const BUILD_WAIT: Duration = Duration::from_secs(20 * 60);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
  Building,
  Ok,
  Stale,
  Error,
}

#[derive(Serialize, Deserialize)]
struct Build {
  status: Status,
  #[serde(default)]
  size: Option<u64>,
  at: i64,
}

#[derive(Serialize, Deserialize)]
struct Record {
  spec: Spec,
  version: i64,
  #[serde(default)]
  builds: BTreeMap<String, Build>,
}

fn load(c: &Connection, name: &str) -> Result<Record, ApiError> {
  let mut saved: Option<Record> =
    db::setting(c, &format!("{PREFIX}{name}"))?
      .map(|s| serde_json::from_str(&s))
      .transpose()
      .map_err(db::json_err)?;
  if let Some(spec) = builtin(name) {
    return Ok(Record {
      spec,
      version: 0,
      builds: saved.take().map(|r| r.builds).unwrap_or_default(),
    });
  }
  saved.ok_or_else(|| {
    ApiError::not_found(format!("运行环境 {name} 不存在"))
  })
}

fn store(
  c: &Connection,
  name: &str,
  record: &Record,
) -> Result<(), ApiError> {
  db::set_setting(
    c,
    &format!("{PREFIX}{name}"),
    Some(&serde_json::to_string(record).map_err(db::json_err)?),
  )
}

// 在服务器改名、退役或删除的同一事务内更新，避免重打或清理时访问旧机器。
pub(crate) fn update_server(
  c: &Connection,
  old: &str,
  new: Option<&str>,
) -> Result<(), ApiError> {
  for (name, json) in db::settings_with_prefix(c, PREFIX)? {
    let mut record: Record =
      serde_json::from_str(&json).map_err(db::json_err)?;
    if let Some(build) = record.builds.remove(old) {
      if let Some(new) = new {
        record.builds.insert(new.into(), build);
      }
      store(c, &name, &record)?;
    }
  }
  Ok(())
}

pub(crate) fn reference(kind: &TaskKind) -> Option<&str> {
  match kind {
    TaskKind::Script {
      runtime_env: Some(name),
      ..
    } => Some(name),
    _ => None,
  }
}

pub(crate) fn validate_task(
  c: &Connection,
  kind: &TaskKind,
) -> Result<(), ApiError> {
  if let TaskKind::Script {
    runtime_env: Some(name),
    runtime,
    image,
    deps,
    ..
  } = kind
  {
    task_runtime::validate_name(name)?;
    if builtin(name).is_some()
      || image.is_some()
      || !deps.trim().is_empty()
    {
      return Err(ApiError::invalid(
        "选择独立运行环境后不能另设任务镜像或依赖",
      ));
    }
    if load(c, name)?.spec.lang != *runtime {
      return Err(ApiError::invalid("脚本语言与运行环境不一致"));
    }
  }
  Ok(())
}

#[derive(Serialize)]
pub struct View {
  name: String,
  built_in: bool,
  #[serde(flatten)]
  record: Record,
  users: Vec<String>,
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<View>> {
  auth.require(Perm::Read)?;
  let locks = s.locks.clone();
  let rows = s
    .db
    .call(move |c| {
      let mut users: BTreeMap<String, Vec<String>> = BTreeMap::new();
      for (task, spec, _) in tasks::load_rows(c)? {
        if let TaskKind::Script {
          runtime,
          runtime_env,
          image: None,
          ..
        } = spec.how
        {
          users
            .entry(
              runtime_env.unwrap_or_else(|| runtime.key().into()),
            )
            .or_default()
            .push(task);
        }
      }
      let custom = db::settings_with_prefix(c, PREFIX)?
        .into_keys()
        .filter(|name| builtin(name).is_none());
      BUILTINS
        .into_iter()
        .map(|lang| lang.key().to_owned())
        .chain(custom)
        .map(|name| {
          let mut record = load(c, &name)?;
          for (server, build) in &mut record.builds {
            if matches!(build.status, Status::Building)
              && !locks.runtime_building(&name, server)
            {
              build.status = Status::Error;
            }
          }
          Ok(View {
            built_in: builtin(&name).is_some(),
            record,
            users: users.remove(&name).unwrap_or_default(),
            name,
          })
        })
        .collect::<Result<Vec<_>, ApiError>>()
    })
    .await?;
  Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct Save {
  spec: Spec,
  #[serde(default)]
  version: i64,
}

fn editable(name: &str) -> Result<(), ApiError> {
  task_runtime::validate_name(name)?;
  if builtin(name).is_some() {
    return Err(ApiError::invalid("内置运行环境只读"));
  }
  Ok(())
}

fn changed() -> ApiError {
  ApiError::new(ErrorCode::Conflict, "运行环境已变更，请刷新后再试")
}

pub async fn save(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<Save>,
) -> ApiResult<()> {
  auth.require(Perm::Apply)?;
  auth.require(Perm::Exec)?;
  editable(&name)?;
  req.spec.validate()?;
  let _guard = s.locks.acquire(
    LockSpec::TaskRuntime(name.clone(), None),
    "保存运行环境",
  )?;
  s.db
    .call(move |c| {
      let mut builds = BTreeMap::new();
      if db::setting(c, &format!("{PREFIX}{name}"))?.is_some() {
        let old = load(c, &name)?;
        if old.version != req.version
          || old.spec.lang != req.spec.lang
        {
          return Err(changed());
        }
        if old.spec == req.spec {
          return Ok(());
        }
        builds = old.builds;
        for build in builds.values_mut() {
          build.status = Status::Stale;
        }
      } else if req.version != 0 {
        return Err(changed());
      }
      store(
        c,
        &name,
        &Record {
          spec: req.spec,
          version: now_ms().max(req.version + 1),
          builds,
        },
      )
    })
    .await?;
  Ok(Json(()))
}

pub(crate) async fn prepare(
  s: &AppState,
  snap: &Snapshot,
  (server, conn): (&str, u64),
  name: &str,
  lang: Option<ScriptRuntime>,
  cancel: &CancellationToken,
) -> Result<Image, ApiError> {
  task_runtime::validate_name(name)?;
  let row = snap
    .world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?;
  let pull = snap.pull_policy(row)?;
  let force = lang.is_none();
  let lock = LockSpec::TaskRuntime(name.into(), Some(server.into()));
  let title = format!("准备运行环境 {name} · {server}");
  let wait = if force { Duration::ZERO } else { BUILD_WAIT };
  let _guard = tokio::select! {
    _ = cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "准备运行环境已取消")),
    guard = s.locks.acquire_or_wait(lock, &title, None, wait) => guard?,
  };
  let (n, target) = (name.to_string(), server.to_string());
  let (spec, previous) = s
    .db
    .call(move |c| {
      let mut record = load(c, &n)?;
      if lang.is_some_and(|lang| lang != record.spec.lang) {
        return Err(ApiError::invalid("脚本语言与运行环境不一致"));
      }
      let previous = record.builds.insert(
        target,
        Build {
          status: Status::Building,
          size: None,
          at: now_ms(),
        },
      );
      store(c, &n, &record)?;
      Ok((record.spec, previous))
    })
    .await?;
  let op = Job::Prepare {
    name: name.into(),
    spec,
    force,
    pull: Box::new(pull),
    mirrors: row.settings.build_env.clone(),
  };
  let result: Result<Image, _> = s
    .hub
    .call_bound::<Image>(
      (server, conn),
      AgentOp::TaskRuntime(op),
      BUILD_WAIT,
      None,
      cancel,
    )
    .await
    .and_then(|image| {
      if task_runtime::valid_image_id(&image.id) {
        Ok(image)
      } else {
        Err(ApiError::new(
          ErrorCode::AgentFailed,
          "运行环境镜像 ID 无效",
        ))
      }
    });
  let build = Build {
    status: if result.is_ok() {
      Status::Ok
    } else {
      Status::Error
    },
    size: result.as_ref().ok().map(|img| img.size),
    at: previous
      .filter(|b| {
        matches!(b.status, Status::Ok)
          && result.as_ref().is_ok_and(|img| img.cached)
      })
      .map_or_else(now_ms, |b| b.at),
  };
  let (n, target) = (name.to_string(), server.to_string());
  s.db
    .call(move |c| {
      let mut record = load(c, &n)?;
      record.builds.insert(target, build);
      store(c, &n, &record)
    })
    .await?;
  result
}

pub async fn rebuild(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path((name, server)): Path<(String, String)>,
) -> ApiResult<()> {
  auth.require(Perm::Apply)?;
  auth.require(Perm::Exec)?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let snap = snapshot::load(&s.db).await?;
  let conn = s.hub.task_runtime_conn_id(&server)?;
  prepare(&s, &snap, (&server, conn), &name, None, &cancel).await?;
  Ok(Json(()))
}

#[derive(Deserialize)]
pub struct Delete {
  version: i64,
  confirm: String,
}

pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(req): Query<Delete>,
) -> ApiResult<()> {
  auth.require(Perm::Apply)?;
  auth.require(Perm::Exec)?;
  auth.require(Perm::Confirm)?;
  editable(&name)?;
  if req.confirm != name {
    return Err(
      ApiError::new(
        ErrorCode::ConfirmRequired,
        "确认运行环境名称后才能删除",
      )
      .into(),
    );
  }
  let _guard = s.locks.acquire(
    LockSpec::TaskRuntime(name.clone(), None),
    "删除运行环境",
  )?;
  let n = name.clone();
  let mut record = s
    .db
    .call(move |c| {
      let record = load(c, &n)?;
      if record.version != req.version {
        return Err(changed());
      }
      if let Some((task, ..)) = tasks::load_rows(c)?
        .into_iter()
        .find(|(_, t, _)| reference(&t.how) == Some(n.as_str()))
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          format!("任务 {task} 正在使用这个运行环境"),
        ));
      }
      Ok(record)
    })
    .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  while let Some((server, _)) = record.builds.pop_first() {
    let op = AgentOp::TaskRuntime(Job::Remove { name: name.clone() });
    s.hub
      .call::<()>(&server, op, Duration::from_secs(60), None, &cancel)
      .await?;
    let n = name.clone();
    record = s
      .db
      .call(move |c| {
        store(c, &n, &record)?;
        Ok(record)
      })
      .await?;
  }
  s.db
    .call(move |c| {
      db::set_setting(c, &format!("{PREFIX}{name}"), None)
    })
    .await?;
  Ok(Json(()))
}

#[tokio::test]
async fn referenced_runtime_cannot_be_removed_even_when_task_is_disabled()
 {
  use crate::host_access::tests::auth;
  let s = crate::rules::tests::test_state();
  let admin = || {
    auth([Perm::Read, Perm::Apply, Perm::Exec, Perm::Confirm], true)
  };
  let name = || Path("py-data".to_string());
  let spec = builtin("python").unwrap();
  let _ = save(
    State(s.clone()),
    admin(),
    name(),
    Json(Save { spec, version: 0 }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let version=s.db.call(|c|{
    let task=serde_json::json!({"kind":"script","server":"s1","schedule":"","runtime":"python","runtime_env":"py-data","code":"print(1)","enabled":false});
    c.execute("INSERT INTO tasks(name,spec,created_at,updated_at) VALUES('daily',?1,0,0)",[task.to_string()]).map_err(db::sql_err)?;
    Ok(load(c,"py-data")?.version)
  }).await.unwrap();
  let req = Query(Delete {
    version,
    confirm: "py-data".into(),
  });
  assert_eq!(
    remove(State(s.clone()), admin(), name(), req)
      .await
      .unwrap_err()
      .0
      .code,
    ErrorCode::Conflict
  );
  let rows =
    list(State(s), admin()).await.map_err(|e| e.0).unwrap().0;
  assert!(
    rows
      .iter()
      .any(|r| r.name == "py-data" && r.users == ["daily"])
  );
}
