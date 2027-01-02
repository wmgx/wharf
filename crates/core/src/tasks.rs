//! 定时任务：控制面每 15 秒看一次到点的任务，下发给 agent 执行，记录结果，失败和恢复时通知。
//! 任务定义直接改。开启补跑的任务可在宽限期内补上最近一次计划。

use std::{
  collections::{BTreeMap, HashMap},
  sync::{Arc, LazyLock, Mutex, RwLock},
  time::Duration,
};

use axum::{
  Json,
  body::{Body, to_bytes},
  extract::{ConnectInfo, Path, Query, State},
  http::{Request, StatusCode},
  response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, HostExecJob, ServiceDisk, TASK_DATA_PREFIX, TaskHow,
    TaskInput, TaskRunJob, TaskRunResult,
  },
  service_actions::Effect,
  validate_name,
  view::{
    Issue, IssueLevel, IssueSubject, Perm, ScriptRuntime, TaskKind,
    TaskPutResult, TaskRunView, TaskSpec, TaskStatus, TaskView,
  },
};

use crate::{
  api::ApiResult,
  auth::Auth,
  cron::{Cron, minute_floor},
  db::{self, now_ms, sql_err, to_time},
  render,
  service_actions::scheduled,
  snapshot,
  state::AppState,
};

pub(crate) mod artifacts;
pub(crate) mod data_backup;
pub(crate) mod data_files;
pub(crate) mod data_move;
#[path = "tasks/read.rs"]
mod read;
pub(crate) mod restart_schedule;

mod execution;
mod http;
mod notify;
mod records;
mod schedule;
mod validation;
mod write;

#[cfg(test)]
mod run_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod write_tests;

pub(crate) use execution::script_image;
use execution::{effective_task_limits, execute};
pub use http::{
  cancel_run, get, hook, list, run_detail, run_now, runs,
};
pub use notify::issues;
pub(crate) use notify::{
  check_duration_spike, check_output_change,
  check_output_expectation, notification_server, notify_result,
};
use notify::{
  compile_expect_regex, notify_after, status_text, task_notice_key,
  task_output_hash_key,
};
use read::build_views;
pub use records::recover;
use records::{dec, finish, insert_run_at};
pub(crate) use records::{
  finish_ping_at, insert_run, record_ping, start_ping,
};
pub(crate) use schedule::exec_target;
pub use schedule::spawn;
use schedule::{scheduled_since, start_with_guard};
use validation::{
  check_action_write, need_change_perm, validate, validate_run_env,
  validate_task_refs, validate_task_token,
};
pub(crate) use validation::{check_cli, need_perm, validate_script};
pub(crate) use write::forget;
pub use write::{put, remove};

const KEEP_RUNS: i64 = 50;
// 读写性质跟随本次运行，恢复时不能按已经变化的清单判断。
const WRITING: &str = "正在执行写动作";
const READING: &str = "正在执行只读动作";
const UNKNOWN: &str = "控制面重启，结果未知，未自动重跑";

/// 正在跑的任务，同一个任务不并发。
static RUNNING: LazyLock<Mutex<HashMap<String, ActiveRun>>> =
  LazyLock::new(Default::default);

#[derive(Clone)]
struct ActiveRun {
  id: i64,
  cancel: CancellationToken,
  reason: Option<&'static str>,
}

static HOOKS: LazyLock<Mutex<crate::notify_keys::RequestLimit>> =
  LazyLock::new(Default::default);
static HOOK_FAILS: LazyLock<Mutex<crate::notify_keys::RequestLimit>> =
  LazyLock::new(Default::default);
static HOOK_INDEX: LazyLock<RwLock<HashMap<String, String>>> =
  LazyLock::new(Default::default);

fn task_token(spec: &TaskSpec) -> Option<&str> {
  match &spec.how {
    TaskKind::Ping { token, .. }
    | TaskKind::Script {
      hook: Some(token), ..
    } if !token.is_empty() => Some(token),
    _ => None,
  }
}

fn index_hooks(rows: &[(String, TaskSpec, i64)]) {
  let mut index = HashMap::new();
  for (name, spec, _) in rows {
    if spec.enabled
      && matches!(spec.how, TaskKind::Script { .. })
      && let Some(token) = task_token(spec)
    {
      index
        .entry(crate::auth::hash_token(token))
        .or_insert_with(|| name.clone());
    }
  }
  *HOOK_INDEX.write().unwrap_or_else(|e| e.into_inner()) = index;
}

pub async fn load_hooks(db: &crate::db::Db) -> Result<(), ApiError> {
  db.call(|c| {
    index_hooks(&load_rows(c)?);
    Ok(())
  })
  .await
}

pub(crate) struct RunGuard {
  name: String,
  cancel: CancellationToken,
}

impl RunGuard {
  fn acquire(name: &str) -> Option<Self> {
    Self::acquire_with_reason(name, None)
  }

  pub(crate) fn acquire_for(
    name: &str,
    reason: &'static str,
  ) -> Option<Self> {
    Self::acquire_with_reason(name, Some(reason))
  }

  fn acquire_with_reason(
    name: &str,
    reason: Option<&'static str>,
  ) -> Option<Self> {
    let mut running =
      RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    let std::collections::hash_map::Entry::Vacant(slot) =
      running.entry(name.into())
    else {
      return None;
    };
    let cancel = CancellationToken::new();
    slot.insert(ActiveRun {
      id: 0,
      cancel: cancel.clone(),
      reason,
    });
    Some(Self {
      name: name.into(),
      cancel,
    })
  }

  fn bind(&self, id: i64) {
    let mut running =
      RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    let run = running.get_mut(&self.name).expect("任务持有运行锁");
    run.id = id;
  }
}

impl Drop for RunGuard {
  fn drop(&mut self) {
    release(&self.name);
  }
}

pub(crate) fn is_running(name: &str) -> bool {
  RUNNING
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .contains_key(name)
}

fn release(name: &str) {
  if let Ok(mut r) = RUNNING.lock() {
    r.remove(name);
  }
}

pub(crate) async fn load(
  state: &AppState,
) -> Result<Vec<(String, TaskSpec, i64)>, ApiError> {
  state.db.call(|c| load_rows(c)).await
}

pub(crate) fn load_rows(
  c: &rusqlite::Connection,
) -> Result<Vec<(String, TaskSpec, i64)>, ApiError> {
  query_rows(c, None)
}

fn query_rows<T: serde::de::DeserializeOwned>(
  c: &rusqlite::Connection,
  only: Option<&str>,
) -> Result<Vec<(String, T, i64)>, ApiError> {
  let mut stmt = c
    .prepare(if only.is_some() {
      "SELECT name, spec, updated_at FROM tasks WHERE name = ?1"
    } else {
      "SELECT name, spec, updated_at FROM tasks ORDER BY name"
    })
    .map_err(sql_err)?;
  let rows = stmt
    .query_map(rusqlite::params_from_iter(only), |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?))
    })
    .map_err(sql_err)?;
  let rows: Vec<(String, String, i64)> =
    rows.collect::<Result<_, _>>().map_err(sql_err)?;
  Ok(
    rows
      .into_iter()
      .filter_map(|(n, s, u)| {
        serde_json::from_str(&s).ok().map(|s| (n, s, u))
      })
      .collect(),
  )
}

async fn load_one_row(
  state: &AppState,
  name: &str,
) -> Result<Option<(String, TaskSpec, i64)>, ApiError> {
  let name = name.to_string();
  state
    .db
    .call(move |c| Ok(query_rows(c, Some(&name))?.pop()))
    .await
}

pub(crate) fn load_one_with_version_in(
  c: &rusqlite::Connection,
  name: &str,
) -> Result<Option<(TaskSpec, u64, i64)>, ApiError> {
  let row: Option<(String, i64, i64)> = c
    .query_row(
      "SELECT spec, version, created_at FROM tasks WHERE name = ?1",
      [name],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(sql_err)?;
  row
    .map(|(raw, ver, created_at)| {
      let spec: TaskSpec =
        serde_json::from_str(&raw).map_err(db::json_err)?;
      Ok((spec, ver as u64, created_at))
    })
    .transpose()
}

async fn load_one(
  state: &AppState,
  name: &str,
) -> Result<TaskSpec, ApiError> {
  load_one_row(state, name)
    .await?
    .map(|(_, spec, _)| spec)
    .ok_or_else(|| {
      ApiError::not_found(format!("没有定时任务 {name}"))
        .with_hint("wharf ops task ls")
    })
}

fn run_view(r: &rusqlite::Row) -> rusqlite::Result<TaskRunView> {
  Ok(TaskRunView {
    id: r.get(0)?,
    task: r.get(1)?,
    status: dec(&r.get::<_, String>(2)?),
    trigger: r.get(3)?,
    started_at: to_time(r.get(4)?),
    ended_at: r.get::<_, Option<i64>>(5)?.map(to_time),
    exit_code: r.get(6)?,
    output: crate::log_redact::redact_text(&r.get::<_, String>(7)?),
    mem_peak: r.get(8)?,
    service: r.get(9)?,
    artifacts: r
      .get::<_, Option<String>>(10)?
      .and_then(|raw| {
        serde_json::from_str::<artifacts::Stored>(&raw).ok()
      })
      .map(|s| s.files)
      .unwrap_or_default(),
  })
}

const RUN_COLS: &str = "id, task, status, trigger, started_at, ended_at, exit_code, output, mem_peak, service, artifacts";

#[derive(Default, Deserialize)]
pub struct TaskQuery {
  #[serde(default)]
  reveal: bool,
}

#[derive(Deserialize)]
pub struct PutTaskQuery {
  #[serde(default)]
  rotate_token: bool,
}

#[derive(Deserialize)]
pub struct RemoveQuery {
  #[serde(default)]
  data: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunTaskRequest {
  #[serde(default)]
  env: BTreeMap<String, String>,
  #[serde(skip)]
  conn: Option<u64>,
  #[serde(skip)]
  read_only: bool,
}

#[derive(Default, Deserialize)]
pub struct RunQuery {
  #[serde(default)]
  read_only: bool,
}

#[derive(Deserialize)]
pub struct RunsQuery {
  #[serde(default = "default_limit")]
  limit: i64,
}

fn default_limit() -> i64 {
  20
}

fn visible_services(auth: &Auth) -> Result<Option<String>, ApiError> {
  auth
    .services
    .as_ref()
    .map(serde_json::to_string)
    .transpose()
    .map_err(db::json_err)
}

fn next_hook(
  old: Option<String>,
  new: Option<String>,
) -> Option<String> {
  new.map(|token| {
    if token.is_empty() {
      old
        .filter(|s| !s.is_empty())
        .unwrap_or_else(crate::auth::new_token)
    } else {
      token
    }
  })
}

pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
  let mut diff = a.len() ^ b.len();
  for (i, byte) in a.bytes().enumerate() {
    diff |=
      usize::from(byte ^ b.as_bytes().get(i).copied().unwrap_or(0));
  }
  diff == 0
}
