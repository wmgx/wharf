//! 脚本任务 `/data` 持久目录的 restic 定时备份、浏览与安全恢复（恢复走 plan/apply）。

use std::{collections::BTreeSet, time::Duration};

use rusqlite::{OptionalExtension, params};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, BackupSummary, REST_SERVER_PORT, ResticAction,
    ResticPreflight, ResticPreflightMode, ResticPreflightResult,
    ResticRepo, ResticTarget, TASK_DATA_PREFIX,
  },
  backup::BackupRunRequest,
  spec::BackupSpec,
  view::{Issue, IssueLevel, IssueSubject, TaskKind, TaskSpec},
};

use crate::{
  backup::{self, RESTIC_TIMEOUT, Where},
  db::{self, json_err, now_ms, sql_err},
  hub::ProgressFn,
  snapshot::{self, Snapshot as Snap},
  state::AppState,
};

#[path = "data_backup_api.rs"]
mod api;
#[path = "data_backup_restore.rs"]
mod restore;

pub use api::{diff, extract, keep, list, ls, run_now, unlock};
pub(crate) use restore::{
  check_restore_apply_in_tx, execute_restore, plan_restore,
};

pub const SECRET_PREFIX: &str = "WHARF_TASK_BACKUP_";
pub(crate) const KEY_PREFIX: &str = "WHARF_TASK_BACKUP_KEY_";
pub const HTTP_PREFIX: &str = "WHARF_TASK_BACKUP_HTTP_";
pub const HTTP_HASH_PREFIX: &str = "WHARF_TASK_BACKUP_HTTP_HASH_";

const SERVER_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const SPIKE_WINDOW: usize = 7;

pub(crate) fn repo_name(task: &str) -> String {
  format!("{TASK_DATA_PREFIX}{task}")
}

pub(crate) fn task_name_from_repo(repo: &str) -> Option<&str> {
  repo.strip_prefix(TASK_DATA_PREFIX)
}

pub(crate) fn script_backup(spec: &TaskSpec) -> Option<&BackupSpec> {
  match &spec.how {
    TaskKind::Script { backup, .. } => backup.as_ref(),
    _ => None,
  }
}

pub(super) fn require_script(
  spec: &TaskSpec,
) -> Result<(), ApiError> {
  if !matches!(spec.how, TaskKind::Script { .. }) {
    return Err(ApiError::invalid(
      "只有脚本任务支持 /data 备份与恢复",
    ));
  }
  Ok(())
}

pub(super) fn missing_target(task: &str) -> ApiError {
  ApiError::invalid(format!(
    "任务 {task} 没有开启备份，也没有历史备份记录"
  ))
  .with_hint("若快照在其他备份服务器上，可传 --from <server> 指定")
}

pub(crate) async fn task_http_pair(
  state: &AppState,
  task: &str,
) -> Result<(String, String), ApiError> {
  backup::ensure_http_pair(
    state,
    db::scoped_secret_name(HTTP_PREFIX, task)?,
    db::scoped_secret_name(HTTP_HASH_PREFIX, task)?,
  )
  .await
}

pub(crate) async fn ensure_task_creds(
  state: &AppState,
  task: &str,
) -> Result<(String, String), ApiError> {
  let (http, _) = task_http_pair(state, task).await?;
  let name = task.to_string();
  let key = state
    .db
    .call_credentials(move |c, master| {
      db::ensure_scoped_secret(c, master, KEY_PREFIX, &name, now_ms())
    })
    .await?;
  Ok((key, http))
}

pub(crate) async fn task_key_secret(
  state: &AppState,
  task: &str,
) -> Result<Option<String>, ApiError> {
  let name = db::scoped_secret_name(KEY_PREFIX, task)?;
  state
    .db
    .call_credentials(move |c, key| key.secret(c, &name))
    .await
}

/// 删除/忘记脚本任务时仅吊销 rest-server 写入凭据，保留仓库解密密钥。
pub(crate) fn delete_http_secrets_in_tx(
  c: &rusqlite::Connection,
  task: &str,
) -> Result<(), ApiError> {
  let http = db::scoped_secret_name(HTTP_PREFIX, task)?;
  let hash = db::scoped_secret_name(HTTP_HASH_PREFIX, task)?;
  c.execute(
    "DELETE FROM secrets WHERE name IN (?1, ?2)",
    params![http, hash],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub(crate) fn load_script_backup_tasks_in(
  c: &rusqlite::Connection,
) -> Result<Vec<(String, TaskSpec, BackupSpec)>, ApiError> {
  let mut out = Vec::new();
  for (name, spec, _) in super::load_rows(c)? {
    if let Some(backup) = script_backup(&spec).cloned() {
      out.push((name, spec, backup));
    }
  }
  Ok(out)
}

pub(crate) fn task_job(
  snap: &Snap,
  server: &str,
  task: &str,
  repo: ResticRepo,
  key: &str,
  action: ResticAction,
) -> AgentOp {
  let mut op = backup::job(snap, server, task, repo, key, action);
  if let AgentOp::Restic(job) = &mut op {
    job.target = ResticTarget::TaskData;
  }
  op
}

pub(crate) async fn local_call<T: serde::de::DeserializeOwned>(
  state: &AppState,
  snap: &Snap,
  (target, task): (&str, &str),
  key: &str,
  action: ResticAction,
  cancel: &CancellationToken,
) -> Result<T, ApiError> {
  state.hub.require_task_data_backup(target)?;
  let timeout = backup::restic_call_timeout(&action);
  state
    .hub
    .call(
      target,
      task_job(snap, target, task, ResticRepo::Local, key, action),
      timeout,
      None,
      cancel,
    )
    .await
}

pub(crate) async fn require_empty_repo(
  state: &AppState,
  snap: &Snap,
  repo: (&str, &str),
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  if local_call::<bool>(
    state,
    snap,
    repo,
    "",
    ResticAction::RepoNonempty,
    cancel,
  )
  .await?
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!(
        "服务器 {} 上的任务 {} 备份目录非空，但无法确认仓库口令",
        repo.0, repo.1
      ),
    ));
  }
  Ok(())
}

pub(crate) async fn resolve_task_target(
  state: &AppState,
  snap: &Snap,
  task: &str,
  spec: &TaskSpec,
  explicit: Option<&str>,
) -> Result<Option<String>, ApiError> {
  if let Some(target) = explicit {
    if !snap.world.servers.contains_key(target) {
      return Err(crate::world::server_not_found(target));
    }
    return Ok(Some(target.to_string()));
  }
  if let Some(backup) = script_backup(spec) {
    return Ok(Some(backup.to.clone()));
  }
  let repo = repo_name(task);
  state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT target FROM backups WHERE service = ?1 ORDER BY ok DESC, id DESC LIMIT 1",
        [repo],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)
    })
    .await
}

pub(crate) async fn task_target_for_backup(
  state: &AppState,
  task: &str,
) -> Result<String, ApiError> {
  let spec = super::load_one(state, task).await?;
  require_script(&spec)?;
  script_backup(&spec).map(|b| b.to.clone()).ok_or_else(|| {
    ApiError::invalid(format!("任务 {task} 没有开启备份")).suggest(
      format!("wharf ops task backup enable {task} --to <server>"),
    )
  })
}

pub(super) fn task_location(
  snap: &Snap,
  server: &str,
  target: String,
) -> Where {
  let target_ip = snap
    .net(&snap.world)
    .private
    .get(&target)
    .map(|a| a.ip.clone())
    .unwrap_or_default();
  Where {
    server: server.to_string(),
    target,
    target_ip,
  }
}

pub(super) async fn check_task_location(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  task: &str,
  mode: crate::link::ProbeMode,
) -> Result<(), ApiError> {
  if !snap.world.servers.contains_key(&w.target) {
    return Err(crate::world::server_not_found(&w.target));
  }
  if w.server == w.target {
    return Err(ApiError::invalid(format!(
      "任务 {task} 现在就在备份服务器 {} 上，请换一台备份服务器",
      w.target
    )));
  }
  if w.target_ip.is_empty() {
    return Err(
      ApiError::invalid(format!(
        "备份服务器 {} 没有内网地址",
        w.target
      ))
      .suggest(format!(
        "wharf server set {} --private-ip <ip>",
        w.target
      )),
    );
  }
  state.hub.require_task_data_backup(&w.server)?;
  state.hub.require_task_data_backup(&w.target)?;
  crate::link::require_reach(
    state,
    &snap.net(&snap.world),
    &w.server,
    &w.target,
    "连接备份服务器",
    mode,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn task_preflight(
  state: &AppState,
  snap: &Snap,
  w: &Where,
  task: &str,
  (key, http): (&str, &str),
  mode: ResticPreflightMode,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<ResticPreflightResult, ApiError> {
  let backup_mode = matches!(&mode, ResticPreflightMode::Backup);
  let repo = repo_name(task);
  let op = task_job(
    snap,
    &w.server,
    task,
    backup::rest_repo(&w.target_ip, REST_SERVER_PORT, &repo, http),
    key,
    ResticAction::Preflight(ResticPreflight {
      mode,
      managed_mounts: Vec::new(),
    }),
  );
  let result: ResticPreflightResult = state
    .hub
    .call(
      &w.server,
      op,
      SERVER_TIMEOUT,
      Some(progress.clone()),
      cancel,
    )
    .await?;
  if !result.conflicting_users.is_empty() {
    let users = result
      .conflicting_users
      .iter()
      .map(|u| {
        format!(
          "{}（容器 {}，挂载 {}）",
          u.project.as_deref().unwrap_or(&u.container),
          u.container,
          u.source
        )
      })
      .collect::<Vec<_>>()
      .join("、");
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!(
        "无法安全操作任务 {task} 的 /data，存在活动挂载：{users}"
      ),
    ));
  }
  if backup_mode {
    for m in &result.escaped_mounts {
      progress(format!(
        "不在备份范围：{} -> {}",
        m.source, m.resolved
      ));
    }
  }
  Ok(result)
}

async fn has_prior_ok_backup(
  state: &AppState,
  repo: &str,
) -> Result<bool, ApiError> {
  let repo = repo.to_string();
  state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT EXISTS(SELECT 1 FROM backups WHERE service = ?1 AND ok = 1)",
        [repo],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
}

async fn record_task_backup(
  state: &AppState,
  run_id: &str,
  task: &str,
  w: &Where,
  result: &Result<BackupSummary, ApiError>,
) -> Result<(), ApiError> {
  let repo = repo_name(task);
  if let Ok(s) = result {
    crate::metrics::event(
      state,
      "backup.added",
      &repo,
      s.added_bytes as f64,
    )
    .await;
  }
  crate::rules::notice(
    state,
    "backup",
    Some(&repo),
    Some(&format!("backup.{repo}")),
    result.is_ok(),
    crate::notify::Event {
      title: match result {
        Ok(_) => format!("定时任务 {task} 的备份恢复正常"),
        Err(_) => format!("定时任务 {task} 备份失败"),
      },
      body: match result {
        Ok(_) => format!("备份到 {}", w.target),
        Err(e) => format!("备份到 {}：{e}", w.target),
      },
    },
  )
  .await;
  let (ok, body) = match result {
    Ok(s) => (true, serde_json::to_string(s).map_err(json_err)?),
    Err(e) => (
      false,
      serde_json::to_string(&crate::log_redact::redact_text(
        &e.to_string(),
      ))
      .map_err(json_err)?,
    ),
  };
  let values = (
    repo.clone(),
    w.server.clone(),
    w.target.clone(),
    run_id.to_string(),
  );
  let spike = state
    .db
    .call(move |c| {
      let (service, server, target, run_id) = values;
      let spike = if ok {
        let mut stmt = c
          .prepare(
            "SELECT body FROM backups WHERE service = ?1 AND target = ?2 AND ok = 1 ORDER BY id DESC LIMIT ?3",
          )
          .map_err(sql_err)?;
        let history = stmt
          .query_map(params![service, target, SPIKE_WINDOW], |r| {
            r.get::<_, String>(0)
          })
          .map_err(sql_err)?
          .collect::<Result<Vec<_>, _>>()
          .map_err(sql_err)?;
        let history: Vec<_> = history
          .iter()
          .filter_map(|row| {
            serde_json::from_str::<BackupSummary>(row)
              .ok()
              .map(|s| s.added_bytes)
          })
          .collect();
        let summary: BackupSummary =
          serde_json::from_str(&body).map_err(json_err)?;
        backup::evaluate_backup_spike(summary.added_bytes, &history)
      } else {
        None
      };
      c.execute(
        "INSERT INTO backups (service, server, target, run_id, ok, body, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![service, server, target, run_id, ok, body, now_ms()],
      )
      .map_err(sql_err)?;
      Ok(spike)
    })
    .await?;
  if let Some((ratio, detail)) = spike {
    crate::rules::observe(
      state,
      "backup.spike_ratio",
      &repo,
      ratio,
      &detail,
    )
    .await;
  }
  Ok(())
}

pub(crate) async fn spike_issues(state: &AppState) -> Vec<Issue> {
  let enabled: BTreeSet<String> = state
    .db
    .call(|c| {
      Ok(
        load_script_backup_tasks_in(c)?
          .into_iter()
          .map(|(name, _, _)| name)
          .collect(),
      )
    })
    .await
    .unwrap_or_default();
  crate::rules::firing_subjects("backup_spike")
    .into_iter()
    .filter_map(|(subject, title)| {
      let task = task_name_from_repo(&subject)?;
      if !enabled.contains(task) {
        return None;
      }
      let (alert, ack) =
        crate::rules::issue_alert("backup_spike", &subject);
      Some(Issue {
        code: "backup_spike".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "task".into(),
          name: task.to_string(),
        }),
        title,
        hint: None,
        alert,
        ack,
      })
    })
    .collect()
}

pub(crate) async fn offline_alert_servers(
  state: &AppState,
  id: &str,
  subject: &str,
) -> Option<Vec<String>> {
  if id == "task" {
    return Some(
      super::notification_server(state, subject)
        .await
        .into_iter()
        .collect(),
    );
  }
  if id != "backup" {
    return None;
  }
  if subject == crate::core_backup::REPO {
    return Some(
      state
        .db
        .call(|c| {
          Ok(
            crate::core_node::load_persisted(c)?
              .map(|(server, _)| server)
              .into_iter()
              .chain(db::setting(c, crate::core_backup::TO)?)
              .collect::<Vec<_>>(),
          )
        })
        .await
        .unwrap_or_default(),
    );
  }
  let task = task_name_from_repo(subject)?.to_string();
  Some(
    state
      .db
      .call(move |c| {
        let Some((spec, _, _)) =
          super::load_one_with_version_in(c, &task)?
        else {
          return Ok(Vec::new());
        };
        let mut out = vec![spec.server.clone()];
        if let Some(b) = script_backup(&spec) {
          out.push(b.to.clone());
        }
        Ok(out)
      })
      .await
      .unwrap_or_default(),
  )
}

/// 执行 `Step::TaskBackup`：已在控制面持 `LockSpec::Backup("wharf-task-<task>")` 与目标机预约。
pub(crate) async fn backup_with_options(
  state: &AppState,
  run_id: &str,
  task: &str,
  options: &BackupRunRequest,
  scheduled: bool,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  options.validate()?;
  // 在锁内重读任务配置与所在服务器。
  let spec = super::load_one(state, task).await?;
  require_script(&spec)?;
  let Some(policy) = script_backup(&spec).cloned() else {
    return Err(ApiError::invalid(format!(
      "任务 {task} 没有开启备份"
    )));
  };
  let Some(_run_guard) =
    super::RunGuard::acquire_for(task, "任务正在备份中")
  else {
    if scheduled {
      progress(format!("任务 {task} 正在运行，跳过本次定时备份"));
      return Ok(());
    }
    return Err(ApiError::new(
      ErrorCode::Busy,
      format!("任务 {task} 正在运行，请等待结束后再备份"),
    ));
  };
  let snap = snapshot::load(&state.db).await?;
  let w = task_location(&snap, &spec.server, policy.to.clone());
  let repo = repo_name(task);
  if options.keep {
    backup::guard_kept(state, &repo).await?;
  }
  let result: Result<(BackupSummary, String), ApiError> = async {
    check_task_location(
      state,
      &snap,
      &w,
      task,
      crate::link::ProbeMode::Persist,
    )
    .await?;
    let (key, http) = ensure_task_creds(state, task).await?;
    backup::ensure_server_for(
      state,
      &snap,
      &w,
      None,
      Some(task),
      &progress,
      cancel,
    )
    .await?;
    let check = task_preflight(
      state,
      &snap,
      &w,
      task,
      (&key, &http),
      ResticPreflightMode::Backup,
      &progress,
      cancel,
    )
    .await?;
    let mut summary: BackupSummary = state
      .hub
      .call(
        &w.server,
        backup::limit_job(
          task_job(
            &snap,
            &w.server,
            task,
            backup::rest_repo(
              &w.target_ip,
              REST_SERVER_PORT,
              &repo,
              &http,
            ),
            &key,
            ResticAction::Backup {
              host: w.server.clone(),
              excludes: policy.exclude.clone(),
              keep: options.keep,
              note: options.note.clone(),
            },
          ),
          state,
          &snap,
          (&w.server, &w.target),
          &progress,
        ),
        RESTIC_TIMEOUT,
        Some(progress.clone()),
        cancel,
      )
      .await?;
    summary.escaped_mounts = check.escaped_mounts;
    Ok((summary, key))
  }
  .await;

  if let Err(err) = &result
    && err.code == ErrorCode::NotFound
  {
    if scheduled && !has_prior_ok_backup(state, &repo).await? {
      progress(format!(
        "任务 {task} 尚无 /data 目录且无历史成功备份，跳过本次定时备份"
      ));
      return Ok(());
    }
    if !scheduled {
      return Err(ApiError::not_found(format!(
        "任务 {task} 的 /data 目录不存在，尚无数据可以备份"
      )));
    }
  }
  let record_result = result
    .as_ref()
    .map(|(summary, _)| summary.clone())
    .map_err(Clone::clone);
  if !matches!(&record_result, Err(e) if e.code == ErrorCode::Cancelled)
  {
    record_task_backup(state, run_id, task, &w, &record_result)
      .await?;
  }
  let (_, key) = result?;
  let pruned = async {
    if let Some(action) = backup::prune_action(
      state,
      &repo,
      &w.target,
      &w.target,
      policy.retention,
      &progress,
    )
    .await?
    {
      local_call::<serde_json::Value>(
        state,
        &snap,
        (&w.target, task),
        &key,
        action,
        cancel,
      )
      .await?;
    }
    Ok::<_, ApiError>(())
  }
  .await;
  if let Err(e) = pruned {
    progress(format!("提醒：清理旧快照失败：{e}"));
  }
  Ok(())
}

#[cfg(test)]
#[path = "data_backup_tests.rs"]
mod tests;
