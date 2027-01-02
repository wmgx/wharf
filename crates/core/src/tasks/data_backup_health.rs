//! 脚本任务 `/data` 备份的定时跳过冷却与健康/告警问题聚合。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Mutex, OnceLock},
};

use wharf_api_types::view::{Issue, IssueLevel, IssueSubject};

use crate::{
  db::{self, now_ms},
  state::AppState,
};

use super::{
  load_script_backup_tasks_in, repo_name, script_backup,
  task_name_from_repo,
};

/// 尚无 `/data` 目录的首次跳过冷却时间（24 小时，与正常备份周期对齐）。
pub(crate) const SKIP_NO_DATA_COOLDOWN_MS: i64 = 24 * 3600 * 1000;
/// 撞上任务正在运行时的跳过冷却时间（1 小时，与失败退避对齐）。
pub(crate) const SKIP_RUNNING_COOLDOWN_MS: i64 = 60 * 60 * 1000;
const STALE_AFTER_MS: i64 =
  crate::data::STALE_AFTER_HOURS * 3600 * 1000;

fn cooldowns() -> &'static Mutex<BTreeMap<(String, String), i64>> {
  static MAP: OnceLock<Mutex<BTreeMap<(String, String), i64>>> =
    OnceLock::new();
  MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn is_scheduled_cooling(
  task: &str,
  target: &str,
  now: i64,
) -> bool {
  let mut map = cooldowns().lock().unwrap_or_else(|p| p.into_inner());
  map.retain(|_, until| *until > now);
  map
    .get(&(task.to_string(), target.to_string()))
    .is_some_and(|&until| until > now)
}

pub(crate) fn mark_scheduled_cooldown(
  task: &str,
  target: &str,
  duration_ms: i64,
) {
  let until = now_ms().saturating_add(duration_ms);
  let mut map = cooldowns().lock().unwrap_or_else(|p| p.into_inner());
  map.insert((task.to_string(), target.to_string()), until);
}

pub(crate) fn clear_scheduled_cooldown_target(
  task: &str,
  target: &str,
) {
  let mut map = cooldowns().lock().unwrap_or_else(|p| p.into_inner());
  map.remove(&(task.to_string(), target.to_string()));
}

pub(crate) fn clear_scheduled_cooldown_task(task: &str) {
  let mut map = cooldowns().lock().unwrap_or_else(|p| p.into_inner());
  map.retain(|(name, _), _| name != task);
}

pub(crate) async fn issues(state: &AppState) -> Vec<Issue> {
  let mut out = spike_issues(state).await;
  out.extend(health_issues(state).await);
  out
}

async fn spike_issues(state: &AppState) -> Vec<Issue> {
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

/// 暴露已启用且开启备份的脚本任务的长期失败或超过 48 小时无成功快照问题；
/// 尚无 `/data` 的新任务（无成功也无失败记录）、停用或关闭备份的任务不报；
/// 关联服务器离线并触发规则抑制时不重复轰炸。
async fn health_issues(state: &AppState) -> Vec<Issue> {
  let tasks =
    match state.db.call(|c| load_script_backup_tasks_in(c)).await {
      Ok(rows) => rows,
      Err(_) => return Vec::new(),
    };
  let history = match crate::data::history(&state.db).await {
    Ok(h) => h,
    Err(_) => return Vec::new(),
  };
  let now = now_ms();
  let mut out = Vec::new();
  for (name, spec, backup) in tasks {
    if !spec.enabled {
      continue;
    }
    let repo = repo_name(&name);
    let Some(h) = history.get(&(repo.clone(), backup.to.clone()))
    else {
      continue;
    };
    let ok = h.ok;
    let failed = h.failed;
    if ok.is_none() && failed.is_none() {
      continue;
    }
    let failing =
      failed.is_some_and(|f| ok.is_none_or(|last_ok| f >= last_ok));
    let stale =
      ok.is_some_and(|last_ok| now - last_ok > STALE_AFTER_MS);
    if !failing && !stale {
      continue;
    }
    if crate::rules::backup_suppressed(state, &repo).await {
      continue;
    }
    let (code, title) = if failing && stale {
      (
        "task_backup_failed",
        format!(
          "定时任务 {name} 备份失败且超过 {} 小时无成功快照",
          crate::data::STALE_AFTER_HOURS
        ),
      )
    } else if failing && ok.is_none() {
      (
        "task_backup_failed",
        format!("定时任务 {name} 备份失败，尚无成功快照"),
      )
    } else if failing {
      (
        "task_backup_failed",
        format!("定时任务 {name} 最近一次备份失败"),
      )
    } else {
      (
        "task_backup_stale",
        format!(
          "定时任务 {name} 已超过 {} 小时无成功备份",
          crate::data::STALE_AFTER_HOURS
        ),
      )
    };
    out.push(Issue {
      code: code.into(),
      level: IssueLevel::Warn,
      subject: Some(IssueSubject {
        kind: "task".into(),
        name,
      }),
      title,
      hint: None,
      alert: None,
      ack: None,
    });
  }
  out
}

pub(crate) async fn offline_alert_servers(
  state: &AppState,
  id: &str,
  subject: &str,
) -> Option<Vec<String>> {
  if id == "task" {
    return Some(
      crate::tasks::notification_server(state, subject)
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
          crate::tasks::load_one_with_version_in(c, &task)?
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
