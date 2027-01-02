//! 自动更新复用普通的计划和执行，只执行指定服务的安全计划。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex},
  time::Duration,
};

use chrono::{DateTime, FixedOffset, NaiveDate, Timelike, Utc};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{ApplyRequest, Plan, PlanRequest, RunStatus},
  spec::{
    AutoUpdatePolicy, Change, SemverTag, Source, UpdateIgnoreScope,
    semver_bump,
  },
  view::{
    AutoUpdateResult, Issue, IssueLevel, IssueSubject, Perm,
    VersionCheck,
  },
};

use crate::{
  apply, db,
  planner::{self, Step},
  snapshot,
  state::AppState,
  updates,
  world::ServiceRow,
};

const POLL_INTERVAL: Duration = if cfg!(test) {
  Duration::from_millis(20)
} else {
  Duration::from_secs(5)
};
const RETRY_INTERVAL: Duration = if cfg!(test) {
  Duration::from_millis(20)
} else {
  Duration::from_secs(60)
};

static RUN: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());
static DAY: Mutex<Option<NaiveDate>> = Mutex::new(None);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FailedRecord {
  version: String,
  #[serde(default)]
  reason: String,
}

fn parse_failed_record(raw: &str) -> FailedRecord {
  if let Ok(rec) = serde_json::from_str::<FailedRecord>(raw)
    && !rec.version.is_empty()
  {
    return rec;
  }
  FailedRecord {
    version: raw.to_string(),
    reason: String::new(),
  }
}

fn encode_failed_record(version: &str, reason: &str) -> String {
  serde_json::to_string(&FailedRecord {
    version: version.to_string(),
    reason: reason.to_string(),
  })
  .unwrap_or_else(|_| version.to_string())
}

/// 手动成功部署/重建服务后清除持久化的自动更新失败与待重试标记，避免状态页残留旧告警。
pub(crate) async fn clear_failed(state: &AppState, service: &str) {
  let failed_key = format!("autoupdate.failed.{service}");
  let pending_key = format!("autoupdate.pending.{service}");
  if let Err(e) = state
    .db
    .call(move |c| {
      db::set_setting(c, &failed_key, None)?;
      db::set_setting(c, &pending_key, None)
    })
    .await
  {
    tracing::warn!("清除服务 {service} 自动更新失败记录失败：{e}");
  }
}

fn in_window(now: DateTime<Utc>, offset: FixedOffset) -> bool {
  let hour = now.with_timezone(&offset).hour();
  (3..6).contains(&hour)
}

fn safe_plan(plan: &Plan, name: &str) -> Result<(), String> {
  if plan.items.is_empty() {
    return Err("没有要更新的内容".into());
  }
  if plan.has_preflight_blockers() {
    let summary = plan
      .preflight
      .iter()
      .filter(|item| {
        item.level == wharf_api_types::plan::PreflightLevel::WillFail
      })
      .take(3)
      .map(|item| item.message.as_str())
      .collect::<Vec<_>>()
      .join("；");
    return Err(if summary.is_empty() {
      "计划空跑校验发现确定会失败的问题，已跳过自动更新".into()
    } else {
      format!("计划空跑校验阻断自动更新：{summary}")
    });
  }
  let address = format!("service/{name}");
  let other: BTreeSet<&str> = plan
    .items
    .iter()
    .filter(|i| i.address != address)
    .map(|i| i.address.as_str())
    .collect();
  if !other.is_empty() {
    return Err(format!(
      "还有别的改动没执行：{}",
      other.into_iter().collect::<Vec<_>>().join("、")
    ));
  }
  if !plan.needs_host.is_empty() {
    return Err("计划里有触达宿主机的项，需要手动更新".into());
  }
  if !plan.needs_confirm.is_empty() {
    return Err("计划里有要确认的高风险项".into());
  }
  Ok(())
}

struct UpdatePlan {
  changes: Vec<Change>,
  fingerprint: String,
  latest: String,
}

fn select_retags(
  row: &ServiceRow,
  check: &VersionCheck,
) -> Vec<(String, String)> {
  let policy = row.spec.effective_auto_update_policy();
  if policy == AutoUpdatePolicy::Digest
    || matches!(row.spec.source, Source::Build(_))
  {
    return vec![];
  }
  let mut best: BTreeMap<String, (Vec<u64>, String)> =
    BTreeMap::new();
  for found in &check.tags {
    if found.major {
      continue;
    }
    let cur = updates::current_tag(&found.image);
    let Some(bump) = semver_bump(cur, &found.tag) else {
      continue;
    };
    if !policy.allows_bump(bump) {
      continue;
    }
    let Some(parsed) = SemverTag::parse(&found.tag) else {
      continue;
    };
    let replace = best
      .get(&found.image)
      .is_none_or(|(nums, _)| parsed.nums > *nums);
    if replace {
      best.insert(
        found.image.clone(),
        (parsed.nums, found.tag.clone()),
      );
    }
  }
  best
    .into_iter()
    .map(|(image, (_, tag))| (image, tag))
    .collect()
}

fn build_update_plan(
  name: &str,
  row: &ServiceRow,
  check: &VersionCheck,
) -> Option<UpdatePlan> {
  let retags = select_retags(row, check);
  if retags.is_empty() {
    let fingerprint = updates::newer_fingerprint(check)?;
    let latest = check.latest.clone()?;
    let explicit = if row
      .spec
      .update_ignore
      .iter()
      .any(|r| r.scope == UpdateIgnoreScope::All)
    {
      &check.newer_images[..]
    } else {
      &[]
    };
    let changes = if explicit.is_empty() {
      vec![Change::RefreshImages {
        name: name.into(),
        image: None,
      }]
    } else {
      explicit
        .iter()
        .map(|image| Change::RefreshImages {
          name: name.into(),
          image: Some(image.clone()),
        })
        .collect()
    };
    return Some(UpdatePlan {
      changes,
      fingerprint,
      latest,
    });
  }

  let retag_set: BTreeSet<&str> =
    retags.iter().map(|(img, _)| img.as_str()).collect();
  let mut changes: Vec<Change> = retags
    .iter()
    .map(|(image, tag)| Change::RetagImage {
      name: name.into(),
      image: image.clone(),
      tag: tag.clone(),
    })
    .collect();
  let mut fp_parts: Vec<String> = retags
    .iter()
    .map(|(image, tag)| format!("retag:{image}={tag}"))
    .collect();
  let mut extra_digest = false;
  for image in &check.newer_images {
    if retag_set.contains(image.as_str()) {
      continue;
    }
    extra_digest = true;
    changes.push(Change::RefreshImages {
      name: name.into(),
      image: Some(image.clone()),
    });
    if let Some(latest) =
      check.images.get(image).and_then(|v| v.latest.as_ref())
    {
      fp_parts.push(format!("{image}={latest}"));
    }
  }
  let latest = if retags.len() == 1 && !extra_digest {
    retags[0].1.clone()
  } else {
    retags
      .iter()
      .map(|(image, tag)| format!("{image}→{tag}"))
      .collect::<Vec<_>>()
      .join(", ")
  };
  Some(UpdatePlan {
    changes,
    fingerprint: fp_parts.join("\n"),
    latest,
  })
}

fn format_short_version(latest: &str) -> String {
  if let Some(hex) = latest.strip_prefix("sha256:") {
    hex.chars().take(12).collect()
  } else if latest.len() == 40
    && latest.bytes().all(|b| b.is_ascii_hexdigit())
  {
    latest[..12].to_string()
  } else {
    latest.to_string()
  }
}

pub async fn tick(state: &Arc<AppState>) {
  if state.is_safe_mode() {
    return;
  }
  let now = Utc::now();
  let Ok(offset) =
    state.db.call(|c| crate::config_api::offset(c)).await
  else {
    return;
  };
  if !in_window(now, offset) {
    return;
  }
  // 冻结/排空期间不占用今日执行标记，解冻后仍可在窗口内补跑。
  if state.core_move.background_write("自动更新").is_none() {
    return;
  }
  let today = now.with_timezone(&offset).date_naive();
  {
    let mut day = DAY.lock().unwrap();
    if *day == Some(today) {
      return;
    }
    *day = Some(today);
  }
  run_inner(state, true).await;
}

pub async fn run(state: &Arc<AppState>) -> Vec<AutoUpdateResult> {
  run_inner(state, false).await
}

async fn run_inner(
  state: &Arc<AppState>,
  background: bool,
) -> Vec<AutoUpdateResult> {
  let Ok(_guard) = RUN.try_lock() else {
    return vec![];
  };
  if background
    && state.core_move.background_write("自动更新").is_none()
  {
    return vec![];
  }
  updates::versions(state).await;
  let snap = match snapshot::load(&state.db).await {
    Ok(snap) => snap,
    Err(e) => {
      tracing::warn!("自动更新：读配置失败：{e}");
      return vec![];
    }
  };
  let names: BTreeSet<String> = snap
    .world
    .services
    .iter()
    .filter(|(_, row)| row.spec.auto_update && !row.spec.stopped)
    .map(|(name, _)| name.clone())
    .collect();
  let checks = updates::current(&snap).unwrap_or_default().services;
  let mut results = Vec::new();
  for name in names {
    let Some(check) = checks.get(&name) else {
      continue;
    };
    let row = &snap.world.services[&name];
    if let Some(res) =
      process_service(state, row, &name, check, background).await
    {
      results.push(res);
    }
  }
  results
}

async fn process_service(
  state: &Arc<AppState>,
  row: &ServiceRow,
  name: &str,
  check: &VersionCheck,
  background: bool,
) -> Option<AutoUpdateResult> {
  let plan = build_update_plan(name, row, check);
  let mut fingerprint = plan.as_ref().map(|p| p.fingerprint.clone());
  let mut latest = plan
    .as_ref()
    .map(|p| p.latest.clone())
    .or_else(|| check.latest.clone())?;
  let key = format!("autoupdate.failed.{name}");
  let pending_key = format!("autoupdate.pending.{name}");
  let saved = {
    let write_guard = if background {
      let Some(guard) = state.core_move.background_write("自动更新")
      else {
        return Some(AutoUpdateResult {
          service: name.into(),
          status: "skipped".into(),
          latest: Some(latest),
          reason: Some(
            "控制面处于搬迁冻结或排空状态，已跳过自动更新".into(),
          ),
        });
      };
      Some(guard)
    } else {
      None
    };
    let prev = state
      .db
      .call({
        let key = key.clone();
        let pending_key = pending_key.clone();
        let fingerprint = fingerprint.clone();
        move |c| {
          let previous = db::setting(c, &key)?
            .map(|raw| parse_failed_record(&raw));
          let pending_retry = db::setting(c, &pending_key)?;
          if let (Some(previous), Some(fingerprint)) =
            (&previous, &fingerprint)
            && previous.version != *fingerprint
          {
            db::set_setting(c, &key, None)?;
          }
          Ok((previous, pending_retry))
        }
      })
      .await;
    drop(write_guard);
    prev
  };
  let mut used_pending_retry = false;
  let outcome = match (saved, plan) {
    (Ok((Some(previous), _)), None)
      if updates::matches_failed_version(
        row,
        check,
        &previous.version,
      ) =>
    {
      if let Some((_, version)) = previous
        .version
        .lines()
        .next()
        .and_then(|entry| entry.split_once('='))
      {
        latest = version.into();
      }
      Ok(ExecOutcome::Skipped(
        "这个版本上次自动更新失败过，等下一个版本".into(),
      ))
    }
    (Ok((Some(previous), _)), Some(plan))
      if previous.version == plan.fingerprint =>
    {
      Ok(ExecOutcome::Skipped(
        "这个版本上次自动更新失败过，等下一个版本".into(),
      ))
    }
    (Ok((_, Some(pending_fp))), None) => {
      used_pending_retry = true;
      let retry_latest = pending_fp
        .lines()
        .next()
        .and_then(|entry| entry.split_once('='))
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| latest.clone());
      latest = retry_latest.clone();
      fingerprint = Some(pending_fp.clone());
      execute(
        state,
        name,
        row,
        UpdatePlan {
          changes: vec![],
          fingerprint: pending_fp,
          latest: retry_latest,
        },
        background,
      )
      .await
    }
    (_, None) => return None,
    (Ok(_), Some(plan)) => {
      execute(state, name, row, plan, background).await
    }
    (Err(e), Some(_)) => Err(e),
  };
  let (status, reason, persist_failure, save_pending_retry) =
    match outcome {
      Ok(ExecOutcome::Updated) => ("updated", None, false, false),
      Ok(ExecOutcome::Skipped(reason)) => {
        ("skipped", Some(reason), false, false)
      }
      Ok(ExecOutcome::PermanentFailed(reason)) => {
        ("failed", Some(reason), true, false)
      }
      Ok(ExecOutcome::TransientFailed { reason, committed }) => {
        ("failed", Some(reason), false, committed)
      }
      Err(e) => ("failed", Some(e.message), false, false),
    };
  if status == "skipped" {
    if used_pending_retry
      && reason.as_deref() == Some("没有要更新的内容")
    {
      let write_guard = if background {
        state.core_move.background_write("清理自动更新待重试标记")
      } else {
        None
      };
      if !background || write_guard.is_some() {
        let _ = state
          .db
          .call(move |c| db::set_setting(c, &pending_key, None))
          .await;
      }
      drop(write_guard);
    }
    tracing::info!(service = name, ?reason, "跳过自动更新");
  } else {
    let ok = status == "updated";
    let write_guard = if background {
      state.core_move.background_write("记录自动更新结果")
    } else {
      None
    };
    if !background || write_guard.is_some() {
      crate::metrics::event(
        state,
        if ok {
          "autoupdate.ok"
        } else {
          "autoupdate.fail"
        },
        name,
        1.0,
      )
      .await;
      if ok || persist_failure || save_pending_retry {
        let failed_value = if ok {
          Some(None)
        } else if persist_failure {
          Some(fingerprint.as_deref().map(|fp| {
            encode_failed_record(fp, reason.as_deref().unwrap_or(""))
          }))
        } else {
          None
        };
        let pending_value = if ok || persist_failure {
          Some(None)
        } else if save_pending_retry {
          Some(fingerprint.clone())
        } else {
          None
        };
        if let Err(e) = state
          .db
          .call(move |c| {
            if let Some(val) = failed_value {
              db::set_setting(c, &key, val.as_deref())?;
            }
            if let Some(val) = pending_value {
              db::set_setting(c, &pending_key, val.as_deref())?;
            }
            Ok(())
          })
          .await
        {
          tracing::warn!("保存自动更新结果失败：{e}");
        }
      }
    }
    drop(write_guard);
    let short = format_short_version(&latest);
    let event = if ok {
      crate::notify::Event {
        title: format!("服务 {name} 已自动更新"),
        body: format!(
          "更新到 {short}。看这次部署：wharf service history {name}"
        ),
      }
    } else {
      let reason_text = reason.as_deref().unwrap_or_default();
      let backup_note = if row.spec.auto_update_backup
        && !reason_text.starts_with("更新前备份失败")
      {
        format!(
          " 更新前已自动备份，可用 wharf data backup list {name} 查看快照。"
        )
      } else {
        String::new()
      };
      let retry_note = if persist_failure {
        format!(
          "这个版本不会再自动重试，等下一个版本；修好后手动更新：wharf service update {name} --apply"
        )
      } else {
        format!(
          "这是临时异常，下次自动更新窗口会重试；也可手动更新：wharf service update {name} --apply"
        )
      };
      crate::notify::Event {
        title: format!("服务 {name} 自动更新失败，还在运行旧版本"),
        body: format!("{reason_text}。{backup_note}{retry_note}"),
      }
    };
    crate::rules::notice(
      state,
      "auto_update",
      Some(name),
      None,
      ok,
      event,
    )
    .await;
  }
  Some(AutoUpdateResult {
    service: name.into(),
    status: status.into(),
    latest: Some(latest),
    reason,
  })
}

enum ExecOutcome {
  Updated,
  Skipped(String),
  PermanentFailed(String),
  TransientFailed { reason: String, committed: bool },
}

enum BackupOutcome {
  Ok,
  Skipped(String),
  Failed(String),
}

enum RunOutcome {
  Succeeded,
  PermanentFailed(String),
  TransientFailed(String),
}

fn is_transient_error(err: &ApiError) -> bool {
  if matches!(
    err.code,
    ErrorCode::Cancelled
      | ErrorCode::AgentOffline
      | ErrorCode::Timeout
      | ErrorCode::Busy
      | ErrorCode::PlanStale
      | ErrorCode::Conflict
      | ErrorCode::Provider
      | ErrorCode::Internal
  ) {
    return true;
  }
  let lower = err.message.to_ascii_lowercase();
  [
    "timeout",
    "timed out",
    "connection reset",
    "connection refused",
    "temporary failure",
    "tls handshake",
    "i/o timeout",
    "too many requests",
    "toomanyrequests",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway timeout",
    "拉镜像超时",
    "拉取镜像超时",
    "网络超时",
  ]
  .iter()
  .any(|needle| lower.contains(needle))
}

async fn run_pre_update_backup(
  state: &Arc<AppState>,
  name: &str,
  background: bool,
) -> Result<BackupOutcome, ApiError> {
  let mut retries = 0;
  let run = loop {
    let write_guard = if background {
      let Some(guard) =
        state.core_move.background_write("自动更新前备份")
      else {
        return Ok(BackupOutcome::Skipped(
          "控制面处于搬迁冻结或排空状态，已跳过自动更新".into(),
        ));
      };
      Some(guard)
    } else {
      None
    };
    let start = apply::start_task_by(
      state.clone(),
      format!("自动更新前备份 {name}"),
      Step::Backup {
        service: name.into(),
        options: Default::default(),
      },
      Some("自动更新".into()),
    )
    .await;
    drop(write_guard);
    match start {
      Ok(run) => break run,
      Err(e) if e.code == ErrorCode::Busy => {
        if retries == 10 {
          return Ok(BackupOutcome::Skipped(
            "更新前备份一直被其他任务占用".into(),
          ));
        }
        retries += 1;
        tokio::time::sleep(RETRY_INTERVAL).await;
      }
      Err(e) => {
        return Ok(BackupOutcome::Failed(format!(
          "更新前备份失败：{}",
          e.message
        )));
      }
    }
  };
  match wait_run(state, &run.run_id, Duration::from_secs(60 * 60))
    .await?
  {
    RunOutcome::Succeeded => Ok(BackupOutcome::Ok),
    RunOutcome::PermanentFailed(reason)
    | RunOutcome::TransientFailed(reason) => {
      Ok(BackupOutcome::Failed(format!("更新前备份失败：{reason}")))
    }
  }
}

async fn wait_run(
  state: &Arc<AppState>,
  run_id: &str,
  limit: Duration,
) -> Result<RunOutcome, ApiError> {
  let deadline = tokio::time::Instant::now() + limit;
  loop {
    let run = apply::load_run(state, run_id).await?;
    if run.status == RunStatus::Succeeded {
      return Ok(RunOutcome::Succeeded);
    }
    if run.status != RunStatus::Running {
      let step_err =
        run.steps.iter().find_map(|step| step.error.as_ref());
      let Some(err) = step_err else {
        return Ok(RunOutcome::TransientFailed("执行被取消".into()));
      };
      if run.status == RunStatus::Cancelled || is_transient_error(err)
      {
        return Ok(RunOutcome::TransientFailed(err.message.clone()));
      }
      return Ok(RunOutcome::PermanentFailed(err.message.clone()));
    }
    if tokio::time::Instant::now() >= deadline {
      let _ = state.runs.cancel(run_id);
      return Ok(RunOutcome::TransientFailed(format!(
        "执行超过 {} 分钟没有结束，已取消本次执行",
        limit.as_secs() / 60
      )));
    }
    tokio::time::sleep(POLL_INTERVAL).await;
  }
}

async fn execute(
  state: &Arc<AppState>,
  name: &str,
  row: &ServiceRow,
  plan: UpdatePlan,
  background: bool,
) -> Result<ExecOutcome, ApiError> {
  let mut planned = planner::make_plan_for_service(
    state,
    PlanRequest {
      changes: plan.changes.clone(),
      ..Default::default()
    },
    name,
  )
  .await?;
  if let Err(reason) = safe_plan(&planned.plan, name) {
    return Ok(ExecOutcome::Skipped(reason));
  }
  if row.spec.auto_update_backup {
    match run_pre_update_backup(state, name, background).await? {
      BackupOutcome::Ok => {}
      BackupOutcome::Skipped(reason) => {
        return Ok(ExecOutcome::Skipped(reason));
      }
      BackupOutcome::Failed(reason) => {
        return Ok(ExecOutcome::TransientFailed {
          reason,
          committed: false,
        });
      }
    }
  }
  let mut retries = 0;
  let run = loop {
    {
      let write_guard = if background {
        let Some(guard) =
          state.core_move.background_write("自动更新")
        else {
          return Ok(ExecOutcome::Skipped(
            "控制面处于搬迁冻结或排空状态，已跳过自动更新".into(),
          ));
        };
        Some(guard)
      } else {
        None
      };
      planner::save(state, &planned).await?;
      drop(write_guard);
    }
    let write_guard = if background {
      let Some(guard) = state.core_move.background_write("自动更新")
      else {
        return Ok(ExecOutcome::Skipped(
          "控制面处于搬迁冻结或排空状态，已跳过自动更新".into(),
        ));
      };
      Some(guard)
    } else {
      None
    };
    let start = apply::start_with_actor(
      state.clone(),
      ApplyRequest {
        plan_id: planned.plan.plan_id.clone(),
        confirm: vec![],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Read, Perm::Plan, Perm::Apply]),
      None,
      "自动更新",
    )
    .await;
    drop(write_guard);
    match start {
      Ok(run) => break run,
      Err(e)
        if e.code == ErrorCode::Conflict
          && e
            .details
            .as_ref()
            .and_then(|d| d.get("preflight"))
            .is_some() =>
      {
        return Ok(ExecOutcome::Skipped(e.message));
      }
      Err(e)
        if matches!(
          e.code,
          ErrorCode::Busy
            | ErrorCode::PlanStale
            | ErrorCode::Conflict
        ) =>
      {
        if retries == 10 {
          return Ok(ExecOutcome::Skipped(
            "一直有别的操作在执行或配置已变化".into(),
          ));
        }
        retries += 1;
        tokio::time::sleep(RETRY_INTERVAL).await;
        planned = planner::make_plan_for_service(
          state,
          PlanRequest {
            changes: plan.changes.clone(),
            ..Default::default()
          },
          name,
        )
        .await?;
        if let Err(reason) = safe_plan(&planned.plan, name) {
          return Ok(ExecOutcome::Skipped(reason));
        }
      }
      Err(e) => return Err(e),
    }
  };
  match wait_run(state, &run.run_id, Duration::from_secs(80 * 60))
    .await?
  {
    RunOutcome::Succeeded => Ok(ExecOutcome::Updated),
    RunOutcome::PermanentFailed(reason) => {
      Ok(ExecOutcome::PermanentFailed(reason))
    }
    RunOutcome::TransientFailed(reason) => {
      Ok(ExecOutcome::TransientFailed {
        reason,
        committed: true,
      })
    }
  }
}

pub fn issues(snap: &snapshot::Snapshot) -> Vec<Issue> {
  snap
    .auto_update_failed
    .iter()
    .filter(|(name, _)| {
      snap
        .world
        .services
        .get(*name)
        .is_some_and(|row| row.spec.auto_update && !row.spec.stopped)
    })
    .map(|(name, raw)| {
      let rec = parse_failed_record(raw);
      Issue {
        code: "auto_update_failed".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "service".into(),
          name: name.clone(),
        }),
        title: if rec.reason.is_empty() {
          format!("服务 {name} 自动更新失败，还在运行旧版本")
        } else {
          format!(
            "服务 {name} 自动更新失败（{}），还在运行旧版本",
            rec.reason
          )
        },
        hint: Some(format!(
          "检查日志后运行 wharf service update {name} --apply 手动更新"
        )),
        ack: None,
        alert: None,
      }
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn beijing_update_window() {
    for (time, expected) in [
      ("2026-11-14T18:59:00Z", false),
      ("2026-11-14T19:00:00Z", true),
      ("2026-11-14T21:59:00Z", true),
      ("2026-11-14T22:00:00Z", false),
    ] {
      assert_eq!(
        in_window(
          time.parse().unwrap(),
          FixedOffset::east_opt(8 * 3600).unwrap()
        ),
        expected
      );
    }
  }

  #[test]
  fn plan_only_updates_one_service() {
    let mut plan: Plan = serde_json::from_value(serde_json::json!({
      "plan_id": "p1", "status": "pending",
      "created_at": "2026-11-14T19:00:00Z",
      "expires_at": "2026-11-14T20:00:00Z",
      "base_versions": {}, "items": [
        {"id": 1, "address": "service/app", "layer": "config", "action": "update", "reason": "修改配置"},
        {"id": 2, "address": "service/app", "layer": "container", "action": "update", "reason": "更新镜像版本"}
      ]
    })).unwrap();
    assert!(safe_plan(&plan, "app").is_ok());
    plan.items[1].address = "gateway/edge".into();
    assert_eq!(
      safe_plan(&plan, "app").unwrap_err(),
      "还有别的改动没执行：gateway/edge"
    );
  }

  #[tokio::test]
  async fn auto_update_semver_retag_skips_major_and_dedups_failure() {
    use serde_json::json;
    use wharf_api_types::{
      agent::AgentOp,
      view::{ImageVersionCheck, NewerTag},
    };

    let state = crate::rules::tests::test_state();
    let name = "semver-app";
    let d123 = format!("sha256:{}", "1".repeat(64));
    let d125 = format!("sha256:{}", "2".repeat(64));
    let d130 = format!("sha256:{}", "3".repeat(64));
    let d131 = format!("sha256:{}", "4".repeat(64));
    let pin = d123.clone();
    state
      .db
      .call(move |c| {
        use crate::db::{Write, apply_write};
        apply_write(
          c,
          &Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        apply_write(
          c,
          &Write::Upsert {
            kind: "service".into(),
            name: name.into(),
            spec: json!({
              "server": "s1",
              "source": {"image": "fixture:1.2.3"},
              "auto_update": true,
              "auto_update_policy": "patch",
              "ports": [{"name": "http", "container": 80}],
            }),
            meta: json!({
              "pins": {"fixture:1.2.3": pin},
              "host_ports": {"http": 20000},
              "instance_id": "svc_semver_app",
            }),
          },
        )
      })
      .await
      .unwrap();

    let snap = snapshot::load(&state.db).await.unwrap();
    let (compose, mut live_hash) = snapshot::service_resolved(
      &snap.world,
      &snap.net(&snap.world),
      name,
      &snap.render_values(&snap.world, name),
    )
    .unwrap();
    let hash = live_hash.clone();
    let images = json!([{
      "image": "fixture:1.2.3",
      "id": &d123,
      "digest": format!("fixture@{d123}"),
    }])
    .to_string();
    state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, instance_id)
           VALUES (?1, 's1', 'r-old', ?2, ?3, ?4, 1, 'svc_semver_app')",
          rusqlite::params![name, hash, compose, images],
        )
        .map_err(crate::db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 默认 digest 策略不换标签，仅大版本标签也不生成计划
    let mut digest_row = snap.world.services[name].clone();
    digest_row.spec.auto_update_policy = None;
    let check_all_tags = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.2.3".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d123.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d123.clone()),
      error: None,
      tags: vec![
        NewerTag {
          image: "fixture:1.2.3".into(),
          tag: "1.2.5".into(),
          major: false,
        },
        NewerTag {
          image: "fixture:1.2.3".into(),
          tag: "1.3.0".into(),
          major: false,
        },
        NewerTag {
          image: "fixture:1.2.3".into(),
          tag: "2.0.0".into(),
          major: true,
        },
      ],
      newer_images: vec![],
    };
    assert!(select_retags(&digest_row, &check_all_tags).is_empty());
    let major_only = VersionCheck {
      tags: vec![NewerTag {
        image: "fixture:1.2.3".into(),
        tag: "2.0.0".into(),
        major: true,
      }],
      ..check_all_tags.clone()
    };
    assert!(
      build_update_plan(
        name,
        &snap.world.services[name],
        &major_only
      )
      .is_none()
    );

    let digests = BTreeMap::from([
      ("fixture:1.2.3", d123),
      ("fixture:1.2.5", d125.clone()),
      ("fixture:1.3.0", d130.clone()),
      ("fixture:1.3.1", d131),
    ]);
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ResolveImages(req) => Ok(json!(
        req
          .images
          .iter()
          .map(|image| {
            let d = digests[image.as_str()].as_str();
            json!({"image": image, "digest": d, "config": d})
          })
          .collect::<Vec<_>>()
      )),
      AgentOp::ProjectStatus { .. } => Ok(json!([{
        "project": name,
        "hash": live_hash,
        "containers": [{"name": "semver-app-1", "service": name, "state": "running"}],
      }])),
      AgentOp::ProjectUp(up) => {
        if up.pins.contains_key("fixture:1.3.0") {
          return Err(ApiError::new(
            ErrorCode::AgentFailed,
            "试跑失败",
          ));
        }
        live_hash = up.hash;
        Ok(json!({
          "containers": [{"name": "semver-app-1", "service": name, "state": "running"}],
          "images": up.pins.iter().map(|(img, id)| json!({
            "image": img, "id": id, "digest": format!("fixture@{id}"),
          })).collect::<Vec<_>>(),
        }))
      }
      _ => panic!("意外的 agent 请求"),
    });

    // 1. patch 策略：在 1.2.5 / 1.3.0 / 2.0.0 中只升到 1.2.5
    let res = process_service(
      &state,
      &snap.world.services[name],
      name,
      &check_all_tags,
      false,
    )
    .await
    .unwrap();
    assert_eq!(res.status, "updated", "{res:?}");
    assert_eq!(res.latest.as_deref(), Some("1.2.5"));
    let snap = snapshot::load(&state.db).await.unwrap();
    assert_eq!(
      snap.world.services[name].spec.source,
      Source::Image("fixture:1.2.5".into())
    );

    // 2. 切为 minor 策略，升级 1.3.0（跳过 2.0.0）并触发试跑失败
    state
      .db
      .call(move |c| {
        c.execute(
          "UPDATE resources SET spec = json_set(spec, '$.auto_update_policy', 'minor') WHERE kind = 'service' AND name = ?1",
          rusqlite::params![name],
        )
        .map_err(crate::db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let check_130 = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.2.5".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d125.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d125),
      error: None,
      tags: vec![
        NewerTag {
          image: "fixture:1.2.5".into(),
          tag: "1.3.0".into(),
          major: false,
        },
        NewerTag {
          image: "fixture:1.2.5".into(),
          tag: "2.0.0".into(),
          major: true,
        },
      ],
      newer_images: vec![],
    };
    let failed = process_service(
      &state,
      &snap.world.services[name],
      name,
      &check_130,
      false,
    )
    .await
    .unwrap();
    assert_eq!(failed.status, "failed", "{failed:?}");
    assert_eq!(failed.latest.as_deref(), Some("1.3.0"));
    assert_eq!(failed.reason.as_deref(), Some("试跑失败"));

    // 3. 同一失败版本 1.3.0 再次检查直接跳过不重试
    let snap = snapshot::load(&state.db).await.unwrap();
    let check_same_130 = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.3.0".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d130.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d130),
      error: None,
      tags: vec![NewerTag {
        image: "fixture:1.3.0".into(),
        tag: "2.0.0".into(),
        major: true,
      }],
      newer_images: vec![],
    };
    let skipped = process_service(
      &state,
      &snap.world.services[name],
      name,
      &check_same_130,
      false,
    )
    .await
    .unwrap();
    assert_eq!(skipped.status, "skipped", "{skipped:?}");
    assert_eq!(skipped.latest.as_deref(), Some("1.3.0"));

    // 4. 新补丁 1.3.1 发布后清除旧失败记录并更新成功
    let check_131 = VersionCheck {
      tags: vec![
        NewerTag {
          image: "fixture:1.3.0".into(),
          tag: "1.3.1".into(),
          major: false,
        },
        NewerTag {
          image: "fixture:1.3.0".into(),
          tag: "2.0.0".into(),
          major: true,
        },
      ],
      ..check_same_130
    };
    let recovered = process_service(
      &state,
      &snap.world.services[name],
      name,
      &check_131,
      false,
    )
    .await
    .unwrap();
    assert_eq!(recovered.status, "updated", "{recovered:?}");
    assert_eq!(recovered.latest.as_deref(), Some("1.3.1"));
    let snap = snapshot::load(&state.db).await.unwrap();
    assert_eq!(
      snap.world.services[name].spec.source,
      Source::Image("fixture:1.3.1".into())
    );
  }

  #[tokio::test]
  async fn auto_update_stateful_backup_gate_and_freeze_skip() {
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wharf_api_types::{
      agent::AgentOp,
      view::{ImageVersionCheck, NewerTag},
    };

    let state = crate::rules::tests::test_state();
    let name = "stateful-app";
    let d123 = format!("sha256:{}", "a".repeat(64));
    let d125 = format!("sha256:{}", "b".repeat(64));
    let pin = d123.clone();
    state
      .db
      .call(move |c| {
        use crate::db::{Write, apply_write};
        for srv in ["s1", "s2"] {
          apply_write(
            c,
            &Write::Upsert {
              kind: "server".into(),
              name: srv.into(),
              spec: json!({}),
              meta: json!({}),
            },
          )?;
        }
        apply_write(
          c,
          &Write::Upsert {
            kind: "service".into(),
            name: name.into(),
            spec: json!({
              "server": "s1",
              "source": {"image": "fixture:1.2.3"},
              "volumes": [{"name": "data", "target": "/data"}],
              "backup": {"to": "s2"},
              "auto_update": true,
              "auto_update_policy": "patch",
              "auto_update_allow_stateful": true,
              "auto_update_backup": true,
              "ports": [{"name": "http", "container": 80}],
            }),
            meta: json!({
              "pins": {"fixture:1.2.3": pin},
              "host_ports": {"http": 20001},
              "instance_id": "svc_stateful_app",
            }),
          },
        )
      })
      .await
      .unwrap();

    let snap = snapshot::load(&state.db).await.unwrap();
    let (compose, live_hash) = snapshot::service_resolved(
      &snap.world,
      &snap.net(&snap.world),
      name,
      &snap.render_values(&snap.world, name),
    )
    .unwrap();
    let hash = live_hash.clone();
    let images = json!([{
      "image": "fixture:1.2.3",
      "id": &d123,
      "digest": format!("fixture@{d123}"),
    }])
    .to_string();
    state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, instance_id)
           VALUES (?1, 's1', 'r-old', ?2, ?3, ?4, 1, 'svc_stateful_app')",
          rusqlite::params![name, hash, compose, images],
        )
        .map_err(crate::db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    let up_calls = Arc::new(AtomicUsize::new(0));
    let up_calls_agent = up_calls.clone();
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ResolveImages(req) => Ok(json!(
        req
          .images
          .iter()
          .map(|image| json!({
            "image": image, "digest": d125, "config": d125,
          }))
          .collect::<Vec<_>>()
      )),
      AgentOp::ProjectStatus { .. } => Ok(json!([{
        "project": name,
        "hash": live_hash,
        "containers": [{"name": "stateful-app-1", "service": name, "state": "running"}],
      }])),
      AgentOp::ProjectUp(_) => {
        up_calls_agent.fetch_add(1, Ordering::Relaxed);
        Err(ApiError::new(
          ErrorCode::AgentFailed,
          "备份失败后不应触发 ProjectUp",
        ))
      }
      _ => panic!("意外的 agent 请求"),
    });

    let check = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.2.3".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d123.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d123),
      error: None,
      tags: vec![NewerTag {
        image: "fixture:1.2.3".into(),
        tag: "1.2.5".into(),
        major: false,
      }],
      newer_images: vec![],
    };

    // 1. 备份目标 s2 缺少内网地址导致更新前备份失败，应直接中止更新且不触发 ProjectUp
    let failed = process_service(
      &state,
      &snap.world.services[name],
      name,
      &check,
      false,
    )
    .await
    .unwrap();
    assert_eq!(failed.status, "failed", "{failed:?}");
    assert!(
      failed
        .reason
        .as_deref()
        .is_some_and(|r| r.starts_with("更新前备份失败：")),
      "{failed:?}"
    );
    assert_eq!(up_calls.load(Ordering::Relaxed), 0);
    let after = snapshot::load(&state.db).await.unwrap();
    assert_eq!(
      after.world.services[name].spec.source,
      Source::Image("fixture:1.2.3".into())
    );

    // 2. M4 搬迁冻结期间后台自动更新直接跳过且不写库
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("frozen.db");
    let frozen_db = db::Db::open(&db_path).unwrap();
    frozen_db
      .call(|c| db::set_setting(c, "core_move.fence", Some("move")))
      .await
      .unwrap();
    drop(frozen_db);
    let mut frozen = crate::rules::tests::test_state();
    let s = Arc::get_mut(&mut frozen).unwrap();
    s.db = db::Db::open(&db_path).unwrap();
    s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
      &s.db, &s.locks, None, None, None,
    )
    .await
    .unwrap();
    assert!(frozen.core_move.frozen());

    let skipped = process_service(
      &frozen,
      &snap.world.services[name],
      name,
      &check,
      true,
    )
    .await
    .unwrap();
    assert_eq!(skipped.status, "skipped", "{skipped:?}");
    assert!(
      skipped
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("冻结")),
      "{skipped:?}"
    );
    let saved = frozen
      .db
      .call(move |c| {
        db::setting(c, &format!("autoupdate.failed.{name}"))
      })
      .await
      .unwrap();
    assert_eq!(saved, None);
  }

  #[tokio::test]
  async fn ignores_unrelated_drift_re_plans_on_busy_persists_issues_and_does_not_blacklist_transient()
   {
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wharf_api_types::{
      agent::AgentOp,
      view::{ImageVersionCheck, NewerTag},
    };

    let state = crate::rules::tests::test_state();
    let d1 = format!("sha256:{}", "1".repeat(64));
    let d2 = format!("sha256:{}", "2".repeat(64));
    let d3 = format!("sha256:{}", "3".repeat(64));
    let d1_init = d1.clone();
    state
      .db
      .call(move |c| {
        use crate::db::{Write, apply_write};
        for srv in ["s1", "s2"] {
          apply_write(
            c,
            &Write::Upsert {
              kind: "server".into(),
              name: srv.into(),
              spec: json!({}),
              meta: json!({}),
            },
          )?;
        }
        apply_write(
          c,
          &Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: json!({
              "server": "s1",
              "source": {"image": "fixture:1.0.0"},
              "auto_update": true,
              "auto_update_policy": "patch",
              "ports": [{"name": "http", "container": 80}],
            }),
            meta: json!({
              "pins": {"fixture:1.0.0": d1_init},
              "host_ports": {"http": 20010},
              "instance_id": "svc_app",
            }),
          },
        )?;
        // 另一台离线服务器上的漂移服务：不应导致 app 的自动更新跳过或报错
        apply_write(
          c,
          &Write::Upsert {
            kind: "service".into(),
            name: "other".into(),
            spec: json!({
              "server": "s2",
              "source": {"image": "other:1"},
            }),
            meta: json!({"instance_id": "svc_other"}),
          },
        )
      })
      .await
      .unwrap();

    let snap = snapshot::load(&state.db).await.unwrap();
    let (compose, live_hash) = snapshot::service_resolved(
      &snap.world,
      &snap.net(&snap.world),
      "app",
      &snap.render_values(&snap.world, "app"),
    )
    .unwrap();
    let hash_init = live_hash.clone();
    let imgs = json!([{
      "image": "fixture:1.0.0",
      "id": &d1,
      "digest": format!("fixture@{d1}"),
    }])
    .to_string();
    state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, instance_id)
           VALUES ('app', 's1', 'r-old', ?1, ?2, ?3, 1, 'svc_app')",
          rusqlite::params![hash_init, compose, imgs],
        )
        .map_err(crate::db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 1. 临时异常（AgentOffline）失败后不拉黑该版本，issues() 不包含它
    let mode = Arc::new(AtomicUsize::new(0)); // 0=transient, 1=ok, 2=permanent
    let mode_agent = mode.clone();
    let d2_a = d2.clone();
    let d3_a = d3.clone();
    let mut cur_hash = live_hash;
    state.hub.mock_agent("s1", false, move |op| {
      let m = mode_agent.load(Ordering::Relaxed);
      match op {
        AgentOp::ResolveImages(req) => {
          let dig = if m == 2 { &d3_a } else { &d2_a };
          Ok(json!(
            req
              .images
              .iter()
              .map(|image| json!({"image": image, "digest": dig, "config": dig}))
              .collect::<Vec<_>>()
          ))
        }
        AgentOp::ProjectStatus { .. } => Ok(json!([{
          "project": "app",
          "hash": cur_hash,
          "containers": [{"name": "app-1", "service": "app", "state": "running"}],
        }])),
        AgentOp::ProjectUp(up) => {
          if m == 0 {
            return Err(ApiError::new(
              ErrorCode::AgentOffline,
              "agent 临时断开",
            ));
          }
          if m == 2 {
            return Err(ApiError::new(
              ErrorCode::AgentFailed,
              "容器启动崩溃",
            ));
          }
          cur_hash = up.hash;
          Ok(json!({
            "containers": [{"name": "app-1", "service": "app", "state": "running"}],
            "images": [{"image": "fixture:1.0.1", "id": d2_a, "digest": format!("fixture@{d2_a}")}],
          }))
        }
        _ => panic!("意外的 agent 请求"),
      }
    });

    let check_101 = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.0.0".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d1.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d1),
      error: None,
      tags: vec![NewerTag {
        image: "fixture:1.0.0".into(),
        tag: "1.0.1".into(),
        major: false,
      }],
      newer_images: vec![],
    };

    let transient = process_service(
      &state,
      &snap.world.services["app"],
      "app",
      &check_101,
      false,
    )
    .await
    .unwrap();
    assert_eq!(transient.status, "failed");
    let snap_after_transient =
      snapshot::load(&state.db).await.unwrap();
    assert!(
      snap_after_transient.auto_update_failed.is_empty(),
      "临时失败不应持久化拉黑：{:?}",
      snap_after_transient.auto_update_failed
    );
    assert!(issues(&snap_after_transient).is_empty());

    // 2. 同一版本重试时能正常推进（即便 DB 已提交 1.0.1），且在全局锁短暂 Busy 时自动重规划并成功
    mode.store(1, Ordering::Relaxed);
    let check_retry_101 = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.0.1".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d2.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d2.clone()),
      error: None,
      tags: vec![],
      newer_images: vec![],
    };
    let busy_guard = state
      .locks
      .acquire(crate::locks::LockSpec::Global, "测试占用")
      .unwrap();
    let release = tokio::spawn(async move {
      tokio::time::sleep(Duration::from_millis(50)).await;
      drop(busy_guard);
    });
    let updated = process_service(
      &state,
      &snap_after_transient.world.services["app"],
      "app",
      &check_retry_101,
      false,
    )
    .await
    .unwrap();
    release.await.unwrap();
    assert_eq!(updated.status, "updated", "{updated:?}");
    assert_eq!(updated.latest.as_deref(), Some("1.0.1"));

    // 3. 确定性失败会持久化到 DB、反映在 issues(&snap)（附带正确命令提示），并可被 clear_failed 清除
    mode.store(2, Ordering::Relaxed);
    let snap_v101 = snapshot::load(&state.db).await.unwrap();
    let check_102 = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.0.1".into(),
        ImageVersionCheck {
          newer: false,
          latest: Some(d2.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: false,
      latest: Some(d2),
      error: None,
      tags: vec![NewerTag {
        image: "fixture:1.0.1".into(),
        tag: "1.0.2".into(),
        major: false,
      }],
      newer_images: vec![],
    };
    let perm = process_service(
      &state,
      &snap_v101.world.services["app"],
      "app",
      &check_102,
      false,
    )
    .await
    .unwrap();
    assert_eq!(perm.status, "failed");
    let snap_failed = snapshot::load(&state.db).await.unwrap();
    let found = issues(&snap_failed);
    assert_eq!(found.len(), 1);
    assert!(found[0].title.contains("容器启动崩溃"));
    assert!(found[0].hint.as_deref().is_some_and(|h| {
      h.contains("wharf service update app --apply")
    }));

    clear_failed(&state, "app").await;
    let snap_cleared = snapshot::load(&state.db).await.unwrap();
    assert!(issues(&snap_cleared).is_empty());
  }

  #[tokio::test]
  async fn auto_update_skips_without_backup_or_retry_on_will_fail() {
    use serde_json::json;
    use std::sync::{
      Arc,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use wharf_api_types::{
      agent::{AgentOp, Disk, Listen, PlanPreflightResult},
      view::ImageVersionCheck,
    };

    let state = crate::rules::tests::test_state();
    let d1 = format!("sha256:{}", "1".repeat(64));
    let d2 = format!("sha256:{}", "2".repeat(64));
    let spec = json!({
      "server": "s1",
      "source": { "image": "fixture:1.0.0" },
      "volumes": [{ "name": "data", "target": "/data" }],
      "backup": { "to": "s2" },
      "ports": [{ "name": "http", "container": 80, "host": 20089 }],
      "auto_update": true,
      "auto_update_allow_stateful": true,
      "auto_update_backup": true,
    });
    let meta = json!({
      "instance_id": "svc_app",
      "host_ports": { "http": 20089 },
      "pins": { "fixture:1.0.0": &d1 },
    });
    state
      .db
      .call(move |c| {
        use crate::db::{Write, apply_write};
        for srv in ["s1", "s2"] {
          apply_write(
            c,
            &Write::Upsert {
              kind: "server".into(),
              name: srv.into(),
              spec: json!({}),
              meta: json!({}),
            },
          )?;
        }
        apply_write(
          c,
          &Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec,
            meta,
          },
        )
      })
      .await
      .unwrap();

    let snap = snapshot::load(&state.db).await.unwrap();
    let (compose, live_hash) = snapshot::service_resolved(
      &snap.world,
      &snap.net(&snap.world),
      "app",
      &snap.render_values(&snap.world, "app"),
    )
    .unwrap();
    let images = json!([{
      "image": "fixture:1.0.0",
      "id": &d1,
      "digest": format!("fixture@{d1}"),
    }])
    .to_string();
    state
      .db
      .call({
        let hash = live_hash.clone();
        move |c| {
          c.execute(
            "INSERT INTO deployments (service,server,run_id,hash,compose,images,created_at,instance_id) VALUES ('app','s1','r0',?1,?2,?3,1,'svc_app')",
            rusqlite::params![hash, compose, images],
          )
          .map_err(db::sql_err)?;
          Ok(())
        }
      })
      .await
      .unwrap();

    let snap = snapshot::load(&state.db).await.unwrap();
    let preflight_calls = Arc::new(AtomicUsize::new(0));
    let pf_clone = preflight_calls.clone();
    let port_blocked = Arc::new(AtomicBool::new(true));
    let blocked_mock = port_blocked.clone();
    let d2_mock = d2.clone();
    state.hub.mock_agent("s1", false, move |op| match op {
      AgentOp::ProjectStatus { .. } => Ok(json!([{
        "project": "app",
        "hash": live_hash,
        "containers": [{"service": "app", "name": "app-1", "state": "running"}]
      }])),
      AgentOp::ResolveImages(req) => Ok(json!(
        req
          .images
          .iter()
          .map(|image| json!({
            "image": image,
            "digest": &d2_mock,
            "config": &d2_mock,
            "platforms": ["linux/amd64"],
            "host_platform": "linux/amd64"
          }))
          .collect::<Vec<_>>()
      )),
      AgentOp::PlanPreflight(_) => {
        pf_clone.fetch_add(1, Ordering::Relaxed);
        let listens = if blocked_mock.load(Ordering::Relaxed) {
          vec![Listen {
            proto: "tcp".into(),
            addr: "0.0.0.0".into(),
            port: 20089,
            process: "other".into(),
            container: None,
            project: None,
            unit: None,
          }]
        } else {
          vec![]
        };
        Ok(
          serde_json::to_value(PlanPreflightResult {
            listens: Some(listens),
            ports_error: None,
            disk: Some(Disk {
              total: 40 << 30,
              free: 20 << 30,
            }),
            docker_disk: None,
            mounts: vec![],
            compose: vec![],
          })
          .unwrap(),
        )
      }
      AgentOp::ProjectUp(_) => {
        panic!("空跑校验阻断或更新前备份失败时不得启动部署")
      }
      other => panic!("意外的 agent 请求：{other:?}"),
    });
    state.hub.enable_mock_plan_preflight("s1");

    let check = VersionCheck {
      images: BTreeMap::from([(
        "fixture:1.0.0".into(),
        ImageVersionCheck {
          newer: true,
          latest: Some(d2.clone()),
          error: None,
        },
      )]),
      at: Utc::now(),
      newer: true,
      latest: Some(d2),
      error: None,
      tags: vec![],
      newer_images: vec!["fixture:1.0.0".into()],
    };

    let res = process_service(
      &state,
      &snap.world.services["app"],
      "app",
      &check,
      false,
    )
    .await
    .unwrap();
    assert_eq!(res.status, "skipped", "reason={:?}", res.reason);
    assert!(
      res
        .reason
        .as_deref()
        .is_some_and(|r| r.contains("20089") && r.contains("阻断")),
      "应记录真实阻断原因：{:?}",
      res.reason
    );
    assert_eq!(
      preflight_calls.load(Ordering::Relaxed),
      1,
      "遇到 will_fail 应直接跳过，不得进入重试循环"
    );
    let runs_count: i64 = state
      .db
      .call(|c| {
        c.query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
          .map_err(db::sql_err)
      })
      .await
      .unwrap();
    assert_eq!(runs_count, 0, "阻断时不得启动更新前备份或部署任务");

    // 确认未留下“该版本失败过”或“待重试”记录，修好端口占用后同一版本可再次推进。
    let (failed_rec, pending_rec) = state
      .db
      .call(|c| {
        Ok((
          db::setting(c, "autoupdate.failed.app")?,
          db::setting(c, "autoupdate.pending.app")?,
        ))
      })
      .await
      .unwrap();
    assert_eq!(failed_rec, None, "空跑阻断跳过不得留下版本失败记录");
    assert_eq!(pending_rec, None, "空跑阻断跳过不得留下待重试记录");

    port_blocked.store(false, Ordering::Relaxed);
    let retry = process_service(
      &state,
      &snap.world.services["app"],
      "app",
      &check,
      false,
    )
    .await
    .unwrap();
    assert_eq!(
      preflight_calls.load(Ordering::Relaxed),
      2,
      "解除端口冲突后同一版本应重新走空跑校验而非被失败黑名单跳过：{retry:?}"
    );
    assert!(
      retry
        .reason
        .as_deref()
        .is_some_and(|r| r.starts_with("更新前备份失败：")),
      "解除阻断后应正常推进到更新前备份阶段：{retry:?}"
    );
  }
}
