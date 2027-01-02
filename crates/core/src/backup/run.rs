use super::*;

#[cfg(test)]
pub(super) async fn backup(
  state: &AppState,
  run_id: &str,
  service: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  backup_with_options(
    state,
    run_id,
    service,
    &BackupRunRequest::default(),
    progress,
    cancel,
  )
  .await
}

pub async fn backup_with_options(
  state: &AppState,
  run_id: &str,
  service: &str,
  options: &BackupRunRequest,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let w = location(&snap, service, service_target(&snap, service)?);
  let policy =
    snap.world.services[service].spec.backup.as_ref().unwrap();
  options.validate()?;
  if (!policy.exclude.is_empty() || options.needs_backup_v2())
    && !state.hub.supports_backup_v2(&w.server)
  {
    return Err(old_backup_v2(&w.server));
  }
  if (policy.retention.is_some() || options.keep)
    && !state.hub.supports_backup_v2(&w.target)
  {
    return Err(old_backup_v2(&w.target));
  }
  if options.keep {
    guard_kept(state, service).await?;
  }
  let mut started = Ok(());
  let result: Result<_, ApiError> = async {
    check_location(
      state,
      &snap,
      &w,
      service,
      crate::link::ProbeMode::Persist,
    )
    .await?;
    let creds = ensure_service_creds(state, service).await?;
    ensure_server(state, &snap, &w, None, &progress, cancel).await?;
    ensure_repo_has_service_key(
      state,
      &snap,
      (&w.target, service),
      &creds.key,
      cancel,
    )
    .await?;
    let (check, conn) = preflight(
      state,
      &snap,
      &w,
      service,
      &creds,
      ResticPreflightMode::Backup,
      &progress,
      cancel,
    )
    .await?;
    let stopped = stop(state, &w, service, &progress, cancel).await?;
    let backed: Result<BackupSummary, ApiError> = call_source(
      state,
      (&w.server, conn),
      limit_job(
        job(
          &snap,
          &w.server,
          service,
          rest_repo(
            &w.target_ip,
            REST_SERVER_PORT,
            service,
            &creds.http,
          ),
          &creds.key,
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
      &progress,
      cancel,
    )
    .await;
    started = start(
      state,
      &w,
      service,
      stopped,
      !snap.world.services[service].spec.stopped,
      &progress,
    )
    .await;
    backed.map(|mut summary| {
      summary.escaped_mounts = check.escaped_mounts;
      (summary, creds)
    })
  }
  .await;
  // 快照写入成功与重启结果分别记录。
  let record_result = result
    .as_ref()
    .map(|(summary, _)| summary.clone())
    .map_err(Clone::clone);
  if !matches!(&record_result, Err(e) if e.code == ErrorCode::Cancelled)
  {
    record(state, run_id, service, &w, &record_result).await?;
  }
  let (_, creds) = match result {
    Ok(result) => result,
    Err(err) => {
      return combine_restart(Err(err), started, service, &progress);
    }
  };
  let pruned = async {
    if let Some(action) = prune_action(
      state,
      service,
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
        (&w.target, service),
        &creds.key,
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
  crate::rules::notice(
    state,
    "backup",
    Some(service),
    Some(&format!("backup.{service}.restart")),
    started.is_ok(),
    crate::notify::Event {
      title: if started.is_ok() {
        format!("服务 {service} 备份后启动恢复正常")
      } else {
        format!("服务 {service} 备份已完成，但重启失败")
      },
      body: started
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default(),
    },
  )
  .await;
  started.map_err(|e| e.with_hint(format!("数据快照已写入目标仓库，请手动拉起服务：wharf service deploy {service}")))
}

const SPIKE_WINDOW: usize = 7;
const MIB: u64 = 1024 * 1024;

pub(crate) fn evaluate_backup_spike(
  added: u64,
  history: &[u64],
) -> Option<(f64, String)> {
  if history.len() < 3 {
    return None;
  }
  let avg = (history.iter().map(|&n| n as f64).sum::<f64>()
    / history.len() as f64)
    .max(MIB as f64);
  let ratio = if added > 100 * MIB {
    added as f64 / avg
  } else {
    0.0
  };
  Some((
    ratio,
    format!(
      "本次新增 {:.1} MiB，近 {} 次均值 {:.1} MiB（{:.1} 倍）",
      added as f64 / MIB as f64,
      history.len(),
      avg / MIB as f64,
      added as f64 / avg
    ),
  ))
}

pub(crate) fn spike_issues(
  world: &crate::world::World,
) -> Vec<wharf_api_types::view::Issue> {
  use wharf_api_types::view::{Issue, IssueLevel, IssueSubject};
  crate::rules::firing_subjects("backup_spike")
    .into_iter()
    .filter(|(name, _)| {
      name == crate::core_backup::REPO
        || world
          .services
          .get(name)
          .is_some_and(|r| r.spec.backup.is_some())
    })
    .map(|(name, title)| {
      let (alert, ack) =
        crate::rules::issue_alert("backup_spike", &name);
      Issue {
        code: "backup_spike".into(),
        level: IssueLevel::Warn,
        subject: (name != crate::core_backup::REPO).then_some(
          IssueSubject {
            kind: "service".into(),
            name,
          },
        ),
        title,
        hint: None,
        alert,
        ack,
      }
    })
    .collect()
}

pub(crate) async fn record(
  state: &AppState,
  run_id: &str,
  service: &str,
  w: &Where,
  result: &Result<BackupSummary, ApiError>,
) -> Result<(), ApiError> {
  if let Ok(s) = result {
    crate::metrics::event(
      state,
      "backup.added",
      service,
      s.added_bytes as f64,
    )
    .await;
  }
  crate::rules::notice(
    state,
    "backup",
    Some(service),
    Some(&format!("backup.{service}")),
    result.is_ok(),
    crate::notify::Event {
      title: match result {
        Ok(_) => format!("服务 {service} 的备份恢复正常"),
        Err(_) => format!("服务 {service} 备份失败"),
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
    service.to_string(),
    w.server.clone(),
    w.target.clone(),
    run_id.to_string(),
  );
  let spike = state
    .db
    .call(move |c| {
      let (service, server, target, run_id) = values;
      let spike = if ok {
        let mut stmt = c.prepare(
          "SELECT body FROM backups WHERE service = ?1 AND target = ?2 AND ok = 1 ORDER BY id DESC LIMIT ?3"
        ).map_err(sql_err)?;
        let history = stmt.query_map(params![service, target, SPIKE_WINDOW], |r| r.get::<_, String>(0))
          .map_err(sql_err)?.collect::<Result<Vec<_>, _>>().map_err(sql_err)?;
        let history: Vec<_> = history.iter().filter_map(|row| serde_json::from_str::<BackupSummary>(row).ok().map(|s| s.added_bytes)).collect();
        let summary: BackupSummary = serde_json::from_str(&body).map_err(json_err)?;
        evaluate_backup_spike(summary.added_bytes, &history)
      } else { None };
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
      service,
      ratio,
      &detail,
    )
    .await;
  }
  Ok(())
}

pub async fn records(
  state: &AppState,
  service: &str,
  limit: u32,
) -> Result<Vec<BackupRecord>, ApiError> {
  let service = service.to_string();
  let rows: Vec<(i64, String, String, String, bool, String, i64)> = state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT id, server, target, run_id, ok, body, created_at FROM backups
           WHERE service = ?1 ORDER BY id DESC LIMIT ?2",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![service, limit], |r| {
          Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
          ))
        })
        .map_err(sql_err)?;
      rows.collect::<Result<_, _>>().map_err(sql_err)
    })
    .await?;
  Ok(
    rows
      .into_iter()
      .map(|(id, server, target, run_id, ok, body, at)| {
        BackupRecord {
          id,
          server,
          target,
          run_id,
          ok,
          summary: ok
            .then(|| serde_json::from_str(&body).ok())
            .flatten(),
          error: (!ok).then(|| {
            let error: String =
              serde_json::from_str(&body).unwrap_or(body);
            crate::log_redact::redact_text(&error)
          }),
          created_at: to_time(at),
        }
      })
      .collect(),
  )
}

pub async fn run_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  body: Option<Json<BackupRunRequest>>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Apply)?;
  let options = body.map(|Json(body)| body).unwrap_or_default();
  options.validate()?;
  crate::token_scope::require_service(&auth, &name)?;
  Ok(Json(
    apply::start_task_by(
      s.clone(),
      format!("备份 {name}"),
      Step::Backup {
        service: name,
        options,
      },
      Some(crate::apply::format_actor(&auth)),
    )
    .await?,
  ))
}
