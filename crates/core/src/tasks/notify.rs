use super::*;

const SLOW_MIN_DURATION_MS: i64 = 60_000;
const SLOW_BASELINE_MIN_SAMPLES: usize = 3;
const SLOW_BASELINE_WINDOW: i64 = 7;
const SLOW_MULTIPLIER: f64 = 3.0;

pub(crate) async fn notification_server(
  state: &AppState,
  name: &str,
) -> Option<String> {
  let spec = load_one(state, name).await.ok()?;
  match spec.how {
    TaskKind::Exec { service, .. }
    | TaskKind::Action { service, .. } => {
      let snap = snapshot::load_inner(&state.db).await.ok()?;
      exec_target(&snap, &service).ok().map(str::to_owned)
    }
    _ => Some(spec.server),
  }
}

pub(super) fn notify_after(spec: &TaskSpec) -> u8 {
  spec.notify_after.unwrap_or_else(|| {
    if matches!(spec.how, TaskKind::Action { .. }) {
      return 1;
    }
    if Cron::parse(&spec.schedule).is_ok_and(|cron| cron.frequent()) {
      3
    } else {
      1
    }
  })
}

/// 通知和状态页共用最近几次有效结果，手动执行既不累计也不打断。
fn task_failure(
  c: &rusqlite::Connection,
  task: &str,
  run_id: i64,
  threshold: u8,
) -> Result<Option<TaskStatus>, ApiError> {
  let mut stmt = c
    .prepare_cached(
      "SELECT status FROM task_runs
       WHERE task = ?1 AND id <= ?2 AND trigger != 'manual'
         AND status IN ('failed', 'timed_out', 'succeeded')
       ORDER BY id DESC LIMIT ?3",
    )
    .map_err(sql_err)?;
  let statuses = stmt
    .query_map(params![task, run_id, threshold], |r| {
      Ok(dec(&r.get::<_, String>(0)?))
    })
    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
    .map_err(sql_err)?;
  Ok(failure_streak(&statuses, threshold))
}

fn failure_streak(
  newest_first: &[TaskStatus],
  threshold: u8,
) -> Option<TaskStatus> {
  let recent = newest_first.get(..usize::from(threshold))?;
  recent.first().copied().filter(|_| {
    recent
      .iter()
      .all(|s| matches!(s, TaskStatus::Failed | TaskStatus::TimedOut))
  })
}

/// 任务失败和恢复时推送（任务开了通知时）。
pub(crate) async fn notify_result(
  state: &AppState,
  name: &str,
  run_id: i64,
  status: TaskStatus,
  output: &str,
  target: Option<&str>,
) {
  if state.is_safe_mode()
    || matches!(status, TaskStatus::Skipped | TaskStatus::Cancelled)
  {
    return;
  }
  let unknown = status == TaskStatus::TimedOut
    && (output == UNKNOWN || output.starts_with("结果未知"));
  let label = if unknown {
    "结果未知（超时或中断）"
  } else {
    status_text(status)
  };
  let (ev_kind, ev_sev, ev_status, ev_title) = match status {
    TaskStatus::Succeeded => (
      "task.succeeded",
      "info",
      "succeeded",
      format!("定时任务 {name} 执行成功"),
    ),
    TaskStatus::TimedOut => (
      "task.timed_out",
      "error",
      "timed_out",
      format!("定时任务 {name} {label}"),
    ),
    _ => (
      "task.failed",
      "error",
      "failed",
      format!("定时任务 {name} {label}"),
    ),
  };
  crate::events::emit(
    state,
    crate::events::EmitEvent {
      kind: ev_kind.into(),
      subject: name.to_string(),
      severity: ev_sev,
      title: ev_title,
      summary: last_lines(output, 10),
      data: serde_json::json!({
        "run_id": run_id,
        "status": ev_status,
        "server": target,
      }),
    },
  )
  .await;
  let ok = status == TaskStatus::Succeeded;
  let _guard = state.locks.lock_key("task_notice", name).await;
  let task = name.to_string();
  let server = state.db.call(move |c| {
    let row = c.query_row(
      "SELECT spec, COALESCE(json_extract(spec, '$.enabled'), 1)
                AND COALESCE(json_extract(spec, '$.notify'), 1)
       FROM tasks WHERE name = ?1
        AND EXISTS (SELECT 1 FROM task_runs WHERE id = ?2 AND task = ?1 AND (trigger != 'manual' OR json_extract(spec,'$.kind')='action'))",
      params![task, run_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
    ).optional().map_err(sql_err)?;
    let Some((raw, notify)) = row else { return Ok(None) };
    let key = task_notice_key(&task);
    if !notify {
      db::set_setting(c, &key, None)?;
      return Ok(None);
    }
    let spec: TaskSpec = serde_json::from_str(&raw).map_err(db::json_err)?;
    let previous = db::setting(c, &key)?;
    let action = if let TaskKind::Action { service, action, notify_fields, .. } = &spec.how {
      Some((format!("服务 {service} · 动作 {action}"), !notify_fields.is_empty()))
    } else { None };
    let recovered = previous.as_deref() == Some("fail");
    if ok {
      db::set_setting(c, &key, None)?;
      let push = recovered || action.as_ref().is_some_and(|(_, selected)| *selected);
      return Ok(push.then_some((spec.server, false, action, recovered)));
    }
    let immediate = action.is_some() && notify_after(&spec) == 1;
    if !unknown && (recovered || !immediate && task_failure(c, &task, run_id, notify_after(&spec))?.is_none()) {
      return Ok(None);
    }
    // 运行编号只用于核对回执。未受理或中断的通知，下次失败仍可重试。
    let retry = previous.is_some_and(|v| v != "ok");
    db::set_setting(c, &key, Some(&run_id.to_string()))?;
    Ok(Some((spec.server, retry, action, false)))
  }).await;
  let Ok(Some((server, retry, action, recovered))) = server else {
    return;
  };
  let title = if recovered {
    format!("定时任务 {name} 恢复正常")
  } else if ok {
    format!("定时任务 {name} 执行成功")
  } else {
    format!("定时任务 {name} {label}")
  };
  let delivered = crate::rules::task_notice(
    state,
    name,
    ok,
    retry,
    crate::notify::Event {
      title,
      body: if let Some((caption, _)) = action {
        format!("{caption}\n{output}")
      } else {
        format!(
          "服务器 {}\n{}",
          target.unwrap_or(&server),
          last_lines(output, 10)
        )
      },
    },
  )
  .await;
  if !ok && delivered {
    let key = task_notice_key(name);
    let _ = state
      .db
      .call(move |c| {
        c.execute(
          "UPDATE settings SET value = 'fail' WHERE key = ?1 AND value = ?2",
          params![key, run_id.to_string()],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await;
  }
}

pub(super) fn task_notice_key(name: &str) -> String {
  format!("notify.state.task.{name}")
}

pub(super) fn task_output_hash_key(name: &str) -> String {
  format!("task.output_hash.{name}")
}

pub(super) fn compile_expect_regex(
  pattern: &str,
) -> Result<regex::Regex, ApiError> {
  regex::RegexBuilder::new(pattern)
    .size_limit(1024 * 1024)
    .dfa_size_limit(128 * 1024)
    .build()
    .map_err(|e| {
      ApiError::invalid(format!("expect_output 正则无效：{e}"))
        .with_hint(
          "检查正则表达式，或去掉 --expect-regex 按普通文本匹配",
        )
    })
}

pub(crate) fn check_output_expectation(
  spec: &TaskSpec,
  output: &str,
) -> Option<String> {
  if spec.warn_if_empty && output.trim().is_empty() {
    return Some(
      "[假成功校验失败] 退出码为 0 但输出为空（warn_if_empty）"
        .into(),
    );
  }
  if let Some(ref pat) = spec.expect_output {
    let matched = if spec.expect_regex {
      compile_expect_regex(pat).is_ok_and(|re| re.is_match(output))
    } else {
      output.contains(pat.as_str())
    };
    if !matched {
      return Some(format!(
        "[假成功校验失败] 输出未匹配期望条件：{pat}"
      ));
    }
  }
  None
}

pub(crate) async fn check_duration_spike(
  state: &AppState,
  name: &str,
  run_id: i64,
  spec: &TaskSpec,
  duration_ms: i64,
  target: Option<&str>,
) {
  if state.is_safe_mode()
    || !spec.notify
    || duration_ms <= SLOW_MIN_DURATION_MS
  {
    return;
  }
  let task = name.to_string();
  let Ok(durations) = state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT ended_at - started_at FROM task_runs
           WHERE task = ?1 AND id < ?2 AND status = 'succeeded'
             AND ended_at IS NOT NULL AND ended_at > started_at
           ORDER BY id DESC LIMIT ?3",
        )
        .map_err(sql_err)?;
      stmt
        .query_map(params![task, run_id, SLOW_BASELINE_WINDOW], |r| {
          r.get::<_, i64>(0)
        })
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(sql_err)
    })
    .await
  else {
    return;
  };
  if durations.len() < SLOW_BASELINE_MIN_SAMPLES {
    return;
  }
  let avg_ms =
    durations.iter().sum::<i64>() as f64 / durations.len() as f64;
  if avg_ms <= 0.0 || (duration_ms as f64) <= avg_ms * SLOW_MULTIPLIER
  {
    return;
  }
  let ratio = duration_ms as f64 / avg_ms;
  let curr_s = duration_ms as f64 / 1000.0;
  let avg_s = avg_ms / 1000.0;
  crate::rules::notice(
    state,
    "task_slow",
    Some(name),
    None,
    false,
    crate::notify::Event {
      title: format!(
        "定时任务 {name} 耗时突增（{curr_s:.0} 秒，平时约 {avg_s:.0} 秒）"
      ),
      body: format!(
        "服务器 {}\n本次耗时 {curr_s:.1} 秒，超过近 {} 次成功均值（{avg_s:.1} 秒）的 {ratio:.1} 倍。",
        target.unwrap_or(&spec.server),
        durations.len()
      ),
    },
  )
  .await;
}

fn normalize_output(output: &str) -> String {
  output.replace("\r\n", "\n").trim().to_string()
}

fn clip_line(s: &str, max: usize) -> String {
  if s.chars().count() <= max {
    return s.to_string();
  }
  let mut out: String = s.chars().take(max).collect();
  out.push('…');
  out
}

fn output_diff_summary(prev: &str, curr: &str) -> String {
  let prev_lines: Vec<&str> = prev.lines().collect();
  let curr_lines: Vec<&str> = curr.lines().collect();
  let mut removed = Vec::new();
  let mut added = Vec::new();
  for line in &prev_lines {
    if !curr_lines.contains(line) {
      removed.push(format!("- {}", clip_line(line, 160)));
      if removed.len() >= 10 {
        break;
      }
    }
  }
  for line in &curr_lines {
    if !prev_lines.contains(line) {
      added.push(format!("+ {}", clip_line(line, 160)));
      if added.len() >= 10 {
        break;
      }
    }
  }
  if removed.is_empty() && added.is_empty() {
    return format!("最新输出：\n{}", last_lines(curr, 10));
  }
  let mut parts = Vec::with_capacity(removed.len() + added.len());
  parts.extend(removed);
  parts.extend(added);
  parts.join("\n")
}

pub(crate) async fn check_output_change(
  state: &AppState,
  name: &str,
  run_id: i64,
  spec: &TaskSpec,
  output: &str,
  target: Option<&str>,
) {
  if state.is_safe_mode() || !spec.notify_on_change {
    return;
  }
  let norm = normalize_output(output);
  let hash = hex::encode(Sha256::digest(norm.as_bytes()));
  let key = task_output_hash_key(name);
  let task = name.to_string();
  let prev_out = state
    .db
    .call(move |c| {
      let prev = db::setting(c, &key)?;
      db::set_setting(c, &key, Some(&hash))?;
      match prev {
        None => Ok(None),
        Some(old) if old == hash => Ok(None),
        Some(_) => {
          let out: Option<String> = c
            .query_row(
              "SELECT output FROM task_runs
               WHERE task = ?1 AND id < ?2 AND status = 'succeeded'
               ORDER BY id DESC LIMIT 1",
              params![task, run_id],
              |r| r.get(0),
            )
            .optional()
            .map_err(sql_err)?;
          Ok(Some(out.unwrap_or_default()))
        }
      }
    })
    .await;
  let Ok(Some(prev_raw)) = prev_out else {
    return;
  };
  let summary =
    output_diff_summary(&normalize_output(&prev_raw), &norm);
  crate::rules::notice(
    state,
    "task_output_changed",
    Some(name),
    None,
    true,
    crate::notify::Event {
      title: format!("定时任务 {name} 输出发生变化"),
      body: format!(
        "服务器 {}\n{summary}",
        target.unwrap_or(&spec.server)
      ),
    },
  )
  .await;
  crate::events::emit(
    state,
    crate::events::EmitEvent {
      kind: "task.output_changed".into(),
      subject: name.to_string(),
      severity: "info",
      title: format!("定时任务 {name} 输出发生变化"),
      summary,
      data: serde_json::json!({
        "run_id": run_id,
        "server": target.unwrap_or(&spec.server),
      }),
    },
  )
  .await;
}

pub(super) fn status_text(s: TaskStatus) -> &'static str {
  match s {
    TaskStatus::Running => "运行中",
    TaskStatus::Succeeded => "成功",
    TaskStatus::Failed => "失败",
    TaskStatus::TimedOut => "超时",
    TaskStatus::Skipped => "跳过",
    TaskStatus::Cancelled => "已取消",
  }
}

fn last_lines(s: &str, n: usize) -> String {
  let lines: Vec<&str> = s.lines().collect();
  lines[lines.len().saturating_sub(n)..].join("\n")
}

/// 已连续失败达到通知阈值的任务，给“需要注意”。
pub async fn issues(state: &AppState) -> Vec<Issue> {
  let rows = state
    .db
    .call(|c| {
      let mut failures = Vec::new();
      for (name, spec, _) in load_rows(c)? {
        if spec.enabled
          && let Some(status) =
            task_failure(c, &name, i64::MAX, notify_after(&spec))?
        {
          failures.push((name, status));
        }
      }
      Ok(failures)
    })
    .await
    .unwrap_or_default();
  let mut out: Vec<Issue> = rows
    .into_iter()
    .map(|(n, s)| Issue {
      code: "task_failed".into(),
      level: IssueLevel::Warn,
      title: format!("定时任务 {n} {}", status_text(s)),
      subject: Some(IssueSubject {
        kind: "task".into(),
        name: n,
      }),
      hint: None,
      ack: None,
      alert: None,
    })
    .collect();
  out.extend(data_backup::issues(state).await);
  out
}
