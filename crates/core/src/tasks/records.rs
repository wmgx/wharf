use super::*;

pub(crate) async fn insert_run(
  state: &AppState,
  name: &str,
  status: TaskStatus,
  trigger: &str,
  service: Option<(&str, Option<&str>)>,
) -> Result<i64, ApiError> {
  insert_run_at(
    state,
    name,
    (status, ""),
    trigger,
    now_ms(),
    service,
    None,
  )
  .await
  .map(|(id, _)| id)
}

pub(super) async fn insert_run_at(
  state: &AppState,
  name: &str,
  (status, initial): (TaskStatus, &'static str),
  trigger: &str,
  started_at: i64,
  service: Option<(&str, Option<&str>)>,
  guard: Option<RunGuard>,
) -> Result<(i64, Option<RunGuard>), ApiError> {
  let (name, trigger) = (name.to_string(), trigger.to_string());
  let status = enc(status);
  let (service, instance) = service.unzip();
  let (service, instance) = (
    service.map(str::to_string),
    instance.flatten().map(str::to_string),
  );
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute(
        "INSERT INTO task_runs (task, status, trigger, started_at, service, service_instance_id, output) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![name, status, trigger, started_at, service, instance, initial],
      )
      .map_err(sql_err)?;
      let id = tx.last_insert_rowid();
      tx.execute(
        "DELETE FROM task_runs WHERE task = ?1 AND NOT (status='running' AND output=?3) AND id NOT IN (SELECT id FROM task_runs WHERE task = ?1 ORDER BY id DESC LIMIT ?2)",
        params![name, KEEP_RUNS, WRITING],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      // 数据库锁释放前绑定 ID，取消请求看到 running 时就能找到句柄。
      if let Some(guard) = &guard {
        guard.bind(id);
      }
      Ok((id, guard))
    })
    .await
}

pub(crate) async fn start_ping(
  state: &AppState,
  name: &str,
  token: &str,
  output: &str,
  at: i64,
) -> Result<Option<i64>, ApiError> {
  let (name, token, output) =
    (name.to_string(), token.to_string(), output.to_string());
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let valid: Option<i64> = tx
        .query_row(
          "SELECT 1 FROM tasks
           WHERE name = ?1 AND json_extract(spec, '$.kind') = 'ping'
             AND json_extract(spec, '$.token') = ?2
             AND COALESCE(json_extract(spec, '$.enabled'), 1) = 1",
          params![name, token],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      if valid.is_none() {
        return Ok(None);
      }
      tx.execute(
        "UPDATE task_runs SET status = 'failed', ended_at = ?2,
           output = CASE WHEN output = '' THEN '未收到完成报到即开始了新一轮'
                         ELSE output || '\n未收到完成报到即开始了新一轮' END
         WHERE task = ?1 AND status = 'running' AND trigger = 'ping'",
        params![name, at],
      )
      .map_err(sql_err)?;
      tx.execute(
        "INSERT INTO task_runs (task, status, trigger, started_at, ended_at, output)
         VALUES (?1, 'running', 'ping', ?2, NULL, ?3)",
        params![name, at, output],
      )
      .map_err(sql_err)?;
      let id = tx.last_insert_rowid();
      tx.execute(
        "DELETE FROM task_runs WHERE task = ?1 AND id NOT IN (SELECT id FROM task_runs WHERE task = ?1 ORDER BY id DESC LIMIT ?2)",
        params![name, KEEP_RUNS],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(Some(id))
    })
    .await
}

pub(crate) async fn finish_ping_at(
  state: &AppState,
  name: &str,
  token: &str,
  status: TaskStatus,
  trigger: &str,
  output: &str,
  at: i64,
) -> Result<Option<(i64, i64, i64)>, ApiError> {
  let (name, token, trigger, output) = (
    name.to_string(),
    token.to_string(),
    trigger.to_string(),
    output.to_string(),
  );
  let status = enc(status);
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let valid: Option<i64> = tx
        .query_row(
          "SELECT 1 FROM tasks
           WHERE name = ?1 AND json_extract(spec, '$.kind') = 'ping'
             AND json_extract(spec, '$.token') = ?2
             AND COALESCE(json_extract(spec, '$.enabled'), 1) = 1",
          params![name, token],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      if valid.is_none() {
        return Ok(None);
      }
      if trigger == "ping"
        && let Some((id, started_at)) = tx
          .query_row(
            "SELECT id, started_at FROM task_runs
             WHERE task = ?1 AND status = 'running' AND trigger = 'ping'
             ORDER BY id DESC LIMIT 1",
            params![name],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
          )
          .optional()
          .map_err(sql_err)?
      {
        tx.execute(
          "UPDATE task_runs SET status = ?2, ended_at = ?3, output = ?4 WHERE id = ?1",
          params![id, status, at, output],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        return Ok(Some((id, started_at, at)));
      }
      tx.execute(
        "INSERT INTO task_runs (task, status, trigger, started_at, ended_at, output)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
        params![name, status, trigger, at, output],
      )
      .map_err(sql_err)?;
      let id = tx.last_insert_rowid();
      tx.execute(
        "DELETE FROM task_runs WHERE task = ?1 AND id NOT IN (SELECT id FROM task_runs WHERE task = ?1 ORDER BY id DESC LIMIT ?2)",
        params![name, KEEP_RUNS],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(Some((id, at, at)))
    })
    .await
}

pub(crate) async fn record_ping(
  state: &AppState,
  name: &str,
  token: &str,
  status: TaskStatus,
  trigger: &str,
  output: &str,
) -> Result<Option<i64>, ApiError> {
  Ok(
    finish_ping_at(
      state,
      name,
      token,
      status,
      trigger,
      output,
      now_ms(),
    )
    .await?
    .map(|(id, _, _)| id),
  )
}

pub(super) async fn finish(
  state: &AppState,
  id: i64,
  status: TaskStatus,
  code: Option<i32>,
  output: &str,
  mem_peak: Option<u64>,
  artifacts: Option<artifacts::Stored>,
) {
  let (status, output) = (enc(status), output.to_string());
  let r = state
    .db
    .call(move |c| {
      let manifest = artifacts.as_ref().map(serde_json::to_string).transpose().map_err(db::json_err)?;
      let tx = c.transaction().map_err(sql_err)?;
      let updated = tx.execute(
        "UPDATE task_runs SET status = ?2, exit_code = ?3, output = ?4, ended_at = ?5, mem_peak = ?6, artifacts = ?7 WHERE id = ?1",
        params![id, status, code, output, now_ms(), mem_peak, manifest],
      ).map_err(sql_err)?;
      if updated > 0
        && let Some(artifacts) = artifacts
      {
        tx.execute(
          "UPDATE task_runs SET artifacts = NULL
           WHERE id IN (
             SELECT id FROM task_runs WHERE task = (SELECT task FROM task_runs WHERE id = ?1)
             AND json_extract(artifacts, '$.server') = ?2
             ORDER BY id DESC LIMIT -1 OFFSET ?3
           )",
          params![id, artifacts.server, artifacts.keep],
        ).map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)
    })
    .await;
  if let Err(e) = r {
    tracing::warn!("记录定时任务结果失败：{e}");
  }
}

fn enc(s: TaskStatus) -> String {
  serde_json::to_value(s)
    .ok()
    .and_then(|v| v.as_str().map(String::from))
    .unwrap_or_default()
}

pub(super) fn dec(s: &str) -> TaskStatus {
  serde_json::from_value(s.into()).unwrap_or(TaskStatus::Failed)
}

/// 控制面启动时把上次没跑完的记录标成中断。
pub async fn recover(state: &AppState) -> Result<(), ApiError> {
  let interrupted = state
    .db
    .call(|c| {
      let tx = c.transaction().map_err(sql_err)?;
      let actions = {
        let mut stmt = tx.prepare(
          "UPDATE task_runs SET status = CASE WHEN output=?1 THEN 'timed_out' ELSE 'failed' END,
           ended_at=?2, output=CASE WHEN output=?1 THEN ?3 ELSE '控制面重启，执行中断' END
           WHERE status='running' AND trigger != 'ping' AND output IN (?1,?4)
           RETURNING id, task, status, output"
        ).map_err(sql_err)?;
        stmt.query_map(params![WRITING,now_ms(),UNKNOWN,READING], |r| {
          Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))
        }).and_then(Iterator::collect::<Result<Vec<_>,_>>).map_err(sql_err)?
      };
      tx.execute(
        "UPDATE task_runs SET status = 'failed',
          output = CASE WHEN task LIKE '@restart/%' AND json_valid(output)
                        THEN json_set(output, '$.detail', '控制面重启，执行中断')
                        ELSE '控制面重启，执行中断' END,
          ended_at = ?1 WHERE status = 'running' AND trigger != 'ping'",
        params![now_ms()],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(actions)
    })
    .await?;
  for (id, task, status, output) in interrupted {
    notify_result(state, &task, id, dec(&status), &output, None)
      .await;
  }
  Ok(())
}
