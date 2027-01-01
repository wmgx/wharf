//! 脚本任务换执行机迁移 `/data`（走 plan/apply，不入 World）。

use std::{
  collections::BTreeSet,
  sync::{Arc, Mutex},
  time::Duration,
};

use rusqlite::params;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, DirSpaceInfo, SYNC_BACKUP, SYNC_READY, SyncKind,
    SyncPass, SyncPush, SyncServe, TASK_DATA_PREFIX,
  },
  plan::{Action, Impact, Layer, TaskMovePlan},
  validate_name,
  view::{TaskKind, TaskSpec},
};

use crate::{
  auth::Auth,
  db::{self, now_ms, sql_err},
  hub::ProgressFn,
  planner::{self, Builder, Planned, Step},
  render::Net,
  snapshot,
  state::AppState,
};

const SERVE_TIMEOUT: Duration = Duration::from_secs(8 * 3600);
const PUSH_TIMEOUT: Duration = Duration::from_secs(4 * 3600);
const READY_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct TaskPushed {
  synced: bool,
  #[serde(default)]
  source_missing: bool,
}

fn task_not_found(name: &str) -> ApiError {
  ApiError::not_found(format!("没有定时任务 {name}"))
    .with_hint("wharf ops task ls")
}

fn task_stale(name: &str) -> ApiError {
  ApiError::new(
    ErrorCode::PlanStale,
    format!("plan 之后定时任务 {name} 已被修改或删除"),
  )
  .with_hint("重新生成换机计划后再执行")
}

fn normalize_candidate_spec(
  name: &str,
  to: &str,
  current: &TaskSpec,
  override_spec: Option<TaskSpec>,
) -> Result<TaskSpec, ApiError> {
  let mut next = match override_spec {
    Some(mut spec) => {
      if !matches!(spec.how, TaskKind::Script { .. }) {
        return Err(ApiError::invalid(
          "脚本任务换机迁移不支持同时更改任务类型",
        ));
      }
      if let TaskKind::Script { hook, .. } = &mut spec.how {
        let prior = super::task_token(current).map(str::to_string);
        *hook = super::next_hook(prior, hook.take());
      }
      if let Some(limits) = &mut spec.limits {
        limits.normalize();
        if limits.is_empty() {
          spec.limits = None;
        }
      }
      spec
    }
    None => current.clone(),
  };
  next.server = to.to_string();
  validate_name("task", name)?;
  Ok(next)
}

async fn check_task_space(
  state: &AppState,
  task: &str,
  (from, to): (&str, &str),
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let query = |server, measure_data| {
    state.hub.call::<DirSpaceInfo>(
      server,
      AgentOp::DirSpace {
        service: task.into(),
        measure_data,
        kind: SyncKind::TaskData,
      },
      Duration::from_secs(30),
      None,
      cancel,
    )
  };
  let (source, target) =
    tokio::try_join!(query(from, true), query(to, false))?;
  let bytes = source.data_bytes.unwrap_or(0);
  crate::migrate::check_migration_disk(
    to,
    bytes,
    0,
    target.fs_avail_bytes,
    target.fs_total_bytes,
  )
}

/// 生成脚本任务换机计划（`PlanInput::TaskMove`）。
pub(crate) async fn plan(
  state: &AppState,
  auth: &Auth,
  req: TaskMovePlan,
) -> Result<Planned, ApiError> {
  validate_name("task", &req.task)?;
  let task_name = req.task.clone();
  let (current_spec, version, created_at) = state
    .db
    .call(move |c| {
      super::load_one_with_version_in(c, &task_name)?
        .ok_or_else(|| task_not_found(&task_name))
    })
    .await?;
  if !matches!(current_spec.how, TaskKind::Script { .. }) {
    return Err(ApiError::invalid(
      "只有脚本任务支持带 /data 换机迁移",
    ));
  }
  let from = current_spec.server.clone();
  if from == req.to {
    return Err(ApiError::invalid("目标服务器与当前服务器相同"));
  }
  let snap = snapshot::load(&state.db).await?;
  if !snap.world.servers.contains_key(&req.to) {
    return Err(crate::world::server_not_found(&req.to));
  }
  let core_server = crate::join::core_server_of(&snap);
  super::need_change_perm(
    auth,
    &current_spec,
    &snap.world,
    core_server.as_deref(),
  )
  .map_err(|e| e.0)?;

  let next_spec = normalize_candidate_spec(
    &req.task,
    &req.to,
    &current_spec,
    req.spec.clone(),
  )?;
  super::need_change_perm(
    auth,
    &next_spec,
    &snap.world,
    core_server.as_deref(),
  )
  .map_err(|e| e.0)?;
  super::validate_task_refs(
    auth,
    &req.task,
    &snap.world,
    crate::missing_refs::task_texts(&next_spec.how)
      .map(|(_, text)| text),
  )?;
  super::validate(&req.task, &next_spec, &snap)?;
  let target_defaults = snap
    .world
    .servers
    .get(&req.to)
    .and_then(|server| server.settings.task_limits.as_ref());
  if super::effective_task_limits(&next_spec, target_defaults)?
    .is_some()
  {
    state.hub.task_limits_conn_id(&req.to)?;
  }
  {
    let name = req.task.clone();
    let candidate = next_spec.clone();
    let old_token =
      super::task_token(&current_spec).map(str::to_string);
    state
      .db
      .call(move |c| {
        crate::task_runtimes::validate_task(c, &candidate.how)?;
        crate::secret_policy::validate_task_restrictions(
          &name,
          &candidate.how,
          &crate::secret_restrictions::load(c)?,
        )?;
        if let Some(token) = super::task_token(&candidate) {
          let rows = super::load_rows(c)?;
          let used = rows.iter().any(|(n, other, _)| {
            n != &name && super::task_token(other) == Some(token)
          });
          super::validate_task_token(
            token,
            old_token.as_deref(),
            used,
          )?;
        }
        Ok(())
      })
      .await?;
  }

  if !req.migrate_data && req.bwlimit.is_some() {
    return Err(ApiError::invalid("未迁移 /data 时不能设置限速"));
  }
  let explicit_limit = req
    .bwlimit
    .as_deref()
    .map(wharf_api_types::resources::parse_bwlimit_kbps)
    .transpose()?;
  let explicit_bwlimit = explicit_limit.is_some();
  let bwlimit_kbps =
    wharf_api_types::resources::effective_bwlimit_kbps(
      explicit_limit,
      &[from.as_str(), req.to.as_str()].map(|server| {
        snap
          .world
          .servers
          .get(server)
          .and_then(|row| row.settings.bg_bwlimit_kbps())
      }),
    );

  let keep_days = state
    .db
    .call(|c| crate::jobs::cleanup_policy(c))
    .await?
    .keep_days;
  let mut b = Builder::default();
  if super::is_running(&req.task) {
    b.warnings.push(format!(
      "任务 {} 当前正在运行，执行计划时将拒绝迁移；请等待结束或取消后再执行",
      req.task
    ));
  }
  let address = format!("task/{}", req.task);
  let data_dir = format!("/srv/{TASK_DATA_PREFIX}{}/data", req.task);
  let redacted_current =
    crate::redact::redact_task_spec(&current_spec);
  let redacted_next = crate::redact::redact_task_spec(&next_spec);
  let mut stored_spec = req.spec;
  if let Some(spec) = &mut stored_spec
    && let TaskKind::Script {
      hook: Some(token), ..
    } = &mut spec.how
    && super::task_token(&current_spec) == Some(token.as_str())
  {
    token.clear();
  }

  if req.migrate_data {
    state.hub.require_task_data_sync(&from)?;
    state.hub.require_task_data_sync(&req.to)?;
    if explicit_bwlimit
      && crate::migrate::requires_limit_support(bwlimit_kbps)
    {
      state.hub.require_migrate_v2(&from)?;
      state.hub.require_migrate_v2(&req.to)?;
    }
    let net = snap.net(&snap.world);
    let _ = crate::migrate::private_ip(&net, &from)?;
    let _ = crate::migrate::private_ip(&net, &req.to)?;
    crate::link::require_reach(
      state,
      &net,
      &from,
      &req.to,
      "迁移任务数据",
      crate::link::ProbeMode::Plan,
    )
    .await?;
    if net
      .private
      .get(&req.to)
      .is_some_and(|addr| !addr.network.encrypted())
    {
      b.warnings.push(format!(
        "迁移任务 {} 的 /data 走内网直连 {from} → {}，是明文",
        req.task, req.to
      ));
    }
    check_task_space(
      state,
      &req.task,
      (&from, &req.to),
      &CancellationToken::new(),
    )
    .await?;

    let mut after_vol =
      json!({ "server": req.to, "dir": data_dir, "via": "direct" });
    if let Some(limit) = bwlimit_kbps {
      after_vol["bwlimit_kbps"] = json!(limit);
    }
    let vol_id = b.item(
      address.clone(),
      Layer::Volume,
      Action::Update,
      Some(json!({ "server": from, "dir": data_dir })),
      Some(after_vol),
      vec![Impact::Downtime],
      format!(
        "迁移 {data_dir} 从 {from} 到 {}（迁移期间任务暂停触发）",
        req.to
      ),
    );
    let cfg_id = b.item(
      address.clone(),
      Layer::Config,
      Action::Update,
      Some(json!(&redacted_current)),
      Some(json!(&redacted_next)),
      vec![],
      format!(
        "切换脚本任务 {} 的执行服务器 {from} → {}",
        req.task, req.to
      ),
    );
    b.warnings.push(format!(
      "迁移后 {from} 上的 /srv/{TASK_DATA_PREFIX}{} 保留 {keep_days} 天，之后自动删除（期间迁回 {from} 就不删）",
      req.task
    ));
    b.step(
      vec![vol_id, cfg_id],
      format!(
        "迁移定时任务 {} 的 /data 并切换服务器 {from} → {}",
        req.task, req.to
      ),
      Step::TaskMove {
        task: req.task.clone(),
        from,
        to: req.to,
        migrate_data: true,
        bwlimit_kbps,
        explicit_bwlimit,
        spec: stored_spec,
        expected_version: version,
        expected_created_at: created_at,
      },
    );
  } else {
    let cfg_id = b.item(
      address.clone(),
      Layer::Config,
      Action::Update,
      Some(json!(&redacted_current)),
      Some(json!(&redacted_next)),
      vec![Impact::DataLoss],
      format!(
        "切换脚本任务 {} 的执行服务器 {from} → {}（不迁移 /data，旧数据留在 {from} 并在 {keep_days} 天后自动清理）",
        req.task, req.to
      ),
    );
    b.warnings.push(format!(
      "本次跳过迁移 /data；{from} 上的 /srv/{TASK_DATA_PREFIX}{} 保留 {keep_days} 天，之后自动删除（期间迁回 {from} 就不删）",
      req.task
    ));
    b.step(
      vec![cfg_id],
      format!(
        "切换定时任务 {} 的服务器 {from} → {}（不迁移 /data）",
        req.task, req.to
      ),
      Step::TaskMove {
        task: req.task.clone(),
        from,
        to: req.to,
        migrate_data: false,
        bwlimit_kbps: None,
        explicit_bwlimit: false,
        spec: stored_spec,
        expected_version: version,
        expected_created_at: created_at,
      },
    );
  }

  let mut planned = planner::finish_plan(
    &snap,
    &snap.world,
    b,
    vec![],
    BTreeSet::new(),
    req.note.as_deref(),
  );
  planned.plan.base_versions.insert(address, version);
  Ok(planned)
}

/// 在 apply 事务内再次核对任务状态与两端 agent 能力。
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_apply_in_tx(
  state: &AppState,
  c: &rusqlite::Connection,
  task: &str,
  from: &str,
  to: &str,
  migrate_data: bool,
  expected_version: u64,
  expected_created_at: i64,
) -> Result<(), ApiError> {
  let Some((spec, version, created_at)) =
    super::load_one_with_version_in(c, task)?
  else {
    return Err(task_stale(task));
  };
  if !matches!(spec.how, TaskKind::Script { .. })
    || spec.server != from
    || version != expected_version
    || created_at != expected_created_at
  {
    return Err(task_stale(task));
  }
  if migrate_data {
    state.hub.require_task_data_sync(from)?;
    state.hub.require_task_data_sync(to)?;
  }
  Ok(())
}

async fn sync_task_data(
  state: &AppState,
  task: &str,
  (from, to): (&str, &str),
  (source_ip, target_ip): (&str, &str),
  bwlimit_kbps: Option<u32>,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let password = crate::migrate::one_time_password();
  let serve_cancel = cancel.child_token();
  let work_cancel = cancel.child_token();
  let (ready_tx, ready_rx) = oneshot::channel::<u16>();
  let ready = Arc::new(Mutex::new(Some(ready_tx)));
  let serve_progress: ProgressFn = {
    let progress = progress.clone();
    let to = to.to_string();
    let task = task.to_string();
    Arc::new(move |line: String| {
      if let Some(backup) = line.strip_prefix(SYNC_BACKUP) {
        progress(format!(
          "目标机原有 /srv/{TASK_DATA_PREFIX}{task}/data 非空，已改名保留到 {backup}"
        ));
      } else if let Some(port) =
        line.strip_prefix(SYNC_READY).and_then(|p| p.parse().ok())
      {
        if let Some(tx) =
          ready.lock().unwrap_or_else(|p| p.into_inner()).take()
        {
          let _ = tx.send(port);
        }
        progress(format!("{to} 上的接收端已就绪"));
      } else {
        progress(format!("[{to}] {line}"));
      }
    })
  };

  let serve = async {
    let result = state
      .hub
      .call::<serde_json::Value>(
        to,
        AgentOp::SyncServe(SyncServe {
          service: task.to_string(),
          bind: target_ip.to_string(),
          allow: source_ip.to_string(),
          password: password.clone(),
          preserve_existing: true,
          kind: SyncKind::TaskData,
          require_empty: false,
        }),
        SERVE_TIMEOUT,
        Some(serve_progress),
        &serve_cancel,
      )
      .await;
    if !serve_cancel.is_cancelled() {
      work_cancel.cancel();
    }
    result
  };

  let work = async {
    let port = tokio::select! {
      ready = ready_rx => ready.map_err(|_| ApiError::new(
        ErrorCode::AgentFailed,
        format!("{to} 上的 rsync 接收端没有启动"),
      ))?,
      _ = tokio::time::sleep(READY_TIMEOUT) => return Err(ApiError::new(
        ErrorCode::Timeout,
        format!("{to} 上的 rsync 接收端 {} 秒内没有就绪", READY_TIMEOUT.as_secs()),
      )),
      _ = work_cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
    };
    progress(format!(
      "同步 /srv/{TASK_DATA_PREFIX}{task}/data：{from} → {to}"
    ));
    let pushed: TaskPushed = state
      .hub
      .call(
        from,
        AgentOp::SyncPush(SyncPush {
          service: task.to_string(),
          host: target_ip.to_string(),
          port,
          password: password.clone(),
          pass: SyncPass::Final,
          kind: SyncKind::TaskData,
          bwlimit_kbps,
        }),
        PUSH_TIMEOUT,
        Some(progress.clone()),
        &work_cancel,
      )
      .await?;
    if !pushed.synced {
      return Err(ApiError::new(
        ErrorCode::AgentFailed,
        "源数据没有同步，中止迁移",
      ));
    }
    if pushed.source_missing {
      progress("源机尚无 /data 目录，跳过数据传输".into());
    }
    Ok(())
  };
  let work = async {
    let result = work.await;
    serve_cancel.cancel();
    result
  };
  let (result, served) = tokio::join!(work, serve);
  match (result, served) {
    (_, Err(e)) if e.code != ErrorCode::Cancelled => Err(e),
    (result, _) => result,
  }
}

/// 执行 `Step::TaskMove`：仅在数据同步完整完成后才在单个事务内切机。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute(
  state: &AppState,
  net: &Net,
  (task, from, to): (&str, &str, &str),
  (migrate_data, bwlimit_kbps, explicit_bwlimit): (
    bool,
    Option<u32>,
    bool,
  ),
  spec_override: Option<&TaskSpec>,
  (expected_version, expected_created_at): (u64, i64),
  progress: ProgressFn,
  cancel: &CancellationToken,
  already_guarded: bool,
) -> Result<(), ApiError> {
  let _run_guard = if already_guarded {
    None
  } else {
    Some(
      super::RunGuard::acquire_for(task, "任务正在迁移中")
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::Busy,
            format!("任务 {task} 正在运行，请等待结束或取消后再迁移"),
          )
        })?,
    )
  };
  {
    let task_name = task.to_string();
    let from_srv = from.to_string();
    state
      .db
      .call(move |c| {
        let Some((spec, ver, created_at)) =
          super::load_one_with_version_in(c, &task_name)?
        else {
          return Err(task_stale(&task_name));
        };
        if !matches!(spec.how, TaskKind::Script { .. })
          || spec.server != from_srv
          || ver != expected_version
          || created_at != expected_created_at
        {
          return Err(task_stale(&task_name));
        }
        Ok(())
      })
      .await?;
  }

  if migrate_data {
    state.hub.require_task_data_sync(from)?;
    state.hub.require_task_data_sync(to)?;
    if explicit_bwlimit
      && crate::migrate::requires_limit_support(bwlimit_kbps)
    {
      state.hub.require_migrate_v2(from)?;
      state.hub.require_migrate_v2(to)?;
    }
    let source_ip = crate::migrate::private_ip(net, from)?;
    let target_ip = crate::migrate::private_ip(net, to)?;
    check_task_space(state, task, (from, to), cancel).await?;
    let bwlimit = if bwlimit_kbps.is_some()
      && !state.hub.supports_migrate_v2(from)
    {
      progress(format!(
        "服务器 {from} 的 agent 版本旧，跳过迁移限速；先 wharf ops upgrade"
      ));
      None
    } else {
      bwlimit_kbps
    };
    sync_task_data(
      state,
      task,
      (from, to),
      (&source_ip, &target_ip),
      bwlimit,
      progress.clone(),
      cancel,
    )
    .await?;
  }

  let task_name = task.to_string();
  let from_srv = from.to_string();
  let to_srv = to.to_string();
  let spec_override = spec_override.cloned();
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let Some((old, version, created_at)) =
        super::load_one_with_version_in(&tx, &task_name)?
      else {
        return Err(task_stale(&task_name));
      };
      if !matches!(old.how, TaskKind::Script { .. })
        || old.server != from_srv
        || version != expected_version
        || created_at != expected_created_at
      {
        return Err(task_stale(&task_name));
      }
      let next = normalize_candidate_spec(
        &task_name,
        &to_srv,
        &old,
        spec_override,
      )?;
      if super::data_backup::script_backup(&next)
        .is_some_and(|b| b.to == to_srv)
      {
        return Err(
          ApiError::invalid(
            "备份目标服务器不能与任务执行服务器相同",
          )
          .with_hint("请先修改备份目标服务器或关闭备份"),
        );
      }
      crate::task_runtimes::validate_task(&tx, &next.how)?;
      crate::secret_policy::validate_task_restrictions(
        &task_name,
        &next.how,
        &crate::secret_restrictions::load(&tx)?,
      )?;
      if let Some(token) = super::task_token(&next) {
        let rows = super::load_rows(&tx)?;
        let used = rows.iter().any(|(n, other, _)| {
          n != &task_name && super::task_token(other) == Some(token)
        });
        super::validate_task_token(
          token,
          super::task_token(&old),
          used,
        )?;
      }
      let text = serde_json::to_string(&next).map_err(db::json_err)?;
      let changed = tx
        .execute(
          "UPDATE tasks SET spec = ?2, updated_at = ?3, version = version + 1 WHERE name = ?1 AND version = ?4 AND created_at = ?5",
          params![
            task_name,
            text,
            now_ms(),
            expected_version,
            expected_created_at
          ],
        )
        .map_err(sql_err)?;
      if changed != 1 {
        return Err(task_stale(&task_name));
      }
      let prefixed = format!("{TASK_DATA_PREFIX}{task_name}");
      tx.execute(
        "DELETE FROM cleanups WHERE service = ?1 AND server = ?2",
        params![prefixed, to_srv],
      )
      .map_err(sql_err)?;
      crate::jobs::schedule_cleanup(&tx, &prefixed, &from_srv, None)?;
      if !next.enabled || !next.notify {
        db::set_setting(&tx, &super::task_notice_key(&task_name), None)?;
      }
      if !next.notify_on_change {
        db::set_setting(
          &tx,
          &super::task_output_hash_key(&task_name),
          None,
        )?;
      }
      tx.commit().map_err(sql_err)?;
      super::index_hooks(&super::load_rows(c)?);
      Ok(())
    })
    .await?;

  crate::log_redact::refresh(&state.db).await;
  progress(format!(
    "已将脚本任务 {task} 切换到 {to}；{from} 上的旧数据将按保留期清理"
  ));
  Ok(())
}

#[cfg(test)]
#[path = "data_move_tests.rs"]
mod tests;
