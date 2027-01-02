//! 控制面主密钥（`secrets.key`）在线轮换 HTTP API、写闸门编排与旧主密钥定时清理。

use std::{
  fs,
  io::ErrorKind,
  net::SocketAddr,
  path::Path,
  sync::{Arc, atomic::Ordering},
};

use axum::{
  Extension, Json,
  extract::{ConnectInfo, State},
  http::HeaderMap,
};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{
    AuditEntry, CoreRekeyPurgeRequest, CoreRekeyPurgeResult,
    CoreRekeyRequest, CoreRekeyResult, CoreRekeyStatusView, Perm,
  },
};

use crate::{
  api::{ApiResult, AppError},
  audit::AuditSlot,
  auth::Auth,
  db::{self, RekeyParams},
  locks::LockSpec,
  state::AppState,
};

const DEFAULT_KEEP_PREV_HOURS: u16 = 168;
const MAX_KEEP_PREV_HOURS: u16 = 720;
const CONFIRM_REKEY: &str = "core/rekey";
const CONFIRM_PURGE_PREV: &str = "core/rekey/purge-prev";
const REKEY_PAUSE_REASON: &str = "控制面正在轮换主密钥";
const PURGE_PREV_PAUSE_REASON: &str = "控制面正在清理旧主密钥";
const REKEY_FREEZE_REASON: &str =
  "主密钥轮换落盘异常，写入已冻结，请检查磁盘并重启控制面";

/// 检查数据目录中是否存在未完成的 `secrets.key.next`（包括悬空符号链接）。
pub(crate) fn has_pending_rekey_file(data_dir: &Path) -> bool {
  let path = data_dir.join(db::CREDENTIALS_KEY_NEXT_FILE);
  !matches!(
    fs::symlink_metadata(path),
    Err(e) if e.kind() == ErrorKind::NotFound
  )
}

/// 供备份、导出、快照在读取 `secrets.key` 前调用，杜绝产出错配备份包。
pub(crate) fn reject_if_pending_rekey(
  data_dir: &Path,
) -> Result<(), ApiError> {
  if has_pending_rekey_file(data_dir) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "检测到未完成的主密钥轮换文件 secrets.key.next，已拒绝执行该操作",
      )
      .with_hint("请检查磁盘并重启控制面完成恢复后再试"),
    );
  }
  Ok(())
}

fn require_sealed_or_local(
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  peer: SocketAddr,
  headers: &HeaderMap,
) -> Result<(), AppError> {
  if sealed.is_some()
    || crate::source_trust::is_direct_local(peer.ip(), headers)
  {
    return Ok(());
  }
  Err(
    ApiError::new(
      ErrorCode::Forbidden,
      "轮换或清理控制面主密钥必须使用加密通道或本机回环",
    )
    .into(),
  )
}

fn require_rekey_auth(
  auth: &Auth,
  action: &str,
) -> Result<(), AppError> {
  auth.require(Perm::Admin)?;
  auth.require(Perm::Confirm)?;
  if let Some(allowed) = &auth.services {
    return Err(
      crate::token_scope::forbidden(
        &auth.name,
        allowed,
        &format!("；不能{action}"),
      )
      .into(),
    );
  }
  Ok(())
}

/// `GET /api/core/rekey`：查看当前主密钥指纹、上次轮换时间与旧密钥保留状态。
pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<CoreRekeyStatusView> {
  auth.require(Perm::Read)?;
  if let Some(allowed) = &auth.services {
    return Err(
      crate::token_scope::forbidden(
        &auth.name,
        allowed,
        "；不能查看控制面主密钥状态",
      )
      .into(),
    );
  }
  let current_fp = s.db.key_fingerprint().await?;
  let data_dir = s.data_dir.clone();
  let view = s
    .db
    .call(move |c| {
      let last_rotated_at = db::setting(c, db::REKEY_AT_SETTING)?
        .and_then(|v| v.parse::<i64>().ok())
        .map(db::to_time);
      let mut previous_key_fingerprint =
        db::setting(c, db::PREV_FINGERPRINT_SETTING)?;
      let mut previous_expires_at =
        db::setting(c, db::PREV_EXPIRES_AT_SETTING)?
          .and_then(|v| v.parse::<i64>().ok())
          .map(db::to_time);
      let backup_configured =
        crate::core_backup::target(c)?.is_some();

      let prev_path = data_dir.join(db::CREDENTIALS_KEY_PREV_FILE);
      let has_previous_key =
        match db::read_regular_key_file(&prev_path) {
          Ok(db::KeyFileRead::Valid(prev)) => {
            if previous_key_fingerprint.is_none() {
              previous_key_fingerprint = Some(prev.fingerprint());
            }
            true
          }
          Ok(db::KeyFileRead::Missing) => false,
          _ => true,
        };
      if !has_previous_key {
        previous_key_fingerprint = None;
        previous_expires_at = None;
      }
      let old_key_snapshots =
        crate::db_snapshot::count_mismatched_key_snapshots(
          &data_dir,
          &current_fp,
        )?;
      Ok(CoreRekeyStatusView {
        key_fingerprint: current_fp,
        last_rotated_at,
        has_previous_key,
        previous_key_fingerprint,
        previous_expires_at,
        old_key_snapshots,
        backup_configured,
      })
    })
    .await?;
  Ok(Json(view))
}

/// `POST /api/core/rekey`：在线轮换控制面主密钥（`secrets.key`）。
pub async fn rekey(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Extension(audit): Extension<AuditSlot>,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<CoreRekeyRequest>,
) -> ApiResult<CoreRekeyResult> {
  rekey_inner(
    s,
    auth,
    peer,
    headers,
    audit,
    sealed,
    req,
    #[cfg(test)]
    None,
    #[cfg(test)]
    None,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn rekey_inner(
  s: Arc<AppState>,
  auth: Auth,
  peer: SocketAddr,
  headers: HeaderMap,
  audit: AuditSlot,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  req: CoreRekeyRequest,
  #[cfg(test)] fault: Option<db::RekeyFault>,
  #[cfg(test)] pause_hook: Option<db::RekeyPauseHook>,
) -> ApiResult<CoreRekeyResult> {
  require_rekey_auth(&auth, "轮换控制面主密钥")?;
  require_sealed_or_local(sealed, peer, &headers)?;

  let keep_prev_hours =
    req.keep_prev_hours.unwrap_or(DEFAULT_KEEP_PREV_HOURS);
  if keep_prev_hours > MAX_KEEP_PREV_HOURS {
    return Err(
      ApiError::invalid("旧主密钥保留时长须在 0 到 720 小时之间")
        .into(),
    );
  }

  if req.confirm != CONFIRM_REKEY {
    return Err(
      ApiError::new(
        ErrorCode::ConfirmRequired,
        "轮换控制面主密钥将重加密库内全部凭据并替换 secrets.key，需要明确确认",
      )
      .with_hint(
        "确认无误后执行：wharf ops core rekey --confirm core/rekey",
      )
      .into(),
    );
  }

  // Q1=A：必须校验管理员登录密码；未设置管理员密码时拒绝并提示先设置，绝不放行。
  let password = req
    .password
    .map(|secret| secret.0)
    .filter(|p| !p.is_empty())
    .ok_or_else(|| {
      ApiError::new(
        ErrorCode::Unauthorized,
        "轮换控制面主密钥必须提供管理员登录密码",
      )
      .with_hint(
        "在终端交互输入，或通过 --password-file 传入密码文件",
      )
    })?;
  if password.len() > 64 * 1024
    || password.contains(['\r', '\n', '\0'])
  {
    return Err(ApiError::invalid("管理员登录密码格式不合法").into());
  }
  let source_key =
    crate::core_backup::password_source(peer, &headers)?;
  let request_source = crate::login::source(peer.ip(), &headers);
  let (_, password_hash) =
    crate::login::admin(&s.db).await?.ok_or_else(|| {
      ApiError::new(
        ErrorCode::Conflict,
        "尚未设置管理员登录密码，无法轮换控制面主密钥",
      )
      .with_hint(
        "请先初始化管理员账号并设置登录密码后再执行主密钥轮换",
      )
    })?;
  crate::core_backup::verify_backup_password(
    &s,
    &auth,
    &audit,
    &source_key,
    request_source.clone(),
    password,
    password_hash,
  )
  .await?;

  let skip_snapshot = req.skip_snapshot;
  let actor_name = auth.name;
  // 从拿锁到设置冻结、释放闸门、补审计、发回执全部放入独立 tokio 任务执行，
  // 防止客户端断开导致 handler future 被丢弃时提前释放锁或漏设冻结。
  let task = tokio::spawn(async move {
    if s.core_move.writes_locked_until_restart() {
      return Err(s.core_move.busy_error());
    }
    if s.core_move.frozen() || s.core_move.is_takeover() {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在搬迁，禁止轮换主密钥",
      ));
    }
    let Some(move_op) = s.core_move.try_lock_operation() else {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在执行搬迁操作，禁止轮换主密钥",
      ));
    };
    let global_lock =
      s.locks.acquire(LockSpec::Global, "轮换控制面主密钥")?;
    let Ok(key_op) = s.key.operation.try_lock() else {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在执行密钥或备份操作，请稍后重试",
      ));
    };
    if s.runs.active_count() > 0 {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "存在正在运行的执行任务，禁止轮换主密钥",
      ));
    }
    check_db_preconditions(&s).await?;

    let write_pause =
      s.core_move.pause_writes(REKEY_PAUSE_REASON).await?;

    // 排空在途写请求后再次复核无搬迁与运行任务，关闭竞态窗口。
    if s.core_move.frozen() || s.core_move.is_takeover() {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在搬迁，禁止轮换主密钥",
      ));
    }
    if s.runs.active_count() > 0 {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "存在正在运行的执行任务，禁止轮换主密钥",
      ));
    }

    let params = RekeyParams {
      data_dir: s.data_dir.clone(),
      keep_prev_hours,
      skip_snapshot,
      actor: actor_name.clone(),
      source: Some(request_source.clone()),
      #[cfg(test)]
      fault,
      #[cfg(test)]
      pause_hook,
    };

    let outcome = match s.db.rekey_with_snapshot(params).await {
      Ok(outcome) => outcome,
      Err(rekey_err) => {
        if rekey_err.freeze_until_restart {
          s.core_move.lock_writes_until_restart(REKEY_FREEZE_REASON);
          s.safe_mode.store(true, Ordering::Release);
          audit.skip_record();
        }
        return Err(rekey_err.error);
      }
    };

    // 成功审计已在 Step 3 随重加密事务原子落库，跳过中间件重复记录。
    audit.skip_record();

    if skip_snapshot {
      let detail =
        "跳过数据库热快照执行 轮换控制面主密钥前".to_string();
      let _ = crate::audit::insert(
        &s,
        AuditEntry {
          id: 0,
          at: db::now_ms(),
          kind: "api".into(),
          actor: actor_name.clone(),
          method: "snapshot_skip".into(),
          path: "rekey".into(),
          status: None,
          duration_ms: None,
          detail: Some(detail),
          source: Some(request_source.clone()),
        },
      )
      .await;
    }

    let backup_configured = s
      .db
      .call(|c| Ok(crate::core_backup::target(c)?.is_some()))
      .await
      .unwrap_or(false);

    // 先释放全部写闸门与互斥锁，再发送异步安全回执通知。
    drop(write_pause);
    drop(key_op);
    drop(global_lock);
    drop(move_op);

    let total = outcome.counts.total();
    if skip_snapshot {
      crate::security_receipt::send(
        &s,
        &actor_name,
        &request_source,
        "跳过数据库热快照执行 轮换控制面主密钥前".into(),
      )
      .await;
    }
    crate::security_receipt::send(
      &s,
      &actor_name,
      &request_source,
      format!(
        "在线轮换控制面主密钥：{} → {}（重加密 {} 条）",
        outcome.old_key_fingerprint,
        outcome.new_key_fingerprint,
        total
      ),
    )
    .await;

    let mut next_steps = Vec::new();
    if backup_configured {
      next_steps.push(
        "立即同步一份新主密钥下的异地控制面备份：wharf data backup core --run"
          .into(),
      );
    } else {
      next_steps.push(
        "建议导出新主密钥下的控制面灾备包或配置异地备份：wharf data backup core --export"
          .into(),
      );
    }
    if outcome.prev_expires_at_ms.is_some() {
      next_steps.push(
        "确认正常或怀疑旧密钥泄露时，可立即销毁旧主密钥：wharf ops core rekey --purge-prev --confirm core/rekey/purge-prev"
          .into(),
      );
    }
    next_steps
      .push("无需重启控制面，可执行 wharf plan 确认零漂移".into());

    Ok::<_, ApiError>(CoreRekeyResult {
      old_key_fingerprint: outcome.old_key_fingerprint,
      new_key_fingerprint: outcome.new_key_fingerprint,
      rotated_at: db::to_time(outcome.rotated_at_ms),
      snapshot_id: outcome.snapshot_id,
      reencrypted: outcome.counts,
      total_reencrypted: total,
      prev_expires_at: outcome.prev_expires_at_ms.map(db::to_time),
      backup_configured,
      next_steps,
    })
  });

  let result = task.await.map_err(|_| {
    ApiError::internal("主密钥轮换后台任务异常退出")
  })??;
  Ok(Json(result))
}

/// `POST /api/core/rekey/purge-prev`：立即清零并删除 `secrets.key.prev`，可选同步删除旧指纹热快照。
pub async fn purge_prev(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Extension(audit): Extension<AuditSlot>,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<CoreRekeyPurgeRequest>,
) -> ApiResult<CoreRekeyPurgeResult> {
  require_rekey_auth(&auth, "销毁旧控制面主密钥")?;
  require_sealed_or_local(sealed, peer, &headers)?;

  if req.confirm != CONFIRM_PURGE_PREV {
    return Err(
      ApiError::new(
        ErrorCode::ConfirmRequired,
        "销毁旧主密钥（secrets.key.prev）后将无法用旧密钥离线恢复轮换前热快照，需要明确确认",
      )
      .with_hint(
        "确认无误后执行：wharf ops core rekey --purge-prev --confirm core/rekey/purge-prev",
      )
      .into(),
    );
  }

  let actor_name = auth.name;
  let source = crate::login::source(peer.ip(), &headers);
  let prune_old_snapshots = req.prune_old_snapshots;
  // 同样放入独立 tokio 任务持有锁与写闸门，避免客户端断开提前释放锁或漏写审计与回执。
  let task = tokio::spawn(async move {
    if s.core_move.writes_locked_until_restart() {
      return Err(s.core_move.busy_error());
    }
    if s.core_move.frozen() || s.core_move.is_takeover() {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在搬迁，禁止清理旧主密钥",
      ));
    }
    // 与 rekey_inner 严格保持相同加锁顺序：operation -> Global -> key.operation -> pause_writes。
    let Some(move_op) = s.core_move.try_lock_operation() else {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在执行搬迁操作，禁止清理旧主密钥",
      ));
    };
    let global_lock =
      s.locks.acquire(LockSpec::Global, "清理旧控制面主密钥")?;
    let Ok(key_op) = s.key.operation.try_lock() else {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在执行密钥或备份操作，请稍后重试",
      ));
    };
    let write_pause =
      s.core_move.pause_writes(PURGE_PREV_PAUSE_REASON).await?;
    if s.core_move.frozen() || s.core_move.is_takeover() {
      return Err(ApiError::new(
        ErrorCode::Busy,
        "控制面正在搬迁，禁止清理旧主密钥",
      ));
    }

    let removed_prev_key =
      s.db.purge_prev_key_file(s.data_dir.clone()).await?;
    let removed_snapshots = if prune_old_snapshots {
      let current_fp = s.db.key_fingerprint().await?;
      let data_dir = s.data_dir.clone();
      tokio::task::spawn_blocking(move || {
        crate::db_snapshot::prune_mismatched_key_snapshots(
          &data_dir,
          &current_fp,
        )
      })
      .await
      .map_err(|e| {
        ApiError::internal(format!("清理旧热快照任务失败：{e}"))
      })??
    } else {
      Vec::new()
    };

    drop(write_pause);
    drop(key_op);
    drop(global_lock);
    drop(move_op);

    audit.skip_record();
    let detail = format!(
      "清理旧主密钥副本（removed_prev_key={}，清理旧热快照 {} 份）",
      removed_prev_key,
      removed_snapshots.len()
    );
    let _ = crate::audit::insert(
      &s,
      AuditEntry {
        id: 0,
        at: db::now_ms(),
        kind: "api".into(),
        actor: actor_name.clone(),
        method: "POST".into(),
        path: "/api/core/rekey/purge-prev".into(),
        status: Some(200),
        duration_ms: None,
        detail: Some(detail),
        source: Some(source.clone()),
      },
    )
    .await;

    if removed_prev_key || !removed_snapshots.is_empty() {
      crate::security_receipt::send(
        &s,
        &actor_name,
        &source,
        format!(
          "销毁控制面旧主密钥副本（已删旧密钥：{}，清理旧热快照 {} 份）",
          if removed_prev_key { "是" } else { "否" },
          removed_snapshots.len()
        ),
      )
      .await;
    }

    Ok::<_, ApiError>(CoreRekeyPurgeResult {
      removed_prev_key,
      removed_snapshots,
    })
  });

  let result = task.await.map_err(|_| {
    ApiError::internal("清理旧主密钥后台任务异常退出")
  })??;
  Ok(Json(result))
}

/// 供 `jobs.rs` 10 分钟定时维护循环调用（已在 `background_write` 内），到期按 §5.4 #8 守卫清理 `.prev`。
pub(crate) async fn cleanup_expired_prev(
  state: &AppState,
) -> Result<bool, ApiError> {
  if state.core_move.frozen()
    || state.core_move.writes_locked_until_restart()
  {
    return Ok(false);
  }
  let removed = state
    .db
    .cleanup_expired_prev_key(state.data_dir.clone(), db::now_ms())
    .await?;
  if removed {
    tracing::info!(
      "已自动清理到期的控制面旧主密钥副本 secrets.key.prev"
    );
  }
  Ok(removed)
}

async fn check_db_preconditions(
  s: &AppState,
) -> Result<(), ApiError> {
  s.db
    .call(|c| {
      if crate::pending::load(c)?.core_move.is_some() {
        return Err(ApiError::new(
          ErrorCode::Busy,
          "存在未完成的控制面搬迁，禁止轮换主密钥",
        ));
      }
      if db::setting(c, crate::armed_apply::ARMED_KEY)?.is_some() {
        return Err(ApiError::new(
          ErrorCode::Busy,
          "存在带保险执行确认倒计时，禁止轮换主密钥",
        ));
      }
      Ok(())
    })
    .await
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_resilience;
