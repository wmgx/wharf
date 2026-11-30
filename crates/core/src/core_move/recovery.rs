use super::*;

#[derive(Deserialize)]
pub struct UnfreezeRequest {
  pub(super) move_id: String,
  pub(super) fence_token: Option<OneTimeSecret>,
  pub(super) confirm: String,
}

pub async fn unfreeze(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  sealed: Option<Extension<crate::cli_tunnel::Sealed>>,
  Json(req): Json<UnfreezeRequest>,
) -> ApiResult<CoreMoveStatus> {
  require_move(&auth)?;
  require_sealed(sealed)?;
  auth.require(Perm::Confirm)?;
  let _operation = s.core_move.operation.lock().await;
  let emergency = req.fence_token.is_none();
  let target_fenced = emergency
    && req.confirm
      == format!("core-move/unfreeze/{}/target-fenced", req.move_id);
  if let Some(fence_token) = req.fence_token {
    source_fence(
      &s,
      &FenceRequest {
        move_id: req.move_id.clone(),
        fence_token,
        confirm: req.confirm,
      },
    )
    .await?;
  } else if !target_fenced
    && req.confirm != format!("core-move/unfreeze/{}", req.move_id)
  {
    return Err(
      ApiError::new(
        ErrorCode::ConfirmRequired,
        "紧急解冻需要确认搬迁 ID",
      )
      .with_hint(format!(
        "--confirm core-move/unfreeze/{}",
        req.move_id
      ))
      .into(),
    );
  }
  if target_fenced {
    let p = s
      .db
      .call(|c| Ok(crate::pending::load(c)?.core_move))
      .await?
      .filter(|p| {
        p.status.move_id == req.move_id
          && p.status.phase == "cutting_over"
      })
      .ok_or_else(|| {
        ApiError::new(ErrorCode::Conflict, "没有已切流且待恢复的搬迁")
      })?;
    if !s.core_move.frozen()
      || s.core_move.takeover
      || s.hub.is_online(&p.status.to)
    {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "应急解冻要求旧控制面正在冻结且目标 agent 离线",
        )
        .into(),
      );
    }
    cutover::switch_tunnels(&s, &p, true, &CancellationToken::new())
      .await?;
    let mut p = p;
    p.status.phase = "rolled_back".into();
    persist_phase(&s, &p).await?;
  }
  let source = crate::login::source(peer.ip(), &headers);
  let status = thaw(
    &s,
    req.move_id,
    auth.name,
    Some(source),
    if target_fenced {
      "管理员确认目标已隔离后紧急解冻"
    } else if emergency {
      "管理员紧急解冻"
    } else {
      "管理员解冻"
    },
  )
  .await?;
  Ok(Json(status))
}

pub(super) async fn thaw(
  s: &Arc<AppState>,
  move_id: String,
  actor: String,
  source: Option<String>,
  reason: &str,
) -> Result<CoreMoveStatus, ApiError> {
  if !s.core_move.frozen() || s.core_move.takeover {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "此接口只能在冻结的旧控制面使用",
    ));
  }
  let _writes = s.core_move.drain_writes().await?;
  let state = s.clone();
  let detail = format!("控制面搬迁 {move_id}：{reason}");
  let status = s
    .db
    .call(move |c| {
      if db::setting(c, FENCE)?.as_deref() != Some(move_id.as_str()) {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "冻结的搬迁 ID 已变化",
        ));
      }
      let pending = crate::pending::load(c)?
        .core_move
        .filter(|p| p.status.move_id == move_id);
      if pending
        .as_ref()
        .is_some_and(|p| p.status.phase == "cutting_over")
      {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            "切流后必须确认旧控制面已经收回写入权，或确认目标已隔离",
          )
          .suggest("wharf ops core move --rollback")
          .with_hint(format!("确认目标核心已停止且无法自动启动后，可在旧机执行 wharf ops core unfreeze-move --move-id {move_id} --confirm core-move/unfreeze/{move_id}/target-fenced")),
        );
      }
      let previously_safe =
        pending.as_ref().is_none_or(|p| p.previously_safe);
      let mut status = pending.map_or_else(
        || CoreMoveStatus {
          move_id,
          ..Default::default()
        },
        |p| p.status,
      );
      with_fence_write(c, |c| {
        let tx = c.transaction().map_err(db::sql_err)?;
        db::set_setting(&tx, FENCE, None)?;
        db::set_setting(&tx, FENCE_EXPIRY, None)?;
        crate::pending::clear(&tx, KIND, TARGET)?;
        record_move(&tx, actor, "unfreeze", detail, source)?;
        tx.commit().map_err(db::sql_err)
      })?;
      query_only(c, false)?;
      state
        .core_move
        .progress
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
      state
        .core_move
        .download
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
      state
        .core_move
        .lock
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
      state.safe_mode.store(previously_safe, Ordering::Release);
      state.core_move.frozen.store(false, Ordering::Release);
      status.phase = "unfrozen".into();
      Ok(status)
    })
    .await?;
  recover_after_boot(s).await;
  if let Err(e) = s.db.migrate_credentials().await {
    tracing::warn!("解冻后迁移静态凭据失败：{}", e.message);
  }
  Ok(status)
}

pub(super) async fn recover_after_boot(s: &AppState) {
  if s.core_move.boot_frozen.swap(false, Ordering::AcqRel) {
    if let Err(error) = crate::apply::recover(s).await {
      tracing::warn!("解冻后恢复应用记录失败：{error}");
    }
    if let Err(error) = crate::shell::recover(s).await {
      tracing::warn!("解冻后恢复命令记录失败：{error}");
    }
    if let Err(error) = crate::tasks::recover(s).await {
      tracing::warn!("解冻后恢复任务记录失败：{error}");
    }
  }
}

pub(super) async fn expire_fence(
  s: &Arc<AppState>,
  now: i64,
) -> Result<(), ApiError> {
  if !s.core_move.frozen() || s.core_move.takeover {
    return Ok(());
  }
  let Ok(_operation) = s.core_move.operation.try_lock() else {
    return Ok(());
  };
  let expired = s
    .db
    .call(move |c| {
      let deadline = db::setting(c, FENCE_EXPIRY)?
        .and_then(|v| v.parse::<i64>().ok());
      if deadline.is_some_and(|deadline| deadline <= now) {
        db::setting(c, FENCE)
      } else {
        Ok(None)
      }
    })
    .await?;
  if let Some(move_id) = expired {
    thaw(s, move_id, "system".into(), None, "冻结超时自动解冻")
      .await?;
  }
  Ok(())
}

pub(crate) fn spawn_expiry(s: Arc<AppState>) {
  if s.core_move.takeover {
    return;
  }
  tokio::spawn(async move {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    loop {
      tick.tick().await;
      if let Err(e) = expire_fence(&s, db::now_ms()).await {
        tracing::warn!("控制面搬迁围栏超时检查失败：{}", e.message);
      }
    }
  });
}

pub(super) struct RestoredBundle {
  move_id: String,
  sha256: String,
  size: u64,
}

pub(super) fn restored_bundle(
  move_id: &str,
  meta: &str,
) -> Result<RestoredBundle, ApiError> {
  let (sha, size) = meta
    .split_once(':')
    .ok_or_else(|| ApiError::invalid("控制面搬迁包元数据无效"))?;
  let size = size.parse::<u64>().ok().filter(|size| *size > 0);
  let Some(size) = size.filter(|_| {
    sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit())
  }) else {
    return Err(ApiError::invalid("控制面搬迁包元数据无效"));
  };
  Ok(RestoredBundle {
    move_id: move_id.into(),
    sha256: sha.into(),
    size,
  })
}

pub(super) fn record_restored(
  c: &mut rusqlite::Connection,
  bundle: RestoredBundle,
) -> Result<(), ApiError> {
  let mut pending = crate::pending::load(c)?
    .core_move
    .filter(|p| p.status.move_id == bundle.move_id)
    .ok_or_else(|| {
      ApiError::not_found("搬迁快照缺少匹配的待处理记录")
    })?;
  if matches!(
    pending.status.phase.as_str(),
    "freezing"
      | "exporting"
      | "exported"
      | "transferring"
      | "restoring"
  ) || pending.status.phase.is_empty()
  {
    pending.status.phase = "staged".into();
    pending.bundle_sha256 = Some(bundle.sha256);
    pending.bundle_size = Some(bundle.size);
    pending.staged_container =
      std::fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|text| wharf_api_types::agent::container_id(&text));
    crate::pending::put_core_move(c, &bundle.move_id, &pending)?;
  }
  Ok(())
}
