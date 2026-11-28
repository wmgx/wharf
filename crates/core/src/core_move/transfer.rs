use std::{
  net::{IpAddr, SocketAddr},
  sync::{Arc, Mutex},
  time::Duration,
};

use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    AgentOp, CoreMoveFetchJob, CoreMoveFetchResult, SYNC_READY,
    SyncKind, SyncPass, SyncPush, SyncServe,
  },
};

use super::{Bundle, PendingCoreMove, random};
use crate::{hub::ProgressFn, state::AppState};

const DEFAULT_LIMIT_SECS: u64 = 900;

pub(super) async fn fetch(
  s: &Arc<AppState>,
  pending: &PendingCoreMove,
  bundle: &Bundle,
  target_conn: u64,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let to = &pending.status.to;
  let limit = Duration::from_secs(
    pending
      .plan
      .transfer_timeout_secs
      .unwrap_or(DEFAULT_LIMIT_SECS),
  );
  let deadline = tokio::time::Instant::now() + limit;
  let progress: ProgressFn = {
    let s = s.clone();
    Arc::new(move |line| {
      *s.core_move
        .progress
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(line);
    })
  };
  let mut direct_ok = false;
  if pending.plan.transfer != "core-http" {
    let budget = if pending.plan.transfer == "direct" {
      limit
    } else {
      limit.min(Duration::from_secs(90))
    };
    let direct_cancel = cancel.child_token();
    let _cancel = direct_cancel.clone().drop_guard();
    let result = tokio::time::timeout(
      budget,
      direct(s, pending, bundle, budget, &progress, &direct_cancel),
    )
    .await
    .unwrap_or_else(|_| {
      Err(ApiError::new(ErrorCode::Timeout, "搬迁加密包直连传输超时"))
    });
    direct_ok = result.is_ok();
    if pending.plan.transfer == "direct" {
      result?;
    }
  }
  let remaining =
    deadline.saturating_duration_since(tokio::time::Instant::now());
  if remaining.is_zero() {
    return Err(ApiError::new(ErrorCode::Timeout, "搬迁传输超时"));
  }
  let result: CoreMoveFetchResult = s
    .hub
    .call_bound(
      (to, target_conn),
      AgentOp::CoreMoveFetch(CoreMoveFetchJob {
        local_source: None,
        verify_only: direct_ok,
        transfer_timeout_secs: Some(remaining.as_secs().max(1)),
        bwlimit_kbps: pending.plan.bwlimit_kbps,
        move_id: bundle.move_id.clone(),
        sha256: bundle.sha256.clone(),
        size_bytes: bundle.size,
        token: bundle.token.clone(),
      }),
      remaining,
      Some(progress),
      cancel,
    )
    .await?;
  if result.sha256 != bundle.sha256
    || result.bytes_written != bundle.size
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "目标机加密包校验结果不匹配",
    ));
  }
  Ok(())
}

async fn direct(
  s: &AppState,
  pending: &PendingCoreMove,
  bundle: &Bundle,
  limit: Duration,
  progress: &ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let from = &pending.status.from;
  let to = &pending.status.to;
  let (Some(from_ip), Some(to_ip)) =
    (net.private.get(from), net.private.get(to))
  else {
    return Err(ApiError::invalid(
      "直连搬迁需要源机和目标机都有内网地址",
    ));
  };
  let Some(listen) = s.core_move.listen else {
    return Err(ApiError::internal("无法读取源控制面的监听地址"));
  };
  let ip = match listen.ip() {
    IpAddr::V4(ip) if ip.is_unspecified() => {
      IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }
    IpAddr::V6(ip) if ip.is_unspecified() => {
      IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    }
    ip => ip,
  };
  let _: CoreMoveFetchResult = s
    .hub
    .call(
      from,
      AgentOp::CoreMoveFetch(CoreMoveFetchJob {
        local_source: Some(SocketAddr::new(ip, listen.port())),
        verify_only: false,
        transfer_timeout_secs: Some(limit.as_secs()),
        bwlimit_kbps: None,
        move_id: bundle.move_id.clone(),
        sha256: bundle.sha256.clone(),
        size_bytes: bundle.size,
        token: bundle.token.clone(),
      }),
      limit,
      None,
      cancel,
    )
    .await?;

  let (send, receive) = oneshot::channel();
  let send = Mutex::new(Some(send));
  let ready: ProgressFn = Arc::new(move |line| {
    if let Some(port) = line
      .strip_prefix(SYNC_READY)
      .and_then(|v| v.parse::<u16>().ok())
      && let Some(send) =
        send.lock().unwrap_or_else(|e| e.into_inner()).take()
    {
      let _ = send.send(port);
    }
  });
  let password = wharf_api_types::agent::OneTimeSecret(random()?);
  let serving = cancel.child_token();
  let _cancel = serving.clone().drop_guard();
  let receive_job = AgentOp::SyncServe(SyncServe {
    service: bundle.move_id.clone(),
    bind: to_ip.ip.clone(),
    allow: from_ip.ip.clone(),
    password: password.clone(),
    preserve_existing: false,
    require_empty: false,
    kind: SyncKind::CoreMovePackage,
  });
  let serve = s.hub.call::<serde_json::Value>(
    to,
    receive_job,
    limit,
    Some(ready),
    &serving,
  );
  let send_job = async {
    let port = tokio::time::timeout(Duration::from_secs(20), receive)
      .await
      .map_err(|_| {
        ApiError::new(
          ErrorCode::Timeout,
          "等待目标机直连接收端启动超时",
        )
      })?
      .map_err(|_| {
        ApiError::new(
          ErrorCode::AgentFailed,
          "未收到目标机直连接收端口",
        )
      })?;
    let result: serde_json::Value = s
      .hub
      .call(
        from,
        AgentOp::SyncPush(SyncPush {
          service: bundle.move_id.clone(),
          host: to_ip.ip.clone(),
          port,
          password,
          pass: SyncPass::Final,
          kind: SyncKind::CoreMovePackage,
          bwlimit_kbps: pending.plan.bwlimit_kbps,
        }),
        limit,
        Some(progress.clone()),
        cancel,
      )
      .await?;
    if result["synced"] != true {
      return Err(ApiError::new(
        ErrorCode::AgentFailed,
        "目标机未收到完整加密包",
      ));
    }
    Ok(())
  };
  tokio::pin!(serve, send_job);
  tokio::select! {
    result = &mut serve => result.and_then(|_| {
      Err(ApiError::new(ErrorCode::AgentFailed, "目标机直连接收端提前退出"))
    }),
    result = &mut send_job => {
      serving.cancel();
      let _ = serve.await;
      result
    }
  }
}
