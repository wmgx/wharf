//! 清理服务器上没在用的镜像和构建缓存，腾出磁盘。

use std::{sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{
    AgentCleanupEntry, AgentOp, CleanupKind, CleanupScanRequest,
    PruneRestoreResult,
  },
  host_ops::{PruneJob, PrunePreview, PruneScope},
  view::Perm,
};

use crate::{
  api::ApiResult, auth::Auth, db::now_ms, hub::ProgressFn,
  planner::Step, snapshot, state::AppState,
};

const PRUNE_TIMEOUT: Duration = Duration::from_secs(1200);
const PREVIEW_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_KEEP_DAYS: u32 = 3650;

#[derive(Deserialize, Default)]
pub struct PruneRequest {
  #[serde(default)]
  restore_days: Option<u32>,
  #[serde(default)]
  only: Option<PruneScope>,
  #[serde(default)]
  keep_days: Option<u32>,
  #[serde(default)]
  dry_run: bool,
}

#[derive(Deserialize, Default)]
pub struct PrunePreviewQuery {
  #[serde(default)]
  only: Option<PruneScope>,
  #[serde(default)]
  keep_days: Option<u32>,
  #[serde(default)]
  restore_days: Option<u32>,
}

fn validate_keep_days(
  keep_days: Option<u32>,
) -> Result<(), ApiError> {
  if let Some(days) = keep_days
    && days > MAX_KEEP_DAYS
  {
    return Err(ApiError::invalid(format!(
      "保留天数须在 0 到 {MAX_KEEP_DAYS} 之间"
    )));
  }
  Ok(())
}

async fn preview_inner(
  s: &AppState,
  name: &str,
  scope: PruneScope,
  keep_days: Option<u32>,
  restore_days: Option<u32>,
) -> Result<PrunePreview, ApiError> {
  validate_keep_days(keep_days)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(name) {
    return Err(crate::world::server_not_found(name));
  }
  let conn = s.hub.host_ops_v1_conn_id(name)?;
  let cancel = CancellationToken::new();
  let mut preview: PrunePreview = s
    .hub
    .call_bound(
      (name, conn),
      AgentOp::PruneV2(PruneJob {
        scope,
        keep_days,
        dry_run: true,
      }),
      PREVIEW_TIMEOUT,
      None,
      &cancel,
    )
    .await?;
  preview.server = name.to_string();
  if let Some(days) = restore_days {
    let cutoff = now_ms() - i64::from(days) * 86_400_000;
    match s
      .hub
      .call::<Vec<AgentCleanupEntry>>(
        name,
        AgentOp::CleanupScan(CleanupScanRequest::default()),
        PREVIEW_TIMEOUT,
        None,
        &cancel,
      )
      .await
    {
      Ok(entries) => {
        for entry in entries {
          if entry.kind != CleanupKind::RestoreBackup {
            continue;
          }
          if days > 0
            && entry.created_at.is_some_and(|at| at > cutoff)
          {
            continue;
          }
          preview.restore_count += 1;
          preview.restore_bytes = preview
            .restore_bytes
            .saturating_add(entry.size_bytes.unwrap_or(0));
        }
        preview.total_bytes = preview
          .image_bytes
          .saturating_add(preview.build_cache_bytes)
          .saturating_add(preview.restore_bytes);
      }
      Err(_) => {
        preview.warnings.push(
          "当前 agent 不支持预览恢复留底（--restore-days）".into(),
        );
      }
    }
  }
  Ok(preview)
}

/// `GET /api/servers/{name}/prune/preview`：只读预览可清理的镜像与构建缓存，不写库。
pub async fn preview(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<PrunePreviewQuery>,
) -> ApiResult<PrunePreview> {
  auth.require(Perm::Read)?;
  let result = preview_inner(
    &s,
    &name,
    q.only.unwrap_or_default(),
    q.keep_days,
    q.restore_days,
  )
  .await?;
  Ok(Json(result))
}

/// `POST /api/servers/{name}/prune`
pub async fn prune_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  body: Option<Json<PruneRequest>>,
) -> ApiResult<serde_json::Value> {
  auth.require(Perm::Admin)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let scope = req.only.unwrap_or_default();
  validate_keep_days(req.keep_days)?;
  if req.dry_run {
    let result = preview_inner(
      &s,
      &name,
      scope,
      req.keep_days,
      req.restore_days,
    )
    .await?;
    return Ok(Json(
      serde_json::to_value(result)
        .map_err(|e| ApiError::internal(e.to_string()))?,
    ));
  }
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(crate::world::server_not_found(&name).into());
  }
  if !s.hub.is_online(&name) {
    return Err(crate::hub::offline(&name).into());
  }
  if scope != PruneScope::All || req.keep_days.is_some() {
    s.hub.host_ops_v1_conn_id(&name)?;
  }
  if req.restore_days.is_some() {
    crate::backup::require_safe_backup(&s, &name)?;
  }
  let response = crate::apply::start_task_by(
    s.clone(),
    format!("清理 {name} 上没在用的镜像"),
    Step::Prune {
      server: name,
      restore_days: req.restore_days,
      scope: (scope != PruneScope::All).then_some(scope),
      keep_days: req.keep_days,
    },
    Some(crate::apply::format_actor(&auth)),
  )
  .await?;
  Ok(Json(
    serde_json::to_value(response)
      .map_err(|e| ApiError::internal(e.to_string()))?,
  ))
}

pub async fn prune(
  state: &AppState,
  server: &str,
  restore_days: Option<u32>,
  scope: PruneScope,
  keep_days: Option<u32>,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let freed: String =
    if scope == PruneScope::All && keep_days.is_none() {
      state
        .hub
        .call(
          server,
          AgentOp::Prune,
          PRUNE_TIMEOUT,
          Some(progress.clone()),
          cancel,
        )
        .await?
    } else {
      let conn = state.hub.host_ops_v1_conn_id(server)?;
      state
        .hub
        .call_bound(
          (server, conn),
          AgentOp::PruneV2(PruneJob {
            scope,
            keep_days,
            dry_run: false,
          }),
          PRUNE_TIMEOUT,
          Some(progress.clone()),
          cancel,
        )
        .await?
    };
  progress(freed);
  if let Some(older_than_days) = restore_days {
    let result: PruneRestoreResult = state
      .hub
      .call(
        server,
        AgentOp::PruneRestore { older_than_days },
        PRUNE_TIMEOUT,
        Some(progress.clone()),
        cancel,
      )
      .await?;
    progress(format!(
      "清理 {} 份恢复留底，释放 {} 字节。可用 wharf data cleanup --kind restore_backup 单独查看",
      result.removed, result.bytes
    ));
  }
  // 这里只刷新磁盘字段，避免把主动请求的完整上报当作普通报告入库。
  if let Some(_write) =
    state.core_move.background_write("刷新清理后磁盘报告")
    && let Some((conn, key)) = state.hub.connected_identity(server)
    && let Ok(report) = state
      .hub
      .call_bound::<wharf_api_types::agent::AgentReport>(
        (server, conn),
        AgentOp::Report,
        Duration::from_secs(15),
        None,
        cancel,
      )
      .await
    && state.hub.conn_id(server) == Some(conn)
  {
    let server = server.to_string();
    let values = serde_json::json!({ "disk": report.disk, "docker_disk": report.docker_disk });
    let _ = state
      .db
      .call(move |c| {
        c.execute(
          "UPDATE agents SET report = json_patch(report, ?1)
           WHERE server = ?2 AND public_key = ?3 AND report IS NOT NULL",
          rusqlite::params![values.to_string(), server, key],
        )
        .map_err(crate::db::sql_err)
      })
      .await;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::{ErrorCode, spec::ServerSettings};

  #[test]
  fn legacy_prune_step_deserializes_with_defaults() {
    let raw = serde_json::json!({
      "kind": "prune",
      "server": "s1"
    });
    let step: Step = serde_json::from_value(raw).unwrap();
    assert!(matches!(
      step,
      Step::Prune {
        ref server,
        restore_days: None,
        scope: None,
        keep_days: None
      } if server == "s1"
    ));
    assert!(validate_keep_days(Some(3651)).is_err());
  }

  #[tokio::test]
  async fn prune_preview_rejects_old_agent_and_works_read_only() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: crate::world::KIND_SERVER.into(),
            name: "s1".into(),
            spec: serde_json::to_value(ServerSettings::default())
              .unwrap(),
            meta: serde_json::json!({}),
          },
        )
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::PruneV2(job) => {
        assert!(job.dry_run);
        assert_eq!(job.scope, PruneScope::Images);
        assert_eq!(job.keep_days, Some(7));
        Ok(
          serde_json::to_value(PrunePreview {
            server: String::new(),
            scope: job.scope,
            keep_days: job.keep_days,
            images: vec![],
            image_bytes: 512,
            build_cache_count: 0,
            build_cache_bytes: 0,
            restore_count: 0,
            restore_bytes: 0,
            total_bytes: 512,
            warnings: vec![],
          })
          .unwrap(),
        )
      }
      _ => Err(ApiError::internal("unexpected")),
    });

    let err =
      preview_inner(&state, "s1", PruneScope::Images, Some(7), None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentFailed);

    state.hub.enable_mock_host_ops_v1("s1");
    let got =
      preview_inner(&state, "s1", PruneScope::Images, Some(7), None)
        .await
        .unwrap();
    assert_eq!(got.server, "s1");
    assert_eq!(got.image_bytes, 512);
    assert_eq!(got.total_bytes, 512);
  }
}
