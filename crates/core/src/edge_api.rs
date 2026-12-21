//! 边缘应用的接口：列表、详情、发现厂商账号里的项目、拉脚本、版本、回滚、重新发布。
//! 新增、修改、取消纳管走计划（`UpsertEdgeApp` / `RemoveEdgeApp`）。

use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  plan::ApplyResponse,
  spec::{EdgeKind, EdgeSource},
  view::{
    EdgeAppView, EdgeProjectView, EdgeScript, EdgeVersionView, Perm,
  },
};
use wharf_providers::EdgeVersionEnv;

use crate::{
  api::ApiResult,
  apply::start_task_by,
  auth::Auth,
  edge::{self, edge_not_found},
  edge_sync,
  planner::{EdgeSplitEntry, Step},
  snapshot::{self, Snapshot, with_timeout},
  state::AppState,
  views,
};

#[derive(Deserialize, Default)]
pub struct SyncQuery {
  /// 先同步再返回（CLI 和页面上的"同步"按钮用）；不给时读控制面里存的。
  #[serde(default, deserialize_with = "flag")]
  sync: bool,
}

/// `?sync=1`、`?sync=true` 都算。
fn flag<'de, D: serde::Deserializer<'de>>(
  d: D,
) -> Result<bool, D::Error> {
  let v = String::deserialize(d)?;
  Ok(matches!(v.as_str(), "1" | "true" | "yes"))
}

/// `GET /api/edge`
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<EdgeAppView>> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  for name in snap.world.edge_apps.keys() {
    edge_sync::sync_if_stale(&s, &snap, name);
  }
  Ok(Json(
    snap
      .world
      .edge_apps
      .keys()
      .filter_map(|n| views::edge_view(&snap, n))
      .collect(),
  ))
}

/// 同步（`sync` 或从没同步过时）后重新读快照，否则读到的旧了就后台同步。
async fn synced(
  s: &Arc<AppState>,
  name: &str,
  sync: bool,
) -> Result<Snapshot, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.edge_apps.contains_key(name) {
    return Err(edge_not_found(name));
  }
  if sync || !snap.edge_cache.contains_key(name) {
    if !s.core_move.frozen() {
      edge_sync::sync_app_background(
        s,
        &snap,
        name,
        false,
        "同步边缘应用详情",
      )
      .await?;
      return snapshot::load(&s.db).await;
    }
    return Ok(snap);
  }
  edge_sync::sync_if_stale(s, &snap, name);
  Ok(snap)
}

/// `GET /api/edge/{name}`
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<SyncQuery>,
) -> ApiResult<EdgeAppView> {
  auth.require(Perm::Read)?;
  let snap = synced(&s, &name, q.sync).await?;
  Ok(Json(
    views::edge_view(&snap, &name)
      .ok_or_else(|| edge_not_found(&name))?,
  ))
}

/// `GET /api/accounts/{name}/edge`：账号里的 Workers 和 Pages 项目，标出已导入的。
pub async fn discover(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(account): Path<String>,
  Query(q): Query<SyncQuery>,
) -> ApiResult<Vec<EdgeProjectView>> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  edge::account(&snap, &account)?;
  let cached = snap.edge_accounts.get(&account);
  if (q.sync || cached.is_none()) && !s.core_move.frozen() {
    let mut list = edge_sync::sync_account_background(
      &s,
      &snap,
      &account,
      "同步边缘账号",
    )
    .await?;
    edge_sync::mark_managed(&snap, &mut list);
    return Ok(Json(list));
  }
  let mut list = cached.cloned().unwrap_or_default();
  edge_sync::mark_managed(&snap, &mut list);
  Ok(Json(list))
}

/// `POST /api/edge/{name}/accept`：以线上为准，把现在的线上版本记为 Wharf 期望的版本。
pub async fn accept(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<EdgeAppView> {
  auth.require(Perm::Apply)?;
  let _lock = s.locks.acquire(
    crate::locks::LockSpec::apply([]),
    &format!("同步边缘应用 {name} 期望版本"),
  )?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.edge_apps.contains_key(&name) {
    return Err(edge_not_found(&name).into());
  }
  edge_sync::sync_app(&s, &snap, &name, true).await?;
  let snap = snapshot::load(&s.db).await?;
  Ok(Json(
    views::edge_view(&snap, &name)
      .ok_or_else(|| edge_not_found(&name))?,
  ))
}

/// `GET /api/edge/{name}/script`：下载 Worker 线上的脚本（只支持单文件）。
pub async fn script(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<EdgeScript> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let spec = &snap
    .world
    .edge_apps
    .get(&name)
    .ok_or_else(|| edge_not_found(&name))?
    .spec;
  if spec.kind != EdgeKind::Worker {
    return Err(
      ApiError::invalid(format!(
        "{name} 是 Pages，没有单个脚本可以下载"
      ))
      .into(),
    );
  }
  let provider =
    snapshot::edge_provider(edge::account(&snap, &spec.account)?)?;
  let script = with_timeout(
    &format!("下载 {name} 的脚本"),
    provider.download_worker(spec.project_name(&name)),
  )
  .await?;
  Ok(Json(EdgeScript {
    filename: script.filename,
    content: script.content,
    modules: script.modules,
  }))
}

#[derive(Deserialize, Default)]
pub struct VersionsQuery {
  #[serde(default, deserialize_with = "flag")]
  sync: bool,
  #[serde(default)]
  env: Option<String>,
}

/// `GET /api/edge/{name}/versions`：厂商那边的版本，新的在前。
pub async fn versions(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<VersionsQuery>,
) -> ApiResult<Vec<EdgeVersionView>> {
  auth.require(Perm::Read)?;
  let env = match q.env.as_deref() {
    None | Some("production") => EdgeVersionEnv::Production,
    Some("preview") => EdgeVersionEnv::Preview,
    Some("all") => EdgeVersionEnv::All,
    Some(other) => {
      return Err(
        ApiError::invalid(format!(
          "不支持的版本环境 {other}，可选：production、preview、all"
        ))
        .into(),
      );
    }
  };
  if env != EdgeVersionEnv::Production {
    let snap = snapshot::load(&s.db).await?;
    return Ok(Json(edge::versions_env(&snap, &name, env).await?));
  }
  let snap = synced(&s, &name, q.sync).await?;
  Ok(Json(
    snap
      .edge_cache
      .get(&name)
      .map(|c| c.versions.clone())
      .unwrap_or_default(),
  ))
}

#[derive(Deserialize, Default)]
pub struct RollbackRequest {
  /// 版本 id（可以只写前几位），不写就是上一个版本。
  #[serde(default)]
  version: Option<String>,
}

/// `POST /api/edge/{name}/rollback`
pub async fn rollback(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<RollbackRequest>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Apply)?;
  let snap = snapshot::load(&s.db).await?;
  let list = edge::versions(&snap, &name).await?;
  let version =
    edge::rollback_target(&name, &list, req.version.as_deref())?;
  let short: String = version.chars().take(8).collect();
  Ok(Json(
    start_task_by(
      s.clone(),
      format!("回滚 {name} 到 {short}"),
      Step::EdgeRollback { app: name, version },
      Some(crate::apply::format_actor(&auth)),
    )
    .await?,
  ))
}

#[derive(Deserialize, Default)]
pub struct SplitWeight {
  version: String,
  percentage: u8,
}

#[derive(Deserialize, Default)]
pub struct SplitRequest {
  #[serde(default)]
  versions: Vec<SplitWeight>,
  #[serde(default)]
  message: Option<String>,
}

/// `POST /api/edge/{name}/split`：Worker 按比例灰度分流。
pub async fn split(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<SplitRequest>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Apply)?;
  let snap = snapshot::load(&s.db).await?;
  let app = snap
    .world
    .edge_apps
    .get(&name)
    .ok_or_else(|| edge_not_found(&name))?;
  if app.spec.kind != EdgeKind::Worker {
    return Err(
      ApiError::invalid(format!(
        "{name} 是 Pages，不支持按比例灰度分流"
      ))
      .with_hint(
        "Pages 请使用 wharf network edge deploy <应用> --branch <分支> 发布预览分支",
      )
      .into(),
    );
  }
  let list = edge::versions(&snap, &name).await?;
  let pairs: Vec<(String, u8)> = req
    .versions
    .into_iter()
    .map(|w| (w.version, w.percentage))
    .collect();
  let resolved = edge::resolve_split_targets(&name, &list, &pairs)?;
  let entries: Vec<EdgeSplitEntry> = resolved
    .into_iter()
    .map(|t| EdgeSplitEntry {
      version_id: t.version_id,
      percentage: t.percentage,
    })
    .collect();
  Ok(Json(
    start_task_by(
      s.clone(),
      format!("灰度分流 {name}"),
      Step::EdgeSplit {
        app: name,
        versions: entries,
        message: req.message,
      },
      Some(crate::apply::format_actor(&auth)),
    )
    .await?,
  ))
}

#[derive(Deserialize, Default)]
pub struct RedeployRequest {
  #[serde(default)]
  branch: Option<String>,
  #[serde(default)]
  upload_only: bool,
  #[serde(default)]
  source: Option<EdgeSource>,
  #[serde(default)]
  message: Option<String>,
}

/// `POST /api/edge/{name}/redeploy`：按现在的代码来源再发布一次，或发布 Pages 预览分支 / Worker 仅上传版本。
pub async fn redeploy(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  body: Option<Json<RedeployRequest>>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Apply)?;
  let req = body.map(|Json(r)| r).unwrap_or_default();
  if req.branch.is_some() && req.upload_only {
    return Err(
      ApiError::invalid("--branch 和 --upload-only 不能同时使用")
        .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let app = snap
    .world
    .edge_apps
    .get(&name)
    .ok_or_else(|| edge_not_found(&name))?;
  if req.source.is_none() && app.spec.source.is_none() {
    return Err(
      ApiError::invalid(format!(
        "边缘应用 {name} 只纳管，没有代码来源"
      ))
      .suggest(format!(
        "wharf network edge deploy {name} --script <文件>"
      ))
      .into(),
    );
  }
  if let Some(src) = &req.source {
    edge::validate_source(
      &format!("边缘应用 {name}"),
      app.spec.kind,
      src,
    )?;
  }
  let branch = if let Some(raw) = &req.branch {
    if app.spec.kind != EdgeKind::Pages {
      return Err(
        ApiError::invalid(format!(
          "{name} 是 Worker，不支持 --branch 预览分支"
        ))
        .with_hint("Worker 请使用 --upload-only 上传新版本并用 wharf network edge split 灰度")
        .into(),
      );
    }
    Some(edge::validate_branch(raw)?)
  } else {
    None
  };
  if req.upload_only && app.spec.kind != EdgeKind::Worker {
    return Err(
      ApiError::invalid(format!(
        "{name} 是 Pages，不支持 --upload-only"
      ))
      .with_hint("Pages 请使用 --branch <分支> 发布预览分支")
      .into(),
    );
  }
  let title = if let Some(b) = &branch {
    format!("发布预览分支 {name} ({b})")
  } else if req.upload_only {
    format!("上传新版本 {name}")
  } else {
    format!("重新发布 {name}")
  };
  Ok(Json(
    start_task_by(
      s.clone(),
      title,
      Step::EdgeDeploy {
        app: name,
        commit: None,
        branch,
        upload_only: req.upload_only,
        source: req.source,
        message: req.message,
      },
      Some(crate::apply::format_actor(&auth)),
    )
    .await?,
  ))
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::ErrorCode;

  #[tokio::test]
  async fn edge_accept_respects_apply_lock() {
    let state = crate::rules::tests::test_state();
    let _held = state
      .locks
      .acquire(crate::locks::LockSpec::apply([]), "正在发布边缘应用")
      .unwrap();
    let auth = Auth {
      name: "admin".into(),
      perms: [Perm::Apply].into_iter().collect(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: true,
    };
    let err = accept(State(state), auth, Path("demo".into()))
      .await
      .unwrap_err()
      .0;
    assert_eq!(err.code, ErrorCode::Busy);
  }
}
