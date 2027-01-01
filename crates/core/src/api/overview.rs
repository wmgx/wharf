use std::sync::Arc;

use axum::{
  Json,
  extract::{Query, State},
};
use wharf_api_types::{
  spec::Fleet,
  view::{DataView, Perm, Status},
};

use crate::{auth::Auth, snapshot, state::AppState, views};

use super::{ApiResult, BriefQuery};

pub(super) async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<BriefQuery>,
) -> ApiResult<Status> {
  auth.require(Perm::Read)?;
  let mut status = views::status(&s, auth.services.as_ref()).await?;
  if !auth.has(Perm::Admin) {
    status.issues.retain(|i| i.code != "pending_server_removal");
  }
  for view in &mut status.services {
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      auth.human,
    );
  }
  for view in &mut status.servers {
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      auth.human,
    );
  }
  for view in &mut status.routes {
    wharf_api_types::filter_note(
      &mut view.note,
      &mut view.has_sealed_note,
      auth.human,
    );
  }
  // 刚导入、还没同步过的在后台同步，下一次轮询就有了。
  if !status.edge_apps.is_empty()
    && let Ok(snap) = snapshot::load(&s.db).await
  {
    for a in status.edge_apps.iter().filter(|a| a.live.is_none()) {
      crate::edge_sync::sync_if_stale(&s, &snap, &a.name);
    }
  }
  if query.brief() {
    views::compact_status(&mut status);
  }
  Ok(Json(status))
}

/// 每个服务的数据在哪、备份有没有在跑。
pub(super) async fn data_overview(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<DataView> {
  auth.require(Perm::Read)?;
  let mut data = crate::data::overview(&s).await?;
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_data(allowed, &mut data);
  }
  Ok(Json(data))
}

pub(super) async fn export(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  headers: axum::http::HeaderMap,
) -> ApiResult<Fleet> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let tasks = s.db.call(|c| crate::tasks::load_rows(c)).await?;
  let mut fleet = views::export_with_tasks(&snap.world, &tasks);
  if let Some(allowed) = &auth.services {
    crate::scope_filter::filter_export(allowed, &mut fleet);
  }
  crate::tasks::check_cli(&headers, fleet.tasks.values())?;
  Ok(Json(fleet))
}
