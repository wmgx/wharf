use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, Query, State},
  http::HeaderMap,
};
use serde::Deserialize;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{ApplyRequest, ApplyResponse, Plan, PlanRequest},
  view::Perm,
};

use crate::{apply, auth::Auth, planner, snapshot, state::AppState};

use super::{
  ApiResult, BriefQuery,
  middleware::{cli_api, require_cli_runtime_options},
  secrets::check_secret_name,
};

// PLAN / APPLY / RUNS

pub(super) async fn auto_update_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<wharf_api_types::view::AutoUpdateResult>> {
  auth.require(Perm::Apply)?;
  Ok(Json(crate::auto_update::run(&s).await))
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum PlanInput {
  Cloud(wharf_api_types::cloud::CloudPlan),
  ForceRemove(crate::force_remove::Request),
  Protected(wharf_api_types::protection::ProtectionPlan),
  TaskMove(Box<wharf_api_types::plan::TaskMovePlan>),
  TaskRestore(wharf_api_types::plan::TaskRestorePlan),
  Standard(Box<PlanRequest>),
}

pub(super) async fn make_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<BriefQuery>,
  axum::Extension(audit): axum::Extension<crate::audit::AuditSlot>,
  headers: axum::http::HeaderMap,
  Json(input): Json<PlanInput>,
) -> ApiResult<Plan> {
  auth.require(Perm::Plan)?;
  let req = match input {
    PlanInput::Cloud(req) => {
      crate::cloud::require_admin(&auth)?;
      if query.preview_secrets.is_some() {
        return Err(ApiError::invalid("云操作不支持密钥预览").into());
      }
      let mut planned = crate::cloud::plan(&s, req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 云服务器 {}",
        planned.plan.plan_id,
        planned.plan.needs_confirm.join("、")
      ));
      if query.brief() {
        planner::compact_plan(&mut planned.plan);
      }
      return Ok(Json(planned.plan));
    }
    PlanInput::ForceRemove(req) => {
      if query.preview_secrets.is_some() {
        return Err(
          ApiError::invalid("强制移除不支持密钥预览").into(),
        );
      }
      crate::force_remove::require_admin(&auth)?;
      let mut planned = crate::force_remove::plan(&s, req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 强制移除 {}",
        planned.plan.plan_id,
        planned.plan.needs_confirm.join("、")
      ));
      if query.brief() {
        planner::compact_plan(&mut planned.plan);
      }
      return Ok(Json(planned.plan));
    }
    PlanInput::Protected(req) => {
      if query.preview_secrets.is_some() {
        return Err(
          ApiError::invalid("高危操作不支持密钥预览").into(),
        );
      }
      let planned = crate::protection::plan(&s, &auth, req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 高危运维",
        planned.plan.plan_id
      ));
      let mut plan = planned.plan;
      if query.brief() {
        planner::compact_plan(&mut plan);
      }
      return Ok(Json(plan));
    }
    PlanInput::TaskMove(req) => {
      if query.preview_secrets.is_some() {
        return Err(
          ApiError::invalid("任务换机迁移不支持密钥预览").into(),
        );
      }
      let task_name = req.task.clone();
      let mut planned =
        crate::tasks::data_move::plan(&s, &auth, *req).await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 迁移定时任务 {task_name}",
        planned.plan.plan_id,
      ));
      if query.brief() {
        planner::compact_plan(&mut planned.plan);
      }
      return Ok(Json(planned.plan));
    }
    PlanInput::TaskRestore(req) => {
      if query.preview_secrets.is_some() {
        return Err(
          ApiError::invalid("任务数据恢复不支持密钥预览").into(),
        );
      }
      let task_name = req.task.clone();
      let mut planned =
        crate::tasks::data_backup::plan_restore(&s, &auth, req)
          .await?;
      planner::save(&s, &planned).await?;
      audit.set_detail(format!(
        "plan={} 恢复定时任务 {task_name}",
        planned.plan.plan_id,
      ));
      if query.brief() {
        planner::compact_plan(&mut planned.plan);
      }
      return Ok(Json(planned.plan));
    }
    PlanInput::Standard(req) => *req,
  };
  standard_plan(s, auth, query, audit, cli_api(&headers), req).await
}

/// 手动撤销与普通计划共用请求预检、范围校验和返回内容裁剪。
pub(crate) async fn standard_plan(
  s: Arc<AppState>,
  auth: Auth,
  query: BriefQuery,
  audit: crate::audit::AuditSlot,
  cli_version: Option<u32>,
  mut req: PlanRequest,
) -> ApiResult<Plan> {
  if let Err(error) =
    planner::require_plan_request(&s, &auth, &req).await
  {
    audit.skip_record();
    return Err(error.into());
  }
  if !auth.human {
    guard_dangerous(&s, &req).await?;
  }
  let mut snap = snapshot::load(&s.db).await?;
  if cli_version == Some(2) {
    require_cli_runtime_options(&snap.world, &req)?;
  }
  if let Some(names) = &query.preview_secrets {
    auth.require(Perm::Admin)?;
    audit.skip_record();
    let names = names.split(',').collect::<Vec<_>>();
    if names.len() > 200 {
      return Err(
        ApiError::invalid("每次最多预览 200 条密钥").into(),
      );
    }
    for name in names {
      check_secret_name(name)?;
      crate::secret_policy::refuse_managed(name)?;
      if !crate::render::is_auth_secret(name) {
        crate::secret_policy::reject_system_secret(
          name,
          "同步环境变量",
        )?;
      }
      snap
        .secrets
        .entry(name.to_string())
        .or_insert_with(|| "***".into());
    }
  }
  if let Err(error) =
    crate::token_scope::require_plan_request(&auth, &snap.world, &req)
  {
    audit.skip_record();
    return Err(error.into());
  }
  crate::token_scope::preserve_hidden_service_links(
    &auth,
    &snap.world,
    &mut req,
  );
  if req.changes.iter().any(|change| {
    matches!(
      change,
      wharf_api_types::spec::Change::UpsertRoute {
        basic_auth: Some(_),
        ..
      } | wharf_api_types::spec::Change::UpsertRoute {
        sso_account: Some(_),
        ..
      }
    )
  }) {
    auth.require(Perm::Admin)?;
  }
  let mut visible_routes = std::collections::BTreeSet::new();
  if let Some(services) = &auth.services {
    visible_routes.extend(
      snap
        .world
        .routes
        .iter()
        .filter(|(_, row)| {
          crate::token_scope::route_spec_in_scope(services, &row.spec)
        })
        .map(|(host, _)| host.clone()),
    );
    let submitted_routes = req
      .changes
      .iter()
      .filter_map(|change| match change {
        wharf_api_types::spec::Change::UpsertRoute {
          spec, ..
        } => Some(spec),
        _ => None,
      })
      .chain(req.partial.iter().flat_map(|fleet| &fleet.routes));
    visible_routes.extend(submitted_routes.filter_map(|spec| {
      crate::token_scope::route_spec_in_scope(services, spec)
        .then(|| {
          crate::world::normalize_route_hostname(&spec.hostname).ok()
        })
        .flatten()
    }));
  }
  let mut visible_servers = std::collections::BTreeSet::new();
  if let Some(services) = &auth.services {
    for name in services {
      if let Some(row) = snap.world.services.get(name) {
        visible_servers.insert(row.spec.server.clone());
      }
    }
  }
  let planned = if req.service_action.is_some() {
    planner::make_service_action_plan(
      &s,
      req,
      snap,
      auth.services.as_ref(),
      auth.has(Perm::Admin),
    )
    .await
  } else {
    planner::make_plan_inner(
      &s,
      req,
      snap,
      true,
      auth.has(Perm::Admin),
    )
    .await
  }
  .map_err(|error| {
    crate::missing_refs::scope_error(
      error,
      auth.services.as_ref(),
      &visible_routes,
    )
  })?;
  crate::token_scope::require_plan(
    &auth,
    &planned.plan,
    &planned.route_effects,
  )?;
  if query.preview_secrets.is_none() {
    planner::save(&s, &planned).await?;
  }
  let mut seen = std::collections::BTreeSet::new();
  let addresses = planned
    .plan
    .items
    .iter()
    .map(|item| item.address.as_str())
    .filter(|address| seen.insert(*address))
    .take(20)
    .collect::<Vec<_>>()
    .join(",");
  let note = planned
    .plan
    .note
    .as_deref()
    .map(|n| format!(" 备注：{n}"))
    .unwrap_or_default();
  audit.set_detail(format!(
    "plan={} {addresses}{note}",
    planned.plan.plan_id
  ));
  let mut plan = planned.plan;
  crate::dependent_confirm::project(
    &mut plan,
    auth.services.as_ref(),
    &visible_routes,
  );
  crate::service_links::project_warnings(
    &mut plan,
    auth.services.as_ref(),
  );
  crate::planner::impact_scope::project(
    &mut plan,
    auth.services.as_ref(),
    &visible_routes,
  );
  crate::service_links::project_plan_links(
    &mut plan,
    auth.services.as_ref(),
  );
  crate::brief::project_plan_notes(
    &mut plan,
    auth.services.as_ref(),
    &visible_routes,
  );
  if let Some(services) = auth.services.as_ref() {
    crate::plan_preflight::extend_visible_servers_from_plan(
      &mut visible_servers,
      &plan,
      services,
    );
  }
  crate::plan_preflight::project_scoped(
    &mut plan,
    auth.services.as_ref(),
    auth.services.as_ref().map(|_| &visible_servers),
  );
  crate::token_scope::redact_plan_baseline(
    &auth,
    &mut plan,
    &visible_routes,
  );
  if auth.services.is_some() {
    plan.can_arm = false;
  }
  if query.brief() {
    planner::compact_plan(&mut plan);
  }
  Ok(Json(plan))
}

/// 宿主机终端、宿主机命令执行这类危险开关：API token（CLI、AI）只能关，打开要人在页面上操作。
async fn guard_dangerous(
  s: &AppState,
  req: &PlanRequest,
) -> Result<(), ApiError> {
  let snap = crate::snapshot::load(&s.db).await?;
  let wanted = req
    .changes
    .iter()
    .filter_map(|c| match c {
      wharf_api_types::spec::Change::UpdateServer {
        name,
        settings,
      } => Some((name, settings)),
      _ => None,
    })
    .chain(
      req
        .fleet
        .iter()
        .chain(&req.partial)
        .flat_map(|f| f.servers.iter()),
    );
  for (name, after) in wanted {
    let before = snap.world.servers.get(name).map(|r| &r.settings);
    if let Some(what) =
      crate::host_access::opened_switch(before, after)
    {
      return Err(
        ApiError::new(
          ErrorCode::Forbidden,
          format!("不能用 API token 打开 {name} 的{what}，只能关"),
        )
        .with_hint(format!(
          "请用户在页面\u{201c}服务器详情 → {name} → 设置\u{201d}里打开"
        )),
      );
    }
  }
  Ok(())
}

#[derive(Deserialize)]
pub(super) struct PlanListQuery {
  limit: Option<u32>,
  #[serde(default)]
  pending: bool,
}

pub(super) async fn list_plans(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<PlanListQuery>,
) -> ApiResult<Vec<wharf_api_types::plan::PlanSummary>> {
  auth.require(Perm::Read)?;
  Ok(Json(
    apply::list_plans(
      &s,
      &auth,
      query.pending,
      query.limit.unwrap_or(20),
    )
    .await?,
  ))
}

pub(super) async fn show_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<BriefQuery>,
  Path(id): Path<String>,
) -> ApiResult<apply::PlanDetail> {
  auth.require(Perm::Read)?;
  let mut plan = apply::load_plan_for(&s, &auth, &id).await?;
  if query.brief() {
    planner::compact_plan(&mut plan.plan);
  }
  Ok(Json(plan))
}

pub(super) async fn apply_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  axum::Extension(audit): axum::Extension<crate::audit::AuditSlot>,
  axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
    std::net::SocketAddr,
  >,
  headers: HeaderMap,
  Json(req): Json<ApplyRequest>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Apply)?;
  let plan_id = req.plan_id.clone();
  // 计划备注跟着执行记下来，操作记录里看得到为什么做。
  let note = apply::load_plan(&s, &plan_id)
    .await
    .ok()
    .and_then(|p| p.note)
    .map(|n| format!(" 备注：{n}"))
    .unwrap_or_default();
  let source = crate::login::client_key(peer.ip(), &headers);
  let resp =
    apply::start(s.clone(), req, &auth.perms, Some((&auth, source)))
      .await?;
  audit
    .set_detail(format!("plan={plan_id} run={}{note}", resp.run_id));
  Ok(Json(resp))
}
