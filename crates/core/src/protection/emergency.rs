use std::collections::BTreeSet;

use wharf_api_types::{
  ApiError, ErrorCode,
  plan::PlanRequest,
  spec::{Change, GatewayKind},
};

use super::{ProtectedOperation, require_armed};
use crate::{
  planner::{self, Builder, Planned, Step, StepPlan},
  snapshot::Snapshot,
  state::AppState,
};

pub(super) fn public_changes(
  state: &AppState,
  snap: &Snapshot,
) -> Result<Vec<Change>, ApiError> {
  let world = &snap.world;
  let net = snap.net(world);
  let configured_url = state
    .public_url
    .as_ref()
    .and_then(|raw| reqwest::Url::parse(raw).ok());
  let mut protected = false;
  let mut changes = Vec::new();
  for (host, route) in &world.routes {
    let core = crate::join::is_core_route(
      world,
      &net,
      &route.spec,
      state.listen_port,
    ) || configured_url
      .as_ref()
      .and_then(|url| url.host_str())
      .is_some_and(|name| name.eq_ignore_ascii_case(host));
    if core && !route.spec.disabled && !route.spec.internal {
      protected = true;
    }
    if core || route.spec.disabled || route.spec.internal {
      continue;
    }
    let mut spec = route.spec.clone();
    let gateways = world.route_gateways(&spec);
    if !gateways.is_empty()
      && spec.redirect.is_none()
      && !spec.offline
      && spec.caddy.is_none()
      && spec.caddy_file.is_none()
      && spec.inject.is_none()
      && gateways.iter().all(|name| {
        world.gateways.get(*name).is_some_and(|gateway| {
          gateway.spec.kind == GatewayKind::Caddy
        })
      })
    {
      if spec.internal_paths.as_slice() == ["/*"] {
        continue;
      }
      spec.internal_paths = vec!["/*".into()];
    } else {
      spec.disabled = true;
    }
    changes.push(Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    });
  }
  if !protected {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "无法识别在用的控制面公网入口，拒绝生成紧急关门计划",
      )
      .with_hint("先核对控制面公网 URL 与纳管路由"),
    );
  }
  Ok(changes)
}

pub(super) async fn plan(
  state: &AppState,
  snap: Snapshot,
  note: Option<String>,
) -> Result<Planned, ApiError> {
  let changes = public_changes(state, &snap)?;
  if changes.is_empty() {
    let mut builder = Builder::default();
    builder.full_baseline = true;
    return Ok(planner::finish_plan(
      &snap,
      &snap.world,
      builder,
      vec![],
      crate::render::service_account_refs(&snap.world),
      note.as_deref(),
    ));
  }
  let hosts: BTreeSet<_> = changes
    .iter()
    .filter_map(|change| {
      if let Change::UpsertRoute { spec, .. } = change {
        Some(spec.hostname.clone())
      } else {
        None
      }
    })
    .collect();
  let gateways: BTreeSet<_> = hosts
    .iter()
    .flat_map(|host| {
      snap
        .world
        .route_gateways(&snap.world.routes[host].spec)
        .into_iter()
        .map(str::to_owned)
    })
    .collect();
  let mut plan = planner::make_plan_full_exempt(
    state,
    PlanRequest {
      changes,
      note,
      ..Default::default()
    },
    snap,
    true,
    true,
  )
  .await?;
  if plan.steps.iter().any(|entry| match &entry.step {
    Step::GatewaySync { gateway, .. } => !gateways.contains(gateway),
    Step::DnsUpsert { hostname, .. }
    | Step::DnsDelete { hostname, .. } => !hosts.contains(hostname),
    _ => true,
  }) || plan.writes.iter().any(|write| {
    !matches!(write, crate::db::Write::Upsert { kind, name, .. }
    if kind == crate::world::KIND_ROUTE && hosts.contains(name))
  }) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "计划包含入口之外的修改，先处理现有漂移再紧急关门",
    ));
  }
  plan.plan.warnings.push(
    "保留控制面公网入口及其认证。仅处理纳管业务网关路由，独立公网端口和厂商默认域名需另外处置".into(),
  );
  plan.steps.push(StepPlan {
    items: vec![],
    title: "校验带保险执行".into(),
    step: Step::Protected {
      operation: Box::new(ProtectedOperation::ClosePublic),
    },
  });
  Ok(require_armed(plan))
}
