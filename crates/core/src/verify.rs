//! `POST /api/verify`（`wharf verify`）：发布验收编排入口。
//!
//! 一次性逐项检查容器运行与健康、端口、自定义监控、网关、网关到上游、DNS、HTTPS、
//! 门禁是否按配置生效以及指定路径。复用 doctor / service_monitor / monitor /
//! gateway_probe / dns_check / rollback 既有能力，不造第二套探测。

#[path = "verify_dns.rs"]
mod dns;
#[path = "verify_gate.rs"]
mod gate;
#[path = "verify_http.rs"]
mod http;
#[path = "verify_route.rs"]
mod route;
#[path = "verify_service.rs"]
mod service;

#[cfg(test)]
#[path = "verify_security_tests.rs"]
mod security_tests;
#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{Json, extract::State};
use chrono::Utc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, ProjectState},
  normalize_host,
  verify::{
    VerifyItem, VerifyItemStatus, VerifyPathCheck, VerifyReport,
    VerifyRequest, VerifySummary, VerifyTargetKind,
    sanitize_path_for_display, validate_verify_request,
  },
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  doctor,
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
  views::LiveMap,
  world::{World, gateway_project},
};

use http::{
  ProbeCallError, ProbeClients, VerifyOptions, elapsed_ms, make_item,
  remaining,
};
use route::{verify_edge_route, verify_route};
use service::{
  check_service_container, check_service_local_path,
  check_service_monitor, check_service_ports,
};

const LIVE_CAP: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_VERIFIES: usize = 4;
static VERIFY_SLOTS: tokio::sync::Semaphore =
  tokio::sync::Semaphore::const_new(MAX_CONCURRENT_VERIFIES);

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
  fn drop(&mut self) {
    self.0.cancel();
  }
}

struct ResolvedTarget {
  target: String,
  kind: VerifyTargetKind,
  service: Option<String>,
  routes: Vec<String>,
  edge_app: Option<String>,
}

/// `POST /api/verify`：受只读权限、服务作用域与全局并发上限限制的发布验收入口。
pub async fn verify(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<VerifyRequest>,
) -> ApiResult<VerifyReport> {
  auth.require(Perm::Read)?;
  let _slot = VERIFY_SLOTS.try_acquire().map_err(|_| {
    ApiError::new(
      ErrorCode::Busy,
      format!(
        "当前已有 {MAX_CONCURRENT_VERIFIES} 个发布验收正在执行，服务繁忙，请稍后再试"
      ),
    )
    .with_hint("发布验收并发上限为 4 且不排队，请等待已有验收完成后重试")
  })?;
  let snap = snapshot::load(&state.db).await?;
  let report =
    run_verify(&state, &snap, &auth, req, VerifyOptions::default())
      .await?;
  Ok(Json(report))
}

pub(crate) async fn run_verify(
  state: &AppState,
  snap: &Snapshot,
  auth: &Auth,
  req: VerifyRequest,
  options: VerifyOptions,
) -> Result<VerifyReport, ApiError> {
  let timeout_secs = validate_verify_request(&req)?;
  let resolved = resolve_target(snap, auth, &req.target)?;
  let start = Instant::now();
  let total_budget = {
    #[cfg(test)]
    {
      options
        .timeout_override
        .unwrap_or_else(|| Duration::from_secs(timeout_secs))
    }
    #[cfg(not(test))]
    {
      Duration::from_secs(timeout_secs)
    }
  };
  let deadline = start + total_budget;
  let cancel = {
    #[cfg(test)]
    {
      options.external_cancel.clone().unwrap_or_default()
    }
    #[cfg(not(test))]
    {
      CancellationToken::new()
    }
  };
  let _guard = CancelOnDrop(cancel.clone());

  let net = snap.net(&snap.world);
  let clients = ProbeClients::new(snap);
  let mut items = Vec::new();
  let mut timed_out = false;

  let outcome = run_all_checks(
    state,
    snap,
    &net,
    &clients,
    &resolved,
    &req.checks,
    &mut items,
    deadline,
    &cancel,
    &options,
  )
  .await;

  match outcome {
    Ok(()) => {}
    Err(ProbeCallError::Cancelled) => {
      return Err(ApiError::new(
        ErrorCode::Cancelled,
        "发布验收已取消",
      ));
    }
    Err(ProbeCallError::TimedOut) => {
      cancel.cancel();
      timed_out = true;
      items.push(make_item(
        "timeout",
        &resolved.target,
        VerifyItemStatus::Fail,
        format!("发布验收超过总时长上限（{timeout_secs} 秒）"),
        Some(elapsed_ms(start)),
      ));
    }
    Err(ProbeCallError::Failed(msg)) => {
      items.push(make_item(
        "verify",
        &resolved.target,
        VerifyItemStatus::Fail,
        msg,
        Some(elapsed_ms(start)),
      ));
    }
  }

  let summary = VerifySummary::from_items(&items);
  // 无法判断不能算通过：存在失败、超时、或全部跳过无一通过均不算通过。
  let ok = !timed_out && summary.failed == 0 && summary.passed > 0;
  let (rollback_command, rollback_hint) = if !ok {
    resolve_rollback_guidance(state, snap, &resolved, &items).await
  } else {
    (None, None)
  };

  Ok(VerifyReport {
    ok,
    target: resolved.target,
    target_kind: resolved.kind,
    service: resolved.service,
    routes: resolved.routes,
    checked_at: Utc::now(),
    elapsed_ms: elapsed_ms(start),
    timeout_secs,
    timed_out,
    summary,
    items,
    rollback_command,
    rollback_hint,
  })
}

fn has_dns_or_cert_failure(items: &[VerifyItem]) -> bool {
  items.iter().any(|item| {
    item.status == VerifyItemStatus::Fail
      && (item.layer == "dns"
        || (item.layer == "https"
          && (item.detail.contains("证书")
            || doctor::certificate_error(&item.detail)
            || wharf_api_types::gateway_http::tls_handshake_failed(
              &item.detail,
            ))))
  })
}

async fn resolve_rollback_guidance(
  state: &AppState,
  snap: &Snapshot,
  resolved: &ResolvedTarget,
  items: &[VerifyItem],
) -> (Option<String>, Option<String>) {
  let (cmd, mut hint) = if let Some(svc) = &resolved.service
    && let Some(row) = snap.world.services.get(svc)
  {
    crate::rollback::suggested_rollback_command(
      state,
      svc,
      &row.instance_id,
    )
    .await
  } else {
    match resolved.kind {
      VerifyTargetKind::EdgeApp => (
        None,
        resolved.edge_app.as_ref().map(|app| {
          format!(
            "边缘应用可查看版本并按需回滚：wharf network edge show {app}"
          )
        }),
      ),
      VerifyTargetKind::Route => (
        None,
        Some(
          "该域名未指向 Wharf 托管服务，无服务版本可回滚；请检查上游或路由配置（wharf route list）"
            .into(),
        ),
      ),
      VerifyTargetKind::Service => (None, None),
    }
  };
  if has_dns_or_cert_failure(items) {
    let label =
      resolved.service.as_deref().unwrap_or(&resolved.target);
    let wait = format!(
      "新部署的 DNS 或 HTTPS 证书可能尚未生效，等待生效后重跑 wharf verify {label}"
    );
    hint = Some(match hint {
      Some(existing) => format!("{wait}；{existing}"),
      None => wait,
    });
  }
  (cmd, hint)
}

fn resolve_target(
  snap: &Snapshot,
  auth: &Auth,
  raw: &str,
) -> Result<ResolvedTarget, ApiError> {
  let world = &snap.world;
  let trimmed = raw.trim();
  let expired =
    crate::share::expired(world, Utc::now().timestamp_millis());
  let allowed = auth.services.as_ref();

  if world.services.contains_key(trimmed) {
    crate::token_scope::require_service(auth, trimmed)?;
    let mut routes: Vec<String> = world
      .routes
      .iter()
      .filter(|(host, row)| {
        !expired.contains(*host)
          && doctor::route_services(&row.spec)
            .any(|svc| svc == trimmed)
          && allowed.is_none_or(|set| {
            crate::token_scope::route_spec_in_scope(set, &row.spec)
          })
      })
      .map(|(host, _)| host.clone())
      .collect();
    routes.sort();
    return Ok(ResolvedTarget {
      target: trimmed.to_string(),
      kind: VerifyTargetKind::Service,
      service: Some(trimmed.to_string()),
      routes,
      edge_app: None,
    });
  }

  let host = normalize_host(trimmed);
  if let Some(route_row) = world.routes.get(&host) {
    crate::token_scope::require_route_by_host(auth, world, &host)?;
    if expired.contains(&host) {
      return Err(
        ApiError::invalid(format!(
          "临时分享 {host} 已失效，不做验收"
        ))
        .suggest(format!("wharf route rm {host} --apply")),
      );
    }
    let service = (route_row.spec.upstream.is_none()
      && route_row.spec.redirect.is_none()
      && !route_row.spec.service.is_empty()
      && world.services.contains_key(&route_row.spec.service))
    .then(|| route_row.spec.service.clone());
    return Ok(ResolvedTarget {
      target: host.clone(),
      kind: VerifyTargetKind::Route,
      service,
      routes: vec![host],
      edge_app: None,
    });
  }

  if let Some(allowed) = allowed {
    return Err(crate::token_scope::forbidden(
      &auth.name, allowed, "",
    ));
  }

  if let Some((app, _)) = world
    .edge_apps
    .iter()
    .find(|(_, row)| row.spec.domains.iter().any(|d| d == &host))
  {
    return Ok(ResolvedTarget {
      target: host.clone(),
      kind: VerifyTargetKind::EdgeApp,
      service: None,
      routes: vec![host],
      edge_app: Some(app.clone()),
    });
  }

  Err(
    ApiError::not_found(format!(
      "没有找到服务或已登记域名 {trimmed}"
    ))
    .with_hint(
      "wharf verify 只允许验收已登记的服务或域名，不支持任意外部地址",
    )
    .suggest("wharf service list")
    .suggest("wharf route list"),
  )
}

#[allow(clippy::too_many_arguments)]
async fn run_all_checks(
  state: &AppState,
  snap: &Snapshot,
  net: &Net,
  clients: &ProbeClients,
  resolved: &ResolvedTarget,
  path_checks: &[VerifyPathCheck],
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
  options: &VerifyOptions,
) -> Result<(), ProbeCallError> {
  let live =
    fetch_live_states(state, &snap.world, resolved, deadline, cancel)
      .await?;

  if let Some(svc) = &resolved.service {
    let row = &snap.world.services[svc];
    check_service_container(
      state,
      &snap.world,
      &live,
      svc,
      row,
      items,
      deadline,
      cancel,
    )
    .await?;
    check_service_ports(
      state, snap, svc, row, items, deadline, cancel,
    )
    .await?;
    check_service_monitor(
      state, snap, svc, row, items, deadline, cancel,
    )
    .await?;
  } else {
    let reason = match resolved.kind {
      VerifyTargetKind::EdgeApp => "边缘应用不运行容器与服务端口",
      VerifyTargetKind::Route
        if snap
          .world
          .routes
          .get(&resolved.target)
          .is_some_and(|r| r.spec.redirect.is_some()) =>
      {
        "跳转路由无上游容器与服务端口"
      }
      _ => "外部上游，不归 Wharf 管理容器与端口",
    };
    items.push(make_item(
      "container",
      &resolved.target,
      VerifyItemStatus::Skip,
      reason,
      None,
    ));
    items.push(make_item(
      "port",
      &resolved.target,
      VerifyItemStatus::Skip,
      reason,
      None,
    ));
  }

  let mut probed = vec![false; path_checks.len()];
  if resolved.routes.is_empty() {
    for layer in ["gateway", "link", "dns", "https", "gate"] {
      items.push(make_item(
        layer,
        &resolved.target,
        VerifyItemStatus::Skip,
        "服务未配置域名路由",
        None,
      ));
    }
  } else {
    for host in &resolved.routes {
      if resolved.kind == VerifyTargetKind::EdgeApp {
        verify_edge_route(
          clients,
          host,
          path_checks,
          items,
          deadline,
          cancel,
          options,
        )
        .await?;
        probed.fill(true);
      } else {
        verify_route(
          state,
          snap,
          net,
          clients,
          &live,
          host,
          resolved.service.as_deref(),
          path_checks,
          &mut probed,
          items,
          deadline,
          cancel,
          options,
        )
        .await?;
      }
    }
  }

  for (idx, check) in path_checks.iter().enumerate() {
    if probed[idx] {
      continue;
    }
    if let Some(svc) = &resolved.service {
      let row = &snap.world.services[svc];
      items.push(
        check_service_local_path(
          state, snap, svc, row, check, None, deadline, cancel,
        )
        .await?,
      );
    } else {
      items.push(make_item(
        "path",
        format!(
          "{}{}",
          resolved.target,
          sanitize_path_for_display(&check.path)
        ),
        VerifyItemStatus::Fail,
        "没有可用的活动路由或托管服务端口，无法验证该路径",
        None,
      ));
    }
  }

  Ok(())
}

async fn fetch_live_states(
  state: &AppState,
  world: &World,
  resolved: &ResolvedTarget,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<LiveMap, ProbeCallError> {
  let mut by_server: BTreeMap<String, BTreeSet<String>> =
    BTreeMap::new();
  if let Some(svc) = &resolved.service
    && let Some(row) = world.services.get(svc)
  {
    by_server
      .entry(row.spec.server.clone())
      .or_default()
      .insert(svc.clone());
  }
  for host in &resolved.routes {
    if let Some(route) = world.routes.get(host)
      && let Some(gw_name) = world
        .live_gateway(host, &route.spec)
        .or_else(|| world.route_gateway(&route.spec))
      && let Some(gw) = world.gateways.get(gw_name)
    {
      by_server
        .entry(gw.spec.server.clone())
        .or_default()
        .insert(gateway_project(gw_name));
    }
  }
  if by_server.is_empty() {
    return Ok(LiveMap::new());
  }
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = LIVE_CAP.min(rem);
  let server_names: Vec<String> = by_server.keys().cloned().collect();
  let futures = by_server.into_iter().map(|(server, projects)| {
    let list: Vec<String> = projects.into_iter().collect();
    async move {
      let res: Result<Vec<ProjectState>, ApiError> = state
        .hub
        .call(
          &server,
          AgentOp::ProjectStatus {
            projects: list,
            include_links: false,
          },
          cap,
          None,
          cancel,
        )
        .await;
      let mapped = res.map(|items| {
        items.into_iter().map(|p| (p.project.clone(), p)).collect()
      });
      (server, mapped)
    }
  });
  let entries = tokio::select! {
    biased;
    _ = cancel.cancelled() => return Err(ProbeCallError::Cancelled),
    res = tokio::time::timeout(cap, futures_util::future::join_all(futures)) => match res {
      Ok(entries) => entries,
      Err(_) if remaining(deadline).is_none() => {
        return Err(ProbeCallError::TimedOut);
      }
      Err(_) => server_names
        .into_iter()
        .map(|server| {
          (
            server,
            Err(ApiError::new(
              ErrorCode::Timeout,
              "查询容器状态超时",
            )),
          )
        })
        .collect(),
    },
  };
  if cancel.is_cancelled() {
    return Err(ProbeCallError::Cancelled);
  }
  Ok(entries.into_iter().collect())
}
