//! 只读推演单条 HTTP 请求在 Wharf 期望路由与真实渲染顺序中的命中过程和最终去向。
//!
//! - 不发真实网络请求，不修改状态，不写审计日志；
//! - 来源请求头值与 URL 查询参数仅在内存中用于匹配，不写日志、不在响应中回显。

use std::{net::IpAddr, sync::Arc};

use axum::{Json, extract::State};
use chrono::Utc;
use ipnet::IpNet;
use wharf_api_types::{
  ApiError, ErrorCode,
  route_explain::{
    RouteExplainDestination, RouteExplainFailover,
    RouteExplainModifier, RouteExplainOutcomeKind,
    RouteExplainRequest, RouteExplainStatus, RouteExplainStep,
    RouteExplainView,
  },
  spec::{GatewayKind, GatewaySpec, RouteDnsMode, RouteSpec},
  view::{FailoverPinTarget, Perm},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  render::{Net, Site, route_rules},
  snapshot,
  state::AppState,
  world::{EdgeRow, World},
};

mod auth;
mod caddy;
mod input;
mod modifiers;
mod respond;
mod routing;

#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod regression_tests;
#[cfg(test)]
mod tests;

use input::{BearerCredKind, sanitize_referer_origin};
pub(crate) use input::{ParsedRequest, parse_request};

pub(super) struct EvalCtx<'a> {
  pub world: &'a World,
  pub net: &'a Net,
  pub route_key: &'a str,
  pub route: &'a RouteSpec,
  pub gateway_name: &'a str,
  pub gw_spec: &'a GatewaySpec,
  pub built: &'a snapshot::BuiltRouteSite,
  pub req: &'a ParsedRequest,
  pub now_ms: i64,
}

pub(crate) async fn post(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<RouteExplainRequest>,
) -> ApiResult<RouteExplainView> {
  auth.require(Perm::Read)?;
  let parsed = parse_request(&req)?;
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  if let Some(route_key) =
    find_route_key(&snap.world, &parsed.hostname)
  {
    crate::token_scope::require_route_by_host(
      &auth,
      &snap.world,
      &route_key,
    )?;
    let view = explain_route(
      &snap.world,
      &net,
      &route_key,
      &parsed,
      Utc::now().timestamp_millis(),
    )?;
    return Ok(Json(view));
  }
  if auth.services.is_some() {
    crate::token_scope::require_route_by_host(
      &auth,
      &snap.world,
      &parsed.hostname,
    )?;
  }
  if let Some((edge_name, edge_row)) =
    snap.world.edge_domain(&parsed.hostname)
  {
    return Ok(Json(explain_edge_domain(
      edge_name, edge_row, &parsed,
    )));
  }
  Err(
    ApiError::new(
      ErrorCode::NotFound,
      format!("没有路由 {}", parsed.hostname),
    )
    .with_hint("检查域名是否已配置路由，或是否属于泛域名")
    .suggest("wharf route list")
    .into(),
  )
}

pub(crate) fn find_route_key(
  world: &World,
  host: &str,
) -> Option<String> {
  if world.routes.contains_key(host) {
    return Some(host.to_string());
  }
  if let Some((_, parent)) = host.split_once('.') {
    let wildcard = format!("*.{parent}");
    if world.routes.contains_key(&wildcard) {
      return Some(wildcard);
    }
  }
  None
}

fn explain_edge_domain(
  name: &str,
  edge: &EdgeRow,
  req: &ParsedRequest,
) -> RouteExplainView {
  let kind = edge.spec.kind.as_str();
  let project = edge.spec.project.as_deref().unwrap_or(name);
  let step = step_hit(
    "edge_domain",
    "边缘应用自定义域名",
    &["edge_apps.domains"],
    format!(
      "命中边缘应用 {name}（{kind}，项目 {project}），不经过网关"
    ),
    None,
    Some(format!("edge:{name}")),
    true,
  );
  RouteExplainView {
    request: req.to_input("https"),
    matched_route: req.hostname.clone(),
    gateway: None,
    gateway_kind: "edge".into(),
    failover: None,
    steps: vec![step],
    modifiers: vec![],
    has_unknown: false,
    destination: RouteExplainDestination {
      kind: RouteExplainOutcomeKind::Edge,
      http_status: None,
      target: Some(format!("edge:{name}")),
      service: Some(name.to_string()),
      port: None,
      link: None,
      upstream_path: Some(req.path.clone()),
      upstream_host: None,
      backup_upstreams: vec![],
      upstream_protocol: None,
      preserves_query: false,
    },
    conclusion: format!(
      "不经过网关，由边缘应用 {name}（{kind}，项目 {project}）直接承接"
    ),
  }
}

pub(crate) fn explain_route(
  world: &World,
  net: &Net,
  route_key: &str,
  req: &ParsedRequest,
  now_ms: i64,
) -> Result<RouteExplainView, ApiError> {
  let route = world.routes.get(route_key).ok_or_else(|| {
    ApiError::not_found(format!("没有路由 {route_key}"))
  })?;
  let primary_gw = world
    .route_gateway(&route.spec)
    .ok_or_else(|| {
      ApiError::invalid(format!("路由 {route_key} 没有可用的网关"))
        .suggest("wharf gateway list")
    })?
    .to_string();
  let backup_gw = route.spec.backup_gateway.clone();
  let active_gw = world
    .live_gateway(route_key, &route.spec)
    .unwrap_or(&primary_gw)
    .to_string();
  let on_backup = backup_gw.as_deref() == Some(active_gw.as_str())
    && active_gw != primary_gw;
  let pinned = crate::failover::pinned(route_key).map(|p| match p {
    FailoverPinTarget::Backup => "backup".to_string(),
  });
  let gw_row = world.gateways.get(&active_gw).ok_or_else(|| {
    ApiError::invalid(format!("网关 {active_gw} 不存在"))
      .suggest("wharf gateway list")
  })?;
  let gw_spec = &gw_row.spec;
  let built = snapshot::build_route_site_for_explain(
    world, net, &active_gw, route_key, route,
  )?;

  let failover = RouteExplainFailover {
    primary_gateway: primary_gw.clone(),
    backup_gateway: backup_gw.clone(),
    active_gateway: active_gw.clone(),
    on_backup,
    pinned: pinned.clone(),
    failover_minutes: route.spec.failover_minutes,
  };
  let mut gw_fields = Vec::new();
  if route.spec.gateway.is_some() {
    gw_fields.push("gateway");
  }
  if backup_gw.is_some() {
    gw_fields.push("backup_gateway");
  }
  if route.spec.failover_minutes.is_some() {
    gw_fields.push("failover_minutes");
  }
  if route.spec.dns != RouteDnsMode::Auto {
    gw_fields.push("dns");
  }
  if gw_fields.is_empty() {
    gw_fields.push("gateway");
  }
  let failover_detail = if let Some(backup) = &backup_gw {
    let mins = route.spec.failover_minutes.unwrap_or(5);
    let pin_note = match pinned.as_deref() {
      Some("backup") => "（已手动锁定备用）",
      _ => "",
    };
    let dns_note = if route.spec.dns == RouteDnsMode::Manual {
      "，DNS 为 manual 模式（需人工切换解析）"
    } else {
      ""
    };
    if on_backup {
      format!(
        "当前已切至备用入口 {backup}{pin_note}（主入口 {primary_gw}，切换阈值 {mins} 分钟{dns_note}）"
      )
    } else {
      format!(
        "当前走主入口 {primary_gw}（备用入口 {backup}，切换阈值 {mins} 分钟{dns_note}）"
      )
    }
  } else {
    let dns_note = if route.spec.dns == RouteDnsMode::Manual {
      "，DNS 为 manual 模式"
    } else {
      ""
    };
    format!("使用入口网关 {active_gw}（未配置备用入口{dns_note}）")
  };
  let failover_step = step_hit(
    "gateway_failover",
    "入口与主备网关",
    &gw_fields,
    failover_detail,
    None,
    Some(active_gw.clone()),
    false,
  );

  let ctx = EvalCtx {
    world,
    net,
    route_key,
    route: &route.spec,
    gateway_name: &active_gw,
    gw_spec,
    built: &built,
    req,
    now_ms,
  };

  match gw_spec.kind {
    GatewayKind::Caddy => {
      Ok(caddy::explain_caddy(&ctx, failover, failover_step))
    }
    GatewayKind::CloudflareTunnel => {
      Ok(routing::explain_tunnel(&ctx, failover, failover_step))
    }
  }
}

pub(super) fn step_hit(
  rule: &str,
  label: &str,
  fields: &[&str],
  detail: impl Into<String>,
  http_status: Option<u16>,
  target: Option<String>,
  terminal: bool,
) -> RouteExplainStep {
  RouteExplainStep {
    rule: rule.into(),
    label: label.into(),
    status: RouteExplainStatus::Hit,
    fields: fields.iter().map(|s| (*s).to_string()).collect(),
    detail: detail.into(),
    http_status,
    target,
    terminal,
  }
}

pub(super) fn step_miss(
  rule: &str,
  label: &str,
  fields: &[&str],
  detail: impl Into<String>,
) -> RouteExplainStep {
  RouteExplainStep {
    rule: rule.into(),
    label: label.into(),
    status: RouteExplainStatus::Miss,
    fields: fields.iter().map(|s| (*s).to_string()).collect(),
    detail: detail.into(),
    http_status: None,
    target: None,
    terminal: false,
  }
}

pub(super) fn step_unknown(
  rule: &str,
  label: &str,
  fields: &[&str],
  detail: impl Into<String>,
  http_status: Option<u16>,
) -> RouteExplainStep {
  RouteExplainStep {
    rule: rule.into(),
    label: label.into(),
    status: RouteExplainStatus::Unknown,
    fields: fields.iter().map(|s| (*s).to_string()).collect(),
    detail: detail.into(),
    http_status,
    target: None,
    terminal: false,
  }
}

pub(super) fn ip_matches_any(ip: IpAddr, ranges: &[String]) -> bool {
  let ip = ip.to_canonical();
  ranges.iter().any(|raw| {
    if let Ok(net) = raw.parse::<IpNet>() {
      net.contains(&ip)
    } else if let Ok(addr) = raw.parse::<IpAddr>() {
      addr.to_canonical() == ip
    } else {
      false
    }
  })
}

pub(super) fn effective_internal_ranges(site: &Site) -> Vec<String> {
  if site.internal_ranges.is_empty() {
    route_rules::DEFAULT_INTERNAL_RANGES
      .iter()
      .map(|s| (*s).to_string())
      .collect()
  } else {
    site.internal_ranges.clone()
  }
}

pub(super) fn ip_matcher_label(use_client_ip: bool) -> &'static str {
  if use_client_ip {
    "client_ip（受可信代理配置影响）"
  } else {
    "remote_ip"
  }
}

pub(super) fn abort_dest() -> RouteExplainDestination {
  RouteExplainDestination {
    kind: RouteExplainOutcomeKind::Abort,
    http_status: None,
    target: None,
    service: None,
    port: None,
    link: None,
    upstream_path: None,
    upstream_host: None,
    backup_upstreams: vec![],
    upstream_protocol: None,
    preserves_query: false,
  }
}

pub(super) fn respond_dest(status: u16) -> RouteExplainDestination {
  RouteExplainDestination {
    kind: RouteExplainOutcomeKind::Respond,
    http_status: Some(status),
    target: None,
    service: None,
    port: None,
    link: None,
    upstream_path: None,
    upstream_host: None,
    backup_upstreams: vec![],
    upstream_protocol: None,
    preserves_query: false,
  }
}

pub(super) fn auth_required_dest(
  status: u16,
  target: Option<String>,
) -> RouteExplainDestination {
  RouteExplainDestination {
    kind: RouteExplainOutcomeKind::AuthRequired,
    http_status: Some(status),
    target,
    service: None,
    port: None,
    link: None,
    upstream_path: None,
    upstream_host: None,
    backup_upstreams: vec![],
    upstream_protocol: None,
    preserves_query: false,
  }
}

pub(super) fn redirect_dest(
  status: u16,
  target: String,
  preserves_query: bool,
) -> RouteExplainDestination {
  RouteExplainDestination {
    kind: RouteExplainOutcomeKind::Redirect,
    http_status: Some(status),
    target: Some(target),
    service: None,
    port: None,
    link: None,
    upstream_path: None,
    upstream_host: None,
    backup_upstreams: vec![],
    upstream_protocol: None,
    preserves_query,
  }
}

fn build_conclusion(
  gateway: &str,
  on_backup: bool,
  steps: &[RouteExplainStep],
  dest: &RouteExplainDestination,
) -> (bool, String) {
  let unknown_labels: Vec<&str> = steps
    .iter()
    .filter(|s| s.status == RouteExplainStatus::Unknown)
    .map(|s| s.label.as_str())
    .collect();
  let has_unknown = !unknown_labels.is_empty();
  let gw_prefix = if on_backup {
    format!("经备用入口 {gateway}")
  } else {
    format!("经入口 {gateway}")
  };
  let core = match dest.kind {
    RouteExplainOutcomeKind::Upstream => {
      let target = match (&dest.service, &dest.port, &dest.target) {
        (Some(svc), Some(port), Some(up)) => {
          format!("服务 {svc}:{port}（{up}）")
        }
        (Some(svc), None, Some(up)) => format!("服务 {svc}（{up}）"),
        (_, _, Some(up)) => up.clone(),
        _ => "上游".into(),
      };
      let path = dest
        .upstream_path
        .as_deref()
        .map_or_else(String::new, |p| format!(" 路径 {p}"));
      let backup = if dest.backup_upstreams.is_empty() {
        String::new()
      } else {
        format!("（备用上游 {} 个）", dest.backup_upstreams.len())
      };
      format!("{gw_prefix} 转发至 {target}{path}{backup}")
    }
    RouteExplainOutcomeKind::Redirect => {
      let code = dest.http_status.unwrap_or(301);
      let target = dest.target.as_deref().unwrap_or("");
      let q = if dest.preserves_query {
        "（保留查询参数）"
      } else {
        ""
      };
      format!("{gw_prefix} 返回 {code} 跳转至 {target}{q}")
    }
    RouteExplainOutcomeKind::Respond => {
      let code = dest.http_status.unwrap_or(200);
      let reason = steps
        .iter()
        .rev()
        .find(|s| s.terminal)
        .map_or("", |s| s.label.as_str());
      format!("{gw_prefix} 命中{reason}，直接返回 HTTP {code}")
    }
    RouteExplainOutcomeKind::Abort => {
      let reason = steps
        .iter()
        .rev()
        .find(|s| s.terminal)
        .map_or("拦截规则", |s| s.label.as_str());
      format!("{gw_prefix} 命中{reason}，直接断开连接（abort）")
    }
    RouteExplainOutcomeKind::AuthRequired => {
      let code = dest.http_status.unwrap_or(401);
      if let Some(target) = &dest.target {
        format!("{gw_prefix} 被门禁拦截，返回 {code} 跳转至 {target}")
      } else {
        format!("{gw_prefix} 被认证/门禁拦截，返回 HTTP {code}")
      }
    }
    RouteExplainOutcomeKind::Edge => {
      format!(
        "由边缘应用 {} 直接承接",
        dest.service.as_deref().unwrap_or("")
      )
    }
    RouteExplainOutcomeKind::Unknown => {
      format!("{gw_prefix} 无法静态确定最终去向")
    }
  };
  let conclusion = if has_unknown {
    format!(
      "{core}（前提：通过无法静态判断的 {}）",
      unknown_labels.join("、")
    )
  } else {
    core
  };
  (has_unknown, conclusion)
}

pub(super) fn finalize_view(
  ctx: &EvalCtx<'_>,
  effective_scheme: &str,
  failover: RouteExplainFailover,
  steps: Vec<RouteExplainStep>,
  modifiers: Vec<RouteExplainModifier>,
  destination: RouteExplainDestination,
) -> RouteExplainView {
  let gateway_kind = match ctx.gw_spec.kind {
    GatewayKind::Caddy => "caddy",
    GatewayKind::CloudflareTunnel => "cloudflare_tunnel",
  };
  let (has_unknown, conclusion) = build_conclusion(
    ctx.gateway_name,
    failover.on_backup,
    &steps,
    &destination,
  );
  RouteExplainView {
    request: ctx.req.to_input(effective_scheme),
    matched_route: ctx.route_key.to_string(),
    gateway: Some(ctx.gateway_name.to_string()),
    gateway_kind: gateway_kind.into(),
    failover: Some(failover),
    steps,
    modifiers,
    has_unknown,
    destination,
    conclusion,
  }
}
