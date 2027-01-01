//! 域名零流量与服务低占用的纯判定逻辑。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  resources::LimitSuggestion,
  spec::GatewayKind,
  waste::{WasteCategory, WasteGap, WasteItem},
};

use crate::{
  http_stats::RouteWindowAgg,
  render::Net,
  snapshot::{self, Snapshot},
  traffic::HostRollup,
};

use super::telemetry::{
  DAY_MS, MIN_OBSERVE_DAYS, ServiceRoles, Telemetry, fmt_bytes,
  is_scheduled_service, is_tcp_or_udp_service,
};

const LOW_CPU_MEAN_PCT: f64 = 1.0;
const LOW_CPU_PEAK_PCT: f64 = 5.0;
const LOW_NET_MEAN_BPS: f64 = 1024.0;
const MIB_BYTES: f64 = 1_048_576.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteTrafficOutcome {
  ZeroTraffic { observed_days: u32 },
  HasTraffic,
  Insufficient,
}

pub(super) struct DomainEvalCtx<'a> {
  pub(super) snap: &'a Snapshot,
  pub(super) net: &'a Net,
  pub(super) listen_port: u16,
  pub(super) allowed_services: Option<&'a BTreeSet<String>>,
  pub(super) online_servers: &'a BTreeSet<String>,
  pub(super) telemetry: &'a Telemetry,
  pub(super) rollup: &'a BTreeMap<String, HostRollup>,
  pub(super) live: &'a BTreeMap<String, RouteWindowAgg>,
  pub(super) days: u32,
  pub(super) now: i64,
}

pub(super) struct DomainEvalResult {
  pub(super) items: Vec<WasteItem>,
  pub(super) gaps: Vec<WasteGap>,
  pub(super) outcomes: BTreeMap<String, RouteTrafficOutcome>,
}

pub(super) fn evaluate_domains(
  ctx: &DomainEvalCtx<'_>,
) -> DomainEvalResult {
  let mut items = Vec::new();
  let mut gaps = Vec::new();
  let mut outcomes = BTreeMap::new();

  for (host, route) in &ctx.snap.world.routes {
    if let Some(allowed) = ctx.allowed_services
      && !crate::token_scope::route_spec_in_scope(
        allowed,
        &route.spec,
      )
    {
      continue;
    }
    if route.spec.disabled
      || route.spec.offline
      || route.spec.internal
      || route.spec.expires_at.is_some_and(|at| at < ctx.now)
      || crate::join::is_core_route(
        &ctx.snap.world,
        ctx.net,
        &route.spec,
        ctx.listen_port,
      )
    {
      continue;
    }

    let svc = (!route.spec.service.is_empty())
      .then(|| route.spec.service.clone());
    let gw_names: Vec<&str> =
      ctx.snap.world.route_gateways(&route.spec);
    let gateways: Vec<_> = gw_names
      .iter()
      .filter_map(|name| {
        ctx.snap.world.gateways.get(*name).map(|g| (*name, &g.spec))
      })
      .collect();
    if gateways.is_empty() {
      outcomes
        .insert(host.clone(), RouteTrafficOutcome::Insufficient);
      gaps.push(WasteGap {
        category: WasteCategory::Domain,
        subject: format!("route/{host}"),
        server: None,
        service: svc,
        observed_days: None,
        reason: "路由未绑定有效网关，数据不足，不判为闲置".into(),
      });
      continue;
    }
    if gateways
      .iter()
      .any(|(_, g)| g.kind == GatewayKind::CloudflareTunnel)
    {
      outcomes
        .insert(host.clone(), RouteTrafficOutcome::Insufficient);
      gaps.push(WasteGap {
        category: WasteCategory::Domain,
        subject: format!("route/{host}"),
        server: gateways.first().map(|(_, g)| g.server.clone()),
        service: svc,
        observed_days: None,
        reason:
          "经 Cloudflare 隧道接入，控制面无 HTTP 流量统计，数据不足，不判为闲置"
            .into(),
      });
      continue;
    }

    let gw_servers: Vec<&str> =
      gateways.iter().map(|(_, g)| g.server.as_str()).collect();
    if let Some(offline_srv) = gw_servers
      .iter()
      .copied()
      .find(|srv| !ctx.online_servers.contains(*srv))
    {
      outcomes
        .insert(host.clone(), RouteTrafficOutcome::Insufficient);
      gaps.push(WasteGap {
        category: WasteCategory::Domain,
        subject: format!("route/{host}"),
        server: Some(offline_srv.to_string()),
        service: svc,
        observed_days: None,
        reason: format!(
          "网关服务器 {offline_srv} 的 agent 离线，数据不足，不判为闲置"
        ),
      });
      continue;
    }

    if ctx.days < MIN_OBSERVE_DAYS {
      outcomes
        .insert(host.clone(), RouteTrafficOutcome::Insufficient);
      gaps.push(WasteGap {
        category: WasteCategory::Domain,
        subject: format!("route/{host}"),
        server: gw_servers.first().copied().map(str::to_string),
        service: svc,
        observed_days: Some(ctx.days),
        reason: format!(
          "观察窗口仅 {} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置",
          ctx.days
        ),
      });
      continue;
    }

    let route_age_days = ctx
      .telemetry
      .route_created_at
      .get(host)
      .map(|&at| ((ctx.now - at).max(0) / DAY_MS) as u32);
    if let Some(age) = route_age_days
      && age < MIN_OBSERVE_DAYS
    {
      outcomes
        .insert(host.clone(), RouteTrafficOutcome::Insufficient);
      gaps.push(WasteGap {
        category: WasteCategory::Domain,
        subject: format!("route/{host}"),
        server: gw_servers.first().copied().map(str::to_string),
        service: svc,
        observed_days: Some(age),
        reason: format!(
          "域名创建仅 {age} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置"
        ),
      });
      continue;
    }

    let (min_srv, min_cov_days) = gw_servers
      .iter()
      .map(|srv| {
        let count = ctx
          .telemetry
          .servers
          .get(*srv)
          .map_or(0, |cov| cov.days.len() as u32);
        (*srv, count)
      })
      .min_by_key(|(_, count)| *count)
      .unwrap_or(("", 0));
    if min_cov_days < MIN_OBSERVE_DAYS {
      outcomes
        .insert(host.clone(), RouteTrafficOutcome::Insufficient);
      gaps.push(WasteGap {
        category: WasteCategory::Domain,
        subject: format!("route/{host}"),
        server: Some(min_srv.to_string()),
        service: svc,
        observed_days: Some(min_cov_days),
        reason: format!(
          "网关服务器 {min_srv} 监控数据仅覆盖 {min_cov_days} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置"
        ),
      });
      continue;
    }

    let observed_days = ctx
      .days
      .min(min_cov_days)
      .min(route_age_days.unwrap_or(ctx.days));
    let rollup_entry = ctx.rollup.get(host);
    let live_entry = ctx.live.get(host);
    let reqs = rollup_entry
      .map_or(0, |r| r.reqs)
      .max(live_entry.map_or(0, |r| r.reqs));
    let bytes = rollup_entry
      .map_or(0, |r| r.bytes_in.saturating_add(r.bytes_out))
      .max(
        live_entry
          .map_or(0, |r| r.bytes_in.saturating_add(r.bytes_out)),
      );

    if reqs > 0 || bytes > 0 {
      outcomes.insert(host.clone(), RouteTrafficOutcome::HasTraffic);
      continue;
    }

    outcomes.insert(
      host.clone(),
      RouteTrafficOutcome::ZeroTraffic { observed_days },
    );
    let gw_list: Vec<&str> =
      gateways.iter().map(|(name, _)| *name).collect();
    let caveat = if route.spec.block_scanners {
      format!(
        "网关聚合流量无法自动剥离健康探测与爬虫流量；已开启扫描拦截，可运行 wharf gateway logs {} --access --host {host} --scanners 核对近期访问",
        gw_list[0]
      )
    } else {
      "网关聚合流量无法自动剥离健康探测与爬虫流量；清理前请确认该域名非备用或低频回调入口"
        .into()
    };
    items.push(WasteItem {
      id: format!("domain/{host}"),
      category: WasteCategory::Domain,
      subject: format!("route/{host}"),
      name: host.clone(),
      server: gw_servers.first().copied().map(str::to_string),
      service: svc,
      observed_days: Some(observed_days),
      reclaimable_bytes: None,
      reclaimable_memory_bytes: None,
      reclaimable_summary: Some("1 条公网路由".into()),
      evidence: format!(
        "近 {observed_days} 天经网关 {} 统计为 0 请求、0 字节（复用 inspect top --routes 聚合统计）",
        gw_list.join("、")
      ),
      command: format!("wharf route rm {host}"),
      caveat: Some(caveat),
    });
  }

  DomainEvalResult {
    items,
    gaps,
    outcomes,
  }
}

pub(super) struct ServiceEvalCtx<'a> {
  pub(super) snap: &'a Snapshot,
  pub(super) allowed_services: Option<&'a BTreeSet<String>>,
  pub(super) online_servers: &'a BTreeSet<String>,
  pub(super) telemetry: &'a Telemetry,
  pub(super) roles: &'a ServiceRoles,
  pub(super) route_outcomes:
    &'a BTreeMap<String, RouteTrafficOutcome>,
  pub(super) limit_suggestions: &'a BTreeMap<String, LimitSuggestion>,
  pub(super) days: u32,
  pub(super) now: i64,
}

pub(super) fn evaluate_services(
  ctx: &ServiceEvalCtx<'_>,
) -> (Vec<WasteItem>, Vec<WasteGap>) {
  let mut items = Vec::new();
  let mut gaps = Vec::new();

  for (name, row) in &ctx.snap.world.services {
    if let Some(allowed) = ctx.allowed_services
      && !allowed.contains(name)
    {
      continue;
    }
    if row.spec.stopped {
      continue;
    }
    let Some(server) =
      snapshot::service_runtime_server(ctx.snap, name)
    else {
      continue;
    };
    if server != row.spec.server
      || ctx.snap.pending.migrations.contains_key(name)
    {
      gaps.push(WasteGap {
        category: WasteCategory::Service,
        subject: format!("service/{name}"),
        server: Some(server.to_string()),
        service: Some(name.clone()),
        observed_days: None,
        reason: "服务正在迁移中，数据不足，不判为闲置".into(),
      });
      continue;
    }

    let has_public_http =
      ctx.roles.public_http_services.contains(name);
    let is_layer4 = ctx.roles.layer4_services.contains(name);
    let is_tcp_or_udp =
      is_tcp_or_udp_service(&row.spec, is_layer4, has_public_http);
    let is_scheduled = is_scheduled_service(
      name,
      &row.spec,
      &ctx.telemetry.task_services,
    );
    let is_depended = ctx.roles.depended_services.contains(name);
    let has_explicit_mem_limit =
      crate::rules::resources::service_limit(&row.spec).is_some()
        || row
          .spec
          .container_limits
          .values()
          .any(|l| l.memory_mb.is_some_and(|v| v > 0));
    let non_http_protected = !has_public_http
      || is_tcp_or_udp
      || is_scheduled
      || is_depended;

    // 无公网域名、定时任务、TCP/UDP 或被依赖服务不因零 HTTP 流量判为闲置；
    // 若未配置显式内存上限，则直接跳过。
    if non_http_protected && !has_explicit_mem_limit {
      continue;
    }

    if !ctx.online_servers.contains(server) {
      gaps.push(WasteGap {
        category: WasteCategory::Service,
        subject: format!("service/{name}"),
        server: Some(server.to_string()),
        service: Some(name.clone()),
        observed_days: None,
        reason: format!(
          "服务器 {server} 的 agent 离线，数据不足，不判为闲置"
        ),
      });
      continue;
    }

    if ctx.days < MIN_OBSERVE_DAYS {
      gaps.push(WasteGap {
        category: WasteCategory::Service,
        subject: format!("service/{name}"),
        server: Some(server.to_string()),
        service: Some(name.clone()),
        observed_days: Some(ctx.days),
        reason: format!(
          "观察窗口仅 {} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置",
          ctx.days
        ),
      });
      continue;
    }

    let stats = ctx.telemetry.services.get(name);
    let sample_days = stats.map_or(0, |s| s.days.len() as u32);
    let age_days = ctx
      .telemetry
      .service_created_at
      .get(name)
      .map(|&at| ((ctx.now - at).max(0) / DAY_MS) as u32);
    let observed_days =
      ctx.days.min(sample_days).min(age_days.unwrap_or(ctx.days));
    if observed_days < MIN_OBSERVE_DAYS {
      gaps.push(WasteGap {
        category: WasteCategory::Service,
        subject: format!("service/{name}"),
        server: Some(server.to_string()),
        service: Some(name.clone()),
        observed_days: Some(observed_days),
        reason: format!(
          "服务监控数据仅覆盖 {observed_days} 天，不足 {MIN_OBSERVE_DAYS} 天，数据不足，不判为闲置"
        ),
      });
      continue;
    }

    // 1. 先检查带公网 HTTP 路由且非受保护类的服务是否长期零流量且极低占用。
    let mut emitted_idle_stop = false;
    if !non_http_protected
      && let Some(stats) = stats
      && let Some(cpu_mean) = stats.cpu_mean()
    {
      let net_mean = stats.net_mean_bps();
      if cpu_mean < LOW_CPU_MEAN_PCT
        && stats.cpu_peak < LOW_CPU_PEAK_PCT
        && net_mean < LOW_NET_MEAN_BPS
      {
        let public_hosts: Vec<&String> = ctx
          .snap
          .world
          .routes
          .iter()
          .filter(|(_, r)| {
            !r.spec.disabled
              && !r.spec.offline
              && !r.spec.internal
              && r.spec.expires_at.is_none_or(|at| at >= ctx.now)
              && (r.spec.service == *name
                || r.spec.paths.iter().any(|p| {
                  p.service.as_deref() == Some(name.as_str())
                }))
          })
          .map(|(h, _)| h)
          .collect();
        let mut any_traffic = false;
        let mut any_insufficient = false;
        let mut min_route_days = observed_days;
        for host in &public_hosts {
          match ctx.route_outcomes.get(*host).copied() {
            Some(RouteTrafficOutcome::HasTraffic) => {
              any_traffic = true;
            }
            Some(RouteTrafficOutcome::ZeroTraffic {
              observed_days: d,
            }) => {
              min_route_days = min_route_days.min(d);
            }
            Some(RouteTrafficOutcome::Insufficient) | None => {
              any_insufficient = true;
            }
          }
        }
        if !any_traffic && any_insufficient {
          gaps.push(WasteGap {
            category: WasteCategory::Service,
            subject: format!("service/{name}"),
            server: Some(server.to_string()),
            service: Some(name.clone()),
            observed_days: Some(observed_days),
            reason: format!(
              "近 {observed_days} 天 CPU/网络占用很低，但关联公网路由流量数据不足，不判为闲置"
            ),
          });
          emitted_idle_stop = true;
        } else if !any_traffic && !public_hosts.is_empty() {
          let effective_days = observed_days.min(min_route_days);
          let mem_mean_bytes = stats
            .mem_mean()
            .map(|v| v.round() as u64)
            .filter(|&b| b > 0);
          let mem_peak_bytes = stats.mem_peak.round() as u64;
          items.push(WasteItem {
            id: format!("service/{name}"),
            category: WasteCategory::Service,
            subject: format!("service/{name}"),
            name: name.clone(),
            server: Some(server.to_string()),
            service: Some(name.clone()),
            observed_days: Some(effective_days),
            reclaimable_bytes: None,
            reclaimable_memory_bytes: mem_mean_bytes,
            reclaimable_summary: mem_mean_bytes
              .map(|b| format!("约 {} 内存", fmt_bytes(b))),
            evidence: format!(
              "近 {effective_days} 天关联公网路由均为 0 请求，且 CPU 均值 {cpu_mean:.2}%（峰值 {:.2}%）、内存均值 {}（峰值 {}）、网络均值 {}/s",
              stats.cpu_peak,
              fmt_bytes(mem_mean_bytes.unwrap_or(0)),
              fmt_bytes(mem_peak_bytes),
              fmt_bytes(net_mean.round() as u64),
            ),
            command: format!("wharf service stop {name}"),
            caveat: Some(
              "停止前请确认无后台轮询或低频访问；若彻底下线可改用 wharf service rm"
                .into(),
            ),
          });
          emitted_idle_stop = true;
        }
      }
    }

    // 2. 复用 inspect top --limits-suggest 检查内存上限显著过大（与 HTTP 流量无关）。
    if !emitted_idle_stop
      && let Some(lim) = ctx.limit_suggestions.get(name)
      && lim.memory_class == "overprovisioned"
      && lim.oom_points == 0
      && let (Some(cur_mb), Some(rec_mb)) =
        (lim.current_memory_mb, lim.memory_mb)
      && f64::from(rec_mb) < cur_mb
    {
      let excess_bytes = ((cur_mb - f64::from(rec_mb)).max(0.0)
        * MIB_BYTES)
        .round() as u64;
      let peak_mb = lim.memory.peak.unwrap_or(0.0);
      let mean_mb = lim.memory.mean.unwrap_or(0.0);
      let command = match &lim.container {
        Some(container) => format!(
          "wharf service limits {name} --container {container} --memory {rec_mb}"
        ),
        None => {
          format!("wharf service limits {name} --memory {rec_mb}")
        }
      };
      items.push(WasteItem {
        id: format!("service/{name}/memory_limit"),
        category: WasteCategory::Service,
        subject: format!("service/{name}"),
        name: name.clone(),
        server: Some(server.to_string()),
        service: Some(name.clone()),
        observed_days: Some(observed_days),
        reclaimable_bytes: None,
        reclaimable_memory_bytes: Some(excess_bytes),
        reclaimable_summary: Some(format!(
          "{} 内存上限（{} MiB -> {rec_mb} MiB）",
          fmt_bytes(excess_bytes),
          cur_mb.round() as u64,
        )),
        evidence: format!(
          "近 {observed_days} 天内存上限 {cur_mb:.0} MiB，均值 {mean_mb:.1} MiB、峰值 {peak_mb:.1} MiB，无 OOM，建议下调至 {rec_mb} MiB（复用 inspect top 资源上限建议）"
        ),
        command,
        caveat: None,
      });
    }
  }

  (items, gaps)
}
