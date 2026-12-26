use std::{
  collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration,
};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  access_logs::{
    AccessIpHostCount, AccessIpSummary, AccessLogEntry,
    AccessLogsRequest, AccessLogsResult, MAX_TAIL,
  },
  agent::AgentOp,
  spec::GatewayKind,
  view::Perm,
};

use crate::{
  api::{ApiResult, gateway_not_found},
  auth::Auth,
  log_search::{anchor_time, parse_rfc3339_utc},
  snapshot,
  state::AppState,
};

#[derive(Deserialize)]
pub struct AccessLogsQuery {
  host: Option<String>,
  status: Option<String>,
  path: Option<String>,
  method: Option<String>,
  since: Option<String>,
  tail: Option<u32>,
  #[serde(default)]
  sanitize: bool,
  #[serde(default)]
  scanners: bool,
  #[serde(default)]
  ip_summary: bool,
}

fn status_code(code: &str) -> Option<u16> {
  if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let code = code.parse().ok()?;
  (100..=599).contains(&code).then_some(code)
}

fn parse_status(value: &str) -> Result<Vec<(u16, u16)>, ApiError> {
  value
    .split(',')
    .map(|part| {
      let part = part.trim();
      match part.as_bytes() {
        [first @ b'1'..=b'5', b'x', b'x'] => {
          let start = u16::from(*first - b'0') * 100;
          Some((start, start + 99))
        }
        _ => {
          if let Some((start, end)) = part.split_once('-') {
            let (start, end) =
              (status_code(start)?, status_code(end)?);
            (start <= end).then_some((start, end))
          } else {
            let code = status_code(part)?;
            Some((code, code))
          }
        }
      }
    })
    .collect::<Option<Vec<_>>>()
    .ok_or_else(|| {
      ApiError::invalid("状态码筛选格式无效")
        .with_hint("写成 502、5xx、400-499，或逗号分隔如 401,403,5xx")
    })
}

pub async fn gateway(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<AccessLogsQuery>,
) -> ApiResult<AccessLogsResult> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&state.db).await?;
  Ok(Json(fetch(&state, &snap, &name, query).await?))
}

pub async fn route(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
  Query(mut query): Query<AccessLogsQuery>,
) -> ApiResult<AccessLogsResult> {
  auth.require(Perm::Read)?;
  let sanitize = query.sanitize;
  query.scanners = false;
  let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
  let snap = snapshot::load(&state.db).await?;
  let route = snap.world.routes.get(&host).ok_or_else(|| {
    ApiError::not_found(format!("域名 {host} 不存在"))
      .suggest("wharf route list")
  })?;
  let name =
    snap.world.live_gateway(&host, &route.spec).ok_or_else(|| {
      ApiError::invalid(format!("域名 {host} 没有入口"))
    })?;
  query.host = Some(host);
  let mut result = fetch(&state, &snap, name, query).await?;
  if let Some(backup) = &route.spec.backup_gateway {
    let note = if name == backup {
      format!("本次查询活跃的备用网关 {name}")
    } else {
      format!(
        "本次只查询主网关 {name}。备用网关可用 wharf gateway logs {backup} --access 单独查询"
      )
    };
    let note = if sanitize {
      let ctx =
        crate::log_redact::SanitizeContext::from_snapshot(&snap);
      crate::log_redact::sanitize_text(&note, &ctx)
    } else {
      note
    };
    result.warnings.push(note);
  }
  Ok(Json(result))
}

async fn fetch(
  state: &AppState,
  snap: &snapshot::Snapshot,
  name: &str,
  query: AccessLogsQuery,
) -> Result<AccessLogsResult, ApiError> {
  let gateway = snap
    .world
    .gateways
    .get(name)
    .ok_or_else(|| gateway_not_found(name))?;
  if gateway.spec.kind != GatewayKind::Caddy {
    return Err(ApiError::invalid(format!(
      "{name} 是 Cloudflare 隧道，本地没有访问日志，到 Cloudflare 控制台看"
    )));
  }
  if query.scanners
    && state.hub.gateway_snippets(&gateway.spec.server) == Some(false)
  {
    return Err(
      ApiError::invalid("网关 agent 不支持扫描统计").suggest(
        format!("wharf server upgrade {}", gateway.spec.server),
      ),
    );
  }
  let status =
    query.status.as_deref().map(parse_status).transpose()?;
  let since = query
    .since
    .as_deref()
    .filter(|value| !value.trim().is_empty())
    .map(|value| {
      anchor_time(value, Utc::now())
        .and_then(|time| parse_rfc3339_utc(&time))
        .ok_or_else(|| {
          ApiError::invalid(format!("时间范围 {value} 看不懂"))
            .with_hint(
              "写成 30m、2h、3d，或 2026-11-22T08:00:00+08:00",
            )
        })
    })
    .transpose()?;
  let job = AccessLogsRequest {
    gateway: name.to_string(),
    host: query.host,
    status,
    path: query.path,
    method: query.method,
    since,
    tail: query.tail.unwrap_or(200).min(MAX_TAIL),
    scanners: query.scanners,
    ip_summary: query.ip_summary,
  };
  let mut result: AccessLogsResult = state
    .hub
    .call(
      &gateway.spec.server,
      AgentOp::AccessLogs(job),
      Duration::from_secs(30),
      None,
      &CancellationToken::new(),
    )
    .await?;
  if query.ip_summary
    && result.top_ips.is_empty()
    && !result.entries.is_empty()
  {
    result.top_ips = summarize_entries(&result.entries);
  }
  if result.missing {
    result.warnings.push(
      "网关还没开访问日志或还没有请求；刚升级的话先 wharf plan && wharf apply 让网关热重载".into(),
    );
  }
  if !result.top_ips.is_empty() {
    let cfg = state
      .db
      .call(|c| crate::auto_ban::load_config_from_conn(c))
      .await?;
    let protection = crate::auto_ban::build_protection_context(
      state,
      snap,
      &cfg,
      crate::db::now_ms(),
    )
    .await;
    for row in &mut result.top_ips {
      row.protected_reason =
        row.ip.parse::<IpAddr>().ok().and_then(|ip| {
          if query.sanitize
            && protection
              .server_public_ips
              .contains_key(&ip.to_canonical())
          {
            Some("受管服务器 <server>".into())
          } else {
            protection.protected_reason(ip)
          }
        });
    }
    result.top_ips.sort_by_key(|r| r.protected_reason.is_some());
  }
  if query.sanitize {
    let ctx = crate::log_redact::SanitizeContext::from_snapshot(snap);
    for entry in &mut result.entries {
      entry.host =
        crate::log_redact::sanitize_text(&entry.host, &ctx);
      entry.client_ip =
        crate::log_redact::sanitize_text(&entry.client_ip, &ctx);
      entry.path =
        crate::log_redact::sanitize_text(&entry.path, &ctx);
      entry.query =
        crate::log_redact::sanitize_text(&entry.query, &ctx);
    }
    if let Some(stats) = &mut result.scanner_stats {
      for ip in &mut stats.top_ips {
        ip.ip = crate::log_redact::sanitize_text(&ip.ip, &ctx);
      }
    }
    for row in &mut result.top_ips {
      row.ip = crate::log_redact::sanitize_text(&row.ip, &ctx);
      for h in &mut row.hosts {
        h.host = crate::log_redact::sanitize_text(&h.host, &ctx);
      }
      for p in &mut row.sample_paths {
        *p = crate::log_redact::sanitize_text(p, &ctx);
      }
    }
    for warning in &mut result.warnings {
      *warning = crate::log_redact::sanitize_text(warning, &ctx);
    }
  } else {
    for entry in &mut result.entries {
      entry.path = crate::log_redact::redact_text(&entry.path);
      entry.query = crate::log_redact::redact_text(&entry.query);
    }
    for row in &mut result.top_ips {
      for p in &mut row.sample_paths {
        *p = crate::log_redact::redact_text(p);
      }
    }
    for warning in &mut result.warnings {
      *warning = crate::log_redact::redact_text(warning);
    }
  }
  Ok(result)
}

/// 兼容旧版 agent（尚不支持 ip_summary）时，从返回的明细条目汇总出每 IP 命中统计（total 置 0 表示未知）。
pub(crate) fn summarize_entries(
  entries: &[AccessLogEntry],
) -> Vec<AccessIpSummary> {
  let mut by_ip = BTreeMap::<
    IpAddr,
    (usize, BTreeMap<String, usize>, Vec<String>),
  >::new();
  for entry in entries {
    let Ok(ip) = entry.client_ip.parse::<IpAddr>() else {
      continue;
    };
    let row = by_ip.entry(ip.to_canonical()).or_default();
    row.0 += 1;
    if !entry.host.is_empty() {
      *row.1.entry(entry.host.to_ascii_lowercase()).or_default() += 1;
    }
    if row.2.len() < 5 {
      let sample = format!(
        "{} {}",
        entry.method,
        entry.path.chars().take(100).collect::<String>()
      );
      if !row.2.contains(&sample) {
        row.2.push(sample);
      }
    }
  }
  let mut ranked: Vec<_> = by_ip.into_iter().collect();
  ranked.sort_by_key(|(ip, (count, _, _))| {
    (std::cmp::Reverse(*count), *ip)
  });
  ranked
    .into_iter()
    .take(30)
    .map(|(ip, (matched, hosts_map, sample_paths))| {
      let mut hosts: Vec<_> = hosts_map.into_iter().collect();
      hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
      AccessIpSummary {
        protected_reason: None,
        ip: ip.to_string(),
        matched,
        total: 0,
        hosts: hosts
          .into_iter()
          .take(20)
          .map(|(host, count)| AccessIpHostCount { host, count })
          .collect(),
        sample_paths,
      }
    })
    .collect()
}

/// 跨全部在线 Caddy 网关汇总窗口内命中指定状态码或扫描器的来源 IP（合并多网关，兼容旧版 agent）。
pub(crate) async fn summarize_online_caddy_ips(
  state: &AppState,
  snap: &snapshot::Snapshot,
  host: Option<&str>,
  status: Option<Vec<(u16, u16)>>,
  scanners: bool,
  since: DateTime<Utc>,
  timeout: Duration,
) -> Vec<AccessIpSummary> {
  let gateways: Vec<(String, String)> = snap
    .world
    .gateways
    .iter()
    .filter(|(_, g)| {
      g.spec.kind == GatewayKind::Caddy
        && state.hub.is_online(&g.spec.server)
    })
    .map(|(name, g)| (name.clone(), g.spec.server.clone()))
    .collect();
  if gateways.is_empty() {
    return Vec::new();
  }
  let futs = gateways.into_iter().map(|(gw, server)| {
    let status = status.clone();
    async move {
      let job = AccessLogsRequest {
        gateway: gw,
        host: host.map(str::to_owned),
        status,
        path: None,
        method: None,
        since: Some(since),
        // 兼容旧版 agent：旧版忽略 ip_summary，tail=500 仍可兜底返回明细再聚合。
        tail: if scanners { 0 } else { 500 },
        scanners,
        ip_summary: true,
      };
      let res = state
        .hub
        .call::<AccessLogsResult>(
          &server,
          AgentOp::AccessLogs(job),
          timeout,
          None,
          &CancellationToken::new(),
        )
        .await;
      match res {
        Ok(mut r) => {
          if r.top_ips.is_empty() {
            if !r.entries.is_empty() {
              r.top_ips = summarize_entries(&r.entries);
            } else if let Some(stats) = &r.scanner_stats {
              r.top_ips = stats
                .top_ips
                .iter()
                .map(|s| AccessIpSummary {
                  protected_reason: None,
                  ip: s.ip.clone(),
                  matched: s.count,
                  total: 0,
                  hosts: Vec::new(),
                  sample_paths: Vec::new(),
                })
                .collect();
            }
          }
          r.top_ips
        }
        Err(_) => Vec::new(),
      }
    }
  });
  let lists = futures_util::future::join_all(futs).await;
  merge_ip_summaries(lists.into_iter().flatten())
}

pub(crate) fn merge_ip_summaries(
  rows: impl IntoIterator<Item = AccessIpSummary>,
) -> Vec<AccessIpSummary> {
  #[derive(Default)]
  struct Acc {
    matched: usize,
    total: usize,
    any_unknown_total: bool,
    hosts: BTreeMap<String, usize>,
    paths: Vec<String>,
  }
  let mut by_ip = BTreeMap::<IpAddr, Acc>::new();
  for row in rows {
    let Ok(ip) = row.ip.parse::<IpAddr>() else {
      continue;
    };
    let acc = by_ip.entry(ip.to_canonical()).or_default();
    acc.matched = acc.matched.saturating_add(row.matched);
    if row.total == 0 {
      acc.any_unknown_total = true;
    } else {
      acc.total = acc.total.saturating_add(row.total);
    }
    for h in row.hosts {
      let host = h.host.to_ascii_lowercase();
      if !host.is_empty() {
        *acc.hosts.entry(host).or_default() += h.count;
      }
    }
    for p in row.sample_paths {
      if acc.paths.len() < 5 {
        let clean = crate::log_redact::redact_text(&p);
        if !acc.paths.contains(&clean) {
          acc.paths.push(clean);
        }
      }
    }
  }
  let mut ranked: Vec<_> = by_ip.into_iter().collect();
  ranked
    .sort_by_key(|(ip, acc)| (std::cmp::Reverse(acc.matched), *ip));
  ranked
    .into_iter()
    .take(50)
    .map(|(ip, acc)| {
      let mut hosts: Vec<_> = acc.hosts.into_iter().collect();
      hosts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
      AccessIpSummary {
        protected_reason: None,
        ip: ip.to_string(),
        matched: acc.matched,
        total: if acc.any_unknown_total { 0 } else { acc.total },
        hosts: hosts
          .into_iter()
          .take(20)
          .map(|(host, count)| AccessIpHostCount { host, count })
          .collect(),
        sample_paths: acc.paths,
      }
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_status_filters() {
    for (value, expected) in [
      ("502", vec![(502, 502)]),
      ("5xx", vec![(500, 599)]),
      ("400-499", vec![(400, 499)]),
      ("401,403,5xx", vec![(401, 401), (403, 403), (500, 599)]),
    ] {
      assert_eq!(parse_status(value).unwrap(), expected);
    }
    for value in ["6xx", "abc", "499-400"] {
      assert_eq!(
        parse_status(value).unwrap_err().code,
        wharf_api_types::ErrorCode::InvalidInput
      );
    }
  }
}
