//! 触发告警的页面入口、最近部署和日志。

use std::{net::IpAddr, time::Duration};

use chrono::{TimeDelta, Utc};
use rusqlite::{OptionalExtension, params};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  agent::{AgentOp, ContainerProcRow, ServiceTopResult},
  view::{
    AlertMeta, AlertOffenderIp, AutoBanMode, AutoBanScopePolicy,
  },
};

use crate::{db, notify::Event, snapshot, state::AppState};

#[cfg_attr(not(test), allow(dead_code))]
pub async fn enrich(
  state: &AppState,
  rule: &str,
  subject: Option<&str>,
  event: Event,
) -> Event {
  enrich_with_meta(state, rule, subject, event, None, db::now_ms())
    .await
    .0
}

pub async fn enrich_with_meta(
  state: &AppState,
  rule: &str,
  subject: Option<&str>,
  mut event: Event,
  mut meta: Option<AlertMeta>,
  now: i64,
) -> (Event, Option<AlertMeta>) {
  if matches!(
    rule,
    "container_restarting"
      | "monitor_failed"
      | "http_5xx"
      | "oom_killed"
  ) && let Some(service) = subject
  {
    let name = service.to_string();
    if let Ok(Some(at)) = state
      .db
      .call(move |c| {
        c.query_row(
          "SELECT d.created_at FROM deployments d JOIN resources r
             ON r.kind = 'service' AND r.name = d.service AND d.instance_id = json_extract(r.meta, '$.instance_id')
           WHERE d.service = ?1 ORDER BY d.id DESC LIMIT 1",
          [name],
          |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(db::sql_err)
      })
      .await
    {
      event.body.push_str(&format!("\n最近部署：{}", ago(at)));
    }
    let include_logs = if rule == "http_5xx" {
      false
    } else {
      match state
        .db
        .call(|c| db::setting(c, "alerts.include_logs"))
        .await
      {
        Ok(value) => value.is_some(),
        Err(_) => {
          tracing::warn!("读取告警日志开关失败");
          false
        }
      }
    };
    if include_logs {
      match snapshot::load(&state.db).await {
        Ok(snap) => {
          if let Some(row) = snap.world.services.get(service)
            && let Some(server) =
              snapshot::service_runtime_server(&snap, service)
          {
            let secrets =
              crate::log_redact::service_values(&row.spec);
            let logs = tokio::time::timeout(
              Duration::from_secs(8),
              state.hub.call::<String>(
                server,
                AgentOp::Logs {
                  project: service.to_string(),
                  container: None,
                  tail: 30,
                  follow: false,
                  since: None,
                  until: None,
                },
                Duration::from_secs(5),
                None,
                &CancellationToken::new(),
              ),
            )
            .await;
            let logs = match logs {
              Ok(Ok(logs)) => redact_and_trim(&logs, &secrets),
              _ => "（获取失败）".into(),
            };
            event.body.push_str(&format!("\n最近日志：\n{logs}"));
          }
        }
        Err(_) => event.body.push_str("\n最近日志：\n（获取失败）"),
      }
    }
  }
  if rule == "disk_forecast"
    && let Some(server) = subject
  {
    let top = crate::disk::top(state, server, 3).await;
    if !top.is_empty() {
      event.body.push_str(&format!(
        "\n占得最多的服务：{}",
        crate::disk::top_text(&top)
      ));
    }
    if let Some(ghost) =
      crate::disk::ghost_summary(state, server).await
    {
      event.body.push_str(&format!("\n{ghost}"));
    }
  }
  if let Some(section) =
    capture_process_snapshot(state, rule, subject, &event.title).await
  {
    event.body.push_str(&section);
  }
  if matches!(rule, "route_401_403_surge" | "route_429_surge")
    && let Some(host) = subject
  {
    enrich_route_offenders(
      state, rule, host, &mut event, &mut meta, now,
    )
    .await;
  }
  if let Some(url) = crate::join::default_url(state).await {
    event.body.push_str(&format!(
      "\n查看：{}{}",
      url.trim_end_matches('/'),
      page_path(rule, subject)
    ));
  }
  (event, meta)
}

async fn enrich_route_offenders(
  state: &AppState,
  rule: &str,
  host: &str,
  event: &mut Event,
  meta: &mut Option<AlertMeta>,
  now: i64,
) {
  let Ok(snap) = snapshot::load(&state.db).await else {
    return;
  };
  let status_ranges = if rule == "route_429_surge" {
    vec![(429, 429)]
  } else {
    vec![(401, 401), (403, 403)]
  };
  let since = Utc::now() - TimeDelta::minutes(5);
  let fetch = |filter| {
    crate::access_logs::summarize_online_caddy_ips(
      state,
      &snap,
      filter,
      Some(status_ranges.clone()),
      false,
      since,
      Duration::from_secs(6),
    )
  };
  let gateway = snap
    .world
    .routes
    .get(host)
    .and_then(|r| snap.world.live_gateway(host, &r.spec))
    .map(str::to_string);
  let cfg = state
    .db
    .call(|c| crate::auto_ban::load_config_from_conn(c))
    .await
    .unwrap_or_default();
  // 分级前先按域名过滤日志，自动封禁仍使用跨域名统计。
  let filter = (rule == "route_401_403_surge").then_some(host);
  let (summaries, global) = if filter.is_some()
    && cfg.http_401_403.mode != AutoBanMode::Off
  {
    tokio::join!(fetch(filter), fetch(None))
  } else {
    (fetch(filter).await, Vec::new())
  };
  let protection = crate::auto_ban::build_protection_context(
    state, &snap, &cfg, now,
  )
  .await;
  let caddy_routes =
    crate::auto_ban::managed_caddy_routes(&snap.world);

  let host_lower = host.to_ascii_lowercase();
  let mut offenders = Vec::new();
  for row in &summaries {
    if !row.hosts.is_empty()
      && !row
        .hosts
        .iter()
        .any(|h| h.host.eq_ignore_ascii_case(&host_lower))
    {
      continue;
    }
    let Ok(ip) = row.ip.parse::<IpAddr>() else {
      continue;
    };
    let hosts: Vec<String> =
      row.hosts.iter().map(|h| h.host.clone()).collect();
    let (suggested_scope, suggested_target) =
      crate::auto_ban::decide_ban_scope(
        AutoBanScopePolicy::Adaptive,
        &hosts,
        &caddy_routes,
      );
    offenders.push(AlertOffenderIp {
      ip: ip.to_canonical().to_string(),
      count: row.matched,
      total: row.total,
      hosts,
      paths: {
        let mut seen = std::collections::BTreeSet::new();
        row
          .sample_paths
          .iter()
          .filter(|p| {
            seen.insert(
              p.split_once(' ').map_or(p.as_str(), |(_, path)| path),
            )
          })
          .take(3)
          .cloned()
          .collect()
      },
      suggested_scope,
      suggested_target,
      protected_reason: protection.protected_reason(ip),
    });
  }
  // 先看完所有来源，再截取展示条目，避免漏掉排行靠后的集中请求。
  if rule == "route_401_403_surge"
    && let Some(i) =
      offenders.iter().position(crate::rules::suspect_source)
    && i >= 10
  {
    offenders.swap(9, i);
  }
  offenders.truncate(10);

  let auto_actions = if !global.is_empty() {
    crate::auto_ban::evaluate_401_from_alert(
      state, &snap, &global, now,
    )
    .await
  } else {
    Vec::new()
  };

  if !offenders.is_empty() {
    event.body.push_str("\n来源 IP 排行（近 5 分钟）：");
    for item in offenders.iter().take(5) {
      let scope_desc = if item.hosts.len() > 1 {
        format!("跨 {} 个域名", item.hosts.len())
      } else {
        format!("仅 {host}")
      };
      let total_part = if item.total > 0 {
        format!("，总 {} 次", item.total)
      } else {
        String::new()
      };
      event.body.push_str(&format!(
        "\n- {}：{} 次（{}{}）",
        item.ip, item.count, scope_desc, total_part
      ));
    }
  }
  if !auto_actions.is_empty() {
    event.body.push_str("\n自动处置：");
    for act in &auto_actions {
      event.body.push_str(&format!("\n- {}", act.summary));
    }
  }
  if !offenders.is_empty()
    || !auto_actions.is_empty()
    || gateway.is_some()
  {
    let entry = meta.get_or_insert_with(AlertMeta::default);
    entry.offenders = offenders;
    entry.auto_actions.extend(auto_actions);
    if entry.gateway.is_none() {
      entry.gateway = gateway;
    }
  }
}

async fn capture_process_snapshot(
  state: &AppState,
  rule: &str,
  subject: Option<&str>,
  title: &str,
) -> Option<String> {
  let subject = subject?;
  let is_host_rule = matches!(
    rule,
    "host_cpu_high"
      | "host_mem_high"
      | "host_swap_high"
      | "host_swap_thrash"
  );
  let is_svc_rule = !is_host_rule
    && (matches!(rule, "svc_mem_near_limit" | "oom_killed")
      || is_custom_resource_rule(state, rule).await);
  if !is_host_rule && !is_svc_rule {
    return None;
  }
  let snap = snapshot::load(&state.db).await.ok()?;
  let (server, service, limit) = if is_svc_rule {
    let server =
      snapshot::service_runtime_server(&snap, subject)?.to_string();
    (server, subject.to_string(), 8u32)
  } else {
    let by_cpu = rule == "host_cpu_high";
    let svc = top_service_on_server(&snap, subject, by_cpu)?;
    (subject.to_string(), svc, 5u32)
  };
  if !state.hub.can_obs(&server) {
    return None;
  }
  let top = tokio::time::timeout(
    Duration::from_secs(6),
    state.hub.call::<ServiceTopResult>(
      &server,
      AgentOp::ServiceTop {
        project: service.clone(),
        limit,
      },
      Duration::from_secs(5),
      None,
      &CancellationToken::new(),
    ),
  )
  .await
  .ok()?
  .ok()?;
  if top.rows.is_empty() {
    return None;
  }
  let table = format_process_snapshot(&top.rows);
  save_resource_snapshot(state, &service, rule, title, &table).await;
  Some(format!("\n进程快照（服务 {service}）：\n{table}"))
}

async fn is_custom_resource_rule(
  state: &AppState,
  rule: &str,
) -> bool {
  let name = rule.to_string();
  state
    .db
    .call(move |c| {
      let metric: Option<String> = c
        .query_row(
          "SELECT metric FROM alert_custom_rules WHERE name = ?1",
          [name],
          |r| r.get(0),
        )
        .optional()
        .map_err(db::sql_err)?;
      Ok(matches!(
        metric.as_deref(),
        Some("svc.cpu" | "svc.mem" | "svc.mem_pct")
      ))
    })
    .await
    .unwrap_or(false)
}

fn top_service_on_server(
  snap: &snapshot::Snapshot,
  server: &str,
  by_cpu: bool,
) -> Option<String> {
  if let Some(metrics) = snap
    .agent(server)
    .and_then(|a| a.report.as_ref())
    .and_then(|r| r.metrics.as_ref())
  {
    let best = metrics
      .projects
      .iter()
      .filter(|(name, _)| {
        snap.world.services.get(name.as_str()).is_some_and(|row| {
          !row.spec.stopped
            && snapshot::service_runtime_server(snap, name)
              == Some(server)
        })
      })
      .max_by(|(_, a), (_, b)| {
        if by_cpu {
          a.cpu.total_cmp(&b.cpu)
        } else {
          a.mem.cmp(&b.mem)
        }
      })
      .map(|(name, _)| name.clone());
    if best.is_some() {
      return best;
    }
  }
  snap
    .world
    .services
    .iter()
    .find(|(name, row)| {
      !row.spec.stopped
        && snapshot::service_runtime_server(snap, name)
          == Some(server)
    })
    .map(|(name, _)| name.clone())
}

fn format_process_snapshot(rows: &[ContainerProcRow]) -> String {
  rows
    .iter()
    .map(|r| {
      format!(
        "  {}  PID {}  CPU {:.1}%  RSS {:.1} MiB  {}",
        r.container,
        r.pid,
        r.cpu_pct,
        r.rss_kb as f64 / 1024.0,
        r.command
      )
    })
    .collect::<Vec<_>>()
    .join("\n")
}

async fn save_resource_snapshot(
  state: &AppState,
  service: &str,
  rule: &str,
  title: &str,
  snapshot_text: &str,
) {
  let Some(_write) = state.core_move.background_write("保存进程快照")
  else {
    return;
  };
  let now = db::now_ms();
  let cutoff = now - 14 * 86_400_000;
  let service = service.to_string();
  let rule = rule.to_string();
  let title = title.to_string();
  let snapshot_text = snapshot_text.to_string();
  let _ = state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO resource_snapshots (at, service, rule, title, snapshot)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now, service, rule, title, snapshot_text],
      )
      .map_err(db::sql_err)?;
      c.execute(
        "DELETE FROM resource_snapshots
         WHERE at < ?1
            OR id NOT IN (SELECT id FROM resource_snapshots ORDER BY id DESC LIMIT 200)",
        [cutoff],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await;
}

/// 服务器恢复在线：离线了多久，这台机器上的服务现在是不是都起来了。
/// 断电、断网恢复后不用自己挨个去看。
pub async fn back_online(
  state: &AppState,
  server: &str,
  since: Option<i64>,
  mut event: Event,
) -> Event {
  if let Some(since) = since {
    event.body.push_str(&format!(
      "，离线约 {}",
      duration(db::now_ms() - since)
    ));
  }
  let Ok(snap) = snapshot::load(&state.db).await else {
    return event;
  };
  let services: Vec<(String, bool)> = snap
    .world
    .services
    .iter()
    .filter(|(n, _)| {
      snapshot::service_runtime_server(&snap, n) == Some(server)
    })
    .map(|(n, r)| (n.clone(), !r.spec.stopped))
    .collect();
  if services.is_empty() {
    return event;
  }
  let projects = services.iter().map(|(n, _)| n.clone()).collect();
  let live = snapshot::project_status(
    &state.hub,
    server,
    projects,
    Duration::from_secs(15),
  )
  .await;
  let Ok(live) = live else {
    event.body.push_str(
      "\n这台机器上的服务现状查不到，稍后用 wharf status 看",
    );
    return event;
  };
  event.body.push_str(&services_summary(&services, &live));
  event
}

/// `want` 是（服务，按配置应该在运行）。
fn services_summary(
  want: &[(String, bool)],
  live: &std::collections::BTreeMap<
    String,
    wharf_api_types::agent::ProjectState,
  >,
) -> String {
  let down: Vec<&str> = want
    .iter()
    .filter(|(n, running)| {
      *running && !live.get(n).is_some_and(|p| p.all_running())
    })
    .map(|(n, _)| n.as_str())
    .collect();
  let total = want.iter().filter(|(_, r)| *r).count();
  if down.is_empty() {
    format!("\n受影响的 {total} 个服务都已恢复运行")
  } else {
    format!(
      "\n受影响的 {total} 个服务里还有 {} 个没在运行：{}",
      down.len(),
      down.join("、")
    )
  }
}

fn duration(ms: i64) -> String {
  let minutes = (ms / 60_000).max(1);
  if minutes < 60 {
    format!("{minutes} 分钟")
  } else if minutes < 48 * 60 {
    format!("{} 小时 {} 分钟", minutes / 60, minutes % 60)
  } else {
    format!("{} 天", minutes / (24 * 60))
  }
}

fn page_path(rule: &str, subject: Option<&str>) -> String {
  let Some(subject) = subject else {
    return "/inbox".into();
  };
  let name = urlencoding::encode(subject);
  match rule {
    "probe_vantage" if subject == crate::probe::UNKNOWN_CORE => {
      "/inbox".into()
    }
    "probe_vantage" | "server_offline" | "host_cpu_high"
    | "host_mem_high" | "host_swap_high" | "host_swap_thrash"
    | "inode_high" | "agent_mem_high" | "clock_skew"
    | "traffic_quota" => {
      format!("/servers/{name}")
    }
    "disk_forecast" => format!("/servers/{name}?tab=disk"),
    "container_restarting" | "http_5xx" | "oom_killed" => {
      format!("/services/{name}?tab=logs")
    }
    "infra_oom_killed" => {
      if let Some(rest) = subject.strip_prefix("server:")
        && let Some((srv, _)) = rest.split_once(':')
      {
        format!("/servers/{}", urlencoding::encode(srv))
      } else if subject.starts_with("gateway:") {
        "/domains?tab=entries".into()
      } else if subject.starts_with("task:") {
        "/tasks".into()
      } else {
        "/inbox".into()
      }
    }
    "monitor_failed" | "svc_mem_near_limit" | "heartbeat_late" => {
      format!("/services/{name}?tab=metrics")
    }
    "log_keyword" | "port_down" => {
      let service = subject.split_once(':').map_or(subject, |s| s.0);
      format!(
        "/services/{}?tab=metrics",
        urlencoding::encode(service)
      )
    }
    "mem_forecast" => {
      if let Some(service) = subject.strip_prefix("服务 ") {
        format!(
          "/services/{}?tab=metrics",
          urlencoding::encode(service)
        )
      } else if let Some(server) = subject.strip_prefix("服务器 ")
      {
        format!("/servers/{}", urlencoding::encode(server))
      } else {
        "/inbox".into()
      }
    }
    "domain_down"
    | "cert_expiring"
    | "sso_login_failed"
    | "route_5xx"
    | "route_slow_degradation" => {
      format!("/domains/{name}")
    }
    "route_429_surge" | "route_401_403_surge" => {
      format!("/domains/{name}?tab=logs")
    }
    "link_cert_expiring" | "link_ca_expiring" => {
      "/domains?tab=entries".into()
    }
    "custom_cert_expiring" => match subject.split_once(':') {
      Some(("route", host)) => {
        format!("/domains/{}", urlencoding::encode(host))
      }
      _ => "/domains?tab=entries".into(),
    },
    "link_loss"
    | "tailnet_relay"
    | "tailnet_key_expiring"
    | "external_incident" => "/network".into(),
    "aliyun_auth_invalid" => {
      format!("/security?tab=external-creds&account={name}")
    }
    "vendor_token_invalid" => "/security?tab=external-creds".into(),
    "expiry_soon" | "expiry_urgent" => {
      match subject.split_once(':') {
        Some(("domain", domain)) => {
          format!("/domains?q={}", urlencoding::encode(domain))
        }
        Some(("server", server)) => format!(
          "/servers/{}?tab=settings",
          urlencoding::encode(server)
        ),
        _ => "/inbox".into(),
      }
    }
    "host_unit_down" => {
      let server = subject.split_once(':').map_or(subject, |s| s.0);
      format!("/servers/{}?tab=procs", urlencoding::encode(server))
    }
    "auto_ban" => "/network?tab=access&sub=auto".into(),
    "login_lockout" => "/inbox?tab=history".into(),
    _ if crate::rules::is_custom_rule(rule) => {
      format!("/services/{name}?tab=metrics")
    }
    _ => "/inbox".into(),
  }
}

fn ago(at_ms: i64) -> String {
  let minutes = (db::now_ms() - at_ms) / 60_000;
  if minutes < 60 {
    format!("{minutes} 分钟前")
  } else if minutes < 48 * 60 {
    format!("{} 小时前", minutes / 60)
  } else {
    format!("{} 天前", minutes / (24 * 60))
  }
}

fn redact_and_trim(logs: &str, secrets: &[String]) -> String {
  let logs = crate::log_redact::redact_text_with(logs, secrets);
  let lines: Vec<String> = logs
    .lines()
    .map(|line| line.chars().take(200).collect())
    .collect();
  let mut kept = Vec::new();
  let mut bytes = 0;
  for line in lines.into_iter().rev() {
    let size = line.len() + usize::from(!kept.is_empty());
    if bytes + size > 2000 {
      break;
    }
    bytes += size;
    kept.push(line);
  }
  kept.reverse();
  kept.join("\n")
}

#[cfg(test)]
mod tests {
  #[test]
  fn summary_lists_services_still_down() {
    let state =
      |running: bool| -> wharf_api_types::agent::ProjectState {
        serde_json::from_value(serde_json::json!({
        "project": "x",
        "containers": [{"service": "x", "name": "x-1", "image": "i", "state": if running { "running" } else { "exited" }, "status": ""}],
      }))
      .unwrap()
      };
    let want = vec![
      ("a".to_string(), true),
      ("b".to_string(), true),
      ("c".to_string(), false),
    ];
    let live = std::collections::BTreeMap::from([
      ("a".to_string(), state(true)),
      ("b".to_string(), state(false)),
    ]);
    assert_eq!(
      super::services_summary(&want, &live),
      "\n受影响的 2 个服务里还有 1 个没在运行：b"
    );
    let live = std::collections::BTreeMap::from([
      ("a".to_string(), state(true)),
      ("b".to_string(), state(true)),
    ]);
    assert_eq!(
      super::services_summary(&want, &live),
      "\n受影响的 2 个服务都已恢复运行"
    );
  }

  use super::*;

  #[test]
  fn logs_are_redacted_and_bounded() {
    let secrets =
      vec!["abcdef".into(), "abcdefgh".into(), "abc".into()];
    assert_eq!(redact_and_trim("abcdefgh abc", &secrets), "*** abc");
    assert_eq!(
      redact_and_trim(&"字".repeat(300), &[]).chars().count(),
      200
    );
    let logs = (0..100)
      .map(|n| format!("{n:03}{}", "x".repeat(97)))
      .collect::<Vec<_>>()
      .join("\n");
    let out = redact_and_trim(&logs, &[]);
    assert!(out.len() <= 2000);
    assert_eq!(out.lines().last(), logs.lines().last());
  }

  #[tokio::test]
  async fn resource_alert_captures_snapshot_and_merges_timeline() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "web".into(),
            spec: serde_json::json!({
              "server": "s1",
              "source": {"image": "nginx:alpine"}
            }),
            meta: serde_json::json!({}),
          },
        )?;
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |op| match op {
      AgentOp::ServiceTop { project, .. } => Ok(serde_json::json!({
        "service": project,
        "rows": [{
          "container": "web",
          "pid": "42",
          "user": "app",
          "cpu_pct": 95.0,
          "mem_pct": 88.0,
          "rss_kb": 524288,
          "command": "node server.js"
        }]
      })),
      other => Err(wharf_api_types::ApiError::invalid(format!(
        "unexpected {other:?}"
      ))),
    });
    state.hub.set_obs_v1("s1", true);

    let ev = enrich(
      &state,
      "svc_mem_near_limit",
      Some("web"),
      Event {
        title: "服务 web 内存接近上限".into(),
        body: "当前 92%".into(),
      },
    )
    .await;
    assert!(ev.body.contains("进程快照（服务 web）"));
    assert!(ev.body.contains("PID 42"));
    assert!(ev.body.contains("node server.js"));

    let items = state
      .db
      .call(|c| {
        crate::timeline::read_for_test(c, "web", i64::MAX, 20)
          .map_err(db::sql_err)
      })
      .await
      .unwrap();
    let snap_item = items
      .iter()
      .find(|i| i.kind == "resource")
      .expect("时间线应包含进程快照");
    assert!(
      snap_item
        .detail
        .as_deref()
        .is_some_and(|d| d.contains("node server.js"))
    );
  }

  #[test]
  fn page_path_uses_canonical_routes() {
    assert_eq!(page_path("unknown", None), "/inbox");
    assert_eq!(
      page_path("auto_ban", Some("203.0.113.9")),
      "/network?tab=access&sub=auto"
    );
    assert_eq!(
      page_path("route_401_403_surge", Some("app.example.com")),
      "/domains/app.example.com?tab=logs"
    );
    assert_eq!(
      page_path("domain_down", Some("app.example.com")),
      "/domains/app.example.com"
    );
    assert_eq!(
      page_path("vendor_token_invalid", Some("cf")),
      "/security?tab=external-creds"
    );
    assert_eq!(
      page_path("host_unit_down", Some("s1:docker")),
      "/servers/s1?tab=procs"
    );
  }
}
