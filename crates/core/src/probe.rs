//! 域名告警：不自己发请求，用后台域名体检（[crate::doctor]，每 2 分钟一轮）的结果。
//! HTTP(S) 那一层是坏的算不通（5xx、超时、连不上）。
//! 连续多轮不通进"需要注意"并推送，恢复时再推一次；证书剩不到 14 天也推送。
//! 结果只存在内存里。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Mutex,
};

use wharf_api_types::view::{
  CheckStatus, DoctorCheck, DoctorReport, Issue, IssueLevel,
  IssueSubject, ProbeView, RouteDiagnosis,
};

use crate::{rules::DomainBatch, state::AppState};

pub(crate) const UNKNOWN_CORE: &str = "@core";

#[derive(Default)]
pub(crate) struct Rechecks {
  reachable: BTreeSet<String>,
  deferred: BTreeSet<String>,
}

pub(crate) async fn recheck(
  state: &AppState,
  net: &crate::render::Net,
  urls: BTreeMap<String, String>,
  deadline: tokio::time::Instant,
  missed: &mut BTreeMap<String, u8>,
) -> Rechecks {
  use futures_util::{StreamExt, stream};
  use std::net::IpAddr;

  let mut result = Rechecks::default();
  let previous = std::mem::take(missed);
  let local = net
    .core_server
    .as_ref()
    .and_then(|s| net.public_ip.get(s))
    .and_then(|ip| ip.parse::<IpAddr>().ok());
  let Some(local) = local else { return result };
  let servers: Vec<_> = net
    .public_ip
    .iter()
    .filter_map(|(name, raw)| {
      let ip = raw.parse::<IpAddr>().ok()?;
      (ip.to_canonical() != local.to_canonical()
        && state.hub.net_probe_conn_id(name, false).is_ok())
      .then_some(name.as_str())
    })
    .take(2)
    .collect();
  if servers.is_empty() {
    return result;
  }
  // 优先复核上轮没轮到的域名。限流、探测器异常和本轮截止都不算目标不通。
  let mut urls: Vec<_> = urls.into_iter().collect();
  urls.sort_by_key(|(subject, _)| {
    std::cmp::Reverse(previous.get(subject).copied().unwrap_or(0))
  });
  for (subject, _) in &urls {
    let n = previous
      .get(subject)
      .copied()
      .unwrap_or(0)
      .saturating_add(1);
    missed.insert(subject.clone(), n);
  }
  let mut probes = stream::iter(urls)
    .map(|(subject, url)| {
      let servers = &servers;
      async move {
        for server in servers {
          if let Some(ok) =
            crate::net_probe::recheck_http(state, server, &url).await
          {
            return Some((subject, ok));
          }
        }
        None
      }
    })
    .buffer_unordered(2);
  while tokio::time::Instant::now() < deadline
    && let Ok(Some(outcome)) =
      tokio::time::timeout_at(deadline, probes.next()).await
  {
    if let Some((subject, ok)) = outcome {
      missed.remove(&subject);
      if ok {
        result.reachable.insert(subject);
      }
    }
  }
  // 连续三轮无法复核时，恢复按本机结果计数。
  for (subject, n) in missed {
    if *n < 3 {
      result.deferred.insert(subject.clone());
    }
  }
  result
}

#[derive(Debug, Clone)]
pub struct CertProbeMeta {
  pub issuer: Option<String>,
  pub expires_at: chrono::DateTime<chrono::Utc>,
}

static LAST: Mutex<BTreeMap<String, ProbeView>> =
  Mutex::new(BTreeMap::new());
static CERT_META: Mutex<BTreeMap<String, CertProbeMeta>> =
  Mutex::new(BTreeMap::new());

/// 这个域名最近一次的探测结果。
pub fn last(host: &str) -> Option<ProbeView> {
  LAST.lock().ok()?.get(host).cloned()
}

pub fn record_cert_meta(
  host: &str,
  issuer: Option<String>,
  expires_at: chrono::DateTime<chrono::Utc>,
) {
  if let Ok(mut meta) = CERT_META.lock() {
    meta
      .insert(host.to_string(), CertProbeMeta { issuer, expires_at });
  }
}

pub fn cert_meta(host: &str) -> Option<CertProbeMeta> {
  CERT_META.lock().ok()?.get(host).cloned()
}

fn cert_expired(host: &str, title: &str) -> bool {
  if title.contains("已过期") || title.contains("已到期") {
    return true;
  }
  if last(host).and_then(|p| p.cert_days).is_some_and(|d| d <= 0) {
    return true;
  }
  cert_meta(host).is_some_and(|m| m.expires_at <= chrono::Utc::now())
}

/// 域名、证书和控制面自检问题。
pub fn issues(world: &crate::world::World) -> Vec<Issue> {
  ["domain_down", "cert_expiring", "probe_vantage"]
    .into_iter()
    .flat_map(|rule| {
      crate::rules::firing_subjects(rule)
        .into_iter()
        .filter(move |(name, _)| {
          rule == "probe_vantage"
            || crate::rules::lifecycle::active_route(
              world,
              name,
              crate::db::now_ms(),
            ) && (rule != "cert_expiring"
              || crate::rules::lifecycle::route_has_tls(world, name))
        })
        .map(move |(name, title)| {
          let (alert, ack) = crate::rules::issue_alert(rule, &name);
          let down = rule == "domain_down";
          let level = if down
            || (rule == "cert_expiring"
              && cert_expired(&name, &title))
          {
            IssueLevel::Fault
          } else {
            IssueLevel::Warn
          };
          Issue {
            code: if down { "route_down" } else { rule }.into(),
            level,
            subject: Some(IssueSubject {
              kind: if rule == "probe_vantage" {
                "server"
              } else {
                "route"
              }
              .into(),
              name,
            }),
            title,
            hint: None,
            alert,
            ack,
          }
        })
    })
    .collect()
}

pub(crate) fn forget(hosts: &BTreeSet<String>) {
  if let Ok(mut last) = LAST.lock() {
    last.retain(|host, _| !hosts.contains(host));
  }
  if let Ok(mut meta) = CERT_META.lock() {
    meta.retain(|host, _| !hosts.contains(host));
  }
}

/// 每轮完整体检后调用。
pub(crate) async fn observe(
  state: &AppState,
  report: &DoctorReport,
  snap: &crate::snapshot::Snapshot,
  rechecks: &Rechecks,
) {
  let active = snap
    .world
    .routes
    .keys()
    .chain(
      snap
        .world
        .edge_apps
        .values()
        .flat_map(|row| row.spec.domains.iter()),
    )
    .filter(|host| {
      crate::rules::lifecycle::active_route(
        &snap.world,
        host,
        crate::db::now_ms(),
      )
    })
    .cloned()
    .collect::<BTreeSet<_>>();
  if let Ok(mut m) = LAST.lock() {
    m.retain(|h, _| active.contains(h));
  }
  if let Ok(mut m) = CERT_META.lock() {
    m.retain(|h, _| active.contains(h));
  }
  crate::rules::retain_subjects(state, "domain_down", &active).await;
  let cert_hosts = active
    .iter()
    .filter(|host| {
      crate::rules::lifecycle::route_has_tls(&snap.world, host)
    })
    .cloned()
    .collect();
  crate::rules::retain_subjects(state, "cert_expiring", &cert_hosts)
    .await;
  let core = crate::core_node::server_of(snap)
    .unwrap_or_else(|| UNKNOWN_CORE.into());
  crate::rules::retain_subjects(
    state,
    "probe_vantage",
    &BTreeSet::from([core.clone()]),
  )
  .await;
  let mut batch = DomainBatch::new(&snap.world, crate::db::now_ms());
  let mut affected = Vec::new();
  for route in report
    .routes
    .iter()
    .filter(|r| active.contains(&r.hostname))
  {
    let failed =
      web_check(route).filter(|w| w.status == CheckStatus::Bad);
    let deferred =
      failed.is_some_and(|w| rechecks.deferred.contains(&w.subject));
    let external_ok =
      failed.is_some_and(|w| rechecks.reachable.contains(&w.subject));
    if let Some(web) = failed.filter(|_| external_ok) {
      affected.push(format!("{}：{}", route.hostname, web.detail));
    }
    observe_one(
      state,
      route,
      !deferred,
      cert_hosts.contains(&route.hostname),
      external_ok,
      Some(&mut batch),
    )
    .await;
  }
  batch.flush(state).await;
  if affected.is_empty() && !rechecks.deferred.is_empty() {
    return;
  }
  let count = affected.len();
  affected.truncate(10);
  let detail = format!(
    "共 {count} 个域名从外部可达，控制面检查失败：\n{}",
    affected.join("\n")
  );
  crate::rules::observe(
    state,
    "probe.vantage",
    &core,
    f64::from(u8::from(count > 0)),
    &detail,
  )
  .await;
}

pub async fn observe_routes(
  state: &AppState,
  routes: &[RouteDiagnosis],
) {
  for route in routes {
    observe_one(state, route, false, true, false, None).await;
  }
}

fn web_check(r: &RouteDiagnosis) -> Option<&DoctorCheck> {
  r.checks
    .iter()
    .find(|c| c.layer == "https" || c.layer == "http")
}

async fn observe_one(
  state: &AppState,
  r: &RouteDiagnosis,
  scheduled: bool,
  cert_enabled: bool,
  external_ok: bool,
  batch: Option<&mut DomainBatch<'_>>,
) {
  let Some(web) = web_check(r) else {
    return;
  };
  let ok = external_ok || web.status != CheckStatus::Bad;
  let reason = if external_ok {
    "外部复核可达"
  } else {
    &web.detail
  };
  let host = r.hostname.clone();
  let cert_days = r
    .cert_expires
    .map(|t| crate::link_cert::days_left(t, chrono::Utc::now()));
  if let Ok(mut m) = LAST.lock() {
    if m
      .get(&host)
      .is_some_and(|p| p.at > web.at.timestamp_millis())
    {
      return;
    }
    if web.status == CheckStatus::Skip {
      m.remove(&host);
      return;
    }
    let fails = if ok {
      0
    } else {
      let previous = m.get(&host).map_or(0, |p| p.fails);
      previous.saturating_add(u32::from(scheduled))
    };
    m.insert(
      host.clone(),
      ProbeView {
        ok,
        detail: reason.to_owned(),
        ms: 0,
        at: web.at.timestamp_millis(),
        fails,
        cert_days,
      },
    );
  }
  if let Some(days) = cert_days.filter(|_| cert_enabled) {
    cert_notify(state, &host, days).await;
  }
  // 手动体检可以确认恢复，只有后台轮次计入连续失败。
  if !ok && !scheduled {
    return;
  }
  // 除了 HTTPS 这层，还有哪一层不通：多半就是原因。
  let cause = r
    .checks
    .iter()
    .find(|c| c.status == CheckStatus::Bad && c.layer != web.layer);
  let detail = match cause {
    Some(c) if !ok => {
      format!(
        "{}：{}；{}：{}",
        r.url, web.detail, c.subject, c.detail
      )
    }
    _ => format!("{}：{}", r.url, reason),
  };
  if let Some(batch) = batch {
    batch.observe(state, &host, ok, &detail, reason).await;
    return;
  }
  crate::rules::observe(
    state,
    "probe.ok",
    &host,
    f64::from(u8::from(ok)),
    &detail,
  )
  .await;
}

/// 证书剩余天数，规则见 [crate::rules]。
async fn cert_notify(state: &AppState, host: &str, days: i64) {
  crate::rules::observe(state, "cert.days", host, days as f64, "")
    .await;
}

#[tokio::test]
async fn observe_routes_clears_single_host_without_wiping_others() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let state = crate::rules::tests::test_state();
  let a = "p203-a.example.test";
  let b = "p203-b.example.test";
  {
    let mut last = LAST.lock().unwrap();
    for host in [a, b] {
      last.insert(
        host.into(),
        ProbeView {
          ok: false,
          detail: String::new(),
          ms: 0,
          at: 0,
          fails: 3,
          cert_days: None,
        },
      );
    }
  }
  observe_routes(
    &state,
    &[RouteDiagnosis {
      hostname: a.into(),
      url: format!("https://{a}"),
      checks: vec![crate::doctor::check(
        "https",
        a,
        CheckStatus::Ok,
        "HTTP 200",
      )],
      cert_expires: None,
      domain_expires: None,
      edge_app: None,
    }],
  )
  .await;
  assert_eq!(last(a).unwrap().fails, 0);
  assert_eq!(last(b).unwrap().fails, 3);
  LAST
    .lock()
    .unwrap()
    .retain(|host, _| host != a && host != b);
}

#[tokio::test]
async fn manual_failures_do_not_count_as_scheduled_failures() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let state = crate::rules::tests::test_state();
  let host = "p203-debounce.example.test";
  let mut route = RouteDiagnosis {
    hostname: host.into(),
    url: format!("https://{host}"),
    checks: vec![crate::doctor::check(
      "https",
      host,
      CheckStatus::Bad,
      "HTTP 502",
    )],
    cert_expires: None,
    domain_expires: None,
    edge_app: None,
  };
  observe_one(&state, &route, true, true, false, None).await;
  for _ in 0..3 {
    observe_routes(&state, std::slice::from_ref(&route)).await;
  }
  assert_eq!(last(host).unwrap().fails, 1);
  assert!(crate::rules::firing_since("domain_down", host).is_none());
  observe_one(&state, &route, true, true, false, None).await;
  observe_one(&state, &route, true, true, false, None).await;
  assert_eq!(last(host).unwrap().fails, 3);
  assert!(crate::rules::firing_since("domain_down", host).is_some());
  route.checks[0].status = CheckStatus::Skip;
  observe_routes(&state, &[route]).await;
  assert!(last(host).is_none());
}

#[tokio::test]
async fn expired_cert_is_fault_and_half_day_rounds_up() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let state = crate::rules::tests::test_state();
  let host = "p30-8-cert.example.test";
  let now = chrono::Utc::now();
  // 剩余 12 小时不应截断为 0 天（误报已过期）。
  let half_day = RouteDiagnosis {
    hostname: host.into(),
    url: format!("https://{host}"),
    checks: vec![crate::doctor::check(
      "https",
      host,
      CheckStatus::Ok,
      "HTTP 200",
    )],
    cert_expires: Some(now + chrono::TimeDelta::hours(12)),
    domain_expires: None,
    edge_app: None,
  };
  observe_one(&state, &half_day, true, true, false, None).await;
  assert_eq!(last(host).unwrap().cert_days, Some(1));

  // 已过期证书必须升级为 Fault。
  let expired = RouteDiagnosis {
    cert_expires: Some(now - chrono::TimeDelta::hours(2)),
    ..half_day
  };
  observe_one(&state, &expired, true, true, false, None).await;
  let world = crate::world::World::from_rows(vec![
    crate::db::ResourceRow {
      kind: "server".into(),
      name: "s1".into(),
      spec: serde_json::json!({}),
      meta: serde_json::json!({}),
      version: 1,
    },
    crate::db::ResourceRow {
      kind: "gateway".into(),
      name: "gw1".into(),
      spec: serde_json::json!({"server": "s1", "kind": "caddy"}),
      meta: serde_json::json!({}),
      version: 1,
    },
    crate::db::ResourceRow {
      kind: "route".into(),
      name: host.into(),
      spec: serde_json::json!({"hostname": host, "gateway": "gw1", "upstream": "127.0.0.1:8080"}),
      meta: serde_json::json!({}),
      version: 1,
    },
  ])
  .unwrap();
  let list = issues(&world);
  let cert_issue = list
    .iter()
    .find(|i| i.code == "cert_expiring")
    .expect("应生成 cert_expiring 告警");
  assert_eq!(cert_issue.level, IssueLevel::Fault);
  forget(&BTreeSet::from([host.to_string()]));
}

#[tokio::test]
async fn invalid_certificate_with_diagnostic_http_200_is_domain_down()
{
  use crate::rules::tests::*;
  let _guard = TEST_LOCK.lock().await;
  reset_memory();
  let state = test_state();
  let host = "expired.example.test";
  let route = RouteDiagnosis {
    hostname: host.into(),
    url: format!("https://{host}"),
    checks: vec![crate::doctor::check(
      "https",
      host,
      CheckStatus::Bad,
      "invalid peer certificate: expired",
    )],
    cert_expires: None,
    domain_expires: None,
    edge_app: None,
  };
  assert!(crate::doctor::certificate_error(&route.checks[0].detail));
  state.hub.mock_agent("s2", false, |_| Ok(serde_json::json!({
    "elapsed_ms":1,
    "tls":{"verified":false,"verify_error":"expired"},
    "error":{"kind":"tls","message":"invalid peer certificate: expired"},
    "http":{"status":200,"headers":{},"egress":false}
  })));
  state.hub.enable_mock_net_probe("s2");
  let ok = crate::net_probe::recheck_http(&state, "s2", &route.url)
    .await
    .unwrap();
  assert!(!ok);
  for _ in 0..3 {
    observe_one(&state, &route, true, true, ok, None).await;
  }
  assert!(crate::rules::firing_since("domain_down", host).is_some());
  forget(&BTreeSet::from([host.into()]));
  reset_memory();
}

#[tokio::test]
async fn fifteen_domains_share_one_vantage_or_one_gateway_notice() {
  use crate::rules::{firing_subjects, tests::*};
  use serde_json::json;
  let _guard = TEST_LOCK.lock().await;
  reset_memory();
  let state = test_state();
  let mut snap = crate::snapshot::Snapshot::default();
  let mut routes = Vec::new();
  let mut urls = BTreeMap::new();
  for i in 0..15 {
    let host = format!("app{i}.example.test");
    let url = format!("https://{host}/health");
    urls.insert(url.clone(), url.clone());
    snap.world.routes.insert(host.clone(), crate::world::RouteRow {
      id: host.clone(), version: 1,
      spec: serde_json::from_value(json!({"hostname":host,"gateway":"entry","upstream":"127.0.0.1:80"})).unwrap(),
    });
    routes.push(RouteDiagnosis {
      hostname: host,
      checks: vec![crate::doctor::check(
        "https",
        url.clone(),
        CheckStatus::Bad,
        "连接超时",
      )],
      url,
      cert_expires: None,
      domain_expires: None,
      edge_app: None,
    });
  }
  let report = DoctorReport {
    checked_at: chrono::Utc::now(),
    routes,
    servers: vec![],
    vendors: vec![],
    config: vec![],
    checks: vec![],
  };
  let net = crate::render::Net {
    core_server: Some("s1".into()),
    public_ip: BTreeMap::from([
      ("s1".into(), "203.0.113.1".into()),
      ("s2".into(), "203.0.113.2".into()),
    ]),
    ..Default::default()
  };
  state.hub.mock_agent("s2", false, |op| {
    let wharf_api_types::agent::AgentOp::NetProbe(job) = op else { panic!("应使用网络探测") };
    assert!(job.target.ends_with("/health"));
    Ok(json!({"elapsed_ms":1,"http":{"status":403,"headers":{},"egress":false}}))
  });
  state.hub.enable_mock_net_probe("s2");
  let result = recheck(
    &state,
    &net,
    urls,
    tokio::time::Instant::now() + std::time::Duration::from_secs(5),
    &mut BTreeMap::new(),
  )
  .await;
  assert_eq!(result.reachable.len(), 15);
  for _ in 0..3 {
    observe(&state, &report, &snap, &result).await;
  }
  assert!(firing_subjects("domain_down").is_empty());
  assert_eq!(firing_subjects("probe_vantage").len(), 1);
  for _ in 0..3 {
    observe(&state, &report, &snap, &Default::default()).await;
  }
  assert_eq!(firing_subjects("domain_down").len(), 15);
  observe(&state, &report, &snap, &result).await;
  assert!(firing_subjects("domain_down").is_empty());
  let titles = notice_titles(&state, "domain_down").await;
  assert_eq!(titles.len(), 32);
  assert_eq!(titles[15], "入口 entry 下 15 个域名打不开");
  assert_eq!(titles[31], "入口 entry 下 15 个域名恢复了");
  let merged = history_rows(&state)
    .await
    .into_iter()
    .filter(|(rule, _, _, reason)| {
      rule == "domain_down"
        && reason
          .as_deref()
          .is_some_and(|r| r.starts_with("并入合并通知"))
    })
    .count();
  assert_eq!(merged, 30);
  reset_memory();
}
