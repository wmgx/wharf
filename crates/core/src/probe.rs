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

use crate::state::AppState;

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

/// 连续失败够次数的域名。
pub fn issues(world: &crate::world::World) -> Vec<Issue> {
  ["domain_down", "cert_expiring"]
    .into_iter()
    .flat_map(|rule| {
      crate::rules::firing_subjects(rule)
        .into_iter()
        .filter(move |(name, _)| {
          crate::rules::lifecycle::active_route(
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
              kind: "route".into(),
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
pub async fn observe(state: &AppState, report: &DoctorReport) {
  let Ok(snap) = crate::snapshot::load(&state.db).await else {
    return;
  };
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
  for route in report
    .routes
    .iter()
    .filter(|r| active.contains(&r.hostname))
  {
    observe_one(
      state,
      route,
      true,
      cert_hosts.contains(&route.hostname),
    )
    .await;
  }
}

pub async fn observe_routes(
  state: &AppState,
  routes: &[RouteDiagnosis],
) {
  for route in routes {
    observe_one(state, route, false, true).await;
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
) {
  let Some(web) = web_check(r) else {
    return;
  };
  let ok = web.status != CheckStatus::Bad;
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
        detail: web.detail.clone(),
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
    _ => format!("{}：{}", r.url, web.detail),
  };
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
  observe_one(&state, &route, true, true).await;
  for _ in 0..3 {
    observe_routes(&state, std::slice::from_ref(&route)).await;
  }
  assert_eq!(last(host).unwrap().fails, 1);
  assert!(crate::rules::firing_since("domain_down", host).is_none());
  observe_one(&state, &route, true, true).await;
  observe_one(&state, &route, true, true).await;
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
  observe_one(&state, &half_day, true, true).await;
  assert_eq!(last(host).unwrap().cert_days, Some(1));

  // 已过期证书必须升级为 Fault。
  let expired = RouteDiagnosis {
    cert_expires: Some(now - chrono::TimeDelta::hours(2)),
    ..half_day
  };
  observe_one(&state, &expired, true, true).await;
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
