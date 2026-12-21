//! 服务维度的请求打点：agent 上报网关各域名的请求统计，按路由换成服务，记成
//! `req.qps`、`req.p50`、`req.p95`（毫秒）、`req.err`（5xx 占比，百分数），对象是服务名。
//! 只覆盖经 Wharf Caddy 网关进来的 HTTP；Cloudflare 隧道和服务之间的调用不在里面。
//!
//! 5xx 告警：合计各网关最近五分钟的请求和错误，5xx 不到 [MIN_ERRORS] 个时
//! 只报低于 [RECOVER_PCT]% 的点（只能恢复，不会触发）。计数只在内存里。

use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  sync::{Arc, Mutex},
  time::Duration,
};

use chrono::{Duration as ChronoDuration, NaiveDate, TimeZone};
use rusqlite::params;
use wharf_api_types::agent::HostTraffic;

use crate::{
  db::{self, now_ms, sql_err},
  report_guard, rules,
  state::AppState,
  world::World,
};

const WINDOW: usize = 5;
const ROUTE_WINDOW: usize = 60;
const MIN_ERRORS: u64 = 10;
const RECOVER_PCT: f64 = 2.0;

const WINDOW_MS: i64 = 300_000;
const ROUTE_HOUR_MS: i64 = 3_600_000;
const LATEST_MS: i64 = 90_000;
const SURGE_429_RECOVER: f64 = 5.0;
const SURGE_401_RECOVER: f64 = 10.0;
const SURGE_401_MIN_PCT: f64 = 10.0;
const SURGE_401_ABS_BYPASS: u64 = 200;
const SLOW_FLOOR_MS: f64 = 200.0;
const SLOW_MIN_BASELINE_DAYS: usize = 3;
const SLOW_MIN_SAMPLES_PER_DAY: usize = 3;
const DAY_MS: i64 = 86_400_000;

type Gateways = BTreeMap<String, VecDeque<(i64, Sum)>>;
type RouteGateways = BTreeMap<String, VecDeque<(i64, RouteSample)>>;

static WINDOWS: Mutex<BTreeMap<String, Gateways>> =
  Mutex::new(BTreeMap::new());
static ROUTE_WINDOWS: Mutex<BTreeMap<String, RouteGateways>> =
  Mutex::new(BTreeMap::new());
static ROUTE_TOTALS: Mutex<BTreeMap<String, RouteTotal>> =
  Mutex::new(BTreeMap::new());

/// 进程生命周期内的单调递增路由累计，用于 Prometheus `_total` 计数器。
#[derive(Debug, Clone, Default)]
pub(crate) struct RouteTotal {
  pub c2xx: u64,
  pub c4xx: u64,
  pub c5xx: u64,
  pub other: u64,
  pub bytes_in: u64,
  pub bytes_out: u64,
}

#[derive(Debug, Clone, Default)]
struct RouteSample {
  reqs: u64,
  c2xx: u64,
  c4xx: u64,
  c5xx: u64,
  c429: u64,
  c401_403: u64,
  bytes_in: u64,
  bytes_out: u64,
  has_detail: bool,
  secs: f64,
  p50: f64,
  p95: f64,
}

impl From<&HostTraffic> for RouteSample {
  fn from(t: &HostTraffic) -> Self {
    let has_detail = t.c2xx.is_some()
      || t.c4xx.is_some()
      || t.c429.is_some()
      || t.c401_403.is_some()
      || t.bytes_in.is_some()
      || t.bytes_out.is_some();
    Self {
      reqs: t.reqs,
      c2xx: t.c2xx.unwrap_or(0),
      c4xx: t.c4xx.unwrap_or(0),
      c5xx: t.errors,
      c429: t.c429.unwrap_or(0),
      c401_403: t.c401_403.unwrap_or(0),
      bytes_in: t.bytes_in.unwrap_or(0),
      bytes_out: t.bytes_out.unwrap_or(0),
      has_detail,
      secs: f64::from(t.secs).max(1.0),
      p50: f64::from(t.p50_ms),
      p95: f64::from(t.p95_ms),
    }
  }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RouteWindowAgg {
  pub servers: BTreeSet<String>,
  pub reqs: u64,
  pub c2xx: u64,
  pub c4xx: u64,
  pub c5xx: u64,
  pub c429: u64,
  pub c401_403: u64,
  pub bytes_in: u64,
  pub bytes_out: u64,
  pub p50_ms: Option<f64>,
  pub p95_ms: Option<f64>,
  pub qps: f64,
}

pub(crate) fn forget(services: &BTreeSet<String>) {
  if !services.is_empty() {
    WINDOWS
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .retain(|name, _| !services.contains(name));
  }
}

pub(crate) fn forget_routes(routes: &BTreeSet<String>) {
  if !routes.is_empty() {
    ROUTE_WINDOWS
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .retain(|host, _| !routes.contains(host));
    ROUTE_TOTALS
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .retain(|host, _| !routes.contains(host));
  }
}

pub(crate) fn forget_sample(service: &str) {
  WINDOWS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .remove(service);
}

#[cfg(test)]
pub(crate) fn clear_for_test() {
  WINDOWS.lock().unwrap_or_else(|e| e.into_inner()).clear();
  ROUTE_WINDOWS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clear();
  ROUTE_TOTALS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clear();
}

pub(crate) fn route_totals_snapshot() -> BTreeMap<String, RouteTotal>
{
  ROUTE_TOTALS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .clone()
}

/// 读取内存滑窗内各域名的汇总流量，用于 `wharf inspect top --routes` 的 5m/1h 视图。
pub(crate) fn route_window_snapshot(
  at: i64,
  window_ms: i64,
  server_filter: Option<&str>,
) -> BTreeMap<String, RouteWindowAgg> {
  let windows =
    ROUTE_WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
  let mut out = BTreeMap::new();
  for (host, by_server) in windows.iter() {
    let mut agg = RouteWindowAgg::default();
    let (mut p50_sum, mut p95_sum, mut total_secs) =
      (0.0_f64, 0.0_f64, 0.0_f64);
    for (server, samples) in by_server {
      if server_filter.is_some_and(|f| f != server) {
        continue;
      }
      let mut srv_secs = 0.0_f64;
      let mut any = false;
      for (stamp, s) in samples {
        if *stamp <= at && at - *stamp < window_ms {
          any = true;
          agg.reqs = agg.reqs.saturating_add(s.reqs);
          agg.c2xx = agg.c2xx.saturating_add(s.c2xx);
          agg.c4xx = agg.c4xx.saturating_add(s.c4xx);
          agg.c5xx = agg.c5xx.saturating_add(s.c5xx);
          agg.c429 = agg.c429.saturating_add(s.c429);
          agg.c401_403 = agg.c401_403.saturating_add(s.c401_403);
          agg.bytes_in = agg.bytes_in.saturating_add(s.bytes_in);
          agg.bytes_out = agg.bytes_out.saturating_add(s.bytes_out);
          let w = s.reqs as f64;
          p50_sum += s.p50 * w;
          p95_sum += s.p95 * w;
          srv_secs += s.secs;
        }
      }
      if any {
        agg.servers.insert(server.clone());
        total_secs = total_secs.max(srv_secs);
      }
    }
    if !agg.servers.is_empty() {
      if agg.reqs > 0 {
        agg.p50_ms = Some(p50_sum / agg.reqs as f64);
        agg.p95_ms = Some(p95_sum / agg.reqs as f64);
      }
      agg.qps = agg.reqs as f64 / total_secs.max(1.0);
      out.insert(host.clone(), agg);
    }
  }
  out
}

/// 一个服务这段时间的合计：多个域名指向同一服务时请求相加、延迟按请求数加权。
#[derive(Debug, Default, PartialEq)]
struct Sum {
  reqs: u64,
  errors: u64,
  secs: f64,
  p50: f64,
  p95: f64,
}

fn by_service(
  hosts: &BTreeMap<String, HostTraffic>,
  service_of: impl Fn(&str) -> Option<String>,
) -> BTreeMap<String, Sum> {
  let mut out: BTreeMap<String, Sum> = BTreeMap::new();
  for (host, t) in hosts {
    let Some(svc) = service_of(host) else {
      continue;
    };
    let s = out.entry(svc).or_default();
    let w = t.reqs as f64;
    s.reqs = s.reqs.saturating_add(t.reqs);
    s.errors = s.errors.saturating_add(t.errors);
    s.secs = s.secs.max(t.secs as f64);
    s.p50 += t.p50_ms as f64 * w;
    s.p95 += t.p95_ms as f64 * w;
  }
  for s in out.values_mut() {
    if s.reqs > 0 {
      s.p50 /= s.reqs as f64;
      s.p95 /= s.reqs as f64;
    }
  }
  out
}

fn accumulate(
  windows: &mut Gateways,
  at: i64,
  online: impl Fn(&str) -> bool,
) -> (Sum, f64, Option<f64>) {
  let (mut requests, mut errors) = (0_u64, 0_u64);
  let mut latest = Sum::default();
  let mut qps = 0.0;
  windows.retain(|server, samples| {
    samples.retain(|(sample_at, _)| at - *sample_at < WINDOW_MS);
    if online(server) {
      for (_, sample) in
        samples.iter().filter(|(stamp, _)| *stamp <= at)
      {
        requests = requests.saturating_add(sample.reqs);
        errors = errors.saturating_add(sample.errors);
      }
      if let Some((sample_at, sample)) =
        samples.iter().rev().find(|(stamp, _)| *stamp <= at)
        && at - *sample_at < LATEST_MS
      {
        let weight = sample.reqs as f64;
        qps += weight / sample.secs.max(1.0);
        latest.reqs = latest.reqs.saturating_add(sample.reqs);
        latest.errors = latest.errors.saturating_add(sample.errors);
        latest.p50 += sample.p50 * weight;
        latest.p95 += sample.p95 * weight;
      }
    }
    !samples.is_empty()
  });
  if latest.reqs > 0 {
    latest.p50 /= latest.reqs as f64;
    latest.p95 /= latest.reqs as f64;
  }
  let pct = 100.0 * errors as f64 / requests.max(1) as f64;
  let observation = if errors >= MIN_ERRORS {
    Some(pct)
  } else {
    (pct < RECOVER_PCT).then_some(pct)
  };
  (latest, qps, observation)
}

fn service_gateways(world: &World) -> BTreeMap<&str, BTreeSet<&str>> {
  let mut services = BTreeMap::<_, BTreeSet<_>>::new();
  for route in world.routes.values().map(|row| &row.spec) {
    if let Some(service) = report_guard::single_service(route) {
      for server in report_guard::caddy_servers(world, route) {
        services.entry(service).or_default().insert(server);
      }
    }
  }
  services
}

fn has_fresh_samples(
  gateways: &BTreeSet<&str>,
  samples: &Gateways,
  at: i64,
  online: impl Fn(&str) -> bool,
) -> bool {
  gateways.iter().all(|&server| {
    online(server)
      && samples.get(server).is_some_and(|samples| {
        samples
          .iter()
          .rev()
          .any(|(stamp, _)| (0..LATEST_MS).contains(&(at - *stamp)))
      })
  })
}

struct RouteEval {
  host: String,
  non_single_service: bool,
  latest: Sum,
  qps: f64,
  pct_5xx: Option<f64>,
  w5_reqs: u64,
  w5_429: u64,
  w5_401_403: u64,
  has_detail: bool,
  known: bool,
}

fn accumulate_route(
  windows: &mut RouteGateways,
  at: i64,
  online: impl Fn(&str) -> bool,
) -> (Sum, f64, Option<f64>, u64, u64, u64, bool) {
  let (mut reqs_5m, mut err_5m, mut c429_5m, mut c401_5m) =
    (0_u64, 0_u64, 0_u64, 0_u64);
  let mut has_detail = false;
  let mut latest = Sum::default();
  let mut qps = 0.0;
  windows.retain(|server, samples| {
    samples.retain(|(stamp, _)| at - *stamp < ROUTE_HOUR_MS);
    if online(server) {
      for (_, sample) in samples
        .iter()
        .filter(|(stamp, _)| *stamp <= at && at - *stamp < WINDOW_MS)
      {
        reqs_5m = reqs_5m.saturating_add(sample.reqs);
        err_5m = err_5m.saturating_add(sample.c5xx);
        c429_5m = c429_5m.saturating_add(sample.c429);
        c401_5m = c401_5m.saturating_add(sample.c401_403);
        has_detail |= sample.has_detail;
      }
      if let Some((sample_at, sample)) =
        samples.iter().rev().find(|(stamp, _)| *stamp <= at)
        && at - *sample_at < LATEST_MS
      {
        let weight = sample.reqs as f64;
        qps += weight / sample.secs.max(1.0);
        latest.reqs = latest.reqs.saturating_add(sample.reqs);
        latest.errors = latest.errors.saturating_add(sample.c5xx);
        latest.p50 += sample.p50 * weight;
        latest.p95 += sample.p95 * weight;
      }
    }
    !samples.is_empty()
  });
  if latest.reqs > 0 {
    latest.p50 /= latest.reqs as f64;
    latest.p95 /= latest.reqs as f64;
  }
  let pct = 100.0 * err_5m as f64 / reqs_5m.max(1) as f64;
  let pct_5xx = if err_5m >= MIN_ERRORS {
    Some(pct)
  } else {
    (pct < RECOVER_PCT).then_some(pct)
  };
  (latest, qps, pct_5xx, reqs_5m, c429_5m, c401_5m, has_detail)
}

fn route_has_fresh_samples(
  gateways: &BTreeSet<&str>,
  samples: &RouteGateways,
  at: i64,
  online: impl Fn(&str) -> bool,
) -> bool {
  !gateways.is_empty()
    && gateways.iter().all(|&server| {
      online(server)
        && samples.get(server).is_some_and(|samples| {
          samples
            .iter()
            .rev()
            .any(|(stamp, _)| (0..LATEST_MS).contains(&(at - *stamp)))
        })
    })
}

pub async fn record_at(
  state: &AppState,
  server: &str,
  at: i64,
  hosts: BTreeMap<String, HostTraffic>,
) {
  let Ok(snap) = crate::snapshot::load(&state.db).await else {
    return;
  };
  let sums = by_service(&hosts, |host| {
    let service =
      report_guard::route_single_service(&snap.world, server, host)?;
    rules::lifecycle::running_service(&snap.world, &service)
      .then_some(service)
  });
  let gateways = service_gateways(&snap.world);
  let events: Vec<_> = {
    let mut windows =
      WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    sums
      .into_iter()
      .map(|(service, sum)| {
        let by_server = windows.entry(service.clone()).or_default();
        let samples =
          by_server.entry(server.to_string()).or_default();
        if samples.back().is_none_or(|(last, _)| at > *last) {
          if samples.len() == WINDOW {
            samples.pop_front();
          }
          samples.push_back((at, sum));
        }
        let expected = &gateways[service.as_str()];
        let online = |s: &str| state.hub.is_online(s);
        let (summary, qps, pct) = accumulate(by_server, at, |s| {
          expected.contains(s) && (s == server || online(s))
        });
        let known =
          has_fresh_samples(expected, by_server, at, online);
        (service, summary, qps, pct, known)
      })
      .collect()
  };

  let mut daily_hosts = Vec::new();
  let mut new_totals = Vec::new();
  let route_events: Vec<RouteEval> = {
    let mut windows =
      ROUTE_WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = Vec::new();
    for (host, t) in &hosts {
      if !report_guard::route_on_caddy_server(
        &snap.world,
        server,
        host,
      ) {
        continue;
      }
      let Some(route) = snap.world.routes.get(host.as_str()) else {
        continue;
      };
      if t.reqs > 0
        || t.bytes_in.unwrap_or(0) > 0
        || t.bytes_out.unwrap_or(0) > 0
      {
        daily_hosts.push((host.clone(), t.clone()));
      }
      let expected: BTreeSet<&str> =
        report_guard::caddy_servers(&snap.world, &route.spec)
          .collect();
      let by_server = windows.entry(host.clone()).or_default();
      let samples = by_server.entry(server.to_string()).or_default();
      if samples.back().is_none_or(|(last, _)| at > *last) {
        if samples.len() == ROUTE_WINDOW {
          samples.pop_front();
        }
        let sample = RouteSample::from(t);
        new_totals.push((host.clone(), sample.clone()));
        samples.push_back((at, sample));
      }
      let online = |s: &str| state.hub.is_online(s);
      let (
        latest,
        qps,
        pct_5xx,
        w5_reqs,
        w5_429,
        w5_401_403,
        has_detail,
      ) = accumulate_route(by_server, at, |s| {
        expected.contains(s) && (s == server || online(s))
      });
      let known =
        route_has_fresh_samples(&expected, by_server, at, online);
      out.push(RouteEval {
        host: host.clone(),
        non_single_service: report_guard::single_service(&route.spec)
          .is_none(),
        latest,
        qps,
        pct_5xx,
        w5_reqs,
        w5_429,
        w5_401_403,
        has_detail,
        known,
      });
    }
    out
  };
  if !new_totals.is_empty() {
    let mut totals =
      ROUTE_TOTALS.lock().unwrap_or_else(|e| e.into_inner());
    for (host, sample) in new_totals {
      let entry = totals.entry(host).or_default();
      let known = sample
        .c2xx
        .saturating_add(sample.c4xx)
        .saturating_add(sample.c5xx);
      let other = sample.reqs.saturating_sub(known);
      entry.c2xx = entry.c2xx.saturating_add(sample.c2xx);
      entry.c4xx = entry.c4xx.saturating_add(sample.c4xx);
      entry.c5xx = entry.c5xx.saturating_add(sample.c5xx);
      entry.other = entry.other.saturating_add(other);
      entry.bytes_in = entry.bytes_in.saturating_add(sample.bytes_in);
      entry.bytes_out =
        entry.bytes_out.saturating_add(sample.bytes_out);
    }
  }

  let mut points = Vec::new();
  for (service, sum, qps, _, _) in &events {
    points.push(("req.qps".into(), service.clone(), *qps));
    if sum.reqs > 0 {
      points.push(("req.p50".into(), service.clone(), sum.p50));
      points.push(("req.p95".into(), service.clone(), sum.p95));
      points.push((
        "req.err".into(),
        service.clone(),
        100.0 * sum.errors as f64 / sum.reqs as f64,
      ));
    }
  }
  for r in &route_events {
    points.push(("route.qps".into(), r.host.clone(), r.qps));
    if r.latest.reqs > 0 {
      points.push(("route.p50".into(), r.host.clone(), r.latest.p50));
      points.push(("route.p95".into(), r.host.clone(), r.latest.p95));
      points.push((
        "route.err".into(),
        r.host.clone(),
        100.0 * r.latest.errors as f64 / r.latest.reqs as f64,
      ));
    }
  }
  crate::metrics::insert_owned_at(
    state,
    at.div_euclid(60_000) * 60_000,
    points,
  )
  .await;
  crate::traffic::record_hosts(state, server, at, daily_hosts).await;

  for (service, sum, _, pct, known) in events {
    if !known {
      continue;
    }
    if let Some(pct) = pct {
      rules::observe_at(
        state,
        at,
        "req.err_pct_5m",
        &service,
        pct,
        "",
      )
      .await;
    }
    if sum.reqs > 0 {
      let detail = format!("最近 1 分钟共 {} 次请求", sum.reqs);
      rules::observe_at(
        state,
        at,
        "req.err",
        &service,
        100.0 * sum.errors as f64 / sum.reqs as f64,
        &detail,
      )
      .await;
      rules::observe_at(
        state, at, "req.p95", &service, sum.p95, &detail,
      )
      .await;
    }
  }
  for r in route_events {
    if !r.known {
      continue;
    }
    if r.non_single_service
      && let Some(pct) = r.pct_5xx
    {
      let detail = format!("最近 5 分钟共 {} 次请求", r.w5_reqs);
      rules::observe_at(
        state,
        at,
        "route.err_pct_5m",
        &r.host,
        pct,
        &detail,
      )
      .await;
    }
    if r.has_detail {
      let detail_429 = format!(
        "最近 5 分钟共 {} 次 429（总请求 {} 次）",
        r.w5_429, r.w5_reqs
      );
      rules::observe_at(
        state,
        at,
        "route.429_5m",
        &r.host,
        r.w5_429 as f64,
        &detail_429,
      )
      .await;
      let pct_401 =
        100.0 * r.w5_401_403 as f64 / r.w5_reqs.max(1) as f64;
      let obs_401 = if (r.w5_401_403 as f64) <= SURGE_401_RECOVER
        || pct_401 >= SURGE_401_MIN_PCT
        || r.w5_401_403 >= SURGE_401_ABS_BYPASS
      {
        r.w5_401_403 as f64
      } else {
        0.0
      };
      let detail_401 = format!(
        "最近 5 分钟共 {} 次 401/403（占比 {:.1}%，总请求 {} 次）",
        r.w5_401_403, pct_401, r.w5_reqs
      );
      rules::observe_at(
        state,
        at,
        "route.401_403_5m",
        &r.host,
        obs_401,
        &detail_401,
      )
      .await;
    }
  }
}

pub(crate) async fn sweep(state: &AppState, at: i64) {
  rules::ensure_loaded(state).await;
  let Ok(world) = state
    .db
    .call(|c| World::from_rows(db::all_resources(c)?))
    .await
  else {
    return;
  };
  let gateways = service_gateways(&world);
  let (idle, recovered) = {
    let mut windows =
      WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    let mut idle = BTreeSet::new();
    let mut recovered = BTreeSet::new();
    windows.retain(|service, by_server| {
      let Some(expected) = gateways.get(service.as_str()) else {
        return false;
      };
      let online = |s: &str| state.hub.is_online(s);
      let (latest, _, pct) = accumulate(by_server, at, |s| {
        expected.contains(s) && online(s)
      });
      if has_fresh_samples(expected, by_server, at, online) {
        if latest.reqs == 0 {
          idle.insert(service.clone());
        }
        if pct.is_some_and(|pct| pct < RECOVER_PCT) {
          recovered.insert(service.clone());
        }
      }
      !by_server.is_empty()
    });
    (idle, recovered)
  };
  for (service, _) in rules::firing_subjects("http_5xx") {
    if recovered.contains(&service) {
      rules::observe_at(
        state,
        at,
        "req.err_pct_5m",
        &service,
        0.0,
        "",
      )
      .await;
    }
  }
  rules::recover_idle_http(state, at, &idle).await;

  let (rec_5xx, rec_429, rec_401) = {
    let mut windows =
      ROUTE_WINDOWS.lock().unwrap_or_else(|e| e.into_inner());
    let mut r5 = BTreeSet::new();
    let mut r429 = BTreeSet::new();
    let mut r401 = BTreeSet::new();
    windows.retain(|host, by_server| {
      let Some(route) = world.routes.get(host.as_str()) else {
        return false;
      };
      let expected: BTreeSet<&str> =
        report_guard::caddy_servers(&world, &route.spec).collect();
      let online = |s: &str| state.hub.is_online(s);
      let (_, _, pct_5xx, _, w5_429, w5_401, _) =
        accumulate_route(by_server, at, |s| {
          expected.contains(s) && online(s)
        });
      if route_has_fresh_samples(&expected, by_server, at, online) {
        if pct_5xx.is_some_and(|p| p < RECOVER_PCT) {
          r5.insert(host.clone());
        }
        if (w5_429 as f64) < SURGE_429_RECOVER {
          r429.insert(host.clone());
        }
        if (w5_401 as f64) < SURGE_401_RECOVER {
          r401.insert(host.clone());
        }
      }
      !by_server.is_empty()
    });
    (r5, r429, r401)
  };
  for (host, _) in rules::firing_subjects("route_5xx") {
    if rec_5xx.contains(&host) {
      rules::observe_at(
        state,
        at,
        "route.err_pct_5m",
        &host,
        0.0,
        "",
      )
      .await;
    }
  }
  for (host, _) in rules::firing_subjects("route_429_surge") {
    if rec_429.contains(&host) {
      rules::observe_at(state, at, "route.429_5m", &host, 0.0, "")
        .await;
    }
  }
  for (host, _) in rules::firing_subjects("route_401_403_surge") {
    if rec_401.contains(&host) {
      rules::observe_at(
        state,
        at,
        "route.401_403_5m",
        &host,
        0.0,
        "",
      )
      .await;
    }
  }
}

/// 比较近 2 天每日加权 p95 与上周（today-9d..=today-3d）中位数基线。
fn eval_slow_degradation(
  daily: &BTreeMap<NaiveDate, (f64, usize)>,
  today: NaiveDate,
) -> Option<(f64, String)> {
  let valid = |d: NaiveDate| {
    daily
      .get(&d)
      .filter(|(_, count)| *count >= SLOW_MIN_SAMPLES_PER_DAY)
      .map(|(ms, _)| *ms)
      .filter(|ms| ms.is_finite() && *ms > 0.0)
  };
  let mut base_days: Vec<f64> = (3..=9)
    .filter_map(|ago| valid(today - ChronoDuration::days(ago)))
    .collect();
  if base_days.len() < SLOW_MIN_BASELINE_DAYS {
    return None;
  }
  base_days.sort_by(f64::total_cmp);
  let mid = base_days.len() / 2;
  let base_ms = if base_days.len().is_multiple_of(2) {
    (base_days[mid - 1] + base_days[mid]) / 2.0
  } else {
    base_days[mid]
  };
  if base_ms <= 0.0 {
    return None;
  }
  let (d1, d2) = if let (Some(a), Some(b)) =
    (valid(today - ChronoDuration::days(1)), valid(today))
  {
    (a, b)
  } else if let (Some(a), Some(b)) = (
    valid(today - ChronoDuration::days(2)),
    valid(today - ChronoDuration::days(1)),
  ) {
    (a, b)
  } else {
    return None;
  };
  if d1 >= SLOW_FLOOR_MS && d2 >= SLOW_FLOOR_MS {
    let ratio = (d1 / base_ms).min(d2 / base_ms);
    let detail = format!(
      "近 2 天 p95 分别为 {:.0}ms、{:.0}ms，上周基线 {:.0}ms（{:.1}x，保底 {:.0}ms）",
      d1, d2, base_ms, ratio, SLOW_FLOOR_MS
    );
    Some((ratio, detail))
  } else {
    let ratio = if d2 < SLOW_FLOOR_MS {
      1.0
    } else {
      (d2 / base_ms).min(1.5)
    };
    let detail = format!(
      "最近一天 p95 为 {:.0}ms，上周基线 {:.0}ms",
      d2, base_ms
    );
    Some((ratio, detail))
  }
}

pub(crate) async fn check_slow_degradation(
  state: &AppState,
  now: i64,
) {
  rules::ensure_loaded(state).await;
  let since = now - 10 * DAY_MS;
  let Ok((hosts, today, per_host)) = state
    .db
    .call(move |c| {
      let world = World::from_rows(db::all_resources(c)?)?;
      let hosts: Vec<String> = world
        .routes
        .keys()
        .filter(|host| {
          rules::lifecycle::active_route(&world, host, now)
        })
        .cloned()
        .collect();
      let offset = crate::config_api::offset(c)?;
      let today = offset
        .timestamp_millis_opt(now)
        .single()
        .unwrap_or_else(|| {
          offset.timestamp_millis_opt(0).single().unwrap()
        })
        .date_naive();
      let mut stmt = c
        .prepare(
          "SELECT subject, name, at, value FROM points
           WHERE name IN ('route.p95', 'route.qps') AND at >= ?1 AND at <= ?2",
        )
        .map_err(sql_err)?;
      #[derive(Default)]
      struct RawPoint {
        p95: Option<f64>,
        qps: Option<f64>,
      }
      #[derive(Default)]
      struct DailyAcc {
        sum: f64,
        weight: f64,
        count: usize,
      }
      let mut raw: BTreeMap<(String, i64), RawPoint> = BTreeMap::new();
      let rows = stmt
        .query_map(params![since, now], |r| {
          Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, f64>(3)?,
          ))
        })
        .map_err(sql_err)?;
      for row in rows {
        let (subj, name, at, val) = row.map_err(sql_err)?;
        let entry = raw.entry((subj, at)).or_default();
        if name == "route.p95" {
          entry.p95 = Some(val);
        } else {
          entry.qps = Some(val);
        }
      }
      let mut per_host: BTreeMap<String, BTreeMap<NaiveDate, DailyAcc>> =
        BTreeMap::new();
      for ((host, at), point) in raw {
        let Some(p95) =
          point.p95.filter(|v| v.is_finite() && *v > 0.0)
        else {
          continue;
        };
        let w = point
          .qps
          .filter(|v| v.is_finite() && *v > 0.0)
          .unwrap_or(0.01);
        let Some(dt) = offset.timestamp_millis_opt(at).single() else {
          continue;
        };
        let slot = per_host
          .entry(host)
          .or_default()
          .entry(dt.date_naive())
          .or_default();
        slot.sum += p95 * w;
        slot.weight += w;
        slot.count += 1;
      }
      Ok((hosts, today, per_host))
    })
    .await
  else {
    return;
  };
  for host in hosts {
    let Some(days) = per_host.get(&host) else {
      continue;
    };
    let daily: BTreeMap<NaiveDate, (f64, usize)> = days
      .iter()
      .filter(|(_, acc)| acc.weight > 0.0)
      .map(|(d, acc)| (*d, (acc.sum / acc.weight, acc.count)))
      .collect();
    if let Some((ratio, detail)) =
      eval_slow_degradation(&daily, today)
    {
      rules::observe_at(
        state,
        now,
        "route.p95_ratio",
        &host,
        ratio,
        &detail,
      )
      .await;
    }
  }
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    let mut ticks: u64 = 0;
    loop {
      tokio::time::sleep(Duration::from_secs(60)).await;
      ticks = ticks.wrapping_add(1);
      if let Some(_write) =
        state.core_move.background_write("汇总 HTTP 指标")
      {
        sweep(&state, now_ms()).await;
      }
      if ticks.is_multiple_of(60)
        && let Some(_write) =
          state.core_move.background_write("检查域名慢退化")
      {
        check_slow_degradation(&state, now_ms()).await;
      }
    }
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn multi_gateway_isolated_idle_recovers() {
    let mut gateways = Gateways::from([
      (
        "s1".into(),
        VecDeque::from([(
          60_000,
          Sum {
            reqs: 60,
            errors: 15,
            secs: 60.0,
            ..Default::default()
          },
        )]),
      ),
      (
        "s2".into(),
        VecDeque::from([(
          65_000,
          Sum {
            reqs: 60,
            secs: 60.0,
            ..Default::default()
          },
        )]),
      ),
    ]);
    let (latest, qps, pct) =
      accumulate(&mut gateways, 65_000, |_| true);
    assert_eq!((latest.reqs, qps, pct), (120, 2.0, Some(12.5)));
    gateways
      .get_mut("s2")
      .unwrap()
      .push_back((240_000, Sum::default()));
    assert_eq!(
      accumulate(&mut gateways, 240_000, |_| true).2,
      Some(12.5)
    );
    let (latest, _, pct) =
      accumulate(&mut gateways, 365_000, |_| true);
    assert_eq!((latest.reqs, pct), (0, Some(0.0)));
  }

  #[test]
  fn hosts_of_one_service_add_up() {
    let t = |reqs, errors, p50| HostTraffic {
      reqs,
      errors,
      secs: 60.0,
      p50_ms: p50,
      p95_ms: p50,
      ..Default::default()
    };
    let hosts = BTreeMap::from([
      ("a.example.com".to_string(), t(30, 3, 10.0)),
      ("b.example.com".to_string(), t(10, 0, 50.0)),
      ("x.example.com".to_string(), t(5, 0, 1.0)),
    ]);
    let s = by_service(&hosts, |h| {
      (h != "x.example.com").then(|| "web".to_string())
    });
    assert_eq!(s.len(), 1);
    let web = &s["web"];
    assert_eq!((web.reqs, web.errors), (40, 3));
    assert!((web.p50 - 20.0).abs() < 1e-9);
  }

  #[tokio::test]
  async fn external_upstream_and_429_401_403_alerts_fire_and_recover()
  {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    clear_for_test();
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        for w in [
          db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "gateway".into(),
            name: "gw1".into(),
            spec: serde_json::json!({
              "kind": "caddy",
              "server": "s1"
            }),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "service".into(),
            name: "web".into(),
            spec: serde_json::json!({
              "server": "s1",
              "source": {"image": "nginx:alpine"}
            }),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "route".into(),
            name: "ext.example.com".into(),
            spec: serde_json::json!({
              "hostname": "ext.example.com",
              "upstream": "127.0.0.1:9000",
              "gateway": "gw1"
            }),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "route".into(),
            name: "app.example.com".into(),
            spec: serde_json::json!({
              "hostname": "app.example.com",
              "service": "web",
              "gateway": "gw1"
            }),
            meta: serde_json::json!({}),
          },
        ] {
          db::apply_write(c, &w)?;
        }
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |_| unreachable!());

    let t0 = 1_800_000_000_000_i64;
    record_at(
      &state,
      "s1",
      t0,
      BTreeMap::from([
        (
          "ext.example.com".into(),
          HostTraffic {
            reqs: 120,
            errors: 20,
            secs: 60.0,
            p50_ms: 40.0,
            p95_ms: 120.0,
            c2xx: Some(10),
            c4xx: Some(90),
            c429: Some(35),
            c401_403: Some(55),
            bytes_in: Some(1000),
            bytes_out: Some(20_000),
          },
        ),
        (
          "app.example.com".into(),
          HostTraffic {
            reqs: 100,
            errors: 20,
            secs: 60.0,
            p50_ms: 20.0,
            p95_ms: 80.0,
            c2xx: Some(45),
            c4xx: Some(35),
            c429: Some(35),
            c401_403: Some(0),
            bytes_in: Some(500),
            bytes_out: Some(8000),
          },
        ),
      ]),
    )
    .await;

    assert!(
      rules::firing_since("route_5xx", "ext.example.com").is_some()
    );
    assert!(
      rules::firing_since("route_429_surge", "ext.example.com")
        .is_some()
    );
    assert!(
      rules::firing_since("route_401_403_surge", "ext.example.com")
        .is_some()
    );
    // 单服务路由走 http_5xx，不重复触发 route_5xx，但仍触发 429 激增。
    assert!(rules::firing_since("http_5xx", "web").is_some());
    assert!(
      rules::firing_since("route_5xx", "app.example.com").is_none()
    );
    assert!(
      rules::firing_since("route_429_surge", "app.example.com")
        .is_some()
    );

    // 6 分钟后安静流量应全部恢复。
    let t1 = t0 + 360_000;
    record_at(
      &state,
      "s1",
      t1,
      BTreeMap::from([(
        "ext.example.com".into(),
        HostTraffic {
          reqs: 50,
          errors: 0,
          secs: 60.0,
          p50_ms: 10.0,
          p95_ms: 20.0,
          c2xx: Some(50),
          c4xx: Some(0),
          c429: Some(0),
          c401_403: Some(0),
          bytes_in: Some(100),
          bytes_out: Some(1000),
        },
      )]),
    )
    .await;
    assert!(
      rules::firing_since("route_5xx", "ext.example.com").is_none()
    );
    assert!(
      rules::firing_since("route_429_surge", "ext.example.com")
        .is_none()
    );
    assert!(
      rules::firing_since("route_401_403_surge", "ext.example.com")
        .is_none()
    );
  }

  #[test]
  fn slow_degradation_compares_last_week_median_and_floor() {
    let today = NaiveDate::from_ymd_opt(2026, 11, 30).unwrap();
    let mut daily = BTreeMap::new();
    // 基线仅 2 天（不足 3 天）应跳过。
    for ago in [4, 5] {
      daily.insert(today - ChronoDuration::days(ago), (100.0, 5));
    }
    daily.insert(today - ChronoDuration::days(1), (400.0, 5));
    daily.insert(today, (420.0, 5));
    assert!(eval_slow_degradation(&daily, today).is_none());

    // 补齐 3 天上周基线（中位数 100ms），近两天 360ms/410ms -> 3.6x 触发。
    daily.insert(today - ChronoDuration::days(6), (100.0, 5));
    daily.insert(today - ChronoDuration::days(1), (360.0, 5));
    daily.insert(today, (410.0, 5));
    let (ratio, detail) =
      eval_slow_degradation(&daily, today).unwrap();
    assert!((ratio - 3.6).abs() < 1e-6);
    assert!(detail.contains("上周基线 100ms"));

    // 5ms -> 25ms 虽超 3 倍但未达 200ms 保底值，不应触发。
    let mut fast = BTreeMap::new();
    for ago in [4, 5, 6] {
      fast.insert(today - ChronoDuration::days(ago), (5.0, 5));
    }
    fast.insert(today - ChronoDuration::days(1), (25.0, 5));
    fast.insert(today, (30.0, 5));
    let (fast_ratio, _) =
      eval_slow_degradation(&fast, today).unwrap();
    assert!(fast_ratio < 2.0);
  }
}
