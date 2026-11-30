//! 网关请求统计：读本机 Caddy 网关的 `/metrics`（管理口是 `/srv/wharf-gw-*/config/` 下的 unix socket），
//! 按域名汇总 `caddy_http_request_duration_seconds`，和上一次比得到这一段的请求数、5xx 数和延迟分位。
//!
//! 只取一层 handler，免得重复计数：有 `reverse_proxy` 就用它（旧版 Caddy 每层中间件各记一次），
//! 否则用 `subroute`（新版只记站点最外层，Wharf 的站点都包在 subroute 里）。
//! 需要 Caddyfile 全局开 `metrics { per_host }`，否则没有 host 标签，这里什么也拿不到。

use std::{
  collections::{BTreeMap, HashMap},
  time::Duration,
};

use tokio::{
  io::{AsyncReadExt, AsyncWriteExt},
  net::UnixStream,
};
use wharf_api_types::agent::HostTraffic;

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BODY: usize = 8 << 20;
const DURATION_METRIC: &str = "caddy_http_request_duration_seconds";
const REQ_SIZE_METRIC: &str = "caddy_http_request_size_bytes";
const RESP_SIZE_METRIC: &str = "caddy_http_response_size_bytes";

/// 一个域名的累计值：请求数、状态码分布、出入字节数、各上界（秒）的累计个数。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Totals {
  count: u64,
  errors: u64,
  c2xx: u64,
  c4xx: u64,
  c429: u64,
  c401_403: u64,
  bytes_in: u64,
  bytes_out: u64,
  buckets: BTreeMap<String, (f64, u64)>,
}

/// 本机所有 Caddy 网关的累计值合在一起，按域名。
pub async fn collect() -> HashMap<String, Totals> {
  let mut all = HashMap::new();
  let Ok(dir) = std::fs::read_dir("/srv") else {
    return all;
  };
  for entry in dir.flatten() {
    let name = entry.file_name().to_string_lossy().to_string();
    if !name.starts_with("wharf-gw-") {
      continue;
    }
    let sock = entry.path().join("config/caddy-admin.sock");
    if !sock.exists() {
      continue;
    }
    let Ok(Ok(text)) =
      tokio::time::timeout(TIMEOUT, fetch(&sock)).await
    else {
      continue;
    };
    for (host, t) in parse(&text) {
      let e: &mut Totals = all.entry(host).or_default();
      e.count = e.count.saturating_add(t.count);
      e.errors = e.errors.saturating_add(t.errors);
      e.c2xx = e.c2xx.saturating_add(t.c2xx);
      e.c4xx = e.c4xx.saturating_add(t.c4xx);
      e.c429 = e.c429.saturating_add(t.c429);
      e.c401_403 = e.c401_403.saturating_add(t.c401_403);
      e.bytes_in = e.bytes_in.saturating_add(t.bytes_in);
      e.bytes_out = e.bytes_out.saturating_add(t.bytes_out);
      for (k, (le, n)) in t.buckets {
        e.buckets.entry(k).or_insert((le, 0)).1 += n;
      }
    }
  }
  all
}

async fn fetch(sock: &std::path::Path) -> std::io::Result<String> {
  let mut s = UnixStream::connect(sock).await?;
  s.write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
    .await?;
  let mut body = Vec::new();
  s.take(MAX_BODY as u64).read_to_end(&mut body).await?;
  let text = String::from_utf8_lossy(&body);
  Ok(
    text
      .split_once("\r\n\r\n")
      .map(|(_, b)| b.to_string())
      .unwrap_or_default(),
  )
}

enum MetricFamily {
  Duration,
  ReqSize,
  RespSize,
}

fn to_u64(v: f64) -> u64 {
  if v.is_finite() && v > 0.0 {
    v as u64
  } else {
    0
  }
}

/// 解析 Prometheus 文本里的请求直方图与请求/响应体大小，按 host 汇总。
pub fn parse(text: &str) -> HashMap<String, Totals> {
  let mut proxy: HashMap<String, Totals> = HashMap::new();
  let mut sub: HashMap<String, Totals> = HashMap::new();
  for line in text.lines() {
    let (family, rest) =
      if let Some(r) = line.strip_prefix(DURATION_METRIC) {
        (MetricFamily::Duration, r)
      } else if let Some(r) = line.strip_prefix(REQ_SIZE_METRIC) {
        (MetricFamily::ReqSize, r)
      } else if let Some(r) = line.strip_prefix(RESP_SIZE_METRIC) {
        (MetricFamily::RespSize, r)
      } else {
        continue;
      };
    let (kind, rest) = match rest.split_once('{') {
      Some((k, r)) => (k, r),
      None => continue,
    };
    let Some((labels, value)) = rest.rsplit_once('}') else {
      continue;
    };
    let Ok(value) = value.trim().parse::<f64>() else {
      continue;
    };
    let labels = parse_labels(labels);
    let out = match labels.get("handler").map(String::as_str) {
      Some("reverse_proxy") => &mut proxy,
      Some("subroute") => &mut sub,
      _ => continue,
    };
    let Some(host) = labels.get("host").filter(|h| !h.is_empty())
    else {
      continue;
    };
    let t = out.entry(host.clone()).or_default();
    let n = to_u64(value);
    match (family, kind) {
      (MetricFamily::Duration, "_count") => {
        t.count = t.count.saturating_add(n);
        if let Some(code) = labels.get("code") {
          if code.starts_with('2') {
            t.c2xx = t.c2xx.saturating_add(n);
          } else if code.starts_with('4') {
            t.c4xx = t.c4xx.saturating_add(n);
            if code == "429" {
              t.c429 = t.c429.saturating_add(n);
            } else if code == "401" || code == "403" {
              t.c401_403 = t.c401_403.saturating_add(n);
            }
          } else if code.starts_with('5') {
            t.errors = t.errors.saturating_add(n);
          }
        }
      }
      (MetricFamily::Duration, "_bucket") => {
        let Some(le) = labels.get("le") else { continue };
        let bound = if le == "+Inf" {
          f64::INFINITY
        } else {
          le.parse().unwrap_or(f64::INFINITY)
        };
        t.buckets.entry(le.clone()).or_insert((bound, 0)).1 += n;
      }
      (MetricFamily::ReqSize, "_sum") => {
        t.bytes_in = t.bytes_in.saturating_add(n);
      }
      (MetricFamily::RespSize, "_sum") => {
        t.bytes_out = t.bytes_out.saturating_add(n);
      }
      _ => {}
    }
  }
  for (host, mut t) in proxy {
    if let Some(s) = sub.get(&host) {
      let extra_429 = s.c429.saturating_sub(t.c429);
      let extra_401 = s.c401_403.saturating_sub(t.c401_403);
      let extra = extra_429.saturating_add(extra_401);
      if extra > 0 {
        t.c429 = t.c429.saturating_add(extra_429);
        t.c401_403 = t.c401_403.saturating_add(extra_401);
        t.c4xx = t.c4xx.saturating_add(extra);
        t.count = t.count.saturating_add(extra);
      }
      if t.bytes_in == 0 && s.bytes_in > 0 {
        t.bytes_in = s.bytes_in;
      }
      if t.bytes_out == 0 && s.bytes_out > 0 {
        t.bytes_out = s.bytes_out;
      }
    }
    sub.insert(host, t);
  }
  sub
}

fn parse_labels(s: &str) -> HashMap<String, String> {
  let mut out = HashMap::new();
  let mut rest = s;
  while let Some((key, after)) = rest.split_once("=\"") {
    let Some(end) = after.find('"') else { break };
    out.insert(
      key.trim_start_matches(',').trim().to_string(),
      after[..end].to_string(),
    );
    rest = &after[end + 1..];
  }
  out
}

/// 和上一次的累计值相减。计数变小（网关重启）的域名这一轮不算。
pub fn diff(
  now: &HashMap<String, Totals>,
  prev: &HashMap<String, Totals>,
  secs: f64,
) -> BTreeMap<String, HostTraffic> {
  let mut out = BTreeMap::new();
  for (host, cur) in now {
    let Some(old) = prev.get(host) else { continue };
    if cur.count < old.count || cur.errors < old.errors {
      continue;
    }
    let reqs = cur.count - old.count;
    let mut buckets: Vec<(f64, u64)> = cur
      .buckets
      .iter()
      .map(|(k, (le, n))| {
        let o = old.buckets.get(k).map_or(0, |b| b.1);
        (*le, n.saturating_sub(o))
      })
      .collect();
    buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
    let c2xx = cur.c2xx.saturating_sub(old.c2xx).min(reqs);
    let c429 = cur.c429.saturating_sub(old.c429).min(reqs);
    let c401_403 =
      cur.c401_403.saturating_sub(old.c401_403).min(reqs);
    let c4xx = cur
      .c4xx
      .saturating_sub(old.c4xx)
      .max(c429.saturating_add(c401_403))
      .min(reqs);
    out.insert(
      host.clone(),
      HostTraffic {
        reqs,
        errors: cur.errors - old.errors,
        secs: secs as f32,
        p50_ms: quantile(&buckets, reqs, 0.5) * 1000.0,
        p95_ms: quantile(&buckets, reqs, 0.95) * 1000.0,
        c2xx: Some(c2xx),
        c4xx: Some(c4xx),
        c429: Some(c429),
        c401_403: Some(c401_403),
        bytes_in: Some(cur.bytes_in.saturating_sub(old.bytes_in)),
        bytes_out: Some(cur.bytes_out.saturating_sub(old.bytes_out)),
      },
    );
  }
  out
}

/// 累计直方图里取分位，桶内线性插值；落在 +Inf 桶时取上一个上界。
fn quantile(buckets: &[(f64, u64)], total: u64, q: f64) -> f32 {
  if total == 0 {
    return 0.0;
  }
  let rank = q * total as f64;
  let (mut lo, mut below) = (0.0, 0u64);
  for &(le, cum) in buckets {
    if cum as f64 >= rank {
      if le.is_infinite() {
        return lo as f32;
      }
      let inside = (cum - below).max(1) as f64;
      return (lo + (le - lo) * (rank - below as f64) / inside)
        as f32;
    }
    lo = le;
    below = cum;
  }
  lo as f32
}

#[cfg(test)]
mod tests {
  use super::*;

  const BEFORE: &str = r#"
caddy_http_request_duration_seconds_bucket{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="0.1"} 10
caddy_http_request_duration_seconds_bucket{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="1"} 10
caddy_http_request_duration_seconds_bucket{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="+Inf"} 10
caddy_http_request_duration_seconds_count{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0"} 10
caddy_http_request_duration_seconds_count{code="200",handler="subroute",host="a.example.com",method="GET",server="srv0"} 99
caddy_http_request_duration_seconds_count{code="200",handler="subroute",host="b.example.com",method="GET",server="srv0"} 5
"#;
  const AFTER: &str = r#"
caddy_http_request_duration_seconds_bucket{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="0.1"} 90
caddy_http_request_duration_seconds_bucket{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="1"} 100
caddy_http_request_duration_seconds_bucket{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="+Inf"} 100
caddy_http_request_duration_seconds_count{code="200",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0"} 100
caddy_http_request_duration_seconds_bucket{code="502",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="0.1"} 0
caddy_http_request_duration_seconds_bucket{code="502",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="1"} 10
caddy_http_request_duration_seconds_bucket{code="502",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0",le="+Inf"} 10
caddy_http_request_duration_seconds_count{code="502",handler="reverse_proxy",host="a.example.com",method="GET",server="srv0"} 10
"#;

  #[test]
  fn diff_counts_reverse_proxy_only() {
    let d = diff(&parse(AFTER), &parse(BEFORE), 60.0);
    let a = &d["a.example.com"];
    // 新增 100 个：80 个在 0.1 秒内，20 个在 0.1 到 1 秒；其中 10 个 502。
    assert_eq!((a.reqs, a.errors), (100, 10));
    assert_eq!(a.c2xx, Some(90));
    assert!((a.p50_ms - 62.5).abs() < 0.1);
    assert!(a.p95_ms > 100.0 && a.p95_ms < 1000.0);
    // 计数变小（网关重启）不算。
    assert!(diff(&parse(BEFORE), &parse(AFTER), 60.0).is_empty());
    // 没有 reverse_proxy 那层时用 subroute。
    assert_eq!(parse(BEFORE)["b.example.com"].count, 5);
  }

  #[test]
  fn parse_and_diff_extracts_status_codes_and_bytes() {
    let t0 = r#"
caddy_http_request_duration_seconds_count{code="200",handler="subroute",host="api.example.com",method="GET",server="srv0"} 100
caddy_http_request_duration_seconds_count{code="429",handler="subroute",host="api.example.com",method="GET",server="srv0"} 5
caddy_http_request_duration_seconds_count{code="401",handler="subroute",host="api.example.com",method="GET",server="srv0"} 2
caddy_http_request_duration_seconds_count{code="403",handler="subroute",host="api.example.com",method="GET",server="srv0"} 1
caddy_http_request_duration_seconds_count{code="404",handler="subroute",host="api.example.com",method="GET",server="srv0"} 10
caddy_http_request_duration_seconds_count{code="502",handler="subroute",host="api.example.com",method="GET",server="srv0"} 2
caddy_http_request_size_bytes_sum{code="200",handler="subroute",host="api.example.com",method="GET",server="srv0"} 1000
caddy_http_response_size_bytes_sum{code="200",handler="subroute",host="api.example.com",method="GET",server="srv0"} 50000
"#;
    let t1 = r#"
caddy_http_request_duration_seconds_count{code="200",handler="subroute",host="api.example.com",method="GET",server="srv0"} 160
caddy_http_request_duration_seconds_count{code="429",handler="subroute",host="api.example.com",method="GET",server="srv0"} 45
caddy_http_request_duration_seconds_count{code="401",handler="subroute",host="api.example.com",method="GET",server="srv0"} 12
caddy_http_request_duration_seconds_count{code="403",handler="subroute",host="api.example.com",method="GET",server="srv0"} 6
caddy_http_request_duration_seconds_count{code="404",handler="subroute",host="api.example.com",method="GET",server="srv0"} 20
caddy_http_request_duration_seconds_count{code="502",handler="subroute",host="api.example.com",method="GET",server="srv0"} 7
caddy_http_request_size_bytes_sum{code="200",handler="subroute",host="api.example.com",method="GET",server="srv0"} 4500
caddy_http_response_size_bytes_sum{code="200",handler="subroute",host="api.example.com",method="GET",server="srv0"} 250000
"#;
    let d = diff(&parse(t1), &parse(t0), 60.0);
    let api = &d["api.example.com"];
    assert_eq!(api.reqs, 130);
    assert_eq!(api.c2xx, Some(60));
    assert_eq!(api.c4xx, Some(65));
    assert_eq!(api.c429, Some(40));
    assert_eq!(api.c401_403, Some(15));
    assert_eq!(api.errors, 5);
    assert_eq!(api.bytes_in, Some(3500));
    assert_eq!(api.bytes_out, Some(200_000));
  }
}
