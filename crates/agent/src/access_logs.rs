use std::{
  collections::BTreeMap,
  fs::{self, OpenOptions},
  io::{ErrorKind, Read, Seek, SeekFrom},
  net::IpAddr,
  os::unix::fs::OpenOptionsExt,
  path::Path,
};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  access_logs::{
    AccessIpHostCount, AccessIpSummary, AccessLogEntry,
    AccessLogsRequest, AccessLogsResult, MAX_TAIL, ScannerIp,
    ScannerStats,
  },
  validate_name,
};

use crate::{docker::io_err, exec::Ctx};

const BLOCK_SIZE: usize = 64 * 1024;
const MAX_LINES: usize = 50_000;
const MAX_BYTES: usize = 20 * 1024 * 1024;

#[derive(Deserialize)]
struct Row {
  #[serde(deserialize_with = "timestamp")]
  ts: DateTime<Utc>,
  request: Request,
  status: u16,
  duration: f64,
  size: u64,
  #[serde(flatten)]
  extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Request {
  host: String,
  method: String,
  uri: String,
  client_ip: String,
}

fn timestamp<'de, D: serde::Deserializer<'de>>(
  deserializer: D,
) -> Result<DateTime<Utc>, D::Error> {
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum Timestamp {
    Unix(f64),
    Rfc3339(DateTime<Utc>),
  }

  match Timestamp::deserialize(deserializer)? {
    Timestamp::Rfc3339(time) => Ok(time),
    Timestamp::Unix(seconds) => {
      let whole = seconds.floor();
      let nanos = ((seconds - whole) * 1e9).round() as u32;
      DateTime::from_timestamp(
        (whole as i64)
          .saturating_add(i64::from(nanos / 1_000_000_000)),
        nanos % 1_000_000_000,
      )
      .ok_or_else(|| serde::de::Error::custom("无效的 Unix 时间"))
    }
  }
}

fn redact_query(query: &str) -> String {
  const SENSITIVE: &[&str] = &[
    "token", "key", "secret", "pass", "pwd", "auth", "code", "sign",
    "sig", "jwt", "session", "ticket", "cred", "cookie",
  ];
  let mut result = String::with_capacity(query.len());
  for (i, param) in query.split('&').enumerate() {
    if i > 0 {
      result.push('&');
    }
    if let Some((key, value)) = param.split_once('=')
      && value != "REDACTED"
      && (value.starts_with("eyJ")
        || value.starts_with("wh_")
        || value.len() >= 32
        || {
          let key = key.to_ascii_lowercase();
          SENSITIVE.iter().any(|&part| key.contains(part))
        })
    {
      result.push_str(key);
      result.push_str("=***");
    } else {
      result.push_str(param);
    }
  }
  result
}

pub async fn read(
  job: AccessLogsRequest,
  ctx: &Ctx,
) -> Result<AccessLogsResult, ApiError> {
  validate_name("网关", &job.gateway)?;
  let cancel = ctx.cancel.clone();
  tokio::task::spawn_blocking(move || {
    let dir = format!("/srv/wharf-gw-{}/data", job.gateway);
    scan(Path::new(&dir), &job, &cancel)
  })
  .await
  .map_err(|e| ApiError::internal(e.to_string()))?
}

fn check_cancel(cancel: &CancellationToken) -> Result<(), ApiError> {
  if cancel.is_cancelled() {
    return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
  }
  Ok(())
}

#[derive(Default)]
struct IpAcc {
  matched: usize,
  total: usize,
  hosts: BTreeMap<String, usize>,
  paths: Vec<String>,
}

fn scan(
  dir: &Path,
  job: &AccessLogsRequest,
  cancel: &CancellationToken,
) -> Result<AccessLogsResult, ApiError> {
  let mut result = AccessLogsResult {
    missing: true,
    scanner_stats: job.scanners.then(ScannerStats::default),
    ..Default::default()
  };
  let mut ips = BTreeMap::<IpAddr, usize>::new();
  let mut ip_summary = BTreeMap::<IpAddr, IpAcc>::new();
  let mut matched_total = 0usize;
  check_cancel(cancel)?;
  match dir.canonicalize() {
    Ok(path) if path == dir => {}
    Ok(_) => {
      return Err(ApiError::invalid("访问日志目录不能是符号链接"));
    }
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(result),
    Err(e) => return Err(io_err(dir)(e)),
  }
  let files = match fs::read_dir(dir) {
    Ok(files) => files,
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(result),
    Err(e) => return Err(io_err(dir)(e)),
  };
  let mut rotated = Vec::new();
  for file in files {
    check_cancel(cancel)?;
    let file = file.map_err(io_err(dir))?;
    let name = file.file_name();
    if let Some(name) = name.to_str()
      && name.starts_with("access-")
      && name.ends_with(".log")
    {
      rotated.push(file.path());
    }
  }
  rotated.sort_unstable();

  let tail = job.tail.min(MAX_TAIL) as usize;
  // shortcut: 倒读允许 5 秒时间乱序，观测到超过时再扩大窗口。
  let cutoff = job.since.and_then(|since| {
    since.checked_sub_signed(TimeDelta::seconds(5))
  });
  let mut block = vec![0; BLOCK_SIZE];
  let mut line = Vec::new();
  let mut scanned_bytes = 0;
  'files: for path in std::iter::once(dir.join("access.log"))
    .chain(rotated.into_iter().rev().take(3))
  {
    check_cancel(cancel)?;
    let mut file = match OpenOptions::new()
      .read(true)
      .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
      .open(&path)
    {
      Ok(file) => file,
      Err(e) if e.kind() == ErrorKind::NotFound => continue,
      Err(e) => return Err(io_err(&path)(e)),
    };
    let meta = file.metadata().map_err(io_err(&path))?;
    if !meta.is_file() {
      return Err(ApiError::invalid("访问日志必须是普通文件"));
    }
    result.scanned_files += 1;
    result.missing = false;
    let mut offset = meta.len();
    if tail == 0 && !job.scanners && !job.ip_summary {
      if offset > 0 {
        result.truncated = true;
        break;
      }
      continue;
    }
    let mut first = true;
    line.clear();
    while offset > 0 && scanned_bytes < MAX_BYTES {
      check_cancel(cancel)?;
      let len = offset
        .min(BLOCK_SIZE.min(MAX_BYTES - scanned_bytes) as u64)
        as usize;
      offset -= len as u64;
      file.seek(SeekFrom::Start(offset)).map_err(io_err(&path))?;
      file.read_exact(&mut block[..len]).map_err(io_err(&path))?;
      scanned_bytes += len;
      let mut bytes = &block[..len];
      if first {
        bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        first = false;
      }

      // 跨块的行从右往左累积，凑齐后再还原字节顺序。
      let mut parts = bytes.rsplit(|b| *b == b'\n').peekable();
      while let Some(part) = parts.next() {
        line.extend(part.iter().rev().copied());
        if offset > 0 && parts.peek().is_none() {
          break;
        }
        line.reverse();
        result.scanned_lines += 1;
        let row = serde_json::from_slice::<Row>(&line);
        line.clear();
        if result.scanned_lines.is_multiple_of(1024) {
          check_cancel(cancel)?;
        }
        if let Ok(row) = row {
          if cutoff.is_some_and(|cutoff| row.ts < cutoff) {
            break 'files;
          }
          let in_window =
            job.since.is_none_or(|since| row.ts >= since);
          let host_matches = job.host.as_ref().is_none_or(|wanted| {
            row.request.host.eq_ignore_ascii_case(wanted)
          });
          if job.ip_summary
            && in_window
            && host_matches
            && let Ok(ip) = row.request.client_ip.parse::<IpAddr>()
          {
            ip_summary.entry(ip.to_canonical()).or_default().total +=
              1;
          }
          let blocked = job.scanners
            && row.status == 404
            && row.extra.iter().any(|(key, value)| {
              key.starts_with("wharf_scanner_")
                && value.as_str() == Some("1")
            });
          if (!job.scanners || blocked)
            && let Some(entry) = filter(row, job)
          {
            matched_total += 1;
            if job.ip_summary
              && let Ok(ip) = entry.client_ip.parse::<IpAddr>()
            {
              let acc =
                ip_summary.entry(ip.to_canonical()).or_default();
              acc.matched += 1;
              if !entry.host.is_empty() {
                *acc
                  .hosts
                  .entry(entry.host.to_ascii_lowercase())
                  .or_default() += 1;
              }
              if acc.paths.len() < 5 {
                let sample = format!(
                  "{} {}",
                  entry.method,
                  entry.path.chars().take(100).collect::<String>()
                );
                if !acc.paths.contains(&sample) {
                  acc.paths.push(sample);
                }
              }
            }
            if let Some(stats) = &mut result.scanner_stats {
              stats.blocked += 1;
              if let Ok(ip) = entry.client_ip.parse::<IpAddr>() {
                *ips.entry(ip.to_canonical()).or_default() += 1;
              }
            } else if result.entries.len() < tail {
              result.entries.push(entry);
            }
          }
        } else {
          result.skipped += 1;
        }
        if (!job.scanners
          && !job.ip_summary
          && result.entries.len() == tail)
          || result.scanned_lines == MAX_LINES
        {
          break 'files;
        }
      }
    }
    if scanned_bytes == MAX_BYTES {
      break;
    }
  }
  result.truncated |= scanned_bytes == MAX_BYTES
    || result.scanned_lines == MAX_LINES
    || (!job.scanners
      && !job.ip_summary
      && tail > 0
      && result.entries.len() == tail);
  if let Some(stats) = &mut result.scanner_stats {
    let mut top_ips: Vec<_> = ips.into_iter().collect();
    top_ips
      .sort_by_key(|&(ip, count)| (std::cmp::Reverse(count), ip));
    stats.top_ips = top_ips
      .into_iter()
      .take(20)
      .map(|(ip, count)| ScannerIp {
        ip: ip.to_string(),
        count,
      })
      .collect();
  }
  if job.ip_summary {
    let mut ranked: Vec<_> = ip_summary
      .into_iter()
      .filter(|(_, acc)| acc.matched > 0)
      .collect();
    ranked
      .sort_by_key(|(ip, acc)| (std::cmp::Reverse(acc.matched), *ip));
    result.top_ips = ranked
      .into_iter()
      .take(30)
      .map(|(ip, acc)| {
        let mut hosts: Vec<_> = acc.hosts.into_iter().collect();
        hosts
          .sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        AccessIpSummary {
          protected_reason: None,
          ip: ip.to_string(),
          matched: acc.matched,
          total: acc.total,
          hosts: hosts
            .into_iter()
            .take(20)
            .map(|(host, count)| AccessIpHostCount { host, count })
            .collect(),
          sample_paths: acc.paths,
        }
      })
      .collect();
  }
  // 并发请求可能不按时间戳写入。
  result.entries.reverse();
  result.entries.sort_by_key(|entry| entry.ts);
  result.matched = if job.ip_summary {
    matched_total
  } else {
    result.entries.len()
  };
  Ok(result)
}

fn filter(
  row: Row,
  job: &AccessLogsRequest,
) -> Option<AccessLogEntry> {
  let Request {
    host,
    method,
    uri,
    client_ip,
  } = row.request;
  let (path, query) = uri.split_once('?').unwrap_or((&uri, ""));
  if job.since.is_some_and(|since| row.ts < since)
    || job
      .host
      .as_ref()
      .is_some_and(|wanted| !host.eq_ignore_ascii_case(wanted))
    || job
      .method
      .as_ref()
      .is_some_and(|wanted| !method.eq_ignore_ascii_case(wanted))
    || job
      .path
      .as_ref()
      .is_some_and(|prefix| !path.starts_with(prefix.as_str()))
    || job.status.as_ref().is_some_and(|ranges| {
      !ranges
        .iter()
        .any(|&(start, end)| (start..=end).contains(&row.status))
    })
  {
    return None;
  }
  Some(AccessLogEntry {
    ts: row.ts,
    host,
    method,
    path: path.into(),
    query: redact_query(query),
    status: row.status,
    duration_ms: row.duration * 1000.0,
    size: row.size,
    client_ip,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn scanner_stats_counts_marked_responses_once() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let row = |fields: &str| {
      format!(
        r#"{{"ts":1795607669.0,"request":{{"host":"a.test","method":"GET","uri":"/x","client_ip":"203.0.113.1"}},"status":404,"duration":0.1,"size":0{fields}}}"#
      )
    };
    fs::write(
      dir.join("access.log"),
      format!(
        "{}\n{}\n{}\n",
        row(""),
        row(r#","wharf_scanner_path":"1","wharf_scanner_ua":"1""#),
        row(r#","wharf_scanner_ua":"1""#)
      ),
    )
    .unwrap();
    let job = AccessLogsRequest {
      gateway: "edge".into(),
      host: None,
      status: None,
      path: None,
      method: None,
      since: None,
      tail: 1,
      scanners: true,
      ip_summary: false,
    };
    let result = scan(&dir, &job, &CancellationToken::new()).unwrap();
    assert!(!result.truncated);
    let stats = result.scanner_stats.unwrap();
    assert_eq!(stats.blocked, 2);
    assert_eq!(stats.top_ips[0].ip, "203.0.113.1");
    assert_eq!(stats.top_ips[0].count, 2);
  }

  #[test]
  fn scans_newest_file_and_stops_before_rotation() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let row = |ts, host, status| {
      format!(
        r#"{{"ts":{ts},"request":{{"host":"{host}","method":"GET","uri":"/x?page=2","client_ip":"127.0.0.1"}},"duration":0.002,"size":1,"status":{status}}}"#
      )
    };
    let old = row("1795607600.0", "a.test", 500);
    let first = row("1795607669.3479211", "A.test", 502);
    let last = row(r#""2026-11-25T11:55:00Z""#, "a.test", 503);
    let padding = " ".repeat(BLOCK_SIZE);
    fs::write(
      dir.join("access.log"),
      format!("{old}\n{padding}{first}\n{last}\n"),
    )
    .unwrap();
    // 轮转文件刻意复用旧行，便于验证没有打开它。
    fs::write(
      dir.join("access-2026-11-25T11-53-20.000.log"),
      format!("{old}\n"),
    )
    .unwrap();
    let mut job = AccessLogsRequest {
      gateway: "edge".into(),
      scanners: false,
      host: Some("a.test".into()),
      status: Some(vec![(500, 599)]),
      path: None,
      method: None,
      since: DateTime::from_timestamp(1795607660, 0),
      tail: 200,
      ip_summary: false,
    };
    let cancel = CancellationToken::new();
    let result = scan(&dir, &job, &cancel).unwrap();
    assert_eq!(
      (result.scanned_files, result.scanned_lines, result.matched),
      (1, 3, 2)
    );
    assert_eq!(result.entries[0].status, 502);
    assert_eq!(result.entries[1].status, 503);
    assert!(result.entries[0].ts < result.entries[1].ts);
    job.host = Some("b.test".into());
    assert_eq!(scan(&dir, &job, &cancel).unwrap().matched, 0);
    job.host = Some("a.test".into());
    job.status = Some(vec![(503, 503)]);
    assert_eq!(scan(&dir, &job, &cancel).unwrap().matched, 1);
  }

  #[test]
  fn masks_sensitive_query_values() {
    let (_, query) =
      "/a?page=2&my_token=abc&x=eyJhbGci.x.y&ok=1&token=REDACTED"
        .split_once('?')
        .unwrap();
    assert_eq!(
      redact_query(query),
      "page=2&my_token=***&x=***&ok=1&token=REDACTED"
    );
  }

  #[test]
  fn ip_summary_aggregates_total_ratio_and_multi_host_counts() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    let row = |host, ip, status, uri| {
      format!(
        r#"{{"ts":1795607669.0,"request":{{"host":"{host}","method":"GET","uri":"{uri}","client_ip":"{ip}"}},"status":{status},"duration":0.01,"size":0}}"#
      )
    };
    fs::write(
      dir.join("access.log"),
      format!(
        "{}\n{}\n{}\n{}\n{}\n",
        row("a.test", "203.0.113.10", 401, "/admin?token=abc"),
        row("b.test", "203.0.113.10", 403, "/wp-login.php"),
        row("a.test", "203.0.113.10", 200, "/"),
        row("a.test", "203.0.113.20", 401, "/login"),
        row("a.test", "203.0.113.20", 200, "/ok"),
      ),
    )
    .unwrap();
    let job = AccessLogsRequest {
      gateway: "edge".into(),
      host: None,
      status: Some(vec![(401, 401), (403, 403)]),
      path: None,
      method: None,
      since: DateTime::from_timestamp(1795607600, 0),
      tail: 1,
      scanners: false,
      ip_summary: true,
    };
    let result = scan(&dir, &job, &CancellationToken::new()).unwrap();
    assert!(!result.truncated);
    assert_eq!(result.matched, 3);
    assert_eq!(result.entries.len(), 1);
    assert_eq!(result.top_ips.len(), 2);
    assert_eq!(result.top_ips[0].ip, "203.0.113.10");
    assert_eq!(result.top_ips[0].matched, 2);
    assert_eq!(result.top_ips[0].total, 3);
    assert_eq!(result.top_ips[0].hosts.len(), 2);
    assert_eq!(result.top_ips[0].sample_paths.len(), 2);
    assert!(!result.top_ips[0].sample_paths[0].contains("token="));
    assert_eq!(result.top_ips[1].ip, "203.0.113.20");
    assert_eq!(result.top_ips[1].matched, 1);
    assert_eq!(result.top_ips[1].total, 2);
    assert_eq!(result.top_ips[1].hosts.len(), 1);
  }
}
