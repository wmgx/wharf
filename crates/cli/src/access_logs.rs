use chrono::{DateTime, FixedOffset, SecondsFormat, Utc};
use clap::Args;
use wharf_api_types::access_logs::AccessLogsResult;

use crate::{
  LogArgs,
  client::{CliResult, Client, seg},
  commands::{follow_logs, out, show_logs},
};

#[derive(Args)]
struct Filters {
  /// 状态码，例如 502、5xx、400-499 或 401,403,5xx。
  #[arg(long)]
  status: Option<String>,
  /// 路径前缀，例如 /api/。
  #[arg(long)]
  path: Option<String>,
  /// HTTP 方法，例如 GET 或 POST。
  #[arg(long)]
  method: Option<String>,
}

#[derive(Args)]
pub struct GatewayArgs {
  name: String,
  #[command(flatten)]
  logs: LogArgs,
  /// 持续跟随容器日志。
  #[arg(long, short, conflicts_with_all = ["access", "since", "grep", "errors", "max_line", "until", "exclude", "regex", "after_context", "before_context", "context", "where_exprs", "cols"])]
  follow: bool,
  /// 查看访问日志。例：wharf gateway logs edge --access --host blog.example.com --status 5xx。
  #[arg(long, conflicts_with_all = ["grep", "errors", "max_line", "until", "exclude", "regex", "after_context", "before_context", "context", "where_exprs", "cols"])]
  access: bool,
  /// 统计访问日志里的扫描拦截次数和前 20 个来源。
  #[arg(long, requires = "access")]
  scanners: bool,
  /// 仅查看此域名，需要 --access。
  #[arg(long)]
  host: Option<String>,
  #[command(flatten)]
  filters: Filters,
}

#[derive(Args)]
pub struct RouteArgs {
  hostname: String,
  /// 最多输出多少条，上限 1000。
  #[arg(long, default_value_t = 200)]
  tail: u32,
  /// 只看这段时间内的：30m、2h、3d，或 RFC 3339 时间。
  #[arg(long)]
  since: Option<String>,
  /// 隐私脱敏输出（打码令牌、Cookie、个人根域名与真实 IP，便于提 issue）。
  #[arg(long)]
  sanitize: bool,
  #[command(flatten)]
  filters: Filters,
}

pub async fn gateway(
  c: &Client,
  args: GatewayArgs,
  json: bool,
) -> CliResult<()> {
  let base = format!("/api/gateways/{}", seg(&args.name));
  if args.follow {
    if json {
      return Err(
        wharf_api_types::ApiError::invalid(
          "--json 需要一次性输出，跟随日志请去掉 --json 或 --follow",
        )
        .into(),
      );
    }
    let mut stream_path =
      format!("{base}/logs/stream?tail={}", args.logs.tail);
    if args.logs.filters.sanitize {
      stream_path.push_str("&sanitize=true");
    }
    follow_logs(c, &stream_path).await
  } else if args.access {
    show(
      c,
      &base,
      args.logs.tail,
      args.logs.since.as_deref(),
      args.host.as_deref(),
      args.scanners,
      &args.filters,
      args.logs.filters.sanitize,
      json,
    )
    .await
  } else {
    show_logs(c, &format!("{base}/logs"), &args.logs, json).await
  }
}

pub async fn route(
  c: &Client,
  args: RouteArgs,
  json: bool,
) -> CliResult<()> {
  let base = format!("/api/routes/{}", seg(&args.hostname));
  show(
    c,
    &base,
    args.tail,
    args.since.as_deref(),
    None,
    false,
    &args.filters,
    args.sanitize,
    json,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn show(
  c: &Client,
  base: &str,
  tail: u32,
  since: Option<&str>,
  host: Option<&str>,
  scanners: bool,
  filters: &Filters,
  sanitize: bool,
  json: bool,
) -> CliResult<()> {
  let mut path = format!("{base}/access-logs?tail={tail}");
  for (key, value) in [
    ("host", host),
    ("status", filters.status.as_deref()),
    ("path", filters.path.as_deref()),
    ("method", filters.method.as_deref()),
    ("since", since),
  ] {
    if let Some(value) = value {
      path.push_str(&format!("&{key}={}", seg(value)));
    }
  }
  if scanners {
    path.push_str("&scanners=true");
  }
  if sanitize {
    path.push_str("&sanitize=true");
  }
  let result: AccessLogsResult = c.get(&path).await?;
  out(json, &result, |result| {
    for warning in &result.warnings {
      eprintln!("{warning}");
    }
    if let Some(stats) = &result.scanner_stats {
      println!("拦截 {} 次", stats.blocked);
      for source in &stats.top_ips {
        println!("{}  {}", source.ip, source.count);
      }
      if result.truncated {
        println!("扫描到上限，缩小 --since 再查");
      }
      return;
    }
    for entry in &result.entries {
      let query_prefix =
        if entry.query.is_empty() { "" } else { "?" };
      println!(
        "{}  {}  {:.0}ms  {}  {}{}{}{}  {}  {}B",
        format_access_ts(entry.ts),
        entry.status,
        entry.duration_ms,
        entry.method,
        entry.host,
        entry.path,
        query_prefix,
        entry.query,
        entry.client_ip,
        entry.size
      );
    }
    println!(
      "命中 {} 条（扫了 {} 行、{} 个文件）",
      result.matched, result.scanned_lines, result.scanned_files
    );
    if result.truncated {
      println!("扫描到上限，缩小 --since 再查");
    }
  });
  Ok(())
}

fn format_access_ts(ts: DateTime<Utc>) -> String {
  let tz = FixedOffset::east_opt(8 * 3600).expect("时区");
  ts.with_timezone(&tz)
    .to_rfc3339_opts(SecondsFormat::Millis, false)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn formats_access_log_timestamp_in_beijing_time() {
    let ts: DateTime<Utc> =
      "2026-12-23T18:33:38.167861700Z".parse().unwrap();
    assert_eq!(format_access_ts(ts), "2026-12-24T02:33:38.167+08:00");
    let exact: DateTime<Utc> =
      "2026-12-23T16:00:00Z".parse().unwrap();
    assert_eq!(
      format_access_ts(exact),
      "2026-12-24T00:00:00.000+08:00"
    );
  }
}
