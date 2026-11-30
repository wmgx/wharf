use clap::{Args, ValueEnum};
use wharf_api_types::view::{UptimeNoisyView, UptimeView};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

#[derive(Args)]
#[command(
  long_about = "查看全集群（服务器、路由、服务）历史可用率账本（保留 90 天），或加 --noisy 排查高频噪音告警规则。"
)]
pub struct UptimeArgs {
  /// 只查看指定对象（服务器名、域名或服务名）。
  pub target: Option<String>,
  /// 统计窗口：7d、30d（默认）或 90d。
  #[arg(long, default_value = "30d")]
  pub range: String,
  /// 按对象类型筛选：server、route 或 service。
  #[arg(long, value_enum, conflicts_with = "noisy")]
  pub kind: Option<UptimeKind>,
  /// 汇总各告警规则的触发频次、平均恢复时长（MTTR）与被抑制占比。
  #[arg(long)]
  pub noisy: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum UptimeKind {
  Server,
  Route,
  Service,
}

impl UptimeKind {
  fn as_str(self) -> &'static str {
    match self {
      Self::Server => "server",
      Self::Route => "route",
      Self::Service => "service",
    }
  }
}

pub fn format_duration(secs: u64) -> String {
  if secs == 0 {
    return "0s".into();
  }
  let days = secs / 86_400;
  let hours = (secs % 86_400) / 3600;
  let mins = (secs % 3600) / 60;
  let rem = secs % 60;
  if days > 0 {
    format!("{days}d{hours}h")
  } else if hours > 0 {
    format!("{hours}h{mins}m")
  } else if mins > 0 {
    if rem > 0 {
      format!("{mins}m{rem}s")
    } else {
      format!("{mins}m")
    }
  } else {
    format!("{rem}s")
  }
}

fn kind_label(kind: &str) -> &str {
  match kind {
    "server" => "服务器",
    "route" => "域名",
    "service" => "服务",
    other => other,
  }
}

fn fmt_ts(ms: i64) -> String {
  chrono::DateTime::from_timestamp_millis(ms)
    .map(|dt| {
      dt.with_timezone(&chrono::Local)
        .format("%m-%d %H:%M")
        .to_string()
    })
    .unwrap_or_else(|| ms.to_string())
}

pub async fn run(
  c: &Client,
  args: UptimeArgs,
  json: bool,
) -> CliResult<()> {
  let mut query = vec![format!("range={}", seg(&args.range))];
  if let Some(target) = args.target.as_deref() {
    query.push(format!("target={}", seg(target)));
  }
  if let Some(kind) = args.kind {
    query.push(format!("kind={}", kind.as_str()));
  }
  if args.noisy {
    query.push("noisy=true".into());
  }
  let path = format!("/api/uptime?{}", query.join("&"));
  if args.noisy {
    let view: UptimeNoisyView = c.get(&path).await?;
    out(json, &view, |v| {
      if v.rows.is_empty() {
        println!("最近 {} 内暂无告警触发记录", v.range);
        return;
      }
      println!("规则\t名称\t触发\t已恢复\t平均恢复\t被抑制\t对象");
      for r in &v.rows {
        let mttr = r
          .avg_recovery_secs
          .map(format_duration)
          .unwrap_or_else(|| "-".into());
        let sup = if r.suppressed > 0 {
          format!("{}（{:.0}%）", r.suppressed, r.suppressed_pct)
        } else {
          "0".into()
        };
        let subjects = if r.subjects.is_empty() {
          "-".into()
        } else {
          r.subjects.join("、")
        };
        println!(
          "{}\t{}\t{}\t{}\t{mttr}\t{sup}\t{subjects}",
          r.rule, r.name, r.fires, r.resolved
        );
      }
      if let Some(since) = v.tracking_since
        && since > v.window_start
      {
        println!("注：可用率账本自 {} 起开始记录", fmt_ts(since));
      }
    });
  } else {
    let view: UptimeView = c.get(&path).await?;
    out(json, &view, |v| {
      if v.rows.is_empty() {
        println!("最近 {} 内没有匹配对象", v.range);
        return;
      }
      println!("类型\t对象\t可用率\t中断\t累计停机\t最长单次\t状态");
      for r in &v.rows {
        let state = if r.ongoing { "故障中" } else { "正常" };
        println!(
          "{}\t{}\t{:.2}%\t{}\t{}\t{}\t{state}",
          kind_label(&r.kind),
          r.target,
          r.uptime_pct,
          r.incidents,
          format_duration(r.downtime_secs),
          format_duration(r.longest_secs),
        );
        if args.target.is_some() {
          for o in &r.recent {
            let end = o
              .ended_at
              .map(fmt_ts)
              .unwrap_or_else(|| "进行中".into());
            println!(
              "  {} → {}（{}，{}）{}",
              fmt_ts(o.started_at),
              end,
              format_duration(o.duration_secs),
              o.rule,
              if o.reason.is_empty() {
                String::new()
              } else {
                format!(" {}", o.reason)
              }
            );
          }
        }
      }
      if let Some(since) = v.tracking_since
        && since > v.window_start
      {
        println!("注：可用率账本自 {} 起开始记录", fmt_ts(since));
      }
    });
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::format_duration;

  #[test]
  fn format_duration_handles_seconds_minutes_hours_days() {
    assert_eq!(format_duration(0), "0s");
    assert_eq!(format_duration(45), "45s");
    assert_eq!(format_duration(120), "2m");
    assert_eq!(format_duration(125), "2m5s");
    assert_eq!(format_duration(3720), "1h2m");
    assert_eq!(format_duration(90_000), "1d1h");
  }
}
