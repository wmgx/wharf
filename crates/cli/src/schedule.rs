//! `wharf inspect schedule`（兼容 `wharf schedule`）：汇总未来定时任务、备份、自动更新、磁盘扫描和定时重启日程及同机冲突。

use chrono::{DateTime, FixedOffset, Utc};
use clap::Args;
use wharf_api_types::view::ScheduleView;

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

#[derive(Args)]
pub struct ScheduleArgs {
  /// 向后查看的小时数（1～168，默认 24）。
  #[arg(
    long,
    default_value_t = 24,
    value_parser = clap::value_parser!(u32).range(1..=168)
  )]
  pub hours: u32,
  /// 只看这台服务器上的计划项。
  #[arg(long)]
  pub server: Option<String>,
}

fn fmt_dt(t: DateTime<Utc>) -> String {
  let tz = FixedOffset::east_opt(8 * 3600).expect("时区");
  t.with_timezone(&tz).format("%m-%d %H:%M").to_string()
}

fn kind_label(kind: &str) -> &'static str {
  match kind {
    "task" => "定时任务",
    "ping" => "外部报到",
    "backup" => "服务备份",
    "core_backup" => "控制面备份",
    "auto_update" => "自动更新",
    "disk_scan" => "磁盘扫描",
    "restart" | "service_restart" => "定时重启",
    _ => "其他",
  }
}

fn print_schedule(v: &ScheduleView) {
  let scope = v
    .server
    .as_deref()
    .map_or(String::new(), |s| format!("，服务器 {s}"));
  println!(
    "未来 {} 小时日程（{} ～ {}，北京时间{scope}）",
    v.hours,
    fmt_dt(v.window_start),
    fmt_dt(v.window_end),
  );
  if v.items.is_empty() {
    println!("  （这段时间没有计划项）");
  } else {
    for item in &v.items {
      let conflict = if item.conflict { "  [冲突]" } else { "" };
      let detail = item
        .detail
        .as_deref()
        .map_or(String::new(), |d| format!("  （{d}）"));
      println!(
        "  {:<12} {:<12} {:<10} {:<18} {}{conflict}{detail}",
        fmt_dt(item.at),
        item.server,
        kind_label(&item.kind),
        item.name,
        item.label,
      );
    }
  }
  if !v.conflicts.is_empty() {
    println!("\n重任务冲突提示（同机 15 分钟内）：");
    for c in &v.conflicts {
      println!(
        "  - {}  {} ～ {}：{}",
        c.server,
        fmt_dt(c.window_start),
        fmt_dt(c.window_end),
        c.summary,
      );
    }
  }
}

pub async fn run(
  c: &Client,
  args: ScheduleArgs,
  json: bool,
) -> CliResult<()> {
  let mut params = vec![format!("hours={}", args.hours)];
  if let Some(s) = &args.server {
    params.push(format!("server={}", seg(s)));
  }
  let path = format!("/api/schedule?{}", params.join("&"));
  let view: ScheduleView = c.get(&path).await?;
  out(json, &view, print_schedule);
  Ok(())
}

#[cfg(test)]
mod tests {
  use crate::{Command, command_paths};

  #[test]
  fn schedule_args_enforce_hours_bounds_and_legacy_alias() {
    let app = command_paths::app();
    let (cli, _) = command_paths::parse(
      &app,
      &[
        "wharf", "inspect", "schedule", "--hours", "48", "--server",
        "s1",
      ],
    )
    .unwrap();
    let Command::Schedule(args) = cli.command else {
      panic!("未解析到 Schedule 命令");
    };
    assert_eq!(args.hours, 48);
    assert_eq!(args.server.as_deref(), Some("s1"));

    let (legacy, _) =
      command_paths::parse(&app, &["wharf", "schedule"]).unwrap();
    let Command::Schedule(default_args) = legacy.command else {
      panic!("旧入口未解析到 Schedule 命令");
    };
    assert_eq!(default_args.hours, 24);
    assert_eq!(default_args.server, None);

    assert!(
      command_paths::parse(
        &app,
        &["wharf", "schedule", "--hours", "0"]
      )
      .is_err()
    );
    assert!(
      command_paths::parse(
        &app,
        &["wharf", "inspect", "schedule", "--hours", "169"]
      )
      .is_err()
    );
  }
}
