//! 只读盘点可清理资源（`wharf waste`）。

use std::time::Duration;

use clap::Args;
use wharf_api_types::waste::WasteReport;

use super::{CliResult, Client, out_quiet, seg};
use crate::files::format_size;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Args)]
pub struct WasteArgs {
  /// 观察窗口天数（1 到 90，默认 30；监控类少于 7 天记为数据不足）。
  #[arg(
    long,
    default_value_t = 30,
    value_parser = clap::value_parser!(u32).range(1..=90)
  )]
  pub days: u32,
  /// 只盘点指定分类，可重复或逗号分隔：domain、service、cloud_ip、secret、data、image。
  #[arg(
    long,
    value_delimiter = ',',
    value_parser = ["domain", "service", "cloud_ip", "secret", "data", "image"]
  )]
  pub category: Vec<String>,
}

fn query_path(args: &WasteArgs) -> String {
  let mut path = format!("/api/waste?days={}", args.days);
  if !args.category.is_empty() {
    let joined = args
      .category
      .iter()
      .map(|cat| seg(cat))
      .collect::<Vec<_>>()
      .join(",");
    path.push_str("&category=");
    path.push_str(&joined);
  }
  path
}

fn fmt_bytes(bytes: u64) -> String {
  format_size(bytes, &[" B", " KiB", " MiB", " GiB", " TiB"])
}

fn print_waste(report: &WasteReport) {
  let mut header = format!(
    "闲置资源只读盘点（窗口 {} 天，最低观察 {} 天）：{} 项可清理，{} 项数据不足",
    report.days,
    report.min_observe_days,
    report.summary.idle_count,
    report.summary.insufficient_count,
  );
  if report.summary.source_error_count > 0 {
    header.push_str(&format!(
      "，{} 个来源失败",
      report.summary.source_error_count
    ));
  }
  println!("{header}");

  if report.summary.reclaimable_disk_bytes > 0
    || report.summary.reclaimable_memory_bytes > 0
  {
    let mut parts = Vec::new();
    if report.summary.reclaimable_disk_bytes > 0 {
      parts.push(format!(
        "磁盘 {}",
        fmt_bytes(report.summary.reclaimable_disk_bytes)
      ));
    }
    if report.summary.reclaimable_memory_bytes > 0 {
      parts.push(format!(
        "内存 {}",
        fmt_bytes(report.summary.reclaimable_memory_bytes)
      ));
    }
    println!("预计可释放：{}", parts.join("，"));
  }

  if report.items.is_empty() {
    println!("未发现确认闲置或可清理的项。");
  } else {
    for item in &report.items {
      let mut meta = Vec::new();
      if let Some(days) = item.observed_days {
        meta.push(format!("观察 {days} 天"));
      }
      if let Some(reclaim) = &item.reclaimable_summary {
        meta.push(format!("可释放 {reclaim}"));
      }
      let suffix = if meta.is_empty() {
        String::new()
      } else {
        format!("（{}）", meta.join("，"))
      };
      println!(
        "[{}]  {}{suffix}",
        item.category.label(),
        item.subject
      );
      println!("  证据：{}", item.evidence);
      println!("  处理：{}", item.command);
      if let Some(caveat) = &item.caveat {
        println!("  注意：{caveat}");
      }
    }
  }

  if !report.insufficient.is_empty() {
    println!("\n数据不足（不判为闲置）：");
    for gap in &report.insufficient {
      println!(
        "  [{}]  {}  {}",
        gap.category.label(),
        gap.subject,
        gap.reason
      );
    }
  }

  if !report.source_errors.is_empty() {
    println!("\n部分来源查询失败（其余结果不受影响）：");
    for err in &report.source_errors {
      println!(
        "  [{}]  {}  {}",
        err.category.label(),
        err.source,
        err.message
      );
      if let Some(hint) = &err.hint {
        println!("    提示：{hint}");
      }
    }
  }

  for note in &report.notes {
    println!("\n[说明] {note}");
  }
}

pub async fn run(
  c: &Client,
  args: WasteArgs,
  j: bool,
) -> CliResult<()> {
  let path = query_path(&args);
  let report: WasteReport =
    c.get_timeout(&path, REQUEST_TIMEOUT).await?;
  out_quiet(
    j,
    &report,
    |r| r.items.iter().map(|i| i.subject.clone()).collect(),
    print_waste,
  );
  Ok(())
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;
  use crate::{Command, command_paths};

  #[test]
  fn parses_waste_flags_and_builds_query() {
    let app = command_paths::app();
    let (cli, _) = command_paths::parse(&app, &["wharf", "waste"])
      .expect("默认参数应解析成功");
    let Command::Waste(args) = cli.command else {
      panic!("应解析为 Waste");
    };
    assert_eq!(args.days, 30);
    assert!(args.category.is_empty());
    assert_eq!(query_path(&args), "/api/waste?days=30");

    let (cli, _) = command_paths::parse(
      &app,
      &[
        "wharf",
        "waste",
        "--days",
        "14",
        "--category",
        "domain,cloud_ip",
        "--category",
        "image",
      ],
    )
    .expect("多分类参数应解析成功");
    let Command::Waste(args) = cli.command else {
      panic!("应解析为 Waste");
    };
    assert_eq!(args.days, 14);
    assert_eq!(args.category, vec!["domain", "cloud_ip", "image"]);
    assert_eq!(
      query_path(&args),
      "/api/waste?days=14&category=domain,cloud_ip,image"
    );
  }

  #[test]
  fn describe_and_schema_report_waste_metadata_and_scope() {
    let described = crate::describe::commands(&["waste".into()]);
    let cmds = described["commands"].as_array().unwrap();
    let entry = cmds
      .iter()
      .find(|c| c["command"] == "wharf waste")
      .expect("应登记 wharf waste");
    assert_eq!(entry["effect"], "read");
    assert_eq!(entry["perms"], json!(["read"]));
    assert_eq!(entry["returns"], "waste");

    for me in [
      json!({"name": "ro", "perms": ["read"], "services": []}),
      json!({"name": "scoped", "perms": ["read"], "services": ["app"]}),
    ] {
      let usable = crate::describe::usable(&["waste".into()], &me);
      assert!(
        usable["commands"]
          .as_array()
          .unwrap()
          .iter()
          .any(|c| c["command"] == "wharf waste")
      );
    }
  }
}
