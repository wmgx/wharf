use serde_json::Value;

use super::output::{fmt_ms, out};
use crate::client::{CliResult, Client, seg};

/// 取日志并打印：服务、agent、控制面共用。
pub(crate) async fn follow_logs(
  c: &Client,
  path: &str,
) -> CliResult<()> {
  use std::io::Write;
  let mut stdout = std::io::stdout();
  c.follow(path, |chunk| {
    let _ = stdout.write_all(chunk);
    let _ = stdout.flush();
  })
  .await
}

pub(crate) async fn show_logs(
  c: &Client,
  path: &str,
  args: &crate::LogArgs,
  j: bool,
) -> CliResult<()> {
  let sep = if path.contains('?') { '&' } else { '?' };
  let mut path = format!("{path}{sep}tail={}", args.tail);
  if let Some(v) = &args.since {
    path.push_str(&format!("&since={}", seg(v)));
  }
  if let Some(v) = &args.grep {
    path.push_str(&format!("&grep={}", seg(v)));
  }
  if args.errors {
    path.push_str("&errors=true");
  }
  if let Some(v) = args.max_line {
    path.push_str(&format!("&max_line={v}"));
  }
  args.filters.append_query(&mut path);
  let v: Value = c.get(&path).await?;
  out(j, &v, |v| {
    if let Some(meta) = v["previous"].as_object() {
      eprintln!(
        "# 重建前日志 #{}（{} · {}，共 {} 份）",
        meta["index"],
        fmt_ms(meta["at"].as_i64().unwrap_or_default()),
        previous_log_reason(
          meta["reason"].as_str().unwrap_or_default()
        ),
        meta["available"]
      );
    }
    let trunc = if v["truncated"].as_bool() == Some(true) {
      "，已截断"
    } else {
      ""
    };
    if let Some(groups) = v["groups"].as_array() {
      if groups.is_empty() {
        println!("没有报错（看了 {} 行{trunc}）", v["scanned"]);
      }
      for g in groups {
        println!(
          "{} 次  {} ~ {}\n  {}",
          g["count"],
          g["first"].as_str().unwrap_or("-"),
          g["last"].as_str().unwrap_or("-"),
          g["line"].as_str().unwrap_or("")
        );
      }
    } else if !crate::log_options::print_rows(v) {
      print!("{}", v["logs"].as_str().unwrap_or_default());
      if let Some(n) = v["matched"].as_u64() {
        eprintln!("命中 {n} 行（看了 {} 行{trunc}）", v["scanned"]);
      }
    }
    if let Some(hint) = v["hint"].as_str() {
      eprintln!("{hint}");
    }
    if let Some(warnings) = v["warnings"].as_array() {
      for warning in warnings.iter().filter_map(Value::as_str) {
        eprintln!("注意：{warning}");
      }
    }
    if let Some(errors) = v["errors"].as_array() {
      for error in errors {
        let service = error["service"].as_str().unwrap_or_default();
        let server = error["server"].as_str().unwrap_or_default();
        let message = error["message"]
          .as_str()
          .unwrap_or_default()
          .replace(['\r', '\n'], " ");
        eprintln!("没拿到 {service}（{server}）：{message}");
      }
    }
  });
  Ok(())
}

pub(super) fn previous_log_reason(reason: &str) -> &str {
  match reason {
    "recreate" => "重建前",
    "rollback" => "回滚前",
    "remove" => "删除前",
    _ => reason,
  }
}
