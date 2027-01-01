//! `wharf diff` 与 `wharf service file diff` CLI 实现。

use chrono::{DateTime, Local, Utc};
use clap::{Args, Subcommand};
use serde_json::Value;
use wharf_api_types::{
  diff::{
    ConfigDiffView, DiffFieldChange, DiffStatus, ServiceFileDiffView,
  },
  plan::RunStatus,
};

use super::{CliResult, Client, out_quiet, seg};

#[derive(Args)]
pub struct DiffArgs {
  /// 起始时间点或执行编号（如 2h、24h、2026-11-28 10:00、RFC3339 或执行编号），默认 24h。
  #[arg(value_name = "FROM")]
  pub from_pos: Option<String>,
  /// 结束时间点或执行编号，默认 now。
  #[arg(value_name = "TO")]
  pub to_pos: Option<String>,
  /// 起始时间点或执行编号（与位置参数二选一），默认 24h。
  #[arg(
    long = "from",
    value_name = "TIME|RUN_ID",
    conflicts_with = "from_pos"
  )]
  pub from: Option<String>,
  /// 结束时间点或执行编号（与位置参数二选一），默认 now。
  #[arg(
    long = "to",
    value_name = "TIME|RUN_ID",
    conflicts_with = "to_pos"
  )]
  pub to: Option<String>,
  /// 只看指定服务。
  #[arg(long)]
  pub service: Option<String>,
  /// 只看指定服务器。
  #[arg(long)]
  pub server: Option<String>,
  /// 只看指定路由（域名）。
  #[arg(long)]
  pub route: Option<String>,
}

#[derive(Subcommand)]
pub enum ServiceFileCmd {
  /// 比较服务托管配置文件在两次部署之间的统一 diff（默认上一版 → 当前版）。
  Diff {
    /// 服务名。
    service: String,
    /// 容器内配置文件绝对路径；省略时对比该服务全部托管配置文件。
    path: Option<String>,
    /// 起始部署记录 ID（见 `wharf service history`）；默认上一版。
    #[arg(long)]
    from: Option<i64>,
    /// 结束部署记录 ID；默认当前最新部署。
    #[arg(long)]
    to: Option<i64>,
  },
}

fn build_diff_url(args: &DiffArgs) -> String {
  let mut params = Vec::new();
  if let Some(from) =
    args.from.as_deref().or(args.from_pos.as_deref())
  {
    params.push(format!("from={}", seg(from)));
  }
  if let Some(to) = args.to.as_deref().or(args.to_pos.as_deref()) {
    params.push(format!("to={}", seg(to)));
  }
  if let Some(svc) = args.service.as_deref() {
    params.push(format!("service={}", seg(svc)));
  }
  if let Some(srv) = args.server.as_deref() {
    params.push(format!("server={}", seg(srv)));
  }
  if let Some(route) = args.route.as_deref() {
    params.push(format!("route={}", seg(route)));
  }
  if params.is_empty() {
    "/api/diff".to_string()
  } else {
    format!("/api/diff?{}", params.join("&"))
  }
}

fn build_file_diff_url(
  service: &str,
  path: Option<&str>,
  from: Option<i64>,
  to: Option<i64>,
) -> String {
  let base =
    format!("/api/services/{}/config-files/diff", seg(service));
  let mut params = Vec::new();
  if let Some(path) = path {
    params.push(format!("path={}", seg(path)));
  }
  if let Some(from) = from {
    params.push(format!("from={from}"));
  }
  if let Some(to) = to {
    params.push(format!("to={to}"));
  }
  if params.is_empty() {
    base
  } else {
    format!("{base}?{}", params.join("&"))
  }
}

pub(crate) async fn run_diff(
  c: &Client,
  args: DiffArgs,
  j: bool,
) -> CliResult<()> {
  let url = build_diff_url(&args);
  let view: ConfigDiffView = c.get(&url).await?;
  out_quiet(
    j,
    &view,
    |v| v.items.iter().map(|i| i.address.clone()).collect(),
    print_config_diff,
  );
  Ok(())
}

pub(crate) async fn run_service_file_diff(
  c: &Client,
  cmd: ServiceFileCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    ServiceFileCmd::Diff {
      service,
      path,
      from,
      to,
    } => {
      let url =
        build_file_diff_url(&service, path.as_deref(), from, to);
      let view: ServiceFileDiffView = c.get(&url).await?;
      let filter_path = path.clone();
      out_quiet(
        j,
        &view,
        |v| v.files.iter().map(|f| f.path.clone()).collect(),
        |v| print_service_file_diff(v, filter_path.as_deref()),
      );
      Ok(())
    }
  }
}

fn fmt_time(at: DateTime<Utc>) -> String {
  at.with_timezone(&Local)
    .format("%Y-%m-%d %H:%M:%S")
    .to_string()
}

fn short_value(value: Option<&Value>) -> String {
  const MAX_CHARS: usize = 80;
  let text = match value {
    None => return "（无）".to_string(),
    Some(Value::String(s)) => s.clone(),
    Some(v) => v.to_string(),
  };
  if text.chars().count() <= MAX_CHARS {
    text
  } else {
    let head: String = text.chars().take(MAX_CHARS).collect();
    format!("{head}…")
  }
}

fn print_field_change(indent: &str, f: &DiffFieldChange) {
  if !f.lines.is_empty() {
    if let Some(note) = &f.note {
      println!("{indent}{}: （{note}）", f.path);
    } else {
      println!("{indent}{}:", f.path);
    }
    for line in &f.lines {
      println!("{indent}  {line}");
    }
    return;
  }
  if f.hidden_change {
    let label = f.note.as_deref().unwrap_or("已变更（值已隐藏）");
    println!("{indent}{}: {label}", f.path);
    return;
  }
  println!(
    "{indent}{}: {} → {}",
    f.path,
    short_value(f.before.as_ref()),
    short_value(f.after.as_ref())
  );
}

fn status_symbol(status: DiffStatus) -> (&'static str, &'static str) {
  match status {
    DiffStatus::Added => ("+", "新增"),
    DiffStatus::Removed => ("-", "删除"),
    DiffStatus::Modified => ("~", "修改"),
    DiffStatus::NoHistory => ("?", "无历史"),
  }
}

fn run_status_label(status: RunStatus) -> &'static str {
  match status {
    RunStatus::Running => "运行中",
    RunStatus::Succeeded => "成功",
    RunStatus::Failed => "失败",
    RunStatus::Cancelled => "已取消",
  }
}

fn print_config_diff(v: &ConfigDiffView) {
  let from_label = v.from.run_id.as_deref().unwrap_or(&v.from.input);
  let to_label = v.to.run_id.as_deref().unwrap_or(&v.to.input);
  let from_tag = format!("{from_label} ({})", fmt_time(v.from.at));
  let to_tag = format!("{to_label} ({})", fmt_time(v.to.at));
  println!("期望配置差异：{from_tag} → {to_tag}");

  if v.items.is_empty() {
    println!("  无配置变化");
  } else {
    println!(
      "  共 {} 项（新增 {}，修改 {}，删除 {}，无历史 {}）",
      v.items.len(),
      v.added,
      v.modified,
      v.removed,
      v.no_history
    );
    for item in &v.items {
      let (sym, label) = status_symbol(item.status);
      let source =
        if item.history_source.as_deref() == Some("deployment") {
          " · 来自部署快照"
        } else {
          ""
        };
      println!("  {sym} {}  [{label}{source}]", item.address);
      if let Some(reason) = &item.reason {
        println!("      原因：{reason}");
      }
      for field in &item.fields {
        print_field_change("      ", field);
      }
      if item.fields_truncated {
        println!("      …（字段过多已截断）");
      }
    }
  }

  if !v.runs.is_empty() {
    println!("关联执行记录（{} 条）：", v.runs.len());
    for run in &v.runs {
      let actor = run.actor.as_deref().unwrap_or("-");
      let note = run
        .note
        .as_deref()
        .map(|n| format!("  备注：{n}"))
        .unwrap_or_default();
      println!(
        "  {}  {}  [{}]  操作者：{actor}{note}",
        run.run_id,
        fmt_time(run.started_at),
        run_status_label(run.status)
      );
    }
  }

  for warning in &v.warnings {
    println!("提示：{warning}");
  }
  if v.truncated
    && v.warnings.is_empty()
    && let Some(reason) = &v.truncated_reason
  {
    println!("提示：{reason}");
  }
}

fn print_service_file_diff(
  v: &ServiceFileDiffView,
  only_path: Option<&str>,
) {
  println!(
    "服务 {} 托管配置文件差异：部署 #{} ({}) → 部署 #{} ({})",
    v.service,
    v.from.id,
    fmt_time(v.from.created_at),
    v.to.id,
    fmt_time(v.to.created_at)
  );
  if v.no_history {
    println!(
      "  无历史：{}",
      v.reason.as_deref().unwrap_or("部署记录缺少配置快照")
    );
    return;
  }
  if v.files.is_empty() {
    match only_path {
      Some(path) => println!("  配置文件 {path} 无变化"),
      None => println!("  托管配置文件无变化"),
    }
  }
  for file in &v.files {
    let (sym, label) = status_symbol(file.status);
    let hidden = if file.hidden_changes > 0 {
      format!(" · 含 {} 处隐藏值变更", file.hidden_changes)
    } else {
      String::new()
    };
    println!("  {sym} {}  [{label}{hidden}]", file.path);
    for meta in &file.metadata_changes {
      print_field_change("      [元数据] ", meta);
    }
    if !file.diff.is_empty() {
      println!("{}", file.diff);
    }
    if file.truncated
      && let Some(reason) = &file.truncated_reason
    {
      println!("  提示（{}）：{reason}", file.path);
    }
  }
  for warning in &v.warnings {
    println!("提示：{warning}");
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{Command, ServiceCmd, command_paths};

  fn parse(argv: &[&str]) -> Command {
    let app = command_paths::app();
    command_paths::parse(&app, argv).unwrap().0.command
  }

  #[test]
  fn parses_wharf_diff_positional_and_flags() {
    let cmd = parse(&["wharf", "diff"]);
    let Command::Diff(args) = cmd else {
      panic!("expected Command::Diff");
    };
    assert_eq!(build_diff_url(&args), "/api/diff");

    let cmd = parse(&[
      "wharf",
      "diff",
      "2h",
      "now",
      "--service",
      "app",
      "--route",
      "app.example.test",
    ]);
    let Command::Diff(args) = cmd else {
      panic!("expected Command::Diff");
    };
    assert_eq!(
      build_diff_url(&args),
      "/api/diff?from=2h&to=now&service=app&route=app.example.test"
    );

    let cmd = parse(&[
      "wharf",
      "diff",
      "--from",
      "2026-11-28 10:00",
      "--to",
      "r_abc",
      "--server",
      "s1",
    ]);
    let Command::Diff(args) = cmd else {
      panic!("expected Command::Diff");
    };
    assert_eq!(
      build_diff_url(&args),
      "/api/diff?from=2026-11-28%2010%3A00&to=r_abc&server=s1"
    );
  }

  #[test]
  fn parses_service_file_diff_without_breaking_existing_service_file()
  {
    let cmd = parse(&[
      "wharf",
      "service",
      "file",
      "diff",
      "app",
      "/etc/app/config.yaml",
      "--from",
      "10",
      "--to",
      "12",
    ]);
    match cmd {
      Command::Service(ServiceCmd::File {
        cmd:
          Some(ServiceFileCmd::Diff {
            service,
            path,
            from,
            to,
          }),
        ..
      }) => {
        assert_eq!(service, "app");
        assert_eq!(path.as_deref(), Some("/etc/app/config.yaml"));
        assert_eq!(from, Some(10));
        assert_eq!(to, Some(12));
        assert_eq!(
          build_file_diff_url(&service, path.as_deref(), from, to),
          "/api/services/app/config-files/diff?path=%2Fetc%2Fapp%2Fconfig.yaml&from=10&to=12"
        );
      }
      _ => panic!("expected ServiceFileCmd::Diff"),
    }

    // 确认原有 `wharf service file <服务> [路径]` 解析完全兼容。
    match parse(&["wharf", "service", "file", "app", "/etc/app.conf"])
    {
      Command::Service(ServiceCmd::File {
        cmd: None,
        name,
        path,
        ..
      }) => {
        assert_eq!(name.as_deref(), Some("app"));
        assert_eq!(path.as_deref(), Some("/etc/app.conf"));
      }
      _ => panic!("expected legacy ServiceCmd::File"),
    }
  }
}
