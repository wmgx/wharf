//! `wharf audit`：操作和登录记录。

use wharf_api_types::view::AuditEntry;

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

#[derive(clap::Args)]
pub struct AuditArgs {
  /// 只看这个发起人（令牌名，或 页面:<用户名>）。
  #[arg(long)]
  actor: Option<String>,
  /// 只看一类：api 或 login。
  #[arg(long, value_parser = ["api", "login"])]
  kind: Option<String>,
  #[arg(long, default_value_t = 50)]
  limit: u32,
  /// 起始时间，例如 24h 或 2026-11-28。
  #[arg(long)]
  since: Option<String>,
  /// 截止时间，例如 now 或 2026-11-28。
  #[arg(long)]
  until: Option<String>,
  /// 目标，例如 service/blog。
  #[arg(long)]
  target: Option<String>,
  /// 只看失败操作。
  #[arg(long)]
  errors: bool,
  /// 按 HTTP 状态码筛选。
  #[arg(long)]
  status: Option<u16>,
  /// 翻页游标：只看小于该记录 ID 的更早记录。
  #[arg(long)]
  before: Option<i64>,
}

fn build_audit_path(args: &AuditArgs) -> String {
  let mut path =
    format!("/api/audit?limit={}&errors={}", args.limit, args.errors);
  for (key, value) in [
    ("actor", args.actor.clone()),
    ("kind", args.kind.clone()),
    ("since", args.since.clone()),
    ("until", args.until.clone()),
    ("target", args.target.clone()),
    ("status", args.status.map(|status| status.to_string())),
    ("before", args.before.map(|id| id.to_string())),
  ] {
    if let Some(value) = value {
      path.push_str(&format!("&{key}={}", seg(&value)));
    }
  }
  path
}

fn format_audit_row(row: &AuditEntry) -> String {
  let at = chrono::DateTime::from_timestamp_millis(row.at)
    .map(|t| {
      t.with_timezone(&chrono::Local)
        .format("%m-%d %H:%M")
        .to_string()
    })
    .unwrap_or_default();
  let source = row
    .source
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("-");
  format!(
    "#{}  {at}  {}  {source}  {} {}  {}  {}",
    row.id,
    row.actor,
    row.method,
    row.path,
    row.status.map(|s| s.to_string()).unwrap_or_default(),
    row.detail.as_deref().unwrap_or_default(),
  )
}

pub async fn audit(
  c: &Client,
  args: AuditArgs,
  j: bool,
) -> CliResult<()> {
  let path = build_audit_path(&args);
  let rows: Vec<AuditEntry> = c.get(&path).await?;
  out(j, &rows, |rows| {
    for row in rows {
      println!("{}", format_audit_row(row));
    }
  });
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use clap::Parser;

  #[derive(Parser)]
  struct Wrap {
    #[command(flatten)]
    args: AuditArgs,
  }

  #[test]
  fn audit_supports_before_and_shows_source() {
    let parsed = Wrap::parse_from([
      "audit", "--before", "42", "--kind", "login", "--limit", "20",
    ]);
    assert_eq!(parsed.args.before, Some(42));
    let path = build_audit_path(&parsed.args);
    assert!(path.contains("before=42"), "path={path}");
    assert!(path.contains("kind=login"), "path={path}");

    let line = format_audit_row(&AuditEntry {
      id: 41,
      at: 1_700_000_000_000,
      kind: "login".into(),
      actor: "admin".into(),
      method: "POST".into(),
      path: "/api/login".into(),
      status: Some(200),
      duration_ms: Some(12),
      detail: Some("登录成功".into()),
      source: Some("203.0.113.9".into()),
    });
    assert!(line.starts_with("#41  "), "line={line}");
    assert!(line.contains("203.0.113.9"), "line={line}");
    assert!(line.contains("登录成功"), "line={line}");
  }
}
