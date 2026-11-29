//! AI 开局摘要命令（`wharf brief`）。

use clap::Args;
use wharf_api_types::{
  ApiError, knowledge::BriefView, plan::RunStatus, view::IssueLevel,
};

use crate::{
  client::{CliResult, Client},
  commands::out,
};

#[derive(Args)]
pub struct BriefArgs {
  /// 最近执行记录条数（1～20）。
  #[arg(long, default_value_t = 5)]
  pub runs: u32,
  /// 待处理事项条数（1～100）。
  #[arg(long, default_value_t = 20)]
  pub issues: u32,
  /// 返回全部服务摘要，不只列异常服务和健康服务名。
  #[arg(long)]
  pub all_services: bool,
  /// 返回完整全局备忘，不按 4000 字截断。
  #[arg(long)]
  pub full_note: bool,
  /// 包含已确认的待处理事项。
  #[arg(long)]
  pub include_acked: bool,
}

fn query_path(args: &BriefArgs) -> CliResult<String> {
  if !(1..=20).contains(&args.runs) {
    return Err(
      ApiError::invalid("runs 须在 1 到 20 之间")
        .with_hint("例如 wharf brief --runs 10")
        .into(),
    );
  }
  if !(1..=100).contains(&args.issues) {
    return Err(
      ApiError::invalid("issues 须在 1 到 100 之间").into(),
    );
  }
  let mut path =
    format!("/api/brief?runs={}&issues={}", args.runs, args.issues);
  if args.all_services {
    path.push_str("&all_services=true");
  }
  if args.full_note {
    path.push_str("&full_note=true");
  }
  if args.include_acked {
    path.push_str("&include_acked=true");
  }
  Ok(path)
}

pub async fn run(
  c: &Client,
  args: BriefArgs,
  j: bool,
) -> CliResult<()> {
  let path = query_path(&args)?;
  let mut view: BriefView = c.get(&path).await?;
  wharf_api_types::filter_note(
    &mut view.global_note,
    &mut view.has_sealed_global_note,
    false,
  );
  out(j, &view, print_brief);
  Ok(())
}

fn print_brief(v: &BriefView) {
  let mut flags = Vec::new();
  if v.core.safe_mode {
    flags.push("安全模式");
  }
  if v.core.frozen {
    flags.push("搬迁冻结");
  }
  if v.core.scoped {
    flags.push("受限令牌");
  }
  if flags.is_empty() {
    println!("控制面 {}", v.core.version);
  } else {
    println!("控制面 {}（{}）", v.core.version, flags.join("、"));
  }

  let c = &v.counts;
  if v.core.scoped {
    println!(
      "总览：服务 {}（运行 {} / 停止 {} / 需关注 {}），路由 {}，待处理 {}（未确认 {}）",
      c.services_total,
      c.services_running,
      c.services_stopped,
      c.services_attention,
      c.routes_total,
      c.issues_total,
      c.issues_unacked,
    );
  } else {
    println!(
      "总览：服务器 {}/{} 在线，服务 {}（运行 {} / 停止 {} / 需关注 {}），网关 {}，路由 {}，待处理 {}（未确认 {}）",
      c.servers_online,
      c.servers_total,
      c.services_total,
      c.services_running,
      c.services_stopped,
      c.services_attention,
      c.gateways_total,
      c.routes_total,
      c.issues_total,
      c.issues_unacked,
    );
  }

  if !v.servers.is_empty() {
    println!("服务器：");
    for srv in &v.servers {
      let state = if !srv.joined {
        "未加入"
      } else if srv.online {
        "在线"
      } else {
        "离线"
      };
      let mut parts = vec![state.to_string()];
      if let Some(cpu) = srv.cpu_pct {
        parts.push(format!("CPU {cpu:.1}%"));
      }
      if let Some(mem) = srv.mem_pct {
        parts.push(format!("内存 {mem:.1}%"));
      }
      if let Some(disk) = srv.disk_free_gb {
        parts.push(format!("余盘 {disk:.1}G"));
      }
      if srv.agent_outdated {
        parts.push("agent 可升级".into());
      }
      let note = srv
        .note_summary
        .as_deref()
        .map(|s| format!("  | {s}"))
        .unwrap_or_default();
      println!("  {}  {}{note}", srv.name, parts.join("  "));
    }
  }

  if !v.issues.is_empty() {
    let extra = if v.issues_omitted > 0 {
      format!("，另有 {} 条省略", v.issues_omitted)
    } else {
      String::new()
    };
    println!("待处理（{}{extra}）：", v.issues.len());
    for issue in &v.issues {
      let level = match issue.level {
        IssueLevel::Fault => "故障",
        IssueLevel::Warn => "警告",
        IssueLevel::Info => "提示",
      };
      let subject = issue
        .subject
        .as_ref()
        .map(|s| format!("  {}/{}", s.kind, s.name))
        .unwrap_or_default();
      println!("  [{level}]{subject}  {}", issue.title);
    }
  }

  if !v.attention_services.is_empty() {
    println!("需关注的服务：");
    for svc in &v.attention_services {
      let note = svc
        .note_summary
        .as_deref()
        .map(|s| format!("  | {s}"))
        .unwrap_or_default();
      println!(
        "  {}（{}）  {}{note}",
        svc.name, svc.server, svc.summary
      );
    }
  }

  if !v.healthy_services.is_empty() {
    let preview = if v.healthy_services.len() > 12 {
      format!("{} 等", v.healthy_services[..12].join("、"))
    } else {
      v.healthy_services.join("、")
    };
    println!("正常服务（{}）：{preview}", v.healthy_services.len());
  }

  if !v.recent_runs.is_empty() {
    println!("最近执行：");
    for run in &v.recent_runs {
      let status = match run.status {
        RunStatus::Running => "执行中",
        RunStatus::Succeeded => "成功",
        RunStatus::Failed => "失败",
        RunStatus::Cancelled => "已取消",
      };
      let at = run
        .started_at
        .with_timezone(&chrono::Local)
        .format("%m-%d %H:%M");
      let note = run
        .plan_note
        .as_deref()
        .map(|s| format!("（{s}）"))
        .unwrap_or_default();
      println!(
        "  {}  {status}  {at}  {}{note}",
        run.run_id, run.summary
      );
      if let Some(failed) = &run.failed_step {
        println!("    失败：{failed}");
      }
    }
  }

  if !v.handoffs.is_empty() {
    println!("未关闭交接：");
    for h in &v.handoffs {
      let target = h
        .target
        .as_deref()
        .map(|t| format!(" [{t}]"))
        .unwrap_or_default();
      println!("  {}{target}  {}", h.id, h.summary);
      if !h.remaining.is_empty() {
        println!("    待处理：{}", h.remaining);
      }
      if !h.caveats.is_empty() {
        println!("    注意点：{}", h.caveats);
      }
    }
  }

  if v.global_note.is_some() || v.has_sealed_global_note {
    println!("全局备忘：");
    if let Some(note) = &v.global_note {
      for line in note.lines() {
        println!("  {line}");
      }
    }
    if v.global_note_truncated {
      println!("  （已截断，加 --full-note 查看完整内容）");
    }
    if v.has_sealed_global_note {
      println!("  （含页面加密私密内容）");
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::client::CliError;
  use wharf_api_types::ErrorCode;

  #[test]
  fn brief_query_path_builds_and_validates_bounds() {
    let default = BriefArgs {
      runs: 5,
      issues: 20,
      all_services: false,
      full_note: false,
      include_acked: false,
    };
    assert_eq!(
      query_path(&default).unwrap(),
      "/api/brief?runs=5&issues=20"
    );

    let full = BriefArgs {
      runs: 10,
      issues: 50,
      all_services: true,
      full_note: true,
      include_acked: true,
    };
    assert_eq!(
      query_path(&full).unwrap(),
      "/api/brief?runs=10&issues=50&all_services=true&full_note=true&include_acked=true"
    );

    for (runs, issues) in [(0, 20), (21, 20), (5, 0), (5, 101)] {
      let err = query_path(&BriefArgs {
        runs,
        issues,
        all_services: false,
        full_note: false,
        include_acked: false,
      })
      .unwrap_err();
      let CliError::Api(api_err) = err else {
        panic!("应返回参数错误");
      };
      assert_eq!(api_err.code, ErrorCode::InvalidInput);
    }
  }
}
