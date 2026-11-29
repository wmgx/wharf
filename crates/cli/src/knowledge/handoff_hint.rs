//! 会话交接与错误提示积累子命令（`wharf kb handoff` / `wharf kb hint`）。

use clap::Subcommand;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  knowledge::{
    CreateErrorHintRequest, CreateHandoffRequest, ErrorHintView,
    HandoffStatus, HandoffView, UpdateErrorHintRequest,
    UpdateHandoffRequest,
  },
};

use super::{build_list_query, fmt_time};
use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

#[derive(Subcommand)]
pub enum HandoffCmd {
  /// 列出交接记录（默认只看未关闭）。
  List {
    #[arg(long)]
    target: Option<String>,
    #[arg(long, conflicts_with = "done")]
    all: bool,
    #[arg(long)]
    done: bool,
    #[arg(long, default_value_t = 20)]
    limit: u32,
  },
  /// 查看单条交接详情。
  Show { id: String },
  /// 新增会话交接记录（未关闭交接会在 wharf brief 自动带出）。
  Add {
    /// 一句话总结本轮工作。
    summary: String,
    #[arg(long)]
    target: Option<String>,
    /// 本轮已完成的内容。
    #[arg(long, default_value = "")]
    done: String,
    /// 还没做完的事项。
    #[arg(long, default_value = "")]
    remaining: String,
    /// 下一位接手时需要注意的事项。
    #[arg(long, default_value = "")]
    caveats: String,
    #[arg(long)]
    dry_run: bool,
  },
  /// 修改交接记录。
  Edit {
    id: String,
    #[arg(long)]
    summary: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long)]
    done: Option<String>,
    #[arg(long)]
    remaining: Option<String>,
    #[arg(long)]
    caveats: Option<String>,
    /// 标记交接已完成。
    #[arg(long, conflicts_with = "reopen")]
    close: bool,
    /// 重新打开交接。
    #[arg(long)]
    reopen: bool,
    #[arg(long)]
    dry_run: bool,
  },
  /// 标记交接已完成（不再出现在 wharf brief）。
  Done { id: String },
  /// 删除交接记录。
  Rm {
    id: String,
    #[arg(long)]
    dry_run: bool,
  },
}

#[derive(Subcommand)]
pub enum HintCmd {
  /// 列出已积累的错误提示规则。
  List {
    /// 按错误码筛选（如 AgentFailed、NotFound）。
    #[arg(long)]
    code: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long, default_value_t = 100)]
    limit: u32,
  },
  /// 查看单条错误提示规则。
  Show { id: String },
  /// 新增错误提示规则（按错误码 + 报错关键字大小写不敏感匹配，不做正则）。
  Add {
    /// 错误码（如 AgentFailed、NotFound、Timeout、Provider）。
    #[arg(long)]
    code: String,
    /// 报错信息中的关键字（至少 2 个字，大小写不敏感子串匹配）。
    #[arg(long = "match")]
    keyword: String,
    /// 命中时附加到 hint 的解法说明。
    #[arg(long)]
    hint: String,
    /// 可选限定目标资源（如 service/blog 或 server/s1）。
    #[arg(long)]
    target: Option<String>,
    /// 可选附加到 suggest 的建议命令。
    #[arg(long)]
    suggest: Option<String>,
    #[arg(long)]
    dry_run: bool,
  },
  /// 修改错误提示规则。
  Edit {
    id: String,
    #[arg(long)]
    code: Option<String>,
    #[arg(long = "match")]
    keyword: Option<String>,
    #[arg(long)]
    hint: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long, conflicts_with = "clear_suggest")]
    suggest: Option<String>,
    /// 清除建议命令。
    #[arg(long)]
    clear_suggest: bool,
    #[arg(long)]
    dry_run: bool,
  },
  /// 删除错误提示规则。
  Rm {
    id: String,
    #[arg(long)]
    dry_run: bool,
  },
}

fn parse_error_code(raw: &str) -> CliResult<ErrorCode> {
  ErrorCode::parse(raw).ok_or_else(|| {
    ApiError::invalid(format!("未知错误码：{raw}"))
      .with_hint("例如 AgentFailed、NotFound、InvalidInput、Timeout、Provider、Conflict")
      .into()
  })
}

fn print_handoff(v: &HandoffView) {
  let st = match v.status {
    HandoffStatus::Open => "进行中",
    HandoffStatus::Done => "已完成",
  };
  let target = v.target.as_deref().unwrap_or("global");
  println!(
    "{}  [{st}]  {target}  {}  （{}）",
    v.id,
    v.summary,
    fmt_time(v.updated_at)
  );
  if !v.done.is_empty() {
    println!("  已完成：{}", v.done);
  }
  if !v.remaining.is_empty() {
    println!("  待处理：{}", v.remaining);
  }
  if !v.caveats.is_empty() {
    println!("  注意点：{}", v.caveats);
  }
}

fn print_hint(v: &ErrorHintView) {
  let target = v.target.as_deref().unwrap_or("global");
  println!(
    "{}  [{}]  {target}  匹配 \"{}\"  （{}）",
    v.id,
    v.code.as_str(),
    v.keyword,
    fmt_time(v.updated_at)
  );
  println!("  提示：{}", v.hint);
  if let Some(suggest) = &v.suggest {
    println!("  建议：{suggest}");
  }
}

pub async fn run_handoff(
  c: &Client,
  cmd: HandoffCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    HandoffCmd::List {
      target,
      all,
      done,
      limit,
    } => {
      let status = if all {
        "all"
      } else if done {
        "done"
      } else {
        "open"
      };
      let path = build_list_query(
        "/api/kb/handoffs",
        target.as_deref(),
        status,
        limit,
      );
      let rows: Vec<HandoffView> = c.get(&path).await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有交接记录");
        }
        for row in rows {
          print_handoff(row);
        }
      });
      Ok(())
    }
    HandoffCmd::Show { id } => {
      let row: HandoffView =
        c.get(&format!("/api/kb/handoffs/{}", seg(&id))).await?;
      out(j, &row, print_handoff);
      Ok(())
    }
    HandoffCmd::Add {
      summary,
      target,
      done,
      remaining,
      caveats,
      dry_run,
    } => {
      let body = CreateHandoffRequest {
        target,
        summary,
        done,
        remaining,
        caveats,
      };
      if dry_run {
        return crate::preview::show(
          j,
          "kb/handoff",
          &Value::Null,
          &serde_json::to_value(&body).unwrap_or_default(),
        );
      }
      let row: HandoffView =
        c.post("/api/kb/handoffs", &body).await?;
      out(j, &row, |r| {
        println!("已记录交接 {}", r.id);
        print_handoff(r);
      });
      Ok(())
    }
    HandoffCmd::Edit {
      id,
      summary,
      target,
      done,
      remaining,
      caveats,
      close,
      reopen,
      dry_run,
    } => {
      let status = if close {
        Some(HandoffStatus::Done)
      } else if reopen {
        Some(HandoffStatus::Open)
      } else {
        None
      };
      if summary.is_none()
        && target.is_none()
        && done.is_none()
        && remaining.is_none()
        && caveats.is_none()
        && status.is_none()
      {
        return Err(
          ApiError::invalid("至少提供一个要修改的字段").into(),
        );
      }
      let body = UpdateHandoffRequest {
        target,
        summary,
        done,
        remaining,
        caveats,
        status,
      };
      let path = format!("/api/kb/handoffs/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        let after = json!({"patch": body});
        return crate::preview::show(
          j,
          &format!("kb/handoff/{id}"),
          &before,
          &after,
        );
      }
      let row: HandoffView = c.put(&path, &body).await?;
      out(j, &row, print_handoff);
      Ok(())
    }
    HandoffCmd::Done { id } => {
      let path = format!("/api/kb/handoffs/{}", seg(&id));
      let row: HandoffView = c
        .put(
          &path,
          &UpdateHandoffRequest {
            status: Some(HandoffStatus::Done),
            ..Default::default()
          },
        )
        .await?;
      out(j, &row, |r| println!("已关闭交接 {}", r.id));
      Ok(())
    }
    HandoffCmd::Rm { id, dry_run } => {
      let path = format!("/api/kb/handoffs/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        return crate::preview::show(
          j,
          &format!("kb/handoff/{id}"),
          &before,
          &Value::Null,
        );
      }
      let resp: Value = c.delete(&path).await?;
      out(j, &resp, |_| println!("已删除交接 {id}"));
      Ok(())
    }
  }
}

pub async fn run_hint(
  c: &Client,
  cmd: HintCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    HintCmd::List {
      code,
      target,
      limit,
    } => {
      let mut path = format!("/api/kb/error-hints?limit={limit}");
      if let Some(raw) = code {
        let parsed = parse_error_code(&raw)?;
        path.push_str("&code=");
        path.push_str(parsed.as_str());
      }
      if let Some(t) = target {
        path.push_str("&target=");
        path.push_str(&seg(&t));
      }
      let rows: Vec<ErrorHintView> = c.get(&path).await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有错误提示规则");
        }
        for row in rows {
          print_hint(row);
        }
      });
      Ok(())
    }
    HintCmd::Show { id } => {
      let row: ErrorHintView =
        c.get(&format!("/api/kb/error-hints/{}", seg(&id))).await?;
      out(j, &row, print_hint);
      Ok(())
    }
    HintCmd::Add {
      code,
      keyword,
      hint,
      target,
      suggest,
      dry_run,
    } => {
      let body = CreateErrorHintRequest {
        code: parse_error_code(&code)?,
        keyword,
        target,
        hint,
        suggest,
      };
      if dry_run {
        return crate::preview::show(
          j,
          "kb/hint",
          &Value::Null,
          &serde_json::to_value(&body).unwrap_or_default(),
        );
      }
      let row: ErrorHintView =
        c.post("/api/kb/error-hints", &body).await?;
      out(j, &row, |r| {
        println!("已添加错误提示 {}", r.id);
        print_hint(r);
      });
      Ok(())
    }
    HintCmd::Edit {
      id,
      code,
      keyword,
      hint,
      target,
      suggest,
      clear_suggest,
      dry_run,
    } => {
      let code = code.as_deref().map(parse_error_code).transpose()?;
      if code.is_none()
        && keyword.is_none()
        && hint.is_none()
        && target.is_none()
        && suggest.is_none()
        && !clear_suggest
      {
        return Err(
          ApiError::invalid("至少提供一个要修改的字段").into(),
        );
      }
      let body = UpdateErrorHintRequest {
        code,
        keyword,
        target,
        hint,
        suggest,
        clear_suggest,
      };
      let path = format!("/api/kb/error-hints/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        let after = json!({"patch": body});
        return crate::preview::show(
          j,
          &format!("kb/hint/{id}"),
          &before,
          &after,
        );
      }
      let row: ErrorHintView = c.put(&path, &body).await?;
      out(j, &row, print_hint);
      Ok(())
    }
    HintCmd::Rm { id, dry_run } => {
      let path = format!("/api/kb/error-hints/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        return crate::preview::show(
          j,
          &format!("kb/hint/{id}"),
          &before,
          &Value::Null,
        );
      }
      let resp: Value = c.delete(&path).await?;
      out(j, &resp, |_| println!("已删除错误提示 {id}"));
      Ok(())
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::client::CliError;

  #[test]
  fn kb_cli_args_and_error_code_parser() {
    assert_eq!(
      parse_error_code("agent_failed").unwrap(),
      ErrorCode::AgentFailed
    );
    assert_eq!(
      parse_error_code("NotFound").unwrap(),
      ErrorCode::NotFound
    );
    let err = parse_error_code("bogus").unwrap_err();
    let CliError::Api(api_err) = err else {
      panic!("应返回参数错误");
    };
    assert_eq!(api_err.code, ErrorCode::InvalidInput);
    assert_eq!(
      build_list_query(
        "/api/kb/incidents",
        Some("service/blog"),
        "open",
        20
      ),
      "/api/kb/incidents?status=open&limit=20&target=service%2Fblog"
    );
    let mut app = crate::command_paths::app();
    app.build();
    assert!(
      crate::command_paths::parse(
        &app,
        &[
          "wharf",
          "kb",
          "decision",
          "add",
          "单实例运行",
          "--why",
          "SQLite 不支持多容器写锁",
          "--target",
          "service/blog",
        ]
      )
      .is_ok()
    );
    assert!(
      crate::command_paths::parse(
        &app,
        &[
          "wharf",
          "kb",
          "hint",
          "add",
          "--code",
          "NotFound",
          "--match",
          "不存在",
          "--hint",
          "先查列表",
        ]
      )
      .is_ok()
    );
  }
}
