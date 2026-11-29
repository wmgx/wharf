//! 知识层记录命令（`wharf kb {incident, decision, handoff, hint}`）。

use clap::Subcommand;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  knowledge::{
    CreateDecisionRequest, CreateIncidentRequest, DecisionStatus,
    DecisionView, IncidentStatus, IncidentView,
    UpdateDecisionRequest, UpdateIncidentRequest,
  },
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

mod handoff_hint;

pub use handoff_hint::{HandoffCmd, HintCmd};

#[derive(Subcommand)]
pub enum KbCmd {
  /// 事故记录：沉淀故障现象、根因、修法与关联执行记录。
  #[command(subcommand)]
  Incident(IncidentCmd),
  /// 决策记录：记录架构与配置取舍，出计划时自动带入相关资源的 plan.notes。
  #[command(subcommand)]
  Decision(DecisionCmd),
  /// 会话交接：记录本轮进度、剩余事项与注意点，开局 wharf brief 自动带出。
  #[command(subcommand)]
  Handoff(HandoffCmd),
  /// 错误提示积累：把常见错误码和关键字绑定到已验证解法，报错时自动附加到 hint。
  #[command(subcommand)]
  Hint(HintCmd),
}

#[derive(Subcommand)]
pub enum IncidentCmd {
  /// 列出事故记录（默认只看未归档）。
  List {
    /// 按挂靠目标筛选，如 service/blog、server/s1、route/app.example.test 或 global。
    #[arg(long)]
    target: Option<String>,
    /// 包含已归档记录。
    #[arg(long, conflicts_with = "archived")]
    all: bool,
    /// 只看已归档记录。
    #[arg(long)]
    archived: bool,
    #[arg(long, default_value_t = 50)]
    limit: u32,
  },
  /// 查看单条事故记录详情。
  Show { id: String },
  /// 新增事故记录。
  Add {
    /// 事故标题。
    title: String,
    /// 挂靠目标（省略表示集群级），如 service/blog。
    #[arg(long)]
    target: Option<String>,
    /// 故障现象。
    #[arg(long, default_value = "")]
    symptom: String,
    /// 根因分析。
    #[arg(long, default_value = "")]
    cause: String,
    /// 修复方法。
    #[arg(long, default_value = "")]
    fix: String,
    /// 关联执行记录 ID。
    #[arg(long)]
    run: Option<String>,
    /// 只预览将要写入的内容，不执行。
    #[arg(long)]
    dry_run: bool,
  },
  /// 修改事故记录。
  Edit {
    id: String,
    #[arg(long)]
    title: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long)]
    symptom: Option<String>,
    #[arg(long)]
    cause: Option<String>,
    #[arg(long)]
    fix: Option<String>,
    #[arg(long, conflicts_with = "clear_run")]
    run: Option<String>,
    /// 清除关联的 run_id。
    #[arg(long)]
    clear_run: bool,
    /// 归档该记录。
    #[arg(long, conflicts_with = "reopen")]
    archive: bool,
    /// 重新打开已归档记录。
    #[arg(long)]
    reopen: bool,
    /// 只预览会改什么，不执行。
    #[arg(long)]
    dry_run: bool,
  },
  /// 归档事故记录。
  Archive { id: String },
  /// 删除事故记录。
  Rm {
    id: String,
    /// 只预览要删除的记录，不执行。
    #[arg(long)]
    dry_run: bool,
  },
}

#[derive(Subcommand)]
pub enum DecisionCmd {
  /// 列出决策记录（默认只看生效中）。
  List {
    #[arg(long)]
    target: Option<String>,
    #[arg(long, conflicts_with = "archived")]
    all: bool,
    #[arg(long)]
    archived: bool,
    #[arg(long, default_value_t = 50)]
    limit: u32,
  },
  /// 查看单条决策记录详情。
  Show { id: String },
  /// 新增决策记录（生效中决策会在相关资源出计划时自动带入 plan.notes）。
  Add {
    /// 决策标题。
    title: String,
    /// 为什么这样定。
    #[arg(long = "why")]
    why: String,
    /// 挂靠目标（省略表示集群级），如 service/blog。
    #[arg(long)]
    target: Option<String>,
    /// 排除过的备选方案。
    #[arg(long, default_value = "")]
    alternatives: String,
    /// 只预览将要写入的内容，不执行。
    #[arg(long)]
    dry_run: bool,
  },
  /// 修改决策记录。
  Edit {
    id: String,
    #[arg(long)]
    title: Option<String>,
    /// 修改决策理由。
    #[arg(long = "why")]
    why: Option<String>,
    #[arg(long)]
    alternatives: Option<String>,
    #[arg(long)]
    target: Option<String>,
    #[arg(long, conflicts_with = "reopen")]
    archive: bool,
    #[arg(long)]
    reopen: bool,
    #[arg(long)]
    dry_run: bool,
  },
  /// 归档决策记录（归档后不再自动带入 plan.notes）。
  Archive { id: String },
  /// 删除决策记录。
  Rm {
    id: String,
    #[arg(long)]
    dry_run: bool,
  },
}

pub(crate) fn build_list_query(
  base: &str,
  target: Option<&str>,
  status: &str,
  limit: u32,
) -> String {
  let mut path = format!("{base}?status={status}&limit={limit}");
  if let Some(t) = target {
    path.push_str("&target=");
    path.push_str(&seg(t));
  }
  path
}

pub(crate) fn fmt_time(t: chrono::DateTime<chrono::Utc>) -> String {
  t.with_timezone(&chrono::Local)
    .format("%Y-%m-%d %H:%M")
    .to_string()
}

pub async fn run(c: &Client, cmd: KbCmd, j: bool) -> CliResult<()> {
  match cmd {
    KbCmd::Incident(sub) => run_incident(c, sub, j).await,
    KbCmd::Decision(sub) => run_decision(c, sub, j).await,
    KbCmd::Handoff(sub) => handoff_hint::run_handoff(c, sub, j).await,
    KbCmd::Hint(sub) => handoff_hint::run_hint(c, sub, j).await,
  }
}

fn print_incident(v: &IncidentView) {
  let st = match v.status {
    IncidentStatus::Open => "未归档",
    IncidentStatus::Archived => "已归档",
  };
  let target = v.target.as_deref().unwrap_or("global");
  println!(
    "{}  [{st}]  {target}  {}  （{}）",
    v.id,
    v.title,
    fmt_time(v.updated_at)
  );
  if !v.symptom.is_empty() {
    println!("  现象：{}", v.symptom);
  }
  if !v.root_cause.is_empty() {
    println!("  根因：{}", v.root_cause);
  }
  if !v.fix.is_empty() {
    println!("  修法：{}", v.fix);
  }
  if let Some(run_id) = &v.run_id {
    println!("  执行：{run_id}");
  }
}

fn print_decision(v: &DecisionView) {
  let st = match v.status {
    DecisionStatus::Active => "生效中",
    DecisionStatus::Archived => "已归档",
  };
  let target = v.target.as_deref().unwrap_or("global");
  println!(
    "{}  [{st}]  {target}  {}  （{}）",
    v.id,
    v.title,
    fmt_time(v.updated_at)
  );
  println!("  原因：{}", v.reason);
  if !v.alternatives.is_empty() {
    println!("  备选：{}", v.alternatives);
  }
}

async fn run_incident(
  c: &Client,
  cmd: IncidentCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    IncidentCmd::List {
      target,
      all,
      archived,
      limit,
    } => {
      let status = if all {
        "all"
      } else if archived {
        "archived"
      } else {
        "open"
      };
      let path = build_list_query(
        "/api/kb/incidents",
        target.as_deref(),
        status,
        limit,
      );
      let rows: Vec<IncidentView> = c.get(&path).await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有事故记录");
        }
        for row in rows {
          print_incident(row);
        }
      });
      Ok(())
    }
    IncidentCmd::Show { id } => {
      let row: IncidentView =
        c.get(&format!("/api/kb/incidents/{}", seg(&id))).await?;
      out(j, &row, print_incident);
      Ok(())
    }
    IncidentCmd::Add {
      title,
      target,
      symptom,
      cause,
      fix,
      run,
      dry_run,
    } => {
      let body = CreateIncidentRequest {
        target,
        title,
        symptom,
        root_cause: cause,
        fix,
        run_id: run,
      };
      if dry_run {
        return crate::preview::show(
          j,
          "kb/incident",
          &Value::Null,
          &serde_json::to_value(&body).unwrap_or_default(),
        );
      }
      let row: IncidentView =
        c.post("/api/kb/incidents", &body).await?;
      out(j, &row, |r| {
        println!("已记录事故 {}", r.id);
        print_incident(r);
      });
      Ok(())
    }
    IncidentCmd::Edit {
      id,
      title,
      target,
      symptom,
      cause,
      fix,
      run,
      clear_run,
      archive,
      reopen,
      dry_run,
    } => {
      let status = if archive {
        Some(IncidentStatus::Archived)
      } else if reopen {
        Some(IncidentStatus::Open)
      } else {
        None
      };
      if title.is_none()
        && target.is_none()
        && symptom.is_none()
        && cause.is_none()
        && fix.is_none()
        && run.is_none()
        && !clear_run
        && status.is_none()
      {
        return Err(
          ApiError::invalid("至少提供一个要修改的字段").into(),
        );
      }
      let body = UpdateIncidentRequest {
        target,
        title,
        symptom,
        root_cause: cause,
        fix,
        run_id: run,
        clear_run_id: clear_run,
        status,
      };
      let path = format!("/api/kb/incidents/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        let after = json!({"patch": body});
        return crate::preview::show(
          j,
          &format!("kb/incident/{id}"),
          &before,
          &after,
        );
      }
      let row: IncidentView = c.put(&path, &body).await?;
      out(j, &row, print_incident);
      Ok(())
    }
    IncidentCmd::Archive { id } => {
      let path = format!("/api/kb/incidents/{}", seg(&id));
      let row: IncidentView = c
        .put(
          &path,
          &UpdateIncidentRequest {
            status: Some(IncidentStatus::Archived),
            ..Default::default()
          },
        )
        .await?;
      out(j, &row, |r| println!("已归档事故 {}", r.id));
      Ok(())
    }
    IncidentCmd::Rm { id, dry_run } => {
      let path = format!("/api/kb/incidents/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        return crate::preview::show(
          j,
          &format!("kb/incident/{id}"),
          &before,
          &Value::Null,
        );
      }
      let resp: Value = c.delete(&path).await?;
      out(j, &resp, |_| println!("已删除事故 {id}"));
      Ok(())
    }
  }
}

async fn run_decision(
  c: &Client,
  cmd: DecisionCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    DecisionCmd::List {
      target,
      all,
      archived,
      limit,
    } => {
      let status = if all {
        "all"
      } else if archived {
        "archived"
      } else {
        "active"
      };
      let path = build_list_query(
        "/api/kb/decisions",
        target.as_deref(),
        status,
        limit,
      );
      let rows: Vec<DecisionView> = c.get(&path).await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("没有决策记录");
        }
        for row in rows {
          print_decision(row);
        }
      });
      Ok(())
    }
    DecisionCmd::Show { id } => {
      let row: DecisionView =
        c.get(&format!("/api/kb/decisions/{}", seg(&id))).await?;
      out(j, &row, print_decision);
      Ok(())
    }
    DecisionCmd::Add {
      title,
      why,
      target,
      alternatives,
      dry_run,
    } => {
      let body = CreateDecisionRequest {
        target,
        title,
        reason: why,
        alternatives,
      };
      if dry_run {
        return crate::preview::show(
          j,
          "kb/decision",
          &Value::Null,
          &serde_json::to_value(&body).unwrap_or_default(),
        );
      }
      let row: DecisionView =
        c.post("/api/kb/decisions", &body).await?;
      out(j, &row, |r| {
        println!("已记录决策 {}", r.id);
        print_decision(r);
      });
      Ok(())
    }
    DecisionCmd::Edit {
      id,
      title,
      why,
      alternatives,
      target,
      archive,
      reopen,
      dry_run,
    } => {
      let status = if archive {
        Some(DecisionStatus::Archived)
      } else if reopen {
        Some(DecisionStatus::Active)
      } else {
        None
      };
      if title.is_none()
        && why.is_none()
        && alternatives.is_none()
        && target.is_none()
        && status.is_none()
      {
        return Err(
          ApiError::invalid("至少提供一个要修改的字段").into(),
        );
      }
      let body = UpdateDecisionRequest {
        target,
        title,
        reason: why,
        alternatives,
        status,
      };
      let path = format!("/api/kb/decisions/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        let after = json!({"patch": body});
        return crate::preview::show(
          j,
          &format!("kb/decision/{id}"),
          &before,
          &after,
        );
      }
      let row: DecisionView = c.put(&path, &body).await?;
      out(j, &row, print_decision);
      Ok(())
    }
    DecisionCmd::Archive { id } => {
      let path = format!("/api/kb/decisions/{}", seg(&id));
      let row: DecisionView = c
        .put(
          &path,
          &UpdateDecisionRequest {
            status: Some(DecisionStatus::Archived),
            ..Default::default()
          },
        )
        .await?;
      out(j, &row, |r| println!("已归档决策 {}", r.id));
      Ok(())
    }
    DecisionCmd::Rm { id, dry_run } => {
      let path = format!("/api/kb/decisions/{}", seg(&id));
      if dry_run {
        let before: Value = c.get(&path).await?;
        return crate::preview::show(
          j,
          &format!("kb/decision/{id}"),
          &before,
          &Value::Null,
        );
      }
      let resp: Value = c.delete(&path).await?;
      out(j, &resp, |_| println!("已删除决策 {id}"));
      Ok(())
    }
  }
}
