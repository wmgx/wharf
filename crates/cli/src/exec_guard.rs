//! 27-4 执行保障 CLI 命令：带保险的执行、撤销、操作排队、升级体检与控制面自身回滚。

use std::time::Duration;

use clap::Args;
use wharf_api_types::{
  ApiError,
  exec_guard::{
    ARMED_MAX_SECS, ARMED_MIN_SECS, ArmedApplyView,
    ArmedConfirmRequest, ArmedRollbackRequest, ArmedStatus,
    CoreRollbackPreview, CoreRollbackRequest, CoreRollbackResult,
    LockQueueView, UndoRequest, UndoStatusView, UpgradePreflightView,
    WAIT_LOCK_MAX_SECS, parse_duration_secs,
  },
  plan::Plan,
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

const ROLLBACK_REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Args)]
pub struct UndoArgs {
  /// 指定执行编号。指定一次撤销的编号可恢复原变更。
  pub run_id: Option<String>,
  /// 只读查看能否撤销、原因和涉及的资源。
  #[arg(long, conflicts_with = "apply")]
  pub status: bool,
  /// 按时间倒序列出撤销记录和状态（JSON，可用 --page-size 和 --page 分页）。
  #[arg(long, conflicts_with_all = ["status", "run_id", "apply"])]
  pub list: bool,
  /// 列出最近多少条记录，默认 100 条。
  #[arg(long, requires = "list")]
  pub limit: Option<usize>,
  #[command(flatten)]
  pub apply: crate::ApplyFlags,
}

#[derive(Args)]
pub struct CoreRollbackArgs {
  /// 指定回滚到的控制面镜像标签（如 sha-abc1234）；默认切回上次升级保留的上一版。
  #[arg(long)]
  pub to: Option<String>,
  /// 指定要恢复的数据库热快照 ID（需配合 --restore-db）。
  #[arg(long, requires = "restore_db")]
  pub snapshot: Option<String>,
  /// 切回镜像前同步恢复升级前数据库热快照（会丢失升级后的配置改动）。
  #[arg(long)]
  pub restore_db: bool,
  /// 紧急跳过回滚前保护性热快照，需要 Admin。
  #[arg(long)]
  pub skip_snapshot: bool,
  /// 只读预览回滚方案，不执行回滚。
  #[arg(long)]
  pub dry_run: bool,
}

pub(crate) fn parse_confirm_within(
  raw: Option<&str>,
) -> Result<Option<u64>, ApiError> {
  raw
    .map(|v| parse_duration_secs(v, ARMED_MIN_SECS, ARMED_MAX_SECS))
    .transpose()
}

pub(crate) fn validate_wait_lock(
  secs: Option<u64>,
) -> Result<Option<u64>, ApiError> {
  if let Some(s) = secs
    && (s == 0 || s > WAIT_LOCK_MAX_SECS)
  {
    return Err(ApiError::invalid(format!(
      "--wait-lock 必须在 1 到 {WAIT_LOCK_MAX_SECS} 秒之间"
    )));
  }
  Ok(secs)
}

pub(crate) async fn undo(
  c: &Client,
  args: UndoArgs,
  j: bool,
) -> CliResult<()> {
  if args.list {
    let path =
      format!("/api/undo/list?limit={}", args.limit.unwrap_or(100));
    let rows: Vec<UndoStatusView> = c.get(&path).await?;
    crate::print::json(&rows);
    return Ok(());
  }
  if args.status {
    let path = match args.run_id {
      Some(id) => format!("/api/undo?run_id={}", seg(&id)),
      None => "/api/undo".into(),
    };
    let view: UndoStatusView = c.get(&path).await?;
    out(j, &view, print_undo_status);
    return Ok(());
  }
  let plan: Plan = c
    .post(
      "/api/undo",
      &UndoRequest {
        run_id: args.run_id,
        ..Default::default()
      },
    )
    .await?;
  crate::commands::apply_prepared_plan(c, plan, args.apply, j, None)
    .await
}

fn print_undo_status(v: &UndoStatusView) {
  if !v.available {
    println!("没有可撤销的执行");
    return;
  }
  println!(
    "执行 {}（计划 {}，{}）",
    v.run_id.as_deref().unwrap_or("-"),
    v.plan_id.as_deref().unwrap_or("-"),
    if v.already_undone {
      "已撤销"
    } else if !v.stale_resources.is_empty() {
      "有冲突"
    } else if v.reversible {
      "可撤销"
    } else {
      "不可逆"
    }
  );
  if let Some(actor) = &v.actor {
    println!("  操作人：{actor}");
  }
  if !v.resources.is_empty() {
    println!("  涉及资源：{}", v.resources.join("、"));
  }
  for line in &v.summary {
    println!("  - {line}");
  }
  for reason in &v.non_reversible_reasons {
    println!("  不可逆原因：{reason}");
  }
  if !v.stale_resources.is_empty() {
    println!("  仍有后续改动：{}", v.stale_resources.join("、"));
  }
}

fn print_armed_view(v: &ArmedApplyView) {
  let label = match v.status {
    ArmedStatus::Running => "主执行进行中",
    ArmedStatus::PendingConfirm => "等待确认",
    ArmedStatus::Confirmed => "已确认生效",
    ArmedStatus::RollingBack => "正在自动回滚",
    ArmedStatus::RolledBack => "已回滚",
    ArmedStatus::RollbackFailed => "自动回滚失败",
  };
  println!("带保险执行 {}（计划 {}）：{label}", v.run_id, v.plan_id);
  if let Some(rem) = v.remaining_secs {
    println!(
      "  剩余确认时间：{rem}s（窗口 {}s）",
      v.confirm_within_secs
    );
  }
  if !v.watch_servers.is_empty() {
    println!("  看门狗监控机器：{}", v.watch_servers.join("、"));
  }
  if !v.disconnected_servers.is_empty() {
    println!(
      "  确认前断线机器：{}",
      v.disconnected_servers.join("、")
    );
  }
  if let Some(trigger) = &v.rollback_trigger {
    println!("  回滚触发原因：{trigger}");
  }
  if let Some(rb) = &v.rollback_run_id {
    println!("  回滚执行记录：{rb}");
  }
  if let Some(err) = &v.rollback_error {
    println!("  回滚错误：{err}");
  }
  if v.status == ArmedStatus::PendingConfirm {
    println!(
      "  确认生效：wharf run confirm {}  |  立即撤回：wharf run rollback {}",
      v.run_id, v.run_id
    );
  }
}

pub(crate) async fn print_armed_banner_if_needed(
  c: &Client,
  run_id: &str,
) {
  if let Ok(Some(view)) =
    c.get::<Option<ArmedApplyView>>("/api/apply/armed").await
    && view.run_id == run_id
    && matches!(
      view.status,
      ArmedStatus::PendingConfirm | ArmedStatus::Running
    )
  {
    println!();
    print_armed_view(&view);
  }
}

pub(crate) async fn run_armed(c: &Client, j: bool) -> CliResult<()> {
  let view: Option<ArmedApplyView> =
    c.get("/api/apply/armed").await?;
  out(j, &view, |v| match v {
    Some(view) => print_armed_view(view),
    None => println!("当前没有带保险执行记录"),
  });
  Ok(())
}

pub(crate) async fn run_confirm(
  c: &Client,
  run_id: Option<String>,
  j: bool,
) -> CliResult<()> {
  let view: ArmedApplyView = c
    .post("/api/apply/confirm", &ArmedConfirmRequest { run_id })
    .await?;
  out(j, &view, print_armed_view);
  Ok(())
}

pub(crate) async fn run_rollback(
  c: &Client,
  run_id: Option<String>,
  reason: Option<String>,
  j: bool,
) -> CliResult<()> {
  let view: ArmedApplyView = c
    .post(
      "/api/apply/rollback",
      &ArmedRollbackRequest { run_id, reason },
    )
    .await?;
  out(j, &view, print_armed_view);
  Ok(())
}

pub(crate) async fn run_queue(c: &Client, j: bool) -> CliResult<()> {
  let view: LockQueueView = c.get("/api/locks").await?;
  out(j, &view, |v| {
    if v.active.is_empty() && v.queued.is_empty() {
      println!("当前没有正在执行或排队中的操作");
      return;
    }
    if !v.active.is_empty() {
      println!("正在执行（{}）：", v.active.len());
      for item in &v.active {
        println!(
          "  #{} {}  执行={}  操作人={}  已耗时={}s",
          item.id,
          item.title,
          item.run_id.as_deref().unwrap_or("-"),
          item.actor.as_deref().unwrap_or("-"),
          item.held_secs
        );
      }
    }
    if !v.queued.is_empty() {
      println!("排队等待（{}）：", v.queued.len());
      for item in &v.queued {
        println!(
          "  第 {} 位  {}  操作人={}  已等待={}s",
          item.position,
          item.title,
          item.actor.as_deref().unwrap_or("-"),
          item.waiting_secs
        );
      }
    }
  });
  Ok(())
}

pub(crate) async fn upgrade_preflight(
  c: &Client,
  j: bool,
) -> CliResult<()> {
  let view: UpgradePreflightView =
    c.get("/api/upgrade/preflight").await?;
  out(j, &view, |v| {
    println!(
      "控制面升级体检：{}（当前 {} / {}，目标最新 {}）",
      if v.ready { "通过" } else { "存在阻塞项" },
      v.current_version,
      v.current_build,
      v.latest_build.as_deref().unwrap_or("未知")
    );
    if let Some(core) = &v.core_server {
      println!(
        "  控制面机器：{core}（同机校验：{}）",
        if v.core_verified {
          "已通过"
        } else {
          "待校验"
        }
      );
    }
    for b in &v.blockers {
      println!("  [阻塞] {b}");
    }
    for w in &v.warnings {
      println!("  [提醒] {w}");
    }
    for s in &v.servers {
      let free = s.disk_free_bytes.map_or_else(
        || "-".into(),
        |b| format!("{} MiB", b / (1024 * 1024)),
      );
      println!(
        "  - {}{}  {}  剩余磁盘={free}  状态={}",
        s.server,
        if s.is_core { " (控制面)" } else { "" },
        if s.online { "在线" } else { "离线" },
        s.status
      );
    }
    if let Some(snap) = &v.latest_upgrade_snapshot {
      println!("  最近升级热快照：{snap}");
    }
  });
  Ok(())
}

pub(crate) async fn core_rollback(
  c: &Client,
  args: CoreRollbackArgs,
  j: bool,
) -> CliResult<()> {
  if args.dry_run {
    let mut params = Vec::new();
    if let Some(tag) = &args.to {
      params.push(format!("to_tag={}", seg(tag)));
    }
    if let Some(snap) = &args.snapshot {
      params.push(format!("snapshot_id={}", seg(snap)));
    }
    if args.restore_db {
      params.push("restore_db=true".into());
    }
    let path = if params.is_empty() {
      "/api/upgrade/rollback".to_string()
    } else {
      format!("/api/upgrade/rollback?{}", params.join("&"))
    };
    let preview: CoreRollbackPreview = c.get(&path).await?;
    out(j, &preview, |p| {
      println!(
        "控制面回滚预览：{}",
        if p.can_rollback {
          "可执行"
        } else {
          "被阻塞"
        }
      );
      println!(
        "  当前版本：{} ({}) -> 目标镜像：{}",
        p.current_version,
        p.current_build,
        p.target_image.as_deref().unwrap_or("-")
      );
      if let Some(snap) = &p.snapshot_id {
        println!(
          "  关联热快照：{snap}（恢复数据库：{}）",
          if p.restore_db { "是" } else { "否" }
        );
      }
      for b in &p.blockers {
        println!("  [阻塞] {b}");
      }
      for w in &p.warnings {
        println!("  [提醒] {w}");
      }
    });
    return Ok(());
  }
  let req = CoreRollbackRequest {
    to_tag: args.to,
    snapshot_id: args.snapshot,
    restore_db: args.restore_db,
    skip_snapshot: args.skip_snapshot,
    dry_run: false,
  };
  let result: CoreRollbackResult = c
    .post_timeout(
      "/api/upgrade/rollback",
      &req,
      ROLLBACK_REQUEST_TIMEOUT,
    )
    .await?;
  out(j, &result, |r| {
    if r.started {
      println!("控制面正在回滚到 {}", r.image);
    } else {
      println!("控制面已在目标镜像 {}", r.image);
    }
    if let Some(pre) = &r.pre_rollback_snapshot {
      println!("  回滚前保护性热快照：{pre}");
    }
    if let Some(restored) = &r.snapshot_restored {
      println!("  将恢复数据库热快照：{restored}");
    }
  });
  Ok(())
}
