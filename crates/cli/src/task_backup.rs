//! `wharf ops task backup` 与 `wharf ops task restore`：脚本任务 `/data` 定时备份、浏览与恢复。

use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::json;
use wharf_api_types::{
  ApiError,
  backup::{
    BackupDiffView, BackupKeepResult, BackupLsView, BackupRetention,
    BackupRunRequest, validate_backup_excludes, validate_retention,
  },
  plan::{ApplyResponse, Plan, TaskRestorePlan},
  spec::BackupSpec,
  view::{
    BackupUnlockResult, BackupsView, TaskKind, TaskPutResult,
    TaskSpec, TaskView,
  },
};

use crate::{
  client::{CliResult, Client, seg},
  commands::{apply_prepared_plan, finish_task, out, out_quiet},
  print,
};

#[derive(Subcommand)]
pub enum TaskBackupCmd {
  /// 为脚本任务开启 `/data` 自动备份。
  Enable {
    name: String,
    /// 备份目标服务器（不能与任务执行服务器相同）。
    #[arg(long)]
    to: String,
    /// 排除规则，可重复传入。
    #[arg(long)]
    exclude: Vec<String>,
    /// 保留策略：`日,周,月`（例如 `7,4,6`）。
    #[arg(long)]
    retention: Option<String>,
    /// 只预览会改什么，不保存。
    #[arg(long)]
    dry_run: bool,
  },
  /// 关闭脚本任务 `/data` 自动备份（保留历史快照与仓库密钥）。
  Disable {
    name: String,
    /// 只预览会改什么，不保存。
    #[arg(long)]
    dry_run: bool,
  },
  /// 查看脚本任务的备份配置、记录与快照列表。
  #[command(alias = "ls-snapshots")]
  List {
    name: String,
    /// 从指定备份服务器读取历史快照。
    #[arg(long)]
    from: Option<String>,
  },
  /// 立即执行一次脚本任务 `/data` 备份。
  Run {
    name: String,
    /// 锁定此次快照为永久保留。
    #[arg(long)]
    keep: bool,
    /// 快照备注。
    #[arg(long)]
    note: Option<String>,
    /// 不等待备份完成，立即返回 run_id。
    #[arg(long)]
    no_wait: bool,
  },
  /// 列出快照内的文件。
  Ls {
    name: String,
    snapshot: String,
    #[arg(default_value = "")]
    path: String,
    #[arg(short, long)]
    recursive: bool,
    #[arg(long, default_value_t = 500)]
    limit: u32,
    #[arg(long)]
    from: Option<String>,
  },
  /// 从快照提取单个普通文件。
  Extract {
    name: String,
    snapshot: String,
    path: String,
    #[arg(short, long)]
    output: Option<String>,
    #[arg(short, long)]
    force: bool,
    #[arg(long)]
    from: Option<String>,
  },
  /// 对比快照与当前 `/data` 目录或另一份快照的差异。
  Diff {
    name: String,
    snapshot: String,
    /// 指定基准快照；省略时与当前服务器上的 `/data` 对比。
    #[arg(long)]
    base: Option<String>,
    #[arg(long, default_value_t = 500)]
    limit: u32,
    #[arg(long)]
    from: Option<String>,
  },
  /// 标记或取消快照永久保留，或修改备注。
  Keep {
    name: String,
    snapshot: String,
    /// 取消永久保留。
    #[arg(long)]
    off: bool,
    /// 设置快照备注。
    #[arg(long)]
    note: Option<String>,
    /// 清除快照备注。
    #[arg(long, conflicts_with = "note")]
    clear_note: bool,
    #[arg(long)]
    from: Option<String>,
  },
  /// 清理脚本任务备份仓库的残留锁。
  Unlock {
    name: String,
    /// 清理所有锁（默认仅清理过期锁）。
    #[arg(long)]
    all: bool,
    #[arg(long)]
    from: Option<String>,
  },
}

#[derive(Args)]
pub struct TaskRestoreArgs {
  pub name: String,
  /// 快照 ID 或 `latest`。
  pub snapshot: String,
  /// 从指定备份服务器恢复（默认使用当前配置或最近历史目标）。
  #[arg(long)]
  pub from: Option<String>,
  /// 跳过恢复前给当前 `/data` 创建留底快照（本机 `/srv/.wharf-restore/` 留底仍会保留）。
  #[arg(long)]
  pub no_pre_snapshot: bool,
  /// 确认覆盖当前 `/data`（传 `--confirm task/<名>`）。
  #[arg(long)]
  pub confirm: Vec<String>,
  /// 跳过控制面数据库热快照（需要 admin 权限）。
  #[arg(long)]
  pub skip_snapshot: bool,
  /// 只预览恢复计划，不执行。
  #[arg(long)]
  pub dry_run: bool,
  /// 恢复计划备注。
  #[arg(long)]
  pub note: Option<String>,
  /// 输出精简计划或执行结果。
  #[arg(long)]
  pub brief: bool,
}

pub(super) fn parse_retention(
  raw: &str,
) -> Result<BackupRetention, ApiError> {
  let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
  if parts.len() != 3 {
    return Err(ApiError::invalid(
      "保留策略须写成 日,周,月，例如 7,4,6",
    ));
  }
  let parse = |s: &str| {
    s.parse::<u16>().map_err(|_| {
      ApiError::invalid("保留策略须写成三个非负整数：日,周,月")
    })
  };
  let retention = BackupRetention {
    daily: parse(parts[0])?,
    weekly: parse(parts[1])?,
    monthly: parse(parts[2])?,
  };
  validate_retention(retention)?;
  Ok(retention)
}

pub(super) fn apply_backup_set(
  backup: &mut Option<BackupSpec>,
  no_backup: bool,
  backup_to: Option<&str>,
  backup_exclude: &[String],
  clear_backup_exclude: bool,
  backup_retention: Option<&str>,
  clear_backup_retention: bool,
) -> Result<(), ApiError> {
  if no_backup {
    *backup = None;
    return Ok(());
  }
  if backup_to.is_none()
    && backup_exclude.is_empty()
    && !clear_backup_exclude
    && backup_retention.is_none()
    && !clear_backup_retention
  {
    return Ok(());
  }
  let mut policy = match (backup.take(), backup_to) {
    (Some(policy), _) => policy,
    (None, Some(to)) => BackupSpec {
      to: to.to_string(),
      exclude: vec![],
      retention: None,
    },
    (None, None) => {
      return Err(
        ApiError::invalid("任务尚未开启备份")
          .with_hint("请同时传 --backup-to <server> 指定备份服务器"),
      );
    }
  };
  if let Some(to) = backup_to {
    policy.to = to.to_string();
  }
  if clear_backup_exclude {
    policy.exclude.clear();
  } else if !backup_exclude.is_empty() {
    policy.exclude = validate_backup_excludes(backup_exclude)?;
  }
  if clear_backup_retention {
    policy.retention = None;
  } else if let Some(raw) = backup_retention {
    policy.retention = Some(parse_retention(raw)?);
  }
  *backup = Some(policy);
  Ok(())
}

fn with_query(
  base: String,
  params: &[(&str, Option<&str>)],
) -> String {
  let query: Vec<String> = params
    .iter()
    .filter_map(|(k, v)| {
      v.filter(|v| !v.is_empty())
        .map(|v| format!("{k}={}", seg(v)))
    })
    .collect();
  if query.is_empty() {
    base
  } else {
    format!("{base}?{}", query.join("&"))
  }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn put_task_spec(
  c: &Client,
  path: &str,
  name: &str,
  before: &TaskSpec,
  after: &TaskSpec,
  explicit_clear_backup: bool,
  dry_run: bool,
  j: bool,
) -> CliResult<()> {
  if dry_run {
    return crate::preview::show(
      j,
      &format!("task/{name}"),
      &serde_json::json!(before),
      &serde_json::json!(after),
    );
  }
  let mut body =
    serde_json::to_value(after).map_err(anyhow::Error::from)?;
  if explicit_clear_backup
    && matches!(after.how, TaskKind::Script { backup: None, .. })
    && let Some(obj) = body.as_object_mut()
  {
    obj.insert("backup".into(), serde_json::Value::Null);
  }
  let r: TaskPutResult = c.put(path, &body).await?;
  out(j, &r, |_| {
    println!("已保存定时任务 {name}");
    for w in &r.warnings {
      eprintln!("提示：{w}");
    }
  });
  Ok(())
}

pub(super) async fn run_backup(
  c: &Client,
  cmd: TaskBackupCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    TaskBackupCmd::Enable {
      name,
      to,
      exclude,
      retention,
      dry_run,
    } => {
      let path = format!("/api/tasks/{}", seg(&name));
      let task: TaskView = c.get(&path).await?;
      let mut spec = task.spec.clone();
      let TaskKind::Script { backup, .. } = &mut spec.how else {
        return Err(
          ApiError::invalid("只有脚本任务支持 /data 自动备份").into(),
        );
      };
      let mut policy = backup.take().unwrap_or(BackupSpec {
        to: to.clone(),
        exclude: vec![],
        retention: None,
      });
      policy.to = to;
      if !exclude.is_empty() {
        policy.exclude = validate_backup_excludes(&exclude)?;
      }
      if let Some(raw) = retention.as_deref() {
        policy.retention = Some(parse_retention(raw)?);
      }
      *backup = Some(policy);
      put_task_spec(
        c, &path, &name, &task.spec, &spec, false, dry_run, j,
      )
      .await
    }
    TaskBackupCmd::Disable { name, dry_run } => {
      let path = format!("/api/tasks/{}", seg(&name));
      let task: TaskView = c.get(&path).await?;
      let mut spec = task.spec.clone();
      let TaskKind::Script { backup, .. } = &mut spec.how else {
        return Err(
          ApiError::invalid("只有脚本任务支持 /data 自动备份").into(),
        );
      };
      *backup = None;
      put_task_spec(
        c, &path, &name, &task.spec, &spec, true, dry_run, j,
      )
      .await
    }
    TaskBackupCmd::List { name, from } => {
      let url = with_query(
        format!("/api/tasks/{}/backups", seg(&name)),
        &[("from", from.as_deref())],
      );
      let v: BackupsView = c.get(&url).await?;
      out_quiet(
        j,
        &v,
        |v| {
          v.snapshots
            .iter()
            .map(|s| s.short_id.clone())
            .collect::<Vec<_>>()
        },
        print::backups,
      );
      Ok(())
    }
    TaskBackupCmd::Run {
      name,
      keep,
      note,
      no_wait,
    } => {
      let options = BackupRunRequest { keep, note };
      options.validate()?;
      let r: ApplyResponse = c
        .post(&format!("/api/tasks/{}/backups", seg(&name)), &options)
        .await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    TaskBackupCmd::Ls {
      name,
      snapshot,
      path,
      recursive,
      limit,
      from,
    } => {
      let limit_s = limit.to_string();
      let url = with_query(
        format!("/api/tasks/{}/backups/ls", seg(&name)),
        &[
          ("snapshot", Some(snapshot.as_str())),
          ("path", Some(path.as_str())),
          ("from", from.as_deref()),
          (
            "recursive",
            Some(if recursive { "true" } else { "false" }),
          ),
          ("limit", Some(limit_s.as_str())),
        ],
      );
      let v: BackupLsView =
        c.get_timeout(&url, Duration::from_secs(7 * 60)).await?;
      out(j, &v, print::backup_ls);
      Ok(())
    }
    TaskBackupCmd::Extract {
      name,
      snapshot,
      path,
      output,
      force,
      from,
    } => {
      let url = with_query(
        format!("/api/tasks/{}/backups/extract", seg(&name)),
        &[
          ("snapshot", Some(snapshot.as_str())),
          ("path", Some(path.as_str())),
          ("from", from.as_deref()),
        ],
      );
      crate::backup_extract::run(
        c,
        &url,
        &name,
        &path,
        output.as_deref(),
        force,
        j,
      )
      .await
    }
    TaskBackupCmd::Diff {
      name,
      snapshot,
      base,
      limit,
      from,
    } => {
      let limit_s = limit.to_string();
      let url = with_query(
        format!("/api/tasks/{}/backups/diff", seg(&name)),
        &[
          ("snapshot", Some(snapshot.as_str())),
          ("base", base.as_deref()),
          ("from", from.as_deref()),
          ("limit", Some(limit_s.as_str())),
        ],
      );
      let v: BackupDiffView =
        c.get_timeout(&url, Duration::from_secs(35 * 60)).await?;
      out(j, &v, print::backup_diff);
      Ok(())
    }
    TaskBackupCmd::Keep {
      name,
      snapshot,
      off,
      note,
      clear_note,
      from,
    } => {
      let v: BackupKeepResult = c
        .post(
          &format!("/api/tasks/{}/backups/keep", seg(&name)),
          &json!({
            "snapshot": snapshot,
            "keep": !off,
            "note": note,
            "clear_note": clear_note,
            "target": from,
          }),
        )
        .await?;
      out(j, &v, |v| {
        println!(
          "{}：{}",
          v.snapshot.short_id,
          if v.snapshot.keep {
            "已留底"
          } else {
            "已撤销留底"
          }
        )
      });
      Ok(())
    }
    TaskBackupCmd::Unlock { name, all, from } => {
      let v: BackupUnlockResult = c
        .post(
          &format!("/api/tasks/{}/backups/unlock", seg(&name)),
          &json!({ "target": from, "stale_only": !all }),
        )
        .await?;
      out(j, &v, |v| {
        println!("已解锁 {} 上的任务备份仓库", v.target)
      });
      Ok(())
    }
  }
}

pub(super) async fn run_restore(
  c: &Client,
  args: TaskRestoreArgs,
  j: bool,
) -> CliResult<()> {
  let req = TaskRestorePlan {
    task: args.name,
    snapshot: args.snapshot,
    from: args.from,
    pre_snapshot: !args.no_pre_snapshot,
    note: args.note.clone(),
  };
  let plan: Plan = c
    .post(
      crate::plan_cmd::brief_path("/api/plan", args.brief).as_ref(),
      &req,
    )
    .await?;
  let flags = crate::ApplyFlags {
    apply: !args.dry_run,
    brief: args.brief,
    confirm: args.confirm,
    note: args.note,
    skip_snapshot: args.skip_snapshot,
    ..Default::default()
  };
  apply_prepared_plan(c, plan, flags, j, None).await
}

#[cfg(test)]
mod tests {
  #[test]
  fn task_backup_and_restore_flags_parse() {
    let app = crate::command_paths::app();
    let (cli, _) = crate::command_paths::parse(
      &app,
      &[
        "wharf",
        "ops",
        "task",
        "set",
        "nightly",
        "--backup-to",
        "s2",
        "--backup-exclude",
        "cache/",
        "--backup-retention",
        "7,4,6",
      ],
    )
    .unwrap();
    let crate::Command::Task(crate::task::TaskCmd::Set(args)) =
      cli.command
    else {
      panic!("未解析到 TaskCmd::Set");
    };
    assert_eq!(args.backup_to.as_deref(), Some("s2"));
    assert_eq!(args.backup_exclude, vec!["cache/"]);
    assert_eq!(args.backup_retention.as_deref(), Some("7,4,6"));

    let (cli2, _) = crate::command_paths::parse(
      &app,
      &[
        "wharf",
        "ops",
        "task",
        "restore",
        "nightly",
        "latest",
        "--confirm",
        "task/nightly",
        "--no-pre-snapshot",
        "--dry-run",
      ],
    )
    .unwrap();
    let crate::Command::Task(crate::task::TaskCmd::Restore(r)) =
      cli2.command
    else {
      panic!("未解析到 TaskCmd::Restore");
    };
    assert_eq!(r.name, "nightly");
    assert_eq!(r.snapshot, "latest");
    assert!(r.no_pre_snapshot);
    assert!(r.dry_run);
  }
}
