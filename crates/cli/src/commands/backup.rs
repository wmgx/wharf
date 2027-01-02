use super::output::out;
use super::output::pretty;
use super::plan_apply::wait_run;
use crate::BackupCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::backup::BackupRunRequest;
use wharf_api_types::plan::ApplyResponse;
use wharf_api_types::plan::RunStatus;

mod core_backup;
mod ops;
mod policy;
mod snapshots;

fn backup_url(
  service: &str,
  suffix: &str,
  pairs: &[(&str, Option<&str>)],
) -> String {
  let base = format!("/api/services/{}/backups", seg(service));
  let base = format!("{base}{suffix}");
  let query = pairs
    .iter()
    .filter_map(|(k, v)| v.map(|v| format!("{k}={}", seg(v))))
    .collect::<Vec<_>>()
    .join("&");
  if query.is_empty() {
    base
  } else {
    format!("{base}?{query}")
  }
}

pub(super) async fn backup(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let repo_timeout = Duration::from_secs(30 * 60);
  match cmd {
    BackupCmd::Maintenance => {
      let v: Value = c.get("/api/backups/maintenance").await?;
      out(j, &v, pretty);
      Ok(())
    }
    cmd @ (BackupCmd::Check | BackupCmd::Migrate) => {
      ops::check_or_migrate(c, cmd, repo_timeout, j).await
    }
    cmd @ BackupCmd::CleanupLegacy { .. } => {
      ops::cleanup_legacy(c, cmd, repo_timeout, j).await
    }
    cmd @ BackupCmd::Move { .. } => {
      Box::pin(ops::move_backup(c, cmd, j)).await
    }
    cmd @ (BackupCmd::Enable { .. }
    | BackupCmd::Set { .. }
    | BackupCmd::Disable { .. }) => {
      Box::pin(policy::run_policy(c, cmd, j)).await
    }
    BackupCmd::Run {
      service,
      no_wait,
      keep,
      note,
    } => {
      let options = BackupRunRequest { keep, note };
      options.validate()?;
      let r: ApplyResponse =
        c.post(&backup_url(&service, "", &[]), &options).await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    cmd @ BackupCmd::Ls { .. } => snapshots::ls(c, cmd, j).await,
    cmd @ BackupCmd::Extract { .. } => {
      snapshots::extract(c, cmd, j).await
    }
    cmd @ BackupCmd::Diff { .. } => snapshots::diff(c, cmd, j).await,
    cmd @ BackupCmd::Keep { .. } => snapshots::keep(c, cmd, j).await,
    cmd @ BackupCmd::Unlock { .. } => {
      snapshots::unlock(c, cmd, j).await
    }
    cmd @ BackupCmd::Core { .. } => {
      Box::pin(core_backup::run_core(c, cmd, j)).await
    }
    cmd @ BackupCmd::List { .. } => snapshots::list(c, cmd, j).await,
    cmd @ BackupCmd::Restore { .. } => {
      snapshots::restore(c, cmd, j).await
    }
  }
}

/// 单独发起的执行（备份、恢复）：等它结束，或者只给出 run_id。
pub(crate) async fn finish_task(
  c: &Client,
  run_id: &str,
  wait: bool,
  j: bool,
) -> CliResult<()> {
  if !wait {
    out(j, &json!({ "run_id": run_id }), |_| {
      println!(
        "已开始执行 {run_id}，查看进度：wharf run wait {run_id}"
      )
    });
    return Ok(());
  }
  let run = wait_run(c, run_id, j, &[]).await?;
  out(j, &run, print::run_summary);
  match run.status {
    RunStatus::Succeeded => Ok(()),
    _ => Err(CliError::Exit(4)),
  }
}
