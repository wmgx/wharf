use super::super::output::out;
use super::super::plan_apply::wait_run_with_interrupt;
use super::finish_task;
use crate::BackupCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::ApiError;
use wharf_api_types::ErrorCode;
use wharf_api_types::plan::ApplyResponse;
use wharf_api_types::plan::RunStatus;

pub(super) async fn check_or_migrate(
  c: &Client,
  cmd: BackupCmd,
  repo_timeout: Duration,
  j: bool,
) -> CliResult<()> {
  let path = if matches!(cmd, BackupCmd::Check) {
    "/api/backups/check"
  } else {
    "/api/backups/migrate"
  };
  let v: Value =
    c.post_timeout(path, &json!({}), repo_timeout).await?;
  out(j, &v, |v| {
    if let Some(repos) = v["repositories"].as_array() {
      for r in repos {
        println!(
          "{} / {}：{}",
          r["target"].as_str().unwrap_or_default(),
          r["service"].as_str().unwrap_or_default(),
          r["status"].as_str().unwrap_or_default()
        );
        if let Some(message) = r["error"]["message"].as_str() {
          println!("  {message}");
        }
      }
    }
  });
  if matches!(cmd, BackupCmd::Check)
    && v["repositories"].as_array().is_some_and(|repos| {
      repos.iter().any(|r| {
        matches!(
          r["status"].as_str(),
          Some("failed" | "skipped_offline")
        )
      })
    })
  {
    return Err(CliError::Exit(4));
  }
  Ok(())
}

pub(super) async fn cleanup_legacy(
  c: &Client,
  cmd: BackupCmd,
  repo_timeout: Duration,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::CleanupLegacy {
    confirm,
    skip_snapshot,
  } = cmd
  else {
    unreachable!()
  };
  let body = if skip_snapshot {
    json!({"confirm": confirm, "skip_snapshot": true})
  } else {
    json!({"confirm": confirm})
  };
  let v: Value = c
    .post_timeout("/api/backups/cleanup-legacy", &body, repo_timeout)
    .await?;
  out(j, &v, |v| {
    println!(
      "已摘除 {} 把旧钥匙，清理 {} 条旧凭据",
      v["removed_keys"], v["deleted_secrets"]
    );
  });
  Ok(())
}

pub(super) async fn move_backup(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Move {
    service,
    core,
    to,
    from,
    dry_run,
    abort,
    confirm,
    no_wait,
  } = cmd
  else {
    unreachable!()
  };
  let path = if core {
    "/api/core-backup/move".into()
  } else {
    let name = service
      .ok_or_else(|| ApiError::invalid("请指定服务或 --core"))?;
    format!("/api/services/{}/backups/move", seg(&name))
  };
  let body = json!({"from": from, "to": to, "dry_run": dry_run, "abort": abort, "confirm": confirm});
  let timeout = Duration::from_secs(if core { 600 } else { 480 });
  if dry_run {
    let view: wharf_api_types::view::BackupMovePreview =
      c.post_timeout(&path, &body, timeout).await?;
    out(j, &view, |v| {
      println!(
        "{}：{} → {}，源快照 {} 份",
        v.service, v.from, v.to, v.source_snapshots
      );
      if v.resuming {
        println!("将从上次进度续传");
      }
      if let Some(confirm) = &v.confirm {
        println!(
          "{}，请添加 --confirm {confirm}",
          v.hint.as_deref().unwrap_or_default()
        );
      }
    });
  } else if abort {
    let view: wharf_api_types::view::BackupMoveAbort =
      c.post(&path, &body).await?;
    out(j, &view, |v| {
      println!("已放弃 {} 的续传进度，两端仓库已保留", v.service)
    });
  } else {
    let result: ApplyResponse =
      c.post_timeout(&path, &body, timeout).await?;
    if no_wait {
      finish_task(c, &result.run_id, false, j).await?;
    } else {
      let run = match wait_run_with_interrupt(
        c,
        &result.run_id,
        j,
        &[],
        true,
      )
      .await
      {
        Err(CliError::Exit(130)) => {
          let path =
            format!("/api/runs/{}/cancel", seg(&result.run_id));
          c.post_timeout::<_, Value>(
            &path,
            &json!({}),
            Duration::from_secs(15),
          )
          .await?;
          return Err(
            ApiError::new(ErrorCode::Cancelled, "已请求取消备份迁移")
              .with_hint("取消结束后重跑原命令续传")
              .into(),
          );
        }
        result => result?,
      };
      out(j, &run, print::run_summary);
      if run.status != RunStatus::Succeeded {
        return Err(CliError::Exit(4));
      }
    }
  }
  Ok(())
}
