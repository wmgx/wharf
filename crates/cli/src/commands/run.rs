use serde_json::{Value, json};
use wharf_api_types::{
  plan::{ApplyResponse, PlanRequest, Run, RunStatus},
  spec::Change,
  view::ShellLog,
};

use super::{
  backup::finish_task,
  logs::show_logs,
  output::{out, out_quiet},
  plan_apply::{plan_and_maybe_apply, wait_run},
};
use crate::{
  ApplyFlags, RunCmd,
  client::{CliError, CliResult, Client, seg},
  print,
};

pub(super) async fn run_cmd(
  c: &Client,
  cmd: RunCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    RunCmd::List {
      limit,
      failed,
      status,
    } => {
      let mut url =
        format!("/api/runs?limit={limit}&failed={failed}");
      if let Some(status) = status {
        url.push_str(&format!("&status={status}"));
      }
      let runs: Vec<Run> = c.get(&url).await?;
      out_quiet(
        j,
        &runs,
        |runs| {
          runs.iter().map(|r| r.run_id.clone()).collect::<Vec<_>>()
        },
        |runs| {
          for r in runs {
            print::run_line(r);
          }
        },
      );
      Ok(())
    }
    RunCmd::Show { run_id } => {
      let run: Run =
        c.get(&format!("/api/runs/{}", seg(&run_id))).await?;
      out(j, &run, print::run);
      Ok(())
    }
    RunCmd::Logs {
      run_id,
      step,
      tail,
      all,
      grep,
      errors,
      max_line,
      search,
    } => {
      let mut path =
        format!("/api/runs/{}/logs?all={all}", seg(&run_id));
      if let Some(step) = step {
        path.push_str(&format!("&step={step}"));
      }
      show_logs(
        c,
        &path,
        &crate::LogArgs {
          tail,
          since: None,
          grep,
          errors,
          max_line,
          filters: Box::new(crate::log_options::LogOptions {
            search: *search,
            ..Default::default()
          }),
        },
        j,
      )
      .await
    }
    RunCmd::Wait { run_id } => {
      let run = wait_run(c, &run_id, j, &[]).await?;
      out(j, &run, print::run_summary);
      match run.status {
        RunStatus::Succeeded => Ok(()),
        _ => Err(CliError::Exit(4)),
      }
    }
    RunCmd::Retry { run_id, no_wait } => {
      let response: ApplyResponse = c
        .post(
          &format!("/api/runs/{}/retry", seg(&run_id)),
          &json!({}),
        )
        .await?;
      finish_task(c, &response.run_id, !no_wait, j).await
    }
    RunCmd::Cancel { run_id } => {
      let v: Value = c
        .post(
          &format!("/api/runs/{}/cancel", seg(&run_id)),
          &json!({}),
        )
        .await?;
      out(j, &v, |_| println!("正在取消 {run_id}"));
      Ok(())
    }
    RunCmd::Armed => crate::exec_guard::run_armed(c, j).await,
    RunCmd::Confirm { run_id } => {
      crate::exec_guard::run_confirm(c, run_id, j).await
    }
    RunCmd::Rollback { run_id, reason } => {
      crate::exec_guard::run_rollback(c, run_id, reason, j).await
    }
    RunCmd::Queue => crate::exec_guard::run_queue(c, j).await,
  }
}

pub(crate) async fn changes(
  c: &Client,
  changes: Vec<Change>,
  flags: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  plan_and_maybe_apply(
    c,
    PlanRequest {
      changes,
      ..Default::default()
    },
    flags,
    j,
  )
  .await
}

pub(super) async fn shell_log(
  c: &Client,
  server: Option<String>,
  limit: u32,
  j: bool,
) -> CliResult<()> {
  let mut path = format!("/api/shell-log?limit={limit}");
  if let Some(server) = server {
    path.push_str("&server=");
    path.push_str(&seg(&server));
  }
  let rows: Vec<ShellLog> = c.get(&path).await?;
  out(j, &rows, |rows| {
    for row in rows {
      let at = row
        .at
        .with_timezone(&chrono::Local)
        .format("%m-%d %H:%M:%S");
      let kind = if row.kind == "terminal" {
        "终端"
      } else {
        "命令"
      };
      let result = match (&row.error, row.exit_code) {
        (Some(error), _) => error.clone(),
        (None, Some(code)) => format!("退出 {code}"),
        _ => "进行中".into(),
      };
      let duration = row
        .duration_ms
        .map(|ms| format!("{ms}ms"))
        .unwrap_or_default();
      let command = row
        .command
        .as_deref()
        .map(command_summary)
        .unwrap_or_default();
      println!(
        "{at}  {:<12} {:<10} {:<4} {:<12} {:>8}{}{}",
        row.actor,
        row.server,
        kind,
        result,
        duration,
        if command.is_empty() { "" } else { "  " },
        command,
      );
    }
  });
  Ok(())
}

fn command_summary(command: &str) -> String {
  let mut lines = command.lines();
  let first: String = lines
    .next()
    .unwrap_or_default()
    .chars()
    .flat_map(char::escape_default)
    .take(100)
    .collect();
  let count = 1 + lines.count();
  if count > 1 {
    format!("{first}（共 {count} 行）")
  } else {
    first
  }
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;
