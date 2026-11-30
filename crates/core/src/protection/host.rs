use std::time::Duration;

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, HostExecJob, HostExecOutcome},
};

use super::HOST_TIMEOUT;
use crate::state::AppState;

pub(super) async fn call(
  state: &AppState,
  server: &str,
  command: String,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let outcome: HostExecOutcome = state
    .hub
    .call(
      server,
      AgentOp::HostExec(HostExecJob {
        command,
        cwd: "/".into(),
        timeout_secs: HOST_TIMEOUT,
        stream: false,
        workload_no_proxy: None,
      }),
      Duration::from_secs(HOST_TIMEOUT + 3),
      None,
      cancel,
    )
    .await?;
  match outcome {
    HostExecOutcome::Finished(result) if result.exit_code == 0 => {
      Ok(())
    }
    HostExecOutcome::Finished(result) => Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("宿主机安全操作失败（退出码 {}）", result.exit_code),
      )
      .with_hint(
        result.stderr.trim().chars().take(400).collect::<String>(),
      ),
    ),
    HostExecOutcome::Failed(failure) => Err(failure.error),
  }
}

fn quote(s: &str) -> String {
  format!("'{}'", s.replace('\'', "'\"'\"'"))
}

pub(super) fn command(
  run_id: &str,
  phase: &str,
  args: &[String],
) -> String {
  let args = std::iter::once(phase)
    .chain(std::iter::once(run_id))
    .chain(args.iter().map(String::as_str))
    .map(quote)
    .collect::<Vec<_>>()
    .join(" ");
  format!(
    "/bin/sh -s -- {args} <<'WHARF_PROTECTION_SCRIPT'\n{}\nWHARF_PROTECTION_SCRIPT",
    include_str!("host.sh")
  )
}
