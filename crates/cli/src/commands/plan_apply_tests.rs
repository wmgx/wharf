use std::time::Duration;

use wharf_api_types::plan::{Run, RunStatus};

use super::wait_run_until;
use crate::client::CliError;

#[tokio::test]
async fn backup_move_wait_is_interruptible_between_polls() {
  let polls = std::cell::Cell::new(0);
  let run = Run {
    run_id: "r1".into(),
    plan_id: "p1".into(),
    status: RunStatus::Running,
    started_at: chrono::Utc::now(),
    actor: None,
    retry_of: None,
    finished_at: None,
    steps: vec![],
  };
  let result = tokio::time::timeout(
    Duration::from_secs(2),
    wait_run_until(
      "r1",
      true,
      &[],
      true,
      || {
        polls.set(polls.get() + 1);
        std::future::ready(Ok(run.clone()))
      },
      async {
        tokio::task::yield_now().await;
        assert_eq!(polls.get(), 1);
      },
    ),
  )
  .await
  .unwrap();
  assert!(matches!(result, Err(CliError::Exit(130))));
}
