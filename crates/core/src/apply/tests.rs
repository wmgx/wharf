use super::*;

mod dns;
mod execution;
mod migration;
mod plans;
mod services;

fn baseline_fixture(
  kind: &str,
  name: &str,
  spec: serde_json::Value,
  meta: serde_json::Value,
) -> Write {
  Write::Upsert {
    kind: kind.into(),
    name: name.into(),
    spec,
    meta,
  }
}

async fn apply_baseline_fixture(
  state: &Arc<AppState>,
  plan: &crate::planner::Planned,
) -> Result<ApplyResponse, ApiError> {
  start(
    state.clone(),
    ApplyRequest {
      plan_id: plan.plan.plan_id.clone(),
      confirm: plan.plan.needs_confirm.clone(),
      verify_before_dns: None,
      skip_snapshot: false,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from([Perm::Admin, Perm::Confirm]),
    None,
  )
  .await
}
