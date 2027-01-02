use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{
    ApplyRequest, ApplyResponse, Plan, PlanRequest, Run, RunStatus,
    ServiceAction,
  },
};

use super::{output::out, upgrade::connection_lost};
use crate::{
  ApplyFlags,
  client::{CliError, CliResult, Client, seg},
  print,
};

// PLAN / APPLY

pub(super) async fn plan_and_maybe_apply(
  c: &Client,
  req: PlanRequest,
  flags: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  plan_output(c, req, flags, j, Vec::new(), None).await
}

pub(super) async fn plan_batch(
  c: &Client,
  action: ServiceAction,
  flags: ApplyFlags,
  json: bool,
) -> CliResult<()> {
  plan_output(
    c,
    PlanRequest {
      service_action: Some(action),
      ..Default::default()
    },
    flags,
    json,
    vec![],
    None,
  )
  .await
}

pub(super) async fn plan_output(
  c: &Client,
  req: PlanRequest,
  flags: ApplyFlags,
  j: bool,
  warnings: Vec<String>,
  detected: Option<crate::deploy::DetectResult>,
) -> CliResult<()> {
  let req = PlanRequest {
    note: flags.note.clone().or(req.note),
    ..req
  };
  let mut plan: Plan = c
    .post(
      crate::plan_cmd::brief_path("/api/plan", flags.brief).as_ref(),
      &req,
    )
    .await?;
  if j {
    for warning in warnings {
      if !plan.warnings.contains(&warning) {
        plan.warnings.push(warning);
      }
    }
  }
  finish_prepared_plan(c, plan, flags, j, detected, None).await
}

pub(crate) async fn apply_prepared_plan(
  c: &Client,
  plan: Plan,
  flags: ApplyFlags,
  j: bool,
  context: Option<(&str, serde_json::Value)>,
) -> CliResult<()> {
  finish_prepared_plan(c, plan, flags, j, None, context).await
}

/// 执行准备好的计划并返回 `(plan, run, armed)`；预览或无变化时直接输出并返回 `Ok(None)`。
pub(crate) async fn run_prepared_plan(
  c: &Client,
  plan: Plan,
  flags: ApplyFlags,
  j: bool,
  context: Option<(&str, serde_json::Value)>,
) -> CliResult<Option<(Plan, Run, bool)>> {
  if !flags.apply || plan.items.is_empty() {
    finish_prepared_plan(c, plan, flags, j, None, context).await?;
    return Ok(None);
  }
  let verify_before_dns = flags.dns_verify.mode();
  let missing: Vec<&String> = plan
    .needs_confirm
    .iter()
    .filter(|a| !flags.confirm.contains(a))
    .collect();
  if !missing.is_empty() {
    finish_prepared_plan(c, plan, flags, j, None, context).await?;
    return Ok(None);
  }
  if !j && !print::is_quiet() {
    print::plan_with(&plan, false);
  }
  let confirm_within_secs = crate::exec_guard::parse_confirm_within(
    flags.confirm_within.as_deref(),
  )?;
  let wait_lock_secs =
    crate::exec_guard::validate_wait_lock(flags.wait_lock)?;
  let armed = confirm_within_secs.is_some();
  let req = ApplyRequest {
    plan_id: plan.plan_id.clone(),
    confirm: flags.confirm,
    skip_snapshot: false,
    verify_before_dns,
    confirm_within_secs,
    wait_lock_secs,
  };
  let resp: ApplyResponse = c.post("/api/apply", &req).await?;
  let mut run = wait_run(c, &resp.run_id, j, &[]).await?;
  if flags.brief {
    crate::plan_cmd::compact_run(&mut run);
  }
  Ok(Some((plan, run, armed)))
}

async fn finish_prepared_plan(
  c: &Client,
  plan: Plan,
  flags: ApplyFlags,
  j: bool,
  detected: Option<crate::deploy::DetectResult>,
  context: Option<(&str, serde_json::Value)>,
) -> CliResult<()> {
  if !flags.apply || plan.items.is_empty() {
    if j && let Some((key, value)) = context {
      let mut output = json!({ "plan": plan });
      output[key] = value;
      print::json(&output);
    } else if j && let Some(detected) = detected {
      let mut value =
        serde_json::to_value(&plan).map_err(anyhow::Error::from)?;
      value["detected"] = detected.summary();
      print::json(&value);
    } else {
      out(j, &plan, print::plan);
    }
    return Ok(());
  }
  if plan.has_preflight_blockers() {
    if !j && !print::is_quiet() {
      print::plan(&plan);
    }
    let blockers: Vec<_> = plan
      .preflight
      .iter()
      .filter(|item| {
        item.level == wharf_api_types::plan::PreflightLevel::WillFail
      })
      .collect();
    let summary = blockers
      .iter()
      .take(3)
      .map(|item| item.message.as_str())
      .collect::<Vec<_>>()
      .join("；");
    let mut err = ApiError::new(
      ErrorCode::Conflict,
      format!(
        "计划空跑校验发现确定会失败的问题，已阻止执行：{summary}"
      ),
    )
    .with_hint("修正上述问题后重新生成计划再执行")
    .with_details(json!({
      "plan_id": plan.plan_id,
      "preflight": blockers,
    }));
    if let Some((key, value)) = context {
      let mut details = err
        .details
        .take()
        .unwrap_or_else(|| json!({"plan_id": plan.plan_id}));
      details[key] = value;
      err = err.with_details(details);
    }
    return Err(err.into());
  }
  let verify_before_dns = flags.dns_verify.mode();
  let missing: Vec<&String> = plan
    .needs_confirm
    .iter()
    .filter(|a| !flags.confirm.contains(a))
    .collect();
  if !missing.is_empty() {
    if !j && !print::is_quiet() {
      print::plan(&plan);
    }
    let mut flags: String =
      missing.iter().map(|a| format!(" --confirm {a}")).collect();
    match verify_before_dns {
      Some(true) => flags.push_str(" --verify-before-dns"),
      Some(false) => flags.push_str(" --no-verify-before-dns"),
      None => {}
    }
    let mut err = ApiError::new(
      ErrorCode::ConfirmRequired,
      format!(
        "计划里有高风险项，需要确认：{}",
        missing
          .iter()
          .map(|s| s.as_str())
          .collect::<Vec<_>>()
          .join("、")
      ),
    )
    .suggest(format!("wharf apply {}{flags}", plan.plan_id));
    if j {
      err = err
        .with_hint(format!("plan_id = {}", plan.plan_id))
        .with_details(wharf_api_types::plan::confirm_details(
          &plan, &missing,
        ));
    }
    if let Some((key, value)) = context {
      let mut details = err
        .details
        .take()
        .unwrap_or_else(|| json!({"plan_id": plan.plan_id}));
      details[key] = value;
      err = err.with_details(details);
    }
    return Err(err.into());
  }
  if !j && !print::is_quiet() {
    print::plan_with(&plan, false);
  }
  let confirm_within_secs = crate::exec_guard::parse_confirm_within(
    flags.confirm_within.as_deref(),
  )?;
  let wait_lock_secs =
    crate::exec_guard::validate_wait_lock(flags.wait_lock)?;
  let req = ApplyRequest {
    plan_id: plan.plan_id.clone(),
    confirm: flags.confirm,
    skip_snapshot: flags.skip_snapshot,
    verify_before_dns,
    confirm_within_secs,
    wait_lock_secs,
  };
  if let Some((key, value)) = context
    && j
  {
    let resp: ApplyResponse = c.post("/api/apply", &req).await?;
    let mut run = wait_run(c, &resp.run_id, true, &[]).await?;
    if flags.brief {
      crate::plan_cmd::compact_run(&mut run);
    }
    let mut output = json!({ "plan": plan, "run": run });
    output[key] = value;
    print::json(&output);
    return if run.status == RunStatus::Succeeded {
      Ok(())
    } else {
      Err(CliError::Exit(4))
    };
  }
  apply(c, req, true, j, Some((plan, detected)), flags.brief).await
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub(crate) struct PlanRun<'a> {
  plan: &'a Plan,
  run: &'a Run,
  #[serde(skip_serializing_if = "Option::is_none")]
  detected: Option<Value>,
}

pub(super) async fn apply(
  c: &Client,
  req: ApplyRequest,
  wait: bool,
  j: bool,
  plan: Option<(Plan, Option<crate::deploy::DetectResult>)>,
  brief: bool,
) -> CliResult<()> {
  let armed = req.confirm_within_secs.is_some();
  let resp: ApplyResponse = c.post("/api/apply", &req).await?;
  if !wait {
    out(j, &resp, |r| {
      println!(
        "已开始执行 {}。查看：wharf run show {}",
        r.run_id, r.run_id
      );
      if armed {
        println!(
          "带保险执行完成后请在窗口内确认：wharf run confirm {}",
          r.run_id
        );
      }
    });
    return Ok(());
  }
  let mut run = wait_run(c, &resp.run_id, j, &[]).await?;
  if j {
    if brief {
      crate::plan_cmd::compact_run(&mut run);
    }
    match plan {
      Some((plan, detected)) => {
        print::json(&PlanRun {
          plan: &plan,
          run: &run,
          detected: detected
            .as_ref()
            .map(crate::deploy::DetectResult::summary),
        });
      }
      None => print::json(&run),
    }
  } else if print::is_quiet() {
    println!("{}", run.run_id);
  } else {
    print::run_summary(&run);
    if armed && run.status == RunStatus::Succeeded {
      crate::exec_guard::print_armed_banner_if_needed(c, &run.run_id)
        .await;
    }
  }
  match run.status {
    RunStatus::Succeeded => Ok(()),
    _ => Err(CliError::Exit(4)),
  }
}

/// 轮询直到执行结束。人看的模式下边执行边打印步骤和日志。
/// Ctrl-C 只停止等待，不取消执行。
pub(crate) async fn wait_run(
  c: &Client,
  run_id: &str,
  j: bool,
  mask: &[String],
) -> CliResult<Run> {
  wait_run_with_interrupt(c, run_id, j, mask, false).await
}

pub(super) async fn wait_run_with_interrupt(
  c: &Client,
  run_id: &str,
  j: bool,
  mask: &[String],
  cancel_on_interrupt: bool,
) -> CliResult<Run> {
  let path = format!("/api/runs/{}", seg(run_id));
  wait_run_until(
    run_id,
    j,
    mask,
    cancel_on_interrupt,
    || c.get(&path),
    tokio::signal::ctrl_c(),
  )
  .await
}

async fn wait_run_until<F: Future<Output = CliResult<Run>>>(
  run_id: &str,
  j: bool,
  mask: &[String],
  cancel_on_interrupt: bool,
  mut fetch: impl FnMut() -> F,
  interrupt: impl Future,
) -> CliResult<Run> {
  let mut printed: Vec<(usize, bool)> = Vec::new();
  tokio::pin!(interrupt);
  let mut retries = 0;
  let interrupted = || {
    if !j && !print::is_quiet() && !cancel_on_interrupt {
      eprintln!(
        "已停止等待，执行仍在继续。取消：wharf run cancel {run_id}"
      );
    }
    CliError::Exit(130)
  };
  loop {
    let result: CliResult<Run> = tokio::select! {
      biased;
      _ = &mut interrupt => return Err(interrupted()),
      r = fetch() => r,
    };
    let mut run = match result {
      Ok(run) => {
        retries = 0;
        run
      }
      Err(CliError::Api(error))
        if connection_lost(&error) && retries < 10 =>
      {
        retries += 1;
        tokio::select! {
          _ = tokio::time::sleep(Duration::from_secs(retries.min(3))) => {}
          _ = &mut interrupt => return Err(interrupted()),
        }
        continue;
      }
      Err(CliError::Api(error)) => {
        let command = format!("wharf run show {run_id}");
        return Err(
          error
            .with_hint(format!("执行可能仍在进行，查看：{command}"))
            .suggest(command)
            .into(),
        );
      }
      Err(error) => return Err(error),
    };
    if !mask.is_empty() {
      crate::env_sync::redact_run(&mut run, mask);
    }
    if !j && !print::is_quiet() {
      printed.resize(run.steps.len(), (0, false));
      for (i, step) in run.steps.iter().enumerate() {
        let (lines, finished) = &mut printed[i];
        let started = !matches!(
          step.status,
          wharf_api_types::plan::StepStatus::Pending
        );
        if !started {
          continue;
        }
        for line in step.log.iter().skip(*lines) {
          println!("    {line}");
        }
        *lines = step.log.len().max(*lines);
        if step_done(step) && !*finished {
          print::step_line(step);
          *finished = true;
        }
      }
    }
    if run.status.finished() {
      return Ok(run);
    }
    tokio::select! {
      biased;
      _ = &mut interrupt => return Err(interrupted()),
      _ = tokio::time::sleep(Duration::from_millis(800)) => {}
    }
  }
}

fn step_done(step: &wharf_api_types::plan::RunStep) -> bool {
  use wharf_api_types::plan::StepStatus::*;
  matches!(step.status, Done | Failed | Skipped)
}

#[cfg(test)]
#[path = "plan_apply_tests.rs"]
mod tests;
