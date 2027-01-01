//! `wharf verify`：发布验收命令及 `wharf up --apply` 自动验收接线。

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;

use std::time::Duration;

use clap::{ArgMatches, Args};
use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode, normalize_host,
  plan::{Plan, Run, RunStatus},
  verify::{
    DEFAULT_VERIFY_TIMEOUT_SECS, MAX_VERIFY_PATHS,
    MAX_VERIFY_TIMEOUT_SECS, VerifyItemStatus, VerifyPathCheck,
    VerifyReport, VerifyRequest, validate_path_check,
    validate_verify_request,
  },
};

use crate::{
  client::{CliError, CliResult, Client},
  print,
};

use super::up::{UpContext, UpRun, UpVerifySpec};

#[derive(Args, Clone, Debug)]
pub struct VerifyArgs {
  /// 要验收的服务名或已登记域名。
  pub target: String,
  /// 指定要探测的 HTTP 路径（可重复；紧随其后的 `--status`/`--keyword` 作用于该路径）。
  #[arg(long = "path", value_name = "PATH")]
  pub path: Vec<String>,
  /// 对应前一个 `--path` 的期望 HTTP 状态码（100–599）。
  #[arg(long = "status", value_name = "CODE")]
  pub status: Vec<u16>,
  /// 对应前一个 `--path` 的期望响应体关键字（仅判断是否包含，绝不输出响应正文）。
  #[arg(long = "keyword", value_name = "TEXT")]
  pub keyword: Vec<String>,
  /// 验收总时长上限（如 60s、2m），默认 60s，最大 300s。
  #[arg(long, default_value = "60s")]
  pub timeout: String,
  /// 按命令行顺序组装好的路径检查项（由命令行解析阶段填充）。
  #[arg(skip)]
  pub checks: Vec<VerifyPathCheck>,
}

#[derive(Debug)]
enum FlagToken {
  Path(String),
  Status(u16),
  Keyword(String),
}

/// 按命令行参数出现顺序把重复的 `--path` / `--status` / `--keyword` 组装为路径检查列表。
pub(crate) fn hydrate_checks(
  args: &mut VerifyArgs,
  matches: Option<&ArgMatches>,
) -> CliResult<()> {
  if args.path.is_empty() {
    if !args.status.is_empty() || !args.keyword.is_empty() {
      return Err(
        ApiError::invalid("--status 和 --keyword 必须配合 --path 使用")
          .with_hint(
            "例如 wharf verify app --path /health --status 200 --keyword ok",
          )
          .into(),
      );
    }
    args.checks.clear();
    return Ok(());
  }

  // 单条 `--path` 时不强求 `--status`/`--keyword` 相对位置，方便随手输入。
  if args.path.len() == 1
    && args.status.len() <= 1
    && args.keyword.len() <= 1
  {
    let check = VerifyPathCheck {
      path: args.path[0].clone(),
      status: args.status.first().copied(),
      keyword: args.keyword.first().cloned(),
      port: None,
    };
    validate_path_check(&check)?;
    args.checks = vec![check];
    return Ok(());
  }

  let Some(sub) = matches else {
    return Err(
      ApiError::invalid("缺少参数位置信息，无法匹配多条 --path 选项")
        .into(),
    );
  };

  let mut tokens: Vec<(usize, FlagToken)> = Vec::new();
  if let (Some(indices), Some(values)) =
    (sub.indices_of("path"), sub.get_many::<String>("path"))
  {
    for (idx, val) in indices.zip(values) {
      tokens.push((idx, FlagToken::Path(val.clone())));
    }
  }
  if let (Some(indices), Some(values)) =
    (sub.indices_of("status"), sub.get_many::<u16>("status"))
  {
    for (idx, val) in indices.zip(values) {
      tokens.push((idx, FlagToken::Status(*val)));
    }
  }
  if let (Some(indices), Some(values)) =
    (sub.indices_of("keyword"), sub.get_many::<String>("keyword"))
  {
    for (idx, val) in indices.zip(values) {
      tokens.push((idx, FlagToken::Keyword(val.clone())));
    }
  }
  tokens.sort_by_key(|(idx, _)| *idx);

  let mut checks: Vec<VerifyPathCheck> = Vec::new();
  for (_, token) in tokens {
    match token {
      FlagToken::Path(path) => checks.push(VerifyPathCheck {
        path,
        status: None,
        keyword: None,
        port: None,
      }),
      FlagToken::Status(code) => {
        let Some(current) = checks.last_mut() else {
          return Err(
            ApiError::invalid(
              "多条路径检查时，--status 必须写在对应的 --path 后面",
            )
            .with_hint(
              "例如 --path /health --status 200 --path /ready --status 204",
            )
            .into(),
          );
        };
        if current.status.is_some() {
          return Err(
            ApiError::invalid(format!(
              "路径 {} 不能重复指定 --status",
              current.path
            ))
            .into(),
          );
        }
        current.status = Some(code);
      }
      FlagToken::Keyword(kw) => {
        let Some(current) = checks.last_mut() else {
          return Err(
            ApiError::invalid(
              "多条路径检查时，--keyword 必须写在对应的 --path 后面",
            )
            .with_hint(
              "例如 --path /health --keyword ok --path /ready --status 200",
            )
            .into(),
          );
        };
        if current.keyword.is_some() {
          return Err(
            ApiError::invalid(format!(
              "路径 {} 不能重复指定 --keyword",
              current.path
            ))
            .into(),
          );
        }
        current.keyword = Some(kw);
      }
    }
  }

  if checks.len() > MAX_VERIFY_PATHS {
    return Err(
      ApiError::invalid(format!(
        "单次验收最多支持 {MAX_VERIFY_PATHS} 条路径检查"
      ))
      .into(),
    );
  }
  for check in &checks {
    validate_path_check(check)?;
  }
  args.checks = checks;
  Ok(())
}

pub(crate) fn parse_verify_timeout(raw: &str) -> CliResult<u64> {
  let dur =
    crate::wait::parse_timeout(raw).map_err(ApiError::invalid)?;
  let secs = dur.as_secs();
  if !(1..=MAX_VERIFY_TIMEOUT_SECS).contains(&secs) {
    return Err(
      ApiError::invalid(format!(
        "验收总超时须在 1 到 {MAX_VERIFY_TIMEOUT_SECS} 秒之间（当前 {raw}）"
      ))
      .into(),
    );
  }
  Ok(secs)
}

pub(crate) fn build_request(
  args: &VerifyArgs,
) -> CliResult<VerifyRequest> {
  let timeout_secs = parse_verify_timeout(&args.timeout)?;
  let req = VerifyRequest {
    target: args.target.trim().to_string(),
    checks: args.checks.clone(),
    timeout_secs: Some(timeout_secs),
  };
  validate_verify_request(&req)?;
  Ok(req)
}

/// 将 `wharf.toml` 中的 `[verify]` 转为 `VerifyRequest`。
pub(crate) fn build_up_verify_request(
  service: &str,
  spec: Option<&UpVerifySpec>,
) -> CliResult<VerifyRequest> {
  let target = match spec.and_then(|v| v.host.as_deref()) {
    Some(raw) => {
      let trimmed = raw.trim();
      validate_verify_request(&VerifyRequest {
        target: trimmed.to_string(),
        ..Default::default()
      })?;
      normalize_host(trimmed)
    }
    None => service.to_string(),
  };
  let timeout_secs = match spec.and_then(|v| v.timeout.as_deref()) {
    Some(raw) => parse_verify_timeout(raw)?,
    None => DEFAULT_VERIFY_TIMEOUT_SECS,
  };
  let mut checks = Vec::new();
  if let Some(v) = spec {
    if let Some(path) = &v.path {
      checks.push(VerifyPathCheck {
        path: path.clone(),
        status: v.status,
        keyword: v.keyword.clone(),
        port: v.port.clone(),
      });
    }
    for item in &v.paths {
      checks.push(VerifyPathCheck {
        path: item.path.clone(),
        status: item.status,
        keyword: item.keyword.clone(),
        port: item.port.clone().or_else(|| v.port.clone()),
      });
    }
  }
  let req = VerifyRequest {
    target,
    checks,
    timeout_secs: Some(timeout_secs),
  };
  validate_verify_request(&req)?;
  Ok(req)
}

/// 调用 `POST /api/verify`，支持总超时与 Ctrl-C 立即取消（断开 HTTP 连接后服务端自动取消 agent 探测）。
pub(crate) async fn execute_verify(
  c: &Client,
  req: &VerifyRequest,
) -> CliResult<VerifyReport> {
  let timeout_secs =
    req.timeout_secs.unwrap_or(DEFAULT_VERIFY_TIMEOUT_SECS);
  let http_timeout = Duration::from_secs(timeout_secs + 15);
  tokio::select! {
    biased;
    _ = tokio::signal::ctrl_c() => Err(
      ApiError::new(ErrorCode::Cancelled, "已取消发布验收").into()
    ),
    res = c.post_timeout("/api/verify", req, http_timeout) => res,
  }
}

pub(crate) async fn run(
  c: &Client,
  args: VerifyArgs,
  j: bool,
) -> CliResult<()> {
  let req = build_request(&args)?;
  let report = execute_verify(c, &req).await?;
  if !report.ok {
    let err = verify_failure_error(&report);
    if j {
      let mut value =
        serde_json::to_value(&report).map_err(anyhow::Error::from)?;
      value["error"] = json!(err);
      print::json(&value);
      return Err(CliError::Exit(1));
    }
    if print::is_quiet() {
      print::error(&err, false);
    } else {
      print_report(&report);
    }
    return Err(CliError::Exit(1));
  }
  if j {
    print::json(&report);
  } else if !print::is_quiet() {
    print_report(&report);
  }
  Ok(())
}

pub(crate) fn verify_failure_error(
  report: &VerifyReport,
) -> ApiError {
  let code = if report.timed_out {
    ErrorCode::Timeout
  } else {
    ErrorCode::InvalidInput
  };
  let message = if report.timed_out {
    format!(
      "发布验收超时（上限 {} 秒，{} 项失败）；未自动回滚",
      report.timeout_secs, report.summary.failed
    )
  } else if report.summary.failed > 0 {
    format!(
      "发布验收未通过（{} 项失败）；未自动回滚",
      report.summary.failed
    )
  } else {
    "发布验收未产生通过项（无法判断不能算通过）；未自动回滚".into()
  };
  let mut err = ApiError::new(code, message);
  let dns_or_cert = report.items.iter().any(|item| {
    item.status == VerifyItemStatus::Fail
      && (item.layer == "dns"
        || (item.layer == "https"
          && (item.detail.contains("证书")
            || wharf_api_types::gateway_http::tls_handshake_failed(
              &item.detail,
            ))))
  });
  let target_label =
    report.service.as_deref().unwrap_or(&report.target);
  if let Some(hint) = &report.rollback_hint {
    err = err.with_hint(hint.clone());
  } else if dns_or_cert {
    err = err.with_hint(format!(
      "新部署的 DNS 或 HTTPS 证书可能尚未生效，等待生效后重跑 wharf verify {target_label}"
    ));
  } else if report.rollback_command.is_some() {
    err = err.with_hint(
      "验收失败不会自动回滚；可先排查日志或执行建议命令回滚到上一个版本",
    );
  }
  if dns_or_cert {
    err = err.suggest(format!("wharf verify {target_label}"));
  }
  if let Some(cmd) = &report.rollback_command {
    err = err.suggest(cmd.clone());
  }
  if let Some(svc) = &report.service {
    err = err.suggest(format!("wharf service logs {svc}"));
    err = err.suggest(format!("wharf doctor --service {svc}"));
  } else {
    err = err.suggest(format!("wharf doctor {}", report.target));
  }
  err
}

pub(crate) fn print_report(report: &VerifyReport) {
  let state = if report.ok {
    "✓ 通过"
  } else if report.timed_out {
    "✗ 超时未通过"
  } else {
    "✗ 未通过"
  };
  println!(
    "发布验收：{}  {state}（通过 {} / 失败 {} / 跳过 {}，耗时 {} ms）",
    report.target,
    report.summary.passed,
    report.summary.failed,
    report.summary.skipped,
    report.elapsed_ms,
  );
  for item in &report.items {
    let mark = match item.status {
      VerifyItemStatus::Pass => "✓",
      VerifyItemStatus::Fail => "✗",
      VerifyItemStatus::Skip => "-",
    };
    let ms = item
      .elapsed_ms
      .map(|ms| format!(" ({ms} ms)"))
      .unwrap_or_default();
    println!(
      "  {mark} {:<10} {}  {}{ms}",
      item.layer, item.subject, item.detail
    );
  }
  if !report.ok {
    println!("\n验收未通过，未自动回滚。");
    if let Some(cmd) = &report.rollback_command {
      println!("如需回滚到上一个版本，可直接运行：\n  {cmd}");
    }
    if let Some(hint) = &report.rollback_hint {
      println!("提示：{hint}");
    }
  }
}

/// `wharf up --apply` 的执行与验收联合结果分类，确保“部署成功”与“验收失败”清晰区分。
pub(crate) enum UpVerifyOutcome {
  DeployFailed,
  Skipped,
  Report(VerifyReport),
  Errored(ApiError),
}

/// 将 `wharf up --apply` 的计划、执行记录和验收结果组装为稳定输出与退出码：
/// - 部署失败：退出码 4，`deploy_succeeded = false`，不执行验收；
/// - 部署成功 + 跳过验收 / 验收通过：退出码 0，`deploy_succeeded = true`；
/// - 部署成功 + 验收失败/异常：退出码 1，`deploy_succeeded = true`，不自动回滚并给出回滚命令。
pub(crate) fn build_up_outcome(
  plan: Plan,
  run: Run,
  up: UpContext,
  outcome: UpVerifyOutcome,
) -> (UpRun, i32) {
  let service = up.service.clone();
  let run_id = run.run_id.clone();
  let deploy_succeeded = run.status == RunStatus::Succeeded;
  match outcome {
    UpVerifyOutcome::DeployFailed => (
      UpRun {
        plan,
        run,
        up,
        deploy_succeeded: false,
        verify_skipped: false,
        verify: None,
        error: None,
      },
      4,
    ),
    UpVerifyOutcome::Skipped => (
      UpRun {
        plan,
        run,
        up,
        deploy_succeeded,
        verify_skipped: true,
        verify: None,
        error: None,
      },
      0,
    ),
    UpVerifyOutcome::Report(report) if report.ok => (
      UpRun {
        plan,
        run,
        up,
        deploy_succeeded: true,
        verify_skipped: false,
        verify: Some(report),
        error: None,
      },
      0,
    ),
    UpVerifyOutcome::Report(report) => {
      let mut err = verify_failure_error(&report);
      err.message = if report.timed_out {
        format!(
          "部署已成功（{run_id}），但发布验收超时（上限 {} 秒，{} 项失败）；未自动回滚",
          report.timeout_secs, report.summary.failed
        )
      } else {
        format!(
          "部署已成功（{run_id}），但发布验收未通过（{} 项失败）；未自动回滚",
          report.summary.failed
        )
      };
      (
        UpRun {
          plan,
          run,
          up,
          deploy_succeeded: true,
          verify_skipped: false,
          verify: Some(report),
          error: Some(err),
        },
        1,
      )
    }
    UpVerifyOutcome::Errored(inner) => {
      let mut err = ApiError::new(
        inner.code,
        format!(
          "部署已成功（{run_id}），但发布验收未能完成（{}）；未自动回滚",
          inner.message
        ),
      )
      .with_hint(
        inner
          .hint
          .unwrap_or_else(|| "部署已完成且未自动回滚，可重试验收或按建议命令回滚".into()),
      )
      .suggest(format!("wharf verify {service}"))
      .suggest(format!("wharf service rollback {service} --apply"))
      .suggest(format!("wharf service logs {service}"));
      for s in inner.suggest {
        if !err.suggest.contains(&s) {
          err.suggest.push(s);
        }
      }
      (
        UpRun {
          plan,
          run,
          up,
          deploy_succeeded: true,
          verify_skipped: false,
          verify: None,
          error: Some(err),
        },
        1,
      )
    }
  }
}
