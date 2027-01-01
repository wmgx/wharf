use chrono::Utc;
use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Plan, Run, RunStatus},
  verify::{
    VerifyItem, VerifyItemStatus, VerifyPathCheck, VerifyReport,
    VerifySummary, VerifyTargetKind,
  },
};

use super::{
  UpVerifyOutcome, VerifyArgs, build_request, build_up_outcome,
  build_up_verify_request, hydrate_checks,
};
use crate::{
  Command, command_paths,
  commands::up::{
    UpContext,
    manifest::{MANIFEST_FILE, parse_and_validate_manifest},
  },
};

fn parse_verify(argv: &[&str]) -> Result<VerifyArgs, String> {
  let app = command_paths::app();
  let (mut cli, matches) =
    command_paths::parse(&app, argv).map_err(|e| e.to_string())?;
  let Command::Verify(ref mut args) = cli.command else {
    return Err("未解析为 verify 命令".into());
  };
  hydrate_checks(args, matches.subcommand_matches("verify"))
    .map_err(|e| format!("{e:?}"))?;
  Ok(args.clone())
}

#[test]
fn parses_repeated_path_status_keyword_groups_in_order() {
  let args = parse_verify(&[
    "wharf",
    "verify",
    "demo-api",
    "--path",
    "/health",
    "--status",
    "200",
    "--keyword",
    "ok",
    "--path",
    "/ready",
    "--status",
    "204",
    "--path",
    "/metrics",
    "--keyword",
    "up",
    "--timeout",
    "90s",
  ])
  .unwrap();
  let req = build_request(&args).unwrap();
  assert_eq!(req.target, "demo-api");
  assert_eq!(req.timeout_secs, Some(90));
  assert_eq!(
    req.checks,
    vec![
      VerifyPathCheck {
        path: "/health".into(),
        status: Some(200),
        keyword: Some("ok".into()),
        port: None,
      },
      VerifyPathCheck {
        path: "/ready".into(),
        status: Some(204),
        keyword: None,
        port: None,
      },
      VerifyPathCheck {
        path: "/metrics".into(),
        status: None,
        keyword: Some("up".into()),
        port: None,
      },
    ]
  );

  // 单条路径时顺序宽松。
  let single = parse_verify(&[
    "wharf",
    "verify",
    "app.example.test",
    "--status",
    "200",
    "--keyword",
    "ok",
    "--path",
    "/health",
  ])
  .unwrap();
  assert_eq!(single.checks.len(), 1);
  assert_eq!(single.checks[0].path, "/health");
  assert_eq!(single.checks[0].status, Some(200));
  assert_eq!(single.checks[0].keyword.as_deref(), Some("ok"));

  // 无 --path 单独传 --status / --keyword 拒绝；多条路径时孤立或重复 --status 拒绝。
  assert!(
    parse_verify(&["wharf", "verify", "demo", "--status", "200"])
      .is_err()
  );
  assert!(
    parse_verify(&[
      "wharf", "verify", "demo", "--status", "200", "--path", "/a",
      "--path", "/b",
    ])
    .is_err()
  );
  assert!(
    parse_verify(&[
      "wharf", "verify", "demo", "--path", "/a", "--status", "200",
      "--status", "201",
    ])
    .is_err()
  );
}

#[test]
fn parses_and_validates_verify_section_in_wharf_toml() {
  let tmp = tempfile::tempdir().unwrap();
  let path = tmp.path().join(MANIFEST_FILE);
  let valid = r#"
name = "demo-api"
server = "s1"

[[ports]]
name = "http"
container = 8080

[[routes]]
hostname = "demo.example.test"
port = "http"

[verify]
timeout = "45s"
host = "demo.example.test"
path = "/health"
status = 200
keyword = "ok"

[[verify.paths]]
path = "/ready"
status = 204
"#;
  let manifest =
    parse_and_validate_manifest(&path, tmp.path(), valid).unwrap();
  let req =
    build_up_verify_request("demo-api", manifest.verify.as_ref())
      .unwrap();
  assert_eq!(req.target, "demo.example.test");
  assert_eq!(req.timeout_secs, Some(45));
  assert_eq!(req.checks.len(), 2);
  assert_eq!(req.checks[0].path, "/health");
  assert_eq!(req.checks[0].status, Some(200));
  assert_eq!(req.checks[0].keyword.as_deref(), Some("ok"));
  assert_eq!(req.checks[1].path, "/ready");
  assert_eq!(req.checks[1].status, Some(204));

  // 非法域名（含协议）、非法路径、越界状态码、未知字段在部署前即一次报全。
  let invalid = r#"
name = "demo-api"
[verify]
host = "https://demo.example.test"
timeout = "999s"
path = "//evil.example.test/steal"
status = 999
unknown_opt = true
"#;
  let err = parse_and_validate_manifest(&path, tmp.path(), invalid)
    .unwrap_err();
  let crate::client::CliError::Api(api) = err else {
    panic!("expected api error");
  };
  assert!(api.message.contains("verify.unknown_opt"));
  assert!(api.message.contains("verify.host"));
  assert!(api.message.contains("verify.timeout"));
  assert!(api.message.contains("verify.path"));
}

fn sample_plan() -> Plan {
  serde_json::from_value(json!({
    "plan_id": "p_test",
    "status": "pending",
    "created_at": "2027-01-02T00:00:00Z",
    "expires_at": "2027-01-02T01:00:00Z",
    "base_versions": {},
    "items": [],
    "needs_confirm": []
  }))
  .unwrap()
}

fn sample_run(status: RunStatus) -> Run {
  Run {
    actor: None,
    retry_of: None,
    run_id: "r_test".into(),
    plan_id: "p_test".into(),
    status,
    started_at: Utc::now(),
    finished_at: Some(Utc::now()),
    steps: vec![],
  }
}

fn sample_up_ctx() -> UpContext {
  UpContext {
    service: "demo-api".into(),
    manifest: "/tmp/demo/wharf.toml".into(),
    source_sha256: "a".repeat(64),
    detected: json!({}),
    source_switch: None,
    cleared: vec![],
    preserved: vec![],
    unlisted_routes: vec![],
  }
}

#[test]
fn wharf_up_distinguishes_deploy_success_from_verify_failure_and_deploy_failure()
 {
  // 1. 部署失败：退出码 4，deploy_succeeded = false，无 verify 字段。
  let (deploy_fail, code) = build_up_outcome(
    sample_plan(),
    sample_run(RunStatus::Failed),
    sample_up_ctx(),
    UpVerifyOutcome::DeployFailed,
  );
  assert_eq!(code, 4);
  assert!(!deploy_fail.deploy_succeeded);
  assert!(deploy_fail.verify.is_none());

  // 2. 部署成功 + --no-verify：退出码 0，deploy_succeeded = true，verify_skipped = true。
  let (skipped, code) = build_up_outcome(
    sample_plan(),
    sample_run(RunStatus::Succeeded),
    sample_up_ctx(),
    UpVerifyOutcome::Skipped,
  );
  assert_eq!(code, 0);
  assert!(skipped.deploy_succeeded);
  assert!(skipped.verify_skipped);
  assert!(skipped.verify.is_none());

  // 3. 部署成功 + 验收失败：退出码 1（区别于部署失败 4），deploy_succeeded = true，
  //    run.status = succeeded，verify.ok = false，且给出可直接运行的回滚命令。
  let failed_report = VerifyReport {
    ok: false,
    target: "demo-api".into(),
    target_kind: VerifyTargetKind::Service,
    service: Some("demo-api".into()),
    routes: vec!["demo.example.test".into()],
    checked_at: Utc::now(),
    elapsed_ms: 120,
    timeout_secs: 60,
    timed_out: false,
    summary: VerifySummary {
      passed: 4,
      failed: 1,
      skipped: 0,
    },
    items: vec![VerifyItem {
      layer: "path".into(),
      subject: "https://demo.example.test/health".into(),
      status: VerifyItemStatus::Fail,
      detail: "HTTP 200，但应答里没有“ok”".into(),
      elapsed_ms: Some(25),
    }],
    rollback_command: Some(
      "wharf service rollback demo-api --to 11 --apply".into(),
    ),
    rollback_hint: None,
  };
  let (verify_fail, code) = build_up_outcome(
    sample_plan(),
    sample_run(RunStatus::Succeeded),
    sample_up_ctx(),
    UpVerifyOutcome::Report(failed_report),
  );
  assert_eq!(code, 1);
  assert!(verify_fail.deploy_succeeded);
  assert_eq!(verify_fail.run.status, RunStatus::Succeeded);
  assert!(!verify_fail.verify.as_ref().unwrap().ok);
  let err = verify_fail.error.as_ref().unwrap();
  assert!(err.message.contains("部署已成功"));
  assert!(err.message.contains("发布验收未通过"));
  assert!(err.message.contains("未自动回滚"));
  assert!(err.suggest.iter().any(|cmd| {
    cmd == "wharf service rollback demo-api --to 11 --apply"
  }));

  // 4. 部署成功 + 验收超时/中断：同样区分部署成功与验收未完成，不自动回滚。
  let (verify_err, code) = build_up_outcome(
    sample_plan(),
    sample_run(RunStatus::Succeeded),
    sample_up_ctx(),
    UpVerifyOutcome::Errored(ApiError::new(
      ErrorCode::Timeout,
      "请求超时",
    )),
  );
  assert_eq!(code, 1);
  assert!(verify_err.deploy_succeeded);
  assert_eq!(verify_err.run.status, RunStatus::Succeeded);
  let err = verify_err.error.as_ref().unwrap();
  assert_eq!(err.code, ErrorCode::Timeout);
  assert!(err.message.contains("部署已成功"));
  assert!(
    err.suggest.iter().any(|cmd| {
      cmd == "wharf service rollback demo-api --apply"
    })
  );

  // 5. CLI --no-verify 只能和 --apply 一起用，与 --init 互斥。
  let app = command_paths::app();
  assert!(
    command_paths::parse(
      &app,
      &["wharf", "up", "--apply", "--no-verify"]
    )
    .is_ok()
  );
  assert!(
    command_paths::parse(&app, &["wharf", "up", "--no-verify"])
      .is_err()
  );
  assert!(
    command_paths::parse(
      &app,
      &["wharf", "up", "--init", "--no-verify"]
    )
    .is_err()
  );
}
