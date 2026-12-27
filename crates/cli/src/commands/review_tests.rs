use super::*;
use crate::command_paths;
use tokio::{
  io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
  net::TcpListener,
};

#[tokio::test]
async fn fixture_cli() {
  let Ok(endpoint) = std::env::var("WHARF_FIXTURE_CLI_ENDPOINT")
  else {
    return;
  };
  let args = std::env::var("WHARF_FIXTURE_CLI_ARGS").unwrap();
  let args: Vec<String> = serde_json::from_str(&args).unwrap();
  let argv: Vec<_> = std::iter::once("wharf")
    .chain(args.iter().map(String::as_str))
    .collect();
  let app = command_paths::app();
  let (cli, matches) = command_paths::parse(&app, &argv).unwrap();
  assert!(!cli.quiet || crate::quiet_supported(&app, &matches));
  let client = Client::test_endpoint(endpoint);
  print::set_quiet(cli.quiet);
  println!("WHARF_FIXTURE_STDOUT");
  if let Some(fields) = &cli.fields {
    print::set_fields(fields);
  }
  let code = match dispatch(
    &client,
    cli.command,
    cli.json || cli.fields.is_some(),
  )
  .await
  {
    Ok(()) => 0,
    Err(CliError::Exit(code)) => code,
    Err(CliError::Api(error)) => {
      print::error(&error, cli.json);
      error.code.exit_code()
    }
  };
  std::process::exit(code);
}

async fn run_fixture(
  args: &[&str],
  replies: Vec<(&'static str, Value)>,
) -> (i32, Value) {
  let (code, value, _) = fixture_requests(args, replies).await;
  (code, value)
}

async fn fixture_requests(
  args: &[&str],
  replies: Vec<(&'static str, Value)>,
) -> (i32, Value, Vec<Value>) {
  let (code, stdout, stderr, requests) =
    fixture_output(args, replies).await;
  let json =
    &stdout[stdout.find(['{', '[']).unwrap_or(stdout.len())..];
  let value = serde_json::from_str(json).unwrap_or_else(|error| {
    panic!("{error}: {stdout:?}, stderr={stderr:?}")
  });
  (code, value, requests)
}

async fn fixture_output(
  args: &[&str],
  replies: Vec<(&'static str, Value)>,
) -> (i32, String, String, Vec<Value>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let endpoint = format!("http://{}", listener.local_addr().unwrap());
  let server = async move {
    let mut requests = Vec::new();
    for (expected, body) in replies {
      let (socket, _) = listener.accept().await.unwrap();
      let mut socket = BufReader::new(socket);
      let mut line = String::new();
      socket.read_line(&mut line).await.unwrap();
      assert!(
        line.starts_with(expected),
        "{line:?} 应匹配 {expected:?}"
      );
      let mut len = 0;
      loop {
        line.clear();
        assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
        if line == "\r\n" {
          break;
        }
        if let Some(value) =
          line.to_ascii_lowercase().strip_prefix("content-length:")
        {
          len = value.trim().parse().unwrap();
        }
      }
      let mut request = vec![0; len];
      socket.read_exact(&mut request).await.unwrap();
      if !request.is_empty() {
        requests.push(serde_json::from_slice(&request).unwrap());
      }
      let status = match body["code"].as_str() {
        Some("ConfirmRequired" | "PlanStale") => "409 Conflict",
        _ => "200 OK",
      };
      let body = body.to_string();
      let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
      );
      socket.write_all(response.as_bytes()).await.unwrap();
    }
    requests
  };
  let mut child =
    tokio::process::Command::new(std::env::current_exe().unwrap());
  child
    .args([
      "--exact",
      "commands::review_tests::fixture_cli",
      "--nocapture",
    ])
    // 子进程仍由测试运行器启动，给 CLI 的 dispatch future 留出主线程大小的栈。
    .env("RUST_MIN_STACK", "8388608")
    .env("WHARF_FIXTURE_CLI_ENDPOINT", endpoint)
    .env("WHARF_FIXTURE_CLI_ARGS", json!(args).to_string())
    .kill_on_drop(true);
  if args.starts_with(&["secret", "rotate"]) {
    let input = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(input.path(), "fixture-value\n").unwrap();
    child.stdin(input.reopen().unwrap());
  }
  let (output, requests) =
    tokio::time::timeout(Duration::from_secs(10), async {
      let output = child.output();
      tokio::pin!(output, server);
      tokio::select! {
        biased;
        requests = &mut server => (output.await, requests),
        result = &mut output => {
          let result = result.unwrap();
          panic!(
            "CLI 在收到全部响应前退出（{}），stdout={:?}，stderr={:?}",
            result.status,
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr),
          );
        }
      }
    })
    .await
    .unwrap();
  let output = output.unwrap();
  let stdout = String::from_utf8(output.stdout).unwrap();
  let (_, stdout) = stdout
    .split_once("WHARF_FIXTURE_STDOUT\n")
    .unwrap_or_else(|| {
      panic!(
        "CLI 未执行分发：{stdout:?}, stderr={:?}",
        String::from_utf8_lossy(&output.stderr)
      )
    });
  (
    output.status.code().unwrap(),
    stdout.to_owned(),
    String::from_utf8(output.stderr).unwrap(),
    requests,
  )
}

fn service_view() -> Value {
  json!({
    "name": "app", "note": "公开备注\nwharf-enc:v1:fixture",
    "host_ports": {}, "addresses": {}, "version": 1, "data": [],
    "spec": {"server": "s1", "source": {"image": "nginx"},
      "files": [{"path": "/etc/app.conf", "content": "fixture"}]}
  })
}

fn plan_response() -> Value {
  json!({
    "plan_id": "p_fixture", "status": "pending", "base_versions": {},
    "created_at": "2026-11-28T00:00:00Z", "expires_at": "2026-11-28T00:05:00Z",
    "items": [{"id": 1, "address": "service/app", "layer": "config",
      "action": "update", "reason": "更新服务"}]
  })
}

fn run_response(status: &str) -> Value {
  json!({
    "run_id": "r_fixture", "plan_id": "p_fixture", "status": status,
    "started_at": "2026-11-28T00:00:00Z", "steps": []
  })
}

#[tokio::test]
async fn task_action_json() {
  let time = "2026-11-28T00:00:00Z";
  let spec = json!({
    "server":"s1", "schedule":"", "timeout_secs":30,
    "kind":"action", "service":"app", "action":"quota",
    "args":{"id":["[[USER_ID]]","[[var:SECOND]]"]},
    "notify_fields":["remaining"]
  });
  let task = json!({
    "name":"usage", "spec":spec, "action_effect":"read", "updated_at":time
  });
  let path = "GET /api/tasks/usage ";
  let put = "PUT /api/tasks/usage ";
  let (code, added, req) = fixture_requests(
    &[
      "ops",
      "task",
      "add",
      "usage",
      "--action",
      "app/quota",
      "--arg",
      "id=[[USER_ID]]",
      "--arg",
      "id=[[var:SECOND]]",
      "--notify-field",
      "remaining",
      "--json",
    ],
    vec![(path, Value::Null), (put, spec.clone())],
  )
  .await;
  assert_eq!(code, 0);
  assert_eq!(added["kind"], "action");
  assert_eq!(req[0]["args"], spec["args"]);
  assert_eq!(req[0]["notify_fields"], spec["notify_fields"]);
  assert_eq!(req[0]["timeout_secs"], 30);
  let mut edited = spec.clone();
  edited["args"] = json!({"id":"[[USER_ID]]"});
  edited.as_object_mut().unwrap().remove("notify_fields");
  let (code, result, req) = fixture_requests(
    &[
      "ops",
      "task",
      "set",
      "usage",
      "--clear-args",
      "--arg",
      "id=[[USER_ID]]",
      "--clear-notify-fields",
      "--json",
    ],
    vec![(path, task.clone()), (put, edited.clone())],
  )
  .await;
  assert_eq!(code, 0);
  assert_eq!(result["args"], edited["args"]);
  assert_eq!(req[0]["args"], edited["args"]);
  assert!(req[0].get("notify_fields").is_none());
  let (_, list) = run_fixture(
    &["ops", "task", "ls", "--json"],
    vec![("GET /api/tasks ", json!([task]))],
  )
  .await;
  let (_, shown) = run_fixture(
    &["ops", "task", "show", "usage", "--json"],
    vec![(path, task)],
  )
  .await;
  assert_eq!(shown["action_effect"], "read");
  assert_eq!(list[0], shown);
  let run = json!({
    "task":"usage", "id":1, "status":"succeeded", "trigger":"manual",
    "started_at":time, "output":"状态：成功"
  });
  let (code, done) = run_fixture(
    &["ops", "task", "run", "usage", "--json"],
    vec![
      ("POST /api/tasks/usage/run ", json!({"id":1})),
      ("GET /api/tasks/usage/runs/1 ", run.clone()),
    ],
  )
  .await;
  assert_eq!(code, 0);
  let (_, logs) = run_fixture(
    &["ops", "task", "logs", "usage", "--json"],
    vec![("GET /api/tasks/usage/runs?limit=10 ", json!([run]))],
  )
  .await;
  assert_eq!(done, run);
  assert_eq!(logs[0], done);
}

#[tokio::test]
async fn e2e_auto_update_invocation_applies_plan() {
  let line = include_str!("../../../../scripts/e2e.sh")
    .lines()
    .find(|line| line.starts_with("wharf service auto-update app "))
    .unwrap();
  let args = line
    .split_whitespace()
    .skip(1)
    .chain(["--json"])
    .collect::<Vec<_>>();
  let (code, value) = run_fixture(
    &args,
    vec![
      ("GET /api/services/app ", service_view()),
      ("POST /api/plan ", plan_response()),
      ("POST /api/apply ", json!({"run_id": "r_fixture"})),
      ("GET /api/runs/r_fixture ", run_response("succeeded")),
    ],
  )
  .await;
  assert_eq!(code, 0);
  assert_eq!(value["run"]["status"], "succeeded");
}

#[tokio::test]
async fn read_only_views_strip_legacy_sealed_notes() {
  let server = json!({
    "name": "s1", "settings": {}, "joined": true, "online": true,
    "version": 1, "note": "公开备注\nwharf-enc:v1:fixture"
  });
  let route = json!({
    "id": "app.example.test", "url": "https://app.example.test", "version": 1,
    "spec": {"hostname": "app.example.test", "service": "app"},
    "note": "公开备注\nwharf-enc:v1:fixture"
  });
  for (args, request, body, list) in [
    (
      &["server", "list"][..],
      "GET /api/servers ",
      json!([server]),
      true,
    ),
    (
      &["service", "list"][..],
      "GET /api/services ",
      json!([service_view()]),
      true,
    ),
    (
      &["service", "deploy", "app"][..],
      "GET /api/services/app ",
      service_view(),
      false,
    ),
    (
      &["route", "add", "app.example.test"][..],
      "GET /api/routes ",
      json!([route]),
      false,
    ),
  ] {
    let args = [args, &["--json"]].concat();
    let (code, value) =
      run_fixture(&args, vec![(request, body)]).await;
    assert_eq!(code, 0, "{args:?}: {value}");
    let view = if list { &value[0] } else { &value };
    assert_eq!(view["note"], "公开备注", "{args:?}");
    assert_eq!(view["has_sealed_note"], true, "{args:?}");
  }
}

#[tokio::test]
async fn upgrade_partial_failure_prints_one_json_and_exits_four() {
  let (code, value) = run_fixture(
    &["upgrade", "--json"],
    vec![
      ("POST /api/servers/upgrade ", json!({})),
      ("GET /api/version ", json!({"build": "fixture"})),
      (
        "POST /api/upgrade ",
        json!({"image": "fixture", "started": false}),
      ),
      ("GET /api/servers ", json!([])),
      ("POST /api/servers/upgrade ", json!({"run_id": "r_fixture"})),
      ("GET /api/runs/r_fixture ", run_response("failed")),
    ],
  )
  .await;
  assert_eq!(code, 4);
  assert_eq!(value["post_agents"]["status"], "failed");
  assert_eq!(value["error"]["code"], "AgentFailed");
}

#[tokio::test]
async fn read_only_config_rejects_plan_flags() {
  let gateway = json!({
    "name": "edge", "routes": [], "version": 1,
    "spec": {"server": "s1", "kind": "caddy"}
  });
  for (args, request, body) in [
    (
      &["service", "update-ignore", "app"][..],
      "GET /api/services/app ",
      service_view(),
    ),
    (
      &["service", "file", "app"][..],
      "GET /api/services/app ",
      service_view(),
    ),
    (
      &["service", "file", "app", "/etc/app.conf"][..],
      "GET /api/services/app ",
      service_view(),
    ),
    (
      &["service", "log-alert", "app"][..],
      "GET /api/services/app ",
      service_view(),
    ),
    (
      &["gateway", "trusted-proxies", "edge"][..],
      "GET /api/gateways/edge ",
      gateway.clone(),
    ),
    (
      &["gateway", "timeouts", "edge"][..],
      "GET /api/gateways/edge ",
      gateway,
    ),
  ] {
    for flags in [
      &["--apply"][..],
      &["--note", "fixture"],
      &["--confirm", "service/app"],
    ] {
      let args = [args, flags, &["--json"]].concat();
      let (code, value) =
        run_fixture(&args, vec![(request, body.clone())]).await;
      assert_eq!(code, 1, "{args:?}: {value}");
      assert_eq!(value["code"], "InvalidInput", "{args:?}");
      assert_eq!(
        value["message"], "没有指定要修改的配置项",
        "{args:?}"
      );
    }
  }
}

#[tokio::test]
async fn deploy_plan_and_apply_omit_dockerfile_from_detection() {
  let directory = tempfile::tempdir().unwrap();
  std::fs::write(directory.path().join("app.py"), "print('hi')")
    .unwrap();
  for apply in [false, true] {
    let mut args = vec![
      "deploy",
      directory.path().to_str().unwrap(),
      "--name",
      "app",
      "--json",
    ];
    let mut replies = vec![
      ("GET /api/services/app ", service_view()),
      ("GET /api/uploads/", json!({"exists": true})),
      ("POST /api/plan ", plan_response()),
    ];
    if apply {
      args.push("--apply");
      replies.extend([
        ("POST /api/apply ", json!({"run_id": "r_fixture"})),
        ("GET /api/runs/r_fixture ", run_response("succeeded")),
      ]);
    }
    let (code, value) = run_fixture(&args, replies).await;
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["detected"]["language"], "python");
    assert!(value["detected"].get("dockerfile").is_none());
  }
}

#[tokio::test]
async fn service_deploy_removes_env_before_adding_and_replaces_ports()
{
  let mut service = service_view();
  service["spec"]["env"] = json!({"FOO": "old", "KEEP": "yes"});
  service["spec"]["ports"] =
    json!([{"name": "http", "container": 80}]);
  service["spec"]["port_checks"] = json!({"http": {"kind": "off"}});
  let (code, _, requests) = fixture_requests(
    &[
      "service",
      "deploy",
      "app",
      "--rm-env",
      "FOO",
      "--add-env",
      "FOO=new",
      "--port",
      "metrics=9090",
      "--json",
    ],
    vec![
      ("GET /api/services/app ", service),
      ("POST /api/plan ", plan_response()),
    ],
  )
  .await;
  assert_eq!(code, 0);
  let spec = &requests[0]["changes"][0]["spec"];
  assert_eq!(spec["env"], json!({"FOO": "new", "KEEP": "yes"}));
  assert_eq!(spec["ports"].as_array().unwrap().len(), 1);
  assert_eq!(spec["ports"][0]["name"], "metrics");
  assert!(spec["port_checks"].get("http").is_none());
}

#[tokio::test]
async fn incremental_flags_prepare_changes_without_a_mode_or_replacement()
 {
  let mut service = service_view();
  service["spec"]["ports"] =
    json!([{"name": "http", "container": 80}]);
  let (code, _, requests) = fixture_requests(
    &[
      "service",
      "deploy",
      "app",
      "--add-port",
      "metrics=9090",
      "--json",
    ],
    vec![
      ("GET /api/services/app ", service),
      ("POST /api/plan ", plan_response()),
    ],
  )
  .await;
  assert_eq!(code, 0);
  assert_eq!(
    requests[0]["changes"][0]["spec"]["ports"]
      .as_array()
      .unwrap()
      .len(),
    2
  );

  let route = json!({
    "id": "app.example.test", "url": "https://app.example.test", "version": 1,
    "spec": {"hostname": "app.example.test", "service": "app",
      "sso": {"mode":"gate", "skip_paths":["/health"]}}
  });
  let (code, _, requests) = fixture_requests(
    &[
      "route",
      "sso",
      "app.example.test",
      "--add-skip",
      "/ready",
      "--json",
    ],
    vec![
      ("GET /api/routes ", json!([route])),
      ("POST /api/plan ", plan_response()),
    ],
  )
  .await;
  assert_eq!(code, 0);
  assert_eq!(
    requests[0]["changes"][0]["spec"]["sso"]["skip_paths"],
    json!(["/health", "/ready"])
  );
}

#[tokio::test]
async fn exec_fields_keeps_single_document_and_remote_exit_code() {
  let response = json!({
    "exit_code": 2, "stdout": "fixture-out", "stderr": "fixture-err",
    "truncated": false, "duration_ms": 1, "output_bytes": 22
  });
  for prefix in [&["exec"][..], &["server", "exec"][..]] {
    let args: Vec<_> = prefix
      .iter()
      .copied()
      .chain(["s1", "--fields", "stdout", "--", "exit 2"])
      .collect();
    let (code, value) = run_fixture(
      &args,
      vec![("POST /api/servers/s1/exec ", response.clone())],
    )
    .await;
    assert_eq!(code, 2);
    assert_eq!(value, json!({"stdout": "fixture-out"}));
  }
}

#[tokio::test]
async fn task_set_dry_run_without_edits_rejects_before_fetching() {
  let (code, value) = run_fixture(
    &["task", "set", "fixture", "--dry-run", "--json"],
    vec![],
  )
  .await;
  assert_eq!(code, 1);
  assert_eq!(value["code"], "InvalidInput");
}

#[tokio::test]
async fn bundle_import_preview_uses_text_unless_json_is_requested() {
  let dir = tempfile::tempdir().unwrap();
  let bundle = dir.path().join("bundle.enc");
  let passphrase = dir.path().join("passphrase");
  std::fs::write(
    &bundle,
    json!({
      "format": "wharf-bundle", "version": 1, "cipher": "fixture",
      "kdf": {"m_kib": 0, "t": 0, "p": 0, "salt": ""},
      "nonce": "", "ciphertext": ""
    })
    .to_string(),
  )
  .unwrap();
  std::fs::write(&passphrase, "fixture-passphrase").unwrap();
  let preview = json!({
    "services": ["app"], "routes": [], "secrets": {"create": ["APP_PASS"], "conflicts": [], "update": [], "skip": []},
    "missing_servers": ["s2"], "missing_gateways": [], "warnings": [], "hint": "加 --plan-only"
  });
  let replies =
    || vec![("POST /api/import/bundle ", preview.clone())];
  let mut args = vec![
    "import",
    bundle.to_str().unwrap(),
    "--passphrase-file",
    passphrase.to_str().unwrap(),
  ];
  let (code, output, _, _) = fixture_output(&args, replies()).await;
  assert_eq!(code, 0);
  assert!(
    output.lines().any(|line| line.starts_with("服务 1 个")),
    "{output}"
  );
  assert!(output.contains("APP_PASS") && output.contains("s2"));
  args.push("--json");
  let (code, output) = run_fixture(&args, replies()).await;
  assert_eq!(code, 0);
  assert_eq!(output, preview);
}

#[tokio::test]
async fn env_sync_preflights_confirmation_before_import() {
  let file = tempfile::NamedTempFile::new().unwrap();
  std::fs::write(file.path(), "API_KEY=fixture-sensitive").unwrap();
  let mut plan = plan_response();
  plan["needs_confirm"] = json!(["service/app"]);
  plan["items"][0]["impacts"] = json!(["public"]);
  let (code, body, requests) = fixture_requests(
    &[
      "service",
      "env",
      "sync",
      "app",
      file.path().to_str().unwrap(),
      "--apply",
      "--json",
    ],
    vec![
      ("GET /api/services/app ", service_view()),
      ("GET /api/secrets ", json!([])),
      ("POST /api/plan?preview_secrets=", plan),
    ],
  )
  .await;
  assert_eq!(code, 2);
  assert_eq!(body["code"], "ConfirmRequired");
  assert_eq!(
    body["details"]["needs_confirm"],
    json!(["service/app"])
  );
  assert!(
    body["hint"]
      .as_str()
      .unwrap()
      .contains("--confirm service/app")
  );
  assert_eq!(requests.len(), 1);
  assert!(!requests[0].to_string().contains("fixture-sensitive"));
}

#[tokio::test]
async fn env_sync_brief_masks_logs_and_preserves_machine_output() {
  let file = tempfile::NamedTempFile::new().unwrap();
  std::fs::write(
    file.path(),
    "DEBUG=1\nPORT=80\nAPI_KEY=fixture-sensitive",
  )
  .unwrap();
  let mut plan = plan_response();
  plan["plan_id"] = json!("p_180");
  let mut run = run_response("succeeded");
  run["plan_id"] = json!("p_180");
  run["run_id"] = json!("r_801");
  run["steps"] = json!([
    {"items":[1],"title":"应用","status":"done","log":["fixture-sensitive", "2", "3", "4", "5", "6"]},
    {"items":[1],"title":"验证","status":"done","log":["fixture-sensitive DEBUG=1 PORT=80"]}
  ]);
  let (code, body) = run_fixture(
    &[
      "service",
      "env",
      "sync",
      "app",
      file.path().to_str().unwrap(),
      "--apply",
      "--plain",
      "API_KEY",
      "--brief",
      "--json",
    ],
    vec![
      ("GET /api/services/app ", service_view()),
      ("GET /api/secrets ", json!([])),
      ("POST /api/plan?brief=1 ", plan),
      ("POST /api/apply ", json!({"run_id":"r_801"})),
      ("GET /api/runs/r_801 ", run),
    ],
  )
  .await;
  assert_eq!(code, 0);
  assert_eq!(body["plan"]["plan_id"], "p_180");
  assert_eq!(body["run"]["run_id"], "r_801");
  assert_eq!(body["run"]["status"], "succeeded");
  assert_eq!(
    body["run"]["steps"][0]["log"],
    json!(["<omitted 6 lines>"])
  );
  assert_eq!(
    body["run"]["steps"][1]["log"],
    json!(["*** DEBUG=1 PORT=80"])
  );
}

#[tokio::test]
async fn artifact_download_returns_manifest_fields() {
  let dir = tempfile::tempdir().unwrap();
  let file = dir.path().join("report.txt");
  let artifacts =
    json!([{"path":"report.txt","size":3,"sha256":"fixture"}]);
  let (code, body) = run_fixture(
    &["task", "artifacts", "fixture", "--get", "report.txt", "-o", file.to_str().unwrap(), "--fields", "artifacts"],
    vec![
      ("GET /api/tasks/fixture/artifacts ", json!({
        "task":"fixture","run_id":1,"started_at":"2026-11-28T00:00:00Z",
        "status":"succeeded","total_bytes":3,"artifacts":artifacts,
      })),
      ("GET /api/tasks/fixture/runs/1/artifacts/download?path=report.txt ", json!(123)),
    ],
  ).await;
  assert_eq!(code, 0);
  assert_eq!(body["artifacts"], artifacts);
  assert_eq!(std::fs::read(file).unwrap(), b"123");
}

#[tokio::test]
async fn quiet_secret_rotation_finishes_apply_or_exits_silently() {
  for (action, endpoint, status, exit) in [
    (
      "rotate",
      "POST /api/secrets/KEY/rotate ",
      Some("succeeded"),
      0,
    ),
    (
      "rollback",
      "POST /api/secrets/KEY/rollback ",
      Some("failed"),
      4,
    ),
    ("rollback", "POST /api/secrets/KEY/rollback ", None, 0),
  ] {
    let mut replies = vec![(
      endpoint,
      json!({
        "secret": {"name": "KEY", "updated_at": "2026-11-28T00:00:00Z"},
        "needs_plan": status.is_some(), "affected_services": [],
        "affected_gateways": [], "other_refs": [], "suggest": []
      }),
    )];
    if let Some(status) = status {
      replies.extend([
        ("POST /api/plan ", plan_response()),
        ("POST /api/apply ", json!({"run_id": "r_fixture"})),
        ("GET /api/runs/r_fixture ", run_response(status)),
      ]);
    }
    let (code, stdout, stderr, _) = fixture_output(
      &["secret", action, "KEY", "--apply", "-q"],
      replies,
    )
    .await;
    assert_eq!(code, exit, "{action}: {stderr}");
    assert_eq!(
      stdout,
      if status.is_some() { "r_fixture\n" } else { "" }
    );
    assert!(stderr.is_empty(), "{stderr}");
  }
}

#[tokio::test]
async fn quiet_history_prints_deployment_id() {
  let (code, stdout, stderr, _) = fixture_output(
    &["service", "history", "app", "-q"],
    vec![("GET /api/services/app/deployments ", json!([{
      "id": 42, "run_id": "r_fixture", "service": "app", "server": "s1",
      "compose": "", "hash": "", "images": [], "created_at": "2026-11-28T00:00:00Z"
    }]))],
  ).await;
  assert_eq!(code, 0, "{stderr}");
  assert_eq!(stdout, "42\n");
}

#[tokio::test]
async fn quiet_import_and_link_rotation_print_only_ids() {
  let (code, stdout, stderr, _) = fixture_output(
    &["service", "import", "s1", "--project", "app", "--print", "-q"],
    vec![
      ("POST /api/import ", json!({
        "name": "app", "spec": {"server": "s1", "source": {"compose": {"content": "services: {}"}}},
        "warnings": ["导入提醒"]
      })),
      ("POST /api/plan ", plan_response()),
    ],
  ).await;
  assert_eq!(code, 0, "{stderr}");
  assert_eq!(stdout, "p_fixture\n");
  let (code, stdout, stderr, _) = fixture_output(
    &["gateway", "rotate-link", "gw", "--apply", "-q"],
    vec![
      ("POST /api/gateways/gw/link/rotate ", json!({"gateway": "gw", "server": "s1", "rotated_token": true})),
      ("POST /api/plan ", plan_response()),
      ("POST /api/apply ", json!({"run_id": "r_fixture"})),
      ("GET /api/runs/r_fixture ", run_response("succeeded")),
    ],
  ).await;
  assert_eq!(code, 0, "{stderr}");
  assert_eq!(stdout, "r_fixture\n");
}

#[tokio::test]
async fn repair_json_preserves_business_exit_without_signaling_confirmation()
 {
  let (code, stdout, stderr, _) = fixture_output(
    &["--json", "service", "repair", "app", "--", "sh", "-c", "exit 2"],
    vec![(
      "POST /api/services/app/repair ",
      json!({
        "service":"app",
        "execution":{
          "service":"app","server":"s1","container":"repair",
          "exit_code":2,"stdout":"","stderr":"","truncated":false,"duration_ms":1
        }
      }),
    )],
  ).await;
  assert_eq!(code, 1);
  assert!(stderr.is_empty());
  let view: Value = serde_json::from_str(&stdout).unwrap();
  assert_eq!(view["execution"]["exit_code"], 2);
}

#[tokio::test]
async fn moved_export_and_task_keep_stdout() {
  let dir = tempfile::tempdir().unwrap();
  let output = dir.path().join("app.toml");
  let fleet = json!({"services": {"app": {"server": "s1", "source": {"image":"nginx"}}}});
  for prefix in [&["export"][..], &["plan", "export"][..]] {
    let (code, stdout, stderr, _) = fixture_output(
      prefix,
      vec![("GET /api/export ", fleet.clone())],
    )
    .await;
    assert_eq!(code, 0);
    assert!(stdout.contains("[services.app]") && stderr.is_empty());
    let argv: Vec<_> = prefix
      .iter()
      .copied()
      .chain(["--service", "app", "-o", output.to_str().unwrap()])
      .collect();
    let (code, _, _, _) = fixture_output(
      &argv,
      vec![("GET /api/export ", fleet.clone())],
    )
    .await;
    assert_eq!(code, 0);
    assert!(
      std::fs::read_to_string(&output)
        .unwrap()
        .contains("[services.app]")
    );
  }

  let tasks = json!([{
    "name":"fixture", "updated_at":"2026-01-01T00:00:00Z",
    "spec":{"server":"s1", "schedule":"", "kind":"exec", "service":"app", "command":"true"}
  }]);
  for args in [
    &["-q", "task", "list"][..],
    &["ops", "task", "ls", "-q"][..],
  ] {
    let (code, stdout, stderr, _) =
      fixture_output(args, vec![("GET /api/tasks ", tasks.clone())])
        .await;
    assert_eq!(
      (code, stdout.as_str(), stderr.as_str()),
      (0, "fixture\n", "")
    );
  }
}

#[tokio::test]
async fn moved_restore_keeps_confirmation_and_partial_failure_codes()
{
  for prefix in [
    &["backup", "restore"][..],
    &["data", "backup", "restore"][..],
  ] {
    let mut args: Vec<_> = prefix
      .iter()
      .copied()
      .chain(["app", "--snapshot", "snap", "--json"])
      .collect();
    let restore = "POST /api/services/app/restore ";
    let required = json!({
      "code":"ConfirmRequired", "message":"需要确认", "hint":"--confirm service/app",
      "suggest":["wharf data backup restore app"], "details":{"needs_confirm":["service/app"]}
    });
    let (code, body) =
      run_fixture(&args, vec![(restore, required.clone())]).await;
    assert_eq!(code, 2);
    assert_eq!(body, required);
    args.extend(["--confirm", "service/app"]);
    let (code, body, requests) = fixture_requests(
      &args,
      vec![
        (restore, json!({"run_id":"r1"})),
        (
          "GET /api/runs/r1 ",
          json!({
            "run_id":"r1", "plan_id":"p1", "status":"failed",
            "started_at":"2026-01-01T00:00:00Z", "steps":[]
          }),
        ),
      ],
    )
    .await;
    assert_eq!(code, 4);
    assert_eq!(body["status"], "failed");
    assert_eq!(requests[0]["confirm"], "service/app");
  }

  let (code, body) = run_fixture(
    &["apply", "p1", "--json"],
    vec![(
      "POST /api/apply ",
      json!({"code":"PlanStale", "message":"计划过期"}),
    )],
  )
  .await;
  assert_eq!(code, 3);
  assert_eq!(body["code"], "PlanStale");
}

#[tokio::test]
async fn moved_alert_options_keep_read_and_write_responses() {
  let alerts = json!({"rules":[], "notices":[], "firing":[], "history":[], "include_logs":true});
  for prefix in
    [&["alert", "options"][..], &["ops", "alert", "options"][..]]
  {
    let mut args: Vec<_> =
      prefix.iter().copied().chain(["--json"]).collect();
    let (code, body) =
      run_fixture(&args, vec![("GET /api/alerts ", alerts.clone())])
        .await;
    assert_eq!(code, 0);
    assert_eq!(body, json!({"include_logs":true}));
    args.extend(["--include-logs", "on"]);
    let (code, body, requests) = fixture_requests(
      &args,
      vec![("PUT /api/alerts/options ", alerts.clone())],
    )
    .await;
    assert_eq!(code, 0);
    assert_eq!(body["rules"], json!([]));
    assert_eq!(requests, vec![json!({"include_logs":true})]);
  }
}

#[tokio::test]
async fn upgrade_forwards_tag_and_reports_check_error_instead_of_up_to_date()
 {
  // 1. --tag 会透传给 POST /api/upgrade。
  let (code, body, requests) = fixture_requests(
    &["ops", "upgrade", "--tag", "sha-4d08beb", "--json"],
    vec![
      ("POST /api/servers/upgrade ", json!({})),
      ("GET /api/version ", json!({"build": "0442ec5"})),
      (
        "POST /api/upgrade ",
        json!({"image": "ghcr.io/wmgx/wharf-core:sha-4d08beb", "started": false}),
      ),
      ("GET /api/servers ", json!([])),
      ("POST /api/servers/upgrade ", json!({"run_id": "r_fixture"})),
      ("GET /api/runs/r_fixture ", run_response("failed")),
    ],
  )
  .await;
  assert_eq!(code, 4);
  assert_eq!(requests[1], json!({"tag": "sha-4d08beb"}));
  assert_eq!(
    body["core"]["image"],
    "ghcr.io/wmgx/wharf-core:sha-4d08beb"
  );

  // 2. 控制面查新版本失败且未换镜像时，输出具体失败原因和 --tag 提示，不误报"已经是最新版本"。
  let (code, stdout, stderr, _) = fixture_output(
    &["ops", "upgrade"],
    vec![
      ("POST /api/servers/upgrade ", json!({})),
      ("GET /api/version ", json!({"build": "0442ec5"})),
      (
        "POST /api/upgrade ",
        json!({
          "image": "ghcr.io/wmgx/wharf-core:latest",
          "started": false,
          "check_error": "连不上 GitHub：TLS reset"
        }),
      ),
      ("GET /api/servers ", json!([])),
      ("POST /api/servers/upgrade ", json!({})),
      ("GET /api/version ", json!({"build": "dev"})),
    ],
  )
  .await;
  assert_eq!(code, 1);
  assert!(
    stderr.contains("连不上 GitHub：TLS reset"),
    "stderr 应包含查新版本失败原因：\nstdout={stdout}\nstderr={stderr}"
  );
  assert!(
    stderr.contains("--tag"),
    "stderr 应提示可用 --tag 指定目标构建：\nstderr={stderr}"
  );
  assert!(
    !stdout.contains("控制面已经是最新版本"),
    "查新版本失败时不应误报已经是最新版本：\nstdout={stdout}"
  );
}
