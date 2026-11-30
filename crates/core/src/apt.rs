//! 页面上给服务器装系统更新（apt）。和宿主机终端共用一个开关，要 exec 和 apply 权限，记审计。
//!
//! 在宿主机上用 `systemd-run` 起一个独立的 `wharf-apt` 单元跑 `apt-get upgrade`：
//! 更新到 docker 时 docker 会重启，agent 和临时容器都会断，单元不受影响，接着跑完。
//! 输出写在 /var/log/wharf-apt.log，页面轮询状态和最后几行。只做 upgrade，不做 dist-upgrade、不重启机器。

use std::{sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, HostExecJob, HostExecOutcome},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  host_dir::check_server,
  shell::{End, finish, start},
  state::AppState,
};

mod alpine;

const TIMEOUT_SECS: u64 = 60;

#[derive(Default, Deserialize)]
pub(crate) struct AptQuery {
  #[serde(default)]
  security_only: bool,
}

const DETECT_ALPINE: &str = "if [ -r /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then echo apk; fi";

const START: &str = r#"
command -v apt-get >/dev/null 2>&1 || { echo "这台机器不是 apt 系统"; exit 3; }
command -v systemd-run >/dev/null 2>&1 || { echo "这台机器没有 systemd-run"; exit 3; }
act=$(systemctl show -p ActiveState --value wharf-apt 2>/dev/null)
sub=$(systemctl show -p SubState --value wharf-apt 2>/dev/null)
case "$act:$sub" in
  activating:*|reloading:*|deactivating:*|active:running|active:start|active:start-pre|active:start-post)
    echo "已经在装了"
    exit 0
    ;;
esac
systemctl stop wharf-apt >/dev/null 2>&1
systemctl reset-failed wharf-apt >/dev/null 2>&1
systemd-run --no-block --unit=wharf-apt --remain-after-exit --property=Type=oneshot --description="Wharf apt upgrade" \
  --setenv=DEBIAN_FRONTEND=noninteractive \
  sh -c 'exec >/var/log/wharf-apt.log 2>&1; date; apt-get update && apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade; code=$?; date; exit $code'
"#;

const STATUS: &str = r#"
act=$(systemctl show -p ActiveState --value wharf-apt 2>/dev/null)
sub=$(systemctl show -p SubState --value wharf-apt 2>/dev/null)
res=$(systemctl show -p Result --value wharf-apt 2>/dev/null)
code=$(systemctl show -p ExecMainStatus --value wharf-apt 2>/dev/null)
echo "$act $sub $res $code"
tail -n 40 /var/log/wharf-apt.log 2>/dev/null
"#;

async fn run(
  s: &AppState,
  server: &str,
  command: &str,
  cancel: &CancellationToken,
) -> Result<(i32, String), ApiError> {
  run_with_timeout(s, server, command, TIMEOUT_SECS, cancel).await
}

async fn run_with_timeout(
  s: &AppState,
  server: &str,
  command: &str,
  timeout_secs: u64,
  cancel: &CancellationToken,
) -> Result<(i32, String), ApiError> {
  let outcome: HostExecOutcome = s
    .hub
    .call(
      server,
      AgentOp::HostExec(HostExecJob {
        workload_no_proxy: None,
        stream: false,
        command: command.into(),
        timeout_secs,
        cwd: "/".into(),
      }),
      Duration::from_secs(timeout_secs + 30),
      None,
      cancel,
    )
    .await?;
  match outcome {
    HostExecOutcome::Finished(r) => {
      Ok((r.exit_code, format!("{}{}", r.stdout, r.stderr)))
    }
    HostExecOutcome::Failed(f) => Err(f.error),
  }
}

#[derive(Serialize)]
pub struct AptStatus {
  /// `none` 没装过、`running` 正在装、`done` 装完、`failed` 失败。
  pub state: &'static str,
  /// 日志最后 40 行。
  pub log: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  security_plan: Option<alpine::SecurityPlan>,
}

/// `GET /api/servers/{name}/apt`：最近一次装更新的状态。
pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<AptQuery>,
) -> ApiResult<AptStatus> {
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostApt { server: &name },
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  if query.security_only {
    let (security_plan, _) =
      prepare_security(&s, &name, &cancel).await?;
    return Ok(Json(AptStatus {
      state: "preview",
      log: String::new(),
      security_plan: Some(security_plan),
    }));
  }
  let (_, out) = run(&s, &name, STATUS, &cancel).await?;
  let (head, log) = out.split_once('\n').unwrap_or((&out, ""));
  Ok(Json(AptStatus {
    state: parse_state(head),
    log: log.to_string(),
    security_plan: None,
  }))
}

fn parse_state(head: &str) -> &'static str {
  let mut it = head.split_whitespace();
  let act = it.next();
  let sub = it.next();
  let res = it.next();
  let code = it.next();
  match (act, sub, res, code) {
    (Some("activating" | "reloading" | "deactivating"), _, _, _) => {
      "running"
    }
    (
      Some("active"),
      Some("running" | "start" | "start-pre" | "start-post"),
      _,
      _,
    ) => "running",
    (Some("active"), Some("exited"), res, code) => {
      let ok_res = matches!(res, None | Some("success"));
      let ok_code = matches!(code, None | Some("0"));
      if ok_res && ok_code { "done" } else { "failed" }
    }
    (Some("active"), Some("success"), None, None) => "done",
    (Some("active"), _, _, _) => "running",
    (Some("failed"), _, _, _) => "failed",
    (Some("inactive"), _, Some(r), _) if r != "success" => "failed",
    (Some("inactive"), Some(r), None, None)
      if r != "success" && r != "dead" =>
    {
      "failed"
    }
    _ => "none",
  }
}

async fn prepare_security(
  state: &AppState,
  server: &str,
  cancel: &CancellationToken,
) -> Result<(alpine::SecurityPlan, Option<String>), ApiError> {
  let (code, manager) =
    run(state, server, DETECT_ALPINE, cancel).await?;
  if code == 0 && manager.trim() == "apk" {
    return alpine::prepare(state, server, cancel).await;
  }
  Err(ApiError::invalid("该服务器暂不支持 --security-only"))
}

/// `POST /api/servers/{name}/apt`：安装系统更新。
pub async fn upgrade(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<String> {
  apply_updates(s, auth, name, false).await
}

pub async fn upgrade_security(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<String> {
  apply_updates(s, auth, name, true).await
}

async fn apply_updates(
  s: Arc<AppState>,
  auth: Auth,
  name: String,
  security_only: bool,
) -> ApiResult<String> {
  check_server(
    &s,
    &auth,
    &name,
    crate::host_access::HostTarget::HostApt { server: &name },
  )
  .await?;
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let command = if security_only {
    let (_, command) = prepare_security(&s, &name, &cancel).await?;
    let Some(command) = command else {
      return Ok(Json("没有可安装的安全更新".into()));
    };
    command
  } else {
    START.to_string()
  };
  let audit = start(
    &s.db,
    &auth.name,
    &name,
    "apt.upgrade",
    security_only.then_some("--security-only"),
  )
  .await?;
  let timeout = if security_only { 600 } else { TIMEOUT_SECS };
  let result =
    run_with_timeout(&s, &name, &command, timeout, &cancel).await;
  let end = match &result {
    Ok((code, out)) => End {
      exit_code: Some(*code),
      duration_ms: None,
      output_bytes: Some(out.len() as u64),
      error: None,
    },
    Err(e) => End::error(e),
  };
  finish(&s.db, audit, end).await;
  let (code, out) = result?;
  if code != 0 {
    return Err(ApiError::invalid(out.trim().to_string()).into());
  }
  if security_only {
    return Ok(Json("Alpine 安全更新已安装".into()));
  }
  Ok(Json(out.trim().to_string()))
}

#[cfg(test)]
mod tests {
  use super::{START, parse_state};

  #[test]
  fn reads_unit_state_and_start_allows_rerun_after_done() {
    // Type=simple 运行中与 Type=oneshot 运行中都必须判为 running，不能误判 done。
    assert_eq!(parse_state("active running success 0"), "running");
    assert_eq!(parse_state("activating start success 0"), "running");
    assert_eq!(parse_state("active exited success 0"), "done");
    assert_eq!(parse_state("active exited exit-code 100"), "failed");
    assert_eq!(parse_state("active exited success 1"), "failed");
    assert_eq!(parse_state("failed failed exit-code 100"), "failed");
    assert_eq!(parse_state("inactive dead success 0"), "none");
    assert_eq!(parse_state("inactive dead exit-code 1"), "failed");
    assert_eq!(parse_state(" "), "none");

    // 首次成功后（ActiveState=active, SubState=exited）再次触发应重新 stop + systemd-run --no-block --property=Type=oneshot。
    let fake_done = r#"
command() { return 0; }
stopped=false
started=false
systemctl() {
  case "$*" in
    'show -p ActiveState --value wharf-apt') echo active ;;
    'show -p SubState --value wharf-apt') echo exited ;;
    'stop wharf-apt') stopped=true ;;
    'reset-failed wharf-apt') ;;
  esac
}
systemd-run() {
  case "$*" in
    *--no-block*--property=Type=oneshot*) started=true ;;
    *) exit 9 ;;
  esac
}
"#;
    let out = std::process::Command::new("bash")
      .args([
        "-c",
        &format!(
          "{fake_done}\n{START}\n[ \"$stopped:$started\" = true:true ]"
        ),
      ])
      .output()
      .unwrap();
    assert!(out.status.success(), "{out:?}");

    // 真正运行中（ActiveState=activating, SubState=start）时应提示已在装且不重启单元。
    let fake_running = r#"
command() { return 0; }
systemctl() {
  case "$*" in
    'show -p ActiveState --value wharf-apt') echo activating ;;
    'show -p SubState --value wharf-apt') echo start ;;
    *) exit 8 ;;
  esac
}
systemd-run() { exit 9; }
"#;
    let out = std::process::Command::new("bash")
      .args(["-c", &format!("{fake_running}\n{START}")])
      .output()
      .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
      String::from_utf8_lossy(&out.stdout).trim(),
      "已经在装了"
    );
  }
}
