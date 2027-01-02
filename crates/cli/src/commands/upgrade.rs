use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode, agent::UpgradeResult, plan::RunStatus,
  view::ServerView,
};

use super::{
  output::{out, out_quiet},
  plan_apply::wait_run,
};
use crate::{
  client::{CliError, CliResult, Client, seg},
  print,
};

/// 升级全部在线、版本落后的 agent，逐台进行，一台失败不影响其余的。
pub(super) async fn upgrade_outdated(
  c: &Client,
  j: bool,
) -> CliResult<()> {
  let (data, ok) = upgrade_agents(c, j).await?;
  if j {
    print::json(&data);
  }
  if ok { Ok(()) } else { Err(CliError::Exit(4)) }
}

async fn upgrade_agents(
  c: &Client,
  j: bool,
) -> CliResult<(Value, bool)> {
  let data: Value =
    c.post("/api/servers/upgrade", &json!({})).await?;
  let Some(id) = data["run_id"].as_str() else {
    if !j {
      println!("全部 agent 都是最新版本");
    }
    return Ok((data, true));
  };
  let run = wait_run(c, id, j, &[]).await?;
  if !j {
    print::run_summary(&run);
  }
  let ok = run.status == RunStatus::Succeeded;
  Ok((json!(run), ok))
}

/// 控制面重启后，等它带着新构建号回来、agent 重新连上。
const CORE_RESTART_WAIT: Duration = Duration::from_secs(300);

/// 控制面拉新镜像可能很慢（控制面那边最多 540 秒）。
const CORE_UPGRADE_REQUEST: Duration = Duration::from_secs(750);

const AGENT_RECONNECT_WAIT: Duration = Duration::from_secs(60);

/// 连不上或者代理报 5xx：请求没有拿到控制面自己的答复。
pub(super) fn connection_lost(e: &ApiError) -> bool {
  // AgentOffline 也用于"某台 agent 不在线"，只有连不上控制面本身才算断线。
  (e.code == ErrorCode::AgentOffline
    && e.message.starts_with("无法连接控制面"))
    || (e.code == ErrorCode::Internal
      && (e.message.starts_with("控制面返回 HTTP 5")
        || e.message.starts_with("读取响应失败")))
}

pub(super) async fn core_snapshot(
  c: &Client,
  cmd: crate::CoreSnapshotCmd,
  j: bool,
) -> CliResult<()> {
  use wharf_api_types::view::{CoreSnapshotsView, DbSnapshotInfo};
  let path = "/api/core/snapshots";
  match cmd {
    crate::CoreSnapshotCmd::List => {
      let view: CoreSnapshotsView = c.get(path).await?;
      out_quiet(
        j,
        &view,
        |v| {
          v.snapshots.iter().map(|s| s.id.clone()).collect::<Vec<_>>()
        },
        print::core_snapshots,
      );
    }
    crate::CoreSnapshotCmd::Create { reason } => {
      let info: DbSnapshotInfo =
        c.post(path, &json!({ "reason": reason })).await?;
      out(j, &info, |i| println!("已创建 {}", i.id));
    }
    crate::CoreSnapshotCmd::Rm { id } => {
      let value: Value =
        c.delete(&format!("{path}/{}", seg(&id))).await?;
      out(j, &value, |_| println!("已删除 {id}"));
    }
  }
  Ok(())
}

pub(super) async fn upgrade(
  c: &Client,
  skip_snapshot: bool,
  force: bool,
  tag: Option<String>,
  j: bool,
) -> CliResult<()> {
  let mut data = json!({"pre_agents": null, "core": null, "post_agents": null, "cli": null});
  let mut post_agents_failed = false;
  let mut warnings = Vec::new();
  let result: CliResult<()> = async {
    let pre = upgrade_agents(c, j).await;
    match pre {
      Ok((run, passed)) => {
        data["pre_agents"] = run;
        if !passed {
          warnings
            .push("有 agent 没升级成功，继续升级控制面".to_string());
        }
      }
      Err(CliError::Api(error)) => {
        data["pre_agents"] = json!({"error": error});
        warnings
          .push("有 agent 没升级成功，继续升级控制面".to_string());
      }
      Err(error) => return Err(error),
    }
    if !j && let Some(warning) = warnings.last() {
      eprintln!("{warning}");
    }
    data["core"] = upgrade_core(
      c,
      skip_snapshot,
      force,
      tag.as_deref(),
      j,
      &mut warnings,
    )
    .await?;
    let (run, passed) = upgrade_agents(c, j).await?;
    data["post_agents"] = run;
    if !passed {
      post_agents_failed = true;
      if !j {
        return Err(CliError::Exit(4));
      }
      let step_hint = data["post_agents"]["steps"]
        .as_array()
        .and_then(|steps| {
          steps.iter().find_map(|s| s["error"]["hint"].as_str())
        })
        .map(str::to_string);
      let mut err =
        ApiError::new(ErrorCode::AgentFailed, "有 agent 没升级成功");
      if let Some(hint) = step_hint {
        err = err.with_hint(hint);
      }
      return Err(err.into());
    }
    data["cli"] = crate::selfcmd::self_update_data(c, j).await?;
    Ok(())
  }
  .await;
  if !j {
    return result;
  }
  data["warnings"] = json!(warnings);
  match result {
    Ok(()) => {
      print::json(&data);
      Ok(())
    }
    Err(CliError::Api(error)) => {
      let code = if post_agents_failed {
        4
      } else {
        error.code.exit_code()
      };
      data["error"] = json!(error);
      print::json(&data);
      Err(CliError::Exit(code))
    }
    Err(CliError::Exit(code)) => {
      data["error"] =
        json!(ApiError::new(ErrorCode::Cancelled, "升级等待已中止"));
      print::json(&data);
      Err(CliError::Exit(code))
    }
  }
}

async fn upgrade_core(
  c: &Client,
  skip_snapshot: bool,
  force: bool,
  tag: Option<&str>,
  j: bool,
  warnings: &mut Vec<String>,
) -> CliResult<Value> {
  let before: Value = c.get("/api/version").await?;
  // 请求可能在控制面拉镜像或重启时被代理掐断（超时、502/524），这时按"正在换"处理，
  // 等新构建号出现；等不到再报原来的错误。
  let mut body = serde_json::Map::new();
  if skip_snapshot {
    body.insert("skip_snapshot".into(), json!(true));
  }
  if force {
    body.insert("force".into(), json!(true));
  }
  if let Some(tag) = tag {
    body.insert("tag".into(), json!(tag));
  }
  let body = Value::Object(body);
  if !j && !crate::print::is_quiet() {
    eprintln!("正在检查并拉取控制面镜像...");
  }
  let (r, lost) = match c
    .post_timeout::<_, UpgradeResult>(
      "/api/upgrade",
      &body,
      CORE_UPGRADE_REQUEST,
    )
    .await
  {
    Ok(r) => (r, None),
    Err(CliError::Api(e)) if connection_lost(&e) => {
      if !j {
        eprintln!(
          "请求断了（{}），控制面可能正在换，等它回来",
          e.message
        );
      }
      (
        UpgradeResult {
          image: "新版本".into(),
          started: true,
          check_error: None,
        },
        Some(e),
      )
    }
    Err(e) => return Err(e),
  };
  if !r.started {
    if let Some(err) = r.check_error.as_deref() {
      let warning = format!(
        "未能确认是否有新版本（{err}）；当前镜像 {} 未发现更新，可用 wharf ops upgrade --tag <sha-xxxxxxx> 指定目标构建",
        r.image
      );
      if !j {
        eprintln!("{warning}");
      }
      warnings.push(warning);
    } else if !j {
      println!("控制面已经是最新版本");
    }
  } else {
    if !j {
      println!("控制面正在换成 {}", r.image);
    }
    let deadline = tokio::time::Instant::now() + CORE_RESTART_WAIT;
    loop {
      tokio::time::sleep(Duration::from_secs(3)).await;
      // 重启期间连不上是正常的。
      if let Ok(v) = c.get::<Value>("/api/version").await
        && v["build"] != before["build"]
      {
        if !j {
          println!(
            "控制面已换成构建 {}",
            v["build"].as_str().unwrap_or_default()
          );
        }
        break;
      }
      if tokio::time::Instant::now() > deadline {
        if let Some(e) = lost {
          return Err(e.into());
        }
        return Err(
          ApiError::new(ErrorCode::AgentFailed, "控制面没有换成新版本")
            .with_hint("接班容器会恢复旧的控制面；在控制面所在的机器上 docker logs wharf-agent-upgrade 查看原因")
            .into(),
        );
      }
    }
  }
  // agent 断线重连要几秒，最多等一分钟；还没连上的这次跳过。
  let deadline = tokio::time::Instant::now() + AGENT_RECONNECT_WAIT;
  let servers = loop {
    // 控制面刚换完，反向代理或连接可能还会断一下，重试到期限为止。
    let v: Vec<ServerView> = match c.get("/api/servers").await {
      Ok(v) => v,
      Err(e) if tokio::time::Instant::now() > deadline => {
        return Err(e);
      }
      Err(_) => {
        tokio::time::sleep(Duration::from_secs(3)).await;
        continue;
      }
    };
    if !r.started
      || v.iter().all(|s| s.online)
      || tokio::time::Instant::now() > deadline
    {
      break v;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
  };
  for server in servers.iter().filter(|s| !s.online) {
    let warning = format!("{} 不在线，跳过", server.name);
    if !j {
      eprintln!("{warning}");
    }
    warnings.push(warning);
  }
  Ok(json!(r))
}
