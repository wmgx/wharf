use std::{
  io::Write, net::SocketAddr, path::PathBuf, time::Duration,
};

use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::OneTimeSecret,
  plan::{ApplyResponse, RunStatus},
  view::{CoreMovePlan, CoreMoveStatus},
};

use crate::{
  bundle::Passphrase,
  client::{CliError, CliResult, Client, Config},
  commands::{out, wait_run},
};

const RPC: Duration = Duration::from_secs(8);
const STATUS: &str = "/api/core/move/status";

#[derive(Args)]
pub struct MoveArgs {
  #[arg(long)]
  to: Option<String>,
  #[arg(long)]
  resume: bool,
  #[arg(long)]
  rollback: bool,
  #[arg(long)]
  status: bool,
  #[arg(long, requires = "to")]
  apply: bool,
  #[arg(long)]
  confirm: Option<String>,
  #[arg(long, requires = "to")]
  backup_to: Option<String>,
  #[arg(long, requires = "to")]
  listen: Option<SocketAddr>,
  #[arg(long, requires = "to")]
  core_url: Option<String>,
  #[arg(long, requires = "to", value_parser = mib)]
  memory: Option<u64>,
  #[arg(long, requires = "to", value_parser = mib)]
  memory_swap: Option<u64>,
  #[arg(long, requires = "to")]
  image: Option<String>,
  #[arg(long, requires = "to", value_parser = ["auto", "direct", "core-http"])]
  via: Option<String>,
  #[arg(long, requires = "to")]
  bwlimit: Option<u32>,
  #[arg(long, requires = "to")]
  archive_existing: bool,
  #[arg(long, requires = "to")]
  force_memory: bool,
  /// 确认离线旧控制面已被持久隔离，允许目标提交搬迁。
  #[arg(long, conflicts_with_all = ["rollback", "status"])]
  force_fence: bool,
  #[arg(long, value_parser = clap::value_parser!(u64).range(15..=300))]
  cutover_timeout: Option<u64>,
  #[arg(long, requires = "to", value_parser = clap::value_parser!(u64).range(1..=1800))]
  pull_timeout: Option<u64>,
  #[arg(long, requires = "to", value_parser = clap::value_parser!(u64).range(1..=1800))]
  transfer_timeout: Option<u64>,
  #[command(flatten)]
  passphrase: Passphrase,
}

fn mib(raw: &str) -> Result<u64, String> {
  raw
    .trim_end_matches(['m', 'M'])
    .parse::<u64>()
    .ok()
    .and_then(|n| n.checked_mul(1024 * 1024))
    .ok_or_else(|| "请输入 MiB，如 256m".into())
}

#[derive(Deserialize)]
struct Session {
  status: CoreMoveStatus,
  plan: CoreMovePlan,
  takeover: bool,
  source_url: Option<String>,
  cutover_timeout_secs: Option<u64>,
  fence_token: OneTimeSecret,
}

impl Session {
  fn fence(&self, confirm: &str) -> Value {
    json!({"move_id": self.status.move_id, "fence_token": self.fence_token, "confirm": confirm})
  }
}

#[derive(Serialize, Deserialize)]
struct Local {
  source_url: String,
  target_url: String,
  to: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  preparing: Option<Value>,
}

fn state_path() -> PathBuf {
  crate::client::config_path().with_file_name("core-move-state.json")
}

impl Local {
  fn write(&self) -> CliResult<()> {
    for url in [&self.source_url, &self.target_url] {
      let parsed = reqwest::Url::parse(url)
        .map_err(|_| ApiError::invalid("控制面地址无效"))?;
      if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
      {
        return Err(
          ApiError::invalid(
            "续做状态只接受不含凭据的 HTTP(S) 控制面地址",
          )
          .into(),
        );
      }
    }
    let path = state_path();
    let raw =
      serde_json::to_vec(self).map_err(anyhow::Error::from)?;
    let (mut file, temp) = Config::open_temp(&path)?;
    let write = file
      .write_all(&raw)
      .and_then(|()| file.sync_all())
      .and_then(|()| std::fs::rename(&temp, &path));
    if write.is_err() {
      let _ = std::fs::remove_file(temp);
    }
    write.map_err(anyhow::Error::from)?;
    Ok(())
  }
}

fn local_state() -> CliResult<Option<Local>> {
  match std::fs::read(state_path()) {
    Ok(raw) => serde_json::from_slice(&raw).map(Some).map_err(|_| {
      ApiError::invalid("本机搬迁续做文件格式不对").into()
    }),
    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
      Ok(None)
    }
    Err(err) => Err(anyhow::Error::from(err).into()),
  }
}

fn clear_local() -> CliResult<()> {
  match std::fs::remove_file(state_path()) {
    Ok(()) => Ok(()),
    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(err) => Err(anyhow::Error::from(err).into()),
  }
}

fn confirm_to(to: &str, confirm: Option<&str>) -> CliResult<String> {
  let expected = format!("core-move/{to}");
  if confirm != Some(expected.as_str()) {
    return Err(
      ApiError::new(ErrorCode::ConfirmRequired, "控制面搬迁需要确认")
        .with_hint(format!("加 --confirm {expected} 后重试"))
        .into(),
    );
  }
  Ok(expected)
}

async fn get_session(
  c: &Client,
  confirm: &str,
) -> CliResult<Session> {
  c.post_timeout(
    "/api/core/move/session",
    &json!({"confirm":confirm}),
    RPC,
  )
  .await
}

async fn freeze(
  c: &Client,
  request: &Value,
  confirm: &str,
  j: bool,
) -> CliResult<Session> {
  progress(j, "预拉镜像并冻结");
  let pull = request["pull_timeout_secs"].as_u64().unwrap_or(540);
  let _: serde::de::IgnoredAny = c
    .post_timeout(
      "/api/core/move/freeze",
      request,
      Duration::from_secs(pull + 45),
    )
    .await?;
  get_session(c, confirm).await
}

fn print_status(j: bool, status: &Option<CoreMoveStatus>) {
  out(j, status, |value| match value {
    Some(s) => {
      println!("{}：{} → {}（{}）", s.move_id, s.from, s.to, s.phase);
      for warning in &s.warnings {
        println!("{warning}");
      }
    }
    None => println!("没有控制面搬迁记录"),
  });
}

fn progress(j: bool, phase: &str) {
  if !j && !crate::print::is_quiet() {
    eprintln!("控制面搬迁：{phase}");
  }
}

async fn retry_until(
  c: &Client,
  path: &str,
  body: &Value,
  until: tokio::time::Instant,
) -> CliResult<CoreMoveStatus> {
  loop {
    let remaining =
      until.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
      return Err(
        ApiError::new(ErrorCode::Timeout, "等待控制面切换超时")
          .into(),
      );
    }
    match c
      .post_timeout::<_, CoreMoveStatus>(
        path,
        body,
        remaining.min(RPC),
      )
      .await
    {
      Ok(result)
        if path != "/api/core/move/rollback"
          || result.phase == "unfrozen" =>
      {
        return Ok(result);
      }
      Ok(_) => {}
      Err(CliError::Api(e))
        if matches!(
          e.code,
          ErrorCode::Busy
            | ErrorCode::AgentOffline
            | ErrorCode::Internal
            | ErrorCode::NotFound
            | ErrorCode::Timeout
        ) => {}
      Err(e) => return Err(e),
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
  }
}

fn plan_args(args: &MoveArgs, to: &str) -> Value {
  json!({
    "to":to, "listen":args.listen, "core_url":args.core_url, "backup_to":args.backup_to,
    "memory":args.memory, "memory_swap":args.memory_swap, "via":args.via, "bwlimit":args.bwlimit,
    "archive_existing":args.archive_existing, "force_memory":args.force_memory,
    "transfer_timeout_secs":args.transfer_timeout,
  })
}

async fn make_plan(
  c: &Client,
  body: &Value,
) -> CliResult<CoreMovePlan> {
  let mut url =
    reqwest::Url::parse("http://localhost/api/core/move/plan")
      .map_err(anyhow::Error::from)?;
  {
    let mut query = url.query_pairs_mut();
    for (key, value) in body.as_object().expect("搬迁计划为对象")
    {
      if !value.is_null() {
        let raw = value.to_string();
        query.append_pair(key, value.as_str().unwrap_or(&raw));
      }
    }
  }
  c.get(&format!(
    "/api/core/move/plan?{}",
    url.query().unwrap_or_default()
  ))
  .await
}

pub(crate) async fn run(
  c: &Client,
  args: MoveArgs,
  j: bool,
) -> CliResult<()> {
  let mut local = local_state()?;
  let alternate = if let Some(state) =
    local.as_ref().filter(|state| !c.is_for(&state.target_url))
  {
    Some(c.retarget(&state.target_url).await?)
  } else {
    None
  };
  if args.status {
    let anchor = alternate.as_ref().unwrap_or(c);
    let status: Option<CoreMoveStatus> =
      match anchor.get_timeout(STATUS, RPC).await {
        Ok(Some(status)) => Some(status),
        _ => c.get_timeout(STATUS, RPC).await?,
      };
    print_status(j, &status);
    return Ok(());
  }

  let (session, source, confirm) = if let Some(to) =
    args.to.as_deref()
  {
    let mut body = plan_args(&args, to);
    let requested = if args.apply {
      Some(confirm_to(to, args.confirm.as_deref())?)
    } else {
      None
    };
    let plan = make_plan(c, &body).await?;
    let Some(confirm) = requested else {
      out(j, &plan, |p| {
        println!(
          "{} → {}，监听 {}，传输 {}",
          p.from, p.to, p.listen, p.transfer
        );
        if let Some(backup) = &p.backup_to {
          println!("备份机 → {backup}");
        }
        for warning in &p.warnings {
          println!("{warning}");
        }
        println!("执行时加 --apply --confirm core-move/{}", p.to);
      });
      return Ok(());
    };
    if local.is_some() {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          "本机已有控制面搬迁续做记录",
        )
        .suggest("wharf ops core move --resume")
        .suggest("wharf ops core move --rollback")
        .into(),
      );
    }
    body["confirm"] = json!(confirm);
    body["image"] = json!(args.image);
    body["pull_timeout_secs"] = json!(args.pull_timeout);
    body["cutover_timeout_secs"] = json!(args.cutover_timeout);
    body["source_url"] = json!(c.base());
    let mut state = Local {
      source_url: c.base().into(),
      target_url: plan.core_url,
      to: to.into(),
      preparing: Some(body),
    };
    state.write()?;
    let session =
      freeze(c, state.preparing.as_ref().unwrap(), &confirm, j)
        .await?;
    state.preparing = None;
    state.write()?;
    (session, c, confirm)
  } else {
    let to = if let Some(local) = &local {
      local.to.clone()
    } else {
      c.get_timeout::<Option<CoreMoveStatus>>(STATUS, RPC)
        .await?
        .ok_or_else(|| ApiError::not_found("没有待处理的控制面搬迁"))?
        .to
    };
    let confirm = if args.rollback
      && args.confirm.as_deref() == Some("core-move/rollback")
    {
      "core-move/rollback".into()
    } else {
      if args.rollback && args.confirm.is_none() {
        let status = c
          .get_timeout::<Option<CoreMoveStatus>>(STATUS, RPC)
          .await?;
        if status.is_some_and(|status| {
          matches!(
            status.phase.as_str(),
            "committed" | "done" | "rolling_back"
          )
        }) {
          return Err(
            ApiError::new(
              ErrorCode::ConfirmRequired,
              "回退将丢失切换后新产生的配置和运行数据",
            )
            .with_hint("确认后加 --confirm core-move/rollback")
            .into(),
          );
        }
      }
      confirm_to(&to, args.confirm.as_deref())?
    };
    let mut initial = get_session(c, &confirm).await;
    if let Some(request) =
      local.as_ref().and_then(|state| state.preparing.as_ref())
      && (matches!(&initial, Err(CliError::Api(e)) if e.code == ErrorCode::NotFound)
        || matches!(&initial, Ok(session) if session.status.phase == "done"))
    {
      if args.rollback {
        clear_local()?;
        print_status(
          j,
          &Some(CoreMoveStatus {
            to,
            phase: "unfrozen".into(),
            ..Default::default()
          }),
        );
        return Ok(());
      }
      initial = freeze(c, request, &confirm, j).await;
    }
    if let Ok(session) = initial.as_ref()
      && !args.rollback
      && !session.takeover
      && session.status.phase != "cutting_over"
    {
      (initial?, c, confirm)
    } else if let Some(target) = &alternate
      && let Ok(session) = get_session(target, &confirm).await
      && (session.takeover || initial.is_err())
    {
      (session, target, confirm)
    } else {
      (initial?, c, confirm)
    }
  };
  if let Some(local) = &mut local
    && local.preparing.is_some()
  {
    local.preparing = None;
    local.write()?;
  }
  let old_url = local
    .as_ref()
    .map(|local| local.source_url.as_str())
    .or(session.source_url.as_deref());
  let old_client =
    if let Some(url) = old_url.filter(|url| !c.is_for(url)) {
      Some(c.retarget(url).await?)
    } else {
      None
    };
  let old = old_client.as_ref().unwrap_or(c);
  let target_client = if !c.is_for(&session.plan.core_url) {
    Some(c.retarget(&session.plan.core_url).await?)
  } else {
    None
  };
  let target = target_client.as_ref().unwrap_or(c);
  let mut fence = session.fence(&confirm);
  fence["force_fence"] = json!(args.force_fence);
  let timeout = Duration::from_secs(
    args
      .cutover_timeout
      .or(session.cutover_timeout_secs)
      .unwrap_or(90),
  );
  if args.rollback {
    let status =
      roll_back(source, old, &session, &fence, timeout).await?;
    clear_local()?;
    print_status(j, &Some(status));
    return Ok(());
  }

  let cut = prepare_and_switch(
    source,
    target,
    &session,
    &args.passphrase,
    &fence,
    timeout,
    j,
  )
  .await;
  if let Err(error) = cut {
    if !matches!(session.status.phase.as_str(), "committed" | "done")
    {
      progress(j, "执行回退");
      if roll_back(target, old, &session, &fence, timeout)
        .await
        .is_ok()
      {
        clear_local()?;
      } else {
        return Err(partial(error, j));
      }
    }
    return Err(error);
  }
  progress(j, "重建正常模式的控制面");
  let status = retry_until(
    target,
    "/api/core/move/finish",
    &fence,
    tokio::time::Instant::now() + Duration::from_secs(150),
  )
  .await
  .map_err(|error| partial(error, j))?;
  let status = if status.phase == "done" {
    status
  } else {
    if let Some(backup_to) = &session.plan.backup_to {
      progress(j, "迁移控制面备份仓库");
      move_backup(target, &session.status.to, backup_to, j)
        .await
        .map_err(|error| partial(error, j))?;
    }
    let mut complete = fence;
    complete["complete"] = json!(true);
    retry_until(
      target,
      "/api/core/move/finish",
      &complete,
      tokio::time::Instant::now() + Duration::from_secs(45),
    )
    .await
    .map_err(|error| partial(error, j))?
  };
  clear_local()?;
  print_status(j, &Some(status));
  Ok(())
}

fn partial(error: CliError, j: bool) -> CliError {
  match error {
    CliError::Api(error) => {
      crate::print::error(
        &error.suggest("wharf ops core move --status"),
        j,
      );
      CliError::Exit(4)
    }
    other => other,
  }
}

async fn prepare_and_switch(
  source: &Client,
  target: &Client,
  session: &Session,
  passphrase: &Passphrase,
  fence: &Value,
  timeout: Duration,
  j: bool,
) -> CliResult<()> {
  if matches!(session.status.phase.as_str(), "committed" | "done") {
    return Ok(());
  }
  if !session.takeover && session.status.phase != "staged" {
    let mut password = fence.clone();
    password["password"] =
      json!(OneTimeSecret(passphrase.read(false)?));
    progress(j, "导出加密包");
    let _: Value = source
      .post_timeout(
        "/api/core/move/export",
        &password,
        Duration::from_secs(240),
      )
      .await?;
    progress(j, "传输并离线还原");
    transfer(
      source,
      &password,
      session.plan.transfer_timeout_secs.unwrap_or(900),
      j,
    )
    .await?;
  }
  let until = tokio::time::Instant::now() + timeout;
  if !session.takeover {
    progress(j, "切换入口并等待 agent 重连");
    let cut: CliResult<CoreMoveStatus> = source
      .post_timeout("/api/core/move/cutover", fence, timeout)
      .await;
    if let Err(CliError::Api(e)) = cut
      && !matches!(
        e.code,
        ErrorCode::AgentOffline
          | ErrorCode::Timeout
          | ErrorCode::Internal
      )
    {
      return Err(e.into());
    }
  }
  retry_until(target, "/api/core/move/commit", fence, until).await?;
  Ok(())
}

async fn transfer(
  c: &Client,
  input: &Value,
  timeout: u64,
  j: bool,
) -> CliResult<()> {
  let stage = c.post_timeout::<_, CoreMoveStatus>(
    "/api/core/move/stage",
    input,
    Duration::from_secs(timeout + 750),
  );
  tokio::pin!(stage);
  let mut progress_tick =
    tokio::time::interval(Duration::from_secs(2));
  let mut last = String::new();
  loop {
    tokio::select! {
      result = &mut stage => return result.map(|_| ()),
      _ = progress_tick.tick(), if !j && !crate::print::is_quiet() => {
        if let Ok(Some(status)) = c.get_timeout::<Option<CoreMoveStatus>>(STATUS, Duration::from_secs(1)).await
          && let Some(progress) = status.transfer_progress
          && progress != last {
            eprintln!("{progress}");
            last = progress;
          }
      }
    }
  }
}

async fn roll_back(
  current: &Client,
  old: &Client,
  session: &Session,
  fence: &Value,
  timeout: Duration,
) -> CliResult<CoreMoveStatus> {
  let path = "/api/core/move/rollback";
  if session.takeover || !current.is_for(old.base()) {
    let reply: CliResult<CoreMoveStatus> =
      current.post_timeout(path, fence, RPC).await;
    match reply {
      Ok(status) if status.phase == "unfrozen" => return Ok(status),
      Ok(_) => {}
      Err(CliError::Api(e))
        if matches!(
          e.code,
          ErrorCode::Timeout
            | ErrorCode::AgentOffline
            | ErrorCode::Internal
            | ErrorCode::Busy
        ) => {}
      Err(e) => return Err(e),
    }
  }
  retry_until(old, path, fence, tokio::time::Instant::now() + timeout + Duration::from_secs(40)).await
    .map_err(|error| match error {
      CliError::Api(e) if matches!(e.code, ErrorCode::Timeout | ErrorCode::Busy) => e
        .with_hint(format!(
          "确认目标控制面已隔离且无法自动重启后，在旧控制面执行 wharf ops core unfreeze-move --move-id {} --confirm core-move/unfreeze/{}/target-fenced",
          session.status.move_id, session.status.move_id,
        ))
        .suggest("wharf ops core move --status").into(),
      other => other,
    })
}

async fn move_backup(
  c: &Client,
  from: &str,
  to: &str,
  j: bool,
) -> CliResult<()> {
  let config: Value = c.get("/api/core-backup").await?;
  if config["to"] != from {
    return Ok(());
  }
  let path = "/api/core-backup/move";
  let result: ApplyResponse = c
    .post_timeout(
      path,
      &json!({"from":from, "to":to, "confirm":"backup-move/wharf-core"}),
      Duration::from_secs(480),
    )
    .await?;
  let run = wait_run(c, &result.run_id, j, &[]).await?;
  if run.status != RunStatus::Succeeded {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        "控制面已切换，备份仓库迁移失败",
      )
      .suggest("wharf ops core move --resume")
      .into(),
    );
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn cutover_rpc_retries_transient_internal() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::test_endpoint(format!(
      "http://{}",
      listener.local_addr().unwrap()
    ));
    let server = tokio::spawn(async move {
      for (status, body) in [
        (
          "500 Internal Server Error",
          r#"{"code":"Internal","message":"reloading"}"#,
        ),
        ("200 OK", r#"{"phase":"committed"}"#),
      ] {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
          header.push(socket.read_u8().await.unwrap());
        }
        assert!(header.starts_with(b"POST /api/core/move/commit "));
        socket.read_u16().await.unwrap();
        socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
      }
    });
    let result = retry_until(
      &client,
      "/api/core/move/commit",
      &json!({}),
      tokio::time::Instant::now() + Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(result.phase, "committed");
    server.await.unwrap();
  }

  #[test]
  fn core_move_requires_confirmation_on_both_command_paths() {
    for path in [
      vec!["wharf", "ops", "core", "move"],
      vec!["wharf", "core", "move"],
    ] {
      let argv: Vec<_> = path
        .into_iter()
        .chain(["--to", "s2", "--apply", "--memory", "256m"])
        .collect();
      let (cli, _) = crate::command_paths::parse(
        &crate::command_paths::app(),
        &argv,
      )
      .unwrap();
      let crate::Command::Core(crate::CoreCmd::Move(args)) =
        cli.command
      else {
        panic!("命令没有分发到 core move")
      };
      assert_eq!(args.memory, Some(256 * 1024 * 1024));
      assert!(
        matches!(confirm_to("s2", args.confirm.as_deref()), Err(CliError::Api(e)) if e.code == ErrorCode::ConfirmRequired)
      );
    }
  }
}
