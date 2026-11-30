use std::{
  io::{IsTerminal, Write},
  net::SocketAddr,
  path::PathBuf,
  time::Duration,
};

use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::OneTimeSecret,
  plan::{ApplyResponse, RunStatus},
  view::{
    CORE_MOVE_WATCHDOG_MAX_SECS, CORE_MOVE_WATCHDOG_MIN_SECS,
    CORE_MOVE_WATCHDOG_SECS, CoreMovePlan, CoreMoveStatus,
  },
};

use crate::{
  client::{CliError, CliResult, Client, Config},
  commands::{out, wait_run},
};

const RPC: Duration = Duration::from_secs(8);
// 同机校验 150 秒、仓库两次查询各 180 秒、机器检查 40 秒、连通性 20 秒。
const PREFLIGHT: Duration = Duration::from_secs(630);
const STATUS: &str = "/api/core/move/status";
const SETTLED_STATUS: &str = "/api/core/move/status?settled=true";
const CUTOVER_RPC: Duration = Duration::from_secs(300);
// 给目标同机校验和 agent 确认留时间，也给断线后的提交留一次重试。
const COMMIT_RPC: Duration = Duration::from_secs(300);

#[derive(Args)]
pub struct MoveArgs {
  /// 目标服务器名称。
  #[arg(long)]
  to: Option<String>,
  /// 继续本机或控制面记录的搬迁。
  #[arg(long)]
  resume: bool,
  /// 回退搬迁，或清除未开始的本机续做记录。
  #[arg(long)]
  rollback: bool,
  /// 查看当前搬迁状态。
  #[arg(long)]
  status: bool,
  /// 执行搬迁，省略时仅预检。
  #[arg(long, requires = "to")]
  apply: bool,
  /// 确认操作，填写 core-move/<目标服务器> 或 core-move/rollback。
  #[arg(long)]
  confirm: Option<String>,
  /// 备份需迁出时使用的服务器，默认原控制面所在服务器。
  #[arg(long, requires = "to")]
  backup_to: Option<String>,
  /// 新控制面的监听 IP:端口，默认 127.0.0.1:7700。
  #[arg(long, requires = "to")]
  listen: Option<SocketAddr>,
  /// 新控制面的 agent 连接地址，默认取控制面路由地址。
  #[arg(long, requires = "to")]
  core_url: Option<String>,
  /// 新控制面内存上限，单位 MiB，默认 256。
  #[arg(long, requires = "to", value_parser = mib)]
  memory: Option<u64>,
  /// 新控制面内存与 swap 总上限，单位 MiB，默认内存上限的两倍。
  #[arg(long, requires = "to", value_parser = mib)]
  memory_swap: Option<u64>,
  /// 从指定仓库镜像启动新控制面，默认沿用旧镜像或当前构建。
  #[arg(long, requires = "to")]
  image: Option<String>,
  /// 加密包传输方式，默认 auto。
  #[arg(long, requires = "to", value_parser = ["auto", "direct", "core-http"])]
  via: Option<String>,
  /// 加密包传输限速，单位 KiB/s。
  #[arg(long, requires = "to")]
  bwlimit: Option<u32>,
  /// 允许归档目标机上已有的控制面数据。
  #[arg(long, requires = "to")]
  archive_existing: bool,
  /// 允许目标机可用内存和 swap 低于预检门槛。
  #[arg(long, requires = "to")]
  force_memory: bool,
  /// 确认离线旧控制面已被持久隔离，允许目标提交搬迁。
  #[arg(long, conflicts_with_all = ["rollback", "status"])]
  force_fence: bool,
  /// 切流看门狗超时，单位秒，默认 540，范围 510–570。
  #[arg(long, value_parser = clap::value_parser!(u64).range(CORE_MOVE_WATCHDOG_MIN_SECS..=CORE_MOVE_WATCHDOG_MAX_SECS))]
  cutover_timeout: Option<u64>,
  /// 拉取镜像超时，单位秒，默认 540。
  #[arg(long, requires = "to", value_parser = clap::value_parser!(u64).range(1..=1800))]
  pull_timeout: Option<u64>,
  /// 加密包传输超时，单位秒，默认 900。
  #[arg(long, requires = "to", value_parser = clap::value_parser!(u64).range(1..=1800))]
  transfer_timeout: Option<u64>,
  /// 从文件读取 Wharf 登录密码。
  #[arg(long, conflicts_with = "password_env")]
  password_file: Option<PathBuf>,
  /// 从指定环境变量读取 Wharf 登录密码。
  #[arg(long)]
  password_env: Option<String>,
}

impl MoveArgs {
  fn read_password(&self) -> CliResult<OneTimeSecret> {
    let value = if let Some(path) = &self.password_file {
      let mut text = crate::bundle::read(path, 64 * 1024)?;
      if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
          text.pop();
        }
      }
      text
    } else if let Some(var) = &self.password_env {
      std::env::var(var)
        .map_err(|_| ApiError::invalid("无法读取登录密码环境变量"))?
    } else {
      if !std::io::stdin().is_terminal() {
        return Err(
          ApiError::invalid("需要终端输入 Wharf 登录密码")
            .with_hint("可以用 --password-file 或 --password-env")
            .into(),
        );
      }
      rpassword::prompt_password("输入 Wharf 登录密码：")
        .map_err(anyhow::Error::from)?
    };
    if value.is_empty()
      || value.len() > 64 * 1024
      || value.contains(['\r', '\n', '\0'])
    {
      return Err(
        ApiError::invalid("登录密码格式不适用于控制面搬迁").into(),
      );
    }
    Ok(OneTimeSecret(value))
  }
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
  #[serde(default)]
  normal_recreated: bool,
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
  password: &OneTimeSecret,
  confirm: &str,
  j: bool,
) -> CliResult<Session> {
  progress(j, "预拉镜像并冻结");
  let pull = request["pull_timeout_secs"].as_u64().unwrap_or(540);
  let mut body = request.clone();
  body["password"] = json!(password);
  let frozen: CliResult<serde::de::IgnoredAny> = c
    .post_timeout(
      "/api/core/move/freeze",
      &body,
      PREFLIGHT + Duration::from_secs(pull + 60),
    )
    .await;
  if let Err(mut error) = frozen {
    if confirmed_not_started(c).await {
      clear_local()?;
    } else if let CliError::Api(error) = &mut error {
      error.suggest.extend([
        "wharf ops core move --status".into(),
        "wharf ops core move --resume".into(),
      ]);
    }
    return Err(error);
  }
  get_session(c, confirm).await
}

async fn confirmed_not_started(c: &Client) -> bool {
  match c
    .get_timeout::<Option<CoreMoveStatus>>(SETTLED_STATUS, RPC)
    .await
  {
    Ok(None) => true,
    Ok(Some(status)) => status.phase == "done",
    Err(_) => false,
  }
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

async fn cutover_progress<T>(
  c: &Client,
  step: &str,
  request: impl Future<Output = T>,
) -> T {
  if crate::print::is_quiet() {
    return request.await;
  }
  tokio::pin!(request);
  let period = Duration::from_secs(30);
  eprintln!("控制面搬迁：{step}");
  let mut tick = tokio::time::interval_at(
    tokio::time::Instant::now() + period,
    period,
  );
  tick
    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
  loop {
    tokio::select! {
      result = &mut request => return result,
      _ = tick.tick() => {
        let detail = c.get_timeout::<Option<CoreMoveStatus>>(STATUS, Duration::from_secs(1))
          .await.ok().flatten()
          .and_then(|status| status.transfer_progress);
        if let Some(detail) = detail {
          eprintln!("控制面搬迁：{step}，{detail}");
        } else {
          eprintln!("控制面搬迁：{step}");
        }
      }
    }
  }
}

async fn retry_until(
  c: &Client,
  path: &str,
  body: &Value,
  until: tokio::time::Instant,
  rpc_timeout: Duration,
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
        remaining.min(rpc_timeout),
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
    let remaining =
      until.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
      return Err(
        ApiError::new(ErrorCode::Timeout, "等待控制面切换超时")
          .into(),
      );
    }
    tokio::time::sleep(remaining.min(Duration::from_secs(1))).await;
  }
}

fn plan_args(args: &MoveArgs, to: &str) -> Value {
  json!({
    "to":to, "listen":args.listen, "core_url":args.core_url, "backup_to":args.backup_to, "image":args.image,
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
  c.get_timeout(
    &format!(
      "/api/core/move/plan?{}",
      url.query().unwrap_or_default()
    ),
    PREFLIGHT,
  )
  .await
}

pub(crate) async fn run(
  c: &Client,
  args: MoveArgs,
  j: bool,
) -> CliResult<()> {
  let mut local = local_state()?;
  if args.rollback
    && let Some(state) = &local
  {
    let source = if c.is_for(&state.source_url) {
      None
    } else {
      Some(c.retarget(&state.source_url).await?)
    };
    let source = source.as_ref().unwrap_or(c);
    if matches!(
      source
        .get_timeout::<Option<CoreMoveStatus>>(SETTLED_STATUS, RPC)
        .await,
      Ok(None)
    ) {
      clear_local()?;
      out(j, &json!({"phase":"unfrozen"}), |_| {
        println!("已清除本机残留的搬迁记录");
      });
      return Ok(());
    }
  }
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

  let mut password = None;
  let mut planned_target = None;
  let (session, source, confirm) = if let Some(to) =
    args.to.as_deref()
  {
    let mut body = plan_args(&args, to);
    let requested = if args.apply {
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
      let confirm = confirm_to(to, args.confirm.as_deref())?;
      password = Some(args.read_password()?);
      Some(confirm)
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
        println!("控制面地址 {}", p.core_url);
        println!("控制面镜像 {}", p.image);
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
    body["confirm"] = json!(confirm);
    body["pull_timeout_secs"] = json!(args.pull_timeout);
    body["cutover_timeout_secs"] = json!(args.cutover_timeout);
    body["source_url"] = json!(c.base());
    if !c.is_for(&plan.core_url) {
      planned_target = Some(c.retarget(&plan.core_url).await?);
    }
    let mut state = Local {
      source_url: c.base().into(),
      target_url: plan.core_url,
      to: to.into(),
      preparing: Some(body),
    };
    state.write()?;
    let session = freeze(
      c,
      state.preparing.as_ref().unwrap(),
      password.as_ref().unwrap(),
      &confirm,
      j,
    )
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
    if !args.rollback
      && let Some(request) =
        local.as_ref().and_then(|state| state.preparing.as_ref())
      && (matches!(&initial, Err(CliError::Api(e)) if e.code == ErrorCode::NotFound)
        || matches!(&initial, Ok(session) if session.status.phase == "done"))
    {
      password = Some(args.read_password()?);
      initial =
        freeze(c, request, password.as_ref().unwrap(), &confirm, j)
          .await;
    }
    if let Ok(session) = initial.as_ref()
      && !args.rollback
      && !session.takeover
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
  let target_client = if let Some(target) = planned_target
    .filter(|target| target.is_for(&session.plan.core_url))
  {
    Some(target)
  } else if !c.is_for(&session.plan.core_url) {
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
      .unwrap_or(CORE_MOVE_WATCHDOG_SECS)
      .max(CORE_MOVE_WATCHDOG_MIN_SECS),
  );
  if args.rollback {
    let status =
      roll_back(source, old, &session, &fence, timeout).await?;
    clear_local()?;
    print_status(j, &Some(status));
    return Ok(());
  }

  if !session.takeover
    && !matches!(
      session.status.phase.as_str(),
      "staged" | "cutting_over" | "committed" | "done"
    )
    && password.is_none()
  {
    password = Some(args.read_password()?);
  }
  let mut cutover_started =
    session.takeover || session.status.phase == "cutting_over";
  let cut = prepare_and_switch(
    source,
    target,
    &session,
    password.as_ref(),
    &fence,
    timeout,
    j,
    &mut cutover_started,
  )
  .await;
  if let Err(error) = cut {
    if should_auto_rollback(
      &session.status.phase,
      args.force_fence,
      cutover_started,
    ) {
      progress(j, "执行回退");
      if roll_back(target, old, &session, &fence, timeout)
        .await
        .is_ok()
      {
        clear_local()?;
      } else {
        return Err(partial(error, j));
      }
    } else if !matches!(
      session.status.phase.as_str(),
      "committed" | "done"
    ) {
      return Err(partial(error, j));
    }
    return Err(error);
  }
  let (status, completed) =
    finish_after_commit(target, &session, fence, j).await?;
  if completed {
    clear_local()?;
  }
  print_status(j, &Some(status));
  Ok(())
}

fn error_reason(error: &CliError) -> String {
  match error {
    CliError::Api(error) => error.message.clone(),
    CliError::Exit(_) => "备份仓库迁移失败".into(),
  }
}

async fn finish_after_commit(
  target: &Client,
  session: &Session,
  fence: Value,
  j: bool,
) -> CliResult<(CoreMoveStatus, bool)> {
  if session.status.phase == "done" {
    return Ok((session.status.clone(), true));
  }
  let backup_only =
    session.status.phase == "committed" && session.normal_recreated;
  let mut status = if backup_only {
    session.status.clone()
  } else {
    progress(j, "重建正常模式的控制面");
    retry_until(
      target,
      "/api/core/move/finish",
      &fence,
      tokio::time::Instant::now() + Duration::from_secs(150),
      RPC,
    )
    .await
    .map_err(|error| partial(error, j))?
  };
  if status.phase == "done" {
    return Ok((status, true));
  }
  if let Some(backup_to) = &session.plan.backup_to {
    progress(j, "迁移控制面备份仓库");
    if let Err(error) =
      move_backup(target, &session.status.to, backup_to, j).await
    {
      let reason = error_reason(&error);
      let resume_cmd = format!(
        "wharf ops core move --resume --confirm core-move/{}",
        session.status.to
      );
      if backup_only {
        return Err(partial(
          ApiError::new(
            ErrorCode::AgentFailed,
            format!("控制面已切换，备份仓库仍未迁移：{reason}"),
          )
          .suggest(resume_cmd)
          .into(),
          j,
        ));
      }
      status
        .warnings
        .push(format!("已切换成功，备份仓库未迁移：{reason}"));
      status
        .warnings
        .push(format!("单独续做迁移备份仓库：{resume_cmd}"));
      return Ok((status, false));
    }
  }
  let mut complete = fence;
  complete["complete"] = json!(true);
  let status = retry_until(
    target,
    "/api/core/move/finish",
    &complete,
    tokio::time::Instant::now() + Duration::from_secs(45),
    RPC,
  )
  .await
  .map_err(|error| partial(error, j))?;
  Ok((status, true))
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

fn should_auto_rollback(
  phase: &str,
  force_fence: bool,
  cutover_started: bool,
) -> bool {
  if matches!(phase, "committed" | "done") {
    return false;
  }
  !(force_fence && cutover_started)
}

#[allow(clippy::too_many_arguments)]
async fn prepare_and_switch(
  source: &Client,
  target: &Client,
  session: &Session,
  password: Option<&OneTimeSecret>,
  fence: &Value,
  timeout: Duration,
  j: bool,
  cutover_started: &mut bool,
) -> CliResult<()> {
  if matches!(session.status.phase.as_str(), "committed" | "done") {
    return Ok(());
  }
  if !session.takeover
    && !matches!(
      session.status.phase.as_str(),
      "staged" | "cutting_over"
    )
  {
    let mut request = fence.clone();
    request["password"] = json!(
      password
        .ok_or_else(|| ApiError::invalid("缺少 Wharf 登录密码"))?
    );
    progress(j, "导出加密包");
    let _: Value = source
      .post_timeout(
        "/api/core/move/export",
        &request,
        Duration::from_secs(240),
      )
      .await?;
    progress(j, "传输并离线还原");
    transfer(
      source,
      &request,
      session.plan.transfer_timeout_secs.unwrap_or(900),
      j,
    )
    .await?;
  }
  *cutover_started = true;
  let until =
    tokio::time::Instant::now() + timeout + Duration::from_secs(90);
  if !session.takeover {
    let cut: CliResult<CoreMoveStatus> = cutover_progress(
      source,
      &format!(
        "POST /api/core/move/cutover（源机 {} 与目标机 {} 的 agent 执行切流）",
        session.status.from, session.status.to
      ),
      source.post_timeout("/api/core/move/cutover", fence, CUTOVER_RPC),
    )
    .await;
    if let Err(CliError::Api(e)) = cut {
      if !matches!(
        e.code,
        ErrorCode::AgentOffline
          | ErrorCode::Timeout
          | ErrorCode::Internal
      ) {
        return Err(e.into());
      }
      if !crate::print::is_quiet() {
        eprintln!(
          "控制面搬迁：POST /api/core/move/cutover 返回 {:?}",
          e.code
        );
      }
    }
  }
  cutover_progress(
    target,
    &format!(
      "POST /api/core/move/commit（目标控制面等待 {} 和 {} 的 agent 重连）",
      session.status.from, session.status.to
    ),
    retry_until(target, "/api/core/move/commit", fence, until, COMMIT_RPC),
  )
  .await?;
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
  retry_until(old, path, fence, tokio::time::Instant::now() + timeout + Duration::from_secs(40), RPC).await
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
      Duration::from_secs(600),
    )
    .await?;
  let run = wait_run(c, &result.run_id, j, &[]).await?;
  if run.status != RunStatus::Succeeded {
    let detail = run
      .steps
      .iter()
      .find_map(|step| {
        step.error.as_ref().map(|e| e.message.as_str())
      })
      .unwrap_or("备份仓库迁移失败");
    return Err(
      ApiError::new(ErrorCode::AgentFailed, detail)
        .suggest(format!(
          "wharf ops core move --resume --confirm core-move/{from}"
        ))
        .into(),
    );
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn commit_retries_after_stalled_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::test_endpoint(format!(
      "http://{}",
      listener.local_addr().unwrap()
    ));
    let server = tokio::spawn(async move {
      let (_stalled, _) = listener.accept().await.unwrap();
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
      Duration::from_secs(1),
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

  #[test]
  fn core_move_options_all_have_help() {
    let command = MoveArgs::augment_args(clap::Command::new("move"));
    for arg in command.get_arguments() {
      assert!(arg.get_help().is_some(), "{}", arg.get_id());
    }
  }

  #[test]
  fn force_fence_skips_auto_rollback_only_after_cutover() {
    assert!(should_auto_rollback("staged", false, true));
    assert!(should_auto_rollback("staged", true, false));
    assert!(!should_auto_rollback("staged", true, true));
    assert!(!should_auto_rollback("cutting_over", true, true));
    assert!(!should_auto_rollback("committed", false, false));
    assert!(!should_auto_rollback("done", false, false));
  }

  #[tokio::test]
  async fn backup_failure_after_commit_reports_warning_and_resume_only_migrates_backup()
   {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_req(
      socket: &mut tokio::net::TcpStream,
    ) -> (String, String) {
      let mut raw = Vec::new();
      while !raw.ends_with(b"\r\n\r\n") {
        raw.push(socket.read_u8().await.unwrap());
      }
      let head = String::from_utf8(raw).unwrap();
      let first = head.lines().next().unwrap().to_string();
      let len = head
        .lines()
        .find_map(|line| {
          let (k, v) = line.split_once(':')?;
          k.eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
        })
        .unwrap_or(0);
      let mut body = vec![0u8; len];
      if len > 0 {
        socket.read_exact(&mut body).await.unwrap();
      }
      (first, String::from_utf8(body).unwrap())
    }

    async fn reply(
      socket: &mut tokio::net::TcpStream,
      status: &str,
      body: &str,
    ) {
      let raw = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
      );
      socket.write_all(raw.as_bytes()).await.unwrap();
    }

    // 阶段 1：切流已提交，重建正常模式后备份迁移失败 -> 不报错退出，输出提醒和续做命令。
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::test_endpoint(format!(
      "http://{}",
      listener.local_addr().unwrap()
    ));
    let server = tokio::spawn(async move {
      let (mut s, _) = listener.accept().await.unwrap();
      let (line, body) = read_req(&mut s).await;
      assert!(line.starts_with("POST /api/core/move/finish "));
      assert!(!body.contains("\"complete\":true"));
      reply(
        &mut s,
        "200 OK",
        r#"{"move_id":"m1","from":"s1","to":"s2","phase":"committed","started_at":1}"#,
      )
      .await;

      let (mut s, _) = listener.accept().await.unwrap();
      let (line, _) = read_req(&mut s).await;
      assert!(line.starts_with("GET /api/core-backup "));
      reply(&mut s, "200 OK", r#"{"to":"s2"}"#).await;

      let (mut s, _) = listener.accept().await.unwrap();
      let (line, _) = read_req(&mut s).await;
      assert!(line.starts_with("POST /api/core-backup/move "));
      reply(
        &mut s,
        "400 Bad Request",
        r#"{"code":"InvalidInput","message":"s2 连不上 s1 的内网地址，不能迁移备份仓库"}"#,
      )
      .await;
    });

    let mut session = Session {
      status: CoreMoveStatus {
        move_id: "m1".into(),
        from: "s1".into(),
        to: "s2".into(),
        phase: "committed".into(),
        started_at: 1,
        transfer_progress: None,
        warnings: vec![],
      },
      plan: CoreMovePlan {
        from: "s1".into(),
        to: "s2".into(),
        backup_to: Some("s1".into()),
        ..Default::default()
      },
      takeover: true,
      normal_recreated: false,
      source_url: None,
      cutover_timeout_secs: None,
      fence_token: OneTimeSecret("tok".into()),
    };
    let fence = session.fence("core-move/s2");
    let (status, completed) =
      finish_after_commit(&client, &session, fence.clone(), true)
        .await
        .unwrap();
    server.await.unwrap();
    assert!(!completed);
    assert_eq!(status.phase, "committed");
    assert!(
      status
        .warnings
        .iter()
        .any(|w| w.contains("已切换成功，备份仓库未迁移"))
    );
    assert!(status.warnings.iter().any(|w| {
      w.contains(
        "wharf ops core move --resume --confirm core-move/s2",
      )
    }));

    // 阶段 2：--resume 在 committed + normal_recreated 状态只补迁移备份仓库并收尾。
    session.normal_recreated = true;
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::test_endpoint(format!(
      "http://{}",
      listener.local_addr().unwrap()
    ));
    let server = tokio::spawn(async move {
      let (mut s, _) = listener.accept().await.unwrap();
      let (line, _) = read_req(&mut s).await;
      assert!(
        line.starts_with("GET /api/core-backup "),
        "committed 续做不应重复重建控制面，实际首个请求：{line}"
      );
      reply(&mut s, "200 OK", r#"{"to":"s2"}"#).await;

      let (mut s, _) = listener.accept().await.unwrap();
      let (line, _) = read_req(&mut s).await;
      assert!(line.starts_with("POST /api/core-backup/move "));
      reply(&mut s, "200 OK", r#"{"run_id":"r1"}"#).await;

      let (mut s, _) = listener.accept().await.unwrap();
      let (line, _) = read_req(&mut s).await;
      assert!(line.starts_with("GET /api/runs/r1 "));
      reply(
        &mut s,
        "200 OK",
        r#"{"run_id":"r1","plan_id":"","status":"succeeded","started_at":"2026-11-30T00:00:00Z","steps":[]}"#,
      )
      .await;

      let (mut s, _) = listener.accept().await.unwrap();
      let (line, body) = read_req(&mut s).await;
      assert!(line.starts_with("POST /api/core/move/finish "));
      assert!(body.contains("\"complete\":true"));
      reply(
        &mut s,
        "200 OK",
        r#"{"move_id":"m1","from":"s1","to":"s2","phase":"done","started_at":1}"#,
      )
      .await;
    });
    let (status, completed) =
      finish_after_commit(&client, &session, fence, true)
        .await
        .unwrap();
    server.await.unwrap();
    assert!(completed);
    assert_eq!(status.phase, "done");
  }
}
