//! 升级服务器上的 agent：让它拉和控制面同一构建号的镜像换掉自己，
//! 再等新 agent 连回来、上报的构建号对得上。
//! 控制面自己也这样升级：由同机的 agent 起接班容器换掉控制面。

use std::{sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, State},
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, BUILD, ErrorCode, VERSION,
  agent::{
    AgentOp, CoreMoveCheckJob, CoreMoveCheckResult, PullPolicy,
    UpgradeJob, UpgradePreparation, UpgradeResult,
  },
  plan::ApplyResponse,
  view::{AuditEntry, Perm},
};

use crate::{
  api::ApiResult, auth::Auth, hub::ProgressFn, planner::Step,
  snapshot, state::AppState,
};

/// 旧 agent（未上报 `upgrade_pull_v2` 能力位）沿用的单次升级超时。
const LEGACY_PULL_TIMEOUT: Duration = Duration::from_secs(600);
/// 拉镜像连续无层进展（层下载/解压数未变化）的超时上限（3 分钟）。
pub(crate) const PULL_STALL_TIMEOUT: Duration =
  Duration::from_secs(180);
/// 控制面侧无进展超时宽限，优先让 agent 侧先收尾并带回更完整的层数与错误细节。
const PULL_STALL_GRACE: Duration = Duration::from_secs(15);
/// agent 升级拉镜像的总时长上限（30 分钟）。
pub(crate) const PULL_MAX_TIMEOUT: Duration =
  Duration::from_secs(30 * 60);
/// 镜像已拉好后的换容器阶段较短超时（3 分钟）。
pub(crate) const SWAP_TIMEOUT: Duration = Duration::from_secs(180);
/// 接班容器有进展时就绪等待最长续期到 600 秒，失败再回滚旧容器，这里多留充足余量。
pub(crate) const RECONNECT_WAIT: Duration = Duration::from_secs(660);
/// agent 连上后立刻上报，留够这么长时间再看构建号。
const FIRST_REPORT_WAIT: Duration = Duration::from_secs(15);

/// 拉控制面镜像的最长总时长（家里出口慢，给足），短于 CLI 的 CORE_UPGRADE_REQUEST（750 秒）。
pub(crate) const CORE_PULL_TIMEOUT: Duration =
  Duration::from_secs(540);
/// 接班容器切换与健康/就绪检查总超时（3 分钟）。
const UPGRADE_REPLACE_TOTAL_SECS: u64 = 180;
/// 控制面开始服务时打的日志，见 main.rs。
const CORE_READY: &str = " 监听 ";
/// 升级控制面前登记的待确认记录，重启后核对是否回滚到旧容器。
const CORE_PENDING_KEY: &str = "upgrade.core_pending";
/// 重启后最多等多久让同机 agent 连回以附带接班容器日志。
const ROLLBACK_LOG_WAIT: Duration = Duration::from_secs(25);

#[derive(Clone, Copy)]
pub(crate) struct AgentUpgradeTimeouts {
  pub pull_stall: Duration,
  pub pull_stall_grace: Duration,
  pub pull_max: Duration,
  pub swap: Duration,
  pub legacy_pull: Duration,
}

impl Default for AgentUpgradeTimeouts {
  fn default() -> Self {
    Self {
      pull_stall: PULL_STALL_TIMEOUT,
      pull_stall_grace: PULL_STALL_GRACE,
      pull_max: PULL_MAX_TIMEOUT,
      swap: SWAP_TIMEOUT,
      legacy_pull: LEGACY_PULL_TIMEOUT,
    }
  }
}

/// 解析 agent 发回的逐层进度：`镜像层：已下载 x/y，已解压 z/y`。
pub(crate) fn parse_layer_progress(
  line: &str,
) -> Option<(usize, usize, usize)> {
  let rest = line.strip_prefix("镜像层：已下载 ")?;
  let (dl, ex) = rest.split_once("，已解压 ")?;
  let (downloaded, total_dl) = dl.split_once('/')?;
  let (extracted, total_ex) = ex.split_once('/')?;
  let downloaded: usize = downloaded.parse().ok()?;
  let total_dl: usize = total_dl.parse().ok()?;
  let extracted: usize = extracted.parse().ok()?;
  let total_ex: usize = total_ex.parse().ok()?;
  let total = total_dl.max(total_ex);
  (total > 0).then_some((downloaded, extracted, total))
}

#[derive(Default)]
pub(crate) struct PullProgressTracker {
  current: Option<(usize, usize, usize)>,
  best: Option<(usize, usize)>,
  candidates: std::collections::HashSet<String>,
  pull_done: bool,
}

impl PullProgressTracker {
  /// 返回 `true` 表示观察到真实拉取进展（层下载/解压数变化，或首次切换到新镜像源）。
  /// `仍在拉取，已用 N 分钟` 等心跳行与重复层数行不会刷新无进展计时器。
  pub(crate) fn observe(&mut self, line: &str) -> bool {
    if let Some((downloaded, extracted, total)) =
      parse_layer_progress(line)
    {
      let advanced =
        self.current != Some((downloaded, extracted, total));
      self.current = Some((downloaded, extracted, total));
      if self
        .best
        .is_none_or(|(bp, bt)| (downloaded, total) > (bp, bt))
      {
        self.best = Some((downloaded, total));
      }
      return advanced;
    }
    if line.starts_with("已拉取 ") || line.starts_with("启动接班容器")
    {
      self.pull_done = true;
      return false;
    }
    if let Some(candidate) = line.strip_prefix("拉取 ")
      && !candidate.is_empty()
    {
      self.current = None;
      return self.candidates.insert(candidate.to_string());
    }
    false
  }

  pub(crate) fn best_layers(&self) -> Option<(usize, usize)> {
    self.best
  }

  fn incomplete_layers(&self) -> Option<(usize, usize)> {
    if self.pull_done { None } else { self.best }
  }
}

fn attach_pull_resume_hint(
  mut err: ApiError,
  layers: Option<(usize, usize)>,
) -> ApiError {
  let Some((pulled, total)) = layers.filter(|&(_, total)| total > 0)
  else {
    return err;
  };
  let resume = format!("镜像已拉取 {pulled}/{total} 层，重试会续传");
  match err.hint.take() {
    Some(existing) if existing.contains("重试会续传") => {
      err.hint = Some(existing);
    }
    Some(existing) if !existing.is_empty() => {
      err.hint = Some(format!("{resume}；{existing}"));
    }
    _ => {
      err.hint = Some(resume);
    }
  }
  err
}

/// 本地构建的控制面没有构建号，不判断落后。
pub fn outdated(agent_build: Option<&str>) -> bool {
  outdated_for(agent_build, BUILD)
}

fn outdated_for(
  agent_build: Option<&str>,
  current_build: &str,
) -> bool {
  current_build != "dev" && agent_build != Some(current_build)
}

/// `POST /api/servers/{name}/upgrade`
pub async fn upgrade_now(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<ApplyResponse> {
  auth.require(Perm::Admin)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(crate::world::server_not_found(&name).into());
  }
  if !s.hub.is_online(&name) {
    return Err(crate::hub::offline(&name).into());
  }
  Ok(Json(
    crate::apply::start_task_by(
      s.clone(),
      format!("升级 {name} 的 agent"),
      Step::AgentUpgrade { server: name },
      Some(crate::apply::format_actor(&auth)),
    )
    .await?,
  ))
}

/// `POST /api/servers/upgrade`：升级全部在线、版本落后的 agent。
/// 都是最新时 `run_id` 为空。
pub async fn upgrade_outdated(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  Ok(Json(
    match start_outdated(&s, crate::apply::format_actor(&auth))
      .await?
    {
      Some(r) => json!({ "run_id": r.run_id }),
      None => json!({ "run_id": null }),
    },
  ))
}

async fn start_outdated(
  s: &Arc<AppState>,
  actor: String,
) -> Result<Option<ApplyResponse>, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let mut servers = Vec::new();
  for name in snap.world.servers.keys() {
    if s.hub.is_online(name)
      && outdated(reported_build(s, name).await?.as_deref())
    {
      servers.push(name.clone());
    }
  }
  start_outdated_servers(s, servers, actor).await
}

async fn start_outdated_servers(
  s: &Arc<AppState>,
  servers: Vec<String>,
  actor: String,
) -> Result<Option<ApplyResponse>, ApiError> {
  if servers.is_empty() {
    return Ok(None);
  }
  let title = format!("升级 {} 的 agent", servers.join("、"));
  crate::apply::start_task_by(
    s.clone(),
    title,
    Step::AgentUpgrades { servers },
    Some(actor),
  )
  .await
  .map(Some)
}

/// 一台失败不影响其余的。
pub async fn upgrade_each(
  state: &AppState,
  servers: &[String],
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let mut failed = Vec::new();
  let mut hints = Vec::new();
  for server in servers {
    if cancel.is_cancelled() {
      return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
    }
    progress(format!("升级 {server}"));
    match upgrade(state, server, progress.clone(), cancel).await {
      Ok(()) => progress(format!("✓ {server}")),
      Err(e) => {
        progress(format!("✗ {server}：{e}"));
        if let Some(hint) = &e.hint {
          hints.push(format!("{server}：{hint}"));
        }
        failed.push(server.as_str());
      }
    }
  }
  // 升级过程中的定时探测会碰上 agent 换容器、探测端口没人应答，记成不通；升级完重新探测一遍。
  progress("重新探测机器之间的连通性".into());
  if let Err(e) = crate::network::probe_all(state).await {
    progress(format!("探测失败：{}", e.message));
  }
  if failed.is_empty() {
    Ok(())
  } else {
    let mut err = ApiError::new(
      ErrorCode::AgentFailed,
      format!("{} 没有升级成功", failed.join("、")),
    );
    if !hints.is_empty() {
      err = err.with_hint(hints.join("；"));
    }
    Err(err)
  }
}

/// 升级控制面时带上 `then_agents`：新控制面起来、agent 都连上后自己接着升级 agent。
const AGENTS_AFTER_KEY: &str = "upgrade.agents_after";
/// 多轮跟升耗尽后仍未升上来的服务器列表，供 `views::status` 输出漏升告警。
const AGENTS_MISSED_KEY: &str = "upgrade.agents_missed";
/// 新控制面启动后的分轮重试间隔（每轮仅在临界区短暂持 `background_write`，绝不跨 sleep）。
const AGENTS_AFTER_DELAYS: &[Duration] = &[
  Duration::from_secs(60),
  Duration::from_secs(60),
  Duration::from_secs(120),
  Duration::from_secs(180),
  Duration::from_secs(300),
];

#[derive(
  Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq,
)]
struct AgentsAfterState {
  from: String,
  #[serde(default)]
  started_at: i64,
  #[serde(default)]
  expected: Vec<String>,
}

#[derive(
  Debug,
  Clone,
  Default,
  serde::Serialize,
  serde::Deserialize,
  PartialEq,
  Eq,
)]
struct AgentsMissedState {
  build: String,
  servers: Vec<String>,
}

fn parse_agents_after(raw: &str) -> AgentsAfterState {
  serde_json::from_str::<AgentsAfterState>(raw).unwrap_or_else(|_| {
    AgentsAfterState {
      from: raw.to_string(),
      started_at: 0,
      expected: Vec::new(),
    }
  })
}

async fn clear_missed_server(state: &AppState, server: &str) {
  let server = server.to_string();
  let _ = state
    .db
    .call(move |c| {
      let Some(raw) = crate::db::setting(c, AGENTS_MISSED_KEY)?
      else {
        return Ok(());
      };
      let Ok(mut missed) =
        serde_json::from_str::<AgentsMissedState>(&raw)
      else {
        crate::db::set_setting(c, AGENTS_MISSED_KEY, None)?;
        return Ok(());
      };
      let before = missed.servers.len();
      missed.servers.retain(|s| s != &server);
      if missed.servers.is_empty() {
        crate::db::set_setting(c, AGENTS_MISSED_KEY, None)?;
      } else if missed.servers.len() != before {
        let json = serde_json::to_string(&missed)
          .map_err(crate::db::json_err)?;
        crate::db::set_setting(c, AGENTS_MISSED_KEY, Some(&json))?;
      }
      Ok(())
    })
    .await;
}

/// 返回 `Ok(true)` 表示本轮已彻底收尾（无需再重试），`Ok(false)` 表示下一轮继续核查。
async fn agents_after_step(
  state: &Arc<AppState>,
  current_build: &str,
  final_round: bool,
) -> Result<bool, ApiError> {
  let Some(_write) =
    state.core_move.background_write("自动升级 agent")
  else {
    return Ok(false);
  };
  if state.is_safe_mode() {
    return Ok(true);
  }
  let raw = state
    .db
    .call(|c| crate::db::setting(c, AGENTS_AFTER_KEY))
    .await?;
  let Some(raw) = raw else {
    return Ok(true);
  };
  let pending = parse_agents_after(&raw);
  // 升级失败时接班容器恢复的是旧控制面，构建号对不上就不升 agent。
  if pending.from == current_build {
    state
      .db
      .call(|c| crate::db::set_setting(c, AGENTS_AFTER_KEY, None))
      .await?;
    return Ok(true);
  }
  let snap = snapshot::load(&state.db).await?;
  let mut online_outdated = Vec::new();
  let mut remaining = Vec::new();
  for name in snap.world.servers.keys() {
    let build = reported_build(state, name).await?;
    let need = outdated_for(build.as_deref(), current_build);
    if !need {
      continue;
    }
    if state.hub.is_online(name) {
      online_outdated.push(name.clone());
    }
    remaining.push(name.clone());
  }
  if remaining.is_empty() {
    state
      .db
      .call(|c| {
        crate::db::set_setting(c, AGENTS_AFTER_KEY, None)?;
        crate::db::set_setting(c, AGENTS_MISSED_KEY, None)
      })
      .await?;
    return Ok(true);
  }
  if !online_outdated.is_empty()
    && let Err(e) = start_outdated_servers(
      state,
      online_outdated,
      "自动更新".into(),
    )
    .await
  {
    tracing::warn!("升级控制面后接着升级 agent 失败：{e}");
  }
  if final_round {
    let missed = AgentsMissedState {
      build: current_build.to_string(),
      servers: remaining,
    };
    let json =
      serde_json::to_string(&missed).map_err(crate::db::json_err)?;
    state
      .db
      .call(move |c| {
        crate::db::set_setting(c, AGENTS_MISSED_KEY, Some(&json))?;
        crate::db::set_setting(c, AGENTS_AFTER_KEY, None)
      })
      .await?;
    return Ok(true);
  }
  Ok(false)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PendingCoreUpgrade {
  from_build: String,
  target_image: String,
  actor: String,
  server: String,
  container_id: String,
  started_at: i64,
}

fn current_container_id() -> Option<String> {
  std::fs::read_to_string("/proc/self/mountinfo")
    .ok()
    .and_then(|m| wharf_api_types::agent::container_id(&m))
}

fn core_health_url(state: &AppState) -> String {
  let addr = state.core_move.listen().unwrap_or_else(|| {
    std::net::SocketAddr::from(([127, 0, 0, 1], state.listen_port))
  });
  let ip = match addr.ip() {
    std::net::IpAddr::V4(v4) if v4.is_unspecified() => {
      std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }
    std::net::IpAddr::V6(v6) if v6.is_unspecified() => {
      std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    }
    other => other,
  };
  format!(
    "http://{}/healthz",
    std::net::SocketAddr::new(ip, addr.port())
  )
}

pub(crate) fn build_core_upgrade_job(
  state: &AppState,
  server: &str,
  pull: PullPolicy,
  container_id: String,
  tag: Option<String>,
) -> UpgradeJob {
  let safe_upgrade = state.hub.supports_safe_upgrade(server);
  let upgrade_pull_v2 = state.hub.supports_upgrade_pull_v2(server);
  UpgradeJob {
    tag,
    pull,
    container: Some(container_id),
    ready: Some(CORE_READY.into()),
    expected_image: None,
    health_url: safe_upgrade.then(|| core_health_url(state)),
    total_timeout_secs: safe_upgrade
      .then_some(UPGRADE_REPLACE_TOTAL_SECS),
    pull_stall_timeout_secs: upgrade_pull_v2
      .then_some(PULL_STALL_TIMEOUT.as_secs()),
    pull_max_timeout_secs: upgrade_pull_v2
      .then_some(CORE_PULL_TIMEOUT.as_secs()),
    keep_old_image: false,
    rollback_image: None,
    restore_snapshot: None,
  }
}

async fn save_pending_core_upgrade(
  state: &AppState,
  pending: &PendingCoreUpgrade,
) -> Result<(), ApiError> {
  let raw =
    serde_json::to_string(pending).map_err(crate::db::json_err)?;
  state
    .db
    .call(move |c| {
      crate::db::set_setting(c, CORE_PENDING_KEY, Some(&raw))
    })
    .await
}

async fn clear_pending_core_upgrade(
  state: &AppState,
) -> Result<(), ApiError> {
  state
    .db
    .call(|c| crate::db::set_setting(c, CORE_PENDING_KEY, None))
    .await
}

fn format_rollback_detail(
  pending: &PendingCoreUpgrade,
  helper_log: &str,
) -> String {
  let target = if pending.target_image.is_empty() {
    "新版本"
  } else {
    pending.target_image.as_str()
  };
  let mut detail = format!(
    "控制面升级到 {target} 失败，已自动回滚到旧版本（构建 {}）",
    pending.from_build
  );
  let excerpt: Vec<&str> = helper_log
    .lines()
    .map(str::trim)
    .filter(|line| !line.is_empty())
    .rev()
    .take(5)
    .collect::<Vec<_>>()
    .into_iter()
    .rev()
    .collect();
  if !excerpt.is_empty() {
    detail.push_str("。助手日志：");
    detail.push_str(&excerpt.join(" | "));
  }
  detail
}

/// 控制面启动时调用：检查上一次控制面升级是否失败回滚，若是则写入操作记录与告警。
pub fn spawn_upgrade_recovery(state: Arc<AppState>) {
  tokio::spawn(async move {
    check_pending_core_upgrade(
      &state,
      current_container_id(),
      ROLLBACK_LOG_WAIT,
    )
    .await;
  });
}

async fn check_pending_core_upgrade(
  state: &AppState,
  self_container_id: Option<String>,
  agent_wait: Duration,
) {
  let raw = match state
    .db
    .call(|c| crate::db::setting(c, CORE_PENDING_KEY))
    .await
  {
    Ok(Some(v)) => v,
    Ok(None) => return,
    Err(e) => {
      tracing::warn!("读取控制面升级状态失败：{e}");
      return;
    }
  };
  let Ok(pending) = serde_json::from_str::<PendingCoreUpgrade>(&raw)
  else {
    if state.is_safe_mode() {
      return;
    }
    if let Some(_write) =
      state.core_move.background_write("清理无效控制面升级状态")
    {
      let _ = clear_pending_core_upgrade(state).await;
    }
    return;
  };
  let rolled_back = match self_container_id.as_deref() {
    Some(cur) => cur == pending.container_id,
    None => BUILD != "dev" && BUILD == pending.from_build,
  };
  let log = if rolled_back {
    let deadline = tokio::time::Instant::now() + agent_wait;
    while !state.hub.is_online(&pending.server)
      && tokio::time::Instant::now() < deadline
    {
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if state.hub.is_online(&pending.server) {
      let cancel = CancellationToken::new();
      raw_helper_log(state, &pending.server, &cancel).await
    } else {
      String::new()
    }
  } else {
    String::new()
  };

  if state.is_safe_mode() {
    return;
  }
  let Some(_write) =
    state.core_move.background_write("记录控制面升级回滚")
  else {
    return;
  };
  let cleared = state
    .db
    .call(|c| {
      let existing = crate::db::setting(c, CORE_PENDING_KEY)?;
      if existing.is_some() {
        crate::db::set_setting(c, CORE_PENDING_KEY, None)?;
      }
      Ok(existing)
    })
    .await;
  if !matches!(cleared, Ok(Some(_))) || !rolled_back {
    return;
  }
  let detail = format_rollback_detail(&pending, &log);
  let now = crate::db::now_ms();
  let duration_ms = now.saturating_sub(pending.started_at).max(0);
  let _ = crate::audit::insert(
    state,
    AuditEntry {
      id: 0,
      at: now,
      kind: "api".into(),
      actor: pending.actor.clone(),
      method: "upgrade_rollback".into(),
      path: "/api/upgrade".into(),
      status: Some(500),
      duration_ms: Some(duration_ms),
      detail: Some(detail.clone()),
      source: None,
    },
  )
  .await;
  crate::rules::notice(
    state,
    "core_upgrade_rollback",
    Some(&pending.server),
    None,
    false,
    crate::notify::Event {
      title: "控制面升级失败，已自动回滚到旧版本".into(),
      body: detail,
    },
  )
  .await;
}

/// 控制面启动时调用。
pub fn spawn_agents_after(state: Arc<AppState>) {
  tokio::spawn(async move {
    let last = AGENTS_AFTER_DELAYS.len() - 1;
    for (idx, delay) in AGENTS_AFTER_DELAYS.iter().enumerate() {
      tokio::time::sleep(*delay).await;
      match agents_after_step(&state, BUILD, idx == last).await {
        Ok(true) => break,
        Ok(false) => {}
        Err(e) => {
          tracing::warn!("升级控制面后自动跟升 agent 出错：{e}");
        }
      }
    }
  });
}

/// 控制面升级后未能自动跟升的 agent 告警（升级完成或删机后自动消失）。
pub async fn issues(
  state: &AppState,
  snap: &snapshot::Snapshot,
) -> Vec<wharf_api_types::view::Issue> {
  issues_for(state, snap, BUILD).await
}

async fn issues_for(
  state: &AppState,
  snap: &snapshot::Snapshot,
  current_build: &str,
) -> Vec<wharf_api_types::view::Issue> {
  if current_build == "dev" {
    return Vec::new();
  }
  let Ok(Some(raw)) = state
    .db
    .call(|c| crate::db::setting(c, AGENTS_MISSED_KEY))
    .await
  else {
    return Vec::new();
  };
  let Ok(missed) = serde_json::from_str::<AgentsMissedState>(&raw)
  else {
    return Vec::new();
  };
  if missed.build != current_build {
    return Vec::new();
  }
  missed
    .servers
    .into_iter()
    .filter(|server| snap.world.servers.contains_key(server))
    .filter(|server| {
      snap
        .agent(server)
        .and_then(|a| a.report.as_ref())
        .is_none_or(|r| r.build != current_build)
    })
    .map(|server| wharf_api_types::view::Issue {
      code: "agent_upgrade_missed".into(),
      ack: None,
      alert: None,
      level: wharf_api_types::view::IssueLevel::Warn,
      subject: Some(wharf_api_types::view::IssueSubject {
        kind: "server".into(),
        name: server.clone(),
      }),
      title: format!("控制面升级后 {server} 的 agent 未自动跟升"),
      hint: Some(format!("wharf server upgrade {server}")),
    })
    .collect()
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
pub struct UpgradeCore {
  #[serde(default)]
  pub then_agents: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub skip_snapshot: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub force: bool,
  /// 显式指定目标镜像标签（例如 `sha-4d08beb` 或 `latest`）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tag: Option<String>,
}

/// 发布 Wharf 的仓库，查有没有新构建用。
const REPO: &str = "wmgx/wharf";

fn build_tag() -> Option<String> {
  (!BUILD.is_empty() && BUILD != "dev")
    .then(|| format!("sha-{BUILD}"))
}

pub(crate) fn core_image_for_tag(tag: &str) -> String {
  let owner = REPO.split_once('/').map_or("wmgx", |(o, _)| o);
  format!("ghcr.io/{owner}/wharf-core:{tag}")
}

pub(crate) fn core_build_image() -> Option<String> {
  build_tag().map(|tag| core_image_for_tag(&tag))
}

pub(crate) fn latest_known_build() -> Option<String> {
  LATEST
    .lock()
    .ok()
    .and_then(|l| l.as_ref().and_then(|v| v.1.clone()))
}
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);

/// 最近一次查新构建的结果：（查的时间，更新的构建，查失败的原因）。
type Latest = (i64, Option<String>, Option<String>);
static LATEST: std::sync::Mutex<Option<Latest>> =
  std::sync::Mutex::new(None);

pub(crate) fn validate_upgrade_tag(
  raw: &str,
) -> Result<String, ApiError> {
  let tag = raw.trim();
  let ok = !tag.is_empty()
    && tag.len() <= 128
    && !tag.starts_with(['.', '-'])
    && tag.bytes().all(|b| {
      b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
    });
  if !ok {
    return Err(
      ApiError::invalid(format!("镜像标签不合法：{raw}"))
        .with_hint("例如 --tag sha-4d08beb 或 --tag latest"),
    );
  }
  Ok(tag.to_string())
}

fn image_repository(image: &str) -> &str {
  let without_digest = image.split('@').next().unwrap_or(image);
  match without_digest.rsplit_once(':') {
    Some((repo, tag)) if !tag.contains('/') => repo,
    _ => without_digest,
  }
}

fn image_tag(image: &str) -> Option<&str> {
  let without_digest = image.split('@').next().unwrap_or(image);
  match without_digest.rsplit_once(':') {
    Some((_, tag)) if !tag.contains('/') && !tag.is_empty() => {
      Some(tag)
    }
    _ => None,
  }
}

fn is_pinned_image(image: &str) -> bool {
  image.contains('@')
    || image_tag(image).is_some_and(|tag| {
      tag.strip_prefix("sha-").is_some_and(|s| !s.is_empty())
    })
}

fn is_official_core_repo(image: &str) -> bool {
  let Some((owner, _)) = REPO.split_once('/') else {
    return false;
  };
  let official = format!("ghcr.io/{owner}/wharf-core");
  image_repository(image).eq_ignore_ascii_case(&official)
}

pub(crate) fn needs_latest_check(
  requested: Option<&str>,
  current_image: Option<&str>,
) -> bool {
  if requested.is_some() {
    return false;
  }
  match current_image {
    Some(img) => {
      is_pinned_image(img)
        || (is_official_core_repo(img)
          && matches!(image_tag(img), None | Some("latest")))
    }
    None => true,
  }
}

/// 决定控制面升级发给 agent 的镜像标签：
/// - 显式 `--tag` 始终优先；
/// - 当前镜像是固定引用（`sha-*` 或 `@sha256:...`）时不再沿用当前标签，有 `newer` 升到 `sha-<newer>`，否则退回 `latest`；
/// - 官方仓库 `:latest`（或无标签）有 `newer` 升到 `sha-<newer>`，否则用 `latest`；
/// - 自定义可变标签（例如私有通道 `:stable` / 测试 `:move`）保留 `None` 按原标签拉取；
/// - 读不到当前镜像时有 `newer` 用 `sha-<newer>`，否则交由 agent 兜底处理。
pub(crate) fn resolve_core_upgrade_tag(
  requested: Option<&str>,
  current_image: Option<&str>,
  newer: Option<&str>,
) -> Option<String> {
  if let Some(tag) = requested {
    return Some(tag.to_string());
  }
  let newer_tag =
    newer.map(str::trim).filter(|s| !s.is_empty()).map(|sha| {
      if sha.starts_with("sha-") {
        sha.to_string()
      } else {
        format!("sha-{sha}")
      }
    });
  match current_image {
    Some(img)
      if is_pinned_image(img)
        || (is_official_core_repo(img)
          && matches!(image_tag(img), None | Some("latest"))) =>
    {
      Some(newer_tag.unwrap_or_else(|| "latest".to_string()))
    }
    Some(_) => None,
    None => newer_tag,
  }
}

pub(crate) fn attach_check_error(
  result: &mut UpgradeResult,
  requested_tag: Option<&str>,
  check_error: Option<String>,
) {
  if !result.started && requested_tag.is_none() {
    result.check_error = check_error;
  }
}

/// 收集控制面所在服务器配置的可回退代理（出口本机/远端代理、`git_proxy`、`pull_proxy`）。
pub(crate) fn core_check_proxies(
  snap: &snapshot::Snapshot,
  core_server: Option<&str>,
) -> Vec<wharf_providers::http::ProxyEndpoint> {
  let server = core_server
    .map(str::to_string)
    .or_else(|| crate::core_node::server_of(snap));
  let Some(server) = server else {
    return Vec::new();
  };
  let Some(row) = snap.world.servers.get(&server) else {
    return Vec::new();
  };
  let mut out = Vec::new();
  let mut push = |endpoint: wharf_providers::http::ProxyEndpoint| {
    if !endpoint.url.is_empty() && !out.contains(&endpoint) {
      out.push(endpoint);
    }
  };
  if let Some(exit) = crate::egress::via(&row.settings) {
    push(wharf_providers::http::ProxyEndpoint::from_url(
      crate::egress::local_url(),
    ));
    if let Ok(route) = crate::egress::route(exit, snap)
      && wharf_api_types::egress::via_exit(
        "api.github.com",
        route.all,
        &route.domains,
      )
    {
      push(crate::egress::proxy_endpoint(&route));
    }
  }
  for raw in [&row.settings.git_proxy, &row.settings.pull_proxy] {
    if let Some(url) = raw.as_deref().map(str::trim)
      && !url.is_empty()
    {
      push(wharf_providers::http::ProxyEndpoint::from_url(url));
    }
  }
  out
}

async fn check_latest(
  state: &AppState,
  core_server: Option<&str>,
) -> (Option<String>, Option<String>) {
  if BUILD == "dev" {
    return (None, None);
  }
  let proxies = match snapshot::load(&state.db).await {
    Ok(snap) => core_check_proxies(&snap, core_server),
    Err(e) => {
      tracing::debug!("加载快照读取更新代理失败：{}", e.message);
      Vec::new()
    }
  };
  let (newer, error) =
    match wharf_providers::http::newer_build_with_proxies(
      REPO, BUILD, &proxies,
    )
    .await
    {
      Ok(n) => (n, None),
      Err(e) => {
        tracing::debug!("查新版本失败：{e}");
        // 查失败时沿用上次查到的。
        let prev = LATEST
          .lock()
          .ok()
          .and_then(|l| l.clone())
          .and_then(|l| l.1);
        (prev, Some(e))
      }
    };
  if let Ok(mut l) = LATEST.lock() {
    *l = Some((crate::db::now_ms(), newer.clone(), error.clone()));
  }
  (newer, error)
}

async fn resolve_latest_for_upgrade(
  state: &AppState,
  core_server: &str,
) -> (Option<String>, Option<String>) {
  if BUILD == "dev" {
    let cached = LATEST.lock().ok().and_then(|l| l.clone());
    return (
      cached.as_ref().and_then(|l| l.1.clone()),
      cached.and_then(|l| l.2),
    );
  }
  match tokio::time::timeout(
    Duration::from_secs(25),
    check_latest(state, Some(core_server)),
  )
  .await
  {
    Ok(pair) => pair,
    Err(_) => {
      let prev =
        LATEST.lock().ok().and_then(|l| l.clone()).and_then(|l| l.1);
      let err = "检查最新版本超时".to_string();
      if let Ok(mut l) = LATEST.lock() {
        *l = Some((
          crate::db::now_ms(),
          prev.clone(),
          Some(err.clone()),
        ));
      }
      (prev, Some(err))
    }
  }
}

async fn inspect_core_image(
  state: &AppState,
  core: &crate::core_node::VerifiedCore,
  container_id: &str,
  cancel: &CancellationToken,
) -> Option<String> {
  let listen = state.core_move.listen().unwrap_or_else(|| {
    std::net::SocketAddr::from(([127, 0, 0, 1], state.listen_port))
  });
  let res: Result<CoreMoveCheckResult, ApiError> = core
    .call(
      state,
      AgentOp::CoreMoveCheck(CoreMoveCheckJob {
        listen,
        source_container: Some(container_id.to_string()),
      }),
      Duration::from_secs(15),
      None,
      cancel,
    )
    .await;
  match res {
    Ok(info) => info.source_image,
    Err(e) => {
      tracing::debug!(
        "读取当前控制面镜像失败，将按默认策略决定升级标签：{}",
        e.message
      );
      None
    }
  }
}

/// 启动后每 6 小时查一次有没有新构建。
pub fn spawn_check(state: Arc<AppState>) {
  tokio::spawn(async move {
    loop {
      let _ = check_latest(&state, None).await;
      tokio::time::sleep(CHECK_EVERY).await;
    }
  });
}

fn version_json() -> Value {
  let latest = LATEST.lock().ok().and_then(|l| l.clone());
  json!({
    "version": VERSION,
    "build": BUILD,
    "newer": latest.as_ref().and_then(|l| l.1.clone()),
    "checked_at": latest.as_ref().map(|l| l.0),
    "check_error": latest.and_then(|l| l.2),
    // `wharf self-update` 按这个前缀下载和控制面同一构建的 CLI。
    "cli_releases": crate::cli_dist::releases(),
    "cli_sha256": crate::cli_dist::sha256_map(),
    "cli_relay": crate::cli_dist::relay_available(),
  })
}

/// `GET /api/version`：当前构建，以及最近一次查到的更新构建（`newer`）。
pub async fn version(auth: Auth) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  Ok(Json(version_json()))
}

/// `POST /api/version/check`：马上查一次有没有新构建。
pub async fn check(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  if BUILD == "dev" {
    return Err(
      ApiError::invalid("本地构建（dev）不检查更新").into(),
    );
  }
  let _ = check_latest(&s, None).await;
  Ok(Json(version_json()))
}

/// `POST /api/upgrade`：让同机的 agent 拉最新的控制面镜像、起接班容器换掉控制面。
/// 回复之后控制面会重启；新控制面没起来时接班容器恢复旧的。
pub async fn upgrade_core(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  peer: Option<
    axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
  >,
  headers: axum::http::HeaderMap,
  body: Option<Json<UpgradeCore>>,
) -> ApiResult<UpgradeResult> {
  auth.require(Perm::Admin)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let requested_tag =
    req.tag.as_deref().map(validate_upgrade_tag).transpose()?;
  crate::upgrade_guard::check_before_upgrade(&s, req.force).await?;
  let _guard = s
    .locks
    .acquire(crate::locks::LockSpec::Global, "升级控制面")?;
  let cancel = CancellationToken::new();
  let core = crate::core_node::require_verified(&s, &cancel).await?;
  _guard.silence_alerts(
    [crate::rules::op_silence::Target::Server(
      core.server.clone(),
    )]
    .into(),
    "升级控制面".into(),
  );
  let id = core.container_id.clone().ok_or_else(|| {
    ApiError::invalid("控制面不在容器里运行，不能自动升级")
  })?;
  if outdated(reported_build(&s, &core.server).await?.as_deref()) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "控制面所在机器的 agent 版本太旧",
      )
      .with_hint("先升级 agent：wharf server upgrade --all")
      .into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .servers
    .get(&core.server)
    .ok_or_else(|| ApiError::not_found("控制面所在服务器已删除"))?;
  let actor = crate::apply::format_actor(&auth);
  let skip = req
    .skip_snapshot
    .then(|| crate::db_snapshot::api_actor(&auth, peer, &headers));
  let split_pull = s.hub.supports_upgrade_pull_v2(&core.server);
  let current_image = if requested_tag.is_none() {
    inspect_core_image(&s, &core, &id, &cancel).await
  } else {
    None
  };
  let (newer, check_error) = if needs_latest_check(
    requested_tag.as_deref(),
    current_image.as_deref(),
  ) {
    resolve_latest_for_upgrade(&s, &core.server).await
  } else {
    (None, None)
  };
  let target_tag = resolve_core_upgrade_tag(
    requested_tag.as_deref(),
    current_image.as_deref(),
    newer.as_deref(),
  );
  let job = build_core_upgrade_job(
    &s,
    &core.server,
    snap.pull_policy(row)?,
    id.clone(),
    target_tag,
  );
  let expected_servers: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  let mut r = upgrade_with_snapshot(
    &s,
    skip.as_ref(),
    async || {
      if split_pull {
        let tracker = Arc::new(std::sync::Mutex::new(
          PullProgressTracker::default(),
        ));
        let watch = tracker.clone();
        core
          .call_with_progress_timeout(
            &s,
            AgentOp::UpgradePrepare(job.clone()),
            crate::hub::ProgressTimeout {
              stall: PULL_STALL_TIMEOUT + PULL_STALL_GRACE,
              max: CORE_PULL_TIMEOUT,
              on_progress: Box::new(move |line| {
                watch.lock().is_ok_and(|mut t| t.observe(line))
              }),
            },
            None,
            &cancel,
          )
          .await
          .map_err(|err| {
            let layers =
              tracker.lock().ok().and_then(|t| t.best_layers());
            attach_pull_resume_hint(err, layers)
          })
      } else {
        core
          .call(
            &s,
            AgentOp::UpgradePrepare(job.clone()),
            CORE_PULL_TIMEOUT,
            None,
            &cancel,
          )
          .await
      }
    },
    async |prepared, image_id, snapshot_id| {
      dispatch_core_upgrade(
        &s,
        &core,
        &job,
        prepared,
        image_id,
        snapshot_id,
        &actor,
        &id,
        req.then_agents,
        &expected_servers,
        &cancel,
      )
      .await
    },
  )
  .await?;
  attach_check_error(&mut r, requested_tag.as_deref(), check_error);
  _guard.finish_silence(r.started);
  Ok(Json(r))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_core_upgrade(
  s: &AppState,
  core: &crate::core_node::VerifiedCore,
  job: &UpgradeJob,
  prepared: UpgradePreparation,
  image_id: String,
  snapshot_id: Option<String>,
  actor: &str,
  container_id: &str,
  then_agents: bool,
  expected_servers: &[String],
  cancel: &CancellationToken,
) -> Result<UpgradeResult, ApiError> {
  let keep_old_image = prepared.current_image_id.is_some()
    && s.hub.exec_guard_v1_conn_id(&core.server).is_ok();
  if keep_old_image {
    crate::upgrade_guard::record_rollback_target(
      s,
      wharf_api_types::exec_guard::CoreRollbackTarget {
        previous_version: VERSION.to_string(),
        previous_build: BUILD.to_string(),
        previous_image: core_build_image()
          .unwrap_or_else(|| core_image_for_tag("latest")),
        previous_image_id: prepared.current_image_id,
        snapshot_id,
        upgraded_at_ms: crate::db::now_ms(),
      },
    )
    .await?;
  }
  let pending = PendingCoreUpgrade {
    from_build: BUILD.to_string(),
    target_image: prepared.image,
    actor: actor.to_owned(),
    server: core.server.clone(),
    container_id: container_id.to_owned(),
    started_at: crate::db::now_ms(),
  };
  save_pending_core_upgrade(s, &pending).await?;
  // 在下发 AgentOp::Upgrade 之前提前落库标记，避免接班容器先停掉控制面导致标记丢失。
  if then_agents {
    let marker = serde_json::to_string(&AgentsAfterState {
      from: BUILD.to_string(),
      started_at: crate::db::now_ms(),
      expected: expected_servers.to_vec(),
    })
    .map_err(crate::db::json_err)?;
    if let Err(err) = s
      .db
      .call(move |c| {
        crate::db::set_setting(c, AGENTS_AFTER_KEY, Some(&marker))
      })
      .await
    {
      let _ = clear_pending_core_upgrade(s).await;
      return Err(err);
    }
  }
  let result: Result<UpgradeResult, ApiError> = core
    .call(
      s,
      AgentOp::Upgrade(UpgradeJob {
        expected_image: Some(image_id),
        keep_old_image,
        pull_stall_timeout_secs: None,
        pull_max_timeout_secs: None,
        ..job.clone()
      }),
      SWAP_TIMEOUT,
      None,
      cancel,
    )
    .await;
  match &result {
    Ok(res) if res.started => {}
    _ => {
      let _ = clear_pending_core_upgrade(s).await;
      if then_agents {
        let _ = s
          .db
          .call(|c| crate::db::set_setting(c, AGENTS_AFTER_KEY, None))
          .await;
      }
    }
  }
  result
}

pub(crate) async fn upgrade_with_snapshot(
  s: &AppState,
  skip: Option<&crate::security_receipt::Actor>,
  prepare: impl AsyncFnOnce() -> Result<UpgradePreparation, ApiError>,
  run: impl AsyncFnOnce(
    UpgradePreparation,
    String,
    Option<String>,
  ) -> Result<UpgradeResult, ApiError>,
) -> Result<UpgradeResult, ApiError> {
  let mut prepared = prepare().await?;
  let Some(image_id) = prepared.image_id.take() else {
    return Ok(UpgradeResult {
      image: prepared.image,
      started: false,
      check_error: None,
    });
  };
  let snapshot = crate::db_snapshot::before(
    s,
    crate::db_snapshot::Trigger::Upgrade,
    "升级控制面".into(),
    None,
    skip,
  )
  .await?;
  run(prepared, image_id, snapshot.map(|info| info.id)).await
}

pub async fn upgrade(
  state: &AppState,
  server: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  upgrade_with_timeouts(
    state,
    server,
    progress,
    cancel,
    AgentUpgradeTimeouts::default(),
  )
  .await
}

pub(crate) async fn upgrade_with_timeouts(
  state: &AppState,
  server: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
  timeouts: AgentUpgradeTimeouts,
) -> Result<(), ApiError> {
  upgrade_with_timeouts_for(
    state, server, progress, cancel, timeouts, BUILD,
  )
  .await
}

pub(crate) async fn upgrade_with_timeouts_for(
  state: &AppState,
  server: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
  timeouts: AgentUpgradeTimeouts,
  current_build: &str,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let row = snap.world.servers.get(server).ok_or_else(|| {
    ApiError::new(
      ErrorCode::PlanStale,
      format!("服务器 {server} 已不存在"),
    )
  })?;
  // 不带构建号的 agent 还不认识升级请求，发过去只会等到超时。
  if reported_build(state, server).await?.is_none() {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("{server} 的 agent 版本太旧，不支持远程升级"),
      )
      .with_hint("在服务器上手动换一次 agent 镜像，之后就能用 wharf server upgrade"),
    );
  }
  let tag = build_tag();
  let safe_upgrade = state.hub.supports_safe_upgrade(server);
  let split_pull = state.hub.supports_upgrade_pull_v2(server);
  let pull = snap.pull_policy(row)?;
  let before = state.hub.conn_id(server);
  let result: UpgradeResult = if split_pull {
    // 第一步：单独拉取新镜像，按层进度判活（连续无进展才超时，且失败不影响已在跑的 agent）。
    let tracker =
      Arc::new(std::sync::Mutex::new(PullProgressTracker::default()));
    let watch = tracker.clone();
    let prepared: UpgradePreparation = state
      .hub
      .call_with_progress_timeout(
        server,
        AgentOp::UpgradePrepare(UpgradeJob {
          tag: tag.clone(),
          pull: pull.clone(),
          container: None,
          ready: None,
          expected_image: None,
          health_url: None,
          total_timeout_secs: None,
          pull_stall_timeout_secs: Some(
            timeouts.pull_stall.as_secs().max(1),
          ),
          pull_max_timeout_secs: Some(
            timeouts.pull_max.as_secs().max(10),
          ),
          keep_old_image: false,
          rollback_image: None,
          restore_snapshot: None,
        }),
        crate::hub::ProgressTimeout {
          stall: timeouts.pull_stall + timeouts.pull_stall_grace,
          max: timeouts.pull_max,
          on_progress: Box::new(move |line| {
            watch.lock().is_ok_and(|mut t| t.observe(line))
          }),
        },
        Some(progress.clone()),
        cancel,
      )
      .await
      .map_err(|err| {
        let layers =
          tracker.lock().ok().and_then(|t| t.best_layers());
        attach_pull_resume_hint(err, layers)
      })?;
    let Some(image_id) = prepared.image_id else {
      progress(format!("已经是 {}，不用升级", prepared.image));
      return Ok(());
    };
    // 第二步：镜像已就绪，用原有较短超时执行换容器。
    state
      .hub
      .call(
        server,
        AgentOp::Upgrade(UpgradeJob {
          tag,
          pull,
          container: None,
          ready: None,
          expected_image: Some(image_id),
          health_url: None,
          total_timeout_secs: safe_upgrade
            .then_some(UPGRADE_REPLACE_TOTAL_SECS),
          pull_stall_timeout_secs: None,
          pull_max_timeout_secs: None,
          keep_old_image: false,
          rollback_image: None,
          restore_snapshot: None,
        }),
        timeouts.swap,
        Some(progress.clone()),
        cancel,
      )
      .await?
  } else {
    let tracker =
      Arc::new(std::sync::Mutex::new(PullProgressTracker::default()));
    let watch = tracker.clone();
    let outer = progress.clone();
    let wrapped: ProgressFn = Arc::new(move |line: String| {
      if let Ok(mut t) = watch.lock() {
        t.observe(&line);
      }
      outer(line);
    });
    state
      .hub
      .call(
        server,
        AgentOp::Upgrade(UpgradeJob {
          tag,
          pull,
          container: None,
          ready: None,
          expected_image: None,
          health_url: None,
          total_timeout_secs: safe_upgrade
            .then_some(UPGRADE_REPLACE_TOTAL_SECS),
          pull_stall_timeout_secs: None,
          pull_max_timeout_secs: None,
          keep_old_image: false,
          rollback_image: None,
          restore_snapshot: None,
        }),
        timeouts.legacy_pull,
        Some(wrapped),
        cancel,
      )
      .await
      .map_err(|err| {
        let layers =
          tracker.lock().ok().and_then(|t| t.incomplete_layers());
        attach_pull_resume_hint(err, layers)
      })?
  };
  if !result.started {
    return Ok(());
  }
  progress("等新 agent 连回控制面".into());
  let deadline = tokio::time::Instant::now() + RECONNECT_WAIT;
  let mut new_conn_at = None;
  loop {
    tokio::select! {
      _ = cancel.cancelled() => return Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
      _ = tokio::time::sleep(Duration::from_secs(3)) => {}
    }
    let now = state.hub.conn_id(server);
    if now.is_some() && now != before {
      let build = reported_build(state, server).await?;
      if current_build == "dev"
        || build.as_deref() == Some(current_build)
      {
        clear_missed_server(state, server).await;
        progress(format!(
          "新 agent 已上线，构建号 {}",
          build.unwrap_or_default()
        ));
        return Ok(());
      }
      // 新连接要等第一次上报才有构建号；过了这段时间还是旧的，
      // 就是接班容器已经把旧 agent 恢复回来了。
      let seen =
        *new_conn_at.get_or_insert_with(tokio::time::Instant::now);
      // 交接时新旧 agent 可能轮流连上，构建号旧不等于失败；接班容器说恢复了旧容器才算失败。
      if build.is_some()
        && seen.elapsed() > FIRST_REPORT_WAIT
        && raw_helper_log(state, server, cancel)
          .await
          .contains("恢复旧容器")
      {
        let log = helper_log(state, server, cancel).await;
        return Err(
          ApiError::new(
            ErrorCode::AgentFailed,
            format!(
              "{server} 的新 agent 没有起来，已恢复旧 agent{log}"
            ),
          )
          .with_hint(
            "在服务器上 docker logs wharf-agent-upgrade 查看完整原因",
          ),
        );
      }
    }
    if tokio::time::Instant::now() > deadline {
      return Err(
        ApiError::new(
          ErrorCode::AgentFailed,
          format!("{server} 的新 agent 没有连上控制面"),
        )
        .with_hint("接班容器会恢复旧 agent；在服务器上 docker logs wharf-agent 查看原因"),
      );
    }
  }
}

/// agent 连上后会立刻上报，上报里带构建号。
pub(crate) async fn reported_build(
  state: &AppState,
  server: &str,
) -> Result<Option<String>, ApiError> {
  let server = server.to_string();
  let agent =
    state.db.call(move |c| crate::db::agent(c, &server)).await?;
  Ok(
    agent
      .and_then(|a| a.report)
      .map(|r| r.build)
      .filter(|b| !b.is_empty()),
  )
}

/// 接班容器最后的日志，拼在错误信息后面；拿不到（旧 agent 不认识这个请求等）时为空。
async fn raw_helper_log(
  state: &AppState,
  server: &str,
  cancel: &CancellationToken,
) -> String {
  state
    .hub
    .call(
      server,
      AgentOp::UpgradeLog,
      Duration::from_secs(20),
      None,
      cancel,
    )
    .await
    .unwrap_or_default()
}

async fn helper_log(
  state: &AppState,
  server: &str,
  cancel: &CancellationToken,
) -> String {
  let log = raw_helper_log(state, server, cancel).await;
  let log = log.trim();
  if log.is_empty() {
    String::new()
  } else {
    format!("。接班容器的日志：\n{log}")
  }
}
#[cfg(test)]
mod tests;
