//! 巡检：每分钟看一遍服务。配置要求运行、部署的就是当前配置，
//! 但容器退出了或者健康检查不通过，连续两次看到就自动重启。
//!
//! Docker 的 `unless-stopped` 会把崩溃的容器拉起来，但不管"健康检查不通过"
//! 和被手动停掉的容器，这里补上。每个服务一小时最多自动重启 3 次，
//! 再坏就是程序本身的问题，留给人看。

use std::{
  collections::{BTreeMap, BTreeSet, HashMap},
  sync::{Arc, Mutex, OnceLock},
  time::{Duration, Instant},
};

use wharf_api_types::{
  ApiError,
  agent::ProjectState,
  plan::RunStatus,
  view::{Issue, IssueLevel, IssueSubject},
};

use crate::{
  apply, db, planner::Step, snapshot, state::AppState,
  views::cached_live,
};

const TICK: Duration = Duration::from_secs(60);
const FIRST_TICK: Duration = Duration::from_secs(90);
/// 机器重连或内网就绪后短暂等待容器自起再核查。
const RECONNECT_SETTLE: Duration = Duration::from_secs(5);
/// 重连核查命中首击后快速复核，兼顾 STRIKES=2 防误判与约 20 秒内恢复。
const RECONNECT_RECHECK: Duration = Duration::from_secs(15);
const INFRA_LIVE_TIMEOUT: Duration = Duration::from_secs(6);
/// 连续看到几次才动手，避免撞上正在重启、正在部署的瞬间。
const STRIKES: u32 = 2;
const MAX_RESTARTS: usize = 3;
const WINDOW: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Record {
  strikes: u32,
  restarts: Vec<Instant>,
  /// 已经因为次数用完而放弃，只提醒一次。
  gave_up: bool,
  pending_run: Option<String>,
  crashes: crate::crash_guard::Observations,
}

#[derive(Clone, Debug)]
struct GaveUp {
  subject: IssueSubject,
  title: String,
  hint: String,
}

pub const AUTO_RESTART_TITLE: &str = "自动重启 ";
static GAVE_UP: Mutex<BTreeMap<String, GaveUp>> =
  Mutex::new(BTreeMap::new());
static CLEARED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
static TRIGGER_SERVERS: Mutex<BTreeSet<String>> =
  Mutex::new(BTreeSet::new());
static TRIGGER_NOTIFY: OnceLock<Arc<tokio::sync::Notify>> =
  OnceLock::new();

const NOTICE_PREFIX: &str = "notify.state.heal.";

fn infra_key(server: &str, project: &str) -> String {
  format!("infra:{server}/{project}")
}

/// 服务器重连或内网地址就绪时由 hub 非阻塞调用，尽早触发该机的自愈核查。
pub fn trigger_server(server: &str) {
  TRIGGER_SERVERS.lock().unwrap().insert(server.to_string());
  if let Some(notify) = TRIGGER_NOTIFY.get() {
    notify.notify_one();
  }
}

pub(crate) fn reset_notice(
  conn: &rusqlite::Connection,
  service: &str,
) -> Result<(), ApiError> {
  db::set_setting(conn, &format!("{NOTICE_PREFIX}{service}"), None)
}

pub async fn clear(state: &AppState, service: &str) {
  let name = service.to_string();
  if let Err(e) = state.db.call(move |c| reset_notice(c, &name)).await
  {
    tracing::warn!("清理 {service} 的自愈通知状态失败：{e}");
  }
  forget(service);
}

pub async fn clear_infra(
  state: &AppState,
  server: &str,
  project: &str,
) {
  clear(state, &infra_key(server, project)).await;
}

pub async fn clear_gateway(state: &AppState, gateway: &str) {
  let suffix = format!("/{}", crate::world::gateway_project(gateway));
  let keys: Vec<String> = GAVE_UP
    .lock()
    .unwrap()
    .keys()
    .filter(|k| k.starts_with("infra:") && k.ends_with(&suffix))
    .cloned()
    .collect();
  for key in keys {
    clear(state, &key).await;
  }
}

pub(crate) fn forget(service: &str) {
  CLEARED.lock().unwrap().insert(service.to_string());
  GAVE_UP.lock().unwrap().remove(service);
}

pub fn issues() -> Vec<Issue> {
  GAVE_UP
    .lock()
    .unwrap()
    .values()
    .map(|g| Issue {
      code: "heal_gave_up".into(),
      ack: None,
      alert: None,
      level: IssueLevel::Fault,
      subject: Some(g.subject.clone()),
      title: g.title.clone(),
      hint: Some(g.hint.clone()),
    })
    .collect()
}

async fn notice(state: &AppState, name: &str, why: Option<&str>) {
  let event = if let Some(why) = why {
    crate::notify::Event {
      title: format!("服务 {name} 自动重启已放弃"),
      body: format!(
        "一小时内已自动重启 {MAX_RESTARTS} 次仍未恢复（{why}）。排查日志：wharf service logs {name}"
      ),
    }
  } else {
    crate::notify::Event {
      title: format!("服务 {name} 已恢复运行"),
      body: "容器已恢复正常，自动重启重新启用".into(),
    }
  };
  crate::rules::notice(
    state,
    "heal",
    Some(name),
    Some(&format!("heal.{name}")),
    why.is_none(),
    event,
  )
  .await;
}

async fn notice_infra(
  state: &AppState,
  server: &str,
  project: &str,
  why: Option<&str>,
) {
  let key = infra_key(server, project);
  let event = if let Some(why) = why {
    crate::notify::Event {
      title: format!("基础容器 {project}（{server}）自动修复已放弃"),
      body: format!(
        "一小时内已自动修复 {MAX_RESTARTS} 次仍未恢复（{why}），请检查服务器 {server} 上的容器状态与日志"
      ),
    }
  } else {
    crate::notify::Event {
      title: format!("基础容器 {project}（{server}）已恢复运行"),
      body: "基础容器已恢复正常，自动修复重新启用".into(),
    }
  };
  crate::rules::notice(
    state,
    "heal",
    None,
    Some(&format!("heal.{key}")),
    why.is_none(),
    event,
  )
  .await;
}

pub fn spawn(state: Arc<AppState>) {
  let notify = TRIGGER_NOTIFY
    .get_or_init(|| Arc::new(tokio::sync::Notify::new()))
    .clone();
  tokio::spawn(async move {
    let mut records: HashMap<String, Record> = HashMap::new();
    let mut next_full = tokio::time::Instant::now() + FIRST_TICK;
    let mut fast_recheck: Option<(
      tokio::time::Instant,
      BTreeSet<String>,
    )> = None;
    loop {
      let wake_at = match &fast_recheck {
        Some((at, _)) if *at < next_full => *at,
        _ => next_full,
      };
      tokio::select! {
        _ = tokio::time::sleep_until(wake_at) => {
          if let Some((at, servers)) = fast_recheck.take()
            && tokio::time::Instant::now() >= at
            && !servers.is_empty()
          {
            if let Err(e) = tick(&state, &mut records, Some(&servers)).await {
              tracing::warn!("重连复核巡检失败：{e}");
            }
            continue;
          }
          if let Err(e) = tick(&state, &mut records, None).await {
            tracing::warn!("巡检失败：{e}");
          }
          next_full = tokio::time::Instant::now() + TICK;
        }
        _ = notify.notified() => {
          tokio::time::sleep(RECONNECT_SETTLE).await;
          let triggered =
            std::mem::take(&mut *TRIGGER_SERVERS.lock().unwrap());
          if triggered.is_empty() {
            continue;
          }
          match tick(&state, &mut records, Some(&triggered)).await {
            Ok(true) => {
              let target_at =
                tokio::time::Instant::now() + RECONNECT_RECHECK;
              match &mut fast_recheck {
                Some((at, set)) => {
                  *at = (*at).min(target_at);
                  set.extend(triggered);
                }
                None => fast_recheck = Some((target_at, triggered)),
              }
            }
            Ok(false) => {}
            Err(e) => tracing::warn!("重连触发巡检失败：{e}"),
          }
        }
      }
    }
  });
}

fn collect_infra_targets(
  snap: &snapshot::Snapshot,
  net: &crate::render::Net,
  core_backup_target: Option<&str>,
  task_backup_targets: &[String],
  filter: Option<&BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
  let mut targets: BTreeMap<String, BTreeSet<String>> =
    BTreeMap::new();
  let mut add = |server: &str, project: String| {
    if filter.is_some_and(|f| !f.contains(server)) {
      return;
    }
    if snap.world.servers.contains_key(server) {
      targets
        .entry(server.to_string())
        .or_default()
        .insert(project);
    }
  };
  for (name, gw) in &snap.world.gateways {
    add(&gw.spec.server, crate::world::gateway_project(name));
  }
  if let Ok(links) = crate::link::projects(&snap.world, net) {
    for lp in links {
      add(&lp.server, lp.project);
    }
  }
  for row in snap.world.services.values() {
    if let Some(backup) = &row.spec.backup {
      add(&backup.to, crate::render::BACKUP_PROJECT.into());
    }
  }
  for target in task_backup_targets {
    add(target, crate::render::BACKUP_PROJECT.into());
  }
  if let Some(target) = core_backup_target {
    add(target, crate::render::CORE_BACKUP_PROJECT.into());
  }
  for (server, row) in &snap.world.servers {
    if row.settings.network_mode
      == Some(wharf_api_types::spec::NetworkMode::Tailscale)
      || crate::tailscale::wanted(snap, &snap.world, server, false)
    {
      add(server, crate::tailscale::PROJECT.into());
    }
  }
  targets
}

async fn fetch_filtered_live(
  state: &AppState,
  world: &crate::world::World,
  filter: &BTreeSet<String>,
) -> crate::views::LiveMap {
  let mut projects: BTreeMap<String, Vec<String>> = BTreeMap::new();
  for (name, s) in &world.services {
    if filter.contains(&s.spec.server) {
      projects
        .entry(s.spec.server.clone())
        .or_default()
        .push(name.clone());
    }
  }
  for (name, g) in &world.gateways {
    if filter.contains(&g.spec.server) {
      projects
        .entry(g.spec.server.clone())
        .or_default()
        .push(crate::world::gateway_project(name));
    }
  }
  futures_util::future::join_all(projects.into_iter().map(
    |(server, projects)| async move {
      let result = snapshot::project_status(
        &state.hub,
        &server,
        projects,
        INFRA_LIVE_TIMEOUT,
      )
      .await;
      (server, result)
    },
  ))
  .await
  .into_iter()
  .collect()
}

async fn fetch_infra_live(
  state: &AppState,
  targets: &BTreeMap<String, BTreeSet<String>>,
  base_live: &crate::views::LiveMap,
) -> BTreeMap<String, Result<BTreeMap<String, ProjectState>, ApiError>>
{
  let mut out: BTreeMap<
    String,
    Result<BTreeMap<String, ProjectState>, ApiError>,
  > = BTreeMap::new();
  let mut to_query = Vec::new();
  for (server, projects) in targets {
    let mut missing = Vec::new();
    let mut existing = BTreeMap::new();
    let mut base_err = None;
    match base_live.get(server) {
      Some(Ok(map)) => {
        for project in projects {
          if let Some(st) = map.get(project) {
            existing.insert(project.clone(), st.clone());
          } else {
            missing.push(project.clone());
          }
        }
      }
      Some(Err(_)) if state.hub.is_online(server) => {
        // 重连初期 LIVE_CACHE 可能仍保留旧离线错误；只要当前已在线就现查。
        missing.extend(projects.iter().cloned());
      }
      Some(Err(e)) => base_err = Some(e.clone()),
      None => missing.extend(projects.iter().cloned()),
    }
    if missing.is_empty() {
      out.insert(
        server.clone(),
        match base_err {
          Some(e) => Err(e),
          None => Ok(existing),
        },
      );
      continue;
    }
    if !state.hub.is_online(server) {
      out.insert(server.clone(), Err(crate::hub::offline(server)));
      continue;
    }
    let include_links = missing.iter().any(|p| {
      p == crate::link::SERVER_PROJECT || p.starts_with("wharf-link-")
    });
    to_query.push((server.clone(), missing, include_links, existing));
  }
  let fetched =
    futures_util::future::join_all(to_query.into_iter().map(
      |(server, missing, include_links, mut existing)| async move {
        let res = snapshot::project_status_with_links(
          &state.hub,
          &server,
          missing,
          INFRA_LIVE_TIMEOUT,
          include_links,
        )
        .await;
        match res {
          Ok(map) => {
            existing.extend(map);
            (server, Ok(existing))
          }
          Err(e) => (server, Err(e)),
        }
      },
    ))
    .await;
  for (server, res) in fetched {
    out.insert(server, res);
  }
  out
}

async fn tick(
  state: &Arc<AppState>,
  records: &mut HashMap<String, Record>,
  server_filter: Option<&BTreeSet<String>>,
) -> Result<bool, wharf_api_types::ApiError> {
  if state.is_safe_mode() {
    return Ok(false);
  }
  // 先在持写闸门之外完成只读快照加载和所有远程 ProjectStatus RPC，避免慢 RPC 拖住控制面换机排空。
  let snap = snapshot::load(&state.db).await?;
  let core_backup_target =
    state.db.call(|c| crate::core_backup::target(c)).await?;
  let task_backup_targets: Vec<String> = state
    .db
    .call(|c| {
      Ok(
        crate::tasks::data_backup::load_script_backup_tasks_in(c)?
          .into_iter()
          .map(|(_, _, b)| b.to)
          .collect(),
      )
    })
    .await?;
  let net = snap.net(&snap.world);
  // 重连/快速复核路径绕过 30s 全局 LIVE_CACHE，确保立刻看到重连后的实时容器态。
  let live = match server_filter {
    Some(filter) => {
      fetch_filtered_live(state, &snap.world, filter).await
    }
    None => cached_live(state, &snap.world).await,
  };
  let all_infra = collect_infra_targets(
    &snap,
    &net,
    core_backup_target.as_deref(),
    &task_backup_targets,
    None,
  );
  let infra_targets = if server_filter.is_some() {
    collect_infra_targets(
      &snap,
      &net,
      core_backup_target.as_deref(),
      &task_backup_targets,
      server_filter,
    )
  } else {
    all_infra.clone()
  };
  let infra_live =
    fetch_infra_live(state, &infra_targets, &live).await;

  let Some(_write) = state.core_move.background_write("自动修复")
  else {
    return Ok(false);
  };
  let mut notices = state
    .db
    .call(|c| db::settings_with_prefix(c, NOTICE_PREFIX))
    .await?;
  if server_filter.is_none() {
    crate::crash_guard::retry_stops(state, &snap).await;
    crate::crash_guard::repair::sweep(state, &snap).await;
  }
  for name in std::mem::take(&mut *CLEARED.lock().unwrap()) {
    records.remove(&name);
    notices.remove(&name);
  }
  let valid_infra_keys: BTreeSet<String> = all_infra
    .iter()
    .flat_map(|(srv, projects)| {
      projects.iter().map(move |p| infra_key(srv, p))
    })
    .collect();
  records.retain(|key, _| {
    if key.starts_with("infra:") {
      valid_infra_keys.contains(key)
    } else {
      snap
        .world
        .services
        .get(key)
        .is_some_and(|r| !r.spec.stopped)
    }
  });
  GAVE_UP
    .lock()
    .unwrap()
    .retain(|key, _| records.contains_key(key));

  let mut needs_fast_recheck = false;

  for (name, row) in &snap.world.services {
    if row.spec.stopped {
      continue;
    }
    let runtime_server =
      snapshot::service_runtime_server(&snap, name);
    if let Some(filter) = server_filter
      && runtime_server.is_none_or(|s| !filter.contains(s))
    {
      continue;
    }
    let rec = records.entry(name.clone()).or_default();
    if let Some(id) = &rec.pending_run {
      if state.runs.get(id).is_some() {
        continue;
      }
      if let Ok(run) = apply::load_run(state, id).await {
        if matches!(
          run.status,
          RunStatus::Succeeded | RunStatus::Failed
        ) {
          rec.restarts.push(Instant::now());
        }
        if run.status == RunStatus::Succeeded {
          crate::metrics::event(state, "heal.restart", name, 1.0)
            .await;
        }
      }
      rec.pending_run = None;
    }
    let busy = state.is_service_busy(name);
    let observed = runtime_server.and_then(|server| live.get(server));
    if busy || observed.is_none_or(Result::is_err) {
      rec.crashes.clear();
    }
    if !ready_to_observe(
      rec,
      busy,
      observed.is_some_and(Result::is_ok),
    ) {
      continue;
    }
    let Some(server) = runtime_server else {
      continue;
    };
    let Some(p) = observed
      .and_then(|o| o.as_ref().ok())
      .and_then(|projects| projects.get(name))
    else {
      rec.strikes = 0;
      continue;
    };
    let expected = snapshot::service_hash(
      &snap.world,
      &net,
      name,
      &snap.render_values(&snap.world, name),
      p.hash.as_deref(),
    )
    .ok();
    if p.hash.is_none()
      || p.hash != expected
      || p.containers.iter().all(|c| c.foreign)
    {
      rec.strikes = 0;
      rec.crashes.clear();
      continue;
    }
    if row.spec.crash_guard
      && state.hub.crash_guard_conn_id(&row.spec.server).is_ok()
    {
      crate::crash_guard::observe(
        state,
        &snap,
        name,
        p,
        &mut rec.crashes,
      )
      .await;
      continue;
    }
    rec.crashes.clear();
    let was_notified = notices.get(name).is_some_and(|s| s == "fail");
    let Some(why) = broken(p) else {
      rec.strikes = 0;
      if p.all_running()
        && !p.containers.iter().any(|c| {
          c.is_running() && c.health.as_deref() == Some("starting")
        })
        && (clear_give_up(name, rec) || was_notified)
      {
        rec.restarts.clear();
        notice(state, name, None).await;
      }
      continue;
    };
    rec.strikes = rec.strikes.saturating_add(1);
    if rec.strikes < STRIKES {
      needs_fast_recheck = true;
      continue;
    }
    if restart_limit_reached(rec) || was_notified {
      if record_give_up(name, rec, &why) {
        notice(state, name, Some(&why)).await;
      }
      continue;
    }
    if let Ok(started) = apply::start_task_by(
      state.clone(),
      format!("{AUTO_RESTART_TITLE}{name}（{why}）"),
      Step::ProjectRecover {
        server: server.to_string(),
        project: name.clone(),
        service: Some(name.clone()),
      },
      Some("自动自愈".into()),
    )
    .await
    {
      rec.pending_run = Some(started.run_id);
      rec.strikes = 0;
    }
  }

  for (server, projects) in &infra_targets {
    let observed = infra_live.get(server);
    for project in projects {
      let key = infra_key(server, project);
      let rec = records.entry(key.clone()).or_default();
      if let Some(id) = &rec.pending_run {
        if state.runs.get(id).is_some() {
          continue;
        }
        if let Ok(run) = apply::load_run(state, id).await
          && matches!(
            run.status,
            RunStatus::Succeeded | RunStatus::Failed
          )
        {
          rec.restarts.push(Instant::now());
        }
        rec.pending_run = None;
      }
      if !ready_to_observe(
        rec,
        false,
        observed.is_some_and(Result::is_ok),
      ) {
        continue;
      }
      let Some(p) = observed
        .and_then(|o| o.as_ref().ok())
        .and_then(|map| map.get(project))
      else {
        rec.strikes = 0;
        continue;
      };
      // 未曾部署过的基础项目（无 .wharf-hash）或全部为外部容器时跳过，避免误拉起未启用组件。
      if p.hash.is_none() || p.containers.iter().all(|c| c.foreign) {
        rec.strikes = 0;
        continue;
      }
      let was_notified =
        notices.get(&key).is_some_and(|s| s == "fail");
      let Some(why) = broken(p) else {
        rec.strikes = 0;
        if p.all_running()
          && !p.containers.iter().any(|c| {
            c.is_running() && c.health.as_deref() == Some("starting")
          })
          && (clear_give_up(&key, rec) || was_notified)
        {
          rec.restarts.clear();
          notice_infra(state, server, project, None).await;
        }
        continue;
      };
      rec.strikes = rec.strikes.saturating_add(1);
      if rec.strikes < STRIKES {
        needs_fast_recheck = true;
        continue;
      }
      if restart_limit_reached(rec) || was_notified {
        if record_infra_give_up(server, project, rec, &why) {
          notice_infra(state, server, project, Some(&why)).await;
        }
        continue;
      }
      if let Ok(started) = apply::start_task_by(
        state.clone(),
        format!("{AUTO_RESTART_TITLE}{project}@{server}（{why}）"),
        Step::ProjectRecover {
          server: server.clone(),
          project: project.clone(),
          service: None,
        },
        Some("自动自愈".into()),
      )
      .await
      {
        rec.pending_run = Some(started.run_id);
        rec.strikes = 0;
      }
    }
  }
  Ok(needs_fast_recheck)
}

fn ready_to_observe(
  rec: &mut Record,
  busy: bool,
  observed: bool,
) -> bool {
  if busy {
    rec.strikes = 0;
  }
  !busy && observed
}

fn restart_limit_reached(rec: &mut Record) -> bool {
  rec.restarts.retain(|t| t.elapsed() < WINDOW);
  rec.gave_up || rec.restarts.len() >= MAX_RESTARTS
}

fn clear_give_up(name: &str, rec: &mut Record) -> bool {
  if !std::mem::take(&mut rec.gave_up) {
    return false;
  }
  GAVE_UP.lock().unwrap().remove(name);
  true
}

fn record_give_up(name: &str, rec: &mut Record, why: &str) -> bool {
  if rec.gave_up {
    return false;
  }
  tracing::warn!(
    "{name} 一小时内已自动重启 {MAX_RESTARTS} 次，不再重启：{why}"
  );
  rec.gave_up = true;
  GAVE_UP.lock().unwrap().insert(
    name.to_string(),
    GaveUp {
      subject: IssueSubject {
        kind: "service".into(),
        name: name.to_string(),
      },
      title: format!("服务 {name} 自动重启已放弃：{why}"),
      hint: format!(
        "wharf service logs {name}；修好后重新部署或重启会自动清除"
      ),
    },
  );
  true
}

fn record_infra_give_up(
  server: &str,
  project: &str,
  rec: &mut Record,
  why: &str,
) -> bool {
  if rec.gave_up {
    return false;
  }
  tracing::warn!(
    "基础容器 {project}（{server}）一小时内已自动修复 {MAX_RESTARTS} 次，不再尝试：{why}"
  );
  rec.gave_up = true;
  let subject = if let Some(gw) = project.strip_prefix("wharf-gw-") {
    IssueSubject {
      kind: "gateway".into(),
      name: gw.to_string(),
    }
  } else {
    IssueSubject {
      kind: "server".into(),
      name: server.to_string(),
    }
  };
  GAVE_UP.lock().unwrap().insert(
    infra_key(server, project),
    GaveUp {
      subject,
      title: format!(
        "基础容器 {project}（{server}）自动修复已放弃：{why}"
      ),
      hint: format!("排查服务器 {server} 上的 {project} 容器日志，重新部署后自动清除"),
    },
  );
  true
}

/// 应该在运行却没在正常运行的原因。
fn broken(p: &ProjectState) -> Option<String> {
  if p.containers.is_empty() {
    return None;
  }
  let has_running = p.containers.iter().any(|c| c.is_running());
  let bad: Vec<String> = p
    .containers
    .iter()
    .filter(|c| !(c.foreign || has_running && c.is_completed_init()))
    .filter_map(|c| {
      if c.health.as_deref() == Some("unhealthy") {
        Some(format!("{} 健康检查不通过", c.service))
      } else if c.state == "created" {
        Some(format!("{} 未启动（created）", c.service))
      } else if c.state == "exited" || c.state == "dead" {
        Some(format!("{} 已退出", c.service))
      } else {
        None
      }
    })
    .collect();
  (!bad.is_empty()).then(|| bad.join("，"))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn backup_and_heal_share_service_lock_before_run_is_registered()
   {
    use crate::locks::LockSpec;
    use wharf_api_types::ErrorCode;

    let state = crate::rules::tests::test_state();
    let service = "app".to_string();
    let backup = state
      .locks
      .acquire(LockSpec::Backup(service.clone()), "备份")
      .unwrap();
    assert!(state.is_service_busy(&service));
    assert!(!state.is_service_busy("other"));
    let result = apply::start_task(
      state.clone(),
      AUTO_RESTART_TITLE.into(),
      Step::ServiceRestart {
        service: service.clone(),
        scheduled: None,
        container: None,
      },
    )
    .await;
    assert_eq!(result.err().unwrap().code, ErrorCode::Busy);
    drop(backup);
    assert!(!state.is_service_busy(&service));

    let heal = state
      .locks
      .acquire(LockSpec::apply([service.clone()]), AUTO_RESTART_TITLE)
      .unwrap();
    assert!(state.is_service_busy(&service));
    let result = apply::start_task(
      state.clone(),
      "备份".into(),
      Step::Backup {
        service,
        options: Default::default(),
      },
    )
    .await;
    assert_eq!(result.err().unwrap().code, ErrorCode::Busy);
    drop(heal);
  }

  #[test]
  fn skips_busy_service_and_keeps_strikes_on_probe_err() {
    let mut rec = Record {
      strikes: 1,
      ..Default::default()
    };
    assert!(!ready_to_observe(&mut rec, false, false));
    assert_eq!(rec.strikes, 1);
    assert!(!ready_to_observe(&mut rec, true, true));
    assert_eq!(rec.strikes, 0);
  }

  #[tokio::test]
  async fn gave_up_stays_latched_after_restart_window_expires() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let mut rec = Record {
      gave_up: true,
      restarts: vec![Instant::now() - WINDOW; MAX_RESTARTS],
      ..Default::default()
    };
    assert!(restart_limit_reached(&mut rec));
    assert!(rec.restarts.is_empty());
    assert!(clear_give_up("heal-window-fixture", &mut rec));
    assert!(!restart_limit_reached(&mut rec));
  }

  #[tokio::test]
  async fn heal_notice_deduplicates_after_memory_loss_and_resets_on_clear()
   {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let state = crate::rules::tests::test_state();
    let name = "heal-notice-fixture";
    notice(&state, name, Some("退出")).await;
    // 新巡检进程没有上次的 Record，通知仍由持久化状态去重。
    notice(&state, name, Some("退出")).await;
    assert_eq!(
      crate::rules::tests::notice_titles(&state, "heal")
        .await
        .len(),
      1
    );
    notice(&state, name, None).await;
    notice(&state, name, Some("退出")).await;
    clear(&state, name).await;
    notice(&state, name, Some("退出")).await;
    assert_eq!(
      crate::rules::tests::notice_titles(&state, "heal").await,
      [
        format!("服务 {name} 自动重启已放弃"),
        format!("服务 {name} 已恢复运行"),
        format!("服务 {name} 自动重启已放弃"),
        format!("服务 {name} 自动重启已放弃"),
      ]
    );
    CLEARED.lock().unwrap().remove(name);
    crate::rules::tests::reset_memory();
  }

  #[tokio::test]
  async fn gave_up_emits_issue_and_clears_on_recovery() {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let name = "heal-fixture";
    let mut rec = Record::default();
    assert!(record_give_up(name, &mut rec, "退出"));
    assert!(!record_give_up(name, &mut rec, "退出"));
    let matching = || {
      issues().iter().any(|i| {
        i.code == "heal_gave_up"
          && i.subject.as_ref().is_some_and(|s| s.name == name)
      })
    };
    assert!(matching());
    assert!(clear_give_up(name, &mut rec));
    assert!(!matching());
    assert!(record_give_up(name, &mut rec, "退出"));
    forget(name);
    assert!(!matching());
    CLEARED.lock().unwrap().remove(name);
  }

  #[tokio::test]
  async fn broken_detects_created_and_recovers_infra_projects() {
    use wharf_api_types::agent::{AgentOp, ContainerInfo};

    let created = ProjectState {
      project: "wharf-gw-edge".into(),
      hash: Some("h1".into()),
      config_hash: None,
      acme_dns_url_hash: None,
      frpc_admin_port: None,
      containers: vec![ContainerInfo {
        service: "caddy".into(),
        name: "wharf-gw-edge-caddy-1".into(),
        state: "created".into(),
        status: "Created".into(),
        health: None,
        health_log: vec![],
        image: "caddy:2".into(),
        foreign: false,
        finished_at: None,
        exit_code: None,
        restart_policy: None,
        container_id: None,
        restart_count: None,
        restart_observed_at: None,
        working_dir: None,
      }],
    };
    assert_eq!(
      broken(&created).as_deref(),
      Some("caddy 未启动（created）")
    );

    // 验证基础项目（wharf-gw-* / wharf-backup-core / wharf-tailscale）在连续两次看到 created 后，
    // 自动派发 Step::ProjectRecover 并通过新 agent 的 AgentOp::ProjectRecover 恢复。
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let state = crate::rules::tests::test_state();
    let server = "heal-infra-s1";
    state
      .db
      .call(move |c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: server.into(),
            spec: serde_json::json!({"network_mode": "tailscale"}),
            meta: serde_json::json!({}),
          },
        )?;
        db::set_setting(c, "core_backup.to", Some(server))?;
        Ok(())
      })
      .await
      .unwrap();

    let recovered = Arc::new(Mutex::new(Vec::<String>::new()));
    let recovered_mock = recovered.clone();
    state.hub.mock_agent(server, false, move |op| match op {
      AgentOp::ProjectStatus { projects, .. } => {
        let states: Vec<ProjectState> = projects
          .into_iter()
          .map(|project| {
            let state =
              if project == crate::render::CORE_BACKUP_PROJECT {
                "created"
              } else {
                "running"
              };
            ProjectState {
              project: project.clone(),
              hash: Some("h-infra".into()),
              config_hash: None,
              acme_dns_url_hash: None,
              frpc_admin_port: None,
              containers: vec![ContainerInfo {
                service: "backup".into(),
                name: format!("{project}-1"),
                state: state.into(),
                status: state.into(),
                health: None,
                health_log: vec![],
                image: "restic:latest".into(),
                foreign: false,
                finished_at: None,
                exit_code: None,
                restart_policy: None,
                container_id: None,
                restart_count: None,
                restart_observed_at: None,
                working_dir: None,
              }],
            }
          })
          .collect();
        Ok(serde_json::to_value(states).unwrap())
      }
      AgentOp::ProjectRecover { project } => {
        recovered_mock.lock().unwrap().push(project.clone());
        Ok(
          serde_json::to_value(
            wharf_api_types::agent::ProjectUpResult {
              containers: vec![ContainerInfo {
                service: "backup".into(),
                name: format!("{project}-1"),
                state: "running".into(),
                status: "Up 1 second".into(),
                health: None,
                health_log: vec![],
                image: "restic:latest".into(),
                foreign: false,
                finished_at: None,
                exit_code: None,
                restart_policy: None,
                container_id: None,
                restart_count: None,
                restart_observed_at: None,
                working_dir: None,
              }],
              images: vec![],
              warnings: vec![],
              retired: vec![],
            },
          )
          .unwrap(),
        )
      }
      _ => Ok(serde_json::Value::Null),
    });
    state.hub.enable_mock_project_recover_v1(server);

    let mut records = HashMap::new();
    let filter = BTreeSet::from([server.to_string()]);
    // 第 1 次巡检：命中首击并返回 needs_fast_recheck = true
    assert!(tick(&state, &mut records, Some(&filter)).await.unwrap());
    assert!(recovered.lock().unwrap().is_empty());
    // 第 2 次巡检：触发 Step::ProjectRecover -> AgentOp::ProjectRecover
    assert!(
      !tick(&state, &mut records, Some(&filter)).await.unwrap()
    );
    let deadline =
      tokio::time::Instant::now() + Duration::from_secs(5);
    while recovered.lock().unwrap().is_empty()
      && tokio::time::Instant::now() < deadline
    {
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
      *recovered.lock().unwrap(),
      vec![crate::render::CORE_BACKUP_PROJECT.to_string()]
    );

    // 验证 trigger_server 非阻塞入队
    trigger_server("s-reconnect");
    assert!(TRIGGER_SERVERS.lock().unwrap().remove("s-reconnect"));
    crate::rules::tests::reset_memory();
  }
}
