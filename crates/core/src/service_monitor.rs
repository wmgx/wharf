//! 服务日志、端口、长期停止和心跳监控。HTTP 健康检查仍由 monitor 管理。

use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  sync::{Arc, Mutex},
  time::Duration,
};

use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, ContainerInfo},
  service_checks::{
    LogAlertView, LogHit, LogWatch, PortCheck, PortCheckSpec,
  },
  spec::ServiceSpec,
  view::{Issue, IssueLevel, IssueSubject, OpStatus},
};

use crate::{
  db::now_ms,
  rules,
  snapshot::Snapshot,
  state::AppState,
  world::{ServiceRow, World},
};

pub mod heartbeat;
#[cfg(test)]
mod tests;
pub mod unmanaged;

const MINUTE: i64 = 60_000;
const DAY: i64 = 24 * 60 * MINUTE;
const LOG_METRIC: &str = "log.count_over_minimum";
const PORT_METRIC: &str = "port.ok";

#[derive(Default)]
struct Hits {
  batches: VecDeque<(i64, u32)>,
  last: Option<i64>,
  started_at: i64,
  lines: VecDeque<String>,
}

impl Hits {
  fn add(&mut self, hit: LogHit, now: i64) {
    let at = hit.at.min(now);
    self.last = Some(self.last.unwrap_or(at).max(at));
    self.batches.push_back((at, hit.count));
    for line in hit.lines.into_iter().take(3) {
      if self.lines.len() == 3 {
        self.lines.pop_front();
      }
      self.lines.push_back(line.chars().take(300).collect());
    }
  }

  fn value(&mut self, watch: &LogWatch, now: i64) -> (f64, u64) {
    let since = now - i64::from(watch.spec.window_mins) * MINUTE;
    self.batches.retain(|(at, _)| *at > since);
    let count: u64 =
      self.batches.iter().map(|(_, n)| u64::from(*n)).sum();
    if count == 0 {
      self.lines.clear();
      (-f64::MAX, 0)
    } else {
      (count as f64 - f64::from(watch.spec.min_count), count)
    }
  }
}

#[derive(Default)]
struct Memory {
  watches: BTreeMap<String, Vec<LogWatch>>,
  hits: BTreeMap<String, Hits>,
  ports: BTreeMap<String, (PortTarget, i64, bool)>,
  old_agents: BTreeSet<String>,
}

static MEMORY: Mutex<Option<Memory>> = Mutex::new(None);
static LOG_UPDATE: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());

fn memory<T>(f: impl FnOnce(&mut Memory) -> T) -> T {
  f(MEMORY.lock().unwrap().get_or_insert_with(Memory::default))
}

pub fn validate(
  spec: &ServiceSpec,
  previous: Option<&ServiceSpec>,
) -> Result<(), ApiError> {
  if spec.log_alerts.len() > 20 {
    return Err(ApiError::invalid(
      "每个服务最多有 20 条日志告警规则",
    ));
  }
  for alert in &spec.log_alerts {
    if previous.is_some_and(|p| p.log_alerts.contains(alert)) {
      alert.compile_stored()?;
    } else {
      alert.compile()?;
    }
  }
  for (name, check) in &spec.port_checks {
    let port =
      spec.ports.iter().find(|p| &p.name == name).ok_or_else(
        || ApiError::invalid(format!("服务没有端口 {name}")),
      )?;
    if previous
      .is_some_and(|p| p.port_checks.get(name) == Some(check))
    {
      check.validate_stored(port.udp)?;
    } else {
      check.validate(port.udp)?;
    }
  }
  if let Some(heartbeat) = &spec.heartbeat
    && !previous.and_then(|p| p.heartbeat.as_ref()).is_some_and(
      |previous| {
        previous.every_mins == heartbeat.every_mins
          && previous.grace_mins == heartbeat.grace_mins
      },
    )
  {
    heartbeat.validate()?;
  }
  Ok(())
}

pub(crate) fn uses_self_domain(spec: &ServiceSpec) -> bool {
  spec.self_refs
    && crate::missing_refs::service_texts(spec)
      .flat_map(|(_, text)| {
        wharf_api_types::references::placeholders(text)
      })
      .filter_map(|raw| {
        wharf_api_types::references::parse_public_ref(
          raw,
          spec.self_refs,
        )
      })
      .any(|r| {
        matches!(
          r,
          wharf_api_types::references::PublicRef::Own(
            "SELF_DOMAIN",
            None
          )
        )
      })
}

pub fn config_only(old: &ServiceRow, new: &ServiceRow) -> bool {
  let mut stripped = new.clone();
  stripped.frozen_defaults.clone_from(&old.frozen_defaults);
  stripped.spec.wait_for.clone_from(&old.spec.wait_for);
  stripped.spec.wait_for_timeout_secs =
    old.spec.wait_for_timeout_secs;
  stripped
    .spec
    .restart_schedule
    .clone_from(&old.spec.restart_schedule);
  stripped.spec.extra_logs.clone_from(&old.spec.extra_logs);
  stripped.spec.tags.clone_from(&old.spec.tags);
  stripped.spec.actions.clone_from(&old.spec.actions);
  stripped
    .spec
    .display_name
    .clone_from(&old.spec.display_name);
  stripped.spec.group.clone_from(&old.spec.group);
  stripped.spec.hidden = old.spec.hidden;
  stripped.spec.links.clone_from(&old.spec.links);
  if !uses_self_domain(&old.spec) && !uses_self_domain(&new.spec) {
    stripped
      .spec
      .primary_domain
      .clone_from(&old.spec.primary_domain);
  }
  stripped.spec.crash_guard = old.spec.crash_guard;
  stripped.spec.log_alerts.clone_from(&old.spec.log_alerts);
  stripped.spec.port_checks.clone_from(&old.spec.port_checks);
  stripped.spec.auto_update = old.spec.auto_update;
  stripped.spec.auto_update_policy = old.spec.auto_update_policy;
  stripped.spec.auto_update_allow_stateful =
    old.spec.auto_update_allow_stateful;
  stripped.spec.auto_update_backup = old.spec.auto_update_backup;
  stripped
    .spec
    .update_ignore
    .clone_from(&old.spec.update_ignore);
  if let (Some(old), Some(new)) =
    (&old.spec.heartbeat, &mut stripped.spec.heartbeat)
    && old.token == new.token
    && (old.targeted == new.targeted
      || stripped.spec.container.is_none()
      || !matches!(
        stripped.spec.source,
        wharf_api_types::spec::Source::Compose { .. }
      ))
  {
    new.clone_from(old);
  }
  old != new && &stripped == old
}

pub(crate) fn watches(
  world: &World,
) -> BTreeMap<String, Vec<LogWatch>> {
  let mut watches = BTreeMap::<String, Vec<LogWatch>>::new();
  for (name, row) in &world.services {
    if row.spec.stopped {
      continue;
    }
    let mut duplicates = BTreeMap::<String, usize>::new();
    for spec in &row.spec.log_alerts {
      // 相同配置调整顺序仍保留状态。同一服务迁移后重新累计。
      let input = serde_json::to_vec(&(name, &row.spec.server, spec))
        .unwrap_or_default();
      let hash = hex::encode(Sha256::digest(input));
      let occurrence = duplicates.entry(hash.clone()).or_default();
      let id = format!("{name}:{hash}:{occurrence}");
      *occurrence += 1;
      watches.entry(row.spec.server.clone()).or_default().push(
        LogWatch {
          id,
          project: name.clone(),
          spec: spec.clone(),
        },
      );
    }
  }
  watches
}

pub async fn sync_watches(
  state: &AppState,
  connecting: Option<&str>,
) {
  let _lock = LOG_UPDATE.lock().await;
  let Ok(snap) = crate::snapshot::load(&state.db).await else {
    return;
  };
  let new = watches(&snap.world);
  let keep: BTreeSet<_> =
    new.values().flatten().map(|w| w.id.clone()).collect();
  memory(|m| {
    let old = std::mem::replace(&mut m.watches, new);
    m.hits.retain(|id, _| keep.contains(id));
    let started_at = now_ms();
    for id in &keep {
      m.hits.entry(id.clone()).or_insert_with(|| Hits {
        started_at,
        ..Hits::default()
      });
    }
    for server in
      old.keys().chain(m.watches.keys()).collect::<BTreeSet<_>>()
    {
      if state.hub.supports_service_checks(server)
        && (old.get(server) != m.watches.get(server)
          || connecting == Some(server.as_str()))
      {
        state.hub.log_watches(
          server,
          m.watches.get(server).cloned().unwrap_or_default(),
        );
      }
    }
    if let Some(server) = connecting
      && !old.contains_key(server)
      && !m.watches.contains_key(server)
      && state.hub.supports_service_checks(server)
    {
      state.hub.log_watches(server, vec![]);
    }
  });
  rules::retain_subjects(state, "log_keyword", &keep).await;
}

pub fn report(server: &str, hits: Vec<LogHit>) {
  report_at(server, now_ms(), hits);
}

pub fn report_at(server: &str, at: i64, hits: Vec<LogHit>) {
  if hits.is_empty() {
    return;
  }
  memory(|m| add_log_hits(m, server, at, hits));
}

fn add_log_hits(
  m: &mut Memory,
  server: &str,
  at: i64,
  hits: Vec<LogHit>,
) {
  let Some(watches) = m.watches.get(server) else {
    return;
  };
  for hit in hits {
    if hit.count > 0 && watches.iter().any(|w| w.id == hit.id) {
      m.hits.entry(hit.id.clone()).or_default().add(hit, at);
    }
  }
}

async fn logs(state: &AppState) {
  let _lock = LOG_UPDATE.lock().await;
  let now = now_ms();
  let updates = memory(|m| {
    let mut out = Vec::new();
    for (server, list) in &m.watches {
      if !state.hub.supports_service_checks(server) {
        continue;
      }
      for watch in list {
        // 无命中时也上报，窗口清零才恢复。
        let window = m.hits.entry(watch.id.clone()).or_default();
        let (value, count) = window.value(watch, now);
        if count == 0
          && window.last.is_none()
          && rules::firing_since("log_keyword", &watch.id).is_none()
          && now - window.started_at
            < i64::from(watch.spec.window_mins) * MINUTE
        {
          continue;
        }
        let pattern = &watch.spec.pattern;
        let body = if count == 0 {
          format!(
            "关键字 {pattern} 已有 {} 分钟没有命中",
            watch.spec.window_mins
          )
        } else {
          let lines = window
            .lines
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n");
          format!(
            "关键字 {pattern} 在最近 {} 分钟命中 {count} 次\n{lines}",
            watch.spec.window_mins
          )
        };
        out.push((watch.id.clone(), value, body));
      }
    }
    out
  });
  for (id, value, body) in updates {
    rules::observe(state, LOG_METRIC, &id, value, &body).await;
  }
}

pub fn log_views(
  name: &str,
  spec: &ServiceSpec,
) -> Vec<LogAlertView> {
  let firing = rules::firing_subjects("log_keyword");
  memory(|m| {
    let active = m
      .watches
      .get(&spec.server)
      .into_iter()
      .flatten()
      .filter(|w| w.project == name)
      .collect::<Vec<_>>();
    spec
      .log_alerts
      .iter()
      .enumerate()
      .map(|(i, rule)| {
        let id = active
          .get(i)
          .filter(|w| &w.spec == rule)
          .map(|w| w.id.as_str());
        LogAlertView {
          pattern: rule.pattern.clone(),
          last_hit: id
            .and_then(|id| m.hits.get(id))
            .and_then(|h| h.last),
          firing: id
            .is_some_and(|id| firing.iter().any(|(s, _)| s == id)),
        }
      })
      .collect()
  })
}

pub(crate) fn compose_bind_hosts(
  row: &ServiceRow,
) -> BTreeMap<(u16, bool), String> {
  let wharf_api_types::spec::Source::Compose {
    content: Some(content),
    ..
  } = &row.spec.source
  else {
    return BTreeMap::new();
  };
  let Ok(published) =
    crate::host_access::compose_published_ports(content)
  else {
    return BTreeMap::new();
  };
  let mut hosts = BTreeMap::new();
  for p in published {
    let Some(ip) = p.host_ip else { continue };
    let mapped = match ip.as_str() {
      "0.0.0.0" | "127.0.0.1" => continue,
      "::" => "::1".to_string(),
      _ => ip,
    };
    hosts.entry((p.host_port, p.udp)).or_insert(mapped);
  }
  hosts
}

pub(crate) fn ports(
  row: &ServiceRow,
) -> impl Iterator<Item = (&str, PortCheck)> {
  let bind_hosts = compose_bind_hosts(row);
  row.spec.ports.iter().filter_map(move |p| {
    let port = row.host_ports.get(&p.name).copied().or(p.host)?;
    let udp = match (p.udp, row.spec.port_checks.get(&p.name)) {
      (_, Some(PortCheckSpec::Off)) | (true, None) => return None,
      (true, check) => check.cloned(),
      (false, _) => None,
    };
    let host = bind_hosts.get(&(port, p.udp)).cloned();
    Some((p.name.as_str(), PortCheck { port, host, udp }))
  })
}

#[derive(Clone, PartialEq)]
struct PortTarget {
  server: String,
  conn_id: u64,
  instance_id: String,
  check: PortCheck,
}

pub(crate) fn probe_server<'a>(
  state: &AppState,
  snap: &'a Snapshot,
  name: &str,
  row: &ServiceRow,
) -> Option<(&'a str, u64)> {
  if row.spec.stopped {
    return None;
  }
  let server = crate::snapshot::service_runtime_server(snap, name)?;
  Some((server, state.hub.conn_id(server)?))
}

fn port_target(
  row: &ServiceRow,
  check: PortCheck,
  server: &str,
  conn_id: u64,
) -> PortTarget {
  PortTarget {
    server: server.into(),
    conn_id,
    instance_id: row.instance_id.clone(),
    check,
  }
}

pub fn port_views(
  state: &AppState,
  snap: &Snapshot,
  service: &str,
  row: &ServiceRow,
) -> BTreeMap<String, bool> {
  let applied_at = snap
    .applied
    .get(service)
    .map_or(0, |applied| applied.at.timestamp_millis());
  let Some((server, conn_id)) =
    probe_server(state, snap, service, row)
  else {
    return BTreeMap::new();
  };
  memory(|m| {
    ports(row)
      .filter_map(|(name, check)| {
        let (target, at, ok) =
          m.ports.get(&format!("{service}:{name}"))?;
        (*at >= applied_at
          && *target == port_target(row, check, server, conn_id))
        .then(|| (name.to_string(), *ok))
      })
      .collect()
  })
}

fn record_port(
  id: String,
  target: PortTarget,
  at: i64,
  ok: bool,
) -> bool {
  memory(|m| {
    if m.ports.get(&id).is_some_and(|(previous, stamp, _)| {
      previous == &target && *stamp > at
    }) {
      return false;
    }
    m.ports.insert(id, (target, at, ok));
    true
  })
}

pub(crate) async fn doctor_ports(
  state: &AppState,
  snap: &Snapshot,
  service: &str,
  row: &ServiceRow,
) -> Vec<wharf_api_types::view::DoctorCheck> {
  use wharf_api_types::view::CheckStatus;
  let targets: Vec<_> = ports(row).collect();
  if targets.is_empty() || row.spec.stopped {
    return vec![];
  }
  let skip = |detail| {
    vec![crate::doctor::check(
      "port",
      service,
      CheckStatus::Skip,
      detail,
    )]
  };
  let Some((server, conn_id)) =
    probe_server(state, snap, service, row)
  else {
    return skip("agent 离线，测不了");
  };
  if !state.hub.supports_service_checks(server) {
    return skip("agent 版本旧，升级后可测端口（wharf ops upgrade）");
  }
  let at = now_ms();
  let results = state
    .hub
    .call::<Vec<bool>>(
      server,
      AgentOp::PortChecks {
        checks: targets
          .iter()
          .map(|(_, check)| check.clone())
          .collect(),
      },
      Duration::from_secs(10),
      None,
      &CancellationToken::new(),
    )
    .await;
  let fresh = crate::snapshot::load(&state.db).await.ok();
  match results {
    Ok(results) if results.len() == targets.len() => targets
      .into_iter()
      .zip(results)
      .map(|((port, check), ok)| {
        let target = port_target(row, check, server, conn_id);
        let unchanged = fresh
          .as_ref()
          .and_then(|fresh| {
            let row = fresh.world.services.get(service)?;
            let (server, conn_id) =
              probe_server(state, fresh, service, row)?;
            let (_, current) =
              ports(row).find(|(name, _)| *name == port)?;
            Some(target == port_target(row, current, server, conn_id))
          })
          .unwrap_or_default();
        if unchanged {
          record_port(format!("{service}:{port}"), target, at, ok);
        }
        let (status, detail) = if ok {
          (CheckStatus::Ok, "通过")
        } else {
          (CheckStatus::Bad, "未通过")
        };
        crate::doctor::check(
          "port",
          service,
          status,
          format!("端口 {port} {detail}"),
        )
      })
      .collect(),
    _ => vec![crate::doctor::check(
      "port",
      service,
      CheckStatus::Bad,
      "未取得端口探测结果",
    )],
  }
}

async fn check_ports(state: &AppState) {
  let Ok(snap) = crate::snapshot::load(&state.db).await else {
    return;
  };
  let started_at = now_ms();
  let mut active = BTreeSet::new();
  let mut wanted = BTreeMap::new();
  let mut batches =
    BTreeMap::<&str, Vec<(String, PortTarget)>>::new();
  for (name, row) in &snap.world.services {
    if row.spec.stopped || !snap.applied.contains_key(name) {
      continue;
    }
    let probe = if can_probe_in_background(state, &snap, name) {
      probe_server(state, &snap, name, row)
    } else {
      None
    };
    for (port, check) in ports(row) {
      let id = format!("{name}:{port}");
      active.insert(id.clone());
      let Some((server, conn_id)) = probe else {
        continue;
      };
      if !state.hub.supports_service_checks(server) {
        if memory(|m| m.old_agents.insert(server.to_string())) {
          tracing::info!(
            "服务器 {server} 的 agent 暂不支持端口检查，跳过"
          );
        }
        continue;
      }
      let target = port_target(row, check, server, conn_id);
      wanted.insert(id.clone(), target.clone());
      batches.entry(server).or_default().push((id, target));
    }
  }
  memory(|m| {
    m.ports.retain(|key, (target, _, _)| {
      wanted.get(key).is_none_or(|wanted| wanted == target)
        && active.contains(key)
    })
  });
  rules::retain_subjects(state, "port_down", &active).await;
  let results = futures_util::future::join_all(
    batches.into_iter().map(|(server, targets)| async move {
      let r = state
        .hub
        .call::<Vec<bool>>(
          server,
          AgentOp::PortChecks {
            checks: targets
              .iter()
              .map(|(_, target)| target.check.clone())
              .collect(),
          },
          Duration::from_secs(10),
          None,
          &CancellationToken::new(),
        )
        .await
        .ok()?;
      (r.len() == targets.len()).then_some((targets, r))
    }),
  )
  .await;
  let Ok(latest) = crate::snapshot::load(&state.db).await else {
    return;
  };
  for (targets, outcomes) in results.into_iter().flatten() {
    for ((id, target), ok) in targets.into_iter().zip(outcomes) {
      let Some((name, port)) = id.split_once(':') else {
        continue;
      };
      let Some(row) = latest.world.services.get(name) else {
        continue;
      };
      let Some((server, conn_id)) =
        probe_server(state, &latest, name, row)
      else {
        continue;
      };
      let Some((_, check)) = ports(row).find(|(n, _)| *n == port)
      else {
        continue;
      };
      if !can_probe_in_background(state, &latest, name)
        || target != port_target(row, check, server, conn_id)
      {
        continue;
      }
      let suffix = if target.check.udp.is_some() {
        "UDP"
      } else {
        "TCP"
      };
      let host = target.check.host.as_deref().unwrap_or("127.0.0.1");
      let detail = format!(
        "{suffix} {}",
        crate::render::host_port(host, target.check.port)
      );
      if !record_port(id.clone(), target, started_at, ok) {
        continue;
      }
      rules::observe(
        state,
        PORT_METRIC,
        &id,
        f64::from(u8::from(ok)),
        &detail,
      )
      .await;
    }
  }
}

pub(crate) fn can_probe_in_background(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
) -> bool {
  snap.applied.contains_key(name)
    && !deploying(snap, name, now_ms())
    && !rules::op_silence::service_busy(state, name)
}

fn deploying(snap: &Snapshot, name: &str, now: i64) -> bool {
  snap.ops.get(name).is_some_and(|op| {
    op.status == OpStatus::Running
      || now - op.at.timestamp_millis() < 2 * MINUTE
  }) || snap
    .applied
    .get(name)
    .is_some_and(|a| now - a.at.timestamp_millis() < 2 * MINUTE)
}

pub fn spawn(state: Arc<AppState>) {
  let ports = state.clone();
  tokio::spawn(async move {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(
      tokio::time::MissedTickBehavior::Skip,
    );
    loop {
      tick.tick().await;
      if let Some(_write) =
        ports.core_move.background_write("检测端口占用")
      {
        check_ports(&ports).await;
      }
    }
  });
  tokio::spawn(async move {
    if let Some(_write) =
      state.core_move.background_write("检查服务状态")
    {
      sync_watches(&state, None).await;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(
      tokio::time::MissedTickBehavior::Skip,
    );
    loop {
      tick.tick().await;
      if let Some(_write) =
        state.core_move.background_write("采集服务状态")
      {
        tokio::join!(logs(&state), heartbeat::round(&state));
      }
    }
  });
}

pub fn stopped_issue(
  service: &str,
  containers: &[ContainerInfo],
  now: i64,
) -> Option<Issue> {
  let mut latest: Option<i64> = None;
  for c in containers.iter().filter(|c| !c.foreign) {
    if c.is_active() {
      return None;
    }
    let finished = c.finished_at?.timestamp_millis();
    latest = Some(latest.map_or(finished, |cur| cur.max(finished)));
  }
  let elapsed = now.saturating_sub(latest?);
  (elapsed > 7 * DAY).then(|| Issue {
    code: "service_stopped_long".into(),
    level: IssueLevel::Info,
    subject: Some(IssueSubject {
      kind: "service".into(),
      name: service.into(),
    }),
    title: format!("服务 {service} 已停止 {} 天", elapsed / DAY),
    hint: Some(format!(
      "wharf service rm {service}；wharf service start {service}"
    )),
    ack: None,
    alert: None,
  })
}

pub fn issues(world: &World) -> Vec<Issue> {
  ["log_keyword", "port_down", "heartbeat_late"]
    .into_iter()
    .flat_map(|rule| {
      rules::firing_subjects(rule).into_iter().filter_map(
        move |(subject, title)| {
          let (name, detail) =
            subject.split_once(':').unwrap_or((&subject, ""));
          let row = world.services.get(name)?;
          let active = !row.spec.stopped
            && match rule {
              "log_keyword" => memory(|m| {
                m.watches
                  .get(&row.spec.server)
                  .is_some_and(|w| w.iter().any(|w| w.id == subject))
              }),
              "port_down" => {
                ports(row).any(|(name, _)| name == detail)
              }
              _ => row.spec.heartbeat.is_some(),
            };
          active.then(|| {
            let (alert, ack) = rules::issue_alert(rule, &subject);
            Issue {
              code: rule.into(),
              level: IssueLevel::Fault,
              subject: Some(IssueSubject {
                kind: "service".into(),
                name: name.into(),
              }),
              title,
              hint: None,
              ack,
              alert,
            }
          })
        },
      )
    })
    .collect()
}
