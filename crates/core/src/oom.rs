//! 记录这台服务器上纳管服务、底座容器与定时任务的 OOM 事件。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  agent::OomEvent,
  view::{Issue, IssueLevel, IssueSubject, TaskKind, TaskSpec},
};

use crate::{metrics, rules, snapshot, state::AppState};

pub async fn record_at(
  state: &AppState,
  server: &str,
  at: i64,
  oom: Option<Vec<String>>,
  oom_events: Vec<OomEvent>,
) {
  if oom.is_none() && oom_events.is_empty() {
    return;
  }
  let oom = oom.unwrap_or_default();
  let snap = match snapshot::load(&state.db).await {
    Ok(snap) => snap,
    Err(e) => {
      tracing::warn!("记录 OOM 事件：读配置失败：{e}");
      return;
    }
  };
  let mut service_events: BTreeMap<&str, Vec<&OomEvent>> =
    BTreeMap::new();
  let mut infra_events: Vec<&OomEvent> = Vec::new();
  for ev in &oom_events {
    if let Some(project) = ev.project.as_deref()
      && snap.world.services.contains_key(project)
    {
      service_events.entry(project).or_default().push(ev);
    } else {
      infra_events.push(ev);
    }
  }

  for (name, row) in &snap.world.services {
    if row.spec.stopped
      || (crate::report_guard::metric_owner_server(
        name,
        &snap.deployed,
        &snap.pending,
      ) != Some(server))
    {
      continue;
    }
    let matched_events = service_events
      .get(name.as_str())
      .map(Vec::as_slice)
      .unwrap_or(&[]);
    if oom.contains(name) || !matched_events.is_empty() {
      metrics::event_at(state, at, "oom.kill", name, 1.0).await;
      let detail = service_oom_detail(&row.spec, matched_events);
      rules::observe_at(
        state,
        at,
        "container.oom",
        name,
        1.0,
        &detail,
      )
      .await;
    } else {
      rules::observe_at(state, at, "container.oom", name, 0.0, "")
        .await;
    }
  }

  record_infra_oom(state, &snap, server, at, &infra_events).await;
}

fn service_oom_detail(
  spec: &wharf_api_types::spec::ServiceSpec,
  events: &[&OomEvent],
) -> String {
  let mut containers = BTreeSet::new();
  let mut comp_limits = BTreeSet::new();
  for ev in events {
    if let Some(comp) =
      ev.service.as_deref().filter(|s| !s.is_empty())
    {
      containers.insert(comp.to_string());
      if let Some(mb) = spec
        .container_limits
        .get(comp)
        .and_then(|l| l.memory_mb)
        .filter(|&mb| mb > 0)
      {
        comp_limits.insert(format!("{comp} 上限 {mb} MiB"));
      }
    } else if !ev.container.is_empty() {
      containers.insert(ev.container.clone());
    }
  }
  let base = rules::resources::service_limit_with_source(spec)
    .map(|(bytes, from_compose)| {
      let limit = rules::resources::mib(bytes as f64);
      let configured = spec
        .limits
        .iter()
        .chain(spec.container_limits.values())
        .any(|limits| limits.memory_mb.is_some_and(|mb| mb > 0));
      if from_compose && configured {
        format!("Compose 和 Wharf 配置的内存上限合计 {limit}，核对 mem_limit、deploy.resources.limits.memory 和各组件限额")
      } else if from_compose {
        format!("Compose 上限 {limit}，可调整 mem_limit / deploy.resources.limits.memory")
      } else {
        format!("上限 {limit}")
      }
    })
    .unwrap_or_else(|| "没有整服务内存上限".into());
  if containers.is_empty() {
    return base;
  }
  let names: Vec<_> = containers.into_iter().collect();
  if comp_limits.is_empty() {
    format!("容器 {}；{base}", names.join("、"))
  } else {
    let lims: Vec<_> = comp_limits.into_iter().collect();
    format!(
      "容器 {}（{}）；{base}",
      names.join("、"),
      lims.join("，")
    )
  }
}

async fn server_tasks(
  state: &AppState,
  server: &str,
) -> BTreeSet<String> {
  let server = server.to_string();
  state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare("SELECT name, spec FROM tasks")
        .map_err(crate::db::sql_err)?;
      let rows = stmt
        .query_map([], |r| {
          Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(crate::db::sql_err)?;
      let mut out = BTreeSet::new();
      for row in rows.flatten() {
        if let Ok(spec) = serde_json::from_str::<TaskSpec>(&row.1)
          && !matches!(spec.how, TaskKind::Exec { .. })
          && spec.server == server
        {
          out.insert(row.0);
        }
      }
      Ok(out)
    })
    .await
    .unwrap_or_default()
}

async fn record_infra_oom(
  state: &AppState,
  snap: &snapshot::Snapshot,
  server: &str,
  at: i64,
  events: &[&OomEvent],
) {
  let tasks_on_server = if events.iter().any(|e| e.task.is_some()) {
    server_tasks(state, server).await
  } else {
    BTreeSet::new()
  };
  let core_server = crate::core_node::server_of(snap);
  let mut fired: BTreeMap<String, String> = BTreeMap::new();
  for ev in events {
    let container_label = ev
      .service
      .as_deref()
      .filter(|s| !s.is_empty())
      .or_else(|| {
        (!ev.container.is_empty()).then_some(ev.container.as_str())
      })
      .or(ev.project.as_deref())
      .unwrap_or("未知容器");
    if let Some(task) = ev.task.as_deref().filter(|t| !t.is_empty()) {
      if tasks_on_server.contains(task) {
        fired.insert(
          format!("task:{task}"),
          format!("服务器 {server} 上的定时任务 {task}（容器 {container_label}）"),
        );
      }
      continue;
    }
    if let Some(project) = ev.project.as_deref() {
      if let Some(gw) = project.strip_prefix("wharf-gw-") {
        if snap
          .world
          .gateways
          .get(gw)
          .is_some_and(|g| g.spec.server == server)
        {
          fired.insert(
            format!("gateway:{gw}"),
            format!("服务器 {server} 上的网关 {gw}（容器 {container_label}）"),
          );
        }
        continue;
      }
      fired.insert(
        format!("server:{server}:{project}"),
        format!("服务器 {server} 上的底座项目 {project}（容器 {container_label}）"),
      );
      continue;
    }
    if ev.container == "wharf-core"
      || ev.container.starts_with("wharf-core-")
    {
      if core_server.as_deref().is_none_or(|s| s == server) {
        fired.insert(
          format!("server:{server}:wharf-core"),
          format!("服务器 {server} 上的控制面容器 {}", ev.container),
        );
      }
      continue;
    }
    if ev.container == "wharf-agent"
      || ev.container.starts_with("wharf-agent-")
    {
      fired.insert(
        format!("server:{server}:wharf-agent"),
        format!("服务器 {server} 上的 Agent 容器 {}", ev.container),
      );
    }
  }

  for (subject, detail) in &fired {
    rules::observe_at(state, at, "infra.oom", subject, 1.0, detail)
      .await;
  }
  // 让本机上此前触发的底座/任务 OOM 在 30 分钟窗口内自然恢复。
  let active_on_server: Vec<String> =
    rules::firing_subjects("infra_oom_killed")
      .into_iter()
      .map(|(s, _)| s)
      .filter(|s| {
        !fired.contains_key(s)
          && infra_subject_on_server(
            snap,
            server,
            &tasks_on_server,
            s,
          )
      })
      .collect();
  for subject in active_on_server {
    rules::observe_at(state, at, "infra.oom", &subject, 0.0, "")
      .await;
  }
}

fn infra_subject_on_server(
  snap: &snapshot::Snapshot,
  server: &str,
  tasks_on_server: &BTreeSet<String>,
  subject: &str,
) -> bool {
  if let Some(rest) = subject.strip_prefix("server:") {
    return rest
      .split_once(':')
      .is_some_and(|(srv, _)| srv == server);
  }
  if let Some(gw) = subject.strip_prefix("gateway:") {
    return snap
      .world
      .gateways
      .get(gw)
      .is_some_and(|g| g.spec.server == server);
  }
  if let Some(task) = subject.strip_prefix("task:") {
    return tasks_on_server.contains(task);
  }
  false
}

pub fn issues(world: &crate::world::World) -> Vec<Issue> {
  let mut out: Vec<Issue> = rules::firing_subjects("oom_killed")
    .into_iter()
    .filter(|(name, _)| crate::rules::lifecycle::running_service(world, name))
    .map(|(name, title)| {
      let (alert, ack) = rules::issue_alert("oom_killed", &name);
      Issue {
        code: "oom_killed".into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "service".into(),
          name: name.clone(),
        }),
        title,
        hint: Some(format!(
          "看时间线和内存曲线；内存确实不够就调大上限：wharf service limits {name} --memory <MB> --apply"
        )),
        ack,
        alert,
      }
    })
    .collect();
  for (subject, title) in rules::firing_subjects("infra_oom_killed") {
    let (alert, ack) =
      rules::issue_alert("infra_oom_killed", &subject);
    let (issue_subject, hint) = if let Some(task) =
      subject.strip_prefix("task:")
    {
      (
        Some(IssueSubject {
          kind: "task".into(),
          name: task.to_string(),
        }),
        Some(format!(
          "检查任务日志和内存占用：wharf ops task runs {task}"
        )),
      )
    } else if let Some(gw) = subject.strip_prefix("gateway:") {
      if !world.gateways.contains_key(gw) {
        continue;
      }
      (
        Some(IssueSubject {
          kind: "gateway".into(),
          name: gw.to_string(),
        }),
        Some(format!("检查网关 {gw} 所在机器的内存使用与访问流量")),
      )
    } else if let Some(rest) = subject.strip_prefix("server:")
      && let Some((server, target)) = rest.split_once(':')
    {
      if !world.servers.contains_key(server) {
        continue;
      }
      let hint = if target == "wharf-agent" {
        format!(
          "检查 {server} 上 agent 内存上限（wharf server set {server} --agent-memory <MB>）"
        )
      } else {
        format!("检查服务器 {server} 的剩余内存与 {target} 日志")
      };
      (
        Some(IssueSubject {
          kind: "server".into(),
          name: server.to_string(),
        }),
        Some(hint),
      )
    } else {
      (None, None)
    };
    out.push(Issue {
      code: "infra_oom_killed".into(),
      level: IssueLevel::Warn,
      subject: issue_subject,
      title,
      hint,
      ack,
      alert,
    });
  }
  out
}
