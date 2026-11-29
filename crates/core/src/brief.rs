//! 计划备忘自动带出与开局摘要（`GET /api/brief`）。
//!
//! 全部读路径严格纯只读：不写 SQLite，不派生后台同步任务，控制面搬迁冻结期照常返回 200。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::Utc;
use rusqlite::OptionalExtension;
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  knowledge::{
    BriefCore, BriefCounts, BriefRun, BriefServer, BriefService,
    BriefView,
  },
  plan::{Plan, PlanItem, PlanNote, Run, StepStatus},
  view::{Actual, Perm, Tone},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db, notes,
  planner::{Step, StepPlan},
  snapshot::Snapshot,
  state::AppState,
  world::World,
};

pub(crate) const MAX_PLAN_NOTES: usize = 20;
pub(crate) const COMPACT_NOTE_CHARS: usize = 400;
const BRIEF_NOTE_SUMMARY_CHARS: usize = 120;
const BRIEF_GLOBAL_NOTE_CHARS: usize = 4000;
const GB: f64 = (1024 * 1024 * 1024) as f64;

#[derive(Default, Deserialize)]
pub struct BriefApiQuery {
  pub runs: Option<u32>,
  pub issues: Option<u32>,
  #[serde(default)]
  pub all_services: bool,
  #[serde(default)]
  pub full_note: bool,
  #[serde(default)]
  pub include_acked: bool,
}

fn truncate_chars(
  text: &str,
  max_chars: usize,
  suffix: &str,
) -> (String, bool) {
  if text.chars().count() <= max_chars {
    return (text.to_string(), false);
  }
  let mut out: String = text.chars().take(max_chars).collect();
  out.push_str(suffix);
  (out, true)
}

fn note_first_line(raw: Option<&str>) -> Option<String> {
  let raw = raw?;
  let (plain, _) = wharf_api_types::split_note(raw);
  let first =
    plain.lines().map(str::trim).find(|line| !line.is_empty())?;
  let clean = crate::log_redact::redact_text(first);
  Some(truncate_chars(&clean, BRIEF_NOTE_SUMMARY_CHARS, "…").0)
}

fn run_summary_text(run: &Run) -> String {
  let titles: Vec<&str> =
    run.steps.iter().map(|s| s.title.as_str()).collect();
  match titles.len() {
    0 => "空执行".to_string(),
    1 | 2 => titles.join("、"),
    n => format!("{} 等 {n} 步", titles[..2].join("、")),
  }
}

fn failed_step_text(run: &Run) -> Option<String> {
  let step =
    run.steps.iter().find(|s| s.status == StepStatus::Failed)?;
  let detail = match &step.error {
    Some(err) if !err.message.is_empty() => {
      format!("{}：{}", step.title, err.message)
    }
    _ => step.title.clone(),
  };
  Some(crate::log_redact::redact_text(&detail))
}

/// 收集本次计划涉及的服务、服务器和域名的公开备注。
/// 后续 29-2 可在此处补充挂载于涉及资源的决策记录摘要。
pub(crate) fn collect_plan_notes(
  snap: &Snapshot,
  desired: &World,
  items: &[PlanItem],
  steps: &[StepPlan],
) -> (Vec<PlanNote>, usize) {
  if items.is_empty() {
    return (Vec::new(), 0);
  }
  let mut services = BTreeSet::new();
  let mut routes = BTreeSet::new();
  let mut gateways = BTreeSet::new();
  let mut servers = BTreeSet::new();

  let add_service =
    |name: &str,
     services: &mut BTreeSet<String>,
     servers: &mut BTreeSet<String>| {
      services.insert(name.to_string());
      if let Some(row) = snap.world.services.get(name) {
        servers.insert(row.spec.server.clone());
      }
      if let Some(row) = desired.services.get(name) {
        servers.insert(row.spec.server.clone());
      }
    };

  for item in items {
    if let Some(name) = item.address.strip_prefix("service/") {
      add_service(name, &mut services, &mut servers);
    } else if let Some(host) = item.address.strip_prefix("route/") {
      routes.insert(host.to_string());
    } else if let Some(gw) = item.address.strip_prefix("gateway/") {
      gateways.insert(gw.to_string());
      if let Some(row) = snap.world.gateways.get(gw) {
        servers.insert(row.spec.server.clone());
      }
      if let Some(row) = desired.gateways.get(gw) {
        servers.insert(row.spec.server.clone());
      }
    } else if let Some(srv) = item.address.strip_prefix("server/") {
      servers.insert(srv.to_string());
    }
  }

  for sp in steps {
    match &sp.step {
      Step::CloneData { job } => {
        add_service(&job.source, &mut services, &mut servers);
        add_service(&job.target, &mut services, &mut servers);
        servers.insert(job.source_server.clone());
        servers.insert(job.target_server.clone());
      }
      Step::RenameService { job } => {
        add_service(&job.source, &mut services, &mut servers);
        add_service(&job.target, &mut services, &mut servers);
        servers.insert(job.server.clone());
        for svc in &job.services {
          add_service(svc, &mut services, &mut servers);
        }
      }
      Step::VolumeSync {
        service, from, to, ..
      } => {
        add_service(service, &mut services, &mut servers);
        servers.insert(from.clone());
        servers.insert(to.clone());
      }
      Step::ServiceUp { service, .. } => {
        add_service(service, &mut services, &mut servers);
      }
      Step::ServiceDown {
        server, service, ..
      } => {
        add_service(service, &mut services, &mut servers);
        servers.insert(server.clone());
      }
      _ => {}
    }
  }

  let mut collected = Vec::new();
  let mut push = |address: String,
                  raw: Option<&String>,
                  decisions: Option<&Vec<String>>| {
    let mut parts = Vec::new();
    if let Some(raw) = raw {
      let (plain, _) = wharf_api_types::split_note(raw);
      let plain = plain.trim();
      if !plain.is_empty() {
        parts.push(crate::log_redact::redact_text(plain));
      }
    }
    if let Some(decisions) = decisions {
      for line in decisions {
        let clean = crate::log_redact::redact_text(line.trim());
        if !clean.is_empty() {
          parts.push(clean);
        }
      }
    }
    if !parts.is_empty() {
      collected.push(PlanNote {
        address,
        note: parts.join("\n"),
      });
    }
  };

  for name in &services {
    let address = format!("service/{name}");
    // 仅查存在于当前世界的服务备注，避免已删服务的残留备注污染新建计划。
    let raw = snap
      .world
      .services
      .contains_key(name)
      .then(|| snap.notes.get(name))
      .flatten();
    let decisions = (snap.world.services.contains_key(name)
      || desired.services.contains_key(name))
    .then(|| snap.decisions.get(&address))
    .flatten();
    push(address, raw, decisions);
  }
  for host in &routes {
    let address = format!("route/{host}");
    let raw = snap
      .world
      .routes
      .contains_key(host)
      .then(|| snap.route_notes.get(host))
      .flatten();
    let decisions = (snap.world.routes.contains_key(host)
      || desired.routes.contains_key(host))
    .then(|| snap.decisions.get(&address))
    .flatten();
    push(address, raw, decisions);
  }
  for gw in &gateways {
    let address = format!("gateway/{gw}");
    let decisions = (snap.world.gateways.contains_key(gw)
      || desired.gateways.contains_key(gw))
    .then(|| snap.decisions.get(&address))
    .flatten();
    push(address, None, decisions);
  }
  for srv in &servers {
    let address = format!("server/{srv}");
    let raw = snap
      .world
      .servers
      .contains_key(srv)
      .then(|| snap.server_notes.get(srv))
      .flatten();
    let decisions = (snap.world.servers.contains_key(srv)
      || desired.servers.contains_key(srv))
    .then(|| snap.decisions.get(&address))
    .flatten();
    push(address, raw, decisions);
  }

  if collected.len() > MAX_PLAN_NOTES {
    let omitted = collected.len() - MAX_PLAN_NOTES;
    collected.truncate(MAX_PLAN_NOTES);
    (collected, omitted)
  } else {
    (collected, 0)
  }
}

/// 受限令牌按服务与路由范围投影计划备注，一律隐藏服务器备注。
pub(crate) fn project_plan_notes(
  plan: &mut Plan,
  scope: Option<&BTreeSet<String>>,
  visible_routes: &BTreeSet<String>,
) {
  let Some(allowed) = scope else { return };
  plan.notes.retain(|entry| {
    entry
      .address
      .strip_prefix("service/")
      .is_some_and(|name| allowed.contains(name))
      || entry
        .address
        .strip_prefix("route/")
        .is_some_and(|host| visible_routes.contains(host))
  });
}

/// `--brief` 模式下截断超长计划备注。
pub(crate) fn compact_plan_notes(notes: &mut [PlanNote]) {
  for entry in notes {
    let (short, truncated) =
      truncate_chars(&entry.note, COMPACT_NOTE_CHARS, "…（已截断）");
    if truncated {
      entry.note = short;
    }
  }
}

/// `GET /api/brief`：AI 开局摘要，纯只读不写库。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<BriefApiQuery>,
) -> ApiResult<BriefView> {
  auth.require(Perm::Read)?;
  let runs_limit = q.runs.unwrap_or(5);
  if !(1..=20).contains(&runs_limit) {
    return Err(
      ApiError::invalid("runs 须在 1 到 20 之间")
        .with_hint("例如 wharf brief --runs 10")
        .into(),
    );
  }
  let issues_limit = q.issues.unwrap_or(20) as usize;
  if !(1..=100).contains(&issues_limit) {
    return Err(
      ApiError::invalid("issues 须在 1 到 100 之间").into(),
    );
  }

  let status =
    crate::views::status(&s, auth.services.as_ref()).await?;
  let scoped = auth.services.is_some();
  let scope_services = auth.services.clone();
  let visible_routes: BTreeSet<String> = status
    .routes
    .iter()
    .map(|route| route.spec.hostname.clone())
    .collect();
  let (agent_metrics, global_raw, global_updated_at, handoffs) = s
    .db
    .call(move |c| {
      let (metrics, raw, updated) = if scoped {
        (BTreeMap::new(), None, None)
      } else {
        let mut metrics = BTreeMap::new();
        for agent in db::agents(c)? {
          if let Some(m) =
            agent.report.and_then(|report| report.metrics)
          {
            let mem_pct = (m.mem_total > 0).then(|| {
              ((m.mem_used as f64 * 100.0 / m.mem_total as f64)
                * 10.0)
                .round() as f32
                / 10.0
            });
            let cpu_pct = (m.cpu * 10.0).round() / 10.0;
            metrics.insert(agent.server, (cpu_pct, mem_pct));
          }
        }
        let (raw, updated) = notes::load_global_note(c)?;
        (metrics, raw, updated)
      };
      let handoffs = crate::knowledge::handoffs::list_open_for_brief(
        c,
        scope_services.as_ref(),
        &visible_routes,
        5,
      )?;
      Ok((metrics, raw, updated, handoffs))
    })
    .await?;

  let runs =
    crate::apply::list_runs(&s, &auth, runs_limit, None).await?;
  let plan_ids: Vec<String> = runs
    .iter()
    .filter(|r| !r.plan_id.is_empty())
    .map(|r| r.plan_id.clone())
    .collect::<BTreeSet<_>>()
    .into_iter()
    .collect();
  let plan_notes: BTreeMap<String, String> = if plan_ids.is_empty() {
    BTreeMap::new()
  } else {
    s.db
      .call(move |c| {
        let mut stmt = c
          .prepare(
            "SELECT json_extract(body, '$.note') FROM plans WHERE id = ?1",
          )
          .map_err(db::sql_err)?;
        let mut out = BTreeMap::new();
        for id in plan_ids {
          let note: Option<String> = stmt
            .query_row([&id], |r| r.get::<_, Option<String>>(0))
            .optional()
            .map_err(db::sql_err)?
            .flatten();
          if let Some(note) = note {
            let clean = crate::log_redact::redact_text(note.trim());
            if !clean.is_empty() {
              out.insert(id, clean);
            }
          }
        }
        Ok(out)
      })
      .await?
  };

  let mut counts = BriefCounts {
    servers_total: status.servers.len(),
    servers_online: status
      .servers
      .iter()
      .filter(|srv| srv.online)
      .count(),
    gateways_total: status.gateways.len(),
    routes_total: status.routes.len(),
    issues_total: status.issues.len(),
    issues_unacked: status
      .issues
      .iter()
      .filter(|issue| issue.ack.is_none())
      .count(),
    ..Default::default()
  };

  let servers = if scoped {
    Vec::new()
  } else {
    status
      .servers
      .iter()
      .map(|srv| {
        let (cpu_pct, mem_pct) = agent_metrics
          .get(&srv.name)
          .map_or((None, None), |(cpu, mem)| (Some(*cpu), *mem));
        let disk_free_gb = srv
          .report
          .as_ref()
          .and_then(|r| r.disk.as_ref())
          .map(|d| (d.free as f64 / GB * 10.0).round() / 10.0);
        BriefServer {
          name: srv.name.clone(),
          online: srv.online,
          joined: srv.joined,
          cpu_pct,
          mem_pct,
          disk_free_gb,
          agent_outdated: srv.agent_outdated,
          note_summary: note_first_line(srv.note.as_deref()),
        }
      })
      .collect()
  };

  let mut attention_services = Vec::new();
  let mut healthy_services = Vec::new();
  let mut all_services = Vec::new();
  for svc in &status.services {
    counts.services_total += 1;
    let tone = svc.status.as_ref().map_or(Tone::Idle, |st| st.tone);
    let summary = svc
      .status
      .as_ref()
      .map_or_else(|| "未知".to_string(), |st| st.summary.clone());
    let unsynced = svc.status.as_ref().is_some_and(|st| {
      st.desired_hash
        .as_ref()
        .is_some_and(|d| st.actual_hash.as_ref() != Some(d))
    });
    let attention =
      matches!(tone, Tone::Warn | Tone::Bad) || unsynced;
    if svc.spec.stopped {
      counts.services_stopped += 1;
    } else if svc
      .status
      .as_ref()
      .is_some_and(|st| st.actual == Actual::Running)
    {
      counts.services_running += 1;
    }
    if attention {
      counts.services_attention += 1;
    }
    let item = BriefService {
      name: svc.name.clone(),
      server: svc.spec.server.clone(),
      summary,
      tone,
      stopped: svc.spec.stopped,
      tags: svc.spec.tags.iter().cloned().collect(),
      note_summary: note_first_line(svc.note.as_deref()),
    };
    if attention {
      attention_services.push(item.clone());
    } else {
      healthy_services.push(svc.name.clone());
    }
    if q.all_services {
      all_services.push(item);
    }
  }

  let filtered_issues: Vec<_> = status
    .issues
    .into_iter()
    .filter(|issue| q.include_acked || issue.ack.is_none())
    .collect();
  let issues_omitted =
    filtered_issues.len().saturating_sub(issues_limit);
  let issues =
    filtered_issues.into_iter().take(issues_limit).collect();

  let recent_runs = runs
    .iter()
    .map(|run| BriefRun {
      run_id: run.run_id.clone(),
      status: run.status,
      started_at: run.started_at,
      actor: run.actor.clone(),
      summary: run_summary_text(run),
      plan_note: plan_notes.get(&run.plan_id).cloned(),
      failed_step: failed_step_text(run),
    })
    .collect();

  let (
    global_note,
    global_note_truncated,
    has_sealed_global_note,
    global_note_updated_at,
  ) = if scoped {
    (None, false, false, None)
  } else {
    let view =
      notes::format_global_note(global_raw, global_updated_at, false);
    let (note, truncated) = match view.note {
      Some(text) if !q.full_note => {
        let (short, cut) =
          truncate_chars(&text, BRIEF_GLOBAL_NOTE_CHARS, "…");
        (Some(short), cut)
      }
      other => (other, false),
    };
    (note, truncated, view.has_sealed_note, view.updated_at)
  };

  Ok(Json(BriefView {
    observed_at: Utc::now(),
    core: BriefCore {
      version: wharf_api_types::VERSION.to_string(),
      safe_mode: s.is_safe_mode(),
      frozen: s.core_move.frozen(),
      scoped,
    },
    counts,
    servers,
    attention_services,
    healthy_services,
    services: all_services,
    issues,
    issues_omitted,
    recent_runs,
    global_note,
    global_note_truncated,
    has_sealed_global_note,
    global_note_updated_at,
    handoffs,
  }))
}

#[cfg(test)]
mod tests;
