//! 全集群未来定时日程表与同机重负载撞车检测（`GET /api/schedule`）。
//!
//! 严格只读：在控制面内存中合并展开定时任务、服务/控制面备份、自动更新窗口、
//! 每日磁盘扫描与服务定时温和重启，并标注同一服务器 15 分钟窗口内重叠的多个重负载作业。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::{DateTime, Duration, FixedOffset, TimeZone, Utc};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  view::{
    Perm, ScheduleConflictView, ScheduleItemView, ScheduleView,
    TaskKind,
  },
};

use crate::{
  api::ApiResult, auth::Auth, cron::Cron, db::to_time, snapshot,
  state::AppState,
};

const DEFAULT_HOURS: u32 = 24;
const MAX_HOURS: u32 = 168;
const MAX_PER_CRON: usize = 200;
const DAY_MS: i64 = 24 * 3_600_000;
const CONFLICT_WINDOW_SECS: i64 = 15 * 60;

#[derive(Default, Deserialize)]
pub struct ScheduleQuery {
  pub hours: Option<u32>,
  pub server: Option<String>,
}

/// `GET /api/schedule?hours=24&server=`
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ScheduleQuery>,
) -> ApiResult<ScheduleView> {
  auth.require(Perm::Read)?;
  let server_filter = q
    .server
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
    .map(str::to_string);
  if let Some(allowed) = &auth.services
    && server_filter.is_some()
  {
    return Err(
      crate::token_scope::forbidden(
        &auth.name,
        allowed,
        "；受限凭证不能按服务器查全集群日程",
      )
      .into(),
    );
  }
  let hours = q.hours.unwrap_or(DEFAULT_HOURS);
  if !(1..=MAX_HOURS).contains(&hours) {
    return Err(
      ApiError::invalid(format!("hours 须在 1 到 {MAX_HOURS} 之间"))
        .with_hint(
          "例如：wharf inspect schedule --hours 24 或 --hours 168",
        )
        .into(),
    );
  }
  let view = compute(
    &s,
    Utc::now(),
    hours,
    server_filter.as_deref(),
    auth.services.as_ref(),
  )
  .await?;
  Ok(Json(view))
}

pub(crate) async fn compute(
  s: &AppState,
  now: DateTime<Utc>,
  hours: u32,
  server_filter: Option<&str>,
  allowed_services: Option<&BTreeSet<String>>,
) -> Result<ScheduleView, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  if let Some(srv) = server_filter
    && !snap.world.servers.contains_key(srv)
  {
    return Err(crate::world::server_not_found(srv));
  }
  let server_names: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  let (offset, core_backup_target, disk_measured_by_server) = s
    .db
    .call(move |c| {
      let offset = crate::config_api::offset(c)?;
      let core_target = crate::core_backup::target(c)?;
      let mut by_server = BTreeMap::new();
      for srv in &server_names {
        let at = crate::disk::last_measured_at_sync(c, srv)?;
        by_server.insert(srv.clone(), at);
      }
      Ok((offset, core_target, by_server))
    })
    .await?;
  let task_rows = crate::tasks::load(s).await?;
  let backup_history = crate::data::history(&s.db).await?;

  let window_start = now;
  let window_end = now + Duration::hours(i64::from(hours));
  let mut items = Vec::new();

  // 1. 定时任务（cron / 外部报到）
  for (name, spec, _) in task_rows {
    if !spec.enabled || spec.schedule.is_empty() {
      continue;
    }
    let service_owner = match &spec.how {
      TaskKind::Exec { service, .. } => Some(service.as_str()),
      _ => None,
    };
    if let Some(allowed) = allowed_services
      && service_owner.is_none_or(|svc| !allowed.contains(svc))
    {
      continue;
    }
    let server = service_owner
      .and_then(|svc| snapshot::service_runtime_server(&snap, svc))
      .unwrap_or(&spec.server)
      .to_string();
    if server_filter.is_some_and(|f| f != server) {
      continue;
    }
    let Ok(cron) = Cron::parse(&spec.schedule) else {
      continue;
    };
    let cron = cron.with_offset(offset);
    let is_ping = matches!(spec.how, TaskKind::Ping { .. });
    let kind = if is_ping { "ping" } else { "task" };
    let label = if is_ping {
      format!("外部报到 {name}")
    } else {
      format!("定时任务 {name}")
    };
    let detail = service_owner.map(|svc| format!("服务 {svc}"));
    for at in expand_cron(&cron, window_start, window_end) {
      items.push(ScheduleItemView {
        at,
        server: server.clone(),
        kind: kind.into(),
        name: name.clone(),
        label: label.clone(),
        heavy: !is_ping,
        conflict: false,
        detail: detail.clone(),
      });
    }
  }

  // 2. 服务定时备份（按 last_ok + 24h）
  let now_ms = window_start.timestamp_millis();
  for (name, row) in &snap.world.services {
    if row.spec.stopped {
      continue;
    }
    if let Some(allowed) = allowed_services
      && !allowed.contains(name)
    {
      continue;
    }
    let Some(backup) = &row.spec.backup else {
      continue;
    };
    if !snap.deployed.contains_key(name) {
      continue;
    }
    let Some(server) = snapshot::service_runtime_server(&snap, name)
    else {
      continue;
    };
    if server_filter.is_some_and(|f| f != server) {
      continue;
    }
    let last_ok = backup_history
      .get(&(name.clone(), backup.to.clone()))
      .and_then(|h| h.ok);
    for at in
      expand_daily_from(last_ok, now_ms, window_start, window_end)
    {
      items.push(ScheduleItemView {
        at,
        server: server.to_string(),
        kind: "backup".into(),
        name: name.clone(),
        label: format!("备份服务 {name}"),
        heavy: true,
        conflict: false,
        detail: Some(format!("备份到 {}", backup.to)),
      });
    }
  }

  // 3. 控制面定时备份（仅全局令牌可见）
  if allowed_services.is_none()
    && let Some(target) = core_backup_target
  {
    let source = crate::core_node::server_of(&snap)
      .unwrap_or_else(|| target.clone());
    if server_filter.is_none_or(|f| f == source) {
      let last_ok = backup_history
        .get(&(crate::core_backup::REPO.to_string(), target.clone()))
        .and_then(|h| h.ok);
      for at in
        expand_daily_from(last_ok, now_ms, window_start, window_end)
      {
        items.push(ScheduleItemView {
          at,
          server: source.clone(),
          kind: "core_backup".into(),
          name: crate::core_backup::REPO.into(),
          label: "备份控制面".into(),
          heavy: true,
          conflict: false,
          detail: Some(format!("备份到 {target}")),
        });
      }
    }
  }

  // 4. 自动更新窗口（每天配置时区 03:00）
  let mut auto_by_server: BTreeMap<String, Vec<String>> =
    BTreeMap::new();
  for (name, row) in &snap.world.services {
    if !row.spec.auto_update || row.spec.stopped {
      continue;
    }
    if let Some(allowed) = allowed_services
      && !allowed.contains(name)
    {
      continue;
    }
    if let Some(server) =
      snapshot::service_runtime_server(&snap, name)
      && server_filter.is_none_or(|f| f == server)
    {
      auto_by_server
        .entry(server.to_string())
        .or_default()
        .push(name.clone());
    }
  }
  for (server, services) in auto_by_server {
    let detail = format!("自动更新服务：{}", services.join("、"));
    for at in expand_daily_hour(3, offset, window_start, window_end) {
      items.push(ScheduleItemView {
        at,
        server: server.clone(),
        kind: "auto_update".into(),
        name: server.clone(),
        label: "自动更新窗口".into(),
        heavy: true,
        conflict: false,
        detail: Some(detail.clone()),
      });
    }
  }

  // 5. 每日磁盘扫描（仅全局令牌可见，按机独立时间戳展开）
  if allowed_services.is_none() {
    for server in snap.world.servers.keys() {
      if server_filter.is_some_and(|f| f != server) {
        continue;
      }
      let last_at =
        disk_measured_by_server.get(server).copied().unwrap_or(0);
      let disk_times = expand_daily_from(
        (last_at > 0).then_some(last_at),
        now_ms,
        window_start,
        window_end,
      );
      for at in disk_times {
        items.push(ScheduleItemView {
          at,
          server: server.clone(),
          kind: "disk_scan".into(),
          name: server.clone(),
          label: "磁盘占用扫描".into(),
          heavy: true,
          conflict: false,
          detail: None,
        });
      }
    }
  }

  // 6. 服务定时温和重启
  for (name, row) in &snap.world.services {
    if row.spec.stopped {
      continue;
    }
    if let Some(allowed) = allowed_services
      && !allowed.contains(name)
    {
      continue;
    }
    let Some(rs) = &row.spec.restart_schedule else {
      continue;
    };
    let Some(server) = snapshot::service_runtime_server(&snap, name)
    else {
      continue;
    };
    if server_filter.is_some_and(|f| f != server) {
      continue;
    }
    let Ok(cron) = Cron::parse(&rs.cron) else {
      continue;
    };
    let cron = cron.with_offset(offset);
    for at in expand_cron(&cron, window_start, window_end) {
      items.push(ScheduleItemView {
        at,
        server: server.to_string(),
        kind: "restart".into(),
        name: name.clone(),
        label: format!("定时重启 {name}"),
        heavy: true,
        conflict: false,
        detail: None,
      });
    }
  }

  items.sort_by(|a, b| {
    a.at
      .cmp(&b.at)
      .then_with(|| a.server.cmp(&b.server))
      .then_with(|| a.kind.cmp(&b.kind))
      .then_with(|| a.name.cmp(&b.name))
  });
  let conflicts = detect_conflicts(&mut items);

  Ok(ScheduleView {
    generated_at: now,
    window_start,
    window_end,
    hours,
    server: server_filter.map(str::to_string),
    items,
    conflicts,
  })
}

fn expand_cron(
  cron: &Cron,
  start: DateTime<Utc>,
  end: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
  let mut out = Vec::new();
  let mut cursor = start - Duration::seconds(1);
  while out.len() < MAX_PER_CRON {
    let Some(next) = cron.next_after(cursor) else {
      break;
    };
    if next > end {
      break;
    }
    if next >= start {
      out.push(next);
    }
    cursor = next;
  }
  out
}

fn expand_daily_from(
  last_ms: Option<i64>,
  now_ms: i64,
  start: DateTime<Utc>,
  end: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
  let first_ms = match last_ms {
    Some(last) if last + DAY_MS > now_ms => last + DAY_MS,
    _ => now_ms + 600_000,
  };
  let mut out = Vec::new();
  let mut at = to_time(first_ms);
  while at <= end && out.len() < 16 {
    if at >= start {
      out.push(at);
    }
    at += Duration::hours(24);
  }
  out
}

fn expand_daily_hour(
  hour: u32,
  offset: FixedOffset,
  start: DateTime<Utc>,
  end: DateTime<Utc>,
) -> Vec<DateTime<Utc>> {
  let mut out = Vec::new();
  let mut day = start.with_timezone(&offset).date_naive();
  let last_day = end.with_timezone(&offset).date_naive();
  while day <= last_day && out.len() < 16 {
    if let Some(local) = day.and_hms_opt(hour, 0, 0)
      && let Some(dt) = offset.from_local_datetime(&local).single()
    {
      let utc = dt.with_timezone(&Utc);
      if (start..=end).contains(&utc) {
        out.push(utc);
      }
    }
    let Some(next_day) = day.succ_opt() else {
      break;
    };
    day = next_day;
  }
  out
}

fn detect_conflicts(
  items: &mut [ScheduleItemView],
) -> Vec<ScheduleConflictView> {
  let mut by_server: BTreeMap<String, Vec<usize>> = BTreeMap::new();
  for (idx, item) in items.iter().enumerate() {
    if item.heavy {
      by_server.entry(item.server.clone()).or_default().push(idx);
    }
  }
  let mut conflicts = Vec::new();
  for (server, indices) in by_server {
    let mut i = 0;
    while i < indices.len() {
      let start_at = items[indices[i]].at;
      let mut j = i;
      let mut cluster_end = start_at;
      while j + 1 < indices.len() {
        let next_at = items[indices[j + 1]].at;
        if (next_at - start_at).num_seconds() <= CONFLICT_WINDOW_SECS
        {
          j += 1;
          cluster_end = next_at;
        } else {
          break;
        }
      }
      let distinct: BTreeSet<(String, String)> = indices[i..=j]
        .iter()
        .map(|&idx| {
          (items[idx].kind.clone(), items[idx].name.clone())
        })
        .collect();
      if distinct.len() >= 2 {
        let mut labels = Vec::new();
        for &idx in &indices[i..=j] {
          items[idx].conflict = true;
          if !labels.contains(&items[idx].label) {
            labels.push(items[idx].label.clone());
          }
        }
        let summary = format!(
          "服务器 {server} 在 15 分钟内有 {} 项重负载重叠：{}",
          labels.len(),
          labels.join(" + ")
        );
        conflicts.push(ScheduleConflictView {
          server: server.clone(),
          window_start: start_at,
          window_end: cluster_end,
          items: labels,
          summary,
        });
        i = j + 1;
      } else {
        i += 1;
      }
    }
  }
  conflicts.sort_by_key(|c| c.window_start);
  conflicts
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  use super::*;
  use crate::db;

  #[tokio::test]
  async fn schedule_merges_sources_detects_15m_conflicts_and_scopes_tokens()
   {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "web".into(),
            spec: json!({
              "server": "s1",
              "source": { "image": "nginx:1" },
              "auto_update": true,
              "restart_schedule": { "cron": "10 3 * * *" }
            }),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "other".into(),
            spec: json!({
              "server": "s1",
              "source": { "image": "redis:7" },
              "auto_update": true
            }),
            meta: json!({}),
          },
        )?;
        let task_spec = json!({
          "server": "s1",
          "schedule": "5 3 * * *",
          "kind": "host",
          "command": "echo hi"
        })
        .to_string();
        c.execute(
          "INSERT INTO tasks (name, spec, created_at, updated_at)
           VALUES ('nightly', ?1, 0, 0)",
          [task_spec],
        )
        .map_err(db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 北京时间 2026-11-30 02:00 = UTC 2026-11-29 18:00
    let now = DateTime::parse_from_rfc3339("2026-11-29T18:00:00Z")
      .unwrap()
      .with_timezone(&Utc);
    let view = compute(&state, now, 24, None, None).await.unwrap();
    assert!(view.items.iter().any(|i| i.kind == "auto_update"));
    assert!(
      view
        .items
        .iter()
        .any(|i| i.kind == "task" && i.name == "nightly")
    );
    assert!(
      view
        .items
        .iter()
        .any(|i| i.kind == "restart" && i.name == "web")
    );
    assert!(view.items.iter().any(|i| i.kind == "disk_scan"));
    // 03:00 auto_update + 03:05 nightly + 03:10 restart web 在 15 分钟内撞车
    assert!(
      view
        .conflicts
        .iter()
        .any(|c| c.server == "s1" && c.items.len() >= 3),
      "03:00/03:05/03:10 应识别为同机撞车：{:?}",
      view.conflicts
    );

    let scoped = BTreeSet::from(["web".into()]);
    let scoped_view =
      compute(&state, now, 24, None, Some(&scoped)).await.unwrap();
    assert!(scoped_view.items.iter().all(|i| i.kind != "disk_scan"));
    assert!(scoped_view.items.iter().all(|i| i.name != "nightly"));
    assert!(
      scoped_view
        .items
        .iter()
        .any(|i| i.kind == "restart" && i.name == "web")
    );
  }
}
