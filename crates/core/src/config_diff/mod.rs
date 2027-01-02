//! 只读配置差异（`GET /api/diff`）与托管配置文件部署间差异（`GET /api/services/{name}/config-files/diff`）。
//!
//! 优先复用现有的 `undo_records`、`deployments`、`runs`、`plans` 和 `resources` 时间戳还原历史，
//! 不新建全量快照表；历史不足以还原的对象明确标为 `no_history`，绝不把缺数据当作无变化。

mod anchor;
pub(crate) mod file_diff;
mod history;
pub(crate) mod redact;
mod service_files;

#[cfg(test)]
mod file_diff_tests;
#[cfg(test)]
mod rework_tests;
#[cfg(test)]
mod tests;

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  diff::{
    ConfigDiffView, DiffItem, DiffRunRef, DiffStatus,
    ServiceFileDiffView,
  },
  normalize_host,
  plan::RunStatus,
  view::{Perm, TaskSpec},
};

use crate::{
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  state::AppState,
  token_scope,
  undo::{self, UndoRecord},
  world::{KIND_ROUTE, KIND_SERVER, KIND_SERVICE, World},
};

use self::{
  anchor::{
    ResolvedAnchor, StoredPlanLite, StoredRunBody, anchor_after,
    resolve_anchor, run_visible_in_db, undo_is_after_anchor,
  },
  history::{
    ReconstructCtx, Reconstructed, UndoEntry,
    address_visible_for_scope, content_to_value, extract_before_map,
    load_resource_meta, reconstruct_at,
  },
  redact::{diff_values, redact_value},
  service_files::compute_service_file_diff,
};

pub(crate) const MAX_UNDO_SCAN: usize = 2000;
const MAX_PREV_UNDO_SCAN: usize = 500;
const MAX_DIFF_ITEMS: usize = 200;
const MAX_DIFF_RUNS: usize = 100;

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct DiffQuery {
  pub from: Option<String>,
  pub to: Option<String>,
  pub service: Option<String>,
  pub server: Option<String>,
  pub route: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ServiceFileDiffQuery {
  pub path: Option<String>,
  pub from: Option<i64>,
  pub to: Option<i64>,
}

struct TargetFilters {
  service: Option<String>,
  server: Option<String>,
  route: Option<String>,
}

impl TargetFilters {
  fn active(&self) -> bool {
    self.service.is_some()
      || self.server.is_some()
      || self.route.is_some()
  }

  fn matches(&self, kind: &str, name: &str) -> bool {
    if !self.active() {
      return true;
    }
    (kind == KIND_SERVICE && self.service.as_deref() == Some(name))
      || (kind == KIND_SERVER && self.server.as_deref() == Some(name))
      || (kind == KIND_ROUTE && self.route.as_deref() == Some(name))
  }

  fn allowed_addresses(&self) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(s) = &self.service {
      set.insert(format!("{KIND_SERVICE}/{s}"));
    }
    if let Some(s) = &self.server {
      set.insert(format!("{KIND_SERVER}/{s}"));
    }
    if let Some(r) = &self.route {
      set.insert(format!("{KIND_ROUTE}/{r}"));
    }
    set
  }
}

/// `GET /api/diff`
pub async fn config_diff(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<DiffQuery>,
) -> crate::api::ApiResult<ConfigDiffView> {
  auth.require(Perm::Read)?;
  let trim_opt = |v: Option<String>| {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
  };
  let filters = TargetFilters {
    service: trim_opt(q.service),
    server: trim_opt(q.server),
    route: trim_opt(q.route).map(|h| normalize_host(&h)),
  };
  if let Some(allowed) = &auth.services {
    if allowed.is_empty() || filters.server.is_some() {
      return Err(
        token_scope::forbidden(&auth.name, allowed, "").into(),
      );
    }
    if let Some(svc) = &filters.service
      && !allowed.contains(svc)
    {
      return Err(
        token_scope::forbidden(&auth.name, allowed, "").into(),
      );
    }
  }
  let from_raw = trim_opt(q.from);
  let to_raw = trim_opt(q.to);
  let now = now_ms();
  let view = s
    .db
    .call(move |c| {
      compute_config_diff(
        c,
        &auth,
        from_raw.as_deref(),
        to_raw.as_deref(),
        &filters,
        now,
      )
    })
    .await?;
  Ok(Json(view))
}

/// `GET /api/services/{name}/config-files/diff`
pub async fn service_file_diff(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<ServiceFileDiffQuery>,
) -> crate::api::ApiResult<ServiceFileDiffView> {
  auth.require(Perm::Read)?;
  token_scope::require_service(&auth, &name)?;
  let path_filter = q
    .path
    .map(|p| p.trim().to_string())
    .filter(|p| !p.is_empty());
  let view = s
    .db
    .call(move |c| {
      compute_service_file_diff(
        c,
        &name,
        path_filter.as_deref(),
        q.from,
        q.to,
      )
    })
    .await?;
  Ok(Json(view))
}

fn load_undo_slice(
  c: &Connection,
  sql: &str,
  seq: Option<i64>,
  at_ms: i64,
  limit: usize,
) -> Result<Vec<UndoRecord>, ApiError> {
  let mut stmt = c.prepare(sql).map_err(sql_err)?;
  let mut rows = stmt
    .query(params![seq, at_ms, limit as i64])
    .map_err(sql_err)?;
  let mut list = Vec::new();
  while let Some(row) = rows.next().map_err(sql_err)? {
    list.push(undo::read_row(row)?);
  }
  Ok(list)
}

type UndoRunMeta = (
  i64,
  i64,
  Option<BTreeSet<String>>,
  Vec<String>,
  Option<String>,
);

fn compute_config_diff(
  c: &Connection,
  auth: &Auth,
  from_raw: Option<&str>,
  to_raw: Option<&str>,
  filters: &TargetFilters,
  now: i64,
) -> Result<ConfigDiffView, ApiError> {
  let offset = crate::config_api::offset(c)?;
  let from = resolve_anchor(c, auth, from_raw, false, offset, now)?;
  let to = resolve_anchor(c, auth, to_raw, true, offset, now)?;
  if anchor_after(&from, &to) {
    return Err(
      ApiError::invalid("起始时间点不能晚于结束时间点").with_hint(
        "例如：wharf diff 24h now 或 wharf diff --from 2h --to 30m",
      ),
    );
  }

  let world = World::from_rows(db::all_resources(c)?)?;
  let meta = load_resource_meta(c)?;

  let mut post_records = load_undo_slice(
    c,
    "SELECT record, seq, undo_of, undone_by FROM undo_records
     WHERE (?1 IS NOT NULL AND seq > ?1)
        OR (?1 IS NULL AND at_ms > ?2)
     ORDER BY seq DESC LIMIT ?3",
    from.seq,
    from.at_ms,
    MAX_UNDO_SCAN + 1,
  )?;
  let history_truncated = post_records.len() > MAX_UNDO_SCAN;
  if history_truncated {
    post_records.truncate(MAX_UNDO_SCAN);
  }
  post_records.reverse();
  let scan_floor_seq = post_records.first().map(|r| r.seq);
  let scan_floor_at_ms = post_records.first().map(|r| r.at_ms);

  let mut prev_records = load_undo_slice(
    c,
    "SELECT record, seq, undo_of, undone_by FROM undo_records
     WHERE (?1 IS NOT NULL AND seq <= ?1)
        OR (?1 IS NULL AND at_ms <= ?2)
     ORDER BY seq DESC LIMIT ?3",
    from.seq,
    from.at_ms,
    MAX_PREV_UNDO_SCAN,
  )?;
  prev_records.reverse();

  let mut undo_by_run: BTreeMap<String, UndoRunMeta> =
    BTreeMap::new();
  let mut undos_by_addr: BTreeMap<String, Vec<UndoEntry>> =
    BTreeMap::new();
  let mut candidate_addrs: BTreeSet<String> =
    meta.keys().cloned().collect();

  for record in prev_records.into_iter().chain(post_records) {
    let before_map = extract_before_map(&record);
    let mut addrs: BTreeSet<String> =
      record.after.keys().cloned().collect();
    addrs.extend(record.sensitive_resources.iter().cloned());
    undo_by_run.insert(
      record.run_id.clone(),
      (
        record.seq,
        record.at_ms,
        record.scope_services.clone(),
        addrs.into_iter().collect(),
        record.actor.clone(),
      ),
    );
    for (addr, after_val) in record.after {
      let before = before_map.get(&addr).cloned();
      undos_by_addr.entry(addr.clone()).or_default().push(
        UndoEntry {
          seq: record.seq,
          at_ms: record.at_ms,
          before,
          after: after_val,
        },
      );
      if undo_is_after_anchor(record.seq, record.at_ms, &from) {
        candidate_addrs.insert(addr);
      }
    }
  }
  {
    let mut stmt = c
      .prepare(
        "SELECT DISTINCT service FROM deployments WHERE created_at > ?1",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([from.at_ms], |r| r.get::<_, String>(0))
      .map_err(sql_err)?;
    for row in rows {
      let svc = row.map_err(sql_err)?;
      candidate_addrs.insert(format!("{KIND_SERVICE}/{svc}"));
    }
  }

  let ctx = ReconstructCtx {
    conn: c,
    world: &world,
    meta: &meta,
    undos_by_addr: &undos_by_addr,
    history_truncated,
    scan_floor_seq,
    scan_floor_at_ms,
  };

  // 受限令牌指定 --route 时，不存在与越权统一返回 Forbidden。
  if let (Some(allowed), Some(host)) =
    (&auth.services, &filters.route)
  {
    let addr = format!("{KIND_ROUTE}/{host}");
    let from_state = reconstruct_at(&ctx, &addr, &from)?;
    let to_state = reconstruct_at(&ctx, &addr, &to)?;
    let current_route = world.routes.get(host).map(|r| &r.spec);
    if !address_visible_for_scope(
      allowed,
      KIND_ROUTE,
      host,
      &from_state,
      &to_state,
      current_route,
    ) {
      return Err(token_scope::forbidden(&auth.name, allowed, ""));
    }
  }

  let mut items = Vec::new();
  for addr in &candidate_addrs {
    let Some((kind, name)) = addr.split_once('/') else {
      continue;
    };
    if !filters.matches(kind, name) {
      continue;
    }
    if let Some(allowed) = &auth.services {
      match kind {
        KIND_SERVICE if !allowed.contains(name) => continue,
        KIND_SERVICE | KIND_ROUTE => {}
        _ => continue,
      }
    }
    let mut from_state = reconstruct_at(&ctx, addr, &from)?;
    let mut to_state = reconstruct_at(&ctx, addr, &to)?;
    if let Some(allowed) = &auth.services {
      from_state.hide_links(allowed);
      to_state.hide_links(allowed);
      let current_route = (kind == KIND_ROUTE)
        .then(|| world.routes.get(name).map(|r| &r.spec))
        .flatten();
      if !address_visible_for_scope(
        allowed,
        kind,
        name,
        &from_state,
        &to_state,
        current_route,
      ) {
        continue;
      }
    }
    if let Some(item) =
      build_diff_item(addr, kind, name, from_state, to_state)?
    {
      items.push(item);
    }
  }

  if !filters.active() {
    collect_task_no_history(
      c, auth, from.at_ms, to.at_ms, &mut items,
    )?;
  }

  items.sort_by(|a, b| {
    a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name))
  });

  let mut truncated = history_truncated;
  let mut warnings = Vec::new();
  let mut trunc_reasons = Vec::new();
  if history_truncated {
    let msg = format!(
      "变更历史超过 {MAX_UNDO_SCAN} 条扫描上限，已截断；请缩短时间范围或按 --service / --server / --route 收窄"
    );
    warnings.push(msg.clone());
    trunc_reasons.push(msg);
  }
  if items.len() > MAX_DIFF_ITEMS {
    truncated = true;
    let total = items.len();
    items.truncate(MAX_DIFF_ITEMS);
    let msg = format!(
      "变更对象共 {total} 项，超过 {MAX_DIFF_ITEMS} 项上限已截断；请使用 --service / --server / --route 收窄"
    );
    warnings.push(msg.clone());
    trunc_reasons.push(msg);
  }

  let (runs, runs_truncated, total_runs) = load_associated_runs(
    &ctx,
    auth,
    &from,
    &to,
    filters,
    &undo_by_run,
  )?;
  if runs_truncated {
    truncated = true;
    let msg = format!(
      "区间内关联执行记录共 {total_runs} 条，已截断保留最近 {MAX_DIFF_RUNS} 条"
    );
    warnings.push(msg.clone());
    trunc_reasons.push(msg);
  }

  let mut added = 0;
  let mut removed = 0;
  let mut modified = 0;
  let mut no_history = 0;
  for item in &items {
    match item.status {
      DiffStatus::Added => added += 1,
      DiffStatus::Removed => removed += 1,
      DiffStatus::Modified => modified += 1,
      DiffStatus::NoHistory => no_history += 1,
    }
  }
  let truncated_reason =
    (!trunc_reasons.is_empty()).then(|| trunc_reasons.join("；"));

  Ok(ConfigDiffView {
    from: from.to_view(),
    to: to.to_view(),
    items,
    runs,
    added,
    removed,
    modified,
    no_history,
    truncated,
    truncated_reason,
    warnings,
  })
}

fn collect_task_no_history(
  c: &Connection,
  auth: &Auth,
  from_ms: i64,
  to_ms: i64,
  items: &mut Vec<DiffItem>,
) -> Result<(), ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT name, spec FROM tasks
       WHERE updated_at > ?1 AND created_at <= ?2
       ORDER BY name",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map(params![from_ms, to_ms], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  for row in rows {
    let (name, raw_spec) = row.map_err(sql_err)?;
    if let Some(allowed) = &auth.services {
      let in_scope = serde_json::from_str::<TaskSpec>(&raw_spec)
        .ok()
        .and_then(|spec| spec.how.service().map(str::to_owned))
        .is_some_and(|svc| allowed.contains(&svc));
      if !in_scope {
        continue;
      }
    }
    items.push(DiffItem {
      address: format!("task/{name}"),
      kind: "task".into(),
      name,
      status: DiffStatus::NoHistory,
      history_source: Some("none".into()),
      reason: Some(
        "定时任务直接写入生效，不经过 plan/apply 与撤销历史，无法还原变更前配置"
          .into(),
      ),
      before: None,
      after: None,
      fields: Vec::new(),
      fields_truncated: false,
    });
  }
  Ok(())
}

fn build_diff_item(
  addr: &str,
  kind: &str,
  name: &str,
  from_state: Reconstructed,
  to_state: Reconstructed,
) -> Result<Option<DiffItem>, ApiError> {
  match (from_state, to_state) {
    (Reconstructed::Absent(_), Reconstructed::Absent(_)) => Ok(None),
    (
      Reconstructed::Absent(src_a),
      Reconstructed::Present(after, _),
    ) => {
      let raw = content_to_value(&after)?;
      let (masked, _) = redact_value(kind, name, "", &raw);
      Ok(Some(DiffItem {
        address: addr.to_string(),
        kind: kind.to_string(),
        name: name.to_string(),
        status: DiffStatus::Added,
        history_source: Some(src_a.to_string()),
        reason: None,
        before: None,
        after: Some(masked),
        fields: Vec::new(),
        fields_truncated: false,
      }))
    }
    (
      Reconstructed::Present(before, src_b),
      Reconstructed::Absent(_),
    ) => {
      let raw = content_to_value(&before)?;
      let (masked, _) = redact_value(kind, name, "", &raw);
      Ok(Some(DiffItem {
        address: addr.to_string(),
        kind: kind.to_string(),
        name: name.to_string(),
        status: DiffStatus::Removed,
        history_source: Some(src_b.to_string()),
        reason: None,
        before: Some(masked),
        after: None,
        fields: Vec::new(),
        fields_truncated: false,
      }))
    }
    (
      Reconstructed::Present(before, src_b),
      Reconstructed::Present(after, _),
    ) => {
      let b_val = content_to_value(&before)?;
      let a_val = content_to_value(&after)?;
      let (fields, fields_truncated) =
        diff_values(kind, name, &b_val, &a_val);
      if fields.is_empty() {
        return Ok(None);
      }
      Ok(Some(DiffItem {
        address: addr.to_string(),
        kind: kind.to_string(),
        name: name.to_string(),
        status: DiffStatus::Modified,
        history_source: Some(src_b.to_string()),
        reason: None,
        before: None,
        after: None,
        fields,
        fields_truncated,
      }))
    }
    (Reconstructed::Unknown(reason), _)
    | (_, Reconstructed::Unknown(reason)) => Ok(Some(DiffItem {
      address: addr.to_string(),
      kind: kind.to_string(),
      name: name.to_string(),
      status: DiffStatus::NoHistory,
      history_source: Some("none".into()),
      reason: Some(reason),
      before: None,
      after: None,
      fields: Vec::new(),
      fields_truncated: false,
    })),
  }
}

fn load_associated_runs(
  ctx: &ReconstructCtx<'_>,
  auth: &Auth,
  from: &ResolvedAnchor,
  to: &ResolvedAnchor,
  filters: &TargetFilters,
  undo_by_run: &BTreeMap<String, UndoRunMeta>,
) -> Result<(Vec<DiffRunRef>, bool, usize), ApiError> {
  let c = ctx.conn;
  let lo = from.at_ms.saturating_sub(1000);
  let hi = to.at_ms.saturating_add(1000);
  let mut stmt = c
    .prepare(
      "SELECT r.id, r.plan_id, r.status, r.body, r.started_at, r.actor,
              json_extract(p.body, '$.note'), p.body
       FROM runs r
       LEFT JOIN plans p ON p.id = r.plan_id
       WHERE r.started_at >= ?1 AND r.started_at <= ?2
       ORDER BY r.started_at ASC, r.id ASC",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map(params![lo, hi], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, String>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, i64>(4)?,
        r.get::<_, Option<String>>(5)?,
        r.get::<_, Option<String>>(6)?,
        r.get::<_, Option<String>>(7)?,
      ))
    })
    .map_err(sql_err)?;

  let target_addrs = filters.allowed_addresses();
  let mut route_vis_cache: BTreeMap<String, bool> = BTreeMap::new();
  let mut matched = Vec::new();
  for row in rows {
    let (
      run_id,
      plan_id,
      raw_status,
      raw_body,
      started_at,
      col_actor,
      plan_note,
      plan_body,
    ) = row.map_err(sql_err)?;
    if from.run_id.as_deref() == Some(run_id.as_str()) {
      continue;
    }
    let undo_meta = undo_by_run.get(&run_id);
    let in_window = if let Some((seq, at_ms, _, _, _)) = undo_meta {
      undo_is_after_anchor(*seq, *at_ms, from)
        && !undo_is_after_anchor(*seq, *at_ms, to)
    } else if to.run_id.as_deref() == Some(run_id.as_str()) {
      true
    } else {
      started_at > from.at_ms && started_at <= to.at_ms
    };
    if !in_window {
      continue;
    }
    let stored =
      serde_json::from_str::<StoredRunBody>(&raw_body).ok();
    if let Some(allowed) = &auth.services {
      let visible = run_visible_in_db(
        c,
        allowed,
        undo_meta.and_then(|m| m.2.as_ref()),
        &plan_id,
        stored.as_ref().and_then(|s| s.scope_services.as_deref()),
      )?;
      if !visible {
        continue;
      }
    }
    let mut addr_set: BTreeSet<String> = undo_meta
      .map(|m| m.3.iter().cloned().collect())
      .unwrap_or_default();
    if addr_set.is_empty()
      && let Some(raw_plan) = &plan_body
      && let Ok(parsed) =
        serde_json::from_str::<StoredPlanLite>(raw_plan)
    {
      for item in &parsed.plan.items {
        addr_set.insert(item.address.clone());
      }
      if let Some(action) = &parsed.plan.service_action {
        for svc in &action.targets {
          addr_set.insert(format!("{KIND_SERVICE}/{svc}"));
        }
      }
    }
    if addr_set.is_empty()
      && let Some(stored) = &stored
      && let Some(svcs) = &stored.scope_services
    {
      for svc in svcs {
        addr_set.insert(format!("{KIND_SERVICE}/{svc}"));
      }
    }
    if let Some(allowed) = &auth.services {
      let mut visible_addrs = BTreeSet::new();
      for addr in addr_set {
        if let Some(svc) = addr.strip_prefix("service/") {
          if allowed.contains(svc) {
            visible_addrs.insert(addr);
          }
        } else if let Some(host) = addr.strip_prefix("route/") {
          let visible =
            if let Some(&cached) = route_vis_cache.get(host) {
              cached
            } else {
              let f_state = reconstruct_at(ctx, &addr, from)?;
              let t_state = reconstruct_at(ctx, &addr, to)?;
              let cur = ctx.world.routes.get(host).map(|r| &r.spec);
              let ok = address_visible_for_scope(
                allowed, KIND_ROUTE, host, &f_state, &t_state, cur,
              );
              route_vis_cache.insert(host.to_string(), ok);
              ok
            };
          if visible {
            visible_addrs.insert(addr);
          }
        }
      }
      addr_set = visible_addrs;
      if addr_set.is_empty() {
        continue;
      }
    }
    if filters.active()
      && !addr_set.iter().any(|a| target_addrs.contains(a))
    {
      continue;
    }
    let status: RunStatus =
      serde_json::from_value(serde_json::Value::String(raw_status))
        .ok()
        .or_else(|| stored.as_ref().map(|s| s.run.status))
        .unwrap_or(RunStatus::Running);
    let actor = col_actor
      .or_else(|| undo_meta.and_then(|m| m.4.clone()))
      .or_else(|| stored.as_ref().and_then(|s| s.run.actor.clone()));
    let note = plan_note
      .map(|n| redact::mask_plain(&n).0)
      .filter(|n| !n.trim().is_empty());

    matched.push(DiffRunRef {
      run_id,
      plan_id,
      status,
      started_at: to_time(started_at),
      actor,
      note,
      addresses: addr_set.into_iter().collect(),
    });
  }

  let total = matched.len();
  let truncated = total > MAX_DIFF_RUNS;
  if truncated {
    let drop_n = total - MAX_DIFF_RUNS;
    matched.drain(..drop_n);
  }
  Ok((matched, truncated, total))
}
