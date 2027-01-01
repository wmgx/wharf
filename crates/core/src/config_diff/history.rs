//! 历史锚点解析与基于 `undo_records` / `deployments` / `resources` 的状态还原。

use std::collections::{BTreeMap, BTreeSet};

use chrono::TimeZone;
use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  agent::ImageInfo,
  diff::DiffAnchor,
  normalize_host,
  plan::{Plan, Run},
  spec::{Change, RouteSpec, ServiceSpec},
};

use crate::{
  auth::Auth,
  db::{json_err, sql_err, to_time},
  token_scope::{self, RouteEffects},
  undo::{self, Content, UndoRecord},
  world::{
    KIND_ACTION_SET, KIND_BOOKMARK, KIND_DNS, KIND_EDGE,
    KIND_EGRESS_PROXY, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
    KIND_SERVICE, KIND_VAR, World,
  },
};

const DEFAULT_WINDOW_MS: i64 = 24 * 3_600_000;

#[derive(Clone)]
pub(super) struct ResolvedAnchor {
  pub(super) input: String,
  pub(super) at_ms: i64,
  pub(super) run_id: Option<String>,
  pub(super) seq: Option<i64>,
  pub(super) is_now: bool,
}

impl ResolvedAnchor {
  pub(super) fn to_view(&self) -> DiffAnchor {
    DiffAnchor {
      input: self.input.clone(),
      at: to_time(self.at_ms),
      run_id: self.run_id.clone(),
      seq: self.seq,
    }
  }
}

#[derive(Clone)]
pub(super) struct ResourceMeta {
  pub(super) version: u64,
  pub(super) created_at: i64,
  pub(super) updated_at: i64,
}

#[derive(Clone)]
pub(super) struct UndoEntry {
  pub(super) seq: i64,
  pub(super) at_ms: i64,
  /// `Some(Some(c))` = 写入前存在；`Some(None)` = 写入前不存在；`None` = 历史未保存变更前状态。
  pub(super) before: Option<Option<Content>>,
  pub(super) after: Option<Content>,
}

#[derive(Clone)]
pub(super) struct DeploymentRow {
  pub(super) id: i64,
  pub(super) server: String,
  pub(super) run_id: String,
  pub(super) images: String,
  pub(super) created_at: i64,
  pub(super) spec: Option<String>,
  pub(super) commit_sha: Option<String>,
  pub(super) instance_id: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct StoredRunBody {
  #[serde(flatten)]
  pub(super) run: Run,
  #[serde(default)]
  pub(super) scope_services: Option<Vec<String>>,
}

#[derive(Deserialize)]
pub(super) struct StoredPlanLite {
  #[serde(flatten)]
  pub(super) plan: Plan,
  #[serde(default)]
  pub(super) route_effects: RouteEffects,
}

pub(super) enum Reconstructed {
  Present(Content, &'static str),
  Absent(&'static str),
  Unknown(String),
}

pub(super) struct ReconstructCtx<'a> {
  pub(super) conn: &'a Connection,
  pub(super) world: &'a World,
  pub(super) meta: &'a BTreeMap<String, ResourceMeta>,
  pub(super) undos_by_addr: &'a BTreeMap<String, Vec<UndoEntry>>,
  pub(super) history_truncated: bool,
  pub(super) scan_floor_seq: Option<i64>,
}

fn parse_time_point(
  raw: &str,
  is_until: bool,
  offset: chrono::FixedOffset,
  now: i64,
) -> Option<i64> {
  let trimmed = raw.trim();
  if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(
    trimmed,
    "%Y-%m-%d %H:%M:%S",
  ) && let Some(local) = offset.from_local_datetime(&dt).single()
  {
    return Some(local.timestamp_millis());
  }
  crate::audit::parse_time_bound_at(
    trimmed,
    is_until,
    offset,
    now,
    "时间格式不对",
  )
  .ok()
}

fn plan_in_scope(
  c: &Connection,
  plan_id: &str,
  allowed: &BTreeSet<String>,
) -> Result<bool, ApiError> {
  if plan_id.is_empty() {
    return Ok(false);
  }
  let body: Option<String> = c
    .query_row(
      "SELECT body FROM plans WHERE id = ?1",
      [plan_id],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  let Some(body) = body else {
    return Ok(false);
  };
  let Ok(stored) = serde_json::from_str::<StoredPlanLite>(&body)
  else {
    return Ok(false);
  };
  Ok(
    token_scope::check_plan_scope(
      allowed,
      &stored.plan,
      &stored.route_effects,
    )
    .is_ok(),
  )
}

pub(super) fn run_visible_in_db(
  c: &Connection,
  allowed: &BTreeSet<String>,
  undo_scope: Option<&BTreeSet<String>>,
  plan_id: &str,
  stored_scope: Option<&[String]>,
) -> Result<bool, ApiError> {
  if let Some(names) = undo_scope {
    return Ok(!names.is_empty() && names.is_subset(allowed));
  }
  if plan_id.is_empty() {
    return Ok(stored_scope.is_some_and(|names| {
      !names.is_empty() && names.iter().all(|n| allowed.contains(n))
    }));
  }
  plan_in_scope(c, plan_id, allowed)
}

pub(super) fn resolve_anchor(
  c: &Connection,
  auth: &Auth,
  raw: Option<&str>,
  is_to: bool,
  offset: chrono::FixedOffset,
  now: i64,
) -> Result<ResolvedAnchor, ApiError> {
  let Some(raw) = raw else {
    return Ok(if is_to {
      ResolvedAnchor {
        input: "now".into(),
        at_ms: now,
        run_id: None,
        seq: None,
        is_now: true,
      }
    } else {
      ResolvedAnchor {
        input: "24h".into(),
        at_ms: now.saturating_sub(DEFAULT_WINDOW_MS),
        run_id: None,
        seq: None,
        is_now: false,
      }
    });
  };
  let trimmed = raw.trim();
  if trimmed == "now" {
    return Ok(ResolvedAnchor {
      input: "now".into(),
      at_ms: now,
      run_id: None,
      seq: None,
      is_now: true,
    });
  }
  if let Some(ms) = parse_time_point(trimmed, is_to, offset, now) {
    if ms > now {
      return Err(
        ApiError::invalid(format!(
          "时间点 {trimmed} 不能晚于当前时间"
        ))
        .with_hint("例如：2h、24h、2026-11-28 10:00、now 或执行编号"),
      );
    }
    return Ok(ResolvedAnchor {
      input: trimmed.to_string(),
      at_ms: ms,
      run_id: None,
      seq: None,
      is_now: false,
    });
  }
  // 非时间表达式时按执行编号查找；受限令牌对“不存在”与“无权限”返回同一错误避免泄露名称。
  let undo_row: Option<UndoRecord> = {
    let mut stmt = c
      .prepare(
        "SELECT record, seq, undo_of, undone_by FROM undo_records WHERE run_id = ?1",
      )
      .map_err(sql_err)?;
    let mut rows = stmt.query([trimmed]).map_err(sql_err)?;
    match rows.next().map_err(sql_err)? {
      Some(row) => Some(undo::read_row(row)?),
      None => None,
    }
  };
  if let Some(record) = undo_row {
    if let Some(allowed) = &auth.services {
      let visible =
        record.scope_services.as_ref().is_some_and(|names| {
          !names.is_empty() && names.is_subset(allowed)
        });
      if !visible {
        return Err(token_scope::forbidden(&auth.name, allowed, ""));
      }
    }
    return Ok(ResolvedAnchor {
      input: trimmed.to_string(),
      at_ms: record.at_ms,
      run_id: Some(record.run_id),
      seq: Some(record.seq),
      is_now: false,
    });
  }
  let run_row: Option<(String, String, i64)> = c
    .query_row(
      "SELECT plan_id, body, started_at FROM runs WHERE id = ?1",
      [trimmed],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()
    .map_err(sql_err)?;
  if let Some((plan_id, body, started_at)) = run_row {
    if let Some(allowed) = &auth.services {
      let stored = serde_json::from_str::<StoredRunBody>(&body).ok();
      let visible = run_visible_in_db(
        c,
        allowed,
        None,
        &plan_id,
        stored.as_ref().and_then(|s| s.scope_services.as_deref()),
      )?;
      if !visible {
        return Err(token_scope::forbidden(&auth.name, allowed, ""));
      }
    }
    return Ok(ResolvedAnchor {
      input: trimmed.to_string(),
      at_ms: started_at,
      run_id: Some(trimmed.to_string()),
      seq: None,
      is_now: false,
    });
  }
  if let Some(allowed) = &auth.services {
    return Err(token_scope::forbidden(&auth.name, allowed, ""));
  }
  Err(
    ApiError::invalid(format!(
      "无法识别的时间点或执行编号：{trimmed}"
    ))
    .with_hint(
      "支持相对时间（如 2h、24h、7d）、日期时间（2026-11-28 10:00、RFC3339）、now 或执行编号",
    )
    .suggest("wharf run list"),
  )
}

pub(super) fn anchor_after(
  a: &ResolvedAnchor,
  b: &ResolvedAnchor,
) -> bool {
  if let (Some(sa), Some(sb)) = (a.seq, b.seq) {
    sa > sb
  } else {
    a.at_ms > b.at_ms
  }
}

pub(super) fn undo_is_after_anchor(
  u_seq: i64,
  u_at_ms: i64,
  anchor: &ResolvedAnchor,
) -> bool {
  if anchor.is_now {
    return false;
  }
  match anchor.seq {
    Some(seq) => u_seq > seq,
    None => u_at_ms > anchor.at_ms,
  }
}

/// 从 `UndoRecord.inverse_changes` 与 `non_reversible_reasons` 提取每个受影响地址的写入前状态。
pub(super) fn extract_before_map(
  record: &UndoRecord,
) -> BTreeMap<String, Option<Content>> {
  let mut map = BTreeMap::new();
  for change in &record.inverse_changes {
    match change {
      Change::UpdateServer { name, settings } => {
        map.insert(
          format!("{KIND_SERVER}/{name}"),
          Some(Content::Server(Box::new(settings.clone()))),
        );
      }
      Change::UpsertService {
        name,
        spec,
        pins,
        commit,
        ..
      } => {
        map.insert(
          format!("{KIND_SERVICE}/{name}"),
          Some(Content::Service {
            spec: Box::new(spec.clone()),
            pins: pins.clone().unwrap_or_default(),
            commit: commit.clone(),
          }),
        );
      }
      Change::RemoveService { name, .. } => {
        map.insert(format!("{KIND_SERVICE}/{name}"), None);
      }
      Change::UpsertGateway { name, spec } => {
        map.insert(
          format!("{KIND_GATEWAY}/{name}"),
          Some(Content::Gateway(Box::new(spec.clone()))),
        );
      }
      Change::RemoveGateway { name } => {
        map.insert(format!("{KIND_GATEWAY}/{name}"), None);
      }
      Change::UpsertRoute { spec, .. } => {
        let host = normalize_host(&spec.hostname);
        map.insert(
          format!("{KIND_ROUTE}/{host}"),
          Some(Content::Route(Box::new(spec.clone()))),
        );
      }
      Change::RemoveRoute { hostname } => {
        let host = normalize_host(hostname);
        map.insert(format!("{KIND_ROUTE}/{host}"), None);
      }
      Change::UpsertEdgeApp { name, spec } => {
        map.insert(
          format!("{KIND_EDGE}/{name}"),
          Some(Content::Edge(Box::new(spec.clone()))),
        );
      }
      Change::RemoveEdgeApp { name } => {
        map.insert(format!("{KIND_EDGE}/{name}"), None);
      }
      Change::UpsertBookmark { id: Some(id), spec } => {
        map.insert(
          format!("{KIND_BOOKMARK}/{id}"),
          Some(Content::Bookmark(Box::new(spec.clone()))),
        );
      }
      Change::RemoveBookmark { id } => {
        map.insert(format!("{KIND_BOOKMARK}/{id}"), None);
      }
      Change::UpsertActionSet { name, spec } => {
        map.insert(
          format!("{KIND_ACTION_SET}/{name}"),
          Some(Content::ActionSet(Box::new(spec.clone()))),
        );
      }
      Change::RemoveActionSet { name } => {
        map.insert(format!("{KIND_ACTION_SET}/{name}"), None);
      }
      Change::UpsertEgressProxy { name, spec } => {
        map.insert(
          format!("{KIND_EGRESS_PROXY}/{name}"),
          Some(Content::EgressProxy(Box::new(spec.clone()))),
        );
      }
      Change::RemoveEgressProxy { name } => {
        map.insert(format!("{KIND_EGRESS_PROXY}/{name}"), None);
      }
      Change::UpsertVar { name, value } => {
        map.insert(
          format!("{KIND_VAR}/{name}"),
          Some(Content::Var(value.clone())),
        );
      }
      Change::RemoveVar { name } => {
        map.insert(format!("{KIND_VAR}/{name}"), None);
      }
      Change::UpsertDnsRecord { id, spec } => {
        map.insert(
          format!("{KIND_DNS}/{id}"),
          Some(Content::Dns(Box::new(spec.clone()))),
        );
      }
      Change::RemoveDnsRecord { id } => {
        map.insert(format!("{KIND_DNS}/{id}"), None);
      }
      _ => {}
    }
  }
  for (addr, after_val) in &record.after {
    if after_val.is_some()
      && !map.contains_key(addr)
      && let Some(name) = addr.strip_prefix("server/")
      && record.non_reversible_reasons.iter().any(|r| {
        r == &format!("新建服务器 {name} 无法通过 undo 自动删除")
      })
    {
      map.insert(addr.clone(), None);
    }
  }
  map
}

fn deployment_to_content(
  dep: &DeploymentRow,
) -> Result<Option<Content>, ApiError> {
  let Some(raw_spec) = &dep.spec else {
    return Ok(None);
  };
  let spec: ServiceSpec =
    serde_json::from_str(raw_spec).map_err(json_err)?;
  let mut images: Vec<ImageInfo> =
    serde_json::from_str(&dep.images).unwrap_or_default();
  wharf_api_types::agent::normalize_image_digests(&mut images);
  let pinnable = crate::pins::images(&spec.source);
  let pins: BTreeMap<String, String> = images
    .iter()
    .filter(|i| pinnable.contains(&i.image))
    .filter_map(|i| {
      let (_, digest) = i.digest.as_deref()?.split_once('@')?;
      Some((i.image.clone(), digest.to_string()))
    })
    .collect();
  Ok(Some(Content::Service {
    spec: Box::new(spec),
    pins,
    commit: dep.commit_sha.clone(),
  }))
}

pub(super) fn load_resource_meta(
  c: &Connection,
) -> Result<BTreeMap<String, ResourceMeta>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT kind, name, version, created_at, updated_at FROM resources",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, i64>(2)?,
        r.get::<_, i64>(3)?,
        r.get::<_, i64>(4)?,
      ))
    })
    .map_err(sql_err)?;
  let mut map = BTreeMap::new();
  for row in rows {
    let (kind, name, version, created_at, updated_at) =
      row.map_err(sql_err)?;
    map.insert(
      format!("{kind}/{name}"),
      ResourceMeta {
        version: version as u64,
        created_at,
        updated_at,
      },
    );
  }
  Ok(map)
}

fn load_deployments_for_service(
  c: &Connection,
  service: &str,
) -> Result<Vec<DeploymentRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, server, run_id, images, created_at, spec, commit_sha, instance_id
       FROM deployments WHERE service = ?1 ORDER BY created_at ASC, id ASC",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([service], |r| {
      Ok(DeploymentRow {
        id: r.get(0)?,
        server: r.get(1)?,
        run_id: r.get(2)?,
        images: r.get(3)?,
        created_at: r.get(4)?,
        spec: r.get(5)?,
        commit_sha: r.get(6)?,
        instance_id: r.get(7)?,
      })
    })
    .map_err(sql_err)?;
  rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
}

fn reconstruct_from_deployments(
  c: &Connection,
  name: &str,
  current_instance_id: Option<&str>,
  current_content: Option<&Content>,
  anchor: &ResolvedAnchor,
  meta: Option<&ResourceMeta>,
) -> Result<Reconstructed, ApiError> {
  let deps = load_deployments_for_service(c, name)?;
  let matching: Vec<&DeploymentRow> = deps
    .iter()
    .filter(|d| {
      current_instance_id.is_none_or(|inst| {
        d.instance_id.is_none()
          || d.instance_id.as_deref() == Some(inst)
      })
    })
    .collect();
  let before_dep =
    matching.iter().rev().find(|d| d.created_at <= anchor.at_ms);
  let Some(dep) = before_dep else {
    return Ok(Reconstructed::Unknown(
      "服务在时间范围内有变更，但缺少撤销历史与早于该时间点的部署快照，无法还原"
        .into(),
    ));
  };
  let Some(dep_content) = deployment_to_content(dep)? else {
    return Ok(Reconstructed::Unknown(format!(
      "部署 #{} 缺少当时的配置快照（spec），无法还原历史配置",
      dep.id
    )));
  };
  if meta.is_some_and(|m| m.updated_at > anchor.at_ms)
    && current_content.is_some_and(|curr| curr == &dep_content)
  {
    return Ok(Reconstructed::Unknown(
      "服务在时间范围内有未记入撤销历史的变更，仅凭部署快照无法确认该时间点的期望配置"
        .into(),
    ));
  }
  Ok(Reconstructed::Present(dep_content, "deployment"))
}

pub(super) fn reconstruct_at(
  ctx: &ReconstructCtx<'_>,
  addr: &str,
  anchor: &ResolvedAnchor,
) -> Result<Reconstructed, ApiError> {
  let current = undo::content(ctx.world, addr);
  if anchor.is_now {
    return Ok(match current {
      Some(c) => Reconstructed::Present(c, "current"),
      None => Reconstructed::Absent("current"),
    });
  }
  let (kind, name) = addr
    .split_once('/')
    .ok_or_else(|| ApiError::internal("资源地址格式无效"))?;
  let meta = ctx.meta.get(addr);
  let entries = ctx
    .undos_by_addr
    .get(addr)
    .map(Vec::as_slice)
    .unwrap_or(&[]);

  let split_idx = entries
    .iter()
    .position(|e| undo_is_after_anchor(e.seq, e.at_ms, anchor))
    .unwrap_or(entries.len());
  let u_prev = split_idx.checked_sub(1).map(|i| &entries[i]);
  let u_next = entries.get(split_idx);

  if let (Some(p_seq), Some(prev)) = (anchor.seq, u_prev)
    && prev.seq == p_seq
  {
    return Ok(match &prev.after {
      Some(c) => Reconstructed::Present(c.clone(), "undo"),
      None => Reconstructed::Absent("undo"),
    });
  }

  if let Some(next) = u_next {
    if ctx.history_truncated
      && ctx.scan_floor_seq.is_some_and(|floor| next.seq == floor)
    {
      return Ok(Reconstructed::Unknown(
        "变更历史超过扫描上限已被截断，无法确定该时间点的配置".into(),
      ));
    }
    if let Some(prev) = u_prev {
      return match &next.before {
        Some(expected_before) if expected_before == &prev.after => {
          Ok(match &prev.after {
            Some(c) => Reconstructed::Present(c.clone(), "undo"),
            None => Reconstructed::Absent("undo"),
          })
        }
        Some(_) => Ok(Reconstructed::Unknown(
          "两次撤销记录之间存在直接修改，无法确定该时间点的配置"
            .into(),
        )),
        None => Ok(Reconstructed::Unknown(
          "后续删除未保留变更前配置，无法还原该时间点的配置".into(),
        )),
      };
    }
    return match &next.before {
      Some(Some(before_content)) => {
        if let Some(m) = meta
          && m.created_at > anchor.at_ms
          && !entries[split_idx..]
            .iter()
            .any(|e| matches!(e.before, Some(None)))
        {
          if kind == KIND_SERVER {
            return Ok(Reconstructed::Absent("current"));
          }
          return Ok(Reconstructed::Unknown(
            "对象创建时间晚于起始时间点且缺少创建记录，无法确认当时是否存在"
              .into(),
          ));
        }
        Ok(Reconstructed::Present(before_content.clone(), "undo"))
      }
      Some(None) => Ok(Reconstructed::Absent("undo")),
      None => Ok(Reconstructed::Unknown(
        "该次删除未保留变更前配置，无法还原历史状态".into(),
      )),
    };
  }

  if ctx.history_truncated {
    return Ok(Reconstructed::Unknown(
      "变更历史超过扫描上限已被截断，无法确认该对象在此期间是否变更"
        .into(),
    ));
  }

  match (current, meta) {
    (Some(curr), Some(m)) => {
      let unrecorded_drift =
        u_prev.is_some_and(|prev| prev.after.as_ref() != Some(&curr));
      if m.updated_at <= anchor.at_ms && !unrecorded_drift {
        return Ok(Reconstructed::Present(curr, "current"));
      }
      if kind == KIND_SERVER
        && m.created_at > anchor.at_ms
        && m.updated_at == m.created_at
        && m.version == 1
        && u_prev.is_none()
      {
        return Ok(Reconstructed::Absent("current"));
      }
      if kind == KIND_SERVICE {
        let inst = ctx
          .world
          .services
          .get(name)
          .map(|r| r.instance_id.as_str());
        return reconstruct_from_deployments(
          ctx.conn,
          name,
          inst,
          Some(&curr),
          anchor,
          Some(m),
        );
      }
      Ok(Reconstructed::Unknown(
        "对象在时间范围内有未记入撤销历史的变更，无法还原该时间点的配置"
          .into(),
      ))
    }
    (None, _) => {
      if let Some(prev) = u_prev {
        if prev.after.is_none() {
          return Ok(Reconstructed::Absent("undo"));
        }
        return Ok(Reconstructed::Unknown(
          "对象已被直接删除（未记入撤销历史），无法确定删除时间与该时间点状态"
            .into(),
        ));
      }
      Ok(Reconstructed::Unknown(
        "对象已不存在且缺少撤销历史，无法还原该时间点状态".into(),
      ))
    }
    (Some(curr), None) => Ok(Reconstructed::Present(curr, "current")),
  }
}

fn content_in_scope(
  allowed: &BTreeSet<String>,
  kind: &str,
  name: &str,
  content: &Content,
) -> bool {
  match (kind, content) {
    (KIND_SERVICE, _) => allowed.contains(name),
    (KIND_ROUTE, Content::Route(spec)) => {
      token_scope::route_spec_in_scope(allowed, spec)
    }
    _ => false,
  }
}

pub(super) fn address_visible_for_scope(
  allowed: &BTreeSet<String>,
  kind: &str,
  name: &str,
  from_state: &Reconstructed,
  to_state: &Reconstructed,
  current_route: Option<&RouteSpec>,
) -> bool {
  match kind {
    KIND_SERVICE => allowed.contains(name),
    KIND_ROUTE => {
      let mut saw_any = false;
      for state in [from_state, to_state] {
        if let Reconstructed::Present(c, _) = state {
          saw_any = true;
          if !content_in_scope(allowed, kind, name, c) {
            return false;
          }
        }
      }
      if saw_any {
        return true;
      }
      current_route
        .is_some_and(|s| token_scope::route_spec_in_scope(allowed, s))
    }
    _ => false,
  }
}
