//! 基于 `undo_records` / `deployments` / `resources` 的历史状态还原与作用域过滤。
//!
//! 还原原则：不确定就标 `Unknown`（输出 `no_history`），绝不猜测历史值。

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde_json::{Map, Value, json};
use wharf_api_types::{
  ApiError,
  agent::ImageInfo,
  normalize_host,
  spec::{Change, FileSpec, RouteSpec, ServiceSpec},
};

use crate::{
  db::{json_err, sql_err},
  token_scope,
  undo::{self, Content, UndoRecord},
  world::{
    KIND_ACTION_SET, KIND_BOOKMARK, KIND_DNS, KIND_EDGE,
    KIND_EGRESS_PROXY, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
    KIND_SERVICE, KIND_VAR, World,
  },
};

use super::anchor::{
  ResolvedAnchor, anchor_before_scan_floor, undo_is_after_anchor,
};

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

pub(super) enum Reconstructed {
  Present(Content, &'static str),
  Absent(&'static str),
  Unknown(String),
}

impl Reconstructed {
  /// 受限令牌看不到指向范围外服务的关联。
  pub(super) fn hide_links(&mut self, allowed: &BTreeSet<String>) {
    if let Self::Present(Content::Service { spec, .. }, _) = self {
      crate::scope_filter::filter_service_spec_links(allowed, spec);
    }
  }
}

pub(super) struct ReconstructCtx<'a> {
  pub(super) conn: &'a Connection,
  pub(super) world: &'a World,
  pub(super) meta: &'a BTreeMap<String, ResourceMeta>,
  pub(super) undos_by_addr: &'a BTreeMap<String, Vec<UndoEntry>>,
  pub(super) history_truncated: bool,
  pub(super) scan_floor_seq: Option<i64>,
  pub(super) scan_floor_at_ms: Option<i64>,
}

/// 把历史或当前 [Content] 规范化为可逐字段比较的 JSON 值。
/// 服务的 `files` 列表按 `path` 展开为有序对象，避免顺序变动造成噪声。
pub(super) fn content_to_value(
  content: &Content,
) -> Result<Value, ApiError> {
  match content {
    Content::Server(s) => serde_json::to_value(s).map_err(json_err),
    Content::Service { spec, pins, commit } => {
      let mut value = serde_json::to_value(spec).map_err(json_err)?;
      if let Some(obj) = value.as_object_mut() {
        if !spec.files.is_empty() {
          let mut files_map = Map::new();
          let mut sorted: Vec<&FileSpec> =
            spec.files.iter().collect();
          sorted.sort_by(|a, b| a.path.cmp(&b.path));
          for file in sorted {
            let mut f =
              serde_json::to_value(file).map_err(json_err)?;
            if let Some(fobj) = f.as_object_mut() {
              fobj.remove("path");
            }
            files_map.insert(file.path.clone(), f);
          }
          obj.insert("files".into(), Value::Object(files_map));
        }
        if !pins.is_empty() {
          obj.insert(
            "pins".into(),
            serde_json::to_value(pins).map_err(json_err)?,
          );
        }
        if let Some(sha) = commit {
          obj.insert("commit".into(), Value::String(sha.clone()));
        }
      }
      Ok(value)
    }
    Content::Gateway(g) => serde_json::to_value(g).map_err(json_err),
    Content::Route(r) => serde_json::to_value(r).map_err(json_err),
    Content::Edge(e) => serde_json::to_value(e).map_err(json_err),
    Content::Bookmark(b) => serde_json::to_value(b).map_err(json_err),
    Content::ActionSet(a) => {
      serde_json::to_value(a).map_err(json_err)
    }
    Content::EgressProxy(p) => {
      serde_json::to_value(p).map_err(json_err)
    }
    Content::Var(v) => Ok(json!({ "value": v })),
    Content::Dns(d) => serde_json::to_value(d).map_err(json_err),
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
  ctx: &ReconstructCtx<'_>,
  name: &str,
  current_content: Option<&Content>,
  anchor: &ResolvedAnchor,
  meta: Option<&ResourceMeta>,
  u_prev: Option<&UndoEntry>,
) -> Result<Reconstructed, ApiError> {
  let inst = ctx
    .world
    .services
    .get(name)
    .map(|r| r.instance_id.as_str())
    .filter(|s| !s.is_empty());
  let Some(inst) = inst else {
    return Ok(Reconstructed::Unknown(
      "服务缺少实例标识，无法安全匹配历史部署快照".into(),
    ));
  };
  let deps = load_deployments_for_service(ctx.conn, name)?;
  let matching: Vec<&DeploymentRow> = deps
    .iter()
    .filter(|d| d.instance_id.as_deref() == Some(inst))
    .collect();
  let before_dep =
    matching.iter().rev().find(|d| d.created_at <= anchor.at_ms);
  let Some(dep) = before_dep else {
    return Ok(Reconstructed::Unknown(
      "服务在时间范围内有变更，但缺少撤销历史与早于该时间点的同实例部署快照，无法还原"
        .into(),
    ));
  };
  if meta.is_some_and(|m| dep.created_at < m.created_at) {
    return Ok(Reconstructed::Unknown(
      "历史部署快照早于当前服务实例创建时间，无法确认该时间点的期望配置"
        .into(),
    ));
  }
  let Some(dep_content) = deployment_to_content(dep)? else {
    return Ok(Reconstructed::Unknown(format!(
      "部署 #{} 缺少当时的配置快照（spec），无法还原历史配置",
      dep.id
    )));
  };
  if u_prev.is_some_and(|prev| {
    prev.at_ms > dep.created_at
      || (prev.at_ms == dep.created_at
        && prev.after.as_ref() != Some(&dep_content))
  }) {
    return Ok(Reconstructed::Unknown(
      "服务在最近一次历史部署快照之后仍有撤销记录变更，仅凭旧部署快照无法还原该时间点的期望配置"
        .into(),
    ));
  }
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

  // 撤销历史因超过扫描上限发生截断且锚点早于已扫描边界时：
  // 长期未改（无后续撤销记录且 resources.updated_at <= anchor.at_ms 且无未记录漂移）的对象仍判为未变；
  // 其余无法确认缺失区间是否变更的对象一律标无历史。
  if ctx.history_truncated
    && anchor_before_scan_floor(
      anchor,
      ctx.scan_floor_seq,
      ctx.scan_floor_at_ms,
    )
  {
    // 服务改名和镜像固定不更新 updated_at，截断时不能据此断定未变。
    if kind != KIND_SERVICE
      && u_next.is_none()
      && let (Some(curr), Some(m)) = (&current, meta)
      && m.updated_at <= anchor.at_ms
      && !u_prev.is_some_and(|p| p.after.as_ref() != Some(curr))
    {
      return Ok(Reconstructed::Present(curr.clone(), "current"));
    }
    return Ok(Reconstructed::Unknown(
      "变更历史超过扫描上限已被截断，无法确定该时间点的配置".into(),
    ));
  }

  if let Some(next) = u_next {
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
        return reconstruct_from_deployments(
          ctx,
          name,
          Some(&curr),
          anchor,
          Some(m),
          u_prev,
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

/// 受限令牌的可见性判定：路由必须当前与区间端点均位于允许范围内，避免迁出后仍泄露。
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
      if let Some(spec) = current_route {
        saw_any = true;
        if !token_scope::route_spec_in_scope(allowed, spec) {
          return false;
        }
      }
      for state in [from_state, to_state] {
        if let Reconstructed::Present(c, _) = state {
          saw_any = true;
          if !content_in_scope(allowed, kind, name, c) {
            return false;
          }
        }
      }
      saw_any
    }
    _ => false,
  }
}
