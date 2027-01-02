use rusqlite::{Connection, OptionalExtension, Row, params};
use wharf_api_types::{
  egress::EgressProxy, service_actions::ActionSet, spec,
};

use super::*;
use crate::{
  db::sql_err,
  token_scope::{self, RouteEffects},
};

// 从历史和当前配置两边反序列化成同一套类型。None 表示提交后资源不存在。
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Content {
  Server(Box<spec::ServerSettings>),
  Service {
    spec: Box<spec::ServiceSpec>,
    #[serde(default)]
    pins: BTreeMap<String, String>,
    #[serde(default)]
    commit: Option<String>,
  },
  Gateway(Box<spec::GatewaySpec>),
  Route(Box<spec::RouteSpec>),
  Edge(Box<spec::EdgeAppSpec>),
  Bookmark(Box<spec::BookmarkSpec>),
  ActionSet(Box<ActionSet>),
  EgressProxy(Box<EgressProxy>),
  Var(String),
  Dns(Box<spec::ManagedDnsSpec>),
}

pub(crate) fn content(
  world: &World,
  address: &str,
) -> Option<Content> {
  let (kind, name) = address.split_once('/')?;
  Some(match kind {
    KIND_SERVER => Content::Server(Box::new(
      world.servers.get(name)?.settings.clone(),
    )),
    KIND_SERVICE => {
      let row = world.services.get(name)?;
      Content::Service {
        spec: Box::new(row.spec.clone()),
        pins: row.pins.clone(),
        commit: row.commit.clone(),
      }
    }
    KIND_GATEWAY => Content::Gateway(Box::new(
      world.gateways.get(name)?.spec.clone(),
    )),
    KIND_ROUTE => {
      Content::Route(Box::new(world.routes.get(name)?.spec.clone()))
    }
    KIND_EDGE => {
      Content::Edge(Box::new(world.edge_apps.get(name)?.spec.clone()))
    }
    KIND_BOOKMARK => Content::Bookmark(Box::new(
      world.bookmarks.get(name)?.spec.clone(),
    )),
    KIND_ACTION_SET => Content::ActionSet(Box::new(
      world.action_sets.get(name)?.spec.clone(),
    )),
    KIND_EGRESS_PROXY => Content::EgressProxy(Box::new(
      world.egress_proxies.get(name)?.spec.clone(),
    )),
    KIND_VAR => Content::Var(world.vars.get(name)?.value.clone()),
    KIND_DNS => Content::Dns(Box::new(
      world.dns_records.get(name)?.spec.clone(),
    )),
    _ => return None,
  })
}

// 计划只保留七天。提交时用原计划校验最小服务集合，历史不依赖 plans 表。
fn service_scope(
  plan: &Plan,
  effects: &RouteEffects,
  before: &World,
  after: &World,
  writes: &[Write],
) -> Option<BTreeSet<String>> {
  let mut names = BTreeSet::new();
  for write in writes {
    let (kind, name, _) = write_target(write)?;
    match kind {
      KIND_SERVICE => {
        names.insert(name.to_owned());
      }
      KIND_ROUTE => {
        for row in [before.routes.get(name), after.routes.get(name)]
          .into_iter()
          .flatten()
        {
          names.insert(row.spec.service.clone());
          names.extend(
            row.spec.paths.iter().filter_map(|p| p.service.clone()),
          );
          if !token_scope::route_spec_in_scope(&names, &row.spec) {
            return None;
          }
        }
      }
      _ => return None,
    }
  }
  for item in &plan.items {
    if let Some(name) = item.address.strip_prefix("service/") {
      names.insert(name.into());
    }
  }
  names.extend(
    plan
      .service_action
      .iter()
      .flat_map(|a| a.targets.iter().cloned()),
  );
  token_scope::check_plan_scope(&names, plan, effects).ok()?;
  (!names.is_empty()).then_some(names)
}

pub(crate) fn save_in_tx(
  c: &Connection,
  mut record: UndoRecord,
  writes: &[Write],
  worlds: (&World, &World),
  plan: &Plan,
  effects: &RouteEffects,
  undo_of: Option<&str>,
) -> Result<(), ApiError> {
  let (before, after) = worlds;
  record.scope_services =
    service_scope(plan, effects, before, after, writes);
  for write in writes {
    let (kind, name) = match write {
      Write::Upsert { kind, name, .. }
      | Write::Delete { kind, name } => (kind, name),
      // 不复制凭据，只保留不可逆操作涉及的资源名。
      Write::UpsertSecret { name, .. } => {
        record.sensitive_resources.push(format!("secret/{name}"));
        continue;
      }
      Write::SetRouteSsoAccount { hostname, .. } => {
        record.sensitive_resources.push(format!("route/{hostname}"));
        continue;
      }
    };
    let address = format!("{kind}/{name}");
    record
      .after
      .insert(address.clone(), content(after, &address));
    // 纯 DNS 原来没有反向变更。只补历史，保持带保险执行的准入和回滚步骤。
    if kind == KIND_DNS {
      if let Some(row) = before.dns_records.get(name) {
        record.inverse_changes.push(Change::UpsertDnsRecord {
          id: name.into(),
          spec: row.spec.clone(),
        });
        record.summary.push(format!("恢复 DNS 记录 {name}"));
      } else {
        record
          .inverse_changes
          .push(Change::RemoveDnsRecord { id: name.into() });
        record.summary.push(format!("移除新建 DNS 记录 {name}"));
      }
    }
  }
  let raw = serde_json::to_string(&record).map_err(db::json_err)?;
  c.execute(
    "INSERT INTO undo_records(run_id,plan_id,actor,at_ms,seq,undo_of,record)
     VALUES (?1,?2,?3,?4,(SELECT COALESCE(MAX(seq),0)+1 FROM undo_records),?5,?6)",
    params![record.run_id,record.plan_id,record.actor,record.at_ms,undo_of,raw],
  ).map_err(sql_err)?;
  // 撤销一次撤销时，沿原链交替恢复标记，不能清掉另一条链的撤销。
  let mut source = undo_of.map(str::to_owned);
  let mut child = record.run_id;
  let mut undo = true;
  while let Some(id) = source {
    let changed = c.execute(
      "UPDATE undo_records SET undone_by=?1 WHERE run_id=?2 AND undone_by IS ?3",
      params![undo.then_some(&child),id,(!undo).then_some(&child)],
    ).map_err(sql_err)?;
    if changed == 0 {
      break;
    }
    source = c
      .query_row(
        "SELECT undo_of FROM undo_records WHERE run_id=?1",
        [&id],
        |r| r.get(0),
      )
      .map_err(sql_err)?;
    child = id;
    undo = !undo;
  }
  Ok(())
}

// 续跑沿用原计划。只更新该计划仍是最后一次写入、且回填前内容未变的服务。
pub(crate) fn sync_deployment_pins(
  tx: &rusqlite::Transaction<'_>,
  run_id: &str,
  service: &str,
  pins: &str,
) -> Result<(), ApiError> {
  let path = format!(r#"$.after."service/{service}""#);
  let row: Option<(i64, String, String)> = tx.query_row(
    "SELECT u.seq, json_extract(u.record, ?1),
            json_object('service', json_set(s.meta, '$.spec', json(s.spec)))
     FROM runs r JOIN undo_records u ON u.plan_id = r.plan_id
     JOIN resources s ON s.kind = 'service' AND s.name = ?2
     WHERE r.id = ?3 AND r.plan_id <> '' AND json_type(u.record, ?1) = 'object'
       AND json_extract(s.meta, '$.pins') IS NOT ?4
       AND NOT EXISTS (
         SELECT 1 FROM undo_records newer
         WHERE newer.seq > u.seq AND json_type(newer.record, ?1) IS NOT NULL
       )",
    params![path, service, run_id, pins],
    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
  ).optional().map_err(sql_err)?;
  let Some((seq, saved, current)) = row else {
    return Ok(());
  };
  let parse = |raw: &str| {
    serde_json::from_str::<Content>(raw)
      .map_err(|_| ApiError::internal("无法读取服务撤销记录"))
  };
  if parse(&saved)? == parse(&current)? {
    tx.execute(
      "UPDATE undo_records SET record = json_set(record, ?1, json(?2)) WHERE seq = ?3",
      params![format!("{path}.service.pins"), pins, seq],
    ).map_err(sql_err)?;
  }
  Ok(())
}

pub(crate) fn read_row(
  row: &Row<'_>,
) -> Result<UndoRecord, ApiError> {
  read(row)
}

fn read(row: &Row<'_>) -> Result<UndoRecord, ApiError> {
  let raw: String = row.get(0).map_err(sql_err)?;
  let mut record: UndoRecord = serde_json::from_str(&raw)
    .map_err(|_| ApiError::internal("无法读取撤销记录"))?;
  record.seq = row.get(1).map_err(sql_err)?;
  record.undo_of = row.get(2).map_err(sql_err)?;
  record.undone_by = row.get(3).map_err(sql_err)?;
  Ok(record)
}

type Scope<'a> = Option<&'a BTreeSet<String>>;

impl UndoRecord {
  fn visible(&self, scope: Scope<'_>) -> bool {
    scope.is_none_or(|allowed| {
      self
        .scope_services
        .as_ref()
        .is_some_and(|names| names.is_subset(allowed))
    })
  }

  fn stale(&self, world: &World) -> Vec<String> {
    self
      .after
      .iter()
      .filter(|(addr, expected)| content(world, addr) != **expected)
      .map(|(addr, _)| addr.clone())
      .collect()
  }

  pub(super) fn status(
    &self,
    world: &World,
    scoped: bool,
  ) -> UndoStatusView {
    let stale_resources = self.stale(world);
    let reversible = self.non_reversible_reasons.is_empty()
      && !self.inverse_changes.is_empty();
    let already_undone = self.undone_by.is_some();
    let resources: BTreeSet<_> = self
      .after
      .keys()
      .chain(&self.sensitive_resources)
      .cloned()
      .collect();
    UndoStatusView {
      available: true,
      run_id: Some(self.run_id.clone()),
      plan_id: Some(self.plan_id.clone()),
      actor: self.actor.clone(),
      at_ms: Some(self.at_ms),
      reversible,
      already_undone,
      can_undo: reversible
        && !already_undone
        && stale_resources.is_empty(),
      resources: resources.into_iter().collect(),
      undo_of: if scoped { None } else { self.undo_of.clone() },
      undone_by: if scoped { None } else { self.undone_by.clone() },
      summary: self.summary.clone(),
      non_reversible_reasons: self.non_reversible_reasons.clone(),
      stale_resources,
    }
  }
}

pub(super) fn select(
  c: &Connection,
  query: &Selector,
  scope: Scope<'_>,
) -> Result<Option<UndoRecord>, ApiError> {
  let (column, id) = match (&query.run_id, &query.plan_id) {
    (Some(id), _) => ("run_id", id),
    (None, Some(id)) => ("plan_id", id),
    (None, None) => {
      let mut stmt = c.prepare(
        "SELECT record,seq,undo_of,undone_by FROM undo_records
         WHERE undo_of IS NULL AND undone_by IS NULL ORDER BY seq DESC"
      ).map_err(sql_err)?;
      let mut rows = stmt.query([]).map_err(sql_err)?;
      while let Some(row) = rows.next().map_err(sql_err)? {
        let record = read(row)?;
        if record.visible(scope) {
          return Ok(Some(record));
        }
      }
      return Ok(None);
    }
  };
  let mut stmt = c.prepare(&format!(
    "SELECT record,seq,undo_of,undone_by FROM undo_records WHERE {column}=?1 ORDER BY seq DESC LIMIT 1"
  )).map_err(sql_err)?;
  let mut rows = stmt.query([id]).map_err(sql_err)?;
  if let Some(row) = rows.next().map_err(sql_err)? {
    let record = read(row)?;
    if record.visible(scope) {
      if query.plan_id.as_ref().is_some_and(|p| p != &record.plan_id)
      {
        return Err(
          ApiError::new(
            ErrorCode::Conflict,
            "指定的执行与计划不匹配",
          )
          .with_hint("用 wharf undo --list 核对执行和计划编号"),
        );
      }
      return Ok(Some(record));
    }
  }
  if scope.is_some() {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "无法访问这次执行")
        .with_hint("用 wharf undo --list 查看令牌范围内的记录"),
    );
  }
  let exists = c
    .query_row(
      if query.run_id.is_some() {
        "SELECT 1 FROM runs WHERE id=?1"
      } else {
        "SELECT 1 FROM runs WHERE plan_id=?1 LIMIT 1"
      },
      [id],
      |_| Ok(()),
    )
    .optional()
    .map_err(sql_err)?
    .is_some();
  Err(if exists {
    ApiError::not_found("这次执行没有配置写入或早于撤销记录功能")
      .with_hint("用 wharf undo --list 查看带配置写入的执行")
  } else {
    ApiError::not_found("执行不存在")
      .with_hint("用 wharf run list 核对执行编号")
  })
}

pub(super) fn list(
  c: &Connection,
  scope: Scope<'_>,
  limit: usize,
) -> Result<Vec<UndoStatusView>, ApiError> {
  let world = World::from_rows(db::all_resources(c)?)?;
  let mut stmt = c.prepare(
    "SELECT record,seq,undo_of,undone_by FROM undo_records ORDER BY seq DESC"
  ).map_err(sql_err)?;
  let mut rows = stmt.query([]).map_err(sql_err)?;
  let mut out = Vec::new();
  while out.len() < limit {
    let Some(row) = rows.next().map_err(sql_err)? else {
      break;
    };
    let record = read(row)?;
    if record.visible(scope) {
      out.push(record.status(&world, scope.is_some()));
    }
  }
  Ok(out)
}

// 只在冲突时追溯。最近一次写入也解释不了现值时，不能把差异归给它。
fn conflict(
  c: &Connection,
  record: &UndoRecord,
  world: &World,
  stale: Vec<String>,
  scope: Scope<'_>,
) -> Result<ApiError, ApiError> {
  let mut stmt = c.prepare(
    "SELECT u.record,u.seq,u.undo_of,u.undone_by,source.seq FROM undo_records u
     LEFT JOIN undo_records source ON source.run_id=u.undo_of
     WHERE u.seq>?1 AND EXISTS (SELECT 1 FROM json_each(u.record,'$.after') WHERE key=?2)
     ORDER BY u.seq DESC"
  ).map_err(sql_err)?;
  let mut details = Vec::new();
  let mut first: Option<(i64, String)> = None;
  for address in stale {
    let current = content(world, &address);
    let mut rows =
      stmt.query(params![record.seq, address]).map_err(sql_err)?;
    let mut ids = Vec::new();
    let mut latest = true;
    let mut outside = false;
    while let Some(row) = rows.next().map_err(sql_err)? {
      let later = read(row)?;
      if !later.visible(scope) {
        outside = true;
        break;
      }
      let value = &later.after[&address];
      if latest && value != &current {
        break;
      }
      latest = false;
      // 已抵消的执行和对应的撤销都不应成为下一条撤销建议。
      let source: Option<i64> = row.get(4).map_err(sql_err)?;
      if later.undone_by.is_some()
        || source.is_some_and(|seq| seq > record.seq)
      {
        continue;
      }
      if value == &record.after[&address] {
        break;
      }
      if first.as_ref().is_none_or(|(seq, _)| later.seq > *seq) {
        first = Some((later.seq, later.run_id.clone()));
      }
      ids.push(later.run_id);
    }
    let reason = if outside {
      "存在令牌范围外的改动".into()
    } else if ids.is_empty() {
      "执行之外的改动".into()
    } else {
      ids.join("、")
    };
    details.push(format!("{address}（{reason}）"));
  }
  let err = ApiError::new(
    ErrorCode::Conflict,
    format!("以下资源仍有后续改动：{}", details.join("、")),
  );
  Ok(if let Some((_, id)) = first {
    let cmd = format!("wharf undo {id}");
    err
      .with_hint(format!("请先撤销后续执行：{cmd}"))
      .suggest(cmd)
  } else {
    err.with_hint("先核对并恢复这些资源的配置，再生成撤销计划")
  })
}

pub(super) fn checked(
  c: &Connection,
  query: &Selector,
  scope: Scope<'_>,
  world: &World,
) -> Result<UndoRecord, ApiError> {
  let record = select(c, query, scope)?.ok_or_else(|| {
    ApiError::not_found("没有可撤销的执行")
      .with_hint("用 wharf undo --list 查看撤销记录")
  })?;
  if record.undone_by.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("执行 {} 已撤销", record.run_id),
      )
      .with_hint(
        "用 wharf undo --list 找到对应的撤销执行，指定其编号恢复",
      ),
    );
  }
  if !record.non_reversible_reasons.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "执行 {} 包含不可逆变更：{}",
          record.run_id,
          record.non_reversible_reasons.join("；")
        ),
      )
      .with_hint("不可逆变更无法通过 undo 恢复，请查看数据库热快照")
      .suggest("wharf snapshot list"),
    );
  }
  if record.inverse_changes.is_empty() {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "这次执行没有可撤销的配置变更",
    ));
  }
  let stale = record.stale(world);
  if !stale.is_empty() {
    return Err(conflict(c, &record, world, stale, scope)?);
  }
  Ok(record)
}

pub(crate) fn check_in_tx(
  c: &Connection,
  source: &str,
  scope: Scope<'_>,
  world: &World,
) -> Result<(), ApiError> {
  checked(
    c,
    &Selector {
      run_id: Some(source.into()),
      plan_id: None,
    },
    scope,
    world,
  )?;
  Ok(())
}
