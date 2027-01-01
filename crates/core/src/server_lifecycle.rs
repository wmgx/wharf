//! 服务器改名与报废退役。变更控制面登记，不接触宿主机文件。

use std::sync::Arc;

use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::{Connection, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{ApiError, ErrorCode, view::Perm};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, sql_err},
  snapshot,
  state::AppState,
  world::{KIND_SERVER, World},
};

const ALIAS: &str = "server.alias.";
pub(crate) const RETIRED: &str = "server.retired.";

pub(crate) fn canonical(
  c: &Connection,
  name: &str,
) -> Result<String, ApiError> {
  Ok(
    db::setting(c, &format!("{ALIAS}{name}"))?
      .unwrap_or_else(|| name.to_string()),
  )
}

pub(crate) fn reserved(
  c: &Connection,
  name: &str,
) -> Result<bool, ApiError> {
  Ok(
    db::setting(c, &format!("{ALIAS}{name}"))?.is_some()
      || db::setting(c, &format!("{RETIRED}{name}"))?.is_some(),
  )
}

async fn confirm_non_core(
  state: &AppState,
  name: &str,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let core = crate::join::core_server_of(&snap);
  if core.as_deref().is_none_or(|core| core == name) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "无法确认目标机不是控制面，改名或退役已阻止",
    ));
  }
  Ok(())
}

pub(crate) async fn retire(
  state: &Arc<AppState>,
  name: &str,
  confirmed: bool,
) -> Result<Value, ApiError> {
  let _lock = state
    .locks
    .acquire(crate::locks::LockSpec::Global, "退役服务器")?;
  confirm_non_core(state, name).await?;
  if state.hub.is_online(name) {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "仅可强制退役已离线的报废机器",
    ));
  }
  let name_owned = name.to_owned();
  let state_on_db = state.clone();
  let result = state.db.call(move |c| {
    let tx = c.transaction().map_err(sql_err)?;
    if !confirmed {
      return retirement_preview(&tx, &name_owned);
    }
    let exists = tx.query_row("SELECT EXISTS(SELECT 1 FROM resources WHERE kind=?1 AND name=?2)",
      params![KIND_SERVER, name_owned], |row| row.get::<_, bool>(0)).map_err(sql_err)?;
    if !exists { return Err(crate::world::server_not_found(&name_owned)); }
    if state_on_db.hub.is_online(&name_owned) {
      return Err(ApiError::new(ErrorCode::Conflict, "机器重新上线，已取消退役"));
    }
    mark_retired(&tx, &name_owned)?;
    tx.commit().map_err(sql_err)?;
    state_on_db.hub.disconnect(&name_owned);
    Ok(json!({"retired":true,"server":name_owned}))
  }).await?;
  if confirmed {
    let _ = snapshot::sync_runtime(&state.db).await;
  }
  Ok(result)
}

fn retirement_preview(
  c: &Connection,
  name: &str,
) -> Result<Value, ApiError> {
  let world = World::from_rows(db::all_resources(c)?)?;
  if !world.servers.contains_key(name) {
    return Err(crate::world::server_not_found(name));
  }
  Ok(json!({
    "server": name,
    "preview": true,
    "action": "撤销 agent 接入并保留配置和历史",
    "references": crate::api::server_references(c, &world, name)?,
  }))
}

fn mark_retired(c: &Connection, name: &str) -> Result<(), ApiError> {
  crate::task_runtimes::update_server(c, name, None)?;
  db::set_setting(c, &format!("{RETIRED}{name}"), Some("1"))?;
  c.execute("DELETE FROM agents WHERE server=?1", [name])
    .map_err(sql_err)?;
  Ok(())
}

#[derive(Deserialize)]
pub struct RenameRequest {
  to: String,
}

pub async fn rename(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(request): Json<RenameRequest>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  if auth.services.is_some() {
    return Err(
      ApiError::new(ErrorCode::Forbidden, "需要全局 Admin 权限")
        .into(),
    );
  }
  wharf_api_types::validate_name("新服务器", &request.to)?;
  let _lock = state
    .locks
    .acquire(crate::locks::LockSpec::Global, "服务器改名")?;
  confirm_non_core(&state, &name).await?;
  let from = name.clone();
  let to = request.to.clone();
  let state_on_db = state.clone();
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      rename_in_tx(&tx, &from, &to)?;
      tx.commit().map_err(sql_err)?;
      state_on_db.hub.disconnect(&from);
      Ok(())
    })
    .await?;
  let _ = snapshot::sync_runtime(&state.db).await;
  Ok(Json(json!({"from":name,"server":request.to})))
}

fn rename_in_tx(
  c: &Connection,
  from: &str,
  to: &str,
) -> Result<(), ApiError> {
  let world = World::from_rows(db::all_resources(c)?)?;
  if !world.servers.contains_key(from) {
    return Err(crate::world::server_not_found(from));
  }
  if world.servers.contains_key(to)
    || reserved(c, to)?
    || db::setting(c, &format!("{RETIRED}{from}"))?.is_some()
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "目标名称已使用、保留，或源机器已退役",
    ));
  }
  let pending: bool = c
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM pending_steps)",
      [],
      |row| row.get(0),
    )
    .map_err(sql_err)?;
  if pending
    || crate::armed_apply::load_from_conn(c)?
      .is_some_and(|record| record.status.is_active())
  {
    return Err(ApiError::new(
      ErrorCode::Busy,
      "先处理未结束的迁移或待重试执行，再改名",
    ));
  }
  let system_keys: bool = c
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM secrets WHERE name=?1 OR name=?2)",
      params![format!("HEADSCALE_{from}"), format!("HEADSCALE_{to}")],
      |row| row.get(0),
    )
    .map_err(sql_err)?;
  if system_keys {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "目标或源机器绑定了 Headscale 凭据，须先处理绑定",
    ));
  }
  let mut after = world.clone();
  rewrite_refs(&mut after, from, to);
  for write in after.writes_from(&world) {
    match write {
      db::Write::Upsert {
        kind, name, spec, ..
      } => {
        c.execute("UPDATE resources SET spec=?1, version=version+1, updated_at=?2 WHERE kind=?3 AND name=?4",
          params![spec.to_string(), db::now_ms(), kind, name]).map_err(sql_err)?;
      }
      _ => {
        return Err(ApiError::internal(
          "服务器改名意外创建或删除了资源",
        ));
      }
    }
  }
  c.execute("UPDATE resources SET name=?1,version=version+1,updated_at=?2 WHERE kind=?3 AND name=?4",
    params![to, db::now_ms(), KIND_SERVER, from]).map_err(sql_err)?;
  c.execute("UPDATE agents SET server=?1, join_token_hash=NULL, join_expires_at=NULL WHERE server=?2",
    params![to, from]).map_err(sql_err)?;
  for sql in [
    "UPDATE deployments SET server=?1 WHERE server=?2",
    "UPDATE deployments SET spec=json_set(spec,'$.server',?1) WHERE json_extract(spec,'$.server')=?2",
    "UPDATE deployments SET spec=json_set(spec,'$.backup.to',?1) WHERE json_extract(spec,'$.backup.to')=?2",
    "UPDATE backups SET server=?1 WHERE server=?2",
    "UPDATE backups SET target=?1 WHERE target=?2",
    "UPDATE backups SET body=json_set(body,'$.server',?1) WHERE json_extract(body,'$.server')=?2",
    "UPDATE backups SET body=json_set(body,'$.target',?1) WHERE json_extract(body,'$.target')=?2",
    "UPDATE cleanups SET server=?1 WHERE server=?2",
    "UPDATE imports SET server=?1 WHERE server=?2",
    "UPDATE reach SET from_server=?1 WHERE from_server=?2",
    "UPDATE reach SET to_server=?1 WHERE to_server=?2",
    "UPDATE tasks SET spec=json_set(spec,'$.server',?1), updated_at=updated_at+1, version=version+1 WHERE json_extract(spec,'$.server')=?2",
    "UPDATE tasks SET spec=json_set(spec,'$.backup.to',?1), updated_at=updated_at+1, version=version+1 WHERE json_extract(spec,'$.backup.to')=?2",
    "UPDATE settings SET value=?1 WHERE value=?2 AND key LIKE 'server.alias.%'",
  ] {
    c.execute(sql, params![to, from]).map_err(sql_err)?;
  }
  for setting in [crate::egress::API_VIA, crate::core_backup::TO] {
    if db::setting(c, setting)?.as_deref() == Some(from) {
      db::set_setting(c, setting, Some(to))?;
    }
  }
  if let Some(allow) = db::setting(c, "protection.hosts")? {
    let replacement = allow
      .split(',')
      .map(|item| if item.trim() == from { to } else { item })
      .collect::<Vec<_>>()
      .join(",");
    if replacement != allow {
      db::set_setting(c, "protection.hosts", Some(&replacement))?;
    }
  }
  let key = format!("host_units.{from}");
  if let Some(value) = db::setting(c, &key)? {
    db::set_setting(c, &format!("host_units.{to}"), Some(&value))?;
    db::set_setting(c, &key, None)?;
  }
  crate::task_runtimes::update_server(c, from, Some(to))?;
  db::set_setting(c, &format!("{ALIAS}{from}"), Some(to))?;
  Ok(())
}

fn rewrite_refs(world: &mut World, from: &str, to: &str) {
  let replace = |value: &mut String| {
    if value == from {
      *value = to.to_string();
    }
  };
  let from_ref = format!("@server:{from}");
  let to_ref = format!("@server:{to}");
  for row in world.services.values_mut() {
    replace(&mut row.spec.server);
    if let Some(backup) = &mut row.spec.backup {
      replace(&mut backup.to);
    }
  }
  for row in world.gateways.values_mut() {
    replace(&mut row.spec.server);
    for target in &mut row.spec.layer4 {
      for item in &mut target.allow_ips {
        if *item == from_ref {
          item.clone_from(&to_ref);
        }
      }
    }
  }
  for row in world.routes.values_mut() {
    for item in &mut row.spec.allow_ips {
      if *item == from_ref {
        item.clone_from(&to_ref);
      }
    }
  }
  for row in world.edge_apps.values_mut() {
    if let Some(builder) = &mut row.spec.builder {
      replace(builder);
    }
  }
  for row in world.dns_records.values_mut() {
    if row.spec.server_ref() == Some(from) {
      row.spec.content.clone_from(&to_ref);
    }
  }
  for row in world.servers.values_mut() {
    if let Some(via) = &mut row.settings.via
      && via.split(',').any(|name| name.trim() == from)
    {
      *via = via
        .split(',')
        .map(|name| if name.trim() == from { to } else { name })
        .collect::<Vec<_>>()
        .join(",");
    }
  }
}

#[tokio::test]
async fn rename_updates_references_and_keeps_the_enrolled_agent_identity()
 {
  let db = db::Db::memory();
  db.call(|c| {
    let tx = c.transaction().map_err(sql_err)?;
    for (kind, name, spec) in [
      ("server", "s1", json!({})),
      ("server", "s2", json!({"via":"s1"})),
      ("service", "app", json!({"server":"s1","source":{"image":"busybox"}})),
      ("service", "db", json!({"server":"s2","source":{"image":"busybox"},"backup":{"to":"s1"}})),
      ("gateway", "gw", json!({"kind":"caddy","server":"s1"})),
    ] {
      db::apply_write(&tx, &db::Write::Upsert { kind:kind.into(), name:name.into(), spec, meta:json!({}) })?;
    }
    tx.execute("INSERT INTO agents(server,public_key) VALUES('s1','fixture')", []).map_err(sql_err)?;
    rename_in_tx(&tx, "s1", "s3")?;
    let world = World::from_rows(db::all_resources(&tx)?)?;
    assert_eq!(world.services["app"].spec.server, "s3");
    assert_eq!(world.services["db"].spec.backup.as_ref().unwrap().to, "s3");
    assert_eq!(world.gateways["gw"].spec.server, "s3");
    assert_eq!(world.servers["s2"].settings.via.as_deref(), Some("s3"));
    let new = canonical(&tx, "s1")?;
    assert_eq!(new, "s3");
    assert!(crate::key_rotation::accepts_agent(&tx, &new, "fixture", false)?);
    assert!(reserved(&tx, "s1")?);
    tx.commit().map_err(sql_err)
  }).await.unwrap();
}

#[tokio::test]
async fn forced_retirement_revokes_enrollment_keeps_records() {
  let db = db::Db::memory();
  db.call(|c| {
    let tx = c.transaction().map_err(sql_err)?;
    db::apply_write(
      &tx,
      &db::Write::Upsert {
        kind: "server".into(),
        name: "s1".into(),
        spec: json!({}),
        meta: json!({}),
      },
    )?;
    tx.execute(
      "INSERT INTO agents(server,public_key) VALUES('s1','fixture')",
      [],
    )
    .map_err(sql_err)?;
    assert_eq!(retirement_preview(&tx, "s1")?["preview"], true);
    assert!(crate::key_rotation::accepts_agent(
      &tx, "s1", "fixture", false
    )?);
    mark_retired(&tx, "s1")?;
    assert!(!crate::key_rotation::accepts_agent(
      &tx, "s1", "fixture", false
    )?);
    assert!(reserved(&tx, "s1")?);
    assert!(
      World::from_rows(db::all_resources(&tx)?)?
        .servers
        .contains_key("s1")
    );
    tx.commit().map_err(sql_err)
  })
  .await
  .unwrap();
}
