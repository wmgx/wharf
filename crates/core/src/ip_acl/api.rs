//! IP 访问控制（封禁与临时敲门放行）HTTP 接口处理器。

use std::{
  net::{IpAddr, SocketAddr},
  sync::Arc,
};

use axum::{
  Json,
  extract::{ConnectInfo, Path, Query, State},
  http::HeaderMap,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use wharf_api_types::{
  ApiError, ErrorCode,
  spec::GatewayKind,
  view::{
    AllowLeaseTargetKind, AllowLeaseView, AllowMeRequest,
    AllowMeResult, IpAclSyncResult, IpBanCreateResult,
    IpBanEnableRequest, IpBanRequest, IpBanScopeKind, IpBanView,
    Perm,
  },
};

use super::{
  DEFAULT_LEASE_TTL_SECS, MAX_BAN_TTL_SECS, MAX_LEASE_TTL_SECS,
  MAX_TEXT_CHARS, MIN_TTL_SECS, affected_gateways_for_ban,
  affected_gateways_for_lease, commit_rules, format_layer4_key,
  ip_to_single_cidr, parse_ban_cidr, parse_layer4_key,
  parse_scope_kind, parse_target_kind, scope_kind_str, sync_gateways,
  target_kind_str,
};
use crate::{
  api::AppError,
  auth::Auth,
  db::{now_ms, sql_err},
  snapshot,
  state::AppState,
  world::{new_id, normalize_route_hostname},
};

#[derive(Default, Deserialize)]
pub struct IpAclRemoveQuery {
  /// true 表示彻底删除记录；默认 false 仅软停用保留，可随时按原时长重新生效。
  #[serde(default)]
  pub purge: bool,
}

pub(crate) struct BanWrite<'a> {
  pub cidr: &'a str,
  pub scope_kind: IpBanScopeKind,
  pub scope_target: &'a str,
  pub reason: &'a str,
  pub actor: &'a str,
  pub now: i64,
  pub expires_at: Option<i64>,
  pub ttl_secs: Option<u64>,
}

pub(crate) struct LeaseWrite<'a> {
  pub cidr: &'a str,
  pub target_kind: AllowLeaseTargetKind,
  pub target_key: &'a str,
  pub actor: &'a str,
  pub note: &'a str,
  pub now: i64,
  pub expires_at: i64,
  pub ttl_secs: Option<u64>,
}

fn infer_ttl_secs(
  stored: Option<i64>,
  created_at: i64,
  expires_at: Option<i64>,
) -> Option<u64> {
  if let Some(v) = stored.and_then(|s| u64::try_from(s).ok())
    && v > 0
  {
    return Some(v);
  }
  expires_at.and_then(|exp| {
    let diff = (exp - created_at) / 1000;
    u64::try_from(diff).ok().filter(|v| *v > 0)
  })
}

pub(crate) fn upsert_ban_row(
  c: &Connection,
  w: BanWrite<'_>,
) -> Result<IpBanView, ApiError> {
  let kind_str = scope_kind_str(w.scope_kind);
  let existing_id: Option<String> = c
    .query_row(
      "SELECT id FROM ip_bans WHERE cidr = ?1 AND scope_kind = ?2 AND scope_target = ?3",
      params![w.cidr, kind_str, w.scope_target],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  let id = existing_id.unwrap_or_else(|| new_id("ban"));
  let ttl_secs = w
    .ttl_secs
    .or_else(|| infer_ttl_secs(None, w.now, w.expires_at));
  let ttl_db = ttl_secs.map(|v| v as i64);
  c.execute(
    "INSERT INTO ip_bans (id, cidr, scope_kind, scope_target, reason, actor, created_at, expires_at, disabled_at, ttl_secs)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)
     ON CONFLICT(cidr, scope_kind, scope_target) DO UPDATE SET
       reason = excluded.reason,
       actor = excluded.actor,
       created_at = excluded.created_at,
       expires_at = excluded.expires_at,
       disabled_at = NULL,
       ttl_secs = excluded.ttl_secs",
    params![
      id,
      w.cidr,
      kind_str,
      w.scope_target,
      w.reason,
      w.actor,
      w.now,
      w.expires_at,
      ttl_db
    ],
  )
  .map_err(sql_err)?;
  Ok(IpBanView {
    id,
    cidr: w.cidr.to_string(),
    scope_kind: w.scope_kind,
    scope_target: w.scope_target.to_string(),
    reason: w.reason.to_string(),
    actor: w.actor.to_string(),
    created_at: w.now,
    expires_at: w.expires_at,
    expired: w.expires_at.is_some_and(|t| t <= w.now),
    disabled: false,
    disabled_at: None,
    ttl_secs,
  })
}

pub(crate) fn upsert_lease_row(
  c: &Connection,
  w: LeaseWrite<'_>,
) -> Result<AllowLeaseView, ApiError> {
  let kind_str = target_kind_str(w.target_kind);
  let existing_id: Option<String> = c
    .query_row(
      "SELECT id FROM ip_allow_leases WHERE cidr = ?1 AND target_kind = ?2 AND target_key = ?3",
      params![w.cidr, kind_str, w.target_key],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?;
  let id = existing_id.unwrap_or_else(|| new_id("alw"));
  let ttl_secs = w
    .ttl_secs
    .or_else(|| infer_ttl_secs(None, w.now, Some(w.expires_at)));
  let ttl_db = ttl_secs.map(|v| v as i64);
  c.execute(
    "INSERT INTO ip_allow_leases (id, cidr, target_kind, target_key, actor, note, created_at, expires_at, disabled_at, ttl_secs)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)
     ON CONFLICT(cidr, target_kind, target_key) DO UPDATE SET
       actor = excluded.actor,
       note = excluded.note,
       created_at = excluded.created_at,
       expires_at = excluded.expires_at,
       disabled_at = NULL,
       ttl_secs = excluded.ttl_secs",
    params![
      id,
      w.cidr,
      kind_str,
      w.target_key,
      w.actor,
      w.note,
      w.now,
      w.expires_at,
      ttl_db
    ],
  )
  .map_err(sql_err)?;
  Ok(AllowLeaseView {
    id,
    cidr: w.cidr.to_string(),
    target_kind: w.target_kind,
    target_key: w.target_key.to_string(),
    actor: w.actor.to_string(),
    note: w.note.to_string(),
    created_at: w.now,
    expires_at: w.expires_at,
    expired: w.expires_at <= w.now,
    disabled: false,
    disabled_at: None,
    ttl_secs,
  })
}

pub(crate) fn disable_ban_row(
  c: &Connection,
  id: &str,
  now: i64,
) -> Result<(IpBanScopeKind, String), ApiError> {
  let row: Option<(String, String)> = c
    .query_row(
      "SELECT scope_kind, scope_target FROM ip_bans WHERE id = ?1",
      [id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql_err)?;
  let Some((kind_str, target)) = row else {
    return Err(ApiError::not_found(format!("封禁记录 {id} 不存在")));
  };
  c.execute(
    "UPDATE ip_bans SET disabled_at = COALESCE(disabled_at, ?2) WHERE id = ?1",
    params![id, now],
  )
  .map_err(sql_err)?;
  Ok((parse_scope_kind(&kind_str), target))
}

pub(crate) fn purge_ban_row(
  c: &Connection,
  id: &str,
) -> Result<(IpBanScopeKind, String), ApiError> {
  let row: Option<(String, String)> = c
    .query_row(
      "SELECT scope_kind, scope_target FROM ip_bans WHERE id = ?1",
      [id],
      |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .map_err(sql_err)?;
  let Some((kind_str, target)) = row else {
    return Err(ApiError::not_found(format!("封禁记录 {id} 不存在")));
  };
  c.execute("DELETE FROM ip_bans WHERE id = ?1", [id])
    .map_err(sql_err)?;
  Ok((parse_scope_kind(&kind_str), target))
}

struct StoredBanRow {
  cidr: String,
  kind_str: String,
  scope_target: String,
  reason: String,
  actor: String,
  created_at: i64,
  expires_at: Option<i64>,
  stored_ttl: Option<i64>,
}

pub(crate) fn enable_ban_row(
  c: &Connection,
  id: &str,
  now: i64,
) -> Result<IpBanView, ApiError> {
  let row = c
    .query_row(
      "SELECT cidr, scope_kind, scope_target, reason, actor, created_at, expires_at, ttl_secs
       FROM ip_bans WHERE id = ?1",
      [id],
      |r| {
        Ok(StoredBanRow {
          cidr: r.get(0)?,
          kind_str: r.get(1)?,
          scope_target: r.get(2)?,
          reason: r.get(3)?,
          actor: r.get(4)?,
          created_at: r.get(5)?,
          expires_at: r.get(6)?,
          stored_ttl: r.get(7)?,
        })
      },
    )
    .optional()
    .map_err(sql_err)?;
  let Some(StoredBanRow {
    cidr,
    kind_str,
    scope_target,
    reason,
    actor,
    created_at: old_created,
    expires_at: old_expires,
    stored_ttl,
  }) = row
  else {
    return Err(ApiError::not_found(format!("封禁记录 {id} 不存在")));
  };
  let (ttl_secs, new_expires_at) =
    if stored_ttl.is_none() && old_expires.is_none() {
      (None, None)
    } else {
      let ttl = infer_ttl_secs(stored_ttl, old_created, old_expires)
        .unwrap_or(3600)
        .clamp(MIN_TTL_SECS, MAX_BAN_TTL_SECS);
      (Some(ttl), Some(now + (ttl as i64) * 1000))
    };
  let ttl_db = ttl_secs.map(|v| v as i64);
  c.execute(
    "UPDATE ip_bans
     SET disabled_at = NULL, created_at = ?2, expires_at = ?3, ttl_secs = ?4
     WHERE id = ?1",
    params![id, now, new_expires_at, ttl_db],
  )
  .map_err(sql_err)?;
  Ok(IpBanView {
    id: id.to_string(),
    cidr,
    scope_kind: parse_scope_kind(&kind_str),
    scope_target,
    reason,
    actor,
    created_at: now,
    expires_at: new_expires_at,
    expired: false,
    disabled: false,
    disabled_at: None,
    ttl_secs,
  })
}

pub(crate) fn disable_lease_row(
  c: &Connection,
  id: &str,
  now: i64,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE ip_allow_leases SET disabled_at = COALESCE(disabled_at, ?2) WHERE id = ?1",
    params![id, now],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub(crate) fn purge_lease_row(
  c: &Connection,
  id: &str,
) -> Result<(), ApiError> {
  c.execute("DELETE FROM ip_allow_leases WHERE id = ?1", [id])
    .map_err(sql_err)?;
  Ok(())
}

struct StoredLeaseRow {
  cidr: String,
  kind_str: String,
  target_key: String,
  actor: String,
  note: String,
  created_at: i64,
  expires_at: i64,
  stored_ttl: Option<i64>,
}

pub(crate) fn enable_lease_row(
  c: &Connection,
  id: &str,
  now: i64,
) -> Result<AllowLeaseView, ApiError> {
  let row = c
    .query_row(
      "SELECT cidr, target_kind, target_key, actor, note, created_at, expires_at, ttl_secs
       FROM ip_allow_leases WHERE id = ?1",
      [id],
      |r| {
        Ok(StoredLeaseRow {
          cidr: r.get(0)?,
          kind_str: r.get(1)?,
          target_key: r.get(2)?,
          actor: r.get(3)?,
          note: r.get(4)?,
          created_at: r.get(5)?,
          expires_at: r.get(6)?,
          stored_ttl: r.get(7)?,
        })
      },
    )
    .optional()
    .map_err(sql_err)?;
  let Some(StoredLeaseRow {
    cidr,
    kind_str,
    target_key,
    actor,
    note,
    created_at: old_created,
    expires_at: old_expires,
    stored_ttl,
  }) = row
  else {
    return Err(ApiError::not_found(format!("放行记录 {id} 不存在")));
  };
  let ttl =
    infer_ttl_secs(stored_ttl, old_created, Some(old_expires))
      .unwrap_or(DEFAULT_LEASE_TTL_SECS)
      .clamp(MIN_TTL_SECS, MAX_LEASE_TTL_SECS);
  let new_expires_at = now + (ttl as i64) * 1000;
  c.execute(
    "UPDATE ip_allow_leases
     SET disabled_at = NULL, created_at = ?2, expires_at = ?3, ttl_secs = ?4
     WHERE id = ?1",
    params![id, now, new_expires_at, ttl as i64],
  )
  .map_err(sql_err)?;
  Ok(AllowLeaseView {
    id: id.to_string(),
    cidr,
    target_kind: parse_target_kind(&kind_str),
    target_key,
    actor,
    note,
    created_at: now,
    expires_at: new_expires_at,
    expired: false,
    disabled: false,
    disabled_at: None,
    ttl_secs: Some(ttl),
  })
}

pub async fn list_bans(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> Result<Json<Vec<IpBanView>>, AppError> {
  auth.require(Perm::Admin)?;
  let now = now_ms();
  let rows = s
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT id, cidr, scope_kind, scope_target, reason, actor, created_at, expires_at, disabled_at, ttl_secs
           FROM ip_bans
           ORDER BY (disabled_at IS NOT NULL) ASC, created_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([], |r| {
          let created_at: i64 = r.get(6)?;
          let expires_at: Option<i64> = r.get(7)?;
          let disabled_at: Option<i64> = r.get(8)?;
          let stored_ttl: Option<i64> = r.get(9)?;
          Ok(IpBanView {
            id: r.get(0)?,
            cidr: r.get(1)?,
            scope_kind: parse_scope_kind(&r.get::<_, String>(2)?),
            scope_target: r.get(3)?,
            reason: r.get(4)?,
            actor: r.get(5)?,
            created_at,
            expires_at,
            expired: expires_at.is_some_and(|t| t <= now),
            disabled: disabled_at.is_some(),
            disabled_at,
            ttl_secs: infer_ttl_secs(
              stored_ttl, created_at, expires_at,
            ),
          })
        })
        .map_err(sql_err)?;
      iter.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  Ok(Json(rows))
}

pub async fn create_ban(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<IpBanRequest>,
) -> Result<Json<IpBanCreateResult>, AppError> {
  auth.require(Perm::Admin)?;
  if let Some(ttl) = req.ttl_secs
    && !(MIN_TTL_SECS..=MAX_BAN_TTL_SECS).contains(&ttl)
  {
    return Err(
      ApiError::invalid("临时封禁时长须在 1 分钟到 365 天之间")
        .into(),
    );
  }
  let reason = req.reason.trim().to_string();
  if reason.chars().count() > MAX_TEXT_CHARS {
    return Err(
      ApiError::invalid(format!(
        "封禁原因最多 {MAX_TEXT_CHARS} 个字符"
      ))
      .into(),
    );
  }
  let caller_ip =
    crate::source_trust::client_key(peer.ip(), &headers)
      .parse::<IpAddr>()
      .ok();
  let snap = snapshot::load(&s.db).await?;
  let protection =
    crate::auto_ban::ProtectionContext::infrastructure(&snap.world);
  let cidr =
    parse_ban_cidr(&req.cidr, caller_ip, &protection, req.force)?;
  let scope_target = match req.scope_kind {
    IpBanScopeKind::Global => {
      if !req.scope_target.trim().is_empty() {
        return Err(
          ApiError::invalid("全局封禁不能同时指定目标对象").into(),
        );
      }
      String::new()
    }
    IpBanScopeKind::Gateway => {
      let name = req.scope_target.trim().to_string();
      let gw = snap.world.gateways.get(&name).ok_or_else(|| {
        ApiError::not_found(format!("入口 {name} 不存在"))
      })?;
      if gw.spec.kind != GatewayKind::Caddy {
        return Err(
          ApiError::invalid("手动封禁只支持 Caddy 入口").into(),
        );
      }
      name
    }
    IpBanScopeKind::Route => {
      let host = normalize_route_hostname(&req.scope_target)?;
      let route = snap.world.routes.get(&host).ok_or_else(|| {
        ApiError::not_found(format!("路由 {host} 不存在"))
      })?;
      let has_caddy =
        snap.world.route_gateways(&route.spec).into_iter().any(|g| {
          snap
            .world
            .gateways
            .get(g)
            .is_some_and(|gw| gw.spec.kind == GatewayKind::Caddy)
        });
      if !has_caddy {
        return Err(
          ApiError::invalid("手动封禁只支持 Caddy 入口的路由").into(),
        );
      }
      host
    }
  };
  let now = now_ms();
  let expires_at = req.ttl_secs.map(|t| now + (t as i64) * 1000);
  let ttl_secs = req.ttl_secs;
  let actor = auth.name.clone();
  let kind = req.scope_kind;
  let (ban, affected) = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let view = upsert_ban_row(
        &tx,
        BanWrite {
          cidr: &cidr,
          scope_kind: kind,
          scope_target: &scope_target,
          reason: &reason,
          actor: &actor,
          now,
          expires_at,
          ttl_secs,
        },
      )?;
      let affected = affected_gateways_for_ban(
        &snap.world,
        view.scope_kind,
        &view.scope_target,
      );
      commit_rules(tx, &affected)?;
      Ok((view, affected))
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  Ok(Json(IpBanCreateResult {
    ban,
    synced_gateways: sync.synced_gateways,
    sync_warnings: sync.sync_warnings,
  }))
}

pub async fn remove_ban(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  Query(q): Query<IpAclRemoveQuery>,
) -> Result<Json<IpAclSyncResult>, AppError> {
  auth.require(Perm::Admin)?;
  let affected = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let (kind, target) = if q.purge {
        purge_ban_row(&tx, &id)?
      } else {
        disable_ban_row(&tx, &id, now_ms())?
      };
      let world = crate::world::World::from_rows(
        crate::db::all_resources(&tx)?,
      )?;
      let affected = affected_gateways_for_ban(&world, kind, &target);
      commit_rules(tx, &affected)?;
      Ok(affected)
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  Ok(Json(sync))
}

pub async fn enable_ban(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Path(id): Path<String>,
  body: Option<Json<IpBanEnableRequest>>,
) -> Result<Json<IpBanCreateResult>, AppError> {
  auth.require(Perm::Admin)?;
  let force = body.map(|Json(b)| b.force).unwrap_or(false);
  let caller_ip =
    crate::source_trust::client_key(peer.ip(), &headers)
      .parse::<IpAddr>()
      .ok();
  let id_check = id.clone();
  let cidr: String = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT cidr FROM ip_bans WHERE id = ?1",
        [&id_check],
        |r| r.get(0),
      )
      .optional()
      .map_err(sql_err)?
      .ok_or_else(|| {
        ApiError::not_found(format!("封禁记录 {id_check} 不存在"))
      })
    })
    .await?;
  let snap = snapshot::load(&s.db).await?;
  let protection =
    crate::auto_ban::ProtectionContext::infrastructure(&snap.world);
  parse_ban_cidr(&cidr, caller_ip, &protection, force)?;
  let now = now_ms();
  let (ban, affected) = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let view = enable_ban_row(&tx, &id, now)?;
      let affected = affected_gateways_for_ban(
        &snap.world,
        view.scope_kind,
        &view.scope_target,
      );
      commit_rules(tx, &affected)?;
      Ok((view, affected))
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  Ok(Json(IpBanCreateResult {
    ban,
    synced_gateways: sync.synced_gateways,
    sync_warnings: sync.sync_warnings,
  }))
}

pub async fn list_leases(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> Result<Json<Vec<AllowLeaseView>>, AppError> {
  if auth.services.is_none() {
    auth.require(Perm::Admin)?;
  }
  let snap = snapshot::load(&s.db).await?;
  let now = now_ms();
  let rows = s
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT id, cidr, target_kind, target_key, actor, note, created_at, expires_at, disabled_at, ttl_secs
           FROM ip_allow_leases
           ORDER BY (disabled_at IS NOT NULL) ASC, created_at DESC",
        )
        .map_err(sql_err)?;
      let iter = stmt
        .query_map([], |r| {
          let created_at: i64 = r.get(6)?;
          let expires_at: i64 = r.get(7)?;
          let disabled_at: Option<i64> = r.get(8)?;
          let stored_ttl: Option<i64> = r.get(9)?;
          Ok(AllowLeaseView {
            id: r.get(0)?,
            cidr: r.get(1)?,
            target_kind: parse_target_kind(&r.get::<_, String>(2)?),
            target_key: r.get(3)?,
            actor: r.get(4)?,
            note: r.get(5)?,
            created_at,
            expires_at,
            expired: expires_at <= now,
            disabled: disabled_at.is_some(),
            disabled_at,
            ttl_secs: infer_ttl_secs(
              stored_ttl,
              created_at,
              Some(expires_at),
            ),
          })
        })
        .map_err(sql_err)?;
      iter.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  let filtered = if let Some(allowed) = &auth.services {
    rows
      .into_iter()
      .filter(|row| {
        row.target_kind == AllowLeaseTargetKind::Route
          && snap.world.routes.get(&row.target_key).is_some_and(|r| {
            crate::token_scope::route_spec_in_scope(allowed, &r.spec)
          })
      })
      .collect()
  } else {
    rows
  };
  Ok(Json(filtered))
}

pub async fn allow_me(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<AllowMeRequest>,
) -> Result<Json<AllowMeResult>, AppError> {
  let ttl_secs = req.ttl_secs.unwrap_or(DEFAULT_LEASE_TTL_SECS);
  if !(MIN_TTL_SECS..=MAX_LEASE_TTL_SECS).contains(&ttl_secs) {
    return Err(
      ApiError::invalid("临时放行时长须在 1 分钟到 7 天之间").into(),
    );
  }
  let note = req.note.trim().to_string();
  if note.chars().count() > MAX_TEXT_CHARS {
    return Err(
      ApiError::invalid(format!("备注最多 {MAX_TEXT_CHARS} 个字符"))
        .into(),
    );
  }
  let cidr = if let Some(raw_ip) = req.ip.as_deref() {
    let net = wharf_api_types::trusted_proxies::parse_cidr(raw_ip)?;
    if net.prefix_len() == 0 {
      return Err(
        ApiError::invalid("临时放行不能填写全网段（/0）").into(),
      );
    }
    net.to_string()
  } else {
    let raw = crate::source_trust::client_key(peer.ip(), &headers);
    let ip = raw.parse::<IpAddr>().map_err(|_| {
      ApiError::invalid("无法识别当前请求来源 IP，请用 --ip 显式指定")
    })?;
    ip_to_single_cidr(ip)
  };
  let snap = snapshot::load(&s.db).await?;
  let (target_kind, target_key) = match (req.route, req.forward) {
    (Some(host), None) => {
      let host = normalize_route_hostname(&host)?;
      let route = snap.world.routes.get(&host).ok_or_else(|| {
        ApiError::not_found(format!("路由 {host} 不存在"))
      })?;
      if let Some(allowed) = &auth.services {
        auth.require(Perm::Apply)?;
        if !crate::token_scope::route_spec_in_scope(
          allowed,
          &route.spec,
        ) {
          return Err(
            ApiError::new(
              ErrorCode::Forbidden,
              format!("当前 token 无权操作路由 {host}"),
            )
            .into(),
          );
        }
      } else {
        auth.require(Perm::Admin)?;
      }
      if route.spec.allow_ips.is_empty() {
        return Err(
          ApiError::invalid(format!(
            "路由 {host} 未启用 allow_ips 白名单，无需临时放行"
          ))
          .into(),
        );
      }
      (AllowLeaseTargetKind::Route, host)
    }
    (None, Some(forward)) => {
      auth.require(Perm::Admin)?;
      let (gw_name, udp, listen) = parse_layer4_key(&forward)?;
      let gw =
        snap.world.gateways.get(&gw_name).ok_or_else(|| {
          ApiError::not_found(format!("入口 {gw_name} 不存在"))
        })?;
      let fwd = gw
        .spec
        .layer4
        .iter()
        .find(|f| f.udp == udp && f.listen == listen)
        .ok_or_else(|| {
          ApiError::not_found(format!(
            "入口 {gw_name} 上没有四层转发 {}",
            format_layer4_key(&gw_name, udp, listen)
          ))
        })?;
      if fwd.allow_ips.is_empty() {
        return Err(
          ApiError::invalid(format!(
            "四层转发 {} 未启用 allow_ips 白名单，无需临时放行",
            format_layer4_key(&gw_name, udp, listen)
          ))
          .into(),
        );
      }
      (
        AllowLeaseTargetKind::Layer4,
        format_layer4_key(&gw_name, udp, listen),
      )
    }
    _ => {
      return Err(
        ApiError::invalid(
          "请指定 --route <域名> 或 --forward <网关:端口>（二选一）",
        )
        .into(),
      );
    }
  };
  let now = now_ms();
  let expires_at = now + (ttl_secs as i64) * 1000;
  let actor = auth.name.clone();
  let (lease, affected) = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let view = upsert_lease_row(
        &tx,
        LeaseWrite {
          cidr: &cidr,
          target_kind,
          target_key: &target_key,
          actor: &actor,
          note: &note,
          now,
          expires_at,
          ttl_secs: Some(ttl_secs),
        },
      )?;
      let affected = affected_gateways_for_lease(
        &snap.world,
        view.target_kind,
        &view.target_key,
      );
      commit_rules(tx, &affected)?;
      Ok((view, affected))
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  Ok(Json(AllowMeResult {
    lease,
    synced_gateways: sync.synced_gateways,
    sync_warnings: sync.sync_warnings,
  }))
}

pub async fn remove_lease(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  Query(q): Query<IpAclRemoveQuery>,
) -> Result<Json<IpAclSyncResult>, AppError> {
  let snap = snapshot::load(&s.db).await?;
  let id_check = id.clone();
  let row: Option<(String, String)> = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT target_kind, target_key FROM ip_allow_leases WHERE id = ?1",
        [&id_check],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .map_err(sql_err)
    })
    .await?;
  let Some((kind_str, key)) = row else {
    return Err(
      ApiError::not_found(format!("放行记录 {id} 不存在")).into(),
    );
  };
  let kind = parse_target_kind(&kind_str);
  if let Some(allowed) = &auth.services {
    auth.require(Perm::Apply)?;
    let permitted = kind == AllowLeaseTargetKind::Route
      && snap.world.routes.get(&key).is_some_and(|r| {
        crate::token_scope::route_spec_in_scope(allowed, &r.spec)
      });
    if !permitted {
      return Err(
        ApiError::new(
          ErrorCode::Forbidden,
          "当前 token 无权撤销该放行记录",
        )
        .into(),
      );
    }
  } else {
    auth.require(Perm::Admin)?;
  }
  let affected = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      if q.purge {
        purge_lease_row(&tx, &id)?;
      } else {
        disable_lease_row(&tx, &id, now_ms())?;
      }
      let affected =
        affected_gateways_for_lease(&snap.world, kind, &key);
      commit_rules(tx, &affected)?;
      Ok(affected)
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  Ok(Json(sync))
}

pub async fn enable_lease(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> Result<Json<AllowMeResult>, AppError> {
  let snap = snapshot::load(&s.db).await?;
  let id_check = id.clone();
  let row: Option<(String, String)> = s
    .db
    .call(move |c| {
      c.query_row(
        "SELECT target_kind, target_key FROM ip_allow_leases WHERE id = ?1",
        [&id_check],
        |r| Ok((r.get(0)?, r.get(1)?)),
      )
      .optional()
      .map_err(sql_err)
    })
    .await?;
  let Some((kind_str, key)) = row else {
    return Err(
      ApiError::not_found(format!("放行记录 {id} 不存在")).into(),
    );
  };
  let kind = parse_target_kind(&kind_str);
  match kind {
    AllowLeaseTargetKind::Route => {
      let route = snap.world.routes.get(&key).ok_or_else(|| {
        ApiError::not_found(format!("路由 {key} 不存在"))
      })?;
      if let Some(allowed) = &auth.services {
        auth.require(Perm::Apply)?;
        if !crate::token_scope::route_spec_in_scope(
          allowed,
          &route.spec,
        ) {
          return Err(
            ApiError::new(
              ErrorCode::Forbidden,
              format!("当前 token 无权操作路由 {key}"),
            )
            .into(),
          );
        }
      } else {
        auth.require(Perm::Admin)?;
      }
      if route.spec.allow_ips.is_empty() {
        return Err(
          ApiError::invalid(format!(
            "路由 {key} 未启用 allow_ips 白名单，无需临时放行"
          ))
          .into(),
        );
      }
    }
    AllowLeaseTargetKind::Layer4 => {
      auth.require(Perm::Admin)?;
      let (gw_name, udp, listen) = parse_layer4_key(&key)?;
      let gw =
        snap.world.gateways.get(&gw_name).ok_or_else(|| {
          ApiError::not_found(format!("入口 {gw_name} 不存在"))
        })?;
      let fwd = gw
        .spec
        .layer4
        .iter()
        .find(|f| f.udp == udp && f.listen == listen)
        .ok_or_else(|| {
          ApiError::not_found(format!(
            "入口 {gw_name} 上没有四层转发 {key}"
          ))
        })?;
      if fwd.allow_ips.is_empty() {
        return Err(
          ApiError::invalid(format!(
            "四层转发 {key} 未启用 allow_ips 白名单，无需临时放行"
          ))
          .into(),
        );
      }
    }
  }
  let now = now_ms();
  let (lease, affected) = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let view = enable_lease_row(&tx, &id, now)?;
      let affected = affected_gateways_for_lease(
        &snap.world,
        view.target_kind,
        &view.target_key,
      );
      commit_rules(tx, &affected)?;
      Ok((view, affected))
    })
    .await?;
  let sync = sync_gateways(&s, &affected).await;
  Ok(Json(AllowMeResult {
    lease,
    synced_gateways: sync.synced_gateways,
    sync_warnings: sync.sync_warnings,
  }))
}
