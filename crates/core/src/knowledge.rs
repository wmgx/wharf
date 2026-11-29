//! 知识层记录公共底座：迁移、目标地址校验、令牌范围隔离与全文检索加载。
//!
//! 全部 GET 处理器严格纯只读，写操作在请求事务内同步落库（受 M4 `freeze_guard` 保护）。

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use wharf_api_types::{ApiError, ErrorCode, spec::RouteSpec};

use crate::{auth::Auth, db::sql_err, token_scope};

pub mod decisions;
pub mod handoffs;
pub mod incidents;
#[cfg(test)]
mod tests;

pub const MIGRATION: &str = r#"
CREATE TABLE kb_incidents (
  id TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL DEFAULT 'global',
  target_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  symptom TEXT NOT NULL DEFAULT '',
  root_cause TEXT NOT NULL DEFAULT '',
  fix TEXT NOT NULL DEFAULT '',
  run_id TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  actor TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  archived_at INTEGER
);
CREATE INDEX idx_kb_incidents_lookup
  ON kb_incidents (status, target_kind, target_name, updated_at DESC);

CREATE TABLE kb_decisions (
  id TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL DEFAULT 'global',
  target_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  reason TEXT NOT NULL,
  alternatives TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  actor TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  archived_at INTEGER
);
CREATE INDEX idx_kb_decisions_lookup
  ON kb_decisions (status, target_kind, target_name, updated_at DESC);

CREATE TABLE kb_handoffs (
  id TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL DEFAULT 'global',
  target_name TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL,
  done TEXT NOT NULL DEFAULT '',
  remaining TEXT NOT NULL DEFAULT '',
  caveats TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  actor TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  closed_at INTEGER
);
CREATE INDEX idx_kb_handoffs_lookup
  ON kb_handoffs (status, updated_at DESC);

CREATE TABLE kb_error_hints (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  keyword TEXT NOT NULL,
  target_kind TEXT NOT NULL DEFAULT 'global',
  target_name TEXT NOT NULL DEFAULT '',
  hint TEXT NOT NULL,
  suggest TEXT NOT NULL DEFAULT '',
  actor TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_kb_error_hints_code
  ON kb_error_hints (code, updated_at DESC);
"#;

pub(crate) const TITLE_LIMIT: usize = 200;
pub(crate) const BODY_LIMIT: usize = 4000;

#[derive(Default, Deserialize)]
pub struct KbListQuery {
  pub target: Option<String>,
  pub status: Option<String>,
  pub limit: Option<u32>,
}

pub(crate) struct KbSearchRow {
  pub kind: &'static str,
  pub id: String,
  pub target_kind: String,
  pub target_name: String,
  pub fields: Vec<(&'static str, String)>,
}

pub(crate) fn clean_plain(raw: &str) -> String {
  let (plain, _) = wharf_api_types::split_note(raw);
  plain.trim().to_string()
}

pub(crate) fn check_len(
  field: &str,
  text: &str,
  min: usize,
  max: usize,
) -> Result<(), ApiError> {
  let count = text.chars().count();
  if count < min {
    return Err(ApiError::invalid(format!(
      "{field} 至少需要 {min} 个字"
    )));
  }
  if count > max {
    return Err(ApiError::invalid(format!(
      "{field} 最多 {max} 个字"
    )));
  }
  Ok(())
}

pub(crate) fn parse_target(
  raw: Option<&str>,
) -> Result<(String, String), ApiError> {
  let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
    return Ok(("global".into(), String::new()));
  };
  if raw.eq_ignore_ascii_case("global") {
    return Ok(("global".into(), String::new()));
  }
  let Some((kind, name)) = raw.split_once('/') else {
    return Err(ApiError::invalid(
      "目标地址须为 global 或 service/<名>、server/<名>、route/<域名>、gateway/<名>",
    ));
  };
  let kind = kind.trim().to_ascii_lowercase();
  let name = match kind.as_str() {
    "service" | "server" | "gateway" => {
      let clean = name.trim();
      if clean.is_empty() || clean.chars().count() > 128 {
        return Err(ApiError::invalid(
          "目标资源名不能为空且不超过 128 字",
        ));
      }
      clean.to_string()
    }
    "route" => {
      let host = wharf_api_types::normalize_host(name);
      if host.is_empty() || host.len() > 253 {
        return Err(ApiError::invalid("目标域名无效"));
      }
      host
    }
    _ => {
      return Err(ApiError::invalid(
        "目标地址前缀仅支持 service、server、route、gateway 或 global",
      ));
    }
  };
  Ok((kind, name))
}

pub(crate) fn format_target(
  kind: &str,
  name: &str,
) -> Option<String> {
  if kind == "global" || name.is_empty() {
    None
  } else {
    Some(format!("{kind}/{name}"))
  }
}

pub(crate) fn new_kb_id(prefix: &str) -> Result<String, ApiError> {
  let mut bytes = [0u8; 6];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(format!("{prefix}_{}", hex::encode(bytes)))
}

pub(crate) fn visible_routes_in_db(
  c: &Connection,
  allowed: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ApiError> {
  let mut stmt = c
    .prepare("SELECT name, spec FROM resources WHERE kind = 'route'")
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  let mut out = BTreeSet::new();
  for row in rows {
    let (host, spec_json) = row.map_err(sql_err)?;
    if let Ok(spec) = serde_json::from_str::<RouteSpec>(&spec_json)
      && token_scope::route_spec_in_scope(allowed, &spec)
    {
      out.insert(host);
    }
  }
  Ok(out)
}

pub(crate) fn target_visible(
  scope: Option<&BTreeSet<String>>,
  visible_routes: &BTreeSet<String>,
  kind: &str,
  name: &str,
) -> bool {
  let Some(allowed) = scope else { return true };
  match kind {
    "service" => allowed.contains(name),
    "route" => visible_routes.contains(name),
    _ => false,
  }
}

pub(crate) fn require_target_scope(
  c: &Connection,
  auth: &Auth,
  kind: &str,
  name: &str,
) -> Result<(), ApiError> {
  let Some(allowed) = auth.services.as_ref() else {
    return Ok(());
  };
  let ok = match kind {
    "service" => allowed.contains(name),
    "route" => {
      let spec: Option<String> = c
        .query_row(
          "SELECT spec FROM resources WHERE kind = 'route' AND name = ?1",
          [name],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)?;
      spec
        .as_deref()
        .and_then(|s| serde_json::from_str::<RouteSpec>(s).ok())
        .is_some_and(|route| {
          token_scope::route_spec_in_scope(allowed, &route)
        })
    }
    _ => false,
  };
  if !ok {
    return Err(token_scope::forbidden(
      &auth.name,
      allowed,
      "（受限令牌只能访问名下服务或所属域名的知识记录）",
    ));
  }
  Ok(())
}

pub(crate) fn require_unscoped_kb(
  auth: &Auth,
) -> Result<(), ApiError> {
  if let Some(allowed) = &auth.services {
    return Err(token_scope::forbidden(
      &auth.name,
      allowed,
      "（错误提示规则仅不限服务范围的令牌可访问）",
    ));
  }
  Ok(())
}

pub(crate) fn already_exists(msg: impl Into<String>) -> ApiError {
  ApiError::new(ErrorCode::AlreadyExists, msg)
}

/// 供 `catalog::search` 纯只读检索四类知识记录。
pub(crate) fn load_search_rows(
  c: &Connection,
) -> Result<Vec<KbSearchRow>, ApiError> {
  let mut out = Vec::new();
  {
    let mut stmt = c
      .prepare(
        "SELECT id, target_kind, target_name, title, symptom, root_cause, fix
         FROM kb_incidents ORDER BY updated_at DESC",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([], |r| {
        Ok(KbSearchRow {
          kind: "incident",
          id: r.get(0)?,
          target_kind: r.get(1)?,
          target_name: r.get(2)?,
          fields: vec![
            ("title", r.get(3)?),
            ("symptom", r.get(4)?),
            ("root_cause", r.get(5)?),
            ("fix", r.get(6)?),
          ],
        })
      })
      .map_err(sql_err)?;
    for row in rows {
      out.push(row.map_err(sql_err)?);
    }
  }
  {
    let mut stmt = c
      .prepare(
        "SELECT id, target_kind, target_name, title, reason, alternatives
         FROM kb_decisions ORDER BY updated_at DESC",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([], |r| {
        Ok(KbSearchRow {
          kind: "decision",
          id: r.get(0)?,
          target_kind: r.get(1)?,
          target_name: r.get(2)?,
          fields: vec![
            ("title", r.get(3)?),
            ("reason", r.get(4)?),
            ("alternatives", r.get(5)?),
          ],
        })
      })
      .map_err(sql_err)?;
    for row in rows {
      out.push(row.map_err(sql_err)?);
    }
  }
  {
    let mut stmt = c
      .prepare(
        "SELECT id, target_kind, target_name, summary, done, remaining, caveats
         FROM kb_handoffs ORDER BY updated_at DESC",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([], |r| {
        Ok(KbSearchRow {
          kind: "handoff",
          id: r.get(0)?,
          target_kind: r.get(1)?,
          target_name: r.get(2)?,
          fields: vec![
            ("summary", r.get(3)?),
            ("done", r.get(4)?),
            ("remaining", r.get(5)?),
            ("caveats", r.get(6)?),
          ],
        })
      })
      .map_err(sql_err)?;
    for row in rows {
      out.push(row.map_err(sql_err)?);
    }
  }
  {
    let mut stmt = c
      .prepare(
        "SELECT id, target_kind, target_name, keyword, hint, suggest
         FROM kb_error_hints ORDER BY updated_at DESC",
      )
      .map_err(sql_err)?;
    let rows = stmt
      .query_map([], |r| {
        Ok(KbSearchRow {
          kind: "error_hint",
          id: r.get(0)?,
          target_kind: r.get(1)?,
          target_name: r.get(2)?,
          fields: vec![
            ("keyword", r.get(3)?),
            ("hint", r.get(4)?),
            ("suggest", r.get(5)?),
          ],
        })
      })
      .map_err(sql_err)?;
    for row in rows {
      out.push(row.map_err(sql_err)?);
    }
  }
  Ok(out)
}
