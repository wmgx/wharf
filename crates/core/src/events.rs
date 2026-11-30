//! 事件总线、游标补拉与出站 Webhook 订阅投递（P13 阶段 6 & 8.78）。

use std::{
  collections::BTreeSet,
  sync::{Arc, LazyLock},
  time::Duration,
};

use axum::{
  Json,
  extract::{Query, State},
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;
use wharf_api_types::{
  ApiError,
  view::{EventListResponse, EventView, Perm},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{now_ms, sql_err, to_time},
  state::AppState,
};

mod webhooks;

pub(crate) use webhooks::test_subscription;
pub use webhooks::{
  delete_webhook, list_webhooks, spawn, upsert_webhook,
};

pub const MIGRATION: &str = r#"
CREATE TABLE IF NOT EXISTS events (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  at       INTEGER NOT NULL,
  kind     TEXT    NOT NULL,
  subject  TEXT    NOT NULL DEFAULT '',
  severity TEXT    NOT NULL DEFAULT 'info',
  title    TEXT    NOT NULL,
  summary  TEXT    NOT NULL DEFAULT '',
  data     TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_kind_id ON events(kind, id);
CREATE INDEX IF NOT EXISTS idx_events_subject_id ON events(subject, id);

CREATE TABLE IF NOT EXISTS event_webhooks (
  name         TEXT PRIMARY KEY,
  url          TEXT NOT NULL,
  secret_name  TEXT,
  kinds        TEXT NOT NULL DEFAULT '[]',
  enabled      INTEGER NOT NULL DEFAULT 1,
  last_cursor  INTEGER NOT NULL DEFAULT 0,
  last_sent_at INTEGER,
  last_error   TEXT,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS event_deliveries (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_name TEXT NOT NULL,
  event_id     INTEGER NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0,
  next_at      INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  last_error   TEXT NOT NULL DEFAULT '',
  UNIQUE(webhook_name, event_id)
);
CREATE INDEX IF NOT EXISTS idx_event_deliveries_next ON event_deliveries(next_at);
"#;

const SECRET_PREFIX: &str = "WHARF_EVENT_WEBHOOK_";
const MAX_EVENTS: i64 = 2000;
const KEEP_EVENTS_MS: i64 = 14 * 86_400_000;
const MAX_WEBHOOKS: i64 = 20;
const MAX_DELIVERIES: i64 = 200;
const MAX_POLL_BATCH: usize = 500;
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
const DISPATCH_POLL: Duration = Duration::from_secs(15);
const EXPIRY_RULES: &[&str] = &[
  "cert_expiring",
  "expiry_soon",
  "expiry_urgent",
  "link_cert_expiring",
  "link_ca_expiring",
];

static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

pub(crate) struct EmitEvent {
  pub kind: String,
  pub subject: String,
  pub severity: &'static str,
  pub title: String,
  pub summary: String,
  pub data: Value,
}

pub(crate) fn is_expiry_rule(rule: &str) -> bool {
  EXPIRY_RULES.contains(&rule)
}

fn redact_value(v: Value) -> Value {
  match v {
    Value::String(s) => {
      Value::String(crate::log_redact::redact_text(&s))
    }
    Value::Array(arr) => {
      Value::Array(arr.into_iter().map(redact_value).collect())
    }
    Value::Object(map) => Value::Object(
      map
        .into_iter()
        .map(|(k, val)| (k, redact_value(val)))
        .collect(),
    ),
    other => other,
  }
}

pub(crate) fn kind_matches(pattern: &str, kind: &str) -> bool {
  let pat = pattern.trim();
  if pat.is_empty() || pat == "*" {
    return true;
  }
  if let Some(prefix) = pat.strip_suffix(".*") {
    return kind
      .strip_prefix(prefix)
      .is_some_and(|rest| rest.starts_with('.'));
  }
  pat == kind
}

fn kinds_match(patterns: &[String], kind: &str) -> bool {
  patterns.is_empty()
    || patterns.iter().any(|p| kind_matches(p, kind))
}

fn validate_kind_pattern(raw: &str) -> Result<String, ApiError> {
  let s = raw.trim().to_ascii_lowercase();
  if s == "*" {
    return Ok(s);
  }
  let valid_seg = |seg: &str| {
    !seg.is_empty()
      && seg.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
      })
  };
  let ok = if let Some(prefix) = s.strip_suffix(".*") {
    !prefix.is_empty() && prefix.split('.').all(valid_seg)
  } else {
    s.contains('.') && s.split('.').all(valid_seg)
  };
  if !ok || s.len() > 64 {
    return Err(
      ApiError::invalid(format!("事件类型格式不合法：{raw}"))
        .with_hint(
          "例如 deploy.failed、deploy.*、alert.*、expiry.*、task.*",
        ),
    );
  }
  Ok(s)
}

fn normalize_kinds(raw: &[String]) -> Result<Vec<String>, ApiError> {
  let mut set = BTreeSet::new();
  for item in raw {
    for part in item.split(',') {
      let trimmed = part.trim();
      if !trimmed.is_empty() {
        set.insert(validate_kind_pattern(trimmed)?);
      }
    }
  }
  if set.contains("*") {
    return Ok(Vec::new());
  }
  if set.len() > 32 {
    return Err(ApiError::invalid("单个订阅最多配置 32 个事件类型"));
  }
  Ok(set.into_iter().collect())
}

/// 写入事件总线并在同事务中为匹配的出站订阅入队待投递记录。
pub(crate) async fn emit(state: &AppState, input: EmitEvent) {
  let Some(_write) = state.core_move.background_write("写入事件总线")
  else {
    return;
  };
  let now = now_ms();
  let title = crate::log_redact::redact_text(&input.title)
    .chars()
    .take(240)
    .collect::<String>();
  let summary = crate::log_redact::redact_text(&input.summary)
    .chars()
    .take(1000)
    .collect::<String>();
  let data_str = serde_json::to_string(&redact_value(input.data))
    .unwrap_or_else(|_| "{}".into());
  let kind = input.kind;
  let subject = input.subject;
  let severity = input.severity.to_string();

  let enqueued = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute(
        "INSERT INTO events (at, kind, subject, severity, title, summary, data)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![now, kind, subject, severity, title, summary, data_str],
      )
      .map_err(sql_err)?;
      let event_id = tx.last_insert_rowid();
      tx.execute(
        "DELETE FROM events WHERE at < ?1",
        [now - KEEP_EVENTS_MS],
      )
      .map_err(sql_err)?;
      tx.execute(
        "DELETE FROM events WHERE id <= COALESCE(
           (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1), 0
         )",
        [MAX_EVENTS],
      )
      .map_err(sql_err)?;
      tx.execute(
        "DELETE FROM event_deliveries
         WHERE event_id NOT IN (SELECT id FROM events)",
        [],
      )
      .map_err(sql_err)?;

      let subs: Vec<(String, String)> = {
        let mut stmt = tx
          .prepare(
            "SELECT name, kinds FROM event_webhooks WHERE enabled = 1",
          )
          .map_err(sql_err)?;
        stmt
          .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
          .and_then(Iterator::collect)
          .map_err(sql_err)?
      };
      let mut added = 0usize;
      for (name, kinds_json) in subs {
        let patterns: Vec<String> =
          serde_json::from_str(&kinds_json).unwrap_or_default();
        if !kinds_match(&patterns, &kind) {
          continue;
        }
        tx.execute(
          "INSERT OR IGNORE INTO event_deliveries
             (webhook_name, event_id, attempts, next_at, created_at, last_error)
           VALUES (?1, ?2, 0, ?3, ?3, '')",
          params![name, event_id, now],
        )
        .map_err(sql_err)?;
        added += 1;
      }
      if added > 0 {
        tx.execute(
          "DELETE FROM event_deliveries WHERE id <= COALESCE(
             (SELECT id FROM event_deliveries ORDER BY id DESC LIMIT 1 OFFSET ?1), 0
           )",
          [MAX_DELIVERIES],
        )
        .map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)?;
      Ok(added)
    })
    .await;

  match enqueued {
    Ok(n) if n > 0 => WAKE.notify_one(),
    Ok(_) => {}
    Err(e) => tracing::warn!("写入事件总线失败：{}", e.message),
  }
}

#[derive(Default, Deserialize)]
pub struct EventsQuery {
  #[serde(default)]
  since: u64,
  #[serde(default)]
  kind: Option<String>,
  #[serde(default)]
  subject: Option<String>,
  #[serde(default)]
  limit: Option<u32>,
}

fn event_in_scope(
  ev: &EventView,
  allowed: &BTreeSet<String>,
) -> bool {
  if ev.kind.starts_with("task.") {
    return false;
  }
  if ev.kind.starts_with("deploy.") {
    if let Some(arr) =
      ev.data.get("services").and_then(Value::as_array)
      && !arr.is_empty()
    {
      return arr
        .iter()
        .all(|v| v.as_str().is_some_and(|s| allowed.contains(s)));
    }
    return allowed.contains(&ev.subject);
  }
  if allowed.contains(&ev.subject) {
    return true;
  }
  !ev.subject.starts_with("server:")
    && !ev.subject.starts_with("domain:")
    && ev
      .subject
      .split_once('/')
      .is_some_and(|(svc, _)| allowed.contains(svc))
}

/// `GET /api/events`：按游标补拉事件，支持类型（含前缀通配）与对象筛选。
pub async fn list(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<EventsQuery>,
) -> ApiResult<EventListResponse> {
  auth.require(Perm::Read)?;
  let kind_filter = q
    .kind
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(validate_kind_pattern)
    .transpose()?;
  let subject_filter = q
    .subject
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_string);
  let limit =
    q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as usize;
  let since = q.since;
  let allowed = auth.services.clone();

  let resp = state
    .db
    .call(move |c| {
      let latest_cursor: i64 = c
        .query_row(
          "SELECT COALESCE(MAX(id), 0) FROM events",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      let mut stmt = c
        .prepare(
          "SELECT id, at, kind, subject, severity, title, summary, data
           FROM events
           WHERE id > ?1
           ORDER BY id ASC
           LIMIT ?2",
        )
        .map_err(sql_err)?;
      let rows: Vec<EventView> = stmt
        .query_map(
          params![since as i64, MAX_POLL_BATCH as i64],
          |r| {
            let id: i64 = r.get(0)?;
            let at: i64 = r.get(1)?;
            let data_raw: String = r.get(7)?;
            Ok(EventView {
              id: id.max(0) as u64,
              at: to_time(at),
              kind: r.get(2)?,
              subject: r.get(3)?,
              severity: r.get(4)?,
              title: r.get(5)?,
              summary: r.get(6)?,
              data: serde_json::from_str(&data_raw)
                .unwrap_or_else(|_| json!({})),
            })
          },
        )
        .and_then(Iterator::collect)
        .map_err(sql_err)?;
      let scanned = rows.len();
      let last_scanned_id = rows.last().map_or(since, |e| e.id);
      let mut events = Vec::new();
      let mut more_matched = false;
      for ev in rows {
        if let Some(pat) = &kind_filter
          && !kind_matches(pat, &ev.kind)
        {
          continue;
        }
        if let Some(subj) = &subject_filter
          && ev.subject != *subj
        {
          continue;
        }
        if let Some(scope) = &allowed
          && !event_in_scope(&ev, scope)
        {
          continue;
        }
        if events.len() == limit {
          more_matched = true;
          break;
        }
        events.push(ev);
      }
      let (next_cursor, has_more) = if more_matched {
        (events.last().map_or(since, |e| e.id), true)
      } else {
        (last_scanned_id.max(since), scanned == MAX_POLL_BATCH)
      };
      Ok(EventListResponse {
        events,
        next_cursor,
        has_more,
        latest_cursor: latest_cursor.max(0) as u64,
      })
    })
    .await?;
  Ok(Json(resp))
}

#[cfg(test)]
mod tests;
