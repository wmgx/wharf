use std::collections::BTreeMap;

use rusqlite::{params_from_iter, types::Value as SqlValue};
use wharf_api_types::{
  ApiError,
  view::{AlertHistoryView, AlertMeta, AlertSuppressionView},
};

use super::{CONFIG_KEY, with};
use crate::{db, notify::Event, state::AppState};

/// 页面和 CLI 一次最多看多少条推送。
const HISTORY: usize = 200;
const KEEP_HISTORY_MS: i64 = 14 * 24 * 60 * 60 * 1000;

pub(crate) const MIGRATION: &str = r#"
ALTER TABLE alert_firing ADD COLUMN body TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_firing ADD COLUMN delivery TEXT NOT NULL DEFAULT 'urgent';
ALTER TABLE alert_firing ADD COLUMN suppressed INTEGER NOT NULL DEFAULT 0;
CREATE TABLE alert_acks (
  rule TEXT NOT NULL,
  subject TEXT NOT NULL,
  by_actor TEXT NOT NULL,
  at INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  cleared_at INTEGER,
  PRIMARY KEY (rule, subject)
);
CREATE TABLE alert_digest (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL,
  subject TEXT,
  title TEXT NOT NULL,
  fired_at INTEGER NOT NULL,
  recovered_at INTEGER,
  is_notice INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX alert_digest_source_subject ON alert_digest (source, subject);
CREATE TABLE alert_suppressions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_rule TEXT NOT NULL,
  source_subject TEXT,
  target_rule TEXT NOT NULL,
  target_subject TEXT,
  created_at INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Delivery {
  #[default]
  None,
  Urgent,
  Digest,
}

impl Delivery {
  pub(super) fn as_str(self) -> &'static str {
    match self {
      Delivery::None => "",
      Delivery::Urgent => "urgent",
      Delivery::Digest => "digest",
    }
  }

  pub(super) fn parse(s: &str) -> Self {
    match s {
      "urgent" => Delivery::Urgent,
      "digest" => Delivery::Digest,
      _ => Delivery::None,
    }
  }
}

#[derive(Debug, Clone)]
pub(super) struct FiringEntry {
  pub(super) since: i64,
  pub(super) title: String,
  pub(super) body: String,
  pub(super) delivery: Delivery,
  pub(super) suppressed: bool,
  pub(super) meta: Option<AlertMeta>,
}

#[derive(Debug, Clone)]
pub(super) struct AckEntry {
  pub(super) by: String,
  pub(super) at: i64,
  pub(super) note: Option<String>,
  pub(super) cleared_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub(super) struct SuppressionRule {
  pub(super) id: i64,
  pub(super) source_rule: String,
  pub(super) source_subject: Option<String>,
  pub(super) target_rule: String,
  pub(super) target_subject: Option<String>,
  pub(super) created_at: i64,
}

impl SuppressionRule {
  pub(super) fn to_view(&self) -> AlertSuppressionView {
    AlertSuppressionView {
      id: self.id,
      source_rule: self.source_rule.clone(),
      source_subject: self.source_subject.clone(),
      target_rule: self.target_rule.clone(),
      target_subject: self.target_subject.clone(),
      created_at: self.created_at,
    }
  }
}

/// 确保内存缓存已从数据库加载。
pub async fn ensure_loaded(state: &AppState) {
  if with(|m| m.loaded) {
    return;
  }
  let loaded = state
    .db
    .call(|c| {
      let cfg = db::setting(c, CONFIG_KEY)?;
      let mut stmt = c
        .prepare("SELECT subject, MAX(ended_at) FROM uptime_intervals WHERE rule = 'server_offline' AND ended_at IS NOT NULL GROUP BY subject")
        .map_err(db::sql_err)?;
      let recovered_at = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .and_then(Iterator::collect::<Result<BTreeMap<_, _>, _>>)
        .map_err(db::sql_err)?;
      let mut stmt = c
        .prepare(
          "SELECT rule, subject, since, title, body, delivery, suppressed, meta FROM alert_firing",
        )
        .map_err(db::sql_err)?;
      let firing = stmt
        .query_map([], |r| {
          let delivery: String = r.get(5)?;
          let meta_raw: Option<String> = r.get(7)?;
          let meta = meta_raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<AlertMeta>(s).ok());
          Ok((
            (r.get(0)?, r.get(1)?),
            FiringEntry {
              since: r.get(2)?,
              title: r.get(3)?,
              body: r.get(4)?,
              delivery: Delivery::parse(&delivery),
              suppressed: r.get::<_, i64>(6)? != 0,
              meta,
            },
          ))
        })
        .and_then(Iterator::collect::<Result<BTreeMap<_, _>, _>>)
        .map_err(db::sql_err)?;
      let mut stmt = c
        .prepare(
          "SELECT rule, subject, by_actor, at, note, cleared_at FROM alert_acks",
        )
        .map_err(db::sql_err)?;
      let acks = stmt
        .query_map([], |r| {
          let note: String = r.get(4)?;
          Ok((
            (r.get(0)?, r.get(1)?),
            AckEntry {
              by: r.get(2)?,
              at: r.get(3)?,
              note: (!note.is_empty()).then_some(note),
              cleared_at: r.get(5)?,
            },
          ))
        })
        .and_then(Iterator::collect::<Result<BTreeMap<_, _>, _>>)
        .map_err(db::sql_err)?;
      let mut stmt = c
        .prepare(
          "SELECT id, source_rule, source_subject, target_rule, target_subject, created_at
           FROM alert_suppressions ORDER BY id ASC",
        )
        .map_err(db::sql_err)?;
      let suppressions = stmt
        .query_map([], |r| {
          Ok(SuppressionRule {
            id: r.get(0)?,
            source_rule: r.get(1)?,
            source_subject: r.get(2)?,
            target_rule: r.get(3)?,
            target_subject: r.get(4)?,
            created_at: r.get(5)?,
          })
        })
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(db::sql_err)?;
      let service_overrides =
        super::service_overrides::load_from_db(c)?;
      let custom_rules = super::custom::load_from_db(c)?;
      Ok((
        cfg,
        firing, recovered_at,
        acks,
        suppressions,
        service_overrides,
        custom_rules,
      ))
    })
    .await;
  let (
    cfg,
    firing,
    recovered_at,
    acks,
    suppressions,
    service_overrides,
    custom_rules,
  ) = match loaded {
    Ok((
      cfg,
      firing,
      recovered_at,
      acks,
      suppressions,
      service_overrides,
      custom_rules,
    )) => (
      cfg
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default(),
      firing,
      recovered_at,
      acks,
      suppressions,
      service_overrides,
      custom_rules,
    ),
    Err(e) => {
      tracing::warn!("读告警配置失败：{}", e.message);
      return;
    }
  };
  with(|m| {
    if !m.loaded {
      m.config = cfg;
      let deadline = db::now_ms() + 180_000;
      m.unsuppress_grace = firing
        .iter()
        .filter(|(_, f)| f.suppressed && f.delivery == Delivery::None)
        .map(|(key, _)| (key.clone(), deadline))
        .collect();
      m.recovered_at = recovered_at;
      m.firing = firing;
      m.acks = acks;
      m.suppressions = suppressions;
      m.service_overrides = service_overrides;
      m.custom_rules = custom_rules;
      m.loaded = true;
    }
  });
}

/// 开始触发（已经在触发就保留原来的开始时间）或结束触发，内存和库一起改。
pub(super) async fn set_firing(
  state: &AppState,
  key: (String, String),
  fire: Option<FiringEntry>,
  now: i64,
) {
  let transition = with(|m| match &fire {
    Some(v) => {
      if let Some(old) = m.firing.get_mut(&key) {
        if old.title == v.title && old.body == v.body {
          return None;
        }
        old.title.clone_from(&v.title);
        old.body.clone_from(&v.body);
        Some((true, None))
      } else {
        m.firing.insert(key.clone(), v.clone());
        Some((false, None))
      }
    }
    None => {
      m.unsuppress_grace.remove(&key);
      m.firing.remove(&key).map(|old| {
        if key.0 == "server_offline" {
          m.recovered_at.insert(key.1.clone(), now);
        }
        (false, Some(old.title))
      })
    }
  });
  let Some((update, prev_title)) = transition else {
    return;
  };
  let event_emit = if update {
    None
  } else {
    let expiry = crate::events::is_expiry_rule(&key.0);
    Some(match &fire {
      Some(f) => crate::events::EmitEvent {
        kind: if expiry {
          "expiry.firing"
        } else {
          "alert.firing"
        }
        .into(),
        subject: key.1.clone(),
        severity: if f.suppressed { "warn" } else { "error" },
        title: f.title.clone(),
        summary: f.body.clone(),
        data: serde_json::json!({
          "rule": key.0,
          "suppressed": f.suppressed,
        }),
      },
      None => crate::events::EmitEvent {
        kind: if expiry {
          "expiry.resolved"
        } else {
          "alert.resolved"
        }
        .into(),
        subject: key.1.clone(),
        severity: "info",
        title: format!(
          "已恢复：{}",
          prev_title
            .unwrap_or_else(|| super::rule_display_name(&key.0))
        ),
        summary: String::new(),
        data: serde_json::json!({ "rule": key.0 }),
      },
    })
  };
  let result = state
    .db
    .call(move |c| {
      let (rule, subject) = key;
      match fire {
        Some(f) if update => c
          .execute(
            "UPDATE alert_firing SET title = ?3, body = ?4 WHERE rule = ?1 AND subject = ?2",
            rusqlite::params![rule, subject, f.title, f.body],
          )
          .map(|_| ())
          .map_err(db::sql_err),
        Some(f) => {
          let tx = c.transaction().map_err(db::sql_err)?;
          let meta_json = f
            .meta
            .as_ref()
            .and_then(|m| serde_json::to_string(m).ok());
          tx.execute(
            "INSERT OR REPLACE INTO alert_firing (rule, subject, since, title, body, delivery, suppressed, meta)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
              rule,
              subject,
              f.since,
              f.title,
              f.body,
              f.delivery.as_str(),
              i64::from(f.suppressed),
              meta_json,
            ],
          )
          .map_err(db::sql_err)?;
          crate::uptime::open_interval(
            &tx,
            &rule,
            &subject,
            f.since,
            &f.title,
          )?;
          if f.suppressed {
            crate::uptime::mark_suppressed(&tx, &rule, &subject)?;
          }
          tx.commit().map_err(db::sql_err)
        }
        None => {
          let tx = c.transaction().map_err(db::sql_err)?;
          // 告警清除和汇总恢复同事务，即使静默期间也记恢复时刻。
          super::digest::mark_recovered(
            &tx,
            &rule,
            Some(&subject),
            now,
          )?;
          tx.execute(
            "DELETE FROM alert_firing WHERE rule = ?1 AND subject = ?2",
            rusqlite::params![rule, subject],
          )
          .map_err(db::sql_err)?;
          crate::uptime::close_interval(&tx, &rule, &subject, now)?;
          tx.commit().map_err(db::sql_err)
        }
      }
    })
    .await;
  if let Err(e) = result {
    tracing::warn!("记录正在触发的告警失败：{}", e.message);
  } else if let Some(ev) = event_emit {
    crate::events::emit(state, ev).await;
  }
}

pub(super) async fn set_firing_delivery(
  state: &AppState,
  key: (String, String),
  delivery: Delivery,
) {
  let updated = with(|m| {
    if let Some(f) = m.firing.get_mut(&key) {
      f.delivery = delivery;
      true
    } else {
      false
    }
  });
  if !updated {
    return;
  }
  let (rule, subject) = key;
  let d = delivery.as_str();
  if let Err(e) = state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE alert_firing SET delivery = ?3 WHERE rule = ?1 AND subject = ?2",
        rusqlite::params![rule, subject, d],
      )
      .map(|_| ())
      .map_err(db::sql_err)
    })
    .await
  {
    tracing::warn!("更新告警推送状态失败：{}", e.message);
  }
}

pub(super) async fn set_firing_suppressed(
  state: &AppState,
  key: (String, String),
  suppressed: bool,
) {
  let updated = with(|m| {
    if let Some(f) = m.firing.get_mut(&key) {
      f.suppressed = suppressed;
      true
    } else {
      false
    }
  });
  if !updated {
    return;
  }
  let (rule, subject) = key;
  if let Err(e) = state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE alert_firing SET suppressed = ?3 WHERE rule = ?1 AND subject = ?2",
        rusqlite::params![rule, subject, i64::from(suppressed)],
      )
      .map_err(db::sql_err)?;
      if suppressed {
        crate::uptime::mark_suppressed(c, &rule, &subject)?;
      }
      Ok(())
    })
    .await
  {
    tracing::warn!("更新告警抑制标记失败：{}", e.message);
  }
}

/// 用补充现场后的正文和结构化元信息更新正在触发的告警。
pub(super) async fn set_firing_context(
  state: &AppState,
  key: (String, String),
  body: &str,
  meta: Option<&AlertMeta>,
) {
  let body_owned = body.to_string();
  let meta_owned = meta.cloned();
  let updated = with(|m| {
    if let Some(f) = m.firing.get_mut(&key) {
      f.body.clone_from(&body_owned);
      if meta_owned.is_some() {
        f.meta.clone_from(&meta_owned);
      }
      true
    } else {
      false
    }
  });
  if !updated {
    return;
  }
  let (rule, subject) = key;
  let meta_json = meta_owned
    .as_ref()
    .and_then(|m| serde_json::to_string(m).ok());
  if let Err(e) = state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE alert_firing SET body = ?3, meta = COALESCE(?4, meta) WHERE rule = ?1 AND subject = ?2",
        rusqlite::params![rule, subject, body_owned, meta_json],
      )
      .map(|_| ())
      .map_err(db::sql_err)
    })
    .await
  {
    tracing::warn!("更新告警现场失败：{}", e.message);
  }
}

/// 记一条推送，顺手删掉 14 天前的。
pub(super) async fn record_at(
  state: &AppState,
  now: i64,
  id: &str,
  subject: Option<&str>,
  event: &Event,
  ok: bool,
  skipped: Option<String>,
) {
  record_at_with_meta(
    state, now, id, subject, event, None, ok, skipped,
  )
  .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn record_at_with_meta(
  state: &AppState,
  now: i64,
  id: &str,
  subject: Option<&str>,
  event: &Event,
  meta: Option<&AlertMeta>,
  ok: bool,
  skipped: Option<String>,
) {
  record_delivery(
    state,
    now,
    id,
    subject,
    event,
    meta,
    ok,
    skipped,
    Vec::new(),
  )
  .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn record_delivery(
  state: &AppState,
  now: i64,
  id: &str,
  subject: Option<&str>,
  event: &Event,
  meta: Option<&AlertMeta>,
  ok: bool,
  skipped: Option<String>,
  retries: Vec<(Option<String>, String)>,
) {
  let id = id.to_string();
  let event = crate::notify::redact_event(event);
  let subject = subject.map(str::to_string);
  let meta_json = meta.and_then(|m| serde_json::to_string(m).ok());
  let result = state.db.call(move |c| {
    let tx = c.unchecked_transaction().map_err(db::sql_err)?;
    tx.execute(
      "INSERT INTO alert_history (at, source, subject, title, body, ok, skipped, meta) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
      rusqlite::params![now, id, subject, event.title, event.body, ok, skipped, meta_json],
    ).map_err(db::sql_err)?;
    let history_id = tx.last_insert_rowid();
    for (channel, error) in retries {
      crate::notify::enqueue_channel(
        &tx,
        history_id,
        channel.as_deref(),
        &event,
        &error,
      )
      .map_err(db::sql_err)?;
    }
    tx.execute("DELETE FROM alert_history WHERE at < ?1", [now - KEEP_HISTORY_MS])
      .map_err(db::sql_err)?;
    tx.commit().map_err(db::sql_err)
  }).await;
  if let Err(e) = result {
    tracing::warn!("记录推送失败：{}", e.message);
  }
}

/// 最近的推送，新的在前。
pub(super) async fn history(
  state: &AppState,
) -> Vec<AlertHistoryView> {
  query_history(
    state,
    HistoryFilter {
      limit: HISTORY,
      ..Default::default()
    },
  )
  .await
  .unwrap_or_else(|e| {
    tracing::warn!("读推送记录失败：{}", e.message);
    vec![]
  })
}

#[derive(Default)]
pub(super) struct HistoryFilter {
  pub subject: Option<String>,
  pub rule: Option<String>,
  pub q: Option<String>,
  pub skipped: Option<bool>,
  pub ok: Option<bool>,
  pub since: Option<i64>,
  pub until: Option<i64>,
  pub limit: usize,
}

fn escape_like(s: &str) -> String {
  let mut out = String::with_capacity(s.len());
  for ch in s.chars() {
    if matches!(ch, '\\' | '%' | '_') {
      out.push('\\');
    }
    out.push(ch);
  }
  out
}

/// 按条件筛选告警历史，条件在 SQL LIMIT 之前生效。
pub(super) async fn query_history(
  state: &AppState,
  filter: HistoryFilter,
) -> Result<Vec<AlertHistoryView>, ApiError> {
  state
    .db
    .call(move |c| {
      let mut clauses: Vec<&'static str> = Vec::new();
      let mut values: Vec<SqlValue> = Vec::new();
      if let Some(subj) = filter.subject {
        clauses.push(
          "(subject = ? OR subject LIKE ? ESCAPE '\\' OR subject = ? OR subject = ?)",
        );
        values.push(SqlValue::Text(subj.clone()));
        values.push(SqlValue::Text(format!("{}:%", escape_like(&subj))));
        values.push(SqlValue::Text(format!("服务 {subj}")));
        values.push(SqlValue::Text(format!("服务器 {subj}")));
      }
      if let Some(rule) = filter.rule {
        clauses.push("source = ?");
        values.push(SqlValue::Text(rule));
      }
      if let Some(q) = filter.q {
        let like = format!("%{}%", escape_like(&q));
        clauses.push(
          "(title LIKE ? ESCAPE '\\' OR COALESCE(subject, '') LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\' OR COALESCE(meta, '') LIKE ? ESCAPE '\\')",
        );
        for _ in 0..4 {
          values.push(SqlValue::Text(like.clone()));
        }
      }
      if let Some(skipped) = filter.skipped {
        clauses.push(if skipped {
          "skipped IS NOT NULL"
        } else {
          "skipped IS NULL"
        });
      }
      if let Some(ok) = filter.ok {
        clauses.push("ok = ?");
        values.push(SqlValue::Integer(i64::from(ok)));
      }
      if let Some(since) = filter.since {
        clauses.push("at >= ?");
        values.push(SqlValue::Integer(since));
      }
      if let Some(until) = filter.until {
        clauses.push("at <= ?");
        values.push(SqlValue::Integer(until));
      }
      let mut sql = String::from(
        "SELECT id, at, source, subject, title, body, ok, skipped, meta FROM alert_history",
      );
      if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
      }
      sql.push_str(" ORDER BY id DESC LIMIT ?");
      values.push(SqlValue::Integer(filter.limit as i64));
      let mut stmt = c.prepare(&sql).map_err(db::sql_err)?;
      stmt
        .query_map(params_from_iter(values), |r| {
          let meta_raw: Option<String> = r.get(8)?;
          let meta = meta_raw
            .as_deref()
            .and_then(|s| serde_json::from_str::<AlertMeta>(s).ok());
          Ok(AlertHistoryView {
            id: r.get(0)?,
            at: r.get(1)?,
            source: r.get(2)?,
            subject: r.get(3)?,
            title: r.get(4)?,
            body: r.get(5)?,
            ok: r.get(6)?,
            skipped: r.get(7)?,
            meta,
          })
        })
        .and_then(Iterator::collect)
        .map_err(db::sql_err)
    })
    .await
}
