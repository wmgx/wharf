//! 命名通知对象（`notify_targets`）：元数据存表，凭据加密存入 `secrets` 表，支持告警规则定向分流。

use std::{collections::BTreeMap, sync::Arc, time::Instant};

use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{
    ChannelTestOutcome, NotifyTargetPatch, NotifyTargetRequest,
    NotifyTargetView, NotifyTestResult, Perm,
  },
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, CredentialsKey, now_ms, sql_err},
  notify::{
    self, Channel, ChannelKind, Event, SendErr, TELEGRAM_API_BASE,
    channel_views, send_channel_with_retry, target_host,
    validate_channel_url,
  },
  state::AppState,
};

pub const DEFAULT_ID: &str = "default";
pub const SECRET_PREFIX: &str = "NOTIFY_TARGET_";
const MAX_TARGETS: usize = 50;

pub const MIGRATION: &str = r#"
CREATE TABLE notify_targets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('feishu', 'webhook', 'bark', 'telegram', 'dingtalk')),
  enabled INTEGER NOT NULL DEFAULT 1,
  config TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TargetConfigMeta {
  #[serde(default, skip_serializing_if = "String::is_empty")]
  summary: String,
}

#[derive(Debug, Clone)]
pub(crate) struct TargetRow {
  pub id: String,
  pub name: String,
  pub kind: ChannelKind,
  pub enabled: bool,
  pub summary: String,
  pub created_at: i64,
  pub updated_at: i64,
}

pub fn secret_name(id: &str, field: &str) -> String {
  format!("{SECRET_PREFIX}{id}_{field}")
}

pub fn is_chat_id_secret(name: &str) -> bool {
  name.starts_with(SECRET_PREFIX) && name.ends_with("_CHAT_ID")
}

fn validate_target_id(raw: &str) -> Result<String, ApiError> {
  let id = raw.trim();
  if id == DEFAULT_ID {
    return Err(ApiError::invalid(
      "default 是内置全局通知对象标识，不能复用",
    ));
  }
  let ok =
    !id.is_empty()
      && id.len() <= 48
      && id.bytes().all(|b| {
        b.is_ascii_lowercase()
          || b.is_ascii_digit()
          || b == b'-'
          || b == b'_'
      })
      && id.as_bytes().first().is_some_and(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit()
      })
      && id.as_bytes().last().is_some_and(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit()
      });
  if !ok {
    return Err(
      ApiError::invalid(format!("通知对象 ID '{raw}' 不合法"))
        .with_hint(
          "只能用小写字母、数字、- 和 _，以字母或数字开头和结尾，最长 48 个字符",
        ),
    );
  }
  Ok(id.to_string())
}

fn validate_target_name(
  raw: &str,
  fallback: &str,
) -> Result<String, ApiError> {
  let trimmed = raw.trim();
  let name = if trimmed.is_empty() {
    fallback
  } else {
    trimmed
  };
  if name.chars().count() > 80 || name.contains(['\n', '\r', '\0']) {
    return Err(ApiError::invalid(
      "通知对象名称不能超过 80 个字符或包含换行",
    ));
  }
  Ok(name.to_string())
}

fn mask_chat_id(chat_id: &str) -> String {
  let chars: Vec<char> = chat_id.chars().collect();
  if chars.len() <= 4 {
    return "***".into();
  }
  let tail: String = chars[chars.len() - 4..].iter().collect();
  format!("***{tail}")
}

fn check_secret_text(
  value: &str,
  label: &str,
) -> Result<String, ApiError> {
  let trimmed = value.trim();
  if trimmed.is_empty()
    || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
  {
    return Err(ApiError::invalid(format!(
      "{label} 不能为空或包含控制字符"
    )));
  }
  Ok(trimmed.to_string())
}

fn secret_val(
  secrets: &BTreeMap<String, String>,
  id: &str,
  field: &str,
) -> Option<String> {
  secrets
    .get(&secret_name(id, field))
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty())
}

pub(crate) fn load_rows(
  c: &Connection,
) -> Result<Vec<TargetRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, name, kind, enabled, config, created_at, updated_at
       FROM notify_targets
       ORDER BY created_at ASC, id ASC",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      let kind_raw: String = r.get(2)?;
      let config_raw: String = r.get(4)?;
      let meta: TargetConfigMeta =
        serde_json::from_str(&config_raw).unwrap_or_default();
      Ok((
        r.get::<_, String>(0)?,
        r.get::<_, String>(1)?,
        kind_raw,
        r.get::<_, i64>(3)? != 0,
        meta.summary,
        r.get::<_, i64>(5)?,
        r.get::<_, i64>(6)?,
      ))
    })
    .map_err(sql_err)?;
  let mut out = Vec::new();
  for row in rows {
    let (
      id,
      name,
      kind_raw,
      enabled,
      summary,
      created_at,
      updated_at,
    ) = row.map_err(sql_err)?;
    if let Ok(kind) = ChannelKind::parse(&kind_raw) {
      out.push(TargetRow {
        id,
        name,
        kind,
        enabled,
        summary,
        created_at,
        updated_at,
      });
    }
  }
  Ok(out)
}

fn load_row(
  c: &Connection,
  id: &str,
) -> Result<Option<TargetRow>, ApiError> {
  let row: Option<(String, String, String, i64, String, i64, i64)> =
    c.query_row(
      "SELECT id, name, kind, enabled, config, created_at, updated_at
       FROM notify_targets WHERE id = ?1",
      [id],
      |r| {
        Ok((
          r.get(0)?,
          r.get(1)?,
          r.get(2)?,
          r.get(3)?,
          r.get(4)?,
          r.get(5)?,
          r.get(6)?,
        ))
      },
    )
    .optional()
    .map_err(sql_err)?;
  let Some((
    id,
    name,
    kind_raw,
    enabled,
    config_raw,
    created_at,
    updated_at,
  )) = row
  else {
    return Ok(None);
  };
  let kind = ChannelKind::parse(&kind_raw)?;
  let meta: TargetConfigMeta =
    serde_json::from_str(&config_raw).unwrap_or_default();
  Ok(Some(TargetRow {
    id,
    name,
    kind,
    enabled: enabled != 0,
    summary: meta.summary,
    created_at,
    updated_at,
  }))
}

pub(crate) fn target_exists(
  c: &Connection,
  id: &str,
) -> Result<bool, ApiError> {
  if id == DEFAULT_ID {
    return Ok(true);
  }
  c.query_row(
    "SELECT EXISTS (SELECT 1 FROM notify_targets WHERE id = ?1)",
    [id],
    |r| r.get::<_, bool>(0),
  )
  .map_err(sql_err)
}

pub(crate) fn load_channel(
  row: &TargetRow,
  secrets: &BTreeMap<String, String>,
  telegram_base: &str,
) -> Option<Channel> {
  match row.kind {
    ChannelKind::Feishu => {
      let url = secret_val(secrets, &row.id, "URL")?;
      Some(Channel::Feishu {
        url,
        secret: secret_val(secrets, &row.id, "SECRET"),
      })
    }
    ChannelKind::Webhook => {
      let url = secret_val(secrets, &row.id, "URL")?;
      Some(Channel::Webhook {
        url,
        secret: secret_val(secrets, &row.id, "SECRET"),
      })
    }
    ChannelKind::Bark => {
      let url = secret_val(secrets, &row.id, "URL")?;
      Some(Channel::Bark { url })
    }
    ChannelKind::Telegram => {
      let token = secret_val(secrets, &row.id, "BOT_TOKEN")?;
      let chat_id = secret_val(secrets, &row.id, "CHAT_ID")?;
      Some(Channel::Telegram {
        token,
        chat_id,
        base_url: telegram_base.to_string(),
      })
    }
    ChannelKind::Dingtalk => {
      let url = secret_val(secrets, &row.id, "URL")?;
      Some(Channel::Dingtalk {
        url,
        secret: secret_val(secrets, &row.id, "SECRET"),
      })
    }
  }
}

pub(crate) fn bound_rules_map(
  c: &Connection,
) -> Result<BTreeMap<String, Vec<String>>, ApiError> {
  let Some(raw) = db::setting(c, "alerts.config")? else {
    return Ok(BTreeMap::new());
  };
  let parsed: BTreeMap<String, Value> =
    serde_json::from_str(&raw).unwrap_or_default();
  let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
  for (rule_id, val) in parsed {
    if let Some(arr) = val.get("targets").and_then(Value::as_array) {
      for tid in arr.iter().filter_map(Value::as_str) {
        out
          .entry(tid.to_string())
          .or_default()
          .push(rule_id.clone());
      }
    }
  }
  for list in out.values_mut() {
    list.sort();
    list.dedup();
  }
  Ok(out)
}

fn row_to_view(
  row: &TargetRow,
  secrets: &BTreeMap<String, String>,
  bound: &BTreeMap<String, Vec<String>>,
) -> NotifyTargetView {
  let configured =
    load_channel(row, secrets, TELEGRAM_API_BASE).is_some();
  let signed = matches!(
    row.kind,
    ChannelKind::Feishu
      | ChannelKind::Webhook
      | ChannelKind::Dingtalk
  ) && secret_val(secrets, &row.id, "SECRET").is_some();
  NotifyTargetView {
    id: row.id.clone(),
    name: row.name.clone(),
    kind: row.kind.as_str().into(),
    builtin: false,
    enabled: row.enabled,
    configured,
    signed,
    summary: row.summary.clone(),
    bound_rules: bound.get(&row.id).cloned().unwrap_or_default(),
    created_at: Some(row.created_at),
    updated_at: Some(row.updated_at),
  }
}

fn default_target_view(
  secrets: &BTreeMap<String, String>,
  bound: &BTreeMap<String, Vec<String>>,
) -> NotifyTargetView {
  let views = channel_views(secrets);
  let active: Vec<&str> = views
    .iter()
    .filter(|c| c.configured)
    .map(|c| c.name.as_str())
    .collect();
  let signed = views.iter().any(|c| c.configured && c.signed);
  NotifyTargetView {
    id: DEFAULT_ID.into(),
    name: "全局默认渠道".into(),
    kind: "builtin".into(),
    builtin: true,
    enabled: true,
    configured: !active.is_empty(),
    signed,
    summary: if active.is_empty() {
      "未配置全局通知密钥".into()
    } else {
      active.join("、")
    },
    bound_rules: bound.get(DEFAULT_ID).cloned().unwrap_or_default(),
    created_at: None,
    updated_at: None,
  }
}

pub(crate) fn create_target_row(
  c: &mut Connection,
  key: &CredentialsKey,
  req: NotifyTargetRequest,
  now: i64,
) -> Result<NotifyTargetView, ApiError> {
  let id = validate_target_id(&req.id)?;
  let name = validate_target_name(&req.name, &id)?;
  let kind = ChannelKind::parse(&req.kind)?;
  let mut secret_writes: Vec<(String, String)> = Vec::new();
  let summary = match kind {
    ChannelKind::Feishu
    | ChannelKind::Webhook
    | ChannelKind::Dingtalk => {
      let raw_url = req.url.as_deref().ok_or_else(|| {
        ApiError::invalid("通知地址（url）不能为空")
      })?;
      let parsed =
        validate_channel_url(raw_url).map_err(SendErr::api)?;
      let summary = target_host(&parsed);
      secret_writes
        .push((secret_name(&id, "URL"), raw_url.trim().to_string()));
      if let Some(sec) = req.secret.as_deref()
        && !sec.trim().is_empty()
      {
        secret_writes.push((
          secret_name(&id, "SECRET"),
          check_secret_text(sec, "签名密钥")?,
        ));
      }
      summary
    }
    ChannelKind::Bark => {
      let raw_url = req.url.as_deref().ok_or_else(|| {
        ApiError::invalid("Bark 地址（url）不能为空")
      })?;
      let parsed =
        validate_channel_url(raw_url).map_err(SendErr::api)?;
      let summary = target_host(&parsed);
      secret_writes
        .push((secret_name(&id, "URL"), raw_url.trim().to_string()));
      summary
    }
    ChannelKind::Telegram => {
      let token = check_secret_text(
        req.bot_token.as_deref().unwrap_or_default(),
        "Bot Token",
      )?;
      let chat_id = check_secret_text(
        req.chat_id.as_deref().unwrap_or_default(),
        "Chat ID",
      )?;
      let summary = format!("Telegram {}", mask_chat_id(&chat_id));
      secret_writes.push((secret_name(&id, "BOT_TOKEN"), token));
      secret_writes.push((secret_name(&id, "CHAT_ID"), chat_id));
      summary
    }
  };
  let tx = c.transaction().map_err(sql_err)?;
  let count: i64 = tx
    .query_row("SELECT COUNT(*) FROM notify_targets", [], |r| {
      r.get(0)
    })
    .map_err(sql_err)?;
  if count as usize >= MAX_TARGETS {
    return Err(ApiError::invalid(format!(
      "命名通知对象最多支持 {MAX_TARGETS} 个"
    )));
  }
  let id_exists: bool = tx
    .query_row(
      "SELECT EXISTS (SELECT 1 FROM notify_targets WHERE id = ?1)",
      [&id],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if id_exists {
    return Err(ApiError::new(
      ErrorCode::AlreadyExists,
      format!("通知对象 {id} 已存在"),
    ));
  }
  let name_exists: bool = tx
    .query_row(
      "SELECT EXISTS (SELECT 1 FROM notify_targets WHERE name = ?1)",
      [&name],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if name_exists {
    return Err(ApiError::new(
      ErrorCode::AlreadyExists,
      format!("通知对象名称 {name} 已被占用"),
    ));
  }
  let cfg_json = serde_json::to_string(&TargetConfigMeta {
    summary: summary.clone(),
  })
  .map_err(|e| ApiError::internal(e.to_string()))?;
  tx.execute(
    "INSERT INTO notify_targets (id, name, kind, enabled, config, created_at, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    params![id, name, kind.as_str(), i64::from(req.enabled), cfg_json, now],
  )
  .map_err(sql_err)?;
  for (sname, sval) in &secret_writes {
    key.put_secret(&tx, sname, sval, now, true)?;
  }
  let secrets = db::secrets(&tx, key)?;
  let bound = bound_rules_map(&tx)?;
  let row = TargetRow {
    id,
    name,
    kind,
    enabled: req.enabled,
    summary,
    created_at: now,
    updated_at: now,
  };
  let view = row_to_view(&row, &secrets, &bound);
  tx.commit().map_err(sql_err)?;
  Ok(view)
}

pub(crate) fn update_target_row(
  c: &mut Connection,
  key: &CredentialsKey,
  id: &str,
  patch: NotifyTargetPatch,
  now: i64,
) -> Result<NotifyTargetView, ApiError> {
  if id == DEFAULT_ID {
    return Err(ApiError::invalid(
      "全局默认渠道（default）请直接通过通知密钥管理",
    ));
  }
  let tx = c.transaction().map_err(sql_err)?;
  let Some(mut row) = load_row(&tx, id)? else {
    return Err(ApiError::not_found(format!("通知对象 {id} 不存在")));
  };
  if let Some(raw_name) = patch.name.as_deref() {
    let next_name = validate_target_name(raw_name, &row.id)?;
    if next_name != row.name {
      let dup: bool = tx
        .query_row(
          "SELECT EXISTS (SELECT 1 FROM notify_targets WHERE name = ?1 AND id != ?2)",
          params![next_name, id],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      if dup {
        return Err(ApiError::new(
          ErrorCode::AlreadyExists,
          format!("通知对象名称 {next_name} 已被占用"),
        ));
      }
      row.name = next_name;
    }
  }
  if let Some(enabled) = patch.enabled {
    row.enabled = enabled;
  }
  match row.kind {
    ChannelKind::Feishu
    | ChannelKind::Webhook
    | ChannelKind::Dingtalk => {
      if let Some(raw_url) = patch.url.as_deref()
        && !raw_url.trim().is_empty()
      {
        let parsed =
          validate_channel_url(raw_url).map_err(SendErr::api)?;
        row.summary = target_host(&parsed);
        key.put_secret(
          &tx,
          &secret_name(id, "URL"),
          raw_url.trim(),
          now,
          true,
        )?;
      }
      if patch.clear_secret {
        tx.execute(
          "DELETE FROM secrets WHERE name = ?1",
          [secret_name(id, "SECRET")],
        )
        .map_err(sql_err)?;
      } else if let Some(sec) = patch.secret.as_deref()
        && !sec.trim().is_empty()
      {
        let val = check_secret_text(sec, "签名密钥")?;
        key.put_secret(
          &tx,
          &secret_name(id, "SECRET"),
          &val,
          now,
          true,
        )?;
      }
    }
    ChannelKind::Bark => {
      if let Some(raw_url) = patch.url.as_deref()
        && !raw_url.trim().is_empty()
      {
        let parsed =
          validate_channel_url(raw_url).map_err(SendErr::api)?;
        row.summary = target_host(&parsed);
        key.put_secret(
          &tx,
          &secret_name(id, "URL"),
          raw_url.trim(),
          now,
          true,
        )?;
      }
    }
    ChannelKind::Telegram => {
      if let Some(raw_token) = patch.bot_token.as_deref()
        && !raw_token.trim().is_empty()
      {
        let val = check_secret_text(raw_token, "Bot Token")?;
        key.put_secret(
          &tx,
          &secret_name(id, "BOT_TOKEN"),
          &val,
          now,
          true,
        )?;
      }
      if let Some(raw_chat) = patch.chat_id.as_deref()
        && !raw_chat.trim().is_empty()
      {
        let val = check_secret_text(raw_chat, "Chat ID")?;
        row.summary = format!("Telegram {}", mask_chat_id(&val));
        key.put_secret(
          &tx,
          &secret_name(id, "CHAT_ID"),
          &val,
          now,
          true,
        )?;
      }
    }
  }
  row.updated_at = now;
  let cfg_json = serde_json::to_string(&TargetConfigMeta {
    summary: row.summary.clone(),
  })
  .map_err(|e| ApiError::internal(e.to_string()))?;
  tx.execute(
    "UPDATE notify_targets
     SET name = ?2, enabled = ?3, config = ?4, updated_at = ?5
     WHERE id = ?1",
    params![row.id, row.name, i64::from(row.enabled), cfg_json, now],
  )
  .map_err(sql_err)?;
  let secrets = db::secrets(&tx, key)?;
  let bound = bound_rules_map(&tx)?;
  let view = row_to_view(&row, &secrets, &bound);
  tx.commit().map_err(sql_err)?;
  Ok(view)
}

pub(crate) fn delete_target_row(
  c: &mut Connection,
  id: &str,
) -> Result<(), ApiError> {
  if id == DEFAULT_ID {
    return Err(ApiError::invalid("内置全局默认渠道不能删除"));
  }
  let tx = c.transaction().map_err(sql_err)?;
  if load_row(&tx, id)?.is_none() {
    return Err(ApiError::not_found(format!("通知对象 {id} 不存在")));
  }
  let bound = bound_rules_map(&tx)?;
  if let Some(rules) = bound.get(id)
    && !rules.is_empty()
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "通知对象 {id} 仍被告警规则 {} 绑定，无法删除",
          rules.join("、")
        ),
      )
      .with_hint(
        "先在对应告警规则或事件通知中移除该通知对象绑定后再删除",
      ),
    );
  }
  tx.execute("DELETE FROM notify_targets WHERE id = ?1", [id])
    .map_err(sql_err)?;
  tx.execute(
    "DELETE FROM secrets WHERE name IN (?1, ?2, ?3, ?4)",
    params![
      secret_name(id, "URL"),
      secret_name(id, "SECRET"),
      secret_name(id, "BOT_TOKEN"),
      secret_name(id, "CHAT_ID"),
    ],
  )
  .map_err(sql_err)?;
  tx.commit().map_err(sql_err)?;
  Ok(())
}

/// `GET /api/notify/targets`
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<NotifyTargetView>> {
  auth.require(Perm::Read)?;
  let rows = s
    .db
    .call_credentials(|c, key| {
      let secrets = db::secrets(c, key)?;
      let bound = bound_rules_map(c)?;
      let targets = load_rows(c)?;
      let mut out = Vec::with_capacity(targets.len() + 1);
      out.push(default_target_view(&secrets, &bound));
      for row in &targets {
        out.push(row_to_view(row, &secrets, &bound));
      }
      Ok(out)
    })
    .await?;
  Ok(Json(rows))
}

/// `POST /api/notify/targets`
pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<NotifyTargetRequest>,
) -> ApiResult<NotifyTargetView> {
  auth.require(Perm::Admin)?;
  let now = now_ms();
  let view = s
    .db
    .call_credentials(move |c, key| {
      create_target_row(c, key, req, now)
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(view))
}

/// `PUT /api/notify/targets/{id}`
pub async fn update(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
  Json(patch): Json<NotifyTargetPatch>,
) -> ApiResult<NotifyTargetView> {
  auth.require(Perm::Admin)?;
  let now = now_ms();
  let view = s
    .db
    .call_credentials(move |c, key| {
      update_target_row(c, key, &id, patch, now)
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(view))
}

/// `DELETE /api/notify/targets/{id}`
pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  s.db.call(move |c| delete_target_row(c, &id)).await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(Json(json!({"removed": true})))
}

/// `POST /api/notify/targets/{id}/test`
pub async fn test(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<NotifyTestResult> {
  auth.require(Perm::Admin)?;
  if s.is_safe_mode() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "安全接管模式已暂停外发通知",
      )
      .into(),
    );
  }
  if id == DEFAULT_ID {
    return notify::test(State(s), auth, None).await;
  }
  let target_id = id.clone();
  let (row, ch) = s
    .db
    .call_credentials(move |c, key| {
      let Some(row) = load_row(c, &target_id)? else {
        return Err(ApiError::not_found(format!(
          "通知对象 {target_id} 不存在"
        )));
      };
      let secrets = db::secrets(c, key)?;
      let ch = load_channel(&row, &secrets, TELEGRAM_API_BASE)
        .ok_or_else(|| {
          ApiError::invalid(format!(
            "通知对象 {target_id} 缺少完整凭据配置"
          ))
        })?;
      Ok((row, ch))
    })
    .await?;
  let event = Event {
    title: format!("测试消息（{}）", row.name),
    body: format!("命名通知对象 {} 配置正确。", row.id),
  };
  let start = Instant::now();
  let res = send_channel_with_retry(&ch, &event, &[1], true).await;
  let duration_ms = start.elapsed().as_millis() as u64;
  let outcome = match res {
    Ok(status) => ChannelTestOutcome {
      channel: format!("target:{}", row.id),
      ok: true,
      status: Some(status),
      duration_ms,
      error: None,
    },
    Err(err) => ChannelTestOutcome {
      channel: format!("target:{}", row.id),
      ok: false,
      status: None,
      duration_ms,
      error: Some(err.api().message),
    },
  };
  Ok(Json(NotifyTestResult {
    ok: outcome.ok,
    channels: vec![outcome],
  }))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::db::Db;

  #[test]
  fn crud_encrypted_secrets_and_delete_guard() {
    let db = Db::memory();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
      let now = 1_700_000_000_000_i64;
      let created = db
        .call_credentials(move |c, key| {
          create_target_row(
            c,
            key,
            NotifyTargetRequest {
              id: "ops-feishu".into(),
              name: "运维飞书群".into(),
              kind: "feishu".into(),
              enabled: true,
              url: Some("https://open.example.test/hook/secret-token-123".into()),
              secret: Some("sign-secret-abc".into()),
              bot_token: None,
              chat_id: None,
            },
            now,
          )
        })
        .await
        .unwrap();
      assert_eq!(created.id, "ops-feishu");
      assert!(created.configured);
      assert!(created.signed);
      assert_eq!(created.summary, "https://open.example.test");

      // 凭据必须存于 secrets 表且受 secret_policy 保护，config 列不含明文凭据
      let url_key = secret_name("ops-feishu", "URL");
      assert!(crate::secret_policy::is_managed_secret(&url_key));
      assert!(crate::secret_policy::refuse_managed(&url_key).is_err());

      db.call_credentials(move |c, key| {
        let raw_cfg: String = c
          .query_row(
            "SELECT config FROM notify_targets WHERE id = 'ops-feishu'",
            [],
            |r| r.get(0),
          )
          .unwrap();
        assert!(!raw_cfg.contains("secret-token-123"));
        assert!(!raw_cfg.contains("sign-secret-abc"));
        let raw_secret: String = c
          .query_row(
            "SELECT value FROM secrets WHERE name = ?1",
            [&url_key],
            |r| r.get(0),
          )
          .unwrap();
        assert!(raw_secret.starts_with("enc:v1:"));
        assert_eq!(
          key.secret(c, &url_key)?.as_deref(),
          Some("https://open.example.test/hook/secret-token-123")
        );

        // 绑定到告警规则时禁止删除
        db::set_setting(
          c,
          "alerts.config",
          Some(r#"{"server_offline":{"targets":["ops-feishu"]}}"#),
        )?;
        let err = delete_target_row(c, "ops-feishu").unwrap_err();
        assert_eq!(err.code, ErrorCode::Conflict);
        assert!(err.message.contains("server_offline"));

        // 解绑后可删除，且关联密钥被一并清空
        db::set_setting(c, "alerts.config", Some("{}"))?;
        delete_target_row(c, "ops-feishu")?;
        assert!(key.secret(c, &url_key)?.is_none());
        assert!(
          key
            .secret(c, &secret_name("ops-feishu", "SECRET"))?
            .is_none()
        );
        Ok(())
      })
      .await
      .unwrap();
    });
  }

  #[test]
  fn resolve_delivery_targets_filters_properly() {
    let db = Db::memory();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
      let now = 1_700_000_000_000_i64;
      let (secrets, rows) = db
        .call_credentials(move |c, key| {
          key.put_secret(
            c,
            notify::BARK_URL,
            "https://bark.example.test/global-key",
            now,
            false,
          )?;
          create_target_row(
            c,
            key,
            NotifyTargetRequest {
              id: "sec-wh".into(),
              name: "安全 Webhook".into(),
              kind: "webhook".into(),
              enabled: true,
              url: Some("https://sec.example.test/hook".into()),
              secret: None,
              bot_token: None,
              chat_id: None,
            },
            now,
          )?;
          create_target_row(
            c,
            key,
            NotifyTargetRequest {
              id: "muted-wh".into(),
              name: "停用对象".into(),
              kind: "webhook".into(),
              enabled: false,
              url: Some("https://muted.example.test/hook".into()),
              secret: None,
              bot_token: None,
              chat_id: None,
            },
            now,
          )?;
          Ok((db::secrets(c, key)?, load_rows(c)?))
        })
        .await
        .unwrap();

      // 空绑定：发往全局渠道 + 启用的命名对象，跳过已停用对象
      let all = notify::resolve_delivery_targets(
        &secrets,
        &rows,
        &[],
        None,
        TELEGRAM_API_BASE,
      )
      .unwrap();
      let keys: Vec<&str> =
        all.iter().map(|(k, _)| k.as_str()).collect();
      assert_eq!(keys, vec!["bark", "target:sec-wh"]);

      // 绑定单个命名对象：仅投递该对象
      let only_sec = notify::resolve_delivery_targets(
        &secrets,
        &rows,
        &["sec-wh".into()],
        None,
        TELEGRAM_API_BASE,
      )
      .unwrap();
      assert_eq!(only_sec.len(), 1);
      assert_eq!(only_sec[0].0, "target:sec-wh");

      // 绑定内置 default：仅投递全局渠道
      let only_default = notify::resolve_delivery_targets(
        &secrets,
        &rows,
        &["default".into()],
        None,
        TELEGRAM_API_BASE,
      )
      .unwrap();
      assert_eq!(only_default.len(), 1);
      assert_eq!(only_default[0].0, "bark");

      // 仅绑定已停用对象时返回 NotFound
      let err = notify::resolve_delivery_targets(
        &secrets,
        &rows,
        &["muted-wh".into()],
        None,
        TELEGRAM_API_BASE,
      )
      .err()
      .unwrap();
      assert_eq!(err.api().code, ErrorCode::NotFound);
    });
  }
}
