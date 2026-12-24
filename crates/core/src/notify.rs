//! 通知渠道：把消息推到一个地方。什么时候推由 [crate::rules] 决定（告警规则和事件通知的开关）。
//!
//! 渠道从密钥里读，有哪个就用哪个：
//! - 飞书群自定义机器人：`NOTIFY_FEISHU_WEBHOOK`，可选 `NOTIFY_FEISHU_SECRET`；
//! - 通用 Webhook：`NOTIFY_WEBHOOK_URL`，可选 `NOTIFY_WEBHOOK_SECRET`；
//! - Bark：`NOTIFY_BARK_URL`；
//! - Telegram：`NOTIFY_TELEGRAM_BOT_TOKEN` + `NOTIFY_TELEGRAM_CHAT_ID`；
//! - 钉钉群机器人：`NOTIFY_DINGTALK_WEBHOOK`，可选 `NOTIFY_DINGTALK_SECRET`。

use std::{
  collections::BTreeMap,
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{Json, extract::State};
use base64::Engine;
use rusqlite::params;
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{
    ChannelTestOutcome, NotifyChannelView, NotifyTestRequest,
    NotifyTestResult, Perm, WebhookTestRequest, WebhookTestResult,
  },
};
use wharf_providers::http::Http;

use crate::{api::ApiResult, auth::Auth, db, state::AppState};

pub const FEISHU_WEBHOOK: &str = "NOTIFY_FEISHU_WEBHOOK";
pub const FEISHU_SECRET: &str = "NOTIFY_FEISHU_SECRET";
pub const WEBHOOK_URL: &str = "NOTIFY_WEBHOOK_URL";
pub const WEBHOOK_SECRET: &str = "NOTIFY_WEBHOOK_SECRET";
pub const BARK_URL: &str = "NOTIFY_BARK_URL";
pub const TELEGRAM_BOT_TOKEN: &str = "NOTIFY_TELEGRAM_BOT_TOKEN";
pub const TELEGRAM_CHAT_ID: &str = "NOTIFY_TELEGRAM_CHAT_ID";
pub const DINGTALK_WEBHOOK: &str = "NOTIFY_DINGTALK_WEBHOOK";
pub const DINGTALK_SECRET: &str = "NOTIFY_DINGTALK_SECRET";

pub(crate) const TELEGRAM_API_BASE: &str = "https://api.telegram.org";
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);
const IMMEDIATE_DELAYS: &[u64] = &[1, 3];
pub(crate) const RETRY_DELAYS_MS: [i64; 4] =
  [30_000, 120_000, 300_000, 900_000];
pub(crate) const RETRY_TTL_MS: i64 = 3_600_000;
const MAX_RETRY_QUEUE: i64 = 100;
const MAX_REPLY_BYTES: usize = 16 * 1024;
const MAX_PREVIEW_BYTES: usize = 512;
const TELEGRAM_MAX_CHARS: usize = 4096;

pub const RETRY_MIGRATION: &str = "
  CREATE TABLE notify_retry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    history_id INTEGER,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT ''
  );
  CREATE INDEX notify_retry_next ON notify_retry (next_at);";

pub const P28_1_MIGRATION: &str = "
  ALTER TABLE notify_retry ADD COLUMN channel TEXT;
  CREATE TABLE notify_dedupe (
    key_name TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key_name, dedupe_key)
  );
  CREATE INDEX notify_dedupe_expires ON notify_dedupe (expires_at);
  CREATE INDEX IF NOT EXISTS alert_history_subject_id ON alert_history (subject, id DESC);";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChannelKind {
  Feishu,
  Webhook,
  Bark,
  Telegram,
  Dingtalk,
}

impl ChannelKind {
  pub(crate) fn as_str(self) -> &'static str {
    match self {
      Self::Feishu => "feishu",
      Self::Webhook => "webhook",
      Self::Bark => "bark",
      Self::Telegram => "telegram",
      Self::Dingtalk => "dingtalk",
    }
  }

  pub(crate) fn parse(raw: &str) -> Result<Self, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "feishu" => Ok(Self::Feishu),
      "webhook" => Ok(Self::Webhook),
      "bark" => Ok(Self::Bark),
      "telegram" => Ok(Self::Telegram),
      "dingtalk" => Ok(Self::Dingtalk),
      other => Err(
        ApiError::invalid(format!("不支持的通知渠道 {other}"))
          .with_hint(
            "可选：feishu、webhook、bark、telegram、dingtalk",
          ),
      ),
    }
  }

  fn primary_secret(self) -> &'static str {
    match self {
      Self::Feishu => FEISHU_WEBHOOK,
      Self::Webhook => WEBHOOK_URL,
      Self::Bark => BARK_URL,
      Self::Telegram => TELEGRAM_BOT_TOKEN,
      Self::Dingtalk => DINGTALK_WEBHOOK,
    }
  }
}

#[derive(Debug)]
pub(crate) enum SendErr {
  Retryable(ApiError),
  Permanent(ApiError),
}

impl SendErr {
  pub(crate) fn api(self) -> ApiError {
    match self {
      Self::Retryable(e) | Self::Permanent(e) => e,
    }
  }

  pub(crate) fn retryable(&self) -> bool {
    matches!(self, Self::Retryable(_))
  }
}

pub(crate) struct ChannelFailure {
  pub channel: ChannelKind,
  /// 供 `notify_retry.channel` 与日志使用的通道标识（全局渠道为 `feishu` 等，命名对象为 `target:<id>`）。
  pub retry_key: String,
  pub retryable: bool,
  pub error: ApiError,
}

pub(crate) struct DeliveryReport {
  pub succeeded: Vec<ChannelKind>,
  pub failed: Vec<ChannelFailure>,
}

pub(crate) fn request_error(e: reqwest::Error) -> SendErr {
  let permanent = e.is_builder() || e.is_decode();
  let error = ApiError::new(
    ErrorCode::Provider,
    crate::log_redact::redact_text(&e.without_url().to_string()),
  );
  if permanent {
    SendErr::Permanent(error)
  } else {
    SendErr::Retryable(error)
  }
}

#[derive(Clone)]
pub struct Event {
  /// 例如"定时任务 sign 失败"。
  pub title: String,
  pub body: String,
}

pub(crate) enum Channel {
  Feishu {
    url: String,
    secret: Option<String>,
  },
  Webhook {
    url: String,
    secret: Option<String>,
  },
  Bark {
    url: String,
  },
  Telegram {
    token: String,
    chat_id: String,
    base_url: String,
  },
  Dingtalk {
    url: String,
    secret: Option<String>,
  },
}

impl Channel {
  pub(crate) fn kind(&self) -> ChannelKind {
    match self {
      Self::Feishu { .. } => ChannelKind::Feishu,
      Self::Webhook { .. } => ChannelKind::Webhook,
      Self::Bark { .. } => ChannelKind::Bark,
      Self::Telegram { .. } => ChannelKind::Telegram,
      Self::Dingtalk { .. } => ChannelKind::Dingtalk,
    }
  }
}

async fn load_secrets(
  state: &AppState,
) -> Result<BTreeMap<String, String>, ApiError> {
  state
    .db
    .call_credentials(|c, key| db::secrets(c, key))
    .await
}

fn secret_value(
  secrets: &BTreeMap<String, String>,
  name: &str,
) -> Option<String> {
  secrets
    .get(name)
    .map(|v| v.trim().to_string())
    .filter(|v| !v.is_empty())
}

fn channels_from_secrets(
  secrets: &BTreeMap<String, String>,
  telegram_base: &str,
) -> Vec<Channel> {
  let get = |n: &str| secret_value(secrets, n);
  let mut out = Vec::new();
  if let Some(url) = get(FEISHU_WEBHOOK) {
    out.push(Channel::Feishu {
      url,
      secret: get(FEISHU_SECRET),
    });
  }
  if let Some(url) = get(WEBHOOK_URL) {
    out.push(Channel::Webhook {
      url,
      secret: get(WEBHOOK_SECRET),
    });
  }
  if let Some(url) = get(BARK_URL) {
    out.push(Channel::Bark { url });
  }
  if let (Some(token), Some(chat_id)) =
    (get(TELEGRAM_BOT_TOKEN), get(TELEGRAM_CHAT_ID))
  {
    out.push(Channel::Telegram {
      token,
      chat_id,
      base_url: telegram_base.to_string(),
    });
  }
  if let Some(url) = get(DINGTALK_WEBHOOK) {
    out.push(Channel::Dingtalk {
      url,
      secret: get(DINGTALK_SECRET),
    });
  }
  out
}

async fn channels(
  state: &AppState,
) -> Result<Vec<Channel>, ApiError> {
  let secrets = load_secrets(state).await?;
  Ok(channels_from_secrets(&secrets, TELEGRAM_API_BASE))
}

pub(crate) fn channel_views(
  secrets: &BTreeMap<String, String>,
) -> Vec<NotifyChannelView> {
  let has = |n: &str| secret_value(secrets, n).is_some();
  let mut tg_missing = Vec::new();
  let has_tg_token = has(TELEGRAM_BOT_TOKEN);
  let has_tg_chat = has(TELEGRAM_CHAT_ID);
  if has_tg_token != has_tg_chat {
    if !has_tg_token {
      tg_missing.push(TELEGRAM_BOT_TOKEN.into());
    }
    if !has_tg_chat {
      tg_missing.push(TELEGRAM_CHAT_ID.into());
    }
  }
  vec![
    NotifyChannelView {
      id: "feishu".into(),
      name: "飞书群机器人".into(),
      configured: has(FEISHU_WEBHOOK),
      signed: has(FEISHU_SECRET),
      secrets: vec![FEISHU_WEBHOOK.into(), FEISHU_SECRET.into()],
      missing_secrets: Vec::new(),
    },
    NotifyChannelView {
      id: "webhook".into(),
      name: "通用 Webhook".into(),
      configured: has(WEBHOOK_URL),
      signed: has(WEBHOOK_SECRET),
      secrets: vec![WEBHOOK_URL.into(), WEBHOOK_SECRET.into()],
      missing_secrets: Vec::new(),
    },
    NotifyChannelView {
      id: "bark".into(),
      name: "Bark".into(),
      configured: has(BARK_URL),
      signed: false,
      secrets: vec![BARK_URL.into()],
      missing_secrets: Vec::new(),
    },
    NotifyChannelView {
      id: "telegram".into(),
      name: "Telegram".into(),
      configured: has_tg_token && has_tg_chat,
      signed: false,
      secrets: vec![
        TELEGRAM_BOT_TOKEN.into(),
        TELEGRAM_CHAT_ID.into(),
      ],
      missing_secrets: tg_missing,
    },
    NotifyChannelView {
      id: "dingtalk".into(),
      name: "钉钉群机器人".into(),
      configured: has(DINGTALK_WEBHOOK),
      signed: has(DINGTALK_SECRET),
      secrets: vec![DINGTALK_WEBHOOK.into(), DINGTALK_SECRET.into()],
      missing_secrets: Vec::new(),
    },
  ]
}

/// `GET /api/notify/channels`：列出全部支持的通知渠道及其配置状态。
pub async fn list_channels(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<NotifyChannelView>> {
  auth.require(Perm::Read)?;
  let secrets = load_secrets(&s).await?;
  Ok(Json(channel_views(&secrets)))
}

pub(crate) fn validate_channel_url(
  raw: &str,
) -> Result<reqwest::Url, SendErr> {
  if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
    return Err(SendErr::Permanent(
      ApiError::invalid("通知地址包含非法控制字符")
        .with_hint("重新设置对应通知密钥"),
    ));
  }
  let trimmed = raw.trim();
  let url = reqwest::Url::parse(trimmed).map_err(|_| {
    SendErr::Permanent(
      ApiError::invalid("通知地址格式不对")
        .with_hint("需要以 http:// 或 https:// 开头"),
    )
  })?;
  if !matches!(url.scheme(), "http" | "https")
    || url.host_str().is_none_or(str::is_empty)
  {
    return Err(SendErr::Permanent(
      ApiError::invalid("通知地址只支持 http 或 https")
        .with_hint("检查对应通知密钥中的地址"),
    ));
  }
  Ok(url)
}

pub(crate) fn target_host(url: &reqwest::Url) -> String {
  let host = url.host_str().unwrap_or("");
  match url.port() {
    Some(port) => format!("{}://{host}:{port}", url.scheme()),
    None => format!("{}://{host}", url.scheme()),
  }
}

/// 发给所有已配置的渠道。至少一个渠道成功即返回 `Ok(())`；全败返回首错。
pub async fn send(
  state: &AppState,
  event: &Event,
) -> Result<(), ApiError> {
  let report = send_report(state, event).await?;
  if !report.failed.is_empty() && !report.succeeded.is_empty() {
    for fail in &report.failed {
      tracing::warn!(
        "通知渠道 {} 发送失败：{}",
        fail.channel.as_str(),
        fail.error.message
      );
    }
    return Ok(());
  }
  if let Some(first) = report.failed.into_iter().next() {
    return Err(first.error);
  }
  Ok(())
}

pub(crate) async fn send_report(
  state: &AppState,
  event: &Event,
) -> Result<DeliveryReport, ApiError> {
  deliver_channels(state, event, None, IMMEDIATE_DELAYS, false)
    .await
    .map_err(SendErr::api)
}

pub(crate) fn redact_event(event: &Event) -> Event {
  Event {
    title: crate::log_redact::redact_text(&event.title),
    body: crate::log_redact::redact_text(&event.body),
  }
}

async fn send_channel_once(
  http: &Http,
  ch: &Channel,
  event: &Event,
  is_test: bool,
) -> Result<u16, SendErr> {
  match ch {
    Channel::Feishu { url, secret } => {
      feishu(http, url, secret.as_deref(), event).await
    }
    Channel::Webhook { url, secret } => {
      webhook(http, url, secret.as_deref(), event, is_test)
        .await
        .map(|(status, _)| status)
    }
    Channel::Bark { url } => bark(http, url, event).await,
    Channel::Telegram {
      token,
      chat_id,
      base_url,
    } => telegram(http, base_url, token, chat_id, event).await,
    Channel::Dingtalk { url, secret } => {
      dingtalk(http, url, secret.as_deref(), event).await
    }
  }
}

pub(crate) async fn send_channel_with_retry(
  ch: &Channel,
  event: &Event,
  delays: &[u64],
  is_test: bool,
) -> Result<u16, SendErr> {
  let http = Http::new(TIMEOUT).map_err(request_error)?;
  for delay in delays.iter().copied().map(Some).chain([None]) {
    let result = send_channel_once(&http, ch, event, is_test).await;
    match (result, delay) {
      (Err(SendErr::Retryable(_)), Some(secs)) => {
        tokio::time::sleep(Duration::from_secs(secs)).await;
      }
      (result, _) => return result,
    }
  }
  unreachable!()
}

pub(crate) fn resolve_delivery_targets(
  secrets: &BTreeMap<String, String>,
  rows: &[crate::notify_targets::TargetRow],
  target_ids: &[String],
  only: Option<ChannelKind>,
  telegram_base: &str,
) -> Result<Vec<(String, Channel)>, SendErr> {
  if let Some(kind) = only {
    let global: Vec<(String, Channel)> =
      channels_from_secrets(secrets, telegram_base)
        .into_iter()
        .filter(|ch| ch.kind() == kind)
        .map(|ch| (ch.kind().as_str().to_string(), ch))
        .collect();
    if global.is_empty() {
      return Err(SendErr::Permanent(
        ApiError::not_found(format!(
          "没有配置通知渠道 {}",
          kind.as_str()
        ))
        .with_hint(format!(
          "先设置密钥：wharf secret set {}",
          kind.primary_secret()
        )),
      ));
    }
    return Ok(global);
  }
  let mut resolved = Vec::new();
  if target_ids.is_empty() {
    for ch in channels_from_secrets(secrets, telegram_base) {
      resolved.push((ch.kind().as_str().to_string(), ch));
    }
    for row in rows.iter().filter(|r| r.enabled) {
      if let Some(ch) = crate::notify_targets::load_channel(
        row,
        secrets,
        telegram_base,
      ) {
        resolved.push((format!("target:{}", row.id), ch));
      }
    }
    if resolved.is_empty() {
      return Err(SendErr::Permanent(
        ApiError::not_found("没有配置通知渠道").with_hint(format!(
          "设置任一渠道密钥（例如 {FEISHU_WEBHOOK}、{WEBHOOK_URL}、{BARK_URL}、{TELEGRAM_BOT_TOKEN} 或 {DINGTALK_WEBHOOK}），或添加命名通知对象"
        )),
      ));
    }
    return Ok(resolved);
  }
  let mut seen = std::collections::BTreeSet::new();
  for raw in target_ids {
    let id = raw.trim();
    if id.is_empty() || !seen.insert(id.to_string()) {
      continue;
    }
    if id == crate::notify_targets::DEFAULT_ID {
      for ch in channels_from_secrets(secrets, telegram_base) {
        resolved.push((ch.kind().as_str().to_string(), ch));
      }
    } else if let Some(row) =
      rows.iter().find(|r| r.id == id && r.enabled)
      && let Some(ch) = crate::notify_targets::load_channel(
        row,
        secrets,
        telegram_base,
      )
    {
      resolved.push((format!("target:{}", row.id), ch));
    }
  }
  if resolved.is_empty() {
    return Err(SendErr::Permanent(ApiError::not_found(
      "绑定的通知对象均未启用或未配置",
    )));
  }
  Ok(resolved)
}

pub(crate) async fn deliver_to_targets(
  state: &AppState,
  event: &Event,
  target_ids: &[String],
  only: Option<ChannelKind>,
  delays: &[u64],
  is_test: bool,
) -> Result<DeliveryReport, SendErr> {
  if state.is_safe_mode() {
    return Err(SendErr::Permanent(ApiError::new(
      ErrorCode::Conflict,
      "安全接管模式已暂停外发通知",
    )));
  }
  let (secrets, rows) = state
    .db
    .call_credentials(|c, key| {
      Ok((db::secrets(c, key)?, crate::notify_targets::load_rows(c)?))
    })
    .await
    .map_err(SendErr::Permanent)?;
  let targets = resolve_delivery_targets(
    &secrets,
    &rows,
    target_ids,
    only,
    TELEGRAM_API_BASE,
  )?;
  let event = redact_event(event);
  let mut succeeded = Vec::new();
  let mut failed = Vec::new();
  for (retry_key, ch) in &targets {
    let kind = ch.kind();
    match send_channel_with_retry(ch, &event, delays, is_test).await {
      Ok(_) => succeeded.push(kind),
      Err(err) => failed.push(ChannelFailure {
        channel: kind,
        retry_key: retry_key.clone(),
        retryable: err.retryable(),
        error: err.api(),
      }),
    }
  }
  Ok(DeliveryReport { succeeded, failed })
}

pub(crate) async fn deliver_channels(
  state: &AppState,
  event: &Event,
  only: Option<ChannelKind>,
  delays: &[u64],
  is_test: bool,
) -> Result<DeliveryReport, SendErr> {
  deliver_to_targets(state, event, &[], only, delays, is_test).await
}

#[cfg(test)]
pub(crate) async fn send_with_retry(
  state: &AppState,
  event: &Event,
  delays: &[u64],
) -> Result<(), SendErr> {
  let report =
    deliver_channels(state, event, None, delays, false).await?;
  if let Some(first) = report.failed.into_iter().next() {
    return Err(if first.retryable {
      SendErr::Retryable(first.error)
    } else {
      SendErr::Permanent(first.error)
    });
  }
  Ok(())
}

pub(crate) async fn deliver_tracked_to_targets(
  state: &AppState,
  event: &Event,
  target_ids: &[String],
) -> Result<DeliveryReport, SendErr> {
  deliver_to_targets(
    state,
    event,
    target_ids,
    None,
    IMMEDIATE_DELAYS,
    false,
  )
  .await
}

#[cfg(test)]
pub(crate) fn enqueue(
  c: &rusqlite::Connection,
  history_id: i64,
  event: &Event,
  error: &str,
) -> rusqlite::Result<()> {
  enqueue_channel(c, history_id, None, event, error)
}

pub(crate) fn enqueue_channel(
  c: &rusqlite::Connection,
  history_id: i64,
  channel: Option<&str>,
  event: &Event,
  error: &str,
) -> rusqlite::Result<()> {
  let now = db::now_ms();
  c.execute(
    "INSERT INTO notify_retry (history_id, channel, title, body, next_at, created_at, last_error)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    params![
      history_id,
      channel,
      event.title,
      event.body,
      now + RETRY_DELAYS_MS[0],
      now,
      error
    ],
  )?;
  c.execute(
    "UPDATE alert_history SET skipped = '重试后仍失败：通知队列已满'
     WHERE id IN (SELECT history_id FROM notify_retry ORDER BY id DESC LIMIT -1 OFFSET ?1)",
    [MAX_RETRY_QUEUE],
  )?;
  c.execute(
    "DELETE FROM notify_retry WHERE id IN (
       SELECT id FROM notify_retry ORDER BY id DESC LIMIT -1 OFFSET ?1
     )",
    [MAX_RETRY_QUEUE],
  )?;
  Ok(())
}

pub fn spawn_retry(state: Arc<AppState>) {
  tokio::spawn(async move {
    let mut ticks: u32 = 0;
    loop {
      tokio::time::sleep(Duration::from_secs(15)).await;
      ticks = ticks.wrapping_add(1);
      retry_tick(&state, db::now_ms(), ticks.is_multiple_of(60))
        .await;
    }
  });
}

async fn retry_tick(state: &AppState, now: i64, prune: bool) {
  let Some(_write) = state.core_move.background_write("发送通知")
  else {
    return;
  };
  if !state.is_safe_mode()
    && let Err(e) = retry_at(state, now).await
  {
    tracing::warn!("读取通知重试队列失败：{}", e.message);
  }
  if prune {
    let _ = crate::notify_keys::prune_dedupe(state, now).await;
  }
}

async fn retry_at(
  state: &AppState,
  now: i64,
) -> Result<(), ApiError> {
  let rows = state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT id, history_id, channel, title, body, attempts, created_at, last_error
           FROM notify_retry WHERE next_at <= ?1 OR created_at <= ?2
           ORDER BY next_at, id LIMIT 10",
        )
        .map_err(db::sql_err)?;
      stmt
        .query_map(params![now, now - RETRY_TTL_MS], |r| {
          Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Option<i64>>(1)?,
            r.get::<_, Option<String>>(2)?,
            Event {
              title: r.get(3)?,
              body: r.get(4)?,
            },
            r.get::<_, usize>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, String>(7)?,
          ))
        })
        .map_err(db::sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db::sql_err)
    })
    .await?;
  for (
    id,
    history_id,
    channel,
    event,
    attempts,
    created_at,
    last_error,
  ) in rows
  {
    let (only, retry_targets): (Option<ChannelKind>, Vec<String>) =
      match channel.as_deref() {
        Some(name) => {
          if let Some(tid) = name.strip_prefix("target:") {
            (None, vec![tid.to_string()])
          } else {
            match ChannelKind::parse(name) {
              Ok(kind) => (Some(kind), Vec::new()),
              Err(e) => {
                let skipped =
                  Some(format!("重试后仍失败：{}", e.message));
                state
                  .db
                  .call(move |c| {
                    finish_retry(c, id, history_id, skipped)
                      .map_err(db::sql_err)
                  })
                  .await?;
                continue;
              }
            }
          }
        }
        None => (None, Vec::new()),
      };
    let result = if created_at <= now - RETRY_TTL_MS {
      Err(SendErr::Permanent(ApiError::new(
        ErrorCode::Provider,
        last_error,
      )))
    } else {
      match deliver_to_targets(
        state,
        &event,
        &retry_targets,
        only,
        &[],
        false,
      )
      .await
      {
        Ok(report) => {
          if let Some(first) = report.failed.into_iter().next() {
            Err(if first.retryable {
              SendErr::Retryable(first.error)
            } else {
              SendErr::Permanent(first.error)
            })
          } else {
            Ok(())
          }
        }
        Err(e) => Err(e),
      }
    };
    if let Err(SendErr::Retryable(e)) = &result
      && let Some(delay) = RETRY_DELAYS_MS.get(attempts + 1)
    {
      let (delay, error) = (*delay, e.message.clone());
      let next = db::now_ms() + delay;
      state
        .db
        .call(move |c| {
          c.execute(
            "UPDATE notify_retry SET attempts = attempts + 1, next_at = ?2, last_error = ?3 WHERE id = ?1",
            params![id, next, error],
          )
          .map_err(db::sql_err)?;
          Ok(())
        })
        .await?;
      continue;
    }
    let skipped = result.err().map(|e| {
      let error = e.api().message;
      tracing::warn!("通知重试结束：{error}");
      format!("重试后仍失败：{error}")
    });
    state
      .db
      .call(move |c| {
        finish_retry(c, id, history_id, skipped).map_err(db::sql_err)
      })
      .await?;
  }
  Ok(())
}

fn finish_retry(
  c: &rusqlite::Connection,
  id: i64,
  history_id: Option<i64>,
  skipped: Option<String>,
) -> rusqlite::Result<()> {
  let tx = c.unchecked_transaction()?;
  let deleted =
    tx.execute("DELETE FROM notify_retry WHERE id = ?1", [id])?;
  let remaining: i64 = match history_id {
    Some(hid) => tx.query_row(
      "SELECT COUNT(*) FROM notify_retry WHERE history_id = ?1",
      [hid],
      |r| r.get(0),
    )?,
    None => 0,
  };
  if skipped.is_some() {
    if deleted > 0 {
      tx.execute(
        "UPDATE alert_history SET skipped = ?1 WHERE id = ?2",
        params![skipped, history_id],
      )?;
    }
  } else if remaining == 0 {
    tx.execute(
      "UPDATE alert_history SET skipped = NULL
       WHERE id = ?1
         AND (skipped IS NULL
           OR skipped = '重试中'
           OR skipped LIKE '发送失败（重试中）：%'
           OR skipped = '重试后仍失败：通知队列已满')",
      params![history_id],
    )?;
  }
  tx.commit()
}

/// 记下 `key` 这次的结果（存在设置 `notify.state.<key>`），返回状态是不是变了。
/// 第一次就成功不算变化；读写失败也不算。
pub async fn transition(
  state: &AppState,
  key: &str,
  ok: bool,
) -> bool {
  if state.is_safe_mode() {
    return false;
  }
  let key = key.to_string();
  state
    .db
    .call(move |c| {
      transition_row(c, &format!("notify.state.{key}"), ok)
    })
    .await
    .unwrap_or(false)
}

pub(crate) fn transition_row(
  c: &rusqlite::Connection,
  setting: &str,
  ok: bool,
) -> Result<bool, ApiError> {
  let now = if ok { "ok" } else { "fail" };
  let prev = db::setting(c, setting)?;
  db::set_setting(c, setting, Some(now))?;
  Ok(prev.as_deref().map_or(!ok, |prev| prev != now))
}

/// 发出去，失败只记日志；返回没发出去的原因。
pub async fn deliver(
  state: &AppState,
  event: &Event,
) -> Option<String> {
  match send(state, event).await {
    Ok(()) => None,
    Err(e) if e.code == ErrorCode::NotFound => {
      tracing::debug!("没有通知渠道，跳过：{}", e.message);
      Some("没有配置通知渠道".into())
    }
    Err(e) => {
      tracing::warn!("发送通知失败：{}", e.message);
      Some(format!("发送失败：{}", e.message))
    }
  }
}

/// `POST /api/notify/test`：发一条测试消息，可指定单个渠道。
pub async fn test(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  body: Option<Json<NotifyTestRequest>>,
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
  let only = body
    .and_then(|Json(req)| req.channel)
    .map(|raw| ChannelKind::parse(&raw))
    .transpose()?;
  let mut targets = channels(&s).await?;
  if let Some(kind) = only {
    targets.retain(|ch| ch.kind() == kind);
    if targets.is_empty() {
      return Err(
        ApiError::not_found(format!(
          "没有配置通知渠道 {}",
          kind.as_str()
        ))
        .with_hint(format!(
          "先设置密钥：wharf secret set {}",
          kind.primary_secret()
        ))
        .into(),
      );
    }
  }
  if targets.is_empty() {
    return Err(
      ApiError::not_found("没有配置通知渠道")
        .with_hint(format!(
          "设置任一渠道密钥，例如 {FEISHU_WEBHOOK}、{WEBHOOK_URL}、{BARK_URL}、{TELEGRAM_BOT_TOKEN} 或 {DINGTALK_WEBHOOK}"
        ))
        .into(),
    );
  }
  let event = Event {
    title: "测试消息".into(),
    body: "通知渠道配置正确。".into(),
  };
  let mut outcomes = Vec::with_capacity(targets.len());
  for ch in &targets {
    let start = Instant::now();
    let res = send_channel_with_retry(ch, &event, &[1], true).await;
    let duration_ms = start.elapsed().as_millis() as u64;
    match res {
      Ok(status) => outcomes.push(ChannelTestOutcome {
        channel: ch.kind().as_str().into(),
        ok: true,
        status: Some(status),
        duration_ms,
        error: None,
      }),
      Err(err) => outcomes.push(ChannelTestOutcome {
        channel: ch.kind().as_str().into(),
        ok: false,
        status: None,
        duration_ms,
        error: Some(err.api().message),
      }),
    }
  }
  let ok = outcomes.iter().all(|o| o.ok);
  Ok(Json(NotifyTestResult {
    ok,
    channels: outcomes,
  }))
}

/// `POST /api/webhooks/test`：出站通知 Webhook 定向自测与 `--dry-run` 签名预览。
pub async fn test_webhook(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  body: Option<Json<WebhookTestRequest>>,
) -> ApiResult<WebhookTestResult> {
  auth.require(Perm::Admin)?;
  let req = body.map(|Json(v)| v).unwrap_or_default();
  if let Some(sub) = req
    .subscription
    .as_deref()
    .map(str::trim)
    .filter(|v| !v.is_empty())
  {
    return Ok(Json(
      crate::events::test_subscription(&s, sub, &req).await?,
    ));
  }
  if !req.dry_run && s.is_safe_mode() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "安全接管模式已暂停外发通知",
      )
      .into(),
    );
  }
  let secrets = load_secrets(&s).await?;
  let Some(raw_url) = secret_value(&secrets, WEBHOOK_URL) else {
    return Err(
      ApiError::not_found("没有配置通用 Webhook 渠道")
        .with_hint(format!(
          "先设置密钥：wharf secret set {WEBHOOK_URL}"
        ))
        .into(),
    );
  };
  let url = validate_channel_url(&raw_url).map_err(SendErr::api)?;
  let host = target_host(&url);
  let secret = secret_value(&secrets, WEBHOOK_SECRET);
  let event = redact_event(&Event {
    title: req
      .title
      .filter(|t| !t.trim().is_empty())
      .unwrap_or_else(|| "Webhook 测试事件".into()),
    body: req.body.filter(|b| !b.trim().is_empty()).unwrap_or_else(
      || "来自 Wharf 的出站 Webhook 自测消息。".into(),
    ),
  });
  let ts = chrono::Utc::now().timestamp();
  let (payload, raw_body, headers) =
    build_webhook_request(&event, ts, secret.as_deref(), true);
  if req.dry_run {
    return Ok(Json(WebhookTestResult {
      ok: true,
      dry_run: true,
      signed: secret.is_some(),
      target_host: host,
      status: None,
      duration_ms: 0,
      headers,
      payload,
      response_preview: None,
      error: None,
    }));
  }
  let start = Instant::now();
  let http = Http::new(TIMEOUT)
    .map_err(request_error)
    .map_err(SendErr::api)?;
  let outcome =
    send_webhook_raw(&http, url.as_str(), &raw_body, &headers).await;
  let duration_ms = start.elapsed().as_millis() as u64;
  let result = match outcome {
    Ok((status, preview)) => WebhookTestResult {
      ok: true,
      dry_run: false,
      signed: secret.is_some(),
      target_host: host,
      status: Some(status),
      duration_ms,
      headers,
      payload,
      response_preview: (!preview.is_empty()).then_some(preview),
      error: None,
    },
    Err((status, preview, err)) => WebhookTestResult {
      ok: false,
      dry_run: false,
      signed: secret.is_some(),
      target_host: host,
      status,
      duration_ms,
      headers,
      payload,
      response_preview: preview.filter(|p| !p.is_empty()),
      error: Some(err.api().message),
    },
  };
  Ok(Json(result))
}

async fn read_limited(
  resp: &mut reqwest::Response,
  max: usize,
) -> Result<Vec<u8>, SendErr> {
  let mut bytes = Vec::new();
  while bytes.len() < max {
    let Some(chunk) = resp.chunk().await.map_err(request_error)?
    else {
      break;
    };
    let remaining = max - bytes.len();
    bytes.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
  }
  Ok(bytes)
}

fn classify_status(
  status: reqwest::StatusCode,
  err: ApiError,
) -> SendErr {
  if status.is_server_error()
    || status == reqwest::StatusCode::TOO_MANY_REQUESTS
  {
    SendErr::Retryable(err)
  } else {
    SendErr::Permanent(err)
  }
}

fn short_redacted(raw: &str, max_chars: usize) -> String {
  crate::log_redact::redact_text(raw.trim())
    .chars()
    .take(max_chars)
    .collect()
}

async fn feishu(
  http: &Http,
  url: &str,
  secret: Option<&str>,
  event: &Event,
) -> Result<u16, SendErr> {
  let url = validate_channel_url(url)?;
  let text = format!("【Wharf】{}\n{}", event.title, event.body);
  let mut body = serde_json::json!({
    "msg_type": "text",
    "content": { "text": text },
  });
  if let Some(secret) = secret {
    let ts = chrono::Utc::now().timestamp();
    body["timestamp"] = ts.to_string().into();
    body["sign"] = feishu_sign(ts, secret).into();
  }
  let mut resp = http
    .send(|client| client.post(url.as_str()).json(&body))
    .await
    .map_err(request_error)?;
  let status = resp.status();
  let bytes = read_limited(&mut resp, MAX_REPLY_BYTES).await?;
  feishu_reply(status, &String::from_utf8_lossy(&bytes))
    .map(|()| status.as_u16())
    .map_err(|e| classify_status(status, e))
}

fn feishu_reply(
  status: reqwest::StatusCode,
  raw: &str,
) -> Result<(), ApiError> {
  let v: serde_json::Value =
    serde_json::from_str(raw).unwrap_or_default();
  let code = v["code"]
    .as_i64()
    .or(v["StatusCode"].as_i64())
    .unwrap_or(-1);
  if !status.is_success() || code != 0 {
    return Err(
      ApiError::new(
        ErrorCode::Provider,
        format!(
          "飞书返回 {status}：{}",
          crate::log_redact::redact_text(
            v["msg"]
              .as_str()
              .filter(|s| !s.is_empty())
              .unwrap_or(raw)
          )
          .chars()
          .take(200)
          .collect::<String>()
        ),
      )
      .with_hint(
        "检查 Webhook 地址；机器人开了签名校验时要设签名密钥",
      ),
    );
  }
  Ok(())
}

fn build_webhook_request(
  event: &Event,
  ts: i64,
  secret: Option<&str>,
  is_test: bool,
) -> (serde_json::Value, Vec<u8>, BTreeMap<String, String>) {
  let payload = serde_json::json!({
    "source": "wharf",
    "event": if is_test { "test" } else { "notification" },
    "title": event.title,
    "body": event.body,
    "timestamp": ts,
    "test": is_test,
  });
  let raw = serde_json::to_vec(&payload).unwrap_or_default();
  let mut headers = BTreeMap::from([(
    "Content-Type".to_string(),
    "application/json".to_string(),
  )]);
  if let Some(secret) = secret {
    headers.insert("X-Wharf-Timestamp".into(), ts.to_string());
    headers.insert(
      "X-Wharf-Signature".into(),
      webhook_sign(ts, &raw, secret),
    );
  }
  (payload, raw, headers)
}

pub(crate) type WebhookRawErr =
  (Option<u16>, Option<String>, SendErr);

pub(crate) async fn send_webhook_raw(
  http: &Http,
  url: &str,
  raw_body: &[u8],
  headers: &BTreeMap<String, String>,
) -> Result<(u16, String), WebhookRawErr> {
  let mut resp = http
    .send(|client| {
      let mut req = client
        .post(url)
        .header(
          "User-Agent",
          format!("wharf/{}", wharf_api_types::VERSION),
        )
        .body(raw_body.to_vec());
      for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
      }
      req
    })
    .await
    .map_err(|e| (None, None, request_error(e)))?;
  let status = resp.status();
  let bytes = read_limited(&mut resp, MAX_REPLY_BYTES)
    .await
    .map_err(|e| (Some(status.as_u16()), None, e))?;
  let text = String::from_utf8_lossy(&bytes);
  let preview = short_redacted(&text, MAX_PREVIEW_BYTES);
  if status.is_success() {
    Ok((status.as_u16(), preview))
  } else {
    let err = ApiError::new(
      ErrorCode::Provider,
      format!(
        "Webhook 返回 {status}：{}",
        short_redacted(&text, 200)
      ),
    )
    .with_hint("检查 NOTIFY_WEBHOOK_URL 和接收端验签配置");
    Err((
      Some(status.as_u16()),
      Some(preview),
      classify_status(status, err),
    ))
  }
}

async fn webhook(
  http: &Http,
  url: &str,
  secret: Option<&str>,
  event: &Event,
  is_test: bool,
) -> Result<(u16, String), SendErr> {
  let url = validate_channel_url(url)?;
  let ts = chrono::Utc::now().timestamp();
  let (_, raw, headers) =
    build_webhook_request(event, ts, secret, is_test);
  send_webhook_raw(http, url.as_str(), &raw, &headers)
    .await
    .map_err(|(_, _, e)| e)
}

async fn bark(
  http: &Http,
  url: &str,
  event: &Event,
) -> Result<u16, SendErr> {
  let url = validate_channel_url(url)?;
  let endpoint = url.as_str().trim_end_matches('/');
  let body = serde_json::json!({
    "title": format!("【Wharf】{}", event.title),
    "body": event.body,
    "group": "Wharf",
  });
  let mut resp = http
    .send(|client| client.post(endpoint).json(&body))
    .await
    .map_err(request_error)?;
  let status = resp.status();
  let bytes = read_limited(&mut resp, MAX_REPLY_BYTES).await?;
  let raw = String::from_utf8_lossy(&bytes);
  let v: serde_json::Value =
    serde_json::from_str(&raw).unwrap_or_default();
  let code_ok = v
    .get("code")
    .and_then(|c| c.as_i64())
    .is_none_or(|c| c == 200);
  if !status.is_success() || !code_ok {
    let msg = v["message"]
      .as_str()
      .filter(|s| !s.is_empty())
      .unwrap_or(&raw);
    return Err(classify_status(
      status,
      ApiError::new(
        ErrorCode::Provider,
        format!("Bark 返回 {status}：{}", short_redacted(msg, 200)),
      )
      .with_hint(
        "检查 NOTIFY_BARK_URL（应为含设备 key 的完整推送地址）",
      ),
    ));
  }
  Ok(status.as_u16())
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
  if text.chars().count() <= max_chars {
    return text.to_string();
  }
  let keep = max_chars.saturating_sub(8);
  let mut out: String = text.chars().take(keep).collect();
  out.push_str("\n…（已截断）");
  out
}

async fn telegram(
  http: &Http,
  base_url: &str,
  token: &str,
  chat_id: &str,
  event: &Event,
) -> Result<u16, SendErr> {
  let base = validate_channel_url(base_url)?;
  let endpoint = format!(
    "{}/bot{}/sendMessage",
    base.as_str().trim_end_matches('/'),
    token.trim()
  );
  let text = truncate_chars(
    &format!("【Wharf】{}\n{}", event.title, event.body),
    TELEGRAM_MAX_CHARS,
  );
  let body = serde_json::json!({
    "chat_id": chat_id,
    "text": text,
    "disable_web_page_preview": true,
  });
  let mut resp = http
    .send(|client| client.post(&endpoint).json(&body))
    .await
    .map_err(request_error)?;
  let status = resp.status();
  let bytes = read_limited(&mut resp, MAX_REPLY_BYTES).await?;
  let raw = String::from_utf8_lossy(&bytes);
  let v: serde_json::Value =
    serde_json::from_str(&raw).unwrap_or_default();
  if !status.is_success() || v["ok"].as_bool() != Some(true) {
    let desc = v["description"]
      .as_str()
      .filter(|s| !s.is_empty())
      .unwrap_or(&raw);
    return Err(classify_status(
      status,
      ApiError::new(
        ErrorCode::Provider,
        format!(
          "Telegram 返回 {status}：{}",
          short_redacted(desc, 200)
        ),
      )
      .with_hint(
        "检查 NOTIFY_TELEGRAM_BOT_TOKEN 和 NOTIFY_TELEGRAM_CHAT_ID，国内机可配 egress api 走海外出口",
      ),
    ));
  }
  Ok(status.as_u16())
}

async fn dingtalk(
  http: &Http,
  url: &str,
  secret: Option<&str>,
  event: &Event,
) -> Result<u16, SendErr> {
  let parsed = validate_channel_url(url)?;
  let endpoint = match secret {
    Some(secret) => {
      let ts_ms = chrono::Utc::now().timestamp_millis();
      let sign = dingtalk_sign(ts_ms, secret);
      let sep = if parsed.as_str().contains('?') {
        '&'
      } else {
        '?'
      };
      format!("{}{sep}timestamp={ts_ms}&sign={sign}", parsed.as_str())
    }
    None => parsed.into(),
  };
  let body = serde_json::json!({
    "msgtype": "text",
    "text": {
      "content": format!("【Wharf】{}\n{}", event.title, event.body)
    },
  });
  let mut resp = http
    .send(|client| client.post(&endpoint).json(&body))
    .await
    .map_err(request_error)?;
  let status = resp.status();
  let bytes = read_limited(&mut resp, MAX_REPLY_BYTES).await?;
  let raw = String::from_utf8_lossy(&bytes);
  let v: serde_json::Value =
    serde_json::from_str(&raw).unwrap_or_default();
  if !status.is_success() || v["errcode"].as_i64() != Some(0) {
    let msg = v["errmsg"]
      .as_str()
      .filter(|s| !s.is_empty())
      .unwrap_or(&raw);
    return Err(classify_status(
      status,
      ApiError::new(
        ErrorCode::Provider,
        format!("钉钉返回 {status}：{}", short_redacted(msg, 200)),
      )
      .with_hint("检查 NOTIFY_DINGTALK_WEBHOOK 和签名密钥 NOTIFY_DINGTALK_SECRET"),
    ));
  }
  Ok(status.as_u16())
}

/// 飞书签名：以 `timestamp + "\n" + 密钥` 为 key，对空串做 HMAC-SHA256，再 base64。
fn feishu_sign(ts: i64, secret: &str) -> String {
  let key = format!("{ts}\n{secret}");
  base64::engine::general_purpose::STANDARD
    .encode(hmac_sha256(key.as_bytes(), b""))
}

/// 通用 Webhook 签名：`sha256=<hex(HMAC-SHA256(secret, "{ts}.{raw_body}"))>`。
pub(crate) fn webhook_sign(
  ts: i64,
  raw_body: &[u8],
  secret: &str,
) -> String {
  let mut msg = Vec::with_capacity(24 + raw_body.len());
  msg.extend_from_slice(ts.to_string().as_bytes());
  msg.push(b'.');
  msg.extend_from_slice(raw_body);
  format!(
    "sha256={}",
    hex::encode(hmac_sha256(secret.as_bytes(), &msg))
  )
}

/// 钉钉签名：以 `secret` 为 key，对 `"{ts_ms}\n{secret}"` 做 HMAC-SHA256 → base64 → URL 编码。
fn dingtalk_sign(ts_ms: i64, secret: &str) -> String {
  let msg = format!("{ts_ms}\n{secret}");
  let b64 = base64::engine::general_purpose::STANDARD
    .encode(hmac_sha256(secret.as_bytes(), msg.as_bytes()));
  urlencoding::encode(&b64).into_owned()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
  const BLOCK: usize = 64;
  let mut k = [0u8; BLOCK];
  if key.len() > BLOCK {
    k[..32].copy_from_slice(&Sha256::digest(key));
  } else {
    k[..key.len()].copy_from_slice(key);
  }
  let pad = |b: u8| k.map(|x| x ^ b);
  let inner = Sha256::new()
    .chain_update(pad(0x36))
    .chain_update(msg)
    .finalize();
  Sha256::new()
    .chain_update(pad(0x5c))
    .chain_update(inner)
    .finalize()
    .into()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn hmac_matches_rfc4231() {
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let hex: String =
      mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
      hex,
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
  }
}

#[test]
fn feishu_keeps_only_first_200_chars_of_html_error() {
  let html = format!("<html>{}尾</html>", "字".repeat(200));
  let error = feishu_reply(reqwest::StatusCode::BAD_GATEWAY, &html)
    .unwrap_err();
  assert!(
    error
      .message
      .ends_with(&format!("<html>{}", "字".repeat(194)))
  );
  assert!(!error.message.contains('尾'));
}

#[tokio::test]
async fn notify_retries_transient_error_and_enqueues_on_exhaustion() {
  use axum::{Json, Router, http::StatusCode, routing::post};
  use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

  let requests = Arc::new(AtomicUsize::new(0));
  let hits = requests.clone();
  let previous_ts = Arc::new(AtomicI64::new(0));
  let app = Router::new().route(
    "/",
    post(move |Json(body): Json<serde_json::Value>| {
      let ts =
        body["timestamp"].as_str().unwrap().parse::<i64>().unwrap();
      assert_eq!(
        body["sign"].as_str(),
        Some(feishu_sign(ts, "fixture-signature-key").as_str())
      );
      let previous = previous_ts.swap(ts, Ordering::Relaxed);
      let n = hits.fetch_add(1, Ordering::Relaxed);
      if n < 3 {
        assert!(ts > previous);
      }
      async move {
        match n {
          2 | 7 => {
            (StatusCode::OK, Json(serde_json::json!({"code":0})))
          }
          3 => {
            (StatusCode::OK, Json(serde_json::json!({"code":19021})))
          }
          _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({})),
          ),
        }
      }
    }),
  );
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("http://{}", listener.local_addr().unwrap());
  let server =
    tokio::spawn(
      async move { axum::serve(listener, app).await.unwrap() },
    );
  let state = crate::rules::tests::test_state();
  state
    .db
    .call_credentials(move |c, key| {
      key.put_secret(c, FEISHU_WEBHOOK, &url, db::now_ms(), false)?;
      key.put_secret(
        c,
        FEISHU_SECRET,
        "fixture-signature-key",
        db::now_ms(),
        false,
      )
    })
    .await
    .unwrap();
  let event = Event {
    title: "故障".into(),
    body: "测试".into(),
  };
  assert!(
    send_with_retry(&state, &event, IMMEDIATE_DELAYS)
      .await
      .is_ok()
  );
  assert!(matches!(
    send_with_retry(&state, &event, &[0, 0]).await,
    Err(SendErr::Permanent(_))
  ));
  let Err(SendErr::Retryable(error)) =
    send_with_retry(&state, &event, &[0, 0]).await
  else {
    panic!("瞬态错误应入队");
  };
  state.db.call(move |c| {
    c.execute("INSERT INTO alert_history(at, source, title, ok, skipped) VALUES (?1, 'task', '故障', 0, '重试中')", [db::now_ms()]).map_err(db::sql_err)?;
    enqueue(c, c.last_insert_rowid(), &event, &error.message).map_err(db::sql_err)
  }).await.unwrap();
  retry_at(&state, db::now_ms() + 30_001).await.unwrap();
  assert_eq!(requests.load(Ordering::Relaxed), 8);
  state.db.call(|c| {
    let result: (i64, Option<String>) = c.query_row(
      "SELECT (SELECT COUNT(*) FROM notify_retry), skipped FROM alert_history", [],
      |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(db::sql_err)?;
    assert_eq!(result, (0, None));
    Ok(())
  }).await.unwrap();
  server.abort();
}

#[tokio::test]
async fn successful_retry_clears_history_after_queue_eviction() {
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    let event = Event { title: "故障".into(), body: String::new() };
    let mut first = None;
    for _ in 0..=MAX_RETRY_QUEUE {
      c.execute("INSERT INTO alert_history (at, source, title, ok, skipped) VALUES (0, 'task', '故障', 0, '重试中')", []).map_err(db::sql_err)?;
      let history_id = c.last_insert_rowid();
      enqueue(c, history_id, &event, "连接超时").map_err(db::sql_err)?;
      first.get_or_insert((c.last_insert_rowid(), history_id));
    }
    let (id, history_id) = first.unwrap();
    let skipped = || c.query_row("SELECT skipped FROM alert_history WHERE id = ?1", [history_id], |r| r.get::<_, Option<String>>(0)).map_err(db::sql_err);
    assert_eq!(skipped()?.as_deref(), Some("重试后仍失败：通知队列已满"));
    finish_retry(c, id, Some(history_id), None).map_err(db::sql_err)?;
    assert_eq!(skipped()?, None);
    Ok(())
  }).await.unwrap();
}

#[test]
fn webhook_and_dingtalk_signatures_match_reference() {
  let sig = webhook_sign(1_700_000_000, br#"{"ok":true}"#, "s3cr3t");
  assert!(sig.starts_with("sha256="));
  assert_eq!(sig.len(), 7 + 64);
  let expected =
    hex::encode(hmac_sha256(b"s3cr3t", br#"1700000000.{"ok":true}"#));
  assert_eq!(sig, format!("sha256={expected}"));

  let dt = dingtalk_sign(1_700_000_000_000, "SEC_test");
  let expected_b64 = base64::engine::general_purpose::STANDARD
    .encode(hmac_sha256(b"SEC_test", b"1700000000000\nSEC_test"));
  assert_eq!(dt, urlencoding::encode(&expected_b64));

  let long = "汉".repeat(5000);
  let clipped = truncate_chars(&long, TELEGRAM_MAX_CHARS);
  assert!(clipped.chars().count() <= TELEGRAM_MAX_CHARS);
  assert!(clipped.ends_with("（已截断）"));

  assert!(validate_channel_url("ftp://example.com").is_err());
  assert!(
    validate_channel_url("https://example.com/hook\n").is_err()
  );
  assert!(validate_channel_url("https://example.com/hook").is_ok());
}

#[tokio::test]
async fn multi_channel_delivery_isolates_failure_and_retries_only_failed_channel()
 {
  use axum::{
    Json, Router,
    body::Bytes,
    extract::Query,
    http::{HeaderMap, StatusCode},
    routing::post,
  };
  use std::sync::atomic::{AtomicUsize, Ordering};

  let webhook_hits = Arc::new(AtomicUsize::new(0));
  let bark_hits = Arc::new(AtomicUsize::new(0));
  let dingtalk_hits = Arc::new(AtomicUsize::new(0));

  let wh = webhook_hits.clone();
  let bk = bark_hits.clone();
  let dt = dingtalk_hits.clone();
  let app = Router::new()
    .route(
      "/webhook",
      post(move |headers: HeaderMap, body: Bytes| {
        let ts: i64 = headers
          .get("x-wharf-timestamp")
          .unwrap()
          .to_str()
          .unwrap()
          .parse()
          .unwrap();
        let got =
          headers.get("x-wharf-signature").unwrap().to_str().unwrap();
        assert_eq!(got, webhook_sign(ts, &body, "wh-secret"));
        let n = wh.fetch_add(1, Ordering::Relaxed);
        async move {
          if n == 0 {
            (StatusCode::SERVICE_UNAVAILABLE, "busy")
          } else {
            (StatusCode::OK, "accepted")
          }
        }
      }),
    )
    .route(
      "/bark/devkey",
      post(move |Json(body): Json<serde_json::Value>| {
        assert_eq!(body["group"], "Wharf");
        bk.fetch_add(1, Ordering::Relaxed);
        async {
          (StatusCode::OK, Json(serde_json::json!({"code": 200})))
        }
      }),
    )
    .route(
      "/dingtalk",
      post(
        move |Query(q): Query<BTreeMap<String, String>>,
              Json(body): Json<serde_json::Value>| {
          let ts_ms: i64 = q["timestamp"].parse().unwrap();
          let expected = base64::engine::general_purpose::STANDARD
            .encode(hmac_sha256(
              b"dt-secret",
              format!("{ts_ms}\ndt-secret").as_bytes(),
            ));
          assert_eq!(q["sign"], expected);
          assert_eq!(body["msgtype"], "text");
          dt.fetch_add(1, Ordering::Relaxed);
          async {
            (
              StatusCode::OK,
              Json(serde_json::json!({"errcode": 0, "errmsg": "ok"})),
            )
          }
        },
      ),
    );
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let base = format!("http://{}", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    axum::serve(listener, app).await.unwrap();
  });

  let state = crate::rules::tests::test_state();
  let wh_url = format!("{base}/webhook");
  let bk_url = format!("{base}/bark/devkey");
  let dt_url = format!("{base}/dingtalk");
  state
    .db
    .call_credentials(move |c, key| {
      let now = db::now_ms();
      key.put_secret(c, WEBHOOK_URL, &wh_url, now, false)?;
      key.put_secret(c, WEBHOOK_SECRET, "wh-secret", now, false)?;
      key.put_secret(c, BARK_URL, &bk_url, now, false)?;
      key.put_secret(c, DINGTALK_WEBHOOK, &dt_url, now, false)?;
      key.put_secret(c, DINGTALK_SECRET, "dt-secret", now, false)
    })
    .await
    .unwrap();

  let event = Event {
    title: "节点告警".into(),
    body: "内存偏高".into(),
  };
  let report = deliver_channels(&state, &event, None, &[], false)
    .await
    .unwrap();
  assert_eq!(report.succeeded.len(), 2);
  assert_eq!(report.failed.len(), 1);
  assert_eq!(report.failed[0].channel, ChannelKind::Webhook);
  assert!(report.failed[0].retryable);

  let err_msg = report.failed[0].error.message.clone();
  let ev_copy = event.clone();
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO alert_history (at, source, title, ok, skipped)
         VALUES (?1, 'task', '节点告警', 0, '重试中')",
        [db::now_ms()],
      )
      .map_err(db::sql_err)?;
      let hid = c.last_insert_rowid();
      enqueue_channel(c, hid, Some("webhook"), &ev_copy, &err_msg)
        .map_err(db::sql_err)
    })
    .await
    .unwrap();

  retry_at(&state, db::now_ms() + 30_001).await.unwrap();
  assert_eq!(webhook_hits.load(Ordering::Relaxed), 2);
  assert_eq!(bark_hits.load(Ordering::Relaxed), 1);
  assert_eq!(dingtalk_hits.load(Ordering::Relaxed), 1);
  state
    .db
    .call(|c| {
      let row: (i64, Option<String>) = c
        .query_row(
          "SELECT (SELECT COUNT(*) FROM notify_retry), skipped FROM alert_history",
          [],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(db::sql_err)?;
      assert_eq!(row, (0, None));
      Ok(())
    })
    .await
    .unwrap();
  server.abort();
}

#[tokio::test]
async fn telegram_channel_posts_to_bot_endpoint_and_truncates_long_text()
 {
  use axum::{Json, Router, http::StatusCode, routing::post};
  use std::sync::atomic::{AtomicUsize, Ordering};

  let hits = Arc::new(AtomicUsize::new(0));
  let h = hits.clone();
  let app = Router::new().route(
    "/bot12345:token/sendMessage",
    post(move |Json(body): Json<serde_json::Value>| {
      assert_eq!(body["chat_id"], "-100999");
      assert_eq!(body["disable_web_page_preview"], true);
      let text = body["text"].as_str().unwrap();
      assert!(text.chars().count() <= TELEGRAM_MAX_CHARS);
      assert!(text.ends_with("（已截断）"));
      h.fetch_add(1, Ordering::Relaxed);
      async {
        (StatusCode::OK, Json(serde_json::json!({"ok": true})))
      }
    }),
  );
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let base = format!("http://{}", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    axum::serve(listener, app).await.unwrap();
  });

  let http = Http::new(TIMEOUT).unwrap();
  let event = Event {
    title: "超长消息".into(),
    body: "长".repeat(5000),
  };
  let status =
    telegram(&http, &base, "12345:token", "-100999", &event)
      .await
      .unwrap();
  assert_eq!(status, 200);
  assert_eq!(hits.load(Ordering::Relaxed), 1);
  server.abort();
}

#[tokio::test]
async fn test_webhook_supports_dry_run_and_live_delivery() {
  use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, StatusCode},
    routing::post,
  };
  use std::collections::BTreeSet;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let hits = Arc::new(AtomicUsize::new(0));
  let h = hits.clone();
  let app = Router::new().route(
    "/hook",
    post(move |headers: HeaderMap, body: Bytes| {
      let ts: i64 = headers
        .get("x-wharf-timestamp")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
      let got =
        headers.get("x-wharf-signature").unwrap().to_str().unwrap();
      assert_eq!(got, webhook_sign(ts, &body, "signing-key"));
      h.fetch_add(1, Ordering::Relaxed);
      async { (StatusCode::ACCEPTED, "queued ok") }
    }),
  );
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let url = format!("http://{}/hook", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    axum::serve(listener, app).await.unwrap();
  });

  let state = crate::rules::tests::test_state();
  state
    .db
    .call_credentials(move |c, key| {
      let now = db::now_ms();
      key.put_secret(c, WEBHOOK_URL, &url, now, false)?;
      key.put_secret(c, WEBHOOK_SECRET, "signing-key", now, false)
    })
    .await
    .unwrap();

  let admin = || Auth {
    name: "admin".into(),
    perms: BTreeSet::from([Perm::Admin]),
    expires_at: None,
    allowed_from: Vec::new(),
    services: None,
    human: true,
  };

  let Json(dry) = test_webhook(
    State(state.clone()),
    admin(),
    Some(Json(WebhookTestRequest {
      dry_run: true,
      title: Some("联调".into()),
      body: Some("预览正文".into()),
      ..Default::default()
    })),
  )
  .await
  .unwrap();
  assert!(dry.ok && dry.dry_run && dry.signed);
  assert!(dry.status.is_none());
  assert!(dry.headers.contains_key("X-Wharf-Signature"));
  assert_eq!(dry.payload["event"], "test");
  assert_eq!(dry.payload["test"], true);
  assert_eq!(hits.load(Ordering::Relaxed), 0);

  let Json(live) = test_webhook(
    State(state.clone()),
    admin(),
    Some(Json(WebhookTestRequest {
      dry_run: false,
      title: Some("联调".into()),
      body: Some("实发正文".into()),
      ..Default::default()
    })),
  )
  .await
  .unwrap();
  assert!(live.ok && !live.dry_run && live.signed);
  assert_eq!(live.status, Some(202));
  assert_eq!(live.response_preview.as_deref(), Some("queued ok"));
  assert_eq!(hits.load(Ordering::Relaxed), 1);
  server.abort();
}

#[tokio::test]
async fn retry_tick_skips_when_core_move_is_frozen() {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("core.db");
  let database = db::Db::open(&path).unwrap();
  database
    .call(|c| {
      db::set_setting(c, "core_move.fence", Some("move"))?;
      c.execute(
        "INSERT INTO notify_retry (history_id, channel, title, body, next_at, created_at, last_error)
         VALUES (NULL, 'webhook', 't', 'b', 0, 1000, 'err')",
        [],
      )
      .map_err(db::sql_err)?;
      c.execute(
        "INSERT INTO notify_dedupe (key_name, dedupe_key, expires_at, suppressed_count)
         VALUES ('k', 'd', 500, 0)",
        [],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  drop(database);

  let mut state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut state).unwrap();
  s.db = db::Db::open(&path).unwrap();
  s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
    &s.db, &s.locks, None, None, None,
  )
  .await
  .unwrap();
  assert!(state.core_move.frozen());

  retry_tick(&state, 2_000, true).await;
  state
    .db
    .call(|c| {
      let retries: i64 = c
        .query_row("SELECT COUNT(*) FROM notify_retry", [], |r| {
          r.get(0)
        })
        .map_err(db::sql_err)?;
      let dedupes: i64 = c
        .query_row("SELECT COUNT(*) FROM notify_dedupe", [], |r| {
          r.get(0)
        })
        .map_err(db::sql_err)?;
      assert_eq!((retries, dedupes), (1, 1));
      Ok(())
    })
    .await
    .unwrap();
}
