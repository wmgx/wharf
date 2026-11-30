//! 事件出站 Webhook 订阅 CRUD、自测与后台投递重试循环。

use std::{collections::BTreeMap, sync::Arc, time::Instant};

use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode, validate_name,
  view::{
    EventView, EventWebhookUpsertRequest, EventWebhookView, Perm,
    WebhookTestRequest, WebhookTestResult,
  },
};
use wharf_providers::http::Http;

use super::{
  DISPATCH_POLL, MAX_WEBHOOKS, SECRET_PREFIX, WAKE, normalize_kinds,
  validate_kind_pattern,
};
use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  notify,
  state::AppState,
};

fn mask_webhook_url(raw: &str) -> String {
  let Ok(mut url) = reqwest::Url::parse(raw.trim()) else {
    return crate::log_redact::redact_text(raw);
  };
  if !url.username().is_empty() {
    let _ = url.set_username("***");
  }
  if url.password().is_some() {
    let _ = url.set_password(Some("***"));
  }
  if url.query().is_some() {
    url.set_query(Some("***"));
  }
  url.set_fragment(None);
  crate::log_redact::redact_text(url.as_str())
}

fn load_webhook_view(
  c: &rusqlite::Connection,
  name: &str,
) -> Result<Option<EventWebhookView>, ApiError> {
  c.query_row(
    "SELECT w.name, w.url, w.secret_name, w.kinds, w.enabled,
            w.last_cursor, w.last_sent_at, w.last_error,
            w.created_at, w.updated_at,
            (SELECT COUNT(*) FROM event_deliveries d WHERE d.webhook_name = w.name)
     FROM event_webhooks w WHERE w.name = ?1",
    [name],
    row_to_webhook_view,
  )
  .optional()
  .map_err(sql_err)
}

fn row_to_webhook_view(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<EventWebhookView> {
  let url: String = r.get(1)?;
  let target_host = notify::validate_channel_url(&url)
    .map(|u| notify::target_host(&u))
    .unwrap_or_default();
  let secret_name: Option<String> = r.get(2)?;
  let kinds_raw: String = r.get(3)?;
  let kinds: Vec<String> =
    serde_json::from_str(&kinds_raw).unwrap_or_default();
  let enabled: i64 = r.get(4)?;
  let last_cursor: i64 = r.get(5)?;
  let last_sent_at: Option<i64> = r.get(6)?;
  let last_error: Option<String> = r.get(7)?;
  let created_at: i64 = r.get(8)?;
  let updated_at: i64 = r.get(9)?;
  let pending: i64 = r.get(10)?;
  Ok(EventWebhookView {
    name: r.get(0)?,
    url: mask_webhook_url(&url),
    target_host,
    signed: secret_name.is_some(),
    kinds,
    enabled: enabled != 0,
    last_cursor: last_cursor.max(0) as u64,
    last_sent_at: last_sent_at.map(to_time),
    last_error,
    pending_deliveries: pending.max(0) as u64,
    created_at: to_time(created_at),
    updated_at: to_time(updated_at),
  })
}

/// `GET /api/events/webhooks`：列出全部事件出站 Webhook 订阅（不返回明文签名密钥）。
pub async fn list_webhooks(
  State(state): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<EventWebhookView>> {
  auth.require(Perm::Admin)?;
  let rows = state
    .db
    .call(|c| {
      let mut stmt = c
        .prepare(
          "SELECT w.name, w.url, w.secret_name, w.kinds, w.enabled,
                  w.last_cursor, w.last_sent_at, w.last_error,
                  w.created_at, w.updated_at,
                  (SELECT COUNT(*) FROM event_deliveries d WHERE d.webhook_name = w.name)
           FROM event_webhooks w ORDER BY w.name ASC",
        )
        .map_err(sql_err)?;
      stmt
        .query_map([], row_to_webhook_view)
        .and_then(Iterator::collect)
        .map_err(sql_err)
    })
    .await?;
  Ok(Json(rows))
}

/// `POST /api/events/webhooks`：新增或更新事件出站 Webhook 订阅。
pub async fn upsert_webhook(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<EventWebhookUpsertRequest>,
) -> ApiResult<EventWebhookView> {
  auth.require(Perm::Admin)?;
  let name = req.name.trim().to_string();
  validate_name("事件订阅", &name)?;
  let url = notify::validate_channel_url(&req.url)
    .map_err(notify::SendErr::api)?
    .to_string();
  let kinds = normalize_kinds(&req.kinds)?;
  let kinds_json =
    serde_json::to_string(&kinds).unwrap_or_else(|_| "[]".into());
  let secret_val = req
    .secret
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_string);
  if req.clear_secret && secret_val.is_some() {
    return Err(
      ApiError::invalid("不能同时指定 --secret 和 --clear-secret")
        .into(),
    );
  }
  let clear_secret = req.clear_secret;
  let enabled = req.enabled;
  let now = now_ms();
  let secret_key_name = db::scoped_secret_name(SECRET_PREFIX, &name)?;

  let view = state
    .db
    .call_credentials(move |c, key| {
      let tx = c.transaction().map_err(sql_err)?;
      let existing: Option<(Option<String>, i64, i64)> = tx
        .query_row(
          "SELECT secret_name, enabled, created_at FROM event_webhooks WHERE name = ?1",
          [&name],
          |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(sql_err)?;
      if existing.is_none() {
        let count: i64 = tx
          .query_row("SELECT COUNT(*) FROM event_webhooks", [], |r| {
            r.get(0)
          })
          .map_err(sql_err)?;
        if count >= MAX_WEBHOOKS {
          return Err(ApiError::invalid(format!(
            "事件订阅数量已达上限（最多 {MAX_WEBHOOKS} 个）"
          )));
        }
      }
      let next_secret = if let Some(val) = secret_val {
        key.put_secret(&tx, &secret_key_name, &val, now, true)?;
        Some(secret_key_name)
      } else if clear_secret {
        db::delete_scoped_secrets(&tx, &[SECRET_PREFIX], &name)?;
        None
      } else {
        existing.as_ref().and_then(|(s, _, _)| s.clone())
      };
      let next_enabled = enabled
        .map(i64::from)
        .unwrap_or_else(|| existing.as_ref().map_or(1, |(_, e, _)| *e));
      let created_at =
        existing.as_ref().map_or(now, |(_, _, created)| *created);
      tx.execute(
        "INSERT INTO event_webhooks
           (name, url, secret_name, kinds, enabled, last_cursor, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7)
         ON CONFLICT(name) DO UPDATE SET
           url = excluded.url,
           secret_name = excluded.secret_name,
           kinds = excluded.kinds,
           enabled = excluded.enabled,
           updated_at = excluded.updated_at",
        params![
          name,
          url,
          next_secret,
          kinds_json,
          next_enabled,
          created_at,
          now
        ],
      )
      .map_err(sql_err)?;
      let view = load_webhook_view(&tx, &name)?
        .ok_or_else(|| ApiError::internal("写入事件订阅后不存在"))?;
      tx.commit().map_err(sql_err)?;
      Ok(view)
    })
    .await?;
  crate::log_redact::refresh(&state.db).await;
  Ok(Json(view))
}

/// `DELETE /api/events/webhooks/{name}`：删除事件订阅、级联清理待投递队列与签名密钥。
pub async fn delete_webhook(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  validate_name("事件订阅", &name)?;
  let deleted = state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let n = tx
        .execute(
          "DELETE FROM event_webhooks WHERE name = ?1",
          [&name],
        )
        .map_err(sql_err)?;
      if n == 0 {
        return Err(ApiError::not_found(format!(
          "事件订阅 {name} 不存在"
        )));
      }
      tx.execute(
        "DELETE FROM event_deliveries WHERE webhook_name = ?1",
        [&name],
      )
      .map_err(sql_err)?;
      db::delete_scoped_secrets(&tx, &[SECRET_PREFIX], &name)?;
      tx.commit().map_err(sql_err)?;
      Ok(name)
    })
    .await?;
  crate::log_redact::refresh(&state.db).await;
  Ok(Json(json!({ "deleted": deleted })))
}

fn build_event_webhook_request(
  ev: &EventView,
  ts: i64,
  secret: Option<&str>,
  is_test: bool,
) -> (Value, Vec<u8>, BTreeMap<String, String>) {
  let payload = json!({
    "source": "wharf",
    "id": ev.id,
    "at": ev.at,
    "kind": ev.kind,
    "subject": ev.subject,
    "severity": ev.severity,
    "title": ev.title,
    "summary": ev.summary,
    "data": ev.data,
    "test": is_test,
  });
  let raw = serde_json::to_vec(&payload).unwrap_or_default();
  let mut headers = BTreeMap::from([
    ("Content-Type".to_string(), "application/json".to_string()),
    ("X-Wharf-Event-Id".to_string(), ev.id.to_string()),
    ("X-Wharf-Event-Kind".to_string(), ev.kind.clone()),
  ]);
  if let Some(secret) = secret {
    headers.insert("X-Wharf-Timestamp".into(), ts.to_string());
    headers.insert(
      "X-Wharf-Signature".into(),
      notify::webhook_sign(ts, &raw, secret),
    );
  }
  (payload, raw, headers)
}

/// 8.78：测试指定事件订阅 Webhook（复用签名与出站客户端，支持 `--dry-run`）。
pub(crate) async fn test_subscription(
  state: &AppState,
  subscription: &str,
  req: &WebhookTestRequest,
) -> Result<WebhookTestResult, ApiError> {
  validate_name("事件订阅", subscription)?;
  if !req.dry_run && state.is_safe_mode() {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "安全接管模式已暂停外发事件 Webhook",
    ));
  }
  let event_kind = match req
    .event_kind
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())
  {
    Some(k) => {
      let parsed = validate_kind_pattern(k)?;
      if parsed.contains('*') {
        return Err(
          ApiError::invalid("测试事件类型不能包含通配符 *")
            .with_hint(
              "例如 deploy.failed、alert.firing、expiry.firing、task.failed",
            ),
        );
      }
      parsed
    }
    None => "deploy.succeeded".to_string(),
  };
  let sub = subscription.to_string();
  let (raw_url, secret) = state
    .db
    .call_credentials(move |c, key| {
      let row: Option<(String, Option<String>)> = c
        .query_row(
          "SELECT url, secret_name FROM event_webhooks WHERE name = ?1",
          [&sub],
          |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sql_err)?;
      let Some((url, secret_name)) = row else {
        return Err(ApiError::not_found(format!(
          "事件订阅 {sub} 不存在"
        )));
      };
      let secret = match secret_name {
        Some(sn) => key.secret(c, &sn)?,
        None => None,
      };
      Ok((url, secret))
    })
    .await?;

  let url = notify::validate_channel_url(&raw_url)
    .map_err(notify::SendErr::api)?;
  let host = notify::target_host(&url);
  let now = chrono::Utc::now();
  let ev = EventView {
    id: 0,
    at: now,
    kind: event_kind,
    subject: "wharf".into(),
    severity: "info".into(),
    title: crate::log_redact::redact_text(
      req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("事件订阅 Webhook 测试"),
    ),
    summary: crate::log_redact::redact_text(
      req
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("来自 Wharf 事件总线的出站 Webhook 自测消息。"),
    ),
    data: json!({ "subscription": subscription, "test": true }),
  };
  let (payload, raw_body, headers) = build_event_webhook_request(
    &ev,
    now.timestamp(),
    secret.as_deref(),
    true,
  );
  if req.dry_run {
    return Ok(WebhookTestResult {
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
    });
  }
  let start = Instant::now();
  let http = Http::new(notify::TIMEOUT)
    .map_err(notify::request_error)
    .map_err(notify::SendErr::api)?;
  let outcome = notify::send_webhook_raw(
    &http,
    url.as_str(),
    &raw_body,
    &headers,
  )
  .await;
  let duration_ms = start.elapsed().as_millis() as u64;
  Ok(match outcome {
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
  })
}

struct PendingDelivery {
  id: i64,
  webhook_name: String,
  url: String,
  secret: Option<String>,
  attempts: u32,
  created_at: i64,
  event: EventView,
}

pub(super) async fn dispatch_once(
  state: &AppState,
) -> Result<(), ApiError> {
  if state.is_safe_mode() {
    return Ok(());
  }
  let now = now_ms();
  let batch = state
    .db
    .call_credentials(move |c, key| {
      let mut stmt = c
        .prepare(
          "SELECT d.id, d.webhook_name, w.url, w.secret_name, d.attempts, d.created_at,
                  e.id, e.at, e.kind, e.subject, e.severity, e.title, e.summary, e.data
           FROM event_deliveries d
           JOIN event_webhooks w ON w.name = d.webhook_name AND w.enabled = 1
           JOIN events e ON e.id = d.event_id
           WHERE d.next_at <= ?1
           ORDER BY d.next_at ASC, d.id ASC
           LIMIT 16",
        )
        .map_err(sql_err)?;
      let raw: Vec<_> = stmt
        .query_map([now], |r| {
          let data_s: String = r.get(13)?;
          Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            EventView {
              id: r.get::<_, i64>(6)?.max(0) as u64,
              at: to_time(r.get::<_, i64>(7)?),
              kind: r.get(8)?,
              subject: r.get(9)?,
              severity: r.get(10)?,
              title: r.get(11)?,
              summary: r.get(12)?,
              data: serde_json::from_str(&data_s)
                .unwrap_or_else(|_| json!({})),
            },
          ))
        })
        .and_then(Iterator::collect)
        .map_err(sql_err)?;
      drop(stmt);
      let mut out = Vec::with_capacity(raw.len());
      for (id, wname, url, sname, attempts, created_at, event) in raw {
        let secret = match sname {
          Some(sn) => key.secret(c, &sn)?,
          None => None,
        };
        out.push(PendingDelivery {
          id,
          webhook_name: wname,
          url,
          secret,
          attempts: attempts.max(0) as u32,
          created_at,
          event,
        });
      }
      Ok(out)
    })
    .await?;

  if batch.is_empty() {
    return Ok(());
  }
  let http = Http::new(notify::TIMEOUT)
    .map_err(notify::request_error)
    .map_err(notify::SendErr::api)?;

  for item in batch {
    let ts = chrono::Utc::now().timestamp();
    let (_, raw_body, headers) = build_event_webhook_request(
      &item.event,
      ts,
      item.secret.as_deref(),
      false,
    );
    let outcome = match notify::validate_channel_url(&item.url) {
      Ok(url) => {
        notify::send_webhook_raw(
          &http,
          url.as_str(),
          &raw_body,
          &headers,
        )
        .await
      }
      Err(err) => Err((None, None, err)),
    };
    let Some(_write) =
      state.core_move.background_write("投递事件 Webhook")
    else {
      return Ok(());
    };
    let sent_at = now_ms();
    let del_id = item.id;
    let wname = item.webhook_name;
    let ev_id = item.event.id as i64;
    let attempts = item.attempts;
    let created_at = item.created_at;
    state
      .db
      .call(move |c| {
        let tx = c.transaction().map_err(sql_err)?;
        match outcome {
          Ok(_) => {
            tx.execute(
              "DELETE FROM event_deliveries WHERE id = ?1",
              [del_id],
            )
            .map_err(sql_err)?;
            tx.execute(
              "UPDATE event_webhooks
               SET last_cursor = MAX(last_cursor, ?2),
                   last_sent_at = ?3,
                   last_error = NULL
               WHERE name = ?1",
              params![wname, ev_id, sent_at],
            )
            .map_err(sql_err)?;
          }
          Err((_, _, err)) => {
            let retryable = err.retryable();
            let msg = err.api().message;
            let delay = notify::RETRY_DELAYS_MS
              .get(attempts as usize)
              .copied();
            let expired = sent_at.saturating_sub(created_at)
              >= notify::RETRY_TTL_MS;
            if retryable && !expired && let Some(delay) = delay {
              tx.execute(
                "UPDATE event_deliveries
                 SET attempts = attempts + 1, next_at = ?2, last_error = ?3
                 WHERE id = ?1",
                params![del_id, sent_at + delay, msg],
              )
              .map_err(sql_err)?;
            } else {
              tx.execute(
                "DELETE FROM event_deliveries WHERE id = ?1",
                [del_id],
              )
              .map_err(sql_err)?;
            }
            tx.execute(
              "UPDATE event_webhooks SET last_error = ?2 WHERE name = ?1",
              params![wname, msg],
            )
            .map_err(sql_err)?;
          }
        }
        tx.commit().map_err(sql_err)
      })
      .await?;
  }
  Ok(())
}

/// 启动后台事件 Webhook 投递与重试循环。
pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    loop {
      match dispatch_once(&state).await {
        Ok(()) => {
          crate::core_status::record_loop(
            "event_webhooks",
            true,
            None,
          );
        }
        Err(e) => {
          tracing::warn!("事件 Webhook 投递循环失败：{}", e.message);
          crate::core_status::record_loop(
            "event_webhooks",
            false,
            Some(e.message),
          );
        }
      }
      tokio::select! {
        _ = WAKE.notified() => {}
        _ = tokio::time::sleep(DISPATCH_POLL) => {}
      }
    }
  });
}
