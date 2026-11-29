//! 控制面外部反向心跳（Dead-Man's Switch）：
//! 定时向外部监控地址发 GET，用于监测控制面宕机或宿主机断电失联。

use std::{
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use wharf_api_types::{ApiError, view::DeadmanStatus};
use wharf_providers::http::Http;

use crate::{
  db::{self, Db, now_ms, sql_err},
  state::AppState,
};

pub const URL_KEY: &str = "core.deadman_url";
pub const INTERVAL_KEY: &str = "core.deadman_interval_mins";
const POLL_EVERY: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_URL_LEN: usize = 2048;

#[derive(Default, Clone)]
struct RuntimeState {
  last_ping_at: Option<i64>,
  last_ok: Option<bool>,
  last_status: Option<u16>,
  last_error: Option<String>,
}

static STATE: LazyLock<Mutex<RuntimeState>> =
  LazyLock::new(Default::default);

pub(crate) fn validate_url(
  raw: &str,
) -> Result<reqwest::Url, ApiError> {
  let trimmed = raw.trim();
  if trimmed.is_empty()
    || trimmed.len() > MAX_URL_LEN
    || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
  {
    return Err(
      ApiError::invalid("反向心跳地址不合法")
        .with_hint("填写以 http:// 或 https:// 开头的外部监控地址"),
    );
  }
  let url = reqwest::Url::parse(trimmed).map_err(|_| {
    ApiError::invalid("反向心跳地址格式不对")
      .with_hint("例如 https://hc-ping.com/<uuid>")
  })?;
  if !matches!(url.scheme(), "http" | "https")
    || url.host_str().is_none_or(str::is_empty)
  {
    return Err(
      ApiError::invalid("反向心跳地址只支持 http 或 https")
        .with_hint("例如 https://hc-ping.com/<uuid>"),
    );
  }
  Ok(url)
}

pub(crate) fn target_host(raw: &str) -> Option<String> {
  let url = reqwest::Url::parse(raw.trim()).ok()?;
  let host = url.host_str()?;
  Some(match url.port() {
    Some(port) => format!("{}://{host}:{port}", url.scheme()),
    None => format!("{}://{host}", url.scheme()),
  })
}

/// 在 `wharf config` 等只读视图里脱敏 URL，避免暴露路径或查询串中的口令。
pub(crate) fn mask_url(raw: &str) -> String {
  match target_host(raw) {
    Some(host) => format!("{host}/…"),
    None => "***".into(),
  }
}

pub(crate) async fn status(db: &Db) -> DeadmanStatus {
  let (url, interval_mins) = db
    .call(|c| {
      let url = db::setting(c, URL_KEY)?;
      let mins = crate::config_api::number(c, INTERVAL_KEY)?;
      Ok((url, mins))
    })
    .await
    .unwrap_or((None, 5));
  let rt = STATE.lock().unwrap_or_else(|e| e.into_inner()).clone();
  let configured =
    url.as_deref().is_some_and(|u| !u.trim().is_empty());
  DeadmanStatus {
    configured,
    target_host: url.as_deref().and_then(target_host),
    interval_mins,
    last_ping_at: rt.last_ping_at,
    last_ok: rt.last_ok,
    last_status: rt.last_status,
    last_error: rt.last_error,
  }
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(30)).await;
    loop {
      let _ = tick(&state, now_ms()).await;
      tokio::time::sleep(POLL_EVERY).await;
    }
  });
}

async fn tick(state: &AppState, now: i64) -> bool {
  if state.is_safe_mode() || state.core_move.frozen() {
    return false;
  }
  let Ok((url, interval_mins)) = state
    .db
    .call(|c| {
      let url = db::setting(c, URL_KEY)?;
      let mins = crate::config_api::number(c, INTERVAL_KEY)?;
      Ok((url, mins))
    })
    .await
  else {
    return false;
  };
  let Some(raw_url) = url.filter(|u| !u.trim().is_empty()) else {
    return false;
  };
  let interval_ms = i64::from(interval_mins) * 60_000;
  let last =
    STATE.lock().unwrap_or_else(|e| e.into_inner()).last_ping_at;
  if last.is_some_and(|at| now - at < interval_ms) {
    return false;
  }

  // 只读存活探针：数据库无响应时不发心跳，让外部反向监控报警。
  if let Err(e) = state
    .db
    .call(|c| {
      c.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
        .map(|_| ())
        .map_err(sql_err)
    })
    .await
  {
    record(
      now,
      false,
      None,
      Some(format!("数据库无响应：{}", e.message)),
    );
    return false;
  }

  let parsed = match validate_url(&raw_url) {
    Ok(u) => u,
    Err(e) => {
      record(now, false, None, Some(e.message));
      return false;
    }
  };
  let http = match Http::new(TIMEOUT) {
    Ok(h) => h,
    Err(e) => {
      record(now, false, None, Some(format!("创建客户端失败：{e}")));
      return false;
    }
  };
  let res = http
    .send(|client| {
      client.get(parsed.as_str()).header(
        "User-Agent",
        format!("wharf/{}", wharf_api_types::VERSION),
      )
    })
    .await;
  match res {
    Ok(resp) => {
      let code = resp.status().as_u16();
      if resp.status().is_success() {
        record(now, true, Some(code), None);
        true
      } else {
        let host = target_host(&raw_url).unwrap_or_default();
        let err = format!("{host} 返回 HTTP {code}");
        tracing::warn!("控制面反向心跳失败：{err}");
        record(now, false, Some(code), Some(err));
        false
      }
    }
    Err(e) => {
      let host = target_host(&raw_url).unwrap_or_default();
      let clean = e.to_string().replace(parsed.as_str(), &host);
      let err = crate::log_redact::redact_text(&clean);
      tracing::warn!("控制面反向心跳失败：{err}");
      record(now, false, None, Some(err));
      false
    }
  }
}

fn record(
  now: i64,
  ok: bool,
  code: Option<u16>,
  error: Option<String>,
) {
  {
    let mut rt = STATE.lock().unwrap_or_else(|e| e.into_inner());
    rt.last_ping_at = Some(now);
    rt.last_ok = Some(ok);
    rt.last_status = code;
    rt.last_error = error.clone();
  }
  crate::core_status::record_loop("deadman", ok, error);
}

#[cfg(test)]
mod tests {
  use std::sync::atomic::{AtomicUsize, Ordering};

  use axum::{Router, http::StatusCode, routing::get};

  use super::*;

  #[tokio::test]
  async fn deadman_pings_mock_endpoint_redacts_host_and_skips_safe_mode()
   {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let app = Router::new().route(
      "/secret-uuid-token",
      get(move || {
        h.fetch_add(1, Ordering::Relaxed);
        async { StatusCode::OK }
      }),
    );
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/secret-uuid-token");
    let server = tokio::spawn(async move {
      axum::serve(listener, app).await.unwrap();
    });

    assert_eq!(mask_url(&url), format!("http://{addr}/…"));
    assert!(validate_url("ftp://example.com").is_err());

    let state = crate::rules::tests::test_state();
    let u = url.clone();
    state
      .db
      .call(move |c| {
        db::set_setting(c, URL_KEY, Some(&u))?;
        db::set_setting(c, INTERVAL_KEY, Some("5"))
      })
      .await
      .unwrap();

    // 重置静态状态避免受其他测试影响
    *STATE.lock().unwrap_or_else(|e| e.into_inner()) =
      RuntimeState::default();

    assert!(tick(&state, 1_000_000).await);
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    let st = status(&state.db).await;
    assert!(st.configured);
    assert_eq!(st.last_ok, Some(true));
    assert_eq!(st.last_status, Some(200));
    assert_eq!(st.target_host, Some(format!("http://{addr}")));
    assert!(
      !st
        .target_host
        .as_deref()
        .unwrap_or("")
        .contains("secret-uuid-token")
    );

    // 间隔内不重复发送
    assert!(!tick(&state, 1_060_000).await);
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // 安全接管模式跳过外发
    state.safe_mode.store(true, Ordering::Release);
    assert!(!tick(&state, 2_000_000).await);
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    server.abort();
  }
}
