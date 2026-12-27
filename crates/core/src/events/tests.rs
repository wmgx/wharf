use std::collections::BTreeSet;

use axum::{
  Json,
  extract::{Path, Query, State},
};
use wharf_api_types::view::{
  EventWebhookUpsertRequest, Perm, WebhookTestRequest,
};

use super::*;
use crate::{auth::Auth, rules::tests::test_state};

fn admin() -> Auth {
  Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    expires_at: None,
    allowed_from: Vec::new(),
    services: None,
    human: true,
  }
}

fn scoped(service: &str) -> Auth {
  Auth {
    name: format!("token-{service}"),
    perms: BTreeSet::from([Perm::Read]),
    expires_at: None,
    allowed_from: Vec::new(),
    services: Some(BTreeSet::from([service.to_string()])),
    human: false,
  }
}

#[tokio::test]
async fn cursor_pull_filtering_and_redaction() {
  let state = test_state();
  state
    .db
    .call_credentials(|c, key| {
      key.put_secret(
        c,
        "APP_SECRET",
        "super-secret-event-token-999",
        now_ms(),
        true,
      )
    })
    .await
    .unwrap();
  let values =
    crate::snapshot::load(&state.db).await.unwrap().log_values;

  let deploy = emit(
    &state,
    EmitEvent {
      kind: "deploy.succeeded".into(),
      subject: "web".into(),
      severity: "info",
      title: "部署 web 完成".into(),
      summary: "含密钥 super-secret-event-token-999".into(),
      data: json!({
        "services": ["web"],
        "token": "super-secret-event-token-999"
      }),
    },
  );
  crate::log_redact::TEST_VALUES.scope(values, deploy).await;
  emit(
    &state,
    EmitEvent {
      kind: "alert.firing".into(),
      subject: "api".into(),
      severity: "error",
      title: "api 异常".into(),
      summary: "5xx 激增".into(),
      data: json!({ "rule": "http_5xx" }),
    },
  )
  .await;
  emit(
    &state,
    EmitEvent {
      kind: "task.failed".into(),
      subject: "nightly-backup".into(),
      severity: "error",
      title: "任务失败".into(),
      summary: "exit 1".into(),
      data: json!({ "run_id": 7 }),
    },
  )
  .await;

  let Json(page1) = list(
    State(state.clone()),
    admin(),
    Query(EventsQuery {
      since: 0,
      kind: None,
      subject: None,
      limit: Some(2),
    }),
  )
  .await
  .unwrap();
  assert_eq!(page1.events.len(), 2);
  assert!(page1.has_more);
  assert_eq!(page1.next_cursor, page1.events[1].id);
  assert_eq!(page1.latest_cursor, 3);
  assert!(
    !page1.events[0]
      .summary
      .contains("super-secret-event-token-999")
  );
  assert!(page1.events[0].summary.contains("***"));
  assert_eq!(page1.events[0].data["token"], "***");

  let Json(page2) = list(
    State(state.clone()),
    admin(),
    Query(EventsQuery {
      since: page1.next_cursor,
      kind: None,
      subject: None,
      limit: Some(10),
    }),
  )
  .await
  .unwrap();
  assert_eq!(page2.events.len(), 1);
  assert!(!page2.has_more);
  assert_eq!(page2.events[0].kind, "task.failed");

  let Json(deploys) = list(
    State(state.clone()),
    admin(),
    Query(EventsQuery {
      since: 0,
      kind: Some("deploy.*".into()),
      subject: None,
      limit: Some(10),
    }),
  )
  .await
  .unwrap();
  assert_eq!(deploys.events.len(), 1);
  assert_eq!(deploys.events[0].subject, "web");

  let Json(only_web) = list(
    State(state.clone()),
    scoped("web"),
    Query(EventsQuery::default()),
  )
  .await
  .unwrap();
  assert_eq!(only_web.events.len(), 1);
  assert_eq!(only_web.events[0].subject, "web");
  assert_eq!(only_web.next_cursor, 3);
}

#[tokio::test]
async fn event_webhook_crud_signing_and_retry_queue() {
  let state = test_state();
  let Json(created) = upsert_webhook(
    State(state.clone()),
    admin(),
    Json(EventWebhookUpsertRequest {
      name: "ops-hook".into(),
      url: "https://hooks.example.test/events".into(),
      secret: Some("whsec_fixture_123456".into()),
      clear_secret: false,
      kinds: vec!["deploy.*".into(), "expiry.*".into()],
      enabled: Some(true),
    }),
  )
  .await
  .unwrap();
  assert_eq!(created.name, "ops-hook");
  assert!(created.signed);
  assert_eq!(created.target_host, "https://hooks.example.test");
  assert_eq!(created.kinds, vec!["deploy.*", "expiry.*"]);

  // 列表返回绝不包含签名密钥明文。
  let Json(all) =
    list_webhooks(State(state.clone()), admin()).await.unwrap();
  assert_eq!(all.len(), 1);
  assert!(
    !serde_json::to_string(&all)
      .unwrap()
      .contains("whsec_fixture_123456")
  );

  // 命中订阅的事件进入 event_deliveries，未命中的不入队。
  emit(
    &state,
    EmitEvent {
      kind: "deploy.failed".into(),
      subject: "web".into(),
      severity: "error",
      title: "部署失败".into(),
      summary: "boom".into(),
      data: json!({ "services": ["web"] }),
    },
  )
  .await;
  emit(
    &state,
    EmitEvent {
      kind: "task.succeeded".into(),
      subject: "ping-1".into(),
      severity: "info",
      title: "任务成功".into(),
      summary: String::new(),
      data: json!({}),
    },
  )
  .await;
  let Json(after_emit) =
    list_webhooks(State(state.clone()), admin()).await.unwrap();
  assert_eq!(after_emit[0].pending_deliveries, 1);

  // 8.78 dry-run 自测：验证事件信封与 HMAC 签名头。
  let dry = test_subscription(
    &state,
    "ops-hook",
    &WebhookTestRequest {
      dry_run: true,
      title: Some("发布测试".into()),
      body: Some("校验签名".into()),
      subscription: Some("ops-hook".into()),
      event_kind: Some("deploy.failed".into()),
    },
  )
  .await
  .unwrap();
  assert!(dry.ok && dry.dry_run && dry.signed);
  assert_eq!(dry.payload["kind"], "deploy.failed");
  assert_eq!(dry.payload["test"], true);
  assert_eq!(
    dry.headers.get("X-Wharf-Event-Kind").map(String::as_str),
    Some("deploy.failed")
  );
  assert!(
    dry
      .headers
      .get("X-Wharf-Signature")
      .is_some_and(|s| s.starts_with("sha256="))
  );

  // 删除订阅级联清理待投递与加密密钥。
  let Json(deleted) = delete_webhook(
    State(state.clone()),
    admin(),
    Path("ops-hook".into()),
  )
  .await
  .unwrap();
  assert_eq!(deleted["deleted"], "ops-hook");
  let remaining_secret: Option<String> = state
    .db
    .call_credentials(|c, key| {
      key.secret(c, "WHARF_EVENT_WEBHOOK_ops-hook")
    })
    .await
    .unwrap();
  assert!(remaining_secret.is_none());
}

#[tokio::test]
async fn event_webhook_live_dispatch_and_retry_backoff() {
  use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, StatusCode},
    routing::post,
  };
  use std::sync::atomic::{AtomicUsize, Ordering};

  let hits = Arc::new(AtomicUsize::new(0));
  let h = hits.clone();
  let app = Router::new()
    .route(
      "/ok",
      post(move |headers: HeaderMap, body: Bytes| {
        let ts: i64 = headers
          .get("x-wharf-timestamp")
          .unwrap()
          .to_str()
          .unwrap()
          .parse()
          .unwrap();
        let sig =
          headers.get("x-wharf-signature").unwrap().to_str().unwrap();
        assert_eq!(
          sig,
          crate::notify::webhook_sign(ts, &body, "evt-live-secret")
        );
        h.fetch_add(1, Ordering::Relaxed);
        async { (StatusCode::OK, "accepted") }
      }),
    )
    .route(
      "/flaky",
      post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "retry") }),
    );
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let base = format!("http://{}", listener.local_addr().unwrap());
  let server = tokio::spawn(async move {
    axum::serve(listener, app).await.unwrap();
  });

  let state = test_state();
  let _ = upsert_webhook(
    State(state.clone()),
    admin(),
    Json(EventWebhookUpsertRequest {
      name: "ok-hook".into(),
      url: format!("{base}/ok?token=hide-me"),
      secret: Some("evt-live-secret".into()),
      clear_secret: false,
      kinds: vec!["deploy.*".into()],
      enabled: Some(true),
    }),
  )
  .await
  .unwrap();
  let _ = upsert_webhook(
    State(state.clone()),
    admin(),
    Json(EventWebhookUpsertRequest {
      name: "flaky-hook".into(),
      url: format!("{base}/flaky"),
      secret: None,
      clear_secret: false,
      kinds: vec!["deploy.*".into()],
      enabled: Some(true),
    }),
  )
  .await
  .unwrap();

  // 8.78 实发自测验证签名和 2xx 响应。
  let live = test_subscription(
    &state,
    "ok-hook",
    &WebhookTestRequest {
      dry_run: false,
      title: Some("联调".into()),
      body: Some("实发".into()),
      subscription: Some("ok-hook".into()),
      event_kind: Some("deploy.succeeded".into()),
    },
  )
  .await
  .unwrap();
  assert!(live.ok && !live.dry_run && live.signed);
  assert_eq!(live.status, Some(200));
  assert_eq!(hits.load(Ordering::Relaxed), 1);

  // 触发真实事件并跑一轮投递：ok-hook 推进游标，flaky-hook 进入退避重试。
  emit(
    &state,
    EmitEvent {
      kind: "deploy.succeeded".into(),
      subject: "web".into(),
      severity: "info",
      title: "部署完成".into(),
      summary: String::new(),
      data: json!({ "services": ["web"] }),
    },
  )
  .await;
  webhooks::dispatch_once(&state).await.unwrap();

  let Json(hooks) =
    list_webhooks(State(state.clone()), admin()).await.unwrap();
  let ok_view = hooks.iter().find(|w| w.name == "ok-hook").unwrap();
  assert_eq!(ok_view.last_cursor, 1);
  assert_eq!(ok_view.pending_deliveries, 0);
  assert!(ok_view.last_sent_at.is_some());
  assert!(ok_view.last_error.is_none());
  assert!(!ok_view.url.contains("hide-me"));
  assert_eq!(hits.load(Ordering::Relaxed), 2);

  let flaky_view =
    hooks.iter().find(|w| w.name == "flaky-hook").unwrap();
  assert_eq!(flaky_view.last_cursor, 0);
  assert_eq!(flaky_view.pending_deliveries, 1);
  assert!(flaky_view.last_error.is_some());

  server.abort();
}

#[tokio::test]
async fn background_write_gate_skips_emit_when_frozen() {
  let state = test_state();
  state.core_move.set_frozen_for_test(true);
  emit(
    &state,
    EmitEvent {
      kind: "deploy.succeeded".into(),
      subject: "web".into(),
      severity: "info",
      title: "冻结期间不应写入".into(),
      summary: String::new(),
      data: json!({}),
    },
  )
  .await;
  let Json(empty) = list(
    State(state.clone()),
    admin(),
    Query(EventsQuery::default()),
  )
  .await
  .unwrap();
  assert!(empty.events.is_empty());

  state.core_move.set_frozen_for_test(false);
  emit(
    &state,
    EmitEvent {
      kind: "deploy.succeeded".into(),
      subject: "web".into(),
      severity: "info",
      title: "解冻后正常写入".into(),
      summary: String::new(),
      data: json!({}),
    },
  )
  .await;
  let Json(after) = list(
    State(state.clone()),
    admin(),
    Query(EventsQuery::default()),
  )
  .await
  .unwrap();
  assert_eq!(after.events.len(), 1);
}
