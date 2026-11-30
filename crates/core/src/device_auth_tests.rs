use super::*;
use axum::{
  body::Body,
  http::{Request, StatusCode},
};
use tower::ServiceExt;

use crate::{
  auth::hash_token,
  rules::tests::{TEST_LOCK, reset_memory, test_state},
};

#[tokio::test]
async fn device_auth_e2e_seal_approve_poll_once_and_deny() {
  let _lock = TEST_LOCK.lock().await;
  reset_memory();
  clear_pending();
  clear_rate_limit_for_test();
  let state = test_state();

  // 初始化管理员与一个有效浏览器会话。
  let password_hash =
    crate::login::hash_password("correct-horse-battery").unwrap();
  let session_id = new_token();
  let session_hash = hash_token(&session_id);
  state
    .db
    .call(move |c| {
      crate::login::set_admin(c, "admin", &password_hash)?;
      let now = now_ms();
      c.execute(
        "INSERT INTO sessions (hash, created_at, expires_at, source, last_seen_at) VALUES (?1, ?2, ?3, 'test', ?2)",
        rusqlite::params![session_hash, now, now + 3_600_000],
      )
      .map_err(crate::db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let app = crate::api::router(state.clone());
  let local =
    || ConnectInfo("127.0.0.1:4321".parse::<SocketAddr>().unwrap());

  // 1) CLI 发起设备授权（带临时 X25519 公钥）。
  let cli_share = KeyShare::generate();
  let start_body = serde_json::to_vec(&DeviceAuthStartRequest {
    cli_public_key: cli_share.public.clone(),
    name: Some("dev-laptop".into()),
    perms: vec![Perm::Read, Perm::Plan],
    expires_at: None,
    allowed_from: vec![],
    services: vec![],
    max_uses: Some(3),
    hostname: Some("macbook".into()),
  })
  .unwrap();
  let start_res = app
    .clone()
    .oneshot(
      Request::post("/api/device-auth/start")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::HOST, "core.example.test")
        .extension(local())
        .body(Body::from(start_body))
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(start_res.status(), StatusCode::OK);
  let started: DeviceAuthStartResponse = serde_json::from_slice(
    &axum::body::to_bytes(start_res.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(started.user_code.len(), 9);
  assert_eq!(
    started.core_key_fingerprint,
    crate::key_rotation::fingerprint(&state.core_keys().public_key())
  );

  // 2) 未审批前 poll 返回 pending。
  let poll_req = |code: &str| {
    app.clone().oneshot(
      Request::post("/api/device-auth/poll")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(local())
        .body(Body::from(
          serde_json::to_vec(&DeviceAuthPollRequest {
            device_code: code.into(),
          })
          .unwrap(),
        ))
        .unwrap(),
    )
  };
  let pending_res = poll_req(&started.device_code).await.unwrap();
  let pending_poll: DeviceAuthPollResponse = serde_json::from_slice(
    &axum::body::to_bytes(pending_res.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(pending_poll.status, DeviceAuthStatus::Pending);

  // 3) 未登录 GET /device-auth?hop=1 渲染登录页。
  let anon = app
    .clone()
    .oneshot(
      Request::get(format!(
        "/device-auth?code={}&hop=1",
        started.user_code
      ))
      .extension(local())
      .body(Body::empty())
      .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(anon.status(), StatusCode::OK);
  let anon_html = String::from_utf8(
    axum::body::to_bytes(anon.into_body(), 32 * 1024)
      .await
      .unwrap()
      .to_vec(),
  )
  .unwrap();
  assert!(anon_html.contains("/device-auth/login"));

  // 4) 已登录 POST 批准（携带有效 HMAC CSRF）。
  let rt = crate::gate::rt_key(&state.db).await.unwrap();
  let csrf =
    csrf_token(&rt, &hash_token(&session_id), &started.user_code);
  let approve_body = format!(
    "code={}&csrf={}&decision=approve",
    urlencoding::encode(&started.user_code),
    urlencoding::encode(&csrf)
  );
  let approve = app
    .clone()
    .oneshot(
      Request::post("/device-auth")
        .header(
          header::CONTENT_TYPE,
          "application/x-www-form-urlencoded",
        )
        .header(header::COOKIE, format!("wharf_session={session_id}"))
        .header(header::HOST, "core.example.test")
        .header(header::ORIGIN, "http://core.example.test")
        .extension(local())
        .body(Body::from(approve_body))
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(approve.status(), StatusCode::OK);

  // 5) CLI poll 一次性拿到密文并解开，校验 core_key 和 token 真实可用。
  let approved_res = poll_req(&started.device_code).await.unwrap();
  let approved: DeviceAuthPollResponse = serde_json::from_slice(
    &axum::body::to_bytes(approved_res.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(approved.status, DeviceAuthStatus::Approved);
  let server_pub = approved.server_public_key.unwrap();
  let ct = URL_SAFE_NO_PAD
    .decode(approved.sealed_payload.unwrap())
    .unwrap();
  let (_, mut opener) = cli_share
    .finish(&server_pub, &started.device_code, Role::Agent)
    .unwrap();
  let plain: serde_json::Value =
    serde_json::from_slice(&opener.open(&ct).unwrap()).unwrap();
  assert_eq!(
    plain["core_key"].as_str(),
    Some(state.core_keys().public_key().as_str())
  );
  let minted_token = plain["token"].as_str().unwrap();
  assert!(minted_token.starts_with("wh_"));

  // 用签发出的令牌调 /api/whoami 验证真实生效。
  let whoami = app
    .clone()
    .oneshot(
      Request::get("/api/whoami")
        .header(
          header::AUTHORIZATION,
          format!("Bearer {minted_token}"),
        )
        .extension(local())
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(whoami.status(), StatusCode::OK);

  // 第二次 poll 必返回 expired（一次性消费）。
  let replay_res = poll_req(&started.device_code).await.unwrap();
  let replay: DeviceAuthPollResponse = serde_json::from_slice(
    &axum::body::to_bytes(replay_res.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(replay.status, DeviceAuthStatus::Expired);

  // 6) 拒绝分支：再发起一条并拒绝，poll 返回 denied。
  let cli2 = KeyShare::generate();
  let start2 = app
    .clone()
    .oneshot(
      Request::post("/api/device-auth/start")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(local())
        .body(Body::from(
          serde_json::to_vec(&DeviceAuthStartRequest {
            cli_public_key: cli2.public.clone(),
            name: None,
            perms: vec![],
            expires_at: None,
            allowed_from: vec![],
            services: vec![],
            max_uses: None,
            hostname: None,
          })
          .unwrap(),
        ))
        .unwrap(),
    )
    .await
    .unwrap();
  let s2: DeviceAuthStartResponse = serde_json::from_slice(
    &axum::body::to_bytes(start2.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  let csrf2 =
    csrf_token(&rt, &hash_token(&session_id), &s2.user_code);
  let deny = app
    .clone()
    .oneshot(
      Request::post("/device-auth")
        .header(
          header::CONTENT_TYPE,
          "application/x-www-form-urlencoded",
        )
        .header(header::COOKIE, format!("wharf_session={session_id}"))
        .header(header::HOST, "core.example.test")
        .header(header::ORIGIN, "http://core.example.test")
        .extension(local())
        .body(Body::from(format!(
          "code={}&csrf={}&decision=deny",
          urlencoding::encode(&s2.user_code),
          urlencoding::encode(&csrf2)
        )))
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(deny.status(), StatusCode::OK);
  let denied_res = poll_req(&s2.device_code).await.unwrap();
  let denied: DeviceAuthPollResponse = serde_json::from_slice(
    &axum::body::to_bytes(denied_res.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(denied.status, DeviceAuthStatus::Denied);

  // 7) clear_pending 清空挂起请求。
  let cli3 = KeyShare::generate();
  let start3 = app
    .clone()
    .oneshot(
      Request::post("/api/device-auth/start")
        .header(header::CONTENT_TYPE, "application/json")
        .extension(local())
        .body(Body::from(
          serde_json::to_vec(&DeviceAuthStartRequest {
            cli_public_key: cli3.public.clone(),
            name: None,
            perms: vec![],
            expires_at: None,
            allowed_from: vec![],
            services: vec![],
            max_uses: None,
            hostname: None,
          })
          .unwrap(),
        ))
        .unwrap(),
    )
    .await
    .unwrap();
  let s3: DeviceAuthStartResponse = serde_json::from_slice(
    &axum::body::to_bytes(start3.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  clear_pending();
  let after_clear = poll_req(&s3.device_code).await.unwrap();
  let after_clear: DeviceAuthPollResponse = serde_json::from_slice(
    &axum::body::to_bytes(after_clear.into_body(), 16 * 1024)
      .await
      .unwrap(),
  )
  .unwrap();
  assert_eq!(after_clear.status, DeviceAuthStatus::Expired);
}
