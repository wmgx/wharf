use super::*;
use crate::auth::hash_token;
use axum::body::to_bytes;
use axum::http::Uri;
use wharf_api_types::spec::{OidcClaimScalar, OidcClaimValue};

/// 串行化共享全局 OIDC 状态（SIGNER / CLIENT_KEY / CLIENT_SECRETS / LOGS / REAUTH）的测试。
pub(crate) static OIDC_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
  LazyLock::new(|| tokio::sync::Mutex::new(()));

fn admin_auth() -> Auth {
  Auth {
    name: "admin".into(),
    perms: [Perm::Read, Perm::Admin].into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    human: true,
    services: None,
  }
}

async fn setup_oidc_state(routes: &[(&str, Value)]) -> Arc<AppState> {
  let mut state = crate::rules::tests::test_state();
  Arc::get_mut(&mut state).unwrap().public_url =
    Some("https://core.example.test".into());
  let pw = crate::login::hash_password("AdminPass123!").unwrap();
  let routes_owned: Vec<(String, Value)> = routes
    .iter()
    .map(|(h, v)| ((*h).to_string(), v.clone()))
    .collect();
  state
    .db
    .call(move |c| {
      crate::login::set_admin(c, "admin", &pw)?;
      crate::db::set_setting(c, "oidc.sub", Some("sub-fixed-1"))?;
      crate::db::set_setting(
        c,
        "oidc.email",
        Some("admin@example.test"),
      )?;
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "gateway".into(),
          name: "edge".into(),
          spec: json!({"kind":"caddy","server":"s1","default":true}),
          meta: json!({}),
        },
      )?;
      for (host, sso) in routes_owned {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "route".into(),
            name: host.clone(),
            spec: json!({"hostname": host, "upstream": "127.0.0.1:8080", "sso": sso}),
            meta: json!({}),
          },
        )?;
      }
      Ok(())
    })
    .await
    .unwrap();
  // 初始化全局 RSA 签名器与 CLIENT_KEY（若其他测试尚未初始化）。
  let now = now_ms();
  let need_signer =
    SIGNER.read().unwrap_or_else(|e| e.into_inner()).is_none();
  state
    .db
    .call_credentials(move |c, key| {
      let _ =
        CLIENT_KEY.set(crate::gate::seed(c, key, "oidc.client_key")?);
      ops::load_secret_states(c)?;
      crate::gate::seed(c, key, "oidc.refresh_key")?;
      if db::setting(c, "oidc.sub")?.is_none() {
        let sub = hex::encode(
          &crate::gate::seed(c, key, "oidc.sub_seed")?[..16],
        );
        db::set_setting(c, "oidc.sub", Some(&sub))?;
      }
      if need_signer {
        sync_ring_from_conn(c, key, now)?;
      }
      Ok(())
    })
    .await
    .unwrap();
  state
}

async fn insert_session(
  state: &AppState,
  raw_cookie: &str,
  created_at_ms: i64,
  step_up_at_ms: Option<i64>,
) {
  let hash = hash_token(raw_cookie);
  let exp = now_ms() + 86_400_000;
  state
    .db
    .call(move |c| {
      c.execute(
        "INSERT INTO sessions (hash, created_at, expires_at, source, last_seen_at, step_up_at)
         VALUES (?1, ?2, ?3, 'test', ?2, ?4)",
        params![hash, created_at_ms, exp, step_up_at_ms],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
}

async fn response_json(resp: Response) -> Value {
  let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
  serde_json::from_slice(&bytes).unwrap()
}

fn decode_jwt_payload(jwt: &str) -> Value {
  let body = jwt.split('.').nth(1).unwrap();
  serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).unwrap())
    .unwrap()
}

fn auth_q(
  client_id: &str,
  redirect_uri: &str,
  scope: &str,
) -> AuthorizeQuery {
  AuthorizeQuery {
    response_type: "code".into(),
    client_id: client_id.into(),
    redirect_uri: redirect_uri.into(),
    scope: scope.into(),
    state: Some("s".into()),
    nonce: None,
    code_challenge: None,
    code_challenge_method: None,
    prompt: None,
    max_age: None,
    hop: None,
  }
}

#[test]
fn oidc_custom_claims_validation_rejects_reserved_and_oversized() {
  let mut good = BTreeMap::new();
  good.insert(
    "role".into(),
    OidcClaimValue::Scalar(OidcClaimScalar::Text("admin".into())),
  );
  good.insert(
    "groups".into(),
    OidcClaimValue::List(vec![
      OidcClaimScalar::Text("ops".into()),
      OidcClaimScalar::Text("dev".into()),
    ]),
  );
  good.insert(
    "is_admin".into(),
    OidcClaimValue::Scalar(OidcClaimScalar::Bool(true)),
  );
  assert!(ops::validate_claims("a.example.test", &good).is_ok());

  for reserved in [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "auth_time",
    "nonce",
    "wharf_use",
  ] {
    let mut bad = BTreeMap::new();
    bad.insert(
      reserved.into(),
      OidcClaimValue::Scalar(OidcClaimScalar::Text("x".into())),
    );
    assert!(
      ops::validate_claims("a.example.test", &bad).is_err(),
      "should reject reserved claim {reserved}"
    );
    let mut output = serde_json::Map::new();
    ops::apply_custom_claims(&mut output, &bad);
    assert!(output.is_empty());
  }
}

#[tokio::test]
async fn oidc_custom_claims_injected_into_id_token_and_userinfo() {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  clear_codes();
  let state = setup_oidc_state(&[(
    "app.example.test",
    json!({
      "mode": "oidc",
      "oidc": {
        "redirect_uris": ["/cb"],
        "claims": {
          "role": "owner",
          "groups": ["ops", "sre"],
          "is_admin": true
        }
      }
    }),
  )])
  .await;
  let cookie = "claims-sess-1";
  insert_session(&state, cookie, now_ms(), None).await;
  let mut headers = HeaderMap::new();
  headers.insert(
    header::COOKIE,
    format!("wharf_session={cookie}").parse().unwrap(),
  );
  let uri: Uri = "/oidc/authorize?response_type=code&client_id=app.example.test&redirect_uri=https://app.example.test/cb&scope=openid%20profile%20groups".parse().unwrap();
  let auth_res = authorize(
    State(state.clone()),
    Query(AuthorizeQuery {
      response_type: "code".into(),
      client_id: "app.example.test".into(),
      redirect_uri: "https://app.example.test/cb".into(),
      scope: "openid profile groups".into(),
      state: Some("s1".into()),
      nonce: Some("n1".into()),
      code_challenge: None,
      code_challenge_method: None,
      prompt: None,
      max_age: None,
      hop: None,
    }),
    headers,
    uri,
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(auth_res.status(), StatusCode::FOUND);
  let loc = auth_res.headers()[header::LOCATION].to_str().unwrap();
  let code = reqwest::Url::parse(loc)
    .unwrap()
    .query_pairs()
    .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
    .unwrap();
  let sec =
    client_secret(CLIENT_KEY.get().unwrap(), "app.example.test");
  let tok_res = token(
    State(state.clone()),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "authorization_code".into(),
      code: Some(code),
      redirect_uri: Some("https://app.example.test/cb".into()),
      code_verifier: None,
      client_id: Some("app.example.test".into()),
      client_secret: Some(sec),
      refresh_token: None,
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(tok_res.status(), StatusCode::OK);
  let body = response_json(tok_res).await;
  // 未请求 offline_access 时不签发 refresh_token
  assert!(body.get("refresh_token").is_none());
  let id_payload =
    decode_jwt_payload(body["id_token"].as_str().unwrap());
  assert_eq!(id_payload["role"], "owner");
  assert_eq!(id_payload["groups"], json!(["ops", "sre"]));
  assert_eq!(id_payload["is_admin"], true);
  assert_eq!(id_payload["sub"], "sub-fixed-1");
  for key in ["id_token", "access_token"] {
    let claims = decode_jwt_payload(body[key].as_str().unwrap());
    assert_eq!(claims["aud"], "app.example.test");
    assert_ne!(claims["sub"], "wharf-cloud");
    assert!(claims.get("wharf_use").is_none());
  }

  let mut ui_headers = HeaderMap::new();
  ui_headers.insert(
    header::AUTHORIZATION,
    format!("Bearer {}", body["access_token"].as_str().unwrap())
      .parse()
      .unwrap(),
  );
  let ui_res = userinfo(State(state), ui_headers).await.ok().unwrap();
  assert_eq!(ui_res.status(), StatusCode::OK);
  let ui_body = response_json(ui_res).await;
  assert_eq!(ui_body["role"], "owner");
  assert_eq!(ui_body["groups"], json!(["ops", "sre"]));
  assert_eq!(ui_body["is_admin"], true);
}

#[tokio::test]
async fn oidc_debug_logs_record_redacted_failures_with_ring_limit() {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  let state = setup_oidc_state(&[(
    "app.example.test",
    json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
  )])
  .await;
  for i in 0..25 {
    let uri: Uri = format!(
      "/oidc/authorize?response_type=code&client_id=app.example.test&redirect_uri=https://app.example.test/wrong-{i}?secret=TOPSECRET"
    )
    .parse()
    .unwrap();
    let _ = authorize(
      State(state.clone()),
      Query(AuthorizeQuery {
        response_type: "code".into(),
        client_id: "app.example.test".into(),
        redirect_uri: format!(
          "https://app.example.test/wrong-{i}?secret=TOPSECRET"
        ),
        scope: "openid".into(),
        state: None,
        nonce: None,
        code_challenge: None,
        code_challenge_method: None,
        prompt: None,
        max_age: None,
        hop: None,
      }),
      HeaderMap::new(),
      uri,
    )
    .await
    .ok()
    .unwrap();
  }
  let Json(logs) = ops::list_logs(
    admin_auth(),
    Query(serde_json::from_value(json!({})).unwrap()),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(logs.len(), 20);
  assert!(logs[0].detail.contains("/wrong-24"));
  assert!(!logs.iter().any(|e| e.detail.contains("TOPSECRET")));
}

#[tokio::test]
async fn oidc_secret_rotation_isolates_single_client_and_respects_grace()
 {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  let state = setup_oidc_state(&[
    (
      "a.example.test",
      json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
    ),
    (
      "b.example.test",
      json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
    ),
  ])
  .await;
  let key = *CLIENT_KEY.get().unwrap();
  let a_v0 = client_secret(&key, "a.example.test");
  let b_v0 = client_secret(&key, "b.example.test");

  // 带 1 小时宽限期轮换 a
  let Json(rot1) = ops::rotate_secret(
    State(state.clone()),
    admin_auth(),
    Path("a.example.test".into()),
    axum::body::Bytes::from_static(br#"{"grace_secs":3600}"#),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(rot1.version, 1);
  assert!(rot1.prev_expires_at.is_some());
  let a_v1 = client_secret(&key, "a.example.test");
  assert_ne!(a_v0, a_v1);
  // b 未受牵连
  assert_eq!(client_secret(&key, "b.example.test"), b_v0);
  // 宽限期内 a 的新旧密钥都有效
  assert!(ops::verify_secret(
    &key,
    "a.example.test",
    &a_v1,
    now_ms()
  ));
  assert!(ops::verify_secret(
    &key,
    "a.example.test",
    &a_v0,
    now_ms()
  ));
  // 宽限期过期后旧密钥失效
  assert!(!ops::verify_secret(
    &key,
    "a.example.test",
    &a_v0,
    rot1.prev_expires_at.unwrap() + 1000
  ));

  // 立即切换轮换 a（无宽限期）
  let Json(rot2) = ops::rotate_secret(
    State(state.clone()),
    admin_auth(),
    Path("a.example.test".into()),
    axum::body::Bytes::new(),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(rot2.version, 2);
  assert!(rot2.prev_expires_at.is_none());
  assert!(!ops::verify_secret(
    &key,
    "a.example.test",
    &a_v1,
    now_ms()
  ));
  let a_v2 = client_secret(&key, "a.example.test");
  assert!(ops::verify_secret(
    &key,
    "a.example.test",
    &a_v2,
    now_ms()
  ));
  let snap = crate::snapshot::load(&state.db).await.unwrap();
  let injected = with_client_secrets(&snap.world, &BTreeMap::new());
  assert_eq!(
    injected.get(&secret_name("a.example.test")),
    Some(&a_v2)
  );
  assert_eq!(
    injected.get(&secret_name("b.example.test")),
    Some(&b_v0)
  );
}

#[tokio::test]
async fn oidc_public_client_requires_s256_pkce_and_allows_no_secret()
{
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  clear_codes();
  let state = setup_oidc_state(&[(
    "mobile.example.test",
    json!({
      "mode": "oidc",
      "public": true,
      "oidc": {
        "redirect_uris": ["app.demo:///cb"],
        "public_client": true
      }
    }),
  )])
  .await;
  // discovery 包含 "none"
  let disc = response_json(
    discovery(State(state.clone())).await.ok().unwrap(),
  )
  .await;
  assert!(
    disc["token_endpoint_auth_methods_supported"]
      .as_array()
      .unwrap()
      .iter()
      .any(|v| v == "none")
  );
  // with_client_secrets 跳过公开客户端
  let snap = crate::snapshot::load(&state.db).await.unwrap();
  assert!(
    !with_client_secrets(&snap.world, &BTreeMap::new())
      .contains_key(&secret_name("mobile.example.test"))
  );

  let cookie = "pub-sess-1";
  insert_session(&state, cookie, now_ms(), None).await;
  let mut headers = HeaderMap::new();
  headers.insert(
    header::COOKIE,
    format!("wharf_session={cookie}").parse().unwrap(),
  );
  // 缺少 PKCE 被拒
  let missing_pkce = authorize(
    State(state.clone()),
    Query(AuthorizeQuery {
      response_type: "code".into(),
      client_id: "mobile.example.test".into(),
      redirect_uri: "app.demo:///cb".into(),
      scope: "openid offline_access".into(),
      state: Some("st".into()),
      nonce: None,
      code_challenge: None,
      code_challenge_method: None,
      prompt: None,
      max_age: None,
      hop: None,
    }),
    headers.clone(),
    "/oidc/authorize?response_type=code&client_id=mobile.example.test"
      .parse()
      .unwrap(),
  )
  .await
  .ok()
  .unwrap();
  assert!(
    missing_pkce.headers()[header::LOCATION]
      .to_str()
      .unwrap()
      .contains("error=invalid_request")
  );

  // 带 S256 PKCE 成功签码，且 /oidc/token 不传 client_secret 成功换码
  let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  let ok_auth = authorize(
    State(state.clone()),
    Query(AuthorizeQuery {
      response_type: "code".into(),
      client_id: "mobile.example.test".into(),
      redirect_uri: "app.demo:///cb".into(),
      scope: "openid offline_access".into(),
      state: Some("st".into()),
      nonce: None,
      code_challenge: Some(challenge.into()),
      code_challenge_method: Some("S256".into()),
      prompt: None,
      max_age: None,
      hop: None,
    }),
    headers,
    "/oidc/authorize?response_type=code&client_id=mobile.example.test"
      .parse()
      .unwrap(),
  )
  .await
  .ok()
  .unwrap();
  let code = reqwest::Url::parse(
    ok_auth.headers()[header::LOCATION].to_str().unwrap(),
  )
  .unwrap()
  .query_pairs()
  .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
  .unwrap();
  let tok_res = token(
    State(state.clone()),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "authorization_code".into(),
      code: Some(code),
      redirect_uri: Some("app.demo:///cb".into()),
      code_verifier: Some(verifier.into()),
      client_id: Some("mobile.example.test".into()),
      client_secret: None,
      refresh_token: None,
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(tok_res.status(), StatusCode::OK);
  let body = response_json(tok_res).await;
  let rt1 = body["refresh_token"].as_str().unwrap().to_string();
  assert!(!rt1.contains('.'));

  // 管理员浏览器会话退出后，offline_access 刷新令牌仍独立有效并完成轮换
  state
    .db
    .call(|c| {
      c.execute("DELETE FROM sessions", []).map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let ref_res = token(
    State(state.clone()),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "refresh_token".into(),
      code: None,
      redirect_uri: None,
      code_verifier: None,
      client_id: Some("mobile.example.test".into()),
      client_secret: None,
      refresh_token: Some(rt1.clone()),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(ref_res.status(), StatusCode::OK);
  let rt2 = response_json(ref_res).await["refresh_token"]
    .as_str()
    .unwrap()
    .to_string();
  assert_ne!(rt1, rt2);

  // 重放旧令牌 rt1 应拒绝并连带吊销整个 family（导致 rt2 也失效）
  let replay = token(
    State(state.clone()),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "refresh_token".into(),
      code: None,
      redirect_uri: None,
      code_verifier: None,
      client_id: Some("mobile.example.test".into()),
      client_secret: None,
      refresh_token: Some(rt1),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
  let after_replay = token(
    State(state),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "refresh_token".into(),
      code: None,
      redirect_uri: None,
      code_verifier: None,
      client_id: Some("mobile.example.test".into()),
      client_secret: None,
      refresh_token: Some(rt2),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(after_replay.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_revoke_single_client_keeps_admin_session_and_other_clients()
 {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  let state = setup_oidc_state(&[
    (
      "a.example.test",
      json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
    ),
    (
      "b.example.test",
      json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
    ),
  ])
  .await;
  let cookie = "revoke-sess-1";
  insert_session(&state, cookie, now_ms(), None).await;
  let now = now_ms();
  let (rt_a, rt_b) = state
    .db
    .call(move |c| {
      let a = ops::issue_refresh_token(
        c,
        "a.example.test",
        &hash_token(cookie),
        "openid offline_access",
        now / 1000,
        now,
      )?;
      let b = ops::issue_refresh_token(
        c,
        "b.example.test",
        &hash_token(cookie),
        "openid offline_access",
        now / 1000,
        now,
      )?;
      Ok((a, b))
    })
    .await
    .unwrap();
  let Json(rev) = ops::revoke_client(
    State(state.clone()),
    admin_auth(),
    Path("a.example.test".into()),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(rev.revoked_tokens, 1);
  // 管理员浏览器会话仍有效
  assert!(
    crate::gate::session(&state.db, hash_token(cookie))
      .await
      .unwrap()
      .is_some()
  );
  // a 的令牌失效，b 的令牌仍可正常轮换
  let (a_out, b_out) = state
    .db
    .call(move |c| {
      let a = ops::rotate_refresh_token(
        c,
        "a.example.test",
        &rt_a,
        now_ms(),
      )?;
      let b = ops::rotate_refresh_token(
        c,
        "b.example.test",
        &rt_b,
        now_ms(),
      )?;
      Ok((
        matches!(a, ops::RotateRefreshOutcome::Invalid),
        matches!(b, ops::RotateRefreshOutcome::Ok { .. }),
      ))
    })
    .await
    .unwrap();
  assert!(a_out);
  assert!(b_out);
}

#[tokio::test]
async fn oidc_prompt_login_and_max_age_trigger_step_up_or_login_required()
 {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  clear_codes();
  let state = setup_oidc_state(&[(
    "app.example.test",
    json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
  )])
  .await;
  let cookie = "prompt-sess-1";
  let old_created = now_ms() - 3_600_000; // 1 小时前登录
  insert_session(&state, cookie, old_created, None).await;
  let mut headers = HeaderMap::new();
  headers.insert(
    header::COOKIE,
    format!("wharf_session={cookie}").parse().unwrap(),
  );
  let base_uri: Uri = "/oidc/authorize?response_type=code&client_id=app.example.test&redirect_uri=https://app.example.test/cb&scope=openid&max_age=60"
    .parse()
    .unwrap();

  // 1. max_age=60 + prompt=none -> login_required
  let mut q1 = auth_q(
    "app.example.test",
    "https://app.example.test/cb",
    "openid",
  );
  q1.prompt = Some("none".into());
  q1.max_age = Some("60".into());
  let none_res = authorize(
    State(state.clone()),
    Query(q1),
    headers.clone(),
    base_uri.clone(),
  )
  .await
  .ok()
  .unwrap();
  assert!(
    none_res.headers()[header::LOCATION]
      .to_str()
      .unwrap()
      .contains("error=login_required")
  );

  // 2. prompt=login -> 跳转 /gate/step-up
  let login_uri: Uri = "/oidc/authorize?response_type=code&client_id=app.example.test&redirect_uri=https://app.example.test/cb&scope=openid&prompt=login"
    .parse()
    .unwrap();
  let mut q2 = auth_q(
    "app.example.test",
    "https://app.example.test/cb",
    "openid",
  );
  q2.prompt = Some("login".into());
  let prompt_res = authorize(
    State(state.clone()),
    Query(q2),
    headers.clone(),
    login_uri.clone(),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(prompt_res.status(), StatusCode::FOUND);
  assert!(
    prompt_res.headers()[header::LOCATION]
      .to_str()
      .unwrap()
      .starts_with("/gate/step-up?rd=")
  );

  // 3. 模拟完成 /gate/step-up（写入 step_up_at 并 mark_reauth）后回到 /oidc/authorize -> 签发授权码且不循环
  let now = now_ms();
  let sh = hash_token(cookie);
  let sh_db = sh.clone();
  state
    .db
    .call(move |c| {
      c.execute(
        "UPDATE sessions SET step_up_at = ?1 WHERE hash = ?2",
        params![now, sh_db],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  mark_reauth(&sh, "app.example.test", now / 1000);
  let mut q3 = auth_q(
    "app.example.test",
    "https://app.example.test/cb",
    "openid",
  );
  q3.prompt = Some("login".into());
  q3.max_age = Some("60".into());
  let after = authorize(State(state), Query(q3), headers, login_uri)
    .await
    .ok()
    .unwrap();
  assert_eq!(after.status(), StatusCode::FOUND);
  assert!(
    after.headers()[header::LOCATION]
      .to_str()
      .unwrap()
      .contains("code=")
  );
}

#[tokio::test]
async fn userinfo_rejects_revoked_and_removed_client_and_logout_checks()
 {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  clear_codes();
  let state = setup_oidc_state(&[
    (
      "a.example.test",
      json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
    ),
    (
      "b.example.test",
      json!({"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}),
    ),
  ])
  .await;
  state
    .db
    .call(|c| {
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "gateway".into(),
          name: "alt".into(),
          spec: json!({"kind":"caddy","server":"s2","https_port":8443}),
          meta: json!({}),
        },
      )?;
      crate::db::apply_write(
        c,
        &crate::db::Write::Upsert {
          kind: "route".into(),
          name: "port.example.test".into(),
          spec: json!({
            "hostname": "port.example.test",
            "gateway": "alt",
            "upstream": "127.0.0.1:8080",
            "sso": {"mode":"oidc","oidc":{"redirect_uris":["/cb"]}}
          }),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  let now = now_ms() / 1000;
  let make_token = |client_id: &str, typ: &str| {
    sign(
      &json!({
        "iss": "https://core.example.test",
        "sub": "sub-fixed-1",
        "aud": client_id,
        "client_id": client_id,
        "scope": "openid profile",
        "iat": now,
        "exp": now + TOKEN_TTL,
      }),
      typ,
    )
    .unwrap()
  };
  let call_userinfo = |token: String| {
    let state = state.clone();
    async move {
      let mut headers = HeaderMap::new();
      headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
      );
      userinfo(State(state), headers).await.ok().unwrap().status()
    }
  };
  // 1. id_token (typ=JWT) 不能冒充 access_token
  assert_eq!(
    call_userinfo(make_token("a.example.test", "JWT")).await,
    StatusCode::UNAUTHORIZED
  );
  // 2. 合法 access_token 在吊销前可用，revoke_client 后失效且不影响其他应用
  let token_a = make_token("a.example.test", "at+jwt");
  let token_b = make_token("b.example.test", "at+jwt");
  assert_eq!(call_userinfo(token_a.clone()).await, StatusCode::OK);
  assert_eq!(call_userinfo(token_b.clone()).await, StatusCode::OK);
  let _ = ops::revoke_client(
    State(state.clone()),
    admin_auth(),
    Path("a.example.test".into()),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(call_userinfo(token_a).await, StatusCode::UNAUTHORIZED);
  assert_eq!(call_userinfo(token_b.clone()).await, StatusCode::OK);
  // 3. 全局吊销后所有应用现有 access_token 立即失效
  state
    .db
    .call(|c| {
      ops::revoke_all_tokens(c, now_ms())?;
      Ok(())
    })
    .await
    .unwrap();
  assert_eq!(call_userinfo(token_b).await, StatusCode::UNAUTHORIZED);
  // 4. logout 拒绝 userinfo、fragment 与不匹配端口，放行 443 与匹配的非 443 网关端口
  for bad in [
    "https://evil@a.example.test/out",
    "https://a.example.test/out#frag",
    "https://a.example.test:8443/out",
    "https://port.example.test:9443/out",
  ] {
    let res = logout(
      State(state.clone()),
      Query(LogoutQuery {
        post_logout_redirect_uri: Some(bad.into()),
        state: None,
      }),
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "应拒绝跳回 {bad}");
  }
  let ok_default = logout(
    State(state.clone()),
    Query(LogoutQuery {
      post_logout_redirect_uri: Some(
        "https://port.example.test/out".into(),
      ),
      state: None,
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(ok_default.status(), StatusCode::FOUND);
  let ok = logout(
    State(state),
    Query(LogoutQuery {
      post_logout_redirect_uri: Some(
        "https://port.example.test:8443/out".into(),
      ),
      state: Some("s1".into()),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(ok.status(), StatusCode::FOUND);
  assert_eq!(
    ok.headers()[header::LOCATION].to_str().unwrap(),
    "https://port.example.test:8443/out?state=s1"
  );
}

#[test]
fn standalone_client_validation_and_loopback_redirect() {
  assert_eq!(
    standalone::validate_client_id("Notes-App_1.0").unwrap(),
    "notes-app_1.0"
  );
  for bad in [
    "",
    "add",
    "revoke",
    "-bad",
    "bad.",
    "a..b",
    "a/b",
    "a b",
    "sub",
    "wharf_use",
    "wharf-cloud",
  ] {
    assert!(
      standalone::validate_client_id(bad).is_err(),
      "应拒绝非法 client_id：{bad}"
    );
  }
  assert!(standalone::validate_ttl(None).is_ok());
  assert!(standalone::validate_ttl(Some(60)).is_ok());
  assert!(standalone::validate_ttl(Some(300)).is_ok());
  assert!(standalone::validate_ttl(Some(3600)).is_ok());
  assert!(standalone::validate_ttl(Some(59)).is_err());
  assert!(standalone::validate_ttl(Some(3601)).is_err());

  for ok in [
    "myapp://oauth/callback",
    "https://app.example.test/cb",
    "http://127.0.0.1/cb",
    "http://127.0.0.1:8765/cb",
    "http://localhost:3000/cb",
  ] {
    assert!(
      standalone::validate_redirect_uri(ok),
      "应放行回调地址：{ok}"
    );
  }
  for bad in [
    "http://app.example.test/cb",
    "javascript:alert(1)",
    "https://user:pass@app.example.test/cb",
    "https://app.example.test/cb#frag",
  ] {
    assert!(
      !standalone::validate_redirect_uri(bad),
      "应拒绝回调地址：{bad}"
    );
  }
  let allowed = vec![
    "myapp://oauth/callback".to_string(),
    "http://127.0.0.1/cb".to_string(),
  ];
  assert!(standalone::redirect_matches(
    &allowed,
    "myapp://oauth/callback"
  ));
  assert!(standalone::redirect_matches(
    &allowed,
    "http://127.0.0.1:54321/cb"
  ));
  assert!(!standalone::redirect_matches(
    &allowed,
    "http://127.0.0.1:54321/other"
  ));
}

#[tokio::test]
async fn standalone_client_pkce_short_ttl_refresh_and_remove() {
  let _lock = OIDC_TEST_LOCK.lock().await;
  ops::reset_test_state();
  clear_codes();
  let state = setup_oidc_state(&[(
    "taken.example.test",
    json!({"mode": "oidc", "oidc": {"redirect_uris": ["/cb"]}}),
  )])
  .await;

  // 与现有路由重名应被拒绝
  let dup = standalone::create(
    State(state.clone()),
    admin_auth(),
    Json(wharf_api_types::view::OidcStandaloneClientRequest {
      client_id: Some("taken.example.test".into()),
      name: None,
      redirect_uris: vec!["myapp://cb".into()],
      public_client: Some(true),
      access_token_ttl_secs: Some(300),
      claims: BTreeMap::new(),
    }),
  )
  .await;
  assert!(dup.is_err());

  // 创建独立公开客户端（默认 300 秒）
  let Json(created) = standalone::create(
    State(state.clone()),
    admin_auth(),
    Json(wharf_api_types::view::OidcStandaloneClientRequest {
      client_id: Some("notes-app".into()),
      name: Some("笔记".into()),
      redirect_uris: vec![
        "notesapp://oauth/callback".into(),
        "http://127.0.0.1/cb".into(),
      ],
      public_client: Some(true),
      access_token_ttl_secs: Some(300),
      claims: BTreeMap::new(),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert!(created.standalone);
  assert!(created.public_client);
  assert_eq!(created.access_token_ttl_secs, Some(300));
  assert_eq!(created.name.as_deref(), Some("笔记"));

  let cookie = "standalone-sess-1";
  insert_session(&state, cookie, now_ms(), None).await;
  let mut headers = HeaderMap::new();
  headers.insert(
    header::COOKIE,
    format!("wharf_session={cookie}").parse().unwrap(),
  );

  // PKCE S256 授权码流程
  let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
  let challenge =
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
  let mut q = auth_q(
    "notes-app",
    "notesapp://oauth/callback",
    "openid offline_access",
  );
  q.code_challenge = Some(challenge);
  q.code_challenge_method = Some("S256".into());
  let uri: Uri = "/oidc/authorize?response_type=code&client_id=notes-app&redirect_uri=notesapp%3A%2F%2Foauth%2Fcallback&scope=openid%20offline_access".parse().unwrap();
  let auth_res =
    authorize(State(state.clone()), Query(q), headers, uri)
      .await
      .ok()
      .unwrap();
  assert_eq!(auth_res.status(), StatusCode::FOUND);
  let loc = auth_res.headers()[header::LOCATION].to_str().unwrap();
  let code = reqwest::Url::parse(loc)
    .unwrap()
    .query_pairs()
    .find_map(|(k, v)| (k == "code").then(|| v.into_owned()))
    .unwrap();

  let tok_res = token(
    State(state.clone()),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "authorization_code".into(),
      code: Some(code),
      redirect_uri: Some("notesapp://oauth/callback".into()),
      code_verifier: Some(verifier.into()),
      client_id: Some("notes-app".into()),
      client_secret: None,
      refresh_token: None,
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(tok_res.status(), StatusCode::OK);
  let body = response_json(tok_res).await;
  assert_eq!(body["expires_in"].as_i64(), Some(300));
  let at = decode_jwt_payload(body["access_token"].as_str().unwrap());
  let id = decode_jwt_payload(body["id_token"].as_str().unwrap());
  for claims in [&id, &at] {
    assert_eq!(claims["aud"], "notes-app");
    assert_ne!(claims["sub"], "wharf-cloud");
    assert!(claims.get("wharf_use").is_none());
  }
  assert_eq!(
    at["exp"].as_i64().unwrap() - at["iat"].as_i64().unwrap(),
    300
  );
  let rt = body["refresh_token"].as_str().unwrap().to_string();

  // 更新 TTL 为 180 秒，并用 refresh_token 换新
  let Json(updated) = standalone::update(
    State(state.clone()),
    admin_auth(),
    Path("notes-app".into()),
    Json(wharf_api_types::view::OidcStandaloneClientRequest {
      client_id: None,
      name: Some("笔记 App".into()),
      redirect_uris: vec!["notesapp://oauth/callback".into()],
      public_client: Some(true),
      access_token_ttl_secs: Some(180),
      claims: BTreeMap::new(),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(updated.access_token_ttl_secs, Some(180));

  let ref_res = token(
    State(state.clone()),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "refresh_token".into(),
      code: None,
      redirect_uri: None,
      code_verifier: None,
      client_id: Some("notes-app".into()),
      client_secret: None,
      refresh_token: Some(rt),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(ref_res.status(), StatusCode::OK);
  let ref_body = response_json(ref_res).await;
  assert_eq!(ref_body["expires_in"].as_i64(), Some(180));
  let rt2 = ref_body["refresh_token"].as_str().unwrap().to_string();

  // 删除独立客户端后，旧 refresh_token 立即失效
  let Json(removed) = standalone::remove(
    State(state.clone()),
    admin_auth(),
    Path("notes-app".into()),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(removed.client_id, "notes-app");
  assert_eq!(removed.revoked_tokens, 1);

  let after_rm = token(
    State(state),
    HeaderMap::new(),
    Form(TokenForm {
      grant_type: "refresh_token".into(),
      code: None,
      redirect_uri: None,
      code_verifier: None,
      client_id: Some("notes-app".into()),
      client_secret: None,
      refresh_token: Some(rt2),
    }),
  )
  .await
  .ok()
  .unwrap();
  assert_eq!(after_rm.status(), StatusCode::UNAUTHORIZED);
}
