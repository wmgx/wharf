use axum::http::HeaderValue;
use wharf_api_types::ErrorCode;

use super::*;
use crate::db;

#[test]
fn deploy_hook_signature_verification_and_branch_matching() {
  let body =
    br#"{"ref":"refs/heads/main","after":"1234567890abcdef"}"#;
  let secret = "whsec_test_123456";
  let mac = hmac_sha256_hex(secret, body);

  // GitHub X-Hub-Signature-256
  let mut gh = HeaderMap::new();
  gh.insert(
    "x-hub-signature-256",
    HeaderValue::from_str(&format!("sha256={mac}")).unwrap(),
  );
  assert!(verify_signature(&gh, body, secret));
  assert!(!verify_signature(&gh, b"tampered", secret));

  // Gitea X-Gitea-Signature
  let mut gitea = HeaderMap::new();
  gitea.insert(
    "x-gitea-signature",
    HeaderValue::from_str(&mac).unwrap(),
  );
  assert!(verify_signature(&gitea, body, secret));

  // GitLab X-Gitlab-Token
  let mut gl = HeaderMap::new();
  gl.insert("x-gitlab-token", HeaderValue::from_str(secret).unwrap());
  assert!(verify_signature(&gl, body, secret));
  assert!(!verify_signature(&HeaderMap::new(), body, secret));

  // 事件与分支过滤
  let mut ping = HeaderMap::new();
  ping.insert("x-github-event", HeaderValue::from_static("ping"));
  assert_eq!(classify_push(&ping, b"{}", "main"), PushDecision::Pong);

  let mut pr = HeaderMap::new();
  pr.insert(
    "x-github-event",
    HeaderValue::from_static("pull_request"),
  );
  assert_eq!(
    classify_push(&pr, body, "main"),
    PushDecision::Ignored("非 push 事件")
  );

  let mut push = HeaderMap::new();
  push.insert("x-github-event", HeaderValue::from_static("push"));
  assert_eq!(
    classify_push(&push, body, "main"),
    PushDecision::Trigger
  );
  assert_eq!(
    classify_push(&push, body, "release"),
    PushDecision::Ignored("分支不匹配")
  );
  let del =
    format!(r#"{{"ref":"refs/heads/main","after":"{ZERO_SHA}"}}"#);
  assert_eq!(
    classify_push(&push, del.as_bytes(), "main"),
    PushDecision::Ignored("分支删除事件")
  );
  assert_eq!(
    classify_push(&HeaderMap::new(), b"", "main"),
    PushDecision::Trigger
  );
}

#[tokio::test]
async fn deploy_hook_crud_debounce_and_freeze_gate() {
  let mut state = crate::rules::tests::test_state();
  state
    .db
    .call_credentials(|c, key| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "git-app".into(),
          spec: json!({
            "server": "s1",
            "source": { "build": { "git": { "repo": "https://example.test/team/app", "ref": "main" } } }
          }),
          meta: json!({ "instance_id": "svc_git" }),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "img-app".into(),
          spec: json!({
            "server": "s1",
            "source": { "image": "nginx:1" }
          }),
          meta: json!({ "instance_id": "svc_img" }),
        },
      )?;
      key.put_secret(c, "HOOK_SEC", "secret-value-1234", 1, false)?;
      key.put_secret(c, "OTHER_SEC", "other-value-1234", 1, false)?;
      c.execute(
        "INSERT INTO secret_allowed_services (secret, service) VALUES ('OTHER_SEC', 'other-svc')",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let auth = || Auth {
    name: "admin".into(),
    perms: Perm::ALL.into_iter().collect(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: false,
  };

  // 非 Git 服务拒开
  let err = set(
    State(state.clone()),
    auth(),
    Path("img-app".into()),
    Json(DeployHookRequest {
      enabled: Some(true),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::InvalidInput);

  // 绑定系统密钥或越权白名单密钥被拒
  for bad_sec in ["WHARF_INTERNAL", "OTHER_SEC"] {
    let err = set(
      State(state.clone()),
      auth(),
      Path("git-app".into()),
      Json(DeployHookRequest {
        enabled: Some(true),
        secret: Some(bad_sec.into()),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0.code, ErrorCode::InvalidInput);
  }

  // 首次启用：一次性返回完整 URL，DB 只落 hash
  let Json(created) = set(
    State(state.clone()),
    auth(),
    Path("git-app".into()),
    Json(DeployHookRequest {
      enabled: Some(true),
      secret: Some("HOOK_SEC".into()),
      rotate: false,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let url1 = created.url.unwrap();
  let tok1 = url1.rsplit('/').next().unwrap().to_string();
  assert!(tok1.starts_with("wdh_"));
  let Json(shown) =
    show(State(state.clone()), auth(), Path("git-app".into()))
      .await
      .map_err(|e| e.0)
      .unwrap();
  assert!(shown.url.is_none());
  assert!(
    shown.url_preview.unwrap().starts_with("/deploy-hook/wdh_")
  );
  assert_eq!(shown.secret.as_deref(), Some("HOOK_SEC"));
  let refs =
    state.db.call(|c| secret_refs(c, "HOOK_SEC")).await.unwrap();
  assert_eq!(refs, ["git-app"]);

  // 轮换后旧口令 hash 不再命中
  let Json(rotated) = set(
    State(state.clone()),
    auth(),
    Path("git-app".into()),
    Json(DeployHookRequest {
      rotate: true,
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let tok2 =
    rotated.url.unwrap().rsplit('/').next().unwrap().to_string();
  assert_ne!(tok1, tok2);
  let h1 = hash_token(&tok1);
  let h2 = hash_token(&tok2);
  assert!(
    state
      .db
      .call(move |c| load_by_hash(c, &h1))
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    state
      .db
      .call(move |c| load_by_hash(c, &h2))
      .await
      .unwrap()
      .is_some()
  );

  // 防抖代号递增后旧代号自动失效
  let g1 = runner::bump_debounce("git-app");
  let g2 = runner::bump_debounce("git-app");
  assert!(!runner::is_current_generation("git-app", g1));
  assert!(runner::is_current_generation("git-app", g2));

  // M4 冻结写闸门：冻结期间后台防抖任务直接跳过，不触库
  state
    .db
    .call(|c| db::set_setting(c, "core_move.fence", Some("m1")))
    .await
    .unwrap();
  let frozen_cm = crate::core_move::CoreMove::load_fence_on_boot(
    &state.db,
    &state.locks,
    None,
    None,
    None,
  )
  .await
  .unwrap();
  Arc::get_mut(&mut state).unwrap().core_move = frozen_cm;
  runner::run_debounced(
    state.clone(),
    "git-app".into(),
    g2,
    Duration::ZERO,
  )
  .await;

  // 解冻后删服务同步清理 deploy_hooks 行
  state
    .db
    .call(|c| {
      c.pragma_update(None, "query_only", false)
        .map_err(sql_err)?;
      db::apply_write(
        c,
        &db::Write::Delete {
          kind: "service".into(),
          name: "git-app".into(),
        },
      )
    })
    .await
    .unwrap();
  assert!(
    state
      .db
      .call(|c| load_by_service(c, "git-app"))
      .await
      .unwrap()
      .is_none()
  );
}
