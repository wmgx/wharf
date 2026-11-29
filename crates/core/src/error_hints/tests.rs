use super::*;
use axum::response::IntoResponse;

static TEST_CACHE_LOCK: tokio::sync::Mutex<()> =
  tokio::sync::Mutex::const_new(());

fn auth(services: Option<&[&str]>) -> Auth {
  Auth {
    name: "hint-tester".into(),
    perms: [Perm::Read, Perm::Apply].into(),
    services: services
      .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  }
}

#[test]
fn error_hint_matching_specificity_and_redaction() {
  let mut rules = vec![
    CachedHint {
      code: ErrorCode::AgentFailed,
      keyword_lower: "timeout".into(),
      target_name_lower: String::new(),
      hint: "通用超时提示".into(),
      suggest: Some("wharf server list".into()),
      updated_at: 10,
    },
    CachedHint {
      code: ErrorCode::AgentFailed,
      keyword_lower: "pull timeout".into(),
      target_name_lower: String::new(),
      hint: "镜像拉取超时，检查镜像源".into(),
      suggest: Some("wharf config list".into()),
      updated_at: 5,
    },
    CachedHint {
      code: ErrorCode::AgentFailed,
      keyword_lower: "timeout".into(),
      target_name_lower: "blog".into(),
      hint: "blog 需走代理镜像源".into(),
      suggest: Some("wharf service show blog".into()),
      updated_at: 1,
    },
    CachedHint {
      code: ErrorCode::NotFound,
      keyword_lower: "timeout".into(),
      target_name_lower: String::new(),
      hint: "不同错误码不应命中".into(),
      suggest: None,
      updated_at: 99,
    },
  ];
  sort_rules(&mut rules);

  let err = ApiError::new(
    ErrorCode::AgentFailed,
    "service blog docker PULL TIMEOUT",
  )
  .with_hint("原始提示");
  let out = apply_rules(err, &rules);
  assert_eq!(out.code, ErrorCode::AgentFailed);
  assert_eq!(out.code.exit_code(), 1);
  let hint = out.hint.as_deref().unwrap();
  // 最多附加 2 条，优先带 target 且关键字更长
  assert!(hint.starts_with(
    "原始提示；历史经验：blog 需走代理镜像源；历史经验：镜像拉取超时"
  ));
  assert!(!hint.contains("通用超时提示"));
  assert!(!hint.contains("不同错误码"));
  assert_eq!(
    out.suggest,
    vec!["wharf service show blog", "wharf config list"]
  );
}

#[tokio::test]
async fn error_hint_crud_rejects_scoped_token_and_duplicates() {
  let _guard = TEST_CACHE_LOCK.lock().await;
  let state = crate::rules::tests::test_state();

  let scoped_err = list(
    State(state.clone()),
    auth(Some(&["blog"])),
    Query(HintListQuery::default()),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(scoped_err.code, ErrorCode::Forbidden);

  let Json(created) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(CreateErrorHintRequest {
      code: ErrorCode::NotFound,
      keyword: "kb-unique-probe-404".into(),
      target: None,
      hint: "先检查目标是否存在".into(),
      suggest: Some("wharf service list".into()),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(created.id.starts_with("hnt_"));

  let dup = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(CreateErrorHintRequest {
      code: ErrorCode::NotFound,
      keyword: "KB-UNIQUE-PROBE-404".into(),
      target: None,
      hint: "重复".into(),
      suggest: None,
    }),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(dup.code, ErrorCode::AlreadyExists);

  let resp = crate::api::AppError(ApiError::not_found(
    "触发 kb-unique-probe-404",
  ))
  .into_response();
  assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
  let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
    .await
    .unwrap();
  let parsed: ApiError = serde_json::from_slice(&body).unwrap();
  assert_eq!(parsed.code, ErrorCode::NotFound);
  assert_eq!(
    parsed.hint.as_deref(),
    Some("历史经验：先检查目标是否存在")
  );
  assert_eq!(parsed.suggest, vec!["wharf service list"]);

  let _ = delete(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path(created.id),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let after = enrich(ApiError::not_found("触发 kb-unique-probe-404"));
  assert!(after.hint.is_none());
}
