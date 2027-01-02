use super::*;

#[test]
fn git_secret_names_allow_dash_but_new_dockerfile_template_conflicts_fail()
 {
  let mut w = sample();
  let mut spec = image_service("node1");
  let mut build: BuildSource = serde_json::from_value(json!({
      "git": {"repo": "https://example.test/one", "ref": "prod", "token_secret": "git-test"},
      "template": "node"
    })).unwrap();
  assert!(check_build("app", &build).is_ok());
  build.dockerfile = Some("Dockerfile".into());
  spec.source = Source::Build(build);
  assert!(
    w.apply_changes(&[Change::UpsertService {
      no_defaults: false,
      name: "app".into(),
      spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    }])
    .unwrap_err()
    .message
    .contains("不能同时")
  );
}

#[test]
fn build_source_args_and_target_validation() {
  use wharf_api_types::ErrorCode;
  let valid: BuildSource = serde_json::from_value(json!({
    "upload": "a".repeat(64),
    "dockerfile": "Dockerfile",
    "build_args": {"NODE_ENV": "production"},
    "target": "prod",
    "build_secrets": {"npmrc": "NPM_TOKEN"}
  }))
  .unwrap();
  assert!(check_build("app", &valid).is_ok());

  let mut bad_key = valid.clone();
  bad_key.build_args.insert("DOCKER_HOST".into(), "x".into());
  assert_eq!(
    check_build("app", &bad_key).unwrap_err().code,
    ErrorCode::InvalidInput
  );

  let mut secret_in_arg = valid.clone();
  secret_in_arg
    .build_args
    .insert("API_KEY".into(), "[[SECRET_A]]".into());
  let err = check_build("app", &secret_in_arg).unwrap_err();
  assert_eq!(err.code, ErrorCode::InvalidInput);
  assert!(err.hint.unwrap().contains("--build-secret"));

  let mut conflict_target = valid.clone();
  conflict_target.dockerfile = None;
  conflict_target.template = Some("node".into());
  assert_eq!(
    check_build("app", &conflict_target).unwrap_err().code,
    ErrorCode::InvalidInput
  );

  let mut bad_secret_id = valid.clone();
  bad_secret_id
    .build_secrets
    .insert("a,src=/etc/passwd".into(), "NPM_TOKEN".into());
  assert_eq!(
    check_build("app", &bad_secret_id).unwrap_err().code,
    ErrorCode::InvalidInput
  );
}

#[test]
fn build_source_push_to_validation_and_zero_drift() {
  use wharf_api_types::ErrorCode;
  let legacy_json = json!({
    "upload": "a".repeat(64),
    "dockerfile": "Dockerfile"
  });
  let legacy: BuildSource =
    serde_json::from_value(legacy_json.clone()).unwrap();
  assert!(legacy.push_to.is_none());
  let serialized = serde_json::to_value(&legacy).unwrap();
  assert!(serialized.get("push_to").is_none());
  let legacy_img = crate::render::build_image("app", &legacy, &[]);

  let mut with_push = legacy.clone();
  with_push.push_to = Some("ghcr.io/team/app:prod".into());
  assert!(check_build("app", &with_push).is_ok());
  assert_ne!(
    crate::render::build_image("app", &with_push, &[]),
    legacy_img
  );

  with_push.push_to = None;
  assert_eq!(
    crate::render::build_image("app", &with_push, &[]),
    legacy_img
  );

  for bad in [
    "https://ghcr.io/team/app",
    "ghcr.io/team/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "ghcr.io/Team/App",
    "my-app",
  ] {
    let mut invalid = legacy.clone();
    invalid.push_to = Some(bad.into());
    assert_eq!(
      check_build("app", &invalid).unwrap_err().code,
      ErrorCode::InvalidInput,
      "push_to={bad}"
    );
  }
}
