use std::collections::BTreeMap;

use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  service_checks::PortCheckSpec,
  spec::{
    AutoUpdatePolicy, BuildSource, Change, ImagePullMode, Limits,
    PortSpec, RouteSpec, ServiceSpec, Source,
  },
  view::{RouteView, ServiceView},
};

use super::{
  init_from_service,
  manifest::{
    MANIFEST_FILE, load_manifest, normalize_build_path,
    parse_and_validate_manifest,
  },
  prepare_up,
  preserved::empty_service_spec,
  secret::detect_plaintext_secret,
};
use crate::client::CliError;

fn sample_service_view(name: &str, spec: ServiceSpec) -> ServiceView {
  serde_json::from_value(json!({
    "name": name,
    "spec": spec,
    "host_ports": {},
    "addresses": {},
    "version": 1
  }))
  .unwrap()
}

fn sample_route_view(
  id: &str,
  spec: RouteSpec,
  core: bool,
) -> RouteView {
  serde_json::from_value(json!({
    "id": id,
    "spec": spec,
    "core": core,
    "url": format!("https://{}", spec.hostname),
    "version": 1
  }))
  .unwrap()
}

#[test]
fn route_ownership_conflicts_return_conflict_with_owner_details() {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(
    tmp.path().join("Dockerfile"),
    "FROM alpine:3.22\nEXPOSE 8080\n",
  )
  .unwrap();
  std::fs::write(
    tmp.path().join(MANIFEST_FILE),
    r#"
name = "app"
server = "s1"

[[routes]]
hostname = "Other.Example.Test."
[[routes]]
hostname = "ext.example.test"
[[routes]]
hostname = "redir.example.test"
[[routes]]
hostname = "share.example.test"
[[routes]]
hostname = "offline.example.test"
[[routes]]
hostname = "panel.example.test"
"#,
  )
  .unwrap();

  let all_routes = vec![
    sample_route_view(
      "r_other",
      RouteSpec {
        hostname: "other.example.test".into(),
        service: "billing".into(),
        ..Default::default()
      },
      false,
    ),
    sample_route_view(
      "r_ext",
      RouteSpec {
        hostname: "ext.example.test".into(),
        upstream: Some("http://127.0.0.1:9000".into()),
        ..Default::default()
      },
      false,
    ),
    sample_route_view(
      "r_redir",
      RouteSpec {
        hostname: "redir.example.test".into(),
        redirect: Some("https://docs.example.test".into()),
        ..Default::default()
      },
      false,
    ),
    sample_route_view(
      "r_share",
      RouteSpec {
        hostname: "share.example.test".into(),
        service: "app".into(),
        expires_at: Some(4_102_444_800_000),
        ..Default::default()
      },
      false,
    ),
    sample_route_view(
      "r_offline",
      RouteSpec {
        hostname: "offline.example.test".into(),
        offline: true,
        ..Default::default()
      },
      false,
    ),
    sample_route_view(
      "r_core",
      RouteSpec {
        hostname: "panel.example.test".into(),
        upstream: Some("127.0.0.1:3000".into()),
        ..Default::default()
      },
      true,
    ),
  ];

  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let err = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "app",
    "s1",
    None,
    &all_routes,
    false,
  )
  .err()
  .unwrap();
  let CliError::Api(api_err) = err else {
    panic!("expected ApiError");
  };
  assert_eq!(api_err.code, ErrorCode::Conflict);
  for expected in [
    "other.example.test",
    "billing",
    "ext.example.test",
    "外部上游",
    "redir.example.test",
    "跳转",
    "share.example.test",
    "临时分享",
    "offline.example.test",
    "已下线页",
    "panel.example.test",
    "核心路由",
  ] {
    assert!(
      api_err.message.contains(expected),
      "conflict message missing {expected}: {}",
      api_err.message
    );
  }
}

#[test]
fn strict_plaintext_secret_detection_blocks_bypasses_and_allows_pure_refs()
 {
  // 必须放行的纯引用与合法普通值
  for (k, v) in [
    ("API_KEY", "[[A]]"),
    ("DB_PASSWORD", "[[url:DB_PASS]]"),
    ("APP_SECRET", "[[account.demo.password]]"),
    ("DATABASE_URL", "postgres://[[USER]]:[[PASS]]@db/x"),
    ("DATABASE_URL", "postgres://[[url:USER]]:[[url:PASS]]@db/x"),
    ("DB_SECRET", "postgres://[[USER]]:[[PASS]]@db/x"),
    ("AUTHORIZATION", "Bearer [[API_TOKEN]]"),
    ("CUSTOM_HEADER", "Authorization: Bearer [[API_TOKEN]]"),
    ("BASIC_CREDENTIAL", "[[USER]]:[[PASS]]"),
    ("APP_ENV", "production"),
    ("APP_NAME", "demo-[[var:STAGE]]"),
    ("AUTH_HEADER", "X-Auth-User"),
    ("PLAN_NAME", "Basic Standard"),
    ("TIER", "Basic Enterprise"),
    (
      "DATABASE_URL",
      "postgres://postgres:[[DB_PASS]]@[[@postgres]]/app",
    ),
    ("REDIS_URL", "redis://:[[REDIS_PASS]]@[[@redis]]/0"),
    (
      "DB_SECRET",
      "postgres://postgres:[[DB_PASS]]@[[@postgres]]/app",
    ),
  ] {
    assert!(
      detect_plaintext_secret(k, v).is_none(),
      "should allow {k}={v:?}, got {:?}",
      detect_plaintext_secret(k, v)
    );
  }

  // 必须拦截的明文与绕过手法
  for (k, v) in [
    ("DB_PASSWORD", "realpass-${1}"),
    ("API_SECRET", "raw-secret-[[APP_ENV]]"),
    ("DB_PASSWORD", "[[APP_ENV]]-raw"),
    ("CUSTOM_HEADER", "Bearer sk-1234567890abcdefghijklmnop"),
    ("CUSTOM_HEADER", "Bearer sk-short"),
    ("CUSTOM_HEADER", "Authorization: Bearer raw-token-val"),
    ("CUSTOM_HEADER", "Bearer raw-secret-[[APP_ENV]]"),
    ("CUSTOM_HEADER", "Bearer realpass-${1}"),
    ("DATABASE_URL", "postgres://user:raw-[[PASS]]@db/x"),
    ("DATABASE_URL", "postgres://user:realpass-${1}@db/x"),
    (
      "DATABASE_URL",
      "postgres://postgres:plainpass@[[@postgres]]/app",
    ),
    (
      "DATABASE_URL",
      "postgres://postgres:raw-[[DB_PASS]]@[[@postgres]]/app",
    ),
    ("CUSTOM_HEADER", "Basic dXNlcjpwYXNz"),
    ("CUSTOM_HEADER", "Basic user:pass"),
    ("AUTHORIZATION", "Basic opaquevalue"),
    ("NOTES", "token=ghp_1234567890abcdef"),
    ("NOTES", "sk-1234567890abcdefghijklmnop-[[APP_ENV]]"),
    ("NPM_TOKEN", "realpass-${1}"),
    ("BUILD_SECRET", "raw-secret-[[APP_ENV]]"),
  ] {
    assert!(
      detect_plaintext_secret(k, v).is_some(),
      "should reject {k}={v:?}"
    );
  }

  // wharf.toml 校验同时拦截 env 和 build.build_args 绕过，且不泄露原值
  let tmp = tempfile::tempdir().unwrap();
  let bad_toml = r#"
name = "sec-app"
server = "s1"

[build.build_args]
MODE = "prod"
NPM_TOKEN = "realpass-${1}"
PIP_SECRET = "raw-secret-[[APP_ENV]]"
AUTH_HEADER = "Bearer sk-1234567890abcdefghijklmnop"

[env]
API_KEY = "[[A]]"
DATABASE_URL = "postgres://[[USER]]:[[PASS]]@db/x"
DB_PASSWORD = "realpass-${1}"
APP_SECRET = "raw-secret-[[APP_ENV]]"
X_AUTH = "Bearer sk-9876543210zyxwvutsrqponm"
"#;
  let err = parse_and_validate_manifest(
    &tmp.path().join(MANIFEST_FILE),
    tmp.path(),
    bad_toml,
  )
  .unwrap_err();
  let CliError::Api(api_err) = err else {
    panic!("expected ApiError");
  };
  assert_eq!(api_err.code, ErrorCode::InvalidInput);
  for key in [
    "build.build_args.NPM_TOKEN",
    "build.build_args.PIP_SECRET",
    "build.build_args.AUTH_HEADER",
    "DB_PASSWORD",
    "APP_SECRET",
    "X_AUTH",
  ] {
    assert!(
      api_err.message.contains(key),
      "missing key {key} in {}",
      api_err.message
    );
  }
  for leaked in [
    "realpass-${1}",
    "raw-secret-[[APP_ENV]]",
    "sk-1234567890abcdefghijklmnop",
    "sk-9876543210zyxwvutsrqponm",
  ] {
    assert!(!api_err.message.contains(leaked));
  }

  // --init --from 也跳过这些绕过值（含 build_args）且不写出值，且立刻 up 保持零变化
  std::fs::write(
    tmp.path().join("Dockerfile"),
    "FROM alpine:3.22\nEXPOSE 8080\n",
  )
  .unwrap();
  let packed = wharf_pack::pack(tmp.path()).unwrap();
  let mut build_args = BTreeMap::new();
  build_args.insert("MODE".into(), "prod".into());
  build_args.insert("NPM_TOKEN".into(), "realpass-${1}".into());
  build_args.insert(
    "RAW_HEADER".into(),
    "Bearer sk-1234567890abcdefghijklmnop".into(),
  );
  let mut env = BTreeMap::new();
  env.insert("API_KEY".into(), "[[A]]".into());
  env.insert(
    "DATABASE_URL".into(),
    "postgres://postgres:[[DB_PASS]]@[[@postgres]]/app".into(),
  );
  env.insert(
    "REDIS_URL".into(),
    "redis://:[[REDIS_PASS]]@[[@redis]]/0".into(),
  );
  env.insert("PLAN_NAME".into(), "Basic Standard".into());
  env.insert("DB_PASSWORD".into(), "realpass-${1}".into());
  env.insert("APP_SECRET".into(), "raw-secret-[[APP_ENV]]".into());
  env.insert(
    "X_AUTH".into(),
    "Bearer sk-9876543210zyxwvutsrqponm".into(),
  );
  let mut spec = empty_service_spec(
    "s1".into(),
    Source::Build(BuildSource {
      upload: Some(packed.sha256.clone()),
      build_args,
      ..Default::default()
    }),
  );
  spec.ports = vec![PortSpec {
    name: "http".into(),
    container: Some(8080),
    host: None,
    udp: false,
  }];
  spec.env = env;
  let service = sample_service_view("sec-from", spec.clone());
  let init = init_from_service(tmp.path(), &service, &[]).unwrap();
  assert_eq!(
    init.skipped_secret_envs,
    vec!["APP_SECRET", "DB_PASSWORD", "X_AUTH"]
  );
  assert_eq!(
    init.skipped_secret_build_args,
    vec!["NPM_TOKEN", "RAW_HEADER"]
  );
  let text =
    std::fs::read_to_string(tmp.path().join(MANIFEST_FILE)).unwrap();
  for leaked in [
    "realpass-${1}",
    "raw-secret-[[APP_ENV]]",
    "sk-1234567890abcdefghijklmnop",
    "sk-9876543210zyxwvutsrqponm",
  ] {
    assert!(!text.contains(leaked));
  }
  assert!(text.contains("[[A]]"));
  assert!(
    text
      .contains("postgres://postgres:[[DB_PASS]]@[[@postgres]]/app")
  );
  assert!(text.contains("redis://:[[REDIS_PASS]]@[[@redis]]/0"));
  assert!(text.contains("PLAN_NAME = \"Basic Standard\""));
  assert!(text.contains("MODE = \"prod\""));

  // 立刻加载并 prepare_up：被跳过的 env 和 build_args 保持线上现值，整体零变化
  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let prepared = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "sec-from",
    "s1",
    Some(&service),
    &[],
    false,
  )
  .unwrap();
  assert!(!prepared.has_changes);
  assert!(
    prepared
      .context
      .preserved
      .iter()
      .any(|f| f == "build.build_args.NPM_TOKEN")
  );
  assert!(
    prepared
      .context
      .preserved
      .iter()
      .any(|f| f == "build.build_args.RAW_HEADER")
  );
  match &prepared.request.changes[0] {
    Change::UpsertService { spec: desired, .. } => {
      assert_eq!(desired, &spec);
    }
    other => panic!("unexpected change: {other:?}"),
  }
}

#[test]
fn upload_decision_flag_tracks_config_and_zero_change_accurately() {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(
    tmp.path().join("Dockerfile"),
    "FROM alpine:3.22\nEXPOSE 8080\n",
  )
  .unwrap();
  let packed = wharf_pack::pack(tmp.path()).unwrap();

  let mut spec = empty_service_spec(
    "s1".into(),
    Source::Build(BuildSource {
      upload: Some(packed.sha256.clone()),
      ..Default::default()
    }),
  );
  spec.ports = vec![PortSpec {
    name: "http".into(),
    container: Some(8080),
    host: None,
    udp: false,
  }];
  spec.env.insert("APP_ENV".into(), "prod".into());
  let existing = sample_service_view("cfg-app", spec);

  // 1. 源码与配置完全相同 -> has_changes = false（零变化不上传）
  std::fs::write(
    tmp.path().join(MANIFEST_FILE),
    "name = \"cfg-app\"\nserver = \"s1\"\n[env]\nAPP_ENV = \"prod\"\n",
  )
  .unwrap();
  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let unchanged = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "cfg-app",
    "s1",
    Some(&existing),
    &[],
    false,
  )
  .unwrap();
  assert!(!unchanged.has_changes);
  assert!(!unchanged.should_ensure_upload(false));
  // 零变化下 `--apply` 仍须检查控制面是否有包，以应对现实漂移 + 旧包被清理。
  assert!(unchanged.should_ensure_upload(true));

  // 2. 源码摘要没变但配置变化（env 改动）-> has_changes = true（预览仍需确保源码包在控制面）
  std::fs::write(
    tmp.path().join(MANIFEST_FILE),
    "name = \"cfg-app\"\nserver = \"s1\"\n[env]\nAPP_ENV = \"staging\"\n",
  )
  .unwrap();
  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let cfg_changed = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "cfg-app",
    "s1",
    Some(&existing),
    &[],
    false,
  )
  .unwrap();
  assert_eq!(cfg_changed.packed.sha256, packed.sha256);
  assert!(cfg_changed.has_changes);
  assert!(cfg_changed.should_ensure_upload(false));

  // 3. 新建服务 -> has_changes = true
  let created = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "cfg-app",
    "s1",
    None,
    &[],
    false,
  )
  .unwrap();
  assert!(created.has_changes);
}

#[test]
fn source_switch_from_image_and_compose_marks_cleared_fields_and_warns()
 {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(
    tmp.path().join("Dockerfile"),
    "FROM alpine:3.22\nEXPOSE 8080\n",
  )
  .unwrap();
  std::fs::write(
    tmp.path().join(MANIFEST_FILE),
    "name = \"switch-app\"\nserver = \"s1\"\n",
  )
  .unwrap();
  let (path, manifest) = load_manifest(tmp.path()).unwrap();

  // 1. 镜像 -> 本机源码构建：pull_policy / 非 digest 的 auto_update_policy 归入 cleared，不得出现在 preserved
  let mut img_spec = empty_service_spec(
    "s1".into(),
    Source::Image("nginx:1.27".into()),
  );
  img_spec.ports = vec![PortSpec {
    name: "http".into(),
    container: Some(80),
    host: None,
    udp: false,
  }];
  img_spec.pull_policy = Some(ImagePullMode::Always);
  img_spec.auto_update_policy = Some(AutoUpdatePolicy::Patch);
  img_spec.limits = Some(Limits {
    memory_mb: Some(256),
    cpu_milli: None,
    pids: None,
  });
  let img_view = sample_service_view("switch-app", img_spec);
  let from_img = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "switch-app",
    "s1",
    Some(&img_view),
    &[],
    false,
  )
  .unwrap();
  assert!(from_img.has_changes);
  assert!(
    from_img
      .context
      .source_switch
      .as_deref()
      .is_some_and(|s| s.contains("镜像") && s.contains("nginx:1.27"))
  );
  assert!(
    from_img
      .warnings
      .iter()
      .any(|w| w.contains("来源切换") && w.contains("pull_policy"))
  );
  for cleared in ["pull_policy", "auto_update_policy"] {
    assert!(
      from_img.context.cleared.iter().any(|f| f == cleared),
      "expected {cleared} in cleared: {:?}",
      from_img.context.cleared
    );
    assert!(
      !from_img.context.preserved.iter().any(|f| f == cleared),
      "{cleared} must not be in preserved: {:?}",
      from_img.context.preserved
    );
  }
  assert!(from_img.context.preserved.iter().any(|f| f == "limits"));
  assert!(from_img.context.preserved.iter().any(|f| f == "ports"));

  // 2. Compose -> 本机源码构建：ports / port_checks / container / container_limits / pull_policy / compose_env 均归入 cleared
  let mut cmp_spec = empty_service_spec(
    "s1".into(),
    Source::Compose {
      content: Some(
        "services:\n  web:\n    image: nginx:1.27\n".into(),
      ),
      file: None,
    },
  );
  cmp_spec.ports = vec![PortSpec {
    name: "web".into(),
    container: None,
    host: Some(8080),
    udp: false,
  }];
  cmp_spec
    .port_checks
    .insert("web".into(), PortCheckSpec::Off);
  cmp_spec.container = Some("web".into());
  cmp_spec.container_limits.insert(
    "web".into(),
    Limits {
      memory_mb: Some(512),
      cpu_milli: None,
      pids: None,
    },
  );
  cmp_spec.pull_policy = Some(ImagePullMode::IfMissing);
  cmp_spec.compose_env = true;
  cmp_spec.limits = Some(Limits {
    memory_mb: Some(1024),
    cpu_milli: None,
    pids: None,
  });
  let cmp_view = sample_service_view("switch-app", cmp_spec);
  let from_cmp = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "switch-app",
    "s1",
    Some(&cmp_view),
    &[],
    false,
  )
  .unwrap();
  assert!(
    from_cmp
      .context
      .source_switch
      .as_deref()
      .is_some_and(|s| s.contains("Compose"))
  );
  assert!(from_cmp.warnings.iter().any(|w| w.contains("来源切换")));
  for cleared in [
    "ports",
    "port_checks",
    "container",
    "pull_policy",
    "container_limits",
    "compose_env",
  ] {
    assert!(
      from_cmp.context.cleared.iter().any(|f| f == cleared),
      "expected {cleared} in cleared: {:?}",
      from_cmp.context.cleared
    );
    assert!(
      !from_cmp.context.preserved.iter().any(|f| f == cleared),
      "{cleared} must not be in preserved: {:?}",
      from_cmp.context.preserved
    );
  }
  assert!(from_cmp.context.preserved.iter().any(|f| f == "limits"));
  match &from_cmp.request.changes[0] {
    Change::UpsertService { spec: desired, .. } => {
      assert!(desired.pull_policy.is_none());
      assert!(desired.container.is_none());
      assert!(desired.container_limits.is_empty());
      assert!(!desired.compose_env);
      assert!(desired.port_checks.is_empty());
      assert_eq!(desired.ports[0].name, "http");
      assert_eq!(desired.ports[0].container, Some(8080));
    }
    other => panic!("unexpected change: {other:?}"),
  }
}

#[test]
fn build_path_dot_slash_is_accepted_and_normalized_to_root() {
  assert_eq!(normalize_build_path("./"), Ok(None));
  assert_eq!(normalize_build_path("."), Ok(None));
  assert_eq!(
    normalize_build_path("./services/api/"),
    Ok(Some("services/api".into()))
  );
  assert!(normalize_build_path("").is_err());
  assert!(normalize_build_path("../escape").is_err());
  assert!(normalize_build_path("/abs").is_err());

  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(
    tmp.path().join("Dockerfile"),
    "FROM alpine:3.22\nEXPOSE 8080\n",
  )
  .unwrap();
  std::fs::write(
    tmp.path().join(MANIFEST_FILE),
    "name = \"dot-app\"\nserver = \"s1\"\n[build]\npath = \"./\"\n",
  )
  .unwrap();

  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let prepared = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "dot-app",
    "s1",
    None,
    &[],
    false,
  )
  .unwrap();
  match &prepared.request.changes[0] {
    Change::UpsertService { spec, .. } => match &spec.source {
      Source::Build(b) => assert_eq!(b.path, None),
      other => panic!("expected build source: {other:?}"),
    },
    other => panic!("unexpected change: {other:?}"),
  }

  // build.dockerfile 指向目录 "./" 仍须被拒绝
  let bad_df = parse_and_validate_manifest(
    &tmp.path().join(MANIFEST_FILE),
    tmp.path(),
    "name = \"dot-app\"\n[build]\ndockerfile = \"./\"\n",
  );
  assert!(bad_df.is_err());

  // 已有服务带 "." / "./api" / "./Dockerfile" 原串时，反向生成后立刻 up 保持原串零变化
  for (raw_path, raw_df, sub_dir) in [
    (".", "./Dockerfile", None),
    ("./api", "./Dockerfile.api", Some("api")),
  ] {
    let dir = tempfile::tempdir().unwrap();
    let ctx = match sub_dir {
      Some(sub) => {
        let p = dir.path().join(sub);
        std::fs::create_dir(&p).unwrap();
        p
      }
      None => dir.path().to_path_buf(),
    };
    let df_name = raw_df.trim_start_matches("./");
    std::fs::write(
      ctx.join(df_name),
      "FROM alpine:3.22\nEXPOSE 8080\n",
    )
    .unwrap();
    let packed = wharf_pack::pack(dir.path()).unwrap();
    let mut spec = empty_service_spec(
      "s1".into(),
      Source::Build(BuildSource {
        upload: Some(packed.sha256.clone()),
        path: Some(raw_path.into()),
        dockerfile: Some(raw_df.into()),
        ..Default::default()
      }),
    );
    spec.ports = vec![PortSpec {
      name: "http".into(),
      container: Some(8080),
      host: None,
      udp: false,
    }];
    let view = sample_service_view("dot-from", spec.clone());
    init_from_service(dir.path(), &view, &[]).unwrap();
    let (mpath, manifest) = load_manifest(dir.path()).unwrap();
    let rep = prepare_up(
      dir.path(),
      &mpath,
      &manifest,
      "dot-from",
      "s1",
      Some(&view),
      &[],
      false,
    )
    .unwrap();
    assert!(!rep.has_changes, "raw_path={raw_path} raw_df={raw_df}");
    match &rep.request.changes[0] {
      Change::UpsertService { spec: desired, .. } => {
        assert_eq!(desired, &spec);
      }
      other => panic!("unexpected change: {other:?}"),
    }
  }
}
