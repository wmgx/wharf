use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  spec::{
    BuildSource, Change, Limits, LoginSpec, LoginStep, LoginWrite,
    OidcClientSpec, PortSpec, RouteDnsMode, RouteSpec, ServiceSpec,
    Source, SsoMode, SsoSpec, VolumeSpec,
  },
  view::{RouteView, ServiceView},
};

use super::{
  UpRouteSpec, WharfManifest, init_from_service, init_new_project,
  manifest::{
    MANIFEST_FILE, load_manifest, parse_and_validate_manifest,
  },
  prepare_up,
  render::{find_key_line, manifest_to_toml},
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

fn sample_route_view(id: &str, spec: RouteSpec) -> RouteView {
  serde_json::from_value(json!({
    "id": id,
    "spec": spec,
    "url": format!("https://{}", spec.hostname),
    "version": 1
  }))
  .unwrap()
}

#[test]
fn reverse_generated_manifest_has_zero_diff_on_immediate_up() {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(
    tmp.path().join("requirements.txt"),
    "fastapi\nuvicorn\n",
  )
  .unwrap();
  std::fs::write(
    tmp.path().join("main.py"),
    "from fastapi import FastAPI\napp = FastAPI()\n",
  )
  .unwrap();
  let original_packed = wharf_pack::pack(tmp.path()).unwrap();

  let mut env = BTreeMap::new();
  env.insert("APP_ENV".into(), "production".into());
  env.insert("API_KEY".into(), "[[MY_API_KEY]]".into());
  env
    .insert("RAW_DB_PASSWORD".into(), "super-plain-secret-42".into());

  let mut build_args = BTreeMap::new();
  build_args.insert("MODE".into(), "prod".into());
  let mut build_secrets = BTreeMap::new();
  build_secrets.insert("pip".into(), "PIP_TOKEN".into());

  let mut spec = super::preserved::empty_service_spec(
    "s1".into(),
    Source::Build(BuildSource {
      upload: Some(original_packed.sha256.clone()),
      template: Some("python".into()),
      base: Some("python:3.13-slim".into()),
      start: Some(
        "uvicorn main:app --host 0.0.0.0 --port $PORT".into(),
      ),
      build_args,
      build_secrets,
      ..Default::default()
    }),
  );
  spec.ports = vec![PortSpec {
    name: "http".into(),
    container: Some(8000),
    host: None,
    udp: false,
  }];
  spec.env = env;
  spec.volumes = vec![VolumeSpec {
    name: "data".into(),
    target: "/data".into(),
    from_service: None,
    read_only: false,
    host_path: None,
    owner: None,
  }];
  // 线上存在但 wharf.toml 不管理的字段，应保持现值并在预览列出。
  spec.limits = Some(Limits {
    memory_mb: Some(512),
    cpu_milli: None,
    pids: None,
  });
  spec.tags = BTreeSet::from(["web".into()]);
  spec.timezone = Some("Asia/Shanghai".into());

  let service = sample_service_view("demo-api", spec.clone());
  let route_spec = RouteSpec {
    hostname: "demo.example.test".into(),
    service: "demo-api".into(),
    port: Some("http".into()),
    dns: RouteDnsMode::Manual,
    sso: Some(SsoSpec {
      login: None,
      header: None,
      trust_internal: false,
      mode: SsoMode::Gate,
      skip_paths: vec!["/health".into()],
      public: false,
      oidc: None,
      session_max_age_secs: None,
      step_up: false,
      step_up_max_age_secs: None,
    }),
    allow_ips: vec!["100.64.0.1".into()],
    ..Default::default()
  };
  let route = sample_route_view("rt_1", route_spec.clone());

  // 反向生成 wharf.toml
  let init = init_from_service(
    tmp.path(),
    &service,
    std::slice::from_ref(&route),
  )
  .unwrap();
  assert_eq!(init.mode, "from");
  assert_eq!(init.routes, vec!["demo.example.test"]);
  assert_eq!(init.skipped_secret_envs, vec!["RAW_DB_PASSWORD"]);
  assert!(
    init.warnings.iter().any(|w| w.contains("RAW_DB_PASSWORD"))
  );

  // 文件中绝不出现明文密钥
  let text =
    std::fs::read_to_string(tmp.path().join(MANIFEST_FILE)).unwrap();
  assert!(!text.contains("super-plain-secret-42"));
  assert!(text.contains("[[MY_API_KEY]]"));

  // 再次 --init --from 绝不覆盖已有文件
  let conflict = init_from_service(
    tmp.path(),
    &service,
    std::slice::from_ref(&route),
  )
  .err()
  .unwrap();
  assert!(matches!(
    conflict,
    CliError::Api(e) if e.code == ErrorCode::Conflict
  ));

  // 立刻加载并执行 prepare_up：源码包摘要与全部 ServiceSpec / RouteSpec 必须完全一致（零变化）
  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let prepared = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "demo-api",
    "s1",
    Some(&service),
    std::slice::from_ref(&route),
    false,
  )
  .unwrap();
  assert_eq!(prepared.packed.sha256, original_packed.sha256);
  assert!(!prepared.has_changes);
  assert!(prepared.request.fleet.is_none());
  assert!(prepared.request.partial.is_none());
  assert_eq!(prepared.request.changes.len(), 2);
  match &prepared.request.changes[0] {
    Change::UpsertService {
      name,
      spec: desired,
      no_defaults,
      adopt,
      pins,
      commit,
      migrate,
    } => {
      assert_eq!(name, "demo-api");
      assert_eq!(desired, &spec);
      assert!(!no_defaults);
      assert!(adopt.is_none());
      assert!(pins.is_none());
      assert!(commit.is_none());
      assert!(migrate.is_none());
    }
    other => panic!("unexpected change: {other:?}"),
  }
  match &prepared.request.changes[1] {
    Change::UpsertRoute {
      spec: desired_route,
      basic_auth,
      sso_account,
    } => {
      assert_eq!(desired_route, &route_spec);
      assert!(basic_auth.is_none());
      assert!(sso_account.is_none());
    }
    other => panic!("unexpected change: {other:?}"),
  }
  assert!(prepared.context.unlisted_routes.is_empty());
  for expected in [
    "env.RAW_DB_PASSWORD",
    "limits",
    "tags",
    "timezone",
    "routes.demo.example.test.allow_ips",
  ] {
    assert!(
      prepared.context.preserved.iter().any(|f| f == expected),
      "missing preserved field {expected} in {:?}",
      prepared.context.preserved
    );
  }
  assert!(
    !prepared
      .context
      .preserved
      .iter()
      .any(|f| f.contains("super-plain-secret-42"))
  );
}

#[test]
fn new_project_with_routes_builds_single_plan_and_repeats_idempotently()
 {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(
    tmp.path().join("Dockerfile"),
    "FROM alpine:3.22\nEXPOSE 9090\n",
  )
  .unwrap();
  std::fs::write(
    tmp.path().join(MANIFEST_FILE),
    r#"
name = "web-demo"
server = "s1"

[env]
APP_MODE = "prod"
TOKEN = "[[DEMO_TOKEN]]"

[[volumes]]
name = "cache"
target = "/var/cache/app"

[[routes]]
hostname = "Demo.Example.Test."
gateway = "edge"
[routes.sso]
mode = "gate"
skip_paths = ["/healthz"]
"#,
  )
  .unwrap();

  let (path, manifest) = load_manifest(tmp.path()).unwrap();
  let first = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "web-demo",
    "s1",
    None,
    &[],
    false,
  )
  .unwrap();
  let second = prepare_up(
    tmp.path(),
    &path,
    &manifest,
    "web-demo",
    "s1",
    None,
    &[],
    false,
  )
  .unwrap();

  assert_eq!(first.packed.sha256, second.packed.sha256);
  assert_eq!(first.request.changes, second.request.changes);
  assert_eq!(first.request.changes.len(), 2);

  match &first.request.changes[0] {
    Change::UpsertService { name, spec, .. } => {
      assert_eq!(name, "web-demo");
      assert_eq!(spec.server, "s1");
      assert_eq!(spec.ports.len(), 1);
      assert_eq!(spec.ports[0].name, "http");
      assert_eq!(spec.ports[0].container, Some(9090));
      assert_eq!(
        spec.env.get("TOKEN").map(String::as_str),
        Some("[[DEMO_TOKEN]]")
      );
      assert_eq!(spec.volumes.len(), 1);
    }
    other => panic!("unexpected: {other:?}"),
  }
  match &first.request.changes[1] {
    Change::UpsertRoute { spec, .. } => {
      assert_eq!(spec.hostname, "demo.example.test");
      assert_eq!(spec.service, "web-demo");
      assert_eq!(spec.gateway.as_deref(), Some("edge"));
      assert_eq!(
        spec.sso.as_ref().map(|s| &s.mode),
        Some(&SsoMode::Gate)
      );
    }
    other => panic!("unexpected: {other:?}"),
  }
}

#[test]
fn does_not_recurse_parent_and_warns_without_deleting_unlisted_routes()
 {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(tmp.path().join(MANIFEST_FILE), "name = \"root\"\n")
    .unwrap();
  let child = tmp.path().join("sub");
  std::fs::create_dir(&child).unwrap();
  std::fs::write(child.join("index.html"), "<h1>hi</h1>").unwrap();

  // 子目录没有 wharf.toml 时绝不向上级目录递归查找
  let err = load_manifest(&child).unwrap_err();
  let CliError::Api(api_err) = err else {
    panic!("expected ApiError")
  };
  assert!(api_err.message.contains(MANIFEST_FILE));

  // 文件删掉某个域名时，不发 RemoveRoute，只在 unlisted_routes 和 warnings 里提示
  std::fs::write(
    child.join(MANIFEST_FILE),
    "name = \"site\"\nserver = \"s1\"\n[[routes]]\nhostname = \"keep.example.test\"\n",
  )
  .unwrap();
  let (path, manifest) = load_manifest(&child).unwrap();
  let existing = sample_service_view(
    "site",
    super::preserved::empty_service_spec(
      "s1".into(),
      Source::Build(BuildSource::default()),
    ),
  );
  let routes = vec![
    sample_route_view(
      "rt_keep",
      RouteSpec {
        hostname: "keep.example.test".into(),
        service: "site".into(),
        ..Default::default()
      },
    ),
    sample_route_view(
      "rt_drop",
      RouteSpec {
        hostname: "drop.example.test".into(),
        service: "site".into(),
        ..Default::default()
      },
    ),
  ];
  let prepared = prepare_up(
    &child,
    &path,
    &manifest,
    "site",
    "s1",
    Some(&existing),
    &routes,
    false,
  )
  .unwrap();
  assert!(
    !prepared
      .request
      .changes
      .iter()
      .any(|c| matches!(c, Change::RemoveRoute { .. }))
  );
  assert_eq!(
    prepared.context.unlisted_routes,
    vec!["drop.example.test"]
  );
  assert!(
    prepared
      .warnings
      .iter()
      .any(|w| w.contains("drop.example.test")
        && w.contains("不会自动删除"))
  );
}

#[test]
fn invalid_manifest_reports_all_unknown_fields_with_lines_and_all_errors()
 {
  let tmp = tempfile::tempdir().unwrap();
  let bad_toml = r#"name = "demo"
pre_up = "echo should-never-run"

[build]
dockerfile = "Dockerfile"
template = "python"
extra_build_key = "oops"

[env]
API_KEY = "sk-1234567890abcdefghijklmnop"
DB_PASSWORD = "plain-secret-password"

[[routes]]
hostname = "dup.example.test"
unknown_route_key = true

[[routes]]
hostname = "dup.example.test"
second_unknown = 1
"#;
  let path = tmp.path().join(MANIFEST_FILE);
  let err = parse_and_validate_manifest(&path, tmp.path(), bad_toml)
    .unwrap_err();
  let CliError::Api(api_err) = err else {
    panic!("expected ApiError")
  };
  assert_eq!(api_err.code, ErrorCode::InvalidInput);
  // 未知字段带行号且绝不泄露明文密钥
  assert_eq!(find_key_line(bad_toml, "pre_up"), Some(2));
  assert_eq!(
    find_key_line(bad_toml, "build.extra_build_key"),
    Some(7)
  );
  assert_eq!(
    find_key_line(bad_toml, "routes.0.unknown_route_key"),
    Some(15)
  );
  assert_eq!(
    find_key_line(bad_toml, "routes.1.second_unknown"),
    Some(19)
  );
  assert!(api_err.message.contains("`pre_up`（第 2 行）"));
  assert!(
    api_err
      .message
      .contains("`build.extra_build_key`（第 7 行）")
  );
  assert!(
    api_err
      .message
      .contains("`routes.0.unknown_route_key`（第 15 行）")
  );
  assert!(
    api_err
      .message
      .contains("`routes.1.second_unknown`（第 19 行）")
  );
  assert!(api_err.message.contains("API_KEY"));
  assert!(api_err.message.contains("DB_PASSWORD"));
  assert!(api_err.message.contains("build.dockerfile"));
  assert!(api_err.message.contains("dup.example.test"));
  assert!(!api_err.message.contains("sk-1234567890abcdefghijklmnop"));
  assert!(!api_err.message.contains("plain-secret-password"));
  assert!(
    api_err
      .hint
      .as_deref()
      .is_some_and(|h| h.contains("不支持本机钩子"))
  );
}

#[test]
fn init_new_project_detects_and_refuses_overwrite_and_handles_sso_toml()
 {
  let tmp = tempfile::tempdir().unwrap();
  let project = tmp.path().join("my-py-app");
  std::fs::create_dir(&project).unwrap();
  std::fs::write(
    project.join("requirements.txt"),
    "fastapi\nuvicorn\n",
  )
  .unwrap();
  std::fs::write(
    project.join("main.py"),
    "from fastapi import FastAPI\napp = FastAPI()\n",
  )
  .unwrap();

  let res = init_new_project(&project).unwrap();
  assert_eq!(res.mode, "init");
  assert_eq!(res.service, "my-py-app");
  let (_, parsed) = load_manifest(&project).unwrap();
  assert_eq!(
    parsed
      .ports
      .as_ref()
      .and_then(|p| p.first())
      .and_then(|p| p.container),
    Some(8000)
  );

  // 不覆盖已有文件
  let second = init_new_project(&project).unwrap_err();
  assert!(matches!(
    second,
    CliError::Api(e) if e.code == ErrorCode::Conflict
  ));

  // 含 login / oidc 的 SsoSpec 也能无报错序列化并无损反序列化回 WharfManifest
  let complex = WharfManifest {
    name: Some("sso-app".into()),
    server: Some("s1".into()),
    routes: Some(vec![
      UpRouteSpec {
        hostname: "login.example.test".into(),
        sso: Some(SsoSpec {
          login: Some(LoginSpec {
            use_account: true,
            steps: vec![LoginStep {
              name: Some("登录".into()),
              method: "POST".into(),
              path: "/login".into(),
              headers: BTreeMap::new(),
              form: None,
              json: None,
              body: None,
              expect: None,
              extract: Vec::new(),
            }],
            write: vec![LoginWrite::Cookie {
              name: "sid".into(),
              value: "{{sid}}".into(),
              http_only: true,
            }],
            script: None,
            check: None,
            ttl_hours: 24,
            entry: None,
            takeover: None,
            check_every_hours: None,
          }),
          header: None,
          trust_internal: false,
          mode: SsoMode::Login,
          skip_paths: Vec::new(),
          public: false,
          oidc: None,
          session_max_age_secs: Some(3600),
          step_up: true,
          step_up_max_age_secs: Some(900),
        }),
        ..Default::default()
      },
      UpRouteSpec {
        hostname: "oidc.example.test".into(),
        sso: Some(SsoSpec {
          login: None,
          header: None,
          trust_internal: false,
          mode: SsoMode::Oidc,
          skip_paths: Vec::new(),
          public: true,
          oidc: Some(OidcClientSpec {
            redirect_uris: vec!["/callback".into()],
            public_client: false,
            claims: BTreeMap::new(),
            access_token_ttl_secs: Some(1800),
          }),
          session_max_age_secs: None,
          step_up: false,
          step_up_max_age_secs: None,
        }),
        ..Default::default()
      },
    ]),
    ..Default::default()
  };
  let rendered = manifest_to_toml(&complex).unwrap();
  let roundtrip = parse_and_validate_manifest(
    &tmp.path().join(MANIFEST_FILE),
    tmp.path(),
    &rendered,
  )
  .unwrap();
  assert_eq!(roundtrip, complex);
}

#[test]
fn wharf_toml_supports_links_merge_preserve_and_reverse_export() {
  let tmp = tempfile::tempdir().unwrap();
  std::fs::write(tmp.path().join("main.py"), "print('ok')\n")
    .unwrap();
  let manifest_path = tmp.path().join(MANIFEST_FILE);
  let toml_text = r#"
name = "panel"
server = "s1"

[links]
upstream = "  管理面板 SQLite 上游  "
"#;
  let manifest = parse_and_validate_manifest(
    &manifest_path,
    tmp.path(),
    toml_text,
  )
  .unwrap();
  assert_eq!(
    manifest.links.as_ref().unwrap()["upstream"],
    "  管理面板 SQLite 上游  "
  );

  // prepare_up 归一化并写入 ServiceSpec.links
  let prepared = prepare_up(
    tmp.path(),
    &manifest_path,
    &manifest,
    "panel",
    "s1",
    None,
    &[],
    false,
  )
  .unwrap();
  let Change::UpsertService { spec, .. } =
    &prepared.request.changes[0]
  else {
    panic!("expected UpsertService");
  };
  assert_eq!(spec.links["upstream"], "管理面板 SQLite 上游");

  // 反向生成 wharf.toml 带出 [links]
  let existing = sample_service_view("panel", spec.clone());
  let rev =
    super::render::manifest_from_service(&existing, &[]).unwrap();
  assert_eq!(
    rev.manifest.links.as_ref().unwrap()["upstream"],
    "管理面板 SQLite 上游"
  );

  // 省略 [links] 时保持线上 links 并在 preserved 列出
  let omit_links = parse_and_validate_manifest(
    &manifest_path,
    tmp.path(),
    "name = \"panel\"\nserver = \"s1\"\n",
  )
  .unwrap();
  let preserved = prepare_up(
    tmp.path(),
    &manifest_path,
    &omit_links,
    "panel",
    "s1",
    Some(&existing),
    &[],
    false,
  )
  .unwrap();
  assert!(preserved.context.preserved.iter().any(|f| f == "links"));
  let Change::UpsertService { spec: kept, .. } =
    &preserved.request.changes[0]
  else {
    panic!("expected UpsertService");
  };
  assert_eq!(kept.links["upstream"], "管理面板 SQLite 上游");

  // 自关联拒绝
  let self_link = parse_and_validate_manifest(
    &manifest_path,
    tmp.path(),
    "name = \"panel\"\n[links]\npanel = \"self\"\n",
  );
  assert!(self_link.is_err());
}
