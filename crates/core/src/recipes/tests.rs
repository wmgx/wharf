use std::collections::BTreeMap;

use axum::{
  body::Body,
  http::{Method, Request, StatusCode},
};
use serde_json::json;
use tower::ServiceExt;
use wharf_api_types::{
  ErrorCode, SEALED_NOTE_PREFIX,
  recipe::{
    DeployRecipeRequest, ExtractRecipeRequest, RECIPE_FORMAT_VERSION,
    RecipePort, RecipeRouteHint, RecipeSecretParam, RecipeSource,
    RecipeSpec, RecipeVarParam, RecipeVolume,
  },
  spec::{Limits, SsoMode},
};

use super::*;
use crate::db;

fn auth(services: Option<&[&str]>) -> Auth {
  Auth {
    name: "tester".into(),
    perms: [Perm::Read, Perm::Plan, Perm::Apply].into(),
    services: services
      .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  }
}

fn mock_server_agent(state: &Arc<AppState>, server: &str) {
  state.hub.mock_agent(server, false, move |op| match op {
    wharf_api_types::agent::AgentOp::ProjectStatus { .. } => {
      Ok(json!([]))
    }
    wharf_api_types::agent::AgentOp::ResolveImages(job) => Ok(json!(
      job
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": format!("sha256:{}", "b".repeat(64)),
          "config": "cfg-1",
        }))
        .collect::<Vec<_>>()
    )),
    other => panic!("配方测试计划期出现意外 agent 请求: {other:?}"),
  });
}

fn minimal_image_recipe(name: &str, image: &str) -> RecipeSpec {
  RecipeSpec {
    format_version: RECIPE_FORMAT_VERSION,
    name: name.into(),
    title: String::new(),
    description: String::new(),
    tags: BTreeSet::new(),
    note: String::new(),
    command: None,
    init_cmd: None,
    init_timeout_secs: None,
    start_timeout_secs: None,
    stop_grace_secs: None,
    stop_signal: None,
    shm_size: None,
    cap_add: vec![],
    init: None,
    group_add: vec![],
    hostname: None,
    timezone: Some("Asia/Shanghai".into()),
    pull_policy: None,
    user: None,
    self_refs: false,
    compose_env: false,
    source: RecipeSource::Image(image.into()),
    ports: vec![RecipePort {
      name: "http".into(),
      container: Some(80),
      host: None,
      udp: false,
    }],
    volumes: vec![RecipeVolume {
      name: "data".into(),
      target: "/data".into(),
      read_only: false,
      owner: None,
    }],
    files: vec![],
    env: BTreeMap::new(),
    vars: vec![],
    secrets: vec![],
    routes: vec![],
    limits: Some(Limits {
      memory_mb: Some(256),
      cpu_milli: None,
      pids: None,
    }),
    container_limits: BTreeMap::new(),
    ulimits: BTreeMap::new(),
    tmpfs: BTreeMap::new(),
    log_max: None,
    monitor: None,
  }
}

async fn seed_cluster(state: &Arc<AppState>) {
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({
            "public_ip": "198.51.100.42",
            "private_addr": {"ip": "100.64.0.10", "network": "tailscale"},
            "lan_addrs": ["192.168.50.10"]
          }),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s2".into(),
          spec: json!({
            "public_ip": "198.51.100.99",
            "private_addr": {"ip": "100.64.0.20", "network": "tailscale"}
          }),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "gateway".into(),
          name: "gw".into(),
          spec: json!({"kind": "caddy", "server": "s1", "tls": "off", "default": true}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  state
    .db
    .call_credentials(|c, key| {
      key.put_secret(
        c,
        "VAULT_ADMIN",
        "super-vault-secret-val-999",
        1,
        true,
      )?;
      key.put_secret(
        c,
        "NEW_VAULT_ADMIN",
        "new-vault-secret-val-888",
        1,
        true,
      )?;
      key.put_secret(c, "NEW_DB_PASS", "new-db-pass-777", 1, true)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn extract_image_service_sanitizes_secrets_domains_files_and_sealed_notes()
 {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "vault".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "vaultwarden/server:1.33.2"},
            "tags": ["personal"],
            "ports": [{"name": "http", "container": 80, "host": 20010}],
            "volumes": [
              {"name": "data", "target": "/data", "owner": "1000:1000"},
              {"name": "ext", "target": "/mnt/ext", "host_path": "/srv/host-secret-dir"}
            ],
            "files": [
              {"path": "/etc/vault.conf", "content": "raw_file_token=never-leak-file-body"}
            ],
            "env": {
              "SIGNUPS_ALLOWED": "false",
              "ADMIN_TOKEN": "[[VAULT_ADMIN]]",
              "LEAKED_PASS": "inline-plain-password-xyz",
              "DOMAIN": "https://vault.myprivate.example",
              "PEER_IP": "198.51.100.42",
              "DB_DSN": "postgres://app:[[url:VAULT_ADMIN]]@[[@pg:host]]:5432/vault",
              "WHARF_HEARTBEAT_URL": "http://127.0.0.1:7700/hb"
            },
            "limits": {"memory_mb": 256, "pids": 128},
            "timezone": "Asia/Shanghai"
          }),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "route".into(),
          name: "vault.myprivate.example".into(),
          spec: json!({
            "hostname": "vault.myprivate.example",
            "service": "vault",
            "port": "http",
            "block_scanners": true,
            "rate_limit": 60,
            "caddy": "header X-Secret-Host vault.myprivate.example",
            "sso": {
              "mode": "oidc",
              "skip_paths": ["/api/alive"],
              "oidc": {
                "redirect_uris": [
                  "https://vault.myprivate.example/oauth/callback",
                  "app.vault:///cb"
                ]
              }
            }
          }),
          meta: json!({}),
        },
      )?;
      db::set_service_note(
        c,
        "vault",
        &format!(
          "部署在 vault.myprivate.example（机器 198.51.100.42），首次登录后关注册\n{SEALED_NOTE_PREFIX}CIPHER_TEXT_DO_NOT_LEAK"
        ),
      )
    })
    .await
    .unwrap();

  let Json(preview) = from_service(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(ExtractRecipeRequest {
      service: "vault".into(),
      name: Some("vaultwarden".into()),
      title: Some("Vaultwarden 密码库".into()),
      description: Some("个人密码管理器".into()),
      tags: vec!["security".into()],
      overwrite: false,
      dry_run: true,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();

  let serialized = serde_json::to_string(&preview).unwrap();
  for forbidden in [
    "super-vault-secret-val-999",
    "inline-plain-password-xyz",
    "never-leak-file-body",
    "vault.myprivate.example",
    "myprivate.example",
    "198.51.100.42",
    "100.64.0.10",
    "/srv/host-secret-dir",
    "CIPHER_TEXT_DO_NOT_LEAK",
    "WHARF_HEARTBEAT_URL",
    "X-Secret-Host",
    "[[VAULT_ADMIN]]",
    "[[@pg",
  ] {
    assert!(!serialized.contains(forbidden), "意外泄露 {forbidden}");
  }

  assert_eq!(preview.name, "vaultwarden");
  assert_eq!(preview.spec.ports[0].container, Some(80));
  assert_eq!(preview.spec.ports[0].host, None);
  assert_eq!(preview.spec.volumes.len(), 1);
  assert!(preview.spec.files[0].template.is_none());
  assert_eq!(
    preview.spec.env.get("SIGNUPS_ALLOWED").map(String::as_str),
    Some("false")
  );
  assert_eq!(
    preview.spec.env.get("ADMIN_TOKEN").map(String::as_str),
    Some("{{secret:VAULT_ADMIN}}")
  );
  assert_eq!(
    preview.spec.env.get("LEAKED_PASS").map(String::as_str),
    Some("{{secret:LEAKED_PASS}}")
  );
  assert_eq!(
    preview.spec.env.get("DOMAIN").map(String::as_str),
    Some("{{var:DOMAIN}}")
  );
  assert_eq!(
    preview.spec.routes[0].sso_oidc_redirect_paths,
    vec!["/oauth/callback", "app.vault:///cb"]
  );
  assert!(preview.spec.note.contains("首次登录后关注册"));

  let Json(listed) = list(
    State(state.clone()),
    auth(None),
    Query(ListQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(listed.is_empty());
}

#[tokio::test]
async fn extract_compose_service_rewrites_managed_volumes_and_rejects_build()
 {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "rss".into(),
          spec: json!({
            "server": "s1",
            "source": {
              "compose": {
                "content": "services:\n  app:\n    image: miniflux/miniflux:2.2.6\n    ports:\n      - '198.51.100.42:8080:8080'\n    labels:\n      wharf.service: rss\n      app.role: reader\n    environment:\n      DATABASE_URL: 'postgres://u:[[url:VAULT_ADMIN]]@db/rss'\n      LOG_LEVEL: info\n    volumes:\n      - /srv/rss/data:/data\n      - /etc/host-only:/host-only\n      - pgdata:/var/lib/pg\nvolumes:\n  pgdata:\n"
              }
            },
            "ports": [{"name": "http", "host": 8080}],
            "pull_policy": "if_missing"
          }),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "built".into(),
          spec: json!({
            "server": "s1",
            "source": {"build": {"git": {"repo": "https://github.com/org/app", "ref": "main"}}}
          }),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();

  let Json(view) = from_service(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(ExtractRecipeRequest {
      service: "rss".into(),
      name: None,
      title: None,
      description: None,
      tags: vec![],
      overwrite: false,
      dry_run: false,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();

  let RecipeSource::Compose { content, .. } = &view.spec.source
  else {
    panic!("期望 Compose 配方");
  };
  assert!(content.contains("/srv/{{SERVICE_NAME}}/data:/data"));
  assert!(content.contains("pgdata:/var/lib/pg"));
  assert!(content.contains("127.0.0.1:8080:8080"));
  assert!(content.contains("{{secret:url:VAULT_ADMIN}}"));
  assert!(!content.contains("/etc/host-only"));
  assert!(!content.contains("wharf.service"));
  assert!(!content.contains("198.51.100.42"));
  assert!(view.spec.volumes.is_empty());

  let toml_text = toml::to_string_pretty(&view.spec).unwrap();
  let parsed: RecipeSpec = toml::from_str(&toml_text).unwrap();
  assert_eq!(parsed, view.spec);

  let err = from_service(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(ExtractRecipeRequest {
      service: "built".into(),
      name: None,
      title: None,
      description: None,
      tags: vec![],
      overwrite: false,
      dry_run: true,
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::InvalidInput);
}

#[tokio::test]
async fn recipe_crud_search_and_frozen_read_only() {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("recipes.db");
  let database = db::Db::open(&path).unwrap();
  let mut spec =
    minimal_image_recipe("memos", "neosmemo/memos:0.24.0");
  spec.title = "Memos 笔记".into();
  spec.description = "轻量自托管闪念笔记".into();
  spec.tags.insert("notes".into());
  spec.note = "支持 SQLite 单文件备份".into();

  let mut state = crate::rules::tests::test_state();
  Arc::get_mut(&mut state).unwrap().db = database;

  let Json(created) = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SaveRecipeRequest {
      spec: spec.clone(),
      overwrite: false,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(created.name, "memos");

  let conflict = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SaveRecipeRequest {
      spec: spec.clone(),
      overwrite: false,
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(conflict.0.code, ErrorCode::Conflict);

  let q: crate::catalog::SearchQuery =
    serde_json::from_value(json!({"q": "闪念笔记"})).unwrap();
  let Json(found) = crate::catalog::search(
    State(state.clone()),
    auth(None),
    Query(q),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(
    found
      .hits
      .iter()
      .any(|h| h.kind == "recipe" && h.name == "memos")
  );

  let q2: crate::catalog::SearchQuery =
    serde_json::from_value(json!({"q": "闪念笔记"})).unwrap();
  let Json(scoped_found) = crate::catalog::search(
    State(state.clone()),
    auth(Some(&["memos"])),
    Query(q2),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(scoped_found.total, 0);

  state
    .db
    .call(|c| db::set_setting(c, "core_move.fence", Some("move")))
    .await
    .unwrap();
  drop(state);

  let mut frozen_state = crate::rules::tests::test_state();
  let s = Arc::get_mut(&mut frozen_state).unwrap();
  s.db = db::Db::open(&path).unwrap();
  s.core_move = crate::core_move::CoreMove::load_fence_on_boot(
    &s.db, &s.locks, None, None, None,
  )
  .await
  .unwrap();
  assert!(frozen_state.core_move.frozen());

  let Json(listed) = list(
    State(frozen_state.clone()),
    auth(None),
    Query(ListQuery {
      tag: Some("notes".into()),
      q: None,
      limit: None,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(listed.len(), 1);
  let Json(shown) = show(
    State(frozen_state.clone()),
    auth(None),
    Path("memos".into()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(shown.spec.title, "Memos 笔记");

  let router = axum::Router::new()
    .route(
      "/api/recipes",
      axum::routing::get(|| async { StatusCode::OK })
        .post(|| async { StatusCode::OK }),
    )
    .layer(axum::middleware::from_fn_with_state(
      frozen_state.clone(),
      crate::core_move::freeze_guard,
    ));
  let get_resp = router
    .clone()
    .oneshot(
      Request::builder()
        .method(Method::GET)
        .uri("/api/recipes")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(get_resp.status(), StatusCode::OK);
  let post_resp = router
    .oneshot(
      Request::builder()
        .method(Method::POST)
        .uri("/api/recipes")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(post_resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn deploy_recipe_produces_standard_plan_with_route_and_blocks_missing_or_conflict()
 {
  let state = crate::rules::tests::test_state();
  seed_cluster(&state).await;
  mock_server_agent(&state, "s1");
  mock_server_agent(&state, "s2");

  let mut recipe =
    minimal_image_recipe("vault-tpl", "vaultwarden/server:1.33.2");
  recipe.note = "首次启动后请关闭公开注册".into();
  recipe.env = BTreeMap::from([
    ("DOMAIN".into(), "{{var:DOMAIN}}".into()),
    ("ADMIN_TOKEN".into(), "{{secret:ADMIN_TOKEN}}".into()),
    ("SIGNUPS_ALLOWED".into(), "{{var:SIGNUPS}}".into()),
  ]);
  recipe.vars = vec![
    RecipeVarParam {
      key: "DOMAIN".into(),
      required: true,
      default: None,
      description: "外部地址".into(),
    },
    RecipeVarParam {
      key: "SIGNUPS".into(),
      required: false,
      default: Some("false".into()),
      description: "是否开放注册".into(),
    },
  ];
  recipe.secrets = vec![RecipeSecretParam {
    key: "ADMIN_TOKEN".into(),
    required: true,
    file: false,
    description: "管理员令牌".into(),
  }];
  recipe.routes = vec![RecipeRouteHint {
    port: Some("http".into()),
    block_scanners: true,
    rate_limit: Some(60),
    ..Default::default()
  }];

  let _ = create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(SaveRecipeRequest {
      spec: recipe,
      overwrite: false,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();

  let missing_err = deploy(
    State(state.clone()),
    auth(None),
    Query(DeployQuery::default()),
    Extension(AuditSlot::default()),
    Path("vault-tpl".into()),
    Json(DeployRecipeRequest {
      server: "s1".into(),
      service: "vault-two".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(missing_err.0.code, ErrorCode::InvalidInput);
  assert!(missing_err.0.message.contains("DOMAIN"));
  assert!(missing_err.0.message.contains("ADMIN_TOKEN"));

  let Json(plan) = deploy(
    State(state.clone()),
    auth(None),
    Query(DeployQuery::default()),
    Extension(AuditSlot::default()),
    Path("vault-tpl".into()),
    Json(DeployRecipeRequest {
      server: "s1".into(),
      service: "vault-two".into(),
      vars: BTreeMap::from([(
        "DOMAIN".into(),
        "https://vault2.example.test".into(),
      )]),
      secrets: BTreeMap::from([(
        "ADMIN_TOKEN".into(),
        "NEW_VAULT_ADMIN".into(),
      )]),
      host: Some("vault2.example.test".into()),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();

  assert!(!plan.plan_id.is_empty());
  assert!(
    plan.items.iter().any(|i| i.address == "service/vault-two")
  );
  assert!(
    plan
      .items
      .iter()
      .any(|i| i.address == "route/vault2.example.test")
  );
  assert!(plan.notes.iter().any(|n| {
    n.address == "recipe/vault-tpl"
      && n.note.contains("首次启动后请关闭公开注册")
  }));

  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "existing".into(),
          spec: json!({"server": "s2", "source": {"image": "nginx:1"}}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  let conflict = deploy(
    State(state.clone()),
    auth(None),
    Query(DeployQuery::default()),
    Extension(AuditSlot::default()),
    Path("vault-tpl".into()),
    Json(DeployRecipeRequest {
      server: "s2".into(),
      service: "existing".into(),
      vars: BTreeMap::from([(
        "DOMAIN".into(),
        "https://existing.example.test".into(),
      )]),
      secrets: BTreeMap::from([(
        "ADMIN_TOKEN".into(),
        "NEW_VAULT_ADMIN".into(),
      )]),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(conflict.0.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn recipe_handlers_reject_scoped_token() {
  let state = crate::rules::tests::test_state();
  let scoped = auth(Some(&["app"]));
  let err = list(
    State(state.clone()),
    scoped.clone(),
    Query(ListQuery::default()),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Forbidden);

  let err = deploy(
    State(state),
    scoped,
    Query(DeployQuery::default()),
    Extension(AuditSlot::default()),
    Path("demo".into()),
    Json(DeployRecipeRequest {
      server: "s1".into(),
      service: "app".into(),
      ..Default::default()
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Forbidden);
}

#[test]
fn route_hint_builder_handles_sso_modes() {
  let mut warnings = Vec::new();
  let gate = deploy::build_route(
    "a.example.test",
    "app",
    None,
    Some(&RecipeRouteHint {
      port: Some("http".into()),
      sso_mode: Some(SsoMode::Gate),
      sso_skip_paths: vec!["/health".into()],
      ..Default::default()
    }),
    &mut warnings,
  );
  assert_eq!(
    gate.sso.as_ref().map(|s| &s.mode),
    Some(&SsoMode::Gate)
  );
  assert!(warnings.is_empty());

  let login = deploy::build_route(
    "b.example.test",
    "app",
    None,
    Some(&RecipeRouteHint {
      sso_mode: Some(SsoMode::Login),
      ..Default::default()
    }),
    &mut warnings,
  );
  assert!(login.sso.is_none());
  assert_eq!(warnings.len(), 1);
}
