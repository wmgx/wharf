use super::*;

#[test]
fn edge_import_accepts_free_name() {
  let mut world = World::default();
  let spec = serde_json::from_value(json!({
    "account": "cf", "kind": "pages", "project": "demo"
  }))
  .unwrap();
  world
    .apply_changes(&[Change::ImportEdgeApp {
      name: "new-app".into(),
      spec,
    }])
    .unwrap();
  world.validate().unwrap();
  assert_eq!(
    world.edge_apps["new-app"].spec.project_name("new-app"),
    "demo"
  );
}

#[test]
fn edge_import_rejects_existing_name() {
  let mut world = World::default();
  let name = "app".to_string();
  let spec: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf", "kind": "worker", "project": "current",
    "domains": ["app.example.com"]
  }))
  .unwrap();
  world
    .apply_changes(&[Change::UpsertEdgeApp {
      name: name.clone(),
      spec: spec.clone(),
    }])
    .unwrap();
  let err = world
    .apply_changes(&[Change::ImportEdgeApp {
      name: name.clone(),
      spec: serde_json::from_value(json!({
        "account": "cf", "kind": "worker", "project": "demo"
      }))
      .unwrap(),
    }])
    .unwrap_err();
  assert_eq!(err.code, wharf_api_types::ErrorCode::InvalidInput);
  assert!(err.message.contains("app"));
  assert!(err.message.contains("cf/worker/current"));
  assert_eq!(world.edge_apps[&name].spec, spec);
}

#[test]
fn checks_bookmark_fields() {
  let spec = BookmarkSpec {
    title: " 路由器 ".into(),
    url: "http://router.example".into(),
    group: Some(" 家里 ".into()),
    order: 10,
  };
  let valid = check_bookmark(spec.clone()).unwrap();
  assert_eq!(
    (&*valid.title, valid.group.as_deref()),
    ("路由器", Some("家里"))
  );
  assert!(
    check_bookmark(BookmarkSpec {
      title: " ".into(),
      ..spec.clone()
    })
    .is_err()
  );
  assert!(
    check_bookmark(BookmarkSpec {
      url: "ftp://x".into(),
      ..spec.clone()
    })
    .is_err()
  );
  assert!(
    check_bookmark(BookmarkSpec {
      group: Some("字".repeat(21)),
      ..spec
    })
    .is_err()
  );
}

#[test]
fn restores_exported_bookmarks_with_their_ids() {
  let mut original = World::default();
  original
    .apply_changes(&[Change::UpsertBookmark {
      id: None,
      spec: BookmarkSpec {
        title: "路由器".into(),
        url: "http://router.example".into(),
        group: Some("家里".into()),
        order: 20,
      },
    }])
    .unwrap();
  let fleet = crate::views::export(&original);
  let mut restored = World::default();
  restored.replace_with(&fleet).unwrap();
  assert_eq!(
    crate::views::export(&restored).bookmarks,
    fleet.bookmarks
  );
}

#[test]
fn partial_fleet_keeps_unlisted_objects() {
  let mut w = sample();
  let add = |name: &str| Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: name.into(),
    spec: image_service("node1"),
    adopt: None,
  };
  w.apply_changes(&[add("a"), add("b")]).unwrap();
  let mut changed = image_service("node1");
  changed.source = Source::Image("nginx".into());
  let fleet = Fleet {
    services: [("a".to_string(), changed.clone())].into(),
    ..Default::default()
  };
  let mut merged = w.clone();
  merged.merge_with(&fleet).unwrap();
  assert!(merged.services.contains_key("b"));
  assert_eq!(merged.services["a"].spec.source, changed.source);
  let mut replaced = w;
  replaced.replace_with(&fleet).unwrap();
  assert!(!replaced.services.contains_key("b"));
}

#[test]
fn unknown_server_is_rejected() {
  let mut w = sample();
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "x".into(),
    spec: image_service("nowhere"),
    adopt: None,
  }])
  .unwrap();
  let err = w.validate().unwrap_err();
  assert_eq!(err.code, wharf_api_types::ErrorCode::NotFound);
}

#[test]
fn refresh_one_image_keeps_other_pins() {
  let mut w = sample();
  let mut spec = image_service("node1");
  spec.source = serde_json::from_value(json!({"compose":{"content":"services:\n  db:\n    image: db:8\n  app:\n    image: app:2\n"}})).unwrap();
  w.apply_changes(&[Change::UpsertService {
    no_defaults: false,
    pins: None,
    commit: None,
    migrate: None,
    name: "x".into(),
    spec,
    adopt: None,
  }])
  .unwrap();
  let row = w.services.get_mut("x").unwrap();
  row.pins = BTreeMap::from([
    ("db:8".into(), "sha256:db".into()),
    ("app:2".into(), "sha256:app".into()),
  ]);
  w.apply_changes(&[Change::RefreshImages {
    name: "x".into(),
    image: Some("app:2".into()),
  }])
  .unwrap();
  assert_eq!(
    w.services["x"].pins,
    BTreeMap::from([("db:8".into(), "sha256:db".into())])
  );
  let err = w
    .apply_changes(&[Change::RefreshImages {
      name: "x".into(),
      image: Some("nope:1".into()),
    }])
    .unwrap_err();
  assert_eq!(err.message, "服务 x 里没有镜像 nope:1");
}

#[test]
fn writes_only_include_changes() {
  let current = sample();
  let mut desired = current.clone();
  assert!(desired.writes_from(&current).is_empty());
  desired
    .apply_changes(&[Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name: "x".into(),
      spec: image_service("node1"),
      adopt: None,
    }])
    .unwrap();
  desired.allocate_ports().unwrap();
  let writes = desired.writes_from(&current);
  assert_eq!(writes.len(), 1);
}

#[test]
fn remove_service_route_dispositions() {
  let setup = || {
    let mut w = sample();
    w.apply_changes(&[
      Change::UpsertGateway {
        name: "edge".into(),
        spec: serde_json::from_value(json!({
          "kind": "caddy", "server": "node1", "default": true
        }))
        .unwrap(),
      },
      Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: "app".into(),
        spec: image_service("node1"),
        adopt: None,
      },
      Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: "hub".into(),
        spec: image_service("node1"),
        adopt: None,
      },
      Change::UpsertRoute {
        spec: serde_json::from_value(json!({
          "hostname": "app.example.test",
          "service": "app",
          "rate_limit": 60
        }))
        .unwrap(),
        basic_auth: None,
        sso_account: None,
      },
      Change::UpsertRoute {
        spec: serde_json::from_value(json!({
          "hostname": "hub.example.test",
          "service": "hub",
          "paths": [{"path": "/app/*", "service": "app"}]
        }))
        .unwrap(),
        basic_auth: None,
        sso_account: None,
      },
    ])
    .unwrap();
    w.validate().unwrap();
    w
  };

  // delete 模式：连带删除主路由并移除其他路由指向该服务的 path
  let mut w_del = setup();
  w_del
    .apply_changes(&[Change::RemoveService {
      name: "app".into(),
      purge_data: false,
      routes: Some(RemoveServiceRoutes::Delete),
      purge_public_data: false,
    }])
    .unwrap();
  w_del.validate().unwrap();
  assert!(!w_del.routes.contains_key("app.example.test"));
  assert!(w_del.routes["hub.example.test"].spec.paths.is_empty());

  // redirect 模式：改整域名跳转并清理不兼容规则（如 rate_limit）
  let mut w_redir = setup();
  w_redir
    .apply_changes(&[Change::RemoveService {
      name: "app".into(),
      purge_data: false,
      routes: Some(RemoveServiceRoutes::Redirect {
        target: "https://new.example.test".into(),
        status: Some(302),
      }),
      purge_public_data: false,
    }])
    .unwrap();
  w_redir.validate().unwrap();
  let r = &w_redir.routes["app.example.test"].spec;
  assert_eq!(r.redirect.as_deref(), Some("https://new.example.test"));
  assert_eq!(r.redirect_status, Some(302));
  assert!(r.service.is_empty());
  assert_eq!(r.rate_limit, None);

  // offline 模式：改为 410 已下线页
  let mut w_off = setup();
  w_off
    .apply_changes(&[Change::RemoveService {
      name: "app".into(),
      purge_data: false,
      routes: Some(RemoveServiceRoutes::Offline {
        page: Some("<h1>下线</h1>".into()),
      }),
      purge_public_data: false,
    }])
    .unwrap();
  w_off.validate().unwrap();
  let r = &w_off.routes["app.example.test"].spec;
  assert!(r.offline);
  assert_eq!(r.offline_page.as_deref(), Some("<h1>下线</h1>"));
  assert!(r.service.is_empty());
}
