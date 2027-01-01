use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  plan::{Action, Plan},
  spec::{GatewaySpec, RouteInjectSpec, RouteSpec},
};

use crate::{
  caddy_validate::{
    check_caddyfile, require_route_caddy, route_caddy_changed,
  },
  render::{
    CaddyFill, DEFAULT_CADDY_IMAGE, Gate, Net, Site, SiteInject,
    caddy_image_supports_inject, caddyfile_with_fill,
  },
  snapshot::gateway_render,
  world::{GatewayRow, RouteRow, ServerRow, World},
};

fn caddy_gw() -> GatewaySpec {
  serde_json::from_value(json!({"kind": "caddy", "server": "s1"}))
    .unwrap()
}

#[test]
fn default_off_renders_byte_for_byte_identical_and_keeps_default_image()
 {
  assert_eq!(
    DEFAULT_CADDY_IMAGE,
    "ghcr.io/wmgx/wharf-caddy:2.11.9-10"
  );

  // 未配置 inject 的旧路由反序列化/序列化零变化。
  let spec: RouteSpec = serde_json::from_value(json!({
    "hostname": "app.example.test",
    "gateway": "edge",
    "upstream": "127.0.0.1:8080"
  }))
  .unwrap();
  assert!(spec.inject.is_none());
  assert!(!spec.has_caddy_route_rules());
  assert!(!spec.uses_inject_auth());
  assert!(
    !serde_json::to_value(&spec)
      .unwrap()
      .as_object()
      .unwrap()
      .contains_key("inject")
  );

  // 与未包含 inject 字段时逐字节一致的基线 Caddyfile。
  let sites = vec![
    Site {
      hostname: "app.example.test".into(),
      upstream: "127.0.0.1:8080".into(),
      ..Default::default()
    },
    Site {
      hostname: "go.example.test".into(),
      redirect: Some("https://target.example.test".into()),
      ..Default::default()
    },
  ];
  let rendered = caddyfile_with_fill(
    "edge",
    &caddy_gw(),
    &sites,
    &[],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  check_caddyfile(&rendered).unwrap();
  assert!(!rendered.contains("wharf_inject"));

  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  world.gateways.insert(
    "edge".into(),
    GatewayRow {
      spec: caddy_gw(),
      version: 1,
    },
  );
  world.routes.insert(
    "app.example.test".into(),
    RouteRow {
      id: "r1".into(),
      spec,
      version: 1,
    },
  );
  world.routes.insert(
    "go.example.test".into(),
    RouteRow {
      id: "r2".into(),
      spec: serde_json::from_value(json!({
        "hostname": "go.example.test",
        "gateway": "edge",
        "redirect": "https://target.example.test"
      }))
      .unwrap(),
      version: 1,
    },
  );
  let snap_rendered =
    gateway_render(&world, &Net::default(), "edge").unwrap();
  assert_eq!(snap_rendered.config, rendered);
  assert!(snap_rendered.config.contains(
    "\napp.example.test {\n\timport wharf_access\n\timport wharf_errors\n\treverse_proxy 127.0.0.1:8080 {\n\t\timport wharf_upstream\n\t}\n}\n"
  ));
  assert!(snap_rendered.config.contains(
    "\ngo.example.test {\n\timport wharf_access\n\tredir https://target.example.test{uri} permanent\n}\n"
  ));
}

#[test]
fn inject_render_modes_and_caddy_image_version_guard() {
  let js = "console.log('hi');";
  let b64 = URL_SAFE_NO_PAD.encode(js.as_bytes());
  let sites = vec![
    Site {
      hostname: "pub.example.test".into(),
      upstream: "127.0.0.1:8001".into(),
      inject: Some(SiteInject {
        js: js.into(),
        paths: vec!["/login".into(), "/management.html".into()],
        auth_only: false,
        private_cache: false,
        core: None,
      }),
      ..Default::default()
    },
    Site {
      hostname: "admin.example.test".into(),
      upstream: "127.0.0.1:8002".into(),
      inject: Some(SiteInject {
        js: js.into(),
        paths: vec!["/login".into()],
        auth_only: true,
        private_cache: false,
        core: Some("http://127.0.0.1:7700".into()),
      }),
      ..Default::default()
    },
    Site {
      hostname: "priv.example.test".into(),
      upstream: "127.0.0.1:8003".into(),
      gate: Some(Gate {
        public: false,
        site_endpoints: true,
        app_login: false,
        user_header: None,
        trusted: vec![],
        login: "https://core.example.test".into(),
        core: "http://127.0.0.1:7700".into(),
        skip_paths: vec![],
        takeover: None,
        share_mode: None,
      }),
      inject: Some(SiteInject {
        js: js.into(),
        paths: vec![],
        auth_only: false,
        private_cache: true,
        core: None,
      }),
      ..Default::default()
    },
  ];
  let out = caddyfile_with_fill(
    "edge",
    &caddy_gw(),
    &sites,
    &[],
    false,
    Some("PUBKEY_BASE64"),
    &[],
    CaddyFill {
      gate_prev_public: Some("PREV_PUBKEY"),
      gate_revocation_key: Some("0123456789abcdef"),
      ..Default::default()
    },
  );
  check_caddyfile(&out).unwrap();
  assert!(out.contains("\torder wharf_inject before handle\n"));
  assert!(out.contains(&format!(
    "\twharf_inject {{\n\t\tscript_base64 {b64}\n\t\tpaths /login /management.html\n\t}}\n"
  )));
  assert!(out.contains(&format!(
    "\twharf_inject {{\n\t\tscript_base64 {b64}\n\t\tpaths /login\n\t\tauth_only\n\t\tpublic_key PUBKEY_BASE64\n\t\tprev_public_key PREV_PUBKEY\n\t\tcore http://127.0.0.1:7700\n\t\trevocation_key 0123456789abcdef\n\t}}\n"
  )));
  assert!(out.contains(&format!(
    "\twharf_inject {{\n\t\tscript_base64 {b64}\n\t\tprivate_cache\n\t}}\n"
  )));

  assert!(!caddy_image_supports_inject(None));
  assert!(!caddy_image_supports_inject(Some(
    "ghcr.io/wmgx/wharf-caddy:2.11.9-13"
  )));
  assert!(caddy_image_supports_inject(Some(
    "ghcr.io/wmgx/wharf-caddy:2.11.9-14"
  )));
  assert!(caddy_image_supports_inject(Some(
    "ghcr.io/wmgx/wharf-caddy:2.12.0-1"
  )));
  assert!(caddy_image_supports_inject(Some("custom/caddy:latest")));
}

#[test]
fn inject_validation_forbids_secrets_bad_paths_and_requires_admin() {
  let make_world = |inject: RouteInjectSpec, kind: &str| {
    let mut world = World::default();
    world.servers.insert(
      "s1".into(),
      ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    let gw_json = if kind == "caddy" {
      json!({"kind": "caddy", "server": "s1", "default": true})
    } else {
      json!({"kind": "cloudflare_tunnel", "server": "s1", "account": "acc", "default": true})
    };
    world.gateways.insert(
      "edge".into(),
      GatewayRow {
        spec: serde_json::from_value(gw_json).unwrap(),
        version: 1,
      },
    );
    world.routes.insert(
      "app.example.test".into(),
      RouteRow {
        id: "r1".into(),
        spec: RouteSpec {
          hostname: "app.example.test".into(),
          upstream: Some("127.0.0.1:8080".into()),
          inject: Some(inject),
          ..Default::default()
        },
        version: 1,
      },
    );
    world
  };

  // 正常脚本（含嵌套数组字面量与纯数字 [[0]]）通过校验
  let ok = make_world(
    RouteInjectSpec {
      js: "const a = [[0]]; const b = [[[42]]]; const m = [[1, 2]]; console.log(a, b, m);".into(),
      paths: vec!["/login".into()],
      auth_only: true,
    },
    "caddy",
  );
  assert!(ok.validate().is_ok());

  // 禁止替换密钥 / 应用密码占位符
  for bad_js in [
    "const k = '[[MY_SECRET]]';",
    "const a = [[0]]; const k = '[[MY_SECRET]]';",
    "const k = '[[url:0]]';",
    "const k = '[[url:API_KEY]]';",
    "const k = '[[FILE:APP_TOKEN]]';",
    "const k = '[[account.demo.password]]';",
    "const k = '[[WHARF_INTERNAL]]';",
  ] {
    let err = make_world(
      RouteInjectSpec {
        js: bad_js.into(),
        ..Default::default()
      },
      "caddy",
    )
    .validate()
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput, "{bad_js}");
  }

  // 空脚本、超 64 KB、非法路径、/_wharf 路径、重复路径、非 Caddy 网关均拒绝
  for bad in [
    RouteInjectSpec {
      js: "   ".into(),
      ..Default::default()
    },
    RouteInjectSpec {
      js: "x".repeat(64 * 1024 + 1),
      ..Default::default()
    },
    RouteInjectSpec {
      js: "1;".into(),
      paths: vec!["login".into()],
      auth_only: false,
    },
    RouteInjectSpec {
      js: "1;".into(),
      paths: vec!["/_wharf/login".into()],
      auth_only: false,
    },
    RouteInjectSpec {
      js: "1;".into(),
      paths: vec!["/login".into(), "/login/".into()],
      auth_only: false,
    },
  ] {
    assert!(make_world(bad, "caddy").validate().is_err());
  }
  let tunnel_err = make_world(
    RouteInjectSpec {
      js: "1;".into(),
      ..Default::default()
    },
    "tunnel",
  )
  .validate()
  .unwrap_err();
  assert!(tunnel_err.message.contains("网页脚本注入"));

  // 管理员级权限校验
  let before = RouteSpec {
    hostname: "app.example.test".into(),
    upstream: Some("127.0.0.1:8080".into()),
    ..Default::default()
  };
  let after = RouteSpec {
    inject: Some(RouteInjectSpec {
      js: "console.log(1);".into(),
      paths: vec![],
      auth_only: false,
    }),
    ..before.clone()
  };
  assert!(route_caddy_changed(Some(&before), Some(&after)));
  assert!(!route_caddy_changed(Some(&after), Some(&after)));

  let mut plan: Plan = serde_json::from_value(json!({
    "plan_id": "p_inject",
    "status": "pending",
    "created_at": "2026-01-01T00:00:00Z",
    "expires_at": "2026-01-01T00:01:00Z",
    "base_versions": {},
    "items": [{
      "id": 1,
      "address": "route/app.example.test",
      "layer": "config",
      "action": "update",
      "before": serde_json::to_value(&before).unwrap(),
      "after": serde_json::to_value(&after).unwrap(),
      "reason": "更新脚本注入"
    }]
  }))
  .unwrap();
  assert_eq!(
    require_route_caddy(&plan, false).unwrap_err().code,
    ErrorCode::Forbidden
  );
  assert!(require_route_caddy(&plan, true).is_ok());
  plan.items[0].action = Action::Delete;
  plan.items[0].after = None;
  assert!(require_route_caddy(&plan, false).is_ok());
}
