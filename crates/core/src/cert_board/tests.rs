use super::*;

use chrono::Duration as ChronoDuration;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::json;
use time::OffsetDateTime;
use wharf_api_types::{
  ErrorCode,
  plan::Plan,
  spec::{AcmeCaProvider, AcmeCaSpec, GatewaySpec, RouteSpec},
  view::{CheckStatus, IssueLevel},
};

use crate::{
  render::{AcmeEabFill, CaddyFill, Net, caddyfile_with_fill},
  snapshot::{gateway_render, gateway_render_with_fill},
  world::{GatewayRow, RouteRow, ServerRow, World},
};

fn make_self_signed_pem(
  hosts: &[&str],
  days_from_now: i64,
) -> (String, String) {
  let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
  let mut params = CertificateParams::new(
    hosts.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
  )
  .unwrap();
  let now = OffsetDateTime::now_utc();
  params.not_before = now - time::Duration::days(1);
  params.not_after = now + time::Duration::days(days_from_now);
  let cert = params.self_signed(&key).unwrap();
  (cert.pem(), key.serialize_pem())
}

fn base_world() -> World {
  let mut w = World::default();
  w.servers.insert(
    "s1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  w.gateways.insert(
    "edge".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "default": true
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.routes.insert(
    "app.example.test".into(),
    RouteRow {
      id: "rt_app".into(),
      spec: serde_json::from_value(json!({
        "hostname": "app.example.test",
        "gateway": "edge",
        "upstream": "127.0.0.1:8080"
      }))
      .unwrap(),
      version: 1,
    },
  );
  w
}

#[test]
fn zero_drift_default_gateway_and_route_serialization_and_hash() {
  let gw: GatewaySpec = serde_json::from_value(json!({
    "kind": "caddy",
    "server": "s1"
  }))
  .unwrap();
  let gw_json = serde_json::to_value(&gw).unwrap();
  for key in ["acme_challenge", "acme_ca", "tls_cert", "tls_key"] {
    assert!(gw_json.get(key).is_none(), "unexpected field {key}");
  }

  let rt: RouteSpec = serde_json::from_value(json!({
    "hostname": "app.example.test",
    "upstream": "127.0.0.1:8080"
  }))
  .unwrap();
  let rt_json = serde_json::to_value(&rt).unwrap();
  for key in ["tls_cert", "tls_key"] {
    assert!(rt_json.get(key).is_none(), "unexpected field {key}");
  }

  let w = base_world();
  let r = gateway_render(&w, &Net::default(), "edge").unwrap();
  assert!(r.custom_certs.is_empty());
  assert!(r.secret_hash_tags.is_empty());
  assert!(!r.config.contains("acme_ca"));
  assert!(!r.config.contains("acme_eab"));
  assert!(!r.config.contains("/etc/caddy/certs/"));
  assert_eq!(r.config_hash, crate::render::hash(&r.config));
}

#[test]
fn acme_challenge_and_ca_validation_and_rendering() {
  let mut w = base_world();
  w.routes.insert(
    "old.example.test".into(),
    RouteRow {
      id: "rt_old".into(),
      spec: serde_json::from_value(json!({
        "hostname": "old.example.test",
        "gateway": "edge",
        "redirect": "https://app.example.test"
      }))
      .unwrap(),
      version: 1,
    },
  );

  // 非法配置：custom 缺 directory
  w.gateways.get_mut("edge").unwrap().spec.acme_ca =
    Some(AcmeCaSpec {
      provider: AcmeCaProvider::Custom,
      directory: None,
      eab_kid_secret: None,
      eab_hmac_secret: None,
    });
  assert!(w.validate().is_err());

  // 非法配置：EAB 不成对
  w.gateways.get_mut("edge").unwrap().spec.acme_ca =
    Some(AcmeCaSpec {
      provider: AcmeCaProvider::Zerossl,
      directory: None,
      eab_kid_secret: Some("ZEROSSL_KID".into()),
      eab_hmac_secret: None,
    });
  assert!(w.validate().is_err());

  // 非法配置：引用系统密钥
  w.gateways.get_mut("edge").unwrap().spec.acme_ca =
    Some(AcmeCaSpec {
      provider: AcmeCaProvider::Zerossl,
      directory: None,
      eab_kid_secret: Some("WHARF_LINK_CA_KEY".into()),
      eab_hmac_secret: Some("ZEROSSL_HMAC".into()),
    });
  assert!(w.validate().is_err());

  // 合法配置：强制 DNS-01 + ZeroSSL + EAB
  {
    let gw = &mut w.gateways.get_mut("edge").unwrap().spec;
    gw.acme_challenge = AcmeChallenge::Dns;
    gw.acme_ca = Some(AcmeCaSpec {
      provider: AcmeCaProvider::Zerossl,
      directory: None,
      eab_kid_secret: Some("ZEROSSL_KID".into()),
      eab_hmac_secret: Some("ZEROSSL_HMAC".into()),
    });
  }
  w.validate().unwrap();

  let mut snap = Snapshot {
    world: w.clone(),
    ..Default::default()
  };
  snap.secrets.insert("ZEROSSL_KID".into(), "kid_v1".into());
  snap.secrets.insert("ZEROSSL_HMAC".into(), "hmac_v1".into());
  let net1 = snap.net(&w);

  // 预览不含明文 EAB
  let preview = gateway_render(&w, &net1, "edge").unwrap();
  assert!(preview.needs_acme_dns);
  assert!(
    preview
      .config
      .contains("acme_ca https://acme.zerossl.com/v2/DV90")
  );
  assert!(preview.config.contains("key_id [[WHARF_ACME_EAB_KID]]"));
  assert!(preview.config.contains("mac_key [[WHARF_ACME_EAB_HMAC]]"));
  assert!(!preview.config.contains("kid_v1"));
  // 普通站点和跳转站点都带 dns acmedns
  assert_eq!(preview.config.matches("dns acmedns {").count(), 2);

  // 应用时注入真实 EAB
  let filled = gateway_render_with_fill(
    &w,
    &net1,
    "edge",
    CaddyFill {
      acme_eab: Some(AcmeEabFill {
        key_id: "kid_v1",
        mac_key: "hmac_v1",
      }),
      ..Default::default()
    },
  )
  .unwrap();
  assert!(filled.config.contains("key_id kid_v1"));
  assert!(filled.config.contains("mac_key hmac_v1"));

  // 轮换 EAB 密钥必须改变 config_hash
  snap.secrets.insert("ZEROSSL_HMAC".into(), "hmac_v2".into());
  let net2 = snap.net(&w);
  let after = gateway_render(&w, &net2, "edge").unwrap();
  assert_ne!(preview.config_hash, after.config_hash);

  // EAB 注入校验拒绝非法字符
  assert!(
    crate::caddy_validate::validate_acme_eab_fill(
      "ok-kid", "bad}key"
    )
    .is_err()
  );
  assert!(
    crate::caddy_validate::validate_acme_directory(
      "http://plain.example.test/dir"
    )
    .is_err()
  );
  // 校验渲染直接调用也正确输出 custom directory
  let mut gw_custom = w.gateways["edge"].spec.clone();
  gw_custom.acme_ca = Some(AcmeCaSpec {
    provider: AcmeCaProvider::Custom,
    directory: Some("https://ca.example.test/acme/directory".into()),
    eab_kid_secret: None,
    eab_hmac_secret: None,
  });
  let cfg = caddyfile_with_fill(
    "edge",
    &gw_custom,
    &[],
    &[],
    false,
    None,
    &[],
    CaddyFill::default(),
  );
  assert!(
    cfg.contains("acme_ca https://ca.example.test/acme/directory")
  );
}

#[tokio::test]
async fn byo_cert_gateway_and_route_override_and_config_hash_and_old_agent_gate()
 {
  let mut w = base_world();
  w.routes.insert(
    "special.example.test".into(),
    RouteRow {
      id: "rt_sp".into(),
      spec: serde_json::from_value(json!({
        "hostname": "special.example.test",
        "gateway": "edge",
        "upstream": "127.0.0.1:8081",
        "tls_cert": "ROUTE_CERT",
        "tls_key": "ROUTE_KEY"
      }))
      .unwrap(),
      version: 1,
    },
  );
  // 网关自带证书与 wildcard 互斥
  {
    let gw = &mut w.gateways.get_mut("edge").unwrap().spec;
    gw.tls_cert = Some("GW_CERT".into());
    gw.tls_key = Some("GW_KEY".into());
    gw.wildcard = vec!["example.test".into()];
  }
  assert!(w.validate().is_err());

  w.gateways.get_mut("edge").unwrap().spec.wildcard.clear();
  w.gateways.get_mut("edge").unwrap().spec.acme_challenge =
    AcmeChallenge::Dns;
  w.validate().unwrap();

  let (gw_cert, gw_key) =
    make_self_signed_pem(&["*.example.test"], 90);
  let (rt_cert, rt_key) =
    make_self_signed_pem(&["special.example.test"], 10);
  let mut snap = Snapshot {
    world: w.clone(),
    ..Default::default()
  };
  snap.secrets.insert("GW_CERT".into(), gw_cert);
  snap.secrets.insert("GW_KEY".into(), gw_key);
  snap.secrets.insert("ROUTE_CERT".into(), rt_cert);
  snap.secrets.insert("ROUTE_KEY".into(), rt_key);

  let net = snap.net(&w);
  let rendered = gateway_render(&w, &net, "edge").unwrap();
  // 两条路由均走自带证书，不需要 acme-dns
  assert!(!rendered.needs_acme_dns);
  assert_eq!(rendered.custom_certs.len(), 2);
  assert!(
    rendered.config.contains(
      "tls /etc/caddy/certs/gw.crt /etc/caddy/certs/gw.key"
    )
  );
  let route_stem =
    crate::snapshot::route_cert_stem("special.example.test");
  assert!(rendered.config.contains(&format!(
    "tls /etc/caddy/certs/{route_stem}.crt /etc/caddy/certs/{route_stem}.key"
  )));

  // 轮换证书密钥内容应触发 config_hash 变化
  let (gw_cert2, _) = make_self_signed_pem(&["*.example.test"], 180);
  snap.secrets.insert("GW_CERT".into(), gw_cert2);
  let net2 = snap.net(&w);
  let rendered2 = gateway_render(&w, &net2, "edge").unwrap();
  assert_ne!(rendered.config_hash, rendered2.config_hash);

  // 旧 agent 无 gateway_certs 能力位时拦截
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", true, |_| Ok(json!({})));
  let err = require_gateway_certs_agent(&state.hub, "s1", "edge")
    .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert_eq!(err.suggest, ["wharf server upgrade s1"]);

  state.hub.enable_mock_gateway_certs("s1");
  assert!(
    require_gateway_certs_agent(&state.hub, "s1", "edge").is_ok()
  );
}

#[test]
fn custom_cert_expiring_issues_doctor_and_secret_refs() {
  let mut w = base_world();
  w.gateways.get_mut("edge").unwrap().spec.tls_cert =
    Some("GW_CERT".into());
  w.gateways.get_mut("edge").unwrap().spec.tls_key =
    Some("GW_KEY".into());
  w.gateways.get_mut("edge").unwrap().spec.acme_ca =
    Some(AcmeCaSpec {
      provider: AcmeCaProvider::Zerossl,
      directory: None,
      eab_kid_secret: Some("EAB_KID".into()),
      eab_hmac_secret: Some("EAB_HMAC".into()),
    });
  w.routes.get_mut("app.example.test").unwrap().spec.tls_cert =
    Some("RT_CERT".into());
  w.routes.get_mut("app.example.test").unwrap().spec.tls_key =
    Some("RT_KEY".into());

  let (gw_cert, gw_key) =
    make_self_signed_pem(&["*.example.test"], 10);
  let (rt_cert, rt_key) =
    make_self_signed_pem(&["app.example.test"], -2);
  let mut snap = Snapshot {
    world: w.clone(),
    ..Default::default()
  };
  snap.secrets.insert("GW_CERT".into(), gw_cert);
  snap.secrets.insert("GW_KEY".into(), gw_key);
  snap.secrets.insert("RT_CERT".into(), rt_cert);
  snap.secrets.insert("RT_KEY".into(), rt_key);

  let found_issues = custom::issues_at(&snap, Utc::now());
  assert_eq!(found_issues.len(), 2);
  assert!(found_issues.iter().any(|i| {
    i.code == "custom_cert_expiring"
      && i.level == IssueLevel::Warn
      && i.subject.as_ref().is_some_and(|s| s.kind == "gateway")
  }));
  assert!(found_issues.iter().any(|i| {
    i.code == "custom_cert_expiring"
      && i.level == IssueLevel::Fault
      && i.subject.as_ref().is_some_and(|s| s.kind == "route")
  }));

  let gws = BTreeSet::from(["edge".to_string()]);
  let hosts = vec!["app.example.test".to_string()];
  let checks = doctor_checks(&snap, &gws, &hosts, Utc::now());
  assert_eq!(checks.len(), 2);
  assert!(checks.iter().any(|c| c.status == CheckStatus::Warn));
  assert!(checks.iter().any(|c| c.status == CheckStatus::Bad));

  for (secret, expected) in [
    ("GW_CERT", "gateway_cert:edge"),
    ("EAB_KID", "gateway_acme_eab:edge"),
    ("RT_CERT", "route_cert:app.example.test"),
  ] {
    let refs = crate::secret_policy::other_secret_refs(
      &w,
      std::iter::empty(),
      secret,
    );
    assert!(
      refs.contains(&expected.to_string()),
      "secret {secret} refs={refs:?}"
    );
  }
}

#[test]
fn cert_board_aggregates_filters_and_scopes_tokens() {
  let mut w = base_world();
  w.gateways.insert(
    "wild".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "wildcard": ["wild.test"],
        "acme_ca": { "provider": "google" }
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.routes.insert(
    "a.wild.test".into(),
    RouteRow {
      id: "rt_a".into(),
      spec: serde_json::from_value(json!({
        "hostname": "a.wild.test",
        "service": "svc-a",
        "gateway": "wild"
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.routes.insert(
    "b.wild.test".into(),
    RouteRow {
      id: "rt_b".into(),
      spec: serde_json::from_value(json!({
        "hostname": "b.wild.test",
        "service": "svc-b",
        "gateway": "wild"
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.routes.get_mut("app.example.test").unwrap().spec.tls_cert =
    Some("APP_CERT".into());
  w.routes.get_mut("app.example.test").unwrap().spec.tls_key =
    Some("APP_KEY".into());

  let (app_cert, app_key) =
    make_self_signed_pem(&["app.example.test"], 5);
  let mut snap = Snapshot {
    world: w,
    ..Default::default()
  };
  snap.secrets.insert("APP_CERT".into(), app_cert);
  snap.secrets.insert("APP_KEY".into(), app_key);

  let now = Utc::now();
  let mut probed = BTreeMap::new();
  probed.insert(
    "a.wild.test".into(),
    PemCertInfo {
      not_after: now + ChronoDuration::days(60),
      issuer: Some("Google Trust Services".into()),
      subject_cn: Some("*.wild.test".into()),
      san: vec!["*.wild.test".into()],
    },
  );

  // 全局视角
  let board =
    build_board(&snap, None, &CertListQuery::default(), &probed, now);
  assert_eq!(board.summary.total, 2);
  assert_eq!(board.summary.expiring, 1);
  assert_eq!(board.summary.ok, 1);
  // 紧急度排序：Expiring 在前，Ok 在后
  assert_eq!(board.items[0].name, "app.example.test");
  assert_eq!(board.items[0].source, CertSource::Custom);
  assert_eq!(board.items[0].secret_name.as_deref(), Some("APP_CERT"));
  assert_eq!(board.items[1].name, "*.wild.test");
  assert_eq!(board.items[1].source, CertSource::Wildcard);
  assert_eq!(
    board.items[1].covered_hosts,
    vec!["a.wild.test", "b.wild.test"]
  );
  assert_eq!(board.items[1].ca.as_deref(), Some("google"));

  // 按 expiring_days 过滤
  let expiring = build_board(
    &snap,
    None,
    &CertListQuery {
      expiring_days: Some(15),
      ..Default::default()
    },
    &probed,
    now,
  );
  assert_eq!(expiring.items.len(), 1);
  assert_eq!(expiring.items[0].name, "app.example.test");

  // 限定服务令牌：只看 svc-a 的覆盖范围，不暴露无关域名与全局密钥名
  let scope = BTreeSet::from(["svc-a".to_string()]);
  let scoped = build_board(
    &snap,
    Some(&scope),
    &CertListQuery::default(),
    &probed,
    now,
  );
  assert_eq!(scoped.items.len(), 1);
  assert_eq!(scoped.items[0].covered_hosts, vec!["a.wild.test"]);
  assert!(scoped.items[0].secret_name.is_none());
}

#[test]
fn origin_cert_generates_valid_ecdsa_csr_and_secret_names() {
  let hosts = vec![
    origin::normalize_origin_host("Example.COM.").unwrap(),
    origin::normalize_origin_host("*.Example.COM").unwrap(),
  ];
  assert_eq!(hosts, vec!["example.com", "*.example.com"]);
  let (csr, key_pem) = origin::generate_origin_csr(&hosts).unwrap();
  assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
  assert!(crate::cert::valid_private_key_pem(&key_pem));
  assert_eq!(
    origin::default_secret_name("ORIGIN_CERT_", "edge-hk.1"),
    "ORIGIN_CERT_EDGE_HK_1"
  );
  assert!(
    crate::api::check_secret_name(&origin::default_secret_name(
      "ORIGIN_CERT_",
      "edge-hk.1"
    ))
    .is_ok()
  );
}

#[test]
fn route_byo_cert_requires_admin_and_blocks_scoped_token() {
  let plan: Plan = serde_json::from_value(json!({
    "plan_id": "p1",
    "status": "pending",
    "created_at": "2026-01-01T00:00:00Z",
    "expires_at": "2026-01-01T00:01:00Z",
    "base_versions": {},
    "items": [{
      "id": 1,
      "layer": "config",
      "address": "route/app.example.test",
      "action": "update",
      "before": {"hostname": "app.example.test", "service": "app"},
      "after": {
        "hostname": "app.example.test",
        "service": "app",
        "tls_cert": "MY_CERT",
        "tls_key": "MY_KEY"
      },
      "reason": ""
    }]
  }))
  .unwrap();
  assert_eq!(
    crate::caddy_validate::require_route_caddy(&plan, false)
      .unwrap_err()
      .code,
    ErrorCode::Forbidden
  );
  assert!(
    crate::caddy_validate::require_route_caddy(&plan, true).is_ok()
  );
  let services = BTreeSet::from(["app".to_string()]);
  assert!(!crate::token_scope::route_in_scope(
    &services,
    "app.example.test",
    &plan.items[0]
  ));
}
