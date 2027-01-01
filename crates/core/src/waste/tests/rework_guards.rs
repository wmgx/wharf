//! 盘点误报防护与覆盖度校验的表驱动和集成测试。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::params;
use serde_json::json;
use wharf_api_types::{
  agent::{AgentOp, LocalImage},
  cloud::{CloudAddress, CloudInventory},
  host_ops::{ServerImageRow, ServerImagesView},
  public_service::PublicServiceConfig,
  spec::RouteSpec,
  view::Perm,
  waste::WasteCategory,
};

use super::super::protect::{ProtectedCloudIps, ProtectedImages};
use super::super::telemetry::{
  CoverageCheck, CoverageError, check_observation_coverage,
  should_skip_route,
};
use super::super::*;
use super::{
  HOUR_MS, MIB, auth_with, seed_deployment, seed_gateway_http_days,
  seed_service_samples, upsert_resource,
};
use crate::{db, db::sql_err, render::Net, world::World};

fn mk_cloud_addr(name: &str, ip: &str) -> CloudAddress {
  CloudAddress {
    name: name.into(),
    region: "us-central1".into(),
    ip: ip.into(),
    tier: "PREMIUM".into(),
    status: "RESERVED".into(),
  }
}

#[test]
fn coverage_check_table_driven() {
  let now = 1_750_000_000_000_i64;
  let mk = |req, age, sampled, latest, truncated| CoverageCheck {
    requested_days: req,
    age_days: age,
    sampled_days: sampled,
    latest_sample_ms: latest,
    truncated,
    now_ms: now,
  };
  let cases = [
    (
      "满覆盖",
      mk(30, Some(30), 30, Some(now - HOUR_MS), false),
      Ok(30),
    ),
    (
      "按对象存在时长取短且达80%",
      mk(30, Some(10), 8, Some(now - HOUR_MS), false),
      Ok(8),
    ),
    (
      "恰好80%且恰好24小时前",
      mk(30, Some(30), 24, Some(now - DAY_MS), false),
      Ok(24),
    ),
    (
      "窗口不足7天",
      mk(5, Some(20), 5, Some(now - HOUR_MS), false),
      Err(CoverageError::WindowTooShort { days: 5 }),
    ),
    (
      "对象存在不足7天",
      mk(30, Some(6), 6, Some(now - HOUR_MS), false),
      Err(CoverageError::EntityTooNew { age_days: 6 }),
    ),
    (
      "有采样天数不足7天",
      mk(30, Some(20), 6, Some(now - HOUR_MS), false),
      Err(CoverageError::TooFewDays { sampled_days: 6 }),
    ),
    (
      "中途断档不足80%",
      mk(30, Some(30), 15, Some(now - HOUR_MS), false),
      Err(CoverageError::LowRatio {
        sampled_days: 15,
        effective_days: 30,
      }),
    ),
    (
      "短生命周期覆盖7/10不足80%",
      mk(30, Some(10), 7, Some(now - HOUR_MS), false),
      Err(CoverageError::LowRatio {
        sampled_days: 7,
        effective_days: 10,
      }),
    ),
    (
      "近期断档超过24小时无采样",
      mk(30, Some(10), 8, Some(now - DAY_MS - HOUR_MS), false),
      Err(CoverageError::Stale),
    ),
    (
      "无最新采样时间戳",
      mk(30, Some(10), 10, None, false),
      Err(CoverageError::Stale),
    ),
    (
      "触发点数截断",
      mk(30, Some(30), 30, Some(now - HOUR_MS), true),
      Err(CoverageError::Truncated),
    ),
  ];

  for (label, input, expected) in cases {
    assert_eq!(
      check_observation_coverage(input),
      expected,
      "case={label}"
    );
  }
}

#[test]
fn route_skip_table_driven() {
  let mut world = World::default();
  for (name, stopped) in
    [("running-svc", false), ("stopped-svc", true)]
  {
    let spec = serde_json::from_value(json!({
      "server": "s1",
      "source": {"image": "nginx:1"},
      "stopped": stopped
    }))
    .unwrap();
    world.services.insert(
      name.into(),
      crate::world::ServiceRow {
        instance_id: format!("inst_{name}"),
        frozen_defaults: Default::default(),
        host_groups: BTreeMap::new(),
        spec,
        host_ports: BTreeMap::new(),
        import: None,
        pins: BTreeMap::new(),
        commit: None,
        version: 1,
      },
    );
  }
  let mut net = Net::default();
  net.public_ip.insert("pub-srv".into(), "203.0.113.9".into());

  let cases = [
    (
      "普通公网路由",
      json!({"hostname": "ok.example.test", "service": "running-svc"}),
      false,
    ),
    (
      "目标服务已停用",
      json!({"hostname": "stopped.example.test", "service": "stopped-svc"}),
      true,
    ),
    (
      "子路径目标服务已停用",
      json!({"hostname": "path-stopped.example.test", "service": "running-svc", "paths": [{"path": "/old/*", "service": "stopped-svc"}]}),
      true,
    ),
    (
      "未到期分享链接",
      json!({"hostname": "share.example.test", "service": "running-svc", "expires_at": 9_999_999_999_000_i64}),
      true,
    ),
    (
      "已到期分享链接",
      json!({"hostname": "old-share.example.test", "service": "running-svc", "expires_at": 1_000_i64}),
      true,
    ),
    (
      "internal内网路由",
      json!({"hostname": "lan.example.test", "service": "running-svc", "internal": true}),
      true,
    ),
    (
      "core_mesh_only组网路由",
      json!({"hostname": "mesh.example.test", "service": "running-svc", "core_mesh_only": true}),
      true,
    ),
    (
      "allow_ips全为私网与组网段",
      json!({"hostname": "acl-priv.example.test", "service": "running-svc", "allow_ips": ["10.0.0.0/8", "100.64.0.0/10", "fd7a:115c:a1e0::1/128", "@server:lan-only"]}),
      true,
    ),
    (
      "allow_ips含公网IP不跳过",
      json!({"hostname": "acl-pub.example.test", "service": "running-svc", "allow_ips": ["10.0.0.0/8", "203.0.113.5/32"]}),
      false,
    ),
    (
      "allow_ips含越界网段不跳过",
      json!({"hostname": "acl-wide.example.test", "service": "running-svc", "allow_ips": ["10.0.0.0/7"]}),
      false,
    ),
    (
      "allow_ips指向公网服务器不跳过",
      json!({"hostname": "acl-srv.example.test", "service": "running-svc", "allow_ips": ["@server:pub-srv"]}),
      false,
    ),
    (
      "redirect跳转型路由",
      json!({"hostname": "jump.example.test", "redirect": "https://target.example.test"}),
      true,
    ),
  ];

  for (label, raw, expected_skip) in cases {
    let spec: RouteSpec = serde_json::from_value(raw).unwrap();
    assert_eq!(
      should_skip_route(&world, &net, 7700, &spec),
      expected_skip,
      "case={label}"
    );
  }
}

#[test]
fn cloud_ip_and_image_exclusions_table_driven() {
  let mut protected_ips = ProtectedCloudIps::default();
  protected_ips.insert_ip("203.0.113.30");
  protected_ips.insert_ip("203.0.113.31");
  protected_ips.names.insert("rotated-named-ip".into());

  let addresses = vec![
    mk_cloud_addr("srv-public", "203.0.113.30"),
    mk_cloud_addr("dns-ref", "203.0.113.31"),
    mk_cloud_addr("wharf-keep-123456789012345678", "203.0.113.32"),
    mk_cloud_addr("rotated-named-ip", "203.0.113.33"),
    mk_cloud_addr("actually-free", "203.0.113.34"),
  ];
  let (ip_items, ip_gaps, ip_errs) = evaluate_cloud_ips(
    vec![(
      "acct-a".into(),
      "gcp".into(),
      CloudIpFetch::Inventory(CloudInventory {
        project: "demo".into(),
        instances: vec![],
        addresses,
      }),
    )],
    &protected_ips,
  );
  assert!(ip_gaps.is_empty());
  assert!(ip_errs.is_empty());
  assert_eq!(ip_items.len(), 1);
  assert!(ip_items[0].evidence.contains("203.0.113.34"));

  let now = Utc::now();
  let old_ts = (now - ChronoDuration::days(45)).to_rfc3339();
  let mut protected_imgs = ProtectedImages::default();
  protected_imgs.insert_id("s1", "sha256:rollback1111");
  protected_imgs.insert_tag("s1", "local/never:v1");
  protected_imgs
    .insert_build_prefix("s1", "wharf-build/my-app:".into());

  let row = |id: &str, short: &str, tag: &str| ServerImageRow {
    id: id.into(),
    short_id: short.into(),
    tags: vec![tag.into()],
    size: 64 * 1024 * 1024,
    created_at: Some(old_ts.clone()),
    in_use: false,
    used_by_containers: vec![],
    used_by_services: vec![],
    protected_reason: None,
  };
  let view = ServerImagesView {
    server: "s1".into(),
    total_bytes: 256 * 1024 * 1024,
    unused_bytes: 256 * 1024 * 1024,
    rows: vec![
      row("sha256:rollback1111", "rollback1111", "app:v1"),
      row("sha256:never2222222", "never2222222", "local/never:v1"),
      row(
        "sha256:build3333333",
        "build3333333",
        "wharf-build/my-app:deadbeef0000",
      ),
      row("sha256:stale4444444", "stale4444444", "old/app:0.1"),
    ],
  };
  let (img_items, img_gaps, img_errs) = evaluate_images(
    vec![("s1".into(), ImageFetch::Ready(view))],
    30,
    now,
    &BTreeSet::new(),
    &protected_imgs,
  );
  assert!(img_gaps.is_empty());
  assert!(img_errs.is_empty());
  assert_eq!(img_items.len(), 1);
  assert_eq!(img_items[0].id, "image/s1/stale4444444");
  assert_eq!(
    img_items[0].command,
    "wharf server prune s1 --dry-run --only images --keep-days 30"
  );
  assert!(
    img_items[0]
      .caveat
      .as_deref()
      .is_some_and(|c| c.contains("执行后立即删除，无二次确认"))
  );
}

#[tokio::test]
async fn gateway_without_http_metrics_gaps_and_rename_are_insufficient()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = (db::now_ms() / HOUR_MS) * HOUR_MS;
  let old_created = now - 20 * DAY_MS;
  let deploy_at = now - 14 * DAY_MS;

  state
    .db
    .call(move |c| {
      for srv in ["s-no-http", "s-gap", "s-ok"] {
        upsert_resource(c, "server", srv, json!({}), json!({}), old_created)?;
      }
      for (gw, srv) in [
        ("gw-no-http", "s-no-http"),
        ("gw-gap", "s-gap"),
        ("gw-ok", "s-ok"),
      ] {
        upsert_resource(
          c,
          "gateway",
          gw,
          json!({"kind": "caddy", "server": srv}),
          json!({}),
          old_created,
        )?;
      }
      // 网关只有 host.cpu 与 traffic.rx，没有任何 traffic.host_reqs。
      for d in 0..20 {
        let at = crate::traffic::current_day_start(now - d * DAY_MS);
        for (metric, val) in [("host.cpu", 5.0), ("traffic.rx", 2048.0)] {
          c.execute(
            "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES (?1, 's-no-http', ?2, ?3)",
            params![metric, at, val],
          )
          .map_err(sql_err)?;
        }
      }
      // 网关仅前 8 天有 HTTP 指标，后 12 天断档。
      for d in 12..20 {
        let at = crate::traffic::current_day_start(now - d * DAY_MS);
        c.execute(
          "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES ('traffic.host_reqs', 's-gap\tother.example.test', ?1, 50.0)",
          params![at],
        )
        .map_err(sql_err)?;
      }
      seed_gateway_http_days(c, "s-ok", "other.example.test", now, 20)?;

      // 服务重建到历史同名服务，deployments 的 instance_id 不匹配。
      upsert_resource(
        c,
        "service",
        "recreated-svc",
        json!({"server": "s-ok", "source": {"image": "nginx:1"}}),
        json!({"instance_id": "inst_new"}),
        old_created,
      )?;
      seed_deployment(c, "recreated-svc", "s-ok", "inst_old", deploy_at, json!([]), true)?;
      seed_service_samples(c, "recreated-svc", now, 14, 0.05, 16.0 * MIB)?;

      // 服务部署 14 天但中途断档，仅 8 天有采样（8/14 < 80%）。
      upsert_resource(
        c,
        "service",
        "gapped-svc",
        json!({"server": "s-ok", "source": {"image": "nginx:1"}}),
        json!({"instance_id": "inst_gap"}),
        old_created,
      )?;
      seed_deployment(c, "gapped-svc", "s-ok", "inst_gap", deploy_at, json!([]), true)?;
      for d in [0, 1, 2, 3, 10, 11, 12, 13] {
        let at = now - d * DAY_MS - HOUR_MS;
        for (metric, val) in [("svc.cpu", 0.05), ("svc.mem", 16.0 * MIB)] {
          c.execute(
            "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES (?1, 'gapped-svc', ?2, ?3)",
            params![metric, at, val],
          )
          .map_err(sql_err)?;
        }
      }

      for (host, gw, svc) in [
        ("no-http.example.test", "gw-no-http", None),
        ("gapped.example.test", "gw-gap", None),
        ("recreated.example.test", "gw-ok", Some("recreated-svc")),
        ("svcgapped.example.test", "gw-ok", Some("gapped-svc")),
      ] {
        let spec = match svc {
          Some(s) => json!({"hostname": host, "service": s, "gateway": gw}),
          None => json!({"hostname": host, "upstream": "127.0.0.1:8080", "gateway": gw}),
        };
        upsert_resource(c, "route", host, spec, json!({}), old_created)?;
      }
      Ok(())
    })
    .await
    .unwrap();

  for srv in ["s-no-http", "s-gap", "s-ok"] {
    state
      .hub
      .mock_agent(srv, false, |_| panic!("无需调用 agent"));
  }
  let auth = auth_with(&[Perm::Read], None);
  let report = collect_with(
    &state,
    &auth,
    30,
    vec![WasteCategory::Domain, WasteCategory::Service],
    now,
    |_, _| async { vec![] },
  )
  .await
  .unwrap();

  for subject in [
    "route/no-http.example.test",
    "route/gapped.example.test",
    "service/recreated-svc",
    "service/gapped-svc",
  ] {
    assert!(
      !report.items.iter().any(|i| i.subject == subject),
      "不应误判：{subject}"
    );
    assert!(
      report.insufficient.iter().any(|g| g.subject == subject),
      "应为数据不足：{subject}"
    );
  }
}

#[tokio::test]
async fn protected_services_routes_dns_ips_and_rollback_images_excluded()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = (db::now_ms() / HOUR_MS) * HOUR_MS;
  let old_created = now - 20 * DAY_MS;
  let deploy_at = now - 14 * DAY_MS;

  state
    .db
    .call(move |c| {
      upsert_resource(c, "server", "s1", json!({"public_ip": "203.0.113.50"}), json!({}), old_created)?;
      upsert_resource(c, "gateway", "gw1", json!({"kind": "caddy", "server": "s1", "default": true}), json!({}), old_created)?;
      upsert_resource(
        c,
        "dns",
        "static-dns-a",
        json!({"hostname": "vpn.example.test", "type": "A", "content": "203.0.113.51"}),
        json!({}),
        old_created,
      )?;

      let services = [
        (
          "mixed-tcp",
          json!({"server": "s1", "source": {"image": "nginx:1"}, "ports": [{"name": "ui", "container": 8080}, {"name": "game", "container": 25565, "host": 25565}]}),
          json!({"instance_id": "inst_mtcp", "host_ports": {"ui": 20001, "game": 25565}}),
        ),
        (
          "mixed-udp",
          json!({"server": "s1", "source": {"image": "nginx:1"}, "ports": [{"name": "ui", "container": 8080}, {"name": "wg", "container": 51820, "host": 51820, "udp": true}]}),
          json!({"instance_id": "inst_mudp", "host_ports": {"ui": 20002, "wg": 51820}}),
        ),
        (
          "smtp-provider",
          json!({"server": "s1", "source": {"image": "mail/relay:1"}}),
          json!({"instance_id": "inst_smtp"}),
        ),
        (
          "consumer-app",
          json!({"server": "s1", "source": {"image": "nginx:1"}}),
          json!({"instance_id": "inst_cons"}),
        ),
        (
          "stopped-svc",
          json!({"server": "s1", "source": {"image": "nginx:1"}, "stopped": true}),
          json!({"instance_id": "inst_stop"}),
        ),
        (
          "build-svc",
          json!({"server": "s1", "source": {"build": {"git": {"repo": "https://git.example.test/app.git", "ref": "main"}}}}),
          json!({"instance_id": "inst_build"}),
        ),
        (
          "never-svc",
          json!({"server": "s1", "source": {"image": "local/fixed:1"}, "pull_policy": "never"}),
          json!({"instance_id": "inst_never"}),
        ),
        (
          "compose-mixed",
          json!({
            "server": "s1",
            "source": {"compose": {"content": "services:\n  app:\n    image: nginx:1\n    ports:\n      - 127.0.0.1:8080:80\n      - 0.0.0.0:25566:25566\n"}},
            "ports": [{"name": "ui", "host": 8080}]
          }),
          json!({"instance_id": "inst_cmix", "host_ports": {"ui": 8080}}),
        ),
      ];
      for (name, spec, meta) in services {
        let inst = meta["instance_id"].as_str().unwrap().to_string();
        upsert_resource(c, "service", name, spec, meta, old_created)?;
        if !matches!(
          name,
          "stopped-svc" | "consumer-app" | "build-svc" | "never-svc"
        ) {
          seed_deployment(c, name, "s1", &inst, deploy_at, json!([]), true)?;
          seed_service_samples(c, name, now, 14, 0.05, 16.0 * MIB)?;
        }
      }
      for name in ["consumer-app", "build-svc", "never-svc"] {
        seed_service_samples(c, name, now, 14, 0.05, 16.0 * MIB)?;
      }

      // consumer-app 有 3 次成功部署：v0 超过最近 2 次，v1 为回滚镜像，v2 为当前镜像。
      for (delta, img, id) in [
        (20 * DAY_MS, "app:v0", "sha256:v000000000000"),
        (10 * DAY_MS, "app:v1", "sha256:v111111111111"),
        (0, "app:v2", "sha256:v222222222222"),
      ] {
        seed_deployment(
          c,
          "consumer-app",
          "s1",
          "inst_cons",
          deploy_at - delta,
          json!([{"image": img, "id": id}]),
          true,
        )?;
      }
      for (delta, img, id) in [
        (5 * DAY_MS, "wharf-build/build-svc:oldhash", "sha256:buildold11111"),
        (0, "wharf-build/build-svc:newhash", "sha256:buildnew22222"),
      ] {
        seed_deployment(
          c,
          "build-svc",
          "s1",
          "inst_build",
          deploy_at - delta,
          json!([{"image": img, "id": id}]),
          true,
        )?;
      }
      for (delta, img, id) in [
        (5 * DAY_MS, "local/fixed:old", "sha256:neverold11111"),
        (0, "local/fixed:1", "sha256:nevernew22222"),
      ] {
        seed_deployment(
          c,
          "never-svc",
          "s1",
          "inst_never",
          deploy_at - delta,
          json!([{"image": img, "id": id}]),
          true,
        )?;
      }

      let smtp_cfg = serde_json::to_string(&PublicServiceConfig::Smtp(Default::default())).unwrap();
      c.execute(
        "INSERT INTO public_services (name, kind, source_kind, service_name, port, config, note, created_at, updated_at)
         VALUES ('mail-hub', 'smtp', 'service', 'smtp-provider', NULL, ?1, '', ?2, ?2)",
        params![smtp_cfg, old_created],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO public_service_bindings (id, provider, service, kind, config, secrets, created_at, updated_at)
         VALUES ('bind-1', 'mail-hub', 'consumer-app', 'smtp', '{}', '[]', ?1, ?1)",
        params![old_created],
      )
      .map_err(sql_err)?;

      for (host, spec) in [
        ("mtcp.example.test", json!({"hostname": "mtcp.example.test", "service": "mixed-tcp", "port": "ui", "gateway": "gw1"})),
        ("mudp.example.test", json!({"hostname": "mudp.example.test", "service": "mixed-udp", "port": "ui", "gateway": "gw1"})),
        ("cmix.example.test", json!({"hostname": "cmix.example.test", "service": "compose-mixed", "port": "ui", "gateway": "gw1"})),
        ("smtp-ui.example.test", json!({"hostname": "smtp-ui.example.test", "service": "smtp-provider", "gateway": "gw1"})),
        ("stopped.example.test", json!({"hostname": "stopped.example.test", "service": "stopped-svc", "gateway": "gw1"})),
        ("share.example.test", json!({"hostname": "share.example.test", "service": "consumer-app", "gateway": "gw1", "expires_at": now + 10 * DAY_MS})),
        ("redirect.example.test", json!({"hostname": "redirect.example.test", "redirect": "https://other.example.test", "gateway": "gw1"})),
        ("mesh.example.test", json!({"hostname": "mesh.example.test", "service": "consumer-app", "gateway": "gw1", "core_mesh_only": true})),
        ("priv-acl.example.test", json!({"hostname": "priv-acl.example.test", "service": "consumer-app", "gateway": "gw1", "allow_ips": ["100.64.0.0/10"]})),
      ] {
        upsert_resource(c, "route", host, spec, json!({}), old_created)?;
      }
      seed_gateway_http_days(c, "s1", "active.example.test", now, 20)?;
      Ok(())
    })
    .await
    .unwrap();

  let now_dt = chrono::DateTime::from_timestamp_millis(now)
    .unwrap_or_else(Utc::now);
  let old_img_at = (now_dt - ChronoDuration::days(45)).to_rfc3339();
  let mk_img = move |id: &str, image: &str| LocalImage {
    id: id.into(),
    image: image.into(),
    size: 50 * 1024 * 1024,
    used_by: vec![],
    created_at: Some(old_img_at.clone()),
  };
  state.hub.mock_data_cleanup_agent("s1", move |op| match op {
    AgentOp::ListImages => Ok(json!(vec![
      mk_img("sha256:v111111111111", "app:v1"),
      mk_img("sha256:buildold11111", "wharf-build/build-svc:oldhash"),
      mk_img("sha256:neverold11111", "local/fixed:old"),
      mk_img("sha256:v000000000000", "app:v0"),
    ])),
    _ => panic!("未预期的 agent 调用"),
  });

  let auth = auth_with(&[Perm::Read, Perm::Admin], None);
  let report = collect_with(
    &state,
    &auth,
    30,
    vec![
      WasteCategory::Domain,
      WasteCategory::Service,
      WasteCategory::CloudIp,
      WasteCategory::Image,
    ],
    now,
    |_, _| async {
      vec![(
        "gcp-main".into(),
        "gcp".into(),
        CloudIpFetch::Inventory(CloudInventory {
          project: "demo".into(),
          instances: vec![],
          addresses: vec![
            mk_cloud_addr("srv-ip", "203.0.113.50"),
            mk_cloud_addr("dns-ip", "203.0.113.51"),
            mk_cloud_addr(
              "wharf-keep-123456789012345678",
              "203.0.113.52",
            ),
          ],
        }),
      )]
    },
  )
  .await
  .unwrap();

  for forbidden in [
    "service/mixed-tcp",
    "service/mixed-udp",
    "service/compose-mixed",
    "service/smtp-provider",
    "route/stopped.example.test",
    "route/share.example.test",
    "route/redirect.example.test",
    "route/mesh.example.test",
    "route/priv-acl.example.test",
    "cloud_ip/gcp-main/us-central1/srv-ip",
    "cloud_ip/gcp-main/us-central1/dns-ip",
    "cloud_ip/gcp-main/us-central1/wharf-keep-123456789012345678",
    "image/s1/v11111111111",
    "image/s1/buildold1111",
    "image/s1/neverold1111",
  ] {
    assert!(
      !report
        .items
        .iter()
        .any(|i| i.subject == forbidden || i.id == forbidden),
      "不应被判为闲置：{forbidden}（实际：{:?}）",
      report.items
    );
  }
  let imgs: Vec<_> = report
    .items
    .iter()
    .filter(|i| i.category == WasteCategory::Image)
    .collect();
  assert_eq!(imgs.len(), 1);
  assert_eq!(imgs[0].id, "image/s1/v00000000000");
}
