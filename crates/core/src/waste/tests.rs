mod rework_guards;
mod scope_and_failure;

use std::collections::BTreeMap;

use chrono::{Duration as ChronoDuration, Utc};
use rusqlite::params;
use serde_json::json;
use wharf_api_types::{
  ApiError,
  agent::{
    AgentOp, AgentReport, CleanupKind, CleanupScanResult, LocalImage,
    Metrics, ProjectMetrics,
  },
  cloud::{CloudAddress, CloudInventory},
  view::Perm,
  waste::WasteCategory,
};

use super::*;
use crate::db::{self, sql_err};

pub(super) const HOUR_MS: i64 = 3_600_000;
pub(super) const MIB: f64 = 1_048_576.0;

pub(super) fn auth_with(
  perms: &[Perm],
  services: Option<&[&str]>,
) -> Auth {
  Auth {
    name: "fixture".into(),
    perms: perms.iter().copied().collect(),
    expires_at: None,
    allowed_from: Vec::new(),
    services: services
      .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
    human: false,
  }
}

pub(super) fn upsert_resource(
  c: &rusqlite::Connection,
  kind: &str,
  name: &str,
  spec: serde_json::Value,
  meta: serde_json::Value,
  created_at: i64,
) -> Result<(), ApiError> {
  db::apply_write(
    c,
    &db::Write::Upsert {
      kind: kind.into(),
      name: name.into(),
      spec,
      meta,
    },
  )?;
  c.execute(
    "UPDATE resources SET created_at = ?1, updated_at = ?1 WHERE kind = ?2 AND name = ?3",
    params![created_at, kind, name],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub(super) fn seed_gateway_http_days(
  c: &rusqlite::Connection,
  server: &str,
  host: &str,
  now: i64,
  days: i64,
) -> Result<(), ApiError> {
  let subject = format!("{server}\t{host}");
  for d in 0..days {
    let at = crate::traffic::current_day_start(now - d * DAY_MS);
    c.execute(
      "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES ('traffic.host_reqs', ?1, ?2, 100.0)",
      params![subject, at],
    )
    .map_err(sql_err)?;
  }
  Ok(())
}

pub(super) fn seed_deployment(
  c: &rusqlite::Connection,
  service: &str,
  server: &str,
  instance_id: &str,
  created_at: i64,
  images: serde_json::Value,
  started: bool,
) -> Result<(), ApiError> {
  c.execute(
    "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, instance_id, started)
     VALUES (?1, ?2, 'run-fixture', 'hash-fixture', '', ?3, ?4, ?5, ?6)",
    params![
      service,
      server,
      images.to_string(),
      created_at,
      instance_id,
      i32::from(started),
    ],
  )
  .map_err(sql_err)?;
  Ok(())
}

pub(super) fn seed_service_samples(
  c: &rusqlite::Connection,
  service: &str,
  now: i64,
  days: i64,
  cpu: f64,
  mem_bytes: f64,
) -> Result<(), ApiError> {
  for d in 0..days {
    let base = now - d * DAY_MS - HOUR_MS;
    for (name, val) in [
      ("svc.cpu", cpu),
      ("svc.mem", mem_bytes),
      ("svc.net_rx", 0.0),
      ("svc.net_tx", 0.0),
    ] {
      c.execute(
        "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES (?1, ?2, ?3, ?4)",
        params![name, service, base, val],
      )
      .map_err(sql_err)?;
    }
  }
  Ok(())
}

#[tokio::test]
async fn actually_idle_across_all_six_categories() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = (db::now_ms() / HOUR_MS) * HOUR_MS;
  let old_created = now - 20 * DAY_MS;
  let idle_deploy_at = now - 12 * DAY_MS;
  let deploy_at = now - 10 * DAY_MS;

  state
    .db
    .call_credentials(move |c, key| {
      upsert_resource(c, "server", "s1", json!({}), json!({}), old_created)?;
      upsert_resource(
        c,
        "gateway",
        "gw1",
        json!({"kind": "caddy", "server": "s1", "default": true}),
        json!({}),
        old_created,
      )?;
      upsert_resource(
        c,
        "service",
        "idle-web",
        json!({"server": "s1", "source": {"image": "nginx:1"}}),
        json!({"instance_id": "inst_idle"}),
        old_created,
      )?;
      let big_spec = json!({
        "server": "s1",
        "source": {"image": "nginx:1"},
        "env": {"APP_KEY": "[[USED_TOKEN]]"},
        "limits": {"memory_mb": 512}
      });
      upsert_resource(
        c,
        "service",
        "big-limit",
        big_spec.clone(),
        json!({"instance_id": "inst_big"}),
        old_created,
      )?;
      upsert_resource(
        c,
        "route",
        "idle.example.test",
        json!({"hostname": "idle.example.test", "service": "idle-web", "gateway": "gw1"}),
        json!({}),
        old_created,
      )?;
      upsert_resource(
        c,
        "route",
        "active.example.test",
        json!({"hostname": "active.example.test", "service": "big-limit", "gateway": "gw1"}),
        json!({}),
        old_created,
      )?;

      seed_deployment(
        c,
        "idle-web",
        "s1",
        "inst_idle",
        idle_deploy_at,
        json!([{"image": "nginx:1", "id": "sha256:cccc111122223333"}]),
        true,
      )?;
      c.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, instance_id, spec)
         VALUES ('big-limit', 's1', 'r1', 'h1', '', '[]', ?1, 'inst_big', ?2)",
        params![deploy_at, big_spec.to_string()],
      )
      .map_err(sql_err)?;
      let mut projects = BTreeMap::new();
      projects.insert(
        "big-limit".to_string(),
        ProjectMetrics {
          containers: Some(1),
          cpu: 0.5,
          mem: 30 * 1024 * 1024,
          ..Default::default()
        },
      );
      let report = AgentReport {
        metrics: Some(Box::new(Metrics {
          mem_total: 4_u64 << 30,
          cpu_cores: Some(2),
          projects,
          ..Default::default()
        })),
        ..Default::default()
      };
      c.execute(
        "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('s1', 'pk1', ?1, ?2)",
        params![serde_json::to_string(&report).unwrap(), now],
      )
      .map_err(sql_err)?;

      seed_gateway_http_days(c, "s1", "active.example.test", now, 20)?;
      seed_service_samples(c, "idle-web", now, 12, 0.05, 24.0 * MIB)?;

      // 为 big-limit 写入 10 天每小时采样，触发 inspect top 的 overprovisioned 判定。
      for h in 0..(10 * 24) {
        let at = deploy_at + h * HOUR_MS;
        if at >= now {
          break;
        }
        c.execute(
          "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES ('svc.mem', 'big-limit', ?1, ?2)",
          params![at, 30.0 * MIB],
        )
        .map_err(sql_err)?;
        c.execute(
          "INSERT OR REPLACE INTO points (name, subject, at, value) VALUES ('svc.mem.max', 'big-limit', ?1, ?2)",
          params![at, 32.0 * MIB],
        )
        .map_err(sql_err)?;
      }

      key.put_secret(c, "UNUSED_TOKEN", "fixture-unused", now - 15 * DAY_MS, true)?;
      key.put_secret(c, "USED_TOKEN", "fixture-used", now - 15 * DAY_MS, true)?;
      Ok(())
    })
    .await
    .unwrap();

  let now_dt = chrono::DateTime::from_timestamp_millis(now)
    .unwrap_or_else(Utc::now);
  let old_img_at = (now_dt - ChronoDuration::days(45)).to_rfc3339();
  let fresh_img_at = (now_dt - ChronoDuration::days(5)).to_rfc3339();
  let data_created = now - 12 * DAY_MS;

  state.hub.mock_data_cleanup_agent("s1", move |op| match op {
    AgentOp::CleanupScan(_) => Ok(json!(CleanupScanResult {
      entries: vec![
        serde_json::from_value(json!({
          "kind": CleanupKind::OrphanServiceData,
          "service": "gone-app",
          "target": "/srv/gone-app",
          "display": "/srv/gone-app",
          "size_bytes": 10 * 1024 * 1024,
          "created_at": data_created
        }))
        .unwrap(),
        serde_json::from_value(json!({
          "kind": CleanupKind::OrphanVolume,
          "service": "still-mounted",
          "target": "vol_busy",
          "display": "vol_busy",
          "size_bytes": 5 * 1024 * 1024,
          "blocked_by": ["busy-1"]
        }))
        .unwrap(),
      ],
      ..Default::default()
    })),
    AgentOp::ListImages => Ok(json!(vec![
      LocalImage {
        id: "sha256:aaaa111122223333".into(),
        image: "legacy/app:1.0".into(),
        size: 50 * 1024 * 1024,
        used_by: vec![],
        created_at: Some(old_img_at.clone()),
      },
      LocalImage {
        id: "sha256:bbbb111122223333".into(),
        image: "recent/app:2.0".into(),
        size: 20 * 1024 * 1024,
        used_by: vec![],
        created_at: Some(fresh_img_at.clone()),
      },
      LocalImage {
        id: "sha256:cccc111122223333".into(),
        image: "nginx:1".into(),
        size: 30 * 1024 * 1024,
        used_by: vec!["idle-web-1".into()],
        created_at: Some(old_img_at.clone()),
      },
    ])),
    _ => panic!("未预期的 agent 调用"),
  });

  let auth = auth_with(&[Perm::Read, Perm::Admin], None);
  let report = collect_with(
    &state,
    &auth,
    30,
    WasteCategory::ALL.to_vec(),
    now,
    |_accounts, _cancel| async {
      vec![(
        "gcp-main".into(),
        "gcp".into(),
        CloudIpFetch::Inventory(CloudInventory {
          project: "demo-proj".into(),
          instances: vec![],
          addresses: vec![
            CloudAddress {
              name: "stale-ip".into(),
              region: "us-central1".into(),
              ip: "203.0.113.10".into(),
              tier: "PREMIUM".into(),
              status: "RESERVED".into(),
            },
            CloudAddress {
              name: "live-ip".into(),
              region: "us-central1".into(),
              ip: "203.0.113.11".into(),
              tier: "PREMIUM".into(),
              status: "IN_USE".into(),
            },
          ],
        }),
      )]
    },
  )
  .await
  .unwrap();

  assert!(report.source_errors.is_empty());
  assert!(report.insufficient.is_empty());

  let domain = report
    .items
    .iter()
    .find(|i| i.subject == "route/idle.example.test")
    .expect("应识别零流量域名");
  assert_eq!(domain.observed_days, Some(20));
  assert_eq!(domain.command, "wharf route rm idle.example.test");
  assert!(
    !report
      .items
      .iter()
      .any(|i| i.subject == "route/active.example.test")
  );

  let idle_svc = report
    .items
    .iter()
    .find(|i| i.id == "service/idle-web")
    .expect("应识别低占用服务");
  assert_eq!(idle_svc.command, "wharf service stop idle-web");
  assert!(idle_svc.reclaimable_memory_bytes.is_some());

  let overprov = report
    .items
    .iter()
    .find(|i| i.id == "service/big-limit/memory_limit")
    .expect("应复用 limits-suggest 识别内存上限过大");
  assert_eq!(
    overprov.command,
    "wharf service limits big-limit --memory 64"
  );
  assert!(overprov.reclaimable_memory_bytes.unwrap_or(0) > 0);

  let ip = report
    .items
    .iter()
    .find(|i| i.category == WasteCategory::CloudIp)
    .expect("应识别闲置云 IP");
  assert!(ip.evidence.contains("203.0.113.10"));
  assert_eq!(ip.command, "wharf server cloud list gcp-main");
  assert!(
    !report
      .items
      .iter()
      .any(|i| i.evidence.contains("203.0.113.11"))
  );

  let secret = report
    .items
    .iter()
    .find(|i| i.subject == "secret/UNUSED_TOKEN")
    .expect("应识别未引用密钥");
  assert_eq!(
    secret.command,
    "wharf secret rm UNUSED_TOKEN --dry-run"
  );
  assert!(
    secret
      .caveat
      .as_deref()
      .is_some_and(|c| c.contains("执行后立即删除，无二次确认"))
  );
  assert!(
    !report
      .items
      .iter()
      .any(|i| i.subject == "secret/USED_TOKEN")
  );

  let data = report
    .items
    .iter()
    .find(|i| i.category == WasteCategory::Data)
    .expect("应识别无主数据");
  assert_eq!(data.reclaimable_bytes, Some(10 * 1024 * 1024));
  assert!(data.command.starts_with("wharf data cleanup --id "));
  assert!(
    data
      .caveat
      .as_deref()
      .is_some_and(|c| c.contains("--confirm"))
  );

  let img = report
    .items
    .iter()
    .find(|i| i.category == WasteCategory::Image)
    .expect("应识别旧镜像");
  assert_eq!(img.reclaimable_bytes, Some(50 * 1024 * 1024));
  assert_eq!(
    img.command,
    "wharf server prune s1 --dry-run --only images --keep-days 30"
  );
  assert!(img.caveat.as_deref().is_some_and(|c| {
    c.contains("wharf server image rm s1 aaaa11112222")
      && c.contains("执行后立即删除，无二次确认")
  }));
  assert_eq!(
    report
      .items
      .iter()
      .filter(|i| i.category == WasteCategory::Image)
      .count(),
    1
  );

  assert!(
    report
      .notes
      .iter()
      .any(|n| n.contains("健康探测") && n.contains("爬虫"))
  );
  let serialized = serde_json::to_string(&report).unwrap();
  for forbidden in ["USD", "RMB", "元/月", "¥"] {
    assert!(
      !serialized.contains(forbidden),
      "不应估算金额：{forbidden}"
    );
  }
}

#[tokio::test]
async fn insufficient_data_never_judged_idle() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = db::now_ms();
  let old_created = now - 20 * DAY_MS;
  let new_created = now - 2 * DAY_MS;

  state
    .db
    .call(move |c| {
      for srv in ["s-short", "s-long", "s-offline"] {
        upsert_resource(c, "server", srv, json!({}), json!({}), old_created)?;
      }
      for (name, kind, srv) in [
        ("gw-short", "caddy", "s-short"),
        ("gw-long", "caddy", "s-long"),
        ("gw-offline", "caddy", "s-offline"),
        ("gw-tunnel", "cloudflare_tunnel", "s-long"),
      ] {
        upsert_resource(c, "gateway", name, json!({"kind": kind, "server": srv}), json!({}), old_created)?;
      }
      for (svc, srv, inst) in [
        ("short-svc", "s-short", "inst_short"),
        ("offline-svc", "s-offline", "inst_off"),
      ] {
        upsert_resource(
          c,
          "service",
          svc,
          json!({"server": srv, "source": {"image": "nginx:1"}}),
          json!({"instance_id": inst}),
          old_created,
        )?;
        seed_deployment(c, svc, srv, inst, old_created, json!([]), true)?;
      }
      for (host, spec, created) in [
        ("short.example.test", json!({"hostname": "short.example.test", "service": "short-svc", "gateway": "gw-short"}), old_created),
        ("new.example.test", json!({"hostname": "new.example.test", "upstream": "127.0.0.1:8080", "gateway": "gw-long"}), new_created),
        ("offline.example.test", json!({"hostname": "offline.example.test", "service": "offline-svc", "gateway": "gw-offline"}), old_created),
        ("tunnel.example.test", json!({"hostname": "tunnel.example.test", "upstream": "127.0.0.1:8080", "gateway": "gw-tunnel"}), old_created),
      ] {
        upsert_resource(c, "route", host, spec, json!({}), created)?;
      }
      seed_gateway_http_days(c, "s-short", "probe.example.test", now, 3)?;
      seed_gateway_http_days(c, "s-long", "probe.example.test", now, 20)?;
      seed_service_samples(c, "short-svc", now, 3, 0.05, 10.0 * MIB)?;
      Ok(())
    })
    .await
    .unwrap();

  for srv in ["s-short", "s-long"] {
    state.hub.mock_data_cleanup_agent(srv, |op| match op {
      AgentOp::CleanupScan(_) => {
        Ok(json!(CleanupScanResult::default()))
      }
      AgentOp::ListImages => Ok(json!(Vec::<LocalImage>::new())),
      _ => panic!("未预期的 agent 调用"),
    });
  }

  let auth = auth_with(&[Perm::Read, Perm::Admin], None);
  let report = collect_with(
    &state,
    &auth,
    30,
    WasteCategory::ALL.to_vec(),
    now,
    |_accounts, _cancel| async {
      vec![(
        "gcp-limited".into(),
        "gcp".into(),
        CloudIpFetch::InsufficientPermission(
          "缺少 compute.addresses.list 权限".into(),
        ),
      )]
    },
  )
  .await
  .unwrap();

  assert!(
    report.items.is_empty(),
    "数据不足时绝不能判为闲置：{:?}",
    report.items
  );
  for expected in [
    "route/short.example.test",
    "route/new.example.test",
    "route/offline.example.test",
    "route/tunnel.example.test",
    "service/short-svc",
    "service/offline-svc",
    "account/gcp-limited",
  ] {
    assert!(
      report.insufficient.iter().any(|g| g.subject == expected),
      "缺少：{expected}"
    );
  }
  assert!(
    report
      .insufficient
      .iter()
      .any(|g| g.category == WasteCategory::Image
        && g.subject == "server/s-offline")
  );
  assert!(
    report
      .insufficient
      .iter()
      .any(|g| g.category == WasteCategory::Data
        && g.subject == "server/s-offline")
  );

  let short_window = collect_with(
    &state,
    &auth,
    5,
    vec![WasteCategory::Domain],
    now,
    |_, _| async { vec![] },
  )
  .await
  .unwrap();
  assert!(short_window.items.is_empty());
  assert!(!short_window.insufficient.is_empty());
}

#[tokio::test]
async fn non_http_services_not_judged_idle_for_zero_http_traffic() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = db::now_ms();
  let old_created = now - 20 * DAY_MS;
  let deploy_at = now - 14 * DAY_MS;

  state
    .db
    .call(move |c| {
      upsert_resource(c, "server", "s1", json!({}), json!({}), old_created)?;
      upsert_resource(
        c,
        "gateway",
        "gw1",
        json!({
          "kind": "caddy",
          "server": "s1",
          "default": true,
          "layer4": [{"listen": 2222, "service": "tcp-relay", "port": "tcp"}]
        }),
        json!({}),
        old_created,
      )?;
      for (name, spec) in [
        ("db-internal", json!({"server": "s1", "source": {"image": "postgres:16"}})),
        ("lan-only", json!({"server": "s1", "source": {"image": "nginx:1"}})),
        ("tcp-relay", json!({"server": "s1", "source": {"image": "alpine:3"}, "ports": [{"name": "tcp", "container": 2222}]})),
        ("cron-worker", json!({"server": "s1", "source": {"image": "alpine:3"}})),
        ("sched-restart", json!({"server": "s1", "source": {"image": "alpine:3"}, "restart_schedule": {"cron": "0 4 * * *"}})),
        ("dep-target", json!({"server": "s1", "source": {"image": "redis:7"}})),
        ("active-web", json!({"server": "s1", "source": {"image": "nginx:1"}, "env": {"REDIS": "[[@dep-target]]"}})),
      ] {
        let inst = format!("inst_{name}");
        upsert_resource(c, "service", name, spec, json!({"instance_id": inst}), old_created)?;
        seed_deployment(c, name, "s1", &inst, deploy_at, json!([]), true)?;
        seed_service_samples(c, name, now, 14, 0.05, 16.0 * MIB)?;
      }
      upsert_resource(
        c,
        "route",
        "lan.example.test",
        json!({"hostname": "lan.example.test", "service": "lan-only", "gateway": "gw1", "internal": true}),
        json!({}),
        old_created,
      )?;
      upsert_resource(
        c,
        "route",
        "ok.example.test",
        json!({"hostname": "ok.example.test", "service": "active-web", "gateway": "gw1"}),
        json!({}),
        old_created,
      )?;
      let task = json!({
        "server": "s1",
        "schedule": "0 3 * * *",
        "kind": "exec",
        "service": "cron-worker",
        "command": "echo run"
      });
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('nightly', ?1, 0, 0)",
        [task.to_string()],
      )
      .map_err(sql_err)?;
      seed_gateway_http_days(c, "s1", "ok.example.test", now, 20)?;
      Ok(())
    })
    .await
    .unwrap();

  state
    .hub
    .mock_agent("s1", false, |_| panic!("无需调用 agent"));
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

  assert!(
    report.items.is_empty(),
    "无公网域名、定时任务、TCP 服务或有流量的轻量服务不能判为闲置：{:?}",
    report.items
  );
}
