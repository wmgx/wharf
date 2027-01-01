use std::collections::BTreeSet;

use axum::extract::{Query, State};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, CleanupKind, CleanupScanResult, LocalImage},
  cloud::{CloudAddress, CloudInventory},
  view::Perm,
  waste::WasteCategory,
};

use super::super::*;
use super::{
  MIB, auth_with, seed_deployment, seed_gateway_http_days,
  seed_service_samples, upsert_resource,
};
use crate::db;

#[tokio::test]
async fn partial_source_failure_preserves_other_results() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = db::now_ms();
  let old_created = now - 20 * DAY_MS;

  state
    .db
    .call_credentials(move |c, key| {
      upsert_resource(
        c,
        "server",
        "s1",
        json!({}),
        json!({}),
        old_created,
      )?;
      upsert_resource(
        c,
        "server",
        "s2",
        json!({}),
        json!({}),
        old_created,
      )?;
      key.put_secret(
        c,
        "ORPHAN_KEY",
        "fixture-val",
        old_created,
        true,
      )?;
      Ok(())
    })
    .await
    .unwrap();

  let now_dt = chrono::DateTime::from_timestamp_millis(now)
    .unwrap_or_else(Utc::now);
  let old_img_at = (now_dt - ChronoDuration::days(40)).to_rfc3339();

  state.hub.mock_data_cleanup_agent("s1", move |op| match op {
    AgentOp::CleanupScan(_) => Ok(json!(CleanupScanResult {
      entries: vec![
        serde_json::from_value(json!({
          "kind": CleanupKind::OrphanServiceData,
          "service": "old-svc",
          "target": "/srv/old-svc",
          "display": "/srv/old-svc",
          "size_bytes": 4096,
          "created_at": old_created
        }))
        .unwrap(),
      ],
      ..Default::default()
    })),
    AgentOp::ListImages => Ok(json!(vec![LocalImage {
      id: "sha256:dddd111122223333".into(),
      image: "stale:1".into(),
      size: 8192,
      used_by: vec![],
      created_at: Some(old_img_at.clone()),
    }])),
    _ => panic!("未预期的 agent 调用"),
  });
  state.hub.mock_data_cleanup_agent("s2", |_op| {
    Err(ApiError::new(ErrorCode::Timeout, "agent 扫描超时"))
  });

  let auth = auth_with(&[Perm::Read, Perm::Admin], None);
  let report = collect_with(
    &state,
    &auth,
    30,
    vec![
      WasteCategory::CloudIp,
      WasteCategory::Secret,
      WasteCategory::Data,
      WasteCategory::Image,
    ],
    now,
    |_accounts, _cancel| async {
      vec![
        (
          "gcp-ok".into(),
          "gcp".into(),
          CloudIpFetch::Inventory(CloudInventory {
            project: "demo-ok".into(),
            instances: vec![],
            addresses: vec![CloudAddress {
              name: "free-ip".into(),
              region: "asia-east1".into(),
              ip: "203.0.113.20".into(),
              tier: "PREMIUM".into(),
              status: "RESERVED".into(),
            }],
          }),
        ),
        (
          "gcp-fail".into(),
          "gcp".into(),
          CloudIpFetch::Failed {
            message: "云端查询超时（超过 15 秒）".into(),
            hint: Some("稍后重试".into()),
          },
        ),
      ]
    },
  )
  .await
  .unwrap();

  assert!(
    report
      .items
      .iter()
      .any(|i| i.subject == "secret/ORPHAN_KEY")
  );
  assert!(report.items.iter().any(|i| {
    i.category == WasteCategory::Data
      && i.server.as_deref() == Some("s1")
  }));
  assert!(report.items.iter().any(|i| {
    i.category == WasteCategory::Image
      && i.server.as_deref() == Some("s1")
  }));
  assert!(report.items.iter().any(|i| {
    i.category == WasteCategory::CloudIp
      && i.evidence.contains("203.0.113.20")
  }));

  assert!(report.source_errors.iter().any(|e| {
    e.category == WasteCategory::Data && e.source == "server/s2"
  }));
  assert!(report.source_errors.iter().any(|e| {
    e.category == WasteCategory::Image && e.source == "server/s2"
  }));
  assert!(report.source_errors.iter().any(|e| {
    e.category == WasteCategory::CloudIp
      && e.source == "account/gcp-fail"
  }));
}

#[tokio::test]
async fn permissions_and_service_scope_filtering() {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::http_stats::clear_for_test();
  let state = crate::rules::tests::test_state();
  let now = db::now_ms();
  let old_created = now - 20 * DAY_MS;
  let deploy_at = now - 12 * DAY_MS;

  state
    .db
    .call_credentials(move |c, key| {
      upsert_resource(c, "server", "s1", json!({}), json!({}), old_created)?;
      upsert_resource(c, "server", "s2", json!({}), json!({}), old_created)?;
      upsert_resource(
        c,
        "gateway",
        "gw1",
        json!({"kind": "caddy", "server": "s1", "default": true}),
        json!({}),
        old_created,
      )?;
      for (svc, srv, inst) in [
        ("app-a", "s1", "inst_a"),
        ("app-b", "s2", "inst_b"),
      ] {
        upsert_resource(
          c,
          "service",
          svc,
          json!({"server": srv, "source": {"image": "nginx:1"}}),
          json!({"instance_id": inst}),
          old_created,
        )?;
        seed_deployment(c, svc, srv, inst, deploy_at, json!([]), true)?;
        seed_service_samples(c, svc, now, 12, 0.05, 16.0 * MIB)?;
      }
      upsert_resource(
        c,
        "route",
        "a.example.test",
        json!({"hostname": "a.example.test", "service": "app-a", "gateway": "gw1"}),
        json!({}),
        old_created,
      )?;
      upsert_resource(
        c,
        "route",
        "b.example.test",
        json!({"hostname": "b.example.test", "service": "app-b", "gateway": "gw1"}),
        json!({}),
        old_created,
      )?;
      seed_gateway_http_days(c, "s1", "probe.example.test", now, 20)?;
      key.put_secret(c, "GLOBAL_UNUSED", "fixture-secret", old_created, true)?;
      key.put_account(
        c,
        db::AccountRow {
          display_name: None,
          name: "secret-cloud-acct".into(),
          kind: "gcp".into(),
          token: "{}".into(),
          zones: vec![],
          warnings: vec![],
          updated_at: old_created,
        },
      )?;
      Ok(())
    })
    .await
    .unwrap();

  state.hub.mock_data_cleanup_agent("s1", move |op| match op {
    AgentOp::CleanupScan(_) => Ok(json!(CleanupScanResult {
      entries: vec![
        serde_json::from_value(json!({
          "kind": CleanupKind::RestoreBackup,
          "service": "app-a",
          "target": "/srv/app-a/.restore-backup-20260101",
          "display": "/srv/app-a/.restore-backup-20260101",
          "size_bytes": 2048
        }))
        .unwrap(),
        serde_json::from_value(json!({
          "kind": CleanupKind::RestoreBackup,
          "service": "app-b",
          "target": "/srv/app-b/.restore-backup-20260101",
          "display": "/srv/app-b/.restore-backup-20260101",
          "size_bytes": 2048
        }))
        .unwrap(),
      ],
      ..Default::default()
    })),
    _ => panic!("受限令牌不应查询镜像"),
  });
  state.hub.mock_data_cleanup_agent("s2", |_| {
    panic!("受限令牌不应扫描范围外服务器 s2")
  });

  let no_read = auth_with(&[Perm::Summary], None);
  let err =
    show(State(state.clone()), no_read, Query(WasteQuery::default()))
      .await
      .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Forbidden);

  assert!(crate::token_scope::check_service_scope(
    &BTreeSet::from(["app-a".into()]),
    &axum::http::Method::GET,
    "/api/waste",
  ));

  let scoped = auth_with(&[Perm::Read], Some(&["app-a"]));
  for cat in ["secret", "cloud_ip", "image"] {
    let err = parse_categories(Some(cat), &scoped).unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden, "{cat}");
  }

  let (cats, filtered) = parse_categories(None, &scoped).unwrap();
  assert!(filtered);
  assert_eq!(
    cats,
    vec![
      WasteCategory::Domain,
      WasteCategory::Service,
      WasteCategory::Data
    ]
  );
  let report =
    collect_with(&state, &scoped, 30, cats, now, |_, _| async {
      panic!("受限令牌不应触发云端查询")
    })
    .await
    .unwrap();
  assert!(
    report
      .items
      .iter()
      .any(|i| i.subject == "route/a.example.test")
  );
  assert!(report.items.iter().any(|i| i.subject == "service/app-a"));
  assert!(report.items.iter().any(|i| {
    i.category == WasteCategory::Data
      && i.service.as_deref() == Some("app-a")
  }));
  assert!(!report.items.iter().any(|i| {
    i.subject.contains("app-b") || i.subject == "route/b.example.test"
  }));
  assert!(
    !report
      .items
      .iter()
      .any(|i| i.category == WasteCategory::Secret)
  );

  // 非管理员全局只读令牌不查云账号，只返回单条不含账号名与厂商的 gap。
  let non_admin = auth_with(&[Perm::Read], None);
  let cloud_report = collect_with(
    &state,
    &non_admin,
    30,
    vec![WasteCategory::CloudIp],
    now,
    |_, _| async { panic!("非管理员不应调用云查询") },
  )
  .await
  .unwrap();
  assert!(cloud_report.items.is_empty());
  assert_eq!(cloud_report.insufficient.len(), 1);
  assert_eq!(cloud_report.insufficient[0].subject, "cloud_ip");
  let json_text = serde_json::to_string(&cloud_report).unwrap();
  for leaked in ["secret-cloud-acct", "gcp"] {
    assert!(
      !json_text.to_ascii_lowercase().contains(leaked),
      "非管理员输出不得泄露 {leaked}：{json_text}"
    );
  }

  assert_eq!(validate_days(None).unwrap(), 30);
  assert!(validate_days(Some(0)).is_err());
  assert!(validate_days(Some(91)).is_err());
}
