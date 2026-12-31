use std::collections::{BTreeMap, BTreeSet};

use axum::{
  Extension, Json,
  extract::{Path, State},
};
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  agent::AgentOp,
  plan::PlanRequest,
  spec::{Change, Fleet, RouteDnsMode, RouteSpec},
  view::{FailoverTarget, Perm, RouteFailoverRequest},
};

use super::OWNER_PREFIX;
use crate::{
  auth::Auth,
  db::{self, AccountRow, OwnedRecord, Write},
  planner::{self, Step},
  snapshot,
  world::{GatewayRow, ServerRow, ServiceRow, World},
};

pub(super) fn base_world() -> World {
  let mut w = World::default();
  w.servers.insert(
    "s1".into(),
    ServerRow {
      settings: serde_json::from_value(json!({
        "public_ip": "203.0.113.10",
        "private_addr": { "ip": "10.0.0.1", "network": "lan" }
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.servers.insert(
    "s2".into(),
    ServerRow {
      settings: serde_json::from_value(json!({
        "public_ip": "203.0.113.20"
      }))
      .unwrap(),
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
  w.services.insert(
    "app".into(),
    ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_fixture".into(),
      spec: serde_json::from_value(json!({
        "server": "s1",
        "source": { "image": "nginx:1" },
        "ports": [{ "name": "http", "container": 80 }]
      }))
      .unwrap(),
      host_ports: BTreeMap::from([("http".into(), 21000)]),
      import: None,
      pins: BTreeMap::new(),
      commit: None,
      version: 1,
    },
  );
  w
}

pub(super) fn route_spec(val: serde_json::Value) -> RouteSpec {
  serde_json::from_value(val).unwrap()
}

pub(super) fn cf_account(zones: &[&str]) -> AccountRow {
  AccountRow {
    display_name: None,
    name: "cf".into(),
    kind: "must-not-call".into(),
    token: String::new(),
    zones: zones.iter().map(|z| (*z).into()).collect(),
    warnings: vec![],
    updated_at: 0,
  }
}

pub(super) fn scoped_auth(services: &[&str]) -> Auth {
  Auth {
    name: "scoped".into(),
    perms: BTreeSet::from([Perm::Read, Perm::Plan, Perm::Apply]),
    expires_at: None,
    allowed_from: vec![],
    services: Some(services.iter().map(|s| (*s).into()).collect()),
    human: false,
  }
}

pub(super) fn global_auth() -> Auth {
  Auth {
    name: "admin".into(),
    perms: BTreeSet::from([
      Perm::Read,
      Perm::Plan,
      Perm::Apply,
      Perm::Admin,
    ]),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: true,
  }
}

#[test]
fn manual_dns_validation_rejects_tunnel_backup_ttl_and_internal_auto()
{
  let mut w = base_world();
  w.gateways.insert(
    "tun".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "cloudflare_tunnel",
        "server": "s1",
        "account": "cf"
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.gateways.insert(
    "bk".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s2"
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.gateways.insert(
    "lan-gw".into(),
    GatewayRow {
      spec: serde_json::from_value(json!({
        "kind": "caddy",
        "server": "s1",
        "http_port": 8080,
        "https_port": 8443,
        "tls": "internal"
      }))
      .unwrap(),
      version: 1,
    },
  );
  for (bad, needle) in [
    (
      json!({"hostname":"a.example.test","service":"app","gateway":"tun","dns":"manual"}),
      "Cloudflare 隧道",
    ),
    (
      json!({"hostname":"a.example.test","service":"app","backup_gateway":"bk","dns":"manual"}),
      "备用入口",
    ),
    (
      json!({"hostname":"a.example.test","service":"app","dns_ttl":120,"dns":"manual"}),
      "dns_ttl",
    ),
    (
      json!({"hostname":"a.example.test","service":"app","internal":true,"dns":"manual"}),
      "DNS-01",
    ),
  ] {
    let mut trial = w.clone();
    trial
      .apply_changes(&[Change::UpsertRoute {
        spec: route_spec(bad),
        basic_auth: None,
        sso_account: None,
      }])
      .unwrap();
    let err = trial.validate().unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.message.contains(needle), "{}", err.message);
  }
  let mut ok = w;
  ok.apply_changes(&[Change::UpsertRoute {
    spec: route_spec(json!({
      "hostname": "lan.example.test",
      "service": "app",
      "gateway": "lan-gw",
      "internal": true,
      "dns": "manual"
    })),
    basic_auth: None,
    sso_account: None,
  }])
  .unwrap();
  ok.validate().unwrap();
}

#[tokio::test]
async fn manual_dns_plan_skips_cf_emits_guidance_and_releases_on_switch()
 {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      for (kind, name, spec, meta) in [
        (
          "server",
          "s1",
          json!({"public_ip": "203.0.113.10"}),
          json!({}),
        ),
        (
          "gateway",
          "edge",
          json!({"kind": "caddy", "server": "s1", "default": true}),
          json!({}),
        ),
        (
          "service",
          "app",
          json!({
            "server": "s1",
            "source": {"image": "nginx:1"},
            "ports": [{"name": "http", "container": 80}]
          }),
          json!({"instance_id": "svc_1", "host_ports": {"http": 21000}}),
        ),
      ] {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: kind.into(),
            name: name.into(),
            spec,
            meta,
          },
        )?;
      }
      c.execute(
        "INSERT INTO accounts (name,kind,token,zones,warnings,updated_at) VALUES ('cf','must-not-call','','[\"example.test\"]','[]',0)",
        [],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  state.hub.mock_agent("s1", false, |op| match op {
    AgentOp::ProjectStatus { .. } => Ok(json!([])),
    AgentOp::ResolveImages(job) => Ok(json!(
      job
        .images
        .into_iter()
        .map(|image| json!({
          "image": image,
          "digest": format!("sha256:{}", "a".repeat(64)),
          "config": "new-image",
        }))
        .collect::<Vec<_>>()
    )),
    _ => Ok(json!({})),
  });

  let req = PlanRequest {
    changes: vec![Change::UpsertRoute {
      spec: route_spec(json!({
        "hostname": "ext.example.test",
        "service": "app",
        "dns": "manual"
      })),
      basic_auth: None,
      sso_account: None,
    }],
    ..Default::default()
  };
  let planned = planner::make_plan(&state, req).await.unwrap();
  assert!(
    !planned
      .steps
      .iter()
      .any(|s| matches!(s.step, Step::DnsUpsert { .. }))
  );
  assert!(
    planned
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("A 记录指向 203.0.113.10")),
    "{:?}",
    planned.plan.warnings
  );

  let snap = snapshot::load(&state.db).await.unwrap();
  let mut w_auto = snap.world.clone();
  let mut w_manual = snap.world.clone();
  w_auto
    .apply_changes(&[Change::UpsertRoute {
      spec: route_spec(json!({
        "hostname": "ext.example.test",
        "service": "app"
      })),
      basic_auth: None,
      sso_account: None,
    }])
    .unwrap();
  w_manual
    .apply_changes(&[Change::UpsertRoute {
      spec: route_spec(json!({
        "hostname": "ext.example.test",
        "service": "app",
        "dns": "manual"
      })),
      basic_auth: None,
      sso_account: None,
    }])
    .unwrap();
  let net_auto = snap.net(&w_auto);
  let net_manual = snap.net(&w_manual);
  let r_auto =
    snapshot::gateway_render(&w_auto, &net_auto, "edge").unwrap();
  let r_manual =
    snapshot::gateway_render(&w_manual, &net_manual, "edge").unwrap();
  assert_eq!(r_auto.config, r_manual.config);
  assert_eq!(r_auto.config_hash, r_manual.config_hash);

  let plan_copy = planned.plan.clone();
  let writes_copy = planned.writes.clone();
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(db::sql_err)?;
      crate::apply::apply_writes(
        &tx,
        &plan_copy,
        &writes_copy,
        true,
        None,
      )?;
      tx.commit().map_err(db::sql_err)
    })
    .await
    .unwrap();
  let steady = planner::make_plan(&state, PlanRequest::default())
    .await
    .unwrap();
  assert!(
    !steady
      .steps
      .iter()
      .any(|s| matches!(s.step, Step::DnsUpsert { .. }))
  );
  assert!(
    !steady.plan.warnings.iter().any(|w| w.contains("手动 DNS")),
    "{:?}",
    steady.plan.warnings
  );

  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "route".into(),
          name: "mig.example.test".into(),
          spec: json!({"hostname": "mig.example.test", "service": "app"}),
          meta: json!({"id": "rt_mig"}),
        },
      )?;
      db::add_owned(
        c,
        &OwnedRecord {
          route_id: "rt_mig".into(),
          hostname: "mig.example.test".into(),
          account: "cf".into(),
          scope: "zone1".into(),
          remote_id: "rec_1".into(),
        },
      )
    })
    .await
    .unwrap();
  let switch_plan = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::UpsertRoute {
        spec: route_spec(json!({
          "hostname": "mig.example.test",
          "service": "app",
          "dns": "manual"
        })),
        basic_auth: None,
        sso_account: None,
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(
    !switch_plan
      .steps
      .iter()
      .any(|s| matches!(s.step, Step::DnsDelete { .. }))
  );
  assert!(
    switch_plan
      .plan
      .warnings
      .iter()
      .any(|w| w.contains("远端已有 DNS 记录保留不动")),
    "{:?}",
    switch_plan.plan.warnings
  );
  let sp_plan = switch_plan.plan.clone();
  let sp_writes = switch_plan.writes.clone();
  state
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(db::sql_err)?;
      crate::apply::apply_writes(
        &tx, &sp_plan, &sp_writes, true, None,
      )?;
      tx.commit().map_err(db::sql_err)?;
      assert!(
        db::owned_records(c)?.iter().all(|o| o.route_id != "rt_mig")
      );
      Ok(())
    })
    .await
    .unwrap();
  let rm_plan = planner::make_plan(
    &state,
    PlanRequest {
      changes: vec![Change::RemoveRoute {
        hostname: "mig.example.test".into(),
      }],
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert!(
    !rm_plan
      .steps
      .iter()
      .any(|s| matches!(s.step, Step::DnsDelete { .. }))
  );
}

#[tokio::test]
async fn manual_dns_integrations_acme_snapshot_and_failover() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      for (kind, name, spec, meta) in [
        (
          "server",
          "s1",
          json!({"public_ip": "203.0.113.10"}),
          json!({}),
        ),
        (
          "server",
          "s2",
          json!({"public_ip": "203.0.113.20"}),
          json!({}),
        ),
        (
          "gateway",
          "edge",
          json!({"kind": "caddy", "server": "s1", "default": true}),
          json!({}),
        ),
        (
          "gateway",
          "bk",
          json!({"kind": "caddy", "server": "s2"}),
          json!({}),
        ),
        (
          "service",
          "app",
          json!({
            "server": "s1",
            "source": {"image": "nginx:1"},
            "ports": [{"name": "http", "container": 80}]
          }),
          json!({"instance_id": "svc_1", "host_ports": {"http": 21000}}),
        ),
        (
          "route",
          "man.example.test",
          json!({
            "hostname": "man.example.test",
            "service": "app",
            "backup_gateway": "bk",
            "internal": true,
            "dns": "manual"
          }),
          json!({"id": "rt_man"}),
        ),
      ] {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: kind.into(),
            name: name.into(),
            spec,
            meta,
          },
        )?;
      }
      c.execute(
        "INSERT INTO accounts (name,kind,token,zones,warnings,updated_at) VALUES ('cf','must-not-call','','[\"example.test\"]','[]',0)",
        [],
      )
      .map_err(db::sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  assert!(
    !crate::acme_dns::allowed(&snap.world, "edge")
      .contains(&"man.example.test".to_string())
  );
  assert!(snap.gateway_has_external_dns(&snap.world, "edge"));
  let res = planner::plan_dns_for_hosts(
    &snap,
    &BTreeSet::from(["man.example.test".into()]),
    Some("bk"),
  )
  .await;
  assert_eq!(
    res[0].1.as_ref().unwrap_err().code,
    ErrorCode::InvalidInput
  );
  let err = crate::failover::manual_api(
    State(state.clone()),
    global_auth(),
    Extension(Default::default()),
    Path("man.example.test".into()),
    Json(RouteFailoverRequest {
      target: FailoverTarget::Backup,
      verify_before_dns: false,
      force: true,
      reason: None,
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::InvalidInput);
  assert!(err.0.message.contains("手动 DNS"), "{}", err.0.message);
}

#[test]
fn upgrade_zero_drift_deserialization_and_legacy_step_compat() {
  let old_route: RouteSpec = serde_json::from_value(json!({
    "hostname": "legacy.example.test",
    "service": "app"
  }))
  .unwrap();
  assert_eq!(old_route.dns, RouteDnsMode::Auto);
  let serialized = serde_json::to_value(&old_route).unwrap();
  assert!(serialized.get("dns").is_none());

  let old_fleet: Fleet = serde_json::from_value(json!({
    "routes": [{"hostname": "legacy.example.test", "service": "app"}]
  }))
  .unwrap();
  assert!(old_fleet.dns_records.is_empty());
  assert!(
    serde_json::to_value(&old_fleet)
      .unwrap()
      .get("dns_records")
      .is_none()
  );

  let old_step: Step = serde_json::from_value(json!({
    "kind": "dns_upsert",
    "hostname": "legacy.example.test",
    "account": "cf",
    "spec": {
      "record_type": "A",
      "content": "203.0.113.10",
      "proxied": false
    },
    "existing": null,
    "extra": []
  }))
  .unwrap();
  assert!(matches!(old_step, Step::DnsUpsert { .. }));
  assert_eq!(OWNER_PREFIX, "dns:");
}
