use std::collections::{BTreeMap, BTreeSet};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  external::{DnsDiscoverMode, MigrateZoneRequest},
  plan::{Action, Impact, PlanRequest},
  spec::{Change, Fleet, ManagedDnsSpec, ManagedDnsType},
};
use wharf_providers::{
  DnsRecordSpec, DnsRecordType, Owner, RemoteRecord, ZoneRemoteRecord,
};

use super::{
  affected_ids, default_id, discover, get,
  handlers::classify_discovered,
  list,
  migrate::build_migrate_zone_changes,
  migrate_zone, owner_id,
  plan::plan_records_from_remote,
  resolve,
  tests::{
    base_world, cf_account, global_auth, route_spec, scoped_auth,
  },
};
use crate::{
  db::{self, OwnedRecord, Write},
  planner::Builder,
  render::Net,
  snapshot::Snapshot,
  world::{DnsRecordRow, EdgeRow, RouteRow},
};

#[test]
fn managed_dns_multi_type_txt_case_and_wild_record_preservation() {
  let mut w = base_world();
  w.routes.insert(
    "example.test".into(),
    RouteRow {
      id: "rt_root".into(),
      spec: route_spec(json!({
        "hostname": "example.test",
        "service": "app"
      })),
      version: 1,
    },
  );
  let dkim: ManagedDnsSpec = serde_json::from_value(json!({
    "hostname": "example.test",
    "type": "TXT",
    "content": "v=DKIM1; p=AbCdEf"
  }))
  .unwrap();
  let mx: ManagedDnsSpec = serde_json::from_value(json!({
    "hostname": "example.test",
    "type": "MX",
    "content": "mail.example.test",
    "priority": 10
  }))
  .unwrap();
  let srv: ManagedDnsSpec = serde_json::from_value(json!({
    "hostname": "_sip._tcp.example.test",
    "type": "SRV",
    "content": "sip.example.test",
    "priority": 5,
    "weight": 10,
    "port": 5060
  }))
  .unwrap();
  w.apply_changes(&[
    Change::UpsertDnsRecord {
      id: "dkim".into(),
      spec: dkim.clone(),
    },
    Change::UpsertDnsRecord {
      id: default_id("example.test", ManagedDnsType::Mx),
      spec: mx,
    },
    Change::UpsertDnsRecord {
      id: default_id("_sip._tcp.example.test", ManagedDnsType::Srv),
      spec: srv,
    },
  ])
  .unwrap();
  w.validate().unwrap();

  let snap = Snapshot {
    world: w.clone(),
    accounts: vec![cf_account(&["example.test"])],
    owned: vec![OwnedRecord {
      route_id: owner_id("removed-txt"),
      hostname: "old.example.test".into(),
      account: "cf".into(),
      scope: "z1".into(),
      remote_id: "rem_old".into(),
    }],
    ..Default::default()
  };
  let net = snap.net(&w);
  let wild_txt = RemoteRecord {
    remote_id: "wild_1".into(),
    scope: "z1".into(),
    canonical: DnsRecordSpec {
      record_type: DnsRecordType::TXT,
      content: "other=1".into(),
      ttl: 1,
      proxied: false,
      priority: None,
      weight: None,
      port: None,
    }
    .canonical(),
    marker: None,
  };
  let matching_unowned_mx = RemoteRecord {
    remote_id: "wild_mx".into(),
    scope: "z1".into(),
    canonical: DnsRecordSpec {
      record_type: DnsRecordType::MX,
      content: "mail.example.test".into(),
      ttl: 1,
      proxied: false,
      priority: Some(10),
      weight: None,
      port: None,
    }
    .canonical(),
    marker: None,
  };
  let remote = BTreeMap::from([(
    "example.test".into(),
    vec![wild_txt, matching_unowned_mx],
  )]);
  let mut b = Builder::default();
  plan_records_from_remote(
    &mut b, &snap, &w, &net, None, true, &remote,
  )
  .unwrap();
  let dkim_item =
    b.items.iter().find(|i| i.address == "dns/dkim").unwrap();
  assert_eq!(dkim_item.action, Action::Create);
  assert_eq!(
    dkim_item.after.as_ref().unwrap()["content"],
    "v=DKIM1; p=AbCdEf"
  );
  let mx_item = b
    .items
    .iter()
    .find(|i| i.address == "dns/example.test-mx")
    .unwrap();
  assert_eq!(mx_item.action, Action::Adopt);
  assert!(mx_item.impacts.contains(&Impact::Overwrite));
  assert!(b.items.iter().any(|i| {
    i.address == "dns/removed-txt" && i.action == Action::Delete
  }));

  let synced = BTreeMap::from([
    (
      "example.test".into(),
      vec![
        RemoteRecord {
          remote_id: "r1".into(),
          scope: "z1".into(),
          canonical: resolve("dkim", &dkim, &net)
            .unwrap()
            .to_provider()
            .canonical(),
          marker: Some(
            Owner {
              id: owner_id("dkim"),
            }
            .marker(),
          ),
        },
        RemoteRecord {
          remote_id: "r2".into(),
          scope: "z1".into(),
          canonical: resolve(
            "example.test-mx",
            &w.dns_records["example.test-mx"].spec,
            &net,
          )
          .unwrap()
          .to_provider()
          .canonical(),
          marker: Some(
            Owner {
              id: owner_id("example.test-mx"),
            }
            .marker(),
          ),
        },
      ],
    ),
    (
      "_sip._tcp.example.test".into(),
      vec![RemoteRecord {
        remote_id: "r3".into(),
        scope: "z1".into(),
        canonical: resolve(
          "_sip._tcp.example.test-srv",
          &w.dns_records["_sip._tcp.example.test-srv"].spec,
          &net,
        )
        .unwrap()
        .to_provider()
        .canonical(),
        marker: Some(
          Owner {
            id: owner_id("_sip._tcp.example.test-srv"),
          }
          .marker(),
        ),
      }],
    ),
  ]);
  let snap_clean = Snapshot {
    owned: vec![],
    ..snap
  };
  let mut b2 = Builder::default();
  plan_records_from_remote(
    &mut b2,
    &snap_clean,
    &w,
    &net,
    None,
    true,
    &synced,
  )
  .unwrap();
  assert!(b2.items.is_empty(), "{:?}", b2.items);
}

#[test]
fn managed_dns_server_ref_drift_and_conflict_guards() {
  let mut w = base_world();
  w.routes.insert(
    "blog.example.test".into(),
    RouteRow {
      id: "rt_blog".into(),
      spec: route_spec(json!({
        "hostname": "blog.example.test",
        "service": "app"
      })),
      version: 1,
    },
  );
  let spec: ManagedDnsSpec = serde_json::from_value(json!({
    "hostname": "home.example.test",
    "type": "A",
    "content": "@server:s1"
  }))
  .unwrap();
  w.apply_changes(&[Change::UpsertDnsRecord {
    id: "home.example.test-a".into(),
    spec: spec.clone(),
  }])
  .unwrap();
  w.validate().unwrap();
  let mut net1 = Net::default();
  net1.public_ip.insert("s1".into(), "203.0.113.1".into());
  assert_eq!(
    resolve("home.example.test-a", &spec, &net1)
      .unwrap()
      .content,
    "203.0.113.1"
  );
  let mut net2 = Net::default();
  net2.public_ip.insert("s1".into(), "203.0.113.2".into());
  assert!(
    affected_ids(&w, &net1, &w, &net2)
      .contains("home.example.test-a")
  );

  let mut conflict = w.clone();
  conflict
    .apply_changes(&[Change::UpsertDnsRecord {
      id: "blog-a".into(),
      spec: serde_json::from_value(json!({
        "hostname": "blog.example.test",
        "type": "A",
        "content": "203.0.113.9"
      }))
      .unwrap(),
    }])
    .unwrap();
  assert!(
    conflict
      .validate()
      .unwrap_err()
      .message
      .contains("已被路由占用")
  );

  let mut acme = w;
  let err = acme
    .apply_changes(&[Change::UpsertDnsRecord {
      id: "acme-txt".into(),
      spec: serde_json::from_value(json!({
        "hostname": "_acme-challenge.example.test",
        "type": "TXT",
        "content": "token"
      }))
      .unwrap(),
    }])
    .unwrap_err();
  assert!(err.message.contains("DNS-01"), "{}", err.message);
}

#[test]
fn discover_classifies_route_vs_dns_and_skips_owned_and_acme() {
  let w = base_world();
  let snap = Snapshot {
    world: w.clone(),
    accounts: vec![cf_account(&["example.test"])],
    ..Default::default()
  };
  let net = snap.net(&w);
  let recs = vec![
    ZoneRemoteRecord {
      hostname: "owned.example.test".into(),
      record: RemoteRecord {
        remote_id: "r_owned".into(),
        scope: "z1".into(),
        canonical: json!({"type":"A","content":"203.0.113.10","ttl":1,"proxied":false}),
        marker: Some("wharf:rt_1".into()),
      },
    },
    ZoneRemoteRecord {
      hostname: "_acme-challenge.example.test".into(),
      record: RemoteRecord {
        remote_id: "r_acme".into(),
        scope: "z1".into(),
        canonical: json!({"type":"TXT","content":"tok","ttl":1,"proxied":false}),
        marker: None,
      },
    },
    ZoneRemoteRecord {
      hostname: "legacy.example.test".into(),
      record: RemoteRecord {
        remote_id: "r_legacy".into(),
        scope: "z1".into(),
        canonical: json!({"type":"A","content":"203.0.113.10","ttl":1,"proxied":false}),
        marker: None,
      },
    },
    ZoneRemoteRecord {
      hostname: "verify.example.test".into(),
      record: RemoteRecord {
        remote_id: "r_txt".into(),
        scope: "z1".into(),
        canonical: json!({"type":"TXT","content":"v=spf1 ~all","ttl":1,"proxied":false}),
        marker: None,
      },
    },
  ];
  let all = classify_discovered(
    &snap,
    &net,
    "cf",
    "example.test",
    wharf_providers::DnsCapabilities::CLOUDFLARE,
    recs.clone(),
    false,
  );
  assert_eq!(all.len(), 2);
  let legacy = all
    .iter()
    .find(|i| i.hostname == "legacy.example.test")
    .unwrap();
  assert_eq!(legacy.suggested_mode, DnsDiscoverMode::Route);
  assert_eq!(legacy.matched_server.as_deref(), Some("s1"));
  assert_eq!(legacy.matched_gateway.as_deref(), Some("edge"));
  let verify = all
    .iter()
    .find(|i| i.hostname == "verify.example.test")
    .unwrap();
  assert_eq!(verify.suggested_mode, DnsDiscoverMode::Dns);
  let only = classify_discovered(
    &snap,
    &net,
    "cf",
    "example.test",
    wharf_providers::DnsCapabilities::CLOUDFLARE,
    recs,
    true,
  );
  assert_eq!(only.len(), 1);
  assert_eq!(only[0].hostname, "legacy.example.test");
}

#[test]
fn migrate_zone_blocks_unsafe_routes_and_plans_clean_redirect() {
  let mut w = base_world();
  w.gateways.get_mut("edge").unwrap().spec.wildcard =
    vec!["old.test".into()];
  for (host, spec) in [
    (
      "app.old.test",
      json!({"hostname":"app.old.test","service":"app"}),
    ),
    (
      "wharf.old.test",
      json!({"hostname":"wharf.old.test","upstream":"127.0.0.1:7700"}),
    ),
    (
      "sso.old.test",
      json!({"hostname":"sso.old.test","service":"app","sso":{"mode":"oidc"}}),
    ),
    (
      "admin.old.test",
      json!({"hostname":"admin.old.test","service":"app","auth":true}),
    ),
  ] {
    w.routes.insert(
      host.into(),
      RouteRow {
        id: format!("rt_{host}"),
        spec: route_spec(spec),
        version: 1,
      },
    );
  }
  w.edge_apps.insert(
    "cdn".into(),
    EdgeRow {
      spec: serde_json::from_value(json!({
        "kind": "worker",
        "account": "cf",
        "domains": ["cdn.old.test"]
      }))
      .unwrap(),
      version: 1,
    },
  );
  w.dns_records.insert(
    "mail.old.test-txt".into(),
    DnsRecordRow {
      spec: serde_json::from_value(json!({
        "hostname": "mail.old.test",
        "type": "TXT",
        "content": "v=spf1 ~all"
      }))
      .unwrap(),
      version: 1,
    },
  );
  let mut snap = Snapshot {
    world: w.clone(),
    accounts: vec![cf_account(&["old.test", "new.test"])],
    core_server: Some("s1".into()),
    ..Default::default()
  };
  snap
    .account_links
    .insert(("bot".into(), "app.old.test".into()));
  let mut net = snap.net(&w);
  net.core_server = Some("s1".into());
  net.core_listener = Some((7700, true));
  let gate_keys = BTreeSet::from(["app.old.test".into()]);

  let err = build_migrate_zone_changes(
    &snap,
    &net,
    &gate_keys,
    &MigrateZoneRequest {
      from: "old.test".into(),
      to: "new.test".into(),
      only: vec![],
      exclude: vec![],
      no_redirect: false,
      include_dns: false,
      note: None,
    },
  )
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  for host in ["wharf.old.test", "sso.old.test", "admin.old.test"] {
    assert!(err.message.contains(host), "{}", err.message);
  }

  let (changes, warnings) = build_migrate_zone_changes(
    &snap,
    &net,
    &gate_keys,
    &MigrateZoneRequest {
      from: "old.test".into(),
      to: "new.test".into(),
      only: vec![],
      exclude: vec![
        "wharf".into(),
        "sso.old.test".into(),
        "admin.old.test".into(),
      ],
      no_redirect: false,
      include_dns: true,
      note: None,
    },
  )
  .unwrap();
  assert!(changes.iter().any(|c| matches!(
    c,
    Change::UpsertRoute { spec, .. }
      if spec.hostname == "app.new.test" && spec.service == "app"
  )));
  assert!(changes.iter().any(|c| matches!(
    c,
    Change::UpsertRoute { spec, .. }
      if spec.hostname == "app.old.test"
        && spec.redirect.as_deref() == Some("https://app.new.test")
  )));
  assert!(changes.iter().any(|c| matches!(
    c,
    Change::UpsertDnsRecord { id, spec }
      if id == "mail.new.test-txt" && spec.hostname == "mail.new.test"
  )));
  assert!(changes.iter().any(|c| matches!(
    c,
    Change::RemoveDnsRecord { id } if id == "mail.old.test-txt"
  )));
  for needle in ["wildcard", "代登录", "gate key", "边缘应用"]
  {
    assert!(
      warnings.iter().any(|w| w.contains(needle)),
      "missing {needle} in {warnings:?}"
    );
  }
}

#[tokio::test]
async fn scoped_token_isolation_for_dns_api_plan_and_export() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({"public_ip": "203.0.113.10"}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &Write::Upsert {
          kind: "dns".into(),
          name: "home.example.test-a".into(),
          spec: json!({
            "hostname": "home.example.test",
            "type": "A",
            "content": "@server:s1"
          }),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();
  let Json(refs) = crate::catalog::refs(
    State(state.clone()),
    global_auth(),
    Query(
      serde_json::from_value(json!({"target": "server/s1"})).unwrap(),
    ),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(
    refs
      .refs
      .iter()
      .any(|r| r.kind == "dns" && r.name == "home.example.test-a")
  );
  assert_eq!(
    list(
      State(state.clone()),
      scoped_auth(&["app"]),
      Query(serde_json::from_value(json!({})).unwrap())
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );
  assert_eq!(
    get(
      State(state.clone()),
      scoped_auth(&["app"]),
      Path("x-a".into())
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );
  assert_eq!(
    discover(
      State(state.clone()),
      scoped_auth(&["app"]),
      Query(serde_json::from_value(json!({})).unwrap())
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );
  assert_eq!(
    migrate_zone(
      State(state.clone()),
      scoped_auth(&["app"]),
      Json(MigrateZoneRequest {
        from: "a.test".into(),
        to: "b.test".into(),
        only: vec![],
        exclude: vec![],
        no_redirect: false,
        include_dns: false,
        note: None,
      }),
    )
    .await
    .unwrap_err()
    .0
    .code,
    ErrorCode::Forbidden
  );

  let auth = scoped_auth(&["app"]);
  let w = base_world();
  let dns_req = PlanRequest {
    changes: vec![Change::UpsertDnsRecord {
      id: "home-a".into(),
      spec: serde_json::from_value(json!({
        "hostname": "home.example.test",
        "type": "A",
        "content": "203.0.113.5"
      }))
      .unwrap(),
    }],
    ..Default::default()
  };
  assert_eq!(
    crate::token_scope::require_plan_request(&auth, &w, &dns_req)
      .unwrap_err()
      .code,
    ErrorCode::Forbidden
  );
  let route_req = PlanRequest {
    changes: vec![Change::UpsertRoute {
      spec: route_spec(json!({
        "hostname": "app.example.test",
        "service": "app",
        "dns": "manual"
      })),
      basic_auth: None,
      sso_account: None,
    }],
    ..Default::default()
  };
  crate::token_scope::require_plan_request(&auth, &w, &route_req)
    .unwrap();

  let mut fleet = Fleet {
    dns_records: BTreeMap::from([(
      "x-a".into(),
      serde_json::from_value(json!({
        "hostname": "x.example.test",
        "type": "A",
        "content": "203.0.113.5"
      }))
      .unwrap(),
    )]),
    ..Default::default()
  };
  crate::scope_filter::filter_export(
    &BTreeSet::from(["app".into()]),
    &mut fleet,
  );
  assert!(fleet.dns_records.is_empty());
}
