use serde_json::json;
use wharf_api_types::plan::PlanRequest;
use wharf_providers::{
  BoxFut, DnsProvider, DnsRecordSpec, Owner, ProviderError,
  RemoteRecord, dns_canonical, dns_canonical_record,
};

use crate::{
  db,
  planner::{self, Step},
  world::{DnsRecordRow, GatewayRow, RouteRow, ServerRow, World},
};

#[derive(Clone)]
struct BaselineDns;

impl DnsProvider for BaselineDns {
  fn capabilities(&self) -> wharf_providers::DnsCapabilities {
    wharf_providers::DnsCapabilities::CLOUDFLARE
  }

  fn validate(
    &self,
    _: &str,
    _: &DnsRecordSpec,
  ) -> Result<(), ProviderError> {
    Ok(())
  }

  fn list<'a>(
    &'a self,
    host: &'a str,
  ) -> BoxFut<'a, Vec<RemoteRecord>> {
    Box::pin(async move {
      let (remote_id, canonical, marker) = match host {
        "ttl.example.test" => (
          "r1",
          dns_canonical("A", "203.0.113.10", 1, false),
          Some("wharf:rt_ttl".into()),
        ),
        "mail.example.test" => (
          "r2",
          dns_canonical_record(
            "MX",
            "mx.example.test",
            1,
            false,
            Some(10),
            None,
            None,
          ),
          None,
        ),
        _ => return Ok(vec![]),
      };
      Ok(vec![RemoteRecord {
        remote_id: remote_id.into(),
        scope: "z1".into(),
        canonical,
        marker,
      }])
    })
  }

  fn upsert<'a>(
    &'a self,
    _: &'a str,
    _: &'a DnsRecordSpec,
    _: &'a Owner,
    _: Option<&'a RemoteRecord>,
  ) -> BoxFut<'a, RemoteRecord> {
    unreachable!()
  }

  fn delete<'a>(
    &'a self,
    _: &'a str,
    _: &'a str,
    _: Option<&'a Owner>,
  ) -> BoxFut<'a, ()> {
    unreachable!()
  }
}

#[tokio::test]
async fn cloudflare_plan_json_matches_baseline() {
  let _guard = crate::snapshot::test_dns::register(
    "cloudflare",
    "cf-baseline",
    "",
    BaselineDns,
  );
  let state = crate::rules::tests::test_state();
  let mut world = World::default();
  world.servers.insert(
    "s1".into(),
    ServerRow {
      settings: serde_json::from_value(
        json!({"public_ip":"203.0.113.10"}),
      )
      .unwrap(),
      version: 1,
    },
  );
  for (name, spec) in [
    ("web", json!({"server":"s1","kind":"caddy"})),
    (
      "edge",
      json!({"server":"s1","kind":"cloudflare_tunnel","account":"cf-baseline"}),
    ),
  ] {
    world.gateways.insert(
      name.into(),
      GatewayRow {
        spec: serde_json::from_value(spec).unwrap(),
        version: 1,
      },
    );
  }
  for (name, gateway, ttl) in [
    ("new", "web", None),
    ("ttl", "web", Some(120)),
    ("tunnel", "edge", None),
  ] {
    let host = format!("{name}.example.test");
    world.routes.insert(host.clone(), RouteRow {
      id: format!("rt_{name}"),
      spec: serde_json::from_value(json!({
        "hostname":host, "gateway":gateway, "upstream":"127.0.0.1:8080", "dns_ttl":ttl
      })).unwrap(),
      version:1,
    });
  }
  for (id, spec) in [
    (
      "txt",
      json!({"hostname":"txt.example.test","type":"TXT","content":"verify=1"}),
    ),
    (
      "mx",
      json!({"hostname":"mail.example.test","type":"MX","content":"mx.example.test","priority":10}),
    ),
  ] {
    world.dns_records.insert(
      id.into(),
      DnsRecordRow {
        spec: serde_json::from_value(spec).unwrap(),
        version: 1,
      },
    );
  }
  let writes = world.writes_from(&World::default());
  state.db.call(move |c| {
    for write in writes {
      db::apply_write(c, &write)?;
    }
    c.execute(r#"INSERT INTO accounts VALUES ('cf-baseline','cloudflare','','["example.test"]','[]',0)"#, []).map_err(db::sql_err)?;
    for (id, host, remote) in [("rt_ttl","ttl","r1"), ("rt_old","old","r3"), ("dns:gone","gone","r4")] {
      db::add_owned(c,&db::OwnedRecord {
        route_id:id.into(), hostname:format!("{host}.example.test"), account:"cf-baseline".into(), scope:"z1".into(), remote_id:remote.into()
      })?;
    }
    Ok(())
  }).await.unwrap();

  let planned = planner::make_plan(&state, PlanRequest::default())
    .await
    .unwrap();
  let steps: Vec<_> = planned
    .steps
    .iter()
    .filter(|s| {
      matches!(
        s.step,
        Step::DnsUpsert { .. }
          | Step::DnsDelete { .. }
          | Step::DnsRecordUpsert { .. }
          | Step::DnsRecordDelete { .. }
      )
    })
    .collect();
  assert_eq!(steps.len(), 7);
  let actual = serde_json::to_string_pretty(
    &json!({"items":planned.plan.items,"steps":steps}),
  )
  .unwrap()
    + "\n";
  // 原规划器生成的 CI 产物，见 run 52145879146。
  assert_eq!(actual, include_str!("cloudflare_plan.json"));
}
