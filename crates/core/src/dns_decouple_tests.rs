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
    c.execute(r#"INSERT INTO accounts (name,kind,token,zones,warnings,updated_at) VALUES ('cf-baseline','cloudflare','','["example.test"]','[]',0)"#, []).map_err(db::sql_err)?;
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

#[path = "dns_decouple_fake.rs"]
mod fake;

use crate::{
  apply, planner::Planned, snapshot::test_dns, state::AppState,
};
use fake::{BASIC, FakeDnsProvider};
use std::{sync::Arc, time::Duration};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, ApplyRequest, Impact, Layer, Run, RunStatus},
};

const APP: &str = "app.fake.test";
const TXT: &str = "txt.fake.test";

struct Fixture {
  state: Arc<AppState>,
  dns: FakeDnsProvider,
  world: World,
  guards: Vec<test_dns::Guard>,
}

impl Fixture {
  async fn new(zone: &'static str) -> Self {
    let mut f = Self {
      state: crate::rules::tests::test_state(),
      world: World::default(),
      dns: FakeDnsProvider::new(zone, BASIC),
      guards: vec![],
    };
    f.account("fake", "test-dns", f.dns.clone()).await;
    f.world.servers.insert(
      "s1".into(),
      ServerRow {
        settings: serde_json::from_value(
          json!({"public_ip":"203.0.113.10"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    f.world.gateways.insert(
      "web".into(),
      GatewayRow {
        spec: serde_json::from_value(
          json!({"server":"s1","kind":"caddy"}),
        )
        .unwrap(),
        version: 1,
      },
    );
    f
  }

  async fn account(
    &mut self,
    name: &'static str,
    kind: &'static str,
    dns: FakeDnsProvider,
  ) {
    let token = crate::world::new_id("mem");
    let zones = json!([dns.zone]).to_string();
    self
      .guards
      .push(test_dns::register(kind, name, &token, dns));
    self
      .state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO accounts (name,kind,token,zones,warnings,updated_at) VALUES (?1,?2,?3,?4,'[]',0)",
          rusqlite::params![name, kind, token, zones],
        )
        .map_err(db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
  }

  fn route(&mut self, host: &str, gateway: &str) {
    self.world.routes.insert(host.into(), RouteRow {
      id:format!("rt_{host}"),
      spec:serde_json::from_value(json!({
        "hostname":host, "gateway":gateway, "upstream":"127.0.0.1:8080"
      })).unwrap(), version:1
    });
  }

  fn record(&mut self, id: &str, spec: serde_json::Value) {
    self.world.dns_records.insert(
      id.into(),
      DnsRecordRow {
        spec: serde_json::from_value(spec).unwrap(),
        version: 1,
      },
    );
  }

  async fn pair() -> Self {
    let mut f = Self::new("fake.test").await;
    f.route(APP, "web");
    f.record(
      "txt",
      json!({"hostname":TXT,"type":"TXT","content":"first"}),
    );
    f
  }

  async fn tunnel(
    &mut self,
    account: &'static str,
    host: &str,
    ready: bool,
  ) {
    self.world.gateways.insert("edge".into(), GatewayRow {
      spec:serde_json::from_value(json!({"kind":"cloudflare_tunnel","account":account,"server":"s1"})).unwrap(), version:1
    });
    if ready {
      self.state.db.call(move |c| {
        c.execute("INSERT INTO tunnels VALUES ('edge',?1,'scope','t1','ready',0)",[account]).map_err(db::sql_err)?;
        Ok(())
      }).await.unwrap();
    }
    self.route(host, "edge");
  }

  // 网关意图已部署，离线全量规划只需纠正 DNS 漂移。
  async fn plan(&self) -> Result<Planned, ApiError> {
    let world = self.world.clone();
    self
      .state
      .db
      .call(move |c| {
        let current = World::from_rows(db::all_resources(c)?)?;
        for write in world.writes_from(&current) {
          db::apply_write(c, &write)?;
        }
        Ok(())
      })
      .await?;
    planner::make_plan(&self.state, PlanRequest::default()).await
  }

  async fn owned(&self) -> Vec<db::OwnedRecord> {
    self.state.db.call(|c| db::owned_records(c)).await.unwrap()
  }

  async fn wait(&self, id: &str) -> Run {
    tokio::time::timeout(Duration::from_secs(15), async {
      while self.state.runs.is_active(id) {
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
      apply::load_run(&self.state, id).await.unwrap()
    })
    .await
    .unwrap()
  }

  async fn start(
    &self,
    p: &Planned,
    confirm: bool,
  ) -> Result<Run, ApiError> {
    planner::save(&self.state, p).await?;
    let req = ApplyRequest {
      plan_id: p.plan.plan_id.clone(),
      confirm: if confirm {
        p.plan.needs_confirm.clone()
      } else {
        vec![]
      },
      verify_before_dns: Some(false),
      // 用内存数据库执行 DNS 步骤，避免触发文件系统热快照。
      skip_snapshot: true,
      confirm_within_secs: None,
      wait_lock_secs: None,
    };
    let auth = crate::security_receipt::tests::auth(false);
    let r = apply::start_with_actor(
      self.state.clone(),
      req,
      &auth.perms,
      Some((&auth, "测试".into())),
      "测试",
    )
    .await?;
    Ok(self.wait(&r.run_id).await)
  }

  async fn apply(&self, p: &Planned) {
    let run = self.start(p, true).await.unwrap();
    assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
  }

  async fn sync(&self) {
    self.apply(&self.plan().await.unwrap()).await;
  }

  async fn clean(&self) {
    let p = planner::make_plan(&self.state, PlanRequest::default())
      .await
      .unwrap();
    assert!(p.plan.items.is_empty(), "{:?}", p.plan.items);
    assert!(p.steps.is_empty(), "{:?}", p.steps);
  }

  fn update(&mut self) {
    self.world.servers.get_mut("s1").unwrap().settings.public_ip =
      Some("203.0.113.20".into());
    self.world.routes.get_mut(APP).unwrap().spec.dns_ttl = Some(120);
    let txt =
      &mut self.world.dns_records.get_mut("txt").unwrap().spec;
    txt.content = "second".into();
    txt.ttl = Some(120);
  }

  fn clear(&mut self) {
    self.world.routes.clear();
    self.world.dns_records.clear();
  }
}

fn pair_actions(p: &Planned, action: Action) {
  assert_eq!(p.plan.items.len(), 2);
  assert!(
    p.plan
      .items
      .iter()
      .all(|i| i.layer == Layer::Dns && i.action == action),
    "{:?}",
    p.plan.items
  );
}

#[tokio::test]
async fn create_route_and_txt() {
  let f = Fixture::pair().await;
  let p = f.plan().await.unwrap();
  pair_actions(&p, Action::Create);
  for item in &p.plan.items {
    let after = item.after.as_ref().unwrap();
    assert_eq!(after["ttl"], 300);
    assert_eq!(after["proxied"], false);
  }
  f.apply(&p).await;
  assert_eq!(f.dns.rows().len(), 2);
  assert!(f.dns.rows().values().all(|r| r.record.marker.is_none()));
  assert_eq!(f.owned().await.len(), 2);
}

#[tokio::test]
async fn update_in_place_without_adopt() {
  let mut f = Fixture::pair().await;
  f.sync().await;
  let old = f.dns.rows();
  f.update();
  let p = f.plan().await.unwrap();
  pair_actions(&p, Action::Update);
  f.apply(&p).await;
  let rows = f.dns.rows();
  assert_eq!(rows.len(), 2);
  for (id, r) in rows {
    assert_eq!(old[&id].hostname, r.hostname);
    assert_eq!(r.record.canonical["ttl"], 120);
    assert_eq!(
      r.record.canonical["content"],
      if r.hostname == APP {
        "203.0.113.20"
      } else {
        "second"
      }
    );
  }
  assert_eq!(f.owned().await.len(), 2);
}

#[tokio::test]
async fn delete_owned_records() {
  let mut f = Fixture::pair().await;
  f.sync().await;
  f.clear();
  let p = f.plan().await.unwrap();
  pair_actions(&p, Action::Delete);
  f.apply(&p).await;
  assert!(f.dns.rows().is_empty());
  assert!(f.owned().await.is_empty());
}

#[tokio::test]
async fn no_steps_after_create_and_update() {
  let mut f = Fixture::pair().await;
  f.sync().await;
  f.clean().await;
  f.update();
  f.sync().await;
  f.clean().await;
}

#[tokio::test]
async fn repair_drift_by_remote_id() {
  let f = Fixture::pair().await;
  f.sync().await;
  let id = f
    .owned()
    .await
    .into_iter()
    .find(|r| r.hostname == APP)
    .unwrap()
    .remote_id;
  f.dns.memory().rows.get_mut(&id).unwrap().record.canonical["content"] =
    json!("198.51.100.99");
  let p = f.plan().await.unwrap();
  assert_eq!(p.plan.items.len(), 1);
  let item = &p.plan.items[0];
  assert_eq!(item.action, Action::Update);
  assert_eq!(
    item.before.as_ref().unwrap()["content"],
    "198.51.100.99"
  );
  assert_eq!(item.after.as_ref().unwrap()["content"], "203.0.113.10");
  f.apply(&p).await;
  f.clean().await;
}

#[tokio::test]
async fn preserve_foreign_and_recreated_records() {
  let mut f = Fixture::pair().await;
  f.dns.seed(APP, "ext_1", "A", "203.0.113.77");
  let p = f.plan().await.unwrap();
  assert!(p.plan.items.iter().any(|i| i.action == Action::Adopt
    && i.impacts.contains(&Impact::Overwrite)));
  let before = f.dns.rows();
  assert_eq!(
    f.start(&p, false).await.unwrap_err().code,
    ErrorCode::ConfirmRequired
  );
  assert_eq!(f.dns.rows(), before);
  assert!(f.dns.memory().writes.is_empty());
  f.dns.memory().rows.clear();
  f.dns.seed(TXT, "ext_txt", "TXT", "external");
  f.dns
    .seed("other.fake.test", "ext_other", "A", "203.0.113.33");
  let external = f.dns.rows();
  f.sync().await;
  f.update();
  f.sync().await;
  f.clear();
  f.sync().await;
  assert_eq!(f.dns.rows(), external);

  f.route(APP, "web");
  f.sync().await;
  let old = f.owned().await.remove(0);
  f.dns.memory().rows.remove(&old.remote_id);
  f.dns.seed(APP, "user_new", "A", "203.0.113.9");
  let before = f.dns.rows();
  f.clear();
  f.sync().await;
  assert_eq!(f.dns.rows(), before);
  assert!(f.owned().await.is_empty());
}

#[tokio::test]
async fn retry_only_failed_writes() {
  for fail in ["a", "b"] {
    let mut f = Fixture::new("fake.test").await;
    f.route("a.fake.test", "web");
    if fail == "b" {
      f.route("b.fake.test", "web");
    }
    f.dns.memory().fail_once = Some(format!("{fail}.fake.test"));
    let failed =
      f.start(&f.plan().await.unwrap(), true).await.unwrap();
    assert_eq!(failed.status, RunStatus::Failed);
    let err =
      failed.steps.iter().find_map(|s| s.error.as_ref()).unwrap();
    assert!(err.message.contains("Timeout"), "{err}");
    assert!(!err.to_string().contains("Cloudflare"));
    let owned = f.owned().await;
    if fail == "b" {
      assert_eq!(owned.len(), 1);
      assert_eq!(owned[0].hostname, "a.fake.test");
    } else {
      assert!(owned.is_empty());
    }
    let auth = crate::security_receipt::tests::auth(false);
    let retry = apply::retry_run(
      f.state.clone(),
      &auth,
      &failed.run_id,
      "测试".into(),
    )
    .await
    .unwrap();
    let run = f.wait(&retry.run_id).await;
    assert_eq!(run.status, RunStatus::Succeeded, "{:?}", run.steps);
    assert_eq!(run.steps.len(), 1);
    assert_eq!(f.dns.rows().len(), f.world.routes.len());
    assert_eq!(f.owned().await.len(), f.world.routes.len());
    assert_eq!(
      f.dns
        .memory()
        .writes
        .iter()
        .filter(|h| *h == "a.fake.test")
        .count(),
      if fail == "b" { 1 } else { 2 }
    );
    f.clean().await;
  }
}

async fn rejected(f: &Fixture, why: &str) {
  let e = f.plan().await.err().expect("应在计划阶段拒绝");
  assert_eq!(e.code, ErrorCode::InvalidInput, "{e}");
  assert!(e.message.contains(why), "{e}");
  assert!(f.dns.memory().writes.is_empty());
}

#[tokio::test]
async fn reject_unsupported_features_before_writes() {
  for (host, ready) in
    [("t1.fake.test", false), ("t2.fake.test", true)]
  {
    let mut f = Fixture::new("fake.test").await;
    f.tunnel("fake", host, ready).await;
    rejected(&f, "不支持代理").await;
  }
  let mut f = Fixture::new("fake.test").await;
  f.record("proxy",json!({"hostname":APP,"type":"A","content":"203.0.113.10","proxied":true}));
  rejected(&f, "不支持代理").await;
  f.clear();
  f.record("root",json!({"hostname":"fake.test","type":"CNAME","content":"to.example.test"}));
  rejected(&f, "不支持根域名").await;
  f.clear();
  f.route(APP, "web");
  f.world.routes.get_mut(APP).unwrap().spec.dns_ttl = Some(1);
  rejected(&f, "不支持自动 TTL").await;
  f.clear();
  f.route("*.fake.test", "web");
  rejected(&f, "不支持 ACME").await;
}

#[tokio::test]
async fn isolate_cloudflare_and_basic_dns() {
  let mut f = Fixture::new("fake.example.test").await;
  let cf = FakeDnsProvider::new(
    "cf.example.test",
    wharf_providers::DnsCapabilities::CLOUDFLARE,
  );
  f.account("cf", "cloudflare", cf.clone()).await;
  let (a, b, t) = (
    "a.cf.example.test",
    "b.fake.example.test",
    "t.cf.example.test",
  );
  f.route(a, "web");
  f.route(b, "web");
  f.tunnel("cf", t, true).await;
  f.record("txt",json!({"hostname":"txt.fake.example.test","type":"TXT","content":"v1"}));
  f.sync().await;
  f.clean().await;
  let cloud = cf.rows();
  assert_eq!(cloud.len(), 2);
  for row in cloud.values() {
    assert_eq!(row.record.canonical["ttl"], 1);
    assert_eq!(row.record.canonical["proxied"], row.hostname == t);
    assert_eq!(
      row.record.marker,
      Some(format!("wharf:rt_{}", row.hostname))
    );
  }
  assert_eq!(f.dns.rows().len(), 2);
  assert!(
    f.dns.rows().values().all(|r| r.record.marker.is_none()
      && r.record.canonical["ttl"] == 300)
  );
  let writes = cf.memory().writes.len();
  f.world.routes.get_mut(b).unwrap().spec.dns_ttl = Some(180);
  f.sync().await;
  f.world.routes.remove(b);
  f.sync().await;
  assert_eq!(cf.memory().writes.len(), writes);
  assert_eq!(cf.rows(), cloud);
  let basic = f.dns.rows();
  let writes = f.dns.memory().writes.len();
  f.world.routes.get_mut(a).unwrap().spec.dns_ttl = Some(120);
  f.sync().await;
  assert_eq!(f.dns.memory().writes.len(), writes);
  assert_eq!(f.dns.rows(), basic);
  f.clean().await;
}

#[tokio::test]
async fn reject_foreign_record_after_plan() {
  let mut f = Fixture::new("fake.test").await;
  f.route(APP, "web");
  f.dns.seed(APP, "ext_1", "A", "203.0.113.11");
  let p = f.plan().await.unwrap();
  assert_eq!(p.plan.items[0].action, Action::Adopt);
  f.dns.seed(APP, "late", "A", "203.0.113.12");
  let before = f.dns.rows();
  let run = f.start(&p, true).await.unwrap();
  assert_eq!(run.status, RunStatus::Failed);
  assert_eq!(
    run.steps[0].error.as_ref().unwrap().code,
    ErrorCode::PlanStale
  );
  assert!(f.dns.memory().writes.is_empty());
  assert_eq!(f.dns.rows(), before);
  f.dns.memory().rows.remove("late");
  f.sync().await;
  assert_eq!(f.owned().await[0].remote_id, "ext_1");

  f.clear();
  let p = f.plan().await.unwrap();
  f.dns.seed(APP, "late", "A", "203.0.113.12");
  let before = f.dns.rows();
  let writes = f.dns.memory().writes.len();
  assert_eq!(
    f.start(&p, true).await.unwrap().status,
    RunStatus::Failed
  );
  assert_eq!(f.dns.memory().writes.len(), writes);
  assert_eq!(f.dns.rows(), before);
  assert_eq!(f.owned().await.len(), 1);
}
