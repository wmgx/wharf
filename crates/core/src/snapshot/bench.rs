//! 单独运行 cargo test --release -p wharf-core bench_snapshot_load_online_scale -- --ignored --nocapture
use std::{
  collections::BTreeMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Instant,
};

use rusqlite::{
  Connection,
  hooks::{AuthAction, AuthContext, Authorization},
  params,
};
use serde_json::json;
use wharf_api_types::{
  ApiError,
  agent::{AgentReport, HostTraffic, Metrics, ProjectMetrics},
};

use super::load_inner;
use crate::{
  auth::new_token,
  db::{self, Db, sql_err},
};

// load_inner 在阻塞线程里工作，只跨线程累加耗时，不保存快照。
pub(crate) struct Counter(AtomicU64);
pub(crate) static LOCK: Counter = Counter::new();
pub(crate) static SQL: Counter = Counter::new();
pub(crate) static DECRYPT: Counter = Counter::new();
pub(crate) static WORLD: Counter = Counter::new();

impl Counter {
  const fn new() -> Self {
    Self(AtomicU64::new(0))
  }

  pub(crate) fn start(&self) -> impl Drop {
    struct Span<'a>(&'a AtomicU64, Instant);
    impl Drop for Span<'_> {
      fn drop(&mut self) {
        self.0.fetch_add(
          self.1.elapsed().as_nanos() as u64,
          Ordering::Relaxed,
        );
      }
    }
    Span(&self.0, Instant::now())
  }

  fn take_ms(&self) -> f64 {
    self.0.swap(0, Ordering::Relaxed) as f64 / 1e6
  }
}

fn report(server: &str) -> String {
  let mut metrics = Metrics::default();
  for i in 1..=7 {
    metrics.projects.insert(
      format!("app{i}"),
      ProjectMetrics {
        cpu: 2.5,
        mem: 134217728,
        containers: Some(2),
        net_rx: 2048,
        net_tx: 4096,
        ..Default::default()
      },
    );
  }
  for i in 1..=29 {
    metrics.hosts.insert(
      format!("app{i}.example.test"),
      HostTraffic {
        reqs: 100,
        secs: 30.,
        p50_ms: 15.,
        p95_ms: 42.,
        c2xx: Some(100),
        bytes_out: Some(65536),
        ..Default::default()
      },
    );
  }
  let report = AgentReport {
    hostname: server.into(),
    version: "0.1.0".into(),
    os: "linux".into(),
    arch: "x86_64".into(),
    data_dir: "/srv/wharf".into(),
    metrics: Some(Box::new(metrics)),
    ..Default::default()
  };
  let data = serde_json::to_string(&report).unwrap();
  assert!((3800..=4400).contains(&data.len()));
  data
}

fn seed(
  c: &mut Connection,
  key: &db::CredentialsKey,
) -> Result<(), ApiError> {
  let mode: String = c
    .pragma_query_value(None, "journal_mode", |r| r.get(0))
    .map_err(sql_err)?;
  assert_eq!(mode, "wal");
  let tx = c.transaction().map_err(sql_err)?;
  let resource = |kind: &str, name: &str, spec, meta| {
    db::apply_write(
      &tx,
      &db::Write::Upsert {
        kind: kind.into(),
        name: name.into(),
        spec,
        meta,
      },
    )
  };
  let now = db::now_ms();
  for i in 1..=6 {
    let server = format!("s{i}");
    resource(
      "server",
      &server,
      json!({"public_ip":format!("203.0.113.{i}")}),
      json!({}),
    )?;
    tx.execute("INSERT INTO agents(server, report, last_seen) VALUES (?1, ?2, ?3)",
      params![server, report(&server), now]).map_err(sql_err)?;
    key.put_account(
      &tx,
      &db::AccountRow {
        name: format!("dns{i}"),
        kind: "cloudflare".into(),
        token: new_token(),
        zones: vec!["example.test".into()],
        warnings: vec![],
        updated_at: now,
      },
    )?;
    tx.execute("INSERT INTO registry_creds(host, username, secret_name, created_at, updated_at)
       VALUES (?1, 'reader', ?2, ?3, ?3)", params![format!("registry{i}.example.test"), format!("KEY{i}"), now]).map_err(sql_err)?;
  }
  for i in 1..=4 {
    resource(
      "gateway",
      &format!("gw{i}"),
      json!({"kind":"caddy", "server":format!("s{i}")}),
      json!({}),
    )?;
  }
  for i in 1..=40 {
    let name = format!("app{i}");
    let server = format!("s{}", (i - 1) % 6 + 1);
    let port = 20000 + i;
    let compose = format!(
      "services:\n  web:\n    image: nginx:1\n    ports: ['127.0.0.1:{port}:80']\n    environment:\n      MODE: production\n    volumes: ['/srv/{name}/data:/data']\n"
    );
    let mut spec = json!({
      "server": server, "source":{"compose":{"content":compose}},
      "container":"web", "ports":[{"name":"http","host":port}],
      "env":{"APP_KEY":format!("[[KEY{i}]]")},
      "volumes":[{"name":"data","target":"/data"}]
    });
    if i <= 10 {
      spec["heartbeat"] =
        json!({"every_mins":5, "token":new_token()});
      spec["env"]["APP_PASSWORD"] =
        json!(format!("[[account.user{i}.password]]"));
    }
    resource(
      "service",
      &name,
      spec.clone(),
      json!({"instance_id":name, "host_ports":{"http":port}}),
    )?;
    tx.execute("INSERT INTO deployments(service, server, run_id, hash, compose, images, created_at, spec, instance_id)
      VALUES (?1, ?2, 'run', 'hash', ?3, '[{\"image\":\"nginx:1\"}]', ?4, ?5, ?1)",
      params![name,server,compose,now,spec.to_string()]).map_err(sql_err)?;
    tx.execute(
      "INSERT INTO service_ops(service, action, run_id, status, at)
      VALUES (?1, '部署', 'run', 'succeeded', ?2)",
      params![name, now],
    )
    .map_err(sql_err)?;
  }
  for i in 1..=50 {
    let host = format!("app{i}.example.test");
    let id = format!("route{i}");
    resource(
      "route",
      &host,
      json!({
        "hostname":host,"service":format!("app{}", (i-1)%40+1),
        "gateway":format!("gw{}",(i-1)%4+1), "port":"http"
      }),
      json!({"id":id}),
    )?;
    tx.execute("INSERT INTO owned_records(route_id, hostname, account, scope, remote_id, created_at)
      VALUES (?1, ?2, 'dns1', 'example.test', ?1, ?3)", params![id,host,now]).map_err(sql_err)?;
    if i <= 10 {
      let user = format!("user{i}");
      key.put_app_account(
        &tx,
        &user,
        &user,
        &new_token(),
        None,
        now,
      )?;
      crate::app_accounts::set_default_link(&tx, &host, &user)?;
    }
  }
  for i in 1..=60 {
    let name = format!("KEY{i}");
    key.put_secret(&tx, &name, &new_token(), now, false)?;
    if i <= 10 {
      key.rotate_secret_in(
        &tx,
        &name,
        &new_token(),
        now,
        Some(now + 86400000),
        false,
      )?;
    }
    if (11..=20).contains(&i) {
      tx.execute("INSERT INTO secret_allowed_services(secret, service) VALUES (?1, ?2)",
        params![name,format!("app{i}")]).map_err(sql_err)?;
    }
  }
  for i in 1..=20 {
    let task = json!({"server":"s1","kind":"ping","schedule":"*/5 * * * *","token":new_token()});
    tx.execute("INSERT INTO tasks(name, spec, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)",
      params![format!("task{i}"),task.to_string(),now]).map_err(sql_err)?;
  }
  for i in 1..=10 {
    let cache = json!({"target":format!("dns1/worker/app{i}"),"live":{"exists":true,"checked_at":db::to_time(now)}});
    db::put_edge_cache(
      &tx,
      &format!("app:app{i}"),
      &cache.to_string(),
    )?;
  }
  assert_eq!(crate::tasks::load_rows(&tx)?.len(), 20);
  tx.commit().map_err(sql_err)
}

// 在预热时按每条查询只出现一次的列计数，正式计时前移除钩子。
async fn verify(db: &Db) {
  let counts = Arc::new(Mutex::new(BTreeMap::new()));
  let reads = counts.clone();
  db.call(move |c| {
    c.authorizer(Some(move |ctx: AuthContext<'_>| {
      if let AuthAction::Read {
        table_name,
        column_name,
      } = ctx.action
        && matches!(
          (table_name, column_name),
          ("app_accounts", "name")
            | ("app_account_domains", "account")
            | ("secret_allowed_services", "secret")
            | ("resource_notes", "note")
            | ("settings", "value")
            | ("secrets", "name")
            | ("resources", "meta")
            | ("deployments", "server" | "hash")
        )
      {
        *reads
          .lock()
          .unwrap()
          .entry(table_name.to_owned())
          .or_insert(0) += 1;
      }
      Authorization::Allow
    }));
    Ok(())
  })
  .await
  .unwrap();
  let snap = load_inner(db).await.unwrap();
  db.call(|c| {
    c.authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    Ok(())
  })
  .await
  .unwrap();
  println!("reads={:?}", counts.lock().unwrap());
  assert_eq!(snap.world.servers.len(), 6);
  assert_eq!(
    snap.agents.iter().filter(|a| a.report.is_some()).count(),
    6
  );
  assert_eq!(snap.world.services.len(), 40);
  assert_eq!(snap.applied.len(), 40);
  assert_eq!(snap.ops.len(), 40);
  assert_eq!(snap.heartbeats.len(), 10);
  assert_eq!(snap.world.gateways.len(), 4);
  assert_eq!(snap.world.routes.len(), 50);
  assert_eq!(snap.owned.len(), 50);
  assert_eq!(snap.secrets.len(), 60);
  assert_eq!(snap.accounts.len(), 6);
  assert_eq!(snap.app_account_names.len(), 10);
  assert_eq!(snap.account_links.len(), 10);
  assert_eq!(snap.service_values.len(), 70);
  assert_eq!(snap.secret_restrictions.len(), 10);
  assert_eq!(snap.registry_creds.len(), 6);
  assert_eq!(snap.edge_cache.len(), 10);
}

#[tokio::test]
#[ignore = "单独在 release 模式下运行"]
async fn bench_snapshot_load_online_scale() {
  let dir = tempfile::tempdir().unwrap();
  let db = Db::open(&dir.path().join("bench.db")).unwrap();
  db.call_credentials(seed).await.unwrap();
  verify(&db).await;
  for _ in 0..10 {
    load_inner(&db).await.unwrap();
  }
  for counter in [&LOCK, &SQL, &DECRYPT, &WORLD] {
    counter.take_ms();
  }

  let mut samples = Vec::with_capacity(200);
  for _ in 0..200 {
    let start = Instant::now();
    let snap = load_inner(&db).await.unwrap();
    samples.push(start.elapsed().as_secs_f64() * 1000.);
    drop(snap);
  }
  samples.sort_unstable_by(f64::total_cmp);
  let total: f64 = samples.iter().sum();
  let lock = LOCK.take_ms();
  let decrypt = DECRYPT.take_ms();
  // SQL 包括取行和结果解码，扣除读取期间嵌套的凭据解密。
  let sql = SQL.take_ms() - decrypt;
  let world = WORLD.take_ms();
  let other = total - sql - decrypt - world;
  let pct = |ms: f64| ms * 100. / total;
  println!(
    "n=200 total_ms={total:.4} p50_ms={:.4} p95_ms={:.4} p99_ms={:.4} lock_ms_per_load={:.6} sql={:.2}% decrypt={:.2}% world={:.2}% other={:.2}%",
    samples[99],
    samples[189],
    samples[197],
    lock / 200.,
    pct(sql),
    pct(decrypt),
    pct(world),
    pct(other)
  );
}
