use super::*;

#[derive(Default)]
struct DnsMock(Mutex<Vec<String>>);

impl wharf_providers::DnsProvider for DnsMock {
  fn capabilities(&self) -> wharf_providers::DnsCapabilities {
    wharf_providers::DnsCapabilities::CLOUDFLARE
  }

  fn validate(
    &self,
    _: &str,
    _: &wharf_providers::DnsRecordSpec,
  ) -> Result<(), wharf_providers::ProviderError> {
    unreachable!()
  }

  fn list<'a>(
    &'a self,
    _: &'a str,
  ) -> wharf_providers::BoxFut<'a, Vec<RemoteRecord>> {
    unreachable!()
  }

  fn upsert<'a>(
    &'a self,
    _: &'a str,
    want: &'a wharf_providers::DnsRecordSpec,
    _: &'a Owner,
    existing: Option<&'a RemoteRecord>,
  ) -> wharf_providers::BoxFut<'a, RemoteRecord> {
    Box::pin(async move {
      let mut calls = lock(&self.0);
      if want.record_type.as_str() == "CNAME"
        && (existing.is_some() || calls.len() != 2)
      {
        return Err(wharf_providers::ProviderError::invalid(
          "记录类型冲突",
        ));
      }
      calls.push(existing.map_or_else(
        || "新建".into(),
        |r| format!("更新 {}", r.remote_id),
      ));
      Ok(RemoteRecord {
        scope: "zone".into(),
        remote_id: existing
          .map_or_else(|| "R3".into(), |r| r.remote_id.clone()),
        canonical: want.canonical(),
        marker: None,
      })
    })
  }

  fn delete<'a>(
    &'a self,
    _: &'a str,
    id: &'a str,
    _: Option<&'a Owner>,
  ) -> wharf_providers::BoxFut<'a, ()> {
    Box::pin(async move {
      lock(&self.0).push(format!("删除 {id}"));
      Ok(())
    })
  }
}

#[tokio::test]
async fn dns_replaces_record_types_before_creating_cname() {
  use wharf_providers::{DnsRecordSpec, DnsRecordType};
  let state = crate::rules::tests::test_state();
  let entry = |id: &str, kind: &str| RemoteRef {
    scope: "zone".into(),
    remote_id: id.into(),
    record_type: Some(kind.into()),
  };
  let host = "a.example.com";
  for (ty, extra, expect, remaining) in [
    (
      DnsRecordType::CNAME,
      "AAAA",
      ["删除 R2", "删除 R1", "新建"].as_slice(),
      "R3",
    ),
    (
      DnsRecordType::A,
      "A",
      ["更新 R1", "删除 R2"].as_slice(),
      "R1",
    ),
  ] {
    let provider = DnsMock::default();
    let owner = Owner {
      id: "rt_new".into(),
    };
    for id in ["R1", "R2"] {
      add_owned(&state, "rt_old", host, "cf", "zone", id)
        .await
        .unwrap();
    }
    let spec = DnsRecordSpec {
      record_type: ty,
      content: if ty == DnsRecordType::CNAME {
        "target.example.com"
      } else {
        "203.0.113.1"
      }
      .into(),
      ttl: 1,
      proxied: ty == DnsRecordType::CNAME,
      priority: None,
      weight: None,
      port: None,
    };
    upsert_dns(
      &state,
      &provider,
      WriteGuard {
        hostname: host,
        account: "cf",
        kind: "cloudflare",
        run_id: "",
      },
      &owner,
      &spec,
      (Some(&entry("R1", "A")), &[entry("R2", extra)]),
      &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(lock(&provider.0).as_slice(), expect);
    state
      .db
      .call(move |c| {
        let owned = db::owned_records(c)?;
        assert!(owned.iter().any(
          |r| r.remote_id == remaining && r.route_id == "rt_new"
        ));
        assert!(
          !owned
            .iter()
            .any(|r| r.remote_id == "R2" || r.route_id == "rt_old")
        );
        Ok(())
      })
      .await
      .unwrap();
  }
}

#[tokio::test]
async fn dns_writes_a_before_removing_aaaa() {
  use wharf_providers::{DnsRecordSpec, DnsRecordType};
  let state = crate::rules::tests::test_state();
  let want = DnsRecordSpec {
    record_type: DnsRecordType::A,
    content: "203.0.113.10".into(),
    ttl: 60,
    proxied: false,
    priority: None,
    weight: None,
    port: None,
  };
  let records = [
    RemoteRef {
      scope: "zone".into(),
      remote_id: "R1".into(),
      record_type: Some("AAAA".into()),
    },
    RemoteRef {
      scope: "zone".into(),
      remote_id: "R2".into(),
      record_type: Some("A".into()),
    },
  ];
  let owner = Owner {
    id: "rt_fixture".into(),
  };
  for (existing, extra, expected) in [
    (&records[0], &records[..0], ["新建", "删除 R1"]),
    (&records[1], &records[..1], ["更新 R2", "删除 R1"]),
  ] {
    let provider = DnsMock::default();
    upsert_dns(
      &state,
      &provider,
      WriteGuard {
        hostname: "a.example.com",
        account: "cf",
        kind: "cloudflare",
        run_id: "",
      },
      &owner,
      &want,
      (Some(existing), extra),
      &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(lock(&provider.0).as_slice(), expected);
  }
}

#[tokio::test]
async fn offline_gateway_deletes_remote_tunnel_and_defers_connector()
{
  let state = crate::migrate::tests::seed_service(false).await;
  state.db.call(|c| {
      c.execute("INSERT INTO tunnels VALUES ('edge','cf','scope','t1','hash',0)", []).map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  let mut destroyed = false;
  gateway_down(
    &state,
    &snap,
    "r1",
    ("s1", "edge", false),
    &(Arc::new(|_| {}) as ProgressFn),
    &CancellationToken::new(),
    async {
      destroyed = true;
      state
        .db
        .call(|c| {
          c.execute("DELETE FROM tunnels WHERE gateway='edge'", [])
            .map_err(sql_err)?;
          Ok(())
        })
        .await
    },
  )
  .await
  .unwrap();
  assert!(destroyed);
  let snap = snapshot::load(&state.db).await.unwrap();
  assert!(snap.tunnels.is_empty());
  let pending = &snap.pending.gateway_downs[0];
  assert_eq!(
    (&*pending.gateway, &*pending.server, pending.keep_tunnel),
    ("edge", "s1", true)
  );
}

#[tokio::test]
async fn dns_502_skips_removing_old_site_and_explicit_skip_reaches_provider()
 {
  let state = crate::rules::tests::test_state();
  let mut world = crate::world::World::default();
  world.servers.insert(
    "s2".into(),
    crate::world::ServerRow {
      settings: serde_json::from_str(
        r#"{"public_ip":"203.0.113.2"}"#,
      )
      .unwrap(),
      version: 1,
    },
  );
  world.gateways.insert(
    "gw2".into(),
    crate::world::GatewayRow {
      spec: serde_json::from_str(r#"{"kind":"caddy","server":"s2"}"#)
        .unwrap(),
      version: 1,
    },
  );
  world.routes.insert("a.example.test".into(), crate::world::RouteRow {
      spec: serde_json::from_str(r#"{"hostname":"a.example.test","upstream":"100.64.0.2:80","gateway":"gw2"}"#).unwrap(),
      id: "rt_verify".into(),
      version: 1,
    });
  let writes = world.writes_from(&crate::world::World::default());
  state
    .db
    .call(move |c| {
      for write in writes {
        db::apply_write(c, &write)?;
      }
      Ok(())
    })
    .await
    .unwrap();
  state.hub.mock_agent("s2", false, |op| Ok(match op {
      AgentOp::ProjectStatus { .. } => serde_json::json!([{
        "project":"wharf-gw-gw2","containers":[{"name":"gw2-1","service":"caddy","state":"running"}]
      }]),
      AgentOp::GatewayProbe(_) => serde_json::json!({
        "ok":false,"stage":"gateway_http_bad","status":502,"detail":"HTTP 502"
      }),
      _ => panic!("不应同步旧网关"),
    }));
  state.hub.enable_mock_failover_features("s2");
  let dns: Step = serde_json::from_value(serde_json::json!({
      "kind":"dns_upsert","hostname":"a.example.test","account":"fixture",
      "expected_gateway":"gw2","verify_target":true,
      "spec":{"record_type":"A","content":"203.0.113.2","proxied":false},
      "existing":null,"extra":[]
    })).unwrap();
  let steps: Vec<StepPlan> = [
    dns.clone(),
    Step::GatewaySync {
      gateway: "gw1".into(),
      after_dns: true,
      expect: None,
      stale_acme_domains: vec![],
    },
  ]
  .into_iter()
  .map(|step| StepPlan {
    step,
    title: "切入口".into(),
    items: vec![],
  })
  .collect();
  let run = Arc::new(Mutex::new(Run {
    run_id: "r-verify".into(),
    plan_id: String::new(),
    actor: None,
    retry_of: None,
    status: RunStatus::Running,
    started_at: Utc::now(),
    finished_at: None,
    steps: steps.iter().map(pending_run_step).collect(),
  }));
  let guard = state
    .locks
    .acquire(LockSpec::apply([]), "测试写入 DNS")
    .unwrap();
  let cancel = CancellationToken::new();
  execute(
    state.clone(),
    run.clone(),
    steps,
    (0, false, None, None),
    None,
    cancel.clone(),
    (guard, vec![]),
  )
  .await;
  {
    let run = lock(&run);
    let error = run.steps[0].error.as_ref().unwrap();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(error.message.contains("HTTP 502"));
    assert_eq!(run.steps[1].status, StepStatus::Skipped);
  }
  let error = run_step_with_dns(
    &state,
    "r-skip",
    &dns,
    Arc::new(|_| {}),
    &cancel,
    (Some(false), None, false),
  )
  .await
  .unwrap_err();
  // 未配置测试厂商，进入查账号这一步即证明预验已被跳过。
  assert_eq!(error.code, ErrorCode::PlanStale);
  assert!(error.message.contains("账号"));
}

#[tokio::test]
async fn independent_dns_batch_keeps_running_after_stale_step() {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |op| {
    assert!(matches!(op, AgentOp::EnsureDirs { .. }));
    Ok(serde_json::Value::Null)
  });
  let dns: Step = serde_json::from_value(serde_json::json!({
      "kind":"dns_upsert","hostname":"a.example.com","account":"cf",
      "expected_gateway":"edge","spec":{"record_type":"A","content":"203.0.113.1","proxied":false},
      "existing":null,"extra":[]
    })).unwrap();
  let steps = [
    dns,
    Step::EnsureDirs {
      server: "s1".into(),
      dirs: vec![],
      after_sync: false,
    },
  ]
  .into_iter()
  .map(|step| StepPlan {
    step,
    items: vec![],
    title: "测试".into(),
  })
  .collect();
  let guard = state
    .locks
    .acquire(LockSpec::apply([]), "主备切换测试")
    .unwrap();
  let (_, results, _) =
    run_batch_sync(state, steps, guard, None).await.unwrap();
  assert_eq!(
    results[0].error.as_ref().unwrap().code,
    ErrorCode::PlanStale
  );
  assert_eq!(results[1].status, StepStatus::Done);
}
