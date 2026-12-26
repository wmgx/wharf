use std::{collections::BTreeMap, net::IpAddr};

use wharf_api_types::view::{AllowLeaseTargetKind, IpBanScopeKind};

use super::*;
use crate::db::Db;

#[test]
fn ban_and_allow_me_lifecycle_and_fail_closed() {
  let db = Db::memory();
  let rt = tokio::runtime::Runtime::new().unwrap();
  rt.block_on(async {
    // 1. 封禁防自锁校验：拒绝 /0、回环和未带 force 的调用方 IP。
    let mut protection =
      crate::auto_ban::ProtectionContext::default();
    protection
      .server_public_ips
      .insert("203.0.113.8".parse().unwrap(), "s1".into());
    let blocked =
      parse_ban_cidr("203.0.113.0/24", None, &protection, false)
        .unwrap_err();
    assert!(blocked.message.contains("受管服务器 s1"));
    protection.server_public_ips.clear();
    let caller: IpAddr = "203.0.113.9".parse().unwrap();
    assert!(
      parse_ban_cidr("0.0.0.0/0", Some(caller), &protection, true)
        .is_err()
    );
    assert!(
      parse_ban_cidr("127.0.0.1/32", Some(caller), &protection, true)
        .is_err()
    );
    assert!(
      parse_ban_cidr(
        "203.0.113.0/24",
        Some(caller),
        &protection,
        false
      )
      .is_err()
    );
    assert_eq!(
      parse_ban_cidr(
        "203.0.113.0/24",
        Some(caller),
        &protection,
        true
      )
      .unwrap(),
      "203.0.113.0/24"
    );

    // 2. DB 写入、冲突续期与到期自动回收。
    let t0 = 1_700_000_000_000_i64;
    let (ban1, ban2, lease1) = db
      .call(move |c| {
        let b1 = upsert_ban_row(
          c,
          BanWrite {
            cidr: "198.51.100.7/32",
            scope_kind: IpBanScopeKind::Global,
            scope_target: "",
            reason: "scan",
            actor: "admin",
            now: t0,
            expires_at: Some(t0 + 60_000),
            ttl_secs: Some(60),
          },
        )?;
        let b2 = upsert_ban_row(
          c,
          BanWrite {
            cidr: "198.51.100.7/32",
            scope_kind: IpBanScopeKind::Global,
            scope_target: "",
            reason: "repeat scan",
            actor: "admin",
            now: t0 + 1_000,
            expires_at: Some(t0 + 120_000),
            ttl_secs: Some(120),
          },
        )?;
        let l1 = upsert_lease_row(
          c,
          LeaseWrite {
            cidr: "203.0.113.9/32",
            target_kind: AllowLeaseTargetKind::Route,
            target_key: "admin.example.test",
            actor: "admin",
            note: "hotel",
            now: t0,
            expires_at: t0 + 30_000,
            ttl_secs: Some(30),
          },
        )?;
        let l2 = upsert_lease_row(
          c,
          LeaseWrite {
            cidr: "203.0.113.10/32",
            target_kind: AllowLeaseTargetKind::Layer4,
            target_key: "edge:udp/5432",
            actor: "admin",
            note: "db",
            now: t0,
            expires_at: t0 + 300_000,
            ttl_secs: Some(300),
          },
        )?;
        assert_eq!(l2.target_key, "edge:udp/5432");
        Ok((b1, b2, l1))
      })
      .await
      .unwrap();
    assert_eq!(ban1.id, ban2.id, "重复封禁同一网段和范围应原地续期");
    assert_eq!(lease1.cidr, "203.0.113.9/32");

    // 过期前快照应能匹配到封禁与放行租约。
    let snap = db
      .call(move |c| load_snapshot_from_conn(c, t0 + 10_000))
      .await
      .unwrap();
    assert_eq!(
      snap.banned_for_route("edge", "admin.example.test"),
      vec!["198.51.100.7/32"]
    );
    assert_eq!(
      snap.leases_for_route("admin.example.test"),
      vec!["203.0.113.9/32"]
    );
    assert_eq!(
      snap.leases_for_layer4("edge", true, 5432),
      vec!["203.0.113.10/32"]
    );

    // 过期回收应删除到期行并保留未过期行。
    let reaped = db
      .call(move |c| reap_expired_rows(c, t0 + 150_000))
      .await
      .unwrap();
    assert_eq!(reaped.bans.len(), 1);
    assert_eq!(reaped.leases.len(), 1);
    let after = db
      .call(move |c| load_snapshot_from_conn(c, t0 + 150_000))
      .await
      .unwrap();
    assert!(after.bans.is_empty());
    assert_eq!(after.leases.len(), 1);
    assert_eq!(after.leases[0].target_key, "edge:udp/5432");
  });

  // 3. @server:<机> 动态解析与无 IP 时 fail-closed（返回空列表）。
  let configured = vec!["@server:home".to_string()];
  let empty_ips = BTreeMap::new();
  assert!(resolve_allow_ips(&configured, &empty_ips, &[]).is_empty());

  let home_ips = BTreeMap::from([(
    "home".to_string(),
    "198.51.100.42".to_string(),
  )]);
  assert_eq!(
    resolve_allow_ips(
      &configured,
      &home_ips,
      &["203.0.113.9/32".to_string()],
    ),
    vec!["198.51.100.42/32", "203.0.113.9/32"]
  );

  // 4. 四层目标键解析。
  assert_eq!(
    parse_layer4_key("edge:5432").unwrap(),
    ("edge".into(), false, 5432)
  );
  assert_eq!(
    parse_layer4_key("edge:udp/51820").unwrap(),
    ("edge".into(), true, 51820)
  );
  assert!(parse_layer4_key("edge:0").is_err());
}

#[test]
fn soft_disable_re_enable_and_purge_lifecycle() {
  let db = Db::memory();
  let rt = tokio::runtime::Runtime::new().unwrap();
  rt.block_on(async {
    let t0 = 1_700_000_000_000_i64;
    let (ban_timed, ban_perm, lease) = db
      .call(move |c| {
        let bt = upsert_ban_row(
          c,
          BanWrite {
            cidr: "198.51.100.21/32",
            scope_kind: IpBanScopeKind::Global,
            scope_target: "",
            reason: "probe",
            actor: "auto:401",
            now: t0,
            expires_at: Some(t0 + 3_600_000),
            ttl_secs: Some(3600),
          },
        )?;
        let bp = upsert_ban_row(
          c,
          BanWrite {
            cidr: "198.51.100.22/32",
            scope_kind: IpBanScopeKind::Route,
            scope_target: "app.example.test",
            reason: "manual",
            actor: "admin",
            now: t0,
            expires_at: None,
            ttl_secs: None,
          },
        )?;
        let l = upsert_lease_row(
          c,
          LeaseWrite {
            cidr: "203.0.113.15/32",
            target_kind: AllowLeaseTargetKind::Route,
            target_key: "app.example.test",
            actor: "admin",
            note: "office",
            now: t0,
            expires_at: t0 + 1_800_000,
            ttl_secs: Some(1800),
          },
        )?;
        Ok((bt, bp, l))
      })
      .await
      .unwrap();

    // 软停用后不进入 Caddy 快照，且过期清理不会删掉已停用记录
    let bt_id = ban_timed.id.clone();
    let bp_id = ban_perm.id.clone();
    let l_id = lease.id.clone();
    db.call(move |c| {
      disable_ban_row(c, &bt_id, t0 + 10_000)?;
      disable_ban_row(c, &bp_id, t0 + 10_000)?;
      disable_lease_row(c, &l_id, t0 + 10_000)?;
      let snap = load_snapshot_from_conn(c, t0 + 20_000)?;
      assert!(snap.bans.is_empty());
      assert!(snap.leases.is_empty());
      let reaped = reap_expired_rows(c, t0 + 10_000_000)?;
      assert!(reaped.bans.is_empty());
      assert!(reaped.leases.is_empty());
      let active_auto: i64 = c
        .query_row(
          "SELECT COUNT(*) FROM ip_bans WHERE disabled_at IS NULL AND actor LIKE 'auto:%'",
          [],
          |r| r.get(0),
        )
        .unwrap();
      assert_eq!(active_auto, 0);
      Ok(())
    })
    .await
    .unwrap();

    // 按原时长重新启用
    let t_re = t0 + 20_000_000;
    let bt_id = ban_timed.id.clone();
    let bp_id = ban_perm.id.clone();
    let l_id = lease.id.clone();
    db.call(move |c| {
      let bt = enable_ban_row(c, &bt_id, t_re)?;
      assert!(!bt.disabled);
      assert_eq!(bt.ttl_secs, Some(3600));
      assert_eq!(bt.expires_at, Some(t_re + 3_600_000));

      let bp = enable_ban_row(c, &bp_id, t_re)?;
      assert!(!bp.disabled);
      assert_eq!(bp.ttl_secs, None);
      assert_eq!(bp.expires_at, None);

      let l = enable_lease_row(c, &l_id, t_re)?;
      assert!(!l.disabled);
      assert_eq!(l.ttl_secs, Some(1800));
      assert_eq!(l.expires_at, t_re + 1_800_000);

      let snap = load_snapshot_from_conn(c, t_re + 1_000)?;
      assert_eq!(snap.bans.len(), 2);
      assert_eq!(snap.leases.len(), 1);

      // purge 彻底删除
      purge_ban_row(c, &bt_id)?;
      purge_lease_row(c, &l_id)?;
      assert!(enable_ban_row(c, &bt_id, t_re).is_err());
      assert!(enable_lease_row(c, &l_id, t_re).is_err());
      Ok(())
    })
    .await
    .unwrap();
  });
}

#[tokio::test]
async fn dropped_delete_finishes_gateway_sync_and_audit() {
  use serde_json::json;
  use tower::ServiceExt;
  use wharf_api_types::{agent::AgentOp, view::Perm};

  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  let state = crate::rules::tests::test_state();
  let token = crate::auth::new_token();
  let request = axum::http::Request::delete("/api/ip-acl/bans/b1")
    .header("authorization", format!("Bearer {token}"))
    .extension(crate::cli_tunnel::Sealed)
    .body(axum::body::Body::empty())
    .unwrap();
  state.db.call(move |c| {
    crate::auth::insert_token(c, "fixture", &Perm::ALL, &token)?;
    for (kind, name, spec) in [
      ("server", "s1", json!({})),
      ("gateway", "entry", json!({"server":"s1","kind":"caddy","tls":"off"})),
    ] {
      db::apply_write(c, &db::Write::Upsert {
        kind: kind.into(), name: name.into(), spec, meta: json!({}),
      })?;
    }
    c.execute("INSERT INTO ip_bans (id,cidr,scope_kind,created_at) VALUES ('b1','203.0.113.1/32','global',1)", []).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let (mut requests, _cancel) = state.hub.mock_agent_channel("s1");
  let client =
    tokio::spawn(crate::api::router(state.clone()).oneshot(request));
  tokio::time::timeout(Duration::from_secs(5), async {
    let req = requests.recv().await.unwrap();
    assert!(matches!(req.op, AgentOp::GatewayApply(_)));
    client.abort();
    let _ = client.await;
    req.reply(Ok(json!({
      "containers":[{"service":"caddy","name":"entry","state":"running"}],
      "images":[], "warnings":[], "retired":[]
    })));
    loop {
      let audited = state.db.call(|c| {
        c.query_row("SELECT EXISTS(SELECT 1 FROM audit_log WHERE path='/api/ip-acl/bans/b1' AND status=200)", [], |r| r.get::<_, bool>(0)).map_err(sql_err)
      }).await.unwrap();
      if audited {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert!(state.db.call(|c| pending(c)).await.unwrap().is_empty());
  })
  .await
  .unwrap();
}

#[tokio::test]
async fn ban_waits_for_apply_and_reloads_latest_route() {
  use serde_json::json;
  use wharf_api_types::agent::AgentOp;
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  let state = crate::rules::tests::test_state();
  state.db.call(|c| {
    for (kind, name, spec) in [
      ("server", "s1", json!({})),
      ("gateway", "entry", json!({"server":"s1","kind":"caddy","tls":"off"})),
      ("route", "acl.example.test", json!({"hostname":"acl.example.test","gateway":"entry","upstream":"127.0.0.1:8080"})),
    ] {
      db::apply_write(c, &db::Write::Upsert {
        kind: kind.into(), name: name.into(), spec, meta: json!({}),
      })?;
    }
    Ok(())
  }).await.unwrap();
  let (mut requests, _cancel) = state.hub.mock_agent_channel("s1");
  let s = state.clone();
  let apply = tokio::spawn(async move {
    crate::apply::run_step(
      &s,
      "run",
      &crate::planner::Step::GatewaySync {
        gateway: "entry".into(),
        after_dns: false,
        expect: None,
        stale_acme_domains: vec![],
      },
      Arc::new(|_| {}),
      &tokio_util::sync::CancellationToken::new(),
    )
    .await
  });
  tokio::time::timeout(Duration::from_secs(5), async {
    let status = requests.recv().await.unwrap();
    assert!(matches!(status.op, AgentOp::ProjectStatus { .. }));
    state.db.call(|c| {
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute("INSERT INTO ip_bans (id,cidr,scope_kind,scope_target,created_at) VALUES ('b1','203.0.113.8/32','route','acl.example.test',1)", []).map_err(sql_err)?;
      commit_rules(tx, |world| {
        affected_gateways_for_ban(world, IpBanScopeKind::Route, "acl.example.test")
      })
    }).await.unwrap();
    let sync = sync_gateway(&state, "entry");
    tokio::pin!(sync);
    // apply 已渲染旧配置，封禁不得抢在它前面下发。
    assert!(
      tokio::time::timeout(Duration::from_millis(100), &mut sync)
        .await
        .is_err()
    );
    assert!(requests.try_recv().is_err());
    status.reply(Ok(json!([])));
    let reply = json!({
      "containers":[{"service":"caddy","name":"entry","state":"running"}],
      "images":[]
    });
    let first = requests.recv().await.unwrap();
    let AgentOp::GatewayApply(job) = &first.op else {
      panic!("应下发网关配置")
    };
    assert!(!job.caddyfile.contains("203.0.113.8/32"));
    first.reply(Ok(reply.clone()));
    apply.await.unwrap().unwrap();
    let (result, ()) = tokio::join!(&mut sync, async {
      let last = requests.recv().await.unwrap();
      let AgentOp::GatewayApply(job) = &last.op else {
        panic!("应下发网关配置")
      };
      assert!(job.caddyfile.contains("acl.example.test"));
      assert!(job.caddyfile.contains("203.0.113.8/32"));
      last.reply(Ok(reply));
    });
    assert!(result.unwrap());
    assert!(state.db.call(|c| pending(c)).await.unwrap().is_empty());
  }).await.unwrap();
  *CACHE.write().unwrap() = Default::default();
}
