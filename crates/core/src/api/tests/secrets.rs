use std::sync::Arc;

use axum::{
  Json,
  extract::{ConnectInfo, Path, Query, State},
  http::{HeaderMap, StatusCode},
};
use rusqlite::params;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::AgentOp,
  view::{Perm, SecretView},
};

use crate::{
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  state::AppState,
};

use super::super::{
  ApiResult,
  secrets::{
    RevokeAllRequest, SecretListQuery, SetSecret, list_secrets,
    read_secret_views, remove_secret, revoke_all_credentials,
    rotate_secret, secret_users, store_generated_secret,
  },
};

#[tokio::test]
async fn rotate_and_list_secret_views_show_only_allowed_references() {
  let s = crate::rules::tests::test_state();
  s.db.call_credentials(|c, key| {
    for (kind, name, spec) in [
      ("server", "s1", json!({"github_mirror":"https://example.test/[[b64:K1]]"})),
      ("service", "app-a", json!({
        "server": "s1", "source": {"image": "nginx:1"},
        "env": {"TOKEN_FILE": "[[FILE:K1]]", "TOKEN_URL": "[[url:K1]]"}
      })),
      ("service", "app-b", json!({"server": "s1", "source": {"image": "nginx:1"}, "env": {"TOKEN": "[[K2]]"}})),
    ] {
      db::apply_write(c, &db::Write::Upsert {
        kind: kind.into(), name: name.into(), spec, meta: json!({}),
      })?;
    }
    let task = json!({"server":"s1","schedule":"","kind":"host","command":"echo [[json:K1]]"});
    c.execute("INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('t1', ?1, 0, 0)", [task.to_string()]).map_err(sql_err)?;
    key.put_secret(c, "K1", "fixture-before", 1, false)?;
    key.put_secret(c, "K2", "fixture-unrelated", 1, false)
  }).await.unwrap();
  let auth =
    |services: Option<std::collections::BTreeSet<String>>| Auth {
      name: "fixture".into(),
      perms: [Perm::Read, Perm::Admin].into(),
      expires_at: None,
      allowed_from: vec![],
      services,
      human: false,
    };
  let Json(rotated) = rotate_secret(
    State(s.clone()),
    auth(None),
    Path("K1".into()),
    Json(SetSecret {
      value: "fixture-after".into(),
      keep_days: None,
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(rotated.needs_plan && rotated.secret.has_previous);
  assert_eq!(rotated.affected_services, ["app-a"]);
  let view = serde_json::to_string(&rotated).unwrap();
  assert!(
    !view.contains("fixture-before")
      && !view.contains("fixture-after")
  );
  let Json(all) = list_secrets(
    State(s.clone()),
    auth(None),
    Query(SecretListQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(all[0].used_by, ["app-a"]);
  assert_eq!(all[0].other_refs, ["server:s1", "task:t1"]);
  let Json(filtered) = list_secrets(
    State(s),
    auth(Some(["app-a".into()].into())),
    Query(SecretListQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(filtered.len(), 1);
  assert_eq!(filtered[0].name, "K1");
  assert_eq!(filtered[0].used_by, ["app-a"]);
  assert!(filtered[0].other_refs.is_empty());
}

#[test]
fn encoded_and_file_secret_users_follow_service_scope() {
  let mut world = crate::world::World::default();
  for (name, reference) in [("a", "[[url:S]]"), ("b", "[[FILE:S]]")] {
    world.services.insert(name.into(), crate::world::ServiceRow {
      frozen_defaults: Default::default(),
      host_groups: Default::default(),
      instance_id: "svc_fixture".into(),
      spec: serde_json::from_value(json!({
        "server": "s1", "source": {"image": "nginx:1"}, "env": {"KEY": reference}
      })).unwrap(),
      host_ports: Default::default(),
      import: None,
      pins: Default::default(),
      commit: None,
      version: 1,
    });
  }
  let used_by = secret_users(&world, "S");
  assert_eq!(used_by, ["a", "b"]);
  let mut rows = vec![SecretView {
    fingerprint: None,
    has_previous: false,
    prev_expires_at: None,
    prev_fingerprint: None,
    other_refs: vec!["task:t1".into()],
    allowed_services: Some(vec!["a".into(), "b".into()]),
    name: "S".into(),
    used_by,
    managed: false,
    system: None,
    updated_at: to_time(0),
  }];
  crate::scope_filter::filter_secrets(
    &["b".into()].into(),
    &mut rows,
  );
  assert_eq!(rows[0].used_by, ["b"]);
  assert_eq!(rows[0].allowed_services.as_ref().unwrap(), &["b"]);
  assert!(rows[0].other_refs.is_empty());
}

fn rotation_admin(human: bool) -> Auth {
  Auth {
    name: "admin".into(),
    perms: [Perm::Admin].into(),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human,
  }
}

async fn rotate_core_for_test(
  s: &Arc<AppState>,
  human: bool,
) -> ApiResult<wharf_api_types::view::CoreKeyView> {
  crate::key_rotation::rotate(
    State(s.clone()),
    rotation_admin(human),
    ConnectInfo("203.0.113.1:3000".parse().unwrap()),
    HeaderMap::new(),
    Json(serde_json::from_value(json!({})).unwrap()),
  )
  .await
}

#[tokio::test]
async fn legacy_agent_is_online_but_key_rotation_requires_capability()
{
  let s = crate::rules::tests::test_state();
  s.db.call(|c| {
    c.execute("INSERT INTO agents (server, public_key) VALUES ('s1', 'fixture-public')", []).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  s.hub.mock_agent("s1", false, |_| {
    panic!("不应向旧 agent 下发密钥操作")
  });
  assert!(s.hub.is_online("s1"));
  let error = crate::key_rotation::rotate_agent(
    State(s.clone()),
    rotation_admin(true),
    ConnectInfo("203.0.113.1:3000".parse().unwrap()),
    HeaderMap::new(),
    Path("s1".into()),
  )
  .await
  .err()
  .unwrap()
  .0;
  assert_eq!(error.code, ErrorCode::Conflict);
  assert!(error.hint.unwrap().contains("upgrade"));
  assert_eq!(
    rotate_core_for_test(&s, true).await.err().unwrap().0.code,
    ErrorCode::Conflict
  );
  assert!(s.hub.is_online("s1"));
}

#[tokio::test]
async fn core_rotation_requires_current_cli_to_confirm_config_writable()
 {
  let s = crate::rules::tests::test_state();
  let error = rotate_core_for_test(&s, false).await.err().unwrap().0;
  assert_eq!(error.code, ErrorCode::Conflict);
  assert!(error.hint.unwrap().contains("config.toml"));
}

#[tokio::test]
async fn core_rotation_aborts_on_prepare_failure_and_all_agents_keep_trusting_old_key()
 {
  use ed25519_dalek::{Signature, Verifier};
  use std::sync::Mutex;
  let dir = tempfile::tempdir().unwrap();
  let mut s = crate::rules::tests::test_state();
  Arc::get_mut(&mut s).unwrap().data_dir = dir.path().into();
  let old = s.core_keys().verifying_key();
  let old_public = hex::encode(old.to_bytes());
  s.db
    .call(|c| {
      c.execute_batch(
        "INSERT INTO agents (server, public_key, key_rotation)
      VALUES ('s1', 'fixture-one', 1), ('s2', 'fixture-two', 1);",
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  let configurations = ["s1", "s2"].map(|name| {
    let config = Arc::new(Mutex::new((old_public.clone(), None)));
    let persisted = config.clone();
    s.hub.mock_rotation_agent(name, move |op| {
      let AgentOp::TrustCoreKey(job) = op else {
        panic!("应下发控制面公钥")
      };
      assert!(!job.reconnect);
      let fail = name == "s2" && job.alt.is_some();
      *persisted.lock().unwrap() = (job.current, job.alt);
      if fail {
        return Err(ApiError::internal("测试：推送应答丢失"));
      }
      Ok(Value::Null)
    });
    config
  });
  assert_eq!(
    rotate_core_for_test(&s, true).await.err().unwrap().0.code,
    ErrorCode::Conflict
  );
  assert!(!dir.path().join("core.key.next").exists());
  let payload = b"fixture-handshake";
  let (signature, alt) = s.core_keys().sign(payload);
  assert!(alt.is_none());
  let bytes: [u8; 64] =
    hex::decode(signature).unwrap().try_into().unwrap();
  for config in &configurations {
    assert_eq!(*config.lock().unwrap(), (old_public.clone(), None));
    assert!(
      old.verify(payload, &Signature::from_bytes(&bytes)).is_ok()
    );
  }
  assert!(s.hub.is_online("s1") && s.hub.is_online("s2"));
}

#[tokio::test(start_paused = true)]
async fn core_rotation_reports_reconnect_timeout_after_switch_and_sends_receipt()
 {
  use crate::rules::tests::{TEST_LOCK, notice_titles, reset_memory};

  let _guard = TEST_LOCK.lock().await;
  reset_memory();
  let dir = tempfile::tempdir().unwrap();
  let mut s = crate::rules::tests::test_state();
  Arc::get_mut(&mut s).unwrap().data_dir = dir.path().into();
  let old = s.core_keys().verifying_key();
  s.db.call(|c| {
    c.execute(
      "INSERT INTO agents (server, public_key, key_rotation) VALUES ('s1', 'fixture-public', 1)",
      [],
    ).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  s.hub.mock_rotation_agent("s1", |op| {
    assert!(matches!(op, AgentOp::TrustCoreKey(_)));
    Ok(Value::Null)
  });

  let Json(view) = rotate_core_for_test(&s, true)
    .await
    .map_err(|e| e.0)
    .unwrap();
  assert_eq!(view.pending_agents, ["s1"]);
  assert_ne!(s.core_keys().verifying_key(), old);
  assert_eq!(view.public_key, s.core_keys().public_key());
  assert!(view.previous_expires_at.is_some());
  assert_eq!(
    notice_titles(&s, "security_receipt").await,
    ["在线轮换控制面公钥"]
  );
}

#[tokio::test]
async fn core_rotation_dual_signatures_then_rollback_and_commit() {
  use ed25519_dalek::{Signature, Verifier, VerifyingKey};
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  let dir = tempfile::tempdir().unwrap();
  let mut s = crate::rules::tests::test_state();
  Arc::get_mut(&mut s).unwrap().data_dir = dir.path().into();
  let old = s.core_keys().verifying_key();
  let verify = |key: VerifyingKey| {
    let payload = wharf_api_types::tunnel::tunnel_payload(
      "nonce", "core-kx", "peer-kx",
    );
    let (signature, alt) = s.core_keys().sign(&payload);
    [signature].into_iter().chain(alt).any(|signature| {
      let bytes: [u8; 64] =
        hex::decode(signature).unwrap().try_into().unwrap();
      key.verify(&payload, &Signature::from_bytes(&bytes)).is_ok()
    })
  };
  let Json(first) = rotate_core_for_test(&s, true)
    .await
    .map_err(|e| e.0)
    .unwrap();
  let new = s.core_keys().verifying_key();
  assert!(first.previous_expires_at.is_some());
  assert!(verify(old) && verify(new));
  let Json(rolled_back) = crate::key_rotation::rollback(
    State(s.clone()),
    rotation_admin(true),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(rolled_back.previous_expires_at.is_none());
  assert!(verify(old) && !verify(new));
  let Json(second) = rotate_core_for_test(&s, true)
    .await
    .map_err(|e| e.0)
    .unwrap();
  let new = s.core_keys().verifying_key();
  assert!(second.previous_expires_at.is_some());
  assert!(verify(old) && verify(new));
  let Json(committed) = crate::key_rotation::commit(
    State(s.clone()),
    rotation_admin(true),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(committed.previous_expires_at.is_none());
  assert!(!verify(old) && verify(new));
  assert!(!dir.path().join("core.key.prev").exists());
}

#[tokio::test]
async fn revoke_all_revokes_login_only_and_preserves_gateway_callback()
 {
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  crate::rules::tests::reset_memory();
  let s = crate::rules::tests::test_state();
  let (refresh_before, oidc_before) = s.db.call_credentials(|c, key| {
    crate::login::set_admin(c, "admin", "fixture-hash")?;
    c.execute_batch(
      "INSERT INTO sessions (hash, created_at, expires_at) VALUES ('h1', 0, 1), ('h2', 0, 1);
       INSERT INTO api_tokens (name, hash, scope, created_at) VALUES ('t1', 'h1', 'read', 0), ('t2', 'h2', 'read', 0);
       INSERT INTO gate_keys (name, hash, hosts, created_at) VALUES ('g1', 'h1', '[]', 0);
       INSERT INTO agents (server, public_key, join_token_hash, join_expires_at) VALUES ('s1', NULL, 'h1', 1), ('s2', 'joined', NULL, NULL);
       INSERT INTO notify_keys (name, hash, created_at) VALUES ('n1', 'h1', 0);"
    ).map_err(sql_err)?;
    key.put_secret(c, "K1", "fixture-value", 0, false)?;
    key.put_secret(c, "NOTIFY_URL_n1", "fixture-url", 0, false)?;
    Ok((
      key.setting(c, "gate.rt_key")?,
      hex::encode(crate::gate::seed(c, key, "oidc.refresh_key")?),
    ))
  }).await.unwrap();
  assert!(refresh_before.is_none());
  let callback =
    crate::gate::revocations::config_key(&s.db).await.unwrap();
  let seed = s
    .db
    .call_credentials(|c, key| key.setting(c, "gate.rt_key"))
    .await
    .unwrap();
  assert!(crate::gate::fixture_ticket(true));
  assert!(crate::oidc::fixture_code(true));
  let response = revoke_all_credentials(
    State(s.clone()),
    Auth {
      name: "admin".into(),
      perms: [Perm::Admin].into(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: true,
    },
    ConnectInfo("203.0.113.1:3000".parse().unwrap()),
    HeaderMap::new(),
    Json(RevokeAllRequest {
      confirm: Some("revoke-all".into()),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(response.status(), StatusCode::OK);
  let body = axum::body::to_bytes(response.into_body(), 4096)
    .await
    .unwrap();
  let value: Value = serde_json::from_slice(&body).unwrap();
  assert_eq!(
    value["revoked"],
    json!({"sessions": 2, "api_tokens": 2, "gate_keys": 1, "join_tokens": 1})
  );
  assert!(!crate::gate::fixture_ticket(false));
  assert!(!crate::oidc::fixture_code(false));
  assert!(
    callback
      == crate::gate::revocations::config_key(&s.db).await.unwrap()
  );
  s.db.call_credentials(move |c, key| {
    assert!(db::setting(c, "gate.revocation_seed")?.unwrap().starts_with("enc:v1:"));
    assert!(db::setting(c, "gate.rt_key")?.unwrap().starts_with("enc:v1:"));
    assert!(db::setting(c, "oidc.refresh_key")?.unwrap().starts_with("enc:v1:"));
    assert!(key.setting(c, "gate.revocation_seed")? == seed);
    assert!(key.setting(c, "gate.rt_key")? != seed);
    assert!(key.setting(c, "oidc.refresh_key")? != Some(oidc_before));
    let cutoff: Value = serde_json::from_str(&db::setting(c, "gate.revocations")?.unwrap()).unwrap();
    assert!((now_ms() / 1000 - 5..=now_ms() / 1000).contains(&cutoff["admin"].as_i64().unwrap()));
    let still_present: (i64, i64, i64, i64) = c.query_row(
      "SELECT (SELECT COUNT(*) FROM agents WHERE public_key IS NOT NULL),
              (SELECT COUNT(*) FROM secrets), (SELECT COUNT(*) FROM notify_keys),
              (SELECT COUNT(*) FROM agents WHERE join_token_hash IS NOT NULL OR join_expires_at IS NOT NULL)", [],
      |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    ).map_err(sql_err)?;
    assert_eq!(still_present, (1, 2, 1, 0));
    Ok(())
  }).await.unwrap();
  assert_eq!(
    crate::rules::tests::notice_titles(&s, "security_receipt")
      .await
      .len(),
    1
  );
}

#[tokio::test]
async fn generates_and_stores_encrypted_secret() {
  db::Db::memory()
    .call_credentials(|c, key| {
      store_generated_secret(c, key, "APP_KEY", 1)?;
      let value = key.secret(c, "APP_KEY")?.unwrap();
      let stored: String = c
        .query_row(
          "SELECT value FROM secrets WHERE name = 'APP_KEY'",
          [],
          |row| row.get(0),
        )
        .map_err(sql_err)?;
      assert!(stored != value);
      assert_eq!(hex::decode(value).unwrap().len(), 32);
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn generating_an_existing_secret_preserves_its_value() {
  db::Db::memory()
    .call_credentials(|c, key| {
      key.put_secret(c, "APP_KEY", "fixture-original", 1, true)?;
      key.rotate_secret(
        c,
        "APP_KEY",
        "fixture-current",
        2,
        Some(100),
        false,
      )?;
      let err =
        store_generated_secret(c, key, "APP_KEY", 3).unwrap_err();
      assert_eq!(err.code, ErrorCode::InvalidInput);
      assert_eq!(
        key.secret(c, "APP_KEY")?.as_deref(),
        Some("fixture-current")
      );
      assert_eq!(
        db::previous_secrets(c, key, 3)?["APP_KEY"],
        "fixture-original"
      );
      Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn remove_secret_blocks_referenced_secrets_atomically() {
  let _lock = crate::rules::tests::TEST_LOCK.lock().await;
  let state = crate::rules::tests::test_state();
  let admin = || crate::host_access::tests::auth([Perm::Admin], true);
  state
    .db
    .call_credentials(|c, key| {
      key.put_secret(c, "APP_SECRET", "fixture-val", 1, false)?;
      key.put_secret(c, "TASK_SECRET", "fixture-val", 1, false)?;
      key.put_secret(c, "FREE_SECRET", "fixture-val", 1, false)?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "app".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "nginx:1"},
            "env": {"K": "[[APP_SECRET]]"}
          }),
          meta: json!({}),
        },
      )?;
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('t1', ?1, 1, 1)",
        params![json!({
          "server": "s1",
          "schedule": "0 * * * *",
          "kind": "host",
          "command": "echo [[TASK_SECRET]]"
        }).to_string()],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let err_app = remove_secret(
    State(state.clone()),
    admin(),
    Path("APP_SECRET".into()),
  )
  .await
  .unwrap_err();
  assert_eq!(err_app.0.code, ErrorCode::Conflict);
  assert!(err_app.0.message.contains("服务 app"));

  let err_task = remove_secret(
    State(state.clone()),
    admin(),
    Path("TASK_SECRET".into()),
  )
  .await
  .unwrap_err();
  assert_eq!(err_task.0.code, ErrorCode::Conflict);
  assert!(err_task.0.message.contains("task:t1"));

  let Json(ok) =
    remove_secret(State(state), admin(), Path("FREE_SECRET".into()))
      .await
      .unwrap();
  assert_eq!(ok["removed"], true);
}

#[tokio::test]
async fn unused_secrets_skip_basic_auth_and_require_global_scope() {
  let s = crate::rules::tests::test_state();
  s.db.call_credentials(|c, key| {
    db::apply_write(c, &db::Write::Upsert {
      kind: "route".into(), name: "a.example.test".into(),
      spec: json!({"hostname":"a.example.test","service":"app","auth":true}), meta: json!({}),
    })?;
    db::apply_write(c, &db::Write::Upsert {
      kind: "service".into(), name: "app".into(),
      spec: json!({"server":"s1","source":{"image":"app:1"},"env":{"K":"[[USED_ENV]]"}}), meta: json!({}),
    })?;
    for name in ["USED_ENV", "BASIC_AUTH_a_example_test", "ORPHAN_K", "WHARF_INTERNAL"] {
      key.put_secret(c, name, "fixture-value", 1, false)?;
    }
    Ok(())
  }).await.unwrap();
  let auth = |services| Auth {
    name: "reader".into(),
    perms: [Perm::Read].into(),
    services,
    allowed_from: Vec::new(),
    expires_at: None,
    human: false,
  };
  let rows = read_secret_views(&s).await.unwrap();
  let basic = rows
    .iter()
    .find(|r| r.name == "BASIC_AUTH_a_example_test")
    .unwrap();
  assert_eq!(basic.other_refs, ["route_auth:a.example.test"]);
  let query = || {
    Query(SecretListQuery {
      unused: Some("1".into()),
      ..Default::default()
    })
  };
  let Json(unused) =
    list_secrets(State(s.clone()), auth(None), query())
      .await
      .map_err(|e| e.0)
      .unwrap();
  assert_eq!(
    unused.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
    ["ORPHAN_K"]
  );
  let error = list_secrets(
    State(s),
    auth(Some(["app".into()].into())),
    query(),
  )
  .await
  .unwrap_err();
  assert_eq!(error.0.code, ErrorCode::Forbidden);
}
