use std::net::SocketAddr;

use axum::{
  Extension, Json,
  extract::{ConnectInfo, Path, Query, State},
  http::HeaderMap,
};
use rusqlite::params;
use serde_json::json;
use wharf_api_types::{
  ErrorCode,
  view::{JoinRequest, Perm},
};

use crate::{
  auth,
  db::{self, now_ms, sql_err},
};

use super::super::{
  accounts::remove_account,
  servers::{
    JOIN_PER_MINUTE, RemoveServerQuery, agent_join, remove_server,
  },
};

#[tokio::test]
async fn agent_join_rejects_plaintext_non_local_and_accepts_sealed() {
  let state = crate::rules::tests::test_state();
  for (peer, forwarded, sealed, allowed) in [
    ("203.0.113.5:4000", false, false, false),
    ("127.0.0.1:4000", true, false, false),
    ("203.0.113.5:4000", false, true, true),
    ("127.0.0.1:4000", false, false, true),
  ] {
    let token = auth::new_token();
    let hash = auth::hash_token(&token);
    state.db.call(move |c| {
      c.execute("INSERT OR REPLACE INTO agents (server, join_token_hash, join_expires_at) VALUES ('s1', ?1, ?2)", params![hash, now_ms() + 60_000])
        .map_err(sql_err)?;
      Ok(())
    }).await.unwrap();
    let mut headers = HeaderMap::new();
    if forwarded {
      headers
        .insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
    }
    let key = state.core_keys().public_key();
    let result = agent_join(
      State(state.clone()),
      sealed.then_some(Extension(crate::cli_tunnel::Sealed)),
      ConnectInfo(peer.parse().unwrap()),
      headers,
      Json(JoinRequest {
        join_token: token,
        public_key: key,
      }),
    )
    .await;
    if allowed {
      assert!(result.is_ok());
    } else {
      let Err(error) = result else {
        panic!("明文加入被放行")
      };
      assert_eq!(error.0.code, ErrorCode::Unauthorized);
    }
    let consumed = state.db.call(|c| c.query_row("SELECT join_token_hash IS NULL FROM agents WHERE server = 's1'",
      [], |r| r.get::<_, bool>(0)).map_err(sql_err)).await.unwrap();
    assert_eq!(consumed, allowed);
  }
}

#[tokio::test]
async fn remove_server_blocks_backup_edge_egress_core_backup_tasks_and_cleans_tables()
 {
  let _lock = crate::rules::tests::TEST_LOCK.lock().await;
  let state = crate::rules::tests::test_state();
  let admin = || crate::host_access::tests::auth([Perm::Admin], true);
  state
    .db
    .call(|c| {
      for srv in ["s1", "s2"] {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "server".into(),
            name: srv.into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
      }
      // backup.to 引用 s2
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "app".into(),
          spec: json!({
            "server": "s1",
            "source": {"image": "nginx:1"},
            "backup": {"to": "s2"}
          }),
          meta: json!({}),
        },
      )?;
      // edge.builder 引用 s2
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: crate::world::KIND_EDGE.into(),
          name: "site".into(),
          spec: json!({
            "kind": "pages",
            "account": "cf",
            "source": {"upload": "deadbeef"},
            "builder": "s2"
          }),
          meta: json!({}),
        },
      )?;
      // settings.via / api_via / core_backup.to / tasks 引用 s2
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({"via": "s3,s2"}),
          meta: json!({}),
        },
      )?;
      db::set_setting(c, crate::egress::API_VIA, Some("s2"))?;
      db::set_setting(c, crate::core_backup::TO, Some("s2"))?;
      c.execute(
        "INSERT INTO tasks (name, spec, created_at, updated_at) VALUES ('t1', ?1, 1, 1)",
        params![json!({
          "server": "s2",
          "schedule": "0 * * * *",
          "kind": "host",
          "command": "true"
        }).to_string()],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO cleanups (service, server, due_at) VALUES ('old', 's2', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO reach (from_server, to_server, ok, checked_at) VALUES ('s1', 's2', 1, 1)",
        [],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let err = remove_server(
    State(state.clone()),
    admin(),
    Path("s2".into()),
    Query(RemoveServerQuery::default()),
  )
  .await
  .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::Conflict);
  for needle in [
    "服务 app 的备份目标",
    "边缘应用 site 的构建机",
    "服务器 s1 的外网出口",
    "控制面外网出口",
    "控制面备份目标",
    "定时任务 t1",
  ] {
    assert!(
      err.0.message.contains(needle),
      "缺少引用 {needle}: {}",
      err.0.message
    );
  }

  // 解除所有引用后允许删除，并清理 cleanups / reach
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Delete {
          kind: "service".into(),
          name: "app".into(),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Delete {
          kind: crate::world::KIND_EDGE.into(),
          name: "site".into(),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      db::set_setting(c, crate::egress::API_VIA, None)?;
      db::set_setting(c, crate::core_backup::TO, None)?;
      c.execute("DELETE FROM tasks WHERE name = 't1'", [])
        .map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();

  let _ = remove_server(
    State(state.clone()),
    admin(),
    Path("s2".into()),
    Query(RemoveServerQuery::default()),
  )
  .await
  .unwrap();
  let (cleanups_left, reach_left): (i64, i64) = state
    .db
    .call(|c| {
      Ok((
        c.query_row(
          "SELECT COUNT(*) FROM cleanups WHERE server = 's2'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?,
        c.query_row(
          "SELECT COUNT(*) FROM reach WHERE from_server = 's2' OR to_server = 's2'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)?,
      ))
    })
    .await
    .unwrap();
  assert_eq!((cleanups_left, reach_left), (0, 0));
}

#[tokio::test]
async fn remove_account_blocks_edge_apps_domains_and_routes() {
  let _lock = crate::rules::tests::TEST_LOCK.lock().await;
  let state = crate::rules::tests::test_state();
  let admin = || crate::host_access::tests::auth([Perm::Admin], true);
  state
    .db
    .call(|c| {
      c.execute(
        "INSERT INTO accounts (name, kind, token, zones, warnings, updated_at) VALUES ('cf', 'cloudflare', 'tok', '[]', '[]', 1)",
        [],
      )
      .map_err(sql_err)?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: crate::world::KIND_EDGE.into(),
          name: "blog".into(),
          spec: json!({
            "kind": "pages",
            "account": "cf",
            "source": {"upload": "deadbeef"}
          }),
          meta: json!({}),
        },
      )?;
      c.execute(
        "INSERT INTO edge_domains (hostname, app, account, kind, project, created_at) VALUES ('blog.example.test', 'blog', 'cf', 'pages', 'blog', 1)",
        [],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO edge_routes (pattern, app, account, project, remote_id, created_at) VALUES ('blog.example.test/*', 'blog', 'cf', 'blog', 'r1', 1)",
        [],
      )
      .map_err(sql_err)?;
      db::put_edge_cache(c, "account:cf", "{}")?;
      Ok(())
    })
    .await
    .unwrap();

  let err =
    remove_account(State(state.clone()), admin(), Path("cf".into()))
      .await
      .unwrap_err();
  assert_eq!(err.0.code, ErrorCode::InvalidInput);
  for needle in [
    "边缘应用 blog",
    "边缘域名 blog.example.test",
    "边缘路由 blog.example.test/*",
  ] {
    assert!(err.0.message.contains(needle), "{}", err.0.message);
  }

  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Delete {
          kind: crate::world::KIND_EDGE.into(),
          name: "blog".into(),
        },
      )?;
      c.execute("DELETE FROM edge_domains", []).map_err(sql_err)?;
      c.execute("DELETE FROM edge_routes", []).map_err(sql_err)?;
      Ok(())
    })
    .await
    .unwrap();
  let _ =
    remove_account(State(state.clone()), admin(), Path("cf".into()))
      .await
      .unwrap();
  let cache_left: i64 = state
    .db
    .call(|c| {
      c.query_row(
        "SELECT COUNT(*) FROM edge_cache WHERE key = 'account:cf'",
        [],
        |r| r.get(0),
      )
      .map_err(sql_err)
    })
    .await
    .unwrap();
  assert_eq!(cache_left, 0);
}

#[tokio::test]
async fn agent_join_rate_limits_per_ip() {
  let state = crate::rules::tests::test_state();
  let key = state.core_keys().public_key();
  let peer: SocketAddr = "198.51.100.77:4000".parse().unwrap();
  for _ in 0..JOIN_PER_MINUTE {
    let err = agent_join(
      State(state.clone()),
      Some(Extension(crate::cli_tunnel::Sealed)),
      ConnectInfo(peer),
      HeaderMap::new(),
      Json(JoinRequest {
        join_token: "invalid-token".into(),
        public_key: key.clone(),
      }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.0.code, ErrorCode::Unauthorized);
  }
  let limited = agent_join(
    State(state),
    Some(Extension(crate::cli_tunnel::Sealed)),
    ConnectInfo(peer),
    HeaderMap::new(),
    Json(JoinRequest {
      join_token: "invalid-token".into(),
      public_key: key,
    }),
  )
  .await
  .unwrap_err();
  assert_eq!(limited.0.code, ErrorCode::Busy);
}
