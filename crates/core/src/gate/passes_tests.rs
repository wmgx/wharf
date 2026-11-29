use super::*;
use serde_json::json;
use wharf_api_types::spec::RouteSpec;

fn pass_db() -> Connection {
  let c = Connection::open_in_memory().unwrap();
  c.execute_batch(
    "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
     CREATE TABLE gate_keys (name TEXT PRIMARY KEY, hash TEXT UNIQUE, hosts TEXT, created_at INTEGER, last_used_at INTEGER);",
  )
  .unwrap();
  c.execute_batch(crate::gate::ACCESS_MIGRATION).unwrap();
  c
}

#[test]
fn pass_route_rejects_app_login_and_ungated() {
  let mut w = World::default();
  let add = |w: &mut World, host: &str, sso: Value| {
    let spec: RouteSpec = serde_json::from_value(json!({
      "hostname": host,
      "upstream": "127.0.0.1:8080",
      "sso": sso
    }))
    .unwrap();
    w.routes.insert(
      host.into(),
      crate::world::RouteRow {
        id: host.into(),
        spec,
        version: 1,
      },
    );
  };
  add(&mut w, "gate.example.test", json!({"mode": "gate"}));
  add(&mut w, "header.example.test", json!({"mode": "header"}));
  add(
    &mut w,
    "login.example.test",
    json!({"mode": "login", "login": {"url": "/login", "body": "{}"}}),
  );
  add(&mut w, "public.example.test", json!(null));

  assert!(route_allows_pass(&w, "gate.example.test").is_ok());
  assert!(route_allows_pass(&w, "header.example.test").is_ok());
  assert!(
    route_allows_pass(&w, "login.example.test")
      .unwrap_err()
      .message
      .contains("代登录")
  );
  assert!(route_allows_pass(&w, "public.example.test").is_err());
}

#[test]
fn pass_lifecycle_confirm_redeem_refresh_and_revoke() {
  let c = pass_db();
  let now = 1_700_000_000_000_i64;
  let code = "wgp_secret_test_code";
  c.execute(
    "INSERT INTO gate_passes
     (id, hash, host, note, max_uses, used_count, session_ttl_secs, created_at, expires_at)
     VALUES ('gp_1', ?1, 'a.example.test', '访客', 1, 0, 1800, ?2, ?3)",
    params![hash_token(code), now, now + 3_600_000],
  )
  .unwrap();

  // 1. inspect 只读，不消耗次数；错误域名返回 Missing。
  assert!(matches!(
    inspect_pass(&c, code, "b.example.test", now).unwrap(),
    Err(PassErr::Missing)
  ));
  assert!(matches!(
    inspect_pass(&c, code, "a.example.test", now).unwrap(),
    Ok(PassValid { remaining: 1, .. })
  ));
  assert!(matches!(
    inspect_pass(&c, code, "a.example.test", now).unwrap(),
    Ok(PassValid { remaining: 1, .. })
  ));

  // 2. 首次核销成功并写入临时会话，二次核销耗尽。
  let redeemed = redeem_pass_tx(&c, code, "a.example.test", now)
    .unwrap()
    .unwrap_or_else(|_| panic!("首次核销应成功"));
  assert_eq!(redeemed.subject, "_pass:gp_1");
  assert_eq!(redeemed.session_ttl_secs, 1800);
  assert!(matches!(
    redeem_pass_tx(&c, code, "a.example.test", now + 1000).unwrap(),
    Err(PassErr::Exhausted)
  ));

  // 3. 临时会话可被 refresh 查到，跨域名不可用。
  assert!(
    temp_session(
      &c,
      &redeemed.session_hash,
      "b.example.test",
      now + 1000
    )
    .unwrap()
    .is_none()
  );
  let (sub, exp, kind, ref_id) = temp_session(
    &c,
    &redeemed.session_hash,
    "a.example.test",
    now + 1000,
  )
  .unwrap()
  .unwrap();
  assert_eq!(sub, "_pass:gp_1");
  assert_eq!(exp, (now / 1000) + 1800);
  assert_eq!(kind, "pass");
  assert_eq!(ref_id, "gp_1");

  // 4. 撤销立刻清掉临时会话并把 _pass:gp_1 写入吊销名单。
  assert!(revoke_pass_row(&c, "gp_1", now + 2000).unwrap());
  assert!(
    temp_session(
      &c,
      &redeemed.session_hash,
      "a.example.test",
      now + 2001
    )
    .unwrap()
    .is_none()
  );
  let raw_cutoffs =
    crate::db::setting(&c, "gate.revocations").unwrap().unwrap();
  assert!(raw_cutoffs.contains("_pass:gp_1"));
  assert!(matches!(
    inspect_pass(&c, code, "a.example.test", now + 2001).unwrap(),
    Err(PassErr::Revoked)
  ));
}
