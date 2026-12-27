use super::*;
use serde_json::json;
use wharf_api_types::agent::HttpFetchResult;

fn definition() -> ActionSet {
  serde_json::from_value(json!({
    "ok": {"path":"success","equals":true},
    "error":"msg",
    "actions":{"edit":{
      "about":"修改用户","effect":"write","request":"POST /users/{user}",
      "args":{
        "user":{"type":"string","required":true,"position":1},
        "quota":{"type":"bytes","to":"json.client.total"},
        "expires":{"type":"time_ms","to":"json.client.expires"},
        "ids":{"type":"int","to":"json.ids","repeat":true,"default":[1]}
      },
      "returns":["obj.up"]
    }}
  })).unwrap()
}

#[test]
fn limited_call() {
  assert_eq!(crate::auth::encode_perms(&[Perm::Use]), "use");
  let mut set = definition();
  set.validate().unwrap();
  let action = &set.actions["edit"];
  let (job, _) = request::build(
    action,
    None,
    8080,
    &[("ids".into(), json!([2]))].into(),
    &[
      ("user".into(), json!("a b")),
      ("quota".into(), json!("50GiB")),
      ("ids".into(), json!(["3"])),
    ]
    .into(),
    0,
    false,
  )
  .unwrap();
  assert!(job.url.ends_with("/users/a%20b"));
  assert_eq!(
    serde_json::from_str::<Value>(&job.body.unwrap()).unwrap(),
    json!({"client":{"total":53687091200_u64},"ids":[3]})
  );
  let quota = &action.args["quota"];
  assert_eq!(quota.convert("quota", &json!("1K"), 0).unwrap(), 1024);
  assert_eq!(
    quota.convert("quota", &json!("1T"), 0).unwrap(),
    1_u64 << 40
  );
  let reply = HttpFetchResult {
    status: Some(200),
    body: json!({"success":true,"obj":[{"up":42,"uuid":"hidden","subId":"hidden"}]}).to_string(),
    ..Default::default()
  };
  assert_eq!(
    response::filter(&set, action, reply, &[]).unwrap().result,
    json!({"obj":[{"up":42}]})
  );
  let reply = HttpFetchResult {
    status: Some(204),
    ..Default::default()
  };
  assert!(
    response::filter(&set, action, reply.clone(), &[]).is_err()
  );
  set.ok = None;
  let empty = response::filter(&set, action, reply, &[]).unwrap();
  assert!(empty.result.is_null() && empty.warning.is_none());
  let reply = |obj: Value| HttpFetchResult {
    status: Some(200),
    body: json!({"obj":obj}).to_string(),
    ..Default::default()
  };
  for parent in [json!([]), json!({}), Value::Null] {
    let result =
      response::filter(&set, action, reply(parent), &[]).unwrap();
    assert!(result.warning.is_none());
  }
  let data = reply(json!({"up":{"id123456":[9123456,"x123456",42]}}));
  let masked =
    response::filter(&set, action, data, &["123456".into()]).unwrap();
  assert_eq!(
    masked.result,
    json!({"obj":{"up":{"id***":["***","x***",42]}}})
  );
}

#[test]
fn reject_traversal_and_application_failure() {
  let set = definition();
  let action = &set.actions["edit"];
  let expires = &action.args["expires"];
  assert!(expires.convert("expires", &json!("-30d"), 0).is_err());
  assert_eq!(
    expires.convert("expires", &json!("-30"), 0).unwrap(),
    -30
  );
  assert!(
    request::build(
      action,
      None,
      8080,
      &BTreeMap::new(),
      &[("user".into(), json!("../../server/getDb"))].into(),
      0,
      false
    )
    .is_err()
  );
  let reply = HttpFetchResult {
    status: Some(200),
    body: json!({"success":false,"msg":"拒绝","other":"hidden"})
      .to_string(),
    ..Default::default()
  };
  let err = response::filter(&set, action, reply, &[]).unwrap_err();
  assert!(
    err.message.contains("拒绝") && !err.message.contains("hidden")
  );
  assert!(err.hint.unwrap().contains("核对"));
  assert!(err.details.is_none());
}

#[test]
fn untrusted_write_reply_is_uncertain() {
  let set = definition();
  let action = &set.actions["edit"];
  let large = json!({"success":true,"data":"x".repeat(256 * 1024)});
  for (status, body) in [
    (504, "<html>Gateway Timeout</html>".into()),
    (200, "not JSON".into()),
    (200, large.to_string()),
  ] {
    let reply = HttpFetchResult {
      status: Some(status),
      body,
      ..Default::default()
    };
    let err = response::filter(&set, action, reply, &[]).unwrap_err();
    assert_eq!(err.details, Some(json!({"uncertain": true})));
  }
}

#[tokio::test]
async fn action_errors_are_not_cached() {
  use axum::http::Request;
  use tower::ServiceExt;

  let app = crate::api::router(crate::rules::tests::test_state());
  let resp = app
    .oneshot(
      Request::post("/api/services/app/actions/edit/upload")
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
  assert!(resp.status().is_client_error());
  assert_eq!(resp.headers()["cache-control"], "no-store, private");
  assert_eq!(resp.headers()["pragma"], "no-cache");
}
