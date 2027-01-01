use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use rusqlite::params;
use serde_json::json;
use wharf_api_types::{
  ApiError, ErrorCode,
  diff::DiffFieldChange,
  spec::{FileSpec, ServiceSpec},
};

use crate::{
  db::{now_ms, sql_err},
  rules::tests::test_state,
};

use super::{
  ServiceFileDiffQuery,
  file_diff::{MAX_FILE_LINES, diff_managed_files},
  redact::diff_values,
  service_file_diff,
  tests::{full_auth, scoped_read_auth, stopped_service},
};

fn make_file(
  path: &str,
  content: &str,
  mode: Option<&str>,
) -> FileSpec {
  FileSpec {
    path: path.into(),
    content: content.into(),
    file: None,
    raw: false,
    init_only: false,
    mode: mode.map(str::to_string),
    owner: None,
    on_change: None,
  }
}

#[test]
fn redacts_secrets_preserves_refs_and_marks_hidden_changes() {
  let old_secret = "sk-fixtureoldsecret123456789012";
  let new_secret = "sk-fixturenewsecret987654321098";
  let before = json!({
    "env": {
      "DB_REF": "[[DB_PASS_V1]]",
      "API_KEY": old_secret,
      "SAME_SECRET": "unchanged-secret-val",
      "DSN": "postgres://admin:oldpass@db:5432/app",
      "SAFE_DSN": "postgres://admin:[[DB_PASS_V1]]@db:5432/app"
    },
    "heartbeat": { "token": "hb-token-old-123" },
    "tls_key": "CERT_KEY_V1"
  });
  let after = json!({
    "env": {
      "DB_REF": "[[DB_PASS_V2]]",
      "API_KEY": new_secret,
      "SAME_SECRET": "unchanged-secret-val",
      "DSN": "postgres://admin:newpass@db:5432/app",
      "SAFE_DSN": "postgres://admin:[[DB_PASS_V2]]@db:5432/app"
    },
    "heartbeat": { "token": "hb-token-new-456" },
    "tls_key": "CERT_KEY_V2"
  });

  let (fields, truncated) =
    diff_values("service", "app", &before, &after);
  assert!(!truncated);

  let serialized = serde_json::to_string(&fields).unwrap();
  for forbidden in [
    old_secret,
    new_secret,
    "oldpass",
    "newpass",
    "hb-token-old-123",
    "hb-token-new-456",
  ] {
    assert!(!serialized.contains(forbidden), "leaked {forbidden}");
  }

  let by_path: BTreeMap<&str, &DiffFieldChange> =
    fields.iter().map(|f| (f.path.as_str(), f)).collect();
  assert!(!by_path.contains_key("env.SAME_SECRET"));
  assert_eq!(
    by_path["env.DB_REF"].before,
    Some(json!("[[DB_PASS_V1]]"))
  );
  assert_eq!(
    by_path["env.DB_REF"].after,
    Some(json!("[[DB_PASS_V2]]"))
  );
  assert!(!by_path["env.DB_REF"].redacted);
  assert_eq!(by_path["tls_key"].before, Some(json!("CERT_KEY_V1")));
  assert_eq!(by_path["tls_key"].after, Some(json!("CERT_KEY_V2")));
  assert_eq!(
    by_path["env.SAFE_DSN"].after,
    Some(json!("postgres://admin:[[DB_PASS_V2]]@db:5432/app"))
  );

  for path in ["env.API_KEY", "env.DSN", "heartbeat.token"] {
    let f = by_path[path];
    assert!(f.redacted, "{path}");
    assert!(f.hidden_change, "{path}");
    assert_eq!(
      f.note.as_deref(),
      Some("已变更（值已隐藏）"),
      "{path}"
    );
  }

  let f1 = [make_file(
    "/etc/app/app.env",
    &format!(
      "PORT=8080\nAPI_KEY={old_secret}\nDB_PASS=[[REF_OLD]]\n-----BEGIN PRIVATE KEY-----\nAAAOLDKEYDATA\n-----END PRIVATE KEY-----\n"
    ),
    Some("0644"),
  )];
  let f2 = [make_file(
    "/etc/app/app.env",
    &format!(
      "PORT=8080\nAPI_KEY={new_secret}\nDB_PASS=[[REF_NEW]]\n-----BEGIN PRIVATE KEY-----\nBBBNEWKEYDATA\n-----END PRIVATE KEY-----\n"
    ),
    Some("0600"),
  )];
  let (entries, file_trunc, _) =
    diff_managed_files("部署 #1", "部署 #2", &f1, &f2, None).unwrap();
  assert!(!file_trunc);
  assert_eq!(entries.len(), 1);
  let entry = &entries[0];
  assert!(entry.redacted);
  assert!(entry.hidden_changes >= 2);
  assert!(entry.diff.contains("[[REF_OLD]]"));
  assert!(entry.diff.contains("[[REF_NEW]]"));
  assert!(entry.diff.contains("已变更（值已隐藏）"));
  for secret in
    [old_secret, new_secret, "AAAOLDKEYDATA", "BBBNEWKEYDATA"]
  {
    assert!(!entry.diff.contains(secret), "leaked {secret}");
  }
  assert_eq!(entry.metadata_changes.len(), 1);
  assert_eq!(entry.metadata_changes[0].path, "mode");
}

#[tokio::test]
async fn service_file_diff_versions_ordering_missing_spec_and_truncation()
 {
  let state = test_state();
  let t = now_ms();

  let (d1, d2, d3, d_null, d_other) = state
    .db
    .call(move |c| {
      let mut s1 = stopped_service("s1", "fixture:1", BTreeMap::new());
      s1.files = vec![
        make_file("/etc/z.conf", "z=1\n", None),
        make_file("/etc/a.conf", "a=1\n", Some("0644")),
      ];
      let mut s2 = stopped_service("s1", "fixture:2", BTreeMap::new());
      s2.files = vec![
        make_file("/etc/z.conf", "z=2\n", None),
        make_file("/etc/a.conf", "a=1\n", Some("0600")),
      ];
      let mut s3 = stopped_service("s1", "fixture:3", BTreeMap::new());
      let big_content: String = (0..(MAX_FILE_LINES + 50))
        .map(|i| format!("line_{i}=new\n"))
        .collect();
      s3.files = vec![
        make_file("/etc/z.conf", "z=3\n", None),
        make_file("/etc/a.conf", &big_content, Some("0600")),
      ];
      let spec_now = serde_json::to_string(&s3).unwrap();
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'app', ?1, '{\"instance_id\":\"inst_a\"}', 3, ?2, ?2)",
        params![spec_now, t],
      )
      .map_err(sql_err)?;
      c.execute(
        "INSERT INTO resources (kind, name, spec, meta, version, created_at, updated_at)
         VALUES ('service', 'other', ?1, '{\"instance_id\":\"inst_b\"}', 1, ?2, ?2)",
        params![spec_now, t],
      )
      .map_err(sql_err)?;

      let insert_dep = |svc: &str,
                        inst: &str,
                        spec: Option<&ServiceSpec>,
                        at: i64|
       -> Result<i64, ApiError> {
        let raw = spec.map(|s| serde_json::to_string(s).unwrap());
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
           VALUES (?1, 's1', 'r_dep', 'h', '', '[]', ?2, ?3, ?4, 1)",
          params![svc, at, raw, inst],
        )
        .map_err(sql_err)?;
        Ok(c.last_insert_rowid())
      };

      let d_null = insert_dep("app", "inst_a", None, t - 4000)?;
      let d1 = insert_dep("app", "inst_a", Some(&s1), t - 3000)?;
      let d2 = insert_dep("app", "inst_a", Some(&s2), t - 2000)?;
      let d3 = insert_dep("app", "inst_a", Some(&s3), t - 1000)?;
      let d_other = insert_dep("other", "inst_b", Some(&s1), t - 500)?;
      Ok((d1, d2, d3, d_null, d_other))
    })
    .await
    .unwrap();

  let view = service_file_diff(
    State(state.clone()),
    scoped_read_auth("scoped", &["app"]),
    Path("app".into()),
    Query(ServiceFileDiffQuery::default()),
  )
  .await
  .unwrap()
  .0;
  assert_eq!(view.from.id, d2);
  assert_eq!(view.to.id, d3);
  assert!(!view.no_history);
  let paths: Vec<&str> =
    view.files.iter().map(|f| f.path.as_str()).collect();
  assert_eq!(paths, ["/etc/a.conf", "/etc/z.conf"]);
  assert!(view.truncated);
  assert!(view.truncated_reason.is_some());
  assert!(view.files[0].truncated);

  let single = service_file_diff(
    State(state.clone()),
    scoped_read_auth("scoped", &["app"]),
    Path("app".into()),
    Query(ServiceFileDiffQuery {
      path: Some("/etc/a.conf".into()),
      from: Some(d1),
      to: Some(d2),
    }),
  )
  .await
  .unwrap()
  .0;
  assert_eq!(single.files.len(), 1);
  assert_eq!(single.files[0].path, "/etc/a.conf");
  assert_eq!(single.files[0].metadata_changes[0].path, "mode");
  assert_eq!(
    single.files[0].metadata_changes[0].before,
    Some(json!("0644"))
  );
  assert_eq!(
    single.files[0].metadata_changes[0].after,
    Some(json!("0600"))
  );

  let missing = service_file_diff(
    State(state.clone()),
    full_auth("reader"),
    Path("app".into()),
    Query(ServiceFileDiffQuery {
      path: None,
      from: Some(d_null),
      to: Some(d1),
    }),
  )
  .await
  .unwrap()
  .0;
  assert!(missing.no_history);
  assert!(missing.reason.is_some());

  let e_other = service_file_diff(
    State(state.clone()),
    scoped_read_auth("scoped", &["app"]),
    Path("app".into()),
    Query(ServiceFileDiffQuery {
      from: Some(d_other),
      to: Some(d3),
      path: None,
    }),
  )
  .await
  .unwrap_err()
  .0;
  let e_nonexist = service_file_diff(
    State(state),
    scoped_read_auth("scoped", &["app"]),
    Path("app".into()),
    Query(ServiceFileDiffQuery {
      from: Some(999_999),
      to: Some(d3),
      path: None,
    }),
  )
  .await
  .unwrap_err()
  .0;
  assert_eq!(e_other.code, ErrorCode::NotFound);
  assert_eq!(e_nonexist.code, ErrorCode::NotFound);
  assert!(!e_other.message.contains("other"));
}
