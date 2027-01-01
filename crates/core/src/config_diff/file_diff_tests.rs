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
  redact::{
    diff_values, mask_plain, redact_lines, redact_value, safe_value,
  },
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
    "actions": { "set": "ops", "secret": "ACT_KEY_V1" }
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
    "actions": { "set": "ops", "secret": "ACT_KEY_V2" }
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
  assert_eq!(
    by_path["actions.secret"].before,
    Some(json!("ACT_KEY_V1"))
  );
  assert_eq!(
    by_path["actions.secret"].after,
    Some(json!("ACT_KEY_V2"))
  );
  assert!(!by_path["actions.secret"].redacted);

  // URL 类字符串（含非纯引用）按默认隐藏规则全部打码。
  for path in
    ["env.API_KEY", "env.DSN", "env.SAFE_DSN", "heartbeat.token"]
  {
    let f = by_path[path];
    assert!(f.redacted, "{path}");
    assert!(f.hidden_change, "{path}");
    assert_eq!(
      f.note.as_deref(),
      Some("已变更（值已隐藏）"),
      "{path}"
    );
  }

  // 路由 tls_key 密钥引用名保留；误填明文密钥则打码。
  let (route_fields, _) = diff_values(
    "route",
    "app.example.test",
    &json!({ "tls_key": "CERT_KEY_V1", "sso": { "oidc": { "access_token_ttl_secs": 1800 } } }),
    &json!({ "tls_key": "CERT_KEY_V2", "sso": { "oidc": { "access_token_ttl_secs": 3600 } } }),
  );
  let r_map: BTreeMap<&str, &DiffFieldChange> =
    route_fields.iter().map(|f| (f.path.as_str(), f)).collect();
  assert_eq!(r_map["tls_key"].before, Some(json!("CERT_KEY_V1")));
  assert_eq!(r_map["tls_key"].after, Some(json!("CERT_KEY_V2")));
  assert_eq!(
    r_map["sso.oidc.access_token_ttl_secs"].after,
    Some(json!(3600))
  );
  let (bad_ref, bad_red) = redact_value(
    "service",
    "app",
    "",
    &json!({ "actions": { "secret": old_secret } }),
  );
  assert!(bad_red);
  assert_eq!(bad_ref["actions"]["secret"], json!("***"));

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

#[test]
fn multiline_sensitive_fields_never_bypass_path_redaction() {
  let old_env_secret = "line1_old_secret\nline2_old_secret";
  let new_env_secret = "line1_new_secret\nline2_new_secret";
  let old_hb = "hb_multiline_old\nsecond_line";
  let new_hb = "hb_multiline_new\nsecond_line";
  let old_auth = "Bearer multi_old\nextra_old";
  let new_auth = "Bearer multi_new\nextra_new";

  let before = json!({
    "env": { "API_SECRET": old_env_secret },
    "heartbeat": { "token": old_hb },
    "auth": { "header": "Authorization", "value": old_auth }
  });
  let after = json!({
    "env": { "API_SECRET": new_env_secret },
    "heartbeat": { "token": new_hb },
    "auth": { "header": "Authorization", "value": new_auth }
  });

  // 修改路径：不得进入 multiline_field_diff 泄露明文。
  let (fields, _) = diff_values("service", "app", &before, &after);
  let dumped = serde_json::to_string(&fields).unwrap();
  for secret in [
    "line1_old_secret",
    "line2_old_secret",
    "line1_new_secret",
    "line2_new_secret",
    "hb_multiline_old",
    "hb_multiline_new",
    "multi_old",
    "multi_new",
  ] {
    assert!(!dumped.contains(secret), "diff_values leaked {secret}");
  }
  for f in &fields {
    assert!(
      f.lines.is_empty(),
      "expected whole-value mask for {}",
      f.path
    );
    assert_eq!(f.before, Some(json!("***")), "{}", f.path);
    assert_eq!(f.after, Some(json!("***")), "{}", f.path);
    assert!(f.redacted, "{}", f.path);
    assert!(f.hidden_change, "{}", f.path);
    assert_eq!(f.note.as_deref(), Some("已变更（值已隐藏）"));
  }

  // 新增/删除路径（含 var 敏感变量多行值）：同样整值打码。
  let (added_masked, red_added) =
    redact_value("service", "app", "", &after);
  assert!(red_added);
  assert_eq!(added_masked["env"]["API_SECRET"], json!("***"));
  assert_eq!(added_masked["heartbeat"]["token"], json!("***"));
  assert_eq!(added_masked["auth"]["value"], json!("***"));

  let (var_masked, red_var) = redact_value(
    "var",
    "DB_PASSWORD",
    "",
    &json!({ "value": "pw_line_1\npw_line_2" }),
  );
  assert!(red_var);
  assert_eq!(var_masked["value"], json!("***"));
}

#[test]
fn safe_value_allowlist_and_unclassified_fields_default_hidden() {
  // 1) safe_value 白名单与敏感键规则。
  for (k, v) in [
    ("ENABLED", "true"),
    ("ENABLED", "false"),
    ("OPT", "yes"),
    ("OPT", "no"),
    ("OPT", "on"),
    ("OPT", "off"),
    ("OPT", "null"),
    ("PORT", "8080"),
    ("PORT", "65535"),
    ("RATIO", "12.34"),
    ("TIMEOUT", "10s"),
    ("MEMORY", "512m"),
    ("PORT_MAP", "8080:80"),
    ("LOG_LEVEL", "debug"),
    ("NODE_ENV", "production"),
    ("RESTART", "unless-stopped"),
    ("DB_PASSWORD", "[[DB_PASS]]"),
    ("PGPASSWORD", "[[PG_PASS]]"),
    ("MYSQL_PWD", "[[MY_PASS]]"),
  ] {
    assert!(safe_value(k, v), "expected safe: {k}={v}");
  }
  for (k, v) in [
    ("DB_PASSWORD", "true"),
    ("DB_PASSWORD", "8080"),
    ("DB_PASSWORD", "debug"),
    ("PGPASSWORD", "plain"),
    ("MYSQL_PWD", "plain"),
    ("PIN_CODE", "123456"),
    ("COUNT", "123456"),
    ("API_URL", "https://example.test"),
    ("HOST", "db.internal"),
    ("CFG_PATH", "/etc/app.conf"),
    ("NOTE", "hello world"),
    ("VAR", "${DB_PASS}"),
    ("VAR", "my$pass"),
    ("TOKEN", "Bearer [[TOK]]"),
  ] {
    assert!(!safe_value(k, v), "expected hidden: {k}={v}");
  }

  // 2) 未归类的新字段与自由文本字段默认隐藏。
  let before = json!({
    "env": {
      "DB_PASSWORD": "my$pass_old",
      "TOKEN_REF": "[[DB_PASS_V1]]",
      "BRACE_VAR": "${DB_PASS_V1}",
      "PGPASSWORD": "pg_old",
      "MYSQL_PWD": "my_old"
    },
    "init_cmd": "mysql -u root -p init_pw_old app && curl -uadmin:curl_old https://ghp_fixturetokold123456@github.com/org/repo",
    "command": ["redis-cli", "-a", "cmd_tok_old", "postgres://u:my$pass_old@db/x"],
    "monitor": { "headers": { "X-Api-Key": "mon_key_old" } },
    "future_unclassified": "plain_future_old",
    "future_pin": 123456,
    "future_nested": { "token": "nested_old" }
  });
  let after = json!({
    "env": {
      "DB_PASSWORD": "my$pass_new",
      "TOKEN_REF": "[[DB_PASS_V2]]",
      "BRACE_VAR": "${DB_PASS_V2}",
      "PGPASSWORD": "pg_new",
      "MYSQL_PWD": "my_new"
    },
    "init_cmd": "mysql -u root -p init_pw_new app && curl -uadmin:curl_new https://ghp_fixturetoknew654321@github.com/org/repo",
    "command": ["redis-cli", "-a", "cmd_tok_new", "postgres://u:my$pass_new@db/x"],
    "monitor": { "headers": { "X-Api-Key": "mon_key_new" } },
    "future_unclassified": "plain_future_new",
    "future_pin": 654321,
    "future_nested": { "token": "nested_new" }
  });

  let (fields, _) = diff_values("service", "app", &before, &after);
  let dumped = serde_json::to_string(&fields).unwrap();
  for secret in [
    "my$pass_old",
    "my$pass_new",
    "${DB_PASS_V1}",
    "${DB_PASS_V2}",
    "pg_old",
    "pg_new",
    "my_old",
    "my_new",
    "init_pw_old",
    "init_pw_new",
    "curl_old",
    "curl_new",
    "ghp_fixturetokold123456",
    "ghp_fixturetoknew654321",
    "cmd_tok_old",
    "cmd_tok_new",
    "mon_key_old",
    "mon_key_new",
    "plain_future_old",
    "plain_future_new",
    "123456",
    "654321",
    "nested_old",
    "nested_new",
  ] {
    assert!(!dumped.contains(secret), "leaked {secret} in {dumped}");
  }

  let by_path: BTreeMap<&str, &DiffFieldChange> =
    fields.iter().map(|f| (f.path.as_str(), f)).collect();
  assert_eq!(
    by_path["env.TOKEN_REF"].after,
    Some(json!("[[DB_PASS_V2]]"))
  );
  for path in [
    "env.DB_PASSWORD",
    "env.BRACE_VAR",
    "env.PGPASSWORD",
    "env.MYSQL_PWD",
    "monitor.headers.X-Api-Key",
    "init_cmd",
    "command",
    "future_unclassified",
    "future_pin",
    "future_nested.token",
  ] {
    assert!(
      by_path[path].hidden_change,
      "expected hidden_change for {path}"
    );
  }

  // Route 自由文本（caddy/headers/well_known/share_pin_hash）与 Server build_env 默认隐藏。
  let (r_fields, _) = diff_values(
    "route",
    "app.example.test",
    &json!({
      "caddy": "header /api/* Authorization \"Bearer caddy_old\"\ntls { dns cloudflare cf_old }",
      "headers": {
        "request_set": { "Authorization": "Bearer req_old" },
        "response_set": { "Set-Cookie": "sid=resp_old" }
      },
      "well_known": { "verify": "wk_secret_old" },
      "share_pin_hash": "hash_old_1"
    }),
    &json!({
      "caddy": "header /api/* Authorization \"Bearer caddy_new\"\ntls { dns cloudflare cf_new }",
      "headers": {
        "request_set": { "Authorization": "Bearer req_new" },
        "response_set": { "Set-Cookie": "sid=resp_new" }
      },
      "well_known": { "verify": "wk_secret_new" },
      "share_pin_hash": "hash_new_2"
    }),
  );
  let r_dump = serde_json::to_string(&r_fields).unwrap();
  for secret in [
    "caddy_old",
    "caddy_new",
    "cf_old",
    "cf_new",
    "req_old",
    "req_new",
    "resp_old",
    "resp_new",
    "wk_secret_old",
    "wk_secret_new",
    "hash_old_1",
    "hash_new_2",
  ] {
    assert!(!r_dump.contains(secret), "route leaked {secret}");
  }
  let (srv_fields, _) = diff_values(
    "server",
    "s1",
    &json!({ "build_env": { "CI_TOKEN": "build_old" } }),
    &json!({ "build_env": { "CI_TOKEN": "build_new" } }),
  );
  assert_eq!(srv_fields[0].after, Some(json!("***")));
  assert!(srv_fields[0].hidden_change);
}

#[test]
fn stateless_file_redaction_covers_all_leak_paths_without_cross_line_bleed()
 {
  // 无跨行状态：注释含 PEM 头、Caddy 块内未配对 `{`、空 `API_TOKEN=` 均不得抹掉后续正常行；
  // YAML 嵌套节头保留且安全值放行；全部复审漏网写法均不得泄露明文。
  let lines = [
    "# format: -----BEGIN PRIVATE KEY-----",
    "PORT=8080",
    "basic_auth {",
    "  # user {hash",
    "  alice $2a$14$oldhashvalue",
    "}",
    "LOG_LEVEL=debug",
    "auth:",
    "  issuer: https://idp.example.test",
    "  timeout: 10s",
    "secrets:",
    "  app_cfg:",
    "    file: ./a.json",
    "webhook:",
    "  retries: 3",
    "[database]",
    "API_TOKEN=",
    "",
    "SGVsbG8=",
    "YWJj==",
    "ghp_fixturetoken12345678=8080",
    "alice:12345",
    "https://ghp_fixturetokold123456@github.com/org/repo",
    "db_password:",
    "  next_line_plain",
    "api_secret: |",
    "  block_scalar_line1",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "PGP_BODY_SECRET_DATA",
    "-----END PGP PRIVATE KEY BLOCK-----",
    "command: [\"--password=cmd_arr_pw\"]",
    "command: [\"--token\", \"cmd_arr_tok\"]",
    "command: [\"redis-cli\", \"-a\", \"cmd_redis_pw\"]",
    "curl -uadmin:curl_inline_pw https://example.test",
    "redis-cli -aredis_inline_pw PING",
    "header /api/* Authorization \"Bearer caddy_path_tok\"",
    "header @api X-Api-Key \"caddy_matcher_key\"",
    "tls { dns cloudflare cf_inline_tok }",
    "\"api_keys\": [",
    "  \"plain_k1\"",
    "]",
    "password = \"\"\"",
    "toml_multi_plain",
    "\"\"\"",
    "password: \"yaml_multi_1",
    "  yaml_multi_2\"",
    "{\"api_key\":123456}",
    "\"api_key\": 123456,",
    "{\"a\":1,\"password\":\"compact_pw\",\"api_key\":\"compact_ak\"}",
    "PORT=8080 SECRET=multi_kv_pw",
    "PGPASSWORD=pg_file_pw",
    "MYSQL_PWD=my_file_pw",
    "ENV API_SECRET docker_env_pw",
    "  - \"DB_PASSWORD=quoted_compose_pw\"",
    "DB_PASS=[[KEEP_REF]]",
  ];
  let (masked, red) = redact_lines(&lines);
  assert!(red);
  let joined = masked.join("\n");

  // 绝不泄露任何审查漏网凭据。
  for secret in [
    "oldhashvalue",
    "idp.example.test",
    "./a.json",
    "SGVsbG8",
    "YWJj",
    "ghp_fixturetoken12345678",
    "12345",
    "ghp_fixturetokold123456",
    "next_line_plain",
    "block_scalar_line1",
    "PGP_BODY_SECRET_DATA",
    "cmd_arr_pw",
    "cmd_arr_tok",
    "cmd_redis_pw",
    "curl_inline_pw",
    "redis_inline_pw",
    "caddy_path_tok",
    "caddy_matcher_key",
    "cf_inline_tok",
    "plain_k1",
    "toml_multi_plain",
    "yaml_multi_1",
    "yaml_multi_2",
    "123456",
    "compact_pw",
    "compact_ak",
    "multi_kv_pw",
    "pg_file_pw",
    "my_file_pw",
    "docker_env_pw",
    "quoted_compose_pw",
  ] {
    assert!(
      !joined.contains(secret),
      "redact_lines leaked {secret}:\n{joined}"
    );
  }

  // 结构行、节头、后续安全行与纯引用均正确保留（无跨行状态泄漏）。
  for expected in [
    "PORT=8080",
    "LOG_LEVEL=debug",
    "auth:",
    "  timeout: 10s",
    "secrets:",
    "  app_cfg:",
    "webhook:",
    "  retries: 3",
    "[database]",
    "DB_PASS=[[KEEP_REF]]",
  ] {
    assert!(
      masked.iter().any(|l| l == expected),
      "missing expected line `{expected}` in:\n{joined}"
    );
  }
}

#[test]
fn dp_fallback_shifted_ordinary_lines_not_marked_hidden() {
  use std::fmt::Write as _;

  let mut old_content = String::new();
  let mut new_content = String::from("HEADER=1\n");
  for i in 0..1050 {
    let _ = writeln!(old_content, "line_{i}=8080");
    let _ = writeln!(new_content, "line_{i}=8080");
  }
  old_content.push_str("TAIL=1\n");
  new_content.push_str("TAIL=2\n");

  let f1 = [make_file("/etc/app.conf", &old_content, None)];
  let f2 = [make_file("/etc/app.conf", &new_content, None)];
  let (entries, trunc, _) =
    diff_managed_files("部署 #1", "部署 #2", &f1, &f2, None).unwrap();
  assert!(trunc);
  assert_eq!(entries.len(), 1);
  assert_eq!(entries[0].hidden_changes, 0);
  assert!(!entries[0].redacted);
  assert!(!entries[0].diff.contains("已变更（值已隐藏）"));
}

#[test]
fn plain_fields_and_keys_do_not_leak_embedded_credentials() {
  for raw in [
    "https://user:plainpass@up.example.test",
    "/health?token=plainpass",
    "轮换 ghp_plainpass0123456789",
  ] {
    assert_eq!(mask_plain(raw).0, "***", "{raw}");
  }
  for raw in ["nginx:1.27", "app.example.test", "升级镜像，确认？"]
  {
    assert_eq!(mask_plain(raw), (raw.to_string(), false));
  }
  let (lines, _) = redact_lines(&[
    "\"a1b2c3d4e5f6a7b8c9d0e1f2\": true",
    "[a1b2c3d4e5f6a7b8c9d0]",
    "debug: true",
  ]);
  assert_eq!(lines, ["***", "***", "debug: true"]);
}
