use super::*;
use wharf_api_types::spec::Change;

#[test]
fn acl_uses_independent_credential_and_refuses_to_overwrite_later_policy()
 {
  let mut snap = Snapshot::default();
  snap
    .secrets
    .insert("TAILSCALE_OAUTH".into(), "fixture:read".into());
  assert!(
    acl_credential(&snap)
      .unwrap_err()
      .hint
      .unwrap()
      .contains(ACL_SECRET)
  );
  snap
    .secrets
    .insert(ACL_SECRET.into(), "fixture:write".into());
  assert_eq!(acl_credential(&snap).unwrap(), "fixture:write");
  assert!(
    rollback_policy("applied", "before", "applied", None).unwrap()
  );
  assert!(
    !rollback_policy("before", "before", "applied", None).unwrap()
  );
  assert!(
    rollback_policy("concurrent", "before", "applied", None).is_err()
  );
}

#[tokio::test]
async fn emergency_closes_business_preserves_core_and_existing_private_routes()
 {
  let mut state = crate::rules::tests::test_state();
  std::sync::Arc::get_mut(&mut state).unwrap().public_url =
    Some("https://core.example.test".into());
  state.db.call(|c| {
    use crate::db::{Write, apply_write};
    for (kind, name, spec) in [
      ("server", "s1", json!({})),
      ("gateway", "gw", json!({"kind":"caddy","server":"s1","default":true,"tls":"off"})),
      ("route", "core.example.test", json!({"hostname":"core.example.test","dns":"manual","upstream":"127.0.0.1:7700","gateway":"gw","auth":true})),
      ("route", "business.example.test", json!({"hostname":"business.example.test","dns":"manual","upstream":"127.0.0.1:8800","gateway":"gw"})),
      ("route", "private.example.test", json!({"hostname":"private.example.test","dns":"manual","upstream":"127.0.0.1:8800","gateway":"gw","internal":true})),
    ] {
      apply_write(c, &Write::Upsert {
        kind: kind.into(), name: name.into(), spec, meta: json!({}),
      })?;
    }
    Ok(())
  }).await.unwrap();
  let mut snap = snapshot::load(&state.db).await.unwrap();
  let changes = emergency::public_changes(&state, &snap).unwrap();
  let [Change::UpsertRoute { spec, .. }] = changes.as_slice() else {
    panic!("只应变更公网业务路由")
  };
  assert_eq!(spec.hostname, "business.example.test");
  assert_eq!(spec.internal_paths, ["/*"]);
  let business = &mut snap
    .world
    .routes
    .get_mut("business.example.test")
    .unwrap()
    .spec;
  business.upstream = None;
  business.redirect = Some("https://core.example.test".into());
  snap.secrets.insert(
    crate::render::route_auth_secret("core.example.test"),
    crate::render::BasicAuth::hash_input("fixture:fixture-password")
      .unwrap(),
  );
  let planned = emergency::plan(&state, snap, None).await.unwrap();
  assert!(planned.baseline_scope.is_none());
  assert!(!planned.writes.is_empty());
  let mut snap = snapshot::load(&state.db).await.unwrap();
  snap
    .world
    .routes
    .get_mut("business.example.test")
    .unwrap()
    .spec
    .internal = true;
  let empty = emergency::plan(&state, snap, None).await.unwrap();
  assert!(empty.baseline_scope.is_none());
  assert!(empty.writes.is_empty());
}

#[test]
fn ssh_rejects_unsafe_keys_and_requires_a_key_to_disable_password() {
  assert!(
    ssh_input("ops", &["ssh-ed25519 ZmFrZQ== fixture".into()], true)
      .is_ok()
  );
  assert!(ssh_input("ops", &[], true).is_err());
  assert!(
    ssh_input(
      "ops",
      &["command=bad ssh-ed25519 ZmFrZQ==".into()],
      false
    )
    .is_err()
  );
}

#[test]
fn host_firewall_timer_restores_prior_rules_without_agent() {
  use std::{fs, os::unix::fs::PermissionsExt, process::Command};
  let temp = tempfile::tempdir().unwrap();
  let root = temp.path().join("state");
  let units = temp.path().join("units");
  let bin = temp.path().join("bin");
  let table = temp.path().join("table");
  fs::create_dir(&units).unwrap();
  fs::create_dir(&bin).unwrap();
  fs::write(&table, "table inet wharf_host_guard { }\n").unwrap();
  let mock = |name, script| {
    let path = bin.join(name);
    fs::write(&path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
      .unwrap();
  };
  mock("flock", "#!/bin/sh\nexit 0\n");
  mock("systemctl", "#!/bin/sh\n[ \"$1\" != is-enabled ]\n");
  mock(
    "nft",
    r#"#!/bin/sh
case "$*" in
  'list tables') exit 0 ;;
  'list table inet wharf_host_guard') cat "$MOCK_TABLE" ;;
  '-c -f firewall.new') exit 0 ;;
  '-f firewall.new'|'-f firewall.restore')
    test -f "$MOCK_UNITS/wharf-protection-r_fixture.timer" || exit 9
    sed '/^delete table /d' "$2" >"$MOCK_TABLE" ;;
  *) exit 9 ;;
esac
"#,
  );
  let script = include_str!("host.sh")
    .replace("/var/lib/wharf/protection", root.to_str().unwrap())
    .replace("/etc/systemd/system", units.to_str().unwrap());
  let path = temp.path().join("host.sh");
  fs::write(&path, script).unwrap();
  let run = |script: &std::path::Path, args: &[&str]| {
    let result = Command::new("/bin/sh")
      .arg(script)
      .args(args)
      .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
      .env("MOCK_TABLE", &table)
      .env("MOCK_UNITS", &units)
      .output()
      .unwrap();
    assert!(
      result.status.success(),
      "{}",
      String::from_utf8_lossy(&result.stderr)
    );
  };
  run(
    &path,
    &["apply", "r_fixture", "45", "firewall", "ip 203.0.113.0/24"],
  );
  assert!(
    fs::read_to_string(&table)
      .unwrap()
      .contains("ip saddr 203.0.113.0/24 drop")
  );
  let undo = root.join("r_fixture/undo");
  run(&undo, &[]);
  assert_eq!(
    fs::read_to_string(table).unwrap(),
    "table inet wharf_host_guard { }\n"
  );
  assert!(root.join("r_fixture/rolled-back").exists());
}

#[test]
fn isolation_only_programs_the_selected_container_namespace() {
  use std::{fs, os::unix::fs::PermissionsExt, process::Command};
  let temp = tempfile::tempdir().unwrap();
  let base = temp.path();
  for dir in ["bin", "units"] {
    fs::create_dir(base.join(dir)).unwrap();
  }
  for (name, content) in [
    ("systemctl", "exit 0"),
    ("flock", "exit 0"),
    ("mount", "exit 0"),
    ("umount", "exit 0"),
    ("nft", "exit 12"),
    (
      "stat",
      "case \"$3\" in /proc/1/ns/net) echo 1 ;; *) echo 2 ;; esac",
    ),
    (
      "docker",
      r#"case "$*" in
      *com.docker.compose.project*) echo app ;;
      *HostConfig.Privileged*) echo 'false private null' ;;
      *'range .Mounts'*) echo /srv/app ;;
      *'NetworkSettings.SandboxKey'*) echo 'fixture-id 32 bridge /run/docker/netns/fixture' ;;
      'ps --no-trunc -q') echo fixture-id ;;
      *) exit 12 ;;
    esac"#,
    ),
    (
      "nsenter",
      r#"[ "$1" = "--net=$MOCK_BASE/state/r_iso/netns" ] || exit 12
    shift
    case "$*" in
      'nft list table inet wharf_isolated') exit 1 ;;
      'nft -c -f network.new') exit 0 ;;
      'nft -f network.new') cat "$3" >"$MOCK_BASE/applied-rules" ;;
      *) exit 12 ;;
    esac"#,
    ),
  ] {
    let path = base.join("bin").join(name);
    fs::write(&path, format!("#!/bin/sh\n{content}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
      .unwrap();
  }
  let contents = include_str!("host.sh")
    .replace(
      "/var/lib/wharf/protection",
      base.join("state").to_str().unwrap(),
    )
    .replace(
      "/etc/systemd/system",
      base.join("units").to_str().unwrap(),
    );
  let script = base.join("fixture.sh");
  fs::write(&script, contents).unwrap();
  let result = Command::new("/bin/sh")
    .arg(script)
    .args(["apply", "r_iso", "45", "isolate", "app-1", "1", "app"])
    .env("PATH", format!("{}/bin:/usr/bin:/bin", base.display()))
    .env("MOCK_BASE", base)
    .output()
    .unwrap();
  assert!(
    result.status.success(),
    "{}",
    String::from_utf8_lossy(&result.stderr)
  );
  let rules = fs::read_to_string(base.join("applied-rules")).unwrap();
  assert!(rules.contains("hook input priority -10; policy drop"));
  assert!(rules.contains("hook output priority -10; policy drop"));
}

#[tokio::test]
async fn protected_plan_requires_admin_and_armed_apply_on_server() {
  use wharf_api_types::plan::ApplyRequest;
  let state = crate::rules::tests::test_state();
  let snap = Snapshot::default();
  let mut builder = Builder::default();
  builder.step(
    vec![],
    "紧急关门",
    Step::Protected {
      operation: Box::new(ProtectedOperation::ClosePublic),
    },
  );
  let planned = planner::finish_plan(
    &snap,
    &snap.world,
    builder,
    vec![],
    BTreeSet::new(),
    None,
  );
  assert!(planned.baseline_scope.is_none());
  planner::save(&state, &planned).await.unwrap();
  let request = ApplyRequest {
    plan_id: planned.plan.plan_id,
    confirm: vec![],
    skip_snapshot: false,
    verify_before_dns: None,
    confirm_within_secs: None,
    wait_lock_secs: None,
  };
  let mut auth = Auth {
    name: "fixture".into(),
    perms: BTreeSet::from([Perm::Apply]),
    expires_at: None,
    allowed_from: vec![],
    services: None,
    human: false,
  };
  let actor = || "fixture".to_string();
  let err = crate::apply::start(
    state.clone(),
    request.clone(),
    &auth.perms,
    Some((&auth, actor())),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Forbidden);
  auth.perms.insert(Perm::Admin);
  let err = crate::apply::start(
    state,
    request,
    &auth.perms,
    Some((&auth, actor())),
  )
  .await
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::ConfirmRequired);
}
