use clap::Parser;

use super::*;

#[test]
fn duplicate_add_rejected_and_set_read_only_guarded() {
  let existing = vec![DnsRecordView {
    id: "home.example.test-a".into(),
    spec: ManagedDnsSpec {
      hostname: "home.example.test".into(),
      record_type: ManagedDnsType::A,
      content: "203.0.113.1".into(),
      ttl: Some(300),
      proxied: false,
      priority: None,
      weight: None,
      port: None,
    },
    resolved_content: Some("203.0.113.1".into()),
    resolve_error: None,
    account: Some("cf".into()),
    zone: Some("example.test".into()),
    version: 1,
  }];
  let err = check_add_id_free(
    &existing,
    "home.example.test-a",
    ManagedDnsType::A,
  )
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);
  assert!(err.hint.unwrap().contains("wharf network dns set"));

  let empty = SetEdits {
    value: None,
    ttl: None,
    unset_ttl: false,
    proxied: false,
    no_proxied: false,
    priority: None,
    weight: None,
    port: None,
  };
  assert!(!empty.has_edits());
  let apply_only = ApplyFlags {
    apply: true,
    ..Default::default()
  };
  assert_eq!(
    apply_only.check_read_only().unwrap_err().code,
    ErrorCode::InvalidInput
  );

  let mut spec = existing[0].spec.clone();
  let edits = SetEdits {
    value: Some("@server:s1".into()),
    ttl: None,
    unset_ttl: true,
    proxied: true,
    no_proxied: false,
    priority: None,
    weight: None,
    port: None,
  };
  assert!(edits.has_edits());
  edits.apply_to(&mut spec);
  assert_eq!(spec.content, "@server:s1");
  assert_eq!(spec.ttl, None);
  assert!(spec.proxied);
}

#[test]
fn import_builds_route_or_dns_and_rejects_external_to_route() {
  let route_item = DnsDiscoverItem {
    account: "cf".into(),
    zone: "example.test".into(),
    remote_id: "r1".into(),
    hostname: "legacy.example.test".into(),
    record_type: ManagedDnsType::A,
    content: "203.0.113.10".into(),
    ttl: 120,
    proxied: false,
    priority: None,
    weight: None,
    port: None,
    matched_server: Some("s1".into()),
    matched_gateway: Some("edge".into()),
    conflict_with: None,
    suggested_mode: DnsDiscoverMode::Route,
  };
  let ext_item = DnsDiscoverItem {
    hostname: "ext.example.test".into(),
    content: "198.51.100.9".into(),
    matched_server: None,
    matched_gateway: None,
    suggested_mode: DnsDiscoverMode::Dns,
    ..route_item.clone()
  };
  let err = build_import_change(
    &ext_item,
    &[],
    None,
    false,
    Some(RouteImportOpts {
      service: Some("app".into()),
      upstream: None,
      gateway: None,
      port: None,
    }),
  )
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::InvalidInput);

  let route_change = build_import_change(
    &route_item,
    &[],
    None,
    false,
    Some(RouteImportOpts {
      service: Some("app".into()),
      upstream: None,
      gateway: None,
      port: None,
    }),
  )
  .unwrap();
  assert!(matches!(
    route_change,
    Change::UpsertRoute { spec, .. }
      if spec.hostname == "legacy.example.test"
        && spec.gateway.as_deref() == Some("edge")
        && spec.dns_ttl == Some(120)
  ));

  let follow_change =
    build_import_change(&route_item, &[], None, true, None).unwrap();
  assert!(matches!(
    follow_change,
    Change::UpsertDnsRecord { id, spec }
      if id == "legacy.example.test-a" && spec.content == "@server:s1"
  ));
}

#[test]
fn cli_parses_route_dns_flag_and_network_dns_paths() {
  let parsed = crate::Cli::try_parse_from([
    "wharf",
    "route",
    "add",
    "ext.example.test",
    "--service",
    "app",
    "--dns",
    "manual",
  ])
  .unwrap();
  assert!(matches!(
    parsed.command,
    crate::Command::Route(crate::RouteCmd::Add {
      dns: Some(ref m),
      ..
    }) if m == "manual"
  ));

  let app = crate::command_paths::app();
  for argv in [
    vec!["wharf", "dns", "--help"],
    vec!["wharf", "network", "dns", "--help"],
    vec!["wharf", "network", "dns", "migrate-zone", "--help"],
  ] {
    let err = match crate::command_paths::parse(&app, &argv) {
      Err(err) => err,
      Ok(_) => panic!("{argv:?}"),
    };
    assert_eq!(
      err.kind(),
      clap::error::ErrorKind::DisplayHelp,
      "{argv:?}"
    );
  }

  let scope =
    serde_json::json!({"perms":["read","plan"],"services":["app"]});
  let global = serde_json::json!({"perms":["read"],"services":[]});
  assert_eq!(
    crate::describe::usable(&["dns".into()], &scope)["commands"],
    serde_json::json!([])
  );
  assert!(
    crate::describe::usable(&["dns".into()], &global)["commands"]
      .as_array()
      .unwrap()
      .iter()
      .any(|c| c["command"] == "wharf dns set"
        && c["usable_mode"] == "read_only")
  );
}
