use clap::Parser;
use wharf_api_types::spec::{
  RemoveServiceRoutes, RouteProfile, RouteSpec, UpstreamProtocol,
};

use super::*;
use crate::{
  Cli, Command, GatewayCmd, RouteCmd, ServiceCmd, command_paths,
  commands::ip_acl::{AllowMeCmd, RouteBanCmd, parse_ttl_secs},
};

fn sample_route() -> RouteSpec {
  RouteSpec {
    hostname: "api.example.test".into(),
    upstream: Some("10.0.0.1:8080".into()),
    ..Default::default()
  }
}

#[inline(never)]
fn parse_cli(argv: &[&str]) -> Command {
  Cli::try_parse_from(argv).unwrap().command
}

#[inline(never)]
fn parse_grouped(app: &clap::Command, argv: &[&str]) -> Command {
  command_paths::parse(app, argv).unwrap().0.command
}

#[inline(never)]
fn check_upstream_edits(spec: &mut RouteSpec) {
  let Command::Route(RouteCmd::Upstream(up_args)) = parse_cli(&[
    "wharf",
    "route",
    "upstream",
    "api.example.test",
    "--protocol",
    "grpcs",
    "--tls-insecure",
    "--add-backup",
    "10.0.0.2:8080",
    "--add-backup",
    "10.0.0.3:8080",
    "--retry-secs",
    "10",
    "--retry-interval-ms",
    "400",
    "--retries",
    "3",
    "--timeout-secs",
    "60",
    "--max-in-flight",
    "32",
  ]) else {
    panic!("不是 route upstream");
  };
  apply_upstream_edits(spec, &up_args).unwrap();
  assert_eq!(spec.upstream_protocol, Some(UpstreamProtocol::Grpcs));
  assert!(spec.upstream_tls_insecure);
  assert_eq!(
    spec.upstream_backups,
    vec!["10.0.0.2:8080", "10.0.0.3:8080"]
  );
  let retry = spec.upstream_retry.as_ref().unwrap();
  assert_eq!(retry.duration_secs, Some(10));
  assert_eq!(retry.interval_ms, Some(400));
  assert_eq!(retry.retries, Some(3));
  assert!(!retry.non_idempotent);
  assert_eq!(spec.upstream_timeout_secs, Some(60));
  assert_eq!(spec.max_in_flight, Some(32));

  // 移除单个 backup + 关闭重试
  let Command::Route(RouteCmd::Upstream(up_args2)) = parse_cli(&[
    "wharf",
    "route",
    "upstream",
    "api.example.test",
    "--rm-backup",
    "10.0.0.2:8080",
    "--retry-secs",
    "0",
    "--unset-max-in-flight",
  ]) else {
    panic!("不是 route upstream");
  };
  apply_upstream_edits(spec, &up_args2).unwrap();
  assert_eq!(spec.upstream_backups, vec!["10.0.0.3:8080"]);
  assert_eq!(
    spec.upstream_retry.as_ref().unwrap().duration_secs,
    Some(0)
  );
  assert_eq!(spec.max_in_flight, None);
}

#[inline(never)]
fn check_traffic_cors_well_known(spec: &mut RouteSpec) {
  let Command::Route(RouteCmd::Traffic(tr_args)) = parse_cli(&[
    "wharf",
    "route",
    "traffic",
    "api.example.test",
    "--profile",
    "large-upload",
    "--max-body-mb",
    "4096",
    "--compress",
    "--cache-static",
    "--mask-5xx",
  ]) else {
    panic!("不是 route traffic");
  };
  apply_traffic_edits(spec, &tr_args).unwrap();
  assert_eq!(spec.profile, Some(RouteProfile::LargeUpload));
  assert_eq!(spec.max_body_mb, Some(4096));
  assert!(spec.compress);
  assert!(spec.cache_static);
  assert!(spec.mask_5xx);

  let Command::Route(RouteCmd::Cors(cors_args)) = parse_cli(&[
    "wharf",
    "route",
    "cors",
    "api.example.test",
    "--add-origin",
    "https://app.example.test",
    "--credentials",
    "--max-age",
    "900",
  ]) else {
    panic!("不是 route cors");
  };
  apply_cors_edits(spec, &cors_args).unwrap();
  let cors = spec.cors.as_ref().unwrap();
  assert_eq!(cors.origins, vec!["https://app.example.test"]);
  assert!(cors.credentials);
  assert_eq!(cors.max_age, Some(900));

  let Command::Route(RouteCmd::WellKnown(wk_args)) = parse_cli(&[
    "wharf",
    "route",
    "well-known",
    "api.example.test",
    "--set",
    "/.well-known/atproto-did=did:plc:abc",
  ]) else {
    panic!("不是 route well-known");
  };
  apply_well_known_edits(spec, &wk_args).unwrap();
  assert_eq!(
    spec.well_known.get("atproto-did").map(String::as_str),
    Some("did:plc:abc")
  );

  let Command::Route(RouteCmd::Bearer(bearer_args)) = parse_cli(&[
    "wharf",
    "route",
    "bearer",
    "api.example.test",
    "--enable",
    "--passthrough",
    "--set",
    "Notes-App=AI_NOTES_KEY",
  ]) else {
    panic!("不是 route bearer");
  };
  apply_bearer_edits(spec, &bearer_args).unwrap();
  let bearer = spec.oidc_bearer.as_ref().unwrap();
  assert!(bearer.passthrough);
  assert_eq!(
    bearer.clients.get("notes-app").map(String::as_str),
    Some("AI_NOTES_KEY")
  );

  let Command::Route(RouteCmd::Bearer(bearer_off)) = parse_cli(&[
    "wharf",
    "route",
    "bearer",
    "api.example.test",
    "--off",
  ]) else {
    panic!("不是 route bearer");
  };
  apply_bearer_edits(spec, &bearer_off).unwrap();
  assert!(spec.oidc_bearer.is_none());
}

#[inline(never)]
fn check_ban_allow_me_and_forward() {
  assert_eq!(parse_ttl_secs("4h").unwrap(), 14400);
  assert_eq!(parse_ttl_secs("30m").unwrap(), 1800);
  assert!(parse_ttl_secs("0m").is_err());
  assert!(parse_ttl_secs("10w").is_err());

  let app = command_paths::app();
  assert!(matches!(
    parse_grouped(
      &app,
      &[
        "wharf",
        "route",
        "ban",
        "add",
        "203.0.113.7",
        "--route",
        "api.example.test",
        "--ttl",
        "2h",
      ],
    ),
    Command::Route(RouteCmd::Ban(RouteBanCmd::Add { .. }))
  ));

  assert!(matches!(
    parse_grouped(&app, &["wharf", "route", "ban", "auto", "show"]),
    Command::Route(RouteCmd::Ban(RouteBanCmd::Auto(_)))
  ));

  for argv in [
    &[
      "wharf",
      "allow-me",
      "--route",
      "api.example.test",
      "--ttl",
      "4h",
    ][..],
    &[
      "wharf",
      "route",
      "allow-me",
      "--forward",
      "edge:5432",
      "--ttl",
      "2h",
    ][..],
  ] {
    assert!(matches!(
      parse_grouped(&app, argv),
      Command::AllowMe { cmd: None, .. }
    ));
  }

  assert!(matches!(
    parse_grouped(&app, &["wharf", "route", "allow-me", "list"]),
    Command::AllowMe {
      cmd: Some(AllowMeCmd::List),
      ..
    }
  ));

  assert!(matches!(
    parse_grouped(
      &app,
      &["wharf", "service", "rm", "app", "--routes", "offline"],
    ),
    Command::Service(ServiceCmd::Rm {
      routes: Some(_),
      ..
    })
  ));

  assert!(matches!(
    parse_grouped(
      &app,
      &[
        "wharf",
        "gateway",
        "forward",
        "edge",
        "--listen",
        "5432",
        "--service",
        "pg",
        "--port",
        "db",
        "--allow-ip",
        "@server:home",
      ],
    ),
    Command::Gateway(GatewayCmd::Forward {
      listen: Some(5432),
      service: Some(ref svc),
      port: Some(ref port),
      ref allow_ip,
      ..
    }) if svc == "pg"
      && port == "db"
      && allow_ip == &vec!["@server:home".to_string()]
  ));
}

#[test]
fn parse_and_edit_advanced_route_commands() {
  let mut spec = sample_route();
  check_upstream_edits(&mut spec);
  check_traffic_cors_well_known(&mut spec);

  assert_eq!(
    parse_allow_ip_arg("@server:home").unwrap(),
    "@server:home"
  );
  assert_eq!(
    parse_allow_ip_arg("203.0.113.5").unwrap(),
    "203.0.113.5/32"
  );
  assert!(parse_allow_ip_arg("@server:bad name").is_err());

  assert_eq!(
    parse_remove_service_routes("delete", None, None).unwrap(),
    RemoveServiceRoutes::Delete
  );
  assert_eq!(
    parse_remove_service_routes(
      "redirect=https://new.example.test",
      Some(302),
      None
    )
    .unwrap(),
    RemoveServiceRoutes::Redirect {
      target: "https://new.example.test".into(),
      status: Some(302),
    }
  );
  assert_eq!(
    parse_remove_service_routes("offline", None, None).unwrap(),
    RemoveServiceRoutes::Offline { page: None }
  );
  assert!(
    parse_remove_service_routes("offline", Some(301), None).is_err()
  );

  check_ban_allow_me_and_forward();
}
