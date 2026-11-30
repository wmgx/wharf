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

#[test]
fn parse_and_edit_advanced_route_commands() {
  // 1. route upstream 增量编辑与清零
  let mut spec = sample_route();
  let cli = Cli::try_parse_from([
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
  ])
  .unwrap();
  let Command::Route(RouteCmd::Upstream(up_args)) = cli.command
  else {
    panic!("不是 route upstream");
  };
  apply_upstream_edits(&mut spec, &up_args).unwrap();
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
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "upstream",
    "api.example.test",
    "--rm-backup",
    "10.0.0.2:8080",
    "--retry-secs",
    "0",
    "--unset-max-in-flight",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Upstream(up_args2)) = cli.command
  else {
    panic!("不是 route upstream");
  };
  apply_upstream_edits(&mut spec, &up_args2).unwrap();
  assert_eq!(spec.upstream_backups, vec!["10.0.0.3:8080"]);
  assert_eq!(
    spec.upstream_retry.as_ref().unwrap().duration_secs,
    Some(0)
  );
  assert_eq!(spec.max_in_flight, None);

  // 2. route traffic 预设、上限、压缩、缓存、5xx 脱敏与 410 下线
  let cli = Cli::try_parse_from([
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
  ])
  .unwrap();
  let Command::Route(RouteCmd::Traffic(tr_args)) = cli.command else {
    panic!("不是 route traffic");
  };
  apply_traffic_edits(&mut spec, &tr_args).unwrap();
  assert_eq!(spec.profile, Some(RouteProfile::LargeUpload));
  assert_eq!(spec.max_body_mb, Some(4096));
  assert!(spec.compress);
  assert!(spec.cache_static);
  assert!(spec.mask_5xx);

  // 3. route cors 增量编辑与 clear
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "cors",
    "api.example.test",
    "--add-origin",
    "https://app.example.test",
    "--credentials",
    "--max-age",
    "900",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Cors(cors_args)) = cli.command else {
    panic!("不是 route cors");
  };
  apply_cors_edits(&mut spec, &cors_args).unwrap();
  let cors = spec.cors.as_ref().unwrap();
  assert_eq!(cors.origins, vec!["https://app.example.test"]);
  assert!(cors.credentials);
  assert_eq!(cors.max_age, Some(900));

  // 4. route well-known set & rm
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "well-known",
    "api.example.test",
    "--set",
    "/.well-known/atproto-did=did:plc:abc",
  ])
  .unwrap();
  let Command::Route(RouteCmd::WellKnown(wk_args)) = cli.command
  else {
    panic!("不是 route well-known");
  };
  apply_well_known_edits(&mut spec, &wk_args).unwrap();
  assert_eq!(
    spec.well_known.get("atproto-did").map(String::as_str),
    Some("did:plc:abc")
  );

  // 5. @server:<机> 白名单解析
  assert_eq!(
    parse_allow_ip_arg("@server:home").unwrap(),
    "@server:home"
  );
  assert_eq!(
    parse_allow_ip_arg("203.0.113.5").unwrap(),
    "203.0.113.5/32"
  );
  assert!(parse_allow_ip_arg("@server:bad name").is_err());

  // 6. service rm --routes 三种模式解析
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

  // 7. route ban、allow-me（含 `route allow-me` 别名）、service rm --routes 与 gateway forward --allow-ip 解析
  assert_eq!(parse_ttl_secs("4h").unwrap(), 14400);
  assert_eq!(parse_ttl_secs("30m").unwrap(), 1800);
  assert!(parse_ttl_secs("0m").is_err());
  assert!(parse_ttl_secs("10w").is_err());

  let app = command_paths::app();
  let (cli, _) = command_paths::parse(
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
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Route(RouteCmd::Ban(RouteBanCmd::Add { .. }))
  ));

  for argv in [
    vec![
      "wharf",
      "allow-me",
      "--route",
      "api.example.test",
      "--ttl",
      "4h",
    ],
    vec![
      "wharf",
      "route",
      "allow-me",
      "--forward",
      "edge:5432",
      "--ttl",
      "2h",
    ],
  ] {
    let (cli, _) = command_paths::parse(&app, &argv).unwrap();
    assert!(matches!(
      cli.command,
      Command::AllowMe { cmd: None, .. }
    ));
  }

  let (cli, _) = command_paths::parse(
    &app,
    &["wharf", "route", "allow-me", "list"],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::AllowMe {
      cmd: Some(AllowMeCmd::List),
      ..
    }
  ));

  let (cli, _) = command_paths::parse(
    &app,
    &["wharf", "service", "rm", "app", "--routes", "offline"],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Service(ServiceCmd::Rm {
      routes: Some(_),
      ..
    })
  ));

  let (cli, _) = command_paths::parse(
    &app,
    &[
      "wharf",
      "gateway",
      "forward",
      "edge",
      "--add",
      "5432=pg:5432",
      "--allow-ip",
      "@server:home",
    ],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Gateway(GatewayCmd::Forward { allow_ip, .. }) if allow_ip == vec!["@server:home"]
  ));
}
