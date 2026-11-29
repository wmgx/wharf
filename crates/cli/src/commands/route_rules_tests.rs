use clap::Parser;

use super::*;
use crate::{Cli, Command, RouteCmd, commands::parse_path_route};

fn sample_route() -> RouteSpec {
  RouteSpec {
    hostname: "app.example.test".into(),
    service: "app".into(),
    ..Default::default()
  }
}

#[test]
fn parse_and_incremental_edits() {
  // 1. parse_path_route：旧写法 + strip + rewrite
  let legacy = parse_path_route("/ws=relay:8080").unwrap();
  assert_eq!(legacy.path, "/ws");
  assert_eq!(legacy.service.as_deref(), Some("relay"));
  assert_eq!(legacy.port.as_deref(), Some("8080"));
  assert!(!legacy.strip_prefix);
  assert!(legacy.rewrite.is_none());

  let stripped = parse_path_route("/api/*=api,strip").unwrap();
  assert!(stripped.strip_prefix);
  assert!(stripped.rewrite.is_none());

  let rewritten =
    parse_path_route("/v1/*=127.0.0.1:8080,rewrite=/openai/v1/*")
      .unwrap();
  assert_eq!(rewritten.upstream.as_deref(), Some("127.0.0.1:8080"));
  assert_eq!(rewritten.rewrite.as_deref(), Some("/openai/v1/*"));
  assert!(parse_path_route("/api/*=api,bad").is_err());

  // 2. path_redirects 先删后加与不存在报错
  let mut redirects = vec![];
  apply_path_redirect_edits(
    &mut redirects,
    &[
      "/.well-known/caldav=/remote.php/dav".into(),
      "/old/*=/new/*,302".into(),
    ],
    &[],
    false,
  )
  .unwrap();
  assert_eq!(redirects.len(), 2);
  assert_eq!(redirects[0].status, None);
  assert_eq!(redirects[1].status, Some(302));
  apply_path_redirect_edits(
    &mut redirects,
    &["/old/*=/v2/*,status=308".into()],
    &["/old/*".into()],
    false,
  )
  .unwrap();
  assert_eq!(redirects[1].to, "/v2/*");
  assert_eq!(redirects[1].status, Some(308));
  assert!(
    apply_path_redirect_edits(
      &mut redirects,
      &[],
      &["/missing".into()],
      false
    )
    .is_err()
  );
  assert!(parse_path_redirect("/a=/b,404").is_err());

  // 3. route guard 增量编辑 + IP 归一化 + read-only + 清 deny_paths 自动清 deny_status
  let mut spec = sample_route();
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "guard",
    "app.example.test.",
    "--add-allow-ip",
    "203.0.113.5",
    "--add-deny-path",
    "/secret/*",
    "--deny-status",
    "403",
    "--read-only",
    "--add-allow-referer",
    "self",
    "--security-headers",
    "--noindex",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Guard(guard_args)) = cli.command
  else {
    panic!("不是 route guard");
  };
  apply_guard_edits(&mut spec, &guard_args).unwrap();
  assert_eq!(spec.allow_ips, vec!["203.0.113.5/32"]);
  assert_eq!(spec.deny_paths, vec!["/secret/*"]);
  assert_eq!(spec.deny_status, Some(403));
  assert!(spec.is_read_only());
  assert_eq!(spec.allow_referers, vec!["app.example.test"]);
  assert!(spec.security_headers);
  assert!(spec.noindex);

  // 移除唯一一条 deny_path 自动清 deny_status；IP 按归一化匹配移除
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "guard",
    "app.example.test",
    "--rm-allow-ip",
    "203.0.113.5",
    "--rm-deny-path",
    "/secret/*",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Guard(rm_args)) = cli.command else {
    panic!("不是 route guard");
  };
  apply_guard_edits(&mut spec, &rm_args).unwrap();
  assert!(spec.allow_ips.is_empty());
  assert!(spec.deny_paths.is_empty());
  assert_eq!(spec.deny_status, None);

  // 无参只读拒绝 --apply
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "guard",
    "app.example.test",
    "--apply",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Guard(ro_args)) = cli.command else {
    panic!("不是 route guard");
  };
  assert!(!ro_args.has_edits());
  assert!(ro_args.apply.check_read_only().is_err());

  // 4. route headers 增删与大小写覆写
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "headers",
    "app.example.test",
    "--add-req",
    "X-Env=prod",
    "--add-resp",
    "X-Custom=ok",
    "--add-resp",
    "-Server",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Headers(hdr_args)) = cli.command
  else {
    panic!("不是 route headers");
  };
  apply_header_edits(&mut spec, &hdr_args).unwrap();
  assert_eq!(
    spec.headers.request_set.get("X-Env").map(String::as_str),
    Some("prod")
  );
  assert_eq!(
    spec
      .headers
      .response_set
      .get("X-Custom")
      .map(String::as_str),
    Some("ok")
  );
  assert!(spec.headers.response_remove.contains("Server"));

  // 大小写覆盖：-x-custom 移除 response_set 并写入 response_remove
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "headers",
    "app.example.test",
    "--add-resp",
    "-x-custom",
    "--rm-resp",
    "server",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Headers(hdr_args2)) = cli.command
  else {
    panic!("不是 route headers");
  };
  apply_header_edits(&mut spec, &hdr_args2).unwrap();
  assert!(spec.headers.response_set.is_empty());
  assert!(spec.headers.response_remove.contains("x-custom"));
  assert!(!spec.headers.response_remove.contains("Server"));

  // 删不存在的头报错
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "headers",
    "app.example.test",
    "--rm-req",
    "X-Missing",
  ])
  .unwrap();
  let Command::Route(RouteCmd::Headers(bad_rm)) = cli.command else {
    panic!("不是 route headers");
  };
  assert!(apply_header_edits(&mut spec, &bad_rm).is_err());

  // route error-page 无参拒绝 --apply
  let cli = Cli::try_parse_from([
    "wharf",
    "route",
    "error-page",
    "app.example.test",
    "--apply",
  ])
  .unwrap();
  let Command::Route(RouteCmd::ErrorPage(ep_args)) = cli.command
  else {
    panic!("不是 route error-page");
  };
  assert!(ep_args.apply.check_read_only().is_err());
}
