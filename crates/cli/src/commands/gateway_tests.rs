use clap::Parser;

use super::{gateway_port, gateway_text};
use crate::{Cli, Command, GatewayCmd};

#[test]
fn rotate_link_yes_help_preserves_per_item_confirmation() {
  let credential = format!("fixture-{}", std::process::id());
  let cli = Cli::try_parse_from([
    "wharf",
    "gateway",
    "rotate-link",
    "gw-a",
    "--token",
    &credential,
    "--link-token",
    "--apply",
    "--yes",
  ])
  .unwrap();
  assert!(cli.token.as_deref() == Some(credential.as_str()));
  assert!(matches!(
    cli.command,
    Command::Gateway(GatewayCmd::RotateLink { link_token: true, cert: false, apply, .. })
      if apply.apply && apply.confirm.is_empty()
  ));
  let default =
    Cli::try_parse_from(["wharf", "gateway", "rotate-link", "gw-a"])
      .unwrap();
  assert!(matches!(
    default.command,
    Command::Gateway(GatewayCmd::RotateLink {
      link_token: false,
      cert: false,
      ..
    })
  ));
  let Err(help) = Cli::try_parse_from([
    "wharf",
    "gateway",
    "rotate-link",
    "--help",
  ]) else {
    panic!("预期返回命令帮助");
  };
  assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
  let help = help.to_string();
  assert!(help.contains("高风险项仍需逐项传入 --confirm"));
  assert!(help.contains("--link-token"));
  assert!(!help.contains("--api-token"));
}

#[test]
fn gateway_add_unset() {
  assert_eq!(gateway_text(Some(" ".into()), false), Some(None));
  assert_eq!(gateway_port(Some(80), false, 80), Some(None));
  assert_eq!(gateway_port(Some(0), false, 443), Some(None));
}

#[test]
fn gateway_runtime_options_parse() {
  let forward = crate::Cli::try_parse_from([
    "wharf",
    "gateway",
    "forward",
    "edge",
    "--listen",
    "9443",
    "--tls-host",
    "stream.example.test",
    "--proxy-protocol",
    "v2",
  ])
  .unwrap();
  assert!(matches!(
    forward.command,
    crate::Command::Gateway(GatewayCmd::Forward {
      tls_host: Some(_),
      proxy_protocol: Some(_),
      ..
    })
  ));
  let add = crate::Cli::try_parse_from([
    "wharf",
    "gateway",
    "add",
    "edge",
    "--http3",
    "off",
    "--memory-mb",
    "96",
    "--cpu-milli",
    "250",
    "--pids",
    "64",
  ])
  .unwrap();
  let crate::Command::Gateway(GatewayCmd::Add(args)) = add.command
  else {
    panic!("expected gateway add");
  };
  assert_eq!(args.http3.as_deref(), Some("off"));
  assert_eq!(args.memory_mb, Some(96));
  assert_eq!(args.cpu_milli, Some(250));
  assert_eq!(args.pids, Some(64));
  let update = crate::Cli::try_parse_from([
    "wharf", "gateway", "update", "edge", "--tag", "2.11",
  ])
  .unwrap();
  assert!(
    matches!(update.command, crate::Command::Gateway(GatewayCmd::Update {
    tag: Some(ref tag), ..
  }) if tag == "2.11")
  );
}
