use super::*;
use crate::{Command, GatewayCmd, RouteCmd, command_paths};

#[test]
fn cert_list_path_encodes_all_query_flags() {
  assert_eq!(cert_list_path(None, None, false, false), "/api/certs");
  assert_eq!(
    cert_list_path(Some("edge"), Some(30), true, true),
    "/api/certs?gateway=edge&expiring_days=30&include_internal=true&probe=true"
  );
}

#[test]
fn parses_cert_commands_via_canonical_and_legacy_paths() {
  let app = command_paths::app();
  for argv in [
    vec![
      "wharf",
      "network",
      "cert",
      "list",
      "--expiring",
      "30",
      "--probe",
    ],
    vec!["wharf", "cert", "list", "--expiring", "30", "--probe"],
  ] {
    let (cli, _) = command_paths::parse(&app, &argv).unwrap();
    match cli.command {
      Command::Cert(CertCmd::List {
        expiring: Some(30),
        probe: true,
        all: false,
        gateway: None,
      }) => {}
      _ => panic!("unexpected parse for {argv:?}"),
    }
  }
  let (cli, _) = command_paths::parse(
    &app,
    &["wharf", "cert", "renew", "app.example.test"],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Cert(CertCmd::Renew { ref hostname }) if hostname == "app.example.test"
  ));
}

#[test]
fn parses_gateway_acme_cert_origin_cert_and_route_tls_flags() {
  let app = command_paths::app();

  let (cli, _) = command_paths::parse(
    &app,
    &[
      "wharf",
      "gateway",
      "acme",
      "edge",
      "--challenge",
      "dns",
      "--ca",
      "zerossl",
      "--eab-kid-secret",
      "Z_KID",
      "--eab-hmac-secret",
      "Z_HMAC",
    ],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Gateway(GatewayCmd::Acme(ref a))
      if a.name == "edge"
        && a.challenge.as_deref() == Some("dns")
        && a.ca.as_deref() == Some("zerossl")
        && a.eab_kid_secret.as_deref() == Some("Z_KID")
        && a.eab_hmac_secret.as_deref() == Some("Z_HMAC")
  ));

  let (cli, _) = command_paths::parse(
    &app,
    &[
      "wharf",
      "gateway",
      "cert",
      "edge",
      "--cert-secret",
      "GW_C",
      "--key-secret",
      "GW_K",
    ],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Gateway(GatewayCmd::Cert(ref a))
      if a.name == "edge"
        && a.cert_secret.as_deref() == Some("GW_C")
        && a.key_secret.as_deref() == Some("GW_K")
  ));

  let (cli, _) = command_paths::parse(
    &app,
    &[
      "wharf",
      "gateway",
      "origin-cert",
      "edge",
      "--host",
      "example.com",
      "--host",
      "*.example.com",
      "--ca-key-secret",
      "CF_CA_KEY",
      "--days",
      "5475",
      "--bind",
    ],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Gateway(GatewayCmd::OriginCert(ref a))
      if a.name == "edge"
        && a.hosts == ["example.com", "*.example.com"]
        && a.ca_key_secret.as_deref() == Some("CF_CA_KEY")
        && a.days == Some(5475)
        && a.bind
  ));

  let (cli, _) = command_paths::parse(
    &app,
    &[
      "wharf",
      "route",
      "add",
      "app.example.test",
      "--tls-cert",
      "RT_C",
      "--tls-key",
      "RT_K",
    ],
  )
  .unwrap();
  assert!(matches!(
    cli.command,
    Command::Route(RouteCmd::Add {
      ref hostname,
      ref tls_cert,
      ref tls_key,
      ..
    }) if hostname == "app.example.test"
      && tls_cert.as_deref() == Some("RT_C")
      && tls_key.as_deref() == Some("RT_K")
  ));
}

#[test]
fn describe_reports_cert_and_gateway_cert_metadata() {
  let all = crate::describe::commands(&[]);
  let entries = all["commands"].as_array().unwrap();
  let find = |name: &str| {
    entries
      .iter()
      .find(|e| e["command"] == name)
      .unwrap_or_else(|| panic!("missing command {name}"))
  };

  let cert_list = find("wharf network cert list");
  assert_eq!(cert_list["returns"], "cert_board");
  assert_eq!(cert_list["perms"], json!(["read"]));

  let cert_renew = find("wharf network cert renew");
  assert_eq!(cert_renew["perms"], json!(["apply"]));

  let gw_acme = find("wharf gateway acme");
  assert_eq!(gw_acme["read_when_no_args"], json!(true));
  assert_eq!(gw_acme["perms"], json!(["plan"]));

  let gw_cert = find("wharf gateway cert");
  assert_eq!(gw_cert["read_when_no_args"], json!(true));
  assert_eq!(gw_cert["perms"], json!(["plan"]));

  let gw_origin = find("wharf gateway origin-cert");
  assert_eq!(gw_origin["effect"], "direct");
  assert_eq!(gw_origin["perms"], json!(["admin"]));
  assert_eq!(gw_origin["returns"], "origin_cert");
}
