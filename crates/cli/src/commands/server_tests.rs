use wharf_api_types::spec::PrivateNetwork;

use super::set_private_network;

#[test]
fn server_network_preserve_when_only_ip_changes() {
  let mut settings = wharf_api_types::spec::ServerSettings::default();
  assert!(
    set_private_network(&mut settings, None, Some("overlay"))
      .is_err()
  );
  set_private_network(
    &mut settings,
    Some("100.64.0.2"),
    Some("overlay"),
  )
  .unwrap();
  set_private_network(&mut settings, Some("100.64.0.3"), None)
    .unwrap();
  assert_eq!(
    settings.private_addr.unwrap().network,
    PrivateNetwork::Overlay
  );
}
