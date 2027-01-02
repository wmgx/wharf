use serde_json::json;

use super::onboard_settings;

#[test]
fn onboard_copies_baseline_without_copying_host_permissions() {
  let source = serde_json::from_value(json!({"baseline":{"timezone":"Etc/UTC"},"host_exec":true,"host_system":true})).unwrap();
  let settings =
    onboard_settings(Default::default(), source, Some("tailscale"))
      .unwrap();
  assert_eq!(settings.baseline.timezone.as_deref(), Some("Etc/UTC"));
  assert_eq!(
    settings.network_mode,
    Some(wharf_api_types::spec::NetworkMode::Tailscale)
  );
  assert!(!settings.host_system && !settings.host_exec);
}
