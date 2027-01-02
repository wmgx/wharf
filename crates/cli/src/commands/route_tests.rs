use wharf_api_types::spec::RouteSpec;

use super::{RouteAddArgs, route_add_spec};

#[test]
fn route_add_keeps_unspecified_fields() {
  let old: RouteSpec = serde_json::from_value(serde_json::json!({
    "hostname": "a.example.com",
    "service": "blog",
    "sso": {"mode": "gate"},
    "paths": [{"path": "/ws", "upstream": "127.0.0.1:1"}]
  }))
  .unwrap();
  let spec = route_add_spec(
    Some(old),
    RouteAddArgs {
      hostname: "a.example.com".into(),
      service: None,
      upstream: None,
      redirect: None,
      redirect_status: None,
      default_path: None,
      port: None,
      gateway: None,
      backup_gateway: Some("edge2".into()),
      dns_ttl: Some(Some(120)),
      dns: None,
      failover_minutes: Some(Some(2)),
      auth: None,
      paths: None,
      tunnel: None,
      internal: None,
    },
  )
  .unwrap_or_else(|_| panic!("应当成功"));
  assert_eq!(spec.backup_gateway.as_deref(), Some("edge2"));
  assert_eq!(spec.dns_ttl, Some(120));
  assert_eq!(spec.failover_minutes, Some(2));
  assert!(spec.sso.is_some());
  assert_eq!(spec.paths.len(), 1);
  assert_eq!(spec.service, "blog");
}
