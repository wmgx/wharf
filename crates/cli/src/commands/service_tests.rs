use serde_json::json;
use wharf_api_types::{
  spec::{ServiceSpec, Source},
  view::DeploymentView,
};

use super::{
  format_deployment_images, parse_port, parse_volume_arg,
  reconcile_source_switch,
};

#[test]
fn source_switch_refreshes_compose_ports_only_when_requested() {
  let mut spec: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server":"s1", "source":{"compose":{"content":"services: {}"}},
      "container":"app", "ports":[{"name":"http","host":8081}]
    }))
    .unwrap();
  let new_compose = spec.source.clone();
  reconcile_source_switch(&mut spec, new_compose.clone(), false);
  assert_eq!(spec.ports[0].host, Some(8081));
  reconcile_source_switch(&mut spec, new_compose, true);
  assert!(spec.ports.is_empty());
  reconcile_source_switch(
    &mut spec,
    Source::Image("nginx".into()),
    false,
  );
  assert!(spec.container.is_none());
}

#[test]
fn switching_image_to_compose_url_clears_container_ports() {
  let mut spec: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server": "s1", "source": {"image": "nginx"},
      "ports": [{"name": "http", "container": 80}]
    }))
    .unwrap();
  let compose = Source::Compose {
    content: Some("services: {app: {image: nginx}}".into()),
    file: None,
  };
  reconcile_source_switch(&mut spec, compose, false);
  assert!(spec.ports.is_empty());
}

#[test]
fn ports() {
  let p = parse_port("http=80").unwrap();
  assert_eq!(
    (p.name.as_str(), p.container, p.host),
    ("http", Some(80), None)
  );
  let p = parse_port("http=80:20080").unwrap();
  assert_eq!((p.container, p.host), (Some(80), Some(20080)));
  let p = parse_port("http=:41773").unwrap();
  assert_eq!((p.container, p.host), (None, Some(41773)));
  assert!(parse_port("http").is_err());
  assert!(parse_port("http=x").is_err());
}

#[test]
fn parse_volume_arg_handles_local_shared_alias_and_ro() {
  for (raw, name, reference, read_only) in [
    ("data:/data", "data", None, false),
    ("data:/data:ro", "data", None, true),
    (
      "photos:originals:/data:ro",
      "originals",
      Some("photos:originals"),
      true,
    ),
    (
      "pic=photos:originals:/data:rw",
      "pic",
      Some("photos:originals"),
      false,
    ),
  ] {
    let v = parse_volume_arg(raw).unwrap();
    assert_eq!(
      (
        v.name.as_str(),
        v.from_service.as_deref(),
        v.target.as_str(),
        v.read_only
      ),
      (name, reference, "/data", read_only)
    );
  }
  assert!(parse_volume_arg("a:b:c:/x").is_err());
}

#[test]
fn service_history_shows_upload_fingerprint_and_image_id() {
  let dep = DeploymentView {
    started: true,
    id: 7,
    service: "web".into(),
    original_service: None,
    server: "s1".into(),
    run_id: "run_1".into(),
    compose: String::new(),
    images: vec![wharf_api_types::agent::ImageInfo {
      image: "wharf-build/web:local".into(),
      id: "sha256:abcdef0123456789fedcba".into(),
      digest: None,
    }],
    spec: Some(
      serde_json::from_value(json!({
        "server": "s1",
        "source": { "build": { "upload": "99887766554433221100" } }
      }))
      .unwrap(),
    ),
    hash: "h".into(),
    created_at: chrono::Utc::now(),
    commit: None,
  };
  let parts = format_deployment_images(&dep);
  assert_eq!(
    parts,
    vec![
      "upload 998877665544",
      "wharf-build/web:local (abcdef012345)",
    ]
  );
}
