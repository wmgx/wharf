use super::caddy::{CADDY_ADMIN, caddyfile};
use super::template::substitute_compose;
use super::*;
use wharf_api_types::spec::Limits;
use wharf_api_types::spec::{GatewayKind, PortSpec, VolumeSpec};

mod access;
mod components_and_settings;
mod files_and_secrets;
mod gateways;
mod image;
mod sites;
mod upgrade;

fn spec() -> ServiceSpec {
  ServiceSpec {
    backup: None,
    stopped: false,
    monitor: None,
    actions: None,
    start_timeout_secs: None,
    log_alerts: vec![],
    port_checks: Default::default(),
    heartbeat: None,
    limits: None,
    auto_update: false,
    auto_update_policy: None,
    auto_update_allow_stateful: false,
    auto_update_backup: false,
    update_ignore: vec![],
    container: None,
    files: vec![],
    stop_grace_secs: None,
    stop_signal: None,
    init_cmd: None,
    init_timeout_secs: None,
    tags: Default::default(),
    crash_guard: false,
    lan: None,
    extra_hosts: Default::default(),
    self_refs: false,
    compose_env: false,
    user: None,
    use_egress: false,
    networks: Default::default(),
    command: Default::default(),
    shm_size: Default::default(),
    cap_add: Default::default(),
    ulimits: Default::default(),
    init: Default::default(),
    group_add: Default::default(),
    hostname: Default::default(),
    tmpfs: Default::default(),
    timezone: Default::default(),
    pull_policy: Default::default(),
    log_max: Default::default(),
    container_limits: Default::default(),
    extra_logs: Vec::new(),
    wait_for: Default::default(),
    wait_for_timeout_secs: None,
    restart_schedule: None,
    display_name: None,
    group: None,
    hidden: false,
    primary_domain: None,
    links: Default::default(),
    server: "node1".into(),
    source: Source::Image("traefik/whoami".into()),
    ports: vec![PortSpec {
      name: "http".into(),
      container: Some(80),
      host: None,
      udp: false,
    }],
    env: BTreeMap::from([
      ("A".to_string(), "x$y".to_string()),
      ("TOKEN".to_string(), "[[WHO_TOKEN]]".to_string()),
    ]),
    volumes: vec![VolumeSpec {
      from_service: None,
      owner: None,
      host_path: None,
      read_only: false,
      name: "data".into(),
      target: "/data".into(),
    }],
  }
}

fn compose_spec(
  content: &str,
  memory: Option<u32>,
  cpu: Option<u32>,
  env: &[(&str, &str)],
  container: Option<&str>,
) -> ServiceSpec {
  let mut spec: ServiceSpec =
    serde_json::from_value(serde_json::json!({
      "server": "s1",
      "source": { "compose": { "content": content } },
    }))
    .unwrap();
  if memory.is_some() || cpu.is_some() {
    spec.limits = Some(Limits {
      memory_mb: memory,
      cpu_milli: cpu,
      pids: None,
    });
  }
  spec.env = env
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
  spec.container = container.map(str::to_string);
  spec
}

fn gate_site() -> Site {
  Site {
    hostname: "a.example.test".into(),
    upstream: "127.0.0.1:8080".into(),
    gate: Some(Gate {
      public: false,
      site_endpoints: true,
      app_login: false,
      user_header: None,
      trusted: vec![],
      login: "https://core.example.test".into(),
      core: "http://127.0.0.1:7700".into(),
      skip_paths: vec![],
      takeover: None,
      share_mode: None,
    }),
    ..Default::default()
  }
}
