use super::build::check_build;
use super::*;
use wharf_api_types::spec::PortSpec;

mod build_sources;
mod changes;
mod gateways;
mod route_rules;
mod routes;
mod services;

pub fn sample() -> World {
  let mut w = World::default();
  w.servers.insert(
    "node1".into(),
    ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  w
}

fn image_service(server: &str) -> ServiceSpec {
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
    server: server.into(),
    source: Source::Image("traefik/whoami".into()),
    ports: vec![PortSpec {
      name: "http".into(),
      container: Some(80),
      host: None,
      udp: false,
    }],
    env: Default::default(),
    volumes: vec![],
  }
}
