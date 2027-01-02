use super::*;

pub const DEFAULT_CLOUDFLARED_IMAGE: &str =
  "cloudflare/cloudflared:2026.9.3";
/// 隧道连接器 compose 里 token 的占位，执行时才替换，不进计划、不算进哈希。
pub const TUNNEL_TOKEN_SECRET: &str = "WHARF_TUNNEL_TOKEN";

pub fn gateway_image(spec: &GatewaySpec) -> String {
  spec
    .image
    .clone()
    .filter(|s| !s.trim().is_empty())
    .unwrap_or_else(|| {
      match spec.kind {
        GatewayKind::Caddy => DEFAULT_CADDY_IMAGE,
        GatewayKind::CloudflareTunnel => DEFAULT_CLOUDFLARED_IMAGE,
      }
      .to_string()
    })
}

/// cloudflare_tunnel 网关的连接器：host 网络，上游用 127.0.0.1 和内网地址都能访问。
pub fn tunnel_compose(
  name: &str,
  spec: &GatewaySpec,
  token: Option<&str>,
) -> String {
  let project = gateway_project(name);
  use wharf_api_types::spec::TunnelProtocol;
  let mut command =
    ["tunnel", "--no-autoupdate"].map(String::from).to_vec();
  if let Some(protocol) = match spec.tunnel_protocol {
    TunnelProtocol::Auto => None,
    TunnelProtocol::Http2 => Some("http2"),
    TunnelProtocol::Quic => Some("quic"),
  } {
    command.extend(["--protocol".into(), protocol.into()]);
  }
  command.push("run".into());
  let file = ComposeFile {
    configs: BTreeMap::new(),
    name: project,
    services: BTreeMap::from([(
      "cloudflared".to_string(),
      ComposeService {
        stop_grace_period: None,
        stop_signal: None,
        configs: vec![],
        image: gateway_image(spec),
        restart: "unless-stopped",
        mem_limit: None,
        cpus: None,
        network_mode: Some("host"),
        entrypoint: None,
        runtime: BTreeMap::new(),
        command: Some(command),
        environment: BTreeMap::from([(
          "TUNNEL_TOKEN".to_string(),
          token.map_or_else(
            || format!("[[{TUNNEL_TOKEN_SECRET}]]"),
            str::to_string,
          ),
        )]),
        ports: vec![],
        volumes: vec![],
        extra_hosts: BTreeMap::new(),
        labels: BTreeMap::from([(
          "wharf.gateway".to_string(),
          name.to_string(),
        )]),
      }
      .with_limits(spec.limits.as_ref()),
    )]),
  };
  to_yaml(&file)
}

/// caddy 网关的 compose：host 网络，这样上游用 127.0.0.1 和内网地址都能访问。
pub fn gateway_compose(name: &str, spec: &GatewaySpec) -> String {
  let project = gateway_project(name);
  let file = ComposeFile {
    configs: BTreeMap::new(),
    name: project.clone(),
    services: BTreeMap::from([(
      "caddy".to_string(),
      ComposeService {
        stop_grace_period: None,
        stop_signal: None,
        configs: vec![],
        image: gateway_image(spec),
        restart: "unless-stopped",
        mem_limit: None,
        cpus: None,
        network_mode: Some("host"),
        entrypoint: None,
        runtime: BTreeMap::new(),
        command: Some(
          [
            "caddy",
            "run",
            "--config",
            "/etc/caddy/Caddyfile",
            "--adapter",
            "caddyfile",
          ]
          .map(String::from)
          .to_vec(),
        ),
        environment: BTreeMap::new(),
        ports: vec![],
        volumes: vec![
          Value::String("./conf:/etc/caddy:ro".into()),
          Value::String(format!("/srv/{project}/data:/data")),
          Value::String(format!("/srv/{project}/config:/config")),
        ],
        extra_hosts: BTreeMap::new(),
        labels: BTreeMap::from([(
          "wharf.gateway".to_string(),
          name.to_string(),
        )]),
      }
      .with_limits(spec.limits.as_ref()),
    )]),
  };
  to_yaml(&file)
}

/// 业务备份只能追加，清理旧快照在备份服务器本机做。
pub fn backup_server_compose(
  listen_ip: &str,
  htpasswd: &str,
) -> String {
  backup_compose(
    BACKUP_PROJECT,
    listen_ip,
    htpasswd,
    wharf_api_types::agent::REST_SERVER_PORT,
    wharf_api_types::agent::BACKUP_ROOT,
  )
}

pub fn core_backup_server_compose(
  listen_ip: &str,
  htpasswd: &str,
) -> String {
  backup_compose(
    CORE_BACKUP_PROJECT,
    listen_ip,
    htpasswd,
    wharf_api_types::agent::CORE_REST_SERVER_PORT,
    wharf_api_types::agent::CORE_BACKUP_ROOT,
  )
}

fn backup_compose(
  project: &str,
  listen_ip: &str,
  htpasswd: &str,
  port: u16,
  root: &str,
) -> String {
  let host = if listen_ip.contains(':') {
    format!("[{listen_ip}]")
  } else {
    listen_ip.to_string()
  };
  let target = "/etc/rest-server/htpasswd";
  let source = format!("wharf-htpasswd-{}", &hash(htpasswd)[..12]);
  let mut command = vec![
    "--path".into(),
    "/data".into(),
    "--htpasswd-file".into(),
    target.into(),
    "--listen".into(),
    format!("{host}:{port}"),
  ];
  let label = if project == BACKUP_PROJECT {
    command
      .extend(["--private-repos".into(), "--append-only".into()]);
    "rest-server"
  } else {
    "rest-server-core"
  };
  to_yaml(&ComposeFile {
    configs: BTreeMap::from([(
      source.clone(),
      ComposeConfigDef {
        content: htpasswd.replace('$', "$$"),
      },
    )]),
    name: project.to_string(),
    services: BTreeMap::from([(
      "rest-server".to_string(),
      ComposeService {
        stop_grace_period: None,
        stop_signal: None,
        configs: vec![ComposeConfigRef {
          source,
          target: target.into(),
        }],
        image: wharf_api_types::agent::REST_SERVER_IMAGE.to_string(),
        restart: "unless-stopped",
        mem_limit: None,
        cpus: None,
        network_mode: Some("host"),
        entrypoint: Some(vec!["rest-server".into()]),
        command: Some(command),
        runtime: BTreeMap::new(),
        environment: BTreeMap::new(),
        ports: vec![],
        volumes: vec![Value::String(format!("{root}:/data"))],
        extra_hosts: BTreeMap::new(),
        labels: BTreeMap::from([(
          "wharf.backup".to_string(),
          label.into(),
        )]),
      },
    )]),
  })
}

pub const BACKUP_PROJECT: &str = "wharf-backup";
pub const CORE_BACKUP_PROJECT: &str = "wharf-backup-core";
