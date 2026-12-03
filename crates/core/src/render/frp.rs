use wharf_api_types::spec::Limits;

use super::{
  BTreeMap, ComposeConfigDef, ComposeConfigRef, ComposeFile,
  ComposeService, FRPC_IMAGE, FRPS_IMAGE, hash, to_yaml,
};

const CA_FILE: &str = "/etc/frp/ca.pem";
// 避免网关重启或网络黑洞时 frpc 长时间卡在旧连接或默认 2 小时 TCP keepalive 上。
const DIAL_SERVER_TIMEOUT_SECS: u16 = 10;
const DIAL_SERVER_KEEPALIVE_SECS: u16 = 30;
const DEFAULT_HEARTBEAT: (u16, u16) = (15, 45);
const FAST_HEARTBEAT: (u16, u16) = (10, 30);

fn heartbeat_params(
  options: Option<&wharf_api_types::spec::FrpcSpec>,
) -> (u16, u16) {
  if options.is_some_and(|opts| opts.fast_heartbeat) {
    FAST_HEARTBEAT
  } else {
    DEFAULT_HEARTBEAT
  }
}

fn compose(
  project: &str,
  image: &str,
  bin: &str,
  config: String,
  ca: Option<&str>,
  limits: Option<&Limits>,
) -> String {
  let config_path = format!("/etc/frp/{bin}.toml");
  let mut configs = BTreeMap::new();
  let mut mounts = Vec::new();
  for (kind, target, content) in [
    ("cfg", config_path.as_str(), Some(config.as_str())),
    ("ca", CA_FILE, ca),
  ] {
    if let Some(content) = content {
      let source =
        format!("wharf-{bin}-{kind}-{}", &hash(content)[..12]);
      configs.insert(
        source.clone(),
        ComposeConfigDef {
          content: content.replace('$', "$$"),
        },
      );
      mounts.push(ComposeConfigRef {
        source,
        target: target.to_string(),
      });
    }
  }
  to_yaml(&ComposeFile {
    name: project.to_string(),
    services: BTreeMap::from([(
      bin.to_string(),
      ComposeService {
        stop_grace_period: None,
        stop_signal: None,
        image: image.to_string(),
        restart: "unless-stopped",
        mem_limit: None,
        cpus: None,
        network_mode: Some("host"),
        entrypoint: Some(vec![bin.into(), "-c".into(), config_path]),
        command: None,
        runtime: BTreeMap::new(),
        environment: BTreeMap::new(),
        ports: vec![],
        volumes: vec![],
        configs: mounts,
        extra_hosts: BTreeMap::new(),
        labels: BTreeMap::from([("wharf.link".into(), bin.into())]),
      }
      .with_limits(limits),
    )]),
    configs,
  })
}

pub fn frps_compose(
  project: &str,
  token: &str,
  limits: Option<&Limits>,
) -> String {
  let config = format!(
    "bindAddr = \"127.0.0.1\"\nbindPort = {}\nproxyBindAddr = \"127.0.0.1\"\nallowPorts = [{{ start = 30000, end = 39999 }}]\nauth.method = \"token\"\nauth.token = \"{token}\"\n",
    crate::link::FRPS_PORT
  );
  compose(project, FRPS_IMAGE, "frps", config, None, limits)
}

pub type FrpcProxy = (String, u16, u16, bool);

fn frpc_config(
  server_addr: &str,
  server_port: u16,
  proxies: &[FrpcProxy],
  token: &str,
  admin: Option<(u16, &str)>,
  options: Option<&wharf_api_types::spec::FrpcSpec>,
) -> String {
  let (hb_interval, hb_timeout) = heartbeat_params(options);
  let mut config = format!(
    "serverAddr = \"{server_addr}\"\nserverPort = {server_port}\nloginFailExit = false\nauth.method = \"token\"\nauth.token = \"{token}\"\ntransport.protocol = \"wss\"\ntransport.dialServerTimeout = {DIAL_SERVER_TIMEOUT_SECS}\ntransport.dialServerKeepalive = {DIAL_SERVER_KEEPALIVE_SECS}\ntransport.heartbeatInterval = {hb_interval}\ntransport.heartbeatTimeout = {hb_timeout}\ntransport.tls.enable = true\ntransport.tls.serverName = \"{}\"\ntransport.tls.trustedCaFile = \"{CA_FILE}\"\n",
    crate::link::LINK_HOST
  );
  if let Some((port, password)) = admin {
    config.push_str(&format!(
      "webServer.addr = \"127.0.0.1\"\nwebServer.port = {port}\nwebServer.user = \"wharf\"\nwebServer.password = \"{password}\"\n"
    ));
  }
  for (name, local, remote, udp) in proxies {
    let protocol = if *udp { "udp" } else { "tcp" };
    config.push_str(&format!(
      "\n[[proxies]]\nname = \"{name}\"\ntype = \"{protocol}\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {local}\nremotePort = {remote}\ntransport.useEncryption = true\n"
    ));
    if options.is_some_and(|opts| opts.compression) {
      config.push_str("transport.useCompression = true\n");
    }
  }
  config
}

pub fn frpc_compose(
  project: &str,
  (server_addr, server_port): (&str, u16),
  proxies: &[FrpcProxy],
  (token, ca): (&str, &str),
  options: Option<&wharf_api_types::spec::FrpcSpec>,
  limits: Option<&Limits>,
) -> String {
  let config = frpc_config(
    server_addr,
    server_port,
    proxies,
    token,
    None,
    options,
  );
  compose(project, FRPC_IMAGE, "frpc", config, Some(ca), limits)
}

pub struct FrpcRender {
  pub admin_port: u16,
  pub compose: String,
  pub config: String,
  pub config_hash: String,
  pub extra_files: BTreeMap<String, String>,
}

pub fn frpc_render(
  project: &str,
  (server_addr, server_port): (&str, u16),
  admin_port: u16,
  proxies: &[FrpcProxy],
  (token, ca): (&str, &str),
  options: Option<&wharf_api_types::spec::FrpcSpec>,
  limits: Option<&Limits>,
) -> FrpcRender {
  let password =
    hash(&format!("wharf-frpc-admin\0{token}\0{project}"));
  let config = frpc_config(
    server_addr,
    server_port,
    proxies,
    token,
    Some((admin_port, &password[..32])),
    options,
  );
  let (hb_interval, hb_timeout) = heartbeat_params(options);
  let base_hash = hash(&format!(
    "{server_addr}\0{server_port}\0{admin_port}\0{token}\0{ca}\0dial={DIAL_SERVER_TIMEOUT_SECS}/{DIAL_SERVER_KEEPALIVE_SECS}\0heartbeat={hb_interval}/{hb_timeout}"
  ));
  let compose = to_yaml(&ComposeFile {
    name: project.into(),
    services: BTreeMap::from([(
      "frpc".into(),
      ComposeService {
        stop_grace_period: None,
        stop_signal: None,
        image: FRPC_IMAGE.into(),
        restart: "unless-stopped",
        mem_limit: None,
        cpus: None,
        network_mode: Some("host"),
        entrypoint: Some(vec![
          "frpc".into(),
          "-c".into(),
          "/etc/frp/frpc.toml".into(),
        ]),
        command: None,
        runtime: BTreeMap::new(),
        environment: BTreeMap::new(),
        ports: vec![],
        volumes: vec![serde_yaml_ng::Value::String(
          "./conf:/etc/frp:ro".into(),
        )],
        configs: vec![],
        extra_hosts: BTreeMap::new(),
        labels: BTreeMap::from([
          ("wharf.link".into(), "frpc".into()),
          ("wharf.link.base".into(), base_hash[..16].into()),
        ]),
      }
      .with_limits(limits),
    )]),
    configs: BTreeMap::new(),
  });
  FrpcRender {
    admin_port,
    compose,
    config_hash: hash(&config),
    config,
    extra_files: BTreeMap::from([("ca.pem".into(), ca.into())]),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn frpc_udp_compression_and_heartbeat_are_opt_in() {
    let proxies = [("demo.dns".into(), 20000, 30000, true)];
    let plain = frpc_render(
      "wharf-link-s1",
      ("203.0.113.1", 443),
      47401,
      &proxies,
      ("test-token", "test-ca"),
      None,
      None,
    );
    let options = wharf_api_types::spec::FrpcSpec {
      compression: true,
      fast_heartbeat: true,
      ..Default::default()
    };
    let enhanced = frpc_render(
      "wharf-link-s1",
      ("203.0.113.1", 443),
      47401,
      &proxies,
      ("test-token", "test-ca"),
      Some(&options),
      None,
    );
    assert!(
      enhanced
        .config
        .contains("type = \"udp\"\nlocalIP = \"127.0.0.1\"")
    );
    assert!(
      enhanced.config.contains("transport.useCompression = true")
    );
    assert!(
      plain.config.contains("transport.dialServerTimeout = 10")
    );
    assert!(
      plain.config.contains("transport.dialServerKeepalive = 30")
    );
    assert!(
      plain.config.contains("transport.heartbeatInterval = 15")
    );
    assert!(plain.config.contains("transport.heartbeatTimeout = 45"));
    assert!(
      enhanced.config.contains("transport.dialServerTimeout = 10")
    );
    assert!(
      enhanced
        .config
        .contains("transport.dialServerKeepalive = 30")
    );
    assert!(
      enhanced.config.contains("transport.heartbeatInterval = 10")
    );
    assert!(
      enhanced.config.contains("transport.heartbeatTimeout = 30")
    );
    assert!(!plain.config.contains("useCompression"));
    assert_ne!(plain.compose, enhanced.compose);
  }

  #[test]
  fn only_connection_settings_change_the_compose() {
    let render = |proxies: &[FrpcProxy], token: &str| {
      frpc_render(
        "wharf-link-s1",
        ("203.0.113.1", 443),
        47401,
        proxies,
        (token, "fixture-ca"),
        None,
        None,
      )
    };
    let one =
      render(&[("app.http".into(), 80, 30000, false)], "fixture-a");
    let two = render(
      &[
        ("app.http".into(), 80, 30000, false),
        ("app2.http".into(), 81, 30001, false),
      ],
      "fixture-a",
    );
    assert_eq!(one.compose, two.compose);
    assert_ne!(one.config_hash, two.config_hash);
    assert_ne!(one.compose, render(&[], "fixture-b").compose);
    assert!(!one.compose.contains("fixture-a"));
    assert!(one.config.contains("transport.useEncryption = true"));
    assert!(one.config.contains("transport.tls.trustedCaFile"));
  }
}
