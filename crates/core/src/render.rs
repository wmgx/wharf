//! 由期望状态渲染出 compose 文件和 Caddyfile。纯函数，不碰网络和数据库。

pub(crate) use wharf_api_types::compose::{
  merge_compose, parse_compose,
};
pub(crate) use wharf_api_types::references::{
  Placeholder, SecretMode, account_ref, next_placeholder,
  parse_placeholder, placeholders,
};

use std::{
  collections::{BTreeMap, BTreeSet},
  path::{Component, Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError,
  agent::{BUILD_IMAGE_PREFIX, TRIAL_PROJECT_PREFIX},
  spec::{
    BuildSource, GatewayKind, GatewaySpec, GatewayTls, LoginTakeover,
    PathRedirect, PortSpec, PrivateAddr, RouteCorsSpec,
    RouteHeadersSpec, RouteProfile, ServiceSpec, Source,
    UpstreamProtocol, UpstreamRetrySpec,
  },
};

use crate::world::{ServerRow, World, gateway_project};

mod caddy;
mod components;
mod compose;
mod frp;
mod gate;
pub(crate) mod inject;
pub(crate) mod route_rules;
mod template;

#[cfg(test)]
pub use caddy::caddyfile_with_fill;
pub use caddy::{
  AcmeDnsFill, AcmeEabFill, BearerGate, CaddyFill,
  DEFAULT_CADDY_IMAGE, ERROR_PAGE_END, Gate, Layer4Render,
  SCANNER_PATHS, SCANNER_UA, ShareGateMode, Site, SitePath,
  caddyfile_with_layer4,
};
pub(crate) use caddy::{
  caddy_image_supports_24_2, caddy_image_supports_24_3,
  caddy_image_supports_bearer, caddy_image_supports_inject,
};
pub use components::*;
pub use compose::{
  BACKUP_PROJECT, CORE_BACKUP_PROJECT, DEFAULT_CLOUDFLARED_IMAGE,
  TUNNEL_TOKEN_SECRET, add_files, backup_server_compose, build_image,
  build_port, check_compose, check_compose_template, compose_target,
  compose_with_settings, core_backup_server_compose, cpus_text,
  gateway_compose, gateway_image, service_compose, service_dirs,
  trial_compose, tunnel_compose, volume_dir, volume_host_dir,
};
use compose::{
  ComposeConfigDef, ComposeConfigRef, ComposeFile, ComposeService,
  to_yaml,
};
pub(crate) use compose::{
  extra_host_error, host_port, normalized_mount_target,
  reserved_secret_mount,
};

pub use inject::SiteInject;
pub(crate) use route_rules::path_specificity_key;

pub use frp::{
  FrpcProxy, FrpcRender, frpc_compose, frpc_render, frps_compose,
};

pub use template::{
  SECRET_FILE_DIR, file_content, service_account_refs, substitute,
};
pub(crate) use template::{
  SecretMounts, mark_compose_refs, parse_compose_template,
  project_env_value, reject_file, rewrite_placeholders,
};

/// Caddyfile 里 acme-dns 密码的占位，执行时换成入口的密钥。
pub const ACME_DNS_KEY: &str = "[[WHARF_ACME_DNS_KEY]]";
/// Caddyfile 里控制面地址的占位，执行时换成 join::default_url。
pub const ACME_DNS_URL: &str = "[[WHARF_ACME_DNS_URL]]";
/// Caddyfile 里 ACME EAB key_id 的占位，执行时换成密钥值。
pub const ACME_EAB_KID: &str = "[[WHARF_ACME_EAB_KID]]";
/// Caddyfile 里 ACME EAB mac_key 的占位，执行时换成密钥值。
pub const ACME_EAB_HMAC: &str = "[[WHARF_ACME_EAB_HMAC]]";

pub fn hash(content: &str) -> String {
  hex::encode(Sha256::digest(content.as_bytes()))
}

/// 每台服务器的网络信息，来自 agent 上报和服务器设置。
#[derive(Debug, Clone, Default)]
pub struct Net {
  pub core_server: Option<String>,
  pub core_ips: Option<std::collections::BTreeSet<String>>,
  pub core_listener: Option<(u16, bool)>,
  pub acme_dns_url: Option<String>,
  pub gate_public: Option<String>,
  pub gate_prev_public: Option<String>,
  pub gate_login: Option<String>,
  pub heartbeat_url: Option<String>,
  /// 实际使用的内网地址：服务器设置的覆盖值，否则是 agent 检测到的组网地址。
  pub private: BTreeMap<String, PrivateAddr>,
  pub reported_private: BTreeMap<String, PrivateAddr>,
  pub docker_subnets: BTreeMap<String, Vec<String>>,
  pub cloudflare_ips: Vec<String>,
  pub tailnet_ips: Vec<ipnet::IpNet>,
  /// agent 上报的其他网卡地址，用来在缺内网地址时给出建议命令。
  pub lan_ips: BTreeMap<String, Vec<String>>,
  /// 服务器设置里额外绑定的局域网地址。
  pub lan_addrs: BTreeMap<String, Vec<String>>,
  pub public_ip: BTreeMap<String, String>,
  /// 连通性探测结果：(网关所在机器, 服务所在机器) → 能否直连内网地址。没探测过的不在里面。
  pub reach: crate::db::Reach,
  /// 登录保护的账号，按密钥名（每个域名的 [route_auth_secret]）。
  /// 不是网络信息，但渲染网关时要用，放在这里不必到处传。
  pub basic_auth: BTreeMap<String, BasicAuth>,
  pub link_ca_cert: Option<String>,
  pub link_token_hashes: BTreeMap<String, String>,
  pub link_certs: BTreeMap<String, crate::link_cert::LinkCertState>,
  /// 动态来源 IP 封禁与临时敲门放行快照（空表时零漂移）。
  pub ip_acl: crate::ip_acl::IpAclSnapshot,
  /// 网关或路由引用的自带证书及 ACME EAB 密钥指纹（密钥名 -> sha256）。
  pub gateway_secrets: BTreeMap<String, String>,
  /// 控制面 OIDC 公钥集（JWKS）指纹，用于触发网关热重载。
  pub oidc_jwks_hash: Option<String>,
}

impl Net {
  /// 由服务器设置和 agent 上报推导出网络信息。设置里的地址优先，其次是 agent 检测到的。
  pub fn derive(
    servers: &BTreeMap<String, ServerRow>,
    agents: &[crate::db::AgentRow],
  ) -> Self {
    let mut net = Net::default();
    let reports = crate::report_guard::safe_reports(servers, agents);
    for (name, server) in servers {
      let report = reports.get(name);
      // 接入方式是 public 时不用内网地址：端口只绑 127.0.0.1，网关一律走反向隧道。
      let public = server.settings.network_mode
        == Some(wharf_api_types::spec::NetworkMode::Public);
      if let Some(addr) = server
        .settings
        .private_addr
        .clone()
        .or_else(|| report.and_then(|r| r.private_addr.clone()))
        .filter(|_| !public)
      {
        net.private.insert(name.clone(), addr);
      }
      if let Some(r) = report {
        net.lan_ips.insert(
          name.clone(),
          crate::source_trust::private_ipv4s(&r.lan_ips),
        );
        if !public && let Some(addr) = &r.private_addr {
          net.reported_private.insert(name.clone(), addr.clone());
        }
        net.docker_subnets.insert(
          name.clone(),
          r.docker_subnets.iter().map(|d| d.subnet.clone()).collect(),
        );
      }
      if !server.settings.lan_addrs.is_empty() {
        net
          .lan_addrs
          .insert(name.clone(), server.settings.lan_addrs.clone());
      }
      if let Some(ip) = server
        .settings
        .public_ip
        .clone()
        .or_else(|| report.and_then(|r| r.public_ip.clone()))
      {
        net.public_ip.insert(name.clone(), ip);
      }
    }
    net
  }

  /// 只取影响渲染的地址，给 plan 的 inputs 指纹用。
  /// 服务端口除 127.0.0.1 外要绑定的地址：内网地址，加上设置的局域网地址。
  pub fn bind_ips(&self, spec: &ServiceSpec) -> Vec<String> {
    let server = &spec.server;
    let mut ips: Vec<String> = self
      .private
      .get(server)
      .map(|a| a.ip.clone())
      .into_iter()
      .collect();
    for ip in self.lan_bind_ips(spec) {
      if !ips.contains(ip) {
        ips.push(ip.clone());
      }
    }
    ips
  }

  pub(crate) fn lan_bind_ips(&self, spec: &ServiceSpec) -> &[String] {
    if spec.lan == Some(false) {
      return &[];
    }
    self.lan_addrs.get(&spec.server).map_or(&[], Vec::as_slice)
  }

  pub fn addresses(&self) -> Addresses {
    Addresses {
      private: self.private.clone(),
      public_ip: self.public_ip.clone(),
    }
  }
}

/// 渲染网关依赖的机器地址。地址变了渲染结果可能变，所以进 plan 的 inputs 指纹；
/// 磁盘、负载这些上报值变化很勤，不能算进去，否则计划频繁失效。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Addresses {
  pub private: BTreeMap<String, PrivateAddr>,
  pub public_ip: BTreeMap<String, String>,
}

/// 登录保护账号的密钥名前缀。写入时值是 `用户名:密码`，保存的是 `用户名 bcrypt哈希`。
const AUTH_PREFIX: &str = "BASIC_AUTH_";

/// 某个域名的登录保护账号存在这个密钥里（<=64 字符保持旧名零漂移，超长域名截断并拼 8 位 hex 哈希防碰撞）。
pub fn route_auth_secret(hostname: &str) -> String {
  let raw = format!("{AUTH_PREFIX}{}", hostname.replace('.', "_"));
  if raw.len() <= 64 {
    return raw;
  }
  let hash = hex::encode(&Sha256::digest(hostname.as_bytes())[..4]);
  let prefix: String = raw.chars().take(64 - 9).collect();
  let prefix = prefix.trim_end_matches(['_', '-']);
  format!("{prefix}_{hash}")
}

pub fn is_auth_secret(name: &str) -> bool {
  name.starts_with(AUTH_PREFIX)
}

impl Net {
  /// 域名的登录保护账号。
  pub fn auth_for(&self, hostname: &str) -> Option<&BasicAuth> {
    self.basic_auth.get(&route_auth_secret(hostname))
  }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BasicAuth {
  pub user: String,
  pub hash: String,
}

impl BasicAuth {
  /// 解析保存的值 `用户名 bcrypt哈希`。
  pub fn parse(stored: &str) -> Option<Self> {
    let (user, hash) = stored.split_once(' ')?;
    crate::caddy_validate::valid_basic_auth(user, hash).then(|| {
      Self {
        user: user.into(),
        hash: hash.into(),
      }
    })
  }

  /// 把写入的 `用户名:密码` 转成保存的值。盐是随机的，只在写入时算一次，
  /// 这样网关配置是稳定的，不会每次 plan 都显示变化。
  pub fn hash_input(input: &str) -> Result<String, ApiError> {
    let (user, password) =
      input.split_once(':').ok_or_else(|| {
        ApiError::invalid("登录保护账号要写成 用户名:密码")
      })?;
    if !crate::caddy_validate::valid_basic_auth_user(user) {
      return Err(ApiError::invalid(
        "登录保护的用户名须为 1 到 64 位，只能用字母、数字、. _ -",
      ));
    }
    if password.len() < 8 {
      return Err(ApiError::invalid("登录保护的密码至少 8 位"));
    }
    let hash =
      bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|e| {
        ApiError::internal(format!("计算密码哈希失败：{e}"))
      })?;
    Ok(format!("{user} {hash}"))
  }
}

/// 路由的上游地址：同机用 127.0.0.1，能直连用服务所在机器的内网地址，否则走反向隧道。
pub fn upstream(
  world: &World,
  net: &Net,
  gateway: &GatewaySpec,
  service: &str,
  port: &str,
  mode: wharf_api_types::spec::LinkMode,
) -> Result<String, ApiError> {
  let row = world.services.get(service).ok_or_else(|| {
    ApiError::invalid(format!("服务 {service} 不存在"))
  })?;
  let host = row.host_ports.get(port).ok_or_else(|| {
    ApiError::internal(format!(
      "服务 {service} 的端口 {port} 没有分配"
    ))
  })?;
  use crate::link::{Choice, choose, tunnel_upstream};
  Ok(match choose(world, net, gateway, service, port, mode)? {
    Choice::Local => host_port("127.0.0.1", *host),
    Choice::Direct(ip) => host_port(&ip, *host),
    Choice::Tunnel => {
      tunnel_upstream(world, net, &gateway.server, service, port)?
    }
  })
}

pub const FRPS_IMAGE: &str = "snowdreamtech/frps:0.61.1";
pub const FRPC_IMAGE: &str = "snowdreamtech/frpc:0.61.1";

#[cfg(test)]
mod tests;
