use super::*;

pub fn gateway_project(name: &str) -> String {
  format!("{GATEWAY_PROJECT_PREFIX}{name}")
}

impl World {
  pub fn default_gateway(&self) -> Option<&str> {
    self
      .gateways
      .iter()
      .find(|(_, g)| g.spec.default)
      .map(|(name, _)| name.as_str())
  }

  /// 路由实际使用的网关。
  pub fn route_gateway<'a>(
    &'a self,
    route: &'a RouteSpec,
  ) -> Option<&'a str> {
    route.gateway.as_deref().or_else(|| self.default_gateway())
  }

  /// 路由经过的全部网关：主网关，加上备用入口。
  pub fn route_gateways<'a>(
    &'a self,
    route: &'a RouteSpec,
  ) -> Vec<&'a str> {
    let mut out: Vec<&str> =
      self.route_gateway(route).into_iter().collect();
    if let Some(b) = route.backup_gateway.as_deref()
      && !out.contains(&b)
    {
      out.push(b);
    }
    out
  }

  /// 现在 DNS 应该指向的网关：切到备用入口时是备用网关。
  pub fn live_gateway<'a>(
    &'a self,
    host: &str,
    route: &'a RouteSpec,
  ) -> Option<&'a str> {
    match route.backup_gateway.as_deref() {
      Some(b) if crate::failover::active(host) => Some(b),
      _ => self.route_gateway(route),
    }
  }
}

pub(super) fn validate_tunnel_origin(
  target: &str,
  origin: &TunnelOriginSpec,
) -> Result<(), ApiError> {
  if origin
    .http_host_header
    .as_deref()
    .is_some_and(|host| !crate::caddy_validate::valid_http_host(host))
  {
    return Err(ApiError::invalid(format!(
      "{target}：http_host_header 要写成主机或主机:端口"
    )));
  }
  if origin
    .origin_server_name
    .as_deref()
    .is_some_and(|host| !crate::caddy_validate::valid_host(host))
  {
    return Err(ApiError::invalid(format!(
      "{target}：origin_server_name 要写成主机名或 IP"
    )));
  }
  for (name, value) in [
    ("connect_timeout_secs", origin.connect_timeout_secs),
    ("tls_timeout_secs", origin.tls_timeout_secs),
    ("keep_alive_timeout_secs", origin.keep_alive_timeout_secs),
  ] {
    if value.is_some_and(|seconds| !(1..=3600).contains(&seconds)) {
      return Err(ApiError::invalid(format!(
        "{target}：{name} 必须在 1 到 3600 秒之间"
      )));
    }
  }
  Ok(())
}

pub(super) fn validate_gateway_proxies(
  name: &str,
  kind: GatewayKind,
  spec: &mut wharf_api_types::trusted_proxies::TrustedProxiesSpec,
) -> Result<(), ApiError> {
  if kind != GatewayKind::Caddy {
    return Err(ApiError::invalid(format!(
      "网关 {name}：可信代理只适用于 caddy 网关"
    )));
  }
  spec.normalize()
}

pub(super) fn validate_gateways(
  world: &World,
  current: &World,
) -> Result<(), ApiError> {
  let defaults: Vec<&String> = world
    .gateways
    .iter()
    .filter(|(_, g)| g.spec.default)
    .map(|(n, _)| n)
    .collect();
  if defaults.len() > 1 {
    return Err(ApiError::invalid(format!(
      "默认网关只能有一个，现在有：{}",
      defaults
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join("、")
    )));
  }
  let mut forwards = BTreeSet::new();
  let mut tls_hosts = BTreeMap::new();
  let mut caddy_ports: BTreeMap<(&str, bool, u16), &str> =
    BTreeMap::new();
  for (name, gateway) in &world.gateways {
    validate_gateway(
      name,
      &gateway.spec,
      current.gateways.get(name).map(|old| &old.spec),
    )?;
    crate::caddy_validate::validate_gateway_snippets(
      name,
      &gateway.spec,
    )?;
    crate::entry_protection::validate_gateway(name, &gateway.spec)?;
    if !world.servers.contains_key(&gateway.spec.server) {
      return Err(server_not_found(&gateway.spec.server));
    }
    if let Some(frpc) = &gateway.spec.frpc {
      if crate::link::link_gateway(world, &gateway.spec.server)
        .map(|(carrier, _)| carrier)
        != Some(name.as_str())
      {
        return Err(ApiError::invalid(format!(
          "网关 {name} 没有承载 frp，不能配置 frpc"
        )));
      }
      for (service, ports) in &frpc.udp_ports {
        let row = world.services.get(service).ok_or_else(|| {
          ApiError::invalid(format!("frpc 服务 {service} 不存在"))
        })?;
        for port in ports {
          if !row.spec.ports.iter().any(|p| p.name == *port && p.udp)
          {
            return Err(ApiError::invalid(format!(
              "frpc 服务 {service} 的端口 {port} 不是已配置的 UDP 端口"
            )));
          }
        }
      }
    }
    if let Some(tp) = &gateway.spec.trusted_proxies {
      validate_gateway_proxies(
        name,
        gateway.spec.kind,
        &mut tp.clone(),
      )?;
    }
    if let Some(origin) = &gateway.spec.tunnel_origin {
      validate_tunnel_origin(&format!("网关 {name}"), origin)?;
    }
    if gateway.spec.kind != GatewayKind::CloudflareTunnel
      && (!gateway.spec.tunnel_protocol.is_auto()
        || gateway.spec.tunnel_origin.is_some())
    {
      return Err(ApiError::invalid(format!(
        "网关 {name}：tunnel_protocol 和 tunnel_origin 只支持 cloudflare_tunnel 网关"
      )));
    }
    if gateway.spec.kind == GatewayKind::CloudflareTunnel {
      let s = &gateway.spec;
      if s.account.is_none() {
        return Err(
          ApiError::invalid(format!(
            "网关 {name} 是 cloudflare_tunnel，要指定在哪个厂商账号下建隧道"
          ))
          .suggest("wharf ops account list"),
        );
      }
      if s.http_port.is_some()
        || s.https_port.is_some()
        || s.email.is_some()
        || s.tls != GatewayTls::Auto
        || s.error_page.is_some()
      {
        return Err(ApiError::invalid(format!(
          "网关 {name}：http_port、https_port、email、tls、error_page 只适用于 caddy 网关"
        )));
      }
      if !s.layer4.is_empty() {
        return Err(ApiError::invalid(format!(
          "网关 {name}：四层转发只适用于 caddy 网关"
        )));
      }
      if !s.wildcard.is_empty() {
        return Err(ApiError::invalid(format!(
          "网关 {name}：泛域名证书只适用于 caddy 网关"
        )));
      }
      if s.acme_challenge != AcmeChallenge::Http
        || s.acme_ca.is_some()
        || s.tls_cert.is_some()
        || s.tls_key.is_some()
      {
        return Err(ApiError::invalid(format!(
          "网关 {name}：ACME 策略与自带证书只适用于 caddy 网关"
        )));
      }
      continue;
    }
    if gateway.spec.acme_challenge == AcmeChallenge::Dns
      && gateway.spec.tls != GatewayTls::Auto
    {
      return Err(ApiError::invalid(format!(
        "入口 {name} 没有启用自动签证书（tls != auto），不能开启强制 DNS-01"
      )));
    }
    if let Some(ca) = &gateway.spec.acme_ca {
      if gateway.spec.tls != GatewayTls::Auto {
        return Err(ApiError::invalid(format!(
          "入口 {name} 没有启用自动签证书（tls != auto），不能配置自定义 ACME CA"
        )));
      }
      match ca.provider {
        AcmeCaProvider::Custom => {
          let dir = ca.directory.as_deref().ok_or_else(|| {
            ApiError::invalid(format!(
              "入口 {name}：custom ACME CA 必须提供 directory 地址"
            ))
          })?;
          crate::caddy_validate::validate_acme_directory(dir)?;
        }
        _ => {
          if ca.directory.is_some() {
            return Err(ApiError::invalid(format!(
              "入口 {name}：只有 custom ACME CA 才能指定 directory 地址"
            )));
          }
        }
      }
      if ca.eab_kid_secret.is_some() != ca.eab_hmac_secret.is_some() {
        return Err(ApiError::invalid(format!(
          "入口 {name}：ACME EAB 的 eab_kid_secret 和 eab_hmac_secret 必须成对设置"
        )));
      }
      for secret in [&ca.eab_kid_secret, &ca.eab_hmac_secret]
        .into_iter()
        .flatten()
      {
        crate::api::check_secret_name(secret)?;
        crate::secret_policy::refuse_managed(secret)?;
        crate::secret_policy::reject_system_secret(
          secret, "ACME EAB",
        )?;
      }
    }
    if gateway.spec.tls_cert.is_some()
      != gateway.spec.tls_key.is_some()
    {
      return Err(ApiError::invalid(format!(
        "入口 {name}：tls_cert 和 tls_key 必须成对设置"
      )));
    }
    if let (Some(cert), Some(key)) =
      (&gateway.spec.tls_cert, &gateway.spec.tls_key)
    {
      if gateway.spec.tls != GatewayTls::Auto {
        return Err(ApiError::invalid(format!(
          "入口 {name} 的 tls 不是 auto，不能同时配置自带证书"
        )));
      }
      if !gateway.spec.wildcard.is_empty() {
        return Err(ApiError::invalid(format!(
          "入口 {name} 不能同时配置自带证书和泛域名证书（wildcard）"
        )));
      }
      for secret in [cert, key] {
        crate::api::check_secret_name(secret)?;
        crate::secret_policy::refuse_managed(secret)?;
        crate::secret_policy::reject_system_secret(
          secret,
          "网关证书",
        )?;
      }
    }
    if gateway.spec.tls == GatewayTls::Off
      && !gateway.spec.wildcard.is_empty()
    {
      return Err(ApiError::invalid(format!(
        "入口 {name} 只走 HTTP，不能开泛域名证书"
      )));
    }
    let mut zones = std::collections::BTreeSet::new();
    for zone in &gateway.spec.wildcard {
      if zone.starts_with("*.")
        || normalize_hostname(zone).ok().as_ref() != Some(zone)
      {
        return Err(ApiError::invalid(format!(
          "入口 {name} 的泛域名证书写 zone 本身，例如 example.com"
        )));
      }
      if !zones.insert(zone) {
        return Err(ApiError::invalid(format!(
          "入口 {name} 的泛域名证书 {zone} 写了两次"
        )));
      }
    }
    if gateway.spec.tls != GatewayTls::Off {
      let http = gateway.spec.http_port.unwrap_or(80);
      let https = gateway.spec.https_port.unwrap_or(443);
      if http == https {
        return Err(ApiError::invalid(format!(
          "网关 {name} 的 http_port 和 https_port 不能相同"
        )));
      }
    }
    let server = &gateway.spec.server;
    for (port, udp) in gateway_ports(&gateway.spec) {
      if let Some(other) = caddy_ports
        .insert((server.as_str(), udp, port), name.as_str())
      {
        let proto = if udp { "UDP" } else { "TCP" };
        return Err(ApiError::invalid(format!(
          "服务器 {server} 上入口 {name} 和 {other} 的 {proto} 端口 {port} 冲突"
        )));
      }
    }
    for f in &gateway.spec.layer4 {
      let listen = f.listen;
      if f.udp && (f.proxy_protocol.is_some() || f.tls_host.is_some())
      {
        return Err(ApiError::invalid(format!(
          "入口 {name} 的四层转发 {listen}：TLS 和 PROXY Protocol 只支持 TCP"
        )));
      }
      if let Some(host) = f.tls_host.as_deref() {
        validate_route_hostname(host, host)?;
        if is_wildcard_hostname(host)
          || host.parse::<std::net::IpAddr>().is_ok()
          || gateway.spec.tls == GatewayTls::Off
          || gateway.spec.tls_cert.is_some()
        {
          return Err(ApiError::invalid(format!(
            "入口 {name} 的四层转发 {listen}：需要具体的 TLS 域名和网关自动证书"
          )));
        }
        if world.routes.keys().any(|route| {
          route == host
            || route.strip_prefix("*.").is_some_and(|suffix| {
              host
                .split_once('.')
                .is_some_and(|(_, domain)| domain == suffix)
            })
        }) || world.edge_domain(host).is_some()
          || world
            .dns_records
            .values()
            .any(|record| record.spec.hostname == host)
          || tls_hosts
            .insert(host, name)
            .is_some_and(|other| other != name)
        {
          return Err(ApiError::invalid(format!(
            "四层 TLS 域名 {host} 已被其他入口或 DNS 配置使用"
          )));
        }
      }
      match (&f.service, &f.upstream) {
        (Some(svc), None) => {
          let service = world.services.get(svc).ok_or_else(|| ApiError::invalid(format!("入口 {name} 的四层转发 {listen} 指向的服务 {svc} 不存在")).suggest("wharf service list"))?;
          let port = world.service_port(svc, f.port.as_deref()).ok_or_else(|| ApiError::invalid(format!("入口 {name} 的四层转发 {listen}：找不到服务 {svc} 的端口")).with_hint("服务有多个端口时要写端口名"))?;
          let target = service.spec.ports.iter().find(|p| p.name == port).ok_or_else(|| ApiError::invalid(format!("入口 {name} 的四层转发 {listen}：找不到服务 {svc} 的端口")).with_hint("服务有多个端口时要写端口名"))?;
          if f.udp != target.udp {
            return Err(ApiError::invalid(format!(
              "入口 {name} 的四层转发 {listen}：协议和服务 {svc} 的端口 {port} 不一致"
            )));
          }
        }
        (None, Some(up)) => {
          if !valid_upstream(up) {
            return Err(ApiError::invalid(format!(
              "入口 {name} 的四层转发 {listen} 的上游 {up} 要写成 主机:端口"
            )));
          }
          if crate::host_access::is_metadata_upstream(up) {
            return Err(ApiError::invalid(format!(
              "入口 {name} 的四层转发 {listen} 不能指向云元数据或链路本地地址 {up}"
            )));
          }
        }
        _ => {
          return Err(ApiError::invalid(format!(
            "入口 {name} 的四层转发 {listen}：服务和上游二选一"
          )));
        }
      }
      if is_reserved_host_port(listen)
        || world.gateways.values().any(|g| {
          g.spec.server == *server
            && gateway_ports(&g.spec)
              .into_iter()
              .any(|(port, udp)| port == listen && udp == f.udp)
        })
      {
        return Err(ApiError::invalid(format!(
          "入口 {name} 的四层转发端口 {listen} 被 Wharf 占用或保留，换一个"
        )));
      }
      if !forwards.insert((server, f.udp, listen)) {
        return Err(ApiError::invalid(format!(
          "服务器 {server} 上的端口 {listen} 被多个四层转发使用"
        )));
      }
      if f.allow_ips.len() > 64 {
        return Err(ApiError::invalid(format!(
          "入口 {name} 的四层转发 {listen}：来源 IP 白名单最多 64 条"
        )));
      }
      let mut seen_l4_ips = BTreeSet::new();
      for raw in &f.allow_ips {
        let normalized =
          validate_allow_ip_entry(raw).map_err(|e| {
            ApiError::invalid(format!(
              "入口 {name} 的四层转发 {listen}：来源 IP 白名单 {}：{raw}",
              e.message
            ))
          })?;
        if let Some(srv) =
          crate::ip_acl::parse_server_ref(&normalized)
          && !world.servers.contains_key(srv)
        {
          return Err(ApiError::invalid(format!(
            "入口 {name} 的四层转发 {listen}：来源 IP 白名单引用了不存在的服务器 {srv}"
          )));
        }
        if !seen_l4_ips.insert(normalized) {
          return Err(ApiError::invalid(format!(
            "入口 {name} 的四层转发 {listen}：来源 IP 白名单 {raw} 重复"
          )));
        }
      }
      for (svc, service) in &world.services {
        if service.spec.server == *server
          && service.host_ports.iter().any(|(pname, &p)| {
            p == listen
              && service
                .spec
                .ports
                .iter()
                .find(|spec_p| spec_p.name == *pname)
                .is_some_and(|spec_p| spec_p.udp == f.udp)
          })
        {
          return Err(ApiError::invalid(format!(
            "服务器 {server} 上的端口 {listen} 已经给了服务 {svc}"
          )));
        }
      }
    }
    if let Some(page) = &gateway.spec.error_page {
      check_error_page(name, page)?;
    }
  }
  Ok(())
}
