use super::*;

impl World {
  /// 服务的端口名：指定了就用，只有一个端口时取它。
  pub fn service_port<'a>(
    &'a self,
    service: &str,
    port: Option<&'a str>,
  ) -> Option<&'a str> {
    let service = self.services.get(service)?;
    match port {
      Some(port) => Some(port),
      None if service.spec.ports.len() == 1 => {
        Some(service.spec.ports[0].name.as_str())
      }
      None => None,
    }
  }

  /// 为 image 来源的服务分配宿主机端口：保留已有分配，新端口从 20000 起取最小空闲值。
  /// 宿主机端口在同一台服务器上唯一。
  #[cfg(test)]
  pub fn allocate_ports(&mut self) -> Result<(), ApiError> {
    self.allocate_ports_with(&BTreeMap::new())
  }

  pub fn allocate_ports_with(
    &mut self,
    reserved: &BTreeMap<String, BTreeMap<(u16, bool), String>>,
  ) -> Result<(), ApiError> {
    let mut gateway_used: BTreeMap<String, BTreeSet<(u16, bool)>> =
      BTreeMap::new();
    for gateway in self.gateways.values() {
      if gateway.spec.kind == GatewayKind::Caddy {
        let entry = gateway_used
          .entry(gateway.spec.server.clone())
          .or_default();
        for binding in gateway_ports(&gateway.spec) {
          entry.insert(binding);
        }
        for f in &gateway.spec.layer4 {
          entry.insert((f.listen, f.udp));
        }
      }
    }
    let mut used: BTreeMap<String, BTreeSet<(u16, bool)>> =
      BTreeMap::new();
    let mut take = |server: &str, port: u16, udp: bool| {
      used
        .entry(server.to_string())
        .or_default()
        .insert((port, udp))
    };
    // 第一轮：固定端口（填了 host 的）和已有分配，按 (port, udp) 区分 TCP/UDP。
    let names: Vec<String> = self.services.keys().cloned().collect();
    let mut pending: Vec<(String, String, bool)> = Vec::new();
    for name in &names {
      let service = &self.services[name];
      let server = service.spec.server.clone();
      let mut assigned = BTreeMap::new();
      for port in &service.spec.ports {
        let fixed = port.host;
        let chosen = fixed
          .or_else(|| service.host_ports.get(&port.name).copied());
        match chosen {
          Some(p) => {
            if let Some(owner) = reserved
              .get(&server)
              .and_then(|r| r.get(&(p, port.udp)))
              .filter(|owner| *owner != name)
            {
              if fixed.is_some() {
                return Err(ApiError::invalid(format!(
                  "服务器 {server} 上宿主机端口 {p} 仍被本轮稍后下线的服务 {owner} 占用"
                )).with_hint("先下线或迁走旧服务，或为新服务换一个端口"));
              }
              pending.push((
                name.clone(),
                port.name.clone(),
                port.udp,
              ));
            } else if fixed.is_none()
              && (is_reserved_host_port(p)
                || gateway_used
                  .get(&server)
                  .is_some_and(|g| g.contains(&(p, port.udp))))
            {
              pending.push((
                name.clone(),
                port.name.clone(),
                port.udp,
              ));
            } else if !take(&server, p, port.udp) {
              if fixed.is_some() {
                return Err(ApiError::invalid(format!(
                  "服务器 {server} 上宿主机端口 {p} 被多个服务使用（服务 {name}）"
                )));
              }
              pending.push((
                name.clone(),
                port.name.clone(),
                port.udp,
              ));
            } else {
              assigned.insert(port.name.clone(), p);
            }
          }
          None => {
            pending.push((name.clone(), port.name.clone(), port.udp))
          }
        }
      }
      self.services.get_mut(name).unwrap().host_ports = assigned;
    }
    for (name, port_name, udp) in pending {
      let server = self.services[&name].spec.server.clone();
      let set = used.entry(server.clone()).or_default();
      let port = HOST_PORTS
        .clone()
        .find(|p| {
          !is_reserved_host_port(*p)
            && !set.contains(&(*p, udp))
            && !gateway_used
              .get(&server)
              .is_some_and(|g| g.contains(&(*p, udp)))
            && !reserved
              .get(&server)
              .is_some_and(|r| r.contains_key(&(*p, udp)))
        })
        .ok_or_else(|| {
          ApiError::internal(format!(
            "服务器 {server} 上没有空闲端口了"
          ))
        })?;
      set.insert((port, udp));
      self
        .services
        .get_mut(&name)
        .unwrap()
        .host_ports
        .insert(port_name, port);
    }
    Ok(())
  }
}

/// 单个 Caddy 网关实际绑定的宿主机端口 `(port, is_udp)`。
/// `GatewayTls::Off` 只监听 HTTP（TCP），不占用 HTTPS（TCP/UDP）端口。
pub(crate) fn gateway_ports(spec: &GatewaySpec) -> Vec<(u16, bool)> {
  if spec.kind != GatewayKind::Caddy {
    return Vec::new();
  }
  let mut out = vec![(spec.http_port.unwrap_or(80), false)];
  if spec.tls != GatewayTls::Off {
    let https = spec.https_port.unwrap_or(443);
    out.push((https, false));
    if spec.http3.is_on() {
      out.push((https, true));
    }
  }
  out
}

pub(crate) fn is_reserved_host_port(port: u16) -> bool {
  [
    0,
    22,
    crate::link::FRPS_PORT,
    7700,
    wharf_api_types::agent::PROBE_PORT,
    wharf_api_types::agent::REST_SERVER_PORT,
    wharf_api_types::agent::CORE_REST_SERVER_PORT,
    wharf_api_types::egress::SERVE_PORT,
    wharf_api_types::egress::LOCAL_PORT,
  ]
  .contains(&port)
    || (30000..=39999).contains(&port)
}
