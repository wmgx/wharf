use super::*;

pub fn effective_dns_ttl(route: &RouteSpec, proxied: bool) -> u32 {
  if proxied {
    1
  } else {
    route.dns_ttl.unwrap_or(if route.backup_gateway.is_some() {
      BACKUP_DEFAULT_DNS_TTL
    } else {
      1
    })
  }
}

pub fn resolve_dns_ttl(
  account: &str,
  explicit: Option<u32>,
  proxied: bool,
  has_backup: bool,
  caps: wharf_providers::DnsCapabilities,
) -> Result<u32, ApiError> {
  let ttl = if proxied {
    caps.default_ttl
  } else {
    explicit.unwrap_or(if has_backup {
      BACKUP_DEFAULT_DNS_TTL.max(caps.min_ttl)
    } else {
      caps.default_ttl
    })
  };
  caps
    .check_ttl(account, ttl)
    .map_err(|e| ApiError::invalid(e.message))?;
  Ok(ttl)
}

pub fn effective_dns_ttl_for(
  account: &str,
  route: &RouteSpec,
  proxied: bool,
  caps: wharf_providers::DnsCapabilities,
) -> Result<u32, ApiError> {
  resolve_dns_ttl(
    account,
    route.dns_ttl,
    proxied,
    route.backup_gateway.is_some(),
    caps,
  )
}

pub fn edge_owner(host: &str) -> String {
  format!("edge:{host}")
}

impl World {
  /// 绑定了这个域名的边缘应用。
  pub fn edge_domain(&self, host: &str) -> Option<(&str, &EdgeRow)> {
    self
      .edge_apps
      .iter()
      .find(|(_, a)| a.spec.domains.iter().any(|d| d == host))
      .map(|(n, a)| (n.as_str(), a))
  }

  pub fn layer4_tls_hosts(
    &self,
  ) -> impl Iterator<Item = (&str, &str)> {
    self.gateways.iter().flat_map(|(name, gateway)| {
      gateway.spec.layer4.iter().filter_map(move |forward| {
        forward
          .tls_host
          .as_deref()
          .map(|host| (host, name.as_str()))
      })
    })
  }

  /// Wharf 写的 DNS 记录归谁：路由用路由 id，边缘域名用 `edge:<域名>`。
  pub fn dns_owner(&self, host: &str) -> Option<String> {
    match self.routes.get(host) {
      Some(r) => Some(r.id.clone()),
      None => self
        .edge_domain(host)
        .map(|_| edge_owner(host))
        .or_else(|| {
          self
            .layer4_tls_hosts()
            .any(|(name, _)| name == host)
            .then(|| format!("l4:{host}"))
        }),
    }
  }
}
