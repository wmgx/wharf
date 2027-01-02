use super::*;

impl World {
  /// 整体校验。`joined` 是已经完成 join 的服务器。
  #[cfg(test)]
  pub fn validate(&self) -> Result<(), ApiError> {
    self.validate_against(&Self::default())
  }

  pub fn validate_against(
    &self,
    current: &Self,
  ) -> Result<(), ApiError> {
    self.validate_against_rename(current, None)
  }

  pub(crate) fn validate_against_rename(
    &self,
    current: &Self,
    rename: Option<(&str, &str)>,
  ) -> Result<(), ApiError> {
    crate::oidc::validate_names(self)?;
    crate::secret_policy::validate_world(self)?;
    for (name, server) in &self.servers {
      for exit in crate::egress::via_candidates(&server.settings) {
        if let Some(proxy) = exit.strip_prefix("proxy:")
          && !self.egress_proxies.contains_key(proxy)
        {
          return Err(ApiError::invalid(format!(
            "{name} 引用了不存在的外部出口 {proxy}"
          )));
        }
      }
      if let Some(routes) = &server.settings.tailscale_routes {
        crate::tailscale::validate_routes(routes)?;
      }
      crate::link::validate_private_addr(
        name,
        server.settings.private_addr.as_ref(),
      )?;
    }
    for (name, service) in &self.services {
      validate_service(self, name, &service.spec)?;
      if let Some(binding) = &service.spec.actions {
        let set =
          self.action_sets.get(&binding.set).ok_or_else(|| {
            ApiError::invalid(format!(
              "服务 {name} 引用了不存在的动作定义 {}",
              binding.set
            ))
          })?;
        if set.spec.auth.is_some() {
          crate::api::check_secret_name(&binding.secret)?;
        } else if !binding.secret.is_empty() {
          return Err(ApiError::invalid(format!(
            "服务 {name} 的动作定义未设置 auth，不能绑定密钥"
          )));
        }
        set.spec.validate_defaults(&binding.defaults)?;
      }
      if let Some(monitor) = &service.spec.monitor {
        let old = current
          .services
          .get(name)
          .and_then(|row| row.spec.monitor.as_ref());
        crate::monitor::validate(monitor, old)?;
      }
      crate::service_monitor::validate(
        &service.spec,
        current.services.get(name).map(|row| &row.spec),
      )?;
    }
    let mut service_ports = BTreeMap::<_, Vec<&str>>::new();
    for (name, service) in &self.services {
      let server = service.spec.server.as_str();
      for (port_name, &port) in &service.host_ports {
        let udp = service
          .spec
          .ports
          .iter()
          .any(|p| p.name == *port_name && p.udp);
        let owners =
          service_ports.entry((server, port, udp)).or_default();
        let occupied_before = |owner: &str| {
          current.services.get(owner).is_some_and(|old| {
            old.spec.server == server
              && old.host_ports.iter().any(|(key, &bound)| {
                bound == port
                  && old
                    .spec
                    .ports
                    .iter()
                    .any(|p| p.name == *key && p.udp)
                    == udp
              })
          })
        };
        for &other in owners.iter().filter(|&&other| other != name) {
          if !(occupied_before(other) && occupied_before(name)) {
            let proto = if udp { "UDP" } else { "TCP" };
            return Err(ApiError::invalid(format!(
              "服务器 {server} 上宿主机 {proto} 端口 {port} 被服务 {other} 和 {name} 同时占用"
            )));
          }
        }
        owners.push(name);
      }
    }
    crate::shared_volumes::validate_world(self)?;
    for (name, row) in &self.services {
      let previous_name = match rename {
        Some((from, to)) if name == to => from,
        _ => name.as_str(),
      };
      for target in row.spec.links.keys() {
        if !self.services.contains_key(target) {
          let preexisting = current
            .services
            .get(previous_name)
            .is_some_and(|old| old.spec.links.contains_key(target));
          if !preexisting {
            return Err(
              ApiError::invalid(format!(
                "服务 {name} 声明关联的目标服务 {target} 不存在"
              ))
              .with_hint("确认目标服务名，或先部署目标服务")
              .suggest("wharf service list"),
            );
          }
        }
      }
    }
    crate::named_networks::validate_world(self)?;
    for (name, app) in &self.edge_apps {
      crate::edge::validate_app(self, name, &app.spec)?;
    }
    validate_gateways(self, current)?;
    for (host, route) in &self.routes {
      validate_route_hostname(host, &route.spec.hostname)?;
      if self.edge_apps.contains_key(&route.spec.service) {
        return Err(
          ApiError::invalid(format!(
            "路由 {host} 指向边缘应用 {}：边缘应用的域名写在应用自己的 domains 里",
            route.spec.service
          ))
          .suggest(format!(
            "wharf network edge domain add {} {host}",
            route.spec.service
          )),
        );
      }
      self.check_route_gateway(host, &route.spec)?;
      crate::entry_protection::validate_route(
        self,
        host,
        &route.spec,
      )?;
      if let Some(sso) = &route.spec.sso {
        crate::sso_login::validate_route(
          self,
          host,
          &route.spec,
          sso,
        )?;
        crate::gate::step_up::validate_sso_session(host, sso)?;
        if let Some(header) = &sso.header {
          if sso.mode != wharf_api_types::spec::SsoMode::Header {
            return Err(ApiError::invalid(format!(
              "域名 {host}：只有 header 方式才能设请求头名字"
            )));
          }
          if header.is_empty()
            || header.len() > 64
            || !header.as_bytes()[0].is_ascii_alphabetic()
            || !header
              .bytes()
              .all(|b| b.is_ascii_alphanumeric() || b == b'-')
          {
            return Err(ApiError::invalid(format!(
              "域名 {host}：请求头名字 {header} 写得不对"
            )));
          }
          let lower = header.to_ascii_lowercase();
          if matches!(
            lower.as_str(),
            "cookie" | "host" | "authorization" | "x-wharf-key"
          ) || lower.starts_with("x-forwarded-")
          {
            return Err(ApiError::invalid(format!(
              "域名 {host}：不能用 {header} 做用户名请求头"
            )));
          }
        }
        if route.spec.auth {
          return Err(ApiError::invalid(format!(
            "域名 {host}：门禁和登录保护只能开一个"
          )));
        }
        if route.spec.redirect.is_some() {
          return Err(ApiError::invalid(format!(
            "域名 {host}：跳转的域名不能开门禁"
          )));
        }
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind != GatewayKind::Caddy
        }) {
          return Err(ApiError::invalid(format!(
            "域名 {host}：Cloudflare 隧道入口不支持门禁"
          )));
        }
        for path in &sso.skip_paths {
          if sso.skip_paths.len() > 20
            || crate::gate::normalize_skip_path(path).is_err()
          {
            return Err(ApiError::invalid(format!(
              "域名 {host}：排除的路径 {path} 写得不对"
            )));
          }
        }
      }
      if let Some(bearer) = &route.spec.oidc_bearer {
        if route.spec.auth {
          return Err(ApiError::invalid(format!(
            "域名 {host}：API 令牌代换和登录保护只能开一个"
          )));
        }
        if route.spec.sso.is_some() {
          return Err(ApiError::invalid(format!(
            "域名 {host}：API 令牌代换和门禁只能开一个"
          )));
        }
        if route.spec.uses_share_gate() {
          return Err(ApiError::invalid(format!(
            "域名 {host}：API 令牌代换不能与临时分享密码或次数限制同时开启"
          )));
        }
        if route.spec.redirect.is_some() {
          return Err(ApiError::invalid(format!(
            "域名 {host}：跳转的域名不能开启 API 令牌代换"
          )));
        }
        if is_wildcard_hostname(host) {
          return Err(ApiError::invalid(format!(
            "域名 {host}：泛子域名不支持 API 令牌代换"
          )));
        }
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind != GatewayKind::Caddy
        }) {
          return Err(ApiError::invalid(format!(
            "域名 {host}：API 令牌代换只支持 caddy 网关"
          )));
        }
        if bearer.clients.len() > 50 {
          return Err(ApiError::invalid(format!(
            "域名 {host}：API 令牌代换客户端最多 50 个"
          )));
        }
        for (client_id, secret) in &bearer.clients {
          if client_id.is_empty()
            || client_id.len() > 128
            || !client_id.as_bytes()[0].is_ascii_alphanumeric()
            || client_id.ends_with('.')
            || client_id.contains("..")
            || !client_id.bytes().all(|b| {
              b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'-' | b'_' | b'.')
            })
          {
            return Err(ApiError::invalid(format!(
              "域名 {host}：API 令牌代换的 client_id {client_id} 格式不对（仅支持小写字母、数字、-、_、.，以字母或数字开头）"
            )));
          }
          crate::api::check_secret_name(secret)?;
          crate::secret_policy::refuse_managed(secret)?;
          crate::secret_policy::reject_system_secret(
            secret,
            &format!("域名 {host} 的 API 令牌代换"),
          )?;
        }
      }
      if route.spec.caddy_file.is_some() {
        return Err(
          ApiError::invalid(format!(
            "路由 {host} 的 caddy_file 需要由 CLI 读取后提交"
          ))
          .with_hint("用 wharf plan -f 提交，CLI 会自动读取外置文件"),
        );
      }
      if !route.spec.snippets.is_empty() {
        if route.spec.redirect.is_some()
          || route.spec.snippets.len() > 32
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：跳转不能引用片段，每条路由最多引用 32 个片段"
          )));
        }
        let gateways = self.route_gateways(&route.spec);
        for snippet in &route.spec.snippets {
          wharf_api_types::validate_name("片段", snippet)?;
          if gateways.is_empty()
            || gateways.iter().any(|name| {
              self.gateways.get(*name).is_none_or(|g| {
                !g.spec.snippets.contains_key(snippet)
              })
            })
          {
            return Err(ApiError::invalid(format!(
              "路由 {host}：主备网关都需要片段 {snippet}"
            )));
          }
        }
      }
      if let Some(custom) = &route.spec.caddy {
        let bad = |m: &str| {
          Err(ApiError::invalid(format!(
            "路由 {host}：自定义 Caddy 配置{m}"
          )))
        };
        if route.spec.redirect.is_some() {
          return bad("不能用在跳转上");
        }
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind != GatewayKind::Caddy
        }) {
          return bad("只支持 caddy 网关");
        }
        if let Err(m) = check_custom_caddy_boundaries(custom) {
          return bad(m);
        }
      }
      if route.spec.rate_limit.is_some() || route.spec.block_scanners
      {
        if route.spec.redirect.is_some() {
          return Err(ApiError::invalid(format!(
            "路由 {host}：跳转不能设置限速和拦截扫描"
          )));
        }
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind
            == GatewayKind::CloudflareTunnel
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host}：限速和拦截扫描只支持 caddy 网关"
          )));
        }
      }
      if route
        .spec
        .rate_limit
        .is_some_and(|n| !(10..=100000).contains(&n))
      {
        return Err(ApiError::invalid(format!(
          "路由 {host} 的限速要在每分钟 10 到 100000 次之间"
        )));
      }
      if let Some(minutes) = route.spec.failover_minutes {
        if !(1..=60).contains(&minutes) {
          return Err(ApiError::invalid(format!(
            "路由 {host} 的 failover_minutes 必须在 1 到 60 分钟之间"
          )));
        }
        if route.spec.backup_gateway.is_none() {
          return Err(ApiError::invalid(format!(
            "路由 {host} 配置 failover_minutes 前需要配置备用入口"
          )));
        }
      }
      if let Some(ttl) = route.spec.dns_ttl.filter(|ttl| *ttl != 1) {
        if !(60..=86400).contains(&ttl) {
          return Err(ApiError::invalid(format!(
            "路由 {host} 的 dns_ttl 必须是 1（自动）或 60 到 86400 秒之间"
          )));
        }
        if self.route_gateways(&route.spec).iter().all(|gw| {
          self.gateways[*gw].spec.kind
            == GatewayKind::CloudflareTunnel
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host} 走 Cloudflare 隧道（代理记录），TTL 固定由厂商自动管理，不能自定义 dns_ttl"
          )));
        }
      }
      if route.spec.dns == RouteDnsMode::Manual {
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind
            == GatewayKind::CloudflareTunnel
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host}：Cloudflare 隧道必须自动管理 DNS，不能设为手动 DNS"
          )));
        }
        if route.spec.backup_gateway.is_some() {
          return Err(ApiError::invalid(format!(
            "路由 {host}：手动 DNS 模式不能配置备用入口（无法自动切换 DNS）"
          )));
        }
        if route.spec.dns_ttl.is_some() {
          return Err(ApiError::invalid(format!(
            "路由 {host}：手动 DNS 模式由你自己维护解析，不能设置 dns_ttl"
          )));
        }
        if route.spec.internal
          && let Some(gw) = self.route_gateway(&route.spec)
          && self.gateways[gw].spec.tls == GatewayTls::Auto
        {
          return Err(
            ApiError::invalid(format!(
              "路由 {host}：手动 DNS + 内网域名无法走 DNS-01 自动签发公网证书"
            ))
            .with_hint(
              "切到 --dns auto，或把网关证书模式改为 internal / off",
            ),
          );
        }
        if let Some(gw) = self.route_gateway(&route.spec)
          && self.gateways[gw].spec.acme_challenge
            == AcmeChallenge::Dns
          && route.spec.tls_cert.is_none()
          && self.gateways[gw].spec.tls_cert.is_none()
          && !host.split_once('.').is_some_and(|(_, zone)| {
            self.gateways[gw].spec.wildcard.iter().any(|z| z == zone)
          })
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：手动 DNS 无法在入口 {gw} 上使用强制 DNS-01"
          ))
          .with_hint("切到 --dns auto，或配置自带证书"));
        }
      }
      if route.spec.internal {
        if route.spec.redirect.is_some() {
          return Err(ApiError::invalid(format!(
            "路由 {host}：跳转不能设成只在内网访问"
          )));
        }
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind
            == GatewayKind::CloudflareTunnel
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host}：只在内网访问只支持 caddy 网关"
          )));
        }
        if route.spec.backup_gateway.is_some() {
          return Err(ApiError::invalid(format!(
            "路由 {host}：只在内网访问的域名不能设备用入口"
          )));
        }
        if let Some(gw) = self.route_gateway(&route.spec)
          && self.gateways[gw].spec.wildcard.contains(host)
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：它是入口 {gw} 泛域名证书的 zone 本身，不能设成只在内网访问"
          )));
        }
      }
      if route.spec.expires_at.is_none()
        && (route.spec.share_keep
          || route.spec.share_pin_hash.is_some()
          || route.spec.share_max_uses.is_some())
      {
        return Err(ApiError::invalid(format!(
          "路由 {host}：到期保留、访问密码和次数限制只能用于临时分享（需要设置 expires_at）"
        )));
      }
      if let Some(hash) = &route.spec.share_pin_hash
        && !wharf_api_types::share_pin::is_valid_hash(hash)
      {
        return Err(ApiError::invalid(format!(
          "路由 {host}：临时分享访问密码哈希格式无效"
        )));
      }
      if let Some(max) = route.spec.share_max_uses
        && !(1..=100_000).contains(&max)
      {
        return Err(ApiError::invalid(format!(
          "路由 {host}：临时分享访问次数上限须在 1 到 100000 之间"
        )));
      }
      if route.spec.uses_share_gate()
        && (route.spec.sso.is_some() || route.spec.auth)
      {
        return Err(ApiError::invalid(format!(
          "路由 {host}：临时分享的访问密码或次数限制不能与门禁或基础认证同时开启；带门禁域名请改用 wharf network gate pass"
        )));
      }
      if route.spec.expires_at.is_some() {
        if route.spec.service.is_empty() {
          return Err(ApiError::invalid(format!(
            "路由 {host}：临时分享只能指向服务"
          )));
        }
        if route.spec.backup_gateway.is_some()
          || self.route_gateways(&route.spec).iter().any(|name| {
            self.gateways[*name].spec.kind
              == GatewayKind::CloudflareTunnel
          })
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：临时分享只支持 caddy 入口，不能设备用入口"
          )));
        }
        if let Some(gw) = self.route_gateway(&route.spec)
          && !self.gateways[gw].spec.wildcard.iter().any(|zone| {
            host.split_once('.').is_some_and(|(_, rest)| rest == zone)
          })
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：临时分享的域名要在入口 {gw} 的泛域名证书下"
          )).suggest(format!("wharf gateway wildcard {gw} --zone <zone> --apply"))
            .with_hint(format!("要关掉泛域名证书，先删掉这个分享：wharf route rm {host} --apply")));
        }
      }
      if route.spec.tls_cert.is_some() != route.spec.tls_key.is_some()
      {
        return Err(ApiError::invalid(format!(
          "路由 {host}：tls_cert 和 tls_key 必须成对设置"
        )));
      }
      if let (Some(cert), Some(key)) =
        (&route.spec.tls_cert, &route.spec.tls_key)
      {
        if self.route_gateways(&route.spec).iter().any(|name| {
          let gw = &self.gateways[*name].spec;
          gw.kind != GatewayKind::Caddy || gw.tls == GatewayTls::Off
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host}：自带证书只支持开启 HTTPS 的 caddy 网关"
          )));
        }
        for secret in [cert, key] {
          crate::api::check_secret_name(secret)?;
          crate::secret_policy::refuse_managed(secret)?;
          crate::secret_policy::reject_system_secret(
            secret,
            "路由证书",
          )?;
        }
      }
      if let Some(origin) = &route.spec.tunnel_origin {
        if self.route_gateways(&route.spec).iter().all(|name| {
          self.gateways[*name].spec.kind
            != GatewayKind::CloudflareTunnel
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host}：tunnel_origin 只支持 cloudflare_tunnel 网关"
          )));
        }
        validate_tunnel_origin(&format!("路由 {host}"), origin)?;
      }
      if is_wildcard_hostname(host) {
        if self.route_gateways(&route.spec).iter().any(|name| {
          self.gateways[*name].spec.kind != GatewayKind::Caddy
        }) {
          return Err(ApiError::invalid(format!(
            "路由 {host}：泛子域名转发只支持 caddy 网关"
          )));
        }
        if route.spec.sso.is_some()
          || route.spec.expires_at.is_some()
          || route.spec.core_mesh_only
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：泛子域名转发不支持门禁、临时分享或控制面组网限制"
          )));
        }
      }
      if route.spec.offline {
        if !route.spec.service.is_empty()
          || route.spec.upstream.is_some()
          || route.spec.redirect.is_some()
          || route.spec.port.is_some()
          || !route.spec.paths.is_empty()
          || route.spec.sso.is_some()
          || route.spec.auth
          || route.spec.expires_at.is_some()
          || route.spec.disabled
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：已下线页不能与服务、上游、跳转、路径转发、门禁、基础认证、临时分享或临时停用同时设置"
          )));
        }
        if let Some(page) = &route.spec.offline_page {
          if self.route_gateways(&route.spec).iter().any(|name| {
            self.gateways[*name].spec.kind != GatewayKind::Caddy
          }) {
            return Err(ApiError::invalid(format!(
              "路由 {host}：自定义已下线页只支持 caddy 网关"
            )));
          }
          check_route_error_page(host, "已下线页", page)?;
        }
        continue;
      }
      if let Some(target) = &route.spec.redirect {
        self.check_redirect(host, &route.spec, target)?;
        continue;
      }
      self.validate_route_rules(host, &route.spec)?;
      if let Some(up) = &route.spec.upstream {
        if !route.spec.service.is_empty() || route.spec.port.is_some()
        {
          return Err(ApiError::invalid(format!(
            "路由 {host}：服务和上游地址二选一"
          )));
        }
        if !valid_upstream(up) {
          return Err(ApiError::invalid(format!(
            "路由 {host} 的上游 {up} 要写成 主机:端口，例如 127.0.0.1:8080"
          )));
        }
        self.validate_paths(host, &route.spec)?;
        continue;
      }
      let Some(service) = self.services.get(&route.spec.service)
      else {
        return Err(
          ApiError::invalid(format!(
            "路由 {host} 指向的服务 {} 不存在",
            route.spec.service
          ))
          .suggest("wharf service list"),
        );
      };
      let Some(port) = self.route_port(&route.spec) else {
        let names: Vec<&str> = service
          .spec
          .ports
          .iter()
          .map(|p| p.name.as_str())
          .collect();
        return Err(if names.is_empty() {
          ApiError::invalid(format!(
            "服务 {} 没有声明端口，路由 {host} 无处可去",
            route.spec.service
          ))
          .with_hint("给服务加上 --port，例如 --port http=80")
        } else {
          ApiError::invalid(format!(
            "服务 {} 有多个端口，路由 {host} 需要指定 --port（可选：{}）",
            route.spec.service,
            names.join("、")
          ))
        });
      };
      if !service.spec.ports.iter().any(|p| p.name == port) {
        return Err(ApiError::invalid(format!(
          "服务 {} 没有名为 {port} 的端口",
          route.spec.service
        )));
      }
      if service.spec.ports.iter().any(|p| p.name == port && p.udp) {
        let svc = &route.spec.service;
        return Err(ApiError::invalid(format!(
          "路由 {host}：服务 {svc} 的端口 {port} 是 UDP，不能给域名用"
        )));
      }
      self.validate_paths(host, &route.spec)?;
    }
    crate::dns_records::validate_world(self)?;
    Ok(())
  }
}
