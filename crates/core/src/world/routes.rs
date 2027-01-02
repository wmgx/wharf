use super::*;

impl World {
  /// 路由的上游地址：直接写的地址，或按服务算出来的。
  pub fn route_upstream(
    &self,
    net: &crate::render::Net,
    gateway: &wharf_api_types::spec::GatewaySpec,
    host: &str,
    route: &RouteSpec,
  ) -> Result<String, ApiError> {
    if let Some(up) = &route.upstream {
      return Ok(up.clone());
    }
    let port = self.route_port(route).ok_or_else(|| {
      ApiError::invalid(format!("路由 {host} 没有可用的端口"))
    })?;
    crate::render::upstream(
      self,
      net,
      gateway,
      &route.service,
      port,
      route.link,
    )
  }

  /// 路由指向的端口名。
  pub fn route_port<'a>(
    &'a self,
    route: &'a RouteSpec,
  ) -> Option<&'a str> {
    self.service_port(&route.service, route.port.as_deref())
  }

  pub(super) fn validate_paths(
    &self,
    host: &str,
    route: &RouteSpec,
  ) -> Result<(), ApiError> {
    if route.paths.is_empty() {
      return Ok(());
    }
    let bad =
      |m: String| Err(ApiError::invalid(format!("路由 {host}：{m}")));
    let tunnel = self.route_gateways(route).iter().any(|gw| {
      self.gateways[*gw].spec.kind == GatewayKind::CloudflareTunnel
    });
    let mut seen = BTreeSet::new();
    for p in &route.paths {
      if let Err(message) = validate_route_path(&p.path) {
        return bad(format!("路径 {}：{message}", p.path));
      }
      let match_path = if tunnel {
        p.path.to_ascii_lowercase()
      } else {
        p.path.clone()
      };
      if !seen.insert(match_path) {
        return bad(format!("路径 {} 重复", p.path));
      }
      if p.upstream_host.as_deref().is_some_and(|host| {
        !crate::caddy_validate::valid_http_host(host)
      }) {
        return bad(format!(
          "路径 {}：upstream_host 要写成主机或主机:端口",
          p.path
        ));
      }
      if p.strip_prefix && p.rewrite.is_some() {
        return bad(format!(
          "路径 {}：strip_prefix 和 rewrite 不能同时设置",
          p.path
        ));
      }
      if p.strip_prefix && !p.path.ends_with("/*") {
        return bad(format!(
          "路径 {}：strip_prefix 只适用于以 /* 结尾的前缀路径",
          p.path
        ));
      }
      if let Some(rewrite) = &p.rewrite
        && let Err(message) =
          validate_rewrite_target(&p.path, rewrite)
      {
        return bad(format!("路径 {} 的 rewrite：{message}", p.path));
      }
      match (&p.service, &p.upstream) {
        (Some(service), None) => {
          if !self.services.contains_key(service) {
            return bad(format!(
              "路径 {} 指向的服务 {service} 不存在",
              p.path
            ));
          }
          let Some(port) =
            self.service_port(service, p.port.as_deref())
          else {
            return bad(format!(
              "路径 {} 要指定服务 {service} 的端口",
              p.path
            ));
          };
          if !self.services[service]
            .spec
            .ports
            .iter()
            .any(|x| x.name == port)
          {
            return bad(format!(
              "服务 {service} 没有名为 {port} 的端口"
            ));
          }
          if self.services[service]
            .spec
            .ports
            .iter()
            .any(|p| p.name == port && p.udp)
          {
            return bad(format!(
              "服务 {service} 的端口 {port} 是 UDP，不能给域名用"
            ));
          }
        }
        (None, Some(up)) => {
          if p.port.is_some() || !valid_upstream(up) {
            return bad(format!(
              "路径 {} 的上游 {up} 要写成 主机:端口，例如 127.0.0.1:8080",
              p.path
            ));
          }
        }
        _ => {
          return bad(format!(
            "路径 {} 要指定服务或上游（二选一）",
            p.path
          ));
        }
      }
    }
    Ok(())
  }

  pub(super) fn check_route_gateway(
    &self,
    host: &str,
    route: &RouteSpec,
  ) -> Result<(), ApiError> {
    match self.route_gateway(route) {
      None => Err(
        ApiError::invalid(format!(
          "路由 {host} 没有指定网关，也没有默认网关"
        ))
        .with_hint("先创建一个默认网关")
        .suggest(
          "wharf gateway add <name> --server <server> --default",
        ),
      ),
      Some(gw) if !self.gateways.contains_key(gw) => Err(
        ApiError::invalid(format!("路由 {host} 的网关 {gw} 不存在"))
          .suggest("wharf gateway list"),
      ),
      Some(primary) => match route.backup_gateway.as_deref() {
        None => Ok(()),
        Some(b) if b == primary => Err(ApiError::invalid(format!(
          "路由 {host} 的备用入口和主网关是同一个 {b}"
        ))),
        Some(b) => match self.gateways.get(b) {
          None => Err(
            ApiError::invalid(format!(
              "路由 {host} 的备用入口 {b} 不存在"
            ))
            .suggest("wharf gateway list"),
          ),
          Some(g)
            if g.spec.server
              == self.gateways[primary].spec.server =>
          {
            Err(ApiError::invalid(format!(
              "路由 {host} 的备用入口 {b} 和主网关在同一台机器上，起不到备用作用"
            )))
          }
          Some(_) => Ok(()),
        },
      },
    }
  }

  pub(super) fn check_redirect(
    &self,
    host: &str,
    route: &RouteSpec,
    target: &str,
  ) -> Result<(), ApiError> {
    if !route.service.is_empty()
      || route.upstream.is_some()
      || route.port.is_some()
      || !route.paths.is_empty()
      || route.auth
      || route.link != LinkMode::Auto
      || route.default_path.is_some()
      || !route.path_redirects.is_empty()
      || !route.deny_paths.is_empty()
      || route.deny_status.is_some()
      || !route.headers.is_empty()
      || !route.allow_ips.is_empty()
      || !route.internal_paths.is_empty()
      || !route.allow_methods.is_empty()
      || !route.allow_referers.is_empty()
      || route.security_headers
      || route.noindex
      || route.error_page.is_some()
      || route.error_page_404.is_some()
      || route.upstream_protocol.is_some()
      || route.upstream_tls_insecure
      || !route.upstream_backups.is_empty()
      || route.upstream_retry.is_some()
      || route.max_in_flight.is_some()
      || route.profile.is_some()
      || route.max_body_mb.is_some()
      || route.upstream_timeout_secs.is_some()
      || route.compress
      || route.cache_static
      || route.mask_5xx
      || !route.well_known.is_empty()
      || route.cors.is_some()
      || route.inject.is_some()
      || route.offline
      || route.offline_page.is_some()
    {
      return Err(ApiError::invalid(format!(
        "路由 {host}：跳转不能和服务、上游、端口、路径规则、访问控制、响应头、错误页、登录保护、反向隧道或已下线页同时设置"
      )));
    }
    if route
      .redirect_status
      .is_some_and(|code| !valid_redirect_status(code))
    {
      return Err(ApiError::invalid(format!(
        "路由 {host}：跳转状态码只支持 301、302、307、308"
      )));
    }
    let target_host = redirect_host(target).ok_or_else(|| {
      ApiError::invalid(format!(
        "路由 {host} 的跳转目标 {target} 不合法"
      ))
      .with_hint(
        "写成 https://主机[:端口][/路径]，不带 ?、#，末尾不带 /",
      )
    })?;
    if target_host.eq_ignore_ascii_case(host) {
      return Err(ApiError::invalid(format!(
        "路由 {host} 不能跳转到自己"
      )));
    }
    if self.route_gateways(route).iter().any(|name| {
      self.gateways[*name].spec.kind == GatewayKind::CloudflareTunnel
    }) {
      return Err(ApiError::invalid(format!(
        "路由 {host}：跳转只支持 caddy 网关"
      )));
    }
    Ok(())
  }

  pub(super) fn validate_route_rules(
    &self,
    host: &str,
    route: &RouteSpec,
  ) -> Result<(), ApiError> {
    let bad =
      |m: String| Err(ApiError::invalid(format!("路由 {host}：{m}")));
    if route.inject.is_some()
      && self.route_gateways(route).iter().any(|name| {
        self
          .gateways
          .get(*name)
          .is_some_and(|g| g.spec.kind != GatewayKind::Caddy)
      })
    {
      return bad("网页脚本注入只支持 caddy 网关".into());
    }
    if route.has_caddy_route_rules()
      && self.route_gateways(route).iter().any(|name| {
        self
          .gateways
          .get(*name)
          .is_some_and(|g| g.spec.kind != GatewayKind::Caddy)
      })
    {
      return bad(
        "路径规则、访问控制、响应头和按域名错误页只支持 caddy 网关"
          .into(),
      );
    }
    if route.redirect.is_none() && route.redirect_status.is_some() {
      return bad("redirect_status 只能配合 --redirect 使用".into());
    }
    if let Some(target) = &route.default_path
      && let Err(msg) = validate_default_path(target)
    {
      return bad(format!("default_path {target}：{msg}"));
    }
    if route.path_redirects.len() > 50 {
      return bad("子路径跳转最多 50 条".into());
    }
    let mut seen_redirects = BTreeSet::new();
    for rule in &route.path_redirects {
      if let Err(msg) = validate_path_redirect(rule) {
        return bad(format!("子路径跳转 {}：{msg}", rule.from));
      }
      if !seen_redirects.insert(rule.from.as_str()) {
        return bad(format!("子路径跳转 {} 重复", rule.from));
      }
      if route.paths.iter().any(|p| p.path == rule.from) {
        return bad(format!(
          "子路径跳转 {} 与按路径转发冲突",
          rule.from
        ));
      }
    }
    if route.deny_paths.len() > 64 {
      return bad("屏蔽路径最多 64 条".into());
    }
    let mut seen_deny = BTreeSet::new();
    for path in &route.deny_paths {
      if let Err(msg) = validate_route_path(path) {
        return bad(format!("屏蔽路径 {path}：{msg}"));
      }
      if !seen_deny.insert(path.as_str()) {
        return bad(format!("屏蔽路径 {path} 重复"));
      }
    }
    if let Some(status) = route.deny_status {
      if route.deny_paths.is_empty() {
        return bad("deny_status 需要同时配置 deny_paths".into());
      }
      if !matches!(status, 403 | 404) {
        return bad("deny_status 只支持 403 或 404".into());
      }
    }
    if !route.headers.is_empty() {
      validate_route_headers(
        host,
        &route.headers,
        sso_header_name(route),
      )?;
    }
    if route.allow_ips.len() > 64 {
      return bad("来源 IP 白名单最多 64 条".into());
    }
    let mut seen_ips = BTreeSet::new();
    for raw in &route.allow_ips {
      let normalized = validate_allow_ip_entry(raw).map_err(|e| {
        ApiError::invalid(format!(
          "路由 {host}：来源 IP 白名单 {}：{raw}",
          e.message
        ))
      })?;
      if let Some(server) =
        crate::ip_acl::parse_server_ref(&normalized)
        && !self.servers.contains_key(server)
      {
        return bad(format!(
          "来源 IP 白名单引用了不存在的服务器 {server}"
        ));
      }
      if !seen_ips.insert(normalized) {
        return bad(format!("来源 IP 白名单 {raw} 重复"));
      }
    }
    if route.internal_paths.len() > 32 {
      return bad("内网限定路径最多 32 条".into());
    }
    let mut seen_internal = BTreeSet::new();
    for path in &route.internal_paths {
      // 整站仅内网只接受 `/*`，紧急关门靠它关闭公网访问。
      if path != "/*"
        && let Err(msg) = validate_route_path(path)
      {
        return bad(format!("内网限定路径 {path}：{msg}"));
      }
      if !seen_internal.insert(path.as_str()) {
        return bad(format!("内网限定路径 {path} 重复"));
      }
    }
    if route.allow_methods.len() > 16 {
      return bad("允许的 HTTP 方法最多 16 个".into());
    }
    let mut seen_methods = BTreeSet::new();
    for method in &route.allow_methods {
      if !valid_http_method(method) {
        return bad(format!("不支持的 HTTP 方法 {method}"));
      }
      if !seen_methods.insert(method.as_str()) {
        return bad(format!("HTTP 方法 {method} 重复"));
      }
    }
    if route.allow_referers.len() > 32 {
      return bad("Referer 白名单最多 32 条".into());
    }
    let mut seen_referers = BTreeSet::new();
    for referer in &route.allow_referers {
      if let Err(msg) = validate_referer_pattern(referer) {
        return bad(format!("Referer 白名单 {referer}：{msg}"));
      }
      if !seen_referers.insert(referer.as_str()) {
        return bad(format!("Referer 白名单 {referer} 重复"));
      }
    }
    if let Some(page) = &route.error_page {
      check_route_error_page(host, "错误页", page)?;
    }
    if let Some(page) = &route.error_page_404 {
      check_route_error_page(host, "404 错误页", page)?;
    }
    if route.offline_page.is_some() && !route.offline {
      return bad("offline_page 只能配合 offline 使用".into());
    }
    if route.upstream_tls_insecure
      && !matches!(
        route.upstream_protocol,
        Some(UpstreamProtocol::Https | UpstreamProtocol::Grpcs)
      )
    {
      return bad(
        "upstream_tls_insecure 只能在 upstream_protocol 为 https 或 grpcs 时开启"
          .into(),
      );
    }
    if !route.upstream_backups.is_empty() {
      let Some(primary) = route.upstream.as_deref() else {
        return bad(
          "upstream_backups 只能配合外部上游 upstream 使用".into(),
        );
      };
      if route.upstream_backups.len() > 8 {
        return bad("外部备用上游最多 8 个".into());
      }
      let mut seen = BTreeSet::from([primary]);
      for up in &route.upstream_backups {
        if !valid_upstream(up) {
          return bad(format!(
            "备用上游 {up} 要写成 主机:端口，例如 127.0.0.1:8080"
          ));
        }
        if crate::host_access::is_metadata_upstream(up) {
          return bad(format!(
            "备用上游 {up} 不能指向云元数据或链路本地地址"
          ));
        }
        if !seen.insert(up.as_str()) {
          return bad(format!(
            "备用上游 {up} 与主上游或其他备用重复"
          ));
        }
      }
    }
    if let Some(retry) = &route.upstream_retry {
      validate_upstream_retry(host, retry)?;
    }
    if let Some(max) = route.max_in_flight
      && !(1..=10_000).contains(&max)
    {
      return bad("max_in_flight 须在 1 到 10000 之间".into());
    }
    if let Some(mb) = route.max_body_mb
      && !(1..=102_400).contains(&mb)
    {
      return bad("max_body_mb 须在 1 到 102400 MB 之间".into());
    }
    if let Some(secs) = route.upstream_timeout_secs
      && !(1..=3600).contains(&secs)
    {
      return bad(
        "upstream_timeout_secs 须在 1 到 3600 秒之间".into(),
      );
    }
    if !route.well_known.is_empty() {
      validate_well_known(host, &route.well_known)?;
    }
    if let Some(cors) = &route.cors {
      validate_route_cors(host, cors)?;
    }
    if let Some(inject) = &route.inject {
      crate::caddy_validate::validate_route_inject(host, inject)?;
    }
    Ok(())
  }
}

pub fn normalize_hostname(
  hostname: &str,
) -> Result<String, ApiError> {
  wharf_providers::validate::normalize_hostname(hostname)
    .map_err(|e| ApiError::invalid(e.message))
}

pub fn is_wildcard_hostname(hostname: &str) -> bool {
  wharf_providers::validate::is_wildcard_hostname(hostname)
}

pub fn normalize_route_hostname(
  hostname: &str,
) -> Result<String, ApiError> {
  wharf_providers::validate::normalize_route_hostname(hostname)
    .map_err(|e| ApiError::invalid(e.message))
}

pub(super) fn normalize_route_rules(
  spec: &mut RouteSpec,
) -> Result<(), ApiError> {
  spec.default_path = spec
    .default_path
    .take()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  spec.error_page =
    spec.error_page.take().filter(|s| !s.trim().is_empty());
  spec.error_page_404 =
    spec.error_page_404.take().filter(|s| !s.trim().is_empty());
  spec.offline_page =
    spec.offline_page.take().filter(|s| !s.trim().is_empty());
  if !spec.allow_ips.is_empty() {
    let mut normalized = BTreeSet::new();
    for raw in &spec.allow_ips {
      normalized.insert(validate_allow_ip_entry(raw)?);
    }
    spec.allow_ips = normalized.into_iter().collect();
  }
  if !spec.allow_methods.is_empty() {
    let normalized: BTreeSet<String> = spec
      .allow_methods
      .iter()
      .map(|m| m.trim().to_ascii_uppercase())
      .collect();
    spec.allow_methods = normalized.into_iter().collect();
  }
  if !spec.allow_referers.is_empty() {
    let normalized: BTreeSet<String> = spec
      .allow_referers
      .iter()
      .map(|r| r.trim().trim_end_matches('.').to_ascii_lowercase())
      .collect();
    spec.allow_referers = normalized.into_iter().collect();
  }
  if !spec.upstream_backups.is_empty() {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in &spec.upstream_backups {
      let item = raw.trim().to_string();
      if !item.is_empty() && seen.insert(item.clone()) {
        out.push(item);
      }
    }
    spec.upstream_backups = out;
  }
  if !spec.well_known.is_empty() {
    let mut normalized = BTreeMap::new();
    for (k, v) in std::mem::take(&mut spec.well_known) {
      let key = normalize_well_known_key(&k);
      normalized.insert(key, v);
    }
    spec.well_known = normalized;
  }
  if let Some(cors) = &mut spec.cors {
    cors.origins = cors
      .origins
      .iter()
      .map(|o| o.trim().trim_end_matches('/').to_string())
      .filter(|o| !o.is_empty())
      .collect();
    cors.methods = cors
      .methods
      .iter()
      .map(|m| m.trim().to_ascii_uppercase())
      .filter(|m| !m.is_empty())
      .collect();
    cors.headers = cors
      .headers
      .iter()
      .map(|h| h.trim().to_string())
      .filter(|h| !h.is_empty())
      .collect();
    if cors.origins.is_empty()
      && cors.methods.is_empty()
      && cors.headers.is_empty()
      && !cors.credentials
      && cors.max_age.is_none()
    {
      spec.cors = None;
    }
  }
  Ok(())
}
