use super::infra::applied_config;
use super::service::describe_containers;
use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RemoteTunnelState {
  /// 远端当前入口规则。
  Rules(Vec<TunnelRule>),
  /// 远端隧道已不存在（HTTP 404）。
  Missing,
}

fn tunnel_rules_match(
  remote: &[TunnelRule],
  want: &[TunnelRule],
) -> bool {
  remote.len() == want.len()
    && remote.iter().zip(want).all(|(remote, want)| {
      (match (&remote.hostname, &want.hostname) {
        (Some(remote), Some(want)) => {
          remote.eq_ignore_ascii_case(want)
        }
        (None, None) => true,
        _ => false,
      }) && remote.service == want.service
        && remote.path == want.path
        && remote.origin_request == want.origin_request
    })
}

pub(super) async fn fetch_remote_tunnels(
  snap: &Snapshot,
  desired: &World,
  b: &mut Builder,
) -> BTreeMap<String, RemoteTunnelState> {
  let targets: Vec<(
    String,
    crate::db::AccountRow,
    wharf_providers::TunnelRef,
  )> = desired
    .gateways
    .iter()
    .filter_map(|(name, gw)| {
      let row = crate::tunnel::ready(snap, name, &gw.spec)?;
      let account = snap
        .accounts
        .iter()
        .find(|a| a.name == row.account)?
        .clone();
      Some((
        name.clone(),
        account,
        wharf_providers::TunnelRef {
          scope: row.scope.clone(),
          id: row.tunnel_id.clone(),
        },
      ))
    })
    .collect();
  if targets.is_empty() {
    return BTreeMap::new();
  }
  let results =
    futures_util::future::join_all(targets.into_iter().map(
      |(name, account, tunnel)| async move {
        let provider = match snapshot::tunnel_provider(&account) {
          Ok(p) => p,
          Err(e) => return (name, Err(e.message)),
        };
        match tokio::time::timeout(
          Duration::from_secs(15),
          provider.get_rules(&tunnel),
        )
        .await
        {
          Ok(Ok(Some(rules))) => {
            (name, Ok(RemoteTunnelState::Rules(rules)))
          }
          Ok(Ok(None)) => (name, Ok(RemoteTunnelState::Missing)),
          Ok(Err(e)) => (name, Err(e.message)),
          Err(_) => (name, Err("读取超时".into())),
        }
      },
    ))
    .await;
  let mut out = BTreeMap::new();
  for (name, res) in results {
    match res {
      Ok(state) => {
        out.insert(name, state);
      }
      Err(reason) => {
        b.warnings.push(format!(
          "无法读取网关 {name} 的远端隧道入口配置，跳过远端漂移检查（{reason}）"
        ));
      }
    }
  }
  out
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn gateway_items(
  b: &mut Builder,
  snap: &Snapshot,
  (current, before_net): (&World, &Net),
  (desired, net): (&World, &Net),
  status: &StatusMap,
  hub: &crate::hub::Hub,
) -> Result<(), ApiError> {
  gateway_items_with_remote(
    b,
    snap,
    (current, before_net),
    (desired, net),
    status,
    hub,
    &BTreeMap::new(),
  )
}

pub(super) fn gateway_items_with_remote(
  b: &mut Builder,
  snap: &Snapshot,
  (current, before_net): (&World, &Net),
  (desired, net): (&World, &Net),
  status: &StatusMap,
  hub: &crate::hub::Hub,
  remote_tunnels: &BTreeMap<String, RemoteTunnelState>,
) -> Result<(), ApiError> {
  for name in desired.gateways.keys() {
    let gw = &desired.gateways[name];
    if gw.spec.kind == GatewayKind::Caddy {
      for zone in &gw.spec.wildcard {
        if current
          .gateways
          .get(name)
          .is_some_and(|g| g.spec.wildcard.contains(zone))
        {
          continue;
        }
        if gw.spec.tls == GatewayTls::Auto
          && snap.account_for(zone).is_none()
        {
          return Err(ApiError::invalid(format!(
                        "入口 {name} 的泛域名证书 *.{zone}：没有厂商账号管理 {zone}"
                    ))
                    .suggest("wharf ops account list"));
        }
        b.warnings.push(format!("入口 {name} 开启 *.{zone} 的泛域名证书：这个入口上 {zone} 下一级的域名都改用这张证书，签出来之前（DNS 验证通常几十秒）这些域名的 HTTPS 打不开（验证记录由控制面写）"));
      }
    }
    if gw.spec.kind == GatewayKind::Caddy
      && gw.spec.tls == GatewayTls::Auto
    {
      for host in crate::acme_dns::allowed(desired, name) {
        if let Some((account, _)) = snap.account_for(&host) {
          let provider = snapshot::dns_provider(account)?;
          crate::acme_dns::require_txt(
            account,
            &host,
            provider.capabilities(),
          )?;
        }
      }
      let force_dns = gw.spec.acme_challenge
        == wharf_api_types::spec::AcmeChallenge::Dns;
      for (host, route) in &desired.routes {
        if !desired
          .route_gateways(&route.spec)
          .contains(&name.as_str())
        {
          continue;
        }
        let uses_byo =
          route.spec.tls_cert.is_some() || gw.spec.tls_cert.is_some();
        if uses_byo {
          continue;
        }
        if let Some(suffix) = host.strip_prefix("*.") {
          if snap.account_for(suffix).is_none() {
            b.warnings.push(format!("泛子域名 {host} 的证书要用 DNS 验证签，但没有厂商账号管理 {suffix}，证书签不出来"));
          }
          continue;
        }
        if (route.spec.internal || force_dns)
          && !host.split_once('.').is_some_and(|(_, zone)| {
            gw.spec.wildcard.iter().any(|z| z == zone)
          })
          && snap.account_for(host).is_none()
        {
          if route.spec.internal {
            b.warnings.push(format!("内网域名 {host} 的证书要用 DNS 验证签，但没有厂商账号管理它，证书签不出来"));
          } else {
            b.warnings.push(format!("域名 {host} 在入口 {name} 上强制走 DNS-01 签证书，但没有厂商账号管理它，证书签不出来"));
          }
        }
      }
      if let Some(ca) = &gw.spec.acme_ca {
        if let (Some(kid_name), Some(hmac_name)) =
          (&ca.eab_kid_secret, &ca.eab_hmac_secret)
        {
          let kid = snap.secrets.get(kid_name).ok_or_else(|| {
            ApiError::invalid(format!(
              "入口 {name} 引用的 ACME EAB 密钥 {kid_name} 不存在"
            ))
            .suggest(format!("wharf secret set {kid_name}"))
          })?;
          let hmac =
            snap.secrets.get(hmac_name).ok_or_else(|| {
              ApiError::invalid(format!(
                "入口 {name} 引用的 ACME EAB 密钥 {hmac_name} 不存在"
              ))
              .suggest(format!("wharf secret set {hmac_name}"))
            })?;
          crate::caddy_validate::validate_acme_eab_fill(kid, hmac)?;
        } else if ca.provider
          == wharf_api_types::spec::AcmeCaProvider::Google
        {
          b.warnings.push(format!(
            "入口 {name} 使用 Google Public CA，通常必须配置 EAB 密钥（--eab-kid-secret / --eab-hmac-secret）"
          ));
        } else if ca.provider
          == wharf_api_types::spec::AcmeCaProvider::Zerossl
          && gw.spec.email.is_none()
        {
          b.warnings.push(format!(
            "入口 {name} 使用 ZeroSSL 且未配置 EAB 密钥或 email，可能无法自动注册 ACME 账号"
          ));
        }
      }
    }
    let server = &gw.spec.server;
    let project = gateway_project(name);
    let r = snapshot::gateway_render(desired, net, name)?;
    if !r.custom_certs.is_empty() {
      let now = chrono::Utc::now();
      for cert_ref in &r.custom_certs {
        let cert_pem = snap
          .secrets
          .get(&cert_ref.cert_secret)
          .ok_or_else(|| {
            ApiError::invalid(format!(
              "入口 {name} 引用的证书密钥 {} 不存在",
              cert_ref.cert_secret
            ))
            .suggest(format!(
              "wharf secret set {}",
              cert_ref.cert_secret
            ))
          })?;
        let key_pem = snap
          .secrets
          .get(&cert_ref.key_secret)
          .ok_or_else(|| {
            ApiError::invalid(format!(
              "入口 {name} 引用的私钥密钥 {} 不存在",
              cert_ref.key_secret
            ))
            .suggest(format!(
              "wharf secret set {}",
              cert_ref.key_secret
            ))
          })?;
        let info =
          crate::cert::pem_info(cert_pem).ok_or_else(|| {
            ApiError::invalid(format!(
              "密钥 {} 不是合法的 PEM 证书",
              cert_ref.cert_secret
            ))
          })?;
        if !crate::cert::valid_private_key_pem(key_pem) {
          return Err(ApiError::invalid(format!(
            "密钥 {} 不是合法的 PEM 私钥",
            cert_ref.key_secret
          )));
        }
        if info.not_after <= now {
          b.warnings.push(format!(
            "密钥 {} 里的自带证书已过期（到期：{}）",
            cert_ref.cert_secret,
            info.not_after.format("%Y-%m-%d")
          ));
        }
        let target_path =
          format!("/etc/caddy/certs/{}.crt", cert_ref.stem);
        for site in &r.sites {
          if site
            .tls_cert
            .as_ref()
            .is_some_and(|(p, _)| p == &target_path)
            && !crate::cert::pem_matches_host(&info, &site.hostname)
          {
            b.warnings.push(format!(
              "自带证书 {} 的 SAN/CN 未覆盖域名 {}",
              cert_ref.cert_secret, site.hostname
            ));
          }
        }
      }
    }
    if !r.bearer_files.is_empty() {
      if !crate::render::caddy_image_supports_bearer(
        gw.spec.image.as_deref(),
      ) {
        return Err(ApiError::invalid(format!(
          "入口 {name} 当前网关镜像不支持 API 令牌代换（需要 wharf-caddy:2.11.9-13 或更新版本）"
        )));
      }
      for bf in &r.bearer_files {
        for (client_id, secret_name) in &bf.clients {
          let val = snap.secrets.get(secret_name).ok_or_else(|| {
            ApiError::invalid(format!(
              "路由 {} 的 API 令牌代换客户端 {client_id} 引用的密钥 {secret_name} 不存在",
              bf.host
            ))
            .suggest(format!("wharf secret set {secret_name}"))
          })?;
          if val.trim().is_empty() {
            return Err(ApiError::invalid(format!(
              "路由 {} 的 API 令牌代换客户端 {client_id} 引用的密钥 {secret_name} 不能为空",
              bf.host
            )));
          }
        }
      }
    }
    if r.sites.iter().any(|s| s.inject.is_some())
      && !crate::render::caddy_image_supports_inject(
        gw.spec.image.as_deref(),
      )
    {
      return Err(
        ApiError::invalid(format!(
          "入口 {name} 当前网关镜像不支持网页脚本注入（需要 wharf-caddy:2.11.9-14 或更新版本）"
        ))
        .with_hint(format!(
          "先将入口 {name} 的网关镜像升级到 wharf-caddy:2.11.9-14 或更新版本，再开启网页脚本注入"
        ))
        .suggest(format!(
          "wharf gateway update {name} --tag 2.11.9-14 --apply"
        )),
      );
    }
    let online = hub.is_online(server);
    if r.needs_link_cert && online {
      crate::link_cert::require_gateway_agent(hub, server, name)?;
    }
    if !r.custom_certs.is_empty() && online {
      crate::cert_board::require_gateway_certs_agent(
        hub, server, name,
      )?;
    }
    let after = Some(json!({
      "server": server,
      "sites": r.sites.iter().map(|s| json!({ "hostname": s.hostname, "upstream": s.upstream })).collect::<Vec<_>>(),
      "config": snapshot::redacted_config(&r.config, net),
    }));
    let tunnel_not_ready = gw.spec.kind
      == GatewayKind::CloudflareTunnel
      && crate::tunnel::ready(snap, name, &gw.spec).is_none();
    let remote_tunnel = (gw.spec.kind
      == GatewayKind::CloudflareTunnel)
      .then(|| remote_tunnels.get(name))
      .flatten();
    if matches!(remote_tunnel, Some(RemoteTunnelState::Missing)) {
      b.warnings.push(format!(
        "网关 {name} 在 Cloudflare 上找不到对应隧道，重建后若隧道 ID 变化请再次执行 wharf plan 更新 DNS"
      ));
    }
    let decision = match status.get(server).and_then(|s| s.as_ref()) {
      _ if tunnel_not_ready => Some((
        Action::Update,
        vec![Impact::Restart],
        "在当前厂商账号下创建隧道并部署连接器".into(),
      )),
      _ if matches!(
        remote_tunnel,
        Some(RemoteTunnelState::Missing)
      ) =>
      {
        Some((
          Action::Update,
          vec![Impact::Restart],
          "漂移：Cloudflare 上找不到这条隧道，重新创建并部署连接器"
            .into(),
        ))
      }
      // 查不到现状时，只有配置变了才计划（服务器离线已经单独提醒过）。
      None => {
        let migrating = snap
          .pending
          .gateway_downs
          .iter()
          .any(|p| p.gateway == *name && p.server != *server);
        let same = !migrating
          && current.gateways.get(name) == desired.gateways.get(name)
          && gateway_sites_same(
            current, before_net, desired, net, name,
          );
        (!same).then(|| {
          (
            Action::Update,
            vec![Impact::Restart],
            "无法读取现状，按新配置应用".to_string(),
          )
        })
      }
      Some(projects) => match projects.get(&project) {
        Some(s) if s.hash.is_none() && s.containers.is_empty() => {
          Some((Action::Create, vec![], "部署网关".to_string()))
        }
        None => {
          Some((Action::Create, vec![], "部署网关".to_string()))
        }
        Some(s)
          if s.hash.as_deref() != Some(r.compose_hash.as_str()) =>
        {
          Some((
            Action::Update,
            vec![Impact::Restart],
            "网关容器配置变化，重建".to_string(),
          ))
        }
        Some(s) if !s.all_running() => Some((
          Action::Update,
          vec![Impact::Restart],
          format!(
            "漂移：网关容器没在运行（{}）",
            describe_containers(s)
          ),
        )),
        Some(s)
          if !snapshot::gateway_config_matches(
            desired,
            net,
            name,
            &r,
            applied_config(snap, name, gw.spec.kind, s),
            s.acme_dns_url_hash.as_deref(),
          ) =>
        {
          Some((
            Action::Update,
            vec![],
            match gw.spec.kind {
              GatewayKind::Caddy if r.needs_link_cert => {
                let now = chrono::Utc::now();
                match net
                  .link_certs
                  .get(name)
                  .and_then(|cert| cert.expires_at)
                {
                  Some(at)
                    if crate::link_cert::needs_renew(
                      Some(at),
                      now,
                    ) =>
                  {
                    let days = crate::link_cert::days_left(at, now);
                    if days <= 0 {
                      "隧道叶证书已过期，续签并热重载配置".into()
                    } else {
                      format!(
                        "隧道叶证书将于 {days} 天后到期，续签并热重载配置"
                      )
                    }
                  }
                  _ if gateway_sites_same(
                    current, before_net, desired, net, name,
                  ) =>
                  {
                    "隧道证书变化，热重载配置".into()
                  }
                  _ => "路由变化，热重载配置".into(),
                }
              }
              GatewayKind::Caddy => {
                "路由或验证地址变化，热重载配置".into()
              }
              GatewayKind::CloudflareTunnel => {
                "路由变化，更新隧道入口规则".into()
              }
            },
          ))
        }
        Some(_)
          if matches!(
            remote_tunnel,
            Some(RemoteTunnelState::Rules(remote))
              if !tunnel_rules_match(remote, &r.tunnel_rules)
          ) =>
        {
          Some((
            Action::Update,
            vec![],
            format!(
              "漂移：Cloudflare 远端隧道入口规则与本地配置不一致（应为 {} 条规则）",
              r.tunnel_rules.len()
            ),
          ))
        }
        Some(_) => None,
      },
    };
    if let Some((action, mut risk, reason)) = decision {
      if gw.spec.kind == GatewayKind::Caddy
        && online
        && action == Action::Update
        && risk.contains(&Impact::Restart)
        && !hub.supports_safe_rollback(server)
      {
        let warning = crate::apply::safe_rollback_warning(server);
        if !b.warnings.contains(&warning) {
          b.warnings.push(warning);
        }
      }
      if gw.spec.kind == GatewayKind::Caddy
        && online
        && !hub.supports_safe_gateway(server)
        && desired.routes.values().any(|route| {
          desired.route_gateways(&route.spec).contains(&name.as_str())
            && (route.spec.has_caddy_route_rules()
              || route.spec.is_inactive())
        })
      {
        let warning = format!(
          "服务器 {server} 的 agent 版本旧，不支持下发前网关配置预检与自动回滚，建议先执行 wharf server upgrade {server}"
        );
        if !b.warnings.contains(&warning) {
          b.warnings.push(warning);
        }
      }
      if r.needs_link_cert && !online {
        b.warnings.push(format!("服务器 {server} 离线，无法确认网关 {name} 的 agent 能下发隧道证书"));
      }
      if gw.spec.kind == GatewayKind::Caddy {
        crate::apply::gateway::require_snippet_agent(
          hub, &gw.spec, false,
        )?;
        crate::caddy_validate::check_caddyfile(&r.config).map_err(
          |e| {
            ApiError::invalid(format!(
              "网关 {name} 渲染后的 Caddyfile 不合法（{e}）"
            ))
          },
        )?;
        for f in &gw.spec.layer4 {
          if current
            .gateways
            .get(name)
            .is_some_and(|g| g.spec.layer4.contains(f))
          {
            continue;
          }
          if !risk.contains(&Impact::Public) {
            risk.push(Impact::Public);
          }
          let protocol = if f.udp { "UDP" } else { "TCP" };
          let listen = f.listen;
          b.warnings.push(format!("入口 {name} 在 {server} 上对公网开放 {protocol} 端口 {listen}（四层转发，没有登录保护）；云厂商的安全组、机器的防火墙要自己放行"));
        }
      }
      let (layer, reason) = match gw.spec.kind {
        GatewayKind::Caddy => (Layer::Gateway, reason),
        GatewayKind::CloudflareTunnel
          if !snap.tunnels.contains_key(name) =>
        {
          (
            Layer::Tunnel,
            format!(
              "在账号 {} 下创建隧道 {}，部署 cloudflared",
              gw.spec.account.as_deref().unwrap_or_default(),
              crate::tunnel::tunnel_name(name)
            ),
          )
        }
        GatewayKind::CloudflareTunnel => (Layer::Tunnel, reason),
      };
      let routes = if gw.spec.kind == GatewayKind::Caddy
        && action == Action::Update
        && risk.is_empty()
        && current.gateways.get(name) == Some(gw)
        && let Some(applied) = status
          .get(server)
          .and_then(Option::as_ref)
          .and_then(|p| p.get(&project))
      {
        crate::token_scope::gateway_routes(
          &b.items, current, desired, net, name, applied,
        )
      } else {
        vec![]
      };
      let id = b.item(
        format!("{KIND_GATEWAY}/{name}"),
        layer,
        action,
        None,
        after,
        risk,
        reason,
      );
      if !routes.is_empty() {
        b.route_effects.insert(id, routes);
      }
      let next_allowed = crate::acme_dns::allowed(desired, name);
      let stale_acme_domains: Vec<String> =
        crate::acme_dns::allowed(current, name)
          .into_iter()
          .filter(|domain| !next_allowed.contains(domain))
          .collect();
      b.step(
        vec![id],
        format!("在 {server} 上应用网关 {name}"),
        Step::GatewaySync {
          gateway: name.clone(),
          after_dns: snap.pending.gateways_after_dns.contains(name)
            || action == Action::Update
              && current.gateways.get(name) == Some(gw)
              && status
                .get(server)
                .and_then(Option::as_ref)
                .and_then(|p| p.get(&project))
                .is_some_and(|applied| {
                  applied.all_running()
                    && applied.hash.as_deref()
                      == Some(r.compose_hash.as_str())
                })
              && snapshot::gateway_render(current, before_net, name)
                .is_ok_and(|before| {
                  r.forwards == before.forwards
                    && r.sites.len() < before.sites.len()
                    && r
                      .sites
                      .iter()
                      .all(|site| before.sites.contains(site))
                }),
          expect: (gw.spec.kind == GatewayKind::Caddy)
            .then(|| r.plan_fingerprint(desired, net, name))
            .transpose()?,
          stale_acme_domains,
        },
      );
    }
  }
  gateway_cleanup_items(b, snap, current, desired, status);
  Ok(())
}

pub(super) fn gateway_cleanup_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
  status: &StatusMap,
) {
  let mut downs = BTreeMap::new();
  for p in &snap.pending.gateway_downs {
    let current_server = desired
      .gateways
      .get(&p.gateway)
      .map(|g| g.spec.server.as_str());
    if current_server != Some(p.server.as_str())
      && (!p.keep_tunnel
        || (desired.servers.contains_key(&p.server)
          && status.get(&p.server).is_some_and(Option::is_some)))
    {
      downs.insert((&p.gateway, &p.server), p.keep_tunnel);
    }
  }
  for (name, gw) in &current.gateways {
    let next = desired.gateways.get(name);
    if next.is_none_or(|g| g.spec.server != gw.spec.server) {
      downs.insert((name, &gw.spec.server), next.is_some());
    }
  }
  for ((name, server), keep_tunnel) in downs {
    let mut impacts = vec![Impact::Remove];
    if !keep_tunnel {
      impacts.push(Impact::Downtime);
    }
    let id = b.item(
      format!("{KIND_GATEWAY}/{name}"),
      Layer::Gateway,
      Action::Delete,
      Some(json!({ "server": server })),
      None,
      impacts,
      if keep_tunnel {
        "停止并删除旧机网关容器"
      } else {
        "停止并删除网关容器"
      },
    );
    let acme_domains = if keep_tunnel {
      Vec::new()
    } else {
      crate::acme_dns::allowed(current, name)
    };
    b.step(
      vec![id],
      format!("在 {server} 上删除网关 {name}"),
      Step::GatewayDown {
        server: server.clone(),
        gateway: name.clone(),
        keep_tunnel,
        acme_domains,
      },
    );
  }

  let mut old_tunnels: BTreeMap<_, _> = snap
    .pending
    .tunnel_deletes
    .iter()
    .map(|p| ((p.account.clone(), p.tunnel_id.clone()), p.clone()))
    .collect();
  for (name, gw) in &desired.gateways {
    if gw.spec.kind == GatewayKind::CloudflareTunnel
      && let Some(old) = snap.tunnels.get(name)
      && Some(old.account.as_str()) != gw.spec.account.as_deref()
    {
      old_tunnels.insert(
        (old.account.clone(), old.tunnel_id.clone()),
        crate::pending::TunnelDeletePayload {
          gateway: name.clone(),
          account: old.account.clone(),
          scope: old.scope.clone(),
          tunnel_id: old.tunnel_id.clone(),
        },
      );
    }
  }
  for p in old_tunnels.into_values() {
    if snap.gateway_has_external_dns(desired, &p.gateway) {
      b.warnings.push(format!(
        "入口 {} 还有域名的 DNS 由外部管理，暂缓清理旧隧道",
        p.gateway
      ));
      continue;
    }
    if desired.gateways.get(&p.gateway).is_some_and(|g| {
      g.spec.account.as_deref() == Some(p.account.as_str())
    }) && snap
      .tunnels
      .get(&p.gateway)
      .is_some_and(|t| t.tunnel_id == p.tunnel_id)
    {
      continue;
    }
    let id = b.item(
      format!("{KIND_GATEWAY}/{}", p.gateway),
      Layer::Tunnel,
      Action::Delete,
      Some(json!({ "account": p.account, "tunnel_id": p.tunnel_id })),
      None,
      vec![Impact::Remove],
      "在新隧道和 DNS 生效后清理旧隧道",
    );
    b.step(
      vec![id],
      format!("删除旧账号 {} 下的隧道", p.account),
      Step::TunnelDelete {
        gateway: p.gateway,
        account: p.account,
        scope: p.scope,
        tunnel_id: p.tunnel_id,
      },
    );
  }
}

fn gateway_sites_same(
  current: &World,
  before_net: &Net,
  desired: &World,
  net: &Net,
  name: &str,
) -> bool {
  let a = snapshot::gateway_render(current, before_net, name).ok();
  let b = snapshot::gateway_render(desired, net, name).ok();
  matches!((a, b), (Some(a), Some(b)) if a.config_hash == b.config_hash)
}
