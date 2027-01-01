use std::time::Duration;

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError,
  agent::{AgentOp, GatewayApply, ProjectUp, ProjectUpResult},
  spec::GatewaySpec,
};

use crate::{
  db,
  gate::revocations,
  render::{self, Net},
  snapshot::{self, GatewayRender},
  state::AppState,
  world::{World, gateway_project},
};

pub(crate) fn require_snippet_agent(
  hub: &crate::hub::Hub,
  spec: &GatewaySpec,
  require_online: bool,
) -> Result<(), ApiError> {
  if !spec.extra_d.is_empty()
    && !hub
      .gateway_snippets(&spec.server)
      .unwrap_or(!require_online)
  {
    return Err(
      ApiError::invalid(format!(
        "服务器 {} 的 agent 不支持 Caddy 托管片段",
        spec.server
      ))
      .suggest(format!("wharf server upgrade {}", spec.server)),
    );
  }
  Ok(())
}

pub(super) async fn caddyfile_for_apply(
  state: &AppState,
  run_id: &str,
  world: &World,
  net: &Net,
  gateway: &str,
  mut rendered: GatewayRender,
) -> Result<GatewayRender, ApiError> {
  let gw_spec = &world.gateways[gateway].spec;
  require_snippet_agent(&state.hub, gw_spec, true)?;
  load_custom_certs(state, gw_spec, gateway, &mut rendered).await?;
  load_bearer_files(state, gw_spec, gateway, &mut rendered).await?;
  if rendered.sites.iter().any(|s| s.inject.is_some())
    && !render::caddy_image_supports_inject(gw_spec.image.as_deref())
  {
    return Err(
      ApiError::invalid(format!(
        "入口 {gateway} 当前网关镜像不支持网页脚本注入（需要 wharf-caddy:2.11.9-14 或更新版本）"
      ))
      .suggest(format!(
        "wharf gateway update {gateway} --tag 2.11.9-14 --apply"
      )),
    );
  }
  if rendered.needs_link_cert {
    let server = &gw_spec.server;
    crate::link_cert::require_gateway_agent(
      &state.hub, server, gateway,
    )?;
    let pair =
      ensure_link_certificate(state, run_id, gateway).await?;
    fill_link_certificate(&mut rendered, pair);
  }
  let acme = if rendered.needs_acme_dns {
    let resolved_url = snapshot::acme_dns_url_for(
      world,
      net,
      gateway,
      &rendered.sites,
    );
    Some(
      acme_credentials(
        state,
        run_id,
        world,
        gateway,
        gw_spec,
        &rendered,
        resolved_url.as_deref(),
      )
      .await?,
    )
  } else {
    None
  };
  let acme_eab = load_acme_eab(state, gw_spec).await?;
  let revocation_key = if rendered.sites.iter().any(|site| {
    site.gate.is_some()
      || site.inject.as_ref().is_some_and(|i| i.auth_only)
  }) {
    Some(revocations::config_key(&state.db).await?)
  } else {
    None
  };
  if acme.is_some() || acme_eab.is_some() || revocation_key.is_some()
  {
    let fill = render::CaddyFill {
      acme_dns_url: None,
      acme_dns: acme
        .as_ref()
        .map(|(key, url)| render::AcmeDnsFill { key, url }),
      acme_eab: acme_eab.as_ref().map(|(key_id, mac_key)| {
        render::AcmeEabFill { key_id, mac_key }
      }),
      gate_revocation_key: revocation_key.as_deref(),
      ..Default::default()
    };
    rendered.config =
      snapshot::gateway_render_with_fill(world, net, gateway, fill)?
        .config;
  }
  Ok(rendered)
}

async fn load_custom_certs(
  state: &AppState,
  gw_spec: &GatewaySpec,
  gateway: &str,
  rendered: &mut GatewayRender,
) -> Result<(), ApiError> {
  if rendered.custom_certs.is_empty() {
    return Ok(());
  }
  crate::cert_board::require_gateway_certs_agent(
    &state.hub,
    &gw_spec.server,
    gateway,
  )?;
  let refs = rendered.custom_certs.clone();
  let loaded: Vec<(String, String, String)> = state
    .db
    .call_credentials(move |c, key| {
      let mut out = Vec::with_capacity(refs.len());
      for item in refs {
        let cert =
          key.secret(c, &item.cert_secret)?.ok_or_else(|| {
            ApiError::invalid(format!(
              "找不到自带证书密钥 {}",
              item.cert_secret
            ))
          })?;
        let priv_key =
          key.secret(c, &item.key_secret)?.ok_or_else(|| {
            ApiError::invalid(format!(
              "找不到自带私钥密钥 {}",
              item.key_secret
            ))
          })?;
        if crate::cert::pem_info(&cert).is_none() {
          return Err(ApiError::invalid(format!(
            "密钥 {} 不是合法的 PEM 证书",
            item.cert_secret
          )));
        }
        if !crate::cert::valid_private_key_pem(&priv_key) {
          return Err(ApiError::invalid(format!(
            "密钥 {} 不是合法的 PEM 私钥",
            item.key_secret
          )));
        }
        out.push((item.stem, cert, priv_key));
      }
      Ok(out)
    })
    .await?;
  for (stem, cert, key) in loaded {
    rendered
      .extra_files
      .insert(format!("certs/{stem}.crt"), cert);
    rendered
      .extra_files
      .insert(format!("certs/{stem}.key"), key);
  }
  Ok(())
}

async fn load_bearer_files(
  state: &AppState,
  gw_spec: &GatewaySpec,
  gateway: &str,
  rendered: &mut GatewayRender,
) -> Result<(), ApiError> {
  if rendered.bearer_files.is_empty() {
    return Ok(());
  }
  if !render::caddy_image_supports_bearer(gw_spec.image.as_deref()) {
    return Err(ApiError::invalid(format!(
      "入口 {gateway} 当前网关镜像不支持 API 令牌代换（需要 wharf-caddy:2.11.9-13 或更新版本）"
    )));
  }
  crate::oidc::ensure_ring(&state.db).await?;
  let jwks = crate::oidc::jwks_json()?;
  let refs = rendered.bearer_files.clone();
  let loaded: Vec<(String, String)> = state
    .db
    .call_credentials(move |c, key| {
      let mut out = Vec::with_capacity(refs.len());
      for item in refs {
        let mut map = std::collections::BTreeMap::new();
        for (client_id, secret_name) in item.clients {
          let value =
            key.secret(c, &secret_name)?.ok_or_else(|| {
              ApiError::invalid(format!(
                "路由 {} 的 API 令牌代换找不到密钥 {secret_name}",
                item.host
              ))
            })?;
          let trimmed = value.trim();
          if trimmed.is_empty() {
            return Err(ApiError::invalid(format!(
              "路由 {} 的 API 令牌代换密钥 {secret_name} 不能为空",
              item.host
            )));
          }
          map.insert(client_id, trimmed.to_string());
        }
        let json = serde_json::to_string(&map).map_err(|e| {
          ApiError::internal(format!(
            "序列化路由 {} 的 API 令牌代换映射失败：{e}",
            item.host
          ))
        })?;
        out.push((item.host, json));
      }
      Ok(out)
    })
    .await?;
  rendered
    .extra_files
    .insert("bearer/jwks.json".to_string(), jwks);
  for (host, json) in loaded {
    rendered
      .extra_files
      .insert(format!("bearer/{host}.json"), json);
  }
  Ok(())
}

async fn load_acme_eab(
  state: &AppState,
  gw_spec: &GatewaySpec,
) -> Result<Option<(String, String)>, ApiError> {
  if gw_spec.tls == wharf_api_types::spec::GatewayTls::Auto
    && let Some(ca) = &gw_spec.acme_ca
    && let (Some(kid_name), Some(hmac_name)) =
      (&ca.eab_kid_secret, &ca.eab_hmac_secret)
  {
    let kid_n = kid_name.clone();
    let hmac_n = hmac_name.clone();
    let (kid, hmac): (String, String) = state
      .db
      .call_credentials(move |c, key| {
        let kid = key.secret(c, &kid_n)?.ok_or_else(|| {
          ApiError::invalid(format!("找不到 ACME EAB 密钥 {kid_n}"))
        })?;
        let hmac = key.secret(c, &hmac_n)?.ok_or_else(|| {
          ApiError::invalid(format!("找不到 ACME EAB 密钥 {hmac_n}"))
        })?;
        Ok((kid, hmac))
      })
      .await?;
    crate::caddy_validate::validate_acme_eab_fill(&kid, &hmac)?;
    Ok(Some((kid, hmac)))
  } else {
    Ok(None)
  }
}

/// 仅供运行时热重载（如动态 IP 规则/封禁生效）调用：只读已有证书与密钥，不写 run_changes。
pub(crate) async fn reload_caddy_gateway(
  state: &AppState,
  world: &World,
  net: &Net,
  gateway: &str,
) -> Result<(), ApiError> {
  let gw = world.gateways.get(gateway).ok_or_else(|| {
    ApiError::not_found(format!("网关 {gateway} 不存在"))
  })?;
  let server = &gw.spec.server;
  require_snippet_agent(&state.hub, &gw.spec, true)?;
  let mut rendered = snapshot::gateway_render(world, net, gateway)?;
  load_custom_certs(state, &gw.spec, gateway, &mut rendered).await?;
  load_bearer_files(state, &gw.spec, gateway, &mut rendered).await?;
  if rendered.sites.iter().any(|s| s.inject.is_some())
    && !render::caddy_image_supports_inject(gw.spec.image.as_deref())
  {
    return Err(
      ApiError::invalid(format!(
        "入口 {gateway} 当前网关镜像不支持网页脚本注入（需要 wharf-caddy:2.11.9-14 或更新版本）"
      ))
      .suggest(format!(
        "wharf gateway update {gateway} --tag 2.11.9-14 --apply"
      )),
    );
  }
  if rendered.needs_link_cert {
    let gw_name = gateway.to_string();
    let pair = state
      .db
      .call_credentials(move |c, key| {
        let cert = key
          .secret(c, &format!("{}{gw_name}", crate::link::CERT_PREFIX))?;
        let priv_key = key
          .secret(c, &format!("{}{gw_name}", crate::link::KEY_PREFIX))?;
        Ok(cert.zip(priv_key).map(|(cert, key)| {
          crate::link_cert::CertPair { cert, key }
        }))
      })
      .await?
      .ok_or_else(|| {
        ApiError::invalid(format!(
          "入口 {gateway} 尚未初始化隧道证书，请先运行一次 wharf apply"
        ))
      })?;
    fill_link_certificate(&mut rendered, pair);
  }
  let acme = if rendered.needs_acme_dns {
    let url = snapshot::acme_dns_url_for(
      world,
      net,
      gateway,
      &rendered.sites,
    )
    .ok_or_else(|| {
      ApiError::invalid(format!(
        "控制面没有对外地址，入口 {gateway} 无法填充 DNS 验证配置"
      ))
    })?;
    let secret_name = crate::acme_dns::secret_name(gateway);
    let key = state
      .db
      .call_credentials(move |c, key| key.secret(c, &secret_name))
      .await?
      .ok_or_else(|| {
        ApiError::invalid(format!(
          "入口 {gateway} 尚未初始化 DNS 验证凭据，请先运行一次 wharf apply"
        ))
      })?;
    crate::caddy_validate::validate_acme_dns_fill(&key, &url)?;
    Some((key, url))
  } else {
    None
  };
  let acme_eab = load_acme_eab(state, &gw.spec).await?;
  let revocation_key = if rendered.sites.iter().any(|site| {
    site.gate.is_some()
      || site.inject.as_ref().is_some_and(|i| i.auth_only)
  }) {
    Some(revocations::config_key(&state.db).await?)
  } else {
    None
  };
  if acme.is_some() || acme_eab.is_some() || revocation_key.is_some()
  {
    let fill = render::CaddyFill {
      acme_dns_url: None,
      acme_dns: acme
        .as_ref()
        .map(|(key, url)| render::AcmeDnsFill { key, url }),
      acme_eab: acme_eab.as_ref().map(|(key_id, mac_key)| {
        render::AcmeEabFill { key_id, mac_key }
      }),
      gate_revocation_key: revocation_key.as_deref(),
      ..Default::default()
    };
    rendered.config =
      snapshot::gateway_render_with_fill(world, net, gateway, fill)?
        .config;
  }
  let result: ProjectUpResult = state
    .hub
    .call(
      server,
      AgentOp::GatewayApply(GatewayApply {
        up: ProjectUp {
          image_pull_mode: None,
          local_images: Default::default(),
          project: gateway_project(gateway),
          compose: rendered.compose,
          hash: rendered.compose_hash,
          pull: snapshot::pull_policy(&world.servers[server])?,
          pull_missing_only: false,
          retire: None,
          rollback: false,
          pins: Default::default(),
          expected_images: Default::default(),
          no_start: false,
          trial: None,
          start_timeout_secs: None,
          readiness: None,
          init: None,
          networks: Default::default(),
          project_env: None,
          host_binds: Vec::new(),
          volume_owners: Default::default(),
          project_files: Vec::new(),
          workload_egress: false,
          refresh_files_from: None,
        },
        caddyfile: rendered.config,
        caddyfile_hash: rendered.config_hash,
        extra_files: rendered.extra_files,
        image: render::gateway_image(&gw.spec),
      }),
      Duration::from_secs(90),
      None,
      &CancellationToken::new(),
    )
    .await?;
  super::ensure_running(
    &result,
    &format!("网关 {gateway}"),
    &format!("wharf gateway logs {gateway}"),
    &[],
  )
}

async fn ensure_link_certificate(
  state: &AppState,
  run_id: &str,
  gateway: &str,
) -> Result<crate::link_cert::CertPair, ApiError> {
  let gateway = gateway.to_string();
  let run_id = run_id.to_string();
  state
    .db
    .call_credentials(move |c, key| {
      super::record_retry_changes(c, key, &run_id, |tx| {
        crate::link_cert::ensure_gateway_cert(
          tx,
          key,
          &gateway,
          db::now_ms(),
          false,
        )
      })
    })
    .await
}

pub(super) fn fill_link_certificate(
  r: &mut GatewayRender,
  pair: crate::link_cert::CertPair,
) {
  let fingerprint =
    crate::link_cert::fingerprint(&pair.cert, &pair.key);
  r.config_hash = crate::snapshot::gateway_config_hash(
    &r.config,
    Some(&fingerprint),
    &r.secret_hash_tags,
  );
  r.extra_files.insert("link.crt".into(), pair.cert);
  r.extra_files.insert("link.key".into(), pair.key);
}

async fn acme_credentials(
  state: &AppState,
  run_id: &str,
  world: &World,
  gateway: &str,
  spec: &GatewaySpec,
  r: &GatewayRender,
  url: Option<&str>,
) -> Result<(String, String), ApiError> {
  let name = crate::acme_dns::secret_name(gateway);
  let url = url.ok_or_else(|| {
    ApiError::invalid(format!(
      "控制面没有对外地址，入口 {gateway} 做 DNS 验证时要连回控制面"
    ))
    .with_hint("用 --public-url 启动控制面，或者给控制面加一个域名")
  })?;
  check_acme_bootstrap(world, gateway, spec, r, url)?;
  let run_id = run_id.to_string();
  let key = state
    .db
    .call_credentials(move |c, key| {
      super::record_retry_changes(c, key, &run_id, |tx| {
        db::ensure_secret(tx, key, &name, db::now_ms())
      })
    })
    .await?;
  crate::caddy_validate::validate_acme_dns_fill(&key, url)?;
  Ok((key, url.to_string()))
}

fn check_acme_bootstrap(
  world: &World,
  gateway: &str,
  spec: &GatewaySpec,
  rendered: &GatewayRender,
  url: &str,
) -> Result<(), ApiError> {
  let parsed = reqwest::Url::parse(url)
    .map_err(|_| ApiError::invalid("控制面地址格式不合法"))?;
  let Some(host) = parsed.host_str() else {
    return Ok(());
  };
  let Some(route) = world
    .routes
    .get(host)
    .filter(|r| world.route_gateways(&r.spec).contains(&gateway))
  else {
    return Ok(());
  };
  let hint = "用 --public-url 给控制面指定一个不经过这个入口的地址，或者把控制面的域名换到别的 zone";
  if let Some((_, zone)) = host.split_once('.')
    && spec.wildcard.iter().any(|z| z == zone)
  {
    return Err(ApiError::invalid(format!("控制面的域名 {host} 在入口 {gateway} 的泛域名证书 *.{zone} 下，开了以后签证书时连不回控制面")).with_hint(hint));
  }
  if rendered
    .sites
    .iter()
    .any(|s| s.hostname == host && s.dns.is_some())
  {
    let msg = if route.spec.internal {
      format!(
        "控制面的域名 {host} 是内网域名，证书要用 DNS 验证签，签的时候连不回控制面"
      )
    } else {
      format!(
        "控制面的域名 {host} 在入口 {gateway} 上强制走 DNS-01 签证书，签的时候连不回控制面"
      )
    };
    return Err(ApiError::invalid(msg).with_hint(hint));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn acme_bootstrap_rejects_own_domain_on_backup_wildcard() {
    let mut w = World::default();
    let spec = serde_json::from_str(
      r#"{"kind":"caddy","server":"s2","wildcard":["example.test"]}"#,
    )
    .unwrap();
    w.gateways.insert(
      "backup".into(),
      crate::world::GatewayRow { spec, version: 1 },
    );
    let host = "core.example.test";
    w.routes.insert(host.into(), crate::world::RouteRow {
      id: "rt_core".into(), version: 1,
      spec: serde_json::from_str(r#"{"hostname":"core.example.test","gateway":"edge","backup_gateway":"backup","upstream":"100.64.0.1:7700"}"#).unwrap(),
    });
    let r = snapshot::gateway_render(&w, &Net::default(), "backup")
      .unwrap();
    let spec = &w.gateways["backup"].spec;
    let error = check_acme_bootstrap(
      &w,
      "backup",
      spec,
      &r,
      "https://core.example.test",
    )
    .unwrap_err();
    assert!(error.message.contains("泛域名证书"));
    assert!(
      check_acme_bootstrap(
        &w,
        "backup",
        spec,
        &r,
        "https://core.example.net"
      )
      .is_ok()
    );
  }
  #[test]
  fn acme_dns_same_zone_wildcard_uses_direct_core_fallback() {
    let mut w = World::default();
    let spec = serde_json::from_str(
      r#"{"kind":"caddy","server":"s1","wildcard":["example.test"]}"#,
    )
    .unwrap();
    w.gateways.insert(
      "edge".into(),
      crate::world::GatewayRow { spec, version: 1 },
    );
    w.routes.insert(
      "core.example.test".into(),
      crate::world::RouteRow {
        id: "rt_core".into(),
        version: 1,
        spec: serde_json::from_str(
          r#"{"hostname":"core.example.test","gateway":"edge","upstream":"127.0.0.1:7700"}"#,
        )
        .unwrap(),
      },
    );
    let mut net = Net {
      core_server: Some("s1".into()),
      core_listener: Some((7700, true)),
      acme_dns_url: Some("https://core.example.test".into()),
      ..Default::default()
    };
    let r = snapshot::gateway_render(&w, &net, "edge").unwrap();
    let resolved =
      snapshot::acme_dns_url_for(&w, &net, "edge", &r.sites).unwrap();
    assert_eq!(resolved, "http://127.0.0.1:7700");
    assert!(
      check_acme_bootstrap(
        &w,
        "edge",
        &w.gateways["edge"].spec,
        &r,
        &resolved
      )
      .is_ok()
    );
    // 非死锁场景保留原公网地址，保证存量网关零漂移。
    net.acme_dns_url = Some("https://core.other.test".into());
    assert_eq!(
      snapshot::acme_dns_url_for(&w, &net, "edge", &r.sites)
        .as_deref(),
      Some("https://core.other.test")
    );
    // 未配置公网地址时保持 None，避免存量占位符渲染漂移。
    net.acme_dns_url = None;
    assert_eq!(
      snapshot::acme_dns_url_for(&w, &net, "edge", &r.sites),
      None
    );
  }

  #[test]
  fn acme_bootstrap_rejects_own_domain_on_forced_dns01_gateway() {
    let mut w = World::default();
    let spec = serde_json::from_str(
      r#"{"kind":"caddy","server":"s1","acme_challenge":"dns"}"#,
    )
    .unwrap();
    w.gateways.insert(
      "edge".into(),
      crate::world::GatewayRow { spec, version: 1 },
    );
    w.routes.insert(
      "core.example.test".into(),
      crate::world::RouteRow {
        id: "rt_core".into(),
        version: 1,
        spec: serde_json::from_str(
          r#"{"hostname":"core.example.test","gateway":"edge","upstream":"127.0.0.1:7700"}"#,
        )
        .unwrap(),
      },
    );
    let r =
      snapshot::gateway_render(&w, &Net::default(), "edge").unwrap();
    let spec = &w.gateways["edge"].spec;
    let err = check_acme_bootstrap(
      &w,
      "edge",
      spec,
      &r,
      "https://core.example.test",
    )
    .unwrap_err();
    assert!(err.message.contains("DNS-01"));
  }
}
