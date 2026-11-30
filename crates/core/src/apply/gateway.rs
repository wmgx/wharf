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

pub(super) async fn caddyfile_for_apply(
  state: &AppState,
  run_id: &str,
  world: &World,
  net: &Net,
  gateway: &str,
  mut rendered: GatewayRender,
) -> Result<GatewayRender, ApiError> {
  if rendered.needs_link_cert {
    let server = &world.gateways[gateway].spec.server;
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
        &world.gateways[gateway].spec,
        &rendered,
        resolved_url.as_deref(),
      )
      .await?,
    )
  } else {
    None
  };
  let revocation_key =
    if rendered.sites.iter().any(|site| site.gate.is_some()) {
      Some(revocations::config_key(&state.db).await?)
    } else {
      None
    };
  if acme.is_some() || revocation_key.is_some() {
    let fill = render::CaddyFill {
      acme_dns_url: None,
      acme_dns: acme
        .as_ref()
        .map(|(key, url)| render::AcmeDnsFill { key, url }),
      gate_revocation_key: revocation_key.as_deref(),
      ..Default::default()
    };
    rendered.config =
      snapshot::gateway_render_with_fill(world, net, gateway, fill)?
        .config;
  }
  Ok(rendered)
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
  let mut rendered = snapshot::gateway_render(world, net, gateway)?;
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
  let revocation_key =
    if rendered.sites.iter().any(|site| site.gate.is_some()) {
      Some(revocations::config_key(&state.db).await?)
    } else {
      None
    };
  if acme.is_some() || revocation_key.is_some() {
    let fill = render::CaddyFill {
      acme_dns_url: None,
      acme_dns: acme
        .as_ref()
        .map(|(key, url)| render::AcmeDnsFill { key, url }),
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
          pull: snapshot::pull_policy(&world.servers[server]),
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
  r.config_hash =
    crate::link_cert::config_hash(&r.config, &fingerprint);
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
  if route.spec.internal
    && rendered
      .sites
      .iter()
      .any(|s| s.hostname == host && s.dns.is_some())
  {
    return Err(ApiError::invalid(format!("控制面的域名 {host} 是内网域名，证书要用 DNS 验证签，签的时候连不回控制面")).with_hint(hint));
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
}
