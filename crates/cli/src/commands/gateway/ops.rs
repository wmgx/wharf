use super::super::output::out;
use super::super::output::pretty;
use super::super::plan_apply::plan_and_maybe_apply;
use super::super::route_advanced;
use super::super::run::changes;
use crate::GatewayCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::ApiError;
use wharf_api_types::plan::PlanRequest;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::GatewaySpec;
use wharf_api_types::view::GatewayView;

pub(super) async fn list(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::List(filters) = cmd else {
    unreachable!()
  };
  let v: Vec<GatewayView> = c.get(&filters.path()).await?;
  out(j, &v, |v| {
    for g in v {
      println!(
        "{:<14} {:<8} {}{}  路由 {}",
        g.name,
        g.spec.server,
        g.spec.kind.as_str(),
        if g.spec.default { "（默认）" } else { "" },
        g.routes.join(" ")
      );
    }
  });
  Ok(())
}

pub(super) async fn update(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::Update { name, tag, apply } = cmd else {
    unreachable!()
  };
  let mut path = format!("/api/gateways/{}?refresh=true", seg(&name));
  if let Some(tag) = tag.as_deref() {
    path.push_str(&format!("&tag={}", seg(tag)));
  }
  let view: GatewayView =
    c.get_timeout(&path, Duration::from_secs(150)).await?;
  let latest = view
    .image
    .as_ref()
    .and_then(|image| image.latest.as_ref())
    .ok_or_else(|| {
      ApiError::invalid(
        view
          .image
          .as_ref()
          .and_then(|image| image.error.clone())
          .unwrap_or_else(|| "未查到网关镜像摘要".into()),
      )
    })?;
  if view.spec.image.as_ref() == Some(latest) {
    out(j, &view, pretty);
    return Ok(());
  }
  let spec = GatewaySpec {
    image: Some(latest.clone()),
    ..view.spec
  };
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}

pub(super) async fn config(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::Config { name } = cmd else {
    unreachable!()
  };
  let v: Value = c
    .get(&format!("/api/gateways/{}/config", seg(&name)))
    .await?;
  out(j, &v, |v| {
    println!(
      "# {}\n{}",
      if v["kind"] == "cloudflare_tunnel" {
        "cloudflared"
      } else {
        "Caddyfile"
      },
      v["config"]
        .as_str()
        .or_else(|| v["caddyfile"].as_str())
        .unwrap_or_default()
    );
    println!(
      "# compose.yaml\n{}",
      v["compose"].as_str().unwrap_or_default()
    );
  });
  Ok(())
}

pub(super) async fn rotate_link(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::RotateLink {
    name,
    link_token,
    cert,
    apply,
    ..
  } = cmd
  else {
    unreachable!()
  };
  let both = !link_token && !cert;
  let response = c
    .rotate_link(&name, link_token || both, cert || both)
    .await?;
  if apply.apply {
    if !j && !print::is_quiet() {
      print::rotate_link(&response);
    }
    plan_and_maybe_apply(c, PlanRequest::default(), apply, j).await
  } else {
    out(j, &response, print::rotate_link);
    Ok(())
  }
}

pub(super) async fn error_page(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::ErrorPage {
    name,
    file,
    apply,
    default,
  } = cmd
  else {
    unreachable!()
  };
  let mut spec = c
    .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
    .await?
    .spec;
  if file.is_none() && !default {
    apply.check_read_only()?;
    out(
      j,
      &json!({"gateway": name, "error_page": spec.error_page}),
      pretty,
    );
    return Ok(());
  }
  spec.error_page = match file {
    None => None,
    Some(path) => Some(
      (if path == "-" {
        std::io::read_to_string(std::io::stdin())
      } else {
        std::fs::read_to_string(&path)
      })
      .map_err(|e| {
        ApiError::invalid(format!("读不了文件 {path}：{e}"))
          .with_hint("检查路径；从标准输入读用 --file -")
      })?,
    ),
  };
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}

pub(super) async fn wildcard(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::Wildcard {
    name,
    zone,
    off,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let mut spec = c
    .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
    .await?
    .spec;
  let Some(zone) = zone else {
    apply.check_read_only()?;
    out(j, &spec.wildcard, pretty);
    return Ok(());
  };
  let zone = wharf_api_types::normalize_host(&zone);
  if off {
    spec.wildcard.retain(|z| z != &zone);
  } else if !spec.wildcard.contains(&zone) {
    spec.wildcard.push(zone);
  }
  spec.wildcard.sort();
  spec.wildcard.dedup();
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}

pub(super) async fn trusted_proxies(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::TrustedProxies {
    name,
    cloudflare,
    cluster,
    add,
    rm,
    off,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  use wharf_api_types::trusted_proxies::parse_cidr;

  let mut spec = c
    .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
    .await?
    .spec;
  if cloudflare.is_none()
    && cluster.is_none()
    && add.is_empty()
    && rm.is_empty()
    && !off
  {
    apply.check_read_only()?;
    out(j, &spec.trusted_proxies, pretty);
    return Ok(());
  }
  if off {
    spec.trusted_proxies = None;
  } else {
    let mut proxies = spec.trusted_proxies.take().unwrap_or_default();
    proxies.cloudflare = cloudflare.unwrap_or(proxies.cloudflare);
    proxies.cluster = cluster.unwrap_or(proxies.cluster);
    proxies.normalize()?;
    for cidr in add {
      let cidr = parse_cidr(&cidr)?.to_string();
      if !proxies.cidrs.contains(&cidr) {
        proxies.cidrs.push(cidr);
      }
    }
    for cidr in rm {
      let cidr = parse_cidr(&cidr)?.to_string();
      proxies.cidrs.retain(|current| current != &cidr);
    }
    proxies.normalize()?;
    spec.trusted_proxies = (!proxies.is_empty()).then_some(proxies);
  }
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}

pub(super) async fn forward(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  let GatewayCmd::Forward {
    name,
    listen,
    udp,
    service,
    port,
    upstream,
    allow_ip,
    clear_allow_ips,
    proxy_protocol,
    tls_host,
    clear_tls_host,
    rm,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let mut spec = c
    .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
    .await?
    .spec;
  if !rm
    && service.is_none()
    && upstream.is_none()
    && allow_ip.is_empty()
    && !clear_allow_ips
    && proxy_protocol.is_none()
    && tls_host.is_none()
    && !clear_tls_host
  {
    apply.check_read_only()?;
    let list: Vec<_> = spec
      .layer4
      .iter()
      .filter(|f| {
        listen.is_none_or(|port| f.listen == port) && (!udp || f.udp)
      })
      .collect();
    out(j, &list, pretty);
    return Ok(());
  }
  let listen =
    listen.ok_or_else(|| ApiError::invalid("要给 --listen"))?;
  let existing = spec
    .layer4
    .iter()
    .find(|f| f.listen == listen && f.udp == udp)
    .cloned();
  let before = spec.layer4.len();
  spec.layer4.retain(|f| f.listen != listen || f.udp != udp);
  if rm {
    if before == spec.layer4.len() {
      let protocol = if udp { "UDP 端口" } else { "端口" };
      return Err(
        ApiError::invalid(format!(
          "入口 {name} 上没有{protocol} {listen} 的四层转发"
        ))
        .into(),
      );
    }
  } else {
    let mut parsed_allow = Vec::new();
    for raw in &allow_ip {
      let entry = route_advanced::parse_allow_ip_arg(raw)?;
      if !parsed_allow.contains(&entry) {
        parsed_allow.push(entry);
      }
    }
    let old = existing.as_ref();
    let allow_ips = if clear_allow_ips || !parsed_allow.is_empty() {
      parsed_allow
    } else {
      old.map(|f| f.allow_ips.clone()).unwrap_or_default()
    };
    let proxy_protocol = match proxy_protocol.as_deref() {
      Some("v1") => Some(wharf_api_types::spec::ProxyProtocol::V1),
      Some("v2") => Some(wharf_api_types::spec::ProxyProtocol::V2),
      Some(_) => None,
      None => old.and_then(|f| f.proxy_protocol),
    };
    let tls_host = if clear_tls_host {
      None
    } else {
      tls_host.or_else(|| old.and_then(|f| f.tls_host.clone()))
    };
    let (service, port, upstream) =
      if service.is_none() && upstream.is_none() {
        let old = existing.ok_or_else(|| {
          ApiError::invalid("要给 --service 或 --upstream")
        })?;
        (old.service, old.port, old.upstream)
      } else {
        (service, port, upstream)
      };
    spec.layer4.push(wharf_api_types::spec::Layer4Forward {
      listen,
      udp,
      service,
      port,
      upstream,
      allow_ips,
      proxy_protocol,
      tls_host,
    });
  }
  spec.layer4.sort_by_key(|f| (f.udp, f.listen));
  changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
    .await
}
