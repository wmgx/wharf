//! 发布验收的路由侧编排：网关容器、网关到上游链路、DNS 与边缘路由验收。

use std::time::{Duration, Instant};

use chrono::Utc;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, ProbeTarget},
  spec::{GatewayKind, GatewaySpec, GatewayTls, RouteSpec},
  verify::{
    VerifyItem, VerifyItemStatus, VerifyPathCheck,
    sanitize_path_for_display,
  },
  view::CheckStatus,
};

use crate::{
  doctor,
  render::Net,
  snapshot::Snapshot,
  state::AppState,
  views::{LiveMap, route_view_with_upstream_error},
  world::World,
};

use super::{
  gate::{
    RouteHttpCtx, verify_route_gate_and_https, verify_route_path,
  },
  http::{
    DnsCheckInput, HttpProbeInput, ProbeCallError, ProbeClients,
    VerifyOptions, allowed_gateway_ips, check_dns, elapsed_ms,
    judge_path_probe, make_item, remaining, send_http_probe,
  },
};

const LINK_CAP: Duration = Duration::from_secs(10);

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_edge_route(
  clients: &ProbeClients,
  host: &str,
  path_checks: &[VerifyPathCheck],
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
  options: &VerifyOptions,
) -> Result<(), ProbeCallError> {
  for (layer, reason) in [
    ("gateway", "边缘应用不经过网关"),
    ("link", "边缘应用不经过网关链路"),
    ("gate", "边缘应用无 Wharf 门禁"),
  ] {
    items.push(make_item(
      layer,
      host,
      VerifyItemStatus::Skip,
      reason,
      None,
    ));
  }
  let (dns_item, resolved_ips) = check_dns(
    clients,
    DnsCheckInput {
      host,
      use_doh: true,
      expected: None,
      cf_origin_only: false,
      check_ranges: true,
      edge: true,
      internal: false,
      allowed_gateway_ips: &[],
    },
    deadline,
    cancel,
    options,
  )
  .await?;
  items.push(dns_item);

  let base_url = format!("https://{host}");
  let ips = match &resolved_ips {
    Ok(ips) => Some(ips.as_slice()),
    Err(reason) => {
      items.push(make_item(
        "https",
        &base_url,
        VerifyItemStatus::Fail,
        format!("无法发起 HTTPS 探测：{reason}"),
        None,
      ));
      for check in path_checks {
        items.push(make_item(
          "path",
          format!(
            "{base_url}{}",
            sanitize_path_for_display(&check.path)
          ),
          VerifyItemStatus::Fail,
          format!("无法发起路径探测：{reason}"),
          None,
        ));
      }
      return Ok(());
    }
  };

  match send_http_probe(
    clients,
    HttpProbeInput {
      registered_host: host,
      url: &base_url,
      resolved_ips: ips,
      internal_tls: false,
      auto_tls: false,
      use_egress: true,
      check_gate: false,
      cookie: None,
      keyword: None,
    },
    deadline,
    cancel,
  )
  .await
  {
    Ok(info) => {
      let expired =
        info.cert_expires.is_some_and(|e| e <= Utc::now());
      let (status, detail) = if expired {
        (VerifyItemStatus::Fail, "HTTPS 证书已过期".into())
      } else if info.status >= 500 {
        (VerifyItemStatus::Fail, format!("HTTP {}", info.status))
      } else {
        (VerifyItemStatus::Pass, format!("HTTP {}", info.status))
      };
      items.push(make_item(
        "https",
        &base_url,
        status,
        detail,
        Some(info.elapsed_ms),
      ));
    }
    Err(ProbeCallError::Failed(msg)) => items.push(make_item(
      "https",
      &base_url,
      VerifyItemStatus::Fail,
      msg,
      None,
    )),
    Err(other) => return Err(other),
  }

  for check in path_checks {
    let url = format!("{base_url}{}", check.path);
    let subject =
      format!("{base_url}{}", sanitize_path_for_display(&check.path));
    match send_http_probe(
      clients,
      HttpProbeInput {
        registered_host: host,
        url: &url,
        resolved_ips: ips,
        internal_tls: false,
        auto_tls: false,
        use_egress: true,
        check_gate: false,
        cookie: None,
        keyword: check.keyword.as_deref(),
      },
      deadline,
      cancel,
    )
    .await
    {
      Ok(info) => items.push(judge_path_probe(
        subject, check, &info, false, false, None,
      )),
      Err(ProbeCallError::Failed(msg)) => items.push(make_item(
        "path",
        subject,
        VerifyItemStatus::Fail,
        msg,
        None,
      )),
      Err(other) => return Err(other),
    }
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_route(
  state: &AppState,
  snap: &Snapshot,
  net: &Net,
  clients: &ProbeClients,
  live: &LiveMap,
  host: &str,
  target_service: Option<&str>,
  path_checks: &[VerifyPathCheck],
  probed: &mut [bool],
  items: &mut Vec<VerifyItem>,
  deadline: Instant,
  cancel: &CancellationToken,
  options: &VerifyOptions,
) -> Result<(), ProbeCallError> {
  let Some((view, upstream_error)) =
    route_view_with_upstream_error(snap, net, host)
  else {
    return Ok(());
  };
  let world = &snap.world;
  let spec = &view.spec;
  if crate::rules::lifecycle::stopped_route(world, spec) {
    let reason = if spec.disabled {
      "域名已临时停用"
    } else if spec.offline {
      "路由已设为已下线页"
    } else {
      "服务已停用"
    };
    for layer in ["gateway", "link", "dns", "https", "gate"] {
      items.push(make_item(
        layer,
        host,
        VerifyItemStatus::Skip,
        reason,
        None,
      ));
    }
    return Ok(());
  }

  let gateway = view.gateway.as_ref().and_then(|g| {
    world.gateways.get(g).map(|row| (g.as_str(), &row.spec))
  });
  let gw_spec = gateway.map(|(_, g)| g);

  match gateway {
    None => items.push(make_item(
      "gateway",
      host,
      VerifyItemStatus::Fail,
      "没有可用的网关",
      None,
    )),
    Some((gw_name, gw)) => {
      let gw_check = doctor::gateway_check(live, gw_name, &gw.server);
      items.push(make_item(
        "gateway",
        gw_check.subject,
        if gw_check.status == CheckStatus::Ok {
          VerifyItemStatus::Pass
        } else {
          VerifyItemStatus::Fail
        },
        gw_check.detail,
        None,
      ));
    }
  }

  if spec.redirect.is_some() {
    items.push(make_item(
      "link",
      host,
      VerifyItemStatus::Skip,
      "跳转路由无上游服务",
      None,
    ));
  } else if let Some((_, gw)) = gateway {
    items.push(
      check_route_link(
        state,
        world,
        net,
        gw,
        spec,
        view.upstream.as_deref(),
        upstream_error,
        deadline,
        cancel,
      )
      .await?,
    );
  } else {
    items.push(make_item(
      "link",
      host,
      VerifyItemStatus::Fail,
      "缺少可用网关，无法检查到上游链路",
      None,
    ));
  }

  let use_egress = doctor::use_egress_for_doctor(
    snap,
    gw_spec.map(|g| (spec, g)),
    clients
      .egress
      .as_ref()
      .is_some_and(|(_, r)| r.matches(host)),
  );
  let probe_host_owned = host
    .strip_prefix("*.")
    .map(|suffix| format!("wharf-probe.{suffix}"));
  let probe_host = probe_host_owned.as_deref().unwrap_or(host);
  let probe_base_url = if probe_host != host {
    view.url.replacen(host, probe_host, 1)
  } else {
    view.url.clone()
  };
  let proxy_ranges = !spec.internal
    && gw_spec.is_some_and(|g| g.tls != GatewayTls::Internal);
  let expected_ip = gw_spec
    .filter(|g| g.kind == GatewayKind::Caddy)
    .and_then(|g| {
      if spec.internal {
        net.private.get(&g.server).map(|a| a.ip.as_str())
      } else {
        net.public_ip.get(&g.server).map(String::as_str)
      }
    });
  let gw_ips = allowed_gateway_ips(net, gw_spec);
  let (dns_item, resolved_ips) = check_dns(
    clients,
    DnsCheckInput {
      host: probe_host,
      use_doh: use_egress,
      expected: expected_ip,
      cf_origin_only: spec.cf_origin_only,
      check_ranges: proxy_ranges,
      edge: false,
      internal: spec.internal
        || gw_spec.is_some_and(|g| g.tls == GatewayTls::Internal),
      allowed_gateway_ips: &gw_ips,
    },
    deadline,
    cancel,
    options,
  )
  .await?;
  items.push(dns_item);

  let http_layer = if probe_base_url.starts_with("https://") {
    "https"
  } else {
    "http"
  };
  let safe_ips = match &resolved_ips {
    Ok(ips) => ips.as_slice(),
    Err(reason) => {
      items.push(make_item(
        http_layer,
        &probe_base_url,
        VerifyItemStatus::Fail,
        format!("DNS 未通过，无法探测入口：{reason}"),
        None,
      ));
      items.push(make_item(
        "gate",
        host,
        VerifyItemStatus::Fail,
        format!("DNS 未通过，无法验证门禁：{reason}"),
        None,
      ));
      if spec.redirect.is_none() {
        for (idx, check) in path_checks.iter().enumerate() {
          if let Some(wanted_port) = &check.port
            && world.route_port(spec) != Some(wanted_port.as_str())
          {
            continue;
          }
          probed[idx] = true;
          items.push(make_item(
            "path",
            format!(
              "{probe_base_url}{}",
              sanitize_path_for_display(&check.path)
            ),
            VerifyItemStatus::Fail,
            format!("DNS 未通过，无法探测路径：{reason}"),
            None,
          ));
        }
      }
      return Ok(());
    }
  };

  let is_internal_tls = gw_spec.is_some_and(|g| {
    g.kind == GatewayKind::Caddy && g.tls == GatewayTls::Internal
  });
  let is_auto_tls = gw_spec.is_some_and(|g| {
    g.kind == GatewayKind::Caddy && g.tls == GatewayTls::Auto
  });
  let allow_http_gate = {
    #[cfg(test)]
    {
      options.allow_loopback_gate_http
        && safe_ips.iter().all(|ip| ip.is_loopback())
    }
    #[cfg(not(test))]
    {
      false
    }
  };
  let has_wharf_gate = (probe_base_url.starts_with("https://")
    || allow_http_gate)
    && gw_spec.is_some_and(|g| {
      g.kind == GatewayKind::Caddy
        && (g.tls != GatewayTls::Off || allow_http_gate)
    })
    && spec.sso.as_ref().is_some_and(|s| s.gated())
    && spec.redirect.is_none()
    && !spec.cf_origin_only;
  let has_basic_auth = spec.auth && spec.redirect.is_none();
  let has_allow_ips = !spec.allow_ips.is_empty();
  let blocks_get = !spec.allow_methods.is_empty()
    && !spec.allow_methods.iter().any(|m| m == "GET");

  let backing_service = target_service
    .filter(|svc| world.services.contains_key(*svc))
    .or_else(|| {
      (spec.upstream.is_none()
        && spec.redirect.is_none()
        && !spec.service.is_empty()
        && world.services.contains_key(&spec.service))
      .then_some(spec.service.as_str())
    });

  let route_ctx = RouteHttpCtx {
    state,
    snap,
    net,
    clients,
    live,
    host,
    probe_host,
    base_url: &probe_base_url,
    spec,
    gateway,
    safe_ips,
    is_internal_tls,
    is_auto_tls,
    use_egress,
    has_wharf_gate,
    has_basic_auth,
    has_allow_ips,
    blocks_get,
    http_layer,
    backing_service,
  };

  verify_route_gate_and_https(
    &route_ctx,
    path_checks.is_empty(),
    items,
    deadline,
    cancel,
  )
  .await?;

  if spec.redirect.is_some() || path_checks.is_empty() {
    return Ok(());
  }
  for (idx, check) in path_checks.iter().enumerate() {
    if let Some(wanted_port) = &check.port
      && world.route_port(spec) != Some(wanted_port.as_str())
    {
      continue;
    }
    probed[idx] = true;
    items.push(
      verify_route_path(&route_ctx, check, deadline, cancel).await?,
    );
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn check_route_link(
  state: &AppState,
  world: &World,
  net: &Net,
  gw: &GatewaySpec,
  spec: &RouteSpec,
  upstream: Option<&str>,
  upstream_error: Option<ApiError>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<VerifyItem, ProbeCallError> {
  let started = Instant::now();
  let Some(upstream) = upstream else {
    let missed = doctor::missing_upstream(&gw.server, upstream_error);
    return Ok(make_item(
      "link",
      missed.subject,
      VerifyItemStatus::Fail,
      missed.detail,
      Some(elapsed_ms(started)),
    ));
  };
  let Some(addr) = doctor::probe_addr(upstream) else {
    return Ok(make_item(
      "link",
      &gw.server,
      VerifyItemStatus::Fail,
      "上游地址格式不对，无法做 TCP 探测",
      Some(elapsed_ms(started)),
    ));
  };
  let subject = format!("{} → {addr}", gw.server);
  if !state.hub.is_online(&gw.server) {
    return Ok(make_item(
      "link",
      subject,
      VerifyItemStatus::Fail,
      "网关所在机器 agent 离线，无法探测到上游链路",
      Some(elapsed_ms(started)),
    ));
  }
  let cross_host = spec.upstream.is_none()
    && world
      .services
      .get(&spec.service)
      .is_some_and(|r| r.spec.server != gw.server);
  let via_tunnel = cross_host
    && world.route_port(spec).is_some_and(|port| {
      matches!(
        crate::link::choose(
          world,
          net,
          gw,
          &spec.service,
          port,
          spec.link
        ),
        Ok(crate::link::Choice::Tunnel)
      )
    });
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = LINK_CAP.min(rem);
  let res: Result<Vec<bool>, ApiError> = state
    .hub
    .call(
      &gw.server,
      AgentOp::Probe {
        targets: vec![ProbeTarget {
          server: String::new(),
          addr,
          plain: true,
          ..Default::default()
        }],
      },
      cap,
      None,
      cancel,
    )
    .await;
  if cancel.is_cancelled() {
    return Err(ProbeCallError::Cancelled);
  }
  if remaining(deadline).is_none() {
    return Err(ProbeCallError::TimedOut);
  }
  let ms = elapsed_ms(started);
  match res {
    Ok(r) if r.first() == Some(&true) => Ok(make_item(
      "link",
      subject,
      VerifyItemStatus::Pass,
      "能连上",
      Some(ms),
    )),
    Ok(_) => Ok(make_item(
      "link",
      subject,
      VerifyItemStatus::Fail,
      if cross_host && !via_tunnel {
        "连不上：上游没在监听，或者两台机器之间不通（wharf network --probe）"
      } else {
        "连不上上游，检查应用的监听地址和端口"
      },
      Some(ms),
    )),
    Err(e) if e.code == ErrorCode::Timeout => {
      Err(ProbeCallError::TimedOut)
    }
    Err(e) if e.code == ErrorCode::Cancelled => {
      Err(ProbeCallError::Cancelled)
    }
    Err(e) => Ok(make_item(
      "link",
      subject,
      VerifyItemStatus::Fail,
      e.message,
      Some(ms),
    )),
  }
}
