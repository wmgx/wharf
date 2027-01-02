//! 发布验收的 DNS 解析、Cloudflare 代理校验、SSRF 防护与可直连网关判断。

use std::{
  collections::BTreeSet,
  net::IpAddr,
  time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  net_probe::{blocked_host_target, is_public},
  spec::GatewaySpec,
  verify::{VerifyItem, VerifyItemStatus},
};

use crate::render::Net;

use super::http::{
  ProbeCallError, ProbeClients, VerifyOptions, elapsed_ms, make_item,
  remaining,
};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct DnsCheckInput<'a> {
  pub(super) host: &'a str,
  pub(super) use_doh: bool,
  pub(super) expected: Option<&'a str>,
  pub(super) cf_origin_only: bool,
  pub(super) check_ranges: bool,
  pub(super) edge: bool,
  pub(super) internal: bool,
  pub(super) allowed_gateway_ips: &'a [IpAddr],
}

pub(super) struct DnsResolved {
  pub(super) ips: Vec<IpAddr>,
  pub(super) via_cloudflare: bool,
}

pub(super) struct DnsCheckOutcome {
  pub(super) item: VerifyItem,
  pub(super) resolved: Result<DnsResolved, String>,
}

/// 判断是否满足“可直连本网关”安全条件：
/// 不走出口代理、DNS 解析结果非空、每一个 IP 都属于 `allowed_gateway_ips`、
/// 非 Cloudflare 代理且非自签证书。只有返回 `true` 时才允许签发并发送 `probe_cookie`。
pub(crate) fn can_direct_probe_gateway(
  use_egress: bool,
  resolved_ips: &[IpAddr],
  allowed_gateway_ips: &[IpAddr],
  via_cloudflare: bool,
  internal_tls: bool,
) -> bool {
  !use_egress
    && !via_cloudflare
    && !internal_tls
    && !resolved_ips.is_empty()
    && resolved_ips.iter().all(|ip| {
      let canonical = ip.to_canonical();
      !blocked_host_target(canonical)
        && allowed_gateway_ips
          .iter()
          .any(|allowed| allowed.to_canonical() == canonical)
    })
}

/// 复用既有 SSRF 防护：始终拒绝云元数据/链路本地/未指定地址；
/// 内网和自签路由只允许 `allowed_gateway_ips`；公网路由仅允许本网关或公网 IP。
pub(crate) fn validate_probe_ips(
  ips: &[IpAddr],
  internal: bool,
  allowed_gateway_ips: &[IpAddr],
) -> Result<(), String> {
  if ips.is_empty() {
    return Err("DNS 未返回任何 IP 地址".into());
  }
  for &ip in ips {
    let canonical = ip.to_canonical();
    if blocked_host_target(canonical) {
      return Err(
        "SSRF 防护拦截：解析结果包含禁止探测的受保护地址（元数据/链路本地/未指定）"
          .into(),
      );
    }
    if allowed_gateway_ips
      .iter()
      .any(|allowed| allowed.to_canonical() == canonical)
    {
      continue;
    }
    if internal {
      return Err(
        "SSRF 防护拦截：内网或自签路由解析到非本网关地址，已拒绝探测"
          .into(),
      );
    }
    if !is_public(canonical) {
      return Err(
        "SSRF 防护拦截：公网域名解析到非公网且非本网关地址，已拒绝探测"
          .into(),
      );
    }
  }
  Ok(())
}

/// 收集当前路由所属网关自身的合法 IP（绝不包含受保护元数据地址）。
pub(super) fn allowed_gateway_ips(
  net: &Net,
  gw: Option<&GatewaySpec>,
) -> Vec<IpAddr> {
  let Some(gw) = gw else {
    return Vec::new();
  };
  let mut ips = Vec::new();
  let mut push_ip = |ip: IpAddr| {
    let canonical = ip.to_canonical();
    if !blocked_host_target(canonical) && !ips.contains(&canonical) {
      ips.push(canonical);
    }
  };
  if let Some(ip) = net
    .public_ip
    .get(&gw.server)
    .and_then(|s| s.parse::<IpAddr>().ok())
  {
    push_ip(ip);
  }
  if let Some(ip) = net
    .private
    .get(&gw.server)
    .and_then(|a| a.ip.parse::<IpAddr>().ok())
  {
    push_ip(ip);
  }
  if net.core_server.as_deref() == Some(gw.server.as_str()) {
    push_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    push_ip(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
  }
  ips
}

async fn resolve_host_ips(
  clients: &ProbeClients,
  host: &str,
  use_doh: bool,
  deadline: Instant,
  cancel: &CancellationToken,
  options: &VerifyOptions,
) -> Result<Option<Vec<IpAddr>>, ProbeCallError> {
  #[cfg(test)]
  if let Some(resolver) = &options.dns_override {
    if cancel.is_cancelled() {
      return Err(ProbeCallError::Cancelled);
    }
    if remaining(deadline).is_none() {
      return Err(ProbeCallError::TimedOut);
    }
    return Ok(resolver(host));
  }
  #[cfg(not(test))]
  let _ = options;

  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let cap = DNS_TIMEOUT.min(rem);
  let fut = async {
    if use_doh {
      clients.doh.lookup(host).await
    } else {
      match tokio::net::lookup_host((host, 443)).await {
        Ok(addrs) => Some(addrs.map(|a| a.ip()).collect()),
        Err(_) => None,
      }
    }
  };
  tokio::select! {
    biased;
    _ = cancel.cancelled() => Err(ProbeCallError::Cancelled),
    res = tokio::time::timeout(cap, fut) => match res {
      Ok(ips) => Ok(ips),
      Err(_) if remaining(deadline).is_none() => Err(ProbeCallError::TimedOut),
      Err(_) => Ok(None),
    },
  }
}

pub(super) async fn check_dns(
  clients: &ProbeClients,
  input: DnsCheckInput<'_>,
  deadline: Instant,
  cancel: &CancellationToken,
  options: &VerifyOptions,
) -> Result<DnsCheckOutcome, ProbeCallError> {
  let started = Instant::now();
  let ips = resolve_host_ips(
    clients,
    input.host,
    input.use_doh,
    deadline,
    cancel,
    options,
  )
  .await?;
  let Some(ips) = ips.filter(|list| !list.is_empty()) else {
    let detail = "解析失败或没有 A / AAAA 记录".to_string();
    return Ok(DnsCheckOutcome {
      item: make_item(
        "dns",
        input.host,
        VerifyItemStatus::Fail,
        detail.clone(),
        Some(elapsed_ms(started)),
      ),
      resolved: Err(detail),
    });
  };
  let unique: BTreeSet<IpAddr> = ips.into_iter().collect();
  let ip_vec: Vec<IpAddr> = unique.iter().copied().collect();
  let shown = ip_vec
    .iter()
    .map(IpAddr::to_string)
    .collect::<Vec<_>>()
    .join(", ");

  if let Err(ssrf_err) = validate_probe_ips(
    &ip_vec,
    input.internal,
    input.allowed_gateway_ips,
  ) {
    return Ok(DnsCheckOutcome {
      item: make_item(
        "dns",
        input.host,
        VerifyItemStatus::Fail,
        format!("解析到 {shown}：{ssrf_err}"),
        Some(elapsed_ms(started)),
      ),
      resolved: Err(ssrf_err),
    });
  }

  let in_gateway = |ip: &IpAddr| {
    let canonical = ip.to_canonical();
    input
      .allowed_gateway_ips
      .iter()
      .any(|allowed| allowed.to_canonical() == canonical)
  };
  let all_in_gateway = !input.allowed_gateway_ips.is_empty()
    && unique.iter().all(in_gateway);
  let expected_ip = input
    .expected
    .and_then(|ip| ip.parse::<IpAddr>().ok())
    .map(|ip| ip.to_canonical());
  // 控制面只登记一个公网 IP。IPv4 命中本网关、另有 AAAA 时不算指错，
  // 但只探测已登记的地址，不向未登记的 IPv6 发任何请求。
  let extra_ipv6 = !all_in_gateway
    && expected_ip.is_some_and(|exp| {
      exp.is_ipv4()
        && unique.iter().any(|ip| ip.to_canonical() == exp)
    })
    && unique
      .iter()
      .all(|ip| in_gateway(ip) || ip.to_canonical().is_ipv6());
  let wrong_ip =
    expected_ip.is_some() && !all_in_gateway && !extra_ipv6;
  let need_cf = input.check_ranges
    && !input.internal
    && (input.edge
      || (!all_in_gateway
        && (input.cf_origin_only
          || wrong_ip
          || expected_ip.is_none())));
  let cf = if need_cf {
    let Some(rem) = remaining(deadline) else {
      return Err(ProbeCallError::TimedOut);
    };
    tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ProbeCallError::Cancelled),
      res = tokio::time::timeout(
        DNS_TIMEOUT.min(rem),
        crate::dns_check::cf_ranges(),
      ) => match res {
        Ok(Some(ranges)) => Some(
          unique.iter().all(|ip| ranges.iter().any(|r| r.contains(ip))),
        ),
        Ok(None) => None,
        Err(_) if remaining(deadline).is_none() => {
          return Err(ProbeCallError::TimedOut);
        }
        Err(_) => None,
      }
    }
  } else {
    None
  };

  let ms = Some(elapsed_ms(started));
  let fail = |detail: String| DnsCheckOutcome {
    item: make_item(
      "dns",
      input.host,
      VerifyItemStatus::Fail,
      detail.clone(),
      ms,
    ),
    resolved: Err(detail),
  };
  let pass =
    |detail: String, via_cloudflare: bool, ips: Vec<IpAddr>| {
      DnsCheckOutcome {
        item: make_item(
          "dns",
          input.host,
          VerifyItemStatus::Pass,
          detail,
          ms,
        ),
        resolved: Ok(DnsResolved {
          ips,
          via_cloudflare,
        }),
      }
    };

  if input.edge {
    return Ok(match cf {
      Some(true) => pass(
        format!("解析到 {shown}（经 Cloudflare 代理）"),
        true,
        ip_vec,
      ),
      Some(false) => {
        fail(format!("解析到 {shown}，不在 Cloudflare 网段"))
      }
      None => fail(format!(
        "解析到 {shown}，无法获取 Cloudflare 网段，无法确认边缘应用解析"
      )),
    });
  }
  if input.cf_origin_only {
    return Ok(if cf == Some(true) || all_in_gateway {
      pass(
        format!("解析到 {shown}（经 Cloudflare 代理）"),
        true,
        ip_vec,
      )
    } else if cf == Some(false) {
      fail(format!("解析到 {shown}，不在 Cloudflare 网段"))
    } else {
      fail(format!("解析到 {shown}，无法确认是否经 Cloudflare 代理"))
    });
  }
  if cf == Some(true) {
    return Ok(pass(
      format!("解析到 {shown}（经 Cloudflare 代理）"),
      true,
      ip_vec,
    ));
  }
  if wrong_ip {
    return Ok(fail(format!(
      "解析到 {shown}，期望 {}",
      input.expected.unwrap_or_default()
    )));
  }
  if extra_ipv6 {
    let known =
      ip_vec.iter().copied().filter(|ip| in_gateway(ip)).collect();
    return Ok(pass(
      format!("解析到 {shown}（IPv6 未登记，只验证 IPv4）"),
      false,
      known,
    ));
  }
  // 命中本网关，或没有 expected_ip 且无法确认归属的公网路由（允许不带凭证的公网探测）。
  Ok(pass(format!("解析到 {shown}"), false, ip_vec))
}
