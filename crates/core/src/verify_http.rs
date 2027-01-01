//! 发布验收的 DNS、SSRF 防护、HTTP 探测与路径断言辅助函数。

use std::{
  collections::BTreeSet,
  net::{IpAddr, SocketAddr},
  time::{Duration, Instant},
};

#[cfg(test)]
use std::sync::Arc;

use chrono::{DateTime, Utc};
use reqwest::{
  Client, Url,
  header::{COOKIE, HeaderValue, LOCATION},
};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  agent::{HttpCheckResult, judge_http_check},
  gateway_http::{inspect, tls_handshake_failed},
  net_probe::{blocked_host_target, is_public},
  spec::GatewaySpec,
  verify::{
    MAX_VERIFY_BODY_BYTES, VerifyItem, VerifyItemStatus,
    VerifyPathCheck, sanitize_path_for_display,
  },
};

use crate::{
  doctor, render::Net, snapshot::Snapshot, world::ServiceRow,
};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
pub(crate) type DnsOverrideFn =
  Arc<dyn Fn(&str) -> Option<Vec<IpAddr>> + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct VerifyOptions {
  #[cfg(test)]
  pub(crate) dns_override: Option<DnsOverrideFn>,
  #[cfg(test)]
  pub(crate) timeout_override: Option<Duration>,
  #[cfg(test)]
  pub(crate) allow_loopback_gate_http: bool,
  #[cfg(test)]
  pub(crate) external_cancel: Option<CancellationToken>,
}

pub(super) struct ProbeClients {
  pub(super) egress: Option<(String, wharf_providers::http::Route)>,
  pub(super) doh: crate::dns_check::DohClients,
}

impl ProbeClients {
  pub(super) fn new(snap: &Snapshot) -> Self {
    let route = crate::egress::api_route(snap);
    let doh = crate::dns_check::DohClients::new(
      route.as_ref().map(|(_, r)| r.proxy.clone()),
    );
    let egress = route.map(|(name, r)| (name.to_owned(), r));
    Self { egress, doh }
  }
}

pub(super) struct HttpResponseInfo {
  pub(super) status: u16,
  pub(super) gate_rejected: bool,
  pub(super) keyword_found: Option<bool>,
  pub(super) body_capped: bool,
  pub(super) external_redirect: Option<String>,
  pub(super) cert_expires: Option<DateTime<Utc>>,
  pub(super) elapsed_ms: u64,
  pub(super) via_egress: Option<String>,
}

pub(super) enum ProbeCallError {
  TimedOut,
  Cancelled,
  Failed(String),
}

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

pub(super) struct HttpProbeInput<'a> {
  pub(super) registered_host: &'a str,
  pub(super) url: &'a str,
  pub(super) resolved_ips: Option<&'a [IpAddr]>,
  pub(super) internal_tls: bool,
  pub(super) auto_tls: bool,
  pub(super) use_egress: bool,
  pub(super) check_gate: bool,
  pub(super) cookie: Option<HeaderValue>,
  pub(super) keyword: Option<&'a str>,
}

pub(super) fn make_item(
  layer: impl Into<String>,
  subject: impl Into<String>,
  status: VerifyItemStatus,
  detail: impl Into<String>,
  elapsed_ms: Option<u64>,
) -> VerifyItem {
  VerifyItem {
    layer: layer.into(),
    subject: subject.into(),
    status,
    detail: detail.into(),
    elapsed_ms,
  }
}

pub(super) fn remaining(deadline: Instant) -> Option<Duration> {
  deadline
    .checked_duration_since(Instant::now())
    .filter(|d| !d.is_zero())
}

pub(super) fn elapsed_ms(start: Instant) -> u64 {
  start.elapsed().as_millis() as u64
}

/// 复用既有 SSRF 防护：始终拒绝云元数据/链路本地/未指定地址，并按公网或内网路由校验目标 IP。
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
    let explicitly_gateway = allowed_gateway_ips
      .iter()
      .any(|allowed| allowed.to_canonical() == canonical);
    if explicitly_gateway {
      continue;
    }
    if internal {
      if canonical.is_loopback() {
        return Err(
          "SSRF 防护拦截：内网路由解析到非网关本机回环地址".into(),
        );
      }
      if !crate::source_trust::is_private_or_mesh(canonical)
        && !is_public(canonical)
      {
        return Err(
          "SSRF 防护拦截：解析结果包含禁止探测的特殊网段地址".into(),
        );
      }
    } else if !is_public(canonical) {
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

/// 与 `deploy/caddy/sso/sso.go::matchesPath` 一致的 `skip_paths` 匹配。
pub(crate) fn path_in_skip_paths(
  raw_path: &str,
  skip_paths: &[String],
) -> bool {
  let clean =
    normalize_slash_path(sanitize_path_for_display(raw_path));
  for prefix in skip_paths {
    let p = normalize_slash_path(prefix);
    if p == "/" {
      continue;
    }
    if clean == p
      || clean
        .strip_prefix(&p)
        .is_some_and(|rest| rest.starts_with('/'))
    {
      return true;
    }
  }
  false
}

fn normalize_slash_path(raw: &str) -> String {
  let trimmed = raw.trim();
  let mut out = String::from("/");
  for seg in trimmed.split('/').filter(|s| !s.is_empty() && *s != ".")
  {
    if out.len() > 1 {
      out.push('/');
    }
    out.push_str(seg);
  }
  out
}

/// 若 `Location` 指向与当前已登记域名不同的外部主机，返回目标主机名（绝不含路径查询参数或凭据）。
pub(crate) fn external_redirect_host(
  registered_host: &str,
  location: &str,
) -> Option<String> {
  let loc = location.trim();
  if loc.starts_with('/') && !loc.starts_with("//") {
    return None;
  }
  let parsed = if loc.starts_with("//") {
    Url::parse(&format!("https:{loc}")).ok()?
  } else {
    Url::parse(loc).ok()?
  };
  let target_host = parsed.host_str()?.trim_matches(['[', ']']);
  if !target_host.eq_ignore_ascii_case(registered_host) {
    Some(target_host.to_ascii_lowercase())
  } else {
    None
  }
}

/// 构造仅指向该服务自己宿主机端口的本机探测地址（复用 `monitor::url` 与 `service_monitor::compose_bind_hosts` 语义）。
pub(crate) fn service_port_url(
  row: &ServiceRow,
  port_override: Option<&str>,
  path: &str,
) -> Result<(String, String), String> {
  let name = match port_override {
    Some(p) => p.to_string(),
    None => row
      .spec
      .ports
      .iter()
      .find(|p| !p.udp)
      .map(|p| p.name.clone())
      .ok_or_else(|| {
        "服务没有可用 TCP 端口，无法探测路径".to_string()
      })?,
  };
  let port_spec = row
    .spec
    .ports
    .iter()
    .find(|p| p.name == name)
    .ok_or_else(|| format!("服务未声明端口 {name}"))?;
  if port_spec.udp {
    return Err(format!("端口 {name} 是 UDP，无法做 HTTP 路径探测"));
  }
  let host_port = row
    .host_ports
    .get(&name)
    .copied()
    .or(port_spec.host)
    .ok_or_else(|| format!("端口 {name} 没有分配宿主机端口"))?;
  let bind_hosts = crate::service_monitor::compose_bind_hosts(row);
  let host = match bind_hosts.get(&(host_port, false)) {
    Some(raw) => {
      let ip: IpAddr = raw
        .parse()
        .map_err(|_| format!("端口 {name} 绑定地址无效"))?;
      if blocked_host_target(ip) {
        return Err(format!("端口 {name} 绑定地址受 SSRF 防护限制"));
      }
      if ip.is_ipv6() {
        format!("[{ip}]")
      } else {
        ip.to_string()
      }
    }
    None => "127.0.0.1".to_string(),
  };
  Ok((name, format!("http://{host}:{host_port}{path}")))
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
) -> Result<(VerifyItem, Result<Vec<IpAddr>, String>), ProbeCallError>
{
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
    return Ok((
      make_item(
        "dns",
        input.host,
        VerifyItemStatus::Fail,
        detail.clone(),
        Some(elapsed_ms(started)),
      ),
      Err(detail),
    ));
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
    return Ok((
      make_item(
        "dns",
        input.host,
        VerifyItemStatus::Fail,
        format!("解析到 {shown}：{ssrf_err}"),
        Some(elapsed_ms(started)),
      ),
      Err(ssrf_err),
    ));
  }

  let wrong_ip = input.expected.is_some_and(|ip| {
    ip.parse::<IpAddr>().is_ok_and(|ip| !unique.contains(&ip))
  });
  let cf = if input.check_ranges
    && (input.edge || wrong_ip || input.expected.is_none())
    && !input.cf_origin_only
  {
    let Some(rem) = remaining(deadline) else {
      return Err(ProbeCallError::TimedOut);
    };
    tokio::select! {
      biased;
      _ = cancel.cancelled() => return Err(ProbeCallError::Cancelled),
      res = tokio::time::timeout(DNS_TIMEOUT.min(rem), crate::dns_check::cf_ranges()) => {
        res.ok().flatten().map(|ranges| {
          unique.iter().all(|ip| ranges.iter().any(|r| r.contains(ip)))
        })
      }
    }
  } else {
    None
  };

  let (status, detail) = if input.cf_origin_only || cf == Some(true) {
    (
      VerifyItemStatus::Pass,
      format!("解析到 {shown}（经 Cloudflare 代理）"),
    )
  } else if wrong_ip {
    (
      VerifyItemStatus::Fail,
      format!(
        "解析到 {shown}，期望 {}",
        input.expected.unwrap_or_default()
      ),
    )
  } else if input.edge && cf == Some(false) {
    (
      VerifyItemStatus::Fail,
      format!("解析到 {shown}，不在 Cloudflare 网段"),
    )
  } else {
    (VerifyItemStatus::Pass, format!("解析到 {shown}"))
  };
  Ok((
    make_item(
      "dns",
      input.host,
      status,
      detail,
      Some(elapsed_ms(started)),
    ),
    Ok(ip_vec),
  ))
}

fn build_direct_client(
  url: &Url,
  resolved_ips: Option<&[IpAddr]>,
  timeout: Duration,
  accept_invalid_certs: bool,
) -> Result<Client, String> {
  let mut builder = Client::builder()
    .no_proxy()
    .connect_timeout(
      wharf_providers::http::CONNECT_TIMEOUT.min(timeout),
    )
    .redirect(reqwest::redirect::Policy::none())
    .retry(reqwest::retry::never())
    .user_agent("wharf-verify")
    .timeout(timeout)
    .tls_info(true)
    .tls_danger_accept_invalid_certs(accept_invalid_certs);
  if let (Some(host), Some(ips)) = (url.host_str(), resolved_ips)
    && !ips.is_empty()
  {
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> =
      ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
    builder = builder.resolve_to_addrs(host, &addrs);
  }
  builder
    .build()
    .map_err(|_| "无法初始化验收 HTTP 客户端".into())
}

fn build_egress_client(
  proxy: reqwest::Proxy,
  timeout: Duration,
) -> Result<Client, String> {
  Client::builder()
    .no_proxy()
    .connect_timeout(
      wharf_providers::http::CONNECT_TIMEOUT.min(timeout),
    )
    .redirect(reqwest::redirect::Policy::none())
    .retry(reqwest::retry::never())
    .user_agent("wharf-verify")
    .timeout(timeout)
    .tls_info(true)
    .proxy(proxy)
    .build()
    .map_err(|_| "无法初始化出口验收 HTTP 客户端".into())
}

/// 发起受 SSRF 防护、禁止跳转、带响应体上限和取消支持的 HTTP 探测。
/// 响应体只在本函数内做关键字匹配后立即丢弃，绝不返回或记录正文内容。
pub(super) async fn send_http_probe(
  clients: &ProbeClients,
  input: HttpProbeInput<'_>,
  deadline: Instant,
  cancel: &CancellationToken,
) -> Result<HttpResponseInfo, ProbeCallError> {
  let Some(rem) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let timeout = HTTP_TIMEOUT.min(rem);
  let url = Url::parse(input.url)
    .map_err(|_| ProbeCallError::Failed("探测地址无效".into()))?;
  if input.internal_tls && input.cookie.is_some() {
    return Err(ProbeCallError::Failed(
      "自签证书下禁止经网络发送门禁探测凭证".into(),
    ));
  }
  let direct = build_direct_client(
    &url,
    input.resolved_ips,
    timeout,
    input.internal_tls && input.cookie.is_none(),
  )
  .map_err(ProbeCallError::Failed)?;

  let build_req = |client: &Client| {
    let mut req = client.get(url.clone());
    if let Some(cookie) = &input.cookie {
      req = req.header(COOKIE, cookie.clone());
    }
    req
  };

  let started = Instant::now();
  let send_fut = async {
    if !input.internal_tls
      && input.use_egress
      && let Some((name, route)) = &clients.egress
      && let Ok(egress_client) =
        build_egress_client(route.proxy.clone(), timeout)
    {
      match build_req(&egress_client).send().await {
        Err(e)
          if wharf_providers::http::is_proxy_connect_error(&e) =>
        {
          (build_req(&direct).send().await, None)
        }
        other => {
          let via = other.is_ok().then(|| name.clone());
          (other, via)
        }
      }
    } else {
      (build_req(&direct).send().await, None)
    }
  };

  let (response, via_egress) = tokio::select! {
    biased;
    _ = cancel.cancelled() => return Err(ProbeCallError::Cancelled),
    res = tokio::time::timeout(timeout, send_fut) => match res {
      Ok(pair) => pair,
      Err(_) if remaining(deadline).is_none() => return Err(ProbeCallError::TimedOut),
      Err(_) => return Err(ProbeCallError::Failed("HTTP 请求超时".into())),
    },
  };

  let response = match response {
    Ok(resp) => resp,
    Err(e) => {
      let mut detail = doctor::error_chain(&e.without_url());
      if input.auto_tls && tls_handshake_failed(&detail) {
        detail = format!(
          "证书还没签下来（申请中或申请失败），执行 wharf route cert {} 看原因：{detail}",
          input.registered_host
        );
      }
      return Err(ProbeCallError::Failed(
        crate::log_redact::redact_text(&detail),
      ));
    }
  };

  let cert_expires = response
    .extensions()
    .get::<reqwest::tls::TlsInfo>()
    .and_then(|t| t.peer_certificate())
    .and_then(crate::cert::inspect_der)
    .map(|info| info.not_after);

  let external_redirect = response
    .headers()
    .get(LOCATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|loc| {
      external_redirect_host(input.registered_host, loc)
    });

  let Some(rem_body) = remaining(deadline) else {
    return Err(ProbeCallError::TimedOut);
  };
  let body_timeout = HTTP_TIMEOUT.min(rem_body);
  let inspect_res = tokio::select! {
    biased;
    _ = cancel.cancelled() => return Err(ProbeCallError::Cancelled),
    res = tokio::time::timeout(
      body_timeout,
      inspect(response, input.check_gate, input.keyword.is_some()),
    ) => match res {
      Ok(inner) => inner,
      Err(_) if remaining(deadline).is_none() => return Err(ProbeCallError::TimedOut),
      Err(_) => return Err(ProbeCallError::Failed("读取响应超时".into())),
    },
  };

  let (code, gate_rejected, body) = match inspect_res {
    Ok(parsed) => parsed,
    Err(e) => {
      return Err(ProbeCallError::Failed(
        crate::log_redact::redact_text(&doctor::error_chain(
          &e.without_url(),
        )),
      ));
    }
  };

  let body_capped = body.len() >= MAX_VERIFY_BODY_BYTES;
  let keyword_found = input
    .keyword
    .map(|k| String::from_utf8_lossy(&body).contains(k));

  Ok(HttpResponseInfo {
    status: code.as_u16(),
    gate_rejected,
    keyword_found,
    body_capped,
    external_redirect,
    cert_expires,
    elapsed_ms: elapsed_ms(started),
    via_egress,
  })
}

/// 评判一次指定路径 HTTP 响应（复用 `judge_http_check`，先拦截门禁重定向与未预期外部跳转）。
pub(super) fn judge_path_probe(
  subject: String,
  check: &VerifyPathCheck,
  info: &HttpResponseInfo,
  in_skip_paths: bool,
  penetrated_gate: bool,
  note: Option<&str>,
) -> VerifyItem {
  if info.gate_rejected {
    let detail = if in_skip_paths {
      format!(
        "路径 {} 在 sso.skip_paths 中，但仍被门禁拦截（HTTP {}）",
        sanitize_path_for_display(&check.path),
        info.status
      )
    } else if penetrated_gate {
      format!(
        "门禁未放行探针（HTTP {} 重定向/拒绝），无法到达后端验证路径，防止门禁重定向掩盖后端故障",
        info.status
      )
    } else {
      format!(
        "收到门禁拦截响应（HTTP {}），未到达后端路径",
        info.status
      )
    };
    return make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      detail,
      Some(info.elapsed_ms),
    );
  }

  if let Some(ext_host) = &info.external_redirect
    && check.status != Some(info.status)
  {
    return make_item(
      "path",
      subject,
      VerifyItemStatus::Fail,
      format!(
        "收到跳转到外部主机 {ext_host}（HTTP {}），已拒绝跟随",
        info.status
      ),
      Some(info.elapsed_ms),
    );
  }

  let result = HttpCheckResult {
    status: Some(info.status),
    ms: info.elapsed_ms,
    found: info.keyword_found,
    error: None,
  };
  let (ok, mut detail) =
    judge_http_check(check.status, check.keyword.as_deref(), &result);
  if !ok && info.keyword_found == Some(false) && info.body_capped {
    detail.push_str("（仅检查响应前 64 KiB）");
  }
  if ok && info.external_redirect.is_some() {
    detail.push_str("（已拒绝跟随外部跳转）");
  }
  if let Some(extra) = note {
    detail.push_str(&format!("（{extra}）"));
  }
  if let Some(via) = &info.via_egress {
    detail.push_str(&format!("（经 {via} 出口）"));
  }
  make_item(
    "path",
    subject,
    if ok {
      VerifyItemStatus::Pass
    } else {
      VerifyItemStatus::Fail
    },
    crate::log_redact::redact_text(&detail),
    Some(info.elapsed_ms),
  )
}
