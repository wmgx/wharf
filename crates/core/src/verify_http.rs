//! 发布验收的 HTTP 探测、路径断言与通用计时辅助函数。

use std::{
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
  verify::{
    MAX_VERIFY_BODY_BYTES, VerifyItem, VerifyItemStatus,
    VerifyPathCheck, sanitize_path_for_display,
  },
};

use crate::{doctor, snapshot::Snapshot, world::ServiceRow};

use super::dns::can_direct_probe_gateway;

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

pub(super) struct HttpProbeInput<'a> {
  pub(super) registered_host: &'a str,
  pub(super) url: &'a str,
  pub(super) resolved_ips: Option<&'a [IpAddr]>,
  pub(super) allowed_gateway_ips: &'a [IpAddr],
  pub(super) via_cloudflare: bool,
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

fn base_client_builder(timeout: Duration) -> reqwest::ClientBuilder {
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
}

fn build_direct_client(
  url: &Url,
  resolved_ips: Option<&[IpAddr]>,
  timeout: Duration,
  accept_invalid_certs: bool,
) -> Result<Client, String> {
  let mut builder = base_client_builder(timeout)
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
  base_client_builder(timeout)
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
  // 真正构造请求前二次断言：只有满足“可直连本网关”时才允许外发门禁探测凭证。
  if input.cookie.is_some() {
    let ips = input.resolved_ips.unwrap_or(&[]);
    let plain_remote = url.scheme() != "https"
      && !ips.iter().all(|ip| ip.to_canonical().is_loopback());
    if plain_remote
      || !can_direct_probe_gateway(
        input.use_egress,
        ips,
        input.allowed_gateway_ips,
        input.via_cloudflare,
        input.internal_tls,
      )
    {
      return Err(ProbeCallError::Failed(
        "目标不满足直连本网关安全条件，已拒绝发送门禁探测凭证".into(),
      ));
    }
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

  // 出口代理只用于公网、不带凭证、且本机已解析并确认全部为公网 IP 的探测。
  let allow_egress = input.use_egress
    && !input.internal_tls
    && input.cookie.is_none()
    && input.resolved_ips.is_some_and(|ips| {
      !ips.is_empty() && ips.iter().all(|&ip| is_public(ip))
    });

  let started = Instant::now();
  let send_fut = async {
    if allow_egress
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
    // 请求库自己的超时可能先触发，总时限已用完时仍算总超时。
    Err(e) if e.is_timeout() && remaining(deadline).is_none() => {
      return Err(ProbeCallError::TimedOut);
    }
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
    Err(e) if e.is_timeout() && remaining(deadline).is_none() => {
      return Err(ProbeCallError::TimedOut);
    }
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
