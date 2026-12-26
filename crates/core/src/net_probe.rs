use std::{
  collections::{HashMap, VecDeque},
  net::IpAddr,
  sync::{Arc, LazyLock, Mutex},
  time::{Duration, Instant},
};

use axum::{
  Extension, Json,
  extract::{Path, State},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use reqwest::Url;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, NetProbeJob, NetProbeResult},
  net_probe::{
    ContainerProbeScope, NetProbeCertificate, NetProbeErrorKind,
    NetProbeKind, NetProbeReport, NetProbeRequest, dns_target,
    is_public, tcp_target,
  },
  view::Perm,
};

use crate::{
  api::ApiResult, audit::AuditSlot, auth::Auth, snapshot,
  state::AppState,
};

const WINDOW: Duration = Duration::from_secs(60);
// 后台复核不能占用手动诊断的并发和分钟配额。
type ProbeLimits = HashMap<(String, bool), Limit>;
static LIMITS: LazyLock<Mutex<ProbeLimits>> =
  LazyLock::new(Default::default);

struct Limit {
  permits: Arc<Semaphore>,
  starts: VecDeque<Instant>,
}

fn reserve(
  server: &str,
  background: bool,
) -> Result<OwnedSemaphorePermit, ApiError> {
  let mut limits = LIMITS.lock().unwrap_or_else(|e| e.into_inner());
  let now = Instant::now();
  limits.retain(|_, limit| {
    limit.permits.available_permits() < 2
      || limit
        .starts
        .back()
        .is_some_and(|&t| now.duration_since(t) < WINDOW)
  });
  let limit = limits
    .entry((server.to_string(), background))
    .or_insert_with(|| Limit {
      permits: Arc::new(Semaphore::new(2)),
      starts: VecDeque::new(),
    });
  let permit =
    limit.permits.clone().try_acquire_owned().map_err(|_| {
      ApiError::new(
        ErrorCode::Conflict,
        "这台机器上已经有 2 个探测在跑，稍后再试",
      )
    })?;
  while limit
    .starts
    .front()
    .is_some_and(|&t| now.duration_since(t) >= WINDOW)
  {
    limit.starts.pop_front();
  }
  if limit.starts.len() >= 30
    && let Some(&first) = limit.starts.front()
  {
    let wait = (WINDOW - now.duration_since(first))
      .as_secs_f64()
      .ceil() as u64;
    return Err(ApiError::new(
      ErrorCode::Conflict,
      format!("这台机器每分钟最多探测 30 次，{wait} 秒后再试"),
    ));
  }
  limit.starts.push_back(now);
  Ok(permit)
}

pub(crate) fn unsupported(server: &str, container: bool) -> ApiError {
  let scope = if container { "从容器里" } else { "" };
  ApiError::new(
    ErrorCode::Conflict,
    format!("服务器 {server} 的 agent 版本旧，不支持{scope}探测"),
  )
  .with_hint("运行 wharf ops upgrade")
}

pub async fn probe(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(server): Path<String>,
  Extension(audit): Extension<AuditSlot>,
  Json(request): Json<NetProbeRequest>,
) -> ApiResult<NetProbeReport> {
  auth.require(Perm::Plan)?;
  let (job, url) = prepare(request)?;
  let target = display_target(&job, url.as_ref());
  audit.set_detail(format!("{} {target}", job.kind.as_str()));

  let snapshot = snapshot::load(&state.db).await?;
  let row = snapshot
    .world
    .servers
    .get(&server)
    .ok_or_else(|| crate::world::server_not_found(&server))?;
  let has_egress = crate::egress::via(&row.settings).is_some();
  Ok(Json(
    run_probe(&state, &server, job, url, target, has_egress).await?,
  ))
}

pub async fn service_probe(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Extension(audit): Extension<AuditSlot>,
  Json(mut request): Json<NetProbeRequest>,
) -> ApiResult<NetProbeReport> {
  auth.require(Perm::Plan)?;
  if request.egress == Some(true) {
    return Err(
      ApiError::invalid("从容器里探测不支持 --egress").into(),
    );
  }
  let component = request.component.take();
  let (mut job, url) = prepare(request)?;
  let target = display_target(&job, url.as_ref());
  let kind = job.kind;
  let detail = |target: &str, component: &str| {
    format!(
      "{} {target} component={}",
      kind.as_str(),
      component.escape_debug()
    )
  };
  audit.set_detail(detail(
    &target,
    component.as_deref().unwrap_or("自动"),
  ));
  let snapshot = snapshot::load(&state.db).await?;
  let (server, project) =
    crate::multi_logs::service_target(&snapshot, &name)?;
  let infer_component = component.is_none();
  job.container = Some(ContainerProbeScope { project, component });
  let report =
    run_probe(&state, server, job, url, target, false).await?;
  if infer_component
    && let Some(info) = &report.result.container
    && let Some(component) = &info.component
  {
    audit.set_detail(detail(&report.target, component));
  }
  Ok(Json(report))
}

fn display_target(job: &NetProbeJob, url: Option<&Url>) -> String {
  if let Some(url) = url {
    let mut url = url.clone();
    url.set_query(None);
    url.to_string()
  } else {
    job.target.clone()
  }
}

async fn run_probe(
  state: &AppState,
  server: &str,
  job: NetProbeJob,
  url: Option<Url>,
  target: String,
  has_egress: bool,
) -> Result<NetProbeReport, ApiError> {
  let container = job.container.is_some();
  // 容器探测还有 ps、inspect、查镜像、启动与失败清理的开销。
  let overhead = if container { 35 } else { 5 };
  let timeout =
    Duration::from_secs(u64::from(job.timeout_secs) + overhead);
  let kind = job.kind;
  let egress = job.egress;
  let mut result = agent_probe(
    state,
    server,
    job,
    timeout,
    false,
    &CancellationToken::new(),
  )
  .await?;

  let host = url
    .as_ref()
    .and_then(Url::host_str)
    .unwrap_or_default()
    .trim_matches(['[', ']']);
  let certificate = result
    .tls
    .as_mut()
    .and_then(|t| t.peer_der.take())
    .and_then(|b64| STANDARD.decode(b64).ok())
    .and_then(|der| crate::cert::probe_info(&der, host, Utc::now()));
  let https = url.as_ref().is_some_and(|u| u.scheme() == "https");
  let (ok, reachable, hint) = conclude(
    kind,
    https,
    &result,
    certificate.as_ref(),
    host,
    egress,
    has_egress,
  );
  Ok(NetProbeReport {
    server: server.into(),
    kind,
    target,
    ok,
    reachable,
    hint,
    certificate: certificate.map(|(info, _)| info),
    result,
  })
}

async fn agent_probe(
  state: &AppState,
  server: &str,
  job: NetProbeJob,
  timeout: Duration,
  background: bool,
  cancel: &CancellationToken,
) -> Result<NetProbeResult, ApiError> {
  let conn = state
    .hub
    .net_probe_conn_id(server, job.container.is_some())?;
  let _permit = reserve(server, background)?;
  state
    .hub
    .call_bound(
      (server, conn),
      AgentOp::NetProbe(job),
      timeout,
      None,
      cancel,
    )
    .await
}

/// 目标超时、证书校验失败都是有效结果。探测器自身出错才换机。
pub(crate) async fn recheck_http(
  state: &AppState,
  server: &str,
  url: &str,
) -> Option<bool> {
  let (job, _) = prepare(NetProbeRequest {
    target: url.into(),
    kind: Some(NetProbeKind::Http),
    // 给 agent 回传超时结果留两秒。
    timeout_secs: Some(8),
    egress: None,
    component: None,
  })
  .ok()?;
  let limit = Duration::from_secs(10);
  let result = tokio::time::timeout(
    limit,
    agent_probe(
      state,
      server,
      job,
      limit,
      true,
      &CancellationToken::new(),
    ),
  )
  .await
  .ok()?
  .ok()?;
  // agent 会跳过证书校验再请求一次以收集诊断信息，不能采信该响应。
  if result.tls.is_some_and(|t| !t.verified) {
    return Some(false);
  }
  if let Some(error) = result.error {
    return match error.kind {
      NetProbeErrorKind::Blocked
      | NetProbeErrorKind::Cancelled
      | NetProbeErrorKind::Other => None,
      _ => Some(false),
    };
  }
  result.http.map(|http| !(500..600).contains(&http.status))
}

pub(crate) async fn wait_probe(
  state: &AppState,
  server: &str,
  kind: NetProbeKind,
  target: String,
  timeout: Duration,
  cancel: &CancellationToken,
) -> Result<(bool, String), ApiError> {
  let (job, _) = prepare(NetProbeRequest {
    target,
    kind: Some(kind),
    timeout_secs: Some(timeout.as_secs().clamp(1, 5) as u32),
    egress: None,
    component: None,
  })?;
  let result =
    agent_probe(state, server, job, timeout, false, cancel).await?;
  if let Some(error) = &result.error
    && error.kind == NetProbeErrorKind::Blocked
  {
    return Err(ApiError::invalid(crate::log_redact::redact_text(
      &error.message,
    )));
  }
  let (ok, _, _) =
    conclude(kind, false, &result, None, "", false, false);
  let detail = result.error.map_or_else(
    || "未返回可用结果".into(),
    |e| crate::log_redact::redact_text(&e.message),
  );
  Ok((ok, detail))
}

fn prepare(
  request: NetProbeRequest,
) -> Result<(NetProbeJob, Option<Url>), ApiError> {
  let target = request.target;
  if target.len() > 2048 {
    return Err(ApiError::invalid("探测目标不能超过 2048 字节"));
  }
  if target.is_empty()
    || target.contains('\\')
    || target.chars().any(char::is_whitespace)
    || target.chars().any(char::is_control)
  {
    return Err(ApiError::invalid("无效的探测目标"));
  }
  let kind = request.kind.unwrap_or_else(|| {
    if target.starts_with("http://") || target.starts_with("https://")
    {
      NetProbeKind::Http
    } else if target.contains(':')
      && target.parse::<IpAddr>().is_err()
    {
      NetProbeKind::Tcp
    } else {
      NetProbeKind::Dns
    }
  });
  let egress = request.egress.unwrap_or(false);
  if egress && kind != NetProbeKind::Http {
    return Err(ApiError::invalid("只有 HTTP 探测可以使用 --egress"));
  }
  let url = match kind {
    NetProbeKind::Http => Some(http_url(&target, egress)?),
    NetProbeKind::Tcp if tcp_target(&target).is_none() => {
      return Err(ApiError::invalid(
        "TCP 目标应为主机:端口或 [IPv6]:端口，端口范围 1–65535",
      ));
    }
    NetProbeKind::Dns if !dns_target(&target) => {
      return Err(ApiError::invalid("DNS 目标应为域名或 IP 地址"));
    }
    _ => None,
  };
  let timeout_secs = request
    .timeout_secs
    .unwrap_or(match kind {
      NetProbeKind::Http => 10,
      _ => 5,
    })
    .clamp(1, 30);
  Ok((
    NetProbeJob {
      kind,
      target,
      timeout_secs,
      egress,
      container: None,
    },
    url,
  ))
}

fn http_url(target: &str, egress: bool) -> Result<Url, ApiError> {
  let invalid = || {
    ApiError::invalid(
      "HTTP 目标应为 http:// 或 https:// URL，端口范围 1–65535",
    )
  };
  let (scheme, rest) =
    target.split_once("://").ok_or_else(invalid)?;
  let authority =
    rest.split(['/', '?', '#']).next().unwrap_or_default();
  if !matches!(scheme, "http" | "https")
    || authority.is_empty()
    || authority.ends_with(':')
  {
    return Err(invalid());
  }
  let mut url = Url::parse(target).map_err(|_| invalid())?;
  let host = url.host_str().ok_or_else(invalid)?;
  if url.port() == Some(0) {
    return Err(invalid());
  }
  if authority.contains('@')
    || !url.username().is_empty()
    || url.password().is_some()
  {
    return Err(ApiError::invalid("探测 URL 不能包含用户凭据"));
  }
  if egress
    && host
      .trim_matches(['[', ']'])
      .parse::<IpAddr>()
      .is_ok_and(|ip| !is_public(ip))
  {
    return Err(ApiError::invalid("出口代理只用来测外网"));
  }
  url.set_fragment(None);
  Ok(url)
}

fn suspicious_dns_ip(ips: &[IpAddr]) -> Option<IpAddr> {
  if !ips.iter().copied().any(is_public) {
    return None;
  }
  let has_public_v4 = ips
    .iter()
    .any(|&ip| ip.to_canonical().is_ipv4() && is_public(ip));
  ips.iter().copied().find(|&ip| {
    matches!(ip.to_canonical(), IpAddr::V6(v6)
      if (!v6.is_loopback() || has_public_v4) && !is_public(ip))
  })
}

fn conclude(
  kind: NetProbeKind,
  https: bool,
  result: &NetProbeResult,
  certificate: Option<&(NetProbeCertificate, bool)>,
  host: &str,
  egress: bool,
  has_egress: bool,
) -> (bool, bool, Option<String>) {
  let reachable = match kind {
    NetProbeKind::Dns => {
      result.dns.as_ref().is_some_and(|dns| !dns.ips.is_empty())
    }
    NetProbeKind::Tcp => result.tcp.is_some(),
    NetProbeKind::Http => result.http.is_some(),
  };
  let ok = match kind {
    NetProbeKind::Http => result.http.as_ref().is_some_and(|http| {
      http.status < 500
        && (!https
          || result.tls.as_ref().is_some_and(|tls| tls.verified))
    }),
    _ => reachable && result.error.is_none(),
  };
  let suspicious_ip = result
    .dns
    .as_ref()
    .filter(|_| !egress)
    .and_then(|dns| suspicious_dns_ip(&dns.ips));
  let can_try_egress = has_egress && !egress;
  let mut hint = result.error.as_ref().and_then(|error| match error.kind {
    NetProbeErrorKind::Blocked if error.message == "出口代理只用来测外网" => {
      Some(error.message.clone())
    }
    NetProbeErrorKind::Blocked => Some("目标属于云厂商元数据或链路本地地址，不允许探测".into()),
    NetProbeErrorKind::Tls if certificate.is_none() && result.http.is_none() => {
      let message = if host.parse::<IpAddr>().is_ok() {
        "对方拒绝了 TLS 握手：用 IP 访问时网关没有对应证书，改用域名再测"
      } else {
        "对方拒绝了 TLS 握手，证书没拿到"
      };
      Some(message.into())
    }
    NetProbeErrorKind::Tls => certificate.map(|(cert, matches_host)| {
      let mut hint = format!(
        "证书校验未通过（{}）；对方证书 CN={}，SAN={}，到期 {}（剩 {} 天）",
        error.message, cert.subject_cn.as_deref().unwrap_or("—"), cert.san.join("、"),
        cert.not_after.format("%Y-%m-%d"), cert.days_left,
      );
      if !matches_host {
        hint.push_str(&format!("；证书不包含 {host}"));
      }
      hint
    }),
    NetProbeErrorKind::Timeout if can_try_egress && kind == NetProbeKind::Http && suspicious_ip.is_none() => {
      Some("直连超时；这台机器配了外网出口，可加 --egress 再测".into())
    }
    NetProbeErrorKind::Refused if !error.message.starts_with("这台机器没有开外网出口") => {
      Some("端口没有程序在听，或被防火墙拒绝".into())
    }
    _ => None,
  });
  if let Some(ip) = suspicious_ip {
    let hint = hint.get_or_insert_with(String::new);
    if !hint.is_empty() {
      hint.push('。');
    }
    hint.push_str(&format!(
      "解析结果里有疑似被污染的地址（{ip}），这台机器的 DNS 可能被干扰"
    ));
    if can_try_egress {
      hint.push_str("；海外站点可加 --egress 再测");
    }
  }
  let Some(container) = &result.container else {
    return (ok, reachable, hint);
  };
  let mut hints: Vec<_> = hint.into_iter().collect();
  if !container.proxy_env.is_empty() {
    let proxy = container.proxy_env.join("、");
    hints.push(format!(
      "容器设置了代理（{proxy}），这次是直连探测，应用实际可能走代理"
    ));
  }
  if let Some(dns) = &result.dns
    && dns.nameservers.iter().any(|ns| ns == "127.0.0.11")
    && result.error.as_ref().is_some_and(|error| {
      error.kind == NetProbeErrorKind::DnsFailed
        || (error.kind == NetProbeErrorKind::Timeout
          && dns.ips.is_empty())
    })
  {
    hints.push("容器用 Docker 内置 DNS，同 compose 的服务名才能解析；别的服务用它的域名或内网地址".into());
  }
  (ok, reachable, (!hints.is_empty()).then(|| hints.join("。")))
}

#[cfg(test)]
mod tests {
  use super::*;
  use wharf_api_types::net_probe::{
    NetProbeError, NetProbeHttp, NetProbeTls,
  };

  fn request(target: &str, egress: bool) -> NetProbeRequest {
    NetProbeRequest {
      target: target.into(),
      kind: None,
      timeout_secs: None,
      egress: Some(egress),
      component: None,
    }
  }

  #[test]
  fn infers_kind_and_validates_target() {
    for (target, kind) in [
      ("https://a.com/x", NetProbeKind::Http),
      ("100.126.247.71:3773", NetProbeKind::Tcp),
      ("[::1]:80", NetProbeKind::Tcp),
      ("a.com", NetProbeKind::Dns),
      ("::1", NetProbeKind::Dns),
    ] {
      assert_eq!(
        prepare(request(target, false)).unwrap().0.kind,
        kind
      );
    }
    for target in [
      "ftp://a.com",
      "https://u:p@a.com",
      "a.com:0",
      "https://a.com:65536",
    ] {
      assert_eq!(
        prepare(request(target, false)).unwrap_err().code,
        ErrorCode::InvalidInput
      );
    }
  }

  #[test]
  fn limits_egress_to_public_http_targets() {
    assert!(prepare(request("https://192.168.31.1", true)).is_err());
    assert!(prepare(request("https://api.github.com", true)).is_ok());
    assert!(prepare(request("a.com:80", true)).is_err());
  }

  #[test]
  fn detects_suspicious_dns_answers() {
    let mixed = ["142.251.157.119", "2001::1"]
      .map(|ip| ip.parse::<IpAddr>().unwrap());
    assert_eq!(suspicious_dns_ip(&mixed), Some(mixed[1]));
    let public = ["20.205.243.168".parse::<IpAddr>().unwrap()];
    assert_eq!(suspicious_dns_ip(&public), None);
  }

  #[test]
  fn explains_rejected_tls_handshake_without_certificate() {
    let result = NetProbeResult {
      error: Some(NetProbeError {
        kind: NetProbeErrorKind::Tls,
        message: "received fatal alert: HandshakeFailure".into(),
      }),
      ..Default::default()
    };
    for (host, expected) in [
      (
        "192.168.31.1",
        "对方拒绝了 TLS 握手：用 IP 访问时网关没有对应证书，改用域名再测",
      ),
      ("a.com", "对方拒绝了 TLS 握手，证书没拿到"),
    ] {
      let (_, _, hint) = conclude(
        NetProbeKind::Http,
        true,
        &result,
        None,
        host,
        false,
        false,
      );
      assert_eq!(hint.as_deref(), Some(expected));
    }
  }

  #[test]
  fn distinguishes_success_from_reachability() {
    let mut result = NetProbeResult {
      http: Some(NetProbeHttp {
        status: 200,
        headers: Default::default(),
        egress: false,
      }),
      tls: Some(NetProbeTls {
        verified: true,
        verify_error: None,
        peer_der: None,
      }),
      ..Default::default()
    };
    let http = |r: &NetProbeResult| {
      conclude(
        NetProbeKind::Http,
        true,
        r,
        None,
        "a.com",
        false,
        false,
      )
    };
    assert_eq!(http(&result), (true, true, None));
    result.tls.as_mut().unwrap().verified = false;
    assert_eq!(http(&result), (false, true, None));
    result.tls.as_mut().unwrap().verified = true;
    result.http.as_mut().unwrap().status = 502;
    assert_eq!(http(&result), (false, true, None));
    let refused = NetProbeResult {
      error: Some(NetProbeError {
        kind: NetProbeErrorKind::Refused,
        message: "Connection refused".into(),
      }),
      ..Default::default()
    };
    let (ok, reachable, hint) = conclude(
      NetProbeKind::Tcp,
      false,
      &refused,
      None,
      "a.com",
      false,
      false,
    );
    assert!(!ok && !reachable);
    assert_eq!(
      hint.as_deref(),
      Some("端口没有程序在听，或被防火墙拒绝")
    );
  }
}
