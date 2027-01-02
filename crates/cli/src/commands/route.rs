use super::ip_acl;
use super::route_advanced;
use super::route_explain;
use super::route_inject;
use super::route_rules;
use super::run::changes;
use crate::RouteCmd;
use crate::client::CliResult;
use crate::client::Client;
use wharf_api_types::ApiError;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::PathRoute;
use wharf_api_types::spec::RouteSpec;
use wharf_api_types::view::RouteView;

mod add;
mod ops;
mod sso;

fn failover_label(r: &RouteView) -> &'static str {
  match (r.on_backup, r.failover_pinned) {
    (true, Some(_)) => "（备用 · 手动锁定）",
    (true, None) => "（备用）",
    _ => "",
  }
}

pub(super) fn print_failover_pending(r: &RouteView) {
  if let Some(p) = &r.failover_pending {
    let target = if p.target_backup {
      "备用入口"
    } else {
      "主网关"
    };
    println!("    待切换到{target}（已尝试 {} 次）", p.attempts);
    if let Some(error) = &p.last_error {
      println!("    {error}");
    }
  }
}

pub(super) async fn route(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    cmd @ RouteCmd::Failover { .. } => {
      Box::pin(ops::failover(c, cmd, j)).await
    }
    RouteCmd::Logs(args) => {
      crate::access_logs::route(c, args, j).await
    }
    RouteCmd::Explain(args) => {
      route_explain::run_explain(c, args, j).await
    }
    RouteCmd::DnsCheck { hostname } => {
      crate::external::dns(
        c,
        &wharf_api_types::normalize_host(&hostname),
        j,
      )
      .await
    }
    RouteCmd::Note { host, args } => {
      crate::note::run(c, "route", &host, args, j).await
    }
    cmd @ RouteCmd::List(_) => Box::pin(ops::list(c, cmd, j)).await,
    cmd @ RouteCmd::Add { .. } => Box::pin(add::add(c, cmd, j)).await,
    cmd @ RouteCmd::Sso { .. } => Box::pin(sso::sso(c, cmd, j)).await,
    RouteCmd::Guard(args) => route_rules::run_guard(c, args, j).await,
    RouteCmd::Headers(args) => {
      route_rules::run_headers(c, args, j).await
    }
    RouteCmd::ErrorPage(args) => {
      route_rules::run_error_page(c, args, j).await
    }
    RouteCmd::Upstream(args) => {
      route_advanced::run_upstream(c, *args, j).await
    }
    RouteCmd::Traffic(args) => {
      route_advanced::run_traffic(c, *args, j).await
    }
    RouteCmd::Cors(args) => {
      route_advanced::run_cors(c, *args, j).await
    }
    RouteCmd::WellKnown(args) => {
      route_advanced::run_well_known(c, *args, j).await
    }
    RouteCmd::Bearer(args) => {
      route_advanced::run_bearer(c, *args, j).await
    }
    RouteCmd::Inject(args) => {
      route_inject::run_inject(c, *args, j).await
    }
    RouteCmd::Ban(cmd) => ip_acl::run_ban(c, cmd, j).await,
    RouteCmd::Disable { hostname, apply } => {
      route_rules::run_set_disabled(c, hostname, true, apply, j).await
    }
    RouteCmd::Enable { hostname, apply } => {
      route_rules::run_set_disabled(c, hostname, false, apply, j)
        .await
    }
    cmd @ RouteCmd::Cert { .. } => {
      Box::pin(ops::cert(c, cmd, j)).await
    }
    cmd @ RouteCmd::Caddy { .. } => {
      Box::pin(ops::caddy(c, cmd, j)).await
    }
    RouteCmd::Rm { hostname, apply } => {
      let hostname = wharf_api_types::normalize_host(&hostname);
      changes(c, vec![Change::RemoveRoute { hostname }], apply, j)
        .await
    }
  }
}

/// `/ws=svc`、`/ws=svc:port`、`/ws=127.0.0.1:17891`。目标的主机部分带 `.`、`:` 或是
/// `localhost` 时当作上游地址（服务名里不会有这些）。
/// 一对开关参数：给了 `--x` 是 true，给了 `--no-x` 是 false，都没给是 None。
fn flag(on: bool, off: bool) -> Option<bool> {
  (on || off).then_some(on)
}

/// `wharf route add` 的参数；`None` 表示没给。
struct RouteAddArgs {
  hostname: String,
  service: Option<String>,
  upstream: Option<String>,
  redirect: Option<String>,
  redirect_status: Option<Option<u16>>,
  default_path: Option<Option<String>>,
  port: Option<String>,
  gateway: Option<String>,
  backup_gateway: Option<String>,
  dns_ttl: Option<Option<u32>>,
  dns: Option<wharf_api_types::spec::RouteDnsMode>,
  failover_minutes: Option<Option<u32>>,
  auth: Option<bool>,
  paths: Option<Vec<PathRoute>>,
  tunnel: Option<bool>,
  internal: Option<bool>,
}

/// 新建或修改路由：修改已有域名时只改给出的参数。
fn route_add_spec(
  old: Option<RouteSpec>,
  a: RouteAddArgs,
) -> CliResult<RouteSpec> {
  let retarget = a.service.is_some()
    || a.upstream.is_some()
    || a.redirect.is_some();
  let mut spec = match old {
    Some(old) => old,
    None if !retarget => {
      return Err(
        ApiError::invalid(
          "新域名要给 --service、--upstream 或 --redirect 之一",
        )
        .suggest(format!(
          "wharf route add {} --service <服务>",
          a.hostname
        ))
        .into(),
      );
    }
    None => RouteSpec {
      hostname: a.hostname.clone(),
      ..Default::default()
    },
  };
  spec.hostname = a.hostname;
  if retarget {
    let same_service =
      a.service.as_deref().is_some_and(|s| s == spec.service);
    if !same_service {
      spec.port = None;
    }
    spec.service = a.service.unwrap_or_default();
    spec.upstream = a.upstream;
    spec.redirect = a.redirect;
  }
  if spec.redirect.is_some() {
    // 跳转不允许这些。
    spec.paths.clear();
    spec.sso = None;
    spec.auth = false;
    spec.internal = false;
    spec.rate_limit = None;
    spec.block_scanners = false;
    spec.default_path = None;
    spec.path_redirects.clear();
    spec.deny_paths.clear();
    spec.deny_status = None;
    spec.headers = Default::default();
    spec.allow_ips.clear();
    spec.internal_paths.clear();
    spec.allow_methods.clear();
    spec.allow_referers.clear();
    spec.security_headers = false;
    spec.noindex = false;
    spec.error_page = None;
    spec.error_page_404 = None;
  } else {
    spec.redirect_status = None;
  }
  if let Some(status) = a.redirect_status {
    if let Some(code) = status
      && !matches!(code, 301 | 302 | 307 | 308)
    {
      return Err(
        ApiError::invalid(format!(
          "跳转状态码 {code} 不支持，只能是 301、302、307 或 308"
        ))
        .into(),
      );
    }
    spec.redirect_status = status;
  }
  if let Some(path) = a.default_path {
    spec.default_path = path;
  }
  if a.port.is_some() {
    spec.port = a.port;
  }
  if a.gateway.is_some() {
    spec.gateway = a.gateway;
  }
  if let Some(b) = a.backup_gateway {
    spec.backup_gateway = (!b.is_empty()).then_some(b);
  }
  if let Some(minutes) = a.failover_minutes {
    spec.failover_minutes = minutes;
  } else if spec.backup_gateway.is_none() {
    spec.failover_minutes = None;
  }
  if let Some(ttl) = a.dns_ttl {
    spec.dns_ttl = ttl;
  }
  if let Some(mode) = a.dns {
    spec.dns = mode;
  }
  if let Some(v) = a.auth {
    spec.auth = v;
  }
  if let Some(v) = a.paths {
    spec.paths = v;
  }
  if let Some(v) = a.tunnel {
    spec.link = if v {
      wharf_api_types::spec::LinkMode::Tunnel
    } else {
      wharf_api_types::spec::LinkMode::Auto
    };
  }
  if let Some(v) = a.internal {
    spec.internal = v;
  }
  Ok(spec)
}

pub(crate) fn parse_path_route(arg: &str) -> CliResult<PathRoute> {
  let (path, rhs) = arg.split_once('=').ok_or_else(|| {
    ApiError::invalid(format!(
      "--path {arg} 要写成 路径=目标，例如 /ws=relay"
    ))
  })?;
  let mut parts = rhs.split(',');
  let target = parts.next().unwrap_or_default();
  let mut strip_prefix = false;
  let mut rewrite = None;
  let mut upstream_host = None;
  for opt in parts {
    match opt.split_once('=') {
      None
        if matches!(opt, "strip" | "strip_prefix")
          && !strip_prefix
          && rewrite.is_none() =>
      {
        strip_prefix = true;
      }
      Some(("rewrite", value))
        if !value.is_empty()
          && !strip_prefix
          && rewrite.is_none() =>
      {
        rewrite = Some(value.to_string());
      }
      Some(("host", value))
        if !value.is_empty() && upstream_host.is_none() =>
      {
        upstream_host = Some(value.to_string());
      }
      _ => {
        return Err(ApiError::invalid(format!(
          "--path {arg} 后缀无效，只支持 ,strip 或 ,rewrite=<路径>，以及 ,host=<主机>"
        )).into());
      }
    }
  }
  if target.is_empty() {
    return Err(
      ApiError::invalid(format!("--path {arg} 缺少目标")).into(),
    );
  }
  let (host, port) = match target.rsplit_once(':') {
    Some((h, p)) => (h, Some(p)),
    None => (target, None),
  };
  let address =
    host.contains('.') || host.contains(':') || host == "localhost";
  Ok(PathRoute {
    path: path.to_string(),
    service: (!address).then(|| host.to_string()),
    port: if address {
      None
    } else {
      port.map(str::to_string)
    },
    upstream: address.then(|| target.to_string()),
    upstream_host,
    strip_prefix,
    rewrite,
  })
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
