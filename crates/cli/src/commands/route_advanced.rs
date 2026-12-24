//! 24-2 路由进阶（上游、流量体验、CORS、well-known 与删服务路由去向）CLI。

use clap::Args;
use serde_json::json;
use wharf_api_types::{
  ApiError,
  spec::{
    OidcBearerSpec, RemoveServiceRoutes, RouteCorsSpec, RouteProfile,
    RouteSpec, UpstreamProtocol, UpstreamRetrySpec,
  },
  trusted_proxies::parse_cidr,
};

use super::{
  ApplyFlags, Change, CliResult, Client, changes,
  list_edits::remove_named,
  out, pretty,
  route_rules::{find_route, read_text_or_stdin},
};

pub(super) fn parse_allow_ip_arg(raw: &str) -> CliResult<String> {
  let trimmed = raw.trim();
  if let Some(server) = trimmed.strip_prefix("@server:") {
    wharf_api_types::validate_name("服务器", server)?;
    return Ok(format!("@server:{server}"));
  }
  Ok(parse_cidr(trimmed)?.to_string())
}

pub(super) fn parse_remove_service_routes(
  raw: &str,
  redirect_status: Option<u16>,
  offline_page: Option<String>,
) -> CliResult<RemoveServiceRoutes> {
  let trimmed = raw.trim();
  if trimmed.eq_ignore_ascii_case("delete") {
    if redirect_status.is_some() || offline_page.is_some() {
      return Err(
        ApiError::invalid(
          "--routes delete 不能与 --redirect-status 或 --offline-page 混用",
        )
        .into(),
      );
    }
    return Ok(RemoveServiceRoutes::Delete);
  }
  if trimmed.eq_ignore_ascii_case("offline") {
    if redirect_status.is_some() {
      return Err(
        ApiError::invalid(
          "--routes offline 不能与 --redirect-status 混用",
        )
        .into(),
      );
    }
    let page = offline_page
      .as_deref()
      .map(read_text_or_stdin)
      .transpose()?;
    return Ok(RemoveServiceRoutes::Offline { page });
  }
  if let Some(target) = trimmed.strip_prefix("redirect=") {
    if offline_page.is_some() {
      return Err(
        ApiError::invalid(
          "--routes redirect=... 不能与 --offline-page 混用",
        )
        .into(),
      );
    }
    let target = target.trim();
    if target.is_empty() {
      return Err(
        ApiError::invalid("--routes redirect= 后面缺少目标网址")
          .into(),
      );
    }
    return Ok(RemoveServiceRoutes::Redirect {
      target: target.to_string(),
      status: redirect_status,
    });
  }
  Err(
    ApiError::invalid(format!(
      "--routes {raw} 不合法，写成 delete、offline 或 redirect=https://..."
    ))
    .into(),
  )
}

#[derive(Args)]
pub struct RouteUpstreamArgs {
  name: String,
  /// 上游传输协议：http、https、h2c、grpc、grpcs。
  #[arg(long, value_parser = ["http", "https", "h2c", "grpc", "grpcs"], conflicts_with = "unset_protocol")]
  protocol: Option<String>,
  /// 清除显式上游协议（恢复默认 http）。
  #[arg(long)]
  unset_protocol: bool,
  /// 上游为自签 HTTPS/gRPCS 时忽略证书校验。
  #[arg(long, conflicts_with = "no_tls_insecure")]
  tls_insecure: bool,
  /// 关闭自签 HTTPS 忽略校验。
  #[arg(long)]
  no_tls_insecure: bool,
  /// 追加外部备用上游地址（`主机:端口`），可多次使用。
  #[arg(long, value_name = "HOST:PORT")]
  add_backup: Vec<String>,
  /// 移除外部备用上游地址。
  #[arg(
    long,
    value_name = "HOST:PORT",
    conflicts_with = "clear_backups"
  )]
  rm_backup: Vec<String>,
  /// 清空外部备用上游。
  #[arg(long)]
  clear_backups: bool,
  /// 上游失败重试总时长（秒，0 表示关闭重试，最大 60）。
  #[arg(long, conflicts_with = "reset_retry")]
  retry_secs: Option<u16>,
  /// 上游失败重试间隔（毫秒，50～5000）。
  #[arg(long, conflicts_with = "reset_retry")]
  retry_interval_ms: Option<u32>,
  /// 单次请求最大重试次数（0～10）。
  #[arg(long, conflicts_with = "reset_retry")]
  retries: Option<u8>,
  /// 允许重试非幂等请求（POST/PATCH/DELETE）。
  #[arg(long, conflicts_with_all = ["no_retry_non_idempotent", "reset_retry"])]
  retry_non_idempotent: bool,
  /// 禁止重试非幂等请求（仅重试 GET/HEAD/OPTIONS）。
  #[arg(long, conflicts_with = "reset_retry")]
  no_retry_non_idempotent: bool,
  /// 恢复默认上游重试策略。
  #[arg(long)]
  reset_retry: bool,
  /// 上游读写与响应头超时（秒，1～3600）。
  #[arg(long, conflicts_with = "unset_timeout")]
  timeout_secs: Option<u32>,
  /// 清除自定义上游超时。
  #[arg(long)]
  unset_timeout: bool,
  /// 单路由最大并发在途请求数保护（1～10000）。
  #[arg(long, conflicts_with = "unset_max_in_flight")]
  max_in_flight: Option<u32>,
  /// 关闭并发上限保护。
  #[arg(long)]
  unset_max_in_flight: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteUpstreamArgs {
  fn has_edits(&self) -> bool {
    self.protocol.is_some()
      || self.unset_protocol
      || self.tls_insecure
      || self.no_tls_insecure
      || !self.add_backup.is_empty()
      || !self.rm_backup.is_empty()
      || self.clear_backups
      || self.retry_secs.is_some()
      || self.retry_interval_ms.is_some()
      || self.retries.is_some()
      || self.retry_non_idempotent
      || self.no_retry_non_idempotent
      || self.reset_retry
      || self.timeout_secs.is_some()
      || self.unset_timeout
      || self.max_in_flight.is_some()
      || self.unset_max_in_flight
  }
}

pub(super) async fn run_upstream(
  c: &Client,
  args: RouteUpstreamArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({
        "route": spec.hostname,
        "upstream": spec.upstream,
        "upstream_protocol": spec.upstream_protocol,
        "upstream_tls_insecure": spec.upstream_tls_insecure,
        "upstream_backups": spec.upstream_backups,
        "upstream_retry": spec.upstream_retry,
        "upstream_timeout_secs": spec.upstream_timeout_secs,
        "max_in_flight": spec.max_in_flight,
      }),
      pretty,
    );
    return Ok(());
  }
  apply_upstream_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_upstream_edits(
  spec: &mut RouteSpec,
  args: &RouteUpstreamArgs,
) -> CliResult<()> {
  if args.unset_protocol {
    spec.upstream_protocol = None;
    spec.upstream_tls_insecure = false;
  } else if let Some(proto) = args.protocol.as_deref() {
    spec.upstream_protocol = Some(match proto {
      "http" => UpstreamProtocol::Http,
      "https" => UpstreamProtocol::Https,
      "h2c" => UpstreamProtocol::H2c,
      "grpc" => UpstreamProtocol::Grpc,
      "grpcs" => UpstreamProtocol::Grpcs,
      _ => unreachable!(),
    });
  }
  if args.tls_insecure {
    spec.upstream_tls_insecure = true;
  } else if args.no_tls_insecure {
    spec.upstream_tls_insecure = false;
  }
  if args.clear_backups {
    spec.upstream_backups.clear();
  }
  for raw in &args.rm_backup {
    remove_named(
      &mut spec.upstream_backups,
      raw.trim(),
      "备用上游",
      String::as_str,
    )?;
  }
  for raw in &args.add_backup {
    let val = raw.trim().to_string();
    if !val.is_empty() && !spec.upstream_backups.contains(&val) {
      spec.upstream_backups.push(val);
    }
  }
  if args.reset_retry {
    spec.upstream_retry = None;
  } else if args.retry_secs.is_some()
    || args.retry_interval_ms.is_some()
    || args.retries.is_some()
    || args.retry_non_idempotent
    || args.no_retry_non_idempotent
  {
    let retry = spec
      .upstream_retry
      .get_or_insert_with(UpstreamRetrySpec::default);
    if let Some(secs) = args.retry_secs {
      retry.duration_secs = Some(secs);
    }
    if let Some(ms) = args.retry_interval_ms {
      retry.interval_ms = Some(ms);
    }
    if let Some(n) = args.retries {
      retry.retries = Some(n);
    }
    if args.retry_non_idempotent {
      retry.non_idempotent = true;
    } else if args.no_retry_non_idempotent {
      retry.non_idempotent = false;
    }
  }
  if args.unset_timeout {
    spec.upstream_timeout_secs = None;
  } else if let Some(secs) = args.timeout_secs {
    spec.upstream_timeout_secs = Some(secs);
  }
  if args.unset_max_in_flight {
    spec.max_in_flight = None;
  } else if let Some(max) = args.max_in_flight {
    spec.max_in_flight = Some(max);
  }
  Ok(())
}

#[derive(Args)]
pub struct RouteTrafficArgs {
  name: String,
  /// 流量场景预设：stream（流式）、long_conn（长连接）、large_upload（大文件）。
  #[arg(long, value_parser = ["stream", "long_conn", "large_upload", "long-conn", "large-upload"], conflicts_with = "unset_profile")]
  profile: Option<String>,
  /// 清除场景预设。
  #[arg(long)]
  unset_profile: bool,
  /// 请求体上限（MB，1～102400）。
  #[arg(long, conflicts_with = "unset_max_body")]
  max_body_mb: Option<u32>,
  /// 清除请求体上限。
  #[arg(long)]
  unset_max_body: bool,
  /// 开启实时响应压缩（zstd/gzip；stream/grpc 自动跳过）。
  #[arg(long, conflicts_with = "no_compress")]
  compress: bool,
  /// 关闭实时响应压缩。
  #[arg(long)]
  no_compress: bool,
  /// 开启浏览器端静态资源缓存头预设。
  #[arg(long, conflicts_with = "no_cache_static")]
  cache_static: bool,
  /// 关闭静态资源缓存头预设。
  #[arg(long)]
  no_cache_static: bool,
  /// 公网隐藏上游 5xx 错误堆栈详情（内网保留）。
  #[arg(long, conflicts_with = "no_mask_5xx")]
  mask_5xx: bool,
  /// 关闭 5xx 脱敏。
  #[arg(long)]
  no_mask_5xx: bool,
  /// 设为 410 已下线页模式（清空服务与上游绑定）。
  #[arg(long, conflicts_with = "no_offline")]
  offline: bool,
  /// 取消已下线页模式（需配合 route add 重新绑定服务或上游）。
  #[arg(long)]
  no_offline: bool,
  /// 自定义 410 已下线页 HTML 文件；`-` 从标准输入读。
  #[arg(long, conflicts_with = "unset_offline_page")]
  offline_page: Option<String>,
  /// 恢复内置默认 410 已下线页。
  #[arg(long)]
  unset_offline_page: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteTrafficArgs {
  fn has_edits(&self) -> bool {
    self.profile.is_some()
      || self.unset_profile
      || self.max_body_mb.is_some()
      || self.unset_max_body
      || self.compress
      || self.no_compress
      || self.cache_static
      || self.no_cache_static
      || self.mask_5xx
      || self.no_mask_5xx
      || self.offline
      || self.no_offline
      || self.offline_page.is_some()
      || self.unset_offline_page
  }
}

pub(super) async fn run_traffic(
  c: &Client,
  args: RouteTrafficArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({
        "route": spec.hostname,
        "profile": spec.profile,
        "max_body_mb": spec.max_body_mb,
        "compress": spec.compress,
        "cache_static": spec.cache_static,
        "mask_5xx": spec.mask_5xx,
        "offline": spec.offline,
        "offline_page": spec.offline_page,
      }),
      pretty,
    );
    return Ok(());
  }
  apply_traffic_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_traffic_edits(
  spec: &mut RouteSpec,
  args: &RouteTrafficArgs,
) -> CliResult<()> {
  if args.unset_profile {
    spec.profile = None;
  } else if let Some(p) = args.profile.as_deref() {
    spec.profile = Some(match p {
      "stream" => RouteProfile::Stream,
      "long_conn" | "long-conn" => RouteProfile::LongConn,
      "large_upload" | "large-upload" => RouteProfile::LargeUpload,
      _ => unreachable!(),
    });
  }
  if args.unset_max_body {
    spec.max_body_mb = None;
  } else if let Some(mb) = args.max_body_mb {
    spec.max_body_mb = Some(mb);
  }
  if args.compress {
    spec.compress = true;
  } else if args.no_compress {
    spec.compress = false;
  }
  if args.cache_static {
    spec.cache_static = true;
  } else if args.no_cache_static {
    spec.cache_static = false;
  }
  if args.mask_5xx {
    spec.mask_5xx = true;
  } else if args.no_mask_5xx {
    spec.mask_5xx = false;
  }
  if args.offline {
    let old = spec.clone();
    *spec = RouteSpec {
      hostname: old.hostname,
      gateway: old.gateway,
      backup_gateway: old.backup_gateway,
      dns_ttl: old.dns_ttl,
      failover_minutes: old.failover_minutes,
      internal: old.internal,
      cf_origin_only: old.cf_origin_only,
      core_mesh_only: old.core_mesh_only,
      offline: true,
      offline_page: old.offline_page,
      ..Default::default()
    };
  } else if args.no_offline {
    spec.offline = false;
    spec.offline_page = None;
  }
  if args.unset_offline_page {
    spec.offline_page = None;
  } else if let Some(path) = args.offline_page.as_deref() {
    spec.offline_page = Some(read_text_or_stdin(path)?);
  }
  Ok(())
}

#[derive(Args)]
pub struct RouteCorsArgs {
  name: String,
  /// 设置允许的跨域来源（可多次使用，替换全部来源；如 `*` 或 `https://app.example.com`）。
  #[arg(long = "origin", conflicts_with_all = ["add_origin", "rm_origin", "off"])]
  origins: Vec<String>,
  /// 追加允许的跨域来源。
  #[arg(long, conflicts_with = "off")]
  add_origin: Vec<String>,
  /// 移除允许的跨域来源。
  #[arg(long, conflicts_with = "off")]
  rm_origin: Vec<String>,
  /// 允许的 HTTP 方法（可多次使用）。
  #[arg(long = "method", conflicts_with = "off")]
  methods: Vec<String>,
  /// 允许的请求头（可多次使用）。
  #[arg(long = "header", conflicts_with = "off")]
  headers: Vec<String>,
  /// 允许携带 Cookie/凭证（不可与 `*` 同时开启）。
  #[arg(long, conflicts_with_all = ["no_credentials", "off"])]
  credentials: bool,
  /// 禁止携带凭证。
  #[arg(long, conflicts_with = "off")]
  no_credentials: bool,
  /// 预检缓存秒数（0～86400）。
  #[arg(long, conflicts_with_all = ["unset_max_age", "off"])]
  max_age: Option<u32>,
  /// 恢复默认预检缓存（600s）。
  #[arg(long, conflicts_with = "off")]
  unset_max_age: bool,
  /// 关闭 CORS。
  #[arg(long)]
  off: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteCorsArgs {
  fn has_edits(&self) -> bool {
    self.off
      || !self.origins.is_empty()
      || !self.add_origin.is_empty()
      || !self.rm_origin.is_empty()
      || !self.methods.is_empty()
      || !self.headers.is_empty()
      || self.credentials
      || self.no_credentials
      || self.max_age.is_some()
      || self.unset_max_age
  }
}

pub(super) async fn run_cors(
  c: &Client,
  args: RouteCorsArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({ "route": spec.hostname, "cors": spec.cors }),
      pretty,
    );
    return Ok(());
  }
  apply_cors_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_cors_edits(
  spec: &mut RouteSpec,
  args: &RouteCorsArgs,
) -> CliResult<()> {
  if args.off {
    spec.cors = None;
    return Ok(());
  }
  let cors = spec.cors.get_or_insert_with(RouteCorsSpec::default);
  if !args.origins.is_empty() {
    cors.origins = args.origins.clone();
  } else {
    for raw in &args.rm_origin {
      remove_named(
        &mut cors.origins,
        raw.trim().trim_end_matches('/'),
        "CORS 来源",
        String::as_str,
      )?;
    }
    for raw in &args.add_origin {
      let val = raw.trim().trim_end_matches('/').to_string();
      if !val.is_empty() && !cors.origins.contains(&val) {
        cors.origins.push(val);
      }
    }
  }
  if !args.methods.is_empty() {
    cors.methods = args
      .methods
      .iter()
      .map(|m| m.trim().to_ascii_uppercase())
      .collect();
  }
  if !args.headers.is_empty() {
    cors.headers =
      args.headers.iter().map(|h| h.trim().to_string()).collect();
  }
  if args.credentials {
    cors.credentials = true;
  } else if args.no_credentials {
    cors.credentials = false;
  }
  if args.unset_max_age {
    cors.max_age = None;
  } else if let Some(age) = args.max_age {
    cors.max_age = Some(age);
  }
  Ok(())
}

#[derive(Args)]
pub struct RouteWellKnownArgs {
  name: String,
  /// 设置静态验证内容：`相对路径=内容`，例如 `atproto-did=did:plc:xxx`。
  #[arg(long, value_name = "KEY=VALUE")]
  set: Vec<String>,
  /// 从文件读取验证内容：`相对路径=文件路径`（路径为 `-` 时读标准输入）。
  #[arg(long, value_name = "KEY=PATH")]
  set_file: Vec<String>,
  /// 删除指定相对路径的验证文件。
  #[arg(long, value_name = "KEY", conflicts_with = "clear")]
  rm: Vec<String>,
  /// 清空全部 `/.well-known/` 验证文件。
  #[arg(long)]
  clear: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

pub(super) async fn run_well_known(
  c: &Client,
  args: RouteWellKnownArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if args.set.is_empty()
    && args.set_file.is_empty()
    && args.rm.is_empty()
    && !args.clear
  {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({ "route": spec.hostname, "well_known": spec.well_known }),
      pretty,
    );
    return Ok(());
  }
  apply_well_known_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn norm_wk_key(raw: &str) -> String {
  let trimmed = raw.trim();
  trimmed
    .strip_prefix("/.well-known/")
    .or_else(|| trimmed.strip_prefix(".well-known/"))
    .unwrap_or(trimmed)
    .trim_start_matches('/')
    .to_string()
}

fn apply_well_known_edits(
  spec: &mut RouteSpec,
  args: &RouteWellKnownArgs,
) -> CliResult<()> {
  if args.clear {
    spec.well_known.clear();
  }
  for raw in &args.rm {
    let key = norm_wk_key(raw);
    if spec.well_known.remove(&key).is_none() {
      return Err(
        ApiError::not_found(format!(
          "路由 {} 中没有 well-known 项 {key}",
          spec.hostname
        ))
        .into(),
      );
    }
  }
  for raw in &args.set {
    let (k, v) = raw.split_once('=').ok_or_else(|| {
      ApiError::invalid(format!(
        "--set {raw} 格式不对，写成 路径=内容"
      ))
    })?;
    spec.well_known.insert(norm_wk_key(k), v.to_string());
  }
  for raw in &args.set_file {
    let (k, path) = raw.split_once('=').ok_or_else(|| {
      ApiError::invalid(format!(
        "--set-file {raw} 格式不对，写成 路径=文件路径"
      ))
    })?;
    let content = read_text_or_stdin(path.trim())?;
    spec.well_known.insert(norm_wk_key(k), content);
  }
  Ok(())
}

#[derive(Args)]
pub struct RouteBearerArgs {
  name: String,
  /// 开启网关级 API 令牌代换（OIDC Bearer）。
  #[arg(long, conflicts_with = "off")]
  enable: bool,
  /// 关闭 API 令牌代换。
  #[arg(long, alias = "disable")]
  off: bool,
  /// 允许非 JWT 凭证（如 `sk-...`）原样透传到上游。
  #[arg(long, conflicts_with_all = ["no_passthrough", "off"])]
  passthrough: bool,
  /// 禁止非 JWT 凭证透传（仅接受 Wharf 签发的 OIDC JWT）。
  #[arg(long, conflicts_with = "off")]
  no_passthrough: bool,
  /// 绑定或更新客户端上游密钥：`client_id=密钥名`（可多次使用）。
  #[arg(
    long,
    value_name = "CLIENT_ID=SECRET",
    conflicts_with = "off"
  )]
  set: Vec<String>,
  /// 解绑指定客户端的映射（可多次使用）。
  #[arg(long, value_name = "CLIENT_ID", conflicts_with_all = ["clear_clients", "off"])]
  rm: Vec<String>,
  /// 清空全部客户端映射。
  #[arg(long, conflicts_with = "off")]
  clear_clients: bool,
  #[command(flatten)]
  apply: ApplyFlags,
}

impl RouteBearerArgs {
  fn has_edits(&self) -> bool {
    self.enable
      || self.off
      || self.passthrough
      || self.no_passthrough
      || !self.set.is_empty()
      || !self.rm.is_empty()
      || self.clear_clients
  }
}

pub(super) async fn run_bearer(
  c: &Client,
  args: RouteBearerArgs,
  j: bool,
) -> CliResult<()> {
  let mut spec = find_route(c, &args.name).await?;
  if !args.has_edits() {
    args.apply.check_read_only()?;
    out(
      j,
      &json!({ "route": spec.hostname, "oidc_bearer": spec.oidc_bearer }),
      pretty,
    );
    return Ok(());
  }
  apply_bearer_edits(&mut spec, &args)?;
  changes(
    c,
    vec![Change::UpsertRoute {
      spec,
      basic_auth: None,
      sso_account: None,
    }],
    args.apply,
    j,
  )
  .await
}

fn apply_bearer_edits(
  spec: &mut RouteSpec,
  args: &RouteBearerArgs,
) -> CliResult<()> {
  if args.off {
    spec.oidc_bearer = None;
    return Ok(());
  }
  let bearer =
    spec.oidc_bearer.get_or_insert_with(OidcBearerSpec::default);
  if args.passthrough {
    bearer.passthrough = true;
  } else if args.no_passthrough {
    bearer.passthrough = false;
  }
  if args.clear_clients {
    bearer.clients.clear();
  }
  for raw in &args.rm {
    let key = raw.trim().to_ascii_lowercase();
    if bearer.clients.remove(&key).is_none() {
      return Err(
        ApiError::not_found(format!(
          "路由 {} 的 API 令牌代换里没有客户端 {key}",
          spec.hostname
        ))
        .into(),
      );
    }
  }
  for raw in &args.set {
    let (k, v) = raw.split_once('=').ok_or_else(|| {
      ApiError::invalid(format!(
        "--set {raw} 格式不对，写成 client_id=密钥名"
      ))
    })?;
    let client_id = k.trim().to_ascii_lowercase();
    let secret = v.trim().to_string();
    if client_id.is_empty() || secret.is_empty() {
      return Err(
        ApiError::invalid(format!(
          "--set {raw} 不能为空，写成 client_id=密钥名"
        ))
        .into(),
      );
    }
    bearer.clients.insert(client_id, secret);
  }
  Ok(())
}

#[cfg(test)]
#[path = "route_advanced_tests.rs"]
mod tests;
