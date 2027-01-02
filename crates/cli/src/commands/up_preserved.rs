//! 统计 `wharf.toml` 未写出因而保持线上现值或因来源/配置切换将被清空的字段名（绝不输出密钥或环境变量值），
//! 以及 `wharf up` 的规格合并与路由归属判定辅助函数。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  normalize_host,
  spec::{BuildSource, RouteSpec, ServiceSpec, Source},
  view::RouteView,
};

use super::manifest::{
  UpBuildSpec, UpRouteSpec, WharfManifest, normalize_build_path,
};

/// 预览中每个线上非默认字段的去向：保持现值 vs 来源/配置切换后将被清空。
#[derive(Debug, Default)]
pub(crate) struct FieldDisposition {
  pub preserved: Vec<String>,
  pub cleared: Vec<String>,
}

impl FieldDisposition {
  fn push_if(&mut self, cond: bool, label: &str) {
    if cond {
      self.preserved.push(label.into());
    }
  }

  fn push_or_cleared(
    &mut self,
    online: bool,
    will_clear: bool,
    label: &str,
  ) {
    if online {
      if will_clear {
        self.cleared.push(label.into());
      } else {
        self.preserved.push(label.into());
      }
    }
  }
}

/// 列出线上存在非默认值、但 `wharf.toml` 未写出的字段去向（保持现值 / 将清空）。
pub(crate) fn collect_field_disposition(
  m: &WharfManifest,
  existing: &ServiceSpec,
  desired: Option<&ServiceSpec>,
  owned_routes: &BTreeMap<String, &RouteSpec>,
) -> FieldDisposition {
  let mut disp = FieldDisposition::default();
  let ServiceSpec {
    server: _,
    source,
    tags,
    crash_guard,
    ports,
    env,
    volumes,
    backup,
    stopped,
    monitor,
    actions,
    start_timeout_secs,
    log_alerts,
    port_checks,
    heartbeat,
    limits,
    auto_update,
    auto_update_policy,
    auto_update_allow_stateful,
    auto_update_backup,
    update_ignore,
    container,
    files,
    stop_grace_secs,
    stop_signal,
    init_cmd,
    init_timeout_secs,
    command,
    shm_size,
    cap_add,
    ulimits,
    init,
    group_add,
    hostname,
    tmpfs,
    timezone,
    pull_policy,
    log_max,
    container_limits,
    lan,
    extra_hosts,
    self_refs,
    networks,
    compose_env,
    user,
    use_egress,
    extra_logs,
    wait_for,
    wait_for_timeout_secs,
    restart_schedule,
    display_name,
    group,
    hidden,
    primary_domain,
    links,
  } = existing;

  if m.server.is_none() {
    disp.preserved.push("server".into());
  }
  if let Source::Build(b) = source {
    collect_preserved_build(m.build.as_ref(), b, &mut disp);
  }
  if m.ports.is_none() && !ports.is_empty() {
    if matches!(source, Source::Compose { .. }) && desired.is_some() {
      disp.cleared.push("ports".into());
    } else {
      disp.preserved.push("ports".into());
    }
  }
  for key in env.keys() {
    if m.env.as_ref().is_none_or(|map| !map.contains_key(key)) {
      disp.preserved.push(format!("env.{key}"));
    }
  }
  if m.volumes.is_none() && !volumes.is_empty() {
    disp.preserved.push("volumes".into());
  }
  if m.links.is_none() && !links.is_empty() {
    disp.preserved.push("links".into());
  }

  disp.push_if(!tags.is_empty(), "tags");
  disp.push_if(*crash_guard, "crash_guard");
  disp.push_if(backup.is_some(), "backup");
  disp.push_if(*stopped, "stopped");
  disp.push_if(monitor.is_some(), "monitor");
  disp.push_if(actions.is_some(), "actions");
  disp.push_if(start_timeout_secs.is_some(), "start_timeout_secs");
  disp.push_if(!log_alerts.is_empty(), "log_alerts");
  if !port_checks.is_empty() {
    match desired {
      Some(d) if d.port_checks.is_empty() => {
        disp.cleared.push("port_checks".into());
      }
      Some(d) if d.port_checks.len() < port_checks.len() => {
        for k in port_checks.keys() {
          if d.port_checks.contains_key(k) {
            disp.preserved.push(format!("port_checks.{k}"));
          } else {
            disp.cleared.push(format!("port_checks.{k}"));
          }
        }
      }
      _ => disp.preserved.push("port_checks".into()),
    }
  }
  disp.push_if(heartbeat.is_some(), "heartbeat");
  disp.push_if(limits.is_some(), "limits");
  disp.push_if(*auto_update, "auto_update");
  disp.push_or_cleared(
    auto_update_policy.is_some(),
    desired.is_some_and(|d| d.auto_update_policy.is_none()),
    "auto_update_policy",
  );
  disp.push_if(
    *auto_update_allow_stateful,
    "auto_update_allow_stateful",
  );
  disp.push_if(*auto_update_backup, "auto_update_backup");
  disp.push_if(!update_ignore.is_empty(), "update_ignore");
  disp.push_or_cleared(
    container.is_some(),
    desired.is_some_and(|d| d.container.is_none()),
    "container",
  );
  disp.push_if(!files.is_empty(), "files");
  disp.push_if(stop_grace_secs.is_some(), "stop_grace_secs");
  disp.push_if(stop_signal.is_some(), "stop_signal");
  disp.push_if(init_cmd.is_some(), "init_cmd");
  disp.push_if(init_timeout_secs.is_some(), "init_timeout_secs");
  disp.push_if(command.is_some(), "command");
  disp.push_if(shm_size.is_some(), "shm_size");
  disp.push_if(!cap_add.is_empty(), "cap_add");
  disp.push_if(!ulimits.is_empty(), "ulimits");
  disp.push_if(init.is_some(), "init");
  disp.push_if(!group_add.is_empty(), "group_add");
  disp.push_if(hostname.is_some(), "hostname");
  disp.push_if(!tmpfs.is_empty(), "tmpfs");
  disp.push_if(timezone.is_some(), "timezone");
  disp.push_or_cleared(
    pull_policy.is_some(),
    desired.is_some_and(|d| d.pull_policy.is_none()),
    "pull_policy",
  );
  disp.push_if(log_max.is_some(), "log_max");
  disp.push_or_cleared(
    !container_limits.is_empty(),
    desired.is_some_and(|d| d.container_limits.is_empty()),
    "container_limits",
  );
  disp.push_if(lan.is_some(), "lan");
  disp.push_if(!extra_hosts.is_empty(), "extra_hosts");
  disp.push_if(*self_refs, "self_refs");
  disp.push_if(!networks.is_empty(), "networks");
  disp.push_or_cleared(
    *compose_env,
    desired.is_some_and(|d| !d.compose_env),
    "compose_env",
  );
  disp.push_if(user.is_some(), "user");
  disp.push_if(*use_egress, "use_egress");
  disp.push_if(!extra_logs.is_empty(), "extra_logs");
  disp.push_if(!wait_for.is_empty(), "wait_for");
  disp.push_if(
    wait_for_timeout_secs.is_some(),
    "wait_for_timeout_secs",
  );
  disp.push_if(restart_schedule.is_some(), "restart_schedule");
  disp.push_if(display_name.is_some(), "display_name");
  disp.push_if(group.is_some(), "group");
  disp.push_if(*hidden, "hidden");
  disp.push_if(primary_domain.is_some(), "primary_domain");

  match &m.routes {
    None if !owned_routes.is_empty() => {
      disp.preserved.push(format!(
        "routes({})",
        owned_routes.keys().cloned().collect::<Vec<_>>().join("、")
      ));
    }
    Some(routes) => {
      for r in routes {
        let host = normalize_host(&r.hostname);
        if let Some(existing_route) = owned_routes.get(&host) {
          collect_preserved_route(
            &host,
            r,
            existing_route,
            &mut disp.preserved,
          );
        }
      }
    }
    None => {}
  }

  disp
}

fn collect_preserved_build(
  m: Option<&UpBuildSpec>,
  b: &BuildSource,
  disp: &mut FieldDisposition,
) {
  let to_inline = m.is_some_and(|o| o.dockerfile_content.is_some());
  let to_file = m.is_some_and(|o| o.dockerfile.is_some());
  let to_tpl = m.is_some_and(|o| {
    o.template.is_some()
      || o.base.is_some()
      || o.install.is_some()
      || o.start.is_some()
  });

  if b.git.is_some() && b.upload.is_none() {
    disp.cleared.push("build.git".into());
  }

  for (in_manifest, will_clear, online, f) in [
    (
      m.is_some_and(|o| o.path.is_some()),
      false,
      b.path.is_some(),
      "build.path",
    ),
    (
      m.is_some_and(|o| o.dockerfile.is_some()),
      to_inline || to_tpl,
      b.dockerfile.is_some(),
      "build.dockerfile",
    ),
    (
      m.is_some_and(|o| o.dockerfile_content.is_some()),
      to_file || to_tpl,
      b.dockerfile_content.is_some(),
      "build.dockerfile_content",
    ),
    (
      m.is_some_and(|o| o.template.is_some()),
      to_inline || to_file,
      b.template.is_some(),
      "build.template",
    ),
    (
      m.is_some_and(|o| o.base.is_some()),
      to_inline || to_file,
      b.base.is_some(),
      "build.base",
    ),
    (
      m.is_some_and(|o| o.install.is_some()),
      to_inline || to_file,
      b.install.is_some(),
      "build.install",
    ),
    (
      m.is_some_and(|o| o.start.is_some()),
      to_inline || to_file,
      b.start.is_some(),
      "build.start",
    ),
    (
      m.is_some_and(|o| o.target.is_some()),
      to_tpl,
      b.target.is_some(),
      "build.target",
    ),
    (
      m.is_some_and(|o| o.push_to.is_some()),
      false,
      b.push_to.is_some(),
      "build.push_to",
    ),
    (
      m.is_some_and(|o| o.build_secrets.is_some()),
      false,
      !b.build_secrets.is_empty(),
      "build.build_secrets",
    ),
  ] {
    disp.push_or_cleared(!in_manifest && online, will_clear, f);
  }
  for key in b.build_args.keys() {
    if m
      .and_then(|o| o.build_args.as_ref())
      .is_none_or(|map| !map.contains_key(key))
    {
      disp.preserved.push(format!("build.build_args.{key}"));
    }
  }
}

fn collect_preserved_route(
  host: &str,
  r: &UpRouteSpec,
  existing: &RouteSpec,
  out: &mut Vec<String>,
) {
  let RouteSpec {
    hostname: _,
    service: _,
    upstream: _,
    port,
    gateway,
    backup_gateway,
    failover_minutes,
    dns_ttl,
    dns,
    sso,
    auth,
    paths,
    caddy,
    caddy_file,
    snippets,
    link,
    tunnel_origin,
    redirect: _,
    rate_limit,
    block_scanners,
    internal,
    core_mesh_only,
    cf_origin_only,
    expires_at: _,
    redirect_status,
    default_path,
    path_redirects,
    deny_paths,
    deny_status,
    headers,
    allow_ips,
    internal_paths,
    allow_methods,
    allow_referers,
    security_headers,
    noindex,
    error_page,
    error_page_404,
    disabled,
    share_keep,
    share_pin_hash,
    share_max_uses,
    upstream_protocol,
    upstream_tls_insecure,
    upstream_backups,
    upstream_retry,
    max_in_flight,
    profile,
    max_body_mb,
    upstream_timeout_secs,
    compress,
    cache_static,
    mask_5xx,
    well_known,
    cors,
    oidc_bearer,
    inject,
    offline,
    offline_page,
    tls_cert,
    tls_key,
  } = existing;

  let mut push_if = |cond: bool, field: &str| {
    if cond {
      out.push(format!("routes.{host}.{field}"));
    }
  };
  push_if(r.port.is_none() && port.is_some(), "port");
  push_if(r.gateway.is_none() && gateway.is_some(), "gateway");
  push_if(
    r.backup_gateway.is_none() && backup_gateway.is_some(),
    "backup_gateway",
  );
  push_if(
    r.failover_minutes.is_none() && failover_minutes.is_some(),
    "failover_minutes",
  );
  push_if(r.dns_ttl.is_none() && dns_ttl.is_some(), "dns_ttl");
  push_if(r.dns.is_none() && !dns.is_auto(), "dns");
  push_if(r.sso.is_none() && sso.is_some(), "sso");
  push_if(r.auth.is_none() && *auth, "auth");
  push_if(!paths.is_empty(), "paths");
  push_if(caddy.is_some(), "caddy");
  push_if(caddy_file.is_some(), "caddy_file");
  push_if(!snippets.is_empty(), "snippets");
  push_if(r.link.is_none() && !link.is_auto(), "link");
  push_if(tunnel_origin.is_some(), "tunnel_origin");
  push_if(
    r.rate_limit.is_none() && rate_limit.is_some(),
    "rate_limit",
  );
  push_if(
    r.block_scanners.is_none() && *block_scanners,
    "block_scanners",
  );
  push_if(r.internal.is_none() && *internal, "internal");
  push_if(*core_mesh_only, "core_mesh_only");
  push_if(
    r.cf_origin_only.is_none() && *cf_origin_only,
    "cf_origin_only",
  );
  push_if(redirect_status.is_some(), "redirect_status");
  push_if(
    r.default_path.is_none() && default_path.is_some(),
    "default_path",
  );
  push_if(!path_redirects.is_empty(), "path_redirects");
  push_if(!deny_paths.is_empty(), "deny_paths");
  push_if(deny_status.is_some(), "deny_status");
  push_if(!headers.is_empty(), "headers");
  push_if(!allow_ips.is_empty(), "allow_ips");
  push_if(!internal_paths.is_empty(), "internal_paths");
  push_if(!allow_methods.is_empty(), "allow_methods");
  push_if(!allow_referers.is_empty(), "allow_referers");
  push_if(
    r.security_headers.is_none() && *security_headers,
    "security_headers",
  );
  push_if(r.noindex.is_none() && *noindex, "noindex");
  push_if(error_page.is_some(), "error_page");
  push_if(error_page_404.is_some(), "error_page_404");
  push_if(r.disabled.is_none() && *disabled, "disabled");
  push_if(*share_keep, "share_keep");
  push_if(share_pin_hash.is_some(), "share_pin_hash");
  push_if(share_max_uses.is_some(), "share_max_uses");
  push_if(upstream_protocol.is_some(), "upstream_protocol");
  push_if(*upstream_tls_insecure, "upstream_tls_insecure");
  push_if(!upstream_backups.is_empty(), "upstream_backups");
  push_if(upstream_retry.is_some(), "upstream_retry");
  push_if(max_in_flight.is_some(), "max_in_flight");
  push_if(r.profile.is_none() && profile.is_some(), "profile");
  push_if(max_body_mb.is_some(), "max_body_mb");
  push_if(upstream_timeout_secs.is_some(), "upstream_timeout_secs");
  push_if(r.compress.is_none() && *compress, "compress");
  push_if(r.cache_static.is_none() && *cache_static, "cache_static");
  push_if(r.mask_5xx.is_none() && *mask_5xx, "mask_5xx");
  push_if(!well_known.is_empty(), "well_known");
  push_if(cors.is_some(), "cors");
  push_if(oidc_bearer.is_some(), "oidc_bearer");
  push_if(inject.is_some(), "inject");
  push_if(*offline, "offline");
  push_if(offline_page.is_some(), "offline_page");
  push_if(tls_cert.is_some(), "tls_cert");
  push_if(tls_key.is_some(), "tls_key");
}

/// 判断已有路由是否属于本服务的普通路由（排除控制面核心路由、外部上游、跳转、临时分享和已下线页）。
pub(crate) fn is_owned_normal_route(
  service: &str,
  r: &RouteView,
) -> bool {
  !r.core
    && r.spec.service == service
    && r.spec.upstream.is_none()
    && r.spec.redirect.is_none()
    && r.spec.expires_at.is_none()
    && !r.spec.offline
}

/// 描述占用某域名的非本服务普通路由当前归属，用于 Conflict 报错。
pub(crate) fn describe_route_owner(
  service: &str,
  r: &RouteView,
) -> String {
  if r.core {
    "Wharf 控制面核心路由".into()
  } else if r.spec.offline {
    "已下线页路由".into()
  } else if let Some(target) = &r.spec.redirect {
    format!("跳转路由（目标 {target}）")
  } else if let Some(upstream) = &r.spec.upstream {
    format!("外部上游路由（{upstream}）")
  } else if r.spec.expires_at.is_some() {
    if r.spec.service == service {
      format!("本服务 {service} 的临时分享路由")
    } else if !r.spec.service.is_empty() {
      format!("服务 {} 的临时分享路由", r.spec.service)
    } else {
      "临时分享路由".into()
    }
  } else if !r.spec.service.is_empty() && r.spec.service != service {
    format!("服务 {} 的路由", r.spec.service)
  } else {
    "其他用途路由".into()
  }
}

pub(crate) fn service_route_map<'a>(
  service: &str,
  all_routes: &'a [RouteView],
) -> BTreeMap<String, &'a RouteSpec> {
  all_routes
    .iter()
    .filter(|r| is_owned_normal_route(service, r))
    .map(|r| (normalize_host(&r.spec.hostname), &r.spec))
    .collect()
}

pub(crate) fn merge_build(
  old: Option<&BuildSource>,
  over: Option<&UpBuildSpec>,
) -> BuildSource {
  let mut b = BuildSource {
    upload: None,
    git: None,
    ..old.cloned().unwrap_or_default()
  };
  let Some(o) = over else {
    return b;
  };
  if let Some(p) = &o.path
    && let Ok(norm) = normalize_build_path(p)
  {
    let old_path = old.and_then(|s| s.path.as_deref());
    let old_norm =
      old_path.and_then(|s| normalize_build_path(s).ok());
    b.path = if old_path == Some(p.as_str())
      || old_norm.as_ref() == Some(&norm)
    {
      old.and_then(|s| s.path.clone())
    } else {
      norm
    };
  }
  let template_opts = o.template.is_some()
    || o.base.is_some()
    || o.install.is_some()
    || o.start.is_some();
  if let Some(content) = &o.dockerfile_content {
    b.dockerfile_content = Some(content.clone());
    b.dockerfile = None;
    b.template = None;
    b.base = None;
    b.install = None;
    b.start = None;
  } else {
    if let Some(df) = &o.dockerfile {
      let norm = normalize_build_path(df).ok().flatten();
      let old_df = old.and_then(|s| s.dockerfile.as_deref());
      let old_norm =
        old_df.and_then(|s| normalize_build_path(s).ok().flatten());
      b.dockerfile = if old_df == Some(df.as_str())
        || (old_norm.is_some() && old_norm == norm)
      {
        old.and_then(|s| s.dockerfile.clone())
      } else {
        norm.or_else(|| Some(df.clone()))
      };
      b.dockerfile_content = None;
      b.template = None;
      b.base = None;
      b.install = None;
      b.start = None;
    }
    if template_opts {
      b.dockerfile = None;
      b.dockerfile_content = None;
      b.target = None;
    }
    match o.template.as_deref() {
      Some("auto") => b.template = None,
      Some(t) => b.template = Some(t.to_string()),
      None => {}
    }
    if let Some(v) = &o.base {
      b.base = Some(v.clone());
    }
    if let Some(v) = &o.install {
      b.install = Some(v.clone());
    }
    if let Some(v) = &o.start {
      b.start = Some(v.clone());
    }
  }
  if let Some(v) = &o.target {
    b.target = Some(v.trim().to_string());
  }
  if let Some(v) = &o.push_to {
    b.push_to = Some(v.trim().to_string());
  }
  if let Some(args) = &o.build_args {
    for (k, v) in args {
      b.build_args.insert(k.clone(), v.clone());
    }
  }
  if let Some(secrets) = &o.build_secrets {
    b.build_secrets = secrets.clone();
  }
  b
}

pub(crate) fn merge_route(
  old: Option<&RouteSpec>,
  service: &str,
  host: &str,
  r: &UpRouteSpec,
) -> RouteSpec {
  let mut spec = old.cloned().unwrap_or_else(|| RouteSpec {
    hostname: host.to_string(),
    service: service.to_string(),
    ..Default::default()
  });
  spec.hostname = host.to_string();
  spec.service = service.to_string();
  spec.upstream = None;
  spec.redirect = None;
  if let Some(v) = &r.port {
    spec.port = Some(v.clone());
  }
  if let Some(v) = &r.gateway {
    spec.gateway = Some(v.clone());
  }
  if let Some(v) = &r.backup_gateway {
    spec.backup_gateway = Some(v.clone());
  }
  if let Some(v) = r.failover_minutes {
    spec.failover_minutes = Some(v);
  }
  if let Some(v) = r.dns_ttl {
    spec.dns_ttl = Some(v);
  }
  if let Some(v) = r.dns {
    spec.dns = v;
  }
  if let Some(v) = r.link {
    spec.link = v;
  }
  if let Some(v) = r.auth {
    spec.auth = v;
  }
  if let Some(v) = r.internal {
    spec.internal = v;
  }
  if let Some(v) = r.rate_limit {
    spec.rate_limit = Some(v);
  }
  if let Some(v) = r.block_scanners {
    spec.block_scanners = v;
  }
  if let Some(v) = r.cf_origin_only {
    spec.cf_origin_only = v;
  }
  if let Some(v) = r.disabled {
    spec.disabled = v;
  }
  if let Some(v) = r.security_headers {
    spec.security_headers = v;
  }
  if let Some(v) = r.noindex {
    spec.noindex = v;
  }
  if let Some(v) = r.compress {
    spec.compress = v;
  }
  if let Some(v) = r.cache_static {
    spec.cache_static = v;
  }
  if let Some(v) = r.mask_5xx {
    spec.mask_5xx = v;
  }
  if let Some(v) = r.profile {
    spec.profile = Some(v);
  }
  if let Some(v) = &r.default_path {
    spec.default_path = Some(v.clone());
  }
  if let Some(v) = &r.sso {
    spec.sso = Some(v.clone());
  }
  spec
}

pub(crate) fn empty_service_spec(
  server: String,
  source: Source,
) -> ServiceSpec {
  ServiceSpec {
    server,
    source,
    ports: Vec::new(),
    env: BTreeMap::new(),
    volumes: Vec::new(),
    backup: None,
    stopped: false,
    actions: None,
    monitor: None,
    start_timeout_secs: None,
    log_alerts: Vec::new(),
    port_checks: BTreeMap::new(),
    heartbeat: None,
    limits: None,
    auto_update: false,
    auto_update_policy: None,
    auto_update_allow_stateful: false,
    auto_update_backup: false,
    update_ignore: Vec::new(),
    container: None,
    files: Vec::new(),
    stop_grace_secs: None,
    stop_signal: None,
    init_cmd: None,
    init_timeout_secs: None,
    tags: BTreeSet::new(),
    crash_guard: false,
    lan: None,
    extra_hosts: BTreeMap::new(),
    self_refs: false,
    compose_env: false,
    user: None,
    use_egress: false,
    networks: BTreeMap::new(),
    command: None,
    shm_size: None,
    cap_add: Vec::new(),
    ulimits: BTreeMap::new(),
    init: None,
    group_add: Vec::new(),
    hostname: None,
    tmpfs: BTreeMap::new(),
    timezone: None,
    pull_policy: None,
    log_max: None,
    container_limits: BTreeMap::new(),
    extra_logs: Vec::new(),
    wait_for: BTreeMap::new(),
    wait_for_timeout_secs: None,
    restart_schedule: None,
    display_name: None,
    group: None,
    hidden: false,
    primary_domain: None,
    links: BTreeMap::new(),
  }
}
