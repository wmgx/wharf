//! 统计 `wharf.toml` 未写出因而保持线上现值的字段名（绝不输出密钥或环境变量值）。

use std::collections::BTreeMap;

use wharf_api_types::{
  normalize_host,
  spec::{BuildSource, RouteSpec, ServiceSpec, Source},
};

use super::manifest::{UpBuildSpec, UpRouteSpec, WharfManifest};

/// 列出线上存在非默认值、但 `wharf.toml` 未写出因而保持现值的字段名。
pub(crate) fn collect_preserved_fields(
  m: &WharfManifest,
  existing: &ServiceSpec,
  owned_routes: &BTreeMap<String, &RouteSpec>,
) -> Vec<String> {
  let mut out = Vec::new();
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
  } = existing;

  if m.server.is_none() {
    out.push("server".into());
  }
  if let Source::Build(b) = source {
    collect_preserved_build(m.build.as_ref(), b, &mut out);
  }
  if m.ports.is_none() && !ports.is_empty() {
    out.push("ports".into());
  }
  for key in env.keys() {
    if m.env.as_ref().is_none_or(|map| !map.contains_key(key)) {
      out.push(format!("env.{key}"));
    }
  }
  if m.volumes.is_none() && !volumes.is_empty() {
    out.push("volumes".into());
  }

  let mut push_if = |cond: bool, label: &str| {
    if cond {
      out.push(label.into());
    }
  };
  push_if(!tags.is_empty(), "tags");
  push_if(*crash_guard, "crash_guard");
  push_if(backup.is_some(), "backup");
  push_if(*stopped, "stopped");
  push_if(monitor.is_some(), "monitor");
  push_if(actions.is_some(), "actions");
  push_if(start_timeout_secs.is_some(), "start_timeout_secs");
  push_if(!log_alerts.is_empty(), "log_alerts");
  push_if(!port_checks.is_empty(), "port_checks");
  push_if(heartbeat.is_some(), "heartbeat");
  push_if(limits.is_some(), "limits");
  push_if(*auto_update, "auto_update");
  push_if(auto_update_policy.is_some(), "auto_update_policy");
  push_if(*auto_update_allow_stateful, "auto_update_allow_stateful");
  push_if(*auto_update_backup, "auto_update_backup");
  push_if(!update_ignore.is_empty(), "update_ignore");
  push_if(container.is_some(), "container");
  push_if(!files.is_empty(), "files");
  push_if(stop_grace_secs.is_some(), "stop_grace_secs");
  push_if(stop_signal.is_some(), "stop_signal");
  push_if(init_cmd.is_some(), "init_cmd");
  push_if(init_timeout_secs.is_some(), "init_timeout_secs");
  push_if(command.is_some(), "command");
  push_if(shm_size.is_some(), "shm_size");
  push_if(!cap_add.is_empty(), "cap_add");
  push_if(!ulimits.is_empty(), "ulimits");
  push_if(init.is_some(), "init");
  push_if(!group_add.is_empty(), "group_add");
  push_if(hostname.is_some(), "hostname");
  push_if(!tmpfs.is_empty(), "tmpfs");
  push_if(timezone.is_some(), "timezone");
  push_if(pull_policy.is_some(), "pull_policy");
  push_if(log_max.is_some(), "log_max");
  push_if(!container_limits.is_empty(), "container_limits");
  push_if(lan.is_some(), "lan");
  push_if(!extra_hosts.is_empty(), "extra_hosts");
  push_if(*self_refs, "self_refs");
  push_if(!networks.is_empty(), "networks");
  push_if(*compose_env, "compose_env");
  push_if(user.is_some(), "user");
  push_if(*use_egress, "use_egress");
  push_if(!extra_logs.is_empty(), "extra_logs");
  push_if(!wait_for.is_empty(), "wait_for");
  push_if(wait_for_timeout_secs.is_some(), "wait_for_timeout_secs");
  push_if(restart_schedule.is_some(), "restart_schedule");
  push_if(display_name.is_some(), "display_name");
  push_if(group.is_some(), "group");
  push_if(*hidden, "hidden");
  push_if(primary_domain.is_some(), "primary_domain");

  match &m.routes {
    None if !owned_routes.is_empty() => {
      out.push(format!(
        "routes({})",
        owned_routes.keys().cloned().collect::<Vec<_>>().join("、")
      ));
    }
    Some(routes) => {
      for r in routes {
        let host = normalize_host(&r.hostname);
        if let Some(existing_route) = owned_routes.get(&host) {
          collect_preserved_route(&host, r, existing_route, &mut out);
        }
      }
    }
    None => {}
  }

  out
}

fn collect_preserved_build(
  m: Option<&UpBuildSpec>,
  b: &BuildSource,
  out: &mut Vec<String>,
) {
  let to_inline = m.is_some_and(|o| o.dockerfile_content.is_some());
  let to_file = m.is_some_and(|o| o.dockerfile.is_some());
  let to_tpl = m.is_some_and(|o| {
    o.template.is_some()
      || o.base.is_some()
      || o.install.is_some()
      || o.start.is_some()
  });

  let mut push =
    |in_manifest: bool, cleared: bool, online: bool, f: &str| {
      if !in_manifest && !cleared && online {
        out.push(format!("build.{f}"));
      }
    };
  push(
    m.is_some_and(|o| o.path.is_some()),
    false,
    b.path.is_some(),
    "path",
  );
  push(
    m.is_some_and(|o| o.dockerfile.is_some()),
    to_inline || to_tpl,
    b.dockerfile.is_some(),
    "dockerfile",
  );
  push(
    m.is_some_and(|o| o.dockerfile_content.is_some()),
    to_file || to_tpl,
    b.dockerfile_content.is_some(),
    "dockerfile_content",
  );
  push(
    m.is_some_and(|o| o.template.is_some()),
    to_inline || to_file,
    b.template.is_some(),
    "template",
  );
  push(
    m.is_some_and(|o| o.base.is_some()),
    to_inline || to_file,
    b.base.is_some(),
    "base",
  );
  push(
    m.is_some_and(|o| o.install.is_some()),
    to_inline || to_file,
    b.install.is_some(),
    "install",
  );
  push(
    m.is_some_and(|o| o.start.is_some()),
    to_inline || to_file,
    b.start.is_some(),
    "start",
  );
  push(
    m.is_some_and(|o| o.target.is_some()),
    to_tpl,
    b.target.is_some(),
    "target",
  );
  push(
    m.is_some_and(|o| o.push_to.is_some()),
    false,
    b.push_to.is_some(),
    "push_to",
  );
  push(
    m.is_some_and(|o| o.build_args.is_some()),
    false,
    !b.build_args.is_empty(),
    "build_args",
  );
  push(
    m.is_some_and(|o| o.build_secrets.is_some()),
    false,
    !b.build_secrets.is_empty(),
    "build_secrets",
  );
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
  push_if(*offline, "offline");
  push_if(offline_page.is_some(), "offline_page");
  push_if(tls_cert.is_some(), "tls_cert");
  push_if(tls_key.is_some(), "tls_key");
}
