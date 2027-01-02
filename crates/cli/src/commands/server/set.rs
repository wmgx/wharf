use super::super::list_edits;
use super::super::output::out;
use super::super::output::pretty;
use super::super::run::changes;
use super::super::service::parse_kv;
use super::parse_egress;
use super::set_private_network;
use crate::ServerCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::json;
use wharf_api_types::ApiError;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::NetworkMode;
use wharf_api_types::spec::Region;
use wharf_api_types::spec::ServerSettings;
use wharf_api_types::view::ServerView;

pub(super) async fn set(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Set {
    name,
    task_limits,
    region,
    public_ip,
    mirror,
    rm_mirror,
    clear_mirrors,
    mirrors_only,
    private_ip,
    network,
    mode,
    lan_ip,
    rm_lan_ip,
    clear_lan_ips,
    build_env,
    rm_build_env,
    clear_build_env,
    git_proxy,
    pull_proxy,
    egress,
    via,
    strict,
    egress_group,
    rm_egress_group,
    tailscale_route,
    clear_tailscale_routes,
    github_mirror,
    shell_user,
    host_terminal,
    host_exec,
    host_docker,
    host_system,
    traffic_quota_gb,
    traffic_reset_day,
    renew_at,
    agent_memory,
    unset_public_ip,
    unset_private_ip,
    unset_git_proxy,
    unset_pull_proxy,
    unset_via,
    unset_github_mirror,
    unset_renew_at,
    unset_traffic_quota,
    unset_traffic_reset_day,
    unset_agent_memory,
    bg_bwlimit,
    unset_bg_bwlimit,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let current: ServerView =
    c.get(&format!("/api/servers/{}", seg(&name))).await?;
  let mut settings: ServerSettings = current.settings;
  let task_limits = task_limits.edits();
  if !(task_limits.has_edits()
    || !mirror.is_empty()
    || !rm_mirror.is_empty()
    || clear_mirrors
    || !lan_ip.is_empty()
    || !rm_lan_ip.is_empty()
    || clear_lan_ips
    || !build_env.is_empty()
    || !rm_build_env.is_empty()
    || clear_build_env
    || region.is_some()
    || public_ip.is_some()
    || mirrors_only.is_some()
    || private_ip.is_some()
    || network.is_some()
    || mode.is_some()
    || git_proxy.is_some()
    || pull_proxy.is_some()
    || egress.is_some()
    || via.is_some()
    || strict.is_some()
    || !egress_group.is_empty()
    || !rm_egress_group.is_empty()
    || !tailscale_route.is_empty()
    || clear_tailscale_routes
    || github_mirror.is_some()
    || shell_user.is_some()
    || host_terminal.is_some()
    || host_exec.is_some()
    || host_docker.is_some()
    || host_system.is_some()
    || traffic_quota_gb.is_some()
    || traffic_reset_day.is_some()
    || renew_at.is_some()
    || agent_memory.is_some()
    || bg_bwlimit.is_some()
    || unset_bg_bwlimit
    || unset_public_ip
    || unset_private_ip
    || unset_git_proxy
    || unset_pull_proxy
    || unset_via
    || unset_github_mirror
    || unset_renew_at
    || unset_traffic_quota
    || unset_traffic_reset_day
    || unset_agent_memory)
  {
    apply.check_read_only()?;
    out(j, &json!({"server": name, "settings": settings}), pretty);
    return Ok(());
  }
  if task_limits.has_edits() {
    settings.task_limits = task_limits.apply(settings.task_limits)?;
  }
  if unset_public_ip {
    settings.public_ip = None;
  }
  if unset_private_ip {
    settings.private_addr = None;
  }
  if unset_git_proxy {
    settings.git_proxy = None;
  }
  if unset_pull_proxy {
    settings.pull_proxy = None;
  }
  if unset_via {
    settings.via = None;
    settings.egress_strict = false;
  }
  if unset_github_mirror {
    settings.github_mirror = None;
  }
  if unset_renew_at {
    settings.renew_at = None;
  }
  if unset_traffic_quota {
    settings.traffic_quota_gb = None;
  }
  if unset_traffic_reset_day {
    settings.traffic_reset_day = None;
  }
  if unset_agent_memory {
    settings.agent_memory = None;
  }

  if unset_bg_bwlimit {
    settings.bg_bwlimit = None;
  }
  if let Some(limit) = bg_bwlimit {
    let limit = limit.trim();
    settings.bg_bwlimit =
      if limit.is_empty() || limit.eq_ignore_ascii_case("none") {
        None
      } else {
        Some(limit.to_string())
      };
  }
  if let Some(value) = agent_memory {
    settings.agent_memory = Some(value);
  }
  if let Some(region) = region {
    settings.region = Some(if region == "cn" {
      Region::Cn
    } else {
      Region::Overseas
    });
  }
  if let Some(ip) = public_ip {
    settings.public_ip =
      (!ip.trim().is_empty()).then(|| ip.trim().to_string());
  }
  if clear_mirrors {
    settings.registry_mirrors.clear();
  }
  for key in rm_mirror {
    if settings.registry_mirrors.remove(key.trim()).is_none() {
      return Err(
        ApiError::invalid(format!("镜像源 {key} 不存在")).into(),
      );
    }
  }
  for m in mirror {
    let (registry, list) = m.split_once('=').ok_or_else(|| {
      ApiError::invalid(format!(
        "--mirror {m} 格式不对，应为 docker.io=镜像源1,镜像源2"
      ))
    })?;
    let list: Vec<String> = list
      .split(',')
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_string)
      .collect();
    if list.is_empty() {
      settings.registry_mirrors.remove(registry.trim());
    } else {
      settings
        .registry_mirrors
        .insert(registry.trim().to_string(), list);
    }
  }
  if let Some(only) = mirrors_only {
    settings.mirrors_only = only;
  }
  if clear_lan_ips {
    settings.lan_addrs.clear();
  }
  for ip in rm_lan_ip {
    list_edits::remove_named(
      &mut settings.lan_addrs,
      ip.trim(),
      "局域网地址",
      String::as_str,
    )?;
  }
  for ip in lan_ip {
    let ip = ip.trim().to_string();
    if !settings.lan_addrs.contains(&ip) {
      settings.lan_addrs.push(ip);
    }
  }
  if clear_build_env {
    settings.build_env.clear();
  }
  if let Some(q) = traffic_quota_gb {
    settings.traffic_quota_gb = (q > 0).then_some(q);
  }
  if let Some(d) = traffic_reset_day {
    settings.traffic_reset_day = (d > 0).then_some(d);
  }
  if let Some(v) = renew_at {
    settings.renew_at =
      (!v.trim().is_empty()).then(|| v.trim().to_string());
  }
  if let Some(p) = git_proxy {
    let p = p.trim();
    if !p.is_empty() && !p.starts_with("http://") {
      return Err(
        ApiError::invalid(format!(
          "--git-proxy {p} 要以 http:// 开头"
        ))
        .into(),
      );
    }
    settings.git_proxy = (!p.is_empty()).then(|| p.to_string());
  }
  if let Some(p) = pull_proxy {
    let p = p.trim();
    if !p.is_empty() && !p.starts_with("http://") {
      return Err(
        ApiError::invalid(format!(
          "--pull-proxy {p} 要以 http:// 开头"
        ))
        .into(),
      );
    }
    settings.pull_proxy = (!p.is_empty()).then(|| p.to_string());
  }
  if let Some(e) = egress {
    settings.egress = parse_egress(&e)?;
  }
  if let Some(v) = via {
    let v = v.trim();
    settings.via = (!v.is_empty()).then(|| v.to_string());
    if settings.via.is_none() {
      settings.egress_strict = false;
    }
  }
  if let Some(strict) = strict {
    settings.egress_strict = strict;
  }
  if !egress_group.is_empty() || !rm_egress_group.is_empty() {
    let e = settings.egress.get_or_insert_with(Default::default);
    for group in rm_egress_group {
      e.groups.remove(&group);
    }
    for group in egress_group {
      let (name, domains) =
        group.split_once('=').ok_or_else(|| {
          ApiError::invalid("出口分组格式为 名称=域名,域名")
        })?;
      e.groups.insert(
        name.trim().into(),
        domains
          .split(',')
          .map(str::trim)
          .map(str::to_owned)
          .collect(),
      );
    }
    e.validate().map_err(ApiError::invalid)?;
  }
  if clear_tailscale_routes || !tailscale_route.is_empty() {
    settings.tailscale_routes = Some(tailscale_route);
  }
  if let Some(m) = github_mirror {
    let m = m.trim().trim_end_matches('/');
    if !m.is_empty() && !m.starts_with("https://") {
      return Err(
        ApiError::invalid(format!(
          "--github-mirror {m} 要以 https:// 开头"
        ))
        .into(),
      );
    }
    settings.github_mirror = (!m.is_empty()).then(|| m.to_string());
  }
  for key in rm_build_env {
    if settings.build_env.remove(key.trim()).is_none() {
      return Err(
        ApiError::invalid(format!("构建参数 {key} 不存在")).into(),
      );
    }
  }
  for e in &build_env {
    let (k, v) = parse_kv(e, "--build-env")?;
    if v.is_empty() {
      settings.build_env.remove(&k);
    } else {
      settings.build_env.insert(k, v);
    }
  }
  set_private_network(
    &mut settings,
    private_ip.as_deref(),
    network.as_deref(),
  )?;
  if let Some(mode) = mode {
    settings.network_mode = match mode.as_str() {
      "tailscale" => Some(NetworkMode::Tailscale),
      "lan" => Some(NetworkMode::Lan),
      "public" => Some(NetworkMode::Public),
      _ => None,
    };
  }
  if let Some(user) = shell_user {
    settings.shell_user = (!user.is_empty()).then_some(user);
  }
  if let Some(enabled) = host_terminal {
    settings.host_terminal = enabled;
  }
  if let Some(enabled) = host_exec {
    settings.host_exec = enabled;
  }
  if let Some(enabled) = host_docker {
    settings.host_docker = enabled;
  }
  if let Some(enabled) = host_system {
    settings.host_system = enabled;
  }
  changes(c, vec![Change::UpdateServer { name, settings }], apply, j)
    .await
}
