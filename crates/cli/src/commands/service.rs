use super::diff;
use super::output::out;
use super::output::pretty;
use super::plan_apply::plan_batch;
use super::service_link;
use crate::ApplyFlags;
use crate::ServiceCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use serde_json::Value;
use std::collections::BTreeMap;
use wharf_api_types::ApiError;
use wharf_api_types::plan::ServiceAction;
use wharf_api_types::spec::PortSpec;
use wharf_api_types::spec::ServiceSpec;
use wharf_api_types::spec::Source;
use wharf_api_types::spec::VolumeSpec;
use wharf_api_types::spec::image_repo;
use wharf_api_types::view::DeploymentView;
use wharf_api_types::view::ServerView;

mod config;
mod deploy;
mod inspect;
mod lifecycle;
mod misc;

// SERVICES

fn set_network_options(
  spec: &mut ServiceSpec,
  ops: &crate::DeployOps,
) -> CliResult<()> {
  if ops.compose_env || ops.no_compose_env {
    spec.compose_env = ops.compose_env;
  }
  if ops.self_refs || ops.no_self_refs {
    spec.self_refs = ops.self_refs;
  }
  if ops.inherit_lan {
    spec.lan = None;
  } else if ops.lan || ops.no_lan {
    spec.lan = Some(ops.lan);
  }
  for name in &ops.rm_network {
    spec.networks.remove(name);
  }
  for network in &ops.add_network {
    let (name, internal) = match network.split_once('=') {
      None => (network.as_str(), false),
      Some((name, "internal")) => (name, true),
      Some(_) => {
        return Err(
          ApiError::invalid("网络写成 NAME 或 NAME=internal").into(),
        );
      }
    };
    wharf_api_types::validate_name("网络", name)?;
    spec.networks.insert(
      name.into(),
      wharf_api_types::spec::NetworkAttachment { internal },
    );
  }
  for name in &ops.rm_extra_host {
    spec.extra_hosts.remove(&name.to_ascii_lowercase());
  }
  let mut added = BTreeMap::new();
  for mapping in &ops.add_extra_host {
    let error = || {
      ApiError::invalid("主机映射格式不对或名称重复")
        .with_hint("用 NAME=IP，每个名称只留一条映射")
    };
    let (name, ip) = mapping.split_once('=').ok_or_else(error)?;
    if added
      .insert(
        name.to_ascii_lowercase(),
        ip.parse().map_err(|_| error())?,
      )
      .is_some()
    {
      return Err(error().into());
    }
  }
  spec.extra_hosts.extend(added);
  Ok(())
}

pub(super) fn parse_kv(
  s: &str,
  what: &str,
) -> CliResult<(String, String)> {
  s.split_once('=')
    .map(|(k, v)| (k.trim().to_string(), v.to_string()))
    .filter(|(k, _)| !k.is_empty())
    .ok_or_else(|| {
      ApiError::invalid(format!("{what} {s} 格式不对，应为 名字=值"))
        .into()
    })
}

pub(super) fn parse_port(s: &str) -> CliResult<PortSpec> {
  let (name, value) = parse_kv(s, "--port")?;
  let bad = || {
    ApiError::invalid(format!(
      "--port {s} 格式不对，应为 http=80、http=80:20080，compose 来源写 http=:41773、UDP 写 game=27015/udp"
    ))
  };
  let (value, protocol) =
    value.rsplit_once('/').unwrap_or((&value, "tcp"));
  let udp = protocol.eq_ignore_ascii_case("udp");
  if !udp && !protocol.eq_ignore_ascii_case("tcp") {
    return Err(bad().into());
  }
  let (port, host) = match value.split_once(':') {
    Some((p, h)) => (p, Some(h)),
    None => (value, None),
  };
  // compose 来源只有宿主机端口，写成 `http=:41773`。
  let container = match port.trim() {
    "" => None,
    p => Some(p.parse().map_err(|_| bad())?),
  };
  Ok(PortSpec {
    udp,
    name,
    container,
    host: host
      .map(|h| h.trim().parse())
      .transpose()
      .map_err(|_| bad())?,
  })
}

pub(crate) fn reconcile_source_switch(
  spec: &mut ServiceSpec,
  source: Source,
  refresh_compose_ports: bool,
) {
  let was_compose = matches!(spec.source, Source::Compose { .. });
  let is_compose = matches!(source, Source::Compose { .. });
  if is_compose && !was_compose {
    spec.volumes.clear();
    spec.stop_grace_secs = None;
    spec.stop_signal = None;
    spec.command = None;
    spec.shm_size = None;
    spec.cap_add.clear();
    spec.ulimits.clear();
    spec.group_add.clear();
    spec.init = None;
    spec.hostname = None;
    spec.tmpfs.clear();
    spec.timezone = None;
    spec.log_max = None;
  }
  if matches!(source, Source::Build(_)) {
    spec.pull_policy = None;
  }
  if was_compose && !is_compose {
    spec.container_limits.clear();
    spec.container = None;
    spec.ports.clear();
  }
  if is_compose && (!was_compose || refresh_compose_ports) {
    spec.ports.clear();
  }
  spec.source = source;
}

pub(super) async fn service(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    ServiceCmd::Link(args) => service_link::run(c, args, j).await,
    ServiceCmd::Probe(args) => {
      crate::probe::service(c, args, j).await
    }
    ServiceCmd::Origin { name } => {
      let value: Value = c
        .get(&format!("/api/services/{}/origin", seg(&name)))
        .await?;
      out(j, &value, pretty);
      Ok(())
    }
    cmd @ ServiceCmd::LogAlert { .. } => {
      misc::log_alert(c, cmd, j).await
    }
    ServiceCmd::PortCheck(args) => {
      crate::service_checks::port(c, args, j).await
    }
    ServiceCmd::Heartbeat(args) => {
      crate::service_checks::heartbeat(c, args, j).await
    }
    cmd @ ServiceCmd::UnmanagedIgnore { .. } => {
      misc::unmanaged_ignore(c, cmd, j).await
    }
    cmd @ ServiceCmd::UnmanagedRemove { .. } => {
      misc::unmanaged_remove(c, cmd, j).await
    }
    cmd @ ServiceCmd::List(_) => inspect::list(c, cmd, j).await,
    ServiceCmd::Note { name, args } => {
      crate::note::run(c, "service", &name, args, j).await
    }
    cmd @ ServiceCmd::Show { .. } => inspect::show(c, cmd, j).await,
    ServiceCmd::Shell { name, container } => {
      crate::shell_tty::service(c, &name, container.as_deref(), j)
        .await
    }
    ServiceCmd::Exec {
      name,
      container,
      args,
      command,
    } => {
      crate::exec_command::run(
        c, &name, true, container, args, command, j,
      )
      .await
    }
    cmd @ ServiceCmd::Inspect { .. } => {
      Box::pin(inspect::inspect(c, cmd, j)).await
    }
    cmd @ ServiceCmd::Debug { .. } => inspect::debug(c, cmd, j).await,
    cmd @ ServiceCmd::Set { .. } => {
      Box::pin(config::set(c, cmd, j)).await
    }
    ServiceCmd::Rename { source, target } => {
      plan_batch(
        c,
        ServiceAction::Rename { source, target },
        ApplyFlags::default(),
        j,
      )
      .await
    }
    cmd @ ServiceCmd::Clone { .. } => {
      misc::clone_service(c, cmd, j).await
    }
    cmd @ ServiceCmd::ExportCompose { .. } => {
      inspect::export_compose(c, cmd, j).await
    }
    cmd @ ServiceCmd::Render { .. } => {
      inspect::render(c, cmd, j).await
    }
    cmd @ ServiceCmd::Logs { follow: true, .. } => {
      inspect::logs_follow(c, cmd, j).await
    }
    cmd @ ServiceCmd::Discover { .. } => {
      inspect::discover(c, cmd, j).await
    }
    cmd @ ServiceCmd::Import { .. } => {
      Box::pin(lifecycle::import(c, cmd, j)).await
    }
    ServiceCmd::Stop {
      tag: Some(tag),
      apply,
      ..
    } => plan_batch(c, ServiceAction::Stop { tag }, apply, j).await,
    ServiceCmd::Update {
      tag: Some(tag),
      apply,
      ..
    } => plan_batch(c, ServiceAction::Update { tag }, apply, j).await,
    ServiceCmd::Restart { tag: Some(tag), .. } => {
      plan_batch(
        c,
        ServiceAction::Restart { tag },
        ApplyFlags::default(),
        j,
      )
      .await
    }
    cmd @ ServiceCmd::Update { .. } => misc::update(c, cmd, j).await,
    cmd @ ServiceCmd::Retag { .. } => misc::retag(c, cmd, j).await,
    cmd @ ServiceCmd::AutoUpdate { .. } => {
      lifecycle::auto_update(c, cmd, j).await
    }
    ServiceCmd::AutoUpdateRun => {
      lifecycle::auto_update_run(c, j).await
    }
    cmd @ ServiceCmd::Rollback { .. } => {
      lifecycle::rollback(c, cmd, j).await
    }
    cmd @ ServiceCmd::Timeline { .. } => {
      inspect::timeline(c, cmd, j).await
    }
    cmd @ ServiceCmd::Logs { follow: false, .. } => {
      Box::pin(inspect::logs_fetch(c, cmd, j)).await
    }
    cmd @ ServiceCmd::RestartSchedule { .. } => {
      Box::pin(lifecycle::restart_schedule(c, cmd, j)).await
    }
    ServiceCmd::Env(args) => crate::env_sync::run(c, args, j).await,
    ServiceCmd::Files { cmd: Some(cmd), .. } => {
      crate::files::run(c, cmd, j).await
    }
    ServiceCmd::Files { name, path, .. } => {
      let name = name.ok_or_else(|| {
        ApiError::invalid("请指定服务名")
          .suggest("wharf service files --help")
      })?;
      crate::files::list(c, &name, path.as_deref().unwrap_or(""), j)
        .await
    }
    ServiceCmd::Download {
      name,
      path,
      output,
      force,
    } => {
      crate::files::download(c, &name, &path, output, force, j).await
    }
    ServiceCmd::Upload { name, local, path } => {
      crate::files::upload(c, &name, &local, &path, j).await
    }
    cmd @ ServiceCmd::Sessions { .. } => {
      lifecycle::sessions(c, cmd, j).await
    }
    cmd @ ServiceCmd::Repair { .. } => {
      lifecycle::repair(c, cmd, j).await
    }
    cmd @ ServiceCmd::CrashGuard { .. } => {
      misc::crash_guard(c, cmd, j).await
    }
    cmd @ (ServiceCmd::Stop { .. } | ServiceCmd::Start { .. }) => {
      lifecycle::stop_start(c, cmd, j).await
    }
    cmd @ ServiceCmd::Restart { .. } => {
      lifecycle::restart(c, cmd, j).await
    }
    cmd @ ServiceCmd::History { .. } => {
      inspect::history(c, cmd, j).await
    }
    cmd @ ServiceCmd::Deploy { .. } => {
      Box::pin(deploy::deploy(c, cmd, j)).await
    }
    cmd @ ServiceCmd::AdoptData { .. } => {
      lifecycle::adopt_data(c, cmd, j).await
    }
    cmd @ ServiceCmd::Move { .. } => {
      Box::pin(lifecycle::move_service(c, cmd, j)).await
    }
    cmd @ ServiceCmd::UpdateIgnore { .. } => {
      Box::pin(config::update_ignore(c, cmd, j)).await
    }
    ServiceCmd::Actions(args) => crate::x::bind(c, args, j).await,
    cmd @ ServiceCmd::Monitor { .. } => {
      Box::pin(config::monitor(c, cmd, j)).await
    }
    cmd @ ServiceCmd::Limits { .. } => {
      Box::pin(config::limits(c, cmd, j)).await
    }
    ServiceCmd::File { cmd: Some(cmd), .. } => {
      diff::run_service_file_diff(c, cmd, j).await
    }
    cmd @ ServiceCmd::File { .. } => {
      Box::pin(config::file(c, cmd, j)).await
    }
    cmd @ ServiceCmd::Rm { .. } => lifecycle::rm(c, cmd, j).await,
    cmd @ ServiceCmd::Rebuild { .. } => {
      lifecycle::rebuild(c, cmd, j).await
    }
    cmd @ ServiceCmd::PullCode { .. } => {
      misc::pull_code(c, cmd, j).await
    }
    cmd @ ServiceCmd::DeployHook { .. } => {
      Box::pin(misc::deploy_hook(c, cmd, j)).await
    }
  }
}

/// 目录名转成服务名：小写，非字母数字换成 `-`。
pub(crate) fn dir_name(dir: &std::path::Path) -> CliResult<String> {
  let abs = std::fs::canonicalize(dir).map_err(|e| {
    ApiError::invalid(format!("{}：{e}", dir.display()))
  })?;
  let raw = abs
    .file_name()
    .map(|n| n.to_string_lossy().to_lowercase())
    .unwrap_or_default();
  let mut name: String = raw
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect();
  name = name.trim_matches('-').to_string();
  while name.contains("--") {
    name = name.replace("--", "-");
  }
  name.truncate(48);
  if name.is_empty() {
    return Err(
      ApiError::invalid("从目录名取不出服务名，请用 --name 指定")
        .into(),
    );
  }
  Ok(name)
}

/// 只有一台已加入的服务器时自动选它。
pub(crate) async fn pick_server(c: &Client) -> CliResult<String> {
  let servers: Vec<ServerView> = c.get("/api/servers").await?;
  let joined: Vec<&ServerView> =
    servers.iter().filter(|s| s.joined).collect();
  match joined.as_slice() {
    [only] => Ok(only.name.clone()),
    [] => Err(
      ApiError::invalid("还没有已加入的服务器")
        .suggest("wharf server add <name>")
        .into(),
    ),
    many => {
      let mut err = ApiError::invalid(format!(
        "有多台服务器，请用 --server 指定：{}",
        many
          .iter()
          .map(|s| s.name.as_str())
          .collect::<Vec<_>>()
          .join("、")
      ));
      if let Ok(recs) = c
        .get::<Vec<wharf_api_types::host_ops::PlacementRecommendation>>(
          "/api/servers/recommend",
        )
        .await
        && let Some(best) = recs.into_iter().find(|r| r.eligible)
      {
        err = err
          .with_hint(format!(
            "建议优先使用 {}（{}）",
            best.server, best.reason
          ))
          .suggest(format!("--server {}", best.server));
      }
      Err(err.into())
    }
  }
}

fn infer_ignore_image(source: &Source) -> CliResult<String> {
  match source {
    Source::Image(image) => Ok(image_repo(image).to_string()),
    Source::Build(_) => Ok("*".into()),
    Source::Compose { content, .. } => {
      let compose = crate::deploy::parse_compose(
        content.as_deref().unwrap_or_default(),
      )
      .map_err(|_| ApiError::invalid("无法读取 Compose 镜像"))?;
      let mut images: Vec<_> = compose["services"]
        .as_mapping()
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|svc| svc.get("build").is_none())
        .filter_map(|svc| svc["image"].as_str())
        .map(str::trim)
        .filter(|i| {
          !i.is_empty()
            && !i.contains('@')
            && !i.contains('$')
            && !i.starts_with("sha256:")
        })
        .collect();
      images.sort_unstable();
      images.dedup();
      match images.as_slice() {
        [image] => Ok(image_repo(image).to_string()),
        _ => Err(
          ApiError::invalid(
            "请用 --image 指定镜像名，或传 --image '*' 匹配全部",
          )
          .with_hint(format!("Compose 镜像：{}", images.join("、")))
          .into(),
        ),
      }
    }
  }
}

fn set_volume_owners(
  spec: &mut ServiceSpec,
  add: &[String],
  remove: &[String],
) -> CliResult<()> {
  let parsed = add
    .iter()
    .map(|value| {
      value.split_once('=').ok_or_else(|| {
        ApiError::invalid(
          "设置属主用 --volume-owner NAME=UID:GID|auto",
        )
      })
    })
    .collect::<Result<Vec<_>, _>>()?;
  for (name, owner) in
    remove.iter().map(|name| (name.as_str(), None)).chain(
      parsed.into_iter().map(|(name, owner)| (name, Some(owner))),
    )
  {
    let volume = spec
      .volumes
      .iter_mut()
      .find(|v| v.name == name && !v.name.is_empty())
      .ok_or_else(|| {
        ApiError::invalid(format!("数据卷 {name} 不存在"))
      })?;
    if owner.is_some_and(|owner| {
      owner != "auto"
        && wharf_api_types::spec::parse_uid_gid(owner).is_none()
    }) {
      return Err(
        ApiError::invalid(format!("卷 {name} 的属主格式不对"))
          .with_hint("填写 UID:GID 或 auto")
          .into(),
      );
    }
    volume.owner = owner.map(str::to_string);
  }
  Ok(())
}

fn set_host_volumes(
  spec: &mut ServiceSpec,
  add: &[String],
  remove: &[String],
) -> CliResult<()> {
  for target in remove {
    spec.volumes.retain(|v| {
      v.host_path.is_none()
        || v.target != target.trim_end_matches('/')
    });
  }
  for entry in add {
    let (source, target) =
      entry.split_once(':').ok_or_else(|| {
        ApiError::invalid("外部挂载写成 HOST_PATH:/TARGET[:ro|:rw]")
      })?;
    let (target, read_only) = match target.strip_suffix(":ro") {
      Some(target) => (target, true),
      None => (target.strip_suffix(":rw").unwrap_or(target), false),
    };
    wharf_api_types::adopt_data::validate_host_bind(source, target)?;
    spec
      .volumes
      .retain(|v| v.host_path.is_none() || v.target != target);
    spec.volumes.push(VolumeSpec {
      owner: None,
      host_path: Some(source.into()),
      target: target.into(),
      name: String::new(),
      from_service: None,
      read_only,
    });
  }
  Ok(())
}

fn parse_volume_arg(raw: &str) -> Result<VolumeSpec, ApiError> {
  let invalid = || {
    ApiError::invalid(format!("--volume {raw} 格式不对"))
      .with_hint("使用 name:/target[:ro|:rw] 或 [本地名=]服务:卷:/target[:ro|:rw]")
  };
  let (left, target) = raw.split_once(":/").ok_or_else(invalid)?;
  let (target, read_only) = match target.strip_suffix(":ro") {
    Some(target) => (target, true),
    None => (target.strip_suffix(":rw").unwrap_or(target), false),
  };
  if target.contains(':') {
    return Err(invalid());
  }
  let (alias, reference) = left
    .split_once('=')
    .map_or((None, left), |(alias, reference)| {
      (Some(alias), reference)
    });
  let (name, from_service) =
    if let Some((owner, volume)) = reference.split_once(':') {
      wharf_api_types::validate_name("服务", owner)
        .map_err(|_| invalid())?;
      wharf_api_types::validate_name("数据卷", volume)
        .map_err(|_| invalid())?;
      (alias.unwrap_or(volume), Some(reference.to_string()))
    } else if alias.is_none() {
      (reference, None)
    } else {
      return Err(invalid());
    };
  wharf_api_types::validate_name("数据卷", name)
    .map_err(|_| invalid())?;
  Ok(VolumeSpec {
    name: name.to_string(),
    target: format!("/{target}"),
    from_service,
    read_only,
    host_path: None,
    owner: None,
  })
}

fn format_deployment_images(d: &DeploymentView) -> Vec<String> {
  let mut out = Vec::new();
  if let Some(c) = d.commit.as_deref().filter(|s| !s.is_empty()) {
    out.push(format!("commit {}", &c[..c.len().min(12)]));
  }
  if let Some(Source::Build(build)) =
    d.spec.as_ref().map(|s| &s.source)
    && let Some(upload) =
      build.upload.as_deref().filter(|s| !s.is_empty())
  {
    out.push(format!("upload {}", &upload[..upload.len().min(12)]));
  }
  for i in &d.images {
    if let Some(digest) = &i.digest {
      out.push(digest.clone());
    } else {
      let short_id =
        i.id.strip_prefix("sha256:").unwrap_or(i.id.as_str()).trim();
      if short_id.is_empty() {
        out.push(i.image.clone());
      } else {
        out.push(format!(
          "{} ({})",
          i.image,
          &short_id[..short_id.len().min(12)]
        ));
      }
    }
  }
  out
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
