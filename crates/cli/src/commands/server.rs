use super::cloud::cloud;
use super::cloud::firewall;
use super::logs::show_logs;
use super::output::out;
use crate::ServerCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use wharf_api_types::ApiError;
use wharf_api_types::spec::PrivateAddr;
use wharf_api_types::spec::PrivateNetwork;

mod baseline;
mod inspect;
mod ops;
mod set;

// SERVERS

pub(super) async fn server(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    ServerCmd::Probe(args) => crate::probe::server(c, args, j).await,
    ServerCmd::Apt {
      name,
      apply,
      security_only,
    } => crate::server::apt(c, &name, apply, security_only, j).await,
    ServerCmd::Dirs { name, path } => {
      crate::server::dirs(c, &name, &path, j).await
    }
    ServerCmd::Pack {
      name,
      path,
      service,
    } => {
      crate::server::pack(c, &name, &path, service.as_deref(), j)
        .await
    }
    ServerCmd::Sessions { name, end, rename } => {
      crate::server::sessions(c, &name, end, rename, j).await
    }
    ServerCmd::HostUnits { name } => {
      crate::server::host_units(c, &name, j).await
    }
    ServerCmd::HostUnit { name, action } => {
      crate::server::host_unit(c, &name, action, j).await
    }
    ServerCmd::HostLogs { name, unit, lines } => {
      crate::server::host_logs(c, &name, &unit, lines, j).await
    }
    ServerCmd::WatchUnit {
      name,
      unit,
      on,
      off,
    } => {
      if on || off {
        crate::server::watch_unit(c, &name, &unit, on, j).await
      } else {
        crate::server::show_watch_unit(c, &name, &unit, j).await
      }
    }
    ServerCmd::Usage { name } => {
      crate::server::usage(c, &name, j).await
    }
    ServerCmd::Traffic { name } => {
      crate::server::traffic(c, &name, j).await
    }
    cmd @ ServerCmd::Exposure { .. } => {
      Box::pin(inspect::exposure(c, cmd, j)).await
    }
    ServerCmd::Cloud(cmd) => cloud(c, cmd, j).await,
    cmd @ ServerCmd::Power { .. } => ops::power(c, cmd, j).await,
    ServerCmd::Firewall { server, command } => {
      firewall(c, server, command).await
    }
    cmd @ ServerCmd::RotateKey { .. } => {
      ops::rotate_key(c, cmd, j).await
    }
    cmd @ ServerCmd::List(_) => ops::list(c, cmd, j).await,
    ServerCmd::Note { name, args } => {
      crate::note::run(c, "server", &name, args, j).await
    }
    cmd @ ServerCmd::Show { .. } => ops::show(c, cmd, j).await,
    cmd @ ServerCmd::Add { .. } => ops::add(c, cmd, j).await,
    cmd @ ServerCmd::Set { .. } => {
      Box::pin(set::set(c, cmd, j)).await
    }
    cmd @ ServerCmd::Baseline { .. } => {
      Box::pin(baseline::baseline(c, cmd, j)).await
    }
    cmd @ ServerCmd::Onboard { .. } => {
      ops::onboard_server(c, cmd, j).await
    }
    cmd @ ServerCmd::Rename { .. } => ops::rename(c, cmd, j).await,
    cmd @ ServerCmd::Rm { .. } => ops::rm(c, cmd, j).await,
    cmd @ ServerCmd::Upgrade { .. } => {
      ops::upgrade_server(c, cmd, j).await
    }
    cmd @ ServerCmd::Prune { .. } => ops::prune(c, cmd, j).await,
    ServerCmd::Image(cmd) => crate::server::image(c, cmd, j).await,
    ServerCmd::Ports(args) => crate::server::ports(c, args, j).await,
    ServerCmd::Recommend(args) => {
      crate::server::recommend(c, args, j).await
    }
    ServerCmd::Logs { name, logs } => {
      let path = format!("/api/servers/{}/agent-logs", seg(&name));
      show_logs(c, &path, &logs, j).await
    }
    cmd @ ServerCmd::Disk { .. } => {
      Box::pin(inspect::disk(c, cmd, j)).await
    }
    ServerCmd::Host { name } => {
      let v: wharf_api_types::agent::HostInfo =
        c.get(&format!("/api/servers/{}/host", seg(&name))).await?;
      out(j, &v, print::host);
      Ok(())
    }
  }
}

/// `--egress`：`off` 关闭，`all` 全部走，否则逗号分隔的预置分组名和域名。
fn parse_egress(
  v: &str,
) -> Result<Option<wharf_api_types::egress::EgressSpec>, CliError> {
  let v = v.trim();
  if v.is_empty() || v == "off" {
    return Ok(None);
  }
  let mut spec = wharf_api_types::egress::EgressSpec::default();
  for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
    match part {
      "all" => spec.all = true,
      p if p.contains('.') => spec.domains.push(p.to_lowercase()),
      p => spec.presets.push(p.to_string()),
    }
  }
  spec.validate().map_err(ApiError::invalid)?;
  Ok(Some(spec))
}

fn set_private_network(
  settings: &mut wharf_api_types::spec::ServerSettings,
  ip: Option<&str>,
  network: Option<&str>,
) -> Result<(), ApiError> {
  let network = network.map(|n| {
    if n == "overlay" {
      PrivateNetwork::Overlay
    } else {
      PrivateNetwork::Lan
    }
  });
  match (ip.map(str::trim), network) {
    (Some(""), Some(_)) => {
      return Err(ApiError::invalid(
        "清空 --private-ip 时不能同时指定 --network",
      ));
    }
    (Some(""), None) => settings.private_addr = None,
    (Some(ip), network) => {
      ip.parse::<std::net::IpAddr>().map_err(|_| {
        ApiError::invalid(format!("--private-ip {ip} 不是 IP 地址"))
      })?;
      let network = network
        .or_else(|| settings.private_addr.as_ref().map(|a| a.network))
        .unwrap_or(PrivateNetwork::Lan);
      settings.private_addr = Some(PrivateAddr {
        ip: ip.into(),
        network,
      });
    }
    (None, Some(network)) => {
      let addr = settings.private_addr.as_mut().ok_or_else(|| {
        ApiError::invalid("这台服务器还没有手动设置内网地址，请同时传 --private-ip")
          .with_hint("wharf server set <name> --private-ip <IP> --network overlay")
      })?;
      addr.network = network;
    }
    (None, None) => {}
  }
  Ok(())
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
