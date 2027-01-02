use super::entry_protection;
use super::output::out;
use super::output::pretty;
use super::run::changes;
use crate::GatewayCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use std::time::Duration;
use wharf_api_types::spec::Change;
use wharf_api_types::view::GatewayView;

mod add;
mod ops;

// GATEWAYS / ROUTES

pub(super) async fn gateway(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    cmd @ GatewayCmd::List(_) => ops::list(c, cmd, j).await,
    GatewayCmd::Show { name, refresh } => {
      let mut path = format!("/api/gateways/{}", seg(&name));
      if refresh {
        path.push_str("?refresh=true");
      }
      let view: GatewayView =
        c.get_timeout(&path, Duration::from_secs(150)).await?;
      out(j, &view, pretty);
      Ok(())
    }
    cmd @ GatewayCmd::Update { .. } => ops::update(c, cmd, j).await,
    cmd @ GatewayCmd::Config { .. } => ops::config(c, cmd, j).await,
    cmd @ GatewayCmd::RotateLink { .. } => {
      ops::rotate_link(c, cmd, j).await
    }
    GatewayCmd::Snippet(args) => {
      crate::gateway_snippets::snippet(c, args, j).await
    }
    GatewayCmd::Scanners(args) => {
      crate::gateway_snippets::scanners(c, args, j).await
    }
    GatewayCmd::Logs(args) => {
      crate::access_logs::gateway(c, args, j).await
    }
    cmd @ GatewayCmd::ErrorPage { .. } => {
      ops::error_page(c, cmd, j).await
    }
    cmd @ GatewayCmd::Wildcard { .. } => {
      ops::wildcard(c, cmd, j).await
    }
    GatewayCmd::Acme(args) => {
      crate::cert::gateway_acme(c, args, j).await
    }
    GatewayCmd::Cert(args) => {
      crate::cert::gateway_cert(c, args, j).await
    }
    GatewayCmd::OriginCert(args) => {
      crate::cert::gateway_origin_cert(c, args, j).await
    }
    GatewayCmd::Timeouts(args) => {
      entry_protection::timeouts(c, args, j).await
    }
    cmd @ GatewayCmd::TrustedProxies { .. } => {
      ops::trusted_proxies(c, cmd, j).await
    }
    cmd @ GatewayCmd::Forward { .. } => {
      Box::pin(ops::forward(c, cmd, j)).await
    }
    GatewayCmd::Add(args) => Box::pin(add::add(c, args, j)).await,
    GatewayCmd::Rm { name, apply } => {
      changes(c, vec![Change::RemoveGateway { name }], apply, j).await
    }
  }
}

fn gateway_text(
  value: Option<String>,
  unset: bool,
) -> Option<Option<String>> {
  if unset {
    return Some(None);
  }
  value.map(|value| {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
  })
}

fn gateway_port(
  value: Option<u16>,
  unset: bool,
  default: u16,
) -> Option<Option<u16>> {
  if unset {
    return Some(None);
  }
  value.map(|value| (value != 0 && value != default).then_some(value))
}

#[cfg(test)]
#[path = "gateway_tests.rs"]
mod tests;
