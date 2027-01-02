use super::super::output::out;
use super::super::output::pretty;
use super::super::run::changes;
use super::gateway_port;
use super::gateway_text;
use crate::GatewayAddArgs;
use crate::client::CliResult;
use crate::client::Client;
use wharf_api_types::ApiError;
use wharf_api_types::spec::AcmeChallenge;
use wharf_api_types::spec::Change;
use wharf_api_types::spec::GatewayKind;
use wharf_api_types::spec::GatewaySpec;
use wharf_api_types::spec::GatewayTls;
use wharf_api_types::view::AccountView;
use wharf_api_types::view::GatewayView;

pub(super) async fn add(
  c: &Client,
  args: Box<GatewayAddArgs>,
  j: bool,
) -> CliResult<()> {
  let GatewayAddArgs {
    name,
    server,
    kind,
    account,
    default,
    http_port,
    https_port,
    email,
    image,
    tls,
    acme_challenge,
    tunnel_protocol,
    tunnel_origin,
    unset_tunnel_origin,
    http3,
    memory_mb,
    cpu_milli,
    pids,
    unset_limits,
    no_default,
    unset_account,
    unset_email,
    unset_image,
    unset_http_port,
    unset_https_port,
    apply,
  } = *args;
  let gateways: Vec<GatewayView> = c.get("/api/gateways").await?;
  let old = gateways.iter().find(|g| g.name == name);
  if let Some(old) = old
    && !(server.is_some()
      || kind.is_some()
      || account.is_some()
      || default
      || no_default
      || http_port.is_some()
      || https_port.is_some()
      || email.is_some()
      || image.is_some()
      || tls.is_some()
      || acme_challenge.is_some()
      || tunnel_protocol.is_some()
      || tunnel_origin.is_some()
      || unset_tunnel_origin
      || http3.is_some()
      || memory_mb.is_some()
      || cpu_milli.is_some()
      || pids.is_some()
      || unset_limits
      || unset_email
      || unset_image
      || unset_account
      || unset_http_port
      || unset_https_port)
  {
    apply.check_read_only()?;
    out(j, old, pretty);
    return Ok(());
  }
  let old = old.map(|g| &g.spec);
  let email = gateway_text(email, unset_email);
  let image = gateway_text(image, unset_image);
  let account = gateway_text(account, unset_account);
  let http_port = gateway_port(http_port, unset_http_port, 80);
  let https_port = gateway_port(https_port, unset_https_port, 443);
  let kind = kind.map(|k| match k.as_str() {
    "cloudflare_tunnel" => GatewayKind::CloudflareTunnel,
    _ => GatewayKind::Caddy,
  });
  let tls = tls.map(|t| match t.as_str() {
    "internal" => GatewayTls::Internal,
    "off" => GatewayTls::Off,
    _ => GatewayTls::Auto,
  });
  let acme_challenge = acme_challenge.map(|ch| match ch.as_str() {
    "dns" => AcmeChallenge::Dns,
    _ => AcmeChallenge::Http,
  });
  use wharf_api_types::spec::TunnelProtocol;
  let tunnel_protocol =
    tunnel_protocol.as_deref().map(|protocol| match protocol {
      "http2" => TunnelProtocol::Http2,
      "quic" => TunnelProtocol::Quic,
      _ => TunnelProtocol::Auto,
    });
  let mut spec = match old {
    Some(old) => {
      if kind.is_some_and(|k| k != old.kind) {
        return Err(
          ApiError::invalid("不能改入口类型，删掉重建")
            .suggest(format!("wharf gateway rm {name}"))
            .into(),
        );
      }
      GatewaySpec {
        server: server.unwrap_or_else(|| old.server.clone()),
        default: default || !no_default && old.default,
        http_port: http_port.unwrap_or(old.http_port),
        https_port: https_port.unwrap_or(old.https_port),
        email: email.unwrap_or_else(|| old.email.clone()),
        image: image.unwrap_or_else(|| old.image.clone()),
        tls: tls.unwrap_or(old.tls),
        acme_challenge: acme_challenge.unwrap_or(old.acme_challenge),
        account: account.unwrap_or_else(|| old.account.clone()),
        tunnel_protocol: tunnel_protocol
          .unwrap_or(old.tunnel_protocol),
        tunnel_origin: if unset_tunnel_origin {
          None
        } else {
          tunnel_origin.or_else(|| old.tunnel_origin.clone())
        },
        ..old.clone()
      }
    }
    None => {
      let server = server.ok_or_else(|| {
        ApiError::invalid("新入口要给 --server").suggest(format!(
          "wharf gateway add {name} --server <服务器>"
        ))
      })?;
      let kind = kind.unwrap_or(GatewayKind::Caddy);
      // 隧道网关只有一个厂商账号时自动选它。
      let account = match (kind, account) {
        (GatewayKind::CloudflareTunnel, None) => {
          let mut accounts: Vec<AccountView> =
            c.get("/api/accounts").await?;
          accounts.retain(|a| a.kind == "cloudflare");
          match accounts.as_slice() {
            [only] => Some(only.name.clone()),
            [] => {
              return Err(
                ApiError::invalid("还没有厂商账号，隧道要建在账号下")
                  .suggest(
                    "wharf ops account add cf --kind cloudflare",
                  )
                  .into(),
              );
            }
            _ => {
              return Err(
                ApiError::invalid(
                  "有多个厂商账号，请用 --account 指定",
                )
                .suggest("wharf ops account list")
                .into(),
              );
            }
          }
        }
        (_, account) => account.flatten(),
      };
      GatewaySpec {
        kind,
        server,
        default,
        http_port: http_port.flatten(),
        https_port: https_port.flatten(),
        email: email.flatten(),
        image: image.flatten(),
        tls: tls.unwrap_or_default(),
        account,
        error_page: None,
        wildcard: vec![],
        layer4: vec![],
        trusted_proxies: None,
        read_header_timeout: None,
        idle_timeout: None,
        grace_period: None,
        limits: None,
        http3: Default::default(),
        acme_challenge: acme_challenge.unwrap_or_default(),
        acme_ca: None,
        tls_cert: None,
        tls_key: None,
        snippets: Default::default(),
        extra_d: Default::default(),
        scanner: None,
        frpc: None,
        tunnel_protocol: tunnel_protocol.unwrap_or_default(),
        tunnel_origin,
      }
    }
  };
  if let Some(http3) = http3 {
    spec.http3 = if http3 == "off" {
      wharf_api_types::spec::GatewayHttp3::Off
    } else {
      wharf_api_types::spec::GatewayHttp3::On
    };
  }
  if unset_limits {
    spec.limits = None;
  } else if memory_mb.is_some()
    || cpu_milli.is_some()
    || pids.is_some()
  {
    let limits = spec.limits.get_or_insert_with(Default::default);
    limits.memory_mb = memory_mb.or(limits.memory_mb);
    limits.cpu_milli = cpu_milli.or(limits.cpu_milli);
    limits.pids = pids.or(limits.pids);
  }
  // 默认入口只能有一个：设了新的，同一个计划里取消旧的。
  let mut list = Vec::new();
  if default {
    for g in
      gateways.iter().filter(|g| g.name != name && g.spec.default)
    {
      list.push(Change::UpsertGateway {
        name: g.name.clone(),
        spec: GatewaySpec {
          default: false,
          ..g.spec.clone()
        },
      });
    }
  }
  list.push(Change::UpsertGateway { name, spec });
  changes(c, list, apply, j).await
}
