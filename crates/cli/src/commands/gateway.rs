use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  plan::PlanRequest,
  spec::{
    AcmeChallenge, Change, GatewayKind, GatewaySpec, GatewayTls,
  },
  view::{AccountView, GatewayView},
};

use super::{
  entry_protection,
  output::{out, pretty},
  plan_apply::plan_and_maybe_apply,
  route_advanced,
  run::changes,
};
use crate::{
  GatewayAddArgs, GatewayCmd,
  client::{CliResult, Client, seg},
  print,
};

// GATEWAYS / ROUTES

pub(super) async fn gateway(
  c: &Client,
  cmd: GatewayCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    GatewayCmd::List(filters) => {
      let v: Vec<GatewayView> = c.get(&filters.path()).await?;
      out(j, &v, |v| {
        for g in v {
          println!(
            "{:<14} {:<8} {}{}  路由 {}",
            g.name,
            g.spec.server,
            g.spec.kind.as_str(),
            if g.spec.default { "（默认）" } else { "" },
            g.routes.join(" ")
          );
        }
      });
      Ok(())
    }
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
    GatewayCmd::Update { name, tag, apply } => {
      let mut path =
        format!("/api/gateways/{}?refresh=true", seg(&name));
      if let Some(tag) = tag.as_deref() {
        path.push_str(&format!("&tag={}", seg(tag)));
      }
      let view: GatewayView =
        c.get_timeout(&path, Duration::from_secs(150)).await?;
      let latest = view
        .image
        .as_ref()
        .and_then(|image| image.latest.as_ref())
        .ok_or_else(|| {
          ApiError::invalid(
            view
              .image
              .as_ref()
              .and_then(|image| image.error.clone())
              .unwrap_or_else(|| "未查到网关镜像摘要".into()),
          )
        })?;
      if view.spec.image.as_ref() == Some(latest) {
        out(j, &view, pretty);
        return Ok(());
      }
      let spec = GatewaySpec {
        image: Some(latest.clone()),
        ..view.spec
      };
      changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
        .await
    }
    GatewayCmd::Config { name } => {
      let v: Value = c
        .get(&format!("/api/gateways/{}/config", seg(&name)))
        .await?;
      out(j, &v, |v| {
        println!(
          "# {}\n{}",
          if v["kind"] == "cloudflare_tunnel" {
            "cloudflared"
          } else {
            "Caddyfile"
          },
          v["config"]
            .as_str()
            .or_else(|| v["caddyfile"].as_str())
            .unwrap_or_default()
        );
        println!(
          "# compose.yaml\n{}",
          v["compose"].as_str().unwrap_or_default()
        );
      });
      Ok(())
    }
    GatewayCmd::RotateLink {
      name,
      link_token,
      cert,
      apply,
      ..
    } => {
      let both = !link_token && !cert;
      let response = c
        .rotate_link(&name, link_token || both, cert || both)
        .await?;
      if apply.apply {
        if !j && !print::is_quiet() {
          print::rotate_link(&response);
        }
        plan_and_maybe_apply(c, PlanRequest::default(), apply, j)
          .await
      } else {
        out(j, &response, print::rotate_link);
        Ok(())
      }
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
    GatewayCmd::ErrorPage {
      name,
      file,
      apply,
      default,
    } => {
      let mut spec = c
        .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
        .await?
        .spec;
      if file.is_none() && !default {
        apply.check_read_only()?;
        out(
          j,
          &json!({"gateway": name, "error_page": spec.error_page}),
          pretty,
        );
        return Ok(());
      }
      spec.error_page = match file {
        None => None,
        Some(path) => Some(
          (if path == "-" {
            std::io::read_to_string(std::io::stdin())
          } else {
            std::fs::read_to_string(&path)
          })
          .map_err(|e| {
            ApiError::invalid(format!("读不了文件 {path}：{e}"))
              .with_hint("检查路径；从标准输入读用 --file -")
          })?,
        ),
      };
      changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
        .await
    }
    GatewayCmd::Wildcard {
      name,
      zone,
      off,
      apply,
    } => {
      let mut spec = c
        .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
        .await?
        .spec;
      let Some(zone) = zone else {
        apply.check_read_only()?;
        out(j, &spec.wildcard, pretty);
        return Ok(());
      };
      let zone = wharf_api_types::normalize_host(&zone);
      if off {
        spec.wildcard.retain(|z| z != &zone);
      } else if !spec.wildcard.contains(&zone) {
        spec.wildcard.push(zone);
      }
      spec.wildcard.sort();
      spec.wildcard.dedup();
      changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
        .await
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
    GatewayCmd::TrustedProxies {
      name,
      cloudflare,
      cluster,
      add,
      rm,
      off,
      apply,
    } => {
      use wharf_api_types::trusted_proxies::parse_cidr;

      let mut spec = c
        .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
        .await?
        .spec;
      if cloudflare.is_none()
        && cluster.is_none()
        && add.is_empty()
        && rm.is_empty()
        && !off
      {
        apply.check_read_only()?;
        out(j, &spec.trusted_proxies, pretty);
        return Ok(());
      }
      if off {
        spec.trusted_proxies = None;
      } else {
        let mut proxies =
          spec.trusted_proxies.take().unwrap_or_default();
        proxies.cloudflare = cloudflare.unwrap_or(proxies.cloudflare);
        proxies.cluster = cluster.unwrap_or(proxies.cluster);
        proxies.normalize()?;
        for cidr in add {
          let cidr = parse_cidr(&cidr)?.to_string();
          if !proxies.cidrs.contains(&cidr) {
            proxies.cidrs.push(cidr);
          }
        }
        for cidr in rm {
          let cidr = parse_cidr(&cidr)?.to_string();
          proxies.cidrs.retain(|current| current != &cidr);
        }
        proxies.normalize()?;
        spec.trusted_proxies =
          (!proxies.is_empty()).then_some(proxies);
      }
      changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
        .await
    }
    GatewayCmd::Forward {
      name,
      listen,
      udp,
      service,
      port,
      upstream,
      allow_ip,
      clear_allow_ips,
      proxy_protocol,
      tls_host,
      clear_tls_host,
      rm,
      apply,
    } => {
      let mut spec = c
        .get::<GatewayView>(&format!("/api/gateways/{}", seg(&name)))
        .await?
        .spec;
      if !rm
        && service.is_none()
        && upstream.is_none()
        && allow_ip.is_empty()
        && !clear_allow_ips
        && proxy_protocol.is_none()
        && tls_host.is_none()
        && !clear_tls_host
      {
        apply.check_read_only()?;
        let list: Vec<_> = spec
          .layer4
          .iter()
          .filter(|f| {
            listen.is_none_or(|port| f.listen == port)
              && (!udp || f.udp)
          })
          .collect();
        out(j, &list, pretty);
        return Ok(());
      }
      let listen =
        listen.ok_or_else(|| ApiError::invalid("要给 --listen"))?;
      let existing = spec
        .layer4
        .iter()
        .find(|f| f.listen == listen && f.udp == udp)
        .cloned();
      let before = spec.layer4.len();
      spec.layer4.retain(|f| f.listen != listen || f.udp != udp);
      if rm {
        if before == spec.layer4.len() {
          let protocol = if udp { "UDP 端口" } else { "端口" };
          return Err(
            ApiError::invalid(format!(
              "入口 {name} 上没有{protocol} {listen} 的四层转发"
            ))
            .into(),
          );
        }
      } else {
        let mut parsed_allow = Vec::new();
        for raw in &allow_ip {
          let entry = route_advanced::parse_allow_ip_arg(raw)?;
          if !parsed_allow.contains(&entry) {
            parsed_allow.push(entry);
          }
        }
        let old = existing.as_ref();
        let allow_ips = if clear_allow_ips || !parsed_allow.is_empty()
        {
          parsed_allow
        } else {
          old.map(|f| f.allow_ips.clone()).unwrap_or_default()
        };
        let proxy_protocol = match proxy_protocol.as_deref() {
          Some("v1") => {
            Some(wharf_api_types::spec::ProxyProtocol::V1)
          }
          Some("v2") => {
            Some(wharf_api_types::spec::ProxyProtocol::V2)
          }
          Some(_) => None,
          None => old.and_then(|f| f.proxy_protocol),
        };
        let tls_host = if clear_tls_host {
          None
        } else {
          tls_host.or_else(|| old.and_then(|f| f.tls_host.clone()))
        };
        let (service, port, upstream) =
          if service.is_none() && upstream.is_none() {
            let old = existing.ok_or_else(|| {
              ApiError::invalid("要给 --service 或 --upstream")
            })?;
            (old.service, old.port, old.upstream)
          } else {
            (service, port, upstream)
          };
        spec.layer4.push(wharf_api_types::spec::Layer4Forward {
          listen,
          udp,
          service,
          port,
          upstream,
          allow_ips,
          proxy_protocol,
          tls_host,
        });
      }
      spec.layer4.sort_by_key(|f| (f.udp, f.listen));
      changes(c, vec![Change::UpsertGateway { name, spec }], apply, j)
        .await
    }
    GatewayCmd::Add(args) => {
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
      let https_port =
        gateway_port(https_port, unset_https_port, 443);
      let kind = kind.map(|k| match k.as_str() {
        "cloudflare_tunnel" => GatewayKind::CloudflareTunnel,
        _ => GatewayKind::Caddy,
      });
      let tls = tls.map(|t| match t.as_str() {
        "internal" => GatewayTls::Internal,
        "off" => GatewayTls::Off,
        _ => GatewayTls::Auto,
      });
      let acme_challenge =
        acme_challenge.map(|ch| match ch.as_str() {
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
            acme_challenge: acme_challenge
              .unwrap_or(old.acme_challenge),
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
                    ApiError::invalid(
                      "还没有厂商账号，隧道要建在账号下",
                    )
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
