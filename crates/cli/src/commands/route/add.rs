use super::super::list_edits;
use super::super::output::out;
use super::super::output::pretty;
use super::super::route_rules;
use super::super::run::changes;
use super::RouteAddArgs;
use super::flag;
use super::parse_path_route;
use super::route_add_spec;
use crate::RouteCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use wharf_api_types::ApiError;
use wharf_api_types::spec::Change;
use wharf_api_types::view::RouteView;
use wharf_api_types::view::ServiceView;

pub(super) async fn add(
  c: &Client,
  cmd: RouteCmd,
  j: bool,
) -> CliResult<()> {
  let RouteCmd::Add {
    hostname,
    service,
    upstream,
    redirect,
    redirect_status,
    unset_redirect_status,
    default_path,
    unset_default_path,
    port,
    gateway,
    backup_gateway,
    failover_minutes,
    no_failover_minutes,
    dns_ttl,
    no_dns_ttl,
    dns,
    auth,
    no_auth,
    tunnel_origin,
    unset_tunnel_origin,
    paths,
    no_paths,
    add_path,
    rm_path,
    add_path_redirect,
    rm_path_redirect,
    clear_path_redirects,
    tunnel,
    no_tunnel,
    internal,
    no_internal,
    protection,
    unset_port,
    unset_backup_gateway,
    tls_cert,
    tls_key,
    unset_tls_cert,
    primary,
    no_primary,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  let host = wharf_api_types::normalize_host(&hostname);
  let mut old = c
    .get::<Vec<RouteView>>("/api/routes")
    .await?
    .into_iter()
    .find(|r| r.spec.hostname == host);
  let has_route_edits = service.is_some()
    || upstream.is_some()
    || redirect.is_some()
    || redirect_status.is_some()
    || unset_redirect_status
    || default_path.is_some()
    || unset_default_path
    || port.is_some()
    || unset_port
    || gateway.is_some()
    || backup_gateway.is_some()
    || unset_backup_gateway
    || failover_minutes.is_some()
    || no_failover_minutes
    || dns_ttl.is_some()
    || no_dns_ttl
    || dns.is_some()
    || auth
    || no_auth
    || tunnel_origin.is_some()
    || unset_tunnel_origin
    || !paths.is_empty()
    || !add_path.is_empty()
    || !rm_path.is_empty()
    || no_paths
    || !add_path_redirect.is_empty()
    || !rm_path_redirect.is_empty()
    || clear_path_redirects
    || tunnel
    || no_tunnel
    || internal
    || no_internal
    || protection.has_edits()
    || tls_cert.is_some()
    || tls_key.is_some()
    || unset_tls_cert;
  if let Some(old) = &mut old
    && !has_route_edits
  {
    if primary || no_primary {
      if old.spec.service.is_empty() {
        return Err(
          ApiError::invalid("只有指向服务的路由才能设为主域名")
            .into(),
        );
      }
      let target_service = old.spec.service.clone();
      let mut svc_spec = c
        .get::<ServiceView>(&format!(
          "/api/services/{}",
          seg(&target_service)
        ))
        .await?
        .spec;
      if primary {
        svc_spec.primary_domain = Some(host);
      } else if svc_spec.primary_domain.as_deref()
        == Some(host.as_str())
      {
        svc_spec.primary_domain = None;
      }
      return changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          name: target_service,
          spec: svc_spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        apply,
        j,
      )
      .await;
    }
    apply.check_read_only()?;
    wharf_api_types::filter_note(
      &mut old.note,
      &mut old.has_sealed_note,
      false,
    );
    out(j, old, pretty);
    return Ok(());
  }
  let old = old.map(|r| r.spec);
  let args = RouteAddArgs {
    hostname: host,
    service,
    upstream,
    redirect,
    redirect_status: redirect_status
      .map(Some)
      .or(unset_redirect_status.then_some(None)),
    default_path: default_path
      .map(Some)
      .or(unset_default_path.then_some(None)),
    port,
    gateway,
    backup_gateway: backup_gateway
      .or_else(|| unset_backup_gateway.then(String::new)),
    dns_ttl: dns_ttl.map(Some).or(no_dns_ttl.then_some(None)),
    dns: dns
      .as_deref()
      .map(|v| match v {
        "manual" => Ok(wharf_api_types::spec::RouteDnsMode::Manual),
        "auto" => Ok(wharf_api_types::spec::RouteDnsMode::Auto),
        _ => Err(ApiError::invalid(format!(
          "不支持的 DNS 模式 '{v}'，可选 auto 或 manual"
        ))),
      })
      .transpose()?,
    failover_minutes: failover_minutes
      .map(Some)
      .or(no_failover_minutes.then_some(None)),
    auth: flag(auth, no_auth),
    paths: if no_paths {
      Some(vec![])
    } else if paths.is_empty() {
      None
    } else {
      Some(
        paths
          .iter()
          .map(|p| parse_path_route(p))
          .collect::<Result<_, _>>()?,
      )
    },
    tunnel: flag(tunnel, no_tunnel),
    internal: flag(internal, no_internal),
  };
  let mut spec = route_add_spec(old, args)?;
  list_edits::apply_path_edits(&mut spec.paths, &add_path, &rm_path)?;
  route_rules::apply_path_redirect_edits(
    &mut spec.path_redirects,
    &add_path_redirect,
    &rm_path_redirect,
    clear_path_redirects,
  )?;
  if unset_port {
    spec.port = None;
  }
  if unset_tls_cert {
    spec.tls_cert = None;
    spec.tls_key = None;
  } else if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
    spec.tls_cert = Some(cert);
    spec.tls_key = Some(key);
  }
  if unset_tunnel_origin || tunnel_origin.is_some() {
    spec.tunnel_origin = tunnel_origin;
  }
  protection.set(&mut spec);
  let target_service = spec.service.clone();
  let target_host = spec.hostname.clone();
  let mut plan_changes = vec![Change::UpsertRoute {
    spec,
    basic_auth: None,
    sso_account: None,
  }];
  if primary || no_primary {
    if target_service.is_empty() {
      return Err(
        ApiError::invalid("只有指向服务的路由才能设为主域名").into(),
      );
    }
    let mut svc_spec = c
      .get::<ServiceView>(&format!(
        "/api/services/{}",
        seg(&target_service)
      ))
      .await?
      .spec;
    if primary {
      svc_spec.primary_domain = Some(target_host);
    } else if svc_spec.primary_domain.as_deref()
      == Some(target_host.as_str())
    {
      svc_spec.primary_domain = None;
    }
    plan_changes.push(Change::UpsertService {
      no_defaults: false,
      name: target_service,
      spec: svc_spec,
      adopt: None,
      pins: None,
      commit: None,
      migrate: None,
    });
  }
  changes(c, plan_changes, apply, j).await
}
