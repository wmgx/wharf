use std::fmt::Write;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use wharf_api_types::{
  ApiError,
  spec::{GatewayKind, GatewaySpec, RouteSpec},
};

use super::Net;
use crate::world::World;

/// 路由级网页脚本注入（`wharf_inject` 插件）渲染参数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteInject {
  pub js: String,
  pub paths: Vec<String>,
  pub auth_only: bool,
  pub private_cache: bool,
  pub core: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_site_inject(
  world: &World,
  net: &Net,
  gateway_name: &str,
  gateway: &GatewaySpec,
  host: &str,
  route: &RouteSpec,
  gate_core: Option<&str>,
  direct_core: Option<String>,
) -> Result<Option<SiteInject>, ApiError> {
  if gateway.kind != GatewayKind::Caddy {
    return Ok(None);
  }
  let Some(spec) = route.inject.as_ref() else {
    return Ok(None);
  };
  let private_cache = route.auth
    || route.oidc_bearer.is_some()
    || route.uses_share_gate()
    || route.sso.as_ref().is_some_and(|s| !s.public);
  let core = if spec.auth_only {
    if crate::gate::is_core_host(world, net, host) {
      return Err(ApiError::invalid(
        "控制面自己的域名不能开启仅登录可见的脚本注入",
      ));
    }
    let login_url = net.gate_login.as_ref().filter(|u| {
      u.starts_with("https://") || u.starts_with("http://")
    });
    let same_gw_core = login_url
      .and_then(|u| reqwest::Url::parse(u).ok())
      .and_then(|u| u.host_str().map(str::to_string))
      .and_then(|h| world.routes.get(&h))
      .filter(|r| {
        world.route_gateways(&r.spec).contains(&gateway_name)
      })
      .map(|r| {
        world.route_upstream(net, gateway, &r.spec.hostname, &r.spec)
      })
      .transpose()?
      .map(|u| format!("http://{u}"));
    let resolved = gate_core
      .map(str::to_string)
      .or(same_gw_core)
      .or(direct_core)
      .or_else(|| login_url.cloned());
    if net.gate_public.is_none() || resolved.is_none() {
      return Err(
        ApiError::invalid(
          "找不到控制面门禁配置，无法开启仅登录可见的脚本注入",
        )
        .with_hint(
          "先给控制面加一个域名，或让网关所在机器与控制面连通",
        ),
      );
    }
    resolved
  } else {
    None
  };
  Ok(Some(SiteInject {
    js: spec.js.clone(),
    paths: spec.paths.clone(),
    auth_only: spec.auth_only,
    private_cache,
    core,
  }))
}

pub(super) fn render_inject(
  out: &mut String,
  inject: &SiteInject,
  gate_public: Option<&str>,
  gate_prev_public: Option<&str>,
  revocation_key: Option<&str>,
) {
  let _ = writeln!(
    out,
    "\twharf_inject {{\n\t\tscript_base64 {}",
    URL_SAFE_NO_PAD.encode(inject.js.as_bytes()),
  );
  if !inject.paths.is_empty() {
    let _ = writeln!(out, "\t\tpaths {}", inject.paths.join(" "));
  }
  if inject.auth_only {
    out.push_str("\t\tauth_only\n");
    if let Some(pub_key) = gate_public {
      let _ = writeln!(out, "\t\tpublic_key {pub_key}");
    }
    if let Some(prev) = gate_prev_public {
      let _ = writeln!(out, "\t\tprev_public_key {prev}");
    }
    if let Some(core) = &inject.core {
      let _ = writeln!(out, "\t\tcore {core}");
    }
    if let Some(key) = revocation_key {
      let _ = writeln!(out, "\t\trevocation_key {key}");
    }
    if let Some(interval) = crate::gate::revocations::poll_interval()
    {
      let _ = writeln!(out, "\t\trevocation_interval {interval}s");
    }
  } else if inject.private_cache {
    out.push_str("\t\tprivate_cache\n");
  }
  out.push_str("\t}\n");
}

#[cfg(test)]
#[path = "inject_tests.rs"]
mod tests;
