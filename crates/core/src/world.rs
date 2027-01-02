//! 期望状态的内存表示：从数据库读出来，叠加 plan 请求里的修改，再整体校验。

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  agent::TRIAL_PROJECT_PREFIX,
  spec::{
    AcmeCaProvider, AcmeChallenge, AdoptSpec, BookmarkSpec,
    BuildSource, Change, EdgeAppSpec, Fleet, GatewayKind,
    GatewaySpec, GatewayTls, LinkMode, ManagedDnsSpec,
    RemoveServiceRoutes, RouteDnsMode, RouteSpec, ServerSettings,
    ServiceSpec, Source, TunnelOriginSpec, UpstreamProtocol,
  },
  validate_name,
};

use crate::{
  caddy_validate::{
    check_custom_caddy_boundaries, check_error_page,
    check_route_error_page, normalize_well_known_key, redirect_host,
    sso_header_name, valid_http_method, valid_redirect_status,
    valid_upstream, validate_allow_ip_entry, validate_default_path,
    validate_gateway, validate_path_redirect,
    validate_referer_pattern, validate_rewrite_target,
    validate_route_cors, validate_route_headers,
    validate_route_hostname, validate_route_path,
    validate_upstream_retry, validate_well_known,
  },
  db::{ResourceRow, Write, json_err},
};

mod build;
mod changes;
mod display;
mod dns;
mod fleet;
mod gateways;
mod ports;
mod routes;
mod runtime;
mod servers;
mod service;
mod validation;
mod writes;

pub use build::{check_code_source, git_ref};
pub(crate) use display::normalize_service_tag;
pub use dns::{
  edge_owner, effective_dns_ttl, effective_dns_ttl_for,
  resolve_dns_ttl,
};
pub use gateways::gateway_project;
pub(crate) use ports::{gateway_ports, is_reserved_host_port};
pub use routes::{
  is_wildcard_hostname, normalize_hostname, normalize_route_hostname,
};
pub(crate) use runtime::validate_limits;
pub use servers::server_not_found;

use display::{
  normalize_display_metadata, validate_display_metadata,
  validate_tags,
};
use fleet::check_bookmark;
use gateways::{
  validate_gateway_proxies, validate_gateways, validate_tunnel_origin,
};
use routes::normalize_route_rules;
use runtime::{normalize_runtime_options, validate_deploy_options};
use servers::{validate_baseline, validate_lan_addrs};
use service::validate_service;

pub const KIND_SERVER: &str = "server";
pub const KIND_SERVICE: &str = "service";
pub const KIND_GATEWAY: &str = "gateway";
pub const KIND_ROUTE: &str = "route";
pub const KIND_EDGE: &str = "edge";
pub const KIND_BOOKMARK: &str = "bookmark";
pub const KIND_ACTION_SET: &str = "action_set";
pub const KIND_EGRESS_PROXY: &str = "egress_proxy";
pub const KIND_VAR: &str = "var";
pub const KIND_DNS: &str = "dns";

/// 网关的 compose project 名前缀，服务名不能用。
pub const GATEWAY_PROJECT_PREFIX: &str = "wharf-gw-";
/// 自动分配的宿主机端口范围。
pub const HOST_PORTS: std::ops::RangeInclusive<u16> = 20000..=29999;

#[derive(Debug, Clone, PartialEq)]
pub struct ServerRow {
  pub settings: ServerSettings,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceRow {
  pub instance_id: String,
  pub frozen_defaults: wharf_api_types::spec::ServiceDefaults,
  pub host_groups: BTreeMap<String, u32>,
  pub spec: ServiceSpec,
  /// 端口名 → 宿主机端口。
  pub host_ports: BTreeMap<String, u16>,
  /// 还没完成的导入：第一次部署成功后清掉，记进导入记录。存在 meta 里，不是用户配置。
  pub import: Option<AdoptSpec>,
  /// 计划时固定的镜像版本：镜像 → `sha256:…`（image 来源）。存在 meta 里，只有检查更新才换。
  pub pins: BTreeMap<String, String>,
  /// 计划时固定的 commit（git 构建来源）。存在 meta 里，只有检查更新才换。
  pub commit: Option<String>,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GatewayRow {
  pub spec: GatewaySpec,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EdgeRow {
  pub spec: EdgeAppSpec,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActionSetRow {
  pub spec: wharf_api_types::service_actions::ActionSet,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EgressProxyRow {
  pub spec: wharf_api_types::egress::EgressProxy,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VarRow {
  pub value: String,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BookmarkRow {
  pub spec: BookmarkSpec,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteRow {
  pub id: String,
  pub spec: RouteSpec,
  pub version: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsRecordRow {
  pub spec: ManagedDnsSpec,
  pub version: u64,
}

pub const BACKUP_DEFAULT_DNS_TTL: u32 = 60;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct World {
  pub servers: BTreeMap<String, ServerRow>,
  pub services: BTreeMap<String, ServiceRow>,
  pub gateways: BTreeMap<String, GatewayRow>,
  pub edge_apps: BTreeMap<String, EdgeRow>,
  pub bookmarks: BTreeMap<String, BookmarkRow>,
  pub vars: BTreeMap<String, VarRow>,
  pub action_sets: BTreeMap<String, ActionSetRow>,
  pub egress_proxies: BTreeMap<String, EgressProxyRow>,
  /// key 是 hostname。
  pub routes: BTreeMap<String, RouteRow>,
  /// key 是纯 DNS 记录 id。
  pub dns_records: BTreeMap<String, DnsRecordRow>,
}

pub fn new_id(prefix: &str) -> String {
  let mut bytes = [0u8; 6];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  format!("{prefix}_{}", hex::encode(bytes))
}

pub fn new_service_instance_id() -> String {
  let mut bytes = [0; 8];
  getrandom::fill(&mut bytes).expect("随机数不可用");
  format!("svc_{}", hex::encode(bytes))
}

impl World {
  pub fn from_rows(rows: Vec<ResourceRow>) -> Result<Self, ApiError> {
    let mut world = World::default();
    for row in rows {
      let version = row.version;
      match row.kind.as_str() {
        KIND_SERVER => {
          world.servers.insert(
            row.name,
            ServerRow {
              settings: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_SERVICE => {
          world.services.insert(
            row.name,
            ServiceRow {
              instance_id: row.meta["instance_id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              frozen_defaults: serde_json::from_value(
                row.meta["frozen_defaults"].clone(),
              )
              .unwrap_or_default(),
              host_groups: serde_json::from_value(
                row.meta["host_groups"].clone(),
              )
              .unwrap_or_default(),
              host_ports: serde_json::from_value(
                row.meta["host_ports"].clone(),
              )
              .unwrap_or_default(),
              import: serde_json::from_value(
                row.meta["import"].clone(),
              )
              .unwrap_or_default(),
              pins: serde_json::from_value(row.meta["pins"].clone())
                .unwrap_or_default(),
              commit: row.meta["commit"].as_str().map(str::to_string),
              version,
            },
          );
        }
        KIND_GATEWAY => {
          world.gateways.insert(
            row.name,
            GatewayRow {
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_ROUTE => {
          world.routes.insert(
            row.name,
            RouteRow {
              id: row.meta["id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_EDGE => {
          world.edge_apps.insert(
            row.name,
            EdgeRow {
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_ACTION_SET => {
          world.action_sets.insert(
            row.name,
            ActionSetRow {
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_EGRESS_PROXY => {
          world.egress_proxies.insert(
            row.name,
            EgressProxyRow {
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_VAR => {
          world.vars.insert(
            row.name,
            VarRow {
              value: serde_json::from_value(
                row.spec["value"].clone(),
              )
              .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_BOOKMARK => {
          world.bookmarks.insert(
            row.name,
            BookmarkRow {
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        KIND_DNS => {
          world.dns_records.insert(
            row.name,
            DnsRecordRow {
              spec: serde_json::from_value(row.spec)
                .map_err(json_err)?,
              version,
            },
          );
        }
        other => tracing::warn!("未知资源类型 {other}，忽略"),
      }
    }
    Ok(world)
  }

  pub fn service_instances(&self) -> BTreeMap<String, String> {
    self
      .services
      .iter()
      .map(|(name, row)| {
        (format!("{KIND_SERVICE}/{name}"), row.instance_id.clone())
      })
      .collect()
  }

  /// 每个资源的版本，`kind/name` → version。
  pub fn versions(&self) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (name, r) in &self.servers {
      out.insert(format!("{KIND_SERVER}/{name}"), r.version);
    }
    for (name, r) in &self.services {
      out.insert(format!("{KIND_SERVICE}/{name}"), r.version);
    }
    for (name, r) in &self.gateways {
      out.insert(format!("{KIND_GATEWAY}/{name}"), r.version);
    }
    for (name, r) in &self.routes {
      out.insert(format!("{KIND_ROUTE}/{name}"), r.version);
    }
    for (name, r) in &self.edge_apps {
      out.insert(format!("{KIND_EDGE}/{name}"), r.version);
    }
    for (id, r) in &self.bookmarks {
      out.insert(format!("{KIND_BOOKMARK}/{id}"), r.version);
    }
    for (name, row) in &self.action_sets {
      out.insert(format!("{KIND_ACTION_SET}/{name}"), row.version);
    }
    for (name, row) in &self.egress_proxies {
      out.insert(format!("{KIND_EGRESS_PROXY}/{name}"), row.version);
    }
    for (name, row) in &self.vars {
      out.insert(format!("{KIND_VAR}/{name}"), row.version);
    }
    for (id, row) in &self.dns_records {
      out.insert(format!("{KIND_DNS}/{id}"), row.version);
    }
    out
  }
}

#[cfg(test)]
mod tests;
