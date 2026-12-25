use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{Json, extract::State};
use wharf_api_types::{
  ApiError, ErrorCode,
  external::MigrateZoneRequest,
  plan::{Plan, PlanRequest},
  spec::{
    Change, GatewayKind, LinkMode, ManagedDnsSpec, RouteDnsMode,
    RouteSpec, SsoMode,
  },
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db, planner,
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
};

use super::{
  default_id, handlers::require_global, normalize_dns_hostname,
  normalize_id,
};

fn in_zone(host: &str, zone: &str) -> bool {
  host == zone
    || host.strip_suffix(zone).is_some_and(|p| p.ends_with('.'))
}

fn replace_zone(host: &str, from: &str, to: &str) -> Option<String> {
  if host == from {
    Some(to.to_string())
  } else {
    host
      .strip_suffix(from)
      .filter(|p| p.ends_with('.'))
      .map(|prefix| format!("{prefix}{to}"))
  }
}

fn resolve_zone_selector(
  raw: &str,
  from: &str,
) -> Result<String, ApiError> {
  let item = raw.trim().trim_end_matches('.').to_ascii_lowercase();
  if item.is_empty() {
    return Err(ApiError::invalid("域名筛选条件不能为空"));
  }
  if in_zone(&item, from) {
    Ok(item)
  } else {
    Ok(format!("{item}.{from}"))
  }
}

pub(super) fn build_migrate_zone_changes(
  snap: &Snapshot,
  net: &Net,
  gate_key_hosts: &BTreeSet<String>,
  req: &MigrateZoneRequest,
) -> Result<(Vec<Change>, Vec<String>), ApiError> {
  let from = normalize_dns_hostname(&req.from)?;
  let to = normalize_dns_hostname(&req.to)?;
  if from == to {
    return Err(ApiError::invalid("新旧根域名不能相同"));
  }
  if in_zone(&from, &to) || in_zone(&to, &from) {
    return Err(ApiError::invalid("新旧根域名不能互为上下级域名"));
  }
  let all_routes: BTreeSet<String> = snap
    .world
    .routes
    .keys()
    .filter(|h| in_zone(h, &from))
    .cloned()
    .collect();
  let all_dns: BTreeMap<String, &ManagedDnsSpec> = if req.include_dns
  {
    snap
      .world
      .dns_records
      .iter()
      .filter(|(_, r)| in_zone(&r.spec.hostname, &from))
      .map(|(id, r)| (id.clone(), &r.spec))
      .collect()
  } else {
    BTreeMap::new()
  };
  let all_hosts: BTreeSet<String> = all_routes
    .iter()
    .cloned()
    .chain(all_dns.values().map(|s| s.hostname.clone()))
    .collect();
  let only: BTreeSet<String> = req
    .only
    .iter()
    .map(|item| resolve_zone_selector(item, &from))
    .collect::<Result<_, _>>()?;
  let exclude: BTreeSet<String> = req
    .exclude
    .iter()
    .map(|item| resolve_zone_selector(item, &from))
    .collect::<Result<_, _>>()?;
  for sel in only.iter().chain(&exclude) {
    if !all_hosts.contains(sel) {
      return Err(
        ApiError::not_found(format!(
          "在 {from} 下没有找到指定的域名 {sel}"
        ))
        .suggest("wharf route list"),
      );
    }
  }
  let selected_routes: Vec<String> = all_routes
    .into_iter()
    .filter(|h| {
      (only.is_empty() || only.contains(h)) && !exclude.contains(h)
    })
    .collect();
  let selected_dns: Vec<(String, &ManagedDnsSpec)> = all_dns
    .into_iter()
    .filter(|(_, s)| {
      (only.is_empty() || only.contains(&s.hostname))
        && !exclude.contains(&s.hostname)
    })
    .collect();
  if selected_routes.is_empty() && selected_dns.is_empty() {
    return Err(
      ApiError::not_found(format!("没有找到可迁移的 {from} 路由"))
        .suggest("wharf route list"),
    );
  }

  let mut blockers: Vec<String> = Vec::new();
  let mut hints: BTreeSet<String> = BTreeSet::new();
  for host in &selected_routes {
    let route = &snap.world.routes[host].spec;
    let new_host = replace_zone(host, &from, &to).unwrap();
    if snap.world.routes.contains_key(&new_host)
      || snap.world.edge_domain(&new_host).is_some()
    {
      blockers.push(format!("{host} → 目标域名 {new_host} 已存在"));
    }
    if crate::gate::is_core_host(&snap.world, net, host) {
      blockers.push(format!(
        "{host} → 是控制面自身入口，不能随换根域名批量迁移"
      ));
      hints.insert(format!("--exclude {host}"));
    }
    if route.sso.as_ref().is_some_and(|s| s.mode == SsoMode::Oidc) {
      blockers.push(format!(
        "{host} → 开启了 OIDC，client_id 和密钥绑定旧域名"
      ));
      hints.insert(format!("--exclude {host}"));
    }
    if route.auth {
      let secret = crate::render::route_auth_secret(&new_host);
      if !snap.secrets.contains_key(&secret) {
        blockers.push(format!(
          "{host} → 开启了登录保护，缺少新域名密钥 {secret}"
        ));
        hints.insert(format!("wharf secret set {secret}"));
      }
    }
    if route.expires_at.is_some() {
      blockers.push(format!("{host} → 是临时分享路由"));
      hints.insert(format!("--exclude {host}"));
    }
    if route.redirect.is_some() {
      blockers.push(format!("{host} → 本身已是跳转路由"));
      hints.insert(format!("--exclude {host}"));
    }
    if !req.no_redirect {
      let uses_tunnel =
        snap.world.route_gateways(route).iter().any(|gw| {
          snap.world.gateways.get(*gw).is_some_and(|g| {
            g.spec.kind == GatewayKind::CloudflareTunnel
          })
        });
      if uses_tunnel {
        blockers.push(format!(
          "{host} → 走 Cloudflare 隧道，不支持旧域名 301 跳转"
        ));
        hints.insert("加 --no-redirect 或先切 Caddy 网关".into());
      }
      if route.internal {
        blockers
          .push(format!("{host} → 内网域名不支持保留 301 跳转"));
        hints.insert(format!("加 --no-redirect 或 --exclude {host}"));
      }
    }
  }
  let mut dns_moves: Vec<(String, String, ManagedDnsSpec)> =
    Vec::new();
  let mut planned_dns_ids: BTreeSet<String> = BTreeSet::new();
  for (old_id, spec) in &selected_dns {
    let new_host = replace_zone(&spec.hostname, &from, &to).unwrap();
    let new_id =
      if let Some(rest) = old_id.strip_prefix(&spec.hostname) {
        format!("{new_host}{rest}")
      } else {
        default_id(&new_host, spec.record_type)
      };
    let new_id = normalize_id(&new_id)?;
    if snap.world.dns_records.contains_key(&new_id)
      || !planned_dns_ids.insert(new_id.clone())
    {
      blockers
        .push(format!("dns/{old_id} → 目标记录 ID {new_id} 已存在"));
    }
    let mut new_spec = (*spec).clone();
    new_spec.hostname = new_host;
    dns_moves.push((old_id.clone(), new_id, new_spec));
  }
  if !blockers.is_empty() {
    let hint = if hints.is_empty() {
      "处理冲突域名或使用 --exclude 排除后重试".into()
    } else {
      hints.into_iter().collect::<Vec<_>>().join("；")
    };
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("换根域名被阻断：{}", blockers.join("；")),
      )
      .with_hint(hint),
    );
  }

  let mut changes = Vec::new();
  let mut warnings = Vec::new();
  let mut used_gateways = BTreeSet::new();
  let mut needs_to_account = false;
  for host in &selected_routes {
    let old = &snap.world.routes[host].spec;
    let new_host = replace_zone(host, &from, &to).unwrap();
    if old.dns != RouteDnsMode::Manual {
      needs_to_account = true;
    }
    for gw in snap.world.route_gateways(old) {
      used_gateways.insert(gw.to_string());
    }
    let mut new_spec = old.clone();
    new_spec.hostname = new_host.clone();
    changes.push(Change::UpsertRoute {
      spec: new_spec,
      basic_auth: None,
      sso_account: None,
    });
    if req.no_redirect {
      changes.push(Change::RemoveRoute {
        hostname: host.clone(),
      });
    } else {
      changes.push(Change::UpsertRoute {
        spec: RouteSpec {
          hostname: host.clone(),
          service: String::new(),
          upstream: None,
          port: None,
          gateway: old.gateway.clone(),
          backup_gateway: old.backup_gateway.clone(),
          failover_minutes: old.failover_minutes,
          dns_ttl: old.dns_ttl,
          dns: old.dns,
          sso: None,
          auth: false,
          paths: vec![],
          caddy: None,
          caddy_file: None,
          link: LinkMode::Auto,
          redirect: Some(format!("https://{new_host}")),
          rate_limit: None,
          block_scanners: false,
          internal: false,
          core_mesh_only: false,
          cf_origin_only: false,
          expires_at: None,
          ..Default::default()
        },
        basic_auth: None,
        sso_account: None,
      });
    }
    for (account, linked_host) in &snap.account_links {
      if linked_host == host {
        warnings.push(format!(
          "旧域名 {host} 关联了代登录账号 {account}，迁移后请执行 wharf network sso account link {account} {new_host}"
        ));
      }
    }
    if gate_key_hosts.contains(host) {
      warnings.push(format!(
        "旧域名 {host} 存在门禁访问凭证，迁移后请按需更新 gate key 到 {new_host}"
      ));
    }
    if old.caddy.as_deref().is_some_and(|c| c.contains(host)) {
      warnings.push(format!(
        "路由 {host} 的自定义 Caddy 配置中出现旧域名，请核对是否需要改为 {new_host}"
      ));
    }
  }
  for (old_id, new_id, new_spec) in dns_moves {
    needs_to_account = true;
    changes.push(Change::UpsertDnsRecord {
      id: new_id,
      spec: new_spec,
    });
    changes.push(Change::RemoveDnsRecord { id: old_id });
  }
  if needs_to_account && snap.account_for(&to).is_none() {
    warnings.push(format!(
      "没有厂商账号管理新根域 {to}，新域名 DNS 需自行配置或先执行 wharf ops account add"
    ));
  }
  for gw in used_gateways {
    if let Some(row) = snap.world.gateways.get(&gw)
      && row.spec.wildcard.iter().any(|z| z == &from)
      && !row.spec.wildcard.iter().any(|z| z == &to)
    {
      warnings.push(format!(
        "网关 {gw} 仅开启了 *.{from} 泛域名证书，建议按需执行 wharf gateway wildcard {gw} --zone {to}"
      ));
    }
  }
  let edge_in_from: Vec<String> = snap
    .world
    .edge_apps
    .values()
    .flat_map(|a| a.spec.domains.iter())
    .filter(|d| in_zone(d, &from))
    .cloned()
    .collect();
  if !edge_in_from.is_empty() {
    warnings.push(format!(
      "边缘应用自定义域名不随本命令迁移（{}），请用 wharf network edge domain 单独处理",
      edge_in_from.join("、")
    ));
  }
  Ok((changes, warnings))
}

fn load_gate_key_hosts(
  c: &rusqlite::Connection,
) -> Result<BTreeSet<String>, ApiError> {
  let mut stmt = c
    .prepare("SELECT hosts FROM gate_keys")
    .map_err(db::sql_err)?;
  let rows = stmt
    .query_map([], |r| r.get::<_, String>(0))
    .map_err(db::sql_err)?;
  let mut hosts = BTreeSet::new();
  for row in rows {
    let raw = row.map_err(db::sql_err)?;
    if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
      hosts.extend(list);
    }
  }
  Ok(hosts)
}

pub async fn migrate_zone(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<MigrateZoneRequest>,
) -> ApiResult<Plan> {
  auth.require(Perm::Plan)?;
  require_global(&auth, "换根域名")?;
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let gate_key_hosts = s.db.call(|c| load_gate_key_hosts(c)).await?;
  let (changes, extra_warnings) =
    build_migrate_zone_changes(&snap, &net, &gate_key_hosts, &req)?;
  let plan_req = PlanRequest {
    changes,
    note: req.note,
    ..Default::default()
  };
  let mut planned = planner::make_plan_inner(
    &s,
    plan_req,
    snap,
    true,
    auth.has(Perm::Admin),
  )
  .await?;
  for warning in extra_warnings {
    if !planned.plan.warnings.contains(&warning) {
      planned.plan.warnings.push(warning);
    }
  }
  planner::save(&s, &planned).await?;
  Ok(Json(planned.plan))
}
