use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use futures_util::{StreamExt, stream};
use serde::Deserialize;
use wharf_api_types::{
  ApiError, ErrorCode,
  external::{DnsDiscoverItem, DnsDiscoverMode, DnsDiscoverResponse},
  spec::{GatewayKind, ManagedDnsType},
  view::{DnsRecordView, Perm},
};
use wharf_providers::{DnsCapabilities, ZoneRemoteRecord};

use crate::{
  api::ApiResult,
  auth::Auth,
  db, planner,
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
  world::DnsRecordRow,
};

use super::{normalize_id, resolve};

pub(super) fn require_global(
  auth: &Auth,
  what: &str,
) -> Result<(), ApiError> {
  if let Some(services) = &auth.services {
    return Err(crate::token_scope::forbidden(
      &auth.name,
      services,
      &format!("；{what}需要全局令牌"),
    ));
  }
  Ok(())
}

fn record_view(
  snap: &Snapshot,
  net: &Net,
  id: &str,
  row: &DnsRecordRow,
) -> DnsRecordView {
  let (resolved_content, resolve_error) =
    match resolve(id, &row.spec, net) {
      Ok(r) => (Some(r.content), None),
      Err(e) => (None, Some(e.message)),
    };
  let (account, zone) = snap
    .account_for(&row.spec.hostname)
    .map(|(a, z)| (Some(a.name.clone()), Some(z)))
    .unwrap_or((None, None));
  DnsRecordView {
    id: id.to_string(),
    spec: row.spec.clone(),
    resolved_content,
    resolve_error,
    account,
    zone,
    version: row.version,
  }
}

#[derive(Deserialize)]
pub struct ListQuery {
  host: Option<String>,
  #[serde(rename = "type")]
  record_type: Option<String>,
  zone: Option<String>,
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<ListQuery>,
) -> ApiResult<Vec<DnsRecordView>> {
  auth.require(Perm::Read)?;
  require_global(&auth, "DNS 记录管理")?;
  let filter_type = q
    .record_type
    .as_deref()
    .map(|raw| {
      ManagedDnsType::parse(raw).ok_or_else(|| {
        ApiError::invalid(format!("不支持的 DNS 记录类型 '{raw}'"))
      })
    })
    .transpose()?;
  let filter_host =
    q.host.as_deref().map(|h| h.trim().to_ascii_lowercase());
  let filter_zone =
    q.zone.as_deref().map(|z| z.trim().to_ascii_lowercase());
  let snap = snapshot::load(&s.db).await?;
  let net = snap.net(&snap.world);
  let items = snap
    .world
    .dns_records
    .iter()
    .filter(|(_, row)| {
      filter_type.is_none_or(|ty| row.spec.record_type == ty)
        && filter_host
          .as_deref()
          .is_none_or(|h| row.spec.hostname == h)
    })
    .map(|(id, row)| record_view(&snap, &net, id, row))
    .filter(|v| {
      filter_zone
        .as_deref()
        .is_none_or(|z| v.zone.as_deref().is_some_and(|vz| vz == z))
    })
    .collect();
  Ok(Json(items))
}

pub async fn get(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<DnsRecordView> {
  auth.require(Perm::Read)?;
  require_global(&auth, "DNS 记录管理")?;
  let id = normalize_id(&id)?;
  let snap = snapshot::load(&s.db).await?;
  let row = snap.world.dns_records.get(&id).ok_or_else(|| {
    ApiError::not_found(format!("DNS 记录 {id} 不存在"))
      .suggest("wharf network dns list")
  })?;
  let net = snap.net(&snap.world);
  Ok(Json(record_view(&snap, &net, &id, row)))
}

#[derive(Deserialize)]
pub struct DiscoverQuery {
  account: Option<String>,
  zone: Option<String>,
  #[serde(default)]
  only_servers: bool,
}

pub(crate) fn classify_discovered(
  snap: &Snapshot,
  net: &Net,
  account: &str,
  zone: &str,
  caps: DnsCapabilities,
  records: Vec<ZoneRemoteRecord>,
  only_servers: bool,
) -> Vec<DnsDiscoverItem> {
  let owned_remote: BTreeSet<(&str, &str, &str)> = snap
    .owned
    .iter()
    .map(|o| {
      (o.account.as_str(), o.scope.as_str(), o.remote_id.as_str())
    })
    .collect();
  let mut out = Vec::new();
  for entry in records {
    let rec = entry.record;
    if (caps.supports_comment
      && rec
        .marker
        .as_deref()
        .is_some_and(|m| m.starts_with("wharf:")))
      || owned_remote.contains(&(
        account,
        rec.scope.as_str(),
        rec.remote_id.as_str(),
      ))
    {
      continue;
    }
    let Some(ty_str) = rec.canonical["type"].as_str() else {
      continue;
    };
    let Some(record_type) = ManagedDnsType::parse(ty_str) else {
      continue;
    };
    if record_type == ManagedDnsType::Txt
      && entry.hostname.starts_with("_acme-challenge.")
    {
      continue;
    }
    let content = rec.canonical["content"]
      .as_str()
      .unwrap_or_default()
      .to_string();
    let ttl = rec.canonical["ttl"]
      .as_u64()
      .map_or(caps.default_ttl, |ttl| ttl as u32);
    let proxied = rec.canonical["proxied"].as_bool().unwrap_or(false);
    let priority = rec.canonical["priority"]
      .as_u64()
      .and_then(|n| u16::try_from(n).ok());
    let weight = rec.canonical["weight"]
      .as_u64()
      .and_then(|n| u16::try_from(n).ok());
    let port = rec.canonical["port"]
      .as_u64()
      .and_then(|n| u16::try_from(n).ok());
    let matched_server = match record_type {
      ManagedDnsType::A | ManagedDnsType::Aaaa => net
        .public_ip
        .iter()
        .find_map(|(srv, ip)| (ip == &content).then(|| srv.clone())),
      _ => None,
    };
    let matched_gateway = if let Some(srv) = &matched_server {
      let caddies: Vec<&String> = snap
        .world
        .gateways
        .iter()
        .filter(|(_, g)| {
          g.spec.kind == GatewayKind::Caddy && g.spec.server == *srv
        })
        .map(|(n, _)| n)
        .collect();
      if caddies.len() == 1 {
        Some(caddies[0].clone())
      } else {
        caddies
          .into_iter()
          .find(|n| snap.world.gateways[*n].spec.default)
          .cloned()
      }
    } else if record_type == ManagedDnsType::Cname {
      snap.tunnels.iter().find_map(|(gw, t)| {
        (planner::tunnel_target(&t.tunnel_id) == content)
          .then(|| gw.clone())
      })
    } else {
      None
    };
    if only_servers
      && matched_server.is_none()
      && matched_gateway.is_none()
    {
      continue;
    }
    let conflict_with =
      if snap.world.routes.contains_key(&entry.hostname) {
        Some(format!("route/{}", entry.hostname))
      } else if let Some((app, _)) =
        snap.world.edge_domain(&entry.hostname)
      {
        Some(format!("edge/{app}"))
      } else {
        None
      };
    let suggested_mode = if conflict_with.is_none()
      && (matched_server.is_some() || matched_gateway.is_some())
      && matches!(
        record_type,
        ManagedDnsType::A
          | ManagedDnsType::Aaaa
          | ManagedDnsType::Cname
      ) {
      DnsDiscoverMode::Route
    } else {
      DnsDiscoverMode::Dns
    };
    out.push(DnsDiscoverItem {
      account: account.to_string(),
      zone: zone.to_string(),
      remote_id: rec.remote_id,
      hostname: entry.hostname,
      record_type,
      content,
      ttl,
      proxied,
      priority,
      weight,
      port,
      matched_server,
      matched_gateway,
      conflict_with,
      suggested_mode,
    });
  }
  out.sort_by(|a, b| {
    (&a.hostname, a.record_type, &a.remote_id).cmp(&(
      &b.hostname,
      b.record_type,
      &b.remote_id,
    ))
  });
  out
}

pub async fn discover(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<DiscoverQuery>,
) -> ApiResult<DnsDiscoverResponse> {
  auth.require(Perm::Read)?;
  require_global(&auth, "解析记录发现")?;
  let snap = snapshot::load(&s.db).await?;
  let filter_zone =
    q.zone.as_deref().map(|z| z.trim().to_ascii_lowercase());
  let accounts: Vec<db::AccountRow> = match &q.account {
    Some(name) => {
      let row = snap
        .accounts
        .iter()
        .find(|a| a.name == *name)
        .cloned()
        .ok_or_else(|| {
          ApiError::not_found(format!("厂商账号 {name} 不存在"))
            .suggest("wharf ops account list")
        })?;
      vec![row]
    }
    None => snap.accounts.clone(),
  };
  let mut jobs = Vec::new();
  for account in accounts {
    for zone in &account.zones {
      if filter_zone
        .as_deref()
        .is_some_and(|want| !zone.eq_ignore_ascii_case(want))
      {
        continue;
      }
      jobs.push((account.clone(), zone.clone()));
    }
  }
  if jobs.is_empty() {
    if let Some(zone) = &filter_zone {
      return Err(
        ApiError::not_found(format!("没有账号管理 zone '{zone}'"))
          .suggest("wharf ops account list")
          .into(),
      );
    }
    return Ok(Json(DnsDiscoverResponse {
      items: vec![],
      warnings: vec!["尚未添加厂商账号".into()],
    }));
  }
  let strict = q.account.is_some() || filter_zone.is_some();
  let results = tokio::time::timeout(
    Duration::from_secs(25),
    stream::iter(jobs.into_iter().map(
      |(account, zone)| async move {
        let provider = snapshot::dns_provider(&account)?;
        let caps = provider.capabilities();
        if !caps.supports_zone_list {
          return Err(ApiError::invalid(format!(
            "账号 {} 不支持列出 zone 全量记录",
            account.name
          )));
        }
        let recs = snapshot::with_timeout_for(
          &account.kind,
          &format!("读取 {zone} 的解析记录"),
          provider.list_zone_records(&zone),
        )
        .await?;
        Ok::<_, ApiError>((account.name, zone, caps, recs))
      },
    ))
    .buffer_unordered(4)
    .collect::<Vec<_>>(),
  )
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Timeout, "拉取解析记录超时（25 秒）")
      .with_hint("传 --zone <域名> 缩小查询范围后重试")
  })?;
  let net = snap.net(&snap.world);
  let mut items = Vec::new();
  let mut warnings = Vec::new();
  for res in results {
    match res {
      Ok((account, zone, caps, records)) => {
        items.extend(classify_discovered(
          &snap,
          &net,
          &account,
          &zone,
          caps,
          records,
          q.only_servers,
        ));
      }
      Err(err) if strict => return Err(err.into()),
      Err(err) => warnings.push(err.message),
    }
  }
  items.sort_by(|a, b| {
    (&a.hostname, a.record_type, &a.remote_id).cmp(&(
      &b.hostname,
      b.record_type,
      &b.remote_id,
    ))
  });
  Ok(Json(DnsDiscoverResponse { items, warnings }))
}
