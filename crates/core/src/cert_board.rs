//! 全集群证书看板、自带证书到期巡检与 Cloudflare Origin CA 签发入口。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::Duration,
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::sync::Semaphore;
use wharf_api_types::{
  spec::{AcmeChallenge, GatewayKind, GatewaySpec, GatewayTls},
  view::{
    CertBoardItem, CertBoardSummary, CertBoardView, CertHealth,
    CertSource, Perm,
  },
};

use crate::{
  api::ApiResult, auth::Auth, cert::PemCertInfo,
  link_cert::days_left, snapshot::Snapshot, state::AppState,
};

mod custom;
mod origin;
pub(crate) use custom::observe_custom_certificates;
pub use custom::{
  CUSTOM_CERT_ALERT_DAYS, custom_cert_expiries, doctor_checks,
  issues, require_gateway_certs_agent,
};
pub use origin::issue_origin_cert;

#[cfg(test)]
mod tests;

const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const PROBE_MAX_CONCURRENCY: usize = 10;
const PROBE_MAX_HOSTS: usize = 50;

#[derive(Debug, Default, Deserialize)]
pub struct CertListQuery {
  pub gateway: Option<String>,
  pub expiring_days: Option<i64>,
  #[serde(default)]
  pub include_internal: bool,
  #[serde(default)]
  pub probe: bool,
}

/// `GET /api/certs`：严格只读，聚合全集群证书状态。
pub async fn list(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<CertListQuery>,
) -> ApiResult<CertBoardView> {
  auth.require(Perm::Read)?;
  let snap = crate::snapshot::load(&state.db).await?;
  let now = Utc::now();
  let probed = if query.probe {
    probe_public_hosts(
      &snap,
      auth.services.as_ref(),
      query.gateway.as_deref(),
    )
    .await
  } else {
    BTreeMap::new()
  };
  let view =
    build_board(&snap, auth.services.as_ref(), &query, &probed, now);
  Ok(Json(view))
}

fn ca_label(spec: &GatewaySpec) -> String {
  match &spec.acme_ca {
    None => "letsencrypt".into(),
    Some(ca) => match ca.provider {
      wharf_api_types::spec::AcmeCaProvider::Custom => {
        ca.directory.clone().unwrap_or_else(|| "custom".into())
      }
      other => other.as_str().into(),
    },
  }
}

struct CertReading {
  issuer: Option<String>,
  expires_at: Option<DateTime<Utc>>,
  days_left: Option<i64>,
  status: CertHealth,
  detail: Option<String>,
}

fn pem_health(
  secret: &str,
  secrets: &BTreeMap<String, String>,
  warn_days: i64,
  now: DateTime<Utc>,
) -> CertReading {
  let Some(pem) = secrets.get(secret) else {
    return CertReading {
      issuer: None,
      expires_at: None,
      days_left: None,
      status: CertHealth::Error,
      detail: Some(format!("缺少证书密钥 {secret}")),
    };
  };
  let Some(info) = crate::cert::pem_info(pem) else {
    return CertReading {
      issuer: None,
      expires_at: None,
      days_left: None,
      status: CertHealth::Error,
      detail: Some(format!("密钥 {secret} 不是合法的 PEM 证书")),
    };
  };
  let days = days_left(info.not_after, now);
  let status = if days <= 0 {
    CertHealth::Expired
  } else if days <= warn_days {
    CertHealth::Expiring
  } else {
    CertHealth::Ok
  };
  let detail = (days <= 0).then(|| "证书已过期".into());
  CertReading {
    issuer: info.issuer,
    expires_at: Some(info.not_after),
    days_left: Some(days),
    status,
    detail,
  }
}

fn probed_or_cached(
  hosts: &[String],
  probed: &BTreeMap<String, PemCertInfo>,
  now: DateTime<Utc>,
) -> CertReading {
  for host in hosts {
    if let Some(info) = probed.get(host) {
      let days = days_left(info.not_after, now);
      let status = if days <= 0 {
        CertHealth::Expired
      } else if days < crate::cert::WARN_DAYS {
        CertHealth::Expiring
      } else {
        CertHealth::Ok
      };
      return CertReading {
        issuer: info.issuer.clone(),
        expires_at: Some(info.not_after),
        days_left: Some(days),
        status,
        detail: None,
      };
    }
    if let Some(meta) = crate::probe::cert_meta(host) {
      let days = days_left(meta.expires_at, now);
      let status = if days <= 0 {
        CertHealth::Expired
      } else if days < crate::cert::WARN_DAYS {
        CertHealth::Expiring
      } else {
        CertHealth::Ok
      };
      return CertReading {
        issuer: meta.issuer,
        expires_at: Some(meta.expires_at),
        days_left: Some(days),
        status,
        detail: None,
      };
    }
    if let Some(last) = crate::probe::last(host) {
      if let Some(days) = last.cert_days {
        let status = if days <= 0 {
          CertHealth::Expired
        } else if days < crate::cert::WARN_DAYS {
          CertHealth::Expiring
        } else {
          CertHealth::Ok
        };
        return CertReading {
          issuer: None,
          expires_at: None,
          days_left: Some(days),
          status,
          detail: None,
        };
      }
      if !last.ok {
        return CertReading {
          issuer: None,
          expires_at: None,
          days_left: None,
          status: CertHealth::Error,
          detail: Some(last.detail),
        };
      }
    }
  }
  CertReading {
    issuer: None,
    expires_at: None,
    days_left: None,
    status: CertHealth::Unknown,
    detail: None,
  }
}

async fn probe_public_hosts(
  snap: &Snapshot,
  scope: Option<&BTreeSet<String>>,
  gateway_filter: Option<&str>,
) -> BTreeMap<String, PemCertInfo> {
  let Ok(client) = reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(PROBE_TIMEOUT)
    .tls_info(true)
    .build()
  else {
    return BTreeMap::new();
  };
  let mut targets: BTreeMap<String, String> = BTreeMap::new();
  for (host, route) in &snap.world.routes {
    if route.spec.internal {
      continue;
    }
    if let Some(services) = scope
      && !crate::token_scope::route_spec_in_scope(
        services,
        &route.spec,
      )
    {
      continue;
    }
    let Some(gw_name) = snap.world.route_gateway(&route.spec) else {
      continue;
    };
    if gateway_filter.is_some_and(|g| g != gw_name) {
      continue;
    }
    let Some(gw) = snap.world.gateways.get(gw_name) else {
      continue;
    };
    if route.spec.tls_cert.is_some() || gw.spec.tls_cert.is_some() {
      continue;
    }
    if gw.spec.kind == GatewayKind::Caddy
      && gw.spec.tls != GatewayTls::Auto
    {
      continue;
    }
    let url = match gw.spec.https_port.filter(|p| *p != 443) {
      Some(port) if gw.spec.kind == GatewayKind::Caddy => {
        format!("https://{host}:{port}")
      }
      _ => format!("https://{host}"),
    };
    targets.insert(host.clone(), url);
    if targets.len() >= PROBE_MAX_HOSTS {
      break;
    }
  }
  if scope.is_none() && gateway_filter.is_none() {
    for app in snap.world.edge_apps.values() {
      for host in &app.spec.domains {
        if targets.len() >= PROBE_MAX_HOSTS {
          break;
        }
        targets
          .entry(host.clone())
          .or_insert_with(|| format!("https://{host}"));
      }
    }
  }
  let sem = Arc::new(Semaphore::new(PROBE_MAX_CONCURRENCY));
  let results = futures_util::future::join_all(
    targets.into_iter().map(|(host, url)| {
      let client = client.clone();
      let sem = sem.clone();
      async move {
        let Ok(_permit) = sem.acquire_owned().await else {
          return None;
        };
        let resp = client.get(&url).send().await.ok()?;
        let der = resp
          .extensions()
          .get::<reqwest::tls::TlsInfo>()?
          .peer_certificate()?;
        let info = crate::cert::inspect_der(der)?;
        crate::probe::record_cert_meta(
          &host,
          info.issuer.clone(),
          info.not_after,
        );
        Some((host, info))
      }
    }),
  )
  .await;
  results.into_iter().flatten().collect()
}

pub(crate) fn build_board(
  snap: &Snapshot,
  scope: Option<&BTreeSet<String>>,
  query: &CertListQuery,
  probed: &BTreeMap<String, PemCertInfo>,
  now: DateTime<Utc>,
) -> CertBoardView {
  let world = &snap.world;
  let global = scope.is_none();
  let mut items = Vec::new();
  let mut gw_byo_hosts: BTreeMap<String, Vec<String>> =
    BTreeMap::new();
  let mut wildcard_hosts: BTreeMap<(String, String), Vec<String>> =
    BTreeMap::new();

  for (host, route) in &world.routes {
    if let Some(services) = scope
      && !crate::token_scope::route_spec_in_scope(
        services,
        &route.spec,
      )
    {
      continue;
    }
    let Some(gw_name) = world.route_gateway(&route.spec) else {
      continue;
    };
    let Some(gw) = world.gateways.get(gw_name) else {
      continue;
    };
    if gw.spec.kind == GatewayKind::Caddy
      && gw.spec.tls == GatewayTls::Off
    {
      continue;
    }
    if let Some(secret) = &route.spec.tls_cert {
      let r = pem_health(
        secret,
        &snap.secrets,
        CUSTOM_CERT_ALERT_DAYS,
        now,
      );
      items.push(CertBoardItem {
        id: format!("custom:route:{host}"),
        name: host.clone(),
        source: CertSource::Custom,
        gateway: Some(gw_name.to_string()),
        server: Some(gw.spec.server.clone()),
        covered_hosts: vec![host.clone()],
        challenge: Some("byo".into()),
        ca: Some("custom".into()),
        issuer: r.issuer,
        expires_at: r.expires_at,
        days_left: r.days_left,
        status: r.status,
        detail: r.detail,
        secret_name: global.then(|| secret.clone()),
      });
      continue;
    }
    if gw.spec.kind == GatewayKind::Caddy
      && gw.spec.tls_cert.is_some()
    {
      gw_byo_hosts
        .entry(gw_name.to_string())
        .or_default()
        .push(host.clone());
      continue;
    }
    if gw.spec.kind == GatewayKind::Caddy
      && gw.spec.tls == GatewayTls::Auto
      && let Some((_, zone)) = host.split_once('.')
      && gw.spec.wildcard.iter().any(|z| z == zone)
    {
      wildcard_hosts
        .entry((gw_name.to_string(), zone.to_string()))
        .or_default()
        .push(host.clone());
      continue;
    }
    if gw.spec.kind == GatewayKind::CloudflareTunnel {
      let covered = vec![host.clone()];
      let r = probed_or_cached(&covered, probed, now);
      items.push(CertBoardItem {
        id: format!("route:{host}"),
        name: host.clone(),
        source: CertSource::CloudflareEdge,
        gateway: Some(gw_name.to_string()),
        server: Some(gw.spec.server.clone()),
        covered_hosts: covered,
        challenge: Some("edge".into()),
        ca: Some("cloudflare".into()),
        issuer: r.issuer,
        expires_at: r.expires_at,
        days_left: r.days_left,
        status: r.status,
        detail: r.detail,
        secret_name: None,
      });
      continue;
    }
    if gw.spec.tls == GatewayTls::Internal {
      items.push(CertBoardItem {
        id: format!("route:{host}"),
        name: host.clone(),
        source: CertSource::Internal,
        gateway: Some(gw_name.to_string()),
        server: Some(gw.spec.server.clone()),
        covered_hosts: vec![host.clone()],
        challenge: Some("internal".into()),
        ca: Some("caddy-internal".into()),
        issuer: Some("Caddy Local Authority".into()),
        expires_at: None,
        days_left: None,
        status: CertHealth::Ok,
        detail: Some("内网自签证书".into()),
        secret_name: None,
      });
      continue;
    }
    let challenge = if route.spec.internal
      || gw.spec.acme_challenge == AcmeChallenge::Dns
    {
      "dns-01"
    } else {
      "http-01"
    };
    let covered = vec![host.clone()];
    let r = probed_or_cached(&covered, probed, now);
    items.push(CertBoardItem {
      id: format!("route:{host}"),
      name: host.clone(),
      source: CertSource::Acme,
      gateway: Some(gw_name.to_string()),
      server: Some(gw.spec.server.clone()),
      covered_hosts: covered,
      challenge: Some(challenge.into()),
      ca: Some(ca_label(&gw.spec)),
      issuer: r.issuer,
      expires_at: r.expires_at,
      days_left: r.days_left,
      status: r.status,
      detail: r.detail,
      secret_name: None,
    });
  }

  // 网关级自带证书与泛域名 ACME 证书
  for (gw_name, gw) in &world.gateways {
    if gw.spec.kind != GatewayKind::Caddy
      || gw.spec.tls == GatewayTls::Off
    {
      continue;
    }
    if let Some(secret) = &gw.spec.tls_cert {
      let mut covered =
        gw_byo_hosts.remove(gw_name).unwrap_or_default();
      covered.sort();
      if !global && covered.is_empty() {
        continue;
      }
      let r = pem_health(
        secret,
        &snap.secrets,
        CUSTOM_CERT_ALERT_DAYS,
        now,
      );
      items.push(CertBoardItem {
        id: format!("custom:gateway:{gw_name}"),
        name: format!("gateway:{gw_name}"),
        source: CertSource::Custom,
        gateway: Some(gw_name.clone()),
        server: Some(gw.spec.server.clone()),
        covered_hosts: covered,
        challenge: Some("byo".into()),
        ca: Some("custom".into()),
        issuer: r.issuer,
        expires_at: r.expires_at,
        days_left: r.days_left,
        status: r.status,
        detail: r.detail,
        secret_name: global.then(|| secret.clone()),
      });
    }
    if gw.spec.tls == GatewayTls::Auto {
      for zone in &gw.spec.wildcard {
        let mut covered = wildcard_hosts
          .remove(&(gw_name.clone(), zone.clone()))
          .unwrap_or_default();
        covered.sort();
        if !global && covered.is_empty() {
          continue;
        }
        let r = probed_or_cached(&covered, probed, now);
        items.push(CertBoardItem {
          id: format!("wildcard:{gw_name}:{zone}"),
          name: format!("*.{zone}"),
          source: CertSource::Wildcard,
          gateway: Some(gw_name.clone()),
          server: Some(gw.spec.server.clone()),
          covered_hosts: covered,
          challenge: Some("dns-01".into()),
          ca: Some(ca_label(&gw.spec)),
          issuer: r.issuer,
          expires_at: r.expires_at,
          days_left: r.days_left,
          status: r.status,
          detail: r.detail,
          secret_name: None,
        });
      }
    }
  }

  // 边缘应用自定义域名（仅全局令牌可见）
  if global {
    for app in world.edge_apps.values() {
      for host in &app.spec.domains {
        let covered = vec![host.clone()];
        let r = probed_or_cached(&covered, probed, now);
        items.push(CertBoardItem {
          id: format!("edge:{host}"),
          name: host.clone(),
          source: CertSource::CloudflareEdge,
          gateway: None,
          server: None,
          covered_hosts: covered,
          challenge: Some("edge".into()),
          ca: Some("cloudflare".into()),
          issuer: r.issuer,
          expires_at: r.expires_at,
          days_left: r.days_left,
          status: r.status,
          detail: r.detail,
          secret_name: None,
        });
      }
    }
  }

  // 可选：集群隧道内部证书（仅全局令牌且 include_internal=true）
  if global && query.include_internal {
    let net = snap.net(world);
    for (gw_name, expires_at) in
      crate::link_cert::leaf_expiries(snap, &net)
    {
      let days = days_left(expires_at, now);
      let status = if days <= 0 {
        CertHealth::Expired
      } else if days <= crate::link_cert::LEAF_ALERT_DAYS {
        CertHealth::Expiring
      } else {
        CertHealth::Ok
      };
      items.push(CertBoardItem {
        id: format!("link:{gw_name}"),
        name: format!("link:{gw_name}"),
        source: CertSource::Link,
        gateway: Some(gw_name.to_string()),
        server: world
          .gateways
          .get(gw_name)
          .map(|g| g.spec.server.clone()),
        covered_hosts: vec![crate::link::LINK_HOST.into()],
        challenge: Some("link".into()),
        ca: Some("Wharf Link CA".into()),
        issuer: Some("Wharf Link CA".into()),
        expires_at: Some(expires_at),
        days_left: Some(days),
        status,
        detail: None,
        secret_name: None,
      });
    }
    if let Some(expires_at) = crate::link_cert::ca_expiry(snap) {
      let days = days_left(expires_at, now);
      let status = if days <= 0 {
        CertHealth::Expired
      } else if days <= crate::link_cert::CA_WARN_DAYS {
        CertHealth::Expiring
      } else {
        CertHealth::Ok
      };
      items.push(CertBoardItem {
        id: "link:ca".into(),
        name: "Wharf Link CA".into(),
        source: CertSource::LinkCa,
        gateway: None,
        server: None,
        covered_hosts: vec![],
        challenge: Some("link".into()),
        ca: Some("Wharf Link CA".into()),
        issuer: Some("Wharf Link CA".into()),
        expires_at: Some(expires_at),
        days_left: Some(days),
        status,
        detail: None,
        secret_name: None,
      });
    }
  }

  if let Some(gw_filter) = query.gateway.as_deref() {
    items.retain(|i| i.gateway.as_deref() == Some(gw_filter));
  }
  if let Some(max_days) = query.expiring_days {
    items.retain(|i| {
      matches!(i.status, CertHealth::Expired | CertHealth::Error)
        || i.days_left.is_some_and(|d| d <= max_days)
    });
  }

  items.sort_by(|a, b| {
    health_rank(a.status)
      .cmp(&health_rank(b.status))
      .then_with(|| {
        a.days_left
          .unwrap_or(i64::MAX)
          .cmp(&b.days_left.unwrap_or(i64::MAX))
      })
      .then_with(|| a.name.cmp(&b.name))
  });

  let mut summary = CertBoardSummary {
    total: items.len(),
    ..Default::default()
  };
  for item in &items {
    match item.status {
      CertHealth::Ok => summary.ok += 1,
      CertHealth::Expiring => summary.expiring += 1,
      CertHealth::Expired => summary.expired += 1,
      CertHealth::Error => summary.error += 1,
      CertHealth::Unknown => summary.unknown += 1,
    }
  }

  CertBoardView {
    checked_at: now,
    summary,
    items,
  }
}

fn health_rank(status: CertHealth) -> u8 {
  match status {
    CertHealth::Expired => 0,
    CertHealth::Error => 1,
    CertHealth::Expiring => 2,
    CertHealth::Unknown => 3,
    CertHealth::Ok => 4,
  }
}
