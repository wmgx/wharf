//! 网关签证书时的 DNS 验证：Caddy 的 acmedns 插件把 TXT 值发到这里，控制面用厂商账号写进 DNS。
//! 厂商 token 不离开控制面。协议是 acme-dns 的 /update。

use std::{
  collections::BTreeMap,
  sync::{Arc, LazyLock, Mutex, Weak},
  time::Duration,
};

use axum::{
  Json,
  extract::{State, rejection::JsonRejection},
  http::{HeaderMap, StatusCode},
  response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use wharf_api_types::spec::{
  AcmeChallenge, GatewayKind, GatewayTls, RouteDnsMode,
};
use wharf_providers::{Owner, RemoteRecord};

use crate::{snapshot, state::AppState, world::World};

pub const SECRET_PREFIX: &str = "WHARF_ACME_DNS_";

type UpdateLockMap =
  BTreeMap<(String, String), Weak<tokio::sync::Mutex<()>>>;

static UPDATE_LOCKS: LazyLock<Mutex<UpdateLockMap>> =
  LazyLock::new(Default::default);

fn update_lock(
  gateway: &str,
  subdomain: &str,
) -> Arc<tokio::sync::Mutex<()>> {
  let mut map =
    UPDATE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, w| w.strong_count() > 0);
  let key = (gateway.to_string(), subdomain.to_string());
  if let Some(lock) = map.get(&key).and_then(Weak::upgrade) {
    return lock;
  }
  let lock = Arc::new(tokio::sync::Mutex::new(()));
  map.insert(key, Arc::downgrade(&lock));
  lock
}

/// 规划双槽 TXT 更新：已有相同值则跳过新建；否则最多保留最新 1 条旧记录以支持根域与泛域名并发签发。
fn plan_dual_slot_txt(
  records: Vec<RemoteRecord>,
  txt: &str,
) -> (Vec<RemoteRecord>, bool) {
  let already_present = records.iter().any(|r| {
    r.canonical["content"].as_str().map(|s| s.trim_matches('"'))
      == Some(txt)
  });
  if already_present {
    return (Vec::new(), false);
  }
  let delete_count = records.len().saturating_sub(1);
  let to_delete = records.into_iter().take(delete_count).collect();
  (to_delete, true)
}

/// 删网关或取消泛域名/内网域名后，尽量清理控制面托管的 `_acme-challenge.*` TXT 记录。
pub async fn cleanup_txt(
  snap: &snapshot::Snapshot,
  gateway: &str,
  subdomains: &[String],
) {
  let owner = Owner {
    id: format!("acme:{gateway}"),
  };
  for subdomain in subdomains {
    let Some((account, _)) = snap.account_for(subdomain) else {
      continue;
    };
    let Ok(provider) = snapshot::dns_provider(account) else {
      continue;
    };
    if !provider.capabilities().supports_acme_txt {
      continue;
    }
    let lock = update_lock(gateway, subdomain);
    let _guard = lock.lock().await;
    let name = format!("_acme-challenge.{subdomain}");
    match snapshot::with_timeout_for(
      &account.kind,
      "读取待清理的 DNS 验证记录",
      provider.list_txt(&name, &owner),
    )
    .await
    {
      Ok(records) => {
        for record in records {
          if let Err(e) = snapshot::with_timeout_for(
            &account.kind,
            "清理 DNS 验证记录",
            provider.delete(
              &record.scope,
              &record.remote_id,
              Some(&owner),
            ),
          )
          .await
          {
            tracing::warn!(
              "清理入口 {gateway} 的 {name} 记录失败：{}",
              e.message
            );
          }
        }
      }
      Err(e) => {
        tracing::warn!(
          "读取入口 {gateway} 的 {name} 记录失败：{}",
          e.message
        );
      }
    }
  }
}

pub(crate) fn require_txt(
  account: &crate::db::AccountRow,
  host: &str,
  caps: wharf_providers::DnsCapabilities,
) -> Result<(), wharf_api_types::ApiError> {
  if !caps.supports_acme_txt {
    return Err(wharf_api_types::ApiError::invalid(format!(
      "账号 {} 不支持 ACME DNS-01 TXT 验证，无法为 {host} 自动签发证书",
      account.name
    )));
  }
  Ok(())
}

pub fn secret_name(gateway: &str) -> String {
  format!("{SECRET_PREFIX}{gateway}")
}

pub fn allowed(world: &World, gateway: &str) -> Vec<String> {
  let gw = world.gateways.get(gateway);
  let mut names =
    gw.map(|g| g.spec.wildcard.clone()).unwrap_or_default();
  let force_dns = gw.is_some_and(|g| {
    g.spec.tls == GatewayTls::Auto
      && g.spec.acme_challenge == AcmeChallenge::Dns
  });
  let gw_byo = gw.is_some_and(|g| g.spec.tls_cert.is_some());
  for (host, r) in &world.routes {
    if gw_byo
      || r.spec.tls_cert.is_some()
      || r.spec.dns == RouteDnsMode::Manual
      || !world.route_gateways(&r.spec).contains(&gateway)
    {
      continue;
    }
    if let Some(suffix) = host.strip_prefix("*.") {
      if !names.iter().any(|n| n == suffix) {
        names.push(suffix.to_string());
      }
    } else if (r.spec.internal || force_dns)
      && !names.iter().any(|n| n == host)
    {
      names.push(host.clone());
    }
  }
  if force_dns && !gw_byo {
    for (host, entry) in world.layer4_tls_hosts() {
      if entry == gateway && !names.iter().any(|n| n == host) {
        names.push(host.to_string());
      }
    }
  }
  names
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
  if a.len() != b.len() {
    return false;
  }
  a.iter().zip(b).fold(0, |diff, (a, b)| diff | (a ^ b)) == 0
}

#[derive(Deserialize)]
pub struct Update {
  subdomain: String,
  txt: String,
}

fn error(status: StatusCode, message: impl AsRef<str>) -> Response {
  (status, Json(json!({"error": message.as_ref()}))).into_response()
}

pub async fn update(
  State(state): State<Arc<AppState>>,
  headers: HeaderMap,
  body: Result<Json<Update>, JsonRejection>,
) -> Response {
  let (Some(gateway), Some(key), Ok(Json(body))) = (
    headers.get("X-Api-User").and_then(|v| v.to_str().ok()),
    headers.get("X-Api-Key").and_then(|v| v.to_str().ok()),
    body,
  ) else {
    return error(StatusCode::BAD_REQUEST, "请求不完整");
  };
  let Update { subdomain, txt } = body;
  if txt.len() != 43
    || !txt
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
  {
    return error(StatusCode::BAD_REQUEST, "txt 不是验证值");
  }
  let name = secret_name(gateway);
  let stored: Option<String> = match state
    .db
    .call_credentials(move |c, key| key.secret(c, &name))
    .await
  {
    Ok(value) => value,
    Err(e) => {
      return error(StatusCode::INTERNAL_SERVER_ERROR, e.message);
    }
  };
  if !stored
    .as_deref()
    .is_some_and(|v| constant_time_eq(v.as_bytes(), key.as_bytes()))
  {
    return error(StatusCode::UNAUTHORIZED, "凭据不对");
  }
  let snap = match snapshot::load(&state.db).await {
    Ok(snap) => snap,
    Err(e) => {
      return error(StatusCode::INTERNAL_SERVER_ERROR, e.message);
    }
  };
  if !snap
    .world
    .gateways
    .get(gateway)
    .is_some_and(|g| g.spec.kind == GatewayKind::Caddy)
  {
    return error(StatusCode::UNAUTHORIZED, "凭据不对");
  }
  if !allowed(&snap.world, gateway).contains(&subdomain) {
    return error(
      StatusCode::FORBIDDEN,
      format!("这个入口不能签 {subdomain}"),
    );
  }
  let Some((account, _)) = snap.account_for(&subdomain) else {
    return error(
      StatusCode::UNPROCESSABLE_ENTITY,
      format!("没有厂商账号管理 {subdomain}"),
    );
  };
  let lock = update_lock(gateway, &subdomain);
  let result = tokio::time::timeout(Duration::from_secs(25), async {
    let _guard = lock.lock().await;
    let provider = snapshot::dns_provider(account)?;
    require_txt(account, &subdomain, provider.capabilities())?;
    let name = format!("_acme-challenge.{subdomain}");
    let owner = Owner {
      id: format!("acme:{gateway}"),
    };
    let records = snapshot::with_timeout_for(
      &account.kind,
      "读取 DNS 验证记录",
      provider.list_txt(&name, &owner),
    )
    .await?;
    let (to_delete, should_create) =
      plan_dual_slot_txt(records, &txt);
    for record in to_delete {
      snapshot::with_timeout_for(
        &account.kind,
        "删除 DNS 验证记录",
        provider.delete(
          &record.scope,
          &record.remote_id,
          Some(&owner),
        ),
      )
      .await?;
    }
    if should_create {
      snapshot::with_timeout_for(
        &account.kind,
        "写入 DNS 验证记录",
        provider.create_txt(&name, &txt, &owner),
      )
      .await?;
    }
    Ok::<_, wharf_api_types::ApiError>(())
  })
  .await;
  match result {
    Ok(Ok(_)) => {
      tracing::info!(
        "入口 {gateway} 写入 _acme-challenge.{subdomain}"
      );
      Json(json!({"txt": txt})).into_response()
    }
    Ok(Err(e)) => {
      error(StatusCode::BAD_GATEWAY, format!("写 DNS 记录失败：{e}"))
    }
    Err(_) => error(
      StatusCode::GATEWAY_TIMEOUT,
      snapshot::provider_failure(
        &account.kind,
        wharf_api_types::ApiError::new(
          wharf_api_types::ErrorCode::Timeout,
          "写 DNS 记录超时",
        ),
      )
      .to_string(),
    ),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn acme_dns_allowed() {
    let mut world = World::default();
    for (name, zone) in
      [("edge", "example.com"), ("other", "other.com")]
    {
      world.gateways.insert(
        name.into(),
        crate::world::GatewayRow {
          spec: serde_json::from_value(
            json!({"kind":"caddy", "server":"s1", "wildcard":[zone]}),
          )
          .unwrap(),
          version: 1,
        },
      );
    }
    let zones = allowed(&world, "edge");
    assert!(zones.contains(&"example.com".into()));
    assert!(!zones.contains(&"other.com".into()));
    assert!(!zones.contains(&"a.example.com".into()));
    for (host, internal) in
      [("i.example.com", true), ("a.example.com", false)]
    {
      world.routes.insert(host.into(), crate::world::RouteRow {
        id:host.into(), spec:serde_json::from_value(json!({"hostname":host, "gateway":"edge", "upstream":"127.0.0.1:8080", "internal":internal})).unwrap(), version:1,
      });
    }
    let names = allowed(&world, "edge");
    assert!(names.contains(&"i.example.com".into()));
    assert!(!names.contains(&"a.example.com".into()));
    assert!(
      !allowed(&world, "other").contains(&"i.example.com".into())
    );
    world
      .routes
      .get_mut("i.example.com")
      .unwrap()
      .spec
      .backup_gateway = Some("other".into());
    assert!(
      allowed(&world, "other").contains(&"i.example.com".into())
    );
    // 泛子域名路由也应自动放行其后缀域名的 DNS-01 验证。
    world.routes.insert(
      "*.s3.example.com".into(),
      crate::world::RouteRow {
        id: "wild".into(),
        spec: serde_json::from_value(json!({
          "hostname": "*.s3.example.com",
          "gateway": "edge",
          "upstream": "127.0.0.1:9000"
        }))
        .unwrap(),
        version: 1,
      },
    );
    assert!(
      allowed(&world, "edge").contains(&"s3.example.com".into())
    );
    assert!(
      !allowed(&world, "other").contains(&"s3.example.com".into())
    );
    world.gateways.get_mut("edge").unwrap().spec.acme_challenge =
      AcmeChallenge::Dns;
    assert!(
      allowed(&world, "edge").contains(&"a.example.com".into())
    );
    world.routes.get_mut("a.example.com").unwrap().spec.tls_cert =
      Some("CERT_A".into());
    assert!(
      !allowed(&world, "edge").contains(&"a.example.com".into())
    );
  }

  #[test]
  fn constant_time_eq_works() {
    assert!(constant_time_eq(b"key", b"key"));
    assert!(!constant_time_eq(b"key", b"keys"));
    assert!(!constant_time_eq(b"key", b"kez"));
  }

  #[test]
  fn fill_points_at_update_route() {
    use crate::render::{
      AcmeDnsFill, CaddyFill, Site, caddyfile_with_fill,
    };

    let spec = serde_json::from_value(json!({
      "kind": "caddy", "server": "s1", "error_page": "unchanged"
    }))
    .unwrap();
    let site = Site {
      hostname: "*.example.com".into(),
      wildcard: true,
      dns: Some("example.com".into()),
      ..Default::default()
    };
    let fill = Some(AcmeDnsFill {
      key: "k",
      url: "https://core.example.com",
    });
    let render = |sites: &[Site], fill| {
      caddyfile_with_fill(
        "edge",
        &spec,
        sites,
        &[],
        false,
        None,
        &[],
        CaddyFill {
          acme_dns_url: None,
          acme_dns: fill,
          ..Default::default()
        },
      )
    };
    let config = render(&[site], fill);
    assert!(config.contains(
      "server_url https://core.example.com/agent/acme-dns"
    ));
    assert!(config.contains("password k"));
    assert_eq!(render(&[], fill), render(&[], None));
  }

  #[test]
  fn dual_slot_txt_retains_one_previous_and_skips_duplicate() {
    let rec = |id: &str, val: &str| RemoteRecord {
      remote_id: id.into(),
      scope: "zone".into(),
      canonical: json!({"type": "TXT", "content": val}),
      marker: Some("wharf:acme:edge".into()),
    };
    let (del, create) =
      plan_dual_slot_txt(vec![rec("r1", "v1")], "v2");
    assert!(del.is_empty());
    assert!(create);

    let (del, create) = plan_dual_slot_txt(
      vec![rec("r1", "v1"), rec("r2", "v2")],
      "v3",
    );
    assert_eq!(del.len(), 1);
    assert_eq!(del[0].remote_id, "r1");
    assert!(create);

    let (del, create) = plan_dual_slot_txt(
      vec![rec("r1", "v1"), rec("r2", "v2")],
      "v2",
    );
    assert!(del.is_empty());
    assert!(!create);
  }
}
