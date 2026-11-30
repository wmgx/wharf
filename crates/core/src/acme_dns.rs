//! 网关签证书时的 DNS 验证：Caddy 的 acmedns 插件把 TXT 值发到这里，控制面用厂商账号写进 DNS。
//! 厂商 token 不离开控制面。协议是 acme-dns 的 /update。

use std::{sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{State, rejection::JsonRejection},
  http::{HeaderMap, StatusCode},
  response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use wharf_api_types::spec::{GatewayKind, RouteDnsMode};
use wharf_providers::Owner;

use crate::{snapshot, state::AppState, world::World};

pub const SECRET_PREFIX: &str = "WHARF_ACME_DNS_";

pub fn secret_name(gateway: &str) -> String {
  format!("{SECRET_PREFIX}{gateway}")
}

pub fn allowed(world: &World, gateway: &str) -> Vec<String> {
  let mut names = world
    .gateways
    .get(gateway)
    .map(|g| g.spec.wildcard.clone())
    .unwrap_or_default();
  for (host, r) in &world.routes {
    if r.spec.dns == RouteDnsMode::Manual
      || !world.route_gateways(&r.spec).contains(&gateway)
    {
      continue;
    }
    if let Some(suffix) = host.strip_prefix("*.") {
      if !names.iter().any(|n| n == suffix) {
        names.push(suffix.to_string());
      }
    } else if r.spec.internal && !names.iter().any(|n| n == host) {
      names.push(host.clone());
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
  let result = tokio::time::timeout(Duration::from_secs(25), async {
    let provider = snapshot::dns_provider(account)?;
    let name = format!("_acme-challenge.{subdomain}");
    let owner = Owner {
      id: format!("acme:{gateway}"),
    };
    let records = snapshot::with_timeout(
      "读取 DNS 验证记录",
      provider.list_txt(&name, &owner),
    )
    .await?;
    for record in records {
      snapshot::with_timeout(
        "删除 DNS 验证记录",
        provider.delete(
          &record.scope,
          &record.remote_id,
          Some(&owner),
        ),
      )
      .await?;
    }
    snapshot::with_timeout(
      "写入 DNS 验证记录",
      provider.create_txt(&name, &txt, &owner),
    )
    .await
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
      crate::external_status::failure(
        wharf_api_types::ApiError::new(
          wharf_api_types::ErrorCode::Timeout,
          "写 DNS 记录超时",
        ),
        "Cloudflare",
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
}
