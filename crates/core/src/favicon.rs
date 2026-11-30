//! 首页的站点图标。控制面只读取已配置站点的公开图标。
use std::{
  collections::BTreeMap,
  net::IpAddr,
  sync::Arc,
  time::{Duration, Instant},
};

use axum::{
  Json,
  extract::{Query, State},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Client, Url, header, redirect::Policy};
use serde::Deserialize;
use tokio::sync::{Mutex, OnceCell, Semaphore};
use wharf_api_types::view::Perm;

use crate::{
  api::ApiResult,
  auth::Auth,
  snapshot::{self, Snapshot},
  state::AppState,
  views,
};

const TIMEOUT: Duration = Duration::from_secs(5);
const TTL: Duration = Duration::from_secs(300);
const MAX_BYTES: usize = 128 * 1024;
const MAX_ENTRIES: usize = 128;
type CachedIcon = Arc<OnceCell<Option<String>>>;
static CACHE: Mutex<BTreeMap<String, (Instant, CachedIcon)>> =
  Mutex::const_new(BTreeMap::new());
static REQUESTS: Semaphore = Semaphore::const_new(8);

#[derive(Deserialize)]
pub(crate) struct IconQuery {
  origin: String,
}

fn is_allowed_origin(snap: &Snapshot, url: &Url) -> bool {
  let Some(host) = url.host_str() else {
    return false;
  };
  let origin = url.origin();
  let same_origin = |value: &str| {
    Url::parse(value).is_ok_and(|u| u.origin() == origin)
  };
  let net = snap.net(&snap.world);
  views::route_view(snap, &net, host)
    .is_some_and(|route| same_origin(&route.url))
    || snap
      .world
      .bookmarks
      .values()
      .any(|b| same_origin(&b.spec.url))
    || snap.world.edge_apps.iter().any(|(name, row)| {
      row
        .spec
        .domains
        .iter()
        .any(|d| same_origin(&format!("https://{d}")))
        || views::edge_view(snap, name)
          .and_then(|edge| edge.live?.url)
          .is_some_and(|value| same_origin(&value))
    })
    || snap
      .edge_domains
      .iter()
      .any(|d| same_origin(&format!("https://{}", d.hostname)))
}

fn literal_ip_blocked(url: &Url) -> bool {
  let Some(host) = url.host_str() else {
    return true;
  };
  host
    .trim_matches(['[', ']'])
    .parse::<IpAddr>()
    .is_ok_and(|ip| !public_ip(ip))
}

pub(crate) async fn get(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<IconQuery>,
) -> ApiResult<Option<String>> {
  auth.require(Perm::Read)?;
  if !auth.human || query.origin.len() > 300 {
    return Ok(Json(None));
  }
  let Some(url) = Url::parse(&query.origin).ok().filter(web_url)
  else {
    return Ok(Json(None));
  };
  if literal_ip_blocked(&url) {
    return Ok(Json(None));
  }
  // 先校验白名单再写缓存，避免未配置域名挤占缓存槽位。
  let Ok(snap) = snapshot::load(&state.db).await else {
    return Ok(Json(None));
  };
  if !is_allowed_origin(&snap, &url) {
    return Ok(Json(None));
  }
  let key = url.origin().ascii_serialization();
  let cached = {
    let now = Instant::now();
    let mut cache = CACHE.lock().await;
    cache.retain(|_, (expires, _)| *expires > now);
    if let Some((_, icon)) = cache.get(&key) {
      icon.clone()
    } else {
      if cache.len() >= MAX_ENTRIES
        && let Some(oldest) = cache
          .iter()
          .min_by_key(|(_, (expires, _))| *expires)
          .map(|(key, _)| key.clone())
      {
        cache.remove(&oldest);
      }
      let icon = Arc::new(OnceCell::new());
      cache.insert(key, (now + TTL, icon.clone()));
      icon
    }
  };
  let proxy = crate::egress::api_proxy(&snap).map(|(_, p)| p);

  let icon = cached
    .get_or_init(|| async {
      tokio::time::timeout(TIMEOUT, async {
        let _permit = REQUESTS.acquire().await.ok()?;
        fetch(&url, proxy).await
      })
      .await
      .ok()
      .flatten()
    })
    .await;
  Ok(Json(icon.clone()))
}

fn web_url(url: &Url) -> bool {
  matches!(url.scheme(), "http" | "https")
    && url.username().is_empty()
    && url.password().is_none()
    && url.host_str().is_some()
}

fn public_ip(ip: IpAddr) -> bool {
  match ip.to_canonical() {
    IpAddr::V4(ip) => !matches!(
      ip.octets(),
      [0 | 10 | 127 | 224..=255, ..]
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        | [192, 0, 0 | 2, _]
        | [192, 88, 99, _]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _]
    ),
    IpAddr::V6(ip) => {
      let segments = ip.segments();
      (0x2000..=0x3fff).contains(&segments[0])
        && !matches!(
          segments,
          [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3fff, ..]
        )
    }
  }
}

fn same_origin_redirect(origin: String) -> Policy {
  Policy::custom(move |attempt| {
    if attempt.previous().len() <= 3
      && web_url(attempt.url())
      && attempt.url().origin().ascii_serialization() == origin
    {
      attempt.follow()
    } else {
      attempt.stop()
    }
  })
}

async fn read_icon(client: &Client, url: &Url) -> Option<String> {
  let mut response = client
    .get(url.join("/favicon.ico").ok()?)
    .header(header::ACCEPT, "image/*")
    .send()
    .await
    .ok()?;
  if !response.status().is_success()
    || response
      .content_length()
      .is_some_and(|len| len > MAX_BYTES as u64)
  {
    return None;
  }
  let svg = response
    .headers()
    .get(header::CONTENT_TYPE)
    .and_then(|value| value.to_str().ok())
    .and_then(|value| value.split(';').next())
    .is_some_and(|mime| {
      mime.trim().eq_ignore_ascii_case("image/svg+xml")
    });
  let mut bytes = Vec::new();
  while let Some(chunk) = response.chunk().await.ok()? {
    if chunk.len() > MAX_BYTES - bytes.len() {
      return None;
    }
    bytes.extend_from_slice(&chunk);
  }
  data_url(&bytes, svg)
}

async fn fetch(
  url: &Url,
  proxy: Option<reqwest::Proxy>,
) -> Option<String> {
  if literal_ip_blocked(url) {
    return None;
  }
  let origin = url.origin().ascii_serialization();
  // 配了控制面出口代理时优先走代理（代理侧已执行 PublicOnly SSRF 防护），失败再回落直连。
  if let Some(proxy) = proxy
    && let Ok(client) = Client::builder()
      .proxy(proxy)
      .redirect(same_origin_redirect(origin.clone()))
      .build()
    && let Some(icon) = read_icon(&client, url).await
  {
    return Some(icon);
  }
  let host = url.host_str()?;
  let port = url.port_or_known_default()?;
  let addresses =
    tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
      .await
      .ok()?
      .filter(|addr| public_ip(addr.ip()))
      .collect::<Vec<_>>();
  if addresses.is_empty() {
    return None;
  }
  // 固定使用检查过的地址，跳转也必须留在同一来源。
  let client = Client::builder()
    .no_proxy()
    .resolve_to_addrs(host, &addresses)
    .redirect(same_origin_redirect(origin))
    .build()
    .ok()?;
  read_icon(&client, url).await
}

fn data_url(bytes: &[u8], svg: bool) -> Option<String> {
  let mime = match bytes {
    [0, 0, 1, 0, ..] => "image/x-icon",
    [137, b'P', b'N', b'G', 13, 10, 26, 10, ..] => "image/png",
    [255, 216, 255, ..] => "image/jpeg",
    [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => "image/gif",
    [
      b'R',
      b'I',
      b'F',
      b'F',
      _,
      _,
      _,
      _,
      b'W',
      b'E',
      b'B',
      b'P',
      ..,
    ] => "image/webp",
    _ if svg && !bytes.is_empty() => "image/svg+xml",
    _ => return None,
  };
  Some(format!("data:{mime};base64,{}", STANDARD.encode(bytes)))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ico_is_encoded_for_display() {
    assert_eq!(
      data_url(&[0, 0, 1, 0, 1, 0], false).as_deref(),
      Some("data:image/x-icon;base64,AAABAAEA"),
    );
  }

  #[test]
  fn private_dns_answers_are_rejected() {
    assert!(public_ip("1.1.1.1".parse().unwrap()));
    assert!(!public_ip("100.64.0.1".parse().unwrap()));
    assert!(!public_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!public_ip("fd7a:115c:a1e0::1".parse().unwrap()));
  }

  #[tokio::test]
  async fn favicon_allows_edge_domains_checks_allowlist_before_cache_and_blocks_private_ip()
   {
    let mut snap = Snapshot::default();
    snap.world.edge_apps.insert(
      "docs".into(),
      crate::world::EdgeRow {
        spec: serde_json::from_value(serde_json::json!({
          "account": "cf",
          "kind": "pages",
          "domains": ["first.example.com", "second.example.com"]
        }))
        .unwrap(),
        version: 1,
      },
    );
    snap.edge_domains.push(crate::db::EdgeDomainRow {
      hostname: "extra.example.org".into(),
      app: "docs".into(),
      account: "cf".into(),
      kind: "pages".into(),
      project: "docs".into(),
    });
    assert!(is_allowed_origin(
      &snap,
      &Url::parse("https://second.example.com").unwrap()
    ));
    assert!(is_allowed_origin(
      &snap,
      &Url::parse("https://extra.example.org").unwrap()
    ));
    assert!(!is_allowed_origin(
      &snap,
      &Url::parse("https://evil.example.net").unwrap()
    ));
    assert!(literal_ip_blocked(
      &Url::parse("http://127.0.0.1:8080").unwrap()
    ));
    assert!(literal_ip_blocked(
      &Url::parse("http://100.64.0.5").unwrap()
    ));
    assert!(!literal_ip_blocked(
      &Url::parse("https://1.1.1.1").unwrap()
    ));

    // 未在白名单内的来源直接返回 None，且不写入 CACHE。
    let state = crate::rules::tests::test_state();
    let auth = Auth {
      name: "admin".into(),
      perms: std::collections::BTreeSet::from([Perm::Read]),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: true,
    };
    let unconfigured = "https://not-configured-p30-8.example.invalid";
    let Json(res) = get(
      State(state),
      auth,
      Query(IconQuery {
        origin: unconfigured.into(),
      }),
    )
    .await
    .unwrap();
    assert!(res.is_none());
    let cache = CACHE.lock().await;
    assert!(!cache.contains_key(unconfigured));
  }
}
