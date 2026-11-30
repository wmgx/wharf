//! 域名注册到期和服务器续费日提醒。RDAP 结果只缓存在内存里。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
  sync::{Arc, Mutex},
  time::Duration,
};

use chrono::{DateTime, FixedOffset, NaiveDate, Utc};
use wharf_api_types::{
  ApiError,
  view::{Issue, IssueLevel, IssueSubject},
};

use crate::{rules, snapshot, state::AppState};

#[derive(Clone)]
struct Entry {
  expires: Option<DateTime<Utc>>,
  checked_at: i64,
}

static CACHE: Mutex<BTreeMap<String, Entry>> =
  Mutex::new(BTreeMap::new());
static DAYS: Mutex<BTreeMap<String, i64>> =
  Mutex::new(BTreeMap::new());

pub(crate) fn candidates(host: &str) -> Vec<String> {
  let host = host.trim_end_matches('.').to_lowercase();
  if host.parse::<IpAddr>().is_ok()
    || [
      "local",
      "internal",
      "lan",
      "localhost",
      "ts.net",
      "sslip.io",
      "nip.io",
    ]
    .iter()
    .any(|s| host == *s || host.ends_with(&format!(".{s}")))
  {
    return vec![];
  }
  let parts: Vec<_> = host.split('.').collect();
  (0..parts.len().saturating_sub(1))
    .map(|i| parts[i..].join("."))
    .collect()
}

fn parse_expiry(body: &serde_json::Value) -> Option<DateTime<Utc>> {
  body.get("events")?.as_array()?.iter().find_map(|e| {
    if e.get("eventAction")?.as_str()? != "expiration" {
      return None;
    }
    DateTime::parse_from_rfc3339(e.get("eventDate")?.as_str()?)
      .ok()
      .map(|t| t.with_timezone(&Utc))
  })
}

fn days_until(date: &str, today: NaiveDate) -> Option<i64> {
  Some(
    (NaiveDate::parse_from_str(date, "%Y-%m-%d").ok()? - today)
      .num_days(),
  )
}

pub fn expires_of(host: &str) -> Option<DateTime<Utc>> {
  let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
  candidates(host)
    .iter()
    .find_map(|h| cache.get(h).and_then(|e| e.expires))
}

pub(crate) fn tracked_hosts(
  snap: &snapshot::Snapshot,
) -> BTreeSet<String> {
  let mut out: BTreeSet<String> =
    snap.world.routes.keys().cloned().collect();
  for app in snap.world.edge_apps.values() {
    for d in &app.spec.domains {
      let d = d.trim();
      if !d.is_empty() {
        out.insert(d.to_string());
      }
    }
  }
  for row in &snap.edge_domains {
    let d = row.hostname.trim();
    if !d.is_empty() {
      out.insert(d.to_string());
    }
  }
  out
}

pub fn issues(snap: &snapshot::Snapshot) -> Vec<Issue> {
  let world = &snap.world;
  let hosts = tracked_hosts(snap);
  let mut firing = BTreeMap::new();
  for (rule, urgent) in
    [("expiry_soon", false), ("expiry_urgent", true)]
  {
    for (subject, title) in rules::firing_subjects(rule) {
      firing.insert(subject, (rule, urgent, title));
    }
  }
  let days = DAYS.lock().unwrap_or_else(|e| e.into_inner());
  firing
    .into_iter()
    .filter_map(|(s, (rule, urgent, title))| {
      let (kind, name) = s.split_once(':')?;
      let domain = kind == "domain";
      let exists = if domain {
        hosts
          .iter()
          .any(|host| candidates(host).iter().any(|n| n == name))
      } else {
        world
          .servers
          .get(name)
          .is_some_and(|row| row.settings.renew_at.is_some())
      };
      if !exists {
        return None;
      }
      let title =
        days.get(&s).map_or(title, |n| match (domain, *n < 0) {
          (true, true) => format!("域名 {name} 已经到期"),
          (false, true) => format!("服务器 {name} 的续费日已过"),
          (true, false) => format!("域名 {name} 还有 {n} 天到期"),
          (false, false) => format!("服务器 {name} 还有 {n} 天到期"),
        });
      let (alert, ack) = rules::issue_alert(rule, &s);
      Some(Issue {
        code: if domain {
          "domain_expiring"
        } else {
          "server_expiring"
        }
        .into(),
        level: if urgent {
          IssueLevel::Fault
        } else {
          IssueLevel::Warn
        },
        subject: Some(IssueSubject {
          kind: if domain { "domain" } else { "server" }.into(),
          name: name.into(),
        }),
        title,
        hint: None,
        ack,
        alert,
      })
    })
    .collect()
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    // rdap.org 会拒绝没有 User-Agent 的请求（403）。
    let client = match reqwest::Client::builder()
      .user_agent(concat!("wharf/", env!("CARGO_PKG_VERSION")))
      .timeout(Duration::from_secs(10))
      .build()
    {
      Ok(c) => c,
      Err(e) => {
        tracing::warn!("RDAP 客户端：{e}");
        return;
      }
    };
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
      if let Err(e) = round(&state, &client).await {
        tracing::warn!("到期检查失败：{}", e.message);
      }
      tokio::time::sleep(Duration::from_secs(3600)).await;
    }
  });
}

fn rdap_status_means_walk_up(status: reqwest::StatusCode) -> bool {
  status == reqwest::StatusCode::NOT_FOUND
    || status == reqwest::StatusCode::BAD_REQUEST
}

async fn round(
  state: &AppState,
  client: &reqwest::Client,
) -> Result<(), ApiError> {
  if state.core_move.frozen() {
    return Ok(());
  }
  let snap = snapshot::load(&state.db).await?;
  let hosts: Vec<_> =
    tracked_hosts(&snap).iter().map(|h| candidates(h)).collect();
  let all: BTreeSet<_> = hosts.iter().flatten().cloned().collect();
  // true 表示 404/400（当前子域无 RDAP 记录），继续上探父域；其他失败不继续。
  let mut checked = BTreeMap::new();
  for host in &hosts {
    if state.core_move.frozen() {
      return Ok(());
    }
    for name in host {
      if let Some(missing) = checked.get(name) {
        if *missing {
          continue;
        }
        break;
      }
      let old = CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(name)
        .cloned();
      let missing = if let Some(e) = old
        .filter(|e| crate::db::now_ms() - e.checked_at < 86_400_000)
      {
        e.expires.is_none()
      } else {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let response = client
          .get(format!("https://rdap.org/domain/{name}"))
          .send()
          .await;
        let expires = match response {
          Ok(r) if rdap_status_means_walk_up(r.status()) => {
            Some(None)
          }
          Ok(r) if r.status() == reqwest::StatusCode::OK => {
            let parsed = r
              .json::<serde_json::Value>()
              .await
              .ok()
              .and_then(|v| parse_expiry(&v));
            if parsed.is_none() {
              tracing::warn!("RDAP {name}：响应里没有可用的到期日");
            }
            parsed.map(Some)
          }
          Ok(r) => {
            tracing::warn!("RDAP {name}：状态码 {}", r.status());
            None
          }
          Err(e) => {
            tracing::warn!("RDAP {name}：请求失败：{e:?}");
            None
          }
        };
        if let Some(expires) = expires {
          CACHE.lock().unwrap_or_else(|e| e.into_inner()).insert(
            name.clone(),
            Entry {
              expires,
              checked_at: crate::db::now_ms(),
            },
          );
          expires.is_none()
        } else {
          checked.insert(name.clone(), false);
          break;
        }
      };
      checked.insert(name.clone(), missing);
      if !missing {
        break;
      }
    }
  }
  let mut days = BTreeMap::new();
  {
    let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    for host in &hosts {
      if let Some((name, expires)) = host.iter().find_map(|h| {
        cache.get(h).and_then(|e| e.expires).map(|t| (h, t))
      }) {
        let ms = (expires - Utc::now()).num_milliseconds();
        days.insert(
          format!("domain:{name}"),
          ms.div_euclid(86_400_000),
        );
      }
    }
  }
  let today = Utc::now()
    .with_timezone(
      &FixedOffset::east_opt(8 * 3600).expect("固定时区"),
    )
    .date_naive();
  for (name, server) in &snap.world.servers {
    let n = server
      .settings
      .renew_at
      .as_deref()
      .and_then(|v| days_until(v, today))
      .unwrap_or(9999);
    days.insert(format!("server:{name}"), n);
  }
  let Some(_write) = state.core_move.background_write("查询域名注册")
  else {
    return Ok(());
  };
  for (subject, n) in &days {
    rules::observe(state, "expiry.days", subject, *n as f64, "")
      .await;
  }
  let active = all
    .iter()
    .map(|name| format!("domain:{name}"))
    .chain(
      snap
        .world
        .servers
        .keys()
        .map(|name| format!("server:{name}")),
    )
    .collect();
  for rule in ["expiry_soon", "expiry_urgent"] {
    rules::retain_subjects(state, rule, &active).await;
  }
  *DAYS.lock().unwrap_or_else(|e| e.into_inner()) = days;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn candidate_domains() {
    assert_eq!(
      candidates("blog.example.com"),
      ["blog.example.com", "example.com"]
    );
    for h in [
      "203.0.113.1",
      "::1",
      "s1.local",
      "s1.internal",
      "s1.lan",
      "s1.ts.net",
      "s1.sslip.io",
      "s1.nip.io",
    ] {
      assert!(candidates(h).is_empty());
    }
  }

  #[test]
  fn expiration_event() {
    let v = serde_json::json!({"events": [
      {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
      {"eventAction": "expiration", "eventDate": "2027-01-31T00:00:00Z"}
    ]});
    assert_eq!(
      parse_expiry(&v).unwrap().to_rfc3339(),
      "2027-01-31T00:00:00+00:00"
    );
    assert!(parse_expiry(&serde_json::json!({})).is_none());
  }

  #[test]
  fn renewal_days() {
    let today = NaiveDate::from_ymd_opt(2027, 1, 21).unwrap();
    assert_eq!(days_until("2027-01-31", today), Some(10));
    assert_eq!(days_until("2027-01-20", today), Some(-1));
    assert_eq!(days_until("2027-02-30", today), None);
  }

  #[test]
  fn rdap_tracks_edge_domains_and_walks_up_on_400() {
    assert!(rdap_status_means_walk_up(
      reqwest::StatusCode::NOT_FOUND
    ));
    assert!(rdap_status_means_walk_up(
      reqwest::StatusCode::BAD_REQUEST
    ));
    assert!(!rdap_status_means_walk_up(
      reqwest::StatusCode::TOO_MANY_REQUESTS
    ));

    let mut snap = snapshot::Snapshot::default();
    snap.world.edge_apps.insert(
      "site".into(),
      crate::world::EdgeRow {
        spec: serde_json::from_value(serde_json::json!({
          "account": "cf",
          "kind": "pages",
          "domains": ["www.edge-a.example.com"]
        }))
        .unwrap(),
        version: 1,
      },
    );
    snap.edge_domains.push(crate::db::EdgeDomainRow {
      hostname: "api.edge-b.example.org".into(),
      app: "site".into(),
      account: "cf".into(),
      kind: "pages".into(),
      project: "site".into(),
    });
    let hosts = tracked_hosts(&snap);
    assert!(hosts.contains("www.edge-a.example.com"));
    assert!(hosts.contains("api.edge-b.example.org"));
  }
}
