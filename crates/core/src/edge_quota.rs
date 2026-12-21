//! Cloudflare Workers 当天（UTC）请求数巡检与免费额度告警：
//!
//! - Cloudflare Workers 免费层按账号共享每天 100,000 次请求（UTC 00:00 重置）；
//! - 后台每 15 分钟通过 GraphQL Analytics 查询有托管 Worker 的账号用量，
//!   遵守控制面换机 M4 后台写闸门，经 `rules::observe("edge.quota_pct", ...)` 触发与恢复告警；
//! - `GET /api/edge/quota` 纯只读返回当前缓存或 `?sync=1` 实时用量，不写库。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use wharf_api_types::{
  spec::EdgeKind,
  view::{
    EdgeQuotaView, EdgeScriptQuota, Issue, IssueLevel, IssueSubject,
    Perm,
  },
};
use wharf_providers::EdgeAccountUsage;

use crate::{
  api::ApiResult,
  auth::Auth,
  edge, rules,
  snapshot::{self, Snapshot, with_timeout},
  state::AppState,
};

/// Cloudflare Workers Free 计划账户级每日免费请求额度（UTC 日重置）。
pub const FREE_DAILY_LIMIT: u64 = 100_000;
pub const RULE_ID: &str = "edge_quota";
pub const METRIC: &str = "edge.quota_pct";
const CHECK_EVERY: Duration = Duration::from_secs(15 * 60);
const INITIAL_DELAY: Duration = Duration::from_secs(90);

static CACHE: LazyLock<Mutex<BTreeMap<String, EdgeQuotaView>>> =
  LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// 计算当天 UTC 窗口 `(YYYY-MM-DD, since_iso, until_iso)`。
pub fn utc_day_window(
  now: DateTime<Utc>,
) -> (String, String, String) {
  let date = now.format("%Y-%m-%d").to_string();
  let since = format!("{date}T00:00:00Z");
  let until = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
  (date, since, until)
}

pub fn build_quota_view(
  account: &str,
  managed_workers: Vec<String>,
  date_utc: String,
  usage: EdgeAccountUsage,
  daily_limit: u64,
  checked_at: DateTime<Utc>,
) -> EdgeQuotaView {
  let mut by_script: Vec<EdgeScriptQuota> = usage
    .by_script
    .into_iter()
    .map(|(script, u)| EdgeScriptQuota {
      script,
      requests: u.requests,
      errors: u.errors,
      subrequests: u.subrequests,
    })
    .collect();
  by_script.sort_by(|a, b| {
    b.requests
      .cmp(&a.requests)
      .then_with(|| a.script.cmp(&b.script))
  });
  let used_pct = if daily_limit == 0 {
    0.0
  } else {
    (usage.total_requests as f64 / daily_limit as f64 * 1000.0)
      .round()
      / 10.0
  };
  EdgeQuotaView {
    account: account.to_string(),
    date_utc,
    requests: usage.total_requests,
    daily_limit,
    used_pct,
    by_script,
    managed_workers,
    checked_at,
    error: None,
  }
}

pub fn format_quota_detail(view: &EdgeQuotaView) -> String {
  let mut text = format!(
    "今日（{} UTC）已请求 {} / {} 次（{:.1}%）",
    view.date_utc, view.requests, view.daily_limit, view.used_pct
  );
  let top: Vec<String> = view
    .by_script
    .iter()
    .take(3)
    .filter(|s| s.requests > 0)
    .map(|s| format!("{}: {}", s.script, s.requests))
    .collect();
  if !top.is_empty() {
    text.push_str(&format!("；主要 Worker：{}", top.join("、")));
  }
  text
}

fn worker_accounts(snap: &Snapshot) -> BTreeMap<String, Vec<String>> {
  let mut by_account: BTreeMap<String, Vec<String>> = BTreeMap::new();
  for (name, row) in &snap.world.edge_apps {
    if row.spec.kind == EdgeKind::Worker {
      by_account
        .entry(row.spec.account.clone())
        .or_default()
        .push(name.clone());
    }
  }
  by_account
}

async fn query_account(
  snap: &Snapshot,
  account_name: &str,
  managed_workers: Vec<String>,
  now: DateTime<Utc>,
) -> EdgeQuotaView {
  let (date_utc, since, until) = utc_day_window(now);
  let provider = match edge::account(snap, account_name)
    .and_then(snapshot::edge_provider)
  {
    Ok(p) => p,
    Err(e) => {
      return EdgeQuotaView {
        account: account_name.to_string(),
        date_utc,
        requests: 0,
        daily_limit: FREE_DAILY_LIMIT,
        used_pct: 0.0,
        by_script: vec![],
        managed_workers,
        checked_at: now,
        error: Some(e.message),
      };
    }
  };
  match with_timeout(
    &format!("读取 {account_name} 的 Workers 今日用量"),
    provider.workers_daily_usage(&since, &until),
  )
  .await
  {
    Ok(usage) => build_quota_view(
      account_name,
      managed_workers,
      date_utc,
      usage,
      FREE_DAILY_LIMIT,
      now,
    ),
    Err(e) => {
      let msg = if e.code == wharf_api_types::ErrorCode::Unauthorized
        || e.message.contains("AuthFailed")
        || e.message.contains("权限")
        || e.message.contains("authorized")
      {
        format!(
          "{}（请在 Cloudflare Token 中补充 Account → Account Analytics → Read 权限）",
          e.message
        )
      } else {
        e.message
      };
      EdgeQuotaView {
        account: account_name.to_string(),
        date_utc,
        requests: 0,
        daily_limit: FREE_DAILY_LIMIT,
        used_pct: 0.0,
        by_script: vec![],
        managed_workers,
        checked_at: now,
        error: Some(msg),
      }
    }
  }
}

pub async fn observe_account(state: &AppState, view: &EdgeQuotaView) {
  if view.error.is_some() {
    return;
  }
  let detail = format_quota_detail(view);
  rules::observe(
    state,
    METRIC,
    &view.account,
    view.used_pct,
    &detail,
  )
  .await;
}

pub async fn tick(state: &AppState) {
  let Some(_write) =
    state.core_move.background_write("巡检边缘免费额度")
  else {
    return;
  };
  let snap = match snapshot::load(&state.db).await {
    Ok(snap) => snap,
    Err(e) => {
      tracing::warn!("边缘额度巡检读取配置失败：{}", e.message);
      return;
    }
  };
  let accounts = worker_accounts(&snap);
  let keep: BTreeSet<String> = accounts.keys().cloned().collect();
  rules::retain_subjects(state, RULE_ID, &keep).await;
  {
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|k, _| keep.contains(k));
  }
  let now = Utc::now();
  for (account, workers) in accounts {
    let view = query_account(&snap, &account, workers, now).await;
    if let Some(err) = &view.error {
      tracing::warn!(
        "账号 {account} 的 Workers 免费额度巡检失败：{err}"
      );
    } else {
      observe_account(state, &view).await;
    }
    CACHE
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .insert(account, view);
  }
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(INITIAL_DELAY).await;
    loop {
      tick(&state).await;
      tokio::time::sleep(CHECK_EVERY).await;
    }
  });
}

/// 正在触发的 Workers 免费额度提醒，给“待处理”用。
pub fn issues(world: &crate::world::World) -> Vec<Issue> {
  rules::firing_subjects(RULE_ID)
    .into_iter()
    .filter(|(account, _)| {
      world.edge_apps.values().any(|r| {
        r.spec.kind == EdgeKind::Worker && r.spec.account == *account
      })
    })
    .map(|(account, title)| {
      let (alert, ack) = rules::issue_alert(RULE_ID, &account);
      Issue {
        code: RULE_ID.into(),
        level: IssueLevel::Warn,
        subject: Some(IssueSubject {
          kind: "account".into(),
          name: account,
        }),
        title,
        hint: Some(
          "执行 wharf network edge quota 查看今日各 Worker 请求分布"
            .into(),
        ),
        ack,
        alert,
      }
    })
    .collect()
}

#[derive(Deserialize, Default)]
pub struct QuotaQuery {
  #[serde(default, deserialize_with = "flag")]
  sync: bool,
  #[serde(default)]
  account: Option<String>,
}

fn flag<'de, D: serde::Deserializer<'de>>(
  d: D,
) -> Result<bool, D::Error> {
  let v = String::deserialize(d)?;
  Ok(matches!(v.as_str(), "1" | "true" | "yes"))
}

/// `GET /api/edge/quota`：纯只读返回各 Cloudflare 账号今日（UTC）Workers 请求数与免费额度占比。
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<QuotaQuery>,
) -> ApiResult<Vec<EdgeQuotaView>> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let mut accounts = worker_accounts(&snap);
  if let Some(filter) = q
    .account
    .as_deref()
    .map(str::trim)
    .filter(|a| !a.is_empty())
  {
    edge::account(&snap, filter)?;
    let workers = accounts.remove(filter).unwrap_or_default();
    accounts.clear();
    accounts.insert(filter.to_string(), workers);
  }
  let now = Utc::now();
  let mut out = Vec::with_capacity(accounts.len());
  for (account, workers) in accounts {
    let cached = (!q.sync)
      .then(|| {
        CACHE
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .get(&account)
          .cloned()
      })
      .flatten();
    let view = match cached {
      Some(v) => v,
      None => {
        let fresh =
          query_account(&snap, &account, workers, now).await;
        CACHE
          .lock()
          .unwrap_or_else(|e| e.into_inner())
          .insert(account, fresh.clone());
        fresh
      }
    };
    out.push(view);
  }
  Ok(Json(out))
}

#[cfg(test)]
mod tests {
  use super::*;
  use chrono::TimeZone;
  use wharf_providers::EdgeScriptUsage;

  #[tokio::test]
  async fn edge_quota_alert_fires_recovers_and_cleans_removed_accounts()
   {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let state = crate::rules::tests::test_state();
    let now = Utc.with_ymd_and_hms(2026, 11, 30, 12, 0, 0).unwrap();
    let (date, since, until) = utc_day_window(now);
    assert_eq!(date, "2026-11-30");
    assert_eq!(since, "2026-11-30T00:00:00Z");
    assert_eq!(until, "2026-11-30T12:00:00Z");

    // 1. 达到 85%（85,000 / 100,000）触发 edge_quota 告警并包含 Top Worker 明细
    let high = build_quota_view(
      "cf",
      vec!["api".into(), "web".into()],
      date,
      EdgeAccountUsage {
        total_requests: 85_000,
        total_errors: 5,
        total_subrequests: 1_000,
        by_script: BTreeMap::from([
          (
            "api".into(),
            EdgeScriptUsage {
              requests: 65_000,
              errors: 5,
              subrequests: 800,
            },
          ),
          (
            "web".into(),
            EdgeScriptUsage {
              requests: 20_000,
              errors: 0,
              subrequests: 200,
            },
          ),
        ]),
      },
      FREE_DAILY_LIMIT,
      now,
    );
    assert_eq!(high.used_pct, 85.0);
    assert_eq!(high.by_script[0].script, "api");
    let detail = format_quota_detail(&high);
    assert!(detail.contains("85000 / 100000"));
    assert!(detail.contains("api: 65000"));
    observe_account(&state, &high).await;
    let firing = rules::firing_subjects(RULE_ID);
    assert_eq!(firing.len(), 1);
    assert_eq!(firing[0].0, "cf");

    // 2. 跨日回落到 10%（< recover 70%）后自动恢复
    let low = build_quota_view(
      "cf",
      vec!["api".into()],
      "2026-12-01".into(),
      EdgeAccountUsage {
        total_requests: 10_000,
        ..Default::default()
      },
      FREE_DAILY_LIMIT,
      now,
    );
    observe_account(&state, &low).await;
    assert!(rules::firing_subjects(RULE_ID).is_empty());

    // 3. 重新触发后，移除账号全部 Worker 时 retain_subjects 自动清除告警
    observe_account(&state, &high).await;
    assert_eq!(rules::firing_subjects(RULE_ID).len(), 1);
    rules::retain_subjects(&state, RULE_ID, &BTreeSet::new()).await;
    assert!(rules::firing_subjects(RULE_ID).is_empty());
  }
}
