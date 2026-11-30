//! 边缘应用的同步：把 Cloudflare 那边的现状、版本、账号里的项目存进控制面，页面直接读。
//!
//! - 定时任务每 5 分钟同步一次；Wharf 发布、回滚后立刻同步；页面读到的数据旧了就在后台补一次；
//! - Wharf 记下线上应该是哪个版本（发布、回滚、导入后第一次同步、"以线上为准"时更新），
//!   之后线上版本变了、项目没了，就算差异提示出来。

use std::{
  collections::HashSet, sync::Arc, sync::Mutex, time::Duration,
};

use chrono::Utc;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError,
  spec::{EdgeAppSpec, EdgeKind},
  view::{EdgeLive, EdgeProjectView, EdgeVersionView},
};

use crate::{
  db::{self, EdgeExpected, now_ms},
  edge::{self, provider_kind},
  snapshot::{self, Snapshot, with_timeout},
  state::AppState,
};

/// 页面读到的数据超过这个时间，就在后台再同步一次。
pub const STALE: Duration = Duration::from_secs(60);

/// 一个边缘应用的同步结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppCache {
  /// 同步的是哪个厂商项目（账号/类型/项目名）；配置改了指向别的项目时作废。
  pub target: String,
  pub live: EdgeLive,
  #[serde(default)]
  pub versions: Vec<EdgeVersionView>,
  /// 远端实际绑定的自定义域名（`None` 表示旧缓存或本次未能读取）。
  #[serde(default)]
  pub domains: Option<Vec<String>>,
  /// 缓存的 Cloudflare 账户 ID，供厂商凭据检查推导 Account Token 的账户范围。
  #[serde(default)]
  pub account_id: Option<String>,
}

impl AppCache {
  /// 线上的版本 id，排序后用逗号连起来（Worker 可能同时跑两个版本）。
  pub fn active(&self) -> String {
    let mut ids: Vec<&str> = self
      .versions
      .iter()
      .filter(|v| v.active)
      .map(|v| v.id.as_str())
      .collect();
    ids.sort();
    ids.join(",")
  }
}

pub fn target(name: &str, spec: &EdgeAppSpec) -> String {
  format!(
    "{}/{}/{}",
    spec.account,
    spec.kind.as_str(),
    spec.project_name(name)
  )
}

fn short(ids: &str) -> String {
  ids
    .split(',')
    .map(|id| &id[..8.min(id.len())])
    .collect::<Vec<_>>()
    .join("、")
}

/// 和 Wharf 记录的不一致时的说明。
pub fn drift(
  target: &str,
  cache: Option<&AppCache>,
  expected: Option<&EdgeExpected>,
) -> Option<String> {
  let cache = cache.filter(|c| c.target == target)?;
  if cache.live.error.is_some() {
    return None;
  }
  if !cache.live.exists {
    return Some("Cloudflare 上没有这个项目".into());
  }
  let expected = expected.filter(|e| e.target == target)?;
  let active = cache.active();
  if active == expected.versions {
    return None;
  }
  if active.is_empty() {
    return Some(format!(
      "线上当前没有生效版本，Wharf 记录的是 {}",
      short(&expected.versions)
    ));
  }
  if expected.versions.is_empty() {
    return Some(format!(
      "线上版本 {}，Wharf 尚未记录有效版本",
      short(&active)
    ));
  }
  Some(format!(
    "线上版本 {}，Wharf 记录的是 {}",
    short(&active),
    short(&expected.versions)
  ))
}

/// 远端自定义域名与本地期望不一致时的说明（未拉到远端域名列表时不误报）。
pub fn domain_drift(
  target: &str,
  cache: Option<&AppCache>,
  wanted_domains: &[String],
) -> Option<String> {
  if wanted_domains.is_empty() {
    return None;
  }
  let cache = cache.filter(|c| c.target == target)?;
  if cache.live.error.is_some() || !cache.live.exists {
    return None;
  }
  let remote = cache.domains.as_ref()?;
  let missing: Vec<&str> = wanted_domains
    .iter()
    .filter(|want| {
      !remote.iter().any(|r| r.eq_ignore_ascii_case(want))
    })
    .map(String::as_str)
    .collect();
  (!missing.is_empty()).then(|| {
    format!("Cloudflare 远端缺少自定义域名：{}", missing.join("、"))
  })
}

pub fn combined_drift(
  target: &str,
  cache: Option<&AppCache>,
  expected: Option<&EdgeExpected>,
  wanted_domains: &[String],
) -> Option<String> {
  match (
    drift(target, cache, expected),
    domain_drift(target, cache, wanted_domains),
  ) {
    (Some(a), Some(b)) => Some(format!("{a}；{b}")),
    (Some(a), None) => Some(a),
    (None, Some(b)) => Some(b),
    (None, None) => None,
  }
}

// SYNC

fn merge_on_failure(
  target: String,
  previous: Option<&AppCache>,
  message: String,
  now: chrono::DateTime<Utc>,
) -> AppCache {
  if let Some(prev) = previous.filter(|c| c.target == target) {
    let mut live = prev.live.clone();
    live.error = Some(message);
    live.checked_at = now;
    return AppCache {
      target,
      live,
      versions: prev.versions.clone(),
      domains: prev.domains.clone(),
      account_id: prev.account_id.clone(),
    };
  }
  AppCache {
    target,
    live: EdgeLive {
      exists: false,
      url: None,
      deployed_at: None,
      deployed_by: None,
      error: Some(message),
      checked_at: now,
    },
    versions: vec![],
    domains: None,
    account_id: None,
  }
}

async fn read(
  snap: &Snapshot,
  name: &str,
  spec: &EdgeAppSpec,
  previous: Option<&AppCache>,
) -> AppCache {
  let target = target(name, spec);
  let prev = previous.filter(|c| c.target == target);
  let now = Utc::now();
  let provider = match edge::account(snap, &spec.account)
    .and_then(snapshot::edge_provider)
  {
    Ok(p) => p,
    Err(e) => {
      return merge_on_failure(target, prev, e.to_string(), now);
    }
  };
  let project = match with_timeout(
    &format!("读取 {name} 的状态"),
    provider.get(provider_kind(spec.kind), spec.project_name(name)),
  )
  .await
  {
    Ok(p) => p,
    Err(e) => {
      return merge_on_failure(target, prev, e.to_string(), now);
    }
  };
  let account_id = provider
    .account_id()
    .await
    .ok()
    .or_else(|| prev.and_then(|c| c.account_id.clone()));
  let Some(p) = project else {
    return AppCache {
      target,
      live: EdgeLive {
        exists: false,
        url: None,
        deployed_at: None,
        deployed_by: None,
        error: None,
        checked_at: now,
      },
      versions: vec![],
      domains: Some(vec![]),
      account_id,
    };
  };
  let (versions, error) = match edge::versions(snap, name).await {
    Ok(v) => (v, None),
    Err(e) => (
      prev.map(|c| c.versions.clone()).unwrap_or_default(),
      Some(format!("读取版本失败：{e}")),
    ),
  };
  let domains = match with_timeout(
    &format!("读取 {name} 的自定义域名"),
    provider
      .domains(provider_kind(spec.kind), spec.project_name(name)),
  )
  .await
  {
    Ok(mut list) => {
      for d in &mut list {
        *d = d.to_ascii_lowercase();
      }
      list.sort();
      list.dedup();
      Some(list)
    }
    Err(e) => {
      tracing::warn!("读取边缘应用 {name} 的自定义域名失败：{e}");
      prev.and_then(|c| c.domains.clone())
    }
  };
  AppCache {
    target,
    live: EdgeLive {
      exists: true,
      url: p.url,
      deployed_at: p.deployed_at,
      deployed_by: p.deployed_by,
      error,
      checked_at: now,
    },
    versions,
    domains,
    account_id,
  }
}

fn write_app_cache(
  c: &rusqlite::Connection,
  app: &str,
  cache: &AppCache,
  data: &str,
  adopt: bool,
  write_expected: bool,
) -> Result<bool, ApiError> {
  let current_spec: Option<String> = c
    .query_row(
      "SELECT spec FROM resources WHERE kind = ?1 AND name = ?2",
      rusqlite::params![crate::world::KIND_EDGE, app],
      |r| r.get(0),
    )
    .optional()
    .map_err(db::sql_err)?;
  let Some(spec_json) = current_spec else {
    return Ok(false);
  };
  let Ok(current) = serde_json::from_str::<EdgeAppSpec>(&spec_json)
  else {
    return Ok(false);
  };
  if target(app, &current) != cache.target {
    return Ok(false);
  }
  db::put_edge_cache(c, &format!("app:{app}"), data)?;
  let fresh = cache.live.exists && cache.live.error.is_none();
  let active = cache.active();
  if write_expected
    && fresh
    && !active.is_empty()
    && (adopt
      || !c
        .query_row(
          "SELECT EXISTS(SELECT 1 FROM edge_expected WHERE app = ?1 AND target = ?2)",
          rusqlite::params![app, cache.target],
          |r| r.get::<_, bool>(0),
        )
        .map_err(db::sql_err)?)
  {
    let row = EdgeExpected {
      target: cache.target.clone(),
      versions: active,
    };
    db::put_edge_expected(c, app, &row)?;
  }
  Ok(true)
}

fn write_account_cache(
  c: &rusqlite::Connection,
  account: &str,
  data: &str,
) -> Result<bool, ApiError> {
  let exists: bool = c
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM accounts WHERE name = ?1)",
      rusqlite::params![account],
      |r| r.get(0),
    )
    .map_err(db::sql_err)?;
  if !exists {
    return Ok(false);
  }
  db::put_edge_cache(c, &format!("account:{account}"), data)?;
  Ok(true)
}

async fn sync_app_inner(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  adopt: bool,
  background_label: Option<&str>,
) -> Result<(), ApiError> {
  let spec = &snap
    .world
    .edge_apps
    .get(name)
    .ok_or_else(|| edge::edge_not_found(name))?
    .spec;
  let cache = read(snap, name, spec, snap.edge_cache.get(name)).await;
  let data = serde_json::to_string(&cache).map_err(db::json_err)?;
  let write = match background_label {
    Some(label) => {
      let Some(write) = state.core_move.background_write(label)
      else {
        return Ok(());
      };
      Some(write)
    }
    None => None,
  };
  let app = name.to_string();
  state
    .db
    .call(move |c| {
      let _write = write;
      write_app_cache(c, &app, &cache, &data, adopt, true)?;
      Ok(())
    })
    .await
}

/// 同步一个边缘应用。`adopt`：把现在的线上版本记为 Wharf 期望的版本
/// （没记过、或记的是别的项目时也会记）。
pub async fn sync_app(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  adopt: bool,
) -> Result<(), ApiError> {
  sync_app_inner(state, snap, name, adopt, None).await
}

/// 后台/GET 路径同步边缘应用：仅在最终写库阶段短持 M4 `background_write`。
pub async fn sync_app_background(
  state: &AppState,
  snap: &Snapshot,
  name: &str,
  adopt: bool,
  label: &str,
) -> Result<(), ApiError> {
  sync_app_inner(state, snap, name, adopt, Some(label)).await
}

/// 后台/GET 路径同步账号项目列表：仅在最终写库阶段短持 M4 `background_write`。
pub async fn sync_account_background(
  state: &AppState,
  snap: &Snapshot,
  account: &str,
  label: &str,
) -> Result<Vec<EdgeProjectView>, ApiError> {
  let provider =
    snapshot::edge_provider(edge::account(snap, account)?)?;
  let list =
    with_timeout("读取 Workers / Pages 项目", provider.list())
      .await?;
  let projects: Vec<EdgeProjectView> = list
    .into_iter()
    .map(|(kind, p)| EdgeProjectView {
      account: account.to_string(),
      kind: match kind {
        wharf_providers::EdgeKind::Worker => EdgeKind::Worker,
        wharf_providers::EdgeKind::Pages => EdgeKind::Pages,
      },
      project: p.name,
      url: p.url,
      modified_at: p.modified_at,
      managed_as: None,
    })
    .collect();
  let data =
    serde_json::to_string(&projects).map_err(db::json_err)?;
  let Some(write) = state.core_move.background_write(label) else {
    return Ok(projects);
  };
  let account_name = account.to_string();
  state
    .db
    .call(move |c| {
      let _write = write;
      write_account_cache(c, &account_name, &data)?;
      Ok(())
    })
    .await?;
  Ok(projects)
}

/// 标出已经导入的项目。
pub fn mark_managed(snap: &Snapshot, list: &mut [EdgeProjectView]) {
  for p in list {
    p.managed_as = snap
      .world
      .edge_apps
      .iter()
      .find(|(n, r)| {
        r.spec.account == p.account
          && r.spec.kind == p.kind
          && r.spec.project_name(n) == p.project
      })
      .map(|(n, _)| n.clone());
  }
}

/// 定时任务：所有边缘应用和所有 Cloudflare 账号。
pub async fn sync_all(state: &AppState) -> Result<(), ApiError> {
  if state.core_move.frozen() {
    return Ok(());
  }
  let snap = snapshot::load(&state.db).await?;
  for name in snap.world.edge_apps.keys() {
    if state.core_move.frozen() {
      return Ok(());
    }
    if let Err(e) =
      sync_app_background(state, &snap, name, false, "同步边缘应用")
        .await
    {
      tracing::warn!("同步边缘应用 {name} 失败：{e}");
    }
  }
  for account in
    snap.accounts.iter().filter(|a| a.kind == "cloudflare")
  {
    if state.core_move.frozen() {
      return Ok(());
    }
    if let Err(e) = sync_account_background(
      state,
      &snap,
      &account.name,
      "同步边缘应用",
    )
    .await
    {
      tracing::warn!(
        "同步账号 {} 的 Workers / Pages 失败：{e}",
        account.name
      );
    }
  }
  Ok(())
}

/// 回滚已记录期望版本，只更新实况缓存。
pub async fn refresh_after_rollback(
  state: &AppState,
  name: &str,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let spec = &snap
    .world
    .edge_apps
    .get(name)
    .ok_or_else(|| edge::edge_not_found(name))?
    .spec;
  let cache =
    read(&snap, name, spec, snap.edge_cache.get(name)).await;
  let data = serde_json::to_string(&cache).map_err(db::json_err)?;
  let app = name.to_string();
  let cache_for_db = cache.clone();
  state
    .db
    .call(move |c| {
      write_app_cache(c, &app, &cache_for_db, &data, false, false)?;
      Ok(())
    })
    .await?;
  if let Some(error) = cache.live.error {
    return Err(ApiError::internal(error));
  }
  if !cache.live.exists {
    return Err(ApiError::not_found(format!(
      "远端暂时读不到项目 {name}"
    )));
  }
  Ok(())
}

/// Wharf 发布之后：同步并把新的线上版本记为期望版本。
pub async fn after_change(state: &AppState, name: &str) {
  let result = match snapshot::load(&state.db).await {
    Ok(snap) => sync_app(state, &snap, name, true).await,
    Err(e) => Err(e),
  };
  if let Err(e) = result {
    tracing::warn!("同步边缘应用 {name} 失败：{e}");
  }
}

/// 预览分支或 Worker 仅上传版本后：仅刷新缓存，不改动线上期望版本。
pub async fn after_preview(state: &AppState, name: &str) {
  let result = match snapshot::load(&state.db).await {
    Ok(snap) => sync_app(state, &snap, name, false).await,
    Err(e) => Err(e),
  };
  if let Err(e) = result {
    tracing::warn!("刷新边缘应用 {name} 缓存失败：{e}");
  }
}

/// 正在后台同步的应用，同一个不重复发起。
#[derive(Default)]
pub struct Syncing(Mutex<HashSet<String>>);

/// 数据旧了（或还没同步过）就在后台同步，不等结果。
pub fn sync_if_stale(
  state: &Arc<AppState>,
  snap: &Snapshot,
  name: &str,
) {
  let stale = snap
    .edge_checked
    .get(&format!("app:{name}"))
    .is_none_or(|t| now_ms() - t > STALE.as_millis() as i64);
  if !stale || state.core_move.frozen() {
    return;
  }
  {
    let mut running = state
      .edge_syncing
      .0
      .lock()
      .unwrap_or_else(|p| p.into_inner());
    if !running.insert(name.to_string()) {
      return;
    }
  }
  let state = state.clone();
  let name = name.to_string();
  tokio::spawn(async move {
    if let Ok(snap) = snapshot::load(&state.db).await
      && let Err(e) = sync_app_background(
        &state,
        &snap,
        &name,
        false,
        "刷新边缘应用缓存",
      )
      .await
    {
      tracing::warn!("同步边缘应用 {name} 失败：{e}");
    }
    state
      .edge_syncing
      .0
      .lock()
      .unwrap_or_else(|p| p.into_inner())
      .remove(&name);
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  fn cache(active: &[&str]) -> AppCache {
    AppCache {
      target: "cf/worker/w".into(),
      live: EdgeLive {
        exists: true,
        url: None,
        deployed_at: None,
        deployed_by: None,
        error: None,
        checked_at: Utc::now(),
      },
      versions: ["aaaaaaaa1", "bbbbbbbb2"]
        .iter()
        .map(|id| EdgeVersionView {
          id: id.to_string(),
          created_at: String::new(),
          last_deployed_at: None,
          source: None,
          message: None,
          active: active.contains(id),
          url: None,
          env: None,
          branch: None,
          percentage: None,
        })
        .collect(),
      domains: None,
      account_id: None,
    }
  }

  #[test]
  fn drift_when_live_version_is_not_the_recorded_one() {
    let expected = EdgeExpected {
      target: "cf/worker/w".into(),
      versions: "aaaaaaaa1".into(),
    };
    let t = "cf/worker/w";
    assert_eq!(
      drift(t, Some(&cache(&["aaaaaaaa1"])), Some(&expected)),
      None
    );
    assert!(
      drift(t, Some(&cache(&["bbbbbbbb2"])), Some(&expected))
        .unwrap()
        .contains("bbbbbbbb")
    );
    // 指向别的项目了：旧记录不算数。
    assert_eq!(
      drift(
        "cf/worker/x",
        Some(&cache(&["bbbbbbbb2"])),
        Some(&expected)
      ),
      None
    );
  }

  #[tokio::test]
  async fn edge_sync_preserves_cache_on_error_detects_empty_active_and_skips_deleted_app()
   {
    // 1. 瞬态读失败保留上次版本、域名与账户 ID 缓存，仅更新 error。
    let mut prev = cache(&["aaaaaaaa1"]);
    prev.live.url = Some("https://w.demo.workers.dev".into());
    prev.domains = Some(vec!["app.example.test".into()]);
    prev.account_id = Some("0123456789abcdef0123456789abcdef".into());
    let merged = merge_on_failure(
      prev.target.clone(),
      Some(&prev),
      "请求超时".into(),
      Utc::now(),
    );
    assert!(merged.live.exists);
    assert_eq!(merged.live.error.as_deref(), Some("请求超时"));
    assert_eq!(merged.versions.len(), 2);
    assert_eq!(merged.domains, Some(vec!["app.example.test".into()]));
    assert_eq!(merged.account_id, prev.account_id);

    // 2. 线上无生效版本或期望为空均报漂移；远端缺失自定义域名也报漂移。
    let expected = EdgeExpected {
      target: "cf/worker/w".into(),
      versions: "aaaaaaaa1".into(),
    };
    let empty_active = cache(&[]);
    assert!(
      drift("cf/worker/w", Some(&empty_active), Some(&expected))
        .unwrap()
        .contains("没有生效版本")
    );
    let empty_expected = EdgeExpected {
      target: "cf/worker/w".into(),
      versions: String::new(),
    };
    assert!(
      drift(
        "cf/worker/w",
        Some(&cache(&["aaaaaaaa1"])),
        Some(&empty_expected)
      )
      .unwrap()
      .contains("尚未记录有效版本")
    );
    assert!(
      domain_drift(
        "cf/worker/w",
        Some(&prev),
        &["missing.example.test".into()]
      )
      .unwrap()
      .contains("missing.example.test")
    );
    assert_eq!(
      domain_drift(
        "cf/worker/w",
        Some(&prev),
        &["APP.EXAMPLE.TEST".into()]
      ),
      None
    );

    // 3. 应用已被删除时写库直接跳过，不写回幽灵行。
    let state = crate::rules::tests::test_state();
    let data = serde_json::to_string(&prev).unwrap();
    let wrote = state
      .db
      .call(move |c| {
        write_app_cache(c, "w", &prev, &data, true, true)
      })
      .await
      .unwrap();
    assert!(!wrote);
    let snap = snapshot::load(&state.db).await.unwrap();
    assert!(!snap.edge_cache.contains_key("w"));
    assert!(!snap.edge_expected.contains_key("w"));
  }
}
