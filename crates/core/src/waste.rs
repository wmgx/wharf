//! 只读闲置与可清理资源盘点（`GET /api/waste` / `wharf waste`）。
//!
//! 只聚合现有能力（`secret unused`、`data cleanup`、`server image ls`/`server prune`、
//! `inspect top` 流量与资源上限建议），不自动清理，也不估算金额。

mod evaluate;
mod protect;
mod sources;
mod telemetry;
#[cfg(test)]
mod tests;

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::Duration,
};

use axum::{
  Json,
  extract::{Query, State},
};
use chrono::Utc;
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, LocalImage},
  view::Perm,
  waste::{WasteCategory, WasteGap, WasteReport, WasteSourceError},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms},
  snapshot::{self, Snapshot},
  state::AppState,
};

use evaluate::{
  DomainEvalCtx, ServiceEvalCtx, evaluate_domains, evaluate_services,
};
use protect::{
  ProtectedCloudIps, ProtectedImages, collect_snapshot_cloud_ips,
  collect_snapshot_images, load_deployment_images,
  load_rotate_ip_refs,
};
use sources::{
  CloudIpFetch, ImageFetch, evaluate_cloud_ips, evaluate_data,
  evaluate_images, evaluate_secrets,
};
use telemetry::{
  DAY_MS, DEFAULT_DAYS, MAX_DAYS, MIN_OBSERVE_DAYS, ServiceRoles,
  ServiceTelemetryTarget, load_telemetry,
};

const CLOUD_TIMEOUT: Duration = Duration::from_secs(15);
const IMAGE_TIMEOUT: Duration = Duration::from_secs(15);
const FETCH_CONCURRENCY: usize = 4;

#[derive(Default, Deserialize)]
pub struct WasteQuery {
  pub days: Option<u32>,
  pub category: Option<String>,
}

fn parse_categories(
  raw: Option<&str>,
  auth: &Auth,
) -> Result<(Vec<WasteCategory>, bool), ApiError> {
  let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
    if auth.services.is_some() {
      return Ok((
        vec![
          WasteCategory::Domain,
          WasteCategory::Service,
          WasteCategory::Data,
        ],
        true,
      ));
    }
    return Ok((WasteCategory::ALL.to_vec(), false));
  };

  let mut out = Vec::new();
  for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty())
  {
    let cat = WasteCategory::parse(token)?;
    if !out.contains(&cat) {
      out.push(cat);
    }
  }
  if out.is_empty() {
    return Err(ApiError::invalid("category 不能为空").with_hint(
      "可选分类：domain、service、cloud_ip、secret、data、image",
    ));
  }
  if let Some(allowed) = &auth.services
    && out.iter().any(|c| c.is_global_only())
  {
    return Err(crate::token_scope::forbidden(
      &auth.name,
      allowed,
      "；未引用密钥、旧镜像和闲置云 IP 盘点需要全局视野",
    ));
  }
  Ok((out, false))
}

fn validate_days(days: Option<u32>) -> Result<u32, ApiError> {
  let days = days.unwrap_or(DEFAULT_DAYS);
  if !(1..=MAX_DAYS).contains(&days) {
    return Err(
      ApiError::invalid(format!("days 须在 1 到 {MAX_DAYS} 之间"))
        .with_hint("例如：wharf waste --days 30"),
    );
  }
  Ok(days)
}

fn is_cloud_permission_error(err: &ApiError) -> bool {
  err.code == ErrorCode::Forbidden
    || err
      .details
      .as_ref()
      .and_then(|d| d.get("provider_code"))
      .and_then(serde_json::Value::as_str)
      == Some(wharf_providers::error::code::AUTH_FAILED)
}

async fn fetch_cloud_ips(
  state: &AppState,
  auth: &Auth,
  accounts: Vec<db::AccountRow>,
  cancel: CancellationToken,
) -> Vec<(String, String, CloudIpFetch)> {
  if accounts.is_empty()
    || !auth.has(Perm::Admin)
    || auth.services.is_some()
  {
    return Vec::new();
  }

  stream::iter(accounts)
    .map(|account| {
      let account_cancel = cancel.child_token();
      async move {
        let db::AccountRow {
          name, kind, token, ..
        } = account;
        if kind == "aliyun" {
          return (
            name,
            kind,
            CloudIpFetch::InsufficientPermission(
              "当前仅包含 ECS 只读权限，未覆盖弹性公网 IP 查询".into(),
            ),
          );
        }
        if kind != "gcp" {
          return (
            name,
            kind,
            CloudIpFetch::InsufficientPermission(
              "当前云厂商暂未接入静态 IP 盘点".into(),
            ),
          );
        }
        let fetch = async {
          let client =
            crate::cloud::connect::open(state, &token).await?;
          client.inventory().await.map_err(|e| {
            ApiError::new(ErrorCode::Provider, e.message)
              .with_details(serde_json::json!({"provider_code": e.code}))
          })
        };
        let outcome = tokio::select! {
          _ = account_cancel.cancelled() => CloudIpFetch::Failed {
            message: "云端静态 IP 查询已取消".into(),
            hint: None,
          },
          res = tokio::time::timeout(CLOUD_TIMEOUT, fetch) => match res {
            Ok(Ok(inv)) => CloudIpFetch::Inventory(inv),
            Ok(Err(err)) if is_cloud_permission_error(&err) => {
              CloudIpFetch::InsufficientPermission(
                format!("云端权限不足（{}）", err.message),
              )
            }
            Ok(Err(err)) => {
              let err = crate::log_redact::redact_error(err);
              CloudIpFetch::Failed {
                message: format!("云端查询失败：{}", err.message),
                hint: err.hint,
              }
            }
            Err(_) => CloudIpFetch::Failed {
              message: format!(
                "云端查询超时（超过 {} 秒）",
                CLOUD_TIMEOUT.as_secs()
              ),
              hint: Some(
                "可稍后重试，或用 wharf waste --category 跳过 cloud_ip"
                  .into(),
              ),
            },
          }
        };
        (name, kind, outcome)
      }
    })
    .buffer_unordered(FETCH_CONCURRENCY)
    .collect()
    .await
}

async fn fetch_server_images(
  state: &AppState,
  snap: &Snapshot,
  cancel: &CancellationToken,
) -> Vec<(String, ImageFetch)> {
  let servers: Vec<String> =
    snap.world.servers.keys().cloned().collect();
  stream::iter(servers)
    .map(|server| {
      let server_cancel = cancel.child_token();
      async move {
        if !state.hub.is_online(&server) {
          return (server, ImageFetch::Offline);
        }
        let res = {
          let call = state.hub.call::<Vec<LocalImage>>(
            &server,
            AgentOp::ListImages,
            IMAGE_TIMEOUT,
            None,
            &server_cancel,
          );
          tokio::pin!(call);
          tokio::select! {
            _ = server_cancel.cancelled() => {
              Err(ApiError::new(ErrorCode::Cancelled, "镜像盘点已取消"))
            }
            res = &mut call => res,
            _ = tokio::time::sleep(IMAGE_TIMEOUT) => {
              server_cancel.cancel();
              let _ = tokio::time::timeout(Duration::from_secs(1), call).await;
              Err(ApiError::new(
                ErrorCode::Timeout,
                format!("服务器 {server} 镜像查询超过 {} 秒", IMAGE_TIMEOUT.as_secs()),
              ))
            }
          }
        };
        let outcome = match res {
          Ok(raw) => ImageFetch::Ready(
            crate::server_images::aggregate_images(
              snap, &server, raw, true,
            ),
          ),
          Err(err) => {
            let err = crate::log_redact::redact_error(err);
            ImageFetch::Failed {
              message: format!(
                "服务器 {server} 镜像查询失败：{}",
                err.message
              ),
              hint: err.hint,
            }
          }
        };
        (server, outcome)
      }
    })
    .buffer_unordered(FETCH_CONCURRENCY)
    .collect()
    .await
}

/// `GET /api/waste?days=30&category=`
pub async fn show(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<WasteQuery>,
) -> ApiResult<WasteReport> {
  auth.require(Perm::Read)?;
  let days = validate_days(q.days)?;
  let (categories, scoped_filtered) =
    parse_categories(q.category.as_deref(), &auth)?;
  let mut report = collect_with(
    &state,
    &auth,
    days,
    categories,
    now_ms(),
    |accounts, cancel| {
      fetch_cloud_ips(&state, &auth, accounts, cancel)
    },
  )
  .await?;
  if scoped_filtered {
    report.notes.push(
      "当前令牌限定服务范围，仅盘点范围内的域名、服务和无主数据；未引用密钥、旧镜像和闲置云 IP 需要全局只读令牌"
        .into(),
    );
  }
  Ok(Json(report))
}

async fn collect_with<F, Fut>(
  state: &AppState,
  auth: &Auth,
  days: u32,
  categories: Vec<WasteCategory>,
  now: i64,
  cloud_fetcher: F,
) -> Result<WasteReport, ApiError>
where
  F: FnOnce(Vec<db::AccountRow>, CancellationToken) -> Fut,
  Fut: Future<Output = Vec<(String, String, CloudIpFetch)>>,
{
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();

  let snap = snapshot::load(&state.db).await?;
  let net = snap.net(&snap.world);
  let want = |cat: WasteCategory| categories.contains(&cat);
  let want_domain = want(WasteCategory::Domain);
  let want_service = want(WasteCategory::Service);
  let want_cloud_ip = want(WasteCategory::CloudIp);
  let want_secret = want(WasteCategory::Secret);
  let want_data = want(WasteCategory::Data);
  let want_image = want(WasteCategory::Image);
  let can_query_cloud =
    auth.has(Perm::Admin) && auth.services.is_none();

  let mut items = Vec::new();
  let mut insufficient = Vec::new();
  let mut source_errors = Vec::new();
  let mut notes = Vec::new();

  let online_servers: BTreeSet<String> = snap
    .world
    .servers
    .keys()
    .filter(|srv| state.hub.is_online(srv))
    .cloned()
    .collect();

  let need_telemetry = want_domain || want_service;
  let telemetry = if need_telemetry {
    let servers: Vec<String> =
      snap.world.servers.keys().cloned().collect();
    let services: Vec<ServiceTelemetryTarget> = if want_service {
      snap
        .world
        .services
        .iter()
        .filter(|(name, _)| {
          auth
            .services
            .as_ref()
            .is_none_or(|allowed| allowed.contains(*name))
        })
        .map(|(name, row)| ServiceTelemetryTarget {
          name: name.clone(),
          instance_id: row.instance_id.clone(),
          applied_at: snap
            .applied
            .get(name)
            .map_or(0, |a| a.at.timestamp_millis()),
        })
        .collect()
    } else {
      Vec::new()
    };
    state
      .db
      .call(move |c| {
        load_telemetry(c, &servers, &services, days, now)
      })
      .await?
  } else {
    Default::default()
  };

  if telemetry.truncated {
    notes.push(
      "服务指标扫描点数触及查询上限，受影响服务已记为数据不足，不判为闲置"
        .into(),
    );
  }
  if want_service
    && telemetry.metrics_retention_days > 0
    && telemetry.metrics_retention_days < days
  {
    notes.push(format!(
      "当前指标保留期为 {} 天，服务占用观察时长不超过 {} 天",
      telemetry.metrics_retention_days,
      telemetry.metrics_retention_days
    ));
  }
  if want_domain {
    notes.push(
      "域名流量复用网关按域名聚合计数（traffic.host_reqs），无法自动剥离健康探测与爬虫流量；若需排查可配合 wharf gateway logs <网关> --access --host <域名> [--scanners]"
        .into(),
    );
  }

  // 非管理员或受限令牌绝不查 db::accounts，避免暴露云账号名与厂商。
  let cloud_accounts = if want_cloud_ip && can_query_cloud {
    state
      .db
      .call_credentials(|c, key| {
        Ok(
          db::accounts(c, key)?
            .into_iter()
            .filter(|a| matches!(a.kind.as_str(), "gcp" | "aliyun"))
            .collect::<Vec<_>>(),
        )
      })
      .await?
  } else {
    Vec::new()
  };
  let protected_cloud_ips = if want_cloud_ip && can_query_cloud {
    let mut protected = collect_snapshot_cloud_ips(&snap, &net);
    let rotated = state.db.call(|c| load_rotate_ip_refs(c)).await?;
    protected.extend(rotated);
    protected
  } else {
    ProtectedCloudIps::default()
  };
  let protected_images = if want_image {
    let (mut protected, targets) = collect_snapshot_images(&snap);
    let from_deployments = state
      .db
      .call(move |c| load_deployment_images(c, &targets))
      .await?;
    protected.extend(from_deployments);
    protected
  } else {
    ProtectedImages::default()
  };

  let rollup_fut = async {
    if need_telemetry {
      let from = crate::traffic::current_day_start(
        now - i64::from(days.saturating_sub(1)) * DAY_MS,
      );
      Some(crate::traffic::host_rollup(&state.db, from, None).await)
    } else {
      None
    }
  };
  let limits_fut = async {
    if want_service {
      Some(
        crate::resource_top::suggest_for_services(
          state,
          &snap,
          auth.services.as_ref(),
          i64::from(days.min(14)),
          now,
        )
        .await,
      )
    } else {
      None
    }
  };
  let secrets_fut = async {
    if want_secret {
      Some(crate::api::read_secret_views(state).await)
    } else {
      None
    }
  };
  let data_fut = async {
    if want_data {
      Some(
        crate::data_cleanup::overview_readonly(state, auth, &cancel)
          .await,
      )
    } else {
      None
    }
  };
  let images_fut = async {
    if want_image {
      Some(fetch_server_images(state, &snap, &cancel).await)
    } else {
      None
    }
  };
  let cloud_fut = async {
    if want_cloud_ip && can_query_cloud {
      Some(cloud_fetcher(cloud_accounts, cancel.clone()).await)
    } else {
      None
    }
  };

  let (
    rollup_res,
    limits_res,
    secrets_res,
    data_res,
    images_res,
    cloud_res,
  ) = tokio::join!(
    rollup_fut,
    limits_fut,
    secrets_fut,
    data_fut,
    images_fut,
    cloud_fut
  );

  // 1. 域名与服务（服务复用域名的零流量判定结果）。
  let route_outcomes = if need_telemetry {
    match rollup_res {
      Some(Ok(rollup)) => {
        let live = crate::http_stats::route_window_snapshot(
          now, 3_600_000, None,
        );
        let domain_res = evaluate_domains(&DomainEvalCtx {
          snap: &snap,
          net: &net,
          listen_port: state.listen_port,
          allowed_services: auth.services.as_ref(),
          online_servers: &online_servers,
          telemetry: &telemetry,
          rollup: &rollup,
          live: &live,
          days,
          now,
        });
        if want_domain {
          items.extend(domain_res.items);
          insufficient.extend(domain_res.gaps);
        }
        domain_res.outcomes
      }
      Some(Err(err)) => {
        let err = crate::log_redact::redact_error(err);
        if want_domain {
          source_errors.push(WasteSourceError {
            category: WasteCategory::Domain,
            source: "traffic.host_rollup".into(),
            message: format!("域名流量统计查询失败：{}", err.message),
            hint: err.hint,
          });
        }
        BTreeMap::new()
      }
      None => BTreeMap::new(),
    }
  } else {
    BTreeMap::new()
  };

  if want_service {
    let limit_suggestions: BTreeMap<String, _> = match limits_res {
      Some(Ok(list)) => list
        .into_iter()
        .map(|row| (row.name.clone(), row))
        .collect(),
      Some(Err(err)) => {
        let err = crate::log_redact::redact_error(err);
        source_errors.push(WasteSourceError {
          category: WasteCategory::Service,
          source: "metrics.limits_suggest".into(),
          message: format!(
            "服务资源上限建议查询失败：{}",
            err.message
          ),
          hint: err.hint,
        });
        BTreeMap::new()
      }
      None => BTreeMap::new(),
    };
    let roles =
      ServiceRoles::from_snapshot(&snap, &net, state.listen_port);
    let (svc_items, svc_gaps) = evaluate_services(&ServiceEvalCtx {
      snap: &snap,
      net: &net,
      listen_port: state.listen_port,
      allowed_services: auth.services.as_ref(),
      online_servers: &online_servers,
      telemetry: &telemetry,
      roles: &roles,
      route_outcomes: &route_outcomes,
      limit_suggestions: &limit_suggestions,
      days,
      now,
    });
    items.extend(svc_items);
    insufficient.extend(svc_gaps);
  }

  // 2. 闲置云 IP。
  if want_cloud_ip && !can_query_cloud {
    insufficient.push(WasteGap {
      category: WasteCategory::CloudIp,
      subject: "cloud_ip".into(),
      server: None,
      service: None,
      observed_days: None,
      reason:
        "查询云端静态 IP 需要全局管理员权限，数据不足，不判为闲置"
          .into(),
    });
  } else if let Some(results) = cloud_res {
    let (cloud_items, cloud_gaps, cloud_errors) =
      evaluate_cloud_ips(results, &protected_cloud_ips);
    items.extend(cloud_items);
    insufficient.extend(cloud_gaps);
    source_errors.extend(cloud_errors);
  }

  // 3. 未引用密钥。
  if let Some(res) = secrets_res {
    match res {
      Ok(views) => items.extend(evaluate_secrets(&views, now)),
      Err(err) => {
        let err = crate::log_redact::redact_error(err);
        source_errors.push(WasteSourceError {
          category: WasteCategory::Secret,
          source: "secrets".into(),
          message: format!("密钥引用盘点失败：{}", err.message),
          hint: err.hint,
        });
      }
    }
  }

  // 4. 无主数据。
  let covered_orphan_images = if let Some(res) = data_res {
    match res {
      Ok(view) => {
        let (data_items, data_gaps, data_errors, orphan_images) =
          evaluate_data(&view, now);
        items.extend(data_items);
        insufficient.extend(data_gaps);
        source_errors.extend(data_errors);
        orphan_images
      }
      Err(err) => {
        let err = crate::log_redact::redact_error(err);
        source_errors.push(WasteSourceError {
          category: WasteCategory::Data,
          source: "data_cleanup".into(),
          message: format!("无主数据盘点失败：{}", err.message),
          hint: err.hint,
        });
        BTreeSet::new()
      }
    }
  } else {
    BTreeSet::new()
  };

  // 5. 旧镜像。
  if let Some(results) = images_res {
    let now_dt = chrono::DateTime::from_timestamp_millis(now)
      .unwrap_or_else(Utc::now);
    let (img_items, img_gaps, img_errors) = evaluate_images(
      results,
      days,
      now_dt,
      &covered_orphan_images,
      &protected_images,
    );
    if img_items.len() > 1 {
      notes.push("多张旧镜像体积为表观之和，共享层仅释放一次".into());
    }
    items.extend(img_items);
    insufficient.extend(img_gaps);
    source_errors.extend(img_errors);
  }

  // 确定性排序并脱敏。
  items.sort_by(|a, b| {
    a.category
      .cmp(&b.category)
      .then_with(|| b.reclaimable_bytes.cmp(&a.reclaimable_bytes))
      .then_with(|| {
        b.reclaimable_memory_bytes.cmp(&a.reclaimable_memory_bytes)
      })
      .then_with(|| a.subject.cmp(&b.subject))
  });
  insufficient.sort_by(|a, b| {
    a.category
      .cmp(&b.category)
      .then_with(|| a.subject.cmp(&b.subject))
  });
  source_errors.sort_by(|a, b| {
    a.category
      .cmp(&b.category)
      .then_with(|| a.source.cmp(&b.source))
  });

  for err in &mut source_errors {
    err.message = crate::log_redact::redact_text_with(
      &err.message,
      &snap.log_values,
    );
    if let Some(hint) = &mut err.hint {
      *hint =
        crate::log_redact::redact_text_with(hint, &snap.log_values);
    }
  }

  let mut report = WasteReport {
    days,
    min_observe_days: MIN_OBSERVE_DAYS,
    categories,
    summary: Default::default(),
    items,
    insufficient,
    source_errors,
    notes,
  };
  report.recompute_summary();
  Ok(report)
}
