use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::Duration,
};

use axum::{
  Json,
  extract::{Query, State},
};
use rusqlite::params;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, AgentReport, LocalImage, ProjectMetrics},
  resources::{
    AgentUsage, ComponentUsage, ImageRow, ImagesView, RouteTopView,
    RouteTrafficRow, UsageKind, UsageRow, percent,
  },
  spec::{RouteSpec, ServerSettings},
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{now_ms, sql_err},
  rules::resources::service_limit,
  snapshot,
  state::AppState,
};

mod limits;
pub(crate) use limits::{
  get as suggest_limits, suggest_for_services,
};

const IMAGE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
pub struct Filter {
  server: Option<String>,
  service: Option<String>,
  #[serde(default)]
  containers: bool,
}

pub fn agent_usage(
  settings: &ServerSettings,
  report: Option<&AgentReport>,
) -> AgentUsage {
  let sample = report.and_then(|r| r.metrics.as_deref());
  let state = report.and_then(|r| r.agent_memory.as_ref());
  let mem = sample.and_then(|m| m.agent_mem);
  let memory_limit = state.and_then(|s| s.limit);
  AgentUsage {
    configured_limit: settings.agent_memory_bytes(),
    cpu: sample.and_then(|m| m.agent_cpu),
    mem,
    memory_limit,
    memory_pct: mem
      .zip(memory_limit)
      .and_then(|(used, total)| percent(used, total)),
    limit_error: state.and_then(|s| s.error.clone()),
  }
}

pub async fn usage(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(filter): Query<Filter>,
) -> ApiResult<Vec<UsageRow>> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&state.db).await?;
  let servers = servers(&snap, &filter)?;
  let mut rows = Vec::new();
  if filter.containers && filter.service.is_none() {
    return Err(
      ApiError::invalid("--containers 需要 --service").into(),
    );
  }
  if let Some(service) = &filter.service {
    crate::token_scope::require_service(&auth, service)?;
    if !snap.world.services.contains_key(service) {
      return Err(
        ApiError::not_found(format!("服务 {service} 不存在")).into(),
      );
    }
  }
  for server in servers {
    let online = state.hub.is_online(server);
    let report = snap.agent(server).and_then(|a| a.report.as_ref());
    let sample = online
      .then(|| report.and_then(|r| r.metrics.as_deref()))
      .flatten();
    let project =
      |name: &str| sample.and_then(|m| m.projects.get(name));
    for (name, row) in
      snap.world.services.iter().filter(|(name, _)| {
        snapshot::service_runtime_server(&snap, name) == Some(server)
          && filter
            .service
            .as_ref()
            .is_none_or(|selected| selected == *name)
      })
    {
      let mut usage = project_row(
        name,
        UsageKind::Service,
        server,
        project(name),
        service_limit(&row.spec),
      );
      if filter.containers {
        usage.components =
          component_usage(&state, row, server).await?;
      }
      rows.push(usage);
    }
    if filter.service.is_some() {
      continue;
    }
    for (name, _) in snap
      .world
      .gateways
      .iter()
      .filter(|(_, g)| g.spec.server == server)
    {
      rows.push(project_row(
        name,
        UsageKind::Gateway,
        server,
        project(&crate::world::gateway_project(name)),
        None,
      ));
    }
    if snap.agent(server).is_some_and(|a| a.public_key.is_some()) {
      let agent =
        agent_usage(&snap.world.servers[server].settings, report);
      rows.push(UsageRow {
        components: Vec::new(),
        name: "wharf-agent".into(),
        kind: UsageKind::Agent,
        server: server.into(),
        cpu: agent.cpu.map(f64::from),
        mem: agent.mem,
        memory_limit: agent.memory_limit.filter(|&v| v > 0),
        memory_pct: agent.memory_pct,
        net_rx: None,
        net_tx: None,
      });
    }
  }
  rows.sort_by(|a, b| {
    b.cpu
      .partial_cmp(&a.cpu)
      .unwrap_or(std::cmp::Ordering::Equal)
  });
  Ok(Json(rows))
}

async fn component_usage(
  state: &AppState,
  row: &crate::world::ServiceRow,
  server: &str,
) -> Result<Vec<ComponentUsage>, ApiError> {
  let wharf_api_types::spec::Source::Compose {
    content: Some(content),
    ..
  } = &row.spec.source
  else {
    return Ok(Vec::new());
  };
  let doc = crate::render::parse_compose(content)?;
  let Some(services) = doc["services"].as_mapping() else {
    return Ok(Vec::new());
  };
  let mut entries = Vec::new();
  for (key, body) in services {
    let Some(name) = key.as_str() else { continue };
    let legacy = row
      .spec
      .container
      .as_deref()
      .map_or(services.len() == 1, |target| target == name);
    let limits = row.spec.container_limits.get(name).or_else(|| {
      legacy.then_some(row.spec.limits.as_ref()).flatten()
    });
    let deploy = &body["deploy"]["resources"]["limits"];
    let cpu = deploy
      .get("cpus")
      .or_else(|| body.get("cpus"))
      .and_then(|value| {
        value.as_f64().or_else(|| value.as_str()?.parse().ok())
      })
      .filter(|value| value.is_finite() && *value > 0.0)
      .map(|value| (value * 1000.0).round() as u32);
    let pids = deploy
      .get("pids")
      .or_else(|| body.get("pids_limit"))
      .and_then(|value| {
        value
          .as_u64()
          .and_then(|n| u32::try_from(n).ok())
          .or_else(|| value.as_str()?.parse().ok())
      })
      .filter(|&n| n > 0);
    entries.push((
      crate::metrics::component_subject(
        &row.instance_id,
        server,
        name,
      ),
      ComponentUsage {
        name: name.into(),
        cpu_limit_milli: limits
          .and_then(|limit| limit.cpu_milli)
          .or(cpu),
        memory_limit: crate::lint::effective_component_memory(
          &row.spec,
          key,
          body,
          services.len() == 1,
        )
        .filter(|&mb| mb > 0.0)
        .map(|mb| (mb * (1 << 20) as f64) as u64),
        pids_limit: limits.and_then(|limit| limit.pids).or(pids),
        cpu_peak: None,
        memory_peak: None,
      },
    ));
  }
  state
    .db
    .call(move |c| {
      entries
        .into_iter()
        .map(|(subject, mut row)| {
          (row.cpu_peak, row.memory_peak) =
            crate::metrics::component_peaks(c, &subject)?;
          Ok(row)
        })
        .collect()
    })
    .await
}

fn project_row(
  name: &str,
  kind: UsageKind,
  server: &str,
  sample: Option<&ProjectMetrics>,
  limit: Option<u64>,
) -> UsageRow {
  UsageRow {
    components: Vec::new(),
    name: name.into(),
    kind,
    server: server.into(),
    cpu: sample.map(|s| f64::from(s.cpu)),
    mem: sample.map(|s| s.mem),
    memory_limit: limit,
    memory_pct: limit
      .zip(sample)
      .and_then(|(total, s)| percent(s.mem, total)),
    net_rx: sample.map(|s| s.net_rx),
    net_tx: sample.map(|s| s.net_tx),
  }
}

fn servers<'a>(
  snap: &'a snapshot::Snapshot,
  filter: &Filter,
) -> Result<Vec<&'a str>, ApiError> {
  if let Some(name) = &filter.server {
    let (server, _) = snap
      .world
      .servers
      .get_key_value(name)
      .ok_or_else(|| crate::world::server_not_found(name))?;
    Ok(vec![server.as_str()])
  } else {
    Ok(snap.world.servers.keys().map(String::as_str).collect())
  }
}

fn calc_unused_image_bytes(images: &[LocalImage]) -> u64 {
  let in_use: BTreeSet<&str> = images
    .iter()
    .filter(|img| !img.used_by.is_empty())
    .map(|img| img.id.as_str())
    .collect();
  let mut seen_unused = BTreeSet::new();
  let mut unused = 0_u64;
  for image in images {
    if !in_use.contains(image.id.as_str())
      && seen_unused.insert(image.id.as_str())
    {
      unused = unused.saturating_add(image.size);
    }
  }
  unused
}

pub async fn images(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(filter): Query<Filter>,
) -> ApiResult<ImagesView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&state.db).await?;
  let target_servers = servers(&snap, &filter)?;
  let mut view = ImagesView::default();
  let mut online_servers = Vec::new();
  for server in target_servers {
    if state.hub.is_online(server) {
      online_servers.push(server);
    } else {
      view.errors.insert(server.into(), "服务器离线".into());
    }
  }
  let results = futures_util::future::join_all(online_servers.into_iter().map(|server| {
    let hub = &state.hub;
    async move {
      let cancel = CancellationToken::new();
      let call = hub.call::<Vec<LocalImage>>(server, AgentOp::ListImages, IMAGE_TIMEOUT, None, &cancel);
      tokio::pin!(call);
      let result = tokio::select! {
        result = &mut call => result,
        _ = tokio::time::sleep(IMAGE_TIMEOUT) => {
          cancel.cancel();
          let _ = tokio::time::timeout(Duration::from_secs(1), call).await;
          Err(ApiError::new(ErrorCode::Timeout, "镜像查询超过 15 秒"))
        }
      };
      (server, result)
    }
  })).await;
  for (server, result) in results {
    match result {
      Ok(images) => {
        let unused = calc_unused_image_bytes(&images);
        for image in images {
          view.rows.push(ImageRow {
            server: server.into(),
            image,
          });
        }
        view.unused.insert(server.into(), unused);
      }
      Err(e) => {
        view.errors.insert(server.into(), e.message);
      }
    }
  }
  view.rows.sort_by(|a, b| {
    b.image
      .size
      .cmp(&a.image.size)
      .then_with(|| a.image.image.cmp(&b.image.image))
  });
  Ok(Json(view))
}

#[derive(Deserialize)]
pub struct RouteFilter {
  server: Option<String>,
  service: Option<String>,
  range: Option<String>,
  by: Option<String>,
}

fn route_target(spec: &RouteSpec) -> (String, String) {
  if let Some(up) = &spec.upstream {
    return (up.clone(), "upstream".into());
  }
  if let Some(redir) = &spec.redirect {
    return (redir.clone(), "redirect".into());
  }
  if !spec.service.is_empty()
    && spec.paths.iter().all(|p| {
      p.upstream.is_none()
        && p.service.as_deref().is_none_or(|s| s == spec.service)
    })
  {
    return (spec.service.clone(), "service".into());
  }
  if !spec.service.is_empty() {
    (format!("{}（多路径）", spec.service), "multi".into())
  } else {
    ("多路径".into(), "multi".into())
  }
}

fn route_matches_service(spec: &RouteSpec, service: &str) -> bool {
  spec.service == service
    || spec
      .paths
      .iter()
      .any(|p| p.service.as_deref() == Some(service))
}

pub async fn routes(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Query(filter): Query<RouteFilter>,
) -> ApiResult<RouteTopView> {
  auth.require(Perm::Read)?;
  let view = routes_at(&state, &auth, &filter, now_ms()).await?;
  Ok(Json(view))
}

async fn routes_at(
  state: &AppState,
  auth: &Auth,
  filter: &RouteFilter,
  now: i64,
) -> Result<RouteTopView, ApiError> {
  let range = filter.range.as_deref().unwrap_or("1h");
  if !matches!(range, "5m" | "1h" | "today" | "7d" | "30d" | "month")
  {
    return Err(ApiError::invalid(
      "range 仅支持 5m、1h、today、7d、30d、month",
    ));
  }
  let by = filter.by.as_deref().unwrap_or("bytes");
  if !matches!(by, "bytes" | "reqs" | "err" | "4xx" | "5xx" | "p95") {
    return Err(ApiError::invalid(
      "by 仅支持 bytes、reqs、err、4xx、5xx、p95",
    ));
  }
  let snap = snapshot::load(&state.db).await?;
  if let Some(server) = filter.server.as_deref()
    && !snap.world.servers.contains_key(server)
  {
    return Err(crate::world::server_not_found(server));
  }
  if let Some(service) = filter.service.as_deref() {
    crate::token_scope::require_service(auth, service)?;
    if !snap.world.services.contains_key(service) {
      return Err(ApiError::not_found(format!(
        "服务 {service} 不存在"
      )));
    }
  }

  let mut rows: Vec<RouteTrafficRow> = Vec::new();
  if matches!(range, "5m" | "1h") {
    let win = if range == "5m" { 300_000 } else { 3_600_000 };
    let mem = crate::http_stats::route_window_snapshot(
      now,
      win,
      filter.server.as_deref(),
    );
    for (host, agg) in mem {
      let route = snap.world.routes.get(&host);
      if let Some(svc) = filter.service.as_deref()
        && !route.is_some_and(|r| route_matches_service(&r.spec, svc))
      {
        continue;
      }
      let (target, target_kind) = route
        .map(|r| route_target(&r.spec))
        .unwrap_or_else(|| ("(已删路由)".into(), "unknown".into()));
      let bytes_total = agg.bytes_in.saturating_add(agg.bytes_out);
      let err_pct = if agg.reqs > 0 {
        100.0 * agg.c5xx as f64 / agg.reqs as f64
      } else {
        0.0
      };
      rows.push(RouteTrafficRow {
        host,
        target,
        target_kind,
        servers: agg.servers.into_iter().collect(),
        reqs: agg.reqs,
        c2xx: agg.c2xx,
        c4xx: agg.c4xx,
        c5xx: agg.c5xx,
        c429: agg.c429,
        c401_403: agg.c401_403,
        bytes_in: agg.bytes_in,
        bytes_out: agg.bytes_out,
        bytes_total,
        err_pct,
        p50_ms: agg.p50_ms,
        p95_ms: agg.p95_ms,
        qps: Some(agg.qps),
      });
    }
  } else {
    let from = match range {
      "today" => crate::traffic::current_day_start(now),
      "7d" => crate::traffic::current_day_start(now - 6 * 86_400_000),
      "30d" => {
        crate::traffic::current_day_start(now - 29 * 86_400_000)
      }
      "month" => {
        let reset = filter
          .server
          .as_deref()
          .and_then(|s| snap.world.servers.get(s))
          .and_then(|r| r.settings.traffic_reset_day)
          .unwrap_or(1) as u32;
        crate::traffic::billing_since_ms(reset)
      }
      _ => unreachable!(),
    };
    let rollup = crate::traffic::host_rollup(
      &state.db,
      from,
      filter.server.as_deref(),
    )
    .await?;
    let p95_map: BTreeMap<String, f64> = state
      .db
      .call(move |c| {
        let mut stmt = c
          .prepare(
            "SELECT subject, AVG(value) FROM points
             WHERE name = 'route.p95' AND at >= ?1
             GROUP BY subject",
          )
          .map_err(sql_err)?;
        let rows = stmt
          .query_map(params![from], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
          })
          .map_err(sql_err)?;
        let mut map = BTreeMap::new();
        for row in rows {
          let (host, val) = row.map_err(sql_err)?;
          if val.is_finite() && val >= 0.0 {
            map.insert(host, val);
          }
        }
        Ok(map)
      })
      .await?;
    for (host, agg) in rollup {
      let route = snap.world.routes.get(&host);
      if let Some(svc) = filter.service.as_deref()
        && !route.is_some_and(|r| route_matches_service(&r.spec, svc))
      {
        continue;
      }
      let (target, target_kind) = route
        .map(|r| route_target(&r.spec))
        .unwrap_or_else(|| ("(已删路由)".into(), "unknown".into()));
      let bytes_total = agg.bytes_in.saturating_add(agg.bytes_out);
      let err_pct = if agg.reqs > 0 {
        100.0 * agg.c5xx as f64 / agg.reqs as f64
      } else {
        0.0
      };
      rows.push(RouteTrafficRow {
        p95_ms: p95_map.get(&host).copied(),
        host,
        target,
        target_kind,
        servers: agg.servers.into_iter().collect(),
        reqs: agg.reqs,
        c2xx: agg.c2xx,
        c4xx: agg.c4xx,
        c5xx: agg.c5xx,
        c429: agg.c429,
        c401_403: agg.c401_403,
        bytes_in: agg.bytes_in,
        bytes_out: agg.bytes_out,
        bytes_total,
        err_pct,
        p50_ms: None,
        qps: None,
      });
    }
  }

  rows.sort_by(|a, b| match by {
    "reqs" => b
      .reqs
      .cmp(&a.reqs)
      .then_with(|| b.bytes_total.cmp(&a.bytes_total))
      .then_with(|| a.host.cmp(&b.host)),
    "err" => b
      .err_pct
      .total_cmp(&a.err_pct)
      .then_with(|| b.c5xx.cmp(&a.c5xx))
      .then_with(|| a.host.cmp(&b.host)),
    "4xx" => b
      .c4xx
      .cmp(&a.c4xx)
      .then_with(|| b.c429.cmp(&a.c429))
      .then_with(|| a.host.cmp(&b.host)),
    "5xx" => b
      .c5xx
      .cmp(&a.c5xx)
      .then_with(|| b.reqs.cmp(&a.reqs))
      .then_with(|| a.host.cmp(&b.host)),
    "p95" => b
      .p95_ms
      .unwrap_or(0.0)
      .total_cmp(&a.p95_ms.unwrap_or(0.0))
      .then_with(|| a.host.cmp(&b.host)),
    _ => b
      .bytes_total
      .cmp(&a.bytes_total)
      .then_with(|| b.reqs.cmp(&a.reqs))
      .then_with(|| a.host.cmp(&b.host)),
  });

  Ok(RouteTopView {
    range: range.into(),
    by: by.into(),
    rows,
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::db;
  use wharf_api_types::agent::HostTraffic;

  #[tokio::test]
  async fn routes_view_merges_memory_and_daily_rollups() {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    crate::http_stats::clear_for_test();
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        for w in [
          db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "gateway".into(),
            name: "gw1".into(),
            spec: serde_json::json!({
              "kind": "caddy",
              "server": "s1"
            }),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "route".into(),
            name: "big.example.com".into(),
            spec: serde_json::json!({
              "hostname": "big.example.com",
              "upstream": "127.0.0.1:8080",
              "gateway": "gw1"
            }),
            meta: serde_json::json!({}),
          },
          db::Write::Upsert {
            kind: "route".into(),
            name: "err.example.com".into(),
            spec: serde_json::json!({
              "hostname": "err.example.com",
              "upstream": "127.0.0.1:8081",
              "gateway": "gw1"
            }),
            meta: serde_json::json!({}),
          },
        ] {
          db::apply_write(c, &w)?;
        }
        Ok(())
      })
      .await
      .unwrap();
    state.hub.mock_agent("s1", false, |_| unreachable!());

    let now = now_ms();
    crate::http_stats::record_at(
      &state,
      "s1",
      now,
      BTreeMap::from([
        (
          "big.example.com".into(),
          HostTraffic {
            reqs: 100,
            errors: 1,
            secs: 60.0,
            p50_ms: 10.0,
            p95_ms: 40.0,
            c2xx: Some(95),
            c4xx: Some(4),
            c429: Some(0),
            c401_403: Some(0),
            bytes_in: Some(10_000),
            bytes_out: Some(50_000_000),
          },
        ),
        (
          "err.example.com".into(),
          HostTraffic {
            reqs: 20,
            errors: 10,
            secs: 60.0,
            p50_ms: 50.0,
            p95_ms: 300.0,
            c2xx: Some(5),
            c4xx: Some(5),
            c429: Some(3),
            c401_403: Some(2),
            bytes_in: Some(100),
            bytes_out: Some(1000),
          },
        ),
      ]),
    )
    .await;

    let auth = Auth {
      name: "test".into(),
      perms: BTreeSet::from([Perm::Read]),
      expires_at: None,
      allowed_from: Vec::new(),
      services: None,
      human: false,
    };
    let by_bytes = routes_at(
      &state,
      &auth,
      &RouteFilter {
        server: Some("s1".into()),
        service: None,
        range: Some("1h".into()),
        by: Some("bytes".into()),
      },
      now,
    )
    .await
    .unwrap();
    assert_eq!(by_bytes.rows.len(), 2);
    assert_eq!(by_bytes.rows[0].host, "big.example.com");
    assert_eq!(by_bytes.rows[0].target_kind, "upstream");
    assert_eq!(by_bytes.rows[0].bytes_total, 50_010_000);

    let by_err = routes_at(
      &state,
      &auth,
      &RouteFilter {
        server: Some("s1".into()),
        service: None,
        range: Some("today".into()),
        by: Some("err".into()),
      },
      now,
    )
    .await
    .unwrap();
    assert_eq!(by_err.rows[0].host, "err.example.com");
    assert_eq!(by_err.rows[0].c5xx, 10);
    assert_eq!(by_err.rows[0].c429, 3);
    assert!(by_err.rows[0].p95_ms.is_some());
  }

  #[tokio::test]
  async fn resource_top_skips_offline_and_dedups_multi_tag_images() {
    // 同一 image.id 有两个 tag，其中一个在用、另一个未标 used_by（例如异构顺序或局部视图）：
    // 决不能将该镜像大小算入 unused 可回收空间。
    let imgs = vec![
      LocalImage {
        id: "sha256:shared".into(),
        image: "app:v1".into(),
        size: 500,
        used_by: vec![],
        created_at: None,
      },
      LocalImage {
        id: "sha256:shared".into(),
        image: "app:latest".into(),
        size: 500,
        used_by: vec!["app-web-1".into()],
        created_at: None,
      },
      LocalImage {
        id: "sha256:free".into(),
        image: "old:1".into(),
        size: 200,
        used_by: vec![],
        created_at: None,
      },
      LocalImage {
        id: "sha256:free".into(),
        image: "old:2".into(),
        size: 200,
        used_by: vec![],
        created_at: None,
      },
    ];
    assert_eq!(calc_unused_image_bytes(&imgs), 200);

    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "server".into(),
            name: "offline1".into(),
            spec: serde_json::json!({}),
            meta: serde_json::json!({}),
          },
        )
      })
      .await
      .unwrap();
    let auth = Auth {
      name: "test".into(),
      perms: BTreeSet::from([Perm::Read]),
      expires_at: None,
      allowed_from: Vec::new(),
      services: None,
      human: false,
    };
    let Json(view) = images(
      State(state),
      auth,
      Query(Filter {
        server: None,
        service: None,
        containers: false,
      }),
    )
    .await
    .unwrap();
    assert_eq!(
      view.errors.get("offline1").map(String::as_str),
      Some("服务器离线")
    );
    assert!(view.rows.is_empty());
  }
}
