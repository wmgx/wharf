//! 单台服务器的本地镜像查看与精准点删（8.79）。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
  time::Duration,
};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, AgentReport, LocalImage},
  host_ops::{
    ImageRemoveRequest, ImageRemoveResult, ServerImageRow,
    ServerImagesView,
  },
  spec::{ImagePullMode, Source},
  view::Perm,
};

use crate::{
  api::ApiResult,
  auth::Auth,
  snapshot::{self, Snapshot},
  state::AppState,
  world::server_not_found,
};

const LIST_TIMEOUT: Duration = Duration::from_secs(15);
const RM_TIMEOUT: Duration = Duration::from_secs(75);

#[derive(Deserialize, Default)]
pub struct ListQuery {
  #[serde(default)]
  unused: bool,
}

fn short_image_id(id: &str) -> String {
  let hex = id.strip_prefix("sha256:").unwrap_or(id);
  hex[..hex.len().min(12)].to_string()
}

fn pinned_protected_services_for_id(
  snap: &Snapshot,
  server: &str,
  image_id: &str,
  tags: &[String],
) -> Vec<String> {
  let mut out = Vec::new();
  for (name, row) in &snap.world.services {
    if snapshot::service_runtime_server(snap, name) != Some(server) {
      continue;
    }
    let protected_source = row.spec.pull_policy
      == Some(ImagePullMode::Never)
      || matches!(row.spec.source, Source::Build(_));
    if !protected_source {
      continue;
    }
    let Some(applied) = snap.applied.get(name) else {
      continue;
    };
    let hit_id = applied.image_id.as_deref() == Some(image_id)
      || applied.image_ids.values().any(|id| id == image_id);
    let hit_tag = applied
      .image
      .as_ref()
      .is_some_and(|img| tags.iter().any(|t| t == img))
      || applied
        .image_ids
        .keys()
        .any(|img| tags.iter().any(|t| t == img));
    if hit_id || hit_tag {
      out.push(name.clone());
    }
  }
  out.sort();
  out
}

fn match_container_services(
  snap: &Snapshot,
  server: &str,
  containers: &[String],
) -> Vec<String> {
  let mut services = BTreeSet::new();
  for name in snap.world.services.keys() {
    if snapshot::service_runtime_server(snap, name) != Some(server) {
      continue;
    }
    let dash = format!("{name}-");
    let under = format!("{name}_");
    if containers.iter().any(|c| {
      c == name || c.starts_with(&dash) || c.starts_with(&under)
    }) {
      services.insert(name.clone());
    }
  }
  services.into_iter().collect()
}

fn target_matches_pinned(
  target: &str,
  image_id: Option<&str>,
  image_tag: Option<&str>,
) -> bool {
  let target = target.trim();
  if let Some(tag) = image_tag
    && tag == target
  {
    return true;
  }
  if let Some(id) = image_id {
    if id == target {
      return true;
    }
    let target_hex = target.strip_prefix("sha256:").unwrap_or(target);
    let id_hex = id.strip_prefix("sha256:").unwrap_or(id);
    if target_hex.len() >= 6
      && target_hex.bytes().all(|b| b.is_ascii_hexdigit())
      && id_hex.starts_with(&target_hex.to_ascii_lowercase())
    {
      return true;
    }
  }
  false
}

fn pinned_services_for_target(
  snap: &Snapshot,
  server: &str,
  target: &str,
) -> Vec<String> {
  let mut out = Vec::new();
  for (name, row) in &snap.world.services {
    if snapshot::service_runtime_server(snap, name) != Some(server) {
      continue;
    }
    let protected = row.spec.pull_policy
      == Some(ImagePullMode::Never)
      || matches!(row.spec.source, Source::Build(_));
    if !protected {
      continue;
    }
    let Some(applied) = snap.applied.get(name) else {
      continue;
    };
    let hit_single = target_matches_pinned(
      target,
      applied.image_id.as_deref(),
      applied.image.as_deref(),
    );
    let hit_multi = applied.image_ids.iter().any(|(tag, id)| {
      target_matches_pinned(
        target,
        Some(id.as_str()),
        Some(tag.as_str()),
      )
    });
    if hit_single || hit_multi {
      out.push(name.clone());
    }
  }
  out.sort();
  out
}

pub(crate) fn aggregate_images(
  snap: &Snapshot,
  server: &str,
  raw: Vec<LocalImage>,
  unused_only: bool,
) -> ServerImagesView {
  struct Acc {
    tags: BTreeSet<String>,
    size: u64,
    created_at: Option<String>,
    used_by: BTreeSet<String>,
  }
  let mut by_id: BTreeMap<String, Acc> = BTreeMap::new();
  for row in raw {
    let entry = by_id.entry(row.id.clone()).or_insert_with(|| Acc {
      tags: BTreeSet::new(),
      size: row.size,
      created_at: row.created_at.clone(),
      used_by: BTreeSet::new(),
    });
    if row.image != row.id {
      entry.tags.insert(row.image);
    }
    if entry.created_at.is_none() {
      entry.created_at = row.created_at;
    }
    entry.used_by.extend(row.used_by);
  }
  let mut total_bytes = 0u64;
  let mut unused_bytes = 0u64;
  let mut rows = Vec::new();
  for (id, acc) in by_id {
    total_bytes = total_bytes.saturating_add(acc.size);
    let tags: Vec<String> = acc.tags.into_iter().collect();
    let used_by_containers: Vec<String> =
      acc.used_by.into_iter().collect();
    let in_use = !used_by_containers.is_empty();
    if !in_use {
      unused_bytes = unused_bytes.saturating_add(acc.size);
    }
    let used_by_services =
      match_container_services(snap, server, &used_by_containers);
    let is_wharf_self = used_by_containers
      .iter()
      .any(|c| matches!(c.as_str(), "wharf-agent" | "wharf-core"));
    let pinned =
      pinned_protected_services_for_id(snap, server, &id, &tags);
    let protected_reason = if is_wharf_self {
      Some("Wharf 自身镜像".into())
    } else if !pinned.is_empty() {
      Some(format!(
        "被 pull_policy=never 或本地构建服务钉死：{}",
        pinned.join("、")
      ))
    } else {
      None
    };
    if unused_only && (in_use || protected_reason.is_some()) {
      continue;
    }
    rows.push(ServerImageRow {
      short_id: short_image_id(&id),
      id,
      tags,
      size: acc.size,
      created_at: acc.created_at,
      in_use,
      used_by_containers,
      used_by_services,
      protected_reason,
    });
  }
  rows.sort_by(|a, b| {
    b.size.cmp(&a.size).then_with(|| a.id.cmp(&b.id))
  });
  ServerImagesView {
    server: server.to_string(),
    total_bytes,
    unused_bytes,
    rows,
  }
}

/// `GET /api/servers/{name}/images`：单机镜像列表（按镜像 ID 去重，纯只读）。
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<ListQuery>,
) -> ApiResult<ServerImagesView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(server_not_found(&name).into());
  }
  let cancel = CancellationToken::new();
  let raw: Vec<LocalImage> = s
    .hub
    .call(&name, AgentOp::ListImages, LIST_TIMEOUT, None, &cancel)
    .await?;
  Ok(Json(aggregate_images(&snap, &name, raw, q.unused)))
}

/// `POST /api/servers/{name}/images/rm`：安全点删单个未用本地镜像。
pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(body): Json<ImageRemoveRequest>,
) -> ApiResult<ImageRemoveResult> {
  auth.require(Perm::Admin)?;
  let target = body.image.trim();
  if target.is_empty()
    || target.starts_with('-')
    || target.chars().any(char::is_whitespace)
  {
    return Err(
      ApiError::invalid(format!("镜像引用不合法：{target}")).into(),
    );
  }
  let snap = snapshot::load(&s.db).await?;
  if !snap.world.servers.contains_key(&name) {
    return Err(server_not_found(&name).into());
  }
  let pinned = pinned_services_for_target(&snap, &name, target);
  if !pinned.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "镜像 {target} 被不可自动拉取的服务当前部署钉死：{}",
          pinned.join("、")
        ),
      )
      .with_hint("请先更新或删除相关服务后再清理该镜像")
      .into(),
    );
  }
  let conn = s.hub.host_ops_v1_conn_id(&name)?;
  let cancel = CancellationToken::new();
  let mut result: ImageRemoveResult = s
    .hub
    .call_bound(
      (&name, conn),
      AgentOp::RemoveImage {
        target: target.to_string(),
      },
      RM_TIMEOUT,
      None,
      &cancel,
    )
    .await?;
  result.server = name.clone();
  if let Some(_write) =
    s.core_move.background_write("刷新删镜像后磁盘报告")
    && let Some((conn, key)) = s.hub.connected_identity(&name)
    && let Ok(report) = s
      .hub
      .call_bound::<AgentReport>(
        (&name, conn),
        AgentOp::Report,
        Duration::from_secs(15),
        None,
        &cancel,
      )
      .await
    && s.hub.conn_id(&name) == Some(conn)
  {
    let server = name.clone();
    let values = serde_json::json!({
      "disk": report.disk,
      "docker_disk": report.docker_disk
    });
    let _ = s
      .db
      .call(move |c| {
        c.execute(
          "UPDATE agents SET report = json_patch(report, ?1)
           WHERE server = ?2 AND public_key = ?3 AND report IS NOT NULL",
          rusqlite::params![values.to_string(), server, key],
        )
        .map_err(crate::db::sql_err)
      })
      .await;
  }
  Ok(Json(result))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::world::{ServerRow, ServiceRow};
  use chrono::Utc;
  use wharf_api_types::{
    spec::{ServerSettings, ServiceSpec},
    view::Applied,
  };

  #[test]
  fn server_images_deduplicates_tags_and_blocks_pinned_never_or_build()
   {
    let mut snap = Snapshot::default();
    snap.world.servers.insert(
      "s1".into(),
      ServerRow {
        settings: ServerSettings::default(),
        version: 1,
      },
    );
    let spec: ServiceSpec =
      serde_json::from_value(serde_json::json!({
        "server": "s1",
        "source": { "image": "local/app:v1" },
        "pull_policy": "never"
      }))
      .unwrap();
    snap.world.services.insert(
      "offline-app".into(),
      ServiceRow {
        instance_id: "i1".into(),
        frozen_defaults: Default::default(),
        host_groups: Default::default(),
        spec,
        host_ports: Default::default(),
        import: None,
        pins: Default::default(),
        commit: None,
        version: 1,
      },
    );
    snap.applied.insert(
      "offline-app".into(),
      Applied {
        hash: "h".into(),
        at: Utc::now(),
        digest: None,
        image: Some("local/app:v1".into()),
        image_id: Some("sha256:abcdef123456".into()),
        digests: Default::default(),
        image_ids: Default::default(),
        commit: None,
        git: None,
        spec: None,
        compose: None,
      },
    );
    let make_raw = || {
      vec![
        LocalImage {
          id: "sha256:abcdef123456".into(),
          image: "local/app:v1".into(),
          size: 1000,
          used_by: vec![],
          created_at: Some("2026-11-20T00:00:00Z".into()),
        },
        LocalImage {
          id: "sha256:abcdef123456".into(),
          image: "local/app:latest".into(),
          size: 1000,
          used_by: vec![],
          created_at: Some("2026-11-20T00:00:00Z".into()),
        },
        LocalImage {
          id: "sha256:999999888888".into(),
          image: "spare:1".into(),
          size: 400,
          used_by: vec![],
          created_at: None,
        },
      ]
    };
    let view = aggregate_images(&snap, "s1", make_raw(), false);
    assert_eq!(view.rows.len(), 2);
    assert_eq!(view.total_bytes, 1400);
    assert_eq!(view.unused_bytes, 1400);
    assert!(view.rows[0].protected_reason.is_some());
    assert_eq!(
      pinned_services_for_target(&snap, "s1", "abcdef12"),
      vec!["offline-app"]
    );
    let unused_only = aggregate_images(&snap, "s1", make_raw(), true);
    assert_eq!(unused_only.rows.len(), 1);
    assert_eq!(unused_only.rows[0].id, "sha256:999999888888");
  }
}
