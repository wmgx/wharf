//! 云端静态 IP 与回滚/不可重拉镜像的保护集合收集。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
};

use rusqlite::{Connection, params};
use wharf_api_types::{
  ApiError,
  agent::{BUILD_IMAGE_PREFIX, ImageInfo},
  cloud::CloudAddress,
  spec::{ImagePullMode, Source},
};

use crate::{
  db::sql_err,
  planner::{Step, StepPlan},
  render::Net,
  snapshot::{self, Snapshot},
};

fn canonical_ip(raw: &str) -> String {
  let trimmed = raw.trim();
  trimmed
    .parse::<IpAddr>()
    .map_or_else(|_| trimmed.to_string(), |ip| ip.to_string())
}

#[derive(Default)]
pub(super) struct ProtectedCloudIps {
  pub(super) ips: BTreeSet<String>,
  pub(super) names: BTreeSet<String>,
}

impl ProtectedCloudIps {
  pub(super) fn insert_ip(&mut self, raw: &str) {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
      self.ips.insert(canonical_ip(trimmed));
    }
  }

  pub(super) fn extend(&mut self, other: Self) {
    self.ips.extend(other.ips);
    self.names.extend(other.names);
  }

  pub(super) fn is_protected(&self, addr: &CloudAddress) -> bool {
    let ip = canonical_ip(&addr.ip);
    self.ips.contains(&ip)
      || self.names.contains(&addr.name)
      || addr.name.starts_with("wharf-keep-")
      || addr.name.starts_with("wharf-reserve-")
  }
}

pub(super) fn collect_snapshot_cloud_ips(
  snap: &Snapshot,
  net: &Net,
) -> ProtectedCloudIps {
  let mut out = ProtectedCloudIps::default();
  for ip in net.public_ip.values() {
    out.insert_ip(ip);
  }
  for srv in snap.world.servers.values() {
    if let Some(ip) = srv.settings.public_ip.as_deref() {
      out.insert_ip(ip);
    }
  }
  for agent in &snap.agents {
    if let Some(ip) =
      agent.report.as_ref().and_then(|r| r.public_ip.as_deref())
    {
      out.insert_ip(ip);
    }
  }
  for (id, row) in &snap.world.dns_records {
    let raw = row.spec.content.trim();
    if raw.parse::<IpAddr>().is_ok() {
      out.insert_ip(raw);
    }
    if let Ok(resolved) =
      crate::dns_records::resolve(id, &row.spec, net)
      && resolved.content.trim().parse::<IpAddr>().is_ok()
    {
      out.insert_ip(&resolved.content);
    }
  }
  out
}

pub(super) fn load_rotate_ip_refs(
  c: &Connection,
) -> Result<ProtectedCloudIps, ApiError> {
  let mut out = ProtectedCloudIps::default();
  let mut stmt = c
    .prepare("SELECT steps FROM plans WHERE steps LIKE '%RotateIp%'")
    .map_err(sql_err)?;
  let mut rows = stmt.query([]).map_err(sql_err)?;
  while let Some(row) = rows.next().map_err(sql_err)? {
    let raw: String = row.get(0).map_err(sql_err)?;
    let Ok(steps) = serde_json::from_str::<Vec<StepPlan>>(&raw)
    else {
      continue;
    };
    for entry in steps {
      if let Step::Cloud { operation } = entry.step {
        let (ips, names) = operation.retained_addresses();
        for ip in ips {
          out.insert_ip(&ip);
        }
        for name in names {
          if !name.is_empty() {
            out.names.insert(name);
          }
        }
      }
    }
  }
  Ok(out)
}

pub(super) struct ImageServiceTarget {
  pub(super) name: String,
  pub(super) instance_id: String,
  pub(super) servers: Vec<String>,
  pub(super) non_pullable: bool,
}

#[derive(Default)]
pub(super) struct ProtectedImages {
  pub(super) by_id: BTreeMap<String, BTreeSet<String>>,
  pub(super) by_tag: BTreeMap<String, BTreeSet<String>>,
  pub(super) build_prefixes: BTreeMap<String, BTreeSet<String>>,
}

impl ProtectedImages {
  pub(super) fn insert_id(&mut self, server: &str, id: &str) {
    if !id.is_empty() {
      self
        .by_id
        .entry(server.to_string())
        .or_default()
        .insert(id.to_string());
    }
  }

  pub(super) fn insert_tag(&mut self, server: &str, tag: &str) {
    if !tag.is_empty() {
      self
        .by_tag
        .entry(server.to_string())
        .or_default()
        .insert(tag.to_string());
    }
  }

  pub(super) fn insert_build_prefix(
    &mut self,
    server: &str,
    prefix: String,
  ) {
    self
      .build_prefixes
      .entry(server.to_string())
      .or_default()
      .insert(prefix);
  }

  pub(super) fn extend(&mut self, other: Self) {
    for (srv, ids) in other.by_id {
      self.by_id.entry(srv).or_default().extend(ids);
    }
    for (srv, tags) in other.by_tag {
      self.by_tag.entry(srv).or_default().extend(tags);
    }
    for (srv, prefixes) in other.build_prefixes {
      self.build_prefixes.entry(srv).or_default().extend(prefixes);
    }
  }

  pub(super) fn is_protected(
    &self,
    server: &str,
    image_id: &str,
    tags: &[String],
  ) -> bool {
    if self
      .by_id
      .get(server)
      .is_some_and(|ids| ids.contains(image_id))
    {
      return true;
    }
    if self
      .by_tag
      .get(server)
      .is_some_and(|set| tags.iter().any(|t| set.contains(t)))
    {
      return true;
    }
    self.build_prefixes.get(server).is_some_and(|prefixes| {
      tags
        .iter()
        .any(|t| prefixes.iter().any(|p| t.starts_with(p)))
    })
  }
}

pub(super) fn collect_snapshot_images(
  snap: &Snapshot,
) -> (ProtectedImages, Vec<ImageServiceTarget>) {
  let mut out = ProtectedImages::default();
  let mut targets = Vec::new();
  for (name, row) in &snap.world.services {
    let mut servers = BTreeSet::new();
    servers.insert(row.spec.server.clone());
    if let Some(runtime) =
      snapshot::service_runtime_server(snap, name)
    {
      servers.insert(runtime.to_string());
    }
    if let Some(deployed) = snap.deployed.get(name) {
      servers.insert(deployed.clone());
    }
    let servers: Vec<String> = servers.into_iter().collect();
    let non_pullable = matches!(row.spec.source, Source::Build(_))
      || row.spec.pull_policy == Some(ImagePullMode::Never);

    if let Some(applied) = snap.applied.get(name) {
      for srv in &servers {
        if let Some(id) = applied.image_id.as_deref() {
          out.insert_id(srv, id);
        }
        if let Some(img) = applied.image.as_deref() {
          out.insert_tag(srv, img);
        }
        for (img, id) in &applied.image_ids {
          out.insert_tag(srv, img);
          out.insert_id(srv, id);
        }
      }
    }
    if non_pullable {
      match &row.spec.source {
        Source::Image(img) => {
          for srv in &servers {
            out.insert_tag(srv, img);
          }
        }
        Source::Build(build) => {
          let built_tag =
            crate::render::build_image(name, build, &row.spec.ports);
          let prefix = format!("{BUILD_IMAGE_PREFIX}{name}:");
          for srv in &servers {
            out.insert_tag(srv, &built_tag);
            out.insert_build_prefix(srv, prefix.clone());
          }
        }
        source @ Source::Compose { .. } => {
          for img in crate::pins::images(source) {
            for srv in &servers {
              out.insert_tag(srv, &img);
            }
          }
        }
      }
    }

    targets.push(ImageServiceTarget {
      name: name.clone(),
      instance_id: row.instance_id.clone(),
      servers,
      non_pullable,
    });
  }
  (out, targets)
}

pub(super) fn load_deployment_images(
  c: &Connection,
  targets: &[ImageServiceTarget],
) -> Result<ProtectedImages, ApiError> {
  let mut out = ProtectedImages::default();
  if targets.is_empty() {
    return Ok(out);
  }
  let mut recent_stmt = c
    .prepare_cached(
      "SELECT server, images FROM deployments
       WHERE service = ?1 AND started = 1
         AND (?2 = '' OR instance_id = ?2 OR instance_id IS NULL OR instance_id = '')
       ORDER BY id DESC LIMIT 2",
    )
    .map_err(sql_err)?;
  let mut non_pullable_stmt = c
    .prepare_cached(
      "SELECT server, images FROM deployments
       WHERE service = ?1
         AND (?2 = '' OR instance_id = ?2 OR instance_id IS NULL OR instance_id = '')
       ORDER BY id DESC",
    )
    .map_err(sql_err)?;
  for target in targets {
    let stmt = if target.non_pullable {
      &mut non_pullable_stmt
    } else {
      &mut recent_stmt
    };
    let mut rows = stmt
      .query(params![target.name, target.instance_id])
      .map_err(sql_err)?;
    while let Some(row) = rows.next().map_err(sql_err)? {
      let deploy_server: String = row.get(0).map_err(sql_err)?;
      let raw_images: String = row.get(1).map_err(sql_err)?;
      let images: Vec<ImageInfo> =
        serde_json::from_str(&raw_images).unwrap_or_default();
      for info in images {
        out.insert_id(&deploy_server, &info.id);
        out.insert_tag(&deploy_server, &info.image);
        for srv in &target.servers {
          out.insert_id(srv, &info.id);
          out.insert_tag(srv, &info.image);
        }
      }
    }
  }
  Ok(out)
}
