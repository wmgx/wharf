use super::*;

pub(super) async fn has_deployment(
  state: &AppState,
  service: &str,
  instance_id: &str,
) -> Result<bool, ApiError> {
  let (service, instance_id) =
    (service.to_string(), instance_id.to_string());
  state
    .db
    .call(move |c| {
      c.query_row(
        "SELECT 1 FROM deployments WHERE service = ?1 AND instance_id = ?2 AND started = 1 LIMIT 1",
        params![service, instance_id],
        |_| Ok(()),
      )
      .optional()
      .map(|r| r.is_some())
      .map_err(sql_err)
    })
    .await
}

pub(super) struct Deployed<'a> {
  pub(super) instance_id: &'a str,
  pub(super) service: &'a str,
  pub(super) server: &'a str,
  pub(super) run_id: &'a str,
  pub(super) hash: &'a str,
  pub(super) template: &'a str,
  pub(super) spec: &'a ServiceSpec,
  /// 构建来源：实际构建的 git commit。
  pub(super) commit: Option<&'a str>,
}

pub(super) async fn record_deployment(
  state: &AppState,
  d: Deployed<'_>,
  result: &ProjectUpResult,
) -> Result<(), ApiError> {
  let mut images = result.images.clone();
  wharf_api_types::agent::normalize_image_digests(&mut images);
  let encoded_images =
    serde_json::to_string(&images).map_err(json_err)?;
  let spec = serde_json::to_string(d.spec).map_err(json_err)?;
  let commit = d.commit.map(str::to_string);
  let started = !d.spec.stopped;
  let instance_id = d.instance_id.to_string();
  // 记下实际跑起来的版本：导入（按本机已有的镜像启动）和每次部署之后，固定的版本都和正在跑的一致。
  let pinnable = crate::pins::images(&d.spec.source);
  let pins: std::collections::BTreeMap<&str, &str> = images
    .iter()
    .filter(|i| pinnable.contains(&i.image))
    .filter_map(|i| {
      let (_, digest) = i.digest.as_deref()?.split_once('@')?;
      Some((i.image.as_str(), digest))
    })
    .collect();
  let pins = (!pins.is_empty())
    .then(|| serde_json::to_string(&pins))
    .transpose()
    .map_err(json_err)?;
  let values = (
    d.service.to_string(),
    d.server.to_string(),
    d.run_id.to_string(),
    d.hash.to_string(),
    crate::log_redact::redact_text(d.template),
  );
  state
    .db
    .call(move |c| {
      let (service, server, run_id, hash, compose) = values;
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute(
        "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, commit_sha, instance_id, started)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![service, server, run_id, hash, compose, encoded_images, now_ms(), spec, commit, instance_id, started],
      )
      .map_err(sql_err)?;
      if let Some(pins) = pins {
        crate::undo::sync_deployment_pins(&tx, &run_id, &service, &pins)?;
        tx.execute(
          "UPDATE resources SET meta = json_set(COALESCE(meta, '{}'), '$.pins', json(?1))
           WHERE kind = 'service' AND name = ?2",
          params![pins, service],
        )
        .map_err(sql_err)?;
      }
      if let Some(m) = crate::pending::load(&tx)?.migrations.remove(&service)
        && m.payload.to == server && m.phase != crate::pending::MigratePhase::UpDone
      {
        if m.payload.has_managed_data {
          crate::jobs::schedule_cleanup(&tx, &service, &m.payload.from, Some(&instance_id))?;
        }
        crate::pending::update_migration(&tx, &service, |m| {
          m.phase = crate::pending::MigratePhase::UpDone;
          m.payload.source_stopped = false;
        })?;
      }
      tx.commit().map_err(sql_err)
    })
    .await
}
