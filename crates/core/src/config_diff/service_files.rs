//! 从 `deployments` 表读取托管配置文件快照并执行部署间差异对比。

use rusqlite::{Connection, OptionalExtension, params};
use wharf_api_types::{
  ApiError,
  diff::{DeploymentRef, ServiceFileDiffView},
  spec::ServiceSpec,
};

use crate::{
  api::service_not_found,
  db::{json_err, sql_err, to_time},
};

use super::{file_diff::diff_managed_files, history::DeploymentRow};

fn load_deployment_by_id(
  c: &Connection,
  service: &str,
  instance_id: &str,
  id: i64,
) -> Result<DeploymentRow, ApiError> {
  c.query_row(
    "SELECT id, server, run_id, images, created_at, spec, commit_sha, instance_id
     FROM deployments
     WHERE id = ?1 AND service = ?2 AND instance_id = ?3",
    params![id, service, instance_id],
    |r| {
      Ok(DeploymentRow {
        id: r.get(0)?,
        server: r.get(1)?,
        run_id: r.get(2)?,
        images: r.get(3)?,
        created_at: r.get(4)?,
        spec: r.get(5)?,
        commit_sha: r.get(6)?,
        instance_id: r.get(7)?,
      })
    },
  )
  .optional()
  .map_err(sql_err)?
  .ok_or_else(|| {
    ApiError::not_found(format!(
      "服务 {service} 没有编号为 {id} 的部署记录"
    ))
    .with_hint(format!(
      "运行 wharf service history {service} 查看可用部署编号"
    ))
    .suggest(format!("wharf service history {service}"))
  })
}

fn load_latest_deployments(
  c: &Connection,
  service: &str,
  instance_id: &str,
  before_id: Option<i64>,
  limit: i64,
) -> Result<Vec<DeploymentRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT id, server, run_id, images, created_at, spec, commit_sha, instance_id
       FROM deployments
       WHERE service = ?1 AND instance_id = ?2 AND (?3 IS NULL OR id < ?3)
       ORDER BY id DESC LIMIT ?4",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map(params![service, instance_id, before_id, limit], |r| {
      Ok(DeploymentRow {
        id: r.get(0)?,
        server: r.get(1)?,
        run_id: r.get(2)?,
        images: r.get(3)?,
        created_at: r.get(4)?,
        spec: r.get(5)?,
        commit_sha: r.get(6)?,
        instance_id: r.get(7)?,
      })
    })
    .map_err(sql_err)?;
  rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
}

fn deployment_ref(dep: &DeploymentRow) -> DeploymentRef {
  DeploymentRef {
    id: dep.id,
    run_id: dep.run_id.clone(),
    server: dep.server.clone(),
    created_at: to_time(dep.created_at),
    has_spec: dep.spec.is_some(),
  }
}

pub(super) fn compute_service_file_diff(
  c: &Connection,
  service: &str,
  path_filter: Option<&str>,
  from_id: Option<i64>,
  to_id: Option<i64>,
) -> Result<ServiceFileDiffView, ApiError> {
  let instance_id: String = c
    .query_row(
      "SELECT COALESCE(json_extract(meta, '$.instance_id'), '')
       FROM resources WHERE kind = 'service' AND name = ?1",
      [service],
      |r| r.get(0),
    )
    .optional()
    .map_err(sql_err)?
    .ok_or_else(|| service_not_found(service))?;

  let history_cmd = format!("wharf service history {service}");
  let (from_dep, to_dep) = match (from_id, to_id) {
    (Some(f), Some(t)) => (
      load_deployment_by_id(c, service, &instance_id, f)?,
      load_deployment_by_id(c, service, &instance_id, t)?,
    ),
    (Some(f), None) => {
      let from_dep =
        load_deployment_by_id(c, service, &instance_id, f)?;
      let latest =
        load_latest_deployments(c, service, &instance_id, None, 1)?;
      let to_dep = latest.into_iter().next().ok_or_else(|| {
        ApiError::invalid(format!("服务 {service} 还没有部署记录"))
          .suggest(&history_cmd)
      })?;
      (from_dep, to_dep)
    }
    (None, Some(t)) => {
      let to_dep =
        load_deployment_by_id(c, service, &instance_id, t)?;
      let prev = load_latest_deployments(
        c,
        service,
        &instance_id,
        Some(t),
        1,
      )?;
      let from_dep = prev.into_iter().next().ok_or_else(|| {
        ApiError::invalid(format!(
          "服务 {service} 在部署 #{t} 之前没有更早的部署记录"
        ))
        .with_hint("用 --from 指定起始部署编号")
        .suggest(&history_cmd)
      })?;
      (from_dep, to_dep)
    }
    (None, None) => {
      let mut latest =
        load_latest_deployments(c, service, &instance_id, None, 2)?;
      if latest.len() < 2 {
        return Err(
          ApiError::invalid(format!(
            "服务 {service} 的部署记录不足 2 条，缺少上一版可对比"
          ))
          .with_hint(
            "至少需要两次部署记录，或通过 --from / --to 指定部署编号",
          )
          .suggest(&history_cmd),
        );
      }
      let to_dep = latest.remove(0);
      let from_dep = latest.remove(0);
      (from_dep, to_dep)
    }
  };

  let from_ref = deployment_ref(&from_dep);
  let to_ref = deployment_ref(&to_dep);

  let (Some(raw_from), Some(raw_to)) = (&from_dep.spec, &to_dep.spec)
  else {
    let mut missing = Vec::new();
    if from_dep.spec.is_none() {
      missing.push(format!("#{}", from_dep.id));
    }
    if to_dep.spec.is_none() && to_dep.id != from_dep.id {
      missing.push(format!("#{}", to_dep.id));
    }
    return Ok(ServiceFileDiffView {
      service: service.to_string(),
      from: from_ref,
      to: to_ref,
      no_history: true,
      reason: Some(format!(
        "部署 {} 缺少当时的配置快照（spec），无法还原托管配置文件",
        missing.join("、")
      )),
      files: Vec::new(),
      truncated: false,
      truncated_reason: None,
      warnings: Vec::new(),
    });
  };

  let from_spec: ServiceSpec =
    serde_json::from_str(raw_from).map_err(json_err)?;
  let to_spec: ServiceSpec =
    serde_json::from_str(raw_to).map_err(json_err)?;
  let from_label = format!("部署 #{}", from_dep.id);
  let to_label = format!("部署 #{}", to_dep.id);

  let (files, truncated, truncated_reason) = diff_managed_files(
    &from_label,
    &to_label,
    &from_spec.files,
    &to_spec.files,
    path_filter,
  )
  .map_err(|e| e.suggest(format!("wharf service file {service}")))?;
  let warnings = truncated_reason.iter().cloned().collect();

  Ok(ServiceFileDiffView {
    service: service.to_string(),
    from: from_ref,
    to: to_ref,
    no_history: false,
    reason: None,
    files,
    truncated,
    truncated_reason,
    warnings,
  })
}
