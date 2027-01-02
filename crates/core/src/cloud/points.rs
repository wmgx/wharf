//! 云权限点位解析、实测判定、变更对比与缺权限报错。
use super::*;

pub(super) fn quote_points(points: &[CloudPoint]) -> String {
  points
    .iter()
    .map(|p| format!("「{}」", p.label()))
    .collect::<Vec<_>>()
    .join("、")
}

pub(super) fn format_points_audit(points: &[CloudPoint]) -> String {
  if points.is_empty() {
    "view".into()
  } else {
    points.iter().map(|p| p.id()).collect::<Vec<_>>().join(",")
  }
}

fn supported_points_text(kind: &str) -> String {
  CloudPoint::available_for(kind)
    .iter()
    .map(|p| p.id())
    .collect::<Vec<_>>()
    .join("、")
}

fn vendor_label(kind: &str) -> &'static str {
  match kind {
    "aliyun" => "阿里云",
    "gcp" => "Google Cloud",
    _ => "云账号",
  }
}

fn parse_point_token(
  raw: &str,
  kind: &str,
) -> Result<CloudPoint, ApiError> {
  let point = CloudPoint::parse(raw).ok_or_else(|| {
    ApiError::invalid(format!(
      "无效的权限点位 {raw}，{}仅支持 {}",
      vendor_label(kind),
      supported_points_text(kind)
    ))
  })?;
  if !point.supported_by(kind) {
    return Err(ApiError::invalid(format!(
      "{}不支持点位 {}，仅支持 {}",
      vendor_label(kind),
      point.id(),
      supported_points_text(kind)
    )));
  }
  Ok(point)
}

pub(super) fn parse_allow_query(
  raw: Option<&str>,
  kind: &str,
) -> Result<Option<BTreeSet<CloudPoint>>, ApiError> {
  let Some(raw) = raw else {
    return Ok(None);
  };
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Ok(Some(BTreeSet::new()));
  }
  let mut out = BTreeSet::new();
  for part in trimmed.split(',') {
    let item = part.trim();
    if item.is_empty() {
      return Err(ApiError::invalid(format!(
        "无效的权限点位列表，{}仅支持 {}",
        vendor_label(kind),
        supported_points_text(kind)
      )));
    }
    out.insert(parse_point_token(item, kind)?);
  }
  Ok(Some(out))
}

pub(super) fn parse_allow_list(
  raw: Option<&[String]>,
  kind: &str,
) -> Result<Option<BTreeSet<CloudPoint>>, ApiError> {
  let Some(items) = raw else {
    return Ok(None);
  };
  let mut out = BTreeSet::new();
  for item in items {
    out.insert(parse_point_token(item.trim(), kind)?);
  }
  Ok(Some(out))
}

pub(super) fn compute_diff(
  target: &[CloudPoint],
  current: Option<&[CloudPoint]>,
) -> (Vec<CloudPoint>, Vec<CloudPoint>) {
  let Some(cur) = current else {
    return (Vec::new(), Vec::new());
  };
  let added = target
    .iter()
    .copied()
    .filter(|p| !cur.contains(p))
    .collect();
  let removed = cur
    .iter()
    .copied()
    .filter(|p| !target.contains(p))
    .collect();
  (added, removed)
}

pub(super) fn granted_from_permissions(
  perms: &[String],
) -> Vec<CloudPoint> {
  CloudPoint::GCP
    .iter()
    .copied()
    .filter(|point| {
      point
        .gcp_check_permissions()
        .iter()
        .all(|p| perms.iter().any(|g| g == p))
    })
    .collect()
}

pub(super) fn check_target_points(
  granted: &[CloudPoint],
  target: Option<&BTreeSet<CloudPoint>>,
) -> Result<(), ApiError> {
  let Some(wanted) = target else {
    return Ok(());
  };
  let missing: Vec<_> = wanted
    .iter()
    .copied()
    .filter(|p| !granted.contains(p))
    .collect();
  if !missing.is_empty() {
    return Err(provider(ProviderError::new(
      wharf_providers::error::code::AUTH_FAILED,
      format!("正在等待{}权限生效", quote_points(&missing)),
    )));
  }
  let extra: Vec<_> = granted
    .iter()
    .copied()
    .filter(|p| !wanted.contains(p))
    .collect();
  if !extra.is_empty() {
    return Err(provider(ProviderError::new(
      wharf_providers::error::code::AUTH_FAILED,
      format!(
        "仍有{}权限，若是你另外授予的，请到云控制台收回",
        quote_points(&extra)
      ),
    )));
  }
  Ok(())
}

pub(super) fn measured(
  perms: &[String],
  target: Option<&BTreeSet<CloudPoint>>,
) -> Result<Vec<CloudPoint>, ApiError> {
  let can_view = CloudPoint::GCP_VIEW_PERMISSIONS
    .iter()
    .all(|p| perms.iter().any(|g| g == p));
  if !can_view {
    return Err(provider(ProviderError::new(
      wharf_providers::error::code::AUTH_FAILED,
      "还不能查看服务器，请确认已运行授权命令",
    )));
  }
  let granted = granted_from_permissions(perms);
  check_target_points(&granted, target)?;
  Ok(granted)
}

pub(super) async fn current_gcp(
  client: &Session,
  target: Option<&BTreeSet<CloudPoint>>,
) -> Result<Vec<CloudPoint>, ApiError> {
  let permissions = CloudPoint::gcp_all_check_permissions();
  let perms = read(client.permissions(&permissions)).await?;
  measured(&perms, target)
}

pub(super) async fn granted_gcp(
  client: &Session,
) -> Result<Vec<CloudPoint>, ApiError> {
  let permissions = CloudPoint::gcp_all_check_permissions();
  let perms = read(client.permissions(&permissions)).await?;
  Ok(granted_from_permissions(&perms))
}

pub(super) fn gcp_hint_server<'a>(
  snap: &'a Snapshot,
  project: &str,
) -> Option<&'a str> {
  snap
    .agents
    .iter()
    .find(|a| {
      a.report.as_ref().is_some_and(|r| {
        r.gcp_project_number.is_some()
          && r.gcp.as_ref().is_some_and(|g| g.project == project)
      })
    })
    .map(|a| a.server.as_str())
}

pub(super) fn gcp_point_error(
  federation: bool,
  server: Option<&str>,
  point: CloudPoint,
  existing: Option<&[CloudPoint]>,
  missing: &[&str],
) -> ApiError {
  let hint = if !federation {
    format!(
      "这是服务账号密钥账号，请在 Google Cloud 控制台为该服务账号补充以下权限：{}",
      missing.join("、")
    )
  } else if let Some(cur) = existing {
    let mut next: BTreeSet<CloudPoint> =
      cur.iter().copied().collect();
    next.insert(point);
    let allow =
      next.iter().map(|p| p.id()).collect::<Vec<_>>().join(",");
    let server = server.unwrap_or("<服务器名>");
    format!(
      "在账号中补齐权限，或运行 wharf ops account connect gcp --server {server} --allow {allow} --wait"
    )
  } else {
    "无法读取当前已有权限，请到页面「设置 → 厂商账号」勾选补齐所需权限"
      .into()
  };
  let mut details = json!({
    "missing_points": [point],
    "missing_permissions": missing,
  });
  if let Some(s) = server {
    details["server"] = json!(s);
  }
  ApiError::new(
    ErrorCode::Forbidden,
    format!("Google Cloud 账号还没有「{}」权限", point.label()),
  )
  .with_hint(hint)
  .with_details(details)
}

pub(super) async fn require_gcp_point(
  client: &Session,
  server: Option<&str>,
  point: CloudPoint,
) -> Result<(), ApiError> {
  let permissions = CloudPoint::gcp_all_check_permissions();
  let perms = read(client.permissions(&permissions)).await?;
  let missing: Vec<&'static str> = point
    .gcp_check_permissions()
    .iter()
    .copied()
    .filter(|p| !perms.iter().any(|g| g == p))
    .collect();
  if missing.is_empty() {
    return Ok(());
  }
  let existing = granted_from_permissions(&perms);
  Err(gcp_point_error(
    client.federation,
    server,
    point,
    Some(&existing),
    &missing,
  ))
}

pub(super) async fn gcp_point_denied(
  client: &Session,
  server: Option<&str>,
  point: CloudPoint,
) -> ApiError {
  let permissions = CloudPoint::gcp_all_check_permissions();
  match read(client.permissions(&permissions)).await {
    Ok(perms) => {
      let existing = granted_from_permissions(&perms);
      let mut missing: Vec<&'static str> = point
        .gcp_check_permissions()
        .iter()
        .copied()
        .filter(|p| !perms.iter().any(|g| g == p))
        .collect();
      if missing.is_empty() {
        missing.extend_from_slice(point.gcp_check_permissions());
      }
      gcp_point_error(
        client.federation,
        server,
        point,
        Some(&existing),
        &missing,
      )
    }
    Err(_) => gcp_point_error(
      client.federation,
      server,
      point,
      None,
      point.gcp_check_permissions(),
    ),
  }
}

pub(super) fn aliyun_point_denied(
  granted: Option<&[CloudPoint]>,
  server: &str,
  point: CloudPoint,
) -> ApiError {
  let missing = point.aliyun_actions();
  let hint = match granted {
    Some(existing) => {
      let mut next: BTreeSet<CloudPoint> =
        existing.iter().copied().collect();
      next.insert(point);
      let allow = next
        .iter()
        .map(|p| p.id())
        .collect::<Vec<_>>()
        .join(",");
      format!(
        "在账号中补齐权限，或运行 wharf ops account connect aliyun --server {server} --allow {allow} --wait"
      )
    }
    None => "无法读取当前已有权限，请到页面「设置 → 厂商账号」勾选补齐所需权限".into(),
  };
  ApiError::new(
    ErrorCode::Forbidden,
    format!("阿里云账号还没有「{}」权限", point.label()),
  )
  .with_hint(hint)
  .with_details(json!({
    "server": server,
    "missing_points": [point],
    "missing_permissions": missing,
  }))
}

pub(super) fn require_aliyun_point(
  client: &wharf_providers::aliyun::Session,
  server: &str,
  point: CloudPoint,
) -> Result<(), ApiError> {
  if client.has_point(point) {
    Ok(())
  } else {
    Err(aliyun_point_denied(Some(&client.granted), server, point))
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::cloud::gcp_test_support::{EndpointGuard, serve_fake};
  use wharf_api_types::agent::AgentReport;

  fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
  }

  #[test]
  fn legacy_manage_and_partial_point_judgment() {
    // 旧 Google 管理账号（instanceAdmin + publicIpAdmin）自然显示 power、ip、create，不含 firewall。
    let mut legacy = strings(CloudPoint::GCP_VIEW_PERMISSIONS);
    for p in [CloudPoint::Power, CloudPoint::Ip, CloudPoint::Create] {
      legacy.extend(strings(p.gcp_check_permissions()));
    }
    assert_eq!(
      measured(&legacy, None).unwrap(),
      vec![CloudPoint::Power, CloudPoint::Ip, CloudPoint::Create]
    );

    // 任意点位只差一项权限时不算具备。
    for &point in CloudPoint::GCP {
      let full = strings(CloudPoint::GCP_VIEW_PERMISSIONS)
        .into_iter()
        .chain(strings(point.gcp_check_permissions()))
        .collect::<Vec<_>>();
      assert!(measured(&full, None).unwrap().contains(&point));
      let dropped = point.gcp_grant_permissions()[0];
      let partial: Vec<_> =
        full.into_iter().filter(|p| p != dropped).collect();
      assert!(
        !measured(&partial, None).unwrap().contains(&point),
        "{point:?} dropped {dropped}"
      );
    }
  }

  #[test]
  fn denied_errors_preserve_existing_points_and_handle_key_and_unknown()
   {
    let fed = gcp_point_error(
      true,
      Some("s1"),
      CloudPoint::Firewall,
      Some(&[CloudPoint::Power]),
      &["compute.firewalls.create"],
    );
    assert_eq!(fed.code, ErrorCode::Forbidden);
    assert_eq!(
      fed.message,
      "Google Cloud 账号还没有「改防火墙」权限"
    );
    assert!(fed.hint.as_deref().is_some_and(|h| {
      h.contains(
        "wharf ops account connect gcp --server s1 --allow power,firewall --wait",
      )
    }));
    let details = fed.details.unwrap();
    assert_eq!(details["missing_points"], json!(["firewall"]));
    assert_eq!(
      details["missing_permissions"],
      json!(["compute.firewalls.create"])
    );

    // 取不到已有点位时不给可能收权的命令。
    let unknown = gcp_point_error(
      true,
      Some("s1"),
      CloudPoint::Power,
      None,
      &["compute.instances.start"],
    );
    assert!(unknown.hint.as_deref().is_some_and(|h| {
      !h.contains("--allow") && h.contains("页面")
    }));

    // 密钥账号不生成授权命令，hint 写需要在云端补的权限名。
    let key = gcp_point_error(
      false,
      Some("s1"),
      CloudPoint::Ip,
      Some(&[CloudPoint::Power]),
      &["compute.addresses.create", "compute.addresses.use"],
    );
    assert!(key.hint.as_deref().is_some_and(|h| {
      !h.contains("wharf ops account connect")
        && h.contains("compute.addresses.create")
        && h.contains("compute.addresses.use")
    }));

    // 阿里云缺权限 hint 保留已有点位。
    let ali = aliyun_point_denied(
      Some(&[CloudPoint::Power]),
      "s1",
      CloudPoint::Firewall,
    );
    assert_eq!(ali.code, ErrorCode::Forbidden);
    assert_eq!(ali.message, "阿里云账号还没有「改防火墙」权限");
    assert!(ali.hint.as_deref().is_some_and(|h| {
      h.contains(
        "wharf ops account connect aliyun --server s1 --allow power,firewall --wait",
      )
    }));
    assert_eq!(
      ali.details.unwrap()["missing_points"],
      json!(["firewall"])
    );
  }

  #[tokio::test]
  async fn ip_and_create_plan_check_own_point_and_keep_existing() {
    let _lock = connect::TEST_GCP_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    let token = json!({
      "type": "wharf_federation",
      "project_id": "proj-a",
      "project_number": "123456789012"
    })
    .to_string();
    state
      .db
      .call_credentials(move |c, key| {
        key.put_account(
          c,
          db::AccountRow {
            display_name: None,
            name: "gcp-proj-a".into(),
            kind: "gcp".into(),
            token,
            zones: vec![],
            warnings: vec![],
            updated_at: 1,
          },
        )
      })
      .await
      .unwrap();
    let report = serde_json::to_string(&AgentReport {
      gcp: Some(GcpIdentity {
        project: "proj-a".into(),
        zone: "us-west1-a".into(),
        id: "1001".into(),
      }),
      gcp_project_number: Some("123456789012".into()),
      version: "1.0.0".into(),
      hostname: "vm-s1".into(),
      os: "linux".into(),
      arch: "amd64".into(),
      data_dir: "/var/lib/wharf".into(),
      ..Default::default()
    })
    .unwrap();
    state
      .db
      .call(move |c| {
        c.execute(
          "INSERT INTO agents (server, public_key, report, last_seen) VALUES ('s1', 'pk1', ?1, 100)",
          [report],
        )
        .map_err(db::sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 只有 power 权限，没有 ip 和 create。
    let power_only =
      strings(CloudPoint::Power.gcp_check_permissions());
    let (base, handle) = serve_fake(move |_, path, _| {
      if path.contains(":testIamPermissions") {
        return (200, json!({"permissions": power_only}));
      }
      (200, json!({}))
    })
    .await;
    let _ep = EndpointGuard::set(base);

    let ip_err = crate::cloud::plan(
      &state,
      CloudPlan {
        cloud: CloudAction::RotateIp {
          account: "gcp-proj-a".into(),
          zone: "us-west1-a".into(),
          instance: "vm-s1".into(),
          address: None,
        },
        note: None,
      },
    )
    .await
    .err()
    .unwrap();
    assert_eq!(ip_err.code, ErrorCode::Forbidden);
    assert!(ip_err.message.contains("换公网 IP"));
    assert!(ip_err.hint.as_deref().is_some_and(|h| {
      h.contains("--server s1 --allow power,ip --wait")
    }));
    assert_eq!(
      ip_err.details.as_ref().unwrap()["missing_points"],
      json!(["ip"])
    );

    let create_err = crate::cloud::plan(
      &state,
      CloudPlan {
        cloud: CloudAction::Create {
          account: "gcp-proj-a".into(),
          zone: "us-west1-a".into(),
          name: "vm-s2".into(),
          machine_type: "e2-small".into(),
          subnet: "default".into(),
        },
        note: None,
      },
    )
    .await
    .err()
    .unwrap();
    assert_eq!(create_err.code, ErrorCode::Forbidden);
    assert!(create_err.message.contains("买机器"));
    assert!(create_err.hint.as_deref().is_some_and(|h| {
      h.contains("--server s1 --allow power,create --wait")
    }));
    assert_eq!(
      create_err.details.as_ref().unwrap()["missing_points"],
      json!(["create"])
    );

    handle.abort();
  }
}
