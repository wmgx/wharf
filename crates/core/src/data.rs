//! 数据归属：从服务配置算出每处挂载归谁管。
//! 只有 `/srv/<服务>/` 下的目录归 Wharf（迁移时同步、备份、迁走后清理）；
//! 其他宿主机目录和 docker 卷 Wharf 不碰，迁移和备份时要明确告诉用户。

use std::{collections::BTreeMap, path::Path};

use chrono::{DateTime, Duration, Utc};
use serde_yaml_ng::Value;
use wharf_api_types::{
  ApiError,
  agent::{BackupSummary, EscapedMount},
  compose::{Mount, is_managed_dir, parse_mount_with_mode},
  spec::{ServiceSpec, Source},
  view::{DataKind, DataMount, DataStatus, DataView, ServiceData},
};

use crate::{
  db::{Db, sql_err},
  snapshot::{self, Snapshot},
  state::AppState,
};

/// 超过这个时间没有成功的备份就算过期。
pub const STALE_AFTER_HOURS: i64 = 48;

pub fn has_relative_bind(spec: &ServiceSpec) -> bool {
  match &spec.source {
    Source::Compose {
      content: Some(content),
      ..
    } => compose_mounts("", content).iter().any(|mount| {
      mount.kind == DataKind::ExternalDir
        && !mount.source.is_empty()
        && !Path::new(&mount.source).is_absolute()
    }),
    _ => false,
  }
}

pub fn mounts(name: &str, spec: &ServiceSpec) -> Vec<DataMount> {
  let mut mounts: Vec<DataMount> = match &spec.source {
    Source::Image(_) | Source::Build(_) => spec
      .volumes
      .iter()
      .filter_map(|v| {
        Some(DataMount {
          from_service: v.from_service.clone(),
          read_only: v.read_only,
          resolved: None,
          kind: if v.host_path.is_some() {
            DataKind::ExternalDir
          } else if v.from_service.is_some() {
            DataKind::Shared
          } else {
            DataKind::Managed
          },
          source: crate::render::volume_host_dir(name, v).ok()?,
          target: v.target.clone(),
          container: None,
        })
      })
      .collect(),
    Source::Compose { content, .. } => {
      compose_mounts(name, content.as_deref().unwrap_or_default())
    }
  };
  let mut directories = std::collections::BTreeSet::new();
  for file in spec.files.iter().filter(|file| file.init_only) {
    let target = std::path::Path::new(&file.path)
      .parent()
      .map(|p| p.display().to_string())
      .unwrap_or_default();
    if directories.insert(target.clone()) {
      mounts.push(DataMount {
        from_service: None,
        read_only: false,
        kind: DataKind::Managed,
        source: format!("/srv/{name}/.wharf-init"),
        target,
        container: spec.container.clone(),
        resolved: None,
      });
    }
  }
  mounts
}

pub(crate) fn validate_extra_logs(
  name: &str,
  spec: &ServiceSpec,
) -> Result<(), ApiError> {
  if spec.extra_logs.is_empty() {
    return Ok(());
  }
  if spec.extra_logs.len() > 16 {
    return Err(ApiError::invalid("每个服务最多声明 16 个日志文件"));
  }
  let mounts = mounts(name, spec);
  let mut seen = std::collections::BTreeSet::new();
  for path in &spec.extra_logs {
    wharf_api_types::spec::validate_extra_log_path(path)?;
    if !seen.insert(path) {
      return Err(ApiError::invalid(format!(
        "重复声明日志文件 {path}"
      )));
    }
    let full_path = Path::new("/srv").join(name).join(path);
    if !mounts.iter().any(|mount| {
      mount.kind == DataKind::Managed
        && mount.from_service.is_none()
        && full_path != Path::new(&mount.source)
        && full_path.starts_with(&mount.source)
    }) {
      return Err(ApiError::invalid("日志文件不在服务托管目录内"));
    }
  }
  Ok(())
}

pub fn undeclared_mounts(
  service: &str,
  declared: &[DataMount],
  actual: &[wharf_api_types::agent::ContainerMount],
) -> Vec<DataMount> {
  let root = format!("/srv/{service}");
  actual
    .iter()
    .filter_map(|m| {
      let target = m.target.trim_end_matches('/');
      if declared.iter().any(|d| {
        d.target.trim_end_matches('/') == target
          && d
            .container
            .as_ref()
            .is_none_or(|name| *name == m.service)
      }) || Path::new(&m.source).starts_with(&root)
        || m.source.contains("/.wharf-secrets/")
        || m.source.contains(&format!("/projects/{service}/secrets/"))
      {
        return None;
      }
      let kind = match m.kind.as_str() {
        "volume" => DataKind::NamedVolume,
        "bind" => DataKind::ExternalDir,
        _ => return None,
      };
      let anonymous = kind == DataKind::NamedVolume
        && m.source.len() == 64
        && m.source.bytes().all(|b| b.is_ascii_hexdigit());
      Some(DataMount {
        from_service: None,
        read_only: m.read_only,
        resolved: None,
        kind,
        source: if anonymous {
          String::new()
        } else {
          m.source.clone()
        },
        target: target.into(),
        container: Some(m.service.clone()),
      })
    })
    .collect()
}

/// 只读挂载的宿主机系统信息/证书路径（如 `/etc/localtime:ro`），不算需要备份或迁移的业务数据。
pub(crate) fn is_readonly_system_mount(m: &DataMount) -> bool {
  if m.kind != DataKind::ExternalDir || !m.read_only {
    return false;
  }
  let p = m.source.trim_end_matches('/');
  matches!(
    p,
    "/etc/localtime"
      | "/etc/timezone"
      | "/etc/os-release"
      | "/etc/ssl/certs"
      | "/etc/ca-certificates"
      | "/etc/pki"
      | "/usr/share/zoneinfo"
      | "/proc"
      | "/sys"
      | "/dev"
      | "/lib/modules"
  ) || p.starts_with("/usr/share/zoneinfo/")
    || p.starts_with("/etc/ssl/certs/")
    || p.starts_with("/etc/ca-certificates/")
    || p.starts_with("/etc/pki/")
    || p.starts_with("/proc/")
    || p.starts_with("/sys/")
    || p.starts_with("/dev/")
    || p.starts_with("/lib/modules/")
}

#[test]
fn undeclared_mounts_detects_image_anonymous_volume() {
  let m = wharf_api_types::agent::ContainerMount {
    container: "notes-db-1".into(),
    service: "db".into(),
    kind: "volume".into(),
    source: "a".repeat(64),
    target: "/var/lib/db/".into(),
    read_only: false,
  };
  let mounts = undeclared_mounts("notes", &[], &[m]);
  assert_eq!(mounts[0].target, "/var/lib/db");
  assert!(mounts[0].source.is_empty());
}

/// 一个服务的数据现状：有没有开备份、有没有全部覆盖、最近成功过没有。
pub fn status(
  backup: bool,
  mounts: &[DataMount],
  last_ok: Option<DateTime<Utc>>,
  last_failed: Option<DateTime<Utc>>,
  now: DateTime<Utc>,
) -> DataStatus {
  if mounts.iter().all(|m| {
    m.kind == DataKind::Shared || is_readonly_system_mount(m)
  }) {
    return DataStatus::None;
  }
  if !backup {
    return DataStatus::Off;
  }
  // 最近一次尝试失败，或者成功已经太久：备份没在正常跑。
  let failed_lately = match (last_ok, last_failed) {
    (Some(ok), Some(failed)) => failed > ok,
    (None, Some(_)) => true,
    _ => false,
  };
  let fresh = last_ok.is_some_and(|t| {
    now.signed_duration_since(t) <= Duration::hours(STALE_AFTER_HOURS)
  });
  if !fresh || failed_lately {
    return DataStatus::Stale;
  }
  if mounts.iter().any(|m| {
    !is_readonly_system_mount(m)
      && matches!(
        m.kind,
        DataKind::ExternalDir | DataKind::NamedVolume
      )
  }) {
    return DataStatus::Uncovered;
  }
  DataStatus::Ok
}

#[derive(Default)]
pub(crate) struct BackupHistory {
  pub ok: Option<i64>,
  pub failed: Option<i64>,
  pub escaped: Vec<EscapedMount>,
  pub(crate) moved_at: Option<i64>,
}

pub(crate) type History = BTreeMap<(String, String), BackupHistory>;

pub(crate) async fn history(db: &Db) -> Result<History, ApiError> {
  db.call(|c| {
    let mut stmt = c.prepare(
      "WITH arrivals(service, target, moved_at, previous_id) AS (
         SELECT json_extract(value,'$.service'), json_extract(value,'$.target'),
                json_extract(value,'$.moved_at'), json_extract(value,'$.previous_id')
         FROM settings WHERE key GLOB 'backup_move.arrived.*'
       ), repos AS (
         SELECT service, target FROM backups
         UNION SELECT service, target FROM arrivals
       )
       SELECT repos.service, repos.target, MAX(CASE WHEN b.ok THEN b.created_at END),
              MAX(CASE WHEN NOT b.ok THEN b.created_at END),
              (SELECT body FROM backups AS latest
               WHERE latest.service = repos.service AND latest.target = repos.target
                 AND latest.ok AND latest.id > COALESCE(a.previous_id,0)
               ORDER BY latest.id DESC LIMIT 1), a.moved_at
       FROM repos LEFT JOIN arrivals a USING (service, target)
       LEFT JOIN backups b ON b.service = repos.service AND b.target = repos.target
         AND b.id > COALESCE(a.previous_id,0)
       GROUP BY repos.service, repos.target"
    ).map_err(sql_err)?;
    let rows = stmt.query_map([], |r| {
      let summary: Option<String> = r.get(4)?;
      let escaped = summary.and_then(|s| serde_json::from_str::<BackupSummary>(&s).ok())
        .map(|s| s.escaped_mounts).unwrap_or_default();
      Ok(((r.get(0)?, r.get(1)?), BackupHistory {
        ok: r.get(2)?, failed: r.get(3)?, escaped, moved_at: r.get(5)?,
      }))
    }).map_err(sql_err)?;
    rows.collect::<Result<_, _>>().map_err(sql_err)
  }).await
}

pub(crate) fn repo_verified_empty(
  state: &AppState,
  snap: &Snapshot,
  target: &str,
  service: &str,
  history: Option<&BackupHistory>,
) -> bool {
  // 迁仓继承原备份时间，给目标机上报单独留宽限。
  let anchor = history.and_then(|h| h.ok.max(h.moved_at));
  state.hub.is_online(target)
    && snap.agent(target).is_some_and(|agent| {
      agent.last_seen.is_some_and(|seen| {
        anchor.is_none_or(|at| seen >= at.saturating_add(120_000))
      }) && agent
        .report
        .as_ref()
        .and_then(|r| r.backup_repos.as_ref())
        .is_some_and(|repos| {
          repos.get(service).copied().unwrap_or_default() == 0
        })
    })
}

pub(crate) fn apply_escaped_mounts(
  mounts: &mut Vec<DataMount>,
  escaped: &[EscapedMount],
) {
  for link in escaped {
    let mut found = false;
    for mount in mounts.iter_mut() {
      let exact = mount.source == link.source;
      found |= exact;
      if (mount.kind == DataKind::Managed
        || (exact && mount.resolved.is_some()))
        && let Ok(suffix) =
          Path::new(&mount.source).strip_prefix(&link.source)
      {
        mount.kind = DataKind::ExternalDir;
        mount.resolved = Some(if suffix.as_os_str().is_empty() {
          link.resolved.clone()
        } else {
          Path::new(&link.resolved).join(suffix).display().to_string()
        });
      }
    }
    if !found {
      mounts.push(DataMount {
        from_service: None,
        read_only: false,
        kind: DataKind::ExternalDir,
        source: link.source.clone(),
        target: String::new(),
        container: None,
        resolved: Some(link.resolved.clone()),
      });
    }
  }
}

pub(crate) fn observed_mounts(
  name: &str,
  spec: &ServiceSpec,
  history: &History,
) -> Vec<DataMount> {
  let mut mounts = mounts(name, spec);
  if let Some(b) = &spec.backup
    && let Some(observed) =
      history.get(&(name.to_string(), b.to.clone()))
  {
    apply_escaped_mounts(&mut mounts, &observed.escaped);
  }
  mounts
}

/// 每个服务的数据在哪、备份有没有在跑，现查。
pub async fn overview(
  state: &AppState,
) -> Result<DataView, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let history = history(&state.db).await?;
  let now = Utc::now();
  let mut services = Vec::new();
  for (name, row) in &snap.world.services {
    let mounts = observed_mounts(name, &row.spec, &history);
    let target = row.spec.backup.as_ref().map(|b| b.to.clone());
    let observed = target
      .as_ref()
      .and_then(|t| history.get(&(name.clone(), t.clone())));
    let ok = observed.and_then(|h| h.ok);
    let last_ok = from_ms(ok);
    let last_failed = from_ms(observed.and_then(|h| h.failed));
    let has_backup_data = mounts.iter().any(|m| {
      m.kind != DataKind::Shared && !is_readonly_system_mount(m)
    });
    let repo_empty = has_backup_data
      && target.as_ref().is_some_and(|t| {
        repo_verified_empty(state, &snap, t, name, observed)
      });
    let status = if repo_empty {
      DataStatus::Stale
    } else {
      status(target.is_some(), &mounts, last_ok, last_failed, now)
    };
    services.push(ServiceData {
      name: name.clone(),
      server: row.spec.server.clone(),
      last_ok,
      repo_empty,
      last_failed: last_failed
        .filter(|f| last_ok.is_none_or(|ok| *f > ok)),
      status,
      target,
      mounts,
    });
  }
  Ok(DataView { services })
}

fn from_ms(ms: Option<i64>) -> Option<DateTime<Utc>> {
  ms.and_then(DateTime::from_timestamp_millis)
}

pub fn describe(m: &DataMount) -> String {
  match m.kind {
    DataKind::Shared => format!("共享卷 {}", m.source),
    DataKind::Managed => format!("目录 {}", m.source),
    DataKind::ExternalDir => format!("外部目录 {}", m.source),
    DataKind::NamedVolume if m.source.is_empty() => {
      format!("匿名卷（挂在 {}）", m.target)
    }
    DataKind::NamedVolume => format!("命名卷 {}", m.source),
  }
}

/// compose 解析不了时返回空：部署时 compose 自己会报错。
pub(crate) fn compose_mounts(
  name: &str,
  content: &str,
) -> Vec<DataMount> {
  let Ok(doc) = crate::render::parse_compose(content) else {
    return Vec::new();
  };
  let top = doc.get("volumes");
  let mut out = Vec::new();
  let Some(services) =
    doc.get("services").and_then(Value::as_mapping)
  else {
    return out;
  };
  for (svc, def) in services {
    let svc = svc.as_str().unwrap_or_default();
    let Some(list) = def.get("volumes").and_then(Value::as_sequence)
    else {
      continue;
    };
    for v in list {
      let Some((kind, source, target, read_only)) =
        parse_mount_with_mode(v)
      else {
        continue;
      };
      let (kind, source) = match kind {
        Mount::Bind => {
          let kind = if is_managed_dir(name, &source) {
            DataKind::Managed
          } else {
            DataKind::ExternalDir
          };
          (kind, source)
        }
        Mount::Volume => {
          (DataKind::NamedVolume, volume_name(top, source))
        }
      };
      out.push(DataMount {
        from_service: None,
        read_only,
        resolved: None,
        kind,
        source,
        target,
        container: Some(svc.to_string()),
      });
    }
  }
  out
}

/// 顶层 `volumes` 里写了 `name:` 时，docker 里的卷名以它为准。
fn volume_name(top: Option<&Value>, key: String) -> String {
  top
    .and_then(|t| t.get(key.as_str()))
    .and_then(|d| {
      d.get("name").or_else(|| d.get("external")?.get("name"))
    })
    .and_then(Value::as_str)
    .map_or(key, str::to_string)
}

pub(crate) fn rewrite_clone_mounts(
  content: &str,
  from: &str,
  to: &str,
) -> Result<String, ApiError> {
  let mut doc = crate::render::parse_compose_template(content)?;
  let prefix = format!("/srv/{from}/");
  for service in doc["services"]
    .as_mapping_mut()
    .into_iter()
    .flat_map(serde_yaml_ng::Mapping::values_mut)
  {
    let Some(volumes) = service
      .get_mut("volumes")
      .and_then(serde_yaml_ng::Value::as_sequence_mut)
    else {
      continue;
    };
    for mount in volumes {
      let source = if mount.is_mapping() {
        let Some(source) = mount.get_mut("source") else {
          continue;
        };
        source
      } else {
        mount
      };
      if let Some(path) =
        source.as_str().and_then(|path| path.strip_prefix(&prefix))
      {
        *source =
          serde_yaml_ng::Value::String(format!("/srv/{to}/{path}"));
      }
    }
  }
  serde_yaml_ng::to_string(&doc)
    .map_err(|_| ApiError::invalid("无法读取 Compose 数据挂载"))
}

#[test]
fn clone_rewrites_only_managed_mount_sources() {
  let input = "services:\n  web:\n    image: alpine\n    environment: {DIR: /srv/a/data}\n    volumes: [/srv/a/data:/data]
";
  let output = rewrite_clone_mounts(input, "a", "b").unwrap();
  assert!(output.contains("/srv/b/data:/data"));
  assert!(output.contains("DIR: /srv/a/data"));
}

#[cfg(test)]
mod tests {
  #[test]
  fn compose_mounts_expands_chained_anchors() {
    let spec = serde_json::from_value(serde_json::json!({
      "server": "s1", "source": {"compose": {"content":
        "x-a: &a {volumes: ['./data:/data']}\nx-b: &b {<<: *a}\nservices: {app: {<<: *b, image: nginx}}"
      }}
    })).unwrap();
    let found = mounts("app", &spec);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].source, "./data");
    assert!(has_relative_bind(&spec));
  }

  use super::*;

  #[test]
  fn detects_relative_bind_in_compose() {
    for (mount, expected) in [
      ("./data:/data", true),
      ("../shared:/s", true),
      ("/srv/app/data:/data", false),
      ("vol:/data", false),
    ] {
      let spec: ServiceSpec = serde_json::from_value(serde_json::json!({
        "server": "s1", "source": {"compose": {"content": format!("services: {{ app: {{ volumes: ['{mount}'] }} }}")}}
      })).unwrap();
      assert_eq!(has_relative_bind(&spec), expected, "{mount}");
    }
  }

  #[test]
  fn detects_relative_bind_without_dot_in_long_syntax() {
    for (mount, expected) in [
      ("{type: bind, source: data, target: /data}", true),
      ("{type: bind, source: config/app.yml, target: /data}", true),
      ("{type: bind, source: '~data', target: /data}", true),
      ("'sub/data:/data'", false),
    ] {
      let spec: ServiceSpec = serde_json::from_value(serde_json::json!({
        "server": "s1",
        "source": {"compose": {"content": format!("services: {{app: {{volumes: [{mount}]}}}}")}}
      })).unwrap();
      assert_eq!(has_relative_bind(&spec), expected, "{mount}");
    }
  }

  #[test]
  fn covers_five_states() {
    let now = Utc::now();
    let mount = |kind: DataKind, source: &str| DataMount {
      from_service: None,
      read_only: false,
      resolved: None,
      kind,
      source: source.into(),
      target: "/data".into(),
      container: None,
    };
    let managed = [mount(DataKind::Managed, "/srv/app/data")];
    let mixed = [
      mount(DataKind::Managed, "/srv/app/data"),
      mount(DataKind::ExternalDir, "/home/me"),
    ];
    let old = Some(now - Duration::hours(STALE_AFTER_HOURS + 1));
    use DataStatus as S;
    // 开了备份，最近成功过，挂载都归 Wharf 管。
    assert_eq!(status(true, &managed, Some(now), None, now), S::Ok);
    // 从没成功过。
    assert_eq!(
      status(true, &managed, None, Some(now), now),
      S::Stale
    );
    // 上次成功太久了。
    assert_eq!(status(true, &managed, old, None, now), S::Stale);
    // 最近一次尝试失败。
    assert_eq!(status(true, &managed, old, Some(now), now), S::Stale);
    // 有目录，但没开备份。
    assert_eq!(status(false, &managed, Some(now), None, now), S::Off);
    // 开了备份，但还有不归 Wharf 管的数据。
    assert_eq!(
      status(true, &mixed, Some(now), None, now),
      S::Uncovered
    );
    // 同时过期和没覆盖时按过期算。
    assert_eq!(status(true, &mixed, old, None, now), S::Stale);
    // 没有任何挂载。
    assert_eq!(status(true, &[], Some(now), None, now), S::None);
  }

  #[test]
  fn classifies_compose_mounts() {
    let compose = r#"
services:
  web:
    volumes:
      - /srv/app/data:/data
      - /srv/app:/all:ro
      - /srv/app2/x:/x
      - /srv/app/../etc:/etc2
      - /home/me/files:/files
      - ./conf:/conf
      - cache:/cache
      - /anon
      - type: bind
        source: /srv/app/logs
        target: /logs
      - type: tmpfs
        target: /tmp
volumes:
  cache:
    external: true
    name: blog_cache
"#;
    let kinds: Vec<(DataKind, String)> =
      compose_mounts("app", compose)
        .into_iter()
        .map(|m| (m.kind, m.source))
        .collect();
    use DataKind::*;
    assert_eq!(
      kinds,
      vec![
        (Managed, "/srv/app/data".into()),
        (Managed, "/srv/app".into()),
        (ExternalDir, "/srv/app2/x".into()),
        (ExternalDir, "/srv/app/../etc".into()),
        (ExternalDir, "/home/me/files".into()),
        (ExternalDir, "./conf".into()),
        (NamedVolume, "blog_cache".into()),
        (NamedVolume, "".into()),
        (Managed, "/srv/app/logs".into()),
      ]
    );
  }
}

#[test]
fn escaped_mount_downgrades_status_to_uncovered() {
  let mut mounts = vec![DataMount {
    from_service: None,
    read_only: false,
    source: "/srv/s1".into(),
    target: "/data".into(),
    kind: DataKind::Managed,
    resolved: None,
    container: None,
  }];
  let now = Utc::now();
  assert_eq!(
    status(true, &mounts, Some(now), None, now),
    DataStatus::Ok
  );
  apply_escaped_mounts(
    &mut mounts,
    &[EscapedMount {
      source: "/srv/s1/originals".into(),
      resolved: "/mnt/originals".into(),
    }],
  );
  assert_eq!(mounts[1].resolved.as_deref(), Some("/mnt/originals"));
  assert_eq!(
    status(true, &mounts, Some(now), None, now),
    DataStatus::Uncovered
  );
}

#[tokio::test]
async fn switching_backup_target_and_empty_repo_show_stale() {
  let state = crate::rules::tests::test_state();
  crate::backup::tests::seed_servers(&state).await;
  crate::backup::tests::seed_service(&state, "svc-a", true).await;
  state
    .hub
    .mock_agent("s2", false, |_| panic!("数据状态只读"));
  state.db.call(|c| {
    let seen = crate::db::now_ms();
    c.execute("INSERT INTO backups (service, server, target, run_id, ok, body, created_at)
      VALUES ('svc-a', 's1', 's2', 'r1', 1, '{}', ?1)", [seen - 180_000]).map_err(sql_err)?;
    let report = serde_json::to_string(&wharf_api_types::agent::AgentReport {
      backup_repos: Some(BTreeMap::new()), ..Default::default()
    }).map_err(crate::db::json_err)?;
    c.execute("INSERT INTO agents (server, report, last_seen) VALUES ('s2', ?1, ?2)",
      rusqlite::params![report, seen]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let view = overview(&state).await.unwrap();
  assert!(view.services[0].repo_empty);
  assert_eq!(view.services[0].status, DataStatus::Stale);
  state.db.call(|c| {
    c.execute("UPDATE resources SET spec = json_set(spec, '$.backup.to', 's3')
      WHERE kind = 'service' AND name = 'svc-a'", []).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let view = overview(&state).await.unwrap();
  assert_eq!(view.services[0].status, DataStatus::Stale);
  assert!(
    view.services[0].last_ok.is_none()
      && !view.services[0].repo_empty
  );
}

#[test]
fn nested_escaped_mount_is_listed_only_once() {
  let mut mounts = vec![DataMount {
    from_service: None,
    read_only: false,
    source: "/srv/s1/data/originals".into(),
    target: "/originals".into(),
    kind: DataKind::Managed,
    resolved: None,
    container: None,
  }];
  apply_escaped_mounts(
    &mut mounts,
    &[
      EscapedMount {
        source: "/srv/s1/data".into(),
        resolved: "/mnt/disk".into(),
      },
      EscapedMount {
        source: "/srv/s1/data/originals".into(),
        resolved: "/mnt/disk/originals".into(),
      },
    ],
  );
  assert_eq!(mounts.len(), 2);
  assert_eq!(mounts[0].target, "/originals");
  assert_eq!(
    mounts[0].resolved.as_deref(),
    Some("/mnt/disk/originals")
  );
  assert_eq!(mounts[0].kind, DataKind::ExternalDir);
  assert_eq!(mounts[1].source, "/srv/s1/data");
}

#[tokio::test]
async fn empty_backup_repo_does_not_mark_service_without_data_stale()
{
  let state = crate::rules::tests::test_state();
  crate::backup::tests::seed_servers(&state).await;
  crate::backup::tests::seed_service(&state, "svc-a", true).await;
  state
    .hub
    .mock_agent("s2", false, |_| panic!("数据状态只读"));
  state.db.call(|c| {
    c.execute("UPDATE resources SET spec = json_remove(spec, '$.volumes')
      WHERE kind = 'service' AND name = 'svc-a'", []).map_err(sql_err)?;
    let report = serde_json::to_string(&wharf_api_types::agent::AgentReport {
      backup_repos: Some(BTreeMap::new()), ..Default::default()
    }).map_err(crate::db::json_err)?;
    c.execute("INSERT INTO agents (server, report, last_seen) VALUES ('s2', ?1, ?2)",
      rusqlite::params![report, crate::db::now_ms()]).map_err(sql_err)?;
    Ok(())
  }).await.unwrap();
  let view = overview(&state).await.unwrap();
  assert_eq!(view.services[0].status, DataStatus::None);
  assert!(!view.services[0].repo_empty);
}

#[test]
fn compose_parses_ro_and_data_ignores_readonly_system_mounts() {
  let yaml = r#"
services:
  app:
    image: nginx
    volumes:
      - /srv/web/data:/data
      - /etc/localtime:/etc/localtime:ro
      - type: bind
        source: /etc/ssl/certs
        target: /etc/ssl/certs
        read_only: true
      - /etc/localtime:/etc/localtime-rw
"#;
  let mounts = compose_mounts("web", yaml);
  assert_eq!(mounts.len(), 4);
  assert!(!mounts[0].read_only);
  assert!(mounts[1].read_only);
  assert!(is_readonly_system_mount(&mounts[1]));
  assert!(mounts[2].read_only);
  assert!(is_readonly_system_mount(&mounts[2]));
  assert!(!mounts[3].read_only);
  assert!(!is_readonly_system_mount(&mounts[3]));

  let now = Utc::now();
  // 只有托管目录 + 只读系统挂载时，备份状态为 Ok 而非 Uncovered。
  assert_eq!(
    status(true, &mounts[..3], Some(now), None, now),
    DataStatus::Ok
  );
  // 仅有只读系统挂载时，无业务数据。
  assert_eq!(
    status(false, &mounts[1..3], None, None, now),
    DataStatus::None
  );
  // 含可写外部目录时仍报 Uncovered。
  assert_eq!(
    status(true, &mounts, Some(now), None, now),
    DataStatus::Uncovered
  );
}
