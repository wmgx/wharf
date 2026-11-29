use std::{collections::BTreeMap, time::Duration};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use wharf_api_types::agent::HealthLogEntry;

use crate::{docker::Docker, exec::Ctx};

const MAX_HEALTH_LOG_ENTRIES: usize = 3;
const MAX_HEALTH_OUTPUT_CHARS: usize = 300;

/// 仅提取容器状态、退出码、重启次数、重启策略与健康检查日志；严禁读取 `Config.Env`。
const INSPECT_FMT: &str = r#"{"name":{{json .Name}},"id":{{json .Id}},"restart_count":{{json .RestartCount}},"finished_at":{{json .State.FinishedAt}},"exit_code":{{json .State.ExitCode}},"restart_policy":{{json .HostConfig.RestartPolicy.Name}},"max_retry":{{json .HostConfig.RestartPolicy.MaximumRetryCount}},"health_log":{{if .State.Health}}{{json .State.Health.Log}}{{else}}[]{{end}}}"#;

pub struct StoppedObservation {
  pub finished_at: Option<DateTime<Utc>>,
  pub exit_code: Option<i64>,
  pub restart_policy: Option<String>,
  pub container_id: Option<String>,
  pub restart_count: Option<u32>,
  pub observed_at: i64,
  pub health_log: Vec<HealthLogEntry>,
}

#[derive(Deserialize)]
struct RawHealthLog {
  #[serde(rename = "Start", default)]
  start: Option<String>,
  #[serde(rename = "End", default)]
  end: Option<String>,
  #[serde(rename = "ExitCode", default)]
  exit_code: i64,
  #[serde(rename = "Output", default)]
  output: String,
}

#[derive(Deserialize)]
struct InspectRow {
  name: String,
  #[serde(default)]
  id: String,
  #[serde(default)]
  restart_count: Option<u32>,
  #[serde(default)]
  finished_at: Option<String>,
  #[serde(default)]
  exit_code: Option<i64>,
  #[serde(default)]
  restart_policy: Option<String>,
  #[serde(default)]
  max_retry: Option<u32>,
  #[serde(default)]
  health_log: Option<Vec<RawHealthLog>>,
}

pub async fn inspect_stopped(
  docker: &Docker,
  containers: &[&str],
  ctx: &Ctx,
) -> BTreeMap<String, StoppedObservation> {
  if containers.is_empty() {
    return BTreeMap::new();
  }
  let Ok(out) = docker
    .cmd()
    .args([
      "inspect",
      "--type",
      "container",
      "--format",
      INSPECT_FMT,
      "--",
    ])
    .args(containers.iter().copied())
    .timeout(Duration::from_secs(10))
    .run(ctx)
    .await
  else {
    return BTreeMap::new();
  };
  let observed_at = Utc::now().timestamp_millis();
  parse_inspect_lines(&out.stdout, observed_at)
}

fn parse_rfc3339_positive(
  raw: Option<&str>,
) -> Option<DateTime<Utc>> {
  DateTime::parse_from_rfc3339(raw?)
    .ok()
    .filter(|at| at.timestamp() > 0)
    .map(|at| at.with_timezone(&Utc))
}

fn parse_inspect_lines(
  stdout: &str,
  observed_at: i64,
) -> BTreeMap<String, StoppedObservation> {
  stdout
    .lines()
    .filter_map(|line| {
      let row: InspectRow = serde_json::from_str(line).ok()?;
      let name = row.name.trim_start_matches('/').to_string();
      let finished_at =
        parse_rfc3339_positive(row.finished_at.as_deref());
      let restart_policy = row.restart_policy.map(|p| {
        match (p.as_str(), row.max_retry) {
          ("on-failure", Some(n)) if n > 0 => {
            format!("on-failure:{n}")
          }
          ("", _) => "no".into(),
          _ => p,
        }
      });
      let container_id = (row.id.len() == 64).then_some(row.id);
      let raw_logs = row.health_log.unwrap_or_default();
      let skip =
        raw_logs.len().saturating_sub(MAX_HEALTH_LOG_ENTRIES);
      let health_log = raw_logs
        .into_iter()
        .skip(skip)
        .map(|entry| HealthLogEntry {
          started_at: parse_rfc3339_positive(entry.start.as_deref()),
          ended_at: parse_rfc3339_positive(entry.end.as_deref()),
          exit_code: entry.exit_code,
          output: crate::top_snapshot::redact_and_truncate(
            entry.output.trim(),
            MAX_HEALTH_OUTPUT_CHARS,
          ),
        })
        .collect();
      Some((
        name,
        StoppedObservation {
          finished_at,
          exit_code: row.exit_code,
          restart_policy,
          container_id,
          restart_count: row.restart_count,
          observed_at,
          health_log,
        },
      ))
    })
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn inspect_observation_parses_last_3_health_logs_and_redacts() {
    let cid = "b".repeat(64);
    let line1 = serde_json::json!({
      "name": "/app-web-1",
      "id": cid,
      "restart_count": 4,
      "finished_at": "0001-01-01T00:00:00Z",
      "exit_code": 1,
      "restart_policy": "on-failure",
      "max_retry": 5,
      "health_log": [
        {"Start": "2026-11-29T01:00:00Z", "End": "2026-11-29T01:00:01Z", "ExitCode": 1, "Output": "old1"},
        {"Start": "2026-11-29T01:01:00Z", "End": "2026-11-29T01:01:01Z", "ExitCode": 1, "Output": "fail2"},
        {"Start": "2026-11-29T01:02:00Z", "End": "2026-11-29T01:02:01Z", "ExitCode": 1, "Output": "fail3\nline2"},
        {"Start": "2026-11-29T01:03:00Z", "End": "2026-11-29T01:03:01Z", "ExitCode": 7, "Output": "curl: (7) Failed with Bearer secret-token-val"}
      ]
    })
    .to_string();
    let line2 = serde_json::json!({
      "name": "/app-db-1",
      "id": cid,
      "restart_count": 0,
      "finished_at": "2026-11-29T01:00:00Z",
      "exit_code": 137,
      "restart_policy": "",
      "max_retry": 0,
      "health_log": null
    })
    .to_string();
    let map =
      parse_inspect_lines(&format!("{line1}\n{line2}\n"), 1234);
    let web = &map["app-web-1"];
    assert_eq!(web.restart_count, Some(4));
    assert_eq!(web.restart_policy.as_deref(), Some("on-failure:5"));
    assert!(web.finished_at.is_none());
    assert_eq!(web.health_log.len(), 3);
    assert_eq!(web.health_log[0].output, "fail2");
    assert_eq!(web.health_log[2].exit_code, 7);
    assert!(web.health_log[2].output.contains("Bearer ***"));
    assert!(!web.health_log[2].output.contains("secret-token-val"));

    let db = &map["app-db-1"];
    assert_eq!(db.exit_code, Some(137));
    assert_eq!(db.restart_policy.as_deref(), Some("no"));
    assert!(db.health_log.is_empty());
  }
}
