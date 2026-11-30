//! 服务容器脱敏运行态诊断卡（R31.1）与生效环境变量脱敏查看（R26.1）。
//!
//! - `collect_inspect` 只统计 `Config.Env` 数量，绝不读取或返回明文；
//! - `collect_env_live` 对敏感键或敏感值在 agent 侧剥离明文，仅返 SHA-256 前 8 位指纹。

use std::{collections::BTreeSet, path::Path, time::Duration};

use serde_json::Value;
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError,
  agent::{
    ContainerEnvLive, ContainerInspectCard, InspectHealthLog,
    InspectMount, InspectNetwork, LiveEnvEntry, ServiceEnvLiveResult,
    ServiceInspectResult,
  },
  secret_detect, validate_container_name, validate_name,
};

use crate::{docker::Docker, exec::Ctx};

const QUICK: Duration = Duration::from_secs(10);
const MAX_CONTAINERS: usize = 16;
const MAX_ARG_CHARS: usize = 200;
const MAX_HEALTH_OUTPUT_CHARS: usize = 200;
const MAX_ENV_VALUE_CHARS: usize = 256;

async fn find_project_containers(
  docker: &Docker,
  project: &str,
  container: Option<&str>,
  ctx: &Ctx,
) -> Result<Vec<String>, ApiError> {
  validate_name("service", project)?;
  if let Some(c) = container {
    validate_container_name(c)?;
  }
  let expected_dir = docker.project_dir(project);
  let out = docker
    .cmd()
    .args([
      "ps",
      "-a",
      "--no-trunc",
      "--filter",
      &format!("label=com.docker.compose.project={project}"),
      "--format",
      "{{.ID}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.project.working_dir\"}}\t{{.Names}}",
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("docker ps")?;

  let mut owned = Vec::new();
  let mut available = BTreeSet::new();
  for line in out.stdout.lines() {
    let mut parts = line.splitn(4, '\t');
    let Some(id) = parts.next().map(str::trim) else {
      continue;
    };
    let svc = parts.next().unwrap_or_default().trim();
    let workdir = parts.next().unwrap_or_default().trim();
    let name = parts
      .next()
      .unwrap_or_default()
      .trim()
      .trim_start_matches('/');
    if id.is_empty()
      || !id.bytes().all(|b| b.is_ascii_hexdigit())
      || Path::new(workdir) != expected_dir
    {
      continue;
    }
    let label = if !svc.is_empty() { svc } else { name };
    if !label.is_empty() {
      available.insert(label.to_string());
    }
    owned.push((id.to_string(), label.to_string(), name.to_string()));
  }

  let mut matched: Vec<String> = owned
    .into_iter()
    .filter(|(_, label, name)| {
      container.is_none_or(|c| c == label || c == name)
    })
    .map(|(id, _, _)| id)
    .collect();
  if let Some(want) = container
    && matched.is_empty()
  {
    let list = available.into_iter().collect::<Vec<_>>().join("、");
    let mut err = ApiError::not_found(format!(
      "服务 {project} 没有名为 {want} 的容器"
    ));
    if !list.is_empty() {
      err = err.with_hint(format!("可用子容器：{list}"));
    }
    return Err(err);
  }
  matched.truncate(MAX_CONTAINERS);
  Ok(matched)
}

async fn docker_inspect(
  docker: &Docker,
  ids: &[String],
  ctx: &Ctx,
) -> Result<String, ApiError> {
  if ids.is_empty() {
    return Ok("[]".into());
  }
  let out = docker
    .cmd()
    .args(["inspect", "--"])
    .args(ids)
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("docker inspect")?;
  Ok(out.stdout)
}

pub async fn collect_inspect(
  docker: &Docker,
  project: &str,
  container: Option<&str>,
  ctx: &Ctx,
) -> Result<ServiceInspectResult, ApiError> {
  let ids =
    find_project_containers(docker, project, container, ctx).await?;
  if ids.is_empty() {
    return Ok(ServiceInspectResult {
      service: project.to_string(),
      server: String::new(),
      containers: Vec::new(),
    });
  }
  let raw = docker_inspect(docker, &ids, ctx).await?;
  parse_inspect_json(project, &raw)
}

pub async fn collect_env_live(
  docker: &Docker,
  project: &str,
  container: Option<&str>,
  ctx: &Ctx,
) -> Result<ServiceEnvLiveResult, ApiError> {
  let ids =
    find_project_containers(docker, project, container, ctx).await?;
  if ids.is_empty() {
    return Ok(ServiceEnvLiveResult {
      service: project.to_string(),
      server: String::new(),
      containers: Vec::new(),
    });
  }
  let raw = docker_inspect(docker, &ids, ctx).await?;
  parse_env_live_json(project, &raw)
}

fn s_val<'a>(v: &'a Value, key: &str) -> &'a str {
  v.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn clean_opt(raw: &str) -> Option<String> {
  let s = raw.trim();
  (!s.is_empty()).then(|| s.to_string())
}

fn clean_ts(raw: &str) -> Option<String> {
  clean_opt(raw).filter(|s| !s.starts_with("0001-"))
}

fn str_vec(v: &Value, key: &str) -> Vec<String> {
  v.get(key)
    .and_then(Value::as_array)
    .map(|arr| {
      arr
        .iter()
        .filter_map(Value::as_str)
        .map(ToString::to_string)
        .collect()
    })
    .unwrap_or_default()
}

fn service_label(item: &Value, name: &str) -> String {
  item
    .pointer("/Config/Labels/com.docker.compose.service")
    .and_then(Value::as_str)
    .filter(|s| !s.is_empty())
    .unwrap_or(name)
    .to_string()
}

fn redact_args(args: &[String]) -> Vec<String> {
  let mut out = Vec::with_capacity(args.len());
  let mut mask_next = false;
  for arg in args {
    if mask_next {
      out.push("***".to_string());
      mask_next = false;
      continue;
    }
    let lower = arg.trim().to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "--password"
        | "--passwd"
        | "--pass"
        | "--token"
        | "--secret"
        | "--api-key"
        | "--apikey"
        | "--auth"
        | "--auth-token"
        | "--bearer"
        | "-p"
    ) {
      out.push(arg.clone());
      mask_next = true;
      continue;
    }
    out.push(crate::top_snapshot::redact_and_truncate(
      arg,
      MAX_ARG_CHARS,
    ));
  }
  out
}

pub(crate) fn parse_inspect_json(
  project: &str,
  raw: &str,
) -> Result<ServiceInspectResult, ApiError> {
  let items: Vec<Value> = serde_json::from_str(raw).map_err(|e| {
    ApiError::internal(format!("解析 docker inspect 失败：{e}"))
  })?;
  let mut containers = Vec::with_capacity(items.len());
  for item in &items {
    let name =
      s_val(item, "Name").trim_start_matches('/').to_string();
    let svc = service_label(item, &name);
    let state = item.get("State").unwrap_or(&Value::Null);
    let cfg = item.get("Config").unwrap_or(&Value::Null);
    let hc = item.get("HostConfig").unwrap_or(&Value::Null);
    let ns = item.get("NetworkSettings").unwrap_or(&Value::Null);
    let state_s = s_val(state, "Status").to_string();
    let health_obj = state.get("Health").unwrap_or(&Value::Null);
    let health = clean_opt(s_val(health_obj, "Status"));
    let health_log = health_obj
      .get("Log")
      .and_then(Value::as_array)
      .map(|logs| {
        let start = logs.len().saturating_sub(3);
        logs[start..]
          .iter()
          .map(|entry| InspectHealthLog {
            start: clean_ts(s_val(entry, "Start")),
            exit_code: entry
              .get("ExitCode")
              .and_then(Value::as_i64)
              .unwrap_or(0) as i32,
            output: crate::top_snapshot::redact_and_truncate(
              s_val(entry, "Output").trim(),
              MAX_HEALTH_OUTPUT_CHARS,
            ),
          })
          .collect()
      })
      .unwrap_or_default();
    let status = match &health {
      Some(h) if !state_s.is_empty() => format!("{state_s} ({h})"),
      _ => state_s.clone(),
    };
    let rp = hc.get("RestartPolicy").unwrap_or(&Value::Null);
    let restart_policy =
      clean_opt(s_val(rp, "Name")).map(|rp_name| {
        let retry = rp
          .get("MaximumRetryCount")
          .and_then(Value::as_u64)
          .unwrap_or(0);
        if retry > 0 {
          format!("{rp_name}:{retry}")
        } else {
          rp_name
        }
      });
    let mem = hc.get("Memory").and_then(Value::as_i64).unwrap_or(0);
    let nano =
      hc.get("NanoCpus").and_then(Value::as_i64).unwrap_or(0);
    let quota =
      hc.get("CpuQuota").and_then(Value::as_i64).unwrap_or(0);
    let period =
      hc.get("CpuPeriod").and_then(Value::as_i64).unwrap_or(0);
    let cpu_quota_milli = if nano > 0 {
      Some((nano / 1_000_000).min(i64::from(u32::MAX)) as u32)
    } else if quota > 0 && period > 0 {
      let milli = (i128::from(quota) * 1000) / i128::from(period);
      Some(milli.min(i128::from(u32::MAX)) as u32)
    } else {
      None
    };
    let mut networks: Vec<InspectNetwork> = ns
      .get("Networks")
      .and_then(Value::as_object)
      .map(|map| {
        map
          .iter()
          .map(|(net_name, ep)| InspectNetwork {
            name: net_name.clone(),
            ip: clean_opt(s_val(ep, "IPAddress")),
            aliases: str_vec(ep, "Aliases"),
          })
          .collect()
      })
      .unwrap_or_default();
    networks.sort_by(|a, b| a.name.cmp(&b.name));
    let mut ports = Vec::new();
    if let Some(pmap) = ns.get("Ports").and_then(Value::as_object) {
      let mut keys: Vec<&String> = pmap.keys().collect();
      keys.sort();
      for cport in keys {
        match pmap.get(cport).and_then(Value::as_array) {
          Some(list) if !list.is_empty() => {
            for b in list {
              let hip = s_val(b, "HostIp");
              let hip = if hip.is_empty() { "0.0.0.0" } else { hip };
              ports.push(format!(
                "{hip}:{}->{cport}",
                s_val(b, "HostPort")
              ));
            }
          }
          _ => ports.push(cport.clone()),
        }
      }
    }
    let mounts = item
      .get("Mounts")
      .and_then(Value::as_array)
      .map(|arr| {
        arr
          .iter()
          .map(|m| InspectMount {
            kind: s_val(m, "Type").to_string(),
            source: s_val(m, "Source").to_string(),
            target: s_val(m, "Destination").to_string(),
            read_only: !m
              .get("RW")
              .and_then(Value::as_bool)
              .unwrap_or(false),
          })
          .collect()
      })
      .unwrap_or_default();
    let env_count = cfg
      .get("Env")
      .and_then(Value::as_array)
      .map_or(0, |a| a.len() as u32);
    containers.push(ContainerInspectCard {
      service: svc,
      name,
      id: s_val(item, "Id").chars().take(12).collect(),
      image: s_val(cfg, "Image").to_string(),
      state: state_s,
      status,
      started_at: clean_ts(s_val(state, "StartedAt")),
      finished_at: clean_ts(s_val(state, "FinishedAt")),
      oom_killed: state
        .get("OOMKilled")
        .and_then(Value::as_bool)
        .unwrap_or(false),
      exit_code: state
        .get("ExitCode")
        .and_then(Value::as_i64)
        .unwrap_or(0) as i32,
      restart_count: item
        .get("RestartCount")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32,
      health,
      health_log,
      restart_policy,
      user: clean_opt(s_val(cfg, "User")),
      working_dir: clean_opt(s_val(cfg, "WorkingDir")),
      entrypoint: redact_args(&str_vec(cfg, "Entrypoint")),
      cmd: redact_args(&str_vec(cfg, "Cmd")),
      env_count,
      memory_limit: (mem > 0).then_some(mem as u64),
      cpu_quota_milli,
      pids_limit: hc
        .get("PidsLimit")
        .and_then(Value::as_i64)
        .filter(|&v| v > 0),
      network_mode: clean_opt(s_val(hc, "NetworkMode")),
      networks,
      ports,
      mounts,
      read_only_rootfs: hc
        .get("ReadonlyRootfs")
        .and_then(Value::as_bool)
        .unwrap_or(false),
      privileged: hc
        .get("Privileged")
        .and_then(Value::as_bool)
        .unwrap_or(false),
      cap_add: str_vec(hc, "CapAdd"),
      cap_drop: str_vec(hc, "CapDrop"),
    });
  }
  containers.sort_by(|a, b| a.service.cmp(&b.service));
  Ok(ServiceInspectResult {
    service: project.to_string(),
    server: String::new(),
    containers,
  })
}

fn sha256_prefix8(value: &str) -> String {
  let digest = Sha256::digest(value.as_bytes());
  hex::encode(&digest[..4])
}

fn is_live_env_sensitive(key: &str, value: &str) -> bool {
  if secret_detect::is_sensitive_env_key(key)
    || secret_detect::detect_secret_value(value).is_some()
    || secret_detect::url_credentials(value).next().is_some()
  {
    return true;
  }
  let upper = key.to_ascii_uppercase().replace('-', "_");
  if upper == "WHARF_HEARTBEAT_URL" {
    return true;
  }
  if upper == "PUBLIC_KEY" || upper.ends_with("_PUBLIC_KEY") {
    return false;
  }
  if upper.rsplit_once('_').is_some_and(|(_, suffix)| {
    matches!(
      suffix,
      "ENABLED"
        | "ENABLE"
        | "MODE"
        | "TYPE"
        | "TTL"
        | "TIMEOUT"
        | "HOST"
        | "PORT"
        | "ALGO"
        | "ALGORITHM"
        | "METHOD"
    )
  }) {
    return false;
  }
  upper.split('_').any(|w| {
    matches!(
      w,
      "AUTH"
        | "COOKIE"
        | "COOKIES"
        | "DSN"
        | "WEBHOOK"
        | "PRIVATE"
        | "SIGNING"
        | "CERT"
        | "CERTIFICATE"
        | "BEARER"
        | "SESSION"
        | "JWT"
        | "OAUTH"
        | "SALT"
        | "PEPPER"
        | "ENCRYPT"
        | "ENCRYPTION"
        | "SECRET"
        | "TOKEN"
        | "PASSWORD"
        | "PASSWD"
        | "APIKEY"
        | "CREDENTIAL"
        | "CREDENTIALS"
    )
  })
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
  let mut chars = s.chars();
  let head: String = chars.by_ref().take(max_chars).collect();
  if chars.next().is_some() {
    format!("{head}…")
  } else {
    head
  }
}

pub(crate) fn parse_env_live_json(
  project: &str,
  raw: &str,
) -> Result<ServiceEnvLiveResult, ApiError> {
  let items: Vec<Value> = serde_json::from_str(raw).map_err(|e| {
    ApiError::internal(format!("解析容器环境变量失败：{e}"))
  })?;
  let mut containers = Vec::with_capacity(items.len());
  for item in &items {
    let name =
      s_val(item, "Name").trim_start_matches('/').to_string();
    let svc = service_label(item, &name);
    let state =
      s_val(item.get("State").unwrap_or(&Value::Null), "Status")
        .to_string();
    let cfg = item.get("Config").unwrap_or(&Value::Null);
    let mut entries = Vec::new();
    for raw_kv in str_vec(cfg, "Env") {
      let (k, v) =
        raw_kv.split_once('=').unwrap_or((raw_kv.as_str(), ""));
      let fingerprint = sha256_prefix8(v);
      let sensitive = is_live_env_sensitive(k, v);
      let value =
        (!sensitive).then(|| truncate_chars(v, MAX_ENV_VALUE_CHARS));
      entries.push(LiveEnvEntry {
        key: k.to_string(),
        value,
        sensitive,
        fingerprint,
      });
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    containers.push(ContainerEnvLive {
      service: svc,
      name,
      state,
      entries,
    });
  }
  containers.sort_by(|a, b| a.service.cmp(&b.service));
  Ok(ServiceEnvLiveResult {
    service: project.to_string(),
    server: String::new(),
    containers,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_inspect_strips_env_and_extracts_runtime_fields() {
    let sample = serde_json::json!([{
      "Id": "0123456789abcdef999999",
      "Name": "/app-web-1",
      "RestartCount": 2,
      "State": {
        "Status": "running", "OOMKilled": false, "ExitCode": 0,
        "StartedAt": "2026-11-30T10:00:00Z", "FinishedAt": "0001-01-01T00:00:00Z",
        "Health": { "Status": "healthy", "Log": [
          { "Start": "2026-11-30T10:01:00Z", "ExitCode": 0,
            "Output": "ok token=ghp_123456789012345678901234567890123456" }
        ]}
      },
      "Config": {
        "Image": "nginx:1.27", "User": "1000:1000", "WorkingDir": "/app",
        "Entrypoint": ["/bin/app"],
        "Cmd": ["--password", "super-secret-pw", "--dsn=postgres://u:pw@db:5432/app"],
        "Env": ["DB_PASSWORD=top-secret-password", "APP_ENV=prod"],
        "Labels": { "com.docker.compose.service": "web" }
      },
      "HostConfig": {
        "NetworkMode": "app_default", "Memory": 268435456, "NanoCpus": 500000000,
        "PidsLimit": 128, "ReadonlyRootfs": true, "Privileged": false,
        "CapAdd": null, "CapDrop": ["ALL"],
        "RestartPolicy": { "Name": "unless-stopped", "MaximumRetryCount": 0 }
      },
      "NetworkSettings": {
        "Networks": { "app_default": { "IPAddress": "172.20.0.5", "Aliases": ["web"] } },
        "Ports": { "80/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "18080" }] }
      },
      "Mounts": [{ "Type": "bind", "Source": "/srv/app/data", "Destination": "/data", "RW": true }]
    }]).to_string();

    let res = parse_inspect_json("app", &sample).unwrap();
    assert_eq!(res.containers.len(), 1);
    let card = &res.containers[0];
    assert_eq!(card.service, "web");
    assert_eq!(card.id, "0123456789ab");
    assert_eq!(card.env_count, 2);
    assert_eq!(card.memory_limit, Some(268_435_456));
    assert_eq!(card.cpu_quota_milli, Some(500));
    assert_eq!(card.pids_limit, Some(128));
    assert!(card.finished_at.is_none());
    assert_eq!(card.mounts.len(), 1);
    assert!(!card.mounts[0].read_only);
    assert_eq!(card.networks[0].ip.as_deref(), Some("172.20.0.5"));
    assert_eq!(card.ports, vec!["127.0.0.1:18080->80/tcp"]);

    let serialized = serde_json::to_string(&res).unwrap();
    assert!(!serialized.contains("top-secret-password"));
    assert!(!serialized.contains("super-secret-pw"));
    assert!(!serialized.contains("u:pw@"));
    assert!(!serialized.contains("ghp_1234567890"));
  }

  #[test]
  fn parse_env_live_masks_secrets_with_sha256_prefix8() {
    let sample = serde_json::json!([{
      "Name": "/app-web-1",
      "State": { "Status": "running" },
      "Config": {
        "Env": [
          "APP_MODE=production",
          "DB_PASSWORD=my-db-secret",
          "DATABASE_URL=postgres://user:my-url-pass@db:5432/app",
          "CUSTOM_WEBHOOK=https://hooks.example.com/abc",
          "PLAIN_WITH_TOKEN=ghp_123456789012345678901234567890123456"
        ],
        "Labels": { "com.docker.compose.service": "web" }
      }
    }])
    .to_string();

    let res = parse_env_live_json("app", &sample).unwrap();
    let entries = &res.containers[0].entries;
    let find = |k: &str| entries.iter().find(|e| e.key == k).unwrap();

    let mode = find("APP_MODE");
    assert!(!mode.sensitive);
    assert_eq!(mode.value.as_deref(), Some("production"));
    assert_eq!(mode.fingerprint, sha256_prefix8("production"));
    assert_eq!(mode.fingerprint.len(), 8);

    for secret_key in [
      "DB_PASSWORD",
      "DATABASE_URL",
      "CUSTOM_WEBHOOK",
      "PLAIN_WITH_TOKEN",
    ] {
      let item = find(secret_key);
      assert!(item.sensitive, "{secret_key} 应判定为敏感");
      assert!(item.value.is_none(), "{secret_key} 绝不能返回明文");
      assert_eq!(item.fingerprint.len(), 8);
    }
    assert_eq!(
      find("DB_PASSWORD").fingerprint,
      sha256_prefix8("my-db-secret")
    );
  }
}
