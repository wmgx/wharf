//! 服务容器脱敏运行态诊断卡（R31.1）与生效环境变量脱敏查看（R26.1）。

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::{
  Json,
  extract::{Path, Query, State},
};
use serde::Deserialize;
use serde_yaml_ng::Value as YamlValue;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  agent::{AgentOp, ServiceEnvLiveResult, ServiceInspectResult},
  spec::{ServiceSpec, Source},
  view::Perm,
};

use crate::{
  api::{ApiResult, service_not_found},
  auth::Auth,
  secret_policy, snapshot,
  state::AppState,
};

#[derive(Default, Deserialize)]
pub struct ContainerQuery {
  #[serde(default)]
  container: Option<String>,
}

/// `GET /api/services/{name}/inspect`：服务容器脱敏运行态诊断卡。
pub async fn inspect(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<ContainerQuery>,
) -> ApiResult<ServiceInspectResult> {
  auth.require(Perm::Read)?;
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load_inner(&state.db).await?;
  let row = snap
    .world
    .services
    .get(&name)
    .ok_or_else(|| service_not_found(&name))?;
  crate::service_container::validate(
    row,
    &name,
    q.container.as_deref(),
  )?;
  let server = snapshot::service_runtime_server(&snap, &name)
    .ok_or_else(|| service_not_found(&name))?
    .to_string();
  let mut res: ServiceInspectResult = state
    .hub
    .call(
      &server,
      AgentOp::ServiceInspect {
        project: name.clone(),
        container: q.container,
      },
      Duration::from_secs(20),
      None,
      &CancellationToken::new(),
    )
    .await?;
  let values = crate::log_redact::service_values(&row.spec);
  for card in &mut res.containers {
    for arg in &mut card.entrypoint {
      *arg = crate::log_redact::redact_text_with(arg, &values);
    }
    for arg in &mut card.cmd {
      *arg = crate::log_redact::redact_text_with(arg, &values);
    }
    for h in &mut card.health_log {
      h.output =
        crate::log_redact::redact_text_with(&h.output, &values);
    }
  }
  res.service = name;
  res.server = server;
  Ok(Json(res))
}

/// `GET /api/services/{name}/env/live`：服务容器生效环境变量脱敏查看（只读，不做漂移对账）。
pub async fn env_live(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(q): Query<ContainerQuery>,
) -> ApiResult<ServiceEnvLiveResult> {
  auth.require(Perm::Read)?;
  crate::token_scope::require_service(&auth, &name)?;
  let snap = snapshot::load_inner(&state.db).await?;
  let row = snap
    .world
    .services
    .get(&name)
    .ok_or_else(|| service_not_found(&name))?;
  crate::service_container::validate(
    row,
    &name,
    q.container.as_deref(),
  )?;
  let server = snapshot::service_runtime_server(&snap, &name)
    .ok_or_else(|| service_not_found(&name))?
    .to_string();
  let mut res: ServiceEnvLiveResult = state
    .hub
    .call(
      &server,
      AgentOp::ServiceEnvLive {
        project: name.clone(),
        container: q.container,
      },
      Duration::from_secs(20),
      None,
      &CancellationToken::new(),
    )
    .await?;
  apply_core_defense(&mut res, &row.spec, &snap);
  res.service = name;
  res.server = server;
  Ok(Json(res))
}

fn collect_ref_keys(spec: &ServiceSpec) -> BTreeSet<String> {
  let mut keys = BTreeSet::new();
  let has_ref = |v: &str| v.contains("[[") && v.contains("]]");
  for (k, v) in &spec.env {
    if has_ref(v) {
      keys.insert(k.clone());
    }
  }
  if let Source::Compose {
    content: Some(content),
    ..
  } = &spec.source
    && let Ok(yaml) = crate::render::parse_compose(content)
    && let Some(services) =
      yaml.get("services").and_then(YamlValue::as_mapping)
  {
    for svc in services.values() {
      match svc.get("environment") {
        Some(YamlValue::Mapping(env)) => {
          for (k, v) in env {
            if let (Some(k), Some(v)) = (k.as_str(), v.as_str())
              && has_ref(v)
            {
              keys.insert(k.to_string());
            }
          }
        }
        Some(YamlValue::Sequence(env)) => {
          for item in env.iter().filter_map(YamlValue::as_str) {
            if let Some((k, v)) = item.split_once('=')
              && has_ref(v)
            {
              keys.insert(k.to_string());
            }
          }
        }
        _ => {}
      }
    }
  }
  keys
}

pub(crate) fn apply_core_defense(
  res: &mut ServiceEnvLiveResult,
  spec: &ServiceSpec,
  snap: &snapshot::Snapshot,
) {
  let ref_keys = collect_ref_keys(spec);
  let mut known: Vec<String> =
    crate::log_redact::service_values(spec);
  for (name, val) in &snap.secrets {
    if secret_policy::describe(name).is_none_or(|m| m.redact)
      && val.len() >= 6
    {
      known.push(val.clone());
    }
  }
  for (name, val) in &snap.service_values {
    if name.ends_with(".password") && val.len() >= 6 {
      known.push(val.clone());
    }
  }
  for val in snap.log_values.iter() {
    if val.len() >= 6 {
      known.push(val.clone());
    }
  }
  known.retain(|v| v.len() >= 6);
  known.sort();
  known.dedup();

  for container in &mut res.containers {
    for entry in &mut container.entries {
      if entry.sensitive {
        entry.value = None;
        continue;
      }
      let hit_key =
        entry.key.eq_ignore_ascii_case("WHARF_HEARTBEAT_URL")
          || ref_keys.contains(&entry.key);
      let hit_val = entry.value.as_deref().is_some_and(|v| {
        known.iter().any(|secret| v.contains(secret.as_str()))
      });
      if hit_key || hit_val {
        entry.sensitive = true;
        entry.value = None;
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use wharf_api_types::agent::{ContainerEnvLive, LiveEnvEntry};

  use super::*;

  #[test]
  fn core_defense_masks_known_secret_in_plain_key() {
    let spec: ServiceSpec =
      serde_json::from_value(serde_json::json!({
        "server": "s1",
        "source": { "image": "alpine:3.20" },
        "env": {
          "APP_REF_FIELD": "[[MY_API_TOKEN]]",
          "APP_MODE": "prod"
        }
      }))
      .unwrap();
    let snap = snapshot::Snapshot {
      secrets: BTreeMap::from([(
        "MY_API_TOKEN".into(),
        "plain-looking-secret-value".into(),
      )]),
      ..Default::default()
    };
    let mut res = ServiceEnvLiveResult {
      service: "app".into(),
      server: "s1".into(),
      containers: vec![ContainerEnvLive {
        service: "app".into(),
        name: "app-1".into(),
        state: "running".into(),
        entries: vec![
          LiveEnvEntry {
            key: "APP_MODE".into(),
            value: Some("prod".into()),
            sensitive: false,
            fingerprint: "11111111".into(),
          },
          LiveEnvEntry {
            key: "APP_CFG".into(),
            value: Some("endpoint=plain-looking-secret-value".into()),
            sensitive: false,
            fingerprint: "22222222".into(),
          },
          LiveEnvEntry {
            key: "APP_REF_FIELD".into(),
            value: Some("short".into()),
            sensitive: false,
            fingerprint: "33333333".into(),
          },
        ],
      }],
    };

    apply_core_defense(&mut res, &spec, &snap);
    let entries = &res.containers[0].entries;
    assert!(!entries[0].sensitive);
    assert_eq!(entries[0].value.as_deref(), Some("prod"));
    assert!(entries[1].sensitive);
    assert!(entries[1].value.is_none());
    assert_eq!(entries[1].fingerprint, "22222222");
    assert!(entries[2].sensitive);
    assert!(entries[2].value.is_none());
    assert_eq!(entries[2].fingerprint, "33333333");
  }
}
