//! 27-1 宿主机运维、端口全景与容量推演共享类型与校验规则。

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{ApiError, ErrorCode, spec::Region};

/// 宿主机 systemd 程序控制动作。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HostUnitAction {
  Start,
  Stop,
  Restart,
}

impl HostUnitAction {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::Start => "start",
      Self::Stop => "stop",
      Self::Restart => "restart",
    }
  }
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct HostUnitActionRequest {
  pub action: HostUnitAction,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct HostUnitActionResult {
  pub server: String,
  pub unit: String,
  pub action: HostUnitAction,
  pub before_state: String,
  pub after_state: String,
  pub active_state: String,
  pub sub_state: String,
  pub duration_ms: u64,
}

const PROTECTED_EXACT: &[&str] = &[
  "sshd",
  "ssh",
  "sshd-keygen",
  "docker",
  "dockerd",
  "containerd",
  "tailscaled",
  "wharf-agent",
  "wharf-core",
  "wharf-apt",
  "dbus",
  "dbus-broker",
  "networking",
  "network",
  "networkmanager",
  "wpa_supplicant",
  "ufw",
  "nftables",
  "iptables",
  "firewalld",
  "firewall",
  "syslog",
  "rsyslog",
  "syslog-ng",
  "cron",
  "crond",
  "chronyd",
  "chrony",
  "ntp",
  "ntpd",
  "smartd",
  "smartmontools",
  "display-manager",
  "polkit",
  "polkitd",
  "udev",
  "udevd",
  "getty",
  "serial-getty",
  "user",
  "init",
  "emergency",
  "rescue",
];

const PROTECTED_PREFIXES: &[&str] = &[
  "systemd-",
  "dbus-",
  "snap.",
  "wharf-",
  "docker-",
  "containerd-",
  "tailscale",
  "ssh",
  "getty",
  "user",
  "kube",
  "k3s",
];

/// 规范化宿主机 unit 名称：仅允许 `.service`，无后缀时自动补 `.service`。
pub fn normalize_host_unit_name(
  raw: &str,
) -> Result<String, ApiError> {
  if raw.is_empty()
    || raw != raw.trim()
    || raw.starts_with('-')
    || raw.contains("..")
    || !raw
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || b"@._-:".contains(&c))
  {
    return Err(
      ApiError::invalid(format!("unit 名不合法：{raw}"))
        .with_hint("仅支持字母、数字和 @ . _ - :，且不能以 - 开头"),
    );
  }
  if let Some(stem) = raw.strip_suffix(".service") {
    if stem.is_empty() || stem.starts_with('.') {
      return Err(ApiError::invalid(format!("unit 名不合法：{raw}")));
    }
    return Ok(raw.to_string());
  }
  if raw.contains('.') {
    return Err(
      ApiError::invalid(format!(
        "仅支持操作 .service 类型的宿主机程序：{raw}"
      ))
      .with_hint("请传入 .service 结尾的服务名，或省略后缀"),
    );
  }
  Ok(format!("{raw}.service"))
}

/// 关键系统服务一律硬拦截，避免误停导致机器失联。
pub fn is_protected_host_unit(unit: &str) -> bool {
  let trimmed = unit.trim();
  let base = trimmed.strip_suffix(".service").unwrap_or(trimmed);
  let stem =
    base.split('@').next().unwrap_or(base).to_ascii_lowercase();
  if stem.is_empty() {
    return true;
  }
  PROTECTED_EXACT.contains(&stem.as_str())
    || PROTECTED_PREFIXES
      .iter()
      .any(|prefix| stem.starts_with(prefix))
}

/// `wharf server prune` 清理范围。
#[derive(
  Debug,
  Clone,
  Copy,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum PruneScope {
  #[default]
  All,
  Images,
  BuildCache,
}

impl PruneScope {
  pub fn as_str(self) -> &'static str {
    match self {
      Self::All => "all",
      Self::Images => "images",
      Self::BuildCache => "build-cache",
    }
  }

  pub fn includes_images(self) -> bool {
    matches!(self, Self::All | Self::Images)
  }

  pub fn includes_build_cache(self) -> bool {
    matches!(self, Self::All | Self::BuildCache)
  }
}

#[derive(
  Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct PruneJob {
  #[serde(default)]
  pub scope: PruneScope,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keep_days: Option<u32>,
  #[serde(default)]
  pub dry_run: bool,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct PruneImagePreview {
  pub id: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub tags: Vec<String>,
  pub size: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub created_at: Option<String>,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct PrunePreview {
  pub server: String,
  pub scope: PruneScope,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub keep_days: Option<u32>,
  #[serde(default)]
  pub images: Vec<PruneImagePreview>,
  pub image_bytes: u64,
  pub build_cache_count: u64,
  pub build_cache_bytes: u64,
  pub restore_count: u64,
  pub restore_bytes: u64,
  pub total_bytes: u64,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServerImageRow {
  pub id: String,
  pub short_id: String,
  pub tags: Vec<String>,
  pub size: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub created_at: Option<String>,
  pub in_use: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub used_by_containers: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub used_by_services: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub protected_reason: Option<String>,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct ServerImagesView {
  pub server: String,
  pub total_bytes: u64,
  pub unused_bytes: u64,
  pub rows: Vec<ServerImageRow>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ImageRemoveRequest {
  pub image: String,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ImageRemoveResult {
  pub server: String,
  pub target: String,
  pub image_id: String,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub untagged: Vec<String>,
  pub deleted_layers: usize,
  pub reclaimed_bytes_estimate: u64,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PortScope {
  Public,
  Private,
  Loopback,
}

#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PortStatus {
  Ok,
  NotListening,
  Conflict,
  UnexpectedPublic,
  Unmanaged,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServerPortRow {
  pub proto: String,
  pub port: u16,
  pub addr: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub family: Option<String>,
  pub scope: PortScope,
  #[serde(default)]
  pub wildcard: bool,
  pub listening: bool,
  pub owner_kind: String,
  pub owner_name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub expected_owner: Option<String>,
  pub status: PortStatus,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub process: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub unit: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub container: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub project: Option<String>,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct ServerPortsSummary {
  pub total: usize,
  pub listening: usize,
  pub ok: usize,
  pub not_listening: usize,
  pub conflict: usize,
  pub unexpected_public: usize,
  pub unmanaged: usize,
}

#[derive(
  Debug,
  Clone,
  Default,
  PartialEq,
  Eq,
  Serialize,
  Deserialize,
  JsonSchema,
)]
pub struct ServerPortsView {
  pub server: String,
  pub collected_at_ms: i64,
  pub summary: ServerPortsSummary,
  pub ports: Vec<ServerPortRow>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct ServerCapacity {
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub region: Option<Region>,
  pub online: bool,
  pub joined: bool,
  pub mem_total_bytes: u64,
  pub mem_current_bytes: u64,
  pub mem_p95_bytes: u64,
  pub mem_limits_sum_bytes: u64,
  pub mem_headroom_bytes: u64,
  pub mem_overcommitted: bool,
  pub disk_total_bytes: u64,
  pub disk_used_bytes: u64,
  pub disk_free_bytes: u64,
  pub disk_headroom_bytes: u64,
  pub service_count: usize,
  pub gateway_count: usize,
  pub sample_hours: usize,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EvacuateServicePlan {
  pub service: String,
  pub stopped: bool,
  pub mem_need_bytes: u64,
  pub mem_estimated: bool,
  pub disk_need_bytes: u64,
  pub disk_unknown: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub target_server: Option<String>,
  pub fits: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub fit_reason: Option<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub manual_data_blockers: Vec<String>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub host_cap_warnings: Vec<String>,
  pub loses_offsite_backup: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup_target: Option<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct EvacuateRouteImpact {
  pub hostname: String,
  pub gateway: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub backup_gateway: Option<String>,
  pub status: String,
  pub reason: String,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct EvacuateBackupImpact {
  pub subject: String,
  pub kind: String,
  pub detail: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EvacuateProjection {
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub projected_mem_pct: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub projected_disk_pct: Option<f64>,
  pub added_mem_bytes: u64,
  pub added_disk_bytes: u64,
  pub over_threshold: bool,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct EvacuatePlan {
  pub server: String,
  pub is_core_server: bool,
  pub feasible: bool,
  pub services: Vec<EvacuateServicePlan>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub route_impacts: Vec<EvacuateRouteImpact>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub backup_impacts: Vec<EvacuateBackupImpact>,
  pub projections: Vec<EvacuateProjection>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct AddWorkloadSimulation {
  pub spec: String,
  pub mem_need_bytes: u64,
  pub disk_need_bytes: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub recommended_server: Option<String>,
  pub fits: bool,
  pub reason: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct PlacementRecommendation {
  pub server: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub region: Option<Region>,
  pub online: bool,
  pub eligible: bool,
  pub score: f64,
  pub mem_headroom_bytes: u64,
  pub disk_headroom_bytes: u64,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub projected_mem_pct: Option<f64>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub projected_disk_pct: Option<f64>,
  pub reason: String,
}

#[derive(
  Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema,
)]
pub struct CapacityView {
  pub days: i64,
  pub safety_threshold_pct: u8,
  pub servers: Vec<ServerCapacity>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub evacuate: Option<EvacuatePlan>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub additions: Vec<AddWorkloadSimulation>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub recommended: Vec<PlacementRecommendation>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
}

/// 解析容量大小字符串（如 `512m`、`1.5g`、`2gib`），返回字节数。
pub fn parse_workload_bytes(raw: &str) -> Result<u64, ApiError> {
  parse_bytes(raw, false)
}

pub(crate) fn parse_bytes(
  raw: &str,
  allow_kib_tib: bool,
) -> Result<u64, ApiError> {
  let input = raw.trim().to_ascii_lowercase();
  let invalid = || {
    ApiError::new(
      ErrorCode::InvalidInput,
      format!("容量大小格式不对：{raw}"),
    )
    .with_hint("例如 512m、1.5g、2048mb")
  };
  let split = input
    .find(|c: char| !c.is_ascii_digit() && c != '.')
    .ok_or_else(invalid)?;
  let (number, unit) = input.split_at(split);
  let scale: f64 = match unit {
    "k" | "kb" | "kib" if allow_kib_tib => (1_u64 << 10) as f64,
    "m" | "mb" | "mib" => (1_u64 << 20) as f64,
    "g" | "gb" | "gib" => (1_u64 << 30) as f64,
    "t" | "tb" | "tib" if allow_kib_tib => (1_u64 << 40) as f64,
    _ => return Err(invalid()),
  };
  if number.is_empty() {
    return Err(invalid());
  }
  let value: f64 = number.parse().map_err(|_| invalid())?;
  if !value.is_finite() || value <= 0.0 {
    return Err(invalid());
  }
  let bytes = (value * scale).round();
  if !bytes.is_finite()
    || bytes <= 0.0
    || bytes > (16_u64 << 40) as f64
  {
    return Err(invalid());
  }
  Ok(bytes as u64)
}

/// 解析 `--add` 负载规格：`512m`（仅内存）或 `512m,2g`（内存,磁盘）。
pub fn parse_workload_spec(
  raw: &str,
) -> Result<(u64, u64), ApiError> {
  let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
  match parts.as_slice() {
    [mem] => Ok((parse_workload_bytes(mem)?, 0)),
    [mem, disk] => {
      Ok((parse_workload_bytes(mem)?, parse_workload_bytes(disk)?))
    }
    _ => Err(
      ApiError::invalid(format!("负载规格格式不对：{raw}"))
        .with_hint("例如 512m 或 512m,2g"),
    ),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn host_unit_normalization_and_protection() {
    assert_eq!(
      normalize_host_unit_name("demo").unwrap(),
      "demo.service"
    );
    assert_eq!(
      normalize_host_unit_name("demo.service").unwrap(),
      "demo.service"
    );
    assert!(normalize_host_unit_name("demo.socket").is_err());
    assert!(normalize_host_unit_name("-bad").is_err());
    assert!(normalize_host_unit_name("../etc").is_err());

    for unit in [
      "sshd.service",
      "ssh.service",
      "docker.service",
      "dockerd.service",
      "containerd.service",
      "tailscaled.service",
      "wharf-agent.service",
      "wharf-core.service",
      "systemd-resolved.service",
      "getty@tty1.service",
    ] {
      assert!(is_protected_host_unit(unit), "{unit} 应受保护");
    }
    for unit in
      ["caddy.service", "myapp.service", "cloudflared.service"]
    {
      assert!(!is_protected_host_unit(unit), "{unit} 不应被误拦");
    }
  }

  #[test]
  fn workload_spec_parses_memory_and_disk() {
    assert_eq!(parse_workload_spec("512m").unwrap(), (512 << 20, 0));
    assert_eq!(
      parse_workload_spec("512m,2g").unwrap(),
      (512 << 20, 2 << 30)
    );
    assert_eq!(
      parse_workload_spec("1.5G, 512MiB").unwrap(),
      (1536 << 20, 512 << 20)
    );
    assert!(parse_workload_spec("0m").is_err());
    assert!(parse_workload_spec("512m,1g,2g").is_err());
    assert!(parse_workload_spec("abc").is_err());
  }
}
