use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MAX_TAIL: u32 = 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessLogsRequest {
  pub gateway: String,
  pub host: Option<String>,
  pub status: Option<Vec<(u16, u16)>>,
  pub path: Option<String>,
  pub method: Option<String>,
  pub since: Option<DateTime<Utc>>,
  pub tail: u32,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub scanners: bool,
  #[serde(default, skip_serializing_if = "std::ops::Not::not")]
  pub ip_summary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccessIpHostCount {
  pub host: String,
  pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AccessIpSummary {
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub protected_reason: Option<String>,
  pub ip: String,
  /// 窗口内命中筛选条件的请求次数。
  pub matched: usize,
  /// 窗口内该 IP 的总请求次数（未知时为 0）。
  #[serde(default)]
  pub total: usize,
  /// 该 IP 命中的域名及次数（按次数降序）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub hosts: Vec<AccessIpHostCount>,
  /// 代表性请求路径（不含 query，最多 5 条）。
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub sample_paths: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct AccessLogEntry {
  pub ts: DateTime<Utc>,
  pub host: String,
  pub method: String,
  pub path: String,
  pub query: String,
  pub status: u16,
  pub duration_ms: f64,
  pub size: u64,
  pub client_ip: String,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScannerStats {
  pub blocked: usize,
  pub top_ips: Vec<ScannerIp>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ScannerIp {
  pub ip: String,
  pub count: usize,
}

#[derive(Debug, Default, Serialize, Deserialize, JsonSchema)]
pub struct AccessLogsResult {
  pub entries: Vec<AccessLogEntry>,
  pub scanned_lines: usize,
  pub scanned_files: usize,
  pub matched: usize,
  pub truncated: bool,
  pub skipped: usize,
  pub missing: bool,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub warnings: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub scanner_stats: Option<ScannerStats>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub top_ips: Vec<AccessIpSummary>,
}
