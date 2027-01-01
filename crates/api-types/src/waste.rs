//! 只读闲置与可清理资源盘点视图（`wharf waste` / `GET /api/waste`）。

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// 盘点分类。
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  PartialOrd,
  Ord,
  Hash,
  Serialize,
  Deserialize,
  JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WasteCategory {
  /// 长期零流量的公网域名。
  Domain,
  /// 长时间低占用或内存上限过大的服务。
  Service,
  /// 未绑定实例的闲置云静态公网 IP。
  CloudIp,
  /// 未被引用的密钥。
  Secret,
  /// 无主数据与孤立资源。
  Data,
  /// 未在用的旧镜像。
  Image,
}

impl WasteCategory {
  pub const ALL: [Self; 6] = [
    Self::Domain,
    Self::Service,
    Self::CloudIp,
    Self::Secret,
    Self::Data,
    Self::Image,
  ];

  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Domain => "domain",
      Self::Service => "service",
      Self::CloudIp => "cloud_ip",
      Self::Secret => "secret",
      Self::Data => "data",
      Self::Image => "image",
    }
  }

  pub const fn label(self) -> &'static str {
    match self {
      Self::Domain => "零流量域名",
      Self::Service => "低占用服务",
      Self::CloudIp => "闲置云 IP",
      Self::Secret => "未引用密钥",
      Self::Data => "无主数据",
      Self::Image => "旧镜像",
    }
  }

  /// 是否需要全局视野（不限服务的令牌）。
  pub const fn is_global_only(self) -> bool {
    matches!(self, Self::CloudIp | Self::Secret | Self::Image)
  }

  pub fn parse(raw: &str) -> Result<Self, crate::ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "domain" => Ok(Self::Domain),
      "service" => Ok(Self::Service),
      "cloud_ip" | "cloud-ip" => Ok(Self::CloudIp),
      "secret" => Ok(Self::Secret),
      "data" => Ok(Self::Data),
      "image" => Ok(Self::Image),
      other => Err(
        crate::ApiError::invalid(format!("未知盘点分类：{other}"))
          .with_hint(
            "可选分类：domain、service、cloud_ip、secret、data、image",
          ),
      ),
    }
  }
}

/// 确认可清理或长期闲置的单项记录（不自动清理，也不估算金额）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct WasteItem {
  /// 稳定标识，例如 `domain/old.example.test`。
  pub id: String,
  pub category: WasteCategory,
  /// 对象规范地址，例如 `route/old.example.test`、`service/app`、`secret/KEY`。
  pub subject: String,
  /// 展示名称。
  pub name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  /// 实际观察时长（天）；实时云端状态等无历史时长时省略。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub observed_days: Option<u32>,
  /// 预计可释放磁盘字节（用于无主数据和旧镜像）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reclaimable_bytes: Option<u64>,
  /// 预计可释放或下调的内存字节（用于低占用服务或过大的内存上限）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reclaimable_memory_bytes: Option<u64>,
  /// 人可读的可释放量摘要（有则给，不估算金额）。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub reclaimable_summary: Option<String>,
  /// 判定依据与观测数据摘要。
  pub evidence: String,
  /// 对应的现有处理命令（只读提示，不自动执行）。
  pub command: String,
  /// 额外提醒，例如无法自动剥离健康探测或爬虫流量的说明。
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub caveat: Option<String>,
}

/// 因监控不足 7 天、agent 离线、云权限不足或缺少统计入口而无法判定的项。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct WasteGap {
  pub category: WasteCategory,
  pub subject: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub server: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub service: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub observed_days: Option<u32>,
  pub reason: String,
}

/// 单个数据源查询失败或超时的记录（不影响其余结果）。
#[derive(
  Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
pub struct WasteSourceError {
  pub category: WasteCategory,
  pub source: String,
  pub message: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub hint: Option<String>,
}

/// 盘点汇总计数（不含金额估算）。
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
pub struct WasteSummary {
  pub idle_count: usize,
  pub insufficient_count: usize,
  pub source_error_count: usize,
  pub reclaimable_disk_bytes: u64,
  pub reclaimable_memory_bytes: u64,
  #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
  pub by_category: BTreeMap<WasteCategory, usize>,
}

/// 只读盘点报告（`GET /api/waste`）。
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
pub struct WasteReport {
  /// 请求观察窗口天数（默认 30）。
  pub days: u32,
  /// 监控类判定要求的最低观察天数（固定 7 天）。
  pub min_observe_days: u32,
  #[serde(default)]
  pub categories: Vec<WasteCategory>,
  pub summary: WasteSummary,
  #[serde(default)]
  pub items: Vec<WasteItem>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub insufficient: Vec<WasteGap>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub source_errors: Vec<WasteSourceError>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub notes: Vec<String>,
}

impl WasteReport {
  /// 根据当前 `items`、`insufficient` 和 `source_errors` 重新计算 `summary`。
  pub fn recompute_summary(&mut self) {
    let mut by_category = BTreeMap::new();
    let mut reclaimable_disk_bytes = 0u64;
    let mut reclaimable_memory_bytes = 0u64;
    for item in &self.items {
      *by_category.entry(item.category).or_insert(0) += 1;
      if let Some(bytes) = item.reclaimable_bytes {
        reclaimable_disk_bytes =
          reclaimable_disk_bytes.saturating_add(bytes);
      }
      if let Some(bytes) = item.reclaimable_memory_bytes {
        reclaimable_memory_bytes =
          reclaimable_memory_bytes.saturating_add(bytes);
      }
    }
    self.summary = WasteSummary {
      idle_count: self.items.len(),
      insufficient_count: self.insufficient.len(),
      source_error_count: self.source_errors.len(),
      reclaimable_disk_bytes,
      reclaimable_memory_bytes,
      by_category,
    };
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_categories_and_recomputes_summary() {
    assert_eq!(
      WasteCategory::parse("cloud-ip").unwrap(),
      WasteCategory::CloudIp
    );
    assert_eq!(
      WasteCategory::parse("domain").unwrap(),
      WasteCategory::Domain
    );
    assert!(WasteCategory::parse("unknown").is_err());

    let mut report = WasteReport {
      days: 30,
      min_observe_days: 7,
      categories: WasteCategory::ALL.to_vec(),
      items: vec![WasteItem {
        id: "image/s1/abc".into(),
        category: WasteCategory::Image,
        subject: "server/s1/image/abc".into(),
        name: "old:1".into(),
        server: Some("s1".into()),
        service: None,
        observed_days: Some(45),
        reclaimable_bytes: Some(1024),
        reclaimable_memory_bytes: None,
        reclaimable_summary: Some("1.0 KiB 磁盘".into()),
        evidence: "未使用 45 天".into(),
        command: "wharf server image rm s1 abc".into(),
        caveat: None,
      }],
      ..Default::default()
    };
    report.recompute_summary();
    assert_eq!(report.summary.idle_count, 1);
    assert_eq!(report.summary.reclaimable_disk_bytes, 1024);
    assert_eq!(
      report.summary.by_category.get(&WasteCategory::Image),
      Some(&1)
    );
    let encoded = serde_json::to_string(&report).unwrap();
    let decoded: WasteReport =
      serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, report);
  }
}
