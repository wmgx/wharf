//! 闲置云 IP、未引用密钥、无主数据和旧镜像的纯判定逻辑。

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use wharf_api_types::{
  agent::CleanupKind,
  cloud::CloudInventory,
  host_ops::ServerImagesView,
  view::{DataCleanupView, SecretView},
  waste::{WasteCategory, WasteGap, WasteItem, WasteSourceError},
};

use super::{
  protect::{ProtectedCloudIps, ProtectedImages},
  telemetry::{DAY_MS, fmt_bytes, parse_docker_time},
};

pub(super) enum CloudIpFetch {
  Inventory(CloudInventory),
  InsufficientPermission(String),
  Failed {
    message: String,
    hint: Option<String>,
  },
}

pub(super) fn evaluate_cloud_ips(
  results: Vec<(String, String, CloudIpFetch)>,
  protected: &ProtectedCloudIps,
) -> (Vec<WasteItem>, Vec<WasteGap>, Vec<WasteSourceError>) {
  let mut items = Vec::new();
  let mut gaps = Vec::new();
  let mut errors = Vec::new();

  for (account, kind, outcome) in results {
    match outcome {
      CloudIpFetch::Inventory(inv) => {
        for addr in inv.addresses {
          if addr.status != "RESERVED"
            || protected.is_protected(&addr)
          {
            continue;
          }
          items.push(WasteItem {
            id: format!(
              "cloud_ip/{account}/{}/{}",
              addr.region, addr.name
            ),
            category: WasteCategory::CloudIp,
            subject: format!(
              "cloud_ip/{account}/{}/{}",
              addr.region, addr.name
            ),
            name: format!("{} ({})", addr.ip, addr.name),
            server: None,
            service: None,
            observed_days: None,
            reclaimable_bytes: None,
            reclaimable_memory_bytes: None,
            reclaimable_summary: Some("1 个静态公网 IP".into()),
            evidence: format!(
              "云账号 {account}（项目 {}，区域 {}，等级 {}）中的静态外部地址 {} 当前状态为 RESERVED，未绑定任何实例且未被服务器、DNS 或换绑保留记录引用",
              inv.project, addr.region, addr.tier, addr.ip
            ),
            command: format!("wharf server cloud list {account}"),
            caveat: Some(
              "Wharf 不自动释放云端静态 IP 且不估算费用；可用 wharf server cloud rotate-ip 复用，或在云控制台确认释放"
                .into(),
            ),
          });
        }
      }
      CloudIpFetch::InsufficientPermission(reason) => {
        gaps.push(WasteGap {
          category: WasteCategory::CloudIp,
          subject: format!("account/{account}"),
          server: None,
          service: None,
          observed_days: None,
          reason: format!(
            "云账号 {account}（{kind}）{reason}，数据不足，不判为闲置"
          ),
        });
      }
      CloudIpFetch::Failed { message, hint } => {
        errors.push(WasteSourceError {
          category: WasteCategory::CloudIp,
          source: format!("account/{account}"),
          message,
          hint,
        });
      }
    }
  }

  (items, gaps, errors)
}

pub(super) fn evaluate_secrets(
  views: &[SecretView],
  now: i64,
) -> Vec<WasteItem> {
  let mut items = Vec::new();
  for row in views {
    if row.managed
      || row.system.is_some()
      || !row.used_by.is_empty()
      || !row.other_refs.is_empty()
    {
      continue;
    }
    let age_days = ((now - row.updated_at.timestamp_millis()).max(0)
      / DAY_MS) as u32;
    items.push(WasteItem {
      id: format!("secret/{}", row.name),
      category: WasteCategory::Secret,
      subject: format!("secret/{}", row.name),
      name: row.name.clone(),
      server: None,
      service: None,
      observed_days: Some(age_days),
      reclaimable_bytes: None,
      reclaimable_memory_bytes: None,
      reclaimable_summary: Some("1 个未引用密钥".into()),
      evidence: format!(
        "未被任何服务、定时任务、网关、部署钩子、镜像仓库或公共服务引用（最近更新于 {}，距今 {age_days} 天；复用 secret unused）",
        row.updated_at.format("%Y-%m-%d"),
      ),
      command: format!("wharf secret rm {} --dry-run", row.name),
      caveat: Some(
        "以上为预览命令；去掉 --dry-run 执行后立即删除，无二次确认"
          .into(),
      ),
    });
  }
  items
}

/// 无主数据的盘点结果，末项是已计入的 `(服务器, 镜像 ID)`，供旧镜像去重。
type DataOutcome = (
  Vec<WasteItem>,
  Vec<WasteGap>,
  Vec<WasteSourceError>,
  BTreeSet<(String, String)>,
);

pub(super) fn evaluate_data(
  view: &DataCleanupView,
  now: i64,
) -> DataOutcome {
  let mut items = Vec::new();
  let mut gaps = Vec::new();
  let mut errors = Vec::new();
  let mut orphan_images = BTreeSet::new();

  for skipped in &view.skipped_servers {
    match skipped.reason.as_str() {
      "offline" => gaps.push(WasteGap {
        category: WasteCategory::Data,
        subject: format!("server/{}", skipped.server),
        server: Some(skipped.server.clone()),
        service: None,
        observed_days: None,
        reason: format!(
          "服务器 {} 的 agent 离线，无法扫描无主数据，数据不足，不判为闲置",
          skipped.server
        ),
      }),
      "old_agent" => gaps.push(WasteGap {
        category: WasteCategory::Data,
        subject: format!("server/{}", skipped.server),
        server: Some(skipped.server.clone()),
        service: None,
        observed_days: None,
        reason: format!(
          "服务器 {} 的 agent 版本过旧，不支持无主数据扫描，数据不足，不判为闲置",
          skipped.server
        ),
      }),
      _ => errors.push(WasteSourceError {
        category: WasteCategory::Data,
        source: format!("server/{}", skipped.server),
        message: format!(
          "服务器 {} 无主数据扫描失败：{}",
          skipped.server,
          skipped.hint.as_deref().unwrap_or(&skipped.reason)
        ),
        hint: skipped.hint.clone(),
      }),
    }
  }

  for item in &view.items {
    if item.blocked || item.server_status.is_some() {
      continue;
    }
    if item.kind == CleanupKind::OrphanImage {
      orphan_images
        .insert((item.server.clone(), item.target.clone()));
    }
    let observed_days = item.created_at.map(|at| {
      ((now - at.timestamp_millis()).max(0) / DAY_MS) as u32
    });
    let size_text = item.size_bytes.map(|b| {
      if item.size_estimated {
        format!("约 {} 磁盘", fmt_bytes(b))
      } else {
        format!("{} 磁盘", fmt_bytes(b))
      }
    });
    let mut parts = vec![format!(
      "{}（服务器 {}，复用 data cleanup）",
      item.source, item.server
    )];
    if item.expired {
      parts.push("已过保留期".into());
    }
    if let Some(days) = observed_days {
      parts.push(format!("产生距今 {days} 天"));
    }
    if let Some(size) = &size_text {
      parts.push(format!("占用 {size}"));
    }
    if let Some(detail) = &item.detail {
      parts.push(detail.clone());
    }
    let caveat = if item.unlabeled {
      "首次执行仅返回确认码，追加 --confirm 才删除；无 compose 标签的悬空卷，批量清理默认跳过，删前请核对归属"
    } else {
      "首次执行仅返回确认码，追加 --confirm 才删除"
    };
    items.push(WasteItem {
      id: format!("data/{}", item.id),
      category: WasteCategory::Data,
      subject: format!("data/{}/{}", item.server, item.display),
      name: item.display.clone(),
      server: Some(item.server.clone()),
      service: item.service.clone(),
      observed_days,
      reclaimable_bytes: item.size_bytes,
      reclaimable_memory_bytes: None,
      reclaimable_summary: size_text,
      evidence: parts.join("，"),
      command: format!("wharf data cleanup --id {} --apply", item.id),
      caveat: Some(caveat.into()),
    });
  }

  (items, gaps, errors, orphan_images)
}

pub(super) enum ImageFetch {
  Ready(ServerImagesView),
  Offline,
  Failed {
    message: String,
    hint: Option<String>,
  },
}

pub(super) fn evaluate_images(
  results: Vec<(String, ImageFetch)>,
  days: u32,
  now: DateTime<Utc>,
  covered_orphan_images: &BTreeSet<(String, String)>,
  protected: &ProtectedImages,
) -> (Vec<WasteItem>, Vec<WasteGap>, Vec<WasteSourceError>) {
  let mut items = Vec::new();
  let mut gaps = Vec::new();
  let mut errors = Vec::new();

  for (server, outcome) in results {
    match outcome {
      ImageFetch::Offline => {
        gaps.push(WasteGap {
          category: WasteCategory::Image,
          subject: format!("server/{server}"),
          server: Some(server.clone()),
          service: None,
          observed_days: None,
          reason: format!(
            "服务器 {server} 的 agent 离线，无法盘点旧镜像，数据不足，不判为闲置"
          ),
        });
      }
      ImageFetch::Failed { message, hint } => {
        errors.push(WasteSourceError {
          category: WasteCategory::Image,
          source: format!("server/{server}"),
          message,
          hint,
        });
      }
      ImageFetch::Ready(view) => {
        let mut missing_time_count = 0usize;
        for row in view.rows {
          if row.in_use
            || row.protected_reason.is_some()
            || covered_orphan_images
              .contains(&(server.clone(), row.id.clone()))
            || protected.is_protected(&server, &row.id, &row.tags)
          {
            continue;
          }
          let Some(created) =
            row.created_at.as_deref().and_then(parse_docker_time)
          else {
            missing_time_count += 1;
            continue;
          };
          let age_days =
            (now - created).num_days().clamp(0, i64::from(u32::MAX))
              as u32;
          if age_days < days {
            continue;
          }
          let label = if row.tags.is_empty() {
            row.short_id.clone()
          } else {
            row.tags.join(", ")
          };
          items.push(WasteItem {
            id: format!("image/{server}/{}", row.short_id),
            category: WasteCategory::Image,
            subject: format!("server/{server}/image/{}", row.short_id),
            name: label,
            server: Some(server.clone()),
            service: None,
            observed_days: Some(age_days),
            reclaimable_bytes: Some(row.size),
            reclaimable_memory_bytes: None,
            reclaimable_summary: Some(format!(
              "{} 磁盘（表观）",
              fmt_bytes(row.size)
            )),
            evidence: format!(
              "服务器 {server} 上未在用的旧镜像，创建于 {age_days} 天前（超过阈值 {days} 天），表观体积 {}（复用 server image ls --unused）",
              fmt_bytes(row.size)
            ),
            command: format!(
              "wharf server prune {server} --dry-run --only images --keep-days {days}"
            ),
            caveat: Some(format!(
              "多镜像共享层只释放一次；如需精准单删可运行 wharf server image rm {server} {}（执行后立即删除，无二次确认）",
              row.short_id
            )),
          });
        }
        if missing_time_count > 0 {
          gaps.push(WasteGap {
            category: WasteCategory::Image,
            subject: format!("server/{server}"),
            server: Some(server.clone()),
            service: None,
            observed_days: None,
            reason: format!(
              "服务器 {server} 有 {missing_time_count} 个未用镜像缺少创建时间，无法判断是否超过 {days} 天，数据不足，不判为闲置"
            ),
          });
        }
      }
    }
  }

  (items, gaps, errors)
}
