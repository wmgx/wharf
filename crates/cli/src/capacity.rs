//! 集群容量余量、整机疏散沙盘推演与新增负载模拟（`wharf inspect capacity` / `wharf capacity`）。

use clap::Args;
use wharf_api_types::{
  host_ops::{CapacityView, parse_workload_spec},
  spec::Region,
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
  files::format_size,
};

#[derive(Args)]
pub struct CapacityArgs {
  /// 模拟整机疏散的目标服务器（只读推演，不修改任何状态）。
  #[arg(long)]
  pub evacuate: Option<String>,
  /// 模拟新增负载，例如 `512m` 或 `512m,2g`（内存,磁盘），可重复。
  #[arg(long)]
  pub add: Vec<String>,
  /// 历史采样窗口天数（1 到 14，默认 7）。
  #[arg(long, value_parser = clap::value_parser!(i64).range(1..=14))]
  pub days: Option<i64>,
}

fn size(bytes: u64) -> String {
  format_size(bytes, &[" B", " KiB", " MiB", " GiB", " TiB"])
}

fn region_label(region: Option<Region>) -> &'static str {
  match region {
    Some(Region::Cn) => "cn",
    Some(Region::Overseas) => "overseas",
    None => "-",
  }
}

fn pct(v: Option<f64>) -> String {
  v.map_or_else(|| "-".into(), |x| format!("{x:.1}%"))
}

fn print_capacity(view: &CapacityView) {
  println!(
    "集群容量余量（近 {} 天 P95，安全水位 {}%）",
    view.days, view.safety_threshold_pct
  );
  if view.servers.is_empty() {
    println!("暂无服务器");
  } else {
    println!(
      "{:<16}{:<10}{:<8}{:>10}{:>10}{:>10}{:>10}{:>6}",
      "服务器",
      "地域",
      "状态",
      "P95内存",
      "安全内存",
      "磁盘已用",
      "安全磁盘",
      "服务"
    );
    for s in &view.servers {
      let state = if !s.joined {
        "未加入"
      } else if s.online {
        "在线"
      } else {
        "离线"
      };
      println!(
        "{:<16}{:<10}{:<8}{:>10}{:>10}{:>10}{:>10}{:>6}",
        s.server,
        region_label(s.region),
        state,
        size(s.mem_p95_bytes),
        size(s.mem_headroom_bytes),
        size(s.disk_used_bytes),
        size(s.disk_headroom_bytes),
        s.service_count,
      );
      for w in &s.warnings {
        println!("  [提示] {}: {w}", s.server);
      }
    }
  }

  if let Some(evac) = &view.evacuate {
    println!(
      "\n整机疏散推演：{}（{}）",
      evac.server,
      if evac.feasible {
        "可直接疏散"
      } else {
        "存在阻断项"
      }
    );
    for w in &evac.warnings {
      println!("  [警告] {w}");
    }
    if evac.services.is_empty() {
      println!("  该机器上无托管服务");
    } else {
      for svc in &evac.services {
        let target =
          svc.target_server.as_deref().unwrap_or("无候选机");
        let fit = if svc.fits { "可承接" } else { "不足" };
        println!(
          "  服务 {} -> {}（{fit}，内存 {}，磁盘 {}）",
          svc.service,
          target,
          size(svc.mem_need_bytes),
          size(svc.disk_need_bytes)
        );
        if let Some(reason) = &svc.fit_reason {
          println!("    原因：{reason}");
        }
        for blocker in &svc.manual_data_blockers {
          println!("    [数据阻断] {blocker}");
        }
        for warn in &svc.host_cap_warnings {
          println!("    [能力提示] {warn}");
        }
      }
    }
    if !evac.route_impacts.is_empty() {
      println!("  路由影响：");
      for r in &evac.route_impacts {
        println!(
          "    {}（网关 {}）[{}] {}",
          r.hostname, r.gateway, r.status, r.reason
        );
      }
    }
    if !evac.backup_impacts.is_empty() {
      println!("  备份目标影响：");
      for b in &evac.backup_impacts {
        println!("    {}（{}）：{}", b.subject, b.kind, b.detail);
      }
    }
    if !evac.projections.is_empty() {
      println!("  疏散后目标机水位预测：");
      for p in &evac.projections {
        println!(
          "    {}  内存 {} (+{})  磁盘 {} (+{}){}",
          p.server,
          pct(p.projected_mem_pct),
          size(p.added_mem_bytes),
          pct(p.projected_disk_pct),
          size(p.added_disk_bytes),
          if p.over_threshold {
            "  [超阈值]"
          } else {
            ""
          }
        );
      }
    }
  }

  if !view.additions.is_empty() {
    println!("\n新增负载模拟：");
    for item in &view.additions {
      let target =
        item.recommended_server.as_deref().unwrap_or("无合适机器");
      let fit = if item.fits {
        "安全水位内"
      } else {
        "超水位/放不下"
      };
      println!(
        "  {} -> {}（{fit}）：{}",
        item.spec, target, item.reason
      );
    }
  }

  for w in &view.warnings {
    println!("\n[提示] {w}");
  }
}

pub async fn run(
  c: &Client,
  args: CapacityArgs,
  j: bool,
) -> CliResult<()> {
  let mut params = Vec::new();
  if let Some(days) = args.days {
    params.push(format!("days={days}"));
  }
  if let Some(evac) = args.evacuate.as_deref() {
    params.push(format!("evacuate={}", seg(evac)));
  }
  for spec in &args.add {
    parse_workload_spec(spec)?;
    params.push(format!("add={}", seg(spec)));
  }
  let path = if params.is_empty() {
    "/api/capacity".to_string()
  } else {
    format!("/api/capacity?{}", params.join("&"))
  };
  let view: CapacityView = c.get(&path).await?;
  out(j, &view, print_capacity);
  Ok(())
}
