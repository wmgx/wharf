//! 整机疏散沙盘推演（纯只读计算，不修改任何状态）。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  ApiError,
  host_ops::{
    EvacuateBackupImpact, EvacuatePlan, EvacuateProjection,
    EvacuateRouteImpact, EvacuateServicePlan, ServerCapacity,
  },
  spec::Source,
  view::DataKind,
};

use super::{
  CapacityHistory, SAFETY_THRESHOLD_PCT, pct, percentile_p95,
};
use crate::{
  snapshot::{self, Snapshot},
  world::server_not_found,
};

struct PendingService {
  name: String,
  stopped: bool,
  mem_need: u64,
  mem_estimated: bool,
  disk_need: u64,
  disk_unknown: bool,
  manual_data_blockers: Vec<String>,
  needs_host_docker: bool,
  backup_target: Option<String>,
}

struct BestCandidate {
  server: String,
  fits_safe: bool,
  keeps_offsite: bool,
  same_region: bool,
  after_mem: u64,
}

impl BestCandidate {
  fn rank(&self) -> (bool, bool, bool, u64) {
    (
      self.fits_safe,
      self.keeps_offsite,
      self.same_region,
      self.after_mem,
    )
  }
}

pub(super) fn simulate_evacuation(
  snap: &Snapshot,
  servers: &[ServerCapacity],
  online: &BTreeSet<String>,
  hist: &CapacityHistory,
  evac_server: &str,
) -> Result<EvacuatePlan, ApiError> {
  if !snap.world.servers.contains_key(evac_server) {
    return Err(server_not_found(evac_server));
  }
  let is_core_server =
    crate::join::core_server_of(snap).as_deref() == Some(evac_server);
  let evac_region = snap
    .world
    .servers
    .get(evac_server)
    .and_then(|s| s.settings.region);
  let mut warnings = Vec::new();
  if is_core_server {
    warnings.push(format!(
      "控制面正运行在 {evac_server} 上，整机下线前需先执行 wharf ops core move"
    ));
  }

  let mut cap_state: BTreeMap<String, (ServerCapacity, u64, u64)> =
    servers
      .iter()
      .filter(|s| s.server != evac_server && s.joined && s.online)
      .map(|s| (s.server.clone(), (s.clone(), 0u64, 0u64)))
      .collect();

  // 汇总被疏散机上的服务并按内存需求降序装箱。
  let evac_report =
    snap.agent(evac_server).and_then(|a| a.report.as_ref());
  let evac_metrics = evac_report.and_then(|r| r.metrics.as_deref());
  let mut pending_services = Vec::new();
  for (name, row) in &snap.world.services {
    if snapshot::service_runtime_server(snap, name)
      != Some(evac_server)
    {
      continue;
    }
    let shist = hist.services.get(name);
    let (mem_need, mem_estimated) = if row.spec.stopped {
      (0, false)
    } else if let Some(p95) =
      shist.and_then(|h| percentile_p95(&h.mem_values))
    {
      let cur = evac_metrics
        .and_then(|m| m.projects.get(name))
        .map_or(0, |p| p.mem);
      (p95.max(cur), false)
    } else if let Some(cur) = evac_metrics
      .and_then(|m| m.projects.get(name))
      .map(|p| p.mem)
    {
      (cur, true)
    } else if let Some(lim) =
      crate::rules::resources::service_limit(&row.spec)
    {
      (lim, true)
    } else {
      (0, true)
    };
    let (disk_need, disk_unknown) =
      match shist.and_then(|h| h.disk_bytes) {
        Some(bytes) => (bytes, false),
        None => (0, true),
      };

    let mut manual_data_blockers = Vec::new();
    for m in crate::data::mounts(name, &row.spec) {
      if crate::data::is_readonly_system_mount(&m) {
        continue;
      }
      match m.kind {
        DataKind::ExternalDir => manual_data_blockers
          .push(format!("外部目录：{} -> {}", m.source, m.target)),
        DataKind::NamedVolume => manual_data_blockers
          .push(format!("命名/匿名卷：{} -> {}", m.source, m.target)),
        DataKind::Shared => manual_data_blockers
          .push(format!("共享卷：{} -> {}", m.source, m.target)),
        DataKind::Managed => {}
      }
    }
    for consumer in crate::shared_volumes::consumers_on(
      &snap.world,
      name,
      evac_server,
    ) {
      manual_data_blockers
        .push(format!("托管卷正被同机服务 {consumer} 共享引用"));
    }

    let needs_host_docker = match &row.spec.source {
      Source::Compose {
        content: Some(content),
        ..
      } => !crate::host_access::compose_host_reasons(name, content)
        .is_empty(),
      _ => !row.spec.cap_add.is_empty(),
    };
    let backup_target =
      row.spec.backup.as_ref().map(|b| b.to.clone());
    pending_services.push(PendingService {
      name: name.clone(),
      stopped: row.spec.stopped,
      mem_need,
      mem_estimated,
      disk_need,
      disk_unknown,
      manual_data_blockers,
      needs_host_docker,
      backup_target,
    });
  }
  pending_services.sort_by(|a, b| {
    b.mem_need
      .cmp(&a.mem_need)
      .then_with(|| a.name.cmp(&b.name))
  });

  let mut service_plans = Vec::new();
  let mut all_feasible = !is_core_server;
  for svc in pending_services {
    let mut best: Option<BestCandidate> = None;
    for (cand, (cap, added_m, added_d)) in &cap_state {
      let rem_m = cap.mem_headroom_bytes.saturating_sub(*added_m);
      let rem_d = cap.disk_headroom_bytes.saturating_sub(*added_d);
      let fits_safe = cap.mem_total_bytes > 0
        && cap.disk_total_bytes > 0
        && svc.mem_need <= rem_m
        && svc.disk_need <= rem_d;
      let keeps_offsite =
        svc.backup_target.as_deref() != Some(cand.as_str());
      let same_region =
        evac_region.is_some() && cap.region == evac_region;
      let after_mem = rem_m.saturating_sub(svc.mem_need);
      let candidate = BestCandidate {
        server: cand.clone(),
        fits_safe,
        keeps_offsite,
        same_region,
        after_mem,
      };
      let better =
        best.as_ref().is_none_or(|b| candidate.rank() > b.rank());
      if better {
        best = Some(candidate);
      }
    }

    let (
      target_server,
      fits,
      loses_offsite,
      fit_reason,
      host_cap_warnings,
    ) = if let Some(choice) = best {
      if let Some((_, added_m, added_d)) =
        cap_state.get_mut(&choice.server)
      {
        *added_m = added_m.saturating_add(svc.mem_need);
        *added_d = added_d.saturating_add(svc.disk_need);
      }
      let mut cap_warn = Vec::new();
      if svc.needs_host_docker
        && snap
          .world
          .servers
          .get(&choice.server)
          .is_some_and(|s| !s.settings.host_docker)
      {
        cap_warn.push(format!(
          "目标机 {} 未开启 host_docker（特权/宿主机挂载能力）",
          choice.server
        ));
      }
      let reason = if !choice.fits_safe {
        Some(format!(
          "迁入 {} 将超过 {SAFETY_THRESHOLD_PCT}% 内存或磁盘安全水位",
          choice.server
        ))
      } else if !choice.keeps_offsite {
        Some(format!(
          "目标机 {} 与当前备份机相同，将失去异地备份",
          choice.server
        ))
      } else {
        None
      };
      (
        Some(choice.server),
        choice.fits_safe,
        !choice.keeps_offsite,
        reason,
        cap_warn,
      )
    } else {
      (
        None,
        false,
        false,
        Some("没有其余在线候选服务器可承接".into()),
        Vec::new(),
      )
    };

    if !fits || !svc.manual_data_blockers.is_empty() {
      all_feasible = false;
    }
    service_plans.push(EvacuateServicePlan {
      service: svc.name,
      stopped: svc.stopped,
      mem_need_bytes: svc.mem_need,
      mem_estimated: svc.mem_estimated,
      disk_need_bytes: svc.disk_need,
      disk_unknown: svc.disk_unknown,
      target_server,
      fits,
      fit_reason,
      manual_data_blockers: svc.manual_data_blockers,
      host_cap_warnings,
      loses_offsite_backup: loses_offsite,
      backup_target: svc.backup_target,
    });
  }

  // 路由与网关中断分析。
  let evac_gateways: BTreeSet<&str> = snap
    .world
    .gateways
    .iter()
    .filter(|(_, g)| g.spec.server == evac_server)
    .map(|(name, _)| name.as_str())
    .collect();
  let mut route_impacts = Vec::new();
  for (host, rrow) in &snap.world.routes {
    let Some(gw) = snap.world.route_gateway(&rrow.spec) else {
      continue;
    };
    if !evac_gateways.contains(gw) {
      continue;
    }
    let backup_gw = rrow.spec.backup_gateway.clone();
    let (status, reason) = match backup_gw.as_deref() {
      Some(bg) => match snap.world.gateways.get(bg) {
        Some(grow) if grow.spec.server == evac_server => (
          "downtime_risk".into(),
          format!("备用网关 {bg} 也在同一台服务器 {evac_server} 上"),
        ),
        Some(grow) if online.contains(&grow.spec.server) => (
          "failover_ready".into(),
          format!(
            "可切换到在线备用网关 {bg}（{}）",
            grow.spec.server
          ),
        ),
        Some(grow) => (
          "downtime_risk".into(),
          format!("备用网关 {bg} 所在机器 {} 离线", grow.spec.server),
        ),
        None => {
          ("downtime_risk".into(), format!("备用网关 {bg} 不存在"))
        }
      },
      None => (
        "downtime_risk".into(),
        "未配置 backup_gateway，停机即中断公网访问".into(),
      ),
    };
    if status == "downtime_risk" {
      all_feasible = false;
    }
    route_impacts.push(EvacuateRouteImpact {
      hostname: host.clone(),
      gateway: gw.to_string(),
      backup_gateway: backup_gw,
      status,
      reason,
    });
  }

  // 外部服务与控制面备份目标受影响检查。
  let mut backup_impacts = Vec::new();
  for (name, row) in &snap.world.services {
    if row
      .spec
      .backup
      .as_ref()
      .is_some_and(|b| b.to == evac_server)
    {
      backup_impacts.push(EvacuateBackupImpact {
        subject: name.clone(),
        kind: "service_backup".into(),
        detail: format!(
          "服务 {name} 的异地备份仓库在 {evac_server} 上"
        ),
      });
    }
  }
  if hist.core_backup_to.as_deref() == Some(evac_server) {
    backup_impacts.push(EvacuateBackupImpact {
      subject: "wharf-core".into(),
      kind: "core_backup".into(),
      detail: format!("控制面自身备份目标在 {evac_server} 上"),
    });
  }

  let projections: Vec<EvacuateProjection> = cap_state
    .into_iter()
    .map(|(server, (cap, added_m, added_d))| {
      let mem_base = cap.mem_p95_bytes.max(cap.mem_current_bytes);
      let proj_m =
        pct(mem_base.saturating_add(added_m), cap.mem_total_bytes);
      let proj_d = pct(
        cap.disk_used_bytes.saturating_add(added_d),
        cap.disk_total_bytes,
      );
      let over = proj_m
        .is_some_and(|p| p > f64::from(SAFETY_THRESHOLD_PCT))
        || proj_d
          .is_some_and(|p| p > f64::from(SAFETY_THRESHOLD_PCT));
      EvacuateProjection {
        server,
        projected_mem_pct: proj_m,
        projected_disk_pct: proj_d,
        added_mem_bytes: added_m,
        added_disk_bytes: added_d,
        over_threshold: over,
      }
    })
    .collect();

  Ok(EvacuatePlan {
    server: evac_server.to_string(),
    is_core_server,
    feasible: all_feasible,
    services: service_plans,
    route_impacts,
    backup_impacts,
    projections,
    warnings,
  })
}
