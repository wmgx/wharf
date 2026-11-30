//! `apply` 跨机无依赖步骤并发调度（同阶段、不同机器、无服务依赖时并发，上限 8 台）。

use std::collections::BTreeSet;

use wharf_api_types::spec::WaitCondition;

use crate::{
  planner::{Step, StepPlan},
  world::World,
};

/// 单批最多同时下发到的服务器数。
pub(super) const MAX_CONCURRENT_SERVERS: usize = 8;

/// 返回适合跨机并发的单机步骤对应的目标服务器；跨机/全局/屏障类步骤返回 `None`。
pub(super) fn parallel_server(
  step: &Step,
  world: &World,
) -> Option<String> {
  match step {
    Step::EnsureDirs { server, .. }
    | Step::DockerProxy { server }
    | Step::Baseline { server }
    | Step::Egress { server }
    | Step::TailscaleUp { server, .. }
    | Step::ServiceLimitsUpdate { server, .. }
    | Step::ServiceDown { server, .. }
    | Step::GatewayDown { server, .. }
    | Step::LinkUp { server, .. }
    | Step::LinkDown { server, .. }
    | Step::Prune { server, .. } => Some(server.clone()),
    Step::ServiceUp { service, .. }
    | Step::ServiceStop { service }
    | Step::ServiceStart { service, .. }
    | Step::ServiceRestart { service, .. } => world
      .services
      .get(service)
      .map(|row| row.spec.server.clone()),
    Step::GatewaySync { gateway, .. } => world
      .gateways
      .get(gateway)
      .map(|row| row.spec.server.clone()),
    _ => None,
  }
}

fn step_service(step: &Step) -> Option<&str> {
  match step {
    Step::ServiceUp { service, .. }
    | Step::ServiceStop { service }
    | Step::ServiceStart { service, .. }
    | Step::ServiceRestart { service, .. }
    | Step::ServiceDown { service, .. } => Some(service.as_str()),
    _ => None,
  }
}

fn service_depends_on(
  world: &World,
  from: &str,
  target: &str,
) -> bool {
  let Some(row) = world.services.get(from) else {
    return false;
  };
  if crate::refs::uses(&row.spec).iter().any(|dep| dep == target) {
    return true;
  }
  row
    .spec
    .wait_for
    .values()
    .filter_map(WaitCondition::service)
    .any(|dep| dep == target)
}

fn steps_have_dependency(a: &Step, b: &Step, world: &World) -> bool {
  let (Some(svc_a), Some(svc_b)) = (step_service(a), step_service(b))
  else {
    return false;
  };
  svc_a == svc_b
    || service_depends_on(world, svc_a, svc_b)
    || service_depends_on(world, svc_b, svc_a)
}

/// 将已按阶段排序的 `steps` 切分为若干顺序执行的批次；同一批次内的步骤可并发执行。
///
/// 约束：
/// - 只合并相邻且 `Step::order()` 相同的单机步骤；
/// - 同一批次内每台服务器最多出现一次；
/// - 同一批次内服务之间不能有 `[[@svc]]` 引用或 `wait_for` 依赖；
/// - 任何屏障/全局/多机步骤单独成批，不重排阶段顺序。
pub(super) fn plan_batches(
  steps: &[StepPlan],
  world: &World,
) -> Vec<Vec<usize>> {
  let mut batches: Vec<Vec<usize>> = Vec::new();
  let mut current: Vec<usize> = Vec::new();
  let mut current_order: u8 = 0;
  let mut current_servers: BTreeSet<String> = BTreeSet::new();

  let flush = |batches: &mut Vec<Vec<usize>>,
               current: &mut Vec<usize>,
               servers: &mut BTreeSet<String>| {
    if !current.is_empty() {
      batches.push(std::mem::take(current));
      servers.clear();
    }
  };

  for (idx, entry) in steps.iter().enumerate() {
    let Some(server) = parallel_server(&entry.step, world) else {
      flush(&mut batches, &mut current, &mut current_servers);
      batches.push(vec![idx]);
      continue;
    };
    let order = entry.step.order();
    let can_join = !current.is_empty()
      && order == current_order
      && current.len() < MAX_CONCURRENT_SERVERS
      && !current_servers.contains(&server)
      && !current.iter().any(|&prev| {
        steps_have_dependency(&steps[prev].step, &entry.step, world)
      });
    if can_join {
      current.push(idx);
      current_servers.insert(server);
    } else {
      flush(&mut batches, &mut current, &mut current_servers);
      current_order = order;
      current.push(idx);
      current_servers.insert(server);
    }
  }
  flush(&mut batches, &mut current, &mut current_servers);
  batches
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeMap;

  use serde_json::json;
  use wharf_api_types::spec::{ServerSettings, ServiceSpec};

  use super::*;
  use crate::world::{ServerRow, ServiceRow};

  fn service_row(
    server: &str,
    spec: serde_json::Value,
  ) -> ServiceRow {
    let mut obj = spec;
    obj["server"] = json!(server);
    let spec: ServiceSpec = serde_json::from_value(obj).unwrap();
    ServiceRow {
      instance_id: format!("svc_{server}"),
      frozen_defaults: Default::default(),
      host_groups: BTreeMap::new(),
      spec,
      host_ports: BTreeMap::new(),
      import: None,
      pins: BTreeMap::new(),
      commit: None,
      version: 1,
    }
  }

  fn sample_world() -> World {
    let mut world = World::default();
    for s in ["s1", "s2", "s3"] {
      world.servers.insert(
        s.into(),
        ServerRow {
          settings: ServerSettings::default(),
          version: 1,
        },
      );
    }
    world.services.insert(
      "a".into(),
      service_row("s1", json!({"source":{"image":"alpine:1"}})),
    );
    world.services.insert(
      "b".into(),
      service_row("s2", json!({"source":{"image":"alpine:1"}})),
    );
    world.services.insert(
      "c".into(),
      service_row(
        "s3",
        json!({"source":{"image":"alpine:1"},"env":{"DB":"[[@a]]"}}),
      ),
    );
    world.services.insert(
      "d".into(),
      service_row("s1", json!({"source":{"image":"alpine:1"}})),
    );
    world
  }

  fn up(service: &str) -> StepPlan {
    StepPlan {
      items: vec![1],
      title: format!("部署 {service}"),
      step: Step::ServiceUp {
        service: service.into(),
        instance_id: None,
        expect: None,
        refresh_files_from: None,
        images: Default::default(),
      },
    }
  }

  #[test]
  fn parallel_batches_group_independent_servers_and_preserve_deps() {
    let world = sample_world();
    // a(s1) 和 b(s2) 无依赖且异机 -> 同批；c(s3) 引用了 a -> 拆到下一批；d(s1) 与 a 同机 -> 拆批。
    let steps = vec![up("a"), up("b"), up("c"), up("d")];
    let batches = plan_batches(&steps, &world);
    assert_eq!(batches, vec![vec![0, 1], vec![2, 3]]);

    // 同机 a(s1) 与 d(s1) 必须保持串行。
    let same_host = vec![up("a"), up("d")];
    assert_eq!(
      plan_batches(&same_host, &world),
      vec![vec![0], vec![1]]
    );

    // 屏障步骤（VolumeSync）单独成批。
    let with_barrier = vec![
      up("a"),
      StepPlan {
        items: vec![2],
        title: "迁移数据".into(),
        step: Step::VolumeSync {
          service: "a".into(),
          from: "s1".into(),
          to: "s2".into(),
          instance_id: None,
          shared_data: false,
          bwlimit_kbps: None,
          explicit_bwlimit: false,
        },
      },
      up("b"),
    ];
    assert_eq!(
      plan_batches(&with_barrier, &world),
      vec![vec![0], vec![1], vec![2]]
    );
  }
}
