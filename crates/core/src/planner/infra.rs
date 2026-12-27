use super::service::{describe_containers, migration_source};
use super::*;

/// 迁移数据的计划项和步骤，以及相关提醒。
pub(super) fn move_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  name: &str,
  from: &str,
  to: &str,
  net: &Net,
) {
  let old = &current.services[name];
  let mounts =
    crate::data::mounts(name, migration_source(snap, current, name));
  let mut left: Vec<String> = mounts
    .iter()
    .filter(|m| {
      !crate::data::is_readonly_system_mount(m)
        && matches!(
          m.kind,
          DataKind::ExternalDir | DataKind::NamedVolume
        )
    })
    .map(crate::data::describe)
    .collect();
  if let Some(actual) = b.migration_mounts.get(name) {
    left.extend(
      crate::data::undeclared_mounts(name, &mounts, actual)
        .iter()
        .filter(|m| !crate::data::is_readonly_system_mount(m))
        .map(|m| {
          let component = m
            .container
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(name);
          format!(
            "组件 {component} 的{}（挂载路径 {}，镜像自带或未声明）",
            crate::data::describe(m),
            m.target
          )
        }),
    );
  }
  left.sort();
  left.dedup();
  // 不归 Wharf 管的数据不会跟着走，新服务器上的服务看不到它们，要用户确认。
  if !left.is_empty() {
    b.item(
      format!("{KIND_SERVICE}/{name}"),
      Layer::Volume,
      Action::Update,
      None,
      None,
      vec![Impact::DataLoss],
      format!(
        "{} 不归 Wharf 管，不会迁移到 {to}：迁移后服务看不到这些数据",
        left.join("、")
      ),
    );
  }
  // 没有 Wharf 管理的数据：没有要搬的，新容器起来、网关切过去即可，不停服。
  if !needs_volume_sync(snap, current, name, from) {
    return;
  }
  let (bwlimit_kbps, explicit_bwlimit) =
    b.migration_limits.get(name).copied().unwrap_or_default();
  let mut after = json!({ "server": to, "dir": format!("/srv/{name}/"), "via": "direct" });
  if let Some(limit) = bwlimit_kbps {
    after["bwlimit_kbps"] = json!(limit);
  }
  let id = b.item(
    format!("{KIND_SERVICE}/{name}"),
    Layer::Volume,
    Action::Update,
    Some(json!({ "server": from, "dir": format!("/srv/{name}/") })),
    Some(after),
    vec![Impact::Downtime],
    format!("迁移 /srv/{name}/ 从 {from} 到 {to}：先同步一遍，再停掉旧容器做增量同步，这段时间服务不可用"),
  );
  b.step(
    vec![id],
    format!("迁移 {name} 的数据 {from} → {to}"),
    Step::VolumeSync {
      service: name.to_string(),
      from: from.to_string(),
      to: to.to_string(),
      instance_id: Some(old.instance_id.clone()),
      bwlimit_kbps,
      explicit_bwlimit,
      shared_data: crate::shared_volumes::consumers_on(
        &snap.world,
        name,
        from,
      )
      .next()
      .is_some(),
    },
  );
  for (server, role) in [(from, "源"), (to, "目标")] {
    match net.private.get(server) {
      None => b.warnings.push(format!(
        "迁移 {name} 需要{role}服务器 {server} 的内网地址，执行时会失败：先 wharf server set {server} --private-ip <ip>"
      )),
      Some(addr) if !addr.network.encrypted() && role == "目标" => {
        b.warnings.push(format!(
          "迁移 {name} 的数据走内网直连 {from} → {to}，是明文"
        ))
      }
      _ => {}
    }
  }
  b.warnings.push(format!(
    "迁移后 {from} 上的 /srv/{name}/ 保留 7 天，之后自动删除（期间迁回 {from} 就不删）"
  ));
}

/// 网关上次应用的配置哈希：caddy 由 agent 上报，隧道的规则在厂商那边，记在控制面里。
pub(super) fn applied_config<'a>(
  snap: &'a Snapshot,
  gateway: &str,
  kind: GatewayKind,
  state: &'a ProjectState,
) -> Option<&'a str> {
  match kind {
    GatewayKind::Caddy => state.config_hash.as_deref(),
    GatewayKind::CloudflareTunnel => {
      snap.tunnels.get(gateway).map(|t| t.config_hash.as_str())
    }
  }
}

/// 反向隧道的 frps / frpc：按路由算出该有哪些，和现状比对。
pub(super) fn link_items(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
  (before_net, net): (&Net, &Net),
  status: &StatusMap,
  hub: &crate::hub::Hub,
) -> Result<(), ApiError> {
  let before =
    crate::link::tunnels(&snap.world, before_net).unwrap_or_default();
  let after = crate::link::tunnels(desired, net)?;
  let existing_ports = status
    .iter()
    .flat_map(|(server, projects)| {
      projects.iter().flatten().filter_map(|(name, status)| {
        if !name.starts_with("wharf-link-") {
          return None;
        }
        Some((
          (server.as_str(), name.as_str()),
          status.frpc_admin_port?,
        ))
      })
    })
    .collect();
  let want = crate::link::projects_for_servers(
    desired,
    net,
    &snap.secrets,
    &existing_ports,
    |p| {
      hub.supports_frpc_reload(&p.server)
        && status.get(&p.server).and_then(Option::as_ref).is_some_and(
          |projects| {
            projects.get(&p.project).is_none_or(|s| {
              s.config_hash.is_some()
                || s.hash.as_deref() != Some(p.hash.as_str())
                || !s.all_running()
            })
          },
        )
    },
  )?;
  for p in &want {
    // 查不到现状的服务器已经单独提醒过。
    let Some(Some(projects)) = status.get(&p.server) else {
      continue;
    };
    let decision = match projects.get(&p.project) {
      Some(s) if !(s.hash.is_none() && s.containers.is_empty()) => {
        if s.hash.as_deref() != Some(p.hash.as_str()) {
          Some((
            Action::Update,
            vec![Impact::Restart],
            format!(
              "{}（配置变化，重建，经这条隧道的路由会断几秒）",
              p.summary
            ),
          ))
        } else if !s.all_running() {
          Some((
            Action::Update,
            vec![Impact::Restart],
            format!(
              "漂移：隧道容器没在运行（{}）",
              describe_containers(s)
            ),
          ))
        } else if p.reload.as_ref().is_some_and(|r| {
          s.config_hash.as_deref() != Some(r.config_hash.as_str())
        }) {
          Some((
            Action::Update,
            vec![],
            format!(
              "{}（热重载隧道配置，同机其他隧道不断开）",
              p.summary
            ),
          ))
        } else {
          None
        }
      }
      _ => Some((Action::Create, vec![], p.summary.clone())),
    };
    let Some((action, risk, reason)) = decision else {
      continue;
    };
    if p.project != crate::link::SERVER_PROJECT
      && hub.is_online(&p.server)
      && !hub.supports_frpc_reload(&p.server)
    {
      let server = &p.server;
      let warning = format!(
        "服务器 {server} 的 agent 版本较旧，修改隧道仍会重启 frpc；可执行 wharf server upgrade {server}"
      );
      if !b.warnings.contains(&warning) {
        b.warnings.push(warning);
      }
    }
    let id = b.item(
      format!("link/{}/{}", p.server, p.project),
      Layer::Gateway,
      action,
      None,
      Some(json!({ "server": p.server, "summary": p.summary })),
      risk,
      reason,
    );
    b.step(
      vec![id],
      format!("在 {} 上部署 {}", p.server, p.project),
      Step::LinkUp {
        server: p.server.clone(),
        project: p.project.clone(),
        hot_reload: p.reload.is_some(),
        admin_port: p.reload.as_ref().map(|r| r.admin_port),
        after_dns: snap
          .pending
          .links_after_dns
          .contains(&format!("{}/{}", p.server, p.project))
          || action == Action::Update
            && only_withdraws_tunnels(p, &before, &after),
      },
    );
  }
  for (server, projects) in status {
    for (project, state) in projects.iter().flatten() {
      if !crate::link::is_link_project(project)
        || (state.hash.is_none()
          && state.containers.iter().all(|c| c.foreign))
        || want
          .iter()
          .any(|p| p.server == *server && p.project == *project)
      {
        continue;
      }
      let id = b.item(
        format!("link/{server}/{project}"),
        Layer::Gateway,
        Action::Delete,
        Some(json!({ "server": server })),
        None,
        vec![Impact::Remove],
        "没有路由再用这条隧道，停止并删除",
      );
      b.step(
        vec![id],
        format!("在 {server} 上删除 {project}"),
        Step::LinkDown {
          server: server.clone(),
          project: project.clone(),
        },
      );
    }
  }
  Ok(())
}

/// 出口设置变了（自己的规则、监听 IP、经哪台、那台的地址与规则）或运行态漂移：
/// 让这台的 agent 重新起出口和本地分流。排在 dockerd 代理前面，那边要用本机的分流代理。
pub(super) fn egress_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
  (before_net, net): (&Net, &Net),
) {
  use crate::egress::{effective, runtime_matches};
  for server in desired.servers.keys() {
    let after = effective(server, desired, net);
    let before = effective(server, current, before_net);
    let runtime_drift = snap
      .agent(server)
      .and_then(|a| a.report.as_ref())
      .and_then(|r| r.egress_runtime.as_ref())
      .is_some_and(|rt| !runtime_matches(after.as_ref(), rt));
    if after == before
      && !runtime_drift
      && !snap.pending.egresses.contains(server)
    {
      continue;
    }
    let show = |e: &Option<crate::egress::Effective>| {
      e.as_ref().map(|view| json!(view))
    };
    let mut what = Vec::new();
    if let Some(after) = &after {
      if let Some(own) = &after.egress {
        what.push(format!(
          "给其他机器当外网代理（{}）",
          if own.all {
            "所有网站".to_string()
          } else {
            format!("{} 个域名", own.domains().len())
          }
        ));
      }
      if !after.via.is_empty() {
        let fallback = if after.strict {
          "全部不可用时拒绝请求"
        } else {
          "全部不可用时直连"
        };
        what.push(format!(
          "访问外网按顺序借 {}（{fallback}）",
          after.via.join("、")
        ));
      }
    }
    let reason = if after == before && runtime_drift {
      format!("漂移：{server} 的外网代理监听或上游地址与期望不一致")
    } else if what.is_empty() {
      format!("{server} 不再当外网代理或借道，相关请求改为直连")
    } else {
      format!("{server}：{}", what.join("；"))
    };
    let id = b.item(
      format!("egress/{server}"),
      Layer::Container,
      match (&before, &after) {
        _ if before == after => Action::Update,
        (None, _) => Action::Create,
        (_, None) => Action::Delete,
        _ => Action::Update,
      },
      show(&before),
      show(&after),
      vec![],
      reason,
    );
    b.step(
      vec![id],
      format!("更新 {server} 的外网代理"),
      Step::Egress {
        server: server.clone(),
      },
    );
  }
}

/// 机器基线：设置改了，或者最近一次检查有差异时，加一步纠正。
pub(super) fn baseline_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
) {
  for (server, row) in &desired.servers {
    let want = &row.settings.baseline;
    if want.is_empty() {
      continue;
    }
    let before =
      current.servers.get(server).map(|r| &r.settings.baseline);
    let drift = crate::baseline::drift(server);
    if before == Some(want)
      && drift.is_empty()
      && !snap.pending.baselines.contains(server)
    {
      continue;
    }
    let reason = if drift.is_empty() {
      "按新的基线检查并纠正系统设置".to_string()
    } else {
      drift.join("；")
    };
    let id = b.item(
      format!("baseline/{server}"),
      Layer::Container,
      Action::Update,
      before.map(|b| json!(b)),
      Some(json!(want)),
      vec![],
      reason,
    );
    b.step(
      vec![id],
      format!("纠正 {server} 的基线"),
      Step::Baseline {
        server: server.clone(),
      },
    );
  }
}

/// Wharf 管理的 Tailscale 容器：要的时候起，接入方式改掉之后删。
/// 拉镜像代理的设置（或它要直连的镜像源）变了：改 dockerd 配置。
pub(super) fn docker_proxy_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
) {
  use crate::docker_proxy::wanted;
  for (server, row) in &desired.servers {
    let after = wanted(&row.settings);
    let before = current
      .servers
      .get(server)
      .and_then(|r| wanted(&r.settings));
    if after == before
      && !snap.pending.docker_proxies.contains(server)
    {
      continue;
    }
    let (mut reason, title) = match &after {
      Some((proxy, _)) => (
        format!(
          "拉镜像改走{}，镜像源和内网直连；重启 dockerd，开启 live-restore 后容器不停",
          shown(proxy)
        ),
        format!("在 {server} 上给 dockerd 配拉镜像代理"),
      ),
      None => (
        "去掉拉镜像代理，重启 dockerd（开启 live-restore，容器不停）"
          .to_string(),
        format!("在 {server} 上去掉 dockerd 的拉镜像代理"),
      ),
    };
    if after == before {
      reason = "上次拉镜像代理设置未完成，重新应用到 dockerd".into();
    }
    let id = b.item(
      format!("docker/{server}"),
      Layer::Container,
      if before == after {
        Action::Update
      } else if before.is_none() {
        Action::Create
      } else if after.is_none() {
        Action::Delete
      } else {
        Action::Update
      },
      before
        .map(|(p, n)| json!({ "proxy": shown(&p), "no_proxy": n })),
      after
        .map(|(p, n)| json!({ "proxy": shown(&p), "no_proxy": n })),
      vec![Impact::Restart],
      reason,
    );
    b.step(
      vec![id],
      title,
      Step::DockerProxy {
        server: server.clone(),
      },
    );
  }
}

/// 代理地址给人看的样子。
fn shown(value: &str) -> String {
  if value == crate::egress::local_url() {
    "本机分流代理（按借道规则）".into()
  } else {
    format!("代理 {value}")
  }
}

fn only_withdraws_tunnels(
  project: &crate::link::LinkProject,
  before: &[crate::link::Tunnel],
  after: &[crate::link::Tunnel],
) -> bool {
  let Some(gateway_server) =
    project.project.strip_prefix("wharf-link-")
  else {
    return false;
  };
  let belongs = |t: &&crate::link::Tunnel| {
    t.service_server == project.server
      && t.gateway_server == gateway_server
  };
  let old: Vec<_> = before.iter().filter(belongs).collect();
  let new: Vec<_> = after.iter().filter(belongs).collect();
  new.len() < old.len() && new.iter().all(|t| old.contains(t))
}

pub(super) fn tailscale_items(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
  status: &StatusMap,
) -> Result<(), ApiError> {
  use crate::tailscale::{self as ts, PROJECT};
  for server in desired.servers.keys() {
    // 查不到现状的服务器已经单独提醒过。
    let Some(Some(projects)) = status.get(server) else {
      continue;
    };
    let existing = projects
      .get(PROJECT)
      .filter(|s| !(s.hash.is_none() && s.containers.is_empty()));
    let address = format!("network/{server}/tailscale");
    if !ts::wanted(snap, desired, server, existing.is_some()) {
      if existing.is_some() {
        let id = b.item(
          address,
          Layer::Tunnel,
          Action::Delete,
          Some(json!({ "server": server })),
          None,
          vec![Impact::Remove],
          "接入方式不再是 tailscale，删除 Wharf 装的 Tailscale（机器会留在 Tailscale 后台，显示离线）",
        );
        b.step(
          vec![id],
          format!("在 {server} 上删除 Tailscale"),
          Step::LinkDown {
            server: server.clone(),
            project: PROJECT.to_string(),
          },
        );
      }
      continue;
    }
    let hash = ts::planned_hash(snap, desired, server)?;
    let decision = match existing {
      None => Some((
        Action::Create,
        vec![],
        format!("没检测到 Tailscale，起容器并以 {} 加入", ts::TAG),
      )),
      Some(s) if s.hash.as_deref() != Some(hash.as_str()) => Some((
        Action::Update,
        vec![Impact::Restart],
        "Tailscale 容器配置变化，重建（不会重新加入）".to_string(),
      )),
      Some(s) if !s.all_running() => Some((
        Action::Update,
        vec![Impact::Restart],
        format!(
          "漂移：Tailscale 容器没在运行（{}）",
          describe_containers(s)
        ),
      )),
      Some(_) => None,
    };
    let Some((action, risk, reason)) = decision else {
      continue;
    };
    let id = b.item(
      address,
      Layer::Tunnel,
      action,
      None,
      Some(json!({ "server": server, "image": ts::IMAGE })),
      risk,
      reason,
    );
    b.step(
      vec![id],
      format!("在 {server} 上部署 Tailscale"),
      Step::TailscaleUp {
        server: server.clone(),
        reuse_state: existing.is_some(),
      },
    );
  }
  Ok(())
}
