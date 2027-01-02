use super::infra::move_items;
use super::*;

pub(super) type StatusMap =
  BTreeMap<String, Option<BTreeMap<String, ProjectState>>>;

/// 每台相关服务器查一次现状。查不到的服务器值为 `None`，并记一条提醒。
pub(super) async fn gather_status(
  state: &AppState,
  snap: &Snapshot,
  (current, before_net): (&World, &Net),
  (desired, net): (&World, &Net),
  b: &mut Builder,
) -> StatusMap {
  let mut projects: BTreeMap<String, BTreeSet<String>> =
    BTreeMap::new();
  if let Some(targets) = &b.service_targets {
    for world in [current, desired] {
      for name in targets {
        if let Some(s) = world.services.get(name) {
          projects
            .entry(s.spec.server.clone())
            .or_default()
            .insert(name.clone());
        }
      }
    }
    for name in targets {
      if let Some(server) = snap.deployed.get(name) {
        projects
          .entry(server.clone())
          .or_default()
          .insert(name.clone());
      }
      if let Some(migration) = snap.pending.migrations.get(name) {
        for server in [&migration.payload.from, &migration.payload.to]
        {
          projects
            .entry(server.clone())
            .or_default()
            .insert(name.clone());
        }
      }
    }
  } else {
    for (world, net) in [(current, before_net), (desired, net)] {
      for (name, s) in &world.services {
        projects
          .entry(s.spec.server.clone())
          .or_default()
          .insert(name.clone());
      }
      for (name, g) in &world.gateways {
        projects
          .entry(g.spec.server.clone())
          .or_default()
          .insert(gateway_project(name));
      }
      for p in crate::link::projects(world, net).unwrap_or_default() {
        projects.entry(p.server).or_default().insert(p.project);
      }
      for (name, server) in
        leftovers(&snap.deployed, current, desired)
      {
        projects
          .entry(server.to_string())
          .or_default()
          .insert(name.to_string());
      }
      for (name, row) in &world.servers {
        if row.settings.network_mode == Some(NetworkMode::Tailscale) {
          projects
            .entry(name.clone())
            .or_default()
            .insert(crate::tailscale::PROJECT.to_string());
        }
      }
    }
    for name in current.services.keys() {
      if let Some(server) = snap.deployed.get(name) {
        projects
          .entry(server.clone())
          .or_default()
          .insert(name.clone());
      }
    }
    for (name, migration) in &snap.pending.migrations {
      for server in [&migration.payload.from, &migration.payload.to] {
        projects
          .entry(server.clone())
          .or_default()
          .insert(name.clone());
      }
    }
    for pending in &snap.pending.service_deletes {
      projects
        .entry(pending.server.clone())
        .or_default()
        .insert(pending.service.clone());
    }
    for p in &snap.pending.gateway_downs {
      if state.hub.is_online(&p.server) {
        projects
          .entry(p.server.clone())
          .or_default()
          .insert(gateway_project(&p.gateway));
      }
    }
    let gateway_servers: BTreeSet<_> = current
      .gateways
      .values()
      .chain(desired.gateways.values())
      .filter(|g| g.spec.kind == GatewayKind::Caddy)
      .map(|g| &g.spec.server)
      .collect();
    for server in current.servers.keys().chain(desired.servers.keys())
    {
      if state.hub.is_online(server) || projects.contains_key(server)
      {
        let candidates = projects.entry(server.clone()).or_default();
        candidates.insert(crate::link::SERVER_PROJECT.into());
        candidates.extend(
          gateway_servers
            .iter()
            .filter(|s| **s != server)
            .map(|s| crate::link::client_project(s)),
        );
      }
    }
  }
  let futures =
    projects.into_iter().map(|(server, projects)| async move {
      let mut result = snapshot::project_status_with_links(
        &state.hub,
        &server,
        projects.into_iter().collect(),
        STATUS_TIMEOUT,
        state.hub.supports_safe_gateway(&server),
      )
      .await;
      if let Ok(states) = &mut result {
        let server = &server;
        futures_util::future::join_all(
          states
            .values_mut()
            .filter_map(|status| {
              let name = status.project.strip_prefix("wharf-gw-")?;
              (status.acme_dns_url_hash.is_none()
                && status.config_hash.is_some()
                && status.all_running()
                && [(current, before_net), (desired, net)]
                  .into_iter()
                  .any(|(world, net)| {
                    world
                      .gateways
                      .get(name)
                      .is_some_and(|g| g.spec.server == *server)
                      && snapshot::gateway_render(world, net, name)
                        .is_ok_and(|r| r.needs_acme_dns)
                  }))
              .then_some(status)
            })
            .map(|status| async move {
              status.acme_dns_url_hash =
                snapshot::read_legacy_acme_dns_hash(
                  &state.hub,
                  server,
                  &status.project,
                )
                .await;
            }),
        )
        .await;
      }
      (server, result)
    });
  let mut out = StatusMap::new();
  for (server, result) in
    futures_util::future::join_all(futures).await
  {
    match result {
      Ok(map) => {
        out.insert(server, Some(map));
      }
      Err(e) => {
        let joined =
          snap.agent(&server).is_some_and(|a| a.public_key.is_some());
        b.warnings.push(if joined {
          format!("无法读取服务器 {server} 的现状：{}", e.message)
        } else {
          format!("服务器 {server} 还没有完成 agent 加入，无法部署")
        });
        out.insert(server, None);
      }
    }
  }
  out
}

fn changed(writes: &[Write], kind: &str, name: &str) -> bool {
  writes.iter().any(|w| match w {
    Write::Upsert {
      kind: k, name: n, ..
    }
    | Write::Delete { kind: k, name: n } => k == kind && n == name,
    Write::UpsertSecret { .. } | Write::SetRouteSsoAccount { .. } => {
      false
    }
  })
}

pub(super) fn describe_containers(state: &ProjectState) -> String {
  let has_running = state.containers.iter().any(|c| c.is_running());
  state
    .containers
    .iter()
    .filter(|c| !c.foreign && !c.is_healthy_state(has_running))
    .map(|c| format!("{} {}", c.service, c.state))
    .collect::<Vec<_>>()
    .join("，")
}

pub(super) fn validate_changed_templates(
  current: &World,
  desired: &World,
) -> Result<(), ApiError> {
  for (name, svc) in &desired.services {
    if let Source::Compose {
      content: Some(content),
      ..
    } = &svc.spec.source
      && current
        .services
        .get(name)
        .is_none_or(|old| old.spec.source != svc.spec.source)
    {
      crate::render::check_compose(name, content)?;
    }
  }
  for (name, route) in &desired.routes {
    if let Some(custom) = &route.spec.caddy
      && current
        .routes
        .get(name)
        .and_then(|old| old.spec.caddy.as_ref())
        != Some(custom)
    {
      crate::caddy_validate::check_custom_caddy(custom).map_err(
        |e| {
          ApiError::invalid(format!(
            "路由 {name}：自定义 Caddy 配置{e}"
          ))
          .with_hint("检查 Caddyfile 块括号、引号与指令参数")
        },
      )?;
    }
  }
  Ok(())
}

pub(super) fn service_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
  net: &Net,
  status: &StatusMap,
  writes: &[Write],
) -> Result<(), ApiError> {
  for (name, svc) in &desired.services {
    if b
      .service_targets
      .as_ref()
      .is_some_and(|targets| !targets.contains(name))
    {
      continue;
    }
    let old = current.services.get(name);
    if snap.recovery.contains_key(name) {
      continue;
    }
    if old.is_some_and(|old| {
      crate::service_monitor::config_only(old, svc)
    }) {
      continue;
    }
    let render_values = snap.render_values(desired, name);
    let service_changed = old.is_none_or(|old| old.spec != svc.spec);
    if service_changed
      && (!svc.spec.stopped
        || old.is_none_or(|old| old.spec.files != svc.spec.files))
    {
      crate::syntax_check::validate_service_files(
        desired,
        net,
        name,
        &render_values,
        &snap.log_values,
      )?;
    }
    let address = format!("{KIND_SERVICE}/{name}");
    let server = &svc.spec.server;
    if service_changed
      && svc.spec.lan == Some(false)
      && net.private.get(server).is_some_and(|addr| {
        net
          .lan_addrs
          .get(server)
          .is_some_and(|ips| ips.contains(&addr.ip))
      })
    {
      b.warnings.push(format!(
        "服务 {name} 的组网地址同时是局域网地址，仍会保留该绑定"
      ));
    }
    let moved = moved_from(snap, current, name, server);
    let restarting_source = !svc.spec.stopped
      && snap.pending.migrations.get(name).is_some_and(|m| {
        m.phase != crate::pending::MigratePhase::UpDone
          && m.payload.from == *server
          && m.payload.source_stopped
      });
    if let Some(from) = moved
      && !migration_already_synced(snap, name, server)
    {
      move_items(b, snap, current, name, from, server, net);
    }

    // 数据卷：新增的目录。迁移时新机器上要建全部目录。
    let old_dirs: BTreeSet<String> = current
      .services
      .get(name)
      .filter(|_| moved.is_none())
      .map(|s| {
        crate::render::service_dirs(name, &s.spec)
          .into_iter()
          .collect()
      })
      .unwrap_or_default();
    let owner_dirs: BTreeSet<_> = svc
      .spec
      .volumes
      .iter()
      .filter(|v| v.owner.is_some())
      .map(|v| crate::render::volume_dir(name, &v.name))
      .collect();
    let pending_dirs =
      snap.pending.ensure_dirs.get(&format!("{name}@{server}"));
    let new_dirs: Vec<String> =
      crate::render::service_dirs(name, &svc.spec)
        .into_iter()
        .filter(|d| !owner_dirs.contains(d))
        .filter(|d| {
          !old_dirs.contains(d)
            || pending_dirs.is_some_and(|p| p.dirs.contains(d))
        })
        .collect();
    if !new_dirs.is_empty() {
      let id = b.item(
        address.clone(),
        Layer::Volume,
        Action::Create,
        None,
        Some(json!({ "dirs": new_dirs })),
        vec![],
        "创建数据目录",
      );
      b.step(
        vec![id],
        format!("在 {server} 上创建 {name} 的数据目录"),
        Step::EnsureDirs {
          server: server.clone(),
          dirs: new_dirs,
          after_sync: moved.is_some()
            || crate::shared_volumes::owners(&svc.spec).any(
              |owner| {
                moved_from(snap, current, owner, server).is_some()
              },
            ),
        },
      );
    }

    let live = status
      .get(server)
      .and_then(|s| s.as_ref())
      .and_then(|p| p.get(name));
    let pin_changes = crate::pins::changes(
      snap.applied.get(name),
      &svc.pins,
      b.image_ids.get(name),
      b.explicit_pins.contains(name),
    );
    let upgrade = (!pin_changes.is_empty())
      .then(|| match &svc.spec.source {
        Source::Image(_) => {
          let (_, old, new) = &pin_changes[0];
          format!("更新镜像版本 {old} → {}", crate::pins::short(new))
        }
        _ => {
          let detail = pin_changes
            .iter()
            .map(|(image, old, new)| {
              format!("{image} {old} → {}", crate::pins::short(new))
            })
            .collect::<Vec<_>>()
            .join("、");
          format!("更新镜像版本 {detail}")
        }
      })
      .or_else(|| {
        crate::pins::commit_change(
          snap.applied.get(name),
          svc.commit.as_deref(),
        )
        .map(|(old, new)| {
          format!(
            "更新代码 {old} → {}，重新构建",
            crate::pins::short(&new)
          )
        })
      })
      .or_else(|| {
        (b.explicit_pins.contains(name)
          && crate::pins::images(&svc.spec.source)
            .iter()
            .any(|image| !svc.pins.contains_key(image)))
        .then(|| {
          if svc.spec.pull_policy
            == Some(wharf_api_types::spec::ImagePullMode::Never)
          {
            "使用本机未固定的标签镜像".into()
          } else {
            "按标签重新拉取未固定的镜像".into()
          }
        })
      });
    let observed = if changed(writes, KIND_SERVICE, name) {
      None
    } else {
      live.and_then(|p| p.hash.as_deref())
    };
    let hash = snapshot::service_hash(
      desired,
      net,
      name,
      &render_values,
      observed,
    )?;
    let template = snapshot::service_template(desired, net, name)?;
    let after =
      Some(json!({ "server": server, "compose": template }));
    if moved.is_none()
      && upgrade.is_none()
      && let Some(old) = old
      && let Some(state) = live
      && !state.containers.is_empty()
      && state.containers.iter().all(|c| !c.foreign)
      && let Some(previous) =
        state.hash.as_ref().filter(|old| **old != hash)
      && (crate::project_files::only_managed_changed(
        &old.spec, &svc.spec,
      ) || (old.spec == svc.spec
        && svc
          .spec
          .files
          .iter()
          .any(|file| file.managed_dir() && !file.init_only)
        && rendered_hot_files_only(
          snap, current, desired, net, name, previous,
        )?))
      && deployed_template(current, net, name, snap.applied.get(name))
        .as_deref()
        == Some(template.as_str())
    {
      if !service_changed {
        crate::syntax_check::validate_service_files(
          desired,
          net,
          name,
          &render_values,
          &snap.log_values,
        )?;
      }
      let id = b.item(
        address.clone(),
        Layer::Container,
        Action::Update,
        Some(json!({ "hash": previous })),
        after.clone(),
        Vec::new(),
        "重载配置文件",
      );
      b.step(
        vec![id],
        format!("在 {server} 上更新 {name} 的配置文件"),
        Step::ServiceUp {
          images: Default::default(),
          service: name.clone(),
          instance_id: Some(svc.instance_id.clone()),
          expect: Some(hash),
          refresh_files_from: Some(previous.clone()),
        },
      );
      continue;
    }
    // 配置没变、只是要停下来：不重建，直接停。
    if moved.is_none()
      && svc.spec.stopped
      && !(upgrade.is_some()
        && (b.explicit_pins.contains(name)
          || current
            .services
            .get(name)
            .is_some_and(|old| old.commit != svc.commit)))
      && let Some(state) = live
      && state.hash.as_deref() == Some(hash.as_str())
    {
      if state.containers.iter().any(|c| !c.foreign && c.is_active())
      {
        let reason = if state
          .containers
          .iter()
          .any(|c| !c.foreign && c.is_restarting())
        {
          "停止服务（包含正在反复重启的容器）"
        } else {
          "停止服务"
        };
        let id = b.item(
          address.clone(),
          Layer::Container,
          Action::Update,
          Some(json!({ "containers": state.containers })),
          after,
          vec![Impact::Downtime],
          reason,
        );
        b.step(
          vec![id],
          format!("停止 {server} 上的 {name}"),
          Step::ServiceStop {
            service: name.clone(),
          },
        );
      }
      continue;
    }
    if moved.is_none()
      && !snap.pending.migrations.contains_key(name)
      && !svc.spec.stopped
      && svc.import.is_none()
      && upgrade.is_none()
      && old.is_some_and(|old| {
        old.spec.stopped && old.instance_id == svc.instance_id
      })
      && let Some(live) = live
      && live.hash.as_deref() == Some(hash.as_str())
      && !live.all_running()
      && live.containers.iter().all(|container| {
        !container.foreign
          && matches!(
            container.state.as_str(),
            "running" | "created" | "exited"
          )
      })
      && crate::render::missing_components(
        &crate::render::service_expected_components(name, &svc.spec),
        &live.containers,
      )
      .is_empty()
    {
      let id = b.item(
        address.clone(),
        Layer::Container,
        Action::Update,
        Some(json!({"containers":live.containers})),
        after,
        vec![],
        "启动已有容器",
      );
      b.step(
        vec![id],
        format!("在 {server} 上启动 {name}"),
        Step::ServiceStart {
          service: name.clone(),
          instance_id: svc.instance_id.clone(),
          expect: hash,
        },
      );
      continue;
    }
    let decision = match status.get(server).and_then(|s| s.as_ref()) {
      None if changed(writes, KIND_SERVICE, name) => Some((
        Action::Update,
        vec![Impact::Restart],
        "无法读取现状，按新配置部署".to_string(),
        None,
      )),
      None => None,
      Some(projects) => match projects.get(name) {
        None => {
          Some((Action::Create, vec![], "部署新服务".into(), None))
        }
        Some(state)
          if state.hash.is_none() && state.containers.is_empty() =>
        {
          Some((Action::Create, vec![], "部署新服务".into(), None))
        }
        Some(state)
          if state.hash.as_deref() != Some(hash.as_str()) =>
        {
          let before = json!({ "hash": state.hash, "containers": state.containers });
          let adopting = svc.import.is_some();
          let reason: String = if state.hash.is_none() && adopting {
            "接管服务器上的同名 compose 项目，配置一致时不重建容器"
              .into()
          } else if state.hash.is_none() {
            "服务器上已有同名 project，但不是 Wharf 部署的，将被接管重建".into()
          } else {
            let (head, all) =
              if changed(writes, KIND_SERVICE, name) {
                ("配置变化", "配置变化，重建容器")
              } else {
                (
                  "漂移：服务器上的部署和配置不一致",
                  "漂移：服务器上的部署和配置不一致，重新部署",
                )
              };
            deployed_template(current, net, name, snap.applied.get(name))
            .filter(|old| !crate::live_limits::mentions_limits(old))
            .and_then(|old| changed_components(&old, &template))
            .map_or(all.to_string(), |(redo, keep)| {
              format!(
                "{head}，只重建 {}（{} 不变）",
                redo.join("、"),
                keep.join("、")
              )
            })
          };
          let risk = if state.hash.is_none() && !adopting {
            vec![Impact::Restart, Impact::Overwrite]
          } else {
            vec![Impact::Restart]
          };
          Some((
            Action::Update,
            risk,
            reason.to_string(),
            Some(before),
          ))
        }
        Some(_) if svc.spec.stopped && upgrade.is_some() => {
          upgrade.map(|reason| (Action::Update, vec![Impact::Restart], reason, None))
        }
        Some(state) => {
          let expected = crate::render::service_expected_components(
            name, &svc.spec,
          );
          let missing = crate::render::missing_components(
            &expected,
            &state.containers,
          );
          let running = state.all_running();
          if running && missing.is_empty() {
            upgrade.map(|reason| {
              (Action::Update, vec![Impact::Restart], reason, None)
            })
          } else {
            let mut before =
              json!({ "containers": state.containers });
            let reason = if missing.is_empty() {
              if changed(writes, KIND_SERVICE, name) {
                "启动服务".into()
              } else {
                format!(
                  "漂移：容器没在运行（{}）",
                  describe_containers(state)
                )
              }
            } else {
              before["missing_components"] = json!(missing);
              let missing = missing.join("、");
              if running {
                format!("漂移：缺少组件 {missing}，补建容器")
              } else {
                format!(
                  "漂移：容器没在运行（{}）；缺少组件 {missing}",
                  describe_containers(state)
                )
              }
            };
            Some((
              Action::Update,
              vec![Impact::Restart],
              reason,
              Some(before),
            ))
          }
        }
      },
    }.or_else(|| {
      let reason = if moved.is_some() {
        "在目标服务器部署服务"
      } else if restarting_source {
        "取消迁移，恢复源机服务"
      } else {
        return None;
      };
      Some((Action::Update, vec![Impact::Restart], reason.into(), None))
    });
    // 同名 compose 项目里混着别处起的容器：compose up 会把它们当成自己的删掉。导入时本来就要接管。
    let foreign: Vec<&str> = status
      .get(server)
      .and_then(|s| s.as_ref())
      .and_then(|p| p.get(name))
      .map(|s| {
        s.containers
          .iter()
          .filter(|c| c.foreign)
          .map(|c| c.name.as_str())
          .collect()
      })
      .unwrap_or_default();
    let decision = match decision {
      Some((action, _, _, before))
        if !foreign.is_empty() && svc.import.is_none() =>
      {
        Some((
          action,
          vec![Impact::Restart, Impact::Overwrite],
          format!(
            "{server} 上同名 compose 项目里有不是 Wharf 部署的容器（{}），部署会删除它们；要保留请先导入，或换个服务名",
            foreign.join("、")
          ),
          before,
        ))
      }
      d => d,
    };
    if let Some((action, mut risk, reason, before)) = decision {
      if !service_changed && !svc.spec.stopped {
        crate::syntax_check::validate_service_files(
          desired,
          net,
          name,
          &render_values,
          &snap.log_values,
        )?;
      }
      if svc.spec.volumes.iter().any(|v| {
        v.host_path.is_some()
          && !v.read_only
          && old.is_none_or(|row| {
            row.spec.server != svc.spec.server
              || !row.spec.volumes.contains(v)
          })
      }) && !risk.contains(&Impact::Overwrite)
      {
        risk.push(Impact::Overwrite);
      }
      if !risk.contains(&Impact::Public)
        && crate::host_access::has_new_public_bind(
          current, name, &svc.spec,
        )
      {
        risk.push(Impact::Public);
      }
      let reason = if matches!(svc.spec.source, Source::Build(_)) {
        format!("{reason}（镜像不在 {server} 上时先构建）")
      } else {
        reason
      };
      let reason = if svc.spec.stopped {
        format!("{reason}，部署后保持停止")
      } else {
        reason
      };
      let previous = snap.applied.get(name).filter(|previous| {
        snap.deployed.get(name) == Some(server)
          && live.and_then(|state| state.hash.as_deref())
            == Some(previous.hash.as_str())
      });
      let old_spec =
        previous.and_then(|previous| previous.spec.as_ref());
      let mut privilege =
        crate::host_access::expanded_service_privilege(
          name, old_spec, &svc.spec,
        );
      if !svc.host_groups.is_empty() {
        let old_compose = previous
          .and_then(|previous| previous.compose.as_deref())
          .and_then(|compose| {
            crate::render::parse_compose(compose).ok()
          });
        if svc.host_groups.values().any(|gid| {
          old_compose.as_ref().is_none_or(|doc| {
            doc["services"][name.as_str()]["group_add"]
              .as_sequence()
              .is_none_or(|groups| {
                !groups.iter().any(|group| {
                  group.as_str() == Some(gid.to_string().as_str())
                })
              })
          })
        }) {
          privilege
            .push(format!("容器 {name} 使用了新的宿主机组 GID"));
        }
      }
      let host_access = if let Source::Compose {
        content: Some(raw),
        ..
      } = &svc.spec.source
        && raw.contains("[[")
      {
        let (resolved, _) = snapshot::service_resolved(
          desired,
          net,
          name,
          &render_values,
        )?;
        let old_resolved =
          snap.applied.get(name).and_then(|previous| {
            let spec = previous.spec.as_ref()?;
            if spec.server != *server
              || live?.hash.as_deref() != Some(previous.hash.as_str())
            {
              return None;
            }
            let mut world = current.clone();
            world.services.get_mut(name)?.spec = spec.clone();
            let (content, hash) = snapshot::service_resolved(
              &world,
              &snap.net(current),
              name,
              &snap.render_values(&world, name),
            )
            .ok()?;
            (hash == previous.hash).then_some(content)
          });
        let (required, expanded) =
          crate::host_access::resolved_compose_host_access(
            name,
            old_resolved.as_deref(),
            &resolved,
          );
        if expanded {
          risk.push(Impact::Privilege);
        }
        required
      } else {
        false
      };
      if !privilege.is_empty() && !risk.contains(&Impact::Privilege) {
        risk.push(Impact::Privilege);
      }
      let id = b.item(
        address.clone(),
        Layer::Container,
        action,
        before,
        after,
        risk,
        reason,
      );
      if let Some(item) = b.items.last_mut() {
        item.host_access.extend(privilege);
        if host_access {
          item
            .host_access
            .push("Compose 引用展开后触达宿主机".into());
        }
      }
      b.step(
        vec![id],
        format!("在 {server} 上部署 {name}"),
        Step::ServiceUp {
          images: Default::default(),
          service: name.clone(),
          expect: Some(hash.clone()),
          refresh_files_from: None,
          instance_id: Some(svc.instance_id.clone()),
        },
      );
    }
  }
  for (name, svc) in &current.services {
    if b
      .service_targets
      .as_ref()
      .is_some_and(|targets| !targets.contains(name))
    {
      continue;
    }
    let migration = snap.pending.migrations.get(name);
    let desired_service = desired.services.get(name);
    let cleanup = migration.and_then(|m| {
      let target = &desired_service?.spec.server;
      if m.phase == crate::pending::MigratePhase::UpDone
        && m.payload.to == *target
      {
        return Some((m.payload.from.as_str(), false));
      }
      if m.phase != crate::pending::MigratePhase::UpDone
        && m.payload.from == *target
      {
        let exists = status
          .get(&m.payload.to)
          .and_then(Option::as_ref)
          .and_then(|projects| projects.get(name))
          .is_some_and(|s| {
            (s.hash.is_some() || !s.containers.is_empty())
              && s.containers.iter().all(|c| !c.foreign)
          });
        if exists {
          return Some((m.payload.to.as_str(), true));
        }
      }
      None
    });
    let old = cleanup
      .map(|(server, _)| server)
      .or_else(|| running_on(snap, current, name))
      .unwrap_or(&svc.spec.server);
    if desired
      .services
      .get(name)
      .is_some_and(|d| d.spec.server == old)
    {
      continue;
    }
    let has_relative_mounts =
      crate::data::has_relative_bind(&svc.spec)
        || snap
          .applied
          .get(name)
          .and_then(|applied| applied.spec.as_ref())
          .is_some_and(crate::data::has_relative_bind);
    // 迁移走的服务：旧服务器上的容器在网关切换之后删除，数据目录保留。
    if let Some(to) =
      desired.services.get(name).map(|d| &d.spec.server)
    {
      let server = &old.to_string();
      let id = b.item(
        format!("{KIND_SERVICE}/{name}"),
        Layer::Container,
        Action::Delete,
        Some(json!({ "server": server })),
        None,
        vec![],
        if cleanup.is_some_and(|(_, abort)| abort) {
          format!("取消迁移：服务保持在 {to}，删除 {server} 上的残留容器（数据目录保留）")
        } else {
          format!("迁移到 {to} 后删除 {server} 上的旧容器（数据目录保留）")
        },
      );
      b.step(
        vec![id],
        format!("删除 {server} 上的旧 {name}"),
        Step::ServiceDown {
          server: server.clone(),
          service: name.clone(),
          purge_data: false,
          instance_id: Some(svc.instance_id.clone()),
          has_relative_mounts,
        },
      );
      continue;
    }
    let server = old;
    let purge = b.purge_data.contains(name);
    let id = b.item(
      format!("{KIND_SERVICE}/{name}"),
      Layer::Container,
      Action::Delete,
      Some(json!({ "server": server })),
      None,
      vec![Impact::Remove],
      "停止并删除容器",
    );
    for m in crate::data::mounts(name, &svc.spec) {
      if m.kind == DataKind::Shared {
        b.warnings.push(format!(
          "服务 {name} 的{} 归拥有者服务，不会被这一步删除",
          crate::data::describe(&m)
        ));
        continue;
      }
      let gone = purge
        && m.kind != wharf_api_types::view::DataKind::ExternalDir;
      b.warnings.push(if gone {
        format!(
          "服务 {name} 的{} 会被永久删除，不能恢复",
          crate::data::describe(&m)
        )
      } else {
        format!(
          "服务 {name} 的{} 会保留在 {server} 上，需要时手动删除",
          crate::data::describe(&m)
        )
      });
    }
    b.step(
      vec![id],
      if purge {
        format!("在 {server} 上删除 {name} 和它的数据")
      } else {
        format!("在 {server} 上删除 {name}")
      },
      Step::ServiceDown {
        server: server.to_string(),
        service: name.clone(),
        purge_data: purge,
        instance_id: Some(svc.instance_id.clone()),
        has_relative_mounts,
      },
    );
    let target = &svc.spec.server;
    if target != server
      && (purge
        || status
          .get(target)
          .and_then(Option::as_ref)
          .and_then(|projects| projects.get(name))
          .is_some_and(|s| {
            s.hash.is_some() || !s.containers.is_empty()
          }))
    {
      let id = b.item(
        format!("{KIND_SERVICE}/{name}"),
        Layer::Container,
        Action::Delete,
        Some(json!({ "server": target })),
        None,
        if purge {
          vec![Impact::Remove, Impact::DataLoss]
        } else {
          vec![Impact::Remove]
        },
        format!(
          "清理迁移未完成留在 {target} 上的残留容器{}",
          if purge { "和数据" } else { "" }
        ),
      );
      b.step(
        vec![id],
        format!("清理 {target} 上残留的 {name}"),
        Step::ServiceDown {
          server: target.clone(),
          service: name.clone(),
          purge_data: purge,
          instance_id: Some(svc.instance_id.clone()),
          has_relative_mounts,
        },
      );
    }
  }
  Ok(())
}

fn rendered_hot_files_only(
  snap: &Snapshot,
  current: &World,
  desired: &World,
  net: &Net,
  name: &str,
  previous: &str,
) -> Result<bool, ApiError> {
  let old_net = snap.net(current);
  let old_values = snap.render_values(current, name);
  let Ok((old_compose, old_hash)) =
    snapshot::service_resolved(current, &old_net, name, &old_values)
  else {
    return Ok(false);
  };
  if old_hash != previous {
    return Ok(false);
  }
  let values = snap.render_values(desired, name);
  let (new_compose, _) =
    snapshot::service_resolved(desired, net, name, &values)?;
  Ok(
    old_compose == new_compose
      && crate::compose_env::inputs(
        current,
        &old_net,
        name,
        &old_values,
      )? == crate::compose_env::inputs(
        desired, net, name, &values,
      )?,
  )
}

pub(super) async fn choose_live_limits(
  state: &AppState,
  (snap, current, desired): (&Snapshot, &World, &World),
  net: &Net,
  status: &StatusMap,
  b: &mut Builder,
) -> Result<(), ApiError> {
  if b
    .steps
    .iter()
    .any(|step| matches!(step.step, Step::TailscaleUp { .. }))
  {
    return Ok(());
  }
  let adopting = b
    .steps
    .iter()
    .filter_map(|entry| match &entry.step {
      Step::AdoptData { job, .. } => Some(job.service.clone()),
      _ => None,
    })
    .collect::<BTreeSet<_>>();
  for entry in &mut b.steps {
    if b.items.iter().any(|item| {
      entry.items.contains(&item.id)
        && item.impacts.contains(&Impact::Privilege)
    }) {
      continue;
    }
    let Step::ServiceUp {
      service,
      expect: Some(hash),
      instance_id: Some(id),
      ..
    } = &entry.step
    else {
      continue;
    };
    let Some(row) = desired.services.get(service) else {
      continue;
    };
    let server = &row.spec.server;
    if snap.deployed.get(service) != Some(server)
      || snap.pending.migrations.contains_key(service)
      || adopting.contains(service)
      || row.import.is_some()
      || row.spec.stopped
      || b.explicit_pins.contains(service)
      || b.image_ids.contains_key(service)
      || current.services.get(service).is_none_or(|old| {
        old.instance_id != *id || old.pins != row.pins
      })
    {
      continue;
    }
    let Some(applied) = snap.applied.get(service) else {
      continue;
    };
    let Some(old_spec) = applied.spec.as_ref() else {
      continue;
    };
    let Some(live) = status
      .get(server)
      .and_then(Option::as_ref)
      .and_then(|projects| projects.get(service))
    else {
      continue;
    };
    if live.hash.as_deref() != Some(applied.hash.as_str())
      || hash == &applied.hash
      || applied.commit != row.commit
      || old_spec.server != *server
      || old_spec.init_cmd != row.spec.init_cmd
      || old_spec.init_timeout_secs != row.spec.init_timeout_secs
      || old_spec.pull_policy != row.spec.pull_policy
      || old_spec.volumes != row.spec.volumes
      || old_spec.files != row.spec.files
      || old_spec.group_add != row.spec.group_add
      || !crate::live_limits::same_source_inputs(
        &old_spec.source,
        &row.spec.source,
      )
    {
      continue;
    }
    let mut previous = desired.clone();
    previous.services.get_mut(service).expect("服务存在").spec =
      old_spec.clone();
    let values = snap.render_values(desired, service);
    let Ok((old, old_hash)) =
      snapshot::service_resolved(&previous, net, service, &values)
    else {
      continue;
    };
    if old_hash != applied.hash
      || crate::compose_env::inputs(&previous, net, service, &values)?
        != crate::compose_env::inputs(desired, net, service, &values)?
    {
      continue;
    }
    let (new, _) =
      snapshot::service_resolved(desired, net, service, &values)?;
    let change =
      crate::live_limits::changes(&old, &new, applied, live);
    let items = b
      .items
      .iter_mut()
      .filter(|item| entry.items.contains(&item.id));
    let change = match change {
      Ok(Some(change)) => change,
      Ok(None) => continue,
      Err(reason) => {
        for item in items {
          item.reason = reason.into();
        }
        continue;
      }
    };
    let conn = state.hub.live_limits_conn_id(server)?;
    let job = wharf_api_types::agent::ProjectLimitsJob {
      project: service.clone(),
      before_hash: applied.hash.clone(),
      hash: hash.clone(),
      compose: String::new(),
      changes: change.updates,
      images: change.images,
    };
    let checked: Result<serde_json::Value, ApiError> = state
      .hub
      .call_bound(
        (server, conn),
        wharf_api_types::agent::AgentOp::ProjectCheckLimits(
          job.clone(),
        ),
        std::time::Duration::from_secs(90),
        None,
        &Default::default(),
      )
      .await;
    if let Err(error) = checked {
      let reason = match error.code {
        wharf_api_types::ErrorCode::InvalidInput => error.message,
        wharf_api_types::ErrorCode::PlanStale => {
          "容器实际配置与上次部署不一致，需要重建".into()
        }
        _ => return Err(error),
      };
      for item in items {
        item.reason.clone_from(&reason);
      }
      continue;
    }
    for item in items {
      item.impacts.retain(|impact| *impact != Impact::Restart);
      item.reason = "原地更新资源上限".into();
    }
    entry.title =
      format!("在 {server} 上原地更新 {service} 的资源上限");
    entry.step = Step::ServiceLimitsUpdate {
      server: server.clone(),
      instance_id: id.clone(),
      job,
    };
  }
  Ok(())
}

/// compose 里多个组件时，比较新旧模板逐个组件看：有的变了、有的没变时返回 (要重建的, 不变的)。
/// `docker compose up -d` 本来就只重建配置变了的组件，这里只是在计划里说清楚。
/// 服务器上现在跑的 compose：按上次部署的配置渲染；没有记录时退回当前配置。
/// 上次部署失败时新配置已经写进去了，拿当前配置比会看不出哪些容器要重建。
fn deployed_template(
  current: &World,
  net: &Net,
  name: &str,
  applied: Option<&wharf_api_types::view::Applied>,
) -> Option<String> {
  current.services.get(name)?;
  match applied.and_then(|a| a.spec.clone()) {
    Some(spec) => {
      let mut world = current.clone();
      world.services.get_mut(name)?.spec = spec;
      snapshot::service_template(&world, net, name).ok()
    }
    None => snapshot::service_template(current, net, name).ok(),
  }
}

pub(super) fn changed_components(
  old: &str,
  new: &str,
) -> Option<(Vec<String>, Vec<String>)> {
  let parse =
    |t: &str| -> Option<BTreeMap<String, serde_yaml_ng::Value>> {
      let doc = crate::render::parse_compose(t).ok()?;
      let services = doc.get("services")?.as_mapping()?;
      Some(
        services
          .iter()
          .filter_map(|(k, v)| {
            Some((k.as_str()?.to_string(), v.clone()))
          })
          .collect(),
      )
    };
  let (old, new) = (parse(old)?, parse(new)?);
  if new.len() < 2 {
    return None;
  }
  let (redo, keep): (Vec<&String>, Vec<&String>) =
    new.keys().partition(|k| old.get(*k) != new.get(*k));
  (!redo.is_empty() && !keep.is_empty()).then(|| {
    (
      redo.into_iter().cloned().collect(),
      keep.into_iter().cloned().collect(),
    )
  })
}

/// 部署过、但配置里已经没有的服务。已移除的服务器只保留部署历史。
/// 删除服务时配置先提交，删容器那步失败了，靠它在下次 plan 时接着清理。
pub(super) fn leftovers<'a>(
  deployed: &'a BTreeMap<String, String>,
  current: &'a World,
  desired: &'a World,
) -> impl Iterator<Item = (&'a str, &'a str)> {
  deployed
    .iter()
    .filter(|(name, server)| {
      current.servers.contains_key(*server)
        && !current.services.contains_key(*name)
        && !desired.services.contains_key(*name)
    })
    .map(|(n, s)| (n.as_str(), s.as_str()))
}

/// 上次删除没做完：项目目录（Wharf 的部署指纹）还在。别人同名的项目没有指纹，不碰。
pub(super) fn leftover_items(
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
  status: &StatusMap,
) {
  for p in &snap.pending.service_deletes {
    let (name, server) = (&p.service, &p.server);
    if current.services.get(name).is_some_and(|row| {
      row.instance_id != p.instance_id || row.spec.server == *server
    }) {
      continue;
    }
    let projects = status.get(server).and_then(Option::as_ref);
    let project = projects.and_then(|projects| projects.get(name));
    if !p.purge_data
      && project
        .is_some_and(|s| s.hash.is_none() && s.containers.is_empty())
    {
      continue;
    }
    if desired.services.get(name).is_some_and(|row| {
      row.instance_id != p.instance_id || row.spec.server == *server
    }) {
      b.warnings.push(format!("服务 {name} 的旧实例在 {server} 上曾有未完成的删除，新建同名服务后不会再自动清理旧数据，请按需手动检查"));
      continue;
    }
    if projects.is_none() {
      b.warnings.push(format!("上次删除服务 {name} 未完成，待服务器 {server} 上线后重新 plan 继续清理"));
      continue;
    }
    let (impacts, reason) = if p.purge_data {
      b.warnings.push(format!("服务 {name} 的目录 /srv/{name} 和命名卷会被永久删除，不能恢复"));
      (
        vec![Impact::Remove, Impact::DataLoss],
        "上次带清数据的删除未完成，继续删除残留容器及 /srv/ 下的服务目录和命名卷",
      )
    } else if project
      .is_some_and(|s| s.hash.is_some() || !s.containers.is_empty())
    {
      (
        vec![Impact::Remove],
        "上次删除没有完成，停止并删除留下的容器（数据目录保留）",
      )
    } else {
      continue;
    };
    let id = b.item(
      format!("{KIND_SERVICE}/{name}"),
      Layer::Container,
      Action::Delete,
      Some(json!({ "server": server })),
      None,
      impacts,
      reason,
    );
    b.step(
      vec![id],
      format!("在 {server} 上继续删除 {name}"),
      Step::ServiceDown {
        server: server.clone(),
        service: name.clone(),
        purge_data: p.purge_data,
        instance_id: Some(p.instance_id.clone()),
        has_relative_mounts: p.has_relative_mounts,
      },
    );
  }
  for (name, server) in leftovers(&snap.deployed, current, desired) {
    if snap
      .pending
      .service_deletes
      .iter()
      .any(|p| p.service == name && p.server == server)
    {
      continue;
    }
    let Some(Some(projects)) = status.get(server) else {
      continue;
    };
    let Some(state) = projects.get(name).filter(|s| s.hash.is_some())
    else {
      continue;
    };
    let id = b.item(
      format!("{KIND_SERVICE}/{name}"),
      Layer::Container,
      Action::Delete,
      Some(
        json!({ "server": server, "containers": state.containers }),
      ),
      None,
      vec![Impact::Remove],
      "上次删除没有完成，停止并删除留下的容器（数据目录保留）",
    );
    b.step(
      vec![id],
      format!("在 {server} 上删除 {name}"),
      Step::ServiceDown {
        server: server.to_string(),
        service: name.to_string(),
        purge_data: false,
        instance_id: None,
        // 老记录没有原配置，按可能有相对挂载处理。
        has_relative_mounts: true,
      },
    );
  }
}

pub(super) async fn migration_mounts(
  state: &AppState,
  snap: &Snapshot,
  current: &World,
  desired: &World,
  allowed_services: Option<&BTreeSet<String>>,
  warnings: &mut Vec<String>,
) -> BTreeMap<String, Vec<wharf_api_types::agent::ContainerMount>> {
  let mut by_server: BTreeMap<&str, Vec<String>> = BTreeMap::new();
  for (name, row) in &desired.services {
    if allowed_services.is_some_and(|set| !set.contains(name)) {
      continue;
    }
    if let Some(from) =
      moved_from(snap, current, name, &row.spec.server)
    {
      by_server.entry(from).or_default().push(name.clone());
    }
  }
  let cancel = tokio_util::sync::CancellationToken::new();
  let _guard = cancel.clone().drop_guard();
  let mut out = BTreeMap::new();
  for (from, projects) in by_server {
    if !state.hub.supports_safe_migrate(from) {
      warnings.push(format!("源服务器 {from} 的 agent 版本较旧或离线，无法检查镜像自带的匿名卷，建议先 wharf ops upgrade"));
      continue;
    }
    let result = state.hub.call::<BTreeMap<String, Vec<wharf_api_types::agent::ContainerMount>>>(
      from, wharf_api_types::agent::AgentOp::ProjectMounts { projects },
      Duration::from_secs(15), None, &cancel,
    ).await;
    match result {
      Ok(mounts) => out.extend(mounts),
      Err(e) => warnings.push(format!(
        "无法检查源服务器 {from} 上未声明的卷：{}",
        e.message
      )),
    }
  }
  out
}

pub(super) fn migration_already_synced(
  snap: &Snapshot,
  name: &str,
  to: &str,
) -> bool {
  snap.pending.migrations.get(name).is_some_and(|m| {
    m.phase == crate::pending::MigratePhase::Synced
      && m.payload.to == to
  })
}

pub(super) fn migration_source<'a>(
  snap: &'a Snapshot,
  current: &'a World,
  name: &str,
) -> &'a wharf_api_types::spec::ServiceSpec {
  snap
    .applied
    .get(name)
    .and_then(|a| a.spec.as_ref())
    .unwrap_or_else(|| &current.services[name].spec)
}

pub(super) fn needs_volume_sync(
  snap: &Snapshot,
  current: &World,
  name: &str,
  from: &str,
) -> bool {
  snap.pending.migrations.get(name).is_some_and(|m| {
    m.payload.has_managed_data && m.payload.from == from
  }) || crate::data::mounts(
    name,
    migration_source(snap, current, name),
  )
  .iter()
  .any(|m| m.kind == DataKind::Managed)
}
