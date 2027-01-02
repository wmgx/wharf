use super::*;

impl World {
  fn check_edge_import_name(
    &self,
    name: &str,
  ) -> Result<(), ApiError> {
    if let Some(existing) = self.edge_apps.get(name) {
      let target = crate::edge_sync::target(name, &existing.spec);
      return Err(
        ApiError::invalid(format!(
          "边缘应用 {name} 已经纳管厂商项目 {target}"
        ))
        .with_hint("换一个导入名称"),
      );
    }
    Ok(())
  }

  /// 叠加局部修改。
  pub fn apply_changes(
    &mut self,
    changes: &[Change],
  ) -> Result<(), ApiError> {
    self.apply_plan_changes(changes, false)
  }

  pub(crate) fn apply_plan_changes(
    &mut self,
    changes: &[Change],
    restoring: bool,
  ) -> Result<(), ApiError> {
    let upserted_services: BTreeSet<&str> = changes
      .iter()
      .filter_map(|c| match c {
        Change::UpsertService { name, .. } => Some(name.as_str()),
        _ => None,
      })
      .collect();
    for change in changes {
      if let Change::ImportEdgeApp { name, .. } = change {
        self.check_edge_import_name(name)?;
      }
    }
    for change in changes {
      match change {
        Change::UpsertActionSet { name, spec } => {
          validate_name("动作定义", name)?;
          spec.validate()?;
          let version =
            self.action_sets.get(name).map_or(0, |r| r.version);
          self.action_sets.insert(
            name.clone(),
            ActionSetRow {
              spec: spec.clone(),
              version,
            },
          );
        }
        Change::RemoveActionSet { name } => {
          if self.action_sets.remove(name).is_none() {
            return Err(ApiError::not_found(format!(
              "动作定义 {name} 不存在"
            )));
          }
        }
        Change::UpsertEgressProxy { name, spec } => {
          validate_name("外部出口", name)?;
          spec.validate()?;
          let version =
            self.egress_proxies.get(name).map_or(0, |r| r.version);
          self.egress_proxies.insert(
            name.clone(),
            EgressProxyRow {
              spec: spec.clone(),
              version,
            },
          );
        }
        Change::RemoveEgressProxy { name } => {
          if self.egress_proxies.remove(name).is_none() {
            return Err(ApiError::not_found(format!(
              "外部出口 {name} 不存在"
            )));
          }
        }
        Change::UpsertVar { name, value } => {
          crate::variables::validate(name, value)?;
          let version = self.vars.get(name).map_or(0, |r| r.version);
          self.vars.insert(
            name.clone(),
            VarRow {
              value: value.clone(),
              version,
            },
          );
        }
        Change::RemoveVar { name } => {
          if self.vars.remove(name).is_none() {
            return Err(crate::variables::not_found(name));
          }
        }
        Change::UpsertBookmark { id, spec } => {
          // 恢复被删的书签要沿用原编号，否则更早的变更仍会看到书签缺失。
          let version = match id {
            Some(id)
              if !restoring || self.bookmarks.contains_key(id) =>
            {
              self
                .bookmarks
                .get(id)
                .ok_or_else(|| {
                  ApiError::not_found(format!("书签 {id} 不存在"))
                    .suggest("wharf ops bookmark list")
                })?
                .version
            }
            _ => {
              if self.bookmarks.len() >= 200 {
                return Err(ApiError::invalid("书签最多 200 条"));
              }
              0
            }
          };
          let spec = check_bookmark(spec.clone())?;
          let id = id.clone().unwrap_or_else(|| new_id("bm"));
          self.bookmarks.insert(id, BookmarkRow { spec, version });
        }
        Change::RemoveBookmark { id } => {
          if self.bookmarks.remove(id).is_none() {
            return Err(
              ApiError::not_found(format!("书签 {id} 不存在"))
                .suggest("wharf ops bookmark list"),
            );
          }
        }
        Change::UpdateServer { name, settings } => {
          crate::link::validate_private_addr(
            name,
            settings.private_addr.as_ref(),
          )?;
          crate::egress::validate(name, settings, &self.servers)?;
          let server = self
            .servers
            .get_mut(name)
            .ok_or_else(|| server_not_found(name))?;
          if let Some(user) =
            settings.shell_user.as_deref().filter(|u| !u.is_empty())
          {
            wharf_api_types::session::validate_user(user)?;
          }
          validate_lan_addrs(&settings.lan_addrs)?;
          validate_baseline(&settings.baseline)?;
          if let Some(memory) = &settings.agent_memory {
            wharf_api_types::resources::parse_agent_memory(memory)?;
          }
          if settings
            .traffic_reset_day
            .is_some_and(|d| !(1..=28).contains(&d))
          {
            return Err(ApiError::invalid(
              "流量重置日要在 1 到 28 之间",
            ));
          }
          if settings.traffic_quota_gb == Some(0) {
            return Err(ApiError::invalid(
              "月流量额度须大于 0，关闭请留空",
            ));
          }
          if let Some(v) = &settings.renew_at
            && chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d")
              .is_err()
          {
            return Err(
              ApiError::invalid(format!(
                "服务器 {name} 的续费日 {v} 格式不对"
              ))
              .with_hint("写成 2027-01-31"),
            );
          }
          if let Some(limit) = &settings.bg_bwlimit
            && wharf_api_types::resources::parse_bwlimit_kbps(limit)?
              == 0
          {
            return Err(ApiError::invalid(
              "请清除 bg_bwlimit 以关闭限速",
            ));
          }
          let mut settings = settings.clone();
          if let Some(limits) = &mut settings.task_limits {
            validate_limits(limits)?;
            if limits.is_empty() {
              settings.task_limits = None;
            }
          }
          if let Some(defaults) = &settings.defaults {
            crate::service_defaults::validate(defaults)?;
            if defaults.is_empty() {
              settings.defaults = None;
            }
          }
          server.settings = settings;
        }
        Change::AdoptData { .. } => {}
        Change::SetCrashGuard { name, enabled } => {
          self
            .services
            .get_mut(name)
            .ok_or_else(|| crate::api::service_not_found(name))?
            .spec
            .crash_guard = *enabled;
        }
        Change::EditServiceTags { name, add, remove } => {
          let row = self
            .services
            .get_mut(name)
            .ok_or_else(|| crate::api::service_not_found(name))?;
          for tag in remove {
            row.spec.tags.remove(normalize_service_tag(tag)?);
          }
          for tag in add {
            row.spec.tags.insert(normalize_service_tag(tag)?.into());
          }
          validate_tags(&row.spec.tags)?;
        }
        Change::UpsertService {
          name,
          spec,
          adopt,
          pins: req_pins,
          commit: req_commit,
          no_defaults,
          ..
        } => {
          if let Source::Build(b) = &spec.source
            && b.dockerfile.is_some()
            && b.template.is_some()
            && !self
              .services
              .get(name)
              .is_some_and(|old| old.spec.source == spec.source)
          {
            return Err(
              ApiError::invalid(
                "dockerfile 和 template 不能同时设置",
              )
              .with_hint("指定内置模板时请清空 dockerfile 路径"),
            );
          }

          validate_name("服务", name)?;
          if name
            .starts_with(wharf_api_types::agent::TASK_DATA_PREFIX)
          {
            return Err(ApiError::invalid(
              "服务名不能以 wharf-task- 开头",
            ));
          }
          if name.starts_with(TRIAL_PROJECT_PREFIX) {
            return Err(
              ApiError::invalid(format!(
                "服务名 {name} 不能以 wharf-try- 开头"
              ))
              .with_hint("这个前缀留给部署时的试跑容器"),
            );
          }
          let old = self.services.get(name);
          crate::host_access::validate_adopt(
            self,
            &spec.server,
            name,
            old,
            adopt.as_ref(),
          )?;
          let host_ports =
            old.map(|s| s.host_ports.clone()).unwrap_or_default();
          let version = old.map(|s| s.version).unwrap_or(0);
          let instance_id = old
            .map_or_else(new_service_instance_id, |s| {
              s.instance_id.clone()
            });
          // 导入后、第一次部署前再改配置：导入还没做完，保留。
          let import = adopt
            .clone()
            .or_else(|| old.and_then(|s| s.import.clone()));
          // 改配置不换镜像版本；换了镜像的，旧的固定版本对不上，计划时重新查。
          let mut pins = old
            .map(|s| s.pins.clone())
            .or_else(|| {
              import.as_ref().map(|a| a.initial_pins.clone())
            })
            .unwrap_or_default()
            .into_iter()
            .filter(|(image, _)| {
              crate::pins::images(&spec.source).contains(image)
            })
            .collect();
          // 改构建配置不换代码；换了仓库或分支的，计划时重新查。
          let mut commit = old
            .filter(|o| git_ref(&o.spec) == git_ref(spec))
            .and_then(|o| o.commit.clone());
          if let Some(requested) = req_pins {
            let images = crate::pins::images(&spec.source);
            for (image, digest) in requested {
              if !images.contains(image)
                || digest.strip_prefix("sha256:").is_none_or(|sha| {
                  crate::uploads::check_sha(sha).is_err()
                })
              {
                return Err(ApiError::invalid(format!(
                  "服务 {name} 的镜像 {image} 没有合法的固定版本"
                )));
              }
            }
            pins = requested.clone();
          }
          if let Some(sha) = req_commit {
            if git_ref(spec).is_none()
              || !crate::rollback::valid_commit(sha)
            {
              return Err(ApiError::invalid(format!(
                "服务 {name} 的固定 Git commit 不合法"
              )));
            }
            commit = Some(sha.to_ascii_lowercase());
          }
          // compose 来源没填端口时按 compose 里映射的端口补上，否则服务没有内网地址。
          let mut spec = spec.clone();
          if let Some(old) = old
            && changes.iter().any(|change| {
              matches!(change, Change::EditServiceTags { name: edited, .. } if edited == name)
            })
          {
            spec.tags.clone_from(&old.spec.tags);
          }
          spec.tags = spec
            .tags
            .iter()
            .map(|tag| normalize_service_tag(tag).map(str::to_owned))
            .collect::<Result<_, _>>()?;
          let mut hosts = BTreeMap::new();
          for (host, ip) in std::mem::take(&mut spec.extra_hosts) {
            let normalized = normalize_hostname(&host)
              .map_err(|_| crate::render::extra_host_error(&host))?;
            if hosts.insert(normalized, ip).is_some() {
              return Err(crate::render::extra_host_error(&host));
            }
          }
          spec.extra_hosts = hosts;
          if import.is_some() && spec.pull_policy.is_some() {
            return Err(ApiError::invalid(
              "请先完成接管，再设置显式拉取策略",
            ));
          }
          validate_deploy_options(name, &spec)?;
          if let Some(signal) = &mut spec.stop_signal {
            *signal =
              wharf_api_types::compose::normalize_stop_signal(
                signal,
              )?;
          }
          crate::shared_volumes::normalize(&mut spec)?;
          for file in &mut spec.files {
            if file.on_change.as_deref() == Some("recreate") {
              file.on_change = None;
            }
          }
          normalize_runtime_options(&mut spec)?;
          normalize_display_metadata(&mut spec)?;
          wharf_api_types::spec::normalize_service_links(
            name,
            &mut spec.links,
          )?;
          if let Source::Compose {
            content: Some(content),
            ..
          } = &spec.source
            && old.is_none_or(|old| {
              old.spec.source != spec.source
                || old.spec.container != spec.container
                || old.spec.limits != spec.limits
                || old.spec.container_limits != spec.container_limits
                || old.spec.pull_policy != spec.pull_policy
                || old.spec.env != spec.env
                || old.spec.compose_env != spec.compose_env
            })
          {
            crate::render::compose_with_settings(
              name, content, &spec,
            )?;
          }
          if spec.auto_update {
            match &spec.source {
              Source::Compose { content, .. } => {
                if crate::pins::images(&spec.source).is_empty() {
                  return Err(
                    ApiError::invalid(format!(
                      "服务 {name} 的 compose 里没有可以检查更新的镜像"
                    ))
                    .with_hint("镜像写了 digest、用了变量或在本地构建时没法自动更新"),
                  );
                }
                if !spec.auto_update_allow_stateful
                  && crate::import::compose_has_volumes(
                    content.as_deref().unwrap_or_default(),
                  )
                {
                  return Err(
                    ApiError::invalid(format!(
                      "服务 {name} 的 compose 里挂载了数据，不支持自动更新"
                    ))
                    .with_hint(
                      "有数据的服务升级可能要迁移数据；确认风险后可加 --allow-stateful 开启（建议同时配置备份与 --backup-before-update）",
                    ),
                  );
                }
              }
              Source::Build(build) if build.git.is_none() => {
                return Err(
                  ApiError::invalid(format!(
                    "服务 {name} 的代码是上传的，没有可以检查的新版本"
                  ))
                  .with_hint("自动更新只支持镜像来源和 git 构建来源"),
                );
              }
              Source::Image(image) if image.contains('@') => {
                return Err(
                  ApiError::invalid(format!(
                    "服务 {name} 的镜像固定在一个版本上，不会有新版本"
                  ))
                  .with_hint("镜像名去掉 @sha256:… 再开自动更新"),
                );
              }
              _ => {}
            }
            if !spec.auto_update_allow_stateful
              && !spec.volumes.is_empty()
            {
              return Err(
                ApiError::invalid(format!(
                  "服务 {name} 有数据卷，新版本起不来时不能自动换回，不支持自动更新"
                ))
                .with_hint(format!(
                  "用 wharf service update {name} 手动更新，或确认风险后加 --allow-stateful 开启（建议同时配置备份与 --backup-before-update）"
                )),
              );
            }
          }
          if spec.ports.is_empty()
            && let Source::Compose {
              content: Some(content),
              ..
            } = &spec.source
          {
            spec.ports = crate::import::compose_ports(content);
          }
          if let Some(m) = &spec.monitor {
            if !m.path.starts_with('/') {
              return Err(ApiError::invalid("监控路径要以 / 开头"));
            }
            if spec.ports.is_empty() {
              return Err(ApiError::invalid(format!(
                "服务 {name} 没有端口，监控不了"
              )));
            }
            if let Some(p) = &m.port
              && !spec.ports.iter().any(|x| &x.name == p)
            {
              return Err(ApiError::invalid(format!(
                "服务 {name} 没有端口 {p}"
              )));
            }
          }
          let host_groups = old
            .filter(|old| {
              old.spec.server == spec.server
                && old.spec.group_add == spec.group_add
            })
            .map(|old| old.host_groups.clone())
            .unwrap_or_default();
          let frozen_defaults = old
            .filter(|_| !no_defaults && adopt.is_none())
            .map_or_else(Default::default, |old| {
              crate::service_defaults::matching(
                &old.frozen_defaults,
                &spec,
              )
            });
          self.services.insert(
            name.clone(),
            ServiceRow {
              instance_id,
              frozen_defaults,
              host_groups,
              spec,
              host_ports,
              import,
              pins,
              commit,
              version,
            },
          );
        }
        Change::RefreshImages { name, image } => {
          let row = self.services.get_mut(name).ok_or_else(|| {
            ApiError::not_found(format!("服务 {name} 不存在"))
              .suggest("wharf service list")
          })?;
          if row.spec.pull_policy
            == Some(wharf_api_types::spec::ImagePullMode::Never)
          {
            return Err(
              ApiError::invalid(format!(
                "服务 {name} 的拉取策略是 never"
              ))
              .with_hint(
                "先导入新镜像并重新 plan，或改为 if_missing",
              ),
            );
          }
          match image {
            Some(image) => {
              if !crate::pins::images(&row.spec.source)
                .contains(image)
              {
                return Err(
                  ApiError::invalid(format!(
                    "服务 {name} 里没有镜像 {image}"
                  ))
                  .with_hint("镜像名要和 compose 里写的一字不差")
                  .suggest(format!("wharf service show {name}")),
                );
              }
              row.pins.remove(image);
            }
            None => {
              row.pins.clear();
              row.commit = None;
            }
          }
        }
        Change::RetagImage { name, image, tag } => {
          let row = self.services.get_mut(name).ok_or_else(|| {
            ApiError::not_found(format!("服务 {name} 不存在"))
              .suggest("wharf service list")
          })?;
          row.spec.source =
            crate::pins::retag(&row.spec.source, image, tag)?;
          row.pins.remove(image);
        }
        Change::RemoveService { name, routes, .. } => {
          if self.services.remove(name).is_none() {
            return Err(
              ApiError::not_found(format!("服务 {name} 不存在"))
                .suggest("wharf service list"),
            );
          }
          if let Some(action) = routes {
            let mut to_remove = Vec::new();
            for (host, row) in &mut self.routes {
              if row.spec.service == *name {
                match action {
                  RemoveServiceRoutes::Delete => {
                    to_remove.push(host.clone());
                  }
                  RemoveServiceRoutes::Redirect {
                    target,
                    status,
                  } => {
                    let old = &row.spec;
                    row.spec = RouteSpec {
                      hostname: old.hostname.clone(),
                      gateway: old.gateway.clone(),
                      backup_gateway: old.backup_gateway.clone(),
                      dns: old.dns,
                      dns_ttl: old.dns_ttl,
                      failover_minutes: old.failover_minutes,
                      cf_origin_only: old.cf_origin_only,
                      core_mesh_only: old.core_mesh_only,
                      redirect: Some(target.clone()),
                      redirect_status: *status,
                      ..Default::default()
                    };
                  }
                  RemoveServiceRoutes::Offline { page } => {
                    let old = &row.spec;
                    let page = page
                      .as_deref()
                      .filter(|p| !p.trim().is_empty())
                      .map(str::to_string);
                    row.spec = RouteSpec {
                      hostname: old.hostname.clone(),
                      gateway: old.gateway.clone(),
                      backup_gateway: old.backup_gateway.clone(),
                      dns: old.dns,
                      dns_ttl: old.dns_ttl,
                      failover_minutes: old.failover_minutes,
                      internal: old.internal,
                      cf_origin_only: old.cf_origin_only,
                      core_mesh_only: old.core_mesh_only,
                      offline: true,
                      offline_page: page,
                      ..Default::default()
                    };
                  }
                }
              } else {
                row.spec.paths.retain(|p| {
                  p.service.as_deref() != Some(name.as_str())
                });
              }
            }
            for host in to_remove {
              self.routes.remove(&host);
            }
          }
        }
        Change::UpsertGateway { name, spec } => {
          validate_name("网关", name)?;
          let mut spec = spec.clone();
          if let Some(limits) = &mut spec.limits {
            validate_limits(limits)?;
            if limits.is_empty() {
              spec.limits = None;
            }
          }
          if let Some(tp) = &mut spec.trusted_proxies {
            validate_gateway_proxies(name, spec.kind, tp)?;
            if tp.is_empty() {
              spec.trusted_proxies = None;
            }
          }
          for f in &mut spec.layer4 {
            if let Some(host) = &mut f.tls_host {
              *host = normalize_route_hostname(host)?;
            }
            if !f.allow_ips.is_empty() {
              let mut normalized = BTreeSet::new();
              for raw in &f.allow_ips {
                normalized.insert(validate_allow_ip_entry(raw)?);
              }
              f.allow_ips = normalized.into_iter().collect();
            }
          }
          let version =
            self.gateways.get(name).map(|g| g.version).unwrap_or(0);
          self
            .gateways
            .insert(name.clone(), GatewayRow { spec, version });
        }
        Change::RemoveGateway { name } => {
          if self.gateways.remove(name).is_none() {
            return Err(
              ApiError::not_found(format!("网关 {name} 不存在"))
                .suggest("wharf gateway list"),
            );
          }
        }
        Change::UpsertRoute { spec, .. } => {
          let mut spec = spec.clone();
          spec.hostname = normalize_route_hostname(&spec.hostname)?;
          normalize_route_rules(&mut spec)?;
          let existing = self.routes.get(&spec.hostname);
          let old_service = existing.map(|r| r.spec.service.clone());
          if let Some(expires) = spec.expires_at
            && existing.and_then(|r| r.spec.expires_at)
              != Some(expires)
          {
            let now = chrono::Utc::now().timestamp_millis();
            if expires <= now {
              return Err(ApiError::invalid(format!(
                "临时分享 {} 的到期时间已经过了",
                spec.hostname
              )));
            }
            if expires > now + (7 * 86400 + 5 * 60) * 1000 {
              return Err(ApiError::invalid("临时分享最长 7 天"));
            }
          }
          let id = existing
            .map(|r| r.id.clone())
            .unwrap_or_else(|| new_id("rt"));
          let version = existing.map(|r| r.version).unwrap_or(0);
          let host = spec.hostname.clone();
          let new_service = spec.service.clone();
          let is_share = spec.expires_at.is_some();
          self
            .routes
            .insert(host.clone(), RouteRow { id, spec, version });
          if let Some(old_svc) = old_service
            && !old_svc.is_empty()
            && (new_service != old_svc || is_share)
            && !upserted_services.contains(old_svc.as_str())
            && let Some(svc) = self.services.get_mut(&old_svc)
            && svc.spec.primary_domain.as_deref()
              == Some(host.as_str())
          {
            svc.spec.primary_domain = None;
          }
        }
        Change::UpsertEdgeApp { name, spec }
        | Change::ImportEdgeApp { name, spec } => {
          if matches!(change, Change::ImportEdgeApp { .. }) {
            self.check_edge_import_name(name)?;
          }
          validate_name("边缘应用", name)?;
          let version =
            self.edge_apps.get(name).map(|r| r.version).unwrap_or(0);
          let mut spec = spec.clone();
          spec.domains = spec
            .domains
            .iter()
            .map(|d| normalize_hostname(d))
            .collect::<Result<_, _>>()?;
          spec.domains.sort();
          spec.domains.dedup();
          spec.primary_domain = match spec.primary_domain.take() {
            Some(raw) => {
              let s = raw.trim();
              if s.is_empty() {
                None
              } else {
                Some(normalize_hostname(s)?)
              }
            }
            None => None,
          };
          spec.routes = spec
            .routes
            .iter()
            .map(|r| crate::edge::normalize_route_pattern(r))
            .collect::<Result<_, _>>()?;
          spec.routes.sort();
          spec.routes.dedup();
          spec.crons = spec
            .crons
            .iter()
            .map(|c| crate::edge::normalize_cron(c))
            .collect::<Result<_, _>>()?;
          spec.crons.sort();
          spec.crons.dedup();
          self
            .edge_apps
            .insert(name.clone(), EdgeRow { spec, version });
        }
        Change::RemoveEdgeApp { name } => {
          if self.edge_apps.remove(name).is_none() {
            return Err(
              ApiError::not_found(format!("边缘应用 {name} 不存在"))
                .suggest("wharf network edge list"),
            );
          }
        }
        Change::RemoveRoute { hostname } => {
          let hostname = normalize_route_hostname(hostname)?;
          if self.routes.remove(&hostname).is_none() {
            return Err(
              ApiError::not_found(format!("路由 {hostname} 不存在"))
                .suggest("wharf route list"),
            );
          }
          for (svc_name, svc) in &mut self.services {
            if !upserted_services.contains(svc_name.as_str())
              && svc.spec.primary_domain.as_deref()
                == Some(hostname.as_str())
            {
              svc.spec.primary_domain = None;
            }
          }
        }
        Change::UpsertDnsRecord { id, spec } => {
          let id = crate::dns_records::normalize_id(id)?;
          let spec =
            crate::dns_records::normalize_spec(spec.clone())?;
          let version =
            self.dns_records.get(&id).map_or(0, |r| r.version);
          self.dns_records.insert(id, DnsRecordRow { spec, version });
        }
        Change::RemoveDnsRecord { id } => {
          let id = crate::dns_records::normalize_id(id)?;
          if self.dns_records.remove(&id).is_none() {
            return Err(
              ApiError::not_found(format!("DNS 记录 {id} 不存在"))
                .suggest("wharf network dns list"),
            );
          }
        }
      }
    }
    Ok(())
  }
}
