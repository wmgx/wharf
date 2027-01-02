use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  plan::ApplyResponse,
  spec::{
    Change, NetworkMode, PrivateAddr, PrivateNetwork, Region,
    ServerSettings,
  },
  view::{JoinInfo, ServerView},
};

use super::{
  backup::finish_task,
  cloud::{cloud, cloud_plan, firewall},
  list_edits,
  logs::show_logs,
  onboard::onboard,
  output::{out, pretty},
  run::changes,
  service::parse_kv,
  upgrade::upgrade_outdated,
};
use crate::{
  ServerCmd,
  client::{CliError, CliResult, Client, seg},
  print,
};

// SERVERS

pub(super) async fn server(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    ServerCmd::Probe(args) => crate::probe::server(c, args, j).await,
    ServerCmd::Apt {
      name,
      apply,
      security_only,
    } => crate::server::apt(c, &name, apply, security_only, j).await,
    ServerCmd::Dirs { name, path } => {
      crate::server::dirs(c, &name, &path, j).await
    }
    ServerCmd::Pack {
      name,
      path,
      service,
    } => {
      crate::server::pack(c, &name, &path, service.as_deref(), j)
        .await
    }
    ServerCmd::Sessions { name, end, rename } => {
      crate::server::sessions(c, &name, end, rename, j).await
    }
    ServerCmd::HostUnits { name } => {
      crate::server::host_units(c, &name, j).await
    }
    ServerCmd::HostUnit { name, action } => {
      crate::server::host_unit(c, &name, action, j).await
    }
    ServerCmd::HostLogs { name, unit, lines } => {
      crate::server::host_logs(c, &name, &unit, lines, j).await
    }
    ServerCmd::WatchUnit {
      name,
      unit,
      on,
      off,
    } => {
      if on || off {
        crate::server::watch_unit(c, &name, &unit, on, j).await
      } else {
        crate::server::show_watch_unit(c, &name, &unit, j).await
      }
    }
    ServerCmd::Usage { name } => {
      crate::server::usage(c, &name, j).await
    }
    ServerCmd::Traffic { name } => {
      crate::server::traffic(c, &name, j).await
    }
    ServerCmd::Exposure {
      name,
      refresh,
      ack,
      unack,
    } => {
      use wharf_api_types::view::{ExposureView, risk_text};
      let base = format!("/api/servers/{}/exposure", seg(&name));
      if refresh {
        let _: ExposureView =
          c.post(&format!("{base}/refresh"), &json!({})).await?;
      }
      if let Some(raw) = ack.as_ref().or(unack.as_ref()) {
        let ports: Vec<_> = raw.split(',').map(str::trim).collect();
        let _: ExposureView = c
          .post(
            &format!("{base}/ack"),
            &json!({"ports":ports,"acked":ack.is_some()}),
          )
          .await?;
      }
      let v: ExposureView = c.get(&base).await?;
      out(j, &v, |v| {
        if v.outdated {
          println!("agent 版本太旧，没有数据");
          return;
        }
        if let Some(error) =
          v.cloud.as_ref().and_then(|c| c.error.as_ref())
        {
          println!("云防火墙核对失败，{error}");
        }
        if v.checked_at.is_none() {
          println!("还没有检查过");
          return;
        }
        let extra = if v.ports.iter().any(|p| p.reach.is_some()) {
          "  公网可达性"
        } else {
          ""
        };
        println!(
          "本机监听\n协议/端口  地址  归属  名字  状态{extra}"
        );
        for p in &v.ports {
          let address = p.family.as_ref().map_or_else(
            || p.addr.clone(),
            |family| format!("{} ({family})", p.addr),
          );
          let reach = match p.reach.as_deref() {
            Some("open") => "  公网可达",
            Some("limited") => "  部分来源可达",
            Some("closed") => "  公网连不到",
            Some(_) => "  未知",
            None => "",
          };
          println!(
            "{}/{}  {}  {}  {}  {}{reach}",
            p.proto,
            p.port,
            address,
            p.owner,
            p.name,
            if p.expected {
              "预期"
            } else if p.acked {
              "已确认"
            } else if p.reach.as_deref() == Some("closed") {
              "无需确认"
            } else {
              "未确认"
            }
          );
        }
        if let Some(cloud) = &v.cloud
          && !cloud.unused.is_empty()
        {
          println!("放行了但没有程序在用\n规则  协议/端口  来源");
          for r in &cloud.unused {
            let ports = if r.ports.is_empty() {
              "全部"
            } else {
              &r.ports
            };
            println!(
              "{}  {}/{}  {}",
              r.rule, r.proto, ports, r.source
            );
          }
        }
        println!("权限较大的容器\n容器  所属  风险");
        for r in &v.risks {
          println!(
            "{}  {}  {}",
            r.container,
            if r.own {
              "Wharf 自身"
            } else {
              r.service.as_deref().unwrap_or("未纳管")
            },
            r.risks
              .iter()
              .map(|c| risk_text(c))
              .collect::<Vec<_>>()
              .join("、")
          );
        }
      });
      Ok(())
    }
    ServerCmd::Cloud(cmd) => cloud(c, cmd, j).await,
    ServerCmd::Power { server, command } => {
      use crate::PowerCmd;
      use wharf_api_types::cloud::{CloudAction, PowerAction};
      let (operation, flags) = match command {
        PowerCmd::Status => {
          let v: Value = c
            .get_timeout(
              &format!("/api/servers/{}/power", seg(&server)),
              Duration::from_secs(90),
            )
            .await?;
          print::json(&v);
          return Ok(());
        }
        PowerCmd::Start(flags) => (PowerAction::Start, flags),
        PowerCmd::Stop(flags) => (PowerAction::Stop, flags),
        PowerCmd::Reboot(flags) => (PowerAction::Reboot, flags),
      };
      cloud_plan(
        c,
        CloudAction::Power { server, operation },
        flags,
        true,
      )
      .await
    }
    ServerCmd::Firewall { server, command } => {
      firewall(c, server, command).await
    }
    ServerCmd::RotateKey { name } => {
      let view: wharf_api_types::view::AgentKeyRotation = c
        .post(
          &format!("/api/servers/{}/rotate-key", seg(&name)),
          &json!({}),
        )
        .await?;
      out(j, &view, pretty);
      Ok(())
    }
    ServerCmd::List(filters) => {
      let mut v: Vec<ServerView> = c.get(&filters.path()).await?;
      for server in &mut v {
        wharf_api_types::filter_note(
          &mut server.note,
          &mut server.has_sealed_note,
          false,
        );
      }
      out(j, &v, |v| {
        for s in v {
          println!(
            "{:<10} {}  公网 {}{}",
            s.name,
            if !s.joined {
              "未加入"
            } else if s.online {
              "在线"
            } else {
              "离线"
            },
            s.public_ip.as_deref().unwrap_or("-"),
            if s.agent_outdated {
              "  agent 可升级"
            } else {
              ""
            }
          );
        }
      });
      Ok(())
    }
    ServerCmd::Note { name, args } => {
      crate::note::run(c, "server", &name, args, j).await
    }
    ServerCmd::Show { name } => {
      let mut v: ServerView =
        c.get(&format!("/api/servers/{}", seg(&name))).await?;
      wharf_api_types::filter_note(
        &mut v.note,
        &mut v.has_sealed_note,
        false,
      );
      out(j, &v, crate::top::show_server);
      Ok(())
    }
    ServerCmd::Add {
      name,
      rejoin,
      core_url,
      agent_image,
    } => {
      let v: JoinInfo = c
        .post(
          "/api/servers",
          &json!({
            "name": name,
            "rejoin": rejoin,
            "core_url": core_url,
            "agent_image": agent_image,
          }),
        )
        .await?;
      out(j, &v, |v| {
        println!(
          "已登记服务器 {}。在这台机器上执行下面任一命令加入（凭据 {} 前有效，只能用一次）：",
          v.server,
          v.expires_at
            .with_timezone(&chrono::Local)
            .format("%m-%d %H:%M")
        );
        for (kind, cmd) in &v.commands {
          println!("\n[{kind}]\n{cmd}");
        }
      });
      Ok(())
    }
    ServerCmd::Set {
      name,
      task_limits,
      region,
      public_ip,
      mirror,
      rm_mirror,
      clear_mirrors,
      mirrors_only,
      private_ip,
      network,
      mode,
      lan_ip,
      rm_lan_ip,
      clear_lan_ips,
      build_env,
      rm_build_env,
      clear_build_env,
      git_proxy,
      pull_proxy,
      egress,
      via,
      strict,
      egress_group,
      rm_egress_group,
      tailscale_route,
      clear_tailscale_routes,
      github_mirror,
      shell_user,
      host_terminal,
      host_exec,
      host_docker,
      host_system,
      traffic_quota_gb,
      traffic_reset_day,
      renew_at,
      agent_memory,
      unset_public_ip,
      unset_private_ip,
      unset_git_proxy,
      unset_pull_proxy,
      unset_via,
      unset_github_mirror,
      unset_renew_at,
      unset_traffic_quota,
      unset_traffic_reset_day,
      unset_agent_memory,
      bg_bwlimit,
      unset_bg_bwlimit,
      apply,
    } => {
      let current: ServerView =
        c.get(&format!("/api/servers/{}", seg(&name))).await?;
      let mut settings: ServerSettings = current.settings;
      let task_limits = task_limits.edits();
      if !(task_limits.has_edits()
        || !mirror.is_empty()
        || !rm_mirror.is_empty()
        || clear_mirrors
        || !lan_ip.is_empty()
        || !rm_lan_ip.is_empty()
        || clear_lan_ips
        || !build_env.is_empty()
        || !rm_build_env.is_empty()
        || clear_build_env
        || region.is_some()
        || public_ip.is_some()
        || mirrors_only.is_some()
        || private_ip.is_some()
        || network.is_some()
        || mode.is_some()
        || git_proxy.is_some()
        || pull_proxy.is_some()
        || egress.is_some()
        || via.is_some()
        || strict.is_some()
        || !egress_group.is_empty()
        || !rm_egress_group.is_empty()
        || !tailscale_route.is_empty()
        || clear_tailscale_routes
        || github_mirror.is_some()
        || shell_user.is_some()
        || host_terminal.is_some()
        || host_exec.is_some()
        || host_docker.is_some()
        || host_system.is_some()
        || traffic_quota_gb.is_some()
        || traffic_reset_day.is_some()
        || renew_at.is_some()
        || agent_memory.is_some()
        || bg_bwlimit.is_some()
        || unset_bg_bwlimit
        || unset_public_ip
        || unset_private_ip
        || unset_git_proxy
        || unset_pull_proxy
        || unset_via
        || unset_github_mirror
        || unset_renew_at
        || unset_traffic_quota
        || unset_traffic_reset_day
        || unset_agent_memory)
      {
        apply.check_read_only()?;
        out(
          j,
          &json!({"server": name, "settings": settings}),
          pretty,
        );
        return Ok(());
      }
      if task_limits.has_edits() {
        settings.task_limits =
          task_limits.apply(settings.task_limits)?;
      }
      if unset_public_ip {
        settings.public_ip = None;
      }
      if unset_private_ip {
        settings.private_addr = None;
      }
      if unset_git_proxy {
        settings.git_proxy = None;
      }
      if unset_pull_proxy {
        settings.pull_proxy = None;
      }
      if unset_via {
        settings.via = None;
        settings.egress_strict = false;
      }
      if unset_github_mirror {
        settings.github_mirror = None;
      }
      if unset_renew_at {
        settings.renew_at = None;
      }
      if unset_traffic_quota {
        settings.traffic_quota_gb = None;
      }
      if unset_traffic_reset_day {
        settings.traffic_reset_day = None;
      }
      if unset_agent_memory {
        settings.agent_memory = None;
      }

      if unset_bg_bwlimit {
        settings.bg_bwlimit = None;
      }
      if let Some(limit) = bg_bwlimit {
        let limit = limit.trim();
        settings.bg_bwlimit =
          if limit.is_empty() || limit.eq_ignore_ascii_case("none") {
            None
          } else {
            Some(limit.to_string())
          };
      }
      if let Some(value) = agent_memory {
        settings.agent_memory = Some(value);
      }
      if let Some(region) = region {
        settings.region = Some(if region == "cn" {
          Region::Cn
        } else {
          Region::Overseas
        });
      }
      if let Some(ip) = public_ip {
        settings.public_ip =
          (!ip.trim().is_empty()).then(|| ip.trim().to_string());
      }
      if clear_mirrors {
        settings.registry_mirrors.clear();
      }
      for key in rm_mirror {
        if settings.registry_mirrors.remove(key.trim()).is_none() {
          return Err(
            ApiError::invalid(format!("镜像源 {key} 不存在")).into(),
          );
        }
      }
      for m in mirror {
        let (registry, list) =
          m.split_once('=').ok_or_else(|| {
            ApiError::invalid(format!(
              "--mirror {m} 格式不对，应为 docker.io=镜像源1,镜像源2"
            ))
          })?;
        let list: Vec<String> = list
          .split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(str::to_string)
          .collect();
        if list.is_empty() {
          settings.registry_mirrors.remove(registry.trim());
        } else {
          settings
            .registry_mirrors
            .insert(registry.trim().to_string(), list);
        }
      }
      if let Some(only) = mirrors_only {
        settings.mirrors_only = only;
      }
      if clear_lan_ips {
        settings.lan_addrs.clear();
      }
      for ip in rm_lan_ip {
        list_edits::remove_named(
          &mut settings.lan_addrs,
          ip.trim(),
          "局域网地址",
          String::as_str,
        )?;
      }
      for ip in lan_ip {
        let ip = ip.trim().to_string();
        if !settings.lan_addrs.contains(&ip) {
          settings.lan_addrs.push(ip);
        }
      }
      if clear_build_env {
        settings.build_env.clear();
      }
      if let Some(q) = traffic_quota_gb {
        settings.traffic_quota_gb = (q > 0).then_some(q);
      }
      if let Some(d) = traffic_reset_day {
        settings.traffic_reset_day = (d > 0).then_some(d);
      }
      if let Some(v) = renew_at {
        settings.renew_at =
          (!v.trim().is_empty()).then(|| v.trim().to_string());
      }
      if let Some(p) = git_proxy {
        let p = p.trim();
        if !p.is_empty() && !p.starts_with("http://") {
          return Err(
            ApiError::invalid(format!(
              "--git-proxy {p} 要以 http:// 开头"
            ))
            .into(),
          );
        }
        settings.git_proxy = (!p.is_empty()).then(|| p.to_string());
      }
      if let Some(p) = pull_proxy {
        let p = p.trim();
        if !p.is_empty() && !p.starts_with("http://") {
          return Err(
            ApiError::invalid(format!(
              "--pull-proxy {p} 要以 http:// 开头"
            ))
            .into(),
          );
        }
        settings.pull_proxy = (!p.is_empty()).then(|| p.to_string());
      }
      if let Some(e) = egress {
        settings.egress = parse_egress(&e)?;
      }
      if let Some(v) = via {
        let v = v.trim();
        settings.via = (!v.is_empty()).then(|| v.to_string());
        if settings.via.is_none() {
          settings.egress_strict = false;
        }
      }
      if let Some(strict) = strict {
        settings.egress_strict = strict;
      }
      if !egress_group.is_empty() || !rm_egress_group.is_empty() {
        let e = settings.egress.get_or_insert_with(Default::default);
        for group in rm_egress_group {
          e.groups.remove(&group);
        }
        for group in egress_group {
          let (name, domains) =
            group.split_once('=').ok_or_else(|| {
              ApiError::invalid("出口分组格式为 名称=域名,域名")
            })?;
          e.groups.insert(
            name.trim().into(),
            domains
              .split(',')
              .map(str::trim)
              .map(str::to_owned)
              .collect(),
          );
        }
        e.validate().map_err(ApiError::invalid)?;
      }
      if clear_tailscale_routes || !tailscale_route.is_empty() {
        settings.tailscale_routes = Some(tailscale_route);
      }
      if let Some(m) = github_mirror {
        let m = m.trim().trim_end_matches('/');
        if !m.is_empty() && !m.starts_with("https://") {
          return Err(
            ApiError::invalid(format!(
              "--github-mirror {m} 要以 https:// 开头"
            ))
            .into(),
          );
        }
        settings.github_mirror =
          (!m.is_empty()).then(|| m.to_string());
      }
      for key in rm_build_env {
        if settings.build_env.remove(key.trim()).is_none() {
          return Err(
            ApiError::invalid(format!("构建参数 {key} 不存在"))
              .into(),
          );
        }
      }
      for e in &build_env {
        let (k, v) = parse_kv(e, "--build-env")?;
        if v.is_empty() {
          settings.build_env.remove(&k);
        } else {
          settings.build_env.insert(k, v);
        }
      }
      set_private_network(
        &mut settings,
        private_ip.as_deref(),
        network.as_deref(),
      )?;
      if let Some(mode) = mode {
        settings.network_mode = match mode.as_str() {
          "tailscale" => Some(NetworkMode::Tailscale),
          "lan" => Some(NetworkMode::Lan),
          "public" => Some(NetworkMode::Public),
          _ => None,
        };
      }
      if let Some(user) = shell_user {
        settings.shell_user = (!user.is_empty()).then_some(user);
      }
      if let Some(enabled) = host_terminal {
        settings.host_terminal = enabled;
      }
      if let Some(enabled) = host_exec {
        settings.host_exec = enabled;
      }
      if let Some(enabled) = host_docker {
        settings.host_docker = enabled;
      }
      if let Some(enabled) = host_system {
        settings.host_system = enabled;
      }
      changes(
        c,
        vec![Change::UpdateServer { name, settings }],
        apply,
        j,
      )
      .await
    }
    ServerCmd::Baseline {
      name,
      timezone,
      swap_gb,
      sysctl,
      docker_log,
      journal_max,
      security_updates,
      copy_from,
      unset_timezone,
      unset_swap,
      unset_docker_log,
      unset_journal_max,
      unset_sysctl,
      apply,
    } => {
      let edits = timezone.is_some()
        || swap_gb.is_some()
        || !sysctl.is_empty()
        || docker_log.is_some()
        || journal_max.is_some()
        || security_updates.is_some()
        || copy_from.is_some()
        || unset_timezone
        || unset_swap
        || unset_docker_log
        || unset_journal_max
        || !unset_sysctl.is_empty();
      if !edits && !apply.apply {
        apply.check_read_only()?;
        #[derive(serde::Deserialize, serde::Serialize)]
        struct Report {
          diffs: Vec<String>,
          errors: Vec<String>,
        }
        let r: Report = c
          .post(
            &format!("/api/servers/{}/baseline/check", seg(&name)),
            &json!({}),
          )
          .await?;
        out(j, &r, |r| {
          if r.diffs.is_empty() && r.errors.is_empty() {
            println!("{name} 符合基线");
          }
          for d in &r.diffs {
            println!("差异  {d}");
          }
          for e in &r.errors {
            println!("问题  {e}");
          }
          if !r.diffs.is_empty() {
            println!("\n纠正：wharf server baseline {name} --apply");
          }
        });
        return Ok(());
      }
      let current: ServerView =
        c.get(&format!("/api/servers/{}", seg(&name))).await?;
      let mut settings = current.settings;
      let b = &mut settings.baseline;
      if let Some(from) = copy_from {
        let other: ServerView =
          c.get(&format!("/api/servers/{}", seg(&from))).await?;
        *b = other.settings.baseline;
      }
      if unset_timezone {
        b.timezone = None;
      }
      if unset_swap {
        b.swap_gb = None;
      }
      if unset_docker_log {
        b.docker_log_size = None;
        b.docker_log_files = None;
      }
      if unset_journal_max {
        b.journal_max = None;
      }
      for key in unset_sysctl {
        b.sysctl.remove(&key);
      }
      let text = |v: String| {
        let v = v.trim().to_string();
        (!v.is_empty()).then_some(v)
      };
      if let Some(tz) = timezone {
        b.timezone = text(tz);
      }
      if let Some(n) = swap_gb {
        b.swap_gb = (n > 0).then_some(n);
      }
      for kv in &sysctl {
        let (k, v) = parse_kv(kv, "--sysctl")?;
        if v.is_empty() {
          b.sysctl.remove(&k);
        } else {
          b.sysctl.insert(k, v);
        }
      }
      if let Some(d) = docker_log {
        match text(d) {
          None => {
            b.docker_log_size = None;
            b.docker_log_files = None;
          }
          Some(d) => {
            let (size, files) = match d.split_once(':') {
              Some((s, f)) => (
                s.to_string(),
                Some(f.parse::<u32>().map_err(|_| {
                  ApiError::invalid(format!(
                    "--docker-log {d} 格式不对，应为 20m:3"
                  ))
                })?),
              ),
              None => (d.clone(), None),
            };
            b.docker_log_size = Some(size);
            b.docker_log_files = files;
          }
        }
      }
      if let Some(m) = journal_max {
        b.journal_max = text(m);
      }
      if let Some(s) = security_updates {
        b.security_updates = match s.as_str() {
          "on" => Some(true),
          "off" => Some(false),
          _ => None,
        };
      }
      changes(
        c,
        vec![Change::UpdateServer { name, settings }],
        apply,
        j,
      )
      .await
    }
    ServerCmd::Onboard {
      name,
      copy_from,
      network,
      wait_online,
      apply,
    } => {
      onboard(
        c,
        &name,
        &copy_from,
        network.as_deref(),
        wait_online,
        apply,
        j,
      )
      .await
    }
    ServerCmd::Rename { name, to } => {
      let value: Value = c
        .put(
          &format!("/api/servers/{}", seg(&name)),
          &json!({"to":to}),
        )
        .await?;
      out(j, &value, |_| println!("服务器 {name} 已改名为 {to}"));
      Ok(())
    }
    ServerCmd::Rm { name, force, apply } => {
      let suffix = match (force, apply) {
        (true, true) => format!("?force=true&confirm={}", seg(&name)),
        (true, false) => "?force=true".into(),
        _ => String::new(),
      };
      let value: Value = c
        .delete(&format!("/api/servers/{}{suffix}", seg(&name)))
        .await?;
      out(j, &value, |value| {
        if force && !apply {
          println!(
            "退役预览 {name}：撤销 agent 接入，保留配置和历史。"
          );
          if let Some(references) = value["references"].as_array() {
            for reference in
              references.iter().filter_map(Value::as_str)
            {
              println!("  {reference}");
            }
          }
          println!(
            "确认后运行 wharf server rm {name} --force --apply"
          );
        } else if force {
          println!("服务器 {name} 已退役，配置与历史已保留");
        } else {
          println!("已删除服务器 {name}");
        }
      });
      Ok(())
    }
    ServerCmd::Upgrade { name, all } => match (name, all) {
      (Some(name), _) => {
        let r: ApplyResponse = c
          .post(
            &format!("/api/servers/{}/upgrade", seg(&name)),
            &json!({}),
          )
          .await?;
        finish_task(c, &r.run_id, true, j).await
      }
      (None, true) => upgrade_outdated(c, j).await,
      (None, false) => Err(
        ApiError::invalid("给出服务器名，或者用 --all")
          .suggest("wharf server upgrade --all")
          .into(),
      ),
    },
    ServerCmd::Prune {
      name,
      dry_run,
      keep_days,
      only,
      restore_days,
    } => {
      crate::server::prune(
        c,
        &name,
        crate::server::PruneOpts {
          dry_run,
          keep_days,
          only,
          restore_days,
        },
        j,
      )
      .await
    }
    ServerCmd::Image(cmd) => crate::server::image(c, cmd, j).await,
    ServerCmd::Ports(args) => crate::server::ports(c, args, j).await,
    ServerCmd::Recommend(args) => {
      crate::server::recommend(c, args, j).await
    }
    ServerCmd::Logs { name, logs } => {
      let path = format!("/api/servers/{}/agent-logs", seg(&name));
      show_logs(c, &path, &logs, j).await
    }
    ServerCmd::Disk { name, measure } => {
      let path = format!("/api/servers/{}/disk", seg(&name));
      let mut v: wharf_api_types::view::DiskView = if measure {
        c.post(&format!("{path}/measure"), &json!({})).await?
      } else {
        c.get(&path).await?
      };
      v.rows.sort_by_key(|r| std::cmp::Reverse(r.total));
      out(j, &v, |v| {
        if v.rows.is_empty() && v.ghost_files.is_empty() {
          println!("还没有测量结果，用 --measure 现在测一次");
          return;
        }
        let sz = |b: u64| {
          let b = b as f64;
          if b >= 1024.0 * 1024.0 * 1024.0 {
            format!("{:.1}G", b / 1024.0 / 1024.0 / 1024.0)
          } else {
            format!("{:.0}M", b / 1024.0 / 1024.0)
          }
        };
        if !v.rows.is_empty() {
          println!(
            "{:<24}{:>8}{:>8}{:>8}{:>8}{:>8}{:>10}",
            "服务",
            "合计",
            "数据",
            "日志",
            "数据卷",
            "可写层",
            "7 天增长"
          );
          for r in &v.rows {
            let name = if r.shared {
              format!("{}（共用卷）", r.name)
            } else {
              r.name.clone()
            };
            let week = match r.week {
              Some(w) if w >= 0 => format!("+{}", sz(w as u64)),
              Some(w) => format!("-{}", sz(w.unsigned_abs())),
              None => "-".into(),
            };
            println!(
              "{name:<24}{:>8}{:>8}{:>8}{:>8}{:>8}{week:>10}",
              sz(r.total),
              sz(r.data),
              sz(r.logs),
              sz(r.vols),
              sz(r.writable)
            );
          }
          for r in &v.rows {
            if let Some(hint) = &r.writable_hint {
              println!("提示 [{}]：{hint}", r.name);
            }
          }
        }
        if !v.ghost_files.is_empty() {
          println!(
            "\n未释放的已删除大文件（合计 {}，重启对应容器/进程可释放）：",
            sz(v.ghost_bytes)
          );
          for f in &v.ghost_files {
            let owner = match (&f.service, &f.container_name) {
              (Some(svc), Some(cname)) => format!("{svc}/{cname}"),
              (Some(svc), None) => svc.clone(),
              (None, Some(cname)) => cname.clone(),
              (None, None) => {
                format!("宿主机 pid={} {}", f.pid, f.process)
              }
            };
            println!(
              "  {:>8}  {:<28}  {}",
              sz(f.bytes),
              owner,
              f.path
            );
          }
        }
      });
      Ok(())
    }
    ServerCmd::Host { name } => {
      let v: wharf_api_types::agent::HostInfo =
        c.get(&format!("/api/servers/{}/host", seg(&name))).await?;
      out(j, &v, print::host);
      Ok(())
    }
  }
}

/// `--egress`：`off` 关闭，`all` 全部走，否则逗号分隔的预置分组名和域名。
fn parse_egress(
  v: &str,
) -> Result<Option<wharf_api_types::egress::EgressSpec>, CliError> {
  let v = v.trim();
  if v.is_empty() || v == "off" {
    return Ok(None);
  }
  let mut spec = wharf_api_types::egress::EgressSpec::default();
  for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
    match part {
      "all" => spec.all = true,
      p if p.contains('.') => spec.domains.push(p.to_lowercase()),
      p => spec.presets.push(p.to_string()),
    }
  }
  spec.validate().map_err(ApiError::invalid)?;
  Ok(Some(spec))
}

fn set_private_network(
  settings: &mut wharf_api_types::spec::ServerSettings,
  ip: Option<&str>,
  network: Option<&str>,
) -> Result<(), ApiError> {
  let network = network.map(|n| {
    if n == "overlay" {
      PrivateNetwork::Overlay
    } else {
      PrivateNetwork::Lan
    }
  });
  match (ip.map(str::trim), network) {
    (Some(""), Some(_)) => {
      return Err(ApiError::invalid(
        "清空 --private-ip 时不能同时指定 --network",
      ));
    }
    (Some(""), None) => settings.private_addr = None,
    (Some(ip), network) => {
      ip.parse::<std::net::IpAddr>().map_err(|_| {
        ApiError::invalid(format!("--private-ip {ip} 不是 IP 地址"))
      })?;
      let network = network
        .or_else(|| settings.private_addr.as_ref().map(|a| a.network))
        .unwrap_or(PrivateNetwork::Lan);
      settings.private_addr = Some(PrivateAddr {
        ip: ip.into(),
        network,
      });
    }
    (None, Some(network)) => {
      let addr = settings.private_addr.as_mut().ok_or_else(|| {
        ApiError::invalid("这台服务器还没有手动设置内网地址，请同时传 --private-ip")
          .with_hint("wharf server set <name> --private-ip <IP> --network overlay")
      })?;
      addr.network = network;
    }
    (None, None) => {}
  }
  Ok(())
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
