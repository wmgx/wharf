use std::{
  collections::{BTreeMap, BTreeSet},
  time::Duration,
};

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{ApplyResponse, Plan, PlanRequest, ServiceAction},
  spec::{
    Change, PortSpec, ServiceSpec, Source, UpdateIgnoreScope,
    UpdateIgnoreSpec, VolumeSpec, image_repo,
  },
  view::{
    AutoUpdateResult, DeploymentView, ImportPreview, ImportRequest,
    RollbackTarget, ServerView, ServiceView, Unmanaged,
  },
};

use super::{
  backup::finish_task,
  diff, list_edits,
  logs::{follow_logs, previous_log_reason, show_logs},
  output::{fmt_ms, out, out_quiet, pretty},
  plan_apply::{apply_prepared_plan, plan_batch, plan_output},
  route_advanced,
  run::changes,
  service_link,
};
use crate::{
  ApplyFlags, ServiceCmd,
  client::{CliError, CliResult, Client, seg},
  print,
};

// SERVICES

fn set_network_options(
  spec: &mut ServiceSpec,
  ops: &crate::DeployOps,
) -> CliResult<()> {
  if ops.compose_env || ops.no_compose_env {
    spec.compose_env = ops.compose_env;
  }
  if ops.self_refs || ops.no_self_refs {
    spec.self_refs = ops.self_refs;
  }
  if ops.inherit_lan {
    spec.lan = None;
  } else if ops.lan || ops.no_lan {
    spec.lan = Some(ops.lan);
  }
  for name in &ops.rm_network {
    spec.networks.remove(name);
  }
  for network in &ops.add_network {
    let (name, internal) = match network.split_once('=') {
      None => (network.as_str(), false),
      Some((name, "internal")) => (name, true),
      Some(_) => {
        return Err(
          ApiError::invalid("网络写成 NAME 或 NAME=internal").into(),
        );
      }
    };
    wharf_api_types::validate_name("网络", name)?;
    spec.networks.insert(
      name.into(),
      wharf_api_types::spec::NetworkAttachment { internal },
    );
  }
  for name in &ops.rm_extra_host {
    spec.extra_hosts.remove(&name.to_ascii_lowercase());
  }
  let mut added = BTreeMap::new();
  for mapping in &ops.add_extra_host {
    let error = || {
      ApiError::invalid("主机映射格式不对或名称重复")
        .with_hint("用 NAME=IP，每个名称只留一条映射")
    };
    let (name, ip) = mapping.split_once('=').ok_or_else(error)?;
    if added
      .insert(
        name.to_ascii_lowercase(),
        ip.parse().map_err(|_| error())?,
      )
      .is_some()
    {
      return Err(error().into());
    }
  }
  spec.extra_hosts.extend(added);
  Ok(())
}

pub(super) fn parse_kv(
  s: &str,
  what: &str,
) -> CliResult<(String, String)> {
  s.split_once('=')
    .map(|(k, v)| (k.trim().to_string(), v.to_string()))
    .filter(|(k, _)| !k.is_empty())
    .ok_or_else(|| {
      ApiError::invalid(format!("{what} {s} 格式不对，应为 名字=值"))
        .into()
    })
}

pub(super) fn parse_port(s: &str) -> CliResult<PortSpec> {
  let (name, value) = parse_kv(s, "--port")?;
  let bad = || {
    ApiError::invalid(format!(
      "--port {s} 格式不对，应为 http=80、http=80:20080，compose 来源写 http=:41773、UDP 写 game=27015/udp"
    ))
  };
  let (value, protocol) =
    value.rsplit_once('/').unwrap_or((&value, "tcp"));
  let udp = protocol.eq_ignore_ascii_case("udp");
  if !udp && !protocol.eq_ignore_ascii_case("tcp") {
    return Err(bad().into());
  }
  let (port, host) = match value.split_once(':') {
    Some((p, h)) => (p, Some(h)),
    None => (value, None),
  };
  // compose 来源只有宿主机端口，写成 `http=:41773`。
  let container = match port.trim() {
    "" => None,
    p => Some(p.parse().map_err(|_| bad())?),
  };
  Ok(PortSpec {
    udp,
    name,
    container,
    host: host
      .map(|h| h.trim().parse())
      .transpose()
      .map_err(|_| bad())?,
  })
}

pub(crate) fn reconcile_source_switch(
  spec: &mut ServiceSpec,
  source: Source,
  refresh_compose_ports: bool,
) {
  let was_compose = matches!(spec.source, Source::Compose { .. });
  let is_compose = matches!(source, Source::Compose { .. });
  if is_compose && !was_compose {
    spec.volumes.clear();
    spec.stop_grace_secs = None;
    spec.stop_signal = None;
    spec.command = None;
    spec.shm_size = None;
    spec.cap_add.clear();
    spec.ulimits.clear();
    spec.group_add.clear();
    spec.init = None;
    spec.hostname = None;
    spec.tmpfs.clear();
    spec.timezone = None;
    spec.log_max = None;
  }
  if matches!(source, Source::Build(_)) {
    spec.pull_policy = None;
  }
  if was_compose && !is_compose {
    spec.container_limits.clear();
    spec.container = None;
    spec.ports.clear();
  }
  if is_compose && (!was_compose || refresh_compose_ports) {
    spec.ports.clear();
  }
  spec.source = source;
}

pub(super) async fn service(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    ServiceCmd::Link(args) => service_link::run(c, args, j).await,
    ServiceCmd::Probe(args) => {
      crate::probe::service(c, args, j).await
    }
    ServiceCmd::Origin { name } => {
      let value: Value = c
        .get(&format!("/api/services/{}/origin", seg(&name)))
        .await?;
      out(j, &value, pretty);
      Ok(())
    }
    ServiceCmd::LogAlert {
      name,
      action,
      off,
      apply,
    } => {
      if off && action.is_some() {
        return Err(
          ApiError::invalid("--off 和 add/rm 二选一").into(),
        );
      }
      crate::service_checks::log(c, name, action, off, apply, j).await
    }
    ServiceCmd::PortCheck(args) => {
      crate::service_checks::port(c, args, j).await
    }
    ServiceCmd::Heartbeat(args) => {
      crate::service_checks::heartbeat(c, args, j).await
    }
    ServiceCmd::UnmanagedIgnore {
      server,
      project,
      container,
      undo,
    } => {
      crate::service_checks::ignore(
        c, &server, project, container, undo, j,
      )
      .await
    }
    ServiceCmd::UnmanagedRemove {
      server,
      project,
      container,
      volumes,
    } => {
      let value: Value = c.post(
        &format!("/api/servers/{}/unmanaged/remove", seg(&server)),
        &json!({ "project": project, "container": container, "volumes": volumes }),
      ).await?;
      out(j, &value, pretty);
      Ok(())
    }
    ServiceCmd::List(filters) => {
      let mut v: Vec<ServiceView> = c.get(&filters.path()).await?;
      for service in &mut v {
        wharf_api_types::filter_note(
          &mut service.note,
          &mut service.has_sealed_note,
          false,
        );
      }
      out(j, &v, |v| {
        for s in v {
          let mut extra = String::new();
          if let Some(dn) = &s.spec.display_name {
            extra.push_str(&format!("  「{dn}」"));
          }
          if let Some(group) = &s.spec.group {
            extra.push_str(&format!("  [组:{group}]"));
          }
          if let Some(primary) = &s.spec.primary_domain {
            extra.push_str(&format!("  [主域名:{primary}]"));
          }
          if s.spec.hidden {
            extra.push_str("  [隐藏]");
          }
          println!(
            "{:<14} {:<8} {}{}",
            s.name,
            s.spec.server,
            crate::print::service_state(s),
            extra
          );
        }
      });
      Ok(())
    }
    ServiceCmd::Note { name, args } => {
      crate::note::run(c, "service", &name, args, j).await
    }
    ServiceCmd::Show { name, reveal } => {
      let mut path = format!("/api/services/{}", seg(&name));
      if reveal {
        path.push_str("?reveal=true");
      }
      let mut v: ServiceView = c.get(&path).await?;
      wharf_api_types::filter_note(
        &mut v.note,
        &mut v.has_sealed_note,
        false,
      );
      out(j, &v, |v| {
        pretty(v);
        print::monitor_settings(v.spec.monitor.as_ref());
        if !v.risks.is_empty() {
          println!(
            "风险：{}",
            v.risks
              .iter()
              .map(|r| wharf_api_types::view::risk_text(r))
              .collect::<Vec<_>>()
              .join("、")
          );
        }
        print::container_diagnostics(&v.containers);
      });
      Ok(())
    }
    ServiceCmd::Shell { name, container } => {
      crate::shell_tty::service(c, &name, container.as_deref(), j)
        .await
    }
    ServiceCmd::Exec {
      name,
      container,
      args,
      command,
    } => {
      crate::exec_command::run(
        c, &name, true, container, args, command, j,
      )
      .await
    }
    ServiceCmd::Inspect { name, container } => {
      let mut path = format!("/api/services/{}/inspect", seg(&name));
      if let Some(container) = container {
        path.push_str(&format!("?container={}", seg(&container)));
      }
      let res: wharf_api_types::agent::ServiceInspectResult =
        c.get(&path).await?;
      out(j, &res, |r| {
        if r.containers.is_empty() {
          println!("服务 {} 当前没有容器", r.service);
          return;
        }
        for card in &r.containers {
          println!(
            "[{}] {} ({})  {}  {}",
            card.service, card.name, card.id, card.image, card.status
          );
          println!(
            "  restart={}  exit={}  oom={}  env={} 项（明文已剥离）",
            card.restart_count,
            card.exit_code,
            card.oom_killed,
            card.env_count
          );
          if let Some(rp) = &card.restart_policy {
            println!("  restart_policy={rp}");
          }
          if card.user.is_some() || card.working_dir.is_some() {
            println!(
              "  user={}  workdir={}",
              card.user.as_deref().unwrap_or("-"),
              card.working_dir.as_deref().unwrap_or("-")
            );
          }
          if !card.entrypoint.is_empty() {
            println!("  entrypoint={}", card.entrypoint.join(" "));
          }
          if !card.cmd.is_empty() {
            println!("  cmd={}", card.cmd.join(" "));
          }
          if card.memory_limit.is_some()
            || card.cpu_quota_milli.is_some()
            || card.pids_limit.is_some()
          {
            println!(
              "  limits: mem={}  cpu_milli={}  pids={}",
              card
                .memory_limit
                .map(|b| format!("{}MiB", b / (1024 * 1024)))
                .unwrap_or_else(|| "-".into()),
              card
                .cpu_quota_milli
                .map(|m| m.to_string())
                .unwrap_or_else(|| "-".into()),
              card
                .pids_limit
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".into())
            );
          }
          if !card.networks.is_empty() {
            let nets: Vec<String> = card
              .networks
              .iter()
              .map(|n| match &n.ip {
                Some(ip) => format!("{}({ip})", n.name),
                None => n.name.clone(),
              })
              .collect();
            println!("  networks={}", nets.join(", "));
          }
          if !card.ports.is_empty() {
            println!("  ports={}", card.ports.join(", "));
          }
          if !card.mounts.is_empty() {
            println!("  mounts:");
            for m in &card.mounts {
              let mode = if m.read_only { "ro" } else { "rw" };
              println!(
                "    [{}] {} -> {} ({mode})",
                m.kind, m.source, m.target
              );
            }
          }
          if card.privileged
            || card.read_only_rootfs
            || !card.cap_add.is_empty()
            || !card.cap_drop.is_empty()
          {
            println!(
              "  security: ro_rootfs={}  privileged={}  cap_add={:?}  cap_drop={:?}",
              card.read_only_rootfs,
              card.privileged,
              card.cap_add,
              card.cap_drop
            );
          }
          if !card.health_log.is_empty() {
            println!("  health_log:");
            for h in &card.health_log {
              println!(
                "    [exit={}] {} {}",
                h.exit_code,
                h.start.as_deref().unwrap_or("-"),
                h.output
              );
            }
          }
        }
      });
      Ok(())
    }
    ServiceCmd::Debug {
      name,
      container,
      image,
      mount_data,
      timeout,
      command,
    } => {
      let timeout_secs = timeout.unwrap_or(30);
      if !(1..=120).contains(&timeout_secs) {
        return Err(
          ApiError::invalid("超时必须在 1 到 120 秒之间").into(),
        );
      }
      let req = wharf_api_types::view::ServiceDebugRequest {
        container,
        image,
        mount_data,
        command,
        timeout_secs: Some(timeout_secs),
      };
      let res: wharf_api_types::view::ServiceDebugResponse = c
        .post_timeout(
          &format!("/api/services/{}/debug", seg(&name)),
          &req,
          Duration::from_secs(u64::from(timeout_secs) + 100),
        )
        .await?;
      if j {
        print::json(&res);
      } else {
        use std::io::Write as _;
        let _ = std::io::stdout().write_all(res.stdout.as_bytes());
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().write_all(res.stderr.as_bytes());
        let _ = std::io::stderr().flush();
        if res.truncated {
          eprintln!("\n[输出已截断]");
        }
      }
      if res.exit_code == 0 {
        Ok(())
      } else {
        Err(CliError::Exit(res.exit_code))
      }
    }
    ServiceCmd::Set {
      name,
      display_name,
      unset_display_name,
      group,
      unset_group,
      hidden,
      no_hidden,
      primary_domain,
      unset_primary_domain,
      apply,
    } => {
      let base = format!("/api/services/{}", seg(&name));
      if !(display_name.is_some()
        || unset_display_name
        || group.is_some()
        || unset_group
        || hidden
        || no_hidden
        || primary_domain.is_some()
        || unset_primary_domain)
      {
        apply.check_read_only()?;
        let view: ServiceView = c.get(&base).await?;
        let summary = json!({
          "service": view.name,
          "display_name": view.spec.display_name,
          "group": view.spec.group,
          "hidden": view.spec.hidden,
          "primary_domain": view.spec.primary_domain,
        });
        out(j, &summary, |_| {
          println!("服务：{}", view.name);
          println!(
            "展示名称：{}",
            view.spec.display_name.as_deref().unwrap_or("（未设置）")
          );
          println!(
            "分组：{}",
            view.spec.group.as_deref().unwrap_or("（未设置）")
          );
          println!(
            "隐藏：{}",
            if view.spec.hidden { "是" } else { "否" }
          );
          println!(
            "主域名：{}",
            view
              .spec
              .primary_domain
              .as_deref()
              .unwrap_or("（未设置）")
          );
        });
        return Ok(());
      }
      let mut spec = c.get::<ServiceView>(&base).await?.spec;
      if unset_display_name {
        spec.display_name = None;
      } else if let Some(dn) = display_name {
        spec.display_name = Some(dn);
      }
      if unset_group {
        spec.group = None;
      } else if let Some(g) = group {
        spec.group = Some(g);
      }
      if hidden {
        spec.hidden = true;
      } else if no_hidden {
        spec.hidden = false;
      }
      if unset_primary_domain {
        spec.primary_domain = None;
      } else if let Some(domain) = primary_domain {
        spec.primary_domain = Some(domain);
      }
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          name,
          spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Rename { source, target } => {
      plan_batch(
        c,
        ServiceAction::Rename { source, target },
        ApplyFlags::default(),
        j,
      )
      .await
    }
    ServiceCmd::Clone {
      source,
      target,
      server,
      copy_data,
    } => {
      plan_batch(
        c,
        ServiceAction::Clone {
          source,
          target,
          server,
          copy_data,
        },
        ApplyFlags::default(),
        j,
      )
      .await
    }
    ServiceCmd::ExportCompose { name, output } => {
      let view: wharf_api_types::view::ServiceComposeExport = c
        .get(&format!("/api/services/{}/export-compose", seg(&name)))
        .await?;
      if let Some(path) = output {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
          .write(true)
          .create_new(true)
          .open(&path)
          .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
              ApiError::new(ErrorCode::Conflict, "输出文件已存在")
                .with_hint("更换输出路径")
            } else {
              ApiError::invalid(format!("无法创建输出文件：{error}"))
            }
          })?;
        file.write_all(view.compose.as_bytes()).map_err(|error| {
          ApiError::invalid(format!("写入输出文件失败：{error}"))
        })?;
        if j {
          let mut result = json!(view);
          result["path"] = json!(path);
          out(j, &result, |_| {});
        } else if !print::is_quiet() {
          println!("{}", path.display());
        }
      } else {
        out(j, &view, |view| print!("{}", view.compose));
      }
      Ok(())
    }
    ServiceCmd::Render { name } => {
      let v: wharf_api_types::view::ServiceRenderView = c
        .get(&format!("/api/services/{}/render", seg(&name)))
        .await?;
      out(j, &v, |v| {
        for warning in &v.warnings {
          eprintln!("提醒：{warning}");
        }
        print!("{}", v.compose);
        if let Some(init) = &v.init_cmd {
          println!("# init_cmd:");
          for line in init.lines() {
            println!("# {line}");
          }
        }
      });
      Ok(())
    }
    ServiceCmd::Logs {
      names,
      tail,
      container,
      filters,
      follow: true,
      ..
    } => {
      let mut path = format!(
        "/api/services/{}/logs/stream?tail={tail}",
        seg(&names[0])
      );
      if let Some(container) = container {
        c.require_exec_v2_core().await?;
        path.push_str(&format!("&container={}", seg(&container)));
      }
      if filters.sanitize {
        path.push_str("&sanitize=true");
      }
      follow_logs(c, &path).await
    }
    ServiceCmd::Discover { server } => {
      let v: Vec<Unmanaged> = c
        .get(&format!("/api/servers/{}/unmanaged", seg(&server)))
        .await?;
      out(j, &v, |v| {
        if v.is_empty() {
          println!("{server} 上没有未纳管的容器");
        }
        for u in v {
          let (kind, what) = match (&u.project, &u.container) {
            (Some(p), _) => ("--project", p.as_str()),
            (_, Some(c)) => ("--container", c.as_str()),
            _ => continue,
          };
          let ignored =
            if u.ignored { "（已忽略）" } else { "" };
          println!("{kind} {what}{ignored}");
          for c in &u.containers {
            println!(
              "    {:<24} {:<10} {}",
              c.name, c.state, c.image
            );
          }
        }
      });
      Ok(())
    }
    ServiceCmd::Import {
      server,
      project,
      container,
      name,
      print,
      extract_secrets,
      secret_prefix,
      only_missing_secrets,
      overwrite_secrets,
      apply,
    } => {
      use wharf_api_types::view::SecretImportMode;
      let v: ImportPreview = c
        .post(
          "/api/import",
          &ImportRequest {
            server,
            project,
            container,
            name,
            extract_secrets,
            commit_secrets: extract_secrets && apply.apply,
            secret_prefix,
            secret_conflict: if only_missing_secrets {
              SecretImportMode::OnlyMissing
            } else if overwrite_secrets {
              SecretImportMode::Overwrite
            } else {
              SecretImportMode::FailOnConflict
            },
          },
        )
        .await?;
      if !apply.apply && !v.extracted_secrets.is_empty() {
        out(
          j,
          &wharf_api_types::view::ServiceImportPreview {
            import: v,
            hint: "确认后加 --apply 写入密钥并生成计划".into(),
          },
          |preview| {
            for item in &preview.import.extracted_secrets {
              println!("{}  {}", item.secret_name, item.action);
            }
            println!("{}", preview.hint);
          },
        );
        return Ok(());
      }
      if !j && !print::is_quiet() {
        println!("导入为服务 {}", v.name);
        for w in &v.warnings {
          println!("  提醒：{w}");
        }
        if print
          && let Source::Compose {
            content: Some(c), ..
          } = &v.spec.source
        {
          println!("{c}");
        }
      }
      let context = extract_secrets.then(|| ("import", json!(&v)));
      let req = PlanRequest {
        changes: vec![Change::UpsertService {
          no_defaults: true,
          pins: None,
          commit: None,
          migrate: None,
          name: v.name,
          spec: v.spec,
          adopt: v.adopt,
        }],
        note: apply.note.clone(),
        ..Default::default()
      };
      let plan: Plan = c
        .post(
          crate::plan_cmd::brief_path("/api/plan", apply.brief)
            .as_ref(),
          &req,
        )
        .await?;
      apply_prepared_plan(c, plan, apply, j, context).await
    }
    ServiceCmd::Stop {
      tag: Some(tag),
      apply,
      ..
    } => plan_batch(c, ServiceAction::Stop { tag }, apply, j).await,
    ServiceCmd::Update {
      tag: Some(tag),
      apply,
      ..
    } => plan_batch(c, ServiceAction::Update { tag }, apply, j).await,
    ServiceCmd::Restart { tag: Some(tag), .. } => {
      plan_batch(
        c,
        ServiceAction::Restart { tag },
        ApplyFlags::default(),
        j,
      )
      .await
    }
    ServiceCmd::Update {
      name, image, apply, ..
    } => {
      let name = name
        .ok_or_else(|| ApiError::invalid("请指定服务名或 --tag"))?;
      changes(
        c,
        vec![Change::RefreshImages { name, image }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Retag {
      name,
      image,
      tag,
      apply,
    } => {
      changes(
        c,
        vec![Change::RetagImage { name, image, tag }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::AutoUpdate {
      name,
      on,
      off,
      policy,
      allow_stateful,
      disallow_stateful,
      backup_before_update,
      no_backup_before_update,
      apply,
    } => {
      let mut spec = c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await?
        .spec;
      let opts = crate::service_checks::AutoUpdateEdit {
        on,
        off,
        policy,
        allow_stateful,
        disallow_stateful,
        backup_before_update,
        no_backup_before_update,
      };
      if !opts.has_edits() {
        apply.check_read_only()?;
        return crate::service_checks::show_auto_update(
          &name, &spec, j,
        );
      }
      crate::service_checks::apply_auto_update_opts(
        &mut spec, &opts,
      )?;
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::AutoUpdateRun => {
      let results: Vec<AutoUpdateResult> = c
        .post_timeout(
          "/api/updates/auto",
          &json!({}),
          Duration::from_secs(90 * 60),
        )
        .await?;
      out(j, &results, |results| {
        if results.is_empty() {
          println!("没有要自动更新的服务");
        }
        for result in results {
          let status = match result.status.as_str() {
            "updated" => "已更新",
            "failed" => "失败",
            _ => "跳过",
          };
          println!(
            "{}  {status}  {}",
            result.service,
            result.reason.as_deref().unwrap_or_default()
          );
        }
      });
      if results.iter().any(|r| r.status == "failed") {
        Err(CliError::Exit(1))
      } else {
        Ok(())
      }
    }
    ServiceCmd::Rollback {
      name,
      to,
      apply,
      allow_unpinned,
    } => {
      let path = format!(
        "/api/services/{}/rollback?{}allow_unpinned={}",
        seg(&name),
        to.map(|id| format!("to={id}&")).unwrap_or_default(),
        u8::from(allow_unpinned)
      );
      let target: RollbackTarget = c.get(&path).await?;
      if !j && !print::is_quiet() {
        println!(
          "回滚 {name} 到部署 #{}（{}）",
          target.deployment_id,
          target
            .deployed_at
            .with_timezone(&chrono::Local)
            .format("%m-%d %H:%M")
        );
        for warning in &target.warnings {
          eprintln!("提醒：{warning}");
        }
      }
      let refresh = allow_unpinned
        && target.commit.is_none()
        && matches!(&target.spec.source, Source::Build(build) if build.git.is_some());
      let mut edits = vec![Change::UpsertService {
        no_defaults: false,
        migrate: None,
        name: name.clone(),
        spec: target.spec,
        adopt: None,
        pins: target.pins,
        commit: target.commit,
      }];
      if refresh {
        edits.push(Change::RefreshImages { name, image: None });
      }
      changes(c, edits, apply, j).await
    }
    ServiceCmd::Timeline {
      name,
      limit,
      before,
    } => {
      let mut path = format!(
        "/api/services/{}/timeline?limit={limit}",
        seg(&name)
      );
      if let Some(before) = before {
        path.push_str(&format!("&before={before}"));
      }
      let v: wharf_api_types::view::Timeline = c.get(&path).await?;
      out(j, &v, |v| {
        for item in &v.items {
          let result = match item.ok {
            Some(true) => "成功",
            Some(false) => "失败",
            None => "",
          };
          println!(
            "{}  {}  {}  {}  {}",
            fmt_ms(item.at),
            item.kind,
            item.title,
            result,
            item.actor.as_deref().unwrap_or_default()
          );
          if let Some(detail) = item.detail.as_deref() {
            for line in detail.lines() {
              println!("    {line}");
            }
          }
        }
      });
      Ok(())
    }
    ServiceCmd::Logs {
      names,
      tail,
      follow: false,
      container,
      file,
      previous,
      previous_list,
      since,
      grep,
      errors,
      max_line,
      filters,
    } => {
      if file.is_some() && names.len() != 1 {
        return Err(
          ApiError::invalid("--file 每次只能查询一个服务").into(),
        );
      }
      if (previous.is_some() || previous_list) && names.len() != 1 {
        return Err(
          ApiError::invalid("查看重建前日志每次只能指定一个服务")
            .into(),
        );
      }
      if previous_list {
        let name = &names[0];
        let v: Value = c
          .get(&format!(
            "/api/services/{}/logs?previous_list=true",
            seg(name)
          ))
          .await?;
        out(j, &v, |v| {
          if let Some(entries) = v["entries"].as_array() {
            if entries.is_empty() {
              println!("服务 {name} 还没有留存的重建前日志");
            }
            for item in entries {
              let size =
                item["size_bytes"].as_u64().unwrap_or_default();
              println!(
                "#{}  {}  {}  {} KB",
                item["index"],
                fmt_ms(item["at"].as_i64().unwrap_or_default()),
                previous_log_reason(
                  item["reason"].as_str().unwrap_or_default()
                ),
                size.div_ceil(1024)
              );
            }
          }
        });
        return Ok(());
      }
      let args = crate::LogArgs {
        tail,
        since,
        grep,
        errors,
        max_line,
        filters,
      };
      let path = if let [name] = names.as_slice() {
        let mut path = format!("/api/services/{}/logs", seg(name));
        if let Some(index) = previous {
          path.push_str(&format!("?previous={index}"));
        } else if let Some(container) = container {
          c.require_exec_v2_core().await?;
          path.push_str(&format!("?container={}", seg(&container)));
        } else if let Some(file) = file {
          path.push_str(&format!("?file={}", seg(&file)));
        }
        path
      } else {
        format!(
          "/api/logs/services?services={}",
          seg(&names.join(","))
        )
      };
      show_logs(c, &path, &args, j).await
    }
    ServiceCmd::RestartSchedule {
      name,
      cron,
      skip_if_stopped,
      catch_up,
      unset_catch_up,
      off,
      apply,
    } => {
      use wharf_api_types::{
        spec::RestartSchedule, view::RestartScheduleView,
      };
      let base = format!("/api/services/{}", seg(&name));
      if !(off
        || cron.is_some()
        || skip_if_stopped.is_some()
        || catch_up.is_some()
        || unset_catch_up)
      {
        apply.check_read_only()?;
        let view: RestartScheduleView =
          c.get(&format!("{base}/restart-schedule")).await?;
        out(j, &view, pretty);
        return Ok(());
      }
      let mut spec = c.get::<ServiceView>(&base).await?.spec;
      if off {
        spec.restart_schedule = None;
      } else {
        let mut schedule =
          spec.restart_schedule.take().unwrap_or(RestartSchedule {
            cron: String::new(),
            skip_if_stopped: true,
            catch_up_mins: None,
          });
        if let Some(cron) = cron {
          schedule.cron = cron;
        }
        if schedule.cron.is_empty() {
          return Err(
            ApiError::invalid("用 --cron 设置重启时间表").into(),
          );
        }
        if let Some(skip) = skip_if_stopped {
          schedule.skip_if_stopped = skip;
        }
        if catch_up.is_some() || unset_catch_up {
          schedule.catch_up_mins = catch_up;
        }
        spec.restart_schedule = Some(schedule);
      }
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          name,
          spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Env(args) => crate::env_sync::run(c, args, j).await,
    ServiceCmd::Files { cmd: Some(cmd), .. } => {
      crate::files::run(c, cmd, j).await
    }
    ServiceCmd::Files { name, path, .. } => {
      let name = name.ok_or_else(|| {
        ApiError::invalid("请指定服务名")
          .suggest("wharf service files --help")
      })?;
      crate::files::list(c, &name, path.as_deref().unwrap_or(""), j)
        .await
    }
    ServiceCmd::Download {
      name,
      path,
      output,
      force,
    } => {
      crate::files::download(c, &name, &path, output, force, j).await
    }
    ServiceCmd::Upload { name, local, path } => {
      crate::files::upload(c, &name, &local, &path, j).await
    }
    ServiceCmd::Sessions { name, end } => {
      let encoded = seg(&name);
      if let Some(target) = end {
        let path = if target.is_empty() {
          format!("/api/services/{encoded}/sessions")
        } else {
          format!("/api/services/{encoded}/sessions/{}", seg(&target))
        };
        let value: Value = c.delete(&path).await?;
        let killed = value["killed"].as_u64().unwrap_or(0);
        out(j, &value, |_| {
          if target.is_empty() {
            println!("已结束服务 {name} 的 {killed} 个终端会话");
          } else {
            println!(
              "已结束服务 {name} 的终端会话 {target}（{killed} 个）"
            );
          }
        });
      } else {
        let rows: Vec<wharf_api_types::agent::ServiceSession> =
          c.get(&format!("/api/services/{encoded}/sessions")).await?;
        out(j, &rows, |rows| {
          if rows.is_empty() {
            println!("服务 {name} 当前没有活跃的容器终端会话");
            return;
          }
          for row in rows {
            let comp = row.service.as_deref().unwrap_or("-");
            let state = match row.idle_secs {
              Some(secs) => format!("无人连接，已闲置 {secs}s"),
              None => format!("{} 个终端连接中", row.attached),
            };
            println!("{}  ({comp})  {state}", row.container);
          }
        });
      }
      Ok(())
    }
    ServiceCmd::Repair {
      name,
      status,
      exit,
      timeout,
      command,
    } => {
      use wharf_api_types::view::{RepairView, ServiceRepairRequest};
      let path = format!("/api/services/{}/repair", seg(&name));
      let response: RepairView = if status {
        c.get(&path).await?
      } else {
        let request = if exit {
          ServiceRepairRequest::Exit
        } else if command.is_empty() {
          ServiceRepairRequest::Start
        } else {
          ServiceRepairRequest::Exec {
            command: crate::exec_command::read_exec_source(
              command, None,
            )?,
            timeout_secs: timeout,
          }
        };
        c.post(&path, &request).await?
      };
      out(j, &response, |view| {
        if let Some(execution) = &view.execution {
          print!("{}", execution.stdout);
          eprint!("{}", execution.stderr);
        } else {
          pretty(view);
        }
      });
      if let Some(execution) = response.execution
        && execution.exit_code != 0
      {
        return Err(CliError::Exit(if j {
          1
        } else {
          execution.exit_code
        }));
      }
      Ok(())
    }
    ServiceCmd::CrashGuard { name, on, off } => {
      if on || off {
        return changes(
          c,
          vec![Change::SetCrashGuard { name, enabled: on }],
          ApplyFlags::default(),
          j,
        )
        .await;
      }
      let view: wharf_api_types::view::CrashGuardView = c
        .get(&format!("/api/services/{}/crash-guard", seg(&name)))
        .await?;
      out(j, &view, pretty);
      Ok(())
    }
    ServiceCmd::Stop { .. } | ServiceCmd::Start { .. } => {
      let (name, apply, stopped) = match cmd {
        ServiceCmd::Stop { name, apply, .. } => {
          let name = name.ok_or_else(|| {
            ApiError::invalid("请指定服务名或 --tag")
          })?;
          (name, apply, true)
        }
        ServiceCmd::Start { name, apply } => (name, apply, false),
        _ => unreachable!(),
      };
      let v: ServiceView =
        c.get(&format!("/api/services/{}", seg(&name))).await?;
      if !stopped
        && v
          .status
          .as_ref()
          .is_some_and(|status| status.recovery.is_some())
      {
        return plan_batch(
          c,
          ServiceAction::ResumeProtected { service: name },
          apply,
          j,
        )
        .await;
      }
      let spec = ServiceSpec { stopped, ..v.spec };
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Restart {
      name, container, ..
    } => {
      let name = name
        .ok_or_else(|| ApiError::invalid("请指定服务名或 --tag"))?;
      if container.is_some() {
        c.require_exec_v2_core().await?;
      }
      let r: ApplyResponse = c
        .post(
          &format!("/api/services/{}/restart", seg(&name)),
          &container
            .map_or_else(|| json!({}), |c| json!({"container": c})),
        )
        .await?;
      finish_task(c, &r.run_id, true, j).await
    }
    ServiceCmd::History { name } => {
      let v: Vec<DeploymentView> = c
        .get(&format!("/api/services/{}/deployments", seg(&name)))
        .await?;
      out_quiet(
        j,
        &v,
        |v| v.iter().map(|d| d.id.to_string()).collect(),
        |v| {
          for d in v {
            let images = format_deployment_images(d);
            println!(
              "#{} {} {} {}  {}",
              d.id,
              d.created_at.format("%m-%d %H:%M"),
              d.server,
              d.run_id,
              if d.started {
                images.join(" ")
              } else {
                format!("未启动 {}", images.join(" "))
              }
            );
          }
        },
      );
      Ok(())
    }
    ServiceCmd::Deploy {
      name,
      container,
      image,
      compose,
      from_run,
      compose_url,
      server,
      port,
      add_port,
      rm_port,
      add_tag,
      rm_tag,
      clear_ports,
      env,
      unset_env,
      clear_env,
      start_timeout,
      health_path,
      volume,
      unset_volume,
      unset_start_timeout,
      build,
      ops,
      apply,
    } => {
      let mut existing = match c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await
      {
        Ok(view) => Some(view),
        Err(CliError::Api(e)) if e.code == ErrorCode::NotFound => {
          None
        }
        Err(e) => return Err(e),
      };
      let tags =
        (!add_tag.is_empty() || !rm_tag.is_empty()).then(|| {
          Change::EditServiceTags {
            name: name.clone(),
            add: add_tag,
            remove: rm_tag,
          }
        });
      if let Some(view) = &mut existing
        && !(image.is_some()
          || compose.is_some()
          || from_run.is_some()
          || compose_url.is_some()
          || container.is_some()
          || server.is_some()
          || !port.is_empty()
          || !add_port.is_empty()
          || !rm_port.is_empty()
          || clear_ports
          || clear_env
          || !env.is_empty()
          || !unset_env.is_empty()
          || start_timeout.is_some()
          || unset_start_timeout
          || health_path.is_some()
          || !volume.is_empty()
          || !unset_volume.is_empty()
          || build.has_edits()
          || ops.stop_grace.is_some()
          || ops.unset_stop_grace
          || ops.stop_signal.is_some()
          || ops.unset_stop_signal
          || ops.init_cmd.is_some()
          || ops.unset_init_cmd
          || ops.init_timeout.is_some()
          || !ops.add_extra_log.is_empty()
          || !ops.rm_extra_log.is_empty()
          || ops.clear_extra_logs
          || !ops.add_wait_for.is_empty()
          || !ops.rm_wait_for.is_empty()
          || ops.clear_wait_for
          || ops.wait_for_timeout.is_some()
          || ops.unset_wait_for_timeout
          || ops.lan
          || ops.no_lan
          || ops.inherit_lan
          || ops.self_refs
          || ops.no_self_refs
          || !ops.add_extra_host.is_empty()
          || !ops.rm_extra_host.is_empty()
          || !ops.add_network.is_empty()
          || !ops.rm_network.is_empty()
          || ops.compose_env
          || ops.no_compose_env
          || !ops.add_host_volume.is_empty()
          || !ops.rm_host_volume.is_empty()
          || ops.user.is_some()
          || ops.unset_user
          || !ops.volume_owner.is_empty()
          || !ops.unset_volume_owner.is_empty()
          || ops.use_egress
          || ops.no_use_egress
          || ops.no_defaults
          || ops.runtime.has_edits())
      {
        if let Some(tags) = tags {
          return changes(c, vec![tags], apply, j).await;
        }
        apply.check_read_only()?;
        wharf_api_types::filter_note(
          &mut view.note,
          &mut view.has_sealed_note,
          false,
        );
        out(j, view, pretty);
        return Ok(());
      }
      let existing = existing.map(|view| view.spec);
      let first_port = port
        .first()
        .or_else(|| add_port.first())
        .map(|p| parse_port(p))
        .transpose()?
        .and_then(|p| p.container)
        .or_else(|| existing.as_ref()?.ports.first()?.container);
      let mut built = crate::deploy::source(
        c,
        &name,
        &build,
        existing.as_ref().map(|s| &s.source),
        first_port,
        j,
      )
      .await?;
      let detected =
        built.as_mut().and_then(|built| built.detected.take());
      let default_port = built.as_ref().map(|b| b.default_port);
      let draft = match &from_run {
        Some(command) => {
          let d: wharf_api_types::view::ServiceDraft = c
            .post(
              "/api/convert/docker-run",
              &wharf_api_types::view::DockerRunRequest {
                command: command.clone(),
                name: Some(name.clone()),
              },
            )
            .await?;
          if !j && !print::is_quiet() {
            for w in &d.warnings {
              eprintln!("提醒：{w}");
            }
          }
          Some(d)
        }
        None => None,
      };
      let url_compose = match &compose_url {
        Some(url) => {
          Some(crate::deploy::fetch_compose(url, j).await?)
        }
        None => None,
      };
      let refresh_ports = compose.is_some();
      let source = match (image, compose, built) {
        (_, _, Some(b)) => Some(b.source),
        _ if draft.is_some() => {
          draft.as_ref().map(|d| d.source.clone())
        }
        _ if url_compose.is_some() => Some(Source::Compose {
          content: url_compose,
          file: None,
        }),
        (Some(image), _, _) => Some(Source::Image(image)),
        (None, Some(path), _) => Some(Source::Compose {
          content: Some(std::fs::read_to_string(&path).map_err(
            |e| {
              ApiError::invalid(format!(
                "读取 {}：{e}",
                path.display()
              ))
            },
          )?),
          file: None,
        }),
        (None, None, None) => None,
      };
      let is_new = existing.is_none();
      let mut spec = match existing {
        Some(spec) => spec,
        None => {
          let source = source.clone().ok_or_else(|| {
            ApiError::invalid(format!("服务 {name} 不存在，新建时需要 --image、--compose、--from-run、--compose-url、--dir 或 --git"))
              .suggest(format!("wharf service deploy {name} --image traefik/whoami --port http=80"))
          })?;
          let server = match server.clone() {
            Some(s) => s,
            None => pick_server(c).await?,
          };
          ServiceSpec {
            server,
            source,
            ports: vec![],
            env: BTreeMap::new(),
            volumes: vec![],
            backup: None,
            stopped: false,
            actions: None,
            monitor: None,
            start_timeout_secs: None,
            log_alerts: vec![],
            port_checks: Default::default(),
            heartbeat: None,
            limits: None,
            auto_update: false,
            auto_update_policy: None,
            auto_update_allow_stateful: false,
            auto_update_backup: false,
            update_ignore: vec![],
            container: None,
            files: vec![],
            stop_grace_secs: None,
            stop_signal: None,
            init_cmd: None,
            init_timeout_secs: None,
            tags: Default::default(),
            crash_guard: false,
            lan: None,
            extra_hosts: Default::default(),
            self_refs: false,
            compose_env: false,
            user: None,
            use_egress: false,
            networks: Default::default(),
            command: Default::default(),
            shm_size: Default::default(),
            cap_add: Default::default(),
            ulimits: Default::default(),
            init: Default::default(),
            group_add: Default::default(),
            hostname: Default::default(),
            tmpfs: Default::default(),
            timezone: Default::default(),
            pull_policy: Default::default(),
            log_max: Default::default(),
            container_limits: Default::default(),
            extra_logs: Vec::new(),
            wait_for: Default::default(),
            wait_for_timeout_secs: None,
            restart_schedule: None,
            display_name: None,
            group: None,
            hidden: false,
            primary_domain: None,
            links: Default::default(),
          }
        }
      };
      let was_compose = matches!(spec.source, Source::Compose { .. });
      if let Some(source) = source {
        reconcile_source_switch(
          &mut spec,
          source,
          refresh_ports && port.is_empty(),
        );
      }
      ops.runtime.apply(&mut spec)?;
      if unset_start_timeout || start_timeout.is_some() {
        spec.start_timeout_secs =
          start_timeout.filter(|seconds| *seconds != 0);
      }
      if let Some(path) = health_path {
        spec.monitor.get_or_insert_with(Default::default).path = path;
      }
      if let Some(server) = server {
        spec.server = server;
      }
      set_network_options(&mut spec, &ops)?;
      if ops.use_egress || ops.no_use_egress {
        spec.use_egress = ops.use_egress;
      }
      if ops.unset_user || ops.user.is_some() {
        spec.user.clone_from(&ops.user);
      }
      if ops.unset_stop_grace || ops.stop_grace.is_some() {
        spec.stop_grace_secs = ops.stop_grace.filter(|n| *n != 0);
      }
      if ops.unset_stop_signal {
        spec.stop_signal = None;
      }
      if let Some(signal) = ops.stop_signal {
        spec.stop_signal = if signal.is_empty() {
          None
        } else {
          Some(wharf_api_types::compose::normalize_stop_signal(
            &signal,
          )?)
        };
      }
      spec.wait_for.retain(|key, _| {
        !ops.clear_wait_for && !ops.rm_wait_for.contains(key)
      });
      for key in &ops.rm_wait_for {
        wharf_api_types::validate_name("等待条件", key)?;
      }
      for raw in &ops.add_wait_for {
        use wharf_api_types::spec::WaitCondition;
        let invalid = || {
          ApiError::invalid(
            "等待条件须写成 KEY=service:NAME、KEY=tcp:NAME.PORT 或 KEY=dns:HOST",
          )
        };
        let (key, value) = raw.split_once('=').ok_or_else(invalid)?;
        let (kind, value) =
          value.split_once(':').ok_or_else(invalid)?;
        if ops.rm_wait_for.iter().any(|removed| removed == key) {
          return Err(
            ApiError::invalid(format!(
              "不能同时添加和删除等待条件 {key}"
            ))
            .into(),
          );
        }
        let condition = match kind {
          "service" => WaitCondition::Service {
            service: value.into(),
          },
          "tcp" => {
            let (service, port) =
              value.split_once('.').ok_or_else(invalid)?;
            WaitCondition::Tcp {
              service: service.into(),
              port: port.into(),
            }
          }
          "dns" => WaitCondition::Dns { host: value.into() },
          _ => return Err(invalid().into()),
        };
        spec.wait_for.insert(key.into(), condition);
      }
      if ops.unset_wait_for_timeout || ops.wait_for_timeout.is_some()
      {
        spec.wait_for_timeout_secs = ops.wait_for_timeout;
      }
      wharf_api_types::spec::validate_wait_for(&spec)?;
      for path in ops.add_extra_log.iter().chain(&ops.rm_extra_log) {
        wharf_api_types::spec::validate_extra_log_path(path)?;
      }
      if let Some(path) = ops
        .add_extra_log
        .iter()
        .find(|path| ops.rm_extra_log.contains(path))
      {
        return Err(
          ApiError::invalid(format!(
            "不能同时添加和删除日志文件 {path}"
          ))
          .into(),
        );
      }
      spec.extra_logs.retain(|path| {
        !ops.clear_extra_logs && !ops.rm_extra_log.contains(path)
      });
      for path in &ops.add_extra_log {
        if !spec.extra_logs.contains(path) {
          spec.extra_logs.push(path.clone());
        }
      }
      if let Some(secs) = ops.init_timeout {
        spec.init_timeout_secs = (secs != 0).then_some(secs);
      }
      if ops.unset_init_cmd {
        spec.init_cmd = None;
        spec.init_timeout_secs = None;
      }
      if let Some(cmd) = ops.init_cmd {
        if cmd.is_empty() {
          spec.init_cmd = None;
          spec.init_timeout_secs = None;
        } else {
          spec.init_cmd = Some(cmd);
        }
      }
      let warnings = draft
        .as_ref()
        .map(|d| d.warnings.clone())
        .unwrap_or_default();
      if let Some(d) = draft {
        spec.ports = d.ports;
        spec.env = d.env;
        spec.container = None;
        spec.volumes = d.volumes;
        spec.limits = d.limits;
      }
      if let Some(container) = container {
        spec.container = Some(container);
      }
      list_edits::apply_port_edits(
        &mut spec.ports,
        &port,
        &add_port,
        &rm_port,
        clear_ports,
      )?;
      if clear_ports || !port.is_empty() || !rm_port.is_empty() {
        spec.port_checks.retain(|name, _| {
          spec.ports.iter().any(|port| &port.name == name)
        });
      }
      if !clear_ports
        && rm_port.is_empty()
        && (is_new && default_port.is_some() || was_compose)
        && !matches!(spec.source, Source::Compose { .. })
        && spec.ports.is_empty()
        && from_run.is_none()
      {
        let p = default_port
          .unwrap_or_else(|| crate::deploy::ExposedPort::tcp(8080));
        spec.ports = vec![PortSpec {
          name: if p.udp { "udp" } else { "http" }.into(),
          container: Some(p.port),
          host: None,
          udp: p.udp,
        }];
      }
      if clear_env {
        spec.env.clear();
      }
      for k in &unset_env {
        spec.env.remove(k);
      }
      for e in &env {
        let (k, v) = parse_kv(e, "--env")?;
        spec.env.insert(k, v);
      }
      for name in unset_volume {
        let index = spec
          .volumes
          .iter()
          .position(|v| v.name == name)
          .ok_or_else(|| {
            ApiError::invalid(format!("数据卷 {name} 不存在"))
          })?;
        spec.volumes.remove(index);
      }
      for arg in &volume {
        let mut v = parse_volume_arg(arg)?;
        if let Some(old) =
          spec.volumes.iter().find(|old| old.name == v.name)
        {
          v.owner.clone_from(&old.owner);
        }
        spec.volumes.retain(|x| x.name != v.name);
        spec.volumes.push(v);
      }
      set_volume_owners(
        &mut spec,
        &ops.volume_owner,
        &ops.unset_volume_owner,
      )?;
      set_host_volumes(
        &mut spec,
        &ops.add_host_volume,
        &ops.rm_host_volume,
      )?;
      let req = PlanRequest {
        changes: std::iter::once(Change::UpsertService {
          no_defaults: ops.no_defaults || from_run.is_some(),
          name,
          spec,
          adopt: None,
          pins: None,
          commit: None,
          migrate: None,
        })
        .chain(tags)
        .collect(),
        ..Default::default()
      };
      plan_output(c, req, apply, j, warnings, detected).await
    }
    ServiceCmd::AdoptData {
      name,
      mount,
      rename,
      apply,
    } => {
      use wharf_api_types::adopt_data::AdoptMountSpec;
      let mut renames = BTreeSet::new();
      for (path, _) in &rename {
        if !renames.insert(path) {
          return Err(ApiError::invalid("重复的 --rename").into());
        }
      }
      let mounts = mount
        .into_iter()
        .map(|path| (path, None))
        .chain(
          rename
            .into_iter()
            .map(|(path, volume)| (path, Some(volume))),
        )
        .map(|(path, volume_name)| AdoptMountSpec {
          target: path.starts_with('/').then(|| path.clone()),
          source: Some(path),
          rename_only: volume_name.is_some(),
          volume_name,
        })
        .collect();
      changes(
        c,
        vec![Change::AdoptData {
          service: name,
          mounts,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Move {
      name,
      to,
      abort,
      bwlimit,
      apply,
    } => {
      let view = c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await?;
      let mut spec = view.spec;
      let to = if abort {
        let migration = view.migration.ok_or_else(|| {
          ApiError::invalid(format!(
            "服务 {name} 当前没有进行中的迁移"
          ))
        })?;
        if migration.phase == "up_done" {
          return Err(ApiError::invalid(format!("服务 {name} 已在 {} 启动成功，不能直接撤销；如需迁回请执行 wharf service move {name} --to {}", migration.to, migration.from)).into());
        }
        migration.from
      } else {
        to.ok_or_else(|| {
          ApiError::invalid("需要指定 --to 或 --abort")
        })?
      };
      if spec.server == to {
        return Err(
          ApiError::invalid(format!("服务 {name} 已经在 {to} 上"))
            .into(),
        );
      }
      spec.server = to;
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: bwlimit.map(|value| {
            wharf_api_types::spec::MigrateOptions {
              bwlimit: Some(value),
            }
          }),
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::UpdateIgnore {
      name,
      image,
      all,
      major,
      clear,
      apply,
    } => {
      let mut spec = c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await?
        .spec;
      if !all && !major && !clear {
        apply.check_read_only()?;
        out(j, &spec.update_ignore, |rules| {
          for rule in rules {
            println!(
              "{}  {}",
              rule.image,
              match rule.scope {
                UpdateIgnoreScope::All => "全部",
                UpdateIgnoreScope::Major => "大版本",
              }
            );
          }
        });
        return Ok(());
      }
      if clear {
        spec
          .update_ignore
          .retain(|r| image.as_ref().is_some_and(|i| &r.image != i));
      } else {
        let image = match image {
          Some(image) => image,
          None => infer_ignore_image(&spec.source)?,
        };
        let scope = if all {
          UpdateIgnoreScope::All
        } else {
          UpdateIgnoreScope::Major
        };
        spec.update_ignore.retain(|rule| rule.image != image);
        spec.update_ignore.push(UpdateIgnoreSpec { image, scope });
        spec.update_ignore.sort();
      }
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Actions(args) => crate::x::bind(c, args, j).await,
    ServiceCmd::Monitor {
      name,
      start_timeout,
      path,
      port,
      expect,
      keyword,
      header,
      unset_header,
      clear_headers,
      interval,
      retries,
      off,
      on,
      unset_port,
      unset_expect,
      unset_keyword,
      unset_start_timeout,
      apply,
    } => {
      let view = c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await?;
      let mut spec = view.spec;
      let edit_monitor = off
        || on
        || unset_port
        || unset_expect
        || unset_keyword
        || path.is_some()
        || port.is_some()
        || expect.is_some()
        || keyword.is_some()
        || !header.is_empty()
        || !unset_header.is_empty()
        || clear_headers
        || interval.is_some()
        || retries.is_some();
      if !edit_monitor
        && start_timeout.is_none()
        && !unset_start_timeout
      {
        apply.check_read_only()?;
        return crate::service_checks::show_monitor(
          &name,
          &spec,
          view.monitor.as_ref(),
          j,
        );
      }
      if unset_start_timeout || start_timeout.is_some() {
        spec.start_timeout_secs =
          start_timeout.filter(|seconds| *seconds != 0);
      }
      let enable = on
        || path.is_some()
        || port.as_ref().is_some_and(|p| !p.trim().is_empty())
        || expect.is_some_and(|code| code != 0)
        || keyword.as_ref().is_some_and(|k| !k.is_empty())
        || !header.is_empty()
        || interval.is_some_and(|secs| secs != 0)
        || retries.is_some();
      if edit_monitor && (off || enable || spec.monitor.is_some()) {
        if off {
          spec.monitor = None;
        } else {
          let m = spec.monitor.get_or_insert_with(Default::default);
          if let Some(path) = path {
            m.path = path;
          }
          if unset_port || port.is_some() {
            m.port = port.filter(|port| !port.trim().is_empty());
          }
          if unset_expect || expect.is_some() {
            m.expect = expect.filter(|expect| *expect != 0);
          }
          if unset_keyword || keyword.is_some() {
            m.keyword = keyword.filter(|keyword| !keyword.is_empty());
          }
          if let Some(secs) = interval {
            m.interval_secs = (secs != 0).then_some(secs);
          }
          if retries.is_some() {
            m.retries = retries;
          }
          if clear_headers {
            m.headers.clear();
          }
          for key in unset_header {
            m.headers
              .retain(|old, _| !old.eq_ignore_ascii_case(&key));
          }
          for item in header {
            let split = item.find([':', '=']).ok_or_else(|| {
              ApiError::invalid(
                "请求头要写成 Key: Value 或 Key=Value",
              )
            })?;
            let (key, value) =
              (item[..split].trim(), item[split + 1..].trim());
            m.headers.retain(|old, _| !old.eq_ignore_ascii_case(key));
            m.headers.insert(key.to_string(), value.to_string());
          }
        }
      }
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Limits {
      name,
      container,
      limits,
      off,
      apply,
    } => {
      let mut spec = c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await?
        .spec;
      let editing = off || limits.has_edits();
      if !editing {
        apply.check_read_only()?;
      }
      if !editing && container.is_none() {
        out(
          j,
          &crate::runtime_options::LimitView {
            service: &name,
            container: None,
            limits: spec.limits,
            effective: None,
          },
          pretty,
        );
        return Ok(());
      }
      if let Source::Compose { content, .. } = &spec.source {
        let components = wharf_api_types::compose::parse_compose(
          content.as_deref().unwrap_or_default(),
        )?;
        let component = crate::runtime_options::select_component(
          &components,
          container.as_deref(),
        )?;
        let legacy_target = spec.container.as_deref().map_or_else(
          || {
            components["services"]
              .as_mapping()
              .is_some_and(|services| services.len() == 1)
          },
          |target| target == component,
        );
        let declared =
          spec.container_limits.get(component).cloned().or_else(
            || legacy_target.then(|| spec.limits.clone()).flatten(),
          );
        if !editing {
          let rows: Vec<wharf_api_types::resources::UsageRow> = c
            .get(&format!(
              "/api/metrics/top?service={}&containers=true",
              seg(&name)
            ))
            .await?;
          let effective = rows
            .iter()
            .flat_map(|row| &row.components)
            .find(|row| row.name == component)
            .map(|row| crate::runtime_options::EffectiveLimits {
              memory_bytes: row.memory_limit,
              cpu_milli: row.cpu_limit_milli,
              pids: row.pids_limit,
            });
          out(
            j,
            &crate::runtime_options::LimitView {
              service: &name,
              container: Some(component),
              limits: declared,
              effective,
            },
            pretty,
          );
          return Ok(());
        }
        let updated =
          if off { None } else { limits.apply(declared)? };
        if legacy_target {
          spec.limits = None;
        }
        if let Some(updated) = updated {
          spec.container_limits.insert(component.into(), updated);
        } else {
          spec.container_limits.remove(component);
        }
      } else {
        if container.is_some() {
          return Err(
            ApiError::invalid("--container 只用于 Compose 来源")
              .into(),
          );
        }
        spec.limits = if off {
          None
        } else {
          limits.apply(spec.limits)?
        };
      }
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::File { cmd: Some(cmd), .. } => {
      diff::run_service_file_diff(c, cmd, j).await
    }
    ServiceCmd::File {
      cmd: None,
      name,
      container,
      path,
      file,
      raw,
      rm,
      metadata,
      apply,
    } => {
      let name = name.ok_or_else(|| {
        ApiError::invalid("请指定服务名")
          .suggest("wharf service file --help")
      })?;
      let mut spec = c
        .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
        .await?
        .spec;
      let Some(path) = path else {
        apply.check_read_only()?;
        let list: Vec<Value> = spec
          .files
          .iter()
          .map(
            |f| json!({ "path": f.path, "bytes": f.content.len(), "init_only": f.init_only,
              "mode": f.mode, "owner": f.owner, "on_change": f.on_change.as_deref().unwrap_or("recreate") }),
          )
          .collect();
        out(j, &list, |l| {
          if l.is_empty() {
            println!("服务 {name} 没有配置文件");
          }
          for f in l {
            println!(
              "{}  {} 字节",
              f["path"].as_str().unwrap_or(""),
              f["bytes"]
            );
          }
        });
        return Ok(());
      };
      let missing = || -> CliError {
        ApiError::not_found(format!(
          "服务 {name} 没有配置文件 {path}"
        ))
        .suggest(format!("wharf service file {name}"))
        .into()
      };
      if rm {
        let before = spec.files.len();
        spec.files.retain(|f| f.path != path);
        if spec.files.len() == before {
          return Err(missing());
        }
      } else if file.is_some() || metadata.has_edits() {
        let previous = spec.files.iter().position(|f| f.path == path);
        let mut next =
          previous.map(|index| spec.files[index].clone());
        if let Some(src) = file {
          let content = (if src == "-" {
            std::io::read_to_string(std::io::stdin())
          } else {
            std::fs::read_to_string(&src)
          })
          .map_err(|e| {
            ApiError::invalid(format!("读不了文件 {src}：{e}"))
              .with_hint("只支持文本文件；从标准输入读用 --file -")
          })?;
          let next =
            next.get_or_insert(wharf_api_types::spec::FileSpec {
              path: path.clone(),
              content: String::new(),
              raw,
              file: None,
              init_only: false,
              mode: None,
              owner: None,
              on_change: None,
            });
          next.content = content;
          if raw {
            next.raw = true;
          }
        }
        let mut next = next.ok_or_else(missing)?;
        if metadata.init_only || metadata.no_init_only {
          next.init_only = metadata.init_only;
        }
        if metadata.mode.is_some() || metadata.unset_mode {
          next.mode = metadata.mode;
        }
        if metadata.owner.is_some() || metadata.unset_owner {
          next.owner = metadata.owner;
        }
        if metadata.on_change.is_some() || metadata.unset_on_change {
          next.on_change = metadata.on_change;
        }
        match previous {
          Some(index) => spec.files[index] = next,
          None => spec.files.push(next),
        }
      } else {
        apply.check_read_only()?;
        let f = spec
          .files
          .iter()
          .find(|f| f.path == path)
          .ok_or_else(missing)?;
        out(j, f, |f| print!("{}", f.content));
        return Ok(());
      }
      if let Some(container) = container {
        spec.container = Some(container);
      }
      changes(
        c,
        vec![Change::UpsertService {
          no_defaults: false,
          pins: None,
          commit: None,
          migrate: None,
          name,
          spec,
          adopt: None,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Rm {
      name,
      purge_data,
      routes,
      redirect_status,
      offline_page,
      purge_public_data,
      apply,
    } => {
      let routes = routes
        .as_deref()
        .map(|raw| {
          route_advanced::parse_remove_service_routes(
            raw,
            redirect_status,
            offline_page,
          )
        })
        .transpose()?;
      changes(
        c,
        vec![Change::RemoveService {
          name,
          purge_data,
          routes,
          purge_public_data,
        }],
        apply,
        j,
      )
      .await
    }
    ServiceCmd::Rebuild {
      name,
      no_cache,
      no_wait,
      sync_gh_token,
    } => {
      if sync_gh_token {
        let v: ServiceView =
          c.get(&format!("/api/services/{}", seg(&name))).await?;
        if !matches!(&v.spec.source, Source::Build(b) if b.git.as_ref().and_then(|g| g.token_secret.as_deref()) == Some(crate::gh::SECRET))
        {
          return Err(
            ApiError::invalid("该服务没有使用 GITHUB_TOKEN").into(),
          );
        }
        crate::gh::refresh(c).await?;
      }
      let body = if no_cache {
        json!({ "no_cache": true })
      } else {
        json!({})
      };
      let r: ApplyResponse = c
        .post(&format!("/api/services/{}/rebuild", seg(&name)), &body)
        .await?;
      finish_task(c, &r.run_id, !no_wait, j).await
    }
    ServiceCmd::PullCode {
      name,
      to,
      deployment,
      archive,
      force,
    } => {
      crate::deploy::pull_code(
        c, &name, to, deployment, archive, force, j,
      )
      .await
    }
    ServiceCmd::DeployHook {
      name,
      on,
      off,
      rotate,
      secret,
      unset_secret,
      rm,
    } => {
      let path = format!("/api/services/{}/deploy-hook", seg(&name));
      if rm {
        let v: Value = c.delete(&path).await?;
        out(j, &v, |v| {
          if v["removed"] == true {
            println!("已删除服务 {name} 的部署钩子");
          } else {
            println!("服务 {name} 未配置部署钩子");
          }
        });
        return Ok(());
      }
      let has_edits =
        on || off || rotate || secret.is_some() || unset_secret;
      let v: wharf_api_types::view::DeployHookView = if has_edits {
        let req = wharf_api_types::view::DeployHookRequest {
          enabled: if on {
            Some(true)
          } else if off {
            Some(false)
          } else {
            None
          },
          rotate,
          secret: if unset_secret {
            Some(String::new())
          } else {
            secret
          },
        };
        c.put(&path, &req).await?
      } else {
        c.get(&path).await?
      };
      out(j, &v, |v| {
        if !v.configured {
          println!("服务 {} 尚未配置部署钩子", v.service);
          if let Some(branch) = &v.branch {
            println!("当前跟踪引用：{branch}");
          }
          println!(
            "运行 `wharf service deploy-hook {} --on` 启用。",
            v.service
          );
          return;
        }
        let state = if v.enabled { "已启用" } else { "已暂停" };
        println!("服务 {} 部署钩子：{state}", v.service);
        if let Some(url) = &v.url {
          println!("Webhook 地址（仅此一次显示，请妥善保存）：");
          println!("  {url}");
        } else if let Some(preview) = &v.url_preview {
          println!("地址预览：{preview}");
        }
        if let Some(branch) = &v.branch {
          println!("匹配分支：{branch}");
        }
        match &v.secret {
          Some(sec) => println!("签名密钥：{sec}"),
          None => println!("签名密钥：未配置"),
        }
        if let Some(at) = &v.last_triggered_at {
          let status = v.last_status.as_deref().unwrap_or("unknown");
          println!(
            "最近触发：{}（状态：{status}）",
            at.format("%Y-%m-%d %H:%M:%S UTC")
          );
        }
        if let Some(run_id) = &v.last_run_id {
          println!("最近执行：{run_id}");
        }
        if let Some(err) = &v.last_error {
          println!("最近错误：{err}");
        }
        if let Some(hint) = &v.hint {
          println!("提示：{hint}");
        }
      });
      Ok(())
    }
  }
}

/// 目录名转成服务名：小写，非字母数字换成 `-`。
pub(crate) fn dir_name(dir: &std::path::Path) -> CliResult<String> {
  let abs = std::fs::canonicalize(dir).map_err(|e| {
    ApiError::invalid(format!("{}：{e}", dir.display()))
  })?;
  let raw = abs
    .file_name()
    .map(|n| n.to_string_lossy().to_lowercase())
    .unwrap_or_default();
  let mut name: String = raw
    .chars()
    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
    .collect();
  name = name.trim_matches('-').to_string();
  while name.contains("--") {
    name = name.replace("--", "-");
  }
  name.truncate(48);
  if name.is_empty() {
    return Err(
      ApiError::invalid("从目录名取不出服务名，请用 --name 指定")
        .into(),
    );
  }
  Ok(name)
}

/// 只有一台已加入的服务器时自动选它。
pub(crate) async fn pick_server(c: &Client) -> CliResult<String> {
  let servers: Vec<ServerView> = c.get("/api/servers").await?;
  let joined: Vec<&ServerView> =
    servers.iter().filter(|s| s.joined).collect();
  match joined.as_slice() {
    [only] => Ok(only.name.clone()),
    [] => Err(
      ApiError::invalid("还没有已加入的服务器")
        .suggest("wharf server add <name>")
        .into(),
    ),
    many => {
      let mut err = ApiError::invalid(format!(
        "有多台服务器，请用 --server 指定：{}",
        many
          .iter()
          .map(|s| s.name.as_str())
          .collect::<Vec<_>>()
          .join("、")
      ));
      if let Ok(recs) = c
        .get::<Vec<wharf_api_types::host_ops::PlacementRecommendation>>(
          "/api/servers/recommend",
        )
        .await
        && let Some(best) = recs.into_iter().find(|r| r.eligible)
      {
        err = err
          .with_hint(format!(
            "建议优先使用 {}（{}）",
            best.server, best.reason
          ))
          .suggest(format!("--server {}", best.server));
      }
      Err(err.into())
    }
  }
}

fn infer_ignore_image(source: &Source) -> CliResult<String> {
  match source {
    Source::Image(image) => Ok(image_repo(image).to_string()),
    Source::Build(_) => Ok("*".into()),
    Source::Compose { content, .. } => {
      let compose = crate::deploy::parse_compose(
        content.as_deref().unwrap_or_default(),
      )
      .map_err(|_| ApiError::invalid("无法读取 Compose 镜像"))?;
      let mut images: Vec<_> = compose["services"]
        .as_mapping()
        .into_iter()
        .flat_map(|m| m.values())
        .filter(|svc| svc.get("build").is_none())
        .filter_map(|svc| svc["image"].as_str())
        .map(str::trim)
        .filter(|i| {
          !i.is_empty()
            && !i.contains('@')
            && !i.contains('$')
            && !i.starts_with("sha256:")
        })
        .collect();
      images.sort_unstable();
      images.dedup();
      match images.as_slice() {
        [image] => Ok(image_repo(image).to_string()),
        _ => Err(
          ApiError::invalid(
            "请用 --image 指定镜像名，或传 --image '*' 匹配全部",
          )
          .with_hint(format!("Compose 镜像：{}", images.join("、")))
          .into(),
        ),
      }
    }
  }
}

fn set_volume_owners(
  spec: &mut ServiceSpec,
  add: &[String],
  remove: &[String],
) -> CliResult<()> {
  let parsed = add
    .iter()
    .map(|value| {
      value.split_once('=').ok_or_else(|| {
        ApiError::invalid(
          "设置属主用 --volume-owner NAME=UID:GID|auto",
        )
      })
    })
    .collect::<Result<Vec<_>, _>>()?;
  for (name, owner) in
    remove.iter().map(|name| (name.as_str(), None)).chain(
      parsed.into_iter().map(|(name, owner)| (name, Some(owner))),
    )
  {
    let volume = spec
      .volumes
      .iter_mut()
      .find(|v| v.name == name && !v.name.is_empty())
      .ok_or_else(|| {
        ApiError::invalid(format!("数据卷 {name} 不存在"))
      })?;
    if owner.is_some_and(|owner| {
      owner != "auto"
        && wharf_api_types::spec::parse_uid_gid(owner).is_none()
    }) {
      return Err(
        ApiError::invalid(format!("卷 {name} 的属主格式不对"))
          .with_hint("填写 UID:GID 或 auto")
          .into(),
      );
    }
    volume.owner = owner.map(str::to_string);
  }
  Ok(())
}

fn set_host_volumes(
  spec: &mut ServiceSpec,
  add: &[String],
  remove: &[String],
) -> CliResult<()> {
  for target in remove {
    spec.volumes.retain(|v| {
      v.host_path.is_none()
        || v.target != target.trim_end_matches('/')
    });
  }
  for entry in add {
    let (source, target) =
      entry.split_once(':').ok_or_else(|| {
        ApiError::invalid("外部挂载写成 HOST_PATH:/TARGET[:ro|:rw]")
      })?;
    let (target, read_only) = match target.strip_suffix(":ro") {
      Some(target) => (target, true),
      None => (target.strip_suffix(":rw").unwrap_or(target), false),
    };
    wharf_api_types::adopt_data::validate_host_bind(source, target)?;
    spec
      .volumes
      .retain(|v| v.host_path.is_none() || v.target != target);
    spec.volumes.push(VolumeSpec {
      owner: None,
      host_path: Some(source.into()),
      target: target.into(),
      name: String::new(),
      from_service: None,
      read_only,
    });
  }
  Ok(())
}

fn parse_volume_arg(raw: &str) -> Result<VolumeSpec, ApiError> {
  let invalid = || {
    ApiError::invalid(format!("--volume {raw} 格式不对"))
      .with_hint("使用 name:/target[:ro|:rw] 或 [本地名=]服务:卷:/target[:ro|:rw]")
  };
  let (left, target) = raw.split_once(":/").ok_or_else(invalid)?;
  let (target, read_only) = match target.strip_suffix(":ro") {
    Some(target) => (target, true),
    None => (target.strip_suffix(":rw").unwrap_or(target), false),
  };
  if target.contains(':') {
    return Err(invalid());
  }
  let (alias, reference) = left
    .split_once('=')
    .map_or((None, left), |(alias, reference)| {
      (Some(alias), reference)
    });
  let (name, from_service) =
    if let Some((owner, volume)) = reference.split_once(':') {
      wharf_api_types::validate_name("服务", owner)
        .map_err(|_| invalid())?;
      wharf_api_types::validate_name("数据卷", volume)
        .map_err(|_| invalid())?;
      (alias.unwrap_or(volume), Some(reference.to_string()))
    } else if alias.is_none() {
      (reference, None)
    } else {
      return Err(invalid());
    };
  wharf_api_types::validate_name("数据卷", name)
    .map_err(|_| invalid())?;
  Ok(VolumeSpec {
    name: name.to_string(),
    target: format!("/{target}"),
    from_service,
    read_only,
    host_path: None,
    owner: None,
  })
}

fn format_deployment_images(d: &DeploymentView) -> Vec<String> {
  let mut out = Vec::new();
  if let Some(c) = d.commit.as_deref().filter(|s| !s.is_empty()) {
    out.push(format!("commit {}", &c[..c.len().min(12)]));
  }
  if let Some(Source::Build(build)) =
    d.spec.as_ref().map(|s| &s.source)
    && let Some(upload) =
      build.upload.as_deref().filter(|s| !s.is_empty())
  {
    out.push(format!("upload {}", &upload[..upload.len().min(12)]));
  }
  for i in &d.images {
    if let Some(digest) = &i.digest {
      out.push(digest.clone());
    } else {
      let short_id =
        i.id.strip_prefix("sha256:").unwrap_or(i.id.as_str()).trim();
      if short_id.is_empty() {
        out.push(i.image.clone());
      } else {
        out.push(format!(
          "{} ({})",
          i.image,
          &short_id[..short_id.len().min(12)]
        ));
      }
    }
  }
  out
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
