use super::super::logs::follow_logs;
use super::super::logs::previous_log_reason;
use super::super::logs::show_logs;
use super::super::output::fmt_ms;
use super::super::output::out;
use super::super::output::out_quiet;
use super::super::output::pretty;
use super::format_deployment_images;
use crate::ServiceCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::ApiError;
use wharf_api_types::ErrorCode;
use wharf_api_types::view::DeploymentView;
use wharf_api_types::view::ServiceView;
use wharf_api_types::view::Unmanaged;

pub(super) async fn list(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::List(filters) = cmd else {
    unreachable!()
  };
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

pub(super) async fn show(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Show { name, reveal } = cmd else {
    unreachable!()
  };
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

pub(super) async fn inspect(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Inspect { name, container } = cmd else {
    unreachable!()
  };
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

pub(super) async fn debug(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Debug {
    name,
    container,
    image,
    mount_data,
    timeout,
    command,
  } = cmd
  else {
    unreachable!()
  };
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

pub(super) async fn export_compose(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::ExportCompose { name, output } = cmd else {
    unreachable!()
  };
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

pub(super) async fn render(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Render { name } = cmd else {
    unreachable!()
  };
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

pub(super) async fn logs_follow(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Logs {
    names,
    tail,
    container,
    filters,
    follow: true,
    ..
  } = cmd
  else {
    unreachable!()
  };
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

pub(super) async fn discover(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Discover { server } = cmd else {
    unreachable!()
  };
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
      let ignored = if u.ignored { "（已忽略）" } else { "" };
      println!("{kind} {what}{ignored}");
      for c in &u.containers {
        println!("    {:<24} {:<10} {}", c.name, c.state, c.image);
      }
    }
  });
  Ok(())
}

pub(super) async fn timeline(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Timeline {
    name,
    limit,
    before,
  } = cmd
  else {
    unreachable!()
  };
  let mut path =
    format!("/api/services/{}/timeline?limit={limit}", seg(&name));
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

pub(super) async fn logs_fetch(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::Logs {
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
  } = cmd
  else {
    unreachable!()
  };
  if file.is_some() && names.len() != 1 {
    return Err(
      ApiError::invalid("--file 每次只能查询一个服务").into(),
    );
  }
  if (previous.is_some() || previous_list) && names.len() != 1 {
    return Err(
      ApiError::invalid("查看重建前日志每次只能指定一个服务").into(),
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
          let size = item["size_bytes"].as_u64().unwrap_or_default();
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
    format!("/api/logs/services?services={}", seg(&names.join(",")))
  };
  show_logs(c, &path, &args, j).await
}

pub(super) async fn history(
  c: &Client,
  cmd: ServiceCmd,
  j: bool,
) -> CliResult<()> {
  let ServiceCmd::History { name } = cmd else {
    unreachable!()
  };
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
