use super::output::out;
use super::plan_apply::apply;
use super::plan_apply::plan_and_maybe_apply;
use super::plan_target;
use super::route::print_failover_pending;
use super::service::dir_name;
use super::service::service;
use crate::BuildArgs;
use crate::Command;
use crate::ServiceCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::fleet;
use crate::print;
use serde_json::json;
use wharf_api_types::ApiError;
use wharf_api_types::plan::ApplyRequest;
use wharf_api_types::spec::Fleet;
use wharf_api_types::view::CheckStatus;
use wharf_api_types::view::DoctorReport;
use wharf_api_types::view::Status;

pub(super) async fn status(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Status { brief, summary } = cmd else {
    unreachable!()
  };
  if summary {
    let sum: wharf_api_types::view::SummaryView =
      c.get("/api/summary").await?;
    out(j, &sum, |v| {
      println!(
        "服务器：{}/{} 在线（{} 离线）",
        v.servers_online, v.servers_total, v.servers_offline
      );
      println!(
        "服务：{} 个（{} 运行中，{} 停止，{} 异常）",
        v.services_total,
        v.services_running,
        v.services_stopped,
        v.services_unhealthy
      );
      println!(
        "路由：{} 条（{} 停用）",
        v.routes_total, v.routes_disabled
      );
      println!(
        "告警：{} 条触发（{} 条紧急） · 待处理问题：{} 项",
        v.alerts_firing, v.alerts_urgent, v.issues_total
      );
      if let Some(pct) = v.traffic_quota_max_pct {
        println!("月流量最高使用率：{pct:.1}%");
      }
      if v.safe_mode {
        println!("安全模式：已开启");
      }
    });
    return Ok(());
  }
  let mut s: Status = c
    .get(crate::plan_cmd::brief_path("/api/status", brief).as_ref())
    .await?;
  for service in &mut s.services {
    wharf_api_types::filter_note(
      &mut service.note,
      &mut service.has_sealed_note,
      false,
    );
  }
  for server in &mut s.servers {
    wharf_api_types::filter_note(
      &mut server.note,
      &mut server.has_sealed_note,
      false,
    );
  }
  for route in &mut s.routes {
    wharf_api_types::filter_note(
      &mut route.note,
      &mut route.has_sealed_note,
      false,
    );
  }
  out(j, &s, |s| {
    print::status(s);
    for route in &s.routes {
      if route.failover_pending.is_some() {
        println!("  {}", route.spec.hostname);
        print_failover_pending(route);
      }
    }
  });
  Ok(())
}

pub(super) async fn deploy_dir(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Deploy {
    dir,
    name,
    server,
    port,
    add_port,
    rm_port,
    add_tag,
    rm_tag,
    env,
    unset_env,
    build,
    ops,
    apply,
    ..
  } = cmd
  else {
    unreachable!()
  };
  let name = match name {
    Some(n) => n,
    None => dir_name(&dir)?,
  };
  let cmd = ServiceCmd::Deploy {
    name,
    container: None,
    image: None,
    compose: None,
    from_run: None,
    compose_url: None,
    server,
    port,
    add_port,
    rm_port,
    add_tag,
    rm_tag,
    clear_ports: false,
    env,
    unset_env,
    clear_env: false,
    unset_start_timeout: false,
    start_timeout: None,
    health_path: None,
    volume: vec![],
    unset_volume: vec![],
    build: Box::new(BuildArgs {
      dir: Some(dir),
      opts: *build,
      ..Default::default()
    }),
    ops,
    apply,
  };
  service(c, cmd, j).await
}

pub(super) async fn connect(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Connect {
    service,
    server,
    target,
    port,
    component,
    local,
    ttl,
    relay,
  } = cmd
  else {
    unreachable!()
  };
  if let (Some(server), Some(target)) = (server, target) {
    return crate::proxy::run(
      c,
      &server,
      Some(&target),
      local,
      ttl,
      j,
    )
    .await;
  }
  let service = service.ok_or_else(|| {
    ApiError::invalid("请指定服务或 --server 与 --target")
  })?;
  crate::connect::run(
    c,
    crate::connect::Args {
      service,
      port,
      component,
      local,
      ttl,
      relay,
    },
    j,
  )
  .await
}

pub(super) async fn metrics(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Metrics {
    subject,
    names,
    range,
    prometheus,
  } = cmd
  else {
    unreachable!()
  };
  if prometheus {
    let text = c.get_text("/api/metrics/prometheus").await?;
    if j {
      print::json(&json!({
        "content_type": "text/plain; version=0.0.4; charset=utf-8",
        "metrics": text,
      }));
    } else {
      print!("{text}");
    }
    return Ok(());
  }
  let subject = subject.ok_or_else(|| {
    ApiError::invalid("需要提供服务器名或服务名，或加 --prometheus")
  })?;
  let mut path =
    format!("/api/metrics?subject={}&range={range}", seg(&subject));
  if let Some(n) = &names {
    path.push_str(&format!("&names={}", seg(n)));
  }
  let v: serde_json::Value = c.get(&path).await?;
  out(j, &v, print::metrics);
  Ok(())
}

pub(super) async fn doctor(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Doctor {
    hostname,
    service,
    server,
  } = cmd
  else {
    unreachable!()
  };
  let path =
    [("host", hostname), ("service", service), ("server", server)]
      .into_iter()
      .find_map(|(key, value)| {
        value.map(|v| format!("/api/doctor?{key}={}", seg(&v)))
      })
      .unwrap_or_else(|| "/api/doctor".into());
  let v: DoctorReport = c.get(&path).await?;
  let bad = v
    .servers
    .iter()
    .chain(&v.vendors)
    .chain(&v.config)
    .chain(&v.checks)
    .chain(v.routes.iter().flat_map(|r| &r.checks))
    .filter(|c| c.status == CheckStatus::Bad)
    .count();
  if bad > 0 && j {
    let mut value =
      serde_json::to_value(&v).map_err(anyhow::Error::from)?;
    value["error"] =
      json!(ApiError::invalid(format!("{bad} 项不通")));
    print::json(&value);
    return Err(CliError::Exit(1));
  }
  out(j, &v, print::doctor);
  if bad > 0 {
    return Err(ApiError::invalid(format!("{bad} 项不通")).into());
  }
  Ok(())
}

pub(super) async fn plan_cmd(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Plan {
    cmd,
    file,
    partial,
    no_defaults,
    target,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  if let Some(cmd) = cmd {
    apply.check_read_only()?;
    if file.is_some()
      || partial
      || no_defaults
      || !target.is_empty()
      || apply.brief
      || apply.dns_verify.mode().is_some()
    {
      return Err(
        ApiError::invalid("plan 子命令不能与生成计划的参数混用")
          .into(),
      );
    }
    return crate::plan_cmd::run(c, cmd, j).await;
  }
  let req =
    plan_target::build_request(file, partial, no_defaults, target)?;
  plan_and_maybe_apply(c, req, apply, j).await
}

pub(super) async fn apply_cmd(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Apply {
    brief,
    plan_id,
    confirm,
    no_wait,
    skip_snapshot,
    dns_verify,
    confirm_within,
    wait_lock,
  } = cmd
  else {
    unreachable!()
  };
  let confirm_within_secs = crate::exec_guard::parse_confirm_within(
    confirm_within.as_deref(),
  )?;
  let wait_lock_secs =
    crate::exec_guard::validate_wait_lock(wait_lock)?;
  apply(
    c,
    ApplyRequest {
      plan_id,
      confirm,
      skip_snapshot,
      verify_before_dns: dns_verify.mode(),
      confirm_within_secs,
      wait_lock_secs,
    },
    !no_wait,
    j,
    None,
    brief,
  )
  .await
}

pub(super) async fn export(
  c: &Client,
  cmd: Command,
  j: bool,
) -> CliResult<()> {
  let Command::Export {
    output,
    service,
    with_secrets,
    passphrase,
  } = cmd
  else {
    unreachable!()
  };
  if with_secrets {
    let output = output
      .ok_or_else(|| ApiError::invalid("加密导出需要 -o <路径>"))?;
    return crate::bundle::export(c, output, service, passphrase, j)
      .await;
  }
  let fleet: Fleet = c.get("/api/export").await?;
  let partial = !service.is_empty();
  let fleet = if partial {
    fleet::only_services(fleet, &service)?
  } else {
    fleet
  };
  let text = fleet::to_toml(&fleet, partial)?;
  match output {
    Some(path) => {
      std::fs::write(&path, text).map_err(|e| {
        ApiError::invalid(format!("写入 {}：{e}", path.display()))
      })?;
      if j {
        print::json(&json!({ "written": path }));
      } else {
        println!("已写入 {}", path.display());
      }
    }
    None if j => print::json(&fleet),
    None => print!("{text}"),
  }
  Ok(())
}
