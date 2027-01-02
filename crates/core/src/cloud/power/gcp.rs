//! Google Cloud 实例电源管理：状态查询、计划预览、异步操作轮询、开机后 IP 变化仅生成 DNS 修正计划。
use super::{
  LIMIT_MS, Pending, Power, affected, local_boot, protect_for, roles,
  timeout_for,
};
use crate::{
  api::ApiResult,
  apply::cancellable,
  cloud::{
    Change, InstanceId, MachineClient, Operation, open_machine,
    points, provider, read, request_id, stale, unknown_result,
  },
  db,
  hub::ProgressFn,
  locks::LockSpec,
  planner::{self, Builder, Planned, Step},
  rules::op_silence::Target,
  snapshot::{self, Snapshot},
  state::AppState,
};
use axum::Json;
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::IpAddr, time::Duration};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  cloud::{CloudAddress, CloudPoint, GcpIdentity, PowerAction},
  plan::{Action, Impact, Layer},
};
use wharf_providers::{error::code, gcp};

const CONSOLE: &str = "Google Cloud 控制台";

fn gcp_status(vm: &Value) -> Result<&str, ApiError> {
  vm["status"]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(|| {
      ApiError::new(ErrorCode::Provider, "云端未返回实例状态")
        .with_hint("请稍后刷新")
    })
}

fn is_stopped(status: &str) -> bool {
  matches!(status, "TERMINATED" | "STOPPED")
}

fn gcp_started_raw(vm: &Value) -> Option<String> {
  vm["lastStartTimestamp"]
    .as_str()
    .filter(|s| !s.is_empty())
    .map(str::to_owned)
}

fn gcp_started(vm: &Value) -> Option<i64> {
  let raw = vm["lastStartTimestamp"].as_str()?;
  chrono::DateTime::parse_from_rfc3339(raw)
    .map(|t| t.timestamp())
    .ok()
}

fn gcp_public_ip(vm: &Value) -> Option<&str> {
  vm["networkInterfaces"]
    .as_array()
    .into_iter()
    .flatten()
    .flat_map(|nic| {
      nic["accessConfigs"].as_array().into_iter().flatten()
    })
    .filter_map(|c| c["natIP"].as_str())
    .find(|ip| !ip.is_empty())
}

async fn find_static_address(
  client: &gcp::Session,
  zone: &str,
  ip: &str,
) -> Result<Option<CloudAddress>, ApiError> {
  let region = gcp::region(zone).map_err(provider)?;
  let addresses = read(client.regional_addresses(region)).await?;
  Ok(addresses.into_iter().find(|a| a.ip == ip))
}

pub(super) async fn status(
  snap: &Snapshot,
  server: &str,
  client: &gcp::Session,
  id: &GcpIdentity,
) -> ApiResult<Value> {
  let vm = read(client.instance_detail(id)).await?;
  let granted = points::granted_gcp(client).await?;
  let (core, api_via) = roles(snap, server);
  let state = gcp_status(&vm)?;
  let ip = gcp_public_ip(&vm);
  let ephemeral_ip = match ip {
    Some(live_ip) => find_static_address(client, &id.zone, live_ip)
      .await
      .map(|found| found.is_none())
      .unwrap_or(false),
    None => false,
  };
  Ok(Json(json!({
    "status": state,
    "provider": "gcp",
    "core": core == Some(true),
    "api_via": api_via,
    "granted": granted,
    "ephemeral_ip": ephemeral_ip,
  })))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn plan(
  snap: &Snapshot,
  server: String,
  action: PowerAction,
  note: Option<String>,
  client: gcp::Session,
  id: GcpIdentity,
  account: String,
  revision: i64,
) -> Result<Planned, ApiError> {
  let (core, api_via) = roles(snap, &server);
  protect_for(core, action, CONSOLE)?;
  points::require_gcp_point(
    &client,
    Some(&server),
    CloudPoint::Power,
  )
  .await?;
  let vm = read(client.instance_detail(&id)).await?;
  let cur_status = gcp_status(&vm)?;
  let vm_name = vm["name"]
    .as_str()
    .filter(|s| gcp::valid_name(s))
    .ok_or_else(stale)?
    .to_owned();
  let mut b = Builder::default();
  b.full_baseline = true;
  let (verb, target_label, ready, already) = match action {
    PowerAction::Start => (
      "开机",
      "RUNNING",
      is_stopped(cur_status),
      cur_status == "RUNNING",
    ),
    PowerAction::Stop => (
      "关机",
      "TERMINATED",
      cur_status == "RUNNING",
      is_stopped(cur_status),
    ),
    PowerAction::Reboot => {
      ("重启", "RUNNING", cur_status == "RUNNING", false)
    }
  };
  if !ready {
    if !already {
      return Err(
        ApiError::new(ErrorCode::Conflict, "实例状态暂不允许此操作")
          .with_hint("等待实例启动或停止后重新预览"),
      );
    }
    b.warnings.push(format!("{server} 已处于目标状态"));
    return Ok(planner::finish_plan(
      snap,
      &snap.world,
      b,
      vec![],
      BTreeSet::new(),
      note.as_deref(),
    ));
  }
  let started_raw = gcp_started_raw(&vm);
  let started = gcp_started(&vm);
  let live_ip = gcp_public_ip(&vm).map(str::to_owned);
  let static_addr = match live_ip.as_deref() {
    Some(ip) => find_static_address(&client, &id.zone, ip).await?,
    None => None,
  };
  let ephemeral_ip = live_ip.is_some() && static_addr.is_none();

  let mut impacts = vec![];
  let mut before = json!({"status": cur_status});
  let mut after =
    json!({"status": target_label, "operation": action});
  if action != PowerAction::Start {
    impacts.push(Impact::Downtime);
    let (services, domains) = affected(snap, &server);
    for (kind, names) in [("服务", &services), ("域名", &domains)]
    {
      if !names.is_empty() {
        b.warnings.push(format!(
          "受影响的{kind}有 {}",
          names
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("、")
        ));
      }
    }
    before["services"] = json!(services);
    before["domains"] = json!(domains);
    if action == PowerAction::Stop {
      if let Some(ip) = &live_ip {
        if ephemeral_ip {
          after["ephemeral_ip"] = json!(true);
          b.warnings.push(format!(
            "当前公网 IPv4（{ip}）为临时地址，关机再开机后公网 IP 会变化，开机后仅生成 DNS 修正计划，不会自动执行。"
          ));
        } else if let Some(addr) = &static_addr {
          after["static_address"] = json!(addr.name);
          b.warnings.push(format!(
            "关机后静态公网 IP（{ip}）会保留，闲置静态地址仍可能计费。"
          ));
        }
      }
    } else if action == PowerAction::Reboot {
      b.warnings.push(
        "Google Cloud 重启（reset）为硬重启，不会先发系统关机信号。"
          .into(),
      );
    }
    if core != Some(false) || api_via {
      impacts.push(Impact::Lockout);
    }
    if core != Some(false) {
      b.warnings.push("重启控制面时，Wharf 会中断几分钟。".into());
    }
    if api_via {
      b.warnings.push(
        "这是厂商 API 出口，操作期间 Wharf 可能无法访问云服务。"
          .into(),
      );
    }
  }
  let title = format!("{server} {verb}");
  let item = b.item(
    format!("server/{server}/power"),
    Layer::Power,
    Action::Update,
    Some(before),
    Some(after),
    impacts,
    title.clone(),
  );
  let ip = live_ip.or_else(|| {
    snap.net(&snap.world).public_ip.get(&server).cloned()
  });
  let operation = Operation {
    account,
    project: id.project.clone(),
    revision,
    seed: crate::world::new_id("cloud"),
    change: Change::Power(Box::new(Power {
      server,
      id: InstanceId::Google(id),
      action,
      core,
      api_via,
      started,
      ip,
      instance_name: Some(vm_name),
      ephemeral_ip,
      started_raw,
    })),
  };
  b.step(
    vec![item],
    title,
    Step::Cloud {
      operation: Box::new(operation),
    },
  );
  Ok(planner::finish_plan(
    snap,
    &snap.world,
    b,
    vec![],
    BTreeSet::new(),
    note.as_deref(),
  ))
}

fn gcp_reached(pending: &Pending, vm: &Value, op_done: bool) -> bool {
  let Some(status) = vm["status"].as_str() else {
    return false;
  };
  match pending.power.action {
    PowerAction::Stop => is_stopped(status),
    PowerAction::Start => status == "RUNNING",
    PowerAction::Reboot => {
      if status != "RUNNING" {
        return false;
      }
      if op_done {
        return true;
      }
      let newer_raw = pending
        .power
        .started_raw
        .as_deref()
        .zip(gcp_started_raw(vm))
        .is_some_and(|(old, new)| new != old);
      let newer_ts = pending
        .power
        .started
        .zip(gcp_started(vm))
        .is_some_and(|(old, new)| new > old);
      let restarted = pending.boot.as_deref().is_some_and(|old| {
        local_boot().is_some_and(|new| new != old)
      });
      newer_raw || newer_ts || restarted
    }
  }
}

async fn update_agent_report_ip(
  state: &AppState,
  server: &str,
  new_ip: &str,
) -> Result<bool, ApiError> {
  let server = server.to_owned();
  let new_ip = new_ip.to_owned();
  state
    .db
    .call(move |c| {
      let world =
        crate::world::World::from_rows(db::all_resources(c)?)?;
      if world
        .servers
        .get(&server)
        .is_some_and(|row| row.settings.public_ip.is_some())
      {
        return Ok(false);
      }
      let Some(agent) = db::agent(c, &server)? else {
        return Ok(false);
      };
      let Some(mut report) = agent.report else {
        return Ok(false);
      };
      report.public_ip = Some(new_ip);
      let body =
        serde_json::to_string(&report).map_err(db::json_err)?;
      c.execute(
        "UPDATE agents SET report = ?1 WHERE server = ?2",
        rusqlite::params![body, server],
      )
      .map_err(db::sql_err)?;
      Ok(true)
    })
    .await
}

async fn handle_ip_change(
  state: &AppState,
  server: &str,
  old_ip: Option<&str>,
  new_ip: &str,
  updated: Option<Result<bool, ApiError>>,
  progress: &ProgressFn,
) {
  let old_label = old_ip.unwrap_or("无");
  let valid_public = new_ip
    .parse::<IpAddr>()
    .ok()
    .is_some_and(crate::source_trust::is_global_unicast);
  if !valid_public {
    progress(format!(
      "公网 IP 已变化（{old_label} → {new_ip}），未自动修改 DNS。"
    ));
    return;
  }
  let updated = match updated {
    Some(res) => res,
    None => update_agent_report_ip(state, server, new_ip).await,
  };
  match updated {
    Ok(false) => {
      progress(format!(
        "公网 IP 已变化（{old_label} → {new_ip}），服务器已固定公网 IP 或无上报记录，未自动修改配置或 DNS，请核对后运行 wharf plan。"
      ));
      return;
    }
    Err(e) => {
      progress(format!(
        "公网 IP 已变化（{old_label} → {new_ip}），更新上报公网地址失败（{}），未自动修改 DNS。",
        e.message
      ));
      return;
    }
    Ok(true) => {}
  }
  let note = format!(
    "{server} 开机后公网 IP 变化（{old_label} → {new_ip}），DNS 修正计划"
  );
  match tokio::time::timeout(
    Duration::from_secs(30),
    planner::plan_server_dns(state, server, &note),
  )
  .await
  {
    Ok(Ok(Some(planned))) => {
      let plan_id = planned.plan.plan_id.clone();
      match planner::save(state, &planned).await {
        Ok(()) => progress(format!(
          "公网 IP 已变化（{old_label} → {new_ip}），已生成 DNS 修正计划 {plan_id}（未自动执行）。请运行 wharf plan show {plan_id} 核对后手动 apply。"
        )),
        Err(e) => progress(format!(
          "公网 IP 已变化（{old_label} → {new_ip}），保存 DNS 修正计划失败（{}），未自动修改 DNS。请手动运行 wharf plan。",
          e.message
        )),
      }
    }
    Ok(Ok(None)) => progress(format!(
      "公网 IP 已变化（{old_label} → {new_ip}），未发现需修正的受管 DNS 解析。"
    )),
    Ok(Err(e)) => progress(format!(
      "公网 IP 已变化（{old_label} → {new_ip}），生成 DNS 修正计划失败（{}），未自动修改 DNS。请手动运行 wharf plan。",
      e.message
    )),
    Err(_) => progress(format!(
      "公网 IP 已变化（{old_label} → {new_ip}），生成 DNS 修正计划超时，未自动修改 DNS。请手动运行 wharf plan。"
    )),
  }
}

async fn wait_gcp(
  state: &AppState,
  client: &gcp::Session,
  id: &GcpIdentity,
  pending: &Pending,
  previous: Option<u64>,
  op_done: bool,
  progress: &ProgressFn,
) -> Result<(), ApiError> {
  let p = &pending.power;
  #[cfg(test)]
  let poll_delay = Duration::from_millis(20);
  #[cfg(not(test))]
  let poll_delay = Duration::from_secs(5);
  #[cfg(test)]
  let agent_delay = Duration::from_millis(20);
  #[cfg(not(test))]
  let agent_delay = Duration::from_secs(2);

  loop {
    match client.instance_detail(id).await {
      Ok(vm) if gcp_reached(pending, &vm, op_done) => {
        if p.action == PowerAction::Stop {
          let note = if p.ephemeral_ip {
            "实例已停止，临时公网 IP 已释放，下次开机将分配新 IP"
          } else {
            super::clear_dns_hold(state, &p.server).await;
            "实例已停止"
          };
          progress(note.into());
          return Ok(());
        }
        let new_ip = gcp_public_ip(&vm).map(str::to_owned);
        // 在等待 Agent 重连前先落库新公网 IP，使首报看到 old == new，不触发 public_ip_follow。
        let pre_updated = if let Some(ip) = new_ip.as_deref()
          && Some(ip) != p.ip.as_deref()
          && ip
            .parse::<IpAddr>()
            .ok()
            .is_some_and(crate::source_trust::is_global_unicast)
        {
          Some(update_agent_report_ip(state, &p.server, ip).await)
        } else {
          None
        };
        progress("实例已运行，等待 Agent 重新连接".into());
        while state
          .hub
          .connected_identity(&p.server)
          .is_none_or(|(conn, _)| Some(conn) == previous)
        {
          tokio::time::sleep(agent_delay).await;
        }
        progress("Agent 已重新连接".into());
        if let Some(ip) = new_ip.as_deref()
          && Some(ip) != p.ip.as_deref()
        {
          handle_ip_change(
            state,
            &p.server,
            p.ip.as_deref(),
            ip,
            pre_updated,
            progress,
          )
          .await;
        }
        super::clear_dns_hold(state, &p.server).await;
        return Ok(());
      }
      Err(e) if e.code == code::AUTH_FAILED => {
        return Err(provider(e));
      }
      Err(e) => {
        progress(format!(
          "暂时无法核对实例，{}，稍后再查",
          e.message
        ));
      }
      Ok(_) => {}
    }
    tokio::time::sleep(poll_delay).await;
  }
}

async fn save_pending(
  state: &AppState,
  run_id: &str,
  pending: &Pending,
) -> Result<(), ApiError> {
  let key = format!("cloud.power.{run_id}");
  let data = serde_json::to_string(pending).map_err(db::json_err)?;
  state
    .db
    .call(move |c| db::set_setting(c, &key, Some(&data)))
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
  state: &AppState,
  snap: &Snapshot,
  run_id: &str,
  op: &Operation,
  p: &Power,
  expected: &GcpIdentity,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  cancellable(cancel, async {
    let _lock = state.locks.lock_key("power", &p.server).await;
    let (core, api_via) = roles(snap, &p.server);
    protect_for(core, p.action, CONSOLE)?;
    let MachineClient::Google {
      client,
      id,
      account,
      revision,
    } = open_machine(state, snap, &p.server).await?
    else {
      return Err(stale());
    };
    points::require_gcp_point(
      &client,
      Some(&p.server),
      CloudPoint::Power,
    )
    .await?;
    if account != op.account
      || revision != op.revision
      || id != *expected
      || core != p.core
      || api_via != p.api_via
    {
      return Err(stale());
    }
    let vm = read(client.instance_detail(&id)).await?;
    let cur_status = gcp_status(&vm)?;
    let vm_name = vm["name"]
      .as_str()
      .filter(|s| gcp::valid_name(s))
      .ok_or_else(stale)?;
    let valid_from = match p.action {
      PowerAction::Start => is_stopped(cur_status),
      PowerAction::Stop | PowerAction::Reboot => {
        cur_status == "RUNNING"
      }
    };
    if !valid_from
      || p.instance_name.as_deref() != Some(vm_name)
      || gcp_started_raw(&vm) != p.started_raw
    {
      return Err(stale());
    }
    let mut pending = Pending {
      power: p.clone(),
      deadline_ms: db::now_ms() + LIMIT_MS,
      boot: if p.action == PowerAction::Reboot && core == Some(true) {
        local_boot()
      } else {
        None
      },
      operation: None,
    };
    let data =
      serde_json::to_string(&pending).map_err(db::json_err)?;
    let key = format!("cloud.power.{run_id}");
    let server = p.server.clone();
    let action = p.action;
    let hold_at = db::now_ms();
    state
      .db
      .call(move |c| {
        let now_core = crate::core_node::load_persisted(c)?
          .map(|(name, _)| name == server);
        protect_for(now_core, action, CONSOLE)?;
        let now_via = db::setting(c, crate::egress::API_VIA)?
          .as_deref()
          .map(str::trim)
          == Some(server.as_str());
        if now_core != core || now_via != api_via {
          return Err(stale());
        }
        db::set_setting(c, &key, Some(&data))?;
        super::set_dns_hold_in(c, &server, hold_at)
      })
      .await?;

    let previous = state.hub.conn_id(&p.server);
    progress("正在提交电源操作，取消只会停止等待".into());
    let op_done = match client
      .submit_power(
        &id,
        vm_name,
        p.action,
        &request_id(&op.seed, "power"),
      )
      .await
    {
      Ok(operation) => {
        let op_name = gcp::operation_name(&operation)
          .map_err(provider)?
          .to_owned();
        pending.operation = Some(op_name.clone());
        let _ = save_pending(state, run_id, &pending).await;
        let rem = Duration::from_millis(
          (pending.deadline_ms - db::now_ms()).max(1_000) as u64,
        );
        if let Err(e) = client
          .wait_operation(
            &format!("zones/{}", id.zone),
            &op_name,
            Some(operation),
            rem,
            progress.as_ref(),
          )
          .await
        {
          if e.code == code::PROVIDER_REJECTED {
            super::clear_dns_hold(state, &p.server).await;
          }
          return Err(if e.code == code::AUTH_FAILED {
            points::gcp_point_denied(
              &client,
              Some(&p.server),
              CloudPoint::Power,
            )
            .await
          } else {
            provider(e)
          });
        }
        true
      }
      Err(e) if e.code == code::AUTH_FAILED => {
        super::clear_dns_hold(state, &p.server).await;
        return Err(
          points::gcp_point_denied(
            &client,
            Some(&p.server),
            CloudPoint::Power,
          )
          .await,
        );
      }
      Err(e) if !unknown_result(&e) => {
        super::clear_dns_hold(state, &p.server).await;
        return Err(
          provider(e).with_hint("请核对实例状态后重新预览"),
        );
      }
      Err(_) => {
        progress("提交结果不明，只回读实例，不重复提交".into());
        false
      }
    };
    tokio::time::timeout(
      Duration::from_millis(
        (pending.deadline_ms - db::now_ms()).max(0) as u64,
      ),
      wait_gcp(
        state, &client, &id, &pending, previous, op_done, &progress,
      ),
    )
    .await
    .map_err(|_| timeout_for(CONSOLE))?
  })
  .await
}

pub(super) async fn resume(
  state: &AppState,
  run_id: &str,
  pending: &Pending,
  expected: &GcpIdentity,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let p = &pending.power;
  let remaining =
    (pending.deadline_ms - db::now_ms()).clamp(90_000, LIMIT_MS);
  #[cfg(test)]
  let retry_delay = Duration::from_millis(20);
  #[cfg(not(test))]
  let retry_delay = Duration::from_secs(5);
  let check = async {
    let _lock = state.locks.lock_key("power", &p.server).await;
    let guard = state
      .locks
      .acquire(LockSpec::apply([]), "恢复电源操作")
      .ok();
    if let Some(g) = &guard {
      g.set_run(run_id);
      if p.action != PowerAction::Start {
        g.silence_alerts(
          BTreeSet::from([Target::Power(p.server.clone())]),
          "恢复电源操作".into(),
        );
      }
    }
    progress("控制面已恢复，正在核对云端状态，不重复提交".into());
    let snap = snapshot::load(&state.db).await?;
    let client = loop {
      match open_machine(state, &snap, &p.server).await {
        Ok(MachineClient::Google { client, id, .. })
          if id == *expected =>
        {
          break client;
        }
        Ok(_) => return Err(stale()),
        Err(e)
          if matches!(
            e.code,
            ErrorCode::Provider | ErrorCode::Timeout
          ) =>
        {
          tokio::time::sleep(retry_delay).await;
        }
        Err(e) => return Err(e),
      }
    };
    let mut op_done = false;
    if let Some(op_name) = pending.operation.as_deref() {
      let rem = Duration::from_millis(remaining as u64);
      if let Err(e) = client
        .wait_operation(
          &format!("zones/{}", expected.zone),
          op_name,
          None,
          rem,
          progress.as_ref(),
        )
        .await
      {
        if e.code == code::PROVIDER_REJECTED {
          super::clear_dns_hold(state, &p.server).await;
        }
        return Err(provider(e));
      }
      op_done = true;
    }
    let result = wait_gcp(
      state, &client, expected, pending, None, op_done, &progress,
    )
    .await;
    if let Some(g) = &guard {
      g.finish_silence(result.is_ok());
    }
    result
  };
  tokio::time::timeout(
    Duration::from_millis(remaining as u64),
    cancellable(cancel, check),
  )
  .await
  .map_err(|_| timeout_for(CONSOLE))?
}

#[cfg(test)]
#[path = "gcp_tests.rs"]
mod tests;
