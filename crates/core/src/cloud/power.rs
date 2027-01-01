//! 电源操作只从控制面访问云端。写之前保存证据，恢复时只核对，不重发。
mod gcp;

use super::*;
use crate::{locks::LockSpec, rules::op_silence::Target};
use serde_json::Value;
use wharf_api_types::cloud::PowerAction;
use wharf_providers::{aliyun::Session as Ecs, error::code};

const LIMIT_MS: i64 = 300_000;
const DNS_HOLD_PREFIX: &str = "cloud.power_dns_hold.";
pub(crate) const DNS_HOLD_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PowerDnsHold {
  pub(crate) created_at_ms: i64,
}

fn dns_hold_key(server: &str) -> String {
  format!("{DNS_HOLD_PREFIX}{server}")
}

pub(crate) fn set_dns_hold_in(
  c: &rusqlite::Connection,
  server: &str,
  now_ms: i64,
) -> Result<(), ApiError> {
  let hold = PowerDnsHold {
    created_at_ms: now_ms,
  };
  let raw = serde_json::to_string(&hold).map_err(db::json_err)?;
  db::set_setting(c, &dns_hold_key(server), Some(&raw))
}

pub(crate) fn clear_dns_hold_in(
  c: &rusqlite::Connection,
  server: &str,
) -> Result<(), ApiError> {
  db::set_setting(c, &dns_hold_key(server), None)
}

pub(crate) async fn clear_dns_hold(state: &AppState, server: &str) {
  let name = server.to_owned();
  if let Err(e) =
    state.db.call(move |c| clear_dns_hold_in(c, &name)).await
  {
    tracing::warn!(
      server,
      "清理电源 DNS 抑制标记失败：{}",
      e.message
    );
  }
}

pub(crate) fn load_dns_hold_in(
  c: &rusqlite::Connection,
  server: &str,
) -> Result<Option<PowerDnsHold>, ApiError> {
  let Some(raw) = db::setting(c, &dns_hold_key(server))? else {
    return Ok(None);
  };
  match serde_json::from_str(&raw) {
    Ok(hold) => Ok(Some(hold)),
    Err(err) => {
      tracing::warn!(server, "解析电源 DNS 抑制标记失败：{err}");
      Ok(None)
    }
  }
}

pub(crate) fn has_active_power_record_in(
  c: &rusqlite::Connection,
  server: &str,
) -> Result<bool, ApiError> {
  let rows = db::settings_with_prefix(c, "cloud.power.")?;
  for raw in rows.values() {
    if let Ok(pending) = serde_json::from_str::<Pending>(raw)
      && pending.power.server == server
    {
      return Ok(true);
    }
  }
  Ok(false)
}

pub(crate) async fn clear_dns_hold_if_idle(
  state: &AppState,
  server: &str,
) {
  if state.locks.key_locked("power", server) {
    return;
  }
  let name = server.to_owned();
  if let Err(e) = state
    .db
    .call(move |c| {
      if !has_active_power_record_in(c, &name)? {
        clear_dns_hold_in(c, &name)?;
      }
      Ok(())
    })
    .await
  {
    tracing::warn!(
      server,
      "清理电源 DNS 抑制标记失败：{}",
      e.message
    );
  }
}

fn is_false(v: &bool) -> bool {
  !*v
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Power {
  pub(super) server: String,
  pub(super) id: InstanceId,
  pub(super) action: PowerAction,
  pub(super) core: Option<bool>,
  pub(super) api_via: bool,
  pub(super) started: Option<i64>,
  pub(super) ip: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub(super) instance_name: Option<String>,
  #[serde(default, skip_serializing_if = "is_false")]
  pub(super) ephemeral_ip: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub(super) started_raw: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Pending {
  pub(super) power: Power,
  pub(super) deadline_ms: i64,
  pub(super) boot: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub(super) operation: Option<String>,
}

impl Operation {
  pub(crate) fn power_server(&self) -> Option<&str> {
    match &self.change {
      Change::Power(p) if p.action != PowerAction::Start => {
        Some(&p.server)
      }
      _ => None,
    }
  }
}

fn roles(snap: &Snapshot, server: &str) -> (Option<bool>, bool) {
  (
    snap.core_server.as_deref().map(|name| name == server),
    snap.api_via.as_deref().map(str::trim) == Some(server),
  )
}

pub(super) fn protect_for(
  core: Option<bool>,
  action: PowerAction,
  console: &str,
) -> Result<(), ApiError> {
  if action == PowerAction::Stop && core != Some(false) {
    let reason = if core == Some(true) {
      format!("关掉后 Wharf 无法再把它开起来，请去{console}操作")
    } else {
      "尚未确认控制面所在服务器，无法安全关机".into()
    };
    return Err(
      ApiError::new(ErrorCode::Forbidden, reason)
        .with_hint(format!("请去{console}操作")),
    );
  }
  Ok(())
}

fn protect(
  core: Option<bool>,
  action: PowerAction,
) -> Result<(), ApiError> {
  protect_for(core, action, "阿里云控制台")
}

pub(crate) async fn status(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(server): Path<String>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let snap = snapshot::load(&state.db).await?;
  match open_machine(&state, &snap, &server).await? {
    MachineClient::Google { client, id, .. } => {
      return gcp::status(&snap, &server, &client, &id).await;
    }
    MachineClient::Aliyun { client, id, .. } => {
      let vm = client.instance(&id).await.map_err(provider)?;
      let (core, api_via) = roles(&snap, &server);
      let status = vm["Status"].as_str().ok_or_else(|| {
        ApiError::new(ErrorCode::Provider, "云端未返回实例状态")
          .with_hint("请稍后刷新")
      })?;
      Ok(Json(json!({
        "status": status,
        "core": core == Some(true),
        "api_via": api_via,
        "level": if client.manage {"manage"} else {"read"},
      })))
    }
  }
}

fn started(vm: &Value) -> Option<i64> {
  let text = vm["StartTime"].as_str()?;
  // DescribeInstances 的时间可能只有分钟精度。
  chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%MZ")
    .map(|t| t.and_utc().timestamp())
    .or_else(|_| {
      chrono::DateTime::parse_from_rfc3339(text)
        .map(|t| t.timestamp())
    })
    .ok()
}

fn public_ip(vm: &Value) -> Option<&str> {
  [
    &vm["EipAddress"]["IpAddress"],
    &vm["PublicIpAddress"]["IpAddress"][0],
  ]
  .into_iter()
  .filter_map(Value::as_str)
  .find(|ip| !ip.is_empty())
}

// 已验证的控制面宿主机可以直接证明本次启动。容器进程重启不会改变它。
fn local_boot() -> Option<String> {
  std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
    .ok()
    .map(|id| id.trim().to_string())
    .filter(|id| !id.is_empty())
}

fn affected(
  snap: &Snapshot,
  server: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
  let world = &snap.world;
  let services: BTreeSet<_> = world
    .services
    .keys()
    .filter(|name| {
      snapshot::service_runtime_server(snap, name) == Some(server)
    })
    .cloned()
    .collect();
  let mut domains = BTreeSet::new();
  for (host, row) in &world.routes {
    let spec = &row.spec;
    if services.contains(&spec.service)
      || spec
        .paths
        .iter()
        .filter_map(|p| p.service.as_ref())
        .any(|s| services.contains(s))
      || world.route_gateways(spec).into_iter().any(|g| {
        world
          .gateways
          .get(g)
          .is_some_and(|gw| gw.spec.server == server)
      })
    {
      domains.insert(host.clone());
    }
  }
  for gw in world.gateways.values() {
    for f in &gw.spec.layer4 {
      if let Some(host) = &f.tls_host
        && (gw.spec.server == server
          || f.service.as_ref().is_some_and(|s| services.contains(s)))
      {
        domains.insert(host.clone());
      }
    }
  }
  for row in world.dns_records.values() {
    if row.spec.server_ref() == Some(server) {
      domains.insert(row.spec.hostname.clone());
    }
  }
  (services, domains)
}

pub(super) async fn plan(
  state: &AppState,
  server: String,
  action: PowerAction,
  note: Option<String>,
) -> Result<Planned, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let (core, api_via) = roles(&snap, &server);
  let console =
    if crate::cloud_firewall::linked_gcp_instance(&snap, &server)
      .is_some()
    {
      "Google Cloud 控制台"
    } else {
      "阿里云控制台"
    };
  protect_for(core, action, console)?;
  let (client, id, account, revision) =
    match open_machine(state, &snap, &server).await? {
      MachineClient::Google {
        client,
        id,
        account,
        revision,
      } => {
        return gcp::plan(
          &snap, server, action, note, client, id, account, revision,
        )
        .await;
      }
      MachineClient::Aliyun {
        client,
        id,
        account,
        revision,
      } => {
        if !client.manage {
          return Err(manage_error(&server));
        }
        (client, id, account, revision)
      }
    };
  let vm = client.instance(&id).await.map_err(provider)?;
  let mut b = Builder::default();
  b.full_baseline = true;
  let (verb, from, to) = match action {
    PowerAction::Start => ("开机", "Stopped", "Running"),
    PowerAction::Stop => ("关机", "Running", "Stopped"),
    PowerAction::Reboot => ("重启", "Running", "Running"),
  };
  if vm["Status"] != from {
    if vm["Status"] != to {
      return Err(
        ApiError::new(ErrorCode::Conflict, "实例状态暂不允许此操作")
          .with_hint("等待实例启动或停止后重新预览"),
      );
    }
    b.warnings.push(format!("{server} 已处于目标状态"));
    return Ok(planner::finish_plan(
      &snap,
      &snap.world,
      b,
      vec![],
      BTreeSet::new(),
      note.as_deref(),
    ));
  }
  let started = started(&vm);
  if action == PowerAction::Reboot
    && (core != Some(true) || local_boot().is_none())
    && started.is_none_or(|t| t / 60 >= db::now_ms() / 60_000)
  {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "无法区分本次和上次启动时间",
      )
      .with_hint("云端启动时间精确到分钟，请稍后重新预览"),
    );
  }
  let mut impacts = vec![];
  let mut before = json!({"status": from});
  let mut after = json!({"status": to, "operation": action});
  if action != PowerAction::Start {
    impacts.push(Impact::Downtime);
    let (services, domains) = affected(&snap, &server);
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
      after["stopped_mode"] = json!("KeepCharging");
      b.warnings.push("关机后保留公网 IP，继续计费。".into());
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
  let ip = public_ip(&vm).map(str::to_owned).or_else(|| {
    snap.net(&snap.world).public_ip.get(&server).cloned()
  });
  let operation = Operation {
    account,
    project: id.account_id.clone(),
    revision,
    seed: crate::world::new_id("cloud"),
    change: Change::Power(Box::new(Power {
      server,
      id: InstanceId::Aliyun(id),
      action,
      core,
      api_via,
      started,
      ip,
      instance_name: None,
      ephemeral_ip: false,
      started_raw: None,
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
    &snap,
    &snap.world,
    b,
    vec![],
    BTreeSet::new(),
    note.as_deref(),
  ))
}

impl Pending {
  fn reached(&self, vm: &Value) -> bool {
    let p = &self.power;
    match p.action {
      PowerAction::Stop => vm["Status"] == "Stopped",
      PowerAction::Start => vm["Status"] == "Running",
      PowerAction::Reboot => {
        let newer = p
          .started
          .zip(started(vm))
          .is_some_and(|(old, new)| new > old);
        let restarted = self.boot.as_deref().is_some_and(|old| {
          local_boot().is_some_and(|new| new != old)
        });
        vm["Status"] == "Running" && (newer || restarted)
      }
    }
  }

  async fn wait(
    &self,
    state: &AppState,
    client: &Ecs,
    previous: Option<u64>,
    progress: &ProgressFn,
  ) -> Result<(), ApiError> {
    let p = &self.power;
    let InstanceId::Aliyun(expected) = &p.id else {
      return Err(stale());
    };
    loop {
      match client.instance(expected).await {
        Ok(vm) if self.reached(&vm) => {
          if p.action == PowerAction::Stop {
            progress("实例已停止，保留公网 IP，继续计费".into());
            return Ok(());
          }
          if public_ip(&vm) != p.ip.as_deref() {
            progress("公网 IP 已变化，请重新运行 wharf plan 核对解析。未自动修改 DNS。".into());
          }
          progress("实例已运行，等待 Agent 重新连接".into());
          while state
            .hub
            .connected_identity(&p.server)
            .is_none_or(|(conn, _)| Some(conn) == previous)
          {
            tokio::time::sleep(Duration::from_secs(2)).await;
          }
          progress("Agent 已重新连接".into());
          return Ok(());
        }
        Err(e) if e.code == code::AUTH_FAILED => {
          return Err(provider(e));
        }
        Err(e) => progress(format!(
          "暂时无法核对实例，{}，稍后再查",
          e.message
        )),
        Ok(_) => {}
      }
      tokio::time::sleep(Duration::from_secs(5)).await;
    }
  }
}

fn timeout_for(console: &str) -> ApiError {
  ApiError::new(
    ErrorCode::Timeout,
    "等待实例状态、启动时间或 Agent 重连超时",
  )
  .with_hint(format!(
    "先在{console}核对实例和启动时间，再检查 Agent 和网络。不要直接重发请求。"
  ))
}

fn timeout() -> ApiError {
  timeout_for("阿里云控制台")
}

pub(super) async fn run(
  state: &AppState,
  snap: &Snapshot,
  run_id: &str,
  op: &Operation,
  p: &Power,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let expected = match &p.id {
    InstanceId::Google(expected) => {
      return gcp::run(
        state, snap, run_id, op, p, expected, progress, cancel,
      )
      .await;
    }
    InstanceId::Aliyun(expected) => expected,
  };
  cancellable(cancel, async {
    let _lock = state.locks.lock_key("power", &p.server).await;
    let (core, api_via) = roles(snap, &p.server);
    protect(core, p.action)?;
    let (client, id, account, revision) =
      machine(state, snap, &p.server, true).await?;
    if account != op.account
      || revision != op.revision
      || id != *expected
      || core != p.core
      || api_via != p.api_via
    {
      return Err(stale());
    }
    let vm = client.instance(&id).await.map_err(provider)?;
    let from = if p.action == PowerAction::Start {
      "Stopped"
    } else {
      "Running"
    };
    if vm["Status"] != from || started(&vm) != p.started {
      return Err(stale());
    }
    let pending = Pending {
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
    state
      .db
      .call(move |c| {
        let now_core = crate::core_node::load_persisted(c)?
          .map(|(name, _)| name == server);
        protect(now_core, action)?;
        let now_via = db::setting(c, crate::egress::API_VIA)?
          .as_deref()
          .map(str::trim)
          == Some(server.as_str());
        if now_core != core || now_via != api_via {
          return Err(stale());
        }
        db::set_setting(c, &key, Some(&data))
      })
      .await?;
    let previous = state.hub.conn_id(&p.server);
    progress("正在提交电源操作，取消只会停止等待".into());
    if let Err(e) = client.power(&id, p.action).await {
      if e.code == code::AUTH_FAILED {
        return Err(manage_error(&p.server));
      }
      if !unknown_result(&e) {
        return Err(
          provider(e).with_hint("请核对实例状态后重新预览"),
        );
      }
      progress("提交结果不明，只回读实例，不重复提交".into());
    }
    tokio::time::timeout(
      Duration::from_millis(
        (pending.deadline_ms - db::now_ms()).max(0) as u64,
      ),
      pending.wait(state, &client, previous, &progress),
    )
    .await
    .map_err(|_| timeout())?
  })
  .await
}

pub(crate) async fn resume(
  state: &AppState,
  run_id: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let key = format!("cloud.power.{run_id}");
  let data = state
    .db
    .call(move |c| db::setting(c, &key))
    .await?
    .ok_or_else(stale)?;
  let pending: Pending =
    serde_json::from_str(&data).map_err(db::json_err)?;
  let expected = match &pending.power.id {
    InstanceId::Google(expected) => {
      return gcp::resume(
        state, run_id, &pending, expected, progress, cancel,
      )
      .await;
    }
    InstanceId::Aliyun(expected) => expected,
  };
  let p = &pending.power;
  // 控制面刚启动时 Agent 和厂商出口还在恢复。即使原期限已过也要做一次有效检查。
  let remaining =
    (pending.deadline_ms - db::now_ms()).clamp(90_000, LIMIT_MS);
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
      match machine(state, &snap, &p.server, false).await {
        Ok((client, id, _, _)) if id == *expected => break client,
        Ok(_) => return Err(stale()),
        Err(e)
          if matches!(
            e.code,
            ErrorCode::Provider | ErrorCode::Timeout
          ) =>
        {
          tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Err(e) => return Err(e),
      }
    };
    let result = pending.wait(state, &client, None, &progress).await;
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
  .map_err(|_| timeout())?
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn core_cannot_be_stopped() {
    let e = protect(Some(true), PowerAction::Stop).unwrap_err();
    assert_eq!(e.code, ErrorCode::Forbidden);
    assert!(e.message.contains("Wharf 无法再把它开起来"));
    assert!(protect(Some(true), PowerAction::Reboot).is_ok());
  }

  #[test]
  fn reboot_recovery_requires_a_new_start() {
    let saved = json!({
      "power": {
        "server":"s1", "id":{"account_id":"1","region":"cn-test","instance_id":"i-test"},
        "action":"reboot", "core":true, "api_via":false, "started":60, "ip":null
      },
      "deadline_ms": 0, "boot":null
    });
    let pending: Pending = serde_json::from_value(saved).unwrap();
    assert!(!pending.reached(
      &json!({"Status":"Running", "StartTime":"1970-01-01T00:01Z"})
    ));
    assert!(!pending.reached(
      &json!({"Status":"Starting", "StartTime":"1970-01-01T00:02Z"})
    ));
    assert!(pending.reached(
      &json!({"Status":"Running", "StartTime":"1970-01-01T00:02Z"})
    ));
  }
}
