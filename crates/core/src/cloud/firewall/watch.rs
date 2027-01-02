//! 单次执行的恢复日志。仅控制面调云接口，Agent 只负责从别的机器发起新连接。
use super::*;
use crate::{audit::AuditSlot, render::Net};
use axum::Extension;
use wharf_api_types::agent::{AgentOp, ProbeTarget};

const PREFIX: &str = "cloud.firewall.";
const WINDOW: i64 = 90_000;
#[derive(Clone, Serialize, Deserialize, Debug)]
pub(super) struct Probe {
  pub peer: String,
  pub addr: String,
  pub core: bool,
  pub intended_close: bool,
}

pub(super) fn core_port(
  state: &AppState,
  snap: &Snapshot,
  net: &Net,
  server: &str,
  port: u16,
) -> bool {
  if net.core_server.as_deref() == Some(server)
    && (port == state.listen_port
      || net.core_listener.is_some_and(|l| l.0 == port))
  {
    return true;
  }
  snap.world.routes.iter().any(|(host, r)| {
    crate::join::is_core_route(
      &snap.world,
      net,
      &r.spec,
      state.listen_port,
    ) && snap
      .world
      .route_gateways(&r.spec)
      .into_iter()
      .filter_map(|g| snap.world.gateways.get(g))
      .any(|g| {
        g.spec.server == server
          && reqwest::Url::parse(&crate::views::route_url(
            host,
            Some(&g.spec),
          ))
          .ok()
          .and_then(|u| u.port_or_known_default())
            == Some(port)
      })
  })
}

pub(super) fn add_core(
  state: &AppState,
  snap: &Snapshot,
  peers: &[String],
  probes: &mut Vec<Probe>,
) {
  let Some(url) = crate::join::default_url_from(state, snap)
    .and_then(|s| reqwest::Url::parse(&s).ok())
  else {
    return;
  };
  let (Some(host), Some(port)) =
    (url.host_str(), url.port_or_known_default())
  else {
    return;
  };
  for peer in peers {
    if snap.core_server.as_ref() == Some(peer) {
      continue;
    }
    probes.push(Probe {
      peer: peer.clone(),
      addr: format!("{host}:{port}"),
      core: true,
      intended_close: false,
    });
  }
}

async fn sample(
  state: &AppState,
  probes: &[Probe],
  cancel: &CancellationToken,
) -> Vec<Option<bool>> {
  let mut by_peer: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
  for (i, p) in probes.iter().enumerate() {
    by_peer.entry(&p.peer).or_default().push(i);
  }
  let mut result = vec![None; probes.len()];
  for (indices, reply) in futures_util::future::join_all(
    by_peer.into_iter().map(|(peer, indices)| async move {
      let targets = indices
        .iter()
        .map(|&i| ProbeTarget {
          addr: probes[i].addr.clone(),
          plain: true,
          ..Default::default()
        })
        .collect();
      let reply = state
        .hub
        .call::<Vec<bool>>(
          peer,
          AgentOp::Probe { targets },
          Duration::from_secs(10),
          None,
          cancel,
        )
        .await;
      (indices, reply)
    }),
  )
  .await
  {
    if let Ok(values) = reply
      && indices.len() == values.len()
    {
      for (i, ok) in indices.into_iter().zip(values) {
        result[i] = Some(ok);
      }
    }
  }
  result
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
enum Stage {
  Writing,
  Watching,
  Keep,
  Revert(String),
  Unconfirmed(String),
}
#[derive(Clone, Serialize, Deserialize)]
struct Record {
  run: String,
  seed: String,
  update: Update,
  original: Vec<Value>,
  probes: Vec<Probe>,
  online: BTreeSet<String>,
  deadline: i64,
  stage: Stage,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pending_op: Option<String>,
}

fn save(
  c: &rusqlite::Connection,
  r: &Record,
) -> Result<(), ApiError> {
  db::set_setting(
    c,
    &format!("{PREFIX}{}", r.run),
    Some(&serde_json::to_string(r).map_err(db::json_err)?),
  )
}

fn load(
  c: &rusqlite::Connection,
  id: &str,
) -> Result<Option<Record>, ApiError> {
  db::setting(c, &format!("{PREFIX}{id}"))?
    .map(|raw| serde_json::from_str(&raw).map_err(db::json_err))
    .transpose()
}

async fn store(s: &AppState, r: Record) -> Result<(), ApiError> {
  s.db.call(move |c| save(c, &r)).await
}

async fn remove(s: &AppState, id: &str) -> Result<(), ApiError> {
  let key = format!("{PREFIX}{id}");
  s.db.call(move |c| db::set_setting(c, &key, None)).await
}

pub(crate) fn is_unconfirmed(
  c: &rusqlite::Connection,
  id: &str,
) -> Result<bool, ApiError> {
  Ok(matches!(
    load(c, id)?,
    Some(r) if matches!(r.stage, Stage::Unconfirmed(_))
  ))
}

async fn records(
  s: &AppState,
  id: &InstanceId,
) -> Result<Vec<Record>, ApiError> {
  let rows =
    s.db.call(|c| db::settings_with_prefix(c, PREFIX)).await?;
  let mut result = vec![];
  for raw in rows.values() {
    let record: Record =
      serde_json::from_str(raw).map_err(db::json_err)?;
    if record.update.instance.same_scope(id) {
      result.push(record);
    }
  }
  Ok(result)
}

pub(super) async fn idle(
  s: &AppState,
  id: &InstanceId,
  group: &str,
) -> Result<(), ApiError> {
  if let Some(r) = records(s, id)
    .await?
    .into_iter()
    .find(|r| r.update.group == group)
  {
    if matches!(r.stage, Stage::Unconfirmed(_)) {
      return Err(
        ApiError::new(
          ErrorCode::Busy,
          "这个防火墙组有云端状态未确认的变更",
        )
        .with_hint(format!(
          "请先运行 wharf server firewall {} confirm {} 重新核对，或运行 wharf server firewall {} rollback {} 安全撤回",
          r.update.server, r.run, r.update.server, r.run
        )),
      );
    }
    return Err(
      ApiError::new(ErrorCode::Busy, "这个防火墙组仍在执行或观察中")
        .with_hint("请先结束观察再重新预览"),
    );
  }
  Ok(())
}

fn view(r: &Record) -> Value {
  let unconfirmed = matches!(r.stage, Stage::Unconfirmed(_));
  let mut v = json!({
    "run_id": r.run,
    "server": r.update.server,
    "group": choice(&r.update.group, None),
    "watching": r.stage == Stage::Watching,
    "deadline": r.deadline,
    "remaining": (r.deadline - db::now_ms()).max(0) / 1000,
  });
  if unconfirmed {
    v["unconfirmed"] = json!(true);
    if let Stage::Unconfirmed(reason) = &r.stage {
      v["reason"] = json!(reason);
    }
  }
  if let Some(op) = &r.pending_op {
    v["pending_op"] = json!(op);
  }
  v
}

pub(super) async fn active(
  s: &AppState,
  id: &InstanceId,
) -> Result<Vec<Value>, ApiError> {
  Ok(
    records(s, id)
      .await?
      .iter()
      .filter(|r| {
        r.stage == Stage::Watching
          || matches!(r.stage, Stage::Unconfirmed(_))
      })
      .map(view)
      .collect(),
  )
}

pub(crate) async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(id): Path<String>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let r = s.db.call(move |c| load(c, &id)).await?;
  Ok(Json(
    r.as_ref()
      .map(view)
      .unwrap_or_else(|| json!({"watching":false})),
  ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decision {
  pub(super) server: String,
  pub(super) rollback: bool,
}

enum DecideInit {
  Done(Value),
  Unconfirmed(String),
}

pub(super) async fn decide_inner(
  s: &AppState,
  id: &str,
  d: Decision,
) -> Result<Value, ApiError> {
  let run_id = id.to_owned();
  let server = d.server.clone();
  let rollback_req = d.rollback;
  let init = s
    .db
    .call(move |c| {
      let mut r = load(c, &run_id)?
        .ok_or_else(|| ApiError::not_found("观察已结束"))?;
      if r.update.server != server {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "当前无法结束观察，请刷新执行记录",
        ));
      }
      match &r.stage {
        Stage::Watching => {
          if db::now_ms() >= r.deadline {
            return Err(ApiError::new(
              ErrorCode::Conflict,
              "当前无法结束观察，请刷新执行记录",
            ));
          }
          r.stage = if rollback_req {
            Stage::Revert("用户要求立即撤回".into())
          } else {
            Stage::Keep
          };
          save(c, &r)?;
          Ok(DecideInit::Done(view(&r)))
        }
        Stage::Unconfirmed(_)
          if matches!(r.update.instance, InstanceId::Google(_)) =>
        {
          Ok(DecideInit::Unconfirmed(r.update.group.clone()))
        }
        _ => Err(ApiError::new(
          ErrorCode::Conflict,
          "当前无法结束观察，请刷新执行记录",
        )),
      }
    })
    .await?;
  let group = match init {
    DecideInit::Done(v) => return Ok(v),
    DecideInit::Unconfirmed(group) => group,
  };
  let _lock = s.locks.lock_key("cloud.firewall", &group).await;
  let run_id = id.to_owned();
  let mut r = s
    .db
    .call(move |c| load(c, &run_id))
    .await?
    .ok_or_else(|| ApiError::not_found("观察已结束"))?;
  if r.update.server != d.server
    || !matches!(r.stage, Stage::Unconfirmed(_))
    || !matches!(r.update.instance, InstanceId::Google(_))
  {
    return Err(ApiError::new(
      ErrorCode::Conflict,
      "当前无法结束观察，请刷新执行记录",
    ));
  }
  let client = match open_gcp_for_record(s, &r).await {
    Ok(client) => client,
    Err(e) if !d.rollback && can_release_unverified_open(&e) => {
      return release_unverified(s, id, &r).await;
    }
    Err(e) if d.rollback && can_release_unverified_open(&e) => {
      return Err(e.with_hint(format!(
        "无法读取云端完成撤回；请自行核对云端规则后运行 wharf server firewall {} confirm {} 解除占用",
        r.update.server, r.run
      )));
    }
    Err(e) => return Err(e),
  };
  let noop: ProgressFn = Arc::new(|_| {});
  if let Some(op_name) = r.pending_op.clone() {
    match gcp_exec::wait_op(
      &client,
      &op_name,
      None,
      gcp_exec::OP_TIMEOUT,
      &noop,
      &CancellationToken::new(),
    )
    .await
    {
      gcp_exec::OpOutcome::Done
      | gcp_exec::OpOutcome::Rejected(_) => {
        r.pending_op = None;
        store(s, r.clone()).await?;
      }
      gcp_exec::OpOutcome::NotFound(_) if !d.rollback => {
        // 操作编号明确 404 时，confirm 跳过等待直接进入 inspect_state 回读。
      }
      gcp_exec::OpOutcome::Denied(_) if !d.rollback => {
        return release_unverified(s, id, &r).await;
      }
      gcp_exec::OpOutcome::NotFound(msg)
      | gcp_exec::OpOutcome::Denied(msg) => {
        return Err(unconfirmed_error(&r, &msg).with_hint(format!(
          "无法确认云端操作终态，不能安全撤回；请核对云端规则后运行 wharf server firewall {} confirm {} 解除占用",
          r.update.server, r.run
        )));
      }
      gcp_exec::OpOutcome::Unconfirmed(msg) => {
        return Err(unconfirmed_error(&r, &msg));
      }
      gcp_exec::OpOutcome::Cancelled => {
        return Err(unconfirmed_error(&r, "等待云端操作终态被取消"));
      }
    }
  }
  if d.rollback {
    if let Err(e) = gcp_exec::rollback_mutation(
      &client,
      &r.update.server,
      &r.update.mutation,
      &r.seed,
      &noop,
    )
    .await
    {
      let e = if e.code == ErrorCode::Conflict
        || e.code == ErrorCode::Forbidden
        || denied(&e)
      {
        e.with_hint(format!(
          "若已在 Google Cloud 控制台人工处理或无权限撤回，请运行 wharf server firewall {} confirm {} 解除占用",
          r.update.server, r.run
        ))
      } else {
        e
      };
      return Err(e);
    }
    remove(s, id).await?;
    return Ok(json!({
      "run_id": r.run,
      "server": r.update.server,
      "group": choice(&r.update.group, None),
      "watching": false,
      "unconfirmed": false,
      "state": "rolled_back",
      "message": "已安全撤回云端防火墙变更，已结束未确认状态",
    }));
  }
  let live = match gcp_exec::inspect_state(
    &client,
    &r.update.mutation,
  )
  .await
  {
    Ok(live) => live,
    Err(e) if e.code == ErrorCode::Forbidden || denied(&e) => {
      return release_unverified(s, id, &r).await;
    }
    Err(e) => return Err(unconfirmed_error(&r, &e.message)),
  };
  let (state, message) = match live {
    gcp_exec::LiveState::After => (
      "after",
      "已核对云端规则：变更已生效，已结束未确认状态".into(),
    ),
    gcp_exec::LiveState::Before => (
      "before",
      "已核对云端规则：变更未生效，已结束未确认状态".into(),
    ),
    gcp_exec::LiveState::Manual(detail) => (
      "manual",
      format!(
        "云端规则已被人工调整（{detail}），已以云端现状为准结束未确认状态"
      ),
    ),
  };
  remove(s, id).await?;
  Ok(json!({
    "run_id": r.run,
    "server": r.update.server,
    "group": choice(&r.update.group, None),
    "watching": false,
    "unconfirmed": false,
    "state": state,
    "message": message,
  }))
}

fn can_release_unverified_open(e: &ApiError) -> bool {
  matches!(
    e.code,
    ErrorCode::NotFound
      | ErrorCode::InvalidInput
      | ErrorCode::PlanStale
      | ErrorCode::Forbidden
  ) || denied(e)
}

async fn release_unverified(
  s: &AppState,
  id: &str,
  r: &Record,
) -> Result<Value, ApiError> {
  remove(s, id).await?;
  tracing::warn!(
    server = %r.update.server,
    run = %r.run,
    "无法读取云端，已解除防火墙未确认占用"
  );
  Ok(json!({
    "run_id": r.run,
    "server": r.update.server,
    "group": choice(&r.update.group, None),
    "watching": false,
    "unconfirmed": false,
    "state": "unverified",
    "message": "无法读取云端，已解除占用，请自行核对云端规则",
  }))
}

pub(crate) async fn decide(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(id): Path<String>,
  Json(d): Json<Decision>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  auth.require(Perm::Apply)?;
  let _write = s
    .core_move
    .background_write("结束防火墙观察")
    .ok_or_else(crate::core_move::busy)?;
  let server = d.server.clone();
  audit.set_detail(format!(
    "{}防火墙变更 {id}",
    if d.rollback { "撤回" } else { "确认" }
  ));
  let data = decide_inner(&s, &id, d).await?;
  if data["state"] == "unverified" {
    audit.require_record(format!(
      "无法读取云端，已解除防火墙未确认占用 {id}（服务器 {server}）"
    ));
  }
  Ok(Json(data))
}

// 撤回成功时也返回 Conflict。撤回失败的说明已含缺权限的原因，错误码和提示仍按缺权限给。
fn with_undo_failure(
  mut err: ApiError,
  undo: Result<(), ApiError>,
) -> ApiError {
  if let Err(e) = undo
    && e.code != ErrorCode::Conflict
  {
    err.message = e.message;
  }
  err
}

// 只保留改前从同一来源能建立的新连接。调用失败不等于 TCP 探测返回 false。
fn lost(
  probes: &[Probe],
  results: &[Option<bool>],
  expired: bool,
) -> Option<String> {
  let active = |p: &Probe| !p.intended_close || p.core;
  if let Some(p) = probes.iter().zip(results).find_map(|(p, ok)| {
    (active(p) && *ok == Some(false)).then_some(p)
  }) {
    return Some(format!("{} 无法新建到 {} 的连接", p.peer, p.addr));
  }
  if expired {
    return probes.iter().zip(results).find_map(|(p, ok)| {
      (active(p) && ok.is_none())
        .then(|| format!("{} 失联，无法确认连通性", p.peer))
    });
  }
  None
}

async fn inspect(
  s: &AppState,
  r: &Record,
  cancel: &CancellationToken,
) -> Stage {
  let mut failed = false;
  loop {
    let status = sample(s, &r.probes, cancel).await;
    let expired = db::now_ms() >= r.deadline;
    if let Some(reason) = lost(&r.probes, &status, expired) {
      // 单次抖动不算失联，马上再测一次，仍失败才撤回。
      if failed {
        return Stage::Revert(reason);
      }
      failed = true;
      tokio::time::sleep(Duration::from_secs(2)).await;
      continue;
    }
    failed = false;
    if expired {
      if let Some(server) =
        r.online.iter().find(|server| !s.hub.is_online(server))
      {
        return Stage::Revert(format!(
          "{server} 的 Agent 到期仍离线"
        ));
      }
      return Stage::Keep;
    }
    tokio::time::sleep(Duration::from_millis(
      (r.deadline - db::now_ms()).clamp(0, 4000) as u64,
    ))
    .await;
  }
}

async fn observe(
  s: &AppState,
  r: &Record,
  cancel: &CancellationToken,
) -> Result<Stage, ApiError> {
  let stop = cancel.child_token();
  let probe = inspect(s, r, &stop);
  tokio::pin!(probe);
  let next = loop {
    tokio::select! {
      _=cancel.cancelled()=>break Stage::Revert("执行被取消".into()),
      result=&mut probe=>break result,
      _=tokio::time::sleep(Duration::from_secs(1))=>{
        let id=r.run.clone();
        let live=s.db.call(move|c|load(c,&id)).await?.ok_or_else(stale)?;
        if live.stage!=Stage::Watching {break live.stage;}
      }
    }
  };
  stop.cancel();
  // 与用户决定串行，已经接受的手动撤回不能被到期检查覆盖。
  let id = r.run.clone();
  s.db
    .call(move |c| {
      let mut live = load(c, &id)?.ok_or_else(stale)?;
      if live.stage == Stage::Watching {
        live.stage = next;
        save(c, &live)?;
      }
      Ok(live.stage)
    })
    .await
}

enum RollbackClient {
  Aliyun(Ecs),
  Google(wharf_providers::gcp::Session),
}

async fn direct(s: &AppState, r: &Record) -> Result<Ecs, ApiError> {
  let InstanceId::Aliyun(id) = &r.update.instance else {
    return Err(stale());
  };
  let token = aliyun::subject(s, &id.account_id).await?;
  wharf_providers::aliyun::direct(&id.account_id, &id.region, &token)
    .await
    .map_err(provider)
}

async fn open_gcp_for_record(
  s: &AppState,
  r: &Record,
) -> Result<wharf_providers::gcp::Session, ApiError> {
  let InstanceId::Google(expected) = &r.update.instance else {
    return Err(stale());
  };
  let snap = snapshot::load(&s.db).await?;
  match open_machine(s, &snap, &r.update.server).await? {
    MachineClient::Google { client, id, .. } if id == *expected => {
      Ok(client)
    }
    _ => Err(stale()),
  }
}

fn denied(e: &ApiError) -> bool {
  e.details.as_ref().is_some_and(|d| {
    d["provider_code"] == wharf_providers::error::code::AUTH_FAILED
  })
}

async fn open_gcp_retry(
  s: &AppState,
  r: &Record,
  cancel: &CancellationToken,
) -> Result<wharf_providers::gcp::Session, ApiError> {
  #[cfg(test)]
  let (retry_delay, open_limit) =
    (Duration::from_millis(20), Duration::from_secs(2));
  #[cfg(not(test))]
  let (retry_delay, open_limit) =
    (Duration::from_secs(5), Duration::from_secs(60));
  tokio::time::timeout(
    open_limit,
    cancellable(cancel, async {
      loop {
        match open_gcp_for_record(s, r).await {
          Ok(client) => return Ok(client),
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
      }
    }),
  )
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Timeout, "重连 Google Cloud 超时")
  })?
}

fn unconfirmed_error(r: &Record, reason: &str) -> ApiError {
  let u = &r.update;
  let mut cmds =
    vec![format!("wharf server firewall {} list --json", u.server)];
  if let InstanceId::Google(id) = &u.instance {
    if let Some(op) = &r.pending_op {
      cmds.push(format!(
        "gcloud compute operations describe {op} --global --project={}",
        id.project
      ));
    }
    cmds.push(format!(
      "gcloud compute firewall-rules list --project={}",
      id.project
    ));
  }
  let verify = cmds.join(" ；或运行 ");
  let op_part = r
    .pending_op
    .as_deref()
    .map(|op| format!("（操作 {op}）"))
    .unwrap_or_default();
  let msg = format!(
    "云端状态未确认{op_part} · {reason}。未自动撤回，请先运行只读核对：{verify}"
  );
  ApiError::new(ErrorCode::Provider, msg)
    .with_hint(format!(
      "请先只读核对：{verify}；核对后运行 wharf server firewall {} confirm {} 或 wharf server firewall {} rollback {}",
      u.server, r.run, u.server, r.run
    ))
    .with_details(json!({
      "unconfirmed": true,
      "pending_op": r.pending_op,
      "server": u.server,
      "verify_command": verify,
    }))
}

async fn unconfirmed(
  s: &AppState,
  r: &mut Record,
  reason: &str,
  progress: &ProgressFn,
) -> ApiError {
  r.stage = Stage::Unconfirmed(reason.to_owned());
  // 保留 pending_op 与现场记录，严禁在结果未确认前清空或误报“已回滚”。
  let _ = store(s, r.clone()).await;
  let err = unconfirmed_error(r, reason);
  progress(err.message.clone());
  if !s.is_safe_mode() {
    crate::notify::deliver(
      s,
      &crate::notify::Event {
        title: "防火墙变更云端状态未确认".into(),
        body: err.message.clone(),
      },
    )
    .await;
  }
  err
}

async fn rollback(
  s: &AppState,
  r: &mut Record,
  reason: &str,
  progress: &ProgressFn,
  client: Option<RollbackClient>,
) -> Result<(), ApiError> {
  let (mut aliyun_client, mut gcp_client) = match client {
    Some(RollbackClient::Aliyun(c)) => (c.into_direct().ok(), None),
    Some(RollbackClient::Google(c)) => (None, Some(c)),
    None => (None, None),
  };
  // Google 异步操作未确认终态前，不得进入 rollback_mutation，避免误读旧态并误报“已回滚”。
  if matches!(&r.update.instance, InstanceId::Google(_))
    && let Some(op_name) = r.pending_op.clone()
  {
    let waited = {
      let client = match &gcp_client {
        Some(c) => c,
        None => match open_gcp_for_record(s, r).await {
          Ok(c) => gcp_client.insert(c),
          Err(e) => {
            return Err(
              unconfirmed(
                s,
                r,
                &format!("{reason} · {}", e.message),
                progress,
              )
              .await,
            );
          }
        },
      };
      gcp_exec::wait_op(
        client,
        &op_name,
        None,
        Duration::from_secs(60),
        progress,
        &CancellationToken::new(),
      )
      .await
    };
    match waited {
      gcp_exec::OpOutcome::Done
      | gcp_exec::OpOutcome::Rejected(_) => {
        r.pending_op = None;
        let _ = store(s, r.clone()).await;
      }
      gcp_exec::OpOutcome::NotFound(msg)
      | gcp_exec::OpOutcome::Denied(msg)
      | gcp_exec::OpOutcome::Unconfirmed(msg) => {
        return Err(
          unconfirmed(s, r, &format!("{reason} · {msg}"), progress)
            .await,
        );
      }
      gcp_exec::OpOutcome::Cancelled => {
        return Err(
          unconfirmed(
            s,
            r,
            &format!("{reason} · 等待云端操作终态被取消"),
            progress,
          )
          .await,
        );
      }
    }
  }
  let u = &r.update;
  let mut last = String::new();
  for n in 1..=3 {
    progress(format!("正在撤回（{n}/3）· {reason}"));
    // 重启后重新换证。每次都先回读并核对归属，同一步复用原 ClientToken / requestId。
    let attempt = async {
      match &u.instance {
        InstanceId::Aliyun(id) => {
          let client = match &aliyun_client {
            Some(c) => c,
            None => aliyun_client.insert(direct(s, r).await?),
          };
          u.mutation
            .rollback(
              client, &u.server, &id.region, &u.group, &r.seed,
            )
            .await
        }
        InstanceId::Google(_) => {
          let client = match &gcp_client {
            Some(c) => c,
            None => {
              gcp_client.insert(open_gcp_for_record(s, r).await?)
            }
          };
          gcp_exec::rollback_mutation(
            client,
            &u.server,
            &u.mutation,
            &r.seed,
            progress,
          )
          .await
        }
      }
    };
    match tokio::time::timeout(Duration::from_secs(120), attempt)
      .await
    {
      Ok(Ok(())) => {
        let msg = format!("已回滚 · {reason}");
        progress(msg.clone());
        return Err(
          ApiError::new(ErrorCode::Conflict, msg)
            .with_hint("核对连通性后重新预览"),
        );
      }
      Ok(Err(e)) => {
        if denied(&e) {
          aliyun_client = None;
          gcp_client = None;
        }
        last = e.message;
      }
      Err(_) => last = "回滚超时".into(),
    }
    if n < 3 {
      tokio::time::sleep(Duration::from_secs(n * 2)).await;
    }
  }
  let mut recovery = Vec::new();
  match &u.instance {
    InstanceId::Aliyun(_) => {
      if let Some(old) = &u.mutation.before {
        recovery.push(format!(
          "恢复 {} {}",
          old["SecurityGroupRuleId"],
          summary(old)
        ));
      }
      if let Some(new) = &u.mutation.after {
        recovery.push(format!("核对此次写入的 {}", summary(new)));
      }
    }
    InstanceId::Google(_) => {
      if let Some(old) = &u.mutation.before {
        recovery.push(format!(
          "恢复 {} {}",
          old["name"],
          gcp_view::summary(old)
        ));
      }
      if let Some(new) = &u.mutation.after {
        recovery
          .push(format!("核对此次写入的 {}", gcp_view::summary(new)));
      }
    }
  }
  let console = u.instance.console_name();
  let msg = format!(
    "回滚失败 · {reason} · {last}。请去{console}检查防火墙 {}，{}",
    u.group,
    recovery.join("，")
  );
  progress(msg.clone());
  if !s.is_safe_mode() {
    crate::notify::deliver(
      s,
      &crate::notify::Event {
        title: "防火墙回滚失败".into(),
        body: msg.clone(),
      },
    )
    .await;
  }
  Err(
    ApiError::new(ErrorCode::Provider, msg)
      .with_hint(format!("请立即在{console}人工恢复")),
  )
}

async fn finish(
  s: &AppState,
  mut r: Record,
  progress: ProgressFn,
  cancel: &CancellationToken,
  client: Option<RollbackClient>,
) -> Result<(), ApiError> {
  if let Stage::Unconfirmed(reason) = r.stage.clone() {
    return Err(unconfirmed(s, &mut r, &reason, &progress).await);
  }
  if r.stage == Stage::Watching {
    progress(format!(
      "观察中 · 复查 {} 条新连接和 {} 台在线 Agent",
      r.probes.len(),
      r.online.len()
    ));
    r.stage = observe(s, &r, cancel)
      .await
      .unwrap_or_else(|e| Stage::Revert(e.message));
  }
  if let Stage::Revert(reason) = r.stage.clone() {
    let _ = store(s, r.clone()).await;
    return rollback(s, &mut r, &reason, &progress, client).await;
  }
  progress(if r.update.lockout {
    "观察正常结束".into()
  } else {
    "已回读确认入站规则".into()
  });
  Ok(())
}

pub(in crate::cloud) async fn run(
  s: &AppState,
  snap: &Snapshot,
  id: &str,
  op: &Operation,
  u: &Update,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let _lock = s.locks.lock_key("cloud.firewall", &u.group).await;
  idle(s, &u.instance, &u.group).await?;
  match &u.instance {
    InstanceId::Google(expected) => {
      return run_gcp(s, snap, id, op, u, expected, progress, cancel)
        .await;
    }
    InstanceId::Aliyun(expected) => {
      let (client, mut r) = cancellable(cancel, async {
        let (client, identity, name, revision) =
          machine(s, snap, &u.server, Some(CloudPoint::Firewall))
            .await?;
        if identity != *expected
          || name != op.account
          || revision != op.revision
        {
          return Err(stale());
        }
        let (_, original) = client
          .ingress(&identity.region, &u.group)
          .await
          .map_err(provider)?;
        rules::check_fingerprint(&original, &u.fingerprint)?;
        let mut a = analyze(s, snap, &client, u, &original).await?;
        if a.members != u.members || a.lockout != u.lockout {
          return Err(stale());
        }
        let mut probes = vec![];
        if u.lockout {
          progress("正在用新连接核对改前可达性".into());
          let values = sample(s, &a.probes, cancel).await;
          for (p, ok) in a.probes.drain(..).zip(values) {
            if ok == Some(true) {
              probes.push(p);
            }
          }
          if probes.is_empty() {
            progress(
              "没有可用的新连接基线，只能靠 agent 在线状态判断"
                .into(),
            );
          }
          let (_, fresh) = client
            .ingress(&identity.region, &u.group)
            .await
            .map_err(provider)?;
          rules::check_fingerprint(&fresh, &u.fingerprint)?;
        }
        let r = Record {
          run: id.into(),
          seed: op.seed.clone(),
          update: u.clone(),
          original,
          probes,
          online: a.online,
          deadline: db::now_ms() + WINDOW,
          stage: Stage::Writing,
          pending_op: None,
        };
        Ok((client, r))
      })
      .await?;
      store(s, r.clone()).await?;
      let mut m = u.mutation.clone();
      // 保存归属后才允许移除标记，删除旧规则前再记一次。请求在途时等待有界回读。
      let result = m
        .apply(
          &client,
          &u.server,
          &expected.region,
          &u.group,
          &op.seed,
          |mutation| {
            let mut copy = r.clone();
            copy.update.mutation = mutation;
            async move {
              store(s, copy).await?;
              if cancel.is_cancelled() {
                return Err(ApiError::new(
                  ErrorCode::Cancelled,
                  "执行被取消",
                ));
              }
              Ok(())
            }
          },
        )
        .await;
      r.update.mutation = m;
      r.deadline = db::now_ms() + WINDOW;
      r.stage = match result {
        Err(e) if denied(&e) => {
          let err = points::aliyun_point_denied(
            Some(&client.granted),
            &u.server,
            CloudPoint::Firewall,
          );
          let undo = rollback(
            s,
            &mut r,
            &err.message,
            &progress,
            Some(RollbackClient::Aliyun(client)),
          )
          .await;
          return Err(with_undo_failure(err, undo));
        }
        Err(e) => Stage::Revert(e.message),
        Ok(()) if cancel.is_cancelled() => {
          Stage::Revert("执行被取消".into())
        }
        Ok(()) if u.lockout => Stage::Watching,
        Ok(()) => Stage::Keep,
      };
      if let Err(e) = store(s, r.clone()).await {
        r.stage = Stage::Revert(e.message);
      }
      finish(
        s,
        r,
        progress,
        cancel,
        Some(RollbackClient::Aliyun(client)),
      )
      .await
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn run_gcp(
  s: &AppState,
  snap: &Snapshot,
  id: &str,
  op: &Operation,
  u: &Update,
  expected: &GcpIdentity,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let (client, mut r) = cancellable(cancel, async {
    let MachineClient::Google {
      client,
      id: identity,
      account,
      revision,
    } = open_machine(s, snap, &u.server).await?
    else {
      return Err(stale());
    };
    points::require_gcp_point(
      &client,
      Some(&u.server),
      CloudPoint::Firewall,
    )
    .await?;
    if identity != *expected
      || account != op.account
      || revision != op.revision
    {
      return Err(stale());
    }
    let (_, nic_fws) =
      read(client.instance_firewalls(&identity)).await?;
    let vpcs = gcp::collect_vpc_groups(&identity.project, &nic_fws)?;
    let vpc = vpcs
      .iter()
      .find(|v| v.canonical == u.group)
      .ok_or_else(stale)?;
    gcp_rules::check_fingerprint(
      &vpc.rules,
      &vpc.policies,
      &u.fingerprint,
    )?;
    let (mut a, _, _) =
      gcp::analyze(s, snap, &client, u, &nic_fws).await?;
    if a.members != u.members || a.lockout != u.lockout {
      return Err(stale());
    }
    let mut probes = vec![];
    if u.lockout {
      progress("正在用新连接核对改前可达性".into());
      let values = sample(s, &a.probes, cancel).await;
      for (p, ok) in a.probes.drain(..).zip(values) {
        if ok == Some(true) {
          probes.push(p);
        }
      }
      if probes.is_empty() {
        progress(
          "没有可用的新连接基线，只能靠 agent 在线状态判断".into(),
        );
      }
      let (_, fresh_fws) =
        read(client.instance_firewalls(&identity)).await?;
      let fresh_vpcs =
        gcp::collect_vpc_groups(&identity.project, &fresh_fws)?;
      let fresh_vpc = fresh_vpcs
        .iter()
        .find(|v| v.canonical == u.group)
        .ok_or_else(stale)?;
      gcp_rules::check_fingerprint(
        &fresh_vpc.rules,
        &fresh_vpc.policies,
        &u.fingerprint,
      )?;
    }
    let r = Record {
      run: id.into(),
      seed: op.seed.clone(),
      update: u.clone(),
      original: vpc.rules.clone(),
      probes,
      online: a.online,
      deadline: db::now_ms() + WINDOW,
      stage: Stage::Writing,
      pending_op: None,
    };
    Ok((client, r))
  })
  .await?;
  store(s, r.clone()).await?;
  let mut m = u.mutation.clone();
  let mut pending_op = None;
  let result = gcp_exec::apply_mutation(
    &client,
    &mut m,
    &mut pending_op,
    &op.seed,
    &progress,
    cancel,
    |mutation, op_name| {
      let mut copy = r.clone();
      copy.update.mutation = mutation;
      copy.pending_op = op_name;
      async move {
        store(s, copy).await?;
        if cancel.is_cancelled() {
          return Err(ApiError::new(
            ErrorCode::Cancelled,
            "执行被取消",
          ));
        }
        Ok(())
      }
    },
  )
  .await;
  r.update.mutation = m;
  r.pending_op = pending_op;
  r.deadline = db::now_ms() + WINDOW;
  r.stage = match result {
    Err(gcp_exec::ApplyErr::Uncertain(msg)) => {
      return Err(unconfirmed(s, &mut r, &msg, &progress).await);
    }
    Err(gcp_exec::ApplyErr::Cancelled) => {
      // 保留 r.pending_op，交由 rollback 在不受外层 cancel 影响的有界超时内等终态后再安全回滚。
      Stage::Revert("执行被取消".into())
    }
    Err(gcp_exec::ApplyErr::Denied) => {
      r.pending_op = None;
      let err = points::gcp_point_denied(
        &client,
        Some(&u.server),
        CloudPoint::Firewall,
      )
      .await;
      let undo = rollback(
        s,
        &mut r,
        &err.message,
        &progress,
        Some(RollbackClient::Google(client)),
      )
      .await;
      return Err(with_undo_failure(err, undo));
    }
    Err(gcp_exec::ApplyErr::Failed(e)) => {
      r.pending_op = None;
      Stage::Revert(e.message)
    }
    Ok(()) if cancel.is_cancelled() => {
      r.pending_op = None;
      Stage::Revert("执行被取消".into())
    }
    Ok(()) if u.lockout => {
      r.pending_op = None;
      Stage::Watching
    }
    Ok(()) => {
      r.pending_op = None;
      Stage::Keep
    }
  };
  if let Err(e) = store(s, r.clone()).await {
    r.stage = Stage::Revert(e.message);
  }
  finish(s, r, progress, cancel, Some(RollbackClient::Google(client)))
    .await
}

pub(crate) async fn resume(
  s: &AppState,
  id: &str,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let key = id.to_string();
  let mut r =
    s.db.call(move |c| load(c, &key)).await?.ok_or_else(stale)?;
  let _lock =
    s.locks.lock_key("cloud.firewall", &r.update.group).await;
  progress("控制面恢复，继续核对防火墙变更".into());
  let gcp_pending =
    matches!(r.update.instance, InstanceId::Google(_))
      && matches!(r.stage, Stage::Writing | Stage::Unconfirmed(_));
  if r.stage == Stage::Writing || gcp_pending {
    let aliyun_id = match &r.update.instance {
      InstanceId::Aliyun(id) => Some(id.clone()),
      InstanceId::Google(_) => None,
    };
    if let Some(id) = aliyun_id {
      let applied = async {
        let client = direct(s, &r).await?;
        let (_, live) = client
          .ingress(&id.region, &r.update.group)
          .await
          .map_err(provider)?;
        Ok::<_, ApiError>(r.update.mutation.applied(&live, &r.seed))
      }
      .await;
      r.stage = if matches!(applied, Ok(true)) {
        r.deadline = db::now_ms() + WINDOW;
        if r.update.lockout {
          Stage::Watching
        } else {
          Stage::Keep
        }
      } else {
        Stage::Revert("控制面中断，写入未确认".into())
      };
      store(s, r.clone()).await?;
    } else {
      let client = match open_gcp_retry(s, &r, cancel).await {
        Ok(client) => client,
        Err(e) => {
          return Err(
            unconfirmed(s, &mut r, &e.message, &progress).await,
          );
        }
      };
      let confirmed_op = if let Some(op_name) = r.pending_op.clone() {
        match gcp_exec::wait_op(
          &client,
          &op_name,
          None,
          gcp_exec::OP_TIMEOUT,
          &progress,
          cancel,
        )
        .await
        {
          gcp_exec::OpOutcome::NotFound(msg)
          | gcp_exec::OpOutcome::Denied(msg)
          | gcp_exec::OpOutcome::Unconfirmed(msg) => {
            return Err(
              unconfirmed(s, &mut r, &msg, &progress).await,
            );
          }
          gcp_exec::OpOutcome::Cancelled => {
            return Err(
              unconfirmed(
                s,
                &mut r,
                "恢复等待被取消，云端操作结果未确认",
                &progress,
              )
              .await,
            );
          }
          gcp_exec::OpOutcome::Done => {
            r.pending_op = None;
            store(s, r.clone()).await?;
            Some(None)
          }
          gcp_exec::OpOutcome::Rejected(msg) => {
            r.pending_op = None;
            store(s, r.clone()).await?;
            Some(Some(msg))
          }
        }
      } else {
        None
      };
      let applied =
        match gcp_exec::applied(&client, &r.update.mutation).await {
          Ok(v) => v,
          Err(e) => {
            return Err(
              unconfirmed(s, &mut r, &e.message, &progress).await,
            );
          }
        };
      if applied {
        r.deadline = db::now_ms() + WINDOW;
        r.stage = if r.update.lockout {
          Stage::Watching
        } else {
          Stage::Keep
        };
      } else if let Some(rejected) = confirmed_op {
        r.stage = Stage::Revert(match rejected {
          Some(msg) => format!("云端操作失败：{msg}"),
          None => "控制面中断，写入未完成".into(),
        });
      } else {
        return Err(
          unconfirmed(
            s,
            &mut r,
            "控制面在写入阶段中断且未记录操作编号，无法确认云端是否仍有在途变更",
            &progress,
          )
          .await,
        );
      }
      store(s, r.clone()).await?;
    }
  }
  if r.stage == Stage::Watching {
    // 等待启动时 Agent 重新注册；即使已过期也必须执行一次完整的新连接检查。
    for _ in 0..20 {
      if r
        .online
        .iter()
        .chain(r.probes.iter().map(|p| &p.peer))
        .all(|peer| s.hub.is_online(peer))
      {
        break;
      }
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
  }
  finish(s, r, progress, cancel, None).await
}

#[cfg(test)]
mod tests {
  use super::*;
  #[tokio::test]
  async fn fresh_connections_survive_restart_and_respect_intent() {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s2", false, |op| {
      assert!(
        matches!(op, AgentOp::Probe { targets } if targets[0].plain)
      );
      Ok(json!([false]))
    });
    let cancel = CancellationToken::new();
    let mut r: Record = serde_json::from_value(json!({
      "run":"test", "seed":"seed", "stage":"Watching", "deadline":0,
      "online":["s2"], "original":[],
      "probes":[{"peer":"s2", "addr":"s1:22", "core":false, "intended_close":true}],
      "update":{
        "server":"s1", "group":"group", "fingerprint":"hash", "members":"members",
        "instance":{"account_id":"1","region":"cn-test","instance_id":"i-test"},
        "lockout":true, "mutation":{
          "before":null, "after":{"IpProtocol":"tcp","PortRange":"22/22","Policy":"drop"},
          "replace":false, "new_id":"added", "removing":false
        }
      }
    })).unwrap();
    // 重启时已过期，仍须实测。主动关闭 SSH 应正常结束。
    store(&state, r.clone()).await.unwrap();
    resume(&state, "test", Arc::new(|_| {}), &cancel)
      .await
      .unwrap();
    let saved =
      state.db.call(|c| load(c, "test")).await.unwrap().unwrap();
    assert_eq!(saved.stage, Stage::Keep);

    // Agent 长连接仍在线，新连接失败。控制面入口不豁免有意关闭。
    r.probes[0].core = true;
    assert_eq!(
      lost(&r.probes, &[Some(false)], true).as_deref(),
      Some("s2 无法新建到 s1:22 的连接")
    );
    assert_eq!(lost(&r.probes, &[None], false), None);
    assert_eq!(
      lost(&r.probes, &[None], true).as_deref(),
      Some("s2 失联，无法确认连通性")
    );
    let pair = [
      r.probes[0].clone(),
      Probe {
        peer: "s3".into(),
        addr: "s1:443".into(),
        core: true,
        intended_close: false,
      },
    ];
    assert_eq!(
      lost(&pair, &[None, Some(false)], true).as_deref(),
      Some("s3 无法新建到 s1:443 的连接")
    );
    r.probes[0].core = false;
    r.probes[0].intended_close = false;
    store(&state, r.clone()).await.unwrap();
    assert!(matches!(
      observe(&state, &r, &cancel).await.unwrap(),
      Stage::Revert(_)
    ));
    assert!(state.hub.is_online("s2"));
  }
}
