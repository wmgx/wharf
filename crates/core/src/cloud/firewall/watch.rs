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

async fn records(
  s: &AppState,
  id: &AliyunIdentity,
) -> Result<Vec<Record>, ApiError> {
  let rows =
    s.db.call(|c| db::settings_with_prefix(c, PREFIX)).await?;
  let mut result = vec![];
  for raw in rows.values() {
    let record: Record =
      serde_json::from_str(raw).map_err(db::json_err)?;
    let i = &record.update.instance;
    if i.account_id == id.account_id && i.region == id.region {
      result.push(record);
    }
  }
  Ok(result)
}

pub(super) async fn idle(
  s: &AppState,
  id: &AliyunIdentity,
  group: &str,
) -> Result<(), ApiError> {
  if records(s, id)
    .await?
    .iter()
    .any(|r| r.update.group == group)
  {
    return Err(
      ApiError::new(ErrorCode::Busy, "这个安全组仍在执行或观察中")
        .with_hint("请先结束观察再重新预览"),
    );
  }
  Ok(())
}

fn view(r: &Record) -> Value {
  json!({"run_id":r.run,"server":r.update.server,"group":choice(&r.update.group,None),
    "watching":r.stage==Stage::Watching,"deadline":r.deadline,
    "remaining":(r.deadline-db::now_ms()).max(0)/1000})
}

pub(super) async fn active(
  s: &AppState,
  id: &AliyunIdentity,
) -> Result<Vec<Value>, ApiError> {
  Ok(
    records(s, id)
      .await?
      .iter()
      .filter(|r| r.stage == Stage::Watching)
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
  server: String,
  rollback: bool,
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
  audit.set_detail(format!(
    "{}防火墙变更 {id}",
    if d.rollback { "撤回" } else { "确认" }
  ));
  let data = s
    .db
    .call(move |c| {
      let mut r = load(c, &id)?
        .ok_or_else(|| ApiError::not_found("观察已结束"))?;
      if r.update.server != d.server
        || r.stage != Stage::Watching
        || db::now_ms() >= r.deadline
      {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "当前无法结束观察，请刷新执行记录",
        ));
      }
      r.stage = if d.rollback {
        Stage::Revert("用户要求立即撤回".into())
      } else {
        Stage::Keep
      };
      save(c, &r)?;
      Ok(view(&r))
    })
    .await?;
  Ok(Json(data))
}

// 只保留改前从同一来源能建立的新连接。调用失败不等于 TCP 探测返回 false。
fn lost(
  probes: &[Probe],
  results: &[Option<bool>],
  expired: bool,
) -> Option<String> {
  probes.iter().zip(results).find_map(|(p, ok)| {
    if (!p.intended_close || p.core)
      && (*ok == Some(false) || expired && ok.is_none())
    {
      Some(format!("{} 无法新建到 {} 的连接", p.peer, p.addr))
    } else {
      None
    }
  })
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

async fn direct(s: &AppState, r: &Record) -> Result<Ecs, ApiError> {
  let id = &r.update.instance;
  let token = aliyun::subject(s, &id.account_id).await?;
  wharf_providers::aliyun::direct(&id.account_id, &id.region, &token)
    .await
    .map_err(provider)
}

fn denied(e: &ApiError) -> bool {
  e.details.as_ref().is_some_and(|d| {
    d["provider_code"] == wharf_providers::error::code::AUTH_FAILED
  })
}

async fn rollback(
  s: &AppState,
  r: &Record,
  reason: &str,
  progress: &ProgressFn,
  client: Option<Ecs>,
) -> Result<(), ApiError> {
  let u = &r.update;
  let mut direct_client = client.and_then(|c| c.into_direct().ok());
  let mut last = String::new();
  for n in 1..=3 {
    progress(format!("正在撤回（{n}/3）· {reason}"));
    // 重启后重新换证。每次都先回读并核对归属，同一步复用原 ClientToken。
    let attempt = async {
      let client = match &direct_client {
        Some(c) => c,
        None => direct_client.insert(direct(s, r).await?),
      };
      u.mutation
        .rollback(client, &u.instance.region, &u.group, &r.seed)
        .await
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
          direct_client = None;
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
  let msg = format!(
    "回滚失败 · {reason} · {last}。请去阿里云控制台检查安全组 {}，{}",
    u.group,
    recovery.join("，")
  );
  progress(msg.clone());
  if !s.is_safe_mode() {
    crate::notify::deliver(
      s,
      &crate::notify::Event {
        title: "安全组回滚失败".into(),
        body: msg.clone(),
      },
    )
    .await;
  }
  Err(
    ApiError::new(ErrorCode::Provider, msg)
      .with_hint("请立即在阿里云控制台人工恢复"),
  )
}

async fn finish(
  s: &AppState,
  mut r: Record,
  progress: ProgressFn,
  cancel: &CancellationToken,
  client: Option<Ecs>,
) -> Result<(), ApiError> {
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
  if let Stage::Revert(reason) = &r.stage {
    let _ = store(s, r.clone()).await;
    return rollback(s, &r, reason, &progress, client).await;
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
  let (client, mut r) = cancellable(cancel, async {
    let (client, identity, name, revision) =
      machine(s, snap, &u.server, true).await?;
    if identity != u.instance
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
          "没有可用的新连接基线，只能靠 agent 在线状态判断".into(),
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
      &u.instance.region,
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
      let err = manage_error(&u.server);
      if let Err(failure) =
        rollback(s, &r, &err.message, &progress, Some(client)).await
        && failure.code != ErrorCode::Conflict
      {
        return Err(failure);
      }
      return Err(err);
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
  finish(s, r, progress, cancel, Some(client)).await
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
  if r.stage == Stage::Writing {
    let u = &r.update;
    let applied = async {
      let client = direct(s, &r).await?;
      let (_, live) = client
        .ingress(&u.instance.region, &u.group)
        .await
        .map_err(provider)?;
      Ok::<_, ApiError>(u.mutation.applied(&live, &r.seed))
    }
    .await;
    r.stage = if matches!(applied, Ok(true)) {
      r.deadline = db::now_ms() + WINDOW;
      if u.lockout {
        Stage::Watching
      } else {
        Stage::Keep
      }
    } else {
      Stage::Revert("控制面中断，写入未确认".into())
    };
    store(s, r.clone()).await?;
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
    assert!(lost(&r.probes, &[Some(false)], true).is_some());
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
