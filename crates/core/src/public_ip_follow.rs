//! Q9：仅跟进已纳管记录的 IP 内容变化。

use std::{
  collections::BTreeSet, net::IpAddr, sync::Arc, time::Duration,
};

use wharf_api_types::{
  ApiError, ErrorCode,
  net_probe::is_public,
  plan::{
    Action, ApplyRequest, Layer, PlanItem, PlanRequest, RunStatus,
  },
  view::Perm,
};

use crate::{
  apply,
  planner::{self, Planned, Step},
  snapshot,
  state::AppState,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FollowInput {
  pub(crate) old: IpAddr,
  pub(crate) new: IpAddr,
  pub(crate) global_held: bool,
  pub(crate) power_locked: bool,
  pub(crate) has_power_record: bool,
  pub(crate) hold_created_at_ms: Option<i64>,
  pub(crate) now_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowAction {
  /// 无需动作（地址未变、非公网地址或全局锁持有中）。
  Ignore,
  /// 本机电源锁持有中：交由当前电源执行流处理，不自动修改 DNS。
  DeferToPower,
  /// 存在未完结电源记录或电源抑制标记：禁止自动改 DNS，改为生成待确认 DNS 计划。
  PlanOnly,
  /// 正常公网 IP 变更：走自动跟进（plan + apply）。
  AutoApply,
}

pub(crate) fn hold_active(
  hold_created_at_ms: Option<i64>,
  now_ms: i64,
) -> bool {
  hold_created_at_ms.is_some_and(|ts| {
    now_ms.saturating_sub(ts) < crate::cloud::power::DNS_HOLD_TTL_MS
  })
}

pub(crate) fn decide(input: &FollowInput) -> FollowAction {
  if input.old == input.new
    || !is_public(input.new)
    || input.global_held
  {
    return FollowAction::Ignore;
  }
  if input.power_locked {
    return FollowAction::DeferToPower;
  }
  if input.has_power_record
    || hold_active(input.hold_created_at_ms, input.now_ms)
  {
    return FollowAction::PlanOnly;
  }
  FollowAction::AutoApply
}

pub(crate) fn changed(
  state: Arc<AppState>,
  server: String,
  old: IpAddr,
  new: IpAddr,
) {
  // 换绑、非公网地址和本机电源锁持有期间直接跳过；其余情况在异步任务中读取持久化记录与抑制标记判定。
  if old == new
    || !is_public(new)
    || state.locks.global_held()
    || state.locks.key_locked("power", &server)
  {
    return;
  }
  tokio::spawn(async move {
    if let Err(err) = handle(&state, &server, old, new).await {
      tracing::warn!(server, "自动跟进公网 IP 失败：{}", err.message);
    }
  });
}

pub(crate) async fn handle(
  state: &Arc<AppState>,
  server: &str,
  old: IpAddr,
  new: IpAddr,
) -> Result<(), ApiError> {
  let now_ms = crate::db::now_ms();
  let name = server.to_owned();
  let (has_power_record, hold) = state
    .db
    .call(move |c| {
      let has_record =
        crate::cloud::power::has_active_power_record_in(c, &name)?;
      let hold = crate::cloud::power::load_dns_hold_in(c, &name)?;
      if let Some(h) = &hold
        && !hold_active(Some(h.created_at_ms), now_ms)
      {
        let _ = crate::cloud::power::clear_dns_hold_in(c, &name);
      }
      Ok((has_record, hold))
    })
    .await?;
  let input = FollowInput {
    old,
    new,
    global_held: state.locks.global_held(),
    power_locked: state.locks.key_locked("power", server),
    has_power_record,
    hold_created_at_ms: hold.map(|h| h.created_at_ms),
    now_ms,
  };
  match decide(&input) {
    FollowAction::Ignore | FollowAction::DeferToPower => Ok(()),
    FollowAction::PlanOnly => {
      plan_only(state, server, old, new).await
    }
    FollowAction::AutoApply => follow(state, server, old, new).await,
  }
}

async fn plan_only(
  state: &Arc<AppState>,
  server: &str,
  old: IpAddr,
  new: IpAddr,
) -> Result<(), ApiError> {
  let Some(_write) =
    state.core_move.background_write("生成电源后 DNS 修正计划")
  else {
    return Ok(());
  };
  if state.is_safe_mode() {
    return Ok(());
  }
  let snap = snapshot::load(&state.db).await?;
  let world = &snap.world;
  if world
    .servers
    .get(server)
    .is_none_or(|row| row.settings.public_ip.is_some())
  {
    crate::cloud::power::clear_dns_hold(state, server).await;
    return Ok(());
  }
  if snap
    .net(world)
    .public_ip
    .get(server)
    .and_then(|ip| ip.parse::<IpAddr>().ok())
    != Some(new)
  {
    return Ok(());
  }
  let note = format!(
    "{server} 电源操作后公网 IP 变化（{old} → {new}），DNS 修正计划"
  );
  match tokio::time::timeout(
    Duration::from_secs(30),
    planner::plan_server_dns(state, server, &note),
  )
  .await
  {
    Ok(Ok(Some(planned))) => {
      let plan_id = planned.plan.plan_id.clone();
      planner::save(state, &planned).await?;
      crate::cloud::power::clear_dns_hold(state, server).await;
      let _ = crate::notify::send(
        state,
        &crate::notify::Event {
          title: format!("{server} 公网 IP 已变化"),
          body: format!(
            "{old} → {new}，已生成待确认 DNS 修正计划 {plan_id}（未自动执行）。请运行 wharf plan show {plan_id} 核对后手动 apply。"
          ),
        },
      )
      .await;
      Ok(())
    }
    Ok(Ok(None)) => {
      crate::cloud::power::clear_dns_hold(state, server).await;
      Ok(())
    }
    Ok(Err(e)) => Err(e),
    Err(_) => Err(ApiError::new(
      ErrorCode::Timeout,
      "生成电源后 DNS 修正计划超时",
    )),
  }
}

fn only_address_changed(
  item: &PlanItem,
  old: IpAddr,
  new: IpAddr,
) -> bool {
  let (Some(before), Some(after)) = (&item.before, &item.after)
  else {
    return false;
  };
  if item.layer != Layer::Dns || item.action != Action::Update {
    return false;
  }
  let address = |row: &serde_json::Value| {
    row
      .get("content")
      .and_then(|v| v.as_str())
      .and_then(|text| text.parse::<IpAddr>().ok())
  };
  if address(before) != Some(old) || address(after) != Some(new) {
    return false;
  }
  let mut expected = before.clone();
  expected["content"] = after["content"].clone();
  expected == *after
}

fn can_apply(
  plan: &Planned,
  world: &crate::world::World,
  server: &str,
  old: IpAddr,
  new: IpAddr,
) -> bool {
  !plan.steps.is_empty()
    && !plan.plan.items.is_empty()
    && plan.writes.is_empty()
    && plan.plan.needs_confirm.is_empty()
    && plan.host_requirements.is_empty()
    && plan
      .plan
      .items
      .iter()
      .all(|item| only_address_changed(item, old, new))
    && plan.steps.iter().all(|p| match &p.step {
      Step::DnsUpsert {
        hostname,
        spec,
        existing: Some(_),
        extra,
        expected_gateway: Some(gateway),
        ..
      } => {
        extra.is_empty()
          && spec.tunnel.is_none()
          && world.routes.contains_key(hostname)
          && matches!(spec.record_type.as_str(), "A" | "AAAA")
          && spec.content.parse::<IpAddr>().ok() == Some(new)
          && world
            .gateways
            .get(gateway)
            .is_some_and(|g| g.spec.server == server)
      }
      _ => false,
    })
}

async fn follow(
  state: &Arc<AppState>,
  server: &str,
  old: IpAddr,
  new: IpAddr,
) -> Result<(), ApiError> {
  let Some(write) =
    state.core_move.background_write("自动跟进公网 IP")
  else {
    return Ok(());
  };
  if state.is_safe_mode() {
    return Ok(());
  }
  let snap = snapshot::load(&state.db).await?;
  let world = &snap.world;
  if world
    .servers
    .get(server)
    .is_none_or(|row| row.settings.public_ip.is_some())
    || snap
      .net(world)
      .public_ip
      .get(server)
      .and_then(|ip| ip.parse().ok())
      != Some(new)
    || !world.gateways.values().any(|g| g.spec.server == server)
  {
    return Ok(());
  }
  let plan = planner::make_plan(
    state,
    PlanRequest {
      note: Some(format!("{server} 公网 IP 变化，自动更新解析")),
      ..Default::default()
    },
  )
  .await?;
  if !can_apply(&plan, world, server, old, new) {
    return Ok(());
  }
  planner::save(state, &plan).await?;
  let run = apply::start_with_actor(
    state.clone(),
    ApplyRequest {
      plan_id: plan.plan.plan_id,
      confirm: vec![],
      skip_snapshot: false,
      verify_before_dns: None,
      confirm_within_secs: None,
      wait_lock_secs: None,
    },
    &BTreeSet::from([Perm::Apply]),
    None,
    "公网 IP 自动跟进",
  )
  .await?;
  drop(write);
  let status =
    tokio::time::timeout(Duration::from_secs(120), async {
      loop {
        let status =
          apply::load_run(state, &run.run_id).await?.status;
        if status.finished() {
          return Ok::<_, ApiError>(status);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
      }
    })
    .await;
  let status = match status {
    Ok(Ok(RunStatus::Succeeded)) => "已自动更新",
    Ok(Ok(_)) => "自动更新失败",
    _ => "执行状态待确认",
  };
  let Some(_write) =
    state.core_move.background_write("通知公网 IP 自动跟进结果")
  else {
    return Ok(());
  };
  crate::notify::send(
    state,
    &crate::notify::Event {
      title: format!("{server} 公网 IP 已变化"),
      body: format!(
        "{old} → {new}，DNS {status}。执行记录 {}",
        run.run_id
      ),
    },
  )
  .await
}

#[test]
fn public_ip_follow_only_allows_address_changes_to_existing_records()
{
  let ip = |text: &str| text.parse::<IpAddr>().unwrap();
  let mut item: PlanItem = serde_json::from_value(serde_json::json!({
    "id": 1, "address": "route/site.test", "layer": "dns", "action": "update",
    "before": {"type":"A", "content":"203.0.113.2", "ttl":60},
    "after": {"type":"A", "content":"203.0.113.3", "ttl":60}, "reason":"fixture"
  })).unwrap();
  let old = ip("203.0.113.2");
  let new = ip("203.0.113.3");
  assert!(only_address_changed(&item, old, new));
  item.after.as_mut().unwrap()["ttl"] = 300.into();
  assert!(!only_address_changed(&item, old, new));
}

#[test]
fn decide_suppresses_power_and_allows_normal_public_ip_follow() {
  let old: IpAddr = "93.184.216.1".parse().unwrap();
  let new: IpAddr = "93.184.216.2".parse().unwrap();
  let doc_ip: IpAddr = "203.0.113.99".parse().unwrap();
  // 必须使用真正能通过 is_public 的公网测试地址，避免被前置地址过滤掩盖。
  assert!(is_public(old) && is_public(new));
  assert!(!is_public(doc_ip));

  // 旧逻辑只判断地址变化、公网有效、全局锁和本机电源锁。
  let old_logic_auto_applies = |inp: &FollowInput| {
    inp.old != inp.new
      && is_public(inp.new)
      && !inp.global_held
      && !inp.power_locked
  };

  let now = 1_700_000_000_000_i64;
  // 1. 控制面启动初期：存在未完结 cloud.power.* 记录，尚未拿到内存 power 锁。
  let startup_race = FollowInput {
    old,
    new,
    global_held: false,
    power_locked: false,
    has_power_record: true,
    hold_created_at_ms: None,
    now_ms: now,
  };
  assert!(old_logic_auto_applies(&startup_race));
  assert_eq!(decide(&startup_race), FollowAction::PlanOnly);

  // 2. 电源操作取消/超时后：锁与 cloud.power.* 已释放，但 24h 内持久化抑制标记仍在。
  let after_cancel_or_timeout = FollowInput {
    old,
    new,
    global_held: false,
    power_locked: false,
    has_power_record: false,
    hold_created_at_ms: Some(now - 60_000),
    now_ms: now,
  };
  assert!(old_logic_auto_applies(&after_cancel_or_timeout));
  assert_eq!(
    decide(&after_cancel_or_timeout),
    FollowAction::PlanOnly
  );

  // 3. 电源操作运行中持有 power 锁：交给电源流处理，不自动改 DNS。
  let locked = FollowInput {
    power_locked: true,
    ..startup_race
  };
  assert_eq!(decide(&locked), FollowAction::DeferToPower);

  // 4. 抑制标记超过 24 小时自动失效，防止永久残留。
  let expired_hold = FollowInput {
    hold_created_at_ms: Some(
      now - crate::cloud::power::DNS_HOLD_TTL_MS,
    ),
    ..after_cancel_or_timeout
  };
  assert_eq!(decide(&expired_hold), FollowAction::AutoApply);

  // 5. 正常服务器（无电源锁、无未完结电源记录、无抑制标记）：继续自动跟进。
  let normal = FollowInput {
    old,
    new,
    global_held: false,
    power_locked: false,
    has_power_record: false,
    hold_created_at_ms: None,
    now_ms: now,
  };
  assert_eq!(decide(&normal), FollowAction::AutoApply);

  // 6. 地址未变、非公网文档段或全局锁持有时忽略。
  assert_eq!(
    decide(&FollowInput { new: old, ..normal }),
    FollowAction::Ignore
  );
  assert_eq!(
    decide(&FollowInput {
      new: doc_ip,
      ..normal
    }),
    FollowAction::Ignore
  );
  assert_eq!(
    decide(&FollowInput {
      global_held: true,
      ..normal
    }),
    FollowAction::Ignore
  );
}
