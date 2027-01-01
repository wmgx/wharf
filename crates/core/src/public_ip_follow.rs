//! Q9：仅跟进已纳管记录的 IP 内容变化。

use std::{
  collections::BTreeSet, net::IpAddr, sync::Arc, time::Duration,
};

use wharf_api_types::{
  ApiError,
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

pub(crate) fn changed(
  state: Arc<AppState>,
  server: String,
  old: IpAddr,
  new: IpAddr,
) {
  // 换绑和该机电源操作期间忽略中间地址，避免抢跑自动修改 DNS。
  if old == new
    || !is_public(new)
    || state.locks.global_held()
    || state.locks.key_locked("power", &server)
  {
    return;
  }
  tokio::spawn(async move {
    if let Err(err) = follow(&state, &server, old, new).await {
      tracing::warn!(server, "自动跟进公网 IP 失败：{}", err.message);
    }
  });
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
