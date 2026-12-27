//! 强制移除只放弃指定对象的管理。远端清理单列步骤，不能再生成旧机上的删除任务。
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Action, Impact, Layer},
  view::{Perm, TaskKind},
};

use crate::{
  auth::Auth,
  db::{self, sql_err},
  pending,
  planner::{self, Builder, Planned, RemoteRef, Step, StepPlan},
  snapshot,
  state::AppState,
  world::{
    self, KIND_DNS, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
    KIND_SERVICE, World,
  },
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
  force_remove: Target,
  #[serde(default)]
  note: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Target {
  kind: String,
  name: String,
}

pub(crate) fn require_admin(auth: &Auth) -> Result<(), ApiError> {
  if !auth.has(Perm::Admin) || auth.services.is_some() {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "强制移除需要全局管理员权限",
    ));
  }
  Ok(())
}

fn conflict(msg: impl Into<String>) -> ApiError {
  ApiError::new(ErrorCode::Conflict, msg)
    .with_hint("先迁移或解除这些引用，再重新预览")
}

// 只移除残留记录时，资源版本不会改变。旧计划和续跑都不能重新创建已放弃的清理。
pub(crate) fn check_cleanup(
  c: &Connection,
  steps: &[StepPlan],
) -> Result<(), ApiError> {
  if !steps.iter().any(|s| {
    matches!(
      s.step,
      Step::ServiceDown { .. }
        | Step::GatewayDown { .. }
        | Step::TunnelDelete { .. }
        | Step::DnsRecordDelete { .. }
    )
  }) {
    return Ok(());
  }
  let world = World::from_rows(db::all_resources(c)?)?;
  let pending = pending::load(c)?;
  for entry in steps {
    let active = match &entry.step {
      Step::ServiceDown {
        server,
        service,
        instance_id,
        purge_data,
        ..
      } => {
        if world.services.contains_key(service) {
          continue;
        }
        if let Some(id) = instance_id {
          pending.service_deletes.iter().any(|p| {
            p.service == *service
              && p.server == *server
              && p.instance_id == *id
              && p.purge_data == *purge_data
          })
        } else {
          db::deployed_servers(c)?.get(service) == Some(server)
        }
      }
      Step::GatewayDown {
        gateway, server, ..
      } => {
        world
          .gateways
          .get(gateway)
          .is_some_and(|g| g.spec.server == *server)
          || pending
            .gateway_downs
            .iter()
            .any(|p| p.gateway == *gateway && p.server == *server)
      }
      Step::TunnelDelete {
        account,
        scope,
        tunnel_id,
        ..
      } => {
        db::tunnels(c)?.values().any(|t| {
          t.account == *account
            && t.scope == *scope
            && t.tunnel_id == *tunnel_id
        }) || pending.tunnel_deletes.iter().any(|p| {
          p.account == *account
            && p.scope == *scope
            && p.tunnel_id == *tunnel_id
        })
      }
      Step::DnsRecordDelete {
        owner,
        account,
        remote,
        ..
      } => db::owned_records(c)?.iter().any(|o| {
        o.route_id == *owner
          && o.account == *account
          && o.scope == remote.scope
          && o.remote_id == remote.remote_id
      }),
      _ => continue,
    };
    if !active {
      return Err(ApiError::new(
        ErrorCode::PlanStale,
        "清理已完成或已取消，请重新预览",
      ));
    }
  }
  Ok(())
}

// 资源版本以外也要核对任务、旧实例和厂商记录，防止预览后同名对象被替换。
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Removal {
  target: Target,
  created: BTreeMap<String, (i64, Option<String>)>,
  tasks: BTreeMap<String, i64>,
  deployments: BTreeMap<String, (String, i64)>,
  pending: BTreeSet<(String, String, i64)>,
  owned: Vec<db::OwnedRecord>,
  identity: Option<String>,
  gateways: BTreeSet<String>,
}

impl Removal {
  pub(crate) fn server(&self) -> Option<&str> {
    (self.target.kind == KIND_SERVER).then_some(&self.target.name)
  }

  pub(crate) fn address(&self) -> String {
    format!("{}/{}", self.target.kind, self.target.name)
  }

  fn collect(
    state: &AppState,
    c: &Connection,
    target: Target,
  ) -> Result<(Self, World), ApiError> {
    let (current, net) = crate::plan_baseline::load_world_and_net(c)?;
    let mut desired = current.clone();
    let name = target.name.as_str();
    let kind = target.kind.as_str();
    let server = (kind == KIND_SERVER).then_some(name);
    let mut identity = None;
    let mut owners = BTreeSet::new();
    let mut services = BTreeSet::new();
    let mut gateways = BTreeSet::new();

    if let Some(server) = server {
      if net.core_server.as_deref().is_none_or(|core| core == server)
      {
        return Err(conflict(
          "无法确认目标机不是控制面，已阻止强制移除",
        ));
      }
      if state.hub.is_online(server) {
        return Err(ApiError::new(
          ErrorCode::Conflict,
          "服务器已在线，仅允许强制移除离线机器",
        ));
      }
      identity = c
        .query_row(
          "SELECT (SELECT public_key FROM agents WHERE server=?1)",
          [server],
          |r| r.get(0),
        )
        .map_err(sql_err)?;
      desired.servers.remove(server);
      services.extend(
        current
          .services
          .iter()
          .filter(|(_, r)| r.spec.server == server)
          .map(|(n, _)| n.clone()),
      );
      gateways.extend(
        current
          .gateways
          .iter()
          .filter(|(_, r)| r.spec.server == server)
          .map(|(n, _)| n.clone()),
      );
      // 网关配置可能已先删除。迁往别处的同名网关仍要保留隧道。
      for p in pending::load(c)?.gateway_downs {
        if p.server == server
          && !p.keep_tunnel
          && !current.gateways.contains_key(&p.gateway)
        {
          gateways.insert(p.gateway);
        }
      }
    }
    if kind == KIND_SERVICE && current.services.contains_key(name) {
      services.insert(name.to_string());
    }
    if kind == KIND_GATEWAY {
      gateways.insert(name.to_string());
    }
    for service in &services {
      desired.services.remove(service);
    }
    for gateway in &gateways {
      desired.gateways.remove(gateway);
    }
    for (host, row) in &current.routes {
      let remove = (kind == KIND_ROUTE && host == name)
        || services.contains(&row.spec.service);
      if remove {
        if crate::join::is_core_route(
          &current,
          &net,
          &row.spec,
          state.listen_port,
        ) {
          return Err(conflict(format!("域名 {host} 是控制面入口")));
        }
        if kind != KIND_ROUTE
          && row.spec.paths.iter().any(|p| {
            p.service.as_ref().is_none_or(|s| !services.contains(s))
          })
        {
          return Err(conflict(format!(
            "域名 {host} 还有其他路径在使用"
          )));
        }
        desired.routes.remove(host);
        owners.insert(row.id.clone());
      } else if current
        .route_gateways(&row.spec)
        .iter()
        .any(|g| gateways.contains(*g))
      {
        return Err(conflict(format!(
          "域名 {host} 仍在使用要移除的网关"
        )));
      }
    }
    for (id, row) in &current.dns_records {
      if (kind == KIND_DNS && id == name)
        || server.is_some_and(|s| row.spec.server_ref() == Some(s))
      {
        desired.dns_records.remove(id);
        owners.insert(crate::dns_records::owner_id(id));
      }
    }
    for (host, gw) in current.layer4_tls_hosts() {
      if gateways.contains(gw) {
        owners.insert(format!("l4:{host}"));
      }
    }
    if let Some(server) = server {
      let refs =
        crate::api::server_config_references(c, &desired, server)?;
      if !refs.is_empty() {
        return Err(conflict(format!(
          "服务器 {server} 仍被引用：{}",
          refs.join("、")
        )));
      }
    }
    if !services.is_empty() {
      for provider in
        crate::public_services::load_providers(c)?.values()
      {
        if provider
          .service_name()
          .is_some_and(|s| services.contains(s))
        {
          return Err(conflict(format!(
            "公共服务 {} 仍在使用目标服务",
            provider.name
          )));
        }
      }
      for binding in crate::public_services::load_bindings(c)? {
        if services.contains(&binding.service) {
          return Err(conflict(format!(
            "服务 {} 仍绑定公共服务 {}",
            binding.service, binding.provider
          )));
        }
      }
    }
    desired.validate_against(&current)?;
    // 配置移除后，同名旧实例的部署也会被普通计划看见。
    let mut deployments = db::latest_deployments(c, true)?;
    deployments.retain(|service, (host, _)| {
      !desired.services.contains_key(service)
        && (services.contains(service)
          || server == Some(host.as_str())
          || (kind == KIND_SERVICE && service == name))
    });
    let mut pending = BTreeSet::new();
    let mut stmt = c.prepare(
      "SELECT kind,target_key,updated_at,payload FROM pending_steps"
    ).map_err(sql_err)?;
    let mut rows = stmt.query([]).map_err(sql_err)?;
    while let Some(row) = rows.next().map_err(sql_err)? {
      let ty: String = row.get(0).map_err(sql_err)?;
      let key: String = row.get(1).map_err(sql_err)?;
      let raw: String = row.get(3).map_err(sql_err)?;
      let selected = match ty.as_str() {
        "service_delete" | "gateway_down" => {
          let Some((obj, host)) = key.split_once('@') else {
            continue;
          };
          server == Some(host)
            || (name == obj
              && matches!(
                (kind, ty.as_str()),
                (KIND_SERVICE, "service_delete")
                  | (KIND_GATEWAY, "gateway_down")
              ))
        }
        "docker_proxy" | "egress" | "baseline" => {
          server == Some(key.as_str())
        }
        "gateway_after_dns" => gateways.contains(&key),
        "ensure_dirs" => {
          let p: pending::EnsureDirsPayload =
            serde_json::from_str(&raw).map_err(db::json_err)?;
          services.contains(&p.service)
            || server == Some(p.server.as_str())
        }
        "link_after_dns" => {
          key.split_once('/').is_some_and(|(s, _)| server == Some(s))
        }
        "tunnel_delete" => {
          let p: pending::TunnelDeletePayload =
            serde_json::from_str(&raw).map_err(db::json_err)?;
          gateways.contains(&p.gateway)
        }
        "migrate" | "adopt_data" | "backup_move" | "clone_data" => {
          let p: serde_json::Value =
            serde_json::from_str(&raw).map_err(db::json_err)?;
          if services.contains(&key)
            || server.is_some_and(|s| {
              ["server", "from", "to"]
                .iter()
                .any(|k| p[k].as_str() == Some(s))
            })
          {
            return Err(conflict(format!(
              "仍有未完成的操作 {ty}/{key}"
            )));
          }
          false
        }
        _ => false,
      };
      if selected {
        pending.insert((ty, key, row.get(2).map_err(sql_err)?));
      }
    }
    // 上次删除可能已经提交配置，只剩待清理的实例及其定时任务。
    services.extend(deployments.keys().cloned());
    for (ty, key, _) in &pending {
      if ty == "service_delete"
        && let Some((service, _)) = key.split_once('@')
        && !desired.services.contains_key(service)
      {
        services.insert(service.to_owned());
      }
    }
    let tasks: BTreeMap<_, _> = crate::tasks::load_rows(c)?
      .into_iter()
      .filter(|(_, spec, _)| match &spec.how {
        TaskKind::Exec { service, .. }
        | TaskKind::Action { service, .. } => {
          services.contains(service)
        }
        _ => server == Some(spec.server.as_str()),
      })
      .map(|(n, _, updated)| (n, updated))
      .collect();
    let owned: Vec<_> = db::owned_records(c)?
      .into_iter()
      .filter(|o| {
        owners.contains(&o.route_id)
          || (kind == KIND_DNS
            && o.route_id == crate::dns_records::owner_id(name))
          || (kind == KIND_ROUTE
            && !current.routes.contains_key(name)
            && o.hostname == name
            && o.route_id.starts_with("rt_"))
      })
      .collect();
    // 同名重建时版本会从 1 重新开始，删除前还要确认是原来那条记录。
    let mut created = BTreeMap::new();
    let mut lookup = c.prepare(
      "SELECT created_at, json_extract(meta, '$.id') FROM resources WHERE kind=?1 AND name=?2"
    ).map_err(sql_err)?;
    for write in desired.writes_from(&current) {
      if let db::Write::Delete { kind, name } = write {
        let stamp = lookup
          .query_row([&kind, &name], |row| {
            Ok((row.get(0)?, row.get(1)?))
          })
          .map_err(sql_err)?;
        created.insert(format!("{kind}/{name}"), stamp);
      }
    }
    if created.is_empty()
      && tasks.is_empty()
      && deployments.is_empty()
      && pending.is_empty()
      && owned.is_empty()
    {
      return Err(ApiError::not_found(format!(
        "{kind}/{name} 不存在或已移除"
      )));
    }
    Ok((
      Self {
        target,
        created,
        tasks,
        deployments,
        pending,
        owned,
        identity,
        gateways,
      },
      desired,
    ))
  }

  pub(crate) fn apply(
    &self,
    state: &AppState,
    c: &Connection,
    current: &World,
    writes: &[db::Write],
  ) -> Result<Vec<crate::tasks::RunGuard>, ApiError> {
    let (fresh, desired) =
      Self::collect(state, c, self.target.clone())?;
    if self != &fresh || desired.writes_from(current) != writes {
      return Err(ApiError::new(
        ErrorCode::PlanStale,
        "移除范围已变化，请重新预览",
      ));
    }
    // 配置不存在时，旧版本会根据最后一次部署重新尝试删容器。保留历史，只排除已放弃的部署。
    for (name, (_, id)) in &self.deployments {
      db::set_setting(
        c,
        &format!("forgotten_deployment.{name}"),
        Some(&id.to_string()),
      )?;
    }
    for name in &self.gateways {
      c.execute("DELETE FROM tunnels WHERE gateway=?1", [name])
        .map_err(sql_err)?;
    }
    let guards = self
      .tasks
      .keys()
      .map(|task| crate::tasks::forget(c, task))
      .collect::<Result<Vec<_>, _>>()?;
    if let Some(server) = self.server() {
      crate::api::clear_server(c, server)?;
    }
    for (kind, key, _) in &self.pending {
      pending::clear(c, kind, key)?;
    }
    for record in &self.owned {
      db::remove_owned(
        c,
        &record.account,
        &record.scope,
        &record.remote_id,
      )?;
    }
    Ok(guards)
  }
}

pub(crate) async fn plan(
  state: &std::sync::Arc<AppState>,
  req: Request,
) -> Result<Planned, ApiError> {
  let mut target = req.force_remove;
  match target.kind.as_str() {
    KIND_ROUTE => {
      target.name = world::normalize_route_hostname(&target.name)?
    }
    KIND_DNS => {
      target.name = crate::dns_records::normalize_id(&target.name)?
    }
    KIND_SERVICE | KIND_GATEWAY | KIND_SERVER => {
      wharf_api_types::validate_name(&target.kind, &target.name)?
    }
    _ => return Err(ApiError::invalid("不支持强制移除这种资源")),
  }
  let snap = snapshot::load(&state.db).await?;
  let current = &snap.world;
  let s = state.clone();
  let (removal, desired) = state
    .db
    .call(move |c| Removal::collect(&s, c, target))
    .await?;
  let writes = desired.writes_from(current);
  let mut b = Builder::default();
  let address = removal.address();
  let mut add = |addr: String, reason: &str| {
    b.item(
      addr,
      Layer::Config,
      Action::Delete,
      None,
      None,
      vec![Impact::Remove],
      reason,
    );
  };
  if !current.versions().contains_key(&address) {
    add(address.clone(), "放弃未完成的删除");
  }
  for write in &writes {
    let db::Write::Delete { kind, name } = write else {
      return Err(ApiError::new(
        ErrorCode::PlanStale,
        "配置已变化，请重新预览",
      ));
    };
    add(
      format!("{kind}/{name}"),
      match kind.as_str() {
        KIND_SERVER => "撤销接入并移除离线服务器",
        KIND_SERVICE => "移除服务记录，保留容器、数据和备份",
        KIND_GATEWAY => "移除网关记录，保留远端容器和隧道",
        KIND_ROUTE => "移除域名路由",
        KIND_DNS if removal.server().is_some() => {
          "移除指向旧服务器的 DNS 记录"
        }
        _ => "解除 DNS 管理，保留厂商记录",
      },
    );
  }
  for name in removal.tasks.keys() {
    add(format!("task/{name}"), "移除定时任务，保留历史及数据");
  }
  for (name, (server, _)) in &removal.deployments {
    if !current.services.contains_key(name) {
      add(
        format!("deployment/{name}@{server}"),
        "保留部署历史，停止清理旧容器",
      );
    }
  }
  for (kind, key, _) in &removal.pending {
    add(format!("pending/{kind}/{key}"), "取消待重试的清理");
  }
  if removal.target.kind == KIND_DNS {
    b.warnings
      .push("厂商侧 DNS 记录保留，解析可能仍然生效。".into());
  } else {
    b.warnings.push(
      "仅移除管理记录，保留主机、容器、数据、备份和远端隧道。".into(),
    );
  }
  if removal.target.kind != KIND_DNS {
    for record in &removal.owned {
      let title = format!("清理 {} 的托管 DNS 记录", record.hostname);
      let id = b.item(
        format!("dns/{}", record.hostname),
        Layer::Dns,
        Action::Delete,
        None,
        None,
        vec![Impact::Remove],
        &title,
      );
      b.step(
        vec![id],
        title,
        Step::DnsDelete {
          hostname: record.hostname.clone(),
          account: record.account.clone(),
          remote: RemoteRef {
            scope: record.scope.clone(),
            remote_id: record.remote_id.clone(),
            record_type: None,
          },
          owner: Some(record.route_id.clone()),
        },
      );
    }
  }
  let mut gateways = BTreeSet::new();
  for (host, row) in &current.routes {
    if !desired.routes.contains_key(host) {
      gateways.extend(current.route_gateways(&row.spec));
    }
  }
  for gateway in gateways {
    let Some(gw) = desired.gateways.get(gateway) else {
      continue;
    };
    if !state.hub.is_online(&gw.spec.server) {
      b.warnings
        .push(format!("网关 {gateway} 离线，远端路由可能仍在生效"));
      continue;
    }
    let expect =
      if gw.spec.kind == wharf_api_types::spec::GatewayKind::Caddy {
        match snapshot::gateway_render(
          &desired,
          &snap.net(&desired),
          gateway,
        ) {
          Ok(rendered) => Some(rendered.fingerprint()),
          Err(_) => {
            b.warnings.push(format!(
              "网关 {gateway} 配置生成失败，远端路由可能仍在生效"
            ));
            continue;
          }
        }
      } else {
        None
      };
    let title = format!("更新网关 {gateway} 的域名路由");
    let id = b.item(
      format!("gateway/{gateway}"),
      Layer::Gateway,
      Action::Update,
      None,
      None,
      vec![Impact::Downtime],
      &title,
    );
    b.step(
      vec![id],
      title,
      Step::GatewaySync {
        gateway: gateway.into(),
        after_dns: false,
        expect,
        stale_acme_domains: vec![],
      },
    );
  }
  if !b.steps.is_empty() {
    b.warnings.push("配置移除后分别执行远端清理。失败的 DNS 或网关规则可能仍在生效，结果见执行记录。".into());
  }
  b.force_remove = Some(removal);
  Ok(planner::finish_plan(
    &snap,
    &desired,
    b,
    writes,
    crate::render::service_account_refs(current),
    req.note.as_deref(),
  ))
}

#[tokio::test]
async fn offline_removal_keeps_history_and_stops_retries() {
  use crate::{
    apply,
    backup::tests::{seed_servers, seed_service},
  };
  use wharf_api_types::plan::ApplyRequest;
  let _guard = crate::rules::tests::TEST_LOCK.lock().await;
  let dir = tempfile::tempdir().unwrap();
  let mut state = crate::rules::tests::test_state();
  let s = std::sync::Arc::get_mut(&mut state).unwrap();
  s.db = db::Db::open(&dir.path().join("wharf.db")).unwrap();
  s.data_dir = dir.path().into();
  seed_servers(&state).await;
  seed_service(&state, "app", false).await;
  state.db.call(|c| {
    db::set_setting(c, crate::core_node::SERVER_KEY, Some("s2"))?;
    db::set_setting(c, crate::core_node::PUBKEY_KEY, Some("key2"))?;
    c.execute_batch(r#"INSERT INTO agents(server,public_key) VALUES ('s1','key1'),('s2','key2');
       INSERT INTO resources(kind,name,spec,meta,version,created_at,updated_at) VALUES
       ('gateway','edge','{"kind":"caddy","server":"s1"}','{}',1,1,1),
       ('route','app.example.test','{"hostname":"app.example.test","gateway":"edge","service":"app"}','{"id":"rt_a"}',1,1,1);
       INSERT INTO deployments(service,server,run_id,hash,compose,images,created_at) VALUES ('old','s1','r1','x','','[]',0);
       INSERT INTO tasks(name,spec,created_at,updated_at) VALUES ('job','{"kind":"host","server":"s1","command":"true","schedule":"0 * * * *"}',1,1);"#).map_err(sql_err)?;
    pending::put_delete(c, ("r1","p1"), &pending::ServiceDeletePayload {
      server: "s1".into(), service: "old".into(), instance_id: "old-id".into(),
      purge_data: true, has_relative_mounts: false,
    })
  }).await.unwrap();
  let p = plan(
    &state,
    Request {
      force_remove: Target {
        kind: KIND_SERVER.into(),
        name: "s1".into(),
      },
      note: None,
    },
  )
  .await
  .unwrap();
  assert!(p.steps.is_empty() && p.plan.needs_host.is_empty());
  for addr in [
    "server/s1",
    "service/app",
    "gateway/edge",
    "route/app.example.test",
    "task/job",
    "pending/service_delete/old@s1",
  ] {
    assert!(p.plan.items.iter().any(|i| i.address == addr), "{addr}");
  }
  planner::save(&state, &p).await.unwrap();
  let actor = crate::security_receipt::tests::auth(false);
  let request = |confirm| ApplyRequest {
    plan_id: p.plan.plan_id.clone(),
    confirm,
    skip_snapshot: false,
    verify_before_dns: None,
    confirm_within_secs: None,
    wait_lock_secs: None,
  };
  let start = |confirm| {
    apply::start(
      state.clone(),
      request(confirm),
      &actor.perms,
      Some((&actor, "test".into())),
    )
  };
  assert_eq!(
    start(vec!["service/app".into()]).await.unwrap_err().code,
    ErrorCode::ConfirmRequired
  );
  start(p.plan.needs_confirm).await.unwrap();
  let snap = snapshot::load(&state.db).await.unwrap();
  assert!(snap.world.servers.contains_key("s2"));
  assert!(
    !snap.world.servers.contains_key("s1")
      && snap.world.routes.is_empty()
      && snap.world.gateways.is_empty()
      && snap.world.services.is_empty()
  );
  assert!(
    snap.agent("s1").is_none()
      && snap.pending.service_deletes.is_empty()
      && snap.deployed.is_empty()
  );
  state
    .db
    .call(|c| {
      assert!(crate::tasks::load_rows(c)?.is_empty());
      assert_eq!(
        c.query_row("SELECT COUNT(*) FROM deployments", [], |r| r
          .get::<_, i64>(0))
          .map_err(sql_err)?,
        1
      );
      Ok(())
    })
    .await
    .unwrap();
}
