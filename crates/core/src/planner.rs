//! 生成计划：先算配置差异（期望 vs 数据库），再算现实差异（期望 vs 远端）。
//!
//! 计划里只存"要做什么"（[StepPlan]），apply 时从已提交的数据库重新渲染
//! 具体内容，所以密钥只在发给 agent 的那一刻才被替换进去。

use rusqlite::OptionalExtension;
use std::{
  collections::{BTreeMap, BTreeSet},
  time::Duration,
};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::ProjectState,
  plan::{
    Action, Impact, Layer, Plan, PlanItem, PlanRequest, PlanStatus,
  },
  spec::{
    EdgeAppSpec, EdgeKind, GatewayKind, GatewayTls, NetworkMode,
    RouteDnsMode, RouteSpec, Source,
  },
  view::DataKind,
};
use wharf_providers::{
  DnsRecordSpec, DnsRecordType, RemoteRecord, TunnelRule,
};

use crate::{
  db::{self, Write},
  render::Net,
  snapshot::{self, Snapshot},
  state::AppState,
  world::{
    KIND_BOOKMARK, KIND_DNS, KIND_EDGE, KIND_GATEWAY, KIND_ROUTE,
    KIND_SERVER, KIND_SERVICE, World, gateway_project, new_id,
  },
};

mod dns;
mod gateway;
pub(crate) mod impact_scope;
mod infra;
mod pubsvc;
mod route_impact;
mod service;
mod service_batch;
pub(crate) mod service_clone;
pub(crate) mod service_rename;
pub(crate) mod target;
mod target_closure;
mod target_closure_svc;
mod target_guard;
mod target_prune;
mod types;

use dns::{DnsCleanup, affected_hosts, dns_items, retiring_ports};
pub(crate) use dns::{
  desired_record, desired_record_at, plan_dns_for_hosts,
};
use gateway::{fetch_remote_tunnels, gateway_items_with_remote};
use infra::{
  baseline_items, docker_proxy_items, egress_items, link_items,
  tailscale_items,
};
pub(crate) use pubsvc::append_pubsvc_revoke;
use pubsvc::pubsvc_revoke_items;
use service::{
  StatusMap, choose_live_limits, gather_status, leftover_items,
  migration_already_synced, migration_mounts, needs_volume_sync,
  service_items, validate_changed_templates,
};
pub(crate) use service_batch::make_service_action_plan;
pub(crate) use types::Builder;
pub use types::{
  DnsSpec, EdgeSplitEntry, PLAN_TTL_MINUTES, Planned, RemoteRef,
  Step, StepPlan, tunnel_target,
};
use types::{
  STATUS_TIMEOUT, build_agent_warnings, check_missing_uploads,
};

/// 隧道还没创建时计划里显示的 CNAME 目标。
const TUNNEL_PENDING: &str = "（隧道创建后确定）.cfargotunnel.com";

pub async fn make_plan(
  state: &AppState,
  req: PlanRequest,
) -> Result<Planned, ApiError> {
  make_plan_inner(
    state,
    req,
    snapshot::load(&state.db).await?,
    true,
    true,
  )
  .await
}

/// 仅针对单个服务生成计划（供自动更新使用），不受无关服务/网关/DNS 漂移影响。
pub(crate) async fn make_plan_for_service(
  state: &AppState,
  req: PlanRequest,
  service: &str,
) -> Result<Planned, ApiError> {
  make_plan_scoped(
    state,
    req,
    snapshot::load(&state.db).await?,
    true,
    true,
    Some(BTreeSet::from([service.to_string()])),
    false,
    true,
    false,
    crate::plan_preflight::DEFAULT_TIMEOUT,
  )
  .await
}

pub(crate) async fn pending_plan(
  state: &AppState,
) -> Result<Planned, ApiError> {
  make_plan_scoped(
    state,
    PlanRequest::default(),
    snapshot::load(&state.db).await?,
    false,
    true,
    None,
    false,
    false,
    false,
    crate::plan_preflight::DEFAULT_TIMEOUT,
  )
  .await
}

pub(crate) async fn require_plan_request(
  state: &AppState,
  auth: &crate::auth::Auth,
  req: &PlanRequest,
) -> Result<(), ApiError> {
  let current = state
    .db
    .call(|c| World::from_rows(db::all_resources(c)?))
    .await?;
  crate::token_scope::require_plan_request(auth, &current, req)?;
  for change in &req.changes {
    if let wharf_api_types::spec::Change::AdoptData {
      service, ..
    } = change
    {
      auth
        .require(wharf_api_types::view::Perm::Admin)
        .map_err(|err| err.0)?;
      let row = current
        .services
        .get(service)
        .ok_or_else(|| crate::api::service_not_found(service))?;
      let settings =
        current.servers.get(&row.spec.server).map(|s| &s.settings);
      crate::host_access::require_with(
        auth,
        crate::host_access::HostTarget::ImportPreview {
          server: &row.spec.server,
          target: service,
        },
        settings,
        None,
      )
      .map_err(|err| err.0)?;
    }
  }
  Ok(())
}

async fn select_planned_service_images(
  state: &AppState,
  snap: &Snapshot,
  desired: &World,
  b: &mut Builder,
) -> Result<(), ApiError> {
  for step in &mut b.steps {
    if let Step::ServiceUp {
      service, images, ..
    } = &mut step.step
      && let Some(row) = desired.services.get(service)
    {
      crate::monitor::require_agent(state, &row.spec)?;
      if row.spec.uses_runtime_options() {
        let conn =
          state.hub.runtime_options_conn_id(&row.spec.server)?;
        *images = crate::pins::select_explicit_images(
          state,
          snap,
          row,
          conn,
          &Default::default(),
        )
        .await?;
      }
    }
  }
  Ok(())
}

pub(crate) async fn make_plan_inner(
  state: &AppState,
  req: PlanRequest,
  snap: Snapshot,
  check_migrated_images: bool,
  admin: bool,
) -> Result<Planned, ApiError> {
  let undo_of = req.undo_of.clone();
  let mut planned = make_plan_scoped(
    state,
    req,
    snap,
    check_migrated_images,
    admin,
    None,
    false,
    true,
    false,
    crate::plan_preflight::DEFAULT_TIMEOUT,
  )
  .await?;
  planned.undo_of = undo_of;
  Ok(planned)
}

#[cfg(test)]
pub(crate) async fn make_plan_with_preflight_timeout(
  state: &AppState,
  req: PlanRequest,
  snap: Snapshot,
  preflight_timeout: Duration,
) -> Result<Planned, ApiError> {
  make_plan_scoped(
    state,
    req,
    snap,
    true,
    true,
    None,
    false,
    true,
    false,
    preflight_timeout,
  )
  .await
}

pub(crate) async fn make_plan_full(
  state: &AppState,
  req: PlanRequest,
  snap: Snapshot,
  check_migrated_images: bool,
  admin: bool,
) -> Result<Planned, ApiError> {
  make_plan_scoped(
    state,
    req,
    snap,
    check_migrated_images,
    admin,
    None,
    true,
    true,
    false,
    crate::plan_preflight::DEFAULT_TIMEOUT,
  )
  .await
}

pub(crate) async fn make_plan_full_exempt(
  state: &AppState,
  req: PlanRequest,
  snap: Snapshot,
  check_migrated_images: bool,
  admin: bool,
) -> Result<Planned, ApiError> {
  make_plan_scoped(
    state,
    req,
    snap,
    check_migrated_images,
    admin,
    None,
    true,
    true,
    true,
    crate::plan_preflight::DEFAULT_TIMEOUT,
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn make_plan_scoped(
  state: &AppState,
  mut req: PlanRequest,
  mut snap: Snapshot,
  check_migrated_images: bool,
  admin: bool,
  service_targets: Option<BTreeSet<String>>,
  full_baseline: bool,
  run_preflight: bool,
  preflight_exempt: bool,
  preflight_timeout: Duration,
) -> Result<Planned, ApiError> {
  if req.service_action.is_some() {
    return make_service_action_plan(state, req, snap, None, admin)
      .await;
  }
  let full_baseline =
    (full_baseline || req.fleet.is_some()) && req.targets.is_empty();
  let current = snap.world.clone();
  let mut desired = current.clone();
  let given = usize::from(!req.changes.is_empty())
    + usize::from(req.fleet.is_some())
    + usize::from(req.partial.is_some());
  if given > 1 {
    return Err(ApiError::invalid(
      "changes、fleet、partial 只能给一个",
    ));
  }
  if req.no_defaults && req.fleet.is_none() && req.partial.is_none() {
    return Err(ApiError::invalid("计划 no_defaults 仅用于 Fleet"));
  }
  let actions = crate::token_scope::changes_actions(&current, &req);
  if actions && !admin {
    return Err(ApiError::new(
      ErrorCode::Forbidden,
      "修改动作定义或服务绑定需要 admin 权限",
    ));
  }
  let frozen = crate::service_defaults::prepare(&mut req, &snap);
  if let Some(fleet) = &req.fleet {
    desired.replace_with(fleet)?;
  } else if let Some(fleet) = &req.partial {
    desired.merge_with(fleet)?;
  } else {
    desired
      .apply_plan_changes(&req.changes, req.undo_of.is_some())?;
  }
  let mut extra_secrets: BTreeMap<String, String> = BTreeMap::new();
  let mut extra_sso_accounts: BTreeMap<String, String> =
    BTreeMap::new();
  for change in &req.changes {
    if let wharf_api_types::spec::Change::UpsertRoute {
      spec,
      basic_auth,
      sso_account,
    } = change
    {
      if let Some(raw) = basic_auth {
        if !admin {
          return Err(ApiError::new(
            ErrorCode::Forbidden,
            "设置路由登录保护账号需要 admin 权限",
          ));
        }
        if !spec.auth {
          return Err(ApiError::invalid(
            "只有开启登录保护时才能随路由设置账号",
          ));
        }
        let host =
          crate::world::normalize_route_hostname(&spec.hostname)?;
        if desired.routes.get(&host).is_some_and(|r| r.spec.auth) {
          let secret_name = crate::render::route_auth_secret(&host);
          crate::api::check_secret_name(&secret_name)?;
          let hashed =
            crate::login::hash_basic_auth(raw.clone()).await?;
          extra_secrets.insert(secret_name, hashed);
        }
      }
      if let Some(raw_account) = sso_account {
        if !admin {
          return Err(ApiError::new(
            ErrorCode::Forbidden,
            "绑定代登录默认应用账号需要 admin 权限",
          ));
        }
        let account = raw_account.trim();
        if account.is_empty() {
          return Err(ApiError::invalid("默认应用账号名称不能为空"));
        }
        let has_account_login = spec.sso.as_ref().is_some_and(|s| {
          s.mode == wharf_api_types::spec::SsoMode::Login
            && s.login.as_ref().is_some_and(|l| l.use_account)
        });
        if !has_account_login {
          return Err(ApiError::invalid(
            "只有开启代登录且使用应用账号（use_account）时才能随路由绑定默认账号",
          ));
        }
        let host =
          crate::world::normalize_route_hostname(&spec.hostname)?;
        let desired_uses_account =
          desired.routes.get(&host).is_some_and(|r| {
            r.spec.sso.as_ref().is_some_and(|s| {
              s.mode == wharf_api_types::spec::SsoMode::Login
                && s.login.as_ref().is_some_and(|l| l.use_account)
            })
          });
        if desired_uses_account {
          extra_sso_accounts.insert(host, account.to_string());
        }
      }
    }
  }
  let mut target_ctx = target::TargetContext::prepare(
    &snap,
    &current,
    &mut desired,
    &mut req,
    &mut extra_secrets,
    &mut extra_sso_accounts,
  )?;
  let mut frozen = frozen;
  if let Some(ctx) = &target_ctx {
    frozen.retain(|name, _| ctx.allows_service(name));
  }
  crate::crash_guard::check_plan(state, &snap, &desired)?;
  if !req.changes.is_empty()
    && req.changes.iter().all(|change| {
      matches!(
        change,
        wharf_api_types::spec::Change::EditServiceTags { .. }
          | wharf_api_types::spec::Change::SetCrashGuard { .. }
      )
    })
  {
    let writes = desired.writes_from(&current);
    let mut builder = Builder {
      full_baseline,
      ..Default::default()
    };
    config_items(&mut builder, &current, &desired, &writes);
    if let Some(ctx) = &target_ctx {
      ctx.finalize_config_only(
        &snap,
        &current,
        &desired,
        &writes,
        &mut builder,
      )?;
    }
    return Ok(finish_plan(
      &snap,
      &desired,
      builder,
      writes,
      crate::render::service_account_refs(&desired),
      req.note.as_deref(),
    ));
  }
  if snap
    .pending
    .clones
    .iter()
    .any(|name| desired.services.contains_key(name))
  {
    return Err(
      ApiError::new(ErrorCode::Conflict, "克隆目标仍由原执行保留")
        .with_hint("先重试原执行，完成克隆后再使用该名称"),
    );
  }
  let mut adoption = snap.pending.adopt_data.clone();
  let mut adoption_warnings = Vec::new();
  for (name, job) in &adoption {
    if current
      .services
      .get(name)
      .zip(desired.services.get(name))
      .is_none_or(|(old, new)| {
        old.spec != new.spec
          && !crate::service_monitor::config_only(old, new)
      })
      && desired.services.contains_key(name)
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        format!("服务 {name} 的数据收编未完成，先重试原执行"),
      ));
    }
    debug_assert_eq!(name, &job.service);
  }
  for change in &req.changes {
    if let wharf_api_types::spec::Change::AdoptData {
      service,
      mounts,
    } = change
    {
      if req.changes.len() != 1 {
        return Err(ApiError::invalid("数据收编需要单独生成计划"));
      }
      let (job, warnings) = crate::adopt_data::prepare(
        state,
        &snap,
        &mut desired,
        service,
        mounts,
        admin,
      )
      .await?;
      adoption_warnings.extend(warnings);
      if !job.items.is_empty() {
        adoption.insert(service.clone(), job);
      }
    }
  }
  crate::service_defaults::finish(&mut desired, &snap, frozen);
  // 换了服务器的服务在新机器上重新分配宿主机端口，不和那里已有的服务抢。
  for (name, svc) in desired.services.iter_mut() {
    if current
      .services
      .get(name)
      .is_some_and(|c| c.spec.server != svc.spec.server)
    {
      svc.host_ports.clear();
    }
  }
  for (name, row) in &desired.services {
    let has_external = |spec: &wharf_api_types::spec::ServiceSpec| {
      spec.volumes.iter().any(|v| v.host_path.is_some())
    };
    let old = current.services.get(name);
    if old.is_some_and(|old| {
      old.spec.server != row.spec.server
        && has_external(&old.spec)
        && old
          .spec
          .volumes
          .iter()
          .filter(|v| v.host_path.is_some())
          .eq(
            row.spec.volumes.iter().filter(|v| v.host_path.is_some()),
          )
    }) {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("服务 {name} 的外部挂载需要显式指定目标机目录"),
        )
        .with_hint(
          "先准备目标机数据，再用 service deploy 指定目标机及挂载",
        ),
      );
    }
    if desired.servers.contains_key(&row.spec.server)
      && old.is_none_or(|old| {
        old.spec != row.spec
          && !crate::service_monitor::config_only(old, row)
      })
      && (has_external(&row.spec)
        || old.is_some_and(|old| has_external(&old.spec)))
    {
      state.hub.host_bind_conn_id(&row.spec.server)?;
    }
  }
  let mut heartbeat_net = snap.net(&desired);
  if let Some(public) = snap
    .heartbeat_url
    .as_ref()
    .or_else(|| state.public_url.as_ref().filter(|u| !u.is_empty()))
  {
    heartbeat_net.heartbeat_url = Some(public.clone());
  }
  crate::service_monitor::heartbeat::prepare(
    &current,
    &mut desired,
    heartbeat_net.heartbeat_url.as_deref(),
  )?;
  if let Err(err) = desired
    .allocate_ports_with(&retiring_ports(&snap, &current, &desired))
  {
    return Err(match &target_ctx {
      Some(ctx) => ctx.wrap_validation_error(&current, &desired, err),
      None => err,
    });
  }
  crate::secret_policy::validate_restrictions(
    &desired,
    &snap.secret_restrictions,
  )?;
  if let Err(err) =
    crate::variables::validate_removals(&current, &desired)
  {
    return Err(match &target_ctx {
      Some(ctx) => ctx.wrap_validation_error(&current, &desired, err),
      None => err,
    });
  }
  crate::variables::validate_self_conflicts(
    &current,
    &desired,
    &snap.secrets,
  )?;
  crate::missing_refs::check_plan_with_sso_accounts(
    &desired,
    &snap,
    &extra_sso_accounts,
  )?;
  for (name, row) in &desired.services {
    if let Some(binding) = &row.spec.actions {
      crate::service_actions::action_port(
        binding,
        &row.spec,
        &row.host_ports,
      )
      .map_err(|e| {
        ApiError::invalid(format!("服务 {name}：{}", e.message))
      })?;
    }
  }
  for row in desired.egress_proxies.values() {
    crate::egress::proxy_credentials(&row.spec, &snap)?;
  }
  if let Err(err) = desired.validate_against(&current) {
    return Err(match &target_ctx {
      Some(ctx) => ctx.wrap_validation_error(&current, &desired, err),
      None => err,
    });
  }
  crate::egress::validate_api_via(
    &current,
    &desired,
    snap.api_via.as_deref(),
  )?;
  crate::link::validate_new_admin_port_bindings(&current, &desired)?;
  for (name, row) in &desired.services {
    let before = current.services.get(name).map(|old| &old.spec);
    if before != Some(&row.spec) {
      if before.is_none_or(|old| {
        old.server != row.spec.server
          || old.monitor != row.spec.monitor
      }) {
        crate::monitor::require_agent(state, &row.spec)?;
      }
      let server = &row.spec.server;
      if row.spec.restart_schedule.is_some()
        && before.is_none_or(|old| {
          old.server != *server
            || old.restart_schedule != row.spec.restart_schedule
        })
      {
        state.hub.scheduled_restart_conn_id(server)?;
      }
      if before.is_none_or(|old| {
        old.server != *server || old.wait_for != row.spec.wait_for
      }) {
        crate::wait_for::require_agent(state, server, &row.spec)?;
      }
      if !row.spec.extra_logs.is_empty()
        && before.is_none_or(|old| {
          old.server != *server
            || old.extra_logs != row.spec.extra_logs
        })
      {
        state.hub.extra_logs_conn_id(server)?;
      }
      if let Some(mode) = row.spec.pull_policy
        && current
          .services
          .get(name)
          .is_none_or(|old| old.spec.pull_policy != Some(mode))
      {
        state.hub.runtime_options_conn_id(&row.spec.server)?;
      }
    }
  }
  let mut warnings =
    crate::edge::validate_owners(&current, &desired)?;
  if let Some(fleet) = req.fleet.as_ref().or(req.partial.as_ref())
    && !fleet.tasks.is_empty()
  {
    warnings.push(format!(
      "意图文件包含 {} 个定时任务（tasks）；plan/apply 不变更定时任务，请使用 wharf ops task 命令管理",
      fleet.tasks.len()
    ));
  }
  for (name, row) in &mut desired.services {
    if row.spec.host_groups().next().is_none()
      || (!row.host_groups.is_empty()
        && current.services.get(name).is_some_and(|old| {
          old.spec == row.spec
            || crate::service_monitor::config_only(old, row)
        }))
    {
      continue;
    }
    let conn = state.hub.runtime_options_conn_id(&row.spec.server)?;
    row.host_groups = snapshot::resolve_host_groups(
      state,
      &row.spec,
      conn,
      &Default::default(),
    )
    .await?;
    for (group, gid) in &row.host_groups {
      warnings.push(format!(
        "服务 {name} 的宿主机组 host:{group} 对应 GID {gid}"
      ));
    }
  }
  validate_changed_templates(&current, &desired)?;
  crate::secret_policy::validate_accounts(
    &desired,
    &snap.account_links,
  )?;
  crate::secret_policy::require_plan_git_secrets(
    &current, &desired, admin,
  )?;
  // 只改动作或其他不参与部署的设置时，计划只写配置。
  if req.fleet.is_none()
    && (actions || !req.changes.is_empty())
    && req.changes.iter().all(|c| {
      matches!(
        c,
        wharf_api_types::spec::Change::UpsertService {
          pins: None,
          commit: None,
          migrate: None,
          ..
        } | wharf_api_types::spec::Change::UpsertEdgeApp { .. }
          | wharf_api_types::spec::Change::UpsertActionSet { .. }
          | wharf_api_types::spec::Change::RemoveActionSet { .. }
      )
    })
  {
    let writes = desired.writes_from(&current);
    if !writes.is_empty()
      && writes.iter().all(|write| match write {
        Write::Upsert { kind, .. } | Write::Delete { kind, .. }
          if kind == crate::world::KIND_ACTION_SET =>
        {
          true
        }
        Write::Upsert { kind, name, .. } if kind == KIND_SERVICE => {
          current
            .services
            .get(name)
            .zip(desired.services.get(name))
            .is_some_and(|(old, new)| {
              crate::service_monitor::config_only(old, new)
            })
        }
        Write::Upsert { kind, name, .. } if kind == KIND_EDGE => {
          current
            .edge_apps
            .get(name)
            .zip(desired.edge_apps.get(name))
            .is_some_and(|(old, new)| {
              let mut stripped = new.clone();
              stripped
                .spec
                .primary_domain
                .clone_from(&old.spec.primary_domain);
              old != new && &stripped == old
            })
        }
        _ => false,
      })
    {
      let mut b = Builder {
        full_baseline,
        warnings,
        ..Builder::default()
      };
      config_items(&mut b, &current, &desired, &writes);
      if let Some(ctx) = &target_ctx {
        ctx.finalize_config_only(
          &snap, &current, &desired, &writes, &mut b,
        )?;
      }
      return Ok(finish_plan(
        &snap,
        &desired,
        b,
        writes,
        crate::render::service_account_refs(&desired),
        req.note.as_deref(),
      ));
    }
  }
  let mut refresh: BTreeSet<String> = req
    .changes
    .iter()
    .filter_map(|c| match c {
      wharf_api_types::spec::Change::RefreshImages {
        name,
        image,
      } => Some(crate::pins::refresh_key(name, image.as_deref())),
      _ => None,
    })
    .collect();
  let explicit_pins: BTreeSet<_> = req
    .changes
    .iter()
    .filter_map(|change| match change {
      wharf_api_types::spec::Change::UpsertService {
        name,
        pins: Some(_),
        ..
      } => Some(name.clone()),
      _ => None,
    })
    .collect();
  for name in &explicit_pins {
    if let Some(row) = desired.services.get(name) {
      refresh.extend(
        crate::pins::images(&row.spec.source)
          .into_iter()
          .filter(|image| !row.pins.contains_key(image))
          .map(|image| crate::pins::refresh_key(name, Some(&image))),
      );
    }
  }
  let started = std::time::Instant::now();
  let mut lap = started;
  let mut timing = Vec::new();
  let mut mark = |stage: &str| {
    timing.push(format!("{stage} {}ms", lap.elapsed().as_millis()));
    lap = std::time::Instant::now();
  };
  let scoped = req.fleet.is_none()
    && (!req.changes.is_empty() || req.partial.is_some());
  let resolve_targets: Option<BTreeSet<String>> =
    if let Some(targets) = &service_targets {
      Some(targets.clone())
    } else if let Some(ctx) = &target_ctx {
      Some(ctx.service_names())
    } else if scoped {
      Some(
        desired
          .services
          .iter()
          .filter(|(name, row)| {
            current
              .services
              .get(*name)
              .is_none_or(|old| old.spec != row.spec)
              || explicit_pins.contains(*name)
              || crate::pins::is_refreshing_service(&refresh, name)
              || moved_from(&snap, &current, name, &row.spec.server)
                .is_some()
          })
          .map(|(name, _)| name.clone())
          .collect(),
      )
    } else {
      None
    };
  let resolved = crate::pins::resolve_for_plan(
    state,
    &snap,
    &mut desired,
    &refresh,
    check_migrated_images,
    resolve_targets.as_ref(),
    run_preflight,
  )
  .await?;
  let resolved_observations = resolved.observations;
  let unpinned_image_blocker = !resolved.unpinned_blockers.is_empty();
  warnings.extend(resolved.warnings);
  for name in &refresh {
    if let Some(why) = desired
      .services
      .get(name)
      .and_then(|r| crate::pins::unsupported(&r.spec.source))
    {
      warnings.push(format!("服务 {name} 没法检查更新：{why}"));
    }
  }
  if desired.routes.values().any(|r| r.spec.sso.is_some())
    && state
      .db
      .call(|c| {
        c.query_row(
          "SELECT totp_secret IS NOT NULL FROM admin WHERE id=1",
          [],
          |r| r.get::<_, bool>(0),
        )
        .optional()
        .map_err(crate::db::sql_err)
      })
      .await?
      != Some(true)
  {
    warnings.push("还没开两步验证，门禁只有密码一道".into());
  }
  {
    let mut legacy_share_gateways = BTreeSet::new();
    let mut legacy_inflight_gateways = BTreeSet::new();
    let mut legacy_bearer_gateways = BTreeSet::new();
    for route in desired.routes.values() {
      if route.spec.uses_share_gate() {
        for gw_name in desired.route_gateways(&route.spec) {
          if let Some(gw) = desired.gateways.get(gw_name)
            && gw.spec.kind == GatewayKind::Caddy
            && !crate::render::caddy_image_supports_24_3(
              gw.spec.image.as_deref(),
            )
          {
            legacy_share_gateways.insert(gw_name.to_string());
          }
        }
      }
      if route.spec.max_in_flight.is_some() {
        for gw_name in desired.route_gateways(&route.spec) {
          if let Some(gw) = desired.gateways.get(gw_name)
            && gw.spec.kind == GatewayKind::Caddy
            && !crate::render::caddy_image_supports_24_2(
              gw.spec.image.as_deref(),
            )
          {
            legacy_inflight_gateways.insert(gw_name.to_string());
          }
        }
      }
      if route.spec.oidc_bearer.is_some() {
        for gw_name in desired.route_gateways(&route.spec) {
          if let Some(gw) = desired.gateways.get(gw_name)
            && gw.spec.kind == GatewayKind::Caddy
            && !crate::render::caddy_image_supports_bearer(
              gw.spec.image.as_deref(),
            )
          {
            legacy_bearer_gateways.insert(gw_name.to_string());
          }
        }
      }
    }
    for gw in legacy_share_gateways {
      warnings.push(format!(
        "入口 {gw} 当前网关镜像版本不支持临时分享的访问密码或次数限制（需要 wharf-caddy:2.11.9-11 或更新版本）"
      ));
    }
    for gw in legacy_inflight_gateways {
      warnings.push(format!(
        "入口 {gw} 当前网关镜像版本不支持并发上限保护 max_in_flight（需要 wharf-caddy:2.11.9-12 或更新版本）"
      ));
    }
    for gw in legacy_bearer_gateways {
      warnings.push(format!(
        "入口 {gw} 当前网关镜像版本不支持 API 令牌代换 oidc_bearer（需要 wharf-caddy:2.11.9-13 或更新版本）"
      ));
    }
  }
  crate::pins::resolve_commits(
    state,
    &snap,
    &mut desired,
    &refresh,
    &mut warnings,
    resolve_targets.as_ref(),
  )
  .await?;
  mark("定版本");
  for (name, row) in &desired.servers {
    if row.settings.network_mode == Some(NetworkMode::Lan)
      && row.settings.private_addr.is_none()
    {
      return Err(
        ApiError::invalid(format!(
          "服务器 {name} 的接入方式是 lan，要指定内网地址"
        ))
        .suggest(format!(
          "wharf server set {name} --private-ip <ip>"
        )),
      );
    }
  }
  for (name, gw) in &desired.gateways {
    if let Some(account) = &gw.spec.account
      && !snap.accounts.iter().any(|a| &a.name == account)
    {
      return Err(
        ApiError::invalid(format!(
          "网关 {name} 的厂商账号 {account} 不存在"
        ))
        .suggest("wharf ops account list"),
      );
    }
  }

  for (host, route) in &desired.routes {
    if let Some(login) =
      route.spec.sso.as_ref().and_then(|s| s.login.as_ref())
    {
      if login.use_account
        && !snap.app_account_defaults.contains_key(host)
        && !extra_sso_accounts.contains_key(host)
      {
        let error = crate::sso_login::missing_account(host);
        warnings.push(format!(
          "{}（{}）",
          error.message,
          error.hint.unwrap_or_default()
        ));
      }
      for name in crate::sso_login::secret_refs(login) {
        if !snap.secrets.contains_key(&name) {
          warnings
            .push(format!("密钥 {name} 还没有设置，代登录会失败"));
        }
      }
    }
  }
  let mut writes = desired.writes_from(&current);
  for (name, value) in &extra_secrets {
    writes.push(Write::UpsertSecret {
      name: name.clone(),
      value: value.clone(),
    });
  }
  for (hostname, account) in &extra_sso_accounts {
    if snap.app_account_defaults.get(hostname) != Some(account) {
      writes.push(Write::SetRouteSsoAccount {
        hostname: hostname.clone(),
        account: account.clone(),
      });
    }
  }
  let mut b = Builder {
    full_baseline,
    service_targets: service_targets.clone(),
    image_ids: resolved.image_ids,
    explicit_pins,
    warnings,
    purge_data: req
      .changes
      .iter()
      .filter_map(|c| match c {
        wharf_api_types::spec::Change::RemoveService {
          name,
          purge_data: true,
          ..
        } => Some(name.clone()),
        _ => None,
      })
      .collect(),
    purge_public_data: req
      .changes
      .iter()
      .filter_map(|c| match c {
        wharf_api_types::spec::Change::RemoveService {
          name,
          purge_public_data: true,
          ..
        } => Some(name.clone()),
        _ => None,
      })
      .collect(),
    ..Builder::default()
  };
  config_items(&mut b, &current, &desired, &writes);
  for write in &writes {
    if let Write::SetRouteSsoAccount { hostname, account } = write {
      let before = snap
        .app_account_defaults
        .get(hostname)
        .map(|prev| json!({ "account": prev }));
      let action = if before.is_some() {
        Action::Update
      } else {
        Action::Create
      };
      b.item(
        format!("sso_account/{hostname}"),
        Layer::Config,
        action,
        before,
        Some(json!({ "account": account })),
        vec![],
        format!("绑定代登录默认应用账号 {account}"),
      );
    }
  }
  let migration_scope = b
    .service_targets
    .clone()
    .or_else(|| target_ctx.as_ref().map(|ctx| ctx.service_names()));
  b.migration_mounts = migration_mounts(
    state,
    &snap,
    &current,
    &desired,
    migration_scope.as_ref(),
    &mut b.warnings,
  )
  .await;

  for (host, route) in &desired.routes {
    let Some(sso) = route
      .spec
      .sso
      .as_ref()
      .filter(|s| s.mode == wharf_api_types::spec::SsoMode::Login)
    else {
      continue;
    };
    if current
      .routes
      .get(host)
      .and_then(|r| r.spec.sso.as_ref())
      .is_some_and(|s| {
        s.mode == wharf_api_types::spec::SsoMode::Login
      })
    {
      continue;
    }
    b.warnings.push(format!(
      "Wharf 会用保存的应用账号替每个过了门禁的人登录 {host}"
    ));
    let hostname = host.clone();
    let has_key = state.db.call(move |c| c.query_row("SELECT EXISTS(SELECT 1 FROM gate_keys, json_each(gate_keys.hosts) WHERE json_each.value=?1)", [hostname], |r| r.get::<_, bool>(0)).map_err(crate::db::sql_err)).await?;
    if !sso.skip_paths.is_empty() || sso.trust_internal || has_key {
      b.warnings.push(
        "不经过门禁的请求不会被代登录，会看到应用自己的登录页".into(),
      );
    }
  }
  let mut before_net = snap.net(&current);
  let pre_secrets =
    (!extra_secrets.is_empty()).then(|| snap.secrets.clone());
  for (name, value) in extra_secrets {
    snap.secrets.insert(name, value);
  }
  let mut net = snap.net(&desired);
  if let Some(public) = snap
    .heartbeat_url
    .as_ref()
    .or_else(|| state.public_url.as_ref().filter(|u| !u.is_empty()))
  {
    before_net.heartbeat_url = Some(public.clone());
    net.heartbeat_url = Some(public.clone());
  }
  for (host, route) in &desired.routes {
    let Some(sso) = route
      .spec
      .sso
      .as_ref()
      .filter(|s| s.mode == wharf_api_types::spec::SsoMode::Header)
    else {
      continue;
    };
    if current
      .routes
      .get(host)
      .is_some_and(|r| r.spec.sso.as_ref() == Some(sso))
    {
      continue;
    }
    let header = sso.header.as_deref().unwrap_or("Remote-User");
    if let Some(service) = desired.services.get(&route.spec.service)
      && !net.bind_ips(&service.spec).is_empty()
      && match &service.spec.source {
        Source::Compose { content, .. } => {
          let compose = crate::render::parse_compose(
            content.as_deref().unwrap_or_default(),
          )?;
          crate::lint::compose_allows_direct_access(&compose)
        }
        _ => true,
      }
    {
      b.warnings.push(format!("{} 的端口能被同一个内网里的其他机器直接访问，绕过入口的请求可以自己填 {header} 冒充登录", route.spec.service));
    }
    let hostname = host.clone();
    let has_key = state.db.call(move |c| {
      c.query_row("SELECT EXISTS(SELECT 1 FROM gate_keys, json_each(gate_keys.hosts) WHERE json_each.value=?1)", [hostname], |r| r.get::<_, bool>(0)).map_err(crate::db::sql_err)
    }).await?;
    if !sso.skip_paths.is_empty() || sso.trust_internal || has_key {
      b.warnings.push(
        "不经过门禁的请求不带用户名，应用会把它们当成没登录".into(),
      );
    }
  }
  net.reach = crate::link::probe(state, &net, &desired).await;
  mark("探测互通");
  let mut explicit_limits = BTreeMap::new();
  for change in &req.changes {
    if let wharf_api_types::spec::Change::UpsertService {
      name,
      migrate: Some(options),
      ..
    } = change
      && let Some(limit) = &options.bwlimit
    {
      explicit_limits.insert(
        name.as_str(),
        wharf_api_types::resources::parse_bwlimit_kbps(limit)?,
      );
    }
  }
  for (server, row) in &desired.servers {
    if row.settings.bg_bwlimit.is_some()
      && current.servers.get(server).is_none_or(|old| {
        old.settings.bg_bwlimit != row.settings.bg_bwlimit
      })
      && state.hub.is_online(server)
      && !state.hub.supports_migrate_v2(server)
    {
      b.warnings.push(format!(
        "服务器 {server} 的 agent 版本旧，升级后后台限速才会生效"
      ));
    }
  }
  // 迁移要源机器把数据推到目标机器（design 2.10）。
  for (name, svc) in &desired.services {
    if migration_scope
      .as_ref()
      .is_some_and(|scope| !scope.contains(name))
    {
      continue;
    }
    let to = &svc.spec.server;
    let explicit = explicit_limits.get(name.as_str()).copied();
    if crate::migrate::requires_limit_support(explicit)
      && let Some(from) = moved_from(&snap, &current, name, to)
    {
      state.hub.require_migrate_v2(from)?;
      state.hub.require_migrate_v2(to)?;
    }
    if let Some(from) = moved_from(&snap, &current, name, to)
      && needs_volume_sync(&snap, &current, name, from)
      && !migration_already_synced(&snap, name, to)
    {
      crate::link::require_reach(
        state,
        &net,
        from,
        to,
        "迁移数据",
        crate::link::ProbeMode::Plan,
      )
      .await?;
      let new_agents = [from, to.as_str()]
        .iter()
        .all(|server| state.hub.supports_migrate_v2(server));
      if new_agents {
        let cancel = tokio_util::sync::CancellationToken::new();
        let _guard = cancel.clone().drop_guard();
        crate::migrate::check_space(
          state,
          name,
          (from, to),
          snap.pending.migrations.get(name),
          &cancel,
        )
        .await?;
      } else {
        b.warnings.push(format!("迁移 {name} 的磁盘预检使用历史数据；升级两端 agent 可查实际余量"));
        crate::migrate::check_space_from_report(
          state, &snap, name, to,
        )
        .await?;
      }
      let limits = [from, to.as_str()].map(|server| {
        desired
          .servers
          .get(server)
          .and_then(|row| row.settings.bg_bwlimit_kbps())
      });
      let limit = wharf_api_types::resources::effective_bwlimit_kbps(
        explicit, &limits,
      );
      if limit.is_some() && !state.hub.supports_migrate_v2(from) {
        b.warnings.push(format!(
          "服务器 {from} 的 agent 版本旧，迁移限速需先升级 agent"
        ));
      } else {
        b.migration_limits
          .insert(name.clone(), (limit, explicit.is_some()));
      }
    }
  }
  let status = gather_status(
    state,
    &snap,
    (&current, &before_net),
    (&desired, &net),
    &mut b,
  )
  .await;
  mark("容器状态");
  let account_refs = crate::render::service_account_refs(&desired);
  if account_refs != crate::render::service_account_refs(&current) {
    let refs = account_refs.clone();
    let secrets = pre_secrets.unwrap_or_else(|| snap.secrets.clone());
    snap.service_values = state
      .db
      .call_credentials(move |c, key| {
        crate::db::service_values(c, key, secrets, Some(&refs))
      })
      .await?;
  }
  service_items(
    &mut b, &snap, &current, &desired, &net, &status, &writes,
  )?;
  if b.service_targets.is_none() {
    pubsvc_revoke_items(&mut b, &snap, &current, &desired);
  }
  if let Some(ctx) = &mut target_ctx {
    ctx.discover_hash_changed_downstreams(
      &snap,
      &current,
      &desired,
      (&before_net, &net),
    );
    ctx.prune_service_phase(&mut b);
  }
  check_missing_uploads(state, &desired, &status, &mut b).await;
  b.warnings.extend(adoption_warnings);
  for job in adoption.into_values() {
    crate::adopt_data::add_step(&mut b, &desired, job);
  }
  build_agent_warnings(state, &desired, &mut b).await?;
  let old_agents: BTreeSet<_> = b
    .steps
    .iter()
    .filter_map(|step| {
      let Step::ServiceUp { service, .. } = &step.step else {
        return None;
      };
      let row = desired.services.get(service)?;
      (matches!(row.spec.source, Source::Compose { .. })
        && row.import.is_none()
        && crate::apply::can_rollback_service(&row.spec)
        && state.hub.is_online(&row.spec.server)
        && !state.hub.supports_safe_rollback(&row.spec.server))
      .then_some(row.spec.server.as_str())
    })
    .collect();
  b.warnings.extend(
    old_agents
      .into_iter()
      .map(crate::apply::safe_rollback_warning),
  );
  if b.service_targets.is_none() {
    leftover_items(&mut b, &snap, &current, &desired, &status);
    link_items(
      &mut b,
      &snap,
      &desired,
      (&before_net, &net),
      &status,
      &state.hub,
    )?;
    tailscale_items(&mut b, &snap, &desired, &status)?;
  }
  choose_live_limits(
    state,
    (&snap, &current, &desired),
    &net,
    &status,
    &mut b,
  )
  .await?;
  select_planned_service_images(state, &snap, &desired, &mut b)
    .await?;

  if b.service_targets.is_none() {
    egress_items(
      &mut b,
      &snap,
      &current,
      &desired,
      (&before_net, &net),
    );
  }
  for (name, row) in desired.services.iter().filter(|(name, row)| {
    row.spec.use_egress
      && b
        .service_targets
        .as_ref()
        .is_none_or(|targets| targets.contains(*name))
      && target_ctx
        .as_ref()
        .is_none_or(|ctx| ctx.allows_service(name))
  }) {
    let _ = name;
    crate::workload_egress::validate(
      &desired,
      &net,
      &row.spec.server,
    )?;
  }
  if b.service_targets.is_none() {
    docker_proxy_items(&mut b, &snap, &current, &desired);
    baseline_items(&mut b, &snap, &current, &desired);
    let remote_tunnels =
      fetch_remote_tunnels(&snap, &desired, &mut b).await;
    gateway_items_with_remote(
      &mut b,
      &snap,
      (&current, &before_net),
      (&desired, &net),
      &status,
      &state.hub,
      &remote_tunnels,
    )?;
    // 带改动的计划只看受影响的域名；只检查漂移（没有改动）时看全部。
    let scope = if let Some(ctx) = &target_ctx {
      Some(ctx.dns_hosts(
        &snap,
        &current,
        &desired,
        (&before_net, &net),
      ))
    } else {
      (req.fleet.is_none()
        && (!req.changes.is_empty() || req.partial.is_some()))
      .then(|| {
        let mut affected = affected_hosts(
          &snap,
          &current,
          &before_net,
          &desired,
          &net,
        );
        let cleanup_gateways: BTreeSet<_> = snap
          .pending
          .tunnel_deletes
          .iter()
          .map(|p| p.gateway.as_str())
          .chain(
            snap
              .pending
              .gateway_downs
              .iter()
              .map(|p| p.gateway.as_str()),
          )
          .collect();
        affected.extend(
          desired
            .routes
            .iter()
            .filter(|(host, r)| {
              desired
                .live_gateway(host, &r.spec)
                .is_some_and(|g| cleanup_gateways.contains(g))
            })
            .map(|(host, _)| host.clone()),
        );
        affected.extend(snap.pending.dns_cutovers.iter().cloned());
        affected
      })
    };
    dns_items(
      &mut b,
      &snap,
      &desired,
      &net,
      Some((&current, &before_net)),
      scope.as_ref(),
      if target_ctx.is_some() {
        DnsCleanup::Scoped
      } else {
        DnsCleanup::All
      },
      None,
    )
    .await?;
    let dns_scope = if let Some(ctx) = &target_ctx {
      Some(ctx.dns_record_ids(
        &current,
        &desired,
        (&before_net, &net),
      ))
    } else {
      (req.fleet.is_none()
        && (!req.changes.is_empty() || req.partial.is_some()))
      .then(|| {
        crate::dns_records::affected_ids(
          &current,
          &before_net,
          &desired,
          &net,
        )
      })
    };
    crate::dns_records::plan_items(
      &mut b,
      &snap,
      &desired,
      &net,
      dns_scope.as_ref(),
      true,
    )
    .await?;
    mark("DNS");
    crate::edge_plan::edge_items(
      state, &mut b, &snap, &current, &desired,
    )
    .await?;
    mark("边缘应用");
  }
  if let Some(ctx) = &target_ctx {
    ctx.finalize(
      &snap,
      (&current, &desired),
      (&before_net, &net),
      &writes,
      &mut b,
    )?;
  }
  if b.service_targets.is_none() {
    crate::dns_records::observe_deletions(&mut b, &snap).await?;
  }
  crate::token_scope::record_dns_routes(
    &mut b.route_effects,
    &b.steps,
    &current,
    &desired,
  );
  for step in &b.steps {
    if let Step::ServiceUp { service, .. } = &step.step
      && let Some(row) = desired.services.get(service)
    {
      let server = &row.spec.server;
      if row.spec.use_egress {
        let will_configure = b.steps.iter().any(|step| matches!(&step.step, Step::Egress { server: target } if target == server));
        crate::workload_egress::preflight(
          &state.hub,
          server,
          will_configure,
          &tokio_util::sync::CancellationToken::new(),
        )
        .await?;
      } else if current
        .services
        .get(service)
        .is_some_and(|old| old.spec.use_egress)
      {
        state.hub.workload_egress_conn_id(server)?;
      }
    }
    if let Step::ServiceUp { service, .. } = &step.step
      && let Some(row) = desired.services.get(service)
      && (crate::project_files::needs_agent(&row.spec)
        || current.services.get(service).is_some_and(|old| {
          crate::project_files::needs_agent(&old.spec)
        }))
    {
      state.hub.project_files_conn_id(&row.spec.server)?;
    }
    if let Step::ServiceUp { service, .. } = &step.step
      && let Some(row) = desired.services.get(service)
      && row.spec.volumes.iter().any(|v| v.host_path.is_some())
    {
      state.hub.host_bind_conn_id(&row.spec.server)?;
    }
    if let Step::ServiceUp { service, .. } = &step.step
      && let Some(row) = desired.services.get(service)
      && (row.spec.compose_env
        || current
          .services
          .get(service)
          .is_some_and(|old| old.spec.compose_env))
    {
      crate::compose_env::preflight(
        &state.hub,
        &desired,
        &net,
        service,
        &snap.render_values(&desired, service),
        &tokio_util::sync::CancellationToken::new(),
      )
      .await?;
    }
    if let Step::ServiceUp { service, .. } = &step.step
      && let Some(row) = desired.services.get(service)
      && (!row.spec.networks.is_empty()
        || current
          .services
          .get(service)
          .is_some_and(|old| !old.spec.networks.is_empty()))
    {
      crate::named_networks::preflight(
        &state.hub,
        &row.spec,
        &tokio_util::sync::CancellationToken::new(),
      )
      .await?;
      if current
        .services
        .get(service)
        .is_some_and(|old| old.spec.server != row.spec.server)
      {
        b.warnings
          .push(format!("服务 {service} 的同名私网不会跨服务器互通"));
      }
    }
  }
  if run_preflight {
    // 豁免计划（自动回滚、撤销、紧急关门）跳过空跑的远端镜像检查，仅保留本地提示。
    let exempt = preflight_exempt || req.undo_of.is_some();
    let preflight = crate::plan_preflight::run(
      state,
      &snap,
      &current,
      &desired,
      &net,
      &status,
      &b.steps,
      &b.items,
      &resolved_observations,
      exempt,
      preflight_timeout,
    )
    .await;
    b.preflight = preflight.findings;
    b.preflight_timed_out = preflight.timed_out;
    b.unpinned_image_blocker = unpinned_image_blocker;
    b.preflight_exempt = exempt && !unpinned_image_blocker;
    mark("空跑校验");
  }
  tracing::info!(
    "生成计划用时 {}ms：{}",
    started.elapsed().as_millis(),
    timing.join("，")
  );

  crate::wait_for::validate_steps(&desired, &b.steps)?;
  Ok(finish_plan(
    &snap,
    &desired,
    b,
    writes,
    account_refs,
    req.note.as_deref(),
  ))
}

pub(crate) fn finish_plan(
  snap: &Snapshot,
  desired: &World,
  mut b: Builder,
  writes: Vec<Write>,
  account_refs: BTreeSet<String>,
  note: Option<&str>,
) -> Planned {
  b.warnings.extend(crate::lint::plan_warnings(
    snap, desired, &b.items, &b.steps,
  ));
  b.warnings
    .extend(crate::service_links::plan_impact_warnings(
      snap, desired, &b.items, &b.steps,
    ));
  b.steps.sort_by_key(|s| {
    (
      s.step.order(),
      matches!(
        s.step,
        Step::EnsureDirs {
          after_sync: true,
          ..
        }
      ),
    )
  });
  crate::shared_volumes::sort_steps(
    &mut b.steps,
    &snap.world,
    desired,
  );
  // 同一次执行里要起 Tailscale：起来后机器地址会变，后面的服务和网关按新地址渲染，
  // 和计划时的指纹对不上是正常的，不校验。
  if b
    .steps
    .iter()
    .any(|s| matches!(s.step, Step::TailscaleUp { .. }))
  {
    for s in &mut b.steps {
      if let Step::ServiceUp { expect, .. }
      | Step::GatewaySync { expect, .. } = &mut s.step
      {
        *expect = None;
      }
    }
  }
  crate::dependent_confirm::mark_with_pubsvc(
    &snap.world,
    desired,
    &snap.public_services,
    &snap.public_service_bindings,
    &mut b.items,
    &b.steps,
  );
  // 强制移除的配置项只改控制面，宿主机权限仍按实际下发的远端步骤检查。
  let local = if b.force_remove.is_some() {
    b.items
      .iter()
      .take_while(|item| item.layer == Layer::Config)
      .count()
  } else {
    0
  };
  let (needs_host, host_requirements) = crate::host_access::mark_plan(
    &snap.world,
    desired,
    &mut b.items[local..],
    &b.steps,
  );
  let plan_id = new_id("p");
  let mut needs_confirm: Vec<String> = b
    .items
    .iter()
    .filter(|i| i.needs_confirm())
    .map(|i| i.address.clone())
    .collect();
  if let Some(removal) = &b.force_remove {
    needs_confirm.push(removal.address());
  }
  needs_confirm.sort();
  needs_confirm.dedup();
  let preflight_exempt =
    b.preflight_exempt && !b.unpinned_image_blocker;
  let has_preflight_blockers = b.unpinned_image_blocker
    || (!preflight_exempt
      && b.preflight.iter().any(|item| {
        item.level == wharf_api_types::plan::PreflightLevel::WillFail
      }));
  let suggest = if b.items.is_empty() || has_preflight_blockers {
    vec![]
  } else {
    let confirms: String = needs_confirm
      .iter()
      .map(|a| format!(" --confirm {a}"))
      .collect();
    vec![format!("wharf apply {plan_id}{confirms}")]
  };
  for (name, row) in &desired.services {
    if let (Some(before), Some(after)) = (
      snap
        .world
        .services
        .get(name)
        .and_then(|row| row.spec.backup.as_ref()),
      row.spec.backup.as_ref(),
    ) && before.to != after.to
    {
      b.warnings.push(format!(
        "{name} 改备份目标不会迁移历史仓库，保留历史请用 wharf data backup move {name} --to {}", after.to,
      ));
    }
  }
  let (notes, omitted_notes) = crate::brief::collect_plan_notes(
    snap, desired, &b.items, &b.steps,
  );
  if omitted_notes > 0 {
    b.warnings.push(format!(
      "本次计划涉及资源共有 {} 条备注，仅展示前 {} 条",
      notes.len() + omitted_notes,
      notes.len(),
    ));
  }
  use crate::plan_baseline::{self, BaselineMode};
  let mode = if b.full_baseline || b.force_remove.is_some() {
    BaselineMode::Full
  } else {
    BaselineMode::Scoped
  };
  let baseline_scope = plan_baseline::build(
    mode,
    snap,
    desired,
    &writes,
    &b.items,
    &b.steps,
    b.service_targets.as_ref(),
  );
  let mut base_versions = snap.world.versions();
  let mut base_instances = snap.world.service_instances();
  let addresses = snap.net(&snap.world).addresses();
  let (inputs, account_refs) = if let Some(scope) = &baseline_scope {
    base_versions.retain(|k, _| scope.resources.contains(k));
    base_instances.retain(|k, _| scope.resources.contains(k));
    let account_refs = desired
      .services
      .iter()
      .filter(|(name, _)| {
        scope.resources.contains(&format!("service/{name}"))
      })
      .flat_map(|(_, row)| {
        crate::secret_policy::service_account_refs(&row.spec)
      })
      .map(|(name, _)| name.to_owned())
      .collect();
    (
      plan_baseline::filter_inputs(
        &snap.reach,
        &snap.service_values,
        addresses,
        &scope.inputs,
        Some(&account_refs),
      ),
      account_refs,
    )
  } else {
    (
      db::inputs_fingerprint(
        &snap.reach,
        &snap.service_values,
        &addresses,
      ),
      account_refs,
    )
  };
  let require_armed = !b.items.is_empty()
    && b
      .steps
      .iter()
      .any(|entry| matches!(entry.step, Step::Protected { .. }));
  let can_arm = require_armed
    || (!b.items.is_empty()
      && crate::armed_apply::plan_supports_armed(
        &snap.world,
        &writes,
        &b.steps,
        b.force_remove.is_some(),
      ));
  let impact_scope = impact_scope::compute(
    snap,
    desired,
    &b.items,
    &b.steps,
    &b.warnings,
  );
  let now = Utc::now();
  let plan = Plan {
    plan_id,
    status: PlanStatus::Pending,
    created_at: now,
    expires_at: now + chrono::Duration::minutes(PLAN_TTL_MINUTES),
    base_versions,
    service_action: None,
    inputs: Some(inputs),
    items: b.items,
    warnings: b.warnings,
    needs_host,
    needs_confirm,
    suggest,
    note: note
      .map(str::trim)
      .filter(|n| !n.is_empty())
      .map(|n| n.chars().take(500).collect()),
    notes,
    can_arm,
    require_armed,
    targets: b.targets,
    impact_scope,
    preflight: b.preflight,
    preflight_exempt,
    preflight_timed_out: b.preflight_timed_out,
  };
  Planned {
    undo_of: None,
    force_remove: b.force_remove,
    unpinned_image_blocker: b.unpinned_image_blocker,
    plan,
    base_instances,
    baseline_scope,
    account_refs,
    host_requirements,
    route_effects: b.route_effects,
    dns_foreign: b.dns_foreign,
    steps: b.steps,
    writes,
  }
}

/// 服务实际在哪台服务器上：最近一次成功部署的位置，没部署过就看配置。
///
/// 迁移失败时配置已经写成新服务器，但容器和数据还在旧服务器上；
/// 按部署记录判断，重新 plan 时会再次迁移，而不是在新服务器上用不完整的数据启动。
fn running_on<'a>(
  snap: &'a Snapshot,
  current: &'a World,
  name: &str,
) -> Option<&'a str> {
  crate::snapshot::service_runtime_server(snap, name).or_else(|| {
    let configured = &current.services.get(name)?.spec.server;
    Some(snap.deployed.get(name).unwrap_or(configured))
  })
}

/// 服务要换服务器时，返回它现在所在的服务器。
pub(crate) fn moved_from<'a>(
  snap: &'a Snapshot,
  current: &'a World,
  name: &str,
  server: &str,
) -> Option<&'a str> {
  running_on(snap, current, name).filter(|old| *old != server)
}

pub fn compact_plan(plan: &mut Plan) {
  fn compact(value: &mut Value, field: &str) {
    match value {
      Value::String(text)
        if text.len() > 512
          || matches!(
            field,
            "config"
              | "compose"
              | "dockerfile_content"
              | "error_page"
              | "error_page_404"
              | "caddy"
          ) =>
      {
        *text = format!("<omitted {} bytes>", text.len());
      }
      Value::Object(map) => {
        map.iter_mut().for_each(|(key, value)| compact(value, key))
      }
      Value::Array(values) => {
        values.iter_mut().for_each(|value| compact(value, field))
      }
      _ => {}
    }
  }
  for item in &mut plan.items {
    if item.changes.is_empty() {
      for value in item.before.iter_mut().chain(item.after.iter_mut())
      {
        compact(value, "");
      }
    } else {
      item.before = None;
      item.after = None;
    }
  }
  crate::brief::compact_plan_notes(&mut plan.notes);
  if let Some(scope) = &mut plan.impact_scope {
    scope.summary = Some(scope.one_line_summary());
  }
}

fn to_json<T: Serialize>(v: &T) -> Value {
  serde_json::to_value(v).unwrap_or_default()
}

fn spec_json(world: &World, kind: &str, name: &str) -> Option<Value> {
  match kind {
    KIND_SERVER => {
      world.servers.get(name).map(|r| to_json(&r.settings))
    }
    KIND_SERVICE => world.services.get(name).map(|r| {
      let mut v =
        to_json(&crate::service_monitor::heartbeat::redact(&r.spec));
      if let Some(files) =
        v.get_mut("files").and_then(Value::as_array_mut)
      {
        for file in files {
          if let Some(command) = file["on_change"]
            .as_str()
            .and_then(|value| value.strip_prefix("exec:"))
          {
            file["on_change"] = json!(format!(
              "exec:{}",
              crate::redact::redact_command(command)
            ));
          }
        }
      }
      v["host_ports"] = json!(r.host_ports);
      v
    }),
    KIND_GATEWAY => {
      world.gateways.get(name).map(|r| to_json(&r.spec))
    }
    KIND_ROUTE => world.routes.get(name).map(|r| to_json(&r.spec)),
    KIND_EDGE => world.edge_apps.get(name).map(|r| to_json(&r.spec)),
    KIND_BOOKMARK => {
      world.bookmarks.get(name).map(|r| to_json(&r.spec))
    }
    crate::world::KIND_ACTION_SET => {
      world.action_sets.get(name).map(|r| to_json(&r.spec))
    }
    crate::world::KIND_EGRESS_PROXY => {
      world.egress_proxies.get(name).map(|r| to_json(&r.spec))
    }
    crate::world::KIND_VAR => {
      world.vars.get(name).map(|r| json!({"value": r.value}))
    }
    KIND_DNS => world.dns_records.get(name).map(|r| to_json(&r.spec)),
    _ => None,
  }
}

fn config_items(
  b: &mut Builder,
  current: &World,
  desired: &World,
  writes: &[Write],
) {
  for write in writes {
    let (kind, name) = match write {
      Write::Upsert { kind, name, .. }
      | Write::Delete { kind, name } => {
        (kind.as_str(), name.as_str())
      }
      Write::UpsertSecret { .. }
      | Write::SetRouteSsoAccount { .. } => continue,
    };
    let before = spec_json(current, kind, name);
    let after = spec_json(desired, kind, name);
    let action = match (&before, &after) {
      (None, _) => Action::Create,
      (_, None) => Action::Delete,
      _ => Action::Update,
    };
    let (risk, reason) = match (kind, action) {
      (
        crate::world::KIND_EGRESS_PROXY
        | crate::world::KIND_ACTION_SET,
        action,
      ) => {
        let verb = match action {
          Action::Create => "新增",
          Action::Delete => "删除",
          _ => "修改",
        };
        let label = if kind == crate::world::KIND_ACTION_SET {
          "动作定义"
        } else {
          "外部出口"
        };
        (vec![], format!("{verb}{label} {name}"))
      }
      (KIND_BOOKMARK, action) => {
        let spec = if action == Action::Delete {
          &before
        } else {
          &after
        };
        let title = spec
          .as_ref()
          .and_then(|v| v["title"].as_str())
          .unwrap_or_default();
        let verb = match action {
          Action::Create => "新增",
          Action::Delete => "删除",
          _ => "修改",
        };
        (vec![], format!("{verb}书签 {title}"))
      }
      (KIND_SERVICE, Action::Delete) => {
        (vec![Impact::Remove], "删除服务（数据目录保留）".to_string())
      }
      (KIND_SERVICE, Action::Create)
        if desired
          .services
          .get(name)
          .and_then(|r| r.import.as_ref())
          .is_some() =>
      {
        let adopt = desired.services[name].import.as_ref();
        match adopt
          .and_then(|a| a.project.as_deref())
          .filter(|project| *project != name)
        {
          Some(project) => (
            vec![Impact::Restart],
            format!(
              "导入：停掉原来的 compose 项目 {project}，用新名字重新创建容器"
            ),
          ),
          None if adopt.is_some_and(|a| !a.containers.is_empty()) => {
            (
              vec![Impact::Restart],
              format!(
                "导入：原来的容器 {} 改名停掉（失败时恢复），重新创建",
                adopt
                  .map(|a| a.containers.join("、"))
                  .unwrap_or_default()
              ),
            )
          }
          None => (
            vec![],
            "导入：沿用同名 compose 项目，配置一致时不重建容器"
              .to_string(),
          ),
        }
      }
      (KIND_GATEWAY, Action::Delete) => (
        vec![Impact::Remove, Impact::Downtime],
        "删除网关".to_string(),
      ),
      (KIND_EDGE, Action::Delete) => {
        (vec![], "不再纳管（厂商那边的项目保留）".to_string())
      }
      (KIND_ROUTE, action) => route_impact::route_impact(
        current.routes.get(name).map(|r| &r.spec),
        desired.routes.get(name).map(|r| &r.spec),
        action,
      ),
      (KIND_DNS, Action::Delete) => {
        (vec![Impact::Remove], "删除纯 DNS 记录".to_string())
      }
      (KIND_DNS, Action::Create) => {
        (vec![], "新增纯 DNS 记录".to_string())
      }
      (KIND_DNS, Action::Update) => {
        (vec![], "修改纯 DNS 记录".to_string())
      }
      (_, Action::Create) => (vec![], "新增".to_string()),
      (KIND_SERVICE, Action::Update)
        if {
          let old = current.services[name].spec.heartbeat.as_ref();
          let new = desired.services[name].spec.heartbeat.as_ref();
          matches!((old, new), (Some(old), Some(new)) if old.token != new.token)
        } =>
      {
        (
          vec![],
          "轮换心跳口令并重新部署容器（heartbeat_rotated: true）"
            .into(),
        )
      }
      (KIND_SERVICE, Action::Update)
        if current.services[name].spec.actions
          != desired.services[name].spec.actions =>
      {
        let reason = match &desired.services[name].spec.actions {
          Some(binding) => {
            format!("更新服务 {name} 的动作绑定 {}", binding.set)
          }
          None => format!("解除服务 {name} 的动作绑定"),
        };
        (vec![], reason)
      }
      // 配置没变，只是记下固定的镜像版本（存在 meta 里）。
      (KIND_SERVICE, Action::Update) if before == after => {
        let old = &current.services[name];
        let new = &desired.services[name];
        let reason = if old.commit != new.commit
          && let Some(commit) = &new.commit
        {
          format!("切换代码版本到 {}", crate::pins::short(commit))
        } else if old.pins != new.pins
          && (b.explicit_pins.contains(name) || !old.pins.is_empty())
        {
          "切换固定镜像版本".into()
        } else if let Some(digest) = new.pins.values().next() {
          format!(
            "固定镜像版本 {}，不重建",
            crate::pins::short(digest)
          )
        } else {
          "更新内部记录，不重建".into()
        };
        (vec![], reason)
      }
      _ => (vec![], "修改配置".to_string()),
    };
    b.item(
      format!("{kind}/{name}"),
      Layer::Config,
      action,
      before,
      after,
      risk,
      reason,
    );
  }
}

/// 仅为指定服务器受影响的路由和 DNS 记录生成 DNS 修正计划（不自动执行）。
pub(crate) async fn plan_server_dns(
  state: &AppState,
  server: &str,
  note: &str,
) -> Result<Option<Planned>, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let world = &snap.world;
  let net = snap.net(world);
  let mut route_hosts: BTreeSet<String> = world
    .routes
    .iter()
    .filter(|(host, row)| {
      !row.spec.internal
        && row.spec.dns
          != wharf_api_types::spec::RouteDnsMode::Manual
        && world.live_gateway(host, &row.spec).is_some_and(|gw| {
          world.gateways.get(gw).is_some_and(|g| {
            g.spec.server == server
              && g.spec.kind
                != wharf_api_types::spec::GatewayKind::CloudflareTunnel
          })
        })
    })
    .map(|(host, _)| host.clone())
    .collect();
  route_hosts.extend(
    world
      .layer4_tls_hosts()
      .filter(|(_, gw)| {
        world.gateways.get(*gw).is_some_and(|g| {
          g.spec.server == server
            && g.spec.kind
              != wharf_api_types::spec::GatewayKind::CloudflareTunnel
        })
      })
      .map(|(host, _)| host.to_owned()),
  );
  let dns_ids: BTreeSet<String> = world
    .dns_records
    .iter()
    .filter(|(_, row)| row.spec.server_ref() == Some(server))
    .map(|(id, _)| id.clone())
    .collect();
  if route_hosts.is_empty() && dns_ids.is_empty() {
    return Ok(None);
  }
  let mut b = Builder::default();
  if !route_hosts.is_empty() {
    dns_items(
      &mut b,
      &snap,
      world,
      &net,
      None,
      Some(&route_hosts),
      DnsCleanup::None,
      None,
    )
    .await?;
  }
  if !dns_ids.is_empty() {
    crate::dns_records::plan_items(
      &mut b,
      &snap,
      world,
      &net,
      Some(&dns_ids),
      false,
    )
    .await?;
  }
  if b.items.is_empty() {
    return Ok(None);
  }
  crate::token_scope::record_dns_routes(
    &mut b.route_effects,
    &b.steps,
    world,
    world,
  );
  Ok(Some(finish_plan(
    &snap,
    world,
    b,
    vec![],
    BTreeSet::new(),
    Some(note),
  )))
}

/// 保存计划。
pub async fn save(
  state: &AppState,
  planned: &Planned,
) -> Result<(), ApiError> {
  let planned = planned.clone();
  state.db.call(move |c| save_in(c, &planned)).await
}

pub(crate) fn save_in(
  c: &rusqlite::Connection,
  planned: &Planned,
) -> Result<(), ApiError> {
  let id = &planned.plan.plan_id;
  let mut body =
    serde_json::to_value(&planned.plan).map_err(db::json_err)?;
  if let Some(run_id) = &planned.undo_of {
    body["undo_of"] = json!(run_id);
  }
  if let Some(removal) = &planned.force_remove {
    body["force_remove"] = json!(removal);
  }
  if planned.unpinned_image_blocker {
    body["unpinned_image_blocker"] = json!(true);
  }
  body["base_instances"] = json!(&planned.base_instances);
  if let Some(scope) = &planned.baseline_scope {
    body["baseline_scope"] = json!(scope);
  }
  let dns_gateways: BTreeMap<_, _> = planned
    .steps
    .iter()
    .filter_map(|s| match &s.step {
      Step::DnsUpsert {
        hostname,
        expected_gateway: Some(gateway),
        ..
      } => Some((hostname, gateway)),
      _ => None,
    })
    .collect();
  body["dns_gateways"] = json!(dns_gateways);
  if !planned.dns_foreign.is_empty() {
    body["dns_foreign"] = json!(planned.dns_foreign);
  }
  body["account_refs"] = json!(&planned.account_refs);
  body["host_access_checked"] = json!(true);
  body["deployment_privilege_reviewed"] = json!(true);
  body["host_requirements"] = json!(&planned.host_requirements);
  if !planned.route_effects.is_empty() {
    body["route_effects"] = json!(&planned.route_effects);
  }
  let body = body.to_string();
  let steps =
    serde_json::to_string(&planned.steps).map_err(db::json_err)?;
  let writes =
    serde_json::to_string(&planned.writes).map_err(db::json_err)?;
  let created = planned.plan.created_at.timestamp_millis();
  let expires = planned.plan.expires_at.timestamp_millis();
  // 只保留最近的计划。
  c.execute(
    "DELETE FROM plans WHERE created_at < ?1",
    rusqlite::params![db::now_ms() - 7 * 24 * 3600 * 1000],
  )
  .map_err(db::sql_err)?;
  c.execute(
        "INSERT INTO plans (id, status, body, steps, writes, created_at, expires_at)
         VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![id, body, steps, writes, created, expires],
      )
      .map_err(db::sql_err)?;
  Ok(())
}

/// 网关跨机器访问服务、而服务所在机器的内网地址不加密时，返回提醒。
fn plaintext_hop(
  world: &World,
  net: &Net,
  route: &RouteSpec,
) -> Vec<String> {
  if route.redirect.is_some() {
    return vec![];
  }
  let primary = world
    .route_port(route)
    .filter(|_| route.upstream.is_none())
    .map(|port| (route.service.as_str(), port, ""));
  let targets =
    primary
      .into_iter()
      .chain(route.paths.iter().filter_map(|p| {
        let service = p.service.as_deref()?;
        let port = world.service_port(service, p.port.as_deref())?;
        Some((service, port, p.path.as_str()))
      }));
  let mut warnings = Vec::new();
  for gateway in world.route_gateways(route) {
    let Some(gw) = world.gateways.get(gateway) else {
      continue;
    };
    for (service, port, path) in targets.clone() {
      if let Ok(crate::link::Choice::Direct(ip)) = crate::link::choose(
        world, net, &gw.spec, service, port, route.link,
      ) {
        let server = &world.services[service].spec.server;
        if !net.private[server].network.encrypted() {
          warnings.push(format!("网关 {gateway}（{}）到服务 {service}（{server}）{path} 走内网直连 {ip}，是明文", gw.spec.server));
        }
      }
    }
  }
  warnings
}

#[cfg(test)]
#[path = "planner/target_edge_tests.rs"]
mod target_edge_tests;
#[cfg(test)]
#[path = "planner/target_rework_tests.rs"]
mod target_rework_tests;
#[cfg(test)]
#[path = "planner/target_tests.rs"]
mod target_tests;
#[cfg(test)]
mod tests;
