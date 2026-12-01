//! 公共服务绑定、解绑、受控密钥写入与 apply 回收步骤执行。

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Extension, Path, Query, State},
};
use rusqlite::params;
use serde::Deserialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  plan::{Plan, PlanRequest},
  public_service::{
    BindPublicServiceRequest, BindPublicServiceResult,
    PublicServiceBindingView, PublicServiceConfig,
    UnbindPublicServiceRequest,
  },
  spec::Change,
  validate_name,
  view::Perm,
};

use super::{
  PublicServiceBindingRow, PublicServiceRow, SECRET_PREFIX,
  exec::{
    ProvisionCtx, RevokeCtx, RollbackRemote,
    rollback_remote_provision,
  },
  llm, load_bindings, postgres, redis, require_unscoped, s3, smtp,
};
use crate::{
  api::{ApiResult, service_not_found},
  audit::AuditSlot,
  auth::Auth,
  db::{now_ms, sql_err},
  planner,
  snapshot::{self, Snapshot},
  state::AppState,
};

#[derive(Default, Deserialize)]
pub struct BindingsQuery {
  pub provider: Option<String>,
  pub service: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct BriefQuery {
  #[serde(default)]
  pub brief: bool,
}

fn new_binding_id() -> Result<String, ApiError> {
  let mut bytes = [0u8; 8];
  getrandom::fill(&mut bytes)
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  Ok(format!("psb_{}", hex::encode(bytes)))
}

pub async fn list_bindings(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<BindingsQuery>,
) -> ApiResult<Vec<PublicServiceBindingView>> {
  auth.require(Perm::Read)?;
  require_unscoped(&auth)?;
  let bindings = s.db.call(|c| load_bindings(c)).await?;
  let list = bindings
    .into_iter()
    .filter(|b| {
      q.provider.as_deref().is_none_or(|p| b.provider == p)
        && q.service.as_deref().is_none_or(|svc| b.service == svc)
    })
    .map(|b| b.to_view())
    .collect();
  Ok(Json(list))
}

fn check_env_collisions(
  service: &str,
  current_env: &BTreeMap<String, String>,
  injected: &BTreeMap<String, String>,
  overwrite: bool,
) -> Result<(), ApiError> {
  if overwrite {
    return Ok(());
  }
  let conflicts: Vec<_> = injected
    .keys()
    .filter(|k| current_env.contains_key(*k))
    .cloned()
    .collect();
  if !conflicts.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "服务 {service} 已存在同名环境变量：{}",
          conflicts.join("、")
        ),
      )
      .with_hint(
        "可传 --overwrite-env 覆盖，或用 --env-prefix 指定独立前缀",
      ),
    );
  }
  Ok(())
}

fn preview_secret_names(
  env_vars: &BTreeMap<String, String>,
) -> Vec<String> {
  let mut out = Vec::new();
  for val in env_vars.values() {
    for inner in wharf_api_types::references::placeholders(val) {
      if let Ok(Some(ph)) =
        wharf_api_types::references::parse_placeholder(inner, false)
        && ph.name.starts_with(SECRET_PREFIX)
        && !out.iter().any(|s| s == ph.name)
      {
        out.push(ph.name.to_string());
      }
    }
  }
  out
}

struct PreparedProvision {
  config_val: Value,
  env_vars: BTreeMap<String, String>,
  secrets_to_store: Vec<(String, String)>,
  secret_names: Vec<String>,
  warnings: Vec<String>,
  rollback: RollbackRemote,
}

fn finish_prepared<T: serde::Serialize>(
  data: &T,
  env_vars: BTreeMap<String, String>,
  secrets_to_store: Vec<(String, String)>,
  warnings: Vec<String>,
  rollback: RollbackRemote,
  dry_run: bool,
) -> Result<PreparedProvision, ApiError> {
  let secret_names = if dry_run {
    preview_secret_names(&env_vars)
  } else {
    secrets_to_store.iter().map(|(k, _)| k.clone()).collect()
  };
  let config_val = serde_json::to_value(data)
    .map_err(|e| ApiError::internal(e.to_string()))?;
  Ok(PreparedProvision {
    config_val,
    env_vars,
    secrets_to_store,
    secret_names,
    warnings,
    rollback,
  })
}

async fn run_adapter_prepare(
  state: &AppState,
  provider_name: &str,
  provider: &PublicServiceRow,
  req: &BindPublicServiceRequest,
  snap: &Snapshot,
  dry_run: bool,
) -> Result<PreparedProvision, ApiError> {
  let cancel = CancellationToken::new();
  let ctx = ProvisionCtx {
    state,
    snap,
    dry_run,
    cancel: &cancel,
  };
  match &provider.config {
    PublicServiceConfig::Smtp(cfg) => {
      let p = smtp::prepare_bind(
        provider_name,
        &provider.source,
        cfg,
        req,
        snap,
        dry_run,
      )?;
      let env = p.data.env_vars.clone();
      finish_prepared(
        &p.data,
        env,
        p.secrets_to_store,
        p.warnings,
        RollbackRemote::None,
        dry_run,
      )
    }
    PublicServiceConfig::S3(cfg) => {
      let p = s3::prepare_bind(
        provider_name,
        &provider.source,
        cfg,
        req,
        snap,
        dry_run,
      )
      .await?;
      let env = p.data.env_vars.clone();
      let rb = p
        .data
        .garage_key_id
        .clone()
        .map_or(RollbackRemote::None, RollbackRemote::GarageKey);
      finish_prepared(
        &p.data,
        env,
        p.secrets_to_store,
        p.warnings,
        rb,
        dry_run,
      )
    }
    PublicServiceConfig::Postgres(cfg) => {
      let p =
        postgres::prepare_bind(&ctx, provider, cfg, req).await?;
      let env = p.data.env_vars.clone();
      let rb =
        p.created_role.map_or(RollbackRemote::None, |username| {
          RollbackRemote::PostgresRole {
            database: p.data.database.clone(),
            username,
          }
        });
      finish_prepared(
        &p.data,
        env,
        p.secrets_to_store,
        p.warnings,
        rb,
        dry_run,
      )
    }
    PublicServiceConfig::Redis(cfg) => {
      let p = redis::prepare_bind(&ctx, provider, cfg, req).await?;
      let env = p.data.env_vars.clone();
      let rb =
        p.created_acl_user.map_or(RollbackRemote::None, |acl_user| {
          RollbackRemote::RedisUser {
            acl_user,
            key_prefix: p.data.key_prefix.clone(),
          }
        });
      finish_prepared(
        &p.data,
        env,
        p.secrets_to_store,
        p.warnings,
        rb,
        dry_run,
      )
    }
    PublicServiceConfig::Llm(cfg) => {
      let p = llm::prepare_bind(&ctx, provider, cfg, req).await?;
      let env = p.data.env_vars.clone();
      let rb = p
        .created_key_id
        .map_or(RollbackRemote::None, RollbackRemote::LlmKey);
      finish_prepared(
        &p.data,
        env,
        p.secrets_to_store,
        p.warnings,
        rb,
        dry_run,
      )
    }
  }
}

pub async fn bind(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(provider_name): Path<String>,
  Query(q): Query<BriefQuery>,
  Json(req): Json<BindPublicServiceRequest>,
) -> ApiResult<BindPublicServiceResult> {
  require_unscoped(&auth)?;
  if req.dry_run {
    auth.require(Perm::Read)?;
  } else {
    auth.require(Perm::Admin)?;
    auth.require(Perm::Plan)?;
  }
  validate_name("公共服务", &provider_name)?;
  validate_name("服务", &req.service)?;

  let snap = snapshot::load_inner(&s.db).await?;
  let provider = snap
    .public_services
    .get(&provider_name)
    .cloned()
    .ok_or_else(|| {
      ApiError::not_found(format!("公共服务 {provider_name} 不存在"))
    })?;
  let svc_row = snap
    .world
    .services
    .get(&req.service)
    .cloned()
    .ok_or_else(|| service_not_found(&req.service))?;
  if provider.service_name() == Some(req.service.as_str()) {
    return Err(
      ApiError::invalid(format!(
        "不能将公共服务提供方自身 {} 绑定为消费服务",
        req.service
      ))
      .into(),
    );
  }
  if snap
    .public_service_bindings
    .iter()
    .any(|b| b.provider == provider_name && b.service == req.service)
  {
    return Err(
      ApiError::new(
        ErrorCode::AlreadyExists,
        format!(
          "服务 {} 已绑定到公共服务 {provider_name}",
          req.service
        ),
      )
      .with_hint(format!(
        "如需重建凭据，请先 wharf pubsvc unbind {provider_name} {}",
        req.service
      ))
      .into(),
    );
  }

  // 先做纯预览校验环境变量冲突，避免先建远端账号/桶后因本地冲突失败。
  let preview = run_adapter_prepare(
    &s,
    &provider_name,
    &provider,
    &req,
    &snap,
    true,
  )
  .await?;
  check_env_collisions(
    &req.service,
    &svc_row.spec.env,
    &preview.env_vars,
    req.overwrite_env,
  )?;

  let prep = if req.dry_run {
    preview
  } else {
    run_adapter_prepare(
      &s,
      &provider_name,
      &provider,
      &req,
      &snap,
      false,
    )
    .await?
  };

  let now = now_ms();
  let binding_id = if req.dry_run {
    "preview".to_string()
  } else {
    new_binding_id()?
  };
  let row = PublicServiceBindingRow {
    id: binding_id.clone(),
    provider: provider_name.clone(),
    service: req.service.clone(),
    kind: provider.kind,
    config: prep.config_val.clone(),
    secrets: prep.secret_names.clone(),
    created_at: now,
    updated_at: now,
  };
  if req.dry_run {
    return Ok(Json(BindPublicServiceResult {
      binding: row.to_view(),
      plan: None,
      warnings: prep.warnings,
      dry_run: true,
    }));
  }

  let cfg_str = serde_json::to_string(&prep.config_val)
    .map_err(|e| ApiError::internal(e.to_string()))?;
  let sec_str = serde_json::to_string(&prep.secret_names)
    .map_err(|e| ApiError::internal(e.to_string()))?;
  let db_row_id = binding_id.clone();
  let db_provider = provider_name.clone();
  let db_service = req.service.clone();
  let db_kind = provider.kind.as_str().to_string();
  let db_secrets = prep.secrets_to_store.clone();
  let store_res = s
    .db
    .call_credentials(move |c, key| {
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute(
        "INSERT INTO public_service_bindings (id, provider, service, kind, config, secrets, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![db_row_id, db_provider, db_service, db_kind, cfg_str, sec_str, now],
      )
      .map_err(sql_err)?;
      for (sec_name, sec_val) in &db_secrets {
        key.put_secret(&tx, sec_name, sec_val, now, true)?;
        tx.execute(
          "DELETE FROM secret_allowed_services WHERE secret = ?1",
          [sec_name],
        )
        .map_err(sql_err)?;
        tx.execute(
          "INSERT INTO secret_allowed_services (secret, service) VALUES (?1, ?2)",
          params![sec_name, db_service],
        )
        .map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)?;
      Ok(())
    })
    .await;
  if let Err(err) = store_res {
    rollback_remote_provision(&s, &provider, &prep.rollback, &snap)
      .await;
    return Err(err.into());
  }
  crate::log_redact::refresh(&s.db).await;

  let mut next_spec = svc_row.spec.clone();
  for (k, v) in &prep.env_vars {
    next_spec.env.insert(k.clone(), v.clone());
  }
  let plan_req = PlanRequest {
    changes: vec![Change::UpsertService {
      name: req.service.clone(),
      spec: next_spec,
      adopt: None,
      commit: None,
      pins: None,
      migrate: None,
      no_defaults: true,
    }],
    note: req.note.clone().or_else(|| {
      Some(format!("接入公共服务 {provider_name} -> {}", req.service))
    }),
    ..Default::default()
  };

  let fresh_snap = snapshot::load_inner(&s.db).await?;
  let plan_res =
    planner::make_plan_inner(&s, plan_req, fresh_snap, false, true)
      .await;
  let mut planned = match plan_res {
    Ok(p) => p,
    Err(err) => {
      let _ = delete_binding_and_secrets(
        &s,
        &binding_id,
        &provider_name,
        &req.service,
        &prep.secret_names,
      )
      .await;
      rollback_remote_provision(&s, &provider, &prep.rollback, &snap)
        .await;
      return Err(err.into());
    }
  };
  for w in &prep.warnings {
    if !planned.plan.warnings.contains(w) {
      planned.plan.warnings.push(w.clone());
    }
  }
  if let Err(err) = planner::save(&s, &planned).await {
    let _ = delete_binding_and_secrets(
      &s,
      &binding_id,
      &provider_name,
      &req.service,
      &prep.secret_names,
    )
    .await;
    rollback_remote_provision(&s, &provider, &prep.rollback, &snap)
      .await;
    return Err(err.into());
  }

  let mut plan = planned.plan;
  if q.brief {
    planner::compact_plan(&mut plan);
  }
  audit.set_detail(format!(
    "pubsvc={provider_name} bind={} plan={}",
    req.service, plan.plan_id
  ));
  Ok(Json(BindPublicServiceResult {
    binding: row.to_view(),
    plan: Some(plan),
    warnings: prep.warnings,
    dry_run: false,
  }))
}

async fn delete_binding_and_secrets(
  s: &AppState,
  binding_id: &str,
  provider: &str,
  service: &str,
  secret_names: &[String],
) -> Result<(), ApiError> {
  let bid = binding_id.to_string();
  let prov = provider.to_string();
  let svc = service.to_string();
  let secrets = secret_names.to_vec();
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      tx.execute(
        "DELETE FROM public_service_bindings WHERE id = ?1",
        [bid],
      )
      .map_err(sql_err)?;
      tx.execute(
        "DELETE FROM public_service_usage_cache WHERE provider = ?1 AND service = ?2",
        params![prov, svc],
      )
      .map_err(sql_err)?;
      for sec in secrets {
        tx.execute("DELETE FROM secrets WHERE name = ?1", [sec])
          .map_err(sql_err)?;
      }
      tx.commit().map_err(sql_err)?;
      Ok(())
    })
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(())
}

pub async fn unbind(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  Path(provider_name): Path<String>,
  Query(q): Query<BriefQuery>,
  Json(req): Json<UnbindPublicServiceRequest>,
) -> ApiResult<Plan> {
  require_unscoped(&auth)?;
  auth.require(Perm::Admin)?;
  auth.require(Perm::Plan)?;
  validate_name("公共服务", &provider_name)?;
  validate_name("服务", &req.service)?;

  let snap = snapshot::load_inner(&s.db).await?;
  let binding = snap
    .public_service_bindings
    .iter()
    .find(|b| b.provider == provider_name && b.service == req.service)
    .cloned()
    .ok_or_else(|| {
      ApiError::not_found(format!(
        "服务 {} 未绑定公共服务 {provider_name}",
        req.service
      ))
    })?;

  let mut changes = Vec::new();
  if let Some(svc_row) = snap.world.services.get(&req.service) {
    let mut next_spec = svc_row.spec.clone();
    let injected = binding.env_vars();
    let secret_set: BTreeSet<&str> =
      binding.secrets.iter().map(String::as_str).collect();
    let mut changed = false;
    for (k, expected_val) in &injected {
      let matches_injected =
        next_spec.env.get(k).is_some_and(|cur| {
          cur == expected_val
            || secret_set.iter().any(|sec| cur.contains(sec))
        });
      if matches_injected {
        next_spec.env.remove(k);
        changed = true;
      }
    }
    if changed {
      changes.push(Change::UpsertService {
        name: req.service.clone(),
        spec: next_spec,
        adopt: None,
        commit: None,
        pins: None,
        migrate: None,
        no_defaults: true,
      });
    }
  }

  let plan_req = PlanRequest {
    changes,
    note: req.note.clone().or_else(|| {
      Some(format!("解绑公共服务 {provider_name} -> {}", req.service))
    }),
    ..Default::default()
  };
  let mut planned =
    // 吊销步骤在规划后追加，保留其可能读到的所有资源。
    planner::make_plan_full(&s, plan_req, snap, false, true).await?;
  planner::append_pubsvc_revoke(
    &mut planned,
    &binding,
    req.purge_public_data,
  );
  planner::save(&s, &planned).await?;
  let mut plan = planned.plan;
  if q.brief {
    planner::compact_plan(&mut plan);
  }
  audit.set_detail(format!(
    "pubsvc={provider_name} unbind={} plan={}",
    req.service, plan.plan_id
  ));
  Ok(Json(plan))
}

/// 在 `apply.rs` 中执行 `Step::PubSvcRevoke`：先吊销远端账号（可选清空删桶），再清理本地密钥与绑定记录。
pub(crate) async fn revoke_binding_step(
  state: &AppState,
  snap: &Snapshot,
  binding_id: &str,
  purge_data: bool,
  progress: &crate::hub::ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let Some(binding) = snap
    .public_service_bindings
    .iter()
    .find(|b| b.id == binding_id)
  else {
    progress("公共服务绑定记录已不存在，跳过回收".into());
    return Ok(());
  };
  if let Some(provider) = snap.public_services.get(&binding.provider)
  {
    let rctx = RevokeCtx {
      state,
      snap,
      purge_data,
      cancel,
    };
    match &provider.config {
      PublicServiceConfig::Smtp(_) => {
        progress(format!(
          "清理 SMTP 公共服务 {} 为 {} 分配的受控密钥",
          binding.provider, binding.service
        ));
      }
      PublicServiceConfig::S3(cfg) => {
        let data: s3::S3BindingData =
          serde_json::from_value(binding.config.clone())
            .unwrap_or_default();
        if purge_data {
          progress(format!(
            "清空并删除 S3 存储桶 {} 并回收凭据",
            data.bucket
          ));
        } else {
          progress(format!(
            "回收 S3 公共服务 {} 为 {} 分配的凭据（保留存储桶 {}）",
            binding.provider, binding.service, data.bucket
          ));
        }
        s3::revoke_remote(
          &provider.source,
          cfg,
          &data,
          &binding.secrets,
          snap,
          purge_data,
          cancel,
        )
        .await?;
      }
      PublicServiceConfig::Postgres(cfg) => {
        let data: postgres::PostgresBindingData =
          serde_json::from_value(binding.config.clone())
            .unwrap_or_default();
        if purge_data {
          progress(format!(
            "删除 Postgres 数据库 {} 与角色 {}",
            data.database, data.username
          ));
        } else {
          progress(format!(
            "吊销 Postgres 角色 {}（保留数据库 {}）",
            data.username, data.database
          ));
        }
        postgres::revoke_remote(&rctx, provider, cfg, &data).await?;
      }
      PublicServiceConfig::Redis(cfg) => {
        let data: redis::RedisBindingData =
          serde_json::from_value(binding.config.clone())
            .unwrap_or_default();
        if purge_data {
          progress(format!(
            "清空 Redis 前缀 {}* 键数据并删除 ACL 用户 {}",
            data.key_prefix, data.acl_user
          ));
        } else {
          progress(format!(
            "删除 Redis ACL 用户 {}（保留前缀 {}* 数据）",
            data.acl_user, data.key_prefix
          ));
        }
        redis::revoke_remote(&rctx, provider, cfg, &data).await?;
      }
      PublicServiceConfig::Llm(cfg) => {
        let data: llm::LlmBindingData =
          serde_json::from_value(binding.config.clone())
            .unwrap_or_default();
        progress(format!(
          "吊销 LLM 公共服务 {} 为 {} 签发的虚拟 key（{}）",
          binding.provider, binding.service, data.key_alias
        ));
        llm::revoke_remote(&rctx, provider, cfg, &data).await?;
      }
    }
  }
  delete_binding_and_secrets(
    state,
    &binding.id,
    &binding.provider,
    &binding.service,
    &binding.secrets,
  )
  .await?;
  Ok(())
}
