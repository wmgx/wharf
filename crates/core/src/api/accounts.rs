use std::sync::Arc;

use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, validate_name,
  view::{AccountView, Perm},
};

use crate::{
  auth::Auth,
  db::{self, now_ms, sql_err, to_time},
  snapshot,
  state::AppState,
};

use super::ApiResult;

// ACCOUNTS

fn mask(token: &str) -> String {
  let tail: String = token
    .chars()
    .rev()
    .take(4)
    .collect::<Vec<_>>()
    .into_iter()
    .rev()
    .collect();
  format!("…{tail}")
}

pub(crate) fn account_view(a: &db::AccountRow) -> AccountView {
  use wharf_providers::gcp::Compute;
  let gcp = a.kind == "gcp";
  let aliyun = a.kind == "aliyun";
  let (account_id, region) = if aliyun {
    crate::cloud::aliyun::account(&a.token)
      .map(|(id, region)| (Some(id), Some(region)))
      .unwrap_or_default()
  } else {
    (None, None)
  };
  let (project, project_number) =
    match gcp.then(|| Compute::parse(&a.token).ok()).flatten() {
      Some(Compute::WharfFederation {
        project_id,
        project_number,
      }) => (Some(project_id), Some(project_number)),
      Some(Compute::ServiceAccount { project_id, .. }) => {
        (Some(project_id), None)
      }
      None => (None, None),
    };
  AccountView {
    account_id,
    region,
    name: a.name.clone(),
    display_name: a
      .display_name
      .clone()
      .or_else(|| aliyun.then(|| "阿里云".into())),
    kind: a.kind.clone(),
    federation: (gcp || aliyun)
      .then_some(aliyun || project_number.is_some()),
    project,
    project_number,
    token: if gcp || aliyun {
      "****".into()
    } else {
      mask(&a.token)
    },
    zones: a.zones.clone(),
    warnings: a.warnings.clone(),
    updated_at: to_time(a.updated_at),
  }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RenameAccount {
  display_name: String,
}

pub(super) async fn rename_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<crate::audit::AuditSlot>,
  Path(name): Path<String>,
  Json(req): Json<RenameAccount>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  if req.display_name.chars().any(char::is_control) {
    return Err(ApiError::invalid("显示名不能包含控制字符").into());
  }
  let label = req.display_name.trim();
  if label.chars().count() > 48 {
    return Err(ApiError::invalid("显示名最多 48 个字符").into());
  }
  let label = (!label.is_empty()).then(|| label.to_owned());
  audit.set_detail(format!("修改厂商账号 {name} 的显示名"));
  Ok(Json(
    s.db
      .call(move |c| {
        // 只改显示名，不改变云操作计划校验的凭据版本。
        let changed = c
          .execute(
            "UPDATE accounts SET display_name = ?1 WHERE name = ?2",
            params![label, name],
          )
          .map_err(sql_err)?;
        if changed == 0 {
          return Err(ApiError::not_found("账号不存在"));
        }
        Ok(json!({"name":name, "display_name":label}))
      })
      .await?,
  ))
}

#[derive(Deserialize)]
pub(super) struct AccountsQuery {
  #[serde(default)]
  all: bool,
}

pub(super) async fn list_accounts(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<AccountsQuery>,
) -> ApiResult<Vec<AccountView>> {
  auth.require(Perm::Read)?;
  let accounts =
    s.db.call_credentials(|c, key| db::accounts(c, key)).await?;
  // 旧版页面和 CLI 直接取首个账号建隧道。
  let all = query.all && crate::cloud::require_admin(&auth).is_ok();
  Ok(Json(
    accounts
      .iter()
      .filter(|a| all || snapshot::is_dns_account_kind(&a.kind))
      .map(account_view)
      .collect(),
  ))
}

#[derive(Deserialize)]
pub(super) struct AddAccount {
  name: String,
  #[serde(default = "default_kind")]
  kind: String,
  token: String,
}

fn default_kind() -> String {
  "cloudflare".into()
}

async fn discover(
  s: &AppState,
  kind: &str,
  token: &str,
) -> Result<wharf_providers::Discovery, ApiError> {
  if kind == "aliyun" {
    crate::cloud::aliyun::inspect(s, token).await?;
    return Ok(wharf_providers::Discovery::default());
  }
  let factory = wharf_providers::factory(kind).ok_or_else(|| {
    ApiError::invalid(format!("不支持的厂商类型 {kind}")).with_hint(
      format!(
        "支持 {}",
        wharf_providers::REGISTRY
          .iter()
          .map(|f| f.kind)
          .collect::<Vec<_>>()
          .join(" 和 ")
      ),
    )
  })?;
  if kind == "gcp" {
    let session = crate::cloud::connect::open(s, token).await?;
    crate::cloud::read(session.inventory()).await?;
    return Ok(wharf_providers::Discovery::default());
  }
  if kind == "cloudflare"
    && (token.starts_with('{') || token.contains("PRIVATE KEY"))
  {
    return Err(ApiError::invalid(
      "Cloudflare 只接受 API token，请检查厂商类型",
    ));
  }
  snapshot::with_timeout_for(
    kind,
    "发现 zone",
    (factory.discover)(token.to_string()),
  )
  .await
}

async fn save_account(
  s: &AppState,
  name: String,
  kind: String,
  token: String,
) -> Result<AccountView, ApiError> {
  let found = discover(s, &kind, &token).await?;
  let _lock = matches!(kind.as_str(), "gcp" | "aliyun")
    .then(|| {
      s.locks
        .acquire(crate::locks::LockSpec::apply([]), "更新云账号")
    })
    .transpose()?;
  let row = db::AccountRow {
    display_name: None,
    name,
    kind,
    token,
    zones: found.zones,
    warnings: found.warnings,
    updated_at: now_ms(),
  };
  let row = s
    .db
    .call_credentials(move |c, key| key.put_account(c, row))
    .await?;
  crate::log_redact::refresh(&s.db).await;
  Ok(account_view(&row))
}

pub(super) async fn add_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Json(req): Json<AddAccount>,
) -> ApiResult<AccountView> {
  auth.require(Perm::Admin)?;
  validate_name("账号", &req.name)?;
  if req.kind == "aliyun" {
    return Err(
      ApiError::invalid("阿里云账号只能通过授权命令关联").into(),
    );
  }
  if req.kind == "gcp" {
    crate::cloud::require_admin(&auth)?;
    if req.token.len() > 32 * 1024 {
      return Err(
        ApiError::invalid("Google Cloud 密钥文件过大").into(),
      );
    }
    if !matches!(
      wharf_providers::gcp::Compute::parse(&req.token),
      Ok(wharf_providers::gcp::Compute::ServiceAccount { .. })
    ) {
      return Err(
        ApiError::invalid(
          "这里只接受服务账号密钥文件，免密钥关联请使用授权命令",
        )
        .into(),
      );
    }
  }
  let token = req.token.trim().to_string();
  if token.is_empty() {
    return Err(ApiError::invalid("token 为空").into());
  }
  Ok(Json(save_account(&s, req.name, req.kind, token).await?))
}

pub(super) async fn rediscover_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<AccountView> {
  auth.require(Perm::Admin)?;
  let accounts =
    s.db.call_credentials(|c, key| db::accounts(c, key)).await?;
  let account =
    accounts.into_iter().find(|a| a.name == name).ok_or_else(
      || ApiError::not_found(format!("账号 {name} 不存在")),
    )?;
  if matches!(account.kind.as_str(), "gcp" | "aliyun") {
    crate::cloud::require_admin(&auth)?;
  }
  Ok(Json(
    save_account(&s, account.name, account.kind, account.token)
      .await?,
  ))
}

pub(super) async fn remove_account(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  // 还有网关、隧道或 DNS 记录靠这个账号管理时，删了就没法再改它们。
  let snap = snapshot::load(&s.db).await?;
  let mut users: Vec<String> = snap
    .world
    .gateways
    .iter()
    .filter(|(_, g)| g.spec.account.as_deref() == Some(name.as_str()))
    .map(|(g, _)| format!("网关 {g}"))
    .collect();
  users.extend(
    snap
      .tunnels
      .iter()
      .filter(|(g, t)| {
        t.account == name && !snap.world.gateways.contains_key(*g)
      })
      .map(|(g, _)| format!("网关 {g} 留下的隧道")),
  );
  users.extend(
    snap
      .pending
      .tunnel_deletes
      .iter()
      .filter(|p| p.account == name)
      .map(|p| format!("网关 {} 留下的待清理隧道", p.gateway)),
  );
  users.extend(
    snap
      .owned
      .iter()
      .filter(|r| r.account == name)
      .map(|r| format!("DNS 记录 {}", r.hostname)),
  );
  users.extend(
    snap
      .world
      .edge_apps
      .iter()
      .filter(|(_, a)| a.spec.account == name)
      .map(|(app, _)| format!("边缘应用 {app}")),
  );
  users.extend(
    snap
      .edge_domains
      .iter()
      .filter(|d| d.account == name)
      .map(|d| format!("边缘域名 {}", d.hostname)),
  );
  users.extend(
    snap
      .edge_routes
      .iter()
      .filter(|r| r.account == name)
      .map(|r| format!("边缘路由 {}", r.pattern)),
  );
  if !users.is_empty() {
    users.sort();
    users.dedup();
    return Err(
      ApiError::invalid(format!(
        "账号 {name} 还在使用：{}",
        users.join("、")
      ))
      .with_hint("先移除相关网关、边缘应用和域名并执行 wharf plan --apply 清理，再删除账号")
      .into(),
    );
  }
  let db_name = name.clone();
  let kind: Option<String> = s
    .db
    .call({
      let name = name.clone();
      move |c| {
        c.query_row(
          "SELECT kind FROM accounts WHERE name = ?1",
          [name],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)
      }
    })
    .await?;
  let Some(kind) = kind else {
    return Ok(Json(json!({ "removed": false })));
  };
  let cloud = matches!(kind.as_str(), "gcp" | "aliyun");
  let aliyun = kind == "aliyun";
  let cloudflare = kind == "cloudflare";
  let _lock = if cloud {
    crate::cloud::require_admin(&auth)?;
    Some(
      s.locks
        .acquire(crate::locks::LockSpec::apply([]), "删除云账号")?,
    )
  } else {
    None
  };
  let removed = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let removed = tx
        .execute(
          "DELETE FROM accounts WHERE name = ?1 AND kind = ?2",
          params![db_name, kind],
        )
        .map_err(sql_err)?;
      tx.execute(
        "DELETE FROM edge_cache WHERE key = ?1",
        params![format!("account:{db_name}")],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      Ok(removed)
    })
    .await?;
  if removed > 0 && cloudflare {
    crate::vendor_checks::forget_cloudflare(&s, &name).await;
  }
  let _ = snapshot::sync_runtime(&s.db).await;
  if removed > 0 && aliyun {
    crate::rules::lifecycle::clear(&s, "aliyun_auth_invalid", &name)
      .await;
    return Ok(Json(
      json!({"removed":true, "warning":"阿里云授权需另外在 Cloud Shell 运行撤销命令清除"}),
    ));
  }
  Ok(Json(json!({ "removed": removed > 0 })))
}
