//! Git 推送自动重建 Webhook：`POST /deploy-hook/{token}`。
//!
//! - 凭证独立存表且只落 SHA-256 哈希，不进 `ServiceSpec`、不触发 `wharf plan` 漂移；
//! - 支持 GitHub `X-Hub-Signature-256`、Gitea `X-Gitea-Signature`、GitLab `X-Gitlab-Token`；
//! - 只放行匹配服务 `git.reference` 的 push 事件，10 秒防抖合并连续推送；
//! - 后台走标准 `planner::make_plan(Change::RefreshImages)` + `apply::start_with_actor`，
//!   每段写库按 M4 写闸门短持 `state.core_move.background_write(...)`。

use std::{
  collections::HashMap,
  net::SocketAddr,
  sync::{Arc, LazyLock, Mutex},
  time::Duration,
};

use axum::{
  Json,
  body::{Body, to_bytes},
  extract::{ConnectInfo, Path, State},
  http::{HeaderMap, StatusCode},
  response::{IntoResponse, Response},
};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::Sha256;
use wharf_api_types::{
  ApiError,
  spec::{GitSource, Source},
  view::{DeployHookRequest, DeployHookView, Perm},
};

use crate::{
  api::{ApiResult, AppError},
  auth::{Auth, hash_token, new_token},
  db::{now_ms, sql_err, to_time},
  notify_keys::RequestLimit,
  snapshot,
  state::AppState,
  tasks::constant_time_eq,
};

mod runner;
#[cfg(test)]
mod tests;

pub(crate) use runner::clear_debounce;

pub const MIGRATION: &str = r#"
CREATE TABLE deploy_hooks (
  service TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  secret_name TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_triggered_at INTEGER,
  last_commit TEXT,
  last_run_id TEXT,
  last_status TEXT,
  last_error TEXT
);
CREATE INDEX deploy_hooks_token_hash ON deploy_hooks (token_hash);
"#;

pub const MAX_BODY: usize = 1024 * 1024;
const DEBOUNCE_SECS: u64 = 10;
const INVALID_PER_MINUTE: usize = 30;
const VALID_PER_MINUTE: usize = 20;
const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

static HOOK_FAILS: LazyLock<Mutex<RequestLimit>> =
  LazyLock::new(Default::default);
static HOOK_HITS: LazyLock<Mutex<RequestLimit>> =
  LazyLock::new(Default::default);

pub(super) struct HookRow {
  pub(super) service: String,
  pub(super) token_prefix: String,
  pub(super) secret_name: Option<String>,
  pub(super) enabled: bool,
  pub(super) created_at: i64,
  pub(super) last_triggered_at: Option<i64>,
  pub(super) last_commit: Option<String>,
  pub(super) last_run_id: Option<String>,
  pub(super) last_status: Option<String>,
  pub(super) last_error: Option<String>,
}

const COLS: &str = "service, token_prefix, secret_name, enabled, created_at, last_triggered_at, last_commit, last_run_id, last_status, last_error";

fn row_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<HookRow> {
  Ok(HookRow {
    service: r.get(0)?,
    token_prefix: r.get(1)?,
    secret_name: r.get(2)?,
    enabled: r.get::<_, i64>(3)? != 0,
    created_at: r.get(4)?,
    last_triggered_at: r.get(5)?,
    last_commit: r.get(6)?,
    last_run_id: r.get(7)?,
    last_status: r.get(8)?,
    last_error: r.get(9)?,
  })
}

pub(super) fn load_by_service(
  c: &Connection,
  service: &str,
) -> Result<Option<HookRow>, ApiError> {
  c.query_row(
    &format!("SELECT {COLS} FROM deploy_hooks WHERE service = ?1"),
    [service],
    row_from,
  )
  .optional()
  .map_err(sql_err)
}

fn load_by_hash(
  c: &Connection,
  token_hash: &str,
) -> Result<Option<HookRow>, ApiError> {
  c.query_row(
    &format!("SELECT {COLS} FROM deploy_hooks WHERE token_hash = ?1"),
    [token_hash],
    row_from,
  )
  .optional()
  .map_err(sql_err)
}

pub(crate) fn secret_refs(
  c: &Connection,
  secret: &str,
) -> Result<Vec<String>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT service FROM deploy_hooks WHERE secret_name = ?1 ORDER BY service",
    )
    .map_err(sql_err)?;
  let rows =
    stmt.query_map([secret], |r| r.get(0)).map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub(crate) fn all_secret_refs(
  c: &Connection,
) -> Result<HashMap<String, Vec<String>>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT secret_name, service FROM deploy_hooks WHERE secret_name IS NOT NULL ORDER BY service",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  let mut map: HashMap<String, Vec<String>> = HashMap::new();
  for row in rows {
    let (secret, service) = row.map_err(sql_err)?;
    map.entry(secret).or_default().push(service);
  }
  Ok(map)
}

pub(super) fn git_of<'a>(
  snap: &'a snapshot::Snapshot,
  service: &str,
) -> Result<&'a GitSource, ApiError> {
  let row = snap
    .world
    .services
    .get(service)
    .ok_or_else(|| crate::api::service_not_found(service))?;
  match &row.spec.source {
    Source::Build(build) => build.git.as_ref().ok_or_else(|| {
      ApiError::invalid(format!(
        "服务 {service} 不是 Git 仓库构建，无法开启部署钩子"
      ))
      .with_hint("仅支持 --git 部署的源码服务")
    }),
    _ => Err(
      ApiError::invalid(format!(
        "服务 {service} 不是 Git 仓库构建，无法开启部署钩子"
      ))
      .with_hint("仅支持 --git 部署的源码服务"),
    ),
  }
}

fn to_view(
  service: &str,
  row: Option<HookRow>,
  branch: Option<String>,
  one_time_url: Option<String>,
  hint: Option<String>,
) -> DeployHookView {
  match row {
    Some(row) => DeployHookView {
      service: row.service,
      configured: true,
      enabled: row.enabled,
      url_preview: Some(format!(
        "/deploy-hook/{}…",
        row.token_prefix
      )),
      url: one_time_url,
      secret: row.secret_name,
      branch,
      created_at: Some(to_time(row.created_at)),
      last_triggered_at: row.last_triggered_at.map(to_time),
      last_commit: row.last_commit,
      last_run_id: row.last_run_id,
      last_status: row.last_status,
      last_error: row.last_error,
      hint,
    },
    None => DeployHookView {
      service: service.to_string(),
      configured: false,
      enabled: false,
      url_preview: None,
      url: None,
      secret: None,
      branch,
      created_at: None,
      last_triggered_at: None,
      last_commit: None,
      last_run_id: None,
      last_status: None,
      last_error: None,
      hint,
    },
  }
}

/// `GET /api/services/{name}/deploy-hook`：只读查看部署钩子状态。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<DeployHookView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load(&s.db).await?;
  let row_svc = snap
    .world
    .services
    .get(&name)
    .ok_or_else(|| crate::api::service_not_found(&name))?;
  let branch = match &row_svc.spec.source {
    Source::Build(build) => {
      build.git.as_ref().map(|g| g.reference.clone())
    }
    _ => None,
  };
  let svc = name.clone();
  let hook = s.db.call(move |c| load_by_service(c, &svc)).await?;
  Ok(Json(to_view(&name, hook, branch, None, None)))
}

/// `PUT /api/services/{name}/deploy-hook`：开启、暂停、轮换或更新签名密钥。
pub async fn set(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(req): Json<DeployHookRequest>,
) -> ApiResult<DeployHookView> {
  auth.require(Perm::Apply)?;
  let snap = snapshot::load(&s.db).await?;
  let git = git_of(&snap, &name)?;
  let branch = git.reference.clone();
  let mut hint = if wharf_api_types::build::is_commit(&branch) {
    Some(
      "服务当前 ref 固定为 40 位 commit，分支 push 不会匹配该引用"
        .to_string(),
    )
  } else {
    None
  };
  let secret_update = match req.secret {
    None => None,
    Some(raw) => {
      let trimmed = raw.trim();
      if trimmed.is_empty() {
        Some(None)
      } else {
        crate::api::check_secret_name(trimmed)?;
        crate::secret_policy::reject_system_secret(
          trimmed,
          &format!("服务 {name} 的部署钩子"),
        )?;
        if crate::secret_policy::is_managed_secret(trimmed) {
          return Err(
            ApiError::invalid(format!(
              "密钥 {trimmed} 由 Wharf 内部管理，不能用作部署钩子签名密钥"
            ))
            .into(),
          );
        }
        if !snap.secrets.contains_key(trimmed) {
          return Err(
            ApiError::invalid(format!("密钥 {trimmed} 不存在"))
              .suggest(format!("wharf secret set {trimmed}"))
              .into(),
          );
        }
        Some(Some(trimmed.to_string()))
      }
    }
  };
  let base_url = crate::join::default_url_from(&s, &snap);
  let svc = name.clone();
  let (row, new_plain) = s
    .db
    .call(move |c| {
      if let Some(Some(sec)) = &secret_update {
        let restrictions = crate::secret_restrictions::load(c)?;
        if let Some(allowed) = restrictions.get(sec)
          && !allowed.contains(&svc)
        {
          let list = allowed
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("、");
          return Err(ApiError::invalid(format!(
            "服务 {svc} 的部署钩子不能引用密钥 {sec}，仅允许服务 {list} 引用"
          )));
        }
      }
      let existing = load_by_service(c, &svc)?;
      let issue_new = existing.is_none() || req.rotate;
      let enabled = req
        .enabled
        .unwrap_or_else(|| existing.as_ref().is_none_or(|r| r.enabled));
      let secret_name = match secret_update {
        Some(next) => next,
        None => existing.as_ref().and_then(|r| r.secret_name.clone()),
      };
      let plain = if issue_new {
        let raw = new_token();
        let tok = format!(
          "wdh_{}",
          raw.strip_prefix("wh_").unwrap_or(&raw)
        );
        let hash = hash_token(&tok);
        let prefix: String = tok.chars().take(8).collect();
        let now = now_ms();
        c.execute(
          "INSERT INTO deploy_hooks (service, token_hash, token_prefix, secret_name, enabled, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)
           ON CONFLICT (service) DO UPDATE SET
             token_hash = excluded.token_hash,
             token_prefix = excluded.token_prefix,
             secret_name = excluded.secret_name,
             enabled = excluded.enabled,
             created_at = excluded.created_at",
          params![svc, hash, prefix, secret_name, i64::from(enabled), now],
        )
        .map_err(sql_err)?;
        Some(tok)
      } else {
        c.execute(
          "UPDATE deploy_hooks SET secret_name = ?2, enabled = ?3 WHERE service = ?1",
          params![svc, secret_name, i64::from(enabled)],
        )
        .map_err(sql_err)?;
        None
      };
      let row = load_by_service(c, &svc)?;
      Ok((row, plain))
    })
    .await?;
  if row.as_ref().is_some_and(|r| !r.enabled) {
    clear_debounce(&name);
  }
  let one_time_url = new_plain.map(|tok| match &base_url {
    Some(base) => {
      format!("{}/deploy-hook/{tok}", base.trim_end_matches('/'))
    }
    None => {
      if hint.is_none() {
        hint = Some(
          "配置 WHARF_PUBLIC_URL 或绑定控制面域名后可自动生成完整地址"
            .to_string(),
        );
      }
      format!("/deploy-hook/{tok}")
    }
  });
  Ok(Json(to_view(&name, row, Some(branch), one_time_url, hint)))
}

/// `DELETE /api/services/{name}/deploy-hook`：删除部署钩子。
pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  let svc = name.clone();
  let removed = s
    .db
    .call(move |c| {
      c.execute("DELETE FROM deploy_hooks WHERE service = ?1", [&svc])
        .map_err(sql_err)
    })
    .await?;
  clear_debounce(&name);
  Ok(Json(json!({ "removed": removed > 0 })))
}

fn hmac_sha256_hex(secret: &str, body: &[u8]) -> String {
  let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
    .expect("HMAC 接受任意长度密钥");
  mac.update(body);
  hex::encode(mac.finalize().into_bytes())
}

fn verify_signature(
  headers: &HeaderMap,
  body: &[u8],
  secret: &str,
) -> bool {
  let mut saw_any = false;
  let expected_hex = hmac_sha256_hex(secret, body);
  if let Some(raw) = headers.get("x-hub-signature-256") {
    saw_any = true;
    let Ok(val) = raw.to_str() else {
      return false;
    };
    let Some(sig) = val
      .strip_prefix("sha256=")
      .or_else(|| val.strip_prefix("SHA256="))
    else {
      return false;
    };
    if !constant_time_eq(&sig.to_ascii_lowercase(), &expected_hex) {
      return false;
    }
  }
  if let Some(raw) = headers.get("x-gitea-signature") {
    saw_any = true;
    let Ok(val) = raw.to_str() else {
      return false;
    };
    if !constant_time_eq(
      &val.trim().to_ascii_lowercase(),
      &expected_hex,
    ) {
      return false;
    }
  }
  if let Some(raw) = headers.get("x-gitlab-token") {
    saw_any = true;
    let Ok(val) = raw.to_str() else {
      return false;
    };
    if !constant_time_eq(val, secret) {
      return false;
    }
  }
  saw_any
}

#[derive(Debug, PartialEq, Eq)]
enum PushDecision {
  Pong,
  Ignored(&'static str),
  Trigger,
}

fn ref_matches(pushed_ref: &str, configured_ref: &str) -> bool {
  pushed_ref == configured_ref
    || pushed_ref == format!("refs/heads/{configured_ref}")
    || pushed_ref == format!("refs/tags/{configured_ref}")
}

fn classify_push(
  headers: &HeaderMap,
  body: &[u8],
  configured_ref: &str,
) -> PushDecision {
  for name in ["x-github-event", "x-gitea-event"] {
    if let Some(ev) = headers.get(name).and_then(|v| v.to_str().ok())
    {
      let ev = ev.trim();
      if ev.eq_ignore_ascii_case("ping") {
        return PushDecision::Pong;
      }
      if !ev.eq_ignore_ascii_case("push") {
        return PushDecision::Ignored("非 push 事件");
      }
    }
  }
  if let Some(ev) =
    headers.get("x-gitlab-event").and_then(|v| v.to_str().ok())
  {
    let ev = ev.trim().to_ascii_lowercase();
    if ev != "push hook" && ev != "tag push hook" {
      return PushDecision::Ignored("非 push 事件");
    }
  }
  if body.iter().all(u8::is_ascii_whitespace) {
    return PushDecision::Trigger;
  }
  let Ok(payload) = serde_json::from_slice::<Value>(body) else {
    return PushDecision::Ignored("无法解析事件载荷");
  };
  if payload.get("deleted").and_then(Value::as_bool) == Some(true)
    || payload.get("after").and_then(Value::as_str) == Some(ZERO_SHA)
  {
    return PushDecision::Ignored("分支删除事件");
  }
  if let Some(pushed_ref) = payload.get("ref").and_then(Value::as_str)
    && !ref_matches(pushed_ref, configured_ref)
  {
    return PushDecision::Ignored("分支不匹配");
  }
  PushDecision::Trigger
}

/// `POST /deploy-hook/{token}`：公开 Git 推送触发地址，不泄露服务是否存在。
pub async fn trigger(
  State(s): State<Arc<AppState>>,
  Path(token): Path<String>,
  ConnectInfo(peer): ConnectInfo<SocketAddr>,
  headers: HeaderMap,
  body: Body,
) -> Result<Response, AppError> {
  let source = crate::login::client_key(peer.ip(), &headers);
  if HOOK_FAILS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .blocked(&source, INVALID_PER_MINUTE)
  {
    return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
  }
  let token_hash = hash_token(&token);
  let hash_for_db = token_hash.clone();
  let hook =
    s.db.call(move |c| load_by_hash(c, &hash_for_db)).await?;
  let Some(hook) = hook.filter(|h| h.enabled) else {
    let allowed = HOOK_FAILS
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .record(&source, INVALID_PER_MINUTE);
    return Ok(
      if allowed {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::TOO_MANY_REQUESTS
      }
      .into_response(),
    );
  };
  let snap = snapshot::load(&s.db).await?;
  let Ok(git) = git_of(&snap, &hook.service) else {
    let allowed = HOOK_FAILS
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .record(&source, INVALID_PER_MINUTE);
    return Ok(
      if allowed {
        StatusCode::NOT_FOUND
      } else {
        StatusCode::TOO_MANY_REQUESTS
      }
      .into_response(),
    );
  };
  let configured_ref = git.reference.clone();
  if !HOOK_HITS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .record(&token_hash, VALID_PER_MINUTE)
  {
    return Ok(StatusCode::TOO_MANY_REQUESTS.into_response());
  }
  let raw_body = match to_bytes(body, MAX_BODY).await {
    Ok(bytes) => bytes,
    Err(_) => {
      return Ok(StatusCode::PAYLOAD_TOO_LARGE.into_response());
    }
  };
  if let Some(secret_name) = &hook.secret_name {
    let Some(secret_val) = snap.secrets.get(secret_name) else {
      let _ = runner::record_outcome(
        &s,
        &hook.service,
        None,
        None,
        "error",
        Some(format!("签名密钥 {secret_name} 已不存在")),
      )
      .await;
      return Ok(
        (
          StatusCode::UNPROCESSABLE_ENTITY,
          Json(
            json!({ "ok": false, "error": "配置的签名密钥不存在" }),
          ),
        )
          .into_response(),
      );
    };
    if !verify_signature(&headers, &raw_body, secret_val) {
      let _ = HOOK_FAILS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(&source, INVALID_PER_MINUTE);
      return Ok(
        (
          StatusCode::UNAUTHORIZED,
          Json(
            json!({ "ok": false, "error": "Webhook 签名校验失败" }),
          ),
        )
          .into_response(),
      );
    }
  }
  match classify_push(&headers, &raw_body, &configured_ref) {
    PushDecision::Pong => {
      return Ok(
        (
          StatusCode::OK,
          Json(json!({ "ok": true, "action": "pong" })),
        )
          .into_response(),
      );
    }
    PushDecision::Ignored(reason) => {
      return Ok(
        (
          StatusCode::OK,
          Json(json!({
            "ok": true,
            "action": "ignored",
            "reason": reason
          })),
        )
          .into_response(),
      );
    }
    PushDecision::Trigger => {}
  }
  let service = hook.service;
  let generation = runner::bump_debounce(&service);
  let svc_mark = service.clone();
  let now = now_ms();
  s.db
    .call(move |c| {
      c.execute(
        "UPDATE deploy_hooks SET last_triggered_at = ?2, last_status = 'queued', last_error = NULL WHERE service = ?1",
        params![svc_mark, now],
      )
      .map_err(sql_err)?;
      Ok(())
    })
    .await?;
  let state = s.clone();
  tokio::spawn(async move {
    runner::run_debounced(
      state,
      service,
      generation,
      Duration::from_secs(DEBOUNCE_SECS),
    )
    .await;
  });
  Ok(
    (
      StatusCode::ACCEPTED,
      Json(json!({
        "ok": true,
        "action": "queued",
        "debounce_secs": DEBOUNCE_SECS
      })),
    )
      .into_response(),
  )
}
