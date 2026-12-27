//! 私有镜像仓库凭据管理（`/api/registries`）。
//!
//! - 凭据只保存规范化后的 `host`、`username` 和引用的 Wharf `secret_name`，不另存明文密码；
//! - 独立存表，不进 `ServiceSpec`，不触发 `wharf plan` 漂移；
//! - 运行时按需随 `PullPolicy.creds` 下发给支持 `registry_v1` 的 agent。

use std::{
  collections::{BTreeMap, HashMap},
  sync::Arc,
};

use axum::{
  Json,
  extract::{Path, State},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  agent::{OneTimeSecret, RegistryCred},
  build::normalize_registry_host,
  view::{Perm, RegistryCredRequest, RegistryCredView},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{now_ms, sql_err, to_time},
  snapshot,
  state::AppState,
};

pub const MIGRATION: &str = r#"
CREATE TABLE registry_creds (
  host TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  secret_name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
"#;

#[derive(Debug, Clone)]
pub(crate) struct RegistryCredRow {
  pub host: String,
  pub username: String,
  pub secret_name: String,
}

fn require_global(auth: &Auth) -> Result<(), ApiError> {
  if let Some(services) = &auth.services {
    return Err(crate::token_scope::forbidden(
      &auth.name,
      services,
      "；镜像仓库凭据管理需要全局令牌",
    ));
  }
  Ok(())
}

fn validate_username(raw: &str) -> Result<String, ApiError> {
  let user = raw.trim();
  if user.is_empty()
    || user.len() > 128
    || user
      .chars()
      .any(|c| c.is_control() || c.is_whitespace() || c == ':')
  {
    return Err(ApiError::invalid(
      "镜像仓库用户名不合法，不能为空、超过 128 字符或包含空白、控制字符、冒号",
    ));
  }
  Ok(user.to_string())
}

fn validate_secret(
  c: &Connection,
  raw: &str,
) -> Result<String, ApiError> {
  let name = raw.trim();
  crate::api::check_secret_name(name)?;
  if crate::secret_policy::is_managed_secret(name) {
    return Err(ApiError::invalid(format!(
      "密钥 {name} 由 Wharf 内部管理，不能用作镜像仓库凭据"
    )));
  }
  crate::secret_policy::reject_system_secret(name, "镜像仓库凭据")?;
  let exists: bool = c
    .query_row(
      "SELECT EXISTS(SELECT 1 FROM secrets WHERE name = ?1)",
      [name],
      |r| r.get(0),
    )
    .map_err(sql_err)?;
  if !exists {
    return Err(
      ApiError::invalid(format!("密钥 {name} 不存在"))
        .with_hint(
          "先用 wharf secret set 存入密码或访问令牌，再绑定给镜像仓库",
        )
        .suggest(format!("wharf secret set {name}")),
    );
  }
  let restrictions = crate::secret_restrictions::load(c)?;
  if restrictions.contains_key(name) {
    return Err(ApiError::invalid(format!(
      "密钥 {name} 已限制允许使用的服务范围，不能用作全局镜像仓库凭据"
    )));
  }
  Ok(name.to_string())
}

fn view_from(
  r: &rusqlite::Row<'_>,
) -> rusqlite::Result<RegistryCredView> {
  Ok(RegistryCredView {
    host: r.get(0)?,
    username: r.get(1)?,
    secret: r.get(2)?,
    secret_exists: r.get::<_, i64>(3)? != 0,
    created_at: to_time(r.get(4)?),
    updated_at: to_time(r.get(5)?),
  })
}

pub(crate) fn load_all(
  c: &Connection,
) -> Result<Vec<RegistryCredRow>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT host, username, secret_name FROM registry_creds ORDER BY host",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok(RegistryCredRow {
        host: r.get(0)?,
        username: r.get(1)?,
        secret_name: r.get(2)?,
      })
    })
    .map_err(sql_err)?;
  rows.collect::<Result<_, _>>().map_err(sql_err)
}

pub(crate) fn resolved_map(
  c: &Connection,
  secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, RegistryCred>, ApiError> {
  let restrictions = crate::secret_restrictions::load(c)?;
  resolved_map_with(c, secrets, &restrictions)
}

pub(crate) fn resolved_map_with(
  c: &Connection,
  secrets: &BTreeMap<String, String>,
  restrictions: &crate::secret_restrictions::Restrictions,
) -> Result<BTreeMap<String, RegistryCred>, ApiError> {
  let mut map = BTreeMap::new();
  for row in load_all(c)? {
    if crate::secret_policy::is_system_secret(&row.secret_name)
      || crate::secret_policy::is_managed_secret(&row.secret_name)
      || restrictions.contains_key(&row.secret_name)
    {
      continue;
    }
    if let Some(password) = secrets.get(&row.secret_name) {
      map.insert(
        row.host,
        RegistryCred {
          username: row.username,
          password: OneTimeSecret(password.clone()),
        },
      );
    }
  }
  Ok(map)
}

pub(crate) fn secret_refs(
  c: &Connection,
  secret: &str,
) -> Result<Vec<String>, ApiError> {
  let mut stmt = c
    .prepare(
      "SELECT host FROM registry_creds WHERE secret_name = ?1 ORDER BY host",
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
      "SELECT secret_name, host FROM registry_creds ORDER BY host",
    )
    .map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .map_err(sql_err)?;
  let mut map: HashMap<String, Vec<String>> = HashMap::new();
  for row in rows {
    let (secret, host) = row.map_err(sql_err)?;
    map.entry(secret).or_default().push(host);
  }
  Ok(map)
}

fn load_view(
  c: &Connection,
  host: &str,
) -> Result<Option<RegistryCredView>, ApiError> {
  c.query_row(
    "SELECT r.host, r.username, r.secret_name, EXISTS(SELECT 1 FROM secrets s WHERE s.name = r.secret_name), r.created_at, r.updated_at FROM registry_creds r WHERE r.host = ?1",
    [host],
    view_from,
  )
  .optional()
  .map_err(sql_err)
}

/// `GET /api/registries`：列出全部私有镜像仓库凭据。
pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<RegistryCredView>> {
  auth.require(Perm::Read)?;
  require_global(&auth)?;
  let rows = s
    .db
    .call(|c| {
      let mut stmt = c
        .prepare(
          "SELECT r.host, r.username, r.secret_name, EXISTS(SELECT 1 FROM secrets s WHERE s.name = r.secret_name), r.created_at, r.updated_at FROM registry_creds r ORDER BY r.host",
        )
        .map_err(sql_err)?;
      let rows = stmt.query_map([], view_from).map_err(sql_err)?;
      rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  Ok(Json(rows))
}

/// `GET /api/registries/{host}`：查看单个私有镜像仓库凭据。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
) -> ApiResult<RegistryCredView> {
  auth.require(Perm::Read)?;
  require_global(&auth)?;
  let host = normalize_registry_host(&host)?;
  let h = host.clone();
  let view = s
    .db
    .call(move |c| load_view(c, &h))
    .await?
    .ok_or_else(|| {
      ApiError::not_found(format!("镜像仓库 {host} 没有配置凭据"))
        .suggest(format!(
          "wharf ops registry set {host} --user <用户名> --secret <密钥>"
        ))
    })?;
  Ok(Json(view))
}

/// `PUT /api/registries/{host}`：创建或更新私有镜像仓库凭据。
pub async fn set(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
  Json(req): Json<RegistryCredRequest>,
) -> ApiResult<RegistryCredView> {
  auth.require(Perm::Admin)?;
  require_global(&auth)?;
  let host = normalize_registry_host(&host)?;
  let username = validate_username(&req.username)?;
  let secret_raw = req.secret;
  let now = now_ms();
  let h = host.clone();
  let view = s
    .db
    .call(move |c| {
      let secret_name = validate_secret(c, &secret_raw)?;
      c.execute(
        "INSERT INTO registry_creds (host, username, secret_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT(host) DO UPDATE SET
           username = excluded.username,
           secret_name = excluded.secret_name,
           updated_at = excluded.updated_at",
        params![h, username, secret_name, now],
      )
      .map_err(sql_err)?;
      load_view(c, &h)?
        .ok_or_else(|| ApiError::internal("写入镜像仓库凭据失败"))
    })
    .await?;
  snapshot::refresh_registry_creds(&s.db).await?;
  Ok(Json(view))
}

/// `DELETE /api/registries/{host}`：移除私有镜像仓库凭据。
pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(host): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  require_global(&auth)?;
  let host = normalize_registry_host(&host)?;
  let h = host.clone();
  let removed = s
    .db
    .call(move |c| {
      c.execute(
        "DELETE FROM registry_creds WHERE host = ?1",
        params![h],
      )
      .map_err(sql_err)
    })
    .await?;
  snapshot::refresh_registry_creds(&s.db).await?;
  Ok(Json(json!({ "host": host, "removed": removed > 0 })))
}

#[cfg(test)]
mod tests {
  use wharf_api_types::ErrorCode;

  use super::*;
  use crate::db;

  fn admin_auth() -> Auth {
    Auth {
      name: "admin".into(),
      perms: Perm::ALL.into_iter().collect(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: false,
    }
  }

  #[tokio::test]
  async fn registry_creds_crud_normalization_and_secret_policy() {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call_credentials(|c, key| {
        key.put_secret(c, "DOCKER_PAT", "pat_secret_9876", 1, false)?;
        key.put_secret(c, "RESTRICTED_PAT", "res_secret_1234", 1, false)?;
        c.execute(
          "INSERT INTO secret_allowed_services (secret, service) VALUES ('RESTRICTED_PAT', 'only-svc')",
          [],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    // 拒绝不存在的密钥、系统/托管密钥、服务受限密钥和非法用户名
    for (host, username, secret) in [
      ("ghcr.io", "bot", "MISSING_PAT"),
      ("ghcr.io", "bot", "WHARF_INTERNAL"),
      ("ghcr.io", "bot", "RESTRICTED_PAT"),
      ("ghcr.io", "bad:user", "DOCKER_PAT"),
    ] {
      let err = set(
        State(state.clone()),
        admin_auth(),
        Path(host.into()),
        Json(RegistryCredRequest {
          username: username.into(),
          secret: secret.into(),
        }),
      )
      .await
      .unwrap_err();
      assert_eq!(err.0.code, ErrorCode::InvalidInput);
    }

    // 规范化 Docker Hub 别名，视图不含明文密码
    let Json(created) = set(
      State(state.clone()),
      admin_auth(),
      Path("https://index.docker.io/v1/".into()),
      Json(RegistryCredRequest {
        username: "octocat".into(),
        secret: "DOCKER_PAT".into(),
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(created.host, "docker.io");
    assert_eq!(created.username, "octocat");
    assert_eq!(created.secret, "DOCKER_PAT");
    assert!(created.secret_exists);
    let view_json = serde_json::to_string(&created).unwrap();
    assert!(!view_json.contains("pat_secret_9876"));

    // 别名查询、列表、密钥引用与运行时解析
    let Json(shown) = show(
      State(state.clone()),
      admin_auth(),
      Path("registry-1.docker.io".into()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(shown.host, "docker.io");

    let Json(all) = list(State(state.clone()), admin_auth())
      .await
      .map_err(|e| e.0)
      .unwrap();
    assert_eq!(all.len(), 1);

    let refs = state
      .db
      .call(|c| secret_refs(c, "DOCKER_PAT"))
      .await
      .unwrap();
    assert_eq!(refs, ["docker.io"]);

    let resolved = state
      .db
      .call_credentials(|c, key| {
        let secrets = db::secrets(c, key)?;
        resolved_map(c, &secrets)
      })
      .await
      .unwrap();
    assert_eq!(resolved["docker.io"].username, "octocat");
    assert_eq!(resolved["docker.io"].password.0, "pat_secret_9876");

    // 大小写别名删除
    let Json(removed) = remove(
      State(state.clone()),
      admin_auth(),
      Path("DOCKER.IO".into()),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(removed["removed"], true);
    let Json(empty) = list(State(state.clone()), admin_auth())
      .await
      .map_err(|e| e.0)
      .unwrap();
    assert!(empty.is_empty());
  }
}
