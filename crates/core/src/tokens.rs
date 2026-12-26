//! 访问令牌的管理接口和设置校验。

use std::sync::Arc;

use axum::{
  Json,
  extract::{ConnectInfo, Path, State},
  http::HeaderMap,
};
use chrono::{DateTime, Utc};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode, validate_name,
  view::{
    CreatedToken, Issue, IssueLevel, IssueSubject, Perm,
    RotatedToken, TokenRotateRequest, TokenScope, TokenSettings,
    TokenView,
  },
};

use crate::{
  api::ApiResult,
  auth::{self, Auth},
  db::{Db, TokenRow, now_ms, sql_err, to_time},
  state::AppState,
};

const MAX_ROTATE_GRACE_SECS: u64 = 30 * 86_400;
const EXPIRING_WARN_MS: i64 = 72 * 3_600 * 1000;
const ACTIVE_WINDOW_MS: i64 = 14 * 86_400 * 1000;

pub(crate) fn split_list(value: Option<String>) -> Vec<String> {
  value
    .filter(|v| !v.is_empty())
    .map(|v| v.split(',').map(str::to_string).collect())
    .unwrap_or_default()
}

fn normalize(
  mut settings: TokenSettings,
  current: Option<i64>,
) -> Result<TokenSettings, ApiError> {
  if let Some(expires) = settings.expires_at {
    let ms = expires.timestamp_millis();
    // 编辑时允许保留已有的到期时间，包括已经过期的令牌。
    if Some(ms) != current && ms <= now_ms() {
      return Err(ApiError::invalid("有效期必须晚于现在"));
    }
  }
  settings.normalize()?;
  Ok(settings)
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<Vec<TokenView>> {
  auth.require(Perm::Admin)?;
  let now = now_ms();
  let rows = s.db.call(|c| {
    let mut stmt = c.prepare(
      "SELECT name, scope, expires_at, allowed_from, services, max_uses, used_count, prev_expires_at, created_at, last_used_at \
       FROM api_tokens ORDER BY name",
    ).map_err(sql_err)?;
    let rows = stmt.query_map([], |r| {
      Ok((TokenRow::read(r)?, r.get::<_, i64>(8)?, r.get::<_, Option<i64>>(9)?))
    }).map_err(sql_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
  }).await?;
  Ok(Json(
    rows
      .into_iter()
      .filter_map(|(row, created, used)| {
        Some(TokenView {
          name: row.name,
          perms: auth::decode_perms(&row.perms)?
            .into_iter()
            .collect(),
          expires_at: row.expires_at.map(to_time),
          allowed_from: split_list(row.allowed_from),
          services: split_list(row.services),
          created_at: to_time(created),
          last_used_at: used.map(to_time),
          max_uses: row.max_uses,
          used_count: row.used_count,
          prev_expires_at: row
            .prev_expires_at
            .filter(|t| *t > now)
            .map(to_time),
        })
      })
      .collect(),
  ))
}

/// 新建令牌：给权限点，或用旧档位作为预设。
#[derive(Deserialize)]
pub struct CreateToken {
  name: String,
  scope: Option<TokenScope>,
  perms: Option<Vec<Perm>>,
  expires_at: Option<DateTime<Utc>>,
  #[serde(default)]
  allowed_from: Vec<String>,
  #[serde(default)]
  services: Vec<String>,
  #[serde(default)]
  max_uses: Option<u32>,
}

pub(crate) async fn create_internal(
  s: &Arc<AppState>,
  actor: &str,
  source_ip: &str,
  name: String,
  settings: TokenSettings,
) -> Result<CreatedToken, ApiError> {
  validate_name("令牌", &name)?;
  let settings = normalize(settings, None)?;
  let token = auth::new_token();
  let (name_db, t, perms) =
    (name.clone(), token.clone(), settings.perms.clone());
  let stored = settings.clone();
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      auth::insert_token(&tx, &name_db, &perms, &t)?;
      save_settings(&tx, &name_db, &stored)?;
      tx.commit().map_err(sql_err)
    })
    .await?;
  crate::security_receipt::token_created(
    s,
    actor,
    source_ip,
    &name,
    &settings.perms,
  )
  .await;
  Ok(CreatedToken {
    name,
    token,
    perms: settings.perms,
    expires_at: settings.expires_at,
    allowed_from: settings.allowed_from,
    services: settings.services,
    max_uses: settings.max_uses,
  })
}

pub async fn create(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
  Json(req): Json<CreateToken>,
) -> ApiResult<CreatedToken> {
  auth.require(Perm::Admin)?;
  let perms = match (req.perms, req.scope) {
    (Some(p), None) => p,
    (None, Some(scope)) => Perm::of_scope(scope),
    _ => return Err(ApiError::invalid("perms 和 scope 要给且只给一个")
      .with_hint("perms 是权限点列表：summary、use、read、plan、apply、confirm、exec、host、admin")
      .into()),
  };
  let source = crate::login::client_key(peer.ip(), &headers);
  let created = create_internal(
    &s,
    &auth.name,
    &source,
    req.name,
    TokenSettings {
      perms,
      expires_at: req.expires_at,
      allowed_from: req.allowed_from,
      services: req.services,
      max_uses: req.max_uses,
    },
  )
  .await?;
  Ok(Json(created))
}

fn save_settings(
  c: &rusqlite::Connection,
  name: &str,
  settings: &TokenSettings,
) -> Result<(), ApiError> {
  c.execute(
    "UPDATE api_tokens SET scope = ?2, expires_at = ?3, allowed_from = ?4, services = ?5, max_uses = ?6 WHERE name = ?1",
    params![
      name,
      auth::encode_perms(&settings.perms),
      settings.expires_at.map(|v| v.timestamp_millis()),
      (!settings.allowed_from.is_empty()).then(|| settings.allowed_from.join(",")),
      (!settings.services.is_empty()).then(|| settings.services.join(",")),
      settings.max_uses.map(i64::from),
    ],
  ).map_err(sql_err)?;
  Ok(())
}

pub async fn set(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Json(settings): Json<TokenSettings>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  s.db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let (current, used_count): (Option<i64>, i64) = tx
        .query_row(
          "SELECT expires_at, used_count FROM api_tokens WHERE name = ?1",
          [&name],
          |r| Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::NotFound,
            format!("访问令牌 {name} 不存在"),
          )
          .with_hint("执行 wharf ops token list")
        })?;
      let clean = normalize(settings, current)?;
      let used = used_count.max(0) as u32;
      if let Some(max) = clean.max_uses
        && max <= used
      {
        return Err(
          ApiError::invalid(format!(
            "max_uses（{max}）必须大于已使用次数（{used}）"
          ))
          .with_hint(format!(
            "调高上限、清除上限，或执行 wharf ops token rotate {name} 重置计数"
          )),
        );
      }
      save_settings(&tx, &name, &clean)?;
      tx.commit().map_err(sql_err)
    })
    .await?;
  Ok(Json(json!({"ok": true})))
}

/// `POST /api/tokens/{name}/rotate`：轮换令牌，保留权限与限制，支持旧值过渡窗口。
pub async fn rotate(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
  headers: HeaderMap,
  Path(name): Path<String>,
  Json(req): Json<TokenRotateRequest>,
) -> ApiResult<RotatedToken> {
  auth.require(Perm::Admin)?;
  if req.clear_expiry && req.expires_at.is_some() {
    return Err(
      ApiError::invalid("expires_at 和 clear_expiry 不能同时指定")
        .into(),
    );
  }
  let grace_secs = req.grace_secs.unwrap_or(0);
  if grace_secs > MAX_ROTATE_GRACE_SECS {
    return Err(
      ApiError::invalid("旧令牌过渡窗口不能超过 30 天").into(),
    );
  }
  let now = now_ms();
  if let Some(exp) = req.expires_at
    && exp.timestamp_millis() <= now
  {
    return Err(ApiError::invalid("有效期必须晚于现在").into());
  }
  let new_plain = auth::new_token();
  let new_hash = auth::hash_token(&new_plain);
  let prev_expires_ms = (grace_secs > 0).then_some(
    now.saturating_add((grace_secs as i64).saturating_mul(1000)),
  );
  let name_db = name.clone();
  let clear_expiry = req.clear_expiry;
  let override_exp = req.expires_at.map(|t| t.timestamp_millis());
  let rotated = s
    .db
    .call(move |c| {
      let tx = c.transaction().map_err(sql_err)?;
      let (old_hash, row): (String, TokenRow) = tx
        .query_row(
          "SELECT hash, name, scope, expires_at, allowed_from, services, max_uses, used_count, prev_expires_at \
           FROM api_tokens WHERE name = ?1",
          [&name_db],
          |r| {
            Ok((
              r.get(0)?,
              TokenRow {
                name: r.get(1)?,
                perms: r.get(2)?,
                expires_at: r.get(3)?,
                allowed_from: r.get(4)?,
                services: r.get(5)?,
                max_uses: r
                  .get::<_, Option<i64>>(6)?
                  .map(|v| v.max(0) as u32),
                used_count: r
                  .get::<_, Option<i64>>(7)?
                  .unwrap_or(0)
                  .max(0) as u32,
                prev_expires_at: r.get(8)?,
              },
            ))
          },
        )
        .optional()
        .map_err(sql_err)?
        .ok_or_else(|| {
          ApiError::new(
            ErrorCode::NotFound,
            format!("访问令牌 {name_db} 不存在"),
          )
          .with_hint("执行 wharf ops token list")
        })?;
      let next_expires_ms = if clear_expiry {
        None
      } else {
        override_exp.or(row.expires_at)
      };
      let prev_hash = prev_expires_ms.map(|_| old_hash);
      tx.execute(
        "UPDATE api_tokens \
         SET hash = ?2, prev_hash = ?3, prev_expires_at = ?4, expires_at = ?5, used_count = 0 \
         WHERE name = ?1",
        params![
          name_db,
          new_hash,
          prev_hash,
          prev_expires_ms,
          next_expires_ms,
        ],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)?;
      let perms = auth::decode_perms(&row.perms)
        .ok_or_else(|| ApiError::internal("访问令牌权限格式不对"))?
        .into_iter()
        .collect();
      Ok(RotatedToken {
        name: row.name,
        perms,
        expires_at: next_expires_ms.map(to_time),
        allowed_from: split_list(row.allowed_from),
        services: split_list(row.services),
        max_uses: row.max_uses,
        prev_expires_at: prev_expires_ms.map(to_time),
        token: new_plain,
      })
    })
    .await?;
  let source = crate::login::source(peer.ip(), &headers);
  let summary = if grace_secs > 0 {
    format!("已轮换访问令牌 {name}（旧值宽限 {grace_secs} 秒）")
  } else {
    format!("已立即轮换访问令牌 {name}（旧值已作废）")
  };
  crate::security_receipt::send(&s, &auth.name, &source, summary)
    .await;
  Ok(Json(rotated))
}

/// 近期仍活跃（14 天内用过）且 72 小时内到期的令牌，在 `issues` 里提前提醒轮换。
pub(crate) async fn expiring_issues(
  db: &Db,
) -> Result<Vec<Issue>, ApiError> {
  expiring_issues_at(db, now_ms()).await
}

async fn expiring_issues_at(
  db: &Db,
  now: i64,
) -> Result<Vec<Issue>, ApiError> {
  let active_since = now - ACTIVE_WINDOW_MS;
  let warn_until = now + EXPIRING_WARN_MS;
  let rows = db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT name, expires_at FROM api_tokens \
           WHERE expires_at IS NOT NULL AND expires_at > ?1 AND expires_at <= ?2 \
             AND last_used_at IS NOT NULL AND last_used_at >= ?3 \
           ORDER BY expires_at ASC, name ASC",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map(params![now, warn_until, active_since], |r| {
          Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(sql_err)?;
      rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    })
    .await?;
  Ok(
    rows
      .into_iter()
      .map(|(name, expires_at)| {
        let left_hours =
          ((expires_at - now).max(0) as u64).div_ceil(3_600_000);
        let left_text = if left_hours >= 24 {
          format!("{} 天内", left_hours.div_ceil(24))
        } else {
          format!("{} 小时内", left_hours.max(1))
        };
        Issue {
          code: "token_expiring".into(),
          level: IssueLevel::Warn,
          subject: Some(IssueSubject {
            kind: "token".into(),
            name: name.clone(),
          }),
          title: format!("活跃访问令牌 {name} 将在 {left_text}过期"),
          hint: Some(format!(
            "平滑轮换：wharf ops token rotate {name} --grace 24h"
          )),
          ack: None,
          alert: None,
        }
      })
      .collect(),
  )
}

pub async fn remove(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Admin)?;
  let removed = s
    .db
    .call(move |c| {
      c.execute(
        "DELETE FROM api_tokens WHERE name = ?1",
        params![name],
      )
      .map_err(sql_err)
    })
    .await?;
  Ok(Json(json!({"removed": removed > 0})))
}

pub async fn whoami(auth: Auth) -> ApiResult<Value> {
  let mut value = json!({
    "name": auth.name,
    "human": auth.human,
    "perms": auth.perms.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
    "build": wharf_api_types::BUILD,
    "version": env!("CARGO_PKG_VERSION"),
    "exec_v2": true,
  });
  if !auth.human {
    value["expires_at"] = json!(auth.expires_at);
    value["allowed_from"] = json!(auth.allowed_from);
    value["services"] = json!(auth.services.unwrap_or_default());
  }
  Ok(Json(value))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn creating_high_privilege_token_has_receipt() {
    use crate::{
      rules::tests::{
        TEST_LOCK, notice_titles, reset_memory, test_state,
      },
      security_receipt::tests::auth,
    };

    let _lock = TEST_LOCK.lock().await;
    reset_memory();
    let state = test_state();
    for (name, perm) in
      [("host-access", Perm::Host), ("admin-access", Perm::Admin)]
    {
      let result = create(
        State(state.clone()),
        auth(false),
        ConnectInfo("203.0.113.8:1234".parse().unwrap()),
        HeaderMap::new(),
        Json(CreateToken {
          name: name.into(),
          scope: None,
          perms: Some(vec![perm]),
          expires_at: None,
          allowed_from: vec![],
          services: vec![],
          max_uses: None,
        }),
      )
      .await;
      assert!(result.is_ok());
    }
    assert_eq!(
      notice_titles(&state, "security_receipt").await,
      ["新建高权限令牌 host-access", "新建高权限令牌 admin-access"]
    );
  }

  #[test]
  fn normalizes_settings_and_rejects_invalid_range() {
    let mut settings = TokenSettings {
      perms: vec![Perm::Apply],
      expires_at: None,
      allowed_from: vec![
        " 203.0.113.7 ".into(),
        "203.0.113.7/32".into(),
        "fd7a:115c:a1e0::1/48".into(),
      ],
      services: vec!["new-service".into(), "new-service".into()],
      max_uses: None,
    };
    let clean = normalize(settings.clone(), None).unwrap();
    assert_eq!(clean.perms, [Perm::Read, Perm::Apply]);
    assert_eq!(
      clean.allowed_from,
      ["203.0.113.7/32", "fd7a:115c:a1e0::/48"]
    );
    assert_eq!(clean.services, ["new-service"]);
    settings.allowed_from = vec!["203.0.113.7/33".into()];
    let error = normalize(settings, None).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    assert!(error.hint.is_some());

    // 仅 summary 不得自动追加 read；max_uses=0 必须被拒绝。
    let summary_only = normalize(
      TokenSettings {
        perms: vec![Perm::Summary],
        expires_at: None,
        allowed_from: vec![],
        services: vec![],
        max_uses: Some(3),
      },
      None,
    )
    .unwrap();
    assert_eq!(summary_only.perms, [Perm::Summary]);
    assert_eq!(summary_only.max_uses, Some(3));
    assert!(
      normalize(
        TokenSettings {
          perms: vec![Perm::Read],
          expires_at: None,
          allowed_from: vec![],
          services: vec![],
          max_uses: Some(0),
        },
        None,
      )
      .is_err()
    );
  }

  #[tokio::test]
  async fn rotate_token_grace_window_cleanup_and_expiring_issues() {
    use axum::{
      body::Body,
      http::{Request, StatusCode, header},
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    use crate::{
      rules::tests::{TEST_LOCK, reset_memory, test_state},
      security_receipt::tests::auth,
    };

    let _lock = TEST_LOCK.lock().await;
    reset_memory();
    let state = test_state();
    let now = now_ms();
    let exp_soon = to_time(now + 24 * 3_600 * 1000);
    let created = create_internal(
      &state,
      "admin",
      "127.0.0.1",
      "ci-bot".into(),
      TokenSettings {
        perms: vec![Perm::Read],
        expires_at: Some(exp_soon),
        allowed_from: vec![],
        services: vec![],
        max_uses: Some(5),
      },
    )
    .await
    .unwrap();
    // 另建一个从未使用的临期令牌，确认不触发活跃临期告警。
    let _dormant = create_internal(
      &state,
      "admin",
      "127.0.0.1",
      "dormant-bot".into(),
      TokenSettings {
        perms: vec![Perm::Read],
        expires_at: Some(exp_soon),
        allowed_from: vec![],
        services: vec![],
        max_uses: None,
      },
    )
    .await
    .unwrap();

    let app = crate::api::router(state.clone());
    let call_whoami = |tok: &str| {
      app.clone().oneshot(
        Request::get("/api/whoami")
          .header(header::AUTHORIZATION, format!("Bearer {tok}"))
          .extension(ConnectInfo(
            "127.0.0.20:1234".parse::<SocketAddr>().unwrap(),
          ))
          .body(Body::empty())
          .unwrap(),
      )
    };
    // 使用一次 ci-bot，触发 last_used_at 与 used_count=1。
    assert_eq!(
      call_whoami(&created.token).await.unwrap().status(),
      StatusCode::OK
    );

    // 活跃临期告警只包含 ci-bot，不含沉睡的 dormant-bot。
    let issues = expiring_issues_at(&state.db, now).await.unwrap();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].code, "token_expiring");
    assert_eq!(
      issues[0].subject.as_ref().map(|s| s.name.as_str()),
      Some("ci-bot")
    );

    // 带 1 小时过渡窗口轮换，保留配置且重置 used_count。
    let Json(rotated) = rotate(
      State(state.clone()),
      auth(false),
      ConnectInfo("127.0.0.1:1234".parse().unwrap()),
      HeaderMap::new(),
      Path("ci-bot".into()),
      Json(TokenRotateRequest {
        grace_secs: Some(3600),
        expires_at: None,
        clear_expiry: false,
      }),
    )
    .await
    .unwrap();
    assert_ne!(rotated.token, created.token);
    assert!(rotated.prev_expires_at.is_some());
    assert_eq!(rotated.max_uses, Some(5));
    // 过渡期内新旧令牌都有效。
    assert_eq!(
      call_whoami(&created.token).await.unwrap().status(),
      StatusCode::OK
    );
    assert_eq!(
      call_whoami(&rotated.token).await.unwrap().status(),
      StatusCode::OK
    );

    // 模拟过渡期结束：旧值失效并被清理，新值仍有效。
    let expired_at = now - 1000;
    state
      .db
      .call(move |c| {
        c.execute(
          "UPDATE api_tokens SET prev_expires_at = ?1 WHERE name = 'ci-bot'",
          [expired_at],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();
    assert_eq!(
      call_whoami(&created.token).await.unwrap().status(),
      StatusCode::UNAUTHORIZED
    );
    assert_eq!(
      call_whoami(&rotated.token).await.unwrap().status(),
      StatusCode::OK
    );
    let cleaned = state
      .db
      .call(|c| crate::db::cleanup_expired_token_prevs(c, now_ms()))
      .await
      .unwrap();
    assert_eq!(cleaned, 1);
  }

  #[tokio::test]
  async fn max_uses_atomic_exhaustion_auto_destroys_and_respects_freeze()
   {
    use axum::{
      body::Body,
      http::{Request, StatusCode, header},
    };
    use std::net::SocketAddr;
    use tower::ServiceExt;

    use crate::rules::tests::{TEST_LOCK, reset_memory, test_state};

    let _lock = TEST_LOCK.lock().await;
    reset_memory();
    let state = test_state();
    let created = create_internal(
      &state,
      "admin",
      "127.0.0.1",
      "once-two".into(),
      TokenSettings {
        perms: vec![Perm::Read],
        expires_at: None,
        allowed_from: vec!["127.0.0.20/32".into()],
        services: vec![],
        max_uses: Some(2),
      },
    )
    .await
    .unwrap();

    let app = crate::api::router(state.clone());
    let req_from = |ip: &str| {
      app.clone().oneshot(
        Request::get("/api/whoami")
          .header(
            header::AUTHORIZATION,
            format!("Bearer {}", created.token),
          )
          .extension(ConnectInfo(
            format!("{ip}:1234").parse::<SocketAddr>().unwrap(),
          ))
          .body(Body::empty())
          .unwrap(),
      )
    };

    // 来源 IP 不允许的请求返回 403，且不得消耗使用次数。
    assert_eq!(
      req_from("127.0.0.21").await.unwrap().status(),
      StatusCode::FORBIDDEN
    );
    // 合法来源第 1 次通过（used_count 0 -> 1）。
    assert_eq!(
      req_from("127.0.0.20").await.unwrap().status(),
      StatusCode::OK
    );

    // 控制面搬迁冻结期间拒绝放行限次令牌（防绕过扣减）。
    state.core_move.set_frozen_for_test(true);
    let frozen_res = req_from("127.0.0.20").await.unwrap();
    assert_eq!(frozen_res.status(), StatusCode::CONFLICT);
    state.core_move.set_frozen_for_test(false);

    // 第 2 次通过（最后 1 次额度）并立即自动销毁。
    assert_eq!(
      req_from("127.0.0.20").await.unwrap().status(),
      StatusCode::OK
    );
    // 第 3 次被 401 拒绝，且库里令牌行已被自动删除。
    assert_eq!(
      req_from("127.0.0.20").await.unwrap().status(),
      StatusCode::UNAUTHORIZED
    );
    let remaining: i64 = state
      .db
      .call(|c| {
        c.query_row(
          "SELECT COUNT(*) FROM api_tokens WHERE name = 'once-two'",
          [],
          |r| r.get(0),
        )
        .map_err(sql_err)
      })
      .await
      .unwrap();
    assert_eq!(remaining, 0);
  }
}
