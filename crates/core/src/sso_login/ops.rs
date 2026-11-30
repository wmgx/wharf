//! 代登录运维：单域名缓存失效刷新、定期只读巡检与全量批量测试。

use std::{collections::BTreeSet, sync::Arc};

use axum::{
  Json,
  extract::{Path, State},
};
use wharf_api_types::{
  ApiError,
  spec::{SsoMode, route_url},
  view::{Perm, SsoRefreshResult, SsoTestAllItem, SsoTestAllResult},
};

use crate::{
  api::ApiResult,
  auth::Auth,
  db::{self, now_ms, sql_err},
  snapshot::{self, Snapshot},
  state::AppState,
  world::World,
};

/// 找出当前活跃（未停用、未过期、指向服务未停止）的代登录域名集合。
pub(crate) fn active_login_hosts(
  world: &World,
  now_millis: i64,
) -> BTreeSet<String> {
  world
    .routes
    .iter()
    .filter(|(_, route)| {
      let spec = &route.spec;
      spec.sso.as_ref().is_some_and(|s| s.mode == SsoMode::Login)
        && !spec.disabled
        && spec.expires_at.is_none_or(|exp| exp > now_millis)
        && world
          .services
          .get(&spec.service)
          .is_some_and(|svc| !svc.spec.stopped)
    })
    .map(|(host, _)| host.clone())
    .collect()
}

/// 筛出当前到期需要自动巡检的代登录域名。
pub(crate) fn due_check_routes(
  snap: &Snapshot,
  now_millis: i64,
) -> Vec<String> {
  let active = active_login_hosts(&snap.world, now_millis);
  active
    .into_iter()
    .filter(|host| {
      let Some(hours) = snap
        .world
        .routes
        .get(host)
        .and_then(|r| r.spec.sso.as_ref())
        .and_then(|s| s.login.as_ref())
        .and_then(|l| l.check_every_hours)
      else {
        return false;
      };
      let interval_ms = i64::from(hours) * 3_600_000;
      snap.sso_login.get(host).is_none_or(|st| {
        now_millis.saturating_sub(st.at) >= interval_ms
      })
    })
    .collect()
}

/// 后台定期巡检代登录；仅在短写库/清告警时申请写门控，绝不跨慢 RPC 持有。
pub(crate) async fn periodic_check(
  state: &Arc<AppState>,
) -> Result<(), ApiError> {
  if state.core_move.frozen() {
    return Ok(());
  }
  let snap = snapshot::load(&state.db).await?;
  let now = now_ms();
  let active = active_login_hosts(&snap.world, now);
  let due = due_check_routes(&snap, now);
  let stale_alert = crate::rules::firing_subjects("sso_login_failed")
    .into_iter()
    .any(|(h, _)| !active.contains(&h));
  if stale_alert {
    let Some(_write) =
      state.core_move.background_write("清理过期代登录告警")
    else {
      return Ok(());
    };
    crate::rules::retain_subjects(state, "sso_login_failed", &active)
      .await;
  }
  for host in due {
    if state.core_move.frozen() {
      break;
    }
    if let Err(e) = super::run_with_deps(state, &host, false).await {
      tracing::debug!("定期巡检代登录 {host} 失败：{}", e.message);
    }
  }
  Ok(())
}

/// `POST /api/routes/{hostname}/sso/refresh`：使指定域名的代登录缓存标记失效，下次访问立即重跑代登录。
pub async fn refresh_host(
  State(state): State<Arc<AppState>>,
  auth: Auth,
  Path(hostname): Path<String>,
) -> ApiResult<SsoRefreshResult> {
  auth.require(Perm::Admin)?;
  let host = wharf_api_types::normalize_host(&hostname);
  let snap = snapshot::load(&state.db).await?;
  if auth.services.is_some() {
    crate::token_scope::require_route_by_host(
      &auth,
      &snap.world,
      &host,
    )?;
  }
  let route = snap.world.routes.get(&host).ok_or_else(|| {
    ApiError::not_found(format!("域名 {host} 不存在"))
  })?;
  let sso = route
    .spec
    .sso
    .as_ref()
    .filter(|s| s.mode == SsoMode::Login)
    .ok_or_else(|| {
      ApiError::invalid(format!("域名 {host} 没有配置代登录"))
    })?;
  let now = now_ms();
  let host_db = host.clone();
  let actor = auth.name.clone();
  state
    .db
    .call(move |c| {
      let tx = c.unchecked_transaction().map_err(sql_err)?;
      db::set_setting(
        &tx,
        &format!("sso.refresh.{host_db}"),
        Some(&now.to_string()),
      )?;
      crate::gate::revocations::record_all(&tx)?;
      tx.execute(
        "INSERT INTO audit_log (at,kind,actor,method,path,status,detail) VALUES (?1,'api',?2,'sso_refresh',?3,200,'已标记重新代登录')",
        rusqlite::params![now, actor, host_db],
      )
      .map_err(sql_err)?;
      tx.commit().map_err(sql_err)
    })
    .await?;
  let gw = snap
    .world
    .route_gateway(&route.spec)
    .and_then(|name| snap.world.gateways.get(name))
    .map(|g| &g.spec);
  let login_url = format!("{}/_wharf/login", route_url(&host, gw));
  Ok(Json(SsoRefreshResult {
    hostname: host,
    refreshed_at: now,
    public: sso.public,
    login_url,
  }))
}

/// `POST /api/sso/test-all`：批量测试全部启用代登录的域名（跳过已停用或已停服务的域名）。
pub async fn test_all(
  State(state): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<SsoTestAllResult> {
  auth.require(Perm::Admin)?;
  let snap = snapshot::load(&state.db).await?;
  let now = now_ms();
  let mut targets: Vec<(String, Option<String>)> = Vec::new();
  for (host, route) in &snap.world.routes {
    if route
      .spec
      .sso
      .as_ref()
      .is_none_or(|s| s.mode != SsoMode::Login)
    {
      continue;
    }
    if let Some(allowed) = &auth.services
      && !crate::token_scope::route_spec_in_scope(
        allowed,
        &route.spec,
      )
    {
      continue;
    }
    let skip_reason = if route.spec.disabled {
      Some("域名已停用".into())
    } else if route.spec.expires_at.is_some_and(|exp| exp <= now) {
      Some("域名已过期".into())
    } else if snap
      .world
      .services
      .get(&route.spec.service)
      .is_some_and(|svc| svc.spec.stopped)
    {
      Some("服务已停止".into())
    } else {
      None
    };
    targets.push((host.clone(), skip_reason));
  }
  let mut results = Vec::with_capacity(targets.len());
  let mut ok_count = 0;
  let mut failed_count = 0;
  let mut skipped_count = 0;
  for (host, skip_reason) in targets {
    if let Some(reason) = skip_reason {
      skipped_count += 1;
      results.push(SsoTestAllItem {
        hostname: host,
        ok: true,
        skipped: true,
        skip_reason: Some(reason),
        error: None,
        result: None,
      });
      continue;
    }
    match super::test_live_route(&state, &host, true).await {
      Ok(res) => {
        if res.ok {
          ok_count += 1;
          results.push(SsoTestAllItem {
            hostname: host,
            ok: true,
            skipped: false,
            skip_reason: None,
            error: None,
            result: Some(res),
          });
        } else {
          failed_count += 1;
          let err = res
            .steps
            .iter()
            .chain(res.check.iter())
            .find_map(|s| s.error.clone());
          results.push(SsoTestAllItem {
            hostname: host,
            ok: false,
            skipped: false,
            skip_reason: None,
            error: err,
            result: Some(res),
          });
        }
      }
      Err(err) => {
        failed_count += 1;
        results.push(SsoTestAllItem {
          hostname: host,
          ok: false,
          skipped: false,
          skip_reason: None,
          error: Some(err.message),
          result: None,
        });
      }
    }
  }
  let active = active_login_hosts(&snap.world, now);
  crate::rules::retain_subjects(&state, "sso_login_failed", &active)
    .await;
  Ok(Json(SsoTestAllResult {
    total: results.len(),
    ok: ok_count,
    failed: failed_count,
    skipped: skipped_count,
    results,
  }))
}

#[cfg(test)]
mod tests {
  use super::*;
  use axum::http::{HeaderMap, header};
  use serde_json::json;

  fn admin_auth() -> Auth {
    Auth {
      name: "admin".into(),
      perms: [Perm::Read, Perm::Admin].into_iter().collect(),
      expires_at: None,
      allowed_from: vec![],
      human: true,
      services: None,
    }
  }

  #[tokio::test]
  async fn sso_draft_test_validates_and_does_not_overwrite_live_state()
   {
    let state = crate::rules::tests::test_state();
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: json!({"server":"s1","source":{"image":"nginx:latest"}}),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "gateway".into(),
            name: "edge".into(),
            spec: json!({"kind":"caddy","server":"s1","default":true}),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "route".into(),
            name: "app.example.test".into(),
            spec: json!({"hostname":"app.example.test","service":"app"}),
            meta: json!({}),
          },
        )?;
        db::set_setting(
          c,
          "sso.login.app.example.test",
          Some(r#"{"at":123456,"ok":true,"error":null}"#),
        )
      })
      .await
      .unwrap();
    // 非法草稿（steps 和 script 同时为空）应被拒绝且不污染已有 sso.login.<host> 状态
    let bad_body = axum::body::Bytes::from_static(
      br#"{"login":{"steps":[],"write":[],"ttl_hours":24}}"#,
    );
    let res = super::super::test(
      State(state.clone()),
      admin_auth(),
      Path("app.example.test".into()),
      bad_body,
    )
    .await;
    assert!(res.is_err());
    let snap = snapshot::load(&state.db).await.unwrap();
    assert_eq!(snap.sso_login["app.example.test"].at, 123456);
    assert!(snap.sso_login["app.example.test"].ok);
    assert!(snap.world.routes["app.example.test"].spec.sso.is_none());
  }

  #[tokio::test]
  async fn sso_refresh_marks_host_and_gate_refresh_clears_wharf_sso_cookie()
   {
    let _lock = crate::rules::tests::TEST_LOCK.lock().await;
    let state = crate::rules::tests::test_state();
    let pw = crate::login::hash_password("AdminPass123!").unwrap();
    let raw_cookie = "sso-refresh-sess";
    let sess_hash = crate::auth::hash_token(raw_cookie);
    let now = now_ms();
    let now_secs = now / 1000;
    state
      .db
      .call(move |c| {
        crate::login::set_admin(c, "admin", &pw)?;
        c.execute(
          "INSERT INTO sessions (hash, created_at, expires_at, source, last_seen_at) VALUES (?1, ?2, ?3, 'test', ?2)",
          rusqlite::params![sess_hash, now, now + 86_400_000],
        )
        .map_err(sql_err)?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "gateway".into(),
            name: "edge".into(),
            spec: json!({"kind":"caddy","server":"s1","default":true}),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "route".into(),
            name: "app.example.test".into(),
            spec: json!({
              "hostname":"app.example.test",
              "upstream":"127.0.0.1:8080",
              "sso":{"mode":"login","login":{"steps":[{"path":"/login"}],"write":[{"cookies":"all"}]}}
            }),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "route".into(),
            name: "other.example.test".into(),
            spec: json!({
              "hostname":"other.example.test",
              "upstream":"127.0.0.1:8081",
              "sso":{"mode":"gate"}
            }),
            meta: json!({}),
          },
        )
      })
      .await
      .unwrap();
    snapshot::sync_runtime(&state.db).await.unwrap();

    // 先生成旧 rt（iat 设为 100 秒前）
    let rt_secret = state
      .db
      .call_credentials(|c, key| {
        crate::gate::seed(c, key, "gate.rt_key")
      })
      .await
      .unwrap();
    let old_rt_app = crate::gate::rt_sign(
      &rt_secret,
      &crate::auth::hash_token(raw_cookie),
      "app.example.test",
      now_secs + 3600,
    );
    let old_rt_other = crate::gate::rt_sign(
      &rt_secret,
      &crate::auth::hash_token(raw_cookie),
      "other.example.test",
      now_secs + 3600,
    );

    let Json(refreshed) = refresh_host(
      State(state.clone()),
      admin_auth(),
      Path("app.example.test".into()),
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(refreshed.hostname, "app.example.test");
    assert_eq!(
      refreshed.login_url,
      "https://app.example.test/_wharf/login"
    );

    // 对 app.example.test 发起 HTML /gate/refresh -> 返回 302 到 /_wharf/login 并清 wharf_sso
    let peer: std::net::SocketAddr =
      "127.0.0.1:12345".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
      "x-forwarded-host",
      "app.example.test".parse().unwrap(),
    );
    headers.insert("x-forwarded-proto", "https".parse().unwrap());
    headers.insert("x-forwarded-method", "GET".parse().unwrap());
    headers.insert("x-forwarded-uri", "/dashboard".parse().unwrap());
    headers.insert(header::ACCEPT, "text/html".parse().unwrap());
    headers.insert(
      header::COOKIE,
      format!("wharf_gate_rt={old_rt_app}").parse().unwrap(),
    );
    let res = crate::gate::refresh(
      State(state.clone()),
      axum::extract::ConnectInfo(peer),
      headers,
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(res.status(), 302);
    assert_eq!(
      res.headers()[header::LOCATION].to_str().unwrap(),
      "/_wharf/login?rd=%2Fdashboard"
    );
    let set_cookies: Vec<String> = res
      .headers()
      .get_all(header::SET_COOKIE)
      .iter()
      .map(|v| v.to_str().unwrap().to_string())
      .collect();
    assert!(set_cookies.iter().any(|c| c.starts_with("wharf_sso=;")));
    assert!(
      set_cookies.iter().any(|c| c.starts_with("wharf_native=;"))
    );
    // 提取重签后的新 wharf_gate_rt，再次调用 /gate/refresh 应返回 200（不循环）
    let new_rt = set_cookies
      .iter()
      .find_map(|c| {
        c.strip_prefix("wharf_gate_rt=")
          .and_then(|rest| rest.split(';').next())
          .map(str::to_string)
      })
      .unwrap();
    let mut headers2 = HeaderMap::new();
    headers2.insert(
      "x-forwarded-host",
      "app.example.test".parse().unwrap(),
    );
    headers2.insert("x-forwarded-proto", "https".parse().unwrap());
    headers2.insert("x-forwarded-method", "GET".parse().unwrap());
    headers2.insert("x-forwarded-uri", "/dashboard".parse().unwrap());
    headers2.insert(header::ACCEPT, "text/html".parse().unwrap());
    headers2.insert(
      header::COOKIE,
      format!("wharf_gate_rt={new_rt}").parse().unwrap(),
    );
    let res2 = crate::gate::refresh(
      State(state.clone()),
      axum::extract::ConnectInfo(peer),
      headers2,
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(res2.status(), 200);

    // 其他域名 other.example.test 不受影响，直接无感 200 续签
    let mut other_headers = HeaderMap::new();
    other_headers.insert(
      "x-forwarded-host",
      "other.example.test".parse().unwrap(),
    );
    other_headers
      .insert("x-forwarded-proto", "https".parse().unwrap());
    other_headers
      .insert("x-forwarded-method", "GET".parse().unwrap());
    other_headers.insert("x-forwarded-uri", "/".parse().unwrap());
    other_headers
      .insert(header::ACCEPT, "text/html".parse().unwrap());
    other_headers.insert(
      header::COOKIE,
      format!("wharf_gate_rt={old_rt_other}").parse().unwrap(),
    );
    let other_res = crate::gate::refresh(
      State(state),
      axum::extract::ConnectInfo(peer),
      other_headers,
    )
    .await
    .ok()
    .unwrap();
    assert_eq!(other_res.status(), 200);
  }

  #[tokio::test]
  async fn sso_periodic_check_selection_skips_stopped_and_fires_alert()
   {
    let _guard = crate::rules::tests::TEST_LOCK.lock().await;
    crate::rules::tests::reset_memory();
    let state = crate::rules::tests::test_state();
    let now = now_ms();
    state
      .db
      .call(move |c| {
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "running".into(),
            spec: json!({"server":"s1","source":{"image":"nginx:latest"}}),
            meta: json!({}),
          },
        )?;
        db::apply_write(
          c,
          &db::Write::Upsert {
            kind: "service".into(),
            name: "stopped".into(),
            spec: json!({"server":"s1","source":{"image":"nginx:latest"},"stopped":true}),
            meta: json!({}),
          },
        )?;
        for (host, svc, hours) in [
          ("due.example.test", "running", Some(6)),
          ("fresh.example.test", "running", Some(6)),
          ("stopped.example.test", "stopped", Some(1)),
          ("manual.example.test", "running", None),
        ] {
          let mut login = json!({"steps":[{"path":"/login"}],"write":[{"cookies":"all"}]});
          if let Some(h) = hours {
            login["check_every_hours"] = json!(h);
          }
          db::apply_write(
            c,
            &db::Write::Upsert {
              kind: "route".into(),
              name: host.into(),
              spec: json!({"hostname":host,"service":svc,"sso":{"mode":"login","login":login}}),
              meta: json!({}),
            },
          )?;
        }
        // fresh.example.test 刚检查过 1 小时前，不应到期
        db::set_setting(
          c,
          "sso.login.fresh.example.test",
          Some(&json!({"at": now - 3_600_000, "ok": true, "error": null}).to_string()),
        )
      })
      .await
      .unwrap();
    let snap = snapshot::load(&state.db).await.unwrap();
    let due = due_check_routes(&snap, now);
    assert_eq!(due, vec!["due.example.test".to_string()]);

    // 记录失败触发 sso_login_failed 告警，随后恢复自动清警
    super::super::record(
      &state,
      "due.example.test",
      false,
      Some("第 1 步：401".into()),
    )
    .await
    .unwrap();
    assert!(
      crate::rules::firing_since(
        "sso_login_failed",
        "due.example.test"
      )
      .is_some()
    );
    super::super::record(&state, "due.example.test", true, None)
      .await
      .unwrap();
    assert!(
      crate::rules::firing_since(
        "sso_login_failed",
        "due.example.test"
      )
      .is_none()
    );
  }
}
