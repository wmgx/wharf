//! `GET /api/summary`：极低权限纯聚合摘要接口（`Perm::Summary`）。
//! 只返回计数与百分比，绝不暴露服务器名、服务名、域名、IP 或任何配置详情。

use std::sync::Arc;

use axum::{Json, extract::State};
use chrono::Utc;
use wharf_api_types::{
  ApiError, ErrorCode,
  view::{Actual, IssueLevel, Perm, SummaryView, Tone},
};

use crate::{api::ApiResult, auth::Auth, state::AppState};

pub async fn get(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<SummaryView> {
  auth.require(Perm::Summary)?;
  if auth.services.is_some() {
    return Err(
      ApiError::new(
        ErrorCode::Forbidden,
        "限定服务范围的令牌不能访问全局聚合摘要",
      )
      .into(),
    );
  }
  let st = crate::views::status(&s, None).await?;
  let servers_total = st.servers.len();
  let servers_online =
    st.servers.iter().filter(|sv| sv.online).count();
  let servers_offline = servers_total.saturating_sub(servers_online);
  let services_total = st.services.len();
  let services_running = st
    .services
    .iter()
    .filter(|sv| {
      sv.status
        .as_ref()
        .is_some_and(|s| s.actual == Actual::Running)
    })
    .count();
  let services_stopped = st
    .services
    .iter()
    .filter(|sv| {
      sv.spec.stopped
        || sv
          .status
          .as_ref()
          .is_some_and(|s| s.actual == Actual::Stopped)
    })
    .count();
  let services_unhealthy = st
    .services
    .iter()
    .filter(|sv| {
      sv.status
        .as_ref()
        .is_some_and(|st| matches!(st.tone, Tone::Warn | Tone::Bad))
    })
    .count();
  let routes_total = st.routes.len();
  let routes_disabled =
    st.routes.iter().filter(|r| r.spec.disabled).count();
  let (alerts_firing, alerts_urgent) =
    crate::rules::firing_counts(&s).await;
  let issues_total = st
    .issues
    .iter()
    .filter(|i| i.level != IssueLevel::Info)
    .count();
  let snap = crate::snapshot::load(&s.db).await?;
  let traffic_quota_max_pct =
    crate::traffic::max_quota_pct(&s.db, &snap.world).await;

  Ok(Json(SummaryView {
    servers_total,
    servers_online,
    servers_offline,
    services_total,
    services_running,
    services_stopped,
    services_unhealthy,
    routes_total,
    routes_disabled,
    alerts_firing,
    alerts_urgent,
    issues_total,
    traffic_quota_max_pct,
    safe_mode: st.safe_mode,
    updated_at: Utc::now(),
  }))
}

#[cfg(test)]
mod tests {
  use std::net::SocketAddr;

  use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
  };
  use tower::ServiceExt;
  use wharf_api_types::view::{Perm, SummaryView, TokenSettings};

  use crate::{
    db::sql_err,
    rules::tests::{TEST_LOCK, reset_memory, test_state},
    tokens::create_internal,
  };

  #[tokio::test]
  async fn summary_token_reads_only_aggregates_and_blocks_read_apis()
  {
    let _lock = TEST_LOCK.lock().await;
    reset_memory();
    let state = test_state();
    // 写入带敏感命名的服务器、服务、路由，验证 /api/summary 绝不泄漏名称。
    state
      .db
      .call(|c| {
        c.execute(
          "INSERT INTO resources (kind, name, spec, version, created_at, updated_at) VALUES \
           ('server', 'secret-prod-box', '{\"traffic_quota_gb\":100}', 1, 0, 0), \
           ('service', 'internal-billing', '{\"server\":\"secret-prod-box\",\"source\":{\"image\":\"nginx:latest\"}}', 1, 0, 0), \
           ('route', 'billing.secret.test', '{\"hostname\":\"billing.secret.test\",\"service\":\"internal-billing\",\"disabled\":true}', 1, 0, 0)",
          [],
        )
        .map_err(sql_err)?;
        Ok(())
      })
      .await
      .unwrap();

    let summary_tok = create_internal(
      &state,
      "admin",
      "127.0.0.1",
      "monitor-widget".into(),
      TokenSettings {
        perms: vec![Perm::Summary],
        expires_at: None,
        allowed_from: vec![],
        services: vec![],
        max_uses: None,
      },
    )
    .await
    .unwrap();
    let read_tok = create_internal(
      &state,
      "admin",
      "127.0.0.1",
      "reader".into(),
      TokenSettings {
        perms: vec![Perm::Read],
        expires_at: None,
        allowed_from: vec![],
        services: vec![],
        max_uses: None,
      },
    )
    .await
    .unwrap();
    let scoped_tok = create_internal(
      &state,
      "admin",
      "127.0.0.1",
      "scoped".into(),
      TokenSettings {
        perms: vec![Perm::Read],
        expires_at: None,
        allowed_from: vec![],
        services: vec!["internal-billing".into()],
        max_uses: None,
      },
    )
    .await
    .unwrap();

    let app = crate::api::router(state.clone());
    let get_path = |path: &str, tok: &str| {
      app.clone().oneshot(
        Request::get(path)
          .header(header::AUTHORIZATION, format!("Bearer {tok}"))
          .extension(ConnectInfo(
            "127.0.0.20:1234".parse::<SocketAddr>().unwrap(),
          ))
          .body(Body::empty())
          .unwrap(),
      )
    };

    // summary 令牌可以访问 /api/summary，且返回纯聚合计数、不含任何名称。
    let res =
      get_path("/api/summary", &summary_tok.token).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let raw = String::from_utf8(
      axum::body::to_bytes(res.into_body(), 16 * 1024)
        .await
        .unwrap()
        .to_vec(),
    )
    .unwrap();
    for secret in
      ["secret-prod-box", "internal-billing", "billing.secret.test"]
    {
      assert!(
        !raw.contains(secret),
        "摘要响应泄露了 {secret}: {raw}"
      );
    }
    let summary: SummaryView = serde_json::from_str(&raw).unwrap();
    assert_eq!(summary.servers_total, 1);
    assert_eq!(summary.services_total, 1);
    assert_eq!(summary.routes_total, 1);
    assert_eq!(summary.routes_disabled, 1);

    // summary 令牌不能读 /api/status、/api/services、/api/routes。
    for path in ["/api/status", "/api/services", "/api/routes"] {
      assert_eq!(
        get_path(path, &summary_tok.token).await.unwrap().status(),
        StatusCode::FORBIDDEN,
        "summary 令牌不应访问 {path}"
      );
    }
    // 普通 read 令牌也能访问 /api/summary。
    assert_eq!(
      get_path("/api/summary", &read_tok.token)
        .await
        .unwrap()
        .status(),
      StatusCode::OK
    );
    // 限定服务范围的令牌不能访问全局 /api/summary。
    assert_eq!(
      get_path("/api/summary", &scoped_tok.token)
        .await
        .unwrap()
        .status(),
      StatusCode::FORBIDDEN
    );
  }
}
