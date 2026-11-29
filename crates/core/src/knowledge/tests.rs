use super::*;
use axum::{
  Extension, Json,
  extract::{Path, Query, State},
};
use serde_json::json;
use wharf_api_types::{
  knowledge::{
    CreateDecisionRequest, CreateHandoffRequest,
    CreateIncidentRequest, DecisionStatus, HandoffStatus,
    IncidentStatus, UpdateDecisionRequest, UpdateHandoffRequest,
    UpdateIncidentRequest,
  },
  view::Perm,
};

use crate::{audit::AuditSlot, db};

fn auth(services: Option<&[&str]>) -> Auth {
  Auth {
    name: "kb-tester".into(),
    perms: [Perm::Read, Perm::Apply].into(),
    services: services
      .map(|list| list.iter().map(|s| (*s).to_string()).collect()),
    allowed_from: vec![],
    expires_at: None,
    human: false,
  }
}

#[tokio::test]
async fn incident_decision_handoff_crud_and_archive() {
  let state = crate::rules::tests::test_state();

  // 1. 事故记录：新增（剥离密文行）→ 归档 → 列表筛选 → 删除
  let Json(inc) = incidents::create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(CreateIncidentRequest {
      target: Some("service/blog".into()),
      title: "拉镜像超时\nwharf-enc:v1:CIPHER".into(),
      symptom: "pull timeout".into(),
      root_cause: "上游限速".into(),
      fix: "配置镜像源".into(),
      run_id: Some("r_123".into()),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(inc.id.starts_with("inc_"));
  assert_eq!(inc.target.as_deref(), Some("service/blog"));
  assert_eq!(inc.title, "拉镜像超时");
  assert_eq!(inc.status, IncidentStatus::Open);

  let Json(archived) = incidents::update(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path(inc.id.clone()),
    Json(UpdateIncidentRequest {
      status: Some(IncidentStatus::Archived),
      clear_run_id: true,
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(archived.status, IncidentStatus::Archived);
  assert!(archived.archived_at.is_some());
  assert!(archived.run_id.is_none());

  let Json(open_list) = incidents::list(
    State(state.clone()),
    auth(None),
    Query(KbListQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert!(open_list.is_empty());

  let Json(arch_list) = incidents::list(
    State(state.clone()),
    auth(None),
    Query(KbListQuery {
      status: Some("archived".into()),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(arch_list.len(), 1);

  let _ = incidents::delete(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path(inc.id.clone()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let not_found =
    incidents::get(State(state.clone()), auth(None), Path(inc.id))
      .await
      .unwrap_err()
      .0;
  assert_eq!(not_found.code, ErrorCode::NotFound);

  // 2. 决策记录：新增 → active_by_target 命中 → 归档后移除
  let Json(dec) = decisions::create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(CreateDecisionRequest {
      target: Some("route/BLOG.Example.Test.".into()),
      title: "保持直连不走 CDN".into(),
      reason: "大文件上传会触发代理超时".into(),
      alternatives: "云代理分片".into(),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(dec.target.as_deref(), Some("route/blog.example.test"));
  let active = state
    .db
    .call(|c| decisions::active_by_target(c))
    .await
    .unwrap();
  assert_eq!(
    active.get("route/blog.example.test").map(Vec::len),
    Some(1)
  );
  let _ = decisions::update(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path(dec.id.clone()),
    Json(UpdateDecisionRequest {
      status: Some(DecisionStatus::Archived),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  let after_archive = state
    .db
    .call(|c| decisions::active_by_target(c))
    .await
    .unwrap();
  assert!(after_archive.is_empty());

  // 3. 会话交接：新增 → 标记完成
  let Json(hof) = handoffs::create(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Json(CreateHandoffRequest {
      target: None,
      summary: "完成镜像源排查".into(),
      done: "已更新配置".into(),
      remaining: "观察 24 小时".into(),
      caveats: "别切回直连".into(),
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(hof.status, HandoffStatus::Open);
  assert!(hof.target.is_none());

  let Json(done_hof) = handoffs::update(
    State(state.clone()),
    auth(None),
    Extension(AuditSlot::default()),
    Path(hof.id.clone()),
    Json(UpdateHandoffRequest {
      status: Some(HandoffStatus::Done),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(done_hof.status, HandoffStatus::Done);
  assert!(done_hof.closed_at.is_some());
}

#[tokio::test]
async fn kb_scope_isolation_enforces_service_and_route_boundaries() {
  let state = crate::rules::tests::test_state();
  state
    .db
    .call(|c| {
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "server".into(),
          name: "s1".into(),
          spec: json!({}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "service".into(),
          name: "blog".into(),
          spec: json!({"server":"s1","source":{"image":"nginx:1"}}),
          meta: json!({}),
        },
      )?;
      db::apply_write(
        c,
        &db::Write::Upsert {
          kind: "route".into(),
          name: "blog.example.test".into(),
          spec: json!({"hostname":"blog.example.test","service":"blog"}),
          meta: json!({}),
        },
      )
    })
    .await
    .unwrap();

  for target in [
    None,
    Some("server/s1"),
    Some("service/blog"),
    Some("route/blog.example.test"),
  ] {
    let _ = incidents::create(
      State(state.clone()),
      auth(None),
      Extension(AuditSlot::default()),
      Json(CreateIncidentRequest {
        target: target.map(str::to_string),
        title: format!("事件 {target:?}"),
        ..Default::default()
      }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
  }

  let Json(scoped_list) = incidents::list(
    State(state.clone()),
    auth(Some(&["blog"])),
    Query(KbListQuery::default()),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(scoped_list.len(), 2);
  assert!(scoped_list.iter().all(|row| {
    matches!(
      row.target.as_deref(),
      Some("service/blog") | Some("route/blog.example.test")
    )
  }));

  for bad_target in [None, Some("server/s1"), Some("service/other")] {
    let err = incidents::create(
      State(state.clone()),
      auth(Some(&["blog"])),
      Extension(AuditSlot::default()),
      Json(CreateIncidentRequest {
        target: bad_target.map(str::to_string),
        title: "越界写入".into(),
        ..Default::default()
      }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(err.code, ErrorCode::Forbidden);
  }

  let Json(own_hof) = handoffs::create(
    State(state.clone()),
    auth(Some(&["blog"])),
    Extension(AuditSlot::default()),
    Json(CreateHandoffRequest {
      target: Some("service/blog".into()),
      summary: "仅限 blog 的交接".into(),
      ..Default::default()
    }),
  )
  .await
  .map_err(|e| e.0)
  .unwrap();
  assert_eq!(own_hof.target.as_deref(), Some("service/blog"));
}
