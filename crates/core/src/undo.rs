//! 每次配置提交都保留反向变更与提交后的内容。撤销仍走普通计划和执行流程。

mod history;
pub(crate) use history::{
  Content, check_in_tx, content, read_row, save_in_tx,
  sync_deployment_pins,
};

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::Arc,
};

use axum::{
  Extension, Json,
  extract::{Query, State},
};
use serde::{Deserialize, Serialize};
use wharf_api_types::{
  ApiError, ErrorCode,
  exec_guard::{UndoRequest, UndoStatusView},
  plan::{Plan, PlanRequest},
  spec::Change,
  view::Perm,
};

use crate::{
  api::ApiResult,
  audit::AuditSlot,
  auth::Auth,
  db::{self, Write},
  planner::{self, Planned, Step, StepPlan},
  snapshot,
  state::AppState,
  world::{
    KIND_ACTION_SET, KIND_BOOKMARK, KIND_DNS, KIND_EDGE,
    KIND_EGRESS_PROXY, KIND_GATEWAY, KIND_ROUTE, KIND_SERVER,
    KIND_SERVICE, KIND_VAR, World, git_ref,
  },
};

#[derive(Serialize, Deserialize)]
pub(crate) struct UndoRecord {
  pub run_id: String,
  pub plan_id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub at_ms: i64,
  #[serde(default)]
  pub inverse_changes: Vec<Change>,
  #[serde(default)]
  pub(crate) after: BTreeMap<String, Option<history::Content>>,
  #[serde(default)]
  pub(crate) scope_services: Option<BTreeSet<String>>,
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub(crate) sensitive_resources: Vec<String>,
  #[serde(skip)]
  pub(crate) seq: i64,
  #[serde(skip)]
  undo_of: Option<String>,
  #[serde(skip)]
  undone_by: Option<String>,
  #[serde(default)]
  pub summary: Vec<String>,
  #[serde(default)]
  pub non_reversible_reasons: Vec<String>,
}

fn write_target(write: &Write) -> Option<(&str, &str, bool)> {
  match write {
    Write::Upsert { kind, name, .. } => Some((kind, name, false)),
    Write::Delete { kind, name } => Some((kind, name, true)),
    Write::UpsertSecret { .. } | Write::SetRouteSsoAccount { .. } => {
      None
    }
  }
}

fn restore_service_change(
  name: &str,
  row: &crate::world::ServiceRow,
) -> Change {
  let valid_images = crate::pins::images(&row.spec.source);
  let pins: BTreeMap<String, String> = row
    .pins
    .iter()
    .filter(|(img, _)| valid_images.contains(*img))
    .map(|(k, v)| (k.clone(), v.clone()))
    .collect();
  let commit = git_ref(&row.spec)
    .and_then(|_| row.commit.clone())
    .filter(|sha| crate::rollback::valid_commit(sha));
  Change::UpsertService {
    name: name.to_string(),
    spec: row.spec.clone(),
    no_defaults: true,
    adopt: None,
    pins: (!pins.is_empty()).then_some(pins),
    commit,
    migrate: None,
  }
}

/// 在写入配置前根据旧 [World]、计划写入与步骤构建反向变更记录。
pub(crate) fn build_record(
  before: &World,
  writes: &[Write],
  steps: &[StepPlan],
  run_id: &str,
  plan_id: &str,
  actor: Option<String>,
  at_ms: i64,
) -> UndoRecord {
  let mut non_reversible = Vec::new();
  for entry in steps {
    match &entry.step {
      Step::ServiceDown {
        service,
        purge_data: true,
        ..
      } => non_reversible.push(format!(
        "删除服务 {service} 时已清空数据目录，无法自动恢复数据"
      )),
      Step::VolumeSync { service, .. } => non_reversible.push(
        format!("服务 {service} 包含跨机数据迁移步骤，无法自动撤销"),
      ),
      Step::AdoptData { .. } => non_reversible
        .push("包含接管宿主机数据卷步骤，无法自动撤销".into()),
      Step::RenameService { .. } => {
        non_reversible.push("包含服务改名步骤，无法自动撤销".into())
      }
      Step::CloneData { .. } => non_reversible
        .push("包含服务数据克隆步骤，无法自动撤销".into()),
      Step::PubSvcRevoke { .. } => non_reversible.push(
        "包含公共服务凭据或存储桶回收步骤，无法自动撤销".into(),
      ),
      _ => {}
    }
  }

  // 排序优先级：先删路由，再恢复/修改底座与服务，最后恢复路由/删新建底座，保证引用有效。
  let mut ordered: Vec<(u8, Change, String)> = Vec::new();
  for write in writes {
    let Some((kind, name, is_delete)) = write_target(write) else {
      match write {
        Write::SetRouteSsoAccount { hostname, .. } => {
          non_reversible.push(format!(
            "包含域名 {hostname} 的代登录默认账号切换，无法自动恢复原绑定"
          ));
        }
        _ => non_reversible
          .push("包含密钥写入，无法自动恢复旧密钥".into()),
      }
      continue;
    };
    match kind {
      KIND_SERVER => {
        if is_delete {
          non_reversible.push(format!(
            "删除服务器 {name} 无法通过 undo 自动重建"
          ));
        } else if let Some(row) = before.servers.get(name) {
          ordered.push((
            10,
            Change::UpdateServer {
              name: name.to_string(),
              settings: row.settings.clone(),
            },
            format!("恢复服务器 {name} 配置"),
          ));
        } else {
          non_reversible.push(format!(
            "新建服务器 {name} 无法通过 undo 自动删除"
          ));
        }
      }
      KIND_SERVICE => {
        if let Some(row) = before.services.get(name) {
          let label = if is_delete {
            format!("重新恢复已删除的服务 {name}")
          } else {
            format!("恢复服务 {name} 修改前的配置")
          };
          ordered.push((
            20,
            restore_service_change(name, row),
            label,
          ));
        } else if !is_delete {
          ordered.push((
            40,
            Change::RemoveService {
              name: name.to_string(),
              purge_data: false,
              routes: None,
              purge_public_data: false,
            },
            format!("移除新建服务 {name}（保留数据）"),
          ));
        }
      }
      KIND_GATEWAY => {
        if let Some(row) = before.gateways.get(name) {
          let label = if is_delete {
            format!("重新恢复已删除的网关 {name}")
          } else {
            format!("恢复网关 {name} 配置")
          };
          ordered.push((
            20,
            Change::UpsertGateway {
              name: name.to_string(),
              spec: row.spec.clone(),
            },
            label,
          ));
        } else if !is_delete {
          ordered.push((
            45,
            Change::RemoveGateway {
              name: name.to_string(),
            },
            format!("移除新建网关 {name}"),
          ));
        }
      }
      KIND_ROUTE => {
        if let Some(row) = before.routes.get(name) {
          let label = if is_delete {
            format!("重新恢复已删除的路由 {name}")
          } else {
            format!("恢复路由 {name} 配置")
          };
          ordered.push((
            30,
            Change::UpsertRoute {
              spec: row.spec.clone(),
              basic_auth: None,
              sso_account: None,
            },
            label,
          ));
        } else if !is_delete {
          ordered.push((
            5,
            Change::RemoveRoute {
              hostname: name.to_string(),
            },
            format!("移除新建路由 {name}"),
          ));
        }
      }
      KIND_EDGE => {
        if let Some(row) = before.edge_apps.get(name) {
          ordered.push((
            25,
            Change::UpsertEdgeApp {
              name: name.to_string(),
              spec: row.spec.clone(),
            },
            format!("恢复边缘应用 {name}"),
          ));
        } else if !is_delete {
          ordered.push((
            35,
            Change::RemoveEdgeApp {
              name: name.to_string(),
            },
            format!("取消纳管新建边缘应用 {name}"),
          ));
        }
      }
      KIND_BOOKMARK => {
        if let Some(row) = before.bookmarks.get(name) {
          ordered.push((
            30,
            Change::UpsertBookmark {
              id: Some(name.to_string()),
              spec: row.spec.clone(),
            },
            format!("恢复书签 {name}"),
          ));
        } else if !is_delete {
          ordered.push((
            35,
            Change::RemoveBookmark {
              id: name.to_string(),
            },
            format!("移除新建书签 {name}"),
          ));
        }
      }
      KIND_ACTION_SET => {
        if let Some(row) = before.action_sets.get(name) {
          ordered.push((
            10,
            Change::UpsertActionSet {
              name: name.into(),
              spec: row.spec.clone(),
            },
            format!("恢复动作定义 {name}"),
          ));
        } else if !is_delete {
          ordered.push((
            45,
            Change::RemoveActionSet { name: name.into() },
            format!("移除新增动作定义 {name}"),
          ));
        }
      }
      KIND_EGRESS_PROXY => {
        if let Some(row) = before.egress_proxies.get(name) {
          ordered.push((
            10,
            Change::UpsertEgressProxy {
              name: name.into(),
              spec: row.spec.clone(),
            },
            format!("恢复外部出口 {name}"),
          ));
        } else if !is_delete {
          ordered.push((
            45,
            Change::RemoveEgressProxy { name: name.into() },
            format!("移除新增外部出口 {name}"),
          ));
        }
      }
      KIND_VAR => {
        if let Some(row) = before.vars.get(name) {
          ordered.push((
            15,
            Change::UpsertVar {
              name: name.to_string(),
              value: row.value.clone(),
            },
            format!("恢复变量 {name}"),
          ));
        } else if !is_delete {
          ordered.push((
            45,
            Change::RemoveVar {
              name: name.to_string(),
            },
            format!("移除新建变量 {name}"),
          ));
        }
      }
      _ => {}
    }
  }

  ordered.sort_by_key(|(priority, _, _)| *priority);
  let mut inverse_changes = Vec::with_capacity(ordered.len());
  let mut summary = Vec::with_capacity(ordered.len());
  for (_, change, line) in ordered {
    inverse_changes.push(change);
    summary.push(line);
  }

  UndoRecord {
    run_id: run_id.to_string(),
    plan_id: plan_id.to_string(),
    actor,
    at_ms,
    inverse_changes,
    after: BTreeMap::new(),
    scope_services: None,
    sensitive_resources: Vec::new(),
    seq: 0,
    undo_of: None,
    undone_by: None,
    summary,
    non_reversible_reasons: non_reversible,
  }
}

pub(crate) async fn build_armed_rollback(
  state: &AppState,
  changes: Vec<Change>,
  run_id: &str,
) -> Result<Planned, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  planner::make_plan_inner(
    state,
    PlanRequest {
      changes,
      note: Some(format!("带保险自动回滚 {run_id}")),
      undo_of: Some(run_id.into()),
      ..Default::default()
    },
    snap,
    false,
    true,
  )
  .await
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Selector {
  run_id: Option<String>,
  plan_id: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct ListQuery {
  limit: Option<usize>,
}

pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<Selector>,
) -> ApiResult<UndoStatusView> {
  auth.require(Perm::Read)?;
  let view = s
    .db
    .call(move |c| {
      let scope = auth.services.as_ref();
      let Some(record) = history::select(c, &query, scope)? else {
        return Ok(UndoStatusView::default());
      };
      let world = World::from_rows(db::all_resources(c)?)?;
      Ok(record.status(&world, scope.is_some()))
    })
    .await?;
  Ok(Json(view))
}

pub async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(query): Query<ListQuery>,
) -> ApiResult<Vec<UndoStatusView>> {
  auth.require(Perm::Read)?;
  let views = s
    .db
    .call(move |c| {
      history::list(
        c,
        auth.services.as_ref(),
        query.limit.unwrap_or(100),
      )
    })
    .await?;
  Ok(Json(views))
}

pub async fn create_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  body: Option<Json<UndoRequest>>,
) -> ApiResult<Plan> {
  auth.require(Perm::Plan)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let query = Selector {
    run_id: req.run_id,
    plan_id: req.expected_plan_id,
  };
  let scope = auth.services.clone();
  let record = s
    .db
    .call(move |c| {
      let world = World::from_rows(db::all_resources(c)?)?;
      history::checked(c, &query, scope.as_ref(), &world)
    })
    .await?;
  crate::api::standard_plan(
    s,
    auth,
    Default::default(),
    audit,
    None,
    PlanRequest {
      changes: record.inverse_changes,
      note: Some(format!("撤销执行 {}", record.run_id)),
      undo_of: Some(record.run_id),
      ..Default::default()
    },
  )
  .await
}

#[cfg(test)]
mod tests {
  mod deployment;

  use super::*;
  use crate::{
    rules::tests::test_state, security_receipt::tests::auth,
  };
  use wharf_api_types::plan::ApplyRequest;

  #[test]
  fn undo_marks_secret_writes_and_purge_as_non_reversible() {
    let writes = [Write::UpsertSecret {
      name: "fixture".into(),
      value: "fixture-value".into(),
    }];
    let record = build_record(
      &World::default(),
      &writes,
      &[StepPlan {
        items: vec![1],
        title: "下线并清数据".into(),
        step: Step::ServiceDown {
          server: "s1".into(),
          service: "db".into(),
          purge_data: true,
          instance_id: None,
          has_relative_mounts: false,
        },
      }],
      "r_purge",
      "p_purge",
      None,
      0,
    );
    assert_eq!(record.non_reversible_reasons.len(), 2);
    assert!(record.inverse_changes.is_empty());
    assert!(record.after.is_empty());
  }

  async fn apply(
    state: &Arc<AppState>,
    plan: Plan,
    caller: &Auth,
  ) -> Result<String, ApiError> {
    crate::apply::start(
      state.clone(),
      ApplyRequest {
        plan_id: plan.plan_id,
        confirm: plan.needs_confirm,
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &caller.perms,
      Some((caller, "fixture".into())),
    )
    .await
    .map(|r| r.run_id)
  }

  async fn set(
    state: &Arc<AppState>,
    name: &str,
    value: &str,
  ) -> String {
    let planned = planner::make_plan(
      state,
      PlanRequest {
        changes: vec![Change::UpsertVar {
          name: name.into(),
          value: value.into(),
        }],
        ..Default::default()
      },
    )
    .await
    .unwrap();
    planner::save(state, &planned).await.unwrap();
    apply(state, planned.plan, &auth(true)).await.unwrap()
  }

  async fn reverse(
    state: &Arc<AppState>,
    caller: Auth,
    req: UndoRequest,
  ) -> Result<Plan, ApiError> {
    create_plan(
      State(state.clone()),
      caller,
      Extension(AuditSlot::default()),
      Some(Json(req)),
    )
    .await
    .map(|p| p.0)
    .map_err(|e| e.0)
  }

  async fn undo(
    state: &Arc<AppState>,
    id: Option<&str>,
  ) -> Result<String, ApiError> {
    let plan = reverse(
      state,
      auth(true),
      UndoRequest {
        run_id: id.map(str::to_owned),
        ..Default::default()
      },
    )
    .await?;
    apply(state, plan, &auth(true)).await
  }

  #[tokio::test]
  async fn undo_older_plan_keeps_unrelated_changes() {
    let state = test_state();
    let a = set(&state, "X", "a").await;
    set(&state, "Y", "b").await;
    let view = status(
      State(state.clone()),
      auth(true),
      Query(Selector {
        run_id: Some(a),
        plan_id: None,
      }),
    )
    .await
    .unwrap()
    .0;
    assert!(view.can_undo);
    assert_eq!(view.resources, ["var/X"]);
    let plan = reverse(
      &state,
      auth(true),
      UndoRequest {
        expected_plan_id: view.plan_id,
        ..Default::default()
      },
    )
    .await
    .unwrap();
    apply(&state, plan, &auth(true)).await.unwrap();
    let world = snapshot::load(&state.db).await.unwrap().world;
    assert!(!world.vars.contains_key("X"));
    assert_eq!(world.vars["Y"].value, "b");
  }

  #[tokio::test]
  async fn undo_conflict_clears_when_content_is_restored() {
    let state = test_state();
    set(&state, "X", "original").await;
    let a = set(&state, "X", "a").await;
    let b = set(&state, "X", "b").await;
    let error = reverse(
      &state,
      auth(true),
      UndoRequest {
        force: true,
        run_id: Some(a.clone()),
        ..Default::default()
      },
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert!(
      error.message.contains("var/X") && error.message.contains(&b)
    );
    assert!(error.hint.unwrap().contains(&format!("wharf undo {b}")));
    undo(&state, Some(&b)).await.unwrap();
    undo(&state, Some(&a)).await.unwrap();
    assert_eq!(
      snapshot::load(&state.db).await.unwrap().world.vars["X"].value,
      "original"
    );
  }

  #[tokio::test]
  async fn undo_walks_back_then_restores_by_run_id() {
    let state = test_state();
    let a = set(&state, "X", "a").await;
    set(&state, "X", "b").await;
    set(&state, "X", "c").await;
    undo(&state, None).await.unwrap();
    undo(&state, None).await.unwrap();
    let last = undo(&state, None).await.unwrap();
    assert_eq!(
      undo(&state, None).await.unwrap_err().code,
      ErrorCode::NotFound
    );
    assert!(
      !snapshot::load(&state.db)
        .await
        .unwrap()
        .world
        .vars
        .contains_key("X")
    );
    undo(&state, Some(&last)).await.unwrap();
    let view = status(
      State(state.clone()),
      auth(true),
      Query(Selector::default()),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(view.run_id, Some(a));
    assert!(view.can_undo);
    assert_eq!(
      snapshot::load(&state.db).await.unwrap().world.vars["X"].value,
      "a"
    );
  }

  #[tokio::test]
  async fn undo_rechecks_before_commit() {
    let state = test_state();
    set(&state, "X", "a").await;
    let plan = reverse(&state, auth(true), UndoRequest::default())
      .await
      .unwrap();
    set(&state, "X", "b").await;
    let error = apply(&state, plan, &auth(true)).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(
      snapshot::load(&state.db).await.unwrap().world.vars["X"].value,
      "b"
    );
  }

  #[tokio::test]
  async fn scoped_token_cannot_read_plan_or_apply_foreign_undo() {
    let state = test_state();
    crate::backup::tests::seed_servers(&state).await;
    crate::backup::tests::seed_service(&state, "other", false).await;
    let planned = planner::make_plan(
      &state,
      PlanRequest {
        changes: vec![Change::EditServiceTags {
          name: "other".into(),
          add: vec!["test".into()],
          remove: vec![],
        }],
        ..Default::default()
      },
    )
    .await
    .unwrap();
    planner::save(&state, &planned).await.unwrap();
    let id = apply(&state, planned.plan, &auth(true)).await.unwrap();
    let scoped = || Auth {
      services: Some(BTreeSet::from(["app".into()])),
      ..auth(false)
    };
    let rows = list(
      State(state.clone()),
      scoped(),
      Query(ListQuery::default()),
    )
    .await
    .unwrap()
    .0;
    assert!(rows.is_empty());
    let error = status(
      State(state.clone()),
      scoped(),
      Query(Selector {
        run_id: Some(id.clone()),
        plan_id: None,
      }),
    )
    .await
    .unwrap_err()
    .0;
    assert_eq!(error.code, ErrorCode::Forbidden);
    assert!(!error.message.contains("other"));
    let req = UndoRequest {
      run_id: Some(id),
      ..Default::default()
    };
    assert_eq!(
      reverse(&state, scoped(), req.clone())
        .await
        .unwrap_err()
        .code,
      ErrorCode::Forbidden
    );
    let owner = Auth {
      services: Some(BTreeSet::from(["other".into()])),
      ..auth(false)
    };
    let plan = reverse(&state, owner, req).await.unwrap();
    assert_eq!(
      apply(&state, plan, &scoped()).await.unwrap_err().code,
      ErrorCode::Forbidden
    );
  }

  #[test]
  fn old_snapshot_uses_current_defaults() {
    let record: UndoRecord = serde_json::from_value(serde_json::json!({
      "run_id":"r1","plan_id":"p1","at_ms":0,
      "after":{"bookmark/b1":{"bookmark":{"title":"test","url":"https://example.org"}}}
    })).unwrap();
    let world = World::from_rows(vec![db::ResourceRow {
      kind: KIND_BOOKMARK.into(), name: "b1".into(), version: 7,
      spec: serde_json::json!({"order":0, "url":"https://example.org", "title":"test"}),
      meta: serde_json::json!({}),
    }]).unwrap();
    assert!(record.status(&world, false).stale_resources.is_empty());
  }
}
