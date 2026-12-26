//! 撤销最近一次可逆计划执行（`wharf undo`）。
//!
//! 每次带配置写入的 `apply` 在提交事务里把修改前的反向 [Change] 和提交后的资源版本
//! 存入 `settings["undo.last"]`。撤销默认只生成标准 [Plan]，由用户预览后再执行。

use std::{collections::BTreeMap, sync::Arc};

use axum::{Extension, Json, extract::State};
use rusqlite::Connection;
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
  db::{self, Write, json_err},
  planner::{self, Planned, Step, StepPlan},
  snapshot,
  state::AppState,
  world::{
    KIND_ACTION_SET, KIND_BOOKMARK, KIND_EDGE, KIND_EGRESS_PROXY,
    KIND_GATEWAY, KIND_ROUTE, KIND_SERVER, KIND_SERVICE, KIND_VAR,
    World, git_ref,
  },
};

pub const UNDO_LAST_KEY: &str = "undo.last";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct UndoRecord {
  pub run_id: String,
  pub plan_id: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub actor: Option<String>,
  pub at_ms: i64,
  #[serde(default)]
  pub inverse_changes: Vec<Change>,
  #[serde(default)]
  pub after_versions: BTreeMap<String, u64>,
  #[serde(default)]
  pub summary: Vec<String>,
  #[serde(default)]
  pub non_reversible_reasons: Vec<String>,
  #[serde(default)]
  pub already_undone: bool,
}

fn version_in_world(world: &World, kind: &str, name: &str) -> u64 {
  match kind {
    KIND_SERVER => world.servers.get(name).map_or(0, |r| r.version),
    KIND_SERVICE => world.services.get(name).map_or(0, |r| r.version),
    KIND_GATEWAY => world.gateways.get(name).map_or(0, |r| r.version),
    KIND_ROUTE => world.routes.get(name).map_or(0, |r| r.version),
    KIND_EDGE => world.edge_apps.get(name).map_or(0, |r| r.version),
    KIND_BOOKMARK => {
      world.bookmarks.get(name).map_or(0, |r| r.version)
    }
    KIND_ACTION_SET => {
      world.action_sets.get(name).map_or(0, |r| r.version)
    }
    KIND_EGRESS_PROXY => {
      world.egress_proxies.get(name).map_or(0, |r| r.version)
    }
    KIND_VAR => world.vars.get(name).map_or(0, |r| r.version),
    _ => 0,
  }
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
          let id = (!is_delete).then(|| name.to_string());
          ordered.push((
            30,
            Change::UpsertBookmark {
              id,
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
    after_versions: BTreeMap::new(),
    summary,
    non_reversible_reasons: non_reversible,
    already_undone: false,
  }
}

pub(crate) fn finalize_after_versions(
  record: &mut UndoRecord,
  writes: &[Write],
  after: &World,
) {
  for write in writes {
    if let Some((kind, name, _)) = write_target(write) {
      record.after_versions.insert(
        format!("{kind}/{name}"),
        version_in_world(after, kind, name),
      );
    }
  }
}

pub(crate) fn save_in_tx(
  c: &Connection,
  record: &UndoRecord,
) -> Result<(), ApiError> {
  let raw = serde_json::to_string(record).map_err(json_err)?;
  db::set_setting(c, UNDO_LAST_KEY, Some(&raw))
}

pub(crate) fn load_from_conn(
  c: &Connection,
) -> Result<Option<UndoRecord>, ApiError> {
  let Some(raw) = db::setting(c, UNDO_LAST_KEY)? else {
    return Ok(None);
  };
  Ok(serde_json::from_str(&raw).ok())
}

pub(crate) fn mark_undone_in_tx(
  c: &Connection,
  source_run_id: &str,
) -> Result<(), ApiError> {
  if let Some(mut record) = load_from_conn(c)?
    && record.run_id == source_run_id
    && !record.already_undone
  {
    record.already_undone = true;
    save_in_tx(c, &record)?;
  }
  Ok(())
}

pub(crate) fn compute_stale_resources(
  record: &UndoRecord,
  current: &World,
) -> Vec<String> {
  record
    .after_versions
    .iter()
    .filter_map(|(addr, &expected)| {
      let (kind, name) = addr.split_once('/')?;
      let actual = version_in_world(current, kind, name);
      (actual != expected).then(|| addr.clone())
    })
    .collect()
}

pub(crate) fn to_status_view(
  record: Option<&UndoRecord>,
  current: &World,
) -> UndoStatusView {
  let Some(record) = record else {
    return UndoStatusView::default();
  };
  let stale_resources = compute_stale_resources(record, current);
  let reversible = record.non_reversible_reasons.is_empty()
    && !record.inverse_changes.is_empty();
  UndoStatusView {
    available: true,
    run_id: Some(record.run_id.clone()),
    plan_id: Some(record.plan_id.clone()),
    actor: record.actor.clone(),
    at_ms: Some(record.at_ms),
    reversible,
    already_undone: record.already_undone,
    summary: record.summary.clone(),
    non_reversible_reasons: record.non_reversible_reasons.clone(),
    stale_resources,
  }
}

pub(crate) async fn build_reverse_plan(
  state: &AppState,
  changes: Vec<Change>,
  note: String,
  admin: bool,
) -> Result<Planned, ApiError> {
  let snap = snapshot::load(&state.db).await?;
  planner::make_plan_inner(
    state,
    PlanRequest {
      changes,
      note: Some(note),
      ..Default::default()
    },
    snap,
    false,
    admin,
  )
  .await
}

/// `GET /api/undo`：纯只读查看最近一次可撤销记录与漂移状态。
pub async fn status(
  State(s): State<Arc<AppState>>,
  auth: Auth,
) -> ApiResult<UndoStatusView> {
  auth.require(Perm::Read)?;
  let view = s
    .db
    .call(|c| {
      let record = load_from_conn(c)?;
      let world = World::from_rows(db::all_resources(c)?)?;
      Ok(to_status_view(record.as_ref(), &world))
    })
    .await?;
  Ok(Json(view))
}

/// `POST /api/undo`：基于最近一次执行记录生成反向计划（不自动执行）。
pub async fn create_plan(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Extension(audit): Extension<AuditSlot>,
  body: Option<Json<UndoRequest>>,
) -> ApiResult<Plan> {
  auth.require(Perm::Plan)?;
  let req = body.map(|b| b.0).unwrap_or_default();
  let (record, world) = s
    .db
    .call(|c| {
      let record = load_from_conn(c)?;
      let world = World::from_rows(db::all_resources(c)?)?;
      Ok((record, world))
    })
    .await?;
  let record = record.ok_or_else(|| {
    ApiError::not_found("没有可撤销的最近一次操作")
      .with_hint("仅在执行过带配置变更的计划后才支持 wharf undo")
  })?;
  if req.expected_plan_id.is_some_and(|id| id != record.plan_id) {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "已有更新的配置变更，无法回滚这次计划",
      )
      .into(),
    );
  }
  if record.already_undone && !req.force {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!("最近一次操作（{}）已经撤销过", record.run_id),
      )
      .with_hint("如需强制再次生成反向计划，请加 --force")
      .into(),
    );
  }
  if !record.non_reversible_reasons.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "最近一次操作包含不可逆变更：{}",
          record.non_reversible_reasons.join("；")
        ),
      )
      .with_hint("不可逆变更无法通过 undo 恢复，请查看数据库热快照")
      .suggest("wharf snapshot list")
      .into(),
    );
  }
  if record.inverse_changes.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        "最近一次操作没有可撤销的配置变更",
      )
      .into(),
    );
  }
  let stale = compute_stale_resources(&record, &world);
  if !stale.is_empty() && !req.force {
    return Err(
      ApiError::new(
        ErrorCode::Conflict,
        format!(
          "以下资源在上次操作后又有新改动：{}",
          stale.join("、")
        ),
      )
      .with_hint("确认要覆盖这些后续改动请加 --force")
      .into(),
    );
  }
  let planned = build_reverse_plan(
    &s,
    record.inverse_changes,
    format!("撤销执行 {}", record.run_id),
    auth.has(Perm::Admin),
  )
  .await?;
  planner::save(&s, &planned).await?;
  audit.set_detail(format!(
    "生成撤销计划 {}（源执行 {}）",
    planned.plan.plan_id, record.run_id
  ));
  Ok(Json(planned.plan))
}

#[cfg(test)]
mod tests {
  use std::collections::BTreeSet;

  use wharf_api_types::plan::ApplyRequest;

  use super::*;
  use crate::security_receipt::tests::auth;

  #[test]
  fn undo_marks_secret_writes_as_non_reversible() {
    let writes = [Write::UpsertSecret {
      name: "fixture".into(),
      value: "fixture-value".into(),
    }];
    let world = World::default();
    let mut record =
      build_record(&world, &writes, &[], "r", "p", None, 0);
    finalize_after_versions(&mut record, &writes, &world);
    assert_eq!(record.non_reversible_reasons.len(), 1);
    assert!(record.inverse_changes.is_empty());
    assert!(record.after_versions.is_empty());
  }

  #[tokio::test]
  async fn undo_captures_inverse_detects_staleness_and_blocks_non_reversible()
   {
    let state = crate::rules::tests::test_state();
    // 先准备一条变量，再用标准 plan + apply 修改它。
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: KIND_VAR.into(),
            name: "GREETING".into(),
            spec: serde_json::json!({"value": "v1"}),
            meta: serde_json::json!({}),
          },
        )
      })
      .await
      .unwrap();

    let planned = planner::make_plan(
      &state,
      PlanRequest {
        changes: vec![Change::UpsertVar {
          name: "GREETING".into(),
          value: "v2".into(),
        }],
        ..Default::default()
      },
    )
    .await
    .unwrap();
    planner::save(&state, &planned).await.unwrap();
    let resp = crate::apply::start(
      state.clone(),
      ApplyRequest {
        plan_id: planned.plan.plan_id.clone(),
        confirm: vec![],
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin, Perm::Apply]),
      None,
    )
    .await
    .unwrap();

    let view = status(State(state.clone()), auth(true))
      .await
      .map_err(|e| e.0)
      .unwrap()
      .0;
    assert!(view.available);
    assert!(view.reversible);
    assert!(!view.already_undone);
    assert_eq!(view.run_id.as_deref(), Some(resp.run_id.as_str()));
    assert!(view.stale_resources.is_empty());

    // 打开失败记录后又有别的计划写入，不能撤回错的计划。
    let mismatch = create_plan(
      State(state.clone()),
      auth(true),
      Extension(AuditSlot::default()),
      Some(Json(UndoRequest {
        expected_plan_id: Some("p_older".into()),
        ..Default::default()
      })),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(mismatch.0.code, ErrorCode::Conflict);

    // 后续直接改动 GREETING -> 应检测到漂移并默认 Conflict 拦截。
    state
      .db
      .call(|c| {
        db::apply_write(
          c,
          &Write::Upsert {
            kind: KIND_VAR.into(),
            name: "GREETING".into(),
            spec: serde_json::json!({"value": "v3"}),
            meta: serde_json::json!({}),
          },
        )
      })
      .await
      .unwrap();
    let stale_view = status(State(state.clone()), auth(true))
      .await
      .map_err(|e| e.0)
      .unwrap()
      .0;
    assert_eq!(stale_view.stale_resources, vec!["var/GREETING"]);

    let err = create_plan(
      State(state.clone()),
      auth(true),
      Extension(AuditSlot::default()),
      None,
    )
    .await
    .err()
    .unwrap()
    .0;
    assert_eq!(err.code, ErrorCode::Conflict);

    // 加 --force 允许基于记录生成反向计划，并执行后恢复为 v1。
    let undo_plan = create_plan(
      State(state.clone()),
      auth(true),
      Extension(AuditSlot::default()),
      Some(Json(UndoRequest {
        force: true,
        expected_plan_id: view.plan_id,
      })),
    )
    .await
    .map_err(|e| e.0)
    .unwrap()
    .0;
    crate::apply::start(
      state.clone(),
      ApplyRequest {
        plan_id: undo_plan.plan_id,
        confirm: undo_plan.needs_confirm,
        verify_before_dns: None,
        skip_snapshot: false,
        confirm_within_secs: None,
        wait_lock_secs: None,
      },
      &BTreeSet::from([Perm::Admin, Perm::Apply, Perm::Confirm]),
      None,
    )
    .await
    .unwrap();
    let world = snapshot::load(&state.db).await.unwrap().world;
    assert_eq!(world.vars["GREETING"].value, "v1");
    let after = status(State(state.clone()), auth(true))
      .await
      .map_err(|e| e.0)
      .unwrap()
      .0;
    assert!(after.already_undone);

    // 不可逆步骤（purge_data）必须记录不可逆原因。
    let non_rev = build_record(
      &World::default(),
      &[],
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
    assert!(!non_rev.non_reversible_reasons.is_empty());
  }
}
