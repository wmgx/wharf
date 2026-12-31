//! 边缘应用的计划项：发布代码、绑定 / 解绑自定义域名。
//!
//! - 和上次发布成功的不一样（代码来源、账户、项目）才发布；上次发布没做完的重新发布；
//!   只纳管、没有代码来源的不发布；
//! - Workers 的域名由厂商连同 DNS 一起管：Wharf 自己写过的记录先删掉，
//!   别人的记录要确认接管；
//! - Pages 的域名走常规 DNS（CNAME 到 `<项目>.pages.dev`），再在项目上绑定。

use serde::{Deserialize, Serialize};
use serde_json::json;
use wharf_api_types::{
  ApiError,
  agent::ResolveCommit,
  plan::{Action, Impact, Layer},
  spec::{EdgeAppSpec, EdgeKind},
};
use wharf_providers::{EdgeEnvVar, Owner, RemoteRecord};

use crate::{
  db::{EdgeDomainRow, EdgeRouteRow},
  edge::{account, provider_kind},
  planner::{Builder, DnsSpec, RemoteRef, Step},
  snapshot::{self, Snapshot},
  state::AppState,
  world::{KIND_EDGE, KIND_ROUTE, World},
};

pub async fn edge_items(
  state: &AppState,
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
) -> Result<(), ApiError> {
  deploy_items(state, b, snap, current, desired).await?;
  env_items(b, snap, desired)?;
  cron_items(b, snap, desired);
  domain_items(b, snap, desired).await?;
  route_items(b, snap, desired);
  Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EdgeEnvState {
  pub hash: String,
  #[serde(default)]
  pub keys: Vec<String>,
}

pub fn env_key(app: &str) -> String {
  format!("edge.env.{app}")
}

pub fn parse_env_state(raw: &str) -> EdgeEnvState {
  serde_json::from_str(raw).unwrap_or_default()
}

pub fn env_fingerprint(
  name: &str,
  spec: &EdgeAppSpec,
  vars: &[EdgeEnvVar],
) -> String {
  let entries: Vec<_> = vars
    .iter()
    .map(|v| json!([v.name, v.value, v.secret]))
    .collect();
  crate::render::hash(
    &json!({
      "account": spec.account,
      "kind": spec.kind,
      "project": spec.project_name(name),
      "env": entries,
    })
    .to_string(),
  )
}

pub fn encode_env_state(
  name: &str,
  spec: &EdgeAppSpec,
  vars: &[EdgeEnvVar],
) -> String {
  serde_json::to_string(&EdgeEnvState {
    hash: env_fingerprint(name, spec, vars),
    keys: vars.iter().map(|v| v.name.clone()).collect(),
  })
  .unwrap_or_default()
}

pub fn crons_key(app: &str) -> String {
  format!("edge.crons.{app}")
}

pub fn parse_crons_state(raw: &str) -> Vec<String> {
  serde_json::from_str(raw).unwrap_or_default()
}

pub fn encode_crons_state(crons: &[String]) -> String {
  serde_json::to_string(crons).unwrap_or_default()
}

/// 发布开始时写入，成功后换成配置指纹；停在这个值说明上次发布没做完。
pub const DEPLOYING: &str = "deploying";

/// settings 表里记上次发布成功的配置指纹的键。
pub fn deployed_key(app: &str) -> String {
  format!("edge.deployed.{app}")
}

/// 决定发布结果的配置：账户、类型、厂商项目、代码来源（不含在哪台机器上构建）。
pub fn fingerprint(name: &str, spec: &EdgeAppSpec) -> String {
  crate::render::hash(
    &json!({
      "account": spec.account,
      "kind": spec.kind,
      "project": spec.project_name(name),
      "source": spec.source,
    })
    .to_string(),
  )
}

async fn deploy_items(
  state: &AppState,
  b: &mut Builder,
  snap: &Snapshot,
  current: &World,
  desired: &World,
) -> Result<(), ApiError> {
  for (name, app) in &desired.edge_apps {
    let Some(source) = &app.spec.source else {
      continue;
    };
    let before = current.edge_apps.get(name);
    let last = snap.edge_deployed.get(name).map(String::as_str);
    let project = app.spec.project_name(name);
    let target_changed = before.is_none_or(|old| {
      old.spec.account != app.spec.account
        || old.spec.kind != app.spec.kind
        || old.spec.project_name(name) != project
    });
    let up_to_date = match last {
      Some(fp) => fp == fingerprint(name, &app.spec),
      None => {
        !target_changed
          && before
            .is_some_and(|r| r.spec.source.as_ref() == Some(source))
      }
    };
    let pending = snap.pending.edge_deploys.contains(name);
    if up_to_date && !pending {
      continue;
    }
    let commit = plan_build(state, b, snap, name, &app.spec).await?;
    let remote_exists = if target_changed {
      let provider =
        snapshot::edge_provider(account(snap, &app.spec.account)?)?;
      snapshot::with_timeout(
        &format!("检查 Cloudflare 项目 {project}"),
        provider.get(provider_kind(app.spec.kind), project),
      )
      .await?
      .is_some()
    } else {
      false
    };
    let (action, impacts, reason) = deploy_decision(
      app.spec.kind,
      &app.spec.account,
      project,
      before.is_some(),
      target_changed,
      remote_exists,
      pending || last == Some(DEPLOYING),
    );
    let mut after = json!({ "project": project });
    let reason = if let Some(sha) = &commit {
      after["commit"] = json!(&sha[..12]);
      format!("{reason}（commit {}）", &sha[..12])
    } else {
      reason
    };
    let id = b.item(
      format!("{KIND_EDGE}/{name}"),
      Layer::Edge,
      action,
      None,
      Some(after),
      impacts,
      reason,
    );
    b.step(
      vec![id],
      format!("发布 {name}"),
      Step::EdgeDeploy {
        app: name.clone(),
        commit,
        branch: None,
        upload_only: false,
        source: None,
        message: None,
      },
    );
  }
  Ok(())
}

fn env_items(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
) -> Result<(), ApiError> {
  for (name, app) in &desired.edge_apps {
    let previous =
      snap.edge_env.get(name).map(|s| parse_env_state(s));
    if app.spec.env.is_empty() && previous.is_none() {
      continue;
    }
    let vars = crate::edge::resolve_env(&app.spec, &snap.secrets)?;
    let hash = env_fingerprint(name, &app.spec, &vars);
    if !app.spec.env.is_empty()
      && previous.as_ref().is_some_and(|p| p.hash == hash)
    {
      continue;
    }
    let keys: Vec<&str> =
      vars.iter().map(|v| v.name.as_str()).collect();
    let secrets: Vec<&str> = vars
      .iter()
      .filter(|v| v.secret)
      .map(|v| v.name.as_str())
      .collect();
    let id = b.item(
      format!("{KIND_EDGE}/{name}"),
      Layer::Edge,
      if previous.is_some() {
        Action::Update
      } else {
        Action::Create
      },
      None,
      Some(json!({
        "env_keys": keys,
        "secret_keys": secrets,
      })),
      vec![],
      format!(
        "同步边缘应用环境变量（{} 项，其中加密密钥 {} 项）",
        vars.len(),
        secrets.len()
      ),
    );
    b.step(
      vec![id],
      format!("同步 {name} 的环境变量"),
      Step::EdgeSyncEnv { app: name.clone() },
    );
  }
  Ok(())
}

fn cron_items(b: &mut Builder, snap: &Snapshot, desired: &World) {
  for (name, app) in &desired.edge_apps {
    let previous =
      snap.edge_crons.get(name).map(|s| parse_crons_state(s));
    if app.spec.crons.is_empty() && previous.is_none() {
      continue;
    }
    if previous.as_ref() == Some(&app.spec.crons) {
      continue;
    }
    let action = if app.spec.crons.is_empty() {
      Action::Delete
    } else if previous.is_some() {
      Action::Update
    } else {
      Action::Create
    };
    let reason = if app.spec.crons.is_empty() {
      "清空 Worker 定时触发器".to_string()
    } else {
      format!(
        "同步 Worker 定时触发器（{} 条，按 UTC 触发）",
        app.spec.crons.len()
      )
    };
    let id = b.item(
      format!("{KIND_EDGE}/{name}"),
      Layer::Edge,
      action,
      previous.map(|p| json!({ "crons": p })),
      (!app.spec.crons.is_empty())
        .then(|| json!({ "crons": app.spec.crons })),
      vec![],
      reason,
    );
    b.step(
      vec![id],
      format!("同步 {name} 的定时触发器"),
      Step::EdgeSyncCrons { app: name.clone() },
    );
  }
}

fn wanted_routes(desired: &World) -> Vec<EdgeRouteRow> {
  desired
    .edge_apps
    .iter()
    .flat_map(|(name, app)| {
      app.spec.routes.iter().map(move |pattern| EdgeRouteRow {
        pattern: pattern.clone(),
        app: name.clone(),
        account: app.spec.account.clone(),
        project: app.spec.project_name(name).to_string(),
        remote_id: String::new(),
      })
    })
    .collect()
}

fn route_items(b: &mut Builder, snap: &Snapshot, desired: &World) {
  let wanted = wanted_routes(desired);
  for row in &snap.edge_routes {
    let same = |w: &EdgeRouteRow| {
      w.pattern == row.pattern
        && w.account == row.account
        && w.project == row.project
    };
    if wanted.iter().any(same) {
      continue;
    }
    let id = b.item(
      format!("{KIND_EDGE}/{}", row.app),
      Layer::Edge,
      Action::Delete,
      Some(json!({ "route": row.pattern, "project": row.project })),
      None,
      vec![Impact::Downtime],
      format!(
        "从 {} 解绑 Worker 子路径路由 {}",
        row.project, row.pattern
      ),
    );
    b.step(
      vec![id],
      format!("解绑路由 {}", row.pattern),
      Step::EdgeDetachRoute { route: row.clone() },
    );
  }
  for want in &wanted {
    let exists = snap.edge_routes.iter().any(|r| {
      r.pattern == want.pattern
        && r.account == want.account
        && r.project == want.project
    });
    if exists {
      continue;
    }
    let id = b.item(
      format!("{KIND_EDGE}/{}", want.app),
      Layer::Edge,
      Action::Create,
      None,
      Some(json!({ "route": want.pattern, "project": want.project })),
      vec![Impact::Public],
      format!(
        "绑定 Worker 子路径路由 {} 到 {}",
        want.pattern, want.project
      ),
    );
    b.step(
      vec![id],
      format!("绑定路由 {} 到 {}", want.pattern, want.app),
      Step::EdgeAttachRoute {
        pattern: want.pattern.clone(),
        app: want.app.clone(),
      },
    );
  }
}

async fn plan_build(
  state: &AppState,
  b: &mut Builder,
  snap: &Snapshot,
  name: &str,
  spec: &EdgeAppSpec,
) -> Result<Option<String>, ApiError> {
  let Some(src) = &spec.source else {
    return Ok(None);
  };
  if src.script.is_some()
    && src.upload.is_some()
    && spec.kind == EdgeKind::Worker
  {
    return Ok(None);
  }
  let git = src.git.as_ref();
  let server = match crate::edge::builder(state, snap, spec) {
    Ok(s) => s,
    Err(e) if git.is_some() => return Err(e),
    Err(_) => return Ok(None),
  };
  if state.hub.is_online(&server)
    && !state.hub.supports_build_v2(&server)
  {
    if git.is_some_and(|g| g.user.is_some()) {
      return Err(crate::build::old_git_agent(&server));
    }
    b.warnings.push(crate::build::old_agent_warning(&server));
  }
  if src.build_image.is_some()
    && state.hub.is_online(&server)
    && !state.hub.supports_edge_v2(&server)
  {
    state.hub.require_edge_v2(
      &server,
      "自定义边缘构建镜像（build_image）",
    )?;
  }
  let Some(git) = git else { return Ok(None) };
  let fetch = crate::build::code_fetch(
    state,
    &crate::secret_policy::non_system_secrets(&snap.secrets),
    &format!("边缘应用 {name}"),
    None,
    Some(git),
    None,
  )?;
  let commit = crate::build::plan_commit(
    state,
    &server,
    ResolveCommit {
      service: name.into(),
      fetch,
      pull: snap.committed_pull_policy(&server)?,
    },
    &tokio_util::sync::CancellationToken::new(),
  )
  .await
  .map_err(|e| {
    e.with_hint("检查 Git 仓库地址、分支名和私有仓库令牌")
  })?;
  if commit.len() != 40
    || !commit.bytes().all(|b| b.is_ascii_hexdigit())
  {
    return Err(ApiError::invalid("Git 版本必须是 40 位 commit"));
  }
  Ok(Some(commit))
}

pub(crate) fn deploy_decision(
  kind: EdgeKind,
  account: &str,
  project: &str,
  before_exists: bool,
  target_changed: bool,
  remote_exists: bool,
  unfinished: bool,
) -> (Action, Vec<Impact>, String) {
  let what = match kind {
    EdgeKind::Worker => "Worker",
    EdgeKind::Pages => "Pages",
  };
  let action = if before_exists {
    Action::Update
  } else {
    Action::Create
  };
  if target_changed && remote_exists {
    let impacts = if before_exists {
      vec![Impact::Overwrite]
    } else {
      vec![Impact::Public, Impact::Overwrite]
    };
    return (
      Action::Adopt,
      impacts,
      format!(
        "Cloudflare 账号 {account} 里已有未纳管的 {what} 项目 {project}，发布将覆盖其代码并继承现有绑定"
      ),
    );
  }
  if target_changed {
    return (
      action,
      vec![Impact::Public],
      format!("新建并发布到 Cloudflare {what}（将获得公网访问地址）"),
    );
  }
  let reason = if unfinished {
    format!("上次发布没有完成，重新发布到 Cloudflare {what}")
  } else {
    format!("发布到 Cloudflare {what}")
  };
  (action, vec![], reason)
}

/// 想要的绑定：域名 → 边缘应用的厂商项目。
fn wanted(desired: &World) -> Vec<EdgeDomainRow> {
  desired
    .edge_apps
    .iter()
    .flat_map(|(name, app)| {
      app.spec.domains.iter().map(move |host| EdgeDomainRow {
        hostname: host.clone(),
        app: name.clone(),
        account: app.spec.account.clone(),
        kind: app.spec.kind.as_str().to_string(),
        project: app.spec.project_name(name).to_string(),
      })
    })
    .collect()
}

fn same_domain_target(a: &EdgeDomainRow, b: &EdgeDomainRow) -> bool {
  a.hostname.eq_ignore_ascii_case(&b.hostname)
    && a.account == b.account
    && a.kind == b.kind
    && a.project == b.project
}

fn remote_domain_missing(
  snap: &Snapshot,
  desired: &World,
  want: &EdgeDomainRow,
) -> bool {
  let Some(app) = desired.edge_apps.get(&want.app) else {
    return false;
  };
  let target = crate::edge_sync::target(&want.app, &app.spec);
  let Some(cache) = snap
    .edge_cache
    .get(&want.app)
    .filter(|c| c.target == target)
  else {
    return false;
  };
  if cache.live.error.is_some() || !cache.live.exists {
    return false;
  }
  let Some(remote) = cache.domains.as_ref() else {
    return false;
  };
  !remote
    .iter()
    .any(|d| d.eq_ignore_ascii_case(&want.hostname))
}

async fn domain_items(
  b: &mut Builder,
  snap: &Snapshot,
  desired: &World,
) -> Result<(), ApiError> {
  let wanted = wanted(desired);
  for row in &snap.edge_domains {
    if wanted.iter().any(|w| same_domain_target(w, row)) {
      continue;
    }
    let id = b.item(
      format!("{KIND_ROUTE}/{}", row.hostname),
      Layer::Edge,
      Action::Delete,
      Some(json!({ "project": row.project, "kind": row.kind })),
      None,
      vec![Impact::Downtime],
      format!("从 {} 解绑域名", row.project),
    );
    b.step(
      vec![id],
      format!("解绑 {}", row.hostname),
      Step::EdgeDetach {
        domain: row.clone(),
      },
    );
  }

  for want in &wanted {
    let recorded = snap
      .edge_domains
      .iter()
      .any(|r| same_domain_target(r, want));
    let drifted =
      recorded && remote_domain_missing(snap, desired, want);
    if recorded && !drifted {
      continue;
    }
    let takeover = if want.kind == EdgeKind::Worker.as_str() {
      worker_dns(b, snap, &want.account, &want.hostname).await?
    } else {
      false
    };
    let id = b.item(
      format!("{KIND_ROUTE}/{}", want.hostname),
      Layer::Edge,
      Action::Create,
      None,
      Some(json!({ "project": want.project, "kind": want.kind })),
      if takeover {
        vec![Impact::Public, Impact::Overwrite]
      } else {
        vec![Impact::Public]
      },
      if takeover {
        format!(
          "{} 已有不是 Wharf 创建的 DNS 记录，绑定到 Worker 会覆盖它",
          want.hostname
        )
      } else if drifted {
        format!(
          "漂移：Cloudflare 上未绑定该自定义域名，重新绑定到 {}",
          want.project
        )
      } else {
        format!("绑定公网自定义域名到 {}", want.project)
      },
    );
    b.step(
      vec![id],
      format!("把 {} 绑定到 {}", want.hostname, want.app),
      Step::EdgeAttach {
        hostname: want.hostname.clone(),
        app: want.app.clone(),
        takeover,
      },
    );
  }
  Ok(())
}

/// Worker 绑定域名前的 DNS 处理：删掉 Wharf 以前为这个域名写的记录，
/// 按目标边缘应用所属账号检查远端是否已有非 Wharf 创建的 DNS 记录。
async fn worker_dns(
  b: &mut Builder,
  snap: &Snapshot,
  account_name: &str,
  host: &str,
) -> Result<bool, ApiError> {
  let route_id = &crate::world::edge_owner(host);
  // 已删除路由留下的记录由常规 DNS 计划删除，这里只管这条路由自己的。
  for owned in snap
    .owned
    .iter()
    .filter(|o| o.hostname == host && &o.route_id == route_id)
  {
    let id = b.item(
      format!("{KIND_ROUTE}/{host}"),
      Layer::Dns,
      Action::Delete,
      Some(json!({ "account": owned.account, "remote_id": owned.remote_id })),
      None,
      vec![Impact::Remove],
      "改由 Worker 管理这个域名的 DNS",
    );
    b.step(
      vec![id],
      format!("删除 {host} 原来的 DNS 记录"),
      Step::DnsDelete {
        hostname: host.to_string(),
        account: owned.account.clone(),
        remote: RemoteRef {
          scope: owned.scope.clone(),
          remote_id: owned.remote_id.clone(),
          record_type: None,
        },
        owner: Some(owned.route_id.clone()),
      },
    );
  }
  let account = account(snap, account_name)?;
  let provider = snapshot::dns_provider(account)?;
  let records = snapshot::with_timeout(
    &format!("读取 {host} 的 DNS 记录"),
    provider.list(host),
  )
  .await?;
  let owner = Owner {
    id: route_id.clone(),
  };
  let ours: Vec<&str> =
    snap.owned.iter().map(|o| o.remote_id.as_str()).collect();
  Ok(records.iter().any(|r: &RemoteRecord| {
    !provider.is_owned(r, &owner)
      && !ours.contains(&r.remote_id.as_str())
  }))
}

/// Pages 自定义域名要的 DNS 记录：CNAME 到项目的 pages.dev 地址。
pub async fn pages_record(
  snap: &Snapshot,
  name: &str,
  spec: &EdgeAppSpec,
) -> Result<DnsSpec, ApiError> {
  let provider =
    snapshot::edge_provider(account(snap, &spec.account)?)?;
  let kind = provider_kind(spec.kind);
  let project = snapshot::with_timeout(
    &format!("读取 Pages 项目 {}", spec.project_name(name)),
    provider.get(kind, spec.project_name(name)),
  )
  .await?
  .unwrap_or_else(|| wharf_providers::EdgeProject {
    name: spec.project_name(name).to_string(),
    ..Default::default()
  });
  let record =
    provider.domain_dns(kind, &project).ok_or_else(|| {
      ApiError::internal("Pages 项目没有可以指向的地址")
    })?;
  Ok(DnsSpec {
    record_type: "CNAME".into(),
    content: record.content,
    proxied: record.proxied,
    ttl: 1,
    tunnel: None,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  use wharf_api_types::{ErrorCode, plan::PlanRequest, spec::Change};

  fn edge_app(name: &str, kind: EdgeKind) -> Change {
    let spec = serde_json::from_value(json!({
      "account": "cf", "kind": kind, "project": "demo"
    }))
    .unwrap();
    Change::UpsertEdgeApp {
      name: name.into(),
      spec,
    }
  }

  #[tokio::test]
  async fn edge_plan_rejects_new_duplicate_owner() {
    let state = crate::rules::tests::test_state();
    let mut snap = Snapshot::default();
    snap
      .world
      .apply_changes(&[edge_app("prod", EdgeKind::Worker)])
      .unwrap();
    let req = PlanRequest {
      changes: vec![edge_app("test", EdgeKind::Worker)],
      ..PlanRequest::default()
    };
    let Err(err) =
      crate::planner::make_plan_inner(&state, req, snap, false, true)
        .await
    else {
      panic!("计划接受了重复纳管");
    };
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(
      err.message.contains("prod") && err.message.contains("test")
    );
    assert!(err.hint.unwrap().contains("--project"));
  }

  #[test]
  fn edge_owner_conflict_prefers_existing_app_in_batch() {
    let mut current = crate::world::World::default();
    current
      .apply_changes(&[edge_app("prod", EdgeKind::Worker)])
      .unwrap();
    let mut desired = current.clone();
    desired
      .apply_changes(&[
        edge_app("a", EdgeKind::Worker),
        edge_app("b", EdgeKind::Worker),
      ])
      .unwrap();

    let err =
      crate::edge::validate_owners(&current, &desired).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert_eq!(
      err.message,
      "边缘应用 a 和 prod 都指向厂商项目 cf/worker/demo"
    );
    assert_eq!(
      err.hint.as_deref(),
      Some("换一个 --project，或改用已有的应用名 prod")
    );
  }

  #[tokio::test]
  async fn edge_plan_warns_legacy_duplicates_and_allows_other_kind() {
    let state = crate::rules::tests::test_state();
    let mut snap = Snapshot::default();
    snap
      .world
      .apply_changes(&[
        edge_app("prod", EdgeKind::Worker),
        edge_app("legacy", EdgeKind::Worker),
      ])
      .unwrap();
    let plan = crate::planner::make_plan_inner(
      &state,
      PlanRequest::default(),
      Snapshot {
        world: snap.world.clone(),
        ..Snapshot::default()
      },
      false,
      true,
    )
    .await
    .unwrap();
    assert!(
      plan.writes.is_empty()
        && plan.steps.is_empty()
        && plan.plan.items.is_empty()
    );
    assert!(plan.plan.warnings.iter().any(|w| {
      w.contains("已有 1 个厂商项目被多个边缘应用纳管")
    }));

    let req = PlanRequest {
      changes: vec![edge_app("pages", EdgeKind::Pages)],
      ..PlanRequest::default()
    };
    let plan =
      crate::planner::make_plan_inner(&state, req, snap, false, true)
        .await
        .unwrap();
    assert_eq!(plan.writes.len(), 1);
    assert!(plan.steps.is_empty());
  }

  #[tokio::test]
  async fn skipped_initial_edge_deploy_is_replanned_from_pending_steps()
   {
    let mut snap = Snapshot::default();
    snap.world.edge_apps.insert(
      "site".into(),
      crate::world::EdgeRow {
        spec: serde_json::from_value(
          json!({"account": "cf", "kind": "worker",
        "source": {"upload": "abc", "script": "index.js"}}),
        )
        .unwrap(),
        version: 1,
      },
    );
    snap.pending.edge_deploys.insert("site".into());
    let mut b = Builder::default();
    let state = crate::rules::tests::test_state();
    deploy_items(&state, &mut b, &snap, &snap.world, &snap.world)
      .await
      .unwrap();
    assert_eq!(b.items.len(), 1);
    assert_eq!(b.items[0].address, "edge/site");
    assert!(b.items[0].reason.contains("上次发布没有完成"));
  }

  #[tokio::test]
  async fn offline_builder_does_not_report_legacy_agent() {
    let state = crate::rules::tests::test_state();
    state.hub.mock_agent("s1", false, |_| unreachable!());
    state.hub.enable_mock_build_v2("s1");
    state.hub.disconnect("s1");
    let spec = |source| {
      serde_json::from_value::<EdgeAppSpec>(json!({
      "account": "cf", "kind": "pages", "builder": "s1", "source": source,
    })).unwrap()
    };
    let snap = Snapshot::default();
    let mut b = Builder::default();
    let upload = spec(json!({"upload": "abc"}));
    assert!(
      plan_build(&state, &mut b, &snap, "site", &upload)
        .await
        .unwrap()
        .is_none()
    );
    assert!(b.warnings.is_empty());
    let git = spec(
      json!({"git": {"repo": "https://example.test/site", "ref": "main", "user": "ci"}}),
    );
    let err = plan_build(&state, &mut b, &snap, "site", &git)
      .await
      .unwrap_err();
    assert_eq!(err.code, ErrorCode::AgentOffline);
    assert_eq!(
      state.hub.require_build_v2("s1").unwrap_err().code,
      ErrorCode::AgentOffline
    );
  }

  #[tokio::test]
  async fn redeploys_after_unfinished_deploy() {
    let spec: EdgeAppSpec = serde_json::from_value(json!({
      "account": "cf",
      "kind": "worker",
      "source": { "upload": "abc", "script": "index.js" },
    }))
    .unwrap();
    let mut world = World::default();
    world.edge_apps.insert(
      "w".into(),
      crate::world::EdgeRow {
        spec: spec.clone(),
        version: 1,
      },
    );
    let plan = async |deployed: &[(&str, &str)]| {
      let snap = Snapshot {
        edge_deployed: deployed
          .iter()
          .map(|(k, v)| (k.to_string(), v.to_string()))
          .collect(),
        ..Snapshot::default()
      };
      let mut b = Builder::default();
      let state = crate::rules::tests::test_state();
      deploy_items(&state, &mut b, &snap, &world, &world)
        .await
        .unwrap();
      b.items.len()
    };
    // 没有记录：沿用旧判断，配置没变就不发布。
    assert_eq!(plan(&[]).await, 0);
    assert_eq!(plan(&[("w", &fingerprint("w", &spec))]).await, 0);
    // 上次发布中途失败。
    assert_eq!(plan(&[("w", DEPLOYING)]).await, 1);
  }
}

#[cfg(test)]
#[test]
fn edge_deploy_marks_unmanaged_overwrite_and_public() {
  for (before, changed, remote, expected, expected_impacts) in [
    (
      false,
      true,
      true,
      Action::Adopt,
      vec![Impact::Public, Impact::Overwrite],
    ),
    (false, true, false, Action::Create, vec![Impact::Public]),
    (true, false, true, Action::Update, vec![]),
  ] {
    let (action, impacts, _) = deploy_decision(
      EdgeKind::Worker,
      "cf",
      "prod-api",
      before,
      changed,
      remote,
      false,
    );
    assert_eq!((action, impacts), (expected, expected_impacts));
  }
}

#[cfg(test)]
#[test]
fn edge_env_sync_tracks_secret_rotation_and_zero_drift() {
  use std::collections::BTreeMap;

  // 1. 存量空 env 应用零漂移
  let mut empty_world = World::default();
  empty_world.edge_apps.insert(
    "api".into(),
    crate::world::EdgeRow {
      spec: serde_json::from_value(json!({
        "account": "cf", "kind": "worker",
      }))
      .unwrap(),
      version: 1,
    },
  );
  let snap = Snapshot::default();
  let mut b = Builder::default();
  env_items(&mut b, &snap, &empty_world).unwrap();
  assert!(b.steps.is_empty());

  // 2. 配置明文与 [[SECRET]] 后生成 EdgeSyncEnv 且计划不泄露明文密钥值
  let spec: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "worker",
    "env": {"MODE": "prod", "API_KEY": "[[MY_KEY]]"},
  }))
  .unwrap();
  let mut desired = World::default();
  desired.edge_apps.insert(
    "api".into(),
    crate::world::EdgeRow {
      spec: spec.clone(),
      version: 1,
    },
  );
  let secrets_v1 =
    BTreeMap::from([("MY_KEY".into(), "super-secret-v1".into())]);
  let snap_v1 = Snapshot {
    secrets: secrets_v1.clone(),
    ..Default::default()
  };
  let mut b = Builder::default();
  env_items(&mut b, &snap_v1, &desired).unwrap();
  assert_eq!(b.steps.len(), 1);
  assert!(matches!(
    &b.steps[0].step,
    Step::EdgeSyncEnv { app } if app == "api"
  ));
  let plan_json = serde_json::to_string(&b.items).unwrap();
  assert!(!plan_json.contains("super-secret-v1"));

  // 3. 记录同步状态后再次 plan 零漂移
  let vars_v1 = crate::edge::resolve_env(&spec, &secrets_v1).unwrap();
  let encoded = encode_env_state("api", &spec, &vars_v1);
  let snap_synced = Snapshot {
    secrets: secrets_v1,
    edge_env: BTreeMap::from([("api".into(), encoded.clone())]),
    ..Default::default()
  };
  let mut b = Builder::default();
  env_items(&mut b, &snap_synced, &desired).unwrap();
  assert!(b.steps.is_empty());

  // 4. 轮换密钥后自动检测差异并重新计划 EdgeSyncEnv
  let snap_rotated = Snapshot {
    secrets: BTreeMap::from([(
      "MY_KEY".into(),
      "super-secret-v2".into(),
    )]),
    edge_env: BTreeMap::from([("api".into(), encoded)]),
    ..Default::default()
  };
  let mut b = Builder::default();
  env_items(&mut b, &snap_rotated, &desired).unwrap();
  assert_eq!(b.steps.len(), 1);
  assert!(matches!(
    &b.steps[0].step,
    Step::EdgeSyncEnv { app } if app == "api"
  ));
}

#[cfg(test)]
#[test]
fn edge_routes_plan_attach_and_detach() {
  // Pages 配置 routes 被拒绝
  let mut pages_world = World::default();
  let pages_spec: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "pages",
    "routes": ["example.test/api/*"],
  }))
  .unwrap();
  assert!(
    crate::edge::validate_app(&pages_world, "site", &pages_spec)
      .is_err()
  );

  // Worker 正常通过，并生成 attach / detach 步骤
  let worker_spec: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "worker",
    "routes": ["example.test/api/*"],
  }))
  .unwrap();
  pages_world.edge_apps.insert(
    "api".into(),
    crate::world::EdgeRow {
      spec: worker_spec,
      version: 1,
    },
  );
  crate::edge::validate_app(
    &pages_world,
    "api",
    &pages_world.edge_apps["api"].spec,
  )
  .unwrap();

  let snap = Snapshot {
    edge_routes: vec![EdgeRouteRow {
      pattern: "example.test/old/*".into(),
      app: "api".into(),
      account: "cf".into(),
      project: "api".into(),
      remote_id: "r1".into(),
    }],
    ..Default::default()
  };
  let mut b = Builder::default();
  route_items(&mut b, &snap, &pages_world);
  assert_eq!(b.steps.len(), 2);
  assert!(matches!(
    &b.steps[0].step,
    Step::EdgeDetachRoute { route } if route.pattern == "example.test/old/*"
  ));
  assert!(matches!(
    &b.steps[1].step,
    Step::EdgeAttachRoute { pattern, app }
      if pattern == "example.test/api/*" && app == "api"
  ));
}

#[cfg(test)]
#[tokio::test]
async fn old_agent_blocks_edge_v2_build_image() {
  let state = crate::rules::tests::test_state();
  state.hub.mock_agent("s1", false, |_| Ok(json!({})));
  let mut snap = Snapshot::default();
  snap.world.servers.insert(
    "s1".into(),
    crate::world::ServerRow {
      settings: Default::default(),
      version: 1,
    },
  );
  let spec: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "pages",
    "builder": "s1",
    "source": {"upload": "a".repeat(64), "build_image": "oven/bun:1-slim"},
  }))
  .unwrap();
  let mut b = Builder::default();
  let err = plan_build(&state, &mut b, &snap, "site", &spec)
    .await
    .unwrap_err();
  assert!(err.message.contains("agent 版本旧"), "{err:?}");

  state.hub.enable_mock_edge_v2("s1");
  let mut b = Builder::default();
  plan_build(&state, &mut b, &snap, "site", &spec)
    .await
    .unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn edge_plan_unifies_domain_key_detects_remote_drift_and_uses_want_account()
 {
  use std::collections::BTreeMap;
  use wharf_api_types::view::EdgeLive;

  // 1. 同一 (hostname, account, kind, project) 仅 app 名不同：统一键判定零重复绑定/解绑。
  let mut desired = World::default();
  desired.edge_apps.insert(
    "site-new".into(),
    crate::world::EdgeRow {
      spec: serde_json::from_value(json!({
        "account": "cf",
        "kind": "pages",
        "project": "docs",
        "domains": ["docs.example.test"],
      }))
      .unwrap(),
      version: 1,
    },
  );
  let base_snap = Snapshot {
    edge_domains: vec![EdgeDomainRow {
      hostname: "docs.example.test".into(),
      app: "site-old".into(),
      account: "cf".into(),
      kind: "pages".into(),
      project: "docs".into(),
    }],
    ..Default::default()
  };
  let mut b = Builder::default();
  domain_items(&mut b, &base_snap, &desired).await.unwrap();
  assert!(b.steps.is_empty(), "{:?}", b.steps);

  // 2. 缓存显示远端已解绑该域名时，规划漂移重绑。
  let mut drifted_snap = base_snap;
  drifted_snap.edge_cache = BTreeMap::from([(
    "site-new".into(),
    crate::edge_sync::AppCache {
      target: "cf/pages/docs".into(),
      live: EdgeLive {
        exists: true,
        url: None,
        deployed_at: None,
        deployed_by: None,
        error: None,
        checked_at: chrono::Utc::now(),
      },
      versions: vec![],
      domains: Some(vec![]),
      account_id: None,
    },
  )]);
  let mut b = Builder::default();
  domain_items(&mut b, &drifted_snap, &desired).await.unwrap();
  assert_eq!(b.steps.len(), 1);
  assert!(b.items[0].reason.contains("漂移"));
  assert!(matches!(
    &b.steps[0].step,
    Step::EdgeAttach { hostname, app, .. }
      if hostname == "docs.example.test" && app == "site-new"
  ));

  // 3. worker_dns 严格按 want.account 查账号，不跨账号误用他账号且不静默跳过。
  let mut worker_world = World::default();
  worker_world.edge_apps.insert(
    "api".into(),
    crate::world::EdgeRow {
      spec: serde_json::from_value(json!({
        "account": "cf-missing",
        "kind": "worker",
        "domains": ["api.example.test"],
      }))
      .unwrap(),
      version: 1,
    },
  );
  let snap_other = Snapshot {
    accounts: vec![crate::db::AccountRow {
      display_name: None,
      name: "cf-other".into(),
      kind: "cloudflare".into(),
      token: "tok".into(),
      zones: vec!["example.test".into()],
      warnings: vec![],
      updated_at: 0,
    }],
    ..Default::default()
  };
  let mut b = Builder::default();
  let err = domain_items(&mut b, &snap_other, &worker_world)
    .await
    .unwrap_err();
  assert!(err.message.contains("cf-missing"), "{err:?}");
}

#[cfg(test)]
#[test]
fn edge_crons_plan_sync_and_zero_drift() {
  use std::collections::BTreeMap;

  // 1. 存量空 crons 应用零漂移
  let mut world = World::default();
  world.edge_apps.insert(
    "api".into(),
    crate::world::EdgeRow {
      spec: serde_json::from_value(json!({
        "account": "cf", "kind": "worker",
      }))
      .unwrap(),
      version: 1,
    },
  );
  let mut b = Builder::default();
  cron_items(&mut b, &Snapshot::default(), &world);
  assert!(b.steps.is_empty());

  // 2. Pages 配置 crons 或非法 cron 被校验拒绝
  let pages_bad: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "pages",
    "crons": ["*/5 * * * *"],
  }))
  .unwrap();
  assert!(
    crate::edge::validate_app(&world, "site", &pages_bad).is_err()
  );

  let invalid_cron: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "worker",
    "crons": ["99 * * * *"],
  }))
  .unwrap();
  assert!(
    crate::edge::validate_app(&world, "api", &invalid_cron).is_err()
  );

  // 3. 合法 cron 生成 Step::EdgeSyncCrons；写入同步状态后零漂移
  let with_cron: EdgeAppSpec = serde_json::from_value(json!({
    "account": "cf",
    "kind": "worker",
    "crons": ["*/5 * * * *"],
  }))
  .unwrap();
  crate::edge::validate_app(&world, "api", &with_cron).unwrap();
  world.edge_apps.get_mut("api").unwrap().spec = with_cron;
  let mut b = Builder::default();
  cron_items(&mut b, &Snapshot::default(), &world);
  assert_eq!(b.steps.len(), 1);
  assert!(matches!(
    &b.steps[0].step,
    Step::EdgeSyncCrons { app } if app == "api"
  ));

  let encoded = encode_crons_state(&["*/5 * * * *".into()]);
  let snap_synced = Snapshot {
    edge_crons: BTreeMap::from([("api".into(), encoded)]),
    ..Default::default()
  };
  let mut b = Builder::default();
  cron_items(&mut b, &snap_synced, &world);
  assert!(b.steps.is_empty());

  // 4. 清空 crons 后产出删除计划项
  world.edge_apps.get_mut("api").unwrap().spec.crons.clear();
  let mut b = Builder::default();
  cron_items(&mut b, &snap_synced, &world);
  assert_eq!(b.steps.len(), 1);
  assert_eq!(b.items[0].action, Action::Delete);
}
