//! 引用、拓扑和搜索的只读查询。

use std::{collections::BTreeSet, sync::Arc};

use axum::{
  Json,
  extract::{Query, State},
};
use serde::Deserialize;
use wharf_api_types::{
  ApiError,
  references::{
    SecretMode, account_ref, parse_placeholder, parse_service_ref,
    placeholders,
  },
  spec::{BuildSource, RouteSpec, Source},
  view::{
    Perm, RefHit, RefReport, SearchHit, SearchResponse, TaskKind,
    TaskSpec, TreeView,
  },
};

use crate::{
  api::ApiResult,
  auth::Auth,
  missing_refs::{service_secret_texts, service_texts, task_texts},
  snapshot::{self, Snapshot},
  state::AppState,
  token_scope,
};

mod tree;

use tree::build_tree;

type Tasks = Vec<(String, TaskSpec, i64)>;

#[derive(Deserialize)]
pub struct RefQuery {
  target: String,
}

#[derive(Default, Deserialize)]
pub struct TreeQuery {
  target: Option<String>,
  server: Option<String>,
  service: Option<String>,
  route: Option<String>,
  gateway: Option<String>,
}

#[derive(Deserialize)]
pub struct SearchQuery {
  q: String,
  kind: Option<String>,
  limit: Option<usize>,
}

pub async fn refs(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<RefQuery>,
) -> ApiResult<RefReport> {
  auth.require(Perm::Read)?;
  let (kind, name) = parse_target(&q.target)?;
  if kind == "var" {
    crate::variables::require_global(&auth)?;
  }
  if kind == "public_service" {
    crate::public_services::require_unscoped(&auth)?;
  }
  let snap = snapshot::load_inner(&s.db).await?;
  let tasks = s.db.call(|c| crate::tasks::load_rows(c)).await?;
  let mut report =
    collect_refs(&snap, &tasks, auth.services.as_ref(), kind, name);
  if auth.services.is_none()
    && matches!(kind, "server" | "service" | "route" | "gateway")
  {
    let name = report.name.clone();
    let hits = s.db.call(move |c| alert_refs(c, kind, &name)).await?;
    report.refs.extend(hits);
  }
  if kind == "secret"
    && !(auth.services.is_some()
      && (crate::secret_policy::is_system_secret(&report.name)
        || crate::secret_policy::is_managed_secret(&report.name)))
  {
    let secret = report.name.clone();
    let services = s
      .db
      .call(move |c| crate::deploy_hook::secret_refs(c, &secret))
      .await?;
    for svc in services {
      if visible(auth.services.as_ref(), &svc) {
        report.refs.push(RefHit {
          kind: "deploy_hook".into(),
          name: svc,
          field: "secret".into(),
          relation: "uses_secret".into(),
          detail: None,
        });
      }
    }
    if auth.services.is_none() {
      let secret = report.name.clone();
      let hosts = s
        .db
        .call(move |c| crate::registry_creds::secret_refs(c, &secret))
        .await?;
      for host in hosts {
        report.refs.push(RefHit {
          kind: "registry".into(),
          name: host,
          field: "secret".into(),
          relation: "uses_secret".into(),
          detail: None,
        });
      }
      let secret = report.name.clone();
      let pubsvc_refs = s
        .db
        .call(move |c| {
          crate::public_services::secret_refs(c, &secret)
        })
        .await?;
      for provider in pubsvc_refs.providers {
        report.refs.push(RefHit {
          kind: "public_service".into(),
          name: provider,
          field: "config".into(),
          relation: "uses_secret".into(),
          detail: None,
        });
      }
      for (provider, svc) in pubsvc_refs.bindings {
        report.refs.push(RefHit {
          kind: "public_service_binding".into(),
          name: format!("{provider}/{svc}"),
          field: "secrets".into(),
          relation: "owns_secret".into(),
          detail: None,
        });
      }
    }
  }
  if auth.services.is_none() && kind == "route" {
    let host = report.name.clone();
    let gate_keys: Vec<String> = s.db.call(move |c| {
      let mut stmt = c.prepare(
        "SELECT name FROM gate_keys WHERE EXISTS (SELECT 1 FROM json_each(gate_keys.hosts) WHERE value = ?1) ORDER BY name"
      ).map_err(crate::db::sql_err)?;
      stmt.query_map([host], |r| r.get(0)).and_then(Iterator::collect).map_err(crate::db::sql_err)
    }).await?;
    report.refs.extend(gate_keys.into_iter().map(|name| RefHit {
      kind: "gate_key".into(),
      name,
      field: "hosts".into(),
      relation: "authorizes".into(),
      detail: None,
    }));
    report.refs.extend(
      snap
        .world
        .bookmarks
        .iter()
        .filter(|(_, b)| {
          reqwest::Url::parse(&b.spec.url).is_ok_and(|url| {
            url.host_str() == Some(report.name.as_str())
          })
        })
        .map(|(name, _)| RefHit {
          kind: "bookmark".into(),
          name: name.clone(),
          field: "url".into(),
          relation: "links_to".into(),
          detail: None,
        }),
    );
  }
  report.count = report.refs.len();
  report.refs.sort_by(|a, b| {
    (&a.kind, &a.name, &a.field).cmp(&(&b.kind, &b.name, &b.field))
  });
  Ok(Json(report))
}

fn alert_refs(
  c: &rusqlite::Connection,
  kind: &str,
  name: &str,
) -> Result<Vec<RefHit>, ApiError> {
  use crate::db::sql_err;
  let mut hits = Vec::new();
  let mut add = |name: String, field: &str| {
    hits.push(RefHit {
      kind: "alert".into(),
      name,
      field: field.into(),
      relation: "monitors".into(),
      detail: None,
    })
  };
  let mut stmt = c
    .prepare("SELECT name, service FROM alert_custom_rules")
    .map_err(sql_err)?;
  let custom = stmt
    .query_map([], |r| {
      Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })
    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
    .map_err(sql_err)?;
  if kind == "service" {
    for (rule, _) in
      custom.iter().filter(|(_, service)| service == name)
    {
      add(rule.clone(), "custom.service");
    }
    let mut stmt = c
      .prepare(
        "SELECT rule FROM alert_service_overrides WHERE service = ?",
      )
      .map_err(sql_err)?;
    for row in
      stmt.query_map([name], |r| r.get(0)).map_err(sql_err)?
    {
      add(row.map_err(sql_err)?, "override.service");
    }
  }
  let mut stmt = c.prepare("SELECT id, source_rule, source_subject, target_rule, target_subject FROM alert_suppressions").map_err(sql_err)?;
  let rows = stmt
    .query_map([], |r| {
      Ok((
        r.get::<_, i64>(0)?,
        r.get::<_, String>(1)?,
        r.get::<_, Option<String>>(2)?,
        r.get::<_, String>(3)?,
        r.get::<_, Option<String>>(4)?,
      ))
    })
    .map_err(sql_err)?;
  for row in rows {
    let (id, source, a, target, b) = row.map_err(sql_err)?;
    for (rule, subject, field) in
      [(source, a, "source_subject"), (target, b, "target_subject")]
    {
      if let Some(subject) = subject
        && crate::rules::subject_resources(
          &rule,
          &subject,
          custom.iter().any(|(r, _)| r == &rule),
        )
        .into_iter()
        .any(|(resource, subject)| {
          resource == kind && subject == name
        })
      {
        add(format!("suppression/{id}"), field);
      }
    }
  }
  Ok(hits)
}

pub async fn tree(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<TreeQuery>,
) -> ApiResult<TreeView> {
  auth.require(Perm::Read)?;
  let snap = snapshot::load_inner(&s.db).await?;
  let live = crate::views::cached_live(&s, &snap.world).await;
  Ok(Json(build_tree(&snap, auth.services.as_ref(), &q, &live)?))
}

pub async fn search(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Query(q): Query<SearchQuery>,
) -> ApiResult<SearchResponse> {
  auth.require(Perm::Read)?;
  if !(1..=128).contains(&q.q.trim().chars().count()) {
    return Err(
      ApiError::invalid("搜索关键词须为 1 到 128 个字符").into(),
    );
  }
  let snap = snapshot::load_inner(&s.db).await?;
  let (tasks, global_note, kb_rows, recipes) = s
    .db
    .call(|c| {
      Ok((
        crate::tasks::load_rows(c)?,
        crate::notes::load_global_note(c)?.0,
        crate::knowledge::load_search_rows(c)?,
        crate::recipes::load_search_rows(c)?,
      ))
    })
    .await?;
  Ok(Json(search_snapshot_with_all(
    &snap,
    &tasks,
    global_note.as_deref(),
    &kb_rows,
    &recipes,
    auth.services.as_ref(),
    &q,
  )))
}

fn parse_target(
  target: &str,
) -> Result<(&'static str, &str), ApiError> {
  let (kind, name) = target
    .strip_prefix("path:")
    .map(|p| ("path", p))
    .or_else(|| target.split_once('/'))
    .filter(|(_, name)| !name.is_empty())
    .ok_or_else(|| {
      ApiError::invalid("引用目标应写成 类型/名称，例如 service/db")
    })?;
  let kind = match kind {
    "srv" | "server" => "server",
    "svc" | "service" => "service",
    "gw" | "gateway" => "gateway",
    "sec" | "secret" => "secret",
    "acc" | "account" => "account",
    "app_account" | "sso_account" => "app_account",
    "rt" | "route" => "route",
    "path" => "path",
    "var" => "var",
    "pubsvc" | "public_service" => "public_service",
    _ => return Err(ApiError::invalid("不支持的引用目标类型")),
  };
  Ok((kind, name))
}

fn visible(scope: Option<&BTreeSet<String>>, name: &str) -> bool {
  scope.is_none_or(|allowed| allowed.contains(name))
}

fn route_visible(
  scope: Option<&BTreeSet<String>>,
  route: &RouteSpec,
) -> bool {
  scope.is_none_or(|allowed| {
    token_scope::route_spec_in_scope(allowed, route)
  })
}

fn task_visible(
  scope: Option<&BTreeSet<String>>,
  how: &TaskKind,
) -> bool {
  scope.is_none_or(|allowed| {
    how.service().is_some_and(|s| allowed.contains(s))
  })
}

fn secret_matches(text: &str, name: &str) -> bool {
  placeholders(text).any(|p| {
    parse_placeholder(p, false)
      .ok()
      .flatten()
      .is_some_and(|p| p.name == name && p.mode != SecretMode::File)
  })
}

pub(crate) fn direct_dependents_with_pubsvc(
  world: &crate::world::World,
  pubsvcs: &std::collections::BTreeMap<
    String,
    crate::public_services::PublicServiceRow,
  >,
  bindings: &[crate::public_services::PublicServiceBindingRow],
  target: &str,
) -> std::collections::BTreeSet<wharf_api_types::plan::Dependent> {
  use wharf_api_types::plan::{Dependent, DependentDisposition};
  let mut out = std::collections::BTreeSet::new();
  let mut add = |address: String,
                 kind: &str,
                 field: String,
                 note: Option<String>| {
    out.insert(Dependent {
      address,
      kind: kind.into(),
      field,
      disposition: DependentDisposition::Retained,
      note,
    });
  };
  for (service, row) in &world.services {
    if service == target {
      continue;
    }
    let address = format!("service/{service}");
    for (field, text) in service_texts(&row.spec) {
      if placeholders(text)
        .filter_map(parse_service_ref)
        .any(|r| r.service == target)
      {
        add(address.clone(), "service_ref", field, None);
      }
    }
    for v in &row.spec.volumes {
      if v
        .from_service
        .as_deref()
        .and_then(|raw| crate::shared_volumes::parse_ref(raw).ok())
        .is_some_and(|(owner, _)| owner == target)
      {
        add(
          address.clone(),
          "shared_volume",
          format!("volume:{}", v.name),
          None,
        );
      }
    }
    for (key, wait) in &row.spec.wait_for {
      if wait.service() == Some(target) {
        add(
          address.clone(),
          "wait_for",
          format!("wait_for.{key}"),
          None,
        );
      }
    }
    if let Some(remark) = row.spec.links.get(target) {
      add(
        address.clone(),
        "service_link",
        format!("links.{target}"),
        (!remark.is_empty()).then(|| remark.clone()),
      );
    }
  }
  for (host, row) in &world.routes {
    let address = format!("route/{host}");
    if row.spec.service == target {
      add(address.clone(), "route_target", "service".into(), None);
    }
    for path in &row.spec.paths {
      if path.service.as_deref() == Some(target) {
        add(
          address.clone(),
          "route_target",
          format!("paths[{}]", path.path),
          None,
        );
      }
    }
  }
  for (name, row) in &world.gateways {
    for rule in &row.spec.layer4 {
      if rule.service.as_deref() == Some(target) {
        add(
          format!("gateway/{name}"),
          "layer4",
          format!("layer4:{}", rule.listen),
          None,
        );
      }
    }
  }
  for ps in pubsvcs.values() {
    if ps.service_name() == Some(target) {
      for b in bindings {
        if b.provider == ps.name && b.service != target {
          add(
            format!("service/{}", b.service),
            "public_service",
            format!("pubsvc:{}", ps.name),
            None,
          );
        }
      }
    }
  }
  out
}

pub(crate) fn dependent_visible(
  world: &crate::world::World,
  allowed: &BTreeSet<String>,
  address: &str,
) -> bool {
  match address.split_once('/') {
    Some(("service", name)) => allowed.contains(name),
    Some(("route", name)) => world
      .routes
      .get(name)
      .is_some_and(|route| route_visible(Some(allowed), &route.spec)),
    _ => false,
  }
}

fn collect_refs(
  snap: &Snapshot,
  tasks: &Tasks,
  scope: Option<&BTreeSet<String>>,
  kind: &str,
  name: &str,
) -> RefReport {
  let world = &snap.world;
  let route_name = (kind == "route")
    .then(|| crate::world::normalize_route_hostname(name).ok())
    .flatten();
  let name = route_name.as_deref().unwrap_or(name);
  let mut hits = Vec::new();
  if kind == "service" {
    for dep in direct_dependents_with_pubsvc(
      world,
      &snap.public_services,
      &snap.public_service_bindings,
      name,
    ) {
      if dep.kind == "service_link" && !visible(scope, name) {
        continue;
      }
      if scope.is_none_or(|allowed| {
        dependent_visible(world, allowed, &dep.address)
      }) && let Some((dep_kind, resource)) =
        dep.address.split_once('/')
      {
        hits.push(RefHit {
          kind: dep_kind.into(),
          name: resource.into(),
          field: dep.field,
          relation: dep.kind,
          detail: dep.note,
        });
      }
    }
  }
  let mut add =
    |kind: &str, name: &str, field: &str, relation: &str| {
      hits.push(RefHit {
        kind: kind.into(),
        name: name.into(),
        field: field.into(),
        relation: relation.into(),
        detail: None,
      });
    };
  if kind == "service" && scope.is_none() {
    for ps in snap.public_services.values() {
      if ps.service_name() == Some(name) {
        add("public_service", &ps.name, "source.service", "provides");
      }
    }
  }
  if kind == "public_service" && scope.is_none() {
    if let Some(ps) = snap.public_services.get(name)
      && let Some(svc) = ps.service_name()
    {
      add("service", svc, "source.service", "provided_by");
    }
    for b in &snap.public_service_bindings {
      if b.provider == name {
        add("service", &b.service, "pubsvc", "consumes");
      }
    }
  }
  let hidden_secret = scope.is_some()
    && kind == "secret"
    && (crate::secret_policy::is_system_secret(name)
      || crate::secret_policy::is_managed_secret(name));
  for (service, row) in &world.services {
    if hidden_secret {
      break;
    }
    if !visible(scope, service) {
      continue;
    }
    let spec = &row.spec;
    match kind {
      "var" if scope.is_none() => {
        for (field, text) in service_texts(spec) {
          if placeholders(text).any(|p| {
            wharf_api_types::references::parse_public_ref(p, false)
              == Some(wharf_api_types::references::PublicRef::Var(
                name,
              ))
          }) {
            add("service", service, &field, "uses_var");
          }
        }
      }
      "secret" | "app_account" => {
        for (field, text) in service_secret_texts(spec) {
          let used = placeholders(text)
            .filter_map(|p| {
              parse_placeholder(p, !field.starts_with("monitor."))
                .ok()
                .flatten()
            })
            .any(|p| {
              if kind == "secret" {
                p.name == name
                  && account_ref(p.name).is_none()
                  && (field.starts_with("monitor.")
                    || p.mode != SecretMode::Plain
                    || wharf_api_types::references::parse_public_ref(
                      p.name,
                      spec.self_refs,
                    )
                    .is_none())
                  && (!field.starts_with("monitor.")
                    || p.mode != SecretMode::File)
              } else {
                account_ref(p.name) == Some(name)
              }
            });
          if used {
            add(
              "service",
              service,
              &field,
              if kind == "secret" {
                "uses_secret"
              } else {
                "uses_account"
              },
            );
          }
        }
        if kind == "secret"
          && let Source::Build(BuildSource { git: Some(git), .. }) =
            &spec.source
          && git.token_secret.as_deref() == Some(name)
        {
          add(
            "service",
            service,
            "source.build.git.token_secret",
            "uses_secret",
          );
        }
        if kind == "secret"
          && let Source::Build(build) = &spec.source
        {
          for (id, secret) in &build.build_secrets {
            if secret == name {
              add(
                "service",
                service,
                &format!("source.build.build_secrets.{id}"),
                "uses_secret",
              );
            }
          }
        }
      }
      "server" => {
        if spec.server == name {
          add("service", service, "server", "hosts");
        }
        if spec.backup.as_ref().is_some_and(|b| b.to == name) {
          add("service", service, "backup.to", "backup_target");
        }
      }
      "path" => {
        for mount in crate::data::mounts(service, spec) {
          if mount.source == name || mount.target == name {
            add(
              "service",
              service,
              &format!("volume:{}", mount.target),
              "mount",
            );
          }
        }
      }
      _ => {}
    }
  }
  for (host, row) in &world.routes {
    if hidden_secret {
      break;
    }
    let spec = &row.spec;
    if !route_visible(scope, spec) {
      continue;
    }
    match kind {
      "gateway" => {
        let gateway = if scope.is_none() {
          world.route_gateway(spec)
        } else {
          spec.gateway.as_deref()
        };
        if gateway == Some(name) {
          add("route", host, "gateway", "route_gateway");
        }
        if spec.backup_gateway.as_deref() == Some(name) {
          add("route", host, "backup_gateway", "backup_gateway");
        }
      }
      "secret" => {
        if spec.auth && crate::render::route_auth_secret(host) == name
        {
          add("route", host, "auth", "uses_secret");
        }
        if spec
          .sso
          .as_ref()
          .and_then(|s| s.login.as_ref())
          .is_some_and(|login| {
            crate::sso_login::secret_refs(login).contains(name)
          })
        {
          add("route", host, "sso.login", "uses_secret");
        }
        if spec.tls_cert.as_deref() == Some(name) {
          add("route", host, "tls_cert", "uses_secret");
        }
        if spec.tls_key.as_deref() == Some(name) {
          add("route", host, "tls_key", "uses_secret");
        }
      }
      _ => {}
    }
  }
  for (task, spec, _) in tasks {
    if hidden_secret || !task_visible(scope, &spec.how) {
      continue;
    }
    let binding = if matches!(spec.how, TaskKind::Action { .. }) {
      "action.service"
    } else {
      "exec.service"
    };
    match kind {
      "service" => {
        if spec.how.service() == Some(name) {
          add("task", task, binding, "runs_on");
        }
        for (field, text) in task_texts(&spec.how) {
          if placeholders(text)
            .filter_map(parse_service_ref)
            .any(|r| r.service == name)
            && visible(scope, name)
          {
            add("task", task, &field, "service_ref");
          }
        }
      }
      "server" if scope.is_none() => match spec.how.service() {
        Some(service)
          if crate::tasks::exec_target(snap, service).ok()
            == Some(name) =>
        {
          add("task", task, binding, "runs_on");
        }
        Some(_) => {}
        _ if spec.server == name => {
          add("task", task, "server", "runs_on")
        }
        _ => {}
      },
      "var" if matches!(spec.how, TaskKind::Action { .. }) => {
        for (field, text) in task_texts(&spec.how) {
          if placeholders(text)
            .any(|v| v.strip_prefix("var:") == Some(name))
          {
            add("task", task, &field, "uses_var");
          }
        }
      }
      "secret" => {
        for (field, text) in task_texts(&spec.how) {
          if secret_matches(text, name) {
            add("task", task, &field, "uses_secret");
          }
        }
      }
      _ => {}
    }
  }
  if scope.is_none() {
    for (gateway, row) in &world.gateways {
      if kind == "server" && row.spec.server == name {
        add("gateway", gateway, "server", "hosts");
      }
      if kind == "account"
        && row.spec.account.as_deref() == Some(name)
      {
        add("gateway", gateway, "account", "uses_account");
      }
      if kind == "service" {
        for rule in &row.spec.layer4 {
          if rule.service.as_deref() == Some(name) {
            add(
              "gateway",
              gateway,
              &format!("layer4:{}", rule.listen),
              "route_target",
            );
          }
        }
      }
      if kind == "secret" {
        if row.spec.tls_cert.as_deref() == Some(name) {
          add("gateway", gateway, "tls_cert", "uses_secret");
        }
        if row.spec.tls_key.as_deref() == Some(name) {
          add("gateway", gateway, "tls_key", "uses_secret");
        }
        if let Some(ca) = &row.spec.acme_ca {
          if ca.eab_kid_secret.as_deref() == Some(name) {
            add(
              "gateway",
              gateway,
              "acme_ca.eab_kid_secret",
              "uses_secret",
            );
          }
          if ca.eab_hmac_secret.as_deref() == Some(name) {
            add(
              "gateway",
              gateway,
              "acme_ca.eab_hmac_secret",
              "uses_secret",
            );
          }
        }
      }
    }
    for (id, row) in &world.dns_records {
      if kind == "server" && row.spec.server_ref() == Some(name) {
        add("dns", id, "content", "points_to_server");
      }
      if kind == "account"
        && snap
          .account_for(&row.spec.hostname)
          .is_some_and(|(a, _)| a.name == name)
      {
        add("dns", id, "hostname", "uses_account");
      }
    }
    for (server, row) in &world.servers {
      if kind == "server"
        && crate::egress::via_candidates(&row.settings)
          .any(|exit| exit == name)
      {
        add("server", server, "via", "via");
      }
      if kind == "secret" {
        for (registry, values) in &row.settings.registry_mirrors {
          if values.iter().any(|v| secret_matches(v, name)) {
            add(
              "server",
              server,
              &format!("registry_mirrors.{registry}"),
              "uses_secret",
            );
          }
        }
        if row
          .settings
          .github_mirror
          .as_deref()
          .is_some_and(|v| secret_matches(v, name))
        {
          add("server", server, "github_mirror", "uses_secret");
        }
      }
    }
    for (app, row) in &world.edge_apps {
      let spec = &row.spec;
      if kind == "server" && spec.builder.as_deref() == Some(name) {
        add("edge", app, "builder", "runs_on");
      }
      if kind == "account" && spec.account == name {
        add("edge", app, "account", "uses_account");
      }
      if kind == "secret"
        && spec
          .source
          .as_ref()
          .and_then(|s| s.git.as_ref())
          .and_then(|g| g.token_secret.as_deref())
          == Some(name)
      {
        add("edge", app, "source.git.token_secret", "uses_secret");
      }
      if kind == "secret"
        && crate::secret_policy::edge_env_secret_refs(spec)
          .any(|s| s == name)
      {
        add("edge", app, "env", "uses_secret");
      }
    }
    for (account, host) in &snap.account_links {
      if kind == "route" && host == name {
        add("app_account", account, "domains", "linked_domain");
      }
      if kind == "app_account" && account == name {
        add("route", host, "app_accounts", "uses_account");
      }
    }
    if kind == "secret"
      && let Some(services) = snap.secret_restrictions.get(name)
    {
      for service in services {
        add(
          "secret_restriction",
          service,
          "allowed_services",
          "allowed",
        );
      }
    }
  }
  hits.sort_by(|a, b| {
    (&a.kind, &a.name, &a.field).cmp(&(&b.kind, &b.name, &b.field))
  });
  hits.dedup_by(|a, b| {
    a.kind == b.kind
      && a.name == b.name
      && a.field == b.field
      && a.relation == b.relation
  });
  let discoverable = scope.is_none() || !hits.is_empty();
  let exists = match kind {
    "var" => scope.is_none() && world.vars.contains_key(name),
    "server" => discoverable && world.servers.contains_key(name),
    "service" => {
      (discoverable || visible(scope, name))
        && world.services.contains_key(name)
    }
    "gateway" => discoverable && world.gateways.contains_key(name),
    "route" => world
      .routes
      .get(name)
      .is_some_and(|row| route_visible(scope, &row.spec)),
    "secret" => {
      !hidden_secret
        && discoverable
        && snap.secrets.contains_key(name)
    }
    "account" => {
      scope.is_none() && snap.accounts.iter().any(|a| a.name == name)
    }
    "app_account" => {
      discoverable && snap.app_account_names.contains(name)
    }
    _ => !hits.is_empty(),
  };
  let removable = kind == "secret"
    && exists
    && scope.is_none()
    && hits.is_empty()
    && !crate::secret_policy::is_managed_secret(name)
    && !crate::secret_policy::is_system_secret(name);
  RefReport {
    kind: kind.into(),
    name: name.into(),
    exists,
    count: hits.len(),
    refs: hits,
    complete: scope.is_none(),
    removable,
  }
}

fn env_reference(text: &str) -> bool {
  text
    .strip_prefix("[[")
    .and_then(|s| s.strip_suffix("]]"))
    .is_some_and(|raw| {
      parse_placeholder(raw, true).is_ok_and(|p| p.is_some())
        || parse_service_ref(raw).is_some()
    })
}

#[cfg(test)]
fn search_snapshot(
  snap: &Snapshot,
  tasks: &Tasks,
  scope: Option<&BTreeSet<String>>,
  q: &SearchQuery,
) -> SearchResponse {
  search_snapshot_with_kb(snap, tasks, None, &[], scope, q)
}

#[cfg(test)]
fn search_snapshot_with_global(
  snap: &Snapshot,
  tasks: &Tasks,
  global_note: Option<&str>,
  scope: Option<&BTreeSet<String>>,
  q: &SearchQuery,
) -> SearchResponse {
  search_snapshot_with_kb(snap, tasks, global_note, &[], scope, q)
}

#[cfg(test)]
fn search_snapshot_with_kb(
  snap: &Snapshot,
  tasks: &Tasks,
  global_note: Option<&str>,
  kb_rows: &[crate::knowledge::KbSearchRow],
  scope: Option<&BTreeSet<String>>,
  q: &SearchQuery,
) -> SearchResponse {
  search_snapshot_with_all(
    snap,
    tasks,
    global_note,
    kb_rows,
    &[],
    scope,
    q,
  )
}

fn search_snapshot_with_all(
  snap: &Snapshot,
  tasks: &Tasks,
  global_note: Option<&str>,
  kb_rows: &[crate::knowledge::KbSearchRow],
  recipes: &[crate::recipes::RecipeSearchRow],
  scope: Option<&BTreeSet<String>>,
  q: &SearchQuery,
) -> SearchResponse {
  let world = &snap.world;
  let needle = q.q.trim().to_lowercase();
  let limit = q.limit.unwrap_or(50).clamp(1, 200);
  let mut hits = Vec::new();
  let mut total = 0;
  let mut add = |kind: &str, name: &str, field: &str, text: &str| {
    if q.kind.as_deref().is_some_and(|k| k != kind) {
      return;
    }
    for line in text
      .lines()
      .filter(|line| !line.trim_start().starts_with("wharf-enc:v1:"))
    {
      let clean = if field.starts_with("env.")
        && line
          .split_once('=')
          .is_some_and(|(_, value)| env_reference(value))
      {
        crate::log_redact::redact_text_with(line, &snap.log_values)
      } else {
        crate::log_redact::redact_text_with(
          &crate::redact::redact_command(line),
          &snap.log_values,
        )
      };
      let text = clean.to_lowercase();
      if !text.contains(&needle) {
        continue;
      }
      total += 1;
      if hits.len() < limit {
        let start = text.find(&needle).unwrap_or(0);
        let offset = text[..start].chars().count().saturating_sub(24);
        hits.push(SearchHit {
          kind: kind.into(),
          name: name.into(),
          field: field.into(),
          match_text: clean.chars().skip(offset).take(120).collect(),
        });
      }
      break;
    }
  };
  let mut related = BTreeSet::new();
  for (service, row) in &world.services {
    if !visible(scope, service) {
      continue;
    }
    add("service", service, "name", service);
    if let Some(note) = snap.notes.get(service) {
      add("service", service, "note", note);
    }
    for port in &row.spec.ports {
      add(
        "service",
        service,
        "ports",
        &port.container.map_or_else(
          || port.name.clone(),
          |n| format!("{}={n}", port.name),
        ),
      );
    }
    for (field, text) in service_texts(&row.spec) {
      if let Some(key) = field.strip_prefix("env.") {
        let sensitive =
          wharf_api_types::secret_detect::is_sensitive_env_key(key)
            || crate::redact::is_sensitive_env_key(key)
            || wharf_api_types::secret_detect::detect_secret_value(
              text,
            )
            .is_some();
        let value = if sensitive && !env_reference(text) {
          "***"
        } else {
          text
        };
        add("service", service, &field, &format!("{key}={value}"));
      } else if let Some(path) = field.strip_prefix("file:") {
        add("service", service, &field, &format!("{path}\n{text}"));
      } else {
        add("service", service, &field, text);
      }
    }
    for (target, remark) in &row.spec.links {
      if !visible(scope, target) {
        continue;
      }
      let text = if remark.is_empty() {
        target.clone()
      } else {
        format!("{target} {remark}")
      };
      add("service", service, &format!("links.{target}"), &text);
    }
    if scope.is_some() {
      related.extend(snap.secrets.keys().filter(|name| {
        crate::secret_policy::service_uses_secret(&row.spec, name)
      }));
    }
  }
  for (host, row) in &world.routes {
    if !route_visible(scope, &row.spec) {
      continue;
    }
    add("route", host, "hostname", host);
    if let Some(note) = snap.route_notes.get(host) {
      add("route", host, "note", note);
    }
    if scope.is_none()
      && let Some(caddy) = &row.spec.caddy
    {
      add("route", host, "caddy", caddy);
    }
  }
  for (name, spec, _) in tasks {
    if task_visible(scope, &spec.how) {
      add("task", name, "name", name);
      if let TaskKind::Script { code, .. } = &spec.how {
        add("task", name, "code", code);
      }
      if scope.is_some() {
        related.extend(snap.secrets.keys().filter(|name| {
          task_texts(&spec.how).any(|(_, t)| secret_matches(t, name))
        }));
      }
    }
  }
  for name in snap.secrets.keys() {
    if scope.is_none()
      || related.contains(name)
        && !crate::secret_policy::is_system_secret(name)
        && !crate::secret_policy::is_managed_secret(name)
    {
      add("secret", name, "name", name);
    }
  }
  if scope.is_none() {
    for name in world.servers.keys() {
      add("server", name, "name", name);
      if let Some(note) = snap.server_notes.get(name) {
        add("server", name, "note", note);
      }
    }
    for name in world.gateways.keys() {
      add("gateway", name, "name", name);
    }
    for (name, row) in &world.edge_apps {
      add("edge", name, "name", name);
      for domain in &row.spec.domains {
        add("edge", name, "domains", domain);
      }
      for route in &row.spec.routes {
        add("edge", name, "routes", route);
      }
      for cron in &row.spec.crons {
        add("edge", name, "crons", cron);
      }
    }
    for (id, row) in &world.bookmarks {
      add("bookmark", id, "title", &row.spec.title);
      add(
        "bookmark",
        id,
        "url",
        &crate::redact::redact_command(&row.spec.url),
      );
    }
    if let Some(note) = global_note {
      add("note", "global", "note", note);
    }
    for recipe in recipes {
      add("recipe", &recipe.name, "name", &recipe.name);
      if !recipe.title.is_empty() {
        add("recipe", &recipe.name, "title", &recipe.title);
      }
      if !recipe.description.is_empty() {
        add(
          "recipe",
          &recipe.name,
          "description",
          &recipe.description,
        );
      }
      for tag in &recipe.tags {
        add("recipe", &recipe.name, "tags", tag);
      }
      if let Some(image) = &recipe.image {
        add("recipe", &recipe.name, "image", image);
      }
      if !recipe.note.is_empty() {
        add("recipe", &recipe.name, "note", &recipe.note);
      }
    }
    for ps in snap.public_services.values() {
      add("public_service", &ps.name, "name", &ps.name);
      add("public_service", &ps.name, "kind", ps.kind.as_str());
      if let Some(svc) = ps.service_name() {
        add("public_service", &ps.name, "service", svc);
      }
      if !ps.note.is_empty() {
        add("public_service", &ps.name, "note", &ps.note);
      }
    }
  }
  for row in kb_rows {
    let visible = match scope {
      None => true,
      Some(_) if row.kind == "error_hint" => false,
      Some(allowed) => match row.target_kind.as_str() {
        "service" => allowed.contains(&row.target_name),
        "route" => {
          world.routes.get(&row.target_name).is_some_and(|r| {
            crate::token_scope::route_spec_in_scope(allowed, &r.spec)
          })
        }
        _ => false,
      },
    };
    if !visible {
      continue;
    }
    for (field, text) in &row.fields {
      if !text.is_empty() {
        add(row.kind, &row.id, field, text);
      }
    }
  }
  SearchResponse { total, hits }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  fn seeded() -> Snapshot {
    let mut snap = Snapshot::default();
    for name in ["s1", "s2", "s3"] {
      snap.world.servers.insert(
        name.into(),
        crate::world::ServerRow {
          settings: Default::default(),
          version: 0,
        },
      );
    }
    let fleet = serde_json::from_value(json!({
      "services": {
        "db": {"server":"s3","source":{"image":"db:1"},"ports":[{"name":"http","container":80}],"volumes":[{"name":"data","target":"/data"}]},
        "api": {"server":"s3","source":{"image":"app:1"},"ports":[{"name":"http","container":80}],
          "backup":{"to":"s2"},"env":{"REDIS_HOST":"100.64.0.9","API_SECRET":"fixture-private-999"},
          "files":[{"path":"/etc/app.conf","content":"[[@db]]"}]},
        "worker": {"server":"s3","source":{"image":"app:1"},"volumes":[{"name":"data","target":"/data","from_service":"db:data"}]}
      },
      "gateways": {
        "edge": {"kind":"caddy","server":"s1","default":true},
        "cf": {"kind":"caddy","server":"s2"}
      },
      "routes": [{"hostname":"api.example.test","service":"api","gateway":"edge","backup_gateway":"cf"}]
    })).unwrap();
    snap.world.merge_with(&fleet).unwrap();
    snap.notes.insert(
      "api".into(),
      "公开备注\nwharf-enc:v1:fixture-cipher".into(),
    );
    snap
  }

  #[test]
  fn scoped_refs_hide_default_gateway_and_system_secrets_and_skip_invalid_refs()
   {
    let mut snap = seeded();
    let route = &mut snap
      .world
      .routes
      .get_mut("api.example.test")
      .unwrap()
      .spec;
    route.gateway = None;
    route.auth = true;
    let basic_auth =
      crate::render::route_auth_secret(&route.hostname);
    for name in [&basic_auth, "OIDC_SECRET_FIXTURE"] {
      snap
        .secrets
        .insert(name.to_string(), "fixture-value".into());
    }
    snap
      .world
      .services
      .get_mut("api")
      .unwrap()
      .spec
      .env
      .extend([
        ("PASSWORD".into(), "[[account.demo.password]]".into()),
        ("OIDC_KEY".into(), "[[OIDC_SECRET_FIXTURE]]".into()),
      ]);
    let tasks = vec![("fixture".into(), serde_json::from_value(json!({
      "server":"s3","schedule":"","kind":"exec","service":"api","command":"echo [[FILE:FOO]]"
    })).unwrap(), 0)];
    let scope = ["api".into()].into();
    for (kind, name) in [
      ("gateway", "edge"),
      ("secret", &basic_auth),
      ("secret", "OIDC_SECRET_FIXTURE"),
    ] {
      let report =
        collect_refs(&snap, &tasks, Some(&scope), kind, name);
      assert!(!report.exists);
      assert!(report.refs.is_empty());
    }
    for name in ["FOO", "account.demo.password"] {
      assert!(
        collect_refs(&snap, &tasks, None, "secret", name)
          .refs
          .is_empty()
      );
    }
  }

  #[test]
  fn server_refs_resolve_exec_target_after_service_migration() {
    let mut snap = seeded();
    snap.deployed.insert("api".into(), "s3".into());
    let tasks = vec![("moved".into(), serde_json::from_value(json!({
      "server":"s1","schedule":"","kind":"exec","service":"api","command":"true"
    })).unwrap(), 0)];
    assert!(
      collect_refs(&snap, &tasks, None, "server", "s3")
        .refs
        .iter()
        .any(|hit| hit.kind == "task")
    );
    assert!(
      !collect_refs(&snap, &tasks, None, "server", "s1")
        .refs
        .iter()
        .any(|hit| hit.kind == "task")
    );
  }

  #[test]
  fn search_matches_file_path_once_and_preserves_sensitive_env_reference()
   {
    let mut snap = seeded();
    let spec = &mut snap.world.services.get_mut("api").unwrap().spec;
    spec.files[0].content = "app.conf".into();
    spec
      .env
      .insert("DB_PASSWORD".into(), "[[MY_DB_PASS]]".into());
    let search = |q: &str| {
      search_snapshot(
        &snap,
        &vec![],
        None,
        &SearchQuery {
          q: q.into(),
          kind: Some("service".into()),
          limit: None,
        },
      )
    };
    assert_eq!(search("file").total, 0);
    assert_eq!(search("app.conf").total, 1);
    let hits = search("MY_DB_PASS");
    assert_eq!(hits.total, 1);
    assert_eq!(hits.hits[0].match_text, "DB_PASSWORD=[[MY_DB_PASS]]");
  }

  #[test]
  fn tree_normalizes_routes_and_disambiguates_gateway() {
    let mut snap = seeded();
    let edge = snap.world.services["api"].clone();
    snap.world.services.insert("edge".into(), edge);
    let lookup = |q| build_tree(&snap, None, &q, &Default::default());
    for q in [
      TreeQuery {
        target: Some("API.EXAMPLE.TEST".into()),
        ..Default::default()
      },
      TreeQuery {
        route: Some("api.example.test.".into()),
        ..Default::default()
      },
      TreeQuery {
        gateway: Some("edge".into()),
        ..Default::default()
      },
    ] {
      let view = lookup(q).unwrap();
      let route = &view.routes[0];
      assert_eq!(route.hostname, "api.example.test");
      let svc = route.service.as_ref().unwrap();
      assert_eq!(svc.state.as_deref(), Some("unknown"));
      assert_eq!(svc.dependency_details[0].kind, "service_ref");
      assert_eq!(
        svc.dependency_details[0].server.as_deref(),
        Some("s3")
      );
    }
    assert!(
      lookup(TreeQuery {
        target: Some("edge".into()),
        ..Default::default()
      })
      .is_err()
    );
  }

  #[test]
  fn refs_find_file_volume_and_route_with_scope() {
    let mut snap = seeded();
    snap
      .world
      .routes
      .get_mut("api.example.test")
      .unwrap()
      .spec
      .service = "db".into();
    let all = collect_refs(&snap, &vec![], None, "service", "db");
    assert_eq!(all.count, 3);
    let scope = ["api".into()].into();
    let scoped =
      collect_refs(&snap, &vec![], Some(&scope), "service", "db");
    assert_eq!(scoped.count, 1);
    assert_eq!(scoped.refs[0].field, "file:/etc/app.conf");
  }

  #[test]
  fn tree_includes_backup_dependencies_and_server_filter() {
    let snap = seeded();
    let all = build_tree(
      &snap,
      None,
      &TreeQuery::default(),
      &Default::default(),
    )
    .unwrap();
    let route = &all.routes[0];
    assert_eq!(route.gateway.as_ref().unwrap().name, "edge");
    assert_eq!(
      route.backup_gateway.as_ref().unwrap().server.as_deref(),
      Some("s2")
    );
    assert_eq!(route.link.as_deref(), Some("frp"));
    let service = route.service.as_ref().unwrap();
    assert_eq!(service.dependencies, ["db"]);
    assert_eq!(service.backup_to.as_deref(), Some("s2"));
    assert!(all.orphan_services.iter().any(|s| s.name == "db"));
    let filtered = build_tree(
      &snap,
      None,
      &TreeQuery {
        server: Some("s3".into()),
        ..Default::default()
      },
      &Default::default(),
    )
    .unwrap();
    assert_eq!(filtered.servers.len(), 1);
    assert_eq!(filtered.servers[0].name, "s3");
  }

  #[test]
  fn search_excludes_secret_values_and_sealed_notes() {
    let snap = seeded();
    let search = |q: &str| {
      search_snapshot(
        &snap,
        &vec![],
        None,
        &SearchQuery {
          q: q.into(),
          kind: None,
          limit: None,
        },
      )
    };
    assert_eq!(search("REDIS").hits[0].field, "env.REDIS_HOST");
    assert_eq!(search("fixture-private-999").total, 0);
    assert_eq!(search("fixture-cipher").total, 0);
  }

  #[test]
  fn search_includes_global_note_and_skips_sealed() {
    let snap = seeded();
    let note = Some("s1 出口慢\nwharf-enc:v1:SECRET_XYZ");
    let query = |q: &str, scope: Option<&BTreeSet<String>>| {
      search_snapshot_with_global(
        &snap,
        &vec![],
        note,
        scope,
        &SearchQuery {
          q: q.into(),
          kind: None,
          limit: None,
        },
      )
    };
    let hit = query("出口慢", None);
    assert_eq!(hit.total, 1);
    assert_eq!(hit.hits[0].kind, "note");
    assert_eq!(hit.hits[0].name, "global");
    assert_eq!(query("SECRET_XYZ", None).total, 0);
    let scoped: BTreeSet<String> = ["api".into()].into();
    assert_eq!(query("出口慢", Some(&scoped)).total, 0);
  }

  #[test]
  fn search_includes_kb_records_and_respects_scope() {
    let snap = seeded();
    let kb_rows = vec![
      crate::knowledge::KbSearchRow {
        kind: "decision",
        id: "dec_1".into(),
        target_kind: "service".into(),
        target_name: "api".into(),
        fields: vec![("reason", "保留单实例写锁".into())],
      },
      crate::knowledge::KbSearchRow {
        kind: "incident",
        id: "inc_1".into(),
        target_kind: "global".into(),
        target_name: String::new(),
        fields: vec![("title", "集群写锁异常".into())],
      },
      crate::knowledge::KbSearchRow {
        kind: "error_hint",
        id: "hnt_1".into(),
        target_kind: "global".into(),
        target_name: String::new(),
        fields: vec![("hint", "排查写锁占用".into())],
      },
    ];
    let q = SearchQuery {
      q: "写锁".into(),
      kind: None,
      limit: None,
    };
    let full = search_snapshot_with_kb(
      &snap,
      &vec![],
      None,
      &kb_rows,
      None,
      &q,
    );
    assert_eq!(full.total, 3);
    let scoped: BTreeSet<String> = ["api".into()].into();
    let limited = search_snapshot_with_kb(
      &snap,
      &vec![],
      None,
      &kb_rows,
      Some(&scoped),
      &q,
    );
    assert_eq!(limited.total, 1);
    assert_eq!(limited.hits[0].kind, "decision");
    assert_eq!(limited.hits[0].name, "dec_1");
  }

  #[test]
  fn refs_tree_and_search_include_declared_links_and_allow_cycles() {
    let mut snap = seeded();
    snap
      .world
      .services
      .get_mut("api")
      .unwrap()
      .spec
      .links
      .insert("db".into(), "管理面板 SQLite 上游".into());
    snap
      .world
      .services
      .get_mut("db")
      .unwrap()
      .spec
      .links
      .insert("api".into(), "回调通知".into());

    let report = collect_refs(&snap, &vec![], None, "service", "db");
    assert!(report.refs.iter().any(|h| {
      h.kind == "service"
        && h.name == "api"
        && h.field == "links.db"
        && h.relation == "service_link"
        && h.detail.as_deref() == Some("管理面板 SQLite 上游")
    }));
    // spec.files 中的 [[@db]] 也在引用清单中。
    assert!(report.refs.iter().any(|h| {
      h.kind == "service"
        && h.name == "api"
        && h.field == "file:/etc/app.conf"
        && h.relation == "service_ref"
    }));

    // 树视图处理双向循环不死循环，并带出声明关联备注。
    let tree = build_tree(
      &snap,
      None,
      &TreeQuery::default(),
      &Default::default(),
    )
    .unwrap();
    let api_node =
      tree.routes.iter().find_map(|r| r.service.as_ref()).unwrap();
    assert_eq!(api_node.dependencies, vec!["db"]);
    assert!(api_node.dependency_details.iter().any(|d| {
      d.service == "db"
        && d.kind == "service_link"
        && d.note.as_deref() == Some("管理面板 SQLite 上游")
    }));

    // 受限令牌隐藏范围外服务的声明关联与备注。
    let scope = BTreeSet::from(["db".into()]);
    let scoped_refs =
      collect_refs(&snap, &vec![], Some(&scope), "service", "db");
    assert!(scoped_refs.refs.is_empty());
    let scoped_search = search_snapshot(
      &snap,
      &vec![],
      Some(&scope),
      &SearchQuery {
        q: "SQLite".into(),
        kind: None,
        limit: None,
      },
    );
    assert_eq!(scoped_search.total, 0);
  }
}

#[tokio::test]
async fn refs_include_alert_overrides_and_rule_aware_suppressions() {
  let db = crate::db::Db::memory();
  db.call(|c| {
    c.execute("INSERT INTO alert_service_overrides (rule, service) VALUES ('port_down','api')", []).map_err(crate::db::sql_err)?;
    c.execute("INSERT INTO alert_suppressions (source_rule, source_subject, target_rule, target_subject, created_at)
      VALUES ('host_unit_down','s1:db','port_down','api:http',0)", []).map_err(crate::db::sql_err)?;
    let hits = alert_refs(c, "service", "api")?;
    assert_eq!(hits.iter().map(|hit| hit.field.as_str()).collect::<Vec<_>>(), ["override.service", "target_subject"]);
    assert_eq!(alert_refs(c, "server", "s1")?[0].field, "source_subject");
    Ok(())
  }).await.unwrap();
}
