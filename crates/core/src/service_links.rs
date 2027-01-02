//! 显式服务关联（`ServiceSpec.links`）、依赖汇总以及迁移/改名/删除下游影响提醒。

use std::collections::{BTreeMap, BTreeSet};

use wharf_api_types::{
  plan::{Layer, Plan, PlanItem},
  spec::ServiceSpec,
};

use crate::{
  planner::{Step, StepPlan},
  render::Net,
  snapshot::Snapshot,
  world::World,
};

const IMPACT_MARKER: &str = "可能影响下游服务 ";

/// 服务对外展示的依赖列表：`[[@服务]]`、共享卷与声明式关联（去重，不用于启停排序）。
pub(crate) fn uses(spec: &ServiceSpec) -> Vec<String> {
  let mut out = crate::shared_volumes::uses(spec);
  for target in spec.links.keys() {
    if !out.iter().any(|name| name == target) {
      out.push(target.clone());
    }
  }
  out
}

fn is_scannable_ip(raw: &str) -> bool {
  let raw = raw.trim();
  if raw.is_empty() {
    return false;
  }
  match raw.parse::<std::net::IpAddr>() {
    Ok(ip) => !ip.is_loopback() && !ip.is_unspecified(),
    Err(_) => !matches!(raw, "127.0.0.1" | "::1" | "0.0.0.0" | "::"),
  }
}

/// 收集源服务器用于服务访问的内网 IP（排除回环与未指定地址，去重）。
pub(crate) fn source_private_ips(
  net: &Net,
  server: &str,
  spec: Option<&ServiceSpec>,
) -> Vec<String> {
  let mut ips = Vec::new();
  let mut push = |raw: &str| {
    let trimmed = raw.trim();
    if !is_scannable_ip(trimmed) {
      return;
    }
    if !ips
      .iter()
      .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
    {
      ips.push(trimmed.to_string());
    }
    if let Ok(parsed) = trimmed.parse::<std::net::IpAddr>() {
      let canonical = parsed.to_string();
      if !ips.iter().any(|existing: &String| {
        existing.eq_ignore_ascii_case(&canonical)
      }) {
        ips.push(canonical);
      }
    }
  };
  if let Some(addr) = net.private.get(server) {
    push(&addr.ip);
  }
  if spec.is_none_or(|s| s.lan != Some(false))
    && let Some(lan) = net.lan_addrs.get(server)
  {
    for ip in lan {
      push(ip);
    }
  }
  ips
}

/// 按 IP 地址边界匹配，避免把 `100.64.0.10` 误判为 `100.64.0.1` 或把 `2001:db8::10` 误判为 `2001:db8::1`。
pub(crate) fn contains_ip(text: &str, ip: &str) -> bool {
  if ip.is_empty() {
    return false;
  }
  if ip.contains(':') {
    let lower_text = text.to_ascii_lowercase();
    let lower_ip = ip.to_ascii_lowercase();
    return contains_with_boundary(&lower_text, &lower_ip, |b| {
      b.is_ascii_hexdigit() || b == b':'
    });
  }
  contains_with_boundary(text, ip, |b| {
    b.is_ascii_alphanumeric() || b == b'.'
  })
}

fn contains_with_boundary(
  text: &str,
  needle: &str,
  is_part: impl Fn(u8) -> bool,
) -> bool {
  if needle.is_empty() {
    return false;
  }
  let bytes = text.as_bytes();
  let mut offset = 0;
  while let Some(pos) = text[offset..].find(needle) {
    let start = offset + pos;
    let end = start + needle.len();
    let prev_ok = start == 0 || !is_part(bytes[start - 1]);
    let next_ok = end == bytes.len() || !is_part(bytes[end]);
    if prev_ok && next_ok {
      return true;
    }
    let step = text[start..].chars().next().map_or(1, char::len_utf8);
    offset = start + step;
  }
  false
}

/// 扫描其他服务的 `env`、`compose`、`files` 中是否写死了源机内网 IP。
/// 仅返回 `(服务名 -> 字段位置集合)`，绝不返回或泄露所在行内容。
pub(crate) fn hardcoded_ip_hits(
  world: &World,
  net: &Net,
  target: &str,
  skip_extra: Option<&str>,
  source_server: &str,
  source_spec: Option<&ServiceSpec>,
) -> BTreeMap<String, BTreeSet<String>> {
  let ips = source_private_ips(net, source_server, source_spec);
  if ips.is_empty() {
    return BTreeMap::new();
  }
  let mut hits = BTreeMap::<String, BTreeSet<String>>::new();
  for (name, row) in &world.services {
    if name == target || skip_extra == Some(name.as_str()) {
      continue;
    }
    for (field, text) in crate::missing_refs::service_texts(&row.spec)
    {
      if ips.iter().any(|ip| contains_ip(text, ip)) {
        hits.entry(name.clone()).or_default().insert(field);
      }
    }
  }
  hits
}

#[derive(Default)]
struct DownstreamImpact {
  has_link: bool,
  link_note: Option<String>,
  auto_refs: BTreeSet<String>,
  hardcoded_fields: BTreeSet<String>,
}

enum ImpactAction {
  Move { from: String, to: String },
  Rename { to: String, server: String },
  Remove { server: String },
}

impl ImpactAction {
  fn source_server(&self) -> &str {
    match self {
      Self::Move { from, .. } => from,
      Self::Rename { server, .. } | Self::Remove { server } => server,
    }
  }

  fn prefix(&self, target: &str) -> String {
    match self {
      Self::Move { from, to } => {
        format!("迁移 {target}（{from} → {to}）")
      }
      Self::Rename { to, .. } => {
        format!("改名 {target}（→ {to}）")
      }
      Self::Remove { .. } => format!("删除 {target} "),
    }
  }

  fn skip_extra(&self) -> Option<&str> {
    match self {
      Self::Rename { to, .. } => Some(to.as_str()),
      Self::Move { .. } | Self::Remove { .. } => None,
    }
  }
}

/// 针对本次计划中的 `service move`、`service rename`、`service rm`，
/// 汇总声明关联、自动引用、硬编码源机内网 IP 三种下游来源并按目标/下游去重生成提醒。
pub(crate) fn plan_impact_warnings(
  snap: &Snapshot,
  desired: &World,
  items: &[PlanItem],
  steps: &[StepPlan],
) -> Vec<String> {
  let mut actions = BTreeMap::<String, ImpactAction>::new();
  let mut rename_targets = BTreeSet::new();
  for step in steps {
    if let Step::RenameService { job } = &step.step {
      rename_targets.insert(job.target.clone());
      actions.insert(
        job.source.clone(),
        ImpactAction::Rename {
          to: job.target.clone(),
          server: job.server.clone(),
        },
      );
    }
  }
  for (name, row) in &desired.services {
    if rename_targets.contains(name) {
      continue;
    }
    let server_changed = snap
      .world
      .services
      .get(name)
      .is_some_and(|old| old.spec.server != row.spec.server);
    let touched = items.iter().any(|item| {
      item.address.strip_prefix("service/") == Some(name.as_str())
    });
    if let Some(from) = crate::planner::moved_from(
      snap,
      &snap.world,
      name,
      &row.spec.server,
    ) && (server_changed || touched)
    {
      actions.insert(
        name.clone(),
        ImpactAction::Move {
          from: from.to_string(),
          to: row.spec.server.clone(),
        },
      );
    }
  }
  for (name, old) in &snap.world.services {
    if !desired.services.contains_key(name)
      && !actions.contains_key(name)
    {
      actions.insert(
        name.clone(),
        ImpactAction::Remove {
          server: old.spec.server.clone(),
        },
      );
    }
  }
  if actions.is_empty() {
    return Vec::new();
  }

  let before_net = snap.net(&snap.world);
  let mut warnings = Vec::new();

  for (target, action) in &actions {
    let mut downstreams = BTreeMap::<String, DownstreamImpact>::new();
    let skip_extra = action.skip_extra();
    let mut collect_deps = |world: &World| {
      for dep in crate::catalog::direct_dependents_with_pubsvc(
        world,
        &snap.public_services,
        &snap.public_service_bindings,
        target,
      ) {
        let Some(other) = dep.address.strip_prefix("service/") else {
          continue;
        };
        if other == target || skip_extra == Some(other) {
          continue;
        }
        if !matches!(action, ImpactAction::Rename { .. })
          && !desired.services.contains_key(other)
        {
          continue;
        }
        let entry = downstreams.entry(other.to_string()).or_default();
        match dep.kind.as_str() {
          "service_link" => {
            entry.has_link = true;
            if dep.note.is_some() {
              entry.link_note = dep.note;
            }
          }
          "service_ref" | "shared_volume" | "wait_for"
          | "public_service" => {
            entry.auto_refs.insert(dep.field);
          }
          _ => {}
        }
      }
    };
    collect_deps(&snap.world);
    if matches!(action, ImpactAction::Move { .. }) {
      collect_deps(desired);
    }

    let source_server = action.source_server();
    let source_spec =
      snap.world.services.get(target).map(|row| &row.spec);
    let scan_world = match action {
      ImpactAction::Rename { .. } => &snap.world,
      ImpactAction::Move { .. } | ImpactAction::Remove { .. } => {
        desired
      }
    };
    for (other, fields) in hardcoded_ip_hits(
      scan_world,
      &before_net,
      target,
      skip_extra,
      source_server,
      source_spec,
    ) {
      downstreams
        .entry(other)
        .or_default()
        .hardcoded_fields
        .extend(fields);
    }

    let prefix = action.prefix(target);
    for (other, impact) in downstreams {
      let mut parts = Vec::new();
      if impact.has_link {
        match impact.link_note.as_deref().filter(|n| !n.is_empty()) {
          Some(note) => parts.push(format!("声明关联（{note}）")),
          None => parts.push("声明关联".into()),
        }
      }
      if !impact.auto_refs.is_empty() {
        let fields: Vec<&str> =
          impact.auto_refs.iter().map(String::as_str).collect();
        parts.push(format!("自动引用（{}）", fields.join("、")));
      }
      if !impact.hardcoded_fields.is_empty() {
        let fields: Vec<&str> = impact
          .hardcoded_fields
          .iter()
          .map(String::as_str)
          .collect();
        parts.push(format!(
          "疑似硬编码源机 {source_server} 内网 IP（{}）",
          fields.join("、")
        ));
      }
      if !parts.is_empty() {
        warnings.push(format!(
          "{prefix}{IMPACT_MARKER}{other}：{}",
          parts.join("；")
        ));
      }
    }
  }
  warnings
}

pub(crate) fn impact_warning_service(warning: &str) -> Option<&str> {
  let rest = warning.split_once(IMPACT_MARKER)?.1;
  let (service, _) = rest.split_once('：')?;
  (!service.is_empty()).then_some(service)
}

/// 受限令牌过滤计划里的下游影响提醒，避免泄露范围外服务名、备注或字段位置。
pub(crate) fn project_warnings(
  plan: &mut Plan,
  scope: Option<&BTreeSet<String>>,
) {
  let Some(allowed) = scope else { return };
  let mut hidden = BTreeSet::new();
  plan.warnings.retain(|warning| {
    let Some(service) = impact_warning_service(warning) else {
      return true;
    };
    if allowed.contains(service) {
      true
    } else {
      hidden.insert(service.to_string());
      false
    }
  });
  if !hidden.is_empty() {
    plan.warnings.push(format!(
      "另有 {} 个超出令牌范围的下游服务可能受影响，请由全局管理员核对",
      hidden.len()
    ));
  }
}

fn redact_spec_value_links(
  value: &mut serde_json::Value,
  allowed: &BTreeSet<String>,
) {
  let Some(obj) = value.as_object_mut() else {
    return;
  };
  let remove_empty = obj
    .get_mut("links")
    .and_then(serde_json::Value::as_object_mut)
    .is_some_and(|links| {
      links.retain(|target, _| allowed.contains(target));
      links.is_empty()
    });
  if remove_empty {
    obj.remove("links");
  }
}

fn filter_links_map_value(
  slot: &mut Option<serde_json::Value>,
  allowed: &BTreeSet<String>,
) {
  let clear = slot
    .as_mut()
    .and_then(serde_json::Value::as_object_mut)
    .is_some_and(|map| {
      map.retain(|target, _| allowed.contains(target));
      map.is_empty()
    });
  if clear {
    *slot = None;
  }
}

/// 受限令牌过滤计划项 `before` / `after` / `changes` 中范围外的 `links` 键与备注。
pub(crate) fn project_plan_links(
  plan: &mut Plan,
  scope: Option<&BTreeSet<String>>,
) {
  let Some(allowed) = scope else { return };
  for item in &mut plan.items {
    if item.layer != Layer::Config
      || !item.address.starts_with("service/")
    {
      continue;
    }
    if let Some(before) = &mut item.before {
      redact_spec_value_links(before, allowed);
    }
    if let Some(after) = &mut item.after {
      redact_spec_value_links(after, allowed);
    }
    item.changes.retain_mut(|change| {
      if let Some(target) = change.path.strip_prefix("links.") {
        return allowed.contains(target);
      }
      if change.path == "links" {
        filter_links_map_value(&mut change.before, allowed);
        filter_links_map_value(&mut change.after, allowed);
        return change.before != change.after;
      }
      true
    });
  }
}

#[cfg(test)]
#[path = "service_links_tests.rs"]
mod tests;
