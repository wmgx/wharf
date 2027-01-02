use super::*;

impl World {
  /// 用完整的意图文件替换期望状态。服务器只更新设置，不增删。
  /// 以意图文件为完整期望状态：文件里没有的服务、网关、路由、边缘应用、书签都删掉。
  pub fn replace_with(
    &mut self,
    fleet: &Fleet,
  ) -> Result<(), ApiError> {
    let keep_routes = route_hosts(fleet)?;
    self
      .services
      .retain(|name, _| fleet.services.contains_key(name));
    self
      .edge_apps
      .retain(|name, _| fleet.edge_apps.contains_key(name));
    self
      .gateways
      .retain(|name, _| fleet.gateways.contains_key(name));
    self.routes.retain(|host, _| keep_routes.contains(host));
    let keep_dns: BTreeSet<String> = fleet
      .dns_records
      .keys()
      .map(|id| crate::dns_records::normalize_id(id))
      .collect::<Result<_, _>>()?;
    self
      .bookmarks
      .retain(|id, _| fleet.bookmarks.contains_key(id));
    self.dns_records.retain(|id, _| keep_dns.contains(id));
    self
      .action_sets
      .retain(|name, _| fleet.action_sets.contains_key(name));
    self.merge_with(fleet)
  }

  /// 局部期望状态：只新建或整体替换文件里写到的对象，其余不动。
  pub fn merge_with(
    &mut self,
    fleet: &Fleet,
  ) -> Result<(), ApiError> {
    route_hosts(fleet)?;
    let mut changes = Vec::new();
    for (name, spec) in &fleet.action_sets {
      changes.push(Change::UpsertActionSet {
        name: name.clone(),
        spec: spec.clone(),
      });
    }
    for (name, spec) in &fleet.egress_proxies {
      changes.push(Change::UpsertEgressProxy {
        name: name.clone(),
        spec: spec.clone(),
      });
    }
    for (name, value) in &fleet.vars {
      changes.push(Change::UpsertVar {
        name: name.clone(),
        value: value.clone(),
      });
    }
    for (name, settings) in &fleet.servers {
      changes.push(Change::UpdateServer {
        name: name.clone(),
        settings: settings.clone(),
      });
    }
    for (id, spec) in &fleet.bookmarks {
      let version = self.bookmarks.get(id).map_or(0, |r| r.version);
      let spec = check_bookmark(spec.clone())?;
      self
        .bookmarks
        .insert(id.clone(), BookmarkRow { spec, version });
    }
    for (name, spec) in &fleet.services {
      changes.push(Change::UpsertService {
        no_defaults: false,
        pins: None,
        commit: None,
        migrate: None,
        name: name.clone(),
        spec: spec.clone(),
        adopt: None,
      });
    }
    for (name, spec) in &fleet.gateways {
      changes.push(Change::UpsertGateway {
        name: name.clone(),
        spec: spec.clone(),
      });
    }
    for (name, spec) in &fleet.edge_apps {
      changes.push(Change::UpsertEdgeApp {
        name: name.clone(),
        spec: spec.clone(),
      });
    }
    for spec in &fleet.routes {
      changes.push(Change::UpsertRoute {
        spec: spec.clone(),
        basic_auth: None,
        sso_account: None,
      });
    }
    let mut seen_dns = BTreeSet::new();
    for (id, spec) in &fleet.dns_records {
      let norm = crate::dns_records::normalize_id(id)?;
      if !seen_dns.insert(norm.clone()) {
        return Err(ApiError::invalid(format!(
          "意图文件中 DNS 记录 ID '{norm}' 重复"
        )));
      }
      changes.push(Change::UpsertDnsRecord {
        id: norm,
        spec: spec.clone(),
      });
    }
    self.apply_changes(&changes)
  }
}

pub(super) fn check_bookmark(
  mut spec: BookmarkSpec,
) -> Result<BookmarkSpec, ApiError> {
  spec.title = spec.title.trim().to_string();
  if !(1..=40).contains(&spec.title.chars().count()) {
    return Err(ApiError::invalid("书签标题要 1 到 40 个字"));
  }
  if !(spec.url.starts_with("http://")
    || spec.url.starts_with("https://"))
    || spec.url.len() > 2048
    || spec.url.contains(char::is_whitespace)
  {
    return Err(ApiError::invalid(
      "书签网址要以 http:// 或 https:// 开头",
    ));
  }
  spec.group = spec
    .group
    .map(|g| g.trim().to_string())
    .filter(|g| !g.is_empty());
  if spec.group.as_ref().is_some_and(|g| g.chars().count() > 20) {
    return Err(ApiError::invalid("书签分组要 1 到 20 个字"));
  }
  Ok(spec)
}

/// 意图文件里的域名（规范化后），同一个写了两次时报错。
fn route_hosts(fleet: &Fleet) -> Result<BTreeSet<String>, ApiError> {
  let mut hosts = BTreeSet::new();
  for route in &fleet.routes {
    let hostname = normalize_route_hostname(&route.hostname)?;
    if !hosts.insert(hostname.clone()) {
      return Err(ApiError::invalid(format!(
        "意图文件里路由 {hostname} 出现了两次"
      )));
    }
  }
  Ok(hosts)
}
