//! Google Cloud VPC 防火墙编排：列表、多实例影响分析与计划生成。
use super::{
  Analysis, Update, choice, critical, gcp_rules, gcp_view,
  reach_label, rules, watch,
};
use crate::{
  cloud::{Change, InstanceId, Operation, connect, read, stale},
  cloud_firewall::{self, Firewall, Reach},
  planner::{self, Builder, Planned, Step},
  snapshot::Snapshot,
  state::AppState,
};
use serde_json::{Value, json};
use std::{
  collections::{BTreeMap, BTreeSet},
  net::IpAddr,
};
use wharf_api_types::{
  ApiError,
  cloud::{CloudAction, CloudPlan, GcpIdentity},
  plan::{Action, Impact, Layer},
};
use wharf_providers::gcp::{
  InterfaceFirewall, NetworkFirewall, Session,
};

fn gcp_owner<'a>(
  snap: &'a Snapshot,
  project: &str,
  vm: &Value,
) -> Option<&'a str> {
  let vm_id = vm["id"].as_str()?;
  let vm_zone = vm["zone"].as_str()?.rsplit('/').next()?;
  snap.agents.iter().find_map(|a| {
    let actual = a.report.as_ref()?.gcp.as_ref()?;
    (actual.project == project
      && actual.zone == vm_zone
      && actual.id == vm_id
      && cloud_firewall::linked_gcp_instance(snap, &a.server)
        .is_some())
    .then_some(a.server.as_str())
  })
}

fn gcp_public_addresses(vm: &Value) -> Vec<IpAddr> {
  let mut ips = BTreeSet::new();
  let mut add = |value: &Value| {
    if let Some(ip) =
      value.as_str().and_then(|s| s.parse::<IpAddr>().ok())
      && crate::source_trust::is_global_unicast(ip)
    {
      ips.insert(ip);
    }
  };
  for nic in vm["networkInterfaces"].as_array().into_iter().flatten()
  {
    for ac in nic["accessConfigs"].as_array().into_iter().flatten() {
      add(&ac["natIP"]);
    }
    for ac in
      nic["ipv6AccessConfigs"].as_array().into_iter().flatten()
    {
      add(&ac["externalIpv6"]);
    }
  }
  ips.into_iter().collect()
}

pub(super) struct VpcGroup {
  pub canonical: String,
  pub project: String,
  pub name: String,
  pub rules: Vec<Value>,
  pub policies: Vec<Value>,
}

pub(super) fn collect_vpc_groups(
  project: &str,
  nic_fws: &[NetworkFirewall],
) -> Result<Vec<VpcGroup>, ApiError> {
  let mut by_net: BTreeMap<String, VpcGroup> = BTreeMap::new();
  for fw in nic_fws {
    let (net_proj, net_name, canonical) =
      gcp_rules::normalize_network(project, &fw.network)
        .ok_or_else(stale)?;
    let entry =
      by_net.entry(canonical.clone()).or_insert_with(|| VpcGroup {
        canonical,
        project: net_proj,
        name: net_name,
        rules: vec![],
        policies: vec![],
      });
    for rule in gcp_rules::effective_ingress_rules(&fw.effective) {
      if !entry.rules.contains(&rule) {
        entry.rules.push(rule);
      }
    }
    for policy in gcp_rules::effective_policies(&fw.effective) {
      if !entry.policies.contains(&policy) {
        entry.policies.push(policy);
      }
    }
  }
  Ok(by_net.into_values().collect())
}

pub(super) async fn inventory(
  s: &AppState,
  server: &str,
  client: &Session,
  id: &GcpIdentity,
  account: String,
) -> Result<Value, ApiError> {
  let (_, nic_fws) = read(client.instance_firewalls(id)).await?;
  let writable = connect::gcp_firewall_writable(client).await?;
  let power_level =
    connect::gcp_power_level(client).await.unwrap_or("read");
  let vpcs = collect_vpc_groups(&id.project, &nic_fws)?;
  let mut items = Vec::new();
  let mut all_policies = Vec::new();
  for vpc in &vpcs {
    let readonly = vpc.project != id.project;
    let rows: Vec<_> = vpc
      .rules
      .iter()
      .map(|r| {
        let mut row = gcp_view::listing(r, &id.project);
        row["choice"] = json!(choice(&vpc.canonical, Some(r)));
        row
      })
      .collect();
    let label = if readonly {
      format!("VPC · {}（共享只读）", vpc.name)
    } else {
      format!("VPC · {}", vpc.name)
    };
    let mut group = json!({
      "choice": choice(&vpc.canonical, None),
      "name": label,
      "rules": rows,
    });
    if readonly {
      group["readonly"] = json!(true);
    }
    items.push(group);
    for p in &vpc.policies {
      if !all_policies.contains(p) {
        all_policies.push(p.clone());
      }
    }
  }
  items.extend(gcp_view::policy_groups(&all_policies, choice));
  let watches =
    watch::active(s, &InstanceId::Google(id.clone())).await?;
  let mut out = json!({
    "server": server,
    "account": account,
    "provider": "gcp",
    "groups": items,
    "level": if writable { "manage" } else { "read" },
    "priority_min": 0,
    "priority_max": 65535,
    "priority_default": 1000,
    "observations": watches,
  });
  if !writable && power_level == "manage" {
    out["write_blocked"] = json!("防火墙只读");
  }
  Ok(out)
}

fn select_vpc<'a>(
  vpcs: &'a [VpcGroup],
  selected: Option<&str>,
  server: &str,
) -> Result<&'a VpcGroup, ApiError> {
  if let Some(code) = selected {
    if let Some(vpc) =
      vpcs.iter().find(|v| choice(&v.canonical, None) == code)
    {
      return Ok(vpc);
    }
    let all_policies: Vec<_> =
      vpcs.iter().flat_map(|v| v.policies.clone()).collect();
    if gcp_view::policy_groups(&all_policies, choice)
      .iter()
      .any(|g| g["choice"] == code)
    {
      return Err(ApiError::invalid(gcp_rules::POLICY_READONLY));
    }
    return Err(stale());
  }
  if let [one] = vpcs {
    return Ok(one);
  }
  Err(
    ApiError::invalid("这台服务器接入了多个 VPC 网络，请选择一个")
      .with_details(json!({
        "groups": vpcs.iter().map(|v| choice(&v.canonical, None)).collect::<Vec<_>>()
      }))
      .with_hint(format!(
        "运行 wharf server firewall {server} list，使用 --group 选择对应的 choice"
      )),
  )
}

fn gcp_differences(
  before: &Firewall,
  after: &Firewall,
  all_rules: &[Value],
  m: &rules::Mutation,
) -> Vec<String> {
  let mut points = BTreeSet::from([1]);
  for r in all_rules.iter().chain(&m.before).chain(&m.after) {
    for (lo, hi) in gcp_view::rule_port_ranges(r) {
      points.insert(lo);
      if hi < u16::MAX {
        points.insert(hi + 1);
      }
    }
  }
  let mut result = Vec::new();
  for (udp, proto) in [(false, "tcp"), (true, "udp")] {
    for family in ["ipv4", "ipv6"] {
      let mut ranges: Vec<(u16, u16, Reach, Reach)> = vec![];
      let mut iter = points.iter().copied().peekable();
      while let Some(start) = iter.next() {
        if !m
          .before
          .iter()
          .chain(&m.after)
          .any(|r| gcp_view::covers(r, udp, start))
        {
          continue;
        }
        let end = iter.peek().map_or(u16::MAX, |p| p - 1);
        let a = before.reach(proto, start, Some(family));
        let b = after.reach(proto, start, Some(family));
        if a == b {
          continue;
        }
        if let Some(prev) = ranges.last_mut()
          && prev.1.checked_add(1) == Some(start)
          && (prev.2, prev.3) == (a, b)
        {
          prev.1 = end;
        } else {
          ranges.push((start, end, a, b));
        }
      }
      for (a, b, x, y) in ranges {
        let range = if a == b {
          a.to_string()
        } else {
          format!("{a}-{b}")
        };
        result.push(format!(
          "{family} {proto}/{range} {} → {}",
          reach_label(x),
          reach_label(y)
        ));
      }
    }
  }
  result
}

fn to_interfaces(
  fws: &[NetworkFirewall],
  project: &str,
  target_network: Option<&str>,
  mutation: Option<&rules::Mutation>,
) -> Vec<InterfaceFirewall> {
  fws
    .iter()
    .filter(|fw| fw.ipv4 || fw.ipv6)
    .map(|fw| {
      let mut effective = fw.effective.clone();
      if let Some(obj) = effective.as_object_mut()
        && !obj.get("firewalls").is_some_and(Value::is_array)
      {
        obj.insert("firewalls".into(), json!([]));
      }
      let matches_net = target_network.is_some_and(|net| {
        gcp_rules::normalize_network(project, &fw.network)
          .is_some_and(|(_, _, c)| c == net)
      });
      if matches_net && let Some(m) = mutation {
        let list = effective["firewalls"]
          .as_array_mut()
          .map(std::mem::take)
          .unwrap_or_default();
        let mut next: Vec<Value> = list
          .into_iter()
          .filter(|r| {
            m.before
              .as_ref()
              .is_none_or(|old| r["name"] != old["name"])
          })
          .collect();
        if let Some(after) = &m.after {
          next.push(after.clone());
        }
        effective["firewalls"] = Value::Array(next);
      }
      InterfaceFirewall {
        ipv4: fw.ipv4,
        ipv6: fw.ipv6,
        effective,
      }
    })
    .collect()
}

pub(super) async fn analyze(
  state: &AppState,
  snap: &Snapshot,
  client: &Session,
  u: &Update,
  target_fws: &[NetworkFirewall],
) -> Result<(Analysis, Vec<String>, bool), ApiError> {
  let InstanceId::Google(id) = &u.instance else {
    return Err(stale());
  };
  let scope_rule = u
    .mutation
    .before
    .as_ref()
    .or(u.mutation.after.as_ref())
    .ok_or_else(stale)?;
  let all_vms = read(client.list_instances_for_firewall()).await?;
  let vms: Vec<Value> = all_vms
    .into_iter()
    .filter(|vm| {
      gcp_rules::rule_applies_to_instance(
        scope_rule,
        &u.group,
        &id.project,
        vm,
      )
    })
    .collect();
  if !vms.iter().any(|vm| vm["id"] == id.id) {
    return Err(ApiError::invalid(
      "只允许修改作用于该实例的 VPC 防火墙规则",
    ));
  }
  let has_policies = target_fws.iter().any(|fw| {
    gcp_rules::effective_policies(&fw.effective)
      .iter()
      .any(|p| {
        p["rules"].as_array().is_some_and(|rules| !rules.is_empty())
      })
  });
  let mut result = Analysis {
    members: String::new(),
    lockout: vms.len() > 1 || has_policies,
    changes: vec![],
    probes: vec![],
    online: BTreeSet::new(),
  };
  let mut known_servers = Vec::new();
  let mut membership = Vec::new();
  let mut peers = state.hub.online_servers();
  peers.retain(|s| state.hub.is_online(s));
  let net = snap.net(&snap.world);
  let m = &u.mutation;

  for vm in &vms {
    let vm_id = vm["id"].as_str().ok_or_else(stale)?;
    let vm_zone = vm["zone"]
      .as_str()
      .and_then(|z| z.rsplit('/').next())
      .ok_or_else(stale)?;
    let server = gcp_owner(snap, &id.project, vm);
    if let Some(s) = server {
      known_servers.push(s.to_owned());
    }
    let label = server.map(str::to_owned).unwrap_or_else(|| {
      format!(
        "{}（{}，未接入）",
        vm["name"].as_str().unwrap_or_default(),
        vm_zone
      )
    });
    let owned_fws;
    let fws: &[NetworkFirewall] = if vm_id == id.id
      && vm_zone == id.zone
    {
      target_fws
    } else {
      let peer_id = GcpIdentity {
        project: id.project.clone(),
        zone: vm_zone.into(),
        id: vm_id.into(),
      };
      owned_fws = read(client.instance_firewalls(&peer_id)).await?.1;
      &owned_fws
    };
    let ips = gcp_public_addresses(vm);
    let crit = critical(state, snap, server);
    let peer_rules: Vec<Value> = fws
      .iter()
      .flat_map(|fw| {
        gcp_rules::effective_ingress_rules(&fw.effective)
      })
      .collect();
    let peer_policies: Vec<Value> = fws
      .iter()
      .flat_map(|fw| gcp_rules::effective_policies(&fw.effective))
      .collect();
    membership.push(json!([
      vm_id,
      vm_zone,
      server,
      ips,
      crit,
      gcp_rules::fingerprint(&peer_rules, &peer_policies),
    ]));
    let before =
      Firewall::parse(to_interfaces(fws, &id.project, None, None));
    let after = Firewall::parse(to_interfaces(
      fws,
      &id.project,
      Some(&u.group),
      Some(m),
    ));
    let diffs = gcp_differences(&before, &after, &peer_rules, m);
    result.changes.push(format!(
      "{label} · {}",
      if diffs.is_empty() {
        "公网端口结论不变".to_string()
      } else {
        diffs.join("，")
      }
    ));
    for (port, udp) in crit {
      if m
        .before
        .iter()
        .chain(&m.after)
        .any(|r| gcp_view::covers(r, udp, port))
      {
        result.lockout = true;
      }
      if udp {
        continue;
      }
      let core = server.is_some_and(|s| {
        watch::core_port(state, snap, &net, s, port)
      });
      for ip in &ips {
        for peer in &peers {
          if server == Some(peer.as_str()) {
            continue;
          }
          let source =
            net.public_ip.get(peer).and_then(|v| v.parse().ok());
          let intended_close = before.permits(*ip, port, source)
            != Some(false)
            && after.permits(*ip, port, source) == Some(false)
            && m
              .before
              .iter()
              .chain(&m.after)
              .any(|r| gcp_view::covers(r, false, port));
          result.probes.push(watch::Probe {
            peer: peer.clone(),
            addr: std::net::SocketAddr::new(*ip, port).to_string(),
            core,
            intended_close,
          });
        }
      }
    }
  }
  known_servers.sort();
  known_servers.dedup();
  if vms.len() > 1 {
    let known = if known_servers.is_empty() {
      "无已接入服务器".into()
    } else {
      known_servers.join("、")
    };
    result.changes.insert(
      0,
      format!(
        "规则影响 {} 台实例（受影响的已知服务器：{known}），需要二次确认。",
        vms.len()
      ),
    );
  }
  result.members = rules::fingerprint(&membership);
  if result.lockout {
    watch::add_core(state, snap, &peers, &mut result.probes);
    result.online.extend(peers);
  }
  Ok((result, known_servers, has_policies))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn plan(
  state: &AppState,
  snap: &Snapshot,
  req: CloudPlan,
  client: Session,
  id: GcpIdentity,
  account: String,
  revision: i64,
) -> Result<Planned, ApiError> {
  let CloudAction::Firewall {
    server,
    group,
    rule,
    value,
  } = req.cloud
  else {
    unreachable!()
  };
  connect::require_gcp_firewall_write(&client, &server).await?;
  let (_, nic_fws) = read(client.instance_firewalls(&id)).await?;
  let vpcs = collect_vpc_groups(&id.project, &nic_fws)?;
  let vpc = select_vpc(&vpcs, group.as_deref(), &server)?;
  if vpc.project != id.project {
    return Err(ApiError::invalid(gcp_rules::SHARED_VPC_READONLY));
  }
  let instance = InstanceId::Google(id.clone());
  watch::idle(state, &instance, &vpc.canonical).await?;
  let before = rule
    .as_ref()
    .map(|code| {
      if let Some(found) = vpc
        .rules
        .iter()
        .find(|r| choice(&vpc.canonical, Some(r)) == *code)
      {
        return Ok(found);
      }
      let all_policies: Vec<_> =
        vpcs.iter().flat_map(|v| v.policies.clone()).collect();
      if gcp_view::policy_groups(&all_policies, choice).iter().any(
        |g| {
          g["rules"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["choice"] == *code))
        },
      ) {
        return Err(ApiError::invalid(gcp_rules::POLICY_READONLY));
      }
      Err(stale())
    })
    .transpose()?;
  let mut b = Builder::default();
  b.full_baseline = true;
  let seed = crate::world::new_id("cloud");
  let Some(mutation) = gcp_rules::prepare(
    &vpc.rules,
    &vpc.canonical,
    &id.project,
    &seed,
    before,
    value.as_ref(),
  )?
  else {
    b.warnings
      .push("规则已存在或没有变化，不会写入或撤回已有规则".into());
    return Ok(planner::finish_plan(
      snap,
      &snap.world,
      b,
      vec![],
      BTreeSet::new(),
      req.note.as_deref(),
    ));
  };
  let mut update = Update {
    server,
    instance,
    group: vpc.canonical.clone(),
    fingerprint: gcp_rules::fingerprint(&vpc.rules, &vpc.policies),
    members: String::new(),
    mutation,
    lockout: false,
  };
  let (analysis, known_servers, has_policies) =
    analyze(state, snap, &client, &update, &nic_fws).await?;
  update.members = analysis.members;
  update.lockout = analysis.lockout;
  let m = &update.mutation;
  let action = match (&m.before, &m.after) {
    (None, _) => Action::Create,
    (_, None) => Action::Delete,
    _ => Action::Update,
  };
  let title = match action {
    Action::Create => "新增入站规则",
    Action::Delete => "删除入站规则",
    _ => "修改入站规则",
  };
  let reason = format!(
    "VPC {} · {} → {}",
    vpc.name,
    m.before
      .as_ref()
      .map(gcp_view::summary)
      .unwrap_or_else(|| "无".into()),
    m.after
      .as_ref()
      .map(gcp_view::summary)
      .unwrap_or_else(|| "无".into())
  );
  if m.replace {
    b.warnings.push(
      "Google Cloud 不支持原地切换允许/拒绝动作，将新建规则后删除原规则。"
        .into(),
    );
  }
  if has_policies {
    b.warnings.push(
      "实例受只读组织或文件夹防火墙策略影响，已按高危观察处理。"
        .into(),
    );
  }
  b.warnings.extend(analysis.changes);
  let mut impacts = vec![];
  if update.lockout {
    impacts.push(Impact::Lockout);
    b.warnings.push("应用后观察 90 秒。关键 TCP 端口用新连接复查，UDP 无法直接验证。失联将自动撤回。".into());
    if analysis.probes.is_empty()
      || !analysis.probes.iter().any(|p| p.peer != update.server)
    {
      b.warnings.push(
        "没有可用的外部探测，只能靠 agent 在线状态判断。".into(),
      );
    }
  }
  let mut after_view = m.after.as_ref().map(gcp_view::view);
  if known_servers.len() > 1
    && let Some(obj) =
      after_view.as_mut().and_then(Value::as_object_mut)
  {
    obj.insert("affected_servers".into(), json!(known_servers));
  }
  let item = b.item(
    format!("cloud/{}/firewall", update.server),
    Layer::CloudFirewall,
    action,
    m.before.as_ref().map(gcp_view::view),
    after_view,
    impacts,
    reason,
  );
  let operation = Operation {
    account,
    project: id.project,
    revision,
    seed,
    change: Change::Firewall(Box::new(update)),
  };
  b.step(
    vec![item],
    title,
    Step::Cloud {
      operation: Box::new(operation),
    },
  );
  Ok(planner::finish_plan(
    snap,
    &snap.world,
    b,
    vec![],
    BTreeSet::new(),
    req.note.as_deref(),
  ))
}

#[cfg(test)]
#[path = "gcp_tests.rs"]
mod tests;
