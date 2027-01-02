//! 入方向列表和计划均实时读取。只在执行中保留恢复快照。
mod gcp;
mod gcp_exec;
mod gcp_rules;
mod gcp_view;
mod rules;
mod watch;

use super::*;
use crate::cloud_firewall::{self, Firewall, Reach};
use rules::Mutation;
use serde_json::Value;
use std::{collections::BTreeMap, net::IpAddr};
pub(in crate::cloud) use watch::run;
pub(crate) use watch::{decide, is_unconfirmed, resume, show};
use wharf_api_types::cloud::AliyunIdentity;
use wharf_providers::aliyun::Session as Ecs;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Update {
  server: String,
  instance: InstanceId,
  group: String,
  fingerprint: String,
  members: String,
  mutation: Mutation,
  lockout: bool,
}

fn groups(vm: &Value) -> Result<Vec<&str>, ApiError> {
  vm["SecurityGroupIds"]["SecurityGroupId"]
    .as_array()
    .filter(|v| !v.is_empty())
    .ok_or_else(stale)?
    .iter()
    .map(|v| v.as_str().filter(|s| !s.is_empty()).ok_or_else(stale))
    .collect()
}

// 列表里的短选择码绑定组和规则原文，避免按位置误改刚刷新的列表。
fn choice(key: &str, rule: Option<&Value>) -> String {
  let raw = json!([key, rule]).to_string();
  hex::encode(&Sha256::digest(raw)[..8])
}

fn title(name: &str, group: &str) -> String {
  if name.is_empty() {
    format!("安全组 {}", choice(group, None))
  } else {
    name.to_owned()
  }
}

pub(crate) async fn list(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(server): Path<String>,
) -> ApiResult<Value> {
  require_admin(&auth)?;
  let result = tokio::time::timeout(
    Duration::from_secs(90),
    inventory(&s, &server),
  )
  .await
  .map_err(|_| {
    ApiError::new(ErrorCode::Timeout, "读取防火墙超时")
      .with_hint("请稍后刷新")
  })??;
  Ok(Json(result))
}

async fn inventory(
  s: &AppState,
  server: &str,
) -> Result<Value, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let (client, id, account) = match open_machine(s, &snap, server)
    .await?
  {
    MachineClient::Google {
      client,
      id,
      account,
      ..
    } => {
      return gcp::inventory(s, server, &client, &id, account).await;
    }
    MachineClient::Aliyun {
      client,
      id,
      account,
      ..
    } => (client, id, account),
  };
  let vm = client.instance(&id).await.map_err(provider)?;
  let mut items = Vec::new();
  for key in groups(&vm)? {
    let (name, permissions) =
      client.ingress(&id.region, key).await.map_err(provider)?;
    let rows: Vec<_> = permissions
      .iter()
      .map(|r| {
        let mut item = rules::listing(r);
        item["choice"] = json!(choice(key, Some(r)));
        item
      })
      .collect();
    items.push(json!({
      "choice":choice(key,None), "name":title(&name,key), "rules":rows
    }));
  }
  let watches = watch::active(s, &InstanceId::Aliyun(id)).await?;
  Ok(json!({
    "server":server, "account":account, "groups":items,
    "granted":client.granted, "observations":watches
  }))
}

fn select_group(
  vm: &Value,
  selected: Option<&str>,
  server: &str,
) -> Result<String, ApiError> {
  let ids = groups(vm)?;
  if selected.is_none()
    && let [one] = ids.as_slice()
  {
    return Ok((*one).into());
  }
  if let Some(code) = selected {
    return ids
      .into_iter()
      .find(|id| choice(id, None) == code)
      .map(str::to_owned)
      .ok_or_else(stale);
  }
  Err(ApiError::invalid("这台服务器有多个安全组，请选择一个")
    .with_details(json!({"groups": ids.iter().map(|id| choice(id, None)).collect::<Vec<_>>() }))
    .with_hint(format!("运行 wharf server firewall {server} list，使用 --group 选择对应的 choice")))
}

fn ports(r: &Value) -> (u16, u16) {
  r["PortRange"]
    .as_str()
    .and_then(|s| s.split_once('/'))
    .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
    .filter(|(a, b)| *a > 0 && a <= b)
    .unwrap_or((1, u16::MAX))
}

fn covers(r: &Value, udp: bool, port: u16) -> bool {
  let (a, b) = ports(r);
  let proto = r["IpProtocol"]
    .as_str()
    .unwrap_or_default()
    .to_ascii_lowercase();
  a <= port
    && port <= b
    && match proto.as_str() {
      "all" => true,
      "udp" | "17" => udp,
      "tcp" | "6" => !udp,
      _ => false,
    }
}

fn critical(
  state: &AppState,
  snap: &Snapshot,
  server: Option<&str>,
) -> BTreeSet<(u16, bool)> {
  let mut keys = BTreeSet::from([
    (41641, true),
    (wharf_api_types::agent::PROBE_PORT, false),
  ]);
  for p in [22, 80, 443] {
    keys.extend([(p, true), (p, false)]);
  }
  if let Some(server) = server {
    if snap.core_server.as_deref() == Some(server) {
      keys.insert((state.listen_port, false));
      if let Some((port, _)) = crate::gate::core_listener() {
        keys.insert((port, false));
      }
    }
    for gw in snap
      .world
      .gateways
      .values()
      .filter(|g| g.spec.server == server)
    {
      keys.extend(crate::world::gateway_ports(&gw.spec));
      keys.extend(gw.spec.layer4.iter().map(|f| (f.listen, f.udp)));
    }
    if crate::link::link_gateway(&snap.world, server).is_some() {
      keys.insert((crate::link::FRPS_PORT, false));
    }
  }
  if let Some(port) = crate::join::default_url_from(state, snap)
    .and_then(|s| reqwest::Url::parse(&s).ok())
    .and_then(|u| u.port_or_known_default())
  {
    keys.insert((port, false));
  }
  keys
}

fn owner<'a>(
  snap: &'a Snapshot,
  id: &AliyunIdentity,
  vm: &Value,
) -> Option<&'a str> {
  snap.agents.iter().find_map(|a| {
    let actual = a.report.as_ref()?.aliyun.as_ref()?;
    (actual.account_id == id.account_id
      && actual.region == id.region
      && vm["InstanceId"] == actual.instance_id
      && cloud_firewall::linked_instance(snap, &a.server).is_some())
    .then_some(a.server.as_str())
  })
}

type Group<'a> = (&'a str, String, Vec<Value>);

struct Analysis {
  members: String,
  lockout: bool,
  changes: Vec<String>,
  probes: Vec<watch::Probe>,
  online: BTreeSet<String>,
}

fn reach_label(r: Reach) -> &'static str {
  match r {
    Reach::Open => "开放",
    Reach::Limited => "部分开放",
    Reach::Closed => "关闭",
    Reach::Unknown => "未知",
  }
}

// 合并所有组，以每条规则的起点和终点后一位分段，不只比较区间首端口。
fn differences(
  before: &Firewall,
  after: &Firewall,
  groups: &[Group<'_>],
  m: &Mutation,
) -> Vec<String> {
  let mut points = BTreeSet::from([1]);
  for r in groups
    .iter()
    .flat_map(|g| &g.2)
    .chain(&m.before)
    .chain(&m.after)
  {
    let (lo, hi) = ports(r);
    points.insert(lo);
    if hi < u16::MAX {
      points.insert(hi + 1);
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
          .any(|r| covers(r, udp, start))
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

fn public_addresses(vm: &Value) -> Vec<IpAddr> {
  let mut ips = BTreeSet::new();
  let mut add = |value: &Value| {
    if let Some(ip) =
      value.as_str().and_then(|s| s.parse::<IpAddr>().ok())
      && crate::source_trust::is_global_unicast(ip)
    {
      ips.insert(ip);
    }
  };
  add(&vm["EipAddress"]["IpAddress"]);
  for ip in vm["PublicIpAddress"]["IpAddress"]
    .as_array()
    .into_iter()
    .flatten()
  {
    add(ip);
  }
  for nic in vm["NetworkInterfaces"]["NetworkInterface"]
    .as_array()
    .into_iter()
    .flatten()
    .filter(|n| n["Type"] == "Primary")
  {
    for ip in
      nic["Ipv6Sets"]["Ipv6Set"].as_array().into_iter().flatten()
    {
      add(&ip["Ipv6Address"]);
    }
  }
  ips.into_iter().collect()
}

async fn analyze(
  state: &AppState,
  snap: &Snapshot,
  client: &Ecs,
  u: &Update,
  original: &[Value],
) -> Result<Analysis, ApiError> {
  let InstanceId::Aliyun(id) = &u.instance else {
    return Err(stale());
  };
  let vms = client
    .group_instances(&id.region, &u.group)
    .await
    .map_err(provider)?;
  if !vms.iter().any(|vm| vm["InstanceId"] == id.instance_id) {
    return Err(stale());
  }
  let mut result = Analysis {
    members: String::new(),
    lockout: vms.len() > 1,
    changes: vec![],
    probes: vec![],
    online: BTreeSet::new(),
  };
  let mut membership = Vec::new();
  let mut others = BTreeMap::new();
  let mut peers = state.hub.online_servers();
  peers.retain(|s| state.hub.is_online(s));
  let net = snap.net(&snap.world);
  let m = &u.mutation;
  for vm in &vms {
    let server = owner(snap, id, vm);
    let label = server.map(str::to_owned).unwrap_or_else(|| {
      format!(
        "{}（{}，未接入）",
        vm["InstanceName"].as_str().unwrap_or_default(),
        vm["InstanceId"].as_str().unwrap_or_default()
      )
    });
    let mut keys = groups(vm)?;
    keys.sort_unstable();
    if !keys.contains(&u.group.as_str()) {
      return Err(ApiError::invalid(
        "无法确认实例主网卡的安全组，请在控制台核对",
      ));
    }
    let mut merged = vec![];
    for key in keys {
      let rows = if key == u.group {
        original.to_vec()
      } else {
        if !others.contains_key(key) {
          let (_, rows) = client
            .ingress(&id.region, key)
            .await
            .map_err(provider)?;
          others.insert(key, rows);
        }
        others[key].clone()
      };
      merged.push((key, String::new(), rows));
    }
    let ips = public_addresses(vm);
    let critical = critical(state, snap, server);
    membership.push(json!([
      vm["InstanceId"],
      server,
      ips,
      critical,
      merged
        .iter()
        .map(|(k, _, r)| (*k, rules::fingerprint(r)))
        .collect::<Vec<_>>()
    ]));
    let before =
      cloud_firewall::aliyun::parse(vm, &merged).ok_or_else(stale)?;
    let target = &mut merged
      .iter_mut()
      .find(|g| g.0 == u.group)
      .ok_or_else(stale)?
      .2;
    if let Some(old) = &m.before {
      target.retain(|r| r != old);
    }
    target.extend(m.after.iter().cloned());
    let after =
      cloud_firewall::aliyun::parse(vm, &merged).ok_or_else(stale)?;
    let changes = differences(&before, &after, &merged, m);
    result.changes.push(format!(
      "{label} · {}",
      if changes.is_empty() {
        "公网端口结论不变".to_string()
      } else {
        changes.join("，")
      }
    ));
    for (port, udp) in critical {
      if m
        .before
        .iter()
        .chain(&m.after)
        .any(|r| covers(r, udp, port))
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
              .any(|r| covers(r, false, port));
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
  result.members = rules::fingerprint(&membership);
  if result.lockout {
    watch::add_core(state, snap, &peers, &mut result.probes);
    result.online.extend(peers);
  }
  Ok(result)
}

fn summary(rule: &Value) -> String {
  let v = rules::view(rule);
  let get = |key: &str| v[key].as_str().unwrap_or_default();
  format!(
    "{} {}/{}，来源 {}，优先级 {} {}",
    if get("policy") == "allow" {
      "允许"
    } else {
      "拒绝"
    },
    get("proto"),
    get("ports"),
    get("source"),
    v["priority"],
    get("description")
  )
}

pub(super) async fn plan(
  state: &AppState,
  req: CloudPlan,
) -> Result<Planned, ApiError> {
  let server_name = match &req.cloud {
    CloudAction::Firewall { server, .. } => server.clone(),
    _ => unreachable!(),
  };
  let snap = snapshot::load(&state.db).await?;
  let (client, instance, account, revision) =
    match open_machine(state, &snap, &server_name).await? {
      MachineClient::Google {
        client,
        id,
        account,
        revision,
      } => {
        return gcp::plan(
          state, &snap, req, client, id, account, revision,
        )
        .await;
      }
      MachineClient::Aliyun {
        client,
        id,
        account,
        revision,
      } => {
        if !client.has_point(CloudPoint::Firewall) {
          return Err(points::aliyun_point_denied(
            Some(&client.granted),
            &server_name,
            CloudPoint::Firewall,
          ));
        }
        (client, id, account, revision)
      }
    };
  let CloudAction::Firewall {
    server,
    group,
    rule,
    value,
  } = req.cloud
  else {
    unreachable!()
  };
  let vm = client.instance(&instance).await.map_err(provider)?;
  let key = select_group(&vm, group.as_deref(), &server)?;
  let wrapped = InstanceId::Aliyun(instance.clone());
  watch::idle(state, &wrapped, &key).await?;
  let (name, permissions) = client
    .ingress(&instance.region, &key)
    .await
    .map_err(provider)?;
  let before = rule
    .as_ref()
    .map(|code| {
      permissions
        .iter()
        .find(|r| choice(&key, Some(r)) == *code)
        .ok_or_else(stale)
    })
    .transpose()?;
  let mut b = Builder::default();
  b.full_baseline = true;
  let Some(mutation) =
    rules::prepare(&permissions, before, value.as_ref())?
  else {
    b.warnings
      .push("规则已存在或没有变化，不会写入或撤回已有规则".into());
    return Ok(planner::finish_plan(
      &snap,
      &snap.world,
      b,
      vec![],
      BTreeSet::new(),
      req.note.as_deref(),
    ));
  };
  let group = title(&name, &key);
  let mut update = Update {
    server,
    instance: wrapped,
    group: key,
    fingerprint: rules::fingerprint(&permissions),
    members: String::new(),
    mutation,
    lockout: false,
  };
  let analysis =
    analyze(state, &snap, &client, &update, &permissions).await?;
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
    "{group} · {} → {}",
    m.before
      .as_ref()
      .map(summary)
      .unwrap_or_else(|| "无".into()),
    m.after.as_ref().map(summary).unwrap_or_else(|| "无".into())
  );
  if m
    .before
    .as_ref()
    .is_some_and(|r| rules::view(r)["priority"] == 110)
  {
    b.warnings.push(
      "云端默认优先级为 110，修改或恢复时按接口上限写为 100。".into(),
    );
  }
  if m.after.as_ref().is_some_and(|r| {
    r["Description"].as_str().unwrap_or_default().is_empty()
  }) {
    b.warnings.push(
      "新建规则未填备注时会保留 Wharf 标记，便于安全撤回。".into(),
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
  let item = b.item(
    format!("cloud/{}/firewall", update.server),
    Layer::CloudFirewall,
    action,
    m.before.as_ref().map(rules::view),
    m.after.as_ref().map(rules::view),
    impacts,
    reason,
  );
  let operation = Operation {
    account,
    project: update.instance.project_or_account().to_owned(),
    revision,
    seed: crate::world::new_id("cloud"),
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
    &snap,
    &snap.world,
    b,
    vec![],
    BTreeSet::new(),
    req.note.as_deref(),
  ))
}
