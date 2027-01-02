//! 只读核对云主机的入站规则。缓存里不放凭据和原始响应。
pub(crate) mod aliyun;

use crate::{
  cloud, db, snapshot::Snapshot, source_trust, state::AppState,
};
use futures_util::future::join_all;
use ipnet::IpNet;
use serde_json::Value;
use std::{
  collections::BTreeMap,
  net::IpAddr,
  sync::{Arc, Mutex},
  time::Duration,
};
use tokio::time::{Instant, timeout_at};
use wharf_api_types::{
  agent::Listen,
  cloud::{AliyunIdentity, GcpIdentity},
  view::{CloudFirewallView, UnusedFirewallRule},
};
use wharf_providers::{
  error::code,
  gcp::{InterfaceFirewall, Session},
};

const MAX_AGE: i64 = 2 * 60 * 60 * 1000;
const POLICY: &str = "使用了防火墙策略，暂不支持核对";
const INVALID: &str = "云防火墙数据不完整或格式不支持";

// 多张网卡、双栈取最大值，未知只能被明确的全放行覆盖。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
  Closed,
  Limited,
  Unknown,
  Open,
}

impl Reach {
  pub fn label(self) -> &'static str {
    match self {
      Self::Closed => "closed",
      Self::Limited => "limited",
      Self::Unknown => "unknown",
      Self::Open => "open",
    }
  }
}

struct Rule {
  name: String,
  priority: u16,
  deny: bool,
  unknown: bool,
  sources: Vec<IpNet>,
  proto: &'static str,
  ports: Vec<(u16, u16)>,
}

impl Rule {
  fn covered_by(&self, denied: &[IpNet]) -> bool {
    self
      .sources
      .iter()
      .all(|n| denied.iter().any(|d| d.contains(n)))
  }

  fn matches(&self, proto: &str, port: u16) -> bool {
    (self.proto == "all" || self.proto == proto)
      && (self.ports.is_empty()
        || self.ports.iter().any(|&(a, b)| a <= port && port <= b))
  }
}

fn public(net: &IpNet) -> bool {
  // 跨过非公网段边界的大网段也要算。比如 0.0.0.0/1 两端都非公网。
  let global = |ip: IpAddr| {
    let ip = ip.to_canonical();
    source_trust::is_global_unicast(ip)
      && !matches!(ip, IpAddr::V4(v) if matches!(v.octets()[0], 0 | 240..))
  };
  match net {
    IpNet::V4(n) if n.network().octets()[0] >= 224 => false,
    _ => {
      net.prefix_len() < 7
        || global(net.network())
        || global(net.broadcast())
    }
  }
}

fn list<'a>(v: &'a Value, key: &str) -> Option<&'a [Value]> {
  match v.get(key) {
    None => Some(&[]),
    Some(a) => Some(a.as_array()?.as_slice()),
  }
}

fn range(v: &Value) -> Option<(u16, u16)> {
  let number = |s: &str| {
    if s.bytes().all(|c| c.is_ascii_digit()) {
      s.parse::<u16>().ok()
    } else {
      None
    }
  };
  let s = v.as_str()?;
  let (a, b) = s.split_once('-').unwrap_or((s, s));
  let (a, b) = (number(a)?, number(b)?);
  (a <= b).then_some((a, b))
}

fn network(v: &Value) -> Option<IpNet> {
  let raw = v.as_str()?;
  raw
    .parse()
    .ok()
    .or_else(|| raw.parse::<IpAddr>().ok().map(IpNet::from))
}

fn parse_rules(
  body: &Value,
  v6: bool,
  keep_partial_deny: bool,
) -> Option<Vec<Rule>> {
  let mut rules = vec![];
  for r in body["firewalls"].as_array()? {
    if r.get("disabled").map_or(Some(false), Value::as_bool)? {
      continue;
    }
    match r["direction"].as_str()? {
      "EGRESS" => continue,
      "INGRESS" => {}
      _ => return None,
    }
    let name = r["name"].as_str().filter(|s| !s.is_empty())?;
    let priority = u16::try_from(r["priority"].as_u64()?).ok()?;
    let allowed = list(r, "allowed")?;
    let denied = list(r, "denied")?;
    if denied.is_empty() == allowed.is_empty() {
      return None;
    }
    let deny = !denied.is_empty();
    let destinations = list(r, "destinationRanges")?;
    for dest in destinations {
      network(dest)?;
    }
    let mut sources = list(r, "sourceRanges")?
      .iter()
      .map(network)
      .collect::<Option<Vec<_>>>()?;
    let tags = list(r, "sourceTags")?;
    let accounts = list(r, "sourceServiceAccounts")?;
    for tag in tags.iter().chain(accounts) {
      tag.as_str().filter(|s| !s.is_empty())?;
    }
    if sources.is_empty() && tags.is_empty() && accounts.is_empty() {
      sources.push("0.0.0.0/0".parse().ok()?);
    }
    sources.retain(|n| n.addr().is_ipv6() == v6 && public(n));
    let full = sources.iter().any(|n| n.prefix_len() == 0);
    for entry in allowed.iter().chain(denied) {
      let protocol = &entry["IPProtocol"];
      let proto = match protocol.as_str() {
        Some("tcp") => "tcp",
        Some("udp") => "udp",
        Some("all") => "all",
        Some("icmp" | "esp" | "ah" | "ipip" | "sctp" | "icmpv6") => {
          ""
        }
        raw => {
          let number = match raw {
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => {
              n.parse::<u8>().ok()?
            }
            _ => u8::try_from(protocol.as_u64()?).ok()?,
          };
          match number {
            6 => "tcp",
            17 => "udp",
            _ => "",
          }
        }
      };
      let ports = list(entry, "ports")?
        .iter()
        .map(range)
        .collect::<Option<Vec<_>>>()?;
      if proto.is_empty()
        || sources.is_empty()
        || (deny
          && ((!keep_partial_deny && !full)
            || !destinations.is_empty()))
      {
        continue;
      }
      rules.push(Rule {
        name: name.into(),
        priority,
        deny,
        unknown: false,
        sources: sources.clone(),
        proto,
        ports,
      });
    }
  }
  rules.sort_by_key(|r| (r.priority, !r.deny));
  Some(rules)
}

struct Stack {
  v6: bool,
  rules: Option<Vec<Rule>>,
}

impl Stack {
  fn reach(&self, proto: &str, port: u16) -> Reach {
    let Some(rules) = &self.rules else {
      return Reach::Unknown;
    };
    let mut result = Reach::Closed;
    let mut denied = Vec::new();
    for rule in rules.iter().filter(|r| r.matches(proto, port)) {
      if rule.unknown {
        return Reach::Unknown;
      }
      let full = rule.sources.iter().any(|n| n.prefix_len() == 0);
      if rule.deny {
        if full {
          break;
        }
        denied.extend_from_slice(&rule.sources);
      } else if full && denied.is_empty() {
        return Reach::Open;
      } else if result == Reach::Closed
        && (denied.is_empty()
          || !rule.covered_by(&IpNet::aggregate(&denied)))
      {
        result = Reach::Limited;
      }
    }
    result
  }

  fn public_rules(
    &self,
    listens: Option<&[Listen]>,
    out: &mut Vec<UnusedFirewallRule>,
    unused: &mut Vec<UnusedFirewallRule>,
  ) {
    let Some(rules) = &self.rules else { return };
    for (i, r) in rules.iter().enumerate() {
      if r.deny || r.unknown {
        continue;
      }
      // 只检查区间起点和更高优先级拒绝段之后的第一个端口。
      let denied = || {
        rules[..i].iter().filter(|d| {
          (d.unknown || d.deny)
            && (d.proto == r.proto || d.proto == "all")
        })
      };
      let blocked = |proto: &str, port| {
        let mut partial = Vec::new();
        for d in denied().filter(|d| d.matches(proto, port)) {
          if d.unknown || r.covered_by(&d.sources) {
            return true;
          }
          partial.extend_from_slice(&d.sources);
        }
        !partial.is_empty()
          && r.covered_by(&IpNet::aggregate(&partial))
      };
      let ranges = if r.ports.is_empty() {
        &[(1, u16::MAX)][..]
      } else {
        &r.ports
      };
      if !ranges.iter().any(|&(lo, hi)| {
        std::iter::once(lo)
          .chain(
            denied()
              .flat_map(|d| &d.ports)
              .filter_map(|&(_, b)| b.checked_add(1)),
          )
          .any(|p| lo <= p && p <= hi && !blocked(r.proto, p))
      }) {
        continue;
      }
      let row = UnusedFirewallRule {
        rule: r.name.clone(),
        proto: r.proto.into(),
        ports: r
          .ports
          .iter()
          .map(|(a, b)| {
            if a == b {
              a.to_string()
            } else {
              format!("{a}-{b}")
            }
          })
          .collect::<Vec<_>>()
          .join(","),
        source: r
          .sources
          .iter()
          .map(ToString::to_string)
          .collect::<Vec<_>>()
          .join(", "),
      };
      if out.contains(&row) {
        continue;
      }
      if let Some(listens) = listens
        && !listens.iter().any(|l| {
          r.matches(&l.proto, l.port)
            && !blocked(&l.proto, l.port)
            && (l.addr == "*"
              || l.addr.parse::<IpAddr>().is_ok_and(|ip| {
                ip.is_ipv6() == self.v6
                  && !ip.to_canonical().is_loopback()
              }))
        })
      {
        unused.push(row.clone());
      }
      out.push(row);
    }
  }
}

#[derive(Default)]
pub(crate) struct Firewall {
  stacks: Vec<Stack>,
  error: Option<&'static str>,
}

impl Firewall {
  // 探测机来源已知时匹配其网段；来源未知时只把完全关闭视为有意关闭。
  pub(crate) fn permits(
    &self,
    target: IpAddr,
    port: u16,
    source: Option<IpAddr>,
  ) -> Option<bool> {
    let family = if target.is_ipv6() { "ipv6" } else { "ipv4" };
    let Some(source) =
      source.filter(|ip| ip.is_ipv6() == target.is_ipv6())
    else {
      return match self.reach("tcp", port, Some(family)) {
        Reach::Closed => Some(false),
        Reach::Open => Some(true),
        _ => None,
      };
    };
    for stack in
      self.stacks.iter().filter(|s| s.v6 == target.is_ipv6())
    {
      for r in stack
        .rules
        .as_ref()?
        .iter()
        .filter(|r| r.matches("tcp", port))
      {
        if r.unknown {
          return None;
        }
        if r.sources.iter().any(|net| net.contains(&source)) {
          return Some(!r.deny);
        }
      }
    }
    Some(false)
  }

  pub(crate) fn parse(nics: Vec<InterfaceFirewall>) -> Self {
    Self::parse_with(nics, false)
  }

  pub(crate) fn parse_for_change(
    nics: Vec<InterfaceFirewall>,
  ) -> Self {
    Self::parse_with(nics, true)
  }

  fn parse_with(
    nics: Vec<InterfaceFirewall>,
    keep_partial_deny: bool,
  ) -> Self {
    let mut result = Self::default();
    for nic in nics {
      let body = &nic.effective;
      let policies = list(body, "firewallPolicys");
      if policies.is_some_and(|ps| {
        ps.iter()
          .any(|p| list(p, "rules").is_some_and(|a| !a.is_empty()))
      }) {
        return Self {
          stacks: vec![],
          error: Some(POLICY),
        };
      }
      let valid = policies.is_some_and(|ps| {
        ps.iter()
          .all(|p| p.is_object() && list(p, "rules").is_some())
      });
      for (v6, present) in [(false, nic.ipv4), (true, nic.ipv6)] {
        if present {
          let rules = if valid {
            parse_rules(body, v6, keep_partial_deny)
          } else {
            None
          };
          if rules.is_none() {
            result.error = Some(INVALID);
          }
          result.stacks.push(Stack { v6, rules });
        }
      }
    }
    result
  }

  pub(crate) fn reach(
    &self,
    proto: &str,
    port: u16,
    family: Option<&str>,
  ) -> Reach {
    if self.stacks.is_empty() && self.error.is_some() {
      return Reach::Unknown;
    }
    self
      .stacks
      .iter()
      .filter(|s| match family {
        Some("ipv4") => !s.v6,
        Some("ipv6") => s.v6,
        _ => true,
      })
      .map(|s| s.reach(proto, port))
      .max()
      .unwrap_or(Reach::Closed)
  }
}

#[derive(Clone, PartialEq, Eq)]
enum Identity {
  Google(GcpIdentity),
  Aliyun(AliyunIdentity),
}

#[derive(Clone)]
pub struct Cached {
  id: Identity,
  account: String,
  last: Option<(i64, Arc<Firewall>)>,
  read_failed: bool,
  error: Option<String>,
}

static CACHE: Mutex<BTreeMap<String, Cached>> =
  Mutex::new(BTreeMap::new());

fn target<'a>(
  snap: &'a Snapshot,
  server: &str,
) -> Option<(Identity, &'a str)> {
  let agent = snap.agent(server)?;
  let report = agent.report.as_ref()?;
  if let Some(id) = &report.gcp {
    return Some((
      Identity::Google(id.clone()),
      snap.gcp_accounts.get(&id.project)?,
    ));
  }
  let id = report.aliyun.as_ref()?;
  let account = snap.aliyun_accounts.get(&id.account_id)?;
  if agent.public_key.is_none()
    || !id.valid()
    || snap.agents.iter().any(|other| {
      other.server != server
        && other.public_key.is_some()
        && snap.world.servers.contains_key(&other.server)
        && other.report.as_ref().and_then(|r| r.aliyun.as_ref())
          == Some(id)
    })
  {
    return None;
  }
  Some((Identity::Aliyun(id.clone()), account))
}

pub(crate) fn linked_instance(
  snap: &Snapshot,
  server: &str,
) -> Option<(AliyunIdentity, String)> {
  match target(snap, server)? {
    (Identity::Aliyun(id), name)
      if snap.world.servers.contains_key(server) =>
    {
      Some((id, name.into()))
    }
    _ => None,
  }
}

pub(crate) fn linked_gcp_instance(
  snap: &Snapshot,
  server: &str,
) -> Option<(GcpIdentity, String)> {
  if !snap.world.servers.contains_key(server) {
    return None;
  }
  let agent = snap.agent(server)?;
  agent.public_key.as_ref()?;
  let id = agent.report.as_ref()?.gcp.as_ref()?;
  if id.id.is_empty()
    || id.id.len() > 20
    || !id.id.bytes().all(|b| b.is_ascii_digit())
    || !wharf_providers::gcp::valid_name(&id.project)
    || !wharf_providers::gcp::valid_name(&id.zone)
  {
    return None;
  }
  let account = snap.gcp_accounts.get(&id.project)?;
  if snap.agents.iter().any(|other| {
    other.server != server
      && other.public_key.is_some()
      && snap.world.servers.contains_key(&other.server)
      && other.report.as_ref().and_then(|r| r.gcp.as_ref())
        == Some(id)
  }) {
    return None;
  }
  Some((id.clone(), account.clone()))
}

pub fn configured(snap: &Snapshot, server: &str) -> bool {
  target(snap, server).is_some()
}

pub fn cached(snap: &Snapshot, server: &str) -> Option<Cached> {
  let target = target(snap, server);
  let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
  if let Some(entry) = cache.get(server) {
    if target.as_ref().is_some_and(|(id, name)| {
      *id == entry.id && *name == entry.account
    }) {
      return Some(entry.clone());
    }
    cache.remove(server);
  }
  let (id, account) = target?;
  Some(Cached::new(id, account))
}

impl Cached {
  fn new(id: Identity, account: &str) -> Self {
    Self {
      id,
      account: account.into(),
      last: None,
      read_failed: false,
      error: None,
    }
  }

  fn current(&self, now: i64) -> Option<&Firewall> {
    let (at, firewall) = self.last.as_ref()?;
    (now.saturating_sub(*at) <= MAX_AGE).then_some(firewall)
  }

  pub fn reach(
    &self,
    proto: &str,
    port: u16,
    family: Option<&str>,
  ) -> Reach {
    let Some(fw) = self.current(db::now_ms()) else {
      return Reach::Unknown;
    };
    // 读取失败仍展示上次的规则，但不能根据过期判断压掉端口提醒。
    if matches!(self.id, Identity::Aliyun(_)) && self.read_failed {
      return Reach::Unknown;
    }
    fw.reach(proto, port, family)
  }

  pub fn view(
    &self,
    listens: Option<&[Listen]>,
  ) -> CloudFirewallView {
    let mut unused = vec![];
    let rules = self.current(db::now_ms()).map(|f| {
      let mut rules = vec![];
      for stack in &f.stacks {
        stack.public_rules(listens, &mut rules, &mut unused);
      }
      rules
    });
    CloudFirewallView {
      account: self.account.clone(),
      checked_at: self.last.as_ref().map(|v| v.0),
      error: self.error.clone(),
      rules,
      unused,
    }
  }

  fn update(
    &mut self,
    server: &str,
    result: Result<Firewall, String>,
  ) {
    self.read_failed = result.is_err();
    let error = match result {
      Ok(fw) => {
        let error = fw.error.map(str::to_owned);
        self.last = Some((db::now_ms(), Arc::new(fw)));
        error
      }
      Err(e) => Some(e),
    };
    if let Some(e) = &error
      && self.error != error
    {
      tracing::warn!("核对 {server} 云防火墙失败：{e}");
    }
    self.error = error;
  }
}

enum Client {
  Google(Session),
  Aliyun(wharf_providers::aliyun::Session),
}

async fn read(
  session: Result<&Client, &String>,
  id: &Identity,
) -> Result<Firewall, String> {
  let result = match (session.map_err(String::clone)?, id) {
    (Client::Google(client), Identity::Google(id)) => {
      client.effective_firewalls(id).await.map(Firewall::parse)
    }
    (Client::Aliyun(client), Identity::Aliyun(id)) => {
      return aliyun::read(client, id).await.map_err(|e| e.message);
    }
    _ => return Err("云账号与实例不匹配".into()),
  };
  match result {
    Ok(fw) => Ok(fw),
    // 不完整的响应不能用旧的“已拦截”覆盖。
    Err(e) if e.code == code::PROVIDER_RESPONSE => Ok(Firewall {
      stacks: vec![],
      error: Some(INVALID),
    }),
    Err(e) => Err(e.message),
  }
}

pub async fn refresh(
  state: &AppState,
  snap: &Snapshot,
  only: Option<&str>,
) {
  if state.core_move.frozen() {
    return;
  }
  let mut projects = BTreeMap::<&str, Vec<(&str, Identity)>>::new();
  {
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.retain(|s, c| {
      snap.world.servers.contains_key(s)
        && target(snap, s)
          .is_some_and(|(id, name)| id == c.id && name == c.account)
    });
  }
  for server in snap.world.servers.keys() {
    if only.is_none_or(|s| s == server)
      && let Some((id, account)) = target(snap, server)
    {
      projects.entry(account).or_default().push((server, id));
    }
  }
  // 登录和所有实例共用同一截止时间，慢请求不拖住同项目的其他机器。
  let deadline = Instant::now() + Duration::from_secs(75);
  let mut batches = vec![];
  for (account, servers) in projects {
    batches.push(async move {
      let client = match &servers[0].1 {
        Identity::Aliyun(id) => {
          aliyun::open(state, account, id, deadline)
            .await
            .map(Client::Aliyun)
        }
        Identity::Google(_) => {
          match timeout_at(deadline, cloud::session(state, account))
            .await
          {
            Ok(Ok((client, _))) => Ok(Client::Google(client)),
            Ok(Err(e))
              if e.code == wharf_api_types::ErrorCode::Provider =>
            {
              Err(e.message)
            }
            Ok(Err(_)) => Err("读取云账号失败".into()),
            Err(_) => Err("读取云防火墙超时".into()),
          }
        }
      };
      let mut requests = vec![];
      for (server, id) in servers {
        let session = client.as_ref();
        requests.push(async move {
          if state.core_move.frozen() {
            return;
          }
          let result = timeout_at(deadline, read(session, &id))
            .await
            .unwrap_or_else(|_| Err("读取云防火墙超时".into()));
          if state.core_move.frozen() {
            return;
          }
          {
            let mut cache =
              CACHE.lock().unwrap_or_else(|e| e.into_inner());
            let entry = cache
              .entry(server.into())
              .or_insert_with(|| Cached::new(id.clone(), account));
            if entry.id != id || entry.account != account {
              return;
            }
            entry.update(server, result);
          }
          if only.is_none()
            && let Err(e) =
              crate::exposure::recheck(state, server).await
          {
            tracing::warn!("重新核对 {server} 监听端口失败：{e}");
          }
        });
      }
      join_all(requests).await;
    });
  }
  join_all(batches).await;
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  fn nic(effective: Value) -> InterfaceFirewall {
    InterfaceFirewall {
      ipv4: true,
      ipv6: true,
      effective,
    }
  }

  #[test]
  fn effective_ingress() {
    use Reach::*;
    let allow = json!({"name":"a","direction":"INGRESS","priority":100,"allowed":[{"IPProtocol":"tcp","ports":["443"]}]});
    let change = |extra: Value| {
      let mut rule = allow.clone();
      rule
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
      rule
    };
    let deny = |priority: u16| json!({"name":"d","direction":"INGRESS","priority":priority,"denied":[{"IPProtocol":"all"}]});
    let limited = change(json!({"sourceRanges":["203.0.113.0/24"]}));
    let v6 = change(json!({"sourceRanges":["::/0"]}));
    let mut partial_deny = deny(10);
    partial_deny["sourceRanges"] = json!(["203.0.113.0/24"]);
    let mut dest_deny = deny(10);
    dest_deny["destinationRanges"] = json!(["203.0.113.1/32"]);
    for (rules, expected) in [
      (json!([allow]), Open),
      (json!([]), Closed),
      (json!([allow, deny(100)]), Closed),
      (json!([allow, deny(50)]), Closed),
      (json!([limited, deny(200)]), Limited),
      (json!([limited, allow]), Open),
      (json!([partial_deny, allow]), Open),
      (json!([dest_deny, allow]), Open),
      (
        json!([change(
          json!({"sourceRanges":["100.64.0.0/10","10.0.0.0/8"]})
        )]),
        Closed,
      ),
      (
        json!([change(json!({"sourceRanges":["0.0.0.0/1"]}))]),
        Limited,
      ),
      (json!([change(json!({"sourceTags":["web"]}))]), Closed),
      (json!([change(json!({"disabled":true}))]), Closed),
      (json!([change(json!({"direction":"EGRESS"}))]), Closed),
      (
        json!([change(
          json!({"allowed":[{"IPProtocol":"6","ports":["442-444"]}]})
        )]),
        Open,
      ),
      (
        json!([change(json!({"allowed":[{"IPProtocol":"all"}]}))]),
        Open,
      ),
      (
        json!([change(json!({"allowed":[{"IPProtocol":"icmp"}]}))]),
        Closed,
      ),
      (
        json!([change(json!({"allowed":[{"IPProtocol":"bad"}]}))]),
        Unknown,
      ),
      (
        json!([change(
          json!({"allowed":[{"IPProtocol":"tcp","ports":["443-"]}]})
        )]),
        Unknown,
      ),
      (json!([{}]), Unknown),
    ] {
      let fw = Firewall::parse(vec![nic(json!({"firewalls":rules}))]);
      assert_eq!(
        fw.reach("tcp", 443, Some("ipv4")),
        expected,
        "{rules}"
      );
    }
    let udp = change(
      json!({"allowed":[{"IPProtocol":"17","ports":["53-54"]}]}),
    );
    let fw =
      Firewall::parse(vec![nic(json!({"firewalls":[udp,v6]}))]);
    assert_eq!(fw.reach("udp", 54, Some("ipv4")), Open);
    assert_eq!(fw.reach("udp", 55, None), Closed);
    assert_eq!(fw.reach("tcp", 443, Some("ipv4")), Closed);
    assert_eq!(fw.reach("tcp", 443, Some("ipv6")), Open);
    let mut unused = vec![];
    fw.stacks[0].public_rules(
      Some(&[Listen {
        proto: "udp".into(),
        port: 54,
        addr: "::1".into(),
        ..Default::default()
      }]),
      &mut vec![],
      &mut unused,
    );
    assert_eq!(unused[0].ports, "53-54");
    unused.clear();
    fw.stacks[0].public_rules(
      Some(&[Listen {
        proto: "udp".into(),
        port: 53,
        addr: "100.64.0.1".into(),
        ..Default::default()
      }]),
      &mut vec![],
      &mut unused,
    );
    assert!(unused.is_empty());
    let fw = Firewall::parse(vec![
      nic(json!({"firewalls":[limited,v6]})),
      nic(json!({})),
    ]);
    assert_eq!(fw.reach("tcp", 443, Some("ipv4")), Unknown);
    assert_eq!(fw.reach("tcp", 443, Some("dual")), Open);
    let fw = Firewall::parse(vec![
      nic(json!({"firewalls":[allow]})),
      nic(json!({"firewallPolicys":[{"rules":[{}]}]})),
    ]);
    assert_eq!(fw.error, Some(POLICY));
    assert_eq!(fw.reach("tcp", 443, None), Unknown);
  }

  #[test]
  fn failed_read_expires_after_two_hours() {
    let mut cached = Cached::new(
      Identity::Google(GcpIdentity {
        id: "123".into(),
        zone: "zone-a".into(),
        project: "proj-a".into(),
      }),
      "s1",
    );
    cached.update("s1", Ok(Firewall::default()));
    let at = cached.last.as_ref().unwrap().0;
    cached.update("s1", Err("超时".into()));
    assert_eq!(
      cached.current(at + MAX_AGE).unwrap().reach("tcp", 80, None),
      Reach::Closed
    );
    assert!(cached.current(at + MAX_AGE + 1).is_none());
  }
}
