//! 入方向规则校验与单条变更。回滚时只读取并撤销本次写入的规则。
use crate::cloud::{provider, request_id};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};
use wharf_api_types::{
  ApiError, ErrorCode,
  cloud::{CloudPoint, FirewallRule},
};
use wharf_providers::aliyun::Session;

pub(super) fn fingerprint(rules: &[Value]) -> String {
  // ECS 不保证分页顺序。哈希保留原始 ID、优先级和所有未知字段。
  let mut rows: Vec<_> = rules.iter().map(Value::to_string).collect();
  rows.sort_unstable();
  hex::encode(Sha256::digest(rows.join("\n")))
}

pub(super) fn check_fingerprint(
  rules: &[Value],
  expected: &str,
) -> Result<(), ApiError> {
  if fingerprint(rules) != expected {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "安全组规则已变化，请重新预览",
      )
      .with_hint("重新读取安全组规则并生成计划"),
    );
  }
  Ok(())
}

const ID: &str = "SecurityGroupRuleId";
const SOURCES: [&str; 4] = [
  "SourceCidrIp",
  "Ipv6SourceCidrIp",
  "SourceGroupId",
  "SourcePrefixListId",
];
const CONSOLE: &str = "无法完整恢复这条规则，请去阿里云控制台操作";

fn text<'a>(r: &'a Value, key: &str) -> &'a str {
  r[key].as_str().unwrap_or_default()
}

fn priority(r: &Value) -> Option<u16> {
  r["Priority"]
    .as_u64()
    .and_then(|n| n.try_into().ok())
    .or_else(|| text(r, "Priority").parse().ok())
}

fn proto(r: &Value) -> String {
  match text(r, "IpProtocol").to_ascii_lowercase().as_str() {
    "6" => "tcp".into(),
    "17" => "udp".into(),
    n => n.into(),
  }
}

fn network(s: &str) -> Option<IpNet> {
  s.parse()
    .ok()
    .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

fn ports(raw: &str) -> Option<(u16, u16)> {
  let (lo, hi) = raw
    .split_once('/')
    .or_else(|| raw.split_once('-'))
    .unwrap_or((raw, raw));
  let (lo, hi) = (lo.parse().ok()?, hi.parse().ok()?);
  (lo > 0 && lo <= hi).then_some((lo, hi))
}

// 仅允许回写 AuthorizeSecurityGroup.Permissions 支持的字段。
// 任一未知非空限制都可能改变恢复后的范围，拒绝删除。
type Fields = BTreeMap<&'static str, String>;
fn fields(r: &Value) -> Option<Fields> {
  const KEYS: &[&str] = &[
    "Policy",
    "Priority",
    "IpProtocol",
    "NicType",
    "Description",
    "SourceCidrIp",
    "Ipv6SourceCidrIp",
    "SourceGroupId",
    "SourcePrefixListId",
    "SourceGroupOwnerAccount",
    "SourceGroupOwnerId",
    "PortRange",
    "PortRangeListId",
    "SourcePortRange",
    "DestCidrIp",
    "Ipv6DestCidrIp",
  ];
  let mut result = Fields::new();
  for (key, value) in r.as_object()? {
    if value.is_null()
      || value == ""
      || matches!(
        key.as_str(),
        ID | "Direction"
          | "CreateTime"
          | "SourceGroupName"
          | "SourcePrefixListName"
          | "PortRangeListName"
      )
    {
      continue;
    }
    let &name = KEYS.iter().find(|&&name| name == key)?;
    let value = match name {
      "Priority" | "SourceGroupOwnerId" if value.is_number() => {
        value.as_u64()?.to_string()
      }
      _ => value.as_str()?.to_owned(),
    };
    result.insert(name, value);
  }
  if r["Direction"] != "ingress"
    || !matches!(priority(r)?, 1..=100 | 110)
    || SOURCES.iter().filter(|&&k| result.contains_key(k)).count()
      != 1
    || !matches!(text(r, "NicType"), "" | "intranet" | "internet")
    || text(r, "Description").chars().count() > 512
  {
    return None;
  }
  for base in ["SourceGroup", "SourcePrefixList", "PortRangeList"] {
    if !text(r, &format!("{base}Name")).is_empty()
      && text(r, &format!("{base}Id")).is_empty()
    {
      return None;
    }
  }
  for key in [
    "SourceCidrIp",
    "Ipv6SourceCidrIp",
    "DestCidrIp",
    "Ipv6DestCidrIp",
  ] {
    if let Some(raw) = result.get_mut(key) {
      let net = network(raw)?;
      if net.addr().is_ipv6() != key.starts_with("Ipv6") {
        return None;
      }
      *raw = net.trunc().to_string();
    }
  }
  if result.contains_key("DestCidrIp")
    && result.contains_key("Ipv6DestCidrIp")
  {
    return None;
  }
  // 查询接口把数字账号 ID 也放在 SourceGroupOwnerAccount 中。
  if let Some(account) = result.get("SourceGroupOwnerAccount")
    && account.bytes().all(|b| b.is_ascii_digit())
  {
    let owner = result.remove("SourceGroupOwnerAccount")?;
    if result
      .insert("SourceGroupOwnerId", owner.clone())
      .is_some_and(|v| v != owner)
    {
      return None;
    }
  }
  if !result.contains_key("SourceGroupId")
    && (result.contains_key("SourceGroupOwnerAccount")
      || result.contains_key("SourceGroupOwnerId"))
  {
    return None;
  }
  let protocol = proto(r);
  if !matches!(
    protocol.as_str(),
    "tcp" | "udp" | "all" | "icmp" | "gre" | "icmpv6"
  ) && protocol.parse::<u8>().is_err()
  {
    return None;
  }
  if result.contains_key("PortRangeListId") {
    if result.contains_key("PortRange") {
      return None;
    }
  } else if matches!(protocol.as_str(), "tcp" | "udp") {
    ports(text(r, "PortRange"))?;
  } else if text(r, "PortRange") != "-1/-1" {
    return None;
  }
  if let Some(range) = result.get("SourcePortRange")
    && range != "-1/-1"
  {
    ports(range)?;
  }
  let policy = text(r, "Policy").to_ascii_lowercase();
  if !matches!(policy.as_str(), "accept" | "drop") {
    return None;
  }
  result.insert("Policy", policy);
  result.insert("IpProtocol", protocol);
  result.entry("NicType").or_insert_with(|| "intranet".into());
  Some(result)
}

fn edit_error(rule: &Value) -> Option<&'static str> {
  let reason = if !text(rule, "SourcePrefixListId").is_empty() {
    "前缀列表规则不支持编辑"
  } else if !text(rule, "PortRangeListId").is_empty() {
    "端口列表规则不支持编辑"
  } else if !text(rule, "SourceGroupId").is_empty() {
    "来源安全组规则不支持编辑"
  } else if ["SourcePortRange", "DestCidrIp", "Ipv6DestCidrIp"]
    .iter()
    .any(|k| !text(rule, k).is_empty())
  {
    "五元组规则不支持编辑"
  } else if !matches!(proto(rule).as_str(), "tcp" | "udp" | "all") {
    "仅支持编辑 TCP、UDP 和全部协议规则"
  } else {
    return None;
  };
  Some(reason)
}

pub(super) fn view(rule: &Value) -> Value {
  let source = SOURCES
    .iter()
    .map(|key| text(rule, key))
    .find(|s| !s.is_empty())
    .unwrap_or_default();
  let raw = text(rule, "PortRange");
  let ports = if raw == "-1/-1" {
    "1-65535".into()
  } else if let Some((a, b)) = ports(raw) {
    if a == b {
      a.to_string()
    } else {
      format!("{a}-{b}")
    }
  } else {
    text(rule, "PortRangeListId").to_owned()
  };
  let policy =
    match text(rule, "Policy").to_ascii_lowercase().as_str() {
      "accept" => "allow",
      "drop" => "deny",
      _ => "unknown",
    };
  let mut result = json!({
    "proto": proto(rule), "ports": ports, "source": source,
    "policy": policy, "description": text(rule, "Description"),
    "priority": priority(rule),
  });
  for (key, name) in [
    ("SourcePortRange", "source_ports"),
    ("DestCidrIp", "destination"),
    ("Ipv6DestCidrIp", "destination"),
  ] {
    if !text(rule, key).is_empty() {
      result[name] = rule[key].clone();
    }
  }
  result
}

pub(super) fn listing(rule: &Value) -> Value {
  let mut result = view(rule);
  if text(rule, ID).is_empty() || fields(rule).is_none() {
    result["remove_error"] = json!(CONSOLE);
    result["edit_error"] = json!(CONSOLE);
  } else if let Some(reason) = edit_error(rule) {
    result["edit_error"] = json!(reason);
  }
  result
}

fn invalid(reason: &str) -> ApiError {
  ApiError::invalid(reason).with_hint("核对规则列表后重新预览")
}

fn desired(
  input: &FirewallRule,
  original: Option<&Value>,
) -> Result<Value, ApiError> {
  let source = network(input.source.trim())
    .ok_or_else(|| invalid("请输入 IP 地址或 CIDR 网段"))?;
  if source.addr() != source.network() {
    return Err(invalid("来源网段应从网络地址开始"));
  }
  let policy = match input.policy.as_str() {
    "allow" => "accept",
    "deny" => "drop",
    _ => return Err(invalid("请选择允许或拒绝")),
  };
  let range = match input.proto.as_str() {
    "all"
      if matches!(
        input.ports.as_str(),
        "1-65535" | "*" | "" | "-1/-1" | "all"
      ) =>
    {
      "-1/-1".into()
    }
    "all" => return Err(invalid("全部协议需要覆盖全部端口")),
    "tcp" | "udp" => {
      let (a, b) = ports(input.ports.trim()).ok_or_else(|| {
        invalid("端口范围为 1–65535，例如 80 或 8000-8100")
      })?;
      format!("{a}/{b}")
    }
    _ => return Err(invalid("请选择 TCP、UDP 或全部协议")),
  };
  let priority = match (original.and_then(priority), input.priority) {
    (Some(110), 100 | 110) => 100,
    (Some(110), _) => {
      return Err(invalid("云端默认规则首次修改时优先级须为 100"));
    }
    (_, n @ 1..=100) => n,
    _ => return Err(invalid("优先级范围为 1–100")),
  };
  if input.description.chars().count() > 512 {
    return Err(invalid("备注最长 512 个字符"));
  }
  let mut rule = json!({
    "Direction":"ingress", "Policy":policy, "Priority":priority,
    "IpProtocol":input.proto, "PortRange":range, "Description":input.description,
    "NicType":original.map(|r| text(r, "NicType"))
      .filter(|s| !s.is_empty()).unwrap_or("intranet"),
  });
  rule[if source.addr().is_ipv6() {
    "Ipv6SourceCidrIp"
  } else {
    "SourceCidrIp"
  }] = json!(source);
  Ok(rule)
}

fn same_key(rule: &Value, target: &Fields) -> bool {
  fields(rule).is_some_and(|mut current| {
    let mut expected = target.clone();
    for k in ["Priority", "Description"] {
      current.remove(k);
      expected.remove(k);
    }
    current == expected
  })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Mutation {
  pub before: Option<Value>,
  pub after: Option<Value>,
  pub(super) replace: bool,
  pub(super) new_id: Option<String>,
  pub(super) removing: bool,
}

pub(super) fn prepare(
  rules: &[Value],
  before: Option<&Value>,
  input: Option<&FirewallRule>,
) -> Result<Option<Mutation>, ApiError> {
  if let Some(old) = before {
    if text(old, ID).is_empty() || fields(old).is_none() {
      return Err(invalid(CONSOLE));
    }
    if input.is_some()
      && let Some(reason) = edit_error(old)
    {
      return Err(invalid(reason));
    }
  } else if input.is_none() {
    return Err(invalid("请选择一条规则"));
  }
  let after = input.map(|i| desired(i, before)).transpose()?;
  let mut replace = false;
  if let Some(new) = &after {
    let target = fields(new).ok_or_else(|| invalid(CONSOLE))?;
    if let Some(old) = before {
      if fields(old).as_ref() == Some(&target) {
        return Ok(None);
      }
      // 两个方向都要能恢复，尤其是从非空备注退回空备注。
      replace = text(old, "SourceCidrIp").is_empty()
        != text(new, "SourceCidrIp").is_empty()
        || text(old, "Description").is_empty()
          != text(new, "Description").is_empty();
      if replace && same_key(old, &target) {
        return Err(invalid(
          "同一规则无法先加后删，请去阿里云控制台更改空备注",
        ));
      }
    }
    if rules.iter().any(|r| {
      before.is_none_or(|old| r[ID] != old[ID])
        && same_key(r, &target)
    }) {
      if before.is_none() {
        return Ok(None);
      }
      return Err(invalid("目标规则已存在，请核对后删除多余的规则"));
    }
  }
  Ok(Some(Mutation {
    before: before.cloned(),
    after,
    replace,
    new_id: None,
    removing: false,
  }))
}

fn conflict() -> ApiError {
  ApiError::new(
    ErrorCode::Conflict,
    "规则已被改动，未覆盖其他人的变更",
  )
  .with_hint("请在阿里云控制台核对规则")
}

fn by_id<'a>(rules: &'a [Value], id: &str) -> Option<&'a Value> {
  rules.iter().find(|r| r[ID] == id)
}

fn restore(rule: &Value) -> Result<Fields, ApiError> {
  let mut target = fields(rule).ok_or_else(|| invalid(CONSOLE))?;
  if priority(rule) == Some(110) {
    target.insert("Priority", "100".into());
  }
  Ok(target)
}

struct Group<'a> {
  client: &'a Session,
  server: &'a str,
  region: &'a str,
  group: &'a str,
  seed: &'a str,
}

impl Group<'_> {
  async fn read(&self) -> Result<Vec<Value>, ApiError> {
    self
      .client
      .ingress(self.region, self.group)
      .await
      .map(|(_, rules)| rules)
      .map_err(|e| {
        provider(e).with_hint("请检查阿里云连接并核对安全组")
      })
  }

  // 不重发写请求。即使响应丢失也要凭回读结果判定。
  async fn write(
    &self,
    step: &str,
    id: Option<&str>,
    target: Option<&Fields>,
  ) -> Result<Vec<Value>, ApiError> {
    let result = self
      .client
      .write_ingress(
        self.region,
        self.group,
        &request_id(self.seed, step),
        id,
        target,
      )
      .await;
    for delay in [0, 400, 1000] {
      if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
      }
      let rules = self.read().await?;
      let done = match (id, target) {
        (Some(id), None) => by_id(&rules, id).is_none(),
        (Some(id), Some(want)) => {
          by_id(&rules, id).and_then(fields).as_ref() == Some(want)
        }
        (None, Some(want)) => rules.iter().any(|r| {
          fields(r).as_ref() == Some(want)
            || (step == "add"
              && result.is_ok()
              && delay == 1000
              && same_key(r, want))
        }),
        _ => false,
      };
      if done {
        return Ok(rules);
      }
    }
    if let Err(e) = result {
      if e.code == wharf_providers::error::code::AUTH_FAILED {
        let mut err = crate::cloud::points::aliyun_point_denied(
          Some(&self.client.granted),
          self.server,
          CloudPoint::Firewall,
        );
        if let Some(d) = err.details.as_mut() {
          d["provider_code"] = json!(e.code);
        }
        return Err(err);
      }
      return Err(
        provider(e).with_hint("请在阿里云控制台核对安全组"),
      );
    }
    Err(
      ApiError::new(
        ErrorCode::Provider,
        "未能确认入方向规则写入结果",
      )
      .with_hint("请在阿里云控制台核对规则后重新预览"),
    )
  }
}

// 新增只返回 RequestId，重复新增也会成功。用计划唯一的备注确认新增的归属，
// 在覆盖该备注前先持久化规则 ID。空备注不能通过 Modify 清除，保留标记。
fn tagged(mut target: Fields, seed: &str) -> Fields {
  target.insert(
    "Description",
    format!("Wharf {}", request_id(seed, "owner")),
  );
  target
}

impl Mutation {
  fn in_place(&self) -> bool {
    self.before.is_some() && self.after.is_some() && !self.replace
  }

  // 控制面在任意两步之间重启，既可按已保存的 ID 复核，也可识别尚未去掉的标记。
  fn owned<'a>(
    &self,
    rules: &'a [Value],
    seed: &str,
  ) -> Result<Option<&'a str>, ApiError> {
    if self.in_place() {
      return Ok(None);
    }
    let Some(new) = &self.after else {
      return Ok(None);
    };
    let expected = fields(new).ok_or_else(conflict)?;
    let marker = tagged(expected.clone(), seed);
    let mut candidates = rules.iter().filter(|r| {
      if let Some(id) = &self.new_id {
        text(r, ID) == id
      } else {
        text(r, "Description") == marker["Description"]
      }
    });
    let Some(rule) = candidates.next() else {
      return Ok(None);
    };
    let live = fields(rule).ok_or_else(conflict)?;
    if candidates.next().is_some()
      || text(rule, ID).is_empty()
      || (live != marker
        && (!expected.contains_key("Description")
          || live != expected))
    {
      return Err(conflict());
    }
    Ok(Some(text(rule, ID)))
  }

  pub(super) fn applied(&self, rules: &[Value], seed: &str) -> bool {
    if let Some(old) = &self.before {
      let current = by_id(rules, text(old, ID));
      if self.in_place() {
        return current.is_some()
          && current.and_then(fields)
            == self.after.as_ref().and_then(fields);
      }
      if !self.removing || current.is_some() {
        return false;
      }
    }
    let Some(new) = &self.after else {
      return true;
    };
    let Ok(Some(id)) = self.owned(rules, seed) else {
      return false;
    };
    text(new, "Description").is_empty()
      || by_id(rules, id).and_then(fields) == fields(new)
  }

  pub(super) async fn apply<F>(
    &mut self,
    client: &Session,
    server: &str,
    region: &str,
    group: &str,
    seed: &str,
    checkpoint: impl Fn(Mutation) -> F,
  ) -> Result<(), ApiError>
  where
    F: Future<Output = Result<(), ApiError>>,
  {
    let ecs = Group {
      client,
      server,
      region,
      group,
      seed,
    };
    if let Some(new) = &self.after {
      let target = fields(new).ok_or_else(conflict)?;
      if let Some(old) = &self.before
        && !self.replace
      {
        ecs
          .write("edit", Some(text(old, ID)), Some(&target))
          .await?;
        return Ok(());
      }
      let marker = tagged(target.clone(), seed);
      let live = ecs.write("add", None, Some(&marker)).await?;
      let Some(id) = self.owned(&live, seed)? else {
        // 对方在最后一次读和新增之间写入了同一规则，不能认领或删除。
        if self.before.is_none() {
          return Ok(());
        }
        return Err(conflict());
      };
      self.new_id = Some(id.into());
      checkpoint(self.clone()).await?;
      if target.contains_key("Description") {
        ecs.write("describe", Some(id), Some(&target)).await?;
      }
    }
    if let Some(old) = &self.before {
      let id = text(old, ID);
      if self.replace {
        let live = ecs.read().await?;
        if by_id(&live, id) != Some(old)
          || self.owned(&live, seed)?.is_none()
        {
          return Err(conflict());
        }
      }
      self.removing = true;
      checkpoint(self.clone()).await?;
      ecs.write("remove", Some(id), None).await?;
    }
    Ok(())
  }

  pub(super) async fn rollback(
    &self,
    client: &Session,
    server: &str,
    region: &str,
    group: &str,
    seed: &str,
  ) -> Result<(), ApiError> {
    let ecs = Group {
      client,
      server,
      region,
      group,
      seed,
    };
    let mut live = ecs.read().await?;
    if let Some(old) = &self.before {
      let id = text(old, ID);
      let saved = restore(old)?;
      let current = by_id(&live, id);
      let unchanged = current == Some(old)
        || current.and_then(fields).as_ref() == Some(&saved);
      if self.in_place() {
        if !unchanged {
          if !self.applied(&live, seed) {
            return Err(conflict());
          }
          ecs.write("undo-edit", Some(id), Some(&saved)).await?;
        }
        return Ok(());
      }
      if self.removing && !unchanged {
        if current.is_some() {
          return Err(conflict());
        }
        if !live.iter().any(|r| fields(r).as_ref() == Some(&saved)) {
          if live.iter().any(|r| same_key(r, &saved)) {
            return Err(conflict());
          }
          live = ecs.write("undo-remove", None, Some(&saved)).await?;
        }
      }
    }
    if let Some(id) = self.owned(&live, seed)? {
      ecs.write("undo-add", Some(id), None).await?;
    }
    Ok(())
  }
}

#[test]
fn rollback_checks_ownership_and_priority() {
  let old = json!({
    "Direction":"ingress","SecurityGroupRuleId":"original",
    "IpProtocol":"TCP","Policy":"Accept","Priority":110,
    "PortRange":"22/22","SourceCidrIp":"0.0.0.0/0",
  });
  let mut new = old.clone();
  new[ID] = json!("added");
  new["Priority"] = json!(100);
  assert_eq!(restore(&old).unwrap(), fields(&new).unwrap());
  new["Description"] = json!("ssh");
  let change = Mutation {
    before: None,
    after: Some(new.clone()),
    replace: false,
    new_id: Some("added".into()),
    removing: false,
  };
  let mut other = new.clone();
  other[ID] = json!("other");
  assert_eq!(
    change
      .owned(&[old, other.clone(), new.clone()], "seed")
      .unwrap(),
    Some("added")
  );
  assert_eq!(change.owned(&[other], "seed").unwrap(), None);
  new["Description"] = json!("changed");
  assert!(change.owned(&[new], "seed").is_err());
}

#[test]
fn stale_even_if_only_an_unrelated_rule_changed() {
  let mut rules = [json!({"Priority":110}), json!({"Priority":30})];
  let saved = fingerprint(&rules);
  rules.reverse();
  check_fingerprint(&rules, &saved).unwrap();
  rules[0]["Priority"] = json!(40);
  assert_eq!(
    check_fingerprint(&rules, &saved).unwrap_err().code,
    ErrorCode::PlanStale
  );
}
