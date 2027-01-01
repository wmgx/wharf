//! ECS 实例的安全组只作用于主网卡。合并各组后再按优先级判定。
use super::{
  AliyunIdentity, AppState, Firewall, INVALID, Instant, Rule, Stack,
  Value, cloud, code, list, network, public, timeout_at,
};
use wharf_providers::{ProviderError, aliyun};

pub(super) async fn open(
  state: &AppState,
  account: &str,
  id: &AliyunIdentity,
  deadline: Instant,
) -> Result<aliyun::Session, String> {
  let result = timeout_at(deadline, async {
    let token =
      cloud::aliyun::subject(state, &id.account_id)
        .await
        .map_err(|_| ProviderError::invalid("签发身份令牌失败"))?;
    aliyun::open(&id.account_id, &id.region, &token).await
  })
  .await
  .unwrap_or_else(|_| {
    Err(ProviderError::new(code::TIMEOUT, "读取云防火墙超时"))
  });
  // 同账号一次刷新只产生一个样本。网络错误打断连续失败，但不能证明已恢复。
  if let Some(_write) =
    state.core_move.background_write("核对阿里云授权")
  {
    let (value, detail) = match &result {
      Ok(_) => (0.0, "只读权限检查通过"),
      Err(e) if aliyun::authorization_failed(e) => {
        (1.0, e.message.as_str())
      }
      Err(_) => (0.5, ""),
    };
    crate::rules::observe(
      state,
      "aliyun.invalid",
      account,
      value,
      detail,
    )
    .await;
  }
  result.map_err(|e| e.message)
}

fn invalid() -> ProviderError {
  ProviderError::new(code::PROVIDER_RESPONSE, INVALID)
}

pub(super) async fn read(
  client: &aliyun::Session,
  id: &AliyunIdentity,
) -> Result<Firewall, ProviderError> {
  let vm = client.instance(id).await?;
  let groups = vm["SecurityGroupIds"]["SecurityGroupId"]
    .as_array()
    .filter(|ids| !ids.is_empty())
    .ok_or_else(invalid)?;
  let mut ingress = Vec::new();
  for group in groups {
    let key = group
      .as_str()
      .filter(|s| !s.is_empty())
      .ok_or_else(invalid)?;
    let (name, rules) = client.ingress(&id.region, key).await?;
    ingress.push((key, name, rules));
  }
  parse(&vm, &ingress).ok_or_else(invalid)
}

pub(crate) fn parse(
  vm: &Value,
  groups: &[(&str, String, Vec<Value>)],
) -> Option<Firewall> {
  let nics =
    vm["NetworkInterfaces"]["NetworkInterface"].as_array()?;
  let mut main = nics.iter().filter(|n| n["Type"] == "Primary");
  let primary = main.next()?;
  if main.next().is_some() {
    return None;
  }
  let ipv4 = vm["EipAddress"]["IpAddress"]
    .as_str()
    .is_some_and(|s| !s.is_empty())
    || !vm["PublicIpAddress"]["IpAddress"].as_array()?.is_empty();
  let ipv6 = !list(&primary["Ipv6Sets"], "Ipv6Set")?.is_empty()
    || !list(&primary["Ipv6PrefixSets"], "Ipv6PrefixSet")?.is_empty();
  let mut fw = Firewall::default();
  for (v6, present) in [(false, ipv4), (true, ipv6)] {
    if present {
      let mut rules = Vec::new();
      for (key, name, permissions) in groups {
        for p in permissions {
          add_rule(&mut rules, p, key, name, v6)?;
        }
      }
      if rules.iter().any(|r| r.unknown) {
        fw.error = Some(
          "部分安全组规则引用了列表或限制了源端口、目的地址，无法核对",
        );
      }
      rules.sort_by_key(|r| (r.priority, !r.deny, !r.unknown));
      fw.stacks.push(Stack {
        v6,
        rules: Some(rules),
      });
    }
    if nics.len() > 1 {
      fw.error = Some("无法核对辅助网卡的安全组");
      fw.stacks.push(Stack { v6, rules: None });
    }
  }
  Some(fw)
}

fn add_rule(
  rules: &mut Vec<Rule>,
  p: &Value,
  key: &str,
  group: &str,
  v6: bool,
) -> Option<()> {
  match p["Direction"].as_str()? {
    "egress" => return Some(()),
    "ingress" => {}
    _ => return None,
  }
  let proto =
    match p["IpProtocol"].as_str()?.to_ascii_lowercase().as_str() {
      "all" => "all",
      "tcp" | "6" => "tcp",
      "udp" | "17" => "udp",
      "icmp" | "icmpv6" | "ipv6-icmp" | "gre" => return Some(()),
      n if n.parse::<u8>().is_ok() => return Some(()),
      _ => return None,
    };
  let set = |key: &str| !p[key].is_null() && p[key] != "";
  if set("SourceGroupId") {
    p["SourceGroupId"].as_str()?;
    return Some(());
  }
  let prefix =
    set("SourcePrefixListId") || set("SourcePrefixListName");
  let port_list = set("PortRangeListId") || set("PortRangeListName");
  let mut sources = Vec::new();
  if !prefix {
    let key = match (set("SourceCidrIp"), set("Ipv6SourceCidrIp")) {
      (true, false) => "SourceCidrIp",
      (false, true) => "Ipv6SourceCidrIp",
      _ => return None,
    };
    let net = network(&p[key])?;
    if net.addr().is_ipv6() != (key == "Ipv6SourceCidrIp") {
      return None;
    }
    if net.addr().is_ipv6() != v6 || !public(&net) {
      return Some(());
    }
    sources.push(net);
  }
  let mut ports = Vec::new();
  if !port_list && p["PortRange"] != "-1/-1" {
    let (a, b) = p["PortRange"].as_str()?.split_once('/')?;
    let (a, b) = (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?);
    if a == 0 || a > b {
      return None;
    }
    ports.push((a, b));
  }
  let source_ports = set("SourcePortRange")
    && !matches!(
      p["SourcePortRange"].as_str(),
      Some("-1/-1" | "1/65535")
    );
  // 文档写的是 1–100 的字符串，实际返回数字，系统默认规则是 110。
  let priority = match &p["Priority"] {
    Value::String(n) => n.parse::<u16>().ok()?,
    n => u16::try_from(n.as_u64()?).ok()?,
  };
  let deny = match p["Policy"].as_str()?.to_ascii_lowercase().as_str()
  {
    "accept" => false,
    "drop" => true,
    _ => return None,
  };
  let name = match p["Description"].as_str().map(str::trim) {
    Some(desc) if !group.is_empty() && !desc.is_empty() => {
      format!("{group} / {desc}")
    }
    _ => key.into(),
  };
  rules.push(Rule {
    name,
    priority,
    deny,
    unknown: prefix
      || port_list
      || source_ports
      || set("DestCidrIp")
      || set("Ipv6DestCidrIp"),
    sources,
    proto,
    ports,
  });
  Some(())
}

#[test]
fn merged_ingress() {
  use super::Reach::*;
  use serde_json::json;
  let vm = json!({
    "PublicIpAddress":{"IpAddress":["203.0.113.1"]},
    "NetworkInterfaces":{"NetworkInterface":[
      {"Type":"Primary","Ipv6Sets":{"Ipv6Set":[{"Ipv6Address":"2001:db8::1"}]}}
    ]}
  });
  let allow = json!({
    "Direction":"ingress","IpProtocol":"TCP","Policy":"Accept",
    "Priority":"10","PortRange":"22/22","SourceCidrIp":"0.0.0.0/0"
  });
  let rule = |patch: Value| {
    let mut p = allow.clone();
    p.as_object_mut()
      .unwrap()
      .extend(patch.as_object().unwrap().clone());
    p
  };
  let groups = [
    (
      "first",
      "a".into(),
      vec![
        allow.clone(),
        rule(
          json!({"SourceCidrIp":"","Ipv6SourceCidrIp":"::/0","Description":"ssh"}),
        ),
        rule(json!({"Priority":"2","PortRange":"80/80"})),
        rule(
          json!({"Priority":"3","PortRange":"81/81","SourcePrefixListId":"list","SourceCidrIp":""}),
        ),
        rule(
          json!({"Priority":"1","PortRange":"82/82","SourceGroupId":"other","SourceCidrIp":""}),
        ),
        rule(
          json!({"Priority":"1","IpProtocol":"UDP","PortRangeListId":"list","PortRange":""}),
        ),
      ],
    ),
    (
      "second",
      "b".into(),
      vec![
        rule(
          json!({"Policy":"Drop","IpProtocol":"ALL","PortRange":"-1/-1"}),
        ),
        rule(json!({"Priority":110,"PortRange":"1/65535"})),
        rule(
          json!({"Priority":1,"PortRange":"443/443","SourcePortRange":"","Ipv6SourceCidrIp":"","SourceGroupId":"","SourcePrefixListId":"","PortRangeListId":""}),
        ),
      ],
    ),
  ];
  let fw = parse(&vm, &groups).unwrap();
  assert_eq!(fw.reach("tcp", 22, Some("ipv4")), Closed);
  assert_eq!(fw.reach("tcp", 22, Some("ipv6")), Open);
  assert_eq!(fw.reach("tcp", 80, None), Open);
  assert_eq!(fw.reach("tcp", 443, Some("ipv4")), Open);
  assert_eq!(fw.reach("tcp", 81, None), Unknown);
  assert_eq!(fw.reach("tcp", 82, None), Closed);
  assert_eq!(fw.reach("udp", 53, Some("ipv4")), Unknown);
  assert_eq!(fw.reach("udp", 53, Some("ipv6")), Closed);
  let mut rows = Vec::new();
  for stack in &fw.stacks {
    stack.public_rules(None, &mut rows, &mut vec![]);
  }
  assert_eq!(rows.len(), 3);
  assert_eq!(rows[0].rule, "second");
  assert_eq!(rows[1].rule, "first");
  assert_eq!(rows[2].rule, "a / ssh");
  let mut multi = vm;
  multi["NetworkInterfaces"]["NetworkInterface"]
    .as_array_mut()
    .unwrap()
    .push(json!({"Type":"Secondary"}));
  let fw = parse(&multi, &groups).unwrap();
  assert_eq!(fw.reach("tcp", 82, None), Unknown);
}
