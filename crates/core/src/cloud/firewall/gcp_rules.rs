//! Google Cloud VPC 防火墙入方向规则解析、校验、指纹和变更构造。
use super::rules::Mutation;
use ipnet::IpNet;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use wharf_api_types::{ApiError, ErrorCode, cloud::FirewallRule};
use wharf_providers::gcp;

pub(super) const CONSOLE: &str =
  "无法完整恢复这条规则，请去 Google Cloud 控制台操作";
pub(super) const POLICY_READONLY: &str =
  "组织或文件夹防火墙策略只读，请去 Google Cloud 控制台操作";
pub(super) const SHARED_VPC_READONLY: &str =
  "共享 VPC 规则只读，请去 Google Cloud 控制台操作";

const KNOWN_KEYS: &[&str] = &[
  "kind",
  "id",
  "creationTimestamp",
  "selfLink",
  "name",
  "description",
  "network",
  "direction",
  "priority",
  "disabled",
  "sourceRanges",
  "sourceTags",
  "sourceServiceAccounts",
  "destinationRanges",
  "targetTags",
  "targetServiceAccounts",
  "allowed",
  "denied",
  "logConfig",
];

pub(super) fn normalize_network(
  project: &str,
  raw: &str,
) -> Option<(String, String, String)> {
  let trimmed = raw
    .strip_prefix("https://www.googleapis.com/compute/v1/")
    .or_else(|| {
      raw.strip_prefix("https://compute.googleapis.com/compute/v1/")
    })
    .unwrap_or(raw)
    .trim_start_matches('/');
  let (net_project, net_name) =
    if let Some(rest) = trimmed.strip_prefix("projects/") {
      let (p, tail) = rest.split_once("/global/networks/")?;
      (p, tail)
    } else if let Some(n) = trimmed.strip_prefix("global/networks/") {
      (project, n)
    } else {
      return None;
    };
  if !gcp::valid_name(net_project) || !gcp::valid_name(net_name) {
    return None;
  }
  Some((
    net_project.to_owned(),
    net_name.to_owned(),
    format!("projects/{net_project}/global/networks/{net_name}"),
  ))
}

pub(super) fn effective_policies(effective: &Value) -> Vec<Value> {
  let mut out = Vec::new();
  for key in ["firewallPolicys", "firewallPolicies"] {
    if let Some(arr) = effective.get(key).and_then(Value::as_array) {
      out.extend(arr.iter().cloned());
    }
  }
  out
}

pub(super) fn effective_ingress_rules(
  effective: &Value,
) -> Vec<Value> {
  effective["firewalls"]
    .as_array()
    .into_iter()
    .flatten()
    .filter(|r| r["direction"] == "INGRESS")
    .cloned()
    .collect()
}

pub(super) fn fingerprint(
  rules: &[Value],
  policies: &[Value],
) -> String {
  let mut rows: Vec<String> = rules
    .iter()
    .map(|r| json!(["rule", r]).to_string())
    .chain(policies.iter().map(|p| json!(["policy", p]).to_string()))
    .collect();
  rows.sort_unstable();
  hex::encode(Sha256::digest(rows.join("\n")))
}

pub(super) fn check_fingerprint(
  rules: &[Value],
  policies: &[Value],
  expected: &str,
) -> Result<(), ApiError> {
  if fingerprint(rules, policies) != expected {
    return Err(
      ApiError::new(
        ErrorCode::PlanStale,
        "防火墙规则已变化，请重新预览",
      )
      .with_hint("重新读取防火墙规则并生成计划"),
    );
  }
  Ok(())
}

pub(super) fn str_list(v: &Value, key: &str) -> Option<Vec<String>> {
  match v.get(key) {
    None | Some(Value::Null) => Some(vec![]),
    Some(Value::Array(items)) => items
      .iter()
      .map(|item| {
        item.as_str().filter(|s| !s.is_empty()).map(str::to_owned)
      })
      .collect(),
    _ => None,
  }
}

pub(super) fn rule_applies_to_instance(
  rule: &Value,
  canonical_network: &str,
  project: &str,
  vm: &Value,
) -> bool {
  let on_network = vm["networkInterfaces"]
    .as_array()
    .into_iter()
    .flatten()
    .any(|nic| {
      nic["network"]
        .as_str()
        .and_then(|n| normalize_network(project, n))
        .is_some_and(|(_, _, c)| c == canonical_network)
    });
  if !on_network {
    return false;
  }
  if let Some(net) = rule["network"].as_str()
    && normalize_network(project, net)
      .is_none_or(|(_, _, c)| c != canonical_network)
  {
    return false;
  }
  let target_tags = str_list(rule, "targetTags").unwrap_or_default();
  if !target_tags.is_empty() {
    let vm_tags: Vec<&str> = vm["tags"]["items"]
      .as_array()
      .into_iter()
      .flatten()
      .filter_map(Value::as_str)
      .collect();
    return target_tags.iter().any(|t| vm_tags.contains(&t.as_str()));
  }
  let target_sas =
    str_list(rule, "targetServiceAccounts").unwrap_or_default();
  if !target_sas.is_empty() {
    let vm_sas: Vec<&str> = vm["serviceAccounts"]
      .as_array()
      .into_iter()
      .flatten()
      .filter_map(|sa| sa["email"].as_str())
      .collect();
    return target_sas.iter().any(|s| vm_sas.contains(&s.as_str()));
  }
  true
}

pub(super) fn is_same_project_vpc(
  rule: &Value,
  project: &str,
) -> bool {
  rule["network"]
    .as_str()
    .and_then(|n| normalize_network(project, n))
    .is_some_and(|(p, _, _)| p == project)
}

fn parse_cidr(s: &str) -> Option<IpNet> {
  s.parse()
    .ok()
    .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

pub(super) fn parse_port_spec(raw: &str) -> Option<(u16, u16)> {
  let (a, b) = raw.split_once('-').unwrap_or((raw, raw));
  let (a, b) = (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?);
  (a > 0 && a <= b).then_some((a, b))
}

pub(super) fn normalize_proto(v: &Value) -> Option<String> {
  match v.as_str() {
    Some(s) => match s.to_ascii_lowercase().as_str() {
      "6" => Some("tcp".into()),
      "17" => Some("udp".into()),
      other if !other.is_empty() => Some(other.into()),
      _ => None,
    },
    None => match u8::try_from(v.as_u64()?).ok()? {
      6 => Some("tcp".into()),
      17 => Some("udp".into()),
      n => Some(n.to_string()),
    },
  }
}

fn clean_entries(entries: &[Value]) -> Option<Vec<Value>> {
  let mut out = Vec::with_capacity(entries.len());
  for entry in entries {
    let obj = entry.as_object()?;
    if obj.keys().any(|k| k != "IPProtocol" && k != "ports") {
      return None;
    }
    let proto = normalize_proto(obj.get("IPProtocol")?)?;
    let mut cleaned = Map::new();
    cleaned.insert("IPProtocol".into(), Value::String(proto));
    if let Some(ports) = obj.get("ports") {
      let arr = ports.as_array()?;
      let mut norm_ports = Vec::with_capacity(arr.len());
      for p in arr {
        let (a, b) = parse_port_spec(p.as_str()?)?;
        norm_ports.push(Value::String(if a == b {
          a.to_string()
        } else {
          format!("{a}-{b}")
        }));
      }
      if !norm_ports.is_empty() {
        cleaned.insert("ports".into(), Value::Array(norm_ports));
      }
    }
    out.push(Value::Object(cleaned));
  }
  Some(out)
}

pub(super) fn clean_restore_body(
  rule: &Value,
  project: &str,
) -> Option<Value> {
  let obj = rule.as_object()?;
  for (key, value) in obj {
    if !value.is_null() && !KNOWN_KEYS.contains(&key.as_str()) {
      return None;
    }
  }
  if obj.get("direction").and_then(Value::as_str) != Some("INGRESS") {
    return None;
  }
  let name = obj
    .get("name")
    .and_then(Value::as_str)
    .filter(|s| gcp::valid_name(s))?;
  let (_, _, network) =
    normalize_network(project, obj.get("network")?.as_str()?)?;
  if !is_same_project_vpc(rule, project) {
    return None;
  }
  let priority =
    u16::try_from(obj.get("priority")?.as_u64()?).ok()?;
  let allowed = match obj.get("allowed") {
    None | Some(Value::Null) => &[][..],
    Some(v) => v.as_array()?.as_slice(),
  };
  let denied = match obj.get("denied") {
    None | Some(Value::Null) => &[][..],
    Some(v) => v.as_array()?.as_slice(),
  };
  if allowed.is_empty() == denied.is_empty() {
    return None;
  }
  let disabled = match obj.get("disabled") {
    None | Some(Value::Null) => false,
    Some(v) => v.as_bool()?,
  };
  let description = match obj.get("description") {
    None | Some(Value::Null) => "",
    Some(v) => v.as_str()?,
  };
  let mut out = Map::new();
  out.insert("name".into(), json!(name));
  out.insert("network".into(), json!(network));
  out.insert("direction".into(), json!("INGRESS"));
  out.insert("priority".into(), json!(priority));
  out.insert("description".into(), json!(description));
  out.insert("disabled".into(), json!(disabled));
  if !allowed.is_empty() {
    out.insert(
      "allowed".into(),
      Value::Array(clean_entries(allowed)?),
    );
  } else {
    out.insert("denied".into(), Value::Array(clean_entries(denied)?));
  }
  for key in ["sourceRanges", "destinationRanges"] {
    let mut nets = str_list(rule, key)?;
    for item in &mut nets {
      *item = parse_cidr(item)?.trunc().to_string();
    }
    if !nets.is_empty() {
      nets.sort();
      out.insert(key.into(), json!(nets));
    }
  }
  for key in [
    "sourceTags",
    "sourceServiceAccounts",
    "targetTags",
    "targetServiceAccounts",
  ] {
    let mut list = str_list(rule, key)?;
    if !list.is_empty() {
      list.sort();
      out.insert(key.into(), json!(list));
    }
  }
  if !out.contains_key("sourceRanges")
    && !out.contains_key("sourceTags")
    && !out.contains_key("sourceServiceAccounts")
  {
    out.insert("sourceRanges".into(), json!(["0.0.0.0/0"]));
  }
  if let Some(log) = obj.get("logConfig")
    && !log.is_null()
  {
    let log_obj = log.as_object()?;
    let enabled = match log_obj.get("enable") {
      None | Some(Value::Null) => false,
      Some(v) => v.as_bool()?,
    };
    if enabled {
      out.insert("logConfig".into(), log.clone());
    } else if log_obj.keys().any(|k| k != "enable" && k != "metadata")
    {
      return None;
    }
  }
  Some(Value::Object(out))
}

pub(super) fn edit_error(
  rule: &Value,
  project: &str,
) -> Option<&'static str> {
  if !is_same_project_vpc(rule, project) {
    return Some(SHARED_VPC_READONLY);
  }
  let Some(cleaned) = clean_restore_body(rule, project) else {
    return Some(CONSOLE);
  };
  if cleaned["disabled"] == true {
    return Some("已禁用的规则不支持编辑");
  }
  if cleaned.get("sourceTags").is_some()
    || cleaned.get("sourceServiceAccounts").is_some()
  {
    return Some("来源标签或服务账号规则不支持编辑");
  }
  if cleaned.get("destinationRanges").is_some() {
    return Some("含目标网段的规则不支持编辑");
  }
  if cleaned["sourceRanges"]
    .as_array()
    .is_some_and(|a| a.len() > 1)
  {
    return Some("多来源网段规则不支持编辑");
  }
  let Some(entries) = cleaned
    .get("allowed")
    .or_else(|| cleaned.get("denied"))
    .and_then(Value::as_array)
  else {
    return Some(CONSOLE);
  };
  if entries.len() != 1 {
    return Some("多协议规则不支持编辑");
  }
  let proto = entries[0]["IPProtocol"].as_str().unwrap_or_default();
  if !matches!(proto, "tcp" | "udp" | "all") {
    return Some("仅支持编辑 TCP、UDP 和全部协议规则");
  }
  if entries[0]["ports"].as_array().is_some_and(|a| a.len() > 1) {
    return Some("多端口规则不支持编辑");
  }
  None
}

pub(super) fn generated_name(seed: &str) -> String {
  let hash =
    hex::encode(&Sha256::digest(format!("{seed}/gcp-fw"))[..6]);
  format!("wharf-fw-{hash}")
}

fn invalid(reason: &str) -> ApiError {
  ApiError::invalid(reason).with_hint("核对规则列表后重新预览")
}

pub(super) fn desired(
  input: &FirewallRule,
  network: &str,
  seed: &str,
  original: Option<&Value>,
) -> Result<(Value, bool), ApiError> {
  let source = parse_cidr(input.source.trim())
    .ok_or_else(|| invalid("请输入 IP 地址或 CIDR 网段"))?;
  if source.addr() != source.network() {
    return Err(invalid("来源网段应从网络地址开始"));
  }
  let action_key = match input.policy.as_str() {
    "allow" => "allowed",
    "deny" => "denied",
    _ => return Err(invalid("请选择允许或拒绝")),
  };
  let entry = match input.proto.as_str() {
    "all"
      if matches!(
        input.ports.trim(),
        "1-65535" | "*" | "" | "-1/-1" | "all"
      ) =>
    {
      json!({"IPProtocol": "all"})
    }
    "all" => return Err(invalid("全部协议需要覆盖全部端口")),
    "tcp" | "udp" => {
      let trimmed = input.ports.trim();
      if matches!(trimmed, "1-65535" | "*" | "all") {
        json!({"IPProtocol": input.proto})
      } else {
        let (a, b) = parse_port_spec(trimmed).ok_or_else(|| {
          invalid("端口范围为 1–65535，例如 80 或 8000-8100")
        })?;
        let spec = if a == b {
          a.to_string()
        } else {
          format!("{a}-{b}")
        };
        json!({"IPProtocol": input.proto, "ports": [spec]})
      }
    }
    _ => return Err(invalid("请选择 TCP、UDP 或全部协议")),
  };
  if input.description.chars().count() > 2048 {
    return Err(invalid("备注最长 2048 个字符"));
  }
  let old_action = original.map(|o| {
    if o["denied"].as_array().is_some_and(|a| !a.is_empty()) {
      "denied"
    } else {
      "allowed"
    }
  });
  let replace = old_action.is_some_and(|old| old != action_key);
  let name = match original {
    Some(old) if !replace => old["name"]
      .as_str()
      .filter(|s| gcp::valid_name(s))
      .ok_or_else(|| invalid(CONSOLE))?
      .to_owned(),
    _ => generated_name(seed),
  };
  let mut out = Map::new();
  out.insert("name".into(), json!(name));
  out.insert("network".into(), json!(network));
  out.insert("direction".into(), json!("INGRESS"));
  out.insert("priority".into(), json!(input.priority));
  out.insert("description".into(), json!(input.description));
  out.insert("disabled".into(), json!(false));
  out.insert(action_key.into(), json!([entry]));
  out.insert("sourceRanges".into(), json!([source.to_string()]));
  if let Some(old) = original {
    for key in ["targetTags", "targetServiceAccounts"] {
      let mut list = str_list(old, key).unwrap_or_default();
      if !list.is_empty() {
        list.sort();
        out.insert(key.into(), json!(list));
      }
    }
    if let Some(log) = old.get("logConfig")
      && log
        .as_object()
        .is_some_and(|o| o.get("enable") == Some(&Value::Bool(true)))
    {
      out.insert("logConfig".into(), log.clone());
    }
  }
  Ok((Value::Object(out), replace))
}

pub(super) fn patch_body(rule: &Value) -> Value {
  let mut body = Map::new();
  for key in [
    "description",
    "priority",
    "disabled",
    "sourceRanges",
    "allowed",
    "denied",
    "targetTags",
    "targetServiceAccounts",
    "logConfig",
  ] {
    if let Some(v) = rule.get(key)
      && !v.is_null()
    {
      body.insert(key.into(), v.clone());
    }
  }
  Value::Object(body)
}

pub(super) fn same_content(
  a: &Value,
  b: &Value,
  project: &str,
) -> bool {
  clean_restore_body(a, project)
    .zip(clean_restore_body(b, project))
    .is_some_and(|(x, y)| x == y)
}

fn same_without_name(a: &Value, b: &Value, project: &str) -> bool {
  let (Some(mut x), Some(mut y)) = (
    clean_restore_body(a, project),
    clean_restore_body(b, project),
  ) else {
    return false;
  };
  if let (Some(xo), Some(yo)) = (x.as_object_mut(), y.as_object_mut())
  {
    xo.remove("name");
    yo.remove("name");
    xo == yo
  } else {
    false
  }
}

pub(super) fn prepare(
  rules: &[Value],
  network: &str,
  project: &str,
  seed: &str,
  before: Option<&Value>,
  input: Option<&FirewallRule>,
) -> Result<Option<Mutation>, ApiError> {
  if let Some(old) = before {
    if !is_same_project_vpc(old, project) {
      return Err(invalid(SHARED_VPC_READONLY));
    }
    if clean_restore_body(old, project).is_none() {
      return Err(invalid(CONSOLE));
    }
    if input.is_some()
      && let Some(reason) = edit_error(old, project)
    {
      return Err(invalid(reason));
    }
  } else if input.is_none() {
    return Err(invalid("请选择一条规则"));
  }
  let (after, replace) = match input {
    Some(i) => {
      let (v, r) = desired(i, network, seed, before)?;
      (Some(v), r)
    }
    None => (None, false),
  };
  if let Some(new) = &after {
    if let Some(old) = before {
      if !replace && same_content(old, new, project) {
        return Ok(None);
      }
    } else if rules.iter().any(|r| same_without_name(r, new, project))
    {
      return Ok(None);
    }
  }
  let new_id = if before.is_none() || replace {
    after
      .as_ref()
      .and_then(|v| v["name"].as_str())
      .map(str::to_owned)
  } else {
    None
  };
  Ok(Some(Mutation {
    before: before.cloned(),
    after,
    replace,
    new_id,
    removing: false,
  }))
}
