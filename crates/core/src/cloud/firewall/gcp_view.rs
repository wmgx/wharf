//! Google Cloud VPC 防火墙列表视图、只读组织/文件夹策略展示与端口覆盖判断。
use super::gcp_rules::{
  CONSOLE, POLICY_READONLY, SHARED_VPC_READONLY, clean_restore_body,
  edit_error, is_same_project_vpc, normalize_proto, parse_port_spec,
  str_list,
};
use serde_json::{Value, json};

pub(super) fn view(rule: &Value) -> Value {
  let (policy, entries) = if rule["denied"]
    .as_array()
    .is_some_and(|a| !a.is_empty())
  {
    ("deny", rule["denied"].as_array())
  } else if rule["allowed"].as_array().is_some_and(|a| !a.is_empty())
  {
    ("allow", rule["allowed"].as_array())
  } else {
    ("unknown", None)
  };
  let entries = entries.map(Vec::as_slice).unwrap_or(&[]);
  let (proto, ports) = if let [one] = entries {
    let p = normalize_proto(&one["IPProtocol"])
      .unwrap_or_else(|| "unknown".into());
    let ps = one["ports"]
      .as_array()
      .map(|arr| {
        arr
          .iter()
          .filter_map(Value::as_str)
          .collect::<Vec<_>>()
          .join(",")
      })
      .filter(|s| !s.is_empty())
      .unwrap_or_else(|| "1-65535".into());
    (p, ps)
  } else {
    let summary = entries
      .iter()
      .map(|e| {
        let p = normalize_proto(&e["IPProtocol"])
          .unwrap_or_else(|| "?".into());
        let ps = e["ports"]
          .as_array()
          .map(|a| {
            a.iter()
              .filter_map(Value::as_str)
              .collect::<Vec<_>>()
              .join(",")
          })
          .filter(|s| !s.is_empty())
          .map(|s| format!("/{s}"))
          .unwrap_or_default();
        format!("{p}{ps}")
      })
      .collect::<Vec<_>>()
      .join(";");
    ("multi".into(), summary)
  };
  let sources = str_list(rule, "sourceRanges").unwrap_or_default();
  let source_tags = str_list(rule, "sourceTags").unwrap_or_default();
  let source_sas =
    str_list(rule, "sourceServiceAccounts").unwrap_or_default();
  let source = if !sources.is_empty() {
    sources.join(", ")
  } else if !source_tags.is_empty() {
    format!("tag:{}", source_tags.join(","))
  } else if !source_sas.is_empty() {
    format!("sa:{}", source_sas.join(","))
  } else {
    "0.0.0.0/0".into()
  };
  let target_tags = str_list(rule, "targetTags").unwrap_or_default();
  let target_sas =
    str_list(rule, "targetServiceAccounts").unwrap_or_default();
  let targets = if !target_tags.is_empty() {
    format!("标签 {}", target_tags.join("、"))
  } else if !target_sas.is_empty() {
    format!("服务账号 {}", target_sas.join("、"))
  } else {
    "VPC 全部实例".into()
  };
  let mut out = json!({
    "name": rule["name"].as_str().unwrap_or_default(),
    "proto": proto,
    "ports": ports,
    "source": source,
    "policy": policy,
    "description": rule["description"].as_str().unwrap_or_default(),
    "priority": rule["priority"].as_u64(),
    "targets": targets,
  });
  if rule["disabled"] == true {
    out["disabled"] = json!(true);
  }
  let dests = str_list(rule, "destinationRanges").unwrap_or_default();
  if !dests.is_empty() {
    out["destination"] = json!(dests.join(", "));
  }
  out
}

pub(super) fn listing(rule: &Value, project: &str) -> Value {
  let mut out = view(rule);
  if !is_same_project_vpc(rule, project) {
    out["remove_error"] = json!(SHARED_VPC_READONLY);
    out["edit_error"] = json!(SHARED_VPC_READONLY);
  } else if clean_restore_body(rule, project).is_none() {
    out["remove_error"] = json!(CONSOLE);
    out["edit_error"] = json!(CONSOLE);
  } else if let Some(reason) = edit_error(rule, project) {
    out["edit_error"] = json!(reason);
  }
  out
}

pub(super) fn summary(rule: &Value) -> String {
  let v = view(rule);
  let get = |k: &str| v[k].as_str().unwrap_or_default();
  format!(
    "{} {}/{}，来源 {}，优先级 {} {} {}",
    if get("policy") == "allow" {
      "允许"
    } else {
      "拒绝"
    },
    get("proto"),
    get("ports"),
    get("source"),
    v["priority"],
    get("name"),
    get("description")
  )
  .trim()
  .to_owned()
}

pub(super) fn policy_groups(
  policies: &[Value],
  make_choice: impl Fn(&str, Option<&Value>) -> String,
) -> Vec<Value> {
  let mut out = Vec::new();
  for policy in policies {
    let rules =
      policy["rules"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if rules.is_empty() {
      continue;
    }
    let key = policy["name"]
      .as_str()
      .or_else(|| policy["policy"].as_str())
      .or_else(|| policy["shortName"].as_str())
      .unwrap_or("policy");
    let display = policy["displayName"]
      .as_str()
      .or_else(|| policy["shortName"].as_str())
      .unwrap_or(key);
    let kind = match policy["type"].as_str() {
      Some("HIERARCHY") => "组织/文件夹策略",
      Some("NETWORK" | "NETWORK_REGIONAL") => "网络防火墙策略",
      _ => "防火墙策略",
    };
    let rows: Vec<Value> = rules
      .iter()
      .filter(|r| {
        r["direction"].as_str().is_none_or(|d| d == "INGRESS")
      })
      .map(|r| {
        let cfg = &r["match"];
        let l4 = cfg["layer4Configs"]
          .as_array()
          .or_else(|| cfg["config"]["layer4Configs"].as_array())
          .map(Vec::as_slice)
          .unwrap_or(&[]);
        let (proto, ports) = if let [one] = l4 {
          let p = one["ipProtocol"]
            .as_str()
            .unwrap_or("all")
            .to_ascii_lowercase();
          let ps = one["ports"]
            .as_array()
            .map(|a| {
              a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "1-65535".into());
          (p, ps)
        } else if l4.is_empty() {
          ("all".into(), "1-65535".into())
        } else {
          ("multi".into(), format!("{} 项", l4.len()))
        };
        let srcs = cfg["srcIpRanges"]
          .as_array()
          .or_else(|| cfg["config"]["srcIpRanges"].as_array())
          .map(|a| {
            a.iter()
              .filter_map(Value::as_str)
              .collect::<Vec<_>>()
              .join(", ")
          })
          .filter(|s| !s.is_empty())
          .unwrap_or_else(|| "策略匹配".into());
        let action = match r["action"].as_str() {
          Some("allow") => "allow",
          Some("deny") => "deny",
          _ => "unknown",
        };
        json!({
          "choice": make_choice(&format!("policy:{key}"), Some(r)),
          "proto": proto,
          "ports": ports,
          "source": srcs,
          "policy": action,
          "description": r["description"].as_str().unwrap_or_default(),
          "priority": r["priority"].as_u64().unwrap_or(0),
          "readonly": true,
          "edit_error": POLICY_READONLY,
          "remove_error": POLICY_READONLY,
        })
      })
      .collect();
    if rows.is_empty() {
      continue;
    }
    out.push(json!({
      "choice": make_choice(&format!("policy:{key}"), None),
      "name": format!("{kind} · {display}（只读）"),
      "readonly": true,
      "rules": rows,
    }));
  }
  out
}

pub(super) fn rule_port_ranges(rule: &Value) -> Vec<(u16, u16)> {
  let mut out = Vec::new();
  for key in ["allowed", "denied"] {
    for entry in rule[key].as_array().into_iter().flatten() {
      let ports = entry["ports"].as_array();
      if ports.is_none_or(Vec::is_empty) {
        out.push((1, u16::MAX));
      } else if let Some(arr) = ports {
        for p in arr {
          if let Some(range) = p.as_str().and_then(parse_port_spec) {
            out.push(range);
          } else {
            out.push((1, u16::MAX));
          }
        }
      }
    }
  }
  out
}

pub(super) fn covers(rule: &Value, udp: bool, port: u16) -> bool {
  for key in ["allowed", "denied"] {
    for entry in rule[key].as_array().into_iter().flatten() {
      let proto =
        normalize_proto(&entry["IPProtocol"]).unwrap_or_default();
      let proto_match = match proto.as_str() {
        "all" => true,
        "udp" => udp,
        "tcp" => !udp,
        _ => false,
      };
      if !proto_match {
        continue;
      }
      let ports = entry["ports"].as_array();
      if ports.is_none_or(Vec::is_empty) {
        return true;
      }
      if let Some(arr) = ports
        && arr.iter().any(|p| {
          p.as_str()
            .and_then(parse_port_spec)
            .is_none_or(|(a, b)| a <= port && port <= b)
        })
      {
        return true;
      }
    }
  }
  false
}
