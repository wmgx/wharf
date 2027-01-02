use super::*;

impl World {
  /// 把期望状态和当前状态的差异转成数据库写入。
  pub fn writes_from(&self, current: &World) -> Vec<Write> {
    let mut out = Vec::new();
    diff_map(
      &current.servers,
      &self.servers,
      KIND_SERVER,
      |r| (to_json(&r.settings), json!({})),
      &mut out,
    );
    diff_map(
      &current.services,
      &self.services,
      KIND_SERVICE,
      |r| {
        let mut meta = json!({ "host_ports": r.host_ports, "instance_id": r.instance_id });
        if let Some(import) = &r.import {
          meta["import"] = to_json(import);
        }
        if !r.frozen_defaults.is_empty() {
          meta["frozen_defaults"] = to_json(&r.frozen_defaults);
        }
        if !r.host_groups.is_empty() {
          meta["host_groups"] = to_json(&r.host_groups);
        }
        if !r.pins.is_empty() {
          meta["pins"] = to_json(&r.pins);
        }
        if let Some(commit) = &r.commit {
          meta["commit"] = json!(commit);
        }
        (to_json(&r.spec), meta)
      },
      &mut out,
    );
    diff_map(
      &current.gateways,
      &self.gateways,
      KIND_GATEWAY,
      |r| (to_json(&r.spec), json!({})),
      &mut out,
    );
    diff_map(
      &current.routes,
      &self.routes,
      KIND_ROUTE,
      |r| (to_json(&r.spec), json!({ "id": r.id })),
      &mut out,
    );
    diff_map(
      &current.edge_apps,
      &self.edge_apps,
      KIND_EDGE,
      |r| (to_json(&r.spec), json!({})),
      &mut out,
    );
    diff_map(
      &current.action_sets,
      &self.action_sets,
      KIND_ACTION_SET,
      |r| (to_json(&r.spec), json!({})),
      &mut out,
    );
    diff_map(
      &current.egress_proxies,
      &self.egress_proxies,
      KIND_EGRESS_PROXY,
      |r| (to_json(&r.spec), json!({})),
      &mut out,
    );
    diff_map(
      &current.vars,
      &self.vars,
      KIND_VAR,
      |r| (json!({"value": r.value}), json!({})),
      &mut out,
    );
    diff_map(
      &current.bookmarks,
      &self.bookmarks,
      KIND_BOOKMARK,
      |r| (to_json(&r.spec), json!({})),
      &mut out,
    );
    diff_map(
      &current.dns_records,
      &self.dns_records,
      KIND_DNS,
      |r| (to_json(&r.spec), json!({})),
      &mut out,
    );
    out
  }
}

fn to_json<T: serde::Serialize>(v: &T) -> Value {
  serde_json::to_value(v).unwrap_or(Value::Null)
}

fn diff_map<T>(
  before: &BTreeMap<String, T>,
  after: &BTreeMap<String, T>,
  kind: &str,
  encode: impl Fn(&T) -> (Value, Value),
  out: &mut Vec<Write>,
) {
  for (name, row) in after {
    let (spec, meta) = encode(row);
    let changed = match before.get(name) {
      None => true,
      Some(old) => encode(old) != (spec.clone(), meta.clone()),
    };
    if changed {
      out.push(Write::Upsert {
        kind: kind.to_string(),
        name: name.clone(),
        spec,
        meta,
      });
    }
  }
  for name in before.keys() {
    if !after.contains_key(name) {
      out.push(Write::Delete {
        kind: kind.to_string(),
        name: name.clone(),
      });
    }
  }
}
