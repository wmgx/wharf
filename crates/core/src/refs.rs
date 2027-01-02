//! 服务互相引用（P9）：env 和 compose 内容里的 `[[@db]]` 部署时换成 db 的 `内网地址:宿主机端口`。
//!
//! - `[[@db]]`：第一个端口；`[[@db.http]]`：指定端口名；
//! - 末尾加 `:host` 或 `:port` 只取地址或端口，例如 `[[@db:host]]`、`[[@db.http:port]]`。
//!
//! 同机也用内网地址：端口本来就绑在内网地址上，服务换机器时写法不变。
//! 替换结果进部署内容的指纹，被引用的服务换了机器或端口，引用它的服务自动进计划重新部署。

use wharf_api_types::ApiError;

use crate::{render::Net, world::World};

use wharf_api_types::references::{Part, Ref, parse_service_ref};

/// 文本里引用到的服务（去重、按出现顺序）。
pub fn used(text: &str) -> Vec<String> {
  let mut out: Vec<String> = Vec::new();
  scan(text, |r| {
    if !out.iter().any(|s| s == r.service) {
      out.push(r.service.to_string());
    }
    Ok(String::new())
  })
  .ok();
  out
}

/// 服务配置里引用到的服务（扫描 env、compose、files，按字段独立扫描避免跨字段串扰）。
pub fn uses(
  spec: &wharf_api_types::spec::ServiceSpec,
) -> Vec<String> {
  let mut out = Vec::new();
  for (_, text) in crate::missing_refs::service_texts(spec) {
    scan(text, |r| {
      if !out.iter().any(|s| s == r.service) {
        out.push(r.service.to_string());
      }
      Ok(String::new())
    })
    .ok();
  }
  out
}

/// 逐个替换 `[[@...]]`，其余内容原样保留。
fn scan(
  text: &str,
  mut f: impl FnMut(&Ref) -> Result<String, ApiError>,
) -> Result<String, ApiError> {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(start) = rest.find("[[@") {
    let Some(len) = rest[start + 2..].find("]]") else {
      break;
    };
    let end = start + 2 + len;
    let start = rest[start + 2..end]
      .rfind("[[@")
      .map_or(start, |i| start + 2 + i);
    let inner = &rest[start + 2..end];
    out.push_str(&rest[..start]);
    match parse_service_ref(inner) {
      Some(r) => out.push_str(&f(&r)?),
      None => out.push_str(&rest[start..end + 2]),
    }
    rest = &rest[end + 2..];
  }
  out.push_str(rest);
  Ok(out)
}

pub(crate) fn rename_in(text: &mut String, from: &str, to: &str) {
  let mut rest = text.as_str();
  let mut out = String::with_capacity(rest.len());
  while let Some((start, inner)) =
    wharf_api_types::references::next_placeholder(rest)
  {
    let end = start + inner.len() + 4;
    if parse_service_ref(inner).is_some_and(|r| r.service == from) {
      out.push_str(&rest[..start + 3]);
      out.push_str(to);
      out.push_str(&rest[start + 3 + from.len()..end]);
    } else {
      out.push_str(&rest[..end]);
    }
    rest = &rest[end..];
  }
  out.push_str(rest);
  *text = out;
}

#[test]
fn rename_keeps_port_and_part_of_service_reference() {
  let mut input = "[[@a.http:port]] [[@ab]] [[VALUE]] a".to_string();
  rename_in(&mut input, "a", "b");
  assert_eq!(input, "[[@b.http:port]] [[@ab]] [[VALUE]] a");
}

/// 把服务 `me` 的部署内容里的引用换成实际地址。
pub fn resolve(
  text: &str,
  me: &str,
  world: &World,
  net: &Net,
) -> Result<String, ApiError> {
  resolve_with_host_style(text, me, world, net, false)
}

pub(crate) fn resolve_with_host_style(
  text: &str,
  me: &str,
  world: &World,
  net: &Net,
  legacy: bool,
) -> Result<String, ApiError> {
  if !text.contains("[[@") {
    return Ok(text.to_string());
  }
  resolve_from(
    text,
    &format!("服务 {me}"),
    &world.services[me].spec.server,
    world,
    net,
    legacy,
  )
}

pub(crate) fn probe_address(
  me: &str,
  world: &World,
  net: &Net,
  service: &str,
  port: &str,
) -> Result<String, ApiError> {
  resolve_from_with_reach(
    &format!("[[@{service}.{port}]]"),
    &format!("服务 {me}"),
    &world.services[me].spec.server,
    world,
    net,
    false,
    false,
  )
}

pub(crate) fn validate_task_ref(
  task: &str,
  world: &World,
  reference: &Ref<'_>,
) -> Result<(), ApiError> {
  let server = world.services.get(reference.service);
  if !server.is_some_and(|row| {
    if !reference.needs_port() {
      true
    } else {
      match reference.port {
        Some(name) => row.spec.ports.iter().any(|p| p.name == name),
        None => !row.spec.ports.is_empty(),
      }
    }
  }) {
    return Err(
      ApiError::invalid(format!(
        "任务 {task} 引用的服务 {} 或端口不可用",
        reference.service
      ))
      .with_hint("用 wharf service show 查看可用的端口"),
    );
  }
  Ok(())
}

pub(crate) fn resolve_from(
  text: &str,
  caller: &str,
  my_server: &str,
  world: &World,
  net: &Net,
  legacy: bool,
) -> Result<String, ApiError> {
  resolve_from_with_reach(
    text, caller, my_server, world, net, legacy, true,
  )
}

fn resolve_from_with_reach(
  text: &str,
  caller: &str,
  my_server: &str,
  world: &World,
  net: &Net,
  legacy: bool,
  check_reach: bool,
) -> Result<String, ApiError> {
  scan(text, |r| {
    let row = world.services.get(r.service).ok_or_else(|| {
      ApiError::invalid(format!(
        "{caller} 引用的服务 {} 不存在",
        r.service
      ))
      .with_hint("引用写作 [[@服务名]] 或 [[@服务名.端口名]]")
      .suggest("wharf service list")
    })?;
    let port = if r.needs_port() {
      let port_name = match r.port {
        Some(p) => p.to_string(),
        None => {
          let first = row.spec.ports.first().map(|p| p.name.clone());
          first.ok_or_else(|| {
            ApiError::invalid(format!(
              "{caller} 引用的服务 {} 没有端口",
              r.service
            ))
            .with_hint(
              "若只需要目标所在机器的内网地址，可写 [[@服务名:host]]",
            )
          })?
        }
      };
      let port =
        *row.host_ports.get(&port_name).ok_or_else(|| {
          ApiError::invalid(format!(
            "{caller} 引用的服务 {} 没有端口 {port_name}",
            r.service
          ))
          .with_hint(format!(
            "可用的端口：{}",
            row
              .spec
              .ports
              .iter()
              .map(|p| p.name.as_str())
              .collect::<Vec<_>>()
              .join("、")
          ))
        })?;
      Some(port)
    } else {
      None
    };
    let target = &row.spec.server;
    let addr = net.private.get(target).ok_or_else(|| {
      ApiError::invalid(format!(
        "{caller} 引用了 {}，但 {target} 没有内网地址",
        r.service
      ))
      .with_hint("服务之间经内网地址互相访问，先让这台接入组网")
      .suggest("wharf network")
    })?;
    if check_reach
      && target != my_server
      && net.reach.get(&(my_server.to_string(), target.clone()))
        == Some(&false)
    {
      return Err(
        ApiError::invalid(format!(
          "{caller} 引用了 {}，但 {my_server} 连不到 {target} 的内网地址",
          r.service
        ))
        .with_hint("确认两台都接入了组网后重新探测")
        .suggest("wharf network --probe"),
      );
    }
    let host = if addr.ip.contains(':') {
      format!("[{}]", addr.ip)
    } else {
      addr.ip.clone()
    };
    Ok(match r.part {
      Part::Both => {
        format!("{host}:{}", port.expect("Both 已校验端口"))
      }
      Part::Host if legacy => host,
      Part::Host => addr.ip.clone(),
      Part::Port => port.expect("Port 已校验端口").to_string(),
    })
  })
}

#[cfg(test)]
mod tests {
  #[test]
  fn unclosed_at_bracket_does_not_swallow_resolved_ref() {
    let mut world = World::default();
    world.servers.insert(
      "s1".into(),
      crate::world::ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    world.apply_changes(&[
      serde_json::from_value(serde_json::json!({
        "op": "upsert_service", "name": "db",
        "spec": {"server": "s1", "source": {"image": "postgres:16"},
          "ports": [{"name": "sql", "container": 5432, "host": 21000}]}
      })).unwrap(),
    ]).unwrap();
    world.allocate_ports().unwrap();
    let mut net = Net::default();
    net.private.insert(
      "s1".into(),
      wharf_api_types::spec::PrivateAddr {
        ip: "100.64.0.1".into(),
        network: wharf_api_types::spec::PrivateNetwork::Tailscale,
      },
    );
    net.private.get_mut("s1").unwrap().ip = "2001:db8::1".into();
    assert_eq!(
      resolve("[[@db:host]] [[@db]]", "db", &world, &net).unwrap(),
      "2001:db8::1 [2001:db8::1]:21000"
    );
    assert_eq!(
      resolve_with_host_style(
        "[[@db:host]]",
        "db",
        &world,
        &net,
        true
      )
      .unwrap(),
      "[2001:db8::1]"
    );
    net.private.get_mut("s1").unwrap().ip = "100.64.0.1".into();
    let text = "URL=prefix[[@bad [[@db]]";
    assert_eq!(used(text), ["db"]);
    assert_eq!(
      resolve(text, "db", &world, &net).unwrap(),
      "URL=prefix[[@bad 100.64.0.1:21000"
    );
  }

  use super::*;

  #[test]
  fn task_ref_uses_the_actual_runner() {
    let mut world = World::default();
    world.servers.insert(
      "s1".into(),
      crate::world::ServerRow {
        settings: Default::default(),
        version: 1,
      },
    );
    world.apply_changes(&[serde_json::from_value(serde_json::json!({
      "op": "upsert_service", "name": "db",
      "spec": {"server": "s1", "source": {"image": "alpine"},
        "ports": [{"name": "sql", "container": 5432, "host": 21000}]}
    })).unwrap()]).unwrap();
    world.allocate_ports().unwrap();
    let mut net = Net::default();
    net.private.insert(
      "s1".into(),
      wharf_api_types::spec::PrivateAddr {
        ip: "100.64.0.1".into(),
        network: wharf_api_types::spec::PrivateNetwork::Tailscale,
      },
    );
    net.reach.insert(("s2".into(), "s1".into()), false);
    let resolve = |server| {
      resolve_from(
        "[[@db.sql:port]]",
        "任务 check",
        server,
        &world,
        &net,
        false,
      )
    };
    assert_eq!(resolve("s1").unwrap(), "21000");
    assert!(resolve("s2").is_err());
  }

  #[test]
  fn parses_forms() {
    assert_eq!(
      parse_service_ref("@db"),
      Some(Ref {
        service: "db",
        port: None,
        part: Part::Both
      })
    );
    assert_eq!(
      parse_service_ref("@db.http:port"),
      Some(Ref {
        service: "db",
        port: Some("http"),
        part: Part::Port
      })
    );
    assert_eq!(parse_service_ref("@db:nope"), None);
    assert_eq!(parse_service_ref("SECRET"), None);
  }

  #[test]
  fn lists_used_services_and_keeps_other_text() {
    let text =
      "A=[[@db]] B=[[@cache.redis:host]] C=[[@db:port]] D=[[S]]";
    assert_eq!(used(text), vec!["db", "cache"]);
    let out = scan(text, |r| Ok(r.service.to_uppercase())).unwrap();
    assert_eq!(out, "A=DB B=CACHE C=DB D=[[S]]");
  }
}
