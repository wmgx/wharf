//! 计划空跑校验的目标提取：从计划变更的服务与网关解析期望端口、挂载路径、
//! 释放端口集合、Compose 送检跳过条件和目标平台。

use std::collections::{BTreeMap, BTreeSet};

use serde_yaml_ng::Value;
use wharf_api_types::{
  agent::{PreflightMountKind, PreflightMountPath, ProjectState},
  spec::{GatewayKind, GatewaySpec, GatewayTls, Source},
};

use crate::{
  render::Net,
  snapshot::{self, Snapshot},
  world::{GatewayRow, ServiceRow, World, gateway_project},
};

use super::eval::normalize_platform;

#[derive(Clone)]
pub(super) struct ImageTarget {
  pub address: String,
  pub label: String,
  pub image: String,
  pub reference: String,
  pub explicit_platform: Option<String>,
}

pub(super) type ProjectPortSet = BTreeSet<(String, String, u16)>;

pub(super) struct PortTarget {
  pub address: String,
  pub label: String,
  pub ports: Vec<ExpectedBind>,
  pub allow_projects: BTreeSet<String>,
  /// 本计划内某项目明确放弃的 `(project, proto, port)`（如服务改端口或迁移）。
  pub allow_project_ports: ProjectPortSet,
  pub allow_containers: BTreeSet<String>,
  /// 已在同机以 host 网络运行或将在本计划中释放的端口集合（无容器标签时不误报冲突）。
  pub ignore_unlabeled: BTreeSet<(String, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExpectedBind {
  pub proto: String,
  pub addr: String,
  pub port: u16,
}

pub(super) fn server_arch<'a>(
  snap: &'a Snapshot,
  server: &str,
) -> Option<&'a str> {
  snap
    .agent(server)
    .and_then(|a| a.report.as_ref())
    .map(|r| r.arch.trim())
    .filter(|a| !a.is_empty() && *a != "unknown")
}

pub(super) fn server_target_platform(
  snap: &Snapshot,
  server: &str,
) -> Option<String> {
  let report = snap.agent(server)?.report.as_ref()?;
  let os = report.os.trim().to_ascii_lowercase();
  let os = if os.is_empty() || os == "unknown" {
    "linux"
  } else {
    os.as_str()
  };
  let arch = report.arch.trim();
  if arch.is_empty() || arch == "unknown" {
    return None;
  }
  normalize_platform(&format!("{os}/{arch}"))
}

pub(super) fn pinned_ref(image: &str, digest: &str) -> String {
  let name = image.split_once('@').map_or(image, |(name, _)| name);
  let tag_start = name.rfind('/').map_or(0, |i| i + 1);
  let name = name
    .rfind(':')
    .filter(|i| *i >= tag_start)
    .map_or(name, |i| &name[..i]);
  format!("{name}@{digest}")
}

/// 提取服务声明的宿主机绑定列表，并返回是否使用 `network_mode: host`。
pub(super) fn service_expected_binds(
  name: &str,
  row: &ServiceRow,
  world: &World,
  net: &Net,
) -> (Vec<ExpectedBind>, bool) {
  let mut ports = Vec::new();
  let mut host_net = false;
  match &row.spec.source {
    Source::Image(_) | Source::Build(_) => {
      let bind_ips = net.bind_ips(&row.spec);
      for port in &row.spec.ports {
        let Some(&host) = row.host_ports.get(&port.name) else {
          continue;
        };
        let proto = if port.udp { "udp" } else { "tcp" };
        ports.push(ExpectedBind {
          proto: proto.into(),
          addr: "127.0.0.1".into(),
          port: host,
        });
        for ip in &bind_ips {
          ports.push(ExpectedBind {
            proto: proto.into(),
            addr: ip.clone(),
            port: host,
          });
        }
      }
    }
    Source::Compose { content, .. } => {
      let yaml = snapshot::service_template(world, net, name)
        .ok()
        .or_else(|| content.clone())
        .unwrap_or_default();
      if let Ok(doc) = crate::render::parse_compose_template(&yaml) {
        ports = compose_published_ports(&doc);
        host_net =
          doc["services"].as_mapping().into_iter().flatten().any(
            |(_, svc)| svc["network_mode"].as_str() == Some("host"),
          );
      }
    }
  }
  (ports, host_net)
}

pub(super) fn service_port_target(
  name: &str,
  row: &ServiceRow,
  desired: &World,
  net: &Net,
  status: &BTreeMap<String, Option<BTreeMap<String, ProjectState>>>,
) -> Option<PortTarget> {
  let (ports, host_net) =
    service_expected_binds(name, row, desired, net);
  if ports.is_empty() {
    return None;
  }
  let mut allow_projects = BTreeSet::from([name.to_string()]);
  let mut allow_containers = BTreeSet::new();
  if let Some(import) = &row.import {
    if let Some(proj) = &import.project {
      allow_projects.insert(proj.clone());
    }
    allow_containers.extend(import.containers.iter().cloned());
  }
  let running = status
    .get(&row.spec.server)
    .and_then(Option::as_ref)
    .and_then(|m| m.get(name))
    .is_some_and(|st| st.containers.iter().any(|c| c.is_running()));
  let ignore_unlabeled = if host_net && running {
    ports.iter().map(|p| (p.proto.clone(), p.port)).collect()
  } else {
    BTreeSet::new()
  };
  Some(PortTarget {
    address: format!("service/{name}"),
    label: format!("服务 {name}"),
    ports,
    allow_projects,
    allow_project_ports: BTreeSet::new(),
    allow_containers,
    ignore_unlabeled,
  })
}

/// 若服务使用 host 网络，返回其可能占用的 `(proto, port)` 集合（用于本计划释放端口豁免）。
pub(super) fn service_host_net_ports(
  name: &str,
  row: &ServiceRow,
  world: &World,
  net: &Net,
) -> Vec<(String, u16)> {
  let Source::Compose { content, .. } = &row.spec.source else {
    return vec![];
  };
  let yaml = snapshot::service_template(world, net, name)
    .ok()
    .or_else(|| content.clone())
    .unwrap_or_default();
  let Ok(doc) = crate::render::parse_compose_template(&yaml) else {
    return vec![];
  };
  let host_net = doc["services"]
    .as_mapping()
    .into_iter()
    .flatten()
    .any(|(_, svc)| svc["network_mode"].as_str() == Some("host"));
  if !host_net {
    return vec![];
  }
  compose_published_ports(&doc)
    .into_iter()
    .map(|p| (p.proto, p.port))
    .collect()
}

pub(super) fn gateway_port_target(
  name: &str,
  gw: &GatewayRow,
  old: Option<&GatewayRow>,
  status: &BTreeMap<String, Option<BTreeMap<String, ProjectState>>>,
) -> Option<PortTarget> {
  if gw.spec.kind != GatewayKind::Caddy {
    return None;
  }
  let project = gateway_project(name);
  let ports = caddy_expected_ports(&gw.spec);
  let running = status
    .get(&gw.spec.server)
    .and_then(Option::as_ref)
    .and_then(|m| m.get(&project))
    .is_some_and(|st| st.containers.iter().any(|c| c.is_running()));
  let ignore_unlabeled = match old {
    Some(prev)
      if running
        && prev.spec.kind == GatewayKind::Caddy
        && prev.spec.server == gw.spec.server =>
    {
      caddy_expected_ports(&prev.spec)
        .into_iter()
        .map(|p| (p.proto, p.port))
        .collect()
    }
    _ => BTreeSet::new(),
  };
  Some(PortTarget {
    address: format!("gateway/{name}"),
    label: format!("网关 {name}"),
    ports,
    allow_projects: BTreeSet::from([project]),
    allow_project_ports: BTreeSet::new(),
    allow_containers: BTreeSet::new(),
    ignore_unlabeled,
  })
}

pub(super) fn caddy_expected_ports(
  spec: &GatewaySpec,
) -> Vec<ExpectedBind> {
  let mut ports = vec![ExpectedBind {
    proto: "tcp".into(),
    addr: "0.0.0.0".into(),
    port: spec.http_port.unwrap_or(80),
  }];
  if spec.tls != GatewayTls::Off {
    ports.push(ExpectedBind {
      proto: "tcp".into(),
      addr: "0.0.0.0".into(),
      port: spec.https_port.unwrap_or(443),
    });
  }
  for l4 in &spec.layer4 {
    ports.push(ExpectedBind {
      proto: if l4.udp { "udp" } else { "tcp" }.into(),
      addr: "0.0.0.0".into(),
      port: l4.listen,
    });
  }
  ports
}

/// 判断 Compose 是否含无法在“无落盘只读 stdin”环境下可靠送检的特性。
/// 命中时跳过 `docker compose config`，由调用方标 `unchecked`。
pub(super) fn compose_skip_reason(
  raw_source: &str,
  rendered_template: &str,
) -> Option<&'static str> {
  if has_required_var_interpolation(raw_source)
    || has_required_var_interpolation(rendered_template)
  {
    return Some("Compose 包含 ${VAR:?} 必填变量插值");
  }
  for text in [raw_source, rendered_template] {
    let Ok(doc) = crate::render::parse_compose_template(text) else {
      continue;
    };
    if doc.get("include").is_some() {
      return Some("Compose 包含 include 文件引用");
    }
    for section in ["configs", "secrets"] {
      for (_, item) in doc[section].as_mapping().into_iter().flatten()
      {
        if item.as_mapping().is_some_and(|m| m.get("file").is_some())
        {
          return Some("Compose 包含 configs/secrets 文件引用");
        }
      }
    }
    for (_, svc) in doc["services"].as_mapping().into_iter().flatten()
    {
      if svc.get("env_file").is_some() {
        return Some("Compose 包含 env_file 文件引用");
      }
      if svc.get("extends").is_some() {
        return Some("Compose 包含 extends 引用");
      }
      if svc.get("build").is_some() {
        return Some("Compose 包含 build 配置");
      }
      if svc.get("profiles").is_some() {
        return Some("Compose 包含 profiles 配置");
      }
      for key in ["configs", "secrets"] {
        for entry in svc[key].as_sequence().into_iter().flatten() {
          if entry
            .as_mapping()
            .is_some_and(|m| m.get("file").is_some())
          {
            return Some("Compose 包含 configs/secrets 文件引用");
          }
        }
      }
    }
  }
  if rendered_template.contains("[[")
    && let Ok(doc) =
      crate::render::parse_compose_template(rendered_template)
  {
    let mut path = Vec::new();
    if has_non_string_placeholder(&doc, &mut path) {
      return Some("Compose 占位符位于非纯字符串位置");
    }
  }
  None
}

fn has_required_var_interpolation(text: &str) -> bool {
  let bytes = text.as_bytes();
  let mut i = 0;
  while i + 1 < bytes.len() {
    if bytes[i] == b'$' {
      if bytes[i + 1] == b'$' {
        i += 2;
        continue;
      }
      if bytes[i + 1] == b'{' {
        let start = i + 2;
        if let Some(rel_end) =
          bytes[start..].iter().position(|&b| b == b'}')
        {
          let expr = &text[start..start + rel_end];
          if expr.contains(":?") || expr.contains('?') {
            return true;
          }
          i = start + rel_end + 1;
          continue;
        }
      }
    }
    i += 1;
  }
  false
}

fn is_safe_placeholder_path(path: &[&str]) -> bool {
  matches!(
    path,
    ["services", _, "environment", ..]
      | ["services", _, "labels", ..]
      | ["services", _, "command", ..]
      | ["services", _, "entrypoint", ..]
      | ["configs", _, "content"]
  )
}

fn has_non_string_placeholder<'a>(
  val: &'a Value,
  path: &mut Vec<&'a str>,
) -> bool {
  match val {
    Value::String(s) => {
      s.contains("[[") && !is_safe_placeholder_path(path)
    }
    Value::Sequence(items) => items
      .iter()
      .any(|item| has_non_string_placeholder(item, path)),
    Value::Mapping(map) => {
      for (k, v) in map {
        let key = k.as_str().unwrap_or("");
        if key.contains("[[") {
          return true;
        }
        path.push(key);
        let bad = has_non_string_placeholder(v, path);
        path.pop();
        if bad {
          return true;
        }
      }
      false
    }
    _ => false,
  }
}

pub(super) fn collect_service_mounts(
  name: &str,
  row: &ServiceRow,
  address: &str,
  out: &mut Vec<PreflightMountPath>,
) {
  let mut known = BTreeSet::new();
  for vol in &row.spec.volumes {
    if let Some(host_path) = &vol.host_path {
      known.insert(host_path.trim_end_matches('/').to_string());
      out.push(PreflightMountPath {
        address: address.to_string(),
        path: host_path.clone(),
        kind: PreflightMountKind::ExternalDir,
        must_exist: true,
      });
    } else if let Ok(dir) = crate::render::volume_host_dir(name, vol)
    {
      known.insert(dir.trim_end_matches('/').to_string());
      out.push(PreflightMountPath {
        address: address.to_string(),
        path: dir,
        kind: PreflightMountKind::ManagedDir,
        must_exist: false,
      });
    }
  }
  if let Source::Compose {
    content: Some(yaml),
    ..
  } = &row.spec.source
    && let Ok(doc) = crate::render::parse_compose_template(yaml)
  {
    for (path, must_exist) in compose_host_mounts(&doc) {
      let clean = path.trim_end_matches('/').to_string();
      if known.insert(clean) {
        out.push(PreflightMountPath {
          address: address.to_string(),
          path,
          kind: PreflightMountKind::ComposeBind,
          must_exist,
        });
      }
    }
  }
}

pub(super) fn dedup_mounts(mounts: &mut Vec<PreflightMountPath>) {
  let mut by_path: BTreeMap<String, PreflightMountPath> =
    BTreeMap::new();
  let rank = |m: &PreflightMountPath| -> (u8, bool, bool) {
    let kind_rank = match m.kind {
      PreflightMountKind::ExternalDir => 3,
      PreflightMountKind::ManagedDir => 2,
      PreflightMountKind::ComposeBind => 1,
    };
    (kind_rank, !m.address.starts_with("server/"), m.must_exist)
  };
  for m in mounts.drain(..) {
    let key = m.path.trim_end_matches('/').to_string();
    match by_path.get(&key) {
      Some(existing) if rank(existing) >= rank(&m) => {}
      _ => {
        by_path.insert(key, m);
      }
    }
  }
  mounts.extend(by_path.into_values());
}

pub(super) fn compose_image_platforms(
  source: &Source,
) -> BTreeMap<String, String> {
  let Source::Compose {
    content: Some(yaml),
    ..
  } = source
  else {
    return BTreeMap::new();
  };
  let Ok(doc) = crate::render::parse_compose_template(yaml) else {
    return BTreeMap::new();
  };
  let mut out = BTreeMap::new();
  for (_, svc) in doc["services"].as_mapping().into_iter().flatten() {
    if let (Some(img), Some(platform)) = (
      svc["image"].as_str().map(str::trim),
      svc["platform"].as_str().map(str::trim),
    ) && !img.is_empty()
      && !platform.is_empty()
    {
      out.insert(img.to_string(), platform.to_string());
    }
  }
  out
}

pub(super) fn compose_published_ports(
  doc: &Value,
) -> Vec<ExpectedBind> {
  let mut out = Vec::new();
  for (_, svc) in doc["services"].as_mapping().into_iter().flatten() {
    for entry in svc["ports"].as_sequence().into_iter().flatten() {
      if let Some(raw) = entry.as_str() {
        out.extend(parse_compose_port_str(raw));
      } else if let Some(map) = entry.as_mapping() {
        let proto = map
          .get("protocol")
          .and_then(Value::as_str)
          .unwrap_or("tcp")
          .to_ascii_lowercase();
        let addr = map
          .get("host_ip")
          .and_then(Value::as_str)
          .filter(|s| !s.is_empty())
          .unwrap_or("0.0.0.0")
          .to_string();
        if let Some(p) = map.get("published").and_then(Value::as_u64)
          && let Ok(port) = u16::try_from(p)
          && port > 0
        {
          out.push(ExpectedBind { proto, addr, port });
        } else if let Some(raw) =
          map.get("published").and_then(Value::as_str)
        {
          for port in parse_port_range(raw) {
            out.push(ExpectedBind {
              proto: proto.clone(),
              addr: addr.clone(),
              port,
            });
          }
        }
      }
    }
  }
  out
}

fn parse_compose_port_str(raw: &str) -> Vec<ExpectedBind> {
  let trimmed = raw.trim();
  if trimmed.is_empty() || trimmed.contains('$') {
    return vec![];
  }
  let (spec, proto) = match trimmed.rsplit_once('/') {
    Some((left, p))
      if p.eq_ignore_ascii_case("tcp")
        || p.eq_ignore_ascii_case("udp") =>
    {
      (left, p.to_ascii_lowercase())
    }
    _ => (trimmed, "tcp".to_string()),
  };
  let Some((host_part, _container_part)) = spec.rsplit_once(':')
  else {
    return vec![];
  };
  let (addr, port_str) =
    if let Some(rest) = host_part.strip_prefix('[') {
      let Some((ip, after)) = rest.split_once("]:") else {
        return vec![];
      };
      (ip.to_string(), after)
    } else if let Some((ip, p)) = host_part.rsplit_once(':') {
      (
        if ip.is_empty() {
          "0.0.0.0".into()
        } else {
          ip.to_string()
        },
        p,
      )
    } else {
      ("0.0.0.0".into(), host_part)
    };
  parse_port_range(port_str)
    .into_iter()
    .map(|port| ExpectedBind {
      proto: proto.clone(),
      addr: addr.clone(),
      port,
    })
    .collect()
}

fn parse_port_range(raw: &str) -> Vec<u16> {
  const MAX_EXPAND: u16 = 64;
  let raw = raw.trim();
  if let Some((a, b)) = raw.split_once('-') {
    let (Ok(start), Ok(end)) = (a.parse::<u16>(), b.parse::<u16>())
    else {
      return vec![];
    };
    if start == 0 || start > end || end - start >= MAX_EXPAND {
      return vec![];
    }
    return (start..=end).collect();
  }
  raw
    .parse::<u16>()
    .ok()
    .filter(|&p| p > 0)
    .into_iter()
    .collect()
}

fn compose_host_mounts(doc: &Value) -> Vec<(String, bool)> {
  let mut out = Vec::new();
  for (_, svc) in doc["services"].as_mapping().into_iter().flatten() {
    for entry in svc["volumes"].as_sequence().into_iter().flatten() {
      if let Some(raw) = entry.as_str() {
        let mut parts = raw.split(':');
        let Some(src) = parts.next() else {
          continue;
        };
        let Some(_dst) = parts.next() else {
          continue;
        };
        if !src.starts_with('/') || src.contains('$') {
          continue;
        }
        let must_exist = parts
          .next()
          .is_some_and(|opts| opts.split(',').any(|o| o == "ro"));
        out.push((src.to_string(), must_exist));
      } else if let Some(map) = entry.as_mapping() {
        let kind =
          map.get("type").and_then(Value::as_str).unwrap_or("bind");
        if kind != "bind" {
          continue;
        }
        let Some(src) = map
          .get("source")
          .and_then(Value::as_str)
          .filter(|s| s.starts_with('/') && !s.contains('$'))
        else {
          continue;
        };
        let read_only =
          map.get("read_only").and_then(Value::as_bool) == Some(true);
        let no_create = map
          .get("bind")
          .and_then(|b| b.get("create_host_path"))
          .and_then(Value::as_bool)
          == Some(false);
        out.push((src.to_string(), read_only || no_create));
      }
    }
  }
  out
}
