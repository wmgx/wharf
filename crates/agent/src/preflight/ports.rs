//! 宿主机端口只读探测：读 `/proc/net/{tcp,tcp6,udp,udp6}` 并用精简 `docker ps --format`
//! 归属容器与项目；容器归属查询若有任何失败、截断或超时，整体报错以便控制面标 `unchecked`。

use std::{
  collections::BTreeSet,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use wharf_api_types::agent::Listen;

use crate::{docker::Docker, exec::Ctx};

use super::{DOCKER_TIMEOUT, is_containerized, run_fs_probe};

const MAX_EXPANDED_PORTS: u16 = 256;
const PS_PORTS_FORMAT: &str =
  "{{.Names}}\t{{.Label \"com.docker.compose.project\"}}\t{{.Ports}}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ContainerPort {
  pub container: String,
  pub project: Option<String>,
  pub proto: String,
  pub addr: String,
  pub port: u16,
}

async fn host_network_in_container(
  docker: &Docker,
  ctx: &Ctx,
) -> bool {
  let Ok(id) = crate::upgrade::self_container() else {
    return false;
  };
  crate::upgrade::inspect(docker, &id, ctx)
    .await
    .ok()
    .is_some_and(|v| v["HostConfig"]["NetworkMode"] == "host")
}

pub(super) async fn collect_ports(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<Vec<Listen>, String> {
  let containerized = run_fs_probe(ctx, is_containerized)
    .await
    .map_err(|_| "判断 agent 运行环境超时或已取消".to_string())?;
  if containerized && !host_network_in_container(docker, ctx).await {
    return Err(
      "agent 未以 host 网络运行，无法在不建容器的前提下读取宿主机监听端口"
        .into(),
    );
  }
  let (tcp, tcp6, udp, udp6, range_raw) = run_fs_probe(ctx, || {
    let tcp = std::fs::read_to_string("/proc/net/tcp")
      .map_err(|e| format!("无法读取 /proc/net/tcp：{e}"))?;
    let tcp6 =
      std::fs::read_to_string("/proc/net/tcp6").unwrap_or_default();
    let udp =
      std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
    let udp6 =
      std::fs::read_to_string("/proc/net/udp6").unwrap_or_default();
    let range_raw = std::fs::read_to_string(
      "/proc/sys/net/ipv4/ip_local_port_range",
    )
    .unwrap_or_default();
    Ok::<_, String>((tcp, tcp6, udp, udp6, range_raw))
  })
  .await
  .map_err(|_| "读取 /proc/net 监听表超时或已取消".to_string())??;

  let range = ephemeral_range(&range_raw);
  let mut listens = Vec::new();
  for addr in crate::diagnose::parse_tcp(&tcp)
    .into_iter()
    .chain(crate::diagnose::parse_tcp(&tcp6))
  {
    listens.push(Listen {
      proto: "tcp".into(),
      addr: addr.ip().to_string(),
      port: addr.port(),
      ..Default::default()
    });
  }
  for addr in parse_udp(&udp).into_iter().chain(parse_udp(&udp6)) {
    listens.push(Listen {
      proto: "udp".into(),
      addr: addr.ip().to_string(),
      port: addr.port(),
      ..Default::default()
    });
  }

  let bindings = query_ps_ports(docker, ctx).await?;
  let mut explicit = vec![false; listens.len()];
  attribute_ps_ports(&mut listens, &mut explicit, &bindings);

  let mut explicit_iter = explicit.into_iter();
  listens.retain(|l| {
    let is_explicit = explicit_iter.next().unwrap_or(false);
    is_explicit
      || !(l.proto == "udp" && (range.0..=range.1).contains(&l.port))
  });

  let mut seen = BTreeSet::new();
  listens.retain(|l| {
    seen.insert((
      l.proto.clone(),
      l.addr.clone(),
      l.port,
      l.container.clone(),
      l.project.clone(),
    ))
  });
  Ok(listens)
}

pub(super) async fn query_ps_ports(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<Vec<ContainerPort>, String> {
  let out = docker
    .cmd()
    .args(["ps", "--no-trunc", "--format", PS_PORTS_FORMAT])
    .timeout(DOCKER_TIMEOUT)
    .run(ctx)
    .await
    .map_err(|e| format!("查询容器端口归属失败：{}", e.message))?;
  if !out.success {
    let tail = crate::exec::tail_lines(&out.stderr, 2);
    return Err(if tail.is_empty() {
      "查询容器端口归属失败（docker ps 返回非零）".into()
    } else {
      format!("查询容器端口归属失败：{tail}")
    });
  }
  if out.stdout.contains(" [行过长已截断]")
    || out.stdout.len()
      >= crate::exec::MAX_CAPTURE
        .saturating_sub(crate::exec::MAX_LINE_BYTES)
  {
    return Err("容器端口归属输出被截断，无法可靠核对归属".into());
  }
  parse_docker_ps_ports(&out.stdout)
}

pub(super) fn parse_docker_ps_ports(
  stdout: &str,
) -> Result<Vec<ContainerPort>, String> {
  let mut out = Vec::new();
  for line in stdout.lines() {
    if line.trim().is_empty() {
      continue;
    }
    let mut cols = line.splitn(3, '\t');
    let Some(name) = cols.next().map(str::trim) else {
      return Err("docker ps 输出格式异常".into());
    };
    let Some(project_raw) = cols.next().map(str::trim) else {
      return Err("docker ps 输出缺少项目标签列".into());
    };
    let Some(ports_raw) = cols.next().map(str::trim) else {
      return Err("docker ps 输出缺少端口列".into());
    };
    if name.is_empty() {
      return Err("docker ps 输出容器名为空".into());
    }
    let project = (!project_raw.is_empty()
      && project_raw != "<no value>")
      .then(|| project_raw.to_string());
    if ports_raw.is_empty() {
      continue;
    }
    for entry in ports_raw.split(',') {
      let item = entry.trim();
      if item.is_empty() || !item.contains("->") {
        continue;
      }
      let Some((host_part, container_part)) = item.split_once("->")
      else {
        return Err(format!("无法解析容器端口映射：{item}"));
      };
      let proto = container_part
        .rsplit_once('/')
        .map(|(_, p)| p.trim().to_ascii_lowercase())
        .filter(|p| matches!(p.as_str(), "tcp" | "udp"))
        .unwrap_or_else(|| "tcp".to_string());
      let (addr, port_spec) = parse_ps_host_part(host_part.trim())
        .ok_or_else(|| format!("无法解析宿主机绑定：{item}"))?;
      let ports = parse_ps_port_range(port_spec)
        .ok_or_else(|| format!("无法展开端口范围：{item}"))?;
      for port in ports {
        out.push(ContainerPort {
          container: name.to_string(),
          project: project.clone(),
          proto: proto.clone(),
          addr: addr.clone(),
          port,
        });
      }
    }
  }
  Ok(out)
}

fn parse_ps_host_part(host_part: &str) -> Option<(String, &str)> {
  if let Some(rest) = host_part.strip_prefix('[') {
    let (ip, port_spec) = rest.split_once("]:")?;
    let ip = ip.split('%').next().unwrap_or(ip);
    return Some((ip.to_string(), port_spec));
  }
  if let Some(port_spec) = host_part.strip_prefix(":::") {
    return Some(("::".into(), port_spec));
  }
  let (ip, port_spec) = host_part.rsplit_once(':')?;
  let ip = ip.split('%').next().unwrap_or(ip);
  Some((
    if ip.is_empty() {
      "0.0.0.0".into()
    } else {
      ip.to_string()
    },
    port_spec,
  ))
}

fn parse_ps_port_range(raw: &str) -> Option<Vec<u16>> {
  let raw = raw.trim();
  if let Some((a, b)) = raw.split_once('-') {
    let start = a.parse::<u16>().ok()?;
    let end = b.parse::<u16>().ok()?;
    if start == 0 || start > end || end - start >= MAX_EXPANDED_PORTS
    {
      return None;
    }
    return Some((start..=end).collect());
  }
  let port = raw.parse::<u16>().ok()?;
  (port > 0).then(|| vec![port])
}

fn attribute_ps_ports(
  listens: &mut Vec<Listen>,
  explicit: &mut Vec<bool>,
  bindings: &[ContainerPort],
) {
  for b in bindings {
    let mut matched = false;
    for (listen, exp) in listens.iter_mut().zip(explicit.iter_mut()) {
      if listen.proto == b.proto
        && listen.port == b.port
        && (listen.addr == b.addr
          || listen.addr == "*"
          || (b.addr == "0.0.0.0" && listen.addr == "::"))
      {
        listen.container = Some(b.container.clone());
        listen.project = b.project.clone();
        *exp = true;
        matched = true;
      }
    }
    if !matched {
      explicit.push(true);
      listens.push(Listen {
        proto: b.proto.clone(),
        addr: b.addr.clone(),
        port: b.port,
        container: Some(b.container.clone()),
        project: b.project.clone(),
        ..Default::default()
      });
    }
  }
}

fn ephemeral_range(text: &str) -> (u16, u16) {
  let mut parts = text.split_whitespace();
  match (
    parts.next().and_then(|p| p.parse().ok()),
    parts.next().and_then(|p| p.parse().ok()),
  ) {
    (Some(start), Some(end)) if start <= end => (start, end),
    _ => (32768, 60999),
  }
}

/// 解析 Linux `/proc/net/udp` 和 `/proc/net/udp6` 中处于未连接监听态（`07`、远端端口 0）的套接字。
pub(super) fn parse_udp(text: &str) -> Vec<SocketAddr> {
  text
    .lines()
    .filter_map(|line| {
      let mut cols = line.split_whitespace();
      let local = cols.nth(1)?;
      let remote = cols.next()?;
      let state = cols.next()?;
      if state != "07" {
        return None;
      }
      let (_, remote_port) = remote.split_once(':')?;
      if u16::from_str_radix(remote_port, 16).ok()? != 0 {
        return None;
      }
      let (hex, port) = local.split_once(':')?;
      let port = u16::from_str_radix(port, 16).ok()?;
      if port == 0 {
        return None;
      }
      let ip = parse_proc_ip(hex)?;
      Some(SocketAddr::new(ip, port))
    })
    .collect()
}

fn parse_proc_ip(hex: &str) -> Option<IpAddr> {
  match hex.len() {
    8 => Some(IpAddr::V4(Ipv4Addr::from(
      u32::from_str_radix(hex, 16).ok()?.to_le_bytes(),
    ))),
    32 if hex.is_ascii() => {
      let mut bytes = [0u8; 16];
      for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
        let word =
          u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
        chunk.copy_from_slice(&word.to_le_bytes());
      }
      let ip = Ipv6Addr::from(bytes);
      Some(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4))
    }
    _ => None,
  }
}
