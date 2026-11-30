//! 上报宿主机和 Docker bridge 已占用的 IPv4 网段。

use std::{
  collections::{BTreeMap, BTreeSet},
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  sync::RwLock,
  time::{Duration, Instant},
};

use serde::Deserialize;
use wharf_api_types::agent::DockerSubnet;

use crate::{docker::Docker, exec::Ctx};

const QUICK: Duration = Duration::from_secs(5);
const TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpCidr {
  V4 { net: u32, mask: u32 },
  V6 { net: u128, mask: u128 },
}

impl IpCidr {
  pub(crate) fn parse(text: &str) -> Option<Self> {
    let (addr, prefix) = text.trim().split_once('/')?;
    let prefix: u32 = prefix.parse().ok()?;
    match addr.parse::<IpAddr>().ok()? {
      IpAddr::V4(v4) if prefix <= 32 => {
        let mask = if prefix == 0 {
          0
        } else {
          !0u32 << (32 - prefix)
        };
        Some(Self::V4 {
          net: u32::from(v4) & mask,
          mask,
        })
      }
      IpAddr::V6(v6) if prefix <= 128 => {
        let mask = if prefix == 0 {
          0
        } else {
          !0u128 << (128 - prefix)
        };
        Some(Self::V6 {
          net: u128::from(v6) & mask,
          mask,
        })
      }
      _ => None,
    }
  }

  pub(crate) fn from_v4_mask(
    addr: Ipv4Addr,
    mask: Ipv4Addr,
  ) -> Option<Self> {
    let mask = u32::from(mask);
    let prefix = mask.leading_ones();
    (prefix != 0 && prefix + mask.trailing_zeros() == 32).then_some(
      Self::V4 {
        net: u32::from(addr) & mask,
        mask,
      },
    )
  }

  pub(crate) fn from_v6_mask(
    addr: Ipv6Addr,
    mask: Ipv6Addr,
  ) -> Option<Self> {
    let mask = u128::from(mask);
    let prefix = mask.leading_ones();
    (prefix != 0 && prefix + mask.trailing_zeros() == 128).then_some(
      Self::V6 {
        net: u128::from(addr) & mask,
        mask,
      },
    )
  }

  pub(crate) fn contains(self, ip: IpAddr) -> bool {
    match (self, ip) {
      (Self::V4 { net, mask }, IpAddr::V4(v4)) => {
        (u32::from(v4) & mask) == net
      }
      (Self::V6 { net, mask }, IpAddr::V6(v6)) => {
        (u128::from(v6) & mask) == net
      }
      _ => false,
    }
  }
}

static BRIDGE_CIDRS: RwLock<Option<Vec<IpCidr>>> = RwLock::new(None);
static LAST_IFADDR_REFRESH: RwLock<Option<Instant>> =
  RwLock::new(None);

fn iface_bridge_cidrs(
  extra_ifaces: &BTreeSet<String>,
) -> Vec<IpCidr> {
  let mut out = Vec::new();
  for iface in if_addrs::get_if_addrs().unwrap_or_default() {
    if !is_bridge(&iface.name) && !extra_ifaces.contains(&iface.name)
    {
      continue;
    }
    let parsed = match iface.addr {
      if_addrs::IfAddr::V4(v4) if !v4.ip.is_loopback() => {
        IpCidr::from_v4_mask(v4.ip, v4.netmask)
      }
      if_addrs::IfAddr::V6(v6) if !v6.ip.is_loopback() => {
        IpCidr::from_v6_mask(v6.ip, v6.netmask)
      }
      _ => None,
    };
    if let Some(c) = parsed
      && !out.contains(&c)
    {
      out.push(c);
    }
  }
  out
}

pub(crate) fn refresh_bridge_cidrs_from_ifaces() {
  let should = LAST_IFADDR_REFRESH
    .read()
    .ok()
    .and_then(|g| *g)
    .is_none_or(|at| at.elapsed() >= Duration::from_secs(5));
  if !should {
    return;
  }
  if let Ok(mut last) = LAST_IFADDR_REFRESH.write() {
    *last = Some(Instant::now());
  }
  let extra = iface_bridge_cidrs(&BTreeSet::new());
  if extra.is_empty() {
    return;
  }
  if let Ok(mut guard) = BRIDGE_CIDRS.write() {
    let list = guard.get_or_insert_with(Vec::new);
    for c in extra {
      if !list.contains(&c) {
        list.push(c);
      }
    }
  }
}

pub(crate) fn is_docker_bridge_ip(ip: IpAddr) -> Option<bool> {
  if let Ok(guard) = BRIDGE_CIDRS.read()
    && let Some(cidrs) = guard.as_ref()
    && !cidrs.is_empty()
  {
    if cidrs.iter().any(|c| c.contains(ip)) {
      return Some(true);
    }
    drop(guard);
    refresh_bridge_cidrs_from_ifaces();
    if let Ok(guard) = BRIDGE_CIDRS.read()
      && let Some(cidrs) = guard.as_ref()
      && !cidrs.is_empty()
    {
      return Some(cidrs.iter().any(|c| c.contains(ip)));
    }
  }
  refresh_bridge_cidrs_from_ifaces();
  if let Ok(guard) = BRIDGE_CIDRS.read()
    && let Some(cidrs) = guard.as_ref()
    && !cidrs.is_empty()
  {
    return Some(cidrs.iter().any(|c| c.contains(ip)));
  }
  None
}

#[derive(Default)]
pub struct Cache {
  ids: Vec<String>,
  inspected_at: Option<Instant>,
  subnets: Vec<DockerSubnet>,
  bridge_ifaces: BTreeSet<String>,
  bridge_cidrs: Vec<IpCidr>,
}

impl Cache {
  pub async fn collect(
    &mut self,
    docker: &Docker,
  ) -> (Vec<String>, Vec<DockerSubnet>) {
    let ctx = Ctx::detached();
    let listed = docker
      .cmd()
      .args([
        "network",
        "ls",
        "--filter",
        "driver=bridge",
        "--no-trunc",
        "-q",
      ])
      .timeout(QUICK)
      .run(&ctx)
      .await;
    let Ok(listed) = listed else {
      return (host_subnets(&self.bridge_ifaces), vec![]);
    };
    if !listed.success {
      return (host_subnets(&self.bridge_ifaces), vec![]);
    }
    let mut ids: Vec<_> = listed
      .stdout
      .split_whitespace()
      .map(str::to_string)
      .collect();
    ids.sort_unstable();
    if ids != self.ids
      || self.inspected_at.is_none_or(|at| at.elapsed() >= TTL)
    {
      *self = Self {
        ids,
        inspected_at: Some(Instant::now()),
        ..Self::default()
      };
      if !self.ids.is_empty() {
        let inspected = docker
          .cmd()
          .args(["network", "inspect", "--"])
          .args(self.ids.iter().map(String::as_str))
          .timeout(QUICK)
          .run(&ctx)
          .await;
        if let Ok(out) = inspected
          && out.success
          && let Ok(networks) =
            serde_json::from_str::<Vec<Bridge>>(&out.stdout)
        {
          for bridge in networks {
            if let Some(name) =
              bridge.options.as_ref().and_then(|options| {
                options.get("com.docker.network.bridge.name")
              })
            {
              self.bridge_ifaces.insert(name.clone());
            }
            for pool in bridge.ipam.config.into_iter().flatten() {
              let Some(subnet) = pool.subnet else { continue };
              if let Some(parsed) = IpCidr::parse(&subnet)
                && !self.bridge_cidrs.contains(&parsed)
              {
                self.bridge_cidrs.push(parsed);
              }
              if subnet
                .split_once('/')
                .and_then(|(ip, _)| ip.parse::<Ipv4Addr>().ok())
                .is_some()
              {
                self.subnets.push(DockerSubnet {
                  name: bridge.name.clone(),
                  subnet,
                });
              }
            }
          }
        }
      }
      for c in iface_bridge_cidrs(&self.bridge_ifaces) {
        if !self.bridge_cidrs.contains(&c) {
          self.bridge_cidrs.push(c);
        }
      }
      if !self.bridge_cidrs.is_empty()
        && let Ok(mut guard) = BRIDGE_CIDRS.write()
      {
        *guard = Some(self.bridge_cidrs.clone());
      }
    }
    (host_subnets(&self.bridge_ifaces), self.subnets.clone())
  }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Bridge {
  name: String,
  options: Option<BTreeMap<String, String>>,
  #[serde(rename = "IPAM")]
  ipam: Ipam,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Ipam {
  config: Option<Vec<Pool>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Pool {
  subnet: Option<String>,
}

pub fn is_bridge(name: &str) -> bool {
  matches!(name, "docker0" | "docker_gwbridge")
    || name.starts_with("br-")
    || name.starts_with("veth")
}

fn host_subnets(bridge_ifaces: &BTreeSet<String>) -> Vec<String> {
  let non_docker = |name: &str| {
    name != "lo" && !is_bridge(name) && !bridge_ifaces.contains(name)
  };
  let mut subnets: BTreeSet<String> = if_addrs::get_if_addrs()
    .unwrap_or_default()
    .into_iter()
    .filter(|iface| non_docker(&iface.name))
    .filter_map(|iface| {
      let if_addrs::IfAddr::V4(v4) = iface.addr else {
        return None;
      };
      (!v4.ip.is_loopback())
        .then(|| cidr(v4.ip, v4.netmask))
        .flatten()
    })
    .collect();
  let routes =
    std::fs::read_to_string("/proc/net/route").unwrap_or_default();
  subnets.extend(
    routes
      .lines()
      .skip(1)
      .filter_map(|line| direct_route(line, non_docker)),
  );
  subnets.into_iter().collect()
}

fn direct_route(
  line: &str,
  non_docker: impl Fn(&str) -> bool,
) -> Option<String> {
  let mut fields = line.split_whitespace();
  if !non_docker(fields.next()?) {
    return None;
  }
  let addr = route_ipv4(fields.next()?)?;
  let flags = u32::from_str_radix(fields.nth(1)?, 16).ok()?;
  let mask = route_ipv4(fields.nth(3)?)?;
  if flags & 1 == 0
    || flags & 2 != 0
    || mask.is_unspecified()
    || addr.is_loopback()
    || addr.is_link_local()
  {
    return None;
  }
  cidr(addr, mask)
}

#[test]
fn gateway_route_ignored() {
  let route = |flags| {
    direct_route(
      &format!("eth0 007100CB 00000000 {flags} 0 0 0 00FFFFFF 0 0 0"),
      |_| true,
    )
  };
  assert!(route("0003").is_none());
  assert_eq!(route("0001").as_deref(), Some("203.0.113.0/24"));
}

fn route_ipv4(hex: &str) -> Option<Ipv4Addr> {
  Some(Ipv4Addr::from(
    u32::from_str_radix(hex, 16).ok()?.to_le_bytes(),
  ))
}

fn cidr(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<String> {
  let mask = u32::from(mask);
  let prefix = mask.leading_ones();
  (prefix != 0 && prefix + mask.trailing_zeros() == 32).then(|| {
    format!("{}/{prefix}", Ipv4Addr::from(u32::from(addr) & mask))
  })
}
