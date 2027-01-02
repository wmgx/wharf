//! 机器信息上报：内网地址、公网 IP、docker 版本。

use std::{
  collections::BTreeMap,
  net::Ipv4Addr,
  path::Path,
  sync::Arc,
  time::{Duration, Instant},
};

use tokio::sync::Mutex;
use wharf_api_types::{
  agent::{AgentReport, BACKUP_ROOT, CORE_BACKUP_ROOT, Disk},
  cloud::{AliyunIdentity, GcpIdentity},
  spec::{PrivateAddr, PrivateNetwork},
};

use crate::{
  docker::Docker,
  network_subnets::{self, is_bridge},
};

/// 公网 IPv4 探测地址：国内能直连的放前面，海外兜底放后面。
const PUBLIC_IP_URLS: &[&str] = &[
  "https://4.ipw.cn",
  "https://ip.3322.net",
  "https://ddns.oray.com/checkip",
  "https://myip.ipip.net",
  "https://api4.ipify.org",
  "https://api.ipify.org",
];
const PUBLIC_IP_TTL: Duration = Duration::from_secs(30 * 60);
const PUBLIC_IP_RETRY_TTL: Duration = Duration::from_secs(5 * 60);
const PUBLIC_IP_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);

struct GcpInfo {
  identity: GcpIdentity,
  project_number: Option<String>,
  machine_type: Option<String>,
}

/// 仅在 GCE 上读身份和机型，既不跟随跳转，也不经过代理。
async fn gcp_identity() -> Result<Option<GcpInfo>, ()> {
  if std::fs::read_to_string("/sys/class/dmi/id/product_name")
    .unwrap_or_default()
    .trim()
    != "Google Compute Engine"
  {
    return Ok(None);
  }
  // 首次启动时元数据服务可能尚未就绪，临时错误不要缓存。
  read_gcp_identity().await.map(Some).ok_or(())
}

async fn read_gcp_identity() -> Option<GcpInfo> {
  let client = reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(2))
    .build()
    .ok()?;
  let client = &client;
  let read = |path: &'static str| async move {
    let mut r = client
      .get(format!(
        "http://169.254.169.254/computeMetadata/v1/{path}"
      ))
      .header("Metadata-Flavor", "Google")
      .send()
      .await
      .ok()?
      .error_for_status()
      .ok()?;
    if r.headers().get("metadata-flavor")? != "Google" {
      return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = r.chunk().await.ok()? {
      if bytes.len() + chunk.len() > 256 {
        return None;
      }
      bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).ok()
  };
  let (project, zone, id, machine_type) = tokio::join!(
    read("project/project-id"),
    read("instance/zone"),
    read("instance/id"),
    read("instance/machine-type")
  );
  let zone = zone?;
  Some(GcpInfo {
    project_number: zone
      .strip_prefix("projects/")
      .and_then(|v| v.split_once("/zones/"))
      .map(|(number, _)| number.to_owned()),
    identity: GcpIdentity {
      project: project?,
      zone: zone.rsplit('/').next()?.to_owned(),
      id: id?,
    },
    machine_type: machine_type
      .and_then(|v| v.rsplit('/').next().map(str::to_owned)),
  })
}

async fn aliyun_identity(
  docker: &Docker,
) -> Result<Option<AliyunIdentity>, ()> {
  if std::fs::read_to_string("/sys/class/dmi/id/sys_vendor")
    .unwrap_or_default()
    .trim()
    != "Alibaba Cloud"
  {
    return Ok(None);
  }
  let info =
    tokio::time::timeout(Duration::from_secs(3), aliyun_metadata())
      .await
      .ok()
      .flatten();
  let id = match info {
    Some(id) => id,
    None => cached_identity(docker).await.ok_or(())?,
  };
  id.valid().then_some(Some(id)).ok_or(())
}

async fn aliyun_metadata() -> Option<AliyunIdentity> {
  const BASE: &str = "http://100.100.100.200/latest";
  async fn read(req: reqwest::RequestBuilder) -> Option<String> {
    let mut response = req.send().await.ok()?;
    if !response.status().is_success() {
      return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
      if bytes.len() + chunk.len() > 4096 {
        return None;
      }
      bytes.extend_from_slice(&chunk);
    }
    let value = String::from_utf8(bytes).ok()?;
    (!value.is_empty()).then_some(value)
  }

  let client = reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .build()
    .ok()?;
  let token = read(
    client
      .put(format!("{BASE}/api/token"))
      .header("X-aliyun-ecs-metadata-token-ttl-seconds", "60"),
  )
  .await?;
  let get = |key: &str| {
    read(
      client
        .get(format!("{BASE}/meta-data/{key}"))
        .header("X-aliyun-ecs-metadata-token", &token),
    )
  };
  let (account, region, instance) = tokio::join!(
    get("owner-account-id"),
    get("region-id"),
    get("instance-id")
  );
  Some(AliyunIdentity {
    account_id: account?,
    region: region?,
    instance_id: instance?,
  })
}

const INSTANCE_DATA: &str = "/run/cloud-init/instance-data.json";

pub(crate) fn cloud_init_identity() -> Option<AliyunIdentity> {
  use std::io::Read;
  const LIMIT: u64 = 1024 * 1024;
  let file = std::fs::File::open(INSTANCE_DATA).ok()?;
  let mut data = Vec::new();
  file.take(LIMIT + 1).read_to_end(&mut data).ok()?;
  if data.len() > LIMIT as usize {
    return None;
  }
  parse_cloud_init(&data)
}

fn parse_cloud_init(data: &[u8]) -> Option<AliyunIdentity> {
  #[derive(serde::Deserialize)]
  struct Cache {
    ds: Source,
  }
  #[derive(serde::Deserialize)]
  struct Source {
    // 文件里是 meta-data，cloud-init query 显示为 meta_data。
    #[serde(rename = "meta-data", alias = "meta_data")]
    meta_data: Metadata,
  }
  #[derive(serde::Deserialize)]
  #[serde(rename_all = "kebab-case")]
  struct Metadata {
    owner_account_id: String,
    region_id: String,
    instance_id: String,
  }
  let meta = serde_json::from_slice::<Cache>(data).ok()?.ds.meta_data;
  let id = AliyunIdentity {
    account_id: meta.owner_account_id,
    region: meta.region_id,
    instance_id: meta.instance_id,
  };
  id.valid().then_some(id)
}

// 宿主机的 /run 未挂载到 Agent。只在辅助容器里读原文件，输出已校验的三项。
async fn cached_identity(docker: &Docker) -> Option<AliyunIdentity> {
  if !Path::new("/.dockerenv").exists() {
    return cloud_init_identity();
  }
  let ctx = crate::exec::Ctx::detached();
  let image = crate::adopt::self_image(docker, &ctx).await.ok()?;
  let name = crate::helper::name("cloud-init");
  let cmd = crate::helper::create_cmd(docker, &name)
    .args([
      "--network=none",
      "--log-driver=none",
      "--mount",
      &format!(
        "type=bind,src={INSTANCE_DATA},dst={INSTANCE_DATA},readonly"
      ),
      &image,
      "cloud-init-identity",
    ])
    .timeout(Duration::from_secs(4));
  let out = crate::helper::run_and_cleanup(docker, &name, cmd, &ctx)
    .await
    .ok()?;
  if !out.success {
    return None;
  }
  serde_json::from_str(&out.stdout).ok()
}

/// 探测时间和结果。
type CachedIp = (Instant, Option<String>);

#[derive(Clone)]
pub struct Reporter {
  /// Ok 永久缓存身份或非阿里云的结论，Err 记录最早重试时间。
  aliyun: Arc<Mutex<Result<Option<AliyunIdentity>, Instant>>>,
  gcp: Arc<tokio::sync::OnceCell<Option<GcpInfo>>>,
  docker: Docker,
  /// 环境变量 `WHARF_PUBLIC_IP` 的覆盖值。
  public_ip: Option<String>,
  cache: Arc<Mutex<Option<CachedIp>>>,
  sampler: Arc<Mutex<crate::metrics::Sampler>>,
  egress: Arc<Mutex<crate::external::EgressCache>>,
  subnets: Arc<Mutex<network_subnets::Cache>>,
}

impl Reporter {
  pub fn new(docker: Docker, public_ip: Option<String>) -> Self {
    Self {
      aliyun: Arc::new(Mutex::new(Err(Instant::now()))),
      gcp: Default::default(),
      docker,
      public_ip,
      cache: Default::default(),
      sampler: Default::default(),
      egress: Default::default(),
      subnets: Default::default(),
    }
  }

  /// 资源采样，只由定时上报调用（速率按两次调用的间隔算）。
  pub async fn metrics(
    &self,
    ctx: &crate::exec::Ctx,
  ) -> Option<wharf_api_types::agent::Metrics> {
    let disk = disk_stat(&self.docker.data_dir);
    self
      .sampler
      .lock()
      .await
      .sample(&self.docker, disk, ctx)
      .await
  }

  pub async fn report(&self, refresh: bool) -> AgentReport {
    let (
      aliyun,
      gcp,
      (docker_version, compose_version),
      egress,
      quota,
      (host_subnets, docker_subnets),
    ) = tokio::join!(
      self.aliyun(),
      self.gcp.get_or_try_init(gcp_identity),
      self.docker.versions(),
      async {
        let ipv4 = self.public_ip(refresh).await;
        crate::external::EgressCache::get_shared(&self.egress, ipv4)
          .await
      },
      crate::external::quota(),
      async { self.subnets.lock().await.collect(&self.docker).await },
    );
    let gcp = gcp.ok().and_then(Option::as_ref);
    // 手动指定的公网 IP 以用户为准。
    let behind_nat = self.public_ip.is_none()
      && egress
        .ipv4
        .as_deref()
        .is_some_and(|ip| is_behind_nat(ip, &ifaces(), &vendor()));
    AgentReport {
      behind_nat,
      aliyun,
      gcp: gcp.map(|g| g.identity.clone()),
      gcp_project_number: gcp.and_then(|g| g.project_number.clone()),
      gcp_machine_type: gcp.and_then(|g| g.machine_type.clone()),
      backup_repos: scan_backup_repos(
        Path::new(BACKUP_ROOT),
        Path::new(CORE_BACKUP_ROOT),
      )
      .ok(),
      version: wharf_api_types::VERSION.to_string(),
      hostname: hostname(),
      os: std::env::consts::OS.to_string(),
      arch: std::env::consts::ARCH.to_string(),
      docker_version,
      compose_version,
      private_addr: detect_private(),
      lan_ips: lan_ips(),
      public_ip: self
        .public_ip
        .clone()
        .or_else(|| egress.ipv4.clone()),
      egress_info: Some(egress),
      docker_quota: Some(quota),
      data_dir: self.docker.data_dir.display().to_string(),
      build: wharf_api_types::BUILD.to_string(),
      disk: disk(&self.docker.data_dir),
      docker_disk: docker_disk(&self.docker.data_dir),
      agent_memory: None,
      metrics: None,
      time_ms: None,
      log_hits: vec![],
      host_subnets,
      docker_subnets,
      egress_runtime: Some(crate::egress::runtime_state()),
    }
  }

  async fn aliyun(&self) -> Option<AliyunIdentity> {
    let mut cached = self.aliyun.lock().await;
    if let Err(retry_at) = *cached
      && Instant::now() >= retry_at
    {
      *cached = aliyun_identity(&self.docker)
        .await
        .map_err(|()| Instant::now() + Duration::from_secs(10 * 60));
    }
    cached.as_ref().ok()?.clone()
  }

  async fn public_ip(&self, refresh: bool) -> Option<String> {
    {
      let cache = self.cache.lock().await;
      if let Some((at, ip)) = &*cache
        && !refresh
        && at.elapsed()
          < if ip.is_some() {
            PUBLIC_IP_TTL
          } else {
            PUBLIC_IP_RETRY_TTL
          }
      {
        return ip.clone();
      }
    }
    let ip = detect_public_ip().await;
    let mut cache = self.cache.lock().await;
    *cache = Some((Instant::now(), ip.clone()));
    ip
  }
}

fn scan_backup_repos(
  root: &Path,
  core: &Path,
) -> std::io::Result<BTreeMap<String, u32>> {
  fn count(repo: &Path) -> std::io::Result<u32> {
    use std::io::ErrorKind::NotFound;
    let file_type = match std::fs::symlink_metadata(repo) {
      Ok(meta) => meta.file_type(),
      Err(e) if e.kind() == NotFound => return Ok(0),
      Err(e) => return Err(e),
    };
    if !file_type.is_dir() {
      return Ok(0);
    }
    let config = match std::fs::symlink_metadata(repo.join("config"))
    {
      Ok(config) => config,
      Err(e) if e.kind() == NotFound => return Ok(0),
      Err(e) => return Err(e),
    };
    if !config.is_file() {
      return Ok(0);
    }
    let snapshots = repo.join("snapshots");
    let dir = match std::fs::symlink_metadata(&snapshots) {
      Ok(meta) => meta,
      Err(e) if e.kind() == NotFound => return Ok(0),
      Err(e) => return Err(e),
    };
    if !dir.is_dir() {
      return Ok(0);
    }
    let mut count = 0;
    for entry in std::fs::read_dir(snapshots)? {
      if entry?.file_type()?.is_file() {
        count += 1;
      }
      if count == 65_535 {
        break;
      }
    }
    Ok(count)
  }
  let mut repos = BTreeMap::new();
  match std::fs::symlink_metadata(root) {
    Ok(meta) if meta.is_dir() => {
      for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "wharf-core"
          && entry.file_type()?.is_dir()
          && wharf_api_types::validate_backup_repo_name(&name).is_ok()
        {
          repos.insert(name, count(&entry.path())?);
        }
        if repos.len() >= 256 {
          return Err(std::io::ErrorKind::InvalidData.into());
        }
      }
    }
    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
      return Err(e);
    }
    _ => {}
  }
  if std::fs::symlink_metadata(core).is_ok_and(|m| m.is_dir()) {
    repos
      .insert("wharf-core".into(), count(&core.join("wharf-core"))?);
  }
  Ok(repos)
}

fn hostname() -> String {
  let mut buf = [0u8; 256];
  // SAFETY: buf 足够大，gethostname 保证以 0 结尾或截断。
  let ok = unsafe {
    libc::gethostname(
      buf.as_mut_ptr() as *mut libc::c_char,
      buf.len(),
    )
  } == 0;
  if !ok {
    return String::new();
  }
  let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
  String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// 组网检测：按顺序尝试，第一个命中的就是内网地址。
/// 以后支持别的组网工具时，在这里加一项。
const DETECTORS: &[(PrivateNetwork, Detector)] =
  &[(PrivateNetwork::Tailscale, is_tailscale)];

type Detector = fn(&Iface) -> bool;

struct Iface {
  name: String,
  ip: Ipv4Addr,
}

/// 只看网卡，不依赖组网工具的命令，所以 agent 在容器里（host 网络）也能拿到。
fn ifaces() -> Vec<Iface> {
  if_addrs::get_if_addrs()
    .unwrap_or_default()
    .into_iter()
    .filter_map(|iface| match iface.ip() {
      std::net::IpAddr::V4(ip) if !ip.is_loopback() => Some(Iface {
        name: iface.name,
        ip,
      }),
      _ => None,
    })
    .collect()
}

fn detect_private() -> Option<PrivateAddr> {
  detect_private_from(&ifaces())
}

fn detect_private_from(ifaces: &[Iface]) -> Option<PrivateAddr> {
  DETECTORS.iter().find_map(|(network, matches)| {
    ifaces.iter().find(|i| matches(i)).map(|i| PrivateAddr {
      ip: i.ip.to_string(),
      network: *network,
    })
  })
}

fn lan_ips() -> Vec<String> {
  filter_lan_ips(&ifaces())
}

/// 仅保留 RFC 1918 私网地址，排除组网和 Docker 网桥。
fn filter_lan_ips(ifaces: &[Iface]) -> Vec<String> {
  let mut ips: Vec<_> = ifaces
    .iter()
    .filter(|i| i.ip.is_private())
    .filter(|i| !DETECTORS.iter().any(|(_, m)| m(i)))
    .filter(|i| !is_bridge(&i.name))
    .map(|i| i.ip.to_string())
    .collect();
  ips.sort();
  ips.dedup();
  ips
}

fn vendor() -> String {
  std::fs::read_to_string("/sys/class/dmi/id/sys_vendor")
    .unwrap_or_default()
}

/// 云主机的公网 IP 由厂商映射，同样不在网卡上，但外面能连到，不能当成路由器出口。
fn is_behind_nat(ip: &str, ifaces: &[Iface], vendor: &str) -> bool {
  const CLOUDS: &[&str] = &[
    "google",
    "alibaba",
    "amazon",
    "microsoft",
    "tencent",
    // 只认华为云，华为的电脑也会写 HUAWEI。
    "huaweicloud",
    "huawei cloud",
    "oracle",
    "digitalocean",
    "openstack",
  ];
  let vendor = vendor.to_ascii_lowercase();
  !ifaces.is_empty()
    && !CLOUDS.iter().any(|c| vendor.contains(c))
    && ip
      .parse::<Ipv4Addr>()
      .is_ok_and(|ip| ifaces.iter().all(|i| i.ip != ip))
}

fn is_tailscale_iface(name: &str) -> bool {
  let lower = name.to_ascii_lowercase();
  lower.starts_with("tailscale") || lower.starts_with("utun")
}

/// Tailscale 的地址段是 100.64.0.0/10，且需匹配虚拟网卡名，避免把宽带/VPC CGNAT 网卡误认成 Tailscale。
fn is_tailscale(iface: &Iface) -> bool {
  !is_bridge(&iface.name)
    && is_cgnat(iface.ip)
    && is_tailscale_iface(&iface.name)
}

fn is_cgnat(ip: Ipv4Addr) -> bool {
  let [a, b, ..] = ip.octets();
  a == 100 && (64..128).contains(&b)
}

fn extract_ipv4(text: &str) -> Option<Ipv4Addr> {
  extract_ipv4_with(text, |ip| {
    wharf_api_types::net_probe::is_public(ip.into())
  })
}

fn extract_ipv4_with(
  text: &str,
  usable: impl Fn(Ipv4Addr) -> bool,
) -> Option<Ipv4Addr> {
  if let Ok(ip) = text.trim().parse::<Ipv4Addr>() {
    return usable(ip).then_some(ip);
  }
  let lower = text.to_ascii_lowercase();
  if lower.contains("<html") || lower.contains("<!doctype") {
    return None;
  }
  text
    .split(|c: char| !c.is_ascii_digit() && c != '.')
    .filter_map(|token| token.parse::<Ipv4Addr>().ok())
    .find(|&ip| usable(ip))
}

async fn detect_public_ip_from(
  client: &reqwest::Client,
  urls: &[&str],
  extract: impl Fn(&str) -> Option<Ipv4Addr>,
) -> Option<String> {
  let extract = &extract;
  let mut tasks: futures_util::stream::FuturesUnordered<_> = urls
    .iter()
    .map(|&url| async move {
      let resp = match client.get(url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
          tracing::debug!(
            "公网 IP 探测 {url} 返回 HTTP {}",
            r.status().as_u16()
          );
          return None;
        }
        Err(e) => {
          tracing::debug!("公网 IP 探测 {url} 失败：{e}");
          return None;
        }
      };
      let bytes =
        crate::external::read_body_limited(resp, 4 * 1024).await?;
      extract(&String::from_utf8_lossy(&bytes))
        .map(|ip| ip.to_string())
    })
    .collect();
  tokio::time::timeout(PUBLIC_IP_TOTAL_TIMEOUT, async {
    use futures_util::StreamExt;
    while let Some(res) = tasks.next().await {
      if res.is_some() {
        return res;
      }
    }
    None
  })
  .await
  .ok()
  .flatten()
}

async fn detect_public_ip() -> Option<String> {
  let client = reqwest::Client::builder()
    .timeout(Duration::from_secs(5))
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy()
    .user_agent("wharf-agent")
    .build()
    .ok()?;
  detect_public_ip_from(&client, PUBLIC_IP_URLS, extract_ipv4).await
}

fn same_disk(
  root_dev: u64,
  root_fsid: u64,
  data_dev: u64,
  data_fsid: u64,
) -> bool {
  root_dev == data_dev || (root_fsid != 0 && root_fsid == data_fsid)
}

fn path_fs_id(path: &std::path::Path) -> Option<(u64, u64)> {
  use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
  let dev = std::fs::metadata(path).ok()?.dev();
  let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
  let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
  if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
    return None;
  }
  #[allow(clippy::unnecessary_cast)]
  let fsid = st.f_fsid as u64;
  Some((dev, fsid))
}

/// agent 容器的根目录是 overlay，statvfs 看到的是 Docker 存储目录所在的磁盘。
/// 通过 `st_dev` / 非零 `f_fsid` 判同盘，避免两块同容量磁盘被误判为同一块盘。
pub(crate) fn docker_disk(
  data_dir: &std::path::Path,
) -> Option<Disk> {
  let root = std::path::Path::new("/");
  let d = disk(root)?;
  if let (Some((r_dev, r_fsid)), Some((d_dev, d_fsid))) =
    (path_fs_id(root), path_fs_id(data_dir))
  {
    return (!same_disk(r_dev, r_fsid, d_dev, d_fsid)).then_some(d);
  }
  (disk(data_dir).map(|x| x.total) != Some(d.total)).then_some(d)
}

fn disk(path: &std::path::Path) -> Option<Disk> {
  disk_stat(path).map(|(disk, _)| disk)
}

pub(crate) type DiskSample = (Disk, Option<(u64, u64)>);

/// 挂载进来的数据目录在宿主机的磁盘上，statvfs 看到的就是宿主机的容量。
pub(crate) fn disk_stat(
  path: &std::path::Path,
) -> Option<DiskSample> {
  use std::os::unix::ffi::OsStrExt;
  let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
  let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
  if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
    return None;
  }
  let block = st.f_frsize as u64;
  let total = st.f_files as u64;
  let free = st.f_ffree as u64;
  Some((
    Disk {
      total: st.f_blocks as u64 * block,
      free: st.f_bavail as u64 * block,
    },
    (total > 0).then(|| (total.saturating_sub(free), total)),
  ))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn cloud_init_only_reports_valid_instance_identity() {
    let mut cache = serde_json::json!({"ds":{"meta-data":{
      "owner-account-id":"1234567890123456", "region-id":"cn-test",
      "instance-id":"i-s1", "public-keys":["private fixture"]
    }}});
    let parse = |v: &serde_json::Value| {
      parse_cloud_init(v.to_string().as_bytes())
    };
    assert_eq!(
      serde_json::json!(parse(&cache)),
      serde_json::json!({"account_id":"1234567890123456","region":"cn-test","instance_id":"i-s1"})
    );
    for (key, bad) in [
      ("region-id", "a.b"),
      ("owner-account-id", "12a"),
      ("instance-id", "i-X"),
    ] {
      let mut invalid = cache.clone();
      invalid["ds"]["meta-data"][key] = bad.into();
      assert!(parse(&invalid).is_none());
    }
    cache["ds"]["meta-data"]["instance-id"] = serde_json::Value::Null;
    assert!(parse(&cache).is_none());
  }

  #[test]
  fn lan_ips_only_reports_private_interfaces() {
    let ifaces = [
      ("eth0", "10.20.0.5"),
      ("eth1", "203.0.113.7"),
      ("eth2", "169.254.1.2"),
      ("tailscale0", "100.64.0.2"),
      ("docker0", "172.20.0.1"),
    ]
    .map(|(name, ip)| Iface {
      name: name.into(),
      ip: ip.parse().unwrap(),
    });
    assert_eq!(filter_lan_ips(&ifaces), ["10.20.0.5"]);
    for (ip, vendor, nat) in [
      ("198.51.100.1", "HUAWEI\n", true),
      ("198.51.100.1", "Huawei Cloud\n", false),
      ("198.51.100.1", "Alibaba Cloud\n", false),
      ("203.0.113.7", "QEMU\n", false),
    ] {
      assert_eq!(is_behind_nat(ip, &ifaces, vendor), nat, "{vendor}");
    }
  }

  #[test]
  fn cgnat_range() {
    assert!(is_cgnat("100.64.0.1".parse().unwrap()));
    assert!(is_cgnat("100.101.102.103".parse().unwrap()));
    assert!(!is_cgnat("100.128.0.1".parse().unwrap()));
    assert!(!is_cgnat("10.0.0.2".parse().unwrap()));
  }

  #[test]
  fn extract_ipv4_parses_plain_and_text_responses() {
    assert_eq!(extract_ipv4("203.0.113.8\n"), None);
    assert_eq!(extract_ipv4("100.64.0.8"), None);
    assert_eq!(
      extract_ipv4_with("<html>198.51.100.24</html>", |_| true),
      None
    );
    assert_eq!(
      extract_ipv4_with("当前 IP：198.51.100.9", |ip| ip
        .is_documentation()),
      Some("198.51.100.9".parse().unwrap())
    );
    assert_eq!(extract_ipv4("127.0.0.1"), None);
  }

  #[tokio::test]
  async fn detect_public_ip_falls_back_to_second_url() {
    use tokio::{
      io::{AsyncReadExt, AsyncWriteExt},
      net::TcpListener,
    };

    async fn serve(reply: &'static str) -> String {
      let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let addr = listener.local_addr().unwrap();
      tokio::spawn(async move {
        if let Ok((mut conn, _)) = listener.accept().await {
          let mut buf = [0u8; 1024];
          let _ = conn.read(&mut buf).await;
          let _ = conn.write_all(reply.as_bytes()).await;
        }
      });
      format!("http://{addr}")
    }

    let first = serve(
      "HTTP/1.1 403 Forbidden\r\nContent-Length: 11\r\n\r\n203.0.113.1",
    )
    .await;
    let second = serve(
      "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0.113.42",
    )
    .await;
    let client = reqwest::Client::builder()
      .timeout(Duration::from_secs(2))
      .redirect(reqwest::redirect::Policy::none())
      .no_proxy()
      .user_agent("wharf-agent")
      .build()
      .unwrap();
    let urls = [first.as_str(), second.as_str()];
    assert_eq!(
      detect_public_ip_from(
        &client,
        &urls,
        |text| extract_ipv4_with(text, |ip| ip.is_documentation())
      )
      .await
      .as_deref(),
      Some("203.0.113.42")
    );
  }

  #[test]
  fn detect_private_requires_tailscale_interface_name() {
    let cgnat_non_ts = [
      Iface {
        name: "ppp0".into(),
        ip: "100.64.10.2".parse().unwrap(),
      },
      Iface {
        name: "eth0".into(),
        ip: "100.100.1.5".parse().unwrap(),
      },
    ];
    assert!(detect_private_from(&cgnat_non_ts).is_none());

    let with_ts = [
      Iface {
        name: "ppp0".into(),
        ip: "100.64.10.2".parse().unwrap(),
      },
      Iface {
        name: "tailscale0".into(),
        ip: "100.88.1.9".parse().unwrap(),
      },
    ];
    assert_eq!(
      detect_private_from(&with_ts).map(|p| p.ip),
      Some("100.88.1.9".into())
    );
    let mac_utun = [Iface {
      name: "utun3".into(),
      ip: "100.88.2.9".parse().unwrap(),
    }];
    assert_eq!(
      detect_private_from(&mac_utun).map(|p| p.ip),
      Some("100.88.2.9".into())
    );
  }

  #[test]
  fn same_disk_distinguishes_same_size_disks_and_handles_overlay() {
    // 同盘（直接 st_dev 相等）
    assert!(same_disk(2049, 100, 2049, 100));
    // Linux 容器 overlayfs 虚拟 st_dev 与宿主机绑定挂载不同，但底层非零 f_fsid 一致 -> 同一块盘
    assert!(same_disk(48, 0x1234_5678, 2049, 0x1234_5678));
    // 两块不同盘（即使容量相同，st_dev 与 f_fsid 均不同）-> 应分别上报
    assert!(!same_disk(2049, 0x1111, 2065, 0x2222));
    // f_fsid 为 0 且 st_dev 不同 -> 不误合并
    assert!(!same_disk(10, 0, 11, 0));
  }

  #[tokio::test]
  async fn detect_public_ip_races_concurrently_without_holding_cache_lock()
   {
    use tokio::{
      io::{AsyncReadExt, AsyncWriteExt},
      net::TcpListener,
    };

    let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow.local_addr().unwrap();
    let slow_task = tokio::spawn(async move {
      if let Ok((mut s, _)) = slow.accept().await {
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
      }
    });
    let fast = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast_addr = fast.local_addr().unwrap();
    let fast_task = tokio::spawn(async move {
      if let Ok((mut s, _)) = fast.accept().await {
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf).await;
        let _ = s
          .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0.113.99",
          )
          .await;
      }
    });
    let client = reqwest::Client::builder()
      .timeout(Duration::from_secs(4))
      .redirect(reqwest::redirect::Policy::none())
      .no_proxy()
      .user_agent("wharf-agent")
      .build()
      .unwrap();
    let urls =
      [format!("http://{slow_addr}"), format!("http://{fast_addr}")];
    let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
    let started = Instant::now();
    let ip = detect_public_ip_from(&client, &refs, |text| {
      extract_ipv4_with(text, |ip| ip.is_documentation())
    })
    .await;
    assert_eq!(ip.as_deref(), Some("203.0.113.99"));
    assert!(
      started.elapsed() < Duration::from_secs(2),
      "并发探测不应被第一个慢源阻塞"
    );
    slow_task.abort();
    fast_task.abort();
  }
}
