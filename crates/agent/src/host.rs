//! 服务器详情页的宿主机信息。内核、负载、内存直接读 /proc（容器和宿主机共用内核）；
//! 系统版本、待装更新、日志占用要看宿主机的文件，借 agent 自己的镜像
//! 只读挂载宿主机根目录跑一个小脚本。

use std::{
  collections::HashMap,
  path::PathBuf,
  sync::{Arc, LazyLock, Mutex},
  time::{Duration, Instant},
};

use chrono::{DateTime, Utc};

use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{DockerUsage, HostInfo, PackageUpdate, SshLogin},
};

use crate::{docker::Docker, exec::Ctx};

const PROBE_TIMEOUT: Duration = Duration::from_secs(90);
const QUICK: Duration = Duration::from_secs(20);
const INFO_CACHE_TTL: Duration = Duration::from_secs(15);

type InfoCacheKey = (String, PathBuf);

struct InfoCacheEntry {
  gate: Arc<tokio::sync::Mutex<()>>,
  cached: Mutex<Option<(Instant, HostInfo)>>,
}

static INFO_CACHE: LazyLock<
  Mutex<HashMap<InfoCacheKey, Arc<InfoCacheEntry>>>,
> = LazyLock::new(Default::default);

/// 输出 `key value` 行；apt 模拟升级成功时先输出 `apt`，再原样输出 `Inst` 行。
const SCRIPT: &str = r#"
grep '^PRETTY_NAME=' /host/etc/os-release 2>/dev/null | sed 's/^PRETTY_NAME=//; s/"//g; s/^/os /'
echo "container_logs $(find "/host$ROOT/containers" -name '*-json.log*' -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {print s+0}')"
echo "journal $(du -sx --block-size=1 /host/var/log/journal 2>/dev/null | cut -f1)"
echo "var_log $(du -sx --block-size=1 /host/var/log 2>/dev/null | cut -f1)"
[ -e /host/var/run/reboot-required ] && echo reboot
chroot /host timeout 20 journalctl _COMM=sshd _COMM=sshd-session --since "30 days ago" --no-pager -o short-iso 2>/dev/null | grep ' Accepted ' | tail -n 20 | sed 's/^/ssh /'
if [ -x /host/usr/bin/apt-get ] && out=$(chroot /host apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null); then
  echo apt
  echo "$out" | grep '^Inst '
fi
"#;

pub async fn info(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<HostInfo, ApiError> {
  info_with(docker, None, ctx).await
}

async fn info_with(
  docker: &Docker,
  image_override: Option<&str>,
  ctx: &Ctx,
) -> Result<HostInfo, ApiError> {
  let entry = {
    let mut map =
      INFO_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 32 {
      map.retain(|_, v| {
        Arc::strong_count(v) > 1
          || v
            .cached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < INFO_CACHE_TTL)
      });
    }
    let key = (docker.bin.clone(), docker.data_dir.clone());
    map
      .entry(key)
      .or_insert_with(|| {
        Arc::new(InfoCacheEntry {
          gate: Arc::new(tokio::sync::Mutex::new(())),
          cached: Mutex::new(None),
        })
      })
      .clone()
  };
  let fresh = || {
    entry
      .cached
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .as_ref()
      .filter(|(at, _)| at.elapsed() < INFO_CACHE_TTL)
      .map(|(_, info)| info.clone())
  };
  if let Some(hit) = fresh() {
    return Ok(hit);
  }
  // 并发刷新合流防抖：等待前一个探测期间仍响应当前请求取消。
  let _guard = tokio::select! {
    () = ctx.cancel.cancelled() => {
      return Err(ApiError::new(ErrorCode::Cancelled, "读取宿主机信息已取消"));
    }
    guard = entry.gate.lock() => guard,
  };
  if let Some(hit) = fresh() {
    return Ok(hit);
  }
  let info = collect_info(docker, image_override, ctx).await?;
  *entry.cached.lock().unwrap_or_else(|e| e.into_inner()) =
    Some((Instant::now(), info.clone()));
  Ok(info)
}

async fn collect_info(
  docker: &Docker,
  image_override: Option<&str>,
  ctx: &Ctx,
) -> Result<HostInfo, ApiError> {
  let mut info = HostInfo {
    kernel: read("/proc/sys/kernel/osrelease"),
    uptime_secs: read("/proc/uptime")
      .split('.')
      .next()
      .and_then(|s| s.parse().ok())
      .unwrap_or(0),
    load: load(&read("/proc/loadavg")),
    cpus: read("/proc/cpuinfo")
      .lines()
      .filter(|l| l.starts_with("processor"))
      .count() as u32,
    ..Default::default()
  };
  let mem = read("/proc/meminfo");
  info.mem_total = meminfo(&mem, "MemTotal:");
  info.mem_available = meminfo(&mem, "MemAvailable:");
  if let Some(swap_total) = meminfo_opt(&mem, "SwapTotal:") {
    let swap_free = meminfo_opt(&mem, "SwapFree:").unwrap_or(0);
    info.swap_total = Some(swap_total);
    info.swap_used = Some(swap_total.saturating_sub(swap_free));
  }
  info.docker = docker_df(docker, ctx).await;
  let root = docker
    .cmd()
    .args(["info", "--format", "{{.DockerRootDir}}"])
    .timeout(QUICK)
    .run(ctx)
    .await
    .ok()
    .filter(|o| o.success)
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|| "/var/lib/docker".into());
  let image = match image_override {
    Some(img) => img.to_string(),
    None => crate::adopt::self_image(docker, ctx).await?,
  };
  let helper = crate::helper::name("host-info");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--network",
      "none",
      "--entrypoint",
      "sh",
      "--mount",
      "type=bind,src=/,dst=/host,readonly",
      "-e",
    ])
    .arg(format!("ROOT={root}"))
    .args([image.as_str(), "-c", SCRIPT])
    .timeout(PROBE_TIMEOUT);
  let out = crate::helper::run_and_cleanup(docker, &helper, cmd, ctx)
    .await?
    .check("读取宿主机信息")?;
  parse_script(&out.stdout, &mut info);
  Ok(info)
}

// 只取 SSH 登录；脚本成功标记同时区分 journal 读取失败和输出截断。
const SSH_SCRIPT: &str = r#"
{ chroot /host timeout -k 5 20 journalctl _COMM=sshd _COMM=sshd-session --since "31 days ago" --quiet --no-pager -o short-iso-precise &&
  echo '@end'; } | LC_ALL=C awk '
    /: Accepted / { bytes += length($0) + 1; if (bytes <= 4194304) print }
    /^@end$/ && bytes <= 4194304 { print }
  '
"#;

pub async fn ssh_logins(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<(DateTime<Utc>, Vec<SshLogin>), ApiError> {
  let image = crate::adopt::self_image(docker, ctx).await?;
  let at = Utc::now();
  let helper = crate::helper::name("host-ssh");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--pull",
      "never",
      "--network",
      "none",
      "--entrypoint",
      "sh",
      "--mount",
      "type=bind,src=/,dst=/host,readonly",
      image.as_str(),
      "-c",
      SSH_SCRIPT,
    ])
    .timeout(Duration::from_secs(60));
  let out = crate::helper::run_and_cleanup(docker, &helper, cmd, ctx)
    .await?
    .check("读取 SSH 登录")?;
  let logins =
    out.stdout.strip_suffix("@end\n").ok_or_else(|| {
      ApiError::new(
        wharf_api_types::ErrorCode::AgentFailed,
        "SSH 登录记录读取失败或输出过大",
      )
    })?;
  Ok((at, logins.lines().filter_map(ssh_login).collect()))
}

fn read(path: &str) -> String {
  std::fs::read_to_string(path)
    .map(|s| s.trim().to_string())
    .unwrap_or_default()
}

fn load(s: &str) -> [f64; 3] {
  let mut it = s.split_whitespace().map(|v| v.parse().unwrap_or(0.0));
  [
    it.next().unwrap_or(0.0),
    it.next().unwrap_or(0.0),
    it.next().unwrap_or(0.0),
  ]
}

/// `/proc/meminfo` 的值是 kB。
fn meminfo(s: &str, key: &str) -> u64 {
  s.lines()
    .find_map(|l| l.strip_prefix(key))
    .and_then(|v| v.split_whitespace().next())
    .and_then(|v| v.parse::<u64>().ok())
    .map_or(0, |kb| kb * 1024)
}

pub(crate) async fn docker_df(
  docker: &Docker,
  ctx: &Ctx,
) -> Vec<DockerUsage> {
  #[derive(serde::Deserialize)]
  #[serde(rename_all = "PascalCase")]
  struct Row {
    #[serde(rename = "Type")]
    kind: String,
    total_count: String,
    active: String,
    size: String,
    reclaimable: String,
  }
  let Ok(out) = docker
    .cmd()
    .args(["system", "df", "--format", "{{json .}}"])
    .timeout(QUICK)
    .run(ctx)
    .await
  else {
    return Vec::new();
  };
  out
    .stdout
    .lines()
    .filter_map(|l| serde_json::from_str::<Row>(l).ok())
    .map(|r| DockerUsage {
      kind: r.kind,
      total: r.total_count,
      active: r.active,
      size: r.size,
      reclaimable: r.reclaimable,
    })
    .collect()
}

fn parse_script(out: &str, info: &mut HostInfo) {
  let mut updates = None;
  for line in out.lines() {
    let (key, value) = line.split_once(' ').unwrap_or((line, ""));
    let bytes = || value.trim().parse().ok();
    match key {
      "os" if !value.is_empty() => info.os = Some(value.to_string()),
      "container_logs" => info.container_logs = bytes(),
      "journal" => info.journal = bytes(),
      "var_log" => info.var_log = bytes(),
      "reboot" => info.reboot_required = true,
      "ssh" => info.ssh_logins.extend(ssh_login(value)),
      "apt" => updates = Some(Vec::new()),
      "Inst" => {
        if let (Some(list), Some(u)) = (updates.as_mut(), inst(value))
        {
          list.push(u);
        }
      }
      _ => {}
    }
  }
  info.updates = updates;
  info.ssh_logins.reverse();
}

/// `2026-11-07T16:29:15+08:00 host sshd[1]: Accepted publickey for gx from 203.0.113.1 port 52761 ssh2: …`
fn ssh_login(s: &str) -> Option<SshLogin> {
  let (time, rest) = s.split_once(' ')?;
  let at = chrono::DateTime::parse_from_rfc3339(time)
    .or_else(|_| {
      chrono::DateTime::parse_from_str(time, "%Y-%m-%dT%H:%M:%S%.f%z")
    })
    .ok()?
    .to_utc();
  let rest = rest.split_once(": ")?.1.strip_prefix("Accepted ")?;
  let (method, rest) = rest.split_once(" for ")?;
  let (user, rest) = rest.rsplit_once(" from ")?;
  let from = rest.split_whitespace().next()?;
  Some(SshLogin {
    at,
    user: user.trim_start_matches("invalid user ").to_string(),
    from: from.to_string(),
    method: method.to_string(),
  })
}

/// `name [旧版本] (新版本 来源 [架构])`；新装的依赖没有旧版本。
fn inst(s: &str) -> Option<PackageUpdate> {
  let (name, rest) = s.split_once(' ')?;
  let (from, rest) = match rest.strip_prefix('[') {
    Some(r) => {
      let (v, rest) = r.split_once("] ")?;
      (v.to_string(), rest)
    }
    None => (String::new(), rest),
  };
  let inner = rest.strip_prefix('(')?;
  let (to, source) = inner.split_once(' ').unwrap_or((inner, ""));
  Some(PackageUpdate {
    name: name.to_string(),
    from,
    to: to.trim_end_matches(')').to_string(),
    security: source.to_ascii_lowercase().contains("security"),
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse() {
    let mut info = HostInfo::default();
    parse_script(
      "os Debian GNU/Linux 12 (bookworm)\n\
       container_logs 67194769\njournal \nvar_log 159206470\n\
       ssh 2026-11-07T16:29:15.123456+0800 s1 sshd[1]: Accepted publickey for gx from 203.0.113.1 port 52761 ssh2: ED25519 SHA256:x\n\
       ssh 2026-11-07T16:30:00+08:00 s1 sshd-session[2]: Accepted password for root from 203.0.113.2 port 22 ssh2\n\
       ssh garbage\napt\n\
       Inst docker-ce [5:29.4.2-2] (5:29.9.2-1 Docker CE:bookworm [amd64])\n\
       Inst libssl3 [3.0.15-1] (3.0.17-1 Debian-Security:12/stable-security [amd64])\n\
       Inst linux-image-6.1.0-50-amd64 (6.1.158-1 Debian:12/stable [amd64])\n",
      &mut info,
    );
    assert_eq!(
      info.os.as_deref(),
      Some("Debian GNU/Linux 12 (bookworm)")
    );
    assert_eq!(info.container_logs, Some(67194769));
    assert_eq!(info.journal, None);
    let u = info.updates.unwrap();
    assert_eq!(u.len(), 3);
    assert_eq!(u[0].from, "5:29.4.2-2");
    assert_eq!(u[0].to, "5:29.9.2-1");
    assert!(!u[0].security && u[1].security);
    assert_eq!(u[2].from, "");
    let l = &info.ssh_logins;
    assert_eq!(l.len(), 2);
    assert_eq!(
      (l[0].user.as_str(), l[0].method.as_str()),
      ("root", "password")
    );
    assert_eq!(l[1].from, "203.0.113.1");
    assert_eq!(
      l[1].at.to_rfc3339(),
      "2026-11-07T08:29:15.123456+00:00"
    );
  }
}

/// 卷名、容器 id 只认这些字符，拼进脚本前先过滤。
fn safe(s: &str) -> bool {
  !s.is_empty()
    && s.bytes().all(|c| {
      c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')
    })
}

/// 测各服务的占用。和 [info] 一样借 agent 镜像只读挂载宿主机根目录跑脚本，低优先级。
pub async fn disk_usage(
  docker: &Docker,
  services: &[String],
  ctx: &Ctx,
) -> Result<Vec<wharf_api_types::agent::ServiceDisk>, ApiError> {
  let root = docker
    .cmd()
    .args(["info", "--format", "{{.DockerRootDir}}"])
    .timeout(QUICK)
    .run(ctx)
    .await
    .ok()
    .filter(|o| o.success)
    .map(|o| o.stdout.trim().to_string())
    .unwrap_or_else(|| "/var/lib/docker".into());
  let mut script = String::from(
    r#"cd /host
set --
echo "data .wharf-migrate $(du -sx --block-size=1 /host/srv/.wharf-migrate 2>/dev/null | cut -f1)"
for dir in /host/srv/.wharf-restore /host/srv/*/.wharf-restore-before-*; do
  [ -d "$dir" ] && [ ! -L "$dir" ] && [ ! -L "${dir%/*}" ] && set -- "$@" "$dir"
done
bytes=0
if [ "$#" -gt 0 ]; then
  bytes=$(du -sx --block-size=1 -- "$@" 2>/dev/null | awk '{sum+=$1} END {print sum+0}')
fi
echo "data .wharf-restore $bytes"
"#,
  );
  let mut rw_lines = String::new();
  for svc in services.iter().filter(|s| safe(s)) {
    script.push_str(&format!(
      "echo \"data {svc} $(du -sx --block-size=1 /host/srv/{svc} 2>/dev/null | cut -f1)\"\n"
    ));
    let ids = docker
      .cmd()
      .args(["ps", "-aq", "--no-trunc", "--filter"])
      .arg(format!("label=com.docker.compose.project={svc}"))
      .timeout(QUICK)
      .run(ctx)
      .await?
      .check("docker ps")?;
    let svc_ids: Vec<&str> = ids
      .stdout
      .lines()
      .map(str::trim)
      .filter(|i| safe(i))
      .collect();
    if !svc_ids.is_empty()
      && let Ok(sz) = docker
        .cmd()
        .args(["inspect", "-s", "--format", "{{.SizeRw}}", "--"])
        .args(svc_ids.iter().copied())
        .timeout(Duration::from_secs(60))
        .run(ctx)
        .await
      && sz.success
    {
      let rw = parse_size_rw_sum(&sz.stdout);
      rw_lines.push_str(&format!("rw {svc} {rw}\n"));
    }
    for id in svc_ids {
      script.push_str(&format!(
        "echo \"logs {svc} $(find \"/host$ROOT/containers/{id}\" -name '*-json.log*' -printf '%s\\n' 2>/dev/null | awk '{{s+=$1}} END {{print s+0}}')\"\n"
      ));
      let vols = docker
        .cmd()
        .args([
          "inspect",
          "-f",
          "{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}} {{end}}{{end}}",
          id,
        ])
        .timeout(QUICK)
        .run(ctx)
        .await?
        .check("docker inspect")?;
      for v in vols.stdout.split_whitespace().filter(|v| safe(v)) {
        script.push_str(&format!(
          "echo \"vol {svc} {v} $(du -sx --block-size=1 \"/host$ROOT/volumes/{v}/_data\" 2>/dev/null | cut -f1)\"\n"
        ));
      }
    }
  }
  let image = crate::adopt::self_image(docker, ctx).await?;
  let helper = crate::helper::name("host-disk");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--network",
      "none",
      "--entrypoint",
      "nice",
      "--mount",
      "type=bind,src=/,dst=/host,readonly",
      "-e",
    ])
    .arg(format!("ROOT={root}"))
    .args([image.as_str(), "-n", "19", "sh", "-c", &script])
    .timeout(Duration::from_secs(1800));
  let out = crate::helper::run_and_cleanup(docker, &helper, cmd, ctx)
    .await?
    .check("测量磁盘占用")?;
  let mut combined = out.stdout;
  if !combined.ends_with('\n') {
    combined.push('\n');
  }
  combined.push_str(&rw_lines);
  Ok(parse_disk(&combined))
}

fn meminfo_opt(s: &str, key: &str) -> Option<u64> {
  s.lines()
    .find_map(|l| l.strip_prefix(key))
    .and_then(|v| v.split_whitespace().next())
    .and_then(|v| v.parse::<u64>().ok())
    .map(|kb| kb.saturating_mul(1024))
}

fn parse_size_rw_sum(out: &str) -> u64 {
  out
    .lines()
    .filter_map(|l| l.trim().parse::<u64>().ok())
    .fold(0u64, u64::saturating_add)
}

fn parse_disk(out: &str) -> Vec<wharf_api_types::agent::ServiceDisk> {
  let mut by: std::collections::BTreeMap<
    String,
    wharf_api_types::agent::ServiceDisk,
  > = Default::default();
  for line in out.lines() {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let num = |s: Option<&&str>| {
      s.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
    };
    let (kind, svc) = match (parts.first(), parts.get(1)) {
      (Some(k), Some(s)) => (*k, *s),
      _ => continue,
    };
    let e = by.entry(svc.to_string()).or_insert_with(|| {
      wharf_api_types::agent::ServiceDisk {
        service: svc.to_string(),
        ..Default::default()
      }
    });
    match kind {
      "data" => e.data = num(parts.get(2)),
      "logs" => e.logs += num(parts.get(2)),
      "vol" => {
        if let Some(v) = parts.get(2) {
          e.volumes.insert(v.to_string(), num(parts.get(3)));
        }
      }
      "rw" => {
        e.writable = e.writable.saturating_add(num(parts.get(2)))
      }
      _ => {}
    }
  }
  by.into_values().collect()
}

#[cfg(test)]
mod disk_tests {
  use super::*;

  #[test]
  fn parses_disk_lines() {
    let out = "data blog 100\nlogs blog 5\nlogs blog 7\nvol blog blog_db 42\ndata empty \n";
    let v = parse_disk(out);
    let blog = v.iter().find(|d| d.service == "blog").unwrap();
    assert_eq!((blog.data, blog.logs), (100, 12));
    assert_eq!(blog.volumes["blog_db"], 42);
    assert_eq!(
      v.iter().find(|d| d.service == "empty").unwrap().data,
      0
    );
  }
  #[test]
  fn parse_size_rw_and_disk_usage_includes_writable() {
    assert_eq!(
      parse_size_rw_sum("1048576\n<no value>\n2097152\n"),
      3_145_728
    );
    let out = "data app 10\nrw app 536870912\nrw app 1024\n";
    let v = parse_disk(out);
    let app = v.iter().find(|d| d.service == "app").unwrap();
    assert_eq!(app.data, 10);
    assert_eq!(app.writable, 536_871_936);
  }

  #[tokio::test]
  async fn host_scripts_use_du_sx_and_info_deduplicates_burst_calls()
  {
    assert!(!SCRIPT.contains("du -sb"));
    assert!(SCRIPT.contains("du -sx --block-size=1"));

    let (dir, docker) = crate::docker::fake_docker(
      r#"
case "$1" in
  system) echo '' ;;
  info) echo '/var/lib/docker' ;;
  create) echo 'cid-host-info' ;;
  start)
    echo run >> runs
    sleep 0.1
    echo 'os Debian 12'
    echo 'journal 1024'
    echo 'var_log 2048'
    ;;
  rm) exit 0 ;;
  *) exit 0 ;;
esac
"#,
    );
    let ctx = Ctx::detached();
    let (a, b) = tokio::join!(
      info_with(&docker, Some("fixture:1"), &ctx),
      info_with(&docker, Some("fixture:1"), &ctx),
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.os.as_deref(), Some("Debian 12"));
    assert_eq!(b.os.as_deref(), Some("Debian 12"));
    let c =
      info_with(&docker, Some("fixture:1"), &ctx).await.unwrap();
    assert_eq!(c.journal, Some(1024));
    assert_eq!(c.var_log, Some(2048));
    let runs =
      std::fs::read_to_string(dir.path().join("runs")).unwrap();
    assert_eq!(
      runs.lines().count(),
      1,
      "15 秒内并发与连续调用 host::info 只应启动一次辅助容器"
    );
  }
}
