//! 磁盘“幽灵占用”扫描（8.64）：用非特权只读辅助容器扫 `/proc/*/fd` 里指向 `(deleted)` 的大文件。

use std::{collections::HashMap, time::Duration};

use wharf_api_types::{ApiError, agent::DeletedFileEntry};

use crate::{docker::Docker, exec::Ctx};

const DEFAULT_MIN_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 50;
const SCAN_TIMEOUT: Duration = Duration::from_secs(25);
const PS_TIMEOUT: Duration = Duration::from_secs(5);

const SCAN_SCRIPT: &str = r#"TAB=$(printf '\t')
find /proc/[0-9]*/fd -maxdepth 1 -type l -printf '%p\t%l\n' 2>/dev/null | while IFS="$TAB" read -r fd target; do
  case "$target" in
    /*" (deleted)")
      case "$target" in
        /memfd:*|/SYSV*|/dev/shm/*|/dev/zero*|/dev/null*|/proc/*|/sys/*) continue ;;
      esac
      info=$(stat -L -c '%b %B %d %i' "$fd" 2>/dev/null) || continue
      set -- $info
      blocks=${1:-0}
      blk=${2:-512}
      dev=${3:-0}
      ino=${4:-0}
      size=$((blocks * blk))
      if [ "$size" -ge "$MIN_BYTES" ] 2>/dev/null; then
        p=${fd%/fd/*}
        pid=${p#/proc/}
        comm=""
        { IFS= read -r comm < "$p/comm"; } 2>/dev/null || true
        cg=$({ tr '\n' ' ' < "$p/cgroup"; } 2>/dev/null || true)
        clean=${target% (deleted)}
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$size" "$dev" "$ino" "$comm" "$cg" "$clean"
      fi
      ;;
  esac
done"#;

pub async fn collect(
  docker: &Docker,
  min_bytes: u64,
  limit: u32,
  ctx: &Ctx,
) -> Result<Vec<DeletedFileEntry>, ApiError> {
  let min_bytes = if min_bytes == 0 {
    DEFAULT_MIN_BYTES
  } else {
    min_bytes
  };
  let limit = if limit == 0 {
    DEFAULT_LIMIT
  } else {
    (limit as usize).min(MAX_LIMIT)
  };
  let image = crate::adopt::self_image(docker, ctx).await?;
  let helper = crate::helper::name("ghost-files");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--pid",
      "host",
      "--network",
      "none",
      "--cgroupns",
      "host",
      "--cap-add",
      "SYS_PTRACE",
      "--cap-add",
      "DAC_READ_SEARCH",
      "--security-opt",
      "apparmor=unconfined",
      "-e",
    ])
    .arg(format!("MIN_BYTES={min_bytes}"))
    .args(["--entrypoint", "sh", &image, "-c", SCAN_SCRIPT])
    .timeout(SCAN_TIMEOUT);
  let out = crate::helper::run_and_cleanup(docker, &helper, cmd, ctx)
    .await?
    .check("扫描未释放的已删除文件")?;
  let containers = container_map(docker, ctx).await;
  Ok(parse_ghost_files(
    &out.stdout,
    &containers,
    min_bytes,
    limit,
  ))
}

async fn container_map(
  docker: &Docker,
  ctx: &Ctx,
) -> HashMap<String, (Option<String>, String)> {
  let Ok(out) = docker
    .cmd()
    .args([
      "ps",
      "-a",
      "--no-trunc",
      "--format",
      "{{.ID}}\t{{.Label \"com.docker.compose.project\"}}\t{{.Names}}",
    ])
    .timeout(PS_TIMEOUT)
    .run(ctx)
    .await
  else {
    return HashMap::new();
  };
  if !out.success {
    return HashMap::new();
  }
  let mut map = HashMap::new();
  for line in out.stdout.lines() {
    let mut cols = line.split('\t');
    let Some(id) =
      cols.next().map(str::trim).filter(|s| s.len() >= 12)
    else {
      continue;
    };
    let svc = cols
      .next()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(str::to_string);
    let name = cols.next().unwrap_or_default().trim().to_string();
    map.insert(id.to_ascii_lowercase(), (svc, name));
  }
  map
}

pub(crate) fn parse_ghost_files(
  stdout: &str,
  containers: &HashMap<String, (Option<String>, String)>,
  min_bytes: u64,
  limit: usize,
) -> Vec<DeletedFileEntry> {
  let mut seen: HashMap<(u64, u64), usize> = HashMap::new();
  let mut rows: Vec<DeletedFileEntry> = Vec::new();
  for line in stdout.lines() {
    let mut cols = line.splitn(7, '\t');
    let Some(pid) =
      cols.next().and_then(|s| s.trim().parse::<u32>().ok())
    else {
      continue;
    };
    let Some(bytes) =
      cols.next().and_then(|s| s.trim().parse::<u64>().ok())
    else {
      continue;
    };
    if bytes < min_bytes {
      continue;
    }
    let dev = cols
      .next()
      .and_then(|s| s.trim().parse::<u64>().ok())
      .unwrap_or(0);
    let ino = cols
      .next()
      .and_then(|s| s.trim().parse::<u64>().ok())
      .unwrap_or(0);
    let process =
      sanitize(cols.next().unwrap_or_default().trim(), 64);
    let cg = cols.next().unwrap_or_default();
    let path = sanitize(cols.next().unwrap_or_default().trim(), 200);
    if path.is_empty() {
      continue;
    }
    let container_id = extract_container_id(cg);
    let (service, container_name) = container_id
      .as_deref()
      .and_then(|id| containers.get(id))
      .map(|(svc, name)| {
        (svc.clone(), (!name.is_empty()).then(|| name.clone()))
      })
      .unwrap_or((None, None));
    let entry = DeletedFileEntry {
      pid,
      process,
      path,
      bytes,
      container_id: container_id
        .map(|id| id.chars().take(12).collect()),
      service,
      container_name,
    };
    if dev != 0 && ino != 0 {
      if let Some(&idx) = seen.get(&(dev, ino)) {
        let prev = &rows[idx];
        let better = (entry.service.is_some()
          && prev.service.is_none())
          || (entry.service.is_some() == prev.service.is_some()
            && entry.container_id.is_some()
            && prev.container_id.is_none())
          || (entry.service.is_some() == prev.service.is_some()
            && entry.container_id.is_some()
              == prev.container_id.is_some()
            && entry.pid < prev.pid);
        if better {
          rows[idx] = entry;
        }
        continue;
      }
      seen.insert((dev, ino), rows.len());
    }
    rows.push(entry);
  }
  rows.sort_by(|a, b| {
    b.bytes
      .cmp(&a.bytes)
      .then_with(|| a.pid.cmp(&b.pid))
      .then_with(|| a.path.cmp(&b.path))
  });
  rows.truncate(limit);
  rows
}

fn extract_container_id(cgroup: &str) -> Option<String> {
  for seg in cgroup.split(|c: char| !c.is_ascii_hexdigit()) {
    if seg.len() == 64 {
      return Some(seg.to_ascii_lowercase());
    }
  }
  None
}

fn sanitize(raw: &str, max_chars: usize) -> String {
  let clean: String = raw
    .chars()
    .map(|c| if c.is_control() { ' ' } else { c })
    .collect();
  crate::top_snapshot::truncate_chars(&clean, max_chars)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_ghost_files_dedups_inodes_and_maps_containers() {
    let cid = "a".repeat(64);
    let containers = HashMap::from([(
      cid.clone(),
      (Some("blog".into()), "blog-web-1".into()),
    )]);
    let raw = format!(
      "124\t524288000\t2049\t9911\tnginx\t0::/system.slice/docker-{cid}.scope\t/var/log/nginx/access.log\n\
       123\t524288000\t2049\t9911\tnginx\t0::/system.slice/docker-{cid}.scope\t/var/log/nginx/access.log\n\
       456\t104857600\t2049\t9922\tjournald\t0::/system.slice/systemd-journald.service\t/var/log/journal/old.journal\n\
       789\t1024\t2049\t9933\ttiny\t0::/\t/tmp/small\n"
    );
    let rows =
      parse_ghost_files(&raw, &containers, 10 * 1024 * 1024, 10);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].pid, 123);
    assert_eq!(rows[0].service.as_deref(), Some("blog"));
    assert_eq!(rows[0].container_name.as_deref(), Some("blog-web-1"));
    assert_eq!(rows[0].bytes, 524_288_000);
    assert_eq!(rows[0].container_id.as_deref(), Some("aaaaaaaaaaaa"));
    assert_eq!(rows[1].service, None);
    assert_eq!(rows[1].process, "journald");
  }
}
