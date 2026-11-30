//! 服务容器进程快照（8.61）：只读执行 `docker top`，脱敏命令行并按内存/CPU 排序。

use std::{path::Path, time::Duration};

use wharf_api_types::{
  ApiError,
  agent::{ContainerProcRow, ServiceTopResult},
};

use crate::{docker::Docker, exec::Ctx};

const QUICK: Duration = Duration::from_secs(3);
const MAX_CONTAINERS: usize = 8;
const MAX_CMD_CHARS: usize = 120;

pub async fn collect(
  docker: &Docker,
  project: &str,
  limit: u32,
  ctx: &Ctx,
) -> Result<ServiceTopResult, ApiError> {
  let limit = if limit == 0 {
    8
  } else {
    limit.min(20) as usize
  };
  let out = docker
    .cmd()
    .args([
      "ps",
      "--no-trunc",
      "--filter",
      &format!("label=com.docker.compose.project={project}"),
      "--filter",
      "status=running",
      "--format",
      "{{.ID}}\t{{.Names}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.project.working_dir\"}}",
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("docker ps")?;

  let expected_dir = docker.project_dir(project);
  let mut containers = Vec::new();
  for line in out.stdout.lines() {
    let mut cols = line.split('\t');
    let Some(id) =
      cols.next().map(str::trim).filter(|s| !s.is_empty())
    else {
      continue;
    };
    let name = cols.next().unwrap_or_default().trim();
    let svc = cols.next().unwrap_or_default().trim();
    let workdir = cols.next().unwrap_or_default().trim();
    if !workdir.is_empty() && Path::new(workdir) != expected_dir {
      continue;
    }
    let label = if !svc.is_empty() {
      svc.to_string()
    } else if !name.is_empty() {
      name.to_string()
    } else {
      id.chars().take(12).collect()
    };
    containers.push((id.to_string(), label));
    if containers.len() >= MAX_CONTAINERS {
      break;
    }
  }

  let mut rows = Vec::new();
  for (id, label) in containers {
    let Ok(top) = docker
      .cmd()
      .args(["top", &id, "-eo", "pid,pcpu,pmem,rss,user,args"])
      .timeout(QUICK)
      .run(ctx)
      .await
    else {
      continue;
    };
    if top.success {
      rows.extend(parse_docker_top(&label, &top.stdout));
    }
  }
  sort_and_limit(&mut rows, limit);
  Ok(ServiceTopResult {
    service: project.to_string(),
    rows,
  })
}

pub(crate) fn parse_docker_top(
  container: &str,
  stdout: &str,
) -> Vec<ContainerProcRow> {
  let mut rows = Vec::new();
  for (idx, raw_line) in stdout.lines().enumerate() {
    let line = raw_line.trim();
    if line.is_empty()
      || (idx == 0 && line.to_ascii_uppercase().starts_with("PID"))
    {
      continue;
    }
    let Some((pid, rest)) = split_word(line) else {
      continue;
    };
    let Some((cpu_s, rest)) = split_word(rest) else {
      continue;
    };
    let Some((mem_s, rest)) = split_word(rest) else {
      continue;
    };
    let Some((rss_s, rest)) = split_word(rest) else {
      continue;
    };
    let Some((user, args)) = split_word(rest) else {
      continue;
    };
    let cpu_pct = cpu_s.parse::<f32>().unwrap_or(0.0);
    let mem_pct = mem_s.parse::<f32>().unwrap_or(0.0);
    let rss_kb = rss_s.parse::<u64>().unwrap_or(0);
    let command = redact_and_truncate(args.trim(), MAX_CMD_CHARS);
    rows.push(ContainerProcRow {
      container: container.to_string(),
      pid: pid.to_string(),
      user: user.to_string(),
      cpu_pct: if cpu_pct.is_finite() { cpu_pct } else { 0.0 },
      mem_pct: if mem_pct.is_finite() { mem_pct } else { 0.0 },
      rss_kb,
      command,
    });
  }
  rows
}

fn sort_and_limit(rows: &mut Vec<ContainerProcRow>, limit: usize) {
  rows.sort_by(|a, b| {
    b.rss_kb
      .cmp(&a.rss_kb)
      .then_with(|| b.cpu_pct.total_cmp(&a.cpu_pct))
      .then_with(|| a.pid.cmp(&b.pid))
  });
  rows.truncate(limit);
}

fn split_word(s: &str) -> Option<(&str, &str)> {
  let trimmed = s.trim_start();
  if trimmed.is_empty() {
    return None;
  }
  match trimmed.find(char::is_whitespace) {
    Some(pos) => Some((&trimmed[..pos], trimmed[pos..].trim_start())),
    None => Some((trimmed, "")),
  }
}

pub(crate) fn redact_and_truncate(
  raw: &str,
  max_chars: usize,
) -> String {
  let mut out = Vec::new();
  let mut mask_next = false;
  for tok in raw.split_whitespace() {
    if mask_next {
      out.push("***".to_string());
      mask_next = false;
      continue;
    }
    let lower = tok.to_ascii_lowercase();
    if matches!(
      lower.as_str(),
      "--password"
        | "--passwd"
        | "--pass"
        | "--token"
        | "--secret"
        | "--api-key"
        | "--apikey"
        | "--auth"
        | "--auth-token"
        | "--bearer"
        | "bearer"
        | "basic"
    ) {
      out.push(tok.to_string());
      mask_next = true;
      continue;
    }
    if let Some(redacted) = redact_url_userinfo(tok) {
      out.push(redacted);
      continue;
    }
    if let Some((k, v)) = tok.split_once('=')
      && !k.contains("://")
    {
      let key_clean = k.trim_start_matches('-').to_ascii_lowercase();
      if is_sensitive_key(&key_clean) {
        out.push(format!("{k}=***"));
        continue;
      }
      if let Some(redacted_v) = redact_url_userinfo(v) {
        out.push(format!("{k}={redacted_v}"));
        continue;
      }
      if wharf_api_types::secret_detect::detect_secret_value(v)
        .is_some()
      {
        out.push(format!("{k}=***"));
        continue;
      }
    }
    if wharf_api_types::secret_detect::detect_secret_value(tok)
      .is_some()
    {
      out.push("***".to_string());
      continue;
    }
    out.push(tok.to_string());
  }
  let clean: String = out
    .join(" ")
    .chars()
    .map(|c| if c.is_control() { ' ' } else { c })
    .collect();
  truncate_chars(&clean, max_chars)
}

fn is_sensitive_key(key: &str) -> bool {
  [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "auth",
    "cookie",
    "credential",
    "private_key",
    "access_key",
  ]
  .iter()
  .any(|k| key.contains(k))
}

fn redact_url_userinfo(tok: &str) -> Option<String> {
  let (scheme, rest) = tok.split_once("://")?;
  if !scheme.chars().all(|c| {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')
  }) {
    return None;
  }
  let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
  let authority = &rest[..host_end];
  let mut changed = false;
  let clean_auth = if let Some((_, host)) = authority.rsplit_once('@')
  {
    changed = true;
    format!("***@{host}")
  } else {
    authority.to_string()
  };
  let suffix = &rest[host_end..];
  let clean_suffix = if let Some((path, q)) = suffix.split_once('?') {
    let (query, frag) = match q.split_once('#') {
      Some((qs, f)) => (qs, Some(f)),
      None => (q, None),
    };
    let mut q_out = Vec::new();
    for pair in query.split('&') {
      if let Some((qk, qv)) = pair.split_once('=')
        && (is_sensitive_key(&qk.to_ascii_lowercase())
          || wharf_api_types::secret_detect::detect_secret_value(qv)
            .is_some())
      {
        changed = true;
        q_out.push(format!("{qk}=***"));
      } else {
        q_out.push(pair.to_string());
      }
    }
    let mut s = format!("{path}?{}", q_out.join("&"));
    if let Some(f) = frag {
      s.push('#');
      s.push_str(f);
    }
    s
  } else {
    suffix.to_string()
  };
  changed.then(|| format!("{scheme}://{clean_auth}{clean_suffix}"))
}

pub(crate) fn truncate_chars(s: &str, max_chars: usize) -> String {
  let mut chars = s.chars();
  let prefix: String = chars.by_ref().take(max_chars).collect();
  if chars.next().is_some() {
    format!("{prefix}…")
  } else {
    prefix
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_docker_top_redacts_secrets_and_sorts_by_rss() {
    let raw = "\
PID   %CPU %MEM   RSS USER     COMMAND
101   12.5  3.0  8192 app      python worker.py --token supersecret --api-key=abcd1234 --dsn=postgres://u:pw@db/a?api_key=k9
102   85.0 42.0 262144 root    node server.js postgres://admin:p4ssw0rd@db:5432/app?token=abc&sslmode=disable
103    1.0  0.5  4096 app      curl -H Authorization: Bearer my-secret-jwt https://example.test
";
    let mut rows = parse_docker_top("web", raw);
    sort_and_limit(&mut rows, 2);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].pid, "102");
    assert_eq!(rows[0].rss_kb, 262144);
    assert!(rows[0].command.contains(
      "postgres://***@db:5432/app?token=***&sslmode=disable"
    ));
    assert!(!rows[0].command.contains("p4ssw0rd"));
    assert!(!rows[0].command.contains("token=abc"));

    assert_eq!(rows[1].pid, "101");
    assert!(rows[1].command.contains("--token ***"));
    assert!(rows[1].command.contains("--api-key=***"));
    assert!(
      rows[1]
        .command
        .contains("--dsn=postgres://***@db/a?api_key=***")
    );
    assert!(!rows[1].command.contains("supersecret"));
    assert!(!rows[1].command.contains("abcd1234"));
    assert!(!rows[1].command.contains(":pw@"));
    assert!(!rows[1].command.contains("k9"));
  }
}
