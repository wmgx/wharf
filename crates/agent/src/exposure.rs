//! 本机监听与容器权限，只读采集。
use crate::{docker::Docker, exec::Ctx};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};
use wharf_api_types::{
  ApiError,
  agent::{ContainerRisk, ExposureReport, Listen},
};

pub async fn collect(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<ExposureReport, ApiError> {
  collect_with(docker, false, true, ctx).await
}

/// 采集本机全量监听端口（含回环与私网），不跑容器风险扫描。
pub async fn collect_ports(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<Vec<Listen>, ApiError> {
  Ok(collect_with(docker, true, false, ctx).await?.listens)
}

async fn collect_with(
  docker: &Docker,
  include_loopback: bool,
  collect_risks: bool,
  ctx: &Ctx,
) -> Result<ExposureReport, ApiError> {
  let ctx = Ctx {
    cancel: ctx.cancel.child_token(),
    progress: ctx.progress.clone(),
  };
  let cancel = ctx.cancel.clone();
  let timer = tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(30)).await;
    cancel.cancel();
  });
  let result =
    collect_inner(docker, include_loopback, collect_risks, &ctx)
      .await;
  timer.abort();
  result
}

async fn collect_inner(
  docker: &Docker,
  include_loopback: bool,
  collect_risks: bool,
  ctx: &Ctx,
) -> Result<ExposureReport, ApiError> {
  let image = crate::adopt::self_image(docker, ctx).await?;
  let helper = crate::helper::name("exposure");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--pid",
      "host",
      "--network",
      "host",
      "--cgroupns",
      "host",
      "--cap-add",
      "SYS_PTRACE",
      "--cap-add",
      "DAC_READ_SEARCH",
      "--security-opt",
      "apparmor=unconfined",
      "-v",
      "/:/host:ro",
      "--entrypoint",
      "sh",
      &image,
      "-c",
      r#"ss=$(chroot /host ss -H -tulnp) || exit $?
printf '%s\n@range\n' "$ss"
cat /host/proc/sys/net/ipv4/ip_local_port_range 2>/dev/null || true
printf '\n@cgroups\n'
for pid in $(printf '%s\n' "$ss" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
  printf '%s ' "$pid"
  tr '\n' ' ' < /host/proc/$pid/cgroup 2>/dev/null || true
  printf '\n'
done"#,
    ])
    .timeout(Duration::from_secs(30));
  let out = crate::helper::run_and_cleanup(docker, &helper, cmd, ctx)
    .await?
    .check("读取监听端口")?;
  let (ss, rest) = out
    .stdout
    .split_once("@range\n")
    .unwrap_or((&out.stdout, ""));
  let (range, cgroups) =
    rest.split_once("@cgroups\n").unwrap_or(("", ""));
  let range = ephemeral_range(range);
  let mut listens = parse_ss_inner(ss, include_loopback);
  let ss_count = listens.len();
  for (line, listen) in ss
    .lines()
    .filter(|line| !parse_ss_inner(line, include_loopback).is_empty())
    .zip(&mut listens[..ss_count])
  {
    listen.unit = host_unit(line, cgroups);
  }
  let mut explicit = vec![false; ss_count];
  let ids = docker
    .cmd()
    .args(["ps", "-q"])
    .run(ctx)
    .await?
    .check("列出容器")?;
  let ids: Vec<&str> = ids.stdout.split_whitespace().collect();
  let mut containers = vec![];
  if !ids.is_empty() {
    let out = docker.cmd().arg("inspect").args(ids).run(ctx).await?;
    let values: Vec<Value> =
      match serde_json::from_str::<Vec<Value>>(&out.stdout) {
        Ok(values) if out.success || !values.is_empty() => values,
        _ => return Err(ApiError::internal("读取容器权限失败")),
      };
    for v in values {
      let name = v["Name"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
      let project =
        v["Config"]["Labels"]["com.docker.compose.project"]
          .as_str()
          .map(str::to_string);
      for (line, listen) in ss
        .lines()
        .filter(|line| {
          !parse_ss_inner(line, include_loopback).is_empty()
        })
        .zip(&mut listens[..ss_count])
      {
        if host_container(line, cgroups, &v) {
          listen.container = Some(name.clone());
          listen.project = project.clone();
          listen.unit = None;
        }
      }
      if let Some(ports) = v["NetworkSettings"]["Ports"].as_object() {
        for (key, bindings) in ports {
          let Some((_, proto)) = key.split_once('/') else {
            continue;
          };
          for b in bindings.as_array().into_iter().flatten() {
            let Some(port) =
              b["HostPort"].as_str().and_then(|p| p.parse().ok())
            else {
              continue;
            };
            let addr =
              strip_scope(b["HostIp"].as_str().unwrap_or("0.0.0.0"));
            if !include_loopback && loopback(addr) {
              continue;
            }
            let mut matched = false;
            for (l, explicit) in listens.iter_mut().zip(&mut explicit)
            {
              if l.proto == proto
                && l.port == port
                && (l.addr == addr
                  || l.addr == "*"
                  || addr == "0.0.0.0" && l.addr == "::")
              {
                l.container = Some(name.clone());
                l.project = project.clone();
                l.unit = None;
                *explicit |= v["HostConfig"]["PortBindings"]
                  .get(key)
                  .is_some_and(|b| !b.is_null());
                matched = true;
              }
            }
            // 关闭 docker-proxy 时 ss 没有发布端口，仍以 Docker 的实际绑定补齐。
            if !matched {
              explicit.push(
                v["HostConfig"]["PortBindings"]
                  .get(key)
                  .is_some_and(|b| !b.is_null()),
              );
              listens.push(Listen {
                proto: proto.into(),
                addr: addr.into(),
                port,
                container: Some(name.clone()),
                project: project.clone(),
                ..Default::default()
              });
            }
          }
        }
      }
      if collect_risks {
        let risks = risks(&v);
        if !risks.is_empty() {
          containers.push(ContainerRisk {
            name,
            project,
            risks,
          });
        }
      }
    }
  }
  retain_listeners(&mut listens, explicit, range);
  Ok(ExposureReport {
    listens,
    containers,
  })
}

fn retain_listeners(
  listens: &mut Vec<Listen>,
  explicit: Vec<bool>,
  range: (u16, u16),
) {
  let mut explicit = explicit.into_iter();
  listens.retain(|l| {
    explicit.next().unwrap_or(false) || !client_socket(l, range)
  });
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

fn client_socket(l: &Listen, range: (u16, u16)) -> bool {
  l.proto == "udp" && (range.0..=range.1).contains(&l.port)
}

fn host_container(
  line: &str,
  cgroups: &str,
  container: &Value,
) -> bool {
  if container["HostConfig"]["NetworkMode"] != "host" {
    return false;
  }
  let Some(id) = container["Id"].as_str().filter(|id| !id.is_empty())
  else {
    return false;
  };
  line.split("pid=").skip(1).any(|part| {
    let pid = part
      .split(|c: char| !c.is_ascii_digit())
      .next()
      .unwrap_or("");
    cgroups.lines().any(|row| {
      row.split_once(' ').is_some_and(|(p, group)| {
        p == pid
          && group
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|value| value == id)
      })
    })
  })
}

fn strip_scope(addr: &str) -> &str {
  let addr = addr.trim_matches(['[', ']']);
  addr.split('%').next().unwrap_or(addr)
}

fn is_sensitive_host_path(source: &str) -> bool {
  let source = source.trim_end_matches('/');
  [
    "/etc", "/root", "/var/run", "/run", "/proc", "/sys", "/boot",
  ]
  .iter()
  .any(|prefix| {
    source == *prefix
      || source
        .strip_prefix(*prefix)
        .is_some_and(|tail| tail.starts_with('/'))
  })
}

fn loopback(addr: &str) -> bool {
  strip_scope(addr)
    .parse::<IpAddr>()
    .is_ok_and(|a| a.is_loopback())
}

fn host_unit(line: &str, cgroups: &str) -> Option<String> {
  line.split("pid=").skip(1).find_map(|part| {
    let pid = part
      .split(|c: char| !c.is_ascii_digit())
      .next()
      .unwrap_or("");
    cgroups.lines().find_map(|row| {
      let (p, group) = row.split_once(' ')?;
      if p != pid {
        return None;
      }
      group.split_whitespace().find_map(|g| {
        g.rsplit('/')
          .find(|seg| seg.ends_with(".service"))
          .map(str::to_string)
      })
    })
  })
}

#[cfg(test)]
fn parse_ss(text: &str) -> Vec<Listen> {
  parse_ss_inner(text, false)
}

fn parse_ss_inner(text: &str, include_loopback: bool) -> Vec<Listen> {
  text
    .lines()
    .filter_map(|line| {
      let cols: Vec<_> = line.split_whitespace().collect();
      let proto = *cols.first()?;
      if !matches!(proto, "tcp" | "udp") {
        return None;
      }
      let (addr, port) = cols.get(4)?.rsplit_once(':')?;
      let addr = strip_scope(addr);
      if !include_loopback && loopback(addr) {
        return None;
      }
      Some(Listen {
        proto: proto.into(),
        addr: addr.into(),
        port: port.parse().ok()?,
        process: line
          .split("users:((\"")
          .nth(1)
          .and_then(|s| s.split('"').next())
          .unwrap_or("")
          .into(),
        ..Default::default()
      })
    })
    .collect()
}

fn risks(v: &Value) -> Vec<String> {
  let h = &v["HostConfig"];
  let sources: Vec<_> = v["Mounts"]
    .as_array()
    .into_iter()
    .flatten()
    .filter_map(|m| m["Source"].as_str())
    .collect();
  [
    ("privileged", h["Privileged"] == true),
    (
      "docker_sock",
      sources.iter().any(|s| s.ends_with("docker.sock")),
    ),
    (
      "host_root",
      sources.iter().any(|s| {
        s.starts_with('/') && s.trim_end_matches('/').is_empty()
      }),
    ),
    (
      "host_sensitive",
      sources.iter().any(|s| is_sensitive_host_path(s)),
    ),
    ("host_network", h["NetworkMode"] == "host"),
    ("host_pid", h["PidMode"] == "host"),
    (
      "cap_admin",
      h["CapAdd"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|c| {
          matches!(
            c.to_ascii_uppercase().trim_start_matches("CAP_"),
            "SYS_ADMIN" | "NET_ADMIN" | "ALL"
          )
        }),
    ),
  ]
  .into_iter()
  .filter(|(_, yes)| *yes)
  .map(|(code, _)| code.into())
  .collect()
}

#[cfg(test)]
mod tests {
  use super::*;
  #[test]
  fn host_network_process_uses_cgroup_container() {
    let v = serde_json::json!({"Id":"abc123", "HostConfig":{"NetworkMode":"host"}});
    let line = "users:((\"java\",pid=42,fd=3))";
    assert!(host_container(
      line,
      "42 0::/system.slice/docker-abc123.scope",
      &v
    ));
    assert!(!host_container(line, "42 0::/", &v));
  }
  #[test]
  fn udp_ephemeral_only() {
    let range = ephemeral_range("40000 50000");
    let l = Listen {
      proto: "udp".into(),
      port: 45000,
      ..Default::default()
    };
    assert!(client_socket(&l, range));
    assert!(!client_socket(
      &Listen {
        proto: "tcp".into(),
        ..l
      },
      range
    ));
    assert_eq!(ephemeral_range(""), (32768, 60999));
  }
  #[test]
  fn parses_tcp_udp_and_ipv6() {
    let rows = parse_ss(
      "tcp LISTEN 0 128 [::]:443 [::]:* users:((\"caddy\",pid=12,fd=3))\nudp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\ntcp LISTEN 0 128 127.0.0.2:80 *:*\ntcp LISTEN 0 128 [::1]:80 *:*",
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(
      (&*rows[0].addr, &*rows[0].process, rows[0].port),
      ("::", "caddy", 443)
    );
    assert_eq!(rows[1].proto, "udp");
  }
  #[test]
  fn inspect_permissions() {
    let v = serde_json::json!({"HostConfig":{"Privileged":true,"NetworkMode":"host","PidMode":"host","CapAdd":["cap_net_admin"]},"Mounts":[{"Source":"/var/run/docker.sock"},{"Source":"/"},{"Source":"/etc"},{"Source":"/root/sub"}]});
    assert_eq!(
      risks(&v),
      [
        "privileged",
        "docker_sock",
        "host_root",
        "host_sensitive",
        "host_network",
        "host_pid",
        "cap_admin"
      ]
    );
    assert!(
      risks(&serde_json::json!({"Mounts":[{"Source":"/srv/app"}]}))
        .is_empty()
    );
  }
}

#[test]
fn sensitive_prefix_scope_strip_and_explicit_udp_kept() {
  assert!(
    ["/etc/shadow", "/root/.ssh", "/etc/"]
      .into_iter()
      .all(is_sensitive_host_path)
  );
  assert!(!is_sensitive_host_path("/etc-other"));
  assert!(
    parse_ss("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*").is_empty()
  );
  let mut listens = vec![
    Listen {
      proto: "udp".into(),
      port: 51820,
      ..Default::default()
    };
    2
  ];
  retain_listeners(&mut listens, vec![true, false], (32768, 60999));
  assert_eq!(listens.len(), 1);
}

#[test]
fn parse_ss_include_loopback_and_host_unit_extraction() {
  let raw = "tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=77,fd=3))\ntcp LISTEN 0 128 [::1]:8080 [::]:* users:((\"demo\",pid=88,fd=4))";
  assert!(parse_ss_inner(raw, false).is_empty());
  let all = parse_ss_inner(raw, true);
  assert_eq!(all.len(), 2);
  assert_eq!(all[0].addr, "127.0.0.1");
  assert_eq!(all[1].addr, "::1");
  let cgroups = "77 0::/system.slice/postgresql.service\n88 0::/system.slice/demo.service\n";
  assert_eq!(
    host_unit(raw.lines().next().unwrap(), cgroups).as_deref(),
    Some("postgresql.service")
  );
}
