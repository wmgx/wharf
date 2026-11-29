//! 拉镜像代理（服务器设置 `pull_proxy`）：写进宿主机 dockerd 的 `/etc/docker/daemon.json`。
//!
//! agent 拉镜像用的是 `docker pull`，真正下载的是 dockerd，所以代理只能配在 dockerd 上。
//! 镜像源和内网地址写进 `no-proxy`，只有海外仓库（ghcr 等）走代理。
//! 同时开启 `live-restore`（可以热加载），之后重启 dockerd 时容器不停。
//! 写入前用 `dockerd --validate` 检查，配置有错时不动原文件。

use std::time::Duration;

use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, HostExecJob, HostExecOutcome},
  spec::ServerSettings,
};

use crate::{hub::ProgressFn, state::AppState};

const EXEC_SECS: u64 = 60;
/// 重启 dockerd 后等它带着新配置回来的时间。
const READY_SECS: u64 = 120;

/// 总是直连的地址：本机、内网、Tailscale。
const ALWAYS_DIRECT: &str = "localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fd7a:115c:a1e0::/48";

pub(crate) fn internal_bypass() -> &'static str {
  ALWAYS_DIRECT
}

/// 想要的 dockerd 代理配置：`(代理, no-proxy)`。没设代理时为 `None`。
pub fn wanted(s: &ServerSettings) -> Option<(String, String)> {
  // 经出口时指向本机的分流代理，改规则不用再动 dockerd。
  let local = crate::egress::local_url();
  let proxy = match crate::egress::via(s) {
    Some(_) => local.as_str(),
    None => s.pull_proxy.as_deref()?.trim(),
  };
  if proxy.is_empty() {
    return None;
  }
  let mut direct: Vec<String> =
    ALWAYS_DIRECT.split(',').map(str::to_string).collect();
  for host in s.registry_mirrors.values().flatten() {
    let host = host.split('/').next().unwrap_or(host).to_string();
    if !direct.contains(&host) {
      direct.push(host);
    }
  }
  Some((proxy.to_string(), direct.join(",")))
}

fn quote(s: &str) -> String {
  format!("'{}'", s.replace('\'', r"'\''"))
}

const WRITE: &str = r#"
command -v python3 >/dev/null 2>&1 || { echo "这台机器没有 python3，改不了 daemon.json"; exit 3; }
command -v systemd-run >/dev/null 2>&1 || { echo "这台机器没有 systemd-run"; exit 3; }
result=$(python3 - "$P" "$N" <<'PY'
import json, os, stat, subprocess, sys
proxy, no_proxy = sys.argv[1], sys.argv[2]
path = os.environ.get('WHARF_DAEMON_JSON', '/etc/docker/daemon.json')
try:
    with open(path) as f:
        conf = json.load(f)
except FileNotFoundError:
    conf = {}
before = json.dumps(conf, sort_keys=True)
conf['live-restore'] = True
if proxy:
    conf['proxies'] = {'http-proxy': proxy, 'https-proxy': proxy, 'no-proxy': no_proxy}
else:
    conf.pop('proxies', None)
if json.dumps(conf, sort_keys=True) == before:
    if proxy and os.path.exists(path) and (stat.S_IMODE(os.stat(path).st_mode) & 0o077):
        os.chmod(path, 0o600)
    print('unchanged')
    sys.exit(0)
os.makedirs(os.path.dirname(path) or '/etc/docker', exist_ok=True)
tmp = path + '.wharf-new'
try:
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(conf, f, indent=2)
        f.write('\n')
    os.chmod(tmp, 0o600)
    check = subprocess.run(['dockerd', '--validate', '--config-file', tmp], capture_output=True, text=True)
    if check.returncode != 0:
        os.remove(tmp)
        print('invalid ' + (check.stderr or check.stdout).strip())
        sys.exit(0)
    os.replace(tmp, path)
except Exception:
    try:
        os.remove(tmp)
    except OSError:
        pass
    raise
print('changed')
PY
) || exit 4
echo "$result"
case "$result" in invalid*) exit 5 ;; esac
"#;

const CHECK: &str = r#"docker info -f '{{.HTTPSProxy}}|{{.LiveRestoreEnabled}}' 2>/dev/null"#;

const RESTART: &str = r#"
live_restore() { docker info -f '{{.LiveRestoreEnabled}}' 2>/dev/null; }
if [ "$(live_restore)" != true ]; then
  systemctl kill --kill-who=main --signal=HUP docker || exit 6
  for attempt in 1 2 3 4 5; do
    [ "$(live_restore)" = true ] && break
    sleep 1
  done
  [ "$(live_restore)" = true ] || { echo "dockerd 未启用 live-restore，已取消重启"; exit 6; }
fi
systemctl reset-failed wharf-docker-restart >/dev/null 2>&1
systemd-run --unit=wharf-docker-restart --on-active=3 systemctl restart docker >/dev/null
"#;

async fn exec(
  state: &AppState,
  server: &str,
  command: String,
  cancel: &CancellationToken,
) -> Result<(i32, String), ApiError> {
  let outcome: HostExecOutcome = state
    .hub
    .call(
      server,
      AgentOp::HostExec(HostExecJob {
        workload_no_proxy: None,
        stream: false,
        command,
        timeout_secs: EXEC_SECS,
        cwd: "/".into(),
      }),
      Duration::from_secs(EXEC_SECS + 30),
      None,
      cancel,
    )
    .await?;
  match outcome {
    HostExecOutcome::Finished(r) => {
      Ok((r.exit_code, format!("{}{}", r.stdout, r.stderr)))
    }
    HostExecOutcome::Failed(f) => Err(f.error),
  }
}

fn normalize_proxy(raw: &str) -> (bool, String) {
  let raw = raw.trim();
  let Some((scheme, rest)) = raw.split_once("://") else {
    return (false, raw.to_string());
  };
  let (authority, suffix) = match rest.find(['/', '?', '#']) {
    Some(i) => (&rest[..i], &rest[i..]),
    None => (rest, ""),
  };
  match authority.rsplit_once('@') {
    Some((_, host)) => (
      true,
      format!("{}://{host}{suffix}", scheme.to_ascii_lowercase()),
    ),
    None => (
      false,
      format!(
        "{}://{authority}{suffix}",
        scheme.to_ascii_lowercase()
      ),
    ),
  }
}

/// 比对 `docker info` 返回的 `HTTPSProxy|LiveRestoreEnabled` 与期望代理，
/// 兼容 dockerd 自动将代理凭证脱敏为 `xxxxx:xxxxx@` 的输出。
fn proxy_matches(actual_line: &str, wanted_proxy: &str) -> bool {
  let Some((actual_proxy, live_restore)) = actual_line
    .lines()
    .find_map(|line| line.trim().rsplit_once('|'))
  else {
    return false;
  };
  if live_restore.trim() != "true" {
    return false;
  }
  let wanted = wanted_proxy.trim();
  let actual = actual_proxy.trim();
  if wanted.is_empty() {
    return actual.is_empty();
  }
  normalize_proxy(actual) == normalize_proxy(wanted)
}

async fn sleep_or_cancel(
  wait: Duration,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  tokio::select! {
    () = cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "已取消")),
    () = tokio::time::sleep(wait) => Ok(()),
  }
}

/// 计划里的一步：按服务器设置改 dockerd 的代理，有变化时重启 dockerd 并确认生效。
pub async fn apply(
  state: &AppState,
  server: &str,
  settings: &ServerSettings,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let (proxy, no_proxy) = wanted(settings).unwrap_or_default();
  let script = format!(
    "unset WHARF_DAEMON_JSON\nP={}\nN={}\n{WRITE}",
    quote(&proxy),
    quote(&no_proxy)
  );
  let (code, out) = exec(state, server, script, cancel).await?;
  let out = out.trim();
  if code != 0 {
    let safe_out = if proxy.is_empty() {
      crate::log_redact::redact_text(out)
    } else {
      crate::log_redact::redact_text(&wharf_api_types::mask_values(
        out,
        std::slice::from_ref(&proxy),
      ))
    };
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("改 {server} 的 dockerd 配置失败：{safe_out}"),
      )
      .with_hint("daemon.json 没有改动；排查后可运行 wharf plan --apply 或 wharf run retry <run_id> 重试"),
    );
  }
  if out.ends_with("unchanged") {
    let (code, active) =
      exec(state, server, CHECK.to_string(), cancel).await?;
    if code == 0 && proxy_matches(&active, &proxy) {
      progress("dockerd 配置已经是这样，不用改".into());
      return Ok(());
    }
  }
  let (code, out) =
    exec(state, server, RESTART.into(), cancel).await?;
  if code != 0 {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("安排重启 {server} 的 dockerd 失败：{out}"),
    ));
  }
  progress("重启 dockerd 应用 daemon.json（容器不停）".into());
  let deadline =
    tokio::time::Instant::now() + Duration::from_secs(READY_SECS);
  sleep_or_cancel(Duration::from_secs(8), cancel).await?;
  loop {
    if let Ok((0, out)) =
      exec(state, server, CHECK.to_string(), cancel).await
      && proxy_matches(&out, &proxy)
    {
      progress(if proxy.is_empty() {
        "dockerd 已去掉拉镜像代理".into()
      } else {
        format!(
          "dockerd 已经通过 {} 拉海外镜像",
          wharf_api_types::agent::mask_url(&proxy)
        )
      });
      return Ok(());
    }
    if cancel.is_cancelled() {
      return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
    }
    if tokio::time::Instant::now() >= deadline {
      return Err(
        ApiError::new(
          ErrorCode::Timeout,
          format!("{server} 的 dockerd 重启后 {READY_SECS} 秒内没有带上新配置"),
        )
        .with_hint("到机器上看 systemctl status docker 和 /etc/docker/daemon.json"),
      );
    }
    sleep_or_cancel(Duration::from_secs(5), cancel).await?;
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::os::unix::fs::PermissionsExt;

  #[test]
  fn restart_reloads_live_restore_and_resets_failed_unit() {
    let fake = r#"
loaded=false
reset=false
docker() { echo "$loaded"; }
systemctl() {
  case "$*" in
    'kill --kill-who=main --signal=HUP docker') loaded=true ;;
    'reset-failed wharf-docker-restart') reset=true ;;
    *) exit 8 ;;
  esac
}
systemd-run() { [ "$loaded:$reset" = true:true ]; }
"#;
    let outcome = std::process::Command::new("bash")
      .args(["-c", &format!("{fake}\n{RESTART}")])
      .output()
      .unwrap();
    assert!(outcome.status.success(), "{outcome:?}");
  }

  #[test]
  fn mirrors_go_direct() {
    let mut s = ServerSettings::default();
    assert_eq!(wanted(&s), None);
    s.pull_proxy = Some("http://100.64.0.9:8118".into());
    s.registry_mirrors
      .insert("ghcr.io".into(), vec!["ghcr.nju.edu.cn".into()]);
    let (p, n) = wanted(&s).unwrap();
    assert_eq!(p, "http://100.64.0.9:8118");
    assert!(n.starts_with("localhost,"));
    assert!(n.ends_with(",ghcr.nju.edu.cn"));
    assert_eq!(quote("a'b"), r"'a'\''b'");
  }

  #[test]
  fn proxy_matches_masked_credentials_and_write_uses_0600() {
    // 带认证代理应匹配 docker info 打码后的输出，但不应误匹配无认证代理或不同端口。
    assert!(proxy_matches(
      "http://xxxxx:xxxxx@100.64.0.9:8118|true",
      "http://alice:s3cr3t@100.64.0.9:8118"
    ));
    assert!(!proxy_matches(
      "http://100.64.0.9:8118|true",
      "http://alice:s3cr3t@100.64.0.9:8118"
    ));
    assert!(!proxy_matches(
      "http://xxxxx:xxxxx@100.64.0.9:9999|true",
      "http://alice:s3cr3t@100.64.0.9:8118"
    ));
    assert!(!proxy_matches(
      "http://xxxxx:xxxxx@100.64.0.9:8118|false",
      "http://alice:s3cr3t@100.64.0.9:8118"
    ));
    assert!(proxy_matches("|true", ""));

    // WRITE 必须以 0600 写入 daemon.json。
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for tool in ["systemd-run", "dockerd"] {
      let p = bin.join(tool);
      std::fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
      std::fs::set_permissions(
        &p,
        std::fs::Permissions::from_mode(0o700),
      )
      .unwrap();
    }
    let target = tmp.path().join("daemon.json");
    let path_env = format!(
      "{}:{}",
      bin.display(),
      std::env::var("PATH").unwrap_or_default()
    );
    let out = std::process::Command::new("sh")
      .args(["-c", WRITE])
      .env("P", "http://alice:s3cr3t@100.64.0.9:8118")
      .env("N", "localhost")
      .env("WHARF_DAEMON_JSON", &target)
      .env("PATH", path_env)
      .output()
      .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
      String::from_utf8_lossy(&out.stdout).trim(),
      "changed"
    );
    let mode =
      std::fs::metadata(&target).unwrap().permissions().mode()
        & 0o777;
    assert_eq!(mode, 0o600);
  }
}
