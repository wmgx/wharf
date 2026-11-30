//! 机器基线（P9）：服务器设置 `baseline` 是系统设置的期望值。
//!
//! - 后台每 [EVERY] 检查一次各台的实际值，差异进"需要注意"，也让下一次 plan 带上纠正步骤；
//! - 设置改了或有差异时，plan 加一步"纠正基线"，apply 时在宿主机上执行。
//!
//! 检查和纠正是同一个脚本（宿主机上的 python3），模式不同。只管填了的项，没填的不碰。
//! 差异只存在内存里，控制面重启后等下一轮检查。

use std::{
  collections::BTreeMap,
  sync::{Arc, Mutex},
  time::Duration,
};

use base64::Engine;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{AgentOp, HostExecJob, HostExecOutcome},
  spec::Baseline,
  view::{Issue, IssueLevel, IssueSubject},
};

use crate::{hub::ProgressFn, state::AppState};

const EVERY: Duration = Duration::from_secs(6 * 3600);
/// 装 unattended-upgrades 可能要一会儿。
const EXEC_SECS: u64 = 300;

static DRIFT: Mutex<BTreeMap<String, Vec<String>>> =
  Mutex::new(BTreeMap::new());

/// 最近一次检查出的差异。
pub fn drift(server: &str) -> Vec<String> {
  DRIFT
    .lock()
    .map(|d| d.get(server).cloned().unwrap_or_default())
    .unwrap_or_default()
}

fn remember(server: &str, diffs: Vec<String>) {
  if let Ok(mut d) = DRIFT.lock() {
    if diffs.is_empty() {
      d.remove(server);
    } else {
      d.insert(server.to_string(), diffs);
    }
  }
}

pub fn issues() -> Vec<Issue> {
  DRIFT
    .lock()
    .map(|d| {
      d.iter()
        .map(|(s, diffs)| Issue {
          code: "baseline_drift".into(),
          level: IssueLevel::Warn,
          subject: Some(IssueSubject {
            kind: "server".into(),
            name: s.clone(),
          }),
          title: format!("服务器 {s} 偏离基线 {} 项", diffs.len()),
          hint: Some(format!(
            "（wharf server baseline {s} --apply 纠正）"
          )),
          ack: None,
          alert: None,
        })
        .collect()
    })
    .unwrap_or_default()
}

pub fn spawn(state: Arc<AppState>) {
  tokio::spawn(async move {
    tokio::time::sleep(Duration::from_secs(180)).await;
    loop {
      // 基线巡检只更新内存 DRIFT、不写 SQLite，绝不跨 300s 慢 RPC 占用 background_write。
      if !state.core_move.frozen() {
        check_all(&state).await;
      }
      tokio::time::sleep(EVERY).await;
    }
  });
}

/// 检查全部在线、设了基线的机器（有界并发，避免单机超时拖慢其余机器）。
pub async fn check_all(state: &AppState) {
  let Ok(snap) = crate::snapshot::load(&state.db).await else {
    return;
  };
  if let Ok(mut d) = DRIFT.lock() {
    d.retain(|s, _| {
      snap
        .world
        .servers
        .get(s)
        .is_some_and(|r| !r.settings.baseline.is_empty())
    });
  }
  let targets: Vec<(String, Baseline)> = snap
    .world
    .servers
    .into_iter()
    .filter(|(name, row)| {
      !row.settings.baseline.is_empty() && state.hub.is_online(name)
    })
    .map(|(name, row)| (name, row.settings.baseline))
    .collect();
  let limit = Arc::new(tokio::sync::Semaphore::new(4));
  futures_util::future::join_all(targets.into_iter().map(
    |(name, baseline)| {
      let limit = limit.clone();
      async move {
        let Ok(_permit) = limit.acquire_owned().await else {
          return;
        };
        match run(state, &name, &baseline, false, None).await {
          Ok(r) => remember(&name, r.diffs),
          Err(e) => {
            tracing::warn!("检查 {name} 的基线失败：{}", e.message)
          }
        }
      }
    },
  ))
  .await;
}

#[derive(Debug, Default, Deserialize, serde::Serialize)]
pub struct Report {
  /// 和期望不一样的项（纠正模式下是纠正前的）。
  #[serde(default)]
  pub diffs: Vec<String>,
  /// 纠正了哪些。
  #[serde(default)]
  pub done: Vec<String>,
  /// 纠正失败的项。
  #[serde(default)]
  pub errors: Vec<String>,
}

const SCRIPT: &str = r#"
command -v python3 >/dev/null 2>&1 || { echo "这台机器没有 python3，管不了基线"; exit 3; }
python3 - "$M" "$B" <<'PY'
import base64, json, os, re, subprocess, sys, time
mode = sys.argv[1]
want = json.loads(base64.b64decode(sys.argv[2]))
out = {'diffs': [], 'done': [], 'errors': []}
R = os.environ.get('WHARF_BASELINE_ROOT', '')

def p(path):
    return (R + path) if R else path

def run(*a, env=None):
    r = subprocess.run(a, capture_output=True, text=True, timeout=240, env=env)
    if r.returncode != 0:
        raise Exception((r.stderr or r.stdout).strip()[:300] or f'{a[0]} 退出码 {r.returncode}')
    return r.stdout.strip()

def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ''

def write_atomic(path, body, mode_bits=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = os.path.join(os.path.dirname(path), '.' + os.path.basename(path) + '.wharf-new')
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(tmp, flags, mode_bits if mode_bits is not None else 0o644)
        with os.fdopen(fd, 'w') as f:
            f.write(body)
        if mode_bits is not None:
            os.chmod(tmp, mode_bits)
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

def item(label, cur, wanted, fix):
    if cur == wanted:
        return
    out['diffs'].append(f'{label}：现在 {cur or "未设置"}，应为 {wanted}')
    if mode != 'apply':
        return
    try:
        fix()
        out['done'].append(label)
    except Exception as e:
        out['errors'].append(f'{label}：{e}')

tz = want.get('timezone')
if tz:
    try:
        cur = run('timedatectl', 'show', '-p', 'Timezone', '--value')
    except Exception:
        cur = read(p('/etc/timezone')).strip()
    item('时区', cur, tz, lambda: run('timedatectl', 'set-timezone', tz))

def root_fstype():
    fs = ''
    for line in read(p('/proc/mounts')).splitlines():
        cols = line.split()
        if len(cols) >= 3 and cols[1] == '/':
            fs = cols[2]
    return fs

def fstab_has_swapfile(text):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        cols = line.split()
        if cols and cols[0] == '/swapfile':
            return True
    return False

swap = want.get('swap_gb')
if swap:
    swap_gb = int(swap)
    want_kb = swap_gb * 1024 * 1024
    min_ok_kb = max(want_kb - 65536, int(want_kb * 0.95))
    total_kb = 0
    swapfile_active = False
    for line in read(p('/proc/swaps')).splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 3:
            try:
                total_kb += int(cols[2])
            except ValueError:
                pass
            if cols[0] == '/swapfile':
                swapfile_active = True
    fstab_path = p('/etc/fstab')
    fstab_ok = fstab_has_swapfile(read(fstab_path))
    need_swap = total_kb < min_ok_kb
    need_fstab = swapfile_active and not fstab_ok

    def ensure_fstab():
        cur_fstab = read(fstab_path)
        if not fstab_has_swapfile(cur_fstab):
            os.makedirs(os.path.dirname(fstab_path), exist_ok=True)
            prefix = '' if (not cur_fstab or cur_fstab.endswith('\n')) else '\n'
            with open(fstab_path, 'a') as f:
                f.write(prefix + '/swapfile none swap sw 0 0\n')

    def make_swap():
        if need_swap:
            target = p('/swapfile')
            tmp = p('/.swapfile.wharf-new')
            is_btrfs = root_fstype() == 'btrfs'
            state = {'active': swapfile_active, 'replaced': False, 'used_fallocate': False}

            def build_and_enable(use_dd):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                os.close(fd)
                os.chmod(tmp, 0o600)
                if is_btrfs:
                    run('chattr', '+C', tmp)
                if use_dd or is_btrfs:
                    state['used_fallocate'] = False
                    run('dd', 'if=/dev/zero', f'of={tmp}', 'bs=1M', f'count={swap_gb * 1024}')
                else:
                    try:
                        run('fallocate', '-l', f'{swap_gb}G', tmp)
                        state['used_fallocate'] = True
                    except Exception:
                        state['used_fallocate'] = False
                        run('dd', 'if=/dev/zero', f'of={tmp}', 'bs=1M', f'count={swap_gb * 1024}')
                os.chmod(tmp, 0o600)
                run('mkswap', tmp)
                if state['active']:
                    run('swapoff', target)
                    state['active'] = False
                os.replace(tmp, target)
                state['replaced'] = True
                run('swapon', target)

            try:
                build_and_enable(False)
            except Exception:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                if is_btrfs or not (state['used_fallocate'] and state['replaced']):
                    if state['replaced']:
                        try:
                            os.remove(target)
                        except OSError:
                            pass
                    raise
                try:
                    os.remove(target)
                except OSError:
                    pass
                state['replaced'] = False
                try:
                    build_and_enable(True)
                except Exception:
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass
                    if state['replaced']:
                        try:
                            os.remove(target)
                        except OSError:
                            pass
                    raise
        ensure_fstab()

    if need_swap:
        cur_label = '无' if total_kb == 0 else f'{total_kb // 1024}M'
        item('swap', cur_label, f'{swap_gb}G', make_swap)
    elif need_fstab:
        item('swap', f'{total_kb // 1024}M（未写入 fstab）', f'{swap_gb}G（开机自动挂载）', make_swap)

def parse_sysctl_conf(text):
    vals = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if '=' in line:
            k, v = line.split('=', 1)
            vals[k.strip()] = ' '.join(v.split())
    return vals

sysctl = want.get('sysctl') or {}
if sysctl:
    norm = lambda v: ' '.join(str(v).split())
    now = {k: norm(read(p('/proc/sys/' + k.replace('.', '/')))) for k in sysctl}
    bad_live = sorted(k for k, v in sysctl.items() if now[k] != norm(v))
    conf_path = p('/etc/sysctl.d/90-wharf.conf')
    saved = parse_sysctl_conf(read(conf_path))
    bad_saved = sorted(k for k, v in sysctl.items() if saved.get(k) != norm(v))
    need_bbr = sysctl.get('net.ipv4.tcp_congestion_control') == 'bbr'
    mod_path = p('/etc/modules-load.d/90-wharf.conf')
    bbr_saved = (not need_bbr) or any(
        l.strip() == 'tcp_bbr'
        for l in read(mod_path).splitlines()
        if l.strip() and not l.strip().startswith('#')
    )
    def fix_sysctl():
        if need_bbr:
            run('modprobe', 'tcp_bbr')
        body = '# 由 Wharf 管理（机器基线），不要手改。\n' + ''.join(f'{k} = {v}\n' for k, v in sorted(sysctl.items()))
        os.makedirs(os.path.dirname(conf_path), exist_ok=True)
        tmp = os.path.join(os.path.dirname(conf_path), '.90-wharf.wharf-new')
        try:
            with open(tmp, 'w') as f:
                f.write(body)
            run('sysctl', '-p', tmp)
            os.replace(tmp, conf_path)
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
        if need_bbr:
            write_atomic(mod_path, 'tcp_bbr\n', 0o644)
    if bad_live:
        item('内核参数', '，'.join(f'{k}={now[k] or "?"}' for k in bad_live), '，'.join(f'{k}={norm(sysctl[k])}' for k in bad_live), fix_sysctl)
    elif bad_saved or not bbr_saved:
        keys = bad_saved or ['net.ipv4.tcp_congestion_control']
        item('内核参数', '运行值已匹配但未持久化（' + '，'.join(keys) + '）', '，'.join(f'{k}={norm(sysctl[k])}' for k in keys) + '（写入 90-wharf.conf）', fix_sysctl)

size = want.get('docker_log_size')
if size:
    files = str(want.get('docker_log_files') or 3)
    path = p('/etc/docker/daemon.json')
    try:
        conf = json.loads(read(path) or '{}')
    except ValueError:
        conf = None
    if conf is None:
        out['errors'].append('容器日志轮转：/etc/docker/daemon.json 不是合法的 JSON，没有动它')
    else:
        opts = conf.get('log-opts') or {}
        cur = f"{opts.get('max-size', '')} × {opts.get('max-file', '')}" if opts.get('max-size') else ''
        def fix_log():
            conf['live-restore'] = True
            conf.setdefault('log-driver', 'json-file')
            conf['log-opts'] = {**opts, 'max-size': size, 'max-file': files}
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + '.wharf-new'
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, 'w') as f:
                    f.write(json.dumps(conf, indent=2) + '\n')
                os.chmod(tmp, 0o600)
                check = subprocess.run(['dockerd', '--validate', '--config-file', tmp], capture_output=True, text=True)
                if check.returncode != 0:
                    raise Exception('配置校验没过：' + (check.stderr or check.stdout).strip()[:200])
                os.replace(tmp, path)
            except Exception:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
                raise
            def live_restore_on():
                r = subprocess.run(['docker', 'info', '-f', '{{.LiveRestoreEnabled}}'], capture_output=True, text=True, timeout=15)
                return r.returncode == 0 and r.stdout.strip() == 'true'
            if not live_restore_on():
                run('systemctl', 'kill', '--kill-who=main', '--signal=HUP', 'docker')
                for _ in range(5):
                    if live_restore_on():
                        break
                    time.sleep(1)
                if not live_restore_on():
                    raise Exception('dockerd 未启用 live-restore，已取消重启')
            subprocess.run(['systemctl', 'reset-failed', 'wharf-docker-restart'], capture_output=True)
            run('systemd-run', '--unit=wharf-docker-restart', '--on-active=20', 'systemctl', 'restart', 'docker')
        item('容器日志轮转', cur, f'{size} × {files}', fix_log)

journal = want.get('journal_max')
if journal:
    path = p('/etc/systemd/journald.conf.d/90-wharf.conf')
    cur = ''
    for line in read(path).splitlines():
        if line.startswith('SystemMaxUse='):
            cur = line.split('=', 1)[1].strip()
    def fix_journal():
        write_atomic(path, f'# 由 Wharf 管理（机器基线），不要手改。\n[Journal]\nSystemMaxUse={journal}\n', 0o644)
        run('systemctl', 'restart', 'systemd-journald')
        subprocess.run(['journalctl', f'--vacuum-size={journal}'], capture_output=True)
    item('journald 上限', cur, journal, fix_journal)

def apt_periodic_on(text):
    cleaned = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    state = None
    for raw in cleaned.splitlines():
        line = raw.split('//', 1)[0].split('#', 1)[0].strip()
        if not line:
            continue
        m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"([^"]+)"', line)
        if m:
            state = m.group(1) == '1'
    return bool(state)

sec = want.get('security_updates')
if sec is not None:
    if not os.path.exists(p('/usr/bin/apt-get')):
        out['errors'].append('自动安全更新：不是 apt 系统，没有处理')
    else:
        path = p('/etc/apt/apt.conf.d/20auto-upgrades')
        installed = os.path.exists(p('/usr/bin/unattended-upgrade'))
        on = installed and apt_periodic_on(read(path))
        def fix_sec():
            if sec and not installed:
                env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
                run('apt-get', 'update', env=env)
                run('apt-get', 'install', '-y', 'unattended-upgrades', env=env)
            flag = '1' if sec else '0'
            write_atomic(path, f'APT::Periodic::Update-Package-Lists "{flag}";\nAPT::Periodic::Unattended-Upgrade "{flag}";\n', 0o644)
        item('自动安全更新', '开' if on else '关', '开' if sec else '关', fix_sec)

print(json.dumps(out, ensure_ascii=False))
PY
"#;

/// 在 `server` 上检查（`apply = false`）或纠正基线。
pub async fn run(
  state: &AppState,
  server: &str,
  baseline: &Baseline,
  apply: bool,
  cancel: Option<&CancellationToken>,
) -> Result<Report, ApiError> {
  let want = serde_json::to_string(baseline).unwrap_or_default();
  let b64 = base64::engine::general_purpose::STANDARD.encode(want);
  let mode = if apply { "apply" } else { "check" };
  let command =
    format!("unset WHARF_BASELINE_ROOT\nM={mode}\nB={b64}\n{SCRIPT}");
  let fallback = CancellationToken::new();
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
      cancel.unwrap_or(&fallback),
    )
    .await?;
  let r = match outcome {
    HostExecOutcome::Finished(r) => r,
    HostExecOutcome::Failed(f) => return Err(f.error),
  };
  let text = format!("{}{}", r.stdout, r.stderr);
  if r.exit_code != 0 {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      format!("在 {server} 上检查基线失败：{}", text.trim()),
    ));
  }
  let last = r.stdout.lines().last().unwrap_or_default();
  serde_json::from_str(last).map_err(|_| {
    ApiError::new(
      ErrorCode::AgentFailed,
      format!("{server} 的基线检查输出看不懂：{}", text.trim()),
    )
  })
}

/// `POST /api/servers/{name}/baseline/check`：立即检查一次，返回差异。
pub async fn check_now(
  axum::extract::State(s): axum::extract::State<Arc<AppState>>,
  auth: crate::auth::Auth,
  axum::extract::Path(name): axum::extract::Path<String>,
) -> crate::api::ApiResult<Report> {
  auth.require(wharf_api_types::view::Perm::Plan)?;
  let snap = crate::snapshot::load(&s.db).await?;
  let row = snap
    .world
    .servers
    .get(&name)
    .ok_or_else(|| crate::world::server_not_found(&name))?;
  if row.settings.baseline.is_empty() {
    return Err(
      ApiError::invalid(format!("{name} 还没有设置基线"))
        .with_hint("例如 wharf server baseline NAME --timezone Asia/Shanghai --journal-max 500M")
        .into(),
    );
  }
  if !s.hub.is_online(&name) {
    return Err(crate::hub::offline(&name).into());
  }
  let cancel = CancellationToken::new();
  let _cancel = cancel.clone().drop_guard();
  let r =
    run(&s, &name, &row.settings.baseline, false, Some(&cancel))
      .await?;
  remember(&name, r.diffs.clone());
  Ok(axum::Json(r))
}

/// 计划里的一步：纠正，再检查一次更新差异。
pub async fn apply(
  state: &AppState,
  server: &str,
  baseline: &Baseline,
  progress: ProgressFn,
  cancel: &CancellationToken,
) -> Result<(), ApiError> {
  let r = run(state, server, baseline, true, Some(cancel)).await?;
  if r.diffs.is_empty() {
    progress("已经符合基线，不用改".into());
  }
  for d in &r.done {
    progress(format!("已纠正：{d}"));
  }
  // 仅在改了 daemon.json（容器日志轮转）时 dockerd 会在 20 秒后重启，可取消地等它回来再复查。
  if r.done.iter().any(|d| d == "容器日志轮转") {
    tokio::select! {
      () = cancel.cancelled() => {
        return Err(ApiError::new(ErrorCode::Cancelled, "已取消"));
      }
      () = tokio::time::sleep(Duration::from_secs(40)) => {}
    }
  }
  if let Ok(after) =
    run(state, server, baseline, false, Some(cancel)).await
  {
    remember(server, after.diffs);
  }
  if !r.errors.is_empty() {
    return Err(
      ApiError::new(
        ErrorCode::AgentFailed,
        format!("{server} 有基线项没能纠正：{}", r.errors.join("；")),
      )
      .with_hint(format!("看现状：wharf server baseline {server}")),
    );
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::os::unix::fs::PermissionsExt;

  fn run_baseline_script(
    root: &std::path::Path,
    bin: &std::path::Path,
    mode: &str,
    baseline: &Baseline,
  ) -> Report {
    let want = serde_json::to_string(baseline).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(want);
    let path_env = format!(
      "{}:{}",
      bin.display(),
      std::env::var("PATH").unwrap_or_default()
    );
    let out = std::process::Command::new("sh")
      .args(["-c", SCRIPT])
      .env("M", mode)
      .env("B", b64)
      .env("WHARF_BASELINE_ROOT", root)
      .env("PATH", path_env)
      .output()
      .unwrap();
    assert!(
      out.status.success(),
      "script failed: stdout={} stderr={}",
      String::from_utf8_lossy(&out.stdout),
      String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last = stdout.lines().last().unwrap_or_default();
    serde_json::from_str(last)
      .unwrap_or_else(|e| panic!("invalid report ({e}): {stdout}"))
  }

  fn write_exec(dir: &std::path::Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(
      &p,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
  }

  #[test]
  fn baseline_script_checks_sysctl_persistence_validates_before_write_and_handles_swap_and_apt_comments()
   {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(root.join("proc/sys/net/core")).unwrap();
    std::fs::create_dir_all(root.join("etc/sysctl.d")).unwrap();
    std::fs::create_dir_all(root.join("etc/apt/apt.conf.d")).unwrap();
    std::fs::create_dir_all(root.join("etc/docker")).unwrap();
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::fs::create_dir_all(&bin).unwrap();

    // 1) C14.3：运行态已等于 4096，但 90-wharf.conf 缺失 → check 必须报 diff，apply 后写入 90-wharf.conf。
    std::fs::write(
      root.join("proc/sys/net/core/somaxconn"),
      "4096\n",
    )
    .unwrap();
    write_exec(&bin, "sysctl", "exit 0");
    let mut b = Baseline::default();
    b.sysctl.insert("net.core.somaxconn".into(), "4096".into());
    let check = run_baseline_script(&root, &bin, "check", &b);
    assert_eq!(check.diffs.len(), 1);
    let applied = run_baseline_script(&root, &bin, "apply", &b);
    assert_eq!(applied.done, vec!["内核参数"]);
    assert!(applied.errors.is_empty());
    let saved = std::fs::read_to_string(
      root.join("etc/sysctl.d/90-wharf.conf"),
    )
    .unwrap();
    assert!(saved.contains("net.core.somaxconn = 4096"));
    let after = run_baseline_script(&root, &bin, "check", &b);
    assert!(after.diffs.is_empty());

    // 2) R36.4：无效 sysctl 验证失败时不能破坏原 90-wharf.conf。
    write_exec(&bin, "sysctl", "echo bad param >&2; exit 1");
    let mut bad = Baseline::default();
    bad.sysctl.insert("net.core.bad_key".into(), "999".into());
    let failed = run_baseline_script(&root, &bin, "apply", &bad);
    assert_eq!(failed.errors.len(), 1);
    let intact = std::fs::read_to_string(
      root.join("etc/sysctl.d/90-wharf.conf"),
    )
    .unwrap();
    assert_eq!(intact, saved);

    // 3) R36.4：fstab 注释行 # /swapfile 与 /swapfile-tmp 不应误命中；apt 注释行不误判已开。
    std::fs::write(
      root.join("proc/swaps"),
      "Filename\tType\tSize\tUsed\tPriority\n/swapfile\tfile\t2097148\t0\t-2\n",
    )
    .unwrap();
    std::fs::write(
      root.join("etc/fstab"),
      "# /swapfile none swap sw 0 0\n/swapfile-tmp none swap sw 0 0\n",
    )
    .unwrap();
    std::fs::write(root.join("usr/bin/apt-get"), "").unwrap();
    std::fs::write(root.join("usr/bin/unattended-upgrade"), "")
      .unwrap();
    std::fs::write(
      root.join("etc/apt/apt.conf.d/20auto-upgrades"),
      "// APT::Periodic::Unattended-Upgrade \"1\";\n",
    )
    .unwrap();
    let b2 = Baseline {
      swap_gb: Some(2),
      security_updates: Some(true),
      ..Default::default()
    };
    let check2 = run_baseline_script(&root, &bin, "check", &b2);
    assert_eq!(check2.diffs.len(), 2);
    let applied2 = run_baseline_script(&root, &bin, "apply", &b2);
    assert_eq!(applied2.done, vec!["swap", "自动安全更新"]);
    let fstab =
      std::fs::read_to_string(root.join("etc/fstab")).unwrap();
    assert!(fstab.lines().any(|l| l.starts_with("/swapfile ")));

    // 3b) R36.4：新建 swap 遇 fallocate 后 swapon 失败自动回退 dd 重试；未装 unattended-upgrades 时先 apt-get update。
    std::fs::write(
      root.join("proc/swaps"),
      "Filename\tType\tSize\tUsed\tPriority\n",
    )
    .unwrap();
    std::fs::write(root.join("etc/fstab"), "").unwrap();
    let _ =
      std::fs::remove_file(root.join("usr/bin/unattended-upgrade"));
    let dd_marker = tmp.path().join("dd_used");
    let swapon_tries = tmp.path().join("swapon_tries");
    let apt_log = tmp.path().join("apt_log");
    write_exec(&bin, "fallocate", "exit 0");
    write_exec(
      &bin,
      "dd",
      &format!("touch '{}'; exit 0", dd_marker.display()),
    );
    write_exec(&bin, "mkswap", "exit 0");
    write_exec(
      &bin,
      "swapon",
      &format!(
        "if [ ! -f '{}' ]; then touch '{}'; echo 'Invalid argument' >&2; exit 1; fi; exit 0",
        swapon_tries.display(),
        swapon_tries.display()
      ),
    );
    write_exec(
      &bin,
      "apt-get",
      &format!("echo \"$*\" >> '{}'; exit 0", apt_log.display()),
    );
    let applied2b = run_baseline_script(&root, &bin, "apply", &b2);
    assert_eq!(applied2b.done, vec!["swap", "自动安全更新"]);
    assert!(applied2b.errors.is_empty());
    assert!(
      dd_marker.exists(),
      "swapon 失败后应自动回退 dd 重建 swap"
    );
    let apt_cmds = std::fs::read_to_string(&apt_log).unwrap();
    let lines: Vec<&str> = apt_cmds.lines().collect();
    assert_eq!(lines.first().copied(), Some("update"));
    assert!(
      lines
        .get(1)
        .is_some_and(|l| l.contains("install -y unattended-upgrades")),
      "apt_cmds={apt_cmds:?}"
    );

    // 4) R14.1：daemon.json 以 0600 写入；LiveRestoreEnabled 仍为 false 时拒绝安排重启。
    let restart_marker = tmp.path().join("restarted");
    write_exec(&bin, "dockerd", "exit 0");
    write_exec(&bin, "docker", "echo false");
    write_exec(&bin, "systemctl", "exit 0");
    write_exec(
      &bin,
      "systemd-run",
      &format!("touch '{}'; exit 0", restart_marker.display()),
    );
    let b3 = Baseline {
      docker_log_size: Some("50m".into()),
      docker_log_files: Some(3),
      ..Default::default()
    };
    let res3 = run_baseline_script(&root, &bin, "apply", &b3);
    assert!(res3.done.is_empty());
    assert!(res3.errors.iter().any(|e| e.contains("live-restore")));
    assert!(!restart_marker.exists());
    let mode = std::fs::metadata(root.join("etc/docker/daemon.json"))
      .unwrap()
      .permissions()
      .mode()
      & 0o777;
    assert_eq!(mode, 0o600);
  }

  #[tokio::test]
  async fn baseline_apply_skips_docker_sleep_when_only_timezone_changed()
   {
    let state = crate::rules::tests::test_state();
    let server = "baseline-tz-only";
    state.hub.mock_agent(server, false, |op| match op {
      AgentOp::HostExec(job) => {
        let stdout = if job.command.contains("M=check") {
          serde_json::json!({
            "diffs": [],
            "done": [],
            "errors": []
          })
          .to_string()
        } else {
          serde_json::json!({
            "diffs": ["时区：现在 UTC，应为 Asia/Shanghai"],
            "done": ["时区"],
            "errors": []
          })
          .to_string()
        };
        Ok(
          serde_json::to_value(HostExecOutcome::Finished(
            wharf_api_types::agent::HostExecResult {
              exit_code: 0,
              stdout,
              stderr: String::new(),
              truncated: false,
              duration_ms: 5,
              output_bytes: 0,
            },
          ))
          .unwrap(),
        )
      }
      other => panic!("unexpected op: {other:?}"),
    });
    state.hub.enable_mock_host_shell(server);
    let b = Baseline {
      timezone: Some("Asia/Shanghai".into()),
      ..Default::default()
    };
    let cancel = CancellationToken::new();
    let started = std::time::Instant::now();
    apply(&state, server, &b, Arc::new(|_| {}), &cancel)
      .await
      .unwrap();
    remember(server, Vec::new());
    assert!(
      started.elapsed() < Duration::from_secs(5),
      "只改时区不应死等 40 秒"
    );
  }
}
