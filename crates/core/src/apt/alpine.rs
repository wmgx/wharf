//! 使用与目标主机发行版对应的 SecDB 筛选 apk 安全更新。

use std::{collections::BTreeMap, fmt::Write as _, time::Duration};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{ApiError, ErrorCode, agent::AgentOp};

use crate::{snapshot, state::AppState};

const HINT: &str =
  "无法确定安全更新，可去掉 --security-only 做全量升级";
const INVENTORY: &str = r#"
set -e
cat /etc/alpine-release
awk '
  /^P:/ { name = substr($0, 3); version = origin = "" }
  /^V:/ { version = substr($0, 3) }
  /^o:/ { origin = substr($0, 3) }
  function emit() {
    if (name != "") print name, version, (origin == "" ? name : origin)
    name = ""
  }
  /^$/ { emit() }
  END { emit() }
' /lib/apk/db/installed
echo WHARF_APK_END
"#;

#[derive(Deserialize)]
struct SecDb {
  distroversion: String,
  reponame: String,
  packages: Vec<SecDbPackage>,
}

#[derive(Deserialize)]
struct SecDbPackage {
  pkg: SecDbFixes,
}

#[derive(Deserialize)]
struct SecDbFixes {
  name: String,
  secfixes: BTreeMap<String, Vec<String>>,
}

#[derive(Serialize)]
pub(super) struct SecurityPlan {
  source: String,
  checked_at: chrono::DateTime<chrono::Utc>,
  packages: Vec<PackageUpdate>,
}

#[derive(Serialize)]
struct PackageUpdate {
  name: String,
  installed: String,
  target: String,
  high_impact: bool,
}

type Fixes = BTreeMap<String, Vec<String>>;

fn source_error(message: &str) -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, message).with_hint(HINT)
}

fn parse_sources(
  release: &str,
  bodies: Result<[String; 2], ApiError>,
) -> Result<Fixes, ApiError> {
  let bodies = bodies.map_err(|err| err.with_hint(HINT))?;
  let mut fixes: Fixes = BTreeMap::new();
  for (repo, body) in ["main", "community"].into_iter().zip(bodies) {
    let db: SecDb = serde_json::from_str(&body)
      .map_err(|_| source_error("Alpine SecDB JSON 无法解析"))?;
    if db.distroversion != release || db.reponame != repo {
      return Err(source_error("Alpine SecDB 发行版或仓库不匹配"));
    }
    for p in db.packages {
      let versions = fixes.entry(p.pkg.name).or_default();
      versions.extend(p.pkg.secfixes.into_iter().filter_map(
        |(version, advisories)| {
          (version != "0" && !advisories.is_empty())
            .then_some(version)
        },
      ));
    }
  }
  Ok(fixes)
}

fn release_branch(release: &str) -> Result<String, ApiError> {
  let mut parts = release.trim().split('.');
  let mut next_number = || {
    parts.next().filter(|part| {
      !part.is_empty()
        && part.len() <= 4
        && part.bytes().all(|b| b.is_ascii_digit())
    })
  };
  match (next_number(), next_number()) {
    (Some(major), Some(minor)) => Ok(format!("v{major}.{minor}")),
    _ => Err(source_error("无法识别 Alpine 发行版")),
  }
}

fn safe_arg(value: &str) -> bool {
  value
    .as_bytes()
    .first()
    .is_some_and(u8::is_ascii_alphanumeric)
    && value
      .bytes()
      .all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c))
}

fn manifest(
  inventory: &str,
  fixes: &Fixes,
) -> Result<String, ApiError> {
  let inventory = inventory
    .strip_suffix("\nWHARF_APK_END")
    .ok_or_else(|| source_error("宿主机 apk 软件包清单不完整"))?;
  let mut manifest = String::new();
  for line in inventory.lines() {
    let parts: Vec<_> = line.split_whitespace().collect();
    let &[name, installed, origin] = parts.as_slice() else {
      return Err(source_error("宿主机 apk 软件包清单格式无效"));
    };
    let Some(versions) =
      fixes.get(origin).filter(|vs| !vs.is_empty())
    else {
      continue;
    };
    if ![name, installed].into_iter().all(safe_arg)
      || !versions.iter().all(|v| safe_arg(v))
    {
      return Err(source_error("Alpine SecDB 软件包名或版本无效"));
    }
    writeln!(manifest, "{name} {installed} {}", versions.join(" "))
      .expect("写入字符串");
  }
  if manifest.len() > 28 * 1024 {
    return Err(source_error("Alpine 安全更新清单过大"));
  }
  Ok(manifest)
}

// apk 自己比较版本。模拟与安装使用相同的索引，拒绝清单外的依赖升级。
const FILTER: &str = r#"
set -e
export LC_ALL=C
case "$(apk --version)" in
  'apk-tools 2.'*) no_preupgrade=--no-self-upgrade ;;
  'apk-tools 3.'*) no_preupgrade=--no-preupgrade ;;
  *) echo '无法识别 apk 版本'; exit 3 ;;
esac
set --
allowed=' '
while read -r name installed fixes; do
  for fix in $fixes; do
    if [ "$(apk version -t "$installed" "$fix")" = '<' ]; then
      set -- "$@" "$name"
      allowed="$allowed$name "
      break
    fi
  done
done <<'WHARF_APK_MANIFEST'
@MANIFEST@WHARF_APK_MANIFEST
[ "$#" -gt 0 ] || { echo WHARF_APK_END; exit 0; }
changes=$(apk upgrade --simulate --no-progress "$no_preupgrade" "$@" </dev/null)
check_packages() {
while read -r action name installed arrow target extra; do
  case "$allowed" in
    *" $name "*) ;;
    *) echo 'apk 需要改动 SecDB 清单外的软件包' >&2; exit 3 ;;
  esac
  [ "$action" = Upgrading ] && [ "$arrow" = '->' ] && [ -z "$extra" ] ||
    { echo 'apk 模拟包含升级以外的变更' >&2; exit 3; }
  installed=${installed#(}
  target=${target%)}
  fixes=$(awk -v name="$name" '$1 == name { print; exit }' <<'WHARF_APK_MANIFEST'
@MANIFEST@WHARF_APK_MANIFEST
)
  fixes=${fixes#"$name "}
  expected=${fixes%% *}
  [ "$installed" = "$expected" ] ||
    { echo 'apk 已安装版本已变化' >&2; exit 3; }
  for fix in ${fixes#"$expected "}; do
    if [ "$(apk version -t "$installed" "$fix")" = '<' ] &&
       [ "$(apk version -t "$target" "$fix")" = '<' ]; then
      echo '仓库中可用的 apk 版本尚未包含安全修复' >&2
      exit 3
    fi
  done
  printf '%s %s %s\n' "$name" "$installed" "$target"
done
}
approved=$(printf '%s\n' "$changes" | awk '/^\( *[0-9]+\/[0-9]+\)/ { sub(/^\( *[0-9]+\/[0-9]+\) +/, ""); print }' | check_packages)
[ -z "$approved" ] || printf '%s\n' "$approved"
@AFTER@
"#;

// 用 apk 持有事务锁后给出的实际包清单做最后确认，拒绝额外依赖或移除。
const APPLY: &str = r#"
[ -n "$approved" ] || exit 0
expected=$(printf '%s\n' "$approved" | awk '{print $1}' | sort)
work=$(mktemp -d)
pid=
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
  rm -f "$work/in" "$work/out"
  rmdir "$work"
}
trap cleanup EXIT
trap 'exit 3' HUP INT TERM
mkfifo "$work/in" "$work/out"
# apk 将 EOF 当作同意。子进程也持有写端，父进程退出时不会收到 EOF。
apk upgrade --interactive --no-progress "$no_preupgrade" "$@" <"$work/in" >"$work/out" 2>&1 9>"$work/in" &
pid=$!
exec 3>"$work/in" 4<"$work/out"
if IFS= read -r -d '?' summary <&4; then
  actual=$(printf '%s\n' "$summary" | awk '
    /^The following packages will be upgraded:$/ { upgraded = 1; next }
    /^The following / { bad = 1; next }
    /^[[:space:]]+/ && upgraded { for (i = 1; i <= NF; i++) print $i; next }
    /^/ { upgraded = 0 }
    END { if (bad) print "WHARF_UNEXPECTED_ACTION" }
  ' | sort)
  case "$summary" in
    *"Do you want to continue [Y/n]") ;;
    *) actual= ;;
  esac
  if [ "$expected" != "$actual" ]; then
    printf 'n\n' >&3
    echo 'apk 实际升级清单与安全更新预览不一致' >&2
    exit 3
  fi
  printf 'y\n' >&3
  cat <&4
  if wait "$pid"; then pid=; exit 0; fi
else
  printf '%s\n' "$summary" >&2
  wait "$pid" || true
fi
pid=
exit 3
"#;

pub(super) async fn prepare(
  state: &AppState,
  server: &str,
  cancel: &CancellationToken,
) -> Result<(SecurityPlan, Option<String>), ApiError> {
  let (code, out) =
    super::run(state, server, INVENTORY, cancel).await?;
  if code != 0 {
    return Err(source_error("无法读取宿主机 apk 软件包清单"));
  }
  let (release, inventory) = out
    .trim_end()
    .split_once('\n')
    .ok_or_else(|| source_error("宿主机 apk 软件包清单为空"))?;
  let release = release_branch(release)?;
  let snap = snapshot::load(&state.db).await?;
  let row = snap
    .world
    .servers
    .get(server)
    .ok_or_else(|| crate::world::server_not_found(server))?;
  let policy = snap.pull_policy(row)?;
  let proxy = policy
    .git_proxy
    .filter(|p| !p.trim().is_empty())
    .or(policy.registry_proxy);
  let bodies = state
    .hub
    .call(
      server,
      AgentOp::AlpineSecDb {
        release: release.clone(),
        proxy,
      },
      Duration::from_secs(20),
      None,
      cancel,
    )
    .await;
  let fixes = parse_sources(&release, bodies)?;
  let checked_at = chrono::Utc::now();
  let manifest = manifest(inventory, &fixes)?;
  let script = FILTER.replace("@MANIFEST@", &manifest);
  let preview = script.replace("@AFTER@", "echo WHARF_APK_END");
  let (code, out) =
    super::run(state, server, &preview, cancel).await?;
  if code != 0 {
    return Err(source_error(out.trim()));
  }
  let mut lines = out.lines().peekable();
  let mut packages = Vec::new();
  while let Some(line) = lines.next() {
    if line == "WHARF_APK_END" && lines.peek().is_none() {
      let command = (!packages.is_empty())
        .then(|| script.replace("@AFTER@", APPLY));
      return Ok((
        SecurityPlan {
          source: format!("Alpine SecDB {release}/main,community"),
          checked_at,
          packages,
        },
        command,
      ));
    }
    let parts: Vec<_> = line.split_whitespace().collect();
    let &[name, installed, target] = parts.as_slice() else {
      break;
    };
    if !parts.into_iter().all(safe_arg) {
      break;
    }
    packages.push(PackageUpdate {
      name: name.into(),
      installed: installed.into(),
      target: target.into(),
      high_impact: [
        "docker",
        "linux-",
        "tailscale",
        "openssh",
        "containerd",
      ]
      .into_iter()
      .any(|prefix| name.starts_with(prefix)),
    });
  }
  Err(source_error("宿主机 apk 更新预览不完整"))
}

#[cfg(test)]
mod tests {
  use super::*;
  fn bodies() -> [String; 2] {
    [
      r#"{"distroversion":"v3.23","reponame":"main","packages":[{"pkg":{"name":"demo","secfixes":{"1.2.3-r1":["CVE-example"]}}}]}"#.into(),
      r#"{"distroversion":"v3.23","reponame":"community","packages":[]}"#.into(),
    ]
  }

  fn preview(inventory: &str) -> String {
    let fixes = parse_sources("v3.23", Ok(bodies())).unwrap();
    let manifest = manifest(inventory, &fixes).unwrap();
    let fake_apk = r#"
apk() {
  case "$1" in
    --version) echo 'apk-tools 2.14.0' ;;
    version) if [ "$3" = 1.2.3-r1 ]; then echo =; else echo '<'; fi ;;
    upgrade)
      [ "$*" = 'upgrade --simulate --no-progress --no-self-upgrade demo-libs' ] || return 3
      echo '(1/1) Upgrading demo-libs (1.2.3-r0 -> 1.2.3-r1)'
      ;;
    *) return 3 ;;
  esac
}
"#;
    let script = FILTER
      .replace("@MANIFEST@", &manifest)
      .replace("@AFTER@", "echo WHARF_APK_END");
    let output = std::process::Command::new("sh")
      .args(["-c", &format!("{fake_apk}{script}")])
      .output()
      .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
  }

  #[test]
  fn secdb_matches_installed_package_by_source() {
    assert_eq!(
      preview("demo-libs 1.2.3-r0 demo\nWHARF_APK_END"),
      "demo-libs 1.2.3-r0 1.2.3-r1\nWHARF_APK_END\n"
    );
  }

  #[test]
  fn secdb_skips_fixed_packages_and_packages_without_records() {
    assert_eq!(
      preview(
        "demo-libs 1.2.3-r1 demo\nother 1.0-r0 other\nWHARF_APK_END"
      ),
      "WHARF_APK_END\n"
    );
  }

  #[test]
  fn secdb_fetch_failure_requires_explicit_full_upgrade() {
    let error =
      parse_sources("v3.23", Err(ApiError::internal("请求超时")))
        .unwrap_err();
    assert_eq!(error.hint.as_deref(), Some(HINT));
    let mut malformed = bodies();
    malformed[1] = "invalid JSON".into();
    let error = parse_sources("v3.23", Ok(malformed)).unwrap_err();
    assert_eq!(error.hint.as_deref(), Some(HINT));
  }
}
