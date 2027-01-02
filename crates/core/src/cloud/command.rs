//! Cloud Shell 里执行。控制面只生成命令，不持有项目授权权限。
use super::connect::validate_issuer;
use std::collections::BTreeSet;
use wharf_api_types::{ApiError, cloud::CloudPoint};
use wharf_providers::gcp::valid_project;

const LEGACY_ROLES: &[&str] =
  &["roles/compute.instanceAdmin", "roles/compute.publicIpAdmin"];

pub(super) fn generate(
  project: &str,
  number: &str,
  issuer: &str,
  target: Option<&[CloudPoint]>,
) -> Result<String, ApiError> {
  if !valid_project(project, number) {
    return Err(ApiError::invalid("Google Cloud 项目标识不正确"));
  }
  validate_issuer(issuer)?;
  let selected: BTreeSet<CloudPoint> =
    target.into_iter().flatten().copied().collect();
  let purpose = match target {
    None => "撤销 Wharf 的项目授权，删除专用服务账号和身份池",
    Some(_) if selected.is_empty() => {
      "启用接口并授权 Wharf 查看项目中的云服务器"
    }
    Some(_) => {
      let labels = selected
        .iter()
        .map(|p| p.label())
        .collect::<Vec<_>>()
        .join("、");
      return Ok(build_command(
        &format!("启用接口并授权 Wharf 查看、{labels}"),
        project,
        number,
        issuer,
        Some(&selected),
      ));
    }
  };
  Ok(build_command(
    purpose,
    project,
    number,
    issuer,
    target.map(|_| &selected),
  ))
}

fn build_command(
  purpose: &str,
  project: &str,
  number: &str,
  issuer: &str,
  target: Option<&BTreeSet<CloudPoint>>,
) -> String {
  let mut cmd = format!(
    "# {purpose}\nbash -s -- '{project}' '{number}' '{issuer}' <<'WHARF'\n{START}"
  );
  if target.is_some() {
    cmd.push_str(ENABLE);
  }
  cmd.push_str(INSPECT);
  if let Some(points) = target {
    cmd.push_str(CONNECT);
    let perms: BTreeSet<&'static str> = points
      .iter()
      .flat_map(|p| p.gcp_grant_permissions().iter().copied())
      .collect();
    // 顺序：① 更新自定义角色 → ② 绑定 compute.viewer 与自定义角色 → ③ 收回旧角色。
    if !perms.is_empty() {
      let joined = perms.into_iter().collect::<Vec<_>>().join(",");
      cmd.push_str(&format!("role_perms='{joined}'\n"));
      cmd.push_str(SYNC_ROLE);
    }
    cmd.push_str("grant 'roles/compute.viewer'\n");
    if !points.is_empty() {
      cmd.push_str("grant \"$role\"\n");
    }
    cmd.push_str(REMOVE);
    if points.is_empty() {
      cmd.push_str("remove \"$role\"\n");
    }
    for role in LEGACY_ROLES {
      cmd.push_str(&format!("remove '{role}'\n"));
    }
  } else {
    cmd.push_str(CHECK_DELETE);
    cmd.push_str(REMOVE);
    cmd.push_str("remove 'roles/compute.viewer'\n");
    cmd.push_str("remove \"$role\"\n");
    for role in LEGACY_ROLES {
      cmd.push_str(&format!("remove '{role}'\n"));
    }
    cmd.push_str(DELETE);
    cmd.push_str("echo \"说明：已解绑自定义角色 $role_id 但未删除，项目中仍保留未绑定的空壳角色\"\n");
  }
  cmd.push_str("echo 'Wharf 已完成设置'\nWHARF\n");
  cmd
}

const START: &str = r#"set -euo pipefail
project=$1
number=$2
issuer=$3
pool="projects/$number/locations/global/workloadIdentityPools/wharf-pool"
email="wharf-cloud@$project.iam.gserviceaccount.com"
member="serviceAccount:$email"
role_id=wharfCloud
role="projects/$project/roles/$role_id"
empty=''
role_err=''
step=核对项目编号
trap 'rc=$?; if (( rc )); then echo "Wharf 失败：$step" >&2; fi; if [[ -n $empty ]]; then rm -f -- "$empty"; fi; if [[ -n $role_err ]]; then rm -f -- "$role_err"; fi' EXIT
gc() { timeout -k 10 180 gcloud --project="$project" --quiet "$@" </dev/null; }
retry() {
  local i
  for i in 1 2 3 4 5; do
    if gc "$@" >/dev/null; then return 0; fi
    if (( i < 5 )); then sleep 5; fi
  done
  return 1
}
actual=$(gc projects describe "$project" --format='value(projectNumber)')
[[ $actual == "$number" ]] || { echo '项目编号不匹配，已停止' >&2; exit 1; }
"#;

const ENABLE: &str = r#"step=启用项目接口
gc services enable iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com compute.googleapis.com cloudresourcemanager.googleapis.com
"#;

const INSPECT: &str = r#"step=查询身份池
state=$(gc iam workload-identity-pools list --location=global --show-deleted --filter="name='$pool'" --format='value(state)')
provider=MISSING
if [[ -n $state ]]; then
  step=核对身份来源
  provider=$(gc iam workload-identity-pools providers list --location=global --workload-identity-pool=wharf-pool --show-deleted --format=json |
    jq -er --arg name "$pool/providers/wharf" --arg issuer "$issuer" '
      if length == 0 then "MISSING"
      elif length != 1 or .[0].name != $name then error("身份池中有其他来源，已停止")
      elif .[0].oidc.issuerUri != $issuer then error("此项目已关联其他 Wharf，已停止")
      else .[0].state end')
fi
step=查询服务账号
account=$(gc iam service-accounts list --filter="email='$email'" --format='value(email)')
"#;

const CONNECT: &str = r#"step=设置身份池
if [[ -z $state ]]; then
  gc iam workload-identity-pools create wharf-pool --location=global
else
  if [[ $state == DELETED ]]; then
    gc iam workload-identity-pools undelete wharf-pool --location=global
  fi
  gc iam workload-identity-pools update wharf-pool --location=global --no-disabled
fi
step=设置身份来源
args=(wharf --location=global --workload-identity-pool=wharf-pool
  --issuer-uri="$issuer" --allowed-audiences="https://iam.googleapis.com/$pool/providers/wharf"
  --attribute-mapping='google.subject=assertion.sub'
  --attribute-condition="assertion.sub == 'wharf-cloud' && assertion.wharf_use == 'gcp'")
if [[ $provider == MISSING ]]; then
  gc iam workload-identity-pools providers create-oidc "${args[@]}"
else
  if [[ $provider == DELETED ]]; then
    gc iam workload-identity-pools providers undelete wharf --location=global --workload-identity-pool=wharf-pool
  fi
  empty=$(mktemp)
  gc iam workload-identity-pools providers update-oidc "${args[@]}" --no-disabled --jwk-json-path="$empty" --discovery-uri="$issuer/.well-known/openid-configuration"
fi
step=设置服务账号
if [[ -z $account ]]; then
  gc iam service-accounts create wharf-cloud --display-name=Wharf
else
  gc iam service-accounts enable "$email"
fi
step=允许本机使用服务账号
retry iam service-accounts add-iam-policy-binding "$email" --condition=None --role=roles/iam.workloadIdentityUser --member="principal://iam.googleapis.com/$pool/subject/wharf-cloud"
grant() {
  step="授予项目角色 $1"
  retry projects add-iam-policy-binding "$project" --condition=None --member="$member" --role="$1"
}
"#;

const SYNC_ROLE: &str = r#"step=核对自定义角色
role_err=$(mktemp)
if role_json=$(gc iam roles describe "$role_id" --project="$project" --format=json 2>"$role_err"); then
  role_title=$(jq -r '.title // ""' <<<"$role_json")
  if [[ $role_title != "Wharf" ]]; then
    echo "项目中已有同名角色 $role_id（标题为「$role_title」而非 Wharf），已停止，不会覆盖" >&2
    exit 1
  fi
  role_deleted=$(jq -r 'if .deleted == true then "true" else "false" end' <<<"$role_json")
  if [[ $role_deleted == "true" ]]; then
    step=恢复自定义角色
    gc iam roles undelete "$role_id" --project="$project" >/dev/null
  fi
  step=更新自定义角色权限
  retry iam roles update "$role_id" --project="$project" --title=Wharf --stage=GA --permissions="$role_perms"
elif grep -q 'NOT_FOUND' "$role_err"; then
  step=创建自定义角色
  gc iam roles create "$role_id" --project="$project" --title=Wharf --stage=GA --permissions="$role_perms" >/dev/null
else
  cat "$role_err" >&2
  exit 1
fi
"#;

const CHECK_DELETE: &str = r#"if [[ -n $account && $provider == MISSING ]]; then
  step=无法确认服务账号属于本机，已停止
  exit 1
fi
"#;

const REMOVE: &str = r#"step=核对项目角色
bound=$(gc projects get-iam-policy "$project" --format=json |
  jq -r --arg member "$member" '.bindings[]? | select(.condition == null and (.members | index($member))) | .role')
remove() {
  step="收回项目角色 $1"
  if grep -Fxq "$1" <<<"$bound"; then
    retry projects remove-iam-policy-binding "$project" --condition=None --member="$member" --role="$1"
  fi
}
"#;

const DELETE: &str = r#"if [[ -n $account ]]; then
  step=删除服务账号
  gc iam service-accounts delete "$email"
fi
if [[ $provider == ACTIVE ]]; then
  step=删除身份来源
  gc iam workload-identity-pools providers delete wharf --location=global --workload-identity-pool=wharf-pool
fi
if [[ $state == ACTIVE ]]; then
  step=删除身份池
  gc iam workload-identity-pools delete wharf-pool --location=global
fi
"#;

#[cfg(test)]
mod tests {
  use super::*;

  const ISSUER: &str = "https://s1.example.com";
  const NUMBER: &str = "123456789012";

  fn check_bash(cmd: &str) {
    // 外层是带引号的 here-doc，内层脚本要单独检查。
    #[cfg(target_os = "linux")]
    for script in [
      cmd,
      cmd
        .split_once("<<'WHARF'\n")
        .unwrap()
        .1
        .strip_suffix("WHARF\n")
        .unwrap(),
    ] {
      assert!(
        std::process::Command::new("bash")
          .args(["-n", "-c", script])
          .status()
          .unwrap()
          .success()
      );
    }
  }

  #[test]
  fn custom_role_permissions_order_unbind_and_revoke() {
    let command = |points: Option<&[CloudPoint]>| {
      let cmd = generate("proj-a", NUMBER, ISSUER, points).unwrap();
      check_bash(&cmd);
      cmd
    };

    // 选 power + firewall：权限并集正确、不含买机器权限、先建/更新角色后绑定再收回旧角色。
    let pf =
      command(Some(&[CloudPoint::Power, CloudPoint::Firewall]));
    let expected_perms = [
      "compute.firewalls.create",
      "compute.firewalls.delete",
      "compute.firewalls.update",
      "compute.instances.reset",
      "compute.instances.start",
      "compute.instances.stop",
      "compute.networks.updatePolicy",
    ]
    .join(",");
    assert!(pf.contains(&format!("role_perms='{expected_perms}'")));
    assert!(!pf.contains("compute.instances.create"));
    assert!(!pf.contains("compute.disks.create"));
    assert!(!pf.contains("compute.addresses.create"));
    assert!(!pf.contains("grant 'roles/compute.instanceAdmin'"));
    assert!(!pf.contains("grant 'roles/compute.publicIpAdmin'"));
    for step in [
      "iam roles describe \"$role_id\" --project=\"$project\" --format=json",
      "role_title != \"Wharf\"",
      "iam roles undelete \"$role_id\" --project=\"$project\"",
      "iam roles update \"$role_id\" --project=\"$project\" --title=Wharf --stage=GA --permissions=\"$role_perms\"",
      "iam roles create \"$role_id\" --project=\"$project\" --title=Wharf --stage=GA --permissions=\"$role_perms\"",
      "select(.condition == null and (.members | index($member)))",
    ] {
      assert!(pf.contains(step), "{step}");
    }
    let sync_pos = pf.find("iam roles create").unwrap();
    let bind_viewer =
      pf.find("grant 'roles/compute.viewer'").unwrap();
    let bind_custom = pf.find("grant \"$role\"").unwrap();
    let rm_admin =
      pf.find("remove 'roles/compute.instanceAdmin'").unwrap();
    let rm_ip =
      pf.find("remove 'roles/compute.publicIpAdmin'").unwrap();
    assert!(sync_pos < bind_viewer);
    assert!(bind_viewer < bind_custom);
    assert!(bind_custom < rm_admin);
    assert!(bind_custom < rm_ip);

    // 不选任何点位：只绑 compute.viewer，解绑 wharfCloud 与旧角色，不更新角色。
    let view_only = command(Some(&[]));
    assert!(!view_only.contains("iam roles describe"));
    assert!(!view_only.contains("iam roles create"));
    assert!(!view_only.contains("iam roles update"));
    assert!(
      view_only.find("grant 'roles/compute.viewer'").unwrap()
        < view_only.find("remove \"$role\"").unwrap()
    );
    assert!(
      view_only.contains("remove 'roles/compute.instanceAdmin'")
    );
    assert!(
      view_only.contains("remove 'roles/compute.publicIpAdmin'")
    );

    // 撤销：解绑角色但不删自定义角色，结束时打印说明。
    let revoke = command(None);
    assert!(!revoke.contains("add-iam-policy-binding"));
    assert!(!revoke.contains("iam roles delete"));
    assert!(revoke.contains("remove 'roles/compute.viewer'"));
    assert!(revoke.contains("remove \"$role\""));
    assert!(revoke.contains("remove 'roles/compute.instanceAdmin'"));
    assert!(revoke.contains("remove 'roles/compute.publicIpAdmin'"));
    assert!(revoke.contains("service-accounts delete"));
    assert!(revoke.contains("providers delete wharf"));
    assert!(revoke.contains("delete wharf-pool"));
    assert!(pf.contains("retry projects remove-iam-policy-binding"));
    assert!(
      revoke.contains("retry projects remove-iam-policy-binding")
    );
    assert!(revoke.contains("未绑定的空壳角色"));
  }

  #[test]
  fn rejects_shell_input() {
    assert!(
      generate("proj-a'\nWHARF", NUMBER, ISSUER, None).is_err()
    );
    assert!(generate("proj-a", "1$(id)", ISSUER, None).is_err());
    assert!(
      generate("proj-a", NUMBER, "https://s1.example.com';id", None)
        .is_err()
    );
  }
}
