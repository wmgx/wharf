//! Cloud Shell 里执行。控制面只生成命令，不持有项目授权权限。
use super::connect::{LEVELS, Level, validate_issuer};
use wharf_api_types::ApiError;
use wharf_providers::gcp::valid_project;

pub(super) fn generate(
  project: &str,
  number: &str,
  issuer: &str,
  target: Option<&Level>,
) -> Result<String, ApiError> {
  if !valid_project(project, number) {
    return Err(ApiError::invalid("Google Cloud 项目标识不正确"));
  }
  validate_issuer(issuer)?;
  let purpose = match target {
    None => "撤销 Wharf 的项目授权，删除专用服务账号和身份池",
    Some(l) if l.name == "read" => {
      "启用接口并授权 Wharf 查看项目中的云服务器"
    }
    Some(_) => "启用接口并授权 Wharf 查看、购买云服务器和更换公网 IP",
  };
  let mut cmd = format!(
    "# {purpose}\nbash -s -- '{project}' '{number}' '{issuer}' <<'WHARF'\n{START}"
  );
  if target.is_some() {
    cmd.push_str(ENABLE);
  }
  cmd.push_str(INSPECT);
  if let Some(level) = target {
    cmd.push_str(CONNECT);
    for role in level.roles {
      cmd.push_str(&format!("grant '{role}'\n"));
    }
  } else {
    cmd.push_str(CHECK_DELETE);
  }
  // 先授予全部目标角色，再从无条件绑定里收回多余的角色。
  cmd.push_str(REMOVE);
  let roles = LEVELS
    .iter()
    .flat_map(|l| l.roles)
    .filter(|role| target.is_none_or(|l| !l.roles.contains(role)))
    .collect::<std::collections::BTreeSet<_>>();
  for role in roles {
    cmd.push_str(&format!("remove '{role}'\n"));
  }
  if target.is_none() {
    cmd.push_str(DELETE);
  }
  cmd.push_str("echo 'Wharf 已完成设置'\nWHARF\n");
  Ok(cmd)
}

const START: &str = r#"set -euo pipefail
project=$1
number=$2
issuer=$3
pool="projects/$number/locations/global/workloadIdentityPools/wharf-pool"
email="wharf-cloud@$project.iam.gserviceaccount.com"
member="serviceAccount:$email"
empty=''
step=核对项目编号
trap 'rc=$?; if (( rc )); then echo "Wharf 失败：$step" >&2; fi; if [[ -n $empty ]]; then rm -f -- "$empty"; fi' EXIT
gc() { timeout -k 10 180 gcloud --project="$project" --quiet "$@" </dev/null; }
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
retry() {
  local i
  for i in 1 2 3 4 5; do
    if gc "$@" >/dev/null; then return 0; fi
    if (( i < 5 )); then sleep 5; fi
  done
  return 1
}
step=允许本机使用服务账号
retry iam service-accounts add-iam-policy-binding "$email" --condition=None --role=roles/iam.workloadIdentityUser --member="principal://iam.googleapis.com/$pool/subject/wharf-cloud"
grant() {
  step="授予项目角色 $1"
  retry projects add-iam-policy-binding "$project" --condition=None --member="$member" --role="$1"
}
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
    gc projects remove-iam-policy-binding "$project" --condition=None --member="$member" --role="$1" >/dev/null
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

  #[test]
  fn grant_before_removing_only_our_roles() {
    let command = |level| {
      let cmd = generate("proj-a", NUMBER, ISSUER, level).unwrap();
      // 外层是带引号的 here-doc，内层脚本要单独检查。
      #[cfg(target_os = "linux")]
      for script in [
        cmd.as_str(),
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
      cmd
    };
    let read = command(Some(&LEVELS[0]));
    let manage = command(Some(&LEVELS[1]));
    for step in [
      r#"gcloud --project="$project""#,
      "services enable iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com compute.googleapis.com cloudresourcemanager.googleapis.com",
      "--show-deleted",
      "undelete wharf-pool",
      "providers undelete wharf",
      "oidc.issuerUri != $issuer",
      "providers create-oidc",
      "providers update-oidc",
      "--jwk-json-path=",
      "--allowed-audiences=",
      "google.subject=assertion.sub",
      "assertion.sub == 'wharf-cloud' && assertion.wharf_use == 'gcp'",
      "service-accounts create wharf-cloud",
      "roles/iam.workloadIdentityUser",
      "principal://iam.googleapis.com/$pool/subject/wharf-cloud",
      "retry projects add-iam-policy-binding",
      r#"remove-iam-policy-binding "$project" --condition=None --member="$member""#,
    ] {
      assert!(read.contains(step), "{step}");
    }
    let revoke = command(None);
    for role in [
      "roles/compute.instanceAdmin.v1",
      "roles/compute.publicIpAdmin",
    ] {
      let add = format!("grant '{role}'");
      let del = format!("remove '{role}'");
      assert!(
        manage.find(&add).unwrap()
          < manage.find("remove 'roles/compute.viewer'").unwrap()
      );
      assert!(
        read.find("grant 'roles/compute.viewer'").unwrap()
          < read.find(&del).unwrap()
      );
      assert!(revoke.contains(&del));
    }
    assert!(!revoke.contains("add-iam-policy-binding"));
    assert!(revoke.contains("service-accounts delete"));
    assert!(revoke.contains("providers delete wharf"));
    assert!(revoke.contains("delete wharf-pool"));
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
