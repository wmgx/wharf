//! 仅生成 Cloud Shell 命令。任何写入前先核对已有资源的归属。
use super::connect::validate_issuer;
use wharf_api_types::ApiError;

pub(super) fn generate(
  account: &str,
  issuer: &str,
  revoke: bool,
) -> Result<String, ApiError> {
  if !(1..=32).contains(&account.len())
    || !account.bytes().all(|b| b.is_ascii_digit())
  {
    return Err(ApiError::invalid("阿里云账号 ID 不正确"));
  }
  validate_issuer(issuer)?;
  let (purpose, script) = if revoke {
    ("撤销 Wharf 授权，删除专用角色、策略和身份提供商", REVOKE)
  } else {
    ("授权 Wharf 查看阿里云服务器", CONNECT)
  };
  Ok(format!(
    "# {purpose}\nbash -s -- '{account}' '{issuer}' <<'WHARF'\n{INSPECT}{script}echo 'Wharf 已完成设置'\nWHARF\n"
  ))
}

const INSPECT: &str = r#"set -euo pipefail
account=$1
issuer=$2
arn="acs:ram::$account:oidc-provider/wharf"
role=wharf-cloud
policy=wharf-cloud-self
step=核对阿里云账号
trap 'rc=$?; if (( rc )); then echo "Wharf 失败：$step" >&2; fi' EXIT
call() { timeout -k 5 60 aliyun "$@" </dev/null; }
cloud() { call "$@" 2>/dev/null; }
ims() { cloud ims "$@" --force --version 2019-08-15 --endpoint ims.aliyuncs.com --method POST --secure; }
actual=$(cloud sts GetCallerIdentity | jq -er '.AccountId')
[[ $actual == "$account" ]] || { echo '账号 ID 不匹配，已停止' >&2; exit 1; }

step=核对身份提供商及签发者
provider=$(ims ListOIDCProviders --MaxItems 100 | jq -ce '
  select(.IsTruncated == false) | .OIDCProviders.OIDCProvider |
  map(select(.OIDCProviderName == "wharf")) | .[0] // {}')
if [[ $provider != '{}' ]]; then
  jq -e --arg iss "$issuer" '.IssuerUrl == $iss' <<<"$provider" >/dev/null ||
    { echo '此账号已关联其他 Wharf，已停止' >&2; exit 1; }
fi

# 只把明确的资源不存在视为可新建。
lookup() {
  local kind=${1#Get} result
  if result=$(call ram "$@" 2>&1); then
    jq -ce --arg kind "$kind" 'select(.[$kind] != null)' <<<"$result"
  else
    [[ $result =~ (^|[^[:alnum:].])EntityNotExist\.$kind($|[^[:alnum:].]) ]]
  fi
}
step=核对角色信任的身份提供商
existing=$(lookup GetRole --RoleName "$role")
bound='[]'
if [[ -n $existing ]]; then
  [[ $provider != '{}' ]]
  jq -e --arg arn "$arn" '
    .Role.AssumeRolePolicyDocument | fromjson | .Statement |
    length == 1 and (.[0] | .Effect == "Allow" and
      (.Action == "sts:AssumeRole" or .Action == ["sts:AssumeRole"]) and
      (.Principal == {Federated:$arn} or .Principal == {Federated:[$arn]}))' <<<"$existing" >/dev/null
  step=核对角色权限
  bound=$(cloud ram ListPoliciesForRole --RoleName "$role" |
    jq -ce '.Policies.Policy | arrays | map(.PolicyType + ":" + .PolicyName)')
fi
extra=$(jq -c '. - ["System:AliyunECSReadOnlyAccess","Custom:wharf-cloud-self"]' <<<"$bound")
if [[ $extra != '[]' ]]; then
  echo "提醒：角色还挂有其他策略，将保留这些策略 $extra" >&2
fi
attached() { jq -e --arg key "$1:$2" 'index($key) != null' <<<"$bound" >/dev/null; }

step=核对同名自定义策略只允许角色查看自身权限
doc=$(jq -cn --arg resource "acs:ram:*:$account:role/wharf-cloud" '
  {Version:"1",Statement:[{Effect:"Allow",Action:["ram:ListPoliciesForRole"],Resource:[$resource]}]}')
custom=$(lookup GetPolicy --PolicyType Custom --PolicyName "$policy")
if [[ -n $custom ]]; then
  jq -e --argjson doc "$doc" '(.DefaultPolicyVersion.PolicyDocument | fromjson) == $doc' <<<"$custom" >/dev/null
fi
"#;

const CONNECT: &str = r#"step=验证签发者证书和主机名并读取证书链最后一张的指纹
address=${issuer#https://}
host=${address%%:*}
[[ $address == *:* ]] || address="$host:443"
fingerprint=$(timeout -k 5 30 openssl s_client -showcerts -verify_return_error \
  -verify_hostname "$host" -connect "$address" -servername "$host" </dev/null 2>/dev/null |
  awk '/^-----BEGIN CERTIFICATE-----/{pem=""; reading=1} reading{pem=pem $0 ORS}
    /^-----END CERTIFICATE-----/{reading=0} END{print pem}' |
  openssl x509 -noout -fingerprint -sha1 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[[ $fingerprint =~ ^[0-9a-f]{40}$ ]]

step=登记身份提供商及自定义字段
aud="wharf-aliyun-$account"
claims='[{"Name":"wharf_use","Format":"string"}]'
args=(--OIDCProviderName wharf --ClientIds "$aud" --CustomConditionClaims "$claims")
if [[ $provider == '{}' ]]; then
  ims CreateOIDCProvider "${args[@]}" --IssuerUrl "$issuer" --Fingerprints "$fingerprint" >/dev/null
else
  ims UpdateOIDCProvider "${args[@]}" >/dev/null
fi
step=回读身份提供商，确认客户端和自定义字段已登记
fingerprints=$(ims GetOIDCProvider --OIDCProviderName wharf |
  jq -er --arg iss "$issuer" --arg aud "$aud" --argjson claims "$claims" '
    .OIDCProvider | if .IssuerUrl == $iss and .ClientIds == $aud and
      (.CustomConditionClaims | fromjson) == $claims then (.Fingerprints // "")
      else error("身份提供商配置不一致，已停止") end')
step=添加当前证书指纹
if [[ ,$fingerprints, != *",$fingerprint,"* ]]; then
  ims AddFingerprintToOIDCProvider --OIDCProviderName wharf --Fingerprint "$fingerprint" >/dev/null
fi
step=移除旧证书指纹
IFS=, read -ra old <<<"$fingerprints"
for fp in "${old[@]}"; do
  if [[ $fp != "$fingerprint" ]]; then
    ims RemoveFingerprintFromOIDCProvider --OIDCProviderName wharf --Fingerprint "$fp" >/dev/null
  fi
done

step=设置角色信任策略和会话时长
trust=$(jq -cn --arg arn "$arn" --arg iss "$issuer" --arg aud "$aud" '
  {Version:"1",Statement:[{Effect:"Allow",Principal:{Federated:$arn},Action:"sts:AssumeRole",
    Condition:{StringEquals:{"oidc:iss":[$iss],"oidc:aud":[$aud],
      "oidc:sub":["wharf-cloud"],"oidc:customclaim/wharf_use":["aliyun"]}}}]}')
if [[ -z $existing ]]; then
  cloud ram CreateRole --RoleName "$role" --AssumeRolePolicyDocument "$trust" --MaxSessionDuration 3600 >/dev/null
else
  cloud ram UpdateRole --RoleName "$role" --NewAssumeRolePolicyDocument "$trust" --NewMaxSessionDuration 3600 >/dev/null
fi
step=创建只允许角色查看自身权限的策略
if [[ -z $custom ]]; then
  cloud ram CreatePolicy --PolicyName "$policy" --PolicyDocument "$doc" >/dev/null
fi
attach() {
  step="授予角色策略 $2"
  if ! attached "$1" "$2"; then
    cloud ram AttachPolicyToRole --RoleName "$role" --PolicyType "$1" --PolicyName "$2" >/dev/null
  fi
}
attach System AliyunECSReadOnlyAccess
attach Custom "$policy"
"#;

const REVOKE: &str = r#"step=确认身份提供商缺失时没有遗留角色或策略
if [[ $provider == '{}' ]]; then
  [[ -z $existing && -z $custom ]]
  echo '没有需要撤销的授权'
  exit 0
fi
step=确认角色没有其他授权
[[ $extra == '[]' ]]
if [[ -n $custom ]]; then
  step=确认自定义策略未被其他身份使用
  count=0
  if attached Custom "$policy"; then count=1; fi
  jq -e --argjson count "$count" '.Policy.AttachmentCount == $count' <<<"$custom" >/dev/null
fi
detach() {
  step="解绑角色策略 $2"
  if attached "$1" "$2"; then
    cloud ram DetachPolicyFromRole --RoleName "$role" --PolicyType "$1" --PolicyName "$2" >/dev/null
  fi
}
if [[ -n $existing ]]; then
  detach System AliyunECSReadOnlyAccess
  detach Custom "$policy"
  step=删除专用角色
  cloud ram DeleteRole --RoleName "$role" >/dev/null
fi
if [[ -n $custom ]]; then
  step=删除自定义策略的非默认版本
  versions=$(cloud ram ListPolicyVersions --PolicyType Custom --PolicyName "$policy" |
    jq -r '.PolicyVersions.PolicyVersion[] | select(.IsDefaultVersion == false) | .VersionId')
  while read -r version; do
    if [[ -n $version ]]; then
      cloud ram DeletePolicyVersion --PolicyName "$policy" --VersionId "$version" >/dev/null
    fi
  done <<<"$versions"
  step=删除自定义策略
  cloud ram DeletePolicy --PolicyName "$policy" >/dev/null
fi
step=删除身份提供商
ims DeleteOIDCProvider --OIDCProviderName wharf >/dev/null
"#;

#[cfg(test)]
mod tests {
  use super::*;

  const ACCOUNT: &str = "1234567890123456";
  const ISSUER: &str = "https://s1.example.com";

  #[test]
  fn verify_ownership_and_claims_before_granting() {
    let command = |revoke| {
      let cmd = generate(ACCOUNT, ISSUER, revoke).unwrap();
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
      for check in [
        "set -euo pipefail",
        "timeout -k 5 60 aliyun",
        "sts GetCallerIdentity",
        r#"$actual == "$account""#,
        ".IssuerUrl == $iss",
        "GetRole",
        ".Principal == {Federated:$arn}",
        "GetPolicy",
        "ListPoliciesForRole",
      ] {
        assert!(cmd.contains(check), "{check}");
      }
      cmd
    };
    let in_order = |mut cmd: &str, steps: &[&str]| {
      for &step in steps {
        cmd = cmd.split_once(step).expect(step).1;
      }
    };
    let grant = command(false);
    assert!(!grant.contains("DetachPolicyFromRole"));
    in_order(
      &grant,
      &[
        "--force --version 2019-08-15",
        "openssl s_client -showcerts -verify_return_error",
        "-verify_hostname",
        "openssl x509 -noout -fingerprint -sha1",
        "wharf-aliyun-$account",
        r#"[{"Name":"wharf_use","Format":"string"}]"#,
        "--CustomConditionClaims",
        "CreateOIDCProvider",
        "UpdateOIDCProvider",
        "GetOIDCProvider",
        "(.CustomConditionClaims | fromjson) == $claims",
        "AddFingerprintToOIDCProvider",
        "RemoveFingerprintFromOIDCProvider",
        r#"StringEquals:{"oidc:iss":[$iss],"oidc:aud":[$aud]"#,
        r#""oidc:sub":["wharf-cloud"],"oidc:customclaim/wharf_use":["aliyun"]"#,
        "CreateRole",
        "--MaxSessionDuration 3600",
        "UpdateRole",
        "--NewMaxSessionDuration 3600",
        "CreatePolicy",
        "AttachPolicyToRole",
        "attach System AliyunECSReadOnlyAccess",
        r#"attach Custom "$policy""#,
      ],
    );
    in_order(
      &command(true),
      &[
        ".Policy.AttachmentCount == $count",
        "DetachPolicyFromRole",
        "if [[ -n $existing ]]; then\n  detach System AliyunECSReadOnlyAccess",
        "DeleteRole",
        "ListPolicyVersions",
        ".IsDefaultVersion == false",
        "DeletePolicyVersion",
        "DeletePolicy ",
        "DeleteOIDCProvider",
      ],
    );
  }

  #[test]
  fn rejects_shell_input() {
    assert!(generate("1'\nWHARF", ISSUER, false).is_err());
    let bad = "https://s1.example.com$(id)";
    assert!(generate(ACCOUNT, bad, true).is_err());
  }
}
