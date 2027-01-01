//! 仅生成 Cloud Shell 命令。任何写入前先核对已有资源的归属。
use super::{aliyun::Level, connect::validate_issuer};
use wharf_api_types::ApiError;

pub(super) fn generate(
  account: &str,
  issuer: &str,
  target: Option<Level>,
) -> Result<String, ApiError> {
  if !(1..=32).contains(&account.len())
    || !account.bytes().all(|b| b.is_ascii_digit())
  {
    return Err(ApiError::invalid("阿里云账号 ID 不正确"));
  }
  validate_issuer(issuer)?;
  let (purpose, script) = match target {
    Some(Level::Read) => (
      "授权 Wharf 查看阿里云服务器，移除管理权限",
      format!("{CONNECT}{CLEANUP}remove_manage\n"),
    ),
    Some(Level::Manage) => (
      "授权 Wharf 管理入方向规则和开关机",
      format!("{CONNECT}{MANAGE}"),
    ),
    None => (
      "撤销 Wharf 授权，删除专用角色、策略和身份提供商",
      format!("{CLEANUP}{REVOKE}"),
    ),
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
manage=wharf-cloud-manage
for tool in aliyun jq openssl timeout; do
  command -v "$tool" >/dev/null || { echo "未安装 ${tool}，请在阿里云 Cloud Shell 中运行" >&2; exit 1; }
done
step=核对阿里云账号
errors=$(mktemp)
# 70 表示已打印过脱敏的 CLI 错误。
trap 'rc=$?; rm -f -- "$errors"; if (( rc && rc != 70 )); then echo "Wharf 失败：$step" >&2; fi' EXIT
cloud() {
  local result details code request hint
  # CLI 成功时也可能在标准错误输出提示，不能混进 JSON。
  if result=$(timeout -k 5 60 aliyun "$@" </dev/null 2>"$errors"); then
    printf '%s\n' "$result"
    return
  fi
  result="$(<"$errors")"$'\n'"$result"
  result=${result#$'\n'}
  details=$(jq -Rrs '
    def field($key):
      ((fromjson? | objects | .[$key]) //
       capture("(?i)(?:\\A|\\n)[ \\t]*" + $key + ":[ \\t]*(?<v>[A-Za-z0-9_.-]+)[ \\t\\r]*(?:\\n|\\z)").v) |
      strings | select(test("\\A[A-Za-z0-9_.-]{1,96}\\z"));
    [(field("Code") // field("ErrorCode") // ""), (field("RequestId") // "")] | join("|")' <<<"$result")
  code=${details%%|*}
  request=${details#*|}
  # 只有查询对应资源时明确返回不存在，才能按缺失继续。
  if [[ $1 == ram && ( $2 == GetRole || $2 == GetPolicy ) && $code == "EntityNotExist.${2#Get}" ]]; then
    return 3
  fi
  case "$code" in
    Forbidden*|NoPermission*|NotAuthorized*|AccessDenied*) hint='当前登录身份没有 RAM 管理权限，请换主账号或有权限的账号登录' ;;
    *) hint='请稍后重试，仍失败请联系阿里云支持'
       if [[ $2 == GetCallerIdentity ]]; then hint='请确认阿里云 CLI 已登录，重新登录后重试'; fi ;;
  esac
  if [[ -z $code ]]; then
    code=$(jq -Rr 'gsub("[[:cntrl:]]"; "") |
      sub("(?i)(AccessKeyId|SecurityToken|Signature).*"; "***") | .[:200]' <<<"${result%%$'\n'*}")
  fi
  printf 'Wharf 失败：%s，%s%s。%s\n' "$step" "${code:-阿里云 CLI 调用失败}" "${request:+ RequestId=$request}" "$hint" >&2
  return 70
}
ims() { cloud ims "$@" --force --version 2019-08-15 --endpoint ims.aliyuncs.com --method POST --secure; }
identity=$(cloud sts GetCallerIdentity)
actual=$(jq -er '.AccountId' <<<"$identity")
[[ $actual == "$account" ]] || { echo '账号 ID 不匹配，已停止' >&2; exit 1; }

# 列表可以为空，但有下一页或格式异常时不能继续。
items() {
  jq -sce --arg key "$1" --arg item "$2" '
    select(length == 1) | .[0] | objects | select(.Code == null) |
    if .IsTruncated == true then error("列表被截断，已停止") else .[$key] end |
    if . == null or . == {} or . == {($item):null} then [] else .[$item] | arrays end'
}
step=核对身份提供商及签发者
result=$(ims ListOIDCProviders --MaxItems 100)
provider=$(items OIDCProviders OIDCProvider <<<"$result" | jq -ce '
  select(all(.[]; .OIDCProviderName | type == "string" and length > 0)) |
  map(select(.OIDCProviderName == "wharf")) | select(length <= 1) | .[0] // {}')
if [[ $provider != '{}' ]]; then
  jq -e --arg iss "$issuer" '.IssuerUrl == $iss' <<<"$provider" >/dev/null ||
    { echo '此账号已关联其他 Wharf，已停止' >&2; exit 1; }
fi

lookup() {
  local kind=${1#Get} result
  if result=$(cloud ram "$@"); then
    jq -sce --arg kind "$kind" 'select(length == 1) | .[0] | select(.[$kind] != null)' <<<"$result"
  else
    [[ $? == 3 ]] || return 70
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
  result=$(cloud ram ListPoliciesForRole --RoleName "$role")
  bound=$(items Policies Policy <<<"$result" | jq -ce 'map(.PolicyType + ":" + .PolicyName)')
fi
extra=$(jq -c '. - ["System:AliyunECSReadOnlyAccess","Custom:wharf-cloud-self","Custom:wharf-cloud-manage"]' <<<"$bound")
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
step=核对同名管理策略的动作与账号范围
manage_doc=$(jq -cn --arg ecs "acs:ecs:*:$account" '
  {Version:"1",Statement:[
    {Effect:"Allow",Action:["ecs:AuthorizeSecurityGroup","ecs:RevokeSecurityGroup","ecs:ModifySecurityGroupRule"],
      Resource:[$ecs + ":securitygroup/*"]},
    {Effect:"Allow",Action:["ecs:StartInstance","ecs:StopInstance","ecs:RebootInstance"],
      Resource:[$ecs + ":instance/*"]}
  ]}')
managed=$(lookup GetPolicy --PolicyType Custom --PolicyName "$manage")
if [[ -n $managed ]]; then
  jq -e --argjson doc "$manage_doc" '(.DefaultPolicyVersion.PolicyDocument | fromjson) == $doc' <<<"$managed" >/dev/null ||
    { echo "同名策略 $manage 内容不符，已停止" >&2; exit 1; }
  step=确认管理策略未被其他身份使用
  count=0
  if attached Custom "$manage"; then count=1; fi
  jq -e --argjson count "$count" '.Policy.AttachmentCount == $count' <<<"$managed" >/dev/null
elif attached Custom "$manage"; then
  echo '管理策略状态不一致，请稍后重试' >&2
  exit 1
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
result=$(ims GetOIDCProvider --OIDCProviderName wharf)
fingerprints=$(jq -er --arg iss "$issuer" --arg aud "$aud" --argjson claims "$claims" '
    .OIDCProvider | if .IssuerUrl == $iss and .ClientIds == $aud and
      (.CustomConditionClaims | fromjson) == $claims then (.Fingerprints // "")
      else error("身份提供商配置不一致，已停止") end' <<<"$result")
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

const MANAGE: &str = r#"step=创建管理策略
if [[ -z $managed ]]; then
  cloud ram CreatePolicy --PolicyName "$manage" --PolicyDocument "$manage_doc" >/dev/null
fi
attach Custom "$manage"
"#;

const CLEANUP: &str = r#"detach() {
  step="解绑角色策略 $2"
  if attached "$1" "$2"; then
    cloud ram DetachPolicyFromRole --RoleName "$role" --PolicyType "$1" --PolicyName "$2" >/dev/null
  fi
}
delete_policy() {
  local policy=$1 result versions version
  step="删除策略 $policy 的非默认版本"
  result=$(cloud ram ListPolicyVersions --PolicyType Custom --PolicyName "$policy")
  versions=$(items PolicyVersions PolicyVersion <<<"$result" |
    jq -r '.[] | select(.IsDefaultVersion == false) | .VersionId')
  while read -r version; do
    if [[ -n $version ]]; then
      cloud ram DeletePolicyVersion --PolicyName "$policy" --VersionId "$version" >/dev/null
    fi
  done <<<"$versions"
  step="删除策略 $policy"
  cloud ram DeletePolicy --PolicyName "$policy" >/dev/null
}
remove_manage() {
  if [[ -n $managed ]]; then
    detach Custom "$manage"
    delete_policy "$manage"
  fi
}
"#;

const REVOKE: &str = r#"step=确认身份提供商缺失时没有遗留角色或策略
if [[ $provider == '{}' ]]; then
  [[ -z $existing && -z $custom && -z $managed ]]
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
remove_manage
if [[ -n $existing ]]; then
  detach System AliyunECSReadOnlyAccess
  detach Custom "$policy"
  step=删除专用角色
  cloud ram DeleteRole --RoleName "$role" >/dev/null
fi
if [[ -n $custom ]]; then
  delete_policy "$policy"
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
    let command = |target| {
      let cmd = generate(ACCOUNT, ISSUER, target).unwrap();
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
        r#"timeout -k 5 60 aliyun "$@" </dev/null 2>"$errors""#,
        "sts GetCallerIdentity",
        "当前登录身份没有 RAM 管理权限",
        "AccessKeyId|SecurityToken|Signature",
        "RequestId",
        ".IsTruncated == true",
        "items OIDCProviders OIDCProvider",
        "items Policies Policy",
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
    let grant = command(Some(Level::Manage));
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
        r#"attach Custom "$manage""#,
      ],
    );
    let read = command(Some(Level::Read));
    assert!(read.contains("\nremove_manage\n"));
    assert!(!read.contains(r#"attach Custom "$manage""#));
    in_order(
      &command(None),
      &[
        ".Policy.AttachmentCount == $count",
        "DetachPolicyFromRole",
        "ListPolicyVersions",
        "items PolicyVersions PolicyVersion",
        ".IsDefaultVersion == false",
        "DeletePolicyVersion",
        "DeletePolicy ",
        "\nremove_manage\n",
        "if [[ -n $existing ]]; then\n  detach System AliyunECSReadOnlyAccess",
        "DeleteRole",
        r#"delete_policy "$policy""#,
        "DeleteOIDCProvider",
      ],
    );
  }

  #[test]
  fn rejects_shell_input() {
    assert!(
      generate("1'\nWHARF", ISSUER, Some(Level::Read)).is_err()
    );
    let bad = "https://s1.example.com$(id)";
    assert!(generate(ACCOUNT, bad, None).is_err());
  }
}
