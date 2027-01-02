//! 阿里云接入。每次换临时凭证时都以角色实际挂载的策略为准。
mod ingress;
mod power;

use std::{
  collections::{BTreeMap, BTreeSet},
  time::Duration,
};

use aws_lc_rs::{hmac, rand};
use chrono::{SecondsFormat, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use urlencoding::encode;
use wharf_api_types::cloud::{AliyunIdentity, CloudPoint};

use crate::{
  ProviderError as Error,
  error::code,
  http::{Http, limited_body},
};

type Result<T> = std::result::Result<T, Error>;
const TIMEOUT: Duration = Duration::from_secs(20);
const ALGORITHM: &str = "ACS3-HMAC-SHA256";

pub struct Session {
  http: Http,
  account: String,
  credentials: Value,
  pub granted: Vec<CloudPoint>,
  pub extra_policies: Vec<String>,
}

pub struct Inventory {
  pub granted: Vec<CloudPoint>,
  pub extra_policies: Vec<String>,
  pub instances: Vec<String>,
}

fn malformed() -> Error {
  Error::new(code::PROVIDER_RESPONSE, "阿里云响应不完整，请重试")
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
  value[key]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(malformed)
}

fn rejected(error: &Value) -> Error {
  // 错误详情可能带回签名和请求参数，只展示格式正确的错误码。
  let reason = error["Code"].as_str().filter(|s| {
    (1..=96).contains(&s.len())
      && s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
      })
  });
  let Some(reason) = reason else {
    return Error::new(code::PROVIDER_REJECTED, "阿里云请求失败");
  };
  let message = match reason {
    FINGERPRINT => {
      return Error::new(
        code::PROVIDER_REJECTED,
        "Wharf 的证书签发机构变了，请重新运行授权命令",
      )
      .with_detail(reason);
    }
    "AuthenticationFail.NoPermission" => "身份提供商未注册或未获授权",
    "AuthenticationFail.OIDCToken.AudienceNotMatch" => {
      "身份提供商的客户端 ID 不匹配"
    }
    "AuthenticationFail.OIDCToken.IssuerNotMatch" => {
      "身份提供商的签发者不匹配"
    }
    "EntityNotExist.Role" => "授权角色不存在",
    "NoPermission.NotTrusted" => "角色不信任该身份提供商",
    "NoPermission" | "Forbidden.RAM" | "NotAuthorized" => {
      "角色没有所需的权限"
    }
    _ => {
      return Error::new(
        code::PROVIDER_REJECTED,
        format!("阿里云请求失败（{reason}）"),
      );
    }
  };
  Error::new(code::AUTH_FAILED, format!("{message}（{reason}）"))
}

const FINGERPRINT: &str =
  "AuthenticationFail.OIDCToken.PublicKeyFingerprintMismatch";

// 指纹不符要重新授权，关联时不应当作仍在等待权限同步。
pub fn authorization_failed(e: &Error) -> bool {
  e.code == code::AUTH_FAILED
    || e.detail.as_deref() == Some(FINGERPRINT)
}

pub fn is_cert_changed(e: &Error) -> bool {
  e.detail.as_deref() == Some(FINGERPRINT)
}

async fn post(
  http: &Http,
  host: &str,
  limit: usize,
  request: impl FnOnce(&reqwest::Client) -> reqwest::RequestBuilder,
) -> Result<Value> {
  let interrupted =
    || Error::new(code::TIMEOUT, "阿里云请求超时或中断，请重试");
  // 出口连接失败回退直连时，两次尝试合计也不能超过 20 秒。
  tokio::time::timeout(TIMEOUT, async {
    let response = http.send(request).await.map_err(|e| {
      if e.is_connect() {
        Error::new(
          code::CONNECT_FAILED,
          format!("Wharf 连不上阿里云（{host}）"),
        )
      } else {
        interrupted()
      }
    })?;
    let status = response.status();
    let bytes = limited_body(response, limit).await.map_err(
      |err| match err {
        crate::http::BODY_READ_FAILED => interrupted(),
        _ => malformed(),
      },
    )?;
    if status.is_server_error() {
      return Err(Error::new(
        code::PROVIDER_UNAVAILABLE,
        "阿里云响应异常，请先核对执行结果",
      ));
    }
    if status.as_u16() == 429 {
      return Err(Error::new(
        code::RATE_LIMITED,
        "阿里云请求限流，请稍后重试",
      ));
    }
    let body: Value =
      serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    if !status.is_success() || !body["Code"].is_null() {
      return Err(rejected(&body));
    }
    Ok(body)
  })
  .await
  .map_err(|_| interrupted())?
}

fn timestamp() -> String {
  Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn params(fields: BTreeMap<&str, &str>) -> String {
  fields
    .into_iter()
    .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
    .collect::<Vec<_>>()
    .join("&")
}

async fn exchange(
  http: &Http,
  account: &str,
  region: &str,
  subject: &str,
) -> Result<Value> {
  let host = format!("sts.{region}.aliyuncs.com");
  let provider = format!("acs:ram::{account}:oidc-provider/wharf");
  let role = format!("acs:ram::{account}:role/wharf-cloud");
  let body = params(BTreeMap::from([
    ("OIDCProviderArn", provider.as_str()),
    ("RoleArn", role.as_str()),
    ("RoleSessionName", "wharf"),
    ("DurationSeconds", "900"),
    ("OIDCToken", subject),
  ]));
  post(http, &host, 64 * 1024, |c| {
    c.post(format!("https://{host}/"))
      .query(&[
        ("Action", "AssumeRoleWithOIDC"),
        ("Version", "2015-04-01"),
        ("Format", "JSON"),
        ("Timestamp", &timestamp()),
      ])
      .header("content-type", "application/x-www-form-urlencoded")
      .body(body)
  })
  .await
}

// RPC 的业务参数在查询串里，POST 请求体为空。
fn canonical_request(
  query: &str,
  headers: &BTreeMap<&str, &str>,
) -> (String, String) {
  let signed = headers.keys().copied().collect::<Vec<_>>().join(";");
  let mut request = format!("POST\n/\n{query}\n");
  for (name, value) in headers {
    request.push_str(&format!("{name}:{}\n", value.trim()));
  }
  let hash = headers["x-acs-content-sha256"];
  request.push_str(&format!("\n{signed}\n{hash}"));
  (request, signed)
}

fn signature(secret: &str, request: &str) -> String {
  let digest = hex::encode(Sha256::digest(request));
  let message = format!("{ALGORITHM}\n{digest}");
  let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
  hex::encode(hmac::sign(&key, message.as_bytes()).as_ref())
}

async fn rpc(
  http: &Http,
  credentials: &Value,
  host: &str,
  action: &str,
  version: &str,
  query: BTreeMap<&str, &str>,
) -> Result<Value> {
  let mut nonce = [0u8; 16];
  rand::fill(&mut nonce)
    .map_err(|_| Error::new(code::INTERNAL, "生成请求随机数失败"))?;
  let nonce = hex::encode(nonce);
  let date = timestamp();
  let hash = hex::encode(Sha256::digest([]));
  let headers = BTreeMap::from([
    ("host", host),
    ("x-acs-action", action),
    ("x-acs-content-sha256", hash.as_str()),
    ("x-acs-date", date.as_str()),
    ("x-acs-security-token", field(credentials, "SecurityToken")?),
    ("x-acs-signature-nonce", nonce.as_str()),
    ("x-acs-version", version),
  ]);
  let query = params(query);
  let (canonical, signed) = canonical_request(&query, &headers);
  let id = field(credentials, "AccessKeyId")?;
  let sig =
    signature(field(credentials, "AccessKeySecret")?, &canonical);
  let auth = format!(
    "{ALGORITHM} Credential={id},SignedHeaders={signed},Signature={sig}"
  );
  post(http, host, 8 * 1024 * 1024, |c| {
    let mut req = c
      .post(format!("https://{host}/?{query}"))
      .header("authorization", auth)
      .header("accept", "application/json");
    for (name, value) in headers {
      req = req.header(name, value);
    }
    req
  })
  .await
}

fn check_policies(
  body: &Value,
) -> Result<(Vec<CloudPoint>, Vec<String>)> {
  let mut extra = Vec::new();
  let (mut read, mut own) = (false, false);
  let mut granted = BTreeSet::new();
  let policies = &body["Policies"];
  let items = match policies.get("Policy") {
    Some(items) => items.as_array().ok_or_else(malformed)?.as_slice(),
    None
      if policies.as_object().is_some_and(|p| p.is_empty())
        || (policies.is_null() && body["RequestId"].is_string()) =>
    {
      &[]
    }
    _ => return Err(malformed()),
  };
  for policy in items {
    let name = field(policy, "PolicyName")?;
    match (field(policy, "PolicyType")?, name) {
      ("System", "AliyunECSReadOnlyAccess") => read = true,
      ("Custom", "wharf-cloud-self") => own = true,
      ("Custom", CloudPoint::ALIYUN_LEGACY_MANAGE_POLICY) => {
        granted.extend(CloudPoint::ALIYUN.iter().copied());
      }
      ("Custom", other) => {
        if let Some(point) = CloudPoint::from_aliyun_policy(other) {
          granted.insert(point);
        } else {
          extra.push(name.to_owned());
        }
      }
      _ => extra.push(name.to_owned()),
    }
  }
  if !read || !own {
    return Err(Error::new(
      code::AUTH_FAILED,
      "阿里云角色缺少只读策略或角色自查策略",
    ));
  }
  Ok((granted.into_iter().collect(), extra))
}

pub async fn open(
  account: &str,
  region: &str,
  subject: &str,
) -> Result<Session> {
  open_with(account, region, subject, false).await
}

pub async fn direct(
  account: &str,
  region: &str,
  subject: &str,
) -> Result<Session> {
  open_with(account, region, subject, true).await
}

async fn open_with(
  account: &str,
  region: &str,
  subject: &str,
  direct: bool,
) -> Result<Session> {
  if !AliyunIdentity::valid_account(account, region) {
    return Err(Error::invalid("阿里云账号或地域无效"));
  }
  let http = (if direct {
    Http::direct(TIMEOUT)
  } else {
    Http::new(TIMEOUT)
  })
  .map_err(|_| Error::new(code::INTERNAL, "无法初始化阿里云连接"))?;
  let mut response =
    exchange(&http, account, region, subject).await?;
  let credentials = response
    .get_mut("Credentials")
    .ok_or_else(malformed)?
    .take();
  let policies = rpc(
    &http,
    &credentials,
    "ram.aliyuncs.com",
    "ListPoliciesForRole",
    "2015-05-01",
    BTreeMap::from([("RoleName", "wharf-cloud")]),
  )
  .await?;
  let (granted, extra_policies) = check_policies(&policies)?;
  Ok(Session {
    http,
    account: account.into(),
    credentials,
    granted,
    extra_policies,
  })
}

pub async fn inspect(
  account: &str,
  region: &str,
  subject: &str,
) -> Result<Inventory> {
  let session = open(account, region, subject).await?;
  let host = format!("ecs.{region}.aliyuncs.com");
  let mut instances = Vec::new();
  let mut next = String::new();
  for _ in 0..100 {
    let mut query =
      BTreeMap::from([("RegionId", region), ("MaxResults", "100")]);
    if !next.is_empty() {
      query.insert("NextToken", &next);
    }
    let page = rpc(
      &session.http,
      &session.credentials,
      &host,
      "DescribeInstances",
      "2014-05-26",
      query,
    )
    .await?;
    for vm in page["Instances"]["Instance"]
      .as_array()
      .ok_or_else(malformed)?
    {
      instances.push(field(vm, "InstanceId")?.to_owned());
    }
    match &page["NextToken"] {
      Value::String(token) if !token.is_empty() => {
        next.clone_from(token)
      }
      Value::Null | Value::String(_) => {
        return Ok(Inventory {
          granted: session.granted,
          extra_policies: session.extra_policies,
          instances,
        });
      }
      _ => return Err(malformed()),
    }
  }
  Err(Error::invalid("地域内实例太多，未能完整读取列表"))
}

impl Session {
  pub fn has_point(&self, point: CloudPoint) -> bool {
    self.granted.contains(&point)
  }

  pub async fn instance(&self, id: &AliyunIdentity) -> Result<Value> {
    if !id.valid() || self.account != id.account_id {
      return Err(Error::invalid("阿里云实例标识无效"));
    }
    let ids = serde_json::json!([id.instance_id]).to_string();
    let mut page = rpc(
      &self.http,
      &self.credentials,
      &format!("ecs.{}.aliyuncs.com", id.region),
      "DescribeInstances",
      "2014-05-26",
      BTreeMap::from([
        ("RegionId", id.region.as_str()),
        ("InstanceIds", ids.as_str()),
        ("AdditionalAttributes.1", "NETWORK_PRIMARY_ENI_IP"),
      ]),
    )
    .await?;
    let [vm] = page
      .pointer_mut("/Instances/Instance")
      .and_then(Value::as_array_mut)
      .ok_or_else(malformed)?
      .as_mut_slice()
    else {
      return Err(malformed());
    };
    if field(vm, "InstanceId")? != id.instance_id
      || field(vm, "RegionId")? != id.region
    {
      return Err(malformed());
    }
    Ok(vm.take())
  }

  pub async fn ingress(
    &self,
    region: &str,
    group: &str,
  ) -> Result<(String, Vec<Value>)> {
    if !AliyunIdentity::valid_account(&self.account, region) {
      return Err(Error::invalid("阿里云地域无效"));
    }
    let host = format!("ecs.{region}.aliyuncs.com");
    let mut rules = Vec::new();
    let mut next = String::new();
    for _ in 0..10 {
      let mut query = BTreeMap::from([
        ("RegionId", region),
        ("SecurityGroupId", group),
        ("Direction", "ingress"),
        ("MaxResults", "1000"),
      ]);
      if !next.is_empty() {
        query.insert("NextToken", &next);
      }
      let mut page = rpc(
        &self.http,
        &self.credentials,
        &host,
        "DescribeSecurityGroupAttribute",
        "2014-05-26",
        query,
      )
      .await?;
      if field(&page, "SecurityGroupId")? != group
        || field(&page, "RegionId")? != region
      {
        return Err(malformed());
      }
      rules.append(
        page
          .pointer_mut("/Permissions/Permission")
          .and_then(Value::as_array_mut)
          .ok_or_else(malformed)?,
      );
      match &page["NextToken"] {
        Value::String(token) if !token.is_empty() => {
          next.clone_from(token)
        }
        Value::Null | Value::String(_) => {
          let name = page["SecurityGroupName"]
            .as_str()
            .unwrap_or_default()
            .trim();
          return Ok((name.to_owned(), rules));
        }
        _ => return Err(malformed()),
      }
    }
    Err(Error::invalid("安全组规则超过分页上限，未能完整读取"))
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[test]
  fn acs3_official_example() {
    // 阿里云《V3 版本请求体 & 签名机制》固定参数示例。
    let query = params(BTreeMap::from([
      ("RegionId", "cn-shanghai"),
      (
        "ImageId",
        "win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd",
      ),
    ]));
    let hash = hex::encode(Sha256::digest([]));
    let (canonical, _) = canonical_request(
      &query,
      &BTreeMap::from([
        ("host", "ecs.cn-shanghai.aliyuncs.com"),
        ("x-acs-action", "RunInstances"),
        ("x-acs-content-sha256", hash.as_str()),
        ("x-acs-date", "2023-10-26T10:22:32Z"),
        ("x-acs-signature-nonce", "3156853299f313e23d1673dc12e1703d"),
        ("x-acs-version", "2014-05-26"),
      ]),
    );
    assert_eq!(canonical, "POST
/
ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai
host:ecs.cn-shanghai.aliyuncs.com
x-acs-action:RunInstances
x-acs-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
x-acs-date:2023-10-26T10:22:32Z
x-acs-signature-nonce:3156853299f313e23d1673dc12e1703d
x-acs-version:2014-05-26

host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(
      signature("YourAccessKeySecret", &canonical),
      "06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
    );
  }

  #[test]
  fn only_known_authorization_errors_are_pending() {
    let error = |reason| {
      rejected(&json!({"Code": reason, "Message": "private"}))
    };
    let mismatch = error(
      "AuthenticationFail.OIDCToken.PublicKeyFingerprintMismatch",
    );
    assert!(authorization_failed(&mismatch));
    assert!(!authorization_failed(&error("Throttling.User")));
    for code in
      [code::CONNECT_FAILED, code::TIMEOUT, code::RATE_LIMITED]
    {
      assert!(!authorization_failed(&Error::new(code, "")));
    }
    assert!(authorization_failed(
      &check_policies(&json!({"Policies":{}})).unwrap_err()
    ));
    assert_eq!(mismatch.code, code::PROVIDER_REJECTED);
    assert_eq!(
      mismatch.message,
      "Wharf 的证书签发机构变了，请重新运行授权命令"
    );
    for reason in [
      "AuthenticationFail.NoPermission",
      "NoPermission.NotTrusted",
      "EntityNotExist.Role",
    ] {
      assert_eq!(error(reason).code, code::AUTH_FAILED);
    }
    assert_eq!(error("InternalError").code, code::PROVIDER_REJECTED);
    assert_eq!(error("Code?private").message, "阿里云请求失败");
  }

  #[test]
  fn point_policies_and_legacy_manage_map_to_cloud_points() {
    let body = |extra: &[(&str, &str)]| {
      let mut list = vec![
        json!({"PolicyType":"System","PolicyName":"AliyunECSReadOnlyAccess"}),
        json!({"PolicyType":"Custom","PolicyName":"wharf-cloud-self"}),
      ];
      for &(ty, name) in extra {
        list.push(json!({"PolicyType": ty, "PolicyName": name}));
      }
      json!({"Policies": {"Policy": list}})
    };
    assert_eq!(check_policies(&body(&[])).unwrap(), (vec![], vec![]));
    assert_eq!(
      check_policies(&body(&[("Custom", "wharf-cloud-manage")]))
        .unwrap(),
      (vec![CloudPoint::Power, CloudPoint::Firewall], vec![])
    );
    assert_eq!(
      check_policies(&body(&[("Custom", "wharf-cloud-power")]))
        .unwrap(),
      (vec![CloudPoint::Power], vec![])
    );
    assert_eq!(
      check_policies(&body(&[
        ("Custom", "wharf-cloud-firewall"),
        ("Custom", "user-extra"),
      ]))
      .unwrap(),
      (vec![CloudPoint::Firewall], vec!["user-extra".to_string()])
    );
  }
}
