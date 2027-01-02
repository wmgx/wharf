//! Google Compute Engine。只访问固定的 Google 地址，凭据文件不决定请求地址。
mod federation;
mod firewall;
mod power;
pub use federation::audience;
pub use firewall::{InterfaceFirewall, NetworkFirewall};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{
  rand::SystemRandom, rsa::KeyPair, signature::RSA_PKCS1_SHA256,
};
use base64::{
  Engine,
  engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use wharf_api_types::cloud::{
  CloudAddress, CloudInstance, CloudInventory, CloudOptions,
};

use crate::{
  Credentials, Discovery, ProviderError as Error, ProviderFactory,
  ProviderSet,
  error::code,
  http::{Http, limited_body},
};

const OAUTH: &str = "https://oauth2.googleapis.com/token";
const API: &str =
  "https://compute.googleapis.com/compute/v1/projects";
const INSTANCE_FIELDS: &str = "id,name,zone,machineType,status,networkInterfaces(name,accessConfigs(type,name,natIP,networkTier,setPublicPtr,securityPolicy)),labels";
const ADDRESS_FIELDS: &str = "name,address,addressType,ipVersion,region,networkTier,status,users,purpose";
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationWait {
  Done,
  NotFound,
}

pub const FACTORY: ProviderFactory = ProviderFactory {
  kind: "gcp",
  caps: crate::FactoryCaps {
    dns: false,
    tunnel: false,
    edge: false,
    compute: true,
  },
  build: |Credentials { token, .. }| {
    Ok(ProviderSet {
      compute: Some(Compute::parse(&token)?),
      ..Default::default()
    })
  },
  discover: |token| {
    Box::pin(async move {
      let session = Compute::parse(&token)?.connect(None).await?;
      session.inventory().await?;
      Ok(Discovery::default())
    })
  },
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Compute {
  ServiceAccount {
    project_id: String,
    client_email: String,
    private_key: String,
    private_key_id: String,
  },
  WharfFederation {
    project_id: String,
    project_number: String,
  },
}

pub fn project(token: &str) -> Option<String> {
  match Compute::parse(token).ok()? {
    Compute::ServiceAccount { project_id, .. }
    | Compute::WharfFederation { project_id, .. } => Some(project_id),
  }
}

pub fn valid_project(project: &str, number: &str) -> bool {
  (6..=30).contains(&project.len())
    && valid_name(project)
    && (1..=20).contains(&number.len())
    && !number.starts_with('0')
    && number.bytes().all(|b| b.is_ascii_digit())
}

fn config_error() -> Error {
  Error::invalid("Google Cloud 账号凭据无效，请重新关联账号")
}

pub fn hosts() -> &'static [&'static str] {
  wharf_api_types::egress::PRESETS
    .iter()
    .find(|(name, _, _)| *name == "gcp")
    .expect("缺少 Google Cloud 出口分组")
    .2
}

pub(super) fn network(e: &reqwest::Error, write: bool) -> Error {
  // 只显示固定的目标主机，绝不转发请求地址、代理或底层错误。
  if e.is_connect()
    && let Some(host) = e.url().and_then(|url| url.host_str())
    && hosts().contains(&host)
  {
    return Error::new(
      code::CONNECT_FAILED,
      format!("Wharf 连不上 Google Cloud（{host}）"),
    );
  }
  interrupted(write)
}

fn interrupted(write: bool) -> Error {
  Error::new(
    code::PROVIDER_UNAVAILABLE,
    if write {
      "Google Cloud 请求中断，结果不确定，请先核对云端状态"
    } else {
      "Google Cloud 响应超时，请重试"
    },
  )
}

async fn response_body(
  response: reqwest::Response,
  limit: usize,
  write: bool,
) -> Result<Vec<u8>> {
  limited_body(response, limit)
    .await
    .map_err(|err| match err {
      crate::http::BODY_READ_FAILED => interrupted(write),
      _ => malformed(),
    })
}

fn malformed() -> Error {
  Error::new(
    code::PROVIDER_RESPONSE,
    "Google Cloud 响应不完整，请刷新后核对",
  )
}

fn operation_result(op: &str, operation: &Value) -> Result<()> {
  if operation["error"].is_null()
    && operation["httpErrorStatusCode"].is_null()
  {
    return Ok(());
  }
  // API 返回的错误详情可能包含请求内容，只展示厂商错误码。
  let reason = operation["error"]["errors"][0]["code"]
    .as_str()
    .filter(|s| {
      s.len() < 100
        && s.bytes().all(|b| {
          b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()
        })
    })
    .unwrap_or("ERROR");
  Err(Error::new(
    code::PROVIDER_REJECTED,
    format!("Google Cloud 操作 {op} 失败（{reason}）"),
  ))
}

fn rejected(status: u16) -> Error {
  match status {
    401 | 403 => Error::new(
      code::AUTH_FAILED,
      format!(
        "Google Cloud 拒绝访问（HTTP {status}），请检查授权和计算服务是否已启用"
      ),
    ),
    429 => Error::new(
      code::RATE_LIMITED,
      "Google Cloud 请求过多或配额不足",
    ),
    500..=599 => Error::new(
      code::PROVIDER_UNAVAILABLE,
      format!(
        "Google Cloud 暂不可用（HTTP {status}），请核对云端状态"
      ),
    ),
    _ => Error::new(
      code::PROVIDER_REJECTED,
      format!("Google Cloud 请求失败（HTTP {status}）"),
    ),
  }
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
  v[key]
    .as_str()
    .filter(|s| !s.is_empty())
    .ok_or_else(malformed)
}

pub fn valid_name(s: &str) -> bool {
  (1..=63).contains(&s.len())
    && s.as_bytes()[0].is_ascii_lowercase()
    && !s.ends_with('-')
    && s.bytes().all(|c| {
      c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'
    })
}

fn name(s: &str) -> Result<&str> {
  if !valid_name(s) {
    return Err(Error::invalid("Google Cloud 资源名称格式不正确"));
  }
  Ok(s)
}

pub(super) fn valid_operation_name(op: &str) -> Result<&str> {
  if op.is_empty()
    || op.len() > 256
    || !op
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  {
    return Err(malformed());
  }
  Ok(op)
}

pub fn operation_name(op: &Value) -> Result<&str> {
  valid_operation_name(field(op, "name")?)
}

pub fn region(zone: &str) -> Result<&str> {
  name(zone)?
    .rsplit_once('-')
    .map(|(r, _)| r)
    .ok_or_else(|| Error::invalid("可用区格式不正确"))
}

fn tail<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
  name(field(v, key)?.rsplit('/').next().ok_or_else(malformed)?)
}

impl Compute {
  pub fn parse(raw: &str) -> Result<Self> {
    let c: Self =
      serde_json::from_str(raw).map_err(|_| config_error())?;
    let valid = match &c {
      Self::ServiceAccount {
        project_id,
        client_email,
        private_key_id,
        ..
      } => {
        valid_name(project_id)
          && client_email.ends_with(".gserviceaccount.com")
          && !private_key_id.is_empty()
      }
      Self::WharfFederation {
        project_id,
        project_number,
      } => valid_project(project_id, project_number),
    };
    if !valid {
      return Err(config_error());
    }
    Ok(c)
  }

  pub async fn connect(
    self,
    subject: Option<&str>,
  ) -> Result<Session> {
    let (project_id, client_email, private_key_id, private_key) =
      match self {
        Self::WharfFederation {
          project_id,
          project_number,
        } => {
          return federation::exchange(
            project_id,
            &project_number,
            subject.ok_or_else(config_error)?,
          )
          .await;
        }
        Self::ServiceAccount {
          project_id,
          client_email,
          private_key_id,
          private_key,
        } => (project_id, client_email, private_key_id, private_key),
      };
    let pem = private_key
      .lines()
      .filter(|s| !s.starts_with("-----"))
      .collect::<String>();
    let der = STANDARD.decode(pem).map_err(|_| config_error())?;
    let pair =
      KeyPair::from_pkcs8(&der).map_err(|_| config_error())?;
    let now = SystemTime::now()
      .duration_since(UNIX_EPOCH)
      .map_err(|_| Error::invalid("请检查系统时钟"))?
      .as_secs();
    let header =
      json!({"alg":"RS256","typ":"JWT","kid":private_key_id});
    let claims = json!({
      "iss":client_email, "aud":OAUTH,
      "scope":"https://www.googleapis.com/auth/compute https://www.googleapis.com/auth/iam.test",
      "iat":now, "exp":now+3600
    });
    let encode = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let raw = format!("{}.{}", encode(header), encode(claims));
    let mut sig = vec![0; pair.public_modulus_len()];
    pair
      .sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        raw.as_bytes(),
        &mut sig,
      )
      .map_err(|_| config_error())?;
    let assertion = format!("{raw}.{}", URL_SAFE_NO_PAD.encode(sig));
    let http = Http::new(Duration::from_secs(20))
      .map_err(|e| network(&e, false))?;
    let request = format!(
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
    );
    let response = http
      .send(|c| {
        c.post(OAUTH)
          .header("content-type", "application/x-www-form-urlencoded")
          .body(request)
      })
      .await
      .map_err(|e| network(&e, false))?;
    if !response.status().is_success() {
      return Err(Error::new(
        code::AUTH_FAILED,
        "Google Cloud 鉴权失败，请检查服务账号密钥和系统时钟",
      ));
    }
    let bytes = response_body(response, 64 * 1024, false).await?;
    let body: Value =
      serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    Ok(Session {
      project: project_id,
      bearer: field(&body, "access_token")?.to_owned(),
      http,
      api_base: None,
      federation: false,
    })
  }
}

#[derive(Clone)]
pub struct Session {
  pub project: String,
  pub federation: bool,
  bearer: String,
  http: Http,
  api_base: Option<String>,
}

impl Session {
  #[doc(hidden)]
  pub fn loopback_for_test(
    project: impl Into<String>,
    base_url: &str,
    bearer: impl Into<String>,
  ) -> Result<Self> {
    let rest = base_url
      .strip_prefix("http://127.0.0.1:")
      .ok_or_else(config_error)?;
    let port = rest.split('/').next().unwrap_or_default();
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
      return Err(config_error());
    }
    let http = Http::direct(Duration::from_secs(20))
      .map_err(|e| network(&e, false))?;
    Ok(Self {
      project: project.into(),
      federation: true,
      bearer: bearer.into(),
      http,
      api_base: Some(base_url.trim_end_matches('/').to_owned()),
    })
  }

  async fn request(
    &self,
    method: Method,
    path: &str,
    query: &[(&str, &str)],
    body: Option<&Value>,
  ) -> Result<Option<Value>> {
    let get = method == Method::GET;
    let url = match &self.api_base {
      Some(base) => {
        format!("{base}/compute/v1/projects/{}/{path}", self.project)
      }
      None => format!("{API}/{}/{path}", self.project),
    };
    let response = self
      .http
      .send(|c| {
        let r = c
          .request(method, url)
          .bearer_auth(&self.bearer)
          .query(query);
        if let Some(body) = body {
          r.json(body)
        } else {
          r
        }
      })
      .await
      .map_err(|e| network(&e, !get))?;
    let status = response.status();
    if get && status.as_u16() == 404 {
      return Ok(None);
    }
    if !status.is_success() {
      return Err(rejected(status.as_u16()));
    }
    let bytes =
      response_body(response, 8 * 1024 * 1024, !get).await?;
    serde_json::from_slice(&bytes)
      .map(Some)
      .map_err(|_| malformed())
  }

  /// 分页时保留每一页的字段限制。聚合列表有缺区时不能把静态地址当成临时地址。
  async fn list(
    &self,
    path: &str,
    fields: &str,
    resource: Option<&str>,
  ) -> Result<Vec<Value>> {
    let fields = match resource {
      Some(r) => {
        format!("nextPageToken,unreachables,items/*/{r}({fields})")
      }
      None => format!("nextPageToken,items({fields})"),
    };
    let mut rows = Vec::new();
    let mut page = String::new();
    for _ in 0..100 {
      let mut query = vec![("fields", fields.as_str())];
      if !page.is_empty() {
        query.push(("pageToken", &page));
      }
      let mut v = self
        .request(Method::GET, path, &query, None)
        .await?
        .ok_or_else(malformed)?;
      if v["unreachables"].as_array().is_some_and(|r| !r.is_empty()) {
        return Err(malformed());
      }
      if let Some(key) = resource {
        if let Some(items) = v["items"].as_object_mut() {
          for scope in items.values_mut() {
            if let Some(entries) = scope[key].as_array_mut() {
              rows.append(entries);
            }
          }
        }
      } else if let Some(items) = v["items"].as_array_mut() {
        rows.append(items);
      }
      match v["nextPageToken"].as_str().filter(|p| !p.is_empty()) {
        Some(p) => page = p.to_owned(),
        None => return Ok(rows),
      }
    }
    Err(Error::invalid("项目资源太多，未能完整读取列表"))
  }

  pub async fn options(
    &self,
    zone: Option<&str>,
  ) -> Result<CloudOptions> {
    let mut out = CloudOptions::default();
    if let Some(zone) = zone {
      let region = region(zone)?;
      let types_path = format!("zones/{zone}/machineTypes");
      let nets_path = format!("regions/{region}/subnetworks");
      let (types, nets) = tokio::try_join!(
        self.list(&types_path, "name,deprecated,architecture", None),
        self.list(&nets_path, "name,purpose,stackType", None)
      )?;
      for t in types {
        let n = field(&t, "name")?;
        if t["deprecated"].is_null()
          && t["architecture"] != "ARM64"
          && ["e2-", "n1-", "n2-", "n2d-", "c2-", "c2d-", "t2d-"]
            .iter()
            .any(|p| n.starts_with(p))
        {
          out.machine_types.push(n.into());
        }
      }
      for net in nets {
        if matches!(
          net["purpose"].as_str(),
          None | Some("PRIVATE" | "PRIVATE_RFC_1918")
        ) && net["stackType"] != "IPV6_ONLY"
        {
          out.subnets.push(field(&net, "name")?.into());
        }
      }
      out.machine_types.sort();
      out.subnets.sort();
    } else {
      for z in
        self.list("zones", "name,status,deprecated", None).await?
      {
        if z["status"] == "UP" && z["deprecated"].is_null() {
          out.zones.push(field(&z, "name")?.into());
        }
      }
      out.zones.sort();
    }
    Ok(out)
  }

  pub async fn inventory(&self) -> Result<CloudInventory> {
    let (instances, addresses) = tokio::try_join!(
      self.list(
        "aggregated/instances",
        INSTANCE_FIELDS,
        Some("instances")
      ),
      self.list(
        "aggregated/addresses",
        ADDRESS_FIELDS,
        Some("addresses")
      )
    )?;
    let mut addresses = addresses
      .iter()
      .filter_map(parse_address)
      .collect::<Result<Vec<_>>>()?;
    let mut instances = instances
      .iter()
      .map(|v| {
        let mut vm = parse_instance(v)?.view;
        vm.static_name = addresses
          .iter()
          .find(|a| Some(&a.ip) == vm.ip.as_ref())
          .map(|a| a.name.clone());
        Ok(vm)
      })
      .collect::<Result<Vec<_>>>()?;
    instances
      .sort_by(|a, b| (&a.zone, &a.name).cmp(&(&b.zone, &b.name)));
    addresses.sort_by(|a, b| {
      (&a.region, &a.name).cmp(&(&b.region, &b.name))
    });
    Ok(CloudInventory {
      project: self.project.clone(),
      instances,
      addresses,
    })
  }

  pub async fn instance(
    &self,
    zone: &str,
    vm: &str,
  ) -> Result<Option<Instance>> {
    let path =
      format!("zones/{}/instances/{}", name(zone)?, name(vm)?);
    self
      .request(
        Method::GET,
        &path,
        &[("fields", INSTANCE_FIELDS)],
        None,
      )
      .await?
      .as_ref()
      .map(parse_instance)
      .transpose()
  }

  pub async fn regional_addresses(
    &self,
    region: &str,
  ) -> Result<Vec<CloudAddress>> {
    self
      .list(
        &format!("regions/{}/addresses", name(region)?),
        ADDRESS_FIELDS,
        None,
      )
      .await?
      .iter()
      .filter_map(parse_address)
      .collect()
  }

  pub async fn address(
    &self,
    region: &str,
    address: &str,
  ) -> Result<Option<CloudAddress>> {
    let path = format!(
      "regions/{}/addresses/{}",
      name(region)?,
      name(address)?
    );
    let value = self
      .request(
        Method::GET,
        &path,
        &[("fields", ADDRESS_FIELDS)],
        None,
      )
      .await?;
    value
      .as_ref()
      .map(|v| {
        parse_address(v).unwrap_or_else(|| {
          Err(Error::invalid("地址不是可用的区域公网 IPv4"))
        })
      })
      .transpose()
  }

  pub async fn join_hash(
    &self,
    zone: &str,
    vm: &str,
  ) -> Result<Option<String>> {
    let path = format!(
      "zones/{}/instances/{}/getGuestAttributes",
      name(zone)?,
      name(vm)?
    );
    let Some(value) = self
      .request(
        Method::GET,
        &path,
        &[("queryPath", "wharf/join")],
        None,
      )
      .await?
    else {
      return Ok(None);
    };
    Ok(
      value["queryValue"]["items"]
        .as_array()
        .and_then(|items| {
          items.iter().find(|item| {
            item["namespace"] == "wharf" && item["key"] == "join"
          })
        })
        .and_then(|item| item["value"].as_str())
        .filter(|s| {
          s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map(str::to_owned),
    )
  }

  pub async fn get_operation(
    &self,
    scope: &str,
    op: &str,
  ) -> Result<Option<Value>> {
    let op = valid_operation_name(op)?;
    self
      .request(
        Method::GET,
        &format!("{scope}/operations/{op}"),
        &[],
        None,
      )
      .await
  }

  pub async fn wait_operation_status(
    &self,
    scope: &str,
    op: &str,
    initial: Option<Value>,
    limit: Duration,
    progress: &(dyn Fn(String) + Sync),
  ) -> Result<OperationWait> {
    let op = valid_operation_name(op)?;
    let (interval, retry) = if self.api_base.is_some() {
      (Duration::from_millis(20), Duration::from_millis(30))
    } else {
      (Duration::from_secs(2), Duration::from_secs(3))
    };
    progress(format!("Google Cloud 操作 {scope}/{op}"));
    let path = format!("{scope}/operations/{op}");
    let mut operation = initial;
    let mut not_found = 0u8;
    let poll = async {
      loop {
        if let Some(current) = &operation {
          if current["status"] == "DONE" {
            return operation_result(op, current)
              .map(|()| OperationWait::Done);
          }
          tokio::time::sleep(interval).await;
        }
        // 查询失败时只重读同一操作，避免把短暂断网当作云端执行失败。
        match self.request(Method::GET, &path, &[], None).await {
          Ok(Some(value)) => {
            not_found = 0;
            operation = Some(value);
          }
          Ok(None) => {
            not_found += 1;
            if not_found >= 3 {
              return Ok(OperationWait::NotFound);
            }
            tokio::time::sleep(interval).await;
          }
          Err(e) if e.code == code::AUTH_FAILED => return Err(e),
          Err(e)
            if matches!(
              e.code,
              code::CONNECT_FAILED
                | code::PROVIDER_UNAVAILABLE
                | code::RATE_LIMITED
            ) =>
          {
            tokio::time::sleep(retry).await;
          }
          Err(_) => {
            return Err(Error::new(
              code::PROVIDER_UNAVAILABLE,
              format!(
                "无法查询 Google Cloud 操作 {op} 的结果，请核对云端状态"
              ),
            ));
          }
        }
      }
    };
    tokio::time::timeout(limit, poll).await.map_err(|_| {
      Error::new(code::TIMEOUT, format!("操作 {op} 超时，结果待核对"))
    })?
  }

  pub async fn wait_operation(
    &self,
    scope: &str,
    op: &str,
    initial: Option<Value>,
    limit: Duration,
    progress: &(dyn Fn(String) + Sync),
  ) -> Result<()> {
    match self
      .wait_operation_status(scope, op, initial, limit, progress)
      .await?
    {
      OperationWait::Done => Ok(()),
      OperationWait::NotFound => Err(Error::new(
        code::PROVIDER_UNAVAILABLE,
        format!(
          "无法查询 Google Cloud 操作 {op}（HTTP 404），请核对云端状态"
        ),
      )),
    }
  }

  /// 等待对应区域或可用区的操作。DONE 也可能带有失败原因。
  async fn mutate(
    &self,
    scope: &str,
    resource: &str,
    params: &[(&str, &str)],
    body: Option<Value>,
    request_id: &str,
    progress: &(dyn Fn(String) + Sync),
  ) -> Result<()> {
    let mut query = params.to_vec();
    query.push(("requestId", request_id));
    let operation = self
      .request(
        Method::POST,
        &format!("{scope}/{resource}"),
        &query,
        body.as_ref(),
      )
      .await?
      .ok_or_else(malformed)?;
    let op = operation_name(&operation)?.to_string();
    self
      .wait_operation(
        scope,
        &op,
        Some(operation),
        Duration::from_secs(240),
        progress,
      )
      .await
  }

  pub async fn reserve(
    &self,
    addr: &CloudAddress,
    request_id: &str,
    progress: &(dyn Fn(String) + Sync),
  ) -> Result<()> {
    let mut body = json!({
      "name":name(&addr.name)?, "networkTier":addr.tier,
      "addressType":"EXTERNAL"
    });
    if !addr.ip.is_empty() {
      body["address"] = json!(addr.ip);
    }
    self
      .mutate(
        &format!("regions/{}", name(&addr.region)?),
        "addresses",
        &[],
        Some(body),
        request_id,
        progress,
      )
      .await
  }

  /// 保留原网卡、配置名和网络等级。Google 要求先卸载已有配置。
  pub async fn access(
    &self,
    vm: &Instance,
    ip: Option<&str>,
    request_id: &str,
    progress: &(dyn Fn(String) + Sync),
  ) -> Result<()> {
    let mut params = vec![("networkInterface", vm.nic.as_str())];
    let (action, body) = if let Some(ip) = ip {
      (
        "addAccessConfig",
        Some(json!({
          "name":vm.config, "type":"ONE_TO_ONE_NAT",
          "networkTier":vm.view.tier, "natIP":ip
        })),
      )
    } else {
      params.push(("accessConfig", vm.config.as_str()));
      ("deleteAccessConfig", None)
    };
    self
      .mutate(
        &format!("zones/{}", name(&vm.view.zone)?),
        &format!("instances/{}/{action}", name(&vm.view.name)?),
        &params,
        body,
        request_id,
        progress,
      )
      .await
  }

  pub async fn create(
    &self,
    request: &Create<'_>,
    request_id: &str,
    progress: &(dyn Fn(String) + Sync),
  ) -> Result<()> {
    let zone = name(request.zone)?;
    let body = json!({
      "name":name(request.name)?,
      "machineType":format!("zones/{zone}/machineTypes/{}",name(request.machine_type)?),
      "labels":{"wharf-request":request_id},
      "disks":[{"boot":true,"autoDelete":true,"initializeParams":{
        "sourceImage":"projects/debian-cloud/global/images/family/debian-12",
        "diskType":format!("zones/{zone}/diskTypes/pd-balanced"),"diskSizeGb":"20"}}],
      "networkInterfaces":[{
        "subnetwork":format!("projects/{}/regions/{}/subnetworks/{}",self.project,region(zone)?,name(request.subnet)?),
        "accessConfigs":[{"name":"External NAT","type":"ONE_TO_ONE_NAT","networkTier":"PREMIUM"}]
      }],
      "serviceAccounts":[],
      "metadata":{"items":[
        {"key":"enable-guest-attributes","value":"TRUE"},
        {"key":"startup-script","value":request.script}
      ]}
    });
    self
      .mutate(
        &format!("zones/{zone}"),
        "instances",
        &[],
        Some(body),
        request_id,
        progress,
      )
      .await
  }
}

pub struct Create<'a> {
  pub zone: &'a str,
  pub name: &'a str,
  pub machine_type: &'a str,
  pub subnet: &'a str,
  pub script: &'a str,
}

#[derive(
  Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize,
)]
pub struct Instance {
  pub view: CloudInstance,
  pub nic: String,
  pub config: String,
  pub request: Option<String>,
}

fn parse_instance(v: &Value) -> Result<Instance> {
  let mut configs = v["networkInterfaces"]
    .as_array()
    .into_iter()
    .flatten()
    .flat_map(|nic| {
      nic["accessConfigs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(move |config| (nic, config))
    });
  let (nic, config) =
    configs.next().unwrap_or((&Value::Null, &Value::Null));
  let ip = config["natIP"]
    .as_str()
    .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
  let tier = config["networkTier"].as_str();
  let blocked = if v["status"] != "RUNNING" {
    Some("实例未运行")
  } else if configs.next().is_some() {
    Some("有多个公网配置")
  } else if ip.is_none() || config["type"] != "ONE_TO_ONE_NAT" {
    Some("无可换绑的公网 IPv4")
  } else if config["setPublicPtr"] == true {
    Some("已设置反向解析")
  } else if config["securityPolicy"]
    .as_str()
    .is_some_and(|s| !s.is_empty())
  {
    Some("公网配置关联了安全策略")
  } else if !matches!(tier, Some("STANDARD" | "PREMIUM")) {
    Some("网络等级未知")
  } else {
    None
  };
  Ok(Instance {
    view: CloudInstance {
      id: field(v, "id")?.into(),
      name: field(v, "name")?.into(),
      zone: tail(v, "zone")?.into(),
      machine_type: field(v, "machineType")?
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .into(),
      status: field(v, "status")?.into(),
      server: None,
      ip: ip.map(|i| i.to_string()),
      tier: tier.map(str::to_string),
      static_name: None,
      blocked: blocked.map(str::to_string),
    },
    nic: nic["name"].as_str().unwrap_or_default().into(),
    config: config["name"].as_str().unwrap_or_default().into(),
    request: v["labels"]["wharf-request"]
      .as_str()
      .map(str::to_string),
  })
}

fn parse_address(v: &Value) -> Option<Result<CloudAddress>> {
  if v["addressType"] != "EXTERNAL"
    || v["region"].is_null()
    || v["ipVersion"] == "IPV6"
    || !matches!(
      v["purpose"].as_str(),
      None | Some("" | "GCE_ENDPOINT")
    )
  {
    return None;
  }
  let ip =
    v["address"].as_str()?.parse::<std::net::Ipv4Addr>().ok()?;
  Some((|| {
    let status = field(v, "status")?;
    if status == "RESERVED"
      && v["users"].as_array().is_some_and(|a| !a.is_empty())
    {
      return Err(malformed());
    }
    Ok(CloudAddress {
      name: name(field(v, "name")?)?.into(),
      region: tail(v, "region")?.into(),
      tier: field(v, "networkTier")?.into(),
      ip: ip.to_string(),
      status: status.into(),
    })
  })())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn uses_the_interface_that_owns_the_public_ip() {
    let vm = parse_instance(&json!({
      "id":"123", "name":"s1", "zone":"zones/us-west1-a",
      "machineType":"machineTypes/e2-small", "status":"RUNNING",
      "networkInterfaces":[{"name":"nic0"},{"name":"nic1","accessConfigs":[{
        "name":"public", "type":"ONE_TO_ONE_NAT", "natIP":"203.0.113.7",
        "networkTier":"STANDARD"
      }]}]
    })).unwrap();
    assert_eq!((&*vm.nic, &*vm.config), ("nic1", "public"));
    assert_eq!(vm.view.tier.as_deref(), Some("STANDARD"));
    assert!(vm.view.blocked.is_none());
  }

  #[test]
  fn completed_operation_can_fail_without_exposing_response_body() {
    let operation = json!({"status":"DONE", "error":{"errors":[{
      "code":"QUOTA_EXCEEDED", "message":"private payload"
    }]}});
    let err = operation_result("op", &operation).unwrap_err();
    assert!(err.message.contains("QUOTA_EXCEEDED"));
    assert!(!err.message.contains("private payload"));
  }
}
