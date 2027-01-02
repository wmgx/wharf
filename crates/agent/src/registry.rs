//! 查镜像标签当前对应的 digest 和平台，只读清单和镜像配置，不拉镜像层。
//! 按镜像源顺序尝试（和拉取一样），匿名 token；要登录的私有仓库查不到。

use std::time::Duration;

use reqwest::{StatusCode, header};
use serde_json::Value;
use tokio::time::Instant;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{PullPolicy, RegistryCred, ResolveImages, ResolvedImage},
  spec::SemverTag as Version,
};

use crate::{docker::split_image, exec::Ctx};

/// 每次 registry 请求的超时。
const ATTEMPT: Duration = Duration::from_secs(20);
const CLASSIFY_404: Duration = Duration::from_secs(3);
const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// 多架构镜像返回索引的 digest，和 `docker pull` 记下的一致。
const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
  application/vnd.docker.distribution.manifest.list.v2+json, \
  application/vnd.docker.distribution.manifest.v2+json, \
  application/vnd.oci.image.manifest.v1+json";

/// 镜像源直连；原仓库和 dockerd 拉镜像一样走代理（经出口时是本机的分流代理）。
struct Clients {
  direct: reqwest::Client,
  proxy: Option<reqwest::Client>,
}

impl Clients {
  fn repo<'a>(
    &'a self,
    mirror: bool,
    host: &str,
    path: &str,
    cred: Option<&'a RegistryCred>,
  ) -> Repo<'a> {
    let proxy = self.proxy.as_ref().filter(|_| !mirror);
    let mut repo = Repo::new(
      proxy.unwrap_or(&self.direct),
      proxy.is_some(),
      host,
      path,
      if mirror { None } else { cred },
    );
    repo.is_mirror = mirror;
    repo
  }
}

fn client(proxy: Option<&str>) -> Result<reqwest::Client, ApiError> {
  let proxied = proxy.is_some();
  let mut b = reqwest::Client::builder().timeout(ATTEMPT).redirect(
    reqwest::redirect::Policy::custom(move |attempt| {
      if attempt.previous().len() >= 10 {
        return attempt.error("仓库重定向次数过多");
      }
      if attempt
        .previous()
        .first()
        .is_some_and(|url| url.path().ends_with("/tags/list"))
      {
        return attempt.stop();
      }
      if proxied
        && validate_realm_url(attempt.url().as_str(), None).is_err()
      {
        return attempt.error(realm_denied());
      }
      attempt.follow()
    }),
  );
  if let Some(p) = proxy {
    b = b.proxy(
      reqwest::Proxy::all(p)
        .map_err(|e| ApiError::invalid(e.to_string()))?,
    );
  }
  b.build().map_err(|e| ApiError::internal(e.to_string()))
}

pub async fn resolve(
  job: &ResolveImages,
  ctx: &Ctx,
) -> Result<Vec<ResolvedImage>, ApiError> {
  let proxy = crate::build::usable_proxy(
    job.pull.registry_proxy.as_deref(),
    ctx,
  )
  .await;
  let clients = Clients {
    direct: client(None)?,
    proxy: proxy
      .as_deref()
      .map(|proxy| client(Some(proxy)))
      .transpose()?,
  };
  // 各镜像同时查，一台机器镜像多、出口慢时不会排队超时。
  let all = futures_util::future::join_all(
    job.images.iter().map(|image| one(&clients, image, job)),
  );
  tokio::select! {
    out = all => Ok(out),
    _ = ctx.cancel.cancelled() => {
      Err(ApiError::new(ErrorCode::Cancelled, "查询镜像版本已取消"))
    }
  }
}

async fn one(
  clients: &Clients,
  image: &str,
  job: &ResolveImages,
) -> ResolvedImage {
  let host_platform = format!("{}/{}", std::env::consts::OS, arch());
  let result =
    resolve_one(clients, image, &job.pull, &host_platform).await;
  let newer_tags = if job.tags {
    tokio::time::timeout(
      TAGS_LIMIT,
      newer_tags(clients, image, &job.pull),
    )
    .await
    .unwrap_or_default()
  } else {
    vec![]
  };
  match result {
    Ok((digest, config, platforms)) => ResolvedImage {
      image: image.to_string(),
      digest: Some(digest),
      config,
      platforms,
      host_platform: Some(host_platform),
      error: None,
      newer_tags,
    },
    Err(e) => ResolvedImage {
      image: image.to_string(),
      digest: None,
      config: None,
      platforms: None,
      host_platform: Some(host_platform),
      error: Some(e),
      newer_tags,
    },
  }
}

/// (清单 digest, 本机平台的镜像 ID, 镜像支持的平台)。
type Found = (String, Option<String>, Option<Vec<String>>);

async fn resolve_one(
  clients: &Clients,
  image: &str,
  policy: &PullPolicy,
  host_platform: &str,
) -> Result<Found, String> {
  // 元数据是补充信息，给控制面的 60 秒调用上限留出余量。
  let metadata_deadline = Instant::now() + ATTEMPT * 2;
  let (registry, path, suffix) = split_image(image);
  let reference = suffix
    .strip_prefix('@')
    .or_else(|| suffix.strip_prefix(':'))
    .unwrap_or("latest")
    .to_string();
  let mut errors = Vec::new();
  let mut best: Option<Found> = None;
  let cred_key =
    wharf_api_types::build::normalize_registry_host(&registry)
      .unwrap_or_else(|_| registry.to_ascii_lowercase());
  let cred = policy.creds.get(&cred_key);
  let candidates = hosts(&registry, policy);
  let count = candidates.len();
  for (index, (host, mirror)) in candidates.into_iter().enumerate() {
    let mut repo = clients.repo(mirror, &host, &path, cred);
    match repo.head(&reference).await {
      Ok(digest) => {
        // 给后续源留出时间，首源 blob 超时后还能查询平台。
        let now = Instant::now();
        let budget = metadata_deadline.saturating_duration_since(now);
        let deadline = now + budget / (count - index) as u32;
        let (config, platforms) =
          repo.details(&digest, host_platform, deadline).await;
        if platforms.is_some() {
          return Ok((digest, config, platforms));
        }
        if best.is_none()
          || (config.is_some()
            && best.as_ref().is_some_and(|(_, old, _)| old.is_none()))
        {
          best = Some((digest, config, platforms));
        }
      }
      Err(e) => errors.push(policy.redact(&format!("{host}：{e}"))),
    }
  }
  best.ok_or_else(|| errors.join("；"))
}

/// 按镜像源顺序要试的仓库地址，和拉取一样：（地址，是不是镜像源）。
fn hosts(registry: &str, policy: &PullPolicy) -> Vec<(String, bool)> {
  let mut hosts: Vec<(String, bool)> = policy
    .mirrors
    .get(registry)
    .into_iter()
    .flatten()
    .map(|h| (h.clone(), true))
    .collect();
  if hosts.is_empty() || !policy.mirrors_only {
    hosts.push((registry_host(registry).to_string(), false));
  }
  hosts
}

/// 列一个镜像的标签最多花多久，超时就当没有更高版本，不影响查 digest。
const TAGS_LIMIT: Duration = Duration::from_secs(30);
/// 最多翻几页标签列表（每页 1000 个）。
const TAG_PAGES: usize = 20;

/// 仓库里比现在的标签更高的版本：同一大版本里最高的，和更高大版本里最高的。
/// 只认和现在的标签写法一样的（数字段数、`v` 前缀、后缀都相同），例如 `2.20` 只和 `2.21` 比，
/// 不和 `2.21.0`、`2.21-rc1` 比。查不到就是空的。
async fn newer_tags(
  clients: &Clients,
  image: &str,
  policy: &PullPolicy,
) -> Vec<String> {
  let (registry, path, suffix) = split_image(image);
  let Some(current) =
    suffix.strip_prefix(':').and_then(Version::parse)
  else {
    return vec![];
  };
  let cred_key =
    wharf_api_types::build::normalize_registry_host(&registry)
      .unwrap_or_else(|_| registry.to_ascii_lowercase());
  let cred = policy.creds.get(&cred_key);
  for (host, mirror) in hosts(&registry, policy) {
    let mut repo = clients.repo(mirror, &host, &path, cred);
    if let Ok(tags) = repo.tags().await {
      return pick(&current, &tags);
    }
  }
  vec![]
}

fn pick(current: &Version, tags: &[String]) -> Vec<String> {
  let mut patch: Option<(Version, &String)> = None;
  let mut minor: Option<(Version, &String)> = None;
  let mut major: Option<(Version, &String)> = None;
  for tag in tags {
    let Some(v) = Version::parse(tag) else {
      continue;
    };
    if !v.like(current) || v.nums <= current.nums {
      continue;
    }
    if v.nums[0] == current.nums[0] {
      if v.nums.len() >= 3
        && v.nums[1] == current.nums[1]
        && patch.as_ref().is_none_or(|(best, _)| v.nums > best.nums)
      {
        patch = Some((v.clone(), tag));
      }
      if minor.as_ref().is_none_or(|(best, _)| v.nums > best.nums) {
        minor = Some((v, tag));
      }
    } else if major
      .as_ref()
      .is_none_or(|(best, _)| v.nums > best.nums)
    {
      major = Some((v, tag));
    }
  }
  let mut out = Vec::new();
  if let Some((_, t)) = patch {
    out.push(t.clone());
  }
  if let Some((_, t)) = minor
    && !out.iter().any(|x| x == t)
  {
    out.push(t.clone());
  }
  if let Some((_, t)) = major {
    out.push(t.clone());
  }
  out
}

fn registry_host(registry: &str) -> &str {
  if registry == "docker.io" {
    "registry-1.docker.io"
  } else {
    registry
  }
}

struct Repo<'a> {
  client: &'a reqwest::Client,
  proxied: bool,
  is_mirror: bool,
  /// `https://host`
  origin: String,
  base: String,
  path: String,
  token: Option<String>,
  cred: Option<&'a RegistryCred>,
  use_basic: bool,
}

impl<'a> Repo<'a> {
  fn new(
    client: &'a reqwest::Client,
    proxied: bool,
    host: &str,
    path: &str,
    cred: Option<&'a RegistryCred>,
  ) -> Self {
    let scheme = if host.starts_with("127.0.0.1:")
      || host.starts_with("localhost:")
    {
      "http"
    } else {
      "https"
    };
    let host = host.trim_end_matches('/');
    let (authority, prefix) =
      host.split_once('/').unwrap_or((host, ""));
    let origin = format!("{scheme}://{authority}");
    let base = if prefix.is_empty() {
      format!("{origin}/v2/{path}")
    } else {
      format!("{origin}/v2/{prefix}/{path}")
    };
    Self {
      client,
      proxied,
      is_mirror: false,
      base,
      path: path.to_string(),
      origin,
      token: None,
      cred,
      use_basic: false,
    }
  }

  /// 全部标签，按 `Link` 翻页。
  async fn tags(&mut self) -> Result<Vec<String>, String> {
    let mut url = format!("{}/tags/list?n=1000", self.base);
    let mut out = Vec::new();
    for _ in 0..TAG_PAGES {
      let resp = self.send(&url, false).await?;
      let next = resp
        .headers()
        .get(header::LINK)
        .and_then(|v| v.to_str().ok())
        .filter(|l| l.contains("rel=\"next\""))
        .and_then(|l| l.split_once('<')?.1.split_once('>'))
        .map(|(u, _)| u.to_string());
      let body = read_json(resp, MAX_METADATA_BYTES).await?;
      out.extend(
        body["tags"]
          .as_array()
          .into_iter()
          .flatten()
          .filter_map(|t| t.as_str().map(str::to_string)),
      );
      let Some(next) = next else { break };
      url = self.next_page(&next)?;
    }
    Ok(out)
  }

  fn next_page(&self, next: &str) -> Result<String, String> {
    let denied = || "仓库分页地址不合法，已拒绝访问".to_string();
    let origin =
      reqwest::Url::parse(&self.origin).map_err(|_| denied())?;
    if next.starts_with("//") {
      return Err(denied());
    }
    let mut page = if next.starts_with('/') {
      origin.join(next)
    } else {
      reqwest::Url::parse(next)
    }
    .map_err(|_| denied())?;
    if page.origin() != origin.origin()
      || !page.username().is_empty()
      || page.password().is_some()
    {
      return Err(denied());
    }
    let tags =
      reqwest::Url::parse(&format!("{}/tags/list", self.base))
        .map_err(|_| denied())?;
    if page.path() == format!("/v2/{}/tags/list", self.path) {
      page.set_path(tags.path());
    }
    if page.path() != tags.path() {
      return Err(denied());
    }
    Ok(page.into())
  }

  /// 请求仓库；遇到 401 时按挑战换 Bearer token（带私有仓凭据或匿名）或改用 Basic 认证重试一次。
  async fn send(
    &mut self,
    url: &str,
    head: bool,
  ) -> Result<reqwest::Response, String> {
    let err = |e: reqwest::Error| e.without_url().to_string();
    for retry in [false, true] {
      let mut req = if head {
        self.client.head(url)
      } else {
        self.client.get(url)
      }
      .header(header::ACCEPT, ACCEPT);
      if let Some(t) = &self.token {
        req = req.bearer_auth(t);
      } else if self.use_basic
        && let Some(cred) = self.cred
      {
        req = req.basic_auth(&cred.username, Some(&cred.password.0));
      }
      let resp = req.send().await.map_err(err)?;
      if resp.status() == StatusCode::UNAUTHORIZED && !retry {
        let challenge = resp
          .headers()
          .get(header::WWW_AUTHENTICATE)
          .and_then(|v| v.to_str().ok())
          .unwrap_or_default()
          .to_string();
        if challenge
          .get(..7)
          .is_some_and(|p| p.eq_ignore_ascii_case("Bearer "))
        {
          self.token = Some(
            token_with_cred(
              &self.origin,
              &challenge,
              self.proxied.then_some(self.client),
              self.cred,
            )
            .await?,
          );
          continue;
        }
        if challenge
          .get(..5)
          .is_some_and(|p| p.eq_ignore_ascii_case("Basic"))
          && self.cred.is_some()
        {
          self.use_basic = true;
          continue;
        }
        return Err("仓库要求登录".into());
      }
      if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
      }
      return Ok(resp);
    }
    Err("仓库要求登录".into())
  }

  async fn head(
    &mut self,
    reference: &str,
  ) -> Result<String, String> {
    let url = format!("{}/manifests/{reference}", self.base);
    match self.send(&url, true).await {
      Ok(resp) => resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .filter(|d| d.starts_with("sha256:"))
        .map(str::to_string)
        .ok_or_else(|| "仓库没有返回 digest".to_string()),
      Err(err) => {
        if !self.is_mirror && err.starts_with("HTTP 404") {
          // 只为说明原因，不能拖慢计划；超时就按原错误返回。
          return Err(
            tokio::time::timeout(
              CLASSIFY_404,
              self.classify_404(&url, err.clone()),
            )
            .await
            .unwrap_or(err),
          );
        }
        Err(err)
      }
    }
  }

  /// 仅在原仓库 HEAD 返回 404 时，只读 GET 清单错误体以区分 MANIFEST_UNKNOWN 与 NAME_UNKNOWN，
  /// 并在无凭据时通过只读 tags/list?n=1 核实仓库本身是否可匿名访问。
  async fn classify_404(
    &mut self,
    manifest_url: &str,
    fallback: String,
  ) -> String {
    let mut req =
      self.client.get(manifest_url).header(header::ACCEPT, ACCEPT);
    if let Some(t) = &self.token {
      req = req.bearer_auth(t);
    } else if self.use_basic
      && let Some(cred) = self.cred
    {
      req = req.basic_auth(&cred.username, Some(&cred.password.0));
    }
    let Ok(resp) = req.send().await else {
      return fallback;
    };
    if resp.status() != StatusCode::NOT_FOUND {
      return fallback;
    }
    let Ok(body) = read_json(resp, 8 * 1024).await else {
      return fallback;
    };
    let codes: Vec<&str> = body["errors"]
      .as_array()
      .into_iter()
      .flatten()
      .filter_map(|e| e["code"].as_str())
      .collect();
    if codes.iter().any(|c| c.eq_ignore_ascii_case("NAME_UNKNOWN")) {
      return format!("{fallback} (name unknown)");
    }
    if codes
      .iter()
      .any(|c| c.eq_ignore_ascii_case("MANIFEST_UNKNOWN"))
    {
      if self.cred.is_some() {
        return format!("{fallback} (manifest unknown)");
      }
      let tags_url = format!("{}/tags/list?n=1", self.base);
      if self.send(&tags_url, false).await.is_ok() {
        return format!(
          "{fallback} (manifest unknown; 仓库可匿名访问)"
        );
      }
      return format!("{fallback} (manifest unknown)");
    }
    fallback
  }

  async fn metadata(
    &mut self,
    path: &str,
    max_bytes: usize,
    deadline: Instant,
  ) -> Option<Value> {
    let url = format!("{}/{path}", self.base);
    tokio::time::timeout_at(deadline, async {
      read_json(self.send(&url, false).await?, max_bytes).await
    })
    .await
    .map_err(|_| "读取镜像元数据超时".to_string())
    .flatten()
    .inspect_err(|_| tracing::debug!("读取镜像元数据失败"))
    .ok()
  }

  /// 保留 HEAD 返回的 digest。索引已有平台信息，只读本机清单来取镜像 ID。
  async fn details(
    &mut self,
    digest: &str,
    host: &str,
    deadline: Instant,
  ) -> (Option<String>, Option<Vec<String>>) {
    let Some(body) = self
      .metadata(
        &format!("manifests/{digest}"),
        MAX_METADATA_BYTES,
        deadline,
      )
      .await
    else {
      return (None, None);
    };
    if let Some(config) = body["config"]["digest"].as_str() {
      // reqwest 默认在跨主机、端口或协议重定向时移除 Authorization。
      let supported = self
        .metadata(
          &format!("blobs/{config}"),
          MAX_CONFIG_BYTES,
          deadline,
        )
        .await
        .and_then(|body| platforms(&body));
      return (Some(config.to_string()), supported);
    }
    let supported = platforms(&body);
    let Some(child) = body["manifests"]
      .as_array()
      .into_iter()
      .flatten()
      .filter(|m| platform(&m["platform"]).as_deref() == Some(host))
      .find_map(|m| m["digest"].as_str())
    else {
      return (None, supported);
    };
    let config = self
      .metadata(
        &format!("manifests/{child}"),
        MAX_METADATA_BYTES,
        deadline,
      )
      .await
      .and_then(|body| {
        body["config"]["digest"].as_str().map(str::to_string)
      });
    (config, supported)
  }
}

fn platform(body: &Value) -> Option<String> {
  let os = body["os"].as_str()?;
  let arch = body["architecture"].as_str()?;
  if [os, arch].iter().any(|s| s.is_empty() || *s == "unknown") {
    return None;
  }
  match body["variant"].as_str() {
    None | Some("") => Some(format!("{os}/{arch}")),
    Some("v8") if arch == "arm64" => Some(format!("{os}/{arch}")),
    Some(variant) => Some(format!("{os}/{arch}/{variant}")),
  }
}

fn platforms(body: &Value) -> Option<Vec<String>> {
  if let Some(manifests) = body["manifests"].as_array() {
    let mut platforms: Vec<_> = manifests
      .iter()
      .filter_map(|m| platform(&m["platform"]))
      .collect();
    platforms.sort_unstable();
    platforms.dedup();
    return Some(platforms);
  }
  platform(body).map(|p| vec![p])
}

async fn read_json(
  mut response: reqwest::Response,
  max_bytes: usize,
) -> Result<Value, String> {
  let too_large = || format!("仓库响应超过 {max_bytes} 字节");
  if response
    .content_length()
    .is_some_and(|n| n > max_bytes as u64)
  {
    return Err(too_large());
  }
  let mut body = Vec::new();
  while let Some(chunk) = response
    .chunk()
    .await
    .map_err(|e| e.without_url().to_string())?
  {
    if chunk.len() > max_bytes - body.len() {
      return Err(too_large());
    }
    body.extend_from_slice(&chunk);
  }
  serde_json::from_slice(&body).map_err(|e| e.to_string())
}

fn arch() -> &'static str {
  match std::env::consts::ARCH {
    "x86_64" => "amd64",
    "aarch64" => "arm64",
    other => other,
  }
}

/// 按 `WWW-Authenticate: Bearer realm=…,service=…,scope=…` 匿名换 token。
pub(crate) async fn token(
  origin: &str,
  challenge: &str,
  proxy: Option<&reqwest::Client>,
) -> Result<String, String> {
  token_with_cred(origin, challenge, proxy, None).await
}

async fn token_with_cred(
  origin: &str,
  challenge: &str,
  proxy: Option<&reqwest::Client>,
  cred: Option<&RegistryCred>,
) -> Result<String, String> {
  let params = challenge
    .get(7..)
    .filter(|_| {
      challenge
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("Bearer "))
    })
    .ok_or_else(|| "仓库要求登录".to_string())?;
  let mut realm = None;
  let mut query = Vec::new();
  for part in params.split(',') {
    let Some((k, v)) = part.trim().split_once('=') else {
      continue;
    };
    let v = v.trim_matches('"').to_string();
    match k {
      "realm" => realm = Some(v),
      "service" | "scope" => query.push((k.to_string(), v)),
      _ => {}
    }
  }
  let realm =
    realm.ok_or_else(|| "仓库的认证信息不完整".to_string())?;
  let response = tokio::time::timeout(ATTEMPT, async {
    let url =
      validate_realm_url(&realm, proxy.is_none().then_some(origin))?;
    let direct;
    let client = if let Some(proxy) = proxy {
      proxy
    } else {
      direct = pinned_client(&url, origin).await?;
      &direct
    };
    let mut req = client.get(url.clone()).query(&query);
    if let Some(cred) = cred
      && (url.scheme() == "https" || local_realm(&url, origin))
    {
      req = req.basic_auth(&cred.username, Some(&cred.password.0));
    }
    req
      .send()
      .await
      .and_then(|r| r.error_for_status())
      .map_err(|e| format!("取 token 失败：{}", e.without_url()))
  })
  .await
  .map_err(|_| "仓库认证请求超时".to_string())??;
  let body = read_json(response, MAX_CONFIG_BYTES).await?;
  body["token"]
    .as_str()
    .or_else(|| body["access_token"].as_str())
    .map(str::to_string)
    .ok_or_else(|| "仓库要求登录".to_string())
}

async fn pinned_client(
  url: &reqwest::Url,
  origin: &str,
) -> Result<reqwest::Client, String> {
  let host = url.host_str().ok_or_else(realm_denied)?;
  let port = url.port_or_known_default().ok_or_else(realm_denied)?;
  let mut client = reqwest::Client::builder()
    .timeout(ATTEMPT)
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none());
  if host
    .trim_matches(['[', ']'])
    .parse::<std::net::IpAddr>()
    .is_err()
  {
    let addresses: Vec<_> = tokio::net::lookup_host((host, port))
      .await
      .map_err(|_| realm_denied())?
      .collect();
    if addresses.is_empty()
      || addresses.iter().any(|a| {
        if local_realm(url, origin) {
          !a.ip().is_loopback()
        } else {
          !wharf_api_types::net_probe::is_public(a.ip())
        }
      })
    {
      return Err(realm_denied());
    }
    client = client.resolve_to_addrs(host, &addresses);
  }
  client.build().map_err(|_| realm_denied())
}

fn realm_denied() -> String {
  "仓库认证地址不合法，已拒绝访问".into()
}

fn local_realm(url: &reqwest::Url, origin: &str) -> bool {
  url.scheme() == "http"
    && matches!(url.host_str(), Some("127.0.0.1" | "localhost"))
    && reqwest::Url::parse(origin)
      .is_ok_and(|origin| url.origin() == origin.origin())
}

pub(crate) fn validate_public_https_url(
  url: &reqwest::Url,
) -> Result<(), String> {
  if !url.username().is_empty()
    || url.password().is_some()
    || url.port_or_known_default().is_none_or(|port| port == 0)
  {
    return Err(realm_denied());
  }
  let host = url
    .host_str()
    .ok_or_else(realm_denied)?
    .trim_end_matches('.');
  if url.scheme() != "https"
    || matches!(
      host,
      "localhost" | "metadata" | "metadata.google.internal"
    )
    || host.ends_with(".localhost")
    || host
      .trim_matches(['[', ']'])
      .parse::<std::net::IpAddr>()
      .is_ok_and(|ip| !wharf_api_types::net_probe::is_public(ip))
  {
    return Err(realm_denied());
  }
  Ok(())
}

fn validate_realm_url(
  raw: &str,
  origin: Option<&str>,
) -> Result<reqwest::Url, String> {
  let url = reqwest::Url::parse(raw).map_err(|_| realm_denied())?;
  if !url.username().is_empty()
    || url.password().is_some()
    || url.port_or_known_default().is_none_or(|port| port == 0)
  {
    return Err(realm_denied());
  }
  if origin.is_some_and(|origin| local_realm(&url, origin)) {
    return Ok(url);
  }
  validate_public_https_url(&url)?;
  Ok(url)
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[tokio::test]
  async fn registry_proxy_receives_manifest_and_token_requests() {
    use tokio::{
      io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
      net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let clients = Clients {
      direct: client(None).unwrap(),
      proxy: Some(client(Some(&proxy)).unwrap()),
    };
    let mut repo =
      clients.repo(false, "127.0.0.1:1", "org/app", None);
    let serve = async {
      for (expected, response) in [
        (
          "HEAD http://127.0.0.1:1/v2/org/app/manifests/latest HTTP/1.1",
          concat!(
            "HTTP/1.1 401 Unauthorized\r\n",
            "WWW-Authenticate: Bearer realm=\"https://auth.example.test/token\"\r\n",
            "Content-Length: 0\r\nConnection: close\r\n\r\n",
          ),
        ),
        (
          "CONNECT auth.example.test:443 HTTP/1.1",
          "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ),
      ] {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end(), expected);
        loop {
          line.clear();
          assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
          if line == "\r\n" {
            break;
          }
        }
        socket
          .get_mut()
          .write_all(response.as_bytes())
          .await
          .unwrap();
      }
    };
    let (_, result) =
      tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, repo.head("latest"))
      })
      .await
      .expect("token 请求应到达代理");
    assert!(result.unwrap_err().starts_with("取 token 失败"));
  }

  #[test]
  fn parses_index_and_config_platforms() {
    let index = json!({
      "manifests": [
        {"platform": {"os": "linux", "architecture": "amd64"}},
        {"platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
        {"platform": {"os": "unknown", "architecture": "unknown"}}
      ]
    });
    assert_eq!(
      platforms(&index),
      Some(["linux/amd64", "linux/arm64"].map(String::from).to_vec())
    );
    let config = json!({"os": "linux", "architecture": "amd64"});
    assert_eq!(
      platforms(&config),
      Some(vec!["linux/amd64".to_string()])
    );
  }

  #[tokio::test]
  async fn blob_fallback_finds_single_arch_platform() {
    check_single_arch_fallback(false).await;
  }

  #[tokio::test]
  async fn manifest_fallback_keeps_single_arch_config() {
    check_single_arch_fallback(true).await;
  }

  async fn check_single_arch_fallback(fail_manifest: bool) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move {
      for _ in 0..if fail_manifest { 5 } else { 6 } {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut request = String::new();
        socket.read_line(&mut request).await.unwrap();
        let mut header = String::new();
        loop {
          header.clear();
          if socket.read_line(&mut header).await.unwrap() == 0
            || header == "\r\n"
          {
            break;
          }
        }
        let (status, digest, body) = if request.starts_with("HEAD ") {
          ("200 OK", "Docker-Content-Digest: sha256:abc\r\n", "")
        } else if request.contains("/mirror/")
          && (fail_manifest || request.contains("/blobs/"))
        {
          ("404 Not Found", "", "")
        } else if request.contains("/manifests/") {
          ("200 OK", "", r#"{"config":{"digest":"sha256:def"}}"#)
        } else {
          ("200 OK", "", r#"{"os":"linux","architecture":"amd64"}"#)
        };
        let response = format!(
          "HTTP/1.1 {status}\r\n{digest}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
          body.len()
        );
        socket
          .get_mut()
          .write_all(response.as_bytes())
          .await
          .unwrap();
      }
    });
    let policy: PullPolicy = serde_json::from_value(serde_json::json!({
      "mirrors": {(host.clone()): [format!("{host}/mirror")]}, "mirrors_only": false, "attempt_timeout_secs": 5,
    })).unwrap();
    let clients = Clients {
      direct: reqwest::Client::builder().no_proxy().build().unwrap(),
      proxy: None,
    };
    let result = resolve_one(
      &clients,
      &format!("{host}/app:latest"),
      &policy,
      "linux/arm64",
    )
    .await
    .unwrap();
    server.abort();
    assert_eq!(
      result,
      (
        "sha256:abc".into(),
        Some("sha256:def".into()),
        Some(vec!["linux/amd64".into()])
      )
    );
  }

  #[test]
  fn origin_registry_is_not_a_mirror() {
    let policy: PullPolicy =
      serde_json::from_value(serde_json::json!({
        "mirrors": {"docker.io": ["docker.1ms.run"]},
        "mirrors_only": false,
        "attempt_timeout_secs": 60
      }))
      .unwrap();
    assert_eq!(
      hosts("docker.io", &policy),
      vec![
        ("docker.1ms.run".to_string(), true),
        (registry_host("docker.io").to_string(), false),
      ]
    );
  }

  #[test]
  fn picks_newer_tags_of_same_shape() {
    let tags: Vec<String> = [
      "2.19", "2.20", "2.21", "2.22", "2.22.1", "2.23-rc1", "3.0",
      "latest", "v2.30",
    ]
    .map(String::from)
    .to_vec();
    let cur = Version::parse("2.20").unwrap();
    assert_eq!(pick(&cur, &tags), vec!["2.22", "3.0"]);
    let cur = Version::parse("3.0").unwrap();
    assert!(pick(&cur, &tags).is_empty());
    assert!(Version::parse("latest").is_none());
    let tags: Vec<String> = ["1.27-alpine", "1.28-alpine", "1.28"]
      .map(String::from)
      .to_vec();
    let cur = Version::parse("1.27-alpine").unwrap();
    assert_eq!(pick(&cur, &tags), vec!["1.28-alpine"]);
  }

  #[test]
  fn picks_patch_minor_and_major_tags_separately() {
    let tags: Vec<String> = [
      "1.2.3",
      "1.2.4",
      "1.2.5",
      "1.2.6-rc1",
      "1.3.0",
      "1.4.2",
      "2.0.0",
      "2.1.0",
    ]
    .map(String::from)
    .to_vec();
    let cur = Version::parse("1.2.3").unwrap();
    assert_eq!(pick(&cur, &tags), vec!["1.2.5", "1.4.2", "2.1.0"]);

    let patch_only: Vec<String> =
      ["1.2.4", "1.2.5", "2.0.0"].map(String::from).to_vec();
    assert_eq!(pick(&cur, &patch_only), vec!["1.2.5", "2.0.0"]);
  }
}

#[test]
fn registry_prefix_and_pagination_are_origin_bound() {
  let client = reqwest::Client::new();
  let repo = Repo::new(
    &client,
    false,
    "ghcr.example.test/tok_secret_123456",
    "org/app",
    None,
  );
  assert_eq!(
    repo.base,
    "https://ghcr.example.test/v2/tok_secret_123456/org/app"
  );
  assert_eq!(
    repo.next_page("/v2/org/app/tags/list?last=1").unwrap(),
    format!("{}/tags/list?last=1", repo.base)
  );
  assert!(repo.next_page("https://evil.example.test/next").is_err());
  assert!(
    validate_realm_url("http://127.0.0.1:7700/token", None).is_err()
  );
  assert!(
    validate_realm_url("https://169.254.169.254/latest", None)
      .is_err()
  );
}

#[tokio::test]
async fn resolve_authenticates_bearer_and_basic_and_skips_creds_on_mirror()
 {
  use base64::{Engine as _, engine::general_purpose::STANDARD};
  use std::collections::BTreeMap;
  use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
  };
  use wharf_api_types::agent::OneTimeSecret;

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap().to_string();
  let expected_basic =
    format!("Basic {}", STANDARD.encode("bot:pat_123456"));
  let bearer_digest = format!("sha256:{}", "1".repeat(64));
  let basic_digest = format!("sha256:{}", "2".repeat(64));

  let srv_addr = addr.clone();
  let srv_basic = expected_basic.clone();
  let srv_bearer_digest = bearer_digest.clone();
  let srv_basic_digest = basic_digest.clone();
  let server = tokio::spawn(async move {
    loop {
      let Ok((stream, _)) = listener.accept().await else {
        break;
      };
      let mut reader = BufReader::new(stream);
      let mut req_line = String::new();
      if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
        continue;
      }
      let mut auth: Option<String> = None;
      loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0
          || line == "\r\n"
          || line == "\n"
        {
          break;
        }
        if let Some((k, v)) = line.split_once(':')
          && k.eq_ignore_ascii_case("authorization")
        {
          auth = Some(v.trim().to_string());
        }
      }
      let parts: Vec<&str> = req_line.split_whitespace().collect();
      let (method, path) = (
        parts.first().copied().unwrap_or(""),
        parts.get(1).copied().unwrap_or(""),
      );
      let resp = if path.starts_with("/token") {
        if auth.as_deref() == Some(srv_basic.as_str()) {
          let body = r#"{"token":"tok_abc"}"#;
          format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
          )
        } else {
          "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .into()
        }
      } else if method == "HEAD"
        && path == "/v2/org/bearer/manifests/v1"
      {
        if auth.as_deref() == Some("Bearer tok_abc") {
          format!(
            "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {srv_bearer_digest}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          )
        } else {
          format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{srv_addr}/token\",service=\"reg\",scope=\"repository:org/bearer:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          )
        }
      } else if method == "HEAD"
        && path == "/v2/org/basic/manifests/v1"
      {
        if auth.as_deref() == Some(srv_basic.as_str()) {
          format!(
            "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {srv_basic_digest}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          )
        } else {
          "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Registry\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .into()
        }
      } else if path == "/v2/org/mirror/manifests/v1" {
        assert!(
          auth.is_none(),
          "镜像源绝不能收到私有仓库凭据: {auth:?}"
        );
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"Mirror\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          .into()
      } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
          .into()
      };
      let _ = reader.into_inner().write_all(resp.as_bytes()).await;
    }
  });

  let clients = Clients {
    direct: client(None).unwrap(),
    proxy: None,
  };
  let empty_policy = PullPolicy {
    mirrors: BTreeMap::new(),
    mirrors_only: false,
    attempt_timeout_secs: 10,
    git_proxy: None,
    github_mirror: None,
    registry_proxy: None,
    creds: BTreeMap::new(),
  };
  // 无凭据访问私有仓失败
  assert!(
    resolve_one(
      &clients,
      &format!("{addr}/org/bearer:v1"),
      &empty_policy,
      "linux/amd64"
    )
    .await
    .is_err()
  );

  // 配置凭据后 Bearer 与 Basic 均成功
  let mut authed = empty_policy.clone();
  authed.creds.insert(
    addr.clone(),
    RegistryCred {
      username: "bot".into(),
      password: OneTimeSecret("pat_123456".into()),
    },
  );
  let (d1, _, _) = resolve_one(
    &clients,
    &format!("{addr}/org/bearer:v1"),
    &authed,
    "linux/amd64",
  )
  .await
  .unwrap();
  assert_eq!(d1, bearer_digest);
  let (d2, _, _) = resolve_one(
    &clients,
    &format!("{addr}/org/basic:v1"),
    &authed,
    "linux/amd64",
  )
  .await
  .unwrap();
  assert_eq!(d2, basic_digest);

  // 镜像源不带凭据（若发送了 Authorization 服务端会 panic）
  let mut mirror_repo =
    clients.repo(true, &addr, "org/mirror", authed.creds.get(&addr));
  assert!(mirror_repo.head("v1").await.is_err());

  server.abort();
}
