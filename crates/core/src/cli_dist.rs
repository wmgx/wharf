//! CLI 分发：`curl -fsSL <控制面>/cli.sh | sh -s -- <控制面>` 与控制面按需缓存中转。
//! 二进制由 CI 按构建号发布到 GitHub Release `build-<构建号>`，安装的版本和控制面一致。
//! 优先直连 GitHub 下载（支持 `.gz` 压缩包），失败或卡住时自动回退到控制面中转缓存。

use std::{
  collections::BTreeMap,
  io::{self, Read, Write},
  net::SocketAddr,
  path::{Path, PathBuf},
  pin::Pin,
  sync::{Arc, OnceLock},
  time::Duration,
};

use axum::{
  body::{Body, Bytes},
  extract::{ConnectInfo, Path as AxumPath, Query, Request, State},
  http::{HeaderMap, HeaderValue, StatusCode, header},
  response::{IntoResponse, Response},
};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{
  io::AsyncSeekExt,
  sync::{Mutex, OwnedSemaphorePermit, Semaphore},
};
use tokio_util::io::ReaderStream;
use wharf_api_types::{ApiError, ErrorCode, view::Perm};

use crate::{api::AppError, auth::Auth, state::AppState};

const SHA256SUMS_PATH: &str = "/usr/local/share/wharf/cli-sha256sums";
const PLATFORMS: [&str; 4] =
  ["linux-amd64", "linux-arm64", "macos-amd64", "macos-arm64"];
/// 解压后的 CLI 二进制大小上限（128 MiB），防止异常响应或 gzip 炸弹。
const MAX_RAW_BYTES: u64 = 128 * 1024 * 1024;
/// 压缩包大小上限（64 MiB）。
const MAX_GZ_BYTES: u64 = 64 * 1024 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_TOTAL_TIMEOUT: Duration = Duration::from_secs(180);
/// 公开 `/cli/bin/{platform}` 最多同时下发的连接数，防止带宽被刷。
const MAX_PUBLIC_CONCURRENCY: usize = 4;

static FETCH_LOCKS: OnceLock<BTreeMap<&'static str, Arc<Mutex<()>>>> =
  OnceLock::new();
static PUBLIC_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn fetch_lock(platform: &str) -> Option<Arc<Mutex<()>>> {
  let locks = FETCH_LOCKS.get_or_init(|| {
    PLATFORMS
      .into_iter()
      .map(|p| (p, Arc::new(Mutex::new(()))))
      .collect()
  });
  locks.get(platform).cloned()
}

fn public_semaphore() -> Arc<Semaphore> {
  PUBLIC_SEMAPHORE
    .get_or_init(|| Arc::new(Semaphore::new(MAX_PUBLIC_CONCURRENCY)))
    .clone()
}

pub fn parse_sha256sums(text: &str) -> BTreeMap<String, String> {
  text
    .lines()
    .filter_map(|line| {
      let mut fields = line.split_ascii_whitespace();
      let hash = fields.next()?;
      let platform = fields
        .next()?
        .trim_start_matches('*')
        .strip_prefix("wharf-")?;
      (fields.next().is_none()
        && PLATFORMS.contains(&platform)
        && hash.len() == 64
        && hash
          .bytes()
          .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
      .then(|| (platform.to_string(), hash.to_string()))
    })
    .collect()
}

pub fn sha256_map() -> BTreeMap<String, String> {
  let path = std::env::var_os("WHARF_CLI_SHA256SUMS_FILE")
    .unwrap_or_else(|| SHA256SUMS_PATH.into());
  parse_sha256sums(&std::fs::read_to_string(path).unwrap_or_default())
}

/// 当前控制面是否具备按需中转缓存 CLI 二进制的条件。
pub fn relay_available() -> bool {
  wharf_api_types::BUILD != "dev" && !sha256_map().is_empty()
}

/// 公开仓库的 Release 地址；可以用 `WHARF_CLI_RELEASES` 换成镜像。
const RELEASES: &str =
  "https://github.com/wmgx/wharf/releases/download";

/// CLI 二进制的下载地址前缀，`<前缀>/build-<构建号>/wharf-<系统>-<架构>`。
pub fn releases() -> String {
  std::env::var("WHARF_CLI_RELEASES")
    .unwrap_or_else(|_| RELEASES.to_string())
    .trim_end_matches('/')
    .to_string()
}

/// `GET /skill.md`：给 AI 的 Skill，随控制面版本发布，不需要登录。
pub async fn skill() -> Response {
  (
    [(header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
    include_str!("../../../skill/SKILL.md"),
  )
    .into_response()
}

/// `GET /cli.sh`：不需要登录。
pub async fn script(
  State(s): State<Arc<AppState>>,
  req: Request,
) -> Response {
  let local = is_direct_local_request(&req);
  script_response(
    local,
    crate::source_trust::request_proto(&req),
    &s.core_keys().public_key(),
    &sha256_map(),
  )
}

fn is_direct_local_request(req: &Request) -> bool {
  req
    .extensions()
    .get::<ConnectInfo<SocketAddr>>()
    .is_some_and(|peer| {
      crate::source_trust::is_direct_local(peer.0.ip(), req.headers())
    })
}

fn script_response(
  local: bool,
  proto: &str,
  core_key: &str,
  hashes: &BTreeMap<String, String>,
) -> Response {
  if proto != "https" && !local {
    return (StatusCode::BAD_REQUEST, "拒绝通过明文 HTTP 提供安装脚本；请经 HTTPS 访问控制面，或从 GitHub Releases 下载 wharf 并核对 SHA256SUMS").into_response();
  }
  let mut script = SCRIPT
    .replace("{build}", wharf_api_types::BUILD)
    .replace("{core_key}", core_key);
  for platform in PLATFORMS {
    script = script.replace(
      &format!("{{sha_{platform}}}"),
      hashes.get(platform).map_or("", String::as_str),
    );
  }
  let script = script
    .replace("{releases}", &releases().replace('\'', "'\"'\"'"));
  (
    [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
    script,
  )
    .into_response()
}

#[derive(Default, Deserialize)]
pub struct BinQuery {
  #[serde(default)]
  gzip: Option<String>,
}

impl BinQuery {
  fn want_gzip(&self) -> bool {
    matches!(self.gzip.as_deref(), Some("1" | "true"))
  }
}

/// `GET /api/cli/bin/{platform}`：给 `wharf ops self-update` 回退使用的中转缓存接口。
pub async fn api_bin(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  AxumPath(platform): AxumPath<String>,
  Query(query): Query<BinQuery>,
  headers: HeaderMap,
) -> Response {
  if let Err(err) = auth.require(Perm::Read) {
    return AppError(err).into_response();
  }
  serve_bin(&s, &platform, query.want_gzip(), &headers, None).await
}

/// `GET /cli/bin/{platform}`：给 `/cli.sh` 装机回退使用，仅允许 HTTPS 或本机直连。
pub async fn public_bin(
  State(s): State<Arc<AppState>>,
  AxumPath(platform): AxumPath<String>,
  Query(query): Query<BinQuery>,
  req: Request,
) -> Response {
  if crate::source_trust::request_proto(&req) != "https"
    && !is_direct_local_request(&req)
  {
    return (
      StatusCode::BAD_REQUEST,
      "拒绝通过明文 HTTP 下载 CLI；请经 HTTPS 访问控制面",
    )
      .into_response();
  }
  let Ok(permit) = public_semaphore().try_acquire_owned() else {
    return (
      StatusCode::TOO_MANY_REQUESTS,
      "当前下载并发已满，请稍后重试",
    )
      .into_response();
  };
  serve_bin(
    &s,
    &platform,
    query.want_gzip(),
    req.headers(),
    Some(permit),
  )
  .await
}

async fn serve_bin(
  state: &AppState,
  platform: &str,
  want_gzip: bool,
  headers: &HeaderMap,
  permit: Option<OwnedSemaphorePermit>,
) -> Response {
  let build = wharf_api_types::BUILD;
  if build.is_empty() || build == "dev" {
    return AppError(ApiError::invalid(
      "控制面是本地构建（dev），没有可中转的 CLI 发布",
    ))
    .into_response();
  }
  if !PLATFORMS.contains(&platform) {
    return AppError(ApiError::invalid(format!(
      "不支持的 CLI 平台：{platform}"
    )))
    .into_response();
  }
  let hashes = sha256_map();
  let Some(expected) = hashes.get(platform).cloned() else {
    return AppError(ApiError::not_found(format!(
      "控制面缺少构建 {build}（{platform}）的 SHA-256 校验和"
    )))
    .into_response();
  };
  let cache_root = state.data_dir.join("cli-cache");
  let base = releases();
  let proxies = match crate::snapshot::load(&state.db).await {
    Ok(snap) => collect_upstream_proxies(&snap, &base),
    Err(e) => {
      tracing::debug!("加载快照读取 CLI 中转代理失败：{}", e.message);
      vec![None]
    }
  };
  let path = match ensure_cached_from(
    &cache_root,
    build,
    platform,
    &expected,
    &base,
    &proxies,
  )
  .await
  {
    Ok(path) => path,
    Err(err) => return AppError(err).into_response(),
  };
  stream_cached_file(
    &path, build, &expected, want_gzip, headers, permit,
  )
  .await
}

fn collect_upstream_proxies(
  snap: &crate::snapshot::Snapshot,
  releases_base: &str,
) -> Vec<Option<wharf_providers::http::ProxyEndpoint>> {
  let mut proxies: Vec<wharf_providers::http::ProxyEndpoint> =
    Vec::new();
  let mut push = |endpoint: wharf_providers::http::ProxyEndpoint| {
    if !endpoint.url.is_empty() && !proxies.contains(&endpoint) {
      proxies.push(endpoint);
    }
  };
  let host = reqwest::Url::parse(releases_base)
    .ok()
    .and_then(|u| u.host_str().map(str::to_string));
  if let Some(host) = host.as_deref()
    && let Some(exit) = snap.api_via.as_deref().map(str::trim)
    && !exit.is_empty()
    && let Ok(route) = crate::egress::route(exit, snap)
    && wharf_api_types::egress::via_exit(
      host,
      route.all,
      &route.domains,
    )
  {
    push(crate::egress::proxy_endpoint(&route));
  }
  for endpoint in crate::agent_upgrade::core_check_proxies(snap, None)
  {
    push(endpoint);
  }
  let mut out: Vec<Option<wharf_providers::http::ProxyEndpoint>> =
    proxies.into_iter().map(Some).collect();
  out.push(None);
  out
}

fn cache_file(
  cache_root: &Path,
  build: &str,
  platform: &str,
) -> PathBuf {
  cache_root.join(build).join(format!("wharf-{platform}.gz"))
}

fn cleanup_old_builds(cache_root: &Path, keep_build: &str) {
  let Ok(entries) = std::fs::read_dir(cache_root) else {
    return;
  };
  for entry in entries.flatten() {
    let name = entry.file_name();
    if name.to_str() == Some(keep_build) {
      continue;
    }
    let path = entry.path();
    if path.is_dir() {
      let _ = std::fs::remove_dir_all(&path);
    } else {
      let _ = std::fs::remove_file(&path);
    }
  }
}

/// 下载来的是不是可执行文件：ELF 或 Mach-O 开头。
fn executable(bytes: &[u8]) -> bool {
  const MAGICS: [&[u8]; 4] = [
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xcf",
  ];
  MAGICS.iter().any(|m| bytes.starts_with(m))
}

fn verify_gzip_binary(
  gz: &[u8],
  expected_sha: &str,
) -> Result<(), ApiError> {
  let mut dec = GzDecoder::new(gz);
  let mut hasher = Sha256::new();
  let mut head = Vec::with_capacity(4);
  let mut total = 0u64;
  let mut buf = [0u8; 64 * 1024];
  loop {
    let n = dec.read(&mut buf).map_err(|e| {
      ApiError::internal(format!("解压 CLI 压缩包失败：{e}"))
    })?;
    if n == 0 {
      break;
    }
    total += n as u64;
    if total > MAX_RAW_BYTES {
      return Err(ApiError::internal("解压后的 CLI 超过大小上限"));
    }
    if head.len() < 4 {
      let take = (4 - head.len()).min(n);
      head.extend_from_slice(&buf[..take]);
    }
    hasher.update(&buf[..n]);
  }
  if !executable(&head) {
    return Err(ApiError::internal("下载到的不是可执行文件"));
  }
  let actual = hex::encode(hasher.finalize());
  if actual != expected_sha {
    return Err(ApiError::internal(format!(
      "下载到的 CLI 校验和不匹配（期望 {expected_sha}，实际 {actual}）"
    )));
  }
  Ok(())
}

fn verify_and_compress_raw(
  raw: &[u8],
  expected_sha: &str,
) -> Result<Vec<u8>, ApiError> {
  if !executable(raw) {
    return Err(ApiError::internal("下载到的不是可执行文件"));
  }
  let actual = hex::encode(Sha256::digest(raw));
  if actual != expected_sha {
    return Err(ApiError::internal(format!(
      "下载到的 CLI 校验和不匹配（期望 {expected_sha}，实际 {actual}）"
    )));
  }
  let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
  enc.write_all(raw).and_then(|()| enc.finish()).map_err(|e| {
    ApiError::internal(format!("压缩 CLI 缓存失败：{e}"))
  })
}

fn upstream_client(
  proxy: Option<&wharf_providers::http::ProxyEndpoint>,
  allow_http: bool,
) -> Result<reqwest::Client, ApiError> {
  let mut builder = reqwest::Client::builder()
    .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
    .read_timeout(UPSTREAM_READ_TIMEOUT)
    .timeout(UPSTREAM_TOTAL_TIMEOUT)
    .user_agent("wharf-core")
    .redirect(reqwest::redirect::Policy::custom(move |attempt| {
      if attempt.previous().len() >= 10 {
        return attempt.error("上游重定向次数过多");
      }
      let scheme = attempt.url().scheme();
      if scheme == "https" || (allow_http && scheme == "http") {
        attempt.follow()
      } else {
        attempt.error("上游重定向目标协议不合法")
      }
    }));
  if let Some(proxy) = proxy {
    let mut p = reqwest::Proxy::all(&proxy.url).map_err(|e| {
      ApiError::internal(format!("代理配置无效：{}", e.without_url()))
    })?;
    if let Some((user, pass)) = &proxy.basic_auth {
      p = p.basic_auth(user, pass);
    }
    builder = builder.proxy(p);
  }
  builder.build().map_err(|e| {
    ApiError::internal(format!("初始化下载客户端失败：{e}"))
  })
}

enum UpstreamOutcome {
  Ok(Vec<u8>),
  NotFound,
  Retryable(String),
}

async fn read_limited(
  resp: &mut reqwest::Response,
  max_bytes: u64,
) -> Result<Vec<u8>, String> {
  if let Some(len) = resp.content_length()
    && len > max_bytes
  {
    return Err("上游文件超过大小上限".into());
  }
  let mut out = Vec::new();
  while let Some(chunk) = resp
    .chunk()
    .await
    .map_err(|e| e.without_url().to_string())?
  {
    if chunk.len() as u64 > max_bytes - out.len() as u64 {
      return Err("上游文件超过大小上限".into());
    }
    out.extend_from_slice(&chunk);
  }
  Ok(out)
}

async fn fetch_url(
  client: &reqwest::Client,
  url: &str,
  max_bytes: u64,
) -> UpstreamOutcome {
  let mut resp = match client.get(url).send().await {
    Ok(r) => r,
    Err(e) => {
      return UpstreamOutcome::Retryable(e.without_url().to_string());
    }
  };
  if resp.status() == StatusCode::NOT_FOUND {
    return UpstreamOutcome::NotFound;
  }
  if !resp.status().is_success() {
    return UpstreamOutcome::Retryable(format!(
      "HTTP {}",
      resp.status().as_u16()
    ));
  }
  match read_limited(&mut resp, max_bytes).await {
    Ok(bytes) => UpstreamOutcome::Ok(bytes),
    Err(err) => UpstreamOutcome::Retryable(err),
  }
}

async fn ensure_cached_from(
  cache_root: &Path,
  build: &str,
  platform: &str,
  expected_sha: &str,
  releases_base: &str,
  proxies: &[Option<wharf_providers::http::ProxyEndpoint>],
) -> Result<PathBuf, ApiError> {
  let target = cache_file(cache_root, build, platform);
  if tokio::fs::metadata(&target)
    .await
    .is_ok_and(|m| m.is_file() && m.len() > 0)
  {
    return Ok(target);
  }
  let lock = fetch_lock(platform).ok_or_else(|| {
    ApiError::invalid(format!("不支持的 CLI 平台：{platform}"))
  })?;
  let _guard = lock.lock().await;
  if tokio::fs::metadata(&target)
    .await
    .is_ok_and(|m| m.is_file() && m.len() > 0)
  {
    return Ok(target);
  }

  let base = releases_base.trim_end_matches('/');
  let allow_http = base.starts_with("http://");
  let gz_url = format!("{base}/build-{build}/wharf-{platform}.gz");
  let raw_url = format!("{base}/build-{build}/wharf-{platform}");
  let mut last_err = String::new();
  let mut not_found = false;
  let mut cached_gz: Option<Vec<u8>> = None;

  for proxy in proxies {
    let client = match upstream_client(proxy.as_ref(), allow_http) {
      Ok(c) => c,
      Err(err) => {
        last_err = err.message;
        continue;
      }
    };
    match fetch_url(&client, &gz_url, MAX_GZ_BYTES).await {
      UpstreamOutcome::Ok(gz) => {
        let expected = expected_sha.to_string();
        let verified = tokio::task::spawn_blocking(move || {
          verify_gzip_binary(&gz, &expected).map(|()| gz)
        })
        .await
        .map_err(|e| {
          ApiError::internal(format!("校验任务异常：{e}"))
        })?;
        match verified {
          Ok(gz) => {
            cached_gz = Some(gz);
            break;
          }
          Err(err) => {
            last_err = err.message;
            continue;
          }
        }
      }
      UpstreamOutcome::Retryable(err) => {
        last_err = err;
        continue;
      }
      UpstreamOutcome::NotFound => {}
    }

    match fetch_url(&client, &raw_url, MAX_RAW_BYTES).await {
      UpstreamOutcome::Ok(raw) => {
        let expected = expected_sha.to_string();
        let packed = tokio::task::spawn_blocking(move || {
          verify_and_compress_raw(&raw, &expected)
        })
        .await
        .map_err(|e| {
          ApiError::internal(format!("校验任务异常：{e}"))
        })?;
        match packed {
          Ok(gz) => {
            cached_gz = Some(gz);
            break;
          }
          Err(err) => {
            last_err = err.message;
            continue;
          }
        }
      }
      UpstreamOutcome::NotFound => {
        not_found = true;
        break;
      }
      UpstreamOutcome::Retryable(err) => {
        last_err = err;
      }
    }
  }

  let Some(gz) = cached_gz else {
    if not_found {
      return Err(
        ApiError::not_found(format!(
          "上游还没有发布构建 {build}（{platform}）的 CLI"
        ))
        .with_hint("这个构建的 CLI 可能还在 CI 里打包，过几分钟再试"),
      );
    }
    return Err(
      ApiError::new(
        ErrorCode::Internal,
        format!("控制面拉取 CLI 缓存失败：{last_err}"),
      )
      .with_hint("检查控制面网络或出口代理配置后重试"),
    );
  };

  let target_write = target.clone();
  let root_clean = cache_root.to_path_buf();
  let build_keep = build.to_string();
  let platform_name = platform.to_string();
  tokio::task::spawn_blocking(move || -> io::Result<()> {
    if let Some(parent) = target_write.parent() {
      std::fs::create_dir_all(parent)?;
    }
    let tmp = target_write.with_file_name(format!(
      ".wharf-{platform_name}.gz.tmp.{}",
      crate::backup::random_hex()
    ));
    let res = std::fs::write(&tmp, &gz)
      .and_then(|()| std::fs::rename(&tmp, &target_write));
    if res.is_err() {
      let _ = std::fs::remove_file(&tmp);
    }
    res?;
    cleanup_old_builds(&root_clean, &build_keep);
    Ok(())
  })
  .await
  .map_err(|e| ApiError::internal(format!("写缓存任务异常：{e}")))?
  .map_err(|e| {
    ApiError::internal(format!("写入 CLI 缓存失败：{e}"))
  })?;

  Ok(target)
}

#[derive(Debug, PartialEq, Eq)]
enum RangeParse {
  None,
  Offset(u64),
  Unsatisfiable,
}

fn parse_range_start(raw: Option<&str>, total: u64) -> RangeParse {
  let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
    return RangeParse::None;
  };
  let Some(spec) = raw.strip_prefix("bytes=") else {
    return RangeParse::None;
  };
  if spec.contains(',') {
    return RangeParse::None;
  }
  let Some((start, end)) = spec.split_once('-') else {
    return RangeParse::None;
  };
  if !end.is_empty() {
    return RangeParse::None;
  }
  let Ok(offset) = start.parse::<u64>() else {
    return RangeParse::None;
  };
  if offset >= total {
    return RangeParse::Unsatisfiable;
  }
  if offset == 0 {
    RangeParse::None
  } else {
    RangeParse::Offset(offset)
  }
}

fn body_with_permit(
  stream: Pin<
    Box<dyn Stream<Item = Result<Bytes, io::Error>> + Send>,
  >,
  permit: Option<OwnedSemaphorePermit>,
) -> Body {
  match permit {
    Some(permit) => Body::from_stream(futures_util::stream::unfold(
      (stream, permit),
      |(mut stream, permit)| async move {
        stream.next().await.map(|item| (item, (stream, permit)))
      },
    )),
    None => Body::from_stream(stream),
  }
}

async fn stream_cached_file(
  path: &Path,
  build: &str,
  expected_sha: &str,
  want_gzip: bool,
  headers: &HeaderMap,
  permit: Option<OwnedSemaphorePermit>,
) -> Response {
  let sha_header = HeaderValue::from_str(expected_sha).ok();
  let build_header = HeaderValue::from_str(build).ok();
  if want_gzip {
    let mut file = match tokio::fs::File::open(path).await {
      Ok(f) => f,
      Err(e) => {
        return AppError(ApiError::internal(format!(
          "读取 CLI 缓存失败：{e}"
        )))
        .into_response();
      }
    };
    let total = match file.metadata().await {
      Ok(m) => m.len(),
      Err(e) => {
        return AppError(ApiError::internal(format!(
          "读取 CLI 缓存信息失败：{e}"
        )))
        .into_response();
      }
    };
    let range_raw =
      headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, start) = match parse_range_start(range_raw, total) {
      RangeParse::None => (StatusCode::OK, 0),
      RangeParse::Offset(offset) => {
        if let Err(e) = file.seek(io::SeekFrom::Start(offset)).await {
          return AppError(ApiError::internal(format!(
            "定位 CLI 缓存失败：{e}"
          )))
          .into_response();
        }
        (StatusCode::PARTIAL_CONTENT, offset)
      }
      RangeParse::Unsatisfiable => {
        let mut resp =
          StatusCode::RANGE_NOT_SATISFIABLE.into_response();
        if let Ok(v) =
          HeaderValue::from_str(&format!("bytes */{total}"))
        {
          resp.headers_mut().insert(header::CONTENT_RANGE, v);
        }
        return resp;
      }
    };
    let remaining = total - start;
    let mut builder = Response::builder()
      .status(status)
      .header(header::CONTENT_TYPE, "application/gzip")
      .header(header::CONTENT_LENGTH, remaining.to_string())
      .header(header::ACCEPT_RANGES, "bytes")
      .header(header::CACHE_CONTROL, "no-transform");
    if status == StatusCode::PARTIAL_CONTENT {
      let last = total.saturating_sub(1);
      builder = builder.header(
        header::CONTENT_RANGE,
        format!("bytes {start}-{last}/{total}"),
      );
    }
    if let Some(v) = sha_header {
      builder = builder.header("x-wharf-cli-sha256", v);
    }
    if let Some(v) = build_header {
      builder = builder.header("x-wharf-cli-build", v);
    }
    let body =
      body_with_permit(Box::pin(ReaderStream::new(file)), permit);
    return builder.body(body).unwrap_or_else(|_| {
      StatusCode::INTERNAL_SERVER_ERROR.into_response()
    });
  }

  let open_path = path.to_path_buf();
  let (tx, rx) =
    tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(4);
  tokio::task::spawn_blocking(move || {
    let file = match std::fs::File::open(&open_path) {
      Ok(f) => f,
      Err(e) => {
        let _ = tx.blocking_send(Err(e));
        return;
      }
    };
    let mut dec = GzDecoder::new(file);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
      match dec.read(&mut buf) {
        Ok(0) => break,
        Ok(n) => {
          total += n as u64;
          if total > MAX_RAW_BYTES {
            let _ = tx.blocking_send(Err(io::Error::other(
              "解压后的 CLI 超过大小上限",
            )));
            break;
          }
          if tx
            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
            .is_err()
          {
            break;
          }
        }
        Err(e) => {
          let _ = tx.blocking_send(Err(e));
          break;
        }
      }
    }
  });
  let stream =
    futures_util::stream::unfold(rx, |mut rx| async move {
      rx.recv().await.map(|item| (item, rx))
    });
  let mut builder = Response::builder()
    .status(StatusCode::OK)
    .header(header::CONTENT_TYPE, "application/octet-stream")
    .header(header::CACHE_CONTROL, "no-transform");
  if let Some(v) = sha_header {
    builder = builder.header("x-wharf-cli-sha256", v);
  }
  if let Some(v) = build_header {
    builder = builder.header("x-wharf-cli-build", v);
  }
  let body = body_with_permit(Box::pin(stream), permit);
  builder.body(body).unwrap_or_else(|_| {
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
  })
}

const SCRIPT: &str = r#"#!/bin/sh
# Wharf CLI 安装：curl -fsSL <控制面>/cli.sh | sh -s -- <控制面>
set -eu

# 整个脚本包在函数里：shell 先解析完再执行，管道传入时不会读到一半出错。
main() {
CORE_URL="${1:-}"
while [ "${CORE_URL%/}" != "$CORE_URL" ]; do CORE_URL="${CORE_URL%/}"; done
BUILD="{build}"
DEST="${WHARF_BIN_DIR:-$HOME/.local/bin}"

fail() { printf '\n失败：%s\n' "$1" >&2; exit 1; }

[ "$BUILD" != dev ] || fail "控制面是本地构建（dev），没有对应的 CLI 发布；在仓库里 cargo install --path crates/cli"

case "$(uname -s)" in
  Darwin) os=macos ;;
  Linux) os=linux ;;
  *) fail "不支持的系统：$(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) fail "不支持的架构：$(uname -m)" ;;
esac

case "$os-$arch" in
  linux-amd64) EXPECTED="{sha_linux-amd64}" ;;
  linux-arm64) EXPECTED="{sha_linux-arm64}" ;;
  macos-amd64) EXPECTED="{sha_macos-amd64}" ;;
  macos-arm64) EXPECTED="{sha_macos-arm64}" ;;
esac
[ -n "$EXPECTED" ] || fail "缺少当前平台的 SHA-256 校验和，拒绝安装"

CORE_AUTHORITY="${CORE_URL#http://}"
CORE_AUTHORITY="${CORE_AUTHORITY%%/*}"
CORE_TRUSTED=0
case "$CORE_URL" in
  https://*) CORE_TRUSTED=1 ;;
  http://*)
    case "$CORE_AUTHORITY" in
      *@*) ;;
      localhost | localhost:* | 127.0.0.1 | 127.0.0.1:* | \[::1\] | \[::1\]:*) CORE_TRUSTED=1 ;;
    esac
    ;;
esac

RELEASES="${WHARF_CLI_RELEASES:-{releases}}"
while [ "${RELEASES%/}" != "$RELEASES" ]; do RELEASES="${RELEASES%/}"; done
URL="$RELEASES/build-$BUILD/wharf-$os-$arch"
HAS_GZIP=0
if command -v gzip >/dev/null 2>&1; then HAS_GZIP=1; fi

printf '==> 下载 wharf（构建 %s，%s-%s）\n' "$BUILD" "$os" "$arch"
mkdir -p "$DEST"
TMP="$(mktemp "$DEST/.wharf.tmp.XXXXXX")"
TMP_GZ="${TMP}.gz"
trap 'rm -f "$TMP" "$TMP_GZ"' EXIT

fetch_bin() {
  src="$1"
  gz="$2"
  rm -f "$TMP" "$TMP_GZ"
  if [ "$gz" = 1 ]; then
    if curl -fL --connect-timeout 15 --speed-limit 16384 --speed-time 25 --max-time 300 --retry 2 -o "$TMP_GZ" "$src" \
      && gzip -dc "$TMP_GZ" > "$TMP"; then
      rm -f "$TMP_GZ"
      return 0
    fi
    rm -f "$TMP_GZ" "$TMP"
    return 1
  else
    curl -fL --connect-timeout 15 --speed-limit 16384 --speed-time 25 --max-time 300 --retry 2 -o "$TMP" "$src"
  fi
}

DOWNLOADED=0
if [ "$HAS_GZIP" = 1 ] && fetch_bin "${URL}.gz" 1; then
  DOWNLOADED=1
elif fetch_bin "$URL" 0; then
  DOWNLOADED=1
elif [ "$CORE_TRUSTED" = 1 ]; then
  printf '==> GitHub 下载失败，改从控制面中转下载\n'
  if [ "$HAS_GZIP" = 1 ] && fetch_bin "$CORE_URL/cli/bin/$os-$arch?gzip=1" 1; then
    DOWNLOADED=1
  elif fetch_bin "$CORE_URL/cli/bin/$os-$arch" 0; then
    DOWNLOADED=1
  fi
fi
[ "$DOWNLOADED" = 1 ] \
  || fail "下载失败：${URL}（可检查本机网络/代理，或设置 WHARF_CLI_RELEASES 指定镜像源后重试）"

if command -v sha256sum >/dev/null 2>&1; then
  SUM="$(sha256sum < "$TMP")"
elif command -v shasum >/dev/null 2>&1; then
  SUM="$(shasum -a 256 < "$TMP")"
else
  fail "缺少 sha256sum 或 shasum，无法校验安装包"
fi
[ "$EXPECTED" = "${SUM%% *}" ] || fail "校验和不匹配，已中止安装"
chmod +x "$TMP"
mv "$TMP" "$DEST/wharf"
trap - EXIT
printf '==> 已安装到 %s/wharf\n' "$DEST"

WHARF=wharf
case ":$PATH:" in
  *":$DEST:"*) ;;
  *)
    WHARF="$DEST/wharf"
    printf '\n%s 不在 PATH 里，按你用的 shell 执行一行（写进配置，新开终端生效）：\n' "$DEST"
    printf '  bash：echo '"'"'export PATH="%s:$PATH"'"'"' >> ~/.bashrc\n' "$DEST"
    printf '  zsh： echo '"'"'export PATH="%s:$PATH"'"'"' >> ~/.zshrc\n' "$DEST"
    printf '  fish：fish_add_path %s\n' "$DEST"
    ;;
esac

# Skill：正本放在 ~/.agents/skills/wharf（Codex 等读这里），其他 agent 的 skills 目录软链过去，
# 以后更新只换正本。只给本机已经装了的 agent 建链接。
if [ "$CORE_TRUSTED" = 1 ]; then
  SKILL_DIR="$HOME/.agents/skills/wharf"
  mkdir -p "$SKILL_DIR"
  if curl -fsSL --proto "=http,https" --proto-redir "=https" --noproxy "localhost,127.0.0.1,::1" --connect-timeout 15 --max-time 60 -o "$SKILL_DIR/SKILL.md.tmp" "$CORE_URL/skill.md"; then
    mv "$SKILL_DIR/SKILL.md.tmp" "$SKILL_DIR/SKILL.md"
    printf '==> 已安装 Skill：%s/SKILL.md\n' "$SKILL_DIR"
    for AGENT_HOME in "$HOME/.claude"; do
      [ -d "$AGENT_HOME" ] || continue
      LINK="$AGENT_HOME/skills/wharf"
      mkdir -p "$AGENT_HOME/skills"
      # 旧版本装的是普通目录：只有 SKILL.md 时换成链接，有别的文件就不动。
      if [ -d "$LINK" ] && [ ! -L "$LINK" ]; then
        rm -f "$LINK/SKILL.md"
        rmdir "$LINK" 2>/dev/null || { printf '==> %s 里有其他文件，没有改成链接\n' "$LINK"; continue; }
      fi
      ln -sfn "$SKILL_DIR" "$LINK"
      printf '==> 已链接：%s -> %s\n' "$LINK" "$SKILL_DIR"
    done
  else
    rm -f "$SKILL_DIR/SKILL.md.tmp"
    printf '==> Skill 下载失败，跳过：%s/skill.md\n' "$CORE_URL"
  fi
elif [ -n "$CORE_URL" ]; then
  printf '==> 登录后用 wharf ops self-update 同步 Skill\n'
fi

LOGIN="$WHARF login --url ${CORE_URL:-<控制面地址>} --core-key {core_key}"
# 已经登录过（比如这次是更新）就不再登录。
if [ -n "$CORE_URL" ] && "$WHARF" status --json >/dev/null 2>&1; then
  printf '==> 已登录，完成\n'
  return 0
fi
# 有终端就直接登录；管道运行时标准输入是脚本本身，所以从 /dev/tty 读。
if [ -n "$CORE_URL" ] && { : </dev/tty; } 2>/dev/null; then
  printf '\n==> 登录：粘贴页面上新建的访问令牌\n'
  if "$WHARF" login --url "$CORE_URL" --core-key "{core_key}" </dev/tty; then
    "$WHARF" status || true
    return 0
  fi
  printf '\n登录没有完成，可以稍后重试：\n  %s\n' "$LOGIN"
  return 0
fi

printf '\n下一步（会提示输入 token，粘贴页面上新建的 token）：\n'
printf '  %s\n' "$LOGIN"
printf '  %s status\n' "$WHARF"
}

main "$@"
"#;

#[tokio::test]
async fn install_script_refuses_remote_plaintext() {
  let hash = "a".repeat(64);
  let hashes =
    parse_sha256sums(&format!("{hash}  wharf-linux-amd64"));
  assert_eq!(
    script_response(false, "http", "", &hashes).status(),
    StatusCode::BAD_REQUEST
  );
  for (local, proto) in [(true, "http"), (false, "https")] {
    let response = script_response(local, proto, "", &hashes);
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
      .await
      .unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
      text.contains(&hash)
        && text.contains("sha256sum")
        && text.contains("mktemp \"$DEST/")
        && text.contains("/cli/bin/$os-$arch")
    );
  }
}

#[test]
fn install_script_strips_trailing_slash() {
  assert!(
    SCRIPT.contains(
      r#"while [ "${CORE_URL%/}" != "$CORE_URL" ]; do CORE_URL="${CORE_URL%/}"; done"#
    )
  );
  // 实际用 POSIX sh 验证去尾斜杠结果不会产生 //skill.md。
  let out = std::process::Command::new("sh")
    .arg("-c")
    .arg(
      r#"CORE_URL="$1"; while [ "${CORE_URL%/}" != "$CORE_URL" ]; do CORE_URL="${CORE_URL%/}"; done; printf '%s/skill.md' "$CORE_URL""#,
    )
    .arg("--")
    .arg("https://core.example.test///")
    .output()
    .unwrap();
  assert!(out.status.success());
  assert_eq!(
    String::from_utf8_lossy(&out.stdout),
    "https://core.example.test/skill.md"
  );
}

#[test]
fn range_header_parser_validates_offsets() {
  assert_eq!(parse_range_start(None, 100), RangeParse::None);
  assert_eq!(
    parse_range_start(Some("bytes=0-"), 100),
    RangeParse::None
  );
  assert_eq!(
    parse_range_start(Some("bytes=16-"), 100),
    RangeParse::Offset(16)
  );
  assert_eq!(
    parse_range_start(Some("bytes=100-"), 100),
    RangeParse::Unsatisfiable
  );
  assert_eq!(
    parse_range_start(Some("bytes=10-20"), 100),
    RangeParse::None
  );
  assert_eq!(
    parse_range_start(Some("bytes=1-2,3-4"), 100),
    RangeParse::None
  );
}

#[tokio::test]
async fn relay_caches_gz_falls_back_to_raw_and_rejects_tampered() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let mac_bin = b"\xcf\xfa\xed\xfe-macos-fixture-payload".to_vec();
  let mac_sha = hex::encode(Sha256::digest(&mac_bin));
  let mac_gz = verify_and_compress_raw(&mac_bin, &mac_sha).unwrap();

  let linux_bin = b"\x7fELF-linux-fixture-payload".to_vec();
  let linux_sha = hex::encode(Sha256::digest(&linux_bin));

  let tampered_bin = b"\x7fELF-tampered-payload".to_vec();
  let tampered_gz = verify_and_compress_raw(
    &tampered_bin,
    &hex::encode(Sha256::digest(&tampered_bin)),
  )
  .unwrap();

  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let mac_gz_srv = mac_gz.clone();
  let linux_bin_srv = linux_bin.clone();
  let tampered_gz_srv = tampered_gz.clone();
  let server = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      let mut req = Vec::new();
      while !req.ends_with(b"\r\n\r\n") && req.len() < 8192 {
        let Ok(b) = sock.read_u8().await else { break };
        req.push(b);
      }
      let line = String::from_utf8_lossy(&req);
      let path = line
        .lines()
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .unwrap_or_default();
      let (status, body): (&str, &[u8]) = match path {
        "/build-abc1234/wharf-macos-arm64.gz" => {
          ("200 OK", &mac_gz_srv)
        }
        "/build-abc1234/wharf-linux-amd64" => {
          ("200 OK", &linux_bin_srv)
        }
        "/build-abc1234/wharf-linux-arm64.gz" => {
          ("200 OK", &tampered_gz_srv)
        }
        _ => ("404 Not Found", b""),
      };
      let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
      );
      let _ = sock.write_all(head.as_bytes()).await;
      let _ = sock.write_all(body).await;
    }
  });

  let dir = tempfile::tempdir().unwrap();
  let stale = dir.path().join("old0000");
  std::fs::create_dir_all(&stale).unwrap();
  let base = format!("http://{addr}");

  // 1. 优先命中的 .gz 正常校验落盘，同时清理旧构建缓存。
  let mac_cached = ensure_cached_from(
    dir.path(),
    "abc1234",
    "macos-arm64",
    &mac_sha,
    &base,
    &[None],
  )
  .await
  .unwrap();
  assert_eq!(std::fs::read(&mac_cached).unwrap(), mac_gz);
  assert!(!stale.exists());

  // 支持 Range 断点续传和服务端流式解压。
  let mut range_headers = HeaderMap::new();
  range_headers
    .insert(header::RANGE, HeaderValue::from_static("bytes=5-"));
  let partial = stream_cached_file(
    &mac_cached,
    "abc1234",
    &mac_sha,
    true,
    &range_headers,
    None,
  )
  .await;
  assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
  let part_bytes = axum::body::to_bytes(partial.into_body(), 1024)
    .await
    .unwrap();
  assert_eq!(part_bytes.as_ref(), &mac_gz[5..]);

  let plain = stream_cached_file(
    &mac_cached,
    "abc1234",
    &mac_sha,
    false,
    &HeaderMap::new(),
    None,
  )
  .await;
  assert_eq!(plain.status(), StatusCode::OK);
  let plain_bytes =
    axum::body::to_bytes(plain.into_body(), 1024).await.unwrap();
  assert_eq!(plain_bytes.as_ref(), mac_bin.as_slice());

  // 2. .gz 404 时回退拉裸文件并压缩缓存。
  let linux_cached = ensure_cached_from(
    dir.path(),
    "abc1234",
    "linux-amd64",
    &linux_sha,
    &base,
    &[None],
  )
  .await
  .unwrap();
  verify_gzip_binary(
    &std::fs::read(&linux_cached).unwrap(),
    &linux_sha,
  )
  .unwrap();

  // 3. 校验和不匹配时拒绝缓存。
  let bad = ensure_cached_from(
    dir.path(),
    "abc1234",
    "linux-arm64",
    &linux_sha,
    &base,
    &[None],
  )
  .await;
  assert!(bad.is_err());

  server.abort();
}
