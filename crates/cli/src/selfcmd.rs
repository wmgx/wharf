//! CLI 自己：`whoami`、`self-update`、`commands --changes`。

use std::{
  io::Read,
  path::PathBuf,
  time::{Duration, Instant},
};

use flate2::read::GzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wharf_api_types::{ApiError, ErrorCode};

use crate::{
  client::{CliError, CliResult, Client},
  commands::out,
  progress::{Progress, human_bytes},
  view::cache_dir,
};

const MINE: &str = env!("WHARF_CLI_BUILD");
/// 控制面太旧、`/api/version` 里没有下载前缀时用。
const DEFAULT_RELEASES: &str =
  "https://github.com/wmgx/wharf/releases/download";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DIRECT_READ_TIMEOUT: Duration = Duration::from_secs(20);
const RELAY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const SKILL_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESUME_ATTEMPTS: usize = 3;
const MAX_RAW_BYTES: u64 = 128 * 1024 * 1024;
const MAX_GZ_BYTES: u64 = 64 * 1024 * 1024;
/// 有控制面中转兜底时，前 12 秒给直连慢启动留足观察期，之后持续低于 64 KiB/s 且剩余超过 90 秒就切中转。
const SLOW_GRACE: Duration = Duration::from_secs(12);
const MIN_DIRECT_BPS: u64 = 64 * 1024;
const SLOW_ETA_SECS: u64 = 90;

pub async fn whoami(c: &Client, j: bool) -> CliResult<()> {
  let me: Value = c.get("/api/whoami").await?;
  let mut v = json!({
    "name": me["name"],
    "human": me["human"],
    "perms": me["perms"],
    "url": c.base(),
    "cli_build": MINE,
    "core_build": me["build"],
    "core_version": me["version"],
  });
  for key in ["expires_at", "allowed_from", "services"] {
    if let Some(value) = me.get(key) {
      v[key] = value.clone();
    }
  }
  out(j, &v, |v| {
    let perms: Vec<&str> = v["perms"]
      .as_array()
      .map(|a| a.iter().filter_map(Value::as_str).collect())
      .unwrap_or_default();
    println!(
      "{}（{}）",
      v["name"].as_str().unwrap_or("-"),
      if v["human"] == true {
        "页面登录"
      } else {
        "token"
      }
    );
    println!("权限：{}", perms.join("、"));
    if let Some(time) = v["expires_at"]
      .as_str()
      .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
    {
      println!(
        "有效期：{}",
        time.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M")
      );
    }
    for (key, label) in
      [("allowed_from", "来源"), ("services", "服务")]
    {
      let values = v[key]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
      if !values.is_empty() {
        println!("{label}：{}", values.join("、"));
      }
    }
    println!(
      "控制面：{}  构建 {}",
      c.base(),
      v["core_build"].as_str().unwrap_or("-")
    );
    println!("本机 CLI：构建 {MINE}");
  });
  Ok(())
}

fn platform() -> CliResult<(&'static str, &'static str)> {
  let os = match std::env::consts::OS {
    "macos" => "macos",
    "linux" => "linux",
    other => {
      return Err(
        ApiError::invalid(format!("不支持的系统：{other}")).into(),
      );
    }
  };
  let arch = match std::env::consts::ARCH {
    "x86_64" => "amd64",
    "aarch64" => "arm64",
    other => {
      return Err(
        ApiError::invalid(format!("不支持的架构：{other}")).into(),
      );
    }
  };
  Ok((os, arch))
}

/// 下载来的是不是可执行文件：ELF 或 Mach-O 开头。防止把出错页面装成 wharf。
fn executable(bytes: &[u8]) -> bool {
  const MAGICS: [&[u8]; 4] = [
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xcf",
  ];
  MAGICS.iter().any(|m| bytes.starts_with(m))
}

#[derive(Debug)]
enum FetchError {
  NotFound,
  Slow(String),
  Failed(String),
  Tampered(ApiError),
}

impl FetchError {
  fn summary(&self) -> &str {
    match self {
      Self::NotFound => "HTTP 404",
      Self::Slow(reason) | Self::Failed(reason) => reason,
      Self::Tampered(err) => &err.message,
    }
  }
}

fn redact_credentials(text: &str) -> String {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(scheme_end) = rest.find("://") {
    let after = scheme_end + 3;
    out.push_str(&rest[..after]);
    rest = &rest[after..];
    let authority_end = rest
      .find(|c: char| {
        c.is_whitespace()
          || matches!(c, '/' | '?' | '#' | ')' | ']' | '"' | '\'')
      })
      .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some((_, host)) = authority.rsplit_once('@') {
      out.push_str("***@");
      out.push_str(host);
    } else {
      out.push_str(authority);
    }
    rest = &rest[authority_end..];
  }
  out.push_str(rest);
  out
}

fn reqwest_reason(e: &reqwest::Error) -> String {
  use std::error::Error as _;
  let mut parts = vec![e.without_url().to_string()];
  let mut cur = e.source();
  while let Some(src) = cur {
    let text = src.to_string();
    if !text.is_empty() && !parts.iter().any(|p| p == &text) {
      parts.push(text);
    }
    cur = src.source();
  }
  redact_credentials(&parts.join("："))
}

/// 解析 `Content-Range: bytes <start>-<end>/<total|*>`，返回 `(start, total)`。
fn parse_content_range(
  raw: Option<&str>,
) -> Option<(u64, Option<u64>)> {
  let raw = raw?.trim().strip_prefix("bytes ")?;
  let (range, total) = raw.split_once('/')?;
  let (start, _) = range.split_once('-')?;
  let start = start.trim().parse::<u64>().ok()?;
  let total = if total.trim() == "*" {
    None
  } else {
    Some(total.trim().parse::<u64>().ok()?)
  };
  Some((start, total))
}

fn should_abort_slow(
  elapsed: Duration,
  received: u64,
  total: Option<u64>,
) -> bool {
  if elapsed < SLOW_GRACE {
    return false;
  }
  let secs = elapsed.as_secs_f64();
  if secs <= 0.0 {
    return false;
  }
  let bps = (received as f64 / secs) as u64;
  if bps >= MIN_DIRECT_BPS {
    return false;
  }
  match total {
    Some(t) if t > received => {
      bps == 0 || (t - received) / bps > SLOW_ETA_SECS
    }
    Some(_) => false,
    None => true,
  }
}

fn decode_if_gzip(bytes: Vec<u8>) -> Result<Vec<u8>, String> {
  if !bytes.starts_with(&[0x1f, 0x8b]) {
    return Ok(bytes);
  }
  let mut dec = GzDecoder::new(bytes.as_slice());
  let mut out = Vec::new();
  let mut buf = [0u8; 64 * 1024];
  loop {
    let n = dec
      .read(&mut buf)
      .map_err(|e| format!("解压 gzip 失败：{e}"))?;
    if n == 0 {
      break;
    }
    if n as u64 > MAX_RAW_BYTES - out.len() as u64 {
      return Err("解压后的文件超过大小上限".into());
    }
    out.extend_from_slice(&buf[..n]);
  }
  Ok(out)
}

fn verify_downloaded(
  bytes: Vec<u8>,
  expected: &str,
) -> Result<Vec<u8>, FetchError> {
  let raw = decode_if_gzip(bytes).map_err(FetchError::Failed)?;
  if !executable(&raw) {
    return Err(FetchError::Failed("下载到的不是可执行文件".into()));
  }
  match verify_sha256(&raw, expected) {
    Ok(()) => Ok(raw),
    Err(CliError::Api(err)) => Err(FetchError::Tampered(err)),
    Err(CliError::Exit(_)) => {
      Err(FetchError::Failed("校验和验证失败".into()))
    }
  }
}

async fn download_http_with_resume(
  http: &reqwest::Client,
  url: &str,
  max_bytes: u64,
  allow_slow_abort: bool,
  progress: &Progress,
) -> Result<Vec<u8>, FetchError> {
  let mut buf: Vec<u8> = Vec::new();
  let mut total: Option<u64> = None;
  let mut last_err = String::new();
  let started = Instant::now();

  for attempt in 0..MAX_RESUME_ATTEMPTS {
    let resuming = !buf.is_empty();
    let mut req = http.get(url);
    if resuming {
      req = req.header(
        reqwest::header::RANGE,
        format!("bytes={}-", buf.len()),
      );
    }
    let mut resp = match req.send().await {
      Ok(r) => r,
      Err(e) => {
        last_err = reqwest_reason(&e);
        if attempt + 1 < MAX_RESUME_ATTEMPTS {
          tokio::time::sleep(Duration::from_secs(1)).await;
          continue;
        }
        return Err(FetchError::Failed(last_err));
      }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
      return Err(FetchError::NotFound);
    }
    if status == reqwest::StatusCode::PARTIAL_CONTENT && resuming {
      let range_header = resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok());
      match parse_content_range(range_header) {
        Some((start, range_total)) if start == buf.len() as u64 => {
          total = range_total.or_else(|| {
            resp.content_length().map(|len| buf.len() as u64 + len)
          });
        }
        _ => {
          buf.clear();
          progress.set(0);
          last_err = "服务端返回的断点续传区间无效".into();
          if attempt + 1 < MAX_RESUME_ATTEMPTS {
            continue;
          }
          return Err(FetchError::Failed(last_err));
        }
      }
    } else if status == reqwest::StatusCode::OK {
      buf.clear();
      progress.set(0);
      total = resp.content_length();
    } else {
      last_err = format!("HTTP {}", status.as_u16());
      if status.is_server_error() && attempt + 1 < MAX_RESUME_ATTEMPTS
      {
        tokio::time::sleep(Duration::from_secs(1)).await;
        continue;
      }
      return Err(FetchError::Failed(last_err));
    }
    if total.is_some_and(|t| t > max_bytes) {
      return Err(FetchError::Failed("下载文件超过大小上限".into()));
    }
    progress.set_total(total);

    let mut interrupted = false;
    loop {
      match resp.chunk().await {
        Ok(Some(chunk)) => {
          if chunk.len() as u64 > max_bytes - buf.len() as u64 {
            return Err(FetchError::Failed(
              "下载文件超过大小上限".into(),
            ));
          }
          buf.extend_from_slice(&chunk);
          progress.add(chunk.len() as u64);
          if allow_slow_abort
            && should_abort_slow(
              started.elapsed(),
              buf.len() as u64,
              total,
            )
          {
            let bps = (buf.len() as f64
              / started.elapsed().as_secs_f64().max(1.0))
              as u64;
            return Err(FetchError::Slow(format!(
              "下载过慢（约 {}/s）",
              human_bytes(bps)
            )));
          }
        }
        Ok(None) => break,
        Err(e) => {
          last_err = reqwest_reason(&e);
          interrupted = true;
          break;
        }
      }
    }
    if !interrupted
      && total
        .is_none_or(|expected_len| buf.len() as u64 == expected_len)
    {
      return Ok(buf);
    }
    if !interrupted {
      last_err = "连接提前关闭，文件未下载完整".into();
    }
    if attempt + 1 < MAX_RESUME_ATTEMPTS {
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
  }
  Err(FetchError::Failed(last_err))
}

async fn fetch_direct_binary(
  http: &reqwest::Client,
  base_url: &str,
  expected: &str,
  allow_slow_abort: bool,
  progress: &Progress,
) -> Result<Vec<u8>, FetchError> {
  let gz_url = format!("{base_url}.gz");
  match download_http_with_resume(
    http,
    &gz_url,
    MAX_GZ_BYTES,
    allow_slow_abort,
    progress,
  )
  .await
  {
    Ok(bytes) => return verify_downloaded(bytes, expected),
    Err(FetchError::NotFound) => {}
    Err(err) => return Err(err),
  }
  let bytes = download_http_with_resume(
    http,
    base_url,
    MAX_RAW_BYTES,
    allow_slow_abort,
    progress,
  )
  .await?;
  verify_downloaded(bytes, expected)
}

async fn download_relay_with_resume(
  c: &Client,
  platform: &str,
  expected: &str,
  progress: &Progress,
) -> CliResult<Vec<u8>> {
  let path = format!("/api/cli/bin/{platform}?gzip=1");
  let mut buf: Vec<u8> = Vec::new();
  let mut total: Option<u64> = None;
  let mut last_err: Option<CliError> = None;

  for attempt in 0..MAX_RESUME_ATTEMPTS {
    let resuming = !buf.is_empty();
    let mut resp = match c
      .download_response_with_range(
        &path,
        DOWNLOAD_TIMEOUT,
        resuming.then_some(buf.len() as u64),
      )
      .await
    {
      Ok(r) => r,
      Err(err) => {
        last_err = Some(err);
        if attempt + 1 < MAX_RESUME_ATTEMPTS {
          tokio::time::sleep(Duration::from_secs(1)).await;
          continue;
        }
        return Err(last_err.unwrap());
      }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::PARTIAL_CONTENT && resuming {
      let range_header = resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok());
      match parse_content_range(range_header) {
        Some((start, range_total)) if start == buf.len() as u64 => {
          total = range_total.or_else(|| {
            resp.content_length().map(|len| buf.len() as u64 + len)
          });
        }
        _ => {
          buf.clear();
          progress.set(0);
          last_err = Some(
            ApiError::internal("控制面返回的续传区间无效").into(),
          );
          if attempt + 1 < MAX_RESUME_ATTEMPTS {
            continue;
          }
          return Err(last_err.unwrap());
        }
      }
    } else {
      buf.clear();
      progress.set(0);
      total = resp.content_length();
    }
    if total.is_some_and(|t| t > MAX_RAW_BYTES) {
      return Err(ApiError::internal("中转文件超过大小上限").into());
    }
    progress.set_total(total);

    let mut interrupted = false;
    loop {
      match tokio::time::timeout(RELAY_READ_TIMEOUT, resp.chunk())
        .await
      {
        Ok(Ok(Some(chunk))) => {
          if chunk.len() as u64 > MAX_RAW_BYTES - buf.len() as u64 {
            return Err(
              ApiError::internal("中转文件超过大小上限").into(),
            );
          }
          buf.extend_from_slice(&chunk);
          progress.add(chunk.len() as u64);
        }
        Ok(Ok(None)) => break,
        Ok(Err(e)) => {
          last_err = Some(
            ApiError::internal(format!(
              "控制面中转下载中断：{}",
              reqwest_reason(&e)
            ))
            .into(),
          );
          interrupted = true;
          break;
        }
        Err(_) => {
          last_err = Some(
            ApiError::new(
              ErrorCode::Timeout,
              "控制面中转读取数据超时",
            )
            .into(),
          );
          interrupted = true;
          break;
        }
      }
    }
    if !interrupted
      && total
        .is_none_or(|expected_len| buf.len() as u64 == expected_len)
    {
      return match verify_downloaded(buf, expected) {
        Ok(raw) => Ok(raw),
        Err(FetchError::Tampered(err)) => Err(err.into()),
        Err(err) => {
          Err(ApiError::internal(err.summary().to_string()).into())
        }
      };
    }
    if !interrupted {
      last_err = Some(
        ApiError::internal("控制面中转连接提前断开，文件未下完")
          .into(),
      );
    }
    if attempt + 1 < MAX_RESUME_ATTEMPTS {
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
  }
  Err(last_err.unwrap_or_else(|| {
    ApiError::internal("控制面中转下载失败").into()
  }))
}

fn direct_client() -> CliResult<reqwest::Client> {
  reqwest::Client::builder()
    .connect_timeout(CONNECT_TIMEOUT)
    .read_timeout(DIRECT_READ_TIMEOUT)
    .timeout(DOWNLOAD_TIMEOUT)
    .user_agent("wharf-cli")
    .build()
    .map_err(|e| {
      ApiError::internal(format!("初始化下载客户端失败：{e}")).into()
    })
}

fn direct_failure_error(url: &str, err: FetchError) -> CliError {
  match err {
    FetchError::Tampered(api_err) => api_err.into(),
    FetchError::NotFound => ApiError::new(
      ErrorCode::NotFound,
      format!("下载 {url} 失败：HTTP 404"),
    )
    .with_hint("这个构建的 CLI 可能还在 CI 里打包，过几分钟再试")
    .into(),
    FetchError::Slow(reason) | FetchError::Failed(reason) => {
      ApiError::new(
        ErrorCode::Internal,
        format!("下载 {url} 失败：{reason}"),
      )
      .with_hint(
        "检查本机网络或代理，也可设置 WHARF_CLI_RELEASES 指定镜像源后重试",
      )
      .into()
    }
  }
}

/// 写到同目录的临时文件再改名，换到一半出错也不会留下坏的 wharf。
fn replace_exe(bytes: &[u8]) -> CliResult<PathBuf> {
  use std::os::unix::fs::PermissionsExt;
  let io =
    |what: &str, e: std::io::Error| -> crate::client::CliError {
      ApiError::internal(format!("{what}：{e}"))
        .with_hint("没有写权限时用 cli.sh 重新安装到自己的目录")
        .into()
    };
  let exe = std::env::current_exe()
    .and_then(|p| p.canonicalize())
    .map_err(|e| io("找不到本机 wharf 的位置", e))?;
  let dir = exe.parent().unwrap_or(std::path::Path::new("."));
  let tmp = dir.join(format!(".wharf.new.{}", std::process::id()));
  let result = std::fs::write(&tmp, bytes)
    .and_then(|()| {
      std::fs::set_permissions(
        &tmp,
        std::fs::Permissions::from_mode(0o755),
      )
    })
    .and_then(|()| std::fs::rename(&tmp, &exe));
  if let Err(e) = result {
    let _ = std::fs::remove_file(&tmp);
    return Err(io(&format!("替换 {} 失败", exe.display()), e));
  }
  Ok(exe)
}

fn valid_skill(bytes: &[u8]) -> bool {
  std::str::from_utf8(bytes).is_ok_and(|text| {
    text.len() >= 100
      && text.starts_with("---")
      && text.lines().any(|line| line.trim() == "name: wharf")
  })
}

/// 通过已验证的控制面通道同步 Skill。
async fn update_skill(c: &Client) -> Option<String> {
  let path = PathBuf::from(std::env::var_os("HOME")?)
    .join(".agents/skills/wharf/SKILL.md");
  std::fs::create_dir_all(path.parent()?).ok()?;
  let mut text = Vec::new();
  let fetched = c
    .download("/skill.md", SKILL_TIMEOUT, |b| {
      text.extend_from_slice(b);
      Ok(())
    })
    .await;
  let tmp = path.with_extension(format!(
    "md.tmp.{}.{}",
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .ok()?
      .as_millis()
  ));
  let saved = fetched.is_ok()
    && valid_skill(&text)
    && std::fs::write(&tmp, &text).is_ok()
    && std::fs::rename(&tmp, &path).is_ok();
  if !saved {
    let _ = std::fs::remove_file(&tmp);

    return None;
  }
  Some(path.display().to_string())
}

/// 用新装的 wharf 比较命令变化，最多等 30 秒。
async fn new_changes(exe: &PathBuf) -> Value {
  let run = tokio::process::Command::new(exe)
    .args(["--json", "commands", "--changes"])
    .kill_on_drop(true)
    .output();
  match tokio::time::timeout(Duration::from_secs(30), run).await {
    Ok(Ok(o)) if o.status.success() => {
      serde_json::from_slice(&o.stdout).unwrap_or(Value::Null)
    }
    _ => Value::Null,
  }
}

pub async fn self_update(c: &Client, j: bool) -> CliResult<()> {
  let result = self_update_data(c, j).await?;
  if j {
    crate::print::json(&result);
  }
  Ok(())
}

pub async fn self_update_data(
  c: &Client,
  j: bool,
) -> CliResult<Value> {
  crate::client::suppress_build_warn();
  let v: Value = c.get("/api/version").await?;
  let target = v["build"].as_str().unwrap_or_default().to_string();
  if target.is_empty() || target == "dev" {
    return Err(
      ApiError::invalid(
        "控制面是本地构建（dev），没有对应的 CLI 发布",
      )
      .with_hint("在仓库里 cargo install --path crates/cli")
      .into(),
    );
  }
  if target == MINE {
    let skill = update_skill(c).await;
    let warnings = skill_warnings(skill.is_some(), j);
    if !j {
      println!("本机 wharf 已经是构建 {MINE}，和控制面一致");
    }
    return Ok(
      json!({"updated": false, "build": MINE, "skill": skill, "warnings": warnings}),
    );
  }
  let env_releases = std::env::var("WHARF_CLI_RELEASES")
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty());
  let releases = env_releases
    .as_deref()
    .or_else(|| v["cli_releases"].as_str())
    .unwrap_or(DEFAULT_RELEASES)
    .trim_end_matches('/');
  let relay_enabled = v["cli_relay"].as_bool().unwrap_or(false);
  let (os, arch) = platform()?;
  let expected = required_sha256(&v, &target, os, arch)?;
  let url = format!("{releases}/build-{target}/wharf-{os}-{arch}");
  if !j {
    println!("下载 wharf 构建 {target}（{os}-{arch}）");
  }
  let http = direct_client()?;
  let progress = Progress::new(format!("下载 wharf {target}"), None);
  let (bytes, source) = match fetch_direct_binary(
    &http,
    &url,
    expected,
    relay_enabled,
    &progress,
  )
  .await
  {
    Ok(bytes) => (bytes, "direct"),
    Err(direct_err) if relay_enabled => {
      progress.clear();
      if !j && !crate::print::is_quiet() {
        eprintln!(
          "直连下载失败（{}），改从控制面中转下载",
          direct_err.summary()
        );
      }
      progress.set_label(format!("控制面中转 wharf {target}"));
      progress.set(0);
      progress.set_total(None);
      match download_relay_with_resume(
        c,
        &format!("{os}-{arch}"),
        expected,
        &progress,
      )
      .await
      {
        Ok(bytes) => (bytes, "relay"),
        Err(relay_err) => {
          progress.finish();
          return Err(relay_err);
        }
      }
    }
    Err(direct_err) => {
      progress.finish();
      return Err(direct_failure_error(&url, direct_err));
    }
  };
  progress.finish();
  save_snapshot(&crate::describe::commands(&[]));
  let exe = replace_exe(&bytes)?;
  let skill = update_skill(c).await;
  let warnings = skill_warnings(skill.is_some(), j);
  let changes = new_changes(&exe).await;
  let result = json!({
    "updated": true,
    "from": MINE,
    "build": target,
    "source": source,
    "path": exe.display().to_string(),
    "skill": skill,
    "changes": changes,
    "warnings": warnings,
  });
  if !j {
    let r = &result;
    println!("已换成构建 {target}：{}", exe.display());
    if let Some(s) = r["skill"].as_str() {
      println!("已更新 Skill：{s}");
    }
    print_changes(&r["changes"]);
  }
  Ok(result)
}

// 命令变化

fn snapshot_dir() -> PathBuf {
  cache_dir().join("commands")
}

/// 存一份这个构建的命令清单。dev 构建每次都可能不一样，不存。
pub fn save_snapshot(commands: &Value) {
  let build = commands["build"].as_str().unwrap_or("dev");
  if build == "dev" {
    return;
  }
  let dir = snapshot_dir();
  let _ = std::fs::create_dir_all(&dir);
  let _ = std::fs::write(
    dir.join(format!("{build}.json")),
    commands.to_string(),
  );
}

/// 本机最近用过的另一个构建的命令清单。
fn previous_snapshot(current: &str) -> Option<Value> {
  let mut files: Vec<(std::time::SystemTime, PathBuf)> =
    std::fs::read_dir(snapshot_dir())
      .ok()?
      .filter_map(Result::ok)
      .map(|e| e.path())
      .filter(|p| {
        p.extension().is_some_and(|x| x == "json")
          && p.file_stem().is_some_and(|s| s != current)
      })
      .filter_map(|p| Some((p.metadata().ok()?.modified().ok()?, p)))
      .collect();
  files.sort();
  let (_, path) = files.pop()?;
  serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn by_name<'a>(
  v: &'a Value,
  key: &str,
  field: &str,
) -> Vec<(&'a str, &'a Value)> {
  v[key]
    .as_array()
    .map(|a| {
      a.iter()
        .filter_map(|c| Some((c[field].as_str()?, c)))
        .collect()
    })
    .unwrap_or_default()
}

fn find<'a>(
  list: &[(&str, &'a Value)],
  name: &str,
) -> Option<&'a Value> {
  list.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

fn normalize_arg(value: &Value) -> Value {
  let Some(map) = value.as_object() else {
    return value.clone();
  };
  let takes_value = map.get("value") == Some(&json!(true));
  let redundant_false = !takes_value
    && map
      .get("default")
      .and_then(Value::as_array)
      .is_some_and(|d| d.as_slice() == [json!("false")]);
  if !redundant_false {
    return value.clone();
  }
  let mut next = map.clone();
  next.remove("default");
  Value::Object(next)
}

fn normalized_args(v: &Value, key: &str) -> Vec<(String, Value)> {
  v[key]
    .as_array()
    .map(|a| {
      a.iter()
        .filter_map(|c| {
          Some((c["arg"].as_str()?.to_string(), normalize_arg(c)))
        })
        .collect()
    })
    .unwrap_or_default()
}

fn effective_cmd_args(
  root: &Value,
  cmd: &Value,
  expand_apply: bool,
) -> Vec<(String, Value)> {
  let mut list = normalized_args(cmd, "args");
  if expand_apply && cmd["apply_args"] == true {
    for (name, val) in normalized_args(root, "apply_args") {
      if !list.iter().any(|(existing, _)| existing == &name) {
        list.push((name, val));
      }
    }
  }
  list
}

fn find_arg<'a>(
  list: &'a [(String, Value)],
  name: &str,
) -> Option<&'a Value> {
  list.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

fn args_list_diff(
  old: &[(String, Value)],
  new: &[(String, Value)],
) -> (Vec<String>, Vec<String>, Vec<String>) {
  let added = new
    .iter()
    .filter(|(arg, _)| find_arg(old, arg).is_none())
    .map(|(arg, _)| arg.clone())
    .collect();
  let removed = old
    .iter()
    .filter(|(arg, _)| find_arg(new, arg).is_none())
    .map(|(arg, _)| arg.clone())
    .collect();
  let changed = new
    .iter()
    .filter(|(arg, value)| {
      find_arg(old, arg).is_some_and(|old| old != value)
    })
    .map(|(arg, _)| arg.clone())
    .collect();
  (added, removed, changed)
}

fn strip_args_fields(v: &Value) -> serde_json::Map<String, Value> {
  let mut map = v.as_object().cloned().unwrap_or_default();
  map.remove("args");
  map.remove("apply_args");
  map
}

/// 两份命令清单的差异：新增、删除的命令，以及参数或说明变了的命令。
pub fn changes(old: &Value, new: &Value) -> Value {
  let old_cmds = by_name(old, "commands", "command");
  let new_cmds = by_name(new, "commands", "command");
  let added: Vec<&str> = new_cmds
    .iter()
    .filter(|(n, _)| find(&old_cmds, n).is_none())
    .map(|(n, _)| *n)
    .collect();
  let removed: Vec<&str> = old_cmds
    .iter()
    .filter(|(n, _)| find(&new_cmds, n).is_none())
    .map(|(n, _)| *n)
    .collect();
  let both_factored = old.get("apply_args").is_some()
    && new.get("apply_args").is_some();
  let mut changed = Vec::new();
  for (name, nv) in &new_cmds {
    let Some(ov) = find(&old_cmds, name) else {
      continue;
    };
    if ov == *nv {
      continue;
    }
    let expand =
      !both_factored || ov["apply_args"] != nv["apply_args"];
    let old_args = effective_cmd_args(old, ov, expand);
    let new_args = effective_cmd_args(new, nv, expand);
    let (args_added, args_removed, args_changed) =
      args_list_diff(&old_args, &new_args);
    let other_changed =
      strip_args_fields(ov) != strip_args_fields(nv);
    if args_added.is_empty()
      && args_removed.is_empty()
      && args_changed.is_empty()
      && !other_changed
    {
      continue;
    }
    let meta_changed = ["effect", "perms", "returns", "dry_run"]
      .iter()
      .any(|key| ov[*key] != nv[*key]);
    changed.push(json!({
      "command": name,
      "meta_changed": meta_changed,
      "about_changed": ov["about"] != nv["about"] || ov["details"] != nv["details"],
      "args_added": args_added,
      "args_removed": args_removed,
      "args_changed": args_changed,
    }));
  }
  let (global_args_added, global_args_removed, global_args_changed) =
    args_list_diff(
      &normalized_args(old, "global_args"),
      &normalized_args(new, "global_args"),
    );
  let mut result = json!({
    "from": old["build"],
    "to": new["build"],
    "added": added,
    "removed": removed,
    "changed": changed,
    "global_args_added": global_args_added,
    "global_args_removed": global_args_removed,
    "global_args_changed": global_args_changed,
  });
  if both_factored {
    let (apply_added, apply_removed, apply_changed) = args_list_diff(
      &normalized_args(old, "apply_args"),
      &normalized_args(new, "apply_args"),
    );
    if !apply_added.is_empty() {
      result["apply_args_added"] = json!(apply_added);
    }
    if !apply_removed.is_empty() {
      result["apply_args_removed"] = json!(apply_removed);
    }
    if !apply_changed.is_empty() {
      result["apply_args_changed"] = json!(apply_changed);
    }
  }
  result
}

/// `wharf commands --changes`。
pub fn command_changes(j: bool) -> CliResult<()> {
  let now = crate::describe::commands(&[]);
  let v = match previous_snapshot(MINE) {
    Some(old) => changes(&old, &now),
    None => json!({
      "from": null,
      "to": MINE,
      "note": "本机没有旧版本的命令记录：用 wharf ops self-update 升级时会自动记下",
    }),
  };
  save_snapshot(&now);
  out(j, &v, print_changes);
  Ok(())
}

fn print_changes(v: &Value) {
  if v.is_null() {
    return;
  }
  if let Some(note) = v["note"].as_str() {
    println!("{note}");
    return;
  }
  let list = |k: &str| -> Vec<String> {
    v[k]
      .as_array()
      .map(|a| {
        a.iter()
          .map(|x| x.as_str().unwrap_or_default().to_string())
          .collect()
      })
      .unwrap_or_default()
  };
  let (added, removed) = (list("added"), list("removed"));
  let changed = v["changed"].as_array().cloned().unwrap_or_default();
  println!(
    "命令变化（构建 {} → {}）：",
    v["from"].as_str().unwrap_or("-"),
    v["to"].as_str().unwrap_or("-")
  );
  let has_shared_changes = [
    "global_args_added",
    "global_args_removed",
    "global_args_changed",
    "apply_args_added",
    "apply_args_removed",
    "apply_args_changed",
  ]
  .iter()
  .any(|key| !list(key).is_empty());
  if added.is_empty()
    && removed.is_empty()
    && changed.is_empty()
    && !has_shared_changes
  {
    println!("  没有变化");
  }
  for (key, label) in [
    ("global_args_added", "新增全局参数"),
    ("global_args_removed", "移除全局参数"),
    ("global_args_changed", "调整全局参数"),
    ("apply_args_added", "新增计划参数"),
    ("apply_args_removed", "移除计划参数"),
    ("apply_args_changed", "调整计划参数"),
  ] {
    let args = list(key);
    if !args.is_empty() {
      println!("  {label} {}", args.join(" "));
    }
  }
  for c in &added {
    println!("  + {c}");
  }
  for c in &removed {
    println!("  - {c}");
  }
  for c in &changed {
    let mut parts = Vec::new();
    let names = |k: &str| -> String {
      c[k]
        .as_array()
        .map(|a| {
          a.iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ")
        })
        .unwrap_or_default()
    };
    for (k, label) in [
      ("args_added", "新参数"),
      ("args_removed", "去掉"),
      ("args_changed", "改了"),
    ] {
      let n = names(k);
      if !n.is_empty() {
        parts.push(format!("{label} {n}"));
      }
    }
    if c["meta_changed"] == true {
      parts.push("机器契约改了".into());
    }
    if c["about_changed"] == true {
      parts.push("说明改了".into());
    }
    println!(
      "  ~ {}：{}",
      c["command"].as_str().unwrap_or_default(),
      parts.join("；")
    );
  }
}

fn skill_warnings(saved: bool, j: bool) -> Vec<&'static str> {
  if saved {
    return Vec::new();
  }
  let warning = "Skill 没更新成功，下次再试";
  if !j {
    eprintln!("{warning}");
  }
  vec![warning]
}

fn required_sha256<'a>(
  version: &'a Value,
  target: &str,
  os: &str,
  arch: &str,
) -> CliResult<&'a str> {
  version["cli_sha256"][format!("{os}-{arch}")].as_str()
    .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .ok_or_else(|| ApiError::invalid(format!("控制面没有提供构建 {target}（{os}-{arch}）的 SHA-256 校验和，已取消自动更新"))
      .with_hint("先升级控制面到支持校验和的版本，或从 GitHub Releases 手动下载并核对 SHA256SUMS").into())
}

fn verify_sha256(bytes: &[u8], expected: &str) -> CliResult<()> {
  let actual = hex::encode(Sha256::digest(bytes));
  if actual != expected {
    return Err(ApiError::internal(format!("下载到的 wharf 校验和不匹配（期望 {expected}，实际 {actual}），已拒绝替换"))
      .with_hint("下载文件可能损坏或镜像源被篡改；检查 WHARF_CLI_RELEASES 后重试").into());
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use serde_json::json;

  #[test]
  fn lists_command_changes() {
    let old = json!({"build": "a", "commands": [
      {"command": "wharf x", "args": [{"arg": "--a"}]},
      {"command": "wharf gone"},
    ]});
    let new = json!({"build": "b", "commands": [
      {"command": "wharf x", "args": [{"arg": "--a", "help": "改"}, {"arg": "--b"}]},
      {"command": "wharf new"},
    ]});
    let v = super::changes(&old, &new);
    assert_eq!(v["added"], json!(["wharf new"]));
    assert_eq!(v["removed"], json!(["wharf gone"]));
    assert_eq!(v["changed"][0]["args_added"], json!(["--b"]));
    assert_eq!(v["changed"][0]["args_changed"], json!(["--a"]));
  }

  #[test]
  fn rejects_non_executable() {
    assert!(super::executable(b"\x7fELF\x02\x01"));
    assert!(!super::executable(b"<html>Not Found"));
  }
}

#[test]
fn update_requires_hash_and_rejects_tampered_executable() {
  assert!(
    required_sha256(&json!({}), "fixture", "linux", "amd64").is_err()
  );
  let original = b"\x7fELFfixture";
  let changed = b"\x7fELFfixturE";
  let hash = hex::encode(Sha256::digest(original));
  assert!(executable(changed));
  assert!(verify_sha256(original, &hash).is_ok());
  assert!(verify_sha256(changed, &hash).is_err());
}

#[test]
fn describe_global_changes_and_skill_guard() {
  let before = json!({"global_args": []});
  let after = json!({"global_args": [{"arg":"--fields"}]});
  assert_eq!(
    changes(&before, &after)["global_args_added"],
    json!(["--fields"])
  );
  assert!(!valid_skill(b"<html>502</html>"));
}

#[test]
fn changes_compat_between_legacy_expanded_and_factored_apply_args() {
  let legacy = json!({
    "build": "old",
    "global_args": [{"arg": "--json", "default": ["false"]}],
    "commands": [{
      "command": "wharf service deploy",
      "args": [
        {"arg": "<name>", "required": true},
        {"arg": "--apply", "default": ["false"], "help": "执行"}
      ]
    }]
  });
  let factored = json!({
    "build": "new",
    "global_args": [{"arg": "--json"}],
    "apply_args": [{"arg": "--apply", "help": "执行"}],
    "commands": [{
      "command": "wharf service deploy",
      "apply_args": true,
      "args": [{"arg": "<name>", "required": true}]
    }]
  });
  let diff = changes(&legacy, &factored);
  assert_eq!(diff["changed"], json!([]));
  assert_eq!(diff["global_args_changed"], json!([]));

  let mut next = factored.clone();
  next["apply_args"] = json!([
    {"arg": "--apply", "help": "执行"},
    {"arg": "--wait-lock", "value": true}
  ]);
  let next_diff = changes(&factored, &next);
  assert_eq!(next_diff["changed"], json!([]));
  assert_eq!(next_diff["apply_args_added"], json!(["--wait-lock"]));
}

#[test]
fn download_helpers_guard_slow_speed_range_and_credentials() {
  assert!(!should_abort_slow(
    Duration::from_secs(5),
    1024,
    Some(10_000_000)
  ));
  assert!(should_abort_slow(
    Duration::from_secs(15),
    150 * 1024,
    Some(10_000_000)
  ));
  assert!(!should_abort_slow(
    Duration::from_secs(15),
    1_500 * 1024,
    Some(10_000_000)
  ));
  assert!(!should_abort_slow(
    Duration::from_secs(15),
    9_900_000,
    Some(10_000_000)
  ));
  assert_eq!(
    parse_content_range(Some("bytes 12-99/100")),
    Some((12, Some(100)))
  );
  assert_eq!(
    parse_content_range(Some("bytes 5-9/*")),
    Some((5, None))
  );
  assert_eq!(parse_content_range(Some("invalid")), None);
  assert_eq!(
    redact_credentials(
      "connect http://user:secret@127.0.0.1:8118 failed"
    ),
    "connect http://***@127.0.0.1:8118 failed"
  );
}

#[tokio::test]
async fn direct_resumes_gzip_falls_back_raw_and_relay_works() {
  use std::io::Write;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let payload =
    b"\xcf\xfa\xed\xfe-wharf-self-update-fixture-binary".to_vec();
  let expected = hex::encode(Sha256::digest(&payload));
  let mut enc = flate2::write::GzEncoder::new(
    Vec::new(),
    flate2::Compression::fast(),
  );
  enc.write_all(&payload).unwrap();
  let gz = enc.finish().unwrap();

  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let gz_srv = gz.clone();
  let raw_srv = payload.clone();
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
      let text = String::from_utf8_lossy(&req);
      let path = text
        .lines()
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .unwrap_or_default();
      let range_start = text.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case("range")
          .then(|| {
            v.trim()
              .strip_prefix("bytes=")?
              .strip_suffix('-')?
              .parse::<usize>()
              .ok()
          })
          .flatten()
      });
      match path {
        "/build-r1/wharf-macos-arm64.gz" => match range_start {
          None => {
            let cut = 12.min(gz_srv.len());
            let head = format!(
              "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
              gz_srv.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&gz_srv[..cut]).await;
          }
          Some(offset) if offset < gz_srv.len() => {
            let body = &gz_srv[offset..];
            let head = format!(
              "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nConnection: close\r\n\r\n",
              body.len(),
              offset,
              gz_srv.len() - 1,
              gz_srv.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
          }
          _ => {
            let _ = sock
              .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
              .await;
          }
        },
        "/build-r2/wharf-linux-amd64" => {
          let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            raw_srv.len()
          );
          let _ = sock.write_all(head.as_bytes()).await;
          let _ = sock.write_all(&raw_srv).await;
        }
        "/api/cli/bin/macos-arm64?gzip=1" => {
          let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            gz_srv.len()
          );
          let _ = sock.write_all(head.as_bytes()).await;
          let _ = sock.write_all(&gz_srv).await;
        }
        _ => {
          let _ = sock
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        }
      }
    }
  });

  let http = reqwest::Client::builder()
    .no_proxy()
    .timeout(Duration::from_secs(10))
    .build()
    .unwrap();
  let progress = Progress::disabled();

  // 1. 优先拉 .gz，并在半途断连后按 Range 续传成功。
  let resumed = fetch_direct_binary(
    &http,
    &format!("http://{addr}/build-r1/wharf-macos-arm64"),
    &expected,
    false,
    &progress,
  )
  .await
  .unwrap();
  assert_eq!(resumed, payload);

  // 2. .gz 返回 404 时回退拉裸二进制。
  let raw = fetch_direct_binary(
    &http,
    &format!("http://{addr}/build-r2/wharf-linux-amd64"),
    &expected,
    false,
    &progress,
  )
  .await
  .unwrap();
  assert_eq!(raw, payload);

  // 3. 控制面中转下载解压并校验通过。
  let client = Client::test_endpoint(format!("http://{addr}"));
  let relayed = download_relay_with_resume(
    &client,
    "macos-arm64",
    &expected,
    &progress,
  )
  .await
  .unwrap();
  assert_eq!(relayed, payload);

  server.abort();
}
