//! 本机目录部署：CLI 把代码打成 tar.gz 上传到这里，按 sha256 存放；构建时 agent
//! 带一次性口令来下载。
//!
//! - 上传要 apply 权限，内容和地址里的 sha256 不一致就丢弃；
//! - 下载口令只能用一次，30 分钟内有效，只能下载签发时指定的那个包；
//! - 当前配置和近 30 天部署记录都没引用的包，由定时任务删除。

use std::{
  collections::{BTreeSet, HashMap},
  path::{Path as FsPath, PathBuf},
  sync::{Arc, Mutex},
  time::{Duration, Instant, SystemTime},
};

use axum::{
  Json,
  body::Body,
  extract::{Path, Query, State},
  http::{HeaderMap, StatusCode, header},
  response::{IntoResponse, Response},
};
use futures_util::StreamExt;
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use wharf_api_types::{
  ApiError,
  spec::{ServiceSpec, Source},
  view::Perm,
};

use crate::{
  api::{ApiResult, AppError},
  auth::Auth,
  db::sql_err,
  snapshot,
  state::AppState,
};

/// 上传口令在表里记的"sha256"。
const UPLOAD: &str = "upload";

/// 代码包大小上限，和 agent 下载的上限一致。
pub const MAX_UPLOAD: usize = 512 * 1024 * 1024;
const TOKEN_TTL: Duration = Duration::from_secs(30 * 60);
/// 没被引用的包保留多久。
const KEEP_UNUSED: Duration = Duration::from_secs(30 * 24 * 3600);
/// 崩溃残留的 `.part` 临时文件保留多久后清理。
const PART_MAX_AGE: Duration = Duration::from_secs(3600);
/// 每个服务实例额外保留最近几个不同的上传代码包版本（即使超过 30 天，保证回滚与拉回代码）。
const KEEP_VERSIONS_PER_SERVICE: usize = 5;
/// `read_file` 单个目标文件大小上限（10 MiB）。
const READ_FILE_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// `read_file` 累计解压字节上限（128 MiB），防止 gzip 炸弹打满 CPU/内存。
const READ_FILE_MAX_EXPANDED: u64 = 128 * 1024 * 1024;
/// `read_file` 最多扫描的归档条目数。
const READ_FILE_MAX_ENTRIES: usize = 50_000;

/// 签发出去还没用掉的下载口令：口令 → (sha256, 过期时间)。
#[derive(Default)]
pub struct Downloads(Mutex<HashMap<String, (String, Instant)>>);

impl Downloads {
  pub fn issue(&self, sha256: &str) -> String {
    let token = crate::backup::random_hex();
    let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
    let now = Instant::now();
    map.retain(|_, (_, exp)| *exp > now);
    map.insert(token.clone(), (sha256.to_string(), now + TOKEN_TTL));
    token
  }

  /// agent 打包服务器目录后上传用的口令：签发时还不知道 sha256。
  pub fn issue_upload(&self) -> String {
    self.issue(UPLOAD)
  }

  fn take(&self, token: &str, sha256: &str) -> bool {
    let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
    match map.remove(token) {
      Some((sha, exp)) => sha == sha256 && exp > Instant::now(),
      None => false,
    }
  }

  fn peek(&self, token: &str, sha256: &str) -> bool {
    let map = self.0.lock().unwrap_or_else(|p| p.into_inner());
    map.get(token).is_some_and(|(sha, exp)| {
      sha == sha256 && *exp > Instant::now()
    })
  }
}

pub fn dir(state: &AppState) -> PathBuf {
  state.data_dir.join("uploads")
}

fn file(state: &AppState, sha256: &str) -> PathBuf {
  dir(state).join(format!("{sha256}.tar.gz"))
}

pub fn check_sha(sha256: &str) -> Result<(), ApiError> {
  if sha256.len() == 64
    && sha256
      .bytes()
      .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
  {
    Ok(())
  } else {
    Err(ApiError::invalid("sha256 要写 64 位小写十六进制"))
  }
}

pub fn exists(state: &AppState, sha256: &str) -> bool {
  file(state, sha256).is_file()
}

struct LimitedReader<R> {
  inner: R,
  remaining: u64,
}

impl<R: std::io::Read> std::io::Read for LimitedReader<R> {
  fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
    if buf.is_empty() {
      return Ok(0);
    }
    if self.remaining == 0 {
      let mut probe = [0u8; 1];
      if self.inner.read(&mut probe)? > 0 {
        return Err(std::io::Error::new(
          std::io::ErrorKind::InvalidData,
          "DECOMPRESSED_LIMIT_EXCEEDED",
        ));
      }
      return Ok(0);
    }
    let cap = buf.len().min(self.remaining as usize);
    let n = self.inner.read(&mut buf[..cap])?;
    self.remaining -= n as u64;
    Ok(n)
  }
}

fn read_file_io_error(
  archive: &FsPath,
  err: std::io::Error,
) -> ApiError {
  if err.kind() == std::io::ErrorKind::InvalidData
    && err.to_string().contains("DECOMPRESSED_LIMIT_EXCEEDED")
  {
    return ApiError::invalid("代码包解压体积超过上限");
  }
  io_error(archive, err)
}

fn read_file_from_archive(
  archive: &FsPath,
  sha256: &str,
  want: &str,
  max_expanded: u64,
  max_entries: usize,
) -> Result<String, ApiError> {
  use std::io::Read;
  let f = std::fs::File::open(archive).map_err(|_| {
    ApiError::invalid(format!(
      "代码包 {} 不在控制面上",
      &sha256[..12]
    ))
    .with_hint("重新执行 wharf network edge deploy 上传")
  })?;
  let reader = LimitedReader {
    inner: flate2::read::GzDecoder::new(f),
    remaining: max_expanded,
  };
  let mut tar = tar::Archive::new(reader);
  let entries =
    tar.entries().map_err(|e| read_file_io_error(archive, e))?;
  for (seen, entry) in entries.enumerate() {
    if seen >= max_entries {
      return Err(ApiError::invalid("代码包内文件数超过上限"));
    }
    let entry = entry.map_err(|e| read_file_io_error(archive, e))?;
    let name = entry
      .path()
      .map_err(|e| read_file_io_error(archive, e))?
      .to_string_lossy()
      .trim_start_matches("./")
      .to_string();
    if name != want {
      continue;
    }
    if !entry.header().entry_type().is_file() {
      return Err(ApiError::invalid(format!("{want} 不是普通文件")));
    }
    if entry.size() > READ_FILE_MAX_BYTES {
      return Err(ApiError::invalid(format!("{want} 超过 10 MiB")));
    }
    let mut bytes = Vec::new();
    entry
      .take(READ_FILE_MAX_BYTES + 1)
      .read_to_end(&mut bytes)
      .map_err(|e| read_file_io_error(archive, e))?;
    if bytes.len() as u64 > READ_FILE_MAX_BYTES {
      return Err(ApiError::invalid(format!("{want} 超过 10 MiB")));
    }
    return String::from_utf8(bytes).map_err(|_| {
      ApiError::invalid(format!("{want} 不是 UTF-8 文本"))
    });
  }
  Err(ApiError::invalid(format!("代码包里没有 {want}")))
}

/// 从代码包里读一个文本文件（单文件 Worker），在阻塞线程池解压并限制累计解压体积。
pub async fn read_file(
  state: &AppState,
  sha256: &str,
  path: &str,
) -> Result<String, ApiError> {
  check_sha(sha256)?;
  let archive = file(state, sha256);
  let sha = sha256.to_string();
  let want = path.trim_start_matches("./").to_string();
  tokio::task::spawn_blocking(move || {
    read_file_from_archive(
      &archive,
      &sha,
      &want,
      READ_FILE_MAX_EXPANDED,
      READ_FILE_MAX_ENTRIES,
    )
  })
  .await
  .map_err(|e| {
    ApiError::internal(format!("读取代码包任务异常结束：{e}"))
  })?
}

/// `GET /api/uploads/{sha256}`：CLI 上传前先问，已有就不用再传。
pub async fn show(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(sha256): Path<String>,
) -> ApiResult<Value> {
  auth.require(Perm::Read)?;
  check_sha(&sha256)?;
  let size =
    std::fs::metadata(file(&s, &sha256)).ok().map(|m| m.len());
  Ok(Json(json!({ "exists": size.is_some(), "size": size })))
}

/// `PUT /api/uploads/{sha256}`：请求体是 tar.gz。
pub async fn put(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(sha256): Path<String>,
  body: Body,
) -> ApiResult<Value> {
  auth.require(Perm::Apply)?;
  check_sha(&sha256)?;
  Ok(Json(store(&s, &sha256, body).await?))
}

async fn store(
  s: &AppState,
  sha256: &str,
  body: Body,
) -> Result<Value, ApiError> {
  let target = file(s, sha256);
  if target.is_file() {
    return Ok(json!({ "sha256": sha256, "existed": true }));
  }
  let dir = dir(s);
  std::fs::create_dir_all(&dir).map_err(|e| io_error(&dir, e))?;
  let part = dir
    .join(format!(".{sha256}.{}.part", crate::backup::random_hex()));
  let part = Part(part);
  let size = receive(body, &part.0, sha256).await?;
  let validate = part.0.clone();
  tokio::task::spawn_blocking(move || {
    wharf_pack::validate_archive(&validate)
  })
  .await
  .map_err(|e| ApiError::internal(e.to_string()))??;
  std::fs::rename(&part.0, &target)
    .map_err(|e| io_error(&target, e))?;
  Ok(json!({ "sha256": sha256, "size": size, "existed": false }))
}

struct Part(PathBuf);
impl Drop for Part {
  fn drop(&mut self) {
    let _ = std::fs::remove_file(&self.0);
  }
}

async fn receive(
  body: Body,
  part: &FsPath,
  sha256: &str,
) -> Result<u64, ApiError> {
  let mut out = open_private(part).await?;
  let mut hasher = Sha256::new();
  let mut size = 0usize;
  let mut stream = body.into_data_stream();
  while let Some(chunk) = stream.next().await {
    let chunk = chunk
      .map_err(|e| ApiError::invalid(format!("上传中断：{e}")))?;
    size += chunk.len();
    if size > MAX_UPLOAD {
      return Err(ApiError::invalid("代码包超过 512 MiB"));
    }
    hasher.update(&chunk);
    out.write_all(&chunk).await.map_err(|e| io_error(part, e))?;
  }
  out.flush().await.map_err(|e| io_error(part, e))?;
  if hex::encode(hasher.finalize()) != sha256 {
    return Err(ApiError::invalid(
      "上传内容的 sha256 和地址里的不一致",
    ));
  }
  Ok(size as u64)
}

async fn open_private(
  path: &FsPath,
) -> Result<tokio::fs::File, ApiError> {
  let mut opts = tokio::fs::OpenOptions::new();
  opts.write(true).create_new(true);
  #[cfg(unix)]
  opts.mode(0o600);
  opts.open(path).await.map_err(|e| io_error(path, e))
}

fn io_error(path: &FsPath, e: std::io::Error) -> ApiError {
  ApiError::internal(format!("{}：{e}", path.display()))
}

/// `GET /agent/uploads/{sha256}`：agent 构建时下载，`Authorization: Bearer <一次性口令>`。
pub async fn download(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(sha256): Path<String>,
) -> Response {
  if let Some(move_id) = headers.get("x-wharf-core-move") {
    let Ok(move_id) = move_id.to_str() else {
      return StatusCode::BAD_REQUEST.into_response();
    };
    return crate::core_move::download_bundle(
      &s, move_id, &sha256, &headers,
    )
    .await
    .into_response();
  }
  let token = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "))
    .unwrap_or_default();
  if check_sha(&sha256).is_err() || !s.downloads.take(token, &sha256)
  {
    return (StatusCode::UNAUTHORIZED, "下载口令无效或已过期")
      .into_response();
  }
  let path = file(&s, &sha256);
  match tokio::fs::File::open(&path).await {
    Ok(f) => (
      [(header::CONTENT_TYPE, "application/gzip")],
      Body::from_stream(tokio_util::io::ReaderStream::new(f)),
    )
      .into_response(),
    Err(_) => AppError(ApiError::not_found(
      "代码包不存在，重新执行 wharf deploy 上传",
    ))
    .into_response(),
  }
}

/// `HEAD /agent/uploads/{sha256}`：agent 上传打包结果前探测同 sha256 代码包是否已存在。
/// 命中时消费一次性上传口令并返回 200；未命中保留口令返回 404，供随后的 PUT 使用。
pub async fn agent_head(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(sha256): Path<String>,
) -> StatusCode {
  let token = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "))
    .unwrap_or_default();
  if check_sha(&sha256).is_err() || !s.downloads.peek(token, UPLOAD) {
    return StatusCode::UNAUTHORIZED;
  }
  if exists(&s, &sha256) {
    if s.downloads.take(token, UPLOAD) {
      StatusCode::OK
    } else {
      StatusCode::UNAUTHORIZED
    }
  } else {
    StatusCode::NOT_FOUND
  }
}

/// `PUT /agent/uploads/{sha256}`：agent 打包服务器目录后上传，`Authorization: Bearer <一次性上传口令>`。
pub async fn agent_put(
  State(s): State<Arc<AppState>>,
  headers: HeaderMap,
  Path(sha256): Path<String>,
  body: Body,
) -> Response {
  let token = headers
    .get(header::AUTHORIZATION)
    .and_then(|v| v.to_str().ok())
    .and_then(|v| v.strip_prefix("Bearer "))
    .unwrap_or_default();
  if check_sha(&sha256).is_err() || !s.downloads.take(token, UPLOAD) {
    return (StatusCode::UNAUTHORIZED, "上传口令无效或已过期")
      .into_response();
  }
  match store(&s, &sha256, body).await {
    Ok(v) => Json(v).into_response(),
    Err(e) => AppError(e).into_response(),
  }
}

#[derive(Default, Deserialize)]
pub struct PullCodeQuery {
  #[serde(default)]
  pub deployment: Option<i64>,
}

async fn resolve_service_code_sha(
  s: &AppState,
  name: &str,
  deployment: Option<i64>,
) -> Result<String, ApiError> {
  let snap = snapshot::load(&s.db).await?;
  let row = snap
    .world
    .services
    .get(name)
    .ok_or_else(|| crate::api::service_not_found(name))?;
  let spec = if let Some(id) = deployment {
    let svc = name.to_string();
    let instance_id = row.instance_id.clone();
    let raw: Option<String> = s
      .db
      .call(move |c| {
        c.query_row(
          "SELECT spec FROM deployments WHERE id = ?1 AND service = ?2 AND instance_id = ?3",
          params![id, svc, instance_id],
          |r| r.get(0),
        )
        .optional()
        .map_err(sql_err)
      })
      .await?
      .ok_or_else(|| {
        ApiError::not_found(format!(
          "服务 {name} 没有部署记录 #{id}"
        ))
        .suggest(format!("wharf service history {name}"))
      })?;
    let raw = raw.ok_or_else(|| {
      ApiError::invalid(format!(
        "部署记录 #{id} 没有保存当时的服务配置"
      ))
    })?;
    serde_json::from_str::<ServiceSpec>(&raw)
      .map_err(crate::db::json_err)?
  } else {
    row.spec.clone()
  };
  match &spec.source {
    Source::Build(build) => {
      if let Some(sha) = &build.upload {
        check_sha(sha)?;
        Ok(sha.clone())
      } else if let Some(git) = &build.git {
        Err(
          ApiError::invalid(format!(
            "服务 {name} 是 Git 仓库构建，控制面不存源码包"
          ))
          .with_hint(format!("直接克隆仓库：git clone {}", git.repo)),
        )
      } else {
        Err(ApiError::invalid(format!(
          "服务 {name} 没有可下载的本地代码包"
        )))
      }
    }
    _ => Err(ApiError::invalid(format!(
      "服务 {name} 不是从本地代码包构建的"
    ))),
  }
}

/// `GET /api/services/{name}/code`：拉回当前或指定部署版本的本地代码包（tar.gz）。
pub async fn service_code(
  State(s): State<Arc<AppState>>,
  auth: Auth,
  Path(name): Path<String>,
  Query(query): Query<PullCodeQuery>,
) -> Result<Response, AppError> {
  auth.require(Perm::Read)?;
  let sha =
    resolve_service_code_sha(&s, &name, query.deployment).await?;
  let path = file(&s, &sha);
  let f = tokio::fs::File::open(&path).await.map_err(|_| {
    ApiError::not_found(format!(
      "代码包 {} 不在控制面上（可能已被清理）",
      &sha[..12]
    ))
    .with_hint("若需重新上传请执行 wharf deploy")
  })?;
  let size =
    f.metadata().await.map_err(|e| io_error(&path, e))?.len();
  Ok(
    (
      [
        (header::CONTENT_TYPE, "application/gzip".to_string()),
        (header::CONTENT_LENGTH, size.to_string()),
        (
          header::CONTENT_DISPOSITION,
          format!(
            "attachment; filename=\"{name}-{}.tar.gz\"",
            &sha[..12]
          ),
        ),
        (header::HeaderName::from_static("x-wharf-code-sha256"), sha),
      ],
      Body::from_stream(tokio_util::io::ReaderStream::new(f)),
    )
      .into_response(),
  )
}

fn extract_upload_sha(spec_json: &str) -> Option<String> {
  let spec: ServiceSpec = serde_json::from_str(spec_json).ok()?;
  let Source::Build(build) = spec.source else {
    return None;
  };
  let sha = build.upload?;
  check_sha(&sha).ok()?;
  Some(sha)
}

/// 当前服务和边缘应用正在引用的上传代码包 sha256（不含历史部署缓存）。
pub fn referenced_uploads(
  snap: &snapshot::Snapshot,
) -> BTreeSet<String> {
  let mut keep = BTreeSet::new();
  for svc in snap.world.services.values() {
    if let Source::Build(build) = &svc.spec.source
      && let Some(sha) = &build.upload
      && check_sha(sha).is_ok()
    {
      keep.insert(sha.clone());
    }
  }
  for app in snap.world.edge_apps.values() {
    if let Some(sha) =
      app.spec.source.as_ref().and_then(|src| src.upload.as_ref())
      && check_sha(sha).is_ok()
    {
      keep.insert(sha.clone());
    }
  }
  keep
}

/// 返回磁盘上实际存在且为普通文件的当前引用代码包 `(sha256, 路径, 字节数)`。
pub fn existing_referenced_uploads(
  data_dir: &FsPath,
  snap: &snapshot::Snapshot,
) -> Vec<(String, PathBuf, u64)> {
  let uploads_dir = data_dir.join("uploads");
  referenced_uploads(snap)
    .into_iter()
    .filter_map(|sha| {
      let path = uploads_dir.join(format!("{sha}.tar.gz"));
      let meta = std::fs::symlink_metadata(&path).ok()?;
      meta.is_file().then_some((sha, path, meta.len()))
    })
    .collect()
}

fn collect_kept_uploads(
  snap: &snapshot::Snapshot,
  deployments: &[(String, String, String, i64)],
  since_ms: i64,
  keep_per_service: usize,
) -> BTreeSet<String> {
  let mut keep = referenced_uploads(snap);
  let mut per_service: HashMap<(&str, &str), BTreeSet<String>> =
    HashMap::new();
  for (service, instance_id, spec_json, created_at) in deployments {
    let Some(sha) = extract_upload_sha(spec_json) else {
      continue;
    };
    if *created_at >= since_ms {
      keep.insert(sha.clone());
    }
    let seen = per_service
      .entry((service.as_str(), instance_id.as_str()))
      .or_default();
    if seen.len() < keep_per_service && seen.insert(sha.clone()) {
      keep.insert(sha);
    }
  }
  keep
}

/// 删除没人引用且超期的代码包：保留当前服务、当前边缘应用、近 30 天部署记录、
/// 以及每个服务实例最近 5 个不同的上传代码包版本。
pub async fn cleanup(state: &AppState) -> Result<(), ApiError> {
  cleanup_with_age(state, KEEP_UNUSED).await
}

fn entry_older_than(
  entry: &std::fs::DirEntry,
  max_age: Duration,
) -> bool {
  if max_age.is_zero() {
    return true;
  }
  entry
    .metadata()
    .and_then(|m| m.modified())
    .ok()
    .and_then(|t| SystemTime::now().duration_since(t).ok())
    .is_some_and(|age| age > max_age)
}

async fn cleanup_with_age(
  state: &AppState,
  max_age: Duration,
) -> Result<(), ApiError> {
  cleanup_with_ages(state, max_age, max_age.min(PART_MAX_AGE)).await
}

async fn cleanup_with_ages(
  state: &AppState,
  max_age: Duration,
  part_max_age: Duration,
) -> Result<(), ApiError> {
  let snap = snapshot::load(&state.db).await?;
  let since = crate::db::now_ms() - KEEP_UNUSED.as_millis() as i64;
  let deployments: Vec<(String, String, String, i64)> = state
    .db
    .call(move |c| {
      let mut stmt = c
        .prepare(
          "SELECT service, COALESCE(instance_id, ''), spec, created_at FROM deployments
           WHERE spec IS NOT NULL ORDER BY id DESC",
        )
        .map_err(sql_err)?;
      let rows = stmt
        .query_map([], |r| {
          Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .map_err(sql_err)?;
      rows.collect::<Result<_, _>>().map_err(sql_err)
    })
    .await?;
  let keep = collect_kept_uploads(
    &snap,
    &deployments,
    since,
    KEEP_VERSIONS_PER_SERVICE,
  );
  let Ok(entries) = std::fs::read_dir(dir(state)) else {
    return Ok(());
  };
  for entry in entries.filter_map(Result::ok) {
    let name = entry.file_name().to_string_lossy().to_string();
    if name.ends_with(".part") {
      if entry_older_than(&entry, part_max_age) {
        tracing::info!("删除遗留的未完成上传文件 {name}");
        let _ = std::fs::remove_file(entry.path());
      }
      continue;
    }
    let Some(sha) = name.strip_suffix(".tar.gz") else {
      continue;
    };
    if entry_older_than(&entry, max_age) && !keep.contains(sha) {
      tracing::info!("删除不再使用的代码包 {sha}");
      let _ = std::fs::remove_file(entry.path());
    }
  }
  Ok(())
}

#[cfg(test)]
mod security_tests {
  use super::*;

  #[tokio::test]
  async fn upload_rejects_tarball_with_escaping_symlink_and_cleans_part()
   {
    let temp = tempfile::tempdir().unwrap();
    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().data_dir =
      temp.path().to_path_buf();
    let sample = |link: &str| {
      let gz = flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
      );
      let mut builder = tar::Builder::new(gz);
      let mut header = tar::Header::new_gnu();
      header.set_entry_type(tar::EntryType::Symlink);
      header.set_size(0);
      builder.append_link(&mut header, "sub", link).unwrap();
      builder.into_inner().unwrap().finish().unwrap()
    };
    let bad = sample("../outside");
    let sha = hex::encode(Sha256::digest(&bad));
    let err = store(&state, &sha, Body::from(bad)).await.unwrap_err();
    assert_eq!(err.code, wharf_api_types::ErrorCode::InvalidInput);
    assert!(!file(&state, &sha).exists());
    assert_eq!(std::fs::read_dir(dir(&state)).unwrap().count(), 0);
    let good = sample("inside");
    let sha = hex::encode(Sha256::digest(&good));
    assert!(store(&state, &sha, Body::from(good)).await.is_ok());
    assert!(file(&state, &sha).is_file());
  }

  #[tokio::test]
  async fn agent_head_consumes_token_on_hit_and_preserves_on_miss() {
    use axum::http::{Method, Request};
    use tower::ServiceExt;

    let temp = tempfile::tempdir().unwrap();
    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().data_dir =
      temp.path().to_path_buf();
    let app = crate::api::router(state.clone());

    let missing_sha = "a".repeat(64);
    let token = state.downloads.issue_upload();

    let head = |sha: &str, tok: &str| {
      Request::builder()
        .method(Method::HEAD)
        .uri(format!("/agent/uploads/{sha}"))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap()
    };

    // 无效口令始终返回 401
    let resp = app
      .clone()
      .oneshot(head(&missing_sha, "bad-token"))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 未命中返回 404，且口令保留
    let resp = app
      .clone()
      .oneshot(head(&missing_sha, &token))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(state.downloads.peek(&token, UPLOAD));

    // 写入文件后命中返回 200，且消费口令
    std::fs::create_dir_all(dir(&state)).unwrap();
    std::fs::write(file(&state, &missing_sha), b"cached").unwrap();
    let resp = app
      .clone()
      .oneshot(head(&missing_sha, &token))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!state.downloads.peek(&token, UPLOAD));

    // 同一口令再次请求返回 401
    let resp = app.oneshot(head(&missing_sha, &token)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
  }

  #[tokio::test]
  async fn cleanup_preserves_edge_app_uploads_and_recent_service_versions()
   {
    let temp = tempfile::tempdir().unwrap();
    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().data_dir =
      temp.path().to_path_buf();
    std::fs::create_dir_all(dir(&state)).unwrap();

    let sha = |ch: char| ch.to_string().repeat(64);
    let edge_sha = sha('e');
    let cur_sha = sha('0');
    let hist_shas: Vec<String> = ['1', '2', '3', '4', '5', '6']
      .into_iter()
      .map(sha)
      .collect();
    let orphan_sha = sha('f');
    for s in std::iter::once(&edge_sha)
      .chain(std::iter::once(&cur_sha))
      .chain(hist_shas.iter())
      .chain(std::iter::once(&orphan_sha))
    {
      std::fs::write(file(&state, s), b"tar").unwrap();
    }

    let edge_spec = json!({
      "account": "cf",
      "kind": "worker",
      "project": "demo-worker",
      "source": { "upload": edge_sha }
    });
    let cur_spec = json!({
      "server": "s1",
      "source": { "build": { "upload": cur_sha } }
    });
    let old_time = crate::db::now_ms() - 45 * 24 * 3600 * 1000_i64;
    let hist_specs: Vec<String> = hist_shas
      .iter()
      .map(|s| {
        json!({
          "server": "s1",
          "source": { "build": { "upload": s } }
        })
        .to_string()
      })
      .collect();
    state
      .db
      .call(move |c| {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "edge".into(),
            name: "demo-edge".into(),
            spec: edge_spec,
            meta: json!({}),
          },
        )?;
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: cur_spec,
            meta: json!({ "instance_id": "svc_1" }),
          },
        )?;
        // 按旧到新插入：hist_shas[0] 最旧（第 6 个），hist_shas[1..=5] 为最近 5 个不同版本。
        for (idx, spec) in hist_specs.iter().enumerate() {
          c.execute(
            "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
             VALUES ('app', 's1', ?1, 'h', '', '[]', ?2, ?3, 'svc_1', 1)",
            params![format!("r{idx}"), old_time + idx as i64, spec],
          )
          .map_err(sql_err)?;
        }
        Ok(())
      })
      .await
      .unwrap();

    cleanup_with_age(&state, Duration::ZERO).await.unwrap();

    // 边缘应用上传包（修前误删、修后保留）
    assert!(file(&state, &edge_sha).is_file());
    // 当前服务引用 + 最近 5 个历史版本（均早于 30 天）保留
    assert!(file(&state, &cur_sha).is_file());
    for keep_sha in &hist_shas[1..] {
      assert!(file(&state, keep_sha).is_file(), "应保留 {keep_sha}");
    }
    // 超过每服务 5 个版本的第 6 个旧包和孤儿包被清理
    assert!(!file(&state, &hist_shas[0]).exists());
    assert!(!file(&state, &orphan_sha).exists());
  }

  #[tokio::test]
  async fn service_code_download_checks_source_and_deployment_scope()
  {
    let temp = tempfile::tempdir().unwrap();
    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().data_dir =
      temp.path().to_path_buf();
    std::fs::create_dir_all(dir(&state)).unwrap();

    let sha_cur = "a".repeat(64);
    let sha_old = "b".repeat(64);
    std::fs::write(file(&state, &sha_cur), b"cur-archive").unwrap();
    std::fs::write(file(&state, &sha_old), b"old-archive").unwrap();

    let cur_spec = json!({
      "server": "s1",
      "source": { "build": { "upload": sha_cur } }
    });
    let old_spec = json!({
      "server": "s1",
      "source": { "build": { "upload": sha_old } }
    })
    .to_string();
    let git_spec = json!({
      "server": "s1",
      "source": { "build": { "git": { "repo": "https://example.test/team/app", "ref": "main" } } }
    });
    let dep_id: i64 = state
      .db
      .call(move |c| {
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "server".into(),
            name: "s1".into(),
            spec: json!({}),
            meta: json!({}),
          },
        )?;
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "service".into(),
            name: "app".into(),
            spec: cur_spec,
            meta: json!({ "instance_id": "svc_app" }),
          },
        )?;
        crate::db::apply_write(
          c,
          &crate::db::Write::Upsert {
            kind: "service".into(),
            name: "git-app".into(),
            spec: git_spec,
            meta: json!({ "instance_id": "svc_git" }),
          },
        )?;
        c.execute(
          "INSERT INTO deployments (service, server, run_id, hash, compose, images, created_at, spec, instance_id, started)
           VALUES ('app', 's1', 'r1', 'h', '', '[]', 1, ?1, 'svc_app', 1)",
          params![old_spec],
        )
        .map_err(sql_err)?;
        Ok(c.last_insert_rowid())
      })
      .await
      .unwrap();

    let reader = Auth {
      name: "reader".into(),
      perms: [Perm::Read].into_iter().collect(),
      expires_at: None,
      allowed_from: vec![],
      services: None,
      human: false,
    };
    let resp = service_code(
      State(state.clone()),
      reader,
      Path("app".into()),
      Query(PullCodeQuery { deployment: None }),
    )
    .await
    .map_err(|e| e.0)
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
      resp
        .headers()
        .get("x-wharf-code-sha256")
        .and_then(|v| v.to_str().ok()),
      Some(sha_cur.as_str())
    );
    assert_eq!(
      resolve_service_code_sha(&state, "app", Some(dep_id))
        .await
        .unwrap(),
      sha_old
    );
    // 跨服务查部署记录 ID 报 NotFound
    assert_eq!(
      resolve_service_code_sha(&state, "git-app", Some(dep_id))
        .await
        .unwrap_err()
        .code,
      wharf_api_types::ErrorCode::NotFound
    );
    // Git 来源提示直接 git clone
    let git_err = resolve_service_code_sha(&state, "git-app", None)
      .await
      .unwrap_err();
    assert_eq!(
      git_err.code,
      wharf_api_types::ErrorCode::InvalidInput
    );
    assert!(git_err.hint.unwrap().contains("git clone"));
  }

  #[tokio::test]
  async fn uploads_cleanup_removes_stale_parts_and_read_file_caps_expansion()
   {
    let temp = tempfile::tempdir().unwrap();
    let mut state = crate::rules::tests::test_state();
    Arc::get_mut(&mut state).unwrap().data_dir =
      temp.path().to_path_buf();
    std::fs::create_dir_all(dir(&state)).unwrap();

    // 1. 新鲜 .part 保留，超期 .part 清理。
    let part = dir(&state).join(".deadbeef.1234.part");
    std::fs::write(&part, b"partial").unwrap();
    cleanup_with_ages(
      &state,
      Duration::from_secs(3600),
      Duration::from_secs(3600),
    )
    .await
    .unwrap();
    assert!(part.exists());
    cleanup_with_ages(
      &state,
      Duration::from_secs(3600),
      Duration::ZERO,
    )
    .await
    .unwrap();
    assert!(!part.exists());

    // 2. 非法 sha256 不 panic，返回 InvalidInput。
    let err =
      read_file(&state, "short", "index.js").await.unwrap_err();
    assert_eq!(err.code, wharf_api_types::ErrorCode::InvalidInput);

    // 3. 累计解压字节上限与条目上限生效。
    let make_tar = |entries: &[(&str, &[u8])]| -> Vec<u8> {
      let gz = flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
      );
      let mut builder = tar::Builder::new(gz);
      for (name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append_data(&mut header, name, *data).unwrap();
      }
      builder.into_inner().unwrap().finish().unwrap()
    };
    let big = vec![b'0'; 64 * 1024];
    let archive_bytes = make_tar(&[
      ("filler.bin", &big),
      ("index.js", b"export default {}"),
    ]);
    let sha = hex::encode(Sha256::digest(&archive_bytes));
    let archive_path = file(&state, &sha);
    std::fs::write(&archive_path, &archive_bytes).unwrap();

    assert_eq!(
      read_file(&state, &sha, "index.js").await.unwrap(),
      "export default {}"
    );
    let cap_err = read_file_from_archive(
      &archive_path,
      &sha,
      "index.js",
      4096,
      100,
    )
    .unwrap_err();
    assert!(
      cap_err.message.contains("解压体积超过上限"),
      "{cap_err:?}"
    );

    let entry_err = read_file_from_archive(
      &archive_path,
      &sha,
      "index.js",
      1024 * 1024,
      1,
    )
    .unwrap_err();
    assert!(
      entry_err.message.contains("文件数超过上限"),
      "{entry_err:?}"
    );
  }
}
