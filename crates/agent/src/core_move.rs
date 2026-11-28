use std::{
  ffi::CString, io, net::SocketAddr, os::unix::ffi::OsStrExt,
  path::Path, time::Duration,
};

use reqwest::header::{CONTENT_RANGE, RANGE};
use sha2::{Digest, Sha256};
use tokio::{
  fs::{self, OpenOptions},
  io::{AsyncReadExt, AsyncWriteExt},
  time::{Instant, sleep, timeout},
};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    CoreMoveCheckJob, CoreMoveCheckResult, CoreMoveFetchJob,
    CoreMoveFetchResult, CoreMovePrepareJob, CoreMovePrepareResult,
    CoreMoveStageJob, CoreMoveStageResult,
  },
};

use crate::{dirfd::DirFd, docker::Docker, exec::Ctx};

const QUICK: Duration = Duration::from_secs(15);
const STALL: Duration = Duration::from_secs(60);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(900);

fn io_error(_: io::Error) -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, "访问搬迁暂存文件失败")
}

fn failed(message: &str) -> ApiError {
  ApiError::new(ErrorCode::AgentFailed, message)
}

fn cancelled() -> ApiError {
  ApiError::new(ErrorCode::Cancelled, "控制面搬迁操作已取消")
}

fn meminfo(text: &str) -> Option<[u64; 4]> {
  let mut bytes = [None; 4];
  for line in text.lines() {
    let Some((key, value)) = line.split_once(':') else {
      continue;
    };
    let index = match key {
      "MemTotal" => 0,
      "MemAvailable" => 1,
      "SwapTotal" => 2,
      "SwapFree" => 3,
      _ => continue,
    };
    let mut words = value.split_whitespace();
    let value = words.next()?.parse::<u64>().ok()?;
    if words.next()? != "kB" {
      return None;
    }
    bytes[index] = value.checked_mul(1024);
  }
  let [total, available, swap, free] = bytes;
  Some([total?, available?, swap?, free?])
}

fn free_bytes(path: &Path) -> Result<u64, ApiError> {
  let path = CString::new(path.as_os_str().as_bytes())
    .map_err(|_| ApiError::invalid("搬迁数据目录不合法"))?;
  let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
  if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
    return Err(io_error(io::Error::last_os_error()));
  }
  let stat = unsafe { stat.assume_init() };
  let free = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
  Ok(free.try_into().unwrap_or(u64::MAX))
}

fn conflict(message: &str) -> ApiError {
  ApiError::new(ErrorCode::Conflict, message)
}

pub(crate) async fn container_exists(
  docker: &Docker,
  ctx: &Ctx,
) -> Result<bool, ApiError> {
  let out = docker
    .cmd()
    .args([
      "container",
      "ls",
      "-a",
      "--filter",
      "name=^/wharf-core$",
      "--format",
      "{{.ID}}",
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("检查现有控制面容器")?;
  Ok(!out.stdout.trim().is_empty())
}

pub async fn check(
  docker: &Docker,
  job: CoreMoveCheckJob,
  ctx: &Ctx,
) -> Result<CoreMoveCheckResult, ApiError> {
  if let Some(id) = job.source_container {
    if !hex_id(&id, 64) {
      return Err(ApiError::invalid("源控制面容器 ID 不合法"));
    }
    let container = crate::upgrade::inspect(docker, &id, ctx).await?;
    let source_image_id = container["Image"]
      .as_str()
      .ok_or_else(|| failed("无法识别旧控制面镜像 ID"))?;
    let image =
      crate::upgrade::inspect(docker, source_image_id, ctx).await?;
    let configured = container["Config"]["Image"]
      .as_str()
      .ok_or_else(|| failed("无法识别旧控制面镜像引用"))?;
    let named = image_reference(configured, None).or_else(|_| {
      image["RepoTags"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .find_map(|tag| image_reference(tag, None).ok())
        .ok_or_else(|| {
          failed("无法识别旧控制面镜像名称，请显式指定 --image")
        })
    })?;
    let (registry, path, _) = crate::docker::split_image(&named.0);
    let digest = named
      .1
      .or_else(|| {
        image["RepoDigests"]
          .as_array()
          .into_iter()
          .flatten()
          .filter_map(serde_json::Value::as_str)
          .filter_map(|reference| reference.split_once('@'))
          .find_map(|(name, digest)| {
            let (r, p, _) = crate::docker::split_image(name);
            (r == registry && p == path && valid_image_id(digest))
              .then(|| digest.to_string())
          })
      })
      .ok_or_else(|| {
        failed("旧控制面镜像没有可拉取的 digest，请显式指定 --image")
      })?;
    return Ok(CoreMoveCheckResult {
      source_image: Some(named.0),
      source_image_digest: Some(digest),
      ..Default::default()
    });
  }
  let [mem_total, mem_available, swap_total, swap_free] = meminfo(
    &fs::read_to_string("/proc/meminfo")
      .await
      .map_err(io_error)?,
  )
  .ok_or_else(|| failed("无法读取宿主机内存和 swap"))?;
  let own = crate::upgrade::inspect(
    docker,
    &crate::upgrade::self_container()?,
    ctx,
  )
  .await?;
  agent_data_bind(&own, &docker.data_dir)?;
  let existing_container = container_exists(docker, ctx).await?;
  let host_network = own["HostConfig"]["NetworkMode"] == "host";
  let ports = fs::read_to_string("/proc/net/tcp")
    .await
    .map_err(io_error)?;
  let ports_v6 = fs::read_to_string("/proc/net/tcp6")
    .await
    .unwrap_or_default();
  let port_in_use = crate::diagnose::parse_tcp(&ports)
    .into_iter()
    .chain(crate::diagnose::parse_tcp(&ports_v6))
    .any(|addr| addr.port() == job.listen.port());
  let image = own["Image"]
    .as_str()
    .filter(|id| valid_image_id(id))
    .ok_or_else(|| failed("无法读取 agent 镜像 ID"))?;
  let (existing_data_nonempty, host_disk_avail) =
    check_restore_dir(docker, image, ctx).await?;
  Ok(CoreMoveCheckResult {
    containerized: true,
    docker_sock_ok: true,
    existing_container,
    existing_data_nonempty,
    host_data_visible: true,
    host_network,
    mem_total,
    mem_available,
    swap_total,
    swap_free,
    disk_avail: free_bytes(&docker.data_dir)?.min(host_disk_avail),
    port_in_use,
    ..Default::default()
  })
}

pub async fn prepare(
  docker: &Docker,
  job: CoreMovePrepareJob,
  ctx: &Ctx,
) -> Result<CoreMovePrepareResult, ApiError> {
  let (image, digest) = image_reference(&job.image, job.digest)?;
  let platform = docker
    .cmd()
    .args(["info", "--format", "{{.OSType}}/{{.Architecture}}"])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("读取目标 Docker 平台")?;
  let platform = match platform.stdout.trim() {
    "linux/x86_64" | "linux/amd64" => "linux/amd64",
    "linux/aarch64" | "linux/arm64" => "linux/arm64",
    _ => return Err(conflict("目标 Docker 平台不支持控制面搬迁")),
  };
  if let Some(digest) = digest {
    docker
      .pull_pinned_for_platform(
        &image,
        &digest,
        Some(platform),
        &job.pull,
        ctx,
      )
      .await?;
  } else {
    docker
      .pull_for_platform(
        &image,
        Some(platform),
        &job.pull,
        ctx,
        &mut Vec::new(),
      )
      .await?;
  }
  let image_id = inspect_image(docker, &image, ctx).await?;
  let actual = docker
    .cmd()
    .args([
      "image",
      "inspect",
      "--format",
      "{{.Os}}/{{.Architecture}}",
      &image_id,
    ])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("核对控制面镜像平台")?;
  if actual.stdout.trim() != platform {
    return Err(conflict("控制面镜像与目标 Docker 平台不匹配"));
  }
  Ok(CoreMovePrepareResult { image, image_id })
}

fn valid_image_id(id: &str) -> bool {
  id.strip_prefix("sha256:").is_some_and(|id| hex_id(id, 64))
}

fn image_reference(
  image: &str,
  digest: Option<String>,
) -> Result<(String, Option<String>), ApiError> {
  let (name, pinned) = image
    .split_once('@')
    .map_or((image, None), |(name, digest)| (name, Some(digest)));
  let digest = pinned.map(str::to_owned).or(digest);
  if name.is_empty()
    || name.starts_with(['-', ':'])
    || name.starts_with("sha256:")
    || hex_id(name, 64)
    || name.contains(char::is_whitespace)
    || digest
      .as_deref()
      .is_some_and(|digest| !valid_image_id(digest))
  {
    return Err(ApiError::invalid(
      "控制面镜像必须是可拉取的仓库名和标签",
    ));
  }
  let reference = if crate::upgrade::repository(name) == name {
    format!("{name}:latest")
  } else {
    name.to_string()
  };
  Ok((reference, digest))
}

async fn inspect_image(
  docker: &Docker,
  image: &str,
  ctx: &Ctx,
) -> Result<String, ApiError> {
  let out = docker
    .cmd()
    .args(["image", "inspect", "--format", "{{.Id}}", image])
    .timeout(QUICK)
    .run(ctx)
    .await?
    .check("读取控制面镜像 ID")?;
  let image_id = out.stdout.trim();
  if !valid_image_id(image_id) {
    return Err(failed("控制面镜像 ID 不合法"));
  }
  Ok(image_id.to_owned())
}

pub(crate) fn hex_id(id: &str, len: usize) -> bool {
  id.len() == len
    && id
      .bytes()
      .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn bundle_dir(
  dir: &Path,
  move_id: &str,
  sha256: &str,
) -> Result<DirFd, ApiError> {
  if !hex_id(move_id, 32) || !hex_id(sha256, 64) {
    return Err(ApiError::invalid("搬迁编号或 SHA-256 不合法"));
  }
  DirFd::open_absolute(dir)
    .and_then(|dir| dir.ensure_subdir(c"core-move", 0o700))
    .and_then(|dir| {
      dir.ensure_subdir(
        &CString::new(move_id).map_err(io::Error::other)?,
        0o700,
      )
    })
    .map_err(io_error)
}

async fn matches_bundle(
  path: &Path,
  size: u64,
  sha256: &str,
) -> Result<bool, ApiError> {
  let mut file = match OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(path)
    .await
  {
    Ok(file) => file,
    Err(error) if error.kind() == io::ErrorKind::NotFound => {
      return Ok(false);
    }
    Err(error) => return Err(io_error(error)),
  };
  let meta = file.metadata().await.map_err(io_error)?;
  if !meta.is_file() || meta.len() != size {
    return Ok(false);
  }
  let mut hash = Sha256::new();
  let mut buffer = vec![0; 64 * 1024];
  loop {
    let read = file.read(&mut buffer).await.map_err(io_error)?;
    if read == 0 {
      break;
    }
    hash.update(&buffer[..read]);
  }
  Ok(hex::encode(hash.finalize()) == sha256)
}

pub async fn fetch(
  data_dir: &Path,
  core_url: &str,
  job: CoreMoveFetchJob,
  ctx: &Ctx,
) -> Result<CoreMoveFetchResult, ApiError> {
  let limit =
    job.transfer_timeout_secs.map_or(TRANSFER_TIMEOUT, |secs| {
      Duration::from_secs(secs.clamp(1, 1800))
    });
  tokio::select! {
    biased;
    _ = ctx.cancel.cancelled() => Err(cancelled()),
    result = timeout(limit, fetch_inner(data_dir, core_url, job, ctx)) => {
      result.map_err(|_| ApiError::new(ErrorCode::Timeout, "控制面搬迁传输超时"))?
    }
  }
}

async fn fetch_inner(
  data_dir: &Path,
  core_url: &str,
  job: CoreMoveFetchJob,
  ctx: &Ctx,
) -> Result<CoreMoveFetchResult, ApiError> {
  if job.size_bytes == 0 {
    return Err(ApiError::invalid("搬迁加密包大小必须大于零"));
  }
  let dir = bundle_dir(data_dir, &job.move_id, &job.sha256)?;
  let ready = dir.fd_path().join("bundle.enc");
  let part = dir.fd_path().join("bundle.enc.part");
  let result = |resumed_from| CoreMoveFetchResult {
    bytes_written: job.size_bytes,
    resumed_from,
    sha256: job.sha256.clone(),
  };
  if matches_bundle(&ready, job.size_bytes, &job.sha256).await? {
    return Ok(result(job.size_bytes));
  }
  if job.verify_only {
    if let Err(error) = fs::remove_file(&ready).await
      && error.kind() != io::ErrorKind::NotFound
    {
      return Err(io_error(error));
    }
    return Err(conflict("直连搬迁加密包 SHA-256 或大小不匹配"));
  }
  let mut file = OpenOptions::new()
    .create(true)
    .append(true)
    .mode(0o600)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(&part)
    .await
    .map_err(io_error)?;
  let metadata = file.metadata().await.map_err(io_error)?;
  if !metadata.is_file() {
    return Err(ApiError::invalid("搬迁暂存包必须是普通文件"));
  }
  let mut offset = metadata.len();
  if offset > job.size_bytes {
    file.set_len(0).await.map_err(io_error)?;
    offset = 0;
  }
  let resumed_from = offset;
  let started = Instant::now();
  let mut next_progress = started;
  let mut progress_offset = offset;
  let mut progress_at = started;
  let mut client = reqwest::Client::builder();
  if job.local_source.is_some() {
    client = client.no_proxy();
  }
  let client = client
    .redirect(reqwest::redirect::Policy::none())
    .connect_timeout(QUICK)
    .read_timeout(STALL)
    .build()
    .map_err(|_| failed("无法初始化搬迁下载"))?;
  let local = job.local_source.map(|addr| format!("http://{addr}"));
  let core_url = local.as_deref().unwrap_or(core_url);
  let url = format!(
    "{}/agent/uploads/{}",
    core_url.trim_end_matches('/'),
    job.sha256
  );
  for attempt in 0..=8 {
    if offset == job.size_bytes {
      break;
    }
    if attempt > 0 {
      sleep(Duration::from_secs((1_u64 << attempt).min(30))).await;
    }
    let mut response = match client
      .get(&url)
      .bearer_auth(&job.token.0)
      .header("x-wharf-core-move", &job.move_id)
      .header(RANGE, format!("bytes={offset}-"))
      .send()
      .await
    {
      Ok(response) => response,
      Err(_) => continue,
    };
    let end = job.size_bytes - 1;
    let expected = format!("bytes {offset}-{end}/{}", job.size_bytes);
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT
      || response
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
      if response.status().is_server_error() {
        continue;
      }
      return Err(failed("加密包下载响应的范围无效"));
    }
    while let Ok(Some(chunk)) = response.chunk().await {
      if chunk.len() as u64 > job.size_bytes - offset {
        return Err(failed("加密包超过声明的大小"));
      }
      if let Some(limit) = job.bwlimit_kbps.filter(|n| *n > 0) {
        let bytes = (offset - resumed_from) + chunk.len() as u64;
        let expected = Duration::from_secs_f64(
          bytes as f64 / (f64::from(limit) * 1024.0),
        );
        sleep(expected.saturating_sub(started.elapsed())).await;
      }
      file.write_all(&chunk).await.map_err(io_error)?;
      offset += chunk.len() as u64;
      let now = Instant::now();
      if now >= next_progress || offset == job.size_bytes {
        let seconds =
          now.duration_since(progress_at).as_secs_f64().max(0.001);
        let kib_per_sec =
          (offset - progress_offset) as f64 / seconds / 1024.0;
        ctx.say(format!(
          "已传输 {offset}/{} 字节（{kib_per_sec:.1} KiB/s）",
          job.size_bytes
        ));
        progress_offset = offset;
        progress_at = now;
        next_progress = now + Duration::from_secs(2);
      }
    }
  }
  if offset != job.size_bytes {
    return Err(failed("加密包未下载完整，可从断点重试"));
  }
  file.sync_all().await.map_err(io_error)?;
  drop(file);
  if !matches_bundle(&part, job.size_bytes, &job.sha256).await? {
    fs::remove_file(&part).await.map_err(io_error)?;
    return Err(conflict("搬迁加密包 SHA-256 不匹配"));
  }
  fs::rename(part, ready).await.map_err(io_error)?;
  Ok(result(resumed_from))
}

fn restore_command(
  docker: &Docker,
  image: &str,
  name: &str,
  staged: &str,
  archive: bool,
) -> crate::exec::Cmd {
  let mut command = docker.cmd().args([
    "run",
    "--rm",
    "-i",
    "--label",
    "wharf.temp=1",
    "--log-driver",
    "none",
    "--network",
    "none",
    "--pull=never",
    "--name",
    name,
    "-v",
    "/var/lib/wharf-core:/var/lib/wharf-core",
    "--mount",
    staged,
    "--",
    image,
    "restore",
    "--file",
    "/stage/bundle.enc",
  ]);
  if archive {
    command = command.arg("--yes");
  }
  command
}

async fn check_restore_dir(
  docker: &Docker,
  image: &str,
  ctx: &Ctx,
) -> Result<(bool, u64), ApiError> {
  let name =
    format!("wharf-core-check-{}", crate::build::random_suffix());
  let out = docker
    .cmd()
    .args([
      "run",
      "--rm",
      "--label",
      "wharf.temp=1",
      "--network",
      "none",
      "--log-driver",
      "none",
      "--pull=never",
      "--label=wharf.system=core",
      "--name",
      &name,
      "--entrypoint",
      "sh",
      "--mount",
      "type=bind,src=/var/lib,dst=/host,readonly",
      "--",
      image,
      "-ec",
      r#"data=/host/wharf-core
[ ! -L "$data" ]
if [ -e "$data" ]; then
  [ -d "$data" ]
  entries=$(ls -A -- "$data")
  if [ -n "$entries" ]; then printf '1 '; else printf '0 '; fi
else
  data=/host
  printf '0 '
fi
space=$(df -Pk -- "$data")
printf '%s\n' "$space" | awk 'NR == 2 { print $4 }'"#,
    ])
    .timeout(QUICK)
    .run(ctx)
    .await;
  match out {
    Ok(out) if out.success => {
      let (nonempty, kib) = out
        .stdout
        .trim()
        .split_once(' ')
        .ok_or_else(|| failed("无法读取目标控制面数据目录容量"))?;
      let bytes = kib
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1024))
        .ok_or_else(|| failed("无法读取目标控制面数据目录容量"))?;
      Ok((nonempty == "1", bytes))
    }
    Ok(_) => Err(conflict("无法安全访问目标机控制面数据目录")),
    Err(e) => {
      crate::build::remove_container(docker, &name).await;
      Err(e)
    }
  }
}

fn agent_data_bind<'a>(
  own: &'a serde_json::Value,
  data_dir: &Path,
) -> Result<&'a str, ApiError> {
  own["Mounts"]
    .as_array()
    .and_then(|mounts| {
      mounts
        .iter()
        .find(|m| {
          m["Type"] == "bind"
            && m["Destination"].as_str() == data_dir.to_str()
        })
        .and_then(|m| m["Source"].as_str())
    })
    .filter(|source| {
      source.starts_with('/')
        && !source.contains([',', '"', '\n', '\r'])
    })
    .ok_or_else(|| conflict("agent 数据目录必须使用宿主机绑定挂载"))
}

pub async fn stage(
  docker: &Docker,
  data_dir: &Path,
  mut job: CoreMoveStageJob,
  ctx: &Ctx,
) -> Result<CoreMoveStageResult, ApiError> {
  if !valid_image_id(&job.image_id)
    || !matches!(image_reference(&job.image, None), Ok((image, None)) if image == job.image)
    || job.password.0.is_empty()
    || job.password.0.contains(['\r', '\n', '\0'])
  {
    return Err(ApiError::invalid("搬迁镜像或解密密码格式不合法"));
  }
  if job.container_env.keys().any(|k| {
    !matches!(
      k.as_str(),
      "WHARF_PUBLIC_URL"
        | "WHARF_AGENT_IMAGE"
        | "WHARF_TRUSTED_PROXIES"
        | "TZ"
    )
  }) {
    return Err(ApiError::invalid("搬迁容器环境变量不在允许名单中"));
  }
  let dir = bundle_dir(data_dir, &job.move_id, &job.sha256)?;
  let bundle = dir.fd_path().join("bundle.enc");
  let verified = tokio::select! {
    _ = ctx.cancel.cancelled() => return Err(cancelled()),
    result = timeout(TRANSFER_TIMEOUT, matches_bundle(&bundle, job.size_bytes, &job.sha256)) => {
      result.map_err(|_| ApiError::new(ErrorCode::Timeout, "校验搬迁包超时"))??
    }
  };
  if !verified {
    return Err(conflict("目标机没有通过 SHA-256 校验的加密包"));
  }
  let own = crate::upgrade::inspect(
    docker,
    &crate::upgrade::self_container()?,
    ctx,
  )
  .await?;
  let source = agent_data_bind(&own, data_dir)?;
  if own["HostConfig"]["NetworkMode"] != "host" {
    return Err(conflict("目标机 agent 必须使用宿主机网络"));
  }
  if container_exists(docker, ctx).await? {
    let existing =
      crate::upgrade::inspect(docker, "wharf-core", ctx).await?;
    if existing["Config"]["Labels"]["wharf.core-move"]
      != job.move_id.as_str()
      || existing["Image"] != job.image_id.as_str()
      || existing["Config"]["Image"] != job.image.as_str()
      || !crate::upgrade::is_staged_core(&existing)
    {
      return Err(conflict("目标机已经有 wharf-core 容器"));
    }
    let id = existing["Id"]
      .as_str()
      .filter(|id| hex_id(id, 64))
      .ok_or_else(|| conflict("目标控制面容器 ID 无效"))?;
    if existing["State"]["Running"] != true {
      // 已验证是本次搬迁的暂存容器，复用它已还原的库。
      docker
        .cmd()
        .args(["start", id])
        .timeout(Duration::from_secs(20))
        .run(ctx)
        .await?
        .check("重启暂存控制面")?;
    }
    wait_healthy(job.listen, ctx).await?;
    return Ok(CoreMoveStageResult {
      container_id: id.into(),
    });
  }
  let marker = dir.fd_path().join("restored.sha256");
  let already_restored = fs::read_to_string(&marker)
    .await
    .is_ok_and(|sha| sha == job.sha256);
  if !already_restored {
    if check_restore_dir(docker, &job.image_id, ctx).await?.0
      && !job.archive_existing
    {
      return Err(
        ApiError::new(
          ErrorCode::ConfirmRequired,
          "目标机控制面数据目录非空",
        )
        .with_hint("确认归档旧数据后使用 --archive-existing"),
      );
    }
    let staged = format!(
      "type=bind,src={source}/core-move/{},dst=/stage,readonly",
      job.move_id
    );
    let name = format!("wharf-core-restore-{}", job.move_id);
    let password = std::mem::take(&mut job.password.0).into_bytes();
    // 从 stdin 读到 EOF 就结束，省去追加换行时扩容形成的副本。
    let result = restore_command(
      docker,
      &job.image_id,
      &name,
      &staged,
      job.archive_existing,
    )
    .input(password)
    .timeout(Duration::from_secs(600))
    .run(ctx)
    .await;
    match result {
      Ok(out) if out.success => {}
      Ok(_) => {
        return Err(failed(
          "离线还原控制面失败，请检查目标目录和解密密码",
        ));
      }
      Err(e) => {
        crate::build::remove_container(docker, &name).await;
        return Err(e);
      }
    }
    let mut file = OpenOptions::new()
      .write(true)
      .create(true)
      .truncate(true)
      .mode(0o600)
      .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
      .open(marker)
      .await
      .map_err(io_error)?;
    file
      .write_all(job.sha256.as_bytes())
      .await
      .map_err(io_error)?;
    file.sync_all().await.map_err(io_error)?;
  }
  start_staged(docker, &job, ctx).await
}

async fn start_staged(
  docker: &Docker,
  job: &CoreMoveStageJob,
  ctx: &Ctx,
) -> Result<CoreMoveStageResult, ApiError> {
  let mut run = docker
    .cmd()
    .args([
      "create",
      "--name",
      "wharf-core",
      "--network",
      "host",
      "--pull=never",
      "--label=wharf.system=core",
      "--restart",
      "unless-stopped",
      "-v",
      "/var/lib/wharf-core:/var/lib/wharf-core",
      "-e",
      "WHARF_SAFE_MODE=1",
    ])
    .arg(format!("--label=wharf.core-move={}", job.move_id))
    .arg(format!("--memory={}", job.memory_bytes))
    .arg(format!("--memory-swap={}", job.memory_swap_bytes))
    .arg(format!("--env=WHARF_LISTEN={}", job.listen))
    .arg(format!("--env=WHARF_CORE_MOVE_TAKEOVER={}", job.move_id))
    .arg(format!(
      "--env=WHARF_CORE_MOVE_BUNDLE={}:{}",
      job.sha256, job.size_bytes
    ));
  for (key, value) in &job.container_env {
    run = run.env_arg("--env", key, value);
  }
  let created =
    run.args(["--", &job.image]).timeout(QUICK).run(ctx).await;
  let ready = match created {
    Ok(out) if out.success && hex_id(out.stdout.trim(), 64) => {
      let id = out.stdout.trim();
      let start = async {
        let created =
          crate::upgrade::inspect(docker, id, ctx).await?;
        if created["Image"] != job.image_id.as_str() {
          return Err(conflict("已准备的目标镜像标签发生变化"));
        }
        docker
          .cmd()
          .args(["start", id])
          .timeout(QUICK)
          .run(ctx)
          .await?
          .check("启动目标机控制面")?;
        wait_healthy(job.listen, ctx).await
      };
      match start.await {
        Ok(()) => {
          return Ok(CoreMoveStageResult {
            container_id: id.into(),
          });
        }
        Err(e) => e,
      }
    }
    Ok(_) => failed("无法启动目标机控制面"),
    Err(e) => e,
  };
  if let Ok(out) = docker
    .cmd()
    .args([
      "container",
      "ls",
      "-aq",
      "--filter",
      "name=^/wharf-core$",
      "--filter",
      &format!("label=wharf.core-move={}", job.move_id),
    ])
    .timeout(QUICK)
    .run(&Ctx::detached())
    .await
    && out.success
    && hex_id(out.stdout.trim(), 64)
  {
    crate::build::remove_container(docker, out.stdout.trim()).await;
  }
  Err(ready)
}

pub(crate) async fn wait_healthy(
  listen: SocketAddr,
  ctx: &Ctx,
) -> Result<(), ApiError> {
  let url = format!("http://{listen}/healthz");
  let http = reqwest::Client::builder()
    .no_proxy()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(2))
    .build()
    .map_err(|_| failed("无法初始化新控制面健康检查"))?;
  tokio::select! {
    _ = ctx.cancel.cancelled() => Err(cancelled()),
    result = timeout(Duration::from_secs(60), async {
      loop {
        if let Ok(response) = http.get(&url).send().await
          && response.status().is_success()
          && response.content_length() == Some(2)
          && response.bytes().await.is_ok_and(|body| body.as_ref() == b"ok")
        {
          break;
        }
        sleep(Duration::from_secs(1)).await;
      }
    }) => result.map_err(|_| ApiError::new(ErrorCode::Timeout, "新控制面健康检查超时")),
  }
}

#[cfg(test)]
mod tests;
