//! 宿主机上的代码目录：列目录（页面浏览用）和打包上传（部署"服务器上的目录"）。
//! 都借 agent 自己的镜像起临时容器，只读挂载宿主机根目录，不用网络。
//! 打包在临时容器里跑 `wharf-agent pack`，规则和 CLI 的 `wharf deploy` 一样（`wharf-pack`）。

use std::{
  io::{Read, Write},
  path::Path,
  time::Duration,
};

use sha2::{Digest, Sha256};
use tokio::{
  fs::File,
  io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
};
use tokio_util::io::ReaderStream;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{FilesOp, HostPackJob, PackedUpload},
};

use crate::{docker::Docker, exec::Ctx};

const LIST_TIMEOUT: Duration = Duration::from_secs(60);
const PACK_TIMEOUT: Duration = Duration::from_secs(600);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const PACK_CHUNK: usize = 64 * 1024;

async fn hash_file(
  file: &mut File,
) -> std::io::Result<(String, u64)> {
  let mut hasher = Sha256::new();
  let mut buf = vec![0; PACK_CHUNK];
  let mut size = 0;
  loop {
    let n = file.read(&mut buf).await?;
    if n == 0 {
      break;
    }
    hasher.update(&buf[..n]);
    size += n as u64;
  }
  Ok((hex::encode(hasher.finalize()), size))
}

/// 只接受规范的绝对路径：不含 `..`、不含换行和 NUL。
fn check_path(path: &str) -> Result<String, ApiError> {
  let p = path.trim();
  if !p.starts_with('/')
    || p.split('/').any(|seg| seg == "..")
    || p.contains(['\n', '\0'])
  {
    return Err(ApiError::invalid(format!(
      "路径要是绝对路径：{path}"
    )));
  }
  Ok(p.trim_end_matches('/').to_string())
}

/// 打包目录不能是宿主机根目录 `/`。
fn check_pack_path(path: &str) -> Result<String, ApiError> {
  let p = check_path(path)?;
  if p.split('/').all(|seg| seg.is_empty() || seg == ".") {
    return Err(ApiError::invalid(
      "不能打包根目录 /，请指定具体项目目录",
    ));
  }
  Ok(p)
}

fn host_mount() -> &'static str {
  "type=bind,src=/,dst=/host,readonly"
}

pub(crate) async fn file(
  docker: &Docker,
  op: FilesOp,
  ctx: &Ctx,
) -> Result<serde_json::Value, ApiError> {
  if !Path::new("/.dockerenv").exists()
    && !Path::new("/run/.containerenv").exists()
    && crate::upgrade::self_container().is_err()
  {
    return tokio::task::spawn_blocking(move || {
      crate::files::handle_host(Path::new("/"), op)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
  }
  let mount = if matches!(
    op,
    FilesOp::HostRead { .. } | FilesOp::HostInspect { .. }
  ) {
    host_mount()
  } else {
    "type=bind,src=/,dst=/host"
  };
  let input = serde_json::to_vec(&op)
    .map_err(|e| ApiError::internal(e.to_string()))?;
  let image = crate::adopt::self_image(docker, ctx).await?;
  let helper = crate::helper::name("host-file");
  let cmd = crate::helper::create_cmd(docker, &helper)
    .args([
      "-i",
      "--network",
      "none",
      "--log-driver",
      "none",
      "--mount",
      mount,
      "--entrypoint",
      "wharf-agent",
    ])
    .arg(image)
    .arg("host-file-chunk")
    .input(input)
    .timeout(Duration::from_secs(45));
  let out =
    crate::helper::run_and_cleanup(docker, &helper, cmd, ctx).await?;
  if !out.success {
    return Err(ApiError::new(
      ErrorCode::AgentFailed,
      "宿主机文件传输辅助容器执行失败",
    ));
  }
  serde_json::from_str::<Result<serde_json::Value, ApiError>>(
    &out.stdout.replace('\n', ""),
  )
  .map_err(|e| {
    ApiError::internal(format!("无法解析宿主机文件响应：{e}"))
  })?
}

pub(crate) fn file_cli() -> anyhow::Result<()> {
  let mut input = Vec::new();
  std::io::stdin()
    .lock()
    .take(8 << 20)
    .read_to_end(&mut input)?;
  let op: FilesOp = serde_json::from_slice(&input)?;
  let value = crate::files::handle_host(Path::new("/host"), op);
  let json = serde_json::to_string(&value)?;
  let mut stdout = std::io::stdout().lock();
  // 辅助容器输出按行限长，文件分块可能比一行大。
  let mut rest = json.as_str();
  while !rest.is_empty() {
    let (chunk, tail) = rest.split_at(rest.floor_char_boundary(8192));
    stdout.write_all(chunk.as_bytes())?;
    stdout.write_all(b"\n")?;
    rest = tail;
  }
  Ok(())
}

/// 启动时清理上次异常退出遗留的临时打包文件。
pub fn cleanup_tmp(data_dir: &Path) {
  let tmp = data_dir.join("tmp");
  let Ok(entries) = std::fs::read_dir(&tmp) else {
    return;
  };
  for entry in entries.flatten() {
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
      continue;
    };
    if name.starts_with("pack-") && name.ends_with(".tar.gz") {
      let _ = std::fs::remove_file(entry.path());
    }
  }
}

/// 启动时清理上次异常退出遗留的宿主机目录临时容器（只清 `wharf-hostdir-*`，避免误杀升级助手或其他正在运行的临时容器）。
pub async fn cleanup_temp_containers(docker: &Docker) {
  let Ok(out) = docker
    .cmd()
    .args([
      "ps",
      "-aq",
      "--filter",
      "label=wharf.temp=1",
      "--filter",
      "name=^/wharf-hostdir-",
    ])
    .timeout(Duration::from_secs(15))
    .run(&Ctx::detached())
    .await
  else {
    return;
  };
  if !out.success {
    return;
  }
  for id in
    out.stdout.lines().map(str::trim).filter(|s| !s.is_empty())
  {
    crate::build::remove_container(docker, id).await;
  }
}

pub async fn list(
  docker: &Docker,
  path: &str,
  ctx: &Ctx,
) -> Result<Vec<String>, ApiError> {
  let path = check_path(path)?;
  let image = crate::adopt::self_image(docker, ctx).await?;
  let helper = crate::helper::name("host-dir-list");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--network",
      "none",
      "--entrypoint",
      "ls",
      "--mount",
      host_mount(),
    ])
    .arg(image)
    .args(["-1pA", "--"])
    .arg(format!("/host{path}/"))
    .timeout(LIST_TIMEOUT);
  let out =
    crate::helper::run_and_cleanup(docker, &helper, cmd, ctx).await?;
  if !out.success {
    return Err(ApiError::invalid(format!(
      "读不了 {path}：{}",
      out.stderr.trim()
    )));
  }
  let mut names: Vec<String> = out
    .stdout
    .lines()
    .map(str::to_string)
    .filter(|l| !l.is_empty())
    .collect();
  // 目录在前。
  names.sort_by_key(|n| (!n.ends_with('/'), n.to_lowercase()));
  Ok(names)
}

async fn upload_archive(
  url: &str,
  token: &str,
  archive: File,
  size: u64,
  check_exists: bool,
) -> Result<bool, ApiError> {
  let client = reqwest::Client::builder()
    .no_proxy()
    .timeout(UPLOAD_TIMEOUT)
    .build()
    .map_err(|e| ApiError::internal(e.to_string()))?;
  if check_exists {
    let head =
      client.head(url).bearer_auth(token).send().await.map_err(
        |e| {
          ApiError::internal(format!(
            "上传检查失败：{}",
            e.without_url()
          ))
        },
      )?;
    if head.status() == reqwest::StatusCode::OK {
      return Ok(true);
    }
    if head.status() != reqwest::StatusCode::NOT_FOUND
      && head.status() != reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
      return Err(ApiError::internal(format!(
        "上传检查失败：HTTP {}",
        head.status()
      )));
    }
  }
  let resp = client
    .put(url)
    .bearer_auth(token)
    .header(reqwest::header::CONTENT_LENGTH, size)
    .body(reqwest::Body::wrap_stream(ReaderStream::with_capacity(
      archive, PACK_CHUNK,
    )))
    .send()
    .await
    .map_err(|e| {
      ApiError::internal(format!("上传失败：{}", e.without_url()))
    })?;
  if !resp.status().is_success() {
    return Err(ApiError::internal(format!(
      "上传失败：HTTP {}",
      resp.status()
    )));
  }
  Ok(false)
}

pub async fn pack(
  docker: &Docker,
  data_dir: &Path,
  core_url: &str,
  job: &HostPackJob,
  ctx: &Ctx,
) -> Result<PackedUpload, ApiError> {
  let path = check_pack_path(&job.path)?;
  let image = crate::adopt::self_image(docker, ctx).await?;
  let tmp = data_dir.join("tmp");
  std::fs::create_dir_all(&tmp).map_err(|e| {
    ApiError::internal(format!("{}：{e}", tmp.display()))
  })?;
  let name = format!("pack-{}.tar.gz", crate::build::random_suffix());
  let file = tmp.join(&name);
  ctx
    .say(format!("打包 {path}（按 .gitignore、.dockerignore 排除）"));
  let helper = crate::helper::name("host-dir-pack");
  let cmd = crate::helper::run_cmd(docker, &helper)
    .args([
      "--network",
      "none",
      "--entrypoint",
      "wharf-agent",
      "--mount",
      host_mount(),
      "--mount",
    ])
    .arg(format!("type=bind,src={},dst=/out", tmp.display()))
    .arg(image)
    .args(["pack", "--out"])
    .arg(format!("/out/{name}"))
    .arg(format!("/host{path}"))
    .timeout(PACK_TIMEOUT);
  let out =
    crate::helper::run_and_cleanup(docker, &helper, cmd, ctx).await;
  let transfer = async {
    let out = out?;
    if !out.success {
      return Err(ApiError::invalid(format!(
        "打包失败：{}",
        out.stderr.trim()
      )));
    }
    let files = out.stdout.trim().parse().unwrap_or(0);
    let file_err =
      |e| ApiError::internal(format!("{}：{e}", file.display()));
    let mut archive = File::open(&file).await.map_err(file_err)?;
    let (sha256, size) =
      hash_file(&mut archive).await.map_err(file_err)?;
    archive.seek(SeekFrom::Start(0)).await.map_err(file_err)?;
    ctx.say(format!(
      "上传代码包（{files} 个文件，{} KiB）",
      size / 1024
    ));
    let url = format!(
      "{}/agent/uploads/{sha256}",
      core_url.trim_end_matches('/')
    );
    let existed = upload_archive(
      &url,
      &job.token,
      archive,
      size,
      job.check_exists,
    )
    .await?;
    if existed {
      ctx.say("控制面已有相同代码包，跳过上传");
    }
    Ok(PackedUpload {
      sha256,
      size,
      files,
    })
  };
  let result = tokio::select! {
    result = transfer => result,
    _ = ctx.cancel.cancelled() => Err(ApiError::new(ErrorCode::Cancelled, "上传代码包已取消")),
  };
  let _ = tokio::fs::remove_file(&file).await;
  result
}

/// 临时容器里执行的 `wharf-agent pack`：写代码包，标准输出打印文件数。
pub fn pack_cli(dir: &Path, out: &Path) -> anyhow::Result<()> {
  let (_, _, files) = wharf_pack::pack_to_file(dir, out, &[])
    .map_err(|e| anyhow::anyhow!("{}", e.message))?;
  println!("{files}");
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn chunked_hash_matches_whole_file() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let data: Vec<u8> =
      (0..PACK_CHUNK + 137).map(|i| (i % 251) as u8).collect();
    std::fs::write(tmp.path(), &data).unwrap();
    let mut file = File::open(tmp.path()).await.unwrap();
    let (sha, size) = hash_file(&mut file).await.unwrap();
    assert_eq!(size, data.len() as u64);
    assert_eq!(
      sha,
      hex::encode(Sha256::digest(std::fs::read(tmp.path()).unwrap()))
    );
  }

  #[test]
  fn pack_path_rejects_root() {
    assert!(check_pack_path("/").is_err());
    assert!(check_pack_path("///").is_err());
    assert!(check_pack_path(" / ").is_err());
    assert!(check_pack_path("/.").is_err());
    assert!(check_pack_path("/./.").is_err());
    assert_eq!(check_pack_path("/opt/app/").unwrap(), "/opt/app");
  }

  #[test]
  fn cleanup_tmp_removes_only_pack_archives() {
    let dir = tempfile::tempdir().unwrap();
    let tmp = dir.path().join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let stale = tmp.join("pack-abc123.tar.gz");
    let keep = tmp.join("other.txt");
    std::fs::write(&stale, b"stale").unwrap();
    std::fs::write(&keep, b"keep").unwrap();
    cleanup_tmp(dir.path());
    assert!(!stale.exists());
    assert!(keep.exists());
  }

  #[tokio::test]
  async fn upload_head_skips_put_on_200_and_falls_back_on_405() {
    use tokio::{
      io::{AsyncReadExt, AsyncWriteExt},
      net::TcpListener,
    };

    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), b"archive-body").unwrap();

    // 1) HEAD 返回 200：跳过 PUT
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
      let (mut s, _) = listener.accept().await.unwrap();
      let mut buf = [0u8; 1024];
      let n = s.read(&mut buf).await.unwrap();
      let req = String::from_utf8_lossy(&buf[..n]);
      assert!(req.starts_with("HEAD "));
      s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    });
    let file = File::open(tmp.path()).await.unwrap();
    let existed = upload_archive(
      &format!("http://{addr}/agent/uploads/abc"),
      "tok",
      file,
      12,
      true,
    )
    .await
    .unwrap();
    assert!(existed);
    server.await.unwrap();

    // 2) HEAD 返回 405：回退到 PUT
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
      let (mut s, _) = listener.accept().await.unwrap();
      let mut buf = [0u8; 1024];
      let n = s.read(&mut buf).await.unwrap();
      let req = String::from_utf8_lossy(&buf[..n]);
      assert!(req.starts_with("HEAD "));
      s.write_all(
        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
      )
      .await
      .unwrap();
      drop(s);

      let (mut s, _) = listener.accept().await.unwrap();
      let mut received = Vec::new();
      let mut buf = [0u8; 1024];
      while !received.ends_with(b"archive-body")
        && received.len() < 8192
      {
        let n = s.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        received.extend_from_slice(&buf[..n]);
      }
      let req = String::from_utf8_lossy(&received);
      assert!(req.starts_with("PUT "));
      assert!(req.ends_with("archive-body"));
      s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        .await
        .unwrap();
      let _ = s.shutdown().await;
    });
    let file = File::open(tmp.path()).await.unwrap();
    let existed = upload_archive(
      &format!("http://{addr}/agent/uploads/abc"),
      "tok",
      file,
      12,
      true,
    )
    .await
    .unwrap();
    assert!(!existed);
    server.await.unwrap();
  }
}
