use std::{
  fs::{self, OpenOptions},
  io::{Read, Write},
  os::unix::fs::OpenOptionsExt,
  path::Path,
  time::Duration,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wharf_api_types::ApiError;

use crate::client::{CliResult, Client, seg};

const LIMIT: usize = 100 << 20;

fn remote(input: &str) -> Result<Option<(&str, &str)>, ApiError> {
  if input.starts_with('/')
    || input.starts_with("./")
    || input.starts_with("../")
  {
    return Ok(None);
  }
  let Some((server, path)) = input.split_once(':') else {
    return Ok(None);
  };
  wharf_api_types::validate_name("服务器", server)?;
  if !path.starts_with('/')
    || path.ends_with('/')
    || path.contains(['\0', '\n'])
    || path.split('/').any(|part| matches!(part, "." | ".."))
  {
    return Err(ApiError::invalid(
      "远程路径须为 <服务器>:<绝对文件路径>",
    ));
  }
  Ok(Some((server, path)))
}

fn endpoint(server: &str, path: &str) -> String {
  format!(
    "/api/servers/{}/dirs?file=true&path={}",
    seg(server),
    seg(path)
  )
}

fn local_read(path: &Path) -> anyhow::Result<Vec<u8>> {
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(path)?;
  let meta = file.metadata()?;
  anyhow::ensure!(meta.is_file(), "源路径须指向普通文件");
  anyhow::ensure!(
    meta.len() <= LIMIT as u64,
    "复制文件超过 100 MiB 上限"
  );
  let mut data = Vec::new();
  file.take((LIMIT + 1) as u64).read_to_end(&mut data)?;
  anyhow::ensure!(data.len() <= LIMIT, "复制文件超过 100 MiB 上限");
  Ok(data)
}

fn local_write(path: &Path, data: &[u8]) -> anyhow::Result<()> {
  match fs::symlink_metadata(path) {
    Ok(meta) => {
      anyhow::ensure!(meta.is_file(), "目标路径须指向普通文件")
    }
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
    Err(error) => return Err(error.into()),
  }
  let parent = path
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .unwrap_or(Path::new("."));
  let mut temp = tempfile::NamedTempFile::new_in(parent)?;
  temp.write_all(data)?;
  temp.as_file().sync_all()?;
  temp.persist(path)?;
  Ok(())
}

pub(crate) async fn run(
  c: &Client,
  source: &str,
  target: &str,
  j: bool,
) -> CliResult<()> {
  let from = remote(source)?;
  let to = remote(target)?;
  if from.is_none() && to.is_none() {
    return Err(
      ApiError::invalid("至少一端须为 <服务器>:<绝对文件路径>")
        .into(),
    );
  }
  if from == to {
    return Err(ApiError::invalid("源和目标是同一个文件").into());
  }
  let data = if let Some((server, path)) = from {
    let mut data = Vec::new();
    c.download_with_progress(
      &endpoint(server, path),
      Duration::from_secs(600),
      Some("下载远程文件"),
      |chunk| {
        if data.len().saturating_add(chunk.len()) > LIMIT {
          return Err(std::io::Error::other(
            "复制文件超过 100 MiB 上限",
          ));
        }
        data.extend_from_slice(chunk);
        Ok(())
      },
    )
    .await?;
    data
  } else {
    local_read(Path::new(source))?
  };
  let size = data.len();
  let sha256 = hex::encode(Sha256::digest(&data));
  if let Some((server, path)) = to {
    let _: Value = c
      .put_bytes_with_progress(
        &endpoint(server, path),
        data,
        Some("上传远程文件"),
      )
      .await?;
  } else {
    local_write(Path::new(target), &data)?;
  }
  let result = json!({"source": source, "target": target, "size": size, "sha256": sha256});
  crate::commands::out(j, &result, |_| {
    println!("{source} → {target}（{size} 字节）")
  });
  Ok(())
}

#[test]
fn host_copy_parses_remote_and_replaces_local_files_safely() {
  assert_eq!(
    remote("s1:/tmp/file").unwrap(),
    Some(("s1", "/tmp/file"))
  );
  assert_eq!(remote("./file:name").unwrap(), None);
  for invalid in ["s1:relative", "s1:/tmp/../bad", "s1:/tmp/"] {
    assert!(remote(invalid).is_err(), "{invalid}");
  }
  let dir = tempfile::tempdir().unwrap();
  let target = dir.path().join("file");
  local_write(&target, b"old").unwrap();
  local_write(&target, b"new").unwrap();
  assert_eq!(local_read(&target).unwrap(), b"new");
  let link = dir.path().join("link");
  std::os::unix::fs::symlink(&target, &link).unwrap();
  assert!(local_write(&link, b"bad").is_err());
  assert!(local_read(&link).is_err());
}

#[tokio::test]
async fn remote_copy_preserves_binary_bytes_across_hosts() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    for (method, path) in [
      ("GET", "/api/servers/src/dirs?file=true&path=%2Ftmp%2Ffile"),
      ("PUT", "/api/servers/dst/dirs?file=true&path=%2Ftmp%2Ffile"),
    ] {
      let (mut tcp, _) = listener.accept().await.unwrap();
      let mut header = Vec::new();
      while !header.ends_with(b"\r\n\r\n") {
        header.push(tcp.read_u8().await.unwrap());
      }
      let header = String::from_utf8(header).unwrap();
      assert_eq!(
        header.lines().next().unwrap(),
        format!("{method} {path} HTTP/1.1")
      );
      if method == "GET" {
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\0\x90ab").await.unwrap();
      } else {
        let mut received = [0; 4];
        tcp.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"\0\x90ab");
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
      }
    }
  });
  let client = Client::test_endpoint(format!("http://{addr}"));
  run(&client, "src:/tmp/file", "dst:/tmp/file", true)
    .await
    .unwrap();
  server.await.unwrap();
}
