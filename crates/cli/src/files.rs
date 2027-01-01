//! `wharf service files/download/upload`：服务数据目录里的文件，接口和页面上的文件浏览相同。

use std::{
  fs::{File, OpenOptions},
  io::{self, Read, Write},
  path::{Path, PathBuf},
  time::Duration,
};

use clap::Subcommand;
use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    FileEntry, FileGrepResult, FileMkdirResult, FileMvResult,
    FileRmResult, FileTailResult,
  },
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

/// 和控制面一致：上传整个放在内存里。
const MAX_UPLOAD: u64 = 100 << 20;
pub(crate) const DOWNLOAD_TIMEOUT: Duration =
  Duration::from_secs(30 * 60);

#[derive(Subcommand)]
pub enum FilesCmd {
  /// 列出目录内容。
  Ls {
    name: String,
    #[arg(default_value = "")]
    path: String,
  },
  /// 查看文本文件的末尾。
  Tail {
    name: String,
    path: String,
    #[arg(short = 'n', long, default_value_t = 100)]
    lines: u32,
  },
  /// 在指定文件或目录内搜索文本。
  Grep {
    name: String,
    pattern: String,
    #[arg(default_value = "")]
    path: String,
    #[arg(long)]
    regex: bool,
    #[arg(long, default_value_t = 100)]
    limit: u32,
  },
  /// 删除文件或目录，需要 exec 权限。
  Rm {
    name: String,
    path: String,
    #[arg(short, long)]
    recursive: bool,
  },
  /// 在同一服务目录内移动文件或目录，需要 exec 权限。
  Mv {
    name: String,
    from: String,
    to: String,
    #[arg(long)]
    force: bool,
  },
  /// 建目录，需要 exec 权限。
  Mkdir {
    name: String,
    path: String,
    #[arg(short, long)]
    parents: bool,
  },
}

#[derive(Clone, Copy)]
pub enum FilesScope {
  Service,
  Task,
}

impl FilesScope {
  fn base(self, name: &str) -> String {
    match self {
      Self::Service => format!("/api/services/{}/files", seg(name)),
      Self::Task => format!("/api/tasks/{}/files", seg(name)),
    }
  }

  fn download_url(self, name: &str, path: &str) -> String {
    match self {
      Self::Service => format!(
        "/api/services/{}/files/download?path={}",
        seg(name),
        seg(path)
      ),
      Self::Task => format!(
        "/api/tasks/{}/files/download?path={}",
        seg(name),
        seg(path)
      ),
    }
  }

  fn upload_hint(self) -> &'static str {
    match self {
      Self::Service => "大文件用 scp 传到服务器的 /srv/<服务>/ 下",
      Self::Task => {
        "大文件用 scp 传到服务器的 /srv/wharf-task-<任务>/data/ 下"
      }
    }
  }
}

pub async fn run(
  c: &Client,
  cmd: FilesCmd,
  j: bool,
) -> CliResult<()> {
  run_for(c, FilesScope::Service, cmd, j).await
}

pub async fn run_for(
  c: &Client,
  scope: FilesScope,
  cmd: FilesCmd,
  j: bool,
) -> CliResult<()> {
  let base = |name: &str| scope.base(name);
  match cmd {
    FilesCmd::Ls { name, path } => {
      return list_for(c, scope, &name, &path, j).await;
    }
    FilesCmd::Tail { name, path, lines } => {
      let r: FileTailResult = c
        .get(&format!(
          "{}/tail?path={}&lines={lines}",
          base(&name),
          seg(&path)
        ))
        .await?;
      out(j, &r, |r| {
        print!("{}", r.content);
        if r.truncated {
          eprintln!("已按大小上限截断");
        }
      });
    }
    FilesCmd::Grep {
      name,
      pattern,
      path,
      regex,
      limit,
    } => {
      let r: FileGrepResult = c
        .get(&format!(
          "{}/grep?path={}&pattern={}&regex={regex}&limit={limit}",
          base(&name),
          seg(&path),
          seg(&pattern)
        ))
        .await?;
      out(j, &r, |r| {
        for hit in &r.matches {
          println!("{}:{}: {}", hit.path, hit.line, hit.text);
        }
        eprintln!(
          "命中 {} 处（扫了 {} 个文件，跳过二进制 {} 个、超大文件 {} 个、软链 {} 个）",
          r.matches.len(),
          r.scanned_files,
          r.skipped_binary,
          r.skipped_large,
          r.skipped_links
        );
        if r.truncated {
          eprintln!("搜索达到上限");
        }
      });
    }
    FilesCmd::Rm {
      name,
      path,
      recursive,
    } => {
      let r: FileRmResult = c
        .delete(&format!(
          "{}?path={}&recursive={recursive}",
          base(&name),
          seg(&path)
        ))
        .await?;
      out(j, &r, |r| {
        println!("已删除 {name}:{}（{} 项）", r.path, r.removed)
      });
    }
    FilesCmd::Mv {
      name,
      from,
      to,
      force,
    } => {
      let r: FileMvResult = c
        .post(
          &format!("{}/mv", base(&name)),
          &json!({ "from": from, "to": to, "force": force }),
        )
        .await?;
      out(j, &r, |r| println!("已移动 {name}:{} → {}", r.from, r.to));
    }
    FilesCmd::Mkdir {
      name,
      path,
      parents,
    } => {
      let r: FileMkdirResult = c
        .post(
          &format!("{}/mkdir", base(&name)),
          &json!({ "path": path, "parents": parents }),
        )
        .await?;
      out(j, &r, |r| {
        println!(
          "{} {name}:{}",
          if r.created {
            "已创建目录"
          } else {
            "目录已存在"
          },
          r.path
        )
      });
    }
  }
  Ok(())
}

pub async fn list(
  c: &Client,
  name: &str,
  path: &str,
  j: bool,
) -> CliResult<()> {
  list_for(c, FilesScope::Service, name, path, j).await
}

pub async fn list_for(
  c: &Client,
  scope: FilesScope,
  name: &str,
  path: &str,
  j: bool,
) -> CliResult<()> {
  let v: Vec<FileEntry> = c
    .get(&format!("{}?path={}", scope.base(name), seg(path)))
    .await?;
  out(j, &v, |v| {
    if v.is_empty() {
      println!("（空目录）");
    }
    for f in v {
      let time = chrono::DateTime::from_timestamp_millis(f.modified)
        .map(|t| {
          t.with_timezone(&chrono::Local)
            .format("%m-%d %H:%M")
            .to_string()
        })
        .unwrap_or_default();
      let (size, suffix) = match (f.dir, f.link) {
        (true, _) => ("-".to_string(), "/"),
        (_, true) => ("-".to_string(), "@"),
        _ => (human_size(f.size), ""),
      };
      println!("{size:>8}  {time}  {}{suffix}", f.name);
    }
  });
  Ok(())
}

fn human_size(n: u64) -> String {
  format_size(n, &["B", "K", "M", "G"])
}

pub(crate) fn format_size(n: u64, units: &[&str]) -> String {
  let mut v = n as f64;
  let mut i = 0;
  while v >= 1024.0 && i + 1 < units.len() {
    v /= 1024.0;
    i += 1;
  }
  if i == 0 {
    format!("{n}{}", units[0])
  } else {
    format!("{v:.1}{}", units[i])
  }
}

fn check_remote_file_path(path: &str) -> Result<(), ApiError> {
  if path.is_empty() || path.ends_with('/') {
    return Err(ApiError::invalid(
      "请提供具体的文件路径，不能是目录或以 / 结尾",
    ));
  }
  Ok(())
}

pub(crate) fn resolve_download_target(
  path: &str,
  output: Option<String>,
  force: bool,
) -> Result<PathBuf, ApiError> {
  let target = match output {
    Some(out) => {
      if out.is_empty() || out.ends_with('/') {
        return Err(ApiError::invalid(
          "输出路径必须指向具体文件，不能是目录",
        ));
      }
      PathBuf::from(out)
    }
    None => {
      let name = path.rsplit('/').next().unwrap_or("");
      if name.is_empty() || name == "." || name == ".." {
        return Err(ApiError::invalid(format!(
          "无法从远端路径 {path} 推导本地文件名，请用 -o 指定输出路径"
        )));
      }
      PathBuf::from(name)
    }
  };
  if std::fs::metadata(&target).is_ok_and(|m| m.is_dir()) {
    return Err(ApiError::invalid(format!(
      "{} 是目录，不能作为下载输出文件",
      target.display()
    )));
  }
  match std::fs::symlink_metadata(&target) {
    Ok(meta) if meta.is_dir() => {
      return Err(ApiError::invalid(format!(
        "{} 是目录，不能作为下载输出文件",
        target.display()
      )));
    }
    Ok(_) if !force => {
      return Err(
        ApiError::new(
          ErrorCode::Conflict,
          format!("本地文件 {} 已存在", target.display()),
        )
        .with_hint("加 -f / --force 允许覆盖"),
      );
    }
    Ok(_) => {}
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => {
      return Err(ApiError::invalid(format!(
        "检查输出路径 {} 失败：{e}",
        target.display()
      )));
    }
  }
  Ok(target)
}

pub async fn download(
  c: &Client,
  name: &str,
  path: &str,
  output: Option<String>,
  force: bool,
  j: bool,
) -> CliResult<()> {
  download_for(c, FilesScope::Service, name, path, output, force, j)
    .await
}

pub async fn download_for(
  c: &Client,
  scope: FilesScope,
  name: &str,
  path: &str,
  output: Option<String>,
  force: bool,
  j: bool,
) -> CliResult<()> {
  check_remote_file_path(path)?;
  let url = scope.download_url(name, path);
  if output.as_deref() == Some("-") {
    let mut stdout = std::io::stdout();
    c.download_with_progress(
      &url,
      DOWNLOAD_TIMEOUT,
      Some("下载文件"),
      |b| stdout.write_all(b),
    )
    .await?;
    return stdout.flush().map_err(|e| {
      ApiError::internal(format!("写入失败：{e}")).into()
    });
  }
  let target = resolve_download_target(path, output, force)?;
  let size = download_to(c, &url, &target).await?;
  let display = target.display().to_string();
  out(j, &json!({"path": display, "size": size}), |_| {
    println!("已下载到 {display}（{}）", human_size(size))
  });
  Ok(())
}

fn create_download_temp(
  target: &Path,
) -> io::Result<(File, PathBuf)> {
  let name = target
    .file_name()
    .ok_or_else(|| io::Error::other("输出文件名无效"))?;
  let mut bytes = [0; 8];
  getrandom::fill(&mut bytes)
    .map_err(|e| io::Error::other(e.to_string()))?;
  let mut tmp = std::ffi::OsString::from(".");
  tmp.push(name);
  tmp.push(format!(".wharf-dl-{}.tmp", hex::encode(bytes)));
  let tmp = target.with_file_name(tmp);
  let file =
    OpenOptions::new().write(true).create_new(true).open(&tmp)?;
  Ok((file, tmp))
}

pub(crate) async fn download_to(
  c: &Client,
  url: &str,
  target: &Path,
) -> CliResult<u64> {
  let response = c.download_response(url, DOWNLOAD_TIMEOUT).await?;
  save_download(response, target, true).await
}

pub(crate) async fn save_download(
  response: reqwest::Response,
  target: &Path,
  force: bool,
) -> CliResult<u64> {
  let mut staged: Option<(File, PathBuf)> = None;
  let mut size = 0;
  let result = Client::receive_download(
    response,
    Some("下载文件"),
    |chunk| {
      if staged.is_none() {
        staged = Some(create_download_temp(target)?);
      }
      let (file, _) = staged.as_mut().unwrap();
      file.write_all(chunk)?;
      size += chunk.len() as u64;
      Ok(())
    },
  )
  .await;
  if let Err(e) = result {
    if let Some((file, tmp)) = staged {
      drop(file);
      let _ = std::fs::remove_file(tmp);
    }
    return Err(e);
  }
  let save_error = |e| {
    ApiError::internal(format!("保存 {} 失败：{e}", target.display()))
  };
  let (file, tmp) = staged
    .map_or_else(|| create_download_temp(target), Ok)
    .map_err(save_error)?;
  let synced = file.sync_all();
  drop(file);
  if let Err(e) = synced.and_then(|()| {
    if force {
      std::fs::rename(&tmp, target)
    } else {
      // 下载期间也可能出现同名文件，提交时仍要保证不覆盖。
      match std::fs::hard_link(&tmp, target) {
        Ok(()) => std::fs::remove_file(&tmp),
        // exFAT 等文件系统不支持硬链接，改名前再核对一次，包含悬空软链接。
        Err(e)
          if e.kind() == io::ErrorKind::Unsupported
            || e.raw_os_error() == Some(libc::EPERM) =>
        {
          match std::fs::symlink_metadata(target) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
              std::fs::rename(&tmp, target)
            }
            Err(e) => Err(e),
            Ok(_) => {
              Err(io::Error::from(io::ErrorKind::AlreadyExists))
            }
          }
        }
        Err(e) => Err(e),
      }
    }
  }) {
    let _ = std::fs::remove_file(tmp);
    return Err(save_error(e).into());
  }
  Ok(size)
}

fn read_upload_file(local: &Path) -> Result<Vec<u8>, ApiError> {
  read_upload_file_with_hint(local, FilesScope::Service.upload_hint())
}

fn read_upload_file_with_hint(
  local: &Path,
  hint: &str,
) -> Result<Vec<u8>, ApiError> {
  let meta = std::fs::metadata(local).map_err(|e| {
    ApiError::invalid(format!("读不了 {}：{e}", local.display()))
  })?;
  if !meta.is_file() {
    return Err(ApiError::invalid(format!(
      "{} 不是普通文件，不能上传",
      local.display()
    )));
  }
  if meta.len() > MAX_UPLOAD {
    return Err(
      ApiError::invalid(format!(
        "{} 有 {}，超过 100M 的上传上限",
        local.display(),
        human_size(meta.len())
      ))
      .with_hint(hint),
    );
  }
  let file = File::open(local).map_err(|e| {
    ApiError::invalid(format!("读不了 {}：{e}", local.display()))
  })?;
  let opened = file.metadata().map_err(|e| {
    ApiError::invalid(format!("读不了 {}：{e}", local.display()))
  })?;
  if !opened.is_file() {
    return Err(ApiError::invalid(format!(
      "{} 不是普通文件，不能上传",
      local.display()
    )));
  }
  let mut bytes =
    Vec::with_capacity(opened.len().min(MAX_UPLOAD) as usize);
  file
    .take(MAX_UPLOAD + 1)
    .read_to_end(&mut bytes)
    .map_err(|e| {
      ApiError::invalid(format!("读不了 {}：{e}", local.display()))
    })?;
  if bytes.len() as u64 > MAX_UPLOAD {
    return Err(
      ApiError::invalid(format!(
        "{} 超过 100M 的上传上限",
        local.display()
      ))
      .with_hint(hint),
    );
  }
  Ok(bytes)
}

pub async fn upload(
  c: &Client,
  name: &str,
  local: &Path,
  path: &str,
  j: bool,
) -> CliResult<()> {
  upload_for(c, FilesScope::Service, name, local, path, j).await
}

pub async fn upload_for(
  c: &Client,
  scope: FilesScope,
  name: &str,
  local: &Path,
  path: &str,
  j: bool,
) -> CliResult<()> {
  let bytes = read_upload_file_with_hint(local, scope.upload_hint())?;
  let size = bytes.len() as u64;
  let v: Value = c
    .put_bytes_with_progress(
      &format!("{}?path={}", scope.base(name), seg(path)),
      bytes,
      Some("上传文件"),
    )
    .await?;
  out(j, &v, |_| {
    println!("已上传到 {name}:{path}（{}）", human_size(size))
  });
  Ok(())
}

#[tokio::test]
async fn download_failure_preserves_existing_part_file() {
  use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
  };

  let root = tempfile::tempdir().unwrap();
  let part = root.path().join("archive.tar.part");
  std::fs::write(&part, "keep-me").unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let client = Client::test_endpoint(format!(
    "http://{}",
    listener.local_addr().unwrap()
  ));
  let server = tokio::spawn(async move {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
      request.push(socket.read_u8().await.unwrap());
    }
    socket
      .write_all(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
      )
      .await
      .unwrap();
  });
  assert!(
    tokio::time::timeout(
      Duration::from_secs(5),
      download_to(&client, "/", &root.path().join("archive.tar"))
    )
    .await
    .unwrap()
    .is_err()
  );
  server.await.unwrap();
  assert_eq!(std::fs::read_to_string(&part).unwrap(), "keep-me");
  assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn download_rejects_trailing_slash_and_protects_existing_file() {
  assert!(check_remote_file_path("").is_err());
  assert!(check_remote_file_path("logs/").is_err());
  assert!(check_remote_file_path("logs/app.log").is_ok());
  assert!(resolve_download_target("..", None, false).is_err());
  assert!(resolve_download_target(".", None, false).is_err());

  let root = tempfile::tempdir().unwrap();
  let existing = root.path().join("app.log");
  std::fs::write(&existing, "old").unwrap();
  let dir = root.path().join("sub");
  std::fs::create_dir(&dir).unwrap();

  let err = resolve_download_target(
    "app.log",
    Some(existing.to_string_lossy().into_owned()),
    false,
  )
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::Conflict);

  assert!(
    resolve_download_target(
      "app.log",
      Some(existing.to_string_lossy().into_owned()),
      true,
    )
    .is_ok()
  );

  let err = resolve_download_target(
    "app.log",
    Some(dir.to_string_lossy().into_owned()),
    true,
  )
  .unwrap_err();
  assert_eq!(err.code, ErrorCode::InvalidInput);
}

#[test]
fn upload_rejects_directory_and_fifo() {
  let root = tempfile::tempdir().unwrap();
  let err = read_upload_file(root.path()).unwrap_err();
  assert_eq!(err.code, ErrorCode::InvalidInput);

  let file = root.path().join("ok.txt");
  std::fs::write(&file, b"hello").unwrap();
  assert_eq!(read_upload_file(&file).unwrap(), b"hello");

  #[cfg(unix)]
  {
    use std::os::unix::ffi::OsStrExt;
    let fifo = root.path().join("pipe");
    let cstr =
      std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) };
    assert_eq!(rc, 0);
    let err = read_upload_file(&fifo).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
  }
}
