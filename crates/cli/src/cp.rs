use std::{
  collections::HashSet,
  fs::{self, OpenOptions},
  io::{Read, Write},
  os::unix::fs::{
    DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt,
  },
  path::Path,
  time::Duration,
};

use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wharf_api_types::{
  ApiError,
  agent::{HOST_DIR_LIMIT, HostEntry, HostKind},
};

use crate::{
  client::{CliError, CliResult, Client, seg},
  progress::Progress,
};

const LIMIT: usize = 100 << 20;
const TREE_LIMIT: usize = 100_000;

#[derive(clap::Args)]
pub struct Args {
  /// 递归复制目录，跳过软链、特殊文件和内容相同的文件。不删除多余文件。
  #[arg(short, long)]
  recursive: bool,
  source: String,
  target: String,
}

pub(crate) fn remote(
  input: &str,
) -> Result<Option<(&str, &str)>, ApiError> {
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
      "远程路径须为 <服务器>:<绝对路径>，末尾不加 /",
    ));
  }
  Ok(Some((server, path)))
}

pub(crate) fn endpoint(
  server: &str,
  path: &str,
  query: &str,
) -> String {
  format!(
    "/api/servers/{}/dirs?{query}&path={}",
    seg(server),
    seg(path)
  )
}

fn local_entry(path: &Path) -> std::io::Result<HostEntry> {
  let meta = fs::symlink_metadata(path)?;
  let kind = if meta.is_file() {
    HostKind::File
  } else if meta.is_dir() {
    HostKind::Dir
  } else if meta.is_symlink() {
    HostKind::Link
  } else {
    HostKind::Special
  };
  Ok(HostEntry {
    name: path
      .file_name()
      .unwrap_or_default()
      .to_str()
      .ok_or_else(|| std::io::Error::other("文件名不是 UTF-8"))?
      .to_string(),
    kind,
    size: meta.len(),
    exec: meta.mode() & 0o111,
    hardlink: meta.is_file() && meta.nlink() > 1,
    sha256: None,
    link: None,
  })
}

pub(crate) fn local_read(
  path: &Path,
  limit: usize,
) -> anyhow::Result<Vec<u8>> {
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(path)?;
  let meta = file.metadata()?;
  anyhow::ensure!(meta.is_file(), "源路径须指向普通文件");
  anyhow::ensure!(meta.len() <= limit as u64, "文件超过大小上限");
  let mut data = Vec::new();
  file.take((limit + 1) as u64).read_to_end(&mut data)?;
  anyhow::ensure!(data.len() <= limit, "文件超过大小上限");
  Ok(data)
}

fn local_mkdir(path: &Path) -> anyhow::Result<()> {
  fs::DirBuilder::new()
    .recursive(true)
    .mode(0o700)
    .create(path)?;
  anyhow::ensure!(
    fs::symlink_metadata(path)?.is_dir(),
    "{} 不是普通目录",
    path.display()
  );
  Ok(())
}

fn local_write(
  path: &Path,
  data: &[u8],
  exec: u32,
) -> anyhow::Result<()> {
  let parent = path
    .parent()
    .filter(|parent| !parent.as_os_str().is_empty())
    .unwrap_or(Path::new("."));
  let mode = match fs::symlink_metadata(path) {
    Ok(meta) => {
      anyhow::ensure!(meta.is_file(), "目标路径须指向普通文件");
      meta.mode() & 0o666
    }
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
      0o600
    }
    Err(error) => return Err(error.into()),
  };
  let mut temp = tempfile::NamedTempFile::new_in(parent)?;
  temp.write_all(data)?;
  temp.as_file().set_permissions(fs::Permissions::from_mode(
    mode | (exec & (mode >> 2) & 0o111),
  ))?;
  temp.as_file().sync_all()?;
  temp.persist(path)?;
  Ok(())
}

pub(crate) async fn download(
  c: &Client,
  server: &str,
  path: &str,
  limit: usize,
  progress: &Progress,
) -> CliResult<Vec<u8>> {
  let mut data = Vec::new();
  c.download(
    &endpoint(server, path, "file=true"),
    Duration::from_secs(600),
    |chunk| {
      if data.len().saturating_add(chunk.len()) > limit {
        return Err(std::io::Error::other("文件超过大小上限"));
      }
      data.extend_from_slice(chunk);
      progress.add(chunk.len() as u64);
      Ok(())
    },
  )
  .await?;
  Ok(data)
}

struct Location<'a> {
  server: Option<&'a str>,
  path: String,
  depth: usize,
}

impl<'a> Location<'a> {
  fn parse(input: &'a str) -> Result<Self, ApiError> {
    if input.is_empty() {
      return Err(ApiError::invalid("复制路径不能为空"));
    }
    let (server, path) = match remote(input)? {
      Some((server, path)) => (Some(server), path),
      None => (
        None,
        match input.trim_end_matches('/') {
          "" => "/",
          path => path,
        },
      ),
    };
    Ok(Self {
      server,
      path: path.into(),
      depth: 0,
    })
  }

  fn child(&self, name: &str) -> Result<Self, ApiError> {
    if matches!(name, "" | "." | "..")
      || name.contains(['/', '\0', '\n'])
    {
      return Err(ApiError::invalid("目录项名称不合法"));
    }
    Ok(Self {
      server: self.server,
      path: format!("{}/{name}", self.path.trim_end_matches('/')),
      depth: self.depth + 1,
    })
  }

  // 只检查复制树内的祖先，允许用户指定路径的上层经过 /tmp 等目录链接。
  fn check_tree(&self) -> anyhow::Result<()> {
    if self.server.is_none() && self.depth > 0 {
      let parents: Vec<_> = Path::new(&self.path)
        .ancestors()
        .skip(1)
        .take(self.depth)
        .collect();
      for dir in parents.into_iter().rev() {
        anyhow::ensure!(
          fs::symlink_metadata(dir)?.is_dir(),
          "{} 不是普通目录",
          dir.display()
        );
      }
    }
    Ok(())
  }

  async fn stat(&self, c: &Client) -> CliResult<Option<HostEntry>> {
    if let Some(server) = self.server {
      return c
        .get(&endpoint(server, &self.path, "inspect=stat"))
        .await;
    }
    self.check_tree()?;
    let path = Path::new(&self.path);
    match local_entry(path) {
      Ok(entry) => Ok(Some(entry)),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
      Err(e) => Err(anyhow::Error::from(e).into()),
    }
  }

  async fn list(
    &self,
    c: &Client,
  ) -> CliResult<Vec<Result<HostEntry, ApiError>>> {
    if let Some(server) = self.server {
      return c
        .get(&endpoint(server, &self.path, "inspect=list"))
        .await;
    }
    self.check_tree()?;
    if !fs::symlink_metadata(&self.path)
      .map_err(anyhow::Error::from)?
      .is_dir()
    {
      return Err(ApiError::invalid("源路径不是普通目录").into());
    }
    let dir =
      fs::read_dir(&self.path).map_err(anyhow::Error::from)?;
    Ok(
      dir
        .take(HOST_DIR_LIMIT + 1)
        .map(|entry| {
          entry
            .and_then(|e| {
              local_entry(&e.path()).map_err(|err| {
                std::io::Error::other(format!(
                  "{}：{err}",
                  e.path().display()
                ))
              })
            })
            .map_err(|e| ApiError::invalid(e.to_string()))
        })
        .collect(),
    )
  }

  async fn mkdir(&self, c: &Client) -> CliResult<()> {
    if let Some(server) = self.server {
      let _: Value = c
        .put_bytes_with_progress(
          &endpoint(server, &self.path, "mkdir=true"),
          vec![],
          None,
        )
        .await?;
    } else {
      self.check_tree()?;
      local_mkdir(Path::new(&self.path))?;
    }
    Ok(())
  }

  async fn digest(&self, c: &Client) -> CliResult<String> {
    if let Some(server) = self.server {
      let entry: Option<HostEntry> =
        c.get(&endpoint(server, &self.path, "inspect=hash")).await?;
      return entry.and_then(|e| e.sha256).ok_or_else(|| {
        ApiError::invalid("文件已变化，无法计算 SHA-256").into()
      });
    }
    self.check_tree()?;
    Ok(hex::encode(Sha256::digest(local_read(
      Path::new(&self.path),
      LIMIT,
    )?)))
  }
}

struct Item<'a> {
  from: Location<'a>,
  to: Location<'a>,
  info: HostEntry,
}

impl Item<'_> {
  async fn copy(
    &self,
    c: &Client,
    progress: &Progress,
  ) -> CliResult<(String, bool)> {
    if let Some(target) = self.to.stat(c).await? {
      if target.kind != HostKind::File {
        return Err(ApiError::invalid("只能覆盖普通文件").into());
      }
      if !target.hardlink && target.size == self.info.size {
        // 摘要只用于跳过相同文件。目标不可读时仍可原子替换。
        let (src, dst) =
          tokio::join!(self.from.digest(c), self.to.digest(c));
        if let (Ok(src), Ok(dst)) = (src, dst)
          && src == dst
        {
          progress.add(target.size);
          return Ok((src, true));
        }
      }
    }

    let data = if let Some(server) = self.from.server {
      // 跨机只按上传计进度，避免同一份字节统计两次。
      let silent = Progress::disabled();
      download(
        c,
        server,
        &self.from.path,
        LIMIT,
        if self.to.server.is_some() {
          &silent
        } else {
          progress
        },
      )
      .await?
    } else {
      self.from.check_tree()?;
      local_read(Path::new(&self.from.path), LIMIT)?
    };
    if data.len() as u64 != self.info.size {
      return Err(
        ApiError::invalid("源文件大小已变化，请重新复制").into(),
      );
    }
    let sha256 = hex::encode(Sha256::digest(&data));
    if let Some(server) = self.to.server {
      let query = format!("file=true&exec={}", self.info.exec);
      let _: Value = c
        .upload_bytes(
          &endpoint(server, &self.to.path, &query),
          data,
          progress,
        )
        .await?;
    } else {
      self.to.check_tree()?;
      local_write(Path::new(&self.to.path), &data, self.info.exec)?;
    }
    Ok((sha256, false))
  }
}

fn failure(path: &str, error: CliError) -> String {
  match error {
    CliError::Api(e) => format!("{path}：{e}"),
    CliError::Exit(code) => format!("{path}：退出码 {code}"),
  }
}

pub(crate) async fn run(
  c: &Client,
  args: Args,
  j: bool,
) -> CliResult<()> {
  tokio::select! {
    result = copy(c, args, j) => result,
    _ = tokio::signal::ctrl_c() => Err(CliError::Exit(130)),
  }
}

async fn copy(c: &Client, args: Args, j: bool) -> CliResult<()> {
  let Args {
    source,
    target,
    recursive,
  } = args;
  let from = Location::parse(&source)?;
  let mut to = Location::parse(&target)?;
  if from.server.is_none() && to.server.is_none() {
    return Err(
      ApiError::invalid("至少一端须为 <服务器>:<绝对路径>").into(),
    );
  }
  let info = from
    .stat(c)
    .await?
    .ok_or_else(|| ApiError::not_found(format!("没有 {source}")))?;
  if info.kind == HostKind::Link {
    let real = match from.server {
      Some(server) => format!(
        "{server}:{}",
        info.link.as_deref().unwrap_or(&from.path)
      ),
      None => {
        let path = Path::new(&from.path);
        fs::canonicalize(path)
          .or_else(|_| {
            fs::read_link(path).map(|link| {
              path.parent().unwrap_or(Path::new(".")).join(link)
            })
          })
          .map_err(anyhow::Error::from)?
          .display()
          .to_string()
      }
    };
    return Err(
      ApiError::invalid("不能复制软链")
        .with_hint(format!("请直接复制真实路径 {real}"))
        .into(),
    );
  }
  if info.kind == HostKind::Special {
    return Err(ApiError::invalid("不能复制特殊文件").into());
  }
  let directory = info.kind == HostKind::Dir;
  if directory && !recursive {
    let quote = |s: &str| {
      if s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"./:_-".contains(&b))
      {
        s.to_owned()
      } else {
        format!("'{}'", s.replace('\'', "'\\''"))
      }
    };
    return Err(
      ApiError::invalid("复制目录需要 -r")
        .with_hint(format!(
          "wharf cp -r {} {}",
          quote(&source),
          quote(&target)
        ))
        .into(),
    );
  }
  if to.stat(c).await?.is_some_and(|entry| {
    entry.kind == HostKind::Dir
      || (entry.kind == HostKind::Link
        && to.server.is_none()
        && Path::new(&to.path).is_dir())
  }) {
    let name =
      Path::new(&from.path).file_name().and_then(|s| s.to_str());
    if let Some(name) = name {
      to = to.child(name)?;
    } else if from.server.is_none() {
      let absolute =
        fs::canonicalize(&from.path).map_err(anyhow::Error::from)?;
      to = to.child(
        absolute
          .file_name()
          .and_then(|s| s.to_str())
          .unwrap_or_default(),
      )?;
    }
    // 用户指定的目录（如 macOS 的 /tmp）是复制树外的父目录。
    to.depth = 0;
  }
  if from.server == to.server
    && (Path::new(&from.path) == Path::new(&to.path)
      || directory && Path::new(&to.path).starts_with(&from.path))
  {
    return Err(
      ApiError::invalid("不能把源复制到自身或其子目录").into(),
    );
  }
  let mut pending = vec![Item { from, to, info }];
  let mut dirs = Vec::new();
  let mut files = Vec::new();
  let mut too_large = Vec::new();
  let mut failures = Vec::new();
  let (mut links, mut special) = (0, 0);
  let mut total = 0u64;
  let mut scanned = 0usize;
  // 先扫完整棵树，包括空目录。超限时目标端还没有任何写入。
  while let Some(item) = pending.pop() {
    match item.info.kind {
      HostKind::Link => links += 1,
      HostKind::Special => special += 1,
      HostKind::File if item.info.size > LIMIT as u64 => {
        too_large.push(item.from.path)
      }
      HostKind::File => {
        total += item.info.size;
        files.push(item);
      }
      HostKind::Dir => {
        let entries = match item.from.list(c).await {
          Ok(entries) => entries,
          Err(CliError::Api(e))
            if e
              .details
              .as_ref()
              .is_some_and(|d| d.get("host_dir_limit").is_some()) =>
          {
            return Err(e.into());
          }
          Err(e) => {
            failures.push(failure(&item.from.path, e));
            continue;
          }
        };
        if entries.len() > HOST_DIR_LIMIT {
          return Err(
            ApiError::invalid(format!(
              "{} 超过单目录 {HOST_DIR_LIMIT} 项上限，未开始复制",
              item.from.path
            ))
            .into(),
          );
        }
        scanned += entries.len();
        if scanned > TREE_LIMIT {
          return Err(
            ApiError::invalid(format!(
              "目录树超过 {TREE_LIMIT} 项上限，未开始复制"
            ))
            .into(),
          );
        }
        for entry in entries {
          let child = entry.and_then(|info| {
            Ok(Item {
              from: item.from.child(&info.name)?,
              to: item.to.child(&info.name)?,
              info,
            })
          });
          match child {
            Ok(child) => pending.push(child),
            Err(e) => {
              failures.push(format!("{}：{e}", item.from.path))
            }
          }
        }
        dirs.push(item.to);
      }
    }
  }
  if !too_large.is_empty() {
    return Err(
      ApiError::invalid(format!(
        "以下文件超过 100 MiB，未开始复制：\n{}",
        too_large.join("\n")
      ))
      .with_details(json!({"files": too_large}))
      .into(),
    );
  }

  let mut failed_dirs = HashSet::new();
  let blocked = |path: &str, failed: &HashSet<std::path::PathBuf>| {
    Path::new(path).parent().is_some_and(|p| failed.contains(p))
  };
  for dir in dirs {
    if blocked(&dir.path, &failed_dirs) {
      failed_dirs.insert(dir.path.into());
    } else if let Err(e) = dir.mkdir(c).await {
      failures.push(failure(&dir.path, e));
      failed_dirs.insert(dir.path.into());
    }
  }
  let count = files.len();
  let progress =
    Progress::new(format!("复制 0/{count} 个文件"), Some(total));
  let bar = &progress;
  let mut copies = stream::iter(files.iter().map(|item| {
    let failed = blocked(&item.to.path, &failed_dirs);
    async move {
      let result = if failed {
        Err(ApiError::invalid("目标目录创建失败").into())
      } else {
        item.copy(c, bar).await
      };
      (item, result)
    }
  }))
  .buffer_unordered(4);
  let (mut done, mut skipped, mut copied) = (0, 0, 0);
  let mut sha256 = None;
  while let Some((item, result)) = copies.next().await {
    done += 1;
    progress.set_label(format!("复制 {done}/{count} 个文件"));
    match result {
      Ok((digest, same)) => {
        if !directory {
          sha256 = Some(digest);
        }
        if same {
          skipped += 1;
        } else {
          copied += 1;
        }
      }
      Err(e) => failures.push(failure(&item.from.path, e)),
    }
  }
  progress.finish();
  let result = json!({"source": source, "target": target, "size": total, "sha256": sha256,
    "copied": copied, "skipped": skipped, "links": links, "special": special, "failures": failures});
  crate::commands::out(j, &result, |_| {
    println!(
      "{source} → {target}：源文件共 {total} 字节，复制 {copied} 个文件，跳过相同文件 {skipped} 个、软链 {links} 个、特殊文件 {special} 个"
    );
    for error in &failures {
      eprintln!("失败：{error}");
    }
  });
  if failures.is_empty() {
    Ok(())
  } else {
    Err(CliError::Exit(4))
  }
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
  let root = dir.path();
  let target = root.join("file");
  local_write(&target, b"old", 0).unwrap();
  local_write(&target, b"new", 0o101).unwrap();
  assert_eq!(local_read(&target, LIMIT).unwrap(), b"new");
  assert_eq!(local_entry(&target).unwrap().exec, 0o100);
  assert!(
    local_write(&root.join("missing/file"), b"new", 0).is_err()
  );
  let link = root.join("link");
  std::os::unix::fs::symlink(&target, &link).unwrap();
  assert!(local_write(&link, b"bad", 0).is_err());
  assert!(local_read(&link, LIMIT).is_err());
  let alias = root.join("alias");
  std::os::unix::fs::symlink(root, &alias).unwrap();
  assert!(local_mkdir(&alias).is_err());
  fs::set_permissions(&target, fs::Permissions::from_mode(0o640))
    .unwrap();
  local_write(&alias.join("file"), b"ok", 0o111).unwrap();
  assert_eq!(local_read(&alias.join("file"), LIMIT).unwrap(), b"ok");
  assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o750);
  assert_eq!(
    crate::edit::editor_args(r#"nvim -u """#).unwrap(),
    ["nvim", "-u", ""]
  );
  assert!(crate::edit::editor_args("'' -u").is_err());
}

#[tokio::test]
async fn remote_copy_preserves_binary_bytes_across_hosts() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let dir = r#"{"name":"tmp","kind":"dir","size":0,"exec":0}"#;
    let list = r#"[{"Ok":{"name":"file","kind":"file","size":4,"exec":64}},{"Ok":{"name":"link","kind":"link","size":1,"exec":0}}]"#;
    for (method, path, body) in [
      ("GET", "src/dirs?inspect=stat&path=%2Ftmp", dir),
      ("GET", "dst/dirs?inspect=stat&path=%2Fout", dir),
      ("GET", "src/dirs?inspect=list&path=%2Ftmp", list),
      ("PUT", "dst/dirs?mkdir=true&path=%2Fout%2Ftmp", "null"),
      (
        "GET",
        "dst/dirs?inspect=stat&path=%2Fout%2Ftmp%2Ffile",
        r#"{"name":"file","kind":"file","size":4,"exec":0,"hardlink":true}"#,
      ),
      ("GET", "src/dirs?file=true&path=%2Ftmp%2Ffile", ""),
      (
        "PUT",
        "dst/dirs?file=true&exec=64&path=%2Fout%2Ftmp%2Ffile",
        "{}",
      ),
      (
        "GET",
        "src/dirs?inspect=stat&path=%2Ftmp%2Ffile",
        r#"{"name":"file","kind":"file","size":4,"exec":64}"#,
      ),
      ("GET", "src/dirs?file=true&path=%2Ftmp%2Ffile", ""),
    ] {
      let (mut tcp, _) = listener.accept().await.unwrap();
      let mut header = Vec::new();
      while !header.ends_with(b"\r\n\r\n") {
        header.push(tcp.read_u8().await.unwrap());
      }
      let header = String::from_utf8(header).unwrap();
      assert_eq!(
        header.lines().next().unwrap(),
        format!("{method} /api/servers/{path} HTTP/1.1")
      );
      if body.is_empty() {
        tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\0\x90ab").await.unwrap();
        continue;
      }
      if body == "{}" {
        let mut received = [0; 4];
        tcp.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"\0\x90ab");
      }
      tcp.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    }
  });
  let client = Client::test_endpoint(format!("http://{addr}"));
  run(
    &client,
    Args {
      source: "src:/tmp".into(),
      target: "dst:/out".into(),
      recursive: true,
    },
    true,
  )
  .await
  .unwrap();
  let dest = tempfile::tempdir().unwrap();
  let alias = dest.path().join("alias");
  std::os::unix::fs::symlink(dest.path(), &alias).unwrap();
  run(
    &client,
    Args {
      source: "src:/tmp/file".into(),
      target: format!("{}/", alias.display()),
      recursive: false,
    },
    true,
  )
  .await
  .unwrap();
  assert_eq!(
    fs::read(dest.path().join("file")).unwrap(),
    b"\0\x90ab"
  );
  server.await.unwrap();
}
