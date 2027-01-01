//! 服务数据目录的文件浏览和分块读写。每一层目录都通过父目录 fd 打开。

use std::{
  ffi::{CStr, CString},
  fs::File,
  io::{self, Read, Seek, SeekFrom, Write},
  os::{fd::AsRawFd, unix::fs::MetadataExt},
  path::Path,
  time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;
use wharf_api_types::{
  ApiError, ErrorCode,
  agent::{
    FILE_CHUNK, FileChunk, FileVersion, FilesOp, HOST_DIR_LIMIT,
    HostEntry, HostInspect, HostKind, HostWriteOptions,
  },
};

use crate::{
  dirfd::{DirFd, NOFOLLOW, check, stat},
  docker::io_err,
};

mod extended;
mod task;

pub use task::handle_task;
pub(crate) use task::open_task_data_root;

const UPLOAD_SUFFIX: &str = ".wharf-upload";
fn parse_rel(rel: &str) -> Result<Vec<CString>, ApiError> {
  let trimmed = rel.trim_start_matches('/');
  if trimmed.contains('\0') {
    return Err(ApiError::invalid("路径不对"));
  }
  trimmed
    .split('/')
    .filter(|seg| !seg.is_empty())
    .map(|seg| {
      if matches!(seg, "." | ".." | ".wharf-init") {
        return Err(ApiError::invalid(format!(
          "路径不对：{trimmed}"
        )));
      }
      CString::new(seg).map_err(|_| ApiError::invalid("路径不对"))
    })
    .collect()
}

fn walk(
  root: DirFd,
  dirs: &[CString],
  path: &str,
  write: bool,
) -> Result<DirFd, ApiError> {
  root.walk_dirs(dirs).map_err(|e| match e.raw_os_error() {
    Some(libc::ENOENT) if write => ApiError::not_found("目录不存在"),
    Some(libc::ENOENT) => ApiError::not_found(format!("没有 {path}")),
    Some(libc::ELOOP | libc::ENOTDIR) if write => {
      ApiError::invalid("不能写入符号链接目录")
    }
    Some(libc::ELOOP | libc::ENOTDIR) => {
      ApiError::invalid("不能访问符号链接或非目录路径")
    }
    _ => io_err(Path::new(path))(e),
  })
}

pub fn handle(
  op: FilesOp,
  cancel: &CancellationToken,
) -> Result<Value, ApiError> {
  handle_in(Path::new("/srv"), op, cancel)
}

pub(crate) fn handle_host(
  root: &Path,
  op: FilesOp,
) -> Result<Value, ApiError> {
  let path = match &op {
    FilesOp::HostInspect { path, .. }
    | FilesOp::HostMkdir { path }
    | FilesOp::HostRead { path, .. }
    | FilesOp::HostWrite { path, .. }
    | FilesOp::HostAbort { path, .. } => path,
    _ => return Err(ApiError::invalid("不是宿主机文件操作")),
  };
  if !path.starts_with('/')
    || path.ends_with('/')
    || path.contains('\n')
  {
    return Err(ApiError::invalid("宿主机文件需要绝对路径"));
  }
  host_file(DirFd::open_dir(root).map_err(io_err(root))?, op)
}

fn host_dirs(
  mut dir: DirFd,
  names: &[CString],
  path: &str,
) -> Result<DirFd, ApiError> {
  for name in names {
    dir = dir
      .ensure_subdir(name, 0o700)
      .map_err(io_err(Path::new(path)))?;
  }
  Ok(dir)
}

fn host_file(root: DirFd, op: FilesOp) -> Result<Value, ApiError> {
  match op {
    FilesOp::HostInspect { path, inspect } => {
      inspect_host(root, &path, inspect)
    }
    FilesOp::HostMkdir { path } => {
      host_dirs(root, &parse_rel(&path)?, &path)?;
      Ok(Value::Null)
    }
    FilesOp::HostRead {
      path,
      offset,
      len,
      expect,
    } => {
      to_value(read_root(root, &path, offset, len, expect.as_ref())?)
    }
    FilesOp::HostWrite {
      path,
      offset,
      data,
      last,
      upload,
      options,
    } => {
      let segments = parse_rel(&path)?;
      let (name, dirs) = segments
        .split_last()
        .ok_or_else(|| ApiError::invalid("路径不对"))?;
      let parent = walk(root, dirs, &path, true)?;
      write(
        &parent,
        name,
        WriteOpts {
          path: &path,
          offset,
          data: &data,
          last,
          upload: Some(&upload),
          data_mode: Some(0o600),
          host: Some(&options),
        },
      )?;
      Ok(Value::Null)
    }
    FilesOp::HostAbort { path, upload } => {
      abort_at(root, &path, &upload)?;
      Ok(Value::Null)
    }
    _ => unreachable!(),
  }
}

fn host_entry(
  parent: &DirFd,
  name: &CStr,
  path: &Path,
) -> Result<HostEntry, ApiError> {
  let name_str = name
    .to_str()
    .map_err(|_| ApiError::invalid("文件名不是 UTF-8"))?;
  let st = parent.lstat(name).map_err(|e| {
    if e.kind() == io::ErrorKind::NotFound {
      ApiError::not_found(format!("没有 {name_str}"))
    } else {
      io_err(&path.join(name_str))(e)
    }
  })?;
  let kind = match st.st_mode & libc::S_IFMT {
    libc::S_IFDIR => HostKind::Dir,
    libc::S_IFREG => HostKind::File,
    libc::S_IFLNK => HostKind::Link,
    _ => HostKind::Special,
  };
  Ok(HostEntry {
    name: name_str.to_owned(),
    kind,
    size: st.st_size.max(0) as u64,
    exec: u32::from((st.st_mode & 0o111) as u8),
    hardlink: kind == HostKind::File && st.st_nlink > 1,
    sha256: None,
    link: None,
  })
}

fn inspect_host(
  root: DirFd,
  path: &str,
  inspect: HostInspect,
) -> Result<Value, ApiError> {
  let segs = parse_rel(path)?;
  let p = Path::new(path);
  let err = io_err(p);
  if matches!(inspect, HostInspect::List) {
    let dir = walk(root, &segs, path, false)?;
    let (names, limited) =
      dir.read_names_limited(HOST_DIR_LIMIT).map_err(err)?;
    if limited {
      return Err(
        ApiError::invalid(format!(
          "{path} 超过单目录 {HOST_DIR_LIMIT} 项上限"
        ))
        .with_details(
          serde_json::json!({"host_dir_limit": HOST_DIR_LIMIT}),
        ),
      );
    }
    let entries: Vec<_> = names
      .iter()
      .filter(|name| {
        !name.to_bytes().ends_with(UPLOAD_SUFFIX.as_bytes())
      })
      .map(|name| host_entry(&dir, name, p))
      .collect();
    return to_value(entries);
  }
  let (name, dirs) = segs
    .split_last()
    .ok_or_else(|| ApiError::invalid("路径不对"))?;
  let (parent, mut entry) = match walk(root, dirs, path, false)
    .and_then(|parent| {
      let entry = host_entry(&parent, name, p.parent().unwrap())?;
      Ok((parent, entry))
    }) {
    Err(e) if e.code == ErrorCode::NotFound => {
      return Ok(Value::Null);
    }
    result => result?,
  };
  if entry.kind == HostKind::Link {
    // 只读取链接本身。把相对目标中的 .. 消掉，提示的路径才能直接用于 edit。
    let target = p
      .parent()
      .unwrap()
      .join(parent.readlink(name).map_err(err)?);
    let mut absolute = std::path::PathBuf::from("/");
    for part in target.components() {
      match part {
        std::path::Component::Normal(name) => absolute.push(name),
        std::path::Component::ParentDir => {
          absolute.pop();
        }
        _ => {}
      }
    }
    entry.link = Some(absolute.display().to_string());
  } else if entry.kind == HostKind::File
    && matches!(inspect, HostInspect::Hash)
  {
    let mut file = open_host_file(&parent, name, p, 100 << 20)?;
    let before = file_version(&file.metadata().map_err(&err)?);
    let mut digest = Sha256::new();
    let size =
      io::copy(&mut (&mut file).take((100 << 20) + 1), &mut digest)
        .map_err(&err)?;
    if size != entry.size
      || size > 100 << 20
      || before != file_version(&file.metadata().map_err(err)?)
    {
      return Err(ApiError::new(
        ErrorCode::Conflict,
        "计算 SHA-256 期间文件已变化",
      ));
    }
    entry.sha256 = Some(hex::encode(digest.finalize()));
  }
  to_value(entry)
}

fn open_host_file(
  parent: &DirFd,
  name: &CStr,
  path: &Path,
  max: u64,
) -> Result<File, ApiError> {
  let err = io_err(path);
  let f = File::from(
    parent
      .open_file(name, libc::O_RDONLY | NOFOLLOW, 0)
      .map_err(&err)?,
  );
  let meta = f.metadata().map_err(err)?;
  if !meta.is_file() || meta.nlink() != 1 || meta.len() > max {
    return Err(ApiError::invalid(
      "文件不是单链接普通文件或超过大小上限",
    ));
  }
  Ok(f)
}

fn edit_conflict() -> ApiError {
  ApiError::new(ErrorCode::Conflict, "远端文件已变化，拒绝写回")
}

// 在同一父目录 fd 下读原件，校验和备份使用同一份字节。
fn backup_edit(
  parent: &DirFd,
  name: &CStr,
  path: &Path,
  expected: &str,
) -> Result<(), ApiError> {
  let err = io_err(path);
  let mut data = Vec::new();
  open_host_file(parent, name, path, 1 << 20)?
    .take((1 << 20) + 1)
    .read_to_end(&mut data)
    .map_err(&err)?;
  if data.len() > 1 << 20
    || hex::encode(Sha256::digest(&data)) != expected
  {
    return Err(edit_conflict());
  }
  let backup = CString::new(format!(
    "{}.wharf-bak-{}",
    name.to_string_lossy(),
    chrono::Utc::now().format("%Y%m%dT%H%M%S%.9fZ")
  ))
  .map_err(|_| ApiError::invalid("备份路径不对"))?;
  let mut file = File::from(
    parent
      .open_file(
        &backup,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | NOFOLLOW,
        0o600,
      )
      .map_err(&err)?,
  );
  if let Err(e) = file.write_all(&data).and_then(|_| file.sync_all())
  {
    let _ = parent.unlink(&backup);
    return Err(err(e));
  }
  Ok(())
}

fn handle_in(
  base: &Path,
  op: FilesOp,
  cancel: &CancellationToken,
) -> Result<Value, ApiError> {
  let (service, path) = match &op {
    FilesOp::DataMkdir { service, path } => {
      return crate::data_sync::mkdir(base, service, path)
        .map(|()| Value::Null);
    }
    FilesOp::Remove { service, path } => {
      return crate::data_sync::remove(base, service, path, None)
        .map(|()| Value::Null);
    }
    FilesOp::AbortWrite {
      service,
      path,
      upload,
    } => {
      return abort_write(base, service, path, upload)
        .map(|()| Value::Null);
    }
    FilesOp::List { service, path }
    | FilesOp::Read { service, path, .. }
    | FilesOp::Write { service, path, .. }
    | FilesOp::DataWrite { service, path, .. } => (service, path),
    _ => return extended::handle(base, op, cancel),
  };
  if let FilesOp::DataWrite {
    offset: 0, upload, ..
  } = &op
  {
    wharf_api_types::data_sync::path_parts(path)?;
    validate_upload_id(upload)?;
    let parent =
      path.rsplit_once('/').map_or("", |(parent, _)| parent);
    crate::data_sync::mkdir(base, service, parent)?;
  }
  let root = DirFd::open_service_root(base, service)?;
  let segs = parse_rel(path)?;
  if matches!(op, FilesOp::List { .. }) {
    let mut files = walk(root, &segs, path, false)?
      .read_entries(Path::new(path))?;
    files.retain(|entry| entry.name != ".wharf-init");
    return to_value(files);
  }
  let (name, dirs) = segs
    .split_last()
    .ok_or_else(|| ApiError::invalid("路径不对"))?;
  let parent = walk(
    root,
    dirs,
    path,
    matches!(op, FilesOp::Write { .. } | FilesOp::DataWrite { .. }),
  )?;
  match op {
    FilesOp::Read {
      path,
      offset,
      len,
      expect,
      ..
    } => to_value(read(
      &parent,
      name,
      &path,
      offset,
      len,
      expect.as_ref(),
      false,
    )?),
    FilesOp::Write {
      path,
      offset,
      data,
      last,
      upload,
      ..
    } => {
      write(
        &parent,
        name,
        WriteOpts {
          path: &path,
          offset,
          data: &data,
          last,
          upload: upload.as_deref(),
          data_mode: None,
          host: None,
        },
      )?;
      Ok(Value::Null)
    }
    FilesOp::DataWrite {
      path,
      upload,
      offset,
      data,
      last,
      mode,
      ..
    } => {
      wharf_api_types::data_sync::path_parts(&path)?;
      write(
        &parent,
        name,
        WriteOpts {
          path: &path,
          offset,
          data: &data,
          last,
          upload: Some(&upload),
          data_mode: Some(mode),
          host: None,
        },
      )?;
      Ok(Value::Null)
    }
    _ => unreachable!(),
  }
}

fn to_value<T: serde::Serialize>(v: T) -> Result<Value, ApiError> {
  serde_json::to_value(v)
    .map_err(|e| ApiError::internal(e.to_string()))
}

pub(crate) fn read_root(
  root: DirFd,
  path: &str,
  offset: u64,
  len: u32,
  expect: Option<&FileVersion>,
) -> Result<FileChunk, ApiError> {
  let segments = parse_rel(path)?;
  let (name, dirs) = segments
    .split_last()
    .ok_or_else(|| ApiError::invalid("路径不对"))?;
  let parent = walk(root, dirs, path, false)?;
  read(&parent, name, path, offset, len, expect, true)
}

fn file_version(meta: &std::fs::Metadata) -> FileVersion {
  FileVersion {
    dev: meta.dev(),
    ino: meta.ino(),
    size: meta.len(),
    mtime_secs: meta.mtime(),
    mtime_nanos: meta.mtime_nsec() as u32,
  }
}

fn read(
  parent: &DirFd,
  name: &CStr,
  path: &str,
  offset: u64,
  len: u32,
  expect: Option<&FileVersion>,
  private: bool,
) -> Result<FileChunk, ApiError> {
  let err = io_err(Path::new(path));
  let fd = parent
    .open_file(name, libc::O_RDONLY | libc::O_NONBLOCK | NOFOLLOW, 0)
    .map_err(|e| match e.raw_os_error() {
      Some(libc::ENOENT) => {
        ApiError::not_found(format!("没有 {path}"))
      }
      Some(libc::ELOOP) => ApiError::invalid("不能读取符号链接"),
      _ => err(e),
    })?;
  let mut f = File::from(fd);
  let meta = f.metadata().map_err(&err)?;
  if !meta.is_file() || private && meta.nlink() != 1 {
    return Err(ApiError::invalid("只能读文件"));
  }
  let changed = || {
    ApiError::new(
      ErrorCode::Conflict,
      format!("下载期间文件 {path} 已变化，请重新下载"),
    )
    .with_hint("文件正在被写入或替换，稍后重试")
  };
  let before = file_version(&meta);
  if expect.is_some_and(|version| version != &before) {
    return Err(changed());
  }
  f.seek(SeekFrom::Start(offset)).map_err(&err)?;
  let mut buf = Vec::new();
  (&mut f)
    .take(u64::from(len.min(FILE_CHUNK)))
    .read_to_end(&mut buf)
    .map_err(&err)?;
  let after = file_version(&f.metadata().map_err(err)?);
  if after != before {
    return Err(changed());
  }
  Ok(FileChunk {
    mode: Some(meta.mode() & 0o777),
    data: STANDARD.encode(&buf),
    size: after.size,
    version: Some(after),
  })
}

fn regular_target(
  parent: &DirFd,
  name: &CStr,
  path: &Path,
) -> Result<Option<libc::stat>, ApiError> {
  match parent.lstat(name) {
    Ok(st) if st.st_mode & libc::S_IFMT == libc::S_IFREG => {
      Ok(Some(st))
    }
    Ok(_) => Err(ApiError::invalid("只能覆盖普通文件")),
    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(io_err(path)(e)),
  }
}

fn validate_upload_id(id: &str) -> Result<(), ApiError> {
  if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
    return Err(ApiError::invalid("上传标识不合法"));
  }
  Ok(())
}

pub(crate) fn upload_name(
  name: &CStr,
  upload: Option<&str>,
) -> Result<CString, ApiError> {
  if let Some(id) = upload {
    validate_upload_id(id)?;
    return CString::new(format!(".wharf-data-{id}.wharf-upload"))
      .map_err(|_| ApiError::invalid("上传标识无效"));
  }
  CString::new([name.to_bytes(), UPLOAD_SUFFIX.as_bytes()].concat())
    .map_err(|_| ApiError::invalid("路径不对"))
}

fn abort_write(
  base: &Path,
  service: &str,
  path: &str,
  upload: &str,
) -> Result<(), ApiError> {
  let root = match DirFd::open_service_root(base, service) {
    Ok(root) => root,
    Err(e) if e.code == ErrorCode::NotFound => return Ok(()),
    Err(e) => return Err(e),
  };
  abort_at(root, path, upload)
}

fn abort_at(
  root: DirFd,
  path: &str,
  upload: &str,
) -> Result<(), ApiError> {
  validate_upload_id(upload)?;
  let segs = parse_rel(path)?;
  let (name, dirs) = segs
    .split_last()
    .ok_or_else(|| ApiError::invalid("路径不对"))?;
  let parent = match walk(root, dirs, path, false) {
    Ok(parent) => parent,
    Err(e) if e.code == ErrorCode::NotFound => return Ok(()),
    Err(e) => return Err(e),
  };
  let tmp = upload_name(name, Some(upload))?;
  match parent.unlink(&tmp) {
    Err(e) if e.kind() != io::ErrorKind::NotFound => {
      Err(io_err(Path::new(path))(e))
    }
    _ => Ok(()),
  }
}

struct WriteOpts<'a> {
  path: &'a str,
  offset: u64,
  data: &'a str,
  last: bool,
  upload: Option<&'a str>,
  data_mode: Option<u32>,
  host: Option<&'a HostWriteOptions>,
}

/// 先写临时文件，最后一块写完再原子改名。
fn write(
  parent: &DirFd,
  name: &CStr,
  opts: WriteOpts<'_>,
) -> Result<(), ApiError> {
  if name.to_bytes().ends_with(UPLOAD_SUFFIX.as_bytes()) {
    return Err(ApiError::invalid("路径不对"));
  }
  let path = Path::new(opts.path);
  let err = io_err(path);
  regular_target(parent, name, path)?;
  let bytes = STANDARD
    .decode(opts.data)
    .map_err(|e| ApiError::invalid(format!("数据不对：{e}")))?;
  let edit = opts.host.and_then(|o| o.edit_sha256.as_deref());
  if edit.is_some()
    && (!opts.last
      || opts.offset != 0
      || bytes.len() > 1 << 20
      || bytes.contains(&0)
      || std::str::from_utf8(&bytes).is_err())
  {
    return Err(ApiError::invalid(
      "只能编辑 1 MiB 以内的 UTF-8 文本",
    ));
  }
  let tmp = upload_name(name, opts.upload)?;
  if opts.offset == 0
    && let Err(e) = parent.unlink(&tmp)
    && e.kind() != io::ErrorKind::NotFound
  {
    return Err(err(e));
  }
  let flags = libc::O_WRONLY
    | NOFOLLOW
    | if opts.offset == 0 {
      libc::O_CREAT | libc::O_EXCL
    } else {
      0
    };
  let fd = parent.open_file(&tmp, flags, 0o600).map_err(&err)?;
  let mut f = File::from(fd);
  let meta = stat(f.as_raw_fd()).map_err(&err)?;
  if meta.st_mode & libc::S_IFMT != libc::S_IFREG
    || meta.st_nlink != 1
    || (opts.upload.is_some() && meta.st_size as u64 != opts.offset)
  {
    return Err(ApiError::invalid("临时文件被替换了，请重新上传"));
  }
  f.seek(SeekFrom::Start(opts.offset)).map_err(&err)?;
  f.write_all(&bytes).map_err(&err)?;
  if !opts.last {
    return Ok(());
  }
  f.sync_all().map_err(&err)?;
  let previous =
    regular_target(parent, name, path).inspect_err(|_| {
      let _ = parent.unlink(&tmp);
    })?;
  let owner = match &previous {
    Some(st) => (st.st_uid, st.st_gid),
    None => {
      let st = parent.stat_self().map_err(&err)?;
      (st.st_uid, st.st_gid)
    }
  };
  if let Some(expected) = edit {
    previous.ok_or_else(edit_conflict)?;
    backup_edit(parent, name, path, expected)?;
  }
  // chown 可能清除 set-ID 位，先改属主再恢复原文件权限。
  std::os::unix::fs::fchown(&f, Some(owner.0), Some(owner.1))
    .map_err(&err)?;
  let mut permissions = previous
    .map(|st| {
      st.st_mode
        & if opts.data_mode.is_some() && edit.is_none() {
          0o777
        } else {
          0o7777
        }
    })
    .or_else(|| {
      opts.data_mode.map(|mode| {
        #[allow(clippy::unnecessary_cast)]
        let mode = (mode & 0o777) as libc::mode_t;
        mode
      })
    });
  if edit.is_none()
    && let Some(exec) = opts.host.and_then(|o| o.exec)
  {
    let mode = permissions.unwrap_or(0o600) & 0o666;
    permissions = Some(
      mode | ((mode >> 2) & libc::mode_t::from((exec & 0o111) as u8)),
    );
  }
  if let Some(mode) = permissions {
    check(unsafe { libc::fchmod(f.as_raw_fd(), mode) })
      .map_err(&err)?;
  }
  let entry = parent.lstat(&tmp).map_err(&err)?;
  if entry.st_ino != meta.st_ino
    || entry.st_dev != meta.st_dev
    || entry.st_nlink != 1
  {
    return Err(ApiError::invalid("临时文件被替换了，请重新上传"));
  }
  drop(f);
  if edit.is_some()
    && let Some(original) = previous
  {
    let now = parent.lstat(name).map_err(|_| edit_conflict())?;
    if (
      original.st_dev,
      original.st_ino,
      original.st_ctime,
      original.st_ctime_nsec,
    ) != (now.st_dev, now.st_ino, now.st_ctime, now.st_ctime_nsec)
    {
      return Err(edit_conflict());
    }
  }
  parent.rename(&tmp, name).map_err(err)
}

/// 启动时清理异常退出残留的 `*.wharf-upload` 临时文件（不跟随符号链接）。
pub fn cleanup_stale_uploads(base: &Path, max_age: Duration) {
  const MAX_DEPTH: usize = 8;
  const MAX_ENTRIES: usize = 50_000;
  let mut visited = 0usize;
  let mut stack = vec![(base.to_path_buf(), 0usize)];
  while let Some((dir, depth)) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&dir) else {
      continue;
    };
    for entry in entries.flatten() {
      visited += 1;
      if visited > MAX_ENTRIES {
        return;
      }
      let path = entry.path();
      let Ok(meta) = std::fs::symlink_metadata(&path) else {
        continue;
      };
      let ft = meta.file_type();
      if ft.is_symlink() {
        continue;
      }
      if ft.is_dir() {
        if depth < MAX_DEPTH {
          stack.push((path, depth + 1));
        }
        continue;
      }
      if ft.is_file()
        && entry
          .file_name()
          .to_str()
          .is_some_and(|n| n.ends_with(UPLOAD_SUFFIX))
        && meta
          .modified()
          .ok()
          .and_then(|t| t.elapsed().ok())
          .is_some_and(|age| age >= max_age)
      {
        let _ = std::fs::remove_file(&path);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn handle_in(base: &Path, op: FilesOp) -> Result<Value, ApiError> {
    super::handle_in(base, op, &CancellationToken::new())
  }

  use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
  };

  #[test]
  fn host_file_transfer_replaces_only_after_last_chunk_and_rejects_symlinks()
   {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("file");
    fs::write(&target, b"old").unwrap();
    let write =
      |path: &str, offset, data: &[u8], last| FilesOp::HostWrite {
        options: HostWriteOptions {
          exec: Some(0o111),
          edit_sha256: None,
        },
        path: path.into(),
        offset,
        data: STANDARD.encode(data),
        last,
        upload: "1234567890abcdef1234567890abcdef".into(),
      };
    assert!(
      handle_host(tmp.path(), write("/missing/file", 0, b"n", true))
        .is_err()
    );
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644))
      .unwrap();
    let alias = tmp.path().join("alias");
    fs::hard_link(&target, &alias).unwrap();
    let before = handle_host(
      tmp.path(),
      FilesOp::HostInspect {
        path: "/file".into(),
        inspect: HostInspect::Stat,
      },
    )
    .unwrap();
    assert_eq!(before["hardlink"], true);
    handle_host(tmp.path(), write("/file", 0, b"n", false)).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"old");
    handle_host(tmp.path(), write("/file", 1, b"ew", true)).unwrap();
    assert_eq!(fs::read(alias).unwrap(), b"old");
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o755);
    let value = handle_host(
      tmp.path(),
      FilesOp::HostRead {
        path: "/file".into(),
        offset: 0,
        len: 8,
        expect: None,
      },
    )
    .unwrap();
    let chunk: FileChunk = serde_json::from_value(value).unwrap();
    assert_eq!(STANDARD.decode(chunk.data).unwrap(), b"new");
    let hashed = handle_host(
      tmp.path(),
      FilesOp::HostInspect {
        path: "/file".into(),
        inspect: HostInspect::Hash,
      },
    )
    .unwrap();
    assert_eq!(hashed["sha256"], hex::encode(Sha256::digest(b"new")));
    symlink(&target, tmp.path().join("link")).unwrap();
    assert!(
      handle_host(tmp.path(), write("/link", 0, b"bad", true))
        .is_err()
    );
  }

  #[test]
  fn host_edit_keeps_owner_mode_and_backup_and_rejects_stale_content()
  {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    fs::write(&path, "old").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o751))
      .unwrap();
    let old = fs::metadata(&path).unwrap();
    let edit = |text: &str| {
      handle_host(
        tmp.path(),
        FilesOp::HostWrite {
          path: "/a.txt".into(),
          offset: 0,
          data: STANDARD.encode(text),
          last: true,
          upload: "a".repeat(32),
          options: HostWriteOptions {
            edit_sha256: Some(hex::encode(Sha256::digest(b"old"))),
            exec: None,
          },
        },
      )
    };
    edit("new").unwrap();
    let new = fs::metadata(&path).unwrap();
    assert_eq!(
      (new.uid(), new.gid(), new.mode()),
      (old.uid(), old.gid(), old.mode())
    );
    let backup = fs::read_dir(tmp.path())
      .unwrap()
      .flatten()
      .find(|e| {
        e.file_name()
          .to_string_lossy()
          .starts_with("a.txt.wharf-bak-")
      })
      .unwrap();
    assert_eq!(fs::read(backup.path()).unwrap(), b"old");
    assert_eq!(edit("stale").unwrap_err().code, ErrorCode::Conflict);
    assert_eq!(fs::read(path).unwrap(), b"new");
  }

  #[test]
  fn read_rejects_file_replaced_between_chunks() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("app");
    fs::create_dir(&app).unwrap();
    let read = |offset, expect| {
      handle_in(
        tmp.path(),
        FilesOp::Read {
          service: "app".into(),
          path: "idx.bin".into(),
          offset,
          len: 4,
          expect,
        },
      )
    };
    fs::write(app.join("idx.bin"), b"old file").unwrap();
    let first: FileChunk =
      serde_json::from_value(read(0, None).unwrap()).unwrap();
    fs::write(app.join("new"), b"new file").unwrap();
    fs::rename(app.join("new"), app.join("idx.bin")).unwrap();
    assert_eq!(
      read(4, first.version).unwrap_err().code,
      ErrorCode::Conflict
    );
  }

  #[test]
  fn data_write_creates_missing_service_and_subpath() {
    let tmp = tempfile::tempdir().unwrap();
    let push = |path: &str| {
      handle_in(
        tmp.path(),
        FilesOp::DataWrite {
          service: "app".into(),
          path: path.into(),
          upload: "f".repeat(32),
          offset: 0,
          data: STANDARD.encode("hello"),
          last: true,
          mode: 0o644,
        },
      )
    };
    push("newsub/a.txt").unwrap();
    assert_eq!(
      fs::read_to_string(tmp.path().join("app/newsub/a.txt"))
        .unwrap(),
      "hello"
    );
    symlink(tmp.path(), tmp.path().join("app/link")).unwrap();
    assert!(push("link/escape.txt").is_err());
    assert!(!tmp.path().join("escape.txt").exists());
  }

  #[test]
  fn openat_blocks_symlink_escape_for_list_read_write() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("srv");
    let app = base.join("app");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(app.join("sub")).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), "outside").unwrap();
    fs::rename(app.join("sub"), app.join("safe")).unwrap();
    symlink(&outside, app.join("sub")).unwrap();
    symlink(outside.join("secret"), app.join("link")).unwrap();

    let list = |path: &str| {
      handle_in(
        &base,
        FilesOp::List {
          service: "app".into(),
          path: path.into(),
        },
      )
    };
    let read = |path: &str| {
      handle_in(
        &base,
        FilesOp::Read {
          expect: None,
          service: "app".into(),
          path: path.into(),
          offset: 0,
          len: FILE_CHUNK,
        },
      )
    };
    let write = |path: &str, offset, data: &[u8], last| {
      handle_in(
        &base,
        FilesOp::Write {
          service: "app".into(),
          path: path.into(),
          offset,
          data: STANDARD.encode(data),
          last,
          upload: None,
        },
      )
    };
    assert!(list("sub").is_err());
    for path in ["sub/secret", "link", "safe/../link"] {
      assert!(read(path).is_err());
      assert!(write(path, 0, b"escape", true).is_err());
    }
    assert!(write("sub/new", 0, b"escape", true).is_err());
    assert_eq!(
      fs::read_to_string(outside.join("secret")).unwrap(),
      "outside"
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);

    write("/safe/file", 0, b"first", false).unwrap();
    assert_eq!(list("safe").unwrap(), serde_json::json!([]));
    write("safe/file", 5, b"second", true).unwrap();
    let path = app.join("safe/file");
    assert_eq!(
      read("safe/file").unwrap()["data"],
      STANDARD.encode(b"firstsecond")
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
      .unwrap();
    write("safe/file", 0, b"replacement", true).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "replacement");
    assert_eq!(
      fs::metadata(path).unwrap().permissions().mode() & 0o777,
      0o640
    );
    let root = list("/").unwrap();
    let entries = root.as_array().unwrap();
    assert_eq!(entries[0]["name"], "safe");
    assert!(
      entries
        .iter()
        .any(|e| e["name"] == "link" && e["link"] == true)
    );
    assert!(list("..").is_err());
  }

  #[test]
  fn write_with_upload_id_aborts_and_stale_cleanup_skips_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().join("srv");
    let outside = temp.path().join("outside");
    let app = base.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.wharf-upload"), "do-not-delete")
      .unwrap();
    symlink(&outside, app.join("link")).unwrap();

    let id = "0123456789abcdef0123456789abcdef";
    // 验证带前导斜杠的路径也能正常中止清理。
    handle_in(
      &base,
      FilesOp::Write {
        service: "app".into(),
        path: "/data.bin".into(),
        offset: 0,
        data: STANDARD.encode(b"part1"),
        last: false,
        upload: Some(id.into()),
      },
    )
    .unwrap();
    let staged = app.join(format!(".wharf-data-{id}.wharf-upload"));
    assert!(staged.is_file());
    handle_in(
      &base,
      FilesOp::AbortWrite {
        service: "app".into(),
        path: "/data.bin".into(),
        upload: id.into(),
      },
    )
    .unwrap();
    assert!(!staged.exists());

    // 启动清理应清除遗留临时文件，不碰正常文件与软链目标。
    let leftover = app.join("old.bin.wharf-upload");
    let normal = app.join("keep.txt");
    fs::write(&leftover, "stale").unwrap();
    fs::write(&normal, "ok").unwrap();
    cleanup_stale_uploads(&base, Duration::ZERO);
    assert!(!leftover.exists());
    assert!(normal.is_file());
    assert!(outside.join("keep.wharf-upload").is_file());
  }
}
