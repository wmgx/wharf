//! 脚本任务 `/data` 持久目录的文件操作，严格限制在 `/srv/wharf-task-<name>/data` 内。

use wharf_api_types::agent::{
  FileEntry, FileMkdirResult, FileMvResult, FileRmResult,
  TASK_DATA_PREFIX, TaskFilesOp,
};

use super::*;

pub fn handle_task(
  task: &str,
  op: TaskFilesOp,
  cancel: &CancellationToken,
) -> Result<Value, ApiError> {
  handle_task_in(Path::new("/srv"), task, op, cancel)
}

pub(crate) fn open_task_data_root(
  base: &Path,
  task: &str,
  create_for_write: bool,
) -> Result<Option<DirFd>, ApiError> {
  wharf_api_types::validate_name("任务", task)?;
  let base_fd = match DirFd::open_dir(base) {
    Ok(fd) => fd,
    Err(e)
      if e.kind() == io::ErrorKind::NotFound && !create_for_write =>
    {
      return Ok(None);
    }
    Err(e) => return Err(io_err(base)(e)),
  };
  let task_dir_name =
    CString::new(format!("{TASK_DATA_PREFIX}{task}"))
      .map_err(|_| ApiError::invalid("路径不对"))?;
  let data_name = CString::new("data").expect("固定名称不含空字节");
  let map_err = |e: io::Error| match e.raw_os_error() {
    Some(libc::ELOOP | libc::ENOTDIR) => {
      ApiError::invalid("不能访问任务数据目录以外的文件")
    }
    _ => io_err(base)(e),
  };
  if create_for_write {
    let task_fd = base_fd
      .ensure_subdir(&task_dir_name, 0o755)
      .map_err(map_err)?;
    let data_fd =
      task_fd.ensure_subdir(&data_name, 0o755).map_err(map_err)?;
    return Ok(Some(data_fd));
  }
  let task_fd = match base_fd.open_subdir(&task_dir_name) {
    Ok(fd) => fd,
    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(map_err(e)),
  };
  match task_fd.open_subdir(&data_name) {
    Ok(fd) => Ok(Some(fd)),
    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
    Err(e) => Err(map_err(e)),
  }
}

fn require_task_data_root(
  base: &Path,
  task: &str,
) -> Result<DirFd, ApiError> {
  open_task_data_root(base, task, false)?.ok_or_else(|| {
    ApiError::not_found(format!(
      "这台机器上还没有任务 {task} 的 /data 目录"
    ))
  })
}

pub(crate) fn handle_task_in(
  base: &Path,
  task: &str,
  op: TaskFilesOp,
  cancel: &CancellationToken,
) -> Result<Value, ApiError> {
  extended::check_cancel(cancel)?;
  match op {
    TaskFilesOp::List { path } => {
      let segs = parse_rel(&path)?;
      let Some(root) = open_task_data_root(base, task, false)? else {
        if segs.is_empty() {
          return to_value(Vec::<FileEntry>::new());
        }
        return Err(ApiError::not_found(format!("没有 {path}")));
      };
      let mut files = walk(root, &segs, &path, false)?
        .read_entries(Path::new(&path))?;
      files.retain(|entry| entry.name != ".wharf-init");
      to_value(files)
    }
    TaskFilesOp::Read {
      path,
      offset,
      len,
      expect,
    } => {
      let segs = parse_rel(&path)?;
      let (name, dirs) = segs
        .split_last()
        .ok_or_else(|| ApiError::invalid("路径不对"))?;
      let root = require_task_data_root(base, task)?;
      let parent = walk(root, dirs, &path, false)?;
      to_value(read(
        &parent,
        name,
        &path,
        offset,
        len,
        expect.as_ref(),
        false,
      )?)
    }
    TaskFilesOp::Write {
      path,
      offset,
      data,
      last,
      upload,
    } => {
      validate_upload_id(&upload)?;
      let segs = parse_rel(&path)?;
      let (name, dirs) = segs
        .split_last()
        .ok_or_else(|| ApiError::invalid("路径不对"))?;
      if name.to_bytes().ends_with(UPLOAD_SUFFIX.as_bytes()) {
        return Err(ApiError::invalid("路径不对"));
      }
      let root = if offset == 0 {
        open_task_data_root(base, task, true)?.ok_or_else(|| {
          ApiError::not_found(format!(
            "这台机器上还没有任务 {task} 的 /data 目录"
          ))
        })?
      } else {
        require_task_data_root(base, task)?
      };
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
          data_mode: None,
          host: None,
        },
      )?;
      Ok(Value::Null)
    }
    TaskFilesOp::AbortWrite { path, upload } => {
      validate_upload_id(&upload)?;
      let _ = parse_rel(&path)?;
      let Some(root) = open_task_data_root(base, task, false)? else {
        return Ok(Value::Null);
      };
      abort_at(root, &path, &upload)?;
      Ok(Value::Null)
    }
    TaskFilesOp::Tail {
      path,
      lines,
      max_bytes,
    } => {
      let parts = extended::relative(&path)?;
      let _ = extended::nonempty(&parts)?;
      let root = require_task_data_root(base, task)?;
      let (parent, name) = extended::resolve(root, &path, false)?;
      to_value(extended::tail(
        &parent, &name, &path, lines, max_bytes, cancel,
      )?)
    }
    TaskFilesOp::Grep {
      path,
      pattern,
      regex,
      limit,
    } => {
      let _ = extended::relative(&path)?;
      let root = require_task_data_root(base, task)?;
      to_value(extended::grep(
        root, &path, &pattern, regex, limit, cancel,
      )?)
    }
    TaskFilesOp::Rm { path, recursive } => {
      let parts = extended::relative(&path)?;
      let _ = extended::nonempty(&parts)?;
      let root = require_task_data_root(base, task)?;
      let (parent, name) = extended::resolve(root, &path, true)?;
      let removed =
        extended::rm(&parent, &name, &path, recursive, cancel)?;
      to_value(FileRmResult { path, removed })
    }
    TaskFilesOp::Mv { from, to, force } => {
      let from_parts = extended::relative(&from)?;
      let _ = extended::nonempty(&from_parts)?;
      let to_parts = extended::relative(&to)?;
      let _ = extended::nonempty(&to_parts)?;
      let root = require_task_data_root(base, task)?;
      extended::mv(root, &from, &to, force, cancel)?;
      to_value(FileMvResult { from, to })
    }
    TaskFilesOp::Mkdir { path, parents } => {
      let parts = extended::relative(&path)?;
      let _ = extended::nonempty(&parts)?;
      let root =
        open_task_data_root(base, task, true)?.ok_or_else(|| {
          ApiError::not_found(format!(
            "这台机器上还没有任务 {task} 的 /data 目录"
          ))
        })?;
      let created = extended::mkdir(root, &path, parents, cancel)?;
      to_value(FileMkdirResult { path, created })
    }
  }
}

#[cfg(test)]
mod tests {
  use std::{fs, os::unix::fs::symlink};

  use super::*;

  fn call(
    base: &Path,
    task: &str,
    op: TaskFilesOp,
  ) -> Result<Value, ApiError> {
    handle_task_in(base, task, op, &CancellationToken::new())
  }

  #[test]
  fn task_files_lazy_list_upload_download_and_rm() {
    let dir = tempfile::tempdir().unwrap();
    let task = "nightly-sync-012345678901234567890123456789";

    // 未运行过的任务列表返回空，且不会自动建目录。
    let empty: Vec<FileEntry> = serde_json::from_value(
      call(dir.path(), task, TaskFilesOp::List { path: "".into() })
        .unwrap(),
    )
    .unwrap();
    assert!(empty.is_empty());
    assert!(
      !dir
        .path()
        .join(format!("{TASK_DATA_PREFIX}{task}"))
        .exists()
    );

    // 上传时自动创建 /srv/wharf-task-<name>/data 并落盘。
    let upload = "0123456789abcdef0123456789abcdef".to_string();
    call(
      dir.path(),
      task,
      TaskFilesOp::Write {
        path: "seed.txt".into(),
        offset: 0,
        data: STANDARD.encode("hello task data"),
        last: true,
        upload,
      },
    )
    .unwrap();
    let disk_path = dir
      .path()
      .join(format!("{TASK_DATA_PREFIX}{task}"))
      .join("data")
      .join("seed.txt");
    assert_eq!(
      fs::read_to_string(&disk_path).unwrap(),
      "hello task data"
    );

    // 列表、读取、删除完整闭环。
    let listed: Vec<FileEntry> = serde_json::from_value(
      call(dir.path(), task, TaskFilesOp::List { path: "".into() })
        .unwrap(),
    )
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "seed.txt");

    let chunk: FileChunk = serde_json::from_value(
      call(
        dir.path(),
        task,
        TaskFilesOp::Read {
          path: "seed.txt".into(),
          offset: 0,
          len: FILE_CHUNK,
          expect: None,
        },
      )
      .unwrap(),
    )
    .unwrap();
    assert_eq!(
      STANDARD.decode(&chunk.data).unwrap(),
      b"hello task data"
    );

    let removed: FileRmResult = serde_json::from_value(
      call(
        dir.path(),
        task,
        TaskFilesOp::Rm {
          path: "seed.txt".into(),
          recursive: false,
        },
      )
      .unwrap(),
    )
    .unwrap();
    assert_eq!(removed.removed, 1);
    assert!(!disk_path.exists());
  }

  #[test]
  fn task_files_block_traversal_and_symlinks_into_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let task_root = dir.path().join(format!("{TASK_DATA_PREFIX}job"));
    let data = task_root.join("data");
    let deps = task_root.join("deps");
    let artifacts = task_root.join("artifacts");
    fs::create_dir_all(&data).unwrap();
    fs::create_dir_all(&deps).unwrap();
    fs::create_dir_all(&artifacts).unwrap();
    fs::write(deps.join("pkg.py"), "secret").unwrap();
    fs::write(artifacts.join("out.txt"), "artifact").unwrap();
    symlink("../deps/pkg.py", data.join("link-deps")).unwrap();
    symlink("../artifacts", data.join("link-art")).unwrap();

    for bad in [
      "../deps/pkg.py",
      "../artifacts/out.txt",
      "link-deps",
      "link-art/out.txt",
    ] {
      let err = call(
        dir.path(),
        "job",
        TaskFilesOp::Read {
          path: bad.into(),
          offset: 0,
          len: FILE_CHUNK,
          expect: None,
        },
      )
      .unwrap_err();
      assert_eq!(err.code, ErrorCode::InvalidInput, "path={bad}");
    }

    // 即使 data 本身被替换成指向 deps 的符号链接，也必须拒绝。
    let evil_root =
      dir.path().join(format!("{TASK_DATA_PREFIX}evil"));
    fs::create_dir_all(evil_root.join("deps")).unwrap();
    symlink("deps", evil_root.join("data")).unwrap();
    let err =
      call(dir.path(), "evil", TaskFilesOp::List { path: "".into() })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
  }
}
