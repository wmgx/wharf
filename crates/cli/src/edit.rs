//! 在本机编辑一份副本，服务器在提交最后一块时校验原件并备份。
use std::{
  fs::{self, OpenOptions},
  io::{IsTerminal, Seek, Write},
  os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
  path::Path,
  time::Duration,
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{io::AsyncBufReadExt, process::Command};
use wharf_api_types::{
  ApiError,
  agent::{HostEntry, HostKind},
  secret_detect,
};

use crate::{
  client::{CliError, CliResult, Client},
  cp,
  progress::Progress,
};

const LIMIT: usize = 1 << 20;

fn check_text(data: &[u8]) -> Result<(), ApiError> {
  if data.len() > LIMIT
    || std::str::from_utf8(data).is_err()
    || data.iter().any(|b| {
      b.is_ascii_control() && !matches!(b, b'\t' | b'\r' | b'\n')
    })
  {
    return Err(ApiError::invalid(
      "只能编辑 1 MiB 以内的 UTF-8 文本",
    ));
  }
  Ok(())
}

// 只切分参数，支持引号和转义。编辑器和文件名都不经 shell 执行。
pub(crate) fn editor_args(
  input: &str,
) -> Result<Vec<String>, ApiError> {
  let mut args = Vec::new();
  let mut arg = String::new();
  let mut quote = None;
  let mut started = false;
  let mut chars = input.chars();
  while let Some(ch) = chars.next() {
    match ch {
      '\\' if quote != Some('\'') => {
        arg.push(chars.next().ok_or_else(|| {
          ApiError::invalid("编辑器命令末尾缺少转义字符")
        })?)
      }
      ch if quote == Some(ch) => quote = None,
      '\'' | '"' if quote.is_none() => {
        quote = Some(ch);
        started = true;
      }
      ch if ch.is_whitespace() && quote.is_none() => {
        if started || !arg.is_empty() {
          args.push(std::mem::take(&mut arg));
          started = false;
        }
      }
      _ => arg.push(ch),
    }
  }
  if started || !arg.is_empty() {
    args.push(arg);
  }
  if quote.is_some() || args.first().is_none_or(String::is_empty) {
    return Err(ApiError::invalid("编辑器命令为空或引号未闭合"));
  }
  Ok(args)
}

struct Terminal(libc::termios, libc::c_int);

impl Terminal {
  fn save() -> std::io::Result<Self> {
    let mut mode = std::mem::MaybeUninit::uninit();
    let flags =
      unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFL) };
    if flags == -1
      || unsafe {
        libc::tcgetattr(libc::STDIN_FILENO, mode.as_mut_ptr())
      } == -1
    {
      return Err(std::io::Error::last_os_error());
    }
    Ok(Self(unsafe { mode.assume_init() }, flags))
  }
}

impl Drop for Terminal {
  fn drop(&mut self) {
    unsafe {
      libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
      libc::fcntl(libc::STDIN_FILENO, libc::F_SETFL, self.1);
    }
  }
}

async fn editor(path: &Path) -> CliResult<()> {
  let input = ["VISUAL", "EDITOR"]
    .into_iter()
    .filter_map(|key| std::env::var(key).ok())
    .find(|s| !s.trim().is_empty())
    .unwrap_or_else(|| "vi".into());
  let args = editor_args(&input)?;
  let _restore = Terminal::save().map_err(anyhow::Error::from)?;
  let mut child = Command::new(&args[0])
    .args(&args[1..])
    .arg(path)
    .env_remove("WHARF_TOKEN")
    .kill_on_drop(true)
    .spawn()
    .map_err(|e| ApiError::invalid(format!("无法启动编辑器：{e}")))?;
  let status = tokio::select! {
    status = child.wait() => status.map_err(anyhow::Error::from)?,
    _ = tokio::signal::ctrl_c() => {
      let _ = child.kill().await;
      return Err(CliError::Exit(130));
    }
  };
  if !status.success() {
    return Err(
      ApiError::invalid(format!("编辑器异常退出（{status}）")).into(),
    );
  }
  Ok(())
}

fn private_file(path: &Path) -> anyhow::Result<()> {
  let f = OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
    .open(path)?;
  let meta = f.metadata()?;
  anyhow::ensure!(
    meta.is_file() && meta.nlink() == 1,
    "编辑器副本不是普通文件"
  );
  f.set_permissions(fs::Permissions::from_mode(0o600))?;
  Ok(())
}

async fn confirm(
  c: &Client,
  before: &[u8],
  after: &[u8],
) -> anyhow::Result<bool> {
  // diff 和写回使用同一份快照，即使编辑器在后台再次保存也不影响确认内容。
  let mut old = tempfile::NamedTempFile::new()?;
  old.write_all(before)?;
  let mut new = tempfile::tempfile()?;
  new.write_all(after)?;
  new.rewind()?;
  let output = tokio::time::timeout(
    Duration::from_secs(30),
    Command::new("diff")
      .args(["-u", "-L", "远端原件", "-L", "本机修改"])
      .arg(old.path())
      .arg("-")
      .stdin(new)
      .env_remove("WHARF_TOKEN")
      .kill_on_drop(true)
      .output(),
  )
  .await??;
  anyhow::ensure!(
    output.status.code() == Some(1) && !output.stdout.is_empty(),
    "无法生成差异，请检查本机 diff 命令"
  );
  let diff = c.mask_token(&String::from_utf8(output.stdout)?);
  for line in diff.lines() {
    let text = line.get(1..).unwrap_or_default();
    if text.split([' ', '\t', '=', ':', '"', '\'']).any(|s| {
      secret_detect::is_sensitive_env_key(s)
        || secret_detect::known_format(s).is_some()
        || s.eq_ignore_ascii_case("bearer")
    }) {
      eprintln!(
        "{}[敏感内容已隐藏]",
        line.chars().next().unwrap_or(' ')
      );
    } else {
      eprintln!("{line}");
    }
  }
  eprint!("备份远端原件并写回？[y/N] ");
  std::io::stderr().flush()?;
  let mut answer = String::new();
  tokio::io::BufReader::new(tokio::io::stdin())
    .read_line(&mut answer)
    .await?;
  Ok(matches!(
    answer.trim().to_ascii_lowercase().as_str(),
    "y" | "yes"
  ))
}

async fn save(
  c: &Client,
  server: &str,
  path: &str,
  local: &Path,
  original: &[u8],
) -> CliResult<bool> {
  let data = cp::local_read(local, LIMIT)?;
  if data == original {
    println!("没有改动");
    return Ok(true);
  }
  check_text(&data)?;
  if !confirm(c, original, &data).await? {
    println!("未写回，本机改动保留在 {}", local.display());
    return Ok(false);
  }
  let sha256 = hex::encode(Sha256::digest(original));
  let _: Value = c
    .put_bytes_with_progress(
      &cp::endpoint(server, path, &format!("edit_sha256={sha256}")),
      data,
      Some("写回远端文件"),
    )
    .await?;
  println!("已备份并写回 {server}:{path}");
  Ok(true)
}

pub(crate) async fn run(
  url: Option<String>,
  token: Option<String>,
  target: &str,
  json: bool,
) -> CliResult<()> {
  if json
    || !crate::shell_tty::is_tty()
    || !std::io::stderr().is_terminal()
  {
    return Err(
      ApiError::invalid("编辑文件需要交互终端")
        .with_hint(
          "请在终端去掉 --json 后运行 wharf edit <服务器>:<绝对路径>",
        )
        .into(),
    );
  }
  let (server, path) = cp::remote(target)?
    .ok_or_else(|| ApiError::invalid("请指定 <服务器>:<绝对路径>"))?;
  let c = Client::new(url, token).await?;
  let original = tokio::select! {
    result = load(&c, server, path) => result?,
    _ = tokio::signal::ctrl_c() => return Err(CliError::Exit(130)),
  };
  let suffix = Path::new(path)
    .extension()
    .and_then(|s| s.to_str())
    .map(|ext| format!(".{ext}"))
    .unwrap_or_default();
  let mut file = tempfile::Builder::new()
    .prefix("wharf-edit-")
    .suffix(&suffix)
    .tempfile()
    .map_err(anyhow::Error::from)?;
  file.write_all(&original).map_err(anyhow::Error::from)?;
  let local =
    file.into_temp_path().keep().map_err(anyhow::Error::from)?;
  let result = async {
    let edited = editor(&local).await;
    private_file(&local)?;
    edited?;
    tokio::select! {
      result = save(&c, server, path, &local, &original) => result,
      _ = tokio::signal::ctrl_c() => Err(CliError::Exit(130)),
    }
  }
  .await;
  match result {
    Ok(true) => fs::remove_file(&local).map_err(|e| {
      ApiError::internal(format!(
        "清理本机副本 {} 失败：{e}",
        local.display()
      ))
      .into()
    }),
    Ok(false) => Ok(()),
    Err(e) => {
      eprintln!("未确认写回成功，本机副本保留在 {}", local.display());
      Err(e)
    }
  }
}

async fn load(
  c: &Client,
  server: &str,
  path: &str,
) -> CliResult<Vec<u8>> {
  let meta: Option<HostEntry> =
    c.get(&cp::endpoint(server, path, "inspect=stat")).await?;
  let meta =
    meta.ok_or_else(|| ApiError::not_found("远端文件不存在"))?;
  if meta.kind == HostKind::Link {
    let real = meta.link.as_deref().unwrap_or_default();
    return Err(
      ApiError::invalid("不能编辑软链")
        .with_hint(format!("请直接编辑真实路径 {server}:{real}"))
        .into(),
    );
  }
  if meta.kind != HostKind::File || meta.size > LIMIT as u64 {
    return Err(
      ApiError::invalid("只能编辑 1 MiB 以内的普通文本文件").into(),
    );
  }
  let data =
    cp::download(c, server, path, LIMIT, &Progress::disabled())
      .await?;
  check_text(&data)?;
  Ok(data)
}
