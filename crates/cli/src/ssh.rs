//! OpenSSH 负责登录、终端和主机密钥检查，Wharf 只提供 TCP 转发。

use std::{
  ffi::OsString,
  fs::{self, OpenOptions},
  io::{IsTerminal, Read, Write, stderr, stdin, stdout},
  os::unix::{
    fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    process::CommandExt,
  },
  path::{Path, PathBuf},
  process::Stdio,
  time::Duration,
};

use anyhow::{Context, ensure};
use clap::Subcommand;
use serde_json::json;
use tempfile::NamedTempFile;
use tokio::{io::AsyncBufReadExt, process::Command, time::timeout};
use wharf_api_types::{
  ApiError, ErrorCode, validate_name,
  view::{HostExecResponse, ServerView},
};

use crate::{
  client::{CliError, CliResult, Client, seg},
  connect,
};

#[derive(clap::Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct Args {
  #[command(subcommand)]
  action: Option<Action>,
  /// 服务器短名。等同于 ssh <服务器>.wharf。
  server: Option<String>,
  /// 在 -- 后指定远端命令及参数。
  #[arg(last = true)]
  command: Vec<OsString>,
}

#[derive(Subcommand)]
enum Action {
  /// 供 OpenSSH 的 ProxyCommand 使用。标准输入和输出只传 SSH 数据。
  /// 需要 exec、host 权限和宿主机命令开关，单次连接最长 12 小时。
  Proxy {
    server: String,
    /// 目标服务器回环地址上的 SSH 端口。
    #[arg(long, default_value = "22", value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
  },
  /// 生成 ~/.ssh/wharf.conf，供 ssh、scp、rsync、git 和 VS Code Remote-SSH 使用。
  Setup {
    /// 跳过本机配置确认。远端公钥授权始终需要另行确认。
    #[arg(long)]
    yes: bool,
    /// 向指定服务器的登录用户追加公钥（需要 host 权限和远端 Python 3）。
    #[arg(long, value_name = "服务器")]
    authorize: Option<String>,
    /// OpenSSH 公钥文件，默认从短名的 IdentityFile 和常用公钥中查找。
    #[arg(long, requires = "authorize", value_name = "公钥文件")]
    key: Option<PathBuf>,
  },
}

// 即使参数解析失败，也不能把 --json 的错误写进 SSH 数据流。
pub(crate) fn proxy_invocation(
  app: &clap::Command,
  argv: &[OsString],
) -> bool {
  app
    .clone()
    .ignore_errors(true)
    .try_get_matches_from(argv)
    .is_ok_and(|m| {
      crate::command_paths::matched_path(&m)
        .starts_with(&["ssh", "proxy"])
    })
}

pub(crate) async fn run(
  args: Args,
  url: Option<String>,
  token: Option<String>,
  j: bool,
) -> CliResult<()> {
  let work = async {
    match args.action {
      Some(Action::Proxy { server, port }) => {
        validate_name("服务器", &server)?;
        let c = Client::new(url, token).await?;
        let target = format!("127.0.0.1:{port}");
        let ws = connect::open_host_relay(&c, &server, &target)
          .await
          .map_err(ApiError::invalid)?;
        connect::pipe_io(tokio::io::stdin(), tokio::io::stdout(), ws)
          .await
          .map_err(ApiError::internal)?;
        Ok(())
      }
      Some(Action::Setup {
        yes,
        authorize,
        key,
      }) => {
        if (!yes || authorize.is_some()) && (j || !is_tty()) {
          return Err(ApiError::new(ErrorCode::ConfirmRequired, "SSH 配置需要确认")
            .with_hint("请在交互终端去掉 --json 重试。仅配置本机可用 wharf ssh setup --yes")
            .into());
        }
        let c = Client::new(url, token).await?;
        setup(&c, yes, authorize.as_deref(), key, j).await
      }
      None => {
        let server = args
          .server
          .context("请指定服务器名或使用 wharf ssh setup")?;
        login(&server, args.command, url, token, j).await
      }
    }
  };
  tokio::select! {
    result = work => result,
    _ = tokio::signal::ctrl_c() => Err(CliError::Exit(130)),
  }
}

fn is_tty() -> bool {
  stdin().is_terminal()
    && stdout().is_terminal()
    && stderr().is_terminal()
}

fn ssh_dir() -> anyhow::Result<PathBuf> {
  let home = std::env::var_os("HOME")
    .map(PathBuf::from)
    .filter(|p| p.is_absolute())
    .context("请先设置 HOME 为绝对路径")?;
  Ok(home.join(".ssh"))
}

async fn login(
  server: &str,
  command: Vec<OsString>,
  url: Option<String>,
  token: Option<String>,
  j: bool,
) -> CliResult<()> {
  validate_name("服务器", server)?;
  if j {
    return Err(
      ApiError::invalid("SSH 直接使用标准输入和输出")
        .with_hint("请去掉 --json 和 JSON 输出选项")
        .into(),
    );
  }
  let host = format!("{server}.wharf");
  let missing = || {
    ApiError::invalid(format!("没有找到 {host} 的 SSH 配置"))
      .with_hint("请先执行 wharf ssh setup")
  };
  if !ssh_dir()?.join("wharf.conf").is_file() {
    return Err(missing().into());
  }
  let config = ssh_config(&host, None).await?;
  if !config.lines().any(|l| {
    l.starts_with("proxycommand ")
      && l.ends_with(&format!(" ssh proxy {server}"))
  }) {
    return Err(missing().into());
  }
  let mut ssh = std::process::Command::new("ssh");
  if let Some(url) = url {
    ssh.env("WHARF_URL", url);
  }
  if let Some(token) = token {
    ssh.env("WHARF_TOKEN", token);
  }
  if !stdin().is_terminal() && !stderr().is_terminal() {
    ssh.arg("-oBatchMode=yes");
  }
  // 让 OpenSSH 直接接管信号、终端和退出码。-- 阻止把远端命令当成本机选项。
  let err = ssh
    .args(["-oConnectTimeout=45", "--", &host])
    .args(command)
    .exec();
  Err(ApiError::invalid(format!("无法启动 ssh：{err}")).into())
}

async fn ssh_config(
  host: &str,
  file: Option<&Path>,
) -> anyhow::Result<String> {
  let mut ssh = Command::new("ssh");
  ssh.arg("-G");
  if let Some(file) = file {
    ssh.arg("-F").arg(file);
  }
  let output = timeout(
    Duration::from_secs(10),
    ssh
      .arg(host)
      .stdin(Stdio::null())
      .kill_on_drop(true)
      .output(),
  )
  .await
  .context("读取 SSH 配置超时")?
  .context("无法运行 ssh -G，请安装 OpenSSH")?;
  ensure!(
    output.status.success(),
    "无法读取 SSH 配置，请检查 ssh -G {host}"
  );
  String::from_utf8(output.stdout).context("SSH 配置不是 UTF-8")
}

struct Login {
  user: String,
  identities: Vec<String>,
}

fn quote_config(value: &str) -> String {
  format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn proxy_path(path: &Path) -> anyhow::Result<String> {
  let s = path.to_str().context("wharf 路径不是 UTF-8")?;
  ensure!(
    path.is_absolute() && !s.contains(['\r', '\n']),
    "wharf 路径无效"
  );
  if s
    .bytes()
    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
  {
    Ok(s.into())
  } else {
    // OpenSSH 先展开 %，再把 ProxyCommand 交给登录 shell。
    Ok(format!("'{}'", s.replace('%', "%%").replace('\'', "'\\''")))
  }
}

const HEADER: &str = "# 由 wharf ssh setup 生成\n";
const INCLUDE: &str = "Include wharf.conf\n";

async fn render(
  config: &Path,
  exe: &Path,
  names: &[String],
  authorize: Option<&str>,
) -> anyhow::Result<(String, Option<Login>)> {
  // 让 OpenSSH 在用户配置之后应用兜底值，避免把本机用户名和内置密钥列表当成显式配置。
  let mut probe = NamedTempFile::new()?;
  let path = config.to_str().context("SSH 配置路径不是 UTF-8")?;
  ensure!(
    !path.contains(['\r', '\n', '*', '?', '[', '$']),
    "SSH 配置路径含特殊字符"
  );
  writeln!(
    probe,
    "Include {}",
    quote_config(&path.replace('%', "%%"))
  )?;
  writeln!(probe, "Host *\n  User root\n  IdentityFile none")?;
  let exe = proxy_path(exe)?;
  let mut text = HEADER.to_owned();
  let mut selected = None;
  for name in names {
    let values = ssh_config(name, Some(probe.path())).await?;
    let user = values
      .lines()
      .find_map(|s| s.strip_prefix("user "))
      .context("ssh -G 没有返回登录用户")?;
    ensure!(
      !user.is_empty()
        && user
          .bytes()
          .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
      "SSH 用户名含不支持的字符"
    );
    text.push_str(&format!(
      "\nHost {name}.wharf\n  ProxyCommand {exe} ssh proxy {name}\n  HostKeyAlias {name}.wharf\n  User {user}\n  ServerAliveInterval 15\n"
    ));
    // macOS 的套接字路径较短，直接用 %C，给 OpenSSH 的临时后缀留空间。
    text.push_str(
      "  ControlMaster auto\n  ControlPersist 10m\n  ControlPath ~/.ssh/%C\n",
    );
    let mut identities = Vec::new();
    for path in values
      .lines()
      .filter_map(|s| s.strip_prefix("identityfile "))
    {
      if path != "none" {
        text.push_str(&format!(
          "  IdentityFile {}\n",
          quote_config(path)
        ));
        identities.push(path.to_owned());
      }
    }
    if authorize == Some(name) {
      selected = Some(Login {
        user: user.into(),
        identities,
      });
    }
  }
  ensure!(
    authorize.is_none() || selected.is_some(),
    "授权目标不在服务器列表中"
  );
  Ok((text, selected))
}

fn has_include(config: &str, wharf: &Path) -> bool {
  let aliases = ["wharf.conf", "./wharf.conf", "~/.ssh/wharf.conf"];
  for line in config.lines().map(str::trim_start) {
    let (key, rest) =
      line.split_once([' ', '\t', '=']).unwrap_or((line, ""));
    match key.to_ascii_lowercase().as_str() {
      "host" | "match" => break,
      "include" => {}
      _ => continue,
    }
    let mut quote = None;
    let mut path = String::new();
    let paths = rest.trim_start_matches([' ', '\t', '=']);
    let mut chars = paths.chars().chain([' ']);
    while let Some(c) = chars.next() {
      match c {
        '#' if quote.is_none() && path.is_empty() => break,
        '\\' => path.extend(chars.next()),
        '"' | '\'' if quote.is_none() => quote = Some(c),
        _ if quote == Some(c) => quote = None,
        ' ' | '\t' if quote.is_none() => {
          let name = path.as_str();
          if aliases.contains(&name) || Path::new(name) == wharf {
            return true;
          }
          path.clear();
        }
        _ => path.push(c),
      }
    }
  }
  false
}

fn read_file(path: &Path) -> anyhow::Result<String> {
  match fs::symlink_metadata(path) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      Ok(String::new())
    }
    Err(e) => Err(e.into()),
    Ok(meta) => {
      ensure!(meta.is_file(), "{} 必须是普通文件", path.display());
      Ok(fs::read_to_string(path)?)
    }
  }
}

fn write_file(path: &Path, text: &str) -> anyhow::Result<()> {
  let mut temp =
    NamedTempFile::new_in(path.parent().context("路径无效")?)?;
  temp
    .as_file()
    .set_permissions(fs::Permissions::from_mode(0o600))?;
  temp.write_all(text.as_bytes())?;
  temp.as_file().sync_all()?;
  temp.persist(path)?;
  Ok(())
}

struct ConfigFiles {
  config: PathBuf,
  original: String,
  wharf: PathBuf,
  previous: String,
}

impl ConfigFiles {
  fn load(dir: &Path) -> anyhow::Result<Self> {
    let mut config = dir.join("config");
    if config.is_symlink() {
      config = config
        .canonicalize()
        .context("无法解析 ~/.ssh/config 的软链目标")?;
      ensure!(
        config != dir.canonicalize()?.join("wharf.conf"),
        "SSH 主配置不能指向 wharf.conf"
      );
    }
    let wharf = dir.join("wharf.conf");
    let original = read_file(&config)?;
    let previous = read_file(&wharf)?;
    ensure!(
      previous.is_empty() || previous.starts_with(HEADER),
      "已有非 Wharf 生成的 wharf.conf，请先移走或改名"
    );
    Ok(Self {
      config,
      original,
      wharf,
      previous,
    })
  }

  fn needs_include(&self) -> bool {
    !has_include(&self.original, &self.wharf)
  }

  fn save(&self, text: &str) -> anyhow::Result<()> {
    let dir = self.wharf.parent().context("SSH 配置目录无效")?;
    if !dir.exists() {
      fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    ensure!(
      read_file(&self.config)? == self.original
        && read_file(&self.wharf)? == self.previous,
      "预览后 SSH 配置已变化，请重新执行 wharf ssh setup"
    );
    if self.needs_include() && self.config.exists() {
      let mut backup = tempfile::Builder::new()
        .prefix("config.wharf-")
        .suffix(".bak")
        .tempfile_in(
          self.config.parent().context("SSH 配置路径无效")?,
        )?;
      backup.write_all(self.original.as_bytes())?;
      backup.as_file().sync_all()?;
      let (_, path) = backup.keep()?;
      eprintln!("原 SSH 配置已备份到 {}", path.display());
    }
    if text != self.previous
      || fs::metadata(&self.wharf)?.permissions().mode() & 0o777
        != 0o600
    {
      write_file(&self.wharf, text)?;
    }
    if self.needs_include() {
      write_file(
        &self.config,
        &format!("{INCLUDE}{}", self.original),
      )?;
    }
    Ok(())
  }
}

async fn confirm(question: &str) -> CliResult<()> {
  eprint!("{question} [y/N] ");
  stderr().flush().map_err(anyhow::Error::from)?;
  let mut answer = String::new();
  tokio::io::BufReader::new(tokio::io::stdin())
    .read_line(&mut answer)
    .await
    .map_err(anyhow::Error::from)?;
  if !matches!(
    answer.trim().to_ascii_lowercase().as_str(),
    "y" | "yes"
  ) {
    return Err(ApiError::new(ErrorCode::Cancelled, "已取消").into());
  }
  Ok(())
}

async fn setup(
  c: &Client,
  yes: bool,
  authorize: Option<&str>,
  key: Option<PathBuf>,
  j: bool,
) -> CliResult<()> {
  let dir = ssh_dir()?;
  let files = ConfigFiles::load(&dir)?;
  let servers: Vec<ServerView> = c.get("/api/servers").await?;
  let mut names: Vec<_> =
    servers.into_iter().map(|s| s.name).collect();
  names.sort();
  for name in &names {
    validate_name("服务器", name)?;
  }
  let exe = std::env::current_exe().map_err(anyhow::Error::from)?;
  let (text, login) =
    render(&files.config, &exe, &names, authorize).await?;
  let grant = if let (Some(name), Some(login)) = (authorize, login) {
    let path = key
      .or_else(|| default_key(&dir, &login.identities))
      .ok_or_else(|| {
      ApiError::invalid("找不到本机 SSH 公钥")
        .with_hint("用 --key 指定一个 OpenSSH 公钥文件")
    })?;
    let public = public_key(&path).await?;
    Some((name, login.user, path, public))
  } else {
    None
  };
  eprintln!("将写入 ~/.ssh/wharf.conf（0600）\n{text}");
  if files.needs_include() {
    eprintln!("将在 {} 开头加入\n{INCLUDE}", files.config.display());
  }
  if !yes {
    confirm("写入本机 SSH 配置？").await?;
  }
  if let Some((name, user, path, _)) = &grant {
    confirm(&format!(
      "将 {} 加入 {user}@{name} 的 ~/.ssh/authorized_keys？",
      path.display()
    ))
    .await?;
  }
  files.save(&text)?;
  if let Some((name, user, _, public)) = grant {
    install_key(c, name, &user, &public).await?;
  }
  crate::commands::out(
    j,
    &json!({"config":files.wharf, "servers":names, "authorized":authorize}),
    |_| {
      println!(
        "已配置 {} 台服务器，可用 ssh <服务器>.wharf 连接",
        names.len()
      );
    },
  );
  Ok(())
}

fn default_key(dir: &Path, identities: &[String]) -> Option<PathBuf> {
  let home = dir.parent()?;
  identities
    .iter()
    .map(|s| {
      let path = s
        .strip_prefix("~/")
        .map(|p| home.join(p))
        .unwrap_or_else(|| PathBuf::from(s));
      if path.extension().is_some_and(|ext| ext == "pub") {
        path
      } else {
        path.with_added_extension("pub")
      }
    })
    .chain(
      ["id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"]
        .map(|s| dir.join(s)),
    )
    .find(|p| p.is_file())
}

async fn public_key(path: &Path) -> anyhow::Result<String> {
  use tokio::io::AsyncWriteExt;
  let file = OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NONBLOCK)
    .open(path)
    .context("无法读取公钥文件")?;
  let meta = file.metadata()?;
  ensure!(
    meta.is_file() && meta.len() <= 16384,
    "需要一个普通的 OpenSSH 公钥文件"
  );
  let mut text = String::new();
  file
    .take(16385)
    .read_to_string(&mut text)
    .context("需要文本格式的 OpenSSH 公钥")?;
  let mut fields = text.split_whitespace();
  let kind = fields.next().unwrap_or_default();
  let data = fields.next().unwrap_or_default();
  ensure!(
    text.len() <= 16384
      && text.lines().count() == 1
      && matches!(
        kind,
        "ssh-ed25519"
          | "ssh-rsa"
          | "ecdsa-sha2-nistp256"
          | "ecdsa-sha2-nistp384"
          | "ecdsa-sha2-nistp521"
          | "sk-ssh-ed25519@openssh.com"
          | "sk-ecdsa-sha2-nistp256@openssh.com"
      )
      && !data.is_empty()
      && data
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)),
    "只接受单行 OpenSSH 公钥，不能使用私钥"
  );
  // 只交给 ssh-keygen 校验去掉注释的这一行，不能由它自动寻找同名的 .pub。
  let public = format!("{kind} {data}");
  let mut child = Command::new("ssh-keygen")
    .args(["-l", "-f", "-"])
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true)
    .spawn()
    .context("无法启动 ssh-keygen")?;
  let status = timeout(Duration::from_secs(10), async {
    child
      .stdin
      .take()
      .unwrap()
      .write_all(format!("{public}\n").as_bytes())
      .await?;
    child.wait().await
  })
  .await
  .context("公钥校验超时")??;
  ensure!(status.success(), "OpenSSH 公钥无效");
  Ok(public)
}

const AUTHORIZE: &str = include_str!("ssh/authorize.py");

async fn install_key(
  c: &Client,
  name: &str,
  user: &str,
  public: &str,
) -> CliResult<()> {
  let command = format!(
    "python3 -I - '{user}' '{public}' <<'PY'\n{AUTHORIZE}\nPY"
  );
  let result: HostExecResponse = c
    .post_timeout(
      &format!("/api/servers/{}/exec", seg(name)),
      &json!({"command": command, "timeout_secs": 30}),
      Duration::from_secs(75),
    )
    .await?;
  if result.exit_code == 0 {
    return Ok(());
  }
  // 仅识别脚本的固定错误标识，不输出远端文本。
  let (reason, hint) = match result.stderr.trim() {
    "home_mode" => ("家目录 ~ 允许组或其他人写入", "chmod go-w ~"),
    "ssh_mode" => ("~/.ssh 允许组或其他人写入", "chmod go-w ~/.ssh"),
    "keys_mode" => (
      "~/.ssh/authorized_keys 允许组或其他人写入",
      "chmod go-w ~/.ssh/authorized_keys",
    ),
    "account" => ("用户不存在", "核对短名配置的 User"),
    "identity" => ("无法切换身份", "检查切换用户和组的权限"),
    "home_path" => ("家目录不可用", "检查路径、软链和目录搜索权限"),
    "ssh_path" => ("无法创建或打开 ~/.ssh", "检查软链和家目录权限"),
    "ssh_owner" => ("~/.ssh 属主不符", "目录应归登录用户所有"),
    "keys_type" => ("authorized_keys 类型错误", "需非链接普通文件"),
    "keys_owner" => ("authorized_keys 属主不符", "应归登录用户所有"),
    "keys_io" => ("无法读写 authorized_keys", "检查权限和磁盘空间"),
    _ if result.exit_code == 127 => ("缺少 python3", "安装 Python 3"),
    _ => ("授权脚本执行失败", "检查 Linux 和 Python 3 环境"),
  };
  let msg = format!("已写本机配置，{user}@{name} 授权失败：{reason}");
  Err(
    ApiError::invalid(msg)
      .with_hint(format!("远端：{hint}"))
      .into(),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  #[tokio::test]
  async fn proxy_drains_binary_reply_after_stdin_eof() {
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::AsyncReadExt;
    use tokio_tungstenite::tungstenite::Message;

    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = Client::test_endpoint(format!(
      "http://{}",
      listener.local_addr().unwrap()
    ));
    let peer = tokio::spawn(async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut ws =
        tokio_tungstenite::accept_async(tcp).await.unwrap();
      ws.send(Message::Text("ready".into())).await.unwrap();
      assert_eq!(
        ws.next().await.unwrap().unwrap().into_data(),
        &b"\0\xff"[..]
      );
      assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Binary(Default::default())
      );
      ws.send(Message::Binary(vec![1, 0, 255].into()))
        .await
        .unwrap();
      ws.close(None).await.unwrap();
    });
    let ws = connect::open_host_relay(&c, "s1", "127.0.0.1:22")
      .await
      .unwrap();
    let (out, mut read) = tokio::io::duplex(16);
    connect::pipe_io(&b"\0\xff"[..], out, ws).await.unwrap();
    let mut reply = Vec::new();
    read.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, [1, 0, 255]);
    peer.await.unwrap();
  }

  #[tokio::test]
  async fn setup_keeps_short_name_and_link_and_is_repeatable() {
    use std::os::unix::fs::symlink;

    let temp =
      tempfile::Builder::new().prefix("ssh ").tempdir().unwrap();
    let dir = temp.path();
    let target = dir.join("original");
    let wharf = dir.join("wharf.conf");
    let include = format!("Include \"{}\"", wharf.display());
    let original = format!(
      "Host s1\n  User deploy\n  IdentityFile \"~/key one\"\n  {include}\n"
    );
    fs::write(&target, &original).unwrap();
    fs::write(
      &wharf,
      format!("{HEADER}\nHost s1.wharf\n  User root\n"),
    )
    .unwrap();
    symlink(&target, dir.join("config")).unwrap();
    let files = ConfigFiles::load(dir).unwrap();
    assert!(files.needs_include());
    assert!(has_include(&include, &files.wharf));
    let exe = Path::new("/opt/my wharf");
    let names = ["s1".into(), "s2".into()];
    let (text, login) =
      render(&files.config, exe, &names, Some("s1"))
        .await
        .unwrap();
    assert_eq!(login.unwrap().user, "deploy");
    files.save(&text).unwrap();
    let again = ConfigFiles::load(dir).unwrap();
    let (updated, _) =
      render(&again.config, exe, &names, None).await.unwrap();
    again.save(&updated).unwrap();
    assert_eq!(fs::read_to_string(&wharf).unwrap(), text);
    for host in text.split("\nHost ").skip(1) {
      assert!(host.contains("  ControlMaster auto\n"));
      assert!(host.contains("  ControlPersist 10m\n"));
      assert!(host.contains("  ControlPath ~/.ssh/%C\n"));
    }
    assert!(dir.join("config").is_symlink());
    let saved = fs::read_to_string(target).unwrap();
    assert_eq!(saved, format!("{INCLUDE}{original}"));
    let backups: Vec<_> = fs::read_dir(dir)
      .unwrap()
      .map(|e| e.unwrap().path())
      .filter(|p| p.extension().is_some_and(|s| s == "bak"))
      .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    let mode = fs::metadata(wharf).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let config =
      ssh_config("s1.wharf", Some(&files.wharf)).await.unwrap();
    assert!(config.contains("user deploy\n"));
    assert!(config.contains("identityfile ~/key one\n"));
    assert!(
      config.contains("proxycommand '/opt/my wharf' ssh proxy s1\n")
    );
    assert!(config.contains("hostkeyalias s1.wharf\n"));
    assert!(config.contains("serveraliveinterval 15\n"));
    assert!(text.contains("User root\n"));
  }

  #[tokio::test]
  async fn refuses_private_key_without_echoing_contents() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(
      file,
      "-----BEGIN OPENSSH PRIVATE KEY-----\nprivate-fixture"
    )
    .unwrap();
    let err = public_key(file.path()).await.unwrap_err();
    assert!(err.to_string().contains("不能使用私钥"));
    assert!(!err.to_string().contains("private-fixture"));
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn check_modes_before_key_dedup() -> anyhow::Result<()> {
    let mode = fs::Permissions::from_mode;
    let home = tempfile::Builder::new()
      .permissions(mode(0o700))
      .tempdir()?;
    let dir = home.path().join(".ssh");
    let keys = dir.join("authorized_keys");
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    fs::write(&keys, b"old")?;
    fs::set_permissions(&keys, mode(0o600))?;
    let script = format!(
      "__name__ = 'test'\n{AUTHORIZE}\ninstall(os.environ['HOME'], os.getuid(), b'ssh-ed25519 fixture')"
    );
    let mut python = std::process::Command::new("python3");
    python.args(["-I", "-c", &script]).env("HOME", home.path());
    let expected = "old\nssh-ed25519 fixture\n";
    for _ in 0..2 {
      assert!(python.output()?.status.success());
      assert_eq!(fs::read_to_string(&keys)?, expected);
    }
    fs::set_permissions(dir, mode(0o775))?;
    let refused = python.output()?;
    assert!(!refused.status.success());
    assert_eq!(refused.stderr, b"ssh_mode\n");
    assert_eq!(fs::read_to_string(keys)?, expected);
    Ok(())
  }
}
