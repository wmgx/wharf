use std::{
  os::unix::process::CommandExt, process::Stdio, time::Duration,
};

use tokio::{io::AsyncWriteExt, process::Command};
use wharf_api_types::ApiError;

use crate::client::{CliError, CliResult};

// 只交给 tmux 的配置解析器。单引号内不展开变量，换行不能进入命令序列。
fn quote(value: &str) -> CliResult<String> {
  if value.contains(['\r', '\n', '\0']) {
    return Err(
      ApiError::invalid("tmux 参数不能含换行或空字符").into(),
    );
  }
  Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

fn layout(
  target: &str,
  exe: &str,
  names: &[String],
  sync: bool,
  no_predict: bool,
  user: Option<&str>,
  (url, token): (&str, &str),
) -> CliResult<String> {
  let exe = quote(exe)?;
  let predict = if no_predict { " --no-predict" } else { "" };
  let user = match user {
    Some(user) => format!(" --user {}", quote(user)?),
    None => String::new(),
  };
  // 已运行的 tmux 服务端不会自动继承调用者的环境。通过标准输入设置每格的环境，
  // 不把凭据放进 tmux 或 wharf 的命令行，也不改已有会话的环境。
  let mut env = String::new();
  let key = std::env::var("WHARF_CORE_KEY").ok();
  for (name, value) in [
    ("WHARF_URL", Some(url)),
    ("WHARF_TOKEN", Some(token)),
    ("WHARF_CORE_KEY", key.as_deref()),
  ] {
    if let Some(value) = value {
      env.push_str(&format!(
        " -e {}",
        quote(&format!("{name}={value}"))?
      ));
    }
  }
  let mut commands = Vec::new();
  for (i, name) in names.iter().enumerate() {
    wharf_api_types::validate_name("服务器", name)?;
    let action = if i == 0 {
      "respawn-pane -k"
    } else {
      "split-window"
    };
    // 多个独立参数让 tmux 直接 exec，不经过 sh -c。
    commands.push(format!(
      "{action} -t {target}{env} -- {exe} shell {name}{user}{predict}"
    ));
    commands.push(format!("select-pane -t {target} -T {name}"));
    if i != 0 {
      // 每次分割后先平铺，避免连续对半切到第六格时空间不足。
      commands.push(format!("select-layout -t {target} tiled"));
    }
  }
  commands
    .push(format!("set-option -w -t {target} allow-set-title off"));
  commands.push(format!(
    "set-option -w -t {target} pane-border-format '#{{pane_title}}'"
  ));
  commands.push(format!(
    "set-option -w -t {target} pane-border-status top"
  ));
  let sync = if sync { "on" } else { "off" };
  commands.push(format!(
    "set-option -w -t {target} synchronize-panes {sync}"
  ));
  Ok(commands.join(" ; ") + "\n")
}

pub(super) async fn open(
  names: &[String],
  sync: bool,
  no_predict: bool,
  user: Option<&str>,
  url: &str,
  token: &str,
) -> CliResult<()> {
  let inside =
    std::env::var_os("TMUX").is_some_and(|v| !v.is_empty());
  let nonce = getrandom::u64()
    .map_err(|_| ApiError::internal("随机数不可用"))?;
  let id = format!("wharf-{nonce:x}");
  let target = if inside {
    format!(":={id}")
  } else {
    format!("={id}:")
  };
  let exe = std::env::current_exe().map_err(anyhow::Error::from)?;
  let exe = exe
    .to_str()
    .ok_or_else(|| ApiError::invalid("wharf 路径不是 UTF-8"))?;
  let script = layout(
    &target,
    exe,
    names,
    sync,
    no_predict,
    user,
    (url, token),
  )?;
  let mut tmux = Command::new("tmux");
  if inside {
    tmux.args(["new-window", "-n", &id]);
  } else {
    tmux.args(["new-session", "-d", "-s", &id]);
  }
  // 先创建专用空窗口，再在同一条命令序列里填充，避免改动用户的其他窗口。
  let mut child = tmux
    .args(["", ";", "source-file", "-"])
    .env_remove("WHARF_TOKEN")
    .env_remove("WHARF_URL")
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true)
    .spawn()
    .map_err(|_| {
      ApiError::invalid("无法启动本机 tmux")
        .with_hint("请安装 tmux 并确认它在 PATH 中，再试多机分屏")
    })?;
  let setup = async {
    child
      .stdin
      .take()
      .unwrap()
      .write_all(script.as_bytes())
      .await?;
    child.wait().await
  };
  let result = tokio::select! {
    result = tokio::time::timeout(Duration::from_secs(10), setup) => result,
    _ = tokio::signal::ctrl_c() => return Err(CliError::Exit(130)),
  };
  if !matches!(result, Ok(Ok(status)) if status.success()) {
    return Err(
      ApiError::invalid("创建 tmux 分屏失败")
        .with_hint("请检查本机 tmux 版本和终端窗口大小")
        .into(),
    );
  }
  if inside {
    return Ok(());
  }
  // 把本机终端交给 tmux，离开会话时由它恢复终端。
  let err = std::process::Command::new("tmux")
    .args(["attach-session", "-t", &format!("={id}")])
    .exec();
  Err(
    ApiError::invalid(format!("无法进入 tmux 会话 {id}：{err}"))
      .into(),
  )
}

#[tokio::test]
async fn tiled_panes_have_server_titles_and_sync() {
  let mut script = layout(
    "=fixture:",
    "/bin/sh",
    &["s1".into(), "s2".into()],
    true,
    true,
    Some("dev"),
    ("https://core.test", "fixture'$value"),
  )
  .unwrap();
  assert_eq!(script.matches("--user 'dev'").count(), 2);
  assert_eq!(script.matches("--no-predict").count(), 2);
  assert!(script.contains("select-layout -t =fixture: tiled"));
  // 有 tmux 时用独立 socket 和等待输入的假终端，不接触现有会话。
  let dir = tempfile::tempdir().unwrap();
  std::fs::write(dir.path().join("shell"), "read line\n").unwrap();
  let child = Command::new("tmux")
    .current_dir(dir.path())
    .env_remove("TMUX")
    .arg("-S")
    .arg(dir.path().join("socket"))
    .args([
      "-f",
      "/dev/null",
      "new-session",
      "-d",
      "-s",
      "fixture",
      "",
      ";",
      "source-file",
      "-",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .kill_on_drop(true)
    .spawn();
  let mut child = match child {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
    other => other.unwrap(),
  };
  script.push_str("list-panes -t =fixture: -F '#{pane_title} #{pane_synchronized}'\nkill-server\n");
  child
    .stdin
    .take()
    .unwrap()
    .write_all(script.as_bytes())
    .await
    .unwrap();
  let output = tokio::time::timeout(
    Duration::from_secs(5),
    child.wait_with_output(),
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(
    String::from_utf8(output.stdout).unwrap(),
    "s1 1\ns2 1\n"
  );
}
