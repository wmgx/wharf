use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, ErrorCode, session::Action, validate_name,
};

use crate::{
  client::{CliError, CliResult, Client, seg},
  print,
};

#[derive(clap::Subcommand)]
pub enum Command {
  /// 创建持续会话，返回带 ai- 前缀的名字。同名同用户时复用。
  Start {
    server: String,
    /// 指定会话名。所有子命令都可以省略 ai- 前缀。
    #[arg(long)]
    name: Option<String>,
    /// 指定登录用户。
    #[arg(long)]
    user: Option<String>,
  },
  /// 在会话当前 shell 执行命令，退出码跟随远端。超时后命令继续运行。
  Run {
    server: String,
    name: String,
    /// 最长等待秒数，最多 600 秒。仍在运行时用 read 继续读取。
    #[arg(long, default_value_t = 30)]
    timeout: u64,
    /// 在 -- 后传入一整条命令，可包含换行。
    #[arg(last = true)]
    command: String,
  },
  /// 读取增量输出和命令状态。
  Read {
    server: String,
    name: String,
    /// 上次 run 或 read 返回的 cursor。
    #[arg(long, default_value_t = 0)]
    since: u64,
    /// 等到命令结束、未读输出达到 64 KiB 或等待超时。默认立即返回，最多等待 600 秒。
    #[arg(long, default_value_t = 0)]
    wait: u64,
  },
  /// 向程序发送文字或按键，发送后立即返回。
  Send {
    server: String,
    name: String,
    /// 按原样发送文字，不自动回车。
    #[arg(
      long,
      conflicts_with = "key",
      required_unless_present = "key"
    )]
    text: Option<String>,
    /// 发送一个按键，例如 Enter 或 C-c。
    #[arg(long)]
    key: Option<String>,
  },
  /// 结束会话及其中的程序，删除输出日志。
  Stop { server: String, name: String },
  /// 列出会话。指定服务器时返回会话数组。省略时只查在线、支持持续会话、开启宿主机命令且有执行权限的机器。
  /// 跨服务器查询返回 sessions 和 errors 两个数组，errors 按服务器列出失败原因。
  List { server: Option<String> },
}

pub(crate) async fn run(c: &Client, cmd: Command) -> CliResult<()> {
  let (server, action) = match cmd {
    Command::Start { server, name, user } => {
      (Some(server), Action::Start { name, user })
    }
    Command::Run {
      server,
      name,
      timeout,
      command,
    } => (
      Some(server),
      Action::Run {
        name,
        command,
        timeout,
      },
    ),
    Command::Read {
      server,
      name,
      since,
      wait,
    } => (Some(server), Action::Read { name, since, wait }),
    Command::Send {
      server,
      name,
      text,
      key,
    } => (Some(server), Action::Send { name, text, key }),
    Command::Stop { server, name } => {
      (Some(server), Action::Stop { name })
    }
    Command::List { server } => (server, Action::List),
  };
  action.validate()?;
  let timeout = Duration::from_secs(action.deadline_secs() + 30);
  let request = async {
    if let Some(server) = server {
      validate_name("服务器", &server)?;
      let path = format!("/api/servers/{}/session", seg(&server));
      c.post_timeout(&path, &action, timeout).await
    } else {
      c.post_timeout("/api/session/list", &json!({}), timeout)
        .await
    }
  };
  let result: Value = tokio::select! {
    result = request => result?,
    _ = tokio::signal::ctrl_c() => {
      print::error(
        &ApiError::new(ErrorCode::Cancelled, "已停止等待会话响应")
          .with_hint("用 wharf session list 或 read 确认远端状态，避免重复执行"),
        true,
      );
      return Err(CliError::Exit(130));
    }
  };
  print::json(&result);
  if matches!(action, Action::Run { .. })
    && let Some(code) = result["exit_code"].as_i64()
    && code != 0
  {
    return Err(CliError::Exit(code as i32));
  }
  Ok(())
}
