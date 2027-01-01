//! 宿主机登录用户和持续会话。
use serde::{Deserialize, Serialize};

use crate::ApiError;

pub fn validate_user(user: &str) -> Result<(), ApiError> {
  let mut bytes = user.bytes();
  if user.len() <= 32
    && bytes
      .next()
      .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
    && bytes.all(|b| {
      b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(b, b'_' | b'-')
    })
  {
    Ok(())
  } else {
    Err(ApiError::invalid("登录用户名不合法")
      .with_hint("请用小写字母或下划线开头，只含小写字母、数字、下划线和短横线，最长 32 字节"))
  }
}

pub fn validate_session(name: &str) -> Result<(), ApiError> {
  if !name.is_empty()
    && !name.starts_with('-')
    && name.len() <= 64
    && name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
  {
    Ok(())
  } else {
    Err(ApiError::invalid("会话名不合法").with_hint(
      "只能用字母、数字、_ 和 -，不能以 - 开头，含前缀最长 64 字节",
    ))
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
  tag = "action",
  rename_all = "snake_case",
  deny_unknown_fields
)]
pub enum Action {
  Start {
    name: Option<String>,
    user: Option<String>,
  },
  Run {
    name: String,
    command: String,
    timeout: u64,
  },
  Read {
    name: String,
    since: u64,
    wait: u64,
  },
  Send {
    name: String,
    text: Option<String>,
    key: Option<String>,
  },
  Stop {
    name: String,
  },
  List,
}

impl Action {
  pub fn validate(&self) -> Result<(), ApiError> {
    let name = match self {
      Self::Start { name, user } => {
        if let Some(user) = user {
          validate_user(user)?;
        }
        let Some(name) = name else { return Ok(()) };
        name
      }
      Self::Run {
        name,
        command,
        timeout,
      } => {
        if command.trim().is_empty()
          || command.contains('\0')
          || command.len() > 65536
        {
          return Err(
            ApiError::invalid("命令不合法")
              .with_hint("请传入不含 NUL、最多 64 KiB 的非空命令"),
          );
        }
        if !(1..=600).contains(timeout) {
          return Err(
            ApiError::invalid("等待时间超出范围")
              .with_hint("--timeout 为 1 到 600 秒"),
          );
        }
        name
      }
      Self::Read { name, wait, .. } => {
        if *wait > 600 {
          return Err(
            ApiError::invalid("等待时间超出范围")
              .with_hint("--wait 为 0 到 600 秒"),
          );
        }
        name
      }
      Self::Send { name, text, key } => {
        match (text, key.as_deref()) {
          (Some(s), None) if !s.is_empty() && s.len() <= 65536 && !s.contains('\0') => {}
          (None, Some("Enter" | "C-c" | "C-d" | "C-z" | "Tab" | "Escape" | "BSpace" | "Up" | "Down" | "Left" | "Right")) => {}
          _ => return Err(ApiError::invalid("会话输入不合法").with_hint("请指定 --text（不含 NUL，最多 64 KiB）或 --key（Enter、C-c、C-d、C-z、Tab、Escape、BSpace、Up、Down、Left、Right）")),
        }
        name
      }
      Self::Stop { name } => name,
      Self::List => return Ok(()),
    };
    let suffix = name.strip_prefix("ai-").unwrap_or(name);
    validate_session(suffix)?;
    validate_session(&format!("ai-{suffix}"))
  }

  /// 除等待命令外给启动容器、安装 tmux 和清理留时间。
  pub fn deadline_secs(&self) -> u64 {
    match self {
      Self::Start { .. } => 180,
      Self::Run { timeout, .. } => timeout + 60,
      Self::Read { wait, .. } => wait + 60,
      _ => 60,
    }
  }
}

#[derive(Serialize, Deserialize, schemars::JsonSchema)]
pub struct SessionInfo {
  pub server: String,
  pub name: String,
  pub user: String,
  /// 创建时间，Unix 秒。
  pub created: i64,
  pub running: bool,
}

#[derive(Serialize, schemars::JsonSchema)]
pub struct ListError {
  pub server: String,
  pub error: ApiError,
}

#[derive(Default, Serialize, schemars::JsonSchema)]
pub struct ListResult {
  pub sessions: Vec<SessionInfo>,
  pub errors: Vec<ListError>,
}
