use std::path::{Path, PathBuf};

use clap::Subcommand;
use wharf_api_types::{
  ApiError,
  plan::Plan,
  protection::{Protection, ProtectionPlan},
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client},
};

#[derive(Subcommand)]
pub enum ProtectCmd {
  /// 纳管指定用户的 SSH 公钥，可关闭该用户的密码登录。
  Ssh {
    server: String,
    #[arg(long)]
    user: String,
    #[arg(long = "key-file")]
    key_files: Vec<PathBuf>,
    #[arg(long)]
    disable_password: bool,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 替换宿主机上的 Wharf 入站封禁列表，空列表清除。
  Firewall {
    server: String,
    #[arg(long = "deny")]
    deny: Vec<String>,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 从 HuJSON 文件生成 Tailscale 策略变更计划。
  TailnetAcl {
    #[arg(long)]
    file: PathBuf,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 关闭业务公网入口，保留控制面入口及认证。
  ClosePublic {
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 暂停单个服务的进出流量，保留容器和数据。
  Isolate {
    service: String,
    #[command(flatten)]
    flags: ApplyFlags,
  },
  /// 恢复单个服务的进出流量。
  Unisolate {
    service: String,
    #[command(flatten)]
    flags: ApplyFlags,
  },
}

fn file_contents(path: &Path, limit: usize) -> CliResult<String> {
  use std::io::Read;

  let file = std::fs::File::open(path).map_err(|e| {
    ApiError::invalid(format!("无法读取 {}：{e}", path.display()))
  })?;
  let mut content = String::new();
  file
    .take((limit + 1) as u64)
    .read_to_string(&mut content)
    .map_err(|e| {
      ApiError::invalid(format!("无法读取 {}：{e}", path.display()))
    })?;
  if content.len() > limit {
    return Err(
      ApiError::invalid(format!("{} 内容过长", path.display()))
        .into(),
    );
  }
  Ok(content)
}

impl ProtectCmd {
  fn request(self) -> CliResult<(Protection, ApplyFlags)> {
    Ok(match self {
      Self::Ssh {
        server,
        user,
        key_files,
        disable_password,
        flags,
      } => {
        if key_files.len() > 20 {
          return Err(
            ApiError::invalid("最多可纳管 20 把 SSH 公钥").into(),
          );
        }
        let public_keys = key_files
          .iter()
          .map(|path| {
            file_contents(path, 4096)
              .map(|key| key.trim().to_string())
          })
          .collect::<CliResult<Vec<_>>>()?;
        (
          Protection::Ssh {
            server,
            user,
            public_keys,
            disable_password,
          },
          flags,
        )
      }
      Self::Firewall {
        server,
        deny,
        flags,
      } => (Protection::Firewall { server, deny }, flags),
      Self::TailnetAcl { file, flags } => (
        Protection::TailnetAcl {
          policy: file_contents(&file, 256 * 1024)?,
        },
        flags,
      ),
      Self::ClosePublic { flags } => (Protection::ClosePublic, flags),
      Self::Isolate { service, flags } => {
        (Protection::Isolate { service }, flags)
      }
      Self::Unisolate { service, flags } => {
        (Protection::Unisolate { service }, flags)
      }
    })
  }
}

pub async fn run(
  client: &Client,
  command: ProtectCmd,
  json: bool,
) -> CliResult<()> {
  let (protection, mut flags) = command.request()?;
  if flags.apply && flags.confirm_within.is_none() {
    flags.confirm_within = Some("3m".into());
  }
  let req = ProtectionPlan {
    protection,
    note: flags.note.clone(),
  };
  let plan: Plan = client
    .post(
      crate::plan_cmd::brief_path("/api/plan", flags.brief).as_ref(),
      &req,
    )
    .await?;
  crate::commands::apply_prepared_plan(
    client, plan, flags, json, None,
  )
  .await
}

#[test]
fn protected_subcommands_keep_preview_and_armed_apply_flags() {
  let app = crate::command_paths::app();
  let (cli, _) = crate::command_paths::parse(
    &app,
    &["wharf", "ops", "protect", "close-public"],
  )
  .unwrap();
  assert!(
    matches!(cli.command, crate::Command::Protect { cmd: ProtectCmd::ClosePublic { flags } } if !flags.apply)
  );
  let (cli, _) = crate::command_paths::parse(
    &app,
    &[
      "wharf",
      "ops",
      "protect",
      "isolate",
      "app",
      "--apply",
      "--confirm-within",
      "60s",
    ],
  )
  .unwrap();
  assert!(
    matches!(cli.command, crate::Command::Protect { cmd: ProtectCmd::Isolate { flags, .. } } if flags.confirm_within.as_deref() == Some("60s"))
  );
}
