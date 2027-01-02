//! `wharf ops core rekey`：控制面主密钥（`secrets.key`）在线轮换、状态查看与旧密钥清理。

use std::{io::IsTerminal, path::PathBuf};

use clap::Args;
use wharf_api_types::{
  ApiError,
  agent::OneTimeSecret,
  view::{
    CoreRekeyPurgeRequest, CoreRekeyPurgeResult, CoreRekeyRequest,
    CoreRekeyResult, CoreRekeyStatusView,
  },
};

use crate::{
  client::{CliResult, Client},
  commands::out,
};

const CONFIRM_REKEY: &str = "core/rekey";

#[derive(Args)]
pub struct RekeyArgs {
  /// 查看当前主密钥指纹、上次轮换时间与旧主密钥保留状态。
  #[arg(
    long,
    conflicts_with_all = [
      "confirm",
      "password_file",
      "keep_prev_hours",
      "skip_snapshot",
      "purge_prev",
      "prune_old_snapshots"
    ]
  )]
  pub status: bool,
  /// 显式确认串（轮换填 core/rekey，清理旧密钥填 core/rekey/purge-prev）。
  #[arg(long)]
  confirm: Option<String>,
  /// 从文件读取控制面管理员登录密码。
  #[arg(long, conflicts_with = "purge_prev")]
  password_file: Option<PathBuf>,
  /// 旧主密钥（secrets.key.prev）保留时长（小时，0 表示不保留，默认 168）。
  #[arg(
    long,
    conflicts_with = "purge_prev",
    value_parser = clap::value_parser!(u16).range(0..=720)
  )]
  keep_prev_hours: Option<u16>,
  /// 跳过轮换前自动创建的本机数据库热快照。
  #[arg(long, conflicts_with = "purge_prev")]
  skip_snapshot: bool,
  /// 立即销毁暂存的旧主密钥文件 secrets.key.prev。
  #[arg(long)]
  purge_prev: bool,
  /// 配合 --purge-prev 一并删除旧主密钥加密的本机热快照。
  #[arg(long, requires = "purge_prev")]
  prune_old_snapshots: bool,
}

impl RekeyArgs {
  fn read_password(&self) -> CliResult<OneTimeSecret> {
    let value = if let Some(path) = &self.password_file {
      let mut text = crate::bundle::read(path, 64 * 1024)?;
      if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
          text.pop();
        }
      }
      text
    } else {
      if !std::io::stdin().is_terminal() {
        return Err(
          ApiError::invalid("需要终端输入控制面管理员登录密码")
            .with_hint("非交互环境请通过 --password-file <路径> 传入")
            .into(),
        );
      }
      rpassword::prompt_password("控制面管理员登录密码：")
        .map_err(anyhow::Error::from)?
    };
    if value.is_empty()
      || value.len() > 64 * 1024
      || value.contains(['\r', '\n', '\0'])
    {
      return Err(
        ApiError::invalid("管理员登录密码格式不合法").into(),
      );
    }
    Ok(OneTimeSecret(value))
  }
}

pub async fn run(
  c: &Client,
  args: RekeyArgs,
  j: bool,
) -> CliResult<()> {
  if args.status {
    let view: CoreRekeyStatusView = c.get("/api/core/rekey").await?;
    out(j, &view, |v| {
      println!("当前主密钥指纹：{}", v.key_fingerprint);
      match v.last_rotated_at {
        Some(at) => println!("上次轮换时间：{}", at.to_rfc3339()),
        None => println!("上次轮换时间：从未轮换"),
      }
      if v.has_previous_key {
        let prev_fp =
          v.previous_key_fingerprint.as_deref().unwrap_or("未知");
        match v.previous_expires_at {
          Some(at) => println!(
            "旧主密钥副本：存在（指纹 {prev_fp}，保留至 {}）",
            at.to_rfc3339()
          ),
          None => println!("旧主密钥副本：存在（指纹 {prev_fp}）"),
        }
      } else {
        println!("旧主密钥副本：无");
      }
      println!("旧主密钥热快照：{} 份", v.old_key_snapshots);
      println!(
        "控制面异地备份：{}",
        if v.backup_configured {
          "已配置"
        } else {
          "未配置"
        }
      );
    });
    return Ok(());
  }

  if args.purge_prev {
    let req = CoreRekeyPurgeRequest {
      confirm: args.confirm.unwrap_or_default(),
      prune_old_snapshots: args.prune_old_snapshots,
    };
    let res: CoreRekeyPurgeResult =
      c.post("/api/core/rekey/purge-prev", &req).await?;
    out(j, &res, |r| {
      println!(
        "旧主密钥副本（secrets.key.prev）：{}",
        if r.removed_prev_key {
          "已清零并删除"
        } else {
          "不存在"
        }
      );
      if !r.removed_snapshots.is_empty() {
        println!(
          "已清理旧主密钥热快照（{} 份）：{}",
          r.removed_snapshots.len(),
          r.removed_snapshots.join("、")
        );
      }
    });
    return Ok(());
  }

  // 未传正确确认串时不触发密码提示，直接交由控制面返回 ConfirmRequired（退出码 2）。
  let password = if args.confirm.as_deref() == Some(CONFIRM_REKEY) {
    Some(args.read_password()?)
  } else {
    None
  };
  let req = CoreRekeyRequest {
    confirm: args.confirm.unwrap_or_default(),
    password,
    skip_snapshot: args.skip_snapshot,
    keep_prev_hours: args.keep_prev_hours,
  };
  let res: CoreRekeyResult = c.post("/api/core/rekey", &req).await?;
  out(j, &res, |r| {
    println!(
      "已轮换控制面主密钥：{} → {}",
      r.old_key_fingerprint, r.new_key_fingerprint
    );
    println!(
      "重加密记录：共 {} 条（secrets {}、secrets.prev {}、app_accounts {}、accounts {}、settings {}、admin_totp {}、sso_users_totp {}）",
      r.total_reencrypted,
      r.reencrypted.secrets,
      r.reencrypted.secrets_prev,
      r.reencrypted.app_accounts,
      r.reencrypted.accounts,
      r.reencrypted.settings,
      r.reencrypted.admin_totp,
      r.reencrypted.sso_users_totp
    );
    match (&r.snapshot_id, r.prev_expires_at) {
      (Some(snap), Some(exp)) => println!(
        "轮换前热快照：{snap}（旧主密钥暂存至 {}）",
        exp.to_rfc3339()
      ),
      (Some(snap), None) => {
        println!("轮换前热快照：{snap}（未保留旧主密钥副本）")
      }
      (None, Some(exp)) => println!(
        "轮换前热快照：已跳过（旧主密钥暂存至 {}）",
        exp.to_rfc3339()
      ),
      (None, None) => {
        println!("轮换前热快照：已跳过（未保留旧主密钥副本）")
      }
    }
    if !r.next_steps.is_empty() {
      println!("后续建议：");
      for step in &r.next_steps {
        println!("  - {step}");
      }
    }
  });
  Ok(())
}
