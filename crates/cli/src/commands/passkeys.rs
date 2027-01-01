//! 普通登录账号通行密钥（Passkey）只读查看与应急删除命令。

use clap::Subcommand;
use wharf_api_types::view::{PasskeyDeleteResult, PasskeyView};

use crate::{
  client::{CliResult, Client, seg},
  commands::{beijing_time, out},
};

#[derive(Subcommand)]
pub enum SsoUserPasskeyCmd {
  /// 列出指定普通登录账号已注册的通行密钥。
  List { username: String },
  /// 删除指定普通登录账号的一把通行密钥（设备遗失时由管理员应急清理）。
  Rm { username: String, id: String },
}

pub async fn run(
  c: &Client,
  cmd: SsoUserPasskeyCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    SsoUserPasskeyCmd::List { username } => {
      let u = username.trim().to_ascii_lowercase();
      let items: Vec<PasskeyView> = c
        .get(&format!("/api/sso/users/{}/passkeys", seg(&u)))
        .await?;
      out(j, &items, |rows| {
        if rows.is_empty() {
          println!("账号 {u} 还没有注册通行密钥");
          return;
        }
        for row in rows {
          let last = row
            .last_used_at
            .and_then(chrono::DateTime::from_timestamp_millis)
            .map(beijing_time)
            .unwrap_or_else(|| "未使用".into());
          let created =
            chrono::DateTime::from_timestamp_millis(row.created_at)
              .map(beijing_time)
              .unwrap_or_else(|| row.created_at.to_string());
          println!(
            "{}\t{}\t{}\t最近使用:{last}\t创建:{created}",
            row.id, row.name, row.rp_id
          );
        }
      });
      Ok(())
    }
    SsoUserPasskeyCmd::Rm { username, id } => {
      let u = username.trim().to_ascii_lowercase();
      let res: PasskeyDeleteResult = c
        .delete(&format!(
          "/api/sso/users/{}/passkeys/{}",
          seg(&u),
          seg(&id)
        ))
        .await?;
      out(j, &res, |r| {
        println!("已删除账号 {u} 的通行密钥 {}（{}）", r.name, r.id);
      });
      Ok(())
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use clap::Parser;

  #[test]
  fn parse_sso_user_passkey_subcommands() {
    let c1 = crate::Cli::try_parse_from([
      "wharf", "sso", "user", "passkey", "list", "alice",
    ])
    .unwrap();
    assert!(matches!(
      c1.command,
      crate::Command::Sso(crate::SsoCmd::User(
        crate::sso_ops::SsoUserCmd::Passkey(
          SsoUserPasskeyCmd::List { ref username }
        )
      )) if username == "alice"
    ));

    let c2 = crate::Cli::try_parse_from([
      "wharf",
      "sso",
      "user",
      "passkey",
      "rm",
      "alice",
      "pk_0123456789abcdef",
    ])
    .unwrap();
    assert!(matches!(
      c2.command,
      crate::Command::Sso(crate::SsoCmd::User(
        crate::sso_ops::SsoUserCmd::Passkey(
          SsoUserPasskeyCmd::Rm {
            ref username,
            ref id,
          }
        )
      )) if username == "alice" && id == "pk_0123456789abcdef"
    ));
  }
}
