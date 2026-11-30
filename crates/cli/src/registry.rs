//! 私有镜像仓库凭据管理（`wharf ops registry`）。

use clap::Subcommand;
use serde_json::Value;
use wharf_api_types::{
  build::normalize_registry_host,
  view::{RegistryCredRequest, RegistryCredView},
};

use crate::{
  client::{CliResult, Client, seg},
  commands::out,
};

#[derive(Subcommand)]
pub enum RegistryCmd {
  /// 列出全部私有镜像仓库凭据。
  #[command(visible_alias = "ls")]
  List,
  /// 查看单个私有镜像仓库的凭据配置。
  Show {
    /// 仓库域名（如 `ghcr.io`、`docker.io`、`registry.example.com:5000`）。
    host: String,
  },
  /// 添加或更新私有镜像仓库凭据（绑定 Wharf 密钥，不传明文密码）。
  #[command(visible_alias = "add")]
  Set {
    /// 仓库域名（如 `ghcr.io`、`docker.io`、`registry.example.com:5000`）。
    host: String,
    /// 登录用户名。
    #[arg(long = "user", alias = "username")]
    user: String,
    /// 存放密码或访问令牌的 Wharf 密钥名。
    #[arg(long)]
    secret: String,
  },
  /// 移除私有镜像仓库凭据。
  Rm {
    /// 仓库域名。
    host: String,
  },
}

fn print_row(row: &RegistryCredView) {
  let state = if row.secret_exists {
    ""
  } else {
    "  [密钥缺失]"
  };
  println!(
    "{}  user={}  secret={}{}",
    row.host, row.username, row.secret, state
  );
}

pub async fn run(
  c: &Client,
  cmd: RegistryCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    RegistryCmd::List => {
      let rows: Vec<RegistryCredView> =
        c.get("/api/registries").await?;
      out(j, &rows, |rows| {
        if rows.is_empty() {
          println!("还没有配置私有镜像仓库凭据");
        }
        for row in rows {
          print_row(row);
        }
      });
      Ok(())
    }
    RegistryCmd::Show { host } => {
      let host = normalize_registry_host(&host)?;
      let row: RegistryCredView =
        c.get(&format!("/api/registries/{}", seg(&host))).await?;
      out(j, &row, print_row);
      Ok(())
    }
    RegistryCmd::Set { host, user, secret } => {
      let host = normalize_registry_host(&host)?;
      let req = RegistryCredRequest {
        username: user,
        secret,
      };
      let row: RegistryCredView = c
        .put(&format!("/api/registries/{}", seg(&host)), &req)
        .await?;
      out(j, &row, |row| {
        println!(
          "已配置镜像仓库 {} 凭据（user={}，secret={}）",
          row.host, row.username, row.secret
        );
      });
      Ok(())
    }
    RegistryCmd::Rm { host } => {
      let host = normalize_registry_host(&host)?;
      let res: Value =
        c.delete(&format!("/api/registries/{}", seg(&host))).await?;
      out(j, &res, |res| {
        if res["removed"].as_bool().unwrap_or(false) {
          println!("已移除镜像仓库 {host} 凭据");
        } else {
          println!("镜像仓库 {host} 没有配置凭据");
        }
      });
      Ok(())
    }
  }
}
