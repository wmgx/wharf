use std::{path::PathBuf, time::Duration};

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError, task_runtime::Spec, view::ScriptRuntime,
};

use crate::{
  client::{CliResult, Client, seg},
  commands::{out, pretty},
};

#[derive(clap::Subcommand)]
pub enum RuntimeCmd {
  /// 列出定义、版本、构建状态和在用任务。
  #[command(alias = "list")]
  Ls,
  /// 创建或替换定义，文件中填写 lang、base、deps 和 apt。
  Set {
    name: String,
    /// 运行环境定义的 JSON 文件。
    #[arg(long)]
    file: PathBuf,
    /// 新建时为 0，替换时传入清单中的版本。
    #[arg(long, default_value_t = 0)]
    if_version: i64,
  },
  /// 在指定服务器上构建或重打镜像。
  Build {
    name: String,
    #[arg(long)]
    server: String,
  },
  /// 删除未被任务引用的自定义环境及其构建镜像。
  Rm {
    name: String,
    #[arg(long)]
    if_version: i64,
    /// 再次输入运行环境名称。
    #[arg(long)]
    confirm: String,
  },
}

pub(super) async fn language(
  c: &Client,
  name: &str,
) -> CliResult<ScriptRuntime> {
  let rows: Vec<Value> = c.get("/api/task-runtimes").await?;
  let row = rows
    .iter()
    .find(|r| r["name"] == name && r["built_in"] == false)
    .ok_or_else(|| {
      ApiError::not_found(format!("自定义运行环境 {name} 不存在"))
    })?;
  Ok(
    serde_json::from_value(row["spec"]["lang"].clone())
      .map_err(anyhow::Error::from)?,
  )
}

pub(super) async fn run(
  c: &Client,
  cmd: RuntimeCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    RuntimeCmd::Ls => {
      let rows: Vec<Value> = c.get("/api/task-runtimes").await?;
      out(j, &rows, pretty);
    }
    RuntimeCmd::Set {
      name,
      file,
      if_version,
    } => {
      let data = std::fs::read(file)
        .map_err(|_| ApiError::invalid("读取运行环境定义失败"))?;
      let spec: Spec = serde_json::from_slice(&data)
        .map_err(|_| ApiError::invalid("运行环境定义格式无效"))?;
      spec.validate()?;
      let _: () = c
        .put(
          &format!("/api/task-runtimes/{}", seg(&name)),
          &json!({"spec":spec,"version":if_version}),
        )
        .await?;
      out(j, &json!({"name":name}), |_| {
        println!("已保存运行环境 {name}")
      });
    }
    RuntimeCmd::Build { name, server } => {
      let _: () = c
        .post_timeout(
          &format!(
            "/api/task-runtimes/{}/build/{}",
            seg(&name),
            seg(&server)
          ),
          &json!({}),
          Duration::from_secs(21 * 60),
        )
        .await?;
      out(j, &json!({"name":name,"server":server}), |_| {
        println!("{name} 已在 {server} 构建")
      });
    }
    RuntimeCmd::Rm {
      name,
      if_version,
      confirm,
    } => {
      let _: () = c
        .delete(&format!(
          "/api/task-runtimes/{}?version={if_version}&confirm={}",
          seg(&name),
          seg(&confirm)
        ))
        .await?;
      out(j, &json!({"name":name}), |_| {
        println!("已删除运行环境 {name}")
      });
    }
  }
  Ok(())
}
