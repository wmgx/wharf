//! 声明式服务关联（`wharf service link`）：增删改查 `ServiceSpec.links`。
//! 仅用于依赖视图与迁移/改名/删除提醒，不改变启停顺序，修改走配置快路不重建容器。

use schemars::JsonSchema;
use serde::Serialize;
use wharf_api_types::{
  ApiError,
  spec::{
    Change, normalize_service_link_note, validate_service_links,
  },
  validate_name,
  view::ServiceView,
};

use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  commands::{changes, out},
};

#[derive(clap::Args)]
#[command(subcommand_precedence_over_arg = true)]
pub struct ServiceLinkArgs {
  /// 服务名（省略子命令时查看该服务声明的关联）。
  pub name: Option<String>,
  #[command(subcommand)]
  pub command: Option<ServiceLinkCmd>,
}

#[derive(clap::Subcommand)]
pub enum ServiceLinkCmd {
  /// 查看服务声明的关联及备注。
  List { name: String },
  /// 新增或更新声明式服务关联（不重建容器）。
  Add {
    /// 当前服务名。
    name: String,
    /// 关联的目标服务名。
    target: String,
    /// 关联备注（单行，最多 200 字，例如“管理面板 SQLite 里填的上游地址”）。
    #[arg(long, short = 'm', visible_alias = "remark")]
    desc: Option<String>,
    #[command(flatten)]
    apply: ApplyFlags,
  },
  /// 移除一条声明式服务关联（不重建容器）。
  Rm {
    /// 当前服务名。
    name: String,
    /// 要移除的目标服务名。
    target: String,
    #[command(flatten)]
    apply: ApplyFlags,
  },
}

/// 单条服务关联输出项（兼容 `--json`、`--fields`、`-q`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ServiceLinkEntry {
  /// 关联的目标服务名。
  pub name: String,
  /// 关联备注。
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub note: String,
}

pub async fn run(
  c: &Client,
  args: ServiceLinkArgs,
  j: bool,
) -> CliResult<()> {
  match args.command {
    Some(ServiceLinkCmd::List { name }) => list(c, &name, j).await,
    Some(ServiceLinkCmd::Add {
      name,
      target,
      desc,
      apply,
    }) => {
      add(c, name, target, desc.unwrap_or_default(), apply, j).await
    }
    Some(ServiceLinkCmd::Rm {
      name,
      target,
      apply,
    }) => rm(c, name, target, apply, j).await,
    None => {
      let name = args.name.ok_or_else(|| {
        ApiError::invalid("需要指定服务名或子命令（list / add / rm）")
          .with_hint(
            "例：wharf service link list <服务> 或 wharf service link add <服务> <目标> -m \"...\"",
          )
      })?;
      list(c, &name, j).await
    }
  }
}

async fn list(c: &Client, name: &str, j: bool) -> CliResult<()> {
  let view: ServiceView =
    c.get(&format!("/api/services/{}", seg(name))).await?;
  let entries: Vec<ServiceLinkEntry> = view
    .spec
    .links
    .into_iter()
    .map(|(target, note)| ServiceLinkEntry { name: target, note })
    .collect();
  out(j, &entries, |rows| {
    if rows.is_empty() {
      println!("服务 {name} 暂无声明关联");
      return;
    }
    for row in rows {
      if row.note.is_empty() {
        println!("{}", row.name);
      } else {
        println!("{}  {}", row.name, row.note);
      }
    }
  });
  Ok(())
}

async fn add(
  c: &Client,
  name: String,
  target: String,
  desc: String,
  apply: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  validate_name("服务", &target)?;
  if target == name {
    return Err(
      ApiError::invalid(format!("服务 {name} 不能关联自己"))
        .with_hint("填写其他服务名")
        .into(),
    );
  }
  let note = normalize_service_link_note(&desc)?;
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  spec.links.insert(target, note);
  validate_service_links(&name, &spec.links)?;
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

async fn rm(
  c: &Client,
  name: String,
  target: String,
  apply: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  validate_name("服务", &target)?;
  let mut spec = c
    .get::<ServiceView>(&format!("/api/services/{}", seg(&name)))
    .await?
    .spec;
  if spec.links.remove(&target).is_none() {
    return Err(
      ApiError::not_found(format!("服务 {name} 未声明关联 {target}"))
        .with_hint(format!(
          "用 wharf service link list {name} 查看已有声明关联"
        ))
        .into(),
    );
  }
  changes(
    c,
    vec![Change::UpsertService {
      no_defaults: false,
      pins: None,
      commit: None,
      migrate: None,
      name,
      spec,
      adopt: None,
    }],
    apply,
    j,
  )
  .await
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{Command, ServiceCmd, command_paths};

  #[test]
  fn service_link_cli_parses_list_add_rm_without_flag_conflicts() {
    let mut app = command_paths::app();
    app.build();

    let (cli, _) = command_paths::parse(
      &app,
      &["wharf", "service", "link", "panel"],
    )
    .unwrap();
    match cli.command {
      Command::Service {
        cmd: ServiceCmd::Link(args),
      } => {
        assert_eq!(args.name.as_deref(), Some("panel"));
        assert!(args.command.is_none());
      }
      _ => panic!("expected service link"),
    }

    let (cli, _) = command_paths::parse(
      &app,
      &[
        "wharf",
        "service",
        "link",
        "add",
        "panel",
        "upstream",
        "-m",
        "管理面板 SQLite 上游",
        "--note",
        "记录关联",
        "--apply",
      ],
    )
    .unwrap();
    match cli.command {
      Command::Service {
        cmd:
          ServiceCmd::Link(ServiceLinkArgs {
            command:
              Some(ServiceLinkCmd::Add {
                name,
                target,
                desc,
                apply,
              }),
            ..
          }),
      } => {
        assert_eq!(name, "panel");
        assert_eq!(target, "upstream");
        assert_eq!(desc.as_deref(), Some("管理面板 SQLite 上游"));
        assert_eq!(apply.note.as_deref(), Some("记录关联"));
        assert!(apply.apply);
      }
      _ => panic!("expected service link add"),
    }

    let (cli, _) = command_paths::parse(
      &app,
      &[
        "wharf", "service", "link", "rm", "panel", "upstream",
        "--apply",
      ],
    )
    .unwrap();
    match cli.command {
      Command::Service {
        cmd:
          ServiceCmd::Link(ServiceLinkArgs {
            command:
              Some(ServiceLinkCmd::Rm {
                name,
                target,
                apply,
              }),
            ..
          }),
      } => {
        assert_eq!(name, "panel");
        assert_eq!(target, "upstream");
        assert!(apply.apply);
      }
      _ => panic!("expected service link rm"),
    }

    let described =
      crate::describe::commands(&["service".into(), "link".into()]);
    let entries = described["commands"].as_array().unwrap();
    let find = |cmd: &str| {
      entries
        .iter()
        .find(|row| row["command"] == cmd)
        .unwrap_or_else(|| panic!("missing {cmd}"))
    };
    assert_eq!(find("wharf service link")["effect"], "read");
    assert_eq!(find("wharf service link")["returns"], "service_link");
    assert_eq!(find("wharf service link list")["effect"], "read");
    assert_eq!(
      find("wharf service link list")["returns"],
      "service_link"
    );
    assert_eq!(find("wharf service link add")["effect"], "plan");
    assert_eq!(find("wharf service link add")["returns"], "plan");
    assert_eq!(find("wharf service link rm")["effect"], "plan");
    assert_eq!(find("wharf service link rm")["returns"], "plan");
  }
}
