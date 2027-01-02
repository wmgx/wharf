use super::super::backup::finish_task;
use super::super::cloud::cloud_plan;
use super::super::onboard::onboard;
use super::super::output::out;
use super::super::output::pretty;
use super::super::upgrade::upgrade_outdated;
use crate::ServerCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::ApiError;
use wharf_api_types::plan::ApplyResponse;
use wharf_api_types::view::JoinInfo;
use wharf_api_types::view::ServerView;

pub(super) async fn power(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Power { server, command } = cmd else {
    unreachable!()
  };
  use crate::PowerCmd;
  use wharf_api_types::cloud::{CloudAction, PowerAction};
  let (operation, flags) = match command {
    PowerCmd::Status => {
      let v: Value = c
        .get_timeout(
          &format!("/api/servers/{}/power", seg(&server)),
          Duration::from_secs(90),
        )
        .await?;
      print::json(&v);
      return Ok(());
    }
    PowerCmd::Start(flags) => (PowerAction::Start, flags),
    PowerCmd::Stop(flags) => (PowerAction::Stop, flags),
    PowerCmd::Reboot(flags) => (PowerAction::Reboot, flags),
  };
  cloud_plan(c, CloudAction::Power { server, operation }, flags, true)
    .await
}

pub(super) async fn rotate_key(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::RotateKey { name } = cmd else {
    unreachable!()
  };
  let view: wharf_api_types::view::AgentKeyRotation = c
    .post(
      &format!("/api/servers/{}/rotate-key", seg(&name)),
      &json!({}),
    )
    .await?;
  out(j, &view, pretty);
  Ok(())
}

pub(super) async fn list(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::List(filters) = cmd else {
    unreachable!()
  };
  let mut v: Vec<ServerView> = c.get(&filters.path()).await?;
  for server in &mut v {
    wharf_api_types::filter_note(
      &mut server.note,
      &mut server.has_sealed_note,
      false,
    );
  }
  out(j, &v, |v| {
    for s in v {
      println!(
        "{:<10} {}  公网 {}{}",
        s.name,
        if !s.joined {
          "未加入"
        } else if s.online {
          "在线"
        } else {
          "离线"
        },
        s.public_ip.as_deref().unwrap_or("-"),
        if s.agent_outdated {
          "  agent 可升级"
        } else {
          ""
        }
      );
    }
  });
  Ok(())
}

pub(super) async fn show(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Show { name } = cmd else {
    unreachable!()
  };
  let mut v: ServerView =
    c.get(&format!("/api/servers/{}", seg(&name))).await?;
  wharf_api_types::filter_note(
    &mut v.note,
    &mut v.has_sealed_note,
    false,
  );
  out(j, &v, crate::top::show_server);
  Ok(())
}

pub(super) async fn add(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Add {
    name,
    rejoin,
    core_url,
    agent_image,
  } = cmd
  else {
    unreachable!()
  };
  let v: JoinInfo = c
    .post(
      "/api/servers",
      &json!({
        "name": name,
        "rejoin": rejoin,
        "core_url": core_url,
        "agent_image": agent_image,
      }),
    )
    .await?;
  out(j, &v, |v| {
    println!(
      "已登记服务器 {}。在这台机器上执行下面任一命令加入（凭据 {} 前有效，只能用一次）：",
      v.server,
      v.expires_at
        .with_timezone(&chrono::Local)
        .format("%m-%d %H:%M")
    );
    for (kind, cmd) in &v.commands {
      println!("\n[{kind}]\n{cmd}");
    }
  });
  Ok(())
}

pub(super) async fn onboard_server(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Onboard {
    name,
    copy_from,
    network,
    wait_online,
    apply,
  } = cmd
  else {
    unreachable!()
  };
  onboard(
    c,
    &name,
    &copy_from,
    network.as_deref(),
    wait_online,
    apply,
    j,
  )
  .await
}

pub(super) async fn rename(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Rename { name, to } = cmd else {
    unreachable!()
  };
  let value: Value = c
    .put(&format!("/api/servers/{}", seg(&name)), &json!({"to":to}))
    .await?;
  out(j, &value, |_| println!("服务器 {name} 已改名为 {to}"));
  Ok(())
}

pub(super) async fn rm(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Rm { name, force, apply } = cmd else {
    unreachable!()
  };
  let suffix = match (force, apply) {
    (true, true) => format!("?force=true&confirm={}", seg(&name)),
    (true, false) => "?force=true".into(),
    _ => String::new(),
  };
  let value: Value = c
    .delete(&format!("/api/servers/{}{suffix}", seg(&name)))
    .await?;
  out(j, &value, |value| {
    if force && !apply {
      println!("退役预览 {name}：撤销 agent 接入，保留配置和历史。");
      if let Some(references) = value["references"].as_array() {
        for reference in references.iter().filter_map(Value::as_str) {
          println!("  {reference}");
        }
      }
      println!("确认后运行 wharf server rm {name} --force --apply");
    } else if force {
      println!("服务器 {name} 已退役，配置与历史已保留");
    } else {
      println!("已删除服务器 {name}");
    }
  });
  Ok(())
}

pub(super) async fn upgrade_server(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Upgrade { name, all } = cmd else {
    unreachable!()
  };
  match (name, all) {
    (Some(name), _) => {
      let r: ApplyResponse = c
        .post(
          &format!("/api/servers/{}/upgrade", seg(&name)),
          &json!({}),
        )
        .await?;
      finish_task(c, &r.run_id, true, j).await
    }
    (None, true) => upgrade_outdated(c, j).await,
    (None, false) => Err(
      ApiError::invalid("给出服务器名，或者用 --all")
        .suggest("wharf server upgrade --all")
        .into(),
    ),
  }
}

pub(super) async fn prune(
  c: &Client,
  cmd: ServerCmd,
  j: bool,
) -> CliResult<()> {
  let ServerCmd::Prune {
    name,
    dry_run,
    keep_days,
    only,
    restore_days,
  } = cmd
  else {
    unreachable!()
  };
  crate::server::prune(
    c,
    &name,
    crate::server::PruneOpts {
      dry_run,
      keep_days,
      only,
      restore_days,
    },
    j,
  )
  .await
}
