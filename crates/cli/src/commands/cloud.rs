use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{ApiError, plan::Plan};

use super::{
  output::{out, pretty},
  plan_apply::apply_prepared_plan,
};
use crate::{
  ApplyFlags,
  client::{CliResult, Client, seg},
  print,
};

// ACCOUNTS / SECRETS / TOKENS

pub(super) async fn cloud(
  c: &Client,
  cmd: crate::CloudCmd,
  j: bool,
) -> CliResult<()> {
  use crate::CloudCmd;
  use wharf_api_types::cloud::{
    CloudAction, CloudInventory, CloudOptions,
  };
  let timeout = Duration::from_secs(120);
  let (cloud, flags) = match cmd {
    CloudCmd::List { account } => {
      let v: CloudInventory = c
        .get_timeout(
          &format!("/api/accounts/{}/cloud", seg(&account)),
          timeout,
        )
        .await?;
      out(j, &v, pretty);
      return Ok(());
    }
    CloudCmd::Options { account, zone } => {
      let mut path =
        format!("/api/accounts/{}/cloud/options", seg(&account));
      if let Some(zone) = zone {
        path.push_str(&format!("?zone={}", seg(&zone)));
      }
      let v: CloudOptions = c.get_timeout(&path, timeout).await?;
      out(j, &v, pretty);
      return Ok(());
    }
    CloudCmd::Create {
      account,
      name,
      zone,
      machine_type,
      subnet,
      flags,
    } => (
      CloudAction::Create {
        account,
        name,
        zone,
        machine_type,
        subnet,
      },
      flags,
    ),
    CloudCmd::RotateIp {
      account,
      instance,
      zone,
      address,
      flags,
    } => (
      CloudAction::RotateIp {
        account,
        instance,
        zone,
        address,
      },
      flags,
    ),
  };
  cloud_plan(c, cloud, flags, j).await
}

pub(super) async fn cloud_plan(
  c: &Client,
  cloud: wharf_api_types::cloud::CloudAction,
  flags: ApplyFlags,
  j: bool,
) -> CliResult<()> {
  let timeout = Duration::from_secs(120);
  let plan: Plan = c
    .post_timeout(
      crate::plan_cmd::brief_path("/api/plan", flags.brief).as_ref(),
      &wharf_api_types::cloud::CloudPlan {
        cloud,
        note: flags.note.clone(),
      },
      timeout,
    )
    .await?;
  apply_prepared_plan(c, plan, flags, j, None).await
}

pub(super) async fn firewall(
  c: &Client,
  server: String,
  command: crate::FirewallCmd,
) -> CliResult<()> {
  use crate::FirewallCmd;
  use wharf_api_types::cloud::{CloudAction, FirewallRule};
  let list = || async {
    c.get_timeout::<Value>(
      &format!("/api/servers/{}/firewall", seg(&server)),
      Duration::from_secs(120),
    )
    .await
  };
  let rollback = matches!(command, FirewallCmd::Rollback { .. });
  let (rule, args) = match command {
    FirewallCmd::List => {
      print::json(&list().await?);
      return Ok(());
    }
    FirewallCmd::Confirm { run_id }
    | FirewallCmd::Rollback { run_id } => {
      let v: Value = c
        .post(
          &format!("/api/runs/{}/firewall", seg(&run_id)),
          &json!({"server":server,"rollback":rollback}),
        )
        .await?;
      print::json(&v);
      return Ok(());
    }
    FirewallCmd::Rm { rule, group, flags } => {
      return cloud_plan(
        c,
        CloudAction::Firewall {
          server,
          group,
          rule: Some(rule),
          value: None,
        },
        flags,
        true,
      )
      .await;
    }
    FirewallCmd::Add(args) => (None, args),
    FirewallCmd::Edit { rule, args } => (Some(rule), args),
  };
  let mut group = args.group;
  let mut value = if let Some(choice) = &rule {
    let data = list().await?;
    let (owner, row) = data["groups"]
      .as_array()
      .into_iter()
      .flatten()
      .find_map(|g| {
        let row = g["rules"]
          .as_array()?
          .iter()
          .find(|r| r["choice"] == *choice)?;
        Some((g["choice"].as_str()?, row))
      })
      .ok_or_else(|| {
        ApiError::invalid("没有找到所选规则").with_hint(format!(
          "请重新运行 wharf server firewall {server} list"
        ))
      })?;
    if let Some(reason) = row["edit_error"].as_str() {
      return Err(
        ApiError::invalid(reason).with_hint("请在控制台处理").into(),
      );
    }
    group.get_or_insert_with(|| owner.into());
    FirewallRule {
      proto: row["proto"].as_str().unwrap_or_default().into(),
      ports: row["ports"].as_str().unwrap_or_default().into(),
      policy: row["policy"].as_str().unwrap_or_default().into(),
      source: row["source"].as_str().unwrap_or_default().into(),
      description: row["description"]
        .as_str()
        .unwrap_or_default()
        .into(),
      priority: row["priority"]
        .as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| ApiError::invalid("优先级无效"))?,
    }
  } else {
    FirewallRule {
      proto: "tcp".into(),
      ports: String::new(),
      policy: "allow".into(),
      source: String::new(),
      description: String::new(),
      priority: 100,
    }
  };
  value.proto = args.protocol.unwrap_or(value.proto);
  value.ports = args.port.unwrap_or(value.ports);
  value.source = args.source.unwrap_or(value.source);
  value.description = args.description.unwrap_or(value.description);
  value.priority = args.priority.unwrap_or(value.priority);
  value.policy = args.policy.unwrap_or(value.policy);
  if value.source.is_empty()
    || value.proto != "all" && value.ports.is_empty()
  {
    return Err(
      ApiError::invalid("请指定来源和端口")
        .with_hint("使用 --source 指定来源，--port 指定端口或范围")
        .into(),
    );
  }
  cloud_plan(
    c,
    CloudAction::Firewall {
      server,
      group,
      rule,
      value: Some(value),
    },
    args.flags,
    true,
  )
  .await
}
