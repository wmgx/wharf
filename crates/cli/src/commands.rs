//! 各子命令的实现。

#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use serde_json::Value;
use serde_json::json;
use wharf_api_types::{
  ApiError,
  spec::{Change, PathRoute, PortSpec},
  view::{DataView, GatewayView, NetworkView, RouteView},
};

use crate::{
  ApplyFlags, Cli, Command, ServiceCmd,
  client::{CliError, CliResult, Client, seg},
  fleet, print,
};

mod account;
mod auth;
mod backup;
mod cloud;
mod core_cmd;
pub(crate) mod diff;
mod egress;
pub(crate) mod entry_protection;
mod gateway;
pub(crate) mod ip_acl;
pub(crate) mod list_edits;
mod logs;
mod misc;
mod notify;
mod onboard;
mod output;
pub(crate) mod passkeys;
mod plan_apply;
pub(crate) mod plan_target;
mod route;
pub(crate) mod route_advanced;
pub(crate) mod route_explain;
pub(crate) mod route_inject;
pub(crate) mod route_rules;
mod run;
mod secret;
mod server;
mod service;
pub(crate) mod service_link;
mod sso;
pub(crate) mod up;
mod upgrade;
pub(crate) mod verify;
pub(crate) mod waste;

use account::account;
pub(crate) use account::{
  AliyunConnectCommand, CloudCheck, CloudConnectCommand,
  CloudConnected, CloudLevel, CloudShellCommand, print_sso_test,
};
use auth::login;
use backup::backup;
pub(crate) use backup::finish_task;
use gateway::gateway;
pub(crate) use logs::{follow_logs, show_logs};
pub(crate) use onboard::parse_server_mapping;
pub(crate) use output::{
  beijing_time, fmt_ms, out, out_quiet, pretty,
};
pub(crate) use plan_apply::{
  PlanRun, apply_prepared_plan, run_prepared_plan, wait_run,
};
pub(crate) use route::parse_path_route;
use route::route;
pub(crate) use run::changes;
use run::{run_cmd, shell_log};
use secret::secret;
use server::server;
pub(crate) use service::{
  dir_name, pick_server, reconcile_source_switch,
};
use service::{parse_port, service};
use upgrade::upgrade;

pub async fn run(cli: Cli) -> CliResult<()> {
  let j = cli.json;
  match cli.command {
    Command::Ssh(args) => crate::ssh::run(args, cli.url, cli.token, j).await,
    Command::Login {
      url,
      core_key,
      token_file,
      token_cmd,
      browser,
      name,
      perms,
      scope,
      expires,
      from,
      services,
      max_uses,
    } => {
      if browser {
        crate::device_login::run(
          crate::device_login::BrowserLoginArgs {
            url,
            core_key,
            name,
            perms,
            scope,
            expires,
            from,
            services,
            max_uses,
          },
          j,
        )
        .await
      } else {
        let key = core_key.ok_or_else(|| {
          ApiError::invalid("需要 --core-key，或改用 --browser 登录")
        })?;
        login(url, key, token_file, token_cmd, j).await
      }
    }
    Command::Schema { resource, paths, command_query } => crate::schema::run(&resource, command_query, paths, j),
    Command::Validate { file } => {
      let v = fleet::validate(&file);
      out(j, &v, |v| {
        let list = |k: &str| -> Vec<String> {
          v[k]
            .as_array()
            .map(|a| {
              a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
            })
            .unwrap_or_default()
        };
        for e in list("errors") {
          println!("错误：{e}");
        }
        for w in list("warnings") {
          println!("提醒：{w}");
        }
        if v["ok"] == true {
          println!(
            "{} 没有问题（{}）",
            v["file"].as_str().unwrap_or_default(),
            if v["kind"] == "partial" {
              "局部文件"
            } else {
              "完整状态"
            }
          );
        }
      });
      if v["ok"] == true {
        Ok(())
      } else {
        Err(CliError::Exit(1))
      }
    }
    Command::Commands { changes: true, .. } => {
      crate::selfcmd::command_changes(j)
    }
    Command::Edit { target } => crate::edit::run(cli.url, cli.token, &target, j).await,
    Command::Commands { prefix, usable: true, .. } => {
      let c = Client::new(cli.url, cli.token).await?;
      let me = c.get("/api/whoami").await?;
      print::json(&crate::describe::usable(&prefix, &me));
      Ok(())
    }
    Command::Commands { prefix, .. } => {
      let all = crate::describe::commands(&[]);
      crate::selfcmd::save_snapshot(&all);
      // 紧凑输出：全部命令有上百条，省掉缩进能少一半多的字符。
      let output = if prefix.is_empty() { all } else { crate::describe::commands(&prefix) };
      if j {
        print::json(&output);
      } else {
        println!("{output}");
      }
      Ok(())
    }
    Command::Deploy { dir, name, port, add_port, build, detect_only: true, .. } => {
      let name = match name { Some(name) => name, None => dir_name(&dir)? };
      let port = port.first().or_else(|| add_port.first()).map(|p| parse_port(p)).transpose()?.and_then(|p| p.container);
      crate::deploy::detect_only(&dir, &name, &build, port, j)
    }
    Command::Up(args) if args.init && args.from.is_none() => {
      up::run_init_offline(&args.dir, j)
    }
    Command::Token(cmd) => {
      crate::token::run(cmd, cli.url, cli.token, j).await
    }
    Command::Service(ServiceCmd::Logs { names, container: Some(_), .. }) if names.len() > 1 => {
      Err(ApiError::invalid("--container 只能用于单个服务").into())
    }
    Command::Service(ServiceCmd::Logs { follow: true, .. }) if j => {
      Err(ApiError::invalid("--json 需要一次性输出，跟随日志请去掉 --json 或 --follow").into())
    }
    Command::Service(ServiceCmd::Logs { names, follow: true, .. })
      if names.len() > 1 =>
    {
      Err(ApiError::invalid(
        "多服务合看不支持 -f，用 --since 看最近的日志，或单个服务用 -f",
      ).into())
    }
    Command::Shell(args) => {
      crate::shell_tty::run(args, cli.url, cli.token, j).await
    }
    command => {
      let pinned = matches!(&command, Command::Core(cmd) if !matches!(
        cmd,
        crate::CoreCmd::Status
          | crate::CoreCmd::Key
          | crate::CoreCmd::Addresses
          | crate::CoreCmd::Logs(_)
          | crate::CoreCmd::Rekey(crate::core_rekey::RekeyArgs {
            status: true,
            ..
          })
      ));
      let c = if pinned {
        // 操作控制面实例时须区分持有同一公钥的源端与目标端。
        Client::with_key(cli.url, cli.token, None).await?
      } else {
        Client::new(cli.url, cli.token).await?
      };
      dispatch(&c, command, j).await
    }
  }
}

// 分发包含许多异步分支。让调用方只持有指针，避免在进程启动时复制大状态。
fn dispatch(
  c: &Client,
  command: Command,
  j: bool,
) -> impl std::future::Future<Output = CliResult<()>> + '_ {
  Box::pin(dispatch_command(c, command, j))
}

async fn dispatch_command(
  c: &Client,
  command: Command,
  j: bool,
) -> CliResult<()> {
  match command {
    Command::Protect { cmd } => {
      crate::protection::run(c, cmd, j).await
    }
    Command::Forget { kind, name, flags } => {
      let mut req =
        json!({"force_remove": {"kind": kind, "name": name}});
      if let Some(note) = &flags.note {
        req["note"] = json!(note);
      }
      let plan = c
        .post(
          crate::plan_cmd::brief_path("/api/plan", flags.brief)
            .as_ref(),
          &req,
        )
        .await?;
      apply_prepared_plan(c, plan, flags, j, None).await
    }
    Command::Login { .. }
    | Command::Ssh(_)
    | Command::Schema { .. }
    | Command::Validate { .. }
    | Command::Token(_) => unreachable!(),
    Command::Sso(cmd) => Box::pin(sso::sso(c, cmd, j)).await,
    cmd @ Command::Status { .. } => misc::status(c, cmd, j).await,
    Command::Brief(args) => crate::brief::run(c, args, j).await,
    Command::Note(args) => crate::note::run_global(c, args, j).await,
    Command::Kb(cmd) => crate::knowledge::run(c, cmd, j).await,
    Command::Recipe(cmd) => crate::recipe::run(c, cmd, j).await,
    Command::PubSvc(cmd) => {
      crate::public_service::run(c, cmd, j).await
    }
    Command::Up(args) => up::run(c, args, j).await,
    Command::Verify(args) => verify::run(c, args, j).await,
    cmd @ Command::Deploy { .. } => {
      Box::pin(misc::deploy_dir(c, cmd, j)).await
    }
    Command::Data { cmd: Some(cmd) } => match cmd {
      crate::DataCmd::Cleanup(args) => {
        crate::data_cleanup::run(c, args, j).await
      }
      crate::DataCmd::Push { common, apply } => {
        crate::data_sync::run(c, common, Some(apply), false, j).await
      }
      crate::DataCmd::Pull {
        common,
        sqlite_safe,
      } => {
        crate::data_sync::run(c, common, None, sqlite_safe, j).await
      }
    },
    Command::Data { cmd: None } => {
      let v: DataView = c.get("/api/data").await?;
      out(j, &v, print::data);
      Ok(())
    }
    cmd @ Command::Connect { .. } => misc::connect(c, cmd, j).await,
    Command::Proxy { via, local, ttl } => {
      crate::proxy::run(c, &via, None, local, ttl, j).await
    }
    Command::Share { cmd, create } => {
      crate::share::run(c, cmd, *create, j).await
    }
    Command::AllowMe { cmd, create } => {
      ip_acl::run_allow_me(c, cmd, *create, j).await
    }
    Command::Exec {
      server,
      servers,
      all,
      args,
      command,
    } => {
      let command = command.into_iter().collect();
      if let Some(server) = server {
        crate::exec_command::run(
          c, &server, false, None, args, command, j,
        )
        .await
      } else {
        crate::exec_command::batch(c, servers, all, args, command, j)
          .await
      }
    }
    Command::Session(cmd) => crate::session::run(c, cmd).await,
    Command::Cp(args) => crate::cp::run(c, args, j).await,
    Command::Edit { .. } => unreachable!(),
    Command::Shell(_) => unreachable!(),
    Command::Refs { target } => {
      crate::catalog::refs(c, &target, j).await
    }
    Command::Tree(args) => crate::catalog::tree(c, args, j).await,
    Command::Lint(args) => crate::lint_cmd::run(c, args, j).await,
    Command::Waste(args) => waste::run(c, args, j).await,
    Command::Search(args) => crate::catalog::search(c, args, j).await,
    Command::Defaults(args) => {
      crate::defaults::run(c, *args, j).await
    }
    Command::Config { cmd } => {
      crate::config_cmd::run(c, cmd, j).await
    }
    Command::Audit(args) => crate::audit::audit(c, *args, j).await,
    Command::ShellLog { server, limit } => {
      shell_log(c, server, limit, j).await
    }
    Command::Upgrade {
      skip_snapshot,
      dry_run,
      force,
      tag,
      rollback,
      to,
      restore_db,
      snapshot,
    } => {
      if rollback {
        crate::exec_guard::core_rollback(
          c,
          crate::exec_guard::CoreRollbackArgs {
            to,
            snapshot,
            restore_db,
            skip_snapshot,
            dry_run,
          },
          j,
        )
        .await
      } else if dry_run {
        crate::exec_guard::upgrade_preflight(c, j).await
      } else {
        upgrade(c, skip_snapshot, force, tag, j).await
      }
    }
    Command::SelfUpdate => crate::selfcmd::self_update(c, j).await,
    Command::Whoami => crate::selfcmd::whoami(c, j).await,
    Command::Core(cmd) => {
      Box::pin(core_cmd::core_cmd(c, cmd, j)).await
    }
    Command::Egress { cmd } => egress::egress(c, cmd, j).await,
    Command::Notify(cmd) => Box::pin(notify::notify(c, cmd, j)).await,
    Command::Webhook(cmd) => notify::webhook(c, cmd, j).await,
    Command::Events(args) => crate::events::run(c, args, j).await,
    cmd @ Command::Metrics { .. } => misc::metrics(c, cmd, j).await,
    cmd @ Command::Doctor { .. } => misc::doctor(c, cmd, j).await,
    Command::External(cmd) => {
      crate::external::command(c, cmd, j).await
    }
    Command::Network {
      action: Some(action),
      ..
    } => crate::external::acl(c, action, j).await,
    Command::Network {
      probe,
      action: None,
    } => {
      let v: NetworkView = if probe {
        c.post("/api/network/probe", &json!({})).await?
      } else {
        c.get("/api/network").await?
      };
      out(j, &v, print::network);
      Ok(())
    }
    Command::Alert(cmd) => crate::alert::run(c, cmd, j).await,
    Command::X(args) => crate::x::run(c, args, j).await,
    Command::Server(cmd) => Box::pin(server(c, cmd, j)).await,
    Command::Top(args) => crate::top::run(c, args, j).await,
    Command::Report(args) => crate::report::run(c, args, j).await,
    Command::Schedule(args) => crate::schedule::run(c, args, j).await,
    Command::Capacity(args) => crate::capacity::run(c, args, j).await,
    Command::Uptime(args) => crate::uptime::run(c, args, j).await,
    // 部署和同步的异步状态较大，隔离它们，避免撑大整个命令分发的栈。
    Command::Service(cmd) => Box::pin(service(c, cmd, j)).await,
    Command::Gateway(cmd) => Box::pin(gateway(c, cmd, j)).await,
    Command::Route(cmd) => Box::pin(route(c, cmd, j)).await,
    Command::Account(cmd) => account(c, cmd, j).await,
    Command::Secret(cmd) => secret(c, cmd, j).await,
    Command::Registry(cmd) => crate::registry::run(c, cmd, j).await,
    Command::Backup(cmd) => Box::pin(backup(c, cmd, j)).await,
    Command::Task(cmd) => {
      Box::pin(crate::task::task(c, cmd, j)).await
    }
    Command::Edge(cmd) => crate::edge::edge(c, cmd, j).await,
    Command::Dns(cmd) => crate::dns::run(c, cmd, j).await,
    Command::Cert(cmd) => crate::cert::run(c, cmd, j).await,
    Command::Var(cmd) => crate::variables::run(c, cmd, j).await,
    Command::Bookmark(cmd) => {
      crate::bookmark::bookmark(c, cmd, j).await
    }
    cmd @ Command::Plan { .. } => misc::plan_cmd(c, cmd, j).await,
    cmd @ Command::Apply { .. } => misc::apply_cmd(c, cmd, j).await,
    Command::Undo(args) => crate::exec_guard::undo(c, args, j).await,
    Command::Diff(args) => diff::run_diff(c, args, j).await,
    Command::Run(cmd) => run_cmd(c, cmd, j).await,
    Command::Import(args) => crate::bundle::import(c, args, j).await,
    cmd @ Command::Export { .. } => misc::export(c, cmd, j).await,
    Command::Gate(cmd) => crate::gate::run(c, cmd, j).await,
    Command::Wait(cmd) => crate::wait::run(c, cmd, j).await,
    Command::Commands { .. } => {
      unreachable!("不连控制面，在 run 里处理")
    }
  }
}

#[cfg(test)]
#[path = "commands/review_tests.rs"]
mod review_tests;
