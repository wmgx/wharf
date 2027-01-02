//! 各子命令的实现。

#[cfg(test)]
use std::time::Duration;

use serde_json::{Value, json};
use wharf_api_types::{
  ApiError,
  plan::ApplyRequest,
  spec::{Change, Fleet, PathRoute, PortSpec},
  view::{
    CheckStatus, DataView, DoctorReport, GatewayView, NetworkView,
    NotifyChannelView, NotifyTargetPatch, NotifyTargetRequest,
    NotifyTargetView, NotifyTestRequest, NotifyTestResult, RouteView,
    Status, WebhookTestRequest, WebhookTestResult,
  },
};

use crate::{
  ApplyFlags, BuildArgs, Cli, Command, EgressCmd, NotifyCmd,
  ServiceCmd, WebhookCmd,
  client::{CliError, CliResult, Client, seg},
  fleet, print,
};

mod account;
mod auth;
mod backup;
mod cloud;
pub(crate) mod diff;
pub(crate) mod entry_protection;
mod gateway;
pub(crate) mod ip_acl;
pub(crate) mod list_edits;
mod logs;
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
pub(crate) mod up;
mod upgrade;
pub(crate) mod verify;
pub(crate) mod waste;

pub(crate) use account::{
  AliyunConnectCommand, CloudCheck, CloudConnectCommand,
  CloudConnected, CloudLevel, CloudShellCommand, print_sso_test,
};
use account::{account, app_account};
use auth::{login, rotate_core_key};
use backup::backup;
pub(crate) use backup::finish_task;
use gateway::gateway;
pub(crate) use logs::{follow_logs, show_logs};
pub(crate) use onboard::parse_server_mapping;
use output::print_core_status;
pub(crate) use output::{
  beijing_time, fmt_ms, out, out_quiet, pretty,
};
pub(crate) use plan_apply::{
  PlanRun, apply_prepared_plan, run_prepared_plan, wait_run,
};
use plan_apply::{apply, plan_and_maybe_apply};
pub(crate) use route::parse_path_route;
use route::{print_failover_pending, route};
pub(crate) use run::changes;
use run::{run_cmd, shell_log};
use secret::secret;
use server::server;
pub(crate) use service::{
  dir_name, pick_server, reconcile_source_switch,
};
use service::{parse_port, service};
use upgrade::{core_snapshot, upgrade};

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
    Command::Sso(crate::SsoCmd::Account(cmd)) => {
      app_account(c, cmd, j).await
    }
    Command::Sso(crate::SsoCmd::User(cmd)) => {
      crate::sso_ops::run_user(c, cmd, j).await
    }
    Command::Sso(crate::SsoCmd::Oidc { action, hostname }) => {
      crate::sso_ops::run_oidc(c, action, hostname, j).await
    }
    Command::Sso(crate::SsoCmd::Email { email, clear }) => {
      if email.is_none() && !clear {
        let current: wharf_api_types::view::OidcView =
          c.get("/api/oidc").await?;
        out(j, &json!({"email": current.email}), pretty);
        return Ok(());
      }
      let _: serde_json::Value = c
        .put(
          "/api/oidc/settings",
          &wharf_api_types::view::OidcSettingsRequest {
            email: if clear { None } else { email },
          },
        )
        .await?;
      out(j, &json!({"ok": true}), |_| println!("已保存"));
      Ok(())
    }
    Command::Sso(crate::SsoCmd::Test {
      hostname,
      file,
      all,
    }) => crate::sso_ops::run_test(c, hostname, file, all, j).await,
    Command::Sso(crate::SsoCmd::Refresh { hostname }) => {
      crate::sso_ops::run_refresh(c, hostname, j).await
    }
    Command::Sso(crate::SsoCmd::RotateKeys {
      target,
      grace,
      immediate,
      finalize,
    }) => {
      let print_slot =
        |label: &str,
         slot: &wharf_api_types::view::SsoKeySlotView| {
          let rot = slot
            .rotated_at
            .map(|t| format!("（轮换于 {}）", beijing_time(t)))
            .unwrap_or_default();
          println!("  {label}：当前 {}{rot}", slot.current_id);
          if let (Some(prev), Some(exp)) =
            (&slot.previous_id, slot.previous_expires_at)
          {
            println!(
              "    过渡旧槽：{prev}（截止 {}）",
              beijing_time(exp)
            );
          }
        };
      let print_status =
        |st: &wharf_api_types::view::SsoKeysStatusView| {
          println!("签名私钥状态：");
          print_slot("门禁（Ed25519）", &st.gate);
          print_slot("OIDC（RS256）", &st.oidc);
          if !st.gateways_need_sync.is_empty() {
            println!(
              "  待同步网关：{}",
              st.gateways_need_sync.join("、")
            );
          }
        };
      let Some(target) = target else {
        let st: wharf_api_types::view::SsoKeysStatusView =
          c.get("/api/sso/keys").await?;
        out(j, &st, print_status);
        return Ok(());
      };
      let target = match target.as_str() {
        "gate" => wharf_api_types::view::SsoKeyTarget::Gate,
        "oidc" => wharf_api_types::view::SsoKeyTarget::Oidc,
        "all" => wharf_api_types::view::SsoKeyTarget::All,
        _ => {
          return Err(
            ApiError::invalid("target 只能是 gate、oidc 或 all")
              .into(),
          );
        }
      };
      let grace_secs = grace
        .as_deref()
        .map(crate::token::parse_grace_secs)
        .transpose()?;
      let res: wharf_api_types::view::SsoRotateKeysResult = c
        .post(
          "/api/sso/rotate-keys",
          &wharf_api_types::view::SsoRotateKeysRequest {
            target,
            grace_secs,
            immediate,
            finalize,
          },
        )
        .await?;
      out(j, &res, |r| {
        if !r.rotated.is_empty() {
          println!("已轮换签名私钥：{}", r.rotated.join("、"));
        }
        if !r.finalized.is_empty() {
          println!("已收口过渡旧槽：{}", r.finalized.join("、"));
        }
        if r.revoked {
          println!("已触发全量门禁/OIDC 会话与授权码吊销");
        }
        print_status(&r.status);
        if let Some(next) = &r.next {
          println!("下一步：{next}");
        }
      });
      Ok(())
    }
    Command::Status { brief, summary } => {
      if summary {
        let sum: wharf_api_types::view::SummaryView =
          c.get("/api/summary").await?;
        out(j, &sum, |v| {
          println!(
            "服务器：{}/{} 在线（{} 离线）",
            v.servers_online, v.servers_total, v.servers_offline
          );
          println!(
            "服务：{} 个（{} 运行中，{} 停止，{} 异常）",
            v.services_total,
            v.services_running,
            v.services_stopped,
            v.services_unhealthy
          );
          println!(
            "路由：{} 条（{} 停用）",
            v.routes_total, v.routes_disabled
          );
          println!(
            "告警：{} 条触发（{} 条紧急） · 待处理问题：{} 项",
            v.alerts_firing, v.alerts_urgent, v.issues_total
          );
          if let Some(pct) = v.traffic_quota_max_pct {
            println!("月流量最高使用率：{pct:.1}%");
          }
          if v.safe_mode {
            println!("安全模式：已开启");
          }
        });
        return Ok(());
      }
      let mut s: Status = c
        .get(
          crate::plan_cmd::brief_path("/api/status", brief).as_ref(),
        )
        .await?;
      for service in &mut s.services {
        wharf_api_types::filter_note(
          &mut service.note,
          &mut service.has_sealed_note,
          false,
        );
      }
      for server in &mut s.servers {
        wharf_api_types::filter_note(
          &mut server.note,
          &mut server.has_sealed_note,
          false,
        );
      }
      for route in &mut s.routes {
        wharf_api_types::filter_note(
          &mut route.note,
          &mut route.has_sealed_note,
          false,
        );
      }
      out(j, &s, |s| {
        print::status(s);
        for route in &s.routes {
          if route.failover_pending.is_some() {
            println!("  {}", route.spec.hostname);
            print_failover_pending(route);
          }
        }
      });
      Ok(())
    }
    Command::Brief(args) => crate::brief::run(c, args, j).await,
    Command::Note(args) => crate::note::run_global(c, args, j).await,
    Command::Kb(cmd) => crate::knowledge::run(c, cmd, j).await,
    Command::Recipe(cmd) => crate::recipe::run(c, cmd, j).await,
    Command::PubSvc(cmd) => {
      crate::public_service::run(c, cmd, j).await
    }
    Command::Up(args) => up::run(c, args, j).await,
    Command::Verify(args) => verify::run(c, args, j).await,
    Command::Deploy {
      dir,
      name,
      server,
      port,
      add_port,
      rm_port,
      add_tag,
      rm_tag,
      env,
      unset_env,
      build,
      ops,
      apply,
      ..
    } => {
      let name = match name {
        Some(n) => n,
        None => dir_name(&dir)?,
      };
      let cmd = ServiceCmd::Deploy {
        name,
        container: None,
        image: None,
        compose: None,
        from_run: None,
        compose_url: None,
        server,
        port,
        add_port,
        rm_port,
        add_tag,
        rm_tag,
        clear_ports: false,
        env,
        unset_env,
        clear_env: false,
        unset_start_timeout: false,
        start_timeout: None,
        health_path: None,
        volume: vec![],
        unset_volume: vec![],
        build: Box::new(BuildArgs {
          dir: Some(dir),
          opts: *build,
          ..Default::default()
        }),
        ops,
        apply,
      };
      service(c, cmd, j).await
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
    Command::Connect {
      service,
      server,
      target,
      port,
      component,
      local,
      ttl,
      relay,
    } => {
      if let (Some(server), Some(target)) = (server, target) {
        return crate::proxy::run(
          c,
          &server,
          Some(&target),
          local,
          ttl,
          j,
        )
        .await;
      }
      let service = service.ok_or_else(|| {
        ApiError::invalid("请指定服务或 --server 与 --target")
      })?;
      crate::connect::run(
        c,
        crate::connect::Args {
          service,
          port,
          component,
          local,
          ttl,
          relay,
        },
        j,
      )
      .await
    }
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
    Command::Core(crate::CoreCmd::Status) => {
      let view: wharf_api_types::view::CoreStatusView =
        c.get("/api/core/status").await?;
      out(j, &view, print_core_status);
      Ok(())
    }
    Command::Core(crate::CoreCmd::Move(args)) => {
      crate::core_move::run(c, *args, j).await
    }
    Command::Core(crate::CoreCmd::Resume) => {
      let v: wharf_api_types::view::CoreSafeModeView =
        c.post("/api/core/resume", &json!({})).await?;
      out(j, &v, |v| {
        println!(
          "安全接管模式：{}",
          if v.safe_mode { "开启" } else { "关闭" }
        );
        if let Some(hint) = &v.hint {
          println!("{hint}");
        }
      });
      Ok(())
    }
    Command::Core(crate::CoreCmd::UnfreezeMove {
      move_id,
      confirm,
    }) => {
      let status: Option<wharf_api_types::view::CoreMoveStatus> =
        if let Some(move_id) = move_id {
          Some(
            c.post(
              "/api/core/move/unfreeze",
              &json!({
                "move_id": move_id, "confirm": confirm,
              }),
            )
            .await?,
          )
        } else {
          c.get("/api/core/move/status").await?
        };
      out(j, &status, |status| {
        if let Some(status) = status {
          println!("搬迁 {} {}", status.move_id, status.phase);
          if let Some(progress) = &status.transfer_progress {
            println!("{progress}");
          }
          if status.phase != "unfrozen" {
            println!(
              "确认解冻：wharf ops core unfreeze-move --move-id {} --confirm core-move/unfreeze/{}",
              status.move_id, status.move_id
            );
          }
        } else {
          println!("没有冻结中的搬迁");
        }
      });
      Ok(())
    }
    Command::Core(crate::CoreCmd::Snapshot(cmd)) => {
      core_snapshot(c, cmd, j).await
    }
    Command::Core(crate::CoreCmd::Key) => {
      let view: wharf_api_types::view::CoreKeyView =
        c.get("/api/core/key").await?;
      out(j, &view, pretty);
      Ok(())
    }
    Command::Core(crate::CoreCmd::RotateKey {
      window_hours,
      force,
      commit,
      rollback,
    }) => {
      rotate_core_key(c, window_hours, force, commit, rollback, j)
        .await
    }
    Command::Core(crate::CoreCmd::Rekey(args)) => {
      crate::core_rekey::run(c, args, j).await
    }
    Command::Core(crate::CoreCmd::Addresses) => {
      let view: wharf_api_types::view::CoreAddresses =
        c.get("/api/core/addresses").await?;
      out(j, &view, |v| {
        for a in &v.addresses {
          println!("{}  {}", a.kind, a.url);
        }
      });
      Ok(())
    }
    Command::Core(crate::CoreCmd::Check) => {
      let value: Value =
        c.post("/api/version/check", &json!({})).await?;
      out(j, &value, pretty);
      Ok(())
    }
    Command::Core(crate::CoreCmd::Rollback(args)) => {
      crate::exec_guard::core_rollback(c, args, j).await
    }
    Command::Core(crate::CoreCmd::Logs(args)) => {
      show_logs(c, "/api/core/logs", &args, j).await
    }
    Command::Egress { cmd } => {
      let v: Value = match cmd {
        Some(EgressCmd::Api {
          server: None,
          off: false,
        }) => c.get("/api/egress").await?,
        Some(EgressCmd::Api { server, .. }) => {
          let server = server.unwrap_or_default();
          c.put("/api/egress", &json!({ "via": server })).await?
        }
        Some(EgressCmd::Check { server, url }) => {
          return crate::probe::egress_check(c, server, url, j).await;
        }
        Some(EgressCmd::Presets) => {
          let v = json!(wharf_api_types::egress::PRESETS
            .iter()
            .map(|(n, d, hosts)| json!({ "name": n, "label": d, "domains": hosts }))
            .collect::<Vec<_>>());
          out(j, &v, |_| {
            for (n, d, hosts) in wharf_api_types::egress::PRESETS {
              println!("{n:<11}{d}：{}", hosts.join(" "));
            }
          });
          return Ok(());
        }
        Some(EgressCmd::Log {
          server,
          limit,
          failed,
          direct,
          via,
          top,
        }) => {
          let mut path =
            format!("/api/egress/log?server={}", seg(&server));
          if let Some(limit) = limit {
            path.push_str(&format!("&limit={limit}"));
          }
          if let Some(filter) = if failed {
            Some("failed")
          } else if direct {
            Some("direct")
          } else if via {
            Some("via")
          } else {
            None
          } {
            path.push_str(&format!("&filter={filter}"));
          }
          if top {
            path.push_str("&top=true");
          }
          let res: wharf_api_types::agent::EgressLogResult =
            c.get(&path).await?;
          out(j, &res, |r| {
            if top {
              if r.top_hosts.is_empty() {
                println!(
                  "{} 暂无出口代理记录（累计 {} 条）",
                  r.server, r.total_recorded
                );
                return;
              }
              println!(
                "{:<32} {:>6} {:>6} {:>6} {:>6} {:>6} {:>10} {:>10}",
                "目标域名",
                "总计",
                "失败",
                "出口",
                "回退",
                "直连",
                "上传B",
                "下载B"
              );
              for h in &r.top_hosts {
                println!(
                  "{:<32} {:>6} {:>6} {:>6} {:>6} {:>6} {:>10} {:>10}",
                  h.host,
                  h.requests,
                  h.failed,
                  h.via_exit,
                  h.fallback,
                  h.direct,
                  h.bytes_tx,
                  h.bytes_rx
                );
              }
            } else {
              if r.entries.is_empty() {
                println!(
                  "{} 暂无匹配的出口代理日志（缓冲容量 {}，累计 {} 条）",
                  r.server, r.capacity, r.total_recorded
                );
                return;
              }
              for e in &r.entries {
                let status = e
                  .status
                  .map(|s| s.to_string())
                  .unwrap_or_else(|| "-".into());
                let err = e
                  .error
                  .as_deref()
                  .map(|s| format!("  err={s}"))
                  .unwrap_or_default();
                println!(
                  "{}  {:<5} {:<8} {:<3} {:>5}ms  tx={}B rx={}B  {}{}",
                  fmt_ms(e.at_ms),
                  e.mode,
                  e.path,
                  status,
                  e.duration_ms,
                  e.bytes_tx,
                  e.bytes_rx,
                  e.target,
                  err
                );
              }
            }
          });
          return Ok(());
        }
        None => c.get("/api/egress").await?,
      };
      out(j, &v, |v| match v["via"].as_str() {
        Some(s) => println!("调厂商 API：按 {s} 出口的规则分流"),
        None => println!("调厂商 API：直连"),
      });
      Ok(())
    }
    Command::Notify(NotifyCmd::List) => {
      let rows: Vec<NotifyChannelView> =
        c.get("/api/notify/channels").await?;
      out_quiet(
        j,
        &rows,
        |rows| rows.iter().map(|r| r.id.clone()).collect(),
        |rows| {
          for r in rows {
            let status = if r.configured {
              if r.signed {
                "已配置（已签名）"
              } else {
                "已配置"
              }
            } else {
              "未配置"
            };
            let missing = if r.missing_secrets.is_empty() {
              String::new()
            } else {
              format!("  缺少：{}", r.missing_secrets.join(", "))
            };
            println!(
              "{:<10} {:<12} {:<16}{missing}",
              r.id, r.name, status
            );
          }
        },
      );
      Ok(())
    }
    Command::Notify(NotifyCmd::Test { channel }) => {
      let res: NotifyTestResult = c
        .post("/api/notify/test", &NotifyTestRequest { channel })
        .await?;
      out(j, &res, |res| {
        for ch in &res.channels {
          if ch.ok {
            let code = ch
              .status
              .map(|s| format!(" HTTP {s}"))
              .unwrap_or_default();
            println!(
              "{:<10} 成功{code}（{} ms）",
              ch.channel, ch.duration_ms
            );
          } else {
            println!(
              "{:<10} 失败（{} ms）：{}",
              ch.channel,
              ch.duration_ms,
              ch.error.as_deref().unwrap_or("未知错误")
            );
          }
        }
      });
      if res.ok {
        Ok(())
      } else {
        Err(CliError::Exit(1))
      }
    }
    Command::Webhook(WebhookCmd::Test {
      dry_run,
      title,
      body,
      subscription,
      event_kind,
    }) => {
      let res: WebhookTestResult = c
        .post(
          "/api/webhooks/test",
          &WebhookTestRequest {
            dry_run,
            title,
            body,
            subscription,
            event_kind,
          },
        )
        .await?;
      out(j, &res, |res| {
        let sign = if res.signed { "已签名" } else { "未签名" };
        if res.dry_run {
          println!(
            "Webhook 预检（未发送）：{}（{sign}）",
            res.target_host
          );
          println!("请求头：");
          for (k, v) in &res.headers {
            println!("  {k}: {v}");
          }
          if let Ok(pretty) =
            serde_json::to_string_pretty(&res.payload)
          {
            println!("载荷：\n{pretty}");
          }
        } else if res.ok {
          let code = res
            .status
            .map(|s| format!("HTTP {s}"))
            .unwrap_or_else(|| "成功".into());
          println!(
            "Webhook 测试成功：{}  {code}（{} ms，{sign}）",
            res.target_host, res.duration_ms
          );
          if let Some(preview) = &res.response_preview {
            println!("响应：{preview}");
          }
        } else {
          println!(
            "Webhook 测试失败：{}（{} ms，{sign}）：{}",
            res.target_host,
            res.duration_ms,
            res.error.as_deref().unwrap_or("未知错误")
          );
          if let Some(preview) = &res.response_preview {
            println!("响应：{preview}");
          }
        }
      });
      if res.ok {
        Ok(())
      } else {
        Err(CliError::Exit(1))
      }
    }
    Command::Notify(NotifyCmd::Target(cmd)) => {
      match cmd {
        crate::NotifyTargetCmd::List => {
          let rows: Vec<NotifyTargetView> =
            c.get("/api/notify/targets").await?;
          out_quiet(
            j,
            &rows,
            |rows| rows.iter().map(|r| r.id.clone()).collect(),
            |rows| {
              for r in rows {
                let state = if !r.enabled {
                  "已停用"
                } else if !r.configured {
                  "未配置"
                } else if r.signed {
                  "启用（已签名）"
                } else {
                  "启用"
                };
                let bound = if r.bound_rules.is_empty() {
                  String::new()
                } else {
                  format!("  绑定：{}", r.bound_rules.join("、"))
                };
                println!(
                  "{:<18} {:<10} {:<14} {:<16} {}{bound}",
                  r.id, r.kind, state, r.name, r.summary
                );
              }
            },
          );
        }
        crate::NotifyTargetCmd::Add {
          id,
          kind,
          name,
          url,
          secret,
          bot_token,
          chat_id,
          disabled,
        } => {
          let req = NotifyTargetRequest {
            id,
            name,
            kind,
            enabled: !disabled,
            url,
            secret,
            bot_token,
            chat_id,
          };
          let view: NotifyTargetView =
            c.post("/api/notify/targets", &req).await?;
          out(j, &view, |v| {
            println!(
              "已新增通知对象 {}（{}，{}，{}）",
              v.id, v.name, v.kind, v.summary
            );
          });
        }
        crate::NotifyTargetCmd::Set {
          id,
          name,
          on,
          off,
          url,
          secret,
          clear_secret,
          bot_token,
          chat_id,
        } => {
          let patch = NotifyTargetPatch {
            name,
            enabled: (on || off).then_some(on),
            url,
            secret,
            clear_secret,
            bot_token,
            chat_id,
          };
          let view: NotifyTargetView = c
            .put(&format!("/api/notify/targets/{}", seg(&id)), &patch)
            .await?;
          out(j, &view, |v| {
            println!(
              "已更新通知对象 {}（{}，{}，{}）",
              v.id,
              v.name,
              if v.enabled { "启用" } else { "已停用" },
              v.summary
            );
          });
        }
        crate::NotifyTargetCmd::Rm { id } => {
          let res: Value = c
            .delete(&format!("/api/notify/targets/{}", seg(&id)))
            .await?;
          out(j, &res, |_| println!("已删除通知对象 {id}"));
        }
        crate::NotifyTargetCmd::Test { id } => {
          let res: NotifyTestResult = c
            .post(
              &format!("/api/notify/targets/{}/test", seg(&id)),
              &json!({}),
            )
            .await?;
          out(j, &res, |res| {
            for ch in &res.channels {
              if ch.ok {
                let code = ch
                  .status
                  .map(|s| format!(" HTTP {s}"))
                  .unwrap_or_default();
                println!(
                  "{:<18} 成功{code}（{} ms）",
                  ch.channel, ch.duration_ms
                );
              } else {
                println!(
                  "{:<18} 失败（{} ms）：{}",
                  ch.channel,
                  ch.duration_ms,
                  ch.error.as_deref().unwrap_or("未知错误")
                );
              }
            }
          });
          if !res.ok {
            return Err(CliError::Exit(1));
          }
        }
      }
      Ok(())
    }
    Command::Notify(NotifyCmd::Key(cmd)) => {
      match cmd {
        crate::NotifyKeyCmd::List => {
          let rows: Vec<Value> = c.get("/api/notify/keys").await?;
          out(j, &rows, |rows| {
            if rows.is_empty() {
              println!("还没有通知地址");
            }
            for r in rows {
              let used = r["last_used_at"]
                .as_i64()
                .and_then(chrono::DateTime::from_timestamp_millis)
                .map(|t| {
                  t.with_timezone(&chrono::Local)
                    .format("%m-%d %H:%M")
                    .to_string()
                })
                .unwrap_or_else(|| "没用过".into());
              println!(
                "{}\t[[{}]]\t{used}",
                r["name"].as_str().unwrap_or(""),
                r["secret"].as_str().unwrap_or("")
              );
            }
          });
        }
        crate::NotifyKeyCmd::Add { name, show } => {
          let mut r: Value = c
            .post(
              &format!("/api/notify/keys/{}", seg(&name)),
              &json!({}),
            )
            .await?;
          if !show && let Some(o) = r.as_object_mut() {
            o.remove("url");
          }
          out(j, &r, |r| {
            let secret = r["secret"].as_str().unwrap_or("");
            println!(
              "已生成，地址存在密钥 {secret}，服务的环境变量里写 [[{secret}]]"
            );
            if let Some(url) = r["url"].as_str() {
              println!("{url}");
            }
          });
        }
        crate::NotifyKeyCmd::Rm { name } => {
          let r: Value = c
            .delete(&format!("/api/notify/keys/{}", seg(&name)))
            .await?;
          out(j, &r, |_| println!("已删除"));
        }
      }
      Ok(())
    }
    Command::Events(args) => crate::events::run(c, args, j).await,
    Command::Metrics {
      subject,
      names,
      range,
      prometheus,
    } => {
      if prometheus {
        let text = c.get_text("/api/metrics/prometheus").await?;
        if j {
          print::json(&json!({
            "content_type": "text/plain; version=0.0.4; charset=utf-8",
            "metrics": text,
          }));
        } else {
          print!("{text}");
        }
        return Ok(());
      }
      let subject = subject.ok_or_else(|| {
        ApiError::invalid(
          "需要提供服务器名或服务名，或加 --prometheus",
        )
      })?;
      let mut path = format!(
        "/api/metrics?subject={}&range={range}",
        seg(&subject)
      );
      if let Some(n) = &names {
        path.push_str(&format!("&names={}", seg(n)));
      }
      let v: serde_json::Value = c.get(&path).await?;
      out(j, &v, print::metrics);
      Ok(())
    }
    Command::Doctor {
      hostname,
      service,
      server,
    } => {
      let path = [
        ("host", hostname),
        ("service", service),
        ("server", server),
      ]
      .into_iter()
      .find_map(|(key, value)| {
        value.map(|v| format!("/api/doctor?{key}={}", seg(&v)))
      })
      .unwrap_or_else(|| "/api/doctor".into());
      let v: DoctorReport = c.get(&path).await?;
      let bad = v
        .servers
        .iter()
        .chain(&v.vendors)
        .chain(&v.config)
        .chain(&v.checks)
        .chain(v.routes.iter().flat_map(|r| &r.checks))
        .filter(|c| c.status == CheckStatus::Bad)
        .count();
      if bad > 0 && j {
        let mut value =
          serde_json::to_value(&v).map_err(anyhow::Error::from)?;
        value["error"] =
          json!(ApiError::invalid(format!("{bad} 项不通")));
        print::json(&value);
        return Err(CliError::Exit(1));
      }
      out(j, &v, print::doctor);
      if bad > 0 {
        return Err(
          ApiError::invalid(format!("{bad} 项不通")).into(),
        );
      }
      Ok(())
    }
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
    Command::Server(cmd) => server(c, cmd, j).await,
    Command::Top(args) => crate::top::run(c, args, j).await,
    Command::Report(args) => crate::report::run(c, args, j).await,
    Command::Schedule(args) => crate::schedule::run(c, args, j).await,
    Command::Capacity(args) => crate::capacity::run(c, args, j).await,
    Command::Uptime(args) => crate::uptime::run(c, args, j).await,
    // 部署和同步的异步状态较大，隔离它们，避免撑大整个命令分发的栈。
    Command::Service(cmd) => Box::pin(service(c, cmd, j)).await,
    Command::Gateway(cmd) => gateway(c, cmd, j).await,
    Command::Route(cmd) => route(c, cmd, j).await,
    Command::Account(cmd) => account(c, cmd, j).await,
    Command::Secret(cmd) => secret(c, cmd, j).await,
    Command::Registry(cmd) => crate::registry::run(c, cmd, j).await,
    Command::Backup(cmd) => backup(c, cmd, j).await,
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
    Command::Plan {
      cmd,
      file,
      partial,
      no_defaults,
      target,
      apply,
    } => {
      if let Some(cmd) = cmd {
        apply.check_read_only()?;
        if file.is_some()
          || partial
          || no_defaults
          || !target.is_empty()
          || apply.brief
          || apply.dns_verify.mode().is_some()
        {
          return Err(
            ApiError::invalid("plan 子命令不能与生成计划的参数混用")
              .into(),
          );
        }
        return crate::plan_cmd::run(c, cmd, j).await;
      }
      let req = plan_target::build_request(
        file,
        partial,
        no_defaults,
        target,
      )?;
      plan_and_maybe_apply(c, req, apply, j).await
    }
    Command::Apply {
      brief,
      plan_id,
      confirm,
      no_wait,
      skip_snapshot,
      dns_verify,
      confirm_within,
      wait_lock,
    } => {
      let confirm_within_secs =
        crate::exec_guard::parse_confirm_within(
          confirm_within.as_deref(),
        )?;
      let wait_lock_secs =
        crate::exec_guard::validate_wait_lock(wait_lock)?;
      apply(
        c,
        ApplyRequest {
          plan_id,
          confirm,
          skip_snapshot,
          verify_before_dns: dns_verify.mode(),
          confirm_within_secs,
          wait_lock_secs,
        },
        !no_wait,
        j,
        None,
        brief,
      )
      .await
    }
    Command::Undo(args) => crate::exec_guard::undo(c, args, j).await,
    Command::Diff(args) => diff::run_diff(c, args, j).await,
    Command::Run(cmd) => run_cmd(c, cmd, j).await,
    Command::Import(args) => crate::bundle::import(c, args, j).await,
    Command::Export {
      output,
      service,
      with_secrets,
      passphrase,
    } => {
      if with_secrets {
        let output = output.ok_or_else(|| {
          ApiError::invalid("加密导出需要 -o <路径>")
        })?;
        return crate::bundle::export(
          c, output, service, passphrase, j,
        )
        .await;
      }
      let fleet: Fleet = c.get("/api/export").await?;
      let partial = !service.is_empty();
      let fleet = if partial {
        fleet::only_services(fleet, &service)?
      } else {
        fleet
      };
      let text = fleet::to_toml(&fleet, partial)?;
      match output {
        Some(path) => {
          std::fs::write(&path, text).map_err(|e| {
            ApiError::invalid(format!("写入 {}：{e}", path.display()))
          })?;
          if j {
            print::json(&json!({ "written": path }));
          } else {
            println!("已写入 {}", path.display());
          }
        }
        None if j => print::json(&fleet),
        None => print!("{text}"),
      }
      Ok(())
    }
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
