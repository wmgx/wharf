use super::auth::rotate_core_key;
use super::logs::show_logs;
use super::output::out;
use super::output::pretty;
use super::output::print_core_status;
use super::upgrade::core_snapshot;
use crate::client::CliResult;
use crate::client::Client;
use serde_json::Value;
use serde_json::json;

pub(super) async fn core_cmd(
  c: &Client,
  cmd: crate::CoreCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    crate::CoreCmd::Status => {
      let view: wharf_api_types::view::CoreStatusView =
        c.get("/api/core/status").await?;
      out(j, &view, print_core_status);
      Ok(())
    }
    crate::CoreCmd::Move(args) => {
      crate::core_move::run(c, *args, j).await
    }
    crate::CoreCmd::Resume => {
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
    crate::CoreCmd::UnfreezeMove { move_id, confirm } => {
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
    crate::CoreCmd::Snapshot(cmd) => core_snapshot(c, cmd, j).await,
    crate::CoreCmd::Key => {
      let view: wharf_api_types::view::CoreKeyView =
        c.get("/api/core/key").await?;
      out(j, &view, pretty);
      Ok(())
    }
    crate::CoreCmd::RotateKey {
      window_hours,
      force,
      commit,
      rollback,
    } => {
      rotate_core_key(c, window_hours, force, commit, rollback, j)
        .await
    }
    crate::CoreCmd::Rekey(args) => {
      crate::core_rekey::run(c, args, j).await
    }
    crate::CoreCmd::Addresses => {
      let view: wharf_api_types::view::CoreAddresses =
        c.get("/api/core/addresses").await?;
      out(j, &view, |v| {
        for a in &v.addresses {
          println!("{}  {}", a.kind, a.url);
        }
      });
      Ok(())
    }
    crate::CoreCmd::Check => {
      let value: Value =
        c.post("/api/version/check", &json!({})).await?;
      out(j, &value, pretty);
      Ok(())
    }
    crate::CoreCmd::Rollback(args) => {
      crate::exec_guard::core_rollback(c, args, j).await
    }
    crate::CoreCmd::Logs(args) => {
      show_logs(c, "/api/core/logs", &args, j).await
    }
  }
}
