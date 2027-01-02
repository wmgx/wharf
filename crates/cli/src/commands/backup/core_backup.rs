use super::super::output::out;
use super::finish_task;
use crate::BackupCmd;
use crate::client::CliError;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::read_secret;
use crate::print;
use serde_json::Value;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::ApiError;
use wharf_api_types::backup::BackupRetention;
use wharf_api_types::backup::BackupRunRequest;
use wharf_api_types::plan::ApplyResponse;
use wharf_api_types::view::BackupUnlockResult;

pub(super) async fn run_core(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  match cmd {
    BackupCmd::Core {
      ref retention,
      ref to,
      run,
      unlock,
      verify_password,
      export,
      ..
    } if retention.edited()
      && (to.is_some()
        || run
        || unlock
        || verify_password
        || export) =>
    {
      Err(ApiError::invalid("修改保留策略需单独执行").into())
    }
    BackupCmd::Core {
      unlock: true,
      stale_only,
      ..
    } => {
      let value: BackupUnlockResult = c
        .post_timeout(
          "/api/core-backup/unlock",
          &json!({ "stale_only": stale_only }),
          Duration::from_secs(360),
        )
        .await?;
      out(j, &value, |v| {
        println!("已解锁 {} 上的控制面备份仓库", v.target)
      });
      Ok(())
    }
    BackupCmd::Core {
      verify_password: true,
      ..
    } => {
      let password = read_secret("控制面登录密码：")?;
      let v: wharf_api_types::view::CoreBackupVerifyView = c
        .post_timeout(
          "/api/core-backup/verify-password",
          &json!({"password": password}),
          Duration::from_secs(540),
        )
        .await?;
      out(j, &v, |v| {
        let status = |ok| if ok { "✓" } else { "✗" };
        println!(
          "{} ({})  登录密码 {}  HTTP 认证 {}  仓库解密 {}  快照 {} 份",
          v.target,
          v.username,
          status(v.login_password_ok),
          status(v.htpasswd_ok),
          status(v.repo_decrypt_ok),
          v.snapshot_count
        );
        if let Some(latest) = &v.latest_snapshot {
          println!("最新快照 {}  {}", latest.short_id, latest.time);
        }
        if let Some(error) = &v.error {
          println!("{error}");
        }
        if let Some(hint) = &v.hint {
          println!("{hint}");
        }
      });
      if v.ok { Ok(()) } else { Err(CliError::Exit(1)) }
    }
    BackupCmd::Core {
      export: true,
      output,
      force,
      ..
    } => crate::core_export::download(c, output, force, j).await,
    BackupCmd::Core { to: Some(to), .. } => {
      let password = read_secret("登录密码（会成为恢复口令）：")?;
      let r: ApplyResponse = c
        .post(
          "/api/core-backup",
          &json!({ "to": to, "password": password }),
        )
        .await?;
      finish_task(c, &r.run_id, true, j).await
    }
    BackupCmd::Core {
      run: true,
      keep,
      note,
      ..
    } => {
      let options = BackupRunRequest { keep, note };
      options.validate()?;
      let r: ApplyResponse =
        c.post("/api/core-backup/run", &options).await?;
      finish_task(c, &r.run_id, true, j).await
    }
    BackupCmd::Core { retention, .. } if retention.edited() => {
      let v: Value = c.get("/api/core-backup").await?;
      let previous: Option<BackupRetention> =
        serde_json::from_value(v["retention"].clone())
          .map_err(|_| ApiError::internal("无法读取现有保留策略"))?;
      let retention = retention.merge(previous)?;
      let v: Value = c
        .put(
          "/api/core-backup/retention",
          &json!({"retention": retention}),
        )
        .await?;
      out(j, &v, |_| {
        print::backup_policy(retention.unwrap_or_default(), &[])
      });
      Ok(())
    }
    BackupCmd::Core { .. } => {
      let v: Value = c.get("/api/core-backup").await?;
      out(j, &v, print::core_backup);
      Ok(())
    }
    _ => unreachable!(),
  }
}
