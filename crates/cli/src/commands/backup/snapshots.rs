use super::super::output::out;
use super::super::output::out_quiet;
use super::backup_url;
use super::finish_task;
use crate::BackupCmd;
use crate::client::CliResult;
use crate::client::Client;
use crate::client::seg;
use crate::print;
use serde_json::json;
use std::time::Duration;
use wharf_api_types::backup::BackupDiffView;
use wharf_api_types::backup::BackupKeepResult;
use wharf_api_types::backup::BackupLsView;
use wharf_api_types::plan::ApplyResponse;
use wharf_api_types::view::BackupUnlockResult;
use wharf_api_types::view::BackupsView;
use wharf_api_types::view::RestoreRequest;

pub(super) async fn ls(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Ls {
    service,
    path,
    lookup,
    recursive,
    limit,
  } = cmd
  else {
    unreachable!()
  };
  let url = backup_url(
    &service,
    "/ls",
    &[
      ("path", Some(&path)),
      ("snapshot", Some(&lookup.snapshot)),
      ("from", lookup.from.as_deref()),
      ("recursive", Some(if recursive { "true" } else { "false" })),
      ("limit", Some(&limit.to_string())),
    ],
  );
  let v: BackupLsView =
    c.get_timeout(&url, Duration::from_secs(7 * 60)).await?;
  out(j, &v, print::backup_ls);
  Ok(())
}

pub(super) async fn extract(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Extract {
    service,
    path,
    lookup,
    output,
    force,
  } = cmd
  else {
    unreachable!()
  };
  let url = backup_url(
    &service,
    "/extract",
    &[
      ("path", Some(&path)),
      ("snapshot", Some(&lookup.snapshot)),
      ("from", lookup.from.as_deref()),
    ],
  );
  crate::backup_extract::run(
    c,
    &url,
    &service,
    &path,
    output.as_deref(),
    force,
    j,
  )
  .await
}

pub(super) async fn diff(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Diff {
    service,
    lookup,
    base,
    limit,
  } = cmd
  else {
    unreachable!()
  };
  let url = backup_url(
    &service,
    "/diff",
    &[
      ("snapshot", Some(&lookup.snapshot)),
      ("from", lookup.from.as_deref()),
      ("base", base.as_deref()),
      ("limit", Some(&limit.to_string())),
    ],
  );
  let v: BackupDiffView =
    c.get_timeout(&url, Duration::from_secs(35 * 60)).await?;
  out(j, &v, print::backup_diff);
  Ok(())
}

pub(super) async fn keep(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Keep {
    service,
    snapshot,
    from,
    off,
    note,
    unset_note,
  } = cmd
  else {
    unreachable!()
  };
  let v: BackupKeepResult = c.post(&backup_url(&service, "/keep", &[]), &json!({
        "snapshot": snapshot, "keep": !off, "note": note, "clear_note": unset_note, "target": from,
      })).await?;
  out(j, &v, |v| {
    println!(
      "{}：{}",
      v.snapshot.short_id,
      if v.snapshot.keep {
        "已留底"
      } else {
        "已撤销留底"
      }
    )
  });
  Ok(())
}

pub(super) async fn unlock(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Unlock {
    service,
    from,
    stale_only,
  } = cmd
  else {
    unreachable!()
  };
  let value: BackupUnlockResult = c
    .post(
      &format!("/api/services/{}/backups/unlock", seg(&service)),
      &json!({ "target": from, "stale_only": stale_only }),
    )
    .await?;
  out(j, &value, |v| println!("已解锁 {} 上的备份仓库", v.target));
  Ok(())
}

pub(super) async fn list(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::List { service, from } = cmd else {
    unreachable!()
  };
  let v: BackupsView = c
    .get(&backup_url(&service, "", &[("from", from.as_deref())]))
    .await?;
  out_quiet(
    j,
    &v,
    |v| {
      v.snapshots
        .iter()
        .map(|s| s.short_id.clone())
        .collect::<Vec<_>>()
    },
    print::backups,
  );
  Ok(())
}

pub(super) async fn restore(
  c: &Client,
  cmd: BackupCmd,
  j: bool,
) -> CliResult<()> {
  let BackupCmd::Restore {
    service,
    from,
    skip_snapshot,
    snapshot,
    confirm,
    no_wait,
  } = cmd
  else {
    unreachable!()
  };
  let r: ApplyResponse = c
    .post(
      &format!("/api/services/{}/restore", seg(&service)),
      &RestoreRequest {
        target: from,
        snapshot,
        confirm: confirm.unwrap_or_default(),
        skip_snapshot,
      },
    )
    .await?;
  finish_task(c, &r.run_id, !no_wait, j).await
}
